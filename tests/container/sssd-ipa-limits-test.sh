#!/usr/bin/bash
# sssd-ipa.sh must end by itself, clean up and say why when a container
# blocks, as sssd-ad-limits-test.sh checks for sssd-ad.sh; and it must keep the
# passwords out of its output and off the engine's command line. Its last lines
# must be about the step that failed: the installation's log only when the
# installation did not finish, and the server script's own log last; after a
# VM client, only the summary of the guest's failures follows. Uses a stub
# engine and a stub cargo, so it needs neither podman nor a build.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
# CI sets it: only the runs below that are about annotations may have it.
unset GITHUB_ACTIONS
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/target/debug/examples"
touch "$tmp/target/debug/libpam_tuna.so" "$tmp/target/debug/tuna-idbroker" "$tmp/target/debug/examples/scripted_broker" "$tmp/target/debug/examples/lock_session"
printf '#!/usr/bin/bash\n' >"$tmp/bin/cargo"
cat >"$tmp/bin/podman" <<'STUB'
#!/usr/bin/bash
echo "$*" >>"$STUB_CALLS"
# The server gets the admin password in its environment; its log may show it.
[ -z "${PASSWORD:-}" ] || echo "$PASSWORD" >"$STUB_CALLS.pw"
case $1 in
  "$STUB_BLOCKS") [ "${2:-}" = -d ] || exec sleep 1000 ;;
  inspect) [[ $* == *Running* ]] && echo true || echo 192.0.2.1 ;;
  exec) echo "stub file: ${*: -1}" ;;
  cp) echo "stub installation log" >"$3" ;;
  logs) echo "stub server log, password $(cat "$STUB_CALLS.pw")" ;;
  run)
    # A VM client whose checks fail, with the output of sssd-vm.sh and the guest.
    # It shows one of the run's passwords.
    if [ -n "${STUB_GUEST_FAILS:-}" ] && [ "${2:-}" != -d ]; then
      for arg; do case $arg in *:/t:ro,z) pw=$(cat "${arg%:/t:ro,z}/ipauser.pw") ;; esac; done
      echo "=== guest: C1: ssh login (at 300s)"
      case $STUB_GUEST_FAILS in
        checks)
          echo "FAIL stub check (exit 1, 100% password $pw)"
          rc=1 why="checks failed in the guest" ;;
        die) echo "cannot label the broker, password $pw"; rc=2 why="the guest did not finish its checks" ;;
        panic) echo "stub last words, password $pw"; rc=2 why="kernel panic in the guest" ;;
      esac
      if [ "$STUB_GUEST_FAILS" != panic ]; then
        # journalctl -o cat: messages with no name of a program or unit.
        echo "--- tuna-idbroker journal"
        for i in $(seq 25); do echo "stub journal $i."; done
        echo "tuna-idbroker.service: stub unit message, $pw"
        echo "pam: stub warning"
        echo "--- GDM journal"
        echo "stub gdm line"
        echo "--- SELinux: Enforcing, stub-policy; all AVC denials since boot"
        for i in $(seq 35); do echo "avc:  denied  { read } comm=tuna-idbroker stub=$i."; done
        echo "avc:  denied  { read } comm=other"
        echo "type=SELINUX_ERR msg=stub : seresult=denied newcontext=system_u:system_r:tuna_idbroker_t:s0"
        echo "=== RESULT exit=$rc passed=1 failed=0 known=0 ==="
      fi
      echo "=== VM: end (at 400s)"
      echo "--- the guest's console"
      for i in $(seq 20); do echo "stub console $i"; done
      echo "--- $why"
      exit "$rc"
    fi ;;
esac
STUB
chmod +x "$tmp/bin/"*

blocked() { # ENGINE_COMMAND MESSAGE INSTALL_LOG(yes|no) [PREFIX]
  local out=$tmp/${4:-}$1.out calls=$tmp/${4:-}$1.calls rc why=
  # To a file: a pipe would stay open for as long as a leftover process.
  PATH="$tmp/bin:$PATH" STUB_BLOCKS=$1 STUB_CALLS=$calls \
    SSSDTEST_SERVER_LIMIT=3 SSSDTEST_CLIENT_LIMIT=1 \
    timeout -k 5 90 tests/container/sssd-ipa.sh "$tmp/target" >"$out" 2>&1; rc=$?
  # 2 is the script's own exit code; 124 is the limit above.
  [ "$rc" -eq 2 ] || why="exit $rc, want 2"
  grep -q "$2" "$out" || why="$why; does not say '$2'"
  grep -q 'stub server log' "$out" || why="$why; no server log"
  [ "$(grep -q 'stub installation log' "$out" && echo yes || echo no)" = "$3" ] ||
    why="$why; installation log shown: want $3"
  [ "$(grep '^--- ' "$out" | tail -n 1)" = "--- FreeIPA server: the web login" ] ||
    why="$why; the server script's log is not last"
  for call in 'rm -f' 'network rm' 'volume rm'; do
    grep -q "^$call" "$calls" || why="$why; no '$call'"
  done
  if ! [ -s "$calls.pw" ]; then why="$why; the server got no password"
  elif grep -qFf "$calls.pw" "$out" "$calls"; then why="$why; shows the password"; fi
  if [ -z "$why" ]; then echo "ok   ${4:+VM client: }a blocked '$1' ends the run"
  else echo "FAIL ${4:+VM client: }a blocked '$1' ends the run ($why)"; sed 's/^/     /' "$out"; return 1; fi
}
# The VM client, SSSDTEST_CLIENT=vm. /dev/null stands in for /dev/kvm: a device
# that can be read and written.
vm_blocked() {
  SSSDTEST_CLIENT=vm SSSDTEST_KVM=/dev/null blocked run "client did not finish" no vm- || return
  if grep -q '^run --name .*--device /dev/null:/dev/kvm .*sssd-vm\.sh ipa 192\.0\.2\.1 1$' "$tmp/vm-run.calls"
  then echo "ok   the FreeIPA VM client gets the KVM device"
  else echo "FAIL the FreeIPA VM client gets the KVM device"; cat "$tmp/vm-run.calls"; return 1; fi
}
vm_failed() {
  local name="a failed FreeIPA VM run ends with the guest's failures" out=$tmp/failed.out rc why='' summary
  GITHUB_ACTIONS=true PATH="$tmp/bin:$PATH" STUB_BLOCKS=none STUB_GUEST_FAILS=checks STUB_CALLS=$tmp/failed.calls \
    SSSDTEST_CLIENT=vm SSSDTEST_KVM=/dev/null timeout -k 5 90 tests/container/sssd-ipa.sh "$tmp/target" >"$out" 2>&1; rc=$?
  [ "$rc" -eq 1 ] || why="exit $rc, want the client's 1"
  # The summary is all that follows its title, at the very end of the output.
  summary=$(sed -n '/^--- the VM guest.s failures$/,$p' "$out")
  grep -q '^FAIL stub check' <<<"$summary" || why="$why; no FAIL line in a summary at the end"
  { grep -q 'tuna-idbroker.service: stub unit message' <<<"$summary" && grep -q '^pam: stub warning' <<<"$summary"; } ||
    why="$why; not the broker's journal"
  { grep -q '^stub journal 8\.' <<<"$summary" && ! grep -q 'stub journal 7\.' <<<"$summary" &&
    ! grep -q 'stub gdm line' <<<"$summary"; } || why="$why; not the last 20 journal lines"
  grep -q '^type=SELINUX_ERR' <<<"$summary" || why="$why; no SELINUX_ERR line"
  { grep -q 'stub=7\.' <<<"$summary" && ! grep -q 'stub=6\.' <<<"$summary"; } || why="$why; not the last 30 denials"
  ! grep -q 'comm=other' <<<"$summary" || why="$why; shows another program's AVC"
  { grep -qF '[password]' <<<"$summary" && ! grep -q 'Aa1-' <<<"$summary"; } || why="$why; the summary shows a password"
  [ "$(grep -n '^--- FreeIPA server: the web login' "$out" | cut -d: -f1)" -lt "$(grep -n "^--- the VM guest" "$out" | cut -d: -f1)" ] 2>/dev/null ||
    why="$why; the summary is not after the server's logs"
  # On GitHub the failures are annotations too, which can be read without a login.
  grep -q '^::error title=VM guest failed checks::FAIL stub check (exit 1, 100%25 password \[password\])' "$out" ||
    why="$why; no annotation with the FAIL line"
  grep -q '^::error title=VM guest SELinux denials::avc: .*stub=34\.%0Aavc: .*stub=35\.%0A' "$out" ||
    why="$why; no annotation with the denials"
  grep -q '^::error title=VM guest broker journal::.*stub journal 25\.%0Atuna-idbroker.service: stub unit message' "$out" ||
    why="$why; no annotation with the broker's journal"
  ! grep '^::error' "$out" | grep -qE 'Aa1-|comm=other' || why="$why; an annotation shows too much"
  if [ -z "$why" ]; then echo "ok   $name"
  else echo "FAIL $name ($why)"; sed 's/^/     /' "$out"; return 1; fi
}
# Before anything is built or started.
no_kvm() {
  local out rc
  out=$(PATH="$tmp/bin:$PATH" STUB_BLOCKS=none STUB_CALLS=$tmp/refused.calls SSSDTEST_CLIENT=vm \
    SSSDTEST_KVM=$tmp/no-kvm timeout -k 5 20 tests/container/sssd-ipa.sh "$tmp/target" 2>&1); rc=$?
  if [ "$rc" -eq 2 ] && grep -q "needs KVM" <<<"$out" && [ ! -e "$tmp/refused.calls" ]
  then echo "ok   the FreeIPA VM client without KVM is refused"
  else echo "FAIL the FreeIPA VM client without KVM is refused (exit $rc)"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}
# The server script's install of sssd-passkey: a mirror that stalls must not
# fail the job at once. Only that function, with stubs for what it runs.
passkey() { # FAILED_TRIES WANT_EXIT WANT_TRIES NAME
  local out rc tries=$tmp/passkey-$1.tries
  : >"$tries"
  # shellcheck disable=SC2034,SC2329 # install_passkey, from eval, uses them
  out=$(
    eval "$(sed -n '/^install_passkey() {/,/^}/p' tests/container/sssd-ipa-server.sh)"
    DNF_LOG=$tmp/passkey-$1.log
    rpm() { return 1; }
    ls() { :; }
    systemctl() { :; }
    # 124: what `timeout` returns for a command that did not finish.
    timeout() { echo try >>"$tries"; [ "$(wc -l <"$tries")" -gt "$FAILED" ] || return 124; }
    FAILED=$1
    install_passkey 2>&1
  ); rc=$?
  if [ "$rc" -eq "$2" ] && [ "$(wc -l <"$tries")" -eq "$3" ]
  then echo "ok   $4"
  else echo "FAIL $4 (exit $rc, $(wc -l <"$tries") tries)"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}
passkey_retried() { passkey 1 0 2 "a stalled install of sssd-passkey is tried again"; }
passkey_given_up() { passkey 2 1 2 "a second stalled install of sssd-passkey ends the run"; }
passkey_retried & retried_case=$!
passkey_given_up & given_up_case=$!
vm_blocked & vm_case=$!
no_kvm & kvm_case=$!
vm_failed & failed_case=$!
blocked exec "FreeIPA server did not come up" yes & exec_case=$!
blocked run "client did not finish" no & run_case=$!
fail=0
wait "$retried_case" || fail=1
wait "$given_up_case" || fail=1
wait "$vm_case" || fail=1
wait "$kvm_case" || fail=1
wait "$failed_case" || fail=1
wait "$exec_case" || fail=1
wait "$run_case" || fail=1
exit "$fail"
