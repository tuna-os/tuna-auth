#!/usr/bin/bash
# sssd-ipa.sh must end by itself, clean up and say why when a container
# blocks, as sssd-ad-limits-test.sh checks for sssd-ad.sh; and it must keep the
# passwords out of its output and off the engine's command line. Its last lines
# must be about the step that failed: the installation's log only when the
# installation did not finish, and the server script's own log last. Uses a stub
# engine and a stub cargo, so it needs neither podman nor a build.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/target/debug/examples"
touch "$tmp/target/debug/libpam_tuna.so" "$tmp/target/debug/tuna-idbroker" "$tmp/target/debug/examples/scripted_broker"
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
# Before anything is built or started.
no_kvm() {
  local out rc
  out=$(PATH="$tmp/bin:$PATH" STUB_BLOCKS=none STUB_CALLS=$tmp/refused.calls SSSDTEST_CLIENT=vm \
    SSSDTEST_KVM=$tmp/no-kvm timeout -k 5 20 tests/container/sssd-ipa.sh "$tmp/target" 2>&1); rc=$?
  if [ "$rc" -eq 2 ] && grep -q "needs KVM" <<<"$out" && [ ! -e "$tmp/refused.calls" ]
  then echo "ok   the FreeIPA VM client without KVM is refused"
  else echo "FAIL the FreeIPA VM client without KVM is refused (exit $rc)"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}
vm_blocked & vm_case=$!
no_kvm & kvm_case=$!
blocked exec "FreeIPA server did not come up" yes & exec_case=$!
blocked run "client did not finish" no & run_case=$!
fail=0
wait "$vm_case" || fail=1
wait "$kvm_case" || fail=1
wait "$exec_case" || fail=1
wait "$run_case" || fail=1
exit "$fail"
