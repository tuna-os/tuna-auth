#!/usr/bin/bash
# sssd-ad.sh must end by itself, clean up and say why when a container
# blocks: the CI job's own limit would end it without any of that. Uses a stub
# engine and a stub cargo, so it needs neither podman nor a build. The same for
# the VM client (SSSDTEST_CLIENT=vm), whose script sssd-vm.sh (FreeIPA uses it too) must also fail
# without a good result line from the guest; with stubs, so without KVM. And
# console-login.py must read what a getty sends on the VM's serial port.
# shellcheck disable=SC2329 # `start` calls the functions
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
case $1 in
  "$STUB_BLOCKS") [ "${2:-}" = -d ] || exec sleep 1000 ;;
  inspect) [[ $* == *Running* ]] && echo true || echo 192.0.2.1 ;;
  logs) echo "stub DC log" ;;
  run)
    # A VM client whose checks fail, with the output of sssd-vm.sh and the guest.
    # It shows one of the run's passwords.
    if [ -n "${STUB_GUEST_FAILS:-}" ] && [ "${2:-}" != -d ]; then
      for arg; do case $arg in *:/t:ro,z) pw=$(cat "${arg%:/t:ro,z}/aduser.pw") ;; esac; done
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

blocked() { # ENGINE_COMMAND MESSAGE [PREFIX]
  local out=$tmp/${3:-}$1.out calls=$tmp/${3:-}$1.calls rc
  # To a file: a pipe would stay open for as long as a leftover process.
  PATH="$tmp/bin:$PATH" STUB_BLOCKS=$1 STUB_CALLS=$calls \
    SSSDTEST_DC_LIMIT=3 SSSDTEST_CLIENT_LIMIT=1 \
    timeout -k 5 50 tests/container/sssd-ad.sh "$tmp/target" >"$out" 2>&1; rc=$?
  # 2 is the script's own exit code; 124 is the limit above.
  if [ "$rc" -eq 2 ] && grep -q "$2" "$out" && grep -q "stub DC log" "$out" &&
    grep -q '^rm -f' "$calls" && grep -q '^network rm' "$calls"
  then echo "ok   ${3:+VM client: }a blocked '$1' ends the run"
  else echo "FAIL ${3:+VM client: }a blocked '$1' ends the run (exit $rc)"; sed 's/^/     /' "$out"; return 1; fi
}

vm_failed() {
  local name="a failed VM run ends with the guest's failures" out=$tmp/failed.out rc why='' summary
  GITHUB_ACTIONS=true PATH="$tmp/bin:$PATH" STUB_BLOCKS=none STUB_GUEST_FAILS=checks STUB_CALLS=$tmp/failed.calls \
    SSSDTEST_CLIENT=vm SSSDTEST_KVM=/dev/null timeout -k 5 50 tests/container/sssd-ad.sh "$tmp/target" >"$out" 2>&1; rc=$?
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
  [ "$(grep -n 'stub DC log' "$out" | cut -d: -f1)" -lt "$(grep -n "^--- the VM guest" "$out" | cut -d: -f1)" ] 2>/dev/null ||
    why="$why; the summary is not after the server's log"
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

# Failures that have no FAIL line: the summary still says why the run failed.
vm_died() { # HOW LINE_OF_THE_GUEST REASON_OF_SSSD_VM
  local name="a failed VM run says why without a FAIL line: $1" out=$tmp/$1.out rc why='' summary
  GITHUB_ACTIONS=true PATH="$tmp/bin:$PATH" STUB_BLOCKS=none STUB_GUEST_FAILS=$1 STUB_CALLS=$tmp/$1.calls \
    SSSDTEST_CLIENT=vm SSSDTEST_KVM=/dev/null timeout -k 5 50 tests/container/sssd-ad.sh "$tmp/target" >"$out" 2>&1; rc=$?
  [ "$rc" -eq 2 ] || why="exit $rc, want the client's 2"
  summary=$(sed -n '/^--- the VM guest.s failures$/,$p' "$out")
  grep -qF "$2" <<<"$summary" || why="$why; not the guest's last line"
  grep -qF -- "--- $3" <<<"$summary" || why="$why; not sssd-vm.sh's reason"
  grep -q '^=== guest: C1: ssh login' <<<"$summary" || why="$why; not the last phase"
  [ "$1" = panic ] || grep -q '^=== RESULT exit=2 ' <<<"$summary" || why="$why; no result line"
  ! grep -q 'Aa1-' <<<"$summary" || why="$why; the summary shows a password"
  grep '^::error title=VM guest end of the run::' "$out" | grep -F "$2" | grep -qF -- "--- $3" ||
    why="$why; no annotation with the reason"
  if [ -z "$why" ]; then echo "ok   $name"
  else echo "FAIL $name ($why)"; sed 's/^/     /' "$out"; return 1; fi
}

# Anywhere else than on GitHub they would be noise.
vm_no_annotations() {
  local name="a failed VM run has no annotations outside GitHub" out
  echo "FAIL stub check" >"$tmp/plain.log"
  out=$(. tests/container/sssd-vm-summary.sh && vm_summary "$tmp/plain.log" "$tmp")
  if grep -q '^FAIL stub check' <<<"$out" && ! grep -q '::error' <<<"$out"; then echo "ok   $name"
  else echo "FAIL $name"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}

# /dev/null stands in for /dev/kvm: a device that can be read and written.
vm_blocked() {
  SSSDTEST_CLIENT=vm SSSDTEST_KVM=/dev/null blocked run "client did not finish" vm- || return
  if grep -q '^run --name .*--device /dev/null:/dev/kvm .*sssd-vm\.sh ad 192\.0\.2\.1 1$' "$tmp/vm-run.calls"
  then echo "ok   the VM client gets the KVM device"
  else echo "FAIL the VM client gets the KVM device"; cat "$tmp/vm-run.calls"; return 1; fi
}
refused() { # NAME MESSAGE CLIENT KVM: before anything is built or started
  local out rc
  out=$(PATH="$tmp/bin:$PATH" STUB_BLOCKS=none STUB_CALLS=$tmp/refused.calls SSSDTEST_CLIENT=$3 SSSDTEST_KVM=$4 \
    timeout -k 5 20 tests/container/sssd-ad.sh "$tmp/target" 2>&1); rc=$?
  if [ "$rc" -eq 2 ] && grep -q "$2" <<<"$out" && [ ! -e "$tmp/refused.calls" ]; then echo "ok   $1"
  else echo "FAIL $1 (exit $rc)"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}

# ---- sssd-vm.sh with stubs for its tools. QEMU's writes what the guest
# would: the files are the ones named by its -serial options.
mkdir -p "$tmp/vm-bin" "$tmp/t/dist"
cp tests/container/sssd-vm.sh "$tmp/t/" || exit 1
touch "$tmp/t/"{pam_tuna.so,tuna-idbroker,lock_session,sssd-vm-guest.sh,console-login.py,gdm-keyboard.py,admin.pw,aduser.pw,ipauser.pw,ipadenied.pw,client.keytab,ca.crt}
for tool in dnf qemu-img; do printf '#!/usr/bin/bash\n' >"$tmp/vm-bin/$tool"; done
# shellcheck disable=SC2016 # for the stub to expand
printf '#!/usr/bin/bash\necho image >"${@: -2:1}"\n' >"$tmp/vm-bin/curl"
cat >"$tmp/vm-bin/qemu-system-x86_64" <<'STUB'
#!/usr/bin/bash
printf '%s\n' "$@" >"$(dirname "$0")/qemu.args"
serial=()
for arg; do case $arg in file:*) serial+=("${arg#file:}") ;; esac; done
echo "stub console" >"${serial[0]}"
[ -z "$STUB_CONSOLE" ] || echo "$STUB_CONSOLE" >>"${serial[0]}"
[ -z "$STUB_GUEST" ] || echo "$STUB_GUEST" >"${serial[1]}"
[ "$STUB_QEMU" = exits ] || exec sleep 1000
STUB
# shellcheck disable=SC2016 # for the stub to expand
printf '#!/usr/bin/bash\necho "$5 via 192.0.2.254 dev eth0 src 192.0.2.7 uid 0 \\    cache"\n' >"$tmp/vm-bin/ip"
# shellcheck disable=SC2016 # for the stub to expand
printf '#!/usr/bin/bash\n[ ! -e "${@: -1}/user-data" ] || cp "${@: -1}/user-data" "$(dirname "$0")/"\n[ ! -e "${@: -1}/console-login.py" ] || touch "$(dirname "$0")/has-driver"\n[ ! -e "${@: -1}/console-login.py" ] || ls "${@: -1}" >"$(dirname "$0")/cd-files"\n' >"$tmp/vm-bin/xorrisofs"
chmod +x "$tmp/vm-bin/"*
vm() { # NAME EXIT MESSAGE LIMIT GUEST_OUTPUT CONSOLE_OUTPUT [exits|BAD_IMAGE]
  local out rc bin=$tmp/vm-bin
  if [ "${7:-}" != BAD_IMAGE ]; then
    bin=$(mktemp -d "$tmp/bin.XXXXXX"); cp "$tmp/vm-bin/"* "$bin/"
    printf '#!/usr/bin/bash\ncat >/dev/null\n' >"$bin/sha256sum"; chmod +x "$bin/sha256sum"
  fi
  out=$(PATH="$bin:$PATH" STUB_GUEST=$5 STUB_CONSOLE=$6 STUB_QEMU=${7:-} \
    timeout -k 5 40 bash "$tmp/t/sssd-vm.sh" ad 192.0.2.1 "$4" 2>&1); rc=$?
  if [ "$rc" -eq "$2" ] && grep -q "$3" <<<"$out"; then echo "ok   VM: $1"
  else echo "FAIL VM: $1 (exit $rc, want $2 and '$3')"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}

# Samba refuses to set the password of a computer that names another address than
# the one it is seen with, so the guest must know the container's.
vm_address() {
  vm "all checks passed" 0 "RESULT exit=0" 60 "=== RESULT exit=0 passed=9 failed=0 known=1 ===" "" || return
  # Any case's file will do: they all have the same address.
  if grep -qE 'sssd-vm-guest\.sh, "ad", "192\.0\.2\.1", "-?[0-9]+", "192\.0\.2\.7"\]$' "$tmp"/bin.*/user-data
  then echo "ok   VM: the guest gets the address that the DC sees"
  else echo "FAIL VM: the guest gets the address that the DC sees"; cat "$tmp"/bin.*/user-data | tail -n 1; return 1; fi
}
# The console login needs two more ports, each other's other end: one socket,
# where one side listens. The guest knows them by their PCI slots.
vm_ports() {
  local name="VM: QEMU gets two serial ports that are wired to each other" bin=$tmp/ports-bin args sock
  mkdir "$bin" && cp "$tmp/vm-bin/"* "$bin/" || return
  printf '#!/usr/bin/bash\ncat >/dev/null\n' >"$bin/sha256sum"; chmod +x "$bin/sha256sum"
  PATH="$bin:$PATH" STUB_GUEST='' STUB_CONSOLE='' STUB_QEMU=exits \
    timeout -k 5 40 bash "$tmp/t/sssd-vm.sh" ad 192.0.2.1 60 >/dev/null 2>&1
  args=$(cat "$bin/qemu.args")
  sock=$(sed -nE 's/^socket,id=getty,path=([^,]+),server=on,wait=off$/\1/p' <<<"$args")
  if [ -n "$sock" ] && grep -qxF "socket,id=person,path=$sock" <<<"$args" &&
    grep -qxF 'pci-serial,chardev=getty,addr=0x10' <<<"$args" && grep -qxF 'pci-serial,chardev=person,addr=0x11' <<<"$args"
  then echo "ok   $name"
  else echo "FAIL $name"; printf '%s\n' "$args" | sed 's/^/     /'; return 1; fi
  if [ -e "$bin/has-driver" ]; then echo "ok   VM: the guest gets console-login.py"
  else echo "FAIL VM: the guest gets console-login.py"; return 1; fi
}

# GDM needs a display device that the guest's DRM driver can use, which Fedora
# packages apart from QEMU's core, and the script that types into the greeter.
vm_gdm() {
  local name="VM: QEMU gets a virtio display and the guest gdm-keyboard.py" bin=$tmp/gdm-bin args
  mkdir "$bin" && cp "$tmp/vm-bin/"* "$bin/" || return
  printf '#!/usr/bin/bash\ncat >/dev/null\n' >"$bin/sha256sum"; chmod +x "$bin/sha256sum"
  # shellcheck disable=SC2016 # for the stub to expand
  printf '#!/usr/bin/bash\nprintf "%%s\\n" "$@" >"$(dirname "$0")/dnf.args"\n' >"$bin/dnf"
  PATH="$bin:$PATH" STUB_GUEST='' STUB_CONSOLE='' STUB_QEMU=exits \
    timeout -k 5 40 bash "$tmp/t/sssd-vm.sh" ad 192.0.2.1 60 >/dev/null 2>&1
  args=$(cat "$bin/qemu.args")
  if grep -qxF qemu-device-display-virtio-gpu-pci "$bin/dnf.args" && grep -qxF virtio-gpu-pci <<<"$args" && grep -A1 -xF -- -vga <<<"$args" | grep -qxF none &&
    grep -qx gdm-keyboard.py "$bin/cd-files"
  then echo "ok   $name"
  else echo "FAIL $name"; { echo "$args"; cat "$bin/dnf.args"; } | sed 's/^/     /'; return 1; fi
}

# A password that GDM's greeter took as a user name must not reach the job's log
# through any of the guest's journals and log files. SSSD writes names in lower
# case for AD. Runs the guest's script up to the end of what it prints for a
# failed run, with a broker_answered that fails in place of the checks.
guest_redacts() {
  local name="the guest keeps a password typed as a user name out of its output" dir=$tmp/redact
  local guest=tests/container/sssd-vm-guest.sh pw=Aa1-0f9e8d out
  mkdir -p "$dir/bin" "$dir/t" "$dir/sssd" || return
  echo "$pw" >"$dir/t/aduser.pw"
  echo "Authenticate user=\"${pw,,}\"" >"$dir/sssd/sssd_pam.log"
  printf '#!/usr/bin/bash\necho "Authenticate user=\\"%s\\" or \\"%s\\""\n' "$pw" "${pw,,}" >"$dir/bin/journalctl"
  for tool in stty getenforce rpm ausearch; do printf '#!/usr/bin/bash\n' >"$dir/bin/$tool"; done
  chmod +x "$dir/bin/"*
  {
    sed -n '1,/^fi$/p' "$guest" |
      sed -e '/^  exec <\/dev\/null/d' -e "s|/t/|$dir/t/|g" -e "s|/var/log/sssd/|$dir/sssd/|g" \
        -e "s|^RUN=.*|RUN=$dir/run|"
    sed -n -e '/^broker_journal()/p' -e '/^broker_answered()/,/^}/p' "$guest"
    printf '%s\n' 'diruser_unknown=none cursor=none' 'in_journal() { return 1; }' 'bad() { printf "FAIL %s\n" "$@"; }' 'broker_answered GDM' 'exit 1'
  } >"$dir/guest.sh"
  out=$(PATH="$dir/bin:$PATH" timeout -k 5 30 bash "$dir/guest.sh" ad 192.0.2.1 20 192.0.2.7 2>&1)
  # All four places are there: the check's output, the two journals at the end
  # and the log file.
  if ! grep -qi "$pw" <<<"$out" && grep -q '^FAIL GDM' <<<"$out" && grep -q -- '--- GDM journal' <<<"$out" &&
    grep -q -- '--- sshd and sssd journal' <<<"$out" && grep -q -- 'sssd_pam.log' <<<"$out" &&
    grep -qF '[password]' <<<"$out"
  then echo "ok   $name"
  else echo "FAIL $name"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}

# The keys that gdm-keyboard.py presses, on the US layout, and the order of
# press and release.
keyboard_keys() {
  if python3 -B - tests/container/gdm-keyboard.py <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("keyboard", sys.argv[1])
keyboard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(keyboard)
shift, enter, a, two, dot, minus = 42, 28, 30, 3, 52, 12
for text, want in (
    ("a", [(a, 1), (a, 0)]),
    ("A@", [(shift, 1), (a, 1), (a, 0), (shift, 0), (shift, 1), (two, 1), (two, 0), (shift, 0)]),
    (".-\n", [(dot, 1), (dot, 0), (minus, 1), (minus, 0), (enter, 1), (enter, 0)]),
):
    got = list(keyboard.strokes(text))
    if got != want:
        sys.exit(f"     {text!r}: {got}, want {want}")
printable = "".join(map(chr, range(32, 127)))
if len([1 for code, down in keyboard.strokes(printable) if down and code != shift]) != len(printable):
    sys.exit("     not every printable ASCII character has a key")
PY
  then echo "ok   gdm-keyboard.py presses the right keys"
  else echo "FAIL gdm-keyboard.py presses the right keys"; return 1; fi
}

# A mirror that has not caught up yet serves metadata that fails its checksum.
# That must not fail the job when the next attempt gets through.
vm_dnf_retries() {
  local name="VM: QEMU is installed again after a mirror's failure" bin=$tmp/retry-bin
  mkdir "$bin" && cp "$tmp/vm-bin/"* "$bin/" || return
  printf '#!/usr/bin/bash\ncat >/dev/null\n' >"$bin/sha256sum"; chmod +x "$bin/sha256sum"
  # shellcheck disable=SC2016 # for the stub to expand
  printf '#!/usr/bin/bash\n[ -e "$(dirname "$0")/dnf.failed" ] || { touch "$(dirname "$0")/dnf.failed"; exit 1; }\n' >"$bin/dnf"
  PATH="$bin:$PATH" STUB_GUEST='' STUB_CONSOLE='' STUB_QEMU=exits \
    timeout -k 5 40 bash "$tmp/t/sssd-vm.sh" ipa 192.0.2.1 60 >/dev/null 2>&1
  if [ -e "$bin/qemu.args" ]; then echo "ok   $name"
  else echo "FAIL $name"; return 1; fi
}

# A FreeIPA guest needs its host's keytab and the CA, and no AD password.
vm_ipa_files() {
  local name="VM: a FreeIPA guest gets its keytab, CA and passwords" bin=$tmp/ipa-bin files
  mkdir "$bin" && cp "$tmp/vm-bin/"* "$bin/" || return
  printf '#!/usr/bin/bash\ncat >/dev/null\n' >"$bin/sha256sum"; chmod +x "$bin/sha256sum"
  PATH="$bin:$PATH" STUB_GUEST='' STUB_CONSOLE='' STUB_QEMU=exits \
    timeout -k 5 40 bash "$tmp/t/sssd-vm.sh" ipa 192.0.2.1 60 >/dev/null 2>&1
  files=$(cat "$bin/cd-files" 2>/dev/null)
  if grep -qx client.keytab <<<"$files" && grep -qx ca.crt <<<"$files" && grep -qx ipauser.pw <<<"$files" &&
    grep -qx ipadenied.pw <<<"$files" && ! grep -qx admin.pw <<<"$files" &&
    grep -qF 'fqdn: client.ipa.tunatest.lan' "$bin/user-data" && grep -qF 'sssd-vm-guest.sh, "ipa", ' "$bin/user-data"
  then echo "ok   $name"
  else echo "FAIL $name"; printf '%s\n' "$files" | sed 's/^/     /'; return 1; fi
}

# What a getty's hangup did to one of systemd's control sequences in the VM. With
# the end of the sequence gone, the prompt after it must still be seen; and a
# sequence that arrives in parts must leave no trace.
driver_reads() {
  if python3 -B - tests/container/console-login.py <<'PY'
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("driver", sys.argv[1])
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
for sent, want in (
    (b"logout\r\n\x1b]3008;end=0b8b7\r\r\nFedora\r\n\r\nclient login: ", "logout\n\nFedora\n\nclient login: "),
    (b"\x1b[!p\x1bP+q544e\x1b\\\x1b]3008;start=1\x1b\\\x1b[?2004h[bob@client ~]$ ", "[bob@client ~]$ "),
):
    for step in (1, len(sent)):
        login = object.__new__(driver.LineLogin)
        login.text = login.raw = ""
        login.master, person = os.pipe()
        for at in range(0, len(sent), step):
            os.write(person, sent[at : at + step])
            login.read(1)
        if login.text != want:
            sys.exit(f"     got {login.text!r}, held back {login.raw!r}, want {want!r}")
PY
  then echo "ok   console-login.py reads past control sequences"
  else echo "FAIL console-login.py reads past control sequences"; return 1; fi
}

# An account step's refusal on the serial line: login says so and ends, and the
# next getty asks for a user name. login's exit status is not known there.
driver_refused() {
  if python3 -B - tests/container/console-login.py <<'PY'
import importlib.util, os, sys, time
spec = importlib.util.spec_from_file_location("driver", sys.argv[1])
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
prompt = f"{os.uname().nodename.split('.')[0]} login: "


class Scripted(driver.LineLogin):
    """What the far end writes: the password prompt, then `answer`."""

    def __init__(self, answer):
        self.text = self.raw = ""
        self.status = None
        self.deadline = time.monotonic() + 2
        self.limit = 2
        self.master, self.person = os.pipe()
        self.answer = answer

    def begin(self):
        os.write(self.person, b"Password: ")

    def write(self, line):
        start = len(self.text)
        os.write(self.person, self.answer.encode())
        return start


for answer, want, ok in (
    ("\r\nPermission denied\r\n" + prompt, "refused", True),
    ("\r\nLogin incorrect\r\n" + prompt, "refused", False),
    ("\r\n" + prompt, "refused", False),
    ("\r\nLogin incorrect\r\n" + prompt, "incorrect", True),
):
    try:
        driver.attempt(Scripted(answer), "user", "password", want)
        got = True
    except driver.Failed:
        got = False
    if got != ok:
        sys.exit(f"     {answer!r} as {want}: passed={got}, want {ok}")
PY
  then echo "ok   console-login.py knows a refused account on the serial line"
  else echo "FAIL console-login.py knows a refused account on the serial line"; return 1; fi
}

# The DC script's package install: a name that does not resolve for a moment
# must not fail the job. Only that function, with stubs for what it runs.
dc_install() { # FAILED_TRIES WANT_EXIT WANT_TRIES NAME
  local out rc tries=$tmp/install-$1.tries
  : >"$tries"
  # shellcheck disable=SC2034,SC2329 # install_packages, from eval, uses them
  out=$(
    eval "$(sed -n '/^install_packages() {/,/^}/p' tests/container/sssd-ad-dc.sh)"
    DNF_LOG=$tmp/install-$1.log
    sleep() { :; }
    timeout() { echo try >>"$tries"; [ "$(wc -l <"$tries")" -gt "$FAILED" ] || return 1; }
    FAILED=$1
    install_packages 2>&1
  ); rc=$?
  if [ "$rc" -eq "$2" ] && [ "$(wc -l <"$tries")" -eq "$3" ]
  then echo "ok   $4"
  else echo "FAIL $4 (exit $rc, $(wc -l <"$tries") tries)"; printf '%s\n' "$out" | sed 's/^/     /'; return 1; fi
}

cases=()
start() { "$@" & cases+=($!); }
start dc_install 2 0 3 "a failed install of the DC packages is tried again"
start dc_install 3 1 3 "a third failed install of the DC packages ends the run"
start blocked exec "domain controller did not come up"
start blocked run "client did not finish"
start vm_blocked
start vm_failed
start vm_no_annotations
start vm_died die "cannot label the broker, password [password]" "the guest did not finish its checks"
start vm_died panic "stub last words, password [password]" "kernel panic in the guest"
start refused "the VM client without KVM is refused" "needs KVM" vm "$tmp/no-kvm"
start refused "an unknown client is refused" "SSSDTEST_CLIENT" other /dev/null
start vm_address
start vm_ports
start driver_reads
start driver_refused
start vm_ipa_files
start vm_dnf_retries
start vm_gdm
start keyboard_keys
start guest_redacts
start vm "a failed check" 1 "stub console" 60 "=== RESULT exit=1 passed=8 failed=1 known=0 ===" ""
start vm "no check ran" 2 "stub console" 60 "=== RESULT exit=0 passed=0 failed=0 known=0 ===" ""
start vm "the guest could not run its checks" 2 "stub console" 60 "=== RESULT exit=2 passed=3 failed=0 known=0 ===" ""
start vm "an incomplete result line is a time-out" 2 "no result within" 7 "=== RESULT exit=0 passed=9" ""
start vm "a panic" 2 "kernel panic" 60 "" "[ 1.0] Kernel panic - not syncing: stub"
start vm "QEMU ends without a result" 2 "ended without a result" 60 "ok   one" "" exits
start vm "an image with another checksum" 2 "checksum" 60 "" "" BAD_IMAGE
fail=0
for case in "${cases[@]}"; do wait "$case" || fail=1; done
exit "$fail"
