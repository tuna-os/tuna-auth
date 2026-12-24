#!/usr/bin/bash
# Runs inside the container started by pamtester.sh, as root.
set -uo pipefail
dnf -q -y install pamtester shadow-utils util-linux >/dev/null 2>&1 || { echo "cannot install pamtester"; exit 2; }

SOCK=/run/tuna-auth/pam.sock
mkdir -p -m 0755 /run/tuna-auth
cat >/etc/pam.d/tuna-test <<'EOF'
auth     required /t/pam_tuna.so debug
account  required /t/pam_tuna.so
EOF
# What a real stack does: try the broker, fall through to the next module
# only when the broker is unavailable, and never treat an error as success.
cat >/etc/pam.d/tuna-fallthrough <<'EOF'
auth     [success=done authinfo_unavail=ignore default=die] /t/pam_tuna.so
auth     required pam_deny.so
EOF
# The same, with pam_permit after it: shows that "broker down" really is
# PAM_AUTHINFO_UNAVAIL (falls through) and "broker broken" is not.
cat >/etc/pam.d/tuna-fallthrough-permit <<'EOF'
auth     [success=done authinfo_unavail=ignore default=die] /t/pam_tuna.so
auth     required pam_permit.so
EOF
cat >/etc/pam.d/tuna-badarg <<'EOF'
auth     required /t/pam_tuna.so sokcet=/tmp/x
EOF

# The real stack shape: broker first, then pam_unix when the broker is absent
# or does not know the user. A broken broker is fatal (default=die).
cat >/etc/pam.d/tuna-unix <<'EOF'
auth     [success=done user_unknown=ignore authinfo_unavail=ignore default=die] /t/pam_tuna.so
auth     sufficient pam_unix.so nullok
auth     required pam_deny.so
account  [success=done user_unknown=ignore authinfo_unavail=ignore default=die] /t/pam_tuna.so
account  required pam_unix.so
EOF
useradd -m bob && echo 'bob:local pw' | chpasswd || { echo "cannot create bob"; exit 2; }
# The broker's own user: the shim accepts a success only for a UID in its range.
useradd -M -l -u 2000300000 alice || { echo "cannot create alice"; exit 2; }

# For an application that is not root, which cannot read /t: a copy of the
# module it can load, alone and before pam_permit.
install -D -m 0755 /t/pam_tuna.so /usr/local/lib/tuna-nonroot/pam_tuna.so
cat >/etc/pam.d/tuna-nonroot <<'EOF'
auth     required /usr/local/lib/tuna-nonroot/pam_tuna.so
EOF
cat >/etc/pam.d/tuna-nonroot-permit <<'EOF'
auth     [success=done authinfo_unavail=ignore default=die] /usr/local/lib/tuna-nonroot/pam_tuna.so
auth     required pam_permit.so
EOF

pass=0 fail=0
RUNAS=() # prefix for pamtester
check() { # NAME EXPECT(0|1) INPUT ARGS...
  local name=$1 want=$2 input=$3; shift 3
  local out rc
  out=$(printf '%s\n' "$input" | "${RUNAS[@]}" pamtester "$@" 2>&1); rc=$?
  [ "$rc" -ne 0 ] && rc=1
  if [ "$rc" = "$want" ]; then
    echo "ok   $name"; pass=$((pass+1))
  else
    echo "FAIL $name (exit $rc, want $want)"; echo "$out" | sed 's/^/     /'; fail=$((fail+1))
  fi
}

/t/scripted_broker "$SOCK" 2>/tmp/broker.log &
BROKER=$!
for _ in $(seq 50); do [ -S "$SOCK" ] && break; sleep 0.1; done

check "right password authenticates"        0 "correct horse" tuna-test alice authenticate
check "wrong password fails"                1 "wrong"         tuna-test alice authenticate
check "unknown user fails"                  1 "correct horse" tuna-test mallory authenticate
check "broker cannot approve root"          1 "correct horse" tuna-test root authenticate
check "account ok"                          0 ""              tuna-test alice acct_mgmt
check "expired account fails"               1 ""              tuna-test locked acct_mgmt
check "auth then account in one handle"     0 "correct horse" tuna-test alice authenticate acct_mgmt
check "bad module argument fails closed"    1 "correct horse" tuna-badarg alice authenticate
check "fallthrough: broker up, right pw"    0 "correct horse" tuna-fallthrough alice authenticate
check "fallthrough: broker up, wrong pw"    1 "wrong"         tuna-fallthrough alice authenticate

check "unix: alice via broker"              0 "correct horse" tuna-unix alice authenticate
check "unix: local user via pam_unix"       0 "local pw"      tuna-unix bob authenticate
check "unix: local user wrong password"     1 "wrong"         tuna-unix bob authenticate
check "unix: broker user wrong pw, no fall" 1 "wrong"         tuna-unix alice authenticate

RUNAS=(setpriv --reuid=65534 --regid=65534 --clear-groups)
check "non-root application: no success"    1 "correct horse" tuna-nonroot alice authenticate
check "non-root application: falls through" 0 "correct horse" tuna-nonroot-permit alice authenticate
RUNAS=()

chmod 0666 "$SOCK"
check "world-accessible socket refused"     1 "correct horse" tuna-test alice authenticate
chmod 0600 "$SOCK"
chmod 0777 /run/tuna-auth
check "writable socket dir refused"         1 "correct horse" tuna-test alice authenticate
chmod 0755 /run/tuna-auth
chown 65534 "$SOCK"
check "socket not owned by root refused"    1 "correct horse" tuna-test alice authenticate
chown 0 "$SOCK"

kill "$BROKER"; wait "$BROKER" 2>/dev/null
rm -f "$SOCK"
check "broker down fails"                   1 "correct horse" tuna-test alice authenticate
check "broker down falls through to deny"   1 "correct horse" tuna-fallthrough alice authenticate
check "broker down falls through to permit" 0 "correct horse" tuna-fallthrough-permit alice authenticate
check "unix, broker down: local user ok"    0 "local pw"      tuna-unix bob authenticate acct_mgmt
check "unix, broker down: wrong password"   1 "wrong"         tuna-unix bob authenticate

# A broker that accepts and then hangs up must not be a success, and must
# not fall through either.
/t/scripted_broker "$SOCK" --hangup 2>>/tmp/broker.log &
BROKER=$!
for _ in $(seq 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
check "broker hangs up: fails closed"       1 "correct horse" tuna-test alice authenticate
check "broker hangs up: no fallthrough"     1 "correct horse" tuna-fallthrough-permit alice authenticate
check "unix, broker hangs up: no fallthrough" 1 "local pw"   tuna-unix bob authenticate
kill "$BROKER"; wait "$BROKER" 2>/dev/null

echo "--- broker log"; cat /tmp/broker.log
echo "pamtester: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
