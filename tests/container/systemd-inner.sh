#!/usr/bin/bash
# Inside the systemd container, as root.
set -uo pipefail
pass=0 fail=0
ok()   { echo "ok   $1"; pass=$((pass+1)); }
bad()  { echo "FAIL $1"; fail=$((fail+1)); }
check() { # NAME EXPECT(0|1) INPUT ARGS...
  local name=$1 want=$2 input=$3; shift 3
  local out rc
  out=$(printf '%s\n' "$input" | pamtester "$@" 2>&1); rc=$?
  [ "$rc" -ne 0 ] && rc=1
  if [ "$rc" = "$want" ]; then ok "$name"; else bad "$name (exit $rc, want $want)"; echo "$out" | sed 's/^/     /'; fi
}

install -D -m 0755 /t/tuna-idbroker /usr/libexec/tuna-idbroker
install -D -m 0644 /t/pam_tuna.so /usr/lib64/security/pam_tuna.so
install -m 0644 /t/dist/systemd/tuna-idbroker.service /t/dist/systemd/tuna-idbroker-pam.socket /etc/systemd/system/
install -D -m 0644 /t/dist/sysusers.d/tuna-idbroker.conf /usr/lib/sysusers.d/tuna-idbroker.conf
mkdir -p /etc/tuna/auth.d
cat >/etc/tuna/auth.d/home.toml <<'TOML'
[[provider]]
id = "home"
kind = "oidc"
issuer = "https://mail.example.org/"
client_id = "tuna-login"
domains = ["example.org"]
allow = ["domain:example.org"]
TOML
# pam_unix cannot check passwords as root inside a rootless container
# (unix_chkpwd returns AUTHINFO_UNAVAIL even without pam_tuna), so the
# shipped stack is tested with pam_succeed_if standing in for pam_unix:
# it succeeds only for localbob, which is what reaching it proves.
sed -e 's/pam_unix.so.*/pam_succeed_if.so quiet user = localbob/' \
    /t/dist/pam.d/tuna-only.example >/etc/pam.d/tuna-only
cat >/etc/pam.d/tuna-direct <<'PAM'
auth     required pam_tuna.so
account  required pam_tuna.so
PAM
useradd -m localbob && echo "localbob:bobpw" | chpasswd && ok "local user created" || bad "local user created"

systemd-sysusers
id tuna-idbroker >/dev/null 2>&1 && ok "sysusers created tuna-idbroker" || bad "sysusers created tuna-idbroker"
systemd-analyze verify /etc/systemd/system/tuna-idbroker.service /etc/systemd/system/tuna-idbroker-pam.socket 2>/tmp/verify.log \
  && ok "systemd-analyze verify" || { bad "systemd-analyze verify"; sed 's/^/     /' /tmp/verify.log; }
/usr/libexec/tuna-idbroker --check-config >/dev/null && ok "--check-config" || bad "--check-config"

systemctl daemon-reload
systemctl start tuna-idbroker-pam.socket
st=$(stat -c '%U %a %F' /run/tuna-auth/pam.sock)
[ "$st" = "root 600 socket" ] && ok "socket is root 0600 ($st)" || bad "socket mode: $st"
systemctl is-active -q tuna-idbroker.service && bad "broker idle before first use" || ok "broker idle before first use"

check "stranger: user unknown"            1 "x"     tuna-direct mallory authenticate
systemctl is-active -q tuna-idbroker.service && ok "socket activation started the broker" || { bad "socket activation"; journalctl -u tuna-idbroker --no-pager | tail; }
u=$(ps -o user= -C tuna-idbroker | head -1)
[ "$u" = "tuna-idbroker" ] && ok "broker runs as tuna-idbroker" || bad "broker runs as: $u"
check "own user, no backend: fails"       1 "x"     tuna-direct alice@example.org authenticate
check "local user falls through to unix"  0 "bobpw" tuna-only localbob authenticate
check "local user account falls through"  0 ""      tuna-only localbob acct_mgmt
check "own user does not fall through"    1 "bobpw" tuna-only alice@example.org authenticate
check "other local user is not localbob"   1 "x"     tuna-only localcarol authenticate

# A non-root process may not talk to the broker even with a socket it can reach.
if setpriv --reuid=65534 --regid=65534 --clear-groups bash -c 'exec 3<>/dev/tcp/127.0.0.1/1' 2>/dev/null; then :; fi
if setpriv --reuid=65534 --regid=65534 --clear-groups test -w /run/tuna-auth/pam.sock; then bad "nobody can write the socket"; else ok "nobody cannot write the socket"; fi

journalctl -u tuna-idbroker --no-pager -o cat | grep -q 'user="mallory" -> UserUnknown' && ok "journal shows verdicts" || bad "journal shows verdicts"

score=$(systemd-analyze security tuna-idbroker.service 2>/dev/null | sed -n 's/.*Overall exposure level for tuna-idbroker.service: \([0-9.]*\).*/\1/p')
echo "     systemd-analyze security: $score"
awk -v s="$score" 'BEGIN{exit !(s != "" && s+0 <= 2.0)}' && ok "exposure <= 2.0 ($score)" || { bad "exposure <= 2.0 ($score)"; systemd-analyze security tuna-idbroker.service | grep -v '✓' | head -30; }

systemctl stop tuna-idbroker.service
check "broker stopped: socket restarts it" 1 "x" tuna-direct mallory authenticate
systemctl is-active -q tuna-idbroker.service && ok "restarted on demand" || bad "restarted on demand"

echo "--- broker journal"; journalctl -u tuna-idbroker --no-pager -o cat | tail -12
echo "systemd: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
