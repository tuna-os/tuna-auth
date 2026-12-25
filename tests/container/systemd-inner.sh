#!/usr/bin/bash
# Inside the systemd container, as root.
set -uo pipefail
pass=0 fail=0
ok()   { echo "ok   $1"; pass=$((pass+1)); }
bad()  { echo "FAIL $1"; fail=$((fail+1)); }
check() { # NAME EXPECT(0|1) INPUT ARGS...
  local name=$1 want=$2 input=$3; shift 3
  local out rc
  out=$(printf '%s\n' "$input" | timeout -k 5 60 pamtester "$@" 2>&1); rc=$?
  # A timeout is never the expected answer.
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then bad "$name (timed out)"; return; fi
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

# One owner per domain: the unit's pre-start check reads sssd.conf as root,
# which the broker's own user cannot, and refuses a domain SSSD serves too.
in_journal() { # PATTERN: within 5 s, as journald may lag behind
  for _ in $(seq 10); do
    journalctl -u tuna-idbroker --no-pager -o cat | grep "$1" >/dev/null && return
    sleep 0.5
  done
  return 1
}
sssd_serves() { # DOMAIN
  (umask 077; printf '[sssd]\ndomains = %s\n' "$1" >/etc/sssd/sssd.conf)
}
mkdir -p /etc/sssd
sssd_serves example.org
st=$(stat -c '%U %a' /etc/sssd/sssd.conf)
[ "$st" = "root 600" ] && ok "sssd.conf is root 0600" || bad "sssd.conf mode: $st"
systemctl stop tuna-idbroker.service
timeout 60 systemctl start tuna-idbroker.service 2>/dev/null; rc=$?
[ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && ok "domain also in SSSD: start refused" || bad "domain also in SSSD: start refused (exit $rc)"
in_journal 'also owned by SSSD.*example\.org' && ok "journal names the domain" || bad "journal names the domain"
# Restart=on-failure tries again until the start limit. Settled: failed twice
# in a row, further apart than RestartSec.
settled=false
for _ in $(seq 30); do
  if systemctl is-failed -q tuna-idbroker.service && sleep 1 && systemctl is-failed -q tuna-idbroker.service; then settled=true; break; fi
  sleep 0.5
done
[ "$settled" = true ] && ok "refused broker settles in failed" || bad "refused broker settles in failed"
systemctl show -p Id,ActiveState,SubState,Result tuna-idbroker.service tuna-idbroker-pam.socket | sed 's/^/     /'
check "broker refused: local user logs in" 0 "bobpw" tuna-only localbob authenticate acct_mgmt

sssd_serves ad.example.test
systemctl reset-failed tuna-idbroker.service tuna-idbroker-pam.socket
timeout 60 systemctl start tuna-idbroker-pam.socket tuna-idbroker.service
systemctl is-active -q tuna-idbroker.service && ok "other domain in SSSD: broker starts" || bad "other domain in SSSD: broker starts"
check "other domain in SSSD: stranger" 1 "x" tuna-direct trudy authenticate
in_journal 'user="trudy" -> UserUnknown' && ok "other domain in SSSD: UserUnknown" || bad "other domain in SSSD: UserUnknown"

# The security-key helper's units, built without a backend: every request is
# answered with Failed(Other). No key and no udev here.
install -D -m 0755 /t/tuna-idfido /usr/libexec/tuna-idfido
install -m 0644 /t/dist/systemd/tuna-idfido.socket '/t/dist/systemd/tuna-idfido@.service' /etc/systemd/system/
install -D -m 0644 /t/dist/sysusers.d/tuna-idfido.conf /usr/lib/sysusers.d/tuna-idfido.conf
systemd-sysusers
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/tuna-idfido.socket 'tuna-idfido@x.service' 2>/tmp/verify.log \
  && ok "helper: systemd-analyze verify" || { bad "helper: systemd-analyze verify"; sed 's/^/     /' /tmp/verify.log; }
systemctl start tuna-idfido.socket
st=$(stat -c '%U %a %F' /run/tuna-idfido/socket)
[ "$st" = "tuna-idbroker 600 socket" ] && ok "helper socket is the broker's ($st)" || bad "helper socket mode: $st"
probe() { # USER: send a probe, print the reply in hex
  timeout 30 setpriv --reuid="$1" --regid="$1" --clear-groups python3 -c '
import socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/tuna-idfido/socket")
s.sendall(bytes([0, 0, 0, 4, 1, 1, 0, 0]))
print(s.makefile("rb").read().hex())' 2>/dev/null
}
reply=$(probe tuna-idbroker)
[ "$reply" = "0000000301ff0b" ] && ok "helper answers the broker" || { bad "helper reply: $reply"; journalctl -u 'tuna-idfido@*' --no-pager | tail; }
probe nobody >/dev/null && bad "helper socket refuses others" || ok "helper socket refuses others"
sleep 1
st=$(stat -c '%U %a %F' /run/tuna-idfido-lock)
[ "$st" = "tuna-idfido 700 directory" ] && ok "lock directory outlives the helper ($st)" || bad "lock directory: $st"
score=$(systemd-analyze security 'tuna-idfido@x.service' 2>/dev/null | sed -n 's/.*Overall exposure level for .*: \([0-9.]*\).*/\1/p')
awk -v s="$score" 'BEGIN{exit !(s != "" && s+0 <= 2.0)}' && ok "helper exposure <= 2.0 ($score)" || bad "helper exposure <= 2.0 ($score)"

echo "--- broker journal"; journalctl -u tuna-idbroker --no-pager -o cat | tail -12
echo "systemd: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
