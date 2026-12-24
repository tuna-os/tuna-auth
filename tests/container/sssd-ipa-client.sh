#!/usr/bin/bash
# Runs inside the client container started by sssd-ipa.sh, as root.
#   sssd-ipa-client.sh LIMIT
# Runs itself again with "checks" as LIMIT for the work proper, for at most
# LIMIT seconds, and prints the logs and the count whatever happened to it.
# The helpers and the PAM stack are those of sssd-ad-client.sh.
set -uo pipefail
LIMIT=$1
IPAUSER=ipauser@ipa.tunatest.lan
IPAUSER_PW=$(cat /t/ipauser.pw)
# No access rule on the server lets this one in.
IPADENIED=ipadenied@ipa.tunatest.lan
IPADENIED_PW=$(cat /t/ipadenied.pw)
# Needs a one-time code besides the password.
IPAOTP=ipaotp@ipa.tunatest.lan
IPAOTP_PW=$(cat /t/ipaotp.pw)
# Sign in at an external identity provider, mock-idp.py on the server, and have
# no password. The provider says that the second one is someone else.
IPAIDP=ipaidp@ipa.tunatest.lan
IPAIDPWRONG=ipaidpwrong@ipa.tunatest.lan
# Has a passkey in the directory and no password. No security key is here.
IPAPK=ipapk@ipa.tunatest.lan
IPAPK_PIN=135792
# Has a password too, and a certificate from FreeIPA's CA, here on a smartcard.
IPASC=ipasc@ipa.tunatest.lan
IPASC_PIN=246813

sssd_logs() {
  echo "--- sssd output"; cat /tmp/sssd.out
  echo "--- sssd_kcm output"; cat /tmp/kcm.out
  for f in /var/log/sssd/*.log; do echo "--- $f"; tail -n 150 "$f"; done
}

if [ "$LIMIT" != checks ]; then
  touch /tmp/results /tmp/broker.log /tmp/sssd.out /tmp/kcm.out
  timeout -k 10 "$LIMIT" bash "$0" checks; rc=$?
  case $rc in 124 | 137) echo "stopped after $LIMIT s, in the phase named last above" ;; esac
  pass=$(grep -c '^ok' /tmp/results) fail=$(grep -c '^FAIL' /tmp/results)
  known=$(grep -c '^KNOWN' /tmp/results)
  echo "--- scripted broker log"; cat /tmp/broker.log
  for f in /tmp/idbroker-*.log; do [ ! -e "$f" ] || { echo "--- tuna-idbroker log: $f"; cat "$f"; }; done
  [ "$rc" -eq 0 ] || sssd_logs
  if [ "$rc" -ne 0 ] && [ -e /tmp/sshd.log ]; then echo "--- sshd log"; cat /tmp/sshd.log; fi
  echo "sssd-ipa: $pass passed, $fail failed, $known known failures as expected"
  exit "$rc"
fi

phase() { echo "=== client: $1 (at ${SECONDS}s)"; }
die() { echo "$1"; exit 2; }

phase "install packages"
# sssd-idp: the Kerberos plugin for logins at an external identity provider, and
# the krb5.conf.d snippet that loads it. sssd-passkey: the same for passkeys, and
# SSSD's helper that talks to security keys. softhsm: a smartcard in software, which
# registers itself with p11-kit, where SSSD looks for cards. krb5-pkinit: the
# Kerberos plugin for logins with one. openssh-*: for C1's ssh logins.
# util-linux and python3: login and its driver, for C1's console logins.
timeout -k 10 240 dnf -y --setopt=install_weak_deps=False install sssd sssd-ipa sssd-idp sssd-passkey sssd-client \
  sssd-kcm krb5-workstation krb5-pkinit softhsm p11-kit curl pamtester tcpdump \
  openssh-server openssh-clients shadow-utils util-linux python3 >/tmp/dnf.log 2>&1 ||
  { cat /tmp/dnf.log; die "cannot install the client packages (or not within 240 s)"; }

SOCK=/run/tuna-auth/pam.sock
install -d -m 0755 /run/tuna-auth
cat >/etc/pam.d/tuna-test <<'PAM'
auth     required /t/pam_tuna.so debug
account  required /t/pam_tuna.so
PAM
# The stack of docs/test-plan-sssd.md. Keep the two the same.
cat >/etc/pam.d/tuna-sssd <<'PAM'
auth    [success=done user_unknown=ignore authinfo_unavail=ignore default=die] /t/pam_tuna.so
auth    sufficient pam_sss.so forward_pass
auth    sufficient pam_unix.so nullok
auth    required   pam_deny.so
account [success=done user_unknown=ignore authinfo_unavail=ignore default=die] /t/pam_tuna.so
account required   pam_unix.so
account sufficient pam_localuser.so
account [success=ok user_unknown=ignore default=bad] pam_sss.so
PAM
{ useradd -m bob && echo 'bob:local pw' | chpasswd; } || die "cannot create bob"
# The scripted broker's user: pam_tuna accepts a success only for a UID in the
# broker's range.
useradd -M -l -u 2000300000 alice || die "cannot create alice"

ok() { echo "ok   $1" | tee -a /tmp/results; }
bad() { # NAME WHY [OUTPUT]
  echo "FAIL $1 ($2)" | tee -a /tmp/results
  [ -z "${3:-}" ] || printf '%s\n' "$3" | sed 's/^/     /'
}
known() { echo "KNOWN $1" | tee -a /tmp/results; } # a known failure, still as expected
check() { # NAME EXPECT(0|1) INPUT ARGS...
  local name=$1 want=$2 input=$3; shift 3
  local out rc
  out=$(printf '%s\n' "$input" | timeout -k 5 30 pamtester "$@" 2>&1); rc=$?
  # A timeout is never the expected answer.
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then bad "$name" "timed out" "$out"; return; fi
  [ "$rc" -ne 0 ] && rc=1
  if [ "$rc" = "$want" ]; then ok "$name"; else bad "$name" "exit $rc, want $want" "$out"; fi
}
# Fails, and because access is denied: not a wrong password, an unknown user or
# a timeout.
denied() { # NAME INPUT ARGS...
  local name=$1 input=$2; shift 2
  local out rc
  out=$(printf '%s\n' "$input" | LC_ALL=C timeout -k 5 30 pamtester "$@" 2>&1); rc=$?
  if [ "$rc" -eq 1 ] && grep -q 'Permission denied' <<<"$out"; then ok "$name"
  else bad "$name" "exit $rc, want 1 and 'Permission denied'" "$out"; fi
}
# Looks at /proc instead of using `wait`, which has no time limit.
gone_within() { # SECONDS PID
  local end=$((SECONDS + $1))
  while [ -e "/proc/$2" ]; do [ "$SECONDS" -lt "$end" ] || return 1; sleep 0.1; done
}
stop() { # NAME PID
  local children
  kill "$2"
  gone_within 15 "$2" && return
  echo "$1 did not stop within 15 s of SIGTERM; sending SIGKILL"
  [ "$1" != sssd ] || sssd_logs
  # With its children: nothing else would stop SSSD's responders.
  children=$(grep -l "^PPid:[[:space:]]*$2\$" /proc/[0-9]*/status 2>/dev/null | cut -d/ -f3)
  # shellcheck disable=SC2086
  kill -KILL "$2" $children
  gone_within 5 "$2" || die "$1 cannot be stopped"
}
start_broker() { # ARGS...
  /t/scripted_broker "$SOCK" "$@" 2>>/tmp/broker.log &
  BROKER=$!
  for _ in $(seq 50); do [ -S "$SOCK" ] && return; sleep 0.1; done
  die "the scripted broker did not start"
}
stop_broker() { stop "the scripted broker" "$BROKER"; rm -f "$SOCK"; }
auth_d=$(mktemp -d /tmp/auth.d.XXXXXX)
provider_owns() { # DOMAIN
  cat >"$auth_d/home.toml" <<TOML
[[provider]]
id = "home"
kind = "oidc"
issuer = "https://mail.example.org/"
client_id = "tuna-login"
domains = ["$1"]
allow = ["anyone"]
TOML
}
# One log per start, so that no check is met by a line from an earlier start.
start_idbroker() { # NAME
  IDBROKER_LOG=/tmp/idbroker-$1.log
  : >"$IDBROKER_LOG"
  /t/tuna-idbroker --config-dir "$auth_d" --pam-socket "$SOCK" 2>"$IDBROKER_LOG" &
  BROKER=$!
  # Its log, not the socket: it sets the socket's mode after creating it.
  for _ in $(seq 50); do grep -q 'ready: 1 provider' "$IDBROKER_LOG" && return; sleep 0.1; done
  die "tuna-idbroker did not start"
}
stop_idbroker() { stop tuna-idbroker "$BROKER"; rm -f "$SOCK"; }
idbroker_said_unknown() { # NAME
  if grep -q "Authenticate .*user=\"$IPAUSER\" -> UserUnknown" "$IDBROKER_LOG"; then ok "$1"
  else bad "$1" "not in its log" "$(cat "$IDBROKER_LOG")"; fi
}

# shellcheck source=tests/container/sssd-ssh.sh
. /t/sssd-ssh.sh || die "no sssd-ssh.sh"
# shellcheck source=tests/container/sssd-console.sh
. /t/sssd-console.sh || die "no sssd-console.sh"

# ---- C2: "unknown user" at once and without network traffic. Before the
# enrolment and before sssd starts, so that nothing else here uses the network.
# The scripted broker's answer first; the measurement is with tuna-idbroker.
phase "C2: unknown user, no network traffic"
start_broker
out=$(printf '%s\n' "$IPAUSER_PW" | timeout -k 5 30 pamtester tuna-test "$IPAUSER" authenticate 2>&1); rc=$?
if [ "$rc" -ne 0 ] && grep -q 'User not known' <<<"$out"; then ok "C2: pam_tuna alone: ipauser is an unknown user"
else bad "C2: pam_tuna alone: ipauser is an unknown user" "exit $rc" "$out"; fi
if grep -A1 "Authenticate user=$IPAUSER " /tmp/broker.log | grep -q 'verdict UserUnknown'
then ok "C2: the broker answered UserUnknown"
else bad "C2: the broker answered UserUnknown" "not in its log" "$(cat /tmp/broker.log)"; fi
stop_broker

# From /etc/hosts, and before the capture starts.
IPA_IP=$(timeout -k 5 15 getent ahostsv4 ipa.ipa.tunatest.lan | head -n 1 | cut -d' ' -f1)
[ -n "$IPA_IP" ] || die "no IPv4 address for the FreeIPA server"
provider_owns example.org
start_idbroker c2
# A copy, because Ubuntu's AppArmor profile for /usr/bin/tcpdump also applies
# to that path in a container. It takes signals from unconfined processes only,
# which those of a rootless podman container (label "crun") are not: tcpdump
# could then not be stopped.
cp "$(command -v tcpdump)" /usr/local/bin/c2-capture
# Outgoing packets only: an answer needs a question, and others may broadcast.
# ARP, IGMP and ICMPv6 (multicast reports sit behind a hop-by-hop header,
# "ip6 proto 0") are the kernel looking after its neighbours and groups.
c2-capture -Z root --immediate-mode -U -n -i any -Q out -w /tmp/c2.pcap \
  'not arp and not igmp and not icmp6 and not ip6 proto 0' 2>/tmp/tcpdump.log &
TCPDUMP=$!
for _ in $(seq 50); do grep -q 'listening on' /tmp/tcpdump.log && break; sleep 0.1; done
grep -q 'listening on' /tmp/tcpdump.log || { cat /tmp/tcpdump.log; die "tcpdump did not start"; }

start=$(date +%s%N)
out=$(printf '%s\n' "$IPAUSER_PW" | timeout -k 5 30 pamtester tuna-test "$IPAUSER" authenticate 2>&1); rc=$?
ms=$(( ($(date +%s%N) - start) / 1000000 ))
sleep 1
# A packet of our own, to prove that the capture sees traffic at all.
echo control >"/dev/udp/$IPA_IP/9"
sleep 1
stop tcpdump "$TCPDUMP"
control=$(c2-capture -nr /tmp/c2.pcap "udp dst port 9 and dst host $IPA_IP" 2>/dev/null)
packets=$(c2-capture -nr /tmp/c2.pcap "not (udp dst port 9 and dst host $IPA_IP)" 2>/dev/null)

if [ "$rc" -ne 0 ] && grep -q 'User not known' <<<"$out"; then ok "C2: tuna-idbroker: ipauser is an unknown user"
else bad "C2: tuna-idbroker: ipauser is an unknown user" "exit $rc" "$out"; fi
idbroker_said_unknown "C2: tuna-idbroker answered UserUnknown"
if [ "$ms" -lt 2000 ]; then ok "C2: tuna-idbroker: answered in $ms ms (bound 2000 ms)"
else bad "C2: tuna-idbroker: answered at once" "$ms ms, bound 2000 ms"; fi
if [ -z "$control" ]; then bad "C2: tuna-idbroker: no network traffic" "the capture missed the control packet" "$(cat /tmp/tcpdump.log)"
elif [ -n "$packets" ]; then bad "C2: tuna-idbroker: no network traffic" "packets sent during the call" "$packets"
else ok "C2: tuna-idbroker: no network traffic"; fi
stop_idbroker
start_broker

# ---- What ipa-client-install would write. It expects systemd and D-Bus.
phase "enroll the client and start SSSD"
install -D -m 0644 /t/ca.crt /etc/ipa/ca.crt || die "no CA certificate"
install -m 0600 /t/client.keytab /etc/krb5.keytab || die "no keytab"
# No DNS records for the realm, and no reverse lookups: the server's name is in
# /etc/hosts only.
cat >/etc/krb5.conf <<'CONF'
includedir /etc/krb5.conf.d/

[libdefaults]
    default_realm = IPA.TUNATEST.LAN
    dns_lookup_realm = false
    dns_lookup_kdc = false
    dns_canonicalize_hostname = false
    rdns = false

[realms]
    IPA.TUNATEST.LAN = {
        kdc = ipa.ipa.tunatest.lan:88
        admin_server = ipa.ipa.tunatest.lan:749
    }

[domain_realm]
    .ipa.tunatest.lan = IPA.TUNATEST.LAN
    ipa.tunatest.lan = IPA.TUNATEST.LAN
CONF
timeout -k 5 30 kinit -k -c FILE:/tmp/host.ccache host/client.ipa.tunatest.lan ||
  die "the host keytab does not work"
# - access: FreeIPA's own rules (HBAC). sssd-ipa-server.sh has turned the default
#   allow_all off and added one that lets ipauser in here, and nobody else.
# - selinux_provider: a container has no SELinux policy to write a login to.
# - ccache: a file, so that a problem with KCM shows in the C6 phase only,
#   which switches to it.
# - cache_credentials off: every login below is checked by the server.
cat >/etc/sssd/sssd.conf <<'CONF'
[sssd]
services = nss, pam
domains = ipa.tunatest.lan

[domain/ipa.tunatest.lan]
debug_level = 6
id_provider = ipa
access_provider = ipa
selinux_provider = none
ipa_server = ipa.ipa.tunatest.lan
ipa_hostname = client.ipa.tunatest.lan
use_fully_qualified_names = true
cache_credentials = false
dyndns_update = false
krb5_ccname_template = FILE:/tmp/krb5cc_%U
fallback_homedir = /home/%u
CONF
chown root:sssd /etc/sssd/sssd.conf && chmod 0640 /etc/sssd/sssd.conf
sed -i -E '/^(passwd|group):/s/files/files sss/' /etc/nsswitch.conf
# What sssd.service and its tmpfiles.d entry do.
install -d -o sssd -g sssd -m 0775 /run/sssd
# SSSD's client library waits up to 5 minutes for an answer.
lookup() { timeout -k 5 15 "$@"; }
start_sssd() {
  # As root, sssd.service wants the sssd group: SSSD's directories belong to it.
  setpriv --groups sssd /usr/sbin/sssd -i --logger=files >>/tmp/sssd.out 2>&1 &
  SSSD=$!
  local end=$((SECONDS + 90))
  while [ "$SECONDS" -lt "$end" ]; do
    lookup getent passwd "$IPAUSER" >/dev/null && return
    [ -e "/proc/$SSSD" ] || die "sssd exited"
    sleep 1
  done
  die "SSSD does not resolve $IPAUSER"
}
# Drops the caches: with them, start_sssd would take an answer from before the
# restart for a sign that the server is reachable again.
stop_sssd() { stop sssd "$SSSD"; rm -f /var/lib/sss/db/*.ldb /var/lib/sss/mc/*; }
start_sssd

resolves() { # NAME USER: getent and id both find USER, with the same UID
  local entry uid
  entry=$(lookup getent passwd "$2"); uid=$(lookup id -u "$2" 2>&1)
  if [ -n "$entry" ] && [ "$(cut -d: -f1,3 <<<"$entry")" = "$2:$uid" ]; then ok "$1"
  else bad "$1" "getent and id disagree" "getent: $entry"$'\n'"id: $uid"; fi
}

# ---- C1: directory logins through the shared stack.
phase "C1, C8, C4: broker up"
check "C1: ipauser, right password, then account" 0 "$IPAUSER_PW"   tuna-sssd "$IPAUSER" authenticate acct_mgmt
check "C1: ipauser, wrong password"               1 "wrong"         tuna-sssd "$IPAUSER" authenticate
check "C1: alice through the broker"              0 "correct horse" tuna-sssd alice authenticate acct_mgmt
check "C1: alice, wrong password"                 1 "wrong"         tuna-sssd alice authenticate
check "C1: local user through pam_unix"           0 "local pw"      tuna-sssd bob authenticate acct_mgmt
check "C1: local user, wrong password"            1 "wrong"         tuna-sssd bob authenticate
# Refused by FreeIPA's rules, in the account step. ipauser above is the control:
# the same client and service, and a rule that matches.
resolves "C1: ipadenied resolves" "$IPADENIED"
check  "C1: ipadenied: password is right"         0 "$IPADENIED_PW" tuna-sssd "$IPADENIED" authenticate
denied "C1: ipadenied: account refused by HBAC"     ""              tuna-sssd "$IPADENIED" acct_mgmt
denied "C1: ipadenied: login refused by HBAC"       "$IPADENIED_PW" tuna-sssd "$IPADENIED" authenticate acct_mgmt

# ---- C8 and C4, the SSSD half: the scripted broker has no user database.
resolves "C8: ipauser resolves, broker up" "$IPAUSER"
users=$(lookup getent passwd; lookup getent passwd "$IPAUSER")
for field in 1:names 3:UIDs; do
  dup=$(cut -d: -f"${field%%:*}" <<<"$users" | sort | uniq -d)
  if ! grep -q '^root:' <<<"$users" || ! grep -q "^$IPAUSER:" <<<"$users"
  then bad "C4: no duplicate ${field#*:}" "root or ipauser is not in the list" "$users"
  elif [ -z "$dup" ]; then ok "C4: no duplicate ${field#*:}"
  else bad "C4: no duplicate ${field#*:}" "duplicates" "$dup"; fi
done

# ---- C3: a stopped broker does not block directory logins.
phase "C3: broker down, then broken"
stop_broker
check "C3: broker down: ipauser logs in"          0 "$IPAUSER_PW"   tuna-sssd "$IPAUSER" authenticate acct_mgmt
check "C3: broker down: ipauser, wrong password"  1 "wrong"         tuna-sssd "$IPAUSER" authenticate
check "C3: broker down: alice fails"              1 "correct horse" tuna-sssd alice authenticate
denied "C3: broker down: ipadenied still refused by HBAC" "" tuna-sssd "$IPADENIED" acct_mgmt
resolves "C8: ipauser resolves, broker down" "$IPAUSER"
# A broken one is fatal, also for directory users.
start_broker --hangup
check "C3: broker hangs up: ipauser fails closed" 1 "$IPAUSER_PW"   tuna-sssd "$IPAUSER" authenticate
stop_broker

# ---- The real broker beside SSSD: C5's check against the sssd.conf in use,
# then C1 and C3 again. It has no sign-in backend yet, so no user of its own.
phase "tuna-idbroker: C5, C1, C3"
check_config() { timeout -k 5 30 /t/tuna-idbroker --check-config --config-dir "$auth_d" --sssd-dir /etc/sssd 2>&1; }

provider_owns ipa.tunatest.lan
out=$(check_config); rc=$?
if [ "$rc" -eq 1 ] && grep -q 'also owned by SSSD.*ipa\.tunatest\.lan' <<<"$out"
then ok "C5: a provider domain that SSSD serves is refused and named"
else bad "C5: a provider domain that SSSD serves is refused and named" "exit $rc" "$out"; fi
provider_owns example.org
out=$(check_config); rc=$?
if [ "$rc" -eq 0 ]; then ok "C5: another provider domain is accepted"
else bad "C5: another provider domain is accepted" "exit $rc" "$out"; fi

start_idbroker c1
check "C1: tuna-idbroker: ipauser logs in"          0 "$IPAUSER_PW" tuna-sssd "$IPAUSER" authenticate acct_mgmt
check "C1: tuna-idbroker: ipauser, wrong password"  1 "wrong"       tuna-sssd "$IPAUSER" authenticate
idbroker_said_unknown "C1: tuna-idbroker answered UserUnknown for ipauser"
stop_idbroker

# ---- C1 with a real login instead of pamtester: see sssd-ssh.sh.
phase "C1: ssh login"
start_idbroker c1-ssh
start_sshd
ssh_logins "$IPAUSER" "$IPAUSER_PW"
ssh_account_refused "C1: ssh: ipadenied: login refused by HBAC" "$IPADENIED" "$IPADENIED_PW"
idbroker_said_unknown "C1: ssh: tuna-idbroker answered UserUnknown for ipauser"
stop_sshd
stop_idbroker

# ---- The same at a terminal: see sssd-console.sh.
phase "C1: console login"
start_idbroker c1-console
write_login_pam
console_logins "$IPAUSER" "$IPAUSER_PW"
console "C1: console: ipadenied: login refused by HBAC" "$IPADENIED" "$IPADENIED_PW" refused
idbroker_said_unknown "C1: console: tuna-idbroker answered UserUnknown for ipauser"
stop_idbroker

# "Broken" here is a broker that does not listen. One that accepts and then
# hangs up fails closed by design, see the --hangup check above.
phase "tuna-idbroker: C3"
check "C3: tuna-idbroker stopped: ipauser logs in"          0 "$IPAUSER_PW" tuna-sssd "$IPAUSER" authenticate acct_mgmt
check "C3: tuna-idbroker stopped: ipauser, wrong password"  1 "wrong"       tuna-sssd "$IPAUSER" authenticate
denied "C3: tuna-idbroker stopped: ipadenied still refused by HBAC" ""      tuna-sssd "$IPADENIED" acct_mgmt

start_idbroker c3-crash
kill -KILL "$BROKER"
gone_within 5 "$BROKER" || die "tuna-idbroker cannot be killed"
if [ -S "$SOCK" ]; then ok "C3: tuna-idbroker crashed: its socket is left behind"
else bad "C3: tuna-idbroker crashed: its socket is left behind" "no socket at $SOCK"; fi
check "C3: tuna-idbroker crashed: ipauser logs in"          0 "$IPAUSER_PW" tuna-sssd "$IPAUSER" authenticate acct_mgmt
check "C3: tuna-idbroker crashed: ipauser, wrong password"  1 "wrong"       tuna-sssd "$IPAUSER" authenticate
rm -f "$SOCK"

# Nothing after this needs a valid configuration.
echo 'not a configuration' >"$auth_d/home.toml"
timeout -k 5 10 /t/tuna-idbroker --config-dir "$auth_d" --pam-socket "$SOCK" 2>/tmp/idbroker-c3-invalid.log; rc=$?
# 1 is its own exit code for an error; 124 would mean that it kept running.
if [ "$rc" -eq 1 ] && [ ! -e "$SOCK" ]; then ok "C3: tuna-idbroker does not start with an invalid configuration"
else bad "C3: tuna-idbroker does not start with an invalid configuration" "exit $rc, want 1 and no socket" "$(ls -l /run/tuna-auth)"; fi
check "C3: tuna-idbroker cannot start: ipauser logs in"     0 "$IPAUSER_PW" tuna-sssd "$IPAUSER" authenticate acct_mgmt
rm -f "$SOCK"
stop_sssd

# ---- C6: pam_sss puts the ticket into KCM, and it opens FreeIPA's own
# Kerberos sign-in page, which takes nothing else.
phase "C6: Kerberos SSO through KCM and SPNEGO"
KCM_SOCK=/run/.heim_org.h5l.kcm-socket
# What sssd-kcm.socket and sssd-kcm.service do: the socket is root's, open to
# everyone, and the first client starts the responder as the sssd user.
start_kcm() {
  systemd-socket-activate -l "$KCM_SOCK" \
    setpriv --reuid sssd --regid sssd --init-groups --bounding-set -all,+dac_read_search,+setgid,+setuid \
    /usr/libexec/sssd/sssd_kcm --logger=files >>/tmp/kcm.out 2>&1 &
  KCM=$!
  for _ in $(seq 50); do [ -S "$KCM_SOCK" ] && break; sleep 0.1; done
  [ -S "$KCM_SOCK" ] || die "the KCM socket did not appear"
  chmod 0666 "$KCM_SOCK"
}
# First in the directory, because the first value counts.
cat >/etc/krb5.conf.d/00-c6 <<'CONF'
[libdefaults]
    default_ccache_name = KCM:
CONF
sed -i 's/^krb5_ccname_template = .*/krb5_ccname_template = KCM:/' /etc/sssd/sssd.conf
printf '\n[kcm]\ndebug_level = 6\n' >>/etc/sssd/sssd.conf
start_kcm
start_sssd
start_broker

ipauser_uid=$(lookup id -u "$IPAUSER") || die "no UID for $IPAUSER"
ipauser_gid=$(lookup id -g "$IPAUSER") || die "no GID for $IPAUSER"
# KCM tells users apart by the UID of the process. No input: nothing here may
# wait for a password.
as_ipauser() {
  timeout -k 5 30 setpriv --reuid "$ipauser_uid" --regid "$ipauser_gid" --clear-groups \
    env -i PATH="$PATH" LC_ALL=C "$@" </dev/null 2>&1
}
# FreeIPA refuses a request without its own address as the referer. curl keeps
# no cookies, so the session of one request cannot let the next one in.
page() { # NAME STATUS
  local got
  got=$(as_ipauser curl --negotiate -u : -sS --max-time 20 -o /dev/null -w '%{http_code}' \
    --cacert /etc/ipa/ca.crt -e https://ipa.ipa.tunatest.lan/ipa \
    https://ipa.ipa.tunatest.lan/ipa/session/login_kerberos)
  if [ "$got" = "$2" ]; then ok "$1"; else bad "$1" "want $2" "$got"; fi
}
no_ticket() { # NAME: KCM answers, and has nothing for ipauser
  local out rc
  out=$(as_ipauser klist); rc=$?
  if [ "$rc" -eq 1 ] && grep -q "Credentials cache 'KCM:.*' not found" <<<"$out"; then ok "$1"
  else bad "$1" "exit $rc" "$out"; fi
}

no_ticket "C6: before the login: ipauser has no ticket"
page "C6: before the login: the page answers 401" 401

check "C6: ipauser logs in" 0 "$IPAUSER_PW" tuna-sssd "$IPAUSER" authenticate
tickets=$(as_ipauser klist)
if grep -q '^Ticket cache: KCM:' <<<"$tickets" && grep -q ' krbtgt/IPA\.TUNATEST\.LAN@' <<<"$tickets"
then ok "C6: the login put a TGT into KCM"
else bad "C6: the login put a TGT into KCM" "not in klist" "$tickets"; fi
page "C6: the page answers 200 without a password" 200
before=$(as_ipauser klist -A)
if grep -q ' HTTP/ipa\.ipa\.tunatest\.lan@' <<<"$before"; then ok "C6: klist lists the page's service ticket"
else bad "C6: klist lists the page's service ticket" "not in klist" "$before"; fi

check "C6: alice logs in through the broker" 0 "correct horse" tuna-sssd alice authenticate acct_mgmt
after=$(as_ipauser klist -A)
if grep -q ' krbtgt/' <<<"$before" && [ "$before" = "$after" ]; then ok "C6: alice's login leaves ipauser's KCM cache alone"
else bad "C6: alice's login leaves ipauser's KCM cache alone" "no TGT before, or changed" "$before"$'\n'"--- after"$'\n'"$after"; fi

out=$(as_ipauser kdestroy); rc=$?
if [ "$rc" -eq 0 ]; then ok "C6: kdestroy"; else bad "C6: kdestroy" "exit $rc" "$out"; fi
no_ticket "C6: after kdestroy: ipauser has no ticket"
page "C6: after kdestroy: the page answers 401" 401
stop_broker
stop_sssd
stop sssd_kcm "$KCM"

# ---- C7: the JSON that pam_sss sends to GDM, answered as gnome-shell does, and
# compared with the golden file. For a password login that is the one for AD:
# SSSD builds the same text for both.
phase "C7: GDM's JSON protocol, FreeIPA"
# The SSSD bug that keeps C7 from passing: for a user who has only a password
# SSSD fails to build the JSON, and pam_sss asks with a plain prompt. While this
# is set, exactly that is expected. Once SSSD sends JSON the run fails: then
# make this empty, and the checks proper count.
C7_BLOCKED_BY=https://github.com/SSSD/sssd/pull/9824
# The service GDM uses. No pam_unix: it would ask for a password itself.
cat >/etc/pam.d/gdm-switchable-auth <<'PAM'
auth    [success=done user_unknown=ignore authinfo_unavail=ignore default=die] /t/pam_tuna.so
auth    sufficient pam_sss.so forward_pass
auth    required   pam_deny.so
account [success=done user_unknown=ignore authinfo_unavail=ignore default=die] /t/pam_tuna.so
account [success=ok user_unknown=ignore default=bad] pam_sss.so
PAM
rm /etc/krb5.conf.d/00-c6
sed -i 's/^krb5_ccname_template = .*/krb5_ccname_template = FILE:\/tmp\/krb5cc_%U/' /etc/sssd/sssd.conf
# SSSD logs the reply, with the password in it, at level 6. A low debug_level is
# not enough: after an error the debug backtrace, on by default, writes the
# messages of higher levels too.
printf '\n[pam]\npam_json_services = gdm-switchable-auth\ndebug_level = 2\ndebug_backtrace_enabled = false\n' >>/etc/sssd/sssd.conf
start_sssd
start_broker

json_login() { # USER PASSWORD_OR_PIN REQUEST_FILE [eidp|smartcard|passkey]: sets out and rc
  out=$(printf '%s\n' "$2" | timeout -k 5 30 /t/gdm-json-client gdm-switchable-auth "$1" "$3" "${@:4}" 2>&1); rc=$?
}
# Byte for byte, except for one final newline. The x keeps $() from dropping
# the others.
text() { local t; t=$(cat "$1" && printf x); t=${t%x}; printf '%sx' "${t%$'\n'}"; }
equals_golden() { # REQUEST_FILE GOLDEN: GOLDEN is a name in /t
  local golden request
  golden=$(text "/t/$2") request=$(text "$1")
  if [ "$golden" != x ] && [ "$request" = "$golden" ]; then ok "C7: the request equals $2"
  else
    bad "C7: the request equals $2" "it differs" \
      "golden: ${golden%x}"$'\n'"SSSD:   ${request%x}"$'\n'"$(rpm -q sssd)"
  fi
}
json_login "$IPAUSER" "$IPAUSER_PW" /tmp/c7-right.json; right_rc=$rc right_out=$out
json_login "$IPAUSER" "wrong"       /tmp/c7-wrong.json; wrong_rc=$rc wrong_out=$out

no_json() { # NAME RC OUTPUT: the known failure, and nothing else
  if [ "$2" -eq 2 ] && grep -q '^prompt: Password: *$' <<<"$3" &&
    grep -q 'a prompt outside the JSON protocol' <<<"$3"
  then known "$1"
  else bad "$1" "not the known failure: exit $2" "$3"; fi
}
# A request means that the bug is gone. The checks proper then run even while
# C7_BLOCKED_BY is set, so that this run also shows how SSSD's JSON compares.
proper=true
if [ -n "$C7_BLOCKED_BY" ]; then
  if [ -e /tmp/c7-right.json ] || [ -e /tmp/c7-wrong.json ]; then
    bad "C7: still blocked by $C7_BLOCKED_BY" "SSSD sends JSON now: empty C7_BLOCKED_BY in sssd-ipa-client.sh and update the docs"
  else proper=false; fi
fi
if [ "$proper" = false ]; then
  echo "C7 is not proven: blocked by $C7_BLOCKED_BY, $(rpm -q sssd)"
  no_json "C7: right password: a plain prompt, no JSON" "$right_rc" "$right_out"
  no_json "C7: wrong password: a plain prompt, no JSON" "$wrong_rc" "$wrong_out"
  # pam_sss also asks plainly when it cannot reach SSSD at all.
  if grep -q 'Failed to initialize authentication data' /var/log/sssd/sssd_pam.log &&
    grep -q 'failed to generate JSON message' /var/log/sssd/sssd_pam.log
  then known "C7: SSSD failed to generate the JSON"
  else bad "C7: SSSD failed to generate the JSON" "not in sssd_pam.log"; fi
  # What a greeter has to rely on until then.
  check "C7: ipauser logs in through the plain prompt"    0 "$IPAUSER_PW" gdm-switchable-auth "$IPAUSER" authenticate
  check "C7: plain prompt, wrong password"                1 "wrong"       gdm-switchable-auth "$IPAUSER" authenticate
else
  # The client's 1 is "refused after a JSON conversation"; anything else that
  # went wrong, a time-out too, has another status.
  if [ "$right_rc" -eq 0 ]; then ok "C7: ipauser logs in through the JSON protocol"
  else bad "C7: ipauser logs in through the JSON protocol" "exit $right_rc, want 0" "$right_out"; fi
  if [ "$wrong_rc" -eq 1 ]; then ok "C7: ipauser, wrong password"
  else bad "C7: ipauser, wrong password" "exit $wrong_rc, want 1" "$wrong_out"; fi
  if [ -s /tmp/c7-wrong.json ]; then ok "C7: wrong password: the JSON request was received"
  else bad "C7: wrong password: the JSON request was received" "no request"; fi
  equals_golden /tmp/c7-right.json sssd_ad_password.json
fi

# A user who needs a password plus a one-time code, with the right password and
# no code. sssd.conf(5) does not support 2FA with this protocol, so only the
# refusal is checked; what the user sees is printed, not judged.
resolves "C7: ipaotp resolves" "$IPAOTP"
refused() { # NAME RC OUTPUT: ran to its end and did not sign in
  case $2 in
    124 | 137) bad "$1" "timed out" "$3" ;;
    125 | 126 | 127) bad "$1" "did not run: exit $2" "$3" ;;
    # gdm-json-client's status is 2 after a plain prompt, whatever PAM said.
    *) if [ "$2" -eq 0 ] || grep -q '^pam_authenticate: Success' <<<"$3"; then bad "$1" "signed in" "$3"
       else ok "$1"; fi ;;
  esac
}
show_json_login() { # RC OUTPUT REQUEST_FILE
  echo "gdm-json-client, exit $1:"; printf '%s\n' "$2" | sed 's/^/     /'
  if [ -e "$3" ]; then echo "JSON request:"; sed 's/^/     /' "$3"; echo
  else echo "JSON request: none"; fi
}
json_login "$IPAOTP" "$IPAOTP_PW" /tmp/c7-otp.json; otp_json_rc=$rc otp_json_out=$out
# The empty line answers a prompt for the code, if there is one.
otp_plain_out=$(printf '%s\n\n' "$IPAOTP_PW" | timeout -k 5 30 pamtester gdm-switchable-auth "$IPAOTP" authenticate 2>&1)
otp_plain_rc=$?
echo "--- C7: recorded for ipaotp (password plus OTP), $(rpm -q sssd)"
show_json_login "$otp_json_rc" "$otp_json_out" /tmp/c7-otp.json
# 134 is an abort: pam_sss does that to pamtester when SSSD sends JSON.
echo "pamtester, exit $otp_plain_rc:"; printf '%s\n' "$otp_plain_out" | sed 's/^/     /'
echo "--- end of the record for ipaotp"
refused "C7: ipaotp, password without a code: not signed in (gdm-json-client)" "$otp_json_rc" "$otp_json_out"
refused "C7: ipaotp, password without a code: not signed in (pamtester)" "$otp_plain_rc" "$otp_plain_out"

# The web login. The mock approves without a person, so the reply can say at once
# that the user is done. The SSSD bug above does not matter here: it is about
# users for whom SSSD has no web login to offer.
resolves "C7: ipaidp resolves" "$IPAIDP"
resolves "C7: ipaidpwrong resolves" "$IPAIDPWRONG"
json_login "$IPAIDP"      "" /tmp/c7-idp.json      eidp; idp_rc=$rc idp_out=$out
json_login "$IPAIDPWRONG" "" /tmp/c7-idpwrong.json eidp; idpwrong_rc=$rc idpwrong_out=$out
echo "--- C7: recorded for ipaidp (external IdP), $(rpm -q sssd)"
show_json_login "$idp_rc" "$idp_out" /tmp/c7-idp.json
echo "--- C7: recorded for ipaidpwrong (external IdP, wrong identity)"
show_json_login "$idpwrong_rc" "$idpwrong_out" /tmp/c7-idpwrong.json
echo "--- end of the record for ipaidp and ipaidpwrong"
offers_eidp() { # NAME REQUEST_FILE
  if [ ! -s "$2" ]; then bad "$1" "no request"
  elif grep -q '"eidp": *{' "$2"; then ok "$1"
  else bad "$1" "no eidp in it" "$(cat "$2")"; fi
}
offers_eidp "C7: ipaidp: the JSON request offers the web login" /tmp/c7-idp.json
[ ! -s /tmp/c7-idp.json ] || equals_golden /tmp/c7-idp.json sssd_ipa_eidp.json
if [ "$idp_rc" -eq 0 ]; then ok "C7: ipaidp logs in through the web login"
else bad "C7: ipaidp logs in through the web login" "exit $idp_rc, want 0" "$idp_out"; fi
offers_eidp "C7: ipaidpwrong: the JSON request offers the web login" /tmp/c7-idpwrong.json
# 1 is a refusal by PAM; a time-out has another status.
if [ "$idpwrong_rc" -eq 1 ]; then ok "C7: ipaidpwrong, someone else at the provider: refused"
else bad "C7: ipaidpwrong, someone else at the provider: refused" "exit $idpwrong_rc, want 1" "$idpwrong_out"; fi
stop_broker
stop_sssd

# What SSSD asks a user with a passkey. The KDC offers it, with a challenge, for
# the mapping in the directory alone; only the login needs the security key, and
# there is none. passkey_child looks for one for about 14 s, less than its own
# limit (passkey_child_timeout, 15 s) and json_login's.
phase "C7: passkey request"
# For this phase only. No local_auth_policy: the offer must come from the KDC.
sed -i 's/^\[pam\]$/&\npam_passkey_auth = True/' /etc/sssd/sssd.conf
start_sssd
start_broker

resolves "C7: ipapk resolves" "$IPAPK"
json_login "$IPAPK" "$IPAPK_PIN" /tmp/c7-pk.json passkey; pk_rc=$rc pk_out=$out
echo "--- C7: recorded for ipapk (passkey, no security key), $(rpm -q sssd)"
show_json_login "$pk_rc" "$pk_out" /tmp/c7-pk.json
echo "--- end of the record for ipapk"
pk_failed=false
if [ -s /tmp/c7-pk.json ] && grep -q '"passkey": *{.*"kerberos": *true' /tmp/c7-pk.json
then ok "C7: ipapk: the JSON request offers the passkey, with Kerberos"
else bad "C7: ipapk: the JSON request offers the passkey, with Kerberos" "not in it"; pk_failed=true; fi
# FreeIPA makes a new challenge for each request: 32 random bytes in base64. So
# only its form is checked, and only a good one is replaced by the golden file's
# before the comparison, which is byte for byte as for the others.
challenge() { sed -nE 's/.*"cryptoChallenge": "([^"]*)".*/\1/p' "$1"; }
pk_challenge=$(challenge /tmp/c7-pk.json 2>/dev/null)
if [[ $pk_challenge =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; then
  ok "C7: ipapk: the challenge is the base64 of 32 bytes"
  sed "s|\"cryptoChallenge\": \"$pk_challenge\"|\"cryptoChallenge\": \"$(challenge /t/sssd_ipa_passkey.json)\"|" \
    /tmp/c7-pk.json >/tmp/c7-pk-fixed.json
  equals_golden /tmp/c7-pk-fixed.json sssd_ipa_passkey.json
else bad "C7: ipapk: the challenge is the base64 of 32 bytes" "it is '$pk_challenge'"; pk_failed=true; fi
# 1 is a refusal by PAM after a JSON conversation; a time-out has another status.
if [ "$pk_rc" -eq 1 ]; then ok "C7: ipapk, no security key: refused"
else bad "C7: ipapk, no security key: refused" "exit $pk_rc, want 1" "$pk_out"; pk_failed=true; fi
# Which side failed? The KDC offered the passkey if pre-authentication type 153
# is in this trace. It must be asked through FAST, as SSSD does.
if [ "$pk_failed" = true ]; then
  echo "--- kinit as ipapk: does the KDC offer the passkey?"
  KRB5_TRACE=/dev/stdout timeout -k 5 20 kinit -T FILE:/tmp/host.ccache -c FILE:/tmp/pk.ccache ipapk </dev/null 2>&1
fi
stop_broker
stop_sssd
sed -i '/^pam_passkey_auth = /d' /etc/sssd/sssd.conf

# The smartcard login. Last, and with SSSD started again for it: a card is there
# for every user, so nothing above may see it.
phase "C7: smartcard"
# - A directory of its own that every process may use: the package's belongs to
#   another user, and SSSD's helpers run without the capabilities that would let
#   root in. The key on it is for this run only.
# - removable: SSSD's p11_child ignores all other slots.
TOKENS=/var/lib/tunatest-token
install -d -m 0777 "$TOKENS"
sed -i -E -e "s|^directories.tokendir *=.*|directories.tokendir = $TOKENS|" \
  -e 's/^objectstore.umask *=.*/objectstore.umask = 0000/' \
  -e 's/^slots.removable *=.*/slots.removable = true/' /etc/softhsm2.conf
{ softhsm2-util --init-token --free --label tunatest --so-pin 13572468 --pin "$IPASC_PIN" &&
  softhsm2-util --import /t/ipasc.key --import-type keypair --token tunatest --label ipasc --id 01 --pin "$IPASC_PIN" &&
  softhsm2-util --import /t/ipasc.crt --import-type cert --token tunatest --label ipasc --id 01 --pin "$IPASC_PIN"
} >/tmp/softhsm.log 2>&1 || { cat /tmp/softhsm.log; die "cannot make the smartcard"; }
chmod -R a+rwX "$TOKENS"
modules=$(timeout -k 5 15 p11-kit list-modules 2>&1)
grep -q '^ *token: tunatest$' <<<"$modules" || { echo "$modules"; die "p11-kit does not list the smartcard"; }
# The CA that p11_child checks the certificate against, and the one that the
# KDC's certificate comes from, as ipa-client-install sets it.
install -D -m 0644 /t/ca.crt /etc/sssd/pki/sssd_auth_ca_db.pem || die "no CA certificate for SSSD"
cat >/etc/krb5.conf.d/00-c7 <<'CONF'
[realms]
    IPA.TUNATEST.LAN = {
        pkinit_anchors = FILE:/etc/ipa/ca.crt
    }
CONF
sed -i 's/^\[pam\]$/&\npam_cert_auth = True/' /etc/sssd/sssd.conf
start_sssd
start_broker

resolves "C7: ipasc resolves" "$IPASC"
json_login "$IPASC" "$IPASC_PIN" /tmp/c7-sc.json      smartcard; sc_rc=$rc sc_out=$out
json_login "$IPASC" 000000       /tmp/c7-scwrong.json smartcard; scwrong_rc=$rc scwrong_out=$out
echo "--- C7: recorded for ipasc (smartcard), $(rpm -q sssd)"
show_json_login "$sc_rc" "$sc_out" /tmp/c7-sc.json
echo "--- C7: recorded for ipasc (smartcard, wrong PIN)"
show_json_login "$scwrong_rc" "$scwrong_out" /tmp/c7-scwrong.json
echo "--- end of the record for ipasc"
sc_failed=false
if [ -s /tmp/c7-sc.json ] && grep -q '"smartcard": *{' /tmp/c7-sc.json; then ok "C7: ipasc: the JSON request offers the smartcard"
else bad "C7: ipasc: the JSON request offers the smartcard" "no smartcard in it"; sc_failed=true; fi
[ ! -s /tmp/c7-sc.json ] || equals_golden /tmp/c7-sc.json sssd_ipa_smartcard.json
if [ "$sc_rc" -eq 0 ]; then ok "C7: ipasc logs in with the smartcard"
else bad "C7: ipasc logs in with the smartcard" "exit $sc_rc, want 0" "$sc_out"; sc_failed=true; fi
# 1 is a refusal by PAM after a JSON conversation; a time-out has another status.
if [ "$scwrong_rc" -eq 1 ]; then ok "C7: ipasc, wrong PIN: refused"
else bad "C7: ipasc, wrong PIN: refused" "exit $scwrong_rc, want 1" "$scwrong_out"; sc_failed=true; fi
# SSSD's own log says little at the low level that keeps the PIN out of it. So
# take its two steps again: find and check the certificate, then the KDC.
if [ "$sc_failed" = true ]; then
  echo "--- p11_child, as SSSD runs it before the login"
  timeout -k 5 20 /usr/libexec/sssd/p11_child -d 9 --logger=stderr --pre --ca_db /etc/sssd/pki/sssd_auth_ca_db.pem 2>&1
  echo "--- kinit with the smartcard"
  printf '%s\n' "$IPASC_PIN" | KRB5_TRACE=/dev/stdout timeout -k 5 20 kinit -c FILE:/tmp/sc.ccache \
    -X X509_user_identity=PKCS11:module_name=/usr/lib64/pkcs11/libsofthsm2.so:token=tunatest:certid=01 ipasc 2>&1
fi
stop_broker
stop_sssd
! grep -q '^FAIL' /tmp/results
