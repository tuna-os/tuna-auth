#!/usr/bin/bash
# Runs inside the client container started by sssd-ad.sh, as root.
#   sssd-ad-client.sh DC_IP
set -uo pipefail
DC_IP=$1
ADUSER=aduser@ad.tunatest.lan
ADUSER_PW=$(cat /t/aduser.pw)

dnf -q -y --setopt=install_weak_deps=False install sssd sssd-ad sssd-client adcli \
  krb5-workstation pamtester tcpdump shadow-utils util-linux >/tmp/dnf.log 2>&1 ||
  { cat /tmp/dnf.log; echo "cannot install the client packages"; exit 2; }

SOCK=/run/tuna-auth/pam.sock
mkdir -p -m 0755 /run/tuna-auth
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
useradd -m bob && echo 'bob:local pw' | chpasswd || { echo "cannot create bob"; exit 2; }

pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass+1)); }
bad() { # NAME WHY [OUTPUT]
  echo "FAIL $1 ($2)"; [ -z "${3:-}" ] || printf '%s\n' "$3" | sed 's/^/     /'; fail=$((fail+1))
}
check() { # NAME EXPECT(0|1) INPUT ARGS...
  local name=$1 want=$2 input=$3; shift 3
  local out rc
  out=$(printf '%s\n' "$input" | timeout 60 pamtester "$@" 2>&1); rc=$?
  # A timeout is never the expected answer.
  if [ "$rc" -eq 124 ]; then bad "$name" "timed out" "$out"; return; fi
  [ "$rc" -ne 0 ] && rc=1
  if [ "$rc" = "$want" ]; then ok "$name"; else bad "$name" "exit $rc, want $want" "$out"; fi
}
start_broker() { # ARGS...
  /t/scripted_broker "$SOCK" "$@" 2>>/tmp/broker.log &
  BROKER=$!
  for _ in $(seq 50); do [ -S "$SOCK" ] && return; sleep 0.1; done
  echo "the scripted broker did not start"; exit 2
}
stop_broker() { kill "$BROKER"; wait "$BROKER" 2>/dev/null; rm -f "$SOCK"; }

# ---- C2: "unknown user" at once and without network traffic. Before the
# join and before sssd starts, so that nothing else here uses the network.
start_broker
# Outgoing packets only: an answer needs a question, and the DC broadcasts.
# ARP, IGMP and ICMPv6 (multicast reports sit behind a hop-by-hop header,
# "ip6 proto 0") are the kernel looking after its neighbours and groups.
tcpdump -Z root --immediate-mode -U -n -i any -Q out -w /tmp/c2.pcap \
  'not arp and not igmp and not icmp6 and not ip6 proto 0' 2>/tmp/tcpdump.log &
TCPDUMP=$!
for _ in $(seq 50); do grep -q 'listening on' /tmp/tcpdump.log && break; sleep 0.1; done
grep -q 'listening on' /tmp/tcpdump.log || { cat /tmp/tcpdump.log; echo "tcpdump did not start"; exit 2; }

start=$(date +%s%N)
out=$(printf '%s\n' "$ADUSER_PW" | timeout 60 pamtester tuna-test "$ADUSER" authenticate 2>&1); rc=$?
ms=$(( ($(date +%s%N) - start) / 1000000 ))
sleep 1
# A packet of our own, to prove that the capture sees traffic at all.
echo control >"/dev/udp/$DC_IP/9"
sleep 1
kill "$TCPDUMP"; wait "$TCPDUMP" 2>/dev/null
control=$(tcpdump -nr /tmp/c2.pcap "udp dst port 9 and dst host $DC_IP" 2>/dev/null)
packets=$(tcpdump -nr /tmp/c2.pcap "not (udp dst port 9 and dst host $DC_IP)" 2>/dev/null)

if [ "$rc" -ne 0 ] && grep -q 'User not known' <<<"$out"; then ok "C2: pam_tuna alone: aduser is an unknown user"
else bad "C2: pam_tuna alone: aduser is an unknown user" "exit $rc" "$out"; fi
if grep -A1 "Authenticate user=$ADUSER " /tmp/broker.log | grep -q 'verdict UserUnknown'
then ok "C2: the broker answered UserUnknown"
else bad "C2: the broker answered UserUnknown" "not in its log" "$(cat /tmp/broker.log)"; fi
if [ "$ms" -lt 2000 ]; then ok "C2: answered in $ms ms (bound 2000 ms)"
else bad "C2: answered at once" "$ms ms, bound 2000 ms"; fi
if [ -z "$control" ]; then bad "C2: no network traffic" "the capture missed the control packet" "$(cat /tmp/tcpdump.log)"
elif [ -n "$packets" ]; then bad "C2: no network traffic" "packets sent during the call" "$packets"
else ok "C2: no network traffic"; fi

# ---- Join the domain and start SSSD.
# Written in place: the engine bind-mounts this file. The packages are
# installed, so the DC can be the only DNS server from here on.
printf 'search ad.tunatest.lan\nnameserver %s\n' "$DC_IP" >/etc/resolv.conf
# --stdin-password reads to the end of input, so no newline.
printf %s "$(cat /t/admin.pw)" | adcli join --stdin-password -U Administrator \
  --host-fqdn=client.ad.tunatest.lan ad.tunatest.lan || { echo "cannot join the domain"; exit 2; }

# - access: C1 is about logins, not policy; the "denied" check below switches
#   it to "deny".
# - ldap_idmap_range_*: SSSD's default UIDs are above 200000, which a rootless
#   engine does not map, so krb5_child could not switch to the user.
# - ccache: krb5.conf's default is the kernel keyring, which container
#   seccomp profiles block.
# - cache_credentials off: every login below is checked by the DC.
cat >/etc/sssd/sssd.conf <<'CONF'
[sssd]
services = nss, pam
domains = ad.tunatest.lan

[domain/ad.tunatest.lan]
debug_level = 6
id_provider = ad
access_provider = permit
ad_gpo_access_control = disabled
ad_hostname = client.ad.tunatest.lan
use_fully_qualified_names = true
cache_credentials = false
dyndns_update = false
ldap_idmap_range_min = 20000
ldap_idmap_range_max = 60000
ldap_idmap_range_size = 20000
krb5_ccname_template = FILE:/tmp/krb5cc_%U
fallback_homedir = /home/%u
CONF
chown root:sssd /etc/sssd/sssd.conf && chmod 0640 /etc/sssd/sssd.conf
sed -i -E '/^(passwd|group):/s/files/files sss/' /etc/nsswitch.conf
# What sssd.service and its tmpfiles.d entry do.
install -d -o sssd -g sssd -m 0775 /run/sssd
start_sssd() {
  # As root, sssd.service wants the sssd group: SSSD's directories belong to it.
  setpriv --groups sssd /usr/sbin/sssd -i --logger=files >>/tmp/sssd.out 2>&1 &
  SSSD=$!
  for _ in $(seq 60); do
    getent passwd "$ADUSER" >/dev/null && return
    kill -0 "$SSSD" 2>/dev/null || { echo "sssd exited"; break; }
    sleep 1
  done
  sssd_logs; echo "SSSD does not resolve $ADUSER"; exit 2
}
# Drops the caches: with them, start_sssd would take an answer from before the
# restart for a sign that the DC is reachable again.
stop_sssd() { kill "$SSSD"; wait "$SSSD" 2>/dev/null; rm -f /var/lib/sss/db/*.ldb /var/lib/sss/mc/*; }

sssd_logs() {
  echo "--- sssd output"; cat /tmp/sssd.out
  for f in /var/log/sssd/*.log; do echo "--- $f"; tail -n 150 "$f"; done
}
start_sssd

resolves() { # NAME: getent and id both find aduser, with the same UID
  local entry uid
  entry=$(getent passwd "$ADUSER"); uid=$(id -u "$ADUSER" 2>&1)
  if [ -n "$entry" ] && [ "$(cut -d: -f1,3 <<<"$entry")" = "$ADUSER:$uid" ]; then ok "$1"
  else bad "$1" "getent and id disagree" "getent: $entry"$'\n'"id: $uid"; fi
}

# ---- C1: directory logins through the shared stack.
check "C1: aduser, right password, then account" 0 "$ADUSER_PW"    tuna-sssd "$ADUSER" authenticate acct_mgmt
check "C1: aduser, wrong password"               1 "wrong"         tuna-sssd "$ADUSER" authenticate
check "C1: alice through the broker"             0 "correct horse" tuna-sssd alice authenticate acct_mgmt
check "C1: alice, wrong password"                1 "wrong"         tuna-sssd alice authenticate
check "C1: local user through pam_unix"          0 "local pw"      tuna-sssd bob authenticate acct_mgmt
check "C1: local user, wrong password"           1 "wrong"         tuna-sssd bob authenticate

# ---- C8 and C4, the SSSD half: the scripted broker has no user database.
resolves "C8: aduser resolves, broker up"
users=$(getent passwd; getent passwd "$ADUSER")
for field in 1:names 3:UIDs; do
  dup=$(cut -d: -f"${field%%:*}" <<<"$users" | sort | uniq -d)
  if [ -z "$dup" ]; then ok "C4: no duplicate ${field#*:}"
  else bad "C4: no duplicate ${field#*:}" "duplicates" "$dup"; fi
done

# ---- C3: a stopped broker does not block directory logins.
stop_broker
check "C3: broker down: aduser logs in"          0 "$ADUSER_PW"    tuna-sssd "$ADUSER" authenticate acct_mgmt
check "C3: broker down: aduser, wrong password"  1 "wrong"         tuna-sssd "$ADUSER" authenticate
check "C3: broker down: alice fails"             1 "correct horse" tuna-sssd alice authenticate
resolves "C8: aduser resolves, broker down"
# A broken one is fatal, also for directory users.
start_broker --hangup
check "C3: broker hangs up: aduser fails closed" 1 "$ADUSER_PW"    tuna-sssd "$ADUSER" authenticate
stop_broker

# ---- C1: a user whom the directory's access policy refuses is refused. SSSD
# says so in the account step; "deny" refuses everybody.
stop_sssd
sed -i 's/^access_provider = .*/access_provider = deny/' /etc/sssd/sssd.conf
start_sssd
start_broker
check "C1: denied by policy: password is right"  0 "$ADUSER_PW"    tuna-sssd "$ADUSER" authenticate
check "C1: denied by policy: account refused"    1 ""              tuna-sssd "$ADUSER" acct_mgmt
check "C1: denied by policy: local user is not"  0 "local pw"      tuna-sssd bob authenticate acct_mgmt
stop_broker

stop_sssd
check "C1: sssd down: local user logs in"        0 "local pw"      tuna-sssd bob authenticate acct_mgmt
echo "--- broker log"; cat /tmp/broker.log
[ "$fail" -eq 0 ] || sssd_logs
echo "sssd-ad: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
