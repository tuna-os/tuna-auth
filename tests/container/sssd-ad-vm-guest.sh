#!/usr/bin/bash
# Runs inside the VM that sssd-ad-vm.sh boots, as root and as a systemd unit:
#   sssd-ad-vm-guest.sh DC_IP LIMIT CLIENT_IP
# CLIENT_IP is the address that the DC sees for this VM, behind QEMU's NAT.
# Joins the VM to the throwaway Samba AD domain and checks, for
# docs/test-plan-sssd.md: C5, that systemd refuses to start tuna-idbroker while
# SSSD serves its provider's domain; and C1, ssh logins through Fedora's own
# sshd.service and /etc/pam.d/sshd, and console logins through its
# serial-getty@.service, agetty, login and /etc/pam.d/login, with SELinux enforcing.
# Writes to the second serial port. Runs itself again with "checks" as LIMIT for
# the work proper, for at most LIMIT seconds, and ends with one line
# "=== RESULT exit=E passed=N failed=N known=N ===", which sssd-ad-vm.sh needs.
set -uo pipefail
DC_IP=$1
LIMIT=$2
CLIENT_IP=$3
ADUSER=aduser@ad.tunatest.lan
RUN=/run/tunatest
RESULTS=$RUN/results

if [ "$LIMIT" != checks ]; then
  exec </dev/null >/dev/ttyS1 2>&1
  stty -F /dev/ttyS1 -opost
  mkdir -m 0700 "$RUN" && touch "$RESULTS"
  timeout -k 10 "$LIMIT" bash "$0" "$DC_IP" checks "$CLIENT_IP"; rc=$?
  case $rc in 124 | 137) echo "stopped after $LIMIT s, in the phase named last above" ;; esac
  [ "$rc" -le 1 ] || rc=2
  pass=$(grep -c '^ok' "$RESULTS") fail=$(grep -c '^FAIL' "$RESULTS") known=$(grep -c '^KNOWN' "$RESULTS")
  echo "--- tuna-idbroker journal"; timeout 10 journalctl -b -u tuna-idbroker.service -u tuna-idbroker-pam.socket --no-pager -o cat | tail -n 60
  if [ "$rc" -ne 0 ]; then
    echo "--- sshd and sssd journal"; timeout 10 journalctl -b -u sshd.service -u sssd.service --no-pager -o short-monotonic | tail -n 80
    for f in /var/log/sssd/*.log; do [ ! -e "$f" ] || { echo "--- $f"; tail -n 80 "$f"; }; done
  fi
  echo "--- SELinux: $(getenforce), $(rpm -q selinux-policy); all AVC denials since boot"
  timeout 20 ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts boot -i 2>&1
  echo "=== RESULT exit=$rc passed=$pass failed=$fail known=$known ==="
  exit "$rc"
fi

phase() { echo "=== guest: $1 (at ${SECONDS}s)"; }
die() { echo "$1"; exit 2; }
ok() { echo "ok   $1" | tee -a "$RESULTS"; }
bad() { # NAME WHY [OUTPUT]
  echo "FAIL $1 ($2)" | tee -a "$RESULTS"
  [ -z "${3:-}" ] || printf '%s\n' "$3" | sed 's/^/     /'
}
check() { # NAME EXPECT(0|1) INPUT ARGS...
  local name=$1 want=$2 input=$3; shift 3
  local out rc
  out=$(printf '%s\n' "$input" | timeout -k 5 30 pamtester "$@" 2>&1); rc=$?
  # A timeout is never the expected answer.
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then bad "$name" "timed out" "$out"; return; fi
  [ "$rc" -ne 0 ] && rc=1
  if [ "$rc" = "$want" ]; then ok "$name"; else bad "$name" "exit $rc, want $want" "$out"; fi
}
ADUSER_PW=$(cat /t/aduser.pw) || die "no password for aduser"

phase "install packages"
# c-ares, SSSD's DNS client, is in the image already, in version 1.34.8, with which
# SSSD finds no DC ("SRV query failed: Misformatted DNS reply").
timeout -k 10 120 dnf -y upgrade c-ares >"$RUN/dnf.log" 2>&1 ||
  { cat "$RUN/dnf.log"; die "cannot upgrade c-ares (or not within 120 s)"; }
timeout -k 10 240 dnf -y --setopt=install_weak_deps=False install sssd sssd-ad adcli \
  openssh-server openssh-clients pamtester audit authselect >"$RUN/dnf.log" 2>&1 ||
  { cat "$RUN/dnf.log"; die "cannot install the guest's packages (or not within 240 s)"; }
rpm -q c-ares sssd-ad selinux-policy openssh-server
mode=$(getenforce)
if [ "$mode" = Enforcing ]; then ok "SELinux is enforcing"; else bad "SELinux is enforcing" "$mode"; fi

# ---- The broker, as tests/container/systemd-inner.sh installs it.
phase "install the broker"
{ install -D -m 0755 /t/tuna-idbroker /usr/libexec/tuna-idbroker &&
  install -D -m 0644 /t/pam_tuna.so /usr/lib64/security/pam_tuna.so &&
  install -m 0644 /t/dist/systemd/tuna-idbroker.service /t/dist/systemd/tuna-idbroker-pam.socket /etc/systemd/system/ &&
  install -D -m 0644 /t/dist/sysusers.d/tuna-idbroker.conf /usr/lib/sysusers.d/tuna-idbroker.conf &&
  mkdir -p /etc/tuna/auth.d && systemd-sysusers tuna-idbroker.conf; } || die "cannot install the broker"
# Before the socket unit's first start, so that systemd labels what it creates.
timeout -k 10 120 semodule -i /t/dist/selinux/tuna-auth.cil >"$RUN/semodule.log" 2>&1 ||
  { cat "$RUN/semodule.log"; die "cannot load the SELinux module (or not within 120 s)"; }
provider_owns() { # DOMAIN
  cat >/etc/tuna/auth.d/home.toml <<TOML
[[provider]]
id = "home"
kind = "oidc"
issuer = "https://mail.example.org/"
client_id = "tuna-login"
domains = ["$1"]
allow = ["anyone"]
TOML
}
provider_owns ad.tunatest.lan
# The stack of docs/test-plan-sssd.md. Keep the two the same.
cat >/etc/pam.d/tuna-sssd <<'PAM'
auth    [success=done user_unknown=ignore authinfo_unavail=ignore default=die] pam_tuna.so
auth    sufficient pam_sss.so forward_pass
auth    sufficient pam_unix.so nullok
auth    required   pam_deny.so
account [success=done user_unknown=ignore authinfo_unavail=ignore default=die] pam_tuna.so
account required   pam_unix.so
account sufficient pam_localuser.so
account [success=ok user_unknown=ignore default=bad] pam_sss.so
PAM
restorecon -RF /usr/libexec/tuna-idbroker /usr/lib64/security/pam_tuna.so /etc/systemd/system \
  /usr/lib/sysusers.d/tuna-idbroker.conf /etc/tuna /etc/pam.d || die "cannot label the broker's files"
systemctl daemon-reload || die "systemd does not reload"
{ useradd -m bob && echo 'bob:local pw' | chpasswd; } || die "cannot create bob"

# ---- The DC is the only DNS server from here on; nothing may write
# resolv.conf again. Without systemd-resolved, glibc and SSSD both ask the DC.
phase "join the domain"
printf '[main]\ndns=none\n' >/etc/NetworkManager/conf.d/90-tunatest.conf
{ timeout 30 systemctl reload NetworkManager.service &&
  timeout 30 systemctl mask --now systemd-resolved.service systemd-resolved-varlink.socket systemd-resolved-monitor.socket; } ||
  die "cannot turn off the VM's own DNS settings"
rm -f /etc/resolv.conf
printf 'search ad.tunatest.lan\nnameserver %s\n' "$DC_IP" >/etc/resolv.conf
restorecon /etc/resolv.conf
# QEMU's user-mode network is a NAT, but the message that sets the computer's
# password names its sender's address, and Samba refuses one that came from
# another ("gensec_unwrap failed"). So the guest talks to the DC from the address
# that the DC sees. 10.0.2.2 is QEMU's gateway.
{ ip address add "$CLIENT_IP/32" dev lo && ip route add "$DC_IP/32" via 10.0.2.2 src "$CLIENT_IP"; } ||
  die "cannot use the address $CLIENT_IP towards the DC"
# --stdin-password reads to the end of input, so no newline.
printf %s "$(cat /t/admin.pw)" | timeout -k 5 90 adcli join --stdin-password -U Administrator \
  --host-fqdn=client.ad.tunatest.lan ad.tunatest.lan || die "cannot join the domain (or not within 90 s)"

# As in sssd-ad-client.sh, whose comments say why, but with SSSD's own UID range.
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
krb5_ccname_template = FILE:/tmp/krb5cc_%U
fallback_homedir = /home/%u
CONF
{ chown root:sssd /etc/sssd/sssd.conf && chmod 0640 /etc/sssd/sssd.conf && restorecon /etc/sssd/sssd.conf /etc/krb5.keytab; } ||
  die "cannot protect sssd.conf"
# What "realm join" does: SSSD in nsswitch.conf and in password-auth, whose
# session lines sshd uses below.
timeout 30 authselect select sssd --force >"$RUN/authselect.log" 2>&1 || { cat "$RUN/authselect.log"; die "authselect failed"; }
phase "start SSSD"
timeout 100 systemctl start sssd.service || die "sssd.service did not start"

lookup() { timeout -k 5 15 "$@"; }
resolves() { # NAME: getent and id both find aduser, with the same UID
  local entry uid
  entry=$(lookup getent passwd "$ADUSER"); uid=$(lookup id -u "$ADUSER" 2>&1)
  if [ -n "$entry" ] && [ "$(cut -d: -f1,3 <<<"$entry")" = "$ADUSER:$uid" ]; then ok "$1"
  else bad "$1" "getent and id disagree" "getent: $entry"$'\n'"id: $uid"; fi
}
end=$((SECONDS + 60))
until lookup getent passwd "$ADUSER" >/dev/null; do
  [ "$SECONDS" -lt "$end" ] || die "SSSD does not resolve $ADUSER"
  sleep 1
done
resolves "aduser resolves on the joined client"

# ---- C5: the provider owns ad.tunatest.lan, which SSSD serves here.
phase "C5: refused start under systemd"
in_journal() { # PATTERN [CURSOR]: within 5 s, as journald may lag behind
  for _ in $(seq 10); do
    journalctl -b -u tuna-idbroker.service ${2:+--after-cursor="$2"} --no-pager -o cat | grep "$1" >/dev/null && return
    sleep 0.5
  done
  return 1
}
broker_journal() { journalctl -b -u tuna-idbroker.service --no-pager -o cat | tail -n 20; }
out=$(timeout 60 systemctl start tuna-idbroker.service 2>&1); rc=$?
if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then ok "C5: systemd: the start is refused"
else bad "C5: systemd: the start is refused" "exit $rc" "$out"; fi
if in_journal 'also owned by SSSD.*ad\.tunatest\.lan'; then ok "C5: systemd: the journal names ad.tunatest.lan as SSSD's"
else bad "C5: systemd: the journal names ad.tunatest.lan as SSSD's" "not there" "$(broker_journal)"; fi
# Restart=on-failure tries again until the start limit. Settled: failed twice
# in a row, further apart than RestartSec.
settled=false
for _ in $(seq 30); do
  if systemctl is-failed -q tuna-idbroker.service && sleep 1 && systemctl is-failed -q tuna-idbroker.service; then settled=true; break; fi
  sleep 0.5
done
state=$(systemctl show -p Id,ActiveState,SubState,Result tuna-idbroker.service tuna-idbroker-pam.socket)
if [ "$settled" = true ]; then ok "C5: systemd: the refused broker settles in failed"
else bad "C5: systemd: the refused broker settles in failed" "it did not" "$state"; fi
check "C5: broker refused: local user logs in" 0 "local pw" tuna-sssd bob authenticate acct_mgmt

provider_owns example.org
systemctl reset-failed tuna-idbroker.service tuna-idbroker-pam.socket
out=$(timeout 60 systemctl start tuna-idbroker-pam.socket tuna-idbroker.service 2>&1); rc=$?
if [ "$rc" -eq 0 ] && systemctl is-active -q tuna-idbroker.service; then ok "C5: systemd: with another domain the broker starts"
else bad "C5: systemd: with another domain the broker starts" "exit $rc" "$out"$'\n'"$(broker_journal)"; fi
for path in /run/tuna-auth /run/tuna-auth/pam.sock; do
  context=$(stat -c %C "$path" 2>&1)
  if [[ $context == *:tuna_auth_runtime_t:* ]]; then ok "SELinux: $path has the module's type"
  else bad "SELinux: $path has the module's type" "$context"; fi
done
resolves "C5: aduser still resolves beside the broker"

# ---- C1: ssh, through the packaged unit, sshd_config and PAM file.
phase "C1: ssh login"
# The only change to Fedora's file: its auth and account lines that use
# password-auth use the stack under test. All session lines stay.
cp /etc/pam.d/sshd "$RUN/sshd.pam"
sed -i -E 's/^((auth|account)[[:space:]]+(substack|include)[[:space:]]+)password-auth[[:space:]]*$/\1tuna-sssd/' /etc/pam.d/sshd
restorecon /etc/pam.d/sshd
[ "$(grep -cE '^(auth|account)[[:space:]].*[[:space:]]tuna-sssd$' /etc/pam.d/sshd)" = 2 ] &&
  [ "$(diff "$RUN/sshd.pam" /etc/pam.d/sshd | grep -c '^>')" = 2 ] || { cat /etc/pam.d/sshd; die "Fedora's sshd PAM file is not as expected"; }
# Before cloud-init's drop-in, as the first value counts. PerSourcePenalties:
# sshd would turn 127.0.0.1 away for some time after the refused login.
printf 'PasswordAuthentication yes\nPerSourcePenalties no\n' >/etc/ssh/sshd_config.d/00-tunatest.conf
restorecon /etc/ssh/sshd_config.d/00-tunatest.conf
timeout 60 systemctl restart sshd.service || die "sshd.service did not start"
echo "127.0.0.1 $(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >"$RUN/known_hosts" || die "sshd has no host key"
# Run by ssh to get the password, so that it is in no argument and no log.
# shellcheck disable=SC2016 # for the askpass script to expand
printf '#!/usr/bin/bash\nprintf "%%s\\n" "$SSH_LOGIN_PW"\n' >"$RUN/askpass"
chmod 0700 "$RUN/askpass"
ssh_login() { # USER PASSWORD: sets SSH_OUT, SSH_ERR and SSH_RC
  SSH_OUT=$(SSH_LOGIN_PW=$2 SSH_ASKPASS=$RUN/askpass SSH_ASKPASS_REQUIRE=force LC_ALL=C \
    timeout -k 2 40 ssh -F none -T -l "$1" -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
    -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$RUN/known_hosts" \
    -o GlobalKnownHostsFile=none 127.0.0.1 id -un </dev/null 2>"$RUN/ssh.err"); SSH_RC=$?
  SSH_ERR=$(cat "$RUN/ssh.err")
}
ssh_accepted() { # NAME USER PASSWORD: runs a command, as that user
  ssh_login "$2" "$3"
  if [ "$SSH_RC" -eq 0 ] && [ "$SSH_OUT" = "$2" ]; then ok "$1"
  else bad "$1" "exit $SSH_RC, want 0 and '$2'" "stdout: $SSH_OUT"$'\n'"stderr: $SSH_ERR"; fi
}
journal_cursor() { journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p'; }
aduser_unknown="Authenticate .*user=\"$ADUSER\" -> UserUnknown"
# First without sshd: the broker answers a caller that SELinux does not confine.
cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
check "C1: pamtester: aduser logs in" 0 "$ADUSER_PW" tuna-sssd "$ADUSER" authenticate acct_mgmt
if in_journal "$aduser_unknown" "$cursor"; then ok "C1: pamtester: tuna-idbroker answered UserUnknown for aduser"
else bad "C1: pamtester: tuna-idbroker answered UserUnknown for aduser" "not in its journal" "$(broker_journal)"; fi

cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
ssh_login "$ADUSER" wrong
# ssh exits with 255 for a lost connection too, so its message counts.
if [ "$SSH_RC" -eq 255 ] && [ -z "$SSH_OUT" ] && grep -q 'Permission denied' <<<"$SSH_ERR"
then ok "C1: ssh, Fedora's PAM file: aduser, wrong password"
else bad "C1: ssh, Fedora's PAM file: aduser, wrong password" "exit $SSH_RC" "stdout: $SSH_OUT"$'\n'"stderr: $SSH_ERR"; fi
ssh_accepted "C1: ssh, Fedora's PAM file: aduser logs in" "$ADUSER" "$ADUSER_PW"
ssh_accepted "C1: ssh, Fedora's PAM file: local user logs in" bob "local pw"
# sshd and login are confined, unlike pamtester above: this needs dist/selinux.
# Without the broker's answer the logins work all the same, through pam_sss.
broker_answered() { # NAME: since $cursor
  local denials
  if in_journal "$aduser_unknown" "$cursor"; then ok "$1"; return; fi
  denials=$(timeout 20 ausearch --input-logs -m AVC -ts boot 2>/dev/null | grep -E 'tuna[-_]auth')
  bad "$1" "not in its journal" "AVC denials: ${denials:-none for tuna-auth}"$'\n'"$(broker_journal)"
}
broker_answered "C1: ssh: tuna-idbroker answered UserUnknown for aduser"

# ---- C1: console, through the packaged getty unit and PAM file. SELinux domains
# as on a real console: getty_t, then local_login_t.
phase "C1: console login"
serial_port() { # PCI_SLOT: the name of the port that sssd-ad-vm.sh put there
  local port
  for port in /sys/class/tty/ttyS*; do
    case $(readlink -f "$port") in */0000:00:"$1".0/*) echo "${port##*/}"; return ;; esac
  done
  return 1
}
GETTY_PORT=$(serial_port 10) || die "the VM has no serial port for agetty (PCI slot 10)"
PERSON_PORT=$(serial_port 11) || die "the VM has no serial port for console-login.py (PCI slot 11)"
echo "agetty on $GETTY_PORT, console-login.py on $PERSON_PORT"
# As for sshd: only the auth and account lines that use system-auth change.
cp /etc/pam.d/login "$RUN/login.pam"
sed -i -E 's/^((auth|account)[[:space:]]+(substack|include)[[:space:]]+)system-auth[[:space:]]*$/\1tuna-sssd/' /etc/pam.d/login
restorecon /etc/pam.d/login
[ "$(grep -cE '^(auth|account)[[:space:]].*[[:space:]]tuna-sssd$' /etc/pam.d/login)" = 2 ] &&
  [ "$(diff "$RUN/login.pam" /etc/pam.d/login | grep -c '^>')" = 2 ] || { cat /etc/pam.d/login; die "Fedora's login PAM file is not as expected"; }
cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
# console-login.py has a limit of 40 s itself, so that it can say what was on the
# terminal; the one here is for a driver that hangs.
console() { # NAME USER PASSWORD shell|incorrect
  local out rc unit=serial-getty@$GETTY_PORT.service
  out=$(CONSOLE_PW=$3 timeout -k 2 45 python3 /t/console-login.py --line "$PERSON_PORT" "$GETTY_PORT" "$2" "$4" 2>&1); rc=$?
  if [ "$rc" -eq 0 ]; then ok "$1"; return; fi
  # login's own messages belong to the session's unit once there is one.
  bad "$1" "exit $rc, want 0" "$out"$'\n'"journal of the getty and login:"$'\n'"$(
    timeout 10 journalctl -b --after-cursor="$cursor" --no-pager -o short-monotonic \
      "_SYSTEMD_UNIT=$unit" + "UNIT=$unit" + SYSLOG_IDENTIFIER=login | tail -n 40)"
}
console "C1: console, Fedora's PAM file: aduser, wrong password"       "$ADUSER" wrong        incorrect
console "C1: console, Fedora's PAM file: aduser logs in, gets a shell" "$ADUSER" "$ADUSER_PW" shell
console "C1: console, Fedora's PAM file: local user logs in"           bob       "local pw"   shell
broker_answered "C1: console: tuna-idbroker answered UserUnknown for aduser"
mode=$(getenforce)
if [ "$mode" = Enforcing ]; then ok "SELinux is still enforcing"; else bad "SELinux is still enforcing" "$mode"; fi

phase "done"
! grep -q '^FAIL' "$RESULTS"
