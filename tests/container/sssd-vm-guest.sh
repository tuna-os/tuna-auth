#!/usr/bin/bash
# Runs inside the VM that sssd-vm.sh boots, as root and as a systemd unit:
#   sssd-vm-guest.sh ad|ipa SERVER_IP LIMIT CLIENT_IP
# SERVER_IP is the throwaway domain's server: Samba AD's DC, or FreeIPA's.
# CLIENT_IP is the address that it sees for this VM, behind QEMU's NAT.
# Joins the VM to the domain, or enrolls it with what the server made for it, and
# checks, for docs/test-plan-sssd.md: C5, that systemd refuses to start
# tuna-idbroker while SSSD serves its provider's domain; and C1, ssh logins through
# Fedora's own sshd.service and /etc/pam.d/sshd, and console logins through its
# serial-getty@.service, agetty, login and /etc/pam.d/login, and password logins at
# GDM's greeter through /etc/pam.d/gdm-password, with SELinux enforcing.
# With FreeIPA, also that all three refuse a user whom its access rules do not let in.
# Then that the broker's locking code, under the shipped unit, has logind lock the
# sessions of one user and of no other.
# Writes to the second serial port. Runs itself again with "checks" as LIMIT for
# the work proper, for at most LIMIT seconds, and ends with one line
# "=== RESULT exit=E passed=N failed=N known=N ===", which sssd-vm.sh needs.
set -uo pipefail
DIRECTORY=$1
SERVER_IP=$2
LIMIT=$3
CLIENT_IP=$4
case $DIRECTORY in
  ad) DOMAIN=ad.tunatest.lan NAME=aduser ;;
  ipa) DOMAIN=ipa.tunatest.lan NAME=ipauser ;;
  *) echo "the directory is 'ad' or 'ipa', not '$DIRECTORY'"; exit 2 ;;
esac
# The directory's user who logs in.
DIRUSER=$NAME@$DOMAIN
# No access rule on the FreeIPA server lets this one in.
DENIED=ipadenied@$DOMAIN
RUN=/run/tunatest
RESULTS=$RUN/results

# A keystroke that went astray can put a password where a user name belongs, and
# SSSD writes a name in lower case for AD: so whatever can show a name that was
# typed goes through this, and it ignores case.
redact() {
  local file args=(-e 's/local pw/[password]/gI')
  for file in /t/*.pw; do [ ! -r "$file" ] || args+=(-e "s/$(cat "$file")/[password]/gI"); done
  sed "${args[@]}"
}

if [ "$LIMIT" != checks ]; then
  exec </dev/null >/dev/ttyS1 2>&1
  stty -F /dev/ttyS1 -opost
  mkdir -m 0700 "$RUN" && touch "$RESULTS"
  timeout -k 10 "$LIMIT" bash "$0" "$DIRECTORY" "$SERVER_IP" checks "$CLIENT_IP"; rc=$?
  case $rc in 124 | 137) echo "stopped after $LIMIT s, in the phase named last above" ;; esac
  [ "$rc" -le 1 ] || rc=2
  pass=$(grep -c '^ok' "$RESULTS") fail=$(grep -c '^FAIL' "$RESULTS") known=$(grep -c '^KNOWN' "$RESULTS")
  echo "--- tuna-idbroker journal"; timeout 10 journalctl -b -u tuna-idbroker.service -u tuna-idbroker-pam.socket --no-pager -o cat | tail -n 60 | redact
  if [ "$rc" -ne 0 ]; then
    echo "--- GDM journal"; timeout 10 journalctl -b _SYSTEMD_UNIT=gdm.service + UNIT=gdm.service --no-pager -o short-monotonic | tail -n 150 | redact
    echo "--- sshd and sssd journal"; timeout 10 journalctl -b -u sshd.service -u sssd.service --no-pager -o short-monotonic | tail -n 80 | redact
    for f in /var/log/sssd/*.log; do [ ! -e "$f" ] || { echo "--- $f"; tail -n 80 "$f" | redact; }; done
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
DIRUSER_PW=$(cat "/t/$NAME.pw") || die "no password for $NAME"
[ "$DIRECTORY" != ipa ] || DENIED_PW=$(cat /t/ipadenied.pw) || die "no password for ipadenied"

phase "install packages"
# c-ares, SSSD's DNS client, is in the image already, in version 1.34.8, with which
# SSSD finds no DC ("SRV query failed: Misformatted DNS reply").
timeout -k 10 120 dnf -y upgrade c-ares >"$RUN/dnf.log" 2>&1 ||
  { cat "$RUN/dnf.log"; die "cannot upgrade c-ares (or not within 120 s)"; }
case $DIRECTORY in
  ad) packages=(sssd-ad adcli) ;;
  ipa) packages=(sssd-ipa krb5-workstation) ;;
esac
timeout -k 10 240 dnf -y --setopt=install_weak_deps=False install sssd "${packages[@]}" \
  openssh-server openssh-clients pamtester audit authselect polkit >"$RUN/dnf.log" 2>&1 ||
  { cat "$RUN/dnf.log"; die "cannot install the guest's packages (or not within 240 s)"; }
rpm -q c-ares "sssd-$DIRECTORY" selinux-policy openssh-server
# For the GDM phase, but here: after the join, the DC is the only DNS server.
timeout -k 10 420 dnf -y --setopt=install_weak_deps=False install gdm gnome-shell gnome-session-wayland-session \
  mesa-dri-drivers >"$RUN/dnf.log" 2>&1 ||
  { tail -n 60 "$RUN/dnf.log"; die "cannot install GDM (or not within 420 s)"; }
rpm -q gdm gnome-shell
mode=$(getenforce)
if [ "$mode" = Enforcing ]; then ok "SELinux is enforcing"; else bad "SELinux is enforcing" "$mode"; fi

# ---- The broker, as tests/container/systemd-inner.sh installs it.
phase "install the broker"
{ install -D -m 0755 /t/tuna-idbroker /usr/libexec/tuna-idbroker &&
  install -D -m 0644 /t/pam_tuna.so /usr/lib64/security/pam_tuna.so &&
  install -m 0644 /t/dist/systemd/tuna-idbroker.service /t/dist/systemd/tuna-idbroker-pam.socket /etc/systemd/system/ &&
  install -D -m 0644 /t/dist/sysusers.d/tuna-idbroker.conf /usr/lib/sysusers.d/tuna-idbroker.conf &&
  mkdir -p /etc/tuna/auth.d && systemd-sysusers tuna-idbroker.conf &&
  install -D -m 0644 /t/dist/polkit-1/rules.d/50-tuna-idbroker.rules /etc/polkit-1/rules.d/50-tuna-idbroker.rules &&
  restorecon -RF /etc/polkit-1; } || die "cannot install the broker"
# Before the socket unit's first start, so that systemd labels what it creates.
timeout -k 10 120 semodule -i /t/dist/selinux/tuna-auth.cil >"$RUN/semodule.log" 2>&1 ||
  { cat "$RUN/semodule.log"; die "cannot load the SELinux module (or not within 120 s)"; }
# Installed before the module, so it still has bin_t. Without the label the broker
# would run in unconfined_service_t, which login programs may not connect to.
restorecon -F /usr/libexec/tuna-idbroker || die "cannot label the broker"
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
provider_owns "$DOMAIN"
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

# The DC is the only DNS server from here on; nothing may write resolv.conf
# again. Without systemd-resolved, glibc and SSSD both ask the DC.
join_ad() {
  printf '[main]\ndns=none\n' >/etc/NetworkManager/conf.d/90-tunatest.conf
  { timeout 30 systemctl reload NetworkManager.service &&
    timeout 30 systemctl mask --now systemd-resolved.service systemd-resolved-varlink.socket systemd-resolved-monitor.socket; } ||
    die "cannot turn off the VM's own DNS settings"
  rm -f /etc/resolv.conf
  printf 'search ad.tunatest.lan\nnameserver %s\n' "$SERVER_IP" >/etc/resolv.conf
  restorecon /etc/resolv.conf
  # QEMU's user-mode network is a NAT, but the message that sets the computer's
  # password names its sender's address, and Samba refuses one that came from
  # another ("gensec_unwrap failed"). So the guest talks to the DC from the address
  # that the DC sees. 10.0.2.2 is QEMU's gateway.
  { ip address add "$CLIENT_IP/32" dev lo && ip route add "$SERVER_IP/32" via 10.0.2.2 src "$CLIENT_IP"; } ||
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
}
# What ipa-client-install would write, as in sssd-ipa-client.sh. It would also
# set up what the checks here do not use. The host entry and the keytab come from
# the server. No DNS server has the realm's records: the server's name is in
# /etc/hosts, which SSSD reads too.
enroll_ipa() {
  { echo "$SERVER_IP ipa.ipa.tunatest.lan" >>/etc/hosts &&
    install -D -m 0644 /t/ca.crt /etc/ipa/ca.crt &&
    install -m 0600 /t/client.keytab /etc/krb5.keytab; } || die "cannot install the CA and the keytab"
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
  restorecon -RF /etc/hosts /etc/ipa /etc/krb5.conf || die "cannot label the client's files"
  timeout -k 5 30 kinit -k -c "FILE:$RUN/host.ccache" host/client.ipa.tunatest.lan ||
    die "the host keytab does not work"
  # As in sssd-ipa-client.sh, but with SSSD's default selinux_provider, which an
  # enrolled host has: there is a policy here to write a login to.
  cat >/etc/sssd/sssd.conf <<'CONF'
[sssd]
services = nss, pam
domains = ipa.tunatest.lan

[domain/ipa.tunatest.lan]
debug_level = 6
id_provider = ipa
access_provider = ipa
ipa_server = ipa.ipa.tunatest.lan
ipa_hostname = client.ipa.tunatest.lan
use_fully_qualified_names = true
cache_credentials = false
dyndns_update = false
krb5_ccname_template = FILE:/tmp/krb5cc_%U
fallback_homedir = /home/%u
CONF
}
case $DIRECTORY in
  ad) phase "join the domain"; join_ad ;;
  ipa) phase "enroll the client"; enroll_ipa ;;
esac
{ chown root:sssd /etc/sssd/sssd.conf && chmod 0640 /etc/sssd/sssd.conf && restorecon /etc/sssd/sssd.conf /etc/krb5.keytab; } ||
  die "cannot protect sssd.conf"
# What "realm join" does: SSSD in nsswitch.conf and in password-auth, whose
# session lines sshd uses below.
timeout 30 authselect select sssd --force >"$RUN/authselect.log" 2>&1 || { cat "$RUN/authselect.log"; die "authselect failed"; }
phase "start SSSD"
timeout 100 systemctl start sssd.service || die "sssd.service did not start"

lookup() { timeout -k 5 15 "$@"; }
resolves() { # NAME: getent and id both find DIRUSER, with the same UID
  local entry uid
  entry=$(lookup getent passwd "$DIRUSER"); uid=$(lookup id -u "$DIRUSER" 2>&1)
  if [ -n "$entry" ] && [ "$(cut -d: -f1,3 <<<"$entry")" = "$DIRUSER:$uid" ]; then ok "$1"
  else bad "$1" "getent and id disagree" "getent: $entry"$'\n'"id: $uid"; fi
}
end=$((SECONDS + 60))
until lookup getent passwd "$DIRUSER" >/dev/null; do
  [ "$SECONDS" -lt "$end" ] || die "SSSD does not resolve $DIRUSER"
  sleep 1
done
resolves "$NAME resolves on the joined client"

# ---- C5: the provider owns the domain that SSSD serves here.
phase "C5: refused start under systemd"
in_journal() { # PATTERN [CURSOR]: within 5 s, as journald may lag behind
  for _ in $(seq 10); do
    journalctl -b -u tuna-idbroker.service ${2:+--after-cursor="$2"} --no-pager -o cat | grep "$1" >/dev/null && return
    sleep 0.5
  done
  return 1
}
broker_journal() { journalctl -b -u tuna-idbroker.service --no-pager -o cat | tail -n 20 | redact; }
out=$(timeout 60 systemctl start tuna-idbroker.service 2>&1); rc=$?
if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then ok "C5: systemd: the start is refused"
else bad "C5: systemd: the start is refused" "exit $rc" "$out"; fi
if in_journal "also owned by SSSD.*${DOMAIN//./\\.}"; then ok "C5: systemd: the journal names $DOMAIN as SSSD's"
else bad "C5: systemd: the journal names $DOMAIN as SSSD's" "not there" "$(broker_journal)"; fi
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
context=$(ps -o label= -C tuna-idbroker 2>&1)
if [[ $context == *:tuna_idbroker_t:* ]]; then ok "SELinux: the broker runs in its own domain"
else bad "SELinux: the broker runs in its own domain" "$context"; fi
# Asks the loaded policy. xdm_t is left out of the refusal: Fedora's own policy
# lets it connect to unconfined services.
may() { # SOURCE_DOMAIN TARGET_CONTEXT CLASS PERMISSION
  selinux_check_access "system_u:system_r:$1:s0" "$2" "$3" "$4" >/dev/null 2>&1
}
connectto() { # SOURCE_DOMAIN TARGET_DOMAIN
  may "$1" "system_u:system_r:$2:s0" unix_stream_socket connectto
}
for domain in sshd_session_t local_login_t; do
  if connectto "$domain" tuna_idbroker_t; then ok "SELinux: $domain may connect to the broker"
  else bad "SELinux: $domain may connect to the broker" "refused"; fi
  if connectto "$domain" unconfined_service_t; then bad "SELinux: $domain may not connect to unconfined services" "allowed"
  else ok "SELinux: $domain may not connect to unconfined services"; fi
done
# sd_notify connects its datagram socket before it sends, and main.rs ignores the
# error. --check-config follows a symlinked sssd.conf or conf.d snippet.
if may tuna_idbroker_t system_u:system_r:tuna_idbroker_t:s0 unix_dgram_socket connect; then ok "SELinux: the broker may connect its notify socket"
else bad "SELinux: the broker may connect its notify socket" "refused"; fi
# On Fedora 45 the socket of systemd that receives READY=1 is labelled kernel_t.
if may tuna_idbroker_t system_u:system_r:kernel_t:s0 unix_dgram_socket sendto; then ok "SELinux: the broker may send to systemd's notify socket"
else bad "SELinux: the broker may send to systemd's notify socket" "refused"; fi
# The broker's work on the socket that systemd passes in, and on what it accepts.
for permission in accept getattr getopt setopt read write shutdown; do
  if may tuna_idbroker_t system_u:system_r:tuna_idbroker_t:s0 unix_stream_socket "$permission"; then ok "SELinux: the broker may $permission on its PAM socket"
  else bad "SELinux: the broker may $permission on its PAM socket" "refused"; fi
done
if may tuna_idbroker_t system_u:object_r:sssd_conf_t:s0 lnk_file read; then ok "SELinux: the broker may follow links in /etc/sssd"
else bad "SELinux: the broker may follow links in /etc/sssd" "refused"; fi
# Online sign-in. No login here reaches a provider, so ask the policy.
context=$(stat -c %C /var/lib/tuna-idbroker 2>&1)
if [[ $context == *:tuna_idbroker_var_lib_t:* ]]; then ok "SELinux: the state directory has the module's type"
else bad "SELinux: the state directory has the module's type" "$context"; fi
while read -r target class permission; do
  if may tuna_idbroker_t "$target" "$class" "$permission"; then ok "SELinux: the broker may $permission $class $target"
  else bad "SELinux: the broker may $permission $class $target" "refused"; fi
done <<'ACCESS'
system_u:object_r:http_port_t:s0 tcp_socket name_connect
system_u:system_r:tuna_idbroker_t:s0 tcp_socket connect
system_u:system_r:tuna_idbroker_t:s0 udp_socket connect
system_u:object_r:net_conf_t:s0 file read
system_u:object_r:cert_t:s0 file read
system_u:object_r:tuna_idbroker_var_lib_t:s0 file create
system_u:object_r:tuna_idbroker_var_lib_t:s0 file rename
system_u:object_r:tuna_idbroker_var_lib_t:s0 file unlink
system_u:object_r:tuna_idbroker_var_lib_t:s0 dir rmdir
system_u:object_r:tpm_device_t:s0 chr_file getattr
system_u:object_r:tpm_device_t:s0 chr_file open
system_u:object_r:tpm_device_t:s0 chr_file read
system_u:object_r:tpm_device_t:s0 chr_file write
system_u:object_r:tpm_device_t:s0 chr_file ioctl
ACCESS
# The security-key helper is not installed here, so ask the policy.
if connectto tuna_idbroker_t tuna_idfido_t; then ok "SELinux: the broker may connect to the security-key helper"
else bad "SELinux: the broker may connect to the security-key helper" "refused"; fi
for domain in sshd_session_t local_login_t; do
  if connectto "$domain" tuna_idfido_t; then bad "SELinux: $domain may not connect to the security-key helper" "allowed"
  else ok "SELinux: $domain may not connect to the security-key helper"; fi
done
while read -r target class permission; do
  if may tuna_idfido_t "$target" "$class" "$permission"; then ok "SELinux: the helper may $permission $class $target"
  else bad "SELinux: the helper may $permission $class $target" "refused"; fi
done <<'ACCESS'
system_u:object_r:usb_device_t:s0 chr_file read
system_u:object_r:usb_device_t:s0 chr_file write
system_u:object_r:tuna_idfido_lock_t:s0 file lock
ACCESS
resolves "C5: $NAME still resolves beside the broker"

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
# sshd says this only after the password was right. It then closes the connection
# without a "Permission denied".
ssh_account_refused() { # NAME USER PASSWORD
  local before said=false
  before=$(journal_cursor)
  [ -n "$before" ] || die "the journal has no cursor"
  ssh_login "$2" "$3"
  for _ in $(seq 10); do
    if journalctl -b --after-cursor="$before" --no-pager -o cat |
      grep -F "Access denied for user $2 by PAM account configuration" >/dev/null; then said=true; break; fi
    sleep 0.5
  done
  if [ "$SSH_RC" -eq 255 ] && [ -z "$SSH_OUT" ] && [ "$said" = true ]; then ok "$1"
  else bad "$1" "exit $SSH_RC, want 255 and the account step's refusal in sshd's journal" "stdout: $SSH_OUT"$'\n'"stderr: $SSH_ERR"; fi
}
journal_cursor() { journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p'; }
diruser_unknown="Authenticate .*user=\"$DIRUSER\" -> UserUnknown"
# First without sshd: the broker answers a caller that SELinux does not confine.
cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
check "C1: pamtester: $NAME logs in" 0 "$DIRUSER_PW" tuna-sssd "$DIRUSER" authenticate acct_mgmt
if in_journal "$diruser_unknown" "$cursor"; then ok "C1: pamtester: tuna-idbroker answered UserUnknown for $NAME"
else bad "C1: pamtester: tuna-idbroker answered UserUnknown for $NAME" "not in its journal" "$(broker_journal)"; fi

cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
ssh_login "$DIRUSER" wrong
# ssh exits with 255 for a lost connection too, so its message counts.
if [ "$SSH_RC" -eq 255 ] && [ -z "$SSH_OUT" ] && grep -q 'Permission denied' <<<"$SSH_ERR"
then ok "C1: ssh, Fedora's PAM file: $NAME, wrong password"
else bad "C1: ssh, Fedora's PAM file: $NAME, wrong password" "exit $SSH_RC" "stdout: $SSH_OUT"$'\n'"stderr: $SSH_ERR"; fi
ssh_accepted "C1: ssh, Fedora's PAM file: $NAME logs in" "$DIRUSER" "$DIRUSER_PW"
ssh_accepted "C1: ssh, Fedora's PAM file: local user logs in" bob "local pw"
[ "$DIRECTORY" != ipa ] ||
  ssh_account_refused "C1: ssh, Fedora's PAM file: ipadenied, refused by HBAC" "$DENIED" "$DENIED_PW"
# sshd and login are confined, unlike pamtester above: this needs dist/selinux.
# Without the broker's answer the logins work all the same, through pam_sss.
broker_answered() { # NAME: since $cursor
  local denials
  if in_journal "$diruser_unknown" "$cursor"; then ok "$1"; return; fi
  denials=$(timeout 20 ausearch --input-logs -m AVC -ts boot 2>/dev/null | grep -E 'tuna[-_]auth')
  bad "$1" "not in its journal" "AVC denials: ${denials:-none for tuna-auth}"$'\n'"$(broker_journal)"
}
broker_answered "C1: ssh: tuna-idbroker answered UserUnknown for $NAME"

# ---- C1: console, through the packaged getty unit and PAM file. SELinux domains
# as on a real console: getty_t, then local_login_t.
phase "C1: console login"
serial_port() { # PCI_SLOT: the name of the port that sssd-vm.sh put there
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
console() { # NAME USER PASSWORD shell|incorrect|refused
  local out rc unit=serial-getty@$GETTY_PORT.service
  out=$(CONSOLE_PW=$3 timeout -k 2 45 python3 /t/console-login.py --line "$PERSON_PORT" "$GETTY_PORT" "$2" "$4" 2>&1); rc=$?
  if [ "$rc" -eq 0 ]; then ok "$1"; return; fi
  # login's own messages belong to the session's unit once there is one.
  bad "$1" "exit $rc, want 0" "$(redact <<<"$out")"$'\n'"journal of the getty and login:"$'\n'"$(
    timeout 10 journalctl -b --after-cursor="$cursor" --no-pager -o short-monotonic \
      "_SYSTEMD_UNIT=$unit" + "UNIT=$unit" + SYSLOG_IDENTIFIER=login | tail -n 40 | redact)"
}
console "C1: console, Fedora's PAM file: $NAME, wrong password"       "$DIRUSER" wrong        incorrect
console "C1: console, Fedora's PAM file: $NAME logs in, gets a shell" "$DIRUSER" "$DIRUSER_PW" shell
console "C1: console, Fedora's PAM file: local user logs in"           bob       "local pw"   shell
[ "$DIRECTORY" != ipa ] ||
  console "C1: console, Fedora's PAM file: ipadenied, refused by HBAC" "$DENIED" "$DENIED_PW" refused
broker_answered "C1: console: tuna-idbroker answered UserUnknown for $NAME"

# ---- C1: GDM, through the packaged unit, greeter and PAM file, password only.
phase "C1: GDM login"
for module in virtio-gpu uinput; do
  modprobe "$module" || die "the VM's kernel has no module $module: GDM cannot be tested"
done
# No user list, so that the greeter asks for a user name. Without switchable
# authentication the greeter uses gdm-password, not gdm-switchable-auth.
mkdir -p /etc/dconf/db/gdm.d
cat >/etc/dconf/db/gdm.d/90-tunatest <<'CONF'
[org/gnome/login-screen]
disable-user-list=true
enable-switchable-authentication=false
enable-fingerprint-authentication=false
enable-smartcard-authentication=false
CONF
timeout 60 dconf update || die "dconf update failed"
# Debug: the session worker then logs each prompt of PAM, which says when the
# greeter is about to ask for the password.
printf '[daemon]\nInitialSetupEnable=false\n\n[debug]\nEnable=true\n' >/etc/gdm/custom.conf
# Fedora's files are vendor files in /usr/lib/pam.d: a copy in /etc/pam.d takes
# their place. The only changes: the auth and account lines that use
# password-auth, for auth in the substack that gdm-password names.
gdm_pam() { # FILE SED_EXPRESSION LINE_PATTERN
  [ -e "/etc/pam.d/$1" ] || cp "/usr/lib/pam.d/$1" /etc/pam.d/ || die "there is no PAM file $1"
  cp "/etc/pam.d/$1" "$RUN/$1.pam"
  sed -i -E "$2" "/etc/pam.d/$1"
  [ "$(grep -cE "$3" "/etc/pam.d/$1")" = 1 ] && [ "$(diff "$RUN/$1.pam" "/etc/pam.d/$1" | grep -c '^>')" = 1 ] ||
    { cat "/etc/pam.d/$1"; die "Fedora's $1 PAM file is not as expected"; }
}
gdm_pam gdm-password 's/^(account[[:space:]]+include[[:space:]]+)password-auth[[:space:]]*$/\1tuna-sssd/' \
  '^account[[:space:]].*[[:space:]]tuna-sssd$'
gdm_pam gdm-password-auth-substack 's/^(auth[[:space:]]+(substack|include)[[:space:]]+)password-auth[[:space:]]*$/\1tuna-sssd/' \
  '^auth[[:space:]].*[[:space:]]tuna-sssd$'
grep -qE '^auth[[:space:]]+(substack|include)[[:space:]]+gdm-password-auth-substack[[:space:]]*$' /etc/pam.d/gdm-password ||
  { cat /etc/pam.d/gdm-password; die "gdm-password does not use gdm-password-auth-substack"; }
# A desktop session without a home directory would end at once.
timeout 30 mkhomedir_helper "$DIRUSER" || die "cannot make $DIRUSER's home directory"
restorecon -RF /etc/pam.d /etc/gdm /etc/dconf /home || die "cannot label GDM's files"

coproc KEYBOARD { exec python3 /t/gdm-keyboard.py; }
read -r -t 60 reply <&"${KEYBOARD[0]}" && [ "$reply" = ready ] || die "cannot make the virtual keyboard"
keyboard() { # COMMAND: in no argument, as it may hold a password
  local reply
  printf '%s\n' "$1" >&"${KEYBOARD[1]}" && read -r -t 30 reply <&"${KEYBOARD[0]}" && [ "$reply" = "done" ] ||
    die "the virtual keyboard stopped"
}
since() { journalctl -b --after-cursor="$cursor" --no-pager -o cat; }
seen() { since | grep -E -- "$1" >/dev/null; }
wait_seen() { # SECONDS PATTERN: in the journal after $cursor
  local end=$((SECONDS + $1))
  until seen "$2"; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 0.5
  done
}
gdm_sessions() { # UID: that user's logind sessions from gdm-password
  local id
  for id in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    [ "$(loginctl show-session "$id" -p User -p Service 2>/dev/null | sort | tr '\n' ' ')" != "Service=gdm-password User=$1 " ] ||
      echo "$id"
  done
}
password_prompt="received pam message of type 1 with payload 'Password"
# Restarts GDM, types USER at its greeter until PAM is at work for that user, and
# types PASSWORD at the password prompt. Sets $cursor before the user name.
gdm_type() { # USER PASSWORD
  local attempt end asked="Authenticate .*user=\"${1//./\\.}\" ->"
  timeout 90 systemctl stop gdm.service || die "gdm.service does not stop"
  systemctl reset-failed gdm.service 2>/dev/null
  cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
  timeout 90 systemctl start gdm.service || die "gdm.service did not start"
  # The greeter is up some time after its session is. Until then keys are lost,
  # so: Escape, the name again, and look for what PAM and the broker say.
  wait_seen 90 'GNOME Shell started' || echo "no start message from the greeter's GNOME Shell"
  for attempt in 1 2 3 4 5 6; do
    cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
    keyboard "type $1"
    end=$((SECONDS + 15))
    while [ "$SECONDS" -lt "$end" ]; do
      # The broker's line names the user that was typed. Without any such line,
      # the prompt alone has to do: broker_answered then fails, and says why.
      if seen "$asked" || { seen "$password_prompt" && ! seen 'Authenticate .*user='; }; then
        wait_seen 10 "$password_prompt" || echo "GDM logged no password prompt for $1"
        # The greeter enables its entry only once it has the question.
        sleep 2
        keyboard "type $2"
        return 0
      fi
      sleep 0.5
    done
    echo "attempt $attempt: the greeter has not asked PAM about $1"
    keyboard esc
    sleep 2
  done
  return 1
}
gdm_fail() { # NAME WHY
  bad "$1" "$2" "$(loginctl list-sessions --no-legend 2>&1)"$'\n'"GDM's journal:"$'\n'"$(
    timeout 10 journalctl -b --after-cursor="$cursor" --no-pager -o short-monotonic | grep -iE 'gdm|pam|gnome-shell' | tail -n 60 | redact)"$'\n'"AVC denials:"$'\n'"$(
    timeout 20 ausearch --input-logs -m AVC -ts boot 2>/dev/null | tail -n 20)"
}
gdm_refused() { # NAME USER PASSWORD PAM_MESSAGE: PAM says so, and there is no session
  local uid
  uid=$(lookup id -u "$2") || die "SSSD does not resolve $2"
  if ! gdm_type "$2" "$3"; then gdm_fail "$1" "the greeter did not take the user name"
  elif ! wait_seen 30 "$4"; then gdm_fail "$1" "no '$4' in the journal"
  elif [ -n "$(gdm_sessions "$uid")" ]; then gdm_fail "$1" "there is a session"
  else ok "$1"; fi
}
gdm_accepted() { # NAME USER PASSWORD
  local uid end
  uid=$(lookup id -u "$2") || die "SSSD does not resolve $2"
  if ! gdm_type "$2" "$3"; then gdm_fail "$1" "the greeter did not take the user name"; return; fi
  end=$((SECONDS + 60))
  until [ -n "$(gdm_sessions "$uid")" ]; do
    [ "$SECONDS" -lt "$end" ] || { gdm_fail "$1" "no logind session with Service=gdm-password within 60 s"; return; }
    sleep 0.5
  done
  ok "$1"
}
user_re=${DIRUSER//./\\.}
gdm_refused "C1: GDM, gdm-password: $NAME, wrong password, no session" "$DIRUSER" wrong \
  "pam_sss\(gdm-password:auth\): authentication failure.*user=$user_re"
broker_answered "C1: GDM: tuna-idbroker answered UserUnknown for $NAME, wrong password"
if [ "$DIRECTORY" = ipa ]; then
  gdm_refused "C1: GDM, gdm-password: ipadenied, refused by HBAC, no session" "$DENIED" "$DENIED_PW" \
    "pam_sss\(gdm-password:account\): Access denied for user ${DENIED//./\\.}"
fi
gdm_accepted "C1: GDM, gdm-password: $NAME logs in, gets a logind session" "$DIRUSER" "$DIRUSER_PW"
broker_answered "C1: GDM: tuna-idbroker answered UserUnknown for $NAME"
timeout 90 systemctl stop gdm.service || die "gdm.service does not stop"
mode=$(getenforce)
if [ "$mode" = Enforcing ]; then ok "SELinux is still enforcing"; else bad "SELinux is still enforcing" "$mode"; fi

# ---- LockSession. No backend signs anybody in yet, so examples/lock_session.rs
# runs the broker's locking code in place of the broker: the shipped unit, with
# its user and sandbox, and the module's SELinux domain.
phase "LockSession"
{ useradd -m carol && echo 'carol:local pw' | chpasswd; } || die "cannot create carol"
open_session() { # USER: an ssh login that stays until it is killed
  SSH_LOGIN_PW="local pw" SSH_ASKPASS=$RUN/askpass SSH_ASKPASS_REQUIRE=force timeout -k 2 120 \
    ssh -F none -T -l "$1" -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 \
    -o ConnectTimeout=10 -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$RUN/known_hosts" \
    -o GlobalKnownHostsFile=none 127.0.0.1 sleep 100 </dev/null >/dev/null 2>&1 &
  SSH_PIDS+=($!)
}
session_paths() { # USER: the D-Bus paths of its sshd sessions
  local id
  for id in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    [ "$(loginctl show-session "$id" -p Name -p Service 2>/dev/null | sort | tr '\n' ' ')" != "Name=$1 Service=sshd " ] ||
      busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager GetSession s "$id" |
      cut -d'"' -f2
  done
}
locked() { grep -F "$1: org.freedesktop.login1.Session.Lock ()" "$RUN/signals" >/dev/null; }
SSH_PIDS=()
for user in bob bob carol; do open_session "$user"; done
end=$((SECONDS + 30))
until mapfile -t bobs < <(session_paths bob); mapfile -t carols < <(session_paths carol)
  [ "${#bobs[@]}" -ge 2 ] && [ "${#carols[@]}" -ge 1 ]; do
  [ "$SECONDS" -lt "$end" ] || die "no logind sessions for bob and carol: $(loginctl list-sessions 2>&1)"
  sleep 0.5
done
gdbus monitor --system --dest org.freedesktop.login1 >"$RUN/signals" 2>&1 &
MONITOR=$!
end=$((SECONDS + 10))
until grep -q 'is owned by' "$RUN/signals"; do
  [ "$SECONDS" -lt "$end" ] || die "gdbus does not watch logind: $(cat "$RUN/signals")"
  sleep 0.5
done
{ install -m 0755 /t/lock_session /usr/libexec/tuna-idbroker-lock-test &&
  chcon -t tuna_idbroker_exec_t /usr/libexec/tuna-idbroker-lock-test &&
  mkdir -p /etc/systemd/system/tuna-idbroker.service.d; } || die "cannot install the lock helper"
# BOB: the login's case does not matter.
printf '[Service]\nType=exec\nRestart=no\nExecStartPre=\nExecStart=\nExecStart=/usr/libexec/tuna-idbroker-lock-test BOB\n' \
  >/etc/systemd/system/tuna-idbroker.service.d/90-lock-test.conf
restorecon -RF /etc/systemd/system/tuna-idbroker.service.d
cursor=$(journal_cursor); [ -n "$cursor" ] || die "the journal has no cursor"
{ systemctl daemon-reload && timeout 60 systemctl stop tuna-idbroker.service &&
  timeout 60 systemctl start tuna-idbroker.service; } || die "the lock helper did not start: $(broker_journal)"
pid=$(systemctl show -p MainPID --value tuna-idbroker.service)
context=$(ps -o user:32=,label= -p "$pid" 2>&1)
if [[ $context == tuna-idbroker\ *:tuna_idbroker_t:* ]]; then ok "LockSession: runs as the broker's user, in its domain"
else bad "LockSession: runs as the broker's user, in its domain" "$context"; fi
end=$((SECONDS + 30))
while systemctl is-active -q tuna-idbroker.service && [ "$SECONDS" -lt "$end" ]; do sleep 0.5; done
sleep 1 # for gdbus
missed=()
for path in "${bobs[@]}"; do locked "$path" || missed+=("$path"); done
if [ "${#missed[@]}" -eq 0 ]; then ok "LockSession: logind locks every session of bob"
else bad "LockSession: logind locks every session of bob" "not ${missed[*]}" "$(cat "$RUN/signals")"$'\n'"$(
  journalctl -b --after-cursor="$cursor" --no-pager -o cat | tail -n 30 | redact)"; fi
others=()
for path in "${carols[@]}"; do ! locked "$path" || others+=("$path"); done
if [ "${#others[@]}" -eq 0 ]; then ok "LockSession: carol's session is not locked"
else bad "LockSession: carol's session is not locked" "locked ${others[*]}"; fi
kill "$MONITOR" "${SSH_PIDS[@]}" 2>/dev/null
rm -r /etc/systemd/system/tuna-idbroker.service.d /usr/libexec/tuna-idbroker-lock-test
systemctl daemon-reload

phase "done"
! grep -q '^FAIL' "$RESULTS"
