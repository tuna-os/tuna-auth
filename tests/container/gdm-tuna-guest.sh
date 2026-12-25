#!/usr/bin/bash
# Runs inside the VM that sssd-vm.sh boots for gdm-tuna.sh, as root:
#   gdm-tuna-guest.sh tuna - LIMIT -
# Signs a person of tuna-idbroker's in at stock GDM's greeter, twice, on its
# gdm-switchable-auth service, with a virtual keyboard. First, with the name
# typed: gnome-shell must draw the broker's web login, and answer it. Then, with
# a local password switched on (hsm_type = "soft") and the person picked from the
# user list: the web login again, and the two prompts that enrol the password,
# each seen in GDM's log before it is typed. Then it locks that session, and the
# lock screen must unlock with the password, through the broker and without
# asking the provider. Last, with hsm_type = "tpm" and the VM's TPM, which is
# swtpm: a third sign-in enrols the password again (the change drops the soft
# record) and sets a PIN, and the lock screen must unlock with the PIN in the
# same way. The provider is mock-oidc.py. The person has a local
# account of the same name and with a UID in the broker's range, as the broker
# provisions none yet.
# The later sign-ins do not type the name, because of gnome-shell 51.2 (and its
# gnome-51 branch; 51.0 and 51.1 do not need this): _onAskQuestion() in
# js/gdm/authPrompt.js focuses the entry and only then swaps in the password
# entry, so the first password prompt after a typed name has no key focus and
# takes no keys. Picked from the list, the password entry is there from the
# start. Found by reading the source; recorded under #124.
# Writes to the second serial port, and ends as sssd-vm-guest.sh does, with the
# result line that sssd-vm.sh needs. "=== SHOT name ===" asks for a screenshot.
set -uo pipefail
LIMIT=$3
USER_NAME=alice@example.org
# Of this test only; gdm-keyboard.py types it with a US layout.
LOCAL_PASSWORD=Tunatest-local-1
LOCAL_PIN=284173
RUN=/run/tunatest
RESULTS=$RUN/results
# shellcheck source=tests/container/gdm-tuna-journal.sh
. "$(dirname "$0")/gdm-tuna-journal.sh"

if [ "$LIMIT" != checks ]; then
  exec </dev/null >/dev/ttyS1 2>&1
  stty -F /dev/ttyS1 -opost
  mkdir -m 0700 "$RUN" && touch "$RESULTS"
  timeout -k 10 "$LIMIT" bash "$0" tuna - checks -; rc=$?
  case $rc in 124 | 137) echo "stopped after $LIMIT s, in the phase named last above" ;; esac
  [ "$rc" -le 1 ] || rc=2
  pass=$(grep -c '^ok' "$RESULTS") fail=$(grep -c '^FAIL' "$RESULTS")
  echo "--- tuna-idbroker journal"; timeout 10 journalctl -b -u tuna-idbroker.service -u tuna-idbroker-pam.socket --no-pager -o cat | tail -n 60
  if [ "$rc" -ne 0 ]; then
    echo "--- mock provider journal"; timeout 10 journalctl -b -u mock-oidc.service --no-pager -o cat | tail -n 30
    echo "--- GDM and greeter journal"; timeout 10 journalctl -b --no-pager -o short-monotonic | grep -iE 'gdm|pam|gnome-shell' | tail -n 150
    # gdm-tuna.sh makes an annotation of these: what says where a sign-in stopped.
    echo "--- GDM highlights"
    rpm -q gdm gnome-shell
    # The settings as the greeter's dconf profile resolves them.
    for key in enable-switchable-authentication disable-user-list; do
      echo "$key=$(DCONF_PROFILE=gdm timeout 10 gsettings get org.gnome.login-screen "$key" 2>&1)"
    done
    timeout 10 journalctl -b --no-pager -o cat | gdm_highlights
  fi
  echo "--- SELinux: $(getenforce); all AVC denials since boot"
  timeout 20 ausearch --input-logs -m AVC,USER_AVC,SELINUX_ERR -ts boot -i 2>&1
  echo "=== RESULT exit=$rc passed=$pass failed=$fail known=0 ==="
  exit "$rc"
fi

phase() { echo "=== guest: $1 (at ${SECONDS}s)"; }
die() { echo "$1"; exit 2; }
ok() { echo "ok   $1" | tee -a "$RESULTS"; }
bad() { echo "FAIL $1 ($2)" | tee -a "$RESULTS"; }

phase "install packages"
timeout -k 10 600 dnf -y --setopt=install_weak_deps=False install gdm gnome-shell gnome-session-wayland-session \
  mesa-dri-drivers openssl python3 polkit audit tpm2-tss >"$RUN/dnf.log" 2>&1 ||
  { tail -n 60 "$RUN/dnf.log"; die "cannot install GDM (or not within 600 s)"; }
rpm -q gdm gnome-shell
[[ $(rpm -q --qf '%{VERSION}' gnome-shell) == 51.* ]] || die "this image does not have gnome-shell 51"
[ "$(getenforce)" = Enforcing ] || die "SELinux is not enforcing"

# ---- The broker, as sssd-vm-guest.sh installs it.
phase "install the broker and the provider"
{ install -D -m 0755 /t/tuna-idbroker /usr/libexec/tuna-idbroker &&
  install -D -m 0644 /t/pam_tuna.so /usr/lib64/security/pam_tuna.so &&
  install -m 0644 /t/dist/systemd/tuna-idbroker.service /t/dist/systemd/tuna-idbroker-pam.socket /etc/systemd/system/ &&
  install -D -m 0644 /t/dist/sysusers.d/tuna-idbroker.conf /usr/lib/sysusers.d/tuna-idbroker.conf &&
  mkdir -p /etc/tuna/auth.d && systemd-sysusers tuna-idbroker.conf &&
  install -D -m 0644 /t/dist/polkit-1/rules.d/50-tuna-idbroker.rules /etc/polkit-1/rules.d/50-tuna-idbroker.rules &&
  restorecon -RF /etc/polkit-1; } || die "cannot install the broker"
timeout -k 10 120 semodule -i /t/dist/selinux/tuna-auth.cil >"$RUN/semodule.log" 2>&1 ||
  { cat "$RUN/semodule.log"; die "cannot load the SELinux module (or not within 120 s)"; }
restorecon -F /usr/libexec/tuna-idbroker || die "cannot label the broker"
cat >/etc/tuna/auth.d/home.toml <<'TOML'
[[provider]]
id = "home"
kind = "oidc"
issuer = "http://127.0.0.1"
client_id = "tuna-login"
domains = ["example.org"]
allow = ["domain:example.org"]
TOML
# What gdm-switchable-auth includes: authselect's file, replaced for this test by
# the lines of dist/pam.d/tuna-only.example, except that the session ends with
# system-auth's stack and not pam_unix alone, so that a desktop gets what it needs
# (pam_systemd), and that passwords change as system-auth has it. With `debug`,
# the module logs what it returns, which says after a failure whether PAM got to it.
rm -f /etc/pam.d/switchable-auth
cat >/etc/pam.d/switchable-auth <<'PAM'
auth     [success=done user_unknown=ignore authinfo_unavail=ignore ignore=ignore default=die] pam_tuna.so debug
auth     sufficient pam_unix.so try_first_pass nullok
auth     required   pam_deny.so
account  [success=done user_unknown=ignore authinfo_unavail=ignore ignore=ignore default=die] pam_tuna.so
account  required   pam_unix.so
password include    system-auth
session  [success=ok user_unknown=ignore authinfo_unavail=ignore ignore=ignore default=bad] pam_tuna.so debug
session  include    system-auth
PAM
# The first UID of the broker's range: pam_tuna takes a Success for no account
# outside it (TUNA_UIDS in crates/pam_tuna/src/relay.rs). -l: no huge lastlog.
# -p '*': no password matches it, and the account is not locked. useradd's own
# default, '!', is locked to AccountsService, and gnome-shell leaves a locked
# user out of the user list, which the second sign-in needs.
useradd --badname -l -p '*' -u 2000300000 -m "$USER_NAME" || die "cannot create $USER_NAME"
USER_ID=$(id -u "$USER_NAME")
restorecon -RF /usr/lib64/security/pam_tuna.so /etc/systemd/system /usr/lib/sysusers.d/tuna-idbroker.conf \
  /etc/tuna /etc/pam.d /home || die "cannot label the files"
systemd-run --quiet --unit=mock-oidc python3 /t/mock-oidc.py 80 tuna-login "$USER_NAME" || die "cannot start the provider"
{ systemctl daemon-reload && timeout 60 systemctl start tuna-idbroker-pam.socket; } || die "the broker's socket did not start"

# ---- GDM's greeter.
phase "start GDM"
for module in virtio-gpu uinput; do
  modprobe "$module" || die "the VM's kernel has no module $module: GDM cannot be tested"
done
mkdir -p /etc/dconf/db/gdm.d /etc/dconf/db/distro.d
cat >/etc/dconf/db/gdm.d/90-tunatest <<'CONF'
[org/gnome/login-screen]
disable-user-list=true
CONF
# Fedora's authselect sets these in the distro database, below gdm's, and locks
# them there (switchable authentication to false in its default profile). A lock
# beats every database above it, so override them in that one: a later file wins.
cat >/etc/dconf/db/distro.d/99-tunatest <<'CONF'
[org/gnome/login-screen]
enable-switchable-authentication=true
enable-fingerprint-authentication=false
enable-smartcard-authentication=false
CONF
timeout 60 dconf update || die "dconf update failed"
# As the greeter reads them: a lock or a later file can still win.
for want in disable-user-list=true enable-switchable-authentication=true \
  enable-fingerprint-authentication=false enable-smartcard-authentication=false; do
  got=$(DCONF_PROFILE=gdm timeout 10 gsettings get org.gnome.login-screen "${want%=*}" 2>&1)
  [ "$got" = "${want#*=}" ] ||
    die "the greeter's ${want%=*} is $got, not ${want#*=}: is it locked in /etc/dconf/db/*.d/locks?"
done
printf '[daemon]\nInitialSetupEnable=false\n\n[debug]\nEnable=true\n' >/etc/gdm/custom.conf
restorecon -RF /etc/gdm /etc/dconf || die "cannot label GDM's files"
coproc KEYBOARD { exec python3 /t/gdm-keyboard.py; }
read -r -t 60 reply <&"${KEYBOARD[0]}" && [ "$reply" = ready ] || die "cannot make the virtual keyboard"
keyboard() { # COMMAND
  local reply
  printf '%s\n' "$1" >&"${KEYBOARD[1]}" && read -r -t 30 reply <&"${KEYBOARD[0]}" && [ "$reply" = "done" ] ||
    die "the virtual keyboard stopped"
}
journal_end() { # the cursor of the journal's last entry
  journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p'
}
cursor=$(journal_end)
[ -n "$cursor" ] || die "the journal has no cursor"
wait_seen() { # SECONDS PATTERN [COUNT]: lines in the journal after $cursor
  local end=$((SECONDS + $1))
  until [ "$(journalctl -b --after-cursor="$cursor" --no-pager -o cat | grep -c -E -- "$2")" -ge "${3:-1}" ]; do
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 0.5
  done
}
shot() { # NAME: after the screen has settled, and time for the host to save it
  sleep 5
  echo "=== SHOT $1 ==="
  sleep 4
}
greeter_session() {
  local id
  for id in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    [ "$(loginctl show-session "$id" -p Class --value 2>/dev/null)" != greeter ] || return 0
  done
  return 1
}
# gnome-shell logs no start message in its greeter mode, so: logind's session.
start_gdm() {
  local end
  timeout 90 systemctl start gdm.service || die "gdm.service did not start"
  end=$((SECONDS + 90))
  until greeter_session || [ "$SECONDS" -ge "$end" ]; do sleep 0.5; done
  greeter_session || echo "logind has no greeter session"
  sleep 10
}
start_gdm
shot greeter
# How far GDM got with the typed name, for a failed check.
stopped_at() {
  journalctl -b --after-cursor="$cursor" --no-pager -o cat | gdm_stopped_at "$USER_NAME"
}

phase "web login"
# The greeter takes keys some time after its session starts. The
# provider is asked for a device code once PAM is at work for the typed name.
asked=false
for attempt in 1 2 3 4 5 6; do
  keyboard "type $USER_NAME"
  if wait_seen 20 '^POST /device 200'; then asked=true; break; fi
  echo "attempt $attempt: $(stopped_at)"
  keyboard esc
  sleep 2
done
if [ "$asked" != true ]; then
  shot no-web-login
  bad "GDM: the greeter starts the web login" "$(stopped_at)"
  exit 1
fi
ok "GDM: the greeter starts the web login"
trail() { # CURSOR: for the annotation that gdm-tuna.sh makes of a failure
  echo "--- GDM prompt trail"
  journalctl -b --after-cursor="$1" --no-pager -o short-monotonic | gdm_prompt_trail
  echo "--- end of the trail"
}
# gnome-shell shows a button first, which has the focus, and then the address, the
# code and "Done", which is the default. It answers the broker on "Done" only,
# and the broker asks for the token only after that answer.
answer_web_login() { # CHECK SHOT_PREFIX: sets cursor_done; ends the run if unanswered
  shot "$2web-login-button"
  keyboard "type "
  shot "$2web-login-code"
  # From here the journal tells of what follows "Done".
  cursor_done=$(journal_end)
  [ -n "$cursor_done" ] || die "the journal has no cursor"
  keyboard "type "
  if wait_seen 30 '^POST /token 200'; then ok "$1"
  else
    shot "$2web-login-unanswered"
    bad "$1" "no token request"
    trail "$cursor_done"
    exit 1
  fi
}
SESSION=''
signed_in() { # sets SESSION
  local id
  for id in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    [ "$(loginctl show-session "$id" -p User -p Service 2>/dev/null | sort | tr '\n' ' ')" != "Service=gdm-switchable-auth User=$USER_ID " ] ||
      { SESSION=$id; return 0; }
  done
  return 1
}
check_signed_in() { # SHOT_PREFIX [NOTE]: ends the run if either check fails
  local end=$((SECONDS + 60)) failed=false
  until signed_in || [ "$SECONDS" -ge "$end" ]; do sleep 0.5; done
  if signed_in; then ok "GDM: $USER_NAME gets a session from gdm-switchable-auth${2:-}"
  else failed=true; bad "GDM: $USER_NAME gets a session from gdm-switchable-auth${2:-}" "none within 60 s"; fi
  if wait_seen 5 "Authenticate .*user=\"$USER_NAME\" -> Success"; then ok "tuna-idbroker: Success for $USER_NAME${2:-}"
  else failed=true; bad "tuna-idbroker: Success for $USER_NAME${2:-}" "not in its journal"; fi
  shot "$1after-sign-in"
  [ "$failed" = false ] || exit 1
}
answer_web_login "GDM: gnome-shell draws the web login and answers it" ""
check_signed_in ""

# ---- Again, with a local password, which the person is asked to set.
end_session() {
  local end
  timeout 90 systemctl stop gdm.service || die "gdm.service does not stop"
  timeout 60 loginctl terminate-user "$USER_ID" || echo "loginctl terminate-user failed"
  end=$((SECONDS + 60))
  while { signed_in || greeter_session; } && [ "$SECONDS" -lt "$end" ]; do sleep 0.5; done
  ! signed_in || die "the session does not end"
  SESSION=''
}
# Starts GDM again and signs in through the web login, picked from the list.
web_login_from_list() { # LIST_SHOT SHOT_PREFIX [NOTE]
  local asked=false attempt
  cursor=$(journal_end)
  [ -n "$cursor" ] || die "the journal has no cursor"
  start_gdm
  shot "$1"
  # The list's first entry has the focus, and the person is its only one.
  for attempt in 1 2 3 4 5 6; do
    keyboard "type "
    if wait_seen 20 '^POST /device 200'; then asked=true; break; fi
    echo "attempt $attempt from the user list: $(stopped_at)"
    keyboard esc
    sleep 2
  done
  if [ "$asked" != true ]; then
    shot "$2no-web-login"
    bad "GDM: the user list starts the web login${3:-}" "$(stopped_at)"
    exit 1
  fi
  ok "GDM: the user list starts the web login${3:-}"
  answer_web_login "GDM: gnome-shell answers the web login of a listed user${3:-}" "$2"
}
# The broker now asks for each new secret twice. It logs nothing of this, so each
# prompt is awaited in GDM's log, and typed into only once it is there.
# Requests and replies are counted from "Done", whose reply is the first.
seen_since_done() { # PATTERN COUNT [SECONDS]
  local cursor=$cursor_done
  wait_seen "${3:-30}" "$1" "$2"
}
enrolled() { # (SHOT SECRET)...: one pair for each prompt, in order
  local n=0
  while [ $# -gt 0 ]; do
    n=$((n + 1))
    seen_since_done "$GDM_ASKED" "$n" || return 1
    shot "$1"
    keyboard "type $2"
    shift 2
  done
  seen_since_done "$GDM_ANSWERED" $((n + 1))
}
check_enrolment() { # CHECK SHOT_PREFIX (SHOT SECRET)...: ends the run if it fails
  local check=$1 prefix=$2 prompts
  shift 2
  prompts=$(($# / 2))
  # One more prompt would mean that a secret was refused.
  if enrolled "$@" && ! seen_since_done "$GDM_ASKED" $((prompts + 1)) 5; then ok "$check"
  else
    shot "${prefix}enrolment-stopped"
    bad "$check" "$(journalctl -b --after-cursor="$cursor_done" --no-pager -o cat |
      gdm_enrol_stopped_at "$USER_NAME" "$prompts")"
    trail "$cursor_done"
    exit 1
  fi
}
locked() { # yes|no: what gnome-shell told logind
  [ "$(loginctl show-session "$SESSION" -p LockedHint --value 2>/dev/null)" = "$1" ]
}
lock_and_unlock() { # CHECK SHOT_PREFIX UNLOCK_SHOT SECRET
  local end prompted=false why=''
  # The user's gnome-shell takes the request only once it is up, so ask again.
  end=$((SECONDS + 90))
  until locked yes || [ "$SECONDS" -ge "$end" ]; do
    timeout 10 loginctl lock-session "$SESSION"
    sleep 3
  done
  if locked yes; then ok "GDM: the session locks"
  else shot "$2not-locked"; bad "GDM: the session locks" "no LockedHint within 90 s"; exit 1; fi
  cursor=$(journal_end)
  [ -n "$cursor" ] || die "the journal has no cursor"
  shot "$2lock-screen"
  # Any key raises the prompt, which starts PAM.
  keyboard "type "
  # The secret goes only into a prompt that was asked for.
  if wait_seen 30 "$GDM_ASKED"; then
    prompted=true
    shot "$3"
    keyboard "type $4"
    end=$((SECONDS + 60))
    until locked no || [ "$SECONDS" -ge "$end" ]; do sleep 0.5; done
  fi
  if [ "$prompted" != true ]; then why="no prompt within 30 s"
  elif ! locked no; then why="still locked after 60 s"
  elif ! wait_seen 5 "^Authenticate service=\"gdm-switchable-auth\" user=\"$USER_NAME\" -> Success"; then
    why="unlocked without a Success from tuna-idbroker"
  elif journalctl -b --after-cursor="$cursor" --no-pager -o cat | grep '^POST /device' >/dev/null; then
    why="the provider was asked for a device code"
  fi
  shot "$2after-unlock"
  if [ -z "$why" ]; then ok "$1"
  else
    bad "$1" "$why: $(journalctl -b --after-cursor="$cursor" --no-pager -o cat | gdm_unlock_stopped_at "$USER_NAME")"
    trail "$cursor"
  fi
}

phase "switch the local password and the user list on"
end_session
echo 'hsm_type = "soft"' >>/etc/tuna/auth.d/home.toml
# Its socket starts it again, with the new file.
timeout 60 systemctl stop tuna-idbroker.service || die "the broker does not stop"
sed -i 's/^disable-user-list=true$/disable-user-list=false/' /etc/dconf/db/gdm.d/90-tunatest
timeout 60 dconf update || die "dconf update failed"
restorecon -RF /etc/dconf || die "cannot label GDM's files"
got=$(DCONF_PROFILE=gdm timeout 10 gsettings get org.gnome.login-screen disable-user-list 2>&1)
[ "$got" = false ] || die "the greeter's disable-user-list is $got, not false"
# Puts the person among AccountsService's cached users, which the list shows. It
# does not unlock an account: see useradd above.
timeout 30 busctl call org.freedesktop.Accounts /org/freedesktop/Accounts org.freedesktop.Accounts \
  CacheUser s "$USER_NAME" || echo "AccountsService did not cache $USER_NAME"
# The list must have the person and nobody else, for the keys below to pick them.
users=$(gdm_cached_users) || die "cannot read AccountsService's users"
[ "$(grep ' Locked=false SystemAccount=false$' <<<"$users")" = "$USER_NAME Locked=false SystemAccount=false" ] ||
  die "the user list would not have $USER_NAME alone; AccountsService's cached users: ${users:-none}"

phase "web login from the user list, and enrolment"
web_login_from_list user-list listed-
check_enrolment "GDM: gnome-shell draws both enrolment prompts and answers them" "" \
  enrol-password "$LOCAL_PASSWORD" enrol-password-again "$LOCAL_PASSWORD"
check_signed_in "listed-" " with a new local password"

phase "lock and unlock"
lock_and_unlock "GDM: the lock screen accepts the local password, without the provider" \
  "" unlock-password "$LOCAL_PASSWORD"

# ---- Again, sealed to the TPM, which also permits a PIN.
phase "switch the TPM on"
end_session
[ -c /dev/tpmrm0 ] || die "the VM has no /dev/tpmrm0"
# tpm2-tss, installed after boot, brings the group and the udev rule for it.
{ timeout 30 udevadm control --reload && timeout 30 udevadm trigger --subsystem-match=tpmrm &&
  timeout 60 udevadm settle; } || die "udev does not apply its rules to the TPM"
[ "$(stat -c %G /dev/tpmrm0)" = tss ] || die "/dev/tpmrm0 is not of the group tss: $(ls -lZ /dev/tpmrm0)"
{ install -D -m 0644 /t/dist/systemd/tuna-idbroker.service.d/tpm.conf.example \
  /etc/systemd/system/tuna-idbroker.service.d/tpm.conf &&
  restorecon -RF /etc/systemd/system/tuna-idbroker.service.d; } || die "cannot install the unit's drop-in"
sed -i 's/^hsm_type = "soft"$/hsm_type = "tpm"/' /etc/tuna/auth.d/home.toml
grep -qx 'hsm_type = "tpm"' /etc/tuna/auth.d/home.toml || die "hsm_type is not tpm"
{ systemctl daemon-reload && timeout 60 systemctl stop tuna-idbroker.service &&
  timeout 60 systemctl start tuna-idbroker.service; } || die "the broker does not start with the TPM"

phase "web login, and enrolment of a password and a PIN"
web_login_from_list tpm-user-list tpm- ", with a TPM"
check_enrolment "GDM: gnome-shell draws the password and PIN enrolment prompts and answers them" tpm- \
  tpm-enrol-password "$LOCAL_PASSWORD" tpm-enrol-password-again "$LOCAL_PASSWORD" \
  enrol-pin "$LOCAL_PIN" enrol-pin-again "$LOCAL_PIN"
check_signed_in "tpm-" " with a new password and PIN"

phase "lock, and unlock with the PIN"
lock_and_unlock "GDM: the lock screen accepts the PIN, without the provider" tpm- unlock-pin "$LOCAL_PIN"
timeout 90 systemctl stop gdm.service || die "gdm.service does not stop"

phase "done"
! grep -q '^FAIL' "$RESULTS"
