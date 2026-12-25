#!/usr/bin/bash
# Runs inside the VM that sssd-vm.sh boots for gdm-tuna.sh, as root:
#   gdm-tuna-guest.sh tuna - LIMIT -
# Signs a person of tuna-idbroker's in at stock GDM's greeter, on its
# gdm-switchable-auth service, with a virtual keyboard: gnome-shell must draw the
# broker's web login, and answer it, and then the two prompts that enrol a local
# password (hsm_type = "soft"), each seen in GDM's log before it is typed. Then it locks that session, and the lock screen
# must unlock with the password, through the broker and without asking the
# provider. The provider is mock-oidc.py. The person has
# a local account of the same name and with a UID in the broker's range, as the
# broker provisions none yet.
# Writes to the second serial port, and ends as sssd-vm-guest.sh does, with the
# result line that sssd-vm.sh needs. "=== SHOT name ===" asks for a screenshot.
# The PIN prompts, which need hsm_type = "tpm", are not covered yet (#124).
set -uo pipefail
LIMIT=$3
USER_NAME=alice@example.org
# Of this test only; gdm-keyboard.py types it with a US layout.
LOCAL_PASSWORD=Tunatest-local-1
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
  mesa-dri-drivers openssl python3 polkit audit >"$RUN/dnf.log" 2>&1 ||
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
hsm_type = "soft"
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
useradd --badname -l -u 2000300000 -m "$USER_NAME" || die "cannot create $USER_NAME"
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
cursor=$(journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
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
timeout 90 systemctl start gdm.service || die "gdm.service did not start"
# gnome-shell logs no start message in its greeter mode, so: logind's session.
greeter_session() {
  local id
  for id in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    [ "$(loginctl show-session "$id" -p Class --value 2>/dev/null)" != greeter ] || return 0
  done
  return 1
}
end=$((SECONDS + 90))
until greeter_session || [ "$SECONDS" -ge "$end" ]; do sleep 0.5; done
greeter_session || echo "logind has no greeter session"
sleep 10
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
# gnome-shell shows a button first, which has the focus, and then the address, the
# code and "Done", which is the default. It answers the broker on "Done" only,
# and the broker asks for the token only after that answer.
shot web-login-button
keyboard "type "
shot web-login-code
# From here the journal tells of the password prompts.
cursor_done=$(journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
[ -n "$cursor_done" ] || die "the journal has no cursor"
keyboard "type "
if wait_seen 30 '^POST /token 200'; then ok "GDM: gnome-shell draws the web login and answers it"
else shot web-login-unanswered; bad "GDM: gnome-shell draws the web login and answers it" "no token request"; fi
# The broker now asks for a new local password, twice. It logs nothing of this,
# so each prompt is awaited in GDM's log, and typed into only once it is there.
trail() { # CURSOR: for the annotation that gdm-tuna.sh makes of a failure
  echo "--- GDM prompt trail"
  journalctl -b --after-cursor="$1" --no-pager -o short-monotonic | gdm_prompt_trail
  echo "--- end of the trail"
}
# Requests and replies are counted from "Done", whose reply is the first.
seen_since_done() { # PATTERN COUNT [SECONDS]
  local cursor=$cursor_done
  wait_seen "${3:-30}" "$1" "$2"
}
enrolled() {
  seen_since_done "$GDM_ASKED" 1 || return 1
  shot enrol-password
  keyboard "type $LOCAL_PASSWORD"
  seen_since_done "$GDM_ASKED" 2 || return 1
  shot enrol-password-again
  keyboard "type $LOCAL_PASSWORD"
  seen_since_done "$GDM_ANSWERED" 3
}
# A third prompt would mean that a password was refused.
if enrolled && ! seen_since_done "$GDM_ASKED" 3 5; then
  ok "GDM: gnome-shell draws both enrolment prompts and answers them"
else
  shot enrolment-stopped
  bad "GDM: gnome-shell draws both enrolment prompts and answers them" \
    "$(journalctl -b --after-cursor="$cursor_done" --no-pager -o cat | gdm_enrol_stopped_at "$USER_NAME")"
  trail "$cursor_done"
  exit 1
fi

SESSION=''
signed_in() { # sets SESSION
  local id
  for id in $(loginctl list-sessions --no-legend | awk '{print $1}'); do
    [ "$(loginctl show-session "$id" -p User -p Service 2>/dev/null | sort | tr '\n' ' ')" != "Service=gdm-switchable-auth User=$USER_ID " ] ||
      { SESSION=$id; return 0; }
  done
  return 1
}
end=$((SECONDS + 60))
until signed_in || [ "$SECONDS" -ge "$end" ]; do sleep 0.5; done
if signed_in; then ok "GDM: $USER_NAME gets a session from gdm-switchable-auth"
else bad "GDM: $USER_NAME gets a session from gdm-switchable-auth" "none within 60 s"; fi
if wait_seen 5 "Authenticate .*user=\"$USER_NAME\" -> Success"; then ok "tuna-idbroker: Success for $USER_NAME"
else bad "tuna-idbroker: Success for $USER_NAME" "not in its journal"; fi
shot after-sign-in

phase "lock and unlock"
locked() { # yes|no: what gnome-shell told logind
  [ "$(loginctl show-session "$SESSION" -p LockedHint --value 2>/dev/null)" = "$1" ]
}
if [ -z "$SESSION" ]; then
  bad "GDM: the session locks" "there is no session"
  exit 1
fi
# The user's gnome-shell takes the request only once it is up, so ask again.
end=$((SECONDS + 90))
until locked yes || [ "$SECONDS" -ge "$end" ]; do
  timeout 10 loginctl lock-session "$SESSION"
  sleep 3
done
if locked yes; then ok "GDM: the session locks"
else shot not-locked; bad "GDM: the session locks" "no LockedHint within 90 s"; exit 1; fi
cursor=$(journalctl -b -n 0 --show-cursor | sed -n 's/^-- cursor: //p')
[ -n "$cursor" ] || die "the journal has no cursor"
shot lock-screen
# Any key raises the prompt, which starts PAM.
keyboard "type "
# The password goes only into a prompt that was asked for.
prompted=false
if wait_seen 30 "$GDM_ASKED"; then
  prompted=true
  shot unlock-password
  keyboard "type $LOCAL_PASSWORD"
  end=$((SECONDS + 60))
  until locked no || [ "$SECONDS" -ge "$end" ]; do sleep 0.5; done
fi
why=''
if [ "$prompted" != true ]; then why="no password prompt within 30 s"
elif ! locked no; then why="still locked after 60 s"
elif ! wait_seen 5 "^Authenticate service=\"gdm-switchable-auth\" user=\"$USER_NAME\" -> Success"; then
  why="unlocked without a Success from tuna-idbroker"
elif journalctl -b --after-cursor="$cursor" --no-pager -o cat | grep '^POST /device' >/dev/null; then
  why="the provider was asked for a device code"
fi
shot after-unlock
if [ -z "$why" ]; then ok "GDM: the lock screen accepts the local password, without the provider"
else
  bad "GDM: the lock screen accepts the local password, without the provider" \
    "$why: $(journalctl -b --after-cursor="$cursor" --no-pager -o cat | gdm_unlock_stopped_at "$USER_NAME")"
  trail "$cursor"
fi
timeout 90 systemctl stop gdm.service || die "gdm.service does not stop"

phase "done"
! grep -q '^FAIL' "$RESULTS"
