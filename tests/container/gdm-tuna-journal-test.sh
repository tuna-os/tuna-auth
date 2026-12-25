#!/usr/bin/bash
# Tests gdm-tuna-journal.sh on made-up journals. Needs neither KVM nor GDM.
#
#   tests/container/gdm-tuna-journal-test.sh
set -uo pipefail
# shellcheck source=tests/container/gdm-tuna-journal.sh
. "$(dirname "$0")/gdm-tuna-journal.sh"
failed=0
check() { # NAME WANTED GOT
  if [ "$2" = "$3" ]; then echo "ok   $1"
  else printf 'FAIL %s\n  wanted: %s\n  got:    %s\n' "$1" "$2" "$3"; failed=1; fi
}
u=alice@example.org
pam() { echo "GdmSessionWorker: initializing PAM; service=$1 username=$2 seat=seat0"; }
stopped() { gdm_stopped_at "$u"; }

check "another service ran for the name" \
  "GDM ran gdm-password for the name, not gdm-switchable-auth" \
  "$(pam gdm-password "$u" | stopped)"
check "the switchable conversation ended before PAM" \
  "GDM started the gdm-switchable-auth conversation, but ran no PAM for it" \
  "$({ echo 'GdmSession: starting conversation gdm-switchable-auth for session (0x1)'; pam gdm-password "$u"; } | stopped)"
check "no service started for the name" \
  "GDM started no service for the name: the greeter did not take it" \
  "$(pam gdm-launch-environment gdm-greeter | stopped)"
check "PAM ran the switchable service" \
  "no device authorization, though GDM ran PAM: service=gdm-switchable-auth username=$u seat=seat0" \
  "$(pam gdm-switchable-auth "$u" | stopped)"
check "no PAM service" "GDM does not find the PAM service gdm-switchable-auth" \
  "$(echo 'GdmSessionWorker: PAM service gdm-switchable-auth was not found in search path' | stopped)"

attempt() { # POINTER PID
  echo "GdmSession: starting conversation gdm-switchable-auth for session ($1)"
  echo "GdmSession: Worker job exited: 1"
  echo "GdmSession: Worker job (pid:$2) died: 6"
}
daemon='GdmSession: refusing client request to start service '\''x'\''
GdmSession: conversation gdm-password started more than once'
check "the daemon's lines, each once, before gnome-shell's errors" \
  "GdmSession: starting conversation gdm-switchable-auth for session
GdmSession: Worker job exited: 1
GdmSession: Worker job (pid:N) died: 6
$daemon
JS ERROR: boom" \
  "$({ echo 'JS ERROR: boom'; attempt 0xa1 10; attempt 0xb2 11; echo "$daemon"; echo unrelated; } | gdm_highlights)"
unlocked() { gdm_unlock_stopped_at "$u"; }
verdict() { echo "Authenticate service=\"$1\" user=\"$u\" -> $2"; }
check "the broker's last answer at the lock screen" \
  "tuna-idbroker answered: service=\"gdm-switchable-auth\" user=\"$u\" -> AuthErr" \
  "$({ pam gdm-switchable-auth "$u"; verdict gdm-switchable-auth Success; verdict gdm-switchable-auth AuthErr; } | unlocked)"
check "the lock screen ran another service" \
  "GDM ran gdm-password at the lock screen, and tuna-idbroker answered nothing (prompts sent: 0, answered: 0)" \
  "$(pam gdm-password "$u" | unlocked)"
asked() { echo "GdmSession: custom JSON request for service 'gdm-switchable-auth'"; }
answered() { echo "GdmSession: user replied with custom JSON"; }
check "PAM ran, but the broker has no verdict" \
  "GDM ran gdm-switchable-auth at the lock screen, and tuna-idbroker answered nothing (prompts sent: 1, answered: 0)" \
  "$({ pam gdm-switchable-auth "$u"; asked; } | unlocked)"
check "the lock screen started nothing, with gnome-shell's error" \
  "the lock screen started no PAM service for the name; JS ERROR: boom" \
  "$({ echo 'JS ERROR: boom'; echo 'JS ERROR: later'; } | unlocked)"

# The journal since "Done" of the web login: its answer is the first one.
enrolled() { gdm_enrol_stopped_at "$u"; }
keys() { echo "GET /jwks 200"; }
check "no token taken" \
  "the broker did not fetch the provider's keys, and no password prompt was sent" \
  "$(answered | enrolled)"
check "no first prompt" \
  "the broker fetched the provider's keys, but no password prompt was sent" \
  "$({ answered; keys; } | enrolled)"
check "the first prompt left open" "the first password prompt was sent, and not answered" \
  "$({ answered; keys; asked; } | enrolled)"
check "no second prompt" "the first password prompt was answered, and no second one was sent" \
  "$({ answered; keys; asked; answered; } | enrolled)"
check "the second prompt left open" "the second password prompt was sent, and not answered" \
  "$({ answered; keys; asked; answered; asked; } | enrolled)"
check "both answered, with the broker's verdict" \
  "both password prompts were answered; tuna-idbroker answered: service=\"gdm-switchable-auth\" user=\"$u\" -> Success" \
  "$({ answered; keys; asked; answered; asked; answered; verdict gdm-switchable-auth Success; } | enrolled)"
check "a password that was asked for again, with gnome-shell's error" \
  "3 password prompts were sent, not 2; JS ERROR: boom" \
  "$({ answered; keys; asked; answered; asked; answered; asked; echo 'JS ERROR: boom'; } | enrolled)"

# With a PIN, four prompts: the password twice, then the PIN twice.
four() { gdm_enrol_stopped_at "$u" 4; }
two_answered() { answered; keys; asked; answered; asked; answered; }
check "no PIN prompt" "the second enrolment prompt was answered, and no third one was sent" \
  "$(two_answered | four)"
check "the PIN's repeat left open" "the fourth enrolment prompt was sent, and not answered" \
  "$({ two_answered; asked; answered; asked; } | four)"
check "all four answered" "all 4 enrolment prompts were answered" \
  "$({ two_answered; asked; answered; asked; answered; } | four)"
check "a fifth prompt" "5 enrolment prompts were sent, not 4" \
  "$({ two_answered; asked; answered; asked; answered; asked; } | four)"

check "the trail keeps GDM's, gnome-shell's and the provider's lines, in order and repeated" \
  "1.5 gdm[1]: $(asked)
2.0 gnome-shell[2]: Received unexpected JSON message
3.0 python3[3]: GET /jwks 200
4.0 gdm[1]: $(asked)" \
  "$({ echo "[    1.5] host gdm[1]: $(asked)"
    echo '[    2.0] host gnome-shell[2]: Received unexpected JSON message'
    echo '[    2.5] host systemd[1]: unrelated'
    echo '[    3.0] host python3[3]: GET /jwks 200'
    echo "[    4.0] host gdm[1]: $(asked)"; } | gdm_prompt_trail)"
# AccountsService's users, from a stand-in for busctl.
stub=$(mktemp -d)
trap 'rm -rf "$stub"' EXIT
cat >"$stub/busctl" <<'SH'
#!/usr/bin/bash
case "$*" in
  *ListCachedUsers) echo 'ao 2 "/org/freedesktop/Accounts/User1000" "/org/freedesktop/Accounts/User2000300000"' ;;
  *User1000\ *UserName) echo 's "fedora"' ;;
  *User1000\ *Locked) echo 'b true' ;;
  *UserName) echo 's "alice@example.org"' ;;
  *) echo 'b false' ;;
esac
SH
chmod +x "$stub/busctl"
check "each cached user, with what hides one from the greeter's list" \
  "fedora Locked=true SystemAccount=false
$u Locked=false SystemAccount=false" \
  "$(PATH=$stub:$PATH gdm_cached_users)"
printf '#!/usr/bin/bash\nexit 1\n' >"$stub/busctl"
check "AccountsService does not answer" failed "$(PATH=$stub:$PATH gdm_cached_users || echo failed)"
exit "$failed"
