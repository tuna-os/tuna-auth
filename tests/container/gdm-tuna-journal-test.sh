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
check "the lock screen ran another service" "GDM ran gdm-password at the lock screen, and tuna-idbroker answered nothing" \
  "$(pam gdm-password "$u" | unlocked)"
check "PAM ran, but the broker has no verdict" \
  "GDM ran gdm-switchable-auth at the lock screen, and tuna-idbroker answered nothing" \
  "$(pam gdm-switchable-auth "$u" | unlocked)"
check "the lock screen started nothing, with gnome-shell's error" \
  "the lock screen started no PAM service for the name; JS ERROR: boom" \
  "$({ echo 'JS ERROR: boom'; echo 'JS ERROR: later'; } | unlocked)"
exit "$failed"
