# shellcheck shell=bash
# What gdm-tuna-guest.sh says about a sign-in from the journal, which it gives on
# stdin (`journalctl -o cat`). Sourced; gdm-tuna-journal-test.sh tests it.

# How far GDM got with the typed name, for a failed check.
gdm_stopped_at() { # USER
  local log line
  log=$(cat)
  if grep -q 'PAM service gdm-switchable-auth was not found' <<<"$log"; then
    echo "GDM does not find the PAM service gdm-switchable-auth"
  elif line=$(grep -E 'initializing PAM; service=gdm-switchable-auth' <<<"$log" | tail -n 1) && [ -n "$line" ]; then
    echo "no device authorization, though GDM ran PAM: ${line#*initializing PAM; }"
  elif grep -q 'starting conversation gdm-switchable-auth' <<<"$log"; then
    echo "GDM started the gdm-switchable-auth conversation, but ran no PAM for it"
  elif line=$(grep -F -- " username=$1 " <<<"$log" | grep -E 'initializing PAM; service=' | tail -n 1) &&
    [ -n "$line" ]; then
    line=${line#*service=}
    echo "GDM ran ${line%% *} for the name, not gdm-switchable-auth"
  else
    echo "GDM started no service for the name: the greeter did not take it"
  fi
}

# Why the lock screen did not accept the password, from the journal since the lock.
gdm_unlock_stopped_at() { # USER
  local log line why
  log=$(cat)
  if line=$(grep -E "^Authenticate .*user=\"$1\" -> " <<<"$log" | tail -n 1) && [ -n "$line" ]; then
    why="tuna-idbroker answered: ${line#Authenticate }"
  elif line=$(grep -F -- " username=$1 " <<<"$log" | grep -E 'initializing PAM; service=' | tail -n 1) &&
    [ -n "$line" ]; then
    line=${line#*service=}
    why="GDM ran ${line%% *} at the lock screen, and tuna-idbroker answered nothing"
  else
    why="the lock screen started no PAM service for the name"
  fi
  line=$(grep -m 1 -E 'JS ERROR' <<<"$log")
  echo "$why${line:+; $line}"
}

# The lines that say where a sign-in stopped, for an annotation: GDM's and PAM's,
# then gnome-shell's errors. Each once, without what differs between attempts, so
# that the first attempt's stay within the annotation's size.
gdm_highlights() {
  local log
  log=$(sed -E 's/ ?\(0x[0-9a-f]+\)//; s/pid:[0-9]+/pid:N/')
  {
    grep -E 'GdmSessionWorker: (initializing PAM|found PAM service|PAM service|authenticat)|GdmSession: (starting conversation|stopping (old )?conversation|refusing client request|conversation .* started more than once|Worker job)|pam_tuna|PAM (unable|adding faulty)|pam_[a-z_]+\(gdm-' <<<"$log"
    grep -E 'JS ERROR|-CRITICAL' <<<"$log"
  } | awk '!seen[$0]++'
}
