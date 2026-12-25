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

# The greeter's prompts, as GDM's daemon logs each request and reply with debug on.
GDM_ASKED='GdmSession: custom JSON request for service'
GDM_ANSWERED='GdmSession: user replied with custom JSON'

# tuna-idbroker's last answer for USER in LOG. Fails without one.
gdm_verdict() { # USER LOG
  local line
  line=$(grep -E "^Authenticate .*user=\"$1\" -> " <<<"$2" | tail -n 1)
  [ -n "$line" ] && echo "tuna-idbroker answered: ${line#Authenticate }"
}

# REASON, and gnome-shell's first error in LOG.
gdm_with_error() { # REASON LOG
  local line
  line=$(grep -m 1 -E 'JS ERROR' <<<"$2")
  echo "$1${line:+; $line}"
}

# How far an enrolment got, from the journal since just before "Done" of the web
# login: the first answer in it is that one. PROMPTS: 2 for a local password, the
# default, and 4 for a password and a PIN.
gdm_enrol_stopped_at() { # USER [PROMPTS]
  local log asked answered why verdict wanted=${2:-2} noun=password
  local nth=(no first second third fourth)
  [ "$wanted" = 2 ] || noun=enrolment
  log=$(cat)
  asked=$(grep -c -F -- "$GDM_ASKED" <<<"$log")
  answered=$(grep -c -F -- "$GDM_ANSWERED" <<<"$log")
  if [ "$asked" = 0 ]; then
    if grep -q '^GET /jwks 200' <<<"$log"; then
      why="the broker fetched the provider's keys, but no password prompt was sent"
    else
      why="the broker did not fetch the provider's keys, and no password prompt was sent"
    fi
  elif [ "$asked" -gt "$wanted" ]; then why="$asked $noun prompts were sent, not $wanted"
  elif [ "$answered" -le "$asked" ]; then why="the ${nth[asked]} $noun prompt was sent, and not answered"
  elif [ "$asked" -lt "$wanted" ]; then
    why="the ${nth[asked]} $noun prompt was answered, and no ${nth[asked + 1]} one was sent"
  elif [ "$wanted" = 2 ]; then why="both password prompts were answered"
  else why="all $wanted enrolment prompts were answered"
  fi
  ! verdict=$(gdm_verdict "$1" "$log") || why="$why; $verdict"
  gdm_with_error "$why" "$log"
}

# Why the lock screen did not accept the password, from the journal since the lock.
gdm_unlock_stopped_at() { # USER
  local log line why
  log=$(cat)
  if why=$(gdm_verdict "$1" "$log"); then
    :
  elif line=$(grep -F -- " username=$1 " <<<"$log" | grep -E 'initializing PAM; service=' | tail -n 1) &&
    [ -n "$line" ]; then
    line=${line#*service=}
    why="GDM ran ${line%% *} at the lock screen, and tuna-idbroker answered nothing"
    why="$why (prompts sent: $(grep -c -F -- "$GDM_ASKED" <<<"$log"), answered: $(grep -c -F -- "$GDM_ANSWERED" <<<"$log"))"
  else
    why="the lock screen started no PAM service for the name"
  fi
  gdm_with_error "$why" "$log"
}

# The end of what led to a prompt that stayed open, from `journalctl -o
# short-monotonic`: GDM's, PAM's, gnome-shell's and the mock provider's lines,
# in order and with repeats, without the host's name.
gdm_prompt_trail() {
  grep -E 'gnome-shell\[[0-9]+\]|custom JSON|pam_tuna|GdmSessionWorker: (initializing PAM|authenticat)|: (GET|POST) /[^ ]* [0-9]{3}$' |
    sed -E 's/^\[ *([0-9.]+)\] [^ ]+ /\1 /' | tail -n 20
}

# AccountsService's cached users, a line each, with the two properties for which
# gnome-shell's UserList.addUser() leaves a user out of the greeter's list.
# Fails if AccountsService does not answer.
gdm_cached_users() {
  local reply paths path property value line
  local service=org.freedesktop.Accounts
  reply=$(timeout 30 busctl call "$service" /org/freedesktop/Accounts "$service" ListCachedUsers) || return 1
  mapfile -t paths < <(grep -oE '/org/freedesktop/Accounts/User[0-9]+' <<<"$reply")
  for path in "${paths[@]}"; do
    line=''
    for property in UserName Locked SystemAccount; do
      value=$(timeout 30 busctl get-property "$service" "$path" "$service.User" "$property") || return 1
      value=${value#* } # without the type
      if [ "$property" = UserName ]; then value=${value#\"} line=${value%\"}
      else line="$line $property=$value"; fi
    done
    echo "$line"
  done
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
