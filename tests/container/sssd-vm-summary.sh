# shellcheck shell=bash
# Sourced by sssd-ad.sh and sssd-ipa.sh. The server's logs come after the VM
# guest's output and push its failures out of the end of the job's log, so a
# failed run ends with them once more. On GitHub they are annotations too, which
# can be read without a login, unlike the log. The formats are those of
# sssd-vm-guest.sh and sssd-vm.sh.

# An error annotation is one line, and the runner cuts its message at 4096
# characters: the callers keep below that. Prints nothing without a TEXT.
vm_annotate() { # TITLE TEXT: no ':' or ',' in the title
  [ -n "$2" ] || return 0
  local text=${2//'%'/%25}
  text=${text//$'\r'/%0D}
  echo "::error title=$1::${text//$'\n'/%0A}"
}

vm_summary() { # LOG PASSWORD_DIR: nothing without a LOG, as with the container client
  [ -s "$1" ] || return 0
  local file args=(-e 's/local pw/[password]/gI') failed ending journal denials
  for file in "$2"/*.pw; do [ ! -s "$file" ] || args+=(-e "s/$(cat "$file")/[password]/gI"); done
  failed=$(grep '^FAIL' "$1" | sed "${args[@]}" | cut -c1-600)
  # Not every failure has such a line: not die, the guest's time limit, a
  # kernel panic. Their reasons are the last lines before the guest's logs,
  # or before sssd-vm.sh's end if there are none, and that script's last line.
  ending=$({
    grep '^=== guest:' "$1" | tail -n 1
    sed -E '/^(--- tuna-idbroker journal$|=== VM: end)/,$d' "$1" | tail -n 10
    grep '^=== RESULT' "$1"
    tail -n 1 "$1"
  } | sed "${args[@]}" | cut -c1-600)
  # journalctl -o cat: nothing in a message says that it is the broker's.
  journal=$(awk '/^(---|===) / { on = /^--- tuna-idbroker journal$/; next } on' "$1" |
    tail -n 20 | sed "${args[@]}" | cut -c1-600)
  denials=$(grep -E '(avc: |^type=SELINUX_ERR ).*tuna' "$1" | tail -n 30 | sed "${args[@]}" | cut -c1-600)

  echo "--- the VM guest's failures"
  [ -z "$failed" ] || printf '%s\n' "$failed"
  printf '%s\n' "-- the end of the run" "$ending" "-- the broker's journal" "$journal" \
    "-- SELinux denials" "$denials"

  [ "${GITHUB_ACTIONS:-}" = true ] || return 0
  # The first failures and the last of everything else. The start of an AVC
  # line says only when; its end has the contexts and the class.
  vm_annotate "VM guest failed checks" "$(head -n 15 <<<"$failed" | cut -c1-250)"
  vm_annotate "VM guest end of the run" "$(cut -c1-250 <<<"$ending")"
  vm_annotate "VM guest SELinux denials" \
    "$(tail -n 10 <<<"$denials" | sed -E 's/^type=[A-Z_]+ msg=audit\(.*\) *: *(avc:)/\1/' | cut -c1-400)"
  vm_annotate "VM guest broker journal" "$(tail -n 15 <<<"$journal" | cut -c1-250)"
}
