# shellcheck shell=bash
# Sourced by sssd-ad.sh and sssd-ipa.sh. The server's logs come after the VM
# guest's output and push its failures out of the end of the job's log, so a
# failed run ends with them once more. The formats are those of
# sssd-vm-guest.sh and sssd-vm.sh.
vm_summary() { # LOG PASSWORD_DIR: nothing without a LOG, as with the container client
  [ -s "$1" ] || return 0
  local file args=(-e 's/local pw/[password]/gI')
  for file in "$2"/*.pw; do [ ! -s "$file" ] || args+=(-e "s/$(cat "$file")/[password]/gI"); done
  echo "--- the VM guest's failures"
  {
    grep '^FAIL' "$1"
    # Not every failure has such a line: not die, the guest's time limit, a
    # kernel panic. Their reasons are the last lines before the guest's logs,
    # or before sssd-vm.sh's end if there are none, and that script's last line.
    echo "-- the end of the run"
    grep '^=== guest:' "$1" | tail -n 1
    sed -E '/^(--- tuna-idbroker journal$|=== VM: end)/,$d' "$1" | tail -n 10
    grep '^=== RESULT' "$1"
    tail -n 1 "$1"
    # journalctl -o cat: nothing in a message says that it is the broker's.
    echo "-- the broker's journal"
    awk '/^(---|===) / { on = /^--- tuna-idbroker journal$/; next } on' "$1" | tail -n 20
    echo "-- SELinux denials"
    grep -E '(avc: |^type=SELINUX_ERR ).*tuna' "$1" | tail -n 30
  } | sed "${args[@]}" | cut -c1-600
}
