# shellcheck shell=bash
# Sourced by sssd-ad.sh and sssd-ipa.sh. The server's logs come after the VM
# guest's output and push its failures out of the end of the job's log, so a
# failed run ends with them once more.
vm_summary() { # LOG PASSWORD_DIR: nothing without a LOG, as with the container client
  [ -s "$1" ] || return 0
  local file args=(-e 's/local pw/[password]/gI')
  for file in "$2"/*.pw; do [ ! -s "$file" ] || args+=(-e "s/$(cat "$file")/[password]/gI"); done
  echo "--- the VM guest's failures"
  {
    grep '^FAIL' "$1"
    grep -E 'tuna-idbroker(\.service|-pam\.socket)?:' "$1" | tail -n 20
    grep -E 'avc: .*tuna' "$1" | tail -n 30
  } | sed "${args[@]}" | cut -c1-600
}
