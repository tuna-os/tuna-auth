#!/usr/bin/bash
# Stock GDM and gnome-shell 51 against tuna-idbroker, in a Fedora VM with a mock
# OpenID Connect provider: see gdm-tuna-guest.sh.
# Needs a /dev/kvm that this user can read and write, and podman or docker.
#
#   tests/container/gdm-tuna.sh [TARGET_DIR]
#
# Screenshots go to $GDMTEST_OUT, by default TARGET_DIR/gdm-screenshots. A failed
# run on GitHub ends with annotations, which can be read without a login.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tests/container/sssd-vm-summary.sh
. tests/container/sssd-vm-summary.sh
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
OUT=${GDMTEST_OUT:-$TARGET/gdm-screenshots}
IMAGE=quay.io/fedora/fedora:45
ENGINE=$(command -v podman || command -v docker) || { echo "needs podman or docker" >&2; exit 2; }
LIMIT=1500
{ [ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || { echo "needs KVM" >&2; exit 2; }

cargo build -p pam_tuna --lib
# tpm: the guest's PIN steps need hsm_type = "tpm".
cargo build -p tuna-idbroker --features tpm --bins

work=$(mktemp -d) name=tuna-gdm-$$
# shellcheck disable=SC2329 # the trap below calls it
cleanup() { "$ENGINE" rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp "$TARGET/debug/libpam_tuna.so" "$work/pam_tuna.so"
cp -r dist "$work/dist"
cp "$TARGET/debug/tuna-idbroker" tests/container/sssd-vm.sh tests/container/gdm-tuna-guest.sh \
  tests/container/gdm-tuna-journal.sh tests/container/gdm-keyboard.py tests/container/mock-oidc.py "$work/"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

rc=0
timeout --foreground -k 5 $((LIMIT + 30)) "$ENGINE" run --name "$name" --device /dev/kvm \
  -v "$work:/t:ro,z" -v "$OUT:/out:z" "$IMAGE" bash /t/sssd-vm.sh tuna - "$LIMIT" 2>&1 |
  tee "$work/client.log" || rc=$?
# What vm_summary leaves out: GDM's part, and the denials that do not name tuna,
# as those of xdm_t need not. At most 4096 characters each.
section() { # HEADING_PATTERN: its lines in the guest's output
  awk -v heading="^--- $1" '/^(---|===) / { on = $0 ~ heading; next } on' "$work/client.log"
}
if [ "$rc" -ne 0 ]; then
  vm_summary "$work/client.log" "$work" || true
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    # From the start: the versions, the settings and the first attempt.
    vm_annotate "GDM journal highlights" "$(section 'GDM highlights$' | head -n 30 | cut -c1-130)"
    # Of a password prompt that stayed open, if the run got to one.
    vm_annotate "GDM prompt trail" "$(section 'GDM prompt trail$' | cut -c1-180)"
    vm_annotate "GDM SELinux denials" "$(section 'SELinux: ' | grep -E '(avc: |^type=SELINUX_ERR )' |
      tail -n 10 | sed -E 's/^type=[A-Z_]+ msg=audit\(.*\) *: *(avc:)/\1/' | cut -c1-400)"
  fi
fi
exit "$rc"
