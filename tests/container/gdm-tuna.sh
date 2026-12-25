#!/usr/bin/bash
# Stock GDM and gnome-shell 51 against tuna-idbroker, in a Fedora VM with a mock
# OpenID Connect provider: see gdm-tuna-guest.sh. Needs a /dev/kvm that this
# user can read and write, and podman or docker.
#
#   tests/container/gdm-tuna.sh [TARGET_DIR]
#
# Screenshots go to $GDMTEST_OUT, by default TARGET_DIR/gdm-screenshots.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tests/container/sssd-vm-summary.sh
. tests/container/sssd-vm-summary.sh
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
OUT=${GDMTEST_OUT:-$TARGET/gdm-screenshots}
IMAGE=quay.io/fedora/fedora:45
ENGINE=$(command -v podman || command -v docker) || { echo "needs podman or docker" >&2; exit 2; }
LIMIT=1200
{ [ -c /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || { echo "needs KVM" >&2; exit 2; }

cargo build -p pam_tuna --lib
cargo build -p tuna-idbroker --bins

work=$(mktemp -d) name=tuna-gdm-$$
# shellcheck disable=SC2329 # the trap below calls it
cleanup() { "$ENGINE" rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cp "$TARGET/debug/libpam_tuna.so" "$work/pam_tuna.so"
cp -r dist "$work/dist"
cp "$TARGET/debug/tuna-idbroker" tests/container/sssd-vm.sh tests/container/gdm-tuna-guest.sh \
  tests/container/gdm-keyboard.py tests/container/mock-oidc.py "$work/"
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)

rc=0
timeout --foreground -k 5 $((LIMIT + 30)) "$ENGINE" run --name "$name" --device /dev/kvm \
  -v "$work:/t:ro,z" -v "$OUT:/out:z" "$IMAGE" bash /t/sssd-vm.sh tuna - "$LIMIT" 2>&1 |
  tee "$work/client.log" || rc=$?
[ "$rc" -eq 0 ] || vm_summary "$work/client.log" "$work" || true
exit "$rc"
