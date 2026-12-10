#!/usr/bin/bash
# Load the real pam_tuna.so into Linux-PAM with pamtester, as root, inside a
# Fedora container, against the scripted test broker.
#
#   tests/container/pamtester.sh [TARGET_DIR]
#
# TARGET_DIR defaults to $CARGO_TARGET_DIR or ./target. Builds first.
# Uses podman, or docker if podman is missing. Removes its container.
set -euo pipefail
cd "$(dirname "$0")/../.."
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
IMAGE=${PAMTEST_IMAGE:-quay.io/fedora/fedora:45}
ENGINE=$(command -v podman || command -v docker)

cargo build -p pam_tuna --lib --example scripted_broker

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$TARGET/debug/libpam_tuna.so" "$work/pam_tuna.so"
cp "$TARGET/debug/examples/scripted_broker" "$work/"
cp tests/container/pamtester-inner.sh "$work/"

"$ENGINE" run --rm --name "pamtuna-test-$$" -v "$work:/t:ro,Z" "$IMAGE" bash /t/pamtester-inner.sh
