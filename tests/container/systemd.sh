#!/usr/bin/bash
# Boot a Fedora container with systemd as PID 1, install the broker with
# its real units and sysusers entry, and drive it through pam_tuna.so with
# pamtester. Checks the sandbox with `systemd-analyze security`.
#
#   tests/container/systemd.sh [TARGET_DIR]
set -euo pipefail
cd "$(dirname "$0")/../.."
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
ENGINE=$(command -v podman || command -v docker)
IMAGE=localhost/tuna-auth-systemd-test:latest
NAME="tuna-auth-sd-$$"

cargo build -p pam_tuna --lib
cargo build -p tuna-idbroker --bins
cargo build -p tuna-idfido --bins
"$ENGINE" build -q -t "$IMAGE" -f tests/container/Containerfile.systemd tests/container >/dev/null

work=$(mktemp -d)
cleanup() { "$ENGINE" rm -f -t 2 "$NAME" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
cp "$TARGET/debug/libpam_tuna.so" "$work/pam_tuna.so"
cp "$TARGET/debug/tuna-idbroker" "$TARGET/debug/tuna-idfido" "$work/"
cp -r dist "$work/dist"
cp tests/container/systemd-inner.sh "$work/"

"$ENGINE" run -d --name "$NAME" --systemd=always -v "$work:/t:ro,Z" "$IMAGE" >/dev/null
for _ in $(seq 60); do
  s=$("$ENGINE" exec "$NAME" systemctl is-system-running 2>/dev/null || true)
  case "$s" in running|degraded) break;; esac
  sleep 1
done
"$ENGINE" exec "$NAME" bash /t/systemd-inner.sh
