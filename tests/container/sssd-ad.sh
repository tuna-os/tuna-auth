#!/usr/bin/bash
# pam_tuna.so beside a real SSSD joined to a real, throwaway Samba AD domain:
# the Samba AD part of docs/test-plan-sssd.md (C1, C2, C3, and the SSSD half
# of C4 and C8), against the scripted test broker, not tuna-idbroker.
#
#   tests/container/sssd-ad.sh [TARGET_DIR]
#
# TARGET_DIR defaults to $CARGO_TARGET_DIR or ./target. Builds first.
# Uses podman, or docker if podman is missing. Starts a domain controller
# (sssd-ad-dc.sh) and a client (sssd-ad-client.sh) on their own network, and
# removes both containers, the network and the temp directory at exit.
# SSSDTEST_IMAGE overrides the image of both.
set -euo pipefail
cd "$(dirname "$0")/../.."
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
IMAGE=${SSSDTEST_IMAGE:-quay.io/fedora/fedora:45}
ENGINE=$(command -v podman || command -v docker) || { echo "needs podman or docker" >&2; exit 2; }

cargo build -p pam_tuna --lib --example scripted_broker

net=pamtuna-sssd-$$ dc=pamtuna-dc-$$ client=pamtuna-client-$$
work=$(mktemp -d)
cleanup() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ]; then
    echo "--- domain controller log"
    "$ENGINE" logs --tail 200 "$dc" 2>&1 || true
  fi
  "$ENGINE" rm -f "$client" "$dc" >/dev/null 2>&1 || true
  "$ENGINE" network rm "$net" >/dev/null 2>&1 || true
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp "$TARGET/debug/libpam_tuna.so" "$work/pam_tuna.so"
cp "$TARGET/debug/examples/scripted_broker" tests/container/sssd-ad-*.sh "$work/"

# Fresh passwords for each run. The prefix meets AD's complexity rule.
random_password() { echo "Aa1-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }
(umask 077; random_password >"$work/admin.pw"; random_password >"$work/aduser.pw")

"$ENGINE" network create "$net" >/dev/null

# --privileged, for the DC only: Samba keeps NT ACLs in security.* xattrs,
# which need CAP_SYS_ADMIN. The tmpfs is there because a rootless engine
# cannot write those xattrs to its image storage even with that capability;
# a tmpfs belongs to the container's own user namespace.
# :z, not :Z: both containers read the directory.
"$ENGINE" run -d --name "$dc" --hostname dc.ad.tunatest.lan --network "$net" \
  --privileged --tmpfs /var/lib/samba -v "$work:/t:ro,z" \
  "$IMAGE" bash /t/sssd-ad-dc.sh >/dev/null

echo "waiting for the domain controller"
ready=false
for _ in $(seq 200); do
  if "$ENGINE" exec "$dc" bash /t/sssd-ad-dc.sh ready >/dev/null 2>&1; then ready=true; break; fi
  [ "$("$ENGINE" inspect -f '{{.State.Running}}' "$dc")" = true ] || break
  sleep 3
done
[ "$ready" = true ] || { echo "the domain controller did not come up" >&2; exit 2; }
dc_ip=$("$ENGINE" inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$dc")

# NET_RAW: tcpdump (podman does not grant it by default). DAC_READ_SEARCH:
# SSSD's PAM responder and its Kerberos and LDAP helpers carry it as a file
# capability, and it is in neither engine's default set.
"$ENGINE" run --rm --name "$client" --hostname client.ad.tunatest.lan --network "$net" \
  --cap-add NET_RAW --cap-add DAC_READ_SEARCH -v "$work:/t:ro,z" \
  "$IMAGE" bash /t/sssd-ad-client.sh "$dc_ip"
