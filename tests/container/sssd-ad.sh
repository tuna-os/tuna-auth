#!/usr/bin/bash
# pam_tuna.so beside a real SSSD joined to a real, throwaway Samba AD domain:
# the Samba AD part of docs/test-plan-sssd.md (C1, C2, C3, and the SSSD half
# of C4 and C8), against the scripted test broker; C2's time and network
# traffic with tuna-idbroker itself; C1, C3 and C5 with it too; then C6,
# Kerberos SSO through KCM and SPNEGO, with the scripted broker again and a web
# page on the domain controller; then C7, an AD password login through SSSD's
# JSON protocol for GDM, which an SSSD bug still blocks: see C7_BLOCKED_BY in
# sssd-ad-client.sh.
#
#   tests/container/sssd-ad.sh [TARGET_DIR]
#
# TARGET_DIR defaults to $CARGO_TARGET_DIR or ./target. Builds first.
# Uses podman, or docker if podman is missing. Starts a domain controller
# (sssd-ad-dc.sh) and a client (sssd-ad-client.sh) on their own network, and
# removes both containers, the network and the temp directory at exit.
# SSSDTEST_IMAGE overrides the image of both.
#
# Everything that can block has a time limit, and together they stay below the
# CI job's: a stall must end here, with the logs, not with a cancelled job.
# SSSDTEST_DC_LIMIT and SSSDTEST_CLIENT_LIMIT override the two long ones, in
# seconds.
set -euo pipefail
cd "$(dirname "$0")/../.."
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
IMAGE=${SSSDTEST_IMAGE:-quay.io/fedora/fedora:45}
ENGINE=$(command -v podman || command -v docker) || { echo "needs podman or docker" >&2; exit 2; }

DC_LIMIT=${SSSDTEST_DC_LIMIT:-360}
CLIENT_LIMIT=${SSSDTEST_CLIENT_LIMIT:-540}

phase() { echo "=== $1 (at ${SECONDS}s)"; }
# --foreground: Ctrl-C reaches the engine too.
engine() { # SECONDS ARGS...
  local limit=$1; shift
  timeout --foreground -k 5 "$limit" "$ENGINE" "$@"
}

phase "build"
cargo build -p pam_tuna --lib --example scripted_broker
cargo build -p tuna-idbroker --bins

net=pamtuna-sssd-$$ dc=pamtuna-dc-$$ client=pamtuna-client-$$
work=$(mktemp -d)
# shellcheck disable=SC2329 # the trap below calls it
cleanup() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ]; then
    echo "--- domain controller log"
    engine 20 logs --tail 200 "$dc" 2>&1 || true
  fi
  engine 40 rm -f "$client" "$dc" >/dev/null || true
  engine 20 network rm "$net" >/dev/null || true
  rm -rf "$work"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp "$TARGET/debug/libpam_tuna.so" "$work/pam_tuna.so"
cp "$TARGET/debug/examples/scripted_broker" "$TARGET/debug/tuna-idbroker" tests/container/sssd-ad-*.sh "$work/"
cp crates/tuna-auth-selection/tests/fixtures/sssd/sssd_ad_password.json "$work/"
cc -Wall -Wextra -o "$work/gdm-json-client" tests/container/gdm-json-client.c -lpam

# Fresh passwords for each run. The prefix meets AD's complexity rule.
random_password() { echo "Aa1-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }
(umask 077; random_password >"$work/admin.pw"; random_password >"$work/aduser.pw")

phase "image and network"
engine 20 image inspect "$IMAGE" >/dev/null 2>&1 || engine 120 pull -q "$IMAGE" ||
  { echo "cannot pull $IMAGE" >&2; exit 2; }
engine 20 network create "$net" >/dev/null

phase "domain controller: start, at most ${DC_LIMIT}s"
# --privileged, for the DC only: Samba keeps NT ACLs in security.* xattrs,
# which need CAP_SYS_ADMIN. The tmpfs is there because a rootless engine
# cannot write those xattrs to its image storage even with that capability;
# a tmpfs belongs to the container's own user namespace.
# :z, not :Z: both containers read the directory.
engine 30 run -d --name "$dc" --hostname dc.ad.tunatest.lan --network "$net" \
  --privileged --tmpfs /var/lib/samba -v "$work:/t:ro,z" \
  "$IMAGE" bash /t/sssd-ad-dc.sh >/dev/null

ready=false
deadline=$((SECONDS + DC_LIMIT))
while [ "$SECONDS" -lt "$deadline" ]; do
  # Two limits: the outer one ends the engine's client, not the process inside.
  if engine 15 exec "$dc" timeout 10 bash /t/sssd-ad-dc.sh ready >/dev/null 2>&1; then ready=true; break; fi
  [ "$(engine 15 inspect -f '{{.State.Running}}' "$dc")" = true ] || break
  sleep 3
done
[ "$ready" = true ] || { echo "the domain controller did not come up" >&2; exit 2; }
dc_ip=$(engine 15 inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$dc")

phase "client: at most ${CLIENT_LIMIT}s"
# NET_RAW: tcpdump (podman does not grant it by default). DAC_READ_SEARCH:
# SSSD's PAM responder and its Kerberos and LDAP helpers carry it as a file
# capability, and it is in neither engine's default set.
# The client keeps to its limit itself, so that it can print its logs. The
# limit here is for a client that cannot even do that.
rc=0
engine $((CLIENT_LIMIT + 30)) run --name "$client" --hostname client.ad.tunatest.lan --network "$net" \
  --cap-add NET_RAW --cap-add DAC_READ_SEARCH -v "$work:/t:ro,z" \
  "$IMAGE" bash /t/sssd-ad-client.sh "$dc_ip" "$CLIENT_LIMIT" || rc=$?
case $rc in 124 | 137) echo "the client did not finish within its limit" >&2; rc=2 ;; esac
exit "$rc"
