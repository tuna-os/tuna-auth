#!/usr/bin/bash
# pam_tuna.so beside a real SSSD enrolled in a real, throwaway FreeIPA domain:
# the FreeIPA part of docs/test-plan-sssd.md (C1, C2, C3, and the SSSD half of
# C4 and C8), against the scripted test broker, with one user whom FreeIPA's
# access rules (HBAC) let in and one whom they refuse; C2's time and network
# traffic with tuna-idbroker itself; C5, C1 and C3 (stopped, crashed, unable to
# start) with tuna-idbroker too, C1 also with real ssh logins through sshd
# (sssd-ssh.sh) and console logins through login on a pseudo-terminal
# (sssd-console.sh); then C6, Kerberos SSO through KCM and SPNEGO,
# with the scripted broker again and FreeIPA's own web server; then C7, a login
# through SSSD's JSON protocol for GDM: with a password, which an SSSD bug still
# blocks (see C7_BLOCKED_BY in sssd-ipa-client.sh), by a user who needs a
# password plus a one-time code, for whom the run only shows what they get, by
# two users of an external identity provider, one of whom signs in there as
# someone else, and by a user with a smartcard; and what SSSD asks a user with a
# passkey. The provider is mock-idp.py, in the server's container; the smartcard
# is a SoftHSM token in the client's; there is no security key.
# sssd-ad.sh does the same for Samba AD.
#
# With SSSDTEST_CLIENT=vm the client is a Fedora VM instead, enrolled in the same
# kind of server: C5's refused start under systemd, and C1's ssh and console logins
# through Fedora's own units and PAM files. See sssd-vm.sh and sssd-vm-guest.sh.
# That needs a /dev/kvm which this user can read and write (SSSDTEST_KVM names
# another path); there is no fallback to emulation.
#
#   tests/container/sssd-ipa.sh [TARGET_DIR]
#
# TARGET_DIR defaults to $CARGO_TARGET_DIR or ./target. Builds first.
# Needs podman: it sets a container up for systemd, which the server image
# needs, without further options. Starts a FreeIPA server (set up by
# sssd-ipa-server.sh) and a client (sssd-ipa-client.sh) on their own network,
# and removes both containers, the server's volume, the network and the temp
# directory at exit. SSSDTEST_IPA_IMAGE overrides the server's image,
# SSSDTEST_IMAGE the client's.
#
# Everything that can block has a time limit, and together they stay below the
# CI job's: a stall must end here, with the logs, not with a cancelled job.
# SSSDTEST_SERVER_LIMIT and SSSDTEST_CLIENT_LIMIT override the two long ones,
# in seconds.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tests/container/sssd-vm-summary.sh
. tests/container/sssd-vm-summary.sh
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
IMAGE=${SSSDTEST_IMAGE:-quay.io/fedora/fedora:45}
# The FreeIPA project's own image. By version tag and not by digest: the project
# rebuilds this tag every few days, and quay.io then deletes the old digest, so a
# pinned one would soon be gone. The log shows the digest that was used.
IPA_IMAGE=${SSSDTEST_IPA_IMAGE:-quay.io/freeipa/freeipa-server:fedora-45-4.13.7}
ENGINE=$(command -v podman) || { echo "needs podman" >&2; exit 2; }

SERVER_LIMIT=${SSSDTEST_SERVER_LIMIT:-660}
CLIENT=${SSSDTEST_CLIENT:-container}
KVM=${SSSDTEST_KVM:-/dev/kvm}
case $CLIENT in
  container) CLIENT_LIMIT=${SSSDTEST_CLIENT_LIMIT:-420} ;;
  vm)
    CLIENT_LIMIT=${SSSDTEST_CLIENT_LIMIT:-1200}
    { [ -c "$KVM" ] && [ -r "$KVM" ] && [ -w "$KVM" ]; } ||
      { echo "SSSDTEST_CLIENT=vm needs KVM: $KVM is missing, or this user cannot read and write it" >&2; exit 2; } ;;
  *) echo "SSSDTEST_CLIENT is 'container' or 'vm', not '$CLIENT'" >&2; exit 2 ;;
esac
SERVER_NAME=ipa.ipa.tunatest.lan

phase() { echo "=== $1 (at ${SECONDS}s)"; }
# --foreground: Ctrl-C reaches the engine too.
engine() { # SECONDS ARGS...
  local limit=$1; shift
  timeout --foreground -k 5 "$limit" "$ENGINE" "$@"
}

phase "build"
cargo build -p pam_tuna --lib --example scripted_broker
cargo build -p tuna-idbroker --bins --example lock_session

net=pamtuna-sssd-ipa-$$ server=pamtuna-ipa-$$ client=pamtuna-ipa-client-$$ data=pamtuna-ipa-data-$$
work=$(mktemp -d)
# The passwords are for this run only, but do not belong in a public log.
# shellcheck disable=SC2329 # cleanup calls it
redact() {
  sed -f <(for f in "$work"/*.pw; do [ ! -s "$f" ] || echo "s/$(cat "$f")/[password]/g"; done)
}
# shellcheck disable=SC2329 # the trap below calls it
cleanup() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ]; then
    echo "--- FreeIPA server log"
    engine 20 logs --tail 200 "$server" 2>&1 | redact || true
    # Only for a failed installation: 150 lines about a good one would hide the
    # step that failed. cp, not exec: a failed installation stops the container.
    if [ "$ready" = false ] && engine 20 cp "$server:/data/var/log/ipaserver-install.log" "$work/install.log" 2>/dev/null; then
      echo "--- ipaserver-install.log"
      tail -n 150 "$work/install.log" | redact || true
    fi
    # Last: it ends with the command that failed, if `provision` did.
    echo "--- FreeIPA server: the web login"
    engine 10 exec "$server" bash /t/sssd-ipa-server.sh logs 2>&1 | redact || true
    # After it only for the VM client: what failed in the guest.
    vm_summary "$work/client.log" "$work" || true
  fi
  # -v: the image declares volumes besides /data.
  engine 40 rm -f -v "$client" "$server" >/dev/null || true
  engine 20 volume rm -f "$data" >/dev/null || true
  engine 20 network rm "$net" >/dev/null || true
  rm -rf "$work"
  exit "$rc"
}
ready=false # cleanup reads it
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp "$TARGET/debug/libpam_tuna.so" "$work/pam_tuna.so"
cp "$TARGET/debug/examples/scripted_broker" "$TARGET/debug/tuna-idbroker" \
  tests/container/sssd-ipa-server.sh tests/container/sssd-ipa-client.sh \
  tests/container/sssd-ssh.sh tests/container/sssd-console.sh tests/container/console-login.py \
  tests/container/mock-idp.py "$work/"
cp crates/tuna-auth-selection/tests/fixtures/sssd/sssd_{ad_password,ipa_eidp,ipa_passkey,ipa_smartcard}.json "$work/"
[ "$CLIENT" != vm ] || { cp -r dist "$work/dist" && cp "$TARGET/debug/examples/lock_session" tests/container/sssd-vm.sh tests/container/sssd-vm-guest.sh \
    tests/container/gdm-keyboard.py "$work/"; }
cc -Wall -Wextra -o "$work/gdm-json-client" tests/container/gdm-json-client.c -lpam

# Fresh passwords for each run: letters, digits and "-" only, see redact.
random_password() { echo "Aa1-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }
(umask 077; for name in admin ipauser ipadenied ipaotp ipasc idp-secret; do random_password >"$work/$name.pw"; done)

# ipapk's passkey, as `ipa user-add-passkey` takes it: a credential ID and the
# public key's DER form, both in base64. No security key has the private half,
# which is not kept.
passkey_id=$(head -c 32 /dev/urandom | base64 -w0)
passkey_pub=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 | openssl pkey -pubout -outform DER | base64 -w0)
echo "passkey:$passkey_id,$passkey_pub" >"$work/ipapk.passkey"

phase "images, network and volume"
pull() { # SECONDS IMAGE
  engine 20 image inspect "$2" >/dev/null 2>&1 || engine "$1" pull -q "$2" ||
    { echo "cannot pull $2" >&2; exit 2; }
}
pull 240 "$IPA_IMAGE"
pull 90 "$IMAGE"
echo "server image: $(engine 20 image inspect -f '{{index .RepoDigests 0}}' "$IPA_IMAGE" || echo "$IPA_IMAGE, digest unknown")"
engine 20 network create "$net" >/dev/null
engine 20 volume create "$data" >/dev/null

phase "FreeIPA server: install, at most ${SERVER_LIMIT}s"
# Rootless and without --privileged, as the image's own CI also runs it.
# - PASSWORD, for admin and the directory manager, comes from the environment,
#   so that it is not on a command line.
# - The ID range: the default one starts above 200000, which a rootless engine
#   does not map, so the client's krb5_child could not switch to the user. The
#   installer refuses a start below UID_MAX (60000), and an engine maps 65536
#   IDs, of which 65534 is nobody's.
# - No DNS server: the engine writes the server's name into its /etc/hosts, and
#   the client gets it with --add-host.
# :z, not :Z: both containers read the directory.
PASSWORD=$(cat "$work/admin.pw") engine 30 run -d --name "$server" --hostname "$SERVER_NAME" \
  --network "$net" -e PASSWORD -v "$data:/data" -v "$work:/t:ro,z" \
  "$IPA_IMAGE" ipa-server-install -U -r IPA.TUNATEST.LAN -n ipa.tunatest.lan \
  --no-ntp --no-host-dns --skip-mem-check --idstart=60001 --idmax=65000 >/dev/null

deadline=$((SECONDS + SERVER_LIMIT))
while [ "$SECONDS" -lt "$deadline" ]; do
  # Two limits: the outer one ends the engine's client, not the process inside.
  if engine 40 exec "$server" timeout 30 bash /t/sssd-ipa-server.sh ready >/dev/null 2>&1; then ready=true; break; fi
  [ "$(engine 15 inspect -f '{{.State.Running}}' "$server")" = true ] || break
  sleep 5
done
[ "$ready" = true ] || { echo "the FreeIPA server did not come up" >&2; exit 2; }

phase "FreeIPA server: create the users, the client's host entry, the access rule, the mock IdP, a certificate and a passkey"
# 190 s of it are for two tries at the package sssd-passkey.
engine 310 exec "$server" timeout 300 bash /t/sssd-ipa-server.sh provision ||
  { echo "cannot provision the FreeIPA server (or not within 300 s)" >&2; exit 2; }
fetch() { # FILE_IN_SERVER NAME
  (umask 077; engine 15 exec "$server" cat "$1" >"$work/$2") && [ -s "$work/$2" ] ||
    { echo "cannot get $2 from the FreeIPA server" >&2; exit 2; }
}
fetch /root/client.keytab client.keytab
fetch /etc/ipa/ca.crt ca.crt
fetch /root/ipasc.key ipasc.key
fetch /root/ipasc.crt ipasc.crt
server_ip=$(engine 15 inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server")

phase "client: at most ${CLIENT_LIMIT}s"
if [ "$CLIENT" = vm ]; then
  # QEMU's user-mode network sends the guest's traffic from this container, so
  # the guest reaches the server by its address. Limits: as for the container below.
  rc=0
  engine $((CLIENT_LIMIT + 30)) run --name "$client" --network "$net" --device "$KVM:/dev/kvm" -v "$work:/t:ro,z" \
    "$IMAGE" bash /t/sssd-vm.sh ipa "$server_ip" "$CLIENT_LIMIT" 2>&1 | tee "$work/client.log" || rc=$?
  case $rc in 124 | 137) echo "the client did not finish within its limit" >&2; rc=2 ;; esac
  exit "$rc"
fi
# NET_RAW: tcpdump (podman does not grant it by default). DAC_READ_SEARCH:
# SSSD's PAM responder and its Kerberos and LDAP helpers carry it as a file
# capability, and it is not in the engine's default set.
# ipa-ca is the name in every certificate from FreeIPA's CA for its OCSP
# responder. SSSD asks there whether the smartcard's certificate is revoked, and
# ignores the certificate when it gets no answer.
# The client keeps to its limit itself, so that it can print its logs. The
# limit here is for a client that cannot even do that.
rc=0
engine $((CLIENT_LIMIT + 30)) run --name "$client" --hostname client.ipa.tunatest.lan --network "$net" \
  --add-host "$SERVER_NAME:$server_ip" --add-host "ipa-ca.ipa.tunatest.lan:$server_ip" \
  --cap-add NET_RAW --cap-add DAC_READ_SEARCH \
  -v "$work:/t:ro,z" \
  "$IMAGE" bash /t/sssd-ipa-client.sh "$CLIENT_LIMIT" || rc=$?
case $rc in 124 | 137) echo "the client did not finish within its limit" >&2; rc=2 ;; esac
# The client sees only that ipaidpwrong was refused. That it was for the wrong
# identity, and not because the provider was never asked, is in the mock's log.
if [ "$rc" -eq 0 ]; then
  if engine 15 exec "$server" bash /t/sssd-ipa-server.sh idp-asked
  then echo "ok   C7: FreeIPA had ipaidpwrong's identity from the provider"
  else echo "FAIL C7: FreeIPA had ipaidpwrong's identity from the provider (not in the mock's log)"; rc=1; fi
fi
exit "$rc"
