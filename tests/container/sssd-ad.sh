#!/usr/bin/bash
# pam_tuna.so beside a real SSSD joined to a real, throwaway Samba AD domain:
# the Samba AD part of docs/test-plan-sssd.md (C1, C2, C3, and the SSSD half
# of C4 and C8), against the scripted test broker; C2's time and network
# traffic with tuna-idbroker itself; C1, C3 and C5 with it too, C1 also with real
# ssh logins through sshd (sssd-ssh.sh) and console logins through login on a
# pseudo-terminal (sssd-console.sh); then C6, Kerberos SSO through KCM and
# SPNEGO, with the scripted broker again and a web page on the domain controller;
# then C7, an AD password login through SSSD's JSON protocol for GDM, which an
# SSSD bug still blocks: see C7_BLOCKED_BY in
# sssd-ad-client.sh; and, through the same protocol, what SSSD asks a user with a
# passkey, and a smartcard login.
#
# With SSSDTEST_CLIENT=vm the client is a Fedora VM instead, joined to the same
# kind of domain controller: C5's refused start under systemd, and C1's ssh
# and console logins through Fedora's own units and PAM files. See sssd-vm.sh and
# sssd-vm-guest.sh. That needs a /dev/kvm which this user can read and write
# (SSSDTEST_KVM names another path); there is no fallback to emulation.
#
#   tests/container/sssd-ad.sh [TARGET_DIR]
#
# TARGET_DIR defaults to $CARGO_TARGET_DIR or ./target. Builds first.
# Uses podman, or docker if podman is missing. Starts a domain controller
# (sssd-ad-dc.sh) and a client (sssd-ad-client.sh, or the VM's container) on
# their own network, and removes both containers, with the VM and its disk, the
# network and the temp directory at exit.
# SSSDTEST_IMAGE overrides the image of both.
#
# Everything that can block has a time limit, and together they stay below the
# CI job's: a stall must end here, with the logs, not with a cancelled job.
# SSSDTEST_DC_LIMIT and SSSDTEST_CLIENT_LIMIT override the two long ones, in
# seconds.
set -euo pipefail
cd "$(dirname "$0")/../.."
# shellcheck source=tests/container/sssd-vm-summary.sh
. tests/container/sssd-vm-summary.sh
TARGET=${1:-${CARGO_TARGET_DIR:-target}}
IMAGE=${SSSDTEST_IMAGE:-quay.io/fedora/fedora:45}
ENGINE=$(command -v podman || command -v docker) || { echo "needs podman or docker" >&2; exit 2; }

DC_LIMIT=${SSSDTEST_DC_LIMIT:-360}
CLIENT=${SSSDTEST_CLIENT:-container}
KVM=${SSSDTEST_KVM:-/dev/kvm}
case $CLIENT in
  container) CLIENT_LIMIT=${SSSDTEST_CLIENT_LIMIT:-540} ;;
  vm)
    CLIENT_LIMIT=${SSSDTEST_CLIENT_LIMIT:-1200}
    { [ -c "$KVM" ] && [ -r "$KVM" ] && [ -w "$KVM" ]; } ||
      { echo "SSSDTEST_CLIENT=vm needs KVM: $KVM is missing, or this user cannot read and write it" >&2; exit 2; } ;;
  *) echo "SSSDTEST_CLIENT is 'container' or 'vm', not '$CLIENT'" >&2; exit 2 ;;
esac

phase() { echo "=== $1 (at ${SECONDS}s)"; }
# --foreground: Ctrl-C reaches the engine too.
engine() { # SECONDS ARGS...
  local limit=$1; shift
  timeout --foreground -k 5 "$limit" "$ENGINE" "$@"
}

phase "build"
cargo build -p pam_tuna --lib --example scripted_broker
cargo build -p tuna-idbroker --bins --example lock_session

net=pamtuna-sssd-$$ dc=pamtuna-dc-$$ client=pamtuna-client-$$
work=$(mktemp -d)
# shellcheck disable=SC2329 # the trap below calls it
cleanup() {
  local rc=$?
  trap - EXIT
  if [ "$rc" -ne 0 ]; then
    echo "--- domain controller log"
    engine 20 logs --tail 200 "$dc" 2>&1 || true
    vm_summary "$work/client.log" "$work" || true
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
cp "$TARGET/debug/examples/scripted_broker" "$TARGET/debug/tuna-idbroker" tests/container/sssd-ad-*.sh \
  tests/container/sssd-ssh.sh tests/container/sssd-console.sh tests/container/console-login.py "$work/"
cp crates/tuna-auth-selection/tests/fixtures/sssd/sssd_ad_{password,passkey,smartcard}.json "$work/"
[ "$CLIENT" != vm ] || { cp -r dist "$work/dist" && cp "$TARGET/debug/examples/lock_session" tests/container/sssd-vm.sh tests/container/sssd-vm-guest.sh \
    tests/container/gdm-keyboard.py "$work/"; }
cc -Wall -Wextra -o "$work/gdm-json-client" tests/container/gdm-json-client.c -lpam

# Fresh passwords for each run. The prefix meets AD's complexity rule.
random_password() { echo "Aa1-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"; }
(umask 077; for name in admin aduser adpk adsc; do random_password >"$work/$name.pw"; done)

# adpk's passkey, as SSSD's passkey_child registers one: a credential ID and the
# public key's DER form, both in base64. No security key has the private half,
# which is not kept.
passkey_id=$(head -c 32 /dev/urandom | base64 -w0)
passkey_pub=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 | openssl pkey -pubout -outform DER | base64 -w0)
echo "passkey:$passkey_id,$passkey_pub" >"$work/adpk.passkey"

# For the smartcard login: a CA, the KDC's certificate, and the one on adsc's
# card. No OCSP address in it: SSSD would ignore the card without an answer.
cat >"$work/pki.cnf" <<'CONF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[kdc]
basicConstraints = CA:FALSE
keyUsage = digitalSignature,keyEncipherment,keyAgreement
# id-pkinit-KPKdc
extendedKeyUsage = 1.3.6.1.5.2.3.5
# id-pkinit-san
subjectAltName = DNS:dc.ad.tunatest.lan,otherName:1.3.6.1.5.2.2;SEQUENCE:kdc_name
[kdc_name]
realm = EXP:0,GeneralString:AD.TUNATEST.LAN
principal = EXP:1,SEQUENCE:kdc_principal
[kdc_principal]
type = EXP:0,INTEGER:2
name = EXP:1,SEQUENCE:kdc_components
[kdc_components]
service = GeneralString:krbtgt
instance = GeneralString:AD.TUNATEST.LAN
[adsc]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
# clientAuth and Microsoft's smartcard logon
extendedKeyUsage = clientAuth,1.3.6.1.4.1.311.20.2.2
# Microsoft's user principal name
subjectAltName = otherName:1.3.6.1.4.1.311.20.2.3;UTF8:adsc@AD.TUNATEST.LAN
CONF
make_cert() { # NAME SUBJECT [SIGNING OPTIONS...]: self-signed without them
  local name=$1 subject=$2; shift 2
  [ $# -gt 0 ] || set -- -signkey "$work/$name.key"
  (
    umask 077
    openssl req -new -newkey rsa:2048 -nodes -config "$work/pki.cnf" -subj "$subject" \
      -keyout "$work/$name.key" -out "$work/$name.csr" &&
      openssl x509 -req -in "$work/$name.csr" -days 2 -sha256 -extfile "$work/pki.cnf" -extensions "$name" \
        -out "$work/$name.crt" "$@"
  ) >"$work/openssl.log" 2>&1 || { cat "$work/openssl.log" >&2; echo "cannot make the certificate $name" >&2; exit 2; }
}
make_cert ca "/O=AD.TUNATEST.LAN/CN=tunatest CA"
make_cert kdc "/O=AD.TUNATEST.LAN/CN=dc.ad.tunatest.lan" -CA "$work/ca.crt" -CAkey "$work/ca.key" -set_serial 2
# The subject is in sssd_ad_smartcard.json.
make_cert adsc "/O=AD.TUNATEST.LAN/CN=adsc" -CA "$work/ca.crt" -CAkey "$work/ca.key" -set_serial 3
rm "$work/ca.key"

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
if [ "$CLIENT" = vm ]; then
  # QEMU's user-mode network sends the guest's traffic from this container, so
  # the guest reaches the DC by its address, and the DC sees the container's.
  # Limits: as for the container below.
  rc=0
  engine $((CLIENT_LIMIT + 30)) run --name "$client" --network "$net" --device "$KVM:/dev/kvm" -v "$work:/t:ro,z" \
    "$IMAGE" bash /t/sssd-vm.sh ad "$dc_ip" "$CLIENT_LIMIT" 2>&1 | tee "$work/client.log" || rc=$?
  case $rc in 124 | 137) echo "the client did not finish within its limit" >&2; rc=2 ;; esac
  exit "$rc"
fi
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
