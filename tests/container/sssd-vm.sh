#!/usr/bin/bash
# Runs inside the container that sssd-ad.sh or sssd-ipa.sh starts with
# SSSDTEST_CLIENT=vm, as root:
#   sssd-vm.sh ad|ipa SERVER_IP LIMIT
# Boots Fedora's own cloud image with QEMU/KVM, and has it run
# sssd-vm-guest.sh, which does the checks. Takes at most LIMIT seconds.
# gdm-tuna.sh runs it too, with "tuna -" and no server: the guest then runs
# gdm-tuna-guest.sh, and the VM has a TPM, which is swtpm. A guest's line "=== SHOT name ===" saves the VM's screen as
# /out/name.png, if there is a /out.
# Exits with 0 only if the guest reported that its checks passed: a missing
# result line, a kernel panic and a time-out are failures.
set -uo pipefail
DIRECTORY=$1
SERVER_IP=$2
LIMIT=$3
SRC=$(dirname "$0")

# The hash is from Fedora-Cloud-45-1.4-x86_64-CHECKSUM beside the image, whose
# signature by the Fedora 45 key was checked. The first host sends us to a mirror,
# the second is Fedora's own and slower. After Fedora 45's end of life both drop
# the file: then take a newer release, together with sssd-ad.sh's image.
VM_IMAGE=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2
VM_IMAGE_SHA256=50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0
VM_IMAGE_DIR=pub/fedora/linux/releases/45/Cloud/x86_64/images

phase() { echo "=== VM: $1 (at ${SECONDS}s)"; }
die() { echo "$1"; exit 2; }
# What the guest needs for its directory, besides the build and the scripts.
GUEST_SCRIPT=sssd-vm-guest.sh
BUILT=(pam_tuna.so tuna-idbroker lock_session console-login.py gdm-keyboard.py)
case $DIRECTORY in
  ad) DOMAIN=ad.tunatest.lan SECRETS=(admin.pw aduser.pw) FILES=() ;;
  # sssd-ipa.sh has enrolled the host on the server already.
  ipa) DOMAIN=ipa.tunatest.lan SECRETS=(ipauser.pw ipadenied.pw client.keytab) FILES=(ca.crt) ;;
  tuna) DOMAIN=example.org SECRETS=() FILES=(mock-oidc.py gdm-tuna-journal.sh)
    GUEST_SCRIPT=gdm-tuna-guest.sh BUILT=(pam_tuna.so tuna-idbroker gdm-keyboard.py) ;;
  *) die "the directory is 'ad', 'ipa' or 'tuna', not '$DIRECTORY'" ;;
esac

phase "install QEMU"
# The virtio GPU is a device module, which qemu-system-x86-core does not need.
# A mirror that has not caught up yet serves metadata that fails its checksum, so
# try again, within the same time limit, with metadata asked for anew.
PACKAGES=(qemu-system-x86-core qemu-device-display-virtio-gpu-pci qemu-img xorriso iproute)
[ "$DIRECTORY" != tuna ] || PACKAGES+=(swtpm)
# shellcheck disable=SC2016 # for the inner shell to expand
timeout -k 10 180 bash -c 'for try in 1 2 3; do
    [ "$try" = 1 ] || sleep 15
    dnf -y --refresh --setopt=install_weak_deps=False install "$@" && exit 0
  done
  exit 1' _ "${PACKAGES[@]}" \
  >/tmp/dnf.log 2>&1 || { cat /tmp/dnf.log; die "cannot install QEMU (or not within 180 s)"; }
# This container's address, which the server sees as the guest's: see the guest's
# script.
CLIENT_IP=-
if [ "$DIRECTORY" != tuna ]; then
  CLIENT_IP=$(ip -4 -o route get "$SERVER_IP" | sed -nE 's/.* src ([0-9.]+).*/\1/p')
  [ -n "$CLIENT_IP" ] || die "this container has no route to the server at $SERVER_IP"
fi

vm=$(mktemp -d)
QEMU='' TAIL='' SWTPM=''
# shellcheck disable=SC2329 # the trap below calls it
cleanup() {
  # shellcheck disable=SC2086 # empty until they run
  [ -z "$QEMU$TAIL$SWTPM" ] || kill -KILL $QEMU $TAIL $SWTPM 2>/dev/null
  rm -rf "$vm"
}
trap cleanup EXIT

phase "get $VM_IMAGE"
got=false
for host in download.fedoraproject.org dl.fedoraproject.org; do
  # 110 s each. A mirror slower than 5 MB/s would not make it.
  if timeout -k 5 115 curl -sSfL --connect-timeout 10 --max-time 110 --speed-limit 5000000 --speed-time 20 \
    -o "$vm/base.qcow2" "https://$host/$VM_IMAGE_DIR/$VM_IMAGE"; then got=true; break; fi
  echo "cannot get it from $host"
done
[ "$got" = true ] || die "cannot download the VM's image"
echo "$VM_IMAGE_SHA256  $vm/base.qcow2" | sha256sum -c --quiet - || die "the VM's image has another checksum than the pinned one"

phase "prepare the VM"
# An overlay, larger than the image; cloud-init grows the file system.
qemu-img create -q -f qcow2 -F qcow2 -b "$vm/base.qcow2" "$vm/disk.qcow2" 12G || die "cannot make the VM's disk"
# What the guest needs, on a CD that only its root can read the passwords and the
# keytab on (-R keeps the modes). They are in no argument and not in the cloud-init data,
# which cloud-init logs.
(umask 077 && mkdir "$vm/t" "$vm/seed") || die "cannot make the VM's files"
cp -r "${BUILT[@]/#/$SRC/}" "$SRC/dist" "$SRC/$GUEST_SCRIPT" \
  "${SECRETS[@]/#/$SRC/}" "${FILES[@]/#/$SRC/}" "$vm/t/" ||
  die "cannot copy the VM's files"
[ ${#SECRETS[@]} = 0 ] || (cd "$vm/t" && chmod 0400 "${SECRETS[@]}") || die "cannot protect the VM's secrets"
# The rest of the time, less 60 s for the boot and 20 s for the logs here.
guest_limit=$((LIMIT - SECONDS - 80))
echo "instance-id: tunatest" >"$vm/seed/meta-data"
# A unit of its own, so that the checks run neither in cloud-init's SELinux
# domain nor under its time limits.
cat >"$vm/seed/user-data" <<YAML
#cloud-config
hostname: client
fqdn: client.$DOMAIN
prefer_fqdn_over_hostname: true
runcmd:
  - [mkdir, -m, "0700", /t]
  - [mount, -o, ro, /dev/disk/by-label/TUNATEST, /t]
  - [systemd-run, --no-block, --unit=tunatest, bash, /t/$GUEST_SCRIPT, "$DIRECTORY", "$SERVER_IP", "$guest_limit", "$CLIENT_IP"]
YAML
# cidata: the label that cloud-init looks for.
{ xorrisofs -quiet -V cidata -J -R -o "$vm/seed.iso" "$vm/seed" && xorrisofs -quiet -V TUNATEST -R -o "$vm/t.iso" "$vm/t"; } \
  >"$vm/xorriso.log" 2>&1 || { cat "$vm/xorriso.log"; die "cannot make the VM's CDs"; }

phase "boot; the guest has ${guest_limit}s"
# Two serial ports: the first is the guest's console, the second is only for
# sssd-vm-guest.sh, so that no kernel message can split its result line.
# Two more for the console logins, each the other's far end (a null modem): agetty
# runs on "getty", console-login.py types at "person". On PCI, as ISA ports 3 and 4
# share the interrupts of the first two. The guest finds them by their slots.
# A virtio GPU, and no other, for GDM's greeter; nothing shows its screen.
CONSOLE=$vm/console.log GUEST=$vm/guest.log
touch "$CONSOLE" "$GUEST"
# QEMU's monitor, on a pipe, for the screenshots.
{ mkfifo "$vm/monitor" && exec 3<>"$vm/monitor"; } || die "cannot make the monitor's pipe"
shots=0
screenshots() { # for each SHOT line of the guest that has none yet
  [ -d /out ] || return 0
  local names
  mapfile -t names < <(sed -nE 's/^=== SHOT ([a-z0-9-]+) ===$/\1/p' "$GUEST")
  while [ "$shots" -lt "${#names[@]}" ]; do
    echo "screendump /out/${names[shots]}.png -f png" >&3
    shots=$((shots + 1))
  done
}
# For tuna only: a TPM 2.0 in software, as the VM's /dev/tpmrm0.
TPM=()
if [ "$DIRECTORY" = tuna ]; then
  mkdir "$vm/tpm" || die "cannot make the TPM's directory"
  swtpm socket --tpm2 --tpmstate "dir=$vm/tpm" --ctrl "type=unixio,path=$vm/swtpm.sock" &
  SWTPM=$!
  for _ in {1..50}; do [ -S "$vm/swtpm.sock" ] && break; sleep 0.1; done
  [ -S "$vm/swtpm.sock" ] || die "swtpm did not start"
  TPM=(-chardev "socket,id=tpm,path=$vm/swtpm.sock" -tpmdev "emulator,id=tpm0,chardev=tpm"
    -device "tpm-crb,tpmdev=tpm0")
fi
qemu-system-x86_64 -machine q35 -accel kvm -cpu host -smp 2 -m 3072 -display none -no-reboot \
  -vga none -device virtio-gpu-pci "${TPM[@]}" \
  -drive "file=$vm/disk.qcow2,if=virtio,format=qcow2,cache=unsafe" \
  -drive "file=$vm/seed.iso,if=virtio,format=raw,readonly=on" \
  -drive "file=$vm/t.iso,if=virtio,format=raw,readonly=on" \
  -nic user,model=virtio-net-pci -device virtio-rng-pci \
  -serial "file:$CONSOLE" -serial "file:$GUEST" \
  -chardev "socket,id=getty,path=$vm/tty.sock,server=on,wait=off" -device pci-serial,chardev=getty,addr=0x10 \
  -chardev "socket,id=person,path=$vm/tty.sock" -device pci-serial,chardev=person,addr=0x11 \
  -monitor stdio <&3 >"$vm/monitor.log" &
QEMU=$!
tail -n +1 -f "$GUEST" &
TAIL=$!

# The whole line: the file can end in the middle of one.
RESULT='^=== RESULT exit=[0-9]+ passed=[0-9]+ failed=[0-9]+ known=[0-9]+ ===$'
why="no result within $LIMIT s"
while [ "$SECONDS" -lt $((LIMIT - 5)) ]; do
  # Before the look at the file, which may get its last line meanwhile.
  running=true; kill -0 "$QEMU" 2>/dev/null || running=false
  screenshots
  if grep -qE "$RESULT" "$GUEST"; then why=''; break; fi
  if grep -q 'Kernel panic' "$CONSOLE"; then why="kernel panic in the guest"; break; fi
  if [ "$running" = false ]; then why="the VM ended without a result"; break; fi
  sleep 1
done
sleep 1 # for tail
rc=2
if [ -z "$why" ]; then
  case $(grep -E "$RESULT" "$GUEST") in
    "=== RESULT exit=0 passed=0 "*) why="the guest ran no check" ;;
    "=== RESULT exit=0 passed="*" failed=0 "*) rc=0 ;;
    "=== RESULT exit=1 "*) rc=1 why="checks failed in the guest" ;;
    *) why="the guest did not finish its checks" ;;
  esac
fi
phase "end"
if [ "$rc" -ne 0 ]; then echo "--- the guest's console"; tail -n 400 "$CONSOLE"; echo "--- $why"; fi
exit "$rc"
