#!/usr/bin/bash
# The throwaway Samba AD domain controller of sssd-ad.sh. Runs as root inside
# its container. With the argument "ready": exit 0 once the DC answers.
set -uo pipefail
if [ "${1:-}" = ready ]; then
  set -e
  dig +short +time=1 +tries=1 @127.0.0.1 _ldap._tcp.ad.tunatest.lan SRV | grep -q 'dc\.ad\.tunatest\.lan'
  for port in 88 389 445 464; do (exec 3<>"/dev/tcp/127.0.0.1/$port"); done
  exit 0
fi

phase() { echo "=== DC: $1 (at ${SECONDS}s)"; }

phase "install packages"
timeout -k 10 240 dnf -y --setopt=install_weak_deps=False install samba-dc bind-utils >/tmp/dnf.log 2>&1 ||
  { cat /tmp/dnf.log; echo "cannot install samba-dc (or not within 240 s)"; exit 2; }

# The packaged smb.conf is for a file server; provision writes its own.
rm -f /etc/samba/smb.conf
# Samba numbers the owners of sysvol from 3000000, which a rootless engine
# does not map, and provision then panics. Any lower range will do here.
sed -i -e 's/^lowerBound: 3000000$/lowerBound: 30000/' -e 's/^upperBound: 4000000$/upperBound: 40000/' \
  /usr/share/samba/setup/idmap_init.ldif
phase "provision the domain"
timeout -k 10 180 samba-tool domain provision --realm=AD.TUNATEST.LAN --domain=ADTUNA \
  --server-role=dc --dns-backend=SAMBA_INTERNAL --host-name=dc \
  --adminpass="$(cat /t/admin.pw)" || { echo "cannot provision the domain"; exit 2; }
timeout -k 10 60 samba-tool user create aduser "$(cat /t/aduser.pw)" || { echo "cannot create aduser"; exit 2; }

# What systemd-tmpfiles would do, and the krb5.conf (default realm) that
# provision writes for the KDC.
mkdir -p /run/samba
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
# The DC finds its own records in its own DNS.
printf 'search ad.tunatest.lan\nnameserver 127.0.0.1\n' >/etc/resolv.conf
phase "start samba"
exec samba --foreground --no-process-group --debug-stdout
