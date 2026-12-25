#!/usr/bin/bash
# The throwaway Samba AD domain controller of sssd-ad.sh, with a web page that
# needs a Kerberos ticket (C6) and a KDC that takes a smartcard (C7). Runs as
# root inside its container. With the argument "ready": exit 0 once the DC and
# the page's server answer.
set -uo pipefail
if [ "${1:-}" = ready ]; then
  set -e
  dig +short +time=1 +tries=1 @127.0.0.1 _ldap._tcp.ad.tunatest.lan SRV | grep -q 'dc\.ad\.tunatest\.lan'
  for port in 80 88 389 445 464; do (exec 3<>"/dev/tcp/127.0.0.1/$port"); done
  exit 0
fi

phase() { echo "=== DC: $1 (at ${SECONDS}s)"; }

DNF_LOG=/tmp/dnf.log
# A mirror, or its name, may fail for a moment, above all just after the network
# is made. Three tries, within 240 s in all.
install_packages() {
  local try end=$((SECONDS + 240))
  for try in 1 2 3; do
    timeout -k 10 $((end - SECONDS)) dnf -y --setopt=install_weak_deps=False install samba-dc bind-utils \
      krb5-pkinit ldb-tools openssl httpd mod_auth_gssapi >"$DNF_LOG" 2>&1 && return
    cat "$DNF_LOG"
    # No time left for the pause and another try.
    { [ "$try" -lt 3 ] && [ $((end - SECONDS)) -gt 15 ]; } || break
    sleep 15
  done
  echo "cannot install the DC packages (three tries at most, 240 s in all)"
  return 1
}

phase "install packages"
install_packages || exit 2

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

# ---- C7: adpk has a passkey, where SSSD's ad provider looks for it.
phase "passkey user"
timeout -k 10 60 samba-tool user create adpk "$(cat /t/adpk.pw)" || { echo "cannot create adpk"; exit 2; }
timeout -k 10 60 ldbmodify -H /var/lib/samba/private/sam.ldb <<LDIF || { echo "cannot store the passkey of adpk"; exit 2; }
dn: CN=adpk,CN=Users,DC=ad,DC=tunatest,DC=lan
changetype: modify
add: altSecurityIdentities
altSecurityIdentities: $(cat /t/adpk.passkey)
LDIF

# ---- C7: adsc signs in with a smartcard.
phase "smartcard logins"
timeout -k 10 60 samba-tool user create adsc "$(cat /t/adsc.pw)" || { echo "cannot create adsc"; exit 2; }
# SSSD finds the owner of a card by the certificate in the directory.
cert=$(openssl x509 -in /t/adsc.crt -outform DER | base64 -w0)
[ -n "$cert" ] || { echo "cannot read the certificate of adsc"; exit 2; }
timeout -k 10 60 ldbmodify -H /var/lib/samba/private/sam.ldb <<LDIF || { echo "cannot store the certificate of adsc"; exit 2; }
dn: CN=adsc,CN=Users,DC=ad,DC=tunatest,DC=lan
changetype: modify
add: userCertificate
userCertificate:: $cert
LDIF
# Fedora builds Samba with MIT Kerberos: samba starts krb5kdc with this file,
# which provision wrote, and krb5-pkinit is its plugin. The certificate of adsc
# has Microsoft's key usage and user principal name, not those of RFC 4556.
KDC_CONF=/var/lib/samba/private/kdc.conf
sed -i '/^\[kdcdefaults\]$/a\
\tpkinit_identity = FILE:/t/kdc.crt,/t/kdc.key\
\tpkinit_anchors = FILE:/t/ca.crt\
\tpkinit_eku_checking = scLogin\
\tpkinit_allow_upn = true' "$KDC_CONF"
grep -q 'pkinit_identity' "$KDC_CONF" || { echo "no [kdcdefaults] in $KDC_CONF"; cat "$KDC_CONF"; exit 2; }

# What systemd-tmpfiles would do, and the krb5.conf (default realm) that
# provision writes for the KDC.
mkdir -p /run/samba
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
# The DC finds its own records in its own DNS.
printf 'search ad.tunatest.lan\nnameserver 127.0.0.1\n' >/etc/resolv.conf

# ---- C6: a page for Negotiate only, no Basic fallback. After /etc/krb5.conf
# is in place: exportkeytab needs the default realm.
phase "start the web server"
SPN=HTTP/web.ad.tunatest.lan
KEYTAB=/etc/httpd/web.keytab
timeout -k 10 60 samba-tool user create websvc --random-password || { echo "cannot create websvc"; exit 2; }
timeout -k 10 60 samba-tool spn add "$SPN" websvc || { echo "cannot add $SPN"; exit 2; }
(umask 077; timeout -k 10 60 samba-tool domain exportkeytab "$KEYTAB" --principal="$SPN") ||
  { echo "cannot export the keytab of $SPN"; exit 2; }
{ chown apache:apache "$KEYTAB" && chmod 0400 "$KEYTAB"; } || { echo "cannot protect the keytab"; exit 2; }
echo "tuna-auth C6" >/var/www/html/index.html
# The error log goes to the container's log, which sssd-ad.sh prints.
cat >/etc/httpd/conf.d/c6.conf <<CONF
ServerName web.ad.tunatest.lan
ErrorLog /dev/stderr
<Location "/">
  AuthType GSSAPI
  AuthName "C6"
  GssapiAllowedMech krb5
  GssapiCredStore keytab:$KEYTAB
  Require valid-user
</Location>
CONF
# What its tmpfiles.d entry does.
install -d -o root -g apache -m 0710 /run/httpd
httpd -DFOREGROUND &
HTTPD=$!
web_up=false
for _ in $(seq 150); do
  if (exec 3<>/dev/tcp/127.0.0.1/80) 2>/dev/null; then web_up=true; break; fi
  [ -e "/proc/$HTTPD" ] || break
  sleep 0.2
done
[ "$web_up" = true ] || { echo "httpd did not start (or not within 30 s)"; exit 2; }

phase "start samba"
exec samba --foreground --no-process-group --debug-stdout
