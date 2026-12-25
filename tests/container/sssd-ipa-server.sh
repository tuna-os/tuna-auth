#!/usr/bin/bash
# Runs inside the FreeIPA server container started by sssd-ipa.sh, as root.
#   ready      exit 0 once the installation is finished and `ipa` works
#   provision  create ipauser, ipadenied and ipaotp (who needs a one-time code
#              too), the client's host entry and keytab, and the access rule that
#              lets only ipauser in; start mock-idp.py, and create ipaidp and
#              ipaidpwrong, who sign in there; create ipasc, with a key and a
#              certificate from FreeIPA's CA for the client's smartcard; create
#              ipapk, with a passkey and no password, and install what the KDC
#              needs for that
#   idp-asked  exit 0 if the mock has told FreeIPA who signed in as ipaidpwrong
#   logs       print what is needed to understand a failed `provision` or web login
set -euo pipefail
export KRB5CCNAME=FILE:/root/admin.ccache
CLIENT=client.ipa.tunatest.lan
RULE=tunatest_ipauser
IDP_HOST=ipa.ipa.tunatest.lan IDP_PORT=9443 IDP_CLIENT=tunatest
IDP_LOG=/root/mock-idp.log
DNF_LOG=/root/dnf.log
PROVISION_ERR=/root/provision.err

# For the ERR trap: name the command that ends the run. $BASH_COMMAND is not
# expanded, so it shows no password. `set -e` keeps the command's exit status.
report_failure() { # STATUS LINE COMMAND
  echo "provision: line $2: exit $1: $3" | tee -a "$PROVISION_ERR" >&2 || true
}

add_user() { # NAME: with the password in /t/NAME.pw
  ipa user-add "$1" --first=Ipa --last=User --password <"/t/$1.pw"
  # A password set by an administrator has expired at once. Within the
  # policy's 90 days: FreeIPA refuses a later date. Not within SSSD's 7 days of
  # warnings.
  ipa user-mod "$1" --password-expiration="$(date -u -d '+30 days' +%Y%m%d%H%M%SZ)"
  # An expired password would ask for a new one here, and fail.
  KRB5CCNAME=FILE:/root/$1.ccache kinit "$1" <"/t/$1.pw" >/dev/null
}

# An HTTPS server with a certificate for this run. oidc_child, which talks to
# it for FreeIPA, checks it against the system's trusted certificates.
start_idp() {
  local dir=/root/mock-idp deadline
  (umask 077; mkdir "$dir")
  # A file of its own, so that no extension comes from the system's openssl.cnf.
  cat >"$dir/openssl.cnf" <<CONF
[req]
prompt = no
distinguished_name = name
x509_extensions = extensions
[name]
CN = $IDP_HOST
[extensions]
subjectAltName = DNS:$IDP_HOST
basicConstraints = critical, CA:TRUE
keyUsage = critical, digitalSignature, keyCertSign
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
CONF
  openssl req -x509 -config "$dir/openssl.cnf" -newkey rsa:2048 -nodes -days 2 \
    -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>"$dir/openssl.log" || { cat "$dir/openssl.log" >&2; return 1; }
  cp "$dir/cert.pem" /etc/pki/ca-trust/source/anchors/tunatest-mock-idp.pem
  # In this image /etc/pki/tls/certs is a symlink into /data. Fedora 45's
  # update-ca-trust deletes its old hash links there with a `find` that does not
  # follow it, and then fails to make them again: "File exists". So delete them
  # first; the slash after the path makes find follow the symlink.
  find /etc/pki/tls/certs/ -type l -regextype posix-extended -regex '.*/[0-9a-f]{8}\.[0-9]+' -delete
  update-ca-trust
  # In a session of its own and without this one's output: it must live on, and
  # not keep `podman exec` waiting. The wrong user signs in as someone else.
  setsid -f python3 -I /t/mock-idp.py --port "$IDP_PORT" --cert "$dir/cert.pem" --key "$dir/key.pem" \
    --client-id "$IDP_CLIENT" --secret-file /t/idp-secret.pw \
    --subject right=ipaidp-subject --subject wrong=someone-else </dev/null >"$IDP_LOG" 2>&1
  # Any answer will do (it is 404): it proves the name, the port and the trust.
  deadline=$((SECONDS + 10))
  until curl -sS --max-time 3 -o /dev/null "https://$IDP_HOST:$IDP_PORT/" 2>"$dir/curl.log"; do
    [ "$SECONDS" -lt "$deadline" ] ||
      { echo "the mock IdP does not answer:" >&2; cat "$dir/curl.log" "$IDP_LOG" >&2; return 1; }
    sleep 0.3
  done
}
add_idp_user() { # NAME PREFIX: NAME signs in at the mock's provider PREFIX
  local url=https://$IDP_HOST:$IDP_PORT/$2
  # idp_add in FreeIPA's ipaserver/plugins/idp.py: without --provider it wants
  # these four, also --auth-uri, which the device flow does not use. Each must be
  # an https URI with a host; a port is fine. No --keys-uri: there are no signed
  # tokens. --idp-user-id is the field of the userinfo answer here, and its
  # expected value in user-add. --secret reads the secret from stdin.
  ipa idp-add "mock-$2" --auth-uri="$url/auth" --dev-auth-uri="$url/device" \
    --token-uri="$url/token" --userinfo-uri="$url/userinfo" \
    --client-id="$IDP_CLIENT" --scope=openid --idp-user-id=sub --secret </t/idp-secret.pw
  # No password: with one, the KDC would offer that too.
  ipa user-add "$1" --first=Ipa --last=User --user-auth-type=idp \
    --idp="mock-$2" --idp-user-id="$1-subject"
}
# Its key and certificate go to /root/NAME.key and /root/NAME.crt, for the client.
add_cert() { # NAME
  local base=/root/$1 der out
  # FreeIPA wants the user's name as the CN and sets the rest of the subject.
  (umask 077; openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$1" \
    -keyout "$base.key" -out "$base.csr" 2>"$base.log") || { cat "$base.log" >&2; return 1; }
  ipa cert-request "$base.csr" --principal="$1" --certificate-out="$base.crt"
  der=$(openssl x509 -in "$base.crt" -outform DER | base64 -w0)
  # cert-request has stored it with the user already, if the profile says so, as
  # the default one does. Then this is refused, for that reason only.
  out=$(ipa user-add-cert "$1" --certificate="$der" 2>&1) ||
    grep -q 'already contains one or more values' <<<"$out" || { echo "$out" >&2; return 1; }
}

# The KDC's plugin for passkeys, and passkey_child, with which ipa-otpd would
# check a reply. FreeIPA only recommends the package, and the image is built
# without recommended ones.
install_passkey() {
  local try
  if ! rpm -q sssd-passkey; then
    # Twice: a mirror that stalls once need not stall again.
    for try in 1 2; do
      timeout -k 5 90 dnf -y --setopt=install_weak_deps=False install sssd-passkey >"$DNF_LOG" 2>&1 && break
      cat "$DNF_LOG" >&2
      [ "$try" -lt 2 ] || { echo "cannot install sssd-passkey (two tries, 90 s each at most)" >&2; return 1; }
    done
  fi
  # The second one makes the KDC load the plugin; it does so only at its start.
  ls /usr/libexec/sssd/passkey_child /etc/krb5.conf.d/sssd_enable_passkey
  systemctl restart krb5kdc
}

case ${1:-} in
  ready)
    # The image's own message, after ipa-server-install has succeeded.
    grep -q '^FreeIPA server configured\.' /var/log/ipa-server-configure-first.log
    kinit admin </t/admin.pw
    ipa user-show admin
    ;;
  provision)
    set -E # the trap holds in functions too
    trap 'report_failure "$?" "$LINENO" "$BASH_COMMAND"' ERR
    # First: everything below needs the KDC, and so shows that it is back.
    install_passkey
    kinit admin </t/admin.pw >/dev/null
    add_user ipauser
    add_user ipadenied
    add_user ipaotp
    # Prints the token's secret, which nobody needs: no login here uses a code.
    ipa otptoken-add --type=totp --owner=ipaotp --no-qrcode >/dev/null
    # After add_user, whose kinit has only the password.
    ipa user-mod ipaotp --user-auth-type=otp
    # What ipa-client-install would do. It expects systemd and D-Bus, which the
    # client container does not have. --force: the name is not in any DNS.
    ipa host-add "$CLIENT" --force
    # HBAC rules only allow: a user is refused when no enabled rule matches. So
    # one rule for ipauser, none for ipadenied, and the default allow_all off.
    ipa hbacrule-add "$RULE" --servicecat=all
    ipa hbacrule-add-user "$RULE" --users=ipauser
    ipa hbacrule-add-host "$RULE" --hosts="$CLIENT"
    ipa hbacrule-disable allow_all
    ipa-getkeytab -s ipa.ipa.tunatest.lan -p "host/$CLIENT" -k /root/client.keytab
    start_idp
    add_idp_user ipaidp right
    add_idp_user ipaidpwrong wrong
    add_user ipasc
    add_cert ipasc
    # No password: with one, the KDC would offer that too.
    ipa user-add ipapk --first=Ipa --last=User --user-auth-type=passkey
    ipa user-add-passkey ipapk "$(cat /t/ipapk.passkey)"
    ;;
  idp-asked) grep -qx 'GET /wrong/userinfo 200' "$IDP_LOG" ;;
  logs)
    set +e
    # The KDC's plugin and oidc_child are both in sssd-idp; sssd-passkey has the
    # same two for passkeys.
    rpm -q freeipa-server sssd-idp sssd-passkey
    echo "--- mock IdP log"; cat "$IDP_LOG"
    # ipa-otpd's, with what oidc_child says. It also makes the passkey challenge.
    echo "--- ipa-otpd journal"; journalctl --no-pager -o cat -n 150 -u 'ipa-otpd*'
    echo "--- krb5kdc.log"; tail -n 60 /var/log/krb5kdc.log
    # Last, where a reader of the job's log looks first.
    if [ -e "$PROVISION_ERR" ]; then echo "--- failed provision command"; cat "$PROVISION_ERR"; fi
    ;;
  *) echo "usage: $0 ready|provision|idp-asked|logs" >&2; exit 2 ;;
esac
