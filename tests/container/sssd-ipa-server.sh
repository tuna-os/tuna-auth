#!/usr/bin/bash
# Runs inside the FreeIPA server container started by sssd-ipa.sh, as root.
#   ready      exit 0 once the installation is finished and `ipa` works
#   provision  create ipauser and ipadenied, the client's host entry and keytab,
#              and the access rule that lets only ipauser in
set -euo pipefail
export KRB5CCNAME=FILE:/root/admin.ccache
CLIENT=client.ipa.tunatest.lan
RULE=tunatest_ipauser

add_user() { # NAME: with the password in /t/NAME.pw
  ipa user-add "$1" --first=Ipa --last=User --password <"/t/$1.pw"
  # A password set by an administrator has expired at once. Within the
  # policy's 90 days: FreeIPA refuses a later date. Not within SSSD's 7 days of
  # warnings.
  ipa user-mod "$1" --password-expiration="$(date -u -d '+30 days' +%Y%m%d%H%M%SZ)"
  # An expired password would ask for a new one here, and fail.
  KRB5CCNAME=FILE:/root/$1.ccache kinit "$1" <"/t/$1.pw" >/dev/null
}

case ${1:-} in
  ready)
    # The image's own message, after ipa-server-install has succeeded.
    grep -q '^FreeIPA server configured\.' /var/log/ipa-server-configure-first.log
    kinit admin </t/admin.pw
    ipa user-show admin
    ;;
  provision)
    kinit admin </t/admin.pw >/dev/null
    add_user ipauser
    add_user ipadenied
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
    ;;
  *) echo "usage: $0 ready|provision" >&2; exit 2 ;;
esac
