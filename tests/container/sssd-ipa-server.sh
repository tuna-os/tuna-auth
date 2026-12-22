#!/usr/bin/bash
# Runs inside the FreeIPA server container started by sssd-ipa.sh, as root.
#   ready      exit 0 once the installation is finished and `ipa` works
#   provision  create ipauser and the client's host entry and keytab
set -euo pipefail
export KRB5CCNAME=FILE:/root/admin.ccache
CLIENT=client.ipa.tunatest.lan

case ${1:-} in
  ready)
    # The image's own message, after ipa-server-install has succeeded.
    grep -q '^FreeIPA server configured\.' /var/log/ipa-server-configure-first.log
    kinit admin </t/admin.pw
    ipa user-show admin
    ;;
  provision)
    kinit admin </t/admin.pw >/dev/null
    ipa user-add ipauser --first=Ipa --last=User --password </t/ipauser.pw
    # A password set by an administrator has expired at once. Within the
    # policy's 90 days: FreeIPA refuses a later date. Not within SSSD's 7 days of
    # warnings.
    ipa user-mod ipauser --password-expiration="$(date -u -d '+30 days' +%Y%m%d%H%M%SZ)"
    # An expired password would ask for a new one here, and fail.
    KRB5CCNAME=FILE:/root/ipauser.ccache kinit ipauser </t/ipauser.pw >/dev/null
    # What ipa-client-install would do. It expects systemd and D-Bus, which the
    # client container does not have. --force: the name is not in any DNS.
    ipa host-add "$CLIENT" --force
    ipa-getkeytab -s ipa.ipa.tunatest.lan -p "host/$CLIENT" -k /root/client.keytab
    ;;
  *) echo "usage: $0 ready|provision" >&2; exit 2 ;;
esac
