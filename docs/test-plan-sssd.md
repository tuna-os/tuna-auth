# Test plan: tuna-auth beside SSSD (FreeIPA and Active Directory)

Issue: tuna-os/tuna-auth#2. Status: **no live run done yet**; see the results table.

## Scope and design

Owner's requirement: "Tuna-desktop should support open standards and protocols
for SSO and ideally freeipa and sssd (AD) too".

Design: the "Coexistence with SSSD" section of tuna-os/tuna-desktop
`docs/design/auth-primitives.md` (tuna-os/tuna-desktop#1694), and
[SECURITY.md](../SECURITY.md) item 11: users served by SSSD are not the
broker's, and the broker answers `UserUnknown` so the stack falls through to
`pam_sss`.

Properties:

| ID | Property |
|----|----------|
| C1 | Directory logins work through the shared PAM stack. |
| C2 | `pam_tuna` answers "unknown user" at once and without network traffic. |
| C3 | A broker that is down or broken does not block directory logins. |
| C4 | No name or UID collisions. |
| C5 | One owner per domain. |
| C6 | Kerberos SSO through KCM and SPNEGO. |
| C7 | SSSD's GDM JSON prompts are kept as golden files for tuna-greeter. |
| C8 | Both user databases resolve. |

## Environment

Throwaway realms and accounts only. Never join a real domain.

- **Servers**, on a karnataka VM (FreeIPA needs about 2 GB RAM and 1.5 GB of
  image, too much for punjab's disk):
  - FreeIPA: realm `IPA.TUNATEST.LAN`, domain `ipa.tunatest.lan`, user `ipauser`.
  - Samba AD DC: realm `AD.TUNATEST.LAN`, domain `ad.tunatest.lan`, user `aduser`.
  - Each DC gets a fixed IP on a private libvirt network; the client uses the
    DCs as its DNS.
- **Client:** a Fedora 45 VM or container until Ohio ships the packages
  (tuna-os/ohio#116); an Ohio VM after that. Install `sssd`, `sssd-ipa`,
  `sssd-ad`, `realmd`, `adcli`, `freeipa-client`, `pamtester`, `krb5-workstation`,
  `curl`, `tcpdump`, `systemd` (for `userdbctl`) and the tuna-auth build
  (`pam_tuna.so`, `tuna-idbroker` once it exists).
- PAM stack under test (the stack in `tests/container/pamtester-inner.sh`,
  `tuna-unix`, with `pam_sss` added after the broker):

  ```
  auth    [success=done user_unknown=ignore authinfo_unavail=ignore default=die] pam_tuna.so
  auth    sufficient pam_sss.so
  auth    sufficient pam_unix.so nullok
  auth    required   pam_deny.so
  ```

  Put it in `/etc/pam.d/tuna-sssd` for pamtester runs, and use the real
  `gdm-password` / `login` stacks for C1's second half.

Join the client:

```sh
# FreeIPA
ipa-client-install --unattended --domain ipa.tunatest.lan --realm IPA.TUNATEST.LAN \
  --principal admin --password "$IPA_ADMIN_PW" --mkhomedir
# Active Directory
realm join --user=Administrator ad.tunatest.lan   # password from stdin
```

A client is joined to one directory at a time unless a row says otherwise;
`realm leave` / `ipa-client-install --uninstall` between runs.

## Teardown (remove everything)

```sh
# client
realm leave ad.tunatest.lan || true
ipa-client-install --uninstall --unattended || true
sudo rm -f /etc/pam.d/tuna-sssd /etc/sssd/sssd.conf; sudo rm -rf /var/lib/sss
kdestroy -A || true
# karnataka
virsh destroy ipa-dc; virsh undefine ipa-dc --remove-all-storage
virsh destroy ad-dc;  virsh undefine ad-dc  --remove-all-storage
virsh net-destroy tunatest; virsh net-undefine tunatest
virsh list --all; virsh vol-list default   # must show no tunatest guest or image
```

## C1: directory logins through the shared PAM stack

Precondition: client joined; broker running with at least one local provider user.

```sh
getent passwd ipauser@ipa.tunatest.lan
printf '%s\n' "$IPAUSER_PW" | pamtester tuna-sssd ipauser@ipa.tunatest.lan authenticate acct_mgmt
printf '%s\n' "$ADUSER_PW"  | pamtester tuna-sssd aduser@ad.tunatest.lan authenticate acct_mgmt
# a real login: ssh and a console/GDM login as the directory user
ssh -o PreferredAuthentications=password ipauser@ipa.tunatest.lan@localhost true
```

Pass: every command exits 0; wrong password exits non-zero; `journalctl -u sssd`
shows `pam_sss` handled the request; a broker user still logs in through the
broker.

## C2: unknown user is immediate and silent

Precondition: broker running; directory user known only to SSSD.

```sh
sudo tcpdump -i any -w /tmp/c2.pcap 'not port 22' &   # TCPDUMP=$!
time pamtester tuna-sssd ipauser@ipa.tunatest.lan authenticate </dev/null
sudo kill $TCPDUMP
sudo tcpdump -nr /tmp/c2.pcap 'host <broker-provider-IP> or port 443'
```

(Run the `pamtester` line against a stack with only `pam_tuna` to isolate it:
`tuna-test`.) Pass: `pam_tuna` returns `PAM_USER_UNKNOWN` in well under 100 ms,
and the capture holds no packet to a provider or IdP caused by the call (only
the unix socket to the broker; DNS or Kerberos traffic must come from `pam_sss`
in the full stack, not from the `pam_tuna`-only stack).

## C3: broker down or broken does not block directory logins

In-container proxy (in CI): `tests/container/pamtester-inner.sh`, checks
"broker down falls through to permit" and "broker hangs up: no fallthrough".

Live:

```sh
sudo systemctl stop tuna-idbroker      # down
printf '%s\n' "$IPAUSER_PW" | pamtester tuna-sssd ipauser@ipa.tunatest.lan authenticate
sudo systemctl start tuna-idbroker; sudo kill -STOP "$(pidof tuna-idbroker)"   # hung
printf '%s\n' "$IPAUSER_PW" | timeout 30 pamtester tuna-sssd ipauser@ipa.tunatest.lan authenticate
sudo kill -CONT "$(pidof tuna-idbroker)"
```

Pass: the directory login succeeds in both cases. A broker user must fail
closed when the broker is broken (never succeed without the broker).

## C4: no name or UID collisions

```sh
getent passwd | awk -F: '{print $1}' | sort | uniq -d     # names
getent passwd | awk -F: '{print $3}' | sort | uniq -d     # UIDs
userdbctl user --output=json | jq -r '.[] | "\(.uid) \(.userName)"' | sort | uniq -d
```

Pass: all three print nothing, with directory users resolved. The broker's UID
range (see userdb) and the SSSD `ldap_idmap_range_*` ranges do not overlap.
Try a broker user named like a directory short name; the second owner must be
refused, not shadowed.

## C5: one owner per domain

Unit tests: `cargo test -p tuna-auth-policy sssd`
(`tuna_auth_policy::check_sssd_overlap`). Live, once `tuna-idbroker` exists:

```sh
# with the client joined to ipa.tunatest.lan
echo 'domain = ipa.tunatest.lan' | sudo tee -a /etc/tuna/auth.d/provider.conf  # throwaway
sudo systemctl restart tuna-idbroker; systemctl is-active tuna-idbroker; journalctl -u tuna-idbroker -n 5
```

Pass: the broker refuses to start, and the log names `ipa.tunatest.lan`.
With a non-overlapping domain it starts. Repeat for AD, for `krb5_realm` in
other case, and a trailing dot.

## C6: Kerberos SSO through KCM and SPNEGO

Precondition: `sssd-kcm` enabled; `krb5.conf` has `default_ccache_name = KCM:`;
a web service principal `HTTP/web.ipa.tunatest.lan` on the DC with a test page
that needs Negotiate.

```sh
printf '%s\n' "$IPAUSER_PW" | pamtester tuna-sssd ipauser@ipa.tunatest.lan authenticate   # pam_sss gets a TGT
klist                                  # shows KCM: ccache and krbtgt/IPA.TUNATEST.LAN
curl --negotiate -u : -sS -o /dev/null -w '%{http_code}\n' http://web.ipa.tunatest.lan/
```

Pass: `klist` lists the TGT in the `KCM:` cache, `curl` prints `200` without a
password prompt, and `klist` then shows the `HTTP/...` service ticket. Repeat for
`ad.tunatest.lan`. The broker's own login must not replace or clear the KCM cache.

## C7: SSSD GDM JSON prompts as golden files

Capture what `pam_sss` sends on `gdm-switchable-auth` for password, then
(FreeIPA with OTP) password plus token, and AD; record the PAM conversation
(`PAM_TEXT_INFO` / binary prompt carrying the `authSelection` JSON) with
`pamtester`-style conversation logging or `strace -f -e trace=write -s 4096 gdmflexiserver`.

Store them as `crates/tuna-auth-selection/tests/fixtures/sssd/sssd_<scenario>.json`
(see the README there), next to the existing fixtures, with the reply the
greeter must send. Pass: files committed, and a `tuna-auth-selection` test
parses each one and builds the matching reply.

## C8: both user databases resolve

```sh
getent passwd ipauser@ipa.tunatest.lan aduser@ad.tunatest.lan alice   # alice: broker user
getent group  'domain users@ad.tunatest.lan'
userdbctl user ipauser@ipa.tunatest.lan; userdbctl user alice
id ipauser@ipa.tunatest.lan; id alice
```

Pass: every lookup succeeds, from the right owner (`userdbctl` shows the
service `io.systemd.Multiplexer`/`sssd` vs the broker), and stopping the broker
leaves directory lookups working, and vice versa.

## Results

| ID | FreeIPA | Samba AD | Date | Notes |
|----|---------|----------|------|-------|
| C1 | not run | not run | | |
| C2 | not run | not run | | |
| C3 | not run | not run | | |
| C4 | not run | not run | | |
| C5 | not run | not run | | unit tests only |
| C6 | not run | not run | | |
| C7 | not run | not run | | |
| C8 | not run | not run | | |
