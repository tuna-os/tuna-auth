Golden files for C7 in [docs/test-plan-sssd.md](../../../../../docs/test-plan-sssd.md):
the GDM `authSelection` JSON of SSSD's `pam_sss` on `gdm-switchable-auth`,
and the reply it accepts. tuna-greeter tests read them from here.

| Scenario | Request from SSSD | Reply |
|----------|-------------------|-------|
| Samba AD, password | `sssd_ad_password.json` | `reply_sssd_ad_password.json` (made-up password) |
| Samba AD, passkey | `sssd_ad_passkey.json` | `reply_sssd_ad_passkey.json` (made-up PIN) |
| Samba AD, smartcard | `sssd_ad_smartcard.json` | `reply_sssd_ad_smartcard.json` (made-up PIN) |
| FreeIPA, external IdP (web login) | `sssd_ipa_eidp.json` | `reply_sssd_ipa_eidp.json` |
| FreeIPA, passkey | `sssd_ipa_passkey.json` (made-up challenge) | `reply_sssd_ipa_passkey.json` (made-up PIN, the same challenge) |
| FreeIPA, smartcard | `sssd_ipa_smartcard.json` | `reply_sssd_ipa_smartcard.json` (made-up PIN) |

A FreeIPA user with only a password should get the same request: SSSD's
formatter is the same. So the FreeIPA check below uses this file too.

There will be no file for a web login with Samba AD, whose KDC has no such
mechanism (see the test plan), nor for FreeIPA's password plus OTP: SSSD does not
support 2FA with this protocol.

**Password: not captured, and not sent by SSSD yet.** The request was written from the
source of SSSD 2.13.2, the version in Fedora 45
(`src/responder/pam/pamsrv_json.c`; its unit test `test_pamsrv_json.c` expects
the same text). It is what the formatter there produces. But for a user who can
only use a password that version never gets so far: `init_auth_data()` returns a
leftover `ENOENT`, and `pam_sss` asks with a plain `Password: ` prompt. The fix
is proposed in [SSSD/sssd#9824](https://github.com/SSSD/sssd/pull/9824).
First fixed version: none yet (2.13.3 has the bug too).

**Web login: not captured either.** The request was written from the same source:
fields and order from `json_format_mechanisms()` in `pamsrv_json.c`, the two
prompts from `pamsrv_json.h`. `uri` and `code` are the fixed values of the mock
provider, `tests/container/mock-idp.py`. The bug above does not apply: for this
user `init_auth_data()` finds web login data, so no `ENOENT` is left over. The
reply is the one gnome-shell sends; SSSD takes the code from its own request
(`json_unpack_oauth2_code()`).

**Smartcard: not captured from FreeIPA.** The request was written from the same
source: `json_format_mechanisms()`, and `get_cert_prompt()` in `pamsrv_p11.c` for
`certInstruction`, which is the label and the certificate's subject on two lines.
Fedora 45's SSSD 2.13.2 sent the same bytes in a trial with a SoftHSM token and a
plain MIT KDC in FreeIPA's place. `tokenName`, `keyId` and `label` are the names
that `sssd-ipa-client.sh` gives them, `moduleName` is SoftHSM's path on x86_64,
and the subject is what FreeIPA's CA makes of the user's name. The user has a
password too, so SSSD offers both. The reply has the PIN and the certificate's
four names, as gnome-shell 51.2 sends them and `json_unpack_smartcard()` reads
them. This crate's `parse_reply` does not know that answer yet.

**Smartcard, Samba AD:** the FreeIPA pair with the names that `sssd-ad-client.sh`
gives the key and the subject that `sssd-ad.sh` gives the certificate. Fedora 45's
SSSD 2.13.2 sent the same bytes in a trial against its Samba 4.25.3.

**Passkey, Samba AD:** written from the same source: `obtain_passkey_data()` and
`json_format_mechanisms()` in `pamsrv_json.c`, the prompts from `pamsrv_json.h`.
Nothing in it depends on the user's passkey or on a security key. The user has a
password too, so SSSD offers both. Fedora 45's SSSD 2.13.2 sent the same bytes in a
trial against its Samba 4.25.3. Only the request is checked against SSSD: no login
with this reply has succeeded, because that needs the key.

**Passkey, FreeIPA:** written from the same source. Here the KDC offers the passkey,
so `kerberos` is `true` and `cryptoChallenge` is set: FreeIPA's `ipa-otpd` makes 32
random bytes for each request, in base64. The files have 32 zero bytes instead. SSSD
finds the pending request again by its challenge, so a greeter must send `kerberos`
and `cryptoChallenge` back unchanged. `pinRequest` follows FreeIPA's setting for user
verification, which is on by default. The user has no password, so SSSD offers only
the passkey. Fedora 45's SSSD 2.13.2 sent the same bytes, but for the challenge, in a
trial with a plain MIT KDC and a stand-in for `ipa-otpd`. Here too, no login with
this reply has succeeded.

**Check:** `tests/container/sssd-ad.sh` (workflow `sssd`) signs in to a real
SSSD joined to a Samba AD domain. While `C7_BLOCKED_BY` is set in
`sssd-ad-client.sh`, it expects the bug above, reports it as `KNOWN`, and fails
once SSSD sends JSON. It then also compares that JSON with
`sssd_ad_password.json`, byte for byte except for a final newline.
`tests/container/sssd-ipa.sh` does the same with FreeIPA, with its own
`C7_BLOCKED_BY` in `sssd-ipa-client.sh`. It also prints what a user who needs
password plus OTP gets, and checks only that the password alone does not sign
that user in. For a user of an external IdP it compares SSSD's request with
`sssd_ipa_eidp.json` in the same way, sends the reply, and expects the login to
succeed, or to be refused when the provider names someone else. For the smartcard
it compares the request with `sssd_ipa_smartcard.json`, and expects the right PIN
to sign in and a wrong one to be refused. The Samba AD script does the same with
`sssd_ad_smartcard.json`. It also compares the passkey request with
`sssd_ad_passkey.json`, and expects a refusal because there is no security key.
The FreeIPA script does the same with `sssd_ipa_passkey.json`, with one difference:
it first checks that the challenge is the base64 of 32 bytes, and then replaces that
one value with the golden file's before it compares.
The unit tests of this crate parse the requests and the replies for the web login
and the passkey, build the password's, and check that the smartcard replies name
the certificate offered; they do not need SSSD.

**When that check fails after an SSSD update:**

- `SSSD sends JSON now`: the bug is fixed. Empty `C7_BLOCKED_BY` in the
  script that failed, and name the first fixed version here and in the test plan.
- `the request equals sssd_ad_password.json (it differs)`, or the same for
  `sssd_ipa_eidp.json`, `sssd_ipa_smartcard.json`, `sssd_ad_smartcard.json`,
  `sssd_ad_passkey.json` or `sssd_ipa_passkey.json`, and SSSD's text is in the log:
  commit that text here, and update the version above and, if needed, the parser. Do
  not loosen the check. For `sssd_ipa_passkey.json`, take the text that the failed
  check prints after `SSSD:`, which has the fixed challenge in it already, and not
  the one under `C7: recorded for ipapk`, which has a random one.
- A failed check for `ipapk` without such a difference: read
  `kinit as ipapk: does the KDC offer the passkey?` in the log. If its list of
  pre-authentication types has no 153, look at the server: `sssd-passkey` must be
  installed there, and `ipa-otpd`'s journal, under `FreeIPA server: the web login`,
  says whether it made a challenge. If 153 is there, look at SSSD on the client.
- A failed check for `ipaidp` or `ipaidpwrong` without such a difference: read
  `FreeIPA server: the web login` in the log. It has the mock's requests and what
  FreeIPA's `ipa-otpd` and SSSD's `oidc_child` said.
- A failed check for `ipasc` or `adsc`: read `p11_child, as SSSD runs it before the login`
  and `kinit with the smartcard` in the log. They show whether SSSD's helper
  accepts the certificate, OCSP included (FreeIPA only), and whether the KDC does.
- `a prompt outside the JSON protocol` with `C7_BLOCKED_BY` empty: SSSD sent no
  JSON and fell back to the plain prompt, so there is no text to commit. Do not
  touch the golden file. Look for `failed to generate JSON message` in
  `sssd_pam.log`.
