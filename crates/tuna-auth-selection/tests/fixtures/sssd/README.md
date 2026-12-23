Golden files for C7 in [docs/test-plan-sssd.md](../../../../../docs/test-plan-sssd.md):
the GDM `authSelection` JSON of SSSD's `pam_sss` on `gdm-switchable-auth`,
and the reply it accepts. tuna-greeter tests read them from here.

| Scenario | Request from SSSD | Reply |
|----------|-------------------|-------|
| Samba AD, password | `sssd_ad_password.json` | `reply_sssd_ad_password.json` (made-up password) |
| FreeIPA, external IdP (web login) | `sssd_ipa_eidp.json` | `reply_sssd_ipa_eidp.json` |

A FreeIPA user with only a password should get the same request: SSSD's
formatter is the same. So the FreeIPA check below uses this file too.

Not here yet: passkey and smartcard for both directories, and the web login for
Samba AD. There will be no file for FreeIPA's password plus OTP: SSSD does not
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
succeed, or to be refused when the provider names someone else. The unit tests of
this crate parse the requests and the web login's reply, and build the password's;
they do not need SSSD.

**When that check fails after an SSSD update:**

- `SSSD sends JSON now`: the bug is fixed. Empty `C7_BLOCKED_BY` in the
  script that failed, and name the first fixed version here and in the test plan.
- `the request equals sssd_ad_password.json (it differs)`, or the same for
  `sssd_ipa_eidp.json`, and SSSD's text is in the log: commit that text here, and
  update the version above and, if needed, the parser. Do not loosen the check.
- A failed check for `ipaidp` or `ipaidpwrong` without such a difference: read
  `FreeIPA server: the web login` in the log. It has the mock's requests and what
  FreeIPA's `ipa-otpd` and SSSD's `oidc_child` said.
- `a prompt outside the JSON protocol` with `C7_BLOCKED_BY` empty: SSSD sent no
  JSON and fell back to the plain prompt, so there is no text to commit. Do not
  touch the golden file. Look for `failed to generate JSON message` in
  `sssd_pam.log`.
