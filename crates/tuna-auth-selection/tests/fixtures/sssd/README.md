Golden files for C7 in [docs/test-plan-sssd.md](../../../../../docs/test-plan-sssd.md):
the GDM `authSelection` JSON of SSSD's `pam_sss` on `gdm-switchable-auth`,
and the reply it accepts. tuna-greeter tests read them from here.

| Scenario | Request from SSSD | Reply |
|----------|-------------------|-------|
| Samba AD, password | `sssd_ad_password.json` | `reply_sssd_ad_password.json` (made-up password) |

Not here yet: every FreeIPA scenario, and the other mechanisms (passkey,
smartcard, web login).

**Not captured, and not sent by SSSD yet.** The request was written from the
source of SSSD 2.13.2, the version in Fedora 45
(`src/responder/pam/pamsrv_json.c`; its unit test `test_pamsrv_json.c` expects
the same text). It is what the formatter there produces. But for a user who can
only use a password that version never gets so far: `init_auth_data()` returns a
leftover `ENOENT`, and `pam_sss` asks with a plain `Password: ` prompt. The fix
is proposed in [SSSD/sssd#9824](https://github.com/SSSD/sssd/pull/9824).
First fixed version: none yet (2.13.3 has the bug too).

**Check:** `tests/container/sssd-ad.sh` (workflow `sssd`) signs in to a real
SSSD joined to a Samba AD domain. While `C7_BLOCKED_BY` is set in
`sssd-ad-client.sh`, it expects the bug above, reports it as `KNOWN`, and fails
once SSSD sends JSON. It then also compares that JSON with
`sssd_ad_password.json`, byte for byte except for a final newline. The unit
tests of this crate parse the request and build the reply; they do not need
SSSD.

**When that check fails after an SSSD update:**

- `SSSD sends JSON now`: the bug is fixed. Empty `C7_BLOCKED_BY`, and name the
  first fixed version here and in the test plan.
- `the request equals sssd_ad_password.json (it differs)`, and SSSD's text is
  in the log: commit that text here, and update the version above and, if
  needed, the parser. Do not loosen the check.
- `a prompt outside the JSON protocol` with `C7_BLOCKED_BY` empty: SSSD sent no
  JSON and fell back to the plain prompt, so there is no text to commit. Do not
  touch the golden file. Look for `failed to generate JSON message` in
  `sssd_pam.log`.
