Golden files for C7 in [docs/test-plan-sssd.md](../../../../../docs/test-plan-sssd.md):
the GDM `authSelection` JSON that SSSD's `pam_sss` sends on `gdm-switchable-auth`,
and the reply it accepts. tuna-greeter tests read them from here.

| Scenario | SSSD sends | Reply |
|----------|------------|-------|
| Samba AD, password | `sssd_ad_password.json` | `reply_sssd_ad_password.json` (made-up password) |

Not here yet: every FreeIPA scenario, and the other mechanisms (passkey,
smartcard, web login).

**SSSD version:** 2.13.2 (Fedora 45). The request was written from that
version's source (`src/responder/pam/pamsrv_json.c`; its unit test
`test_pamsrv_json.c` expects the same text), not captured.

**Check:** `tests/container/sssd-ad.sh` (workflow `sssd`) signs in to a real
SSSD joined to a Samba AD domain and compares what SSSD sends with
`sssd_ad_password.json`, byte for byte except for a final newline. The unit
tests of this crate parse the request and build the reply.

**Refresh after an SSSD update:** when that check fails, its log shows both
texts and the `sssd` package version. Commit SSSD's text here, and update the
version above and, if needed, the parser. Do not loosen the check.
