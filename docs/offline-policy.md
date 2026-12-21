# Offline authentication policy

**Status: decided, opt-in only.** tuna-auth is enabled in no TunaOS image
until the external security review in
[tuna-os/tuna-desktop#1695](https://github.com/tuna-os/tuna-desktop/issues/1695)
passes. This policy is implemented as pure decision logic in
`crates/tuna-auth-offline`; wiring it into the broker remains future work.

## Decisions

- The default `offline_max_days` is **14 days**. An offline cache may be used
  only when its last successful online verification is no older than that
  limit. The exact expiry boundary is allowed; future timestamps and expired
  entries are denied.
- When the provider is reachable and reports the account active, authenticate
  online. When it reports the account disabled or deleted, deny access and
  invalidate the cached verifier, regardless of its age. This is the
  always-on `force_access_check_with_provider` policy.
- When the provider is unreachable, allow the offline verifier only while its
  cache entry remains within `offline_max_days`; otherwise deny.
- The TPM-backed sealer binds to PCR 7 (Secure Boot state), matching Ohio's
  disk-unlock policy. The opt-in `tpm` feature in `crates/tuna-auth-offline`
  uses `tss-esapi`; its sealed object leaves `noDA` clear, but the current PCR
  policy has no authorization value and does not permit PIN authentication.
  `pin_allowed()` stays false until a later slice binds the PIN as the sealed
  object's authorization value using `PolicyPCR` plus `PolicyAuthValue`, so
  the TPM's dictionary-attack lockout can count PIN failures. The software
  (`soft`) sealer does not provide hardware lockout, and the feature is off by
  default.
- The ignored TPM integration test exercises sealing/unsealing, tampering
  rejection, and PCR 7 policy rejection against swtpm. Run it with
  `TUNA_AUTH_TPM_TCTI=swtpm:host=localhost,port=2321 cargo test -p tuna-auth-offline --features tpm -- --ignored`;
  it extends PCR 7, so it must only be run against swtpm. CI installs and starts
  swtpm and runs this test. PIN authorization (`PolicyPCR` plus
  `PolicyAuthValue`) and broker wiring (`/dev/tpmrm0` `DeviceAllow` and
  selecting the sealer from `hsm_type`) remain future work.
