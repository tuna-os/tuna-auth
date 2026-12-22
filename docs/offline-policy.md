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
  uses `tss-esapi` and is off by default. It seals in two ways:
  - The local password verifier (`seal`) uses a `PolicyPCR` policy without an
    authorization value. The TPM does not rate-limit it.
  - The PIN verifier (`seal_with_pin`) uses `PolicyPCR` plus
    `PolicyAuthValue`, with the PIN as the object's authorization value and
    `noDA` clear. The TPM counts wrong PINs and refuses every PIN during its
    dictionary-attack lockout. How many failures it allows, and how fast it
    forgets them, are the TPM's own settings; a correct PIN does not reset the
    count.
- A PIN lockout does not block the local password: the parent key is `noDA`.
- `pin_allowed()` stays false until the broker enrols and checks PINs through
  the PIN-bound calls. The software (`soft`) sealer never provides hardware
  lockout.
- The ignored TPM tests cover sealing/unsealing, tampering, PCR 7 policy
  rejection, wrong PINs and lockout. They extend PCR 7 and leave the TPM
  locked out, so they refuse to run against anything but swtpm, and need a
  fresh one each time. CI starts swtpm and runs them. To run them by hand:
  `TUNA_AUTH_TPM_TCTI=swtpm:host=localhost,port=2321 cargo test -p tuna-auth-offline --features tpm -- --ignored --test-threads=1`.
- Broker wiring (`/dev/tpmrm0` `DeviceAllow` and selecting the sealer from
  `hsm_type`) remains future work.
