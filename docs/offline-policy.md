# Offline authentication policy

**Status: decided, not shipped.** tuna-auth is enabled in no TunaOS image
until the outside security review in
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
- A TPM-backed sealer must bind to PCR 7 (Secure Boot state), matching Ohio's
  disk-unlock policy. A software (`soft`) sealer may protect the password
  verifier, but does not provide hardware dictionary-attack lockout, so PIN
  authentication is never offered with it (`hsm_type=soft` precedent).
- The TPM-backed sealer (`tss-esapi` or `kanidm-hsm-crypto`) and PIN
  dictionary-attack lockout are a later slice. Nothing here adds TPM
  dependencies or broker wiring.
