# Offline authentication policy

**Status: decided, opt-in only.** tuna-auth is enabled in no TunaOS image
until the external security review in
[tuna-os/tuna-desktop#1695](https://github.com/tuna-os/tuna-desktop/issues/1695)
passes. This policy, and the layer the broker will call to apply it, are
implemented in `crates/tuna-auth-offline`; `tuna-idbroker` does not call it
yet.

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
- `pin_allowed()` stays false: it describes a sealer's plain `seal`, which
  never limits guesses in hardware. `OfflineSealer::supports_pin()` is what
  permits a PIN. It is true only for the TPM, where `OfflineRecord` enrols and
  checks PINs through the PIN-bound calls. The software (`soft`) sealer never
  provides hardware lockout.
- The ignored TPM tests cover sealing/unsealing, tampering, PCR 7 policy
  rejection, wrong PINs and lockout. They extend PCR 7 and leave the TPM
  locked out, so they refuse to run against anything but swtpm, and need a
  fresh one each time. CI starts swtpm and runs them. To run them by hand:
  `TUNA_AUTH_TPM_TCTI=swtpm:host=localhost,port=2321 cargo test -p tuna-auth-offline --features tpm -- --ignored --test-threads=1`.

## The layer for the broker

`crates/tuna-auth-offline/src/record.rs` has no file I/O and reads no clock:

- `OfflineSealer` is chosen by `hsm_type`: exactly `soft` or `tpm`. `tpm`
  without a reachable TPM, or in a build without the feature, is an error. It
  never falls back to `soft`.
- `OfflineRecord` holds one user's last online check, sealed password and PIN
  verifiers, and one limiter per factor. It encodes to and from bytes.
- `check_password` and `check_pin` apply the policy above (with the
  configured `offline_max_days`), then the limiter, and only then unseal and
  verify. A TPM error or damaged blob is "unavailable": neither a success nor
  a counted guess.

The sealed blobs are authenticated, but the record's timestamp and limiter
counters are **not**. Whoever can write the stored record can extend the
offline period or clear a lockout, so it must live in the broker's private
state directory. It must be stored after every check, before the outcome is
reported; the store below does both.

## The store

`OfflineStore` (`crates/tuna-auth-offline/src/store.rs`) keeps the records on
disk, so that wrong guesses, lockouts and invalidation survive a restart. The
broker reaches it through `OfflineAuth`, below.

- The directory must already exist and be private to the broker (0700). A
  symlink, or any access for group or others, is refused. The store never
  creates the directory or changes its mode. With systemd's `DynamicUser=`,
  `/var/lib/<name>` is a symlink, so the broker would have to pass the
  resolved path.
- Each user has one file, `<uid>.offline`. A file that is a symlink, not a
  regular file, open to group or others, or longer than any valid record is
  refused.
- Writes go to a temporary file that is synced and renamed into place, then
  the directory is synced. One lock file, held across the whole load, change
  and store, serialises every operation.
- A check stores the record before it returns. If loading or storing fails,
  the outcome is "unavailable" for right and wrong secrets alike. If the
  provider reported the account disabled, the factors may then still be on
  disk, and the caller must call `invalidate`. `OfflineAuth` avoids this by
  deleting the record in the first place.
- Checks and enrolment leave a damaged record in place and never treat it as
  an empty one. The next successful online login (`record_online`) replaces
  it with a record without factors, which also resets its limiters.
- For `hsm_type` `soft`, `load_or_create_soft_key` keeps the key in `soft.key`
  in the same directory. Whoever can read the directory therefore has both the
  key and the sealed verifiers. The broker must not call it for `tpm`.

The store relies on the broker's private 0700 state directory. It does **not**
protect against someone who can write there or restore an old copy: that can
clear a lockout, extend the offline period or bring back a removed factor.

## What the broker calls

`OfflineAuth` (`crates/tuna-auth-offline/src/service.rs`) owns the store and
the sealer that `hsm_type` selects:

- `open` creates or loads `soft.key` only for `soft`. For `tpm`, a missing TPM
  or a build without the feature is an error, and no key file is created.
- `enrolled` says which factors to offer. A stored PIN counts only when the
  sealer supports PINs. A damaged or unsafe record is an error, never "not
  enrolled".
- `check` checks one factor. If the provider reports the account disabled, it
  does not try the secret and deletes the user's record. If that fails, the
  outcome is "unavailable".

`crates/tuna-auth-conversation`, the login state machine the broker will
drive, verifies no secret itself. `Conversation::on_reply` returns the typed
secret as `Outcome::CheckSecret`. `Conversation::on_secret` takes a callback,
which the broker implements with `OfflineAuth::check`, and calls it at most
once: for the password if one is enrolled, otherwise for the PIN. A failed
password is not retried as a PIN, because that would spend the TPM's lockout
attempts. The outcomes map to PAM as follows:

| Outcome | Verdict |
| --- | --- |
| `Success` | `Success` |
| `WrongSecret`, `Wait` | `AuthErr` |
| `Locked` | `MaxTries` |
| `Denied`, `DeniedAndInvalidated` | `PermDenied` |
| `UseOnline`, `NotEnrolled`, `Unavailable` | `AuthErr` |

## What remains

- Calling `OfflineAuth` and `Conversation` from `tuna-idbroker`.
- The `hsm_type` configuration key.
- `DeviceAllow` for `/dev/tpmrm0` in the broker's unit.
