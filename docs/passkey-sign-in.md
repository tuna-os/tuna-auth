# Passkey sign-in at login and unlock

**Status: proposed design. Not implemented, not enabled in any image.** For
[#113](https://github.com/tuna-os/tuna-auth/issues/113). Passkeys for apps and
browsers are a separate matter ([passkeys.md](passkeys.md)).

## Scope

A passkey here is a **local factor**: a credential on a CTAP2 security key that
`tuna-idbroker` enrols after an online sign-in and verifies itself, like the
[local password](offline-policy.md#local-password-unlock-in-the-broker).

- Not the provider's passkey. The device flow already lets a person use one in
  the browser of another device, and the broker sees only the tokens.
- Version 1: one USB key per user, with a client PIN set on the key. No NFC,
  Bluetooth, phone (hybrid) or TPM platform authenticator. The last can follow
  [libwebauthn#4](https://github.com/linux-credentials/libwebauthn/issues/4).
- `gdm-switchable-auth` only. `sudo`, `login` and ssh are unchanged, and SSSD's
  passkeys stay SSSD's.

## When it is accepted

A provider opts in with `offline_passkey = true`, which needs `hsm_type`
([offline-policy.md](offline-policy.md)); the default is off. The offline policy
applies unchanged: `offline_max_days`, invalidation on a refused account, and
no success for a disabled one.

- **Unlock:** offered without any network traffic. With a password enrolled
  too, both are offered, the passkey first when its key is connected.
- **Login at the greeter:** only while the provider is unreachable; otherwise
  sign-in is online. This needs offline greeter login, which does not exist yet,
  and comes after it. A passkey login yields no password, so it unlocks no
  password-protected keyring.

## Components

| Piece | Does |
|---|---|
| `tuna-idfido` (new helper) | Talks CTAP to the key: probe for a credential, make one, get an assertion. Decides nothing. |
| `tuna-auth-passkey` (new crate) | Pure: parses authenticator data and the COSE key, verifies assertions. Fuzzed. |
| `tuna-idbroker` | Challenge, policy, verification, stored record. |
| `pam_tuna`, `tuna-auth-proto` | Unchanged: the `authSelection` JSON passes through. |

The broker has `PrivateDevices=yes` and parses network input, so it gets no
`hidraw` access. The helper is socket-activated, one process per connection,
under its own user, and accepts only the broker's UID (`SO_PEERCRED`), over a
bounded framed protocol. Its unit has `PrivateNetwork=yes`,
`DevicePolicy=closed` and `DeviceAllow=char-hidraw rw`. That class includes
keyboards, so file permissions do the narrowing: a udev rule gives the helper's
group only devices with `ID_FIDO_TOKEN`. It needs its own SELinux domain.

## The greeter's prompt

`tuna-auth-selection` already builds and parses the `passkey` mechanism. In
gnome-shell 51.2 (`authServicesSSSDSwitchable.js`):

- `keyConnected: false` shows `initInstruction`. Inserting or removing a key
  restarts the transaction, so the broker probes once per transaction.
- Otherwise it asks `pinPrompt`, warns when `pinAttempts` is 3 or less, and
  after sending the PIN shows `touchInstruction`.
- `pinRequest` is not read, so keys with built-in verification get a PIN prompt
  too.

The broker sends `kerberos: false` and an empty `cryptoChallenge`, and ignores
what comes back in those fields. When the shim hangs up (cancel, key removal),
the helper must send `CTAPHID_CANCEL` and exit.

## Enrolment

1. Only after an online sign-in at the greeter that the provider's rules admit,
   after the local-password step, with a key connected and none enrolled.
2. A `passkey` prompt asks for the key's PIN (empty skips), then for a touch.
   A key without a PIN is not enrolled, and the person is told why.
3. `makeCredential`: RP ID `tuna-auth.invalid` (no web origin can claim it),
   ES256 or EdDSA, non-discoverable, a random user handle.
4. The broker requires the RP ID hash and the UP and UV flags, and stores the
   credential ID, public key and signature counter under the `(issuer, sub)`
   UID. Attestation is not verified: the online sign-in vouches for the key.

A failure or a skip leaves the login successful. As with the password, no
sign-in replaces an enrolment: after a lost or reset key an administrator
removes the user's record, which removes the password too. Choosing per factor
is left to the slice that adds password change.

## Assertion verification

The broker draws a new 32-byte random challenge for every attempt. The helper
sends SHA-256 of it as `clientDataHash`, with the one stored credential ID, the
PIN and user verification required. The broker succeeds only if all hold:

1. The credential ID is the stored one.
2. `rpIdHash` is SHA-256 of `tuna-auth.invalid`, and UP and UV are set.
3. The signature over `authenticatorData || SHA-256(challenge)` verifies with
   the stored key and its stored algorithm (`ring`).
4. If the stored or returned counter is not zero, the returned one is greater.
   Otherwise it refuses and logs a possible clone.

The new counter is stored before success is reported. A wrong PIN, a bad
assertion or no helper is `AuthErr`; a blocked key or lockout is `MaxTries`; a
disabled account is `PermDenied`.

## Offline use and storage

Nothing above needs a network. The offline record gets a new version with a
passkey blob (credential ID, public key, algorithm), the counter and a limiter
(`tuna-auth-lockout`). The blob is sealed by the `hsm_type` sealer. As for the
password, this does not stop someone who can write the state directory and use
the soft key or TPM, and the counter and limiter are not authenticated. With
`tpm`, a PCR 7 change makes the enrolment unusable.

A key blocks itself after 8 wrong PINs, and only a reset, which destroys all its
credentials, recovers it. The helper reads `pinRetries` first, and the broker
**never tries a PIN when 3 or fewer remain**. CTAP also asks for a replug after
3 wrong PINs in a row. PINs are held as `Secret` and wiped, and never stored.

## Dependencies and licences

Versions and licences as published on 2026-12-25.

| Dependency | Where | Licence |
|---|---|---|
| `ctap-hid-fido2` 3.6.1 | helper only | MIT |
| `hidapi` 2.6.7; its vendored C library, built static | helper only | MIT; BSD-3-Clause (one of its three) |
| `libudev` (systemd), linked dynamically | helper only | LGPL-2.1-or-later |
| `ciborium` 0.2.2 | parser crate | Apache-2.0 |
| `ring` (already used) | broker | Apache-2.0 AND ISC |

The crate licences in this tree are in `deny.toml`'s allowlist or offer one that
is, and there is no OpenSSL. `cargo deny` does not see C code, so the reviewer
checks `hidapi`'s. Building needs `libudev-dev`.

Not chosen:

| Candidate | Why not |
|---|---|
| `fido2-rs` / `libfido2` (the C library is BSD-2-Clause) | Pulls in OpenSSL, which `deny.toml` bans. |
| `libwebauthn` (LGPL-2.1-or-later) | Licence not in the allowlist; adds libdbus and Tokio. |
| `authenticator` (MPL-2.0) | Adds NSS or a second crypto backend. |
| `webauthn-rs-core` (MPL-2.0) | A web relying party, far more than four checks. |
| `pam-u2f` | Runs in the root process and skips the broker's policy. |

## Security review points

This changes the broker's authentication path, so it reopens the
[review gate](../SECURITY.md#review-gate).

- [ ] Verification is in the broker. A compromised helper sees PINs and can
      deny service, but cannot fake a success at unlock. At enrolment it can
      substitute its own public key, which is a lasting backdoor.
- [ ] Every success needs a fresh challenge, the stored credential, UP and UV.
- [ ] The helper's device access reaches no keyboard or other non-FIDO device.
- [ ] A malicious USB device is untrusted input. `ctap-hid-fido2` indexes into
      authenticator data in places; a panic must end only the helper. Audit
      that crate before adopting it.
- [ ] Other local programs with access to the key can ask it for assertions for
      any RP ID; they still need the PIN and a touch, and cannot answer the
      broker's challenge.
- [ ] Whoever completes the online sign-in enrols the key.
- [ ] A stolen key needs its PIN; a person at the keyboard cannot block the key.
- [ ] No PIN or challenge is logged; the parser and both decoders are fuzzed.

## Implementation slices

1. `tuna-auth-passkey` with software-generated test vectors and a fuzz target.
2. The record version, store and `OfflineAuth` calls.
3. `tuna-idfido`, its units, udev rule and SELinux domain.
4. Broker enrolment and unlock, tested in CI against a scripted helper.
5. Greeter login, after offline greeter login exists.

Before slice 4 ships, check by hand with real keys and GDM: the second prompt at
enrolment, cancel during touch, key removal and the PIN-retry floor.
