# Dependency audit: `ctap-hid-fido2` 3.6.1

Date: 2026-12-25. Reviewer: Claude Sonnet 5.6. For
[passkey-sign-in.md](../passkey-sign-in.md), slice 3. This is an audit of one
dependency, not one of the security reviews of the
[review gate](../../SECURITY.md#review-gate).

Method: reading the crate's source as published on crates.io, on the paths a
`tuna-idfido` backend would use (HID, CTAPHID, `getInfo`, `clientPin`,
`makeCredential`, `getAssertion`). Nothing was run against a key, the panics
below were not reproduced, and `hidapi`'s C source and the other dependencies
were not audited. `file:line` references are to the crate's `src/`.

## Result

**The crate is not adopted yet: it cannot send the broker's `clientDataHash`.**
No dependency was added and there is still no backend.

Both commands take a *challenge* and send SHA-256 of it
(`make_credential_command.rs:30`, `get_assertion_command.rs:24`,
`util.rs:25`). No public call takes the hash itself, and the CTAPHID layer
under it is private. The helper receives only the 32-byte `client_data_hash`,
so the key would sign over SHA-256 of that, and every assertion would fail the
broker's check.

### Ways forward, for the maintainer

1. **Recommended: send the helper the challenge.** The library then hashes it,
   which is what [the design](../passkey-sign-in.md#assertion-verification)
   says the helper does. The protocol field, the `Key` trait and the two places
   in `crates/tuna-idbroker/src/pam.rs` that fill it change; verification does
   not. Enrolment, which today sends 32 random bytes as the hash, would send
   them as the challenge.
2. Get a raw-hash call added upstream, or fork or vendor the crate.
3. Use another library, or write the CTAPHID and CTAP2 code here.

## Decision

2026-12-25, for the maintainer
([#10](https://github.com/tuna-os/tuna-auth/issues/10)): option 1. The helper
now receives the challenge, and the crate is adopted, pinned to 3.6.1, not
forked or vendored, behind `tuna-idfido`'s non-default `ctap` feature. The
result above records the state before that change. The backend handles the
findings below, except that replies' channel IDs are still not checked and the
library's PIN secrets are still not wiped. `cargo audit` and `cargo deny`'s
bans, licence and source checks passed on the new tree.

## Other findings

None of these alone rules the crate out. A backend has to handle them.

### Panics

The release profile unwinds, and the helper serves one connection per process,
so a panic ends only that process.

| Where | When |
|---|---|
| `fidokey/mod.rs:48`, `hid/mod.rs:80` | `HidApi::new().expect(..)` fails |
| `make_credential_response.rs:35-90` | authenticator data is shorter than its fields or its credential ID length say (unchecked slices) |
| `get_assertion_response.rs:21-45` | authenticator data is under 37 bytes |
| `ctaphid.rs:379-443` | the reply loop ends with status byte 0 and no reply packet (for example `CTAPHID_ERROR` with code 0): an empty buffer is sliced |

CBOR nesting is limited by `ciborium` (256 levels).

### Transport

- **No read timeout.** `read` blocks until the device sends. A silent device
  hangs the helper, which would keep the PIN lock. The backend must end the
  process when the peer hangs up, not only send `CTAPHID_CANCEL`.
- **Cancel does not work during a touch wait.** `read` holds the device mutex
  that `write` needs (`fidokey/mod.rs:73-89`). The packet has to go through a
  second handle on the same hidraw path, with the channel ID from `get_cid()`.
- **The channel ID and sequence numbers of replies are not checked.** A hidraw
  reader also gets the replies to other programs using the key, so one of those
  can be taken for ours, including a `pinRetries` count that the PIN floor
  relies on. A wrong assertion still fails the broker's verification.
- Short reads are not detected; the rest of the 64-byte buffer stays zero.

### Secrets and PIN handling

- The PIN is borrowed as `&str` and only its hash is derived. The PIN hash, the
  shared secret and the PIN token are **not wiped**.
- An empty PIN is refused, but **1 to 3 code points are sent to the key**. The
  backend must enforce the minimum of 4.
- `GetAssertionArgs` and `MakeCredentialArgs` derive `Debug` and hold the PIN.
  Never format them.
- `getPinToken` (the legacy call) with protocol 1 is the default. A key with
  only protocol 2 needs `set_pin_uv_auth_protocol_two`.
- A `getRetries` reply without the count reads as 0, so as blocked.

### Logging

- `LibCfg::init` has `enable_log: false`, which gates the packet dumps. It also
  has `enable_keep_alive_msg: true`, which prints to stdout: set it to false.
- Some `println!` calls are not gated and print unknown device-supplied fields
  (`client_pin_response.rs:21,38,57`, `get_info_response.rs:107`). None prints
  the PIN.

### `unsafe` and dependencies

The crate has no `unsafe`. `hidapi` 2.6.7 wraps its C library with `unsafe`
FFI and links `libudev`. The default `ring` feature brings no OpenSSL.
`cargo deny` and `cargo audit` were not run, as the tree is unchanged.
