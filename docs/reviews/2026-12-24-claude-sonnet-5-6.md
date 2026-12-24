# Security review 1 of 2: `ba698b4`

| | |
| --- | --- |
| Commit reviewed | `ba698b40de676072dace8dc519b5322608436164` (the target for both reviews) |
| Reviewer | Claude Sonnet 5.6 (`claude-sonnet-5-6`), Anthropic Claude family |
| Date | 2026-12-24 |
| Independence | Fresh session; wrote none of the code at this commit; had no other review to see |

Some commits in this history carry Claude co-author trailers, so this reviewer
shares a model family with some of the authors. The second review must come
from another family.

All `file:line` references are to the reviewed commit. The fixes for H1 and M1
were written by this reviewer and are **not rechecked**: a reviewer that did not
write them must do that.

## Result

**The gate does not pass.** It still needs:

- a second review;
- a recheck of the H1 and M1 fixes;
- a one-hour fuzz run of each target (this review ran 30 minutes each);
- tracked issues for M2 and L1–L10.

Much of the checklist concerns features that do not exist yet. Every backend is
`Unavailable` (`crates/tuna-idbroker/src/pam.rs:96`), so nothing can
authenticate today.

## Findings

| ID | Severity | Finding | State |
| --- | --- | --- | --- |
| H1 | High | The shim accepted `Success` for any account | Fixed with this review, needs recheck |
| M1 | Medium | A peer that sent no `Begin` held a broker slot for 600 s | Fixed with this review, needs recheck |
| M2 | Medium | A PAM application that is not root gets `PAM_SYSTEM_ERR`, which the sample stacks treat as fatal | Open, needs an issue |
| L1–L10 | Low | See below | Open, need issues |

### H1: a success was not limited to the broker's own accounts (high)

`relay::transact` returned whatever verdict arrived
(`crates/pam_tuna/src/relay.rs:289`). A compromised broker, which SECURITY.md
considers and says must not be able to become root, could answer `Success` for
`root`, a local user or an SSSD user. With the sample stacks
(`success=done`), `pam_unix` and `pam_sss` were then never asked.

Fix: a `Success` is accepted only if NSS gives the user a UID in
2000300000–2000499999, looked up with `pam_modutil_getpwnam` after the verdict.
Anything else is `PAM_SYSTEM_ERR`. The check trusts the range: a local or
directory account that was given a UID inside it can still be approved.

- Regression test: `success_for_an_account_outside_the_tuna_range_fails_closed`
  (`crates/pam_tuna/tests/relay.rs`). It failed before the fix
  (`Some(0) Authenticate: left Success, right SystemErr`).
- The built module, loaded by Linux-PAM with `pam_start_confdir` as an
  unprivileged user against the scripted broker, returned 4
  (`PAM_SYSTEM_ERR`) for `root`.
- `tests/container/pamtester-inner.sh` now has the same case as root in a
  container. It and the SSSD client scripts now create the scripted broker's
  `alice` with a UID in the range. None of them was run by this reviewer (no
  podman).
- What the fix requires of later slices: the broker's userdb record must
  resolve, under the name PAM was given, before it sends `Success`.
  `nsswitch.conf` must list `files` and `sss` before `systemd`, or a
  compromised broker's userdb records could shadow theirs.

### M1: a silent peer held a transaction slot (medium)

`crates/tuna-idbroker/src/server.rs:52-62` took one of 16 slots and then waited
up to `READ_TIMEOUT` (600 s) for `Begin`. A refused connection is
`PAM_SYSTEM_ERR` in the shim, which the sample stacks treat as fatal for every
user, `root` included. A user can signal their own `su` or `sudo`, so stopping
16 of them between `connect` and the first write would do this. The window is
small, and this review did not reproduce the race.

Fix: the whole `Begin` frame must arrive within 5 s
(`server::BEGIN_TIMEOUT`); each read of a prompt's reply keeps 600 s.
Regression tests: `a_peer_that_sends_no_begin_is_dropped_quickly` and
`a_peer_that_trickles_begin_is_dropped_too`
(`crates/tuna-idbroker/tests/pam.rs`), which both failed before their fix
(`left: Err(Timeout)`). The second one, and the deadline it tests, were added
after the code review of the pull request, by a later Claude Sonnet 5.6
session.

For the backend slices: once a backend prompts, 16 waiting prompts would fill
the same slots. The limit must then not affect users the broker does not own.

### M2: PAM applications that do not run as root (medium)

The shim requires the socket to be owned by its own effective UID
(`crates/pam_tuna/src/ffi.rs:351-353`, `relay.rs:188-222`). In a process that
is not root, the root-owned socket fails that check with `Untrusted`, which is
`PAM_SYSTEM_ERR` (`relay.rs:167-170`). Under `default=die`
(`dist/pam.d/*.example`), such an application (some screen lockers) rejects
everyone, local users included. It fails closed. Either such applications must
not use these stacks, or the shim should answer `PAM_AUTHINFO_UNAVAIL` when it
is not root.

### Low

- **L1.** `GDM_SUPPORTED_PAM_EXTENSIONS` is read with `getenv`
  (`ffi.rs:346`), so whoever runs a setuid program sets it. The broker would
  then send a binary prompt to a conversation function that may not expect one.
  Not reachable at this commit (no backend prompts). `secure_getenv` would
  close it. The behaviour of `sudo`'s and `su`'s conversation functions was not
  checked.
- **L2.** The shim's timeout is per `read` call, not per frame
  (`relay.rs:227`), so a broker sending a byte at a time can stall a PAM
  process far beyond it. SECURITY.md says "per frame".
- **L3.** A `service`, `rhost`, `ruser` or `tty` over 4096 bytes is sent empty
  (`relay.rs:254`), so a long `rhost` looks like a local login. Nothing reads
  it yet.
- **L4.** Only PAM replies are wiped. Device codes and access tokens
  (`crates/tuna-auth-deviceflow/src/lib.rs:50,171`), client secrets
  (`crates/tuna-auth-session/src/oauth.rs:13`) and Argon2 working memory
  (`crates/tuna-auth-offline/src/lib.rs:18`) are not.
- **L5.** The ID-token `Claims` has `email` but neither `email_verified` nor
  `groups` (`crates/tuna-auth-idtoken/src/lib.rs:183-200`). `domain:` and
  `group:` rules cannot be applied safely to it.
- **L6.** The broker has its own `Rule` type
  (`crates/tuna-idbroker/src/config.rs:41`) and nothing evaluates it.
  SECURITY.md says the rules are evaluated by `crates/tuna-auth-policy`, which
  has a second, different `Rule`.
- **L7.** `UidStore::persist` writes and renames without `fsync`
  (`crates/tuna-userdb/src/store.rs:159-171`). Allocations lost in a power
  failure would let a UID go to another subject.
- **L8.** Before they are deployed: the userdb server has 64 slots and no
  per-peer limit (`crates/tuna-userdb/src/serve.rs:56`), and `tuna-idtasks`
  relies on the socket mode with no `SO_PEERCRED`
  (`crates/tuna-idtasks/src/serve.rs:142`). No unit in `dist/` starts either.
- **L9.** The SELinux module lets `login_pgm` connect to any
  `unconfined_service_t` socket (`dist/selinux/tuna-auth.cil:38`), because the
  broker has no domain of its own.
- **L10.** `.github/workflows/fuzz.yml` runs each target for 600 s, so no
  automation produces the hour the checklist asks for.

### Notes, no severity

- `tuna-idtasks` refuses `@` in user names (`home.rs:130-155`), while the broker
  owns only names with `@` (`config.rs:342`). The provisioning design has to
  settle which name a user has.
- `tuna-idtasks` creates `/home/<name>` for any valid name the broker sends, so
  a compromised broker could claim the home of a local user that does not exist
  yet.
- The offline default is 14 days in `tuna-auth-offline` (`lib.rs:41`) and 30 in
  the broker's configuration.
- The SSSD overlap check reads configuration files only; trusted or child
  domains that SSSD discovers at run time are not seen.

## Checklist

"Pass" means the item holds at the reviewed commit. "Partial" means the part
that exists holds and the rest is not implemented.

### The PAM shim

| Item | Verdict | Evidence |
| --- | --- | --- |
| No non-`Success` path in `relay::run` / `transact` returns success | **Pass** for this item (H1 is about which `Success` frames to believe) | `transact` returns `Ok` only from a decoded verdict (`relay.rs:289`); every other exit is `Err`, and `code()` has no success arm (`relay.rs:167-170`). Tests `every_verdict_maps_and_only_success_is_success`, `broker_hangup_fails_closed`, `garbage_fails_closed`, `too_many_prompts_fails_closed`, `wrong_version_fails_closed` pass. 200 immediate hang-ups under Linux-PAM with `SIGPIPE` at its default neither killed the process nor succeeded. |
| `unsafe` blocks in `ffi.rs` hold | **Pass** (by reading; GDM itself not run) | One message, pointers valid for the call (`ffi.rs:156-158`). Response string and array freed once (`ffi.rs:175-179`). CustomJSON layout asserted on 64-bit (`ffi.rs:68-72`); response `json` then struct freed, then the array (`ffi.rs:212-225`). `clippy::undocumented_unsafe_blocks` is `deny`. The response layout rests on GDM honouring the extension; see L1. |
| No double free or leak of a password on a conversation error | **Pass** | `call` returns before the response is read when `conv` fails (`ffi.rs:158-162`); by the PAM contract the application then owns nothing to hand over. Successful responses are zeroized before `free` (`ffi.rs:118-130`), oversized ones included. |
| `check_socket`, and races before `connect` | **Pass** for root callers; see M2 | `lstat`, owner and no group/other bits on the socket; directory owned by the same UID and not group/other-writable (`relay.rs:188-222`). A non-root user cannot change either between check and `connect`. Only the immediate parent is checked, so a `socket=` argument must point below root-owned directories. Tests `socket_checks`, `socket_mode_and_directory_bits_each_matter` pass. |
| Unknown module arguments fail closed | **Pass** | `relay.rs:117-140` returns `BadArg`; `ffi.rs:340-343` turns it into `PAM_SERVICE_ERR`. Test `options` passes. `pam_sm_setcred` ignores arguments, as it does nothing. |
| No secret reaches syslog | **Pass** | The log calls in `entry` are: fixed text, `BadArg` (the stack's own argument), `RelayError` display (I/O error, or protocol error holding at most one enum byte) and the return code. No reply reaches any of them. |
| Behaviour in the `dist/` stacks | **Partial** | `dist/pam.d/*.example` fall through on `user_unknown` and `authinfo_unavail` and die otherwise. See M1 and M2. The examples are not installed. The container tests of them were not run here. |

### The protocol

| Item | Verdict | Evidence |
| --- | --- | --- |
| Decoder is total | **Pass** within the fuzzing done | Lengths are bounded before use (`crates/tuna-auth-proto/src/lib.rs:515,526,552`); `take` checks the remainder; `forbid(unsafe_code)`. Fuzz results below. |
| Encoding is canonical | **Pass** within the fuzzing done | `decode_broker` and `decode_client` assert that re-encoding gives the input bytes; no crash. |
| Version or kind mismatch is an error | **Pass** | `lib.rs:492` (version), `lib.rs:387,467` (kind); unit tests pass. |

### The broker

| Item | Verdict | Evidence |
| --- | --- | --- |
| `SO_PEERCRED`, UID 0 only | **Pass** | `server.rs:28,45-49`, `pam.rs:18`; test `only_root_peers`. `serve_pam`'s refusal itself has no test with a non-root peer. |
| ID-token validation | **Partial** | Claims: `iss` exact, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce` (`crates/tuna-auth-idtoken/src/lib.rs:273-312`). Allowlist of RS256, ES256, EdDSA; no `none` or HMAC; `crit` refused (`lib.rs:206-216`). **Signature verification, JWKS and rotation are not implemented**, and the broker does not call this crate. See L5. |
| Device flow | **Partial** | `slow_down` adds 5 s, early polls ignored, expiry enforced (`crates/tuna-auth-deviceflow/src/lib.rs:240-275`); the provider's URI is passed on and must be `https` (`lib.rs:121-145`). **No HTTP client or polling loop is implemented.** |
| Allowlist checked at every online login | **Not implemented** | No code evaluates `allow` (`config.rs` parses it only). See L6. |
| userdb records | **Partial** | `UidStore` allocates and loads only inside the range (`store.rs:107,138`). `Directory` answers `NoRecordFound` for what it does not hold (`query.rs`, `group.rs`), but serves whatever range its records have. **Name collision checks against local, homed or SSSD users are not implemented**, and the broker does not serve userdb yet. |
| Offline cache | **Partial** | Argon2id v19, default 64 MiB t=3, floor 19 MiB t=2 (`lib.rs:380,400`). PIN only with the TPM (`record.rs:145`), bound with `PolicyAuthValue`, DA-protected, while the primary is `noDA` (`tpm.rs:100,117,155`). No fallback from TPM to software (`record.rs:116`). Limiter: 3 free tries, lockout at 10 (`crates/tuna-auth-lockout/src/lib.rs:37-40`). The record is written before the outcome is returned (`store.rs:241-256`). **Not called by the broker; no `hsm_type` key; no `DeviceAllow`.** The swtpm tests were not run here. Unauthenticated timestamp and counters are as SECURITY.md states. |
| Conversation driver | **Pass** as a library; not called by the broker | Only offered mechanisms are accepted (`crates/tuna-auth-conversation/src/lib.rs:193`); `on_secret` checks once and only `CheckOutcome::Success` maps to `Success` (`lib.rs:218-240`); tokens give `NeedsIdTokenValidation` (`lib.rs:261`). The `OfflineAuth::check` callback is **not wired**. |
| Unit sandboxing and root-only socket | **Pass** by reading; score not measured here | `dist/systemd/tuna-idbroker.service:15-66`; socket 0600 root (`tuna-idbroker-pam.socket:8-13`). CI's `systemd` job fails above 2.0 (`tests/container/systemd-inner.sh:71-73`); it was not run by this reviewer, so the 1.2 in SECURITY.md is unconfirmed. |
| Strict configuration | **Pass** | `deny_unknown_fields` (`config.rs:73,89`), HTTPS or loopback issuer (`config.rs:148`), one provider per domain (`config.rs:218`), empty `allow` refused (`config.rs:222`). Tests in `crates/tuna-idbroker/tests/config.rs` pass. |
| Unowned user is `UserUnknown` without network traffic, every operation | **Pass** | The ownership test precedes the operation match (`pam.rs:127-128`); test `strangers_are_unknown_for_every_op`. There is no network code yet, so this must be rechecked with the backends. |

### Process

| Item | Verdict | Evidence |
| --- | --- | --- |
| `cargo deny` and `cargo audit` clean, exceptions have reasons | **Pass** | `cargo deny --locked check` (0.22.3): `advisories ok, bans ok, licenses ok, sources ok`, with duplicate-version warnings. `cargo audit --deny warnings` (0.23.0): exit 0, 114 dependencies. `deny.toml` has `ignore = []`. Run on 2026-12-24. |
| Each fuzz target ran at least an hour without a crash | **Not met** | See below. |

## Commands and results at the reviewed commit

`cargo test --workspace --locked`: 312 passed, 0 failed (without the `tpm`
feature). libpam was linked through a local `libpam.so` symlink to the system's
`libpam.so.0`.

### Fuzzing

`cargo +nightly-2026-11-22 fuzz build`, then each binary with
`-max_total_time=1800`, all five at once on **2 CPU cores**, from an empty
corpus. That is 30 minutes of wall time and about 12 CPU-minutes per target,
well short of the required hour. The review session was limited to 60 minutes.

| Target | Wall time | Runs | Coverage edges | Crashes |
| --- | --- | --- | --- | --- |
| `decode_broker` | 1801 s | 244,039,527 | 272 | 0 |
| `decode_client` | 1801 s | 195,513,077 | 396 | 0 |
| `frame_stream` | 1801 s | 20,567,007 | 264 | 0 |
| `idtoken_split` | 1801 s | 55,818,425 | 897 | 0 |
| `userdb_serve` | 1801 s | 2,685,228 | 438 | 0 |

`userdb_serve` serves an empty `Directory`, so it does not reach the code that
builds records from stored users.

## Commands run on the fixes

On the reviewed commit plus the H1 and M1 changes: `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets -- -D warnings`,
`cargo test --workspace` and `scripts/check-shim-exports.sh` passed.
