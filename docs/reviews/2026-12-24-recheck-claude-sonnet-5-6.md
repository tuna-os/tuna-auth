# Recheck of the fixes from security review 1

| | |
| --- | --- |
| Commit rechecked | `3ddc5a47aa522c4029c0ab404ade9cf22b749556` (main) |
| Review rechecked | [2026-12-24-claude-sonnet-5-6.md](2026-12-24-claude-sonnet-5-6.md), of `ba698b40de676072dace8dc519b5322608436164` |
| Reviewer | Claude Sonnet 5.6 (`claude-sonnet-5-6`), Anthropic Claude family |
| Date | 2026-12-24 |
| Independence | Fresh session; wrote none of the fixes rechecked here. It has the same model as the first reviewer, and read that review. |

This is a recheck, **not the second review**. All `file:line` references are
to the rechecked commit.

## Result

**The gate has not passed.** The second review, from a non-Anthropic model
family, is still missing.

- H1, the only high finding, is fixed. There was no critical finding.
- M1 and M2 are fixed.
- L1, L2, L4, L5, L7, L8 and L10 are fixed, with the limits noted below.
- L3 and L6 are partly fixed, and L9 is open. These need tracked issues
  (this recheck had no access to the issue tracker to see whether they exist).

## High and medium findings

| ID | Fixing commit | Verdict | Where | Regression test, and result here |
| --- | --- | --- | --- | --- |
| H1 (high) | `7d6f312` (#76) | **Fixed** | `crates/pam_tuna/src/relay.rs:364-371`, range at `:96`, lookup at `ffi.rs:297` | `success_for_an_account_outside_the_tuna_range_fails_closed`: passes. With the check disabled it fails (`Success`, expected `SystemErr`). |
| M1 (medium) | `7d6f312` (#76) | **Fixed** | `crates/tuna-idbroker/src/server.rs:21,61-64` | `a_peer_that_sends_no_begin_is_dropped_quickly`, `a_peer_that_trickles_begin_is_dropped_too`: pass. With the 600 s deadline restored both fail. |
| M2 (medium) | `571b071` (#96) | **Fixed** | `crates/pam_tuna/src/relay.rs:186,245` | `non_root_caller_is_authinfo_unavail_and_never_connects`: passes. With the root check disabled it fails. |

Limits, none of which changes a verdict:

- **H1** relies, as SECURITY.md says, on no other account source using the
  broker's UID range and on `files` and `sss` coming before `systemd` in
  `nsswitch.conf`. The container case in `tests/container/pamtester-inner.sh`
  was not run (no podman).
- **M1:** a connection over the limit of 16 is still closed without a verdict
  (`server.rs:87`). The first review already notes that the limit must not
  affect users the broker does not own once a backend prompts. Track that with
  the backend work.

## Low findings

| ID | Fixing commit | Verdict on main | Evidence |
| --- | --- | --- | --- |
| L1 | `b2ae732` (#97) | **Fixed** by reading | `ffi.rs:337` uses `secure_getenv`. `gdm_extensions_are_ignored_in_secure_execution` passes, but **checked nothing about secure execution here**: the container has `NoNewPrivs` and one group. The test fails instead of skipping when `GITHUB_ACTIONS` is set; CI's result was not seen. |
| L2 | `68dc17b` (#95) | **Fixed** | `relay.rs:257-283`. `a_frame_trickled_past_the_timeout_fails_closed` passes, and fails without the deadline. `every_frame_gets_its_own_deadline` passes. |
| L3 | `3fb4dd0` (#89) | **Partly fixed** | An item over 4096 bytes now fails the transaction (`relay.rs:314`); `oversized_item_fails_the_transaction` passes, and fails without the check. An item that is not UTF-8 is still sent empty (`relay.rs:73`, `ffi.rs:250`), which the broker cannot tell from unset. Nothing in the broker reads `rhost` yet. Needs an issue. |
| L4 | `3ddc5a4` (#93) | **Fixed** for the secrets the finding names, best effort | `tuna-auth-deviceflow/src/lib.rs:51,107`; `tuna-auth-session/src/oauth.rs:14`, `json.rs:18`; `tuna-auth-offline/src/lib.rs:595-614`. The wipe tests pass; `argon2_working_memory_is_wiped`, `parsed_tree_strings_are_wiped` and `parsed_reply_strings_are_wiped` fail with their wipe removed. The type-level tests (`ZeroizeOnDrop`) do not inspect freed memory. The limits stated in the commit (`serde_json`'s buffers, the caller's response body) remain. |
| L5 | `1e4cc07` (#92) | **Fixed** | `tuna-auth-idtoken/src/lib.rs:197,201,339,341`. `claims_for_the_allowlist`, `only_a_json_true_verifies_an_email`, `groups_must_be_a_list_of_strings` pass. |
| L6 | `1e4cc07` (#92) | **Partly fixed** | There is now one `Rule` type (`tuna-idbroker/src/config.rs:32,106`), and `Provider::allows` evaluates it (`config.rs:83`; `domain_rules_require_a_verified_email`, `each_rule_kind_reads_its_claim` pass). No login path calls `allows` or `is_admin`, as there is no backend. The backend must; track it with that work. |
| L7 | `db16f08` (#90) | **Fixed** | `tuna-userdb/src/store.rs:187,189`. `allocation_is_synced_before_and_after_rename` passes, and fails without the file sync. No power loss was simulated. |
| L8 | `dab0b5f` (#91) | **Fixed** | Per-UID cap: `tuna-userdb/src/serve.rs:58,106,150`; `one_peer_cannot_take_every_slot`, `slots_are_limited_per_peer_and_in_all` pass, and fail without the cap. It limits a UID, not all cooperating UIDs (the commit says four can fill the slots). Peer check: `tuna-idtasks/src/serve.rs:160`; `a_peer_that_is_neither_root_nor_the_broker_is_refused` passes, and fails without the check. A future unit must pass `--peer-uid` (`main.rs:172`). |
| L9 | none | **Open** | `dist/selinux/tuna-auth.cil:38` still allows `login_pgm` to connect to any `unconfined_service_t` socket; the file is unchanged since `ba698b4`. Needs an issue. |
| L10 | `695d295` (#88) | **Fixed** | `.github/workflows/fuzz.yml:50` runs each target for 3600 s; `scripts/check-fuzz-workflow.sh` (run in `ci.yml:48`) passes. |

## Commands run at the rechecked commit

- `cargo test --workspace --locked`: all passed (338 tests, without the `tpm`
  feature). libpam was linked through a temporary `libpam.so` symlink.
- `scripts/check-shim-exports.sh` and `scripts/check-fuzz-workflow.sh`:
  passed.
- The "fails without the fix" results come from disabling each check in a
  scratch clone, not from checking out the parent commits.

Not run: the TPM, container and VM tests, `cargo deny`, `cargo audit`, and
fuzzing.

## One-hour fuzz run

As reported in the maintainer's ruling on issue #75 (the run's logs were not
read by this reviewer): `fuzz.yml` run 51644448832 on main succeeded for all
five targets (`decode_broker`, `decode_client`, `frame_stream`,
`idtoken_split`, `userdb_serve`) with `-max_total_time=3600`.

It ran on a later commit than `ba698b40`, started about 18:32 UTC on
2026-12-24, before the last commits on main. Commits `dab0b5f`, `db16f08` and
`1e4cc07`, dated 18:33 to 18:35, change `tuna-userdb` and
`tuna-auth-idtoken`, so the run may not cover the current code behind
`userdb_serve` and `idtoken_split`. `tuna-auth-proto` is unchanged since
`ba698b40`.
