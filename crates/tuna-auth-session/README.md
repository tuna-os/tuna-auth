# tuna-auth-session

Pure session-lifecycle logic for the broker. No I/O, no network, no async, no
dependencies. The caller injects time (`SystemTime`).

- `Connectivity`: Online / Offline { until } / CheckingOnline, modelled on
  Kanidm's `attempt_online` / `mark_offline`, with exponential backoff.
- `decide`: per-user decision (`Allow`, `AllowOffline`, `Deny(reason)`,
  `LockSession`, `RevokeAndForget`) for `Login`, `Unlock` and `Refresh` events.
- `token_schedule`: when to refresh a token, with a skew margin.

## Policy rulings (maintainer)

1. When the IdP reports a user **disabled**, the running session is locked at
   once (`LockSession` on a refresh tick) and unlock is refused until the IdP
   reports the user enabled again. The session is not ended, so unsaved work
   survives. New logins are denied too.
2. When the IdP is unreachable, a cached offline login is allowed for up to
   `offline_max_days` since the last successful online check (the boundary
   itself is allowed). `force_access_check_with_provider` refuses offline
   login. A user last seen as disabled is never allowed offline.

A removed user yields `RevokeAndForget`; the broker does the RFC 7009
revocation itself later.

## Out of scope (follow-ups)

RFC 7591 per-machine client registration, the actual RFC 7009 HTTP call, the
Google fixed client, and wiring into `tuna-idbroker`.
