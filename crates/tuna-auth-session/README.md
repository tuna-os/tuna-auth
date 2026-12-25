# tuna-auth-session

Pure session-lifecycle logic for the broker. No I/O, no network, no async, no
dependencies. The caller injects time (`SystemTime`).

- `Connectivity`: Online / Offline { until } / CheckingOnline, modelled on
  Kanidm's `attempt_online` / `mark_offline`, with exponential backoff.
- `decide`: per-user decision (`Allow`, `AllowOffline`, `Deny(reason)`,
  `LockSession`, `RevokeAndForget`) for `Login`, `Unlock` and `Refresh` events.
- `token_schedule`: when to refresh a token, with a skew margin.
- `refresh`: RFC 6749 §6 (and OIDC Core §12.2) token refresh request (form body,
  Basic header) and response/error parsing (`TokenResponse`, `InvalidGrant`,
  `InvalidClient`, `RetryLater`). Tokens and secrets are redacted in `Debug`.
- `revoke`: RFC 7009 revocation request (form body, Basic header) and
  response classification. Tokens and secrets are redacted in `Debug`.
- `register`: RFC 7591 per-machine registration ("Tuna login on <hostname>")
  request body, response parsing, and `ClientRegistration::client_auth()`,
  sharing a small private JSON parser. `ClientRegistration::to_stored` /
  `from_stored` give the versioned JSON record for persisting it, bound to the
  issuer so one IdP's registration is never reused for another. The broker
  writes this record atomically with mode 0600 under its state directory.

## Policy rulings (maintainer)

1. When the IdP reports a user **disabled**, the running session is locked at
   once (`LockSession` on a refresh tick) and unlock is refused until the IdP
   reports the user enabled again. The session is not ended, so unsaved work
   survives. New logins are denied too.
2. When the IdP is unreachable, a cached offline login is allowed for up to
   `offline_max_days` since the last successful online check (the boundary
   itself is allowed). `force_access_check_with_provider` refuses offline
   login. A user last seen as disabled is never allowed offline.
3. The same `offline_max_days` limit applies while the IdP is reachable: errors
   from it are not a successful check, so they do not extend the limit. The
   broker refreshes before the limit is reached, and a later successful refresh
   starts it again. A last check dated after the current time (the clock
   stepped back) is refused too, online or offline; the broker first tries to
   refresh, and ignores a backoff that ends more than 15 minutes ahead.

A removed user yields `RevokeAndForget`; the broker then forgets the user and
does the RFC 7009 revocation.

## Out of scope (follow-ups)

`tuna-idbroker`'s `session` module makes the refresh and revocation calls and
drives `Connectivity`/`decide()`. Sending `LockSession` to the session and lock
screen is still to do, as is the Google fixed client (needs an owner-registered
Google Cloud project).
