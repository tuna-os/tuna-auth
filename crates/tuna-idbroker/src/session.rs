//! Signed-in users: token refresh (RFC 6749 §6) and revocation (RFC 7009),
//! driven by [`Connectivity`] and [`decide`].
//!
//! Everything is in memory only: tokens are never written to disk or logged,
//! and a restart forgets them. Time is passed in. The lock on the users is
//! never held across a request.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime};

use tuna_auth_session::refresh::{
    ClientAuth, RefreshError, RefreshRequest, TokenResponse, parse_refresh_response,
};
use tuna_auth_session::revoke::{
    RevocationOutcome, RevocationRequest, TokenTypeHint, revocation_outcome,
};
use tuna_auth_session::{
    Connectivity, Decision, Event, IdpStatus, Input, State, TokenRefresh, decide, token_schedule,
};
use zeroize::Zeroizing;

use crate::config::Provider;
use crate::discovery;
use crate::http::{self, Client, Response};
use crate::log;
use crate::offline::Offline;
use crate::registration::{self, OAuthClient, Registrar};

/// How often [`Sessions::run`] looks at the sessions.
pub const TICK: Duration = Duration::from_secs(30);
/// How long before its expiry an access token is refreshed.
pub const REFRESH_SKEW: Duration = Duration::from_secs(60);
/// Assumed when a provider does not say how long an access token lasts.
pub const DEFAULT_ACCESS_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// What locks a user's running session.
///
/// It is called with the sessions locked, so that no newer sign-in can come in
/// between the decision and the lock: hand the work to another thread and
/// return, without waiting on anything, and do not call back into
/// [`Sessions`]. It is called again on every tick while the decision stands.
pub trait ScreenLock: Send + Sync {
    fn lock_session(&self, login: &str);
}

/// Locks nothing; it only logs. The default until
/// [`with_screen_lock`](Sessions::with_screen_lock): the broker uses
/// [`LogindLock`](crate::logind::LogindLock).
#[derive(Debug)]
pub struct LogOnly;

impl ScreenLock for LogOnly {
    fn lock_session(&self, login: &str) {
        log::warn(&format!(
            "session of {login:?} should be locked; no screen lock is set"
        ));
    }
}

/// A successful online sign-in, as a backend reports it.
pub struct SignIn {
    pub login: String,
    pub refresh_token: Zeroizing<String>,
    /// When the access token expires.
    pub expires_at: Option<SystemTime>,
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignIn")
            .field("login", &self.login)
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// What is known about a signed-in user, without the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub provider: String,
    pub status: IdpStatus,
    pub expires_at: SystemTime,
    pub last_verified_online: SystemTime,
}

struct Entry {
    login: String,
    provider: Provider,
    refresh_token: Zeroizing<String>,
    expires_at: SystemTime,
    last_verified_online: SystemTime,
    status: IdpStatus,
    /// Tells a reply to an earlier sign-in from one to this one.
    generation: u64,
    /// Refreshes that failed although the provider could be reached.
    failures: u32,
    /// When the backoff after the last such failure ends.
    retry_at: SystemTime,
}

impl Entry {
    /// Whether to refresh now: the access token is about to expire, or the
    /// last successful check is about to pass `offline_max_days`.
    fn is_due(&self, now: SystemTime) -> bool {
        self.status == IdpStatus::Active
            && !Connectivity::backoff_pending(self.retry_at, now)
            && (!matches!(
                token_schedule(self.expires_at, now, REFRESH_SKEW),
                TokenRefresh::At(_)
            ) || self.verification_is_due(now))
    }

    fn verification_is_due(&self, now: SystemTime) -> bool {
        let days = u64::from(self.provider.offline_max_days);
        let limit = Duration::from_secs(days * 24 * 60 * 60);
        // A check from the future of `now` is not trusted either.
        now.duration_since(self.last_verified_online)
            .map_or(true, |age| age >= limit.saturating_sub(REFRESH_SKEW))
    }
}

/// A removed user's token that the provider has yet to revoke.
struct Revocation {
    provider: Provider,
    token: Zeroizing<String>,
    failures: u32,
    not_before: SystemTime,
}

#[derive(Default)]
struct Inner {
    /// By lowercased login.
    users: HashMap<String, Entry>,
    /// By provider id.
    connectivity: HashMap<String, Connectivity>,
    revocations: Vec<Revocation>,
    generation: u64,
    /// Refreshes in flight, by login key and generation. Removing a user
    /// takes theirs out, which tells the reply that its token is unwanted.
    refreshing: HashSet<(String, u64)>,
    /// Sign-ins that are enrolling, by login key: see [`Sessions::hold`].
    held: HashMap<String, u32>,
}

impl Inner {
    /// Drop a user, and give what is now to be revoked.
    fn forget(&mut self, key: &str, now: SystemTime) -> Option<Revocation> {
        let entry = self.users.remove(key)?;
        self.refreshing.retain(|(k, _)| k != key);
        Some(Revocation {
            provider: entry.provider,
            token: entry.refresh_token,
            failures: 0,
            not_before: now,
        })
    }

    fn connectivity(&mut self, provider: &str) -> &mut Connectivity {
        self.connectivity.entry(provider.to_owned()).or_default()
    }

    fn mark(&mut self, provider: &str, online: bool, now: SystemTime) {
        let c = self.connectivity(provider);
        if online {
            c.mark_online();
        } else {
            c.mark_offline(now);
        }
    }
}

/// Why no usable answer came.
pub(crate) struct Setback {
    /// The provider answered, and not with "try again later".
    online: bool,
    /// For the log: the kind only, nothing the provider said.
    pub(crate) what: &'static str,
}

impl Setback {
    fn online(what: &'static str) -> Self {
        Setback { online: true, what }
    }

    fn offline(what: &'static str) -> Self {
        Setback {
            online: false,
            what,
        }
    }

    fn http(e: http::Error) -> Self {
        if e.is_unreachable() {
            Self::offline("provider unreachable")
        } else if e == http::Error::TooLarge {
            Self::online("response too large")
        } else {
            Self::offline("request failed")
        }
    }

    fn setup(e: registration::Error) -> Self {
        use registration::Error as E;
        match e {
            E::Http(e) | E::Discovery(discovery::Error::Http(e)) => Self::http(e),
            E::Discovery(discovery::Error::Status(429 | 500..=599))
            | E::RegistrationStatus(429 | 500..=599) => Self::offline("try again later"),
            E::Discovery(_) => Self::online("discovery failed"),
            E::NoRegistrationEndpoint
            | E::RegistrationRefused
            | E::RegistrationStatus(_)
            | E::BadRegistration => Self::online("client registration failed"),
            E::State(_) => Self::online("stored client registration failed"),
        }
    }
}

enum Refreshed {
    Tokens(TokenResponse),
    InvalidGrant,
    Failed(Setback),
}

enum Revoked {
    /// Nothing more to do; with the reason if the token was not revoked.
    Done(Option<&'static str>),
    Retry(Setback),
}

/// A decision about one sign-in.
struct Decided {
    key: String,
    generation: u64,
    decision: Decision,
}

/// See [`Sessions::hold`].
pub(crate) struct Hold<'a> {
    sessions: &'a Sessions,
    key: String,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        let dead = {
            let mut inner = self.sessions.inner();
            if let Some(holds) = inner.held.get_mut(&self.key) {
                *holds -= 1;
                if *holds > 0 {
                    return;
                }
            }
            inner.held.remove(&self.key);
            // No new sign-in took the place of a refused one.
            inner
                .users
                .get(&self.key)
                .filter(|e| e.status != IdpStatus::Active)
                .map(|e| (e.provider.clone(), e.login.clone()))
        };
        if let Some((provider, login)) = dead
            && let Some(offline) = self.sessions.offline(&provider)
        {
            offline.invalidate(&provider, &login);
        }
    }
}

pub struct Sessions {
    http: Client,
    registrar: Registrar,
    credentials_dir: Option<PathBuf>,
    screen_lock: Box<dyn ScreenLock>,
    offline: Option<Arc<Offline>>,
    inner: Mutex<Inner>,
    /// Held while a refresh changes the offline cache, after `inner`.
    upkeep: Mutex<()>,
}

impl fmt::Debug for Sessions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner();
        f.debug_struct("Sessions")
            .field("users", &inner.users.len())
            .field("revocations", &inner.revocations.len())
            .finish_non_exhaustive()
    }
}

impl Sessions {
    /// With client secrets from the unit's `$CREDENTIALS_DIRECTORY`.
    pub fn new(http: Client, registrar: Registrar) -> Self {
        Sessions {
            http,
            registrar,
            credentials_dir: std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from),
            screen_lock: Box::new(LogOnly),
            offline: None,
            inner: Mutex::default(),
            upkeep: Mutex::default(),
        }
    }

    pub fn with_credentials_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.credentials_dir = dir;
        self
    }

    pub fn with_screen_lock(mut self, screen_lock: Box<dyn ScreenLock>) -> Self {
        self.screen_lock = screen_lock;
        self
    }

    /// Keep the offline records of providers with `hsm_type` current.
    pub fn with_offline(mut self, offline: Arc<Offline>) -> Self {
        self.offline = Some(offline);
        self
    }

    /// The offline cache, if `provider` uses it.
    pub(crate) fn offline(&self, provider: &Provider) -> Option<&Offline> {
        provider.hsm_type.and(self.offline.as_deref())
    }

    /// While the result lives, a refused refresh of an earlier sign-in of
    /// `login` leaves the offline record alone: a new sign-in is writing it.
    /// If none has replaced the refused one by then, the record goes.
    pub(crate) fn hold(&self, login: &str) -> Hold<'_> {
        let key = login.to_lowercase();
        *self.inner().held.entry(key.clone()).or_default() += 1;
        // A change decided before the hold is over once this is free.
        drop(self.upkeep.lock().unwrap_or_else(PoisonError::into_inner));
        Hold {
            sessions: self,
            key,
        }
    }

    /// The transport, registrar and client secrets, shared with sign-in.
    pub(crate) fn http(&self) -> &Client {
        &self.http
    }

    pub(crate) fn registrar(&self) -> &Registrar {
        &self.registrar
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A backend signed somebody in at `provider`, online, just now.
    ///
    /// This replaces an earlier sign-in of the same login. Its token is not
    /// revoked: some providers then revoke the whole grant, which the new
    /// sign-in may share.
    pub fn record_sign_in(&self, provider: &Provider, sign_in: SignIn, now: SystemTime) {
        let mut inner = self.inner();
        inner.mark(&provider.id, true, now);
        inner.generation += 1;
        let entry = Entry {
            expires_at: expiry(sign_in.expires_at, now),
            login: sign_in.login,
            provider: provider.clone(),
            refresh_token: sign_in.refresh_token,
            last_verified_online: now,
            status: IdpStatus::Active,
            generation: inner.generation,
            failures: 0,
            retry_at: SystemTime::UNIX_EPOCH,
        };
        let token = entry.refresh_token.clone();
        if let Some(old) = inner.users.insert(entry.login.to_lowercase(), entry)
            && old.refresh_token != token
        {
            log_replaced(&old.provider.id, &old.login);
        }
    }

    /// As [`record_sign_in`](Self::record_sign_in), for a sign-in that came
    /// with no refresh token: nothing can be checked later, and an earlier
    /// sign-in of the login no longer speaks for it. Its token is not
    /// revoked, for the same reason.
    pub fn record_untracked_sign_in(&self, provider: &Provider, login: &str, now: SystemTime) {
        let mut inner = self.inner();
        inner.mark(&provider.id, true, now);
        if let Some(old) = inner.users.remove(&login.to_lowercase()) {
            log_replaced(&old.provider.id, &old.login);
        }
    }

    pub fn user(&self, login: &str) -> Option<User> {
        let inner = self.inner();
        inner.users.get(&login.to_lowercase()).map(|e| User {
            provider: e.provider.id.clone(),
            status: e.status,
            expires_at: e.expires_at,
            last_verified_online: e.last_verified_online,
        })
    }

    pub fn connectivity(&self, provider: &str) -> State {
        self.inner().connectivity(provider).state()
    }

    pub fn pending_revocations(&self) -> usize {
        self.inner().revocations.len()
    }

    /// Forget a user at once, with their local password, then revoke their
    /// refresh token. The password goes also without a session, as after a
    /// restart.
    pub fn remove_user(&self, login: &str, now: SystemTime) {
        let removed = self.inner().forget(&login.to_lowercase(), now);
        if let Some(offline) = &self.offline {
            offline.remove(login);
        }
        if let Some(revocation) = removed {
            self.revoke(revocation);
        }
    }

    /// Call [`tick`](Self::tick) every [`TICK`], for ever.
    pub fn run(&self) {
        loop {
            thread::sleep(TICK);
            self.tick(SystemTime::now());
        }
    }

    /// Refresh what is due, decide for every user, and retry revocations.
    pub fn tick(&self, now: SystemTime) {
        // A sign-in that comes in during this tick is newer than `now`: it
        // is left to the next one.
        let (started, due) = {
            let inner = self.inner();
            let due: Vec<String> = inner
                .users
                .iter()
                .filter(|(_, e)| e.is_due(now))
                .map(|(key, _)| key.clone())
                .collect();
            (inner.generation, due)
        };
        for key in due {
            self.refresh(&key, now);
        }

        let decisions = self.decide_all(started, now);
        self.apply(decisions, now);

        let ready: Vec<Revocation> = {
            let mut inner = self.inner();
            let all = std::mem::take(&mut inner.revocations);
            let (ready, waiting) = all.into_iter().partition(|r| r.not_before <= now);
            inner.revocations = waiting;
            ready
        };
        for mut revocation in ready {
            revocation.not_before = now;
            self.revoke(revocation);
        }
    }

    /// What [`decide`] says about each user signed in up to `started`.
    fn decide_all(&self, started: u64, now: SystemTime) -> Vec<Decided> {
        let mut inner = self.inner();
        let Inner {
            users,
            connectivity,
            ..
        } = &mut *inner;
        users
            .iter()
            .filter(|(_, e)| e.generation <= started)
            .map(|(key, e)| {
                let input = Input {
                    state: connectivity
                        .entry(e.provider.id.clone())
                        .or_default()
                        .state(),
                    last_verified_online: Some(e.last_verified_online),
                    status: e.status,
                    offline_max_days: e.provider.offline_max_days,
                    force_access_check_with_provider: false,
                    event: Event::RefreshTick,
                    now,
                };
                Decided {
                    key: key.clone(),
                    generation: e.generation,
                    decision: decide(&input),
                }
            })
            .collect()
    }

    /// Act on the decisions whose sign-in is still the current one. Removed
    /// users' tokens are only queued, so no request delays a lock.
    fn apply(&self, decisions: Vec<Decided>, now: SystemTime) {
        for d in decisions {
            let mut inner = self.inner();
            let Some(entry) = inner
                .users
                .get(&d.key)
                .filter(|e| e.generation == d.generation)
            else {
                continue;
            };
            match d.decision {
                Decision::LockSession => self.screen_lock.lock_session(&entry.login),
                Decision::RevokeAndForget => {
                    let login = entry.login.clone();
                    if let Some(revocation) = inner.forget(&d.key, now) {
                        inner.revocations.push(revocation);
                    }
                    // Disk work, and a check may hold the store: unlocked.
                    drop(inner);
                    if let Some(offline) = &self.offline {
                        offline.remove(&login);
                    }
                }
                Decision::Allow | Decision::AllowOffline | Decision::Deny(_) => {}
            }
        }
    }

    fn refresh(&self, key: &str, now: SystemTime) {
        let (provider, token, generation) = {
            let mut inner = self.inner();
            // Look again: the entry may be another one by now.
            let Some(e) = inner.users.get(key).filter(|e| e.is_due(now)) else {
                return;
            };
            let snapshot = (e.provider.clone(), e.refresh_token.clone(), e.generation);
            let flight = (key.to_owned(), snapshot.2);
            if inner.refreshing.contains(&flight)
                || !inner.connectivity(&snapshot.0.id).attempt_online(now)
            {
                return;
            }
            inner.refreshing.insert(flight);
            snapshot
        };
        let reply = self.request_refresh(&provider, token, now);

        let mut inner = self.inner();
        let online = match &reply {
            Refreshed::Tokens(_) | Refreshed::InvalidGrant => true,
            Refreshed::Failed(s) => s.online,
        };
        inner.mark(&provider.id, online, now);
        let held = inner.held.contains_key(key);
        let rotated = matches!(&reply, Refreshed::Tokens(t) if t.refresh_token.is_some());
        if !inner.refreshing.remove(&(key.to_owned(), generation)) {
            // Removed meanwhile, even if signed in again since. A rotated
            // token outlives the one that the removal revokes.
            if let Refreshed::Tokens(TokenResponse {
                refresh_token: Some(token),
                ..
            }) = reply
            {
                inner.revocations.push(Revocation {
                    provider,
                    token,
                    failures: 0,
                    not_before: now,
                });
            }
            return;
        }
        let Some(entry) = inner
            .users
            .get_mut(key)
            .filter(|e| e.generation == generation)
        else {
            // Replaced by a new sign-in: see `record_sign_in`.
            if rotated {
                log_replaced(&provider.id, key);
            }
            return;
        };
        // What to tell the offline cache, once the users are unlocked.
        let mut vouched = None;
        match reply {
            Refreshed::Tokens(tokens) => {
                if let Some(rotated) = tokens.refresh_token {
                    entry.refresh_token = rotated;
                }
                entry.expires_at = expiry(tokens.expires_at, now);
                entry.last_verified_online = now;
                entry.failures = 0;
                entry.retry_at = SystemTime::UNIX_EPOCH;
                vouched = Some((entry.login.clone(), true));
            }
            Refreshed::InvalidGrant => {
                entry.status = IdpStatus::Disabled;
                // Once: a later tick must not delete what a new sign-in
                // enrols while this entry is still here.
                vouched = (!held).then(|| (entry.login.clone(), false));
                log::warn(&format!(
                    "provider {}: refresh grant of {:?} is no longer valid",
                    provider.id, entry.login
                ));
            }
            Refreshed::Failed(s) => {
                // Offline has its own backoff, in `Connectivity`.
                if s.online {
                    entry.failures = entry.failures.saturating_add(1);
                    entry.retry_at = now + Connectivity::backoff(entry.failures);
                }
                log::warn(&format!("provider {}: refresh: {}", provider.id, s.what));
            }
        }
        let _upkeep = self.upkeep.lock().unwrap_or_else(PoisonError::into_inner);
        drop(inner);
        if let (Some(offline), Some((login, ok))) = (self.offline(&provider), vouched) {
            if ok {
                offline.verified_online(&provider, &login, now);
            } else {
                offline.invalidate(&provider, &login);
            }
        }
    }

    fn request_refresh(
        &self,
        provider: &Provider,
        refresh_token: Zeroizing<String>,
        now: SystemTime,
    ) -> Refreshed {
        let setup = match self.registrar.setup(provider) {
            Ok(s) => s,
            Err(e) => return Refreshed::Failed(Setback::setup(e)),
        };
        let client = match self.client_auth(&setup.client) {
            Ok(c) => c,
            Err(s) => return Refreshed::Failed(s),
        };
        let request = RefreshRequest {
            refresh_token,
            scope: None,
            client,
        };
        let response = match self.post(
            &setup.metadata.token_endpoint,
            &request.form_body(),
            request.authorization_header(),
        ) {
            Ok(r) => r,
            Err(e) => return Refreshed::Failed(Setback::http(e)),
        };
        let body = std::str::from_utf8(&response.body).unwrap_or("");
        // The parser's errors quote the provider: keep only their kind.
        match parse_refresh_response(response.status, body, now) {
            Ok(tokens) => Refreshed::Tokens(tokens),
            Err(RefreshError::InvalidGrant) => Refreshed::InvalidGrant,
            Err(RefreshError::RetryLater) => Refreshed::Failed(Setback::offline("try again later")),
            Err(RefreshError::InvalidClient) => {
                Refreshed::Failed(Setback::online("client refused"))
            }
            Err(RefreshError::Failed(_)) => Refreshed::Failed(Setback::online("request refused")),
            Err(RefreshError::Malformed(_)) => Refreshed::Failed(Setback::online("bad response")),
        }
    }

    /// Try to revoke, and keep the token for later if that may still work.
    fn revoke(&self, mut revocation: Revocation) {
        let now = revocation.not_before;
        let id = revocation.provider.id.clone();
        {
            let mut inner = self.inner();
            if !inner.connectivity(&id).attempt_online(now) {
                inner.revocations.push(revocation);
                return;
            }
        }
        let outcome = self.request_revocation(&revocation.provider, revocation.token.clone());

        let mut inner = self.inner();
        match outcome {
            Revoked::Done(failure) => {
                inner.mark(&id, true, now);
                if let Some(what) = failure {
                    log::warn(&format!("provider {id}: token not revoked: {what}"));
                }
            }
            Revoked::Retry(s) => {
                inner.mark(&id, s.online, now);
                log::warn(&format!("provider {id}: revocation: {}", s.what));
                revocation.failures = revocation.failures.saturating_add(1);
                revocation.not_before = now + Connectivity::backoff(revocation.failures);
                inner.revocations.push(revocation);
            }
        }
    }

    fn request_revocation(&self, provider: &Provider, token: Zeroizing<String>) -> Revoked {
        let (metadata, client) = match self.registrar.setup_existing(provider) {
            Ok(s) => s,
            Err(e) => return Revoked::Retry(Setback::setup(e)),
        };
        let Some(endpoint) = &metadata.revocation_endpoint else {
            return Revoked::Done(Some("provider has no revocation endpoint"));
        };
        let Some(client) = client else {
            return Revoked::Done(Some("the client it was issued to is gone"));
        };
        let client = match self.client_auth(&client) {
            Ok(c) => c,
            Err(s) => return Revoked::Retry(s),
        };
        let request = RevocationRequest {
            token,
            token_type_hint: TokenTypeHint::RefreshToken,
            client,
        };
        let response = match self.post(
            endpoint,
            &request.form_body(),
            request.authorization_header(),
        ) {
            Ok(r) => r,
            Err(e) => return Revoked::Retry(Setback::http(e)),
        };
        let body = std::str::from_utf8(&response.body).unwrap_or("");
        // Keep the token unless the answer shows that asking again cannot
        // help: a wrong client secret or a proxy in the way can be fixed.
        match revocation_outcome(response.status, body) {
            RevocationOutcome::Revoked => Revoked::Done(None),
            RevocationOutcome::RetryLater => Revoked::Retry(Setback::offline("try again later")),
            _ if response.status == 429 => Revoked::Retry(Setback::offline("try again later")),
            RevocationOutcome::UnsupportedTokenType => {
                Revoked::Done(Some("unsupported token type"))
            }
            RevocationOutcome::Failed(e) if e == "HTTP 400: invalid_request" => {
                Revoked::Done(Some("request refused"))
            }
            RevocationOutcome::Failed(_) => Revoked::Retry(Setback::online("request refused")),
        }
    }

    /// How this machine authenticates as `client`.
    pub(crate) fn client_auth(&self, client: &OAuthClient) -> Result<ClientAuth, Setback> {
        Ok(match client {
            OAuthClient::Registered(r) => r.client_auth(),
            OAuthClient::Configured {
                client_id,
                secret_credential: None,
            } => ClientAuth::Public {
                client_id: client_id.clone(),
            },
            OAuthClient::Configured {
                client_id,
                secret_credential: Some(name),
            } => ClientAuth::Basic {
                client_id: client_id.clone(),
                client_secret: self
                    .credential(name)
                    .ok_or_else(|| Setback::offline("cannot read the client secret"))?,
            },
        })
    }

    /// The systemd credential `name`, without a trailing newline.
    fn credential(&self, name: &str) -> Option<Zeroizing<String>> {
        // A file name, not a path out of the directory.
        let mut parts = Path::new(name).components();
        if !matches!(
            (parts.next(), parts.next()),
            (Some(Component::Normal(_)), None)
        ) {
            return None;
        }
        let path = self.credentials_dir.as_ref()?.join(name);
        let bytes = Zeroizing::new(fs::read(path).ok()?);
        let text = std::str::from_utf8(&bytes).ok()?;
        let secret = text.trim_end_matches(['\r', '\n']);
        (!secret.is_empty()).then(|| Zeroizing::new(secret.to_owned()))
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        authorization: Option<Zeroizing<String>>,
    ) -> Result<Response, http::Error> {
        self.http
            .post_form(url, body, authorization.as_ref().map(|a| a.as_str()))
    }
}

fn log_replaced(provider: &str, login: &str) {
    log::info(&format!(
        "provider {provider}: replaced refresh token of {login:?} is not revoked"
    ));
}

fn expiry(expires_at: Option<SystemTime>, now: SystemTime) -> SystemTime {
    expires_at.unwrap_or(now + DEFAULT_ACCESS_LIFETIME)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::config::Config;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const USER: &str = "alice@example.org";

    fn provider(issuer: &str) -> Provider {
        let toml = format!(
            "[[provider]]\nid = \"home\"\nkind = \"oidc\"\n\
             issuer = \"{issuer}\"\nclient_id = \"mine\"\n\
             domains = [\"example.org\"]\nallow = [\"anyone\"]\n"
        );
        Config::from_sources([("t.toml", toml.as_str())])
            .unwrap()
            .providers
            .remove(0)
    }

    /// Signed in, with nothing listening at the provider.
    fn signed_in(status: IdpStatus) -> Sessions {
        let registrar = Registrar::new(Client::new(), PathBuf::from("/nonexistent"));
        let sessions = Sessions::new(Client::new(), registrar);
        sign_in(&sessions);
        for e in sessions.inner().users.values_mut() {
            e.status = status;
        }
        sessions
    }

    fn sign_in(sessions: &Sessions) {
        let sign_in = SignIn {
            login: USER.into(),
            refresh_token: Zeroizing::new("rt".into()),
            expires_at: None,
        };
        let provider = provider("http://127.0.0.1:1");
        sessions.record_sign_in(&provider, sign_in, SystemTime::UNIX_EPOCH);
    }

    /// Nothing reports a removed user yet, so set the status by hand.
    #[test]
    fn a_removed_user_is_forgotten_on_the_next_tick() {
        let sessions = signed_in(IdpStatus::Removed);
        sessions.tick(SystemTime::UNIX_EPOCH);
        assert!(sessions.user(USER).is_none());
        // The provider is away, so the revocation waits.
        assert_eq!(sessions.pending_revocations(), 1);
    }

    #[test]
    fn a_removed_user_loses_the_local_password_on_the_next_tick() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("removed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let offline = Arc::new(Offline::open(&dir).unwrap());
        let home = provider("http://127.0.0.1:1");
        let uid = offline.remember(&home, USER, "iss", "sub").unwrap();
        offline
            .auth()
            .record_online(uid, SystemTime::UNIX_EPOCH)
            .unwrap();
        offline.auth().enroll_password(uid, b"local pw").unwrap();
        let sessions = signed_in(IdpStatus::Removed).with_offline(offline.clone());
        sessions.tick(SystemTime::UNIX_EPOCH);
        assert!(!offline.auth().enrolled(uid).unwrap().password);
        fs::remove_dir_all(dir).unwrap();
    }

    struct Count(Arc<AtomicUsize>);

    impl ScreenLock for Count {
        fn lock_session(&self, _: &str) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_decision_about_an_earlier_sign_in_is_dropped() {
        let now = SystemTime::UNIX_EPOCH;
        for status in [IdpStatus::Removed, IdpStatus::Disabled] {
            let locks = Arc::new(AtomicUsize::new(0));
            let sessions = signed_in(status).with_screen_lock(Box::new(Count(locks.clone())));
            let started = sessions.inner().generation;
            let decisions = sessions.decide_all(started, now);
            sign_in(&sessions);
            sessions.apply(decisions, now);
            assert_eq!(sessions.user(USER).unwrap().status, IdpStatus::Active);
            assert_eq!(sessions.pending_revocations(), 0);
            assert_eq!(locks.load(Ordering::SeqCst), 0);
            // Nor is one made about a sign-in newer than the tick.
            assert!(sessions.decide_all(started, now).is_empty());
        }
    }

    /// The reason is what gets logged.
    #[test]
    fn a_missing_revocation_endpoint_is_a_reason_to_log() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let body = format!(
            r#"{{"issuer":"{base}","token_endpoint":"{base}/t",
            "device_authorization_endpoint":"{base}/d"}}"#
        );
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0; 4096]).unwrap();
            let len = body.len();
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n{body}").unwrap();
        });
        let sessions = signed_in(IdpStatus::Active);
        let token = Zeroizing::new("rt".into());
        let outcome = sessions.request_revocation(&provider(&base), token);
        server.join().unwrap();
        assert!(matches!(
            outcome,
            Revoked::Done(Some("provider has no revocation endpoint"))
        ));
    }
}
