//! Signed-in users: token refresh (RFC 6749 §6) and revocation (RFC 7009),
//! driven by [`Connectivity`] and [`decide`].
//!
//! Everything is in memory only: tokens are never written to disk or logged,
//! and a restart forgets them. Time is passed in. The lock on the users is
//! never held across a request.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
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
use crate::registration::{self, OAuthClient, Registrar, Setup};

/// How often [`Sessions::run`] looks at the sessions.
pub const TICK: Duration = Duration::from_secs(30);
/// How long before its expiry an access token is refreshed.
pub const REFRESH_SKEW: Duration = Duration::from_secs(60);
/// Assumed when a provider does not say how long an access token lasts.
pub const DEFAULT_ACCESS_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// What locks a user's running session.
pub trait ScreenLock: Send + Sync {
    fn lock_session(&self, login: &str);
}

/// Locks nothing; it only logs. The D-Bus call replaces it.
#[derive(Debug)]
pub struct LogOnly;

impl ScreenLock for LogOnly {
    fn lock_session(&self, login: &str) {
        log::warn(&format!(
            "session of {login:?} should be locked; locking is not implemented"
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
    retry_at: SystemTime,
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
}

impl Inner {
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
struct Setback {
    /// The provider answered, and not with "try again later".
    online: bool,
    /// For the log: the kind only, nothing the provider said.
    what: &'static str,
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

pub struct Sessions {
    http: Client,
    registrar: Registrar,
    credentials_dir: Option<PathBuf>,
    screen_lock: Box<dyn ScreenLock>,
    inner: Mutex<Inner>,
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
            inner: Mutex::default(),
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

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A backend signed somebody in at `provider`, online, just now.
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
            retry_at: now,
        };
        inner.users.insert(entry.login.to_lowercase(), entry);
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

    /// Forget a user at once, then revoke their refresh token.
    pub fn remove_user(&self, login: &str, now: SystemTime) {
        let Some(entry) = self.inner().users.remove(&login.to_lowercase()) else {
            return;
        };
        self.revoke(Revocation {
            provider: entry.provider,
            token: entry.refresh_token,
            failures: 0,
            not_before: now,
        });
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
        let due: Vec<String> = self
            .inner()
            .users
            .iter()
            .filter(|(_, e)| {
                e.status == IdpStatus::Active
                    && e.retry_at <= now
                    && !matches!(
                        token_schedule(e.expires_at, now, REFRESH_SKEW),
                        TokenRefresh::At(_)
                    )
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in due {
            self.refresh(&key, now);
        }

        let decisions: Vec<(String, Decision)> = {
            let mut inner = self.inner();
            let Inner {
                users,
                connectivity,
                ..
            } = &mut *inner;
            users
                .values()
                .map(|e| {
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
                    (e.login.clone(), decide(&input))
                })
                .collect()
        };
        for (login, decision) in decisions {
            match decision {
                Decision::LockSession => self.screen_lock.lock_session(&login),
                Decision::RevokeAndForget => self.remove_user(&login, now),
                Decision::Allow | Decision::AllowOffline | Decision::Deny(_) => {}
            }
        }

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

    fn refresh(&self, key: &str, now: SystemTime) {
        let (provider, token, generation) = {
            let mut inner = self.inner();
            let Some(e) = inner.users.get(key) else {
                return;
            };
            let snapshot = (e.provider.clone(), e.refresh_token.clone(), e.generation);
            if !inner.connectivity(&snapshot.0.id).attempt_online(now) {
                return;
            }
            snapshot
        };
        let reply = self.request_refresh(&provider, token, now);

        let mut inner = self.inner();
        let online = match &reply {
            Refreshed::Tokens(_) | Refreshed::InvalidGrant => true,
            Refreshed::Failed(s) => s.online,
        };
        inner.mark(&provider.id, online, now);
        let Some(entry) = inner.users.get_mut(key) else {
            // Removed meanwhile. A rotated token outlives the one that the
            // removal revokes.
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
        };
        if entry.generation != generation {
            return;
        }
        match reply {
            Refreshed::Tokens(tokens) => {
                if let Some(rotated) = tokens.refresh_token {
                    entry.refresh_token = rotated;
                }
                entry.expires_at = expiry(tokens.expires_at, now);
                entry.last_verified_online = now;
                entry.failures = 0;
            }
            Refreshed::InvalidGrant => {
                entry.status = IdpStatus::Disabled;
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
    }

    fn request_refresh(
        &self,
        provider: &Provider,
        refresh_token: Zeroizing<String>,
        now: SystemTime,
    ) -> Refreshed {
        let (setup, client) = match self.connect(provider) {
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
        let (setup, client) = match self.connect(provider) {
            Ok(c) => c,
            Err(s) => return Revoked::Retry(s),
        };
        let Some(endpoint) = &setup.metadata.revocation_endpoint else {
            return Revoked::Done(None);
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
        match revocation_outcome(response.status, body) {
            RevocationOutcome::Revoked => Revoked::Done(None),
            RevocationOutcome::RetryLater => Revoked::Retry(Setback::offline("try again later")),
            _ if response.status == 429 => Revoked::Retry(Setback::offline("try again later")),
            RevocationOutcome::UnsupportedTokenType => {
                Revoked::Done(Some("unsupported token type"))
            }
            RevocationOutcome::Failed(_) => Revoked::Done(Some("request refused")),
        }
    }

    /// The provider's endpoints and this machine's authentication to them.
    fn connect(&self, provider: &Provider) -> Result<(Setup, ClientAuth), Setback> {
        let setup = self.registrar.setup(provider).map_err(Setback::setup)?;
        let client = match &setup.client {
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
        };
        Ok((setup, client))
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

fn expiry(expires_at: Option<SystemTime>, now: SystemTime) -> SystemTime {
    expires_at.unwrap_or(now + DEFAULT_ACCESS_LIFETIME)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::config::Config;

    /// Nothing reports a removed user yet, so set the status by hand.
    #[test]
    fn a_removed_user_is_forgotten_on_the_next_tick() {
        let toml = "[[provider]]\nid = \"home\"\nkind = \"oidc\"\n\
                    issuer = \"http://127.0.0.1:1\"\nclient_id = \"mine\"\n\
                    domains = [\"example.org\"]\nallow = [\"anyone\"]\n";
        let provider = Config::from_sources([("t.toml", toml)])
            .unwrap()
            .providers
            .remove(0);
        let registrar = Registrar::new(Client::new(), PathBuf::from("/nonexistent"));
        let sessions = Sessions::new(Client::new(), registrar);
        let now = SystemTime::UNIX_EPOCH;
        let sign_in = SignIn {
            login: "alice@example.org".into(),
            refresh_token: Zeroizing::new("rt".into()),
            expires_at: None,
        };
        sessions.record_sign_in(&provider, sign_in, now);
        for e in sessions.inner().users.values_mut() {
            e.status = IdpStatus::Removed;
        }
        sessions.tick(now);
        assert!(sessions.user("alice@example.org").is_none());
        // The provider is away, so the revocation waits.
        assert_eq!(sessions.pending_revocations(), 1);
    }
}
