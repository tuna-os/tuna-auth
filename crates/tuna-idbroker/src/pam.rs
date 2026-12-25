//! The PAM side of the broker: one transaction per connection from
//! `pam_tuna.so`, over the framing in `tuna-auth-proto`.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use tuna_auth_idtoken::Claims;
use tuna_auth_proto::{self as proto, Begin, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Verdict};
use zeroize::Zeroizing;

use crate::config::{Config, Kind, Provider};
use crate::log;
use crate::oidc::Oidc;
use crate::session::{Sessions, SignIn};

/// Prompts the broker sends per transaction. The shim allows 64; staying
/// under it keeps "too many prompts" a shim-side protocol error only.
pub const MAX_PROMPTS: usize = 48;

/// Only root may speak to the PAM socket. The socket's mode already says
/// so; this is the second check, on the connected peer's credentials.
pub fn peer_allowed(uid: u32) -> bool {
    uid == 0
}

/// The shim's side of a transaction.
pub trait ReadWrite: Read + Write {
    /// Wait for `timeout` while the shim has nothing to say, and fail as soon
    /// as it is gone. The default, for streams with no peer to lose, sleeps.
    fn idle(&mut self, timeout: Duration) -> io::Result<()> {
        thread::sleep(timeout);
        Ok(())
    }
}

impl ReadWrite for UnixStream {
    fn idle(&mut self, timeout: Duration) -> io::Result<()> {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let left = Timespec::try_from(left).map_err(io::Error::other)?;
            let mut fds = [PollFd::new(&*self, PollFlags::IN)];
            match poll(&mut fds, Some(&left)) {
                Ok(0) => return Ok(()),
                // End of file, or a frame that nothing asked for.
                Ok(_) => return Err(io::Error::other("the shim hung up or spoke out of turn")),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// The conversation with the person, through the shim.
pub struct Conversation<'a> {
    stream: &'a mut dyn ReadWrite,
    prompts: usize,
    /// The application draws GDM's CustomJSON prompts.
    pub json: bool,
}

impl std::fmt::Debug for Conversation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Conversation")
            .field("prompts", &self.prompts)
            .field("json", &self.json)
            .finish_non_exhaustive()
    }
}

impl Conversation<'_> {
    /// Wait between prompts, for as long as the shim stays connected.
    pub fn idle(&mut self, timeout: Duration) -> io::Result<()> {
        self.stream.idle(timeout)
    }

    /// Send one prompt and wait for the answer.
    pub fn ask(&mut self, prompt: Prompt) -> io::Result<Reply> {
        if self.prompts >= MAX_PROMPTS {
            return Err(io::Error::other("prompt budget exhausted"));
        }
        if matches!(prompt, Prompt::CustomJson { .. }) && !self.json {
            return Err(io::Error::other(
                "CustomJSON prompt without the GDM extension",
            ));
        }
        self.prompts += 1;
        let frame = BrokerMsg::Prompt(prompt).encode()?;
        proto::write_frame(&mut self.stream, &frame)?;
        match ClientMsg::decode(&proto::read_frame(&mut self.stream)?)? {
            ClientMsg::Reply(r) => Ok(r),
            ClientMsg::Begin(_) => Err(io::Error::other("Begin in the middle of a transaction")),
        }
    }

    /// Show an informational message.
    pub fn info(&mut self, text: &str) -> io::Result<()> {
        self.ask(Prompt::Info(text.to_owned())).map(drop)
    }

    /// Show an error message.
    pub fn error(&mut self, text: &str) -> io::Result<()> {
        self.ask(Prompt::Error(text.to_owned())).map(drop)
    }
}

/// Who a backend proved the person to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The login name the backend tied to the token.
    pub login: String,
    /// Claims from a token that the backend validated, signature included.
    pub claims: Claims,
    /// Kept for the session, if the broker admits the person.
    pub tokens: Option<Box<Tokens>>,
}

/// What it takes to check on a signed-in person later.
#[derive(Clone, PartialEq, Eq)]
pub struct Tokens {
    pub refresh_token: Zeroizing<String>,
    /// When the access token expires.
    pub expires_at: Option<SystemTime>,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tokens")
            .field("refresh_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Why a backend did not verify anybody.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    AuthErr,
    CredInsufficient,
    AuthInfoUnavail,
    MaxTries,
    PermDenied,
}

impl From<Failure> for Verdict {
    fn from(f: Failure) -> Self {
        match f {
            Failure::AuthErr => Verdict::AuthErr,
            Failure::CredInsufficient => Verdict::CredInsufficient,
            Failure::AuthInfoUnavail => Verdict::AuthInfoUnavail,
            Failure::MaxTries => Verdict::MaxTries,
            Failure::PermDenied => Verdict::PermDenied,
        }
    }
}

/// What a backend can answer. There is deliberately no success: only the
/// broker grants it, after applying the provider's rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Verified(Identity),
    Failed(Failure),
}

/// Told about everyone the broker admits, at every login. The userdb slice
/// will record `wheel` membership here.
pub trait Admissions: Send + Sync {
    fn admitted(&self, login: &str, admin: bool);
}

/// Nothing keeps memberships yet.
#[derive(Debug)]
pub struct Unrecorded;

impl Admissions for Unrecorded {
    fn admitted(&self, _: &str, _: bool) {}
}

/// A sign-in method for one provider kind: [`Oidc`] for OIDC. A later slice
/// implements Matrix; until then, [`Unavailable`].
pub trait Backend: Send + Sync {
    fn authenticate(
        &self,
        provider: &Provider,
        begin: &Begin,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Outcome>;
}

/// A provider kind with no backend yet: authentication is unavailable,
/// which lets a PAM stack fall through.
#[derive(Debug)]
pub struct Unavailable;

impl Backend for Unavailable {
    fn authenticate(
        &self,
        _: &Provider,
        _: &Begin,
        _: &mut Conversation<'_>,
    ) -> io::Result<Outcome> {
        Ok(Outcome::Failed(Failure::AuthInfoUnavail))
    }
}

/// The first frame of a connection, which must be `Begin`.
pub fn read_begin<S: Read>(stream: &mut S) -> io::Result<Begin> {
    match ClientMsg::decode(&proto::read_frame(stream)?)? {
        ClientMsg::Begin(b) => Ok(b),
        ClientMsg::Reply(_) => Err(io::Error::other("transaction without Begin")),
    }
}

/// Everything one transaction needs.
pub struct Broker {
    pub config: Config,
    pub oidc: Box<dyn Backend>,
    pub matrix: Box<dyn Backend>,
    /// The machine owner's login name, for `owner` rules. Nothing sets it
    /// yet, so those rules match nobody.
    pub owner: Option<String>,
    pub admissions: Box<dyn Admissions>,
    /// Where admitted sign-ins are recorded, for refresh and revocation.
    pub sessions: Option<Arc<Sessions>>,
}

impl std::fmt::Debug for Broker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Broker")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Broker {
    pub fn new(config: Config) -> Self {
        Broker {
            config,
            oidc: Box::new(Unavailable),
            matrix: Box::new(Unavailable),
            owner: None,
            admissions: Box::new(Unrecorded),
            sessions: None,
        }
    }

    /// Sign OIDC users in online, and record their sessions in `sessions`.
    pub fn with_oidc(mut self, sessions: Arc<Sessions>) -> Self {
        self.oidc = Box::new(Oidc::new(sessions.clone()));
        self.sessions = Some(sessions);
        self
    }

    fn decide(&self, begin: &Begin, conv: &mut Conversation<'_>) -> io::Result<Verdict> {
        // Not ours: answer at once, without the network, so the stack
        // falls through to pam_sss or pam_unix.
        let Some(provider) = self.config.owner_of(&begin.user) else {
            return Ok(Verdict::UserUnknown);
        };
        match begin.op {
            PamOp::Authenticate => {
                let backend = match provider.kind {
                    Kind::Oidc => &self.oidc,
                    Kind::Matrix => &self.matrix,
                };
                Ok(match backend.authenticate(provider, begin, conv)? {
                    Outcome::Verified(who) => {
                        // Record nothing for a login that nobody waits for.
                        conv.idle(Duration::ZERO)?;
                        self.admit(provider, begin, &who)
                    }
                    Outcome::Failed(f) => f.into(),
                })
            }
            // Until the userdb slice provisions users, nobody is ours yet.
            PamOp::AcctMgmt | PamOp::OpenSession | PamOp::CloseSession | PamOp::SetCred => {
                Ok(Verdict::UserUnknown)
            }
            // Local password changes come with the offline cache.
            PamOp::ChAuthTok => Ok(Verdict::PermDenied),
        }
    }

    /// The provider's rules, applied to a verified identity at every login.
    fn admit(&self, provider: &Provider, begin: &Begin, who: &Identity) -> Verdict {
        let owner = self.owner.as_deref();
        // A token for one person must not sign in another.
        if who.login.to_lowercase() != begin.user.to_lowercase()
            || !provider.allows(&who.login, &who.claims, owner)
        {
            return Verdict::PermDenied;
        }
        let admin = provider.is_admin(&who.login, &who.claims, owner);
        self.admissions.admitted(&who.login, admin);
        if let Some(sessions) = &self.sessions {
            let now = SystemTime::now();
            match &who.tokens {
                Some(tokens) => {
                    let sign_in = SignIn {
                        login: who.login.clone(),
                        refresh_token: tokens.refresh_token.clone(),
                        expires_at: tokens.expires_at,
                    };
                    sessions.record_sign_in(provider, sign_in, now);
                }
                None => sessions.record_untracked_sign_in(provider, &who.login, now),
            }
        }
        Verdict::Success
    }

    /// Serve one connection: `Begin`, the backend's prompts, one verdict.
    /// Errors end the connection without a verdict; the shim then fails
    /// closed.
    pub fn serve<S: ReadWrite>(&self, stream: &mut S) -> io::Result<Verdict> {
        let begin = read_begin(stream)?;
        self.answer(stream, &begin)
    }

    /// [`serve`](Self::serve) after `Begin` has been read.
    pub fn answer<S: ReadWrite>(&self, stream: &mut S, begin: &Begin) -> io::Result<Verdict> {
        let json = begin.caps & proto::caps::GDM_CUSTOM_JSON != 0;
        let verdict = {
            let mut conv = Conversation {
                stream,
                prompts: 0,
                json,
            };
            self.decide(begin, &mut conv)?
        };
        // `{:?}` escapes control characters: whoever types the name must not
        // be able to add log lines.
        log::info(&format!(
            "{:?} service={:?} user={:?} -> {verdict:?}",
            begin.op, begin.service, begin.user
        ));
        proto::write_frame(stream, &BrokerMsg::Verdict(verdict).encode()?)?;
        Ok(verdict)
    }
}
