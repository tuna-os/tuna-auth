//! The PAM side of the broker: one transaction per connection from
//! `pam_tuna.so`, over the framing in `tuna-auth-proto`.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use ring::rand::{SecureRandom, SystemRandom};
use rustix::event::{PollFd, PollFlags, Timespec, poll};

use tuna_auth_conversation as driver;
use tuna_auth_idtoken::Claims;
use tuna_auth_offline::{CheckOutcome, HsmType, PasskeyAttempt, PasskeyOutcome, ProviderStatus};
use tuna_auth_proto::{self as proto, Begin, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Verdict};
use tuna_auth_selection::{
    Answer, Context, Mechanism, SWITCHABLE_SERVICE, UserKind, build_request, parse_reply,
};
use tuna_auth_session::IdpStatus;
use tuna_idfido::{Failure as KeyFailure, MIN_PIN_RETRIES, Reply as KeyReply, Request};
use zeroize::Zeroizing;

use crate::config::{Config, Kind, Provider};
use crate::idfido::{self, CallError};
use crate::log;
use crate::logind::{Logind, OnDemand};
use crate::offline::Offline;
use crate::oidc::Oidc;
use crate::session::{Sessions, SignIn};

/// Prompts the broker sends per transaction. The shim allows 64; staying
/// under it keeps "too many prompts" a shim-side protocol error only.
pub const MAX_PROMPTS: usize = 48;

/// The shortest local password, in characters (NIST SP 800-63B §5.1.1).
pub const MIN_PASSWORD_CHARS: usize = 8;
/// How often a password that is too short, or a PIN of the wrong shape, is
/// asked for before giving up.
const ATTEMPTS: usize = 3;

/// What is said when the key refuses until it is reinserted.
const REPLUG_MESSAGE: &str = "Remove the security key and insert it again, or use your password.";

/// The question of the `passkey` prompt at enrolment. Cancel ends the whole
/// transaction, so it says so.
const PASSKEY_ENROL_PROMPT: &str = "To unlock with your security key too, enter its PIN, \
then touch it (empty to skip). Cancel ends the sign-in.";

/// What is said after any other failure to enrol a passkey.
const NO_PASSKEY: &str = "No passkey was set up.";

/// Why no passkey was set up, where the person can do something about it.
/// `None`: there is nothing to tell them beyond [`NO_PASSKEY`].
fn passkey_refusal(failure: KeyFailure) -> Option<&'static str> {
    Some(match failure {
        KeyFailure::NoPin => {
            "No passkey was set up: the security key has no PIN. Set one, for example in your \
             browser's security key settings, then sign in again."
        }
        KeyFailure::PinFloor => {
            "No passkey was set up: the security key has too few PIN attempts left. To restore \
             them after signing in, enter the key's PIN in another program that checks it, such \
             as your browser's security key settings."
        }
        KeyFailure::Blocked => {
            "No passkey was set up: the security key is blocked. Only a reset recovers it, which \
             erases its passkeys."
        }
        KeyFailure::MultipleKeys => {
            "No passkey was set up: more than one security key is connected."
        }
        KeyFailure::ReplugNeeded => {
            "No passkey was set up. After signing in has finished, remove the security key and \
             insert it again."
        }
        KeyFailure::NoKey
        | KeyFailure::WrongPin
        | KeyFailure::TouchTimeout
        | KeyFailure::Busy
        | KeyFailure::Cancelled
        | KeyFailure::Other => return None,
    })
}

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
    /// No connection to the provider, before the person was asked anything:
    /// the one case where a login may use the offline cache. Never for a
    /// provider that answered, whatever it said.
    Unreachable,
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

/// Send an `authSelection` request. `None` if the answer is not JSON.
fn ask_json(conv: &mut Conversation<'_>, json: String) -> io::Result<Option<proto::Secret>> {
    let reply = conv.ask(Prompt::CustomJson {
        protocol: "auth-mechanisms".into(),
        version: 1,
        json,
    })?;
    Ok(match reply {
        Reply::Json(reply) => Some(reply),
        _ => None,
    })
}

/// Ask for a new password or PIN, which may be empty. `None` if the answer is
/// unusable.
fn ask_secret(
    conv: &mut Conversation<'_>,
    name: &str,
    text: &str,
) -> io::Result<Option<proto::Secret>> {
    let json = build_request(&[Mechanism::Password {
        name: name.into(),
        prompt: text.into(),
    }]);
    let Some(reply) = ask_json(conv, json)? else {
        return Ok(None);
    };
    let reply = std::str::from_utf8(reply.expose()).ok();
    let answer = reply
        .and_then(|r| parse_reply(r).ok())
        .filter(|r| r.status == "Ok")
        .and_then(|r| r.answer);
    Ok(match answer {
        Some(Answer::Password(p)) => Some(p),
        _ => None,
    })
}

/// What is said while a local secret is chosen.
struct Choice {
    name: &'static str,
    ask: &'static str,
    /// For an answer that `fits` refuses.
    refused: &'static str,
    again: &'static str,
    none: &'static str,
    fits: fn(&[u8]) -> bool,
}

// The texts are short because gnome-shell 51 shows a prompt as the placeholder
// of its entry, and cuts off a longer one.
const PASSWORD: Choice = Choice {
    name: "Local password",
    ask: "Password, 8+ (empty: skip)",
    refused: "Too short, 8+ (empty: skip)",
    again: "Repeat the new password",
    none: "No local password was set.",
    fits: |p| std::str::from_utf8(p).is_ok_and(|p| p.chars().count() >= MIN_PASSWORD_CHARS),
};

const PIN: Choice = Choice {
    name: "PIN",
    ask: "6-7 digit PIN (empty: skip)",
    refused: "6-7 digits (empty: skip)",
    again: "Type the new PIN again",
    none: "No PIN was set.",
    fits: driver::is_pin,
};

const NEW_PASSWORD: Choice = Choice {
    ask: "Password, 8+ (empty: keep)",
    refused: "Too short, 8+ (empty: keep)",
    none: "The local password was not changed.",
    ..PASSWORD
};

const NEW_PIN: Choice = Choice {
    ask: "6-7 digit PIN (empty: keep)",
    refused: "6-7 digits (empty: keep)",
    none: "The PIN was not changed.",
    ..PIN
};

/// Have the person choose a secret, typed twice, and say whether it was
/// stored. Empty skips; any other way of ending without one is said, so that
/// nobody thinks it is set.
fn choose(
    conv: &mut Conversation<'_>,
    what: &Choice,
    store: impl FnOnce(&[u8]) -> bool,
) -> io::Result<bool> {
    let mut text = what.ask;
    for _ in 0..ATTEMPTS {
        let Some(first) = ask_secret(conv, what.name, text)? else {
            break;
        };
        if first.expose().is_empty() {
            return Ok(false);
        }
        if !(what.fits)(first.expose()) {
            text = what.refused;
            continue;
        }
        let second = ask_secret(conv, what.name, what.again)?;
        if second.is_some_and(|s| s.expose() == first.expose()) && store(first.expose()) {
            return Ok(true);
        }
        break;
    }
    conv.error(what.none)?;
    Ok(false)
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
    /// Tells an unlock from a login, for providers with `hsm_type`.
    pub logind: Box<dyn Logind + Send + Sync>,
    /// The security-key helper's socket, for providers with
    /// `offline_passkey`: enrolment and unlock.
    pub idfido_socket: PathBuf,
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
            logind: Box::new(OnDemand),
            idfido_socket: idfido::SOCKET.into(),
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
                let offline = self.sessions.as_ref().and_then(|s| s.offline(provider));
                let offline = offline.filter(|_| provider.kind == Kind::Oidc && conv.json);
                let screen = offline.and_then(|_| self.screen(begin));
                let unlock = screen == Some(true);
                if let Some(offline) = offline.filter(|_| unlock)
                    && let Some(verdict) =
                        self.local(offline, provider, begin, Context::Unlock, conv)?
                {
                    return Ok(verdict);
                }
                let backend = match provider.kind {
                    Kind::Oidc => &self.oidc,
                    Kind::Matrix => &self.matrix,
                };
                let verdict = match backend.authenticate(provider, begin, conv)? {
                    Outcome::Verified(who) => {
                        // Nothing is enrolled from a lock screen.
                        let enrol = offline.filter(|_| !unlock);
                        // Replacing a secret takes logind saying that this
                        // is not a lock screen, not merely failing to say.
                        let greeter = begin.service == SWITCHABLE_SERVICE && screen == Some(false);
                        self.admit(provider, begin, &who, enrol, greeter, conv)?
                    }
                    Outcome::Failed(f) => f.into(),
                    Outcome::Unreachable => {
                        // At the greeter only: an unlock has used the cache
                        // already, if there was anything in it.
                        if let Some(offline) =
                            offline.filter(|_| !unlock && begin.service == SWITCHABLE_SERVICE)
                            && let Some(verdict) =
                                self.local(offline, provider, begin, Context::Greeter, conv)?
                        {
                            return Ok(verdict);
                        }
                        Verdict::AuthInfoUnavail
                    }
                };
                // A refused online sign-in keeps no local password, whether
                // the provider refused it or the provider's rules here did.
                if verdict == Verdict::PermDenied
                    && let Some(offline) = self.sessions.as_ref().and_then(|s| s.offline(provider))
                {
                    offline.invalidate(provider, &begin.user);
                }
                Ok(verdict)
            }
            // Until the userdb slice provisions users, nobody is ours yet.
            PamOp::AcctMgmt | PamOp::OpenSession | PamOp::CloseSession | PamOp::SetCred => {
                Ok(Verdict::UserUnknown)
            }
            // Local password changes come with the offline cache.
            PamOp::ChAuthTok => Ok(Verdict::PermDenied),
        }
    }

    /// Whether this is the lock screen: the switchable service, and a session
    /// of this user on a seat. `None` if logind cannot say, which counts as a
    /// login.
    fn screen(&self, begin: &Begin) -> Option<bool> {
        if begin.service != SWITCHABLE_SERVICE {
            return Some(false);
        }
        let sessions = match self.logind.sessions() {
            Ok(sessions) => sessions,
            Err(e) => {
                log::warn(&format!("cannot list sessions, assuming a login: {e}"));
                return None;
            }
        };
        let user = begin.user.to_lowercase();
        let mut answer = Some(false);
        for session in sessions
            .iter()
            .filter(|s| !s.seat.is_empty() && s.user.to_lowercase() == user)
        {
            match self.has_screen(&session.id) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => answer = None,
            }
        }
        answer
    }

    /// Whether a session has a screen to unlock: not a console login, nor
    /// one that was logged out and only has processes left.
    fn has_screen(&self, id: &str) -> Option<bool> {
        match self.logind.properties(id) {
            Ok(p) => Some(
                matches!(p.state.as_str(), "online" | "active")
                    && p.class == "user"
                    && matches!(p.kind.as_str(), "wayland" | "x11"),
            ),
            Err(e) => {
                log::warn(&format!("cannot inspect session {id:?}: {e}"));
                None
            }
        }
    }

    /// Check a local factor, without the network: the password, PIN or passkey
    /// at an unlock, only the password at a greeter login. `None`: no password
    /// or PIN is enrolled (at the greeter: no password). At an unlock, sign in
    /// online then rather than leave the screen locked.
    fn local(
        &self,
        offline: &Offline,
        provider: &Provider,
        begin: &Begin,
        context: Context,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Option<Verdict>> {
        let enrolled = offline
            .uid_of(provider, &begin.user)
            .map_err(|e| e.to_string())
            .and_then(|uid| {
                let Some(uid) = uid else { return Ok(None) };
                let mut enrolled = offline.auth().enrolled(uid).map_err(|e| e.to_string())?;
                if context == Context::Greeter {
                    enrolled.pin = false;
                    enrolled.passkey = false;
                }
                Ok((enrolled.password || enrolled.pin).then_some((uid, enrolled)))
            });
        let (uid, enrolled) = match enrolled {
            Ok(Some(found)) => found,
            Ok(None) => return Ok(None),
            Err(e) => {
                log::warn(&format!("provider {}: offline check: {e}", provider.id));
                return Ok(Some(Verdict::AuthInfoUnavail));
            }
        };
        let passkey = if provider.offline_passkey && enrolled.password && enrolled.passkey {
            self.probe_passkey(offline, provider, uid, &begin.user, conv)?
        } else {
            None
        };
        let mut driver = driver::Conversation::new(driver::Config {
            service: begin.service.clone(),
            context,
            user_kind: UserKind::Idp,
            password: enrolled.password,
            pin: enrolled.pin,
            passkey,
            device: None,
        });
        let driver::Outcome::Prompt(json) = driver.start(SystemTime::now()) else {
            return Ok(Some(Verdict::AuthInfoUnavail));
        };
        let Some(reply) = ask_json(conv, json)? else {
            return Ok(Some(Verdict::AuthErr));
        };
        let Ok(reply) = std::str::from_utf8(reply.expose()) else {
            return Ok(Some(Verdict::AuthErr));
        };
        let outcome = match driver.on_reply(reply) {
            driver::Outcome::CheckSecret(secret) => driver.on_secret(|factor| {
                // Looked up now: it may have changed while the person typed.
                let status = self.offline_status(&begin.user);
                let days = provider.offline_max_days;
                let now = SystemTime::now();
                let outcome = offline
                    .auth()
                    .check(uid, factor, secret.expose(), status, days, now);
                if outcome == CheckOutcome::Unavailable {
                    log::warn(&format!(
                        "provider {}: offline check: unavailable",
                        provider.id
                    ));
                }
                outcome
            }),
            driver::Outcome::CheckPasskey(pin) => {
                let check = self.check_passkey(offline, provider, uid, &begin.user, pin, conv)?;
                match check {
                    driver::PasskeyCheck::PinFloor => conv.error(driver::PASSKEY_FLOOR_MESSAGE)?,
                    driver::PasskeyCheck::Blocked => conv.error(driver::PASSKEY_BLOCKED_MESSAGE)?,
                    driver::PasskeyCheck::ReplugNeeded => conv.error(REPLUG_MESSAGE)?,
                    _ => {}
                }
                driver.on_passkey(|| check)
            }
            _ => return Ok(Some(Verdict::AuthErr)),
        };
        Ok(Some(outcome.verdict().unwrap_or(Verdict::AuthErr)))
    }

    /// The provider's status for an offline check. Never `Active`, which would
    /// mean "sign in online" and could never unlock: the cached factor counts
    /// for `offline_max_days`.
    fn offline_status(&self, login: &str) -> ProviderStatus {
        match self.sessions.as_ref().and_then(|s| s.user(login)) {
            Some(u) if u.status != IdpStatus::Active => ProviderStatus::Disabled,
            _ => ProviderStatus::Unreachable,
        }
    }

    /// What to offer for the enrolled passkey. `None`: nothing, and the other
    /// factors work as if there were no passkey.
    fn probe_passkey(
        &self,
        offline: &Offline,
        provider: &Provider,
        uid: u32,
        login: &str,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Option<driver::PasskeyOffer>> {
        let skipped = |why: &dyn fmt::Display| {
            log::warn(&format!("provider {}: passkey probe: {why}", provider.id));
            Ok(None)
        };
        let status = self.offline_status(login);
        // Left to the password check, which also removes the record.
        if status == ProviderStatus::Disabled {
            return Ok(None);
        }
        let days = provider.offline_max_days;
        let id = offline
            .auth()
            .passkey_credential_id(uid, status, days, SystemTime::now());
        let id = match id {
            Ok(id) => id,
            Err(refused) => return skipped(&format_args!("{refused:?}")),
        };
        let request = Request::Probe {
            credential_id: Some(id),
        };
        let reply = idfido::call(
            &self.idfido_socket,
            &request,
            idfido::PROBE_WAIT,
            &mut || conv.idle(Duration::ZERO),
        );
        Ok(Some(match reply {
            Ok(KeyReply::Probed { pin_retries: 0 }) => driver::PasskeyOffer::Blocked,
            Ok(KeyReply::Probed { pin_retries }) if pin_retries < MIN_PIN_RETRIES => {
                driver::PasskeyOffer::PinFloor
            }
            Ok(KeyReply::Probed { pin_retries }) => driver::PasskeyOffer::Usable {
                pin_attempts: pin_retries,
            },
            Ok(KeyReply::Failed(failure)) => match failure {
                KeyFailure::NoKey => driver::PasskeyOffer::NoKey,
                KeyFailure::PinFloor => driver::PasskeyOffer::PinFloor,
                KeyFailure::Blocked => driver::PasskeyOffer::Blocked,
                KeyFailure::MultipleKeys => driver::PasskeyOffer::MultipleKeys,
                KeyFailure::NoPin
                | KeyFailure::ReplugNeeded
                | KeyFailure::WrongPin
                | KeyFailure::TouchTimeout
                | KeyFailure::Busy
                | KeyFailure::Cancelled
                | KeyFailure::Other => return skipped(&format_args!("{failure:?}")),
            },
            Ok(KeyReply::Made { .. } | KeyReply::Assertion(_)) => {
                return skipped(&"unexpected reply");
            }
            Err(CallError::Shim(e)) => return Err(e),
            Err(CallError::Connect(e) | CallError::Helper(e)) => return skipped(&e),
        }))
    }

    /// Have the key sign a fresh challenge with `pin`, and check the answer
    /// against the record. Fails only when the shim is gone.
    fn check_passkey(
        &self,
        offline: &Offline,
        provider: &Provider,
        uid: u32,
        login: &str,
        pin: proto::Secret,
        conv: &mut Conversation<'_>,
    ) -> io::Result<driver::PasskeyCheck> {
        use driver::PasskeyCheck as Check;
        let warn = |what: &dyn fmt::Display| {
            log::warn(&format!("provider {}: passkey unlock: {what}", provider.id));
        };
        let days = provider.offline_max_days;
        // The policy and the limiter are asked again, before the PIN is tried:
        // either may have changed while the person typed.
        let status = self.offline_status(login);
        let now = SystemTime::now();
        let credential_id = match offline.auth().passkey_credential_id(uid, status, days, now) {
            Ok(id) => id,
            Err(refused) => return Ok(Check::Checked(PasskeyOutcome::Checked(refused))),
        };
        let mut challenge = [0; 32];
        if SystemRandom::new().fill(&mut challenge).is_err() {
            warn(&"no randomness");
            return Ok(Check::HelperFailed);
        }
        let request = Request::GetAssertion {
            pin,
            credential_id,
            challenge,
        };
        let reply = idfido::call(
            &self.idfido_socket,
            &request,
            idfido::TOUCH_WAIT,
            &mut || conv.idle(Duration::ZERO),
        );
        let check = |attempt| {
            // Looked up now: it may have changed while the key waited.
            let status = self.offline_status(login);
            let now = SystemTime::now();
            let outcome = offline
                .auth()
                .check_passkey(uid, attempt, status, days, now);
            match outcome {
                PasskeyOutcome::PossibleClone => warn(&"the key may have been cloned"),
                PasskeyOutcome::Checked(CheckOutcome::Unavailable) => warn(&"unavailable"),
                PasskeyOutcome::Checked(_) => {}
            }
            Check::Checked(outcome)
        };
        Ok(match reply {
            Ok(KeyReply::Assertion(a)) => check(PasskeyAttempt::Assertion {
                challenge: &challenge,
                assertion: tuna_auth_passkey::Assertion {
                    credential_id: &a.credential_id,
                    authenticator_data: &a.authenticator_data,
                    signature: &a.signature,
                },
            }),
            Ok(KeyReply::Failed(failure)) => match failure {
                KeyFailure::WrongPin => check(PasskeyAttempt::WrongPin),
                KeyFailure::PinFloor => Check::PinFloor,
                KeyFailure::Blocked => Check::Blocked,
                KeyFailure::NoKey | KeyFailure::MultipleKeys => Check::KeyGone,
                KeyFailure::Busy => Check::Busy,
                KeyFailure::TouchTimeout => Check::TouchTimeout,
                KeyFailure::ReplugNeeded => Check::ReplugNeeded,
                KeyFailure::NoPin | KeyFailure::Cancelled | KeyFailure::Other => {
                    warn(&format_args!("{failure:?}"));
                    Check::HelperFailed
                }
            },
            Ok(KeyReply::Probed { .. } | KeyReply::Made { .. }) => {
                warn(&"unexpected reply");
                Check::HelperFailed
            }
            Err(CallError::Shim(e)) => return Err(e),
            Err(CallError::Connect(e)) => {
                warn(&e);
                Check::NoHelper
            }
            Err(CallError::Helper(e)) => {
                warn(&e);
                Check::HelperFailed
            }
        })
    }

    /// After an online login: note it, and offer to set a local password if
    /// there is none, then, with `tpm`, a PIN if there is none, then, with
    /// `offline_passkey` at the greeter, a passkey if there is none. With
    /// `offline_reset` at the `greeter`, an enrolled password or PIN may be
    /// replaced. Nothing here fails the login, except a shim that is gone.
    fn enrol(
        &self,
        offline: &Offline,
        provider: &Provider,
        begin: &Begin,
        who: &Identity,
        greeter: bool,
        conv: &mut Conversation<'_>,
    ) -> io::Result<()> {
        let failed = |e: &dyn fmt::Display| {
            log::warn(&format!("provider {}: enrolment: {e}", provider.id));
        };
        let claims = &who.claims;
        let uid = match offline.remember(provider, &who.login, &claims.iss, &claims.sub) {
            Ok(uid) => uid,
            Err(e) => {
                failed(&e);
                return Ok(());
            }
        };
        let auth = offline.auth();
        let enrolled = auth
            .record_online(uid, SystemTime::now())
            .and_then(|()| auth.enrolled(uid));
        let enrolled = match enrolled {
            Ok(e) => e,
            Err(e) => {
                failed(&e);
                return Ok(());
            }
        };
        let reset = greeter && provider.offline_reset;
        let password = if enrolled.password {
            if reset {
                choose(conv, &NEW_PASSWORD, |password| {
                    auth.replace_password(uid, password)
                        .map_err(|e| failed(&e))
                        .is_ok()
                })?;
            }
            true
        } else {
            choose(conv, &PASSWORD, |password| {
                auth.enroll_password(uid, password)
                    .map_err(|e| failed(&e))
                    .is_ok()
            })?
        };
        // A PIN is only as safe as the TPM's limit on guessing it.
        if password && provider.hsm_type == Some(HsmType::Tpm) {
            if !enrolled.pin {
                choose(conv, &PIN, |pin| {
                    auth.enroll_pin(uid, pin).map_err(|e| failed(&e)).is_ok()
                })?;
            } else if reset {
                choose(conv, &NEW_PIN, |pin| {
                    auth.replace_pin(uid, pin).map_err(|e| failed(&e)).is_ok()
                })?;
            }
        }
        // Last, as Cancel or a replugged key ends the login from here on.
        if password
            && !enrolled.passkey
            && provider.offline_passkey
            && begin.service == SWITCHABLE_SERVICE
        {
            self.enrol_passkey(offline, provider, uid, conv)?;
        }
        Ok(())
    }

    /// Offer to enrol the connected security key, if it may be tried. Fails
    /// only when the shim is gone.
    fn enrol_passkey(
        &self,
        offline: &Offline,
        provider: &Provider,
        uid: u32,
        conv: &mut Conversation<'_>,
    ) -> io::Result<()> {
        let warn = |what: &dyn fmt::Display| {
            log::warn(&format!(
                "provider {}: passkey enrolment: {what}",
                provider.id
            ));
        };
        let call = |request: &Request, wait, conv: &mut Conversation<'_>| {
            idfido::call(&self.idfido_socket, request, wait, &mut || {
                conv.idle(Duration::ZERO)
            })
        };
        let probe = Request::Probe {
            credential_id: None,
        };
        let refused = match call(&probe, idfido::PROBE_WAIT, conv) {
            Ok(KeyReply::Probed { pin_retries }) => match pin_retries {
                0 => Err(KeyFailure::Blocked),
                n if n < MIN_PIN_RETRIES => Err(KeyFailure::PinFloor),
                n => Ok(n),
            },
            Ok(KeyReply::Failed(failure)) => Err(failure),
            Ok(KeyReply::Made { .. } | KeyReply::Assertion(_)) => {
                warn(&"unexpected reply to the probe");
                return Ok(());
            }
            Err(CallError::Shim(e)) => return Err(e),
            Err(CallError::Connect(e) | CallError::Helper(e)) => {
                warn(&e);
                return Ok(());
            }
        };
        let pin_attempts = match refused {
            Ok(n) => u32::from(n),
            Err(failure) => {
                warn(&format_args!("{failure:?}"));
                return match passkey_refusal(failure) {
                    Some(why) => conv.info(why),
                    None => Ok(()),
                };
            }
        };
        let json = build_request(&[Mechanism::Passkey {
            name: "Passkey".into(),
            init_instruction: "Insert your security key".into(),
            key_connected: true,
            pin_request: true,
            pin_attempts,
            pin_prompt: PASSKEY_ENROL_PROMPT.into(),
            touch_instruction: "Touch the security key".into(),
            kerberos: false,
            crypto_challenge: String::new(),
        }]);
        let reply = ask_json(conv, json)?;
        let answer = reply
            .as_ref()
            .and_then(|r| std::str::from_utf8(r.expose()).ok())
            .and_then(|r| parse_reply(r).ok())
            .filter(|r| r.status == "Ok")
            .and_then(|r| r.answer);
        let Some(Answer::Passkey { pin, .. }) = answer else {
            return conv.info(NO_PASSKEY);
        };
        if pin.expose().is_empty() {
            return Ok(());
        }
        let random = SystemRandom::new();
        let (mut challenge, mut user_handle) = ([0; 32], vec![0; 32]);
        if random.fill(&mut challenge).is_err() || random.fill(&mut user_handle).is_err() {
            warn(&"no randomness");
            return conv.info(NO_PASSKEY);
        }
        let request = Request::MakeCredential {
            pin,
            user_handle,
            challenge,
        };
        let message = match call(&request, idfido::TOUCH_WAIT, conv) {
            Ok(KeyReply::Made { authenticator_data }) => {
                let stored = tuna_auth_passkey::check_enrolment(&authenticator_data)
                    .map_err(|e| e.to_string())
                    .and_then(|credential| {
                        let auth = offline.auth();
                        auth.enroll_passkey(uid, &credential)
                            .map_err(|e| e.to_string())
                    });
                match stored {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        warn(&e);
                        NO_PASSKEY
                    }
                }
            }
            Ok(KeyReply::Failed(failure)) => {
                warn(&format_args!("{failure:?}"));
                passkey_refusal(failure).unwrap_or(NO_PASSKEY)
            }
            Ok(KeyReply::Probed { .. } | KeyReply::Assertion(_)) => {
                warn(&"unexpected reply");
                NO_PASSKEY
            }
            Err(CallError::Shim(e)) => return Err(e),
            Err(CallError::Connect(e) | CallError::Helper(e)) => {
                warn(&e);
                NO_PASSKEY
            }
        };
        conv.info(message)
    }

    /// The provider's rules, applied to a verified identity at every login.
    fn admit(
        &self,
        provider: &Provider,
        begin: &Begin,
        who: &Identity,
        enrol: Option<&Offline>,
        greeter: bool,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Verdict> {
        let owner = self.owner.as_deref();
        // A token for one person must not sign in another.
        if who.login.to_lowercase() != begin.user.to_lowercase()
            || !provider.allows(&who.login, &who.claims, owner)
        {
            return Ok(Verdict::PermDenied);
        }
        // Record nothing for a login that nobody waits for.
        conv.idle(Duration::ZERO)?;
        let admin = provider.is_admin(&who.login, &who.claims, owner);
        self.admissions.admitted(&who.login, admin);
        // Until the new session is recorded, or given up.
        let _hold = enrol
            .and(self.sessions.as_ref())
            .map(|sessions| sessions.hold(&who.login));
        if let Some(offline) = enrol {
            self.enrol(offline, provider, begin, who, greeter, conv)?;
            conv.idle(Duration::ZERO)?;
        }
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
        Ok(Verdict::Success)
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Advance widths of ' ' to '~' in Inter Regular, which GNOME's UI font,
    /// Adwaita Sans, is built on. In font units, 2816 to the em.
    #[rustfmt::skip]
    const ADVANCES: [u16; 95] = [
        792, 784, 1136, 1776, 1796, 2288, 1800, 624, 1020, 1020, 1408, 1856,
        788, 1296, 776, 1004, 1760, 1308, 1704, 1792, 1808, 1712, 1756, 1608,
        1736, 1756, 776, 788, 1856, 1856, 1856, 1428, 2636, 1904, 1832, 2048,
        2024, 1684, 1652, 2092, 2084, 744, 1528, 1836, 1584, 2504, 2120, 2144,
        1788, 2144, 1800, 1796, 1808, 2088, 1904, 2672, 1808, 1872, 1760, 1020,
        1004, 1020, 1320, 1272, 1400, 1588, 1748, 1572, 1748, 1640, 1016, 1716,
        1664, 668, 668, 1532, 668, 2448, 1648, 1680, 1716, 1716, 1048, 1472,
        1024, 1636, 1568, 2288, 1520, 1568, 1524, 1020, 920, 1020, 1856,
    ];

    fn width(text: &str) -> u32 {
        text.chars()
            .map(|c| match c {
                ' '..='~' => u32::from(ADVANCES[c as usize - ' ' as usize]),
                '…' => 2312,
                _ => panic!("no width for {c:?}"),
            })
            .sum()
    }

    /// gnome-shell 51 shows a prompt as the placeholder of its entry, and
    /// cuts off what is too wide. Its screenshots show "Set a local password
    /// of at …": that much fits, and one more letter did not.
    #[test]
    fn enrolment_prompts_fit_gnome_shells_entry() {
        let fits = width("Set a local password of at …");
        assert!(width("Set a local password of at l…") > fits);
        assert!(width("Type the new local passwo…") > fits);
        for choice in [PASSWORD, PIN, NEW_PASSWORD, NEW_PIN] {
            for text in [choice.ask, choice.refused, choice.again] {
                assert!(width(text) <= fits, "cut off: {text:?}");
            }
        }
    }
}
