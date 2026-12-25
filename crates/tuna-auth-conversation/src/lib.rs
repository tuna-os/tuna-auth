//! One I/O-free login/unlock conversation, for the future `tuna-idbroker`.
//!
//! [`Conversation`] joins `tuna-auth-selection` (what to offer, the
//! `authSelection` JSON), `tuna-auth-deviceflow` (the `eidp` poller),
//! `tuna-auth-offline` (the outcome of an offline check). It does no I/O: no
//! sockets, no files, no HTTP, no PAM FFI, no clock (the caller passes `now`),
//! no TPM. The password or PIN in a reply is handed to the caller, never kept
//! or printed. Passkey assertions are not verified here (see
//! `docs/passkeys.md`); passkey is never offered.
//!
//! Flow:
//! 1. [`Conversation::start`] returns [`Outcome::Prompt`] (the JSON for
//!    `GDM_CUSTOM_JSON`) or [`Outcome::Fallthrough`] when nothing may be
//!    offered, so the PAM stack falls through to `pam_unix`.
//! 2. [`Conversation::on_reply`] takes the `authSelection` reply. It names the
//!    chosen mechanism and carries what the user typed, so the result is
//!    [`Outcome::CheckSecret`] (password/PIN) or [`Outcome::Pending`] (eidp).
//! 3. [`Conversation::on_secret`] has the secret checked by the caller's
//!    callback and maps the result to a verdict. The broker implements the
//!    callback with `tuna_auth_offline::OfflineAuth::check`, which applies the
//!    offline policy, the lockout and the sealer to the stored record.
//!    [`Conversation::on_token_response`] feeds token-endpoint bodies.
//!
//! A token is never `Success`: it comes back as
//! [`Outcome::NeedsIdTokenValidation`] and the broker validates it.
//! Anything unexpected is `AuthErr`, never `Success`.

use std::fmt;
use std::time::SystemTime;

use tuna_auth_deviceflow::{DeviceAuthorization, PollOutcome, Poller};
use tuna_auth_offline::{CheckOutcome, Factor};
use tuna_auth_proto::{Secret, Verdict};
use tuna_auth_selection::{
    Answer, Context, Mechanism, Role, UserKind, build_request, offer_for_service, parse_reply,
};
use zeroize::Zeroizing;

/// Whether a typed secret has the shape of a PIN: 6 or 7 ASCII digits. The
/// local password is longer, so the shape says which of the two was typed.
pub fn is_pin(secret: &[u8]) -> bool {
    matches!(secret.len(), 6..=7) && secret.iter().all(u8::is_ascii_digit)
}

/// Everything a conversation is built from.
#[derive(Debug)]
pub struct Config {
    /// PAM service name.
    pub service: String,
    /// Greeter or unlock. Passed by the caller, never sniffed.
    pub context: Context,
    /// Local or IdP user.
    pub user_kind: UserKind,
    /// Whether an offline password is enrolled (`OfflineAuth::enrolled`).
    pub password: bool,
    /// Whether an offline PIN is enrolled and usable, which needs a TPM
    /// (`OfflineAuth::enrolled`).
    pub pin: bool,
    /// Device authorization for online login.
    pub device: Option<DeviceAuthorization>,
}

/// What the broker does next.
#[derive(Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Send this `authSelection` JSON as the `GDM_CUSTOM_JSON` prompt.
    Prompt(String),
    /// Nothing may be offered; answer `AuthInfoUnavail` so the stack falls
    /// through.
    Fallthrough,
    /// The password or PIN the user typed. Have it checked through
    /// `on_secret`; do not prompt again.
    CheckSecret(Secret),
    /// Online flow running; poll the token endpoint at this time.
    Pending(SystemTime),
    /// The user approved. Tokens are unvalidated; the broker must validate
    /// the ID token before it answers `Success`.
    NeedsIdTokenValidation {
        /// Raw access token.
        access_token: Zeroizing<String>,
        /// Raw ID token, if sent.
        id_token: Option<Zeroizing<String>>,
        /// Raw refresh token, if sent.
        refresh_token: Option<Zeroizing<String>>,
        /// Lifetime of the access token in seconds, if sent.
        expires_in: Option<u64>,
    },
    /// Final answer for PAM.
    Done(Verdict),
}

impl Outcome {
    /// The verdict this outcome maps to, if it is final. Tokens are not.
    pub fn verdict(&self) -> Option<Verdict> {
        match self {
            Outcome::Fallthrough => Some(Verdict::AuthInfoUnavail),
            Outcome::Done(v) => Some(*v),
            _ => None,
        }
    }
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Prompt(p) => f.debug_tuple("Prompt").field(p).finish(),
            Outcome::Fallthrough => f.write_str("Fallthrough"),
            Outcome::CheckSecret(_) => f.write_str("CheckSecret(<redacted>)"),
            Outcome::Pending(t) => f.debug_tuple("Pending").field(t).finish(),
            Outcome::NeedsIdTokenValidation { .. } => {
                f.write_str("NeedsIdTokenValidation(<redacted>)")
            }
            Outcome::Done(v) => f.debug_tuple("Done").field(v).finish(),
        }
    }
}

#[derive(Debug)]
enum State {
    New,
    Offered(Vec<Role>),
    /// With the factor to check the secret as, if any is enrolled.
    AwaitCheck(Option<Factor>),
    Polling,
    Finished,
}

/// The state machine.
#[derive(Debug)]
pub struct Conversation {
    cfg: Config,
    state: State,
    poller: Option<Poller>,
}

const FAIL: Outcome = Outcome::Done(Verdict::AuthErr);

impl Conversation {
    /// New conversation; call [`start`](Self::start) first.
    pub fn new(cfg: Config) -> Self {
        Conversation {
            cfg,
            state: State::New,
            poller: None,
        }
    }

    fn finish(&mut self, o: Outcome) -> Outcome {
        self.state = State::Finished;
        o
    }

    /// Choose the mechanisms and build the request. `now` starts the device
    /// code's lifetime.
    pub fn start(&mut self, now: SystemTime) -> Outcome {
        if !matches!(self.state, State::New) {
            return self.finish(FAIL);
        }
        let mut mechs = Vec::new();
        if let Some(d) = &self.cfg.device {
            mechs.push(d.eidp_mechanism(
                "Web Login",
                "Log In",
                "Log in online with another device",
            ));
        }
        if self.cfg.password || self.cfg.pin {
            let name = if self.cfg.pin {
                "PIN or password"
            } else {
                "Password"
            };
            mechs.push(Mechanism::Password {
                name: name.into(),
                prompt: name.into(),
            });
        }
        let mechs = offer_for_service(
            &self.cfg.service,
            self.cfg.user_kind,
            self.cfg.context,
            mechs,
        );
        if mechs.is_empty() {
            return self.finish(Outcome::Fallthrough);
        }
        if let (Some(d), true) = (
            &self.cfg.device,
            mechs.iter().any(|m| m.role() == Role::Eidp),
        ) {
            self.poller = Some(Poller::new(d, now));
        }
        let json = build_request(&mechs);
        self.state = State::Offered(mechs.iter().map(Mechanism::role).collect());
        Outcome::Prompt(json)
    }

    /// Handle the `authSelection` reply. An unparsable reply, a status other
    /// than `Ok`, or a mechanism that was not offered is `AuthErr`.
    pub fn on_reply(&mut self, reply_json: &str) -> Outcome {
        let State::Offered(offered) = &self.state else {
            return self.finish(FAIL);
        };
        let Ok(reply) = parse_reply(reply_json) else {
            return self.finish(FAIL);
        };
        let Some(answer) = reply.answer else {
            return self.finish(FAIL);
        };
        if reply.status != "Ok" || !offered.contains(&answer.role()) {
            return self.finish(FAIL);
        }
        match (answer, &self.poller) {
            (Answer::Password(secret), _) => {
                let factor = self.factor(secret.expose());
                self.state = State::AwaitCheck(factor);
                Outcome::CheckSecret(secret)
            }
            (Answer::Eidp, Some(p)) => {
                let at = p.next_poll_at();
                self.state = State::Polling;
                Outcome::Pending(at)
            }
            _ => self.finish(FAIL),
        }
    }

    /// The factor to check `secret` as. With both enrolled its shape decides
    /// ([`is_pin`]); with one, it is that one.
    fn factor(&self, secret: &[u8]) -> Option<Factor> {
        if self.cfg.pin && (!self.cfg.password || is_pin(secret)) {
            Some(Factor::Pin)
        } else {
            self.cfg.password.then_some(Factor::Password)
        }
    }

    /// Have the typed password or PIN checked. `check` gets the factor to
    /// check: with both enrolled, the PIN for a secret shaped like one
    /// ([`is_pin`]) and the password for any other. The broker
    /// implements it with `OfflineAuth::check`, given the secret from
    /// [`Outcome::CheckSecret`] and the clock.
    ///
    /// `check` is called at most once, and not at all unless a secret was
    /// received. A failed secret is never retried as the other factor: that
    /// would spend the TPM's lockout attempts, or count one guess twice.
    pub fn on_secret(&mut self, check: impl FnOnce(Factor) -> CheckOutcome) -> Outcome {
        let State::AwaitCheck(Some(factor)) = self.state else {
            return self.finish(FAIL);
        };
        // No wildcard: a new outcome must be given a verdict here.
        let verdict = match check(factor) {
            CheckOutcome::Success => Verdict::Success,
            CheckOutcome::WrongSecret | CheckOutcome::Wait(_) => Verdict::AuthErr,
            CheckOutcome::Locked(_) => Verdict::MaxTries,
            CheckOutcome::Denied | CheckOutcome::DeniedAndInvalidated => Verdict::PermDenied,
            CheckOutcome::UseOnline | CheckOutcome::NotEnrolled | CheckOutcome::Unavailable => {
                Verdict::AuthErr
            }
        };
        self.finish(Outcome::Done(verdict))
    }

    /// When to poll the token endpoint next, while an online flow runs.
    pub fn next_poll_at(&self) -> Option<SystemTime> {
        match (&self.state, &self.poller) {
            (State::Polling, Some(p)) => Some(p.next_poll_at()),
            _ => None,
        }
    }

    /// Feed a token-endpoint body received at `now`.
    pub fn on_token_response(&mut self, now: SystemTime, body: &[u8]) -> Outcome {
        let (State::Polling, Some(p)) = (&self.state, self.poller.as_mut()) else {
            return self.finish(FAIL);
        };
        match p.on_token_response(now, body) {
            PollOutcome::Pending => Outcome::Pending(p.next_poll_at()),
            PollOutcome::TooEarly => Outcome::Pending(p.next_poll_at()),
            PollOutcome::Token {
                access_token,
                id_token,
                refresh_token,
                expires_in,
            } => self.finish(Outcome::NeedsIdTokenValidation {
                access_token,
                id_token,
                refresh_token,
                expires_in,
            }),
            PollOutcome::Denied => self.finish(Outcome::Done(Verdict::PermDenied)),
            PollOutcome::Expired => self.finish(Outcome::Done(Verdict::AuthErr)),
            _ => self.finish(FAIL),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
