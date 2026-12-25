//! Online OpenID Connect sign-in: the device grant (RFC 8628), shown as the
//! greeter's `eidp` mechanism, then validation of the ID token.
//!
//! A provider that cannot be reached or set up is `AuthInfoUnavail`, so the
//! PAM stack can fall through. Errors and logs carry no text from the
//! provider.

use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tuna_auth_conversation as driver;
use tuna_auth_deviceflow::parse_device_authorization;
use tuna_auth_idtoken::{Alg, Claims, Validation, split, validate_claims, validate_header};
use tuna_auth_proto::{Begin, Prompt, Reply, Verdict};
use tuna_auth_selection::{Context, UserKind};
use tuna_auth_session::device::{DeviceAuthorizationRequest, DeviceTokenRequest};
use tuna_auth_session::refresh::ClientAuth;
use zeroize::Zeroizing;

use crate::config::Provider;
use crate::discovery;
use crate::http::Response;
use crate::jwks;
use crate::log;
use crate::pam::{Backend, Conversation, Failure, Identity, Outcome, Tokens};
use crate::registration;
use crate::session::Sessions;

const SCOPE: &str = "openid email profile offline_access";
const ALGORITHMS: &[Alg] = &[Alg::Rs256, Alg::Es256, Alg::EdDsa];
const LEEWAY: Duration = Duration::from_secs(60);
/// Longest wait for the person's approval, counted from the prompt. Under the
/// shim's timeout for one frame.
pub const MAX_WAIT: Duration = Duration::from_secs(600);
/// How much sooner than the broker gives up the greeter's countdown ends, so
/// that an answer at its last moment can still be checked.
const COUNTDOWN_MARGIN: Duration = Duration::from_secs(30);
/// Fed to the poller when the provider could not be asked: it keeps polling,
/// less often (RFC 8628 §3.5).
const SLOW_DOWN: &[u8] = br#"{"error":"slow_down"}"#;

/// The OIDC [`Backend`].
#[derive(Debug)]
pub struct Oidc {
    sessions: Arc<Sessions>,
    max_wait: Duration,
}

/// What the token endpoint handed out.
struct Granted {
    id_token: Zeroizing<String>,
    tokens: Option<Box<Tokens>>,
}

/// Where to check the ID token, and against what.
struct Expected<'a> {
    issuer: &'a str,
    client_id: &'a str,
    jwks_uri: &'a str,
}

fn unavailable(provider: &Provider, why: &str) -> Failure {
    log::warn(&format!("provider {}: sign-in: {why}", provider.id));
    Failure::AuthInfoUnavail
}

/// [`unavailable`], told apart when there was no connection to the provider.
fn setback(provider: &Provider, why: &str, unreachable: bool) -> Outcome {
    let failure = unavailable(provider, why);
    if unreachable {
        Outcome::Unreachable
    } else {
        Outcome::Failed(failure)
    }
}

/// No connection, as opposed to any answer of the provider's.
fn is_unreachable(e: &registration::Error) -> bool {
    use registration::Error as E;
    match e {
        E::Http(e) | E::Discovery(discovery::Error::Http(e)) => e.is_unreachable(),
        _ => false,
    }
}

fn rejected(provider: &Provider, why: &str) -> Failure {
    log::warn(&format!("provider {}: sign-in: {why}", provider.id));
    Failure::AuthErr
}

/// A final verdict of the driver that is not a success.
fn failure(verdict: Verdict) -> Failure {
    match verdict {
        Verdict::PermDenied => Failure::PermDenied,
        Verdict::MaxTries => Failure::MaxTries,
        Verdict::AuthInfoUnavail => Failure::AuthInfoUnavail,
        _ => Failure::AuthErr,
    }
}

impl Oidc {
    pub fn new(sessions: Arc<Sessions>) -> Self {
        Oidc {
            sessions,
            max_wait: MAX_WAIT,
        }
    }

    /// Give up on the person's approval after `max_wait` instead of
    /// [`MAX_WAIT`].
    pub fn with_max_wait(mut self, max_wait: Duration) -> Self {
        self.max_wait = max_wait;
        self
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        authorization: Option<Zeroizing<String>>,
    ) -> Result<Response, crate::http::Error> {
        let authorization = authorization.as_ref().map(|a| a.as_str());
        self.sessions.http().post_form(url, body, authorization)
    }

    /// `Ok(Err(_))` is the [`Outcome`] of a sign-in that verified nobody;
    /// `Err(_)` is a broken PAM connection.
    fn sign_in(
        &self,
        provider: &Provider,
        begin: &Begin,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Result<Identity, Outcome>> {
        // Web login can only be shown with the extension.
        if !conv.json {
            return Ok(Err(Outcome::Failed(Failure::AuthInfoUnavail)));
        }
        let setup = match self.sessions.registrar().setup(provider) {
            Ok(s) => s,
            Err(e) => return Ok(Err(setback(provider, &e.to_string(), is_unreachable(&e)))),
        };
        let metadata = &setup.metadata;
        // Without keys, no token could be trusted: do not ask for one.
        let Some(jwks_uri) = &metadata.jwks_uri else {
            let failure = unavailable(provider, "provider has no jwks_uri");
            return Ok(Err(Outcome::Failed(failure)));
        };
        let client = match self.sessions.client_auth(&setup.client) {
            Ok(c) => c,
            Err(s) => return Ok(Err(Outcome::Failed(unavailable(provider, s.what)))),
        };
        let (ClientAuth::Public { client_id } | ClientAuth::Basic { client_id, .. }) = &client;

        let request = DeviceAuthorizationRequest {
            scope: SCOPE.into(),
            client: client.clone(),
        };
        let response = match self.post(
            &metadata.device_authorization_endpoint,
            &request.form_body(),
            request.authorization_header(),
        ) {
            Ok(r) if r.status == 200 => r,
            Ok(_) => {
                let failure = unavailable(provider, "device authorization refused");
                return Ok(Err(Outcome::Failed(failure)));
            }
            Err(e) => return Ok(Err(setback(provider, &e.to_string(), e.is_unreachable()))),
        };
        let device = match parse_device_authorization(&response.body) {
            Ok(d) => d,
            Err(e) => {
                let failure = unavailable(provider, &e.to_string());
                return Ok(Err(Outcome::Failed(failure)));
            }
        };

        let poll = DeviceTokenRequest {
            device_code: Zeroizing::new(device.device_code().to_owned()),
            client: client.clone(),
        };
        let granted = match self.approval(
            provider,
            begin,
            conv,
            device,
            &metadata.token_endpoint,
            poll,
        )? {
            Ok(g) => g,
            Err(f) => return Ok(Err(Outcome::Failed(f))),
        };
        let expected = Expected {
            issuer: &metadata.issuer,
            client_id,
            jwks_uri,
        };
        let claims = match self.validate(provider, &granted.id_token, &expected) {
            Ok(c) => c,
            Err(f) => return Ok(Err(Outcome::Failed(f))),
        };
        // The login name is the verified address, never a name that the
        // person may choose at the provider.
        let Some(login) = claims.email.clone().filter(|_| claims.email_verified) else {
            log::warn(&format!(
                "provider {}: sign-in: no verified email",
                provider.id
            ));
            return Ok(Err(Outcome::Failed(Failure::PermDenied)));
        };
        Ok(Ok(Identity {
            login,
            claims,
            tokens: granted.tokens,
        }))
    }

    /// Show the code, then poll until the person has decided.
    fn approval(
        &self,
        provider: &Provider,
        begin: &Begin,
        conv: &mut Conversation<'_>,
        mut device: tuna_auth_deviceflow::DeviceAuthorization,
        token_endpoint: &str,
        poll: DeviceTokenRequest,
    ) -> io::Result<Result<Granted, Failure>> {
        let countdown = self.max_wait.saturating_sub(COUNTDOWN_MARGIN);
        device.cap_countdown(u32::try_from(countdown.as_secs()).unwrap_or(u32::MAX));
        let mut driver = driver::Conversation::new(driver::Config {
            service: begin.service.clone(),
            // Also at a lock screen with no local password enrolled, which
            // would otherwise have nothing to offer.
            context: Context::Greeter,
            user_kind: UserKind::Idp,
            password: false,
            pin: false,
            passkey: None,
            device: Some(device),
        });
        let driver::Outcome::Prompt(json) = driver.start(SystemTime::now()) else {
            return Ok(Err(Failure::AuthInfoUnavail));
        };
        let deadline = Instant::now() + self.max_wait;
        let reply = conv.ask(Prompt::CustomJson {
            protocol: "auth-mechanisms".into(),
            version: 1,
            json,
        })?;
        let Reply::Json(reply) = reply else {
            return Ok(Err(Failure::AuthErr));
        };
        let Ok(reply) = std::str::from_utf8(reply.expose()) else {
            return Ok(Err(Failure::AuthErr));
        };
        let mut outcome = driver.on_reply(reply);
        // Whether the last answer was a 200, the only one with tokens.
        let mut ok = false;
        loop {
            match outcome {
                driver::Outcome::Pending(at) => {
                    let wait = at.duration_since(SystemTime::now()).unwrap_or_default();
                    if wait >= deadline.saturating_duration_since(Instant::now()) {
                        return Ok(Err(rejected(provider, "not approved in time")));
                    }
                    conv.idle(wait)?;
                }
                driver::Outcome::NeedsIdTokenValidation {
                    access_token: _,
                    id_token,
                    refresh_token,
                    expires_in,
                } => {
                    let Some(id_token) = id_token.filter(|_| ok) else {
                        return Ok(Err(rejected(provider, "no ID token")));
                    };
                    let expires_at = expires_in
                        .and_then(|s| SystemTime::now().checked_add(Duration::from_secs(s)));
                    let tokens = refresh_token.map(|refresh_token| {
                        Box::new(Tokens {
                            refresh_token,
                            expires_at,
                        })
                    });
                    return Ok(Ok(Granted { id_token, tokens }));
                }
                other => {
                    let verdict = other.verdict().unwrap_or(Verdict::AuthErr);
                    log::warn(&format!("provider {}: sign-in: {verdict:?}", provider.id));
                    return Ok(Err(failure(verdict)));
                }
            }
            let response = self.post(
                token_endpoint,
                &poll.form_body(),
                poll.authorization_header(),
            );
            ok = matches!(&response, Ok(r) if r.status == 200);
            let body = match &response {
                Ok(r) if r.status != 429 && r.status < 500 => r.body.as_slice(),
                _ => SLOW_DOWN,
            };
            outcome = driver.on_token_response(SystemTime::now(), body);
        }
    }

    /// The claims of `id_token`, once its signature has verified. The keys
    /// are fetched anew each time, so that a rotation is picked up.
    fn validate(
        &self,
        provider: &Provider,
        id_token: &str,
        expected: &Expected<'_>,
    ) -> Result<Claims, Failure> {
        let invalid = |e: &dyn std::fmt::Display| rejected(provider, &e.to_string());
        let parts = split(id_token).map_err(|e| invalid(&e))?;
        let header = validate_header(&parts.header, ALGORITHMS).map_err(|e| invalid(&e))?;
        let keys = match self.sessions.http().get(expected.jwks_uri, None) {
            Ok(r) if r.status == 200 => r.body,
            Ok(_) => return Err(unavailable(provider, "cannot fetch the keys")),
            Err(e) => return Err(unavailable(provider, &e.to_string())),
        };
        jwks::verify(&keys, &header, &parts).map_err(|e| invalid(&e))?;
        let validation = Validation {
            issuer: expected.issuer,
            client_id: expected.client_id,
            algorithms: ALGORITHMS,
            nonce: None,
            now: SystemTime::now(),
            leeway: LEEWAY,
        };
        validate_claims(&parts.payload, &validation).map_err(|e| invalid(&e))
    }
}

impl Backend for Oidc {
    fn authenticate(
        &self,
        provider: &Provider,
        begin: &Begin,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Outcome> {
        Ok(match self.sign_in(provider, begin, conv)? {
            Ok(who) => Outcome::Verified(who),
            Err(outcome) => outcome,
        })
    }
}
