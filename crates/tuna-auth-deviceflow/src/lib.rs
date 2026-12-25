//! Pure RFC 8628 device-flow parser and polling state machine.
//!
//! No I/O and no clock reads: the caller passes `now`. Token strings are
//! returned unvalidated; ID-token validation is a later broker slice.

use std::fmt;
use std::time::{Duration, SystemTime};

use serde_json::Value;
use tuna_auth_selection::Mechanism;
use zeroize::{Zeroize, Zeroizing};

/// Largest accepted JSON body.
pub const MAX_BODY_LEN: usize = 16 * 1024;
/// Default polling interval (RFC 8628 §3.2).
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
/// Added to the interval on each `slow_down` (RFC 8628 §3.5).
pub const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);
const MIN_INTERVAL: Duration = Duration::from_secs(1);
const MAX_INTERVAL: Duration = Duration::from_secs(3600);

/// Why a device authorization response was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Body larger than [`MAX_BODY_LEN`].
    TooLarge,
    /// Not a JSON object.
    Malformed,
    /// A required field is missing, empty or of the wrong type.
    BadField(&'static str),
    /// `verification_uri` is not an `https://` URI.
    NotHttps,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge => f.write_str("response too large"),
            Error::Malformed => f.write_str("response is not a JSON object"),
            Error::BadField(n) => write!(f, "missing or invalid field `{n}`"),
            Error::NotHttps => f.write_str("verification_uri is not https"),
        }
    }
}

impl std::error::Error for Error {}

/// A parsed RFC 8628 §3.2 device authorization response.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceAuthorization {
    device_code: Zeroizing<String>,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: Option<String>,
    expires_in: u32,
    interval: Duration,
    /// The longest lifetime to show for the code.
    countdown_cap: Option<u32>,
}

impl fmt::Debug for DeviceAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorization")
            .field("device_code", &"<redacted>")
            .field("user_code", &self.user_code)
            .field("verification_uri", &self.verification_uri)
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl DeviceAuthorization {
    /// The device code, for the token endpoint. Never show it to the user.
    pub fn device_code(&self) -> &str {
        &self.device_code
    }

    /// Seconds the device code lives.
    pub fn expires_in(&self) -> u32 {
        self.expires_in
    }

    /// Initial polling interval.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// The `eidp` mechanism for the greeter. `init_prompt` labels the button
    /// that opens the login dialog, `link_prompt` is its message. `uri` is the complete
    /// verification URI when the provider sent one.
    pub fn eidp_mechanism(&self, name: &str, init_prompt: &str, link_prompt: &str) -> Mechanism {
        Mechanism::Eidp {
            name: name.to_owned(),
            init_prompt: init_prompt.to_owned(),
            link_prompt: link_prompt.to_owned(),
            uri: self
                .verification_uri_complete
                .clone()
                .unwrap_or_else(|| self.verification_uri.clone()),
            code: self.user_code.clone(),
            timeout: self
                .countdown_cap
                .map_or(self.expires_in, |cap| cap.min(self.expires_in)),
        }
    }

    /// Show no more than `secs` of the code's lifetime, for a caller that
    /// stops waiting before the code expires. Polling is not affected.
    pub fn cap_countdown(&mut self, secs: u32) {
        self.countdown_cap = Some(secs);
    }
}

/// A parsed reply whose strings are wiped on drop: it holds the device code
/// or the tokens.
struct Wiped(Value);

impl Wiped {
    /// Zeroes every string value in the reply.
    fn wipe(&mut self) {
        fn walk(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(walk),
                Value::Object(o) => o.values_mut().for_each(walk),
                _ => {}
            }
        }
        walk(&mut self.0);
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        self.wipe();
    }
}

fn parse_object(body: &[u8]) -> Result<Wiped, Error> {
    if body.len() > MAX_BODY_LEN {
        return Err(Error::TooLarge);
    }
    // Wrapped before the type check, so that a rejected reply is wiped too.
    let reply = Wiped(serde_json::from_slice(body).map_err(|_| Error::Malformed)?);
    if !reply.0.is_object() {
        return Err(Error::Malformed);
    }
    Ok(reply)
}

fn req_str(m: &Value, k: &'static str) -> Result<String, Error> {
    match m.get(k) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(Error::BadField(k)),
    }
}

fn is_https(u: &str) -> bool {
    u.len() > "https://".len()
        && u.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

/// Parse an RFC 8628 §3.2 response. Never panics.
pub fn parse_device_authorization(body: &[u8]) -> Result<DeviceAuthorization, Error> {
    let mut reply = parse_object(body)?;
    // Moved out of the tree, not cloned, so that there is one copy to wipe.
    let device_code = match reply.0.get_mut("device_code") {
        Some(Value::String(s)) if !s.is_empty() => Zeroizing::new(std::mem::take(s)),
        _ => return Err(Error::BadField("device_code")),
    };
    let m = &reply.0;
    let user_code = req_str(m, "user_code")?;
    let verification_uri = req_str(m, "verification_uri")?;
    let expires_in = match m.get("expires_in").and_then(Value::as_u64) {
        Some(n) if n > 0 => u32::try_from(n).map_err(|_| Error::BadField("expires_in"))?,
        _ => return Err(Error::BadField("expires_in")),
    };
    if !is_https(&verification_uri) {
        return Err(Error::NotHttps);
    }
    let verification_uri_complete = match m.get("verification_uri_complete") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if is_https(s) => Some(s.clone()),
        Some(Value::String(_)) => return Err(Error::NotHttps),
        Some(_) => return Err(Error::BadField("verification_uri_complete")),
    };
    let interval = match m.get("interval") {
        None | Some(Value::Null) => DEFAULT_INTERVAL,
        Some(v) => match v.as_u64() {
            Some(n) => Duration::from_secs(n).clamp(MIN_INTERVAL, MAX_INTERVAL),
            None => return Err(Error::BadField("interval")),
        },
    };
    Ok(DeviceAuthorization {
        device_code,
        user_code,
        verification_uri,
        verification_uri_complete,
        expires_in,
        interval,
        countdown_cap: None,
    })
}

/// Result of feeding a token-endpoint reply to the [`Poller`].
#[derive(Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Keep polling at [`Poller::next_poll_at`].
    Pending,
    /// The user approved. Tokens are unvalidated.
    Token {
        /// Raw access token.
        access_token: Zeroizing<String>,
        /// Raw ID token, if sent.
        id_token: Option<Zeroizing<String>>,
        /// Raw refresh token, if sent.
        refresh_token: Option<Zeroizing<String>>,
        /// Lifetime of the access token in seconds, if sent.
        expires_in: Option<u64>,
    },
    /// The user denied the request.
    Denied,
    /// The device code expired.
    Expired,
    /// Any other error; carries the OAuth error code (or a local reason).
    Failed(String),
    /// Polled before `next_poll_at`; the reply was ignored.
    TooEarly,
    /// The poller already reached a terminal outcome.
    Finished,
}

impl fmt::Debug for PollOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PollOutcome::Pending => f.write_str("Pending"),
            PollOutcome::Token { .. } => f.write_str("Token(<redacted>)"),
            PollOutcome::Denied => f.write_str("Denied"),
            PollOutcome::Expired => f.write_str("Expired"),
            PollOutcome::Failed(e) => f.debug_tuple("Failed").field(e).finish(),
            PollOutcome::TooEarly => f.write_str("TooEarly"),
            PollOutcome::Finished => f.write_str("Finished"),
        }
    }
}

/// Polling state machine for the token endpoint.
#[derive(Debug, Clone)]
pub struct Poller {
    deadline: SystemTime,
    interval: Duration,
    next_poll: SystemTime,
    done: bool,
}

impl Poller {
    /// Start polling at `start`; the first poll is one interval later.
    pub fn new(auth: &DeviceAuthorization, start: SystemTime) -> Self {
        let deadline = start
            .checked_add(Duration::from_secs(auth.expires_in.into()))
            .unwrap_or(start);
        let next_poll = start.checked_add(auth.interval).unwrap_or(deadline);
        Poller {
            deadline,
            interval: auth.interval,
            next_poll,
            done: false,
        }
    }

    /// Earliest time of the next poll.
    pub fn next_poll_at(&self) -> SystemTime {
        self.next_poll
    }

    /// Current polling interval, including `slow_down` increases.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// Feed the token-endpoint reply received at `now`. Never panics.
    pub fn on_token_response(&mut self, now: SystemTime, body: &[u8]) -> PollOutcome {
        if self.done {
            return PollOutcome::Finished;
        }
        if now >= self.deadline {
            self.done = true;
            return PollOutcome::Expired;
        }
        if now < self.next_poll {
            return PollOutcome::TooEarly;
        }
        let out = self.classify(body);
        match out {
            PollOutcome::Pending => {
                self.next_poll = now.checked_add(self.interval).unwrap_or(self.deadline);
            }
            _ => self.done = true,
        }
        out
    }

    fn classify(&mut self, body: &[u8]) -> PollOutcome {
        let mut reply = match parse_object(body) {
            Ok(reply) => reply,
            Err(e) => return PollOutcome::Failed(e.to_string()),
        };
        let m = &mut reply.0;
        if let Some(err) = m.get("error") {
            return match err.as_str() {
                Some("authorization_pending") => PollOutcome::Pending,
                Some("slow_down") => {
                    self.interval = self
                        .interval
                        .saturating_add(SLOW_DOWN_STEP)
                        .min(MAX_INTERVAL);
                    PollOutcome::Pending
                }
                Some("access_denied") => PollOutcome::Denied,
                Some("expired_token") => PollOutcome::Expired,
                Some(other) => PollOutcome::Failed(other.chars().take(64).collect()),
                None => PollOutcome::Failed("invalid error field".into()),
            };
        }
        let expires_in = m.get("expires_in").and_then(Value::as_u64);
        let mut take = |k| match m.get_mut(k) {
            Some(Value::String(s)) if !s.is_empty() => Some(Zeroizing::new(std::mem::take(s))),
            _ => None,
        };
        match take("access_token") {
            Some(access_token) => PollOutcome::Token {
                access_token,
                id_token: take("id_token"),
                refresh_token: take("refresh_token"),
                expires_in,
            },
            None => PollOutcome::Failed("missing access_token".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use tuna_auth_selection::build_request;

    const GOOD: &str = r#"{"device_code":"dc","user_code":"1234-5678","verification_uri":"https://idp.example.com/device","expires_in":300}"#;

    fn t(s: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + s)
    }

    fn poller(_extra: &str) -> Poller {
        Poller::new(&parse_device_authorization(GOOD.as_bytes()).unwrap(), t(0))
    }

    #[test]
    fn parses_defaults() {
        let a = parse_device_authorization(GOOD.as_bytes()).unwrap();
        assert_eq!(a.interval(), DEFAULT_INTERVAL);
        assert_eq!(a.expires_in(), 300);
        assert_eq!(a.device_code(), "dc");
        assert!(!format!("{a:?}").contains("dc\""));
    }

    #[test]
    fn rejects_bad_input() {
        let big = vec![b' '; MAX_BODY_LEN + 1];
        assert_eq!(parse_device_authorization(&big), Err(Error::TooLarge));
        for b in ["", "[]", "{", "null", "\u{0}"] {
            assert_eq!(
                parse_device_authorization(b.as_bytes()),
                Err(Error::Malformed)
            );
        }
        for f in ["device_code", "user_code", "verification_uri"] {
            let missing = GOOD.replace(&format!("\"{f}\""), "\"x\"");
            assert_eq!(
                parse_device_authorization(missing.as_bytes()),
                Err(Error::BadField(f))
            );
        }
        let empty = GOOD.replace("\"dc\"", "\"\"");
        assert_eq!(
            parse_device_authorization(empty.as_bytes()),
            Err(Error::BadField("device_code"))
        );
        for e in ["0", "\"5\"", "-1", "99999999999"] {
            let b = GOOD.replace("300", e);
            assert_eq!(
                parse_device_authorization(b.as_bytes()),
                Err(Error::BadField("expires_in"))
            );
        }
        for u in ["http://idp.example.com/d", "https://", "javascript:x", "é"] {
            let b = GOOD.replace("https://idp.example.com/device", u);
            assert_eq!(
                parse_device_authorization(b.as_bytes()),
                Err(Error::NotHttps)
            );
        }
        let b = GOOD.replace('}', r#","verification_uri_complete":"http://x/y"}"#);
        assert_eq!(
            parse_device_authorization(b.as_bytes()),
            Err(Error::NotHttps)
        );
    }

    #[test]
    fn eidp_matches_golden() {
        let a = parse_device_authorization(GOOD.as_bytes()).unwrap();
        let mechs = [
            a.eidp_mechanism("Web Login", "Log In", "Log in online with another device"),
            Mechanism::Password {
                name: "Password".into(),
                prompt: "Password".into(),
            },
        ];
        let golden = include_str!("../../pam_tuna/tests/fixtures/authselection/eidp.json");
        assert_eq!(build_request(&mechs), golden.trim_end());
    }

    #[test]
    fn the_countdown_can_be_shortened_but_not_lengthened() {
        for (cap, shown) in [(200, 200), (900, 300)] {
            let mut a = parse_device_authorization(GOOD.as_bytes()).unwrap();
            a.cap_countdown(cap);
            match a.eidp_mechanism("n", "i", "l") {
                Mechanism::Eidp { timeout, .. } => assert_eq!(timeout, shown),
                _ => panic!("not eidp"),
            }
        }
    }

    #[test]
    fn complete_uri_preferred() {
        let b = GOOD.replace(
            '}',
            r#","verification_uri_complete":"https://idp.example.com/device?c=1"}"#,
        );
        let a = parse_device_authorization(b.as_bytes()).unwrap();
        match a.eidp_mechanism("n", "i", "l") {
            Mechanism::Eidp { uri, .. } => assert_eq!(uri, "https://idp.example.com/device?c=1"),
            _ => panic!("not eidp"),
        }
    }

    #[test]
    fn early_poll_refused_then_pending_keeps_interval() {
        let mut p = poller("");
        assert_eq!(p.next_poll_at(), t(5));
        assert_eq!(p.on_token_response(t(4), b"{}"), PollOutcome::TooEarly);
        let pend = br#"{"error":"authorization_pending"}"#;
        assert_eq!(p.on_token_response(t(5), pend), PollOutcome::Pending);
        assert_eq!(p.next_poll_at(), t(10));
        assert_eq!(p.interval(), DEFAULT_INTERVAL);
    }

    #[test]
    fn slow_down_stacks() {
        let mut p = poller("");
        let sd = br#"{"error":"slow_down"}"#;
        assert_eq!(p.on_token_response(t(5), sd), PollOutcome::Pending);
        assert_eq!(p.next_poll_at(), t(15));
        assert_eq!(p.on_token_response(t(15), sd), PollOutcome::Pending);
        assert_eq!(p.next_poll_at(), t(30));
        let pend = br#"{"error":"authorization_pending"}"#;
        assert_eq!(p.on_token_response(t(30), pend), PollOutcome::Pending);
        assert_eq!(p.next_poll_at(), t(45));
    }

    #[test]
    fn expiry_boundary() {
        let mut p = poller("");
        let pend = br#"{"error":"authorization_pending"}"#;
        assert_eq!(p.on_token_response(t(299), pend), PollOutcome::Pending);
        let mut q = poller("");
        assert_eq!(q.on_token_response(t(300), pend), PollOutcome::Expired);
        assert_eq!(q.on_token_response(t(301), pend), PollOutcome::Finished);
        let mut r = poller("");
        assert_eq!(r.on_token_response(t(9999), pend), PollOutcome::Expired);
    }

    #[test]
    fn terminal_outcomes() {
        let cases: [(&[u8], PollOutcome); 4] = [
            (br#"{"error":"access_denied"}"#, PollOutcome::Denied),
            (br#"{"error":"expired_token"}"#, PollOutcome::Expired),
            (
                br#"{"error":"invalid_grant"}"#,
                PollOutcome::Failed("invalid_grant".into()),
            ),
            (
                br#"{"error":5}"#,
                PollOutcome::Failed("invalid error field".into()),
            ),
        ];
        for (body, want) in cases {
            let mut p = poller("");
            assert_eq!(p.on_token_response(t(5), body), want);
            assert_eq!(p.on_token_response(t(10), body), PollOutcome::Finished);
        }
    }

    #[test]
    fn device_code_and_tokens_are_wiped_on_drop() {
        fn wiped<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let a = parse_device_authorization(GOOD.as_bytes()).unwrap();
        wiped(&a.device_code);
        let ok = br#"{"access_token":"at","id_token":"idt","refresh_token":"rt"}"#;
        match poller("").on_token_response(t(5), ok) {
            PollOutcome::Token {
                access_token,
                id_token,
                refresh_token,
                ..
            } => {
                wiped(&access_token);
                wiped(&id_token.unwrap());
                wiped(&refresh_token.unwrap());
            }
            other => panic!("not a token: {other:?}"),
        }
    }

    #[test]
    fn parsed_reply_strings_are_wiped() {
        let body = br#"{"a":"secret","b":["secret",{"c":"secret"}]}"#;
        let mut reply = parse_object(body).unwrap();
        assert!(format!("{:?}", reply.0).contains("secret"));
        reply.wipe();
        assert!(!format!("{:?}", reply.0).contains("secret"));
    }

    #[test]
    fn success_and_malformed() {
        let mut p = poller("");
        let ok = br#"{"access_token":"at","id_token":"idt","token_type":"Bearer",
            "refresh_token":"MARKER-RT","expires_in":60}"#;
        let out = p.on_token_response(t(5), ok);
        assert_eq!(
            out,
            PollOutcome::Token {
                access_token: Zeroizing::new("at".into()),
                id_token: Some(Zeroizing::new("idt".into())),
                refresh_token: Some(Zeroizing::new("MARKER-RT".into())),
                expires_in: Some(60),
            }
        );
        assert!(!format!("{out:?}").contains("at"));
        assert!(!format!("{out:?}").contains("MARKER-RT"));
        for bad in [&b"nope"[..], b"[]", b"{}", br#"{"access_token":""}"#] {
            let mut p = poller("");
            assert!(matches!(
                p.on_token_response(t(5), bad),
                PollOutcome::Failed(_)
            ));
        }
        let big = vec![b' '; MAX_BODY_LEN + 1];
        assert!(matches!(
            poller("").on_token_response(t(5), &big),
            PollOutcome::Failed(_)
        ));
    }

    #[test]
    fn extreme_times_do_not_panic() {
        let a = parse_device_authorization(GOOD.as_bytes()).unwrap();
        let mut p = Poller::new(&a, SystemTime::UNIX_EPOCH);
        let far = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::MAX / 4);
        assert_eq!(p.on_token_response(far, b"{}"), PollOutcome::Expired);
    }
}
