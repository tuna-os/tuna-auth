use super::*;
use std::time::{Duration, UNIX_EPOCH};
use tuna_auth_deviceflow::parse_device_authorization;

fn golden(name: &str) -> String {
    let p = format!(
        "{}/../pam_tuna/tests/fixtures/authselection/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(p).unwrap().trim_end().to_owned()
}

fn device() -> DeviceAuthorization {
    parse_device_authorization(
        br#"{"device_code":"dc","user_code":"1234-5678","verification_uri":"https://idp.example.com/device","expires_in":300}"#,
    )
    .unwrap()
}

fn cfg(context: Context, kind: UserKind, pw: bool, dev: bool) -> Config {
    Config {
        service: "gdm-switchable-auth".into(),
        context,
        user_kind: kind,
        password: pw,
        pin: false,
        device: dev.then(device),
    }
}

fn t(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000 + s)
}

const REPLY_PW: &str = r#"{"authSelection":{"status":"Ok","password":{"password":"ThePassword"}}}"#;
const REPLY_EIDP: &str = r#"{"authSelection":{"status":"Ok","eidp":{}}}"#;

#[test]
fn login_offer_equals_golden_eidp() {
    let mut c = Conversation::new(cfg(Context::Greeter, UserKind::Idp, true, true));
    assert_eq!(c.start(t(0)), Outcome::Prompt(golden("eidp")));
}

#[test]
fn login_offer_equals_golden_password() {
    let mut c = Conversation::new(cfg(Context::Greeter, UserKind::Idp, true, false));
    assert_eq!(c.start(t(0)), Outcome::Prompt(golden("password")));
}

#[test]
fn idp_unlock_never_offers_eidp() {
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, true));
    assert_eq!(c.start(t(0)), Outcome::Prompt(golden("password")));
    // and an eidp reply is refused
    assert_eq!(c.on_reply(REPLY_EIDP), Outcome::Done(Verdict::AuthErr));
}

#[test]
fn empty_offer_falls_through() {
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, false, true));
    let o = c.start(t(0));
    assert_eq!(o, Outcome::Fallthrough);
    assert_eq!(o.verdict(), Some(Verdict::AuthInfoUnavail));
}

/// A conversation that waits for the secret to be checked.
fn awaiting_secret(password: bool, pin: bool) -> Conversation {
    let mut c = Conversation::new(Config {
        pin,
        ..cfg(Context::Unlock, UserKind::Idp, password, false)
    });
    assert_eq!(c.start(t(0)), Outcome::Prompt(golden("password")));
    assert_eq!(
        c.on_reply(REPLY_PW),
        Outcome::CheckSecret("ThePassword".into())
    );
    c
}

#[test]
fn debug_hides_the_typed_secret() {
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    c.start(t(0));
    let o = c.on_reply(REPLY_PW);
    let shown = format!("{o:?} {c:?}");
    assert!(shown.contains("CheckSecret"), "{shown}");
    assert!(!shown.contains("ThePassword"), "{shown}");
}

#[test]
fn every_check_outcome_has_its_verdict() {
    let left = Duration::from_secs(2);
    for (outcome, verdict) in [
        (CheckOutcome::Success, Verdict::Success),
        (CheckOutcome::WrongSecret, Verdict::AuthErr),
        (CheckOutcome::Wait(left), Verdict::AuthErr),
        (CheckOutcome::Locked(Some(left)), Verdict::MaxTries),
        (CheckOutcome::Locked(None), Verdict::MaxTries),
        (CheckOutcome::UseOnline, Verdict::AuthErr),
        (CheckOutcome::Denied, Verdict::PermDenied),
        (CheckOutcome::DeniedAndInvalidated, Verdict::PermDenied),
        (CheckOutcome::NotEnrolled, Verdict::AuthErr),
        (CheckOutcome::Unavailable, Verdict::AuthErr),
    ] {
        let mut c = awaiting_secret(true, false);
        assert_eq!(
            c.on_secret(|_| outcome),
            Outcome::Done(verdict),
            "{outcome:?}"
        );
    }
}

#[test]
fn one_factor_is_checked_once_password_first() {
    for (password, pin, expected) in [
        (true, false, Factor::Password),
        (true, true, Factor::Password),
        (false, true, Factor::Pin),
    ] {
        let mut asked = Vec::new();
        let mut c = awaiting_secret(password, pin);
        let out = c.on_secret(|factor| {
            asked.push(factor);
            CheckOutcome::WrongSecret
        });
        assert_eq!(out, Outcome::Done(Verdict::AuthErr));
        assert_eq!(asked, [expected]);
        // The conversation is over: a second secret is not checked.
        assert_eq!(c.on_secret(not_called), Outcome::Done(Verdict::AuthErr));
    }
}

fn not_called(_: Factor) -> CheckOutcome {
    panic!("secret checked out of order")
}

#[test]
fn unoffered_and_malformed_never_succeed() {
    for reply in [
        REPLY_EIDP,
        r#"{"authSelection":{"status":"Ok","passkey":{"pin":"ThePIN","kerberos":false,"cryptoChallenge":""}}}"#,
        r#"{"authSelection":{"status":"Cancelled","password":{"password":"ThePassword"}}}"#,
        r#"{"authSelection":{"status":"Ok"}}"#,
        r#"{"authSelection":{"status":"Ok","bogus":{}}}"#,
        "not json",
        "",
        "{",
    ] {
        let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
        c.start(t(0));
        assert_eq!(
            c.on_reply(reply),
            Outcome::Done(Verdict::AuthErr),
            "{reply}"
        );
    }
    // Out of order calls never reach the check.
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    assert_eq!(c.on_secret(not_called), Outcome::Done(Verdict::AuthErr));
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    c.start(t(0));
    assert_eq!(c.on_secret(not_called), Outcome::Done(Verdict::AuthErr));
    assert_eq!(
        c.on_token_response(t(0), b"{}"),
        Outcome::Done(Verdict::AuthErr)
    );
}

#[test]
fn secret_during_the_online_flow_is_not_checked() {
    let mut c = Conversation::new(cfg(Context::Greeter, UserKind::Idp, true, true));
    c.start(t(0));
    assert_eq!(c.on_reply(REPLY_EIDP), Outcome::Pending(t(5)));
    assert_eq!(c.on_secret(not_called), Outcome::Done(Verdict::AuthErr));
}

#[test]
fn eidp_flow() {
    let mut c = Conversation::new(cfg(Context::Greeter, UserKind::Idp, true, true));
    c.start(t(0));
    let Outcome::Pending(at) = c.on_reply(REPLY_EIDP) else {
        panic!()
    };
    assert_eq!(at, t(5));
    assert_eq!(c.next_poll_at(), Some(t(5)));
    let o = c.on_token_response(t(5), br#"{"error":"authorization_pending"}"#);
    assert_eq!(o, Outcome::Pending(t(10)));
    let o = c.on_token_response(
        t(10),
        br#"{"access_token":"a","id_token":"i","token_type":"Bearer"}"#,
    );
    assert_eq!(
        o,
        Outcome::NeedsIdTokenValidation {
            access_token: zeroize::Zeroizing::new("a".into()),
            id_token: Some(zeroize::Zeroizing::new("i".into())),
            refresh_token: None,
            expires_in: None,
        }
    );
    assert_eq!(o.verdict(), None);
    assert!(format!("{o:?}").contains("redacted"));
}

#[test]
fn eidp_failures() {
    for (body, v) in [
        (&br#"{"error":"access_denied"}"#[..], Verdict::PermDenied),
        (&br#"{"error":"expired_token"}"#[..], Verdict::AuthErr),
        (&br#"{"error":"server_error"}"#[..], Verdict::AuthErr),
        (&b"garbage"[..], Verdict::AuthErr),
    ] {
        let mut c = Conversation::new(cfg(Context::Greeter, UserKind::Idp, false, true));
        c.start(t(0));
        c.on_reply(REPLY_EIDP);
        assert_eq!(c.on_token_response(t(5), body), Outcome::Done(v));
    }
}
