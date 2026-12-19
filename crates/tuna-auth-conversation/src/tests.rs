use super::*;
use std::time::{Duration, UNIX_EPOCH};
use tuna_auth_deviceflow::parse_device_authorization;
use tuna_auth_offline::{Factor, Floor, Params};

const TINY: Floor = Floor {
    m_kib: 8,
    t: 1,
    p: 1,
};

fn golden(name: &str) -> String {
    let p = format!(
        "{}/../pam_tuna/tests/fixtures/authselection/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(p).unwrap().trim_end().to_owned()
}

fn verifier(secret: &[u8]) -> Verifier {
    let p = Params::new_with_floor(8, 1, 1, &TINY).unwrap();
    Verifier::enroll(secret, Factor::Password, p, |b| b.fill(7)).unwrap()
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
        password: pw.then(|| verifier(b"local pw")),
        pin: None,
        device: dev.then(device),
    }
}

fn t(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000 + s)
}

const REPLY_PW: &str = r#"{"authSelection":{"status":"Ok","password":{"selected":"password"}}}"#;
const REPLY_EIDP: &str = r#"{"authSelection":{"status":"Ok","eidp":{"selected":"eidp"}}}"#;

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

#[test]
fn password_success_and_failure() {
    let mut l = Limiter::new();
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    c.start(t(0));
    assert_eq!(c.on_reply(REPLY_PW), Outcome::NeedSecret(Role::Password));
    assert_eq!(
        c.on_secret(t(1), b"local pw", &mut l),
        Outcome::Done(Verdict::Success)
    );

    let mut l = Limiter::new();
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    c.start(t(0));
    c.on_reply(REPLY_PW);
    assert_eq!(
        c.on_secret(t(1), b"nope", &mut l),
        Outcome::Done(Verdict::AuthErr)
    );
    assert_eq!(l.failures, 1);
}

#[test]
fn locked_limiter_skips_argon2() {
    let mut l = Limiter::new();
    l.locked = true;
    l.not_before = Some(t(10_000));
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    c.start(t(0));
    c.on_reply(REPLY_PW);
    // Correct secret, but the gate refuses: never Success, nothing recorded.
    let before = l;
    assert_eq!(
        c.on_secret(t(1), b"local pw", &mut l),
        Outcome::Done(Verdict::MaxTries)
    );
    assert_eq!(l, before);
}

#[test]
fn unoffered_and_malformed_never_succeed() {
    for reply in [
        REPLY_EIDP,
        r#"{"authSelection":{"status":"Ok","passkey":{"selected":"passkey"}}}"#,
        r#"{"authSelection":{"status":"Cancelled","password":{"selected":"password"}}}"#,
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
    // Out of order calls.
    let mut l = Limiter::new();
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    assert_eq!(
        c.on_secret(t(0), b"local pw", &mut l),
        Outcome::Done(Verdict::AuthErr)
    );
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    c.start(t(0));
    assert_eq!(
        c.on_secret(t(0), b"local pw", &mut l),
        Outcome::Done(Verdict::AuthErr)
    );
    assert_eq!(
        c.on_token_response(t(0), b"{}"),
        Outcome::Done(Verdict::AuthErr)
    );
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
            access_token: "a".into(),
            id_token: Some("i".into())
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
