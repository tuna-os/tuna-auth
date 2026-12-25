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
        passkey: None,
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

/// The password request under its name when a PIN can be typed too.
fn pin_or_password() -> String {
    build_request(&[Mechanism::Password {
        name: "PIN or password".into(),
        prompt: "PIN or password".into(),
    }])
}

#[test]
fn the_prompt_names_the_pin_only_when_one_is_enrolled() {
    for (password, pin, expected) in [
        (true, false, golden("password")),
        (true, true, pin_or_password()),
        (false, true, pin_or_password()),
    ] {
        let mut c = Conversation::new(Config {
            pin,
            ..cfg(Context::Unlock, UserKind::Idp, password, false)
        });
        assert_eq!(c.start(t(0)), Outcome::Prompt(expected));
    }
}

#[test]
fn the_shape_of_the_secret_picks_the_factor() {
    use Factor::{Password, Pin};
    // What was typed, then the factor with both, only a password, only a PIN.
    for (typed, both) in [
        ("123456", Pin),
        ("1234567", Pin),
        ("12345", Password),
        ("12345678", Password),
        ("12345a", Password),
        (" 123456", Password),
        ("-12345", Password),
        // Six characters that are digits, but not ASCII ones.
        ("\u{661}\u{662}\u{663}\u{664}\u{665}\u{666}", Password),
        ("", Password),
    ] {
        for (password, pin, expected) in [
            (true, true, both),
            (true, false, Password),
            (false, true, Pin),
        ] {
            let mut c = Conversation::new(Config {
                pin,
                ..cfg(Context::Unlock, UserKind::Idp, password, false)
            });
            c.start(t(0));
            let reply = format!(
                r#"{{"authSelection":{{"status":"Ok","password":{{"password":"{typed}"}}}}}}"#
            );
            assert!(matches!(c.on_reply(&reply), Outcome::CheckSecret(_)));
            let mut asked = Vec::new();
            let out = c.on_secret(|factor| {
                asked.push(factor);
                CheckOutcome::Locked(None)
            });
            assert_eq!(out, Outcome::Done(Verdict::MaxTries));
            assert_eq!(asked, [expected], "{typed:?} {password} {pin}");
            assert_eq!(c.on_secret(not_called), Outcome::Done(Verdict::AuthErr));
        }
    }
}

/// A conversation that waits for the secret to be checked.
fn awaiting_secret(password: bool, pin: bool) -> Conversation {
    let mut c = Conversation::new(Config {
        pin,
        ..cfg(Context::Unlock, UserKind::Idp, password, false)
    });
    let expected = if pin {
        pin_or_password()
    } else {
        golden("password")
    };
    assert_eq!(c.start(t(0)), Outcome::Prompt(expected));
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

const USABLE: PasskeyOffer = PasskeyOffer::Usable { pin_attempts: 8 };

fn passkey_cfg(passkey: PasskeyOffer) -> Config {
    Config {
        passkey: Some(passkey),
        ..cfg(Context::Unlock, UserKind::Idp, true, false)
    }
}

fn passkey_reply(pin: &str) -> String {
    format!(
        r#"{{"authSelection":{{"status":"Ok","passkey":{{"pin":"{pin}","kerberos":true,"cryptoChallenge":"ignored"}}}}}}"#
    )
}

fn password_mechanism() -> Mechanism {
    Mechanism::Password {
        name: "Password".into(),
        prompt: "Password".into(),
    }
}

fn passkey_mechanism(init: &str, key_connected: bool, pin_attempts: u32) -> Mechanism {
    Mechanism::Passkey {
        name: "Passkey".into(),
        init_instruction: init.into(),
        key_connected,
        pin_request: true,
        pin_attempts,
        pin_prompt: "Security key PIN".into(),
        touch_instruction: "Touch the security key".into(),
        kerberos: false,
        crypto_challenge: String::new(),
    }
}

#[test]
fn the_offer_state_sets_the_passkey_request_and_order() {
    for (offer, expected) in [
        (
            USABLE,
            [
                passkey_mechanism("Insert your security key", true, 8),
                password_mechanism(),
            ],
        ),
        (
            PasskeyOffer::NoKey,
            [
                password_mechanism(),
                passkey_mechanism("Insert your security key", false, 0),
            ],
        ),
        (
            PasskeyOffer::PinFloor,
            [
                password_mechanism(),
                passkey_mechanism(PASSKEY_FLOOR_MESSAGE, false, 0),
            ],
        ),
        (
            PasskeyOffer::Blocked,
            [
                password_mechanism(),
                passkey_mechanism(PASSKEY_BLOCKED_MESSAGE, false, 0),
            ],
        ),
        (
            PasskeyOffer::MultipleKeys,
            [
                password_mechanism(),
                passkey_mechanism(PASSKEY_MULTIPLE_KEYS_MESSAGE, false, 0),
            ],
        ),
    ] {
        let mut c = Conversation::new(passkey_cfg(offer));
        assert_eq!(
            c.start(t(0)),
            Outcome::Prompt(build_request(&expected)),
            "{offer:?}"
        );
    }
}

#[test]
fn no_passkey_at_the_greeter_or_without_a_password() {
    let mut c = Conversation::new(Config {
        context: Context::Greeter,
        ..passkey_cfg(USABLE)
    });
    assert_eq!(c.start(t(0)), Outcome::Prompt(golden("password")));
    assert_eq!(c.on_reply(&passkey_reply("1234")), FAIL);

    let mut c = Conversation::new(Config {
        password: false,
        ..passkey_cfg(USABLE)
    });
    assert_eq!(c.start(t(0)), Outcome::Fallthrough);

    let mut c = Conversation::new(Config {
        password: false,
        pin: true,
        ..passkey_cfg(USABLE)
    });
    assert_eq!(c.start(t(0)), Outcome::Prompt(pin_or_password()));
}

/// A conversation that waits for the passkey to be checked.
fn awaiting_passkey() -> Conversation {
    let mut c = Conversation::new(passkey_cfg(USABLE));
    c.start(t(0));
    assert_eq!(
        c.on_reply(&passkey_reply("ThePIN")),
        Outcome::CheckPasskey("ThePIN".into())
    );
    c
}

fn passkey_not_called() -> PasskeyCheck {
    panic!("passkey checked out of order")
}

#[test]
fn every_passkey_check_has_its_verdict() {
    use CheckOutcome as C;
    use PasskeyCheck as P;
    let checked = |o| P::Checked(PasskeyOutcome::Checked(o));
    let left = Duration::from_secs(2);
    for (check, verdict) in [
        (checked(C::Success), Verdict::Success),
        (checked(C::WrongSecret), Verdict::AuthErr),
        (checked(C::Wait(left)), Verdict::AuthErr),
        (checked(C::Locked(Some(left))), Verdict::MaxTries),
        (checked(C::Locked(None)), Verdict::MaxTries),
        (checked(C::UseOnline), Verdict::AuthErr),
        (checked(C::Denied), Verdict::PermDenied),
        (checked(C::DeniedAndInvalidated), Verdict::PermDenied),
        (checked(C::NotEnrolled), Verdict::AuthErr),
        (checked(C::Unavailable), Verdict::AuthErr),
        (P::Checked(PasskeyOutcome::PossibleClone), Verdict::AuthErr),
        (P::PinFloor, Verdict::MaxTries),
        (P::Blocked, Verdict::MaxTries),
        (P::NoHelper, Verdict::AuthErr),
        (P::KeyGone, Verdict::AuthErr),
        (P::Busy, Verdict::AuthErr),
        (P::TouchTimeout, Verdict::AuthErr),
        (P::ReplugNeeded, Verdict::AuthErr),
        (P::HelperFailed, Verdict::AuthErr),
    ] {
        let mut c = awaiting_passkey();
        assert_eq!(c.on_passkey(|| check), Outcome::Done(verdict), "{check:?}");
        assert_eq!(c.on_passkey(passkey_not_called), FAIL);
    }
}

#[test]
fn a_passkey_that_may_not_be_tried_is_never_checked() {
    for (offer, pin) in [
        (USABLE, ""),
        (PasskeyOffer::NoKey, "1234"),
        (PasskeyOffer::PinFloor, "1234"),
        (PasskeyOffer::Blocked, "1234"),
        (PasskeyOffer::MultipleKeys, "1234"),
    ] {
        let mut c = Conversation::new(passkey_cfg(offer));
        c.start(t(0));
        assert_eq!(c.on_reply(&passkey_reply(pin)), FAIL, "{offer:?}");
        assert_eq!(c.on_passkey(passkey_not_called), FAIL);
    }
    // Not offered at all.
    let mut c = Conversation::new(cfg(Context::Unlock, UserKind::Idp, true, false));
    c.start(t(0));
    assert_eq!(c.on_reply(&passkey_reply("1234")), FAIL);
    assert_eq!(c.on_passkey(passkey_not_called), FAIL);
    // Before any reply.
    let mut c = Conversation::new(passkey_cfg(USABLE));
    c.start(t(0));
    assert_eq!(c.on_passkey(passkey_not_called), FAIL);
}

#[test]
fn one_factor_is_never_checked_as_the_other() {
    let mut c = awaiting_passkey();
    assert_eq!(c.on_secret(not_called), FAIL);
    assert_eq!(c.on_passkey(passkey_not_called), FAIL);

    let mut c = Conversation::new(passkey_cfg(USABLE));
    c.start(t(0));
    assert!(matches!(c.on_reply(REPLY_PW), Outcome::CheckSecret(_)));
    assert_eq!(c.on_passkey(passkey_not_called), FAIL);
    assert_eq!(c.on_secret(not_called), FAIL);
}

#[test]
fn debug_hides_the_passkey_pin() {
    let mut c = Conversation::new(passkey_cfg(USABLE));
    c.start(t(0));
    let o = c.on_reply(&passkey_reply("ThePIN"));
    let shown = format!("{o:?} {c:?}");
    assert!(shown.contains("CheckPasskey"), "{shown}");
    assert!(!shown.contains("ThePIN"), "{shown}");
}
