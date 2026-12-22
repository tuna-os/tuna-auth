use super::*;

// Fixtures are copies of crates/pam_tuna/tests/fixtures/authselection/*,
// with the fields and default texts of SSSD 2.13.2 (pamsrv_json.c) and the
// replies gnome-shell 51.2 sends (authServicesSSSDSwitchable.js).
fn fx(name: &str) -> String {
    let p = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(p).unwrap().trim_end().to_owned()
}

fn password() -> Mechanism {
    Mechanism::Password {
        name: "Password".into(),
        prompt: "Password".into(),
    }
}
fn passkey() -> Mechanism {
    Mechanism::Passkey {
        name: "Passkey".into(),
        init_instruction: "Insert key".into(),
        key_connected: true,
        pin_request: true,
        pin_attempts: 8,
        pin_prompt: "Security key PIN".into(),
        touch_instruction: "Touch security key".into(),
        kerberos: false,
        crypto_challenge: String::new(),
    }
}
fn eidp() -> Mechanism {
    Mechanism::Eidp {
        name: "Web Login".into(),
        init_prompt: "Log In".into(),
        link_prompt: "Log in online with another device".into(),
        uri: "https://idp.example.com/device".into(),
        code: "1234-5678".into(),
        timeout: 300,
    }
}

#[test]
fn golden_requests() {
    assert_eq!(build_request(&[password()]), fx("password"));
    assert_eq!(build_request(&[passkey()]), fx("passkey"));
    assert_eq!(build_request(&[eidp(), password()]), fx("eidp"));
}

#[test]
fn priority_keeps_caller_order() {
    let r = build_request(&[password(), eidp()]);
    assert!(r.ends_with("\"priority\":[\"password\",\"eidp\"]}}"));
}

#[test]
fn fixtures_equal_the_pam_tuna_copies() {
    for name in [
        "password",
        "passkey",
        "eidp",
        "reply_password",
        "reply_passkey",
        "reply_eidp",
    ] {
        let copy = format!(
            "{}/../pam_tuna/tests/fixtures/authselection/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let copy = std::fs::read_to_string(copy).unwrap();
        assert_eq!(fx(name), copy.trim_end(), "{name}");
    }
}

#[test]
fn golden_replies_carry_the_answer() {
    for (f, answer) in [
        ("reply_password", Answer::Password("ThePassword".into())),
        (
            "reply_passkey",
            Answer::Passkey {
                pin: "ThePIN".into(),
                kerberos: false,
                crypto_challenge: String::new(),
            },
        ),
        ("reply_eidp", Answer::Eidp),
    ] {
        let r = parse_reply(&fx(f)).unwrap();
        assert_eq!(r.status, "Ok", "{f}");
        assert_eq!(r.answer, Some(answer), "{f}");
    }
}

#[test]
fn password_is_unescaped() {
    let r = parse_reply(r#"{"authSelection":{"status":"Ok","password":{"password":"a\"\\é"}}}"#);
    assert_eq!(r.unwrap().answer, Some(Answer::Password("a\"\\é".into())));
}

#[test]
fn debug_hides_password_and_pin() {
    for f in ["reply_password", "reply_passkey"] {
        let shown = format!("{:?}", parse_reply(&fx(f)).unwrap());
        assert!(!shown.contains("ThePassword"), "{shown}");
        assert!(!shown.contains("ThePIN"), "{shown}");
    }
    // Errors do not quote the reply either.
    for bad in [
        r#"{"authSelection":{"status":"Ok","password":"ThePassword"}}"#,
        r#"{"authSelection":{"status":"Ok","password":{"password":["ThePassword"]}}}"#,
        r#"{"authSelection":{"password":{"password":"ThePassword"}}}"#,
        r#"{"authSelection":{"status":"Ok","password":{"password":"ThePassword"}"#,
    ] {
        let shown = format!("{:?}", parse_reply(bad).unwrap_err());
        assert!(!shown.contains("ThePassword"), "{shown}");
    }
}

#[test]
fn reply_without_selection_is_ok() {
    let r = parse_reply(r#"{"authSelection":{"status":"Cancelled"}}"#).unwrap();
    assert_eq!(r.answer, None);
}

#[test]
fn rejects_bad_replies() {
    assert_eq!(
        parse_reply(r#"{"authSelection":{"password":{}}}"#),
        Err(ParseError::MissingStatus)
    );
    assert_eq!(
        parse_reply(r#"{"authSelection":{"status":"Ok","smartcard":{}}}"#),
        Err(ParseError::UnknownMechanism("smartcard".into()))
    );
    assert_eq!(
        parse_reply(&" ".repeat(MAX_REPLY_LEN + 1)),
        Err(ParseError::TooLarge)
    );
    for bad in [
        "",
        "{",
        "[]",
        "null",
        r#"{"authSelection":3}"#,
        r#"{"authSelection":{"status":1}}"#,
        r#"{"authSelection":{"status":"Ok","password":1}}"#,
        r#"{"authSelection":{"status":"Ok","password":{"password":"x"},"eidp":{}}}"#,
        r#"{"authSelection":{"status":"Ok","password":{}}}"#,
        r#"{"authSelection":{"status":"Ok","password":{"selected":"password"}}}"#,
        r#"{"authSelection":{"status":"Ok","password":{"password":1}}}"#,
        r#"{"authSelection":{"status":"Ok","passkey":{"pin":"x"}}}"#,
        r#"{"authSelection":{"status":"Ok","passkey":{"kerberos":false,"cryptoChallenge":""}}}"#,
    ] {
        assert_eq!(parse_reply(bad), Err(ParseError::Malformed), "{bad}");
    }
}

fn roles(m: &[Mechanism]) -> Vec<Role> {
    m.iter().map(Mechanism::role).collect()
}

#[test]
fn idp_at_unlock_loses_eidp() {
    let out = offer_for_service(
        SWITCHABLE_SERVICE,
        UserKind::Idp,
        Context::Unlock,
        vec![eidp(), passkey(), password()],
    );
    assert_eq!(roles(&out), [Role::Passkey, Role::Password]);
}

#[test]
fn idp_at_greeter_keeps_eidp() {
    let out = offer_for_service(
        SWITCHABLE_SERVICE,
        UserKind::Idp,
        Context::Greeter,
        vec![eidp(), password()],
    );
    assert_eq!(roles(&out), [Role::Eidp, Role::Password]);
}

#[test]
fn local_at_unlock_unchanged() {
    let input = vec![eidp(), password()];
    assert_eq!(
        offer_for_service(
            SWITCHABLE_SERVICE,
            UserKind::Local,
            Context::Unlock,
            input.clone()
        ),
        input
    );
}

#[test]
fn other_service_unchanged() {
    let input = vec![eidp(), password()];
    assert_eq!(
        offer_for_service("sudo", UserKind::Idp, Context::Unlock, input.clone()),
        input
    );
}

#[test]
fn nothing_left_is_empty() {
    assert!(
        offer_for_service(
            SWITCHABLE_SERVICE,
            UserKind::Idp,
            Context::Unlock,
            vec![eidp()]
        )
        .is_empty()
    );
}
