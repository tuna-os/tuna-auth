use super::*;

// Fixtures are copies of crates/pam_tuna/tests/fixtures/authselection/*,
// written to the shape gnome-shell's authServicesSSSDSwitchable.js parses.
fn fx(name: &str) -> String {
    let p = format!("{}/tests/fixtures/{name}.json", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(p).unwrap().trim_end().to_owned()
}

fn password() -> Mechanism {
    Mechanism::Password {
        name: "Password".into(),
        init_prompt: "Password".into(),
        selectable: true,
    }
}
fn passkey() -> Mechanism {
    Mechanism::Passkey {
        name: "Passkey".into(),
        init_prompt: "Insert your passkey device, then press ENTER.".into(),
        selectable: true,
        pin_request: true,
        pin_attempts: 8,
        pin_prompt: "Passkey PIN".into(),
        touch_prompt: "Touch your passkey device now.".into(),
    }
}
fn eidp() -> Mechanism {
    Mechanism::Eidp {
        name: "Web Login".into(),
        init_prompt: "Log in online with another device".into(),
        selectable: true,
        link_prompt: "Log In".into(),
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
fn golden_replies_round_trip() {
    for (f, role) in [
        ("reply_password", Role::Password),
        ("reply_passkey", Role::Passkey),
        ("reply_eidp", Role::Eidp),
    ] {
        let r = parse_reply(&fx(f)).unwrap();
        assert_eq!(
            r,
            Reply {
                status: "Ok".into(),
                selected: Some(role)
            }
        );
    }
}

#[test]
fn reply_without_selection_is_ok() {
    let r = parse_reply(r#"{"authSelection":{"status":"Cancelled"}}"#).unwrap();
    assert_eq!(r.selected, None);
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
        r#"{"authSelection":{"status":"Ok","password":{},"eidp":{}}}"#,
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
