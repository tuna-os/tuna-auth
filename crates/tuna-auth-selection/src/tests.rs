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

// The JSON of SSSD's formatter and parser, not captured: tests/fixtures/sssd/README.md.
#[test]
fn sssd_golden_password_request_parses() {
    assert_eq!(
        parse_sssd_request(&fx("sssd/sssd_ad_password")),
        Ok(SssdRequest {
            mechanisms: vec!["password".into()],
            password_prompt: Some("Password".into()),
        })
    );
}

#[test]
fn sssd_golden_password_reply_is_built() {
    assert_eq!(
        build_sssd_password_reply("placeholder-password").expose(),
        fx("sssd/reply_sssd_ad_password").as_bytes()
    );
}

#[test]
fn sssd_golden_eidp_request_parses() {
    assert_eq!(
        parse_sssd_request(&fx("sssd/sssd_ipa_eidp")),
        Ok(SssdRequest {
            mechanisms: vec!["eidp".into()],
            password_prompt: None,
        })
    );
}

#[test]
fn sssd_golden_eidp_reply_parses() {
    let r = parse_reply(&fx("sssd/reply_sssd_ipa_eidp")).unwrap();
    assert_eq!(r.status, "Ok");
    assert_eq!(r.answer, Some(Answer::Eidp));
}

#[test]
fn sssd_golden_smartcard_request_parses() {
    assert_eq!(
        parse_sssd_request(&fx("sssd/sssd_ipa_smartcard")),
        Ok(SssdRequest {
            mechanisms: vec!["smartcard".into(), "password".into()],
            password_prompt: Some("Password".into()),
        })
    );
}

#[test]
fn sssd_golden_ad_smartcard_request_parses() {
    assert_eq!(
        parse_sssd_request(&fx("sssd/sssd_ad_smartcard")),
        Ok(SssdRequest {
            mechanisms: vec!["smartcard".into(), "password".into()],
            password_prompt: Some("Password".into()),
        })
    );
}

// The reply sends the certificate's identifiers back as SSSD sent them, and the
// PIN. Read as plain JSON: this crate has no smartcard answer yet, and says so.
fn check_smartcard_reply(request: &str, reply: &str) {
    let request: Value = serde_json::from_str(&fx(request)).unwrap();
    let reply = fx(reply);
    assert_eq!(
        parse_reply(&reply),
        Err(ParseError::UnknownMechanism("smartcard".into()))
    );
    let reply: Value = serde_json::from_str(&reply).unwrap();
    let offered = &request["authSelection"]["mechanisms"]["smartcard"]["certificates"];
    assert_eq!(offered.as_array().unwrap().len(), 1);
    assert_eq!(reply["authSelection"]["status"], "Ok");
    let answer = reply["authSelection"]["smartcard"].as_object().unwrap();
    assert_eq!(answer.len(), 5);
    assert_eq!(answer["pin"], "placeholder-pin");
    for id in ["tokenName", "moduleName", "keyId", "label"] {
        assert!(offered[0][id].is_string(), "{id}");
        assert_eq!(answer[id], offered[0][id], "{id}");
    }
}

#[test]
fn sssd_golden_smartcard_reply_names_the_offered_certificate() {
    check_smartcard_reply("sssd/sssd_ipa_smartcard", "sssd/reply_sssd_ipa_smartcard");
}

#[test]
fn sssd_golden_ad_smartcard_reply_names_the_offered_certificate() {
    check_smartcard_reply("sssd/sssd_ad_smartcard", "sssd/reply_sssd_ad_smartcard");
}

#[test]
fn sssd_golden_ad_passkey_request_parses() {
    assert_eq!(
        parse_sssd_request(&fx("sssd/sssd_ad_passkey")),
        Ok(SssdRequest {
            mechanisms: vec!["passkey".into(), "password".into()],
            password_prompt: Some("Password".into()),
        })
    );
}

// The passkey values as SSSD sent them: `kerberos` and `cryptoChallenge` go back
// to it unchanged.
fn check_passkey_reply(request: &str, reply: &str, kerberos: bool, crypto_challenge: &str) {
    let request: Value = serde_json::from_str(&fx(request)).unwrap();
    let offered = &request["authSelection"]["mechanisms"]["passkey"];
    assert_eq!(offered["kerberos"], kerberos);
    assert_eq!(offered["cryptoChallenge"], crypto_challenge);
    let r = parse_reply(&fx(reply)).unwrap();
    assert_eq!(r.status, "Ok");
    assert_eq!(
        r.answer,
        Some(Answer::Passkey {
            pin: "placeholder-pin".into(),
            kerberos,
            crypto_challenge: crypto_challenge.into(),
        })
    );
}

#[test]
fn sssd_golden_ad_passkey_reply_parses() {
    check_passkey_reply(
        "sssd/sssd_ad_passkey",
        "sssd/reply_sssd_ad_passkey",
        false,
        "",
    );
}

#[test]
fn sssd_golden_ipa_passkey_request_parses() {
    assert_eq!(
        parse_sssd_request(&fx("sssd/sssd_ipa_passkey")),
        Ok(SssdRequest {
            mechanisms: vec!["passkey".into()],
            password_prompt: None,
        })
    );
}

#[test]
fn sssd_golden_ipa_passkey_reply_returns_the_challenge() {
    // The base64 of 32 zero bytes, in the place of FreeIPA's random ones.
    let challenge = format!("{}=", "A".repeat(43));
    check_passkey_reply(
        "sssd/sssd_ipa_passkey",
        "sssd/reply_sssd_ipa_passkey",
        true,
        &challenge,
    );
}

#[test]
fn sssd_request_keeps_priority_order_and_unknown_mechanisms() {
    let req = r#"{"authSelection":{"mechanisms":{
        "password":{"prompt":"Kennwort"},"retina":7,"smartcard":{},"unlisted":{}},
        "priority":["smartcard","absent","retina","password","smartcard"]}}"#;
    assert_eq!(
        parse_sssd_request(req),
        Ok(SssdRequest {
            mechanisms: vec!["smartcard".into(), "retina".into(), "password".into()],
            password_prompt: Some("Kennwort".into()),
        })
    );
}

#[test]
fn sssd_request_without_password_has_no_prompt() {
    let req = r#"{"authSelection":{"mechanisms":{"eidp":{}},"priority":["eidp"]}}"#;
    let got = parse_sssd_request(req).unwrap();
    assert_eq!(got.mechanisms, ["eidp"]);
    assert_eq!(got.password_prompt, None);
}

#[test]
fn sssd_malformed_requests_are_rejected() {
    for bad in [
        "",
        "{",
        "null",
        r#"{"authSelection":3}"#,
        r#"{"authSelection":{"priority":[]}}"#,
        r#"{"authSelection":{"mechanisms":{}}}"#,
        r#"{"authSelection":{"mechanisms":[],"priority":[]}}"#,
        r#"{"authSelection":{"mechanisms":{},"priority":"password"}}"#,
        r#"{"authSelection":{"mechanisms":{},"priority":[1]}}"#,
        r#"{"authSelection":{"mechanisms":{"password":{}},"priority":["password"]}}"#,
        r#"{"authSelection":{"mechanisms":{"password":{"prompt":1}},"priority":["password"]}}"#,
    ] {
        assert_eq!(parse_sssd_request(bad), Err(ParseError::Malformed), "{bad}");
    }
    let deep = "[".repeat(MAX_REQUEST_LEN);
    assert_eq!(parse_sssd_request(&deep), Err(ParseError::Malformed));
}

#[test]
fn sssd_request_size_limit() {
    let mut req = fx("sssd/sssd_ad_password");
    req.push_str(&" ".repeat(MAX_REQUEST_LEN - req.len()));
    assert!(parse_sssd_request(&req).is_ok());
    req.push(' ');
    assert_eq!(parse_sssd_request(&req), Err(ParseError::TooLarge));
}

#[test]
fn sssd_password_reply_escapes() {
    let raw = "a\"b\\c\n\u{1}pässwörd 密🔑";
    let reply = build_sssd_password_reply(raw);
    let text = std::str::from_utf8(reply.expose()).unwrap();
    assert!(text.contains(r#""a\"b\\c\n\u0001pässwörd 密🔑""#));
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["authSelection"]["password"]["password"], raw);
}

#[test]
fn sssd_password_reply_debug_hides_the_password() {
    let shown = format!("{:?}", build_sssd_password_reply("hunter2"));
    assert!(!shown.contains("hunter2"), "{shown}");
}
