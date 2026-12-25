#![allow(clippy::unwrap_used)]

use tuna_auth_offline::HsmType;
use tuna_auth_policy::Rule;
use tuna_idbroker::config::{Config, Kind};
#[cfg(not(feature = "tpm"))]
use tuna_idbroker::offline::Offline;

const GOOD: &str = r#"
[[provider]]
id = "home"
kind = "oidc"
issuer = "https://mail.example.org/"
client_id = "tuna-login"
domains = ["Example.org."]
allow = ["domain:example.org", "group:family", "user:Bob@Example.org"]
admin = ["group:admins"]

[[provider]]
id = "chat"
kind = "matrix"
issuer = "http://127.0.0.1:18108"
client_id = "tuna-login"
domains = ["chat.example.net"]
allow = ["anyone"]
offline_max_days = 7
"#;

fn one(s: &str) -> Result<Config, String> {
    Config::from_sources([("test.toml", s)]).map_err(|e| e.0)
}

#[test]
fn parses_and_normalizes() {
    let c = one(GOOD).unwrap();
    assert_eq!(c.providers.len(), 2);
    let h = &c.providers[0];
    assert_eq!(h.kind, Kind::Oidc);
    assert_eq!(h.domains, ["example.org"]);
    assert_eq!(h.offline_max_days, 14);
    assert_eq!(h.allow[2], Rule::User("bob@example.org".into()));
    assert_eq!(c.providers[1].kind, Kind::Matrix);
    assert_eq!(c.providers[1].allow, [Rule::Anyone]);
    assert_eq!(c.providers[1].offline_max_days, 7);
}

#[test]
fn an_explicit_offline_max_days_overrides_the_default() {
    for days in [0, 30, 365] {
        let c = one(&with("offline_max_days", &days.to_string())).unwrap();
        assert_eq!(c.providers[0].offline_max_days, days);
    }
    let err = one(&with("offline_max_days", "366")).unwrap_err();
    assert!(err.contains("offline_max_days above 365"), "{err}");
}

#[test]
fn owner_of() {
    let c = one(GOOD).unwrap();
    assert_eq!(c.owner_of("alice@example.org").unwrap().id, "home");
    assert_eq!(c.owner_of("alice@EXAMPLE.ORG").unwrap().id, "home");
    assert_eq!(c.owner_of("alice@chat.example.net").unwrap().id, "chat");
    assert!(c.owner_of("alice").is_none());
    assert!(c.owner_of("@example.org").is_none());
    assert!(c.owner_of("alice@corp.example").is_none());
    assert!(c.owner_of("alice@sub.example.org").is_none());
    assert!(Config::default().owner_of("alice@example.org").is_none());
}

fn with(field: &str, value: &str) -> String {
    let base = [
        ("id", "\"home\""),
        ("kind", "\"oidc\""),
        ("issuer", "\"https://mail.example.org/\""),
        ("client_id", "\"c\""),
        ("domains", "[\"example.org\"]"),
        ("allow", "[\"anyone\"]"),
    ];
    let mut s = String::from("[[provider]]\n");
    for (k, v) in base {
        if k != field {
            s += &format!("{k} = {v}\n");
        }
    }
    if !value.is_empty() {
        s += &format!("{field} = {value}\n");
    }
    s
}

#[test]
fn rejects() {
    for (field, value, why) in [
        ("issuer", "\"http://mail.example.org/\"", "http"),
        ("issuer", "\"https://u@mail.example.org/\"", "plain URL"),
        ("issuer", "\"ftp://x/\"", "https"),
        ("allow", "[]", "allow is empty"),
        ("allow", "", "missing field `allow`"),
        ("allow", "[\"everyone\"]", "rule"),
        ("allow", "[\"domain:\"]", "needs a value"),
        ("allow", "[\"domain:localhost\"]", "invalid domain"),
        ("allow", "[\"hd:-x.org\"]", "invalid domain"),
        ("admin", "[\"anyone\"]", "admin may not"),
        ("domains", "[]", "domains is empty"),
        ("domains", "[\"localhost\"]", "invalid domain"),
        ("domains", "[\"-x.org\"]", "invalid domain"),
        ("id", "\"Home\"", "id must be"),
        ("kind", "\"saml\"", "unknown variant"),
        ("offline_max_days", "1000", "offline_max_days"),
        ("colour", "\"blue\"", "unknown field"),
        ("client_id", "\"\"", "client_id is empty"),
    ] {
        let err = one(&with(field, value)).unwrap_err();
        assert!(err.contains(why), "{field}={value}: {err}");
    }
}

#[test]
fn rejects_duplicates_across_files() {
    let a = with("", "");
    let err = Config::from_sources([("a.toml", a.as_str()), ("b.toml", a.as_str())]).unwrap_err();
    assert!(err.0.contains("duplicate id"), "{err}");
    let b = a.replace("\"home\"", "\"other\"");
    let err = Config::from_sources([("a.toml", a.as_str()), ("b.toml", b.as_str())]).unwrap_err();
    assert!(err.0.contains("belongs to another provider"), "{err}");
}

#[test]
fn loopback_http_only() {
    for ok in [
        "http://127.0.0.1:5556/dex",
        "http://localhost:8080",
        "http://[::1]:1/",
    ] {
        one(&with("issuer", &format!("{ok:?}"))).unwrap();
    }
    for bad in ["http://127.0.0.1.evil.org/", "http://localhost.evil.org/"] {
        assert!(one(&with("issuer", &format!("{bad:?}"))).is_err(), "{bad}");
    }
}

#[test]
fn missing_dir_is_empty() {
    let c = Config::load_dir(std::path::Path::new("/nonexistent/tuna")).unwrap();
    assert!(c.providers.is_empty());
}

/// What the transport could not, or should not, send is refused at start.
#[test]
fn rejects_issuers_the_transport_refuses() {
    let long = format!("https://idp.example/{}", "a".repeat(70_000));
    for bad in [
        "http://[::1]evil.com",
        "http://localhost:abc",
        "https://[idp.example]/",
        "https://idp.example:/",
        "https://idp.example:x/",
        "https://idp.example:65536/",
        "https://:443/",
        "https://idp!.example/",
        "https://idp .example/",
        "https://idp.example/a b",
        "https://idp.example/\n",
        "https://idp.exämple/",
        "https://idp.example/ä",
        "https://idp.example/<",
        "https://idp.example/`",
        &long,
    ] {
        let err = one(&with("issuer", &format!("{bad:?}"))).unwrap_err();
        assert!(err.contains("not a plain URL"), "{bad:.40}: {err:.80}");
    }
}

#[test]
fn client_id_is_optional() {
    let c = one(&with("client_id", "")).unwrap();
    assert_eq!(c.providers[0].client_id, None);
    let c = one(&with("", "")).unwrap();
    assert_eq!(c.providers[0].client_id.as_deref(), Some("c"));
}

#[test]
fn a_secret_needs_a_client_id() {
    let text = with("client_id", "") + "client_secret_credential = \"x\"\n";
    let err = one(&text).unwrap_err();
    assert!(err.contains("without client_id"), "{err}");
}

fn hsm(lines: &str) -> Result<Config, tuna_idbroker::config::ConfigError> {
    let toml = format!(
        "[[provider]]\nid = \"home\"\nkind = \"oidc\"\nissuer = \"https://idp.example/\"\n\
         domains = [\"example.org\"]\nallow = [\"anyone\"]\n{lines}"
    );
    Config::from_sources([("t.toml", toml.as_str())])
}

/// `lines` for the first provider, then a second one with `other`.
fn hsm_two(lines: &str, other: &str) -> Result<Config, tuna_idbroker::config::ConfigError> {
    hsm(&format!(
        "{lines}\n[[provider]]\nid = \"work\"\nkind = \"oidc\"\n\
         issuer = \"https://work.example/\"\ndomains = [\"work.example\"]\n\
         allow = [\"anyone\"]\n{other}"
    ))
}

#[test]
fn only_soft_and_tpm_hsm_types_are_accepted() {
    assert_eq!(hsm("").unwrap().providers[0].hsm_type, None);
    assert_eq!(hsm("").unwrap().hsm_type(), None);
    let soft = hsm("hsm_type = \"soft\"").unwrap();
    assert_eq!(soft.providers[0].hsm_type, Some(HsmType::Soft));
    for value in ["Tpm", "Soft", "none", ""] {
        let error = hsm(&format!("hsm_type = \"{value}\"")).unwrap_err();
        assert!(error.to_string().contains("hsm_type"), "{error}");
    }
}

#[test]
fn providers_that_set_hsm_type_must_agree() {
    let (soft, tpm) = ("hsm_type = \"soft\"", "hsm_type = \"tpm\"");
    let error = hsm_two(soft, tpm).unwrap_err().to_string();
    assert!(error.contains("same hsm_type"), "{error}");
    hsm_two(tpm, soft).unwrap_err();
    // Leaving it out is not a mix.
    for (first, second) in [("", soft), (soft, ""), (soft, soft)] {
        assert_eq!(
            hsm_two(first, second).unwrap().hsm_type(),
            Some(HsmType::Soft)
        );
    }
}

#[cfg(feature = "tpm")]
#[test]
fn tpm_is_accepted_with_the_feature() {
    let tpm = "hsm_type = \"tpm\"";
    assert_eq!(hsm(tpm).unwrap().hsm_type(), Some(HsmType::Tpm));
    assert_eq!(hsm_two(tpm, tpm).unwrap().hsm_type(), Some(HsmType::Tpm));
}

/// Never replaced by the software sealer, and no key for it is made.
#[cfg(not(feature = "tpm"))]
#[test]
fn tpm_without_the_feature_is_an_error_and_creates_no_key() {
    let error = hsm("hsm_type = \"tpm\"").unwrap_err().to_string();
    assert!(error.contains("not supported by this build"), "{error}");

    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("no-tpm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let error = Offline::open_with(&dir, HsmType::Tpm, None).unwrap_err();
    assert!(
        error.to_string().contains("not supported by this build"),
        "{error}"
    );
    for sub in ["offline", "offline-tpm"] {
        assert!(!dir.join(sub).join("soft.key").exists(), "{sub}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn offline_passkey_is_off_by_default_and_needs_hsm_type() {
    let passkey = |lines: &str| hsm(lines).map(|c| c.providers[0].offline_passkey);
    assert_eq!(passkey("hsm_type = \"soft\""), Ok(false));
    assert_eq!(
        passkey("hsm_type = \"soft\"\noffline_passkey = true"),
        Ok(true)
    );
    assert_eq!(passkey("offline_passkey = false"), Ok(false));
    let error = passkey("offline_passkey = true").unwrap_err().to_string();
    assert!(error.contains("offline_passkey needs hsm_type"), "{error}");
}

#[test]
fn offline_reset_is_off_by_default_and_needs_hsm_type() {
    let reset = |lines: &str| hsm(lines).map(|c| c.providers[0].offline_reset);
    assert_eq!(reset("hsm_type = \"soft\""), Ok(false));
    assert_eq!(reset("hsm_type = \"soft\"\noffline_reset = true"), Ok(true));
    let error = reset("offline_reset = true").unwrap_err().to_string();
    assert!(error.contains("offline_reset needs hsm_type"), "{error}");
}
