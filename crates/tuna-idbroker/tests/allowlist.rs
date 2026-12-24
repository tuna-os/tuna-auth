//! The configured rules, applied to the claims of a validated ID token.
#![allow(clippy::unwrap_used)]

use std::time::{Duration, UNIX_EPOCH};

use tuna_auth_idtoken::{Alg, Claims, Validation, validate_claims};
use tuna_idbroker::config::{Config, Provider};

fn provider(allow: &str, admin: &str) -> Provider {
    let text = format!(
        r#"
[[provider]]
id = "home"
kind = "oidc"
issuer = "https://idp.example"
client_id = "tuna"
domains = ["example.org"]
allow = [{allow:?}]
admin = [{admin:?}]
"#
    );
    let mut config = Config::from_sources([("test.toml", text.as_str())]).unwrap();
    config.providers.remove(0)
}

fn token(extra: &str) -> Claims {
    let payload = format!(
        r#"{{"iss":"https://idp.example","aud":"tuna","sub":"u1","exp":1800000600,"iat":1800000000{extra}}}"#
    );
    let validation = Validation {
        issuer: "https://idp.example",
        client_id: "tuna",
        algorithms: &[Alg::Rs256],
        nonce: None,
        now: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        leeway: Duration::ZERO,
    };
    validate_claims(payload.as_bytes(), &validation).unwrap()
}

const LOGIN: &str = "alice@example.org";

#[test]
fn domain_rules_require_a_verified_email() {
    let p = provider("domain:example.org", "domain:example.org");
    let verified = token(r#","email":"alice@example.org","email_verified":true"#);
    assert!(p.allows(LOGIN, &verified, None));
    assert!(p.is_admin(LOGIN, &verified, None));
    for extra in [
        r#","email":"alice@example.org""#,
        r#","email":"alice@example.org","email_verified":false"#,
        r#","email":"alice@example.org","email_verified":"true""#,
        r#","email":"alice@evil.example","email_verified":true"#,
        r#","email_verified":true"#,
    ] {
        let t = token(extra);
        assert!(!p.allows(LOGIN, &t, None), "{extra}");
        assert!(!p.is_admin(LOGIN, &t, None), "{extra}");
    }
}

#[test]
fn each_rule_kind_reads_its_claim() {
    let t = token(r#","hd":"example.org","groups":["family"]"#);
    for rule in [
        "anyone",
        "owner",
        "user:Alice@example.org",
        "hd:example.org",
        "group:family",
    ] {
        assert!(
            provider(rule, "group:x").allows(LOGIN, &t, Some(LOGIN)),
            "{rule}"
        );
    }
    for rule in [
        "owner",
        "user:bob@example.org",
        "hd:other.org",
        "group:Family",
    ] {
        assert!(!provider(rule, "group:x").allows(LOGIN, &t, None), "{rule}");
    }
}
