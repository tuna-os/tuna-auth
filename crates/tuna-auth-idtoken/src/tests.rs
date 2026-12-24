#![allow(clippy::unwrap_used)]

use super::*;

const NOW: u64 = 1_800_000_000;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW)
}

fn val<'a>(nonce: Option<&'a str>) -> Validation<'a> {
    Validation {
        issuer: "https://idp.example",
        client_id: "tuna",
        algorithms: &[Alg::Rs256, Alg::Es256],
        nonce,
        now: now(),
        leeway: Duration::from_secs(60),
    }
}

fn claims(extra: &str) -> String {
    format!(
        r#"{{"iss":"https://idp.example","aud":"tuna","sub":"u1","exp":{},"iat":{}{extra}}}"#,
        NOW + 600,
        NOW - 5
    )
}

fn check(extra: &str) -> Result<Claims, Error> {
    validate_claims(claims(extra).as_bytes(), &val(None))
}

#[test]
fn good_token() {
    let c = check(r#","preferred_username":"alice","email":"a@x""#).unwrap();
    assert_eq!(c.sub, "u1");
    assert_eq!(c.preferred_username.as_deref(), Some("alice"));
}

#[test]
fn split_roundtrip_and_signing_input() {
    // {"alg":"RS256","kid":"k1"} . {"a":1} . 0xfb 0xff
    let t = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJhIjoxfQ.-_8";
    let p = split(t).unwrap();
    assert_eq!(p.header, br#"{"alg":"RS256","kid":"k1"}"#);
    assert_eq!(p.payload, br#"{"a":1}"#);
    assert_eq!(p.signature, [0xfb, 0xff]);
    assert_eq!(
        p.signing_input,
        "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJhIjoxfQ"
    );
    let h = validate_header(&p.header, &[Alg::Rs256]).unwrap();
    assert_eq!((h.alg, h.kid.as_deref()), (Alg::Rs256, Some("k1")));
}

#[test]
fn split_rejects_bad_shapes() {
    for t in [
        "",
        "a.b",
        "a.b.c.d",
        "..",
        "a..c",
        "e30.e30.",
        "e30.e30.A",
        "e30.e30.=",
        "e30.e30.a+b",
        "e30.e30.AB",
    ] {
        assert_eq!(split(t).unwrap_err(), Error::Malformed, "{t}");
    }
    assert_eq!(
        split(&"a".repeat(MAX_TOKEN_LEN + 1)).unwrap_err(),
        Error::TooLarge
    );
}

#[test]
fn alg_none_and_hmac_and_unlisted_rejected() {
    for h in [
        r#"{"alg":"none"}"#,
        r#"{"alg":"NONE"}"#,
        r#"{"alg":"HS256"}"#,
        r#"{"alg":"ES256"}"#,
        r#"{"alg":"rs256"}"#,
        r#"{}"#,
        r#"{"alg":5}"#,
    ] {
        assert_eq!(
            validate_header(h.as_bytes(), &[Alg::Rs256]).unwrap_err(),
            Error::Algorithm,
            "{h}"
        );
    }
    assert_eq!(
        validate_header(br#"{"alg":"RS256"}"#, &[]).unwrap_err(),
        Error::Algorithm
    );
    assert_eq!(
        validate_header(b"[1]", &[Alg::Rs256]).unwrap_err(),
        Error::NotJson
    );
    assert_eq!(
        validate_header(br#"{"alg":"RS256","kid":""}"#, &[Alg::Rs256]).unwrap_err(),
        Error::BadClaim("kid")
    );
}

#[test]
fn issuer_and_audience() {
    let p = claims("").replace("https://idp.example", "https://evil.example");
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::Issuer
    );
    let p = claims("").replace(r#""aud":"tuna""#, r#""aud":"other""#);
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::Audience
    );
    let p = claims("").replace(r#""aud":"tuna""#, r#""aud":["tuna","other"]"#);
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::Audience,
        "multi aud needs azp"
    );
    let ok = format!("{},\"azp\":\"tuna\"", p.trim_end_matches('}')) + "}";
    assert!(validate_claims(ok.as_bytes(), &val(None)).is_ok());
    assert_eq!(check(r#","azp":"other""#).unwrap_err(), Error::Audience);
    let p = claims("").replace(r#""aud":"tuna""#, r#""aud":[1]"#);
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::BadClaim("aud")
    );
}

#[test]
fn time_claims() {
    let p = claims("").replace(&(NOW + 600).to_string(), &(NOW - 61).to_string());
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::Expired
    );
    let p = claims("").replace(&(NOW + 600).to_string(), &(NOW - 59).to_string());
    assert!(
        validate_claims(p.as_bytes(), &val(None)).is_ok(),
        "within leeway"
    );
    let p = claims("").replace(&(NOW - 5).to_string(), &(NOW + 61).to_string());
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::NotYetValid
    );
    assert_eq!(
        check(&format!(",\"nbf\":{}", NOW + 61)).unwrap_err(),
        Error::NotYetValid
    );
    let mut v = val(None);
    v.leeway = Duration::from_secs(86_400);
    let p = claims("").replace(&(NOW + 600).to_string(), &(NOW - 1000).to_string());
    assert_eq!(
        validate_claims(p.as_bytes(), &v).unwrap_err(),
        Error::Expired,
        "leeway capped"
    );
}

#[test]
fn missing_or_bad_claims() {
    for (needle, name) in [
        (r#""sub":"u1""#, "sub"),
        (r#""iss":"https://idp.example""#, "iss"),
    ] {
        let p = claims("").replace(needle, r#""x":1"#);
        assert_eq!(
            validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
            Error::BadClaim(name)
        );
    }
    let p = claims("").replace(&format!("\"exp\":{}", NOW + 600), r#""exp":"soon""#);
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::BadClaim("exp")
    );
    let p = claims("").replace(&format!("\"iat\":{}", NOW - 5), r#""iat":-1"#);
    assert_eq!(
        validate_claims(p.as_bytes(), &val(None)).unwrap_err(),
        Error::BadClaim("iat")
    );
    assert_eq!(
        validate_claims(b"[]", &val(None)).unwrap_err(),
        Error::NotJson
    );
    assert_eq!(
        validate_claims(b"\xff", &val(None)).unwrap_err(),
        Error::NotJson
    );
}

#[test]
fn nonce() {
    let p = claims(r#","nonce":"n1""#);
    assert!(validate_claims(p.as_bytes(), &val(Some("n1"))).is_ok());
    assert_eq!(
        validate_claims(p.as_bytes(), &val(Some("n2"))).unwrap_err(),
        Error::Nonce
    );
    assert_eq!(
        validate_claims(claims("").as_bytes(), &val(Some("n1"))).unwrap_err(),
        Error::Nonce
    );
    assert!(validate_claims(p.as_bytes(), &val(None)).is_ok());
}

#[test]
fn null_optional_claims_are_absent() {
    let c = check(r#","email":null,"preferred_username":"","azp":null,"nbf":null"#).unwrap();
    assert_eq!((c.email, c.preferred_username), (None, None));
    let c = check(r#","email":"","preferred_username":null"#).unwrap();
    assert_eq!((c.email, c.preferred_username), (None, None));
}

#[test]
fn null_required_claims_still_rejected() {
    assert_eq!(check(r#","sub":null"#), Err(Error::BadClaim("sub")));
    assert_eq!(check(r#","azp":"""#), Err(Error::BadClaim("azp")));
}

#[test]
fn header_null_kid_ok_and_crit_rejected() {
    let h = validate_header(br#"{"alg":"RS256","kid":null}"#, &[Alg::Rs256]).unwrap();
    assert_eq!(h.kid, None);
    assert_eq!(
        validate_header(br#"{"alg":"RS256","crit":["exp"],"exp":1}"#, &[Alg::Rs256]),
        Err(Error::BadClaim("crit"))
    );
}

#[test]
fn claims_for_the_allowlist() {
    let c = check(r#","email_verified":true,"hd":"example.com","groups":["staff","a b"]"#).unwrap();
    assert!(c.email_verified);
    assert_eq!(c.hd.as_deref(), Some("example.com"));
    assert_eq!(c.groups, ["staff", "a b"]);
    let c = check(r#","email_verified":null,"hd":null,"groups":null"#).unwrap();
    assert_eq!((c.email_verified, c.hd, c.groups.len()), (false, None, 0));
}

#[test]
fn only_a_json_true_verifies_an_email() {
    for extra in [
        "",
        r#","email_verified":false"#,
        r#","email_verified":"true""#,
        r#","email_verified":1"#,
    ] {
        assert!(!check(extra).unwrap().email_verified, "{extra}");
    }
}

#[test]
fn groups_must_be_a_list_of_strings() {
    for extra in [r#","groups":"staff""#, r#","groups":["staff",1]"#] {
        assert_eq!(check(extra), Err(Error::BadClaim("groups")), "{extra}");
    }
}
