//! RFC 7591 dynamic client registration: request building and response
//! parsing. No I/O; the broker performs the HTTP call.

use crate::json::{self, Value};
use crate::oauth::ClientAuth;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

/// JSON body registering this machine as its own OAuth client.
pub fn registration_request(hostname: &str) -> String {
    format!(
        concat!(
            "{{\"client_name\":\"Tuna login on {}\",",
            "\"grant_types\":[\"urn:ietf:params:oauth:grant-type:device_code\",\"refresh_token\"],",
            "\"response_types\":[],",
            "\"token_endpoint_auth_method\":\"client_secret_basic\"}}"
        ),
        json::escape(hostname)
    )
}

/// A successful registration.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientRegistration {
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    /// Seconds since the Unix epoch; `0` or absent means the secret never expires.
    pub client_secret_expires_at: u64,
    pub registration_access_token: Option<Zeroizing<String>>,
    pub registration_client_uri: Option<String>,
}

impl fmt::Debug for ClientRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn red<T>(o: &Option<T>) -> Option<&'static str> {
            o.as_ref().map(|_| "<redacted>")
        }
        f.debug_struct("ClientRegistration")
            .field("client_id", &self.client_id)
            .field("client_secret", &red(&self.client_secret))
            .field("client_secret_expires_at", &self.client_secret_expires_at)
            .field(
                "registration_access_token",
                &red(&self.registration_access_token),
            )
            .field("registration_client_uri", &self.registration_client_uri)
            .finish()
    }
}

impl ClientRegistration {
    /// True once the client secret has expired (at the expiry instant or later).
    pub fn secret_expired(&self, now: SystemTime) -> bool {
        self.client_secret_expires_at != 0
            && now
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|d| d.as_secs() >= self.client_secret_expires_at)
    }

    /// Client authentication credentials derived from this registration
    /// (confidential when a non-empty `client_secret` was issued, otherwise public).
    pub fn client_auth(&self) -> ClientAuth {
        match self.client_secret.as_ref().filter(|s| !s.is_empty()) {
            Some(secret) => ClientAuth::Basic {
                client_id: self.client_id.clone(),
                client_secret: secret.clone(),
            },
            None => ClientAuth::Public {
                client_id: self.client_id.clone(),
            },
        }
    }
}

/// Version of the stored registration record written by [`ClientRegistration::to_stored`].
const STORED_VERSION: u64 = 1;

/// Why a stored registration record was rejected. Messages never contain
/// the client secret or the registration access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredRegistrationError {
    /// Not a JSON object.
    NotJson,
    /// `version` absent, or not a version this code understands.
    UnsupportedVersion,
    /// The record belongs to a different issuer.
    IssuerMismatch,
    /// `client_id` absent or empty.
    MissingClientId,
    /// A field has the wrong type; names the field only.
    WrongType(&'static str),
}

impl fmt::Display for StoredRegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotJson => f.write_str("stored registration is not a JSON object"),
            Self::UnsupportedVersion => {
                f.write_str("stored registration has a missing or unsupported version")
            }
            Self::IssuerMismatch => f.write_str("stored registration is for a different issuer"),
            Self::MissingClientId => f.write_str("stored registration has no client_id"),
            Self::WrongType(field) => write!(f, "stored registration field {field} has wrong type"),
        }
    }
}

impl std::error::Error for StoredRegistrationError {}

fn stored_str(v: &Value, key: &'static str) -> Result<Option<String>, StoredRegistrationError> {
    json::opt_str(v, key).map_err(|_| StoredRegistrationError::WrongType(key))
}

fn push_opt(out: &mut String, key: &str, val: Option<&str>) {
    out.push_str(",\"");
    out.push_str(key);
    out.push_str("\":");
    match val {
        Some(s) => {
            out.push('"');
            out.push_str(&Zeroizing::new(json::escape(s)));
            out.push('"');
        }
        None => out.push_str("null"),
    }
}

impl ClientRegistration {
    /// Serialises this registration, bound to `issuer`, as a versioned JSON
    /// record. The output contains secrets: the broker must write it
    /// atomically with mode 0600.
    pub fn to_stored(&self, issuer: &str) -> Zeroizing<String> {
        let head = format!(
            "{{\"version\":{STORED_VERSION},\"issuer\":\"{}\",\"client_id\":\"{}\"",
            json::escape(issuer),
            json::escape(&self.client_id)
        );
        let secret = self.client_secret.as_ref().map(|s| s.as_str());
        let token = self.registration_access_token.as_ref().map(|s| s.as_str());
        let uri = self.registration_client_uri.as_deref();
        // Sized for the worst case (every byte a `\u00XX` escape, plus the
        // field names): growing would leave an unwiped copy behind.
        let values: usize = [secret, token, uri].iter().flatten().map(|s| s.len()).sum();
        let mut out = Zeroizing::new(String::with_capacity(head.len() + 6 * values + 192));
        out.push_str(&head);
        push_opt(&mut out, "client_secret", secret);
        out.push_str(&format!(
            ",\"client_secret_expires_at\":{}",
            self.client_secret_expires_at
        ));
        push_opt(&mut out, "registration_access_token", token);
        push_opt(&mut out, "registration_client_uri", uri);
        out.push('}');
        out
    }

    /// Parses a record written by [`Self::to_stored`], refusing one stored
    /// for an issuer other than `expected_issuer`.
    pub fn from_stored(
        input: &str,
        expected_issuer: &str,
    ) -> Result<Self, StoredRegistrationError> {
        let v = json::parse(input).map_err(|_| StoredRegistrationError::NotJson)?;
        if !matches!(v, Value::Obj(_)) {
            return Err(StoredRegistrationError::NotJson);
        }
        match json::opt_u64(&v, "version") {
            Ok(Some(STORED_VERSION)) => {}
            _ => return Err(StoredRegistrationError::UnsupportedVersion),
        }
        match stored_str(&v, "issuer")? {
            Some(i) if i == expected_issuer => {}
            Some(_) => return Err(StoredRegistrationError::IssuerMismatch),
            None => return Err(StoredRegistrationError::WrongType("issuer")),
        }
        let client_id = stored_str(&v, "client_id")?
            .filter(|s| !s.is_empty())
            .ok_or(StoredRegistrationError::MissingClientId)?;
        let expires = json::opt_u64(&v, "client_secret_expires_at")
            .map_err(|_| StoredRegistrationError::WrongType("client_secret_expires_at"))?
            .unwrap_or(0);
        Ok(Self {
            client_id,
            client_secret: stored_str(&v, "client_secret")?.map(Zeroizing::new),
            client_secret_expires_at: expires,
            registration_access_token: stored_str(&v, "registration_access_token")?
                .map(Zeroizing::new),
            registration_client_uri: stored_str(&v, "registration_client_uri")?,
        })
    }
}

/// Why a registration failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationError {
    InvalidRedirectUri,
    InvalidClientMetadata,
    /// Another RFC 7591 error code (or an HTTP 400 without a usable one).
    Other(String),
    /// Unexpected HTTP status.
    Http(u16),
    /// Body is not valid JSON or has wrongly typed fields.
    Malformed(String),
    MissingClientId,
}

fn opt_str(v: &Value, key: &str) -> Result<Option<String>, RegistrationError> {
    json::opt_str(v, key).map_err(RegistrationError::Malformed)
}

/// Parses the registration endpoint reply.
pub fn parse_registration_response(
    status: u16,
    body: &str,
) -> Result<ClientRegistration, RegistrationError> {
    match status {
        // RFC 7591 specifies 201, but some servers answer 200; accept both.
        200 | 201 => {}
        400 => {
            let v = json::parse(body).map_err(RegistrationError::Malformed)?;
            return Err(match v.get("error").and_then(Value::as_str) {
                Some("invalid_redirect_uri") => RegistrationError::InvalidRedirectUri,
                Some("invalid_client_metadata") => RegistrationError::InvalidClientMetadata,
                Some(other) => RegistrationError::Other(other.to_owned()),
                None => RegistrationError::Other(String::new()),
            });
        }
        s => return Err(RegistrationError::Http(s)),
    }
    let v = json::parse(body).map_err(RegistrationError::Malformed)?;
    if !matches!(v, Value::Obj(_)) {
        return Err(RegistrationError::Malformed("not a JSON object".into()));
    }
    let client_id = opt_str(&v, "client_id")?
        .filter(|s| !s.is_empty())
        .ok_or(RegistrationError::MissingClientId)?;
    let expires = json::opt_u64(&v, "client_secret_expires_at")
        .map_err(RegistrationError::Malformed)?
        .unwrap_or(0);
    Ok(ClientRegistration {
        client_id,
        client_secret: opt_str(&v, "client_secret")?.map(Zeroizing::new),
        client_secret_expires_at: expires,
        registration_access_token: opt_str(&v, "registration_access_token")?.map(Zeroizing::new),
        registration_client_uri: opt_str(&v, "registration_client_uri")?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::time::Duration;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    #[test]
    fn request_basic() {
        let r = registration_request("tuna1");
        let v = json::parse(&r).unwrap();
        assert_eq!(
            v.get("client_name").unwrap().as_str(),
            Some("Tuna login on tuna1")
        );
        assert_eq!(v.get("response_types"), Some(&Value::Arr(vec![])));
        assert_eq!(
            v.get("token_endpoint_auth_method").unwrap().as_str(),
            Some("client_secret_basic")
        );
        assert_eq!(
            v.get("grant_types"),
            Some(&Value::Arr(vec![
                Value::Str("urn:ietf:params:oauth:grant-type:device_code".into()),
                Value::Str("refresh_token".into())
            ]))
        );
    }

    #[test]
    fn request_escapes_hostname() {
        let r = registration_request("a\"b\\c é\n");
        assert!(r.contains(r#"Tuna login on a\"b\\c é\n""#));
        let v = json::parse(&r).unwrap();
        assert_eq!(
            v.get("client_name").unwrap().as_str(),
            Some("Tuna login on a\"b\\c é\n")
        );
    }

    #[test]
    fn minimal_201() {
        let r = parse_registration_response(201, r#"{"client_id":"abc"}"#).unwrap();
        assert_eq!(r.client_id, "abc");
        assert_eq!(r.client_secret, None);
        assert_eq!(r.client_secret_expires_at, 0);
        assert!(!r.secret_expired(at(u64::from(u32::MAX))));
    }

    #[test]
    fn full_response_and_200() {
        let body = r#"{"client_id":"abc","client_secret":"s","client_secret_expires_at":1700000000,
            "registration_access_token":"t","registration_client_uri":"https://idp/c/abc"}"#;
        for status in [200, 201] {
            let r = parse_registration_response(status, body).unwrap();
            assert_eq!(r.client_secret.as_ref().map(|s| s.as_str()), Some("s"));
            assert_eq!(r.client_secret_expires_at, 1_700_000_000);
            assert_eq!(
                r.registration_access_token.as_ref().map(|s| s.as_str()),
                Some("t")
            );
            assert_eq!(
                r.registration_client_uri.as_deref(),
                Some("https://idp/c/abc")
            );
        }
    }

    #[test]
    fn unknown_fields_ignored() {
        let body = r#"{"x":{"y":[1,2.5e3,null,true,"😀"]},"client_id":"abc","z":false}"#;
        assert_eq!(
            parse_registration_response(201, body).unwrap().client_id,
            "abc"
        );
    }

    #[test]
    fn missing_client_id() {
        assert_eq!(
            parse_registration_response(201, r#"{"client_secret":"s"}"#),
            Err(RegistrationError::MissingClientId)
        );
    }

    #[test]
    fn malformed_bodies() {
        for body in [
            "not json",
            r#"{"client_id":"abc""#,
            r#"{"client_id":"abc"} x"#,
            "[]",
            r#"{"client_id":5}"#,
        ] {
            assert!(
                matches!(
                    parse_registration_response(201, body),
                    Err(RegistrationError::Malformed(_))
                ),
                "{body}"
            );
        }
    }

    #[test]
    fn bad_expiry_rejected() {
        let body = r#"{"client_id":"a","client_secret_expires_at":-1}"#;
        assert!(matches!(
            parse_registration_response(201, body),
            Err(RegistrationError::Malformed(_))
        ));
    }

    #[test]
    fn error_codes_on_400() {
        assert_eq!(
            parse_registration_response(400, r#"{"error":"invalid_redirect_uri"}"#),
            Err(RegistrationError::InvalidRedirectUri)
        );
        assert_eq!(
            parse_registration_response(400, r#"{"error":"invalid_client_metadata"}"#),
            Err(RegistrationError::InvalidClientMetadata)
        );
        assert_eq!(
            parse_registration_response(400, r#"{"error":"invalid_software_statement"}"#),
            Err(RegistrationError::Other(
                "invalid_software_statement".into()
            ))
        );
        assert_eq!(
            parse_registration_response(500, ""),
            Err(RegistrationError::Http(500))
        );
    }

    #[test]
    fn secret_expiry_boundaries() {
        let mut r = parse_registration_response(201, r#"{"client_id":"a"}"#).unwrap();
        r.client_secret_expires_at = 0;
        assert!(!r.secret_expired(at(1_000_000)));
        r.client_secret_expires_at = 1000;
        assert!(!r.secret_expired(at(999)));
        assert!(r.secret_expired(at(1000)));
        assert!(r.secret_expired(at(1001)));
    }

    #[test]
    fn secret_expired_huge_timestamp_does_not_panic() {
        let mut r = parse_registration_response(201, r#"{"client_id":"a"}"#).unwrap();
        for v in [u64::MAX, 10_000_000_000_000_000_000, i64::MAX as u64 + 1] {
            r.client_secret_expires_at = v;
            assert!(!r.secret_expired(at(1_000_000)));
        }
    }

    #[test]
    fn debug_redacts() {
        let r = parse_registration_response(
            201,
            r#"{"client_id":"a","client_secret":"hunter2","registration_access_token":"tok123"}"#,
        )
        .unwrap();
        let d = format!("{r:?}");
        assert!(!d.contains("hunter2") && !d.contains("tok123"));
    }

    #[test]
    fn client_auth_matches_secret_presence() {
        let public = parse_registration_response(201, r#"{"client_id":"a"}"#).unwrap();
        assert_eq!(
            public.client_auth(),
            ClientAuth::Public {
                client_id: "a".into()
            }
        );

        let empty_secret =
            parse_registration_response(201, r#"{"client_id":"a","client_secret":""}"#).unwrap();
        assert_eq!(
            empty_secret.client_auth(),
            ClientAuth::Public {
                client_id: "a".into()
            }
        );

        let basic =
            parse_registration_response(201, r#"{"client_id":"a","client_secret":"s"}"#).unwrap();
        assert_eq!(
            basic.client_auth(),
            ClientAuth::Basic {
                client_id: "a".into(),
                client_secret: Zeroizing::new("s".into()),
            }
        );
    }

    #[test]
    fn json_edge_cases() {
        assert_eq!(json::parse(r#""😀""#).unwrap(), Value::Str("😀".into()));
        assert!(json::parse(r#""\ud83d""#).is_err());
        assert!(json::parse("01").is_err());
        assert!(json::parse("1.").is_err());
        let deep = "[".repeat(100) + &"]".repeat(100);
        assert!(json::parse(&deep).is_err());
    }

    const ISS: &str = "https://idp.example";

    fn full() -> ClientRegistration {
        ClientRegistration {
            client_id: "id".into(),
            client_secret: Some(Zeroizing::new("hunter2".into())),
            client_secret_expires_at: 1_700_000_000,
            registration_access_token: Some(Zeroizing::new("tok123".into())),
            registration_client_uri: Some("https://idp/c/id".into()),
        }
    }

    #[test]
    fn stored_round_trip() {
        let r = full();
        let s = r.to_stored(ISS);
        assert!(s.contains("\"version\":1"));
        assert_eq!(ClientRegistration::from_stored(&s, ISS).unwrap(), r);
        let p = ClientRegistration {
            client_id: "id".into(),
            client_secret: None,
            client_secret_expires_at: 0,
            registration_access_token: None,
            registration_client_uri: None,
        };
        assert_eq!(
            ClientRegistration::from_stored(&p.to_stored(ISS), ISS).unwrap(),
            p
        );
    }

    #[test]
    fn stored_hostile_characters() {
        let nasty = "a\"b\\c\u{1}\n\t\u{7f} é😀\"}{";
        let r = ClientRegistration {
            client_id: nasty.into(),
            client_secret: Some(Zeroizing::new(nasty.into())),
            client_secret_expires_at: 5,
            registration_access_token: Some(Zeroizing::new(nasty.into())),
            registration_client_uri: Some(nasty.into()),
        };
        let s = r.to_stored(nasty);
        assert_eq!(ClientRegistration::from_stored(&s, nasty).unwrap(), r);
    }

    #[test]
    fn stored_rejections() {
        let ok = full().to_stored(ISS);
        let e = |s: &str| ClientRegistration::from_stored(s, ISS).unwrap_err();
        assert_eq!(e("nope"), StoredRegistrationError::NotJson);
        assert_eq!(e("[]"), StoredRegistrationError::NotJson);
        assert_eq!(
            e(&ok.replace("\"version\":1", "\"version\":2")),
            StoredRegistrationError::UnsupportedVersion
        );
        assert_eq!(
            e(&ok.replace("\"version\":1,", "")),
            StoredRegistrationError::UnsupportedVersion
        );
        assert_eq!(
            e(&ok.replace("\"version\":1", "\"version\":\"1\"")),
            StoredRegistrationError::UnsupportedVersion
        );
        assert_eq!(
            ClientRegistration::from_stored(&ok, "https://other").unwrap_err(),
            StoredRegistrationError::IssuerMismatch
        );
        assert_eq!(
            e(&ok.replace("\"client_id\":\"id\"", "\"client_id\":\"\"")),
            StoredRegistrationError::MissingClientId
        );
        assert_eq!(
            e(&ok.replace("\"client_id\":\"id\",", "")),
            StoredRegistrationError::MissingClientId
        );
        assert_eq!(
            e(&ok.replace("\"hunter2\"", "5")),
            StoredRegistrationError::WrongType("client_secret")
        );
        assert_eq!(
            e(&ok.replace("1700000000", "\"x\"")),
            StoredRegistrationError::WrongType("client_secret_expires_at")
        );
        assert_eq!(
            e(&ok.replace("\"client_id\":\"id\"", "\"client_id\":7")),
            StoredRegistrationError::WrongType("client_id")
        );
    }

    #[test]
    fn stored_absent_optionals_default() {
        let s = format!("{{\"version\":1,\"issuer\":\"{ISS}\",\"client_id\":\"a\"}}");
        let r = ClientRegistration::from_stored(&s, ISS).unwrap();
        assert_eq!(r.client_secret, None);
        assert_eq!(r.client_secret_expires_at, 0);
        assert_eq!(r.registration_access_token, None);
    }

    #[test]
    fn stored_errors_never_leak_secrets() {
        let ok = full().to_stored(ISS);
        let bad = [
            ok.replace("\"version\":1", "\"version\":9"),
            ok.replace("\"client_id\":\"id\"", "\"client_id\":\"\""),
            ok.replace("1700000000", "\"x\""),
            ok.replace("\"tok123\"", "5"),
            ok.to_string() + " trailing",
        ];
        for b in bad {
            let err = ClientRegistration::from_stored(&b, ISS).unwrap_err();
            for text in [format!("{err}"), format!("{err:?}")] {
                assert!(
                    !text.contains("hunter2") && !text.contains("tok123"),
                    "{text}"
                );
            }
        }
        let err = ClientRegistration::from_stored(&ok, "https://other").unwrap_err();
        assert!(!format!("{err} {err:?}").contains("hunter2"));
    }
}
