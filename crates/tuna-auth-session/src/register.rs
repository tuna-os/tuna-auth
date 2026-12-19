//! RFC 7591 dynamic client registration: request building and response
//! parsing. No I/O; the broker performs the HTTP call.

use crate::json::{self, Value};
use crate::oauth::ClientAuth;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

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
    pub client_secret: Option<String>,
    /// Seconds since the Unix epoch; `0` or absent means the secret never expires.
    pub client_secret_expires_at: u64,
    pub registration_access_token: Option<String>,
    pub registration_client_uri: Option<String>,
}

impl fmt::Debug for ClientRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let red = |o: &Option<String>| o.as_ref().map(|_| "<redacted>");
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
        match self.client_secret.as_deref().filter(|s| !s.is_empty()) {
            Some(secret) => ClientAuth::Basic {
                client_id: self.client_id.clone(),
                client_secret: secret.to_owned(),
            },
            None => ClientAuth::Public {
                client_id: self.client_id.clone(),
            },
        }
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
        client_secret: opt_str(&v, "client_secret")?,
        client_secret_expires_at: expires,
        registration_access_token: opt_str(&v, "registration_access_token")?,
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
            assert_eq!(r.client_secret.as_deref(), Some("s"));
            assert_eq!(r.client_secret_expires_at, 1_700_000_000);
            assert_eq!(r.registration_access_token.as_deref(), Some("t"));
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
                client_secret: "s".into(),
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
}
