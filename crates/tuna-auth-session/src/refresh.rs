//! RFC 6749 §6 (and OIDC Core §12.2) token refresh: request building and
//! response parsing. No I/O; the broker performs the HTTP call and injects time.

use crate::json::{self, Value};
use crate::oauth::form_encode;
use std::fmt;
use std::time::{Duration, SystemTime};

pub use crate::oauth::ClientAuth;

/// An RFC 6749 §6 refresh token request.
#[derive(Clone, PartialEq, Eq)]
pub struct RefreshRequest {
    pub refresh_token: String,
    pub scope: Option<String>,
    pub client: ClientAuth,
}

impl fmt::Debug for RefreshRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshRequest")
            .field("refresh_token", &"<redacted>")
            .field("scope", &self.scope)
            .field("client", &self.client)
            .finish()
    }
}

impl RefreshRequest {
    /// The `application/x-www-form-urlencoded` body. `client_id` appears only
    /// for a public client.
    pub fn form_body(&self) -> String {
        let mut b = format!(
            "grant_type=refresh_token&refresh_token={}",
            form_encode(&self.refresh_token)
        );
        if let Some(scope) = self.scope.as_deref().filter(|s| !s.is_empty()) {
            b.push_str("&scope=");
            b.push_str(&form_encode(scope));
        }
        self.client.append_public_client_id(&mut b);
        b
    }

    /// The `Authorization` header value, for confidential clients (RFC 6749 2.3.1:
    /// id and secret are form-urlencoded before Basic encoding).
    pub fn authorization_header(&self) -> Option<String> {
        self.client.authorization_header()
    }
}

/// Tokens returned by a successful refresh (RFC 6749 §5.1, OIDC Core §12.2).
#[derive(Clone, PartialEq, Eq)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: Option<String>,
    /// Computed as `now + expires_in` when `expires_in` is present and fits in `SystemTime`.
    pub expires_at: Option<SystemTime>,
    /// Rotated refresh token, if issued; otherwise the caller keeps the prior one.
    pub refresh_token: Option<String>,
    /// Refreshed OIDC ID token, if issued.
    pub id_token: Option<String>,
    pub scope: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let red = |o: &Option<String>| o.as_ref().map(|_| "<redacted>");
        f.debug_struct("TokenResponse")
            .field("access_token", &"<redacted>")
            .field("token_type", &self.token_type)
            .field("expires_at", &self.expires_at)
            .field("refresh_token", &red(&self.refresh_token))
            .field("id_token", &red(&self.id_token))
            .field("scope", &self.scope)
            .finish()
    }
}

/// Why a token refresh failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshError {
    /// Refresh token expired, revoked, or user disabled at the IdP (`invalid_grant`).
    InvalidGrant,
    /// Client credentials failed or machine registration revoked (`invalid_client` / `unauthorized_client`).
    InvalidClient,
    /// Provider unavailable or rate-limited (5xx, 429); caller should `mark_offline`.
    RetryLater,
    /// Another OAuth error code or unexpected HTTP status.
    Failed(String),
    /// Body is not valid JSON, has wrongly typed fields, or lacks `access_token`.
    Malformed(String),
}

fn opt_non_empty_str(v: &Value, key: &str) -> Result<Option<String>, RefreshError> {
    json::opt_str(v, key)
        .map(|o| o.filter(|s| !s.is_empty()))
        .map_err(RefreshError::Malformed)
}

/// Parses a token endpoint reply to a refresh token grant.
pub fn parse_refresh_response(
    status: u16,
    body: &str,
    now: SystemTime,
) -> Result<TokenResponse, RefreshError> {
    match status {
        200 => {}
        429 | 500..=599 => return Err(RefreshError::RetryLater),
        400 | 401 => {
            let err = json::parse(body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_owned)));
            return Err(match err.as_deref() {
                Some("invalid_grant") => RefreshError::InvalidGrant,
                Some("invalid_client" | "unauthorized_client") => RefreshError::InvalidClient,
                Some(e) => RefreshError::Failed(format!("HTTP {status}: {e}")),
                None if status == 401 => RefreshError::InvalidClient,
                None => RefreshError::Failed(format!("HTTP {status}")),
            });
        }
        s => return Err(RefreshError::Failed(format!("HTTP {s}"))),
    }

    let v = json::parse(body).map_err(RefreshError::Malformed)?;
    if !matches!(v, Value::Obj(_)) {
        return Err(RefreshError::Malformed("not a JSON object".into()));
    }
    let access_token = opt_non_empty_str(&v, "access_token")?
        .ok_or_else(|| RefreshError::Malformed("missing access_token".into()))?;
    let expires_in = json::opt_u64(&v, "expires_in").map_err(RefreshError::Malformed)?;
    let expires_at = expires_in.and_then(|s| now.checked_add(Duration::from_secs(s)));
    Ok(TokenResponse {
        access_token,
        token_type: opt_non_empty_str(&v, "token_type")?,
        expires_at,
        refresh_token: opt_non_empty_str(&v, "refresh_token")?,
        id_token: opt_non_empty_str(&v, "id_token")?,
        scope: opt_non_empty_str(&v, "scope")?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::time::UNIX_EPOCH;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn public() -> ClientAuth {
        ClientAuth::Public {
            client_id: "tuna one".into(),
        }
    }

    fn basic() -> ClientAuth {
        ClientAuth::Basic {
            client_id: "id".into(),
            client_secret: "se:cret".into(),
        }
    }

    #[test]
    fn form_encodes_public_and_scope() {
        let req = RefreshRequest {
            refresh_token: "rt a&b=c".into(),
            scope: Some("openid profile".into()),
            client: public(),
        };
        assert_eq!(
            req.form_body(),
            "grant_type=refresh_token&refresh_token=rt+a%26b%3Dc&scope=openid+profile&client_id=tuna+one"
        );
        assert!(req.authorization_header().is_none());
    }

    #[test]
    fn basic_client_omits_client_id_from_body_and_sets_header() {
        let req = RefreshRequest {
            refresh_token: "rt".into(),
            scope: Some(String::new()),
            client: basic(),
        };
        assert_eq!(req.form_body(), "grant_type=refresh_token&refresh_token=rt");
        // base64("id:se%3Acret")
        assert_eq!(
            req.authorization_header().as_deref(),
            Some("Basic aWQ6c2UlM0FjcmV0")
        );
    }

    #[test]
    fn minimal_200_response() {
        let res = parse_refresh_response(200, r#"{"access_token":"at1"}"#, at(1000)).unwrap();
        assert_eq!(res.access_token, "at1");
        assert_eq!(res.token_type, None);
        assert_eq!(res.expires_at, None);
        assert_eq!(res.refresh_token, None);
        assert_eq!(res.id_token, None);
        assert_eq!(res.scope, None);
    }

    #[test]
    fn full_200_response_with_rotation_and_expiry() {
        let body = r#"{
            "access_token":"at2",
            "token_type":"Bearer",
            "expires_in":3600,
            "refresh_token":"rt2",
            "id_token":"idt2",
            "scope":"openid email",
            "extra":{"ignored":true}
        }"#;
        let res = parse_refresh_response(200, body, at(1000)).unwrap();
        assert_eq!(res.access_token, "at2");
        assert_eq!(res.token_type.as_deref(), Some("Bearer"));
        assert_eq!(res.expires_at, Some(at(4600)));
        assert_eq!(res.refresh_token.as_deref(), Some("rt2"));
        assert_eq!(res.id_token.as_deref(), Some("idt2"));
        assert_eq!(res.scope.as_deref(), Some("openid email"));
    }

    #[test]
    fn empty_optional_strings_treated_as_absent() {
        let body = r#"{"access_token":"at1","refresh_token":"","id_token":"","scope":""}"#;
        let res = parse_refresh_response(200, body, at(0)).unwrap();
        assert_eq!(res.refresh_token, None);
        assert_eq!(res.id_token, None);
        assert_eq!(res.scope, None);
    }

    #[test]
    fn huge_expires_in_does_not_panic() {
        let body = r#"{"access_token":"at1","expires_in":17000000000000000000}"#;
        let res = parse_refresh_response(200, body, at(1000)).unwrap();
        assert_eq!(res.expires_at, None);
    }

    #[test]
    fn error_classifications() {
        assert_eq!(
            parse_refresh_response(400, r#"{"error":"invalid_grant"}"#, at(0)),
            Err(RefreshError::InvalidGrant)
        );
        assert_eq!(
            parse_refresh_response(400, r#"{"error":"invalid_client"}"#, at(0)),
            Err(RefreshError::InvalidClient)
        );
        assert_eq!(
            parse_refresh_response(400, r#"{"error":"unauthorized_client"}"#, at(0)),
            Err(RefreshError::InvalidClient)
        );
        assert_eq!(
            parse_refresh_response(401, "", at(0)),
            Err(RefreshError::InvalidClient)
        );
        assert_eq!(
            parse_refresh_response(401, r#"{"error":"invalid_grant"}"#, at(0)),
            Err(RefreshError::InvalidGrant)
        );
        assert_eq!(
            parse_refresh_response(400, r#"{"error":"invalid_scope"}"#, at(0)),
            Err(RefreshError::Failed("HTTP 400: invalid_scope".into()))
        );
        assert_eq!(
            parse_refresh_response(400, "not json", at(0)),
            Err(RefreshError::Failed("HTTP 400".into()))
        );
        assert_eq!(
            parse_refresh_response(429, "", at(0)),
            Err(RefreshError::RetryLater)
        );
        assert_eq!(
            parse_refresh_response(503, "", at(0)),
            Err(RefreshError::RetryLater)
        );
        assert_eq!(
            parse_refresh_response(404, "", at(0)),
            Err(RefreshError::Failed("HTTP 404".into()))
        );
    }

    #[test]
    fn malformed_200_bodies() {
        for body in [
            "not json",
            "[]",
            "{}",
            r#"{"access_token":""}"#,
            r#"{"access_token":5}"#,
            r#"{"access_token":"at","expires_in":-1}"#,
            r#"{"access_token":"at","expires_in":1.5}"#,
            r#"{"access_token":"at","refresh_token":123}"#,
        ] {
            assert!(
                matches!(
                    parse_refresh_response(200, body, at(0)),
                    Err(RefreshError::Malformed(_))
                ),
                "{body}"
            );
        }
    }

    #[test]
    fn debug_redacts_tokens_and_secret() {
        let req = RefreshRequest {
            refresh_token: "secret-rt".into(),
            scope: Some("openid".into()),
            client: ClientAuth::Basic {
                client_id: "cid".into(),
                client_secret: "hunter2".into(),
            },
        };
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("secret-rt"));
        assert!(!req_dbg.contains("hunter2"));
        assert!(req_dbg.contains("<redacted>"));

        let res = parse_refresh_response(
            200,
            r#"{"access_token":"secret-at","refresh_token":"secret-rt2","id_token":"secret-idt"}"#,
            at(0),
        )
        .unwrap();
        let res_dbg = format!("{res:?}");
        assert!(!res_dbg.contains("secret-at"));
        assert!(!res_dbg.contains("secret-rt2"));
        assert!(!res_dbg.contains("secret-idt"));
        assert!(res_dbg.contains("<redacted>"));
    }
}
