//! RFC 7009 token revocation: request building and response classification.
//! No I/O; the broker performs the HTTP call.

use crate::json;
use std::fmt;

/// Which kind of token is being revoked (`token_type_hint`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTypeHint {
    RefreshToken,
    AccessToken,
}

impl TokenTypeHint {
    fn as_str(self) -> &'static str {
        match self {
            Self::RefreshToken => "refresh_token",
            Self::AccessToken => "access_token",
        }
    }
}

/// How the client authenticates to the revocation endpoint.
#[derive(Clone, PartialEq, Eq)]
pub enum ClientAuth {
    /// Public client: `client_id` goes in the form body.
    Public { client_id: String },
    /// Confidential client: HTTP Basic.
    Basic {
        client_id: String,
        client_secret: String,
    },
}

impl fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Public { client_id } => f
                .debug_struct("Public")
                .field("client_id", client_id)
                .finish(),
            Self::Basic { client_id, .. } => f
                .debug_struct("Basic")
                .field("client_id", client_id)
                .field("client_secret", &"<redacted>")
                .finish(),
        }
    }
}

/// An RFC 7009 revocation request.
#[derive(Clone, PartialEq, Eq)]
pub struct RevocationRequest {
    pub token: String,
    pub token_type_hint: TokenTypeHint,
    pub client: ClientAuth,
}

impl fmt::Debug for RevocationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationRequest")
            .field("token", &"<redacted>")
            .field("token_type_hint", &self.token_type_hint)
            .field("client", &self.client)
            .finish()
    }
}

/// application/x-www-form-urlencoded encoding (space becomes `+`).
fn form_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                o.push(b as char)
            }
            b' ' => o.push('+'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                o.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

impl RevocationRequest {
    /// The form body. `client_id` appears only for a public client.
    pub fn form_body(&self) -> String {
        let mut b = format!(
            "token={}&token_type_hint={}",
            form_encode(&self.token),
            self.token_type_hint.as_str()
        );
        if let ClientAuth::Public { client_id } = &self.client {
            b.push_str("&client_id=");
            b.push_str(&form_encode(client_id));
        }
        b
    }

    /// The `Authorization` header value, for confidential clients (RFC 6749 2.3.1:
    /// id and secret are form-urlencoded before Basic encoding).
    pub fn authorization_header(&self) -> Option<String> {
        match &self.client {
            ClientAuth::Public { .. } => None,
            ClientAuth::Basic {
                client_id,
                client_secret,
            } => {
                let cred = format!("{}:{}", form_encode(client_id), form_encode(client_secret));
                Some(format!("Basic {}", base64(cred.as_bytes())))
            }
        }
    }
}

/// What the broker should do after the revocation endpoint replied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationOutcome {
    /// Revoked, or the token was already invalid (RFC 7009 2.2).
    Revoked,
    /// Server unavailable (503 or other 5xx); try again later.
    RetryLater,
    /// The endpoint does not support this token type; try the other hint.
    UnsupportedTokenType,
    Failed(String),
}

/// Classifies a revocation endpoint response.
pub fn revocation_outcome(status: u16, body: &str) -> RevocationOutcome {
    match status {
        200 => RevocationOutcome::Revoked,
        500..=599 => RevocationOutcome::RetryLater,
        400 => {
            let err = json::parse(body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str().map(str::to_owned)));
            match err.as_deref() {
                Some("unsupported_token_type") => RevocationOutcome::UnsupportedTokenType,
                Some(e) => RevocationOutcome::Failed(format!("HTTP 400: {e}")),
                None => RevocationOutcome::Failed("HTTP 400".into()),
            }
        }
        s => RevocationOutcome::Failed(format!("HTTP {s}")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn req(client: ClientAuth) -> RevocationRequest {
        RevocationRequest {
            token: "a b&c=d/é+%".into(),
            token_type_hint: TokenTypeHint::RefreshToken,
            client,
        }
    }

    fn public() -> ClientAuth {
        ClientAuth::Public {
            client_id: "tuna one".into(),
        }
    }

    #[test]
    fn form_encodes_reserved_characters() {
        assert_eq!(
            req(public()).form_body(),
            "token=a+b%26c%3Dd%2F%C3%A9%2B%25&token_type_hint=refresh_token&client_id=tuna+one"
        );
    }

    #[test]
    fn client_id_only_in_body_for_public() {
        let basic = ClientAuth::Basic {
            client_id: "id".into(),
            client_secret: "s".into(),
        };
        let r = req(basic);
        assert!(!r.form_body().contains("client_id"));
        assert!(req(public()).authorization_header().is_none());
    }

    #[test]
    fn access_token_hint() {
        let mut r = req(public());
        r.token_type_hint = TokenTypeHint::AccessToken;
        assert!(r.form_body().contains("token_type_hint=access_token"));
    }

    #[test]
    fn basic_header_encodes_colon_in_secret() {
        let r = req(ClientAuth::Basic {
            client_id: "id".into(),
            client_secret: "se:cret".into(),
        });
        // base64("id:se%3Acret")
        assert_eq!(r.authorization_header().unwrap(), "Basic aWQ6c2UlM0FjcmV0");
    }

    #[test]
    fn base64_padding() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b""), "");
    }

    #[test]
    fn outcome_branches() {
        assert_eq!(revocation_outcome(200, ""), RevocationOutcome::Revoked);
        assert_eq!(revocation_outcome(503, ""), RevocationOutcome::RetryLater);
        assert_eq!(revocation_outcome(500, ""), RevocationOutcome::RetryLater);
        assert_eq!(
            revocation_outcome(400, r#"{"error":"unsupported_token_type"}"#),
            RevocationOutcome::UnsupportedTokenType
        );
        assert_eq!(
            revocation_outcome(400, r#"{"error":"invalid_request"}"#),
            RevocationOutcome::Failed("HTTP 400: invalid_request".into())
        );
        assert_eq!(
            revocation_outcome(400, "not json"),
            RevocationOutcome::Failed("HTTP 400".into())
        );
        assert_eq!(
            revocation_outcome(401, ""),
            RevocationOutcome::Failed("HTTP 401".into())
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let r = req(ClientAuth::Basic {
            client_id: "id".into(),
            client_secret: "hunter2".into(),
        });
        let d = format!("{r:?}");
        assert!(!d.contains("hunter2"));
        assert!(!d.contains("a b&c"));
        assert!(d.contains("<redacted>"));
    }
}
