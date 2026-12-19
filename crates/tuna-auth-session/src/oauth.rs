//! Shared OAuth 2.0 client authentication and HTTP form/Basic encoding.

use std::fmt;

/// How the client authenticates to an OAuth 2.0 endpoint.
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

impl ClientAuth {
    /// The `Authorization` header value, for confidential clients (RFC 6749 2.3.1:
    /// id and secret are form-urlencoded before Basic encoding).
    pub(crate) fn authorization_header(&self) -> Option<String> {
        match self {
            Self::Public { .. } => None,
            Self::Basic {
                client_id,
                client_secret,
            } => {
                let cred = format!("{}:{}", form_encode(client_id), form_encode(client_secret));
                Some(format!("Basic {}", base64(cred.as_bytes())))
            }
        }
    }

    /// Appends `&client_id=...` to `body` when the client is public.
    pub(crate) fn append_public_client_id(&self, body: &mut String) {
        if let Self::Public { client_id } = self {
            body.push_str("&client_id=");
            body.push_str(&form_encode(client_id));
        }
    }
}

/// application/x-www-form-urlencoded encoding (space becomes `+`).
pub(crate) fn form_encode(s: &str) -> String {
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

pub(crate) fn base64(data: &[u8]) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_padding() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b""), "");
    }
}
