//! Pure OIDC ID-token parsing and claim validation.
//!
//! No I/O and no clock reads: the caller passes `now`. This crate splits the
//! compact JWT, enforces the algorithm allowlist (never `none`), and checks
//! `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `sub` and `nonce`. It does NOT
//! verify the signature: the caller fetches the JWKS key named by
//! [`Header::kid`] and verifies [`Parts::signing_input`] against
//! [`Parts::signature`] with [`Header::alg`], and only then trusts the claims.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// Largest accepted compact token.
pub const MAX_TOKEN_LEN: usize = 16 * 1024;
/// Largest accepted clock-skew leeway.
pub const MAX_LEEWAY: Duration = Duration::from_secs(300);

/// Why a token was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Token longer than [`MAX_TOKEN_LEN`].
    TooLarge,
    /// Not three dot-separated base64url segments.
    Malformed,
    /// Header or payload is not a JSON object.
    NotJson,
    /// `alg` is missing, `none`, or not in the allowlist.
    Algorithm,
    /// A required claim is missing or has the wrong type or an empty value.
    BadClaim(&'static str),
    /// `iss` differs from the configured issuer.
    Issuer,
    /// The client id is not in `aud`, or `azp` is missing or wrong.
    Audience,
    /// Expired (`exp`).
    Expired,
    /// Not yet valid (`nbf`) or issued in the future (`iat`).
    NotYetValid,
    /// `nonce` missing or different from the one sent.
    Nonce,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLarge => f.write_str("token too large"),
            Error::Malformed => f.write_str("malformed token"),
            Error::NotJson => f.write_str("token header or payload is not a JSON object"),
            Error::Algorithm => f.write_str("signing algorithm not allowed"),
            Error::BadClaim(n) => write!(f, "missing or invalid claim `{n}`"),
            Error::Issuer => f.write_str("issuer mismatch"),
            Error::Audience => f.write_str("audience mismatch"),
            Error::Expired => f.write_str("token expired"),
            Error::NotYetValid => f.write_str("token not yet valid"),
            Error::Nonce => f.write_str("nonce mismatch"),
        }
    }
}

impl std::error::Error for Error {}

/// The three decoded segments of a compact JWT.
#[derive(Clone, PartialEq, Eq)]
pub struct Parts<'a> {
    /// Decoded header JSON.
    pub header: Vec<u8>,
    /// Decoded payload JSON.
    pub payload: Vec<u8>,
    /// Decoded signature bytes.
    pub signature: Vec<u8>,
    /// `header_b64 "." payload_b64`: the bytes the signature covers.
    pub signing_input: &'a str,
}

impl fmt::Debug for Parts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Parts").finish_non_exhaustive()
    }
}

/// Split and base64url-decode a compact JWT. Signature is not checked.
pub fn split(token: &str) -> Result<Parts<'_>, Error> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(Error::TooLarge);
    }
    let mut it = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (it.next(), it.next(), it.next(), it.next()) else {
        return Err(Error::Malformed);
    };
    if h.is_empty() || p.is_empty() || s.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(Parts {
        header: b64url_decode(h)?,
        payload: b64url_decode(p)?,
        signature: b64url_decode(s)?,
        signing_input: &token[..h.len() + 1 + p.len()],
    })
}

/// Unpadded base64url (RFC 4648 §5) decoding; padding and other characters
/// are rejected.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(Error::Malformed),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // A single leftover sextet cannot encode a byte; leftover bits must be 0.
    if bits >= 6 || acc != 0 {
        return Err(Error::Malformed);
    }
    Ok(out)
}

/// Signing algorithms the caller may allow. `none` and HMAC are not here on
/// purpose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
    /// ECDSA P-256 with SHA-256.
    Es256,
    /// EdDSA (Ed25519).
    EdDsa,
}

impl Alg {
    fn from_name(s: &str) -> Option<Alg> {
        match s {
            "RS256" => Some(Alg::Rs256),
            "ES256" => Some(Alg::Es256),
            "EdDSA" => Some(Alg::EdDsa),
            _ => None,
        }
    }
}

/// A validated header: which key and algorithm to verify with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The (allowlisted) algorithm.
    pub alg: Alg,
    /// JWKS key id, if the header names one.
    pub kid: Option<String>,
}

/// What the broker expects of the token.
#[derive(Debug, Clone)]
pub struct Validation<'a> {
    /// Exact expected `iss`.
    pub issuer: &'a str,
    /// Our OAuth client id: must be in `aud` (and be `azp` if present).
    pub client_id: &'a str,
    /// Algorithms accepted; empty rejects everything.
    pub algorithms: &'a [Alg],
    /// The nonce sent in the authorization request, if one was.
    pub nonce: Option<&'a str>,
    /// Current time, from the caller.
    pub now: SystemTime,
    /// Clock skew tolerated (capped at [`MAX_LEEWAY`]).
    pub leeway: Duration,
}

/// The claims the broker uses, after validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// Issuer.
    pub iss: String,
    /// Subject: the stable account id at the issuer.
    pub sub: String,
    /// Expiry, seconds since the epoch.
    pub exp: u64,
    /// Issue time, seconds since the epoch.
    pub iat: u64,
    /// `preferred_username`, if present.
    pub preferred_username: Option<String>,
    /// `email`, if present.
    pub email: Option<String>,
    /// `email_verified`. False unless the token has the JSON value `true`.
    pub email_verified: bool,
    /// Google Workspace `hd`, if present.
    pub hd: Option<String>,
    /// `groups`; empty if absent.
    pub groups: Vec<String>,
}

fn object(bytes: &[u8]) -> Result<serde_json::Map<String, Value>, Error> {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(Error::NotJson),
    }
}

/// Validate the decoded header against the algorithm allowlist.
pub fn validate_header(header: &[u8], allowed: &[Alg]) -> Result<Header, Error> {
    let m = object(header)?;
    let alg = m
        .get("alg")
        .and_then(Value::as_str)
        .and_then(Alg::from_name)
        .filter(|a| allowed.contains(a))
        .ok_or(Error::Algorithm)?;
    // RFC 7515 §4.1.11: we understand no `crit` extensions, so any is fatal.
    if m.get("crit").is_some_and(|v| !v.is_null()) {
        return Err(Error::BadClaim("crit"));
    }
    let kid = match m.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => return Err(Error::BadClaim("kid")),
    };
    Ok(Header { alg, kid })
}

fn num(m: &serde_json::Map<String, Value>, name: &'static str) -> Result<Option<u64>, Error> {
    match m.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .or_else(|| {
                // Some providers send whole-number floats.
                v.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0 && f.fract() == 0.0 && *f < 9e15)
                    .map(|f| f as u64)
            })
            .map(Some)
            .ok_or(Error::BadClaim(name)),
    }
}

/// Optional string claim: absent, `null` and `""` all mean "not provided".
fn lenient(
    m: &serde_json::Map<String, Value>,
    name: &'static str,
) -> Result<Option<String>, Error> {
    match m.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        _ => string(m, name),
    }
}

fn string(m: &serde_json::Map<String, Value>, name: &'static str) -> Result<Option<String>, Error> {
    match m.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(Error::BadClaim(name)),
    }
}

/// Optional list of strings: absent and `null` mean none.
fn strings(m: &serde_json::Map<String, Value>, name: &'static str) -> Result<Vec<String>, Error> {
    match m.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().map(str::to_owned).ok_or(Error::BadClaim(name)))
            .collect(),
        Some(_) => Err(Error::BadClaim(name)),
    }
}

/// Validate the decoded payload. Call only after the signature verified.
pub fn validate_claims(payload: &[u8], v: &Validation<'_>) -> Result<Claims, Error> {
    let m = object(payload)?;
    let now = v
        .now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::BadClaim("now"))?
        .as_secs();
    let leeway = v.leeway.min(MAX_LEEWAY).as_secs();

    let iss = string(&m, "iss")?.ok_or(Error::BadClaim("iss"))?;
    if iss != v.issuer {
        return Err(Error::Issuer);
    }

    let auds: Vec<&str> = match m.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| x.as_str().ok_or(Error::BadClaim("aud")))
            .collect::<Result<_, _>>()?,
        _ => return Err(Error::BadClaim("aud")),
    };
    if !auds.contains(&v.client_id) {
        return Err(Error::Audience);
    }
    match string(&m, "azp")? {
        Some(azp) if azp != v.client_id => return Err(Error::Audience),
        None if auds.len() > 1 => return Err(Error::Audience),
        _ => {}
    }

    let exp = num(&m, "exp")?.ok_or(Error::BadClaim("exp"))?;
    if exp.saturating_add(leeway) <= now {
        return Err(Error::Expired);
    }
    let iat = num(&m, "iat")?.ok_or(Error::BadClaim("iat"))?;
    if iat > now.saturating_add(leeway) {
        return Err(Error::NotYetValid);
    }
    if let Some(nbf) = num(&m, "nbf")?
        && nbf > now.saturating_add(leeway)
    {
        return Err(Error::NotYetValid);
    }

    if let Some(want) = v.nonce
        && m.get("nonce").and_then(Value::as_str) != Some(want)
    {
        return Err(Error::Nonce);
    }

    Ok(Claims {
        iss,
        sub: string(&m, "sub")?.ok_or(Error::BadClaim("sub"))?,
        exp,
        iat,
        preferred_username: lenient(&m, "preferred_username")?,
        email: lenient(&m, "email")?,
        email_verified: m.get("email_verified") == Some(&Value::Bool(true)),
        hd: lenient(&m, "hd")?,
        groups: strings(&m, "groups")?,
    })
}

#[cfg(test)]
mod tests;
