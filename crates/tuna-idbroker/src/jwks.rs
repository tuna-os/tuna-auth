//! ID-token signatures, against the provider's JSON Web Key Set (RFC 7517).

use std::fmt;

use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use serde_json::Value;
use tuna_auth_idtoken::{Alg, Header, Parts, b64url_decode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a key set.
    Malformed,
    /// No key, or more than one, fits the token's header.
    NoKey,
    /// The signature does not verify.
    Signature,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed key set",
            Self::NoKey => "no single key for the token",
            Self::Signature => "bad token signature",
        })
    }
}

impl std::error::Error for Error {}

/// Whether `key` may verify a signature made with `alg`.
fn fits(key: &Value, alg: Alg) -> bool {
    let (kty, crv, name) = match alg {
        Alg::Rs256 => ("RSA", None, "RS256"),
        Alg::Es256 => ("EC", Some("P-256"), "ES256"),
        Alg::EdDsa => ("OKP", Some("Ed25519"), "EdDSA"),
    };
    let is = |field: &str, want: &str| key.get(field).and_then(Value::as_str) == Some(want);
    let absent_or = |field: &str, want: &str| key.get(field).is_none() || is(field, want);
    is("kty", kty)
        && crv.is_none_or(|c| is("crv", c))
        && absent_or("use", "sig")
        && absent_or("alg", name)
        && key.get("key_ops").is_none_or(|ops| {
            ops.as_array()
                .is_some_and(|a| a.iter().any(|o| o == "verify"))
        })
}

fn bytes(key: &Value, field: &str) -> Result<Vec<u8>, Error> {
    key.get(field)
        .and_then(Value::as_str)
        .and_then(|s| b64url_decode(s).ok())
        .ok_or(Error::Malformed)
}

/// Verify `parts` with the key of `jwks` that `header` names. Without a
/// `kid`, only one key of the set may fit the algorithm.
pub fn verify(jwks: &[u8], header: &Header, parts: &Parts<'_>) -> Result<(), Error> {
    let set: Value = serde_json::from_slice(jwks).map_err(|_| Error::Malformed)?;
    let keys = set
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(Error::Malformed)?;
    let mut candidates = keys.iter().filter(|k| {
        fits(k, header.alg)
            && header
                .kid
                .as_deref()
                .is_none_or(|kid| k.get("kid").and_then(Value::as_str) == Some(kid))
    });
    let (Some(key), None) = (candidates.next(), candidates.next()) else {
        return Err(Error::NoKey);
    };
    let message = parts.signing_input.as_bytes();
    let signature = &parts.signature;
    match header.alg {
        Alg::Rs256 => RsaPublicKeyComponents {
            n: bytes(key, "n")?,
            e: bytes(key, "e")?,
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature),
        Alg::Es256 => {
            // An uncompressed point.
            let point = [vec![4], bytes(key, "x")?, bytes(key, "y")?].concat();
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point).verify(message, signature)
        }
        Alg::EdDsa => UnparsedPublicKey::new(&ED25519, bytes(key, "x")?).verify(message, signature),
    }
    .map_err(|_| Error::Signature)
}
