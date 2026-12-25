//! Pure parsing and verification for the local passkey factor
//! (docs/passkey-sign-in.md, implementation slice 1).
//!
//! No I/O, no clock and no randomness: the caller draws the challenge, talks
//! to the security key and stores the [`Credential`]. Every input is treated
//! as hostile: parsing is size-capped and returns an [`Error`] instead of
//! panicking. Attestation is not verified, as the design says.
//!
//! Only `tuna-auth-offline` uses this crate so far, and passkey is never
//! offered.

use std::fmt;

use ciborium::Value;
use ring::digest::{SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};

/// The RP ID every passkey is made for. No web origin can claim it.
pub const RP_ID: &str = "tuna-auth.invalid";
/// Largest accepted authenticator data, and COSE key.
pub const MAX_AUTH_DATA_LEN: usize = 4096;
/// Largest accepted credential ID (WebAuthn's limit).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// User present.
const FLAG_UP: u8 = 0x01;
/// User verified.
const FLAG_UV: u8 = 0x04;
/// Attested credential data follows.
const FLAG_AT: u8 = 0x40;
/// Extension data follows.
const FLAG_ED: u8 = 0x80;
/// Nesting allowed in a COSE key or the extension map.
const CBOR_DEPTH: usize = 8;

/// Why parsing or verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Input longer than [`MAX_AUTH_DATA_LEN`].
    TooLarge,
    /// The input ends inside a field.
    Truncated,
    /// Bytes follow that the flags do not account for.
    TrailingBytes,
    /// Invalid or too deeply nested CBOR, or not a map where one is required.
    Cbor,
    /// A COSE key repeats a map key.
    DuplicateKey,
    /// Not an ES256 (P-256) or EdDSA (Ed25519) COSE key.
    UnsupportedKey,
    /// Credential ID empty, over [`MAX_CREDENTIAL_ID_LEN`], or not the stored
    /// one.
    CredentialId,
    /// Enrolment data without attested credential data.
    NoCredential,
    /// The RP ID hash is not that of [`RP_ID`].
    RpId,
    /// The UP flag is not set.
    UserPresence,
    /// The UV flag is not set.
    UserVerification,
    /// The signature does not verify.
    Signature,
    /// The signature counter did not increase: a possible clone. Only returned
    /// for an assertion that passed every other check.
    Counter,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::TooLarge => "data too large",
            Error::Truncated => "truncated data",
            Error::TrailingBytes => "unexpected trailing bytes",
            Error::Cbor => "invalid CBOR",
            Error::DuplicateKey => "duplicate COSE map key",
            Error::UnsupportedKey => "unsupported public key",
            Error::CredentialId => "unacceptable credential ID",
            Error::NoCredential => "no attested credential data",
            Error::RpId => "RP ID mismatch",
            Error::UserPresence => "user presence not asserted",
            Error::UserVerification => "user not verified",
            Error::Signature => "bad signature",
            Error::Counter => "signature counter did not increase",
        })
    }
}

impl std::error::Error for Error {}

/// A public key with its algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// ES256: the uncompressed P-256 point, `0x04 || x || y`.
    Es256([u8; 65]),
    /// EdDSA: the Ed25519 public key.
    EdDsa([u8; 32]),
}

/// Parsed authenticator data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthData<'a> {
    /// SHA-256 of the RP ID.
    pub rp_id_hash: [u8; 32],
    /// The flags byte.
    pub flags: u8,
    /// The signature counter.
    pub counter: u32,
    /// Present when the AT flag is set.
    pub attested: Option<Attested<'a>>,
}

/// Attested credential data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested<'a> {
    /// The authenticator model.
    pub aaguid: [u8; 16],
    /// The new credential's ID.
    pub credential_id: &'a [u8],
    /// The new credential's public key.
    pub public_key: PublicKey,
}

/// What is stored for an enrolled passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// Credential ID.
    pub id: Vec<u8>,
    /// Public key and algorithm.
    pub public_key: PublicKey,
    /// Last accepted signature counter.
    pub counter: u32,
}

/// What the security key returned for one challenge.
#[derive(Debug, Clone, Copy)]
pub struct Assertion<'a> {
    /// ID of the credential that signed.
    pub credential_id: &'a [u8],
    /// Raw authenticator data.
    pub authenticator_data: &'a [u8],
    /// ES256: ASN.1 DER. EdDSA: the 64 raw bytes.
    pub signature: &'a [u8],
}

/// Splits `N` bytes off the front of `input`.
fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], Error> {
    let (head, tail) = input.split_first_chunk::<N>().ok_or(Error::Truncated)?;
    *input = tail;
    Ok(*head)
}

/// Reads one CBOR map off the front of `input`.
fn take_map(input: &mut &[u8]) -> Result<Vec<(Value, Value)>, Error> {
    ciborium::de::from_reader_with_recursion_limit::<Value, _>(input, CBOR_DEPTH)
        .ok()
        .and_then(|v| v.into_map().ok())
        .ok_or(Error::Cbor)
}

fn take_cose_key(input: &mut &[u8]) -> Result<PublicKey, Error> {
    let mut entries: Vec<(i128, Value)> = Vec::new();
    for (key, value) in take_map(input)? {
        let key = i128::from(key.as_integer().ok_or(Error::UnsupportedKey)?);
        if entries.iter().any(|(k, _)| *k == key) {
            return Err(Error::DuplicateKey);
        }
        entries.push((key, value));
    }
    let get = |label| entries.iter().find(|(k, _)| *k == label).map(|(_, v)| v);
    let int = |label| get(label).and_then(Value::as_integer).map(i128::from);
    let coordinate = |label| -> Result<[u8; 32], Error> {
        get(label)
            .and_then(Value::as_bytes)
            .and_then(|b| b.as_slice().try_into().ok())
            .ok_or(Error::UnsupportedKey)
    };
    // Labels: 1 kty, 3 alg, -1 crv, -2 x, -3 y. No other parameter is allowed.
    match (int(1), int(3), int(-1), entries.len()) {
        (Some(2), Some(-7), Some(1), 5) => {
            let mut point = [0x04; 65];
            point[1..33].copy_from_slice(&coordinate(-2)?);
            point[33..].copy_from_slice(&coordinate(-3)?);
            Ok(PublicKey::Es256(point))
        }
        (Some(1), Some(-8), Some(6), 4) => Ok(PublicKey::EdDsa(coordinate(-2)?)),
        _ => Err(Error::UnsupportedKey),
    }
}

/// Parses a COSE public key that fills `input` exactly.
pub fn parse_cose_key(mut input: &[u8]) -> Result<PublicKey, Error> {
    if input.len() > MAX_AUTH_DATA_LEN {
        return Err(Error::TooLarge);
    }
    let key = take_cose_key(&mut input)?;
    if !input.is_empty() {
        return Err(Error::TrailingBytes);
    }
    Ok(key)
}

/// Parses authenticator data (WebAuthn §6.1).
pub fn parse_authenticator_data(mut input: &[u8]) -> Result<AuthData<'_>, Error> {
    if input.len() > MAX_AUTH_DATA_LEN {
        return Err(Error::TooLarge);
    }
    let rp_id_hash = take(&mut input)?;
    let [flags] = take(&mut input)?;
    let counter = u32::from_be_bytes(take(&mut input)?);
    let attested = if flags & FLAG_AT != 0 {
        let aaguid = take(&mut input)?;
        let len = usize::from(u16::from_be_bytes(take(&mut input)?));
        if len == 0 || len > MAX_CREDENTIAL_ID_LEN {
            return Err(Error::CredentialId);
        }
        let (credential_id, rest) = input.split_at_checked(len).ok_or(Error::Truncated)?;
        input = rest;
        Some(Attested {
            aaguid,
            credential_id,
            public_key: take_cose_key(&mut input)?,
        })
    } else {
        None
    };
    if flags & FLAG_ED != 0 {
        take_map(&mut input)?;
    }
    if !input.is_empty() {
        return Err(Error::TrailingBytes);
    }
    Ok(AuthData {
        rp_id_hash,
        flags,
        counter,
        attested,
    })
}

/// The checks enrolment and assertions share: RP ID hash, UP and UV.
fn check_rp_and_user(data: &AuthData<'_>) -> Result<(), Error> {
    if data.rp_id_hash != digest(&SHA256, RP_ID.as_bytes()).as_ref() {
        Err(Error::RpId)
    } else if data.flags & FLAG_UP == 0 {
        Err(Error::UserPresence)
    } else if data.flags & FLAG_UV == 0 {
        Err(Error::UserVerification)
    } else {
        Ok(())
    }
}

/// Checks the authenticator data of a `makeCredential` (design, Enrolment
/// step 4) and returns what to store.
pub fn check_enrolment(authenticator_data: &[u8]) -> Result<Credential, Error> {
    let data = parse_authenticator_data(authenticator_data)?;
    check_rp_and_user(&data)?;
    let attested = data.attested.ok_or(Error::NoCredential)?;
    Ok(Credential {
        id: attested.credential_id.to_vec(),
        public_key: attested.public_key,
        counter: data.counter,
    })
}

/// Verifies an assertion made for `challenge` against the `stored` credential
/// (design, Assertion verification) and returns the new counter.
///
/// The caller must draw a fresh random `challenge` for every attempt, send its
/// SHA-256 to the key as `clientDataHash`, and compare-and-write the counter
/// under the store's lock before it reports success.
pub fn verify_assertion(
    stored: &Credential,
    challenge: &[u8; 32],
    assertion: &Assertion<'_>,
) -> Result<u32, Error> {
    if assertion.credential_id != stored.id {
        return Err(Error::CredentialId);
    }
    let data = parse_authenticator_data(assertion.authenticator_data)?;
    check_rp_and_user(&data)?;

    let mut message = assertion.authenticator_data.to_vec();
    message.extend_from_slice(digest(&SHA256, challenge).as_ref());
    match &stored.public_key {
        PublicKey::Es256(key) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key)
            .verify(&message, assertion.signature),
        PublicKey::EdDsa(key) => {
            UnparsedPublicKey::new(&ED25519, key).verify(&message, assertion.signature)
        }
    }
    .map_err(|_| Error::Signature)?;

    if (stored.counter != 0 || data.counter != 0) && data.counter <= stored.counter {
        return Err(Error::Counter);
    }
    Ok(data.counter)
}
