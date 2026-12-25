//! Offline verifier for the local password and PIN lock-screen factors, and
//! the stored passkey.
//!
//! Core policy and verifier logic is pure: no sockets, no file I/O, and no
//! clock reads (the caller passes `now`). Only [`OfflineStore`] touches files.
//! The optional `tpm` feature adds a
//! TPM-backed [`Sealer`]. The broker passes bytes in and persists the bytes
//! [`Verifier::to_bytes`] returns. Guesses go through [`attempt`], which asks
//! the [`tuna_auth_lockout::Limiter`] before it spends an Argon2id hash.
//! [`OfflineRecord`] joins these into the per-user state the broker stores,
//! with enrolment and the password, PIN and passkey checks, and
//! [`OfflineStore`] keeps it on disk. Nothing offers a passkey yet. [`OfflineAuth`] pairs that store with the configured sealer; it
//! is what the broker calls.
//!
//! Blob layout: `[version: u8][factor: u8][PHC string, UTF-8]`. Only
//! Argon2id v19 with parameters at or above the [`Floor`] is accepted.
//!
//! Secrets are only ever borrowed; this crate makes no copy of them that
//! would need wiping. The Argon2 working memory is allocated here and wiped
//! after each hash.

use std::fmt;
use std::time::{Duration, SystemTime};

use argon2::password_hash::{Output, ParamsString, PasswordHash, SaltString};
use argon2::{Algorithm, Argon2, Block, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use tuna_auth_lockout::{Gate, Limiter, Policy};
use zeroize::Zeroize;

/// Largest blob [`Verifier::from_bytes`] looks at.
pub const MAX_BLOB: usize = 4096;
/// Blob format version.
pub const VERSION: u8 = 1;
/// Largest sealed verifier blob.
pub const MAX_SEALED_BLOB: usize = MAX_BLOB + 1 + 12 + 16;
/// Largest sealed blob of any sealer: room for the TPM's key objects too.
pub const MAX_STORED_BLOB: usize = MAX_BLOB + 2048;
/// Default maximum age of an offline cache entry, in days.
pub const DEFAULT_OFFLINE_MAX_DAYS: u32 = 14;
const SOFT_SEAL_VERSION: u8 = 1;
const SOFT_SEAL_AAD: &[u8] = b"tuna-auth-offline soft sealer v1";
/// Largest lane count Argon2 accepts (2^24 - 1).
const MAX_LANES: u32 = 0xFF_FFFF;
/// Salt length in bytes.
pub const SALT_LEN: usize = 16;

/// Errors returned by a sealer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The plaintext or sealed blob exceeds the supported size.
    TooLarge,
    /// The random source failed while creating a nonce.
    Random,
    /// The blob is malformed, uses an unknown version, or failed authentication.
    InvalidBlob,
    /// The TPM is unavailable or rejected an operation.
    Tpm,
    /// The PIN is empty, too long, or contains a NUL byte. Nothing was tried.
    UnusablePin,
    /// The TPM rejected the PIN and counted the failure.
    WrongPin,
    /// The TPM is in dictionary-attack lockout; the PIN was not checked.
    LockedOut,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealError::TooLarge => "sealed blob too large",
            SealError::Random => "could not generate sealing nonce",
            SealError::InvalidBlob => "invalid sealed blob",
            SealError::Tpm => "TPM operation failed",
            SealError::UnusablePin => "unusable PIN",
            SealError::WrongPin => "wrong PIN",
            SealError::LockedOut => "TPM is in dictionary-attack lockout",
        })
    }
}

impl std::error::Error for SealError {}

mod passkey;
pub use passkey::{PasskeyAttempt, PasskeyOutcome};
mod record;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod test_key;
pub use record::{
    CheckOutcome, EnrollError, HsmType, OfflineRecord, OfflineSealer, RecordError, SealerError,
};
mod service;
pub use service::{OfflineAuth, OfflineAuthError};
mod store;
pub use store::{Enrolled, OfflineStore, StoreError};
#[cfg(feature = "tpm")]
mod tpm;
#[cfg(feature = "tpm")]
pub use tpm::TpmSealer;

/// Authenticated encryption interface for offline verifier blobs.
pub trait Sealer {
    /// Encrypt and authenticate a verifier blob.
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError>;

    /// Authenticate and decrypt a verifier blob.
    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError>;

    /// Whether this sealer provides hardware dictionary-attack lockout.
    fn hardware_lockout(&self) -> bool;
}

/// Software sealer using ChaCha20-Poly1305 and a caller-managed 256-bit key.
///
/// Unlike a TPM-backed implementation, this only protects the blob when the
/// key is kept separately from it. It does not provide hardware lockout.
pub struct SoftSealer {
    key: [u8; 32],
}

impl SoftSealer {
    /// Create a sealer from a key supplied by the caller.
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }
}

impl fmt::Debug for SoftSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftSealer").finish_non_exhaustive()
    }
}

impl Drop for SoftSealer {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Sealer for SoftSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        if plaintext.len() > MAX_BLOB {
            return Err(SealError::TooLarge);
        }
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| SealError::Random)?;
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: SOFT_SEAL_AAD,
                },
            )
            .map_err(|_| SealError::InvalidBlob)?;
        let mut sealed = Vec::with_capacity(1 + nonce.len() + ciphertext.len());
        sealed.push(SOFT_SEAL_VERSION);
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        if sealed.len() > MAX_SEALED_BLOB {
            return Err(SealError::TooLarge);
        }
        if sealed.len() < 1 + 12 + 16 || sealed[0] != SOFT_SEAL_VERSION {
            return Err(SealError::InvalidBlob);
        }
        let nonce = Nonce::from_slice(&sealed[1..13]);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &sealed[13..],
                    aad: SOFT_SEAL_AAD,
                },
            )
            .map_err(|_| SealError::InvalidBlob)
    }

    fn hardware_lockout(&self) -> bool {
        false
    }
}

/// Whether a PIN may be offered with this sealer.
///
/// A PIN is short enough to brute-force from a stolen verifier unless the
/// sealer provides hardware dictionary-attack lockout.
pub fn pin_allowed(sealer: &impl Sealer) -> bool {
    sealer.hardware_lockout()
}

/// Persisted metadata for a user's offline verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineCache {
    last_verified_online: SystemTime,
    sealed_verifier: Vec<u8>,
}

impl OfflineCache {
    /// Create cache metadata from the last successful online check and its
    /// sealed verifier.
    pub fn new(last_verified_online: SystemTime, sealed_verifier: Vec<u8>) -> Self {
        Self {
            last_verified_online,
            sealed_verifier,
        }
    }

    /// Whether this cache may be used at `now`, including the exact expiry
    /// boundary. A future timestamp fails closed.
    pub fn is_valid_at(&self, now: SystemTime, offline_max_days: u32) -> bool {
        is_fresh(self.last_verified_online, now, offline_max_days)
    }

    /// Time of the last successful online check.
    pub fn last_verified_online(&self) -> SystemTime {
        self.last_verified_online
    }

    /// The sealed verifier blob.
    pub fn sealed_verifier(&self) -> &[u8] {
        &self.sealed_verifier
    }
}

fn is_fresh(last_verified_online: SystemTime, now: SystemTime, offline_max_days: u32) -> bool {
    now.duration_since(last_verified_online).is_ok_and(|age| {
        age <= Duration::from_secs(u64::from(offline_max_days).saturating_mul(86_400))
    })
}

/// Current reachability and account status reported by the identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderStatus {
    /// The provider is reachable and the account is enabled.
    Active,
    /// The provider is reachable and the account is disabled or deleted.
    Disabled,
    /// The provider could not be reached.
    Unreachable,
}

/// Result of applying the offline-access policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineDecision {
    /// Continue authentication against the reachable provider.
    UseOnline,
    /// The provider is unreachable; use the still-valid cached verifier.
    AllowOffline,
    /// Deny because no valid offline cache is available.
    Deny,
    /// Deny and remove cached credentials because the provider disabled them.
    DenyAndInvalidate,
}

/// Decide whether authentication may use the online provider or offline cache.
///
/// A reachable provider always takes precedence. An unreachable provider may
/// use the cache only within [`DEFAULT_OFFLINE_MAX_DAYS`]; a disabled or
/// deleted account always denies and invalidates it.
pub fn offline_decision(
    cache: &OfflineCache,
    now: SystemTime,
    provider: ProviderStatus,
) -> OfflineDecision {
    offline_decision_with_max_days(cache, now, provider, DEFAULT_OFFLINE_MAX_DAYS)
}

/// Like [`offline_decision`] with a configured `offline_max_days`.
pub fn offline_decision_with_max_days(
    cache: &OfflineCache,
    now: SystemTime,
    provider: ProviderStatus,
    offline_max_days: u32,
) -> OfflineDecision {
    decide(cache.last_verified_online, now, provider, offline_max_days)
}

fn decide(
    last_verified_online: SystemTime,
    now: SystemTime,
    provider: ProviderStatus,
    offline_max_days: u32,
) -> OfflineDecision {
    match provider {
        ProviderStatus::Active => OfflineDecision::UseOnline,
        ProviderStatus::Disabled => OfflineDecision::DenyAndInvalidate,
        ProviderStatus::Unreachable => {
            if is_fresh(last_verified_online, now, offline_max_days) {
                OfflineDecision::AllowOffline
            } else {
                OfflineDecision::Deny
            }
        }
    }
}

/// Which factor a verifier protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    /// The local password.
    Password,
    /// A PIN. Only offered when the broker has a TPM-sealed key
    /// (SECURITY.md: "no PIN without a TPM"): a short PIN is brute-forceable
    /// from a stolen hash, so the TPM must rate-limit it in hardware. The
    /// sealing itself is a later broker slice; here it only sets
    /// [`Verifier::requires_tpm`].
    Pin,
}

impl Factor {
    fn byte(self) -> u8 {
        match self {
            Factor::Password => 1,
            Factor::Pin => 2,
        }
    }
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            1 => Some(Factor::Password),
            2 => Some(Factor::Pin),
            _ => None,
        }
    }
}

/// Errors. Never carry secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Blob longer than [`MAX_BLOB`].
    TooLarge,
    /// Blob empty, truncated or not UTF-8 / PHC.
    Malformed,
    /// Unknown blob version.
    UnknownVersion,
    /// Unknown factor byte.
    UnknownFactor,
    /// Algorithm other than argon2id, or not version 0x13.
    WrongAlgorithm,
    /// Parameters below the floor.
    WeakParams,
    /// Salt shorter than [`SALT_LEN`].
    WeakSalt,
    /// The hasher or the random source failed.
    Hash,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::TooLarge => "verifier blob too large",
            Error::Malformed => "malformed verifier blob",
            Error::UnknownVersion => "unknown verifier version",
            Error::UnknownFactor => "unknown factor",
            Error::WrongAlgorithm => "algorithm is not argon2id v19",
            Error::WeakParams => "argon2 parameters below the floor",
            Error::WeakSalt => "salt too short",
            Error::Hash => "hashing failed",
        })
    }
}

impl std::error::Error for Error {}

/// Minimum acceptable Argon2id parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl Floor {
    /// Production floor: OWASP's minimum Argon2id configuration
    /// (19 MiB, t=2, p=1).
    pub const PRODUCTION: Floor = Floor {
        m_kib: 19 * 1024,
        t: 2,
        p: 1,
    };
}

/// Argon2id cost parameters. Construct with [`Params::new`] (checked against
/// [`Floor::PRODUCTION`]) or [`Params::default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Params {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl Default for Params {
    /// 64 MiB, t=3, p=1.
    fn default() -> Self {
        Self {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

impl Params {
    /// Checked against the production floor.
    pub fn new(m_kib: u32, t: u32, p: u32) -> Result<Self, Error> {
        Self::new_with_floor(m_kib, t, p, &Floor::PRODUCTION)
    }

    /// Checked against a caller-chosen floor (tests use a tiny one).
    pub fn new_with_floor(m_kib: u32, t: u32, p: u32, floor: &Floor) -> Result<Self, Error> {
        let s = Self { m_kib, t, p };
        s.validate(floor)?;
        Ok(s)
    }

    /// Reject values below `floor`, or values Argon2 itself refuses.
    pub fn validate(&self, floor: &Floor) -> Result<(), Error> {
        if self.m_kib < floor.m_kib || self.t < floor.t || self.p < floor.p {
            return Err(Error::WeakParams);
        }
        // argon2 computes `p * 8` before range-checking `p`, which overflows
        // in debug builds; reject out-of-range lane counts first.
        if self.p > MAX_LANES {
            return Err(Error::WeakParams);
        }
        argon2::Params::new(self.m_kib, self.t, self.p, None).map_err(|_| Error::WeakParams)?;
        Ok(())
    }

    /// Memory in KiB.
    pub fn m_kib(&self) -> u32 {
        self.m_kib
    }
    /// Iterations.
    pub fn t(&self) -> u32 {
        self.t
    }
    /// Lanes.
    pub fn p(&self) -> u32 {
        self.p
    }
}

/// A stored offline verifier: factor kind plus an Argon2id PHC string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verifier {
    factor: Factor,
    phc: String,
}

impl Drop for Verifier {
    fn drop(&mut self) {
        self.phc.zeroize();
    }
}

impl Verifier {
    /// Enrol `secret`, taking the salt from `fill` (called once with a
    /// 16-byte buffer to fill with random bytes).
    pub fn enroll(
        secret: &[u8],
        factor: Factor,
        params: Params,
        mut fill: impl FnMut(&mut [u8]),
    ) -> Result<Self, Error> {
        let mut salt = [0u8; SALT_LEN];
        fill(&mut salt);
        let ap = argon2::Params::new(params.m_kib, params.t, params.p, None)
            .map_err(|_| Error::WeakParams)?;
        let encoded = SaltString::encode_b64(&salt).map_err(|_| Error::Hash)?;
        let params = ParamsString::try_from(&ap).map_err(|_| Error::Hash)?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, ap);
        let hash = tag(&argon, secret, &salt, argon2::Params::DEFAULT_OUTPUT_LEN)
            .map_err(|_| Error::Hash)?;
        let phc = PasswordHash {
            algorithm: Algorithm::Argon2id.ident(),
            version: Some(Version::V0x13.into()),
            params,
            salt: Some(encoded.as_salt()),
            hash: Some(hash),
        }
        .to_string();
        Ok(Self { factor, phc })
    }

    /// Enrol with a salt from the operating system's random source.
    pub fn enroll_random(secret: &[u8], factor: Factor, params: Params) -> Result<Self, Error> {
        let mut failed = false;
        let v = Self::enroll(secret, factor, params, |b| {
            failed = getrandom::fill(b).is_err()
        });
        if failed { Err(Error::Hash) } else { v }
    }

    /// Which factor this protects.
    pub fn factor(&self) -> Factor {
        self.factor
    }

    /// Always true for a PIN, never for a password: the broker must not
    /// offer a PIN without a TPM-sealed key.
    pub fn requires_tpm(&self) -> bool {
        self.factor == Factor::Pin
    }

    /// The PHC string.
    pub fn phc(&self) -> &str {
        &self.phc
    }

    /// Serialise for persistence.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(2 + self.phc.len());
        v.push(VERSION);
        v.push(self.factor.byte());
        v.extend_from_slice(self.phc.as_bytes());
        v
    }

    /// Parse with the production floor.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Self::from_bytes_with_floor(b, &Floor::PRODUCTION)
    }

    /// Parse with a caller-chosen floor (tests). Never panics.
    pub fn from_bytes_with_floor(b: &[u8], floor: &Floor) -> Result<Self, Error> {
        if b.len() > MAX_BLOB {
            return Err(Error::TooLarge);
        }
        let [version, factor, rest @ ..] = b else {
            return Err(Error::Malformed);
        };
        if *version != VERSION {
            return Err(Error::UnknownVersion);
        }
        let factor = Factor::from_byte(*factor).ok_or(Error::UnknownFactor)?;
        let phc = std::str::from_utf8(rest).map_err(|_| Error::Malformed)?;
        let parsed = PasswordHash::new(phc).map_err(|_| Error::Malformed)?;
        if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(Version::V0x13 as u32)
        {
            return Err(Error::WrongAlgorithm);
        }
        // argon2's parameter conversion overflows on huge `p`, and PHC strings
        // may repeat a name (the last one wins there). Reject duplicates and
        // pre-check every `p` before converting.
        let mut seen: Vec<&str> = Vec::new();
        for (name, value) in parsed.params.iter() {
            if seen.contains(&name.as_str()) {
                return Err(Error::Malformed);
            }
            seen.push(name.as_str());
            if name.as_str() == "p" {
                match value.decimal() {
                    Ok(p) if p <= MAX_LANES => {}
                    _ => return Err(Error::WeakParams),
                }
            }
        }
        let ap = argon2::Params::try_from(&parsed).map_err(|_| Error::WeakParams)?;
        Params {
            m_kib: ap.m_cost(),
            t: ap.t_cost(),
            p: ap.p_cost(),
        }
        .validate(floor)?;
        let salt = parsed.salt.ok_or(Error::Malformed)?;
        let mut buf = [0u8; 64];
        let salt = salt.decode_b64(&mut buf).map_err(|_| Error::Malformed)?;
        if salt.len() < SALT_LEN {
            return Err(Error::WeakSalt);
        }
        // `enroll` always produces a 32-byte tag; a shorter one is truncation.
        if parsed.hash.map(|h| h.len()) != Some(32) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            factor,
            phc: phc.to_owned(),
        })
    }

    /// Check a guess. The hash comparison is constant-time.
    pub fn verify(&self, secret: &[u8]) -> bool {
        let Ok(parsed) = PasswordHash::new(&self.phc) else {
            return false;
        };
        matches!(verify_phc(secret, &parsed), Ok(true))
    }
}

/// Run Argon2 in caller-owned working memory and wipe it afterwards.
fn hash_in(
    argon: &Argon2<'_>,
    secret: &[u8],
    salt: &[u8],
    out: &mut [u8],
    blocks: &mut [Block],
) -> Result<(), argon2::Error> {
    let result = argon.hash_password_into_with_memory(secret, salt, out, &mut *blocks);
    blocks.iter_mut().for_each(Zeroize::zeroize);
    result
}

/// The Argon2 tag of `secret`, leaving no working memory behind. `argon2`'s
/// one-shot API frees its blocks without wiping them, so this owns them.
fn tag(
    argon: &Argon2<'_>,
    secret: &[u8],
    salt: &[u8],
    len: usize,
) -> Result<Output, argon2::password_hash::Error> {
    let mut blocks = vec![Block::new(); argon.params().block_count()];
    Output::init_with(len, |out| {
        Ok(hash_in(argon, secret, salt, out, &mut blocks)?)
    })
}

/// Recompute the tag with the parameters stored in `parsed` and compare it
/// in constant time.
fn verify_phc(
    secret: &[u8],
    parsed: &PasswordHash<'_>,
) -> Result<bool, argon2::password_hash::Error> {
    let (Some(salt), Some(expected)) = (parsed.salt, parsed.hash) else {
        return Ok(false);
    };
    let version = match parsed.version {
        Some(v) => Version::try_from(v)?,
        None => Version::default(),
    };
    let argon = Argon2::new(
        Algorithm::try_from(parsed.algorithm)?,
        version,
        argon2::Params::try_from(parsed)?,
    );
    let mut buf = [0u8; 64];
    let salt = salt.decode_b64(&mut buf)?;
    // `Output`'s equality is constant-time.
    Ok(tag(&argon, secret, salt, expected.len())? == expected)
}

/// Result of [`attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    /// Correct; the limiter was cleared.
    Success,
    /// Wrong; the failure was recorded.
    Failure,
    /// Too soon; nothing was verified or recorded.
    Wait(Duration),
    /// Locked out; nothing was verified or recorded.
    Locked(Duration),
}

/// Try `secret` under the default lockout [`Policy`].
pub fn attempt(
    limiter: &mut Limiter,
    verifier: &Verifier,
    secret: &[u8],
    now: SystemTime,
) -> Attempt {
    attempt_with_policy(limiter, &Policy::default(), verifier, secret, now)
}

/// Like [`attempt`] with an explicit policy. Asks the limiter first and runs
/// no Argon2 when it refuses.
pub fn attempt_with_policy(
    limiter: &mut Limiter,
    policy: &Policy,
    verifier: &Verifier,
    secret: &[u8],
    now: SystemTime,
) -> Attempt {
    match limiter.gate(now) {
        Gate::Wait(d) => return Attempt::Wait(d),
        Gate::Locked(d) => return Attempt::Locked(d),
        Gate::Allow => {}
    }
    if verifier.verify(secret) {
        limiter.record_success();
        Attempt::Success
    } else {
        limiter.record_failure(now, policy);
        Attempt::Failure
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const TINY: Floor = Floor {
        m_kib: 8,
        t: 1,
        p: 1,
    };

    /// Enrolment builds the PHC string itself; stored verifiers from
    /// `argon2`'s one-shot API must stay identical and keep verifying.
    #[test]
    fn enrol_matches_argon2_one_shot_hashing() {
        use argon2::password_hash::PasswordHasher;
        let params = Params::new_with_floor(32, 2, 1, &TINY).unwrap();
        let v = Verifier::enroll(b"secret", Factor::Password, params, |b| b.fill(7)).unwrap();
        let salt = SaltString::encode_b64(&[7; SALT_LEN]).unwrap();
        let ap = argon2::Params::new(32, 2, 1, None).unwrap();
        let want = Argon2::new(Algorithm::Argon2id, Version::V0x13, ap)
            .hash_password(b"secret", &salt)
            .unwrap()
            .to_string();
        assert_eq!(v.phc(), want);
        assert!(v.verify(b"secret"));
        assert!(!v.verify(b"wrong"));
    }

    #[test]
    fn argon2_working_memory_is_wiped() {
        let ap = argon2::Params::new(32, 1, 1, None).unwrap();
        let mut blocks = vec![Block::new(); ap.block_count()];
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, ap);
        let mut out = [0u8; 32];
        hash_in(
            &argon,
            b"secret",
            b"sixteen byte sal",
            &mut out,
            &mut blocks,
        )
        .unwrap();
        assert_ne!(out, [0u8; 32]);
        assert!(
            blocks
                .iter()
                .all(|b| b.as_ref().iter().all(|word| *word == 0))
        );
    }

    fn tiny() -> Params {
        Params::new_with_floor(8, 1, 1, &TINY).unwrap()
    }

    fn fixed(b: &mut [u8]) {
        for (i, x) in b.iter_mut().enumerate() {
            *x = i as u8;
        }
    }

    fn enrolled(kind: Factor) -> Verifier {
        Verifier::enroll(b"local pw", kind, tiny(), fixed).unwrap()
    }

    #[test]
    fn duplicate_params_are_rejected_without_panic() {
        for params in [
            "m=8,t=1,p=1,p=536870912",
            "m=8,t=1,p=536870912,p=1",
            "m=8,m=8,t=1,p=1",
        ] {
            let blob = [
                &[VERSION, 1][..],
                format!(
                    "$argon2id$v=19${params}$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
                )
                .as_bytes(),
            ]
            .concat();
            assert!(Verifier::from_bytes_with_floor(&blob, &TINY).is_err());
        }
    }

    #[test]
    fn huge_lane_count_is_rejected_without_panic() {
        for p in [0x100_0000u32, 536_870_912, u32::MAX] {
            assert_eq!(
                Params::new_with_floor(8, 1, p, &TINY),
                Err(Error::WeakParams)
            );
            let blob = [
                &[VERSION, 1][..],
                format!(
                    "$argon2id$v=19$m=8,t=1,p={p}$AAECAwQFBgcICQoLDA0ODw$AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
                )
                .as_bytes(),
            ]
            .concat();
            assert!(Verifier::from_bytes_with_floor(&blob, &TINY).is_err());
        }
    }

    #[test]
    fn enroll_then_verify() {
        let v = enrolled(Factor::Password);
        assert!(v.verify(b"local pw"));
        assert!(!v.verify(b"local px"));
        assert!(!v.verify(b""));
    }

    #[test]
    fn soft_sealer_round_trips_and_rejects_tampering() {
        let sealer = SoftSealer::new([7; 32]);
        let sealed = sealer.seal(b"offline verifier").unwrap();
        assert_eq!(sealer.unseal(&sealed).unwrap(), b"offline verifier");

        let mut tampered = sealed;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(sealer.unseal(&tampered), Err(SealError::InvalidBlob));
    }

    #[test]
    fn offline_cache_expires_after_maximum_age() {
        let checked = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let cache = OfflineCache::new(checked, vec![1, 2, 3]);
        let within_limit = checked + Duration::from_secs(7 * 24 * 60 * 60);
        let expired = within_limit + Duration::from_secs(1);

        assert!(cache.is_valid_at(within_limit, 7));
        assert!(!cache.is_valid_at(expired, 7));
        assert!(!cache.is_valid_at(checked - Duration::from_secs(1), 7));
    }

    #[test]
    fn offline_decision_requires_active_provider_or_fresh_cache() {
        let checked = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let fresh_cache = OfflineCache::new(checked, vec![1, 2, 3]);
        let now = checked + Duration::from_secs(1);
        let expired_cache = OfflineCache::new(checked, vec![1, 2, 3]);
        let expired_now =
            checked + Duration::from_secs(u64::from(DEFAULT_OFFLINE_MAX_DAYS) * 86_400 + 1);

        assert_eq!(
            offline_decision(&fresh_cache, now, ProviderStatus::Disabled),
            OfflineDecision::DenyAndInvalidate
        );
        assert_eq!(
            offline_decision(&fresh_cache, now, ProviderStatus::Unreachable),
            OfflineDecision::AllowOffline
        );
        assert_eq!(
            offline_decision(&expired_cache, expired_now, ProviderStatus::Unreachable),
            OfflineDecision::Deny
        );
        assert_eq!(
            offline_decision(&fresh_cache, now, ProviderStatus::Active),
            OfflineDecision::UseOnline
        );
    }

    #[test]
    fn offline_decision_uses_the_configured_maximum_age() {
        let checked = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let cache = OfflineCache::new(checked, vec![1, 2, 3]);
        let now = checked + Duration::from_secs(3 * 86_400);
        for (days, expected) in [
            (2, OfflineDecision::Deny),
            (3, OfflineDecision::AllowOffline),
        ] {
            assert_eq!(
                offline_decision_with_max_days(&cache, now, ProviderStatus::Unreachable, days),
                expected
            );
        }
    }

    #[test]
    fn soft_sealer_never_allows_a_pin() {
        let sealer = SoftSealer::new([7; 32]);
        assert!(!pin_allowed(&sealer));
    }

    #[test]
    fn known_answer() {
        let v = enrolled(Factor::Password);
        assert_eq!(v.phc(), KAT);
        let mut blob = vec![1, 1];
        blob.extend_from_slice(KAT.as_bytes());
        assert_eq!(v.to_bytes(), blob);
    }

    #[test]
    fn round_trip() {
        let v = enrolled(Factor::Pin);
        let back = Verifier::from_bytes_with_floor(&v.to_bytes(), &TINY).unwrap();
        assert_eq!(back, v);
        assert!(back.verify(b"local pw"));
        assert!(back.requires_tpm());
        assert!(!enrolled(Factor::Password).requires_tpm());
    }

    #[test]
    fn rejects_bad_blobs() {
        let good = enrolled(Factor::Password).to_bytes();
        let f = |b: &[u8]| Verifier::from_bytes_with_floor(b, &TINY);
        assert_eq!(f(&[]), Err(Error::Malformed));
        assert_eq!(f(&[1]), Err(Error::Malformed));
        for n in 2..good.len() {
            assert!(f(&good[..n]).is_err(), "truncated at {n}");
        }
        assert_eq!(f(&vec![1; MAX_BLOB + 1]), Err(Error::TooLarge));
        let mut b = good.clone();
        b[0] = 9;
        assert_eq!(f(&b), Err(Error::UnknownVersion));
        b = good.clone();
        b[1] = 9;
        assert_eq!(f(&b), Err(Error::UnknownFactor));
        for alg in ["argon2i", "argon2d"] {
            let s = String::from_utf8(good[2..].to_vec())
                .unwrap()
                .replacen("argon2id", alg, 1);
            let mut b = vec![1, 1];
            b.extend_from_slice(s.as_bytes());
            assert_eq!(f(&b), Err(Error::WrongAlgorithm));
        }
        // Weak parameters: tiny params fail the production floor.
        assert_eq!(Verifier::from_bytes(&good), Err(Error::WeakParams));
        assert_eq!(f(b"\x01\x01garbage\xff"), Err(Error::Malformed));
    }

    #[test]
    fn production_floor() {
        assert!(Params::default().validate(&Floor::PRODUCTION).is_ok());
        assert!(Params::new(64 * 1024, 3, 1).is_ok());
        assert_eq!(Params::new(1024, 3, 1), Err(Error::WeakParams));
        assert_eq!(Params::new(64 * 1024, 1, 1), Err(Error::WeakParams));
        assert_eq!(Params::new(64 * 1024, 3, 0), Err(Error::WeakParams));
    }

    #[test]
    fn attempt_gates_before_hashing() {
        let v = enrolled(Factor::Password);
        let mut l = Limiter::new();
        let p = Policy {
            free_attempts: 0,
            lockout_after: 2,
            ..Policy::default()
        };
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert_eq!(
            attempt_with_policy(&mut l, &p, &v, b"no", t0),
            Attempt::Failure
        );
        let t1 = t0 + Duration::from_secs(5);
        assert_eq!(
            attempt_with_policy(&mut l, &p, &v, b"no", t1),
            Attempt::Failure
        );
        // Locked: even the right secret is refused and nothing is recorded.
        let before = l;
        let r = attempt_with_policy(&mut l, &p, &v, b"local pw", t1 + Duration::from_secs(1));
        assert!(matches!(r, Attempt::Locked(_)));
        assert_eq!(l, before);
        // After the lockout the right secret works and clears the limiter.
        let later = t0 + Duration::from_secs(3600);
        assert_eq!(
            attempt_with_policy(&mut l, &p, &v, b"local pw", later),
            Attempt::Success
        );
        assert_eq!(l, Limiter::new());
    }

    const KAT: &str = "$argon2id$v=19$m=8,t=1,p=1$AAECAwQFBgcICQoLDA0ODw$8qekOXwEXeccdzGzsaeSoECRh/J9Te2coFykTlrAZ/o";
}
