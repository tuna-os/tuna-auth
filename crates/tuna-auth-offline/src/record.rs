//! The offline layer the broker calls: sealer selection, the persisted
//! per-user record, enrolment, and the password and PIN checks.
//!
//! Bytes in, bytes out: no file I/O, no sockets, and the caller passes `now`.
//! A check changes the record (limiter counters, invalidation), so
//! [`OfflineRecord::to_bytes`] must be stored after every check and before the
//! outcome is reported; otherwise a restart forgets wrong guesses.
//! [`crate::OfflineStore`] does that.
//!
//! The sealed blobs are authenticated by the sealer. The timestamp and the
//! limiter counters are NOT: whoever can write the stored record can extend
//! the offline period or clear a lockout. They rely on the broker's private
//! state directory.
//!
//! Record layout, integers little-endian:
//!
//! ```text
//! version: u8 (2 while a passkey is enrolled, otherwise 1)
//! last_verified_online: time
//! flags: u8 (1 = password blob follows, 2 = PIN blob follows,
//!            4 = passkey blob follows: always and only in version 2)
//! [password: u32 length, bytes] [pin: u32 length, bytes]
//! [passkey: u32 length, bytes]
//! password limiter, PIN limiter:
//!   flags: u8 (1 = not_before follows, 2 = locked)
//!   failures: u32, lockouts: u32, [not_before: time]
//! version 2 only: passkey signature counter: u32, passkey limiter
//! time: sign u8 (0 = at or after the Unix epoch, 1 = before),
//!       seconds u64, nanoseconds u32
//! ```

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tuna_auth_lockout::{Gate, Limiter, Policy};
use tuna_auth_passkey::{Credential, verify_assertion};
use zeroize::Zeroizing;

#[cfg(feature = "tpm")]
use crate::TpmSealer;
use crate::passkey::{self, PasskeyAttempt, PasskeyOutcome};
use crate::{
    Attempt, Error, Factor, Floor, MAX_STORED_BLOB, OfflineDecision, Params, ProviderStatus,
    SealError, Sealer, SoftSealer, Verifier, attempt, decide,
};

const RECORD_VERSION: u8 = 1;
/// A record with a passkey. Older brokers do not read it.
const PASSKEY_VERSION: u8 = 2;
const TIME_LEN: usize = 1 + 8 + 4;
/// Length of the longest record [`OfflineRecord::from_bytes`] accepts.
pub(crate) const MAX_RECORD: usize =
    1 + TIME_LEN + 1 + 3 * (4 + MAX_STORED_BLOB) + 3 * (1 + 4 + 4 + TIME_LEN) + 4;
const HAS_PASSWORD: u8 = 1;
const HAS_PIN: u8 = 2;
const HAS_PASSKEY: u8 = 4;
const HAS_NOT_BEFORE: u8 = 1;
const LOCKED: u8 = 2;

/// Which sealer the configuration asks for (`hsm_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsmType {
    /// A software key held by the broker. No PIN.
    Soft,
    /// The TPM.
    Tpm,
}

impl FromStr for HsmType {
    type Err = SealerError;

    /// Accepts exactly `soft` and `tpm`.
    fn from_str(s: &str) -> Result<Self, SealerError> {
        match s {
            "soft" => Ok(HsmType::Soft),
            "tpm" => Ok(HsmType::Tpm),
            _ => Err(SealerError::UnknownHsmType),
        }
    }
}

/// Why the configured sealer cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealerError {
    /// `hsm_type` is neither `soft` nor `tpm`.
    UnknownHsmType,
    /// `soft` without a key.
    MissingSoftKey,
    /// `tpm` in a build without the `tpm` feature.
    TpmNotBuilt,
    /// `tpm`, but no TPM could be reached.
    TpmUnavailable,
}

impl fmt::Display for SealerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SealerError::UnknownHsmType => "hsm_type must be \"soft\" or \"tpm\"",
            SealerError::MissingSoftKey => "hsm_type \"soft\" needs a key",
            SealerError::TpmNotBuilt => "hsm_type \"tpm\" is not supported by this build",
            SealerError::TpmUnavailable => "hsm_type \"tpm\", but no TPM is reachable",
        })
    }
}

impl std::error::Error for SealerError {}

/// The sealer selected by [`HsmType`].
#[derive(Debug)]
pub enum OfflineSealer {
    /// Software key.
    Soft(SoftSealer),
    /// TPM.
    #[cfg(feature = "tpm")]
    Tpm(TpmSealer),
}

impl OfflineSealer {
    /// Open the configured sealer. `soft_key` is used only by
    /// [`HsmType::Soft`]; `tcti` only by [`HsmType::Tpm`], where `None` means
    /// `TpmSealer::DEFAULT_TCTI`.
    ///
    /// A TPM that is missing or not built in is an error; it never falls back
    /// to the software sealer.
    pub fn new(
        hsm_type: HsmType,
        soft_key: Option<&[u8; 32]>,
        tcti: Option<&str>,
    ) -> Result<Self, SealerError> {
        match hsm_type {
            HsmType::Soft => soft_key
                .map(|key| Self::Soft(SoftSealer::new(*key)))
                .ok_or(SealerError::MissingSoftKey),
            HsmType::Tpm => Self::open_tpm(tcti),
        }
    }

    #[cfg(feature = "tpm")]
    fn open_tpm(tcti: Option<&str>) -> Result<Self, SealerError> {
        TpmSealer::new(tcti.unwrap_or(TpmSealer::DEFAULT_TCTI))
            .map(Self::Tpm)
            .map_err(|_| SealerError::TpmUnavailable)
    }

    #[cfg(not(feature = "tpm"))]
    fn open_tpm(_tcti: Option<&str>) -> Result<Self, SealerError> {
        Err(SealerError::TpmNotBuilt)
    }

    /// Whether PINs can be enrolled and checked: only with the TPM, which
    /// binds the PIN and limits guesses in hardware.
    pub fn supports_pin(&self) -> bool {
        match self {
            Self::Soft(_) => false,
            #[cfg(feature = "tpm")]
            Self::Tpm(_) => true,
        }
    }

    fn seal_pin(&self, _plaintext: &[u8], _pin: &[u8]) -> Result<Vec<u8>, EnrollError> {
        match self {
            Self::Soft(_) => Err(EnrollError::PinUnsupported),
            #[cfg(feature = "tpm")]
            Self::Tpm(tpm) => tpm
                .seal_with_pin(_plaintext, _pin)
                .map_err(EnrollError::Seal),
        }
    }

    fn unseal_pin(&self, _sealed: &[u8], _pin: &[u8]) -> Result<Vec<u8>, SealError> {
        match self {
            // No blob is a PIN blob of the software sealer.
            Self::Soft(_) => Err(SealError::InvalidBlob),
            #[cfg(feature = "tpm")]
            Self::Tpm(tpm) => tpm.unseal_with_pin(_sealed, _pin),
        }
    }
}

impl Sealer for OfflineSealer {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        match self {
            Self::Soft(s) => s.seal(plaintext),
            #[cfg(feature = "tpm")]
            Self::Tpm(s) => s.seal(plaintext),
        }
    }

    fn unseal(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        match self {
            Self::Soft(s) => s.unseal(sealed),
            #[cfg(feature = "tpm")]
            Self::Tpm(s) => s.unseal(sealed),
        }
    }

    fn hardware_lockout(&self) -> bool {
        match self {
            Self::Soft(s) => s.hardware_lockout(),
            #[cfg(feature = "tpm")]
            Self::Tpm(s) => s.hardware_lockout(),
        }
    }
}

/// Why a factor was not enrolled. The record is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollError {
    /// A PIN needs [`OfflineSealer::supports_pin`].
    PinUnsupported,
    /// The verifier could not be made.
    Verifier(Error),
    /// The verifier or passkey could not be sealed.
    Seal(SealError),
    /// A passkey is enrolled only beside a password.
    NoPassword,
    /// A passkey is already enrolled; it is never replaced.
    PasskeyEnrolled,
    /// The credential ID is empty or too long.
    CredentialId,
}

impl fmt::Display for EnrollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnrollError::PinUnsupported => f.write_str("a PIN needs a TPM"),
            EnrollError::Verifier(e) => e.fmt(f),
            EnrollError::Seal(e) => e.fmt(f),
            EnrollError::NoPassword => f.write_str("a passkey needs a local password"),
            EnrollError::PasskeyEnrolled => f.write_str("a passkey is already enrolled"),
            EnrollError::CredentialId => f.write_str("unacceptable credential ID"),
        }
    }
}

impl std::error::Error for EnrollError {}

/// Why stored bytes are not an [`OfflineRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// Unknown record version.
    UnknownVersion,
    /// The record ends too early.
    Truncated,
    /// Bytes follow the record.
    TrailingBytes,
    /// A flag bit is undefined, or does not fit the version.
    UnknownFlags,
    /// A time is malformed or not representable.
    BadTime,
    /// A sealed blob is longer than [`MAX_STORED_BLOB`].
    BlobTooLarge,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RecordError::UnknownVersion => "unknown offline record version",
            RecordError::Truncated => "truncated offline record",
            RecordError::TrailingBytes => "trailing bytes after offline record",
            RecordError::UnknownFlags => "unknown flags in offline record",
            RecordError::BadTime => "invalid time in offline record",
            RecordError::BlobTooLarge => "sealed blob in offline record too large",
        })
    }
}

impl std::error::Error for RecordError {}

/// Result of an offline check. Only [`CheckOutcome::Success`] authenticates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum CheckOutcome {
    /// Correct; the factor's limiter was cleared.
    Success,
    /// Wrong; the failure was recorded on the factor's limiter.
    WrongSecret,
    /// Too soon after the last failure. Nothing was tried.
    Wait(Duration),
    /// Locked out, for this long if known; `None` means the TPM's own
    /// lockout, which does not say. The secret was not checked.
    Locked(Option<Duration>),
    /// The provider is reachable: authenticate there.
    UseOnline,
    /// The last online check is too old, or in the future.
    Denied,
    /// The provider disabled the account; all factors were removed from the
    /// record.
    DeniedAndInvalidated,
    /// This factor is not enrolled.
    NotEnrolled,
    /// The verifier could not be opened (TPM error, changed PCR 7, damaged or
    /// mismatched blob). Not counted as a guess.
    Unavailable,
}

/// The stored passkey.
#[derive(Clone, PartialEq, Eq)]
struct Passkey {
    /// Sealed [`passkey`] blob.
    blob: Vec<u8>,
    /// Last accepted signature counter.
    counter: u32,
    limiter: Limiter,
}

/// One user's persisted offline state.
#[derive(Clone, PartialEq, Eq)]
pub struct OfflineRecord {
    last_verified_online: SystemTime,
    password: Option<Vec<u8>>,
    pin: Option<Vec<u8>>,
    passkey: Option<Passkey>,
    password_limiter: Limiter,
    pin_limiter: Limiter,
}

impl fmt::Debug for OfflineRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfflineRecord")
            .field("last_verified_online", &self.last_verified_online)
            .field("has_password", &self.has_password())
            .field("has_pin", &self.has_pin())
            .field("has_passkey", &self.has_passkey())
            .field("password_limiter", &self.password_limiter)
            .field("pin_limiter", &self.pin_limiter)
            .field("passkey_limiter", &self.passkey.as_ref().map(|p| p.limiter))
            .finish()
    }
}

impl OfflineRecord {
    /// A record with no factor, made after a successful online check.
    pub fn new(last_verified_online: SystemTime) -> Self {
        Self {
            last_verified_online,
            password: None,
            pin: None,
            passkey: None,
            password_limiter: Limiter::new(),
            pin_limiter: Limiter::new(),
        }
    }

    /// Time of the last successful online check.
    pub fn last_verified_online(&self) -> SystemTime {
        self.last_verified_online
    }

    /// Note another successful online check.
    pub fn set_last_verified_online(&mut self, at: SystemTime) {
        self.last_verified_online = at;
    }

    /// Whether a local password is enrolled.
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// Whether a PIN is enrolled.
    pub fn has_pin(&self) -> bool {
        self.pin.is_some()
    }

    /// Whether a passkey is enrolled.
    pub fn has_passkey(&self) -> bool {
        self.passkey.is_some()
    }

    #[cfg(test)]
    pub(crate) fn passkey_counter(&self) -> Option<u32> {
        self.passkey.as_ref().map(|p| p.counter)
    }

    #[cfg(test)]
    pub(crate) fn passkey_failures(&self) -> Option<u32> {
        self.passkey.as_ref().map(|p| p.limiter.failures)
    }

    /// Enrol a passkey, as returned by `tuna_auth_passkey::check_enrolment`.
    /// The record must have a password, and an enrolled passkey is never
    /// replaced.
    pub fn enroll_passkey(
        &mut self,
        sealer: &OfflineSealer,
        credential: &Credential,
    ) -> Result<(), EnrollError> {
        if !self.has_password() {
            return Err(EnrollError::NoPassword);
        }
        if self.has_passkey() {
            return Err(EnrollError::PasskeyEnrolled);
        }
        let plain = passkey::encode(credential)
            .map(Zeroizing::new)
            .ok_or(EnrollError::CredentialId)?;
        self.passkey = Some(Passkey {
            blob: sealer.seal(&plain).map_err(EnrollError::Seal)?,
            counter: credential.counter,
            limiter: Limiter::new(),
        });
        Ok(())
    }

    /// The credential ID to ask the security key for, before it is touched:
    /// only if the access policy and the passkey's limiter allow a check, and
    /// a password and passkey are enrolled. Store the record afterwards,
    /// whatever the outcome.
    pub fn passkey_credential_id(
        &mut self,
        sealer: &OfflineSealer,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> Result<Vec<u8>, CheckOutcome> {
        let passkey = self.usable_passkey(provider, offline_max_days, now)?;
        open_passkey(sealer, passkey)
            .map(|credential| credential.id)
            .ok_or(CheckOutcome::Unavailable)
    }

    /// Check what the person did with the key, in the same order as
    /// [`OfflineRecord::check_password`]. A success advances the stored
    /// counter, so the record must be stored before it is reported.
    pub fn check_passkey(
        &mut self,
        sealer: &OfflineSealer,
        attempt: PasskeyAttempt<'_>,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> PasskeyOutcome {
        let passkey = match self.usable_passkey(provider, offline_max_days, now) {
            Ok(passkey) => passkey,
            Err(refused) => return PasskeyOutcome::Checked(refused),
        };
        let verified = match attempt {
            PasskeyAttempt::WrongPin => Err(tuna_auth_passkey::Error::UserVerification),
            PasskeyAttempt::Assertion {
                challenge,
                assertion,
            } => {
                let Some(credential) = open_passkey(sealer, passkey) else {
                    return PasskeyOutcome::Checked(CheckOutcome::Unavailable);
                };
                verify_assertion(&credential, challenge, &assertion)
            }
        };
        match verified {
            Ok(counter) => {
                passkey.counter = counter;
                passkey.limiter.record_success();
                PasskeyOutcome::Checked(CheckOutcome::Success)
            }
            Err(error) => {
                passkey.limiter.record_failure(now, &Policy::default());
                if error == tuna_auth_passkey::Error::Counter {
                    PasskeyOutcome::PossibleClone
                } else {
                    PasskeyOutcome::Checked(CheckOutcome::WrongSecret)
                }
            }
        }
    }

    /// The passkey, if the policy, the enrolment and its limiter allow a
    /// check now.
    fn usable_passkey(
        &mut self,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> Result<&mut Passkey, CheckOutcome> {
        self.apply_policy(provider, offline_max_days, now)?;
        if !self.has_password() {
            return Err(CheckOutcome::NotEnrolled);
        }
        let passkey = self.passkey.as_mut().ok_or(CheckOutcome::NotEnrolled)?;
        ask_limiter(&passkey.limiter, now)?;
        Ok(passkey)
    }

    /// Set or replace the local password. The limiter keeps its state: only a
    /// successful check clears it. A minimum length is the caller's policy.
    pub fn enroll_password(
        &mut self,
        sealer: &OfflineSealer,
        password: &[u8],
    ) -> Result<(), EnrollError> {
        self.enroll_password_with(sealer, password, Params::default())
    }

    pub(crate) fn enroll_password_with(
        &mut self,
        sealer: &OfflineSealer,
        password: &[u8],
        params: Params,
    ) -> Result<(), EnrollError> {
        let plain = new_verifier(password, Factor::Password, params)?;
        self.password = Some(sealer.seal(&plain).map_err(EnrollError::Seal)?);
        Ok(())
    }

    /// Set or replace the PIN. Fails unless [`OfflineSealer::supports_pin`].
    /// The limiter keeps its state. A minimum length is the caller's policy.
    pub fn enroll_pin(&mut self, sealer: &OfflineSealer, pin: &[u8]) -> Result<(), EnrollError> {
        self.enroll_pin_with(sealer, pin, Params::default())
    }

    fn enroll_pin_with(
        &mut self,
        sealer: &OfflineSealer,
        pin: &[u8],
        params: Params,
    ) -> Result<(), EnrollError> {
        if !sealer.supports_pin() {
            return Err(EnrollError::PinUnsupported);
        }
        let plain = new_verifier(pin, Factor::Pin, params)?;
        self.pin = Some(sealer.seal_pin(&plain, pin)?);
        Ok(())
    }

    /// [`OfflineRecord::enroll_password`] that also clears the password's
    /// limiter: the guesses it counted were at the old password. Only for a
    /// caller that has just verified the person online.
    pub fn replace_password(
        &mut self,
        sealer: &OfflineSealer,
        password: &[u8],
    ) -> Result<(), EnrollError> {
        self.enroll_password(sealer, password)?;
        self.password_limiter = Limiter::new();
        Ok(())
    }

    /// [`OfflineRecord::replace_password`] for the PIN. The TPM's own
    /// lockout is not touched.
    pub fn replace_pin(&mut self, sealer: &OfflineSealer, pin: &[u8]) -> Result<(), EnrollError> {
        self.enroll_pin(sealer, pin)?;
        self.pin_limiter = Limiter::new();
        Ok(())
    }

    /// Check the local password: access policy, then the limiter, then unseal
    /// and verify. Store the record afterwards, whatever the outcome.
    pub fn check_password(
        &mut self,
        sealer: &OfflineSealer,
        password: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> CheckOutcome {
        self.check_password_with(
            sealer,
            password,
            provider,
            offline_max_days,
            now,
            &Floor::PRODUCTION,
        )
    }

    pub(crate) fn check_password_with(
        &mut self,
        sealer: &OfflineSealer,
        password: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
        floor: &Floor,
    ) -> CheckOutcome {
        if let Err(refused) = self.apply_policy(provider, offline_max_days, now) {
            return refused;
        }
        let Some(sealed) = &self.password else {
            return CheckOutcome::NotEnrolled;
        };
        let limiter = &mut self.password_limiter;
        if let Err(refused) = ask_limiter(limiter, now) {
            return refused;
        }
        let Ok(plain) = sealer.unseal(sealed).map(Zeroizing::new) else {
            return CheckOutcome::Unavailable;
        };
        verify(&plain, Factor::Password, password, limiter, now, floor)
    }

    /// Check the PIN, in the same order as [`OfflineRecord::check_password`].
    /// The TPM counts wrong PINs too, on its own. Store the record
    /// afterwards, whatever the outcome.
    pub fn check_pin(
        &mut self,
        sealer: &OfflineSealer,
        pin: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> CheckOutcome {
        self.check_pin_with(
            sealer,
            pin,
            provider,
            offline_max_days,
            now,
            &Floor::PRODUCTION,
        )
    }

    fn check_pin_with(
        &mut self,
        sealer: &OfflineSealer,
        pin: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
        floor: &Floor,
    ) -> CheckOutcome {
        if let Err(refused) = self.apply_policy(provider, offline_max_days, now) {
            return refused;
        }
        let Some(sealed) = &self.pin else {
            return CheckOutcome::NotEnrolled;
        };
        let limiter = &mut self.pin_limiter;
        if let Err(refused) = ask_limiter(limiter, now) {
            return refused;
        }
        let plain = match sealer.unseal_pin(sealed, pin) {
            Ok(plain) => Zeroizing::new(plain),
            Err(error) => return pin_unseal_failed(error, limiter, now),
        };
        verify(&plain, Factor::Pin, pin, limiter, now, floor)
    }

    /// `Ok` only when the policy allows an offline check.
    fn apply_policy(
        &mut self,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> Result<(), CheckOutcome> {
        match decide(self.last_verified_online, now, provider, offline_max_days) {
            OfflineDecision::AllowOffline => Ok(()),
            OfflineDecision::UseOnline => Err(CheckOutcome::UseOnline),
            OfflineDecision::Deny => Err(CheckOutcome::Denied),
            OfflineDecision::DenyAndInvalidate => {
                self.password = None;
                self.pin = None;
                self.passkey = None;
                Err(CheckOutcome::DeniedAndInvalidated)
            }
        }
    }

    /// Serialise for persistence.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![if self.has_passkey() {
            PASSKEY_VERSION
        } else {
            RECORD_VERSION
        }];
        put_time(&mut out, self.last_verified_online);
        out.push(
            flag(self.has_password(), HAS_PASSWORD)
                | flag(self.has_pin(), HAS_PIN)
                | flag(self.has_passkey(), HAS_PASSKEY),
        );
        let passkey_blob = self.passkey.as_ref().map(|p| &p.blob);
        for blob in [self.password.as_ref(), self.pin.as_ref(), passkey_blob]
            .into_iter()
            .flatten()
        {
            // Sealers never return more than `MAX_STORED_BLOB` bytes.
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(blob);
        }
        put_limiter(&mut out, &self.password_limiter);
        put_limiter(&mut out, &self.pin_limiter);
        if let Some(passkey) = &self.passkey {
            out.extend_from_slice(&passkey.counter.to_le_bytes());
            put_limiter(&mut out, &passkey.limiter);
        }
        out
    }

    /// Parse stored bytes. Strict, and never panics.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut r = Reader(bytes);
        let (known, required) = match r.u8()? {
            RECORD_VERSION => (HAS_PASSWORD | HAS_PIN, 0),
            PASSKEY_VERSION => (HAS_PASSWORD | HAS_PIN | HAS_PASSKEY, HAS_PASSKEY),
            _ => return Err(RecordError::UnknownVersion),
        };
        let last_verified_online = r.time()?;
        let flags = r.flags(known)?;
        if flags & required != required {
            return Err(RecordError::UnknownFlags);
        }
        let password = (flags & HAS_PASSWORD != 0).then(|| r.blob()).transpose()?;
        let pin = (flags & HAS_PIN != 0).then(|| r.blob()).transpose()?;
        let passkey_blob = (flags & HAS_PASSKEY != 0).then(|| r.blob()).transpose()?;
        let password_limiter = r.limiter()?;
        let pin_limiter = r.limiter()?;
        let passkey = match passkey_blob {
            Some(blob) => Some(Passkey {
                blob,
                counter: r.u32()?,
                limiter: r.limiter()?,
            }),
            None => None,
        };
        if !r.0.is_empty() {
            return Err(RecordError::TrailingBytes);
        }
        Ok(Self {
            last_verified_online,
            password,
            pin,
            passkey,
            password_limiter,
            pin_limiter,
        })
    }
}

/// Plaintext verifier bytes, wiped on drop.
fn new_verifier(
    secret: &[u8],
    factor: Factor,
    params: Params,
) -> Result<Zeroizing<Vec<u8>>, EnrollError> {
    Verifier::enroll_random(secret, factor, params)
        .map(|v| Zeroizing::new(v.to_bytes()))
        .map_err(EnrollError::Verifier)
}

fn ask_limiter(limiter: &Limiter, now: SystemTime) -> Result<(), CheckOutcome> {
    match limiter.gate(now) {
        Gate::Allow => Ok(()),
        Gate::Wait(left) => Err(CheckOutcome::Wait(left)),
        Gate::Locked(left) => Err(CheckOutcome::Locked(Some(left))),
    }
}

/// Outcome of a PIN the TPM did not accept.
fn pin_unseal_failed(error: SealError, limiter: &mut Limiter, now: SystemTime) -> CheckOutcome {
    match error {
        // An unusable PIN cannot be the enrolled one, so it is a wrong guess
        // here even though the TPM never saw it.
        SealError::WrongPin | SealError::UnusablePin => {
            limiter.record_failure(now, &Policy::default());
            CheckOutcome::WrongSecret
        }
        SealError::LockedOut => CheckOutcome::Locked(None),
        SealError::TooLarge | SealError::Random | SealError::InvalidBlob | SealError::Tpm => {
            CheckOutcome::Unavailable
        }
    }
}

/// Parse an unsealed verifier, refuse one for another factor, and try `secret`.
fn verify(
    plain: &[u8],
    factor: Factor,
    secret: &[u8],
    limiter: &mut Limiter,
    now: SystemTime,
    floor: &Floor,
) -> CheckOutcome {
    let verifier = match Verifier::from_bytes_with_floor(plain, floor) {
        Ok(v) if v.factor() == factor => v,
        _ => return CheckOutcome::Unavailable,
    };
    match attempt(limiter, &verifier, secret, now) {
        Attempt::Success => CheckOutcome::Success,
        Attempt::Failure => CheckOutcome::WrongSecret,
        Attempt::Wait(left) => CheckOutcome::Wait(left),
        Attempt::Locked(left) => CheckOutcome::Locked(Some(left)),
    }
}

/// The credential with its stored counter, or `None` if it cannot be opened.
fn open_passkey(sealer: &OfflineSealer, passkey: &Passkey) -> Option<Credential> {
    let plain = Zeroizing::new(sealer.unseal(&passkey.blob).ok()?);
    passkey::decode(&plain, passkey.counter)
}

fn put_limiter(out: &mut Vec<u8>, limiter: &Limiter) {
    out.push(flag(limiter.not_before.is_some(), HAS_NOT_BEFORE) | flag(limiter.locked, LOCKED));
    out.extend_from_slice(&limiter.failures.to_le_bytes());
    out.extend_from_slice(&limiter.lockouts.to_le_bytes());
    if let Some(t) = limiter.not_before {
        put_time(out, t);
    }
}

fn flag(set: bool, bit: u8) -> u8 {
    if set { bit } else { 0 }
}

fn put_time(out: &mut Vec<u8>, t: SystemTime) {
    let (sign, d) = match t.duration_since(UNIX_EPOCH) {
        Ok(after) => (0, after),
        Err(before) => (1, before.duration()),
    };
    out.push(sign);
    out.extend_from_slice(&d.as_secs().to_le_bytes());
    out.extend_from_slice(&d.subsec_nanos().to_le_bytes());
}

/// The bytes not read yet.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], RecordError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(RecordError::Truncated)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], RecordError> {
        let (head, rest) = self.0.split_first_chunk().ok_or(RecordError::Truncated)?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8, RecordError> {
        self.array().map(u8::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, RecordError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, RecordError> {
        self.array().map(u64::from_le_bytes)
    }

    fn flags(&mut self, known: u8) -> Result<u8, RecordError> {
        let flags = self.u8()?;
        if flags & !known != 0 {
            return Err(RecordError::UnknownFlags);
        }
        Ok(flags)
    }

    fn time(&mut self) -> Result<SystemTime, RecordError> {
        let sign = self.u8()?;
        let secs = self.u64()?;
        let nanos = self.u32()?;
        if nanos >= 1_000_000_000 {
            return Err(RecordError::BadTime);
        }
        let d = Duration::new(secs, nanos);
        match sign {
            0 => UNIX_EPOCH.checked_add(d),
            // The epoch itself has one encoding, with sign 0.
            1 if !d.is_zero() => UNIX_EPOCH.checked_sub(d),
            _ => None,
        }
        .ok_or(RecordError::BadTime)
    }

    fn blob(&mut self) -> Result<Vec<u8>, RecordError> {
        let len = usize::try_from(self.u32()?).map_err(|_| RecordError::BlobTooLarge)?;
        if len > MAX_STORED_BLOB {
            return Err(RecordError::BlobTooLarge);
        }
        self.take(len).map(<[u8]>::to_vec)
    }

    fn limiter(&mut self) -> Result<Limiter, RecordError> {
        let flags = self.flags(HAS_NOT_BEFORE | LOCKED)?;
        Ok(Limiter {
            failures: self.u32()?,
            lockouts: self.u32()?,
            not_before: (flags & HAS_NOT_BEFORE != 0)
                .then(|| self.time())
                .transpose()?,
            locked: flags & LOCKED != 0,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::test_key::{CHALLENGE, TestKey};
    use tuna_auth_passkey::MAX_CREDENTIAL_ID_LEN;

    const TINY: Floor = Floor {
        m_kib: 8,
        t: 1,
        p: 1,
    };
    const DAY: Duration = Duration::from_secs(86_400);

    fn tiny() -> Params {
        Params::new_with_floor(8, 1, 1, &TINY).unwrap()
    }

    /// The last online check: a time with a sub-second part.
    fn t0() -> SystemTime {
        UNIX_EPOCH + Duration::new(1_800_000_000, 123_456_789)
    }

    fn soft() -> OfflineSealer {
        OfflineSealer::new(HsmType::Soft, Some(&[7; 32]), None).unwrap()
    }

    fn enrolled() -> OfflineRecord {
        let mut r = OfflineRecord::new(t0());
        r.enroll_password_with(&soft(), b"local pw", tiny())
            .unwrap();
        r
    }

    fn check_at(
        r: &mut OfflineRecord,
        secret: &[u8],
        provider: ProviderStatus,
        now: SystemTime,
    ) -> CheckOutcome {
        r.check_password_with(&soft(), secret, provider, 14, now, &TINY)
    }

    fn check(r: &mut OfflineRecord, secret: &[u8]) -> CheckOutcome {
        check_at(r, secret, ProviderStatus::Unreachable, t0() + DAY)
    }

    fn reload(r: &OfflineRecord) -> OfflineRecord {
        OfflineRecord::from_bytes(&r.to_bytes()).unwrap()
    }

    #[test]
    fn hsm_type_accepts_only_soft_and_tpm() {
        assert_eq!("soft".parse(), Ok(HsmType::Soft));
        assert_eq!("tpm".parse(), Ok(HsmType::Tpm));
        for s in ["", "Soft", "TPM", " tpm", "soft\n", "tpm_if_possible"] {
            assert_eq!(s.parse::<HsmType>(), Err(SealerError::UnknownHsmType));
        }
    }

    #[test]
    fn soft_needs_a_key_and_never_supports_a_pin() {
        assert_eq!(
            OfflineSealer::new(HsmType::Soft, None, None).err(),
            Some(SealerError::MissingSoftKey)
        );
        assert!(!soft().supports_pin());
        assert!(!crate::pin_allowed(&soft()));
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn tpm_without_the_feature_is_refused() {
        assert_eq!(
            OfflineSealer::new(HsmType::Tpm, Some(&[7; 32]), None).err(),
            Some(SealerError::TpmNotBuilt)
        );
    }

    #[cfg(feature = "tpm")]
    #[test]
    fn unreachable_tpm_never_falls_back_to_soft() {
        assert_eq!(
            OfflineSealer::new(
                HsmType::Tpm,
                Some(&[7; 32]),
                Some("device:/nonexistent/tpm")
            )
            .err(),
            Some(SealerError::TpmUnavailable)
        );
    }

    #[test]
    fn correct_and_wrong_password() {
        let mut r = enrolled();
        assert_eq!(check(&mut r, b"local px"), CheckOutcome::WrongSecret);
        assert_eq!(r.password_limiter.failures, 1);
        assert_eq!(r.pin_limiter, Limiter::new());
        assert_eq!(check(&mut r, b"local pw"), CheckOutcome::Success);
        assert_eq!(r.password_limiter, Limiter::new());
    }

    #[test]
    fn production_entry_points_enforce_the_production_floor() {
        // A verifier with cheap parameters is refused, not accepted.
        let mut r = enrolled();
        assert_eq!(
            r.check_password(
                &soft(),
                b"local pw",
                ProviderStatus::Unreachable,
                14,
                t0() + DAY
            ),
            CheckOutcome::Unavailable
        );
        r.enroll_password(&soft(), b"local pw").unwrap();
        assert_eq!(
            r.check_password(
                &soft(),
                b"local pw",
                ProviderStatus::Unreachable,
                14,
                t0() + DAY
            ),
            CheckOutcome::Success
        );
    }

    #[test]
    fn record_survives_bytes_and_still_verifies() {
        let r = enrolled();
        let mut back = reload(&r);
        assert_eq!(back, r);
        assert_eq!(back.last_verified_online(), t0());
        assert_eq!(check(&mut back, b"local pw"), CheckOutcome::Success);
    }

    #[test]
    fn limiter_state_survives_bytes_and_still_blocks() {
        let mut r = enrolled();
        for _ in 0..4 {
            assert_eq!(check(&mut r, b"no"), CheckOutcome::WrongSecret);
        }
        let mut r = reload(&r);
        // The exact wait: no sub-second part was dropped.
        assert_eq!(
            check(&mut r, b"local pw"),
            CheckOutcome::Wait(Duration::from_secs(2))
        );
        let mut now = t0() + DAY;
        for _ in 0..6 {
            now += Duration::from_secs(100);
            let out = check_at(&mut r, b"no", ProviderStatus::Unreachable, now);
            assert_eq!(out, CheckOutcome::WrongSecret);
        }
        let mut r = reload(&r);
        let before = r.clone();
        assert_eq!(
            check_at(&mut r, b"local pw", ProviderStatus::Unreachable, now),
            CheckOutcome::Locked(Some(Duration::from_secs(900)))
        );
        assert_eq!(r, before);
    }

    #[test]
    fn every_field_round_trips_exactly() {
        for not_before in [
            None,
            Some(UNIX_EPOCH),
            Some(UNIX_EPOCH + Duration::new(5, 999_999_999)),
            Some(UNIX_EPOCH - Duration::new(5, 1)),
            Some(UNIX_EPOCH + Duration::from_secs(i64::MAX as u64)),
        ] {
            for locked in [false, true] {
                let mut r = OfflineRecord::new(UNIX_EPOCH - Duration::from_nanos(1));
                r.password = Some(vec![1; MAX_STORED_BLOB]);
                r.pin = Some(vec![2; 3]);
                r.password_limiter = Limiter {
                    failures: u32::MAX,
                    lockouts: 7,
                    not_before,
                    locked,
                };
                r.pin_limiter.failures = 3;
                assert_eq!(reload(&r), r);
            }
        }
    }

    #[test]
    fn longest_record_has_the_maximum_length() {
        let mut r = OfflineRecord::new(t0());
        r.password = Some(vec![1; MAX_STORED_BLOB]);
        r.pin = Some(vec![2; MAX_STORED_BLOB]);
        r.password_limiter.not_before = Some(t0());
        r.pin_limiter.not_before = Some(t0());
        assert_eq!(
            r.to_bytes().len(),
            1 + TIME_LEN + 1 + 2 * (4 + MAX_STORED_BLOB) + 2 * (1 + 4 + 4 + TIME_LEN)
        );
        assert_eq!(reload(&r), r);
    }

    #[test]
    fn tampered_blob_is_unavailable_and_not_a_guess() {
        let mut r = enrolled();
        *r.password.as_mut().unwrap().last_mut().unwrap() ^= 1;
        assert_eq!(check(&mut r, b"local pw"), CheckOutcome::Unavailable);
        assert_eq!(r.password_limiter, Limiter::new());
    }

    #[test]
    fn wrong_factor_is_refused() {
        let pin = Verifier::enroll_random(b"local pw", Factor::Pin, tiny()).unwrap();
        let mut r = enrolled();
        r.password = Some(soft().seal(&pin.to_bytes()).unwrap());
        assert_eq!(check(&mut r, b"local pw"), CheckOutcome::Unavailable);
        assert_eq!(r.password_limiter, Limiter::new());
    }

    #[test]
    fn expired_and_future_timestamps_are_denied() {
        let mut r = enrolled();
        let before = r.clone();
        let mut at = |now| check_at(&mut r, b"local pw", ProviderStatus::Unreachable, now);
        assert_eq!(
            at(t0() + 14 * DAY + Duration::from_nanos(1)),
            CheckOutcome::Denied
        );
        assert_eq!(at(t0() - Duration::from_nanos(1)), CheckOutcome::Denied);
        assert_eq!(at(t0() + 14 * DAY), CheckOutcome::Success);
        assert_eq!(r, before);
        // The configured limit is the one that applies.
        assert_eq!(
            r.check_password_with(
                &soft(),
                b"local pw",
                ProviderStatus::Unreachable,
                1,
                t0() + 2 * DAY,
                &TINY
            ),
            CheckOutcome::Denied
        );
        // A new online check makes the record usable again.
        r.set_last_verified_online(t0() + 20 * DAY);
        assert_eq!(
            check_at(
                &mut r,
                b"local pw",
                ProviderStatus::Unreachable,
                t0() + 21 * DAY
            ),
            CheckOutcome::Success
        );
    }

    #[test]
    fn disabled_account_clears_both_blobs() {
        for pin_check in [false, true] {
            let mut r = enrolled();
            r.pin = Some(vec![1; 64]);
            let out = if pin_check {
                r.check_pin(&soft(), b"2580", ProviderStatus::Disabled, 14, t0())
            } else {
                check_at(&mut r, b"local pw", ProviderStatus::Disabled, t0())
            };
            assert_eq!(out, CheckOutcome::DeniedAndInvalidated);
            assert!(!r.has_password() && !r.has_pin());
            assert_eq!(
                check(&mut reload(&r), b"local pw"),
                CheckOutcome::NotEnrolled
            );
        }
    }

    #[test]
    fn active_provider_means_use_online() {
        let mut r = enrolled();
        let before = r.clone();
        assert_eq!(
            check_at(&mut r, b"local pw", ProviderStatus::Active, t0()),
            CheckOutcome::UseOnline
        );
        assert_eq!(r, before);
    }

    #[test]
    fn pin_is_refused_with_soft() {
        let mut r = enrolled();
        assert_eq!(
            r.enroll_pin(&soft(), b"2580"),
            Err(EnrollError::PinUnsupported)
        );
        assert!(!r.has_pin());
        let now = t0() + DAY;
        assert_eq!(
            r.check_pin(&soft(), b"2580", ProviderStatus::Unreachable, 14, now),
            CheckOutcome::NotEnrolled
        );
        // Even a PIN verifier sealed by the soft sealer is not opened.
        let pin = Verifier::enroll_random(b"2580", Factor::Pin, Params::default()).unwrap();
        r.pin = Some(soft().seal(&pin.to_bytes()).unwrap());
        assert_eq!(
            r.check_pin(&soft(), b"2580", ProviderStatus::Unreachable, 14, now),
            CheckOutcome::Unavailable
        );
        assert_eq!(r.pin_limiter, Limiter::new());
    }

    #[test]
    fn pin_seal_errors_map_to_outcomes() {
        let now = t0() + DAY;
        for (error, outcome, failures) in [
            (SealError::WrongPin, CheckOutcome::WrongSecret, 1),
            (SealError::UnusablePin, CheckOutcome::WrongSecret, 1),
            (SealError::LockedOut, CheckOutcome::Locked(None), 0),
            (SealError::Tpm, CheckOutcome::Unavailable, 0),
            (SealError::InvalidBlob, CheckOutcome::Unavailable, 0),
            (SealError::TooLarge, CheckOutcome::Unavailable, 0),
            (SealError::Random, CheckOutcome::Unavailable, 0),
        ] {
            let mut limiter = Limiter::new();
            assert_eq!(pin_unseal_failed(error, &mut limiter, now), outcome);
            assert_eq!(limiter.failures, failures, "{error:?}");
        }
    }

    #[test]
    fn pin_limiter_gates_before_the_sealer() {
        let mut r = enrolled();
        r.pin = Some(vec![1; 64]);
        let now = t0() + DAY;
        r.pin_limiter.not_before = Some(now + Duration::from_secs(9));
        assert_eq!(
            r.check_pin(&soft(), b"2580", ProviderStatus::Unreachable, 14, now),
            CheckOutcome::Wait(Duration::from_secs(9))
        );
        // The password has its own limiter.
        assert_eq!(check(&mut r, b"local pw"), CheckOutcome::Success);
        assert!(r.pin_limiter.not_before.is_some());
    }

    /// Offset of the flags byte: version, then a time (sign, u64, u32).
    const FLAGS: usize = 1 + 13;

    #[test]
    fn malformed_records_are_errors() {
        let mut r = enrolled();
        r.pin = Some(vec![9; 40]);
        r.pin_limiter.not_before = Some(t0());
        let good = r.to_bytes();
        for n in 0..good.len() {
            assert_eq!(
                OfflineRecord::from_bytes(&good[..n]),
                Err(RecordError::Truncated),
                "truncated at {n}"
            );
        }
        let edit = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            OfflineRecord::from_bytes(&b).err()
        };
        assert_eq!(edit(&|b| b.push(0)), Some(RecordError::TrailingBytes));
        assert_eq!(edit(&|b| b[0] = 0), Some(RecordError::UnknownVersion));
        assert_eq!(edit(&|b| b[0] = 3), Some(RecordError::UnknownVersion));
        // Version 2 is only for a record with a passkey.
        assert_eq!(edit(&|b| b[0] = 2), Some(RecordError::UnknownFlags));
        assert_eq!(edit(&|b| b[FLAGS] |= 4), Some(RecordError::UnknownFlags));
        // Times: unknown sign, seconds out of range, nanoseconds >= 1e9, and
        // a second encoding of the epoch.
        assert_eq!(edit(&|b| b[1] = 2), Some(RecordError::BadTime));
        assert_eq!(edit(&|b| b[2..10].fill(0xff)), Some(RecordError::BadTime));
        assert_eq!(
            edit(&|b| b[10..14].copy_from_slice(&1_000_000_000u32.to_le_bytes())),
            Some(RecordError::BadTime)
        );
        assert_eq!(
            edit(&|b| {
                b[1] = 1;
                b[2..14].fill(0);
            }),
            Some(RecordError::BadTime)
        );
        // Blob length.
        for len in [MAX_STORED_BLOB as u32 + 1, u32::MAX] {
            assert_eq!(
                edit(&|b| b[FLAGS + 1..FLAGS + 5].copy_from_slice(&len.to_le_bytes())),
                Some(RecordError::BlobTooLarge)
            );
        }
        // Limiter flags of a record without blobs.
        let mut b = OfflineRecord::new(t0()).to_bytes();
        b[FLAGS + 1] = 4;
        assert_eq!(
            OfflineRecord::from_bytes(&b),
            Err(RecordError::UnknownFlags)
        );
    }

    #[test]
    fn decoding_is_canonical_and_never_panics() {
        let mut r = enrolled();
        r.password_limiter.not_before = Some(t0());
        let good = r.to_bytes();
        for i in 0..good.len() {
            for bit in 0..8 {
                let mut b = good.clone();
                b[i] ^= 1 << bit;
                if let Ok(r) = OfflineRecord::from_bytes(&b) {
                    assert_eq!(r.to_bytes(), b);
                }
            }
        }
    }

    #[test]
    fn debug_does_not_print_blobs() {
        let mut r = OfflineRecord::new(t0());
        r.password = Some(vec![171; 4]);
        r.pin = Some(vec![171; 4]);
        assert!(!format!("{r:?}").contains("171"));
    }

    // Tries one wrong PIN only: `tpm::tests` needs a TPM that is not locked
    // out, and runs after this module.
    #[cfg(feature = "tpm")]
    #[test]
    #[ignore = "requires swtpm; set TUNA_AUTH_TPM_TCTI and run with --ignored"]
    fn tpm_record_round_trip_counts_one_wrong_pin() {
        let tcti = crate::tpm::tests::swtpm_tcti();
        let sealer = OfflineSealer::new(HsmType::Tpm, None, Some(&tcti)).unwrap();
        assert!(sealer.supports_pin());

        let mut r = OfflineRecord::new(t0());
        r.enroll_password_with(&sealer, b"local pw", tiny())
            .unwrap();
        r.enroll_pin_with(&sealer, b"2580", tiny()).unwrap();
        let mut r = reload(&r);

        let now = t0() + DAY;
        let offline = ProviderStatus::Unreachable;
        assert_eq!(
            r.check_password_with(&sealer, b"local pw", offline, 14, now, &TINY),
            CheckOutcome::Success
        );
        assert_eq!(
            r.check_pin_with(&sealer, b"2580", offline, 14, now, &TINY),
            CheckOutcome::Success
        );

        assert_eq!(
            r.check_pin_with(&sealer, b"0000", offline, 14, now, &TINY),
            CheckOutcome::WrongSecret
        );
        assert_eq!(r.pin_limiter.failures, 1);
        assert_eq!(r.password_limiter, Limiter::new());
    }

    /// A limiter that is locked out at `now`.
    fn locked_out(now: SystemTime) -> Limiter {
        let mut limiter = Limiter::new();
        for _ in 0..Policy::default().lockout_after {
            limiter.record_failure(now, &Policy::default());
        }
        limiter
    }

    #[test]
    fn replacing_the_password_clears_only_its_limiter() {
        let now = t0() + DAY;
        let offline = ProviderStatus::Unreachable;
        let (mut r, _) = with_passkey();
        r.password_limiter = locked_out(now);
        r.pin_limiter = locked_out(now);
        r.passkey.as_mut().unwrap().limiter = locked_out(now);
        let (pin_limiter, passkey) = (r.pin_limiter, r.passkey.clone());
        let locked = CheckOutcome::Locked(Some(Policy::default().lockout));

        // Enrolment keeps the lockout.
        r.enroll_password(&soft(), b"new local pw").unwrap();
        assert_eq!(check_at(&mut r, b"new local pw", offline, now), locked);

        r.replace_password(&soft(), b"new local pw").unwrap();
        assert_eq!(r.password_limiter, Limiter::new());
        assert_eq!(r.pin_limiter, pin_limiter);
        assert!(r.passkey == passkey);
        assert_eq!(
            check_at(&mut r, b"new local pw", offline, now),
            CheckOutcome::Success
        );
    }

    #[test]
    fn a_refused_pin_replacement_changes_nothing() {
        let mut r = enrolled();
        r.pin = Some(vec![1; 64]);
        r.pin_limiter = locked_out(t0());
        let before = r.clone();
        assert_eq!(
            r.replace_pin(&soft(), b"2580"),
            Err(EnrollError::PinUnsupported)
        );
        assert_eq!(r, before);
    }

    // No wrong PIN reaches the TPM: the limiters are set directly.
    #[cfg(feature = "tpm")]
    #[test]
    #[ignore = "requires swtpm; set TUNA_AUTH_TPM_TCTI and run with --ignored"]
    fn tpm_replacing_the_pin_clears_only_its_limiter() {
        let tcti = crate::tpm::tests::swtpm_tcti();
        let sealer = OfflineSealer::new(HsmType::Tpm, None, Some(&tcti)).unwrap();
        let now = t0() + DAY;

        let mut r = OfflineRecord::new(t0());
        r.enroll_password_with(&sealer, b"local pw", tiny())
            .unwrap();
        r.enroll_pin_with(&sealer, b"2580", tiny()).unwrap();
        r.password_limiter = locked_out(now);
        r.pin_limiter = locked_out(now);
        let password_limiter = r.password_limiter;

        // Enrolment keeps the lockout.
        r.enroll_pin(&sealer, b"9753").unwrap();
        assert_eq!(r.pin_limiter, locked_out(now));

        r.replace_pin(&sealer, b"9753").unwrap();
        assert_eq!(r.pin_limiter, Limiter::new());
        assert_eq!(r.password_limiter, password_limiter);
        assert_eq!(
            r.check_pin_with(
                &sealer,
                b"9753",
                ProviderStatus::Unreachable,
                14,
                now,
                &TINY
            ),
            CheckOutcome::Success
        );
    }

    /// A version 1 record as the previous release wrote it: a password blob
    /// and a locked-out password limiter.
    fn version_1_bytes(blob: &[u8]) -> Vec<u8> {
        let mut b = vec![1];
        put_time(&mut b, t0());
        b.push(HAS_PASSWORD);
        b.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        b.extend_from_slice(blob);
        b.push(HAS_NOT_BEFORE | LOCKED);
        b.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        put_time(&mut b, t0() + 2 * DAY);
        b.extend_from_slice(&[0; 9]);
        b
    }

    fn with_passkey() -> (OfflineRecord, TestKey) {
        let key = TestKey::new();
        let mut r = enrolled();
        r.enroll_passkey(&soft(), &key.credential(5)).unwrap();
        (r, key)
    }

    fn request(r: &mut OfflineRecord) -> Result<Vec<u8>, CheckOutcome> {
        r.passkey_credential_id(&soft(), ProviderStatus::Unreachable, 14, t0() + DAY)
    }

    #[test]
    fn version_1_record_keeps_password_and_limiter_state() {
        let blob = enrolled().password.unwrap();
        let bytes = version_1_bytes(&blob);
        let mut r = OfflineRecord::from_bytes(&bytes).unwrap();
        assert!(r.has_password() && !r.has_passkey());
        assert_eq!(r.last_verified_online(), t0());
        assert_eq!(r.password_limiter.lockouts, 1);
        assert_eq!(check(&mut r, b"local pw"), CheckOutcome::Locked(Some(DAY)));
        // Without a passkey it is written back as version 1, byte for byte.
        assert_eq!(r.to_bytes(), bytes);
        r.enroll_passkey(&soft(), &TestKey::new().credential(0))
            .unwrap();
        let back = reload(&r);
        assert_eq!(back.to_bytes()[0], 2);
        assert_eq!(back.password, Some(blob));
        assert_eq!(back.password_limiter, r.password_limiter);
    }

    #[test]
    fn version_2_round_trips_and_is_strict() {
        let (mut r, key) = with_passkey();
        r.passkey.as_mut().unwrap().limiter.not_before = Some(t0());
        let good = r.to_bytes();
        assert_eq!(good[0], 2);
        let mut back = reload(&r);
        assert_eq!(back, r);
        assert_eq!(request(&mut back), Ok(key.id.clone()));
        for n in 0..good.len() {
            assert_eq!(
                OfflineRecord::from_bytes(&good[..n]),
                Err(RecordError::Truncated),
                "truncated at {n}"
            );
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(
            OfflineRecord::from_bytes(&long),
            Err(RecordError::TrailingBytes)
        );
        for i in 0..good.len() {
            for bit in 0..8 {
                let mut b = good.clone();
                b[i] ^= 1 << bit;
                if let Ok(r) = OfflineRecord::from_bytes(&b) {
                    assert_eq!(r.to_bytes(), b);
                }
            }
        }
    }

    #[test]
    fn longest_version_2_record_has_the_maximum_length() {
        let (mut r, _) = with_passkey();
        r.password = Some(vec![1; MAX_STORED_BLOB]);
        r.pin = Some(vec![2; MAX_STORED_BLOB]);
        r.password_limiter.not_before = Some(t0());
        r.pin_limiter.not_before = Some(t0());
        let passkey = r.passkey.as_mut().unwrap();
        passkey.blob = vec![3; MAX_STORED_BLOB];
        passkey.limiter.not_before = Some(t0());
        assert_eq!(r.to_bytes().len(), MAX_RECORD);
        assert_eq!(reload(&r), r);
    }

    #[test]
    fn longest_credential_id_is_sealed_and_returned() {
        let key = TestKey::new();
        let mut credential = key.credential(0);
        credential.id = vec![9; MAX_CREDENTIAL_ID_LEN];
        let mut r = enrolled();
        r.enroll_passkey(&soft(), &credential).unwrap();
        assert_eq!(request(&mut reload(&r)), Ok(credential.id.clone()));
        for id in [vec![], vec![9; MAX_CREDENTIAL_ID_LEN + 1]] {
            credential.id = id;
            let mut r = enrolled();
            assert_eq!(
                r.enroll_passkey(&soft(), &credential),
                Err(EnrollError::CredentialId)
            );
            assert!(!r.has_passkey());
        }
    }

    #[test]
    fn passkey_needs_a_password_and_is_never_replaced() {
        let mut r = OfflineRecord::new(t0());
        assert_eq!(
            r.enroll_passkey(&soft(), &TestKey::new().credential(0)),
            Err(EnrollError::NoPassword)
        );
        assert_eq!(r, OfflineRecord::new(t0()));
        let (mut r, _) = with_passkey();
        let before = r.clone();
        assert_eq!(
            r.enroll_passkey(&soft(), &TestKey::new().credential(0)),
            Err(EnrollError::PasskeyEnrolled)
        );
        assert_eq!(r, before);
    }

    #[test]
    fn unopenable_passkey_is_unavailable_and_not_a_guess() {
        let (mut r, key) = with_passkey();
        // A password verifier is not a passkey blob, and neither is damage.
        let password = r.password.clone().unwrap();
        let mut damaged = r.passkey.as_ref().unwrap().blob.clone();
        *damaged.last_mut().unwrap() ^= 1;
        for blob in [password, damaged] {
            r.passkey.as_mut().unwrap().blob = blob;
            assert_eq!(request(&mut r), Err(CheckOutcome::Unavailable));
            let signed = key.sign(&CHALLENGE, 6);
            let attempt = PasskeyAttempt::Assertion {
                challenge: &CHALLENGE,
                assertion: signed.assertion(),
            };
            assert_eq!(
                r.check_passkey(&soft(), attempt, ProviderStatus::Unreachable, 14, t0()),
                PasskeyOutcome::Checked(CheckOutcome::Unavailable)
            );
            assert_eq!(r.passkey.as_ref().unwrap().limiter, Limiter::new());
        }
    }
}
