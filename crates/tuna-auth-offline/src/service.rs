//! What the broker calls for offline logins: one [`OfflineStore`] and one
//! [`OfflineSealer`] behind a single type, so that no caller can pair a
//! record with the wrong sealer or skip the store.

use std::fmt;
use std::path::Path;
use std::time::SystemTime;

use tuna_auth_passkey::Credential;

use crate::{
    CheckOutcome, Enrolled, Factor, HsmType, OfflineSealer, OfflineStore, PasskeyAttempt,
    PasskeyOutcome, ProviderStatus, SealerError, StoreError,
};

/// Why an [`OfflineAuth`] operation failed. Never carries secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineAuthError {
    /// The store failed.
    Store(StoreError),
    /// The configured sealer cannot be used.
    Sealer(SealerError),
}

impl fmt::Display for OfflineAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OfflineAuthError::Store(e) => e.fmt(f),
            OfflineAuthError::Sealer(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OfflineAuthError {}

impl From<StoreError> for OfflineAuthError {
    fn from(e: StoreError) -> Self {
        OfflineAuthError::Store(e)
    }
}

impl From<SealerError> for OfflineAuthError {
    fn from(e: SealerError) -> Self {
        OfflineAuthError::Sealer(e)
    }
}

/// The offline store together with the configured sealer.
#[derive(Debug)]
pub struct OfflineAuth {
    store: OfflineStore,
    sealer: OfflineSealer,
}

impl OfflineAuth {
    /// Open the store in `dir` (see [`OfflineStore::open`]) and the sealer
    /// for `hsm_type`. `tcti` is used only by [`HsmType::Tpm`], as in
    /// [`OfflineSealer::new`].
    ///
    /// The software key is loaded or created only for [`HsmType::Soft`]. A
    /// TPM that is missing or not built in is an error, never a reason to use
    /// the software sealer.
    pub fn open(
        dir: impl AsRef<Path>,
        hsm_type: HsmType,
        tcti: Option<&str>,
    ) -> Result<Self, OfflineAuthError> {
        let store = OfflineStore::open(dir)?;
        let soft_key = match hsm_type {
            HsmType::Soft => Some(store.load_or_create_soft_key()?),
            HsmType::Tpm => None,
        };
        let sealer = OfflineSealer::new(hsm_type, soft_key.as_deref(), tcti)?;
        Ok(Self { store, sealer })
    }

    /// The factors the user can be offered. A stored PIN counts only if
    /// [`OfflineSealer::supports_pin`]. A damaged or unsafe record is an
    /// error, not "nothing enrolled".
    pub fn enrolled(&self, uid: u32) -> Result<Enrolled, OfflineAuthError> {
        let stored = self.store.enrolled(uid)?;
        Ok(Enrolled {
            password: stored.password,
            pin: stored.pin && self.sealer.supports_pin(),
            passkey: stored.passkey,
        })
    }

    /// Check one factor against the stored record, with the guarantees of
    /// [`OfflineStore::check_password`].
    ///
    /// With [`ProviderStatus::Disabled`] the secret is not tried and the
    /// user's record is deleted. The outcome is then
    /// [`CheckOutcome::DeniedAndInvalidated`], also if there was no record,
    /// or [`CheckOutcome::Unavailable`] if the record may still be on disk.
    pub fn check(
        &self,
        uid: u32,
        factor: Factor,
        secret: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> CheckOutcome {
        if provider == ProviderStatus::Disabled {
            return self.refuse_disabled(uid);
        }
        let (store, sealer) = (&self.store, &self.sealer);
        match factor {
            Factor::Password => {
                store.check_password(uid, sealer, secret, provider, offline_max_days, now)
            }
            Factor::Pin => store.check_pin(uid, sealer, secret, provider, offline_max_days, now),
        }
    }

    /// [`OfflineStore::passkey_credential_id`]: ask before the key is
    /// touched. A disabled account is handled as in [`OfflineAuth::check`].
    pub fn passkey_credential_id(
        &self,
        uid: u32,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> Result<Vec<u8>, CheckOutcome> {
        if provider == ProviderStatus::Disabled {
            return Err(self.refuse_disabled(uid));
        }
        self.store
            .passkey_credential_id(uid, &self.sealer, provider, offline_max_days, now)
    }

    /// [`OfflineStore::check_passkey`]. A disabled account is handled as in
    /// [`OfflineAuth::check`].
    pub fn check_passkey(
        &self,
        uid: u32,
        attempt: PasskeyAttempt<'_>,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> PasskeyOutcome {
        if provider == ProviderStatus::Disabled {
            return PasskeyOutcome::Checked(self.refuse_disabled(uid));
        }
        self.store
            .check_passkey(uid, &self.sealer, attempt, provider, offline_max_days, now)
    }

    fn refuse_disabled(&self, uid: u32) -> CheckOutcome {
        match self.store.invalidate(uid) {
            Ok(()) => CheckOutcome::DeniedAndInvalidated,
            Err(_) => CheckOutcome::Unavailable,
        }
    }

    /// [`OfflineStore::record_online`].
    pub fn record_online(&self, uid: u32, now: SystemTime) -> Result<(), OfflineAuthError> {
        Ok(self.store.record_online(uid, now)?)
    }

    /// [`OfflineStore::enroll_password`].
    pub fn enroll_password(&self, uid: u32, password: &[u8]) -> Result<(), OfflineAuthError> {
        Ok(self.store.enroll_password(uid, &self.sealer, password)?)
    }

    /// [`OfflineStore::enroll_pin`].
    pub fn enroll_pin(&self, uid: u32, pin: &[u8]) -> Result<(), OfflineAuthError> {
        Ok(self.store.enroll_pin(uid, &self.sealer, pin)?)
    }

    /// [`OfflineStore::replace_password`].
    pub fn replace_password(&self, uid: u32, password: &[u8]) -> Result<(), OfflineAuthError> {
        Ok(self.store.replace_password(uid, &self.sealer, password)?)
    }

    /// [`OfflineStore::replace_pin`].
    pub fn replace_pin(&self, uid: u32, pin: &[u8]) -> Result<(), OfflineAuthError> {
        Ok(self.store.replace_pin(uid, &self.sealer, pin)?)
    }

    /// [`OfflineStore::enroll_passkey`].
    pub fn enroll_passkey(
        &self,
        uid: u32,
        credential: &Credential,
    ) -> Result<(), OfflineAuthError> {
        Ok(self.store.enroll_passkey(uid, &self.sealer, credential)?)
    }

    /// [`OfflineStore::invalidate`].
    pub fn invalidate(&self, uid: u32) -> Result<(), OfflineAuthError> {
        Ok(self.store.invalidate(uid)?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::test_key::TestKey;
    use crate::{EnrollError, OfflineRecord, RecordError};

    const UID: u32 = 60_001;
    const OFFLINE: ProviderStatus = ProviderStatus::Unreachable;

    fn t0() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    /// A 0700 directory, removed on drop.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let mut id = [0; 8];
            getrandom::fill(&mut id).unwrap();
            let name = format!("tuna-auth-service-{:016x}", u64::from_le_bytes(id));
            let dir = std::env::temp_dir().join(name);
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }

        fn soft(&self) -> OfflineAuth {
            OfflineAuth::open(&self.0, HsmType::Soft, None).unwrap()
        }

        fn record(&self) -> PathBuf {
            self.0.join("60001.offline")
        }

        fn write_record(&self, bytes: &[u8]) {
            fs::write(self.record(), bytes).unwrap();
            chmod(&self.record(), 0o600);
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn enrolled(password: bool, pin: bool) -> Result<Enrolled, OfflineAuthError> {
        Ok(Enrolled {
            password,
            pin,
            passkey: false,
        })
    }

    #[test]
    fn enrolled_reports_the_stored_factors() {
        let dir = TestDir::new();
        let auth = dir.soft();
        assert_eq!(auth.enrolled(UID), enrolled(false, false));
        assert!(!dir.record().exists());
        auth.record_online(UID, t0()).unwrap();
        assert_eq!(auth.enrolled(UID), enrolled(false, false));
        auth.enroll_password(UID, b"local pw").unwrap();
        let before = fs::read(dir.record()).unwrap();
        assert_eq!(dir.soft().enrolled(UID), enrolled(true, false));
        assert_eq!(fs::read(dir.record()).unwrap(), before);
        auth.invalidate(UID).unwrap();
        assert_eq!(auth.enrolled(UID), enrolled(false, false));
    }

    #[test]
    fn stored_pin_is_not_usable_without_a_tpm() {
        let dir = TestDir::new();
        let auth = dir.soft();
        // Splice a PIN blob into an empty record: its flags follow the
        // version byte and the 13-byte time.
        let mut bytes = OfflineRecord::new(t0()).to_bytes();
        bytes.splice(14..15, [2, 3, 0, 0, 0, 9, 9, 9]);
        assert!(OfflineRecord::from_bytes(&bytes).unwrap().has_pin());
        dir.write_record(&bytes);
        assert_eq!(auth.store.enrolled(UID).map(|e| e.pin), Ok(true));
        assert_eq!(auth.enrolled(UID), enrolled(false, false));
        assert_eq!(
            auth.enroll_pin(UID, b"2580"),
            Err(OfflineAuthError::Store(StoreError::Enroll(
                EnrollError::PinUnsupported
            )))
        );
    }

    #[test]
    fn damaged_or_unsafe_record_is_an_error_not_unenrolled() {
        let dir = TestDir::new();
        let auth = dir.soft();
        dir.write_record(b"");
        assert_eq!(
            auth.enrolled(UID),
            Err(StoreError::Record(RecordError::Truncated).into())
        );
        dir.write_record(&OfflineRecord::new(t0()).to_bytes());
        assert_eq!(auth.enrolled(UID), enrolled(false, false));
        chmod(&dir.record(), 0o640);
        assert_eq!(auth.enrolled(UID), Err(StoreError::UnsafeFile.into()));
    }

    #[test]
    fn check_uses_the_named_factor() {
        let dir = TestDir::new();
        let auth = dir.soft();
        auth.record_online(UID, t0()).unwrap();
        auth.enroll_password(UID, b"local pw").unwrap();
        let check = |factor| auth.check(UID, factor, b"local pw", OFFLINE, 14, t0());
        assert_eq!(check(Factor::Password), CheckOutcome::Success);
        assert_eq!(check(Factor::Pin), CheckOutcome::NotEnrolled);
    }

    #[test]
    fn disabled_account_loses_its_record() {
        let dir = TestDir::new();
        let auth = dir.soft();
        let check = |factor| auth.check(UID, factor, b"pw", ProviderStatus::Disabled, 14, t0());
        for factor in [Factor::Password, Factor::Pin] {
            // Also a record that does not parse, and no record at all.
            dir.write_record(b"damaged");
            assert_eq!(check(factor), CheckOutcome::DeniedAndInvalidated);
            assert!(!dir.record().exists());
            assert_eq!(check(factor), CheckOutcome::DeniedAndInvalidated);
        }
        auth.record_online(UID, t0()).unwrap();
        chmod(&dir.0.join("store.lock"), 0o644);
        assert_eq!(check(Factor::Password), CheckOutcome::Unavailable);
        assert!(dir.record().exists());
    }

    #[test]
    fn disabled_account_loses_its_passkey() {
        let dir = TestDir::new();
        let auth = dir.soft();
        let key = TestKey::new();
        auth.record_online(UID, t0()).unwrap();
        auth.enroll_password(UID, b"local pw").unwrap();
        auth.enroll_passkey(UID, &key.credential(0)).unwrap();
        assert!(auth.enrolled(UID).unwrap().passkey);
        assert_eq!(
            auth.passkey_credential_id(UID, OFFLINE, 14, t0()),
            Ok(key.id.clone())
        );
        let disabled = ProviderStatus::Disabled;
        assert_eq!(
            auth.check_passkey(UID, PasskeyAttempt::WrongPin, disabled, 14, t0()),
            PasskeyOutcome::Checked(CheckOutcome::DeniedAndInvalidated)
        );
        assert!(!dir.record().exists());
        assert_eq!(
            auth.passkey_credential_id(UID, disabled, 14, t0()),
            Err(CheckOutcome::DeniedAndInvalidated)
        );
        assert_eq!(auth.enrolled(UID), enrolled(false, false));
    }

    #[test]
    fn unusable_directory_is_a_store_error() {
        let dir = TestDir::new();
        assert_eq!(
            OfflineAuth::open(dir.0.join("missing"), HsmType::Soft, None).err(),
            Some(StoreError::Io(io::ErrorKind::NotFound).into())
        );
    }

    #[cfg(not(feature = "tpm"))]
    #[test]
    fn tpm_without_the_feature_is_an_error_and_makes_no_soft_key() {
        let dir = TestDir::new();
        assert_eq!(
            OfflineAuth::open(&dir.0, HsmType::Tpm, None).err(),
            Some(SealerError::TpmNotBuilt.into())
        );
        assert!(!dir.0.join("soft.key").exists());
        dir.soft();
        assert!(dir.0.join("soft.key").exists());
    }
}
