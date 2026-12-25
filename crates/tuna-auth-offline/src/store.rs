//! Durable storage of [`OfflineRecord`]s and of the software sealer's key.
//!
//! One file per user, named by UID, in a directory that must already exist
//! and be private (0700) to the broker. The store relies on that: it does not
//! protect against someone who can write there or restore an old copy.
//!
//! Every operation holds one exclusive lock across its load, change and
//! store. The lock is a separate file, because a write replaces the record's
//! inode. Writes go to a temporary file that is synced and renamed over the
//! target, then the directory is synced.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use tuna_auth_passkey::Credential;
use zeroize::Zeroizing;

use crate::record::MAX_RECORD;
use crate::{
    CheckOutcome, EnrollError, OfflineRecord, OfflineSealer, PasskeyAttempt, PasskeyOutcome,
    ProviderStatus, RecordError,
};

const LOCK_FILE: &str = "store.lock";
/// One fixed name is enough under the lock, and a stale one is replaced.
const TMP_FILE: &str = "store.tmp";
const KEY_FILE: &str = "soft.key";
const SOFT_KEY_LEN: usize = 32;

/// Why a store operation failed. Never carries secrets or file contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// The store's path is a symlink, not a directory, or open to group or
    /// others.
    UnsafeDirectory,
    /// A file in the store is not a regular file, or is open to group or
    /// others.
    UnsafeFile,
    /// The record file is longer than any valid record.
    TooLarge,
    /// The record file does not parse.
    Record(RecordError),
    /// The user has no record yet: an online login must come first.
    NoRecord,
    /// The factor could not be enrolled.
    Enroll(EnrollError),
    /// The software key file has the wrong length.
    BadSoftKey,
    /// The random source failed while creating the software key.
    Random,
    /// A file operation failed.
    Io(io::ErrorKind),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::UnsafeDirectory => {
                f.write_str("offline store is not a directory private to its owner")
            }
            StoreError::UnsafeFile => {
                f.write_str("file in offline store is not a regular file private to its owner")
            }
            StoreError::TooLarge => f.write_str("offline record file too large"),
            StoreError::Record(e) => e.fmt(f),
            StoreError::NoRecord => f.write_str("no offline record for this user"),
            StoreError::Enroll(e) => e.fmt(f),
            StoreError::BadSoftKey => f.write_str("software key file has the wrong length"),
            StoreError::Random => f.write_str("could not generate the software key"),
            StoreError::Io(kind) => write!(f, "offline store I/O failed: {kind}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e.kind())
    }
}

/// Which factors a user's record holds. No record means none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enrolled {
    /// A local password.
    pub password: bool,
    /// A PIN.
    pub pin: bool,
    /// A passkey.
    pub passkey: bool,
}

/// Where a test makes [`OfflineStore::write`] fail.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailAt {
    /// While writing the temporary file, like a full disk.
    Write,
    /// After the rename.
    DirSync,
}

/// The broker's directory of offline records.
#[derive(Debug)]
pub struct OfflineStore {
    dir: PathBuf,
    #[cfg(test)]
    fail_at: Option<FailAt>,
}

impl OfflineStore {
    /// Use an existing directory. It is refused if it is a symlink or if
    /// group or others have any access; it is never created or changed.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        // Drops a trailing slash, which would make lstat follow a symlink.
        let dir: PathBuf = dir.as_ref().components().collect();
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir() || !is_private(&meta) {
            return Err(StoreError::UnsafeDirectory);
        }
        Ok(Self {
            dir,
            #[cfg(test)]
            fail_at: None,
        })
    }

    /// Which factors the stored record holds, whether or not the sealer in
    /// use can open them. Changes nothing. A damaged or unsafe record is an
    /// error.
    pub fn enrolled(&self, uid: u32) -> Result<Enrolled, StoreError> {
        let _lock = self.lock()?;
        let record = self.load(uid)?;
        Ok(Enrolled {
            password: record.as_ref().is_some_and(OfflineRecord::has_password),
            pin: record.as_ref().is_some_and(OfflineRecord::has_pin),
            passkey: record.as_ref().is_some_and(OfflineRecord::has_passkey),
        })
    }

    /// [`OfflineRecord::check_password`] on the stored record. The changed
    /// record is on disk before this returns. If it cannot be loaded or
    /// stored, the outcome is [`CheckOutcome::Unavailable`] whether or not
    /// the password was right.
    ///
    /// With [`ProviderStatus::Disabled`], `Unavailable` means the factors may
    /// still be on disk: call [`OfflineStore::invalidate`].
    pub fn check_password(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        password: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> CheckOutcome {
        self.check(uid, |r| {
            r.check_password(sealer, password, provider, offline_max_days, now)
        })
    }

    /// [`OfflineRecord::check_pin`] on the stored record, with the same
    /// guarantees as [`OfflineStore::check_password`].
    pub fn check_pin(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        pin: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> CheckOutcome {
        self.check(uid, |r| {
            r.check_pin(sealer, pin, provider, offline_max_days, now)
        })
    }

    /// [`OfflineRecord::passkey_credential_id`] on the stored record, with
    /// the guarantees of [`OfflineStore::check_password`].
    pub fn passkey_credential_id(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> Result<Vec<u8>, CheckOutcome> {
        let asked = self.update(uid, |r| {
            r.passkey_credential_id(sealer, provider, offline_max_days, now)
        });
        match asked {
            Ok(Some(answer)) => answer,
            Ok(None) => Err(CheckOutcome::NotEnrolled),
            Err(_) => Err(CheckOutcome::Unavailable),
        }
    }

    /// [`OfflineRecord::check_passkey`] on the stored record, with the
    /// guarantees of [`OfflineStore::check_password`]: the new counter is on
    /// disk before a success is returned.
    pub fn check_passkey(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        attempt: PasskeyAttempt<'_>,
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> PasskeyOutcome {
        let checked = self.update(uid, |r| {
            r.check_passkey(sealer, attempt, provider, offline_max_days, now)
        });
        match checked {
            Ok(Some(outcome)) => outcome,
            Ok(None) => PasskeyOutcome::Checked(CheckOutcome::NotEnrolled),
            Err(_) => PasskeyOutcome::Checked(CheckOutcome::Unavailable),
        }
    }

    /// Note a successful online login at `now`. Creates the record if there
    /// is none, and otherwise keeps its factors and limiters. A record whose
    /// contents are damaged is replaced by one without factors.
    pub fn record_online(&self, uid: u32, now: SystemTime) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let record = match self.load(uid) {
            Ok(Some(mut record)) => {
                record.set_last_verified_online(now);
                record
            }
            Ok(None) | Err(StoreError::Record(_) | StoreError::TooLarge) => OfflineRecord::new(now),
            Err(e) => return Err(e),
        };
        self.write(&record_name(uid), &record.to_bytes())
    }

    /// [`OfflineRecord::enroll_password`] on the stored record, which must
    /// exist. On an error the stored record is unchanged.
    pub fn enroll_password(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        password: &[u8],
    ) -> Result<(), StoreError> {
        self.enroll(uid, |r| r.enroll_password(sealer, password))
    }

    /// [`OfflineRecord::enroll_pin`] on the stored record, which must exist.
    /// On an error the stored record is unchanged.
    pub fn enroll_pin(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        pin: &[u8],
    ) -> Result<(), StoreError> {
        self.enroll(uid, |r| r.enroll_pin(sealer, pin))
    }

    /// [`OfflineRecord::replace_password`] on the stored record, which must
    /// exist. On an error the stored record is unchanged.
    pub fn replace_password(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        password: &[u8],
    ) -> Result<(), StoreError> {
        self.enroll(uid, |r| r.replace_password(sealer, password))
    }

    /// [`OfflineRecord::replace_pin`] on the stored record, which must exist.
    /// On an error the stored record is unchanged.
    pub fn replace_pin(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        pin: &[u8],
    ) -> Result<(), StoreError> {
        self.enroll(uid, |r| r.replace_pin(sealer, pin))
    }

    /// [`OfflineRecord::enroll_passkey`] on the stored record, which must
    /// exist. On an error the stored record is unchanged.
    pub fn enroll_passkey(
        &self,
        uid: u32,
        sealer: &OfflineSealer,
        credential: &Credential,
    ) -> Result<(), StoreError> {
        self.enroll(uid, |r| r.enroll_passkey(sealer, credential))
    }

    /// Delete the user's record. Having none is a success.
    pub fn invalidate(&self, uid: u32) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        remove_if_present(&self.dir.join(record_name(uid)))?;
        // Also when it was already gone: an earlier sync may have failed.
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// The key for [`crate::HsmType::Soft`], created on first use. Do not
    /// call this for [`crate::HsmType::Tpm`], which needs no key on disk. An
    /// existing key file is never overwritten.
    pub fn load_or_create_soft_key(&self) -> Result<Zeroizing<[u8; SOFT_KEY_LEN]>, StoreError> {
        let _lock = self.lock()?;
        let mut key = Zeroizing::new([0; SOFT_KEY_LEN]);
        match self.read(KEY_FILE, SOFT_KEY_LEN) {
            Ok(Some(bytes)) if bytes.len() == SOFT_KEY_LEN => key.copy_from_slice(&bytes),
            Ok(Some(_)) | Err(StoreError::TooLarge) => return Err(StoreError::BadSoftKey),
            Ok(None) => {
                getrandom::fill(&mut *key).map_err(|_| StoreError::Random)?;
                self.write(KEY_FILE, &*key)?;
            }
            Err(e) => return Err(e),
        }
        Ok(key)
    }

    fn check(
        &self,
        uid: u32,
        check: impl FnOnce(&mut OfflineRecord) -> CheckOutcome,
    ) -> CheckOutcome {
        match self.update(uid, check) {
            Ok(outcome) => outcome.unwrap_or(CheckOutcome::NotEnrolled),
            Err(_) => CheckOutcome::Unavailable,
        }
    }

    /// Load, change and store the record under the lock. `None` if there is
    /// no record.
    fn update<T>(
        &self,
        uid: u32,
        change: impl FnOnce(&mut OfflineRecord) -> T,
    ) -> Result<Option<T>, StoreError> {
        let _lock = self.lock()?;
        let Some(mut record) = self.load(uid)? else {
            return Ok(None);
        };
        let result = change(&mut record);
        // Even if nothing changed: skipping the write would let a full disk
        // tell a right guess (often no change) from a wrong one.
        self.write(&record_name(uid), &record.to_bytes())?;
        Ok(Some(result))
    }

    fn enroll(
        &self,
        uid: u32,
        enroll: impl FnOnce(&mut OfflineRecord) -> Result<(), EnrollError>,
    ) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let mut record = self.load(uid)?.ok_or(StoreError::NoRecord)?;
        let before = record.clone();
        enroll(&mut record).map_err(StoreError::Enroll)?;
        let name = record_name(uid);
        let written = self.write(&name, &record.to_bytes());
        // Syncing the directory can fail after the rename: put the old record
        // back.
        if written.is_err() && self.load(uid).ok().flatten().as_ref() != Some(&before) {
            let _ = self.write(&name, &before.to_bytes());
        }
        written
    }

    fn load(&self, uid: u32) -> Result<Option<OfflineRecord>, StoreError> {
        self.read(&record_name(uid), MAX_RECORD)?
            .map(|bytes| OfflineRecord::from_bytes(&bytes).map_err(StoreError::Record))
            .transpose()
    }

    /// Take the store's lock; dropping the file releases it.
    fn lock(&self) -> Result<File, StoreError> {
        let path = self.dir.join(LOCK_FILE);
        let file = loop {
            if let Some(file) = open_private(&path)? {
                break file;
            }
            match create_private(&path) {
                // Someone else created it first: open and check theirs.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                created => break created?,
            }
        };
        loop {
            match file.lock() {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                locked => {
                    locked?;
                    return Ok(file);
                }
            }
        }
    }

    /// The contents of a file of at most `max` bytes, or `None` if there is
    /// no such file. Never reads more than `max + 1` bytes.
    fn read(&self, name: &str, max: usize) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let Some(mut file) = open_private(&self.dir.join(name))? else {
            return Ok(None);
        };
        // Allocated once, so that no copy of a key is left behind.
        let mut buf = Zeroizing::new(vec![0; max + 1]);
        let mut len = 0;
        loop {
            match file.read(&mut buf[len..]) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        if len > max {
            return Err(StoreError::TooLarge);
        }
        buf.truncate(len);
        Ok(Some(buf))
    }

    /// Replace a file atomically and durably. The caller holds the lock.
    fn write(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let tmp = self.dir.join(TMP_FILE);
        // Left by a crash.
        remove_if_present(&tmp)?;
        let dir = File::open(&self.dir)?;
        let replaced = self
            .write_tmp(&tmp, bytes)
            .and_then(|()| fs::rename(&tmp, self.dir.join(name)));
        if let Err(e) = replaced {
            let _ = fs::remove_file(&tmp);
            return Err(e.into());
        }
        #[cfg(test)]
        if self.fail_at == Some(FailAt::DirSync) {
            return Err(StoreError::Io(io::ErrorKind::Other));
        }
        dir.sync_all()?;
        Ok(())
    }

    fn write_tmp(&self, tmp: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut file = create_private(tmp)?;
        #[cfg(test)]
        if self.fail_at == Some(FailAt::Write) {
            return Err(io::ErrorKind::StorageFull.into());
        }
        file.write_all(bytes)?;
        file.sync_all()
    }
}

/// Built only from the number, so no user-supplied text reaches a path.
fn record_name(uid: u32) -> String {
    format!("{uid}.offline")
}

fn is_private(meta: &fs::Metadata) -> bool {
    meta.mode() & 0o077 == 0
}

fn create_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Open a regular file that only its owner can access, or `None` if there is
/// nothing at `path`.
fn open_private(path: &Path) -> Result<Option<File>, StoreError> {
    let found = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        found => found?,
    };
    if !found.is_file() || !is_private(&found) {
        return Err(StoreError::UnsafeFile);
    }
    let file = File::open(path)?;
    // The file opened must be the one that was checked.
    let opened = file.metadata()?;
    if (opened.dev(), opened.ino()) != (found.dev(), found.ino()) {
        return Err(StoreError::UnsafeFile);
    }
    Ok(Some(file))
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        removed => removed,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::sync::Barrier;
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;
    use crate::test_key::{CHALLENGE, Signed, TestKey};
    use crate::{Floor, HsmType, Params, PasskeyAttempt, PasskeyOutcome};

    const UID: u32 = 60_001;
    const DAY: Duration = Duration::from_secs(86_400);
    const TINY: Floor = Floor {
        m_kib: 8,
        t: 1,
        p: 1,
    };

    fn tiny() -> Params {
        Params::new_with_floor(8, 1, 1, &TINY).unwrap()
    }

    /// The last online check.
    fn t0() -> SystemTime {
        UNIX_EPOCH + Duration::new(1_800_000_000, 5)
    }

    fn soft() -> OfflineSealer {
        OfflineSealer::new(HsmType::Soft, Some(&[7; 32]), None).unwrap()
    }

    /// A 0700 directory, removed on drop.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let mut id = [0; 8];
            getrandom::fill(&mut id).unwrap();
            let name = format!("tuna-auth-offline-{:016x}", u64::from_le_bytes(id));
            let dir = std::env::temp_dir().join(name);
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }

        fn store(&self) -> OfflineStore {
            OfflineStore::open(&self.0).unwrap()
        }

        fn record(&self) -> PathBuf {
            self.0.join("60001.offline")
        }

        /// A store with an enrolled password, using cheap parameters.
        fn enrolled(&self) -> OfflineStore {
            let store = self.store();
            store.record_online(UID, t0()).unwrap();
            enroll(&store, b"local pw").unwrap();
            store
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn enroll(store: &OfflineStore, password: &[u8]) -> Result<(), StoreError> {
        store.enroll(UID, |r| r.enroll_password_with(&soft(), password, tiny()))
    }

    fn check_as(store: &OfflineStore, secret: &[u8], provider: ProviderStatus) -> CheckOutcome {
        store.check(UID, |r| {
            r.check_password_with(&soft(), secret, provider, 14, t0() + DAY, &TINY)
        })
    }

    fn check(store: &OfflineStore, secret: &[u8]) -> CheckOutcome {
        check_as(store, secret, ProviderStatus::Unreachable)
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn enrolled_password_works_after_reopening() {
        let dir = TestDir::new();
        dir.enrolled();
        assert_eq!(check(&dir.store(), b"local px"), CheckOutcome::WrongSecret);
        assert_eq!(check(&dir.store(), b"local pw"), CheckOutcome::Success);
    }

    #[test]
    fn public_entry_points_use_production_parameters() {
        let dir = TestDir::new();
        let store = dir.enrolled();
        let check = |secret: &[u8]| {
            let offline = ProviderStatus::Unreachable;
            store.check_password(UID, &soft(), secret, offline, 14, t0() + DAY)
        };
        // The cheap verifier is refused.
        assert_eq!(check(b"local pw"), CheckOutcome::Unavailable);
        store.enroll_password(UID, &soft(), b"local pw").unwrap();
        assert_eq!(check(b"local px"), CheckOutcome::WrongSecret);
        assert_eq!(check(b"local pw"), CheckOutcome::Success);
    }

    #[test]
    fn wrong_guesses_and_the_wait_survive_reopening() {
        let dir = TestDir::new();
        dir.enrolled();
        for _ in 0..4 {
            assert_eq!(check(&dir.store(), b"no"), CheckOutcome::WrongSecret);
        }
        assert_eq!(
            check(&dir.store(), b"local pw"),
            CheckOutcome::Wait(Duration::from_secs(2))
        );
    }

    #[test]
    fn disabled_account_loses_its_factors_on_disk() {
        let dir = TestDir::new();
        dir.enrolled();
        assert_eq!(
            check_as(&dir.store(), b"local pw", ProviderStatus::Disabled),
            CheckOutcome::DeniedAndInvalidated
        );
        let record = OfflineRecord::from_bytes(&fs::read(dir.record()).unwrap()).unwrap();
        assert!(!record.has_password() && !record.has_pin());
        assert_eq!(check(&dir.store(), b"local pw"), CheckOutcome::NotEnrolled);
    }

    #[test]
    fn no_record_is_not_enrolled_and_creates_none() {
        let dir = TestDir::new();
        let store = dir.store();
        assert_eq!(check(&store, b"local pw"), CheckOutcome::NotEnrolled);
        let offline = ProviderStatus::Unreachable;
        assert_eq!(
            store.check_pin(UID, &soft(), b"2580", offline, 14, t0()),
            CheckOutcome::NotEnrolled
        );
        assert_eq!(enroll(&store, b"local pw"), Err(StoreError::NoRecord));
        assert_eq!(
            store.enroll_pin(UID, &soft(), b"2580"),
            Err(StoreError::NoRecord)
        );
        assert!(!dir.record().exists());
    }

    #[test]
    fn failed_store_is_unavailable_for_right_and_wrong_secrets() {
        for at in [FailAt::Write, FailAt::DirSync] {
            let dir = TestDir::new();
            let mut store = dir.enrolled();
            store.fail_at = Some(at);
            assert_eq!(check(&store, b"local pw"), CheckOutcome::Unavailable);
            assert_eq!(check(&store, b"local px"), CheckOutcome::Unavailable);
            assert_eq!(
                check_as(&store, b"local pw", ProviderStatus::Disabled),
                CheckOutcome::Unavailable
            );
            assert!(!dir.0.join(TMP_FILE).exists());
        }
    }

    #[test]
    fn failed_enrolment_leaves_the_file_unchanged() {
        for at in [FailAt::Write, FailAt::DirSync] {
            let dir = TestDir::new();
            let mut store = dir.enrolled();
            let before = fs::read(dir.record()).unwrap();
            store.fail_at = Some(at);
            assert!(matches!(enroll(&store, b"new"), Err(StoreError::Io(_))));
            assert_eq!(fs::read(dir.record()).unwrap(), before);
            assert!(!dir.0.join(TMP_FILE).exists());
        }
    }

    #[test]
    fn a_failed_replacement_keeps_the_password_and_its_limiter() {
        for at in [FailAt::Write, FailAt::DirSync] {
            let dir = TestDir::new();
            let mut store = dir.enrolled();
            for _ in 0..4 {
                assert_eq!(check(&store, b"no"), CheckOutcome::WrongSecret);
            }
            let before = fs::read(dir.record()).unwrap();
            store.fail_at = Some(at);
            assert!(matches!(
                store.replace_password(UID, &soft(), b"new local pw"),
                Err(StoreError::Io(_))
            ));
            assert_eq!(fs::read(dir.record()).unwrap(), before);
        }
    }

    #[test]
    fn soft_sealer_cannot_enroll_a_pin() {
        let dir = TestDir::new();
        let store = dir.enrolled();
        let before = fs::read(dir.record()).unwrap();
        assert_eq!(
            store.enroll_pin(UID, &soft(), b"2580"),
            Err(StoreError::Enroll(EnrollError::PinUnsupported))
        );
        assert_eq!(fs::read(dir.record()).unwrap(), before);
    }

    #[test]
    fn damaged_records_are_refused_and_left_in_place() {
        let dir = TestDir::new();
        let store = dir.enrolled();
        let good = fs::read(dir.record()).unwrap();
        let truncated = good[..good.len() - 1].to_vec();
        for (bad, error) in [
            (vec![], StoreError::Record(RecordError::Truncated)),
            (truncated, StoreError::Record(RecordError::Truncated)),
            (vec![1; MAX_RECORD + 1], StoreError::TooLarge),
            (vec![1; 4 * MAX_RECORD], StoreError::TooLarge),
        ] {
            fs::write(dir.record(), &bad).unwrap();
            assert_eq!(check(&store, b"local pw"), CheckOutcome::Unavailable);
            assert_eq!(enroll(&store, b"new"), Err(error));
            assert_eq!(fs::read(dir.record()).unwrap(), bad);
            // An online login starts over, without factors.
            store.record_online(UID, t0()).unwrap();
            assert_eq!(check(&store, b"local pw"), CheckOutcome::NotEnrolled);
        }
    }

    #[test]
    fn symlinked_and_shared_record_files_are_refused() {
        let dir = TestDir::new();
        let store = dir.enrolled();
        let refused = || {
            assert_eq!(check(&store, b"local pw"), CheckOutcome::Unavailable);
            assert_eq!(enroll(&store, b"new"), Err(StoreError::UnsafeFile));
            assert_eq!(store.record_online(UID, t0()), Err(StoreError::UnsafeFile));
        };
        for bits in [0o640, 0o620, 0o604] {
            chmod(&dir.record(), bits);
            refused();
            assert_eq!(mode(&dir.record()), bits);
        }
        chmod(&dir.record(), 0o600);
        let target = dir.0.join("elsewhere");
        fs::rename(dir.record(), &target).unwrap();
        symlink(&target, dir.record()).unwrap();
        refused();
        assert_eq!(fs::read_link(dir.record()).unwrap(), target);
        // A dangling link is not "no record" either.
        fs::remove_file(&target).unwrap();
        refused();
        fs::remove_file(dir.record()).unwrap();
        fs::create_dir(dir.record()).unwrap();
        refused();
    }

    #[test]
    fn unsafe_directories_are_refused() {
        let dir = TestDir::new();
        let open = |path: &Path| OfflineStore::open(path).err();
        for bits in [0o750, 0o720, 0o701] {
            chmod(&dir.0, bits);
            assert_eq!(open(&dir.0), Some(StoreError::UnsafeDirectory));
            assert_eq!(mode(&dir.0), bits);
        }
        chmod(&dir.0, 0o700);
        assert_eq!(open(&dir.0), None);

        let real = dir.0.join("real");
        fs::DirBuilder::new().mode(0o700).create(&real).unwrap();
        let link = dir.0.join("link");
        symlink(&real, &link).unwrap();
        assert_eq!(open(&link), Some(StoreError::UnsafeDirectory));
        // A trailing slash would make lstat follow the link.
        assert_eq!(open(&link.join("")), Some(StoreError::UnsafeDirectory));

        let file = dir.0.join("file");
        fs::write(&file, b"").unwrap();
        chmod(&file, 0o600);
        assert_eq!(open(&file), Some(StoreError::UnsafeDirectory));

        let missing = dir.0.join("missing");
        assert_eq!(
            open(&missing),
            Some(StoreError::Io(io::ErrorKind::NotFound))
        );
        assert!(!missing.exists());
    }

    #[test]
    fn stale_temporary_file_does_not_block_a_write() {
        let dir = TestDir::new();
        fs::write(dir.0.join(TMP_FILE), b"half a record").unwrap();
        let store = dir.enrolled();
        assert_eq!(check(&store, b"local pw"), CheckOutcome::Success);
        assert!(!dir.0.join(TMP_FILE).exists());
    }

    #[test]
    fn files_are_created_private() {
        let dir = TestDir::new();
        dir.enrolled().load_or_create_soft_key().unwrap();
        let mut names: Vec<_> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                assert_eq!(mode(&e.path()), 0o600, "{e:?}");
                e.file_name().into_string().unwrap()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["60001.offline", KEY_FILE, LOCK_FILE]);
    }

    #[test]
    fn unsafe_lock_file_is_refused() {
        let dir = TestDir::new();
        let store = dir.enrolled();
        chmod(&dir.0.join(LOCK_FILE), 0o644);
        assert_eq!(check(&store, b"local pw"), CheckOutcome::Unavailable);
        assert_eq!(store.invalidate(UID), Err(StoreError::UnsafeFile));
    }

    #[test]
    fn concurrent_checks_lose_no_failure() {
        let dir = TestDir::new();
        dir.enrolled();
        let start = Barrier::new(2);
        std::thread::scope(|s| {
            for _ in 0..2 {
                s.spawn(|| {
                    let store = dir.store();
                    start.wait();
                    for _ in 0..2 {
                        let out = store.check(UID, |r| {
                            let offline = ProviderStatus::Unreachable;
                            let now = t0() + DAY;
                            let out =
                                r.check_password_with(&soft(), b"no", offline, 14, now, &TINY);
                            // Widen the window between load and store.
                            std::thread::sleep(Duration::from_millis(20));
                            out
                        });
                        assert_eq!(out, CheckOutcome::WrongSecret);
                    }
                });
            }
        });
        // Only the fourth failure brings a delay.
        assert_eq!(
            check(&dir.store(), b"local pw"),
            CheckOutcome::Wait(Duration::from_secs(2))
        );
    }

    #[test]
    fn record_online_keeps_factors_and_limiters() {
        let dir = TestDir::new();
        let store = dir.enrolled();
        for _ in 0..4 {
            assert_eq!(check(&store, b"no"), CheckOutcome::WrongSecret);
        }
        store.record_online(UID, t0() + DAY).unwrap();
        let record = OfflineRecord::from_bytes(&fs::read(dir.record()).unwrap()).unwrap();
        assert_eq!(record.last_verified_online(), t0() + DAY);
        assert!(record.has_password());
        assert_eq!(
            check(&store, b"local pw"),
            CheckOutcome::Wait(Duration::from_secs(2))
        );
    }

    #[test]
    fn invalidate_deletes_only_that_user() {
        let dir = TestDir::new();
        let store = dir.enrolled();
        store.record_online(7, t0()).unwrap();
        store.invalidate(UID).unwrap();
        assert!(!dir.record().exists());
        assert!(dir.0.join("7.offline").exists());
        store.invalidate(UID).unwrap();
        assert_eq!(check(&store, b"local pw"), CheckOutcome::NotEnrolled);
    }

    #[test]
    fn soft_key_is_stable_and_never_overwritten() {
        let dir = TestDir::new();
        let key = dir.store().load_or_create_soft_key().unwrap();
        assert_ne!(*key, [0; SOFT_KEY_LEN]);
        assert_eq!(dir.store().load_or_create_soft_key().unwrap(), key);

        let path = dir.0.join(KEY_FILE);
        for len in [0, SOFT_KEY_LEN - 1, SOFT_KEY_LEN + 1] {
            fs::write(&path, vec![9; len]).unwrap();
            assert_eq!(
                dir.store().load_or_create_soft_key(),
                Err(StoreError::BadSoftKey)
            );
            assert_eq!(fs::read(&path).unwrap(), vec![9; len]);
        }
        fs::write(&path, [9; SOFT_KEY_LEN]).unwrap();
        chmod(&path, 0o640);
        assert_eq!(
            dir.store().load_or_create_soft_key(),
            Err(StoreError::UnsafeFile)
        );
    }

    const OK: PasskeyOutcome = PasskeyOutcome::Checked(CheckOutcome::Success);
    const WRONG: PasskeyOutcome = PasskeyOutcome::Checked(CheckOutcome::WrongSecret);

    fn passkey_enrolled(dir: &TestDir, key: &TestKey) -> OfflineStore {
        let store = dir.enrolled();
        store
            .enroll_passkey(UID, &soft(), &key.credential(5))
            .unwrap();
        store
    }

    fn assert_at(
        store: &OfflineStore,
        challenge: &[u8; 32],
        signed: &Signed,
        now: SystemTime,
    ) -> PasskeyOutcome {
        let attempt = PasskeyAttempt::Assertion {
            challenge,
            assertion: signed.assertion(),
        };
        store.check_passkey(UID, &soft(), attempt, ProviderStatus::Unreachable, 14, now)
    }

    fn request_at(
        store: &OfflineStore,
        provider: ProviderStatus,
        now: SystemTime,
    ) -> Result<Vec<u8>, CheckOutcome> {
        store.passkey_credential_id(UID, &soft(), provider, 14, now)
    }

    #[test]
    fn assertion_advances_the_counter_and_cannot_be_replayed() {
        let dir = TestDir::new();
        let key = TestKey::new();
        passkey_enrolled(&dir, &key);
        let signed = key.sign(&CHALLENGE, 6);
        assert_eq!(assert_at(&dir.store(), &CHALLENGE, &signed, t0()), OK);
        assert_eq!(
            assert_at(&dir.store(), &CHALLENGE, &signed, t0()),
            PasskeyOutcome::PossibleClone
        );
        let record = dir.store().load(UID).unwrap().unwrap();
        assert_eq!(record.passkey_counter(), Some(6));
        // The clone counted on the passkey's limiter only, until a success.
        assert_eq!(record.passkey_failures(), Some(1));
        let next = key.sign(&CHALLENGE, 7);
        assert_eq!(assert_at(&dir.store(), &CHALLENGE, &next, t0()), OK);
        let record = dir.store().load(UID).unwrap().unwrap();
        assert_eq!(record.passkey_failures(), Some(0));
    }

    #[test]
    fn wrong_key_or_challenge_counts_and_leaves_the_counter() {
        let dir = TestDir::new();
        let key = TestKey::new();
        let store = passkey_enrolled(&dir, &key);
        let other = TestKey::new().sign(&CHALLENGE, 6);
        assert_eq!(assert_at(&store, &CHALLENGE, &other, t0()), WRONG);
        let signed = key.sign(&CHALLENGE, 6);
        assert_eq!(assert_at(&store, &[4; 32], &signed, t0()), WRONG);
        let record = store.load(UID).unwrap().unwrap();
        assert_eq!(record.passkey_failures(), Some(2));
        assert_eq!(record.passkey_counter(), Some(5));
        assert_eq!(check(&store, b"local pw"), CheckOutcome::Success);
    }

    #[test]
    fn repeated_wrong_pins_lock_the_passkey() {
        let dir = TestDir::new();
        let key = TestKey::new();
        let store = passkey_enrolled(&dir, &key);
        let offline = ProviderStatus::Unreachable;
        let mut now = t0();
        for _ in 0..10 {
            now += Duration::from_secs(100);
            let wrong = PasskeyAttempt::WrongPin;
            assert_eq!(
                store.check_passkey(UID, &soft(), wrong, offline, 14, now),
                WRONG
            );
        }
        let locked = CheckOutcome::Locked(Some(Duration::from_secs(900)));
        assert_eq!(request_at(&dir.store(), offline, now), Err(locked));
        // Also a good assertion is refused, and leaves the counter.
        let signed = key.sign(&CHALLENGE, 6);
        assert_eq!(
            assert_at(&dir.store(), &CHALLENGE, &signed, now),
            PasskeyOutcome::Checked(locked)
        );
        let record = store.load(UID).unwrap().unwrap();
        assert_eq!(record.passkey_counter(), Some(5));
        assert_eq!(check(&store, b"local pw"), CheckOutcome::Success);
    }

    #[test]
    fn passkey_follows_the_offline_policy() {
        let dir = TestDir::new();
        let key = TestKey::new();
        let store = passkey_enrolled(&dir, &key);
        let offline = ProviderStatus::Unreachable;
        let late = t0() + 15 * DAY;
        assert_eq!(request_at(&store, offline, late), Err(CheckOutcome::Denied));
        let signed = key.sign(&CHALLENGE, 6);
        assert_eq!(
            assert_at(&store, &CHALLENGE, &signed, late),
            PasskeyOutcome::Checked(CheckOutcome::Denied)
        );
        assert_eq!(
            request_at(&store, ProviderStatus::Active, t0()),
            Err(CheckOutcome::UseOnline)
        );
        assert_eq!(request_at(&store, offline, t0()), Ok(key.id.clone()));
        assert_eq!(
            request_at(&store, ProviderStatus::Disabled, t0()),
            Err(CheckOutcome::DeniedAndInvalidated)
        );
        assert!(!store.enrolled(UID).unwrap().passkey);
        assert_eq!(
            request_at(&store, offline, t0()),
            Err(CheckOutcome::NotEnrolled)
        );
        assert_eq!(dir.store().load(UID).unwrap().unwrap().to_bytes()[0], 1);
    }

    #[test]
    fn failed_write_never_enrols_or_succeeds() {
        for fail_at in [FailAt::Write, FailAt::DirSync] {
            let dir = TestDir::new();
            let key = TestKey::new();
            let mut store = dir.enrolled();
            let before = fs::read(dir.record()).unwrap();
            store.fail_at = Some(fail_at);
            assert!(
                store
                    .enroll_passkey(UID, &soft(), &key.credential(5))
                    .is_err()
            );
            assert_eq!(fs::read(dir.record()).unwrap(), before);

            let dir = TestDir::new();
            let mut store = passkey_enrolled(&dir, &key);
            store.fail_at = Some(fail_at);
            let signed = key.sign(&CHALLENGE, 6);
            assert_eq!(
                assert_at(&store, &CHALLENGE, &signed, t0()),
                PasskeyOutcome::Checked(CheckOutcome::Unavailable)
            );
            assert_eq!(
                request_at(&store, ProviderStatus::Unreachable, t0()),
                Err(CheckOutcome::Unavailable)
            );
        }
    }
}
