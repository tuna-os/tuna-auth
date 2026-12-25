//! The broker's side of the offline cache: which UID and record belong to a
//! login name. Secrets and policy are `tuna-auth-offline`'s.
//!
//! Under the state directory:
//! - `offline/` (0700): [`OfflineAuth`]'s records and software key, for
//!   `hsm_type = "soft"`;
//! - `offline-tpm/` (0700): its records for `hsm_type = "tpm"`. After a
//!   change of `hsm_type` nobody is enrolled, rather than asked for a password
//!   that cannot be unsealed. A revocation deletes from both;
//! - `uids`: [`UidStore`], one UID per `(issuer, sub)`;
//! - `logins`: which provider and UID a lowercased login name last signed in
//!   as, one `hex(login) provider uid` line each. An unlock finds its record
//!   through it, also after a restart.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use tuna_auth_offline::{
    CheckOutcome, Factor, HsmType, OfflineAuth, OfflineStore, ProviderStatus, StoreError,
};
use tuna_userdb::store::UidStore;

use crate::config::Provider;
use crate::log;

/// By lowercased login: provider id and UID.
type Logins = BTreeMap<String, (String, u32)>;

fn record_dir(hsm_type: HsmType) -> &'static str {
    match hsm_type {
        HsmType::Soft => "offline",
        HsmType::Tpm => "offline-tpm",
    }
}

/// The offline cache, with the sealer that `hsm_type` selects.
#[derive(Debug)]
pub struct Offline {
    auth: OfflineAuth,
    /// The records of the other `hsm_type`, only ever deleted from.
    other: PathBuf,
    index: PathBuf,
    /// Also held over every read and write of the index.
    uids: Mutex<UidStore>,
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn parse_line(line: &str) -> Option<(String, (String, u32))> {
    let mut fields = line.split(' ');
    let (hex, provider, uid) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next().is_some() || !hex.is_ascii() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let login = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    let login = String::from_utf8(login).ok()?;
    Some((login, (provider.to_owned(), uid.parse().ok()?)))
}

impl Offline {
    /// Open the software-sealed cache: [`Offline::open_with`] for
    /// [`HsmType::Soft`].
    pub fn open(state_dir: &Path) -> io::Result<Self> {
        Self::open_with(state_dir, HsmType::Soft, None)
    }

    /// Open the cache in the broker's state directory, creating the directory
    /// for `hsm_type`. `tcti` is as in [`OfflineAuth::open`]: `None` is the
    /// TPM's default device. A missing TPM is an error, never a reason to use
    /// the software sealer.
    pub fn open_with(state_dir: &Path, hsm_type: HsmType, tcti: Option<&str>) -> io::Result<Self> {
        let dir = state_dir.join(record_dir(hsm_type));
        let other = state_dir.join(record_dir(match hsm_type {
            HsmType::Soft => HsmType::Tpm,
            HsmType::Tpm => HsmType::Soft,
        }));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        Ok(Offline {
            auth: OfflineAuth::open(&dir, hsm_type, tcti).map_err(io::Error::other)?,
            other,
            index: state_dir.join("logins"),
            uids: Mutex::new(UidStore::open(state_dir.join("uids")).map_err(io::Error::other)?),
        })
    }

    pub fn auth(&self) -> &OfflineAuth {
        &self.auth
    }

    /// [`OfflineAuth::check`]. For a disabled account the record of the other
    /// `hsm_type` goes too.
    pub fn check(
        &self,
        uid: u32,
        factor: Factor,
        secret: &[u8],
        provider: ProviderStatus,
        offline_max_days: u32,
        now: SystemTime,
    ) -> CheckOutcome {
        let other_kept = provider == ProviderStatus::Disabled && self.drop_other(uid).is_err();
        let outcome = self
            .auth
            .check(uid, factor, secret, provider, offline_max_days, now);
        if other_kept {
            CheckOutcome::Unavailable
        } else {
            outcome
        }
    }

    fn drop_other(&self, uid: u32) -> Result<(), StoreError> {
        match OfflineStore::open(&self.other) {
            Ok(store) => store.invalidate(uid),
            Err(StoreError::Io(io::ErrorKind::NotFound)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Delete `uid`'s records of both `hsm_type`s. A failure with one does not
    /// spare the other.
    fn drop_records(&self, uid: u32) -> Result<(), String> {
        let current = self.auth.invalidate(uid).map_err(|e| e.to_string());
        let other = self.drop_other(uid).map_err(|e| e.to_string());
        current.and(other)
    }

    fn uids(&self) -> MutexGuard<'_, UidStore> {
        self.uids.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A damaged index is an error, never an empty one.
    fn load(&self) -> io::Result<Logins> {
        let text = match fs::read_to_string(&self.index) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Logins::new()),
            Err(e) => return Err(e),
        };
        text.lines()
            .map(|l| parse_line(l).ok_or_else(|| invalid("damaged login index")))
            .collect()
    }

    fn store(&self, logins: &Logins) -> io::Result<()> {
        let mut text = String::new();
        for (login, (provider, uid)) in logins {
            for byte in login.bytes() {
                text.push_str(&format!("{byte:02x}"));
            }
            text.push_str(&format!(" {provider} {uid}\n"));
        }
        let tmp = self.index.with_extension("tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, &self.index)?;
        let parent = self.index.parent().ok_or_else(|| invalid("no parent"))?;
        File::open(parent)?.sync_all()
    }

    /// Give `(issuer, sub)` its UID, and note that `login` is theirs.
    pub fn remember(
        &self,
        provider: &Provider,
        login: &str,
        issuer: &str,
        sub: &str,
    ) -> io::Result<u32> {
        let mut uids = self.uids();
        let mut logins = self.load()?;
        let uid = uids.allocate(issuer, sub).map_err(io::Error::other)?;
        let entry = (provider.id.clone(), uid);
        if logins.insert(login.to_lowercase(), entry.clone()) != Some(entry) {
            self.store(&logins)?;
        }
        Ok(uid)
    }

    /// The UID that `login` signed in as at `provider`, if it ever did.
    pub fn uid_of(&self, provider: &Provider, login: &str) -> io::Result<Option<u32>> {
        let _uids = self.uids();
        Ok(self
            .load()?
            .remove(&login.to_lowercase())
            .filter(|(id, _)| *id == provider.id)
            .map(|(_, uid)| uid))
    }

    /// The provider vouched for `login` just now.
    pub fn verified_online(&self, provider: &Provider, login: &str, now: SystemTime) {
        self.update(provider, login, |uid| self.auth.record_online(uid, now));
    }

    /// The provider or its rules refuse `login`: drop the local password.
    pub fn invalidate(&self, provider: &Provider, login: &str) {
        self.update(provider, login, |uid| self.drop_records(uid));
    }

    /// The account is gone: drop its local password, at whichever provider.
    pub fn remove(&self, login: &str) {
        let uid = {
            let _uids = self.uids();
            self.load()
                .map(|mut logins| logins.remove(&login.to_lowercase()))
        };
        let done = match uid {
            Ok(Some((_, uid))) => self.drop_records(uid),
            Ok(None) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = done {
            log::warn(&format!("offline record of removed {login:?}: {e}"));
        }
    }

    fn update<E: std::fmt::Display>(
        &self,
        provider: &Provider,
        login: &str,
        change: impl FnOnce(u32) -> Result<(), E>,
    ) {
        let done = match self.uid_of(provider, login) {
            Ok(Some(uid)) => change(uid).map_err(|e| e.to_string()),
            Ok(None) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
        if let Err(e) = done {
            log::warn(&format!(
                "provider {}: offline record of {login:?}: {e}",
                provider.id
            ));
        }
    }
}
