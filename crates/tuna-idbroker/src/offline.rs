//! The broker's side of the offline cache: which UID and record belong to a
//! login name. Secrets and policy are `tuna-auth-offline`'s.
//!
//! Under the state directory:
//! - `offline/` (0700): [`OfflineAuth`]'s records and software key;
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

use tuna_auth_offline::{HsmType, OfflineAuth};
use tuna_userdb::store::UidStore;

use crate::config::Provider;
use crate::log;

/// By lowercased login: provider id and UID.
type Logins = BTreeMap<String, (String, u32)>;

/// The offline cache with the software sealer (`hsm_type = "soft"`).
#[derive(Debug)]
pub struct Offline {
    auth: OfflineAuth,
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
    /// Open the cache in the broker's state directory, creating `offline/`.
    pub fn open(state_dir: &Path) -> io::Result<Self> {
        let dir = state_dir.join("offline");
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        Ok(Offline {
            auth: OfflineAuth::open(&dir, HsmType::Soft, None).map_err(io::Error::other)?,
            index: state_dir.join("logins"),
            uids: Mutex::new(UidStore::open(state_dir.join("uids")).map_err(io::Error::other)?),
        })
    }

    pub fn auth(&self) -> &OfflineAuth {
        &self.auth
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
        self.update(provider, login, |uid| self.auth.invalidate(uid));
    }

    /// The account is gone: drop its local password, at whichever provider.
    pub fn remove(&self, login: &str) {
        let uid = {
            let _uids = self.uids();
            self.load()
                .map(|mut logins| logins.remove(&login.to_lowercase()))
        };
        let done = match uid {
            Ok(Some((_, uid))) => self.auth.invalidate(uid).map_err(|e| e.to_string()),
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
