//! Persistent UID allocation per `(issuer, sub)`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use crate::{UID_MAX, UID_MIN};

/// Why allocation or loading failed.
#[derive(Debug)]
pub enum AllocError {
    /// Every UID in the range is taken.
    RangeFull,
    /// The store file could not be read or written.
    Io(io::Error),
    /// The store file is malformed (line number, 1-based).
    Corrupt(usize),
}

impl fmt::Display for AllocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RangeFull => write!(f, "uid range exhausted"),
            Self::Io(e) => write!(f, "uid store i/o: {e}"),
            Self::Corrupt(n) => write!(f, "uid store corrupt at line {n}"),
        }
    }
}

impl std::error::Error for AllocError {}

impl From<io::Error> for AllocError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// `fsync` a file or directory.
fn sync(file: &fs::File) -> io::Result<()> {
    #[cfg(test)]
    tests::record_sync(file)?;
    file.sync_all()
}

/// The directory holding `path`: `.` for a bare file name.
fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Map of `(issuer, sub)` to UID. UIDs are never reused or reassigned.
#[derive(Debug, Clone)]
pub struct UidStore {
    range: RangeInclusive<u32>,
    by_subject: BTreeMap<(String, String), u32>,
    used: BTreeSet<u32>,
    path: Option<PathBuf>,
}

fn hex(s: &str) -> String {
    use fmt::Write;
    s.bytes().fold(String::new(), |mut o, b| {
        let _ = write!(o, "{b:02x}");
        o
    })
}

fn unhex(s: &str) -> Option<String> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect();
    String::from_utf8(bytes?).ok()
}

impl UidStore {
    /// An empty in-memory store over the Tuna range.
    pub fn new() -> Self {
        Self::with_range(UID_MIN..=UID_MAX)
    }

    /// An empty in-memory store over a custom range (for tests).
    pub fn with_range(range: RangeInclusive<u32>) -> Self {
        Self {
            range,
            by_subject: BTreeMap::new(),
            used: BTreeSet::new(),
            path: None,
        }
    }

    /// Load the store at `path` (missing file means empty); later
    /// allocations are written back to it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AllocError> {
        Self::open_with_range(path, UID_MIN..=UID_MAX)
    }

    /// [`open`](Self::open) over a custom range.
    pub fn open_with_range(
        path: impl AsRef<Path>,
        range: RangeInclusive<u32>,
    ) -> Result<Self, AllocError> {
        let path = path.as_ref().to_path_buf();
        let mut store = Self::with_range(range);
        match fs::read_to_string(&path) {
            Ok(text) => {
                for (i, line) in text.lines().enumerate() {
                    let bad = || AllocError::Corrupt(i + 1);
                    let mut it = line.split(' ');
                    let uid: u32 = it.next().and_then(|v| v.parse().ok()).ok_or_else(bad)?;
                    let issuer = it.next().and_then(unhex).ok_or_else(bad)?;
                    let sub = it.next().and_then(unhex).ok_or_else(bad)?;
                    if it.next().is_some()
                        || !store.range.contains(&uid)
                        || !store.used.insert(uid)
                        || store.by_subject.insert((issuer, sub), uid).is_some()
                    {
                        return Err(bad());
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        store.path = Some(path);
        Ok(store)
    }

    /// The UID already assigned to this subject, if any.
    pub fn lookup(&self, issuer: &str, sub: &str) -> Option<u32> {
        self.by_subject
            .get(&(issuer.to_owned(), sub.to_owned()))
            .copied()
    }

    /// The subject owning `uid`, if any.
    pub fn subject_of(&self, uid: u32) -> Option<(&str, &str)> {
        self.by_subject
            .iter()
            .find(|(_, u)| **u == uid)
            .map(|((i, s), _)| (i.as_str(), s.as_str()))
    }

    /// The subject's UID, allocating the lowest free one on first use.
    pub fn allocate(&mut self, issuer: &str, sub: &str) -> Result<u32, AllocError> {
        if let Some(uid) = self.lookup(issuer, sub) {
            return Ok(uid);
        }
        let uid = self
            .range
            .clone()
            .find(|u| !self.used.contains(u))
            .ok_or(AllocError::RangeFull)?;
        self.by_subject
            .insert((issuer.to_owned(), sub.to_owned()), uid);
        self.used.insert(uid);
        if let Err(e) = self.persist() {
            // Keep memory and disk in step: undo, so a retry reuses the UID.
            self.by_subject.remove(&(issuer.to_owned(), sub.to_owned()));
            self.used.remove(&uid);
            return Err(e);
        }
        Ok(uid)
    }

    fn persist(&self) -> Result<(), AllocError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut text = String::new();
        for ((issuer, sub), uid) in &self.by_subject {
            text.push_str(&format!("{uid} {} {}\n", hex(issuer), hex(sub)));
        }
        let tmp = path.with_extension("tmp");
        // A UID must not be handed out and then forgotten on power loss, or
        // it could go to another subject: sync the contents before the
        // rename, and the directory after it to make the rename durable.
        let mut file = fs::File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        sync(&file)?;
        fs::rename(&tmp, path)?;
        sync(&fs::File::open(parent_dir(path))?)?;
        Ok(())
    }
}

impl Default for UidStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::MetadataExt;

    /// A synced inode, and the store file's inode at that time.
    type SyncEvent = (u64, Option<u64>);

    thread_local! {
        /// The store file a test is watching, and the syncs on this thread.
        static SYNCS: RefCell<(PathBuf, Vec<SyncEvent>)> = RefCell::default();
    }

    pub(super) fn record_sync(file: &fs::File) -> io::Result<()> {
        let synced = file.metadata()?.ino();
        SYNCS.with_borrow_mut(|(path, log)| {
            let current = fs::metadata(path).ok().map(|m| m.ino());
            log.push((synced, current));
        });
        Ok(())
    }

    #[test]
    fn allocation_is_synced_before_and_after_rename() {
        let dir = std::env::temp_dir().join(format!("tuna-userdb-sync-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("uids");
        let _ = fs::remove_file(&path);
        let mut s = UidStore::open(&path).unwrap();
        s.allocate("i", "a").unwrap();
        let old = fs::metadata(&path).unwrap().ino();

        SYNCS.set((path.clone(), Vec::new()));
        s.allocate("i", "b").unwrap();
        let new = fs::metadata(&path).unwrap().ino();
        let parent = fs::metadata(&dir).unwrap().ino();
        let (_, log) = SYNCS.take();
        // The new file while the old one is still in place, then the
        // directory once the new one has replaced it.
        assert_eq!(log, [(new, Some(old)), (parent, Some(new))]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn same_subject_same_uid() {
        let mut s = UidStore::new();
        let a = s.allocate("https://idp", "alice").unwrap();
        assert_eq!(s.allocate("https://idp", "alice").unwrap(), a);
    }

    #[test]
    fn different_subjects_differ_and_stay_in_range() {
        let mut s = UidStore::new();
        let a = s.allocate("https://idp", "alice").unwrap();
        let b = s.allocate("https://idp", "bob").unwrap();
        let c = s.allocate("https://other", "alice").unwrap();
        assert!(a != b && b != c && a != c);
        for u in [a, b, c] {
            assert!((UID_MIN..=UID_MAX).contains(&u));
        }
        assert_eq!(s.subject_of(b), Some(("https://idp", "bob")));
    }

    #[test]
    fn full_range_errors() {
        let mut s = UidStore::with_range(10..=11);
        s.allocate("i", "a").unwrap();
        s.allocate("i", "b").unwrap();
        assert!(matches!(s.allocate("i", "c"), Err(AllocError::RangeFull)));
        // Existing subjects still resolve when full.
        assert_eq!(s.allocate("i", "a").unwrap(), 10);
    }

    #[test]
    fn survives_reload() {
        let dir = std::env::temp_dir().join(format!("tuna-userdb-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("uids");
        let _ = fs::remove_file(&path);
        let (a, b);
        {
            let mut s = UidStore::open(&path).unwrap();
            a = s.allocate("https://idp", "we ird\tsub").unwrap();
            b = s.allocate("https://idp", "bob").unwrap();
        }
        let mut s = UidStore::open(&path).unwrap();
        assert_eq!(s.lookup("https://idp", "we ird\tsub"), Some(a));
        assert_eq!(s.allocate("https://idp", "bob").unwrap(), b);
        let c = s.allocate("https://idp", "carol").unwrap();
        assert!(c != a && c != b);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bare_file_name_syncs_the_current_directory() {
        assert_eq!(parent_dir(Path::new("uids")), Path::new("."));
        assert_eq!(parent_dir(Path::new("/a/uids")), Path::new("/a"));
    }

    #[test]
    fn corrupt_store_rejected() {
        let dir = std::env::temp_dir().join(format!("tuna-userdb-bad-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("uids");
        fs::write(&path, "5 00 00\n").unwrap(); // outside range
        assert!(matches!(UidStore::open(&path), Err(AllocError::Corrupt(1))));
        fs::remove_dir_all(&dir).unwrap();
    }
}
