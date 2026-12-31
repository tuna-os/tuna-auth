//! Plain home directory creation from `/etc/skel` with UID/GID and SELinux checks.

use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::ops::RangeInclusive;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use rustix::fs::{CWD, RenameFlags, renameat_with};
use tuna_userdb::{UID_MAX, UID_MIN};

use crate::protocol::{EnsureHomeRequest, MAX_USER_LEN, TaskErrorCode};

/// Default parent directory for plain user homes.
pub const DEFAULT_HOME_ROOT: &str = "/home";
/// Default skeleton directory copied into new homes.
pub const DEFAULT_SKEL_DIR: &str = "/etc/skel";
/// Mode applied to newly created home directories.
pub const HOME_MODE: u32 = 0o700;

const MAX_SKEL_DEPTH: usize = 32;
/// Name prefix of the directory a home is built in. The leading dot keeps it
/// from colliding with a home, as [`validate_username`] rejects it.
const STAGING_PREFIX: &str = ".tuna-new-";

/// Result of ensuring a home directory exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnsureHomeOutcome {
    Created = 0,
    AlreadyExists = 1,
}

/// Configuration for home directory creation.
#[derive(Debug, Clone)]
pub struct HomeConfig {
    pub home_root: PathBuf,
    pub skel_dir: Option<PathBuf>,
    pub uid_range: RangeInclusive<u32>,
}

impl Default for HomeConfig {
    fn default() -> Self {
        Self {
            home_root: PathBuf::from(DEFAULT_HOME_ROOT),
            skel_dir: Some(PathBuf::from(DEFAULT_SKEL_DIR)),
            uid_range: UID_MIN..=UID_MAX,
        }
    }
}

/// Privileged OS operations needed when creating a home directory.
pub trait System: fmt::Debug {
    /// Change owner and group of `path` without following symlinks.
    fn lchown(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()>;
    /// Apply SELinux file contexts recursively to `path`, if supported.
    fn relabel(&self, path: &Path) -> io::Result<()>;
}

/// Production [`System`] backed by `std::os::unix::fs::lchown` and `restorecon`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealSystem;

impl System for RealSystem {
    fn lchown(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()> {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))
    }

    fn relabel(&self, path: &Path) -> io::Result<()> {
        for bin in ["/usr/sbin/restorecon", "/sbin/restorecon", "restorecon"] {
            match Command::new(bin)
                .args(["-R", "-F", "--"])
                .arg(path)
                .output()
            {
                Ok(out) if out.status.success() => return Ok(()),
                Ok(out) => {
                    return Err(io::Error::other(format!(
                        "restorecon failed with status {}",
                        out.status
                    )));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Why home creation failed.
#[derive(Debug)]
pub enum HomeError {
    InvalidRequest(String),
    PermissionDenied(String),
    Conflict(String),
    Io(io::Error),
}

impl fmt::Display for HomeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(why) => write!(f, "invalid request: {why}"),
            Self::PermissionDenied(why) => write!(f, "permission denied: {why}"),
            Self::Conflict(why) => write!(f, "home conflict: {why}"),
            Self::Io(e) => write!(f, "i/o: {e}"),
        }
    }
}

impl std::error::Error for HomeError {}

impl From<io::Error> for HomeError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl HomeError {
    /// Map this error to a bounded wire error code.
    pub fn code(&self) -> TaskErrorCode {
        match self {
            Self::InvalidRequest(_) => TaskErrorCode::InvalidRequest,
            Self::PermissionDenied(_) => TaskErrorCode::PermissionDenied,
            Self::Conflict(_) => TaskErrorCode::Conflict,
            Self::Io(_) => TaskErrorCode::Io,
        }
    }
}

/// Validate a POSIX-style username so it cannot traverse or escape `home_root`.
pub fn validate_username(name: &str) -> Result<(), HomeError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_USER_LEN {
        return Err(HomeError::InvalidRequest(
            "username must be 1..=64 bytes".into(),
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'_') {
        return Err(HomeError::InvalidRequest(
            "username must start with lowercase ASCII letter or '_'".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.'))
    {
        return Err(HomeError::InvalidRequest(
            "username contains disallowed characters".into(),
        ));
    }
    if name.contains("..") || name.ends_with('.') {
        return Err(HomeError::InvalidRequest(
            "username cannot contain '..' or end with '.'".into(),
        ));
    }
    Ok(())
}

/// Validate that `uid` and `gid` match and stay within `range`.
pub fn validate_ids(uid: u32, gid: u32, range: &RangeInclusive<u32>) -> Result<(), HomeError> {
    if !range.contains(&uid) {
        return Err(HomeError::PermissionDenied(format!(
            "uid {uid} outside allowed range {}..={}",
            range.start(),
            range.end()
        )));
    }
    if gid != uid {
        return Err(HomeError::PermissionDenied(format!(
            "gid {gid} must equal uid {uid}"
        )));
    }
    Ok(())
}

fn check_existing_home(target: &Path, uid: u32, gid: u32) -> Result<EnsureHomeOutcome, HomeError> {
    let meta = fs::symlink_metadata(target)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(HomeError::Conflict(format!(
            "{} exists and is not a directory",
            target.display()
        )));
    }
    if meta.uid() != uid || meta.gid() != gid {
        return Err(HomeError::Conflict(format!(
            "{} is owned by {}:{}, expected {uid}:{gid}",
            target.display(),
            meta.uid(),
            meta.gid()
        )));
    }
    Ok(EnsureHomeOutcome::AlreadyExists)
}

fn copy_skel_dir(
    src: &Path,
    dst: &Path,
    uid: u32,
    gid: u32,
    sys: &dyn System,
    depth: usize,
) -> Result<(), HomeError> {
    if depth > MAX_SKEL_DEPTH {
        return Err(HomeError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "skel directory nesting exceeds limit",
        )));
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ft.is_dir() {
            DirBuilder::new().mode(HOME_MODE).create(&dst_path)?;
            copy_skel_dir(&src_path, &dst_path, uid, gid, sys, depth + 1)?;
            let mode = fs::symlink_metadata(&src_path)?.mode() & 0o0777;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode))?;
            sys.lchown(&dst_path, uid, gid)?;
        } else if ft.is_file() {
            let mut reader = fs::File::open(&src_path)?;
            let mut writer = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&dst_path)?;
            io::copy(&mut reader, &mut writer)?;
            let mode = fs::symlink_metadata(&src_path)?.mode() & 0o0777;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode))?;
            sys.lchown(&dst_path, uid, gid)?;
        } else if ft.is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            symlink(&link_target, &dst_path)?;
            sys.lchown(&dst_path, uid, gid)?;
        } else {
            return Err(HomeError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported special file in skel directory",
            )));
        }
    }
    Ok(())
}

fn populate_new_home(
    config: &HomeConfig,
    sys: &dyn System,
    target: &Path,
    uid: u32,
    gid: u32,
) -> Result<(), HomeError> {
    if let Some(skel) = &config.skel_dir {
        match fs::symlink_metadata(skel) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(HomeError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "skel path is not a directory",
                    )));
                }
                copy_skel_dir(skel, target, uid, gid, sys, 0)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    sys.relabel(target)?;
    sys.lchown(target, uid, gid)?;
    fs::set_permissions(target, fs::Permissions::from_mode(HOME_MODE))?;
    Ok(())
}

/// Ensure `/home/<user>` exists as a plain directory owned by `(uid, gid)`.
pub fn ensure_home(
    config: &HomeConfig,
    sys: &dyn System,
    req: &EnsureHomeRequest,
) -> Result<EnsureHomeOutcome, HomeError> {
    validate_username(&req.user_name)?;
    validate_ids(req.uid, req.gid, &config.uid_range)?;

    let root_meta = fs::symlink_metadata(&config.home_root)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(HomeError::InvalidRequest(format!(
            "home_root {} must be a real directory",
            config.home_root.display()
        )));
    }

    let target = config.home_root.join(&req.user_name);
    match fs::symlink_metadata(&target) {
        Ok(_) => return check_existing_home(&target, req.uid, req.gid),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }

    // Build the home under another name, so that an interrupted run never
    // leaves a partial directory at `target`.
    let staging = config
        .home_root
        .join(format!("{STAGING_PREFIX}{}", req.user_name));
    match fs::remove_dir_all(&staging) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    // Create with 0700 while root-owned so no unprivileged user can enter
    // before skeleton files are copied and chowned.
    DirBuilder::new().mode(HOME_MODE).create(&staging)?;

    let renamed = populate_new_home(config, sys, &staging, req.uid, req.gid).and_then(|()| {
        renameat_with(CWD, &staging, CWD, &target, RenameFlags::NOREPLACE)
            .map_err(|e| HomeError::Io(e.into()))
    });
    if let Err(e) = renamed {
        let _ = fs::remove_dir_all(&staging);
        // Something else may have created `target` in the meantime.
        return match fs::symlink_metadata(&target) {
            Ok(_) => check_existing_home(&target, req.uid, req.gid),
            Err(_) => Err(e),
        };
    }
    // File contexts depend on the path, so label again under the final name.
    if let Err(e) = sys.relabel(&target) {
        let _ = fs::remove_dir_all(&target);
        return Err(e.into());
    }
    Ok(EnsureHomeOutcome::Created)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Default)]
    struct MockSystem {
        chowns: Mutex<Vec<(PathBuf, u32, u32)>>,
        relabels: Mutex<Vec<PathBuf>>,
        fail_relabel: bool,
        panic_relabel: bool,
        fail_relabel_of: Option<PathBuf>,
        /// Directory that another actor creates while the home is being built.
        create_on_relabel: Option<PathBuf>,
    }

    impl System for MockSystem {
        fn lchown(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()> {
            self.chowns
                .lock()
                .unwrap()
                .push((path.to_path_buf(), uid, gid));
            Ok(())
        }

        fn relabel(&self, path: &Path) -> io::Result<()> {
            assert!(!self.panic_relabel, "interrupted during population");
            if let Some(dir) = &self.create_on_relabel {
                fs::create_dir_all(dir)?;
            }
            if self.fail_relabel || self.fail_relabel_of.as_deref() == Some(path) {
                return Err(io::Error::other("restorecon failed"));
            }
            self.relabels.lock().unwrap().push(path.to_path_buf());
            Ok(())
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "tuna-idtasks-{label}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn validates_usernames_and_ids() {
        for ok in ["alice", "_svc", "alice.smith", "bob-1"] {
            validate_username(ok).unwrap();
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "-bob",
            "alice.",
            "a..b",
            "a/b",
            "Alice",
            "a b",
            "a\0b",
            &"a".repeat(65),
        ] {
            assert!(
                matches!(validate_username(bad), Err(HomeError::InvalidRequest(_))),
                "expected invalid for {bad:?}"
            );
        }

        let range = UID_MIN..=UID_MAX;
        validate_ids(UID_MIN, UID_MIN, &range).unwrap();
        validate_ids(UID_MAX, UID_MAX, &range).unwrap();
        assert!(matches!(
            validate_ids(0, 0, &range),
            Err(HomeError::PermissionDenied(_))
        ));
        assert!(matches!(
            validate_ids(1000, 1000, &range),
            Err(HomeError::PermissionDenied(_))
        ));
        assert!(matches!(
            validate_ids(60001, 60001, &range),
            Err(HomeError::PermissionDenied(_))
        ));
        assert!(matches!(
            validate_ids(UID_MIN - 1, UID_MIN - 1, &range),
            Err(HomeError::PermissionDenied(_))
        ));
        assert!(matches!(
            validate_ids(UID_MAX + 1, UID_MAX + 1, &range),
            Err(HomeError::PermissionDenied(_))
        ));
        assert!(matches!(
            validate_ids(UID_MIN, UID_MIN + 1, &range),
            Err(HomeError::PermissionDenied(_))
        ));
    }

    #[test]
    fn creates_home_from_skel_with_permissions_chown_and_relabel() {
        let tmp = TempDir::new("create");
        let home_root = tmp.0.join("home");
        let skel = tmp.0.join("skel");
        fs::create_dir_all(&home_root).unwrap();
        fs::create_dir_all(skel.join(".config")).unwrap();
        fs::write(skel.join(".bashrc"), "export PATH=$PATH\n").unwrap();
        fs::set_permissions(skel.join(".bashrc"), fs::Permissions::from_mode(0o4755)).unwrap();
        fs::write(skel.join(".config/prefs"), "a=1\n").unwrap();
        // Read-only subdir in skel still succeeds because permissions are applied after populating.
        fs::set_permissions(skel.join(".config"), fs::Permissions::from_mode(0o555)).unwrap();
        symlink(".bashrc", skel.join(".profile")).unwrap();

        let cfg = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: Some(skel.clone()),
            uid_range: UID_MIN..=UID_MAX,
        };
        let sys = MockSystem::default();
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };

        assert_eq!(
            ensure_home(&cfg, &sys, &req).unwrap(),
            EnsureHomeOutcome::Created
        );

        let alice_home = home_root.join("alice");
        assert_eq!(fs::metadata(&alice_home).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::read_to_string(alice_home.join(".bashrc")).unwrap(),
            "export PATH=$PATH\n"
        );
        // Setuid bit from skel must be stripped.
        assert_eq!(
            fs::metadata(alice_home.join(".bashrc")).unwrap().mode() & 0o7777,
            0o755
        );
        assert_eq!(
            fs::read_to_string(alice_home.join(".config/prefs")).unwrap(),
            "a=1\n"
        );
        assert_eq!(
            fs::metadata(alice_home.join(".config")).unwrap().mode() & 0o777,
            0o555
        );
        // Restore writable mode on temp skel dir so TempDir::drop can clean up.
        fs::set_permissions(skel.join(".config"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(
            alice_home.join(".config"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        assert!(
            fs::symlink_metadata(alice_home.join(".profile"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let relabels = sys.relabels.lock().unwrap();
        let staging = home_root.join(".tuna-new-alice");
        assert_eq!(*relabels, vec![staging.clone(), alice_home.clone()]);

        let chowns = sys.chowns.lock().unwrap();
        assert!(
            chowns
                .iter()
                .any(|(p, u, g)| p == &staging && *u == UID_MIN && *g == UID_MIN)
        );
        assert!(
            chowns
                .iter()
                .any(|(p, u, g)| p == &staging.join(".bashrc") && *u == UID_MIN && *g == UID_MIN)
        );
        assert!(
            chowns
                .iter()
                .any(|(p, u, g)| p == &staging.join(".profile") && *u == UID_MIN && *g == UID_MIN)
        );
    }

    #[test]
    fn missing_skel_creates_empty_home() {
        let tmp = TempDir::new("noskel");
        let home_root = tmp.0.join("home");
        fs::create_dir_all(&home_root).unwrap();

        let cfg = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: Some(tmp.0.join("does-not-exist")),
            uid_range: UID_MIN..=UID_MAX,
        };
        let sys = MockSystem::default();
        let req = EnsureHomeRequest {
            user_name: "bob".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        assert_eq!(
            ensure_home(&cfg, &sys, &req).unwrap(),
            EnsureHomeOutcome::Created
        );
        assert!(home_root.join("bob").is_dir());
    }

    #[test]
    fn idempotent_when_existing_home_owned_by_same_uid_and_rejects_mismatch() {
        let tmp = TempDir::new("existing");
        let home_root = tmp.0.join("home");
        fs::create_dir_all(home_root.join("alice")).unwrap();
        let meta = fs::metadata(home_root.join("alice")).unwrap();
        let euid = meta.uid();
        let egid = meta.gid();

        let cfg = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: None,
            uid_range: euid..=euid,
        };
        let sys = MockSystem::default();

        if euid == egid {
            let req = EnsureHomeRequest {
                user_name: "alice".into(),
                uid: euid,
                gid: egid,
            };
            assert_eq!(
                ensure_home(&cfg, &sys, &req).unwrap(),
                EnsureHomeOutcome::AlreadyExists
            );
        }

        // Different uid owning existing directory must conflict.
        let other = euid.saturating_add(1);
        let cfg2 = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: None,
            uid_range: other..=other,
        };
        let req2 = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: other,
            gid: other,
        };
        assert!(matches!(
            ensure_home(&cfg2, &sys, &req2),
            Err(HomeError::Conflict(_))
        ));
    }

    #[test]
    fn rejects_symlink_at_target_or_home_root() {
        let tmp = TempDir::new("symlinks");
        let real_home = tmp.0.join("real_home");
        let target_dir = tmp.0.join("elsewhere");
        fs::create_dir_all(&real_home).unwrap();
        fs::create_dir_all(&target_dir).unwrap();
        symlink(&target_dir, real_home.join("alice")).unwrap();

        let cfg = HomeConfig {
            home_root: real_home.clone(),
            skel_dir: None,
            uid_range: UID_MIN..=UID_MAX,
        };
        let sys = MockSystem::default();
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        assert!(matches!(
            ensure_home(&cfg, &sys, &req),
            Err(HomeError::Conflict(_))
        ));

        let link_root = tmp.0.join("link_home");
        symlink(&real_home, &link_root).unwrap();
        let cfg_bad_root = HomeConfig {
            home_root: link_root,
            skel_dir: None,
            uid_range: UID_MIN..=UID_MAX,
        };
        let req_bob = EnsureHomeRequest {
            user_name: "bob".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        assert!(ensure_home(&cfg_bad_root, &sys, &req_bob).is_err());
    }

    #[test]
    fn cleans_up_partial_home_on_relabel_failure() {
        let tmp = TempDir::new("cleanup");
        let home_root = tmp.0.join("home");
        fs::create_dir_all(&home_root).unwrap();

        let cfg = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: None,
            uid_range: UID_MIN..=UID_MAX,
        };
        let sys = MockSystem {
            fail_relabel: true,
            ..Default::default()
        };
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        let err = ensure_home(&cfg, &sys, &req).unwrap_err();
        assert!(err.to_string().contains("restorecon failed"));
        assert!(!home_root.join("alice").exists());
    }

    fn entries(dir: &Path) -> Vec<std::ffi::OsString> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect()
    }

    #[test]
    fn interrupted_creation_does_not_block_the_next_one() {
        let tmp = TempDir::new("interrupted");
        let home_root = tmp.0.join("home");
        let skel = tmp.0.join("skel");
        fs::create_dir_all(&home_root).unwrap();
        fs::create_dir_all(&skel).unwrap();
        fs::write(skel.join(".bashrc"), "a\n").unwrap();
        let cfg = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: Some(skel),
            uid_range: UID_MIN..=UID_MAX,
        };
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };

        let interrupted = MockSystem {
            panic_relabel: true,
            ..Default::default()
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ensure_home(&cfg, &interrupted, &req)
        }));
        assert!(res.is_err());

        assert_eq!(
            ensure_home(&cfg, &MockSystem::default(), &req).unwrap(),
            EnsureHomeOutcome::Created
        );
        let home = home_root.join("alice");
        assert_eq!(fs::metadata(&home).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::read_to_string(home.join(".bashrc")).unwrap(), "a\n");
        assert_eq!(entries(&home_root), ["alice"]);
    }

    #[test]
    fn a_target_that_appears_during_creation_is_not_replaced() {
        let tmp = TempDir::new("appears");
        let home_root = tmp.0.join("home");
        let skel = tmp.0.join("skel");
        fs::create_dir_all(&home_root).unwrap();
        fs::create_dir_all(&skel).unwrap();
        fs::write(skel.join(".bashrc"), "a\n").unwrap();
        let cfg = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: Some(skel),
            uid_range: UID_MIN..=UID_MAX,
        };
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        // Empty, so that a plain rename would replace it.
        let sys = MockSystem {
            create_on_relabel: Some(home_root.join("alice")),
            ..Default::default()
        };

        assert!(matches!(
            ensure_home(&cfg, &sys, &req),
            Err(HomeError::Conflict(_))
        ));
        assert!(entries(&home_root.join("alice")).is_empty());
        assert_eq!(entries(&home_root), ["alice"]);
    }

    #[test]
    fn removes_home_when_relabel_of_the_final_path_fails() {
        let tmp = TempDir::new("final-relabel");
        let home_root = tmp.0.join("home");
        fs::create_dir_all(&home_root).unwrap();
        let cfg = HomeConfig {
            home_root: home_root.clone(),
            skel_dir: None,
            uid_range: UID_MIN..=UID_MAX,
        };
        let sys = MockSystem {
            fail_relabel_of: Some(home_root.join("alice")),
            ..Default::default()
        };
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        let err = ensure_home(&cfg, &sys, &req).unwrap_err();
        assert!(err.to_string().contains("restorecon failed"));
        assert!(entries(&home_root).is_empty());
    }
}
