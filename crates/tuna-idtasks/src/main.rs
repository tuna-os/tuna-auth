//! `tuna-idtasks` daemon: binds `/run/tuna-auth/tasks.sock` and creates plain
//! home directories for `tuna-idbroker`.

use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt, chown};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use tuna_idtasks::{DEFAULT_SOCKET, HomeConfig, HomeService, RealSystem, serve};

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    socket: PathBuf,
    socket_mode: Option<u32>,
    socket_gid: Option<u32>,
    /// The broker's UID, served besides root.
    peer_uid: Option<u32>,
    home_root: PathBuf,
    skel_dir: Option<PathBuf>,
    help: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        let home = HomeConfig::default();
        Self {
            socket: PathBuf::from(DEFAULT_SOCKET),
            socket_mode: None,
            socket_gid: None,
            peer_uid: None,
            home_root: home.home_root,
            skel_dir: home.skel_dir,
            help: false,
        }
    }
}

impl CliOptions {
    fn effective_mode(&self) -> u32 {
        self.socket_mode.unwrap_or(if self.socket_gid.is_some() {
            0o660
        } else {
            0o600
        })
    }

    fn home_config(&self) -> HomeConfig {
        HomeConfig {
            home_root: self.home_root.clone(),
            skel_dir: self.skel_dir.clone(),
            ..HomeConfig::default()
        }
    }
}

fn next_arg(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    it.next().ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<CliOptions, String> {
    let mut opts = CliOptions::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                opts.help = true;
                return Ok(opts);
            }
            "--socket" => {
                opts.socket = PathBuf::from(next_arg(&mut it, "--socket")?);
            }
            "--socket-mode" => {
                let raw = next_arg(&mut it, "--socket-mode")?;
                let mode = u32::from_str_radix(&raw, 8)
                    .map_err(|_| format!("invalid octal mode: {raw}"))?;
                if mode > 0o777 || mode & 0o007 != 0 {
                    return Err(format!(
                        "socket mode {mode:04o} must not exceed 0777 or grant world permissions"
                    ));
                }
                opts.socket_mode = Some(mode);
            }
            "--socket-gid" => {
                let raw = next_arg(&mut it, "--socket-gid")?;
                let gid = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid gid: {raw}"))?;
                opts.socket_gid = Some(gid);
            }
            "--peer-uid" => {
                let raw = next_arg(&mut it, "--peer-uid")?;
                let uid = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid uid: {raw}"))?;
                opts.peer_uid = Some(uid);
            }
            "--home-root" => {
                opts.home_root = PathBuf::from(next_arg(&mut it, "--home-root")?);
            }
            "--skel" => {
                opts.skel_dir = Some(PathBuf::from(next_arg(&mut it, "--skel")?));
            }
            "--no-skel" => {
                opts.skel_dir = None;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(opts)
}

fn bind_socket(path: &Path, mode: u32, gid: Option<u32>) -> io::Result<UnixListener> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket has no parent dir"))?;
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "socket parent is not a real directory",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)?;
        }
        Err(e) => return Err(e),
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "refusing to replace non-socket path",
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    if let Some(g) = gid {
        chown(path, None, Some(g))?;
    }
    Ok(listener)
}

fn run() -> Result<(), String> {
    let opts = parse_args(std::env::args().skip(1))?;
    if opts.help {
        println!(
            "Usage: tuna-idtasks [--socket PATH] [--socket-mode OCTAL] [--socket-gid GID] [--peer-uid UID] [--home-root PATH] [--skel PATH | --no-skel]"
        );
        return Ok(());
    }
    let listener = bind_socket(&opts.socket, opts.effective_mode(), opts.socket_gid)
        .map_err(|e| format!("bind {}: {e}", opts.socket.display()))?;
    let svc = Arc::new(HomeService::new(opts.home_config(), Arc::new(RealSystem)));
    // Without --peer-uid only root is served.
    serve(&listener, svc, opts.peer_uid.unwrap_or(0)).map_err(|e| format!("serve: {e}"))
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("tuna-idtasks: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn parses_cli_flags_and_rejects_bad_input() {
        let defaults = parse_args(Vec::<String>::new()).unwrap();
        assert_eq!(defaults.socket, PathBuf::from(DEFAULT_SOCKET));
        assert_eq!(defaults.effective_mode(), 0o600);

        let custom = parse_args([
            "--socket".into(),
            "/run/tuna-auth/custom.sock".into(),
            "--socket-gid".into(),
            "999".into(),
            "--peer-uid".into(),
            "998".into(),
            "--home-root".into(),
            "/var/home".into(),
            "--no-skel".into(),
        ])
        .unwrap();
        assert_eq!(custom.socket, PathBuf::from("/run/tuna-auth/custom.sock"));
        assert_eq!(custom.socket_gid, Some(999));
        assert_eq!(custom.effective_mode(), 0o660);
        assert_eq!(custom.peer_uid, Some(998));
        assert_eq!(defaults.peer_uid, None);
        assert!(parse_args(["--peer-uid".into(), "broker".into()]).is_err());
        assert_eq!(custom.home_root, PathBuf::from("/var/home"));
        assert_eq!(custom.skel_dir, None);

        assert!(parse_args(["--unknown".into()]).is_err());
        assert!(parse_args(["--socket-mode".into(), "0666".into()]).is_err());
        assert!(parse_args(["--socket".into()]).is_err());
    }

    #[test]
    fn bind_socket_sets_mode_and_refuses_non_socket() {
        let dir = std::env::temp_dir().join(format!("tuna-idtasks-bin-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sock = dir.join("run/tasks.sock");

        let listener = bind_socket(&sock, 0o600, None).unwrap();
        assert_eq!(fs::symlink_metadata(&sock).unwrap().mode() & 0o777, 0o600);
        drop(listener);

        // Re-binding replaces stale socket cleanly.
        let listener2 = bind_socket(&sock, 0o660, None).unwrap();
        assert_eq!(fs::symlink_metadata(&sock).unwrap().mode() & 0o777, 0o660);
        drop(listener2);

        // Refuses to remove a regular file at the socket path.
        let regular = dir.join("run/not-a-sock");
        fs::write(&regular, "keep").unwrap();
        assert!(bind_socket(&regular, 0o600, None).is_err());
        assert_eq!(fs::read_to_string(&regular).unwrap(), "keep");

        let _ = fs::remove_dir_all(&dir);
    }
}
