//! `tuna-idfido --peer-user NAME` (or `--peer-uid UID`): serve the one connection that systemd passes
//! to a socket-activated `Accept=yes` service.
//!
//! Without the `ctap` feature there is no backend, and every request is
//! answered with an error, never a success. Nothing installs this binary or the
//! units for it in `dist/`.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

#[cfg(feature = "ctap")]
const USAGE: &str =
    "Usage: tuna-idfido --peer-user NAME | --peer-uid UID (socket activated, one connection)";
#[cfg(not(feature = "ctap"))]
const USAGE: &str = "Usage: tuna-idfido --peer-user NAME | --peer-uid UID (socket activated, \
                     one connection; built without a security-key backend: every request fails)";

/// Where the broker's user is looked up: systemd-sysusers writes the first, and
/// image-based systems may keep system users in the second (nss-altfiles).
const PASSWD_FILES: [&str; 2] = ["/etc/passwd", "/usr/lib/passwd"];

/// The UID of `name` in the first of the passwd `files` that has it.
fn uid_of(name: &str, files: &[&str]) -> Option<u32> {
    let mut entries = files.iter().flat_map(|file| file.lines());
    let entry = entries.find(|entry| entry.split(':').next() == Some(name))?;
    entry.split(':').nth(2)?.parse().ok()
}

/// The broker's UID. It has no default: there is no one to serve without it.
/// A unit file names the user, as its UID differs between installations.
fn parse_args(args: &[String]) -> Result<u32, String> {
    match args {
        [flag, uid] if flag == "--peer-uid" => {
            uid.parse().map_err(|_| format!("invalid uid: {uid}"))
        }
        [flag, name] if flag == "--peer-user" => {
            let files = PASSWD_FILES.map(|path| std::fs::read_to_string(path).unwrap_or_default());
            uid_of(name, &files.each_ref().map(String::as_str))
                .ok_or_else(|| format!("unknown user: {name}"))
        }
        _ => Err(USAGE.into()),
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.as_slice(), [a] if a == "-h" || a == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    let peer_uid = parse_args(&args)?;
    let describe = |e: io::Error| e.to_string();
    // listenfd has no call for a connected socket. Its listener one checks only
    // the family and type, so take that and hand the descriptor on as a stream.
    let socket = listenfd::ListenFd::from_env()
        .take_unix_listener(0)
        .map_err(describe)?
        .ok_or("no socket passed by systemd")?;
    let stream = UnixStream::from(OwnedFd::from(socket));
    serve(stream, peer_uid).map_err(describe)
}

#[cfg(feature = "ctap")]
fn serve(stream: UnixStream, peer_uid: u32) -> io::Result<()> {
    use tuna_idfido::ctap::{Ctap, EXIT_GRACE, PIN_LOCK};

    let key = Ctap::new(Some(EXIT_GRACE));
    let backend = tuna_idfido::Backend {
        key: &key,
        lock: std::path::Path::new(PIN_LOCK),
    };
    tuna_idfido::serve(stream, peer_uid, Some(backend))
}

#[cfg(not(feature = "ctap"))]
fn serve(stream: UnixStream, peer_uid: u32) -> io::Result<()> {
    tuna_idfido::serve(stream, peer_uid, None)
}

fn main() -> ExitCode {
    if let Err(e) = run() {
        eprintln!("tuna-idfido: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_user_is_looked_up_in_passwd_files() {
        let etc = "root:x:0:0::/root:/bin/sh\ntuna-idbroker-x:x:1:1::/:/bin/sh\n";
        let lib = "tuna-idbroker:x:971:970::/var/lib/tuna-idbroker:/usr/sbin/nologin\n";
        assert_eq!(uid_of("tuna-idbroker", &[etc, lib]), Some(971));
        assert_eq!(uid_of("root", &[etc, lib]), Some(0));
        assert_eq!(uid_of("tuna", &[etc, lib]), None);
        assert_eq!(uid_of("broken", &["broken:x:nan:1::/:/bin/sh"]), None);
    }

    #[test]
    fn a_peer_uid_is_required() {
        let parse =
            |args: &[&str]| parse_args(&args.iter().map(ToString::to_string).collect::<Vec<_>>());
        assert_eq!(parse(&["--peer-uid", "998"]), Ok(998));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--peer-uid"]).is_err());
        assert!(parse(&["--peer-uid", "broker"]).is_err());
        assert!(parse(&["--unknown", "1"]).is_err());
        assert_eq!(parse(&["--peer-user", "root"]), Ok(0));
        assert!(parse(&["--peer-user", "no-such-user-here"]).is_err());
    }
}
