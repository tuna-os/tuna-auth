//! `tuna-idfido --peer-uid UID`: serve the one connection that systemd passes
//! to a socket-activated `Accept=yes` service.
//!
//! Without the `ctap` feature there is no backend, and every request is
//! answered with an error, never a success. Nothing installs this binary or its
//! units.

use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

#[cfg(feature = "ctap")]
const USAGE: &str = "Usage: tuna-idfido --peer-uid UID (socket activated, one connection)";
#[cfg(not(feature = "ctap"))]
const USAGE: &str = "Usage: tuna-idfido --peer-uid UID (socket activated, one connection; \
                     built without a security-key backend: every request fails)";

/// The broker's UID. It has no default: there is no one to serve without it.
fn parse_args(args: &[String]) -> Result<u32, String> {
    match args {
        [flag, uid] if flag == "--peer-uid" => {
            uid.parse().map_err(|_| format!("invalid uid: {uid}"))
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
    fn a_peer_uid_is_required() {
        let parse =
            |args: &[&str]| parse_args(&args.iter().map(ToString::to_string).collect::<Vec<_>>());
        assert_eq!(parse(&["--peer-uid", "998"]), Ok(998));
        assert!(parse(&[]).is_err());
        assert!(parse(&["--peer-uid"]).is_err());
        assert!(parse(&["--peer-uid", "broker"]).is_err());
        assert!(parse(&["--unknown", "1"]).is_err());
    }
}
