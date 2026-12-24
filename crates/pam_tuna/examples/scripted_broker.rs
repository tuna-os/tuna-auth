//! A scripted stand-in for tuna-idbroker, for the pamtester container test
//! (`tests/container/pamtester.sh`). Test-only: never installed.
//!
//! - `alice`, password `correct horse`: success for auth and account.
//! - `alice`, any other password: `AuthErr`.
//! - `root`: treated like `alice`, as a compromised broker might; the shim
//!   must refuse the success.
//! - `locked`: auth succeeds, account says `AcctExpired`.
//! - anyone else: `UserUnknown`.
//!
//! Usage: `scripted_broker SOCKET [--hangup]`. It creates the socket with
//! mode 0600. With `--hangup` it reads the first frame of each connection
//! and closes it without a verdict.

#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};

use tuna_auth_proto::{self as proto, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Verdict};

fn send(s: &mut UnixStream, m: BrokerMsg) -> std::io::Result<()> {
    proto::write_frame(s, &m.encode().map_err(std::io::Error::from)?)
}

fn handle(mut s: UnixStream) -> std::io::Result<()> {
    let ClientMsg::Begin(b) = ClientMsg::decode(&proto::read_frame(&mut s)?)? else {
        return Ok(());
    };
    eprintln!("broker: {:?} user={} service={}", b.op, b.user, b.service);
    let verdict = match (b.op, b.user.as_str()) {
        (PamOp::Authenticate, "alice" | "locked" | "root") => {
            send(
                &mut s,
                BrokerMsg::Prompt(Prompt::Info("Tuna test broker".into())),
            )?;
            let _ = ClientMsg::decode(&proto::read_frame(&mut s)?)?;
            send(
                &mut s,
                BrokerMsg::Prompt(Prompt::EchoOff("Password: ".into())),
            )?;
            match ClientMsg::decode(&proto::read_frame(&mut s)?)? {
                ClientMsg::Reply(Reply::Text(p)) if p.expose() == b"correct horse" => {
                    Verdict::Success
                }
                _ => Verdict::AuthErr,
            }
        }
        (PamOp::AcctMgmt, "alice") => Verdict::Success,
        (PamOp::AcctMgmt, "locked") => Verdict::AcctExpired,
        _ => Verdict::UserUnknown,
    };
    eprintln!("broker: verdict {verdict:?}");
    send(&mut s, BrokerMsg::Verdict(verdict))
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: scripted_broker SOCKET [--hangup]");
    let hangup = std::env::args().nth(2).as_deref() == Some("--hangup");
    let _ = std::fs::remove_file(&path);
    let l = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    eprintln!("broker: listening on {path}");
    for s in l.incoming() {
        match s {
            Ok(mut s) if hangup => {
                let _ = proto::read_frame(&mut s);
                eprintln!("broker: hanging up");
            }
            Ok(s) => {
                if let Err(e) = handle(s) {
                    eprintln!("broker: {e}");
                }
            }
            Err(e) => eprintln!("broker: accept: {e}"),
        }
    }
}
