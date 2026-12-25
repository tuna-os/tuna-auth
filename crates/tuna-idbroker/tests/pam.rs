//! The broker's PAM transactions, driven as the shim would over a socketpair.

#![allow(clippy::unwrap_used)]

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

use tuna_auth_idtoken::Claims;
use tuna_auth_proto::{
    self as proto, Begin, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Secret, Verdict,
};
use tuna_idbroker::config::{Config, Provider};
use tuna_idbroker::pam::{Backend, Broker, Conversation, Failure, Identity, Outcome, peer_allowed};
use tuna_idbroker::server;

fn config() -> Config {
    Config::from_sources([(
        "t.toml",
        r#"
[[provider]]
id = "home"
kind = "oidc"
issuer = "https://mail.example.org/"
client_id = "c"
domains = ["example.org"]
allow = ["anyone"]
"#,
    )])
    .unwrap()
}

fn begin(op: PamOp, user: &str) -> Begin {
    Begin {
        op,
        flags: 0,
        caps: 0,
        service: "login".into(),
        user: user.into(),
        rhost: String::new(),
        ruser: String::new(),
        tty: String::new(),
    }
}

/// Run one transaction; `shim` plays the PAM side on the other end.
fn transact(
    broker: Broker,
    shim: impl FnOnce(&mut UnixStream) + Send + 'static,
) -> io::Result<Verdict> {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let h = thread::spawn(move || shim(&mut b));
    let r = broker.serve(&mut a);
    drop(a);
    h.join().unwrap();
    r
}

fn send(s: &mut UnixStream, m: ClientMsg) {
    proto::write_frame(s, &m.encode().unwrap()).unwrap();
}

fn verdict(s: &mut UnixStream) -> Verdict {
    match BrokerMsg::decode(&proto::read_frame(s).unwrap()).unwrap() {
        BrokerMsg::Verdict(v) => v,
        m => panic!("expected a verdict, got {m:?}"),
    }
}

#[test]
fn strangers_are_unknown_for_every_op() {
    for op in [
        PamOp::Authenticate,
        PamOp::AcctMgmt,
        PamOp::OpenSession,
        PamOp::CloseSession,
        PamOp::ChAuthTok,
    ] {
        for user in ["alice", "alice@corp.example", "root"] {
            let v = transact(Broker::new(config()), move |s| {
                send(s, ClientMsg::Begin(begin(op, user)));
                assert_eq!(verdict(s), Verdict::UserUnknown);
            })
            .unwrap();
            assert_eq!(v, Verdict::UserUnknown, "{op:?} {user}");
        }
    }
}

#[test]
fn own_user_without_backend_is_unavailable() {
    let v = transact(Broker::new(config()), |s| {
        send(
            s,
            ClientMsg::Begin(begin(PamOp::Authenticate, "alice@example.org")),
        );
        assert_eq!(verdict(s), Verdict::AuthInfoUnavail);
    })
    .unwrap();
    assert_eq!(v, Verdict::AuthInfoUnavail);
}

fn verified() -> Outcome {
    Outcome::Verified(Identity {
        login: "alice@example.org".into(),
        claims: Claims {
            iss: "https://mail.example.org/".into(),
            sub: "u1".into(),
            exp: 0,
            iat: 0,
            preferred_username: None,
            email: None,
            email_verified: false,
            hd: None,
            groups: Vec::new(),
        },
        tokens: None,
    })
}

struct PasswordBackend;
impl Backend for PasswordBackend {
    fn authenticate(
        &self,
        _: &Provider,
        _: &Begin,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Outcome> {
        conv.info("hello")?;
        match conv.ask(Prompt::EchoOff("Password: ".into()))? {
            Reply::Text(p) if p.expose() == b"pw" => Ok(verified()),
            _ => Ok(Outcome::Failed(Failure::AuthErr)),
        }
    }
}

#[test]
fn backend_conversation() {
    let mut b = Broker::new(config());
    b.oidc = Box::new(PasswordBackend);
    let v = transact(b, |s| {
        send(
            s,
            ClientMsg::Begin(begin(PamOp::Authenticate, "alice@example.org")),
        );
        for _ in 0..2 {
            match BrokerMsg::decode(&proto::read_frame(s).unwrap()).unwrap() {
                BrokerMsg::Prompt(Prompt::Info(_)) => send(s, ClientMsg::Reply(Reply::None)),
                BrokerMsg::Prompt(Prompt::EchoOff(_)) => {
                    send(s, ClientMsg::Reply(Reply::Text(Secret::from("pw"))))
                }
                m => panic!("{m:?}"),
            }
        }
        assert_eq!(verdict(s), Verdict::Success);
    })
    .unwrap();
    assert_eq!(v, Verdict::Success);
}

struct JsonBackend;
impl Backend for JsonBackend {
    fn authenticate(
        &self,
        _: &Provider,
        _: &Begin,
        conv: &mut Conversation<'_>,
    ) -> io::Result<Outcome> {
        conv.ask(Prompt::CustomJson {
            protocol: "auth-mechanisms".into(),
            version: 1,
            json: "{}".into(),
        })?;
        Ok(verified())
    }
}

#[test]
fn json_prompt_refused_without_the_extension() {
    let mut b = Broker::new(config());
    b.oidc = Box::new(JsonBackend);
    let r = transact(b, |s| {
        send(
            s,
            ClientMsg::Begin(begin(PamOp::Authenticate, "alice@example.org")),
        );
        // No verdict: the broker hangs up, and the shim fails closed.
        assert!(proto::read_frame(s).is_err());
    });
    assert!(r.is_err());
}

#[test]
fn reply_first_is_refused() {
    let r = transact(Broker::new(config()), |s| {
        send(s, ClientMsg::Reply(Reply::None));
        assert!(proto::read_frame(s).is_err());
    });
    assert!(r.is_err());
}

#[test]
fn begin_twice_is_refused() {
    let mut b = Broker::new(config());
    b.oidc = Box::new(PasswordBackend);
    let r = transact(b, |s| {
        send(
            s,
            ClientMsg::Begin(begin(PamOp::Authenticate, "alice@example.org")),
        );
        let _ = proto::read_frame(s).unwrap();
        send(
            s,
            ClientMsg::Begin(begin(PamOp::Authenticate, "alice@example.org")),
        );
        assert!(proto::read_frame(s).is_err());
    });
    assert!(r.is_err());
}

#[test]
fn only_root_peers() {
    assert!(peer_allowed(0));
    assert!(!peer_allowed(1000));
    assert!(!peer_allowed(65534));
}

/// The shim sends `Begin` as soon as it connects. A peer that does not (a
/// stopped `sudo`, say) must not keep one of the few transaction slots for
/// as long as a person may take to answer a prompt.
#[test]
fn a_peer_that_sends_no_begin_is_dropped_quickly() {
    let (mut a, _silent) = UnixStream::pair().unwrap();
    let (done, ended) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(server::transaction(&Broker::new(config()), &mut a).is_err());
    });
    assert_eq!(ended.recv_timeout(Duration::from_secs(15)), Ok(true));
}

/// Nor by sending `Begin` a byte at a time: the limit is for the whole frame,
/// not for each read.
#[test]
fn a_peer_that_trickles_begin_is_dropped_too() {
    let (mut a, mut slow) = UnixStream::pair().unwrap();
    let (done, ended) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = done.send(server::transaction(&Broker::new(config()), &mut a).is_err());
    });
    thread::spawn(move || {
        // A frame of 64 bytes, one a second, until the broker hangs up.
        let mut frame = 64u32.to_be_bytes().to_vec();
        frame.resize(68, 0);
        for byte in frame {
            if slow.write_all(&[byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
    assert_eq!(ended.recv_timeout(Duration::from_secs(15)), Ok(true));
}
