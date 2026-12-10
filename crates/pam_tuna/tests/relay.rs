//! The relay against a scripted broker on a socketpair.

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;

use pam_tuna::relay::{
    self, ConvFailed, Item, Options, Pam, PamCode, RelayError, check_socket, custom_json_type,
};
use tuna_auth_proto::{self as proto, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Secret, Verdict};

#[derive(Default)]
struct FakePam {
    user: Option<String>,
    answers: Vec<Result<Option<Secret>, ConvFailed>>,
    seen: Vec<Prompt>,
    json: Option<u8>,
}

impl Pam for FakePam {
    fn user(&mut self) -> Option<String> {
        self.user.clone()
    }
    fn item(&self, item: Item) -> Option<String> {
        match item {
            Item::Service => Some("tuna-test".into()),
            Item::Tty => Some("/dev/tty1".into()),
            _ => None,
        }
    }
    fn converse(&mut self, prompt: &Prompt) -> Result<Option<Secret>, ConvFailed> {
        self.seen.push(prompt.clone());
        if self.answers.is_empty() {
            Err(ConvFailed)
        } else {
            self.answers.remove(0)
        }
    }
    fn custom_json_type(&self) -> Option<u8> {
        self.json
    }
}

fn alice() -> FakePam {
    FakePam {
        user: Some("alice".into()),
        ..Default::default()
    }
}

/// A broker that runs `script` against the decoded client messages.
fn broker(
    script: impl FnOnce(&mut UnixStream) + Send + 'static,
) -> (UnixStream, thread::JoinHandle<()>) {
    let (a, mut b) = UnixStream::pair().unwrap();
    let h = thread::spawn(move || script(&mut b));
    (a, h)
}

fn recv(s: &mut UnixStream) -> ClientMsg {
    ClientMsg::decode(&proto::read_frame(s).unwrap()).unwrap()
}

fn send(s: &mut UnixStream, m: BrokerMsg) {
    proto::write_frame(s, &m.encode().unwrap()).unwrap();
}

fn run(pam: &mut FakePam, s: UnixStream) -> (PamCode, Option<RelayError>) {
    relay::run(PamOp::Authenticate, 0, pam, move || Ok(s))
}

#[test]
fn password_success() {
    let (s, h) = broker(|b| {
        let ClientMsg::Begin(begin) = recv(b) else {
            panic!("expected Begin")
        };
        assert_eq!(begin.user, "alice");
        assert_eq!(begin.service, "tuna-test");
        assert_eq!(begin.tty, "/dev/tty1");
        assert_eq!(begin.caps, 0);
        send(b, BrokerMsg::Prompt(Prompt::Info("Welcome".into())));
        assert_eq!(recv(b), ClientMsg::Reply(Reply::None));
        send(b, BrokerMsg::Prompt(Prompt::EchoOff("Password: ".into())));
        assert_eq!(
            recv(b),
            ClientMsg::Reply(Reply::Text(Secret::from("hunter2")))
        );
        send(b, BrokerMsg::Verdict(Verdict::Success));
    });
    let mut pam = alice();
    pam.answers = vec![Ok(None), Ok(Some(Secret::from("hunter2")))];
    let (code, err) = run(&mut pam, s);
    h.join().unwrap();
    assert_eq!(code, PamCode::Success);
    assert!(err.is_none());
    assert_eq!(pam.seen.len(), 2);
}

#[test]
fn every_verdict_maps_and_only_success_is_success() {
    for v in [
        Verdict::AuthErr,
        Verdict::CredInsufficient,
        Verdict::AuthInfoUnavail,
        Verdict::UserUnknown,
        Verdict::MaxTries,
        Verdict::NewAuthTokReqd,
        Verdict::AcctExpired,
        Verdict::PermDenied,
        Verdict::Ignore,
        Verdict::SessionErr,
    ] {
        let (s, h) = broker(move |b| {
            recv(b);
            send(b, BrokerMsg::Verdict(v));
        });
        let (code, _) = run(&mut alice(), s);
        h.join().unwrap();
        assert_ne!(code, PamCode::Success, "{v:?}");
        assert_eq!(code, PamCode::from(v));
    }
}

#[test]
fn broker_hangup_fails_closed() {
    let (s, h) = broker(|b| {
        recv(b);
    });
    let (code, err) = run(&mut alice(), s);
    h.join().unwrap();
    assert_eq!(code, PamCode::SystemErr);
    assert!(matches!(err, Some(RelayError::Io(_))));
}

#[test]
fn garbage_fails_closed() {
    let (s, h) = broker(|b| {
        recv(b);
        b.write_all(&[0, 0, 0, 3, 1, 0x82, 0xee]).unwrap();
    });
    let (code, err) = run(&mut alice(), s);
    h.join().unwrap();
    assert_eq!(code, PamCode::SystemErr);
    assert!(matches!(err, Some(RelayError::Protocol(_))), "{err:?}");
}

#[test]
fn wrong_version_fails_closed() {
    let (s, h) = broker(|b| {
        recv(b);
        b.write_all(&[0, 0, 0, 3, 2, 0x82, 0]).unwrap();
    });
    let (code, _) = run(&mut alice(), s);
    h.join().unwrap();
    assert_eq!(code, PamCode::SystemErr);
}

#[test]
fn too_many_prompts_fails_closed() {
    let (s, h) = broker(|b| {
        recv(b);
        for _ in 0..relay::MAX_ROUNDS {
            send(b, BrokerMsg::Prompt(Prompt::Info("x".into())));
            if proto::read_frame(b).is_err() {
                return;
            }
        }
        // The shim has hung up by now; a verdict after the cap is ignored.
        let _ = proto::write_frame(b, &BrokerMsg::Verdict(Verdict::Success).encode().unwrap());
    });
    let mut pam = alice();
    pam.answers = (0..relay::MAX_ROUNDS).map(|_| Ok(None)).collect();
    let (code, err) = run(&mut pam, s);
    h.join().unwrap();
    assert_eq!(code, PamCode::SystemErr);
    assert!(matches!(err, Some(RelayError::Violation(_))));
}

#[test]
fn custom_json_only_when_advertised() {
    let json = r#"{"authSelection":{"mechanisms":{}}}"#;
    // Not advertised: the shim refuses the prompt.
    let (s, h) = broker(move |b| {
        recv(b);
        send(
            b,
            BrokerMsg::Prompt(Prompt::CustomJson {
                protocol: "auth-mechanisms".into(),
                version: 1,
                json: json.into(),
            }),
        );
        let _ = proto::read_frame(b);
    });
    let (code, err) = run(&mut alice(), s);
    h.join().unwrap();
    assert_eq!(code, PamCode::SystemErr);
    assert!(matches!(err, Some(RelayError::Violation(_))));

    // Advertised: relayed both ways as opaque JSON.
    let (s, h) = broker(move |b| {
        let ClientMsg::Begin(begin) = recv(b) else {
            panic!()
        };
        assert_eq!(begin.caps, proto::caps::GDM_CUSTOM_JSON);
        send(
            b,
            BrokerMsg::Prompt(Prompt::CustomJson {
                protocol: "auth-mechanisms".into(),
                version: 1,
                json: json.into(),
            }),
        );
        assert_eq!(
            recv(b),
            ClientMsg::Reply(Reply::Json(Secret::from(
                r#"{"authSelection":{"status":"Ok"}}"#
            )))
        );
        send(b, BrokerMsg::Verdict(Verdict::Success));
    });
    let mut pam = alice();
    pam.json = Some(2);
    pam.answers = vec![Ok(Some(Secret::from(
        r#"{"authSelection":{"status":"Ok"}}"#,
    )))];
    let (code, _) = run(&mut pam, s);
    h.join().unwrap();
    assert_eq!(code, PamCode::Success);
}

#[test]
fn conv_failure_is_sent_as_no_answer() {
    let (s, h) = broker(|b| {
        recv(b);
        send(b, BrokerMsg::Prompt(Prompt::EchoOff("Password: ".into())));
        assert_eq!(recv(b), ClientMsg::Reply(Reply::None));
        send(b, BrokerMsg::Verdict(Verdict::AuthErr));
    });
    let (code, _) = run(&mut alice(), s);
    h.join().unwrap();
    assert_eq!(code, PamCode::AuthErr);
}

#[test]
fn answer_with_nul_is_sent_as_no_answer() {
    let (s, h) = broker(|b| {
        recv(b);
        send(b, BrokerMsg::Prompt(Prompt::EchoOff("Password: ".into())));
        assert_eq!(recv(b), ClientMsg::Reply(Reply::None));
        send(b, BrokerMsg::Verdict(Verdict::AuthErr));
    });
    let mut pam = alice();
    pam.answers = vec![Ok(Some(Secret::new(b"a\0b".to_vec())))];
    let (code, _) = run(&mut pam, s);
    h.join().unwrap();
    assert_eq!(code, PamCode::AuthErr);
}

#[test]
fn no_user_never_contacts_broker() {
    let mut pam = FakePam::default();
    let (code, err) = relay::run::<UnixStream>(PamOp::Authenticate, 0, &mut pam, || {
        panic!("must not connect")
    });
    assert_eq!(code, PamCode::UserUnknown);
    assert!(err.is_none());
}

#[test]
fn missing_socket_is_authinfo_unavail() {
    let dir = tempdir();
    let opts = Options {
        socket: dir.join("pam.sock"),
        ..Options::default()
    };
    let (code, err) = relay::run(PamOp::Authenticate, 0, &mut alice(), || {
        relay::connect(&opts, uid())
    });
    assert_eq!(code, PamCode::AuthInfoUnavail);
    assert!(matches!(err, Some(RelayError::Unavailable(_))));
}

#[test]
fn socket_checks() {
    let dir = tempdir();
    let path = dir.join("pam.sock");
    let _l = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    check_socket(&path, uid()).unwrap();

    // wrong owner
    assert!(matches!(
        check_socket(&path, uid().wrapping_add(1)),
        Err(RelayError::Untrusted(_))
    ));
    // group or other bits
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
    assert!(matches!(
        check_socket(&path, uid()),
        Err(RelayError::Untrusted(_))
    ));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // writable directory
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        check_socket(&path, uid()),
        Err(RelayError::Untrusted(_))
    ));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    // not a socket
    let file = dir.join("file");
    std::fs::write(&file, b"").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        check_socket(&file, uid()),
        Err(RelayError::Untrusted(_))
    ));
    // a symlink to the socket is refused (lstat)
    let link = dir.join("link.sock");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(
        check_socket(&link, uid()),
        Err(RelayError::Untrusted(_))
    ));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn options() {
    assert_eq!(Options::parse([]).unwrap(), Options::default());
    let o = Options::parse(["debug", "socket=/run/x.sock", "timeout=30"]).unwrap();
    assert!(o.debug);
    assert_eq!(o.socket.to_str(), Some("/run/x.sock"));
    assert_eq!(o.timeout.as_secs(), 30);
    for bad in [
        "sokcet=/x",
        "socket=rel",
        "timeout=0",
        "timeout=x",
        "try_first_pass",
    ] {
        assert!(Options::parse([bad]).is_err(), "{bad}");
    }
}

#[test]
fn custom_json_type_index() {
    assert_eq!(custom_json_type(None), None);
    assert_eq!(custom_json_type(Some("")), None);
    assert_eq!(
        custom_json_type(Some(
            "org.gnome.DisplayManager.UserVerifier.ChoiceList  org.gnome.DisplayManager.UserVerifier.CustomJSON"
        )),
        Some(1)
    );
    assert_eq!(custom_json_type(Some("a b")), None);
}

fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

fn tempdir() -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pam_tuna-test-{}-{}",
        std::process::id(),
        rand_suffix()
    ));
    std::fs::create_dir(&d).unwrap();
    d
}

fn rand_suffix() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}
