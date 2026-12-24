//! The relay against a scripted broker on a socketpair.

#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;
use std::time::Duration;

use pam_tuna::relay::{
    self, ConvFailed, Item, NotUtf8, Options, Pam, PamCode, RelayError, check_socket,
    custom_json_type, item_string,
};
use tuna_auth_proto::{self as proto, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Secret, Verdict};

#[derive(Default)]
struct FakePam {
    user: Option<String>,
    answers: Vec<Result<Option<Secret>, ConvFailed>>,
    seen: Vec<Prompt>,
    json: Option<u8>,
    /// What NSS answers for the user: `None` here means a Tuna account.
    account: Option<Option<u32>>,
    /// One item to answer with a string of this length.
    long: Option<(Item, usize)>,
    /// One item that is set but is not UTF-8.
    not_utf8: Option<Item>,
    /// One item that is unset.
    unset: Option<Item>,
}

impl Pam for FakePam {
    fn user(&mut self) -> Option<String> {
        self.user.clone()
    }
    fn item(&self, item: Item) -> Result<Option<String>, NotUtf8> {
        if self.not_utf8 == Some(item) {
            return Err(NotUtf8);
        }
        if self.unset == Some(item) {
            return Ok(None);
        }
        if let Some((_, n)) = self.long.filter(|(i, _)| *i == item) {
            return Ok(Some("x".repeat(n)));
        }
        Ok(match item {
            Item::Service => Some("tuna-test".into()),
            Item::Tty => Some("/dev/tty1".into()),
            _ => None,
        })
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
    fn uid(&self, _user: &str) -> Option<u32> {
        self.account.unwrap_or(Some(tuna_userdb::UID_MIN))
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
    let (code, err) = relay::run(PamOp::Authenticate, 0, &mut pam, || {
        panic!("must not connect")
    });
    assert_eq!(code, PamCode::UserUnknown);
    assert!(err.is_none());
}

#[test]
fn oversized_item_fails_the_transaction() {
    for item in [Item::Service, Item::Tty, Item::Rhost, Item::Ruser] {
        let mut pam = FakePam {
            long: Some((item, proto::MAX_STR + 1)),
            ..alice()
        };
        let (code, err) = relay::run(PamOp::Authenticate, 0, &mut pam, || {
            panic!("must not connect")
        });
        assert_eq!(code, PamCode::SystemErr, "{item:?}");
        assert!(matches!(err, Some(RelayError::Oversized(i)) if i == item));

        pam.long = Some((item, proto::MAX_STR));
        assert!(relay::begin(PamOp::Authenticate, 0, &mut pam).is_ok());
    }
}

#[test]
fn item_that_is_not_utf8_fails_the_transaction() {
    for item in [Item::Service, Item::Tty, Item::Rhost, Item::Ruser] {
        let mut pam = FakePam {
            not_utf8: Some(item),
            ..alice()
        };
        let (code, err) = relay::run(PamOp::Authenticate, 0, &mut pam, || {
            panic!("must not connect")
        });
        assert_eq!(code, PamCode::SystemErr, "{item:?}");
        assert!(matches!(err, Some(RelayError::NotUtf8(i)) if i == item));
    }
}

#[test]
fn unset_item_is_sent_empty() {
    for item in [Item::Service, Item::Tty, Item::Rhost, Item::Ruser] {
        let mut pam = FakePam {
            unset: Some(item),
            ..alice()
        };
        let b = relay::begin(PamOp::Authenticate, 0, &mut pam).unwrap();
        let sent = match item {
            Item::Service => b.service,
            Item::Tty => b.tty,
            Item::Rhost => b.rhost,
            Item::Ruser => b.ruser,
        };
        assert_eq!(sent, "", "{item:?}");
    }
}

#[test]
fn c_string_that_is_not_utf8_is_not_unset() {
    assert_eq!(item_string(None), Ok(None));
    assert_eq!(item_string(Some(c"")), Ok(Some(String::new())));
    assert_eq!(item_string(Some(c"host")), Ok(Some("host".into())));
    assert_eq!(item_string(Some(c"ho\xffst")), Err(NotUtf8));
}

#[test]
fn missing_socket_is_authinfo_unavail() {
    let dir = tempdir();
    let opts = Options {
        socket: dir.join("pam.sock"),
        ..Options::default()
    };
    let (code, err) = relay::run(PamOp::Authenticate, 0, &mut alice(), || {
        relay::connect(&opts, 0)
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

/// An application that is not root (some screen lockers) must get
/// `AUTHINFO_UNAVAIL`, so its stack falls through, and never a success: not
/// even from a socket of its own that passes every check for its UID.
#[test]
fn non_root_caller_is_authinfo_unavail_and_never_connects() {
    let dir = tempdir();
    let path = dir.join("pam.sock");
    let l = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // If the shim connects, this broker says yes.
    let yes = l.try_clone().unwrap();
    thread::spawn(move || {
        for mut s in yes.incoming().map(Result::unwrap) {
            recv(&mut s);
            send(&mut s, BrokerMsg::Verdict(Verdict::Success));
        }
    });
    let opts = Options {
        socket: path,
        ..Options::default()
    };
    // The socket's owner, or any other non-root UID when the tests run as root.
    let euid = if uid() == 0 { 65534 } else { uid() };
    for op in [
        PamOp::Authenticate,
        PamOp::AcctMgmt,
        PamOp::OpenSession,
        PamOp::CloseSession,
        PamOp::ChAuthTok,
    ] {
        let (code, err) = relay::run(op, 0, &mut alice(), || relay::connect(&opts, euid));
        assert_eq!(code, PamCode::AuthInfoUnavail, "{op:?}: {err:?}");
        assert!(err.is_some(), "{op:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

// ------------------------------------------------ mutation-testing coverage

#[test]
fn error_messages_name_the_problem() {
    let e = Options::parse(["bogus"]).unwrap_err();
    assert!(e.to_string().contains("bogus"));
    let u = RelayError::Untrusted("why-not".into());
    assert!(u.to_string().contains("why-not"));
    let v = RelayError::Violation("out-of-order");
    assert!(v.to_string().contains("out-of-order"));
    let io = RelayError::Io(std::io::Error::other("disk-gone"));
    assert!(io.to_string().contains("disk-gone"));
    let p = RelayError::Protocol(proto::Error::Truncated);
    assert!(!p.to_string().is_empty());
}

#[test]
fn timeout_range_is_one_to_3600() {
    assert_eq!(Options::parse(["timeout=1"]).unwrap().timeout.as_secs(), 1);
    assert_eq!(
        Options::parse(["timeout=3600"]).unwrap().timeout.as_secs(),
        3600
    );
    for bad in ["timeout=0", "timeout=3601", "timeout=-1", "timeout="] {
        assert!(Options::parse([bad]).is_err(), "{bad}");
    }
}

#[test]
fn custom_json_index_is_capped_at_u8() {
    let names = |at: usize| {
        let mut v: Vec<String> = (0..300).map(|i| format!("ext{i}")).collect();
        v[at] = relay::GDM_CUSTOM_JSON.into();
        v.join(" ")
    };
    assert_eq!(custom_json_type(Some(&names(255))), Some(255));
    assert_eq!(custom_json_type(Some(&names(256))), None);
    assert_eq!(custom_json_type(Some(&names(0))), Some(0));
}

#[test]
fn user_name_length_bounds() {
    let contacts = |user: &str| {
        let mut pam = FakePam {
            user: Some(user.into()),
            ..Default::default()
        };
        let mut connected = false;
        let (code, _) = relay::run(PamOp::Authenticate, 0, &mut pam, || {
            connected = true;
            Err(RelayError::Unavailable(std::io::Error::other("stop")))
        });
        (connected, code)
    };
    assert_eq!(contacts(""), (false, PamCode::UserUnknown));
    assert_eq!(contacts("u"), (true, PamCode::AuthInfoUnavail));
    assert_eq!(contacts(&"u".repeat(256)), (true, PamCode::AuthInfoUnavail));
    assert_eq!(contacts(&"u".repeat(257)), (false, PamCode::UserUnknown));
}

#[test]
fn answer_to_an_informational_prompt_is_dropped() {
    for p in [Prompt::Info("hi".into()), Prompt::Error("no".into())] {
        let p2 = p.clone();
        let (s, h) = broker(move |b| {
            recv(b);
            send(b, BrokerMsg::Prompt(p2));
            assert_eq!(recv(b), ClientMsg::Reply(Reply::None));
            send(b, BrokerMsg::Verdict(Verdict::Success));
        });
        let mut pam = alice();
        pam.answers = vec![Ok(Some(Secret::from("leak")))];
        let (code, _) = run(&mut pam, s);
        h.join().unwrap();
        assert_eq!(code, PamCode::Success, "{p:?}");
    }
}

#[test]
fn last_allowed_prompt_round_still_gets_a_verdict() {
    let rounds = relay::MAX_ROUNDS - 1;
    let (s, h) = broker(move |b| {
        recv(b);
        for _ in 0..rounds {
            send(b, BrokerMsg::Prompt(Prompt::Info("x".into())));
            recv(b);
        }
        send(b, BrokerMsg::Verdict(Verdict::Success));
    });
    let mut pam = alice();
    pam.answers = (0..rounds).map(|_| Ok(None)).collect();
    let (code, err) = run(&mut pam, s);
    h.join().unwrap();
    assert_eq!(code, PamCode::Success, "{err:?}");
}

#[test]
fn socket_mode_and_directory_bits_each_matter() {
    let dir = tempdir();
    let path = dir.join("pam.sock");
    let _l = UnixListener::bind(&path).unwrap();
    let mode = |p: &std::path::Path, m| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
    };
    mode(&dir, 0o755);
    mode(&path, 0o700);
    check_socket(&path, uid()).unwrap();
    for m in [0o070, 0o007, 0o040, 0o004, 0o020, 0o002] {
        mode(&path, 0o600 | m);
        assert!(check_socket(&path, uid()).is_err(), "socket {m:o}");
    }
    mode(&path, 0o600);
    mode(&dir, 0o750);
    check_socket(&path, uid()).unwrap();
    mode(&dir, 0o705);
    check_socket(&path, uid()).unwrap();
    for m in [0o775, 0o757, 0o720, 0o702] {
        mode(&dir, m);
        assert!(check_socket(&path, uid()).is_err(), "dir {m:o}");
    }
    mode(&dir, 0o755);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A broker that says yes to whatever it is asked.
fn yes_for(account: Option<u32>, op: PamOp) -> (PamCode, Option<RelayError>) {
    let (s, h) = broker(|b| {
        recv(b);
        send(b, BrokerMsg::Verdict(Verdict::Success));
    });
    let mut pam = FakePam {
        user: Some("root".into()),
        account: Some(account),
        ..Default::default()
    };
    let r = relay::run(op, 0, &mut pam, move || Ok(s));
    h.join().unwrap();
    r
}

/// A compromised broker must not be able to approve `root`, a local user or
/// a directory (SSSD) user: it only speaks for accounts in its UID range.
#[test]
fn success_for_an_account_outside_the_tuna_range_fails_closed() {
    let outside = [
        Some(0),
        Some(1000),
        Some(tuna_userdb::UID_MIN - 1),
        Some(tuna_userdb::UID_MAX + 1),
        None,
    ];
    for account in outside {
        for op in [PamOp::Authenticate, PamOp::AcctMgmt, PamOp::ChAuthTok] {
            let (code, err) = yes_for(account, op);
            assert_eq!(code, PamCode::SystemErr, "{account:?} {op:?}");
            assert!(matches!(err, Some(RelayError::Violation(_))), "{err:?}");
        }
    }
    for account in [tuna_userdb::UID_MIN, tuna_userdb::UID_MAX] {
        let (code, _) = yes_for(Some(account), PamOp::Authenticate);
        assert_eq!(code, PamCode::Success, "{account}");
    }
}

/// The read timeout covers a whole frame: a broker that sends a byte at a
/// time, each within the timeout, must not hold the PAM process.
#[test]
fn a_frame_trickled_past_the_timeout_fails_closed() {
    let (s, h) = broker(|b| {
        recv(b);
        let mut frame = Vec::new();
        proto::write_frame(
            &mut frame,
            &BrokerMsg::Verdict(Verdict::Success).encode().unwrap(),
        )
        .unwrap();
        for byte in frame {
            thread::sleep(Duration::from_millis(100));
            // The relay hangs up once its deadline passes.
            if b.write_all(&[byte]).is_err() {
                break;
            }
        }
    });
    s.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let (code, err) = run(&mut alice(), s);
    h.join().unwrap();
    assert_eq!(code, PamCode::SystemErr, "{err:?}");
    assert!(matches!(err, Some(RelayError::Io(_))), "{err:?}");
}

/// Each frame gets the whole timeout: it is not a limit on the transaction.
#[test]
fn every_frame_gets_its_own_deadline() {
    let (s, h) = broker(|b| {
        recv(b);
        for _ in 0..3 {
            thread::sleep(Duration::from_millis(200));
            send(b, BrokerMsg::Prompt(Prompt::Info("waiting".into())));
            recv(b);
        }
        send(b, BrokerMsg::Verdict(Verdict::Success));
    });
    s.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut pam = alice();
    pam.answers = vec![Ok(None), Ok(None), Ok(None)];
    let (code, err) = run(&mut pam, s);
    h.join().unwrap();
    assert_eq!(code, PamCode::Success, "{err:?}");
}
