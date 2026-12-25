//! Local-password unlock: a mock provider on loopback, a fake logind, and
//! `Broker::serve` over a socket pair with the shim's side played here.
#![allow(clippy::unwrap_used)]

use std::fs::{self, DirBuilder};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::json;
use tuna_auth_offline::{HsmType, OfflineAuth, OfflineRecord};
use tuna_auth_proto::{
    self as proto, Begin, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Secret, Verdict, caps,
};
use tuna_auth_session::IdpStatus;
use tuna_idbroker::config::Config;
use tuna_idbroker::http::Client;
use tuna_idbroker::logind::{Logind, Properties, Session};
use tuna_idbroker::offline::Offline;
use tuna_idbroker::pam::Broker;
use tuna_idbroker::registration::Registrar;
use tuna_idbroker::session::Sessions;

const USER: &str = "alice@example.org";
const PICK_EIDP: &str = r#"{"authSelection":{"status":"Ok","eidp":{}}}"#;
const PW: &str = "local pw";

fn password(pw: &str) -> String {
    json!({"authSelection": {"status": "Ok", "password": {"password": pw}}}).to_string()
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let mut n = 0u32;
        for i in 0..3 {
            n = (n << 8) | u32::from(*c.get(i).unwrap_or(&0));
        }
        for i in 0..=c.len() {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// The provider. `fault` spoils the answer to requests that start with its
/// text; `moved` names an endpoint that discovery puts at another URL.
/// Refresh grants fail once `disabled` is set. `denied` answers
/// the device grant with `access_denied`, `unverified` leaves the email
/// unverified, and a stream in `hang_up` is shut down at the token request.
struct Idp {
    denied: Arc<AtomicBool>,
    unverified: Arc<AtomicBool>,
    hang_up: Arc<Mutex<Option<UnixStream>>>,
    base: String,
    requests: Arc<Mutex<Vec<String>>>,
    disabled: Arc<AtomicBool>,
    fault: Arc<Mutex<Option<(&'static str, Fault)>>>,
    moved: Arc<Mutex<Option<(&'static str, String)>>>,
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    /// A complete error answer.
    Status(u16),
    /// The status and the headers, then the connection closes mid-body.
    Cut(u16),
}

fn read_request(s: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut buf = [0; 4096];
    loop {
        let text = String::from_utf8_lossy(&got).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let len = head
                .to_ascii_lowercase()
                .lines()
                .find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok())
                .unwrap_or(0);
            if body.len() >= len {
                return text;
            }
        }
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return text,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
}

fn idp() -> Idp {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let disabled = Arc::new(AtomicBool::new(false));
    let (b, seen, off) = (base.clone(), requests.clone(), disabled.clone());
    let denied = Arc::new(AtomicBool::new(false));
    let unverified = Arc::new(AtomicBool::new(false));
    let hang_up = Arc::new(Mutex::new(None::<UnixStream>));
    let (deny, unverify, hang) = (denied.clone(), unverified.clone(), hang_up.clone());
    let fault = Arc::new(Mutex::new(None::<(&str, Fault)>));
    let moved = Arc::new(Mutex::new(None::<(&str, String)>));
    let (failing, moving) = (fault.clone(), moved.clone());
    let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
    let key = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
    thread::spawn(move || {
        for s in listener.incoming() {
            let mut s = s.unwrap();
            let request = read_request(&mut s);
            seen.lock().unwrap().push(request.clone());
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let now = now.as_secs();
            let (status, body) = if request.starts_with("POST /device ") {
                let body = json!({"device_code": "dc", "user_code": "WXYZ",
                    "verification_uri": "https://idp.example/device",
                    "expires_in": 300, "interval": 1});
                (200, body)
            } else if request.starts_with("POST /token ") {
                if let Some(shim) = hang.lock().unwrap().take() {
                    shim.shutdown(Shutdown::Both).unwrap();
                }
                if deny.load(Ordering::SeqCst) {
                    (400, json!({"error": "access_denied"}))
                } else if off.load(Ordering::SeqCst) {
                    (400, json!({"error": "invalid_grant"}))
                } else {
                    let claims = json!({"iss": b, "sub": "u1", "aud": "mine", "iat": now,
                        "exp": now + 600, "email": USER, 
                        "email_verified": !unverify.load(Ordering::SeqCst)});
                    let head = b64(br#"{"alg":"EdDSA","kid":"k1"}"#);
                    let signed = format!("{head}.{}", b64(claims.to_string().as_bytes()));
                    let id_token =
                        format!("{signed}.{}", b64(key.sign(signed.as_bytes()).as_ref()));
                    let body = json!({"access_token": "at", "refresh_token": "rt",
                        "expires_in": 3600, "id_token": id_token});
                    (200, body)
                }
            } else if request.starts_with("GET /jwks ") {
                let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": "k1",
                    "x": b64(key.public_key().as_ref())});
                (200, json!({"keys": [jwk]}))
            } else {
                let mut body = json!({"issuer": b, "token_endpoint": format!("{b}/token"),
                    "device_authorization_endpoint": format!("{b}/device"),
                    "registration_endpoint": format!("{b}/register"),
                    "jwks_uri": format!("{b}/jwks")});
                if let Some((endpoint, url)) = moving.lock().unwrap().clone() {
                    body[endpoint] = url.into();
                }
                (200, body)
            };
            let fault = failing.lock().unwrap().filter(|f| request.starts_with(f.0));
            let (status, body, missing) = match fault {
                None => (status, body, 0),
                Some((_, Fault::Status(e))) => (e, json!({"error": "invalid_client"}), 0),
                Some((_, Fault::Cut(e))) => (e, json!({}), 100),
            };
            let body = body.to_string();
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len() + missing
            );
        }
    });
    Idp {
        base,
        requests,
        disabled,
        denied,
        unverified,
        hang_up,
        fault,
        moved,
    }
}

/// An empty directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("unlock-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        Dir(p)
    }

    fn uid(&self) -> u32 {
        let uids = fs::read_to_string(self.0.join("uids")).unwrap();
        uids.split(' ').next().unwrap().parse().unwrap()
    }

    fn auth(&self) -> OfflineAuth {
        OfflineAuth::open(self.0.join("offline"), HsmType::Soft, None).unwrap()
    }

    fn record(&self) -> PathBuf {
        self.0
            .join("offline")
            .join(format!("{}.offline", self.uid()))
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// logind with one session of this user and seat, or none that answers.
struct Seat(Option<(&'static str, &'static str)>);

impl Logind for Seat {
    fn sessions(&self) -> Result<Vec<Session>, String> {
        let (user, seat) = self.0.ok_or("no bus")?;
        Ok(vec![Session {
            id: "1".into(),
            user: user.into(),
            seat: seat.into(),
        }])
    }

    fn properties(&self, _: &str) -> Result<Properties, String> {
        Ok(properties("active", "user", "wayland"))
    }

    fn lock(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

fn properties(state: &str, class: &str, kind: &str) -> Properties {
    Properties {
        state: state.into(),
        class: class.into(),
        kind: kind.into(),
    }
}

/// [`LOCKED`], but the session has these properties, or none that answer.
struct Seated(Option<[&'static str; 3]>);

impl Logind for Seated {
    fn sessions(&self) -> Result<Vec<Session>, String> {
        LOCKED.sessions()
    }

    fn properties(&self, _: &str) -> Result<Properties, String> {
        let [state, class, kind] = self.0.ok_or("session gone")?;
        Ok(properties(state, class, kind))
    }

    fn lock(&self, _: &str) -> Result<(), String> {
        Ok(())
    }
}

const LOCKED: Seat = Seat(Some(("Alice@Example.org", "seat0")));
const AWAY: Seat = Seat(Some((USER, "")));

struct Fixture {
    broker: Broker,
    sessions: Arc<Sessions>,
    /// The PAM service [`run`] signs in to.
    service: &'static str,
}

fn fixture(idp: &Idp, dir: &Dir, extra: &str, seat: Seat) -> Fixture {
    let offline = Offline::open(&dir.0).unwrap();
    fixture_with(idp, dir, extra, seat, offline)
}

fn fixture_with(idp: &Idp, dir: &Dir, extra: &str, seat: Seat, offline: Offline) -> Fixture {
    let toml = format!(
        "[[provider]]\nid = \"home\"\nkind = \"oidc\"\nissuer = \"{}\"\n\
         client_id = \"mine\"\ndomains = [\"example.org\"]\n{extra}",
        idp.base
    );
    let config = Config::from_sources([("t.toml", toml.as_str())]).unwrap();
    let registrar = Registrar::new(Client::new(), dir.0.clone());
    let sessions = Sessions::new(Client::new(), registrar).with_offline(Arc::new(offline));
    let sessions = Arc::new(sessions);
    let mut broker = Broker::new(config).with_oidc(sessions.clone());
    broker.logind = Box::new(seat);
    Fixture {
        broker,
        sessions,
        service: "gdm-switchable-auth",
    }
}

const SOFT: &str = "allow = [\"anyone\"]\nhsm_type = \"soft\"\n";

/// One transaction. `replies` answer the CustomJSON prompts in turn; when
/// they run out the shim hangs up. `before_reply` runs before each answer.
/// Gives the verdict and the prompts, with messages as `error: ...` and
/// `info: ...`.
fn run(
    f: &Fixture,
    replies: &[&str],
    mut before_reply: impl FnMut(usize) + Send,
) -> (Option<Verdict>, Vec<String>) {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let service = f.service;
    thread::scope(|s| {
        let shim = s.spawn(move || {
            let begin = Begin {
                op: PamOp::Authenticate,
                flags: 0,
                caps: caps::GDM_CUSTOM_JSON,
                service: service.into(),
                user: USER.into(),
                rhost: String::new(),
                ruser: String::new(),
                tty: String::new(),
            };
            let begin = ClientMsg::Begin(begin).encode().unwrap();
            proto::write_frame(&mut b, &begin).unwrap();
            let mut prompts = Vec::new();
            let mut asked = 0;
            loop {
                match BrokerMsg::decode(&proto::read_frame(&mut b).unwrap()).unwrap() {
                    BrokerMsg::Prompt(Prompt::CustomJson { json, .. }) => {
                        prompts.push(json);
                        asked += 1;
                        before_reply(asked);
                        let Some(reply) = replies.get(asked - 1) else {
                            return (None, prompts);
                        };
                        let reply = ClientMsg::Reply(Reply::Json(Secret::from(*reply)));
                        proto::write_frame(&mut b, &reply.encode().unwrap()).unwrap();
                    }
                    BrokerMsg::Prompt(Prompt::Error(text)) => {
                        prompts.push(format!("error: {text}"));
                        let reply = ClientMsg::Reply(Reply::None);
                        proto::write_frame(&mut b, &reply.encode().unwrap()).unwrap();
                    }
                    BrokerMsg::Prompt(Prompt::Info(text)) => {
                        prompts.push(format!("info: {text}"));
                        let reply = ClientMsg::Reply(Reply::None);
                        proto::write_frame(&mut b, &reply.encode().unwrap()).unwrap();
                    }
                    BrokerMsg::Verdict(v) => return (Some(v), prompts),
                    m => panic!("{m:?}"),
                }
            }
        });
        let _ = f.broker.serve(&mut a);
        drop(a);
        shim.join().unwrap()
    })
}

fn talk(f: &Fixture, replies: &[&str]) -> (Option<Verdict>, Vec<String>) {
    run(f, replies, |_| {})
}

/// Sign in at the greeter and set the local password.
fn enrol(idp: &Idp, dir: &Dir) {
    let greeter = fixture(idp, dir, SOFT, AWAY);
    let pw = password(PW);
    let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &pw, &pw]);
    assert_eq!(verdict, Some(Verdict::Success));
    assert_eq!(prompts.len(), 3);
    assert!(prompts[1].contains("New password"), "{}", prompts[1]);
    assert!(dir.auth().enrolled(dir.uid()).unwrap().password);
}

#[test]
fn enrol_then_unlock_without_the_provider() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let asked = idp.requests.lock().unwrap().len();
    // A restarted broker.
    let locked = fixture(&idp, &dir, SOFT, LOCKED);
    let (verdict, prompts) = talk(&locked, &[&password(PW)]);
    assert_eq!(verdict, Some(Verdict::Success));
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("password"));
    assert!(!prompts[0].contains("eidp"), "{}", prompts[0]);
    assert_eq!(idp.requests.lock().unwrap().len(), asked);

    let (verdict, _) = talk(&locked, &[&password("wrong")]);
    assert_eq!(verdict, Some(Verdict::AuthErr));
    let (verdict, _) = talk(&locked, &[PICK_EIDP]);
    assert_eq!(verdict, Some(Verdict::AuthErr));
}

/// Without a TPM no PIN is asked for, at the first sign-in or a later one,
/// and the lock screen does not mention one.
#[test]
fn soft_never_asks_for_or_offers_a_pin() {
    let (idp, dir) = (idp(), Dir::new());
    let greeter = fixture(&idp, &dir, SOFT, AWAY);
    let pw = password(PW);
    for replies in [vec![PICK_EIDP, &pw, &pw], vec![PICK_EIDP]] {
        let (verdict, prompts) = talk(&greeter, &replies);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), replies.len(), "{prompts:?}");
        assert!(prompts.iter().all(|p| !p.contains("PIN")), "{prompts:?}");
    }
    let locked = fixture(&idp, &dir, SOFT, LOCKED);
    let (verdict, prompts) = talk(&locked, &[&password("123456")]);
    assert_eq!(verdict, Some(Verdict::AuthErr));
    assert!(!prompts[0].contains("PIN"), "{}", prompts[0]);
}

#[test]
fn an_enrolled_user_without_a_seat_or_logind_gets_web_login() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    for seat in [AWAY, Seat(None), Seat(Some(("bob", "seat0")))] {
        let greeter = fixture(&idp, &dir, SOFT, seat);
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::Success));
        // Enrolled already: not asked again.
        assert_eq!(prompts.len(), 1);
        assert!(prompts[0].contains("eidp"));
    }
}

#[test]
fn a_skipped_enrolment_still_logs_in() {
    let (pw, other, empty) = (password(PW), password("other"), password(""));
    for replies in [
        vec![PICK_EIDP, &empty],
        vec![PICK_EIDP, &pw, &other],
        vec![PICK_EIDP, "nonsense"],
    ] {
        let (idp, dir) = (idp(), Dir::new());
        let greeter = fixture(&idp, &dir, SOFT, AWAY);
        let (verdict, prompts) = talk(&greeter, &replies);
        assert_eq!(verdict, Some(Verdict::Success));
        // Whoever did not skip on purpose is told that nothing was set.
        let skipped = replies.last() == Some(&empty.as_str());
        let told = prompts.iter().filter(|p| p.starts_with("error: ")).count();
        assert_eq!(told, usize::from(!skipped), "{prompts:?}");
        assert_eq!(prompts.len(), replies.len() + told);
        assert!(greeter.sessions.user(USER).is_some());
        assert!(!dir.auth().enrolled(dir.uid()).unwrap().password);
        // Nobody is stranded at the lock screen.
        let locked = fixture(&idp, &dir, SOFT, LOCKED);
        let (verdict, prompts) = talk(&locked, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::Success));
        // Nor is anyone enrolled from there.
        assert_eq!(prompts.len(), 1);
        assert!(prompts[0].contains("eidp"));
    }
}

#[test]
fn a_hang_up_at_enrolment_records_no_session() {
    let (idp, dir) = (idp(), Dir::new());
    let greeter = fixture(&idp, &dir, SOFT, AWAY);
    let (verdict, _) = talk(&greeter, &[PICK_EIDP]);
    assert_eq!(verdict, None);
    assert_eq!(greeter.sessions.user(USER), None);
}

#[test]
fn without_hsm_type_nothing_changes() {
    let (idp, dir) = (idp(), Dir::new());
    for seat in [AWAY, LOCKED] {
        let f = fixture(&idp, &dir, "allow = [\"anyone\"]\n", seat);
        let (verdict, prompts) = talk(&f, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), 1);
    }
    assert!(!dir.0.join("uids").exists());
    assert!(!dir.0.join("logins").exists());
}

#[test]
fn an_expired_offline_period_is_denied() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    dir.auth().record_online(dir.uid(), UNIX_EPOCH).unwrap();
    let locked = fixture(&idp, &dir, SOFT, LOCKED);
    let (verdict, _) = talk(&locked, &[&password(PW)]);
    assert_eq!(verdict, Some(Verdict::PermDenied));
}

#[test]
fn a_refresh_keeps_the_record_current_and_a_disabled_account_loses_it() {
    let (idp, dir) = (idp(), Dir::new());
    let both = fixture(&idp, &dir, SOFT, AWAY);
    let pw = password(PW);
    talk(&both, &[PICK_EIDP, &pw, &pw]);
    let record = dir.record();
    dir.auth().record_online(dir.uid(), UNIX_EPOCH).unwrap();
    let old = fs::read(&record).unwrap();
    let later = SystemTime::now() + Duration::from_secs(2 * 3600);
    both.sessions.tick(later);
    assert_ne!(fs::read(&record).unwrap(), old);

    // Disabled while the lock screen is asking.
    let mut locked = both;
    locked.broker.logind = Box::new(LOCKED);
    idp.disabled.store(true, Ordering::SeqCst);
    let sessions = locked.sessions.clone();
    let (verdict, _) = run(&locked, &[&pw], |_| {
        sessions.tick(later + Duration::from_secs(2 * 3600));
        assert!(!record.exists());
    });
    assert_eq!(verdict, Some(Verdict::PermDenied));
    assert!(!record.exists());
}

#[test]
fn a_refused_sign_in_removes_the_record() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let extra = "allow = [\"user:bob@example.org\"]\nhsm_type = \"soft\"\n";
    let greeter = fixture(&idp, &dir, extra, AWAY);
    let (verdict, _) = talk(&greeter, &[PICK_EIDP]);
    assert_eq!(verdict, Some(Verdict::PermDenied));
    assert!(!dir.record().exists());
}

#[test]
fn a_refusal_from_the_online_sign_in_removes_the_record() {
    for refusal in ["access_denied", "unverified email"] {
        let (idp, dir) = (idp(), Dir::new());
        enrol(&idp, &dir);
        let flag = match refusal {
            "access_denied" => &idp.denied,
            _ => &idp.unverified,
        };
        flag.store(true, Ordering::SeqCst);
        let greeter = fixture(&idp, &dir, SOFT, AWAY);
        let (verdict, _) = talk(&greeter, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::PermDenied), "{refusal}");
        assert!(!dir.record().exists(), "{refusal}");
    }
}

#[test]
fn a_refusal_removes_the_record_although_the_shim_is_gone() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let extra = "allow = [\"user:bob@example.org\"]\nhsm_type = \"soft\"\n";
    let greeter = fixture(&idp, &dir, extra, AWAY);
    let (mut a, mut b) = UnixStream::pair().unwrap();
    *idp.hang_up.lock().unwrap() = Some(b.try_clone().unwrap());
    thread::scope(|s| {
        s.spawn(move || {
            let begin = Begin {
                op: PamOp::Authenticate,
                flags: 0,
                caps: caps::GDM_CUSTOM_JSON,
                service: "gdm-switchable-auth".into(),
                user: USER.into(),
                rhost: String::new(),
                ruser: String::new(),
                tty: String::new(),
            };
            let begin = ClientMsg::Begin(begin).encode().unwrap();
            proto::write_frame(&mut b, &begin).unwrap();
            proto::read_frame(&mut b).unwrap();
            let reply = ClientMsg::Reply(Reply::Json(Secret::from(PICK_EIDP)));
            proto::write_frame(&mut b, &reply.encode().unwrap()).unwrap();
        });
        let _ = greeter.broker.serve(&mut a);
    });
    assert!(idp.hang_up.lock().unwrap().is_none());
    assert!(!dir.record().exists());
}

/// A loopback URL where nothing listens.
fn nowhere() -> String {
    let port = TcpListener::bind("127.0.0.1:0").unwrap();
    format!("http://{}", port.local_addr().unwrap())
}

/// The same provider, with nothing listening where it was.
fn unreachable(idp: Idp) -> Idp {
    Idp {
        base: nowhere(),
        ..idp
    }
}

#[test]
fn greeter_login_with_the_local_password_while_the_provider_is_unreachable() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let greeter = fixture(&unreachable(idp), &dir, SOFT, AWAY);
    let record = fs::read(dir.record()).unwrap();
    let (verdict, prompts) = talk(&greeter, &[&password(PW)]);
    assert_eq!(verdict, Some(Verdict::Success), "{prompts:?}");
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].contains("password"), "{}", prompts[0]);
    assert!(!prompts[0].contains("eidp"), "{}", prompts[0]);
    // Not an online check: the offline period is not renewed.
    assert_eq!(fs::read(dir.record()).unwrap()[..14], record[..14]);
    assert_eq!(greeter.sessions.user(USER), None);

    // Wrong guesses are limited.
    let (verdict, _) = talk(&greeter, &[&password("wrong password")]);
    assert_eq!(verdict, Some(Verdict::AuthErr));
    assert_ne!(fs::read(dir.record()).unwrap(), record);
}

#[test]
fn an_expired_offline_period_denies_a_greeter_login_and_keeps_the_record() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    dir.auth().record_online(dir.uid(), UNIX_EPOCH).unwrap();
    let greeter = fixture(&unreachable(idp), &dir, SOFT, AWAY);
    let (verdict, _) = talk(&greeter, &[&password(PW)]);
    assert_eq!(verdict, Some(Verdict::PermDenied));
    assert!(dir.auth().enrolled(dir.uid()).unwrap().password);
}

#[test]
fn a_known_disabled_account_gets_no_offline_greeter_login() {
    let (idp, dir) = (idp(), Dir::new());
    let mut f = fixture(&idp, &dir, SOFT, AWAY);
    let pw = password(PW);
    talk(&f, &[PICK_EIDP, &pw, &pw]);
    let (sessions, record) = (f.sessions.clone(), dir.record());
    let disabled = idp.disabled.clone();
    // New sign-ins cannot reach the provider; the session's refresh can, and
    // is refused while the greeter is asking.
    f.broker.config = fixture(&unreachable(idp), &dir, SOFT, AWAY).broker.config;
    let (verdict, _) = run(&f, &[&pw], |_| {
        disabled.store(true, Ordering::SeqCst);
        sessions.tick(SystemTime::now() + Duration::from_secs(2 * 3600));
    });
    assert_eq!(verdict, Some(Verdict::PermDenied));
    assert!(!record.exists());
}

#[test]
fn an_unreachable_provider_without_a_local_password_is_unavailable() {
    for extra in [SOFT, "allow = [\"anyone\"]\n"] {
        let (idp, dir) = (idp(), Dir::new());
        let greeter = fixture(&unreachable(idp), &dir, extra, AWAY);
        let got = talk(&greeter, &[]);
        assert_eq!(got, (Some(Verdict::AuthInfoUnavail), vec![]), "{extra}");
    }
}

/// The requests a greeter login makes before anything is shown.
const DISCOVERY: &str = "GET /.well-known/";
const REGISTRATION: &str = "POST /register ";
const DEVICE: &str = "POST /device ";

/// A greeter for an enrolled user. For registration, it has no `client_id`
/// and has to get one.
fn enrolled_greeter(idp: &Idp, dir: &Dir, step: &str) -> Fixture {
    enrol(idp, dir);
    let mut greeter = fixture(idp, dir, SOFT, AWAY);
    if step == REGISTRATION {
        greeter.broker.config.providers[0].client_id = None;
    }
    greeter
}

/// An answer, whatever it says and however it ends, is not an unreachable
/// provider.
#[test]
fn a_provider_that_answers_never_falls_back_to_the_cache() {
    for step in [DISCOVERY, REGISTRATION, DEVICE] {
        let (idp, dir) = (idp(), Dir::new());
        let greeter = enrolled_greeter(&idp, &dir, step);
        let errors = [400, 401, 403, 404, 429, 500, 503].map(Fault::Status);
        for fault in errors
            .into_iter()
            .chain([200, 401, 403, 503].map(Fault::Cut))
        {
            *idp.fault.lock().unwrap() = Some((step, fault));
            idp.requests.lock().unwrap().clear();
            let got = talk(&greeter, &[&password(PW)]);
            let want = (Some(Verdict::AuthInfoUnavail), vec![]);
            assert_eq!(got, want, "{step}{fault:?}");
            let requests = idp.requests.lock().unwrap();
            assert!(
                requests.last().unwrap().starts_with(step),
                "{step}{fault:?}"
            );
        }
        assert!(dir.record().exists());
    }
}

/// A loopback URL that refuses every connection with a complete 403, and
/// closes it without reading the request.
fn rude() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    thread::spawn(move || {
        for s in l.incoming() {
            let refusal = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n{}";
            let _ = s.unwrap().write_all(refusal);
        }
    });
    url
}

#[test]
fn a_refusal_of_an_unread_request_never_falls_back_to_the_cache() {
    for (step, endpoint) in [
        (DISCOVERY, None),
        (REGISTRATION, Some("registration_endpoint")),
        (DEVICE, Some("device_authorization_endpoint")),
    ] {
        let (idp, dir) = (idp(), Dir::new());
        let mut greeter = enrolled_greeter(&idp, &dir, step);
        match endpoint {
            Some(endpoint) => *idp.moved.lock().unwrap() = Some((endpoint, rude())),
            None => greeter.broker.config.providers[0].issuer = rude(),
        }
        // A race, so more than once.
        for _ in 0..20 {
            let got = talk(&greeter, &[&password(PW)]);
            let want = (Some(Verdict::AuthInfoUnavail), vec![]);
            assert_eq!(got, want, "{step}");
        }
    }
}

/// Discovery answers, then the next request finds no connection. Discovery
/// itself is covered by the tests above.
#[test]
fn an_endpoint_that_is_unreachable_after_discovery_uses_the_cache() {
    for (step, endpoint) in [
        (REGISTRATION, "registration_endpoint"),
        (DEVICE, "device_authorization_endpoint"),
    ] {
        let (idp, dir) = (idp(), Dir::new());
        let greeter = enrolled_greeter(&idp, &dir, step);
        *idp.moved.lock().unwrap() = Some((endpoint, nowhere()));
        let (verdict, prompts) = talk(&greeter, &[&password(PW)]);
        assert_eq!(verdict, Some(Verdict::Success), "{step}{prompts:?}");
        assert_eq!(prompts.len(), 1);
    }
}

/// The administrator's step for a forgotten password, in
/// docs/offline-policy.md: no sign-in replaces one.
#[test]
fn removing_the_record_lets_a_new_password_be_set() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    fs::remove_file(dir.record()).unwrap();
    enrol(&idp, &dir);
}

const RESET: &str = "allow = [\"anyone\"]\nhsm_type = \"soft\"\noffline_reset = true\n";

/// The stored record as text, which shows the limiters.
fn stored(path: PathBuf) -> String {
    format!(
        "{:?}",
        OfflineRecord::from_bytes(&fs::read(path).unwrap()).unwrap()
    )
}

const CLEAN: &str = "Limiter { failures: 0, lockouts: 0, not_before: None, locked: false }";

/// A forgotten password, with wrong guesses counted against it, is replaced at
/// the greeter, and the new one starts with a clean limiter. The record tells,
/// as the limiter's waits depend on the clock.
#[test]
fn offline_reset_replaces_a_forgotten_password_at_the_greeter() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let locked = fixture(&idp, &dir, RESET, LOCKED);
    for _ in 0..4 {
        talk(&locked, &[&password("forgotten")]);
    }
    assert!(stored(dir.record()).contains("password_limiter: Limiter { failures: 4,"));

    let greeter = fixture(&idp, &dir, RESET, AWAY);
    let new = password("another local pw");
    let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &new, &new]);
    assert_eq!(verdict, Some(Verdict::Success));
    assert_eq!(prompts.len(), 3, "{prompts:?}");
    assert!(prompts[1].contains("empty: keep"), "{}", prompts[1]);
    assert!(stored(dir.record()).contains(&format!("password_limiter: {CLEAN}")));
    assert_eq!(talk(&locked, &[&new]).0, Some(Verdict::Success));
    assert_eq!(talk(&locked, &[&password(PW)]).0, Some(Verdict::AuthErr));
}

#[test]
fn offline_reset_keeps_the_password_unless_a_new_one_is_typed_twice() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let greeter = fixture(&idp, &dir, RESET, AWAY);
    let locked = fixture(&idp, &dir, RESET, LOCKED);
    let (empty, short) = (password(""), password("short"));
    let (new, other) = (password("another local pw"), password("a third local pw"));
    for replies in [
        vec![PICK_EIDP, &empty],
        vec![PICK_EIDP, &new, &other],
        vec![PICK_EIDP, &short, &short, &short],
        vec![PICK_EIDP, "nonsense"],
    ] {
        let (verdict, prompts) = talk(&greeter, &replies);
        assert_eq!(verdict, Some(Verdict::Success));
        let kept = replies.last() == Some(&empty.as_str());
        let told = prompts
            .iter()
            .filter(|p| *p == "error: The local password was not changed.");
        assert_eq!(told.count(), usize::from(!kept), "{prompts:?}");
        assert_eq!(talk(&locked, &[&password(PW)]).0, Some(Verdict::Success));
    }
}

/// The person is told when the new password cannot be stored.
#[test]
fn offline_reset_says_when_the_new_password_cannot_be_stored() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let greeter = fixture(&idp, &dir, RESET, AWAY);
    let records = dir.0.join("offline");
    let mode = |mode| fs::set_permissions(&records, fs::Permissions::from_mode(mode)).unwrap();
    let new = password("another local pw");
    let (verdict, prompts) = run(&greeter, &[PICK_EIDP, &new, &new], |prompt| {
        // After the sign-in is recorded, before the new password is.
        if prompt == 2 {
            mode(0o500);
        }
    });
    mode(0o700);
    assert_eq!(verdict, Some(Verdict::Success));
    assert_eq!(
        prompts.last().unwrap(),
        "error: The local password was not changed."
    );
    let locked = fixture(&idp, &dir, RESET, LOCKED);
    assert_eq!(talk(&locked, &[&password(PW)]).0, Some(Verdict::Success));
}

/// Nothing is replaced from a lock screen, nor when logind cannot say that
/// this is not one.
#[test]
fn offline_reset_is_offered_only_when_logind_rules_out_a_lock_screen() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let mut f = fixture(&idp, &dir, RESET, LOCKED);
    let (verdict, prompts) = talk(&f, &[PICK_EIDP]);
    assert_eq!(verdict, Some(Verdict::AuthErr));
    assert_eq!(prompts.len(), 1);
    for unknown in [
        Box::new(Seat(None)) as Box<dyn Logind + Send + Sync>,
        Box::new(Seated(None)),
    ] {
        f.broker.logind = unknown;
        let (verdict, prompts) = talk(&f, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), 1, "{prompts:?}");
    }
    // Nor at another service, whatever logind says.
    f.broker.logind = Box::new(AWAY);
    f.service = "gdm-password";
    let (verdict, prompts) = talk(&f, &[PICK_EIDP]);
    assert_eq!(verdict, Some(Verdict::Success));
    assert_eq!(prompts.len(), 1, "{prompts:?}");
}

#[test]
fn damaged_state_authenticates_nobody() {
    for damaged in ["record", "logins"] {
        let (idp, dir) = (idp(), Dir::new());
        enrol(&idp, &dir);
        let path = match damaged {
            "record" => dir.record(),
            _ => dir.0.join("logins"),
        };
        fs::write(path, "damaged\n").unwrap();
        let locked = fixture(&idp, &dir, SOFT, LOCKED);
        let got = talk(&locked, &[&password(PW)]);
        assert_eq!(got, (Some(Verdict::AuthInfoUnavail), vec![]), "{damaged}");
    }
}

#[test]
fn only_a_graphical_session_that_is_not_closing_is_a_lock_screen() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    let mut f = fixture(&idp, &dir, SOFT, AWAY);
    for other in [
        // Logged out, with a process left behind.
        Some(["closing", "user", "wayland"]),
        Some(["active", "greeter", "wayland"]),
        Some(["active", "manager", "unspecified"]),
        // A console login: nothing there to unlock.
        Some(["active", "user", "tty"]),
        None,
    ] {
        f.broker.logind = Box::new(Seated(other));
        let (verdict, prompts) = talk(&f, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::Success), "{other:?}");
        assert!(prompts[0].contains("eidp"), "{other:?}");
    }
    for locked in [["online", "user", "x11"], ["active", "user", "wayland"]] {
        f.broker.logind = Box::new(Seated(Some(locked)));
        let (verdict, prompts) = talk(&f, &[&password(PW)]);
        assert_eq!(verdict, Some(Verdict::Success), "{locked:?}");
        assert!(!prompts[0].contains("eidp"), "{locked:?}");
    }
}

#[test]
fn a_short_password_is_asked_for_again() {
    let (idp, dir) = (idp(), Dir::new());
    let greeter = fixture(&idp, &dir, SOFT, AWAY);
    let (short, pw) = (password("seven77"), password(PW));
    let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &short, &pw, &pw]);
    assert_eq!(verdict, Some(Verdict::Success));
    assert!(prompts[1].contains("New password"), "{}", prompts[1]);
    assert!(prompts[2].contains("8+ characters"), "{}", prompts[2]);
    assert!(dir.auth().enrolled(dir.uid()).unwrap().password);
}

#[test]
fn short_passwords_alone_enrol_nothing() {
    let (idp, dir) = (idp(), Dir::new());
    let greeter = fixture(&idp, &dir, SOFT, AWAY);
    // Seven characters in more than eight bytes.
    let (one, wide) = (
        password("a"),
        password("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"),
    );
    let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &one, &wide, &one]);
    assert_eq!(verdict, Some(Verdict::Success));
    assert!(
        prompts.last().unwrap().starts_with("error: "),
        "{prompts:?}"
    );
    assert_eq!(prompts.len(), 5);
    assert!(!dir.auth().enrolled(dir.uid()).unwrap().password);
}

/// A second sign-in, whose enrolment is open while the first one's refresh
/// grant turns out to be dead.
fn refused_refresh_during_enrolment(idp: &Idp, dir: &Dir, replies: &[&str]) -> Fixture {
    let f = fixture(idp, dir, SOFT, AWAY);
    talk(&f, &[PICK_EIDP, &password("")]);
    let sessions = f.sessions.clone();
    let later = SystemTime::now() + Duration::from_secs(2 * 3600);
    run(&f, replies, |prompt| {
        if prompt == 2 {
            idp.disabled.store(true, Ordering::SeqCst);
            sessions.tick(later);
        }
    });
    f
}

#[test]
fn an_old_refresh_grant_does_not_discard_the_new_password() {
    let (idp, dir) = (idp(), Dir::new());
    let pw = password(PW);
    let f = refused_refresh_during_enrolment(&idp, &dir, &[PICK_EIDP, &pw, &pw]);
    assert!(dir.auth().enrolled(dir.uid()).unwrap().password);
    assert_eq!(f.sessions.user(USER).unwrap().status, IdpStatus::Active);
}

/// Without a new session, the refusal still stands.
#[test]
fn a_refused_refresh_counts_once_an_enrolment_is_given_up() {
    let (idp, dir) = (idp(), Dir::new());
    let pw = password(PW);
    let f = refused_refresh_during_enrolment(&idp, &dir, &[PICK_EIDP, &pw]);
    assert_eq!(f.sessions.user(USER).unwrap().status, IdpStatus::Disabled);
    assert!(!dir.record().exists());
}

#[test]
fn removing_a_user_removes_the_local_password() {
    for restarted in [false, true] {
        let (idp, dir) = (idp(), Dir::new());
        let mut f = fixture(&idp, &dir, SOFT, AWAY);
        let pw = password(PW);
        talk(&f, &[PICK_EIDP, &pw, &pw]);
        if restarted {
            f = fixture(&idp, &dir, SOFT, AWAY);
        }
        f.sessions
            .remove_user("Alice@Example.org", SystemTime::now());
        assert!(!dir.record().exists(), "restarted: {restarted}");
    }
}

/// No password set under one `hsm_type` comes back after a change to the other
/// and back: opening the cache discards the other's records.
#[test]
fn opening_the_cache_discards_the_records_of_the_other_hsm_type() {
    let (idp, dir) = (idp(), Dir::new());
    enrol(&idp, &dir);
    // Readable by others: discarded all the same.
    let other = dir.0.join("offline-tpm");
    DirBuilder::new().mode(0o755).create(&other).unwrap();
    fs::copy(dir.record(), other.join(format!("{}.offline", dir.uid()))).unwrap();

    Offline::open(&dir.0).unwrap();
    assert!(!other.exists());
    assert!(dir.record().exists());
}

/// Records that cannot be discarded could come back, so the cache stays shut.
#[test]
fn a_cache_that_cannot_discard_the_other_records_does_not_open() {
    let dir = Dir::new();
    fs::write(dir.0.join("offline-tpm"), "").unwrap();
    Offline::open(&dir.0).unwrap_err();
}

/// `hsm_type = "tpm"`, against swtpm:
/// `TUNA_AUTH_TPM_TCTI=swtpm:host=127.0.0.1,port=2321 cargo test -p tuna-idbroker
/// --features tpm --test unlock -- --ignored --test-threads=1`.
#[cfg(feature = "tpm")]
mod tpm {
    use super::*;

    const TPM: &str = "allow = [\"anyone\"]\nhsm_type = \"tpm\"\n";

    fn swtpm() -> String {
        let tcti = std::env::var("TUNA_AUTH_TPM_TCTI").expect("set TUNA_AUTH_TPM_TCTI");
        assert!(tcti.starts_with("swtpm:"), "only against swtpm");
        tcti
    }

    fn tpm_fixture(idp: &Idp, dir: &Dir, seat: Seat) -> Fixture {
        let offline = Offline::open_with(&dir.0, HsmType::Tpm, Some(&swtpm())).unwrap();
        fixture_with(idp, dir, TPM, seat, offline)
    }

    const PIN: &str = "246810";

    /// Sign in at the greeter, set the local password, sealed by the TPM, and
    /// skip the PIN.
    fn tpm_enrol(idp: &Idp, dir: &Dir) {
        let greeter = tpm_fixture(idp, dir, AWAY);
        let (pw, empty) = (password(PW), password(""));
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &pw, &pw, &empty]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), 4, "{prompts:?}");
    }

    fn tpm_enrolled(dir: &Dir) -> tuna_auth_offline::Enrolled {
        OfflineAuth::open(dir.0.join("offline-tpm"), HsmType::Tpm, Some(&swtpm()))
            .unwrap()
            .enrolled(dir.uid())
            .unwrap()
    }

    #[test]
    #[ignore = "requires swtpm"]
    fn a_pin_is_set_after_the_password_and_unlocks() {
        let (idp, dir) = (idp(), Dir::new());
        let greeter = tpm_fixture(&idp, &dir, AWAY);
        let (pw, pin) = (password(PW), password(PIN));
        let short = password("12345");
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &pw, &pw, &short, &pin, &pin]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), 6, "{prompts:?}");
        assert!(prompts[3].contains("6-7 digit PIN"), "{}", prompts[3]);
        assert!(prompts[4].contains("6-7 digits (empty"), "{}", prompts[4]);
        assert!(tpm_enrolled(&dir).pin);
        // Enrolled already: not asked again.
        assert_eq!(talk(&greeter, &[PICK_EIDP]).1.len(), 1);

        let locked = tpm_fixture(&idp, &dir, LOCKED);
        let sent = idp.requests.lock().unwrap().len();
        let (verdict, prompts) = talk(&locked, &[&pin]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert!(prompts[0].contains("PIN or password"), "{}", prompts[0]);
        let wrong = password("135790");
        assert_eq!(talk(&locked, &[&wrong]).0, Some(Verdict::AuthErr));
        assert_eq!(talk(&locked, &[&pw]).0, Some(Verdict::Success));
        assert_eq!(idp.requests.lock().unwrap().len(), sent);
    }

    /// The PIN can be skipped, or end in a mismatch or wrong shapes. The
    /// login succeeds, and the next online sign-in asks again. An unlock
    /// never does.
    #[test]
    #[ignore = "requires swtpm"]
    fn without_a_pin_the_login_succeeds_and_the_prompt_is_unchanged() {
        let (idp, dir) = (idp(), Dir::new());
        tpm_enrol(&idp, &dir);
        let greeter = tpm_fixture(&idp, &dir, AWAY);
        let (pin, other) = (password(PIN), password("135790"));
        let (empty, long) = (password(""), password("12345678"));
        for replies in [
            vec![PICK_EIDP, &empty],
            vec![PICK_EIDP, &pin, &other],
            vec![PICK_EIDP, &long, &long, &long],
        ] {
            let (verdict, prompts) = talk(&greeter, &replies);
            assert_eq!(verdict, Some(Verdict::Success));
            let skipped = replies.last() == Some(&empty.as_str());
            let told = prompts.iter().filter(|p| *p == "error: No PIN was set.");
            assert_eq!(told.count(), usize::from(!skipped), "{prompts:?}");
            assert!(!tpm_enrolled(&dir).pin);
        }
        let locked = tpm_fixture(&idp, &dir, LOCKED);
        let (verdict, prompts) = talk(&locked, &[&password(PW)]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), 1);
        assert!(!prompts[0].contains("PIN"), "{}", prompts[0]);
    }

    #[test]
    #[ignore = "requires swtpm"]
    fn offline_reset_replaces_the_password_and_the_pin() {
        let (idp, dir) = (idp(), Dir::new());
        let greeter = tpm_fixture(&idp, &dir, AWAY);
        let (pw, pin) = (password(PW), password(PIN));
        talk(&greeter, &[PICK_EIDP, &pw, &pw, &pin, &pin]);

        let offline = Offline::open_with(&dir.0, HsmType::Tpm, Some(&swtpm())).unwrap();
        let reset = format!("{TPM}offline_reset = true\n");
        let greeter = fixture_with(&idp, &dir, &reset, AWAY, offline);

        // Keep the password, and then the PIN: skipped, or typed unequally.
        let (empty, typo) = (password(""), password("135790"));
        let other = password("864200");
        for replies in [
            vec![PICK_EIDP, &empty, &empty],
            vec![PICK_EIDP, &empty, &typo, &other],
        ] {
            let (verdict, prompts) = talk(&greeter, &replies);
            assert_eq!(verdict, Some(Verdict::Success));
            let told = prompts
                .iter()
                .filter(|p| *p == "error: The PIN was not changed.");
            assert_eq!(told.count(), usize::from(replies.len() == 4), "{prompts:?}");
        }
        let locked = tpm_fixture(&idp, &dir, LOCKED);
        assert_eq!(talk(&locked, &[&pin]).0, Some(Verdict::Success));

        // Count four wrong PINs in the record, without spending the TPM's own
        // allowance: without a wait or a passkey, the PIN limiter is the last
        // nine bytes, flags and then the failures.
        let mut bytes = fs::read(tpm_record(&dir)).unwrap();
        let at = bytes.len() - 8;
        bytes[at..at + 4].copy_from_slice(&4u32.to_le_bytes());
        fs::write(tpm_record(&dir), bytes).unwrap();
        assert!(stored(tpm_record(&dir)).contains("pin_limiter: Limiter { failures: 4,"));

        let (new_pw, new_pin) = (password("another local pw"), password("975310"));
        let replies = [PICK_EIDP, &new_pw, &new_pw, &new_pin, &new_pin];
        let (verdict, prompts) = talk(&greeter, &replies);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), 5, "{prompts:?}");
        assert!(stored(tpm_record(&dir)).contains(&format!("pin_limiter: {CLEAN}")));

        let locked = tpm_fixture(&idp, &dir, LOCKED);
        assert_eq!(talk(&locked, &[&new_pin]).0, Some(Verdict::Success));
        assert_eq!(talk(&locked, &[&new_pw]).0, Some(Verdict::Success));
        assert_eq!(talk(&locked, &[&pin]).0, Some(Verdict::AuthErr));
        assert_eq!(talk(&locked, &[&pw]).0, Some(Verdict::AuthErr));
    }

    fn tpm_record(dir: &Dir) -> PathBuf {
        dir.0
            .join("offline-tpm")
            .join(format!("{}.offline", dir.uid()))
    }

    #[test]
    #[ignore = "requires swtpm"]
    fn enrols_and_unlocks_with_no_key_on_disk() {
        let (idp, dir) = (idp(), Dir::new());
        tpm_enrol(&idp, &dir);
        let mode = fs::metadata(dir.0.join("offline-tpm")).unwrap();
        assert_eq!(mode.permissions().mode() & 0o777, 0o700);
        assert!(tpm_record(&dir).exists());

        let locked = tpm_fixture(&idp, &dir, LOCKED);
        let sent = idp.requests.lock().unwrap().len();
        let (verdict, prompts) = talk(&locked, &[&password("not the pw")]);
        assert_eq!(verdict, Some(Verdict::AuthErr));
        assert!(!prompts[0].contains("eidp"), "{}", prompts[0]);
        assert_eq!(talk(&locked, &[&password(PW)]).0, Some(Verdict::Success));
        assert_eq!(idp.requests.lock().unwrap().len(), sent);

        assert!(!dir.0.join("offline-tpm/soft.key").exists());
        assert!(!dir.0.join("offline").exists());
    }

    /// Not a password that could never unseal: web login, and enrolment. Nor
    /// does the first password come back with the first `hsm_type`.
    #[test]
    #[ignore = "requires swtpm"]
    fn changing_hsm_type_and_back_leaves_nobody_enrolled() {
        let (idp, dir) = (idp(), Dir::new());
        enrol(&idp, &dir);
        let locked = tpm_fixture(&idp, &dir, LOCKED);
        let (verdict, prompts) = talk(&locked, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert!(prompts[0].contains("eidp"), "{}", prompts[0]);
        assert!(!dir.record().exists());

        tpm_enrol(&idp, &dir);
        let locked = fixture(&idp, &dir, SOFT, LOCKED);
        let (verdict, prompts) = talk(&locked, &[PICK_EIDP]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert!(prompts[0].contains("eidp"), "{}", prompts[0]);
        assert!(!tpm_record(&dir).exists());
    }

    /// A `tpm` that does not work costs nobody their `soft` password.
    #[test]
    fn an_unreachable_tpm_is_an_error_and_changes_no_records() {
        let (idp, dir) = (idp(), Dir::new());
        enrol(&idp, &dir);
        let error = Offline::open_with(&dir.0, HsmType::Tpm, Some("device:/nonexistent"));
        let error = error.unwrap_err().to_string();
        assert!(error.contains("no TPM is reachable"), "{error}");
        assert!(dir.record().exists());
        assert!(!dir.0.join("offline-tpm/soft.key").exists());
    }
}

/// Passkey enrolment and unlock against the real `tuna-idfido` server with a fake key, which
/// signs in software.
mod passkey {
    use std::os::unix::net::UnixListener;

    use ring::digest::{SHA256, digest};
    use tuna_auth_conversation::{
        PASSKEY_BLOCKED_MESSAGE, PASSKEY_FLOOR_MESSAGE, PASSKEY_MULTIPLE_KEYS_MESSAGE,
    };
    use tuna_auth_passkey::{Credential, PublicKey, RP_ID};
    use tuna_idfido::{Assertion, Backend, Failure, Key};

    use super::*;

    const PIN: &str = "1234";
    const ID: [u8; 32] = [0xc1; 32];
    const ON: &str = "allow = [\"anyone\"]\nhsm_type = \"soft\"\noffline_passkey = true\n";

    #[derive(Default)]
    struct State {
        /// `pinRetries` at the probe, and from then on.
        retries: (u8, u8),
        keys: usize,
        counter: u32,
        /// Sign with a key that is not the enrolled one.
        forge: bool,
        /// Sign over the challenge itself, not its SHA-256.
        unhashed: bool,
        /// Wait for a touch that never comes.
        no_touch: bool,
        /// The key has no client PIN.
        no_pin: bool,
        /// Make a credential without user verification.
        unverified: bool,
        asked_retries: AtomicUsize,
        connections: AtomicUsize,
        cancelled: AtomicBool,
        /// The user handle of every credential made.
        handles: Mutex<Vec<Vec<u8>>>,
        /// The challenge of every PIN tried.
        tried: Mutex<Vec<[u8; 32]>>,
    }

    struct FakeKey {
        state: State,
        pair: Ed25519KeyPair,
        other: Ed25519KeyPair,
    }

    fn pair() -> Ed25519KeyPair {
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap()
    }

    impl Key for FakeKey {
        fn connected(&self) -> Result<usize, Failure> {
            Ok(self.state.keys)
        }
        fn pin_set(&self) -> Result<bool, Failure> {
            Ok(!self.state.no_pin)
        }
        fn pin_retries(&self) -> Result<u8, Failure> {
            let (first, then) = self.state.retries;
            let asked = self.state.asked_retries.fetch_add(1, Ordering::SeqCst);
            Ok(if asked == 0 { first } else { then })
        }
        fn has_credential(&self, id: &[u8]) -> Result<bool, Failure> {
            Ok(id == ID)
        }
        fn make_credential(
            &self,
            pin: &Secret,
            user_handle: &[u8],
            challenge: &[u8; 32],
        ) -> Result<Vec<u8>, Failure> {
            self.state
                .handles
                .lock()
                .unwrap()
                .push(user_handle.to_vec());
            self.try_pin(pin, challenge)?;
            // UP, UV (unless not) and attested credential data.
            let mut data = self.auth_data(if self.state.unverified { 0x41 } else { 0x45 }, 5);
            data.extend_from_slice(&[0; 16]);
            data.extend_from_slice(&u16::try_from(ID.len()).unwrap().to_be_bytes());
            data.extend_from_slice(&ID);
            // COSE: kty OKP, alg EdDSA, crv Ed25519, x.
            data.extend_from_slice(&[0xa4, 1, 1, 3, 0x27, 0x20, 6, 0x21, 0x58, 32]);
            data.extend_from_slice(self.pair.public_key().as_ref());
            Ok(data)
        }
        fn get_assertion(
            &self,
            pin: &Secret,
            id: &[u8],
            challenge: &[u8; 32],
        ) -> Result<Assertion, Failure> {
            self.try_pin(pin, challenge)?;
            let data = self.auth_data(0x05, self.state.counter);
            let pair = if self.state.forge {
                &self.other
            } else {
                &self.pair
            };
            // The key gets SHA-256 of the challenge, as `ctap-hid-fido2` sends it.
            let hash = digest(&SHA256, challenge);
            let signed = if self.state.unhashed {
                &challenge[..]
            } else {
                hash.as_ref()
            };
            let signature = pair.sign(&[&data[..], signed].concat()).as_ref().to_vec();
            Ok(Assertion {
                credential_id: id.to_vec(),
                authenticator_data: data,
                signature,
            })
        }
        fn cancel(&self) {
            self.state.cancelled.store(true, Ordering::SeqCst);
        }
    }

    impl FakeKey {
        /// Take the PIN and wait for the touch.
        fn try_pin(&self, pin: &Secret, challenge: &[u8; 32]) -> Result<(), Failure> {
            self.state.tried.lock().unwrap().push(*challenge);
            if pin.expose() != PIN.as_bytes() {
                return Err(Failure::WrongPin);
            }
            if self.state.no_touch {
                for _ in 0..1000 {
                    if self.state.cancelled.load(Ordering::SeqCst) {
                        return Err(Failure::Cancelled);
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                return Err(Failure::TouchTimeout);
            }
            Ok(())
        }

        fn auth_data(&self, flags: u8, counter: u32) -> Vec<u8> {
            let mut data = digest(&SHA256, RP_ID.as_bytes()).as_ref().to_vec();
            data.push(flags);
            data.extend_from_slice(&counter.to_be_bytes());
            data
        }
    }

    struct Helper {
        key: Arc<FakeKey>,
        socket: PathBuf,
        _dir: Dir,
    }

    impl Helper {
        fn new(change: impl FnOnce(&mut State)) -> Self {
            let mut state = State {
                retries: (8, 8),
                keys: 1,
                counter: 6,
                ..State::default()
            };
            change(&mut state);
            let key = Arc::new(FakeKey {
                state,
                pair: pair(),
                other: pair(),
            });
            // A short path: a socket's is limited to 107 bytes.
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let dir = Dir(std::env::temp_dir().join(format!("pk-{}-{n}", std::process::id())));
            fs::create_dir(&dir.0).unwrap();
            let socket = dir.0.join("socket");
            let listener = UnixListener::bind(&socket).unwrap();
            let lock = dir.0.join("lock");
            let served = key.clone();
            thread::spawn(move || {
                let me = rustix::process::geteuid().as_raw();
                for stream in listener.incoming() {
                    served.state.connections.fetch_add(1, Ordering::SeqCst);
                    let backend = Backend {
                        key: &*served,
                        lock: &lock,
                    };
                    let _ = tuna_idfido::serve(stream.unwrap(), me, Some(backend));
                }
            });
            Helper {
                key,
                socket,
                _dir: dir,
            }
        }

        fn tried(&self) -> usize {
            self.key.state.tried.lock().unwrap().len()
        }

        /// A password, and this key's passkey with counter 5.
        fn enrol(&self, idp: &Idp, dir: &Dir) {
            enrol(idp, dir);
            let public = self.key.pair.public_key().as_ref().try_into().unwrap();
            let credential = Credential {
                id: ID.to_vec(),
                public_key: PublicKey::EdDsa(public),
                counter: 5,
            };
            dir.auth().enroll_passkey(dir.uid(), &credential).unwrap();
        }

        fn locked(&self, idp: &Idp, dir: &Dir, extra: &str) -> Fixture {
            self.seated(idp, dir, extra, LOCKED)
        }

        fn seated(&self, idp: &Idp, dir: &Dir, extra: &str, seat: Seat) -> Fixture {
            let mut f = fixture(idp, dir, extra, seat);
            f.broker.idfido_socket = self.socket.clone();
            f
        }
    }

    fn pin(pin: &str) -> String {
        json!({"authSelection": {"status": "Ok",
            "passkey": {"pin": pin, "kerberos": false, "cryptoChallenge": ""}}})
        .to_string()
    }

    /// One unlock with the key's `typed` PIN, against a helper set up by
    /// `change`.
    fn unlock(
        change: impl FnOnce(&mut State),
        typed: &str,
    ) -> (Option<Verdict>, Vec<String>, Helper) {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(change);
        helper.enrol(&idp, &dir);
        let locked = helper.locked(&idp, &dir, ON);
        let (verdict, prompts) = talk(&locked, &[&pin(typed)]);
        (verdict, prompts, helper)
    }

    #[test]
    fn a_passkey_unlocks_without_the_provider_and_the_challenge_is_fresh() {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(|_| {});
        helper.enrol(&idp, &dir);
        let asked = idp.requests.lock().unwrap().len();
        let locked = helper.locked(&idp, &dir, ON);
        let (verdict, prompts) = talk(&locked, &[&pin(PIN)]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert_eq!(prompts.len(), 1);
        assert!(prompts[0].contains("passkey"), "{}", prompts[0]);
        // The new counter was stored: the same one is refused.
        let (verdict, _) = talk(&locked, &[&pin(PIN)]);
        assert_eq!(verdict, Some(Verdict::AuthErr));
        let tried = helper.key.state.tried.lock().unwrap().clone();
        assert_eq!(tried.len(), 2);
        assert_ne!(tried[0], tried[1]);
        assert_eq!(idp.requests.lock().unwrap().len(), asked);
        let (verdict, _) = talk(&locked, &[&password(PW)]);
        assert_eq!(verdict, Some(Verdict::Success));
    }

    #[test]
    fn a_wrong_pin_counts_in_the_limiter() {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(|_| {});
        helper.enrol(&idp, &dir);
        let locked = helper.locked(&idp, &dir, ON);
        let mut tried = 0;
        for _ in 0..8 {
            let (verdict, _) = talk(&locked, &[&pin("9999")]);
            assert_ne!(verdict, Some(Verdict::Success));
            tried = helper.tried();
        }
        // The limiter stopped the guesses before they ran out.
        assert!((1..8).contains(&tried), "{tried}");
        let (verdict, _) = talk(&locked, &[&password(PW)]);
        assert_eq!(verdict, Some(Verdict::Success));
    }

    #[test]
    fn a_bad_assertion_or_a_counter_that_is_not_greater_is_refused() {
        let (verdict, _, helper) = unlock(|s| s.forge = true, PIN);
        assert_eq!((verdict, helper.tried()), (Some(Verdict::AuthErr), 1));
        let (verdict, _, helper) = unlock(|s| s.unhashed = true, PIN);
        assert_eq!((verdict, helper.tried()), (Some(Verdict::AuthErr), 1));
        let (verdict, _, helper) = unlock(|s| s.counter = 5, PIN);
        assert_eq!((verdict, helper.tried()), (Some(Verdict::AuthErr), 1));
    }

    #[test]
    fn a_probe_that_forbids_a_pin_asks_for_none() {
        for (retries, keys, text) in [
            (3, 1, PASSKEY_FLOOR_MESSAGE),
            (0, 1, PASSKEY_BLOCKED_MESSAGE),
            (8, 2, PASSKEY_MULTIPLE_KEYS_MESSAGE),
        ] {
            let change = |s: &mut State| {
                s.retries = (retries, retries);
                s.keys = keys;
            };
            let (verdict, prompts, helper) = unlock(change, PIN);
            assert_eq!(verdict, Some(Verdict::AuthErr));
            let asked: serde_json::Value = serde_json::from_str(&prompts[0]).unwrap();
            let offered = &asked["authSelection"]["mechanisms"]["passkey"];
            assert_eq!(offered["keyConnected"], false, "{asked}");
            assert_eq!(offered["initInstruction"], text);
            assert_eq!(helper.tried(), 0);
        }
    }

    #[test]
    fn a_floor_found_after_the_pin_was_typed_is_max_tries() {
        for (then, text) in [(3, PASSKEY_FLOOR_MESSAGE), (0, PASSKEY_BLOCKED_MESSAGE)] {
            let (verdict, prompts, helper) = unlock(|s| s.retries = (8, then), PIN);
            assert_eq!(verdict, Some(Verdict::MaxTries));
            assert_eq!(prompts[1], format!("error: {text}"));
            assert_eq!(helper.tried(), 0);
        }
    }

    #[test]
    fn without_a_helper_the_password_still_unlocks() {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(|_| {});
        helper.enrol(&idp, &dir);
        let mut locked = helper.locked(&idp, &dir, ON);
        locked.broker.idfido_socket = dir.0.join("no-helper");
        let (verdict, prompts) = talk(&locked, &[&password(PW)]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert!(!prompts[0].contains("passkey"), "{}", prompts[0]);
    }

    #[test]
    fn with_offline_passkey_off_the_key_is_not_probed() {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(|_| {});
        helper.enrol(&idp, &dir);
        let locked = helper.locked(&idp, &dir, SOFT);
        let (verdict, prompts) = talk(&locked, &[&password(PW)]);
        assert_eq!(verdict, Some(Verdict::Success));
        assert!(!prompts[0].contains("passkey"), "{}", prompts[0]);
        assert_eq!(helper.key.state.connections.load(Ordering::SeqCst), 0);
    }

    /// Answer the prompts with `replies`, and hang up once the key has a PIN.
    fn hang_up_at_the_touch(f: &Fixture, helper: &Helper, replies: &[&str]) {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        thread::scope(|s| {
            s.spawn(move || {
                let begin = Begin {
                    op: PamOp::Authenticate,
                    flags: 0,
                    caps: caps::GDM_CUSTOM_JSON,
                    service: "gdm-switchable-auth".into(),
                    user: USER.into(),
                    rhost: String::new(),
                    ruser: String::new(),
                    tty: String::new(),
                };
                let begin = ClientMsg::Begin(begin).encode().unwrap();
                proto::write_frame(&mut b, &begin).unwrap();
                for reply in replies {
                    proto::read_frame(&mut b).unwrap();
                    let reply = ClientMsg::Reply(Reply::Json(Secret::from(*reply)));
                    proto::write_frame(&mut b, &reply.encode().unwrap()).unwrap();
                }
                for _ in 0..500 {
                    if helper.tried() > 0 {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                drop(b);
            });
            assert!(f.broker.serve(&mut a).is_err());
        });
        assert_eq!(helper.tried(), 1);
        for _ in 0..500 {
            if helper.key.state.cancelled.load(Ordering::SeqCst) {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("the key was not cancelled");
    }

    #[test]
    fn a_shim_that_hangs_up_cancels_the_key() {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(|s| s.no_touch = true);
        helper.enrol(&idp, &dir);
        let locked = helper.locked(&idp, &dir, ON);
        hang_up_at_the_touch(&locked, &helper, &[&pin(PIN)]);
    }

    /// A first sign-in at the greeter that sets the password and answers the
    /// passkey prompt, if one comes, with `typed`.
    fn sign_in(change: impl FnOnce(&mut State), typed: &str) -> (Vec<String>, Idp, Dir, Helper) {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(change);
        let greeter = helper.seated(&idp, &dir, ON, AWAY);
        let (pw, typed) = (password(PW), pin(typed));
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &pw, &pw, &typed]);
        assert_eq!(verdict, Some(Verdict::Success), "{prompts:?}");
        assert!(greeter.sessions.user(USER).is_some());
        (prompts, idp, dir, helper)
    }

    fn enrolled(dir: &Dir) -> bool {
        dir.auth().enrolled(dir.uid()).unwrap().passkey
    }

    #[test]
    fn a_passkey_enrolled_at_sign_in_unlocks() {
        let (prompts, idp, dir, helper) = sign_in(|_| {}, PIN);
        assert_eq!(prompts.len(), 4, "{prompts:?}");
        let asked: serde_json::Value = serde_json::from_str(&prompts[3]).unwrap();
        let offered = &asked["authSelection"]["mechanisms"]["passkey"];
        assert_eq!(offered["keyConnected"], true, "{asked}");
        assert_eq!(offered["pinAttempts"], 8);
        let text = offered["pinPrompt"].as_str().unwrap();
        for part in ["PIN", "empty to skip", "touch", "Cancel ends the sign-in"] {
            assert!(text.contains(part), "{text}");
        }
        assert!(enrolled(&dir));
        let locked = helper.locked(&idp, &dir, ON);
        let (verdict, _) = talk(&locked, &[&pin(PIN)]);
        assert_eq!(verdict, Some(Verdict::Success));
        // A fresh challenge and user handle each time.
        let (_, _, _, other) = sign_in(|_| {}, PIN);
        let first = |h: &Helper| {
            let tried = h.key.state.tried.lock().unwrap()[0];
            (tried, h.key.state.handles.lock().unwrap()[0].clone())
        };
        assert_ne!(first(&helper).0, first(&other).0);
        assert_ne!(first(&helper).1, first(&other).1);
    }

    /// No passkey is enrolled, and the helper is not asked.
    #[test]
    fn enrolment_leaves_the_helper_alone_unless_everything_holds() {
        let (pw, empty, typed) = (password(PW), password(""), pin(PIN));
        // Option off.
        let (idp_, dir) = (idp(), Dir::new());
        let helper = Helper::new(|_| {});
        let greeter = helper.seated(&idp_, &dir, SOFT, AWAY);
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &pw, &pw, &typed]);
        assert_eq!((verdict, prompts.len()), (Some(Verdict::Success), 3));
        assert_eq!(helper.key.state.connections.load(Ordering::SeqCst), 0);
        // No password set.
        let (idp_, dir) = (idp(), Dir::new());
        let greeter = helper.seated(&idp_, &dir, ON, AWAY);
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &empty, &typed]);
        assert_eq!((verdict, prompts.len()), (Some(Verdict::Success), 2));
        assert_eq!(helper.key.state.connections.load(Ordering::SeqCst), 0);
        // Lock screen.
        let (idp_, dir) = (idp(), Dir::new());
        let locked = helper.locked(&idp_, &dir, ON);
        let (verdict, prompts) = talk(&locked, &[PICK_EIDP, &pw, &pw, &typed]);
        assert_eq!((verdict, prompts.len()), (Some(Verdict::Success), 1));
        assert_eq!(helper.key.state.connections.load(Ordering::SeqCst), 0);
        // Already enrolled.
        let (idp_, dir) = (idp(), Dir::new());
        helper.enrol(&idp_, &dir);
        let greeter = helper.seated(&idp_, &dir, ON, AWAY);
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &typed]);
        assert_eq!((verdict, prompts.len()), (Some(Verdict::Success), 1));
        assert_eq!(helper.key.state.connections.load(Ordering::SeqCst), 0);
    }

    /// A password that was already there is enough.
    #[test]
    fn a_passkey_is_enrolled_at_a_later_sign_in() {
        let (idp, dir) = (idp(), Dir::new());
        enrol(&idp, &dir);
        let helper = Helper::new(|_| {});
        let greeter = helper.seated(&idp, &dir, ON, AWAY);
        let (verdict, prompts) = talk(&greeter, &[PICK_EIDP, &pin(PIN)]);
        assert_eq!((verdict, prompts.len()), (Some(Verdict::Success), 2));
        assert!(enrolled(&dir));
    }

    #[test]
    fn a_key_that_the_probe_refuses_gets_a_message_and_no_prompt() {
        type Change = fn(&mut State);
        let cases: [(Change, &str); 4] = [
            (|s| s.retries = (3, 3), "too few PIN attempts"),
            (|s| s.retries = (0, 0), "blocked"),
            (|s| s.keys = 2, "more than one"),
            (|s| s.no_pin = true, "has no PIN"),
        ];
        for (change, text) in cases {
            let (prompts, _, dir, helper) = sign_in(change, PIN);
            assert_eq!(prompts.len(), 4, "{prompts:?}");
            assert!(prompts[3].starts_with("info: "), "{}", prompts[3]);
            assert!(prompts[3].contains(text), "{}", prompts[3]);
            assert_eq!(helper.tried(), 0);
            assert!(!enrolled(&dir));
        }
        // No key: nothing to say.
        let (prompts, _, dir, _) = sign_in(|s| s.keys = 0, PIN);
        assert_eq!(prompts.len(), 3, "{prompts:?}");
        assert!(!enrolled(&dir));
    }

    #[test]
    fn a_floor_found_at_enrolment_after_the_pin_was_typed_tries_nothing() {
        let (prompts, _, dir, helper) = sign_in(|s| s.retries = (8, 3), PIN);
        assert_eq!(prompts.len(), 5, "{prompts:?}");
        assert!(
            prompts[4].contains("too few PIN attempts"),
            "{}",
            prompts[4]
        );
        assert_eq!(helper.tried(), 0);
        assert!(!enrolled(&dir));
    }

    #[test]
    fn a_failed_enrolment_still_logs_in() {
        // Skipped: nothing is said, and the key is not asked.
        let (prompts, _, dir, helper) = sign_in(|_| {}, "");
        assert_eq!((prompts.len(), helper.tried()), (4, 0), "{prompts:?}");
        assert!(!enrolled(&dir));

        type Change = fn(&mut State);
        let cases: [(Change, &str); 2] = [(|_| {}, "9999"), (|s| s.unverified = true, PIN)];
        for (change, typed) in cases {
            let (prompts, _, dir, helper) = sign_in(change, typed);
            assert_eq!(prompts.len(), 5, "{prompts:?}");
            assert_eq!(prompts[4], "info: No passkey was set up.");
            // A wrong PIN is not asked for again.
            assert_eq!(helper.tried(), 1);
            assert!(!enrolled(&dir));
        }
    }

    #[test]
    fn a_shim_that_hangs_up_at_enrolment_cancels_the_key() {
        let (idp, dir) = (idp(), Dir::new());
        let helper = Helper::new(|s| s.no_touch = true);
        let greeter = helper.seated(&idp, &dir, ON, AWAY);
        let pw = password(PW);
        hang_up_at_the_touch(&greeter, &helper, &[PICK_EIDP, &pw, &pw, &pin(PIN)]);
        assert_eq!(greeter.sessions.user(USER), None);
        assert!(dir.auth().enrolled(dir.uid()).unwrap().password);
        assert!(!enrolled(&dir));
    }
}
