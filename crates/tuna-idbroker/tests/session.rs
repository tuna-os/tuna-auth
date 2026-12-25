//! Token refresh and revocation against a loopback provider. Time is passed
//! in, so nothing sleeps.
#![allow(clippy::unwrap_used)]

use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tuna_auth_session::{IdpStatus, State};
use tuna_idbroker::config::{Config, Provider};
use tuna_idbroker::http::Client;
use tuna_idbroker::registration::Registrar;
use tuna_idbroker::session::{ScreenLock, Sessions, SignIn};
use zeroize::Zeroizing;

const RT1: &str = "MARKER-RT-one";
const RT2: &str = "MARKER-RT-two";
const AT: &str = "MARKER-AT";
const USER: &str = "alice@example.org";

type Hook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct Answers {
    no_revocation_endpoint: bool,
    token: VecDeque<(u16, String)>,
    revoke: VecDeque<(u16, String)>,
    /// Run once, before the next token request is answered.
    on_token: Option<Hook>,
}

struct Idp {
    base: String,
    answers: Arc<Mutex<Answers>>,
    requests: Arc<Mutex<Vec<String>>>,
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

impl Idp {
    fn new() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let answers = Arc::new(Mutex::new(Answers::default()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (a, r, b) = (answers.clone(), requests.clone(), base.clone());
        thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let request = read_request(&mut s);
                r.lock().unwrap().push(request.clone());
                let (status, body) = if request.starts_with("POST /token ") {
                    let hook = a.lock().unwrap().on_token.take();
                    if let Some(hook) = hook {
                        hook();
                    }
                    let next = a.lock().unwrap().token.pop_front();
                    next.unwrap_or((200, tokens(None)))
                } else if request.starts_with("POST /revoke ") {
                    let next = a.lock().unwrap().revoke.pop_front();
                    next.unwrap_or((200, String::new()))
                } else {
                    let revoke = if a.lock().unwrap().no_revocation_endpoint {
                        String::new()
                    } else {
                        format!(r#","revocation_endpoint":"{b}/revoke""#)
                    };
                    let document = format!(
                        r#"{{"issuer":"{b}","token_endpoint":"{b}/token",
                        "device_authorization_endpoint":"{b}/device"{revoke}}}"#
                    );
                    (200, document)
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Idp {
            base,
            answers,
            requests,
        }
    }

    fn token(&self, status: u16, body: impl Into<String>) {
        let mut a = self.answers.lock().unwrap();
        a.token.push_back((status, body.into()));
    }

    fn revoke(&self, status: u16) {
        let mut a = self.answers.lock().unwrap();
        a.revoke.push_back((status, String::new()));
    }

    fn posts(&self, path: &str) -> Vec<String> {
        let start = format!("POST {path} ");
        let all = self.requests.lock().unwrap();
        all.iter()
            .filter(|r| r.starts_with(&start))
            .cloned()
            .collect()
    }
}

fn tokens(rotated: Option<&str>) -> String {
    let rotated = rotated.map_or(String::new(), |t| format!(r#","refresh_token":"{t}""#));
    format!(r#"{{"access_token":"{AT}","expires_in":3600{rotated}}}"#)
}

fn error(code: &str) -> String {
    format!(r#"{{"error":"{code}"}}"#)
}

#[derive(Clone, Default)]
struct Locks(Arc<Mutex<Vec<String>>>);

impl ScreenLock for Locks {
    fn lock_session(&self, login: &str) {
        self.0.lock().unwrap().push(login.to_owned());
    }
}

/// An empty directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("session-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        Dir(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn provider(issuer: &str, extra: &str) -> Provider {
    let toml = format!(
        "[[provider]]\nid = \"home\"\nkind = \"oidc\"\nissuer = \"{issuer}\"\n\
         domains = [\"example.org\"]\nallow = [\"anyone\"]\n{extra}"
    );
    Config::from_sources([("t.toml", toml.as_str())])
        .unwrap()
        .providers
        .remove(0)
}

fn public(issuer: &str) -> Provider {
    provider(issuer, "client_id = \"mine\"\n")
}

fn t(s: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_000_000 + s)
}

const DAY: u64 = 24 * 60 * 60;

fn sessions(dir: &Dir) -> (Sessions, Locks) {
    let locks = Locks::default();
    let registrar = Registrar::new(Client::new(), dir.0.clone());
    let s = Sessions::new(Client::new(), registrar)
        .with_credentials_dir(Some(dir.0.clone()))
        .with_screen_lock(Box::new(locks.clone()));
    (s, locks)
}

/// Signs in at `t(0)` with an access token that expires at `t(100)`.
fn sign_in(s: &Sessions, p: &Provider) {
    s.record_sign_in(
        p,
        SignIn {
            login: USER.into(),
            refresh_token: Zeroizing::new(RT1.into()),
            expires_at: Some(t(100)),
        },
        t(0),
    );
}

fn locked(l: &Locks) -> usize {
    l.0.lock().unwrap().len()
}

#[test]
fn refreshes_when_due_and_keeps_or_rotates_the_token() {
    let (idp, dir) = (Idp::new(), Dir::new("rotate"));
    let (s, locks) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    // Not due yet.
    s.tick(t(1));
    assert!(idp.posts("/token").is_empty());

    s.tick(t(100));
    let user = s.user(USER).unwrap();
    assert_eq!(user.expires_at, t(3700));
    assert_eq!(user.last_verified_online, t(100));
    assert_eq!(user.status, IdpStatus::Active);

    // No new refresh token came back: the old one is used again.
    idp.token(200, tokens(Some(RT2)));
    s.tick(t(3700));
    s.tick(t(7300));
    let posts = idp.posts("/token");
    assert_eq!(posts.len(), 3);
    for (post, token) in posts.iter().zip([RT1, RT1, RT2]) {
        let body = format!("grant_type=refresh_token&refresh_token={token}&client_id=mine");
        assert!(post.ends_with(&body), "{post}");
    }
    assert_eq!(locked(&locks), 0);
}

#[test]
fn invalid_grant_locks_without_revoking() {
    let (idp, dir) = (Idp::new(), Dir::new("grant"));
    let (s, locks) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    idp.token(400, error("invalid_grant"));
    s.tick(t(100));
    assert_eq!(s.user(USER).unwrap().status, IdpStatus::Disabled);
    assert_eq!(*locks.0.lock().unwrap(), [USER]);
    s.tick(t(200));
    assert_eq!(locked(&locks), 2);
    assert_eq!(idp.posts("/token").len(), 1);
    assert!(idp.posts("/revoke").is_empty());

    // Only a new sign-in makes the user active again.
    sign_in(&s, &public(&idp.base));
    assert_eq!(s.user(USER).unwrap().status, IdpStatus::Active);
}

#[test]
fn an_unreachable_provider_backs_off_and_then_expires() {
    let dir = Dir::new("away");
    let (s, locks) = sessions(&dir);
    // Nothing listens here once the listener is gone.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    sign_in(&s, &public(&format!("http://127.0.0.1:{port}")));
    s.tick(t(100));
    assert_eq!(s.connectivity("home"), State::Offline { until: t(115) });
    s.tick(t(110));
    assert_eq!(s.connectivity("home"), State::Offline { until: t(115) });
    s.tick(t(115));
    assert_eq!(s.connectivity("home"), State::Offline { until: t(145) });
    assert_eq!(locked(&locks), 0);

    s.tick(t(30 * DAY));
    assert_eq!(locked(&locks), 0);
    s.tick(t(30 * DAY + 1));
    assert_eq!(locked(&locks), 1);
    assert_eq!(s.user(USER).unwrap().status, IdpStatus::Active);
}

#[test]
fn retry_later_goes_offline() {
    let (idp, dir) = (Idp::new(), Dir::new("later"));
    let (s, _) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    idp.token(503, "");
    s.tick(t(100));
    assert_eq!(s.connectivity("home"), State::Offline { until: t(115) });
    s.tick(t(115));
    assert_eq!(s.connectivity("home"), State::Online);
    assert_eq!(s.user(USER).unwrap().last_verified_online, t(115));
}

#[test]
fn other_errors_leave_the_user_unchanged() {
    let (idp, dir) = (Idp::new(), Dir::new("client"));
    let (s, locks) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    let before = s.user(USER).unwrap();
    idp.token(401, error("invalid_client"));
    idp.token(400, error("invalid_scope"));
    idp.token(200, "not json");
    for now in [100, 1000, 3000] {
        s.tick(t(now));
        assert_eq!(s.user(USER).unwrap(), before);
        assert_eq!(s.connectivity("home"), State::Online);
    }
    assert_eq!(idp.posts("/token").len(), 3);
    assert_eq!(locked(&locks), 0);
}

#[test]
fn an_error_is_not_retried_at_once() {
    let (idp, dir) = (Idp::new(), Dir::new("pace"));
    let (s, _) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    idp.token(401, error("invalid_client"));
    s.tick(t(100));
    s.tick(t(101));
    assert_eq!(idp.posts("/token").len(), 1);
}

#[test]
fn a_configured_secret_is_read_from_the_credentials_directory() {
    let (idp, dir) = (Idp::new(), Dir::new("secret"));
    let (s, _) = sessions(&dir);
    let p = provider(
        &idp.base,
        "client_id = \"id\"\nclient_secret_credential = \"home-secret\"\n",
    );
    sign_in(&s, &p);
    // Unreadable: nothing is sent, and the state is not left checking.
    s.tick(t(100));
    assert!(idp.posts("/token").is_empty());
    assert_eq!(s.connectivity("home"), State::Offline { until: t(115) });

    fs::write(dir.0.join("home-secret"), "se:cret\n").unwrap();
    s.tick(t(115));
    let posts = idp.posts("/token");
    // base64("id:se%3Acret")
    assert!(posts[0].contains("Basic aWQ6c2UlM0FjcmV0"), "{}", posts[0]);
    assert!(!posts[0].contains("client_id="));
}

#[test]
fn removing_a_user_revokes_the_refresh_token() {
    let (idp, dir) = (Idp::new(), Dir::new("revoke"));
    let (s, _) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    s.remove_user(USER, t(1));
    assert!(s.user(USER).is_none());
    let posts = idp.posts("/revoke");
    let body = format!("token={RT1}&token_type_hint=refresh_token&client_id=mine");
    assert!(posts[0].ends_with(&body), "{}", posts[0]);
    assert_eq!(s.pending_revocations(), 0);
}

#[test]
fn a_failed_revocation_is_retried_with_backoff() {
    let (idp, dir) = (Idp::new(), Dir::new("retry"));
    let (s, _) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    idp.revoke(503);
    idp.revoke(503);
    s.remove_user(USER, t(1));
    assert!(s.user(USER).is_none());
    assert_eq!(s.pending_revocations(), 1);
    s.tick(t(15));
    assert_eq!(idp.posts("/revoke").len(), 1);
    s.tick(t(16));
    assert_eq!(idp.posts("/revoke").len(), 2);
    s.tick(t(45));
    assert_eq!(idp.posts("/revoke").len(), 2);
    s.tick(t(46));
    assert_eq!(idp.posts("/revoke").len(), 3);
    assert_eq!(s.pending_revocations(), 0);
}

#[test]
fn without_a_revocation_endpoint_the_token_is_forgotten() {
    let (idp, dir) = (Idp::new(), Dir::new("forget"));
    idp.answers.lock().unwrap().no_revocation_endpoint = true;
    let (s, _) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    s.remove_user(USER, t(1));
    assert!(idp.posts("/revoke").is_empty());
    assert_eq!(s.pending_revocations(), 0);
}

#[test]
fn a_late_refresh_reply_does_not_bring_back_a_removed_user() {
    let (idp, dir) = (Idp::new(), Dir::new("late"));
    let (s, locks) = sessions(&dir);
    let s = Arc::new(s);
    sign_in(&s, &public(&idp.base));
    idp.token(200, tokens(Some(RT2)));
    let other = s.clone();
    // The session lock is free while the request is in flight.
    idp.answers.lock().unwrap().on_token = Some(Box::new(move || {
        // The removal's own revocation waits for this server, which answers
        // one request at a time: remove on another thread and do not join it.
        thread::spawn(move || other.remove_user(USER, t(100)));
        thread::sleep(Duration::from_millis(200));
    }));
    s.tick(t(100));
    assert!(s.user(USER).is_none());
    s.tick(t(200));
    assert!(s.user(USER).is_none());
    assert_eq!(locked(&locks), 0);
    // The token that the reply rotated in is revoked too.
    let revoked = idp.posts("/revoke").join("\n");
    assert!(revoked.contains(&format!("token={RT2}&")), "{revoked}");
}

#[test]
fn debug_shows_no_token() {
    let (idp, dir) = (Idp::new(), Dir::new("debug"));
    let (s, _) = sessions(&dir);
    let sign = SignIn {
        login: USER.into(),
        refresh_token: Zeroizing::new(RT1.into()),
        expires_at: None,
    };
    let mut text = format!("{sign:?}");
    s.record_sign_in(&public(&idp.base), sign, t(0));
    idp.revoke(503);
    text += &format!("{s:?} {:?}", s.user(USER));
    s.remove_user(USER, t(1));
    text += &format!("{s:?}");
    assert!(!text.contains("MARKER"), "{text}");
}
