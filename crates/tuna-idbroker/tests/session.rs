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
                } else if request.starts_with("POST /register ") {
                    (201, r#"{"client_id":"registered"}"#.to_owned())
                } else {
                    let revoke = if a.lock().unwrap().no_revocation_endpoint {
                        String::new()
                    } else {
                        format!(r#","revocation_endpoint":"{b}/revoke""#)
                    };
                    let document = format!(
                        r#"{{"issuer":"{b}","token_endpoint":"{b}/token",
                        "device_authorization_endpoint":"{b}/device",
                        "registration_endpoint":"{b}/register"{revoke}}}"#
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
        self.revoke_with(status, "");
    }

    fn revoke_with(&self, status: u16, body: impl Into<String>) {
        let mut a = self.answers.lock().unwrap();
        a.revoke.push_back((status, body.into()));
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
fn errors_do_not_extend_offline_max_days_and_a_refresh_recovers() {
    let (idp, dir) = (Idp::new(), Dir::new("errors"));
    let (s, locks) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    for _ in 0..3 {
        idp.token(401, error("invalid_client"));
    }
    s.tick(t(100));
    // The default limit is 30 days; the boundary itself is allowed.
    s.tick(t(30 * DAY));
    assert_eq!(locked(&locks), 0);
    s.tick(t(30 * DAY + 1));
    assert_eq!(s.connectivity("home"), State::Online);
    assert_eq!(locked(&locks), 1);

    // The errors stop.
    idp.answers.lock().unwrap().token.clear();
    s.tick(t(31 * DAY));
    assert_eq!(s.user(USER).unwrap().last_verified_online, t(31 * DAY));
    assert_eq!(locked(&locks), 1);
}

#[test]
fn a_long_lived_access_token_is_refreshed_before_offline_max_days() {
    let (idp, dir) = (Idp::new(), Dir::new("long"));
    let (s, locks) = sessions(&dir);
    let sign_in = SignIn {
        login: USER.into(),
        refresh_token: Zeroizing::new(RT1.into()),
        expires_at: Some(t(90 * DAY)),
    };
    s.record_sign_in(&public(&idp.base), sign_in, t(0));
    s.tick(t(30 * DAY - 61));
    assert!(idp.posts("/token").is_empty());
    s.tick(t(30 * DAY - 60));
    assert_eq!(idp.posts("/token").len(), 1);
    assert_eq!(locked(&locks), 0);
}

#[test]
fn a_clock_stepped_back_after_a_sign_in_or_refresh_is_verified_again() {
    let (idp, dir) = (Idp::new(), Dir::new("step"));
    let (s, locks) = sessions(&dir);
    let sign_in = SignIn {
        login: USER.into(),
        refresh_token: Zeroizing::new(RT1.into()),
        expires_at: Some(t(10_000)),
    };
    s.record_sign_in(&public(&idp.base), sign_in, t(3600));
    s.tick(t(3599));
    assert_eq!(idp.posts("/token").len(), 1);
    assert_eq!(s.user(USER).unwrap().last_verified_online, t(3599));

    // A refresh that succeeds ends the backoff of an earlier failure.
    idp.token(401, error("invalid_client"));
    s.tick(t(7200));
    s.tick(t(7300));
    assert_eq!(s.user(USER).unwrap().last_verified_online, t(7300));
    s.tick(t(7199));
    assert_eq!(s.user(USER).unwrap().last_verified_online, t(7199));
    assert_eq!(locked(&locks), 0);
}

#[test]
fn a_backoff_from_before_a_large_clock_step_back_is_ignored() {
    // An error reply backs off the user; "try again later", the provider.
    for (name, status, body) in [
        ("step-error", 401, error("invalid_client")),
        ("step-away", 503, String::new()),
    ] {
        let (idp, dir) = (Idp::new(), Dir::new(name));
        let (s, locks) = sessions(&dir);
        sign_in(&s, &public(&idp.base));
        idp.token(status, body);
        s.tick(t(10 * DAY));
        // The token is due again at `t(50)`.
        s.tick(t(50));
        assert_eq!(idp.posts("/token").len(), 2, "{name}");
        assert_eq!(s.user(USER).unwrap().last_verified_online, t(50));
        assert_eq!(locked(&locks), 0, "{name}");
    }
}

#[test]
fn a_clock_stepped_back_locks_when_the_provider_cannot_verify() {
    let (idp, dir) = (Idp::new(), Dir::new("step-locked"));
    let (s, locks) = sessions(&dir);
    sign_in(&s, &public(&idp.base));
    idp.token(401, error("invalid_client"));
    // Before the sign-in at `t(0)`.
    s.tick(UNIX_EPOCH);
    assert_eq!(idp.posts("/token").len(), 1);
    assert_eq!(locked(&locks), 1);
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
fn a_refused_revocation_that_can_be_fixed_is_retried() {
    let (idp, dir) = (Idp::new(), Dir::new("refused"));
    let (s, _) = sessions(&dir);
    let answers = [
        (401, error("invalid_client")),
        (400, error("invalid_client")),
        (400, error("unauthorized_client")),
        (400, String::new()),
        (403, String::new()),
        (408, String::new()),
        (302, String::new()),
        (429, String::new()),
    ];
    for (i, (status, body)) in answers.into_iter().enumerate() {
        let start = 10_000 * i as u64;
        sign_in(&s, &public(&idp.base));
        idp.revoke_with(status, body);
        s.remove_user(USER, t(start));
        assert_eq!(s.pending_revocations(), 1, "{status}");
        s.tick(t(start + 1000));
        assert_eq!(s.pending_revocations(), 0, "{status}");
        assert_eq!(idp.posts("/revoke").len(), 2 * (i + 1), "{status}");
    }
}

#[test]
fn a_revocation_that_cannot_succeed_is_dropped() {
    let (idp, dir) = (Idp::new(), Dir::new("hopeless"));
    let (s, _) = sessions(&dir);
    for code in ["unsupported_token_type", "invalid_request"] {
        sign_in(&s, &public(&idp.base));
        idp.revoke_with(400, error(code));
        s.remove_user(USER, t(1));
        assert_eq!(s.pending_revocations(), 0, "{code}");
    }
}

#[test]
fn revocation_uses_the_registered_client_and_registers_none() {
    let (idp, dir) = (Idp::new(), Dir::new("registered"));
    let (s, _) = sessions(&dir);
    let p = provider(&idp.base, "");
    sign_in(&s, &p);
    s.tick(t(100));
    s.remove_user(USER, t(101));
    let posts = idp.posts("/revoke");
    assert!(posts[0].ends_with("&client_id=registered"), "{}", posts[0]);

    // The record is gone: a new client could not revoke the old one's token.
    fs::remove_file(dir.0.join("client-home.json")).unwrap();
    sign_in(&s, &p);
    s.remove_user(USER, t(102));
    assert_eq!(idp.posts("/register").len(), 1);
    assert_eq!(idp.posts("/revoke").len(), 1);
    assert_eq!(s.pending_revocations(), 0);
}

/// Runs `meanwhile` while the refresh of the first sign-in, which rotates the
/// token to `RT2`, is in flight. Gives what was sent to be revoked.
fn during_a_refresh(
    name: &str,
    meanwhile: impl FnOnce(&Arc<Sessions>, &Provider) + Send + 'static,
) -> (Arc<Sessions>, Locks, String) {
    let (idp, dir) = (Idp::new(), Dir::new(name));
    let (s, locks) = sessions(&dir);
    let s = Arc::new(s);
    let p = public(&idp.base);
    sign_in(&s, &p);
    idp.token(200, tokens(Some(RT2)));
    let other = s.clone();
    // The session lock is free while the request is in flight.
    idp.answers.lock().unwrap().on_token = Some(Box::new(move || meanwhile(&other, &p)));
    s.tick(t(100));
    s.tick(t(200));
    let revoked = idp.posts("/revoke").join("\n");
    (s, locks, revoked)
}

/// Removes the user on another thread, and returns once they are gone. The
/// removal's own revocation waits for the server, which answers one request at
/// a time, so the thread is not joined.
fn remove_meanwhile(s: &Arc<Sessions>) {
    let other = s.clone();
    thread::spawn(move || other.remove_user(USER, t(100)));
    while s.user(USER).is_some() {
        thread::yield_now();
    }
}

fn sign_in_again(s: &Sessions, p: &Provider) {
    let again = SignIn {
        login: USER.into(),
        refresh_token: Zeroizing::new("MARKER-RT-three".into()),
        expires_at: Some(t(10_000)),
    };
    s.record_sign_in(p, again, t(100));
}

#[test]
fn a_late_refresh_reply_does_not_bring_back_a_removed_user() {
    let (s, locks, revoked) = during_a_refresh("late", |s, _| remove_meanwhile(s));
    assert!(s.user(USER).is_none());
    assert_eq!(locked(&locks), 0);
    // The token that the reply rotated in is revoked too.
    assert!(revoked.contains(&format!("token={RT2}&")), "{revoked}");
}

#[test]
fn a_late_reply_after_removal_and_a_new_sign_in_is_revoked() {
    let (s, _, revoked) = during_a_refresh("again", |s, p| {
        remove_meanwhile(s);
        sign_in_again(s, p);
    });
    assert_eq!(s.user(USER).unwrap().expires_at, t(10_000));
    assert!(revoked.contains(&format!("token={RT2}&")), "{revoked}");
    assert!(!revoked.contains("RT-three"), "{revoked}");
}

#[test]
fn a_late_reply_for_a_replaced_and_then_removed_sign_in_is_revoked() {
    let (s, _, revoked) = during_a_refresh("replaced-removed", |s, p| {
        sign_in_again(s, p);
        remove_meanwhile(s);
    });
    assert!(s.user(USER).is_none());
    assert!(revoked.contains(&format!("token={RT2}&")), "{revoked}");
}

#[test]
fn a_new_sign_in_alone_revokes_nothing() {
    let (s, _, revoked) = during_a_refresh("replaced", |s, p| sign_in_again(s, p));
    assert_eq!(s.user(USER).unwrap().expires_at, t(10_000));
    assert!(revoked.is_empty(), "{revoked}");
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
