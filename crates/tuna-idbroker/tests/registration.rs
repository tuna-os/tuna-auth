//! Discovery and client registration against a loopback provider.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use tuna_idbroker::config::{Config, Provider};
use tuna_idbroker::discovery;
use tuna_idbroker::http::Client;
use tuna_idbroker::registration::{Error, OAuthClient, Registrar, Setup};

const SECRET: &str = "MARKER-SECRET-7ab2";
const OIDC: &str = "/.well-known/openid-configuration";
const MATRIX: &str = "/_matrix/client/v1/auth_metadata";

/// What the provider answers with; `{base}` in a body is its own URL.
struct Answers {
    metadata: (u16, String),
    registration: (u16, String),
    /// Run once, before the next registration is answered.
    on_post: Option<Box<dyn FnOnce() + Send>>,
}

struct Idp {
    base: String,
    answers: Arc<Mutex<Answers>>,
    requests: Arc<Mutex<Vec<String>>>,
}

fn document(issuer: &str) -> String {
    format!(
        r#"{{"issuer":"{issuer}","token_endpoint":"{{base}}/token",
        "device_authorization_endpoint":"{{base}}/device",
        "registration_endpoint":"{{base}}/register","extra":[1]}}"#
    )
}

fn registered(expires_at: u64) -> String {
    format!(
        r#"{{"client_id":"abc","client_secret":"{SECRET}","client_secret_expires_at":{expires_at}}}"#
    )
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
        let answers = Arc::new(Mutex::new(Answers {
            metadata: (200, document("{base}")),
            registration: (201, registered(0)),
            on_post: None,
        }));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (a, r, b) = (answers.clone(), requests.clone(), base.clone());
        thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                let (a, r, b) = (a.clone(), r.clone(), b.clone());
                thread::spawn(move || {
                    let request = read_request(&mut s);
                    let post = request.starts_with("POST ");
                    r.lock().unwrap().push(request);
                    if post {
                        // Long enough for a second caller to overlap.
                        thread::sleep(Duration::from_millis(100));
                        let hook = a.lock().unwrap().on_post.take();
                        if let Some(hook) = hook {
                            hook();
                        }
                    }
                    let (status, body) = {
                        let a = a.lock().unwrap();
                        let x = if post { &a.registration } else { &a.metadata };
                        (x.0, x.1.replace("{base}", &b))
                    };
                    let _ = write!(
                        s,
                        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        Idp {
            base,
            answers,
            requests,
        }
    }

    fn metadata(&self, status: u16, body: impl Into<String>) {
        self.answers.lock().unwrap().metadata = (status, body.into());
    }

    fn registration(&self, status: u16, body: impl Into<String>) {
        self.answers.lock().unwrap().registration = (status, body.into());
    }

    fn on_post(&self, hook: impl FnOnce() + Send + 'static) {
        self.answers.lock().unwrap().on_post = Some(Box::new(hook));
    }

    fn posts(&self) -> Vec<String> {
        let all = self.requests.lock().unwrap();
        all.iter()
            .filter(|r| r.starts_with("POST "))
            .cloned()
            .collect()
    }

    fn first_line(&self) -> String {
        let all = self.requests.lock().unwrap();
        all[0].lines().next().unwrap().to_owned()
    }
}

fn provider(kind: &str, issuer: &str, extra: &str) -> Provider {
    let toml = format!(
        "[[provider]]\nid = \"home\"\nkind = \"{kind}\"\nissuer = \"{issuer}\"\n\
         domains = [\"example.org\"]\nallow = [\"anyone\"]\n{extra}"
    );
    Config::from_sources([("t.toml", toml.as_str())])
        .unwrap()
        .providers
        .remove(0)
}

/// An empty directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let p = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("registration-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir(&p).unwrap();
        Dir(p)
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn record(&self) -> PathBuf {
        self.0.join("client-home.json")
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn registrar(dir: &Dir) -> Registrar {
    Registrar::new(Client::new(), dir.0.clone())
}

fn client_id(s: &Setup) -> &str {
    match &s.client {
        OAuthClient::Configured { client_id, .. } => client_id,
        OAuthClient::Registered(r) => &r.client_id,
    }
}

#[test]
fn registers_once_and_reuses_the_record() {
    let (idp, dir) = (Idp::new(), Dir::new("reuse"));
    let p = provider("oidc", &idp.base, "");
    let s = registrar(&dir).setup(&p).unwrap();
    assert_eq!(client_id(&s), "abc");
    assert_eq!(s.metadata.token_endpoint, format!("{}/token", idp.base));
    assert_eq!(s.metadata.revocation_endpoint, None);
    assert_eq!(idp.first_line(), format!("GET {OIDC} HTTP/1.1"));
    assert!(!format!("{s:?}").contains(SECRET));

    let posts = idp.posts();
    assert!(posts[0].starts_with("POST /register "), "{}", posts[0]);
    let body = posts[0].split_once("\r\n\r\n").unwrap().1;
    let body: serde_json::Value = serde_json::from_str(body).unwrap();
    let host = rustix::system::uname();
    let name = format!("Tuna login on {}", host.nodename().to_string_lossy());
    assert_eq!(body["client_name"], name);
    assert_eq!(body["client_uri"], "https://github.com/tuna-os/tuna-auth");

    assert_eq!(dir.files(), ["client-home.json"]);
    let mode = fs::metadata(dir.record()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);

    // A new registrar, as after a restart.
    let s = registrar(&dir).setup(&p).unwrap();
    assert_eq!(client_id(&s), "abc");
    assert_eq!(idp.posts().len(), 1);
}

#[test]
fn concurrent_logins_register_once() {
    let (idp, dir) = (Idp::new(), Dir::new("race"));
    let p = provider("oidc", &idp.base, "");
    let r = registrar(&dir);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| r.setup(&p).unwrap());
        }
    });
    assert_eq!(idp.posts().len(), 1);
}

#[test]
fn registers_again_for_an_expired_secret_another_issuer_or_a_bad_record() {
    let (idp, dir) = (Idp::new(), Dir::new("again"));
    let r = registrar(&dir);
    let p = provider("oidc", &idp.base, "");
    idp.registration(201, registered(1));
    r.setup(&p).unwrap();
    idp.registration(201, registered(0));
    r.setup(&p).unwrap();
    assert_eq!(idp.posts().len(), 2);

    let other = Idp::new();
    r.setup(&provider("oidc", &other.base, "")).unwrap();
    assert_eq!(other.posts().len(), 1);

    fs::write(dir.record(), b"\xffnot a record").unwrap();
    r.setup(&p).unwrap();
    assert_eq!(idp.posts().len(), 3);
    assert_eq!(dir.files(), ["client-home.json"]);
}

#[test]
fn a_static_client_id_registers_and_writes_nothing() {
    let (idp, dir) = (Idp::new(), Dir::new("static"));
    let extra = "client_id = \"mine\"\nclient_secret_credential = \"home-secret\"\n";
    let s = registrar(&dir)
        .setup(&provider("oidc", &idp.base, extra))
        .unwrap();
    assert_eq!(
        s.client,
        OAuthClient::Configured {
            client_id: "mine".into(),
            secret_credential: Some("home-secret".into()),
        }
    );
    assert!(idp.posts().is_empty());
    assert!(dir.files().is_empty());
}

#[test]
fn matrix_discovery_does_not_need_a_matching_issuer() {
    let (idp, dir) = (Idp::new(), Dir::new("matrix"));
    idp.metadata(200, document("https://auth.example.org/"));
    let s = registrar(&dir)
        .setup(&provider("matrix", &format!("{}/", idp.base), ""))
        .unwrap();
    assert_eq!(s.metadata.issuer, "https://auth.example.org/");
    assert_eq!(idp.first_line(), format!("GET {MATRIX} HTTP/1.1"));
}

#[test]
fn a_trailing_slash_is_not_doubled() {
    let (idp, dir) = (Idp::new(), Dir::new("slash"));
    idp.metadata(200, document("{base}/"));
    let p = provider("oidc", &format!("{}/", idp.base), "");
    registrar(&dir).setup(&p).unwrap();
    assert_eq!(idp.first_line(), format!("GET {OIDC} HTTP/1.1"));
}

#[test]
fn discovery_refusals() {
    use discovery::Error as D;
    let (idp, dir) = (Idp::new(), Dir::new("discovery"));
    let p = provider("oidc", &idp.base, "");
    let good = document("{base}");
    for (status, body, want) in [
        (404, good.clone(), D::Status(404)),
        (302, good.clone(), D::Status(302)),
        (200, SECRET.to_owned(), D::Malformed),
        (200, "{\"issuer\":\"{base}\"}".to_owned(), D::Malformed),
        (200, good.replace("[1]", "[1],\"jwks_uri\":7"), D::Malformed),
        (200, document("{base}/"), D::IssuerMismatch),
        (
            200,
            good.replace("{base}/token", "http://idp.example.org/token"),
            D::RefusedEndpoint,
        ),
        (
            200,
            good.replace("[1]", "[1],\"revocation_endpoint\":\"ftp://x/\""),
            D::RefusedEndpoint,
        ),
    ] {
        idp.metadata(status, body);
        let e = registrar(&dir).setup(&p).unwrap_err();
        assert_eq!(e, Error::Discovery(want));
        assert!(!format!("{e} {e:?}").contains(SECRET));
    }
    assert!(idp.posts().is_empty());
}

/// The client belongs to the authorization server, which a homeserver can
/// change while its own URL stays.
#[test]
fn matrix_registers_again_at_a_new_authorization_server() {
    let (idp, dir) = (Idp::new(), Dir::new("moved"));
    let p = provider("matrix", &idp.base, "");
    let r = registrar(&dir);
    idp.metadata(200, document("https://old.example.org/"));
    r.setup(&p).unwrap();
    registrar(&dir).setup(&p).unwrap();
    assert_eq!(idp.posts().len(), 1);

    let moved = document("https://new.example.org/").replace("/register", "/new/register");
    idp.metadata(200, moved);
    r.setup(&p).unwrap();
    registrar(&dir).setup(&p).unwrap();
    let posts = idp.posts();
    assert_eq!(posts.len(), 2);
    assert!(posts[1].starts_with("POST /new/register "), "{}", posts[1]);
}

/// The record is bound to the issuer, so there has to be one.
#[test]
fn an_empty_issuer_is_malformed() {
    let body = br#"{"issuer":"",
        "token_endpoint":"https://idp.example/token",
        "device_authorization_endpoint":"https://idp.example/device"}"#;
    assert_eq!(
        discovery::parse(
            tuna_idbroker::config::Kind::Matrix,
            "https://idp.example",
            body
        ),
        Err(discovery::Error::Malformed)
    );
}

/// Nothing is sent: the URL is refused before the endpoints are used.
#[test]
fn an_https_issuer_never_yields_an_http_endpoint() {
    let body = br#"{"issuer":"https://idp.example",
        "token_endpoint":"http://127.0.0.1:1/token",
        "device_authorization_endpoint":"https://idp.example/device"}"#;
    assert_eq!(
        discovery::parse(
            tuna_idbroker::config::Kind::Oidc,
            "https://idp.example",
            body
        ),
        Err(discovery::Error::RefusedEndpoint)
    );
}

#[test]
fn registration_failures() {
    let (idp, dir) = (Idp::new(), Dir::new("refused"));
    let p = provider("oidc", &idp.base, "");
    for (status, body, want) in [
        (
            400,
            format!("{{\"error\":\"{SECRET}\"}}"),
            Error::RegistrationRefused,
        ),
        (503, SECRET.to_owned(), Error::RegistrationStatus(503)),
        (201, SECRET.to_owned(), Error::BadRegistration),
    ] {
        idp.registration(status, body);
        let e = registrar(&dir).setup(&p).unwrap_err();
        assert_eq!(e, want);
        assert!(!format!("{e} {e:?}").contains(SECRET));
    }
    idp.metadata(
        200,
        document("{base}").replace("registration_endpoint", "x"),
    );
    let e = registrar(&dir).setup(&p).unwrap_err();
    assert_eq!(e, Error::NoRegistrationEndpoint);
    assert!(dir.files().is_empty());
}

#[test]
fn state_errors_are_returned() {
    let (idp, dir) = (Idp::new(), Dir::new("state"));
    let p = provider("oidc", &idp.base, "");
    // Unreadable as a file, which is not the same as missing.
    fs::create_dir(dir.record()).unwrap();
    let e = registrar(&dir).setup(&p).unwrap_err();
    assert!(matches!(e, Error::State(_)), "{e:?}");
    assert!(idp.posts().is_empty());

    // Nowhere to write to: no client is made that could not be kept.
    let gone = Registrar::new(Client::new(), dir.0.join("absent"));
    for _ in 0..2 {
        let e = gone.setup(&p).unwrap_err();
        assert!(matches!(e, Error::State(_)), "{e:?}");
    }
    assert!(idp.posts().is_empty());
}

/// As with a disk that fills up: the write fails after the provider answered.
#[test]
fn a_failed_write_is_retried_without_registering_again() {
    let (idp, dir) = (Idp::new(), Dir::new("unsaved"));
    let p = provider("oidc", &idp.base, "");
    let r = registrar(&dir);
    let record = dir.record();
    // Nothing can be renamed over a directory.
    idp.on_post(move || fs::create_dir(record).unwrap());
    let e = r.setup(&p).unwrap_err();
    assert!(matches!(e, Error::State(_)), "{e:?}");
    assert_eq!(dir.files(), ["client-home.json"]);

    fs::remove_dir(dir.record()).unwrap();
    assert_eq!(client_id(&r.setup(&p).unwrap()), "abc");
    assert_eq!(idp.posts().len(), 1);
    assert_eq!(client_id(&registrar(&dir).setup(&p).unwrap()), "abc");
    assert_eq!(idp.posts().len(), 1);
}
