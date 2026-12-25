//! Online OIDC sign-in: a mock provider on loopback and `Broker::serve` over a
//! socket pair, with the shim's side played by the test.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use serde_json::{Value, json};
use tuna_auth_idtoken::{Alg, split, validate_header};
use tuna_auth_proto::{
    self as proto, Begin, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Secret, Verdict, caps,
};
use tuna_idbroker::config::Config;
use tuna_idbroker::http::Client;
use tuna_idbroker::jwks;
use tuna_idbroker::oidc::Oidc;
use tuna_idbroker::pam::Broker;
use tuna_idbroker::registration::Registrar;
use tuna_idbroker::session::Sessions;

const USER: &str = "alice@example.org";
const PICK_EIDP: &str = r#"{"authSelection":{"status":"Ok","eidp":{}}}"#;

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

enum Key {
    Ed(Ed25519KeyPair),
    Ec(EcdsaKeyPair),
}

impl Key {
    fn ed() -> Self {
        let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Key::Ed(Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap())
    }

    fn ec() -> Self {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let der = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Key::Ec(EcdsaKeyPair::from_pkcs8(alg, der.as_ref(), &rng).unwrap())
    }

    fn jwk(&self) -> Value {
        match self {
            Key::Ed(k) => json!({"kty":"OKP","crv":"Ed25519","kid":"k1",
                "x": b64(k.public_key().as_ref())}),
            Key::Ec(k) => {
                let point = k.public_key().as_ref();
                json!({"kty":"EC","crv":"P-256","kid":"k1","use":"sig",
                    "x": b64(&point[1..33]), "y": b64(&point[33..])})
            }
        }
    }

    fn sign(&self, claims: &Value) -> String {
        let alg = match self {
            Key::Ed(_) => "EdDSA",
            Key::Ec(_) => "ES256",
        };
        let header = json!({"alg": alg, "kid": "k1"}).to_string();
        let input = format!(
            "{}.{}",
            b64(header.as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let signature = match self {
            Key::Ed(k) => k.sign(input.as_bytes()).as_ref().to_vec(),
            Key::Ec(k) => k
                .sign(&SystemRandom::new(), input.as_bytes())
                .unwrap()
                .as_ref()
                .to_vec(),
        };
        format!("{input}.{}", b64(&signature))
    }
}

/// What the provider does in one test.
struct Script {
    /// The key it publishes.
    published: Key,
    /// The key it signs with, if not the published one.
    signer: Option<Key>,
    /// Send the ID token with `alg: none`.
    unsigned: bool,
    /// Merged over the good claims.
    claims: Value,
    /// Answered before the tokens.
    token_error: Option<&'static str>,
    no_jwks_uri: bool,
    /// The device code's lifetime.
    expires_in: u32,
    /// Answered once before the tokens: an HTTP status, or 0 to close the
    /// connection without an answer.
    stumble: Option<u16>,
    /// Never approved.
    always_pending: bool,
    /// The status of the device authorization and of the keys.
    device_status: u16,
    jwks_status: u16,
    /// The status that the tokens come with.
    token_status: u16,
    no_id_token: bool,
    /// Only the first sign-in gets a refresh token.
    refresh_once: bool,
    /// The shim's socket, closed when the keys are asked for.
    hang_up_at_jwks: Arc<Mutex<Option<UnixStream>>>,
}

impl Default for Script {
    fn default() -> Self {
        Script {
            published: Key::ed(),
            signer: None,
            unsigned: false,
            claims: json!({}),
            token_error: None,
            no_jwks_uri: false,
            expires_in: 300,
            stumble: None,
            always_pending: false,
            device_status: 200,
            jwks_status: 200,
            token_status: 200,
            no_id_token: false,
            refresh_once: false,
            hang_up_at_jwks: Arc::default(),
        }
    }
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn id_token(script: &Script, issuer: &str) -> String {
    let mut claims = json!({"iss": issuer, "sub": "u1", "aud": "mine",
        "iat": now(), "exp": now() + 600, "email": USER, "email_verified": true});
    for (k, v) in script.claims.as_object().unwrap() {
        claims[k] = v.clone();
    }
    if script.unsigned {
        let header = b64(br#"{"alg":"none"}"#);
        return format!("{header}.{}.AA", b64(claims.to_string().as_bytes()));
    }
    script
        .signer
        .as_ref()
        .unwrap_or(&script.published)
        .sign(&claims)
}

fn provider(script: Script) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (b, seen) = (base.clone(), requests.clone());
    thread::spawn(move || {
        let mut pending = script.token_error;
        let mut stumble = script.stumble;
        let mut issued = 0;
        for s in listener.incoming() {
            let mut s = s.unwrap();
            let request = read_request(&mut s);
            seen.lock().unwrap().push(request.clone());
            let (status, body) = if request.starts_with("POST /device ") {
                let body = json!({"device_code": "dc", "user_code": "WXYZ-1234",
                    "verification_uri": "https://idp.example/device",
                    "expires_in": script.expires_in, "interval": 1});
                (script.device_status, body)
            } else if request.starts_with("POST /token ") {
                if let Some(status) = stumble.take() {
                    if status == 0 {
                        continue;
                    }
                    (status, json!({}))
                } else if script.always_pending {
                    (400, json!({"error": "authorization_pending"}))
                } else if let Some(e) = pending.take() {
                    (400, json!({"error": e}))
                } else {
                    let mut body = json!({"access_token": "at", "refresh_token": "rt",
                        "expires_in": 3600, "id_token": id_token(&script, &b)});
                    let fields = body.as_object_mut().unwrap();
                    if script.no_id_token {
                        fields.remove("id_token");
                    }
                    if script.refresh_once && issued > 0 {
                        fields.remove("refresh_token");
                    }
                    issued += 1;
                    (script.token_status, body)
                }
            } else if request.starts_with("GET /jwks ") {
                if let Some(shim) = script.hang_up_at_jwks.lock().unwrap().take() {
                    shim.shutdown(Shutdown::Both).unwrap();
                }
                (
                    script.jwks_status,
                    json!({"keys": [script.published.jwk()]}),
                )
            } else {
                let mut body = json!({"issuer": b, "token_endpoint": format!("{b}/token"),
                    "device_authorization_endpoint": format!("{b}/device"),
                    "jwks_uri": format!("{b}/jwks")});
                if script.no_jwks_uri {
                    body.as_object_mut().unwrap().remove("jwks_uri");
                }
                (200, body)
            };
            let body = body.to_string();
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (base, requests)
}

/// An empty directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let p =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("oidc-{}-{n}", std::process::id()));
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

fn broker(issuer: &str, allow: &str) -> (Broker, Arc<Sessions>, Dir) {
    let toml = format!(
        "[[provider]]\nid = \"home\"\nkind = \"oidc\"\nissuer = \"{issuer}\"\n\
         client_id = \"mine\"\ndomains = [\"example.org\"]\nallow = [\"{allow}\"]\n"
    );
    let config = Config::from_sources([("t.toml", toml.as_str())]).unwrap();
    let dir = Dir::new();
    let registrar = Registrar::new(Client::new(), dir.0.clone());
    let sessions = Arc::new(Sessions::new(Client::new(), registrar));
    let broker = Broker::new(config).with_oidc(sessions.clone());
    (broker, sessions, dir)
}

fn begin(caps: u32) -> Begin {
    Begin {
        op: PamOp::Authenticate,
        flags: 0,
        caps,
        service: "gdm-switchable-auth".into(),
        user: USER.into(),
        rhost: String::new(),
        ruser: String::new(),
        tty: String::new(),
    }
}

/// One login, picking web login at the prompt. Gives the verdict and the
/// prompt's JSON, if one was sent.
fn login(broker: &Broker, caps: u32) -> (Verdict, Option<String>) {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    let shim = thread::spawn(move || {
        let begin = ClientMsg::Begin(begin(caps)).encode().unwrap();
        proto::write_frame(&mut b, &begin).unwrap();
        let mut prompt = None;
        loop {
            match BrokerMsg::decode(&proto::read_frame(&mut b).unwrap()).unwrap() {
                BrokerMsg::Prompt(Prompt::CustomJson { json, .. }) => {
                    prompt = Some(json);
                    let reply = ClientMsg::Reply(Reply::Json(Secret::from(PICK_EIDP)));
                    proto::write_frame(&mut b, &reply.encode().unwrap()).unwrap();
                }
                BrokerMsg::Verdict(v) => return (v, prompt),
                m => panic!("{m:?}"),
            }
        }
    });
    broker.serve(&mut a).unwrap();
    shim.join().unwrap()
}

/// Run `script` with `allow`, and check the verdict and that nobody who was
/// refused has a session.
fn refused(script: Script, allow: &str, want: Verdict) {
    let (base, _) = provider(script);
    let (broker, sessions, _dir) = broker(&base, allow);
    assert_eq!(login(&broker, caps::GDM_CUSTOM_JSON).0, want);
    assert_eq!(sessions.user(USER), None);
}

fn claims(claims: Value) -> Script {
    Script {
        claims,
        ..Script::default()
    }
}

#[test]
fn signs_in_and_records_the_session() {
    for published in [Key::ed(), Key::ec()] {
        let (base, requests) = provider(Script {
            published,
            token_error: Some("authorization_pending"),
            ..Script::default()
        });
        let (broker, sessions, _dir) = broker(&base, "anyone");
        let (verdict, prompt) = login(&broker, caps::GDM_CUSTOM_JSON);
        assert_eq!(verdict, Verdict::Success);
        let prompt = prompt.unwrap();
        assert!(prompt.contains("WXYZ-1234"), "{prompt}");
        assert!(prompt.contains("https://idp.example/device"), "{prompt}");
        assert_eq!(sessions.user(USER).unwrap().provider, "home");

        let requests = requests.lock().unwrap();
        let device = requests.iter().find(|r| r.starts_with("POST /device "));
        assert!(
            device
                .unwrap()
                .ends_with("\r\n\r\nscope=openid+email+profile+offline_access&client_id=mine")
        );
        let token = requests.iter().find(|r| r.starts_with("POST /token "));
        assert!(token.unwrap().ends_with(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code\
             &device_code=dc&client_id=mine"
        ));
    }
}

#[test]
fn wrong_signing_key() {
    let script = Script {
        signer: Some(Key::ed()),
        ..Script::default()
    };
    refused(script, "anyone", Verdict::AuthErr);
}

#[test]
fn alg_none() {
    let script = Script {
        unsigned: true,
        ..Script::default()
    };
    refused(script, "anyone", Verdict::AuthErr);
}

#[test]
fn wrong_audience() {
    refused(claims(json!({"aud": "other"})), "anyone", Verdict::AuthErr);
}

#[test]
fn wrong_issuer() {
    let script = claims(json!({"iss": "https://evil.example"}));
    refused(script, "anyone", Verdict::AuthErr);
}

#[test]
fn expired_id_token() {
    let script = claims(json!({"exp": now() - 3600}));
    refused(script, "anyone", Verdict::AuthErr);
}

#[test]
fn unverified_email() {
    let script = claims(json!({"email_verified": false, "preferred_username": USER}));
    refused(script, "anyone", Verdict::PermDenied);
}

#[test]
fn another_persons_email() {
    let script = claims(json!({"email": "bob@example.org", "preferred_username": USER}));
    refused(script, "anyone", Verdict::PermDenied);
}

#[test]
fn not_on_the_allowlist() {
    refused(
        Script::default(),
        "user:bob@example.org",
        Verdict::PermDenied,
    );
}

#[test]
fn access_denied() {
    let script = Script {
        token_error: Some("access_denied"),
        ..Script::default()
    };
    refused(script, "anyone", Verdict::PermDenied);
}

#[test]
fn without_custom_json_nothing_is_asked_of_the_provider() {
    let (base, requests) = provider(Script::default());
    let (broker, _, _dir) = broker(&base, "anyone");
    assert_eq!(login(&broker, 0), (Verdict::AuthInfoUnavail, None));
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn an_unreachable_provider_is_unavailable() {
    let (broker, _, _dir) = broker("http://127.0.0.1:1", "anyone");
    let got = login(&broker, caps::GDM_CUSTOM_JSON);
    assert_eq!(got, (Verdict::AuthInfoUnavail, None));
}

#[test]
fn a_provider_without_jwks_uri_is_unavailable() {
    let script = Script {
        no_jwks_uri: true,
        ..Script::default()
    };
    let (base, _) = provider(script);
    let (broker, _, _dir) = broker(&base, "anyone");
    let got = login(&broker, caps::GDM_CUSTOM_JSON);
    assert_eq!(got, (Verdict::AuthInfoUnavail, None));
}

/// A fixed vector, made with OpenSSL; its private key was thrown away.
#[test]
fn rs256_vector() {
    let token = include_str!("fixtures/rs256.jwt").trim_end();
    let keys = include_str!("fixtures/rs256.jwks.json");
    let parts = split(token).unwrap();
    let header = validate_header(&parts.header, &[Alg::Rs256]).unwrap();
    jwks::verify(keys.as_bytes(), &header, &parts).unwrap();

    let mut bad = split(token).unwrap();
    bad.signature[0] ^= 1;
    assert_eq!(
        jwks::verify(keys.as_bytes(), &header, &bad),
        Err(jwks::Error::Signature)
    );
}

#[test]
fn key_selection() {
    let key = Key::ed();
    let token = key.sign(&json!({"sub": "u1"}));
    let parts = split(&token).unwrap();
    let mut header = validate_header(&parts.header, &[Alg::EdDsa]).unwrap();
    let check = |keys: Vec<Value>, header: &_| {
        jwks::verify(json!({"keys": keys}).to_string().as_bytes(), header, &parts)
    };
    let with = |field: &str, value: Value| {
        let mut jwk = key.jwk();
        jwk[field] = value;
        jwk
    };
    assert_eq!(check(vec![key.jwk()], &header), Ok(()));
    // The key must be consistent with the header's algorithm.
    for wrong in [
        with("kty", json!("RSA")),
        with("crv", json!("X25519")),
        with("use", json!("enc")),
        with("alg", json!("ES256")),
        with("kid", json!("k2")),
    ] {
        assert_eq!(check(vec![wrong], &header), Err(jwks::Error::NoKey));
    }
    // Without a `kid`, only one key may be compatible.
    header.kid = None;
    let other = Key::ed().jwk();
    let encryption = with("use", json!("enc"));
    assert_eq!(check(vec![encryption, key.jwk()], &header), Ok(()));
    assert_eq!(
        check(vec![other, key.jwk()], &header),
        Err(jwks::Error::NoKey)
    );
}

/// A login whose shim answers the prompt and then hangs up, at once or when
/// the keys are asked for. `serve` must end soon, and record nothing.
fn hangs_up(mut script: Script, at_jwks: bool) {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    if at_jwks {
        script.hang_up_at_jwks = Arc::new(Mutex::new(Some(b.try_clone().unwrap())));
    }
    let (base, _) = provider(script);
    let (broker, sessions, _dir) = broker(&base, "anyone");
    let (done, served) = mpsc::channel();
    thread::spawn(move || done.send(broker.serve(&mut a).is_err()).unwrap());
    let begin = ClientMsg::Begin(begin(caps::GDM_CUSTOM_JSON));
    proto::write_frame(&mut b, &begin.encode().unwrap()).unwrap();
    proto::read_frame(&mut b).unwrap();
    let reply = ClientMsg::Reply(Reply::Json(Secret::from(PICK_EIDP)));
    proto::write_frame(&mut b, &reply.encode().unwrap()).unwrap();
    if !at_jwks {
        drop(b);
    }
    let ended = served.recv_timeout(Duration::from_secs(10));
    assert_eq!(ended, Ok(true), "still serving a shim that is gone");
    assert_eq!(sessions.user(USER), None);
}

#[test]
fn a_hang_up_while_polling_ends_the_transaction() {
    let script = Script {
        always_pending: true,
        ..Script::default()
    };
    hangs_up(script, false);
}

#[test]
fn a_hang_up_after_approval_records_no_session() {
    hangs_up(Script::default(), true);
}

#[test]
fn a_sign_in_without_a_refresh_token_ends_the_earlier_session() {
    let (base, _) = provider(Script {
        refresh_once: true,
        ..Script::default()
    });
    let (broker, sessions, _dir) = broker(&base, "anyone");
    assert_eq!(login(&broker, caps::GDM_CUSTOM_JSON).0, Verdict::Success);
    assert!(sessions.user(USER).is_some());
    assert_eq!(login(&broker, caps::GDM_CUSTOM_JSON).0, Verdict::Success);
    assert_eq!(sessions.user(USER), None);
    assert_eq!(sessions.pending_revocations(), 0);
}

#[test]
fn the_greeter_is_not_told_of_longer_than_the_broker_waits() {
    for (expires_in, shown) in [(1800, 570), (300, 300)] {
        let (base, _) = provider(Script {
            expires_in,
            ..Script::default()
        });
        let (broker, _, _dir) = broker(&base, "anyone");
        let (verdict, prompt) = login(&broker, caps::GDM_CUSTOM_JSON);
        assert_eq!(verdict, Verdict::Success);
        let prompt = prompt.unwrap();
        assert!(prompt.contains(&format!("\"timeout\":{shown}")), "{prompt}");
    }
}

#[test]
fn a_provider_that_stumbles_while_polled_is_asked_again() {
    // No answer, too many requests, and a server error.
    thread::scope(|s| {
        for status in [0, 429, 503] {
            s.spawn(move || {
                let (base, requests) = provider(Script {
                    stumble: Some(status),
                    ..Script::default()
                });
                let (broker, sessions, _dir) = broker(&base, "anyone");
                let got = login(&broker, caps::GDM_CUSTOM_JSON).0;
                assert_eq!(got, Verdict::Success, "{status}");
                assert!(sessions.user(USER).is_some());
                let requests = requests.lock().unwrap();
                let polls = requests.iter().filter(|r| r.starts_with("POST /token "));
                assert_eq!(polls.count(), 2);
            });
        }
    });
}

#[test]
fn a_refused_device_authorization_is_unavailable() {
    let script = Script {
        device_status: 400,
        ..Script::default()
    };
    refused(script, "anyone", Verdict::AuthInfoUnavail);
}

#[test]
fn keys_that_cannot_be_fetched_are_unavailable() {
    let script = Script {
        jwks_status: 503,
        ..Script::default()
    };
    refused(script, "anyone", Verdict::AuthInfoUnavail);
}

#[test]
fn tokens_without_an_id_token_or_a_200_are_refused() {
    let script = Script {
        no_id_token: true,
        ..Script::default()
    };
    refused(script, "anyone", Verdict::AuthErr);
    let script = Script {
        token_status: 400,
        ..Script::default()
    };
    refused(script, "anyone", Verdict::AuthErr);
}

#[test]
fn polling_stops_at_the_cap() {
    let (base, _) = provider(Script {
        always_pending: true,
        ..Script::default()
    });
    let (mut broker, sessions, _dir) = broker(&base, "anyone");
    let oidc = Oidc::new(sessions.clone()).with_max_wait(Duration::from_millis(2500));
    broker.oidc = Box::new(oidc);
    let (done, verdict) = mpsc::channel();
    thread::spawn(move || done.send(login(&broker, caps::GDM_CUSTOM_JSON).0));
    let got = verdict.recv_timeout(Duration::from_secs(10));
    assert_eq!(got, Ok(Verdict::AuthErr));
    assert_eq!(sessions.user(USER), None);
}
