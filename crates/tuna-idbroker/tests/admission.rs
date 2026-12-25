//! The broker, not the backend, decides who signs in: `allow` and `admin`
//! applied to the identity a backend verified, at every login.

#![allow(clippy::unwrap_used)]

use std::io::{self, Cursor, Read, Write};
use std::sync::{Arc, Mutex};

use tuna_auth_idtoken::Claims;
use tuna_auth_proto::{Begin, PamOp, Verdict};
use tuna_idbroker::config::{Config, Provider};
use tuna_idbroker::pam::{
    Admissions, Backend, Broker, Conversation, Failure, Identity, Outcome, ReadWrite,
};

const USER: &str = "alice@example.org";

/// A backend that hands out whatever the test last put in it.
#[derive(Clone)]
struct Fake(Arc<Mutex<Outcome>>);

impl Backend for Fake {
    fn authenticate(
        &self,
        _: &Provider,
        _: &Begin,
        _: &mut Conversation<'_>,
    ) -> io::Result<Outcome> {
        Ok(self.0.lock().unwrap().clone())
    }
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<(String, bool)>>>);

impl Admissions for Recorder {
    fn admitted(&self, login: &str, admin: bool) {
        self.0.lock().unwrap().push((login.to_owned(), admin));
    }
}

/// Swallows the verdict frame; the fake never prompts.
struct Sink(Cursor<Vec<u8>>);

impl Read for Sink {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ReadWrite for Sink {}

fn identity(login: &str, email_verified: bool, groups: &[&str]) -> Outcome {
    Outcome::Verified(Identity {
        login: login.into(),
        claims: Claims {
            iss: "https://idp.example".into(),
            sub: "u1".into(),
            exp: 0,
            iat: 0,
            preferred_username: None,
            email: Some(USER.into()),
            email_verified,
            hd: None,
            groups: groups.iter().map(|&g| g.to_owned()).collect(),
        },
        tokens: None,
    })
}

fn setup(kind: &str, allow: &str, outcome: Outcome) -> (Broker, Fake, Recorder) {
    let text = format!(
        r#"
[[provider]]
id = "home"
kind = "{kind}"
issuer = "https://idp.example"
client_id = "c"
domains = ["example.org"]
allow = ["{allow}"]
admin = ["group:admins", "owner"]
"#
    );
    let mut broker = Broker::new(Config::from_sources([("t.toml", text.as_str())]).unwrap());
    let fake = Fake(Arc::new(Mutex::new(outcome)));
    let recorder = Recorder::default();
    broker.oidc = Box::new(fake.clone());
    broker.matrix = Box::new(fake.clone());
    broker.admissions = Box::new(recorder.clone());
    (broker, fake, recorder)
}

fn login(broker: &Broker) -> Verdict {
    let begin = Begin {
        op: PamOp::Authenticate,
        flags: 0,
        caps: 0,
        service: "login".into(),
        user: USER.into(),
        rhost: String::new(),
        ruser: String::new(),
        tty: String::new(),
    };
    broker.answer(&mut Sink(Cursor::default()), &begin).unwrap()
}

fn admissions(r: &Recorder) -> Vec<(String, bool)> {
    r.0.lock().unwrap().clone()
}

#[test]
fn an_allowed_user_is_admitted_without_admin() {
    for kind in ["oidc", "matrix"] {
        let (broker, _, seen) = setup(kind, "domain:example.org", identity(USER, true, &[]));
        assert_eq!(login(&broker), Verdict::Success, "{kind}");
        assert_eq!(admissions(&seen), [(USER.to_owned(), false)], "{kind}");
    }
}

#[test]
fn a_disallowed_user_is_denied() {
    for kind in ["oidc", "matrix"] {
        for (allow, outcome) in [
            ("user:bob@example.org", identity(USER, true, &["admins"])),
            ("domain:example.org", identity(USER, false, &["admins"])),
        ] {
            let (broker, _, seen) = setup(kind, allow, outcome);
            assert_eq!(login(&broker), Verdict::PermDenied, "{kind} {allow}");
            assert!(admissions(&seen).is_empty(), "{kind} {allow}");
        }
    }
}

#[test]
fn an_identity_for_another_login_is_denied() {
    let (broker, _, seen) = setup("oidc", "anyone", identity("bob@example.org", true, &[]));
    assert_eq!(login(&broker), Verdict::PermDenied);
    assert!(admissions(&seen).is_empty());
}

#[test]
fn admin_only_when_an_admin_rule_matches() {
    let (broker, _, seen) = setup("oidc", "anyone", identity(USER, true, &["admins"]));
    assert_eq!(login(&broker), Verdict::Success);
    assert_eq!(admissions(&seen), [(USER.to_owned(), true)]);

    let (mut broker, _, seen) = setup("oidc", "anyone", identity(USER, true, &["users"]));
    assert_eq!(login(&broker), Verdict::Success);
    broker.owner = Some(USER.into());
    assert_eq!(login(&broker), Verdict::Success);
    assert_eq!(
        admissions(&seen),
        [(USER.to_owned(), false), (USER.to_owned(), true)]
    );
}

#[test]
fn every_login_is_evaluated_again() {
    let (broker, fake, seen) = setup("oidc", "group:staff", identity(USER, true, &["staff"]));
    assert_eq!(login(&broker), Verdict::Success);
    *fake.0.lock().unwrap() = identity(USER, true, &["staff", "admins"]);
    assert_eq!(login(&broker), Verdict::Success);
    *fake.0.lock().unwrap() = identity(USER, true, &["admins"]);
    assert_eq!(login(&broker), Verdict::PermDenied);
    assert_eq!(
        admissions(&seen),
        [(USER.to_owned(), false), (USER.to_owned(), true)]
    );
}

#[test]
fn a_failure_is_passed_on_and_admits_nobody() {
    for (failure, verdict) in [
        (Failure::AuthErr, Verdict::AuthErr),
        (Failure::CredInsufficient, Verdict::CredInsufficient),
        (Failure::AuthInfoUnavail, Verdict::AuthInfoUnavail),
        (Failure::MaxTries, Verdict::MaxTries),
        (Failure::PermDenied, Verdict::PermDenied),
    ] {
        let (broker, _, seen) = setup("oidc", "anyone", Outcome::Failed(failure));
        assert_eq!(login(&broker), verdict);
        assert!(admissions(&seen).is_empty());
    }
}
