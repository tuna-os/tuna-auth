//! Golden `authSelection` payloads through the relay.
//!
//! The fixtures under `tests/fixtures/authselection` are hand-built, with the
//! fields SSSD 2.13.2 sends on `gdm-switchable-auth`
//! (`src/responder/pam/pamsrv_json.c`) and gnome-shell 51.2 reads
//! (`js/gdm/authServicesSSSDSwitchable.js`): `authSelection.mechanisms` keyed
//! by id, each with `name` and `role`. `password` adds `prompt`; `eidp` adds
//! `initPrompt`, `linkPrompt`, `uri`, `code` and `timeout`; `passkey` adds
//! the instructions, the PIN fields, `kerberos` and `cryptoChallenge`.
//! Replies are `authSelection` with `status` and, under the selected
//! mechanism, what the user typed. The shim must pass them through untouched.

#![allow(clippy::unwrap_used)]

use std::os::unix::net::UnixStream;
use std::thread;

use pam_tuna::relay::{self, ConvFailed, Item, NotUtf8, Pam, PamCode};
use tuna_auth_proto::{self as proto, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Secret, Verdict};

const CASES: [(&str, &str, &str); 3] = [
    (
        "password",
        include_str!("fixtures/authselection/password.json"),
        include_str!("fixtures/authselection/reply_password.json"),
    ),
    (
        "passkey",
        include_str!("fixtures/authselection/passkey.json"),
        include_str!("fixtures/authselection/reply_passkey.json"),
    ),
    (
        "eidp",
        include_str!("fixtures/authselection/eidp.json"),
        include_str!("fixtures/authselection/reply_eidp.json"),
    ),
];

struct Gdm {
    seen: Vec<Prompt>,
    reply: String,
}

impl Pam for Gdm {
    fn user(&mut self) -> Option<String> {
        Some("alice".into())
    }
    fn item(&self, item: Item) -> Result<Option<String>, NotUtf8> {
        Ok(matches!(item, Item::Service).then(|| "gdm-switchable-auth".into()))
    }
    fn converse(&mut self, prompt: &Prompt) -> Result<Option<Secret>, ConvFailed> {
        self.seen.push(prompt.clone());
        Ok(Some(Secret::from(self.reply.as_str())))
    }
    fn custom_json_type(&self) -> Option<u8> {
        Some(2)
    }
    fn uid(&self, _user: &str) -> Option<u32> {
        Some(tuna_userdb::UID_MIN)
    }
}

#[test]
fn fixtures_have_the_documented_shape() {
    for (name, json, reply) in CASES {
        let v: serde_like::Probe = serde_like::probe(json);
        assert!(v.has("\"authSelection\""), "{name}");
        assert!(v.has("\"mechanisms\""), "{name}");
        assert!(!v.has("\"selectable\""), "{name}");
        assert!(serde_like::probe(reply).has("\"status\":\"Ok\""), "{name}");
    }
    let passkey: &[&str] = &[
        "initInstruction",
        "keyConnected",
        "pinRequest",
        "pinAttempts",
        "pinPrompt",
        "touchInstruction",
        "kerberos",
        "cryptoChallenge",
    ];
    let eidp: &[&str] = &["initPrompt", "linkPrompt", "uri", "code", "timeout"];
    for ((name, json, reply), (keys, reply_keys)) in CASES.into_iter().zip([
        (&["prompt"][..], &["password"][..]),
        (passkey, &["pin", "kerberos", "cryptoChallenge"]),
        (eidp, &[]),
    ]) {
        for key in keys {
            let key = format!("\"{key}\":");
            assert!(serde_like::probe(json).has(&key), "{name}: {key}");
        }
        for key in reply_keys {
            let key = format!("\"{key}\":");
            assert!(serde_like::probe(reply).has(&key), "{name}: {key}");
        }
    }
}

#[test]
fn authselection_passes_through_byte_for_byte() {
    for (name, json, reply) in CASES {
        let (a, mut b) = UnixStream::pair().unwrap();
        let h = thread::spawn(move || {
            let ClientMsg::Begin(begin) =
                ClientMsg::decode(&proto::read_frame(&mut b).unwrap()).unwrap()
            else {
                panic!("expected Begin")
            };
            assert_eq!(begin.service, "gdm-switchable-auth");
            assert_eq!(begin.caps, proto::caps::GDM_CUSTOM_JSON);
            let prompt = BrokerMsg::Prompt(Prompt::CustomJson {
                protocol: "auth-mechanisms".into(),
                version: 1,
                json: json.into(),
            });
            proto::write_frame(&mut b, &prompt.encode().unwrap()).unwrap();
            let got = ClientMsg::decode(&proto::read_frame(&mut b).unwrap()).unwrap();
            assert_eq!(got, ClientMsg::Reply(Reply::Json(Secret::from(reply))));
            proto::write_frame(
                &mut b,
                &BrokerMsg::Verdict(Verdict::Success).encode().unwrap(),
            )
            .unwrap();
        });
        let mut pam = Gdm {
            seen: vec![],
            reply: reply.into(),
        };
        let (code, err) = relay::run(PamOp::Authenticate, 0, &mut pam, move || Ok(a));
        h.join().unwrap();
        assert_eq!(code, PamCode::Success, "{name}: {err:?}");
        // The conversation saw the payload unchanged.
        assert_eq!(
            pam.seen,
            vec![Prompt::CustomJson {
                protocol: "auth-mechanisms".into(),
                version: 1,
                json: json.into()
            }],
            "{name}"
        );
    }
}

/// Substring probing; avoids a JSON dependency for a shape check.
mod serde_like {
    pub struct Probe(String);
    pub fn probe(s: &str) -> Probe {
        Probe(s.to_owned())
    }
    impl Probe {
        pub fn has(&self, needle: &str) -> bool {
            self.0.contains(needle)
        }
    }
}
