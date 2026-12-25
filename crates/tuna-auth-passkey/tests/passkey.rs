//! Software-generated vectors: keys are made by `ring`, and authenticator data
//! is assembled here the way a CTAP2 key lays it out (WebAuthn §6.1).

#![allow(clippy::unwrap_used)]

use ciborium::Value;
use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use tuna_auth_passkey::*;

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;
const ED: u8 = 0x80;
const CRED: &[u8] = b"credential-id";
const CHALLENGE: [u8; 32] = [7; 32];

enum Signer {
    Es256(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
}

impl Signer {
    fn es256() -> Self {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Signer::Es256(EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap())
    }

    fn ed() -> Self {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Signer::Ed(Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap())
    }

    fn public(&self) -> PublicKey {
        match self {
            Signer::Es256(k) => PublicKey::Es256(k.public_key().as_ref().try_into().unwrap()),
            Signer::Ed(k) => PublicKey::EdDsa(k.public_key().as_ref().try_into().unwrap()),
        }
    }

    fn cose(&self) -> Vec<(Value, Value)> {
        match self.public() {
            PublicKey::Es256(p) => es256_map(&p[1..33], &p[33..]),
            PublicKey::EdDsa(x) => ed_map(&x),
        }
    }

    fn sign(&self, auth_data: &[u8], challenge: &[u8]) -> Vec<u8> {
        let mut message = auth_data.to_vec();
        message.extend_from_slice(digest(&SHA256, challenge).as_ref());
        match self {
            Signer::Es256(k) => k
                .sign(&SystemRandom::new(), &message)
                .unwrap()
                .as_ref()
                .to_vec(),
            Signer::Ed(k) => k.sign(&message).as_ref().to_vec(),
        }
    }
}

fn int(i: i64) -> Value {
    Value::Integer(i.into())
}

fn es256_map(x: &[u8], y: &[u8]) -> Vec<(Value, Value)> {
    vec![
        (int(1), int(2)),
        (int(3), int(-7)),
        (int(-1), int(1)),
        (int(-2), Value::Bytes(x.to_vec())),
        (int(-3), Value::Bytes(y.to_vec())),
    ]
}

fn ed_map(x: &[u8]) -> Vec<(Value, Value)> {
    vec![
        (int(1), int(1)),
        (int(3), int(-8)),
        (int(-1), int(6)),
        (int(-2), Value::Bytes(x.to_vec())),
    ]
}

fn cbor(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).unwrap();
    out
}

fn auth_data(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut out = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
    out.push(flags);
    out.extend_from_slice(&counter.to_be_bytes());
    out
}

fn enrol_data(rp_id: &str, flags: u8, id: &[u8], key: Vec<(Value, Value)>) -> Vec<u8> {
    let mut out = auth_data(rp_id, flags, 5);
    out.extend_from_slice(&[9; 16]);
    out.extend_from_slice(&u16::try_from(id.len()).unwrap().to_be_bytes());
    out.extend_from_slice(id);
    out.extend(cbor(&Value::Map(key)));
    out
}

fn stored(signer: &Signer, counter: u32) -> Credential {
    Credential {
        id: CRED.to_vec(),
        public_key: signer.public(),
        counter,
    }
}

fn verify(signer: &Signer, credential: &Credential, data: &[u8]) -> Result<u32, Error> {
    let signature = signer.sign(data, &CHALLENGE);
    verify_assertion(
        credential,
        &CHALLENGE,
        &Assertion {
            credential_id: CRED,
            authenticator_data: data,
            signature: &signature,
        },
    )
}

#[test]
fn enrols_both_algorithms() {
    for signer in [Signer::es256(), Signer::ed()] {
        let data = enrol_data(RP_ID, UP | UV | AT, CRED, signer.cose());
        assert_eq!(check_enrolment(&data), Ok(stored(&signer, 5)));
        let parsed = parse_authenticator_data(&data).unwrap();
        assert_eq!(parsed.attested.unwrap().aaguid, [9; 16]);
    }
}

#[test]
fn enrolment_requires_rp_up_uv_and_credential_data() {
    let key = Signer::ed().cose();
    let check = |rp, flags| check_enrolment(&enrol_data(rp, flags, CRED, key.clone()));
    assert_eq!(check("example.com", UP | UV | AT), Err(Error::RpId));
    assert_eq!(check(RP_ID, UV | AT), Err(Error::UserPresence));
    assert_eq!(check(RP_ID, UP | AT), Err(Error::UserVerification));
    assert_eq!(
        check_enrolment(&auth_data(RP_ID, UP | UV, 0)),
        Err(Error::NoCredential)
    );
}

#[test]
fn extensions_must_be_one_map_flagged_by_ed() {
    let ext = cbor(&Value::Map(vec![(
        Value::Text("credProtect".into()),
        int(2),
    )]));
    let mut data = enrol_data(RP_ID, UP | UV | AT | ED, CRED, Signer::ed().cose());
    assert_eq!(check_enrolment(&data), Err(Error::Cbor));
    data.extend_from_slice(&ext);
    assert!(check_enrolment(&data).is_ok());
    data.push(0);
    assert_eq!(check_enrolment(&data), Err(Error::TrailingBytes));

    let mut not_map = auth_data(RP_ID, UP | UV | ED, 0);
    not_map.extend(cbor(&int(1)));
    assert_eq!(parse_authenticator_data(&not_map), Err(Error::Cbor));

    let mut unflagged = auth_data(RP_ID, UP | UV, 0);
    unflagged.extend_from_slice(&ext);
    assert_eq!(
        parse_authenticator_data(&unflagged),
        Err(Error::TrailingBytes)
    );
}

#[test]
fn every_truncation_is_rejected() {
    let data = enrol_data(RP_ID, UP | UV | AT, CRED, Signer::es256().cose());
    for len in 0..data.len() {
        assert!(parse_authenticator_data(&data[..len]).is_err(), "{len}");
    }
}

#[test]
fn sizes_are_capped() {
    let key = Signer::ed().cose();
    let with_id =
        |n: usize| check_enrolment(&enrol_data(RP_ID, UP | UV | AT, &vec![1; n], key.clone()));
    assert!(with_id(MAX_CREDENTIAL_ID_LEN).is_ok());
    assert_eq!(with_id(MAX_CREDENTIAL_ID_LEN + 1), Err(Error::CredentialId));
    assert_eq!(with_id(0), Err(Error::CredentialId));
    assert_eq!(
        parse_authenticator_data(&vec![0; MAX_AUTH_DATA_LEN + 1]),
        Err(Error::TooLarge)
    );
    assert_eq!(
        parse_cose_key(&vec![0; MAX_AUTH_DATA_LEN + 1]),
        Err(Error::TooLarge)
    );
}

#[test]
fn cose_rejects_everything_but_es256_and_eddsa() {
    let parse = |map: Vec<(Value, Value)>| parse_cose_key(&cbor(&Value::Map(map)));
    let es = es256_map(&[1; 32], &[2; 32]);
    let ed = ed_map(&[3; 32]);
    assert!(parse(es.clone()).is_ok());
    assert!(parse(ed.clone()).is_ok());
    // (map, index of the entry, replacement value): kty, alg and crv.
    for (map, i, value) in [
        (&es, 0, 1),
        (&es, 1, -8),
        (&es, 1, -257),
        (&es, 2, 6),
        (&ed, 0, 2),
        (&ed, 0, 3),
        (&ed, 1, -7),
        (&ed, 2, 1),
    ] {
        let mut bad = map.clone();
        bad[i].1 = int(value);
        assert_eq!(parse(bad), Err(Error::UnsupportedKey), "{i} {value}");
    }
    for len in [0, 31, 33] {
        let c = vec![1; len];
        assert_eq!(parse(es256_map(&c, &[2; 32])), Err(Error::UnsupportedKey));
        assert_eq!(parse(es256_map(&[1; 32], &c)), Err(Error::UnsupportedKey));
        assert_eq!(parse(ed_map(&c)), Err(Error::UnsupportedKey));
    }
    for map in [&es, &ed] {
        for i in 0..map.len() {
            let mut missing = map.clone();
            missing.remove(i);
            assert_eq!(parse(missing), Err(Error::UnsupportedKey));
            let mut twice = map.clone();
            twice.push(map[i].clone());
            assert_eq!(parse(twice), Err(Error::DuplicateKey));
        }
        let mut extra = map.clone();
        extra.push((int(-4), Value::Bytes(vec![4; 32])));
        assert_eq!(parse(extra), Err(Error::UnsupportedKey));
    }
    assert_eq!(parse_cose_key(&cbor(&int(1))), Err(Error::Cbor));
    let mut trailing = cbor(&Value::Map(ed));
    trailing.push(0);
    assert_eq!(parse_cose_key(&trailing), Err(Error::TrailingBytes));
    // Deeply nested input must not exhaust the stack.
    assert_eq!(parse_cose_key(&[0x81; 4000]), Err(Error::Cbor));
}

#[test]
fn verifies_both_algorithms_and_returns_the_counter() {
    for signer in [Signer::es256(), Signer::ed()] {
        let data = auth_data(RP_ID, UP | UV, 6);
        assert_eq!(verify(&signer, &stored(&signer, 5), &data), Ok(6));
    }
}

#[test]
fn assertion_failures() {
    for (signer, other) in [
        (Signer::es256(), Signer::es256()),
        (Signer::ed(), Signer::ed()),
    ] {
        let credential = stored(&signer, 5);
        let good = auth_data(RP_ID, UP | UV, 6);
        let signature = signer.sign(&good, &CHALLENGE);
        let run = |id: &[u8], challenge: &[u8; 32], data: &[u8]| {
            verify_assertion(
                &credential,
                challenge,
                &Assertion {
                    credential_id: id,
                    authenticator_data: data,
                    signature: &signature,
                },
            )
        };
        assert_eq!(run(CRED, &CHALLENGE, &good), Ok(6));
        assert_eq!(run(b"other", &CHALLENGE, &good), Err(Error::CredentialId));
        assert_eq!(run(CRED, &[8; 32], &good), Err(Error::Signature));
        let tampered = auth_data(RP_ID, UP | UV, 7);
        assert_eq!(run(CRED, &CHALLENGE, &tampered), Err(Error::Signature));
        assert_eq!(run(CRED, &CHALLENGE, &good[..36]), Err(Error::Truncated));

        // Correctly signed, so only the named condition can refuse them.
        let check = |data: Vec<u8>| verify(&signer, &credential, &data);
        assert_eq!(
            check(auth_data("example.com", UP | UV, 6)),
            Err(Error::RpId)
        );
        assert_eq!(check(auth_data(RP_ID, UV, 6)), Err(Error::UserPresence));
        assert_eq!(check(auth_data(RP_ID, UP, 6)), Err(Error::UserVerification));
        assert_eq!(verify(&other, &credential, &good), Err(Error::Signature));
    }
}

#[test]
fn counter_must_increase_unless_both_are_zero() {
    let signer = Signer::ed();
    for (stored_counter, returned, expected) in [
        (0, 0, Ok(0)),
        (0, 1, Ok(1)),
        (5, 5, Err(Error::Counter)),
        (5, 4, Err(Error::Counter)),
        (5, 0, Err(Error::Counter)),
        (u32::MAX, 0, Err(Error::Counter)),
    ] {
        let data = auth_data(RP_ID, UP | UV, returned);
        let got = verify(&signer, &stored(&signer, stored_counter), &data);
        assert_eq!(got, expected, "{stored_counter} -> {returned}");
    }
}
