//! Round trips and hostile input for the wire protocol.
#![allow(clippy::unwrap_used)]

use tuna_auth_passkey::{MAX_AUTH_DATA_LEN, MAX_CREDENTIAL_ID_LEN};
use tuna_auth_proto::Secret;
use tuna_idfido::protocol::{MAX_FRAME, MAX_PIN_LEN, MAX_SIGNATURE_LEN, MAX_USER_HANDLE_LEN};
use tuna_idfido::{Assertion, Failure, ProtoError, Reply, Request, read_frame, write_frame};

fn requests() -> Vec<Request> {
    vec![
        Request::Probe {
            credential_id: None,
        },
        Request::Probe {
            credential_id: Some(vec![5; MAX_CREDENTIAL_ID_LEN]),
        },
        Request::MakeCredential {
            pin: "1234".into(),
            user_handle: vec![9; 64],
            client_data_hash: [3; 32],
        },
        Request::GetAssertion {
            pin: Secret::new(vec![b'p'; MAX_PIN_LEN]),
            credential_id: vec![5; MAX_CREDENTIAL_ID_LEN],
            client_data_hash: [3; 32],
        },
    ]
}

fn replies() -> Vec<Reply> {
    let mut all = vec![
        Reply::Probed { pin_retries: 8 },
        Reply::Made {
            authenticator_data: vec![1; 4096],
        },
        Reply::Assertion(Assertion {
            credential_id: vec![5; MAX_CREDENTIAL_ID_LEN],
            authenticator_data: vec![1; 4096],
            signature: vec![2; 256],
        }),
    ];
    all.extend(Failure::ALL.map(Reply::Failed));
    all
}

#[test]
fn requests_round_trip() {
    for request in requests() {
        let bytes = request.encode().unwrap();
        let again = Request::decode(&bytes).unwrap().encode().unwrap();
        assert_eq!(*bytes, *again);
        let mut wire = Vec::new();
        write_frame(&mut wire, &bytes).unwrap();
        assert_eq!(*read_frame(&mut wire.as_slice()).unwrap(), *bytes);
    }
}

#[test]
fn replies_round_trip() {
    for reply in replies() {
        let bytes = reply.encode().unwrap();
        assert!(bytes.len() <= MAX_FRAME);
        assert_eq!(Reply::decode(&bytes).unwrap(), reply);
    }
}

#[test]
fn truncated_extended_and_altered_payloads_never_panic() {
    let payloads = requests()
        .into_iter()
        .map(|r| r.encode().unwrap().to_vec())
        .chain(replies().into_iter().map(|r| r.encode().unwrap()));
    for bytes in payloads {
        for len in 0..bytes.len() {
            assert!(Request::decode(&bytes[..len]).is_err());
            assert!(Reply::decode(&bytes[..len]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Request::decode(&longer).is_err());
        assert!(Reply::decode(&longer).is_err());
        for at in 0..bytes.len().min(8) {
            for value in 0..=u8::MAX {
                let mut altered = bytes.clone();
                altered[at] = value;
                let _ = Request::decode(&altered);
                let _ = Reply::decode(&altered);
            }
        }
    }
}

#[test]
fn bad_fields_are_refused() {
    let get = |pin: &str, id: usize| Request::GetAssertion {
        pin: pin.into(),
        credential_id: vec![5; id],
        client_data_hash: [3; 32],
    };
    let long_pin = "p".repeat(MAX_PIN_LEN + 1);
    for request in [
        get("", 1),
        get(&long_pin, 1),
        get("a\0b", 1),
        get("1234", 0),
        get("1234", MAX_CREDENTIAL_ID_LEN + 1),
    ] {
        assert!(request.encode().is_err());
    }
    // A PIN that is not UTF-8.
    let mut bytes = get("1234", 1).encode().unwrap().to_vec();
    bytes[4] = 0xff;
    assert_eq!(
        Request::decode(&bytes).unwrap_err(),
        ProtoError::BadField("pin")
    );
    assert_eq!(
        Reply::decode(&[1, 0xff, 0]).unwrap_err(),
        ProtoError::BadCode(0)
    );
    assert_eq!(
        Reply::decode(&[2, 0xff, 1]).unwrap_err(),
        ProtoError::BadVersion(2)
    );
    let too_big = (MAX_FRAME as u32 + 1).to_be_bytes();
    let error = read_frame(&mut too_big.as_slice()).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(write_frame(&mut Vec::new(), &[0; MAX_FRAME + 1]).is_err());
}

/// A version 1 payload: `kind` and length-prefixed `fields`, then `tail`.
fn payload(kind: u8, fields: &[&[u8]], tail: &[u8]) -> Vec<u8> {
    let mut out = vec![1, kind];
    for field in fields {
        out.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        out.extend_from_slice(field);
    }
    out.extend_from_slice(tail);
    out
}

/// The decoders hold the caps by themselves: a peer need not use our encoder.
#[test]
fn decoding_refuses_empty_and_oversized_fields() {
    let hash = [3; 32];
    let pin: &[u8] = b"1234";
    let long_pin = [b'p'; MAX_PIN_LEN + 1];
    let id = [5; MAX_CREDENTIAL_ID_LEN + 1];
    let handle = [9; MAX_USER_HANDLE_LEN + 1];
    let data = [1; MAX_AUTH_DATA_LEN + 1];
    let signature = [2; MAX_SIGNATURE_LEN + 1];
    let ok: &[u8] = &[1];

    let requests: [(&str, u8, &[&[u8]]); 9] = [
        ("credential_id", 0x01, &[&id]),
        ("pin", 0x02, &[b"", ok]),
        ("pin", 0x02, &[&long_pin, ok]),
        ("pin", 0x02, &[b"a\0b", ok]),
        ("user_handle", 0x02, &[pin, b""]),
        ("user_handle", 0x02, &[pin, &handle]),
        ("pin", 0x03, &[&long_pin, ok]),
        ("credential_id", 0x03, &[pin, b""]),
        ("credential_id", 0x03, &[pin, &id]),
    ];
    for (name, kind, fields) in requests {
        let tail: &[u8] = if kind == 0x01 { &[] } else { &hash };
        assert_eq!(
            Request::decode(&payload(kind, fields, tail)).unwrap_err(),
            ProtoError::BadField(name)
        );
    }

    let replies: [(&str, u8, &[&[u8]]); 8] = [
        ("authenticator_data", 0x82, &[b""]),
        ("authenticator_data", 0x82, &[&data]),
        ("credential_id", 0x83, &[b"", ok, ok]),
        ("credential_id", 0x83, &[&id, ok, ok]),
        ("authenticator_data", 0x83, &[ok, b"", ok]),
        ("authenticator_data", 0x83, &[ok, &data, ok]),
        ("signature", 0x83, &[ok, ok, b""]),
        ("signature", 0x83, &[ok, ok, &signature]),
    ];
    for (name, kind, fields) in replies {
        assert_eq!(
            Reply::decode(&payload(kind, fields, &[])).unwrap_err(),
            ProtoError::BadField(name)
        );
    }
}

#[test]
fn encoding_refuses_an_empty_or_oversized_user_handle() {
    for len in [0, MAX_USER_HANDLE_LEN + 1] {
        let request = Request::MakeCredential {
            pin: "1234".into(),
            user_handle: vec![9; len],
            client_data_hash: [3; 32],
        };
        assert!(request.encode().is_err(), "{len}");
    }
}

#[test]
fn empty_and_oversized_payloads_and_frames_are_refused() {
    let big = vec![1; MAX_FRAME + 1];
    let bad_length = ProtoError::BadLength(MAX_FRAME + 1);
    assert_eq!(Request::decode(&big).unwrap_err(), bad_length);
    assert_eq!(Reply::decode(&big).unwrap_err(), bad_length);
    assert!(read_frame(&mut [0u8; 4].as_slice()).is_err());
    assert!(write_frame(&mut Vec::new(), &[]).is_err());
}

#[test]
fn debug_never_shows_the_pin() {
    for request in requests() {
        let shown = format!("{request:?}");
        assert!(!shown.contains("1234") && !shown.contains("ppp"), "{shown}");
        // Nor as a byte list.
        assert!(!shown.contains("49, 50, 51, 52"), "{shown}");
    }
}
