//! Round trips and hostile input for the wire protocol.
#![allow(clippy::unwrap_used)]

use tuna_auth_passkey::MAX_CREDENTIAL_ID_LEN;
use tuna_auth_proto::Secret;
use tuna_idfido::protocol::{MAX_FRAME, MAX_PIN_LEN};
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
    assert!(read_frame(&mut too_big.as_slice()).is_err());
    assert!(write_frame(&mut Vec::new(), &[0; MAX_FRAME + 1]).is_err());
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
