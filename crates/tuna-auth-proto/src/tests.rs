#![allow(clippy::unwrap_used)]

use super::*;

fn begin() -> Begin {
    Begin {
        op: PamOp::Authenticate,
        flags: 0x8000,
        caps: caps::GDM_CUSTOM_JSON,
        service: "gdm-switchable-auth".into(),
        user: "alice".into(),
        rhost: String::new(),
        ruser: String::new(),
        tty: "/dev/tty1".into(),
    }
}

fn client_roundtrip(m: ClientMsg) {
    let f = m.encode().unwrap();
    let (payload, rest) = split_frame(&f).unwrap();
    assert!(rest.is_empty());
    assert_eq!(ClientMsg::decode(payload).unwrap(), m);
}

fn broker_roundtrip(m: BrokerMsg) {
    let f = m.encode().unwrap();
    let (payload, rest) = split_frame(&f).unwrap();
    assert!(rest.is_empty());
    assert_eq!(BrokerMsg::decode(payload).unwrap(), m);
}

#[test]
fn roundtrips() {
    client_roundtrip(ClientMsg::Begin(begin()));
    client_roundtrip(ClientMsg::Reply(Reply::None));
    client_roundtrip(ClientMsg::Reply(Reply::Text("hunter2".into())));
    client_roundtrip(ClientMsg::Reply(Reply::Json(
        r#"{"authSelection":{"status":"Ok"}}"#.into(),
    )));
    for p in [
        Prompt::EchoOff("Password: ".into()),
        Prompt::EchoOn("Login: ".into()),
        Prompt::Error("nope".into()),
        Prompt::Info("hello".into()),
        Prompt::CustomJson {
            protocol: "auth-mechanisms".into(),
            version: 1,
            json: "{}".into(),
        },
    ] {
        broker_roundtrip(BrokerMsg::Prompt(p));
    }
    for v in 0..=10u8 {
        broker_roundtrip(BrokerMsg::Verdict(Verdict::from_u8(v).unwrap()));
    }
}

#[test]
fn golden_begin_bytes() {
    // The exact wire form is part of the contract; a change here is a
    // protocol change and needs a VERSION bump.
    let b = Begin {
        op: PamOp::AcctMgmt,
        flags: 1,
        caps: 0,
        service: "su".into(),
        user: "a".into(),
        rhost: String::new(),
        ruser: String::new(),
        tty: String::new(),
    };
    let f = ClientMsg::Begin(b).encode().unwrap();
    assert_eq!(
        &f[..],
        &[
            0, 0, 0, 24, // len
            1, 0x01, // version, kind
            2,    // op
            0, 0, 0, 1, // flags
            0, 0, 0, 0, // caps
            0, 2, b's', b'u', // service
            0, 1, b'a', // user
            0, 0, 0, 0, 0, 0, // rhost ruser tty
        ][..]
    );
    let v = BrokerMsg::Verdict(Verdict::Success).encode().unwrap();
    assert_eq!(&v[..], &[0, 0, 0, 3, 1, 0x82, 0]);
}

#[test]
fn rejects_bad_version_kind_and_trailing() {
    assert_eq!(BrokerMsg::decode(&[2, 0x82, 0]), Err(Error::BadVersion(2)));
    assert_eq!(BrokerMsg::decode(&[1, 0x01]), Err(Error::BadKind(0x01)));
    assert_eq!(ClientMsg::decode(&[1, 0x82, 0]), Err(Error::BadKind(0x82)));
    assert_eq!(BrokerMsg::decode(&[1, 0x82, 0, 0]), Err(Error::Trailing));
    assert_eq!(
        BrokerMsg::decode(&[1, 0x82, 11]),
        Err(Error::BadValue("verdict", 11))
    );
    assert_eq!(BrokerMsg::decode(&[1, 0x82]), Err(Error::Truncated));
    assert_eq!(BrokerMsg::decode(&[]), Err(Error::BadLength(0)));
}

#[test]
fn rejects_nul_and_bad_utf8() {
    let mut b = begin();
    b.user = "al\0ice".into();
    assert_eq!(ClientMsg::Begin(b).encode(), Err(Error::Nul("user")));
    assert_eq!(
        ClientMsg::Reply(Reply::Text(Secret::new(b"a\0b".to_vec()))).encode(),
        Err(Error::Nul("reply"))
    );
    // prompt style 1 with a NUL inside the string
    assert_eq!(
        BrokerMsg::decode(&[1, 0x81, 1, 0, 2, b'a', 0]),
        Err(Error::Nul("prompt"))
    );
    assert_eq!(
        BrokerMsg::decode(&[1, 0x81, 1, 0, 1, 0xff]),
        Err(Error::NotUtf8("prompt"))
    );
    // JSON replies must be UTF-8
    assert_eq!(
        ClientMsg::decode(&[1, 0x02, 2, 0, 0, 0, 1, 0xff]),
        Err(Error::NotUtf8("reply"))
    );
}

#[test]
fn rejects_oversize() {
    let long = "x".repeat(MAX_STR + 1);
    assert_eq!(
        BrokerMsg::Prompt(Prompt::Info(long)).encode(),
        Err(Error::TooLong("prompt"))
    );
    let p = BrokerMsg::Prompt(Prompt::CustomJson {
        protocol: "p".repeat(64),
        version: 1,
        json: "{}".into(),
    });
    assert_eq!(p.encode(), Err(Error::TooLong("json protocol")));
    // A blob length that claims more than the frame can carry.
    assert_eq!(
        ClientMsg::decode(&[1, 0x02, 1, 0xff, 0xff, 0xff, 0xff]),
        Err(Error::TooLong("reply"))
    );
    assert_eq!(split_frame(&[0, 1, 0, 1]), Err(Error::BadLength(65537)));
    assert_eq!(split_frame(&[0, 0, 0, 0]), Err(Error::BadLength(0)));
    assert_eq!(split_frame(&[0, 0, 0, 5, 1]), Err(Error::Truncated));
}

#[test]
fn unknown_caps_rejected() {
    let mut f = ClientMsg::Begin(begin()).encode().unwrap().to_vec();
    // caps live at payload offset 7..11 (frame offset 11..15)
    f[14] |= 0x02;
    let (payload, _) = split_frame(&f).unwrap();
    assert_eq!(ClientMsg::decode(payload), Err(Error::BadValue("caps", 0)));
}

#[test]
fn read_frame_limits() {
    let mut r: &[u8] = &[0, 0, 0, 0];
    assert!(read_frame(&mut r).is_err());
    let mut r: &[u8] = &[0, 0, 0, 3, 1, 0x82];
    assert!(read_frame(&mut r).is_err());
    let mut r: &[u8] = &[0, 0, 0, 3, 1, 0x82, 0];
    assert_eq!(&read_frame(&mut r).unwrap()[..], &[1, 0x82, 0]);
}

#[test]
fn secret_debug_redacts() {
    let s = Secret::from("hunter2");
    assert_eq!(format!("{s:?}"), "Secret(7 bytes)");
}
