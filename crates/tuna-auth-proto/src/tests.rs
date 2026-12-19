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

// ------------------------------------------------ mutation-testing coverage
// Boundary and value checks that `cargo mutants` showed the tests missed.

fn frame_of(payload: &[u8]) -> Vec<u8> {
    let mut f = (payload.len() as u32).to_be_bytes().to_vec();
    f.extend_from_slice(payload);
    f
}

fn bad_length(r: io::Result<Zeroizing<Vec<u8>>>) -> Option<Error> {
    let e = r.unwrap_err();
    e.get_ref()?.downcast_ref::<Error>().cloned()
}

#[test]
fn limits_have_their_documented_values() {
    assert_eq!(MAX_FRAME, 65536);
    assert_eq!(MAX_STR, 4096);
    assert_eq!(MAX_BLOB, 65536 - 64);
    assert_eq!(MAX_JSON_PROTOCOL, 63);
    assert_eq!(caps::GDM_CUSTOM_JSON, 1);
}

#[test]
fn all_ops_roundtrip() {
    for op in [
        PamOp::Authenticate,
        PamOp::AcctMgmt,
        PamOp::OpenSession,
        PamOp::CloseSession,
        PamOp::SetCred,
        PamOp::ChAuthTok,
    ] {
        let mut b = begin();
        b.op = op;
        client_roundtrip(ClientMsg::Begin(b));
    }
    let mut p = vec![1, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    p.extend_from_slice(&[0; 10]);
    assert_eq!(ClientMsg::decode(&p), Err(Error::BadValue("op", 0)));
    p[2] = 7;
    assert_eq!(ClientMsg::decode(&p), Err(Error::BadValue("op", 7)));
}

#[test]
fn begin_caps_bit_on_the_wire() {
    let f = ClientMsg::Begin(begin()).encode().unwrap();
    // payload: version, kind, op, flags(4), caps(4)
    assert_eq!(&f[4 + 7..4 + 11], &[0, 0, 0, 1]);
}

#[test]
fn error_display_names_the_problem() {
    assert!(Error::BadLength(7).to_string().contains('7'));
    assert!(Error::TooLong("user").to_string().contains("user"));
    assert!(Error::Nul("user").to_string().contains("user"));
    assert!(!Error::Truncated.to_string().is_empty());
    assert!(!Error::Trailing.to_string().is_empty());
}

#[test]
fn secret_len_and_is_empty() {
    assert_eq!(Secret::new(Vec::new()).len(), 0);
    assert!(Secret::new(Vec::new()).is_empty());
    assert_eq!(Secret::from("abc").len(), 3);
    assert!(!Secret::from("abc").is_empty());
}

#[test]
fn only_questions_want_answers() {
    assert!(Prompt::EchoOff(String::new()).wants_answer());
    assert!(Prompt::EchoOn(String::new()).wants_answer());
    assert!(!Prompt::Error(String::new()).wants_answer());
    assert!(!Prompt::Info(String::new()).wants_answer());
    assert!(
        Prompt::CustomJson {
            protocol: String::new(),
            version: 0,
            json: String::new()
        }
        .wants_answer()
    );
}

#[test]
fn str_limit_is_exact_both_ways() {
    let ok = "x".repeat(MAX_STR);
    let m = BrokerMsg::Prompt(Prompt::Info(ok));
    broker_roundtrip(m);
    let long = "x".repeat(MAX_STR + 1);
    assert_eq!(
        BrokerMsg::Prompt(Prompt::Info(long)).encode(),
        Err(Error::TooLong("prompt"))
    );
    // decode: a prompt claiming n bytes
    let claim = |n: usize, fill: usize| {
        let mut p = vec![1, 0x81, 4];
        p.extend_from_slice(&(n as u16).to_be_bytes());
        p.extend(std::iter::repeat_n(b'x', fill));
        BrokerMsg::decode(&p)
    };
    assert!(claim(MAX_STR, MAX_STR).is_ok());
    assert_eq!(
        claim(MAX_STR + 1, MAX_STR + 1),
        Err(Error::TooLong("prompt"))
    );
    assert_eq!(claim(0xffff, 0), Err(Error::TooLong("prompt")));
}

#[test]
fn blob_limit_is_exact_both_ways() {
    let text = |n: usize| ClientMsg::Reply(Reply::Text(Secret::new(vec![b'x'; n])));
    client_roundtrip(text(MAX_BLOB));
    assert_eq!(text(MAX_BLOB + 1).encode(), Err(Error::TooLong("reply")));
    let claim = |n: usize, fill: usize| {
        let mut p = vec![1, 0x02, 1];
        p.extend_from_slice(&(n as u32).to_be_bytes());
        p.extend(std::iter::repeat_n(b'x', fill));
        ClientMsg::decode(&p)
    };
    assert!(claim(MAX_BLOB, MAX_BLOB).is_ok());
    assert_eq!(claim(MAX_BLOB + 1, 0), Err(Error::TooLong("reply")));
    assert_eq!(
        claim(MAX_BLOB + 1, MAX_BLOB + 1),
        Err(Error::TooLong("reply"))
    );
}

#[test]
fn json_protocol_limit_is_exact_both_ways() {
    let msg = |n: usize| {
        BrokerMsg::Prompt(Prompt::CustomJson {
            protocol: "p".repeat(n),
            version: 1,
            json: "{}".into(),
        })
    };
    broker_roundtrip(msg(MAX_JSON_PROTOCOL));
    assert_eq!(
        msg(MAX_JSON_PROTOCOL + 1).encode(),
        Err(Error::TooLong("json protocol"))
    );
    let wire = |n: usize| {
        let mut p = vec![1, 0x81, 5];
        p.extend_from_slice(&(n as u16).to_be_bytes());
        p.extend(std::iter::repeat_n(b'p', n));
        p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, b'{', b'}']);
        BrokerMsg::decode(&p)
    };
    assert!(wire(MAX_JSON_PROTOCOL).is_ok());
    assert_eq!(
        wire(MAX_JSON_PROTOCOL + 1),
        Err(Error::TooLong("json protocol"))
    );
    assert_eq!(wire(200), Err(Error::TooLong("json protocol")));
}

#[test]
fn encoded_frame_limit_is_exact() {
    // version, kind, style, protocol (2+63), u32, blob (4+n)
    let fixed = 3 + 2 + MAX_JSON_PROTOCOL + 4 + 4;
    let msg = |json: usize| {
        BrokerMsg::Prompt(Prompt::CustomJson {
            protocol: "p".repeat(MAX_JSON_PROTOCOL),
            version: 1,
            json: "j".repeat(json),
        })
    };
    let f = msg(MAX_FRAME - fixed).encode().unwrap();
    assert_eq!(f.len(), 4 + MAX_FRAME);
    assert_eq!(
        msg(MAX_FRAME - fixed + 1).encode(),
        Err(Error::BadLength(MAX_FRAME + 1))
    );
}

#[test]
fn frame_length_limit_is_exact() {
    let mut payload = vec![1, 0x82, 0];
    payload.resize(MAX_FRAME, 0);
    let f = frame_of(&payload);
    // split_frame and read_frame accept exactly MAX_FRAME
    let (p, rest) = split_frame(&f).unwrap();
    assert_eq!(p.len(), MAX_FRAME);
    assert!(rest.is_empty());
    let mut r: &[u8] = &f;
    assert_eq!(read_frame(&mut r).unwrap().len(), MAX_FRAME);
    // ... and refuse one more, before reading any payload
    let big = ((MAX_FRAME + 1) as u32).to_be_bytes();
    assert_eq!(split_frame(&big), Err(Error::BadLength(MAX_FRAME + 1)));
    let mut r: &[u8] = &big;
    assert_eq!(
        bad_length(read_frame(&mut r)),
        Some(Error::BadLength(MAX_FRAME + 1))
    );
    let huge = u32::MAX.to_be_bytes();
    let mut r: &[u8] = &huge;
    assert!(matches!(
        bad_length(read_frame(&mut r)),
        Some(Error::BadLength(_))
    ));
    // Dec::new has its own check on the payload
    let mut over = payload.clone();
    over.push(0);
    assert_eq!(
        BrokerMsg::decode(&over),
        Err(Error::BadLength(MAX_FRAME + 1))
    );
}

#[test]
fn write_frame_writes_and_flushes() {
    let mut out = Vec::new();
    write_frame(&mut out, &[0, 0, 0, 1, 9]).unwrap();
    assert_eq!(out, [0, 0, 0, 1, 9]);
}
