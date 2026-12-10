//! The wire protocol between `pam_tuna.so` and `tuna-idbroker`.
//!
//! `pam_tuna` runs as root inside the process that loaded it (GDM's worker,
//! `sudo`, `login`). It must not parse anything it does not have to, so this
//! protocol is a fixed binary framing with no self-describing encoding:
//!
//! ```text
//! frame   = len:u32be payload           ; 1 <= len <= MAX_FRAME
//! payload = version:u8 kind:u8 body     ; version == VERSION
//! str     = len:u16be utf8-bytes        ; no NUL, len <= MAX_STR
//! blob    = len:u32be bytes             ; no NUL, len <= MAX_BLOB
//! ```
//!
//! | kind | direction | body |
//! |---|---|---|
//! | `0x01` Begin   | shim → broker | op:u8 flags:u32be caps:u32be service:str user:str rhost:str ruser:str tty:str |
//! | `0x02` Reply   | shim → broker | tag:u8 (0 none, 1 text, 2 json) [value:blob] |
//! | `0x81` Prompt  | broker → shim | style:u8, then str for styles 1–4, or protocol:str version:u32be json:blob for style 5 |
//! | `0x82` Verdict | broker → shim | code:u8 |
//!
//! A transaction is one connection: `Begin`, then any number of
//! `Prompt`/`Reply` rounds, then exactly one `Verdict`. Every decoder error
//! is fatal for the transaction, and the shim then fails closed.
//!
//! The JSON in a style-5 prompt (GDM's `CustomJSON` PAM extension) and in a
//! JSON reply is opaque here: it is checked to be UTF-8 without NUL bytes,
//! because the shim hands it to C as a string, and nothing else.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// The protocol version this crate speaks. Bumped on any incompatible change.
pub const VERSION: u8 = 1;
/// Largest payload, in bytes, after the 4-byte length.
pub const MAX_FRAME: usize = 64 * 1024;
/// Longest `str` field (user names, prompts, service names).
pub const MAX_STR: usize = 4096;
/// Longest `blob` field (secrets and JSON documents).
pub const MAX_BLOB: usize = MAX_FRAME - 64;
/// Longest CustomJSON protocol name: GDM stores it in a `char[64]`.
pub const MAX_JSON_PROTOCOL: usize = 63;

const KIND_BEGIN: u8 = 0x01;
const KIND_REPLY: u8 = 0x02;
const KIND_PROMPT: u8 = 0x81;
const KIND_VERDICT: u8 = 0x82;

/// Why a frame was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The frame's length is zero or larger than [`MAX_FRAME`].
    BadLength(usize),
    /// The payload's version is not [`VERSION`].
    BadVersion(u8),
    /// Unknown message kind.
    BadKind(u8),
    /// An enum field has a value this version does not define.
    BadValue(&'static str, u8),
    /// The payload ended inside a field.
    Truncated,
    /// Bytes are left after the last field.
    Trailing,
    /// A field is longer than its limit.
    TooLong(&'static str),
    /// A field holds a NUL byte.
    Nul(&'static str),
    /// A text field is not UTF-8.
    NotUtf8(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadLength(n) => write!(f, "frame length {n} out of range"),
            Error::BadVersion(v) => write!(f, "protocol version {v}, expected {VERSION}"),
            Error::BadKind(k) => write!(f, "unknown message kind {k:#04x}"),
            Error::BadValue(field, v) => write!(f, "invalid {field} {v}"),
            Error::Truncated => f.write_str("truncated payload"),
            Error::Trailing => f.write_str("trailing bytes after payload"),
            Error::TooLong(field) => write!(f, "{field} too long"),
            Error::Nul(field) => write!(f, "{field} contains NUL"),
            Error::NotUtf8(field) => write!(f, "{field} is not UTF-8"),
        }
    }
}

impl std::error::Error for Error {}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, e)
    }
}

/// Bytes that are wiped from memory when dropped, and never printed.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    pub fn new(bytes: Vec<u8>) -> Self {
        Secret(Zeroizing::new(bytes))
    }
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret::new(s.as_bytes().to_vec())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// The PAM entry point that started the transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PamOp {
    Authenticate = 1,
    AcctMgmt = 2,
    OpenSession = 3,
    CloseSession = 4,
    SetCred = 5,
    ChAuthTok = 6,
}

impl PamOp {
    fn from_u8(v: u8) -> Result<Self, Error> {
        Ok(match v {
            1 => PamOp::Authenticate,
            2 => PamOp::AcctMgmt,
            3 => PamOp::OpenSession,
            4 => PamOp::CloseSession,
            5 => PamOp::SetCred,
            6 => PamOp::ChAuthTok,
            _ => return Err(Error::BadValue("op", v)),
        })
    }
}

/// Capability bits the shim announces in [`Begin::caps`].
pub mod caps {
    /// The PAM application supports GDM's CustomJSON extension
    /// (`org.gnome.DisplayManager.UserVerifier.CustomJSON`).
    pub const GDM_CUSTOM_JSON: u32 = 1 << 0;
    /// Every bit this version defines. Others must be zero.
    pub const ALL: u32 = GDM_CUSTOM_JSON;
}

/// The first message of every transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Begin {
    pub op: PamOp,
    /// The PAM `flags` argument, passed through unchanged.
    pub flags: u32,
    /// [`caps`] bits.
    pub caps: u32,
    pub service: String,
    pub user: String,
    pub rhost: String,
    pub ruser: String,
    pub tty: String,
}

/// The shim's answer to a [`Prompt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The conversation failed, or the person gave no answer.
    None,
    /// The answer to an echo-on or echo-off prompt.
    Text(Secret),
    /// The JSON answer to a CustomJSON prompt.
    Json(Secret),
}

/// Messages from the shim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientMsg {
    Begin(Begin),
    Reply(Reply),
}

/// A PAM conversation message the broker wants shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prompt {
    /// `PAM_PROMPT_ECHO_OFF`.
    EchoOff(String),
    /// `PAM_PROMPT_ECHO_ON`.
    EchoOn(String),
    /// `PAM_ERROR_MSG`; expects [`Reply::None`].
    Error(String),
    /// `PAM_TEXT_INFO`; expects [`Reply::None`].
    Info(String),
    /// GDM's CustomJSON extension, sent as `PAM_BINARY_PROMPT`.
    CustomJson {
        protocol: String,
        version: u32,
        json: String,
    },
}

impl Prompt {
    /// Whether the shim must send a [`Reply::Text`] or [`Reply::Json`] back
    /// (as opposed to [`Reply::None`] for informational messages).
    pub fn wants_answer(&self) -> bool {
        !matches!(self, Prompt::Error(_) | Prompt::Info(_))
    }
}

/// The broker's decision. The shim maps it to a PAM return code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    Success = 0,
    AuthErr = 1,
    CredInsufficient = 2,
    AuthInfoUnavail = 3,
    UserUnknown = 4,
    MaxTries = 5,
    NewAuthTokReqd = 6,
    AcctExpired = 7,
    PermDenied = 8,
    Ignore = 9,
    SessionErr = 10,
}

impl Verdict {
    fn from_u8(v: u8) -> Result<Self, Error> {
        Ok(match v {
            0 => Verdict::Success,
            1 => Verdict::AuthErr,
            2 => Verdict::CredInsufficient,
            3 => Verdict::AuthInfoUnavail,
            4 => Verdict::UserUnknown,
            5 => Verdict::MaxTries,
            6 => Verdict::NewAuthTokReqd,
            7 => Verdict::AcctExpired,
            8 => Verdict::PermDenied,
            9 => Verdict::Ignore,
            10 => Verdict::SessionErr,
            _ => return Err(Error::BadValue("verdict", v)),
        })
    }
}

/// Messages from the broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerMsg {
    Prompt(Prompt),
    Verdict(Verdict),
}

// ---------------------------------------------------------------- encoding

struct Enc(Vec<u8>);

impl Enc {
    fn new(kind: u8) -> Self {
        // Room for the length, filled in by `finish`.
        Enc(vec![0, 0, 0, 0, VERSION, kind])
    }
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn str(&mut self, field: &'static str, s: &str) -> Result<(), Error> {
        check_bytes(field, s.as_bytes(), MAX_STR)?;
        self.0.extend_from_slice(&(s.len() as u16).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
    fn blob(&mut self, field: &'static str, b: &[u8]) -> Result<(), Error> {
        check_bytes(field, b, MAX_BLOB)?;
        self.0.extend_from_slice(&(b.len() as u32).to_be_bytes());
        self.0.extend_from_slice(b);
        Ok(())
    }
    fn finish(mut self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let len = self.0.len() - 4;
        if len > MAX_FRAME {
            return Err(Error::BadLength(len));
        }
        self.0[..4].copy_from_slice(&(len as u32).to_be_bytes());
        Ok(Zeroizing::new(self.0))
    }
}

fn check_bytes(field: &'static str, b: &[u8], max: usize) -> Result<(), Error> {
    if b.len() > max {
        return Err(Error::TooLong(field));
    }
    if b.contains(&0) {
        return Err(Error::Nul(field));
    }
    Ok(())
}

impl ClientMsg {
    /// The complete frame, length prefix included. Zeroized on drop,
    /// because a reply can hold a password.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            ClientMsg::Begin(b) => {
                if b.caps & !caps::ALL != 0 {
                    return Err(Error::BadValue("caps", 0));
                }
                let mut e = Enc::new(KIND_BEGIN);
                e.u8(b.op as u8);
                e.u32(b.flags);
                e.u32(b.caps);
                e.str("service", &b.service)?;
                e.str("user", &b.user)?;
                e.str("rhost", &b.rhost)?;
                e.str("ruser", &b.ruser)?;
                e.str("tty", &b.tty)?;
                e.finish()
            }
            ClientMsg::Reply(r) => {
                let mut e = Enc::new(KIND_REPLY);
                match r {
                    Reply::None => e.u8(0),
                    Reply::Text(s) => {
                        e.u8(1);
                        e.blob("reply", s.expose())?;
                    }
                    Reply::Json(s) => {
                        e.u8(2);
                        std::str::from_utf8(s.expose()).map_err(|_| Error::NotUtf8("reply"))?;
                        e.blob("reply", s.expose())?;
                    }
                }
                e.finish()
            }
        }
    }

    /// Decode one payload (the bytes after the length prefix).
    pub fn decode(payload: &[u8]) -> Result<Self, Error> {
        let mut d = Dec::new(payload)?;
        let msg = match d.kind {
            KIND_BEGIN => {
                let op = PamOp::from_u8(d.u8()?)?;
                let flags = d.u32()?;
                let caps = d.u32()?;
                if caps & !caps::ALL != 0 {
                    return Err(Error::BadValue("caps", 0));
                }
                ClientMsg::Begin(Begin {
                    op,
                    flags,
                    caps,
                    service: d.str("service")?,
                    user: d.str("user")?,
                    rhost: d.str("rhost")?,
                    ruser: d.str("ruser")?,
                    tty: d.str("tty")?,
                })
            }
            KIND_REPLY => ClientMsg::Reply(match d.u8()? {
                0 => Reply::None,
                1 => Reply::Text(Secret::new(d.blob("reply")?)),
                2 => {
                    let b = d.blob("reply")?;
                    let s = Secret::new(b);
                    std::str::from_utf8(s.expose()).map_err(|_| Error::NotUtf8("reply"))?;
                    Reply::Json(s)
                }
                t => return Err(Error::BadValue("reply tag", t)),
            }),
            k => return Err(Error::BadKind(k)),
        };
        d.end()?;
        Ok(msg)
    }
}

impl BrokerMsg {
    /// The complete frame, length prefix included.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            BrokerMsg::Prompt(p) => {
                let mut e = Enc::new(KIND_PROMPT);
                match p {
                    Prompt::EchoOff(s) => {
                        e.u8(1);
                        e.str("prompt", s)?;
                    }
                    Prompt::EchoOn(s) => {
                        e.u8(2);
                        e.str("prompt", s)?;
                    }
                    Prompt::Error(s) => {
                        e.u8(3);
                        e.str("prompt", s)?;
                    }
                    Prompt::Info(s) => {
                        e.u8(4);
                        e.str("prompt", s)?;
                    }
                    Prompt::CustomJson {
                        protocol,
                        version,
                        json,
                    } => {
                        if protocol.len() > MAX_JSON_PROTOCOL {
                            return Err(Error::TooLong("json protocol"));
                        }
                        e.u8(5);
                        e.str("json protocol", protocol)?;
                        e.u32(*version);
                        e.blob("json", json.as_bytes())?;
                    }
                }
                e.finish()
            }
            BrokerMsg::Verdict(v) => {
                let mut e = Enc::new(KIND_VERDICT);
                e.u8(*v as u8);
                e.finish()
            }
        }
    }

    /// Decode one payload (the bytes after the length prefix).
    pub fn decode(payload: &[u8]) -> Result<Self, Error> {
        let mut d = Dec::new(payload)?;
        let msg = match d.kind {
            KIND_PROMPT => BrokerMsg::Prompt(match d.u8()? {
                1 => Prompt::EchoOff(d.str("prompt")?),
                2 => Prompt::EchoOn(d.str("prompt")?),
                3 => Prompt::Error(d.str("prompt")?),
                4 => Prompt::Info(d.str("prompt")?),
                5 => {
                    let protocol = d.str("json protocol")?;
                    if protocol.len() > MAX_JSON_PROTOCOL {
                        return Err(Error::TooLong("json protocol"));
                    }
                    let version = d.u32()?;
                    let json =
                        String::from_utf8(d.blob("json")?).map_err(|_| Error::NotUtf8("json"))?;
                    Prompt::CustomJson {
                        protocol,
                        version,
                        json,
                    }
                }
                s => return Err(Error::BadValue("prompt style", s)),
            }),
            KIND_VERDICT => BrokerMsg::Verdict(Verdict::from_u8(d.u8()?)?),
            k => return Err(Error::BadKind(k)),
        };
        d.end()?;
        Ok(msg)
    }
}

// ---------------------------------------------------------------- decoding

struct Dec<'a> {
    rest: &'a [u8],
    kind: u8,
}

impl<'a> Dec<'a> {
    fn new(payload: &'a [u8]) -> Result<Self, Error> {
        if payload.is_empty() || payload.len() > MAX_FRAME {
            return Err(Error::BadLength(payload.len()));
        }
        let mut d = Dec {
            rest: payload,
            kind: 0,
        };
        let v = d.u8()?;
        if v != VERSION {
            return Err(Error::BadVersion(v));
        }
        d.kind = d.u8()?;
        Ok(d)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.rest.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.rest.split_at(n);
        self.rest = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn str(&mut self, field: &'static str) -> Result<String, Error> {
        let b = self.take(2)?;
        let n = u16::from_be_bytes([b[0], b[1]]) as usize;
        if n > MAX_STR {
            return Err(Error::TooLong(field));
        }
        let b = self.take(n)?;
        if b.contains(&0) {
            return Err(Error::Nul(field));
        }
        String::from_utf8(b.to_vec()).map_err(|_| Error::NotUtf8(field))
    }
    fn blob(&mut self, field: &'static str) -> Result<Vec<u8>, Error> {
        let n = self.u32()? as usize;
        if n > MAX_BLOB {
            return Err(Error::TooLong(field));
        }
        let b = self.take(n)?;
        if b.contains(&0) {
            return Err(Error::Nul(field));
        }
        Ok(b.to_vec())
    }
    fn end(&self) -> Result<(), Error> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Trailing)
        }
    }
}

// ---------------------------------------------------------------- framing

/// Read one frame's payload. Fails on EOF, on a bad length, or on a short
/// read. The buffer is zeroized on drop.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(Error::BadLength(len).into());
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// Parse a length-prefixed frame held entirely in `buf`, as the fuzz
/// targets and tests do. Returns the payload and the bytes after it.
pub fn split_frame(buf: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if buf.len() < 4 {
        return Err(Error::Truncated);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(Error::BadLength(len));
    }
    let rest = &buf[4..];
    if rest.len() < len {
        return Err(Error::Truncated);
    }
    Ok(rest.split_at(len))
}

/// Write a frame produced by an `encode` method.
pub fn write_frame<W: Write>(w: &mut W, frame: &[u8]) -> io::Result<()> {
    w.write_all(frame)?;
    w.flush()
}

#[cfg(test)]
mod tests;
