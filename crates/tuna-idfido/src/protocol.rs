//! Length-prefixed binary wire protocol between `tuna-idbroker` and
//! `tuna-idfido`: one [`Request`] and one [`Reply`] per connection.
//!
//! A frame is a big-endian `u32` length and then the payload: version, kind and
//! the fields, each variable one with a `u16` length. Decoding is strict (no
//! trailing bytes, every length capped) and never panics. Buffers that can hold
//! a PIN are wiped.

use std::fmt;
use std::io::{self, Read, Write};

use tuna_auth_passkey::{MAX_AUTH_DATA_LEN, MAX_CREDENTIAL_ID_LEN};
use tuna_auth_proto::Secret;
use zeroize::Zeroizing;

/// Protocol version.
pub const VERSION: u8 = 1;
/// Maximum payload size in bytes (excluding the 4-byte length prefix). Holds
/// the largest assertion reply.
pub const MAX_FRAME: usize = 8192;
/// Longest PIN CTAP2 allows, in bytes.
pub const MAX_PIN_LEN: usize = 63;
/// Longest WebAuthn user handle.
pub const MAX_USER_HANDLE_LEN: usize = 64;
/// Longest accepted signature (ES256 in DER is at most 72 bytes, EdDSA 64).
pub const MAX_SIGNATURE_LEN: usize = 256;

const KIND_PROBE: u8 = 0x01;
const KIND_MAKE: u8 = 0x02;
const KIND_GET: u8 = 0x03;
const KIND_PROBED: u8 = 0x81;
const KIND_MADE: u8 = 0x82;
const KIND_ASSERTION: u8 = 0x83;
const KIND_FAILED: u8 = 0xff;

/// What the broker asks for. The RP ID is always
/// [`tuna_auth_passkey::RP_ID`].
#[derive(Debug)]
pub enum Request {
    /// Is one usable key connected, holding `credential_id` if given? Tries no
    /// PIN.
    Probe { credential_id: Option<Vec<u8>> },
    /// `makeCredential`: ES256 or EdDSA, non-discoverable.
    MakeCredential {
        pin: Secret,
        user_handle: Vec<u8>,
        client_data_hash: [u8; 32],
    },
    /// `getAssertion` for one credential, with user verification.
    GetAssertion {
        pin: Secret,
        credential_id: Vec<u8>,
        client_data_hash: [u8; 32],
    },
}

/// What the key returned for [`Request::GetAssertion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Why a request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Failure {
    /// No key is connected, or not the one holding the credential.
    NoKey = 1,
    MultipleKeys = 2,
    NoPin = 3,
    /// Too few PIN attempts left to try one.
    PinFloor = 4,
    Blocked = 5,
    /// The key refuses until it is removed and reinserted.
    ReplugNeeded = 6,
    WrongPin = 7,
    TouchTimeout = 8,
    /// Another PIN attempt is in progress.
    Busy = 9,
    Cancelled = 10,
    Other = 11,
}

impl Failure {
    /// Every code, in wire order.
    pub const ALL: [Failure; 11] = [
        Self::NoKey,
        Self::MultipleKeys,
        Self::NoPin,
        Self::PinFloor,
        Self::Blocked,
        Self::ReplugNeeded,
        Self::WrongPin,
        Self::TouchTimeout,
        Self::Busy,
        Self::Cancelled,
        Self::Other,
    ];
}

/// The answer to a [`Request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The key can be tried.
    Probed {
        pin_retries: u8,
    },
    /// The new credential's authenticator data.
    Made {
        authenticator_data: Vec<u8>,
    },
    Assertion(Assertion),
    Failed(Failure),
}

/// Why a payload failed to encode or decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    BadLength(usize),
    BadVersion(u8),
    BadKind(u8),
    BadCode(u8),
    /// The named field is empty, over its cap or malformed.
    BadField(&'static str),
    Truncated,
    Trailing,
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength(n) => write!(f, "frame length {n} out of range"),
            Self::BadVersion(v) => write!(f, "protocol version {v}, expected {VERSION}"),
            Self::BadKind(k) => write!(f, "unknown message kind {k:#04x}"),
            Self::BadCode(c) => write!(f, "unknown failure code {c}"),
            Self::BadField(name) => write!(f, "invalid {name}"),
            Self::Truncated => f.write_str("truncated payload"),
            Self::Trailing => f.write_str("trailing bytes after payload"),
        }
    }
}

impl std::error::Error for ProtoError {}

fn check_len(name: &'static str, len: usize, max: usize) -> Result<(), ProtoError> {
    if len == 0 || len > max {
        return Err(ProtoError::BadField(name));
    }
    Ok(())
}

fn check_pin(pin: &[u8]) -> Result<(), ProtoError> {
    check_len("pin", pin.len(), MAX_PIN_LEN)?;
    if pin.contains(&0) || std::str::from_utf8(pin).is_err() {
        return Err(ProtoError::BadField("pin"));
    }
    Ok(())
}

/// A payload being built. Its capacity is fixed up front, so that no copy of a
/// PIN is left behind by a reallocation.
struct Enc(Zeroizing<Vec<u8>>);

impl Enc {
    fn new(kind: u8) -> Self {
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_FRAME));
        out.extend_from_slice(&[VERSION, kind]);
        Self(out)
    }

    fn field(&mut self, name: &'static str, value: &[u8], max: usize) -> Result<(), ProtoError> {
        check_len(name, value.len(), max)?;
        self.bytes(value)
    }

    fn bytes(&mut self, value: &[u8]) -> Result<(), ProtoError> {
        let len = u16::try_from(value.len()).map_err(|_| ProtoError::BadLength(value.len()))?;
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(value);
        Ok(())
    }
}

/// The unread rest of a payload.
struct Dec<'a>(&'a [u8]);

impl<'a> Dec<'a> {
    /// Check the size and version, and return the kind.
    fn new(payload: &'a [u8]) -> Result<(Self, u8), ProtoError> {
        if payload.len() > MAX_FRAME {
            return Err(ProtoError::BadLength(payload.len()));
        }
        let mut d = Self(payload);
        let version = d.u8()?;
        if version != VERSION {
            return Err(ProtoError::BadVersion(version));
        }
        let kind = d.u8()?;
        Ok((d, kind))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(ProtoError::Truncated)?;
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }

    fn hash(&mut self) -> Result<[u8; 32], ProtoError> {
        self.take(32)?.try_into().map_err(|_| ProtoError::Truncated)
    }

    /// A length-prefixed field, possibly empty.
    fn bytes(&mut self) -> Result<&'a [u8], ProtoError> {
        let len = u16::from_be_bytes([self.u8()?, self.u8()?]);
        self.take(usize::from(len))
    }

    fn field(&mut self, name: &'static str, max: usize) -> Result<Vec<u8>, ProtoError> {
        let value = self.bytes()?;
        check_len(name, value.len(), max)?;
        Ok(value.to_vec())
    }

    fn pin(&mut self) -> Result<Secret, ProtoError> {
        let pin = self.bytes()?;
        check_pin(pin)?;
        Ok(Secret::new(pin.to_vec()))
    }

    fn finish(self) -> Result<(), ProtoError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(ProtoError::Trailing)
        }
    }
}

impl Request {
    /// Encode as a frame payload.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        let out = match self {
            Self::Probe { credential_id } => {
                let mut e = Enc::new(KIND_PROBE);
                match credential_id {
                    Some(id) => e.field("credential_id", id, MAX_CREDENTIAL_ID_LEN)?,
                    None => e.bytes(&[])?,
                }
                e
            }
            Self::MakeCredential {
                pin,
                user_handle,
                client_data_hash,
            } => {
                check_pin(pin.expose())?;
                let mut e = Enc::new(KIND_MAKE);
                e.bytes(pin.expose())?;
                e.field("user_handle", user_handle, MAX_USER_HANDLE_LEN)?;
                e.0.extend_from_slice(client_data_hash);
                e
            }
            Self::GetAssertion {
                pin,
                credential_id,
                client_data_hash,
            } => {
                check_pin(pin.expose())?;
                let mut e = Enc::new(KIND_GET);
                e.bytes(pin.expose())?;
                e.field("credential_id", credential_id, MAX_CREDENTIAL_ID_LEN)?;
                e.0.extend_from_slice(client_data_hash);
                e
            }
        };
        Ok(out.0)
    }

    /// Decode a frame payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let (mut d, kind) = Dec::new(payload)?;
        let request = match kind {
            KIND_PROBE => {
                let id = d.bytes()?;
                if id.len() > MAX_CREDENTIAL_ID_LEN {
                    return Err(ProtoError::BadField("credential_id"));
                }
                Self::Probe {
                    credential_id: (!id.is_empty()).then(|| id.to_vec()),
                }
            }
            KIND_MAKE => Self::MakeCredential {
                pin: d.pin()?,
                user_handle: d.field("user_handle", MAX_USER_HANDLE_LEN)?,
                client_data_hash: d.hash()?,
            },
            KIND_GET => Self::GetAssertion {
                pin: d.pin()?,
                credential_id: d.field("credential_id", MAX_CREDENTIAL_ID_LEN)?,
                client_data_hash: d.hash()?,
            },
            kind => return Err(ProtoError::BadKind(kind)),
        };
        d.finish()?;
        Ok(request)
    }
}

impl Reply {
    /// Encode as a frame payload.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let out = match self {
            Self::Probed { pin_retries } => {
                let mut e = Enc::new(KIND_PROBED);
                e.0.push(*pin_retries);
                e
            }
            Self::Made { authenticator_data } => {
                let mut e = Enc::new(KIND_MADE);
                e.field("authenticator_data", authenticator_data, MAX_AUTH_DATA_LEN)?;
                e
            }
            Self::Assertion(a) => {
                let mut e = Enc::new(KIND_ASSERTION);
                e.field("credential_id", &a.credential_id, MAX_CREDENTIAL_ID_LEN)?;
                e.field(
                    "authenticator_data",
                    &a.authenticator_data,
                    MAX_AUTH_DATA_LEN,
                )?;
                e.field("signature", &a.signature, MAX_SIGNATURE_LEN)?;
                e
            }
            Self::Failed(failure) => {
                let mut e = Enc::new(KIND_FAILED);
                e.0.push(*failure as u8);
                e
            }
        };
        Ok(out.0.to_vec())
    }

    /// Decode a frame payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let (mut d, kind) = Dec::new(payload)?;
        let reply = match kind {
            KIND_PROBED => Self::Probed {
                pin_retries: d.u8()?,
            },
            KIND_MADE => Self::Made {
                authenticator_data: d.field("authenticator_data", MAX_AUTH_DATA_LEN)?,
            },
            KIND_ASSERTION => Self::Assertion(Assertion {
                credential_id: d.field("credential_id", MAX_CREDENTIAL_ID_LEN)?,
                authenticator_data: d.field("authenticator_data", MAX_AUTH_DATA_LEN)?,
                signature: d.field("signature", MAX_SIGNATURE_LEN)?,
            }),
            KIND_FAILED => {
                let code = d.u8()?;
                let failure = Failure::ALL.into_iter().find(|f| *f as u8 == code);
                Self::Failed(failure.ok_or(ProtoError::BadCode(code))?)
            }
            kind => return Err(ProtoError::BadKind(kind)),
        };
        d.finish()?;
        Ok(reply)
    }
}

/// Read one length-prefixed frame.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            ProtoError::BadLength(len),
        ));
    }
    let mut payload = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut payload)?;
    Ok(payload)
}

/// Write one length-prefixed frame.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .ok()
        .filter(|_| !payload.is_empty() && payload.len() <= MAX_FRAME)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                ProtoError::BadLength(payload.len()),
            )
        })?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)
}
