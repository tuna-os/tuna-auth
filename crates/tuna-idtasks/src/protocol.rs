//! Length-prefixed binary wire protocol between `tuna-idbroker` and
//! `tuna-idtasks`.

use std::fmt;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::home::EnsureHomeOutcome;

/// Default root-owned socket path for `tuna-idtasks`.
pub const DEFAULT_SOCKET: &str = "/run/tuna-auth/tasks.sock";
/// Protocol version.
pub const VERSION: u8 = 1;
/// Maximum payload size in bytes (excluding the 4-byte length prefix).
pub const MAX_FRAME: usize = 1024;
/// Maximum username length in bytes.
pub const MAX_USER_LEN: usize = 64;
/// Maximum error message length in bytes.
pub const MAX_ERR_LEN: usize = 256;

const KIND_ENSURE_HOME: u8 = 0x01;
const KIND_OK: u8 = 0x81;
const KIND_ERR: u8 = 0x82;
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Request to ensure a user's plain home directory exists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnsureHomeRequest {
    pub user_name: String,
    pub uid: u32,
    pub gid: u32,
}

/// Wire error categories returned by `tuna-idtasks`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TaskErrorCode {
    InvalidRequest = 1,
    PermissionDenied = 2,
    Conflict = 3,
    Io = 4,
}

impl TaskErrorCode {
    fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::InvalidRequest),
            2 => Ok(Self::PermissionDenied),
            3 => Ok(Self::Conflict),
            4 => Ok(Self::Io),
            _ => Err(ProtoError::BadValue("error code", v)),
        }
    }
}

/// Reply sent by `tuna-idtasks` for an [`EnsureHomeRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskReply {
    Ok(EnsureHomeOutcome),
    Err {
        code: TaskErrorCode,
        message: String,
    },
}

/// Why a frame failed to encode or decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoError {
    BadLength(usize),
    BadVersion(u8),
    BadKind(u8),
    BadValue(&'static str, u8),
    Truncated,
    Trailing,
    TooLong(&'static str),
    Nul(&'static str),
    NotUtf8(&'static str),
}

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength(n) => write!(f, "frame length {n} out of range"),
            Self::BadVersion(v) => write!(f, "protocol version {v}, expected {VERSION}"),
            Self::BadKind(k) => write!(f, "unknown message kind {k:#04x}"),
            Self::BadValue(field, v) => write!(f, "invalid {field} {v}"),
            Self::Truncated => f.write_str("truncated payload"),
            Self::Trailing => f.write_str("trailing bytes after payload"),
            Self::TooLong(field) => write!(f, "{field} too long"),
            Self::Nul(field) => write!(f, "{field} contains NUL"),
            Self::NotUtf8(field) => write!(f, "{field} is not UTF-8"),
        }
    }
}

impl std::error::Error for ProtoError {}

/// Error returned by the client helpers.
#[derive(Debug)]
pub enum TaskError {
    Proto(ProtoError),
    UntrustedSocket(String),
    Io(io::Error),
    Remote {
        code: TaskErrorCode,
        message: String,
    },
}

impl fmt::Display for TaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proto(e) => write!(f, "protocol error: {e}"),
            Self::UntrustedSocket(why) => write!(f, "tasks socket not trusted: {why}"),
            Self::Io(e) => write!(f, "tasks i/o: {e}"),
            Self::Remote { code, message } => write!(f, "task failed ({code:?}): {message}"),
        }
    }
}

impl std::error::Error for TaskError {}

impl From<ProtoError> for TaskError {
    fn from(e: ProtoError) -> Self {
        Self::Proto(e)
    }
}

impl From<io::Error> for TaskError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn push_str(out: &mut Vec<u8>, field: &'static str, s: &str, max: usize) -> Result<(), ProtoError> {
    if s.len() > max {
        return Err(ProtoError::TooLong(field));
    }
    if s.as_bytes().contains(&0) {
        return Err(ProtoError::Nul(field));
    }
    let len = u16::try_from(s.len()).map_err(|_| ProtoError::TooLong(field))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn new(buf: &'a [u8]) -> Result<Self, ProtoError> {
        if buf.is_empty() || buf.len() > MAX_FRAME {
            return Err(ProtoError::BadLength(buf.len()));
        }
        Ok(Self { buf, pos: 0 })
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ProtoError> {
        let end = self.pos.checked_add(n).ok_or(ProtoError::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(ProtoError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ProtoError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProtoError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, ProtoError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn str(&mut self, field: &'static str, max: usize) -> Result<String, ProtoError> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(ProtoError::TooLong(field));
        }
        let bytes = self.take(len)?;
        if bytes.contains(&0) {
            return Err(ProtoError::Nul(field));
        }
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| ProtoError::NotUtf8(field))
    }

    fn finish(self) -> Result<(), ProtoError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(ProtoError::Trailing)
        }
    }
}

fn check_header(d: &mut Dec<'_>) -> Result<u8, ProtoError> {
    let ver = d.u8()?;
    if ver != VERSION {
        return Err(ProtoError::BadVersion(ver));
    }
    d.u8()
}

impl EnsureHomeRequest {
    /// Encode as a frame payload.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::with_capacity(12 + self.user_name.len());
        out.push(VERSION);
        out.push(KIND_ENSURE_HOME);
        out.extend_from_slice(&self.uid.to_be_bytes());
        out.extend_from_slice(&self.gid.to_be_bytes());
        push_str(&mut out, "user_name", &self.user_name, MAX_USER_LEN)?;
        if out.len() > MAX_FRAME {
            return Err(ProtoError::BadLength(out.len()));
        }
        Ok(out)
    }

    /// Decode a frame payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec::new(payload)?;
        let kind = check_header(&mut d)?;
        if kind != KIND_ENSURE_HOME {
            return Err(ProtoError::BadKind(kind));
        }
        let uid = d.u32()?;
        let gid = d.u32()?;
        let user_name = d.str("user_name", MAX_USER_LEN)?;
        d.finish()?;
        Ok(Self {
            user_name,
            uid,
            gid,
        })
    }
}

impl TaskReply {
    /// Encode as a frame payload.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = Vec::new();
        out.push(VERSION);
        match self {
            Self::Ok(outcome) => {
                out.push(KIND_OK);
                out.push(*outcome as u8);
            }
            Self::Err { code, message } => {
                out.push(KIND_ERR);
                out.push(*code as u8);
                push_str(&mut out, "message", message, MAX_ERR_LEN)?;
            }
        }
        if out.len() > MAX_FRAME {
            return Err(ProtoError::BadLength(out.len()));
        }
        Ok(out)
    }

    /// Decode a frame payload.
    pub fn decode(payload: &[u8]) -> Result<Self, ProtoError> {
        let mut d = Dec::new(payload)?;
        let reply = match check_header(&mut d)? {
            KIND_OK => {
                let status = d.u8()?;
                let outcome = match status {
                    0 => EnsureHomeOutcome::Created,
                    1 => EnsureHomeOutcome::AlreadyExists,
                    _ => return Err(ProtoError::BadValue("outcome", status)),
                };
                Self::Ok(outcome)
            }
            KIND_ERR => {
                let code = TaskErrorCode::from_u8(d.u8()?)?;
                let message = d.str("message", MAX_ERR_LEN)?;
                Self::Err { code, message }
            }
            kind => return Err(ProtoError::BadKind(kind)),
        };
        d.finish()?;
        Ok(reply)
    }
}

/// Read one length-prefixed frame. Returns `Ok(None)` only on clean EOF at the
/// boundary before a frame starts.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read = 0;
    while read < 4 {
        match r.read(&mut len_buf[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame length",
                ));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} out of range"),
        ));
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Write one length-prefixed frame.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame length {} out of range", payload.len()),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)?;
    Ok(())
}

/// Check that `path` is a Unix socket owned by `expected_owner`, not
/// world-accessible (`mode & 0o007 == 0`), inside a directory owned by
/// `expected_owner` that is not group- or other-writable.
pub fn check_socket(path: &Path, expected_owner: u32) -> Result<(), TaskError> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| TaskError::UntrustedSocket(format!("{}: {e}", path.display())))?;
    if !meta.file_type().is_socket() {
        return Err(TaskError::UntrustedSocket(format!(
            "{} is not a socket",
            path.display()
        )));
    }
    if meta.uid() != expected_owner {
        return Err(TaskError::UntrustedSocket(format!(
            "{} is owned by uid {}, expected {expected_owner}",
            path.display(),
            meta.uid()
        )));
    }
    if meta.mode() & 0o007 != 0 {
        return Err(TaskError::UntrustedSocket(format!(
            "{} has world permissions {:o}",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    let dir = path
        .parent()
        .ok_or_else(|| TaskError::UntrustedSocket("socket path has no directory".into()))?;
    let dmeta = std::fs::symlink_metadata(dir)
        .map_err(|e| TaskError::UntrustedSocket(format!("{}: {e}", dir.display())))?;
    if !dmeta.is_dir() || dmeta.uid() != expected_owner || dmeta.mode() & 0o022 != 0 {
        return Err(TaskError::UntrustedSocket(format!(
            "{} must be a directory owned by uid {expected_owner} and not group- or other-writable",
            dir.display()
        )));
    }
    Ok(())
}

/// Send an [`EnsureHomeRequest`] over an already-connected stream and return
/// the outcome.
pub fn client_ensure_home<S: Read + Write>(
    stream: &mut S,
    req: &EnsureHomeRequest,
) -> Result<EnsureHomeOutcome, TaskError> {
    let frame = req.encode()?;
    write_frame(stream, &frame)?;
    stream.flush()?;
    let reply_bytes = read_frame(stream)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "tasks daemon closed connection without a reply",
        )
    })?;
    match TaskReply::decode(&reply_bytes)? {
        TaskReply::Ok(outcome) => Ok(outcome),
        TaskReply::Err { code, message } => Err(TaskError::Remote { code, message }),
    }
}

/// Verify `socket` ownership/mode via [`check_socket`], connect, and run
/// [`client_ensure_home`].
pub fn connect_ensure_home(
    socket: &Path,
    expected_owner: u32,
    req: &EnsureHomeRequest,
) -> Result<EnsureHomeOutcome, TaskError> {
    check_socket(socket, expected_owner)?;
    let mut stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    client_ensure_home(&mut stream, req)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn request_round_trip() {
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: 2_000_300_000,
            gid: 2_000_300_000,
        };
        let bytes = req.encode().unwrap();
        assert_eq!(EnsureHomeRequest::decode(&bytes).unwrap(), req);
    }

    #[test]
    fn request_rejects_bad_inputs() {
        let nul = EnsureHomeRequest {
            user_name: "a\0b".into(),
            uid: 2_000_300_000,
            gid: 2_000_300_000,
        };
        assert!(matches!(nul.encode(), Err(ProtoError::Nul("user_name"))));

        let long = EnsureHomeRequest {
            user_name: "a".repeat(MAX_USER_LEN + 1),
            uid: 2_000_300_000,
            gid: 2_000_300_000,
        };
        assert!(matches!(
            long.encode(),
            Err(ProtoError::TooLong("user_name"))
        ));

        let mut bytes = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: 2_000_300_000,
            gid: 2_000_300_000,
        }
        .encode()
        .unwrap();
        bytes.push(0);
        assert_eq!(EnsureHomeRequest::decode(&bytes), Err(ProtoError::Trailing));
        bytes[0] = 99;
        assert_eq!(
            EnsureHomeRequest::decode(&bytes),
            Err(ProtoError::BadVersion(99))
        );
    }

    #[test]
    fn reply_round_trip_and_limits() {
        for reply in [
            TaskReply::Ok(EnsureHomeOutcome::Created),
            TaskReply::Ok(EnsureHomeOutcome::AlreadyExists),
            TaskReply::Err {
                code: TaskErrorCode::Conflict,
                message: "owned by another uid".into(),
            },
        ] {
            let bytes = reply.encode().unwrap();
            assert_eq!(TaskReply::decode(&bytes).unwrap(), reply);
        }

        let long_err = TaskReply::Err {
            code: TaskErrorCode::Io,
            message: "x".repeat(MAX_ERR_LEN + 1),
        };
        assert!(matches!(
            long_err.encode(),
            Err(ProtoError::TooLong("message"))
        ));
    }

    #[test]
    fn frame_eof_and_oversize() {
        let mut empty: &[u8] = &[];
        assert_eq!(read_frame(&mut empty).unwrap(), None);

        let mut partial: &[u8] = &[0, 0];
        assert_eq!(
            read_frame(&mut partial).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let too_big = (MAX_FRAME as u32 + 1).to_be_bytes();
        let mut big_slice: &[u8] = &too_big;
        assert_eq!(
            read_frame(&mut big_slice).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let zero = 0u32.to_be_bytes();
        let mut zero_slice: &[u8] = &zero;
        assert_eq!(
            read_frame(&mut zero_slice).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn client_round_trip_over_stream() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            let frame = read_frame(&mut server).unwrap().unwrap();
            let req = EnsureHomeRequest::decode(&frame).unwrap();
            assert_eq!(req.user_name, "alice");
            let reply = TaskReply::Ok(EnsureHomeOutcome::Created).encode().unwrap();
            write_frame(&mut server, &reply).unwrap();
        });
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: 2_000_300_000,
            gid: 2_000_300_000,
        };
        assert_eq!(
            client_ensure_home(&mut client, &req).unwrap(),
            EnsureHomeOutcome::Created
        );
        t.join().unwrap();
    }

    #[test]
    fn check_socket_rejects_world_accessible_socket() {
        let dir = std::env::temp_dir().join(format!("tuna-idtasks-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sock = dir.join("tasks.sock");
        let _listener = UnixListener::bind(&sock).unwrap();
        let owner = std::fs::metadata(&sock).unwrap().uid();

        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            check_socket(&sock, owner),
            Err(TaskError::UntrustedSocket(_))
        ));

        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o660)).unwrap();
        check_socket(&sock, owner).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
