//! The module's logic, in safe Rust. `ffi` supplies a [`Pam`]
//! implementation backed by the real PAM handle; tests supply fakes.

use std::ffi::CStr;
use std::fmt;
use std::io::{self, Read};
use std::ops::RangeInclusive;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tuna_auth_proto::{
    self as proto, Begin, BrokerMsg, ClientMsg, PamOp, Prompt, Reply, Secret, Verdict,
};
use zeroize::Zeroizing;

/// Linux-PAM return codes this module can produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum PamCode {
    Success = 0,
    ServiceErr = 3,
    SystemErr = 4,
    PermDenied = 6,
    AuthErr = 7,
    CredInsufficient = 8,
    AuthInfoUnavail = 9,
    UserUnknown = 10,
    MaxTries = 11,
    NewAuthTokReqd = 12,
    AcctExpired = 13,
    SessionErr = 14,
    Ignore = 25,
}

impl From<Verdict> for PamCode {
    fn from(v: Verdict) -> Self {
        match v {
            Verdict::Success => PamCode::Success,
            Verdict::AuthErr => PamCode::AuthErr,
            Verdict::CredInsufficient => PamCode::CredInsufficient,
            Verdict::AuthInfoUnavail => PamCode::AuthInfoUnavail,
            Verdict::UserUnknown => PamCode::UserUnknown,
            Verdict::MaxTries => PamCode::MaxTries,
            Verdict::NewAuthTokReqd => PamCode::NewAuthTokReqd,
            Verdict::AcctExpired => PamCode::AcctExpired,
            Verdict::PermDenied => PamCode::PermDenied,
            Verdict::Ignore => PamCode::Ignore,
            Verdict::SessionErr => PamCode::SessionErr,
        }
    }
}

/// PAM string items the module forwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    Service,
    Tty,
    Rhost,
    Ruser,
}

/// The conversation failed (the application returned an error, or the
/// person cancelled).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConvFailed;

/// A PAM item that is set but is not UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotUtf8;

/// A string item as PAM holds it: `None` if unset.
pub fn item_string(value: Option<&CStr>) -> Result<Option<String>, NotUtf8> {
    value
        .map(|v| v.to_str().map(str::to_owned).map_err(|_| NotUtf8))
        .transpose()
}

/// What the module needs from PAM. Implemented over the real handle in
/// `ffi`, and by fakes in tests.
pub trait Pam {
    /// `pam_get_user`, which may prompt.
    fn user(&mut self) -> Option<String>;
    /// `pam_get_item` for a string item. `Ok(None)` if unset.
    fn item(&self, item: Item) -> Result<Option<String>, NotUtf8>;
    /// One text conversation message. `Ok(None)` for an informational
    /// message or an empty answer.
    fn converse(&mut self, prompt: &Prompt) -> Result<Option<Secret>, ConvFailed>;
    /// The CustomJSON extension type index GDM advertised, if any.
    fn custom_json_type(&self) -> Option<u8>;
    /// The UID NSS gives `user`. `None` if there is no such account.
    fn uid(&self, user: &str) -> Option<u32>;
}

/// Module arguments from the PAM stack line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub socket: PathBuf,
    /// Longest wait for any one frame from the broker. A device-code login
    /// can keep the broker polling for minutes.
    pub timeout: Duration,
    pub debug: bool,
}

/// The accounts the broker may approve: its UID range, the same as
/// `tuna_userdb::UID_MIN..=UID_MAX` (a test compares them).
pub const TUNA_UIDS: RangeInclusive<u32> = 2_000_300_000..=2_000_499_999;

pub const DEFAULT_SOCKET: &str = "/run/tuna-auth/pam.sock";
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(900);
/// Prompts per transaction. A broker that sends more is broken.
pub const MAX_ROUNDS: usize = 64;

impl Default for Options {
    fn default() -> Self {
        Options {
            socket: PathBuf::from(DEFAULT_SOCKET),
            timeout: DEFAULT_TIMEOUT,
            debug: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadArg(pub String);

impl fmt::Display for BadArg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown or invalid module argument: {}", self.0)
    }
}

impl Options {
    /// Parse `socket=PATH`, `timeout=SECONDS` and `debug`. Anything else is
    /// an error, so a typo in a stack fails closed instead of being ignored.
    pub fn parse<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Self, BadArg> {
        let mut o = Options::default();
        for a in args {
            if a == "debug" {
                o.debug = true;
            } else if let Some(p) = a.strip_prefix("socket=") {
                if !p.starts_with('/') {
                    return Err(BadArg(a.to_owned()));
                }
                o.socket = PathBuf::from(p);
            } else if let Some(t) = a.strip_prefix("timeout=") {
                match t.parse::<u64>() {
                    Ok(s) if (1..=3600).contains(&s) => o.timeout = Duration::from_secs(s),
                    _ => return Err(BadArg(a.to_owned())),
                }
            } else {
                return Err(BadArg(a.to_owned()));
            }
        }
        Ok(o)
    }
}

/// Why a transaction ended without a verdict. Logged, never shown.
#[derive(Debug)]
pub enum RelayError {
    /// The socket is missing or refuses connections.
    Unavailable(io::Error),
    /// The application is not root, so the root-only broker is not for it.
    NotRoot(u32),
    /// The socket exists but fails the ownership or mode check.
    Untrusted(String),
    Io(io::Error),
    Protocol(proto::Error),
    /// The broker sent something out of order, or too many prompts.
    Violation(&'static str),
    /// A PAM item is longer than the protocol carries. Sending it empty
    /// would make, say, a remote login look local.
    Oversized(Item),
    /// A PAM item is not UTF-8, which the protocol cannot carry. Sending it
    /// empty would make it look unset.
    NotUtf8(Item),
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RelayError::Unavailable(e) => write!(f, "broker unavailable: {e}"),
            RelayError::NotRoot(euid) => {
                write!(f, "broker unavailable: effective uid {euid} is not root")
            }
            RelayError::Untrusted(why) => write!(f, "broker socket not trusted: {why}"),
            RelayError::Io(e) => write!(f, "broker I/O: {e}"),
            RelayError::Protocol(e) => write!(f, "broker protocol: {e}"),
            RelayError::Violation(why) => write!(f, "broker protocol violation: {why}"),
            RelayError::Oversized(item) => write!(f, "PAM item {item:?} is too long"),
            RelayError::NotUtf8(item) => write!(f, "PAM item {item:?} is not UTF-8"),
        }
    }
}

impl RelayError {
    /// The PAM code to return. Never `Success`.
    pub fn code(&self) -> PamCode {
        match self {
            RelayError::Unavailable(_) | RelayError::NotRoot(_) => PamCode::AuthInfoUnavail,
            _ => PamCode::SystemErr,
        }
    }
}

impl From<io::Error> for RelayError {
    fn from(e: io::Error) -> Self {
        match e.get_ref().and_then(|i| i.downcast_ref::<proto::Error>()) {
            Some(p) => RelayError::Protocol(p.clone()),
            None => RelayError::Io(e),
        }
    }
}

/// Check that `path` is a socket only `owner` (root, in production) can
/// reach: the socket and its directory are owned by `owner`, the socket
/// has no group or other bits, and the directory is not writable by group
/// or other (so nobody else can replace the socket).
pub fn check_socket(path: &Path, owner: u32) -> Result<(), RelayError> {
    let meta = std::fs::symlink_metadata(path).map_err(RelayError::Unavailable)?;
    if !meta.file_type().is_socket() {
        return Err(RelayError::Untrusted(format!(
            "{} is not a socket",
            path.display()
        )));
    }
    if meta.uid() != owner {
        return Err(RelayError::Untrusted(format!(
            "{} is owned by uid {}, expected {owner}",
            path.display(),
            meta.uid()
        )));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(RelayError::Untrusted(format!(
            "{} has mode {:o}",
            path.display(),
            meta.mode() & 0o7777
        )));
    }
    let dir = path
        .parent()
        .ok_or_else(|| RelayError::Untrusted("socket path has no directory".into()))?;
    let dmeta = std::fs::symlink_metadata(dir).map_err(RelayError::Unavailable)?;
    if !dmeta.is_dir() || dmeta.uid() != owner || dmeta.mode() & 0o022 != 0 {
        return Err(RelayError::Untrusted(format!(
            "{} must be a directory owned by uid {owner} and not group- or other-writable",
            dir.display()
        )));
    }
    Ok(())
}

/// Connect to the broker after [`check_socket`]. `euid` is the process's
/// effective UID. Only root may use the broker: any other caller is refused
/// before the socket is looked at, with `AUTHINFO_UNAVAIL`, so that its
/// stack falls through to the next module.
pub fn connect(opts: &Options, euid: u32) -> Result<UnixStream, RelayError> {
    if euid != 0 {
        return Err(RelayError::NotRoot(euid));
    }
    check_socket(&opts.socket, euid)?;
    let s = UnixStream::connect(&opts.socket).map_err(RelayError::Unavailable)?;
    s.set_read_timeout(Some(opts.timeout))?;
    s.set_write_timeout(Some(Duration::from_secs(30)))?;
    Ok(s)
}

/// Reads that must all finish by `end`: the socket's own timeout restarts
/// with every read, so a broker sending a byte at a time would never reach it.
struct Deadline<'a> {
    stream: &'a UnixStream,
    end: Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.read(buf)
    }
}

/// Read one frame, all of it within `timeout`.
fn read_frame(stream: &UnixStream, timeout: Option<Duration>) -> io::Result<Zeroizing<Vec<u8>>> {
    let Some(timeout) = timeout else {
        return proto::read_frame(&mut &*stream);
    };
    proto::read_frame(&mut Deadline {
        stream,
        end: Instant::now() + timeout,
    })
}

/// GDM's name for the CustomJSON extension.
pub const GDM_CUSTOM_JSON: &str = "org.gnome.DisplayManager.UserVerifier.CustomJSON";

/// The type index of the CustomJSON extension in GDM's
/// `GDM_SUPPORTED_PAM_EXTENSIONS` (space-separated names; the index is the
/// position), as `gdm_pam_extension_look_up_type` computes it.
pub fn custom_json_type(supported: Option<&str>) -> Option<u8> {
    supported?
        .split(' ')
        .filter(|s| !s.is_empty())
        .take(usize::from(u8::MAX) + 1)
        .position(|s| s == GDM_CUSTOM_JSON)
        .and_then(|i| u8::try_from(i).ok())
}

/// Collect the items for `Begin`, without contacting the broker. A user
/// name that is missing, not UTF-8 or too long is `PAM_USER_UNKNOWN`. Any
/// other item that is not UTF-8 or is too long fails the transaction.
pub fn begin(
    op: PamOp,
    flags: u32,
    pam: &mut dyn Pam,
) -> Result<Begin, (PamCode, Option<RelayError>)> {
    let user = match pam.user() {
        Some(u) if !u.is_empty() && u.len() <= 256 => u,
        _ => return Err((PamCode::UserUnknown, None)),
    };
    // An unset item is sent empty.
    let get = |item| {
        let fail = |e: RelayError| (e.code(), Some(e));
        let s = pam
            .item(item)
            .map_err(|NotUtf8| fail(RelayError::NotUtf8(item)))?
            .unwrap_or_default();
        if s.len() > proto::MAX_STR {
            return Err(fail(RelayError::Oversized(item)));
        }
        Ok(s)
    };
    let service = get(Item::Service)?;
    let rhost = get(Item::Rhost)?;
    let ruser = get(Item::Ruser)?;
    let tty = get(Item::Tty)?;
    Ok(Begin {
        op,
        flags,
        caps: if pam.custom_json_type().is_some() {
            proto::caps::GDM_CUSTOM_JSON
        } else {
            0
        },
        service,
        user,
        rhost,
        ruser,
        tty,
    })
}

/// Run one transaction over an open stream and return the broker's
/// verdict. Every error path returns `Err`; there is no default verdict.
/// The stream's read timeout, if it has one, limits each whole frame.
pub fn transact(
    stream: &mut UnixStream,
    begin: &Begin,
    pam: &mut dyn Pam,
) -> Result<Verdict, RelayError> {
    let timeout = stream.read_timeout()?;
    let json_ok = begin.caps & proto::caps::GDM_CUSTOM_JSON != 0;
    proto::write_frame(
        stream,
        &ClientMsg::Begin(begin.clone())
            .encode()
            .map_err(RelayError::Protocol)?,
    )?;
    for _ in 0..MAX_ROUNDS {
        let payload = read_frame(stream, timeout)?;
        let msg = BrokerMsg::decode(&payload).map_err(RelayError::Protocol)?;
        let prompt = match msg {
            // The broker is not trusted with anyone else's account: it
            // parses network input, and a success for `root` would be
            // root. Looked up after the verdict, so that the broker can
            // provision the user during the transaction.
            BrokerMsg::Verdict(Verdict::Success)
                if !pam.uid(&begin.user).is_some_and(|u| TUNA_UIDS.contains(&u)) =>
            {
                return Err(RelayError::Violation(
                    "success for an account outside the Tuna UID range",
                ));
            }
            BrokerMsg::Verdict(v) => return Ok(v),
            BrokerMsg::Prompt(p) => p,
        };
        if matches!(prompt, Prompt::CustomJson { .. }) && !json_ok {
            return Err(RelayError::Violation(
                "CustomJSON prompt to an application without the extension",
            ));
        }
        let reply = match pam.converse(&prompt) {
            Err(ConvFailed) => Reply::None,
            Ok(None) => Reply::None,
            Ok(Some(s)) if !prompt.wants_answer() => {
                drop(s);
                Reply::None
            }
            Ok(Some(s)) => match prompt {
                Prompt::CustomJson { .. } => Reply::Json(s),
                _ => Reply::Text(s),
            },
        };
        // An answer the codec refuses (a NUL byte, oversize) is sent as no
        // answer, which the broker treats as a failed prompt.
        let frame = match ClientMsg::Reply(reply).encode() {
            Ok(f) => f,
            Err(_) => ClientMsg::Reply(Reply::None)
                .encode()
                .map_err(RelayError::Protocol)?,
        };
        proto::write_frame(stream, &frame)?;
    }
    Err(RelayError::Violation("too many prompts"))
}

/// The whole module, given a way to reach the broker. Returns the PAM code
/// and, on failure, the reason to log.
pub fn run(
    op: PamOp,
    flags: u32,
    pam: &mut dyn Pam,
    connect: impl FnOnce() -> Result<UnixStream, RelayError>,
) -> (PamCode, Option<RelayError>) {
    let b = match begin(op, flags, pam) {
        Ok(b) => b,
        Err(failed) => return failed,
    };
    let mut stream = match connect() {
        Ok(s) => s,
        Err(e) => return (e.code(), Some(e)),
    };
    match transact(&mut stream, &b, pam) {
        Ok(v) => (PamCode::from(v), None),
        Err(e) => (e.code(), Some(e)),
    }
}
