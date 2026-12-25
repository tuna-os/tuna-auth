//! The client of the security-key helper, `tuna-idfido`: one connection per
//! request, over that crate's protocol (docs/passkey-sign-in.md).

use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use tuna_idfido::{Reply, Request, read_frame, write_frame};

/// Where the helper's socket unit is to listen.
pub const SOCKET: &str = "/run/tuna-idfido/socket";
/// Longest wait for the answer to a probe, which needs nothing from anybody.
pub(crate) const PROBE_WAIT: Duration = Duration::from_secs(5);
/// Longest wait for an assertion or a new credential: a PIN check and a touch.
pub(crate) const TOUCH_WAIT: Duration = Duration::from_secs(60);
/// Longest wait for the helper to take the request.
const SEND_WAIT: Duration = Duration::from_secs(5);
/// How often the shim is looked at while the helper is silent.
const SLICE: Duration = Duration::from_millis(100);

/// Why there is no reply.
#[derive(Debug)]
pub(crate) enum CallError {
    /// The shim is gone: the transaction is over.
    Shim(io::Error),
    /// The helper could not be reached.
    Connect(io::Error),
    /// The helper was reached and did not answer properly, or in time.
    Helper(io::Error),
}

/// Connect without waiting: a full backlog is an error, not a wait.
fn open(socket: &Path) -> io::Result<UnixStream> {
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    connect(&fd, &SocketAddrUnix::new(socket)?)?;
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(SEND_WAIT))?;
    stream.set_write_timeout(Some(SEND_WAIT))?;
    Ok(stream)
}

/// The helper's reply, read by `end` while `watch` says the shim is there.
struct Watched<'a> {
    stream: &'a UnixStream,
    end: Instant,
    watch: &'a mut dyn FnMut() -> io::Result<()>,
    shim: Option<io::Error>,
}

impl Read for Watched<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self.end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let wait = Timespec::try_from(left.min(SLICE)).map_err(io::Error::other)?;
            let mut fds = [PollFd::new(self.stream, PollFlags::IN)];
            match poll(&mut fds, Some(&wait)) {
                // Nothing from the helper yet.
                Ok(0) => {
                    if let Err(e) = (self.watch)() {
                        self.shim = Some(e);
                        return Err(io::Error::other("the shim is gone"));
                    }
                }
                Ok(_) => return self.stream.read(buf),
                Err(rustix::io::Errno::INTR) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
}

/// Send `request` to the helper at `socket` and wait at most `wait` for the
/// reply. Returning closes the connection, which cancels the key's operation.
pub(crate) fn call(
    socket: &Path,
    request: &Request,
    wait: Duration,
    watch: &mut dyn FnMut() -> io::Result<()>,
) -> Result<Reply, CallError> {
    let mut stream = open(socket).map_err(CallError::Connect)?;
    let invalid = |e| CallError::Helper(io::Error::new(io::ErrorKind::InvalidData, e));
    let payload = request.encode().map_err(invalid)?;
    write_frame(&mut stream, &payload).map_err(CallError::Helper)?;
    let mut reader = Watched {
        stream: &stream,
        end: Instant::now() + wait,
        watch,
        shim: None,
    };
    let frame = read_frame(&mut reader);
    if let Some(e) = reader.shim {
        return Err(CallError::Shim(e));
    }
    Reply::decode(&frame.map_err(CallError::Helper)?).map_err(invalid)
}
