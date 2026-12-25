//! The server for one socket-activated connection: one request, one reply.

use std::io::{self, Read};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::helper::{Backend, handle};
use crate::protocol::{Failure, Reply, Request, read_frame, write_frame};

/// Longest the peer may take to send its request, and to take the reply.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// A stream whose reads end at a deadline, however slowly the peer sends.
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

/// Marks the operation as over and wakes the watcher, also on a panic.
struct Done<'a> {
    stream: &'a UnixStream,
    done: &'a AtomicBool,
}

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        let _ = self.stream.shutdown(Shutdown::Read);
    }
}

/// [`handle`] the request while watching the peer. It has nothing more to send,
/// so the end of the stream, an error or a further byte cancels the operation.
/// `None` if cancelled: nobody waits for a reply.
fn watched(
    stream: &UnixStream,
    backend: Backend<'_>,
    request: &Request,
) -> io::Result<Option<Reply>> {
    stream.set_read_timeout(None)?;
    let cancelled = AtomicBool::new(false);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let finished = Done {
            stream,
            done: &done,
        };
        std::thread::Builder::new().spawn_scoped(scope, || {
            let mut peer = stream;
            while let Err(e) = peer.read(&mut [0; 1]) {
                if e.kind() != io::ErrorKind::Interrupted {
                    break;
                }
            }
            if !done.load(Ordering::SeqCst) {
                cancelled.store(true, Ordering::SeqCst);
                backend.key.cancel();
            }
        })?;
        let reply = handle(backend, &cancelled, request);
        drop(finished);
        Ok((!cancelled.load(Ordering::SeqCst)).then_some(reply))
    })
}

/// Serve the one request on `stream`, from `peer_uid` only, by `SO_PEERCRED`.
/// Without a `backend` every request is answered with [`Failure::Other`].
pub fn serve(stream: UnixStream, peer_uid: u32, backend: Option<Backend<'_>>) -> io::Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(&stream)?.uid.as_raw();
    if peer != peer_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refused peer uid {peer}"),
        ));
    }
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let request = read_frame(&mut Deadline {
        stream: &stream,
        end: Instant::now() + REQUEST_TIMEOUT,
    })
    .and_then(|frame| {
        Request::decode(&frame).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    });
    let reply = match (request, backend) {
        (Ok(request), Some(backend)) => watched(&stream, backend, &request)?,
        _ => Some(Reply::Failed(Failure::Other)),
    };
    let Some(reply) = reply else {
        return Ok(());
    };
    // A backend returning something over the caps is a failure.
    let bytes = reply
        .encode()
        .or_else(|_| Reply::Failed(Failure::Other).encode())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_frame(&mut &stream, &bytes)
}
