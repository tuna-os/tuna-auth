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
    serve_within(stream, peer_uid, backend, REQUEST_TIMEOUT)
}

/// [`serve`] with another [`REQUEST_TIMEOUT`], so that tests need not wait.
fn serve_within(
    stream: UnixStream,
    peer_uid: u32,
    backend: Option<Backend<'_>>,
    timeout: Duration,
) -> io::Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(&stream)?.uid.as_raw();
    if peer != peer_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refused peer uid {peer}"),
        ));
    }
    stream.set_write_timeout(Some(timeout))?;
    let request = read_frame(&mut Deadline {
        stream: &stream,
        end: Instant::now() + timeout,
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::Write;
    use std::sync::mpsc;

    use tuna_auth_proto::Secret;

    use super::*;
    use crate::helper::Key;
    use crate::protocol::Assertion;

    const SHORT: Duration = Duration::from_millis(200);
    /// Far above [`SHORT`], far below [`REQUEST_TIMEOUT`].
    const BOUND: Duration = Duration::from_secs(5);

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// Run the server on a thread, so that one that hangs fails the test.
    fn spawn(
        server: UnixStream,
        backend: Option<Backend<'static>>,
    ) -> mpsc::Receiver<io::Result<()>> {
        let (done, served) = mpsc::channel();
        std::thread::spawn(move || done.send(serve_within(server, me(), backend, SHORT)));
        served
    }

    fn assert_refused(client: &mut UnixStream) {
        let reply = Reply::decode(&read_frame(client).unwrap()).unwrap();
        assert_eq!(reply, Reply::Failed(Failure::Other));
    }

    #[test]
    fn a_peer_that_stops_sending_is_answered_at_the_deadline() {
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(&[0, 0, 0, 9, 1]).unwrap();
        spawn(server, None).recv_timeout(BOUND).unwrap().unwrap();
        assert_refused(&mut client);
    }

    #[test]
    fn a_trickling_peer_does_not_move_the_deadline() {
        let (mut client, server) = UnixStream::pair().unwrap();
        // A frame that takes far longer than `BOUND` to trickle in.
        client.write_all(&4096u32.to_be_bytes()).unwrap();
        let served = spawn(server, None);
        let start = Instant::now();
        // One byte well within each read's timeout, for longer than `SHORT`.
        while served.try_recv().is_err() {
            assert!(start.elapsed() < BOUND, "the server was still reading");
            // Fails once the server has closed.
            let _ = client.write_all(&[1]);
            std::thread::sleep(SHORT / 10);
        }
    }

    #[test]
    fn a_peer_that_does_not_take_the_reply_is_given_up_on() {
        let (mut client, server) = UnixStream::pair().unwrap();
        // Fill the server's send buffer.
        let mut filler = server.try_clone().unwrap();
        filler.set_nonblocking(true).unwrap();
        while filler.write(&[0; 4096]).is_ok() {}
        while filler.write(&[0]).is_ok() {}
        filler.set_nonblocking(false).unwrap();
        client.write_all(&[0, 0, 0, 2, 1, 0x55]).unwrap();
        assert!(spawn(server, None).recv_timeout(BOUND).unwrap().is_err());
    }

    /// A key whose touch comes after the request's deadline.
    struct SlowTouch;

    impl Key for SlowTouch {
        fn connected(&self) -> Result<usize, Failure> {
            Ok(1)
        }
        fn pin_set(&self) -> Result<bool, Failure> {
            Ok(true)
        }
        fn pin_retries(&self) -> Result<u8, Failure> {
            Ok(8)
        }
        fn has_credential(&self, _: &[u8]) -> Result<bool, Failure> {
            Ok(true)
        }
        fn make_credential(&self, _: &Secret, _: &[u8], _: &[u8; 32]) -> Result<Vec<u8>, Failure> {
            std::thread::sleep(SHORT * 3);
            Ok(vec![7; 37])
        }
        fn get_assertion(&self, _: &Secret, _: &[u8], _: &[u8; 32]) -> Result<Assertion, Failure> {
            Err(Failure::Other)
        }
        fn cancel(&self) {}
    }

    #[test]
    fn the_request_deadline_does_not_cancel_a_waiting_operation() {
        let lock = std::env::temp_dir().join(format!("tuna-idfido-slow-{}", std::process::id()));
        let backend = Backend {
            key: &SlowTouch,
            lock: Box::leak(lock.into_boxed_path()),
        };
        let (mut client, server) = UnixStream::pair().unwrap();
        let request = Request::MakeCredential {
            pin: "1234".into(),
            user_handle: vec![9; 16],
            client_data_hash: [3; 32],
        };
        write_frame(&mut client, &request.encode().unwrap()).unwrap();
        spawn(server, Some(backend))
            .recv_timeout(BOUND)
            .unwrap()
            .unwrap();
        let reply = Reply::decode(&read_frame(&mut client).unwrap()).unwrap();
        assert!(matches!(reply, Reply::Made { .. }), "{reply:?}");
    }
}
