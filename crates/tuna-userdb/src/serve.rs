//! Varlink framing and the Unix socket server for `io.systemd.UserDatabase`.
//!
//! Messages are JSON texts terminated by a NUL byte. [`serve_connection`]
//! reads requests from any stream and writes the replies from
//! [`Directory::handle`]; [`serve`] runs it for every client of a listener.

use crate::varlink::Directory;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Largest request accepted, terminator excluded.
pub const MAX_REQUEST: usize = 64 * 1024;
/// How long a client may stay silent before the connection is dropped.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Serve requests from `stream` until it closes. A request over
/// [`MAX_REQUEST`] bytes, or one that is not UTF-8, ends the connection with
/// an error.
pub fn serve_connection<S: Read + Write>(dir: &Directory, mut stream: S) -> io::Result<()> {
    let mut reader = BufReader::new(&mut stream as &mut S);
    // Replies are written after the read borrow ends, one request at a time.
    loop {
        let mut buf = Vec::new();
        let n = (&mut reader)
            .take(MAX_REQUEST as u64 + 1)
            .read_until(0, &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        if buf.last() == Some(&0) {
            buf.pop();
        } else if buf.len() > MAX_REQUEST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request too large",
            ));
        } else {
            // EOF in the middle of a message.
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let text = std::str::from_utf8(&buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "request is not UTF-8"))?;
        for reply in dir.handle(text) {
            let w = reader.get_mut();
            w.write_all(reply.as_bytes())?;
            w.write_all(&[0])?;
        }
        reader.get_mut().flush()?;
    }
}

/// Most clients served at once; further connections are closed at once.
pub const MAX_CONNECTIONS: usize = 64;
/// Longest a single connection may live, however it trickles bytes.
pub const MAX_LIFETIME: Duration = Duration::from_secs(120);

/// A stream that fails with `TimedOut` once its deadline has passed.
struct Deadline<S> {
    inner: S,
    end: Instant,
}

impl<S> Deadline<S> {
    fn check(&self) -> io::Result<()> {
        if Instant::now() >= self.end {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    }
}

impl<S: Read> Read for Deadline<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.read(buf)
    }
}

impl<S: Write> Write for Deadline<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Frees a connection slot when dropped.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Accept clients on `listener` forever, one thread each, at most
/// [`MAX_CONNECTIONS`] at a time. Returns only on an accept error.
pub fn serve(listener: &UnixListener, dir: Arc<Directory>) -> io::Result<()> {
    serve_limited(listener, dir, MAX_CONNECTIONS)
}

fn serve_limited(listener: &UnixListener, dir: Arc<Directory>, max: usize) -> io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let (stream, _) = listener.accept()?;
        if active.fetch_add(1, Ordering::SeqCst) >= max {
            active.fetch_sub(1, Ordering::SeqCst);
            continue; // over the cap: drop (close) the connection
        }
        let slot = Slot(Arc::clone(&active));
        let dir = Arc::clone(&dir);
        // A failed spawn drops the closure, the stream and the slot.
        let _ = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            if stream.set_read_timeout(Some(IDLE_TIMEOUT)).is_ok()
                && stream.set_write_timeout(Some(IDLE_TIMEOUT)).is_ok()
            {
                let stream = Deadline {
                    inner: stream,
                    end: Instant::now() + MAX_LIFETIME,
                };
                // A broken client only ends its own connection.
                let _ = serve_connection(&dir, stream);
            }
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::UserRecord;
    use std::os::unix::net::UnixStream;

    fn dir() -> Directory {
        Directory {
            users: vec![UserRecord::new("alice", 2_000_300_000, Some("Alice"))],
            ..Directory::default()
        }
    }

    const REQ: &[u8] = b"{\"method\":\"io.systemd.UserDatabase.GetUserRecord\",\"parameters\":{\"userName\":\"alice\",\"service\":\"io.tuna.idbroker\"}}\0";

    #[test]
    fn answers_two_requests_on_one_connection() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let d = dir();
        let t = std::thread::spawn(move || serve_connection(&d, server));
        let mut got = Vec::new();
        for _ in 0..2 {
            client.write_all(REQ).unwrap();
            let mut r = BufReader::new(&client);
            let mut msg = Vec::new();
            r.read_until(0, &mut msg).unwrap();
            got.push(msg);
        }
        drop(client);
        t.join().unwrap().unwrap();
        assert_eq!(got[0], got[1]);
        let text = String::from_utf8(got[0].clone()).unwrap();
        assert!(text.ends_with('\0'));
        assert!(text.contains("\"userName\":\"alice\""), "{text}");
    }

    #[test]
    fn rejects_oversized_request() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let d = dir();
        let t = std::thread::spawn(move || serve_connection(&d, server));
        client.write_all(&vec![b'x'; MAX_REQUEST + 1]).unwrap();
        drop(client);
        let e = t.join().unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn truncated_message_is_an_error() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let d = dir();
        let t = std::thread::spawn(move || serve_connection(&d, server));
        client.write_all(b"{\"method\"").unwrap();
        drop(client);
        let e = t.join().unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn serves_over_a_listener() {
        let path = std::env::temp_dir().join(format!("tuna-userdb-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let d = Arc::new(dir());
        std::thread::spawn(move || serve(&listener, d));
        let mut c = UnixStream::connect(&path).unwrap();
        c.write_all(REQ).unwrap();
        let mut msg = Vec::new();
        BufReader::new(&c).read_until(0, &mut msg).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(String::from_utf8(msg).unwrap().contains("alice"));
    }

    #[test]
    fn connections_over_the_cap_are_closed() {
        let path =
            std::env::temp_dir().join(format!("tuna-userdb-cap-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let d = Arc::new(dir());
        std::thread::spawn(move || serve_limited(&listener, d, 1));
        // First client takes the only slot; prove it is being served.
        let mut a = UnixStream::connect(&path).unwrap();
        a.write_all(REQ).unwrap();
        let mut msg = Vec::new();
        BufReader::new(&a).read_until(0, &mut msg).unwrap();
        // Second client is closed without a reply.
        let mut b = UnixStream::connect(&path).unwrap();
        let mut rest = Vec::new();
        assert_eq!(b.read_to_end(&mut rest).unwrap(), 0);
        // Freeing the slot lets a new client in.
        drop(a);
        let mut ok = false;
        for _ in 0..50 {
            let mut c = UnixStream::connect(&path).unwrap();
            // A connection refused over the cap may reset or break the pipe.
            let served = c.write_all(REQ).is_ok()
                && BufReader::new(&c)
                    .read_until(0, &mut Vec::new())
                    .is_ok_and(|n| n > 0);
            if served {
                ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&path);
        assert!(ok);
    }
}
