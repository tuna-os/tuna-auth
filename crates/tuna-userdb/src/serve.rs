//! Varlink framing and the Unix socket server for `io.systemd.UserDatabase`.
//!
//! Messages are JSON texts terminated by a NUL byte. [`serve_connection`]
//! reads requests from any stream and writes the replies from
//! [`Directory::handle`]; [`serve`] runs it for every client of a listener.

use crate::varlink::Directory;
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
/// Most of those slots one non-root UID may hold.
pub const MAX_PER_PEER: usize = 16;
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

/// Connection slots in use, counted by peer UID.
#[derive(Clone, Default)]
struct Slots(Arc<Mutex<HashMap<u32, usize>>>);

impl Slots {
    fn counts(&self) -> MutexGuard<'_, HashMap<u32, usize>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A slot for `uid`, unless `max` are in use in all, or `uid` is not root
    /// and already holds `per_peer`.
    fn acquire(&self, uid: u32, max: usize, per_peer: usize) -> Option<Slot> {
        let mut counts = self.counts();
        let held = counts.get(&uid).copied().unwrap_or(0);
        if counts.values().sum::<usize>() >= max || (uid != 0 && held >= per_peer) {
            return None;
        }
        counts.insert(uid, held + 1);
        Some(Slot(self.clone(), uid))
    }
}

/// Frees a connection slot when dropped.
struct Slot(Slots, u32);

impl Drop for Slot {
    fn drop(&mut self) {
        let mut counts = self.0.counts();
        if let Some(n) = counts.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.1);
            }
        }
    }
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    rustix::net::sockopt::socket_peercred(s)
        .ok()
        .map(|c| c.uid.as_raw())
}

/// Accept clients on `listener` forever, one thread each, at most
/// [`MAX_CONNECTIONS`] at a time and [`MAX_PER_PEER`] for one non-root UID.
/// Returns only on an accept error.
pub fn serve(listener: &UnixListener, dir: Arc<Directory>) -> io::Result<()> {
    serve_limited(listener, dir, MAX_CONNECTIONS)
}

fn serve_limited(listener: &UnixListener, dir: Arc<Directory>, max: usize) -> io::Result<()> {
    let slots = Slots::default();
    loop {
        let (stream, _) = listener.accept()?;
        // No credentials, or over a cap: drop (close) the connection.
        let Some(slot) = peer_uid(&stream).and_then(|uid| slots.acquire(uid, max, MAX_PER_PEER))
        else {
            continue;
        };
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

    #[test]
    fn slots_are_limited_per_peer_and_in_all() {
        let slots = Slots::default();
        let a = slots.acquire(1000, 3, 2);
        let b = slots.acquire(1000, 3, 2);
        assert!(a.is_some() && b.is_some());
        assert!(slots.acquire(1000, 3, 2).is_none());
        let c = slots.acquire(1001, 3, 2);
        assert!(c.is_some());
        assert!(slots.acquire(1002, 3, 2).is_none(), "total cap");
        drop(a);
        assert!(slots.acquire(1000, 3, 2).is_some());
        // Root is bounded by the total only.
        let root = Slots::default();
        let held: Vec<_> = (0..4).filter_map(|_| root.acquire(0, 3, 1)).collect();
        assert_eq!(held.len(), 3);
    }

    #[test]
    fn one_peer_cannot_take_every_slot() {
        let path =
            std::env::temp_dir().join(format!("tuna-userdb-peer-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let d = Arc::new(dir());
        std::thread::spawn(move || serve(&listener, d));
        let served = |c: &mut UnixStream| {
            c.write_all(REQ).is_ok()
                && BufReader::new(c)
                    .read_until(0, &mut Vec::new())
                    .is_ok_and(|n| n > 0)
        };
        let mut held = Vec::new();
        for _ in 0..16 {
            let mut c = UnixStream::connect(&path).unwrap();
            assert!(served(&mut c));
            held.push(c);
        }
        let mut over = UnixStream::connect(&path).unwrap();
        let answered = served(&mut over);
        let _ = std::fs::remove_file(&path);
        // Root is not limited per peer.
        assert_eq!(answered, rustix::process::geteuid().is_root());
    }
}
