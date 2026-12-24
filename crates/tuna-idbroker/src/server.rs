//! Accept loop for the PAM socket: peer check, a bounded number of
//! concurrent transactions, timeouts.

use std::io::{self, Read};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tuna_auth_proto::Verdict;

use crate::log;
use crate::pam::{Broker, peer_allowed, read_begin};

/// Concurrent PAM transactions. A login screen, a lock screen and a few
/// `sudo` prompts at once is the normal ceiling.
pub const MAX_CONCURRENT: usize = 16;
/// Longest wait for the whole `Begin` frame, which the shim sends as soon as
/// it connects.
pub const BEGIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait, per read, for the person to answer a prompt, or for the shim.
pub const READ_TIMEOUT: Duration = Duration::from_secs(600);
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    rustix::net::sockopt::socket_peercred(s)
        .ok()
        .map(|c| c.uid.as_raw())
}

/// Reads that must all finish by `end`: a socket's own timeout restarts with
/// every read, so a peer sending a byte at a time would never reach it.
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

/// One accepted connection, with its timeouts.
pub fn transaction(broker: &Broker, stream: &mut UnixStream) -> io::Result<Verdict> {
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let begin = read_begin(&mut Deadline {
        stream,
        end: Instant::now() + BEGIN_TIMEOUT,
    })?;
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    broker.answer(stream, &begin)
}

/// Serve the PAM socket until the listener fails.
pub fn serve_pam(listener: UnixListener, broker: Arc<Broker>) -> io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for conn in listener.incoming() {
        let mut stream = match conn {
            Ok(s) => s,
            Err(e) => {
                log::warn(&format!("pam: accept: {e}"));
                continue;
            }
        };
        match peer_uid(&stream) {
            Some(uid) if peer_allowed(uid) => {}
            other => {
                log::warn(&format!("pam: refused peer uid {other:?}"));
                continue;
            }
        }
        if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT {
            active.fetch_sub(1, Ordering::SeqCst);
            log::warn("pam: too many concurrent transactions; refusing");
            continue;
        }
        let slot = Slot(active.clone());
        let broker = broker.clone();
        let spawned = thread::Builder::new().name("pam".into()).spawn(move || {
            let _slot = slot;
            if let Err(e) = transaction(&broker, &mut stream) {
                log::warn(&format!("pam: transaction ended without a verdict: {e}"));
            }
        });
        if let Err(e) = spawned {
            log::error(&format!("pam: cannot start a thread: {e}"));
        }
    }
    Ok(())
}
