//! Unix socket server for `tuna-idtasks`.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::home::{EnsureHomeOutcome, HomeConfig, HomeError, System, ensure_home};
use crate::protocol::{
    EnsureHomeRequest, MAX_ERR_LEN, TaskErrorCode, TaskReply, read_frame, write_frame,
};

/// Maximum concurrent clients served at once.
pub const MAX_CONNECTIONS: usize = 64;
/// How long a client may stay silent before the connection is dropped.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest a single connection may live.
pub const MAX_LIFETIME: Duration = Duration::from_secs(120);

/// Shared state for serving `EnsureHome` requests.
#[derive(Debug)]
pub struct HomeService {
    pub config: HomeConfig,
    pub sys: Arc<dyn System + Send + Sync>,
    lock: Mutex<()>,
}

impl HomeService {
    pub fn new(config: HomeConfig, sys: Arc<dyn System + Send + Sync>) -> Self {
        Self {
            config,
            sys,
            lock: Mutex::new(()),
        }
    }

    /// Execute one [`EnsureHomeRequest`] serialized against other clients.
    pub fn handle(&self, req: &EnsureHomeRequest) -> Result<EnsureHomeOutcome, HomeError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| HomeError::Io(io::Error::other("service lock poisoned")))?;
        ensure_home(&self.config, self.sys.as_ref(), req)
    }
}

fn truncate_err_msg(s: &str) -> String {
    let mut end = s.len().min(MAX_ERR_LEN);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].replace('\0', " ")
}

fn reply_for(res: Result<EnsureHomeOutcome, HomeError>) -> TaskReply {
    match res {
        Ok(outcome) => TaskReply::Ok(outcome),
        Err(e) => TaskReply::Err {
            code: e.code(),
            message: truncate_err_msg(&e.to_string()),
        },
    }
}

/// Serve framed requests from `stream` until clean EOF or protocol/I/O error.
pub fn serve_connection<S: Read + Write>(svc: &HomeService, mut stream: S) -> io::Result<()> {
    loop {
        let Some(frame) = read_frame(&mut stream)? else {
            return Ok(());
        };
        let req = match EnsureHomeRequest::decode(&frame) {
            Ok(r) => r,
            Err(e) => {
                let err_reply = TaskReply::Err {
                    code: TaskErrorCode::InvalidRequest,
                    message: truncate_err_msg(&e.to_string()),
                };
                if let Ok(bytes) = err_reply.encode() {
                    let _ = write_frame(&mut stream, &bytes);
                    let _ = stream.flush();
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        };
        let reply = reply_for(svc.handle(&req));
        let bytes = reply
            .encode()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_frame(&mut stream, &bytes)?;
        stream.flush()?;
    }
}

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

/// Accept clients on `listener` forever, one thread each, at most
/// [`MAX_CONNECTIONS`] at a time. Only root and `broker_uid` are served, by
/// `SO_PEERCRED`, whatever the socket's mode allows. Returns only on an accept error.
pub fn serve(listener: &UnixListener, svc: Arc<HomeService>, broker_uid: u32) -> io::Result<()> {
    serve_limited(listener, svc, broker_uid, MAX_CONNECTIONS)
}

fn serve_limited(
    listener: &UnixListener,
    svc: Arc<HomeService>,
    broker_uid: u32,
    max: usize,
) -> io::Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    loop {
        let (stream, _) = listener.accept()?;
        // Before the slot count: a refused peer must not take one.
        match peer_uid(&stream) {
            Some(uid) if uid == 0 || uid == broker_uid => {}
            other => {
                eprintln!("tuna-idtasks: refused peer uid {other:?}");
                continue;
            }
        }
        if active.fetch_add(1, Ordering::SeqCst) >= max {
            active.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let slot = Slot(Arc::clone(&active));
        let svc = Arc::clone(&svc);
        let _ = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            if stream.set_read_timeout(Some(IDLE_TIMEOUT)).is_ok()
                && stream.set_write_timeout(Some(IDLE_TIMEOUT)).is_ok()
            {
                let stream = Deadline {
                    inner: stream,
                    end: Instant::now() + MAX_LIFETIME,
                };
                let _ = serve_connection(&svc, stream);
            }
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::protocol::{TaskError, client_ensure_home};
    use std::fs;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use tuna_userdb::UID_MIN;

    #[derive(Debug, Default)]
    struct NoopSystem;

    impl System for NoopSystem {
        fn lchown(&self, _path: &std::path::Path, _uid: u32, _gid: u32) -> io::Result<()> {
            Ok(())
        }
        fn relabel(&self, _path: &std::path::Path) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn serves_ensure_home_over_listener() {
        let dir = std::env::temp_dir().join(format!("tuna-idtasks-srv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home_root = dir.join("home");
        fs::create_dir_all(&home_root).unwrap();
        let sock: PathBuf = dir.join("tasks.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let svc = Arc::new(HomeService::new(
            HomeConfig {
                home_root: home_root.clone(),
                skel_dir: None,
                uid_range: UID_MIN..=UID_MIN + 10,
            },
            Arc::new(NoopSystem),
        ));
        let me = rustix::process::geteuid().as_raw();
        std::thread::spawn(move || serve(&listener, svc, me));

        let mut client = UnixStream::connect(&sock).unwrap();
        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        assert_eq!(
            client_ensure_home(&mut client, &req).unwrap(),
            EnsureHomeOutcome::Created
        );
        assert!(home_root.join("alice").is_dir());

        // Remote error for out-of-range UID is reported cleanly on the same connection.
        let bad_req = EnsureHomeRequest {
            user_name: "root".into(),
            uid: 0,
            gid: 0,
        };
        assert!(matches!(
            client_ensure_home(&mut client, &bad_req),
            Err(TaskError::Remote {
                code: TaskErrorCode::PermissionDenied,
                ..
            })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn connections_over_cap_are_closed() {
        let dir = std::env::temp_dir().join(format!("tuna-idtasks-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home_root = dir.join("home");
        fs::create_dir_all(&home_root).unwrap();
        let sock: PathBuf = dir.join("tasks.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let svc = Arc::new(HomeService::new(
            HomeConfig {
                home_root,
                skel_dir: None,
                uid_range: UID_MIN..=UID_MIN + 10,
            },
            Arc::new(NoopSystem),
        ));
        let me = rustix::process::geteuid().as_raw();
        std::thread::spawn(move || serve_limited(&listener, svc, me, 1));

        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        let mut a = UnixStream::connect(&sock).unwrap();
        assert_eq!(
            client_ensure_home(&mut a, &req).unwrap(),
            EnsureHomeOutcome::Created
        );

        let mut b = UnixStream::connect(&sock).unwrap();
        let mut rest = Vec::new();
        assert_eq!(b.read_to_end(&mut rest).unwrap(), 0);

        drop(a);
        let req_c = EnsureHomeRequest {
            user_name: "bob".into(),
            uid: UID_MIN + 1,
            gid: UID_MIN + 1,
        };
        let mut ok = false;
        for _ in 0..50 {
            let mut c = UnixStream::connect(&sock).unwrap();
            if client_ensure_home(&mut c, &req_c).is_ok() {
                ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(ok);
    }

    #[test]
    fn a_peer_that_is_neither_root_nor_the_broker_is_refused() {
        let dir = std::env::temp_dir().join(format!("tuna-idtasks-peer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let home_root = dir.join("home");
        fs::create_dir_all(&home_root).unwrap();
        let sock: PathBuf = dir.join("tasks.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let svc = Arc::new(HomeService::new(
            HomeConfig {
                home_root: home_root.clone(),
                skel_dir: None,
                uid_range: UID_MIN..=UID_MIN + 10,
            },
            Arc::new(NoopSystem),
        ));
        let me = rustix::process::geteuid().as_raw();
        std::thread::spawn(move || serve(&listener, svc, me + 1));

        let req = EnsureHomeRequest {
            user_name: "alice".into(),
            uid: UID_MIN,
            gid: UID_MIN,
        };
        let mut c = UnixStream::connect(&sock).unwrap();
        let res = client_ensure_home(&mut c, &req);
        let created = home_root.join("alice").exists();
        let _ = fs::remove_dir_all(&dir);
        // Root is always allowed.
        assert_eq!(res.is_ok(), me == 0, "{res:?}");
        assert_eq!(created, me == 0);
    }
}
