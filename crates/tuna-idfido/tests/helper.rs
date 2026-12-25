//! The helper's rules and server, against a fake key.
#![allow(clippy::unwrap_used)]

use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use tuna_auth_passkey::{MAX_AUTH_DATA_LEN, MAX_CREDENTIAL_ID_LEN};
use tuna_auth_proto::Secret;
use tuna_idfido::protocol::MAX_SIGNATURE_LEN;
use tuna_idfido::{
    Assertion, Backend, Failure, Key, Reply, Request, handle, read_frame, serve, write_frame,
};

#[derive(Default)]
struct FakeKey {
    keys: usize,
    no_pin: bool,
    retries: u8,
    /// A PIN operation waits for `cancel`, as a key waiting for a touch.
    wait_for_touch: bool,
    pin_tries: AtomicUsize,
    cancelled: Mutex<bool>,
    wake: Condvar,
    /// Told when a PIN operation starts.
    started: Option<mpsc::Sender<()>>,
    /// The lock file to probe during `pin_retries` and each PIN operation.
    lock: Option<PathBuf>,
    /// Whether the lock was held at each of those probes.
    held: Mutex<Vec<bool>>,
    /// Set during `pin_retries`, as by a peer that hangs up just then.
    hang_up: Option<Arc<AtomicBool>>,
    /// Returned by `make_credential` in place of the usual data.
    made: Option<Vec<u8>>,
    /// Returned by `get_assertion` in place of the usual assertion.
    asserted: Option<Assertion>,
    panics: bool,
}

impl FakeKey {
    fn new(retries: u8) -> Self {
        Self {
            keys: 1,
            retries,
            ..Self::default()
        }
    }

    fn observe_lock(&self) {
        if let Some(path) = &self.lock {
            let file = File::options().write(true).open(path).unwrap();
            let held = matches!(file.try_lock(), Err(TryLockError::WouldBlock));
            self.held.lock().unwrap().push(held);
        }
    }

    fn try_pin(&self, pin: &Secret) -> Result<(), Failure> {
        self.observe_lock();
        assert!(!self.panics, "the fake key panics");
        self.pin_tries.fetch_add(1, Ordering::SeqCst);
        if let Some(started) = &self.started {
            started.send(()).unwrap();
        }
        if self.wait_for_touch {
            let guard = self.cancelled.lock().unwrap();
            let (guard, timeout) = self
                .wake
                .wait_timeout_while(guard, Duration::from_secs(10), |c| !*c)
                .unwrap();
            drop(guard);
            return Err(if timeout.timed_out() {
                Failure::TouchTimeout
            } else {
                Failure::Cancelled
            });
        }
        if pin.expose() == b"1234" {
            Ok(())
        } else {
            Err(Failure::WrongPin)
        }
    }

    fn tries(&self) -> usize {
        self.pin_tries.load(Ordering::SeqCst)
    }
}

impl Key for FakeKey {
    fn connected(&self) -> Result<usize, Failure> {
        Ok(self.keys)
    }
    fn pin_set(&self) -> Result<bool, Failure> {
        Ok(!self.no_pin)
    }
    fn pin_retries(&self) -> Result<u8, Failure> {
        self.observe_lock();
        if let Some(cancelled) = &self.hang_up {
            cancelled.store(true, Ordering::SeqCst);
        }
        Ok(self.retries)
    }
    fn has_credential(&self, id: &[u8]) -> Result<bool, Failure> {
        Ok(id == b"cred")
    }
    fn make_credential(&self, pin: &Secret, _: &[u8], _: &[u8; 32]) -> Result<Vec<u8>, Failure> {
        self.try_pin(pin)?;
        Ok(self.made.clone().unwrap_or_else(|| vec![7; 100]))
    }
    fn get_assertion(&self, pin: &Secret, id: &[u8], _: &[u8; 32]) -> Result<Assertion, Failure> {
        self.try_pin(pin)?;
        Ok(self.asserted.clone().unwrap_or_else(|| assertion(id)))
    }
    fn cancel(&self) {
        *self.cancelled.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

fn assertion(credential_id: &[u8]) -> Assertion {
    Assertion {
        credential_id: credential_id.to_vec(),
        authenticator_data: vec![1; 37],
        signature: vec![2; 64],
    }
}

fn lock_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("tuna-idfido-{name}-{}", std::process::id()))
}

fn get(pin: &str, credential_id: &[u8]) -> Request {
    Request::GetAssertion {
        pin: pin.into(),
        credential_id: credential_id.to_vec(),
        client_data_hash: [3; 32],
    }
}

fn make() -> Request {
    Request::MakeCredential {
        pin: "1234".into(),
        user_handle: vec![9; 16],
        client_data_hash: [3; 32],
    }
}

fn run(key: &FakeKey, name: &str, request: &Request) -> Reply {
    let lock = lock_path(name);
    let backend = Backend { key, lock: &lock };
    handle(backend, &AtomicBool::new(false), request)
}

fn probe(credential_id: Option<&[u8]>) -> Request {
    Request::Probe {
        credential_id: credential_id.map(<[u8]>::to_vec),
    }
}

#[test]
fn a_usable_key_is_probed_and_used() {
    let key = FakeKey::new(8);
    assert_eq!(
        run(&key, "ok", &probe(Some(b"cred"))),
        Reply::Probed { pin_retries: 8 }
    );
    assert_eq!(key.tries(), 0);
    assert!(matches!(run(&key, "ok", &make()), Reply::Made { .. }));
    assert!(matches!(
        run(&key, "ok", &get("1234", b"cred")),
        Reply::Assertion(_)
    ));
    assert_eq!(
        run(&key, "ok", &get("0000", b"cred")),
        Reply::Failed(Failure::WrongPin)
    );
}

#[test]
fn no_pin_is_tried_at_the_floor() {
    for retries in [0, 1, 3, 4] {
        let key = FakeKey::new(retries);
        let expected = match retries {
            0 => Some(Failure::Blocked),
            1..=3 => Some(Failure::PinFloor),
            _ => None,
        };
        for request in [get("1234", b"cred"), make(), probe(None)] {
            let reply = run(&key, "floor", &request);
            match expected {
                Some(failure) => assert_eq!(reply, Reply::Failed(failure), "{retries}"),
                None => assert!(!matches!(reply, Reply::Failed(_)), "{reply:?}"),
            }
        }
        assert_eq!(key.tries(), if retries == 4 { 2 } else { 0 });
    }
}

#[test]
fn an_unusable_key_is_refused_without_trying_the_pin() {
    let cases = [
        (
            FakeKey {
                keys: 0,
                ..FakeKey::new(8)
            },
            Failure::NoKey,
        ),
        (
            FakeKey {
                keys: 2,
                ..FakeKey::new(8)
            },
            Failure::MultipleKeys,
        ),
        (
            FakeKey {
                no_pin: true,
                ..FakeKey::new(8)
            },
            Failure::NoPin,
        ),
    ];
    for (key, failure) in cases {
        for request in [get("1234", b"cred"), make(), probe(None)] {
            assert_eq!(run(&key, "unusable", &request), Reply::Failed(failure));
        }
        assert_eq!(key.tries(), 0);
    }
}

#[test]
fn another_keys_pin_state_is_not_reported() {
    let no_pin = FakeKey {
        no_pin: true,
        ..FakeKey::new(8)
    };
    let usable = FakeKey::new(8);
    for key in [usable, no_pin, FakeKey::new(3), FakeKey::new(0)] {
        for request in [get("1234", b"other"), probe(Some(b"other"))] {
            assert_eq!(run(&key, "other", &request), Reply::Failed(Failure::NoKey));
        }
        assert_eq!(key.tries(), 0);
    }
}

#[test]
fn the_keys_are_counted_before_one_is_asked_for_the_credential() {
    let key = FakeKey {
        keys: 2,
        ..FakeKey::new(8)
    };
    for request in [get("1234", b"other"), probe(Some(b"other"))] {
        assert_eq!(
            run(&key, "count", &request),
            Reply::Failed(Failure::MultipleKeys)
        );
    }
}

#[test]
fn a_held_lock_answers_busy() {
    let key = FakeKey::new(8);
    let held = File::create(lock_path("busy")).unwrap();
    held.lock().unwrap();
    for request in [get("1234", b"cred"), make()] {
        assert_eq!(run(&key, "busy", &request), Reply::Failed(Failure::Busy));
    }
    assert_eq!(key.tries(), 0);
    drop(held);
    assert!(matches!(run(&key, "busy", &make()), Reply::Made { .. }));
}

#[test]
fn the_lock_is_held_from_before_the_retries_are_read_until_the_pin_is_tried() {
    for (name, request) in [("held-get", get("1234", b"cred")), ("held-make", make())] {
        let key = FakeKey {
            lock: Some(lock_path(name)),
            ..FakeKey::new(8)
        };
        assert!(!matches!(run(&key, name, &request), Reply::Failed(_)));
        // At `pin_retries`, then at the operation.
        assert_eq!(*key.held.lock().unwrap(), [true, true], "{name}");
    }
}

#[test]
fn a_probe_does_not_wait_for_the_lock() {
    let held = File::create(lock_path("probe-busy")).unwrap();
    held.lock().unwrap();
    assert_eq!(
        run(&FakeKey::new(8), "probe-busy", &probe(None)),
        Reply::Probed { pin_retries: 8 }
    );
}

#[test]
fn the_lock_file_is_private_and_without_it_no_pin_is_tried() {
    let key = FakeKey::new(8);
    let path = lock_path("mode");
    run(&key, "mode", &make());
    let mode = std::fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode & 0o077, 0, "{mode:o}");
    assert_eq!(
        run(&key, "no-such-directory/lock", &make()),
        Reply::Failed(Failure::Other)
    );
    assert_eq!(key.tries(), 1);
}

#[test]
fn a_hang_up_while_the_key_is_checked_stops_the_pin_being_tried() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let key = FakeKey {
        hang_up: Some(Arc::clone(&cancelled)),
        ..FakeKey::new(8)
    };
    let lock = lock_path("late-hangup");
    let backend = Backend {
        key: &key,
        lock: &lock,
    };
    assert_eq!(
        handle(backend, &cancelled, &make()),
        Reply::Failed(Failure::Cancelled)
    );
    assert_eq!(key.tries(), 0);
}

#[test]
fn a_cancelled_request_does_not_try_the_pin() {
    let key = FakeKey::new(8);
    let lock = lock_path("cancelled");
    let backend = Backend {
        key: &key,
        lock: &lock,
    };
    assert_eq!(
        handle(backend, &AtomicBool::new(true), &make()),
        Reply::Failed(Failure::Cancelled)
    );
    assert_eq!(key.tries(), 0);
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn send(client: &mut UnixStream, request: &Request) {
    write_frame(client, &request.encode().unwrap()).unwrap();
}

#[test]
fn serves_one_request_per_connection() {
    let key = FakeKey::new(8);
    let lock = lock_path("serve");
    let (mut client, server) = UnixStream::pair().unwrap();
    send(&mut client, &get("1234", b"cred"));
    let backend = Backend {
        key: &key,
        lock: &lock,
    };
    serve(server, me(), Some(backend)).unwrap();
    let reply = Reply::decode(&read_frame(&mut client).unwrap()).unwrap();
    assert!(matches!(reply, Reply::Assertion(_)), "{reply:?}");
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0);
    assert!(!*key.cancelled.lock().unwrap());
}

#[test]
fn another_uid_is_refused() {
    let key = FakeKey::new(8);
    let lock = lock_path("peer");
    let (mut client, server) = UnixStream::pair().unwrap();
    send(&mut client, &make());
    let backend = Backend {
        key: &key,
        lock: &lock,
    };
    assert!(serve(server, me() + 1, Some(backend)).is_err());
    // Closed with the request unread: end of file or a reset, never a reply.
    assert!(matches!(client.read(&mut [0; 1]), Ok(0) | Err(_)));
    assert_eq!(key.tries(), 0);
}

/// Start an operation that waits for a touch, let `hang_up` act on the client
/// and check that the operation is cancelled and not answered.
fn cancelled_by(name: &str, hang_up: impl FnOnce(&mut UnixStream)) {
    let (started, starts) = mpsc::channel();
    let key = FakeKey {
        wait_for_touch: true,
        started: Some(started),
        ..FakeKey::new(8)
    };
    let lock = lock_path(name);
    let (mut client, server) = UnixStream::pair().unwrap();
    send(&mut client, &make());
    std::thread::scope(|s| {
        let backend = Backend {
            key: &key,
            lock: &lock,
        };
        let served = s.spawn(move || serve(server, me(), Some(backend)));
        starts.recv_timeout(Duration::from_secs(10)).unwrap();
        hang_up(&mut client);
        served.join().unwrap().unwrap();
    });
    assert!(*key.cancelled.lock().unwrap(), "{name}");
    // No reply. After a full shutdown this reads the end of the stream too.
    assert_eq!(client.read(&mut [0; 1]).unwrap(), 0, "{name}");
}

#[test]
fn a_peer_hanging_up_cancels_the_operation() {
    cancelled_by("hangup", |c| c.shutdown(Shutdown::Both).unwrap());
}

#[test]
fn a_peer_closing_its_side_cancels_the_operation() {
    cancelled_by("half-close", |c| c.shutdown(Shutdown::Write).unwrap());
}

#[test]
fn a_further_byte_from_the_peer_cancels_the_operation() {
    cancelled_by("extra-byte", |c| c.write_all(&[0]).unwrap());
}

#[test]
fn a_panicking_key_does_not_leave_the_server_waiting() {
    let (done, served) = mpsc::channel();
    let (mut client, server) = UnixStream::pair().unwrap();
    send(&mut client, &make());
    std::thread::spawn(move || {
        let key = FakeKey {
            panics: true,
            ..FakeKey::new(8)
        };
        let lock = lock_path("panic");
        let backend = Backend {
            key: &key,
            lock: &lock,
        };
        let result =
            std::panic::catch_unwind(AssertUnwindSafe(|| serve(server, me(), Some(backend))));
        done.send(result.is_err()).unwrap();
    });
    assert!(served.recv_timeout(Duration::from_secs(10)).unwrap());
}

#[test]
fn a_result_over_the_caps_is_answered_as_a_failure() {
    let good = || assertion(b"cred");
    let made = |data: Vec<u8>| {
        let key = FakeKey {
            made: Some(data),
            ..FakeKey::new(8)
        };
        (key, make())
    };
    let asserted = |assertion: Assertion| {
        let key = FakeKey {
            asserted: Some(assertion),
            ..FakeKey::new(8)
        };
        (key, get("1234", b"cred"))
    };
    let cases = [
        made(Vec::new()),
        made(vec![7; MAX_AUTH_DATA_LEN + 1]),
        asserted(Assertion {
            credential_id: Vec::new(),
            ..good()
        }),
        asserted(Assertion {
            credential_id: vec![5; MAX_CREDENTIAL_ID_LEN + 1],
            ..good()
        }),
        asserted(Assertion {
            authenticator_data: Vec::new(),
            ..good()
        }),
        asserted(Assertion {
            authenticator_data: vec![1; MAX_AUTH_DATA_LEN + 1],
            ..good()
        }),
        asserted(Assertion {
            signature: Vec::new(),
            ..good()
        }),
        asserted(Assertion {
            signature: vec![2; MAX_SIGNATURE_LEN + 1],
            ..good()
        }),
    ];
    for (key, request) in cases {
        let lock = lock_path("over-caps");
        let (mut client, server) = UnixStream::pair().unwrap();
        send(&mut client, &request);
        let backend = Backend {
            key: &key,
            lock: &lock,
        };
        serve(server, me(), Some(backend)).unwrap();
        let reply = Reply::decode(&read_frame(&mut client).unwrap()).unwrap();
        assert_eq!(reply, Reply::Failed(Failure::Other));
    }
}

#[test]
fn a_bad_frame_gets_an_error_and_touches_no_key() {
    let mut oversized = 9000u32.to_be_bytes().to_vec();
    oversized.push(0);
    let truncated = vec![0, 0, 0, 9, 1];
    let malformed = vec![0, 0, 0, 2, 1, 0x55];
    for bytes in [oversized, truncated, malformed] {
        let key = FakeKey::new(8);
        let lock = lock_path("bad");
        let (mut client, server) = UnixStream::pair().unwrap();
        client.write_all(&bytes).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let backend = Backend {
            key: &key,
            lock: &lock,
        };
        serve(server, me(), Some(backend)).unwrap();
        let reply = Reply::decode(&read_frame(&mut client).unwrap()).unwrap();
        assert_eq!(reply, Reply::Failed(Failure::Other));
        assert_eq!(key.tries(), 0);
    }
}
