//! The helper's rules and server, against a fake key.
#![allow(clippy::unwrap_used)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use tuna_auth_proto::Secret;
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
}

impl FakeKey {
    fn new(retries: u8) -> Self {
        Self {
            keys: 1,
            retries,
            ..Self::default()
        }
    }

    fn try_pin(&self, pin: &Secret) -> Result<(), Failure> {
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
        Ok(self.retries)
    }
    fn has_credential(&self, id: &[u8]) -> Result<bool, Failure> {
        Ok(id == b"cred")
    }
    fn make_credential(&self, pin: &Secret, _: &[u8], _: &[u8; 32]) -> Result<Vec<u8>, Failure> {
        self.try_pin(pin)?;
        Ok(vec![7; 100])
    }
    fn get_assertion(&self, pin: &Secret, id: &[u8], _: &[u8; 32]) -> Result<Assertion, Failure> {
        self.try_pin(pin)?;
        Ok(Assertion {
            credential_id: id.to_vec(),
            authenticator_data: vec![1; 37],
            signature: vec![2; 64],
        })
    }
    fn cancel(&self) {
        *self.cancelled.lock().unwrap() = true;
        self.wake.notify_all();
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
    // A key without the credential is not sent the PIN.
    let key = FakeKey::new(8);
    for request in [get("1234", b"other"), probe(Some(b"other"))] {
        assert_eq!(run(&key, "other", &request), Reply::Failed(Failure::NoKey));
    }
    assert_eq!(key.tries(), 0);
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

#[test]
fn a_peer_hanging_up_cancels_the_operation() {
    let (started, starts) = mpsc::channel();
    let key = FakeKey {
        wait_for_touch: true,
        started: Some(started),
        ..FakeKey::new(8)
    };
    let lock = lock_path("hangup");
    let (mut client, server) = UnixStream::pair().unwrap();
    send(&mut client, &make());
    std::thread::scope(|s| {
        let backend = Backend {
            key: &key,
            lock: &lock,
        };
        let served = s.spawn(move || serve(server, me(), Some(backend)));
        starts.recv_timeout(Duration::from_secs(10)).unwrap();
        client.shutdown(Shutdown::Both).unwrap();
        served.join().unwrap().unwrap();
    });
    assert!(*key.cancelled.lock().unwrap());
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
