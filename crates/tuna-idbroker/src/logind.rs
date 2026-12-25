//! Locking a user's sessions: logind's `LockSession` over the system bus.
//!
//! [`LogindLock`] only notes the login and returns; a thread of its own talks
//! to the bus. Requests that wait for it are merged by login, so a slow bus
//! and a decision repeated on every tick cannot pile them up. A request that
//! fails is dropped: the next tick decides, and asks, again.
//!
//! The broker's user needs the polkit rule in `dist/polkit-1`.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use zbus::OwnedVariant;
use zbus::{Connection, OwnedObjectPath, block_on};
use zruntime::SharedRuntime;

use crate::log;
use crate::session::ScreenLock;

/// For connecting to the bus, and for each call on it.
const TIMEOUT: Duration = Duration::from_secs(10);
const LOGIND: &str = "org.freedesktop.login1";
const PATH: &str = "/org/freedesktop/login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";

/// A login session, as logind lists it.
#[derive(Debug)]
pub struct Session {
    pub id: String,
    pub user: String,
    /// Empty for a session without a seat, such as one over SSH.
    pub seat: String,
}

/// What `ListSessions` does not tell about a session.
#[derive(Debug)]
pub struct Properties {
    /// `online`, `active` or `closing`.
    pub state: String,
    /// `user`, `greeter`, `manager` and so on.
    pub class: String,
    /// The `Type` property: `wayland`, `x11`, `tty` and so on.
    pub kind: String,
}

/// What is asked of logind.
pub trait Logind {
    fn sessions(&self) -> Result<Vec<Session>, String>;
    fn properties(&self, id: &str) -> Result<Properties, String>;
    fn lock(&self, id: &str) -> Result<(), String>;
}

/// logind on the system bus.
#[derive(Debug)]
pub struct SystemBus(Connection);

impl SystemBus {
    pub fn connect() -> Result<Self, String> {
        let connect = zbus::connection::Builder::system()
            .method_timeout(TIMEOUT)
            .build();
        block_on(async {
            SharedRuntime::current()?
                .timeout(TIMEOUT, connect)
                .await
                .map_err(io::Error::from)?
        })
        .map(SystemBus)
        .map_err(|e| e.to_string())
    }

    /// Call a method of logind's manager, and wait for the reply.
    fn call<B>(&self, method: &str, body: &B) -> zbus::Result<zbus::Message>
    where
        B: serde::Serialize + zbus::DynamicType,
    {
        block_on(
            self.0
                .call_method(Some(LOGIND), PATH, Some(MANAGER), method, body),
        )
    }
}

impl Logind for SystemBus {
    fn sessions(&self) -> Result<Vec<Session>, String> {
        // Id, UID, user name, seat and object path.
        type Listed = Vec<(String, u32, String, String, OwnedObjectPath)>;
        let listed: Listed = self
            .call("ListSessions", &())
            .and_then(|reply| reply.body().deserialize())
            .map_err(|e| e.to_string())?;
        Ok(listed
            .into_iter()
            .map(|(id, _, user, seat, _)| Session { id, user, seat })
            .collect())
    }

    fn properties(&self, id: &str) -> Result<Properties, String> {
        let path: OwnedObjectPath = self
            .call("GetSession", &id)
            .and_then(|reply| reply.body().deserialize())
            .map_err(|e| e.to_string())?;
        let mut all: HashMap<String, OwnedVariant> = block_on(self.0.call_method(
            Some(LOGIND),
            path.as_str(),
            Some("org.freedesktop.DBus.Properties"),
            "GetAll",
            &"org.freedesktop.login1.Session",
        ))
        .and_then(|reply| reply.body().deserialize())
        .map_err(|e| e.to_string())?;
        let mut text = |name: &str| {
            all.remove(name)
                .and_then(|value| String::try_from(value).ok())
                .ok_or_else(|| format!("session without {name}"))
        };
        Ok(Properties {
            state: text("State")?,
            class: text("Class")?,
            kind: text("Type")?,
        })
    }

    fn lock(&self, id: &str) -> Result<(), String> {
        match self.call("LockSession", &id) {
            Ok(_) => Ok(()),
            // A session without a screen, such as that of `user@.service`.
            Err(zbus::Error::MethodError(name, _, _))
                if name.as_str() == "org.freedesktop.DBus.Error.NotSupported" =>
            {
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

/// logind on the system bus, connected anew for each call.
#[derive(Debug)]
pub struct OnDemand;

impl Logind for OnDemand {
    fn sessions(&self) -> Result<Vec<Session>, String> {
        SystemBus::connect()?.sessions()
    }

    fn properties(&self, id: &str) -> Result<Properties, String> {
        SystemBus::connect()?.properties(id)
    }

    fn lock(&self, id: &str) -> Result<(), String> {
        SystemBus::connect()?.lock(id)
    }
}

#[derive(Debug, Default)]
struct Queue {
    /// Lowercased logins.
    logins: BTreeSet<String>,
    closed: bool,
}

#[derive(Debug, Default)]
struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
}

impl Shared {
    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for logins to lock; `None` once the [`LogindLock`] is gone.
    fn next(&self) -> Option<BTreeSet<String>> {
        let mut queue = self
            .changed
            .wait_while(self.queue(), |q| q.logins.is_empty() && !q.closed)
            .unwrap_or_else(PoisonError::into_inner);
        (!queue.closed).then(|| std::mem::take(&mut queue.logins))
    }
}

/// The [`ScreenLock`] that asks logind.
#[derive(Debug)]
pub struct LogindLock(Arc<Shared>);

impl LogindLock {
    /// Lock through logind on the system bus.
    pub fn system() -> io::Result<Self> {
        Self::spawn(SystemBus::connect)
    }

    /// Start the thread. `connect` is called anew for each batch of requests.
    pub fn spawn<L: Logind>(
        mut connect: impl FnMut() -> Result<L, String> + Send + 'static,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let theirs = shared.clone();
        thread::Builder::new().name("lock".into()).spawn(move || {
            while let Some(logins) = theirs.next() {
                // A panic below must not end all locking.
                let done = panic::catch_unwind(AssertUnwindSafe(|| {
                    lock_all(&mut connect, &logins);
                }));
                if done.is_err() {
                    log::warn("locking sessions panicked");
                }
            }
        })?;
        Ok(LogindLock(shared))
    }
}

impl ScreenLock for LogindLock {
    fn lock_session(&self, login: &str) {
        self.0.queue().logins.insert(login.to_lowercase());
        self.0.changed.notify_one();
    }
}

impl Drop for LogindLock {
    fn drop(&mut self) {
        self.0.queue().closed = true;
        self.0.changed.notify_one();
    }
}

/// Lock every session of each of `logins`, which are lowercase.
fn lock_all<L: Logind>(connect: &mut impl FnMut() -> Result<L, String>, logins: &BTreeSet<String>) {
    let listed = connect().and_then(|logind| Ok((logind.sessions()?, logind)));
    let (sessions, logind) = match listed {
        Ok(l) => l,
        Err(e) => {
            log::warn(&format!("cannot list sessions to lock {logins:?}: {e}"));
            return;
        }
    };
    for session in sessions {
        if logins.contains(&session.user.to_lowercase())
            && let Err(e) = logind.lock(&session.id)
        {
            log::warn(&format!(
                "cannot lock session {:?} of {:?}: {e}",
                session.id, session.user
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Instant;

    const LONG: Duration = Duration::from_secs(10);

    /// A logind with these sessions, which reports what it is asked to lock.
    #[derive(Clone)]
    struct Fake(Sender<String>);

    impl Logind for Fake {
        fn sessions(&self) -> Result<Vec<Session>, String> {
            let session = |id: &str, user: &str| Session {
                id: id.into(),
                user: user.into(),
                seat: String::new(),
            };
            Ok(vec![
                session("1", "alice@example.org"),
                session("2", "bob"),
                session("3", "Alice@Example.org"),
                session("broken", "carol"),
                session("4", "carol"),
                session("5", "alice@example.org.evil"),
            ])
        }

        fn properties(&self, _: &str) -> Result<Properties, String> {
            Err("locking asks for none".into())
        }

        fn lock(&self, id: &str) -> Result<(), String> {
            if id == "broken" {
                return Err("gone".into());
            }
            self.0.send(id.into()).unwrap();
            Ok(())
        }
    }

    fn fake() -> (LogindLock, Receiver<String>) {
        let (sent, locked) = channel();
        let lock = LogindLock::spawn(move || Ok(Fake(sent.clone()))).unwrap();
        (lock, locked)
    }

    fn next(locked: &Receiver<String>) -> String {
        locked.recv_timeout(LONG).unwrap()
    }

    #[test]
    fn every_session_of_that_user_is_locked_and_no_other() {
        let (lock, locked) = fake();
        lock.lock_session("ALICE@example.ORG");
        assert_eq!([next(&locked), next(&locked)], ["1", "3"]);
        // Nobody, then somebody whose first session fails.
        lock.lock_session("nobody");
        lock.lock_session("carol");
        assert_eq!(next(&locked), "4");
        assert!(locked.try_recv().is_err());
    }

    #[test]
    fn a_stuck_bus_neither_blocks_the_caller_nor_piles_up_requests() {
        let (sent, locked) = channel();
        let (connecting, attempts) = channel();
        let (release, stuck) = channel::<()>();
        let lock = LogindLock::spawn(move || {
            connecting.send(()).unwrap();
            stuck.recv_timeout(LONG).unwrap();
            Ok(Fake(sent.clone()))
        })
        .unwrap();
        lock.lock_session("bob");
        attempts.recv_timeout(LONG).unwrap();
        let before = Instant::now();
        for _ in 0..1000 {
            lock.lock_session("Bob");
            lock.lock_session("bob");
        }
        assert!(before.elapsed() < Duration::from_secs(5));
        release.send(()).unwrap();
        release.send(()).unwrap();
        // The first request, then all the others as one.
        assert_eq!([next(&locked), next(&locked)], ["2", "2"]);
        attempts.recv_timeout(LONG).unwrap();
        drop(lock);
        assert!(locked.recv_timeout(LONG).is_err());
    }

    #[test]
    fn a_bus_that_cannot_be_reached_is_tried_again() {
        let (sent, locked) = channel();
        let (failed, failure) = channel();
        let mut first = true;
        let lock = LogindLock::spawn(move || {
            if std::mem::take(&mut first) {
                failed.send(()).unwrap();
                return Err("no bus".into());
            }
            Ok(Fake(sent.clone()))
        })
        .unwrap();
        lock.lock_session("bob");
        failure.recv_timeout(LONG).unwrap();
        lock.lock_session("bob");
        assert_eq!(next(&locked), "2");
    }
}
