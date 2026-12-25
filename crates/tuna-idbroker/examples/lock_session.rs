//! For tests/container/sssd-vm-guest.sh: ask logind to lock the sessions of one
//! user with the broker's own code, there being no sign-in backend yet. The
//! test runs it in place of the broker, under the shipped unit.

use std::thread;
use std::time::Duration;

use tuna_idbroker::logind::LogindLock;
use tuna_idbroker::session::ScreenLock;

fn main() -> std::io::Result<()> {
    let login = std::env::args()
        .nth(1)
        .ok_or(std::io::ErrorKind::InvalidInput)?;
    let lock = LogindLock::system()?;
    lock.lock_session(&login);
    // The request goes out on the lock's own thread.
    thread::sleep(Duration::from_secs(5));
    Ok(())
}
