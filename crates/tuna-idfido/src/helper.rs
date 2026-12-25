//! The CTAP operations and the rules for trying a PIN
//! (docs/passkey-sign-in.md, "PIN attempts").

use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use tuna_auth_proto::Secret;

use crate::protocol::{Assertion, Failure, Reply, Request};

/// A PIN is tried only with at least this many attempts left: never with 3 or
/// fewer, so that the key does not block itself.
pub const MIN_PIN_RETRIES: u8 = 4;

/// The CTAP operations on the connected security key.
///
/// A backend must act on the one key it counted in [`connected`](Key::connected)
/// and fail if that key is replaced.
pub trait Key: Sync {
    /// How many security keys are connected.
    fn connected(&self) -> Result<usize, Failure>;
    /// Whether the key has a client PIN.
    fn pin_set(&self) -> Result<bool, Failure>;
    /// The key's `pinRetries`.
    fn pin_retries(&self) -> Result<u8, Failure>;
    /// Whether the key holds this credential, asked without a PIN or a touch.
    fn has_credential(&self, credential_id: &[u8]) -> Result<bool, Failure>;
    /// Returns the authenticator data.
    fn make_credential(
        &self,
        pin: &Secret,
        user_handle: &[u8],
        client_data_hash: &[u8; 32],
    ) -> Result<Vec<u8>, Failure>;
    fn get_assertion(
        &self,
        pin: &Secret,
        credential_id: &[u8],
        client_data_hash: &[u8; 32],
    ) -> Result<Assertion, Failure>;
    /// Send `CTAPHID_CANCEL`. Called from another thread. It stays in force: an
    /// operation started afterwards must fail at once.
    fn cancel(&self);
}

/// A key and the lock that all helper processes share.
#[derive(Clone, Copy)]
pub struct Backend<'a> {
    pub key: &'a dyn Key,
    /// Lock file, the same for every helper process.
    pub lock: &'a Path,
}

impl std::fmt::Debug for Backend<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend")
            .field("lock", &self.lock)
            .finish_non_exhaustive()
    }
}

/// Take the PIN lock without waiting. It is held until the file is dropped.
fn lock(path: &Path) -> Result<File, Failure> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|_| Failure::Other)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(Failure::Busy),
        Err(std::fs::TryLockError::Error(_)) => Err(Failure::Other),
    }
}

/// Check that exactly one key is there and may be tried, and return its
/// `pinRetries`.
fn usable(key: &dyn Key, credential_id: Option<&[u8]>) -> Result<u8, Failure> {
    match key.connected()? {
        0 => return Err(Failure::NoKey),
        1 => {}
        _ => return Err(Failure::MultipleKeys),
    }
    // Before the PIN state: another key's state says nothing to the person.
    if let Some(id) = credential_id
        && !key.has_credential(id)?
    {
        return Err(Failure::NoKey);
    }
    if !key.pin_set()? {
        return Err(Failure::NoPin);
    }
    match key.pin_retries()? {
        0 => Err(Failure::Blocked),
        n if n < MIN_PIN_RETRIES => Err(Failure::PinFloor),
        n => Ok(n),
    }
}

/// Run `operation`, which tries a PIN, under the lock and only if the key may
/// be tried and the peer is still there.
fn with_pin<T>(
    backend: Backend<'_>,
    cancelled: &AtomicBool,
    credential_id: Option<&[u8]>,
    operation: impl FnOnce(&dyn Key) -> Result<T, Failure>,
) -> Result<T, Failure> {
    let _held = lock(backend.lock)?;
    usable(backend.key, credential_id)?;
    if cancelled.load(Ordering::SeqCst) {
        return Err(Failure::Cancelled);
    }
    operation(backend.key)
}

/// Answer one request. `cancelled` is set once nobody waits for the answer.
pub fn handle(backend: Backend<'_>, cancelled: &AtomicBool, request: &Request) -> Reply {
    let result = match request {
        Request::Probe { credential_id } => usable(backend.key, credential_id.as_deref())
            .map(|pin_retries| Reply::Probed { pin_retries }),
        Request::MakeCredential {
            pin,
            user_handle,
            client_data_hash,
        } => with_pin(backend, cancelled, None, |key| {
            key.make_credential(pin, user_handle, client_data_hash)
        })
        .map(|authenticator_data| Reply::Made { authenticator_data }),
        Request::GetAssertion {
            pin,
            credential_id,
            client_data_hash,
        } => with_pin(backend, cancelled, Some(credential_id), |key| {
            key.get_assertion(pin, credential_id, client_data_hash)
        })
        .map(Reply::Assertion),
    };
    result.unwrap_or_else(Reply::Failed)
}
