//! The CTAP2 backend, over `ctap-hid-fido2` (feature `ctap`; see
//! docs/reviews/2026-12-25-ctap-hid-fido2-3.6.1.md).
//!
//! One [`Ctap`] serves one request. It opens the one key it counts, keeps that
//! handle, and fails if the hidraw node is replaced. The library's argument
//! structs hold the PIN and derive `Debug`: never format them.
//!
//! The library's reads have no timeout, so [`cancel`](Key::cancel) also ends
//! the process if the operation has not returned by then.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::GetAssertionArgs;
use ctap_hid_fido2::fidokey::get_info::InfoOption;
use ctap_hid_fido2::fidokey::make_credential::MakeCredentialArgs;
use ctap_hid_fido2::fidokey::{
    CredentialSupportedKeyType, FidoKeyHid, GetAssertionArgsBuilder, MakeCredentialArgsBuilder,
};
use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;
use ctap_hid_fido2::{FidoKeyHidFactory, HidParam, LibCfg, get_fidokey_devices};
use tuna_auth_passkey::RP_ID;
use tuna_auth_proto::Secret;

use crate::helper::Key;
use crate::protocol::{Assertion, Failure};

/// The PIN lock, shared by all helper processes. Its directory must outlive
/// each of them: the unit is to set `RuntimeDirectory=tuna-idfido-lock` with
/// `RuntimeDirectoryPreserve=yes`. Without it no PIN is tried.
pub const PIN_LOCK: &str = "/run/tuna-idfido-lock/pin.lock";
/// How long an operation has to return after a cancel.
pub const EXIT_GRACE: Duration = Duration::from_secs(2);
/// CTAP2's shortest PIN, in code points.
const MIN_PIN_CHARS: usize = 4;
/// How often `CTAPHID_CANCEL` is sent while an operation runs: one that was
/// sent before the key had the request does nothing.
const RESEND: Duration = Duration::from_millis(100);

/// What tells a device node from one that later takes its name.
type Node = (u64, u64, u64);

fn node(path: &Path) -> Result<Node, Failure> {
    let m = std::fs::metadata(path).map_err(|_| Failure::NoKey)?;
    Ok((m.dev(), m.ino(), m.rdev()))
}

/// `CTAPHID_CANCEL` on channel `cid`, behind the report number 0.
fn cancel_packet(cid: [u8; 4]) -> [u8; 65] {
    let mut packet = [0; 65];
    packet[1..5].copy_from_slice(&cid);
    packet[5] = 0x80 | 0x11;
    packet
}

/// Cancelling, through a second handle: the library holds its device while it
/// waits for a reply.
#[derive(Debug, Default)]
struct Cancel {
    cancelled: AtomicBool,
    busy: AtomicBool,
    /// The open key's path, node and channel.
    target: OnceLock<(PathBuf, Node, [u8; 4])>,
}

/// Clears [`Cancel::busy`], also on a panic.
struct Busy<'a>(&'a AtomicBool);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl Cancel {
    /// Run `operation` unless cancelled.
    fn run<T>(&self, operation: impl FnOnce() -> Result<T, Failure>) -> Result<T, Failure> {
        // `busy` before `cancelled`, and the other way round in `cancel`: one
        // of the two sees the other.
        self.busy.store(true, Ordering::SeqCst);
        let _busy = Busy(&self.busy);
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(Failure::Cancelled);
        }
        operation()
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let Some((path, id, cid)) = self.target.get() else {
            return;
        };
        while self.busy.load(Ordering::SeqCst) && node(path) == Ok(*id) {
            let sent = OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|mut device| device.write_all(&cancel_packet(*cid)));
            if sent.is_err() {
                return;
            }
            std::thread::sleep(RESEND);
        }
    }
}

/// The security key connected over USB HID.
pub struct Ctap {
    device: OnceLock<FidoKeyHid>,
    cancel: Cancel,
    /// Set in the helper process, which `cancel` then ends.
    exit_after_cancel: Option<Duration>,
}

impl fmt::Debug for Ctap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ctap")
            .field("cancel", &self.cancel)
            .finish_non_exhaustive()
    }
}

/// The failure for the library's error text, which carries the key's status.
fn failure(error: impl fmt::Display) -> Failure {
    let text = error.to_string();
    let status = text
        .strip_prefix("response_status err = 0x")
        .map(|rest| rest.split(|c: char| !c.is_ascii_hexdigit()))
        .and_then(|mut parts| parts.next())
        .and_then(|hex| u8::from_str_radix(hex, 16).ok());
    match status {
        // CHANNEL_BUSY
        Some(0x06) => Failure::Busy,
        // KEEPALIVE_CANCEL
        Some(0x2d) => Failure::Cancelled,
        // NO_CREDENTIALS
        Some(0x2e) => Failure::NoKey,
        // USER_ACTION_TIMEOUT, ACTION_TIMEOUT
        Some(0x2f | 0x3a) => Failure::TouchTimeout,
        Some(0x31) => Failure::WrongPin,
        Some(0x32) => Failure::Blocked,
        Some(0x34) => Failure::ReplugNeeded,
        Some(0x35) => Failure::NoPin,
        _ => Failure::Other,
    }
}

/// The PIN as the library takes it. One under [`MIN_PIN_CHARS`] is wrong, and
/// sending it would use up an attempt.
fn pin_text(pin: &Secret) -> Result<&str, Failure> {
    std::str::from_utf8(pin.expose())
        .ok()
        .filter(|pin| pin.chars().count() >= MIN_PIN_CHARS)
        .ok_or(Failure::WrongPin)
}

/// A non-discoverable ES256 or EdDSA credential.
fn make_args<'a>(pin: &'a str, user_handle: &[u8], challenge: &[u8; 32]) -> MakeCredentialArgs<'a> {
    let user = PublicKeyCredentialUserEntity::new(Some(user_handle), None, None);
    MakeCredentialArgsBuilder::new(RP_ID, challenge)
        .pin(pin)
        .user_entity(&user)
        .key_type(CredentialSupportedKeyType::Ecdsa256)
        .key_type(CredentialSupportedKeyType::Ed25519)
        .build()
}

/// An assertion for one credential, with the PIN and a touch.
fn get_args<'a>(pin: &'a str, credential_id: &[u8], challenge: &[u8; 32]) -> GetAssertionArgs<'a> {
    GetAssertionArgsBuilder::new(RP_ID, challenge)
        .credential_id(credential_id)
        .pin(pin)
        .build()
}

/// Whether the key holds the credential: no PIN and no touch.
fn presence_args(credential_id: &[u8]) -> GetAssertionArgs<'static> {
    GetAssertionArgsBuilder::new(RP_ID, &[0; 32])
        .credential_id(credential_id)
        .without_pin_and_uv()
        .without_up()
        .build()
}

/// The hidraw paths of the connected security keys.
fn paths() -> Vec<String> {
    let mut paths: Vec<String> = get_fidokey_devices()
        .into_iter()
        .filter_map(|device| match device.param {
            HidParam::Path(path) => Some(path),
            HidParam::VidPid { .. } => None,
        })
        .collect();
    paths.sort_unstable();
    paths.dedup();
    paths
}

impl Ctap {
    /// With `exit_after_cancel`, a cancel ends the process after that long.
    pub fn new(exit_after_cancel: Option<Duration>) -> Self {
        Self {
            device: OnceLock::new(),
            cancel: Cancel::default(),
            exit_after_cancel,
        }
    }

    /// Open the key at `path`, once.
    fn open(&self, path: &str) -> Result<(), Failure> {
        if let Some((pinned, id, _)) = self.cancel.target.get() {
            return if pinned == Path::new(path) && node(pinned) == Ok(*id) {
                Ok(())
            } else {
                Err(Failure::NoKey)
            };
        }
        let id = node(Path::new(path))?;
        let mut cfg = LibCfg::init();
        cfg.enable_log = false;
        cfg.enable_keep_alive_msg = false;
        let mut device = FidoKeyHidFactory::create_by_params(&[HidParam::Path(path.into())], &cfg)
            .map_err(failure)?;
        let cid = device.get_cid().map_err(failure)?;
        if node(Path::new(path)) != Ok(id) {
            return Err(Failure::NoKey);
        }
        self.cancel
            .target
            .set((path.into(), id, cid))
            .map_err(|_| Failure::Other)?;
        // Protocol 2 where the key has it: some have no other.
        device.set_pin_uv_auth_protocol_two().map_err(failure)?;
        self.device.set(device).map_err(|_| Failure::Other)
    }

    /// Run `operation` on the key that [`connected`](Key::connected) opened.
    fn on_key<T>(
        &self,
        operation: impl FnOnce(&FidoKeyHid) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let (path, id, _) = self.cancel.target.get().ok_or(Failure::NoKey)?;
        if node(path) != Ok(*id) {
            return Err(Failure::NoKey);
        }
        let device = self.device.get().ok_or(Failure::Other)?;
        self.cancel.run(|| operation(device))
    }
}

impl Key for Ctap {
    fn connected(&self) -> Result<usize, Failure> {
        self.cancel.run(|| {
            let paths = paths();
            if let [path] = paths.as_slice() {
                self.open(path)?;
            }
            Ok(paths.len())
        })
    }

    fn pin_set(&self) -> Result<bool, Failure> {
        self.on_key(|key| {
            let option = key.enable_info_option(&InfoOption::ClientPin);
            Ok(option.map_err(failure)? == Some(true))
        })
    }

    fn pin_retries(&self) -> Result<u8, Failure> {
        self.on_key(|key| {
            let retries = key.get_pin_retries().map_err(failure)?;
            u8::try_from(retries).map_err(|_| Failure::Other)
        })
    }

    fn has_credential(&self, credential_id: &[u8]) -> Result<bool, Failure> {
        self.on_key(
            |key| match key.get_assertion_with_args(&presence_args(credential_id)) {
                Ok(_) => Ok(true),
                Err(e) => match failure(e) {
                    Failure::NoKey => Ok(false),
                    other => Err(other),
                },
            },
        )
    }

    fn make_credential(
        &self,
        pin: &Secret,
        user_handle: &[u8],
        challenge: &[u8; 32],
    ) -> Result<Vec<u8>, Failure> {
        let pin = pin_text(pin)?;
        self.on_key(|key| {
            let args = make_args(pin, user_handle, challenge);
            let made = key.make_credential_with_args(&args).map_err(failure)?;
            Ok(made.auth_data)
        })
    }

    fn get_assertion(
        &self,
        pin: &Secret,
        credential_id: &[u8],
        challenge: &[u8; 32],
    ) -> Result<Assertion, Failure> {
        let pin = pin_text(pin)?;
        self.on_key(|key| {
            let args = get_args(pin, credential_id, challenge);
            let assertion = key
                .get_assertion_with_args(&args)
                .map_err(failure)?
                .into_iter()
                .next()
                .ok_or(Failure::Other)?;
            // A key may leave out the ID when only one was allowed.
            let id = if assertion.credential_id.is_empty() {
                credential_id.to_vec()
            } else {
                assertion.credential_id
            };
            Ok(Assertion {
                credential_id: id,
                authenticator_data: assertion.auth_data,
                signature: assertion.signature,
            })
        })
    }

    fn cancel(&self) {
        // First, so that nothing below can keep the process alive.
        if let Some(grace) = self.exit_after_cancel {
            std::thread::spawn(move || {
                std::thread::sleep(grace);
                std::process::exit(1);
            });
        }
        self.cancel.cancel();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn a_pin_under_four_code_points_is_never_sent() {
        for short in ["", "1", "123", "äöü"] {
            let pin: Secret = short.into();
            assert_eq!(pin_text(&pin), Err(Failure::WrongPin), "{short}");
        }
        for long in ["1234", "äöüß"] {
            assert_eq!(pin_text(&long.into()), Ok(long));
        }
        // Refused before the key is looked for.
        let key = Ctap::new(None);
        let pin: Secret = "123".into();
        let made = key.make_credential(&pin, &[1], &[0; 32]);
        assert_eq!(made, Err(Failure::WrongPin));
        let got = key.get_assertion(&pin, &[1], &[0; 32]);
        assert_eq!(got, Err(Failure::WrongPin));
    }

    #[test]
    fn nothing_is_done_before_a_key_is_counted() {
        let key = Ctap::new(None);
        assert_eq!(key.pin_set(), Err(Failure::NoKey));
        assert_eq!(key.pin_retries(), Err(Failure::NoKey));
        assert_eq!(key.has_credential(&[1]), Err(Failure::NoKey));
    }

    #[test]
    fn a_new_credential_is_not_discoverable() {
        let args = make_args("1234", &[9; 32], &[3; 32]);
        assert_eq!(args.rpid, "tuna-auth.invalid");
        // The library hashes the challenge itself.
        assert_eq!(args.challenge, [3; 32]);
        assert_eq!((args.pin, args.rk, args.uv), (Some("1234"), None, None));
        assert_eq!(args.user_entity.unwrap().id, [9; 32]);
        let types: Vec<i32> = args.key_types.iter().map(|&t| t as i32).collect();
        assert_eq!(types, [-7, -8]);
    }

    #[test]
    fn an_assertion_takes_a_touch_and_the_presence_check_does_not() {
        let args = get_args("1234", &[5; 16], &[3; 32]);
        assert_eq!(args.challenge, [3; 32]);
        assert_eq!((args.pin, args.up, args.uv), (Some("1234"), true, None));
        assert_eq!(args.credential_ids, [vec![5; 16]]);
        let args = presence_args(&[5; 16]);
        assert_eq!((args.pin, args.up, args.uv), (None, false, None));
        assert_eq!(args.credential_ids, [vec![5; 16]]);
    }

    #[test]
    fn the_keys_status_becomes_a_failure() {
        for (status, expected) in [
            ("0x06 CTAP1_ERR_CHANNEL_BUSY", Failure::Busy),
            ("0x2D CTAP2_ERR_KEEPALIVE_CANCEL", Failure::Cancelled),
            ("0x2E CTAP2_ERR_NO_CREDENTIALS", Failure::NoKey),
            ("0x2F CTAP2_ERR_USER_ACTION_TIMEOUT", Failure::TouchTimeout),
            ("0x3A CTAP2_ERR_ACTION_TIMEOUT", Failure::TouchTimeout),
            ("0x31 CTAP2_ERR_PIN_INVALID", Failure::WrongPin),
            ("0x32 CTAP2_ERR_PIN_BLOCKED", Failure::Blocked),
            ("0x34 CTAP2_ERR_PIN_AUTH_BLOCKED", Failure::ReplugNeeded),
            ("0x35 CTAP2_ERR_PIN_NOT_SET", Failure::NoPin),
            ("0x7F CTAP1_ERR_OTHER", Failure::Other),
            ("0x1", Failure::Other),
        ] {
            let text = format!("response_status err = {status}");
            assert_eq!(failure(text), expected, "{status}");
        }
        assert_eq!(failure("write error"), Failure::Other);
    }

    /// A regular file stands in for the hidraw node.
    fn cancel_with_a_file(name: &str) -> (Arc<Cancel>, PathBuf) {
        let path = std::env::temp_dir().join(format!("tuna-ctap-{name}-{}", std::process::id()));
        std::fs::write(&path, []).unwrap();
        let cancel = Cancel::default();
        let id = node(&path).unwrap();
        cancel.target.set((path.clone(), id, [1, 2, 3, 4])).unwrap();
        (Arc::new(cancel), path)
    }

    #[test]
    fn a_cancel_before_an_operation_stays_in_force() {
        let (cancel, path) = cancel_with_a_file("before");
        cancel.cancel();
        for _ in 0..2 {
            let ran = cancel.run(|| Ok(()));
            assert_eq!(ran, Err(Failure::Cancelled));
        }
        // Nothing was running, so nothing was sent.
        assert!(std::fs::read(&path).unwrap().is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_cancel_during_an_operation_reaches_the_key() {
        let (cancel, path) = cancel_with_a_file("during");
        let (started, running) = std::sync::mpsc::channel();
        let other = cancel.clone();
        let sent = path.clone();
        let operation = std::thread::spawn(move || {
            other.run(|| {
                started.send(()).unwrap();
                for _ in 0..1000 {
                    let bytes = std::fs::read(&sent).unwrap();
                    if bytes.len() >= 65 {
                        return Ok(bytes);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(Failure::TouchTimeout)
            })
        });
        running.recv().unwrap();
        cancel.cancel();
        let bytes = operation.join().unwrap().unwrap();
        assert_eq!(bytes[..8], [0, 1, 2, 3, 4, 0x91, 0, 0]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_cancel_ends_a_helper_whose_operation_does_not_return() {
        const CHILD: &str = "TUNA_CTAP_EXIT_CHILD";
        if std::env::var_os(CHILD).is_some() {
            Ctap::new(Some(Duration::from_millis(50))).cancel();
            // A read that never returns.
            std::thread::sleep(Duration::from_secs(30));
            return;
        }
        let name = "ctap::tests::a_cancel_ends_a_helper_whose_operation_does_not_return";
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(1), "{status}");
    }
}
