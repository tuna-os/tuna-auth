//! What the broker does at start when the local-password cache cannot open.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// An empty directory with a configuration asking for `hsm_type`.
fn setup(name: &str, hsm_type: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("startup-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("auth.d")).unwrap();
    fs::create_dir(dir.join("state")).unwrap();
    let toml = format!(
        "[[provider]]\nid = \"home\"\nkind = \"oidc\"\nissuer = \"https://idp.example/\"\n\
         domains = [\"example.org\"]\nallow = [\"anyone\"]\nhsm_type = \"{hsm_type}\"\n"
    );
    fs::write(dir.join("auth.d/t.toml"), toml).unwrap();
    dir
}

/// Run the broker for up to `wait`. `None` as status: it was still running.
fn broker(dir: &Path, state: bool, wait: Duration) -> (Option<ExitStatus>, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tuna-idbroker"));
    command
        .arg("--config-dir")
        .arg(dir.join("auth.d"))
        .arg("--pam-socket")
        .arg(dir.join("pam.sock"))
        .env_remove("LISTEN_FDS")
        .env_remove("NOTIFY_SOCKET")
        .env_remove("STATE_DIRECTORY")
        .stderr(Stdio::piped());
    if state {
        command.env("STATE_DIRECTORY", dir.join("state"));
    }
    let mut child: Child = command.spawn().unwrap();
    let deadline = Instant::now() + wait;
    let mut status = child.try_wait().unwrap();
    while status.is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
        status = child.try_wait().unwrap();
    }
    if status.is_none() {
        child.kill().unwrap();
        child.wait().unwrap();
    }
    let mut log = String::new();
    child.stderr.unwrap().read_to_string(&mut log).unwrap();
    (status, log)
}

#[test]
fn a_soft_cache_that_cannot_open_is_only_logged() {
    let dir = setup("soft", "soft");
    fs::write(dir.join("state/offline"), "").unwrap();
    let (status, log) = broker(&dir, true, Duration::from_secs(2));
    assert_eq!(status, None, "{log}");
    assert!(
        log.contains("local-password unlock is unavailable"),
        "{log}"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "tpm")]
#[test]
fn tpm_without_a_state_directory_stops_the_broker() {
    let dir = setup("no-state", "tpm");
    let (status, log) = broker(&dir, false, Duration::from_secs(30));
    assert_eq!(status.and_then(|s| s.code()), Some(1), "{log}");
    assert!(log.contains("needs STATE_DIRECTORY"), "{log}");
    fs::remove_dir_all(dir).unwrap();
}

/// The broker always uses `/dev/tpmrm0`, so this needs a host without one, or
/// without access to it.
#[cfg(feature = "tpm")]
#[test]
fn tpm_without_a_reachable_tpm_stops_the_broker() {
    let device = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tpmrm0");
    if device.is_ok() {
        eprintln!("skipped: this host has a usable TPM");
        return;
    }
    let dir = setup("no-tpm", "tpm");
    let (status, log) = broker(&dir, true, Duration::from_secs(30));
    assert_eq!(status.and_then(|s| s.code()), Some(1), "{log}");
    assert!(log.contains("local-password cache:"), "{log}");
    fs::remove_dir_all(dir).unwrap();
}
