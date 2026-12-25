//! The units and udev rule in `dist/`, against what the design and the code
//! rely on (docs/passkey-sign-in.md, "Components").
#![allow(clippy::unwrap_used)]

use std::path::Path;

/// The lines of a file under `dist/` that are not comments.
fn lines(file: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dist")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
    text.lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn assert_has(file: &str, expected: &[&str]) {
    let lines = lines(file);
    for line in expected {
        assert!(lines.iter().any(|l| l == line), "{file}: no {line}");
    }
}

#[test]
fn the_socket_is_the_brokers_and_starts_one_process_per_connection() {
    assert_has(
        "systemd/tuna-idfido.socket",
        &[
            "ListenStream=/run/tuna-idfido/socket",
            "Accept=yes",
            "SocketUser=tuna-idbroker",
            "SocketMode=0600",
        ],
    );
}

#[test]
fn the_service_is_sandboxed_and_keeps_the_pin_lock() {
    // The lock every helper shares is in the preserved runtime directory.
    #[cfg(feature = "ctap")]
    assert_eq!(
        tuna_idfido::ctap::PIN_LOCK,
        "/run/tuna-idfido-lock/pin.lock"
    );
    let service = "systemd/tuna-idfido@.service";
    assert_has(
        service,
        &[
            "ExecStart=/usr/libexec/tuna-idfido --peer-user tuna-idbroker",
            "User=tuna-idfido",
            "Group=tuna-idfido",
            "RuntimeDirectory=tuna-idfido-lock",
            "RuntimeDirectoryPreserve=yes",
            "PrivateNetwork=yes",
            "DevicePolicy=closed",
            "DeviceAllow=char-hidraw rw",
            "NoNewPrivileges=yes",
            "CapabilityBoundingSet=",
        ],
    );
    let lines = lines(service);
    // One device class only. PrivateDevices= would hide the key, and in a
    // user namespace the broker's UID would not be the one SO_PEERCRED gives.
    let allowed = lines.iter().filter(|l| l.starts_with("DeviceAllow="));
    assert_eq!(allowed.count(), 1);
    for unwanted in ["PrivateDevices=", "PrivateUsers="] {
        assert!(!lines.iter().any(|l| l.starts_with(unwanted)), "{unwanted}");
    }
}

#[test]
fn the_helpers_group_gets_fido_tokens_only() {
    assert_eq!(
        lines("udev/71-tuna-idfido.rules"),
        [r#"SUBSYSTEM=="hidraw", ENV{ID_FIDO_TOKEN}=="1", GROUP="tuna-idfido", MODE="0660""#]
    );
    assert_has(
        "sysusers.d/tuna-idfido.conf",
        &[r#"u! tuna-idfido - "TunaOS security-key helper""#],
    );
}
