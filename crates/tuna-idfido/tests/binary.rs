//! The binary, socket activated as systemd does it for `Accept=yes`.
#![allow(clippy::unwrap_used)]

#[cfg(not(feature = "ctap"))]
use std::os::fd::OwnedFd;
#[cfg(not(feature = "ctap"))]
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};

#[cfg(not(feature = "ctap"))]
use tuna_idfido::{Failure, Reply, Request, read_frame, write_frame};

// Not with a backend: it would reach a real key.
#[cfg(not(feature = "ctap"))]
#[test]
fn without_a_backend_every_request_is_refused() {
    let requests = [
        Request::Probe {
            credential_id: None,
        },
        Request::MakeCredential {
            pin: "1234".into(),
            user_handle: vec![9; 16],
            challenge: [3; 32],
        },
        Request::GetAssertion {
            pin: "1234".into(),
            credential_id: vec![5; 16],
            challenge: [3; 32],
        },
    ];
    for request in requests {
        let (mut client, server) = UnixStream::pair().unwrap();
        write_frame(&mut client, &request.encode().unwrap()).unwrap();
        // The shell sets LISTEN_PID to its own PID, which `exec` keeps.
        let status = Command::new("sh")
            .arg("-c")
            .arg(r#"LISTEN_PID=$$ LISTEN_FDS=1 exec "$0" --peer-uid "$1" 3<&0 </dev/null"#)
            .arg(env!("CARGO_BIN_EXE_tuna-idfido"))
            .arg(rustix::process::geteuid().as_raw().to_string())
            .stdin(Stdio::from(OwnedFd::from(server)))
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
        let reply = Reply::decode(&read_frame(&mut client).unwrap()).unwrap();
        assert_eq!(reply, Reply::Failed(Failure::Other));
    }
}

#[test]
fn it_fails_without_a_socket_from_systemd() {
    let status = Command::new(env!("CARGO_BIN_EXE_tuna-idfido"))
        .args(["--peer-uid", "998"])
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success(), "{status}");
}
