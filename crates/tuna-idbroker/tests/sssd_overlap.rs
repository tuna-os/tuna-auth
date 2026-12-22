//! One owner per domain (C5 of docs/test-plan-sssd.md): `--check-config
//! --sssd-dir` refuses a provider domain that SSSD also serves.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tuna_idbroker::config::Config;

const PROVIDERS: &str = r#"
[[provider]]
id = "home"
kind = "oidc"
issuer = "https://mail.example.org/"
client_id = "tuna-login"
domains = ["example.org", "corp.example.net"]
allow = ["anyone"]
"#;

/// An empty directory of the test's own.
fn dir(test: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sssd-{test}"));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(dir: &Path, name: &str, text: impl AsRef<[u8]>) {
    let path = dir.join(name);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn check(sssd_dir: &Path) -> Result<(), String> {
    Config::from_sources([("test.toml", PROVIDERS)])
        .unwrap()
        .check_sssd_overlap(sssd_dir)
        .map_err(|e| e.0)
}

#[test]
fn overlap_is_refused_and_named() {
    let d = dir("overlap");
    write(&d, "sssd.conf", "[sssd]\ndomains = example.org\n");
    let err = check(&d).unwrap_err();
    assert!(err.contains("example.org"), "{err}");
    assert!(!err.contains("corp.example.net"), "{err}");
}

#[test]
fn no_overlap_is_accepted() {
    let d = dir("no-overlap");
    write(&d, "sssd.conf", "[domain/ad.example.test]\n");
    write(&d, "conf.d/10-more.conf", "[domain/ipa.example.test]\n");
    check(&d).unwrap();
}

#[test]
fn missing_directory_or_file_is_no_sssd() {
    let d = dir("missing");
    check(&d.join("nonexistent")).unwrap();
    check(&d).unwrap();
}

#[test]
fn overlap_only_in_a_snippet_is_refused() {
    let d = dir("snippet");
    write(&d, "conf.d/10-corp.conf", "[domain/corp.example.net]\n");
    // Also without a main file.
    assert!(check(&d).unwrap_err().contains("corp.example.net"));
    write(&d, "sssd.conf", "[sssd]\ndomains = ad.example.test\n");
    assert!(check(&d).unwrap_err().contains("corp.example.net"));
}

#[test]
fn conflicts_from_all_files_are_in_one_error() {
    let d = dir("merged");
    write(&d, "sssd.conf", "[domain/example.org]\n");
    write(&d, "conf.d/a.conf", "[domain/corp.example.net]\n");
    write(&d, "conf.d/b.conf", "[domain/example.org]\n");
    let err = check(&d).unwrap_err();
    assert!(err.ends_with(": example.org, corp.example.net"), "{err}");
}

#[test]
fn files_sssd_ignores_are_ignored() {
    let d = dir("ignored");
    write(&d, "conf.d/.hidden.conf", "[domain/example.org]\n");
    write(&d, "conf.d/old.conf.bak", "[domain/example.org]\n");
    check(&d).unwrap();
}

#[test]
fn a_snippet_does_not_inherit_a_section() {
    let d = dir("sections");
    write(&d, "sssd.conf", "[domain/ad.example.test]\n");
    write(&d, "conf.d/a.conf", "ad_domain = example.org\n");
    check(&d).unwrap();
}

#[test]
fn realm_case_and_trailing_dot_are_ignored() {
    for (test, realm) in [("case", "EXAMPLE.ORG"), ("dot", "example.org.")] {
        let d = dir(test);
        write(
            &d,
            "sssd.conf",
            format!("[domain/x]\nkrb5_realm = {realm}\n"),
        );
        let err = check(&d).unwrap_err();
        assert!(err.contains("example.org"), "{realm}: {err}");
    }
}

#[test]
fn odd_bytes_are_not_fatal() {
    let d = dir("bytes");
    write(
        &d,
        "sssd.conf",
        b"# caf\xe9\n[domain/x]\nad_domain = example.org\n",
    );
    assert!(check(&d).unwrap_err().contains("example.org"));
}

#[test]
fn unreadable_paths_are_errors() {
    // Directories where files belong and the reverse: unlike a mode, these
    // also stop root, so the test does not depend on who runs it.
    let d = dir("unreadable-conf");
    fs::create_dir(d.join("sssd.conf")).unwrap();
    let err = check(&d).unwrap_err();
    assert!(err.contains(d.join("sssd.conf").to_str().unwrap()), "{err}");

    let d = dir("unreadable-conf-d");
    write(&d, "conf.d", "");
    let err = check(&d).unwrap_err();
    assert!(err.contains(d.join("conf.d").to_str().unwrap()), "{err}");
}

fn broker(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tuna-idbroker"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn command_line() {
    let d = dir("cli");
    write(&d, "auth.d/home.toml", PROVIDERS);
    let (config, sssd) = (d.join("auth.d"), d.join("sssd"));
    let args = [
        "--check-config",
        "--config-dir",
        config.to_str().unwrap(),
        "--sssd-dir",
        sssd.to_str().unwrap(),
    ];
    assert!(broker(&args).status.success());

    write(
        &sssd,
        "sssd.conf",
        "[domain/example.org]\nldap_default_authtok = hunter2\n",
    );
    let out = broker(&args);
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("example.org"), "{err}");
    assert!(!err.contains("hunter2"), "{err}");
}

#[test]
fn sssd_dir_needs_check_config() {
    let out = broker(&["--sssd-dir", "/nonexistent"]);
    let err = String::from_utf8(out.stderr).unwrap();
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("only with --check-config"), "{err}");
}
