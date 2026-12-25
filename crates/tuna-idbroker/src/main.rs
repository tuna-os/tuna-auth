//! `tuna-idbroker [--config-dir DIR] [--pam-socket PATH] [--check-config [--sssd-dir DIR]]`
//!
//! `--check-config` validates the configuration and exits. With `--sssd-dir`
//! it also refuses a provider domain that SSSD serves too. The unit runs that
//! as root before each start, because the broker's own user cannot read
//! `sssd.conf`; the running broker never does.
//!
//! Under systemd the PAM socket comes from socket activation
//! (`tuna-idbroker-pam.socket`). `--pam-socket` binds one itself, for
//! development; it is created with mode 0600.

#![forbid(unsafe_code)]

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use tuna_auth_offline::HsmType;
use tuna_idbroker::config::Config;
use tuna_idbroker::http::Client;
use tuna_idbroker::logind::LogindLock;
use tuna_idbroker::offline::Offline;
use tuna_idbroker::pam::Broker;
use tuna_idbroker::registration::Registrar;
use tuna_idbroker::session::Sessions;
use tuna_idbroker::{log, server};

const DEFAULT_CONFIG_DIR: &str = "/etc/tuna/auth.d";

struct Args {
    config_dir: PathBuf,
    pam_socket: Option<PathBuf>,
    check_config: bool,
    sssd_dir: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        config_dir: PathBuf::from(DEFAULT_CONFIG_DIR),
        pam_socket: None,
        check_config: false,
        sssd_dir: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config-dir" => a.config_dir = it.next().ok_or("--config-dir needs a value")?.into(),
            "--pam-socket" => {
                a.pam_socket = Some(it.next().ok_or("--pam-socket needs a value")?.into())
            }
            "--check-config" => a.check_config = true,
            "--sssd-dir" => a.sssd_dir = Some(it.next().ok_or("--sssd-dir needs a value")?.into()),
            "--version" => {
                println!("tuna-idbroker {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            _ => return Err(format!("unknown argument {arg:?}")),
        }
    }
    if a.sssd_dir.is_some() && !a.check_config {
        return Err("--sssd-dir works only with --check-config".into());
    }
    Ok(a)
}

fn pam_listener(args: &Args) -> Result<UnixListener, String> {
    let mut fds = listenfd::ListenFd::from_env();
    if let Some(l) = fds
        .take_unix_listener(0)
        .map_err(|e| format!("socket activation: {e}"))?
    {
        return Ok(l);
    }
    let path = args
        .pam_socket
        .as_ref()
        .ok_or("no socket from systemd and no --pam-socket")?;
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(l)
}

/// Refresh and revoke tokens on a thread of their own. `None` without a
/// state directory: nobody is then signed in.
fn start_sessions(config: &Config) -> Result<Option<Arc<Sessions>>, String> {
    let state_dir = std::env::var_os("STATE_DIRECTORY");
    let offline = match (config.hsm_type(), &state_dir) {
        (None, _) | (Some(HsmType::Soft), None) => None,
        // Without it, people still sign in online, at the lock screen too.
        (Some(HsmType::Soft), Some(dir)) => Offline::open(dir.as_ref())
            .map_err(|e| log::error(&format!("local-password unlock is unavailable: {e}")))
            .ok(),
        // A TPM was asked for: without one the broker does not start.
        (Some(HsmType::Tpm), Some(dir)) => Some(
            Offline::open_with(dir.as_ref(), HsmType::Tpm, None)
                .map_err(|e| format!("local-password cache: {e}"))?,
        ),
        (Some(HsmType::Tpm), None) => {
            return Err("hsm_type \"tpm\" needs STATE_DIRECTORY".into());
        }
    };
    let Some(registrar) = Registrar::from_env(Client::new()) else {
        log::warn("no STATE_DIRECTORY: online sign-in is unavailable");
        return Ok(None);
    };
    let lock = LogindLock::system().map_err(|e| format!("cannot start a thread: {e}"))?;
    let mut sessions = Sessions::new(Client::new(), registrar).with_screen_lock(Box::new(lock));
    if let Some(offline) = offline {
        sessions = sessions.with_offline(Arc::new(offline));
    }
    let sessions = Arc::new(sessions);
    let ticking = sessions.clone();
    std::thread::Builder::new()
        .name("sessions".into())
        .spawn(move || ticking.run())
        .map_err(|e| format!("cannot start a thread: {e}"))?;
    Ok(Some(sessions))
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let config = Config::load_dir(&args.config_dir).map_err(|e| e.to_string())?;
    if args.check_config {
        if let Some(dir) = &args.sssd_dir {
            config.check_sssd_overlap(dir).map_err(|e| e.to_string())?;
        }
        println!(
            "{}: {} provider(s) ok",
            args.config_dir.display(),
            config.providers.len()
        );
        return Ok(());
    }
    let listener = pam_listener(&args)?;
    log::info(&format!(
        "tuna-idbroker {} ready: {} provider(s)",
        env!("CARGO_PKG_VERSION"),
        config.providers.len()
    ));
    let sessions = start_sessions(&config)?;
    let mut broker = Broker::new(config);
    if let Some(sessions) = sessions {
        broker = broker.with_oidc(sessions);
    }
    let broker = Arc::new(broker);
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    server::serve_pam(listener, broker).map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error(&format!("tuna-idbroker: {e}"));
            ExitCode::FAILURE
        }
    }
}
