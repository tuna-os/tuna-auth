//! The OAuth client this machine is at a provider: the configured
//! `client_id`, or one registered on first use (RFC 7591) and kept in the
//! service's state directory, mode 0600.
//!
//! Errors and logs carry no text from the provider and nothing from a record.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use tuna_auth_session::register::{
    ClientRegistration, RegistrationError, parse_registration_response, registration_request,
};
use zeroize::Zeroizing;

use crate::config::Provider;
use crate::discovery::{self, Metadata};
use crate::http::{self, Client};
use crate::log;

/// Matrix servers require it.
const CLIENT_URI: &str = "https://github.com/tuna-os/tuna-auth";

#[derive(Clone, PartialEq, Eq)]
pub enum OAuthClient {
    /// From the configuration.
    Configured {
        client_id: String,
        /// Name of the systemd credential holding the secret, if any.
        secret_credential: Option<String>,
    },
    /// Registered by this machine.
    Registered(ClientRegistration),
}

impl fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configured {
                client_id,
                secret_credential,
            } => f
                .debug_struct("Configured")
                .field("client_id", client_id)
                .field("secret_credential", secret_credential)
                .finish(),
            // Redacts its own secrets.
            Self::Registered(r) => r.fmt(f),
        }
    }
}

/// What it takes to talk to a provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setup {
    pub metadata: Metadata,
    pub client: OAuthClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Discovery(discovery::Error),
    /// No `client_id` is configured and the provider takes no registrations.
    NoRegistrationEndpoint,
    Http(http::Error),
    /// The provider rejected the registration (HTTP 400).
    RegistrationRefused,
    RegistrationStatus(u16),
    /// The answer to the registration is not usable.
    BadRegistration,
    /// The stored record could not be read or written.
    State(ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discovery(e) => e.fmt(f),
            Self::NoRegistrationEndpoint => f.write_str(
                "no client_id is configured and the provider has no registration endpoint",
            ),
            Self::Http(e) => e.fmt(f),
            Self::RegistrationRefused => f.write_str("provider refused the client registration"),
            Self::RegistrationStatus(s) => {
                write!(f, "client registration answered with HTTP status {s}")
            }
            Self::BadRegistration => f.write_str("bad client registration response"),
            Self::State(k) => write!(f, "stored client registration: {k}"),
        }
    }
}

impl std::error::Error for Error {}

fn state(e: io::Error) -> Error {
    Error::State(e.kind())
}

/// One per process: it keeps concurrent logins from registering twice.
#[derive(Debug)]
pub struct Registrar {
    http: Client,
    state_dir: PathBuf,
    registering: Mutex<()>,
}

impl Registrar {
    pub fn new(http: Client, state_dir: PathBuf) -> Self {
        Registrar {
            http,
            state_dir,
            registering: Mutex::new(()),
        }
    }

    /// With the unit's `StateDirectory`. `None` outside such a unit.
    pub fn from_env(http: Client) -> Option<Self> {
        let dir = std::env::var_os("STATE_DIRECTORY")?;
        Some(Self::new(http, dir.into()))
    }

    /// Discover the provider and find or register this machine's client.
    /// Called on first use, never at startup: the provider may be away.
    pub fn setup(&self, provider: &Provider) -> Result<Setup, Error> {
        let metadata = discovery::discover(&self.http, provider.kind, &provider.issuer)
            .map_err(Error::Discovery)?;
        let client = match &provider.client_id {
            Some(id) => OAuthClient::Configured {
                client_id: id.clone(),
                secret_credential: provider.client_secret_credential.clone(),
            },
            None => OAuthClient::Registered(self.load_or_register(provider, &metadata)?),
        };
        Ok(Setup { metadata, client })
    }

    fn load_or_register(
        &self,
        provider: &Provider,
        metadata: &Metadata,
    ) -> Result<ClientRegistration, Error> {
        // The id is `[a-z0-9-]`, so it is safe in a file name.
        let path = self.state_dir.join(format!("client-{}.json", provider.id));
        // A record is replaced by a rename, so it can be read unlocked: only
        // those who have to register wait for each other.
        if let Some(r) = load(&path, &provider.issuer)? {
            return Ok(r);
        }
        let _registering = self
            .registering
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(r) = load(&path, &provider.issuer)? {
            return Ok(r);
        }
        let endpoint = metadata
            .registration_endpoint
            .as_deref()
            .ok_or(Error::NoRegistrationEndpoint)?;
        let registration = self.register(endpoint)?;
        self.store(&path, &registration.to_stored(&provider.issuer))?;
        log::info(&format!("provider {}: registered a client", provider.id));
        Ok(registration)
    }

    fn register(&self, endpoint: &str) -> Result<ClientRegistration, Error> {
        let host = rustix::system::uname();
        let request = registration_request(&host.nodename().to_string_lossy());
        let mut request: serde_json::Value =
            serde_json::from_str(&request).map_err(|_| Error::BadRegistration)?;
        request["client_uri"] = CLIENT_URI.into();
        let response = self
            .http
            .post_json(endpoint, &request.to_string(), None)
            .map_err(Error::Http)?;
        let body = std::str::from_utf8(&response.body).map_err(|_| Error::BadRegistration)?;
        // The parser's errors quote the provider: keep only their kind.
        parse_registration_response(response.status, body).map_err(|e| match e {
            RegistrationError::InvalidRedirectUri
            | RegistrationError::InvalidClientMetadata
            | RegistrationError::Other(_) => Error::RegistrationRefused,
            RegistrationError::Http(s) => Error::RegistrationStatus(s),
            RegistrationError::Malformed(_) | RegistrationError::MissingClientId => {
                Error::BadRegistration
            }
        })
    }

    /// Replace the record atomically and durably.
    fn store(&self, path: &Path, record: &Zeroizing<String>) -> Result<(), Error> {
        let temporary = path.with_extension("tmp");
        // Left by a crash; `create_new` below must make the file itself.
        match fs::remove_file(&temporary) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(state(e)),
            _ => {}
        }
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .and_then(|mut f| {
                f.write_all(record.as_bytes())?;
                f.sync_all()
            })
            .and_then(|()| fs::rename(&temporary, path));
        if let Err(e) = written {
            let _ = fs::remove_file(&temporary);
            return Err(state(e));
        }
        File::open(&self.state_dir)
            .and_then(|d| d.sync_all())
            .map_err(state)
    }
}

/// The record at `path`, if it can still be used for `issuer`. `None` means
/// register: no file, not a record, another issuer's, or an expired secret.
fn load(path: &Path, issuer: &str) -> Result<Option<ClientRegistration>, Error> {
    let bytes = match fs::read(path) {
        Ok(b) => Zeroizing::new(b),
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(state(e)),
    };
    Ok(std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| ClientRegistration::from_stored(text, issuer).ok())
        .filter(|r| !r.secret_expired(SystemTime::now())))
}
