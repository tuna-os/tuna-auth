//! `/etc/tuna/auth.d/*.toml`: the providers the broker may use and who may
//! log in through each. Root-owned; read once at start.
//!
//! ```toml
//! [[provider]]
//! id = "home"
//! kind = "oidc"                       # "oidc" or "matrix"
//! issuer = "https://mail.example.org/"
//! client_id = "tuna-login"            # optional: registered if absent
//! domains = ["example.org"]           # names alice@example.org are this provider's
//! allow = ["domain:example.org"]      # who may log in
//! admin = ["user:alice@example.org"]  # mapped to wheel
//! offline_max_days = 14
//! hsm_type = "soft"                   # optional: a local password, to unlock
//!                                     # and to sign in while the provider is
//!                                     # unreachable (`allow` not checked
//!                                     # then); or "tpm" (the `tpm` feature)
//! offline_passkey = false             # optional: security-key unlock beside
//!                                     # the password; needs `hsm_type`
//! offline_reset = false               # optional: an online sign-in at the
//!                                     # greeter offers a new local password
//!                                     # or PIN; needs `hsm_type`
//! ```
//!
//! Validation is strict: unknown keys, duplicate ids, overlapping domains,
//! an empty allowlist, a bad rule, or a non-HTTPS issuer (except on loopback, for
//! tests), or a `client_secret_credential` without a `client_id` are errors, and the broker refuses to start. So is a domain that
//! SSSD serves too, which the unit's pre-start check looks for
//! ([`Config::check_sssd_overlap`]).
//!
//! `allow` and `admin` hold [`tuna_auth_policy::Rule`]s: `anyone`, `owner`,
//! `user:`, `domain:`, `hd:` and `group:`.

use std::collections::BTreeSet;
use std::fmt;
use std::io::ErrorKind;
use std::path::Path;

use serde::Deserialize;
use tuna_auth_idtoken::Claims;
use tuna_auth_offline::{HsmType, SealerError};
use tuna_auth_policy::{DomainConflict, Rule};

use crate::http::{UrlError, check_url};

pub use tuna_auth_offline::DEFAULT_OFFLINE_MAX_DAYS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Generic OpenID Connect (Stalwart, Dex, Keycloak, Kanidm, …).
    Oidc,
    /// A Matrix homeserver's OAuth 2.0 device grant plus `whoami` (Spindle).
    Matrix,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProvider {
    id: String,
    kind: Kind,
    issuer: String,
    client_id: Option<String>,
    /// Name of a systemd credential holding the client secret, if any.
    client_secret_credential: Option<String>,
    domains: Vec<String>,
    allow: Vec<String>,
    #[serde(default)]
    admin: Vec<String>,
    offline_max_days: Option<u32>,
    hsm_type: Option<String>,
    #[serde(default)]
    offline_passkey: bool,
    #[serde(default)]
    offline_reset: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    provider: Vec<RawProvider>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub id: String,
    pub kind: Kind,
    pub issuer: String,
    /// `None`: the broker registers one ([`crate::registration`]).
    pub client_id: Option<String>,
    pub client_secret_credential: Option<String>,
    pub domains: Vec<String>,
    pub allow: Vec<Rule>,
    pub admin: Vec<Rule>,
    pub offline_max_days: u32,
    /// `None`: no local password is kept or checked.
    pub hsm_type: Option<HsmType>,
    /// Whether a passkey is enrolled at sign-in and offered at an unlock.
    pub offline_passkey: bool,
    /// Whether an online sign-in at the greeter offers to replace the local
    /// password and PIN.
    pub offline_reset: bool,
}

impl Provider {
    /// Whether the `allow` list lets this person sign in. `login` is the name
    /// the caller has tied to the token, `claims` come from a token whose
    /// signature verified, and `owner` is the machine owner's login name.
    pub fn allows(&self, login: &str, claims: &Claims, owner: Option<&str>) -> bool {
        tuna_auth_policy::allowed(&self.allow, &policy_claims(login, claims), owner)
    }

    /// Whether the `admin` list makes this person an administrator. The
    /// arguments are those of [`Provider::allows`].
    pub fn is_admin(&self, login: &str, claims: &Claims, owner: Option<&str>) -> bool {
        tuna_auth_policy::is_admin(&self.admin, &policy_claims(login, claims), owner)
    }
}

fn policy_claims(login: &str, c: &Claims) -> tuna_auth_policy::Claims {
    tuna_auth_policy::Claims {
        login: login.to_owned(),
        email: c.email.clone(),
        email_verified: c.email_verified,
        hd: c.hd.clone(),
        groups: c.groups.clone(),
    }
}

/// [`Rule::parse`], with the domain of a `domain:` or `hd:` rule held to the
/// same syntax as a provider's `domains`.
fn parse_rule(s: &str) -> Result<Rule, String> {
    let rule = Rule::parse(s).map_err(|e| format!("rule {s:?}: {e}"))?;
    if let Rule::Domain(d) | Rule::HostedDomain(d) = &rule {
        normalize_domain(d).map_err(|e| format!("rule {s:?}: {e}"))?;
    }
    Ok(rule)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Config {
    pub providers: Vec<Provider>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

const MAX_OFFLINE_MAX_DAYS: u32 = 365;

fn normalize_domain(d: &str) -> Result<String, String> {
    let d = d.trim_end_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && d.contains('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(d)
    } else {
        Err(format!("invalid domain {d:?}"))
    }
}

/// An issuer is a URL the transport accepts ([`crate::http`]): `https://`, or
/// `http://` on loopback (test providers in containers), with no query.
fn check_issuer(issuer: &str) -> Result<(), String> {
    let why = match check_url(issuer) {
        Ok(()) if !issuer.contains('?') => return Ok(()),
        Err(UrlError::Scheme) => "must be https",
        Err(UrlError::NotLoopback) => "http is allowed only on loopback",
        Ok(()) | Err(UrlError::Malformed) => "not a plain URL",
    };
    Err(format!("issuer {issuer:?}: {why}"))
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `None` if there is no such file. The error names the path and never the
/// contents. Lossy: a stray byte in a comment is no reason to stop.
fn read_if_present(path: &Path) -> Result<Option<String>, ConfigError> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ConfigError(format!("{}: {e}", path.display()))),
    }
}

impl Config {
    /// Parse and validate one or more files' contents, already read.
    pub fn from_sources<'a>(
        sources: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, ConfigError> {
        let mut providers = Vec::new();
        let mut ids = BTreeSet::new();
        let mut domains = BTreeSet::new();
        for (name, text) in sources {
            let raw: RawFile =
                toml::from_str(text).map_err(|e| ConfigError(format!("{name}: {e}")))?;
            for p in raw.provider {
                let err = |m: String| ConfigError(format!("{name}: provider {:?}: {m}", p.id));
                if !valid_id(&p.id) {
                    return Err(err("id must be 1-32 of [a-z0-9-]".into()));
                }
                if !ids.insert(p.id.clone()) {
                    return Err(err("duplicate id".into()));
                }
                check_issuer(&p.issuer).map_err(err)?;
                if p.client_id.as_deref() == Some("") {
                    return Err(err("client_id is empty".into()));
                }
                if p.client_id.is_none() && p.client_secret_credential.is_some() {
                    return Err(err("client_secret_credential without client_id".into()));
                }
                if p.domains.is_empty() {
                    return Err(err("domains is empty: no login name would reach it".into()));
                }
                let mut ds = Vec::new();
                for d in &p.domains {
                    let d = normalize_domain(d).map_err(err)?;
                    if !domains.insert(d.clone()) {
                        return Err(err(format!("domain {d} belongs to another provider")));
                    }
                    ds.push(d);
                }
                if p.allow.is_empty() {
                    return Err(err(
                        "allow is empty; write \"anyone\" explicitly if that is meant".into(),
                    ));
                }
                let allow = p
                    .allow
                    .iter()
                    .map(|r| parse_rule(r))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(err)?;
                let admin = p
                    .admin
                    .iter()
                    .map(|r| parse_rule(r))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(err)?;
                if admin.contains(&Rule::Anyone) {
                    return Err(err("admin may not be \"anyone\"".into()));
                }
                let days = p.offline_max_days.unwrap_or(DEFAULT_OFFLINE_MAX_DAYS);
                if days > MAX_OFFLINE_MAX_DAYS {
                    return Err(err(format!(
                        "offline_max_days above {MAX_OFFLINE_MAX_DAYS}"
                    )));
                }
                let hsm_type = p
                    .hsm_type
                    .as_deref()
                    .map(str::parse::<HsmType>)
                    .transpose()
                    .map_err(|e| err(e.to_string()))?;
                // One offline cache, so one sealer.
                if let Some(t) = hsm_type
                    && providers
                        .iter()
                        .any(|q: &Provider| q.hsm_type.is_some_and(|u| u != t))
                {
                    return Err(err(
                        "providers that set hsm_type must use the same hsm_type".into(),
                    ));
                }
                // Checked here so that `--check-config` sees it too. Never
                // replaced by the software sealer.
                if hsm_type == Some(HsmType::Tpm) && !cfg!(feature = "tpm") {
                    return Err(err(SealerError::TpmNotBuilt.to_string()));
                }
                if p.offline_passkey && hsm_type.is_none() {
                    return Err(err("offline_passkey needs hsm_type".into()));
                }
                if p.offline_reset && hsm_type.is_none() {
                    return Err(err("offline_reset needs hsm_type".into()));
                }
                providers.push(Provider {
                    id: p.id,
                    kind: p.kind,
                    issuer: p.issuer,
                    client_id: p.client_id,
                    client_secret_credential: p.client_secret_credential,
                    domains: ds,
                    allow,
                    admin,
                    offline_max_days: days,
                    hsm_type,
                    offline_passkey: p.offline_passkey,
                    offline_reset: p.offline_reset,
                });
            }
        }
        Ok(Config { providers })
    }

    /// Load every `*.toml` in `dir`, in name order. A missing directory is
    /// an empty configuration (the broker then owns no users).
    pub fn load_dir(dir: &Path) -> Result<Self, ConfigError> {
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(e) => return Err(ConfigError(format!("{}: {e}", dir.display()))),
        };
        let mut files: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .collect();
        files.sort();
        let mut texts = Vec::new();
        for f in &files {
            let t = std::fs::read_to_string(f)
                .map_err(|e| ConfigError(format!("{}: {e}", f.display())))?;
            texts.push((f.display().to_string(), t));
        }
        Config::from_sources(texts.iter().map(|(n, t)| (n.as_str(), t.as_str())))
    }

    /// Refuse a provider domain that SSSD serves too, going by `sssd.conf`
    /// and `conf.d/*.conf` in `dir` (`/etc/sssd`). A missing directory or
    /// file means no SSSD. The files can hold a bind password, so nothing
    /// from them is reported except a domain that a provider lists too.
    pub fn check_sssd_overlap(&self, dir: &Path) -> Result<(), ConfigError> {
        let mut files = vec![dir.join("sssd.conf")];
        let conf_d = dir.join("conf.d");
        let err = |e| ConfigError(format!("{}: {e}", conf_d.display()));
        match std::fs::read_dir(&conf_d) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.map_err(err)?;
                    let name = entry.file_name();
                    let name = name.as_encoded_bytes();
                    // SSSD skips hidden files too.
                    if name.ends_with(b".conf") && !name.starts_with(b".") {
                        files.push(entry.path());
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(err(e)),
        }
        files[1..].sort();

        let ours: Vec<&str> = self
            .providers
            .iter()
            .flat_map(|p| p.domains.iter().map(String::as_str))
            .collect();
        let mut domains = Vec::new();
        for file in &files {
            let Some(text) = read_if_present(file)? else {
                continue;
            };
            // One file at a time: a snippet without a section header must not
            // continue the section that the file before it ended in.
            if let Err(conflict) = tuna_auth_policy::check_sssd_overlap(&text, &ours) {
                for d in conflict.domains {
                    if !domains.contains(&d) {
                        domains.push(d);
                    }
                }
            }
        }
        if domains.is_empty() {
            Ok(())
        } else {
            Err(ConfigError(DomainConflict { domains }.to_string()))
        }
    }

    /// The sealer that providers ask for; all that set one agree.
    pub fn hsm_type(&self) -> Option<HsmType> {
        self.providers.iter().find_map(|p| p.hsm_type)
    }

    /// The provider that owns a login name, by its domain: `alice@example.org`
    /// belongs to the provider listing `example.org`. Names without a
    /// domain belong to nobody here (local users, SSSD short names).
    pub fn owner_of(&self, login: &str) -> Option<&Provider> {
        let (local, domain) = login.rsplit_once('@')?;
        if local.is_empty() {
            return None;
        }
        let domain = domain.to_ascii_lowercase();
        self.providers.iter().find(|p| p.domains.contains(&domain))
    }
}
