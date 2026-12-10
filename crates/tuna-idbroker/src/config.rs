//! `/etc/tuna/auth.d/*.toml`: the providers the broker may use and who may
//! log in through each. Root-owned; read once at start.
//!
//! ```toml
//! [[provider]]
//! id = "home"
//! kind = "oidc"                       # "oidc" or "matrix"
//! issuer = "https://mail.example.org/"
//! client_id = "tuna-login"
//! domains = ["example.org"]           # names alice@example.org are this provider's
//! allow = ["domain:example.org"]      # who may log in
//! admin = ["user:alice@example.org"]  # mapped to wheel
//! offline_max_days = 30
//! ```
//!
//! Validation is strict: unknown keys, duplicate ids, overlapping domains,
//! an empty allowlist, or a non-HTTPS issuer (except on loopback, for
//! tests) are errors, and the broker refuses to start.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Generic OpenID Connect (Stalwart, Dex, Keycloak, Kanidm, …).
    Oidc,
    /// A Matrix homeserver's OAuth 2.0 device grant plus `whoami` (Spindle).
    Matrix,
}

/// One entry of an `allow` or `admin` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rule {
    /// Everyone the provider authenticates. Must be written out; never a default.
    Anyone,
    /// A login name, `alice@example.org`.
    User(String),
    /// Every name in a mail domain (from the verified `email` claim).
    Domain(String),
    /// Membership of an IdP group (from the `groups` claim).
    Group(String),
}

impl Rule {
    fn parse(s: &str) -> Result<Self, String> {
        if s == "anyone" {
            return Ok(Rule::Anyone);
        }
        let (k, v) = s
            .split_once(':')
            .ok_or_else(|| format!("rule {s:?}: expected anyone, user:, domain: or group:"))?;
        if v.is_empty() {
            return Err(format!("rule {s:?}: empty value"));
        }
        match k {
            "user" => Ok(Rule::User(v.to_ascii_lowercase())),
            "domain" => Ok(Rule::Domain(normalize_domain(v)?)),
            "group" => Ok(Rule::Group(v.to_owned())),
            _ => Err(format!("rule {s:?}: unknown kind {k:?}")),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProvider {
    id: String,
    kind: Kind,
    issuer: String,
    client_id: String,
    /// Name of a systemd credential holding the client secret, if any.
    client_secret_credential: Option<String>,
    domains: Vec<String>,
    allow: Vec<String>,
    #[serde(default)]
    admin: Vec<String>,
    offline_max_days: Option<u32>,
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
    pub client_id: String,
    pub client_secret_credential: Option<String>,
    pub domains: Vec<String>,
    pub allow: Vec<Rule>,
    pub admin: Vec<Rule>,
    pub offline_max_days: u32,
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

pub const DEFAULT_OFFLINE_MAX_DAYS: u32 = 30;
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

/// Accept `https://` issuers, and `http://` only for loopback hosts (test
/// providers in containers). No user info, query or fragment.
fn check_issuer(issuer: &str) -> Result<(), String> {
    let rest = if let Some(r) = issuer.strip_prefix("https://") {
        r
    } else if let Some(r) = issuer.strip_prefix("http://") {
        let authority = r.split('/').next().unwrap_or("");
        let loopback = authority.starts_with("[::1]")
            || matches!(authority.split(':').next(), Some("127.0.0.1" | "localhost"));
        if !loopback {
            return Err(format!(
                "issuer {issuer:?}: http is allowed only on loopback"
            ));
        }
        r
    } else {
        return Err(format!("issuer {issuer:?}: must be https"));
    };
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || host.contains('@') || issuer.contains(['?', '#']) {
        return Err(format!("issuer {issuer:?}: not a plain URL"));
    }
    Ok(())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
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
                if p.client_id.is_empty() {
                    return Err(err("client_id is empty".into()));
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
                    .map(|r| Rule::parse(r))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(err)?;
                let admin = p
                    .admin
                    .iter()
                    .map(|r| Rule::parse(r))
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
