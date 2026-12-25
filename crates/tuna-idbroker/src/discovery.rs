//! Where a provider's endpoints are: OpenID Connect Discovery, or a Matrix
//! homeserver's `auth_metadata`. Errors carry no text from the provider.

use std::fmt;

use serde::Deserialize;

use crate::config::Kind;
use crate::http::{self, Client, check_url};

/// A provider's endpoints, each accepted by the transport.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub token_endpoint: String,
    pub device_authorization_endpoint: String,
    pub registration_endpoint: Option<String>,
    pub revocation_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Http(http::Error),
    /// Not a 200.
    Status(u16),
    /// Not the expected JSON document.
    Malformed,
    /// An OpenID provider's `issuer` is not the configured one.
    IssuerMismatch,
    /// An endpoint the transport refuses, or `http` under an `https` issuer.
    RefusedEndpoint,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(e) => e.fmt(f),
            Self::Status(s) => write!(f, "discovery answered with HTTP status {s}"),
            Self::Malformed => f.write_str("malformed discovery document"),
            Self::IssuerMismatch => f.write_str("discovery document is for another issuer"),
            Self::RefusedEndpoint => f.write_str("discovery document has a refused endpoint"),
        }
    }
}

impl std::error::Error for Error {}

/// Fetch and check the metadata of the provider configured as `issuer`.
pub fn discover(client: &Client, kind: Kind, issuer: &str) -> Result<Metadata, Error> {
    let path = match kind {
        Kind::Oidc => ".well-known/openid-configuration",
        Kind::Matrix => "_matrix/client/v1/auth_metadata",
    };
    let url = format!("{}/{path}", issuer.trim_end_matches('/'));
    let response = client.get(&url, None).map_err(Error::Http)?;
    if response.status != 200 {
        return Err(Error::Status(response.status));
    }
    parse(kind, issuer, &response.body)
}

/// Check a metadata document fetched for `issuer`.
pub fn parse(kind: Kind, issuer: &str, body: &[u8]) -> Result<Metadata, Error> {
    let m: Metadata = serde_json::from_slice(body).map_err(|_| Error::Malformed)?;
    // A client registration is bound to the issuer.
    if m.issuer.is_empty() {
        return Err(Error::Malformed);
    }
    // A homeserver's URL is not its authorization server's issuer.
    if kind == Kind::Oidc && m.issuer != issuer {
        return Err(Error::IssuerMismatch);
    }
    let https = issuer.starts_with("https://");
    let endpoints = [
        Some(&m.token_endpoint),
        Some(&m.device_authorization_endpoint),
        m.registration_endpoint.as_ref(),
        m.revocation_endpoint.as_ref(),
        m.jwks_uri.as_ref(),
    ];
    for url in endpoints.into_iter().flatten() {
        if check_url(url).is_err() || (https && !url.starts_with("https://")) {
            return Err(Error::RefusedEndpoint);
        }
    }
    Ok(m)
}
