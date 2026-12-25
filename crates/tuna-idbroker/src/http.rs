//! The broker's HTTP transport to identity providers. Blocking, rustls with
//! `ring`, certificates checked against the system trust store (so a locally
//! installed CA works). There is no way to turn verification off.
//!
//! - HTTPS only; plain HTTP on loopback hosts only.
//! - No redirects are followed, and no proxy is taken from the environment.
//! - A connect timeout, a total timeout that includes reading the body, and
//!   a limit on the body size.
//! - Errors carry no text from the request, the response or the URL.
//! - A provider that sent anything is never reported as unreachable, nor is
//!   one that reset the connection or did not take the whole request: it may
//!   have answered first.
//!
//! Secrets: the response body and the caller's buffers can be wiped. ureq
//! and rustls also copy headers and bodies into their own buffers, which
//! are freed without being wiped.

use std::cell::Cell;
use std::fmt;
use std::io::{self, Read};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use ureq::config::Config;
use ureq::http::{HeaderValue, Response as HttpResponse, Uri, header};
use ureq::tls::{RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
};
use ureq::{Agent, Body};
use zeroize::Zeroizing;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// For the whole exchange: name lookup to the last byte of the body.
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
pub const MAX_RESPONSE_BYTES: usize = 1 << 20;
/// Room for a large token, and well within what ureq can put in one header.
const MAX_AUTHORIZATION_BYTES: usize = 64 * 1024;

/// An answer from a provider, whatever its status. A 3xx is not followed.
pub struct Response {
    pub status: u16,
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("body", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not `https://` (or loopback `http://`), or not a plain URL.
    RefusedUrl,
    /// The `Authorization` value cannot be sent in a header, or is too long.
    BadHeader,
    /// The name did not resolve.
    Dns,
    /// No connection, or it broke.
    Connect,
    /// The handshake or the certificate check failed.
    Tls,
    Timeout,
    /// The exchange failed after the provider had begun to answer, or in a
    /// way that may have lost an answer. Its status, if it sent one, is lost.
    CutShort,
    /// The answer was not acceptable HTTP.
    BadResponse,
    /// The body is over [`MAX_RESPONSE_BYTES`].
    TooLarge,
}

impl Error {
    /// The provider could not be reached, as opposed to it (or the caller)
    /// doing something wrong.
    pub fn is_unreachable(self) -> bool {
        matches!(self, Self::Dns | Self::Connect | Self::Tls | Self::Timeout)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RefusedUrl => "URL refused: https only (http on loopback)",
            Self::BadHeader => "invalid Authorization value",
            Self::Dns => "provider name did not resolve",
            Self::Connect => "connection to the provider failed",
            Self::Tls => "TLS with the provider failed",
            Self::Timeout => "provider timed out",
            Self::CutShort => "the exchange with the provider broke off",
            Self::BadResponse => "bad response from the provider",
            Self::TooLarge => "response from the provider is too large",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlError {
    Scheme,
    NotLoopback,
    Malformed,
}

/// Accept `https://` URLs, and `http://` only for loopback hosts. No user
/// info or fragment, and a strict authority: `host` or `host:port`.
pub(crate) fn check_url(url: &str) -> Result<(), UrlError> {
    let (plain, rest) = if let Some(r) = url.strip_prefix("https://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (true, r)
    } else {
        return Err(UrlError::Scheme);
    };
    if !url.bytes().all(|b| b.is_ascii_graphic()) || url.contains('#') {
        return Err(UrlError::Malformed);
    }
    // The library's own parser, which also limits the length and the
    // characters of the path: what passes here can be sent.
    if url.parse::<Uri>().is_err() {
        return Err(UrlError::Malformed);
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    // `end` is where the host stops and an optional `:port` begins.
    let end = if authority.starts_with('[') {
        authority.find(']').ok_or(UrlError::Malformed)? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, port) = authority.split_at(end);
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        }
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok());
    if !host_ok || !port_ok {
        return Err(UrlError::Malformed);
    }
    if plain && !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return Err(UrlError::NotLoopback);
    }
    Ok(())
}

/// ureq's resolver passes a failed lookup on as an I/O error, which would
/// look like a failed connection. Report it as a name that did not resolve.
#[derive(Debug, Default)]
struct Lookup(DefaultResolver);

impl Resolver for Lookup {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        // A lookup that runs out of time is `Error::Timeout`, not `Io`.
        self.0.resolve(uri, config, timeout).map_err(|e| match e {
            ureq::Error::Io(_) => ureq::Error::HostNotFound,
            other => other,
        })
    }
}

thread_local! {
    /// Whether the provider may have answered this thread's current request.
    /// The blocking client sends and reads on the caller's thread.
    static REACHED: Cell<bool> = const { Cell::new(false) };
}

/// Wraps the transport, above TLS, to set [`REACHED`]: ureq's errors do not
/// say whether any of the answer had arrived, or could have.
///
/// A provider may answer and close without reading the request. Sending then
/// fails and the answer is never read; over TLS, rustls keeps the failed
/// write to itself and reports it from the next read, again instead of the
/// answer. So only a connection that stays silent until it times out or ends
/// leaves the provider unreached.
#[derive(Debug)]
struct Listen;

impl<In: Transport> Connector<In> for Listen {
    type Out = Listening<In>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(Listening))
    }
}

#[derive(Debug)]
struct Listening<T>(T);

impl<T: Transport> Transport for Listening<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.0.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let sent = self.0.transmit_output(amount, timeout);
        if sent.is_err() {
            REACHED.set(true);
        }
        sent
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let got = self.0.await_input(timeout);
        match &got {
            Ok(false) => {}
            Err(e) if is_silence(e) => {}
            Ok(true) | Err(_) => REACHED.set(true),
        }
        got
    }

    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }

    fn is_tls(&self) -> bool {
        self.0.is_tls()
    }
}

/// Nothing came: the time ran out, or the connection ended (over TLS, without
/// saying so first).
fn is_silence(e: &ureq::Error) -> bool {
    matches!(e, ureq::Error::Io(io) if io.kind() == io::ErrorKind::UnexpectedEof)
        || classify(e) == Error::Timeout
}

/// Keeps no connection open between requests.
#[derive(Debug, Clone)]
pub struct Client {
    agent: Agent,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        Self::with_timeouts(CONNECT_TIMEOUT, TOTAL_TIMEOUT)
    }

    pub fn with_timeouts(connect: Duration, total: Duration) -> Self {
        // rustls deprecates `ring` because it has no post-quantum key
        // exchange. The alternative, aws-lc, is deliberately not built.
        #[allow(deprecated)]
        let ring = rustls::crypto::ring::default_provider();
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(Arc::new(ring))
            .build();
        let config = Agent::config_builder()
            .tls_config(tls)
            .proxy(None)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(connect))
            .timeout_global(Some(total))
            .max_idle_connections(0)
            .max_idle_connections_per_host(0)
            .user_agent(concat!("tuna-idbroker/", env!("CARGO_PKG_VERSION")))
            .accept("application/json")
            .build();
        let connector = DefaultConnector::new().chain(Listen);
        let agent = Agent::with_parts(config, connector, Lookup::default());
        Client { agent }
    }

    /// `authorization` is the whole header value, such as `Bearer …`.
    pub fn get(&self, url: &str, authorization: Option<&str>) -> Result<Response, Error> {
        let auth = prepare(url, authorization)?;
        let mut request = self.agent.get(url);
        if let Some(auth) = auth {
            request = request.header(header::AUTHORIZATION, auth);
        }
        exchange(|| request.call())
    }

    /// POST an already encoded `application/x-www-form-urlencoded` body.
    pub fn post_form(
        &self,
        url: &str,
        body: &str,
        authorization: Option<&str>,
    ) -> Result<Response, Error> {
        self.post(
            url,
            "application/x-www-form-urlencoded",
            body,
            authorization,
        )
    }

    pub fn post_json(
        &self,
        url: &str,
        body: &str,
        authorization: Option<&str>,
    ) -> Result<Response, Error> {
        self.post(url, "application/json", body, authorization)
    }

    fn post(
        &self,
        url: &str,
        content_type: &str,
        body: &str,
        authorization: Option<&str>,
    ) -> Result<Response, Error> {
        let auth = prepare(url, authorization)?;
        let mut request = self.agent.post(url).content_type(content_type);
        if let Some(auth) = auth {
            request = request.header(header::AUTHORIZATION, auth);
        }
        exchange(|| request.send(body))
    }
}

/// Check the URL and build the header, before anything is sent.
fn prepare(url: &str, authorization: Option<&str>) -> Result<Option<HeaderValue>, Error> {
    check_url(url).map_err(|_| Error::RefusedUrl)?;
    authorization
        .map(|a| {
            if a.len() > MAX_AUTHORIZATION_BYTES {
                return Err(Error::BadHeader);
            }
            let mut v = HeaderValue::from_str(a).map_err(|_| Error::BadHeader)?;
            v.set_sensitive(true);
            Ok(v)
        })
        .transpose()
}

/// Send a request and read the answer, on this thread.
fn exchange(
    send: impl FnOnce() -> Result<HttpResponse<Body>, ureq::Error>,
) -> Result<Response, Error> {
    REACHED.set(false);
    receive(send()).map_err(|e| {
        if e.is_unreachable() && REACHED.get() {
            Error::CutShort
        } else {
            e
        }
    })
}

fn receive(sent: Result<HttpResponse<Body>, ureq::Error>) -> Result<Response, Error> {
    let mut response = sent.map_err(|e| classify(&e))?;
    let status = response.status().as_u16();
    // Allocated once, so that no unwiped copy is left behind by growth. One
    // byte more than the limit tells an oversized body from a full one.
    let mut body = Zeroizing::new(vec![0; MAX_RESPONSE_BYTES + 1]);
    let mut reader = response.body_mut().as_reader();
    let mut len = 0;
    while len < body.len() {
        match reader.read(&mut body[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(classify(&ureq::Error::from(e))),
        }
    }
    if len > MAX_RESPONSE_BYTES {
        return Err(Error::TooLarge);
    }
    body.truncate(len);
    Ok(Response { status, body })
}

/// The library's own text is dropped: it can quote the URL or the response.
fn classify(e: &ureq::Error) -> Error {
    match e {
        ureq::Error::Timeout(_) => Error::Timeout,
        ureq::Error::HostNotFound => Error::Dns,
        ureq::Error::Rustls(_) | ureq::Error::Tls(_) | ureq::Error::TlsRequired => Error::Tls,
        ureq::Error::ConnectionFailed => Error::Connect,
        ureq::Error::Io(io) => {
            if io.get_ref().is_some_and(|i| i.is::<rustls::Error>()) {
                Error::Tls
            } else if io.kind() == io::ErrorKind::TimedOut {
                Error::Timeout
            } else {
                Error::Connect
            }
        }
        ureq::Error::BadUri(_) => Error::RefusedUrl,
        _ => Error::BadResponse,
    }
}
