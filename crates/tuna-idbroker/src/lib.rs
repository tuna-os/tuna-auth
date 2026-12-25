//! tuna-idbroker: the unprivileged half of TunaOS's login stack.
//!
//! It answers `pam_tuna.so` over a root-only socket, signs people in at
//! their identity provider, and (in later slices) serves the users it has
//! provisioned through systemd's userdb varlink API.

#![forbid(unsafe_code)]

pub mod config;
pub mod discovery;
pub mod http;
pub mod idfido;
pub mod jwks;
pub mod log;
pub mod logind;
pub mod offline;
pub mod oidc;
pub mod pam;
pub mod registration;
pub mod server;
pub mod session;
