//! `tuna-idfido`: the helper that talks CTAP to a security key for
//! `tuna-idbroker` (docs/passkey-sign-in.md, implementation slice 3). It
//! decides nothing about who may sign in: the broker verifies what the key
//! returns.
//!
//! This crate has the wire [`protocol`], the PIN-attempt rules ([`helper`]) and
//! the one-connection server ([`serve`]). The CTAP backend is the `ctap`
//! module, behind the non-default feature of that name. Without it the binary
//! answers every request with [`Failure::Other`]. Nothing is installed or
//! enabled.

#[cfg(feature = "ctap")]
pub mod ctap;
pub mod helper;
pub mod protocol;
pub mod serve;

pub use helper::{Backend, Key, MIN_PIN_RETRIES, handle};
pub use protocol::{Assertion, Failure, ProtoError, Reply, Request, read_frame, write_frame};
pub use serve::{REQUEST_TIMEOUT, serve};
