//! Logic for serving IdP users through `io.systemd.UserDatabase`.
//!
//! Three parts: a persistent UID allocator for the fixed range
//! [`UID_MIN`]..=[`UID_MAX`] (once per issuer and subject), and builders for
//! the JSON user records the broker will serve, plus the Varlink socket
//! framing ([`serve`]). Homes are plain directories
//! (made by tuna-idtasks); no systemd-homed records are produced.

pub mod group;
pub mod memberships;
pub mod query;
pub mod record;
pub mod serve;
pub mod store;
pub mod varlink;

pub use record::{UserRecord, json_string};
pub use store::{AllocError, UidStore};

/// First UID of the Tuna range (clear of homed 60001–60513, dynamic users,
/// container 524288–1879048191 and foreign UIDs).
pub const UID_MIN: u32 = 2_000_300_000;
/// Last UID of the Tuna range, inclusive (200,000 IDs).
pub const UID_MAX: u32 = 2_000_499_999;
