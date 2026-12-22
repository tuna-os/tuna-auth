//! Root helper (`tuna-idtasks`) that creates plain home directories for
//! `tuna-idbroker`.
//!
//! Creates `/home/<user>` from `/etc/skel`, sets `0700` permissions, assigns
//! ownership to `(uid, uid)` inside [`tuna_userdb::UID_MIN`]..=[`tuna_userdb::UID_MAX`],
//! and applies SELinux file contexts (`restorecon`) when present. Nothing else.

pub mod home;
pub mod protocol;
pub mod serve;

pub use home::{
    DEFAULT_HOME_ROOT, DEFAULT_SKEL_DIR, EnsureHomeOutcome, HOME_MODE, HomeConfig, HomeError,
    RealSystem, System, ensure_home, validate_ids, validate_username,
};
pub use protocol::{
    DEFAULT_SOCKET, EnsureHomeRequest, MAX_ERR_LEN, MAX_FRAME, MAX_USER_LEN, ProtoError, TaskError,
    TaskErrorCode, TaskReply, VERSION, check_socket, client_ensure_home, connect_ensure_home,
};
pub use serve::{
    HomeService, IDLE_TIMEOUT, MAX_CONNECTIONS, MAX_LIFETIME, serve, serve_connection,
};
