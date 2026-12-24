//! `pam_tuna.so`: a PAM module that relays, and does nothing else.
//!
//! It runs as root inside whatever loaded it (GDM's worker, `sudo`,
//! `login`). It opens the broker's root-only socket, sends the PAM items,
//! shows the broker's prompts through the application's conversation
//! function, sends the answers back, and returns the broker's verdict.
//! It has no network code and no parser beyond the fixed framing in
//! [`tuna_auth_proto`]. The JSON that GDM's switchable prompt uses passes
//! through as opaque bytes.
//!
//! **Fail closed.** Only a `Verdict::Success` frame from the broker turns
//! into `PAM_SUCCESS` (and `pam_sm_setcred`, which never authenticates),
//! and only for an account in the broker's UID range, so that a compromised
//! broker cannot approve `root` or another source's user.
//! A missing broker is `PAM_AUTHINFO_UNAVAIL`, so a stack can fall through
//! to `pam_unix`. Every other error is `PAM_SYSTEM_ERR` or the operation's
//! own failure code.
//!
//! Layout: [`relay`] is the whole module logic, in safe Rust, testable
//! without PAM. `ffi` is the only place with `unsafe`: the `pam_sm_*`
//! exports, the conversation call and GDM's CustomJSON struct.

#![deny(unsafe_code)]

mod ffi;
pub mod relay;
