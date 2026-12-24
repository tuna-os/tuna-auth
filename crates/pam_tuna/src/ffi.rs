//! The PAM FFI: the only `unsafe` code in pam_tuna.
//!
//! Kept to: the `pam_sm_*` exports, `pam_get_user`, `pam_get_item`,
//! `pam_modutil_getpwnam`, one conversation call, GDM's CustomJSON struct, `free`, `geteuid`,
//! `secure_getenv` and `syslog`. Everything else is in [`crate::relay`].

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::mem::{offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use tuna_auth_proto::{MAX_BLOB, PamOp, Prompt, Secret};
use zeroize::Zeroize;

use crate::relay::{self, ConvFailed, Item, NotUtf8, Options, Pam, PamCode};

/// Opaque `pam_handle_t`.
#[repr(C)]
pub struct PamHandle {
    _opaque: [u8; 0],
}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type ConvFn = unsafe extern "C" fn(
    num_msg: c_int,
    msg: *mut *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut c_void,
) -> c_int;

/// The start of `struct passwd` (`pwd.h`); only ever read through a
/// pointer libpam returns.
#[repr(C)]
struct Passwd {
    pw_name: *const c_char,
    pw_passwd: *const c_char,
    pw_uid: u32,
}

#[repr(C)]
struct PamConv {
    conv: Option<ConvFn>,
    appdata_ptr: *mut c_void,
}

/// `GdmPamExtensionMessage` (gdm `pam-extensions/gdm-pam-extensions-common.h`).
#[repr(C)]
struct GdmExtHeader {
    length: u32,
    ty: u8,
}

/// `GdmPamExtensionJSONProtocol` (gdm `gdm-custom-json-pam-extension.h`).
#[repr(C)]
struct GdmJson {
    header: GdmExtHeader,
    protocol_name: [c_char; 64],
    version: c_uint,
    json: *mut c_char,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<GdmExtHeader>() == 8);
    assert!(offset_of!(GdmJson, protocol_name) == 8);
    assert!(offset_of!(GdmJson, version) == 72);
    assert!(offset_of!(GdmJson, json) == 80);
    assert!(size_of::<GdmJson>() == 88);
};

const PAM_SUCCESS: c_int = 0;
const PAM_SERVICE: c_int = 1;
const PAM_TTY: c_int = 3;
const PAM_RHOST: c_int = 4;
const PAM_CONV: c_int = 5;
const PAM_RUSER: c_int = 8;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;
const PAM_BINARY_PROMPT: c_int = 7;

const LOG_AUTHPRIV: c_int = 10 << 3;
const LOG_ERR: c_int = 3;
const LOG_DEBUG: c_int = 7;

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_item(pamh: *const PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
    fn pam_get_user(pamh: *mut PamHandle, user: *mut *const c_char, prompt: *const c_char)
    -> c_int;
    fn pam_modutil_getpwnam(pamh: *mut PamHandle, user: *const c_char) -> *const Passwd;
}

unsafe extern "C" {
    fn free(p: *mut c_void);
    fn geteuid() -> u32;
    fn secure_getenv(name: *const c_char) -> *const c_char;
    fn syslog(priority: c_int, format: *const c_char, ...);
}

fn log(priority: c_int, msg: &str) {
    let Ok(c) = CString::new(msg.replace('\0', "?")) else {
        return;
    };
    // SAFETY: "%s" with one valid NUL-terminated string argument.
    unsafe { syslog(LOG_AUTHPRIV | priority, c"%s".as_ptr(), c.as_ptr()) };
}

/// Copy a C string the application allocated into a `Secret`, then wipe
/// and free the original.
///
/// # Safety
/// `p` is null or a NUL-terminated string allocated with `malloc`, which
/// the caller owns and does not use again.
unsafe fn take_c_secret(p: *mut c_char) -> Option<Secret> {
    if p.is_null() {
        return None;
    }
    // SAFETY: per the contract, `p` is a valid NUL-terminated string.
    let bytes = unsafe { CStr::from_ptr(p) }.to_bytes();
    let len = bytes.len();
    let out = (len <= MAX_BLOB).then(|| Secret::new(bytes.to_vec()));
    // SAFETY: `p` points to `len` writable bytes we own (malloc'd for us).
    unsafe { std::slice::from_raw_parts_mut(p.cast::<u8>(), len) }.zeroize();
    // SAFETY: malloc'd by the application, ownership passed to us.
    unsafe { free(p.cast()) };
    out.filter(|s| !s.is_empty())
}

struct Handle {
    pamh: *mut PamHandle,
    json_type: Option<u8>,
}

impl Handle {
    fn conv(&self) -> Option<&PamConv> {
        let mut p: *const c_void = ptr::null();
        // SAFETY: valid handle from PAM; PAM_CONV yields a `pam_conv *`.
        let r = unsafe { pam_get_item(self.pamh, PAM_CONV, &mut p) };
        if r != PAM_SUCCESS || p.is_null() {
            return None;
        }
        // SAFETY: PAM keeps the conv struct alive for the handle's life.
        Some(unsafe { &*p.cast::<PamConv>() })
    }

    /// Send one message; returns the single response, if any.
    fn call(&self, msg: &PamMessage) -> Result<*mut PamResponse, ConvFailed> {
        let conv = self.conv().ok_or(ConvFailed)?;
        let f = conv.conv.ok_or(ConvFailed)?;
        let mut m: *const PamMessage = msg;
        let mut resp: *mut PamResponse = ptr::null_mut();
        // SAFETY: one message, valid for the call; `resp` receives a
        // malloc'd array of one response or stays null.
        let r = unsafe { f(1, &mut m, &mut resp, conv.appdata_ptr) };
        if r != PAM_SUCCESS {
            return Err(ConvFailed);
        }
        Ok(resp)
    }

    fn converse_text(&self, style: c_int, text: &str) -> Result<Option<Secret>, ConvFailed> {
        let c = CString::new(text).map_err(|_| ConvFailed)?;
        let msg = PamMessage {
            msg_style: style,
            msg: c.as_ptr(),
        };
        let resp = self.call(&msg)?;
        if resp.is_null() {
            return Ok(None);
        }
        // SAFETY: `resp` is the application's malloc'd array of one
        // response; we own it and its `resp` string.
        let out = unsafe { take_c_secret((*resp).resp) };
        // SAFETY: as above.
        unsafe { free(resp.cast()) };
        Ok(out)
    }

    fn converse_json(
        &self,
        ty: u8,
        protocol: &str,
        version: u32,
        json: &str,
    ) -> Result<Option<Secret>, ConvFailed> {
        let json = CString::new(json).map_err(|_| ConvFailed)?;
        let mut name = [0 as c_char; 64];
        for (d, s) in name.iter_mut().zip(protocol.bytes().take(63)) {
            *d = s as c_char;
        }
        let req = GdmJson {
            header: GdmExtHeader {
                length: (size_of::<GdmJson>() as u32).to_be(),
                ty,
            },
            protocol_name: name,
            version,
            json: json.as_ptr().cast_mut(),
        };
        let msg = PamMessage {
            msg_style: PAM_BINARY_PROMPT,
            msg: (&raw const req).cast(),
        };
        let resp = self.call(&msg)?;
        if resp.is_null() {
            return Ok(None);
        }
        // SAFETY: GDM answers a CustomJSON prompt with a malloc'd
        // `GdmPamExtensionJSONProtocol` whose `json` is a malloc'd string
        // (gdm_pam_extension_custom_json_response_free frees both).
        let out = unsafe {
            let r = (*resp).resp.cast::<GdmJson>();
            let out = if r.is_null() {
                None
            } else {
                let s = take_c_secret((*r).json);
                free(r.cast());
                s
            };
            free(resp.cast());
            out
        };
        Ok(out)
    }

    fn string_item(&self, item: c_int) -> Result<Option<String>, NotUtf8> {
        let mut p: *const c_void = ptr::null();
        // SAFETY: valid handle; string items yield `const char *` or null.
        let r = unsafe { pam_get_item(self.pamh, item, &mut p) };
        if r != PAM_SUCCESS || p.is_null() {
            return Ok(None);
        }
        // SAFETY: PAM string items are NUL-terminated.
        let s = unsafe { CStr::from_ptr(p.cast::<c_char>()) };
        relay::item_string(Some(s))
    }
}

impl Pam for Handle {
    fn user(&mut self) -> Option<String> {
        let mut p: *const c_char = ptr::null();
        // SAFETY: valid handle; a null prompt uses PAM's default.
        let r = unsafe { pam_get_user(self.pamh, &mut p, ptr::null()) };
        if r != PAM_SUCCESS || p.is_null() {
            return None;
        }
        // SAFETY: PAM returns a NUL-terminated string it owns.
        let s = unsafe { CStr::from_ptr(p) };
        s.to_str().ok().map(str::to_owned)
    }

    fn item(&self, item: Item) -> Result<Option<String>, NotUtf8> {
        self.string_item(match item {
            Item::Service => PAM_SERVICE,
            Item::Tty => PAM_TTY,
            Item::Rhost => PAM_RHOST,
            Item::Ruser => PAM_RUSER,
        })
    }

    fn converse(&mut self, prompt: &Prompt) -> Result<Option<Secret>, ConvFailed> {
        match prompt {
            Prompt::EchoOff(t) => self.converse_text(PAM_PROMPT_ECHO_OFF, t),
            Prompt::EchoOn(t) => self.converse_text(PAM_PROMPT_ECHO_ON, t),
            Prompt::Error(t) => self.converse_text(PAM_ERROR_MSG, t),
            Prompt::Info(t) => self.converse_text(PAM_TEXT_INFO, t),
            Prompt::CustomJson {
                protocol,
                version,
                json,
            } => {
                let ty = self.json_type.ok_or(ConvFailed)?;
                self.converse_json(ty, protocol, *version, json)
            }
        }
    }

    fn custom_json_type(&self) -> Option<u8> {
        self.json_type
    }

    fn uid(&self, user: &str) -> Option<u32> {
        let name = CString::new(user).ok()?;
        // SAFETY: valid handle and NUL-terminated name. The result is null
        // or a `passwd` that PAM keeps for the handle's life.
        let p = unsafe { pam_modutil_getpwnam(self.pamh, name.as_ptr()) };
        // SAFETY: as above.
        unsafe { p.as_ref() }.map(|p| p.pw_uid)
    }
}

/// # Safety
/// `argv` holds `argc` NUL-terminated strings, as PAM guarantees.
unsafe fn args<'a>(argc: c_int, argv: *const *const c_char) -> Option<Vec<&'a str>> {
    let n = usize::try_from(argc).ok()?;
    if n == 0 {
        return Some(Vec::new());
    }
    if argv.is_null() {
        return None;
    }
    // SAFETY: per the contract.
    let raw = unsafe { std::slice::from_raw_parts(argv, n) };
    raw.iter()
        .map(|&a| {
            if a.is_null() {
                None
            } else {
                // SAFETY: per the contract.
                unsafe { CStr::from_ptr(a) }.to_str().ok()
            }
        })
        .collect()
}

/// GDM's list of PAM extensions, from the environment. Ignored in
/// secure-execution (setuid, setgid, file capability) processes, where
/// whoever ran the program chose the environment. GDM's session worker is
/// not one.
fn gdm_extensions() -> Option<String> {
    // SAFETY: a valid NUL-terminated name.
    let p = unsafe { secure_getenv(c"GDM_SUPPORTED_PAM_EXTENSIONS".as_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string in the environment, copied at once.
    let s = unsafe { CStr::from_ptr(p) };
    s.to_str().ok().map(str::to_owned)
}

fn op_name(op: PamOp) -> &'static str {
    match op {
        PamOp::Authenticate => "auth",
        PamOp::AcctMgmt => "account",
        PamOp::OpenSession => "open_session",
        PamOp::CloseSession => "close_session",
        PamOp::SetCred => "setcred",
        PamOp::ChAuthTok => "chauthtok",
    }
}

fn entry(
    op: PamOp,
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    let r = catch_unwind(AssertUnwindSafe(|| {
        if pamh.is_null() {
            return PamCode::SystemErr;
        }
        // SAFETY: PAM passes argc/argv as documented.
        let Some(argv) = (unsafe { args(argc, argv) }) else {
            log(LOG_ERR, "pam_tuna: module arguments are not UTF-8");
            return PamCode::ServiceErr;
        };
        let opts = match Options::parse(argv) {
            Ok(o) => o,
            Err(e) => {
                log(LOG_ERR, &format!("pam_tuna: {e}"));
                return PamCode::ServiceErr;
            }
        };
        let json_type = relay::custom_json_type(gdm_extensions().as_deref());
        let mut h = Handle { pamh, json_type };
        // SAFETY: geteuid cannot fail.
        let euid = unsafe { geteuid() };
        let (code, err) = relay::run(op, flags as u32, &mut h, || relay::connect(&opts, euid));
        if let Some(e) = err {
            log(LOG_ERR, &format!("pam_tuna({}): {e}", op_name(op)));
        }
        if opts.debug {
            log(
                LOG_DEBUG,
                &format!("pam_tuna({}): returning {code:?}", op_name(op)),
            );
        }
        code
    }));
    match r {
        Ok(code) => code as c_int,
        Err(_) => {
            log(LOG_ERR, "pam_tuna: internal error (panic); failing closed");
            PamCode::SystemErr as c_int
        }
    }
}

/// # Safety
/// Called by Linux-PAM with a valid handle and `argc`/`argv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    entry(PamOp::Authenticate, pamh, flags, argc, argv)
}

/// # Safety
/// Called by Linux-PAM with a valid handle and `argc`/`argv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_acct_mgmt(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    entry(PamOp::AcctMgmt, pamh, flags, argc, argv)
}

/// # Safety
/// Called by Linux-PAM with a valid handle and `argc`/`argv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_open_session(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    entry(PamOp::OpenSession, pamh, flags, argc, argv)
}

/// # Safety
/// Called by Linux-PAM with a valid handle and `argc`/`argv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_close_session(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    entry(PamOp::CloseSession, pamh, flags, argc, argv)
}

/// # Safety
/// Called by Linux-PAM with a valid handle and `argc`/`argv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_chauthtok(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    entry(PamOp::ChAuthTok, pamh, flags, argc, argv)
}

/// Credentials are not established here: this never authenticates, so it
/// returns success without contacting the broker, as `pam_unix` does for
/// users it has no credentials for.
/// # Safety
/// Called by Linux-PAM with a valid handle and `argc`/`argv`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(
    _pamh: *mut PamHandle,
    _flags: c_int,
    _argc: c_int,
    _argv: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, chown};
    use std::process::Command;
    use std::{env, fs};

    use super::gdm_extensions;

    const CHILD: &str = "PAM_TUNA_TEST_CHILD";
    const AT_SECURE: u64 = 23;

    unsafe extern "C" {
        fn getauxval(kind: u64) -> u64;
    }

    /// The IDs on one line of `/proc/self/status`.
    fn ids(status: &str, key: &str) -> Vec<u32> {
        let line = status.lines().find_map(|l| l.strip_prefix(key));
        let words = line.unwrap_or_default().split_whitespace();
        words.filter_map(|w| w.parse().ok()).collect()
    }

    /// Runs a copy of this test binary as a setgid program, which the kernel
    /// starts in secure-execution mode. That needs a second group (or root)
    /// and no `no_new_privs`; GitHub's runners have both.
    #[test]
    fn gdm_extensions_are_ignored_in_secure_execution() {
        if env::var_os(CHILD).is_some() {
            // SAFETY: getauxval only reads the auxiliary vector.
            let secure = unsafe { getauxval(AT_SECURE) };
            println!("secure={secure} extensions={:?}", gdm_extensions());
            return;
        }
        let exe = env::current_exe().expect("test binary");
        let copy = exe.with_extension("setgid");
        fs::copy(&exe, &copy).expect("copy");
        let run = || {
            let out = Command::new(&copy)
                .args(["--exact", "--nocapture"])
                .arg("ffi::tests::gdm_extensions_are_ignored_in_secure_execution")
                .env(CHILD, "1")
                .env("GDM_SUPPORTED_PAM_EXTENSIONS", "x")
                .output()
                .expect("run the copy");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let plain = run();

        let status = fs::read_to_string("/proc/self/status").expect("status");
        let egid = ids(&status, "Gid:")[1];
        let other = if ids(&status, "Uid:")[1] == 0 {
            Some(65534)
        } else {
            ids(&status, "Groups:").into_iter().find(|&g| g != egid)
        };
        let setgid = other.map(|g| {
            chown(&copy, None, Some(g)).expect("chgrp");
            fs::set_permissions(&copy, fs::Permissions::from_mode(0o2755)).expect("chmod");
            run()
        });
        fs::remove_file(&copy).expect("remove the copy");

        // GDM's session worker is not secure-execution: the list is read.
        assert!(
            plain.contains(r#"secure=0 extensions=Some("x")"#),
            "{plain}"
        );
        match setgid {
            Some(out) if out.contains("secure=1") => {
                assert!(out.contains("secure=1 extensions=None"), "{out}");
            }
            // Do not let CI pass without having checked anything.
            out => assert!(
                env::var_os("GITHUB_ACTIONS").is_none(),
                "no secure-execution process: {out:?}"
            ),
        }
    }
}
