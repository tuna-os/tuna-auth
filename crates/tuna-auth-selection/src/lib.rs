//! `authSelection` JSON as spoken between a PAM module and gnome-shell's
//! `authServicesSSSDSwitchable.js` (and tuna-greeter), plus the lock-screen
//! filter that hides online factors from IdP users.
//!
//! No I/O, no sockets, no PAM FFI. The broker builds requests and parses
//! replies with this crate.
//!
//! "PIN" as an offline factor is the passkey PIN (`pinRequest`); SSSD has no
//! separate PIN mechanism.

use serde_json::Value;
use tuna_auth_proto::Secret;

/// Largest reply accepted, in bytes.
pub const MAX_REPLY_LEN: usize = 16 * 1024;

/// Largest SSSD request accepted, in bytes.
pub const MAX_REQUEST_LEN: usize = 16 * 1024;

/// The PAM service GDM and the lock screen share.
pub const SWITCHABLE_SERVICE: &str = "gdm-switchable-auth";

/// One selectable authentication mechanism.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mechanism {
    /// Password prompt.
    Password {
        /// Display name.
        name: String,
        /// Prompt text.
        init_prompt: String,
        /// Whether the user may pick it.
        selectable: bool,
    },
    /// Passkey device.
    Passkey {
        /// Display name.
        name: String,
        /// Prompt text.
        init_prompt: String,
        /// Whether the user may pick it.
        selectable: bool,
        /// Whether a PIN is requested.
        pin_request: bool,
        /// Remaining PIN attempts.
        pin_attempts: u32,
        /// PIN prompt text.
        pin_prompt: String,
        /// Touch prompt text.
        touch_prompt: String,
    },
    /// Online IdP device flow.
    Eidp {
        /// Display name.
        name: String,
        /// Prompt text.
        init_prompt: String,
        /// Whether the user may pick it.
        selectable: bool,
        /// Text of the link button.
        link_prompt: String,
        /// Verification URI.
        uri: String,
        /// User code.
        code: String,
        /// Seconds until the code expires.
        timeout: u32,
    },
}

/// Mechanism identity, as used in `role`, `priority` and replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `password`
    Password,
    /// `passkey`
    Passkey,
    /// `eidp`
    Eidp,
}

impl Role {
    /// The wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Password => "password",
            Role::Passkey => "passkey",
            Role::Eidp => "eidp",
        }
    }

    fn parse(s: &str) -> Option<Role> {
        match s {
            "password" => Some(Role::Password),
            "passkey" => Some(Role::Passkey),
            "eidp" => Some(Role::Eidp),
            _ => None,
        }
    }
}

impl Mechanism {
    /// Which mechanism this is.
    pub fn role(&self) -> Role {
        match self {
            Mechanism::Password { .. } => Role::Password,
            Mechanism::Passkey { .. } => Role::Passkey,
            Mechanism::Eidp { .. } => Role::Eidp,
        }
    }

    fn to_json(&self) -> String {
        let s = |v: &str| Value::from(v).to_string();
        let (name, init, sel) = match self {
            Mechanism::Password {
                name,
                init_prompt,
                selectable,
            }
            | Mechanism::Passkey {
                name,
                init_prompt,
                selectable,
                ..
            }
            | Mechanism::Eidp {
                name,
                init_prompt,
                selectable,
                ..
            } => (name, init_prompt, selectable),
        };
        let mut out = format!(
            "{{\"name\":{},\"role\":\"{}\",\"selectable\":{},\"initPrompt\":{}",
            s(name),
            self.role().as_str(),
            sel,
            s(init)
        );
        match self {
            Mechanism::Password { .. } => {}
            Mechanism::Passkey {
                pin_request,
                pin_attempts,
                pin_prompt,
                touch_prompt,
                ..
            } => {
                out += &format!(
                    ",\"pinRequest\":{pin_request},\"pinAttempts\":{pin_attempts},\"pinPrompt\":{},\"touchPrompt\":{}",
                    s(pin_prompt),
                    s(touch_prompt)
                );
            }
            Mechanism::Eidp {
                link_prompt,
                uri,
                code,
                timeout,
                ..
            } => {
                out += &format!(
                    ",\"linkPrompt\":{},\"uri\":{},\"code\":{},\"timeout\":{timeout}",
                    s(link_prompt),
                    s(uri),
                    s(code)
                );
            }
        }
        out.push('}');
        out
    }
}

/// Build the `authSelection` request. Mechanisms and `priority` keep the
/// caller's order. A repeated role is dropped after its first occurrence.
pub fn build_request(mechs: &[Mechanism]) -> String {
    let mut seen: Vec<Role> = Vec::new();
    let mut body = String::new();
    for m in mechs {
        if seen.contains(&m.role()) {
            continue;
        }
        if !seen.is_empty() {
            body.push(',');
        }
        body += &format!("\"{}\":{}", m.role().as_str(), m.to_json());
        seen.push(m.role());
    }
    let prio: Vec<String> = seen.iter().map(|r| format!("\"{}\"", r.as_str())).collect();
    format!(
        "{{\"authSelection\":{{\"mechanisms\":{{{body}}},\"priority\":[{}]}}}}",
        prio.join(",")
    )
}

/// A parsed reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The `status` string (for example `Ok` or `Cancelled`).
    pub status: String,
    /// The mechanism the user selected, if any.
    pub selected: Option<Role>,
}

/// Why a reply or an SSSD request was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Larger than [`MAX_REPLY_LEN`] or [`MAX_REQUEST_LEN`].
    TooLarge,
    /// Not valid JSON, or not the expected shape.
    Malformed,
    /// No `status`.
    MissingStatus,
    /// A mechanism other than password, passkey or eidp.
    UnknownMechanism(String),
}

/// Parse a reply `{"authSelection":{"status":...,"<mech>":{...}}}`.
pub fn parse_reply(input: &str) -> Result<Reply, ParseError> {
    if input.len() > MAX_REPLY_LEN {
        return Err(ParseError::TooLarge);
    }
    let v: Value = serde_json::from_str(input).map_err(|_| ParseError::Malformed)?;
    let obj = v
        .get("authSelection")
        .and_then(Value::as_object)
        .ok_or(ParseError::Malformed)?;
    let status = obj
        .get("status")
        .ok_or(ParseError::MissingStatus)?
        .as_str()
        .ok_or(ParseError::Malformed)?
        .to_owned();
    let mut selected = None;
    for (k, val) in obj {
        if k == "status" {
            continue;
        }
        let role = Role::parse(k).ok_or_else(|| ParseError::UnknownMechanism(k.clone()))?;
        if !val.is_object() || selected.is_some() {
            return Err(ParseError::Malformed);
        }
        selected = Some(role);
    }
    Ok(Reply { status, selected })
}

/// A parsed request from SSSD's `pam_sss`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SssdRequest {
    /// Names of the offered mechanisms, first choice first. Includes names
    /// this crate does not know.
    pub mechanisms: Vec<String>,
    /// Prompt of the password mechanism, if that is offered.
    pub password_prompt: Option<String>,
}

/// Parse a request from SSSD:
/// `{"authSelection":{"mechanisms":{"<mech>":{...}},"priority":["<mech>"]}}`.
/// SSSD up to at least 2.13.3 sends none for a user who can only use a password;
/// `pam_sss` then asks with an ordinary password prompt.
/// A mechanism counts as offered when it is in both; only the password
/// mechanism is looked into.
pub fn parse_sssd_request(input: &str) -> Result<SssdRequest, ParseError> {
    if input.len() > MAX_REQUEST_LEN {
        return Err(ParseError::TooLarge);
    }
    let v: Value = serde_json::from_str(input).map_err(|_| ParseError::Malformed)?;
    let selection = v.get("authSelection").ok_or(ParseError::Malformed)?;
    let offered = selection
        .get("mechanisms")
        .and_then(Value::as_object)
        .ok_or(ParseError::Malformed)?;
    let priority = selection
        .get("priority")
        .and_then(Value::as_array)
        .ok_or(ParseError::Malformed)?;
    let mut mechanisms: Vec<String> = Vec::new();
    let mut password_prompt = None;
    for name in priority {
        let name = name.as_str().ok_or(ParseError::Malformed)?;
        let Some(mech) = offered.get(name) else {
            continue;
        };
        if mechanisms.iter().any(|m| m == name) {
            continue;
        }
        if name == Role::Password.as_str() {
            let prompt = mech.get("prompt").and_then(Value::as_str);
            password_prompt = Some(prompt.ok_or(ParseError::Malformed)?.to_owned());
        }
        mechanisms.push(name.to_owned());
    }
    Ok(SssdRequest {
        mechanisms,
        password_prompt,
    })
}

/// Build the reply that signs in with a password, as SSSD unpacks it. It holds
/// the password: never log it.
pub fn build_sssd_password_reply(password: &str) -> Secret {
    const HEAD: &[u8] = br#"{"authSelection":{"status":"Ok","password":{"password":"#;
    const TAIL: &[u8] = b"}}}";
    // Room for the longest escape (\u00XX) of every byte and the two quotes:
    // growing the buffer would leave a copy of the password behind.
    let mut out = Vec::with_capacity(HEAD.len() + 6 * password.len() + 2 + TAIL.len());
    out.extend_from_slice(HEAD);
    serde_json::to_writer(&mut out, password).expect("a string always serializes into memory");
    out.extend_from_slice(TAIL);
    Secret::new(out)
}

/// Kind of user signing in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserKind {
    /// Local account.
    Local,
    /// Account from an identity provider.
    Idp,
}

/// Where the prompt is shown. Passed in by the caller; never sniffed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    /// Login greeter.
    Greeter,
    /// Locked session being unlocked.
    Unlock,
}

/// Mechanisms to offer. For an IdP user unlocking on the switchable service,
/// only the offline factors (password, passkey) remain; otherwise the input
/// is returned unchanged. An empty result means: fall through.
pub fn offer_for_service(
    service: &str,
    user_kind: UserKind,
    context: Context,
    mechs: Vec<Mechanism>,
) -> Vec<Mechanism> {
    if service == SWITCHABLE_SERVICE && user_kind == UserKind::Idp && context == Context::Unlock {
        mechs
            .into_iter()
            .filter(|m| m.role() != Role::Eidp)
            .collect()
    } else {
        mechs
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
