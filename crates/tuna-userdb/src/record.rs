//! `io.systemd.UserDatabase` user records (JSON), plain homes only.

/// A regular user served by tuna-idbroker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub user_name: String,
    pub uid: u32,
    pub real_name: Option<String>,
    /// Plain home path, e.g. `/home/alice`; created by tuna-idtasks.
    pub home_directory: String,
    pub shell: String,
}

/// The `service` name the broker registers under.
pub const SERVICE: &str = "io.tuna.idbroker";

/// Quote `s` as a JSON string.
pub fn json_string(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

impl UserRecord {
    /// A record with home `/home/<name>` and `/bin/bash`; gid equals uid.
    pub fn new(user_name: &str, uid: u32, real_name: Option<&str>) -> Self {
        Self {
            user_name: user_name.to_owned(),
            uid,
            real_name: real_name.map(str::to_owned),
            home_directory: format!("/home/{user_name}"),
            shell: "/bin/bash".to_owned(),
        }
    }

    /// The JSON object for a `GetUserRecord` reply. No homed fields
    /// (`storage`, `secret`, ...) are emitted.
    pub fn to_json(&self) -> String {
        let mut o = format!(
            "{{\"userName\":{},\"uid\":{},\"gid\":{},\"disposition\":\"regular\"",
            json_string(&self.user_name),
            self.uid,
            self.uid
        );
        if let Some(r) = &self.real_name {
            o.push_str(&format!(",\"realName\":{}", json_string(r)));
        }
        o.push_str(&format!(
            ",\"homeDirectory\":{},\"shell\":{},\"service\":{}}}",
            json_string(&self.home_directory),
            json_string(&self.shell),
            json_string(SERVICE)
        ));
        o
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn record_json() {
        let r = UserRecord::new("alice", 2_000_300_000, Some("Alice \"A\""));
        assert_eq!(
            r.to_json(),
            "{\"userName\":\"alice\",\"uid\":2000300000,\"gid\":2000300000,\"disposition\":\"regular\",\"realName\":\"Alice \\\"A\\\"\",\"homeDirectory\":\"/home/alice\",\"shell\":\"/bin/bash\",\"service\":\"io.tuna.idbroker\"}"
        );
    }

    #[test]
    fn no_homed_fields() {
        let j = UserRecord::new("bob", 2_000_300_001, None).to_json();
        assert!(!j.contains("storage") && !j.contains("secret") && !j.contains("realName"));
    }

    #[test]
    fn escapes_control_chars() {
        assert_eq!(json_string("a\u{1}\n"), "\"a\\u0001\\n\"");
    }
}
