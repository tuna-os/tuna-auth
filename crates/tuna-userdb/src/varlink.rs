//! Varlink call handling for `io.systemd.UserDatabase`, without sockets.
//!
//! [`Directory::handle`] takes one request message (the JSON text before the
//! NUL terminator) and returns the reply messages to write, each also
//! without the terminator. The socket server only frames and writes them.

use crate::group::{GroupQuery, GroupRecord, get_group_record};
use crate::memberships::{MembershipQuery, get_memberships, membership_json};
use crate::query::{UserQuery, get_user_record};
use crate::record::{UserRecord, json_string};
use tuna_auth_policy::Membership;

const INTERFACE: &str = "io.systemd.UserDatabase";
const ERR_METHOD_NOT_FOUND: &str = "org.varlink.service.MethodNotFound";
const ERR_INVALID_PARAMETER: &str = "org.varlink.service.InvalidParameter";
const ERR_EXPECTED_MORE: &str = "org.varlink.service.ExpectedMore";

/// A parsed JSON value. Numbers keep their source text.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.s.get(self.i).is_some_and(u8::is_ascii_whitespace) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        self.ws();
        (self.s.get(self.i) == Some(&c)).then(|| self.i += 1)
    }

    fn lit(&mut self, w: &str, v: Value) -> Option<Value> {
        let end = self.i.checked_add(w.len())?;
        (self.s.get(self.i..end)? == w.as_bytes()).then(|| {
            self.i = end;
            v
        })
    }

    fn value(&mut self) -> Option<Value> {
        self.ws();
        match *self.s.get(self.i)? {
            b'n' => self.lit("null", Value::Null),
            b't' => self.lit("true", Value::Bool(true)),
            b'f' => self.lit("false", Value::Bool(false)),
            b'"' => self.string().map(Value::Str),
            b'[' | b'{' => {
                self.depth += 1;
                if self.depth > 16 {
                    return None;
                }
                let v = if self.s[self.i] == b'[' {
                    self.array()
                } else {
                    self.object()
                };
                self.depth -= 1;
                v
            }
            b'-' | b'0'..=b'9' => {
                let st = self.i;
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|c| matches!(c, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
                {
                    self.i += 1;
                }
                std::str::from_utf8(&self.s[st..self.i])
                    .ok()
                    .map(|t| Value::Num(t.to_owned()))
            }
            _ => None,
        }
    }

    fn array(&mut self) -> Option<Value> {
        self.eat(b'[')?;
        let mut v = Vec::new();
        if self.eat(b']').is_some() {
            return Some(Value::Arr(v));
        }
        loop {
            v.push(self.value()?);
            if self.eat(b',').is_none() {
                self.eat(b']')?;
                return Some(Value::Arr(v));
            }
        }
    }

    fn object(&mut self) -> Option<Value> {
        self.eat(b'{')?;
        let mut m = Vec::new();
        if self.eat(b'}').is_some() {
            return Some(Value::Obj(m));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.eat(b':')?;
            m.push((k, self.value()?));
            if self.eat(b',').is_none() {
                self.eat(b'}')?;
                return Some(Value::Obj(m));
            }
        }
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = std::str::from_utf8(self.s.get(self.i..self.i + 4)?).ok()?;
        self.i += 4;
        u32::from_str_radix(h, 16).ok()
    }

    fn string(&mut self) -> Option<String> {
        if self.s.get(self.i) != Some(&b'"') {
            return None;
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.s.get(self.i)?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).ok(),
                b'\\' => {
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    let ch = match e {
                        b'"' | b'\\' | b'/' => char::from(e),
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xD800..0xDC00).contains(&cp) {
                                if self.s.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return None;
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                            }
                            char::from_u32(cp)?
                        }
                        _ => return None,
                    };
                    let mut b = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                }
                c if c < 0x20 => return None,
                c => out.push(c),
            }
        }
    }
}

fn parse(text: &str) -> Option<Value> {
    let mut p = Parser {
        s: text.as_bytes(),
        i: 0,
        depth: 0,
    };
    let v = p.value()?;
    p.ws();
    (p.i == p.s.len()).then_some(v)
}

/// What the broker serves.
#[derive(Debug, Clone, Default)]
pub struct Directory {
    pub users: Vec<UserRecord>,
    pub groups: Vec<GroupRecord>,
    pub memberships: Vec<Membership>,
}

fn error(name: &str) -> String {
    format!("{{\"error\":{}}}", json_string(name))
}

fn error_param(name: &str, key: &str, val: &str) -> String {
    format!(
        "{{\"error\":{},\"parameters\":{{{}:{}}}}}",
        json_string(name),
        json_string(key),
        json_string(val)
    )
}

/// An optional string parameter; `Err` names the bad parameter.
fn opt_str(p: &Value, key: &'static str) -> Result<Option<String>, &'static str> {
    match p.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(key),
    }
}

/// An optional u32 parameter; `Err` names the bad parameter.
fn opt_u32(p: &Value, key: &'static str) -> Result<Option<u32>, &'static str> {
    match p.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Num(n)) => n.parse().map(Some).map_err(|_| key),
        Some(_) => Err(key),
    }
}

/// Turn lookup results into reply messages. `wrap` builds the parameters
/// object of one reply. Several results need the `more` flag.
fn replies(found: Result<Vec<String>, &'static str>, more: bool) -> Vec<String> {
    let items = match found {
        Ok(i) => i,
        Err(e) => return vec![error(e)],
    };
    if items.len() > 1 && !more {
        return vec![error(ERR_EXPECTED_MORE)];
    }
    let last = items.len().saturating_sub(1);
    items
        .into_iter()
        .enumerate()
        .map(|(n, p)| {
            let cont = if more && n != last {
                ",\"continues\":true"
            } else {
                ""
            };
            format!("{{\"parameters\":{p}{cont}}}")
        })
        .collect()
}

impl Directory {
    /// Handle one request message; returns the reply messages in order.
    pub fn handle(&self, request: &str) -> Vec<String> {
        let Some(req) = parse(request) else {
            return vec![error(ERR_INVALID_PARAMETER)];
        };
        let Some(Value::Str(method)) = req.get("method") else {
            return vec![error(ERR_INVALID_PARAMETER)];
        };
        let more = matches!(req.get("more"), Some(Value::Bool(true)));
        let empty = Value::Obj(Vec::new());
        let params = match req.get("parameters") {
            None | Some(Value::Null) => &empty,
            Some(p @ Value::Obj(_)) => p,
            Some(_) => return vec![error(ERR_INVALID_PARAMETER)],
        };
        let Some(name) = method
            .strip_prefix(INTERFACE)
            .and_then(|m| m.strip_prefix('.'))
        else {
            return vec![error_param(ERR_METHOD_NOT_FOUND, "method", method)];
        };
        match name {
            "GetUserRecord" => self.user(params, more),
            "GetGroupRecord" => self.group(params, more),
            "GetMemberships" => self.members(params, more),
            _ => vec![error_param(ERR_METHOD_NOT_FOUND, "method", method)],
        }
    }

    fn user(&self, p: &Value, more: bool) -> Vec<String> {
        let q = (|| {
            Ok::<_, &str>(UserQuery {
                uid: opt_u32(p, "uid")?,
                user_name: opt_str(p, "userName")?,
                service: opt_str(p, "service")?,
            })
        })();
        match q {
            Err(k) => vec![error_param(ERR_INVALID_PARAMETER, "parameter", k)],
            Ok(q) => replies(
                get_user_record(&self.users, &q).map(|v| {
                    v.iter()
                        .map(|u| format!("{{\"record\":{},\"incomplete\":false}}", u.to_json()))
                        .collect()
                }),
                more,
            ),
        }
    }

    fn group(&self, p: &Value, more: bool) -> Vec<String> {
        let q = (|| {
            Ok::<_, &str>(GroupQuery {
                gid: opt_u32(p, "gid")?,
                group_name: opt_str(p, "groupName")?,
                service: opt_str(p, "service")?,
            })
        })();
        match q {
            Err(k) => vec![error_param(ERR_INVALID_PARAMETER, "parameter", k)],
            Ok(q) => replies(
                get_group_record(&self.groups, &q).map(|v| {
                    v.iter()
                        .map(|g| format!("{{\"record\":{},\"incomplete\":false}}", g.to_json()))
                        .collect()
                }),
                more,
            ),
        }
    }

    fn members(&self, p: &Value, more: bool) -> Vec<String> {
        let q = (|| {
            Ok::<_, &str>(MembershipQuery {
                user_name: opt_str(p, "userName")?,
                group_name: opt_str(p, "groupName")?,
                service: opt_str(p, "service")?,
            })
        })();
        match q {
            Err(k) => vec![error_param(ERR_INVALID_PARAMETER, "parameter", k)],
            Ok(q) => replies(
                get_memberships(&self.memberships, &q)
                    .map(|v| v.into_iter().map(membership_json).collect()),
                more,
            ),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tuna_auth_policy::memberships_for;

    fn dir() -> Directory {
        let users = vec![
            UserRecord::new("alice", 2_000_300_000, None),
            UserRecord::new("bob", 2_000_300_001, None),
        ];
        let groups = users.iter().map(GroupRecord::private_for).collect();
        Directory {
            users,
            groups,
            memberships: memberships_for("alice", true),
        }
    }

    fn call(method: &str, params: &str, more: bool) -> Vec<String> {
        dir().handle(&format!(
            "{{\"method\":\"io.systemd.UserDatabase.{method}\",\"parameters\":{params},\"more\":{more}}}"
        ))
    }

    #[test]
    fn user_by_name() {
        let r = call(
            "GetUserRecord",
            "{\"userName\":\"bob\",\"service\":\"io.tuna.idbroker\"}",
            false,
        );
        assert_eq!(r.len(), 1);
        assert!(r[0].starts_with("{\"parameters\":{\"record\":{\"userName\":\"bob\""));
        assert!(r[0].ends_with("\"incomplete\":false}}"));
    }

    #[test]
    fn enumerate_needs_more() {
        let r = call("GetUserRecord", "{}", false);
        assert_eq!(r, vec!["{\"error\":\"org.varlink.service.ExpectedMore\"}"]);
        let r = call("GetUserRecord", "{}", true);
        assert_eq!(r.len(), 2);
        assert!(r[0].ends_with(",\"continues\":true}"));
        assert!(!r[1].contains("continues"));
    }

    #[test]
    fn errors() {
        assert_eq!(
            call("GetUserRecord", "{\"userName\":\"eve\"}", false),
            vec!["{\"error\":\"io.systemd.UserDatabase.NoRecordFound\"}"]
        );
        assert_eq!(
            call("GetGroupRecord", "{\"service\":\"x\"}", false),
            vec!["{\"error\":\"io.systemd.UserDatabase.BadService\"}"]
        );
        assert_eq!(
            call("GetUserRecord", "{\"uid\":-1}", false),
            vec![
                "{\"error\":\"org.varlink.service.InvalidParameter\",\"parameters\":{\"parameter\":\"uid\"}}"
            ]
        );
        assert_eq!(
            call("Nope", "{}", false),
            vec![
                "{\"error\":\"org.varlink.service.MethodNotFound\",\"parameters\":{\"method\":\"io.systemd.UserDatabase.Nope\"}}"
            ]
        );
        assert_eq!(dir().handle("not json").len(), 1);
        assert!(dir().handle("{\"method\":1}")[0].contains("InvalidParameter"));
    }

    #[test]
    fn group_and_memberships() {
        let r = call("GetGroupRecord", "{\"gid\":2000300001}", false);
        assert!(r[0].contains("\"groupName\":\"bob\""));
        let r = call("GetMemberships", "{\"groupName\":\"wheel\"}", false);
        assert_eq!(
            r,
            vec!["{\"parameters\":{\"userName\":\"alice\",\"groupName\":\"wheel\"}}"]
        );
    }

    #[test]
    fn parser_edge_cases() {
        let v = parse("{\"a\":[1,{\"b\":null}],\"s\":\"\\u00e9\\ud83d\\ude00\\n\"}").unwrap();
        assert_eq!(v.get("s"), Some(&Value::Str("é😀\n".into())));
        assert!(parse("{\"a\":1} x").is_none());
        assert!(parse("\"\\ud83d\"").is_none());
        assert!(parse(&"[".repeat(100)).is_none());
    }
}
