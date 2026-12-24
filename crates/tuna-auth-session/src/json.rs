//! Minimal JSON parser (no dependencies), enough for OAuth endpoint replies.

use zeroize::{Zeroize, Zeroizing};

const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

/// Replies hold tokens and client secrets; strings are wiped on drop.
impl Drop for Value {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Value {
    /// Zeroes every string in this tree.
    fn wipe(&mut self) {
        match self {
            Value::Str(s) => s.zeroize(),
            Value::Arr(a) => a.iter_mut().for_each(Value::wipe),
            Value::Obj(m) => m.iter_mut().for_each(|(_, v)| v.wipe()),
            _ => {}
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

pub(crate) fn opt_str(v: &Value, key: &str) -> Result<Option<String>, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{key} is not a string")),
    }
}

pub(crate) fn opt_u64(v: &Value, key: &str) -> Result<Option<u64>, String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Num(n)) if *n >= 0.0 && n.fract() == 0.0 && *n < 1.8e19 => Ok(Some(*n as u64)),
        Some(_) => Err(format!("{key} is not a non-negative integer")),
    }
}

/// Parses a complete JSON document; trailing non-whitespace is an error.
pub(crate) fn parse(input: &str) -> Result<Value, String> {
    let mut p = Parser {
        b: input.as_bytes(),
        i: 0,
    };
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err("trailing characters after JSON value".into());
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<(), String> {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", c as char, self.i))
        }
    }

    fn lit(&mut self, word: &str, v: Value) -> Result<Value, String> {
        if self.b[self.i..].starts_with(word.as_bytes()) {
            self.i += word.len();
            Ok(v)
        } else {
            Err(format!("invalid literal at byte {}", self.i))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("nesting too deep".into());
        }
        self.ws();
        match self.b.get(self.i) {
            None => Err("unexpected end of input".into()),
            Some(b'{') => {
                self.i += 1;
                let mut m = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b'}') {
                    self.i += 1;
                    return Ok(Value::Obj(m));
                }
                loop {
                    self.ws();
                    let k = self.string()?;
                    self.ws();
                    self.eat(b':')?;
                    let v = self.value(depth + 1)?;
                    m.push((k, v));
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(Value::Obj(m));
                        }
                        _ => return Err("expected ',' or '}'".into()),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b.get(self.i) == Some(&b']') {
                    self.i += 1;
                    return Ok(Value::Arr(a));
                }
                loop {
                    a.push(self.value(depth + 1)?);
                    self.ws();
                    match self.b.get(self.i) {
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(Value::Arr(a));
                        }
                        _ => return Err("expected ',' or ']'".into()),
                    }
                }
            }
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.lit("true", Value::Bool(true)),
            Some(b'f') => self.lit("false", Value::Bool(false)),
            Some(b'n') => self.lit("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(format!("unexpected character at byte {}", self.i)),
        }
    }

    fn number(&mut self) -> Result<Value, String> {
        let start = self.i;
        while matches!(
            self.b.get(self.i),
            Some(b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
        ) {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        // Reject forms JSON forbids but f64::from_str accepts.
        let digits = s.strip_prefix('-').unwrap_or(s);
        let bad_lead = digits.len() > 1
            && digits.starts_with('0')
            && !digits.starts_with("0.")
            && !digits.starts_with("0e")
            && !digits.starts_with("0E");
        if bad_lead || digits.starts_with('.') || digits.ends_with('.') || s.starts_with('+') {
            return Err(format!("invalid number '{s}'"));
        }
        match s.parse::<f64>() {
            Ok(n) if n.is_finite() => Ok(Value::Num(n)),
            _ => Err(format!("invalid number '{s}'")),
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let h = self
            .b
            .get(self.i..self.i + 4)
            .ok_or("truncated \\u escape")?;
        let s = std::str::from_utf8(h).map_err(|_| "bad \\u escape")?;
        if !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("bad \\u escape".into());
        }
        self.i += 4;
        u32::from_str_radix(s, 16).map_err(|e| e.to_string())
    }

    /// Bytes up to the closing quote, at least the decoded length.
    fn string_len(&self) -> usize {
        let rest = &self.b[self.i..];
        let mut n = 0;
        while let Some(&c) = rest.get(n) {
            match c {
                b'"' => break,
                b'\\' => n += 2,
                _ => n += 1,
            }
        }
        n.min(rest.len())
    }

    /// The buffer a string is decoded into. Sized up front, as growing would
    /// leave unwiped copies of a secret, and wiped if parsing fails part way.
    fn string_buffer(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(Vec::with_capacity(self.string_len()))
    }

    fn string(&mut self) -> Result<String, String> {
        self.eat(b'"')?;
        let mut out = self.string_buffer();
        loop {
            let c = *self.b.get(self.i).ok_or("unterminated string")?;
            self.i += 1;
            match c {
                b'"' => break,
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("unterminated escape")?;
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.b.get(self.i..self.i + 2) != Some(b"\\u") {
                                    return Err("unpaired surrogate".into());
                                }
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("unpaired surrogate".into());
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                hi
                            };
                            char::from_u32(cp).ok_or("unpaired surrogate")?
                        }
                        _ => return Err("invalid escape".into()),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                0..=0x1f => return Err("control character in string".into()),
                _ => out.push(c),
            }
        }
        String::from_utf8(std::mem::take(&mut *out)).map_err(|e| e.to_string())
    }
}

/// Escapes `s` as the contents of a JSON string (without the quotes).
pub(crate) fn escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    // Sized for the worst case (`\u00XX`): growing would leave an unwiped
    // copy of a secret behind.
    let mut o = String::with_capacity(s.len() * 6);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                o.push_str("\\u00");
                o.push(HEX[c as usize >> 4] as char);
                o.push(HEX[c as usize & 15] as char);
            }
            c => o.push(c),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn strings_left(v: &Value) -> usize {
        match v {
            Value::Str(s) => s.len(),
            Value::Arr(a) => a.iter().map(strings_left).sum(),
            Value::Obj(m) => m.iter().map(|(_, v)| strings_left(v)).sum(),
            _ => 0,
        }
    }

    #[test]
    fn parsed_tree_strings_are_wiped() {
        let mut v = parse(r#"{"a":"secret","b":["secret",{"c":"secret"}]}"#).unwrap();
        assert_eq!(strings_left(&v), 18);
        v.wipe();
        assert_eq!(strings_left(&v), 0);
    }

    #[test]
    fn partly_read_string_is_wiped_on_drop() {
        fn wiped<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let p = Parser { b: b"secret", i: 0 };
        wiped(&p.string_buffer());
    }

    #[test]
    fn escape_never_reallocates() {
        for s in ["sec\"ret", "a\\b\n", "\u{1}\u{1f}", "plain"] {
            // Growth would free a partial copy of the secret unwiped.
            assert_eq!(escape(s).capacity(), s.len() * 6, "{s:?}");
        }
        assert_eq!(escape("\u{1}\u{1f}"), "\\u0001\\u001f");
    }
}
