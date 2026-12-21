//! Bounded `#![no_std]` RFC 8259 JSON parser and string escaper for `graph-ir`.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const MAX_DEPTH: usize = 32;

/// Minimal RFC 8259 JSON value tree with deterministic `BTreeMap` object keys.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum IrJson {
    Null,
    Bool(bool),
    Uint(u64),
    Int(i64),
    Str(String),
    Array(Vec<IrJson>),
    Object(BTreeMap<String, IrJson>),
}

impl IrJson {
    /// Parses a bounded UTF-8 JSON document (`<= max_bytes`, depth `<= 32`).
    pub fn parse_bounded(input: &str, max_bytes: usize) -> Result<Self, String> {
        if input.len() > max_bytes {
            return Err(format!(
                "JSON payload exceeds max size ({} > {max_bytes} bytes)",
                input.len()
            ));
        }
        let mut p = Parser {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing JSON bytes at offset {}", p.pos));
        }
        Ok(val)
    }

    #[must_use]
    pub fn field(&self, key: &str) -> Option<&IrJson> {
        self.as_object().and_then(|m| m.get(key))
    }

    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, IrJson>> {
        match self {
            Self::Object(m) => Some(m),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[IrJson]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_usize(&self) -> Option<usize> {
        match self {
            Self::Uint(n) => usize::try_from(*n).ok(),
            Self::Int(n) if *n >= 0 => usize::try_from(*n as u64).ok(),
            _ => None,
        }
    }
}

/// Appends JSON-escaped string contents (without outer quotes) to `out`.
pub fn push_json_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u8;
                out.push_str("\\u00");
                out.push(HEX_LOWER[(code >> 4) as usize] as char);
                out.push(HEX_LOWER[(code & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

pub(crate) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    push_json_escaped(out, s);
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<IrJson, String> {
        if depth > MAX_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(IrJson::Str),
            Some(b't') => self.parse_lit(b"true", IrJson::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", IrJson::Bool(false)),
            Some(b'n') => self.parse_lit(b"null", IrJson::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(b) => Err(format!(
                "unexpected byte '{}' at offset {}",
                b as char, self.pos
            )),
            None => Err(String::from("unexpected EOF in JSON")),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], val: IrJson) -> Result<IrJson, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<IrJson, String> {
        self.bump();
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(IrJson::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(IrJson::Object(map)),
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<IrJson, String> {
        self.bump();
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(IrJson::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(IrJson::Array(items)),
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.bump();
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => self.parse_escape(&mut out)?,
                byte if byte < 0x20 => {
                    return Err(format!("unescaped control byte at offset {}", self.pos - 1));
                }
                byte if byte < 0x80 => out.push(byte as char),
                _ => {
                    let start = self.pos - 1;
                    let rest = core::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    let ch = rest.chars().next().ok_or("empty UTF-8 slice")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), String> {
        let esc = self.bump().ok_or("EOF in escape sequence")?;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000C}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let code = self.parse_hex4()?;
                let ch = char::from_u32(u32::from(code)).unwrap_or(char::REPLACEMENT_CHARACTER);
                out.push(ch);
            }
            other => return Err(format!("unknown escape \\{}", other as char)),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\u escape")?;
        let text = core::str::from_utf8(slice).map_err(|_| "invalid hex escape")?;
        let val = u16::from_str_radix(text, 16).map_err(|_| "invalid hex escape")?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_int(&mut self) -> Result<IrJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(format!("expected digit at offset {start}"));
        }
        let slice = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid number bytes"))?;
        if slice.starts_with('-') {
            slice
                .parse::<i64>()
                .map(IrJson::Int)
                .map_err(|_| format!("integer out of range: `{slice}`"))
        } else {
            slice
                .parse::<u64>()
                .map(IrJson::Uint)
                .map_err(|_| format!("unsigned integer out of range: `{slice}`"))
        }
    }
}
