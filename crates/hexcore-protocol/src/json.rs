use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::json_parser::parse_with_mode;

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Minimal RFC 8259 JSON value tree using deterministic `BTreeMap` object keys.
#[derive(Debug, Clone, PartialEq)]
pub enum WireJson {
    Null,
    Bool(bool),
    Uint(u64),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<WireJson>),
    Object(BTreeMap<String, WireJson>),
}

/// Public RFC 8259 JSON value alias exposed as `hexcore_protocol::json::Json`.
pub use WireJson as Json;

impl WireJson {
    /// Parses a complete UTF-8 JSON document.
    pub fn parse(input: &str) -> Result<Self, String> {
        parse_with_mode(input, false)
    }

    /// Parses a complete UTF-8 JSON document under strict RFC 8259 lexical rules.
    pub fn parse_strict(input: &str) -> Result<Self, String> {
        parse_with_mode(input, true)
    }

    #[must_use]
    pub fn field(&self, key: &str) -> Option<&WireJson> {
        self.as_object().and_then(|map| map.get(key))
    }

    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, WireJson>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_array(&self) -> Option<&[WireJson]> {
        match self {
            Self::Array(items) => Some(items),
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
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(n) => Some(*n),
            Self::Int(n) if *n >= 0 => Some(*n as u64),
            _ => None,
        }
    }
}

/// Appends JSON-escaped string contents (without surrounding quotes) to `out`.
///
/// Escapes `\"`, `\\`, `\n`, `\r`, `\t`, other `U+0000..=U+001F` as lowercase `\u00xx`,
/// and emits `/` and all non-ASCII UTF-8 characters raw.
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
