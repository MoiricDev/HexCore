use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::json::WireJson;

const MAX_DEPTH: usize = 64;

pub(crate) fn parse_with_mode(input: &str, strict: bool) -> Result<WireJson, String> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        strict,
    };
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON bytes at offset {}", parser.pos));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    strict: bool,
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

    fn parse_value(&mut self, depth: usize) -> Result<WireJson, String> {
        if depth > MAX_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(WireJson::Str),
            Some(b't') => self.parse_literal(b"true", WireJson::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", WireJson::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", WireJson::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!(
                "unexpected byte '{}' at offset {}",
                b as char, self.pos
            )),
            None => Err(String::from("unexpected EOF in JSON")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: WireJson) -> Result<WireJson, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<WireJson, String> {
        self.bump();
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(WireJson::Object(map));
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
            if self.strict && map.contains_key(&key) {
                return Err(format!("duplicate JSON object key `{key}`"));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(WireJson::Object(map)),
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<WireJson, String> {
        self.bump();
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(WireJson::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(WireJson::Array(items)),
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
                    if self.strict {
                        return Err(format!(
                            "unescaped control byte 0x{byte:02x} in JSON string at offset {}",
                            self.pos - 1
                        ));
                    }
                    out.push(byte as char);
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
            b'u' => self.parse_unicode_escape(out)?,
            other => return Err(format!("unknown escape \\{}", other as char)),
        }
        Ok(())
    }

    fn parse_unicode_escape(&mut self, out: &mut String) -> Result<(), String> {
        let code = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if self.bytes[self.pos..].starts_with(b"\\u") {
                self.pos += 2;
                let low = self.parse_hex4()?;
                if (0xDC00..=0xDFFF).contains(&low) {
                    let combined =
                        0x10000 + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                    let ch = char::from_u32(combined).ok_or("invalid surrogate pair")?;
                    out.push(ch);
                    return Ok(());
                }
                if self.strict {
                    return Err(format!(
                        "unpaired UTF-16 high surrogate \\u{code:04X} followed by \\u{low:04X}"
                    ));
                }
            } else if self.strict {
                return Err(format!("unpaired UTF-16 high surrogate \\u{code:04X}"));
            }
            out.push(char::REPLACEMENT_CHARACTER);
        } else if (0xDC00..=0xDFFF).contains(&code) {
            if self.strict {
                return Err(format!("unpaired UTF-16 low surrogate \\u{code:04X}"));
            }
            out.push(char::REPLACEMENT_CHARACTER);
        } else if let Some(ch) = char::from_u32(u32::from(code)) {
            out.push(ch);
        } else {
            out.push(char::REPLACEMENT_CHARACTER);
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\uXXXX escape")?;
        let s = core::str::from_utf8(slice).map_err(|_| "non-UTF8 \\uXXXX escape")?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| format!("invalid hex escape \\u{s}"))
    }

    fn parse_number(&mut self) -> Result<WireJson, String> {
        let start = self.pos;
        let mut is_float = false;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.bump();
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.bump();
        }
        if self.pos == digit_start {
            return Err(format!("invalid JSON number at offset {start}"));
        }
        if self.strict && (self.pos - digit_start) > 1 && self.bytes[digit_start] == b'0' {
            return Err(format!("leading zero in JSON number at offset {start}"));
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.bump();
            let frac_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.bump();
            }
            if self.strict && self.pos == frac_start {
                return Err(format!(
                    "missing fractional digits in JSON number at offset {start}"
                ));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            let exp_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.bump();
            }
            if self.strict && self.pos == exp_start {
                return Err(format!(
                    "missing exponent digits in JSON number at offset {start}"
                ));
            }
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in JSON number")?;
        if is_float {
            let f = s
                .parse::<f64>()
                .map_err(|_| format!("invalid float `{s}`"))?;
            if self.strict && !f.is_finite() {
                return Err(format!("non-finite JSON float `{s}`"));
            }
            Ok(WireJson::Float(f))
        } else if negative {
            if self.strict && s == "-0" {
                return Ok(WireJson::Float(-0.0));
            }
            s.parse::<i64>()
                .map(WireJson::Int)
                .map_err(|_| format!("invalid integer `{s}`"))
        } else {
            match s.parse::<u64>() {
                Ok(u) => Ok(WireJson::Uint(u)),
                Err(_) => {
                    let f = s
                        .parse::<f64>()
                        .map_err(|_| format!("invalid unsigned integer `{s}`"))?;
                    if self.strict && !f.is_finite() {
                        return Err(format!("non-finite JSON number `{s}`"));
                    }
                    Ok(WireJson::Float(f))
                }
            }
        }
    }
}
