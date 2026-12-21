//! Self-contained JSON parser, variable interpolator, path capture, and
//! `$...` pattern matcher for `protocol_uds_scenarios`.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Str(String),
    Arr(Vec<Val>),
    Obj(BTreeMap<String, Val>),
}

impl Val {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, Val>> {
        match self {
            Self::Obj(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[Val]> {
        match self {
            Self::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Uint(u) => Some(*u),
            Self::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn field(&self, k: &str) -> Option<&Val> {
        self.as_obj().and_then(|m| m.get(k))
    }

    pub fn to_scalar_string(&self) -> String {
        match self {
            Self::Null => String::from("null"),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Uint(u) => u.to_string(),
            Self::Str(s) => s.clone(),
            Self::Arr(_) | Self::Obj(_) => format!("{self:?}"),
        }
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

pub fn parse_json(s: &str) -> Result<Val, String> {
    let mut p = Parser {
        b: s.as_bytes(),
        i: 0,
    };
    let v = p.val()?;
    p.ws();
    if p.i != p.b.len() {
        return Err(format!("trailing bytes at {}", p.i));
    }
    Ok(v)
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.b.get(self.i).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        self.ws();
        if self.b.get(self.i) == Some(&byte) {
            self.i += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at {}", byte as char, self.i))
        }
    }

    fn val(&mut self) -> Result<Val, String> {
        match self.peek() {
            Some(b'n') if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(Val::Null)
            }
            Some(b't') if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(Val::Bool(true))
            }
            Some(b'f') if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(Val::Bool(false))
            }
            Some(b'"') => self.str_lit().map(Val::Str),
            Some(b'[') => self.arr(),
            Some(b'{') => self.obj(),
            Some(b'-' | b'0'..=b'9') => self.num(),
            other => Err(format!("unexpected byte {other:?} at {}", self.i)),
        }
    }

    fn num(&mut self) -> Result<Val, String> {
        let start = self.i;
        let neg = self.b.get(self.i) == Some(&b'-');
        if neg {
            self.i += 1;
        }
        while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        let s = core::str::from_utf8(&self.b[start..self.i]).map_err(|e| e.to_string())?;
        if neg {
            s.parse::<i64>().map(Val::Int).map_err(|e| e.to_string())
        } else {
            s.parse::<u64>().map(Val::Uint).map_err(|e| e.to_string())
        }
    }

    fn hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .b
            .get(self.i..self.i + 4)
            .ok_or_else(|| String::from("truncated \\u escape"))?;
        let s = core::str::from_utf8(slice).map_err(|e| e.to_string())?;
        self.i += 4;
        u16::from_str_radix(s, 16).map_err(|e| e.to_string())
    }

    fn str_lit(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.i < self.b.len() {
            let byte = self.b[self.i];
            if byte == b'"' {
                self.i += 1;
                return Ok(out);
            }
            if byte == b'\\' {
                self.i += 1;
                let esc = *self
                    .b
                    .get(self.i)
                    .ok_or_else(|| String::from("truncated escape"))?;
                self.i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if !self.b[self.i..].starts_with(b"\\u") {
                                return Err("unpaired high surrogate".into());
                            }
                            self.i += 2;
                            let low = self.hex4()?;
                            let cp = 0x10000
                                + (((u32::from(code) - 0xD800) << 10) | (u32::from(low) - 0xDC00));
                            let ch = char::from_u32(cp).ok_or("bad surrogate")?;
                            out.push(ch);
                        } else {
                            let ch = char::from_u32(u32::from(code)).ok_or("bad \\u")?;
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("bad escape \\{}", other as char)),
                }
            } else {
                let rest = core::str::from_utf8(&self.b[self.i..]).map_err(|e| e.to_string())?;
                let ch = rest.chars().next().ok_or("eof in string")?;
                out.push(ch);
                self.i += ch.len_utf8();
            }
        }
        Err("unterminated string".into())
    }

    fn arr(&mut self) -> Result<Val, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Val::Arr(items));
        }
        loop {
            items.push(self.val()?);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Val::Arr(items));
                }
                other => return Err(format!("bad array sep {other:?}")),
            }
        }
    }

    fn obj(&mut self) -> Result<Val, String> {
        self.expect(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Val::Obj(map));
        }
        loop {
            let key = self.str_lit()?;
            self.expect(b':')?;
            let val = self.val()?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Val::Obj(map));
                }
                other => return Err(format!("bad object sep {other:?}")),
            }
        }
    }
}

pub fn interpolate(raw: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let name = &after[..end];
            if let Some(val) = vars.get(name) {
                out.push_str(val);
            } else {
                panic!("unbound scenario variable `${{{name}}}`");
            }
            rest = &after[end + 1..];
        } else {
            out.push_str("${");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

pub fn extract_path<'a>(root: &'a Val, path: &str) -> Option<&'a Val> {
    let mut cur = root;
    for seg in path.split('.') {
        if let Some((field_name, filter)) = seg.split_once('[') {
            let filter = filter.strip_suffix(']')?;
            let (fk, fv) = filter.split_once('=')?;
            let arr = cur.field(field_name)?.as_arr()?;
            cur = arr
                .iter()
                .find(|item| item.field(fk).is_some_and(|v| v.to_scalar_string() == fv))?;
        } else {
            cur = cur.field(seg)?;
        }
    }
    Some(cur)
}

pub fn match_pattern(
    actual: &Val,
    pattern: &Val,
    vars: &BTreeMap<String, String>,
) -> Result<(), String> {
    match pattern {
        Val::Obj(pat_map) => {
            if pat_map.keys().any(|k| k.starts_with('$')) {
                return match_operator(actual, pat_map, vars);
            }
            let act_map = actual
                .as_obj()
                .ok_or_else(|| format!("expected object, got {actual:?}"))?;
            for (k, pv) in pat_map {
                let av = act_map
                    .get(k)
                    .ok_or_else(|| format!("missing key `{k}` in {actual:?}"))?;
                match_pattern(av, pv, vars).map_err(|e| format!("at `.{k}`: {e}"))?;
            }
            Ok(())
        }
        Val::Arr(pat_arr) => {
            let act_arr = actual
                .as_arr()
                .ok_or_else(|| format!("expected array, got {actual:?}"))?;
            if pat_arr.len() != act_arr.len() {
                return Err(format!(
                    "array len mismatch: expected {}, got {}",
                    pat_arr.len(),
                    act_arr.len()
                ));
            }
            for (idx, (av, pv)) in act_arr.iter().zip(pat_arr.iter()).enumerate() {
                match_pattern(av, pv, vars).map_err(|e| format!("at `[{idx}]`: {e}"))?;
            }
            Ok(())
        }
        Val::Str(raw) => {
            let expected = interpolate(raw, vars);
            match actual {
                Val::Str(s) if s == &expected => Ok(()),
                Val::Uint(u) if u.to_string() == expected => Ok(()),
                Val::Int(i) if i.to_string() == expected => Ok(()),
                other => Err(format!("expected `{expected}`, got {other:?}")),
            }
        }
        Val::Bool(b) => match actual {
            Val::Bool(ab) if ab == b => Ok(()),
            other => Err(format!("expected bool {b}, got {other:?}")),
        },
        Val::Null => match actual {
            Val::Null => Ok(()),
            other => Err(format!("expected null, got {other:?}")),
        },
        Val::Uint(u) => match actual.as_u64() {
            Some(au) if au == *u => Ok(()),
            _ => Err(format!("expected uint {u}, got {actual:?}")),
        },
        Val::Int(i) => match actual {
            Val::Int(ai) if ai == i => Ok(()),
            Val::Uint(au) if *i >= 0 && *au == *i as u64 => Ok(()),
            _ => Err(format!("expected int {i}, got {actual:?}")),
        },
    }
}

fn match_operator(
    actual: &Val,
    ops: &BTreeMap<String, Val>,
    vars: &BTreeMap<String, String>,
) -> Result<(), String> {
    for (op, arg) in ops {
        match op.as_str() {
            "$any" => {
                if arg != &Val::Bool(true) {
                    return Err(format!("$any expects true, got {arg:?}"));
                }
            }
            "$ne" => {
                let forbidden = interpolate(&arg.to_scalar_string(), vars);
                if actual.to_scalar_string() == forbidden {
                    return Err(format!("$ne failed: value equals `{forbidden}`"));
                }
            }
            "$gt" => {
                let bound_str = interpolate(&arg.to_scalar_string(), vars);
                let bound = bound_str
                    .parse::<u64>()
                    .map_err(|_| format!("$gt non-u64 bound `{bound_str}`"))?;
                let act_u = actual
                    .as_u64()
                    .ok_or_else(|| format!("$gt expected uint, got {actual:?}"))?;
                if act_u <= bound {
                    return Err(format!("$gt failed: {act_u} <= {bound}"));
                }
            }
            "$one_of" => {
                let choices = arg.as_arr().ok_or("$one_of expects array")?;
                if !choices
                    .iter()
                    .any(|c| match_pattern(actual, c, vars).is_ok())
                {
                    return Err(format!("$one_of failed: {actual:?} not in {choices:?}"));
                }
            }
            "$contains_item" | "$contains_event" => {
                let arr = actual
                    .as_arr()
                    .ok_or_else(|| format!("{op} expected array, got {actual:?}"))?;
                if !arr
                    .iter()
                    .any(|item| match_pattern(item, arg, vars).is_ok())
                {
                    return Err(format!("{op} did not find {arg:?} in {arr:?}"));
                }
            }
            "$forbids_event" => {
                let arr = actual
                    .as_arr()
                    .ok_or_else(|| format!("$forbids_event expected array, got {actual:?}"))?;
                if let Some(bad) = arr
                    .iter()
                    .find(|item| match_pattern(item, arg, vars).is_ok())
                {
                    return Err(format!("$forbids_event matched forbidden event {bad:?}"));
                }
            }
            "$contains_ordered" => {
                let arr = actual
                    .as_arr()
                    .ok_or_else(|| format!("$contains_ordered expected array, got {actual:?}"))?;
                let seq = arg.as_arr().ok_or("$contains_ordered expects array")?;
                let mut search_from = 0usize;
                for pat in seq {
                    let found = arr[search_from..]
                        .iter()
                        .position(|item| match_pattern(item, pat, vars).is_ok());
                    let Some(rel_idx) = found else {
                        return Err(format!(
                            "$contains_ordered missing {pat:?} from idx {search_from} in {arr:?}"
                        ));
                    };
                    search_from += rel_idx + 1;
                }
            }
            other => return Err(format!("unknown match operator `{other}`")),
        }
    }
    Ok(())
}
