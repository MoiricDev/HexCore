//! Model-emitted tool-call argument extraction for `Exp S1` warrant verification.
//!
//! Supports structured `ToolCallFragment`, RFC 8259 JSON objects (`{...}`), and LFM2 Pythonic
//! calls (`<|tool_call_start|>[fn_name(k1="v1", k2=123, k3=true)]<|tool_call_end|>`).
//!
//! Time complexity: `O(B_resp)` single pass over visible output / structured tool deltas.
//! Space complexity: `O(B_resp)`.

use std::collections::BTreeMap;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::tool_call::ToolCallParser;
use hexcore_ports::model::ModelStreamDelta;

/// Extracts model-emitted tool-call arguments as canonical JSON from structured
/// `ToolCallFragment`, JSON objects, or LFM2 Pythonic `[fn(k="v", n=1)]` calls (`O(B_resp)`).
pub fn extract_model_tool_args(
    deltas: &[ModelStreamDelta],
    visible: &str,
    req_slot: &str,
) -> Option<String> {
    extract_model_tool_args_with_parser(deltas, visible, req_slot, None)
}

/// Extracts model-emitted tool-call arguments using an optional dialect-specific
/// [`ToolCallParser`] before falling back to generic JSON/Pythonic extraction (`O(B_resp)`).
pub fn extract_model_tool_args_with_parser(
    deltas: &[ModelStreamDelta],
    visible: &str,
    req_slot: &str,
    dialect_parser: Option<&dyn ToolCallParser>,
) -> Option<String> {
    let mut streamed_args = String::new();
    for d in deltas {
        if let ModelStreamDelta::ToolCallFragment {
            json_args_fragment, ..
        } = d
        {
            streamed_args.push_str(json_args_fragment);
        }
    }
    if !streamed_args.trim().is_empty() && Json::parse(streamed_args.trim()).is_ok() {
        return Some(streamed_args.trim().to_owned());
    }

    if let Some(parser) = dialect_parser
        && let Ok(parsed_calls) = parser.parse_tool_calls(visible)
    {
        let mut first_valid: Option<String> = None;
        for call in &parsed_calls {
            let encoded = call.canonical_args_json();
            if call.raw_args.contains_key(req_slot) {
                return Some(encoded);
            }
            if first_valid.is_none() {
                first_valid = Some(encoded);
            }
        }
        if let Some(encoded) = first_valid {
            return Some(encoded);
        }
    }

    let search_region = if let (Some(s), Some(e)) = (
        visible.find("<|tool_call_start|>"),
        visible.find("<|tool_call_end|>"),
    ) {
        if e > s + 19 {
            &visible[s + 19..e]
        } else {
            visible
        }
    } else {
        visible
    };

    for slice in scan_json_objects(search_region) {
        let Ok(doc) = Json::parse(slice) else {
            continue;
        };
        if let Some(args) = doc.field("arguments") {
            if let Some(raw_str) = args.as_str()
                && Json::parse(raw_str).is_ok()
            {
                return Some(raw_str.to_owned());
            }
            if let Some(args_obj) = args.as_object() {
                return Some(encode_flat_json_obj(args_obj));
            }
        }
        if let Some(obj) = doc.as_object()
            && obj.contains_key(req_slot)
        {
            return Some(slice.to_owned());
        }
    }

    extract_lfm2_pythonic_call_args(search_region, req_slot)
}

/// Parses LFM2 Pythonic calls `[fn_name(k1="v1", k2=123, k3=true)]` into canonical JSON (`O(B)`).
fn extract_lfm2_pythonic_call_args(region: &str, req_slot: &str) -> Option<String> {
    let trimmed = region.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let mut first_valid: Option<String> = None;
    let bytes = inner.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'.')
        {
            j += 1;
        }
        let mut k = j;
        while k < bytes.len() && bytes[k].is_ascii_whitespace() {
            k += 1;
        }
        if k >= bytes.len() || bytes[k] != b'(' {
            i = j;
            continue;
        }
        let Some(close_idx) = find_matching_paren(inner, k) else {
            break;
        };
        let args_str = &inner[k + 1..close_idx];
        if let Some((json_obj, has_req_slot)) = parse_python_kwargs_to_json(args_str, req_slot) {
            if has_req_slot {
                return Some(json_obj);
            }
            if first_valid.is_none() {
                first_valid = Some(json_obj);
            }
        }
        i = close_idx + 1;
    }
    first_valid
}

fn find_matching_paren(text: &str, open_idx: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut esc = false;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn parse_python_kwargs_to_json(args_str: &str, req_slot: &str) -> Option<(String, bool)> {
    let trimmed = args_str.trim();
    if trimmed.is_empty() {
        return Some((String::from("{}"), false));
    }
    let mut out = String::from("{");
    let mut count = 0usize;
    let mut has_req_slot = false;
    for part in split_top_level_commas(trimmed) {
        let entry = part.trim();
        if entry.is_empty() {
            continue;
        }
        let eq = entry.find('=')?;
        let key = entry[..eq].trim();
        let val = entry[eq + 1..].trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
        if count > 0 {
            out.push(',');
        }
        if key == req_slot {
            has_req_slot = true;
        }
        push_json_escaped(&mut out, key);
        out.push(':');
        push_python_val_as_json(&mut out, val);
        count += 1;
    }
    out.push('}');
    Some((out, has_req_slot))
}

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut esc = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == q {
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&text[start..idx]);
                    start = idx + 1;
                }
                _ => {}
            }
        }
    }
    parts.push(&text[start..]);
    parts
}

fn push_python_val_as_json(out: &mut String, raw: &str) {
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        let unescaped = unescape_py_str(&raw[1..raw.len() - 1]);
        push_json_escaped(out, &unescaped);
    } else if raw.eq_ignore_ascii_case("true") {
        out.push_str("true");
    } else if raw.eq_ignore_ascii_case("false") {
        out.push_str("false");
    } else if raw == "None" || raw == "null" {
        out.push_str("null");
    } else if raw.parse::<i64>().is_ok() || raw.parse::<f64>().is_ok() {
        out.push_str(raw);
    } else {
        push_json_escaped(out, raw);
    }
}

fn unescape_py_str(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn scan_json_objects(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            let mut depth = 0usize;
            let mut in_str = false;
            let mut esc = false;
            let mut j = i;
            while j < bytes.len() {
                let b = bytes[j];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else if b == b'"' {
                    in_str = true;
                } else if b == b'{' {
                    depth += 1;
                } else if b == b'}' {
                    depth -= 1;
                    if depth == 0 {
                        out.push(&text[i..=j]);
                        i = j;
                        break;
                    }
                }
                j += 1;
            }
        }
        i += 1;
    }
    out
}

fn encode_flat_json_obj(obj: &BTreeMap<String, Json>) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in obj.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, k);
        out.push(':');
        match v {
            Json::Str(s) => push_json_escaped(&mut out, s),
            Json::Uint(n) => out.push_str(&n.to_string()),
            Json::Int(n) => out.push_str(&n.to_string()),
            Json::Float(f) => out.push_str(&f.to_string()),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            _ => out.push_str("null"),
        }
    }
    out.push('}');
    out
}
