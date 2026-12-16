//! Model-agnostic tool-call argument extraction for `eval_harness`.
//!
//! Supports structured `ToolCallFragment`, optional outer dialect [`ToolCallParser`]
//! dispatch, and generic RFC 8259 JSON objects (`{...}`). Model-specific tool-call
//! syntaxes live strictly in outer `adapters/dialect-*` crates.
//!
//! Time complexity: `O(B_resp)` single pass over visible output / structured tool deltas.
//! Space complexity: `O(B_resp)`.

use std::collections::BTreeMap;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::tool_call::ToolCallParser;
use hexcore_ports::model::ModelStreamDelta;

/// Extracts model-emitted tool-call arguments as canonical JSON from structured
/// `ToolCallFragment` or RFC 8259 JSON objects (`O(B_resp)`).
pub fn extract_model_tool_args(
    deltas: &[ModelStreamDelta],
    visible: &str,
    req_slot: &str,
) -> Option<String> {
    extract_model_tool_args_with_parser(deltas, visible, req_slot, None)
}

/// Extracts model-emitted tool-call arguments using an optional outer dialect
/// [`ToolCallParser`] before falling back to generic RFC 8259 JSON extraction (`O(B_resp)`).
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

    for slice in scan_json_objects(visible) {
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

    None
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
