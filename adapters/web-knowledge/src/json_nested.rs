#![forbid(unsafe_code)]

//! Nested JSON object-envelope and parent-item extraction helpers (`O(N)`).
//!
//! Handles real-world API responses where:
//! - An envelope wraps a payload object (`{"code":200,"message":"OK","tweet":{"text":"...","author":{"screen_name":"..."}}}`).
//! - A root item carries both scalar fields AND child comment records (`hn.algolia.com/api/v1/items/<id>`).

use hexcore_kernel::json::Json;
use hexcore_ports::knowledge::{ClaimCandidate, UntrustedEvidenceChunk};

use crate::extract::{
    MAX_CLAIMS_PER_CHUNK, clamp_utf8_prefix, derive_subject_from_url, find_verifiable_quote,
    parse_iso8601_date_to_epoch_s, push_anchored_claim,
};

const MAX_OBJECT_BYTES: usize = 280;
const STATUS_NOISE_KEYS: &[&str] = &[
    "code",
    "message",
    "status",
    "ok",
    "success",
    "error",
    "api_version",
];
const IGNORED_NESTED_KEYS: &[&str] = &[
    "_highlightResult",
    "exhaustive",
    "processingTimingsMS",
    "headers",
    "meta",
];
const PARENT_SUBJECT_KEYS: &[&str] = &["title", "story_title", "name", "full_name", "subject"];
const NESTED_TEXT_KEYS: &[&str] = &[
    "text",
    "body",
    "content",
    "title",
    "summary",
    "description",
    "screen_name",
    "username",
    "name",
    "login",
];

/// Returns `true` when `root` itself looks like a parent record (not just a search envelope).
#[must_use]
pub(crate) fn root_has_parent_fields(root: &Json) -> bool {
    PARENT_SUBJECT_KEYS
        .iter()
        .any(|k| root.field(k).and_then(Json::as_str).is_some())
}

/// Attempts to unwrap a nested payload object (such as `{"code":200,"tweet":{...}}`)
/// and emits span-verified scalars including 1 level of sub-object metadata (`author.*`).
pub(crate) fn extract_nested_payload_object(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    root: &Json,
    out: &mut Vec<ClaimCandidate>,
) -> bool {
    let Some(map) = root.as_object() else {
        return false;
    };
    let mut emitted_any = false;
    for (key, val) in map {
        if out.len() >= MAX_CLAIMS_PER_CHUNK {
            break;
        }
        if IGNORED_NESTED_KEYS.contains(&key.as_str()) || val.as_object().is_none() {
            continue;
        }
        let before = out.len();
        extract_object_with_subfields(chunk, text, key, val, out, 10);
        if out.len() > before {
            emitted_any = true;
        }
    }
    emitted_any
}

fn extract_object_with_subfields(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    fallback_subject: &str,
    obj_val: &Json,
    out: &mut Vec<ClaimCandidate>,
    max_claims: usize,
) {
    let Some(obj) = obj_val.as_object() else {
        return;
    };
    let subject = pick_nested_subject(obj_val, fallback_subject, &chunk.final_url);
    let valid_from = pick_nested_time(obj_val, chunk.fetched_at_epoch_s);
    let mut emitted = 0usize;

    for (k, v) in obj {
        if emitted >= max_claims || out.len() >= MAX_CLAIMS_PER_CHUNK {
            break;
        }
        if IGNORED_NESTED_KEYS.contains(&k.as_str()) {
            continue;
        }
        if let Some(sub) = v.as_object() {
            for (sk, sv) in sub {
                if emitted >= max_claims || out.len() >= MAX_CLAIMS_PER_CHUNK {
                    break;
                }
                if !NESTED_TEXT_KEYS.contains(&sk.as_str()) {
                    continue;
                }
                let Some(val_str) = scalar_to_string(sv) else {
                    continue;
                };
                let pred = format!("{k}.{sk}");
                let before = out.len();
                push_bounded_json_claim(chunk, text, &subject, &pred, &val_str, valid_from, out);
                if out.len() > before {
                    emitted += 1;
                }
            }
            continue;
        }
        if STATUS_NOISE_KEYS.contains(&k.as_str()) {
            continue;
        }
        let Some(val_str) = scalar_to_string(v) else {
            continue;
        };
        let before = out.len();
        push_bounded_json_claim(chunk, text, &subject, k, &val_str, valid_from, out);
        if out.len() > before {
            emitted += 1;
        }
    }
}

fn push_bounded_json_claim(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    subject: &str,
    predicate: &str,
    val_str: &str,
    valid_from: u64,
    out: &mut Vec<ClaimCandidate>,
) {
    let Some(quote) = find_verifiable_quote(text, val_str) else {
        return;
    };
    let bounded_quote = clamp_utf8_prefix(quote, MAX_OBJECT_BYTES);
    let bounded_obj = if bounded_quote.is_empty() {
        clamp_utf8_prefix(val_str, MAX_OBJECT_BYTES)
    } else {
        bounded_quote
    };
    push_anchored_claim(
        chunk,
        text,
        chunk.doc_sha256,
        subject,
        predicate,
        bounded_obj,
        bounded_quote,
        valid_from,
        false,
        out,
    );
}

fn scalar_to_string(v: &Json) -> Option<String> {
    match v {
        Json::Str(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        Json::Uint(u) => Some(u.to_string()),
        Json::Int(i) => Some(i.to_string()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn pick_nested_subject(obj: &Json, fallback_key: &str, fallback_url: &str) -> String {
    for key in ["title", "name", "full_name", "screen_name", "id"] {
        if let Some(val) = obj.field(key).and_then(Json::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return clamp_utf8_prefix(trimmed, 120).to_owned();
            }
        }
    }
    if !fallback_key.is_empty() {
        fallback_key.to_owned()
    } else {
        derive_subject_from_url(fallback_url)
    }
}

fn pick_nested_time(obj: &Json, fallback_epoch_s: u64) -> u64 {
    for key in ["created_at", "published_at", "updated_at", "timestamp"] {
        if let Some(raw) = obj.field(key).and_then(Json::as_str)
            && let Some(epoch) = parse_iso8601_date_to_epoch_s(raw)
        {
            return epoch;
        }
    }
    fallback_epoch_s
}
