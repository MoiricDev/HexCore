#![forbid(unsafe_code)]

//! Nested JSON record-array extractor for generic API responses (`hits[]`, `items[]`,
//! `data.children[]`, etc.) with pagination/envelope noise filtering.

use hexcore_kernel::json::Json;
use hexcore_ports::knowledge::{ClaimCandidate, UntrustedEvidenceChunk};

use crate::extract::{
    MAX_CLAIMS_PER_CHUNK, clamp_utf8_prefix, derive_subject_from_url, find_verifiable_quote,
    parse_iso8601_date_to_epoch_s, push_anchored_claim,
};
use crate::json_nested::{extract_nested_payload_object, root_has_parent_fields};

const MAX_RECORDS: usize = 8;
const MAX_CLAIMS_PER_RECORD: usize = 8;
const MAX_JSON_OBJECT_BYTES: usize = 280;

const RECORD_ARRAY_KEYS: &[&str] = &[
    "hits", "items", "results", "data", "entries", "records", "stories", "posts", "articles",
    "models", "nodes", "children",
];

const WRAPPER_OBJECT_KEYS: &[&str] = &["data", "query", "response", "result"];

const SUBJECT_KEYS: &[&str] = &[
    "title",
    "story_title",
    "full_name",
    "name",
    "subject",
    "id",
    "modelId",
    "objectID",
    "slug",
];

const TIME_KEYS: &[&str] = &["created_at", "published_at", "updated_at", "timestamp"];

const ENVELOPE_NOISE_KEYS: &[&str] = &[
    "_highlightResult",
    "_tags",
    "nbHits",
    "nbPages",
    "hitsPerPage",
    "processingTimeMS",
    "exhaustiveNbHits",
    "exhaustiveTypo",
    "params",
    "serverTimeMS",
    "total_count",
    "incomplete_results",
    "page",
    "per_page",
    "cursor",
    "next_cursor",
];

pub(crate) fn extract_from_generic_json(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    root: &Json,
    out: &mut Vec<ClaimCandidate>,
) {
    if let Some(items) = find_primary_record_array(root) {
        if root.as_object().is_some() && root_has_parent_fields(root) {
            extract_record_scalars(chunk, text, sha, root, out, 6);
        }
        for entry in items.iter().take(MAX_RECORDS) {
            if out.len() >= MAX_CLAIMS_PER_CHUNK {
                break;
            }
            let record = unwrap_record_object(entry);
            extract_record_scalars(chunk, text, sha, record, out, MAX_CLAIMS_PER_RECORD);
        }
        return;
    }
    if extract_nested_payload_object(chunk, text, root, out) {
        return;
    }
    extract_record_scalars(chunk, text, sha, root, out, MAX_CLAIMS_PER_CHUNK);
}

fn is_object_array(val: &Json) -> Option<&[Json]> {
    let arr = val.as_array()?;
    if arr.iter().any(|item| item.as_object().is_some()) {
        Some(arr)
    } else {
        None
    }
}

fn find_record_array_in_object(obj: &Json) -> Option<&[Json]> {
    for key in RECORD_ARRAY_KEYS {
        if let Some(field) = obj.field(key)
            && let Some(arr) = is_object_array(field)
        {
            return Some(arr);
        }
    }
    if let Some(entries) = obj.as_object() {
        for val in entries.values() {
            if let Some(arr) = is_object_array(val) {
                return Some(arr);
            }
        }
    }
    None
}

fn find_primary_record_array(root: &Json) -> Option<&[Json]> {
    if let Some(arr) = is_object_array(root) {
        return Some(arr);
    }
    if let Some(arr) = find_record_array_in_object(root) {
        return Some(arr);
    }
    for wrap_key in WRAPPER_OBJECT_KEYS {
        if let Some(inner) = root.field(wrap_key)
            && let Some(arr) = find_record_array_in_object(inner)
        {
            return Some(arr);
        }
    }
    None
}

fn unwrap_record_object(entry: &Json) -> &Json {
    if let Some(inner) = entry.field("data")
        && inner.as_object().is_some()
    {
        return inner;
    }
    entry
}

fn pick_subject(record: &Json, fallback_url: &str) -> String {
    for key in SUBJECT_KEYS {
        if let Some(val) = record.field(key).and_then(Json::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    derive_subject_from_url(fallback_url)
}

fn pick_valid_from(record: &Json, fallback_epoch_s: u64) -> u64 {
    for key in TIME_KEYS {
        if let Some(raw) = record.field(key).and_then(Json::as_str)
            && let Some(epoch) = parse_iso8601_date_to_epoch_s(raw)
        {
            return epoch;
        }
    }
    if let Some(epoch_i) = record.field("created_at_i").and_then(Json::as_u64) {
        return epoch_i;
    }
    fallback_epoch_s
}

fn is_noise_key(key: &str, subject: &str, val_str: &str) -> bool {
    if ENVELOPE_NOISE_KEYS.contains(&key) {
        return true;
    }
    key == "objectID" && subject != val_str
}

fn extract_record_scalars(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    record: &Json,
    out: &mut Vec<ClaimCandidate>,
    max_for_record: usize,
) {
    let Some(obj) = record.as_object() else {
        return;
    };
    let subject = pick_subject(record, &chunk.final_url);
    let valid_from = pick_valid_from(record, chunk.fetched_at_epoch_s);
    let mut emitted = 0usize;
    for (k, v) in obj {
        if emitted >= max_for_record || out.len() >= MAX_CLAIMS_PER_CHUNK {
            break;
        }
        let val_str = match v {
            Json::Str(s) => s.clone(),
            Json::Uint(u) => u.to_string(),
            Json::Int(i) => i.to_string(),
            Json::Bool(b) => b.to_string(),
            _ => continue,
        };
        if is_noise_key(k, &subject, &val_str) {
            continue;
        }
        let Some(quote) = find_verifiable_quote(text, &val_str) else {
            continue;
        };
        let bounded = clamp_utf8_prefix(quote, MAX_JSON_OBJECT_BYTES);
        let before = out.len();
        push_anchored_claim(
            chunk, text, sha, &subject, k, bounded, bounded, valid_from, false, out,
        );
        if out.len() > before {
            emitted += 1;
        }
    }
}
