#![forbid(unsafe_code)]

//! Bounded compaction helpers for local Realms canon hits and multi-source
//! `web_verify_fact` wire JSON headers.
//!
//! Time complexity: `O(H * T + F * S)` over canon hits `H`, query tokens `T`,
//! facts `F`, and unique source URLs `S` (`S <= 16`).
//! Space complexity: `O(B)` bounded by `CANON_WIRE_CAP_BYTES` (`3.5 KB`).

use std::collections::BTreeSet;

use hexcore_kernel::aletheia::WarrantedFact;
use hexcore_kernel::json::push_json_escaped;

use crate::ops_tools::LocalCanonHit;

pub const CANON_HIT_MAX_OBJECT_CHARS: usize = 280;
pub const CANON_WIRE_CAP_BYTES: usize = 3_500;

pub(crate) fn count_token_hits(text: &str, tokens: &[String]) -> usize {
    let words: BTreeSet<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    tokens
        .iter()
        .filter(|t| {
            let s = t.as_str();
            words.contains(s)
                || (s.len() >= 5 && words.contains(&format!("{s}s")))
                || s.strip_suffix('s')
                    .is_some_and(|st| st.len() >= 4 && words.contains(st))
        })
        .count()
}

/// Truncates a string to at most `max_chars` characters, adding `…` when clipped.
pub(crate) fn clamp_object_text(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_owned();
    }
    let keep = max_chars.saturating_sub(1);
    let end = raw
        .char_indices()
        .nth(keep)
        .map_or(raw.len(), |(idx, _)| idx);
    let mut out = String::with_capacity(end + 3);
    out.push_str(&raw[..end]);
    out.push('…');
    out
}

/// Applies minimum relevance floor (`>= 2` tokens when `tokens.len() >= 3`),
/// deduplicates `(subject, object)`, and truncates `object` to `<= max_obj_chars`.
pub(crate) fn compact_canon_hits(
    hits: &mut Vec<LocalCanonHit>,
    tokens: &[String],
    max_obj_chars: usize,
) {
    let min_score = if tokens.len() >= 3 { 2 } else { 1 };
    let distinctive = super::relevance::distinctive_query_tokens(tokens);
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut kept: Vec<LocalCanonHit> = Vec::with_capacity(hits.len());
    for mut h in hits.drain(..) {
        if !tokens.is_empty() {
            let hay = format!(
                "{} {} {} {}",
                h.subject, h.predicate, h.object, h.source_url
            );
            if count_token_hits(&hay, tokens) < min_score
                || !super::relevance::matches_distinctive_tokens(&hay, &distinctive)
            {
                continue;
            }
        }
        h.object = clamp_object_text(&h.object, max_obj_chars);
        let key = (
            h.subject.to_ascii_lowercase(),
            h.object.to_ascii_lowercase(),
        );
        if seen.insert(key) {
            kept.push(h);
        }
    }
    *hits = kept;
}

/// Appends JSON-encoded `local_canon_hits` array fields bounded to `CANON_WIRE_CAP_BYTES`.
pub(crate) fn push_canon_hits_bounded(out: &mut String, hits: &[LocalCanonHit]) {
    let start_len = out.len();
    out.push_str(",\"canon_count\":");
    let count_pos = out.len();
    let max_digits = hits.len().to_string();
    out.push_str(&max_digits);
    out.push_str(",\"local_canon_hits\":[");
    let mut emitted = 0usize;
    for (idx, h) in hits.iter().enumerate() {
        let mut entry = String::new();
        if idx > 0 {
            entry.push(',');
        }
        push_canon_entry(&mut entry, h);
        let next_len = out
            .len()
            .saturating_sub(start_len)
            .saturating_add(entry.len());
        if emitted > 0 && next_len > CANON_WIRE_CAP_BYTES {
            break;
        }
        out.push_str(&entry);
        emitted += 1;
    }
    out.push(']');
    if emitted != hits.len() {
        let em_s = emitted.to_string();
        if em_s.len() <= max_digits.len() {
            out.replace_range(count_pos..count_pos + max_digits.len(), &em_s);
        }
    }
}

fn push_canon_entry(out: &mut String, h: &LocalCanonHit) {
    out.push_str("{\"repo\":");
    push_json_escaped(out, &h.repo);
    out.push_str(",\"subject\":");
    push_json_escaped(out, &h.subject);
    out.push_str(",\"predicate\":");
    push_json_escaped(out, &h.predicate);
    out.push_str(",\"object\":");
    push_json_escaped(out, &h.object);
    out.push_str(",\"source_url\":");
    push_json_escaped(out, &h.source_url);
    out.push_str(",\"tier\":");
    push_json_escaped(out, &h.tier);
    out.push_str(",\"doc_sha256\":");
    push_json_escaped(out, &h.doc_sha256);
    match h.recorded_at {
        Some(ts) => out.push_str(&format!(",\"recorded_at\":{ts}}}")),
        None => out.push_str(",\"recorded_at\":null}"),
    }
}

/// Builds a deduplicated `"sources":[...]` index table when `facts` span more than one URL.
/// Returns `(json_fragment, per_fact_source_indices)` or `None` for single-source sets.
pub fn build_multi_source_index(facts: &[WarrantedFact]) -> Option<(String, Vec<usize>)> {
    if facts.len() < 2 {
        return None;
    }
    let mut keys: Vec<(String, String, String)> = Vec::new();
    let mut indices: Vec<usize> = Vec::with_capacity(facts.len());
    for f in facts {
        let sha_hex = crate::workspace_tools::hex_encode(&f.span_proof.doc_sha256);
        let sha_short = sha_hex[..sha_hex.len().min(12)].to_owned();
        let key = (f.source_id.clone(), f.tier.as_str().to_owned(), sha_short);
        let idx = match keys.iter().position(|k| k == &key) {
            Some(pos) => pos,
            None => {
                keys.push(key);
                keys.len() - 1
            }
        };
        indices.push(idx);
    }
    if keys.len() <= 1 {
        return None;
    }
    let mut out = String::from(",\"sources\":[");
    for (i, (url, tier, sha)) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"url\":");
        push_json_escaped(&mut out, url);
        out.push_str(",\"tier\":");
        push_json_escaped(&mut out, tier);
        out.push_str(",\"sha\":");
        push_json_escaped(&mut out, sha);
        out.push('}');
    }
    out.push(']');
    Some((out, indices))
}

/// Appends either a multi-source `"sources":[...]` table or single-source `"source_defaults":{...}`.
/// Returns optional per-fact source indices when the multi-source table was emitted.
pub(crate) fn append_source_header(
    out: &mut String,
    slice: &[WarrantedFact],
    common_url: Option<&str>,
    common_tier: Option<&str>,
    common_sha: Option<&str>,
) -> Option<Vec<usize>> {
    if let Some((table_json, indices)) = build_multi_source_index(slice) {
        out.push_str(&table_json);
        return Some(indices);
    }
    if common_url.is_none() && common_tier.is_none() && common_sha.is_none() {
        return None;
    }
    out.push_str(",\"source_defaults\":{");
    let mut need_comma = false;
    for (key, val) in [
        ("source_url", common_url),
        ("tier", common_tier),
        ("doc_sha256", common_sha),
    ] {
        if let Some(v) = val {
            if need_comma {
                out.push(',');
            }
            push_json_escaped(out, key);
            out.push(':');
            push_json_escaped(out, v);
            need_comma = true;
        }
    }
    out.push('}');
    None
}

#[derive(Default)]
pub(crate) struct ToolAgg {
    pub(crate) calls: u64,
    pub(crate) errors: u64,
    pub(crate) ms: u64,
    pub(crate) bytes: u64,
}

/// Preserves full validated `emit_visual` payloads up to `MAX_DOCUMENT_BYTES`; truncates others to 160 chars.
#[must_use]
pub fn preview_tool_output(
    tool_name: &str,
    ok: bool,
    raw_out: &str,
    result_json: &str,
) -> (String, usize) {
    if tool_name == "emit_visual"
        && ok
        && result_json.len() <= graph_ir::validate::MAX_DOCUMENT_BYTES
    {
        return (String::from(result_json), 0);
    }
    let preview: String = raw_out.chars().take(160).collect();
    let omitted = raw_out.len().saturating_sub(preview.len());
    (preview, omitted)
}

pub(crate) fn preview_parsed_tool_output(
    tool_name: &str,
    ok: bool,
    parsed: Option<&hexcore_kernel::json::Json>,
    result_json: &str,
) -> (String, usize) {
    let raw_out = parsed
        .and_then(|j| j.field("output").or_else(|| j.field("status")))
        .and_then(hexcore_kernel::json::Json::as_str)
        .map_or(result_json, |s| s);
    preview_tool_output(tool_name, ok, raw_out, result_json)
}

pub(crate) fn aggregate_outcome_tools(
    outcome: &crate::session::SessionOutcome,
) -> (u64, u64, u64, u64, u64, Vec<(String, ToolAgg)>) {
    let mut map: std::collections::BTreeMap<String, ToolAgg> = std::collections::BTreeMap::new();
    let (mut total_calls, mut total_errs, mut total_bytes) = (0u64, 0u64, 0u64);
    let (mut r_chars, mut v_chars) = (0u64, 0u64);
    for tr in &outcome.trajectory {
        r_chars = r_chars.saturating_add(tr.reasoning_content.len() as u64);
        v_chars = v_chars.saturating_add(tr.visible_output.len() as u64);
        for tc in &tr.tool_executions {
            total_calls = total_calls.saturating_add(1);
            let bytes = tc.result_json.len() as u64;
            total_bytes = total_bytes.saturating_add(bytes);
            let e = map.entry(tc.tool_name.clone()).or_default();
            e.calls = e.calls.saturating_add(1);
            e.ms = e.ms.saturating_add((tc.duration_ns / 1_000_000).max(1));
            e.bytes = e.bytes.saturating_add(bytes);
            if !tc.ok {
                total_errs = total_errs.saturating_add(1);
                e.errors = e.errors.saturating_add(1);
            }
        }
    }
    let mut rows: Vec<(String, ToolAgg)> = map.into_iter().collect();
    rows.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then_with(|| a.0.cmp(&b.0)));
    (total_calls, total_errs, total_bytes, r_chars, v_chars, rows)
}

/// Builds a [`crate::transducer::QueryPlan`] including optional `web_queries` and `needs_visual`.
pub(crate) fn build_query_plan(
    root: &hexcore_kernel::json::Json,
    intent: crate::transducer::TransducerIntent,
) -> Result<crate::transducer::QueryPlan, String> {
    let parse_arr = |field: &str| -> Result<Vec<String>, String> {
        let arr = root
            .field(field)
            .and_then(hexcore_kernel::json::Json::as_array)
            .ok_or_else(|| format!("missing or non-array field `{field}`"))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| format!("non-string element in `{field}`"))?;
            let t = s.trim();
            if !t.is_empty() {
                out.push(t.to_owned());
            }
        }
        Ok(out)
    };
    let target_files = parse_arr("target_files")?;
    let target_symbols = parse_arr("target_symbols")?;
    let questions = parse_arr("questions")?;
    let needs_clarification = root
        .field("needs_clarification")
        .and_then(hexcore_kernel::json::Json::as_bool)
        .ok_or_else(|| String::from("missing `needs_clarification` boolean"))?;
    let mut web_queries = Vec::new();
    if let Some(arr) = root
        .field("web_queries")
        .and_then(hexcore_kernel::json::Json::as_array)
    {
        for item in arr.iter().take(3) {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                web_queries.push(s.to_owned());
            }
        }
    }
    let needs_visual = root
        .field("needs_visual")
        .and_then(hexcore_kernel::json::Json::as_bool)
        .unwrap_or(false);
    Ok(crate::transducer::QueryPlan {
        intent,
        target_files,
        target_symbols,
        questions,
        needs_clarification,
        web_queries,
        needs_visual,
    })
}
