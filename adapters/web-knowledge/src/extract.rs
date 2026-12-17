#![forbid(unsafe_code)]

//! Zero-tool deterministic claim extractor emitting span-verified [`ClaimCandidate`]s.
//!
//! Every emitted claim carries an exact [`SpanInclusionProof`] pointing into
//! `chunk.sanitized_bytes` and is rejected if prompt-injection directives appear
//! in the quote or triple fields.
//!
//! Time complexity: `O(B + C * B_match)` bounded by `MAX_WEB_EVIDENCE_BYTES` (`64 KiB`)
//! and `MAX_CLAIMS_PER_CHUNK` (`64`).
//! Space complexity: `O(B + C)`.

use hexcore_kernel::json::Json;
use hexcore_ports::knowledge::{
    ClaimCandidate, ClaimTriple, KnowledgeError, SpanInclusionProof, UntrustedEvidenceChunk,
};
use hexcore_ports::verification::sha256_bytes;

use crate::handlers::{PrimarySourceKind, classify_primary_source};
use crate::sanitize::contains_prompt_injection_directive;

/// Maximum claims emitted from a single [`UntrustedEvidenceChunk`].
pub const MAX_CLAIMS_PER_CHUNK: usize = 64;

/// Extracts span-verified [`ClaimCandidate`]s from `chunk` with zero tool affordances.
pub fn extract_claims_from_chunk(
    chunk: &UntrustedEvidenceChunk,
) -> Result<Vec<ClaimCandidate>, KnowledgeError> {
    if chunk.sanitized_bytes.is_empty() {
        return Err(KnowledgeError::EmptyEvidence);
    }
    let computed_sha256 = sha256_bytes(&chunk.sanitized_bytes);
    if !chunk.matches_sha256(computed_sha256) {
        return Err(KnowledgeError::SpanVerificationFailed(String::from(
            "chunk doc_sha256 does not match sanitized_bytes digest",
        )));
    }
    let text = chunk.as_str()?;
    let (kind, _inferred_tier) = classify_primary_source(&chunk.final_url);

    let mut out = Vec::new();
    match kind {
        PrimarySourceKind::OpenAiCompatModels
        | PrimarySourceKind::HuggingFaceModelApi
        | PrimarySourceKind::CratesIo => {
            if let Ok(json) = Json::parse(text) {
                extract_from_primary_json(chunk, text, computed_sha256, kind, &json, &mut out);
            }
        }
        PrimarySourceKind::GitHubReleaseOrReadme => {
            if let Ok(json) = Json::parse(text) {
                extract_from_primary_json(chunk, text, computed_sha256, kind, &json, &mut out);
            } else {
                extract_from_kv_lines(chunk, text, computed_sha256, &mut out);
            }
        }
        PrimarySourceKind::ArxivAtom => {
            if text.contains("<entry") || text.contains("<title>") {
                extract_from_arxiv_atom(chunk, text, computed_sha256, &mut out);
            } else {
                extract_from_kv_lines(chunk, text, computed_sha256, &mut out);
            }
        }
        PrimarySourceKind::GenericWeb => {
            if let Ok(json) = Json::parse(text) {
                extract_from_generic_json(chunk, text, computed_sha256, &json, &mut out);
            } else {
                extract_from_kv_lines(chunk, text, computed_sha256, &mut out);
            }
        }
    }

    if out.is_empty() {
        extract_from_kv_lines(chunk, text, computed_sha256, &mut out);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn push_anchored_claim(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    computed_sha256: [u8; 32],
    subject: &str,
    predicate: &str,
    object: &str,
    quote_needle: &str,
    valid_from: u64,
    supersedes: bool,
    out: &mut Vec<ClaimCandidate>,
) {
    if out.len() >= MAX_CLAIMS_PER_CHUNK {
        return;
    }
    let subj = subject.trim();
    let pred = predicate.trim();
    let obj = object.trim();
    if subj.is_empty() || pred.is_empty() || obj.is_empty() || quote_needle.is_empty() {
        return;
    }
    if contains_prompt_injection_directive(subj)
        || contains_prompt_injection_directive(pred)
        || contains_prompt_injection_directive(obj)
        || contains_prompt_injection_directive(quote_needle)
    {
        return;
    }
    let Some(byte_offset) = text.find(quote_needle) else {
        return;
    };
    let Ok(offset_u32) = u32::try_from(byte_offset) else {
        return;
    };
    let Ok(len_u32) = u32::try_from(quote_needle.len()) else {
        return;
    };
    let candidate = ClaimCandidate {
        triple: ClaimTriple::new(subj, pred, obj),
        tier: chunk.source_tier,
        valid_from,
        valid_to: None,
        observed_at: chunk.fetched_at_epoch_s,
        source_url: chunk.final_url.clone(),
        verbatim_quote: quote_needle.to_owned(),
        span_proof: SpanInclusionProof {
            doc_sha256: computed_sha256,
            byte_offset: offset_u32,
            byte_len: len_u32,
        },
        supersedes,
    };
    if candidate
        .verify_into_kernel(&chunk.sanitized_bytes, computed_sha256)
        .is_ok()
    {
        out.push(candidate);
    }
}

fn extract_from_primary_json(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    kind: PrimarySourceKind,
    root: &Json,
    out: &mut Vec<ClaimCandidate>,
) {
    match kind {
        PrimarySourceKind::OpenAiCompatModels => {
            if let Some(items) = root.field("data").and_then(Json::as_array) {
                for entry in items.iter().take(16) {
                    let Some(id) = entry.field("id").and_then(Json::as_str) else {
                        continue;
                    };
                    let created = entry
                        .field("created")
                        .and_then(Json::as_u64)
                        .unwrap_or(chunk.fetched_at_epoch_s);
                    push_anchored_claim(
                        chunk, text, sha, id, "model_id", id, id, created, false, out,
                    );
                    if let Some(owner) = entry.field("owned_by").and_then(Json::as_str) {
                        push_anchored_claim(
                            chunk, text, sha, id, "owned_by", owner, owner, created, false, out,
                        );
                    }
                    if let Some(ctx) = entry
                        .field("context_length")
                        .or_else(|| entry.field("max_model_len"))
                        .and_then(Json::as_u64)
                    {
                        let ctx_s = ctx.to_string();
                        push_anchored_claim(
                            chunk,
                            text,
                            sha,
                            id,
                            "context_length",
                            &ctx_s,
                            &ctx_s,
                            created,
                            false,
                            out,
                        );
                    }
                }
            }
        }
        PrimarySourceKind::HuggingFaceModelApi => {
            let subject = root
                .field("id")
                .or_else(|| root.field("modelId"))
                .and_then(Json::as_str)
                .unwrap_or(&chunk.final_url);
            let valid_from = root
                .field("lastModified")
                .or_else(|| root.field("createdAt"))
                .and_then(Json::as_str)
                .and_then(parse_iso8601_date_to_epoch_s)
                .unwrap_or(chunk.fetched_at_epoch_s);
            for (field, pred) in [
                ("id", "model_id"),
                ("modelId", "model_id"),
                ("author", "author"),
                ("sha", "revision_sha"),
                ("pipeline_tag", "pipeline_tag"),
                ("library_name", "library_name"),
                ("lastModified", "last_modified"),
            ] {
                if let Some(val) = root.field(field).and_then(Json::as_str) {
                    push_anchored_claim(
                        chunk, text, sha, subject, pred, val, val, valid_from, false, out,
                    );
                }
            }
            if let Some(downloads) = root.field("downloads").and_then(Json::as_u64) {
                let dl_s = downloads.to_string();
                push_anchored_claim(
                    chunk,
                    text,
                    sha,
                    subject,
                    "downloads",
                    &dl_s,
                    &dl_s,
                    valid_from,
                    false,
                    out,
                );
            }
        }
        PrimarySourceKind::GitHubReleaseOrReadme => {
            let subject = root
                .field("name")
                .or_else(|| root.field("tag_name"))
                .and_then(Json::as_str)
                .unwrap_or(&chunk.final_url);
            let valid_from = root
                .field("published_at")
                .or_else(|| root.field("created_at"))
                .and_then(Json::as_str)
                .and_then(parse_iso8601_date_to_epoch_s)
                .unwrap_or(chunk.fetched_at_epoch_s);
            for (field, pred) in [
                ("tag_name", "release_tag"),
                ("name", "release_name"),
                ("published_at", "published_at"),
                ("html_url", "release_url"),
            ] {
                if let Some(val) = root.field(field).and_then(Json::as_str) {
                    push_anchored_claim(
                        chunk, text, sha, subject, pred, val, val, valid_from, true, out,
                    );
                }
            }
        }
        PrimarySourceKind::CratesIo => {
            let crate_obj = root.field("crate").unwrap_or(root);
            let subject = crate_obj
                .field("name")
                .or_else(|| crate_obj.field("id"))
                .and_then(Json::as_str)
                .unwrap_or(&chunk.final_url);
            let valid_from = crate_obj
                .field("updated_at")
                .and_then(Json::as_str)
                .and_then(parse_iso8601_date_to_epoch_s)
                .unwrap_or(chunk.fetched_at_epoch_s);
            for (field, pred) in [
                ("max_version", "max_version"),
                ("max_stable_version", "max_stable_version"),
                ("newest_version", "newest_version"),
                ("description", "description"),
                ("repository", "repository"),
            ] {
                if let Some(val) = crate_obj.field(field).and_then(Json::as_str) {
                    push_anchored_claim(
                        chunk, text, sha, subject, pred, val, val, valid_from, true, out,
                    );
                }
            }
        }
        _ => {}
    }
}

fn extract_from_generic_json(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    root: &Json,
    out: &mut Vec<ClaimCandidate>,
) {
    let Some(obj) = root.as_object() else {
        return;
    };
    let subject = root
        .field("subject")
        .or_else(|| root.field("id"))
        .or_else(|| root.field("name"))
        .and_then(Json::as_str)
        .unwrap_or(&chunk.final_url);
    for (k, v) in obj {
        if out.len() >= MAX_CLAIMS_PER_CHUNK {
            break;
        }
        let val_str = match v {
            Json::Str(s) => s.clone(),
            Json::Uint(u) => u.to_string(),
            Json::Int(i) => i.to_string(),
            Json::Bool(b) => b.to_string(),
            _ => continue,
        };
        push_anchored_claim(
            chunk,
            text,
            sha,
            subject,
            k,
            &val_str,
            &val_str,
            chunk.fetched_at_epoch_s,
            false,
            out,
        );
    }
}

fn extract_from_arxiv_atom(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    out: &mut Vec<ClaimCandidate>,
) {
    let entry_slice = match text.find("<entry") {
        Some(idx) => &text[idx..],
        None => text,
    };
    let id_val = extract_xml_tag_value(entry_slice, "id");
    let subject = id_val
        .as_deref()
        .and_then(|s| s.rsplit('/').next())
        .filter(|s| !s.is_empty())
        .unwrap_or(&chunk.final_url);
    let published_val = extract_xml_tag_value(entry_slice, "published");
    let valid_from = published_val
        .as_deref()
        .and_then(parse_iso8601_date_to_epoch_s)
        .unwrap_or(chunk.fetched_at_epoch_s);

    if let Some(id_raw) = id_val.as_deref() {
        push_anchored_claim(
            chunk, text, sha, subject, "arxiv_id", id_raw, id_raw, valid_from, false, out,
        );
    }
    if let Some(title) = extract_xml_tag_value(entry_slice, "title") {
        push_anchored_claim(
            chunk, text, sha, subject, "title", &title, &title, valid_from, false, out,
        );
    }
    if let Some(pub_str) = published_val {
        push_anchored_claim(
            chunk, text, sha, subject, "published", &pub_str, &pub_str, valid_from, false, out,
        );
    }
    if let Some(summary) = extract_xml_tag_value(entry_slice, "summary") {
        // Anchor a concise first-line/first-sentence excerpt verbatim from `summary`.
        let excerpt: &str = summary.lines().next().unwrap_or(&summary).trim();
        if !excerpt.is_empty() {
            push_anchored_claim(
                chunk, text, sha, subject, "summary", excerpt, excerpt, valid_from, false, out,
            );
        }
    }
}

fn extract_xml_tag_value(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end_rel = xml[start..].find(&close)?;
    let raw = xml[start..start + end_rel].trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.to_owned())
    }
}

fn extract_from_kv_lines(
    chunk: &UntrustedEvidenceChunk,
    text: &str,
    sha: [u8; 32],
    out: &mut Vec<ClaimCandidate>,
) {
    let default_subject = derive_subject_from_url(&chunk.final_url);
    for raw_line in text.lines() {
        if out.len() >= MAX_CLAIMS_PER_CHUNK {
            break;
        }
        let line = raw_line.trim();
        if line.len() < 3 || line.len() > 512 || contains_prompt_injection_directive(line) {
            continue;
        }
        let split = line
            .split_once('=')
            .or_else(|| line.split_once(':'));
        let Some((lhs, rhs)) = split else {
            continue;
        };
        let key = lhs.trim().trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '-' | '*'));
        let val = rhs.trim().trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';'));
        if key.is_empty()
            || key.len() > 64
            || val.is_empty()
            || val.len() > 256
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' '))
        {
            continue;
        }
        // Optional `subject.predicate=object` syntax
        let (subject, predicate) = match key.split_once('.') {
            Some((s, p)) if !s.is_empty() && !p.is_empty() => (s.trim(), p.trim()),
            _ => (default_subject.as_str(), key),
        };
        push_anchored_claim(
            chunk,
            text,
            sha,
            subject,
            predicate,
            val,
            line,
            chunk.fetched_at_epoch_s,
            false,
            out,
        );
    }
}

fn derive_subject_from_url(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    if let Some((_, rest)) = trimmed.split_once("://") {
        if let Some(last) = rest.rsplit('/').next()
            && !last.is_empty()
        {
            return last.split('?').next().unwrap_or(last).to_owned();
        }
        return rest.to_owned();
    }
    url.to_owned()
}

/// Parses an ISO-8601 date prefix (`YYYY-MM-DD`) into Unix epoch seconds (`O(1)`).
#[must_use]
pub fn parse_iso8601_date_to_epoch_s(raw: &str) -> Option<u64> {
    let bytes = raw.as_bytes();
    if bytes.len() < 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i64 = raw[0..4].parse().ok()?;
    let month: i64 = raw[5..7].parse().ok()?;
    let day: i64 = raw[8..10].parse().ok()?;
    if !(1970..=2999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse algorithm (`O(1)` integer math).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m_adj = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    u64::try_from(days).ok()?.checked_mul(86_400)
}
