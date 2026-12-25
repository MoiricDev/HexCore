#![forbid(unsafe_code)]

//! Compact wire JSON serialization, query-token ranking, excerpt disambiguation,
//! and per-URL failure diagnostics for `web_verify_fact`.
//!
//! Full cryptographic provenance (`64`-char `doc_sha256`, `verbatim_quote`,
//! `byte_offset`, `byte_len`) remains persisted in `.hexcore/realms_canon.jsonl`.
//! On the LLM wire response, duplicate `verbatim_quote == object` strings,
//! default counters, and full SHA-256 hex tails are omitted to minimize token waste.

use hexcore_kernel::aletheia::{ClaimWitness, WarrantedFact};
use hexcore_kernel::json::push_json_escaped;

use crate::knowledge_rank::UrlDiagnostic;
use crate::knowledge_tools::RealmsCanonRecord;

pub(crate) const WIRE_FACTS_CAP: usize = 16;

/// Trace metadata summarizing the [`hexcore_kernel::surf_fsm::SurfFsm`] execution.
pub(crate) struct SurfTrace<'a> {
    pub(crate) states: &'a [&'static str],
    pub(crate) urls_probed: &'a [String],
    pub(crate) hops_used: u8,
    pub(crate) tie_breaker_used: bool,
    pub(crate) partial_errors: &'a [String],
}

pub(crate) fn push_surf_trace_json(out: &mut String, trace: &SurfTrace<'_>) {
    out.push_str(",\"surf_trace\":{\"states\":[");
    for (idx, st) in trace.states.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, st);
    }
    out.push_str("],\"urls_probed\":[");
    for (idx, u) in trace.urls_probed.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, u);
    }
    out.push_str(&format!(
        "],\"hops_used\":{},\"tie_breaker_used\":{}",
        trace.hops_used, trace.tie_breaker_used
    ));
    out.push_str(",\"partial_errors\":[");
    for (idx, err) in trace.partial_errors.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, err);
    }
    out.push_str("]}");
}

pub(crate) fn push_diagnostics_json(out: &mut String, diags: &[UrlDiagnostic]) {
    if diags.is_empty() {
        return;
    }
    out.push_str(",\"diagnostics\":[");
    for (idx, d) in diags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"url\":");
        push_json_escaped(out, &d.url);
        out.push_str(",\"content_type\":");
        push_json_escaped(out, &d.content_type);
        out.push_str(&format!(
            ",\"bytes\":{},\"extracted\":{},\"kept\":{},\"hint\":",
            d.sanitized_bytes, d.extracted_claims, d.kept_claims
        ));
        push_json_escaped(out, &d.hint);
        out.push('}');
    }
    out.push(']');
}

pub(crate) fn render_local_cache_hit_json(
    query: &str,
    hits: &[RealmsCanonRecord],
    ttl_remaining_s: u64,
    pinned_fact_ids: &[u64],
    trace: &SurfTrace<'_>,
) -> String {
    let mut out = String::from(
        "{\"ok\":true,\"source\":\"realms_local_canon\",\"voc_decision\":\"local_cache_hit\",\"net_bytes\":0,\"ttl_remaining_s\":",
    );
    out.push_str(&ttl_remaining_s.to_string());
    out.push_str(",\"query\":");
    push_json_escaped(&mut out, query);
    out.push_str(",\"warranted_facts\":[");
    for (idx, rec) in hits.iter().take(WIRE_FACTS_CAP).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_compact_canon_record(&mut out, rec);
    }
    out.push_str("],\"contested\":[],\"blackboard_fact_ids\":[");
    for (idx, fid) in pinned_fact_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&fid.to_string());
    }
    out.push(']');
    push_surf_trace_json(&mut out, trace);
    out.push('}');
    out
}

pub(crate) fn render_resolution_json(
    query: &str,
    net_bytes: usize,
    warranted: &[WarrantedFact],
    contested: &[(ClaimWitness, ClaimWitness)],
    persisted_count: usize,
    pinned_fact_ids: &[u64],
    trace: &SurfTrace<'_>,
) -> String {
    let mut out = String::from(
        "{\"ok\":true,\"source\":\"external_verified\",\"voc_decision\":\"external_probe_warranted\",\"net_bytes\":",
    );
    out.push_str(&net_bytes.to_string());
    out.push_str(",\"query\":");
    push_json_escaped(&mut out, query);
    let shown = warranted.len().min(WIRE_FACTS_CAP);
    let slice = &warranted[..shown];
    let common_url = common_value(slice, |f| f.source_id.as_str());
    let common_tier = common_value(slice, |f| f.tier.as_str());
    let common_sha = common_sha_prefix(slice);
    if common_url.is_some() || common_tier.is_some() || common_sha.is_some() {
        out.push_str(",\"source_defaults\":{");
        let mut need_comma = false;
        if let Some(u) = common_url {
            out.push_str("\"source_url\":");
            push_json_escaped(&mut out, u);
            need_comma = true;
        }
        if let Some(t) = common_tier {
            if need_comma {
                out.push(',');
            }
            out.push_str("\"tier\":");
            push_json_escaped(&mut out, t);
            need_comma = true;
        }
        if let Some(s) = common_sha.as_deref() {
            if need_comma {
                out.push(',');
            }
            out.push_str("\"doc_sha256\":");
            push_json_escaped(&mut out, s);
        }
        out.push('}');
    }
    out.push_str(",\"warranted_facts\":[");
    for (idx, f) in slice.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_warranted_fact_json(
            &mut out,
            f,
            common_url.is_none(),
            common_tier.is_none(),
            common_sha.is_none(),
        );
    }
    out.push(']');
    if warranted.len() > shown {
        out.push_str(&format!(",\"omitted_facts\":{}", warranted.len() - shown));
    }
    out.push_str(",\"contested\":[");
    for (idx, (wa, wb)) in contested.iter().take(4).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"witness_a\":");
        push_witness_json(&mut out, wa);
        out.push_str(",\"witness_b\":");
        push_witness_json(&mut out, wb);
        out.push('}');
    }
    out.push_str(&format!(
        "],\"persisted_count\":{persisted_count},\"blackboard_fact_ids\":["
    ));
    for (idx, fid) in pinned_fact_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&fid.to_string());
    }
    out.push(']');
    push_surf_trace_json(&mut out, trace);
    out.push('}');
    out
}

fn push_compact_canon_record(out: &mut String, rec: &RealmsCanonRecord) {
    out.push_str("{\"subject\":");
    push_json_escaped(out, &rec.subject);
    out.push_str(",\"predicate\":");
    push_json_escaped(out, &rec.predicate);
    out.push_str(",\"object\":");
    push_json_escaped(out, &rec.object);
    out.push_str(",\"tier\":");
    push_json_escaped(out, &rec.tier);
    out.push_str(",\"source_url\":");
    push_json_escaped(out, &rec.source_url);
    if !rec.verbatim_quote.is_empty() && rec.verbatim_quote != rec.object {
        out.push_str(",\"verbatim_quote\":");
        push_json_escaped(out, &rec.verbatim_quote);
    }
    let sha_short = &rec.doc_sha256_hex[..rec.doc_sha256_hex.len().min(12)];
    out.push_str(",\"doc_sha256\":");
    push_json_escaped(out, sha_short);
    out.push_str(&format!(",\"valid_from\":{}}}", rec.valid_from));
}

fn common_value<'a>(
    facts: &'a [WarrantedFact],
    get: impl Fn(&'a WarrantedFact) -> &'a str,
) -> Option<&'a str> {
    if facts.len() < 2 {
        return None;
    }
    let first = get(&facts[0]);
    if facts[1..].iter().all(|f| get(f) == first) {
        Some(first)
    } else {
        None
    }
}

fn common_sha_prefix(facts: &[WarrantedFact]) -> Option<String> {
    if facts.len() < 2 {
        return None;
    }
    let first = facts[0].span_proof.doc_sha256;
    if facts[1..].iter().all(|f| f.span_proof.doc_sha256 == first) {
        let hex = crate::workspace_tools::hex_encode(&first);
        Some(hex[..hex.len().min(12)].to_owned())
    } else {
        None
    }
}

fn push_warranted_fact_json(
    out: &mut String,
    f: &WarrantedFact,
    include_url: bool,
    include_tier: bool,
    include_sha: bool,
) {
    out.push_str("{\"subject\":");
    push_json_escaped(out, &f.triple.subject);
    out.push_str(",\"predicate\":");
    push_json_escaped(out, &f.triple.predicate);
    out.push_str(",\"object\":");
    push_json_escaped(out, &f.triple.object);
    if include_tier {
        out.push_str(",\"tier\":");
        push_json_escaped(out, f.tier.as_str());
    }
    if include_url {
        out.push_str(",\"source_url\":");
        push_json_escaped(out, &f.source_id);
    }
    if f.verbatim_quote != f.triple.object {
        out.push_str(",\"verbatim_quote\":");
        push_json_escaped(out, &f.verbatim_quote);
    }
    if include_sha {
        let sha_hex = crate::workspace_tools::hex_encode(&f.span_proof.doc_sha256);
        out.push_str(",\"doc_sha256\":");
        push_json_escaped(out, &sha_hex[..sha_hex.len().min(12)]);
    }
    out.push_str(&format!(",\"valid_from\":{}", f.valid_from));
    if f.corroborating_count > 1 {
        out.push_str(&format!(
            ",\"corroborating_count\":{}",
            f.corroborating_count
        ));
    }
    if !f.invalidated_witnesses.is_empty() {
        out.push_str(&format!(
            ",\"invalidated_count\":{}",
            f.invalidated_witnesses.len()
        ));
    }
    out.push('}');
}

fn push_witness_json(out: &mut String, w: &ClaimWitness) {
    out.push_str("{\"subject\":");
    push_json_escaped(out, &w.triple.subject);
    out.push_str(",\"predicate\":");
    push_json_escaped(out, &w.triple.predicate);
    out.push_str(",\"object\":");
    push_json_escaped(out, &w.triple.object);
    out.push_str(",\"tier\":");
    push_json_escaped(out, w.tier.as_str());
    out.push_str(",\"source_url\":");
    push_json_escaped(out, &w.source_id);
    if w.verbatim_quote != w.triple.object {
        out.push_str(",\"verbatim_quote\":");
        push_json_escaped(out, &w.verbatim_quote);
    }
    let sha_hex = crate::workspace_tools::hex_encode(&w.span_proof.doc_sha256);
    out.push_str(",\"doc_sha256\":");
    push_json_escaped(out, &sha_hex[..sha_hex.len().min(12)]);
    out.push('}');
}
