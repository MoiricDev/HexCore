//! Deterministic `fabric.facets.v1` JSON snapshot emitter matching `fabric facets check`.
//!
//! `encode_fabric_facets_v1` validates non-empty `model`, `at_ms <= i64::MAX as u64`,
//! finite non-negative metrics (`kv_cache_pct <= 100.0`), normalizes `-0.0` to `0`, and
//! JSON-escapes `model`. Callers targeting `fabric facets check`
//! (`[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}`) must normalize `model` via
//! `sanitize_facets_model_slug` first.
//!
//! # Time and Space Complexity
//! - `encode_fabric_facets_v1`: `O(M)` time and `O(M)` space (`String::with_capacity(M + 640)`
//!   plus `core::fmt::Write`, achieving a single heap allocation for unescaped models up to `93`
//!   bytes since the minimum envelope is `547 + M` bytes).
//! - `sanitize_facets_model_slug`: `O(N)` worst case (`O(1)` bounded `<= 64 B` output)
//!   with tail lower bound `Omega(min(N, 64))`.
//!
//! # Driving Complexity Lower
//! Next lowering writes directly into a caller-supplied `&mut [u8]` slice via `ryu`/`itoa`
//! for `0` heap allocations per turn.

use core::fmt::Write as _;

/// Inference turn metrics projected into a `fabric.facets.v1` runtime snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct InferenceTurnFacets {
    /// Non-empty model identifier.
    pub model: String,
    /// Unix epoch timestamp in milliseconds.
    pub at_ms: u64,
    /// Generation throughput in output tokens per second (`>= 0`, finite).
    pub output_tokens_per_s: f64,
    /// Active concurrent requests running on this runtime.
    pub requests_running: u32,
    /// Time to first token in milliseconds (`>= 0`, finite).
    pub ttft_ms: f64,
    /// Mean inter-token latency in milliseconds (`>= 0`, finite).
    pub inter_token_ms: f64,
    /// KV-cache occupancy percentage (`0.0..=100.0`, finite).
    pub kv_cache_pct: f64,
    /// Prompt ingestion throughput in tokens per second (`>= 0`, finite).
    pub prompt_tokens_per_s: f64,
}

/// Validates and serializes `input` into a compact `fabric.facets.v1` JSON object.
pub fn encode_fabric_facets_v1(input: &InferenceTurnFacets) -> Result<String, &'static str> {
    if input.model.trim().is_empty() {
        return Err("fabric.facets.v1 model must be non-empty");
    }
    if input.at_ms > i64::MAX as u64 {
        return Err("fabric.facets.v1 at_ms must fit in signed 64-bit integer");
    }
    for value in [
        input.output_tokens_per_s,
        input.ttft_ms,
        input.inter_token_ms,
        input.kv_cache_pct,
        input.prompt_tokens_per_s,
    ] {
        if !value.is_finite() || value < 0.0 {
            return Err("fabric.facets.v1 metric values must be finite and >= 0.0");
        }
    }
    if input.kv_cache_pct > 100.0 {
        return Err("fabric.facets.v1 kv_cache_pct must be <= 100.0");
    }

    let clean = |v: f64| if v == 0.0 { 0.0 } else { v };
    let running = f64::from(input.requests_running);
    let ttft_s = clean(input.ttft_ms / 1000.0);

    let mut out = String::with_capacity(input.model.len() + 640);
    out.push_str("{\"schema\":\"fabric.facets.v1\",\"model\":");
    crate::push_json_escaped(&mut out, &input.model);
    write!(
        &mut out,
        ",\"at_ms\":{},\"facets\":[{{\"id\":\"tokens\",\"label\":\"writing\",\"value\":{},\"unit\":\"tok/s\",\"worse\":\"low\",\"state\":\"ok\",\"hero\":true}},{{\"id\":\"running\",\"label\":\"requests running\",\"value\":{},\"unit\":\"\",\"state\":\"ok\"}},{{\"id\":\"first\",\"label\":\"first token\",\"value\":{},\"unit\":\"s\",\"state\":\"ok\"}},{{\"id\":\"between\",\"label\":\"between tokens\",\"value\":{},\"unit\":\"ms\",\"state\":\"ok\"}},{{\"id\":\"cache\",\"label\":\"kv cache\",\"value\":{},\"unit\":\"%\",\"worse\":\"high\",\"state\":\"ok\"}},{{\"id\":\"prompt\",\"label\":\"reading prompts\",\"value\":{},\"unit\":\"tok/s\",\"state\":\"ok\"}}]}}",
        input.at_ms,
        clean(input.output_tokens_per_s),
        running,
        ttft_s,
        clean(input.inter_token_ms),
        clean(input.kv_cache_pct),
        clean(input.prompt_tokens_per_s),
    )
    .map_err(|_| "fabric.facets.v1 formatting failed")?;
    Ok(out)
}

/// Normalizes a raw provider model identifier into a `fabric.facets.v1`-safe slug (`<= 64` ASCII bytes).
#[must_use]
pub fn sanitize_facets_model_slug(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    let segment = match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    };
    let slug: String = segment
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .skip_while(|&c| c == '.')
        .take(64)
        .collect();
    if slug.is_empty() || !slug.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return "unknown-model".to_string();
    }
    slug
}
