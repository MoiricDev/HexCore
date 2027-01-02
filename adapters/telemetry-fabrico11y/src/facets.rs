//! Deterministic `fabric.facets.v1` JSON snapshot emitter matching `fabric facets check`.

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
pub fn encode_fabric_facets_v1(_input: &InferenceTurnFacets) -> Result<String, &'static str> {
    Err("facets::encode_fabric_facets_v1 unimplemented")
}
