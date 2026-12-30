//! Composite orchestration helpers: per-endpoint sticky session affinity keys,
//! prefix-cache anomaly detection, and physical [`CustodyMode`] routing.

pub use hexcore_app::composite_profile::{ComputeTopology, CustodyMode, is_topology_compatible};
pub use hexcore_code_index::{PureCodeIndex, chunk_rust_source};
pub use hexcore_kernel::retrieval_funnel::{
    CacheMissAnomaly, DrexGateConfig, RoutePolicy, ScoredChunk, TypedAnswerDist,
    detect_cache_miss_anomaly, evaluate_gate1, evaluate_gate3_deadlock, select_gate2_winner,
};
pub use hexcore_ports::composite::{AstChunkMeta, CodeIndexPort, RerankPort};

/// Default minimum acceptable prefix-cache hit ratio on Turn >= 2 for remote endpoints.
pub const MIN_TURN2_CACHE_HIT_RATIO: f32 = 0.75;

#[inline]
const fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

#[inline]
const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
const fn is_filename_stem_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn slice_has_code_ext(bytes: &[u8]) -> bool {
    const EXTS: &[&[u8]] = &[b".rs", b".toml", b".nix"];
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'.' && is_filename_stem_byte(bytes[i - 1]) {
            let tail = &bytes[i..];
            for ext in EXTS {
                if tail.len() >= ext.len()
                    && tail[..ext.len()].eq_ignore_ascii_case(ext)
                    && (tail.len() == ext.len() || !is_ident_byte(tail[ext.len()]))
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Zero-allocation structural scanner returning `true` when `query` carries concrete code
/// paths (backticked or unbackticked `.rs`/`.toml`/`.nix` + `:line[:col]`), Rust `::` symbol
/// paths, or `rustc` `E0[0-9]{3}` diagnostic codes (`O(|query|)` time, `0` heap allocations).
#[must_use]
pub fn query_has_concrete_code_anchors(query: &str) -> bool {
    let bytes = query.as_bytes();
    if slice_has_code_ext(bytes) {
        return true;
    }
    let mut tick_start: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'`' {
            if let Some(start) = tick_start {
                let seg = &bytes[start..i];
                if seg.contains(&b'/') || slice_has_code_ext(seg) {
                    return true;
                }
                tick_start = None;
            } else {
                tick_start = Some(i + 1);
            }
        } else if (b == b':'
            && i > 0
            && i + 2 < bytes.len()
            && bytes[i + 1] == b':'
            && is_ident_byte(bytes[i - 1])
            && is_ident_start_byte(bytes[i + 2]))
            || (b == b'E'
                && i + 5 <= bytes.len()
                && bytes[i + 1] == b'0'
                && bytes[i + 2].is_ascii_digit()
                && bytes[i + 3].is_ascii_digit()
                && bytes[i + 4].is_ascii_digit()
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                && (i + 5 == bytes.len() || !bytes[i + 5].is_ascii_alphanumeric()))
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Computes a model-isolated sticky session affinity key so distinct remote models never
/// collide on the same KV-cache routing bucket (`O(|session| + |endpoint|)`).
#[must_use]
pub fn lane_session_affinity_key(session_id: &str, endpoint_model_id: &str) -> String {
    let mut out = String::with_capacity(session_id.len() + endpoint_model_id.len() + 2);
    out.push_str(session_id.trim());
    out.push(':');
    out.push_str(endpoint_model_id.trim());
    out
}

/// Thin runtime orchestrator binding a physical [`CustodyMode`], [`ComputeTopology`], and
/// [`DrexGateConfig`] for composite turn routing and cache-miss telemetry.
#[derive(Clone, Debug, PartialEq)]
pub struct CompositeOrchestrator {
    pub custody: CustodyMode,
    pub topology: ComputeTopology,
    pub gate_cfg: DrexGateConfig,
}

impl CompositeOrchestrator {
    /// Creates a validated orchestrator rejecting incompatible `(custody, topology)` pairs.
    pub fn new(
        custody: CustodyMode,
        topology: ComputeTopology,
        gate_cfg: DrexGateConfig,
    ) -> Result<Self, String> {
        if !is_topology_compatible(custody, topology) {
            return Err(format!(
                "custody mode `{}` is incompatible with topology `{}`",
                custody.as_str(),
                topology.as_str()
            ));
        }
        Ok(Self {
            custody,
            topology,
            gate_cfg,
        })
    }

    /// Resolves Gate 1 route policy, short-circuiting to [`RoutePolicy::LocalOnly`] under `CustodyMode::LocalOnly`.
    #[must_use]
    pub fn route_preflight(
        &self,
        ctx_sufficient: &TypedAnswerDist,
        route_choice: &TypedAnswerDist,
        blast_radius: &TypedAnswerDist,
    ) -> RoutePolicy {
        if !self.custody.allows_egress() {
            return RoutePolicy::LocalOnly;
        }
        evaluate_gate1(&self.gate_cfg, ctx_sufficient, route_choice, blast_radius)
    }

    /// Ranks Best-of-N candidate patches via Gate 2 (`O(N * K)`).
    #[must_use]
    pub fn rank_candidates(&self, candidates: &[TypedAnswerDist]) -> Option<(usize, f32)> {
        select_gate2_winner(candidates, 1)
    }

    /// Checks Gate 3 compiler deadlock escalation (`O(1)`).
    #[must_use]
    pub fn should_escalate_deadlock(&self, deadlock_dist: &TypedAnswerDist) -> bool {
        self.custody.allows_egress() && evaluate_gate3_deadlock(&self.gate_cfg, deadlock_dist)
    }

    /// Emits a [`CacheMissAnomaly`] when Turn >= 2 prefix cache hit rate drops below `0.75`.
    #[must_use]
    pub fn check_cache_health(
        &self,
        endpoint: &str,
        turn_number: u32,
        prompt_tokens: u64,
        cached_tokens: u64,
    ) -> Option<CacheMissAnomaly> {
        detect_cache_miss_anomaly(
            endpoint,
            turn_number,
            prompt_tokens,
            cached_tokens,
            MIN_TURN2_CACHE_HIT_RATIO,
        )
    }
}

pub(crate) struct RerankStage<'a> {
    pub instruction: &'a str,
    pub query: &'a str,
    pub query_hash: [u8; 32],
    pub stage_name: &'a str,
    pub stage_id: u8,
}

pub(crate) fn score_with_lru(
    index: &mut dyn CodeIndexPort,
    reranker: &mut dyn RerankPort,
    stage: &RerankStage<'_>,
    items: &[ScoredChunk],
) -> Result<(Vec<ScoredChunk>, usize), String> {
    let mut results = items.to_vec();
    let mut miss_indices = Vec::new();
    let mut miss_docs = Vec::new();
    let mut hits = 0usize;
    for (idx, item) in items.iter().enumerate() {
        if let Some(cached) =
            index.lookup_rerank_cache(stage.query_hash, item.meta.content_sha256, stage.stage_id)
        {
            results[idx].score = cached;
            hits += 1;
        } else {
            miss_indices.push(idx);
            miss_docs.push(item.text.clone());
        }
    }
    if !miss_docs.is_empty() {
        let scores = reranker
            .rerank(stage.instruction, stage.query, &miss_docs, stage.stage_name)
            .map_err(|e| format!("{} rerank failed: {e:?}", stage.stage_name))?;
        if scores.len() != miss_indices.len() {
            return Err(format!(
                "{} rerank returned {} scores for {} docs",
                stage.stage_name,
                scores.len(),
                miss_indices.len()
            ));
        }
        for (idx, score) in miss_indices.into_iter().zip(scores) {
            results[idx].score = score;
            index.store_rerank_cache(
                stage.query_hash,
                results[idx].meta.content_sha256,
                stage.stage_id,
                score,
            );
        }
    }
    Ok((results, hits))
}
