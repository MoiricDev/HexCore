//! Composite multi-lane orchestration helpers: per-lane sticky session affinity keys,
//! prefix-cache anomaly detection, and `Sovereign` / `Runner` / `Tandem` / `Arbiter` routing.

pub use hexcore_app::composite_profile::{ComputeTopology, is_topology_compatible, profile_spec};
use hexcore_app::lineage::SystemProfileId;
pub use hexcore_code_index::{PureCodeIndex, chunk_rust_source};
pub use hexcore_kernel::retrieval_funnel::{
    CacheMissAnomaly, DrexGateConfig, RoutePolicy, ScoredChunk, TypedAnswerDist,
    detect_cache_miss_anomaly, evaluate_gate1, evaluate_gate3_deadlock, select_gate2_winner,
};
pub use hexcore_ports::composite::{AstChunkMeta, CodeIndexPort, RerankPort};

/// Default minimum acceptable prefix-cache hit ratio on Turn >= 2 for remote cloud lanes.
pub const MIN_TURN2_CACHE_HIT_RATIO: f32 = 0.75;

/// Computes a model-isolated sticky session affinity key so distinct remote models never
/// collide on the same Fireworks KV-cache routing bucket (`O(|session| + |lane|)`).
#[must_use]
pub fn lane_session_affinity_key(session_id: &str, lane_model_id: &str) -> String {
    let mut out = String::with_capacity(session_id.len() + lane_model_id.len() + 2);
    out.push_str(session_id.trim());
    out.push(':');
    out.push_str(lane_model_id.trim());
    out
}

/// Thin runtime orchestrator binding a [`SystemProfileId`], [`ComputeTopology`], and
/// [`DrexGateConfig`] for composite turn routing and cache-miss telemetry.
#[derive(Clone, Debug, PartialEq)]
pub struct CompositeOrchestrator {
    pub profile: SystemProfileId,
    pub topology: ComputeTopology,
    pub gate_cfg: DrexGateConfig,
}

impl CompositeOrchestrator {
    /// Creates a validated orchestrator rejecting incompatible `(profile, topology)` pairs.
    pub fn new(
        profile: SystemProfileId,
        topology: ComputeTopology,
        gate_cfg: DrexGateConfig,
    ) -> Result<Self, String> {
        if !is_topology_compatible(profile, topology) {
            return Err(format!(
                "profile `{}` is incompatible with topology `{}`",
                profile.as_str(),
                topology.as_str()
            ));
        }
        Ok(Self {
            profile,
            topology,
            gate_cfg,
        })
    }

    /// Resolves Gate 1 route policy, short-circuiting to [`RoutePolicy::LocalOnly`] under `Sovereign`.
    #[must_use]
    pub fn route_preflight(
        &self,
        ctx_sufficient: &TypedAnswerDist,
        route_choice: &TypedAnswerDist,
        blast_radius: &TypedAnswerDist,
    ) -> RoutePolicy {
        let spec = profile_spec(self.profile);
        if !spec.allows_cloud_egress {
            return RoutePolicy::LocalOnly;
        }
        if !spec.uses_typed_decision_gate {
            return RoutePolicy::DirectRunner;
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
        profile_spec(self.profile).uses_architect_escalation
            && evaluate_gate3_deadlock(&self.gate_cfg, deadlock_dist)
    }

    /// Emits a [`CacheMissAnomaly`] when Turn >= 2 prefix cache hit rate drops below `0.75`.
    #[must_use]
    pub fn check_cache_health(
        &self,
        lane: &str,
        turn_number: u32,
        prompt_tokens: u64,
        cached_tokens: u64,
    ) -> Option<CacheMissAnomaly> {
        detect_cache_miss_anomaly(
            lane,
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
