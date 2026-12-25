//! Per-lane service-tier availability checks and explicit fallback-to-Standard warnings.
//!
//! When a user selects `Flex` or `Spot` for a composite profile whose specialist lane
//! (e.g., `glm-5p4`) does not expose a dedicated `-flex` / `-spot` router, HexCore keeps
//! the chosen model, falls that lane back to `Standard`, and emits a structured warning
//! instead of silently downgrading the model to an older release.

use hexcore_ports::model::ModelBackendPort;
use hexcore_ports::provider::ServiceTier;

use crate::profile_sidecar::ResolvedLaneModels;
use crate::protocol_uds::model_health::is_model_live;

/// Structured warning emitted when a specialist lane lacks the requested service tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneTierFallback {
    pub lane: &'static str,
    pub model_id: String,
    pub requested_tier: ServiceTier,
    pub effective_tier: ServiceTier,
    pub warning: String,
}

/// Effective [`ServiceTier`] resolved per specialist lane plus any fallback warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLaneTiers {
    pub runner: ServiceTier,
    pub synthesis: Option<ServiceTier>,
    pub arbiter: Option<ServiceTier>,
    pub tie_breaker: Option<ServiceTier>,
    pub warnings: Vec<LaneTierFallback>,
}

/// Resolves the effective [`ServiceTier`] for a single `(lane, model_id)` against `live` models.
///
/// If `requested` is `Flex`/`Spot`/`FlexSpot`/`Ultrafast` and the model has no router for that
/// tier in `live` but IS live on `Standard`, falls back to `ServiceTier::Standard` with a warning.
#[must_use]
pub fn resolve_lane_tier_with_fallback(
    lane: &'static str,
    model_id: &str,
    live: &[String],
    provider: &str,
    requested: ServiceTier,
) -> (ServiceTier, Option<LaneTierFallback>) {
    if requested == ServiceTier::Standard {
        return (ServiceTier::Standard, None);
    }
    if is_model_live(model_id, live, provider, requested) {
        return (requested, None);
    }
    if is_model_live(model_id, live, provider, ServiceTier::Standard) {
        let warning = format!(
            "warn: lane `{lane}` model `{model_id}` does not expose tier `{}`; running on `standard`",
            requested.as_str()
        );
        return (
            ServiceTier::Standard,
            Some(LaneTierFallback {
                lane,
                model_id: model_id.to_owned(),
                requested_tier: requested,
                effective_tier: ServiceTier::Standard,
                warning,
            }),
        );
    }
    (requested, None)
}

/// Resolves effective tiers for every lane in `lanes`, collecting any fallback warnings.
#[must_use]
pub fn resolve_all_lane_tiers(
    lanes: &ResolvedLaneModels,
    live: &[String],
    provider: &str,
    requested: ServiceTier,
) -> ResolvedLaneTiers {
    let mut warnings = Vec::new();
    let (runner, rw) =
        resolve_lane_tier_with_fallback("runner", &lanes.runner, live, provider, requested);
    if let Some(w) = rw {
        warnings.push(w);
    }
    let synthesis = lanes.synthesis.as_deref().map(|m| {
        let (t, w) = resolve_lane_tier_with_fallback("synthesis", m, live, provider, requested);
        if let Some(warn) = w {
            warnings.push(warn);
        }
        t
    });
    let arbiter = lanes.arbiter.as_deref().map(|m| {
        let (t, w) = resolve_lane_tier_with_fallback("arbiter", m, live, provider, requested);
        if let Some(warn) = w {
            warnings.push(warn);
        }
        t
    });
    let tie_breaker = lanes.tie_breaker.as_deref().map(|m| {
        let (t, w) = resolve_lane_tier_with_fallback("tie_breaker", m, live, provider, requested);
        if let Some(warn) = w {
            warnings.push(warn);
        }
        t
    });
    ResolvedLaneTiers {
        runner,
        synthesis,
        arbiter,
        tie_breaker,
        warnings,
    }
}

impl Default for crate::protocol_uds::model_health::ModelHealthRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Filters `live` down to non-router base models that support `tier` on `provider`.
pub(crate) fn filter_live_for_tier(
    live: &[String],
    provider: &str,
    tier: ServiceTier,
) -> Vec<String> {
    live.iter()
        .filter(|id| {
            !id.starts_with("accounts/fireworks/routers/")
                && is_model_live(id, live, provider, tier)
        })
        .cloned()
        .collect()
}

/// Filters out router aliases, returning canonical base live model IDs.
pub(crate) fn base_live_models(live: &[String]) -> Vec<String> {
    live.iter()
        .filter(|id| !id.starts_with("accounts/fireworks/routers/"))
        .cloned()
        .collect()
}

/// Returns `true` when `live` advertises a dedicated `-spot` or `-us-spot` router for `model_id`.
pub(crate) fn has_spot_router(model_id: &str, live: &[String]) -> bool {
    let slug = model_id.rsplit('/').next().unwrap_or(model_id);
    let spot = format!("accounts/fireworks/routers/{slug}-spot");
    let us_spot = format!("accounts/fireworks/routers/{slug}-us-spot");
    live.iter().any(|id| id == &spot || id == &us_spot)
}

/// Hot-refreshes idle lane backing models when live health polling discovers newer increments.
pub(crate) fn refresh_pool_models(
    runner: &mut (dyn ModelBackendPort + Send),
    synth: [Option<&mut Box<dyn ModelBackendPort + Send>>; 3],
    arbiter: &mut Option<Box<dyn ModelBackendPort + Send>>,
    tie_breaker: &mut Option<Box<dyn ModelBackendPort + Send>>,
    resolved: &mut ResolvedLaneModels,
    next: &ResolvedLaneModels,
) {
    if next.runner != resolved.runner && runner.switch_model(&next.runner).is_ok() {
        resolved.runner = next.runner.clone();
    }
    crate::profile_sidecar::refresh_synthesis_lanes(
        synth,
        &mut resolved.synthesis,
        next.synthesis.as_deref(),
    );
    crate::profile_sidecar::refresh_optional_lane(
        arbiter,
        &mut resolved.arbiter,
        next.arbiter.as_deref(),
    );
    crate::profile_sidecar::refresh_optional_lane(
        tie_breaker,
        &mut resolved.tie_breaker,
        next.tie_breaker.as_deref(),
    );
}

/// Applies resolved per-lane effective [`ServiceTier`] overrides to all lanes in a pool.
pub(crate) fn apply_pool_lane_tiers(
    runner: &mut (dyn ModelBackendPort + Send),
    synth: [Option<&mut Box<dyn ModelBackendPort + Send>>; 3],
    arbiter: Option<&mut Box<dyn ModelBackendPort + Send>>,
    tie_breaker: Option<&mut Box<dyn ModelBackendPort + Send>>,
    tiers: &ResolvedLaneTiers,
) {
    apply_tier_to_lane("runner", runner, tiers.runner);
    if let Some(t) = tiers.synthesis {
        for (name, lane) in ["synthesis", "decider", "compressor"]
            .into_iter()
            .zip(synth)
        {
            if let Some(l) = lane {
                apply_tier_to_lane(name, l.as_mut(), t);
            }
        }
    }
    if let (Some(l), Some(t)) = (arbiter, tiers.arbiter) {
        apply_tier_to_lane("arbiter", l.as_mut(), t);
    }
    if let (Some(l), Some(t)) = (tie_breaker, tiers.tie_breaker) {
        apply_tier_to_lane("tie_breaker", l.as_mut(), t);
    }
}

/// Updates primary reasoning effort while keeping sidecar decider/compressor fast.
pub(crate) fn apply_pool_reasoning_effort(
    runner: &mut (dyn ModelBackendPort + Send),
    lanes: [Option<&mut Box<dyn ModelBackendPort + Send>>; 3],
    effort: hexcore_ports::provider::ReasoningEffort,
) -> Result<(), String> {
    runner
        .set_reasoning_effort(effort)
        .map_err(|e| format!("{e:?}"))?;
    for lane in lanes.into_iter().flatten() {
        if let Err(err) = lane.set_reasoning_effort(effort) {
            eprintln!("lane reasoning effort sync skipped: {err:?}");
        }
    }
    Ok(())
}

/// Applies resolved per-lane effective [`ServiceTier`] overrides without masking backend errors.
pub(crate) fn apply_tier_to_lane(
    lane_name: &'static str,
    lane: &mut (dyn ModelBackendPort + Send),
    tier: ServiceTier,
) {
    if let Err(err) = lane.set_service_tier(tier) {
        eprintln!("lane `{lane_name}` tier sync skipped: {err:?}");
    }
}

type WarningKey = (String, String, &'static str);

/// Filters `warnings` to entries not yet recorded in `seen` and inserts newly observed keys.
pub fn filter_new_lane_tier_warnings<'a>(
    seen: &mut std::collections::BTreeSet<WarningKey>,
    warnings: &'a [LaneTierFallback],
) -> Vec<&'a LaneTierFallback> {
    let mut fresh = Vec::new();
    for w in warnings {
        let key = (
            w.lane.to_owned(),
            w.model_id.clone(),
            w.requested_tier.as_str(),
        );
        if seen.insert(key) {
            fresh.push(w);
        }
    }
    fresh
}

/// Emits each `(lane, model_id, requested_tier)` fallback warning once per daemon lifecycle.
pub(crate) fn emit_lane_tier_warnings_once(warnings: &[LaneTierFallback]) {
    use std::collections::BTreeSet;
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<BTreeSet<WarningKey>>> = OnceLock::new();
    let mut guard = SEEN
        .get_or_init(|| Mutex::new(BTreeSet::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for w in filter_new_lane_tier_warnings(&mut guard, warnings) {
        eprintln!("{}", w.warning);
    }
}
