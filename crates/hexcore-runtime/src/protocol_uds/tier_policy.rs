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
