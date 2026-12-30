#![forbid(unsafe_code)]

//! Per-endpoint service-tier availability checks and explicit fallback-to-Standard warnings.

use std::collections::BTreeSet;

use hexcore_ports::provider::ServiceTier;

use crate::protocol_uds::model_health::is_model_live;

/// Structured warning emitted when an endpoint model lacks the requested service tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneTierFallback {
    pub lane: &'static str,
    pub model_id: String,
    pub requested_tier: ServiceTier,
    pub effective_tier: ServiceTier,
    pub warning: String,
}

/// Resolves the effective [`ServiceTier`] for a single `(endpoint_tag, model_id)` against `live`.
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
            "warn: endpoint `{lane}` model `{model_id}` does not expose tier `{}`; running on `standard`",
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

/// Returns `true` when `live` advertises a dedicated `-spot` or `-us-spot` router for `model_id`.
pub(crate) fn has_spot_router(model_id: &str, live: &[String]) -> bool {
    let slug = match model_id.rsplit('/').next() {
        Some(s) => s,
        None => model_id,
    };
    let spot = format!("accounts/fireworks/routers/{slug}-spot");
    let us_spot = format!("accounts/fireworks/routers/{slug}-us-spot");
    live.iter().any(|id| id == &spot || id == &us_spot)
}

type WarningKey = (String, String, &'static str);

/// Filters `warnings` to entries not yet recorded in `seen` and inserts newly observed keys.
pub fn filter_new_lane_tier_warnings<'a>(
    seen: &mut BTreeSet<WarningKey>,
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
