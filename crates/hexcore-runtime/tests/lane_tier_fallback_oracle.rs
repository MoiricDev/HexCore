#![forbid(unsafe_code)]

//! Room 1 black-box verifier oracle for persona-free per-endpoint Flex/Spot tier fallback
//! with explicit deduplicated warnings.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use hexcore_ports::provider::{FIREWORKS_BASE_URL, ProviderPreset, ServiceTier};
use hexcore_runtime::catalog::default_pricing_for_model_and_tier;
use hexcore_runtime::{
    ModelHealthRegistry, SessionConfig, filter_new_lane_tier_warnings,
    resolve_lane_tier_with_fallback,
};

fn fireworks_live_with_glm5p4_no_flex() -> Vec<String> {
    vec![
        String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"),
        String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-spot"),
        String::from("accounts/fireworks/models/glm-5p3-flash"),
        String::from("accounts/fireworks/routers/glm-5p3-flash-flex"),
        String::from("accounts/fireworks/models/glm-5p4"),
    ]
}

fn fireworks_session_cfg(tier: ServiceTier) -> SessionConfig {
    let mut cfg = SessionConfig::new(
        "tier-fallback-test",
        "system",
        "user",
        FIREWORKS_BASE_URL,
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        4,
        1_024,
        BTreeMap::new(),
        false,
        false,
    );
    cfg.provider_preset = Some(ProviderPreset::Fireworks);
    cfg.set_service_tier(tier, false);
    cfg
}

#[test]
fn endpoint_tier_resolution_falls_back_to_standard_with_warning_when_flex_or_spot_router_absent() {
    let live = fireworks_live_with_glm5p4_no_flex();
    let health = ModelHealthRegistry::new();
    let live_cl = live.clone();
    health.set_probe(
        Arc::new(move || Ok(live_cl.clone())),
        Duration::from_secs(60),
    );

    let endpoints = [
        (
            "ep-alpha",
            "accounts/fireworks/models/deepseek-v4p1-flash-1214",
        ),
        ("ep-beta", "accounts/fireworks/models/glm-5p4"),
    ];
    let flex_cfg = fireworks_session_cfg(ServiceTier::Flex);
    let (tiers, warnings) = health
        .resolve_endpoint_tiers(&endpoints, &flex_cfg)
        .expect("resolve_endpoint_tiers must succeed");

    assert_eq!(tiers.get("ep-alpha"), Some(&ServiceTier::Flex));
    assert_eq!(tiers.get("ep-beta"), Some(&ServiceTier::Standard));
    assert_eq!(warnings.len(), 1, "warnings={warnings:?}");
    let warn = &warnings[0];
    assert_eq!(warn.lane, "ep-beta");
    assert_eq!(warn.model_id, "accounts/fireworks/models/glm-5p4");
    assert_eq!(warn.requested_tier, ServiceTier::Flex);
    assert_eq!(warn.effective_tier, ServiceTier::Standard);
    assert!(
        warn.warning.contains("glm-5p4")
            && warn.warning.contains("flex")
            && warn.warning.contains("standard"),
        "warning text: {}",
        warn.warning
    );

    let mut seen = BTreeSet::new();
    assert_eq!(filter_new_lane_tier_warnings(&mut seen, &warnings).len(), 1);
    assert!(filter_new_lane_tier_warnings(&mut seen, &warnings).is_empty());

    // Pricing for the Standard fallback endpoint reflects Standard ($1.40/$0.26/$4.40).
    let std_price = default_pricing_for_model_and_tier(
        "accounts/fireworks/models/glm-5p4",
        *tiers.get("ep-beta").expect("ep-beta tier"),
    );
    assert_eq!(std_price.input_nusd_per_token, 1_400);
    assert_eq!(std_price.cached_input_nusd_per_token, 260);
    assert_eq!(std_price.output_nusd_per_token, 4_400);

    let (eff_spot, spot_warn) = resolve_lane_tier_with_fallback(
        "ep-beta",
        "accounts/fireworks/models/glm-5p4",
        &live,
        FIREWORKS_BASE_URL,
        ServiceTier::Spot,
    );
    assert_eq!(eff_spot, ServiceTier::Standard);
    assert!(
        spot_warn
            .as_ref()
            .is_some_and(|w| w.warning.contains("spot") && w.warning.contains("standard")),
        "Spot fallback warning missing: {spot_warn:?}"
    );

    let std_cfg = fireworks_session_cfg(ServiceTier::Standard);
    let (_, std_warnings) = health
        .resolve_endpoint_tiers(&endpoints, &std_cfg)
        .expect("standard resolution");
    assert!(std_warnings.is_empty());
}
