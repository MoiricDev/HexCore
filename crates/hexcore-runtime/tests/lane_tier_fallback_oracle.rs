#![forbid(unsafe_code)]

//! Room 1 black-box verifier oracle for per-lane Flex/Spot tier fallback with explicit
//! warnings and `glm-5p4` arbiter selection.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use hexcore_ports::provider::{FIREWORKS_BASE_URL, ProviderPreset, ServiceTier};
use hexcore_runtime::catalog::default_pricing_for_model_and_tier;
use hexcore_runtime::{
    FIREWORKS_GLM_ARBITER_MODEL, ModelHealthRegistry, SessionConfig,
    resolve_lane_tier_with_fallback,
};

fn fireworks_live_with_glm5p4_no_flex() -> Vec<String> {
    vec![
        String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"),
        String::from("accounts/fireworks/routers/deepseek-v4p1-flash-1214-spot"),
        String::from("accounts/fireworks/models/glm-5p3-flash"),
        String::from("accounts/fireworks/routers/glm-5p3-flash-flex"),
        String::from("accounts/fireworks/models/glm-5p3"),
        String::from("accounts/fireworks/routers/glm-5p3-flex"),
        // Live Fireworks state: glm-5p4 exists on Standard only (no -flex/-spot router).
        String::from("accounts/fireworks/models/glm-5p4"),
        String::from("accounts/fireworks/models/minimax-m4-1209"),
        String::from("accounts/fireworks/routers/minimax-m4-1209-flex"),
    ]
}

fn fireworks_session_cfg(tier: ServiceTier) -> SessionConfig {
    let mut cfg = SessionConfig::new(
        "tier-fallback-test",
        "system",
        "user",
        FIREWORKS_BASE_URL,
        "runner",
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
fn flex_and_spot_keep_glm5p4_and_emit_warning_when_lane_falls_back_to_standard() {
    assert_eq!(
        FIREWORKS_GLM_ARBITER_MODEL, "accounts/fireworks/models/glm-5p4",
        "static arbiter fallback must target glm-5p4"
    );

    let live = fireworks_live_with_glm5p4_no_flex();
    let health = ModelHealthRegistry::new();
    let live_cl = live.clone();
    health.set_probe(
        Arc::new(move || Ok(live_cl.clone())),
        Duration::from_secs(60),
    );

    // Under ServiceTier::Flex, Runner/Synthesis/TieBreaker use Flex, while Arbiter keeps
    // glm-5p4 (NOT downgraded to glm-5p3!) on Standard with an explicit warning.
    let flex_cfg = fireworks_session_cfg(ServiceTier::Flex);
    let (lanes, tiers) = health
        .resolve_lanes_with_tiers(&flex_cfg)
        .expect("resolve_lanes_with_tiers must succeed");
    assert_eq!(
        lanes.runner,
        "accounts/fireworks/models/deepseek-v4p1-flash-1214"
    );
    assert_eq!(
        lanes.synthesis.as_deref(),
        Some("accounts/fireworks/models/glm-5p3-flash")
    );
    assert_eq!(
        lanes.arbiter.as_deref(),
        Some("accounts/fireworks/models/glm-5p4"),
        "Flex request must NOT silently downgrade arbiter from glm-5p4 to glm-5p3"
    );
    assert_eq!(tiers.runner, ServiceTier::Flex);
    assert_eq!(tiers.synthesis, Some(ServiceTier::Flex));
    assert_eq!(tiers.arbiter, Some(ServiceTier::Standard));
    assert_eq!(tiers.tie_breaker, Some(ServiceTier::Flex));
    assert_eq!(
        tiers.warnings.len(),
        1,
        "exactly arbiter lane should emit a tier-fallback warning; got {:?}",
        tiers.warnings
    );
    let warn = &tiers.warnings[0];
    assert_eq!(warn.lane, "arbiter");
    assert_eq!(warn.model_id, "accounts/fireworks/models/glm-5p4");
    assert_eq!(warn.requested_tier, ServiceTier::Flex);
    assert_eq!(warn.effective_tier, ServiceTier::Standard);
    assert!(
        warn.warning.contains("glm-5p4")
            && warn.warning.contains("flex")
            && warn.warning.contains("standard"),
        "warning text must name model, requested tier, and fallback default: {}",
        warn.warning
    );

    // Pricing for the arbiter fallback lane must reflect Standard ($1.40/$0.26/$4.40).
    let arb_std = default_pricing_for_model_and_tier(
        lanes.arbiter.as_deref().expect("arbiter"),
        tiers.arbiter.expect("arbiter tier"),
    );
    assert_eq!(arb_std.input_nusd_per_token, 1_400);
    assert_eq!(arb_std.cached_input_nusd_per_token, 260);
    assert_eq!(arb_std.output_nusd_per_token, 4_400);

    // Direct helper check for ServiceTier::Spot on glm-5p4 without -spot router.
    let (eff_spot, spot_warn) = resolve_lane_tier_with_fallback(
        "arbiter",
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
        "Spot request on glm-5p4 must warn and fall back to Standard: {spot_warn:?}"
    );

    // Under ServiceTier::Standard, zero warnings should be emitted.
    let std_cfg = fireworks_session_cfg(ServiceTier::Standard);
    let (_, std_tiers) = health
        .resolve_lanes_with_tiers(&std_cfg)
        .expect("standard resolution");
    assert!(
        std_tiers.warnings.is_empty(),
        "Standard tier must emit zero fallback warnings: {:?}",
        std_tiers.warnings
    );
}
