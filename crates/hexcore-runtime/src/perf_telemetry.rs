#![forbid(unsafe_code)]

//! Structured `perf · turn` UDS telemetry receipts and full-payload `emit_visual` previews.
//!
//! Time complexity: `O(T * log K)` over `T` tool calls and `K` tool names.
//! Space complexity: `O(K)` bounded tool aggregates.

use std::time::Duration;

use hexcore_kernel::json::push_json_escaped;
use hexcore_ports::provider::ServiceTier;
use hexcore_protocol::{EventPayload, EvidenceAdmission};

use crate::pre_ground::canon_compact::aggregate_outcome_tools;
pub(crate) use crate::pre_ground::canon_compact::preview_parsed_tool_output;
pub use crate::pre_ground::canon_compact::preview_tool_output;
use crate::profile_router::RouteReceipt;
use crate::protocol_uds::ResolvedLaneTiers;
use crate::protocol_uds::emit::emit_v1_event;
use crate::protocol_uds::state::V1ChannelState;
use crate::session::{SessionConfig, SessionOutcome};

/// Compact summary of pre-reasoning grounding savings and Aletheia bitemporal counters (`BH-08`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreGroundStats {
    pub local_hits: u32,
    pub web_queries: u32,
    pub saved_bytes: u64,
    pub stale_prevented: u32,
    pub contested_claims: u32,
    pub unanchored_rejected: u32,
}

fn push_kv_str(out: &mut String, first: bool, key: &str, val: &str) {
    if !first {
        out.push(',');
    }
    push_json_escaped(out, key);
    out.push(':');
    push_json_escaped(out, val);
}

fn provider_slug(cfg: &SessionConfig) -> &str {
    if let Some(preset) = cfg.provider_preset {
        return preset.as_str();
    }
    let lower = cfg.provider_label.to_ascii_lowercase();
    if lower.contains("fireworks") {
        "fireworks"
    } else if lower.contains("acumen") || lower.contains("local") || lower.contains("127.0.0.1") {
        "acumen"
    } else {
        cfg.provider_label.as_str()
    }
}

fn custody_label(provider: &str, outcome_custody: &str) -> &'static str {
    let p = provider.to_ascii_lowercase();
    if p.contains("local") || p.contains("acumen") || outcome_custody.contains("local") {
        "local-edge"
    } else {
        "remote-serverless"
    }
}

fn resolve_lane_effective_tier(
    lane: &str,
    req: ServiceTier,
    tiers: Option<&ResolvedLaneTiers>,
) -> ServiceTier {
    let Some(t) = tiers else { return req };
    match lane {
        "runner" => t.runner,
        "synthesis" | "sidecar" => t.synthesis.unwrap_or(req),
        "arbiter" => t.arbiter.unwrap_or(req),
        "tie_breaker" => t.tie_breaker.unwrap_or(req),
        _ => req,
    }
}

/// Builds a compact `perf · turn` JSON summary using live `ResolvedLaneTiers`
/// when available (zero hardcoded model-name tier checks).
#[must_use]
pub fn build_turn_perf_json(
    turn_id: u64,
    cfg: &SessionConfig,
    receipt: Option<&RouteReceipt>,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
    resolved_tiers: Option<&ResolvedLaneTiers>,
    pre_ground: &PreGroundStats,
) -> String {
    build_turn_perf_json_with_fallback(
        turn_id,
        cfg,
        receipt,
        outcome,
        usable_elapsed,
        (resolved_tiers, None),
        pre_ground,
    )
}

#[must_use]
pub(crate) fn build_turn_perf_json_with_fallback(
    turn_id: u64,
    cfg: &SessionConfig,
    receipt: Option<&RouteReceipt>,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
    resolved: (Option<&ResolvedLaneTiers>, Option<&str>),
    pre_ground: &PreGroundStats,
) -> String {
    let (resolved_tiers, fallback_runner) = resolved;
    let (usable_input_tokens, elapsed) = usable_elapsed;
    let provider = provider_slug(cfg);
    let custody = custody_label(provider, outcome.custody);
    let prof = receipt.map_or(cfg.model_label.as_str(), |r| r.profile.as_str());
    let profile_slug = if matches!(prof, "runner" | "tandem" | "arbiter" | "sovereign") {
        prof
    } else {
        "runner"
    };
    let primary_lane = receipt.map_or("runner", |r| r.primary_lane);
    let eff_tier = resolve_lane_effective_tier(primary_lane, cfg.service_tier, resolved_tiers);
    let tk = outcome.tokens;
    let kv_hit_pct = tk
        .cached_read
        .saturating_mul(100)
        .checked_div(tk.billed_input)
        .map_or(0u8, |p| p.min(100) as u8);
    let zone2_ctx_pct = tk
        .billed_input
        .saturating_mul(100)
        .checked_div(usable_input_tokens.max(1))
        .map_or(0u8, |p| p.min(100) as u8);
    let wall_ms = elapsed.as_millis().max(1) as u64;
    let tok_per_sec = tk.billed_output.saturating_mul(1_000) / wall_ms;
    let cost_uusd = outcome.cost_nusd.div_ceil(1_000);
    let (calls, errs, payload_bytes, r_chars, v_chars, rows) = aggregate_outcome_tools(outcome);
    let r_est = if tk.reasoning_tokens > 0 {
        tk.reasoning_tokens
    } else {
        r_chars / 4
    };
    let v_est = if tk.visible_output_tokens > 0 {
        tk.visible_output_tokens
    } else {
        (v_chars / 4).max(1)
    };
    let overhead_x10 = r_est.saturating_add(payload_bytes / 4).saturating_mul(10) / v_est.max(1);

    let mut out = String::with_capacity(640);
    out.push_str(&format!("{{\"turn_id\":{turn_id},"));
    push_kv_str(&mut out, true, "profile", profile_slug);
    push_kv_str(&mut out, false, "provider", provider);
    push_kv_str(&mut out, false, "requested_tier", cfg.service_tier.as_str());
    push_kv_str(&mut out, false, "effective_tier", eff_tier.as_str());
    push_kv_str(&mut out, false, "custody", custody);
    push_kv_str(
        &mut out,
        false,
        "reasoning_effort",
        &cfg.reasoning_effort.as_config_string(),
    );
    crate::lane_economics::push_lanes_array_json(
        &mut out,
        cfg,
        receipt,
        (resolved_tiers, fallback_runner),
        (provider, custody),
        outcome,
        wall_ms,
    );
    out.push_str(&format!(
        ",\"tokens\":{{\"input\":{},\"cached_read\":{},\"uncached_input\":{},\"output\":{},\"reasoning\":{},\"visible_output\":{},\"kv_hit_pct\":{kv_hit_pct},\"zone2_ctx_pct\":{zone2_ctx_pct}}}",
        tk.billed_input, tk.cached_read, tk.uncached_input, tk.billed_output, tk.reasoning_tokens, tk.visible_output_tokens
    ));
    out.push_str(&format!(
        ",\"timing\":{{\"wall_ms\":{wall_ms},\"tok_per_sec\":{tok_per_sec},\"steps\":{}}},\"cost_uusd\":{cost_uusd},\"pricing_known\":{}",
        outcome.turns, cfg.pricing.is_known
    ));
    out.push_str(&format!(
        ",\"tools\":{{\"calls\":{calls},\"errors\":{errs},\"payload_bytes\":{payload_bytes},\"overhead_x10\":{overhead_x10},\"by_tool\":["
    ));
    for (idx, (name, agg)) in rows.iter().take(12).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        push_json_escaped(&mut out, name);
        out.push_str(&format!(
            ",\"calls\":{},\"errs\":{},\"ms\":{},\"bytes\":{}}}",
            agg.calls, agg.errors, agg.ms, agg.bytes
        ));
    }
    out.push_str(&format!(
        "]}},\"pre_ground\":{{\"local_hits\":{},\"web_queries\":{},\"saved_bytes\":{},\"stale_prevented\":{},\"contested_claims\":{},\"unanchored_rejected\":{}}}}}",
        pre_ground.local_hits,
        pre_ground.web_queries,
        pre_ground.saved_bytes,
        pre_ground.stale_prevented,
        pre_ground.contested_claims,
        pre_ground.unanchored_rejected
    ));
    out
}

/// Emits one `perf · turn` `EvidencePublished` receipt onto the V1 UDS stream.
pub fn emit_turn_perf_evidence(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    cfg: &SessionConfig,
    receipt: Option<&RouteReceipt>,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
) {
    let resolved = v1.model_health.resolve_lanes_with_tiers(cfg);
    let live_models = resolved.as_ref().map(|(m, _)| m.runner.as_str());
    let live_tiers = resolved.as_ref().map(|(_, t)| t);
    let parked_ctx = if receipt.is_none() {
        crate::lane_economics::take_parked_turn_context(wi)
    } else {
        None
    };
    let fallback_runner = parked_ctx
        .as_ref()
        .map(|p| p.primary_model.as_str())
        .or(live_models);
    let pre_ground = crate::pre_ground::take_pre_ground_stats(wi);
    let summary = build_turn_perf_json_with_fallback(
        turn_id,
        cfg,
        receipt,
        outcome,
        usable_elapsed,
        (live_tiers, fallback_runner),
        &pre_ground,
    );
    emit_v1_event(
        v1,
        wi,
        EventPayload::EvidencePublished {
            turn_id,
            title: String::from("perf · turn"),
            summary,
            artifact_ref: None,
            admission: EvidenceAdmission::Checked,
            exit: None,
        },
    );
}

/// Emits full telemetry, route cards, visuals, and `perf · turn` for completed turns.
pub(crate) fn emit_v1_completed_turn_telemetry(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    cfg: &SessionConfig,
    receipt: &RouteReceipt,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
) {
    crate::protocol_uds::telemetry::emit_v1_telemetry_and_evidence(
        v1,
        wi,
        turn_id,
        outcome,
        usable_elapsed.0,
        usable_elapsed.1,
        cfg.pricing.is_known,
    );
    crate::visual_tool::emit_v1_post_turn_cards(v1, wi, turn_id, receipt, outcome);
    emit_turn_perf_evidence(v1, wi, turn_id, cfg, Some(receipt), outcome, usable_elapsed);
}

/// Emits full telemetry, visuals, and `perf · turn` for resumed parked turns.
pub fn emit_v1_resumed_turn_telemetry(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    cfg: &SessionConfig,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
) {
    crate::protocol_uds::telemetry::emit_v1_telemetry_and_evidence(
        v1,
        wi,
        turn_id,
        outcome,
        usable_elapsed.0,
        usable_elapsed.1,
        cfg.pricing.is_known,
    );
    crate::visual_tool::emit_v1_visual_evidence(v1, wi, turn_id, outcome);
    emit_turn_perf_evidence(v1, wi, turn_id, cfg, None, outcome, usable_elapsed);
}

/// Builds a single-lane [`RouteReceipt`] populated with primary `LaneEconomics`.
pub(crate) fn finalize_single_receipt(
    profile: hexcore_app::lineage::SystemProfileId,
    model: String,
    outcome: &SessionOutcome,
    started: std::time::Instant,
) -> RouteReceipt {
    let mut receipt = RouteReceipt::from_outcome(profile, "runner", model, None, outcome);
    let ms = started.elapsed().as_millis().max(1) as u64;
    crate::lane_economics::attach_receipt_lanes(
        &mut receipt,
        outcome.tokens,
        outcome.cost_nusd,
        ms,
        None,
    );
    receipt
}

/// Merges sidecar usage into `outcome` and populates primary + sidecar [`crate::lane_economics::LaneEconomics`].
pub(crate) fn finalize_routed_receipt(
    profile: hexcore_app::lineage::SystemProfileId,
    primary: (&'static str, String),
    sidecar: crate::profile_sidecar::SidecarPlanOutcome,
    outcome: &mut SessionOutcome,
    primary_started: std::time::Instant,
) -> RouteReceipt {
    let (p_ms, p_tok, p_cost) = (
        primary_started.elapsed().as_millis().max(1) as u64,
        outcome.tokens,
        outcome.cost_nusd,
    );
    outcome.tokens.accum_assign(&sidecar.usage);
    outcome.cost_nusd = outcome.cost_nusd.saturating_add(sidecar.cost_nusd);
    let mut receipt =
        RouteReceipt::from_outcome(profile, primary.0, primary.1, sidecar.summary, outcome);
    crate::lane_economics::attach_receipt_lanes(
        &mut receipt,
        p_tok,
        p_cost,
        p_ms,
        sidecar.lane_econ,
    );
    receipt
}
