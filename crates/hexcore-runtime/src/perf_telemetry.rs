#![forbid(unsafe_code)]

//! Structured `perf · turn` UDS telemetry receipts (`HexCoreStageTimingsUs` + endpoint economics)
//! and full-payload `emit_visual` previews.

use std::collections::BTreeMap;
use std::time::Duration;

use hexcore_app::CustodyMode;
use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::telemetry::HexCoreStageTimingsUs;
use hexcore_ports::provider::ServiceTier;
use hexcore_protocol::{EventPayload, EvidenceAdmission};

use crate::pre_ground::canon_compact::aggregate_outcome_tools;
pub(crate) use crate::pre_ground::canon_compact::preview_parsed_tool_output;
pub use crate::pre_ground::canon_compact::preview_tool_output;
use crate::protocol_uds::emit::emit_v1_event;
use crate::protocol_uds::state::V1ChannelState;
use crate::session::{SessionConfig, SessionOutcome};
use crate::substrate_pool::SubstrateRouteReceipt;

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

fn infer_custody_mode(custody: &str) -> CustodyMode {
    if custody == "local-edge" {
        CustodyMode::LocalOnly
    } else {
        CustodyMode::EgressPermitted
    }
}

fn resolve_primary_effective_tier(
    endpoint: &str,
    model: &str,
    req: ServiceTier,
    tiers: Option<&BTreeMap<String, ServiceTier>>,
) -> ServiceTier {
    let Some(t) = tiers else { return req };
    match t.get(endpoint).or_else(|| t.get(model)) {
        Some(&eff) => eff,
        None => req,
    }
}

/// Builds a compact `perf · turn` JSON summary carrying `custody_mode`, per-endpoint economics,
/// and microsecond [`HexCoreStageTimingsUs`] (`O(T * log K)`).
#[must_use]
pub fn build_turn_perf_json(
    turn_id: u64,
    cfg: &SessionConfig,
    receipt: Option<&SubstrateRouteReceipt>,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
    endpoint_tiers: Option<&BTreeMap<String, ServiceTier>>,
    pre_ground: &PreGroundStats,
) -> String {
    build_turn_perf_json_with_fallback(
        turn_id,
        cfg,
        receipt,
        outcome,
        usable_elapsed,
        (endpoint_tiers, None),
        pre_ground,
    )
}

#[must_use]
pub(crate) fn build_turn_perf_json_with_fallback(
    turn_id: u64,
    cfg: &SessionConfig,
    receipt: Option<&SubstrateRouteReceipt>,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
    resolved: (Option<&BTreeMap<String, ServiceTier>>, Option<&str>),
    pre_ground: &PreGroundStats,
) -> String {
    let (endpoint_tiers, fallback_model) = resolved;
    let (usable_input_tokens, elapsed) = usable_elapsed;
    let provider = provider_slug(cfg);
    let custody = custody_label(provider, outcome.custody);
    let custody_mode = receipt.map_or_else(|| infer_custody_mode(custody), |r| r.custody_mode);
    let (primary_ep, primary_model, stages) = match receipt {
        Some(r) => (
            r.selected_endpoint_id.as_str(),
            r.selected_model.as_str(),
            r.stage_timings_us,
        ),
        None => (
            "primary",
            cfg.model_label.as_str(),
            HexCoreStageTimingsUs::default(),
        ),
    };
    let eff_tier =
        resolve_primary_effective_tier(primary_ep, primary_model, cfg.service_tier, endpoint_tiers);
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

    let mut out = String::with_capacity(768);
    out.push_str(&format!("{{\"turn_id\":{turn_id},"));
    push_kv_str(&mut out, true, "custody_mode", custody_mode.as_str());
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
        (endpoint_tiers, fallback_model),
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
        ",\"stage_timings_us\":{{\"pre_ground_us\":{},\"anchor_detect_us\":{},\"hybrid_recall_us\":{},\"rerank_lru_us\":{},\"warrant_verify_us\":{},\"total_overhead_us\":{},\"within_fast_path_budget\":{},\"deterministic_shortcircuits\":{},\"neural_tokens_saved\":{}}}",
        stages.pre_ground_us,
        stages.anchor_detect_us,
        stages.hybrid_recall_us,
        stages.rerank_lru_us,
        stages.warrant_verify_us,
        stages.total_hexcore_overhead_us(),
        stages.within_gate0_fast_path_budget(),
        stages.deterministic_shortcircuits,
        stages.neural_tokens_saved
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
    receipt: Option<&SubstrateRouteReceipt>,
    outcome: &SessionOutcome,
    usable_elapsed: (u64, Duration),
) {
    let live_primary = v1.model_health.primary_healthy_model(cfg);
    let parked_ctx = if receipt.is_none() {
        crate::lane_economics::take_parked_turn_context(wi)
    } else {
        None
    };
    let fallback_model = parked_ctx
        .as_ref()
        .map(|p| p.primary_model.as_str())
        .or(live_primary.as_deref());
    let pre_ground = crate::pre_ground::take_pre_ground_stats(wi);
    let summary = build_turn_perf_json_with_fallback(
        turn_id,
        cfg,
        receipt,
        outcome,
        usable_elapsed,
        (None, fallback_model),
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
    receipt: &SubstrateRouteReceipt,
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
