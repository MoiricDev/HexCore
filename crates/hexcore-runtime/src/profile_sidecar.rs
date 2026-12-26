//! Sidecar `QueryPlan` routing, clean-seam gating, and `RouteReceipt` types for [`crate::profile_router::ProfilePoolRouter`].

use crate::catalog::default_pricing_for_model_and_tier;
use crate::lane_economics::{LaneEconomics, kv_hit_pct_of, record_repair_lane, short_slug};
use crate::pricing::reconcile_budget_nusd;
use crate::profile_arbiter::run_bounded_arbiter_pass;
use crate::session::attempt::{AttemptCallback, AttemptStreamEvent};
use crate::session::{PersistentSession, SessionOutcome};
use crate::transducer::{QueryPlan, TransducerIntent, transduce_query_plan};
use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::model::{
    BoxedModelDeltaStream, ModelBackendPort, ModelStreamDelta, SamplingPolicy, ToolGrammarMode,
};
use std::sync::atomic::AtomicU64;
use std::time::Instant;

/// Latest healthy backing model identifiers resolved per specialist lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLaneModels {
    pub runner: String,
    pub synthesis: Option<String>,
    pub arbiter: Option<String>,
    pub tie_breaker: Option<String>,
}

/// Glass-box attribution receipt emitted after a routed turn completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteReceipt {
    pub profile: SystemProfileId,
    pub primary_lane: &'static str,
    pub primary_model: String,
    pub sidecar_summary: Option<String>,
    pub arbiter_summary: Option<String>,
    pub kv_hit_pct: u8,
    pub cached_tokens: u64,
    pub arbiter_packet_tokens: Option<u64>,
    pub council_disagreement: bool,
    pub lane_economics: Vec<LaneEconomics>,
}

impl RouteReceipt {
    pub(crate) fn from_outcome(
        profile: SystemProfileId,
        primary_lane: &'static str,
        primary_model: String,
        sidecar_summary: Option<String>,
        outcome: &SessionOutcome,
    ) -> Self {
        Self {
            profile,
            primary_lane,
            primary_model,
            sidecar_summary,
            arbiter_summary: None,
            kv_hit_pct: kv_hit_pct_of(outcome.tokens),
            cached_tokens: outcome.tokens.cached_read,
            arbiter_packet_tokens: None,
            council_disagreement: false,
            lane_economics: Vec::new(),
        }
    }
}

pub(crate) struct SidecarPlanOutcome {
    pub plan: Option<QueryPlan>,
    pub intent: Option<TransducerIntent>,
    pub tools_needed: bool,
    pub summary: Option<String>,
    pub usage: TokenBreakdown,
    pub cost_nusd: u64,
    pub lane_econ: Option<LaneEconomics>,
}

/// Returns `true` when routing primary output to `synthesis_lane` incurs zero KV switch tax.
#[must_use]
pub const fn turn_is_clean_synthesis_seam(
    intent: TransducerIntent,
    sealed_zone2_bytes_len: usize,
    tools_needed: bool,
) -> bool {
    matches!(intent, TransducerIntent::Chat) && !tools_needed && sealed_zone2_bytes_len == 0
}

pub(crate) fn drain_visible_and_usage(
    stream: BoxedModelDeltaStream,
) -> Option<(String, TokenBreakdown)> {
    let mut text = String::new();
    let mut usage = TokenBreakdown::default();
    for item in stream {
        match item {
            Ok(ModelStreamDelta::VisibleTextDelta(chunk)) => text.push_str(&chunk),
            Ok(ModelStreamDelta::UsageTelemetry {
                input_tokens,
                cached_input_tokens,
                output_tokens,
                reasoning_tokens,
                ..
            }) => usage.accum_assign(&TokenBreakdown::from_provider_usage(
                input_tokens,
                cached_input_tokens,
                output_tokens,
                reasoning_tokens,
            )),
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    Some((text, usage))
}

pub(crate) fn run_sidecar_query_plan(
    decider_lane: Option<&mut Box<dyn ModelBackendPort + Send>>,
    synth_model: Option<&str>,
    user_text: &str,
    session_cfg: &crate::session::SessionConfig,
    spent_nusd: &AtomicU64,
) -> SidecarPlanOutcome {
    let mut out = SidecarPlanOutcome {
        plan: None,
        intent: None,
        tools_needed: true,
        summary: None,
        usage: TokenBreakdown::default(),
        cost_nusd: 0,
        lane_econ: None,
    };
    if let Some(dec_box) = decider_lane
        && let Some(decider) = dec_box.as_decider_mut()
    {
        let dialect = decider.descriptor().dialect;
        let t0 = Instant::now();
        let model_name = synth_model.unwrap_or("glm-5p3-flash");
        let slug = short_slug(model_name);
        match transduce_query_plan(decider, user_text, &session_cfg.seed_paths, dialect, 1) {
            Ok((plan, usage)) => {
                let wall_ms = t0.elapsed().as_millis().max(1) as u64;
                out.intent = Some(plan.intent);
                out.tools_needed = !plan.target_files.is_empty() || !plan.target_symbols.is_empty();
                out.plan = Some(plan);
                let pricing =
                    default_pricing_for_model_and_tier(model_name, session_cfg.service_tier);
                let cost =
                    pricing.cost_nusd(usage.billed_input, usage.cached_read, usage.billed_output);
                reconcile_budget_nusd(spent_nusd, session_cfg.limit_nusd, 0, cost);
                let tok = usage.billed_input.saturating_add(usage.billed_output);
                out.usage = usage;
                out.cost_nusd = cost;
                out.summary = Some(format!("plan={slug}(low, {tok} tok)"));
                out.lane_econ = Some(LaneEconomics::from_usage(
                    "sidecar", slug, usage, cost, wall_ms,
                ));
            }
            Err(_) => {
                let wall_ms = t0.elapsed().as_millis().max(1) as u64;
                out.lane_econ = Some(LaneEconomics::from_usage(
                    "sidecar",
                    slug,
                    TokenBreakdown::default(),
                    0,
                    wall_ms,
                ));
            }
        }
    }
    out
}

/// Runs one warm-KV repair steer on `runner_lane`, emits live UDS retract/replace deltas,
/// and persists the repaired assistant message into `SessionLedger` + WAL.
pub(crate) fn run_arbiter_repair_and_stream(
    runner: &mut dyn ModelBackendPort,
    session: &mut PersistentSession,
    directive: &str,
    spent_nusd: &AtomicU64,
    on_attempt: &mut Option<AttemptCallback<'_>>,
    outcome: &mut SessionOutcome,
    receipt: &mut RouteReceipt,
) {
    let Some(prompt) = session.build_arbiter_repair_prompt(directive) else {
        return;
    };
    let t0 = Instant::now();
    let Ok(stream) = runner.as_deliberative_mut().stream_turn_dyn(
        &prompt,
        ToolGrammarMode::Auto,
        SamplingPolicy::deterministic(),
    ) else {
        return;
    };
    let Some((repaired, rep_usage)) = drain_visible_and_usage(stream) else {
        return;
    };
    let rep_ms = t0.elapsed().as_millis().max(1) as u64;
    if repaired.trim().is_empty() {
        return;
    }
    let rep_cost = session.config().pricing.cost_nusd(
        rep_usage.billed_input,
        rep_usage.cached_read,
        rep_usage.billed_output,
    );
    reconcile_budget_nusd(spent_nusd, session.config().limit_nusd, 0, rep_cost);

    if let Some(cb) = on_attempt.as_deref_mut() {
        let delta = ModelStreamDelta::VisibleTextDelta(repaired.clone());
        for ev in [
            AttemptStreamEvent::RetractAttempt,
            AttemptStreamEvent::BeginAttempt,
            AttemptStreamEvent::Delta(&delta),
        ] {
            if let Err(err) = cb(ev) {
                outcome.error = Some(err);
                break;
            }
        }
    }
    if outcome.error.is_none()
        && let Err(err) = session.persist_arbiter_repaired_message(&repaired)
    {
        outcome.error = Some(err);
    }
    if outcome.error.is_none() {
        outcome.status = "ok";
    }
    outcome.final_visible = repaired;
    outcome.tokens.accum_assign(&rep_usage);
    outcome.cost_nusd = outcome.cost_nusd.saturating_add(rep_cost);
    record_repair_lane(receipt, rep_usage, rep_cost, rep_ms);
    receipt.kv_hit_pct = kv_hit_pct_of(outcome.tokens);
    receipt.cached_tokens = outcome.tokens.cached_read;
}

/// Borrowed specialist lanes passed into [`run_arbiter_stage`].
pub(crate) struct ArbiterStageLanes<'a> {
    pub runner: &'a mut dyn ModelBackendPort,
    pub arbiter: &'a mut dyn ModelBackendPort,
    pub tie_breaker: Option<&'a mut dyn ModelBackendPort>,
    pub resolved: &'a ResolvedLaneModels,
}

/// Runs bounded cross-family arbitration (with optional 3rd-family tie-breaker on disagreement)
/// and executes warm-KV repair steer + live UDS retract/replace + WAL persistence on disagreement.
pub(crate) fn run_arbiter_stage(
    lanes: ArbiterStageLanes<'_>,
    user_text: &str,
    session: &mut PersistentSession,
    spent_nusd: &AtomicU64,
    on_attempt: &mut Option<AttemptCallback<'_>>,
    outcome: &mut SessionOutcome,
    receipt: &mut RouteReceipt,
) {
    let res = run_bounded_arbiter_pass(
        lanes.arbiter,
        lanes.tie_breaker,
        lanes.resolved,
        user_text,
        outcome,
        session,
        spent_nusd,
    );
    outcome.tokens.accum_assign(&res.usage);
    outcome.cost_nusd = outcome.cost_nusd.saturating_add(res.cost_nusd);
    receipt.arbiter_summary = res.summary;
    receipt.arbiter_packet_tokens = res.packet_tokens;
    receipt.council_disagreement = res.council_disagreement;
    receipt.lane_economics.extend(res.lanes);
    if res.council_disagreement
        && outcome.error.is_none()
        && let Some(ref directive) = res.directive
    {
        run_arbiter_repair_and_stream(
            lanes.runner,
            session,
            directive,
            spent_nusd,
            on_attempt,
            outcome,
            receipt,
        );
    }
}

pub(crate) fn refresh_synthesis_lanes(
    lanes: [Option<&mut Box<dyn ModelBackendPort + Send>>; 3],
    slot: &mut Option<String>,
    next: Option<&str>,
) {
    if let Some(synth) = next
        && slot.as_deref() != Some(synth)
    {
        for lane in lanes.into_iter().flatten() {
            if let Err(err) = lane.switch_model(synth) {
                eprintln!("synthesis lane refresh failed: {err:?}");
            } else {
                crate::profile_gate::sync_lane_descriptor(lane.as_mut(), synth);
            }
        }
        *slot = Some(synth.to_owned());
    }
}

pub(crate) fn refresh_optional_lane(
    lane: &mut Option<Box<dyn ModelBackendPort + Send>>,
    slot: &mut Option<String>,
    next: Option<&str>,
) {
    match next {
        Some(target) if slot.as_deref() != Some(target) => {
            if let Some(b) = lane.as_mut()
                && b.switch_model(target).is_ok()
            {
                crate::profile_gate::sync_lane_descriptor(b.as_mut(), target);
                *slot = Some(target.to_owned());
            }
        }
        None => *slot = None,
        Some(_) => {}
    }
}
