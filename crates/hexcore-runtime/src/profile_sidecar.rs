//! Sidecar `QueryPlan` routing, clean-seam gating, and `RouteReceipt` types for [`crate::profile_router::ProfilePoolRouter`].

use std::sync::atomic::AtomicU64;

use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::model::{BoxedModelDeltaStream, ModelBackendPort, ModelStreamDelta};

use crate::catalog::default_pricing_for_model_and_tier;
use crate::pricing::reconcile_budget_nusd;
use crate::session::SessionOutcome;
use crate::transducer::{QueryPlan, TransducerIntent, transduce_query_plan};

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
            kv_hit_pct: kv_hit_pct_from(outcome),
            cached_tokens: outcome.tokens.cached_read,
            arbiter_packet_tokens: None,
            council_disagreement: false,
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
}

pub(crate) fn short_slug(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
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

pub(crate) fn kv_hit_pct_from(outcome: &SessionOutcome) -> u8 {
    match outcome
        .tokens
        .cached_read
        .saturating_mul(100)
        .checked_div(outcome.tokens.billed_input)
    {
        Some(pct) => pct.min(100) as u8,
        None => 0,
    }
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
    };
    if let Some(dec_box) = decider_lane
        && let Some(decider) = dec_box.as_decider_mut()
    {
        let dialect = decider.descriptor().dialect;
        if let Ok((plan, usage)) =
            transduce_query_plan(decider, user_text, &session_cfg.seed_paths, dialect, 1)
        {
            out.intent = Some(plan.intent);
            out.tools_needed = !plan.target_files.is_empty() || !plan.target_symbols.is_empty();
            out.plan = Some(plan);
            let pricing = default_pricing_for_model_and_tier(
                synth_model.unwrap_or("glm-5p3-flash"),
                session_cfg.service_tier,
            );
            let cost =
                pricing.cost_nusd(usage.billed_input, usage.cached_read, usage.billed_output);
            reconcile_budget_nusd(spent_nusd, session_cfg.limit_nusd, 0, cost);
            let slug = synth_model.map_or("synthesis", short_slug);
            let tok = usage.billed_input.saturating_add(usage.billed_output);
            out.usage = usage;
            out.cost_nusd = cost;
            out.summary = Some(format!("plan={slug}(low, {tok} tok)"));
        }
    }
    out
}
