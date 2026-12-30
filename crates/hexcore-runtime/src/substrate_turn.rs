#![forbid(unsafe_code)]

//! Algorithmic turn execution for [`crate::substrate_pool::SubstrateBackendPool`].

use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::substrate::{
    SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE, SUBSTRATE_CAP_STRUCTURED_DECISION,
};
use hexcore_kernel::telemetry::{HexCoreStageTimingsUs, TokenBreakdown};
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::telemetry::TelemetryPort;

use crate::catalog::default_pricing_for_model_and_tier;
use crate::lane_economics::{LaneEconomics, kv_hit_pct_of, short_slug};
use crate::pricing::reconcile_budget_nusd;
use crate::profile_gate::{
    GATE0_ESCALATED_P_HAT_BPS, GATE0_FAST_PATH_P_HAT_BPS, Gate0ConformalGuard, Gate0Decision,
    Gate0Input, is_turn_outcome_warranted, should_observe_gate0_turn,
};
use crate::session::attempt::AttemptCallback;
use crate::session::{ModelRouter, PersistentSession, SessionOutcome, failed_outcome};
use crate::substrate_pool::{SubstrateBackendPool, SubstrateRouteReceipt};
use crate::transducer::{DECIDER_ZONE1_PREFIX, QueryPlan, transduce_query_plan};

fn estimate_skipped_query_plan_tokens(user_text: &str, seed_paths: &[String]) -> u32 {
    let seed_bytes: usize = seed_paths.iter().take(64).map(|s| s.len() + 2).sum();
    let total_bytes = DECIDER_ZONE1_PREFIX
        .len()
        .saturating_add(user_text.len())
        .saturating_add(seed_bytes)
        .saturating_add(192);
    (((total_bytes as u64).div_ceil(4)).min(u64::from(u32::MAX))) as u32
}

fn split_two_mut<T>(slice: &mut [T], a: usize, b: usize) -> Option<(&mut T, &mut T)> {
    if a == b || a >= slice.len() || b >= slice.len() {
        return None;
    }
    if a < b {
        let (left, right) = slice.split_at_mut(b);
        Some((&mut left[a], &mut right[0]))
    } else {
        let (left, right) = slice.split_at_mut(a);
        Some((&mut right[0], &mut left[b]))
    }
}

impl SubstrateBackendPool {
    pub fn run_user_turn_direct<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        user_text: &str,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
    ) -> (SessionOutcome, SubstrateRouteReceipt) {
        self.run_user_turn_with_attempt(
            session,
            Gate0Input::from_query(user_text),
            spent_nusd,
            telemetry,
            None,
            sandbox,
        )
    }

    pub fn run_user_turn_with_input<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        input: Gate0Input<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        sandbox: &mut S,
    ) -> (SessionOutcome, SubstrateRouteReceipt) {
        self.run_user_turn_with_attempt(session, input, spent_nusd, telemetry, None, sandbox)
    }

    pub(crate) fn run_user_turn_with_attempt<S: OsSandboxPort>(
        &mut self,
        session: &mut PersistentSession,
        input: Gate0Input<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> (SessionOutcome, SubstrateRouteReceipt) {
        if self
            .last_session_run_id
            .as_deref()
            .is_some_and(|prev| prev != session.config().run_id)
        {
            self.gate0_guard = Gate0ConformalGuard::new();
        }
        self.last_session_run_id = Some(session.config().run_id.clone());

        let t_anchor = Instant::now();
        let gate0_decision = self.gate0_guard.evaluate_algorithmic(input);
        let anchor_detect_us = (t_anchor.elapsed().as_micros().min(u128::from(u32::MAX))) as u32;
        let hybrid_recall_us = std::mem::replace(&mut self.pending_hybrid_recall_us, 0);
        let rerank_lru_us = std::mem::replace(&mut self.pending_rerank_lru_us, 0);

        let Some(delib_idx) = self.select_endpoint_index(SUBSTRATE_CAP_DELIBERATIVE) else {
            let out = failed_outcome(
                self.custody_mode.as_str(),
                "exact",
                "strict",
                format!(
                    "custody_or_capability_denied: no eligible deliberative endpoint under `{}`",
                    self.custody_mode.as_str()
                ),
                0,
            );
            return (
                out,
                SubstrateRouteReceipt {
                    custody_mode: self.custody_mode,
                    selected_endpoint_id: String::from("none"),
                    selected_model: String::from("none"),
                    decision_endpoint_id: None,
                    gate0_decision,
                    kv_hit_pct: 0,
                    cached_tokens: 0,
                    verification_disagreement: false,
                    stage_timings_us: HexCoreStageTimingsUs {
                        anchor_detect_us,
                        hybrid_recall_us,
                        rerank_lru_us,
                        ..HexCoreStageTimingsUs::default()
                    },
                    endpoint_economics: Vec::new(),
                },
            );
        };

        let decider_idx = self
            .select_endpoint_index(SUBSTRATE_CAP_STRUCTURED_DECISION)
            .filter(|&idx| idx != delib_idx);
        let mut stages = HexCoreStageTimingsUs {
            anchor_detect_us,
            hybrid_recall_us,
            rerank_lru_us,
            ..HexCoreStageTimingsUs::default()
        };
        let mut plan: Option<QueryPlan> = None;
        let mut decision_endpoint_id: Option<String> = None;
        let mut sidecar_usage = TokenBreakdown::default();
        let mut sidecar_cost_nusd = 0u64;
        let mut sidecar_econ: Option<LaneEconomics> = None;

        if matches!(gate0_decision, Gate0Decision::FastPathDirect) {
            if decider_idx.is_some() {
                stages.deterministic_shortcircuits = 1;
                stages.neural_tokens_saved = estimate_skipped_query_plan_tokens(
                    input.user_text,
                    &session.config().seed_paths,
                );
            }
        } else if let Some(d_idx) = decider_idx {
            let t_pg = Instant::now();
            let d_ep_id = self.endpoints[d_idx].endpoint_id.clone();
            let d_model = self.endpoints[d_idx].model_id.clone();
            if let Some(decider) = self.endpoints[d_idx].backend.as_decider_mut() {
                let dialect = decider.descriptor().dialect;
                let slug = short_slug(&d_model);
                match transduce_query_plan(
                    decider,
                    input.user_text,
                    &session.config().seed_paths,
                    dialect,
                    1,
                ) {
                    Ok((qplan, usage)) => {
                        let wall_ms = t_pg.elapsed().as_millis().max(1) as u64;
                        let pricing = default_pricing_for_model_and_tier(
                            &d_model,
                            session.config().service_tier,
                        );
                        let cost = pricing.cost_nusd(
                            usage.billed_input,
                            usage.cached_read,
                            usage.billed_output,
                        );
                        reconcile_budget_nusd(spent_nusd, session.config().limit_nusd, 0, cost);
                        plan = Some(qplan);
                        decision_endpoint_id = Some(d_ep_id.clone());
                        sidecar_usage = usage;
                        sidecar_cost_nusd = cost;
                        sidecar_econ = Some(LaneEconomics::from_usage(
                            d_ep_id, slug, usage, cost, wall_ms,
                        ));
                    }
                    Err(_) => {
                        let wall_ms = t_pg.elapsed().as_millis().max(1) as u64;
                        sidecar_econ = Some(LaneEconomics::from_usage(
                            d_ep_id,
                            slug,
                            TokenBreakdown::default(),
                            0,
                            wall_ms,
                        ));
                    }
                }
            }
            stages.pre_ground_us = (t_pg.elapsed().as_micros().min(u128::from(u32::MAX))) as u32;
        }

        let selected_ep_id = self.endpoints[delib_idx].endpoint_id.clone();
        let selected_model = self.endpoints[delib_idx].model_id.clone();
        let prev_model = session.config().model_label.clone();
        session.sync_lane_model_params(&selected_model);

        let comp_idx = self
            .select_endpoint_index(SUBSTRATE_CAP_COMPRESSOR)
            .filter(|&idx| idx != delib_idx);
        let t_primary = Instant::now();
        let mut outcome = if let Some(c_idx) = comp_idx
            && let Some((delib_ep, comp_ep)) = split_two_mut(&mut self.endpoints, delib_idx, c_idx)
        {
            let mut router = ModelRouter::new(delib_ep.backend.as_deliberative_mut());
            if let Some(comp) = comp_ep.backend.as_compressor_mut() {
                router = router.with_compressor(comp);
            }
            session.run_user_turn_with_plan(
                (input.user_text, plan),
                &mut router,
                spent_nusd,
                telemetry,
                on_attempt,
                sandbox,
            )
        } else {
            let mut router = ModelRouter::from_backend(self.endpoints[delib_idx].backend.as_mut());
            session.run_user_turn_with_plan(
                (input.user_text, plan),
                &mut router,
                spent_nusd,
                telemetry,
                on_attempt,
                sandbox,
            )
        };
        let primary_us = t_primary.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        let primary_ms = t_primary.elapsed().as_millis().max(1) as u64;
        if prev_model != selected_model {
            session.sync_lane_model_params(&prev_model);
        }

        let t_warrant = Instant::now();
        let primary_tokens = outcome.tokens;
        let primary_cost = outcome.cost_nusd;
        outcome.tokens.accum_assign(&sidecar_usage);
        outcome.cost_nusd = outcome.cost_nusd.saturating_add(sidecar_cost_nusd);
        if let Some(ref sc) = sidecar_econ {
            outcome.wall_ms = outcome.wall_ms.saturating_add(u128::from(sc.wall_ms));
        }
        let verification_disagreement =
            outcome.ungrounded_citations > 0 || outcome.ungrounded_symbols > 0;
        if should_observe_gate0_turn(input.user_text) {
            let warranted = is_turn_outcome_warranted(
                outcome.error.is_some(),
                outcome.status,
                verification_disagreement,
            );
            let p_hat_bps = if matches!(gate0_decision, Gate0Decision::FastPathDirect) {
                GATE0_FAST_PATH_P_HAT_BPS
            } else {
                GATE0_ESCALATED_P_HAT_BPS
            };
            self.gate0_guard.observe(p_hat_bps, warranted);
        }
        stages.warrant_verify_us =
            (t_warrant.elapsed().as_micros().min(u128::from(u32::MAX))) as u32;

        self.endpoints[delib_idx].metrics.latency_us = primary_us;
        self.endpoints[delib_idx].metrics.cost_nusd = primary_cost;
        self.endpoints[delib_idx].metrics.wealth_q16 = self.gate0_guard.wealth_q16();
        self.endpoints[delib_idx].metrics.loop_shift_q16 =
            self.gate0_guard.last_filtered_shift_q16();

        let mut endpoint_economics = vec![LaneEconomics::from_usage(
            selected_ep_id.clone(),
            selected_model.clone(),
            primary_tokens,
            primary_cost,
            primary_ms,
        )];
        if let Some(sc) = sidecar_econ {
            endpoint_economics.push(sc);
        }
        let receipt = SubstrateRouteReceipt {
            custody_mode: self.custody_mode,
            selected_endpoint_id: selected_ep_id,
            selected_model,
            decision_endpoint_id,
            gate0_decision,
            kv_hit_pct: kv_hit_pct_of(outcome.tokens),
            cached_tokens: outcome.tokens.cached_read,
            verification_disagreement,
            stage_timings_us: stages,
            endpoint_economics,
        };
        (outcome, receipt)
    }
}
