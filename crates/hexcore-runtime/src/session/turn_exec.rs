use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_kernel::ledger::{AttemptId, RequestId, TurnId, TurnStatus};
use hexcore_kernel::step::{CoreInput, StepPhase};
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::telemetry::{SessionObservation, TelemetryPort};

use crate::pricing::reconcile_budget_nusd;
use crate::transducer::{QueryPlan, TransducerIntent, transduce_query_plan};

use super::PersistentSession;
use super::effects::{flush_ledger_events, kernel_step};
use super::epistemic::run_grounded_transducer_pregrounding;
use super::types::{ModelRouter, NeurosymbolicArm, SessionOutcome, failed_outcome};
use super::wal_sync;

impl PersistentSession {
    pub(super) fn prepare_user_turn_extras(
        &mut self,
        user_text: &str,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        t_start: Instant,
        precomputed_plan: Option<QueryPlan>,
    ) -> Result<wal_sync::TurnRunExtras, Box<SessionOutcome>> {
        let (custody, fidelity, conv) = (
            self.dialect.custody.as_str(),
            self.dialect.fidelity.as_str(),
            self.convergence.as_str(),
        );
        if self.state.turn_status == TurnStatus::Parked {
            return Err(Box::new(failed_outcome(
                custody,
                fidelity,
                conv,
                String::from(
                    "turn_parked: resolve parked turn via resume_parked_turn before submitting a new turn",
                ),
                t_start.elapsed().as_millis(),
            )));
        }
        if self.state.phase != StepPhase::Phase1DeduplicateFence
            && let Err(err) = kernel_step(&mut self.state, CoreInput::UserAbort)
        {
            eprintln!("pre-submit abort cleanup skipped: {err}");
        }
        self.human_turn_count = self.human_turn_count.saturating_add(1);
        self.next_request_id = self.next_request_id.saturating_add(1);
        let cur_request_id = self.next_request_id;
        let (transducer_enabled, initial_user_text, transducer_tokens, transducer_cost) = self
            .build_initial_user_text(
                user_text,
                router,
                spent_nusd,
                cur_request_id,
                precomputed_plan,
            );
        let grounded_prompt_snapshot = initial_user_text.clone();
        if let Err(err) = kernel_step(
            &mut self.state,
            CoreInput::Submit {
                request_id: RequestId(self.next_request_id),
                turn_id: TurnId(self.human_turn_count),
                text: initial_user_text,
            },
        ) {
            return Err(Box::new(failed_outcome(
                custody,
                fidelity,
                conv,
                err,
                t_start.elapsed().as_millis(),
            )));
        }
        Ok(wal_sync::TurnRunExtras {
            user_text: user_text.to_owned(),
            transducer_enabled,
            cur_request_id,
            grounded_prompt_snapshot,
            transducer_tokens,
            transducer_cost,
            pre_tool_execs: Vec::new(),
        })
    }
    pub(super) fn build_initial_user_text(
        &mut self,
        user_text: &str,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        cur_request_id: u128,
        precomputed_plan: Option<crate::transducer::QueryPlan>,
    ) -> (bool, String, TokenBreakdown, u64) {
        let transducer_enabled = self
            .cfg
            .neurosymbolic_arm
            .contains(NeurosymbolicArm::GROUNDED_TRANSDUCER);
        self.volatile_pre_ground.clear();
        let (base_user_text, local_zone3) = crate::pre_ground::assemble_turn_user_text(
            self.cfg.work_item_id,
            user_text,
            self.hierarchy
                .as_ref()
                .and_then(|h| h.handoff_markdown.as_deref()),
            &self.cfg.repos,
            self.human_turn_count == 1,
        );
        if let Some(local_block) = local_zone3 {
            self.volatile_pre_ground.push(local_block);
        }
        let mut transducer_tokens = TokenBreakdown::default();
        let mut transducer_cost = 0u64;
        let mut plan_extras = (Vec::new(), Vec::new(), Vec::new());
        let mut skip_pregrounding = false;
        let resolved_plan = if let Some(plan) = precomputed_plan {
            Some(plan)
        } else if transducer_enabled
            && let Some(decider) = router.decider_mut()
            && let Ok((plan, usage)) = transduce_query_plan(
                decider,
                &base_user_text,
                &self.cfg.seed_paths,
                self.dialect,
                cur_request_id as u64,
            )
        {
            transducer_tokens.accum_assign(&usage);
            let p1_cost = self.cfg.pricing.cost_nusd(
                usage.billed_input,
                usage.cached_read,
                usage.billed_output,
            );
            transducer_cost = transducer_cost.saturating_add(p1_cost);
            reconcile_budget_nusd(spent_nusd, self.cfg.limit_nusd, 0, p1_cost);
            Some(plan)
        } else {
            None
        };
        if let Some(plan) = resolved_plan {
            skip_pregrounding = plan.intent == TransducerIntent::Chat
                && self.cfg.seed_paths.is_empty()
                && plan.target_files.is_empty();
            plan_extras = (plan.target_files, plan.target_symbols, plan.web_queries);
        }
        let use_code = transducer_enabled
            && !skip_pregrounding
            && !self.cfg.repos.is_empty()
            && (!self.cfg.seed_paths.is_empty() || !plan_extras.0.is_empty());
        let initial_user_text = if use_code {
            run_grounded_transducer_pregrounding(
                &base_user_text,
                &self.cfg,
                &plan_extras.0,
                &plan_extras.1,
                &mut self.gate,
                &mut self.verified_read_paths,
                &mut self.blackboard,
            )
        } else {
            let net_ok = self.cfg.allow_net
                || self
                    .session_net_approved
                    .load(std::sync::atomic::Ordering::Relaxed);
            if let Some(web_ctx) = crate::pre_ground::apply_sidecar_web_pre_ground(
                self.cfg.work_item_id,
                &plan_extras.2,
                &self.cfg.repos,
                net_ok,
                &mut self.blackboard,
            ) {
                self.volatile_pre_ground.push(web_ctx);
            }
            base_user_text
        };
        (
            transducer_enabled,
            initial_user_text,
            transducer_tokens,
            transducer_cost,
        )
    }

    pub(super) fn settle_denied_park_v1(
        &mut self,
        telemetry: &dyn TelemetryPort,
        t_start: Instant,
    ) -> SessionOutcome {
        if self.state.phase == StepPhase::Phase3DeriveStratifiedContext {
            let tail_seq = (self.state.ledger.len() as u64).max(1);
            let proj = CoreInput::ContextProjected {
                zone1_prefix_hash: self.z1_prefix.prefix_hash,
                zone2_tail_seq: tail_seq,
            };
            let fin = CoreInput::ModelStreamFinished {
                attempt_id: AttemptId(1),
                proposed_tools: Vec::new(),
            };
            let inbox = CoreInput::InboxChecked {
                steer: None,
                completion_verified: true,
            };
            if kernel_step(&mut self.state, proj).is_ok()
                && kernel_step(&mut self.state, CoreInput::PreModelCleared).is_ok()
                && kernel_step(&mut self.state, fin).is_ok()
                && let Err(step_err) = kernel_step(&mut self.state, inbox)
            {
                eprintln!("kernel inbox step failed: {step_err:?}");
            }
        }
        let err = flush_ledger_events(self.ledger_store.as_mut(), &self.state).err();
        let status = if err.is_none() { "ok" } else { "error" };
        let dur_ns = t_start.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        let _sess_receipt = telemetry.record_session(&SessionObservation {
            correlation_id: self.cfg.correlation_id.clone(),
            run_id: self.cfg.run_id.clone(),
            work_item_id: self.cfg.work_item_label.clone(),
            source_ref: self.cfg.source_ref.clone(),
            domain: self.cfg.domain.clone(),
            provider: self.cfg.provider_label.clone(),
            model: self.cfg.model_label.clone(),
            ok: err.is_none(),
            turns: 1,
            tool_calls: 0,
            duration_ns: dur_ns,
            tokens: TokenBreakdown::default(),
            verified_citations: 0,
            invalid_citations: 0,
            cost_micro_usd: 0,
            model_inefficiencies: Vec::new(),
            harness_inefficiencies: Vec::new(),
            error: err.clone(),
        });
        SessionOutcome {
            status,
            custody: self.dialect.custody.as_str(),
            fidelity: self.dialect.fidelity.as_str(),
            convergence_policy: self.convergence.as_str(),
            turns: 1,
            tool_calls: 0,
            tokens: TokenBreakdown::default(),
            verified_citations: 0,
            ungrounded_citations: 0,
            invalid_citations: 0,
            verified_symbols: 0,
            ungrounded_symbols: 0,
            model_inefficiencies: Vec::new(),
            harness_inefficiencies: Vec::new(),
            trajectory: Vec::new(),
            cost_nusd: 0,
            wall_ms: t_start.elapsed().as_millis(),
            final_visible: String::new(),
            verified_read_paths: self.verified_read_paths.clone(),
            error: err,
        }
    }
}
