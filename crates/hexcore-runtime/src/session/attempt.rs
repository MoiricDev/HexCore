use std::collections::BTreeSet;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

use hexcore_app::SystemProfileId;
use hexcore_kernel::context::{VolatileTail, project_context_in};
use hexcore_kernel::ledger::{RequestId, SessionEvent};
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::blackboard::{CounterexampleWitness, FactBlackboardPort, OracleKind};
use hexcore_ports::compaction::to_structured_wire_prompt;
use hexcore_ports::containment::OsSandboxPort;
use hexcore_ports::model::{ModelStreamDelta, StratifiedPrompt, ToolChoiceMode};
use hexcore_ports::telemetry::TelemetryPort;

use crate::transducer::QueryPlan;

use super::PersistentSession;
use super::types::{DeltaCallback, ExtraToolHandler, ModelRouter, SessionOutcome};

pub(crate) enum AttemptStreamEvent<'a> {
    BeginAttempt,
    Delta(&'a ModelStreamDelta),
    RetractAttempt,
}

pub(crate) type AttemptCallback<'a> =
    &'a mut dyn FnMut(AttemptStreamEvent<'_>) -> Result<(), String>;

pub(crate) struct TurnRunHooks<'a, 'b, 'c> {
    pub extra_tools: Option<&'a mut dyn ExtraToolHandler>,
    pub on_delta: Option<DeltaCallback<'b>>,
    pub on_attempt: Option<AttemptCallback<'c>>,
}

pub(crate) fn dispatch_attempt_event(
    on_delta: &mut Option<DeltaCallback<'_>>,
    on_attempt: &mut Option<AttemptCallback<'_>>,
    ev: AttemptStreamEvent<'_>,
) -> Result<(), String> {
    if let Some(cb) = on_attempt.as_deref_mut() {
        return cb(ev);
    }
    if let AttemptStreamEvent::Delta(delta) = ev
        && let Some(cb) = on_delta.as_deref_mut()
    {
        return cb(delta);
    }
    Ok(())
}

impl PersistentSession {
    pub(crate) fn run_user_turn_v1<S: OsSandboxPort>(
        &mut self,
        user_text: &str,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> SessionOutcome {
        self.run_user_turn_with_plan(
            (user_text, None),
            router,
            spent_nusd,
            telemetry,
            on_attempt,
            sandbox,
        )
    }

    pub(crate) fn run_user_turn_with_plan<S: OsSandboxPort>(
        &mut self,
        turn_input: (&str, Option<QueryPlan>),
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        on_attempt: Option<AttemptCallback<'_>>,
        sandbox: &mut S,
    ) -> SessionOutcome {
        let (user_text, precomputed_plan) = turn_input;
        let extras = match self.prepare_user_turn_extras(
            user_text,
            router,
            spent_nusd,
            Instant::now(),
            precomputed_plan,
        ) {
            Ok(e) => e,
            Err(early) => return *early,
        };
        self.run_turn_loop(
            router,
            spent_nusd,
            telemetry,
            TurnRunHooks {
                extra_tools: None,
                on_delta: None,
                on_attempt,
            },
            sandbox,
            extras,
        )
    }

    /// Builds a warm-KV Zone-3 steer repair prompt preserving immutable Zone 1 + Zone 2 bytes.
    pub(crate) fn build_arbiter_repair_prompt(&self, directive: &str) -> Option<StratifiedPrompt> {
        let mut tail = VolatileTail::default();
        tail.steering_feedback.push(String::from(directive));
        let ctx = project_context_in(
            &self.state.ledger,
            &self.z1_prefix,
            self.state.active_turn,
            self.state.turn_status,
            tail,
            &self.proj_cfg,
            &self.step_arena,
        )
        .ok()?;
        let mut wp = to_structured_wire_prompt(
            &ctx,
            Vec::new(),
            ToolChoiceMode::None,
            self.dialect,
            Some(self.cfg.run_id.clone()),
            self.cfg.max_output_tokens,
            self.human_turn_count.saturating_add(1),
        );
        wp.cache_breakpoint_id = wp
            .cache_breakpoint_id
            .saturating_add(self.branch_rewind_epoch);
        Some(wp)
    }

    /// Returns conservative sealed Zone-2 byte length since the latest compaction epoch (`0` on fresh epoch).
    #[must_use]
    pub fn sealed_zone2_bytes_len(&self) -> usize {
        let mut total = 0usize;
        for rec in self.state.ledger.surface_branch().into_iter().rev() {
            match &rec.kind {
                SessionEvent::CompactionSummary { .. } => break,
                SessionEvent::UserMessage { content }
                | SessionEvent::SteerInjected { content, .. } => {
                    total = total.saturating_add(content.len());
                }
                SessionEvent::AssistantMessage {
                    visible_text,
                    reasoning_content,
                    ..
                } => {
                    total = total.saturating_add(visible_text.len());
                    if let Some(r) = reasoning_content {
                        total = total.saturating_add(r.len());
                    }
                }
                SessionEvent::ToolCallProposed {
                    tool_name,
                    concrete_args_json,
                    ..
                } => {
                    total = total
                        .saturating_add(tool_name.len())
                        .saturating_add(concrete_args_json.len());
                }
                SessionEvent::ToolCallSettled { inline_preview, .. } => {
                    total = total.saturating_add(inline_preview.len());
                }
                _ => {}
            }
        }
        total
    }

    /// Syncs dialect, context window, and pricing to a lane's backing model without changing `model_label`.
    pub fn sync_lane_model_params(&mut self, backing_model_id: &str) {
        self.cfg.usable_input_tokens =
            crate::catalog::default_usable_input_tokens(backing_model_id);
        self.cfg.pricing = crate::catalog::default_pricing_for_model_and_tier(
            backing_model_id,
            self.cfg.service_tier,
        );
        let new_dialect =
            crate::catalog::resolve_model_dialect(&self.cfg.provider_label, backing_model_id);
        self.cfg.dialect = new_dialect;
        self.dialect = new_dialect;
        self.convergence = self
            .cfg
            .convergence_override
            .unwrap_or(new_dialect.convergence_policy);
        self.proj_cfg.target_domain = new_dialect.signature_domain;
        self.proj_cfg.origin_domain = new_dialect.signature_domain;
        self.proj_cfg.fold_sealed_reasoning = new_dialect.user_msg_folds_prior_reasoning;
    }

    /// Updates session profile slug while resolving pricing, context window, and dialect from `backing_model_id`.
    pub fn apply_profile_selection(&mut self, profile: SystemProfileId, backing_model_id: &str) {
        self.cfg.model_label = String::from(profile.as_str());
        self.sync_lane_model_params(backing_model_id);
    }

    /// Projects a strictly byte-bounded [`EpistemicBlackboard`] slice for cross-family arbitration.
    #[must_use]
    pub fn blackboard_snapshot_for_arbiter(&self, max_bytes: usize) -> String {
        let mut out = self.blackboard.project_zone3_slice(max_bytes);
        if !self.verified_read_paths.is_empty() && out.len() < max_bytes {
            let paths: Vec<&str> = self
                .verified_read_paths
                .iter()
                .take(16)
                .map(String::as_str)
                .collect();
            let line = format!("\nverified_paths: {}", paths.join(", "));
            if out.len().saturating_add(line.len()) <= max_bytes {
                out.push_str(&line);
            }
        }
        out
    }

    /// Returns a cloned set of verified workspace read paths for deterministic council grading.
    #[must_use]
    pub fn verified_paths_snapshot(&self) -> BTreeSet<String> {
        self.verified_read_paths.clone()
    }

    /// Records a bounded arbiter counterexample witness into the session blackboard.
    pub fn record_arbiter_counterexample(&mut self, code: &str, detail: &str) {
        let witness = CounterexampleWitness::bounded(
            OracleKind::SymbolicConstraint,
            String::from(code),
            None,
            None,
            detail,
            None,
            true,
        );
        if let Err(err) = self
            .blackboard
            .record_counterexample(String::from("arbiter_council"), witness)
        {
            eprintln!("arbiter counterexample record failed: {err:?}");
        }
    }
}

pub(crate) fn build_transducer_repair_steer(
    blackboard: &mut EpistemicBlackboard,
    ungrounded_symbols: &[String],
    ic: u32,
    integrity_fault: Option<&str>,
    next_request_id: u128,
    turn_idx: usize,
) -> (RequestId, String) {
    let bad_syms: Vec<&str> = ungrounded_symbols
        .iter()
        .take(10)
        .map(String::as_str)
        .collect();
    let mut cex_msg = String::from("[COUNTEREXAMPLE] Your draft violated grounded evidence:");
    if !bad_syms.is_empty() {
        cex_msg.push_str(&format!(" ungrounded_symbols=[{}]", bad_syms.join(", ")));
    }
    if ic > 0 {
        cex_msg.push_str(&format!(" invalid_citations={ic}"));
    }
    if let Some(fault) = integrity_fault {
        cex_msg.push_str(&format!(" output_integrity_fault={fault}"));
    }
    cex_msg.push_str(
        ". Rewrite a concise, complete technical synthesis citing ONLY verified `<alias>:<rel_path>` files and ONLY real symbol names present in the grounded evidence above. Remove all fabricated symbols, stay within the output token budget, and do NOT emit `<tool_call>` tags or `read_batch` pseudocode.",
    );
    let witness = CounterexampleWitness::bounded(
        OracleKind::SymbolicConstraint,
        String::from("GROUNDING_VIOLATION"),
        None,
        None,
        &cex_msg,
        None,
        true,
    );
    if let Err(err) =
        blackboard.record_counterexample(String::from("grounded_transducer_verifier"), witness)
    {
        eprintln!("counterexample record failed: {err:?}");
    }
    (
        RequestId(
            next_request_id
                .saturating_mul(1_000)
                .saturating_add(turn_idx as u128 + 1),
        ),
        cex_msg,
    )
}
