//! Canonical single-brain multi-turn [`SessionDriver`] and [`PersistentSession`].
//!
//! Routes every CLI (`hexcore run`), interactive TUI, multi-agent workflow composite,
//! and batch evaluation (`xtask eval`) through one 9-phase `hexcore_kernel::step` loop,
//! persistent [`EpistemicBlackboard`], optional [`WorldModelPort`], [`LedgerStorePort`] WAL,
//! [`StepArena`], [`SessionSpillStore`], `PolicyGate`, and [`TelemetryPort`].
//!
//! Time complexity: `O(T * (B_sse + B_slice + B_compaction))` across `T` turns.
//! Space complexity: `O(Q_arena + Q_spill + T * B_msg)` bounded by arena, spill, and memory caps.

mod approval_payload;
mod effects;
mod epistemic;
mod park;
#[cfg(test)]
mod tests;
mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Instant;

use hexcore_arena::{SessionSpillStore, StepArena};
use hexcore_kernel::context::{
    ConvergencePolicy, CoreToolDescriptor, ModelDialect, ProjectionConfig, RuleOverflowPolicy,
    SessionPrefix, ToolCallPrior, VolatileTail, project_context_in,
};
use hexcore_kernel::json::push_json_escaped;
use hexcore_kernel::ledger::{
    AttemptId, EventId, RequestId, ToolCallId, TurnId, TurnStatus, WorkItemId,
};
use hexcore_kernel::step::{
    CoreInput, CoreState, EffectCommand, InterventionVerdict as KernelVerdict, StepPhase,
    recover_from_persisted,
};
use hexcore_kernel::telemetry::{
    HarnessInefficiencyClass, TokenBreakdown, TurnClassificationInput, classify_turn_inefficiencies,
};
use hexcore_memory::{EpistemicBlackboard, WorldModelError};
use hexcore_ports::blackboard::{FactBlackboardPort, OracleKind};
use hexcore_ports::compaction::to_structured_wire_prompt;
use hexcore_ports::containment::{GateDecision, OsSandboxPort, PolicyGate, ResolvedArgs};
use hexcore_ports::ledger_store::LedgerStorePort;
use hexcore_ports::model::{
    ModelStreamDelta, ProjectedMessage, StopReason, ToolCallRecord, ToolChoiceMode,
    ToolGrammarMode, ToolSpec,
};
use hexcore_ports::telemetry::{
    SessionObservation, TelemetryPort, ToolObservation, TurnObservation,
};
use hexcore_ports::world_model::WorldModelPort;
use hexcore_sandbox::{LinuxConfinedFs, LinuxOsSandbox};
use hexcore_topology::{NeurosymbolicSearchController, validate_symbolic_constraints};

use crate::agent_home::resolve_or_bootstrap_agent_home;
use crate::hierarchy::{
    ContextHierarchy, build_deterministic_handoff, execute_verify_milestone,
    verify_milestone_tool_spec, write_handoff_atomic,
};
use crate::pricing::{reconcile_budget_nusd, try_reserve_budget_nusd};
use crate::shell_tools::{ExecutionReceipt, PersistentShellState};
use crate::transducer::{
    TransducerIntent, detect_output_integrity_fault, render_grounded_report_markdown,
    synthesize_grounded_report, transduce_query_plan, verify_grounded_report,
};
use crate::workspace_tools::{
    EngineeringPhase, ScopedSessionPostureGuard, build_workspace_policy_gate_session,
    execute_workspace_tool_with_shell, json_error, process_edit_posture, process_engineering_phase,
    verify_grounded_citations, workspace_tool_specs_with_profile,
};

use self::effects::{
    append_tool_result_notice, append_turn_budget_telemetry, build_final_turn_notice,
    compress_handoff_summary, drive_pre_inference_phases, flush_ledger_events, format_stop_reason,
    kernel_step, perform_sync_compaction_rollover, persist_pre_exec_claim, push_unique,
    settle_pre_exec_claim,
};
use self::epistemic::{run_grounded_transducer_pregrounding, update_blackboard_after_tool};
pub use self::park::compute_confirm_prompt_digest;
use self::types::failed_outcome;
pub use self::types::{
    DEFAULT_SPILL_QUOTA_BYTES, DEFAULT_STEP_ARENA_BYTES, DeltaCallback, ExtraToolHandler,
    ExtraToolOutput, ModelRouter, NeurosymbolicArm, SessionConfig, SessionOutcome, ToolExecTrace,
    TurnTrace,
};

/// Canonical single-brain bounded multi-turn session driver.
pub struct SessionDriver;

impl SessionDriver {
    /// Drives a bounded multi-turn session through all 9 Sans-I/O kernel phases,
    /// `ModelRouter`, per-step `StepArena`, cross-step `SessionSpillStore`, `PolicyGate`,
    /// `WorkspaceTools<LinuxConfinedFs>`, and `TelemetryPort`.
    pub fn run(
        router: &mut ModelRouter<'_>,
        cfg: &SessionConfig,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        extra_tools: Option<&mut dyn ExtraToolHandler>,
        on_delta: Option<DeltaCallback<'_>>,
    ) -> SessionOutcome {
        let mut sandbox = LinuxOsSandbox::default();
        Self::run_with_sandbox(
            router,
            cfg,
            spent_nusd,
            telemetry,
            extra_tools,
            on_delta,
            &mut sandbox,
        )
    }

    /// Drives a one-shot session with an explicit [`OsSandboxPort`] backend (used by offline unit
    /// tests and custom OS sandboxes).
    pub fn run_with_sandbox<S: OsSandboxPort>(
        router: &mut ModelRouter<'_>,
        cfg: &SessionConfig,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        extra_tools: Option<&mut dyn ExtraToolHandler>,
        on_delta: Option<DeltaCallback<'_>>,
        sandbox: &mut S,
    ) -> SessionOutcome {
        let t_start = Instant::now();
        let extra_ref: Option<&dyn ExtraToolHandler> =
            extra_tools.as_deref().map(|h| h as &dyn ExtraToolHandler);
        let mut session = match PersistentSession::open(cfg.clone(), router, extra_ref) {
            Ok(s) => s,
            Err(err) => {
                let conv = cfg
                    .convergence_override
                    .unwrap_or(cfg.dialect.convergence_policy);
                return failed_outcome(
                    cfg.dialect.custody.as_str(),
                    cfg.dialect.fidelity.as_str(),
                    conv.as_str(),
                    err,
                    t_start.elapsed().as_millis(),
                );
            }
        };
        session.run_user_turn(
            &cfg.user_prompt,
            router,
            spent_nusd,
            telemetry,
            extra_tools,
            on_delta,
            sandbox,
        )
    }
}

/// Persistent single-brain session holding one append-only [`CoreState`] /
/// `SessionLedger`, immutable [`SessionPrefix`] (Zone 1), [`StepArena`],
/// [`SessionSpillStore`], and [`PolicyGate`] across multiple interactive human turns.
///
/// Guarantees byte-identical Zone 1 + strictly append-only Zone 2 KV-cache
/// monotonicity across multi-turn human interactions (`hexcore tui`) as well as
/// one-shot runs (`hexcore run`).
pub struct PersistentSession {
    cfg: SessionConfig,
    dialect: ModelDialect,
    convergence: ConvergencePolicy,
    hierarchy: Option<ContextHierarchy>,
    tools: Vec<ToolSpec>,
    z1_prefix: SessionPrefix,
    proj_cfg: ProjectionConfig,
    state: CoreState,
    gate: PolicyGate,
    step_arena: StepArena,
    spill_store: SessionSpillStore,
    active_epoch: u64,
    branch_rewind_epoch: u64,
    human_turn_count: u64,
    next_request_id: u128,
    next_tool_num: u64,
    last_pressure: u64,
    prior_cached_read: u64,
    prior_reasoning_present: bool,
    verified_read_paths: BTreeSet<String>,
    blackboard: EpistemicBlackboard,
    world_model: Option<Box<dyn WorldModelPort<Err = WorldModelError> + Send>>,
    search_controller: Option<NeurosymbolicSearchController>,
    ledger_store: Option<Box<dyn LedgerStorePort>>,
    park_ttl_ms: Option<u64>,
    shell_state: PersistentShellState,
    execution_receipts: Vec<ExecutionReceipt>,
    session_writes_approved: Arc<AtomicBool>,
    forge_writes_approved: Arc<AtomicBool>,
    session_net_approved: Arc<AtomicBool>,
    session_edit_posture: Arc<AtomicU8>,
    session_engineering_phase: Arc<AtomicU8>,
}

impl PersistentSession {
    /// Opens a persistent session, locking immutable Zone 1 [`SessionPrefix`],
    /// [`CoreState`], [`PolicyGate`], [`StepArena`], and [`SessionSpillStore`] (`O(1)`).
    pub fn open(
        mut cfg: SessionConfig,
        router: &ModelRouter<'_>,
        extra_tools: Option<&dyn ExtraToolHandler>,
    ) -> Result<Self, String> {
        let mut dialect = cfg.dialect;
        let adapter_desc = *router.deliberative().descriptor();
        if matches!(
            adapter_desc.custody,
            hexcore_kernel::context::ServingCustody::PinnedEngine {
                non_folding_template: true
            }
        ) {
            dialect.custody = adapter_desc.custody;
            dialect.fidelity = adapter_desc.fidelity;
        }
        let convergence = cfg
            .convergence_override
            .unwrap_or(dialect.convergence_policy);

        let hierarchy = cfg.hierarchy.clone();
        let transducer_mode = cfg
            .neurosymbolic_arm
            .contains(NeurosymbolicArm::GROUNDED_TRANSDUCER);
        if !transducer_mode && cfg.repos.is_empty() {
            let home = resolve_or_bootstrap_agent_home(cfg.agent_home_override.as_deref())?;
            cfg.repos.insert(String::from("hexagent"), home.root);
            if cfg.posture_label == "prompt-only" {
                cfg.posture_label = String::from("confined-agent-home");
            }
        }
        let mut tools = if transducer_mode {
            Vec::new()
        } else {
            workspace_tool_specs_with_profile(cfg.allow_write, cfg.toolbelt_profile)
        };
        if !transducer_mode
            && hierarchy
                .as_ref()
                .is_some_and(|h| !h.milestones.is_empty() && h.milestones_rel_path.is_some())
        {
            tools.push(verify_milestone_tool_spec());
        }
        if !transducer_mode && let Some(extra) = extra_tools {
            tools.extend(extra.tool_specs());
        }
        tools.sort_by(|a, b| a.name.cmp(&b.name));

        let mut sys_prompt = cfg.system_prompt.clone();
        if !cfg.repos.is_empty() {
            let aliases: Vec<&str> = cfg.repos.keys().map(String::as_str).collect();
            if aliases.len() == 1 {
                sys_prompt.push_str(&format!(
                    " Registered `--repo` alias: `{}` (`repo` defaults to `{}` when omitted; cite files as `{}:<rel_path>`).",
                    aliases[0], aliases[0], aliases[0]
                ));
            } else {
                sys_prompt.push_str(&format!(
                    " Registered `--repo` aliases: {} (pass `repo` explicitly; cite files as `<alias>:<rel_path>`).",
                    aliases.join(", ")
                ));
            }
            if !tools.is_empty() && dialect.tool_call_prior == ToolCallPrior::SerialPrior {
                sys_prompt.push_str(
                    " Use `read_batch` to read multiple discovered files per turn rather than issuing single-file serial turns.",
                );
            }
        }

        let core_tools: Vec<CoreToolDescriptor> = tools
            .iter()
            .map(|t| CoreToolDescriptor {
                name: t.name.clone(),
                canonical_schema_json: t.parameters_json.clone(),
            })
            .collect();
        let rule_layers: Vec<&str> = match &hierarchy {
            Some(h) => h
                .zone1_rule_layers()
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect(),
            None => Vec::new(),
        };
        let z1_prefix = SessionPrefix::new(
            sys_prompt,
            cfg.posture_label.clone(),
            &rule_layers,
            RuleOverflowPolicy::ClampUtf8Boundary,
            core_tools,
            Vec::new(),
        )
        .map_err(|e| format!("session prefix build failed: {e:?}"))?;

        let proj_cfg = ProjectionConfig {
            target_domain: dialect.signature_domain,
            origin_domain: dialect.signature_domain,
            require_intra_turn_reasoning: false,
            fold_sealed_reasoning: dialect.user_msg_folds_prior_reasoning,
            inline_tool_token_cap: 16_384,
            shadow_bytes_per_token: 3,
        };

        let session_writes_approved = Arc::new(AtomicBool::new(false));
        let forge_writes_approved = Arc::new(AtomicBool::new(cfg.preapprove_forge_writes));
        let session_net_approved = Arc::new(AtomicBool::new(false));
        let init_posture = cfg.edit_posture.unwrap_or_else(process_edit_posture);
        let init_phase = cfg
            .engineering_phase
            .unwrap_or_else(process_engineering_phase);
        let session_edit_posture = Arc::new(AtomicU8::new(init_posture.to_u8()));
        let session_engineering_phase = Arc::new(AtomicU8::new(init_phase.to_u8()));
        let gate = build_workspace_policy_gate_session(
            &cfg.repos,
            cfg.allow_write,
            cfg.interactive_confirm,
            Arc::clone(&session_writes_approved),
            Arc::clone(&forge_writes_approved),
            Arc::clone(&session_net_approved),
            Some(Arc::clone(&session_edit_posture)),
            Some(Arc::clone(&session_engineering_phase)),
            hierarchy.as_ref(),
            None,
            None,
        );
        let step_arena = StepArena::new(cfg.step_arena_bytes.max(64 * 1024), true)
            .map_err(|e| format!("step arena init failed: {e}"))?;
        let spill_store = SessionSpillStore::new(cfg.spill_quota_bytes.max(64 * 1024))
            .map_err(|e| format!("spill store init failed: {e}"))?;
        let state = CoreState::new(WorkItemId(cfg.work_item_id), 8);
        let search_controller = cfg
            .neurosymbolic_arm
            .contains(NeurosymbolicArm::BRANCH_SEARCH)
            .then(|| NeurosymbolicSearchController::new(EventId(1), dialect.custody, 3));

        Ok(Self {
            cfg,
            dialect,
            convergence,
            hierarchy,
            tools,
            z1_prefix,
            proj_cfg,
            state,
            gate,
            step_arena,
            spill_store,
            active_epoch: 0,
            branch_rewind_epoch: 0,
            human_turn_count: 0,
            next_request_id: 0,
            next_tool_num: 1,
            last_pressure: 0,
            prior_cached_read: 0,
            prior_reasoning_present: false,
            verified_read_paths: BTreeSet::new(),
            blackboard: EpistemicBlackboard::new(),
            world_model: None,
            search_controller,
            ledger_store: None,
            park_ttl_ms: None,
            shell_state: PersistentShellState::default(),
            execution_receipts: Vec::new(),
            session_writes_approved,
            forge_writes_approved,
            session_net_approved,
            session_edit_posture,
            session_engineering_phase,
        })
    }

    /// Opens or cold-recovers a [`PersistentSession`] from an attached [`LedgerStorePort`] WAL (`O(N_wal)`).
    pub fn open_with_store(
        cfg: SessionConfig,
        router: &ModelRouter<'_>,
        extra_tools: Option<&dyn ExtraToolHandler>,
        store: Box<dyn LedgerStorePort>,
    ) -> Result<Self, String> {
        let mut session = Self::open(cfg, router, extra_tools)?;
        let wi = WorkItemId(session.cfg.work_item_id);
        let bundle = store
            .load_recovery_bundle(wi)
            .map_err(|e| format!("failed to load WAL recovery bundle: {e:?}"))?;
        if !bundle.events.is_empty() || bundle.parked_checkpoint.is_some() {
            let mut recovered =
                recover_from_persisted(wi, &bundle.events, bundle.parked_checkpoint, 8)
                    .map_err(|e| format!("kernel recovery from WAL failed: {e:?}"))?;
            let max_req = (bundle.events.len() as u128).max(u128::from(recovered.current_turn_seq));
            if let Some(checked_out) = bundle.checked_out_head {
                match checked_out {
                    Some(target_head) => {
                        recovered
                            .checkout_branch_head(target_head)
                            .map_err(|e| format!("WAL head_checkout recovery failed: {e:?}"))?;
                    }
                    None => {
                        recovered
                            .checkout_root_head()
                            .map_err(|e| format!("WAL root checkout recovery failed: {e:?}"))?;
                    }
                }
            }
            session.active_epoch = recovered.lease.epoch;
            session.human_turn_count =
                (bundle.events.len() as u64).max(u64::from(recovered.current_turn_seq));
            session.next_request_id = max_req;
            session.state = recovered;
            session.recompute_projected_pressure();
        }
        session.ledger_store = Some(store);
        Ok(session)
    }

    /// Attaches a durable [`LedgerStorePort`] WAL to an open session (`O(1)`).
    pub fn attach_ledger_store(&mut self, store: Box<dyn LedgerStorePort>) {
        self.ledger_store = Some(store);
    }

    /// Attaches a persistent [`WorldModelPort`] (such as `WakeSleepWorldModel`) across turns (`O(1)`).
    pub fn attach_world_model(
        &mut self,
        world_model: Box<dyn WorldModelPort<Err = WorldModelError> + Send>,
    ) {
        self.world_model = Some(world_model);
    }

    /// Configures an optional absolute expiry deadline (`expires_at_ms`) for the next `Confirm` park (`O(1)`).
    pub fn set_park_expires_at_ms(&mut self, expires_at_ms: Option<u64>) {
        self.park_ttl_ms = expires_at_ms;
    }

    /// Registers an extra [`PolicyEvaluator`](hexcore_ports::containment::PolicyEvaluator) on the session [`PolicyGate`] (`O(1)`).
    pub fn register_policy_evaluator(
        &mut self,
        evaluator: Box<dyn hexcore_ports::containment::PolicyEvaluator>,
    ) {
        self.gate.register(evaluator);
    }

    /// Returns a read-only reference to the cross-turn [`EpistemicBlackboard`] (`O(1)`).
    #[must_use]
    pub const fn blackboard(&self) -> &EpistemicBlackboard {
        &self.blackboard
    }

    /// Returns a mutable reference to the cross-turn [`EpistemicBlackboard`] (`O(1)`).
    pub fn blackboard_mut(&mut self) -> &mut EpistemicBlackboard {
        &mut self.blackboard
    }

    /// Returns the optional [`WorldModelPort`] hosted on this session (`O(1)`).
    #[must_use]
    pub fn world_model(&self) -> Option<&(dyn WorldModelPort<Err = WorldModelError> + Send)> {
        self.world_model.as_deref()
    }

    /// Returns a mutable reference to the hosted [`WorldModelPort`] (`O(1)`).
    pub fn world_model_mut(
        &mut self,
    ) -> Option<&mut (dyn WorldModelPort<Err = WorldModelError> + Send)> {
        match self.world_model.as_deref_mut() {
            Some(wm) => Some(wm),
            None => None,
        }
    }

    /// Returns the optional [`NeurosymbolicSearchController`] (`O(1)`).
    #[must_use]
    pub const fn search_controller(&self) -> Option<&NeurosymbolicSearchController> {
        self.search_controller.as_ref()
    }

    /// Returns a read-only view of the underlying Sans-I/O [`CoreState`] (`O(1)`).
    #[must_use]
    pub const fn core_state(&self) -> &CoreState {
        &self.state
    }

    /// Returns registered Zone 1 tool names (`O(T_tools)`).
    #[must_use]
    pub fn tool_names(&self) -> Vec<String> {
        self.tools.iter().map(|t| t.name.clone()).collect()
    }

    /// Returns cryptographic [`ExecutionReceipt`]s captured during `shell_exec`/`cargo_verify` (`O(1)`).
    #[must_use]
    pub fn execution_receipts(&self) -> &[ExecutionReceipt] {
        &self.execution_receipts
    }

    /// Reads this session's isolated [`hexcore_ports::containment::EditPosture`] (`O(1)`).
    #[must_use]
    pub fn edit_posture(&self) -> hexcore_ports::containment::EditPosture {
        hexcore_ports::containment::EditPosture::from_u8(
            self.session_edit_posture.load(Ordering::Acquire),
        )
    }

    /// Updates this session's isolated [`hexcore_ports::containment::EditPosture`] (`O(1)`).
    pub fn set_edit_posture(&mut self, posture: hexcore_ports::containment::EditPosture) {
        self.session_edit_posture
            .store(posture.to_u8(), Ordering::Release);
        self.cfg.edit_posture = Some(posture);
        self.cfg.posture_label = posture.tui_label().to_owned();
    }

    /// Reads this session's isolated [`EngineeringPhase`] (`O(1)`).
    #[must_use]
    pub fn engineering_phase(&self) -> EngineeringPhase {
        EngineeringPhase::from_u8(self.session_engineering_phase.load(Ordering::Acquire))
    }

    /// Updates this session's isolated [`EngineeringPhase`] (`O(1)`).
    pub fn set_engineering_phase(&mut self, phase: EngineeringPhase) {
        self.session_engineering_phase
            .store(phase.to_u8(), Ordering::Release);
        self.cfg.engineering_phase = Some(phase);
    }

    /// Updates the session's active model label, tier-accurate pricing, and resolved [`ModelDialect`]
    /// (`proj_cfg.fold_sealed_reasoning` + signature domain) after `/model` switch (`O(1)`).
    pub fn apply_switched_model(&mut self, model_id: &str) {
        self.cfg.model_label = model_id.to_owned();
        self.cfg.usable_input_tokens = crate::catalog::default_usable_input_tokens(model_id);
        self.cfg.pricing =
            crate::catalog::default_pricing_for_model_and_tier(model_id, self.cfg.service_tier);
        let new_dialect = crate::catalog::resolve_model_dialect(&self.cfg.provider_label, model_id);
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

    /// Updates the session's configured [`hexcore_ports::provider::ReasoningEffort`] (`O(1)`).
    pub fn set_reasoning_effort(&mut self, effort: hexcore_ports::provider::ReasoningEffort) {
        self.cfg.reasoning_effort = effort;
    }

    /// Recomputes `last_pressure` from the actual projected Zone-2 context bytes (`O(D)`).
    fn recompute_projected_pressure(&mut self) {
        if self.state.ledger.is_empty() {
            self.last_pressure = 0;
            return;
        }
        let _ = self.step_arena.reset();
        if let Ok(ctx) = project_context_in(
            &self.state.ledger,
            &self.z1_prefix,
            self.state.active_turn,
            self.state.turn_status,
            VolatileTail::default(),
            &self.proj_cfg,
            &self.step_arena,
        ) {
            let wire =
                hexcore_ports::compaction::to_wire_prompt(&ctx, self.cfg.max_output_tokens, 0);
            let z2_bytes = wire.zone2_event_surface.len() as u64;
            let z1_bytes = wire.zone1_immutable_prefix.len() as u64;
            self.last_pressure = (z1_bytes.saturating_add(z2_bytes)).div_ceil(3);
        }
        let _ = self.step_arena.reset();
    }

    /// Pins a verified fact or active workspace file into this session's [`EpistemicBlackboard`] (`O(F)`).
    pub fn pin_fact_or_file(&mut self, kind: &str, value: &str) {
        if kind == "file" {
            self.verified_read_paths.insert(value.to_owned());
        } else {
            let _ = self.blackboard.record_conjecture(
                String::from("operator_pinned"),
                hexcore_ports::blackboard::RelationKind::Supports,
                value.to_owned(),
            );
        }
    }

    /// Current Zone 2 token pressure percentage (`0..=100`) against `usable_input_tokens` (`O(1)`).
    #[must_use]
    pub fn zone2_pressure_pct(&self) -> u8 {
        let denom = self.cfg.usable_input_tokens.max(1);
        ((self.last_pressure.saturating_mul(100)) / denom).min(100) as u8
    }

    /// Executes a real Zone 2 ledger compaction rollover via `perform_sync_compaction_rollover`,
    /// appending `CompactionSummary` + `CompactionCommitted` into `SessionLedger`, flushing to
    /// `LedgerStorePort` WAL, and recalculating projected Zone 2 pressure (`O(E)`).
    pub fn compact_zone2_now(
        &mut self,
        _target_pct: u8,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
    ) -> Result<(u8, u8), String> {
        if matches!(
            self.state.turn_status,
            TurnStatus::Active | TurnStatus::Parked
        ) {
            return Err(String::from(
                "cannot `/compact` while a turn is active or parked",
            ));
        }
        let before_pct = self.zone2_pressure_pct();
        if self.state.ledger.active_branch().is_empty() {
            return Ok((0, 0));
        }
        let mut comp_tokens = TokenBreakdown::default();
        let mut comp_cost = 0u64;
        let _summary_id = perform_sync_compaction_rollover(
            &mut self.state,
            router,
            &mut self.step_arena,
            &self.proj_cfg,
            &self.z1_prefix,
            self.last_pressure,
            &self.verified_read_paths,
            &self.cfg,
            Some(&self.blackboard),
            None,
            &mut comp_tokens,
            &mut comp_cost,
            spent_nusd,
        )?;
        self.active_epoch = self.state.lease.epoch;
        flush_ledger_events(self.ledger_store.as_mut(), &self.state)?;
        self.recompute_projected_pressure();
        let after_pct = self.zone2_pressure_pct();
        Ok((before_pct, after_pct))
    }

    /// Attaches a durable [`LedgerStorePort`] WAL and flushes all existing ledger records (`O(N)`).
    pub fn attach_and_flush_ledger_store(
        &mut self,
        mut store: Box<dyn LedgerStorePort>,
    ) -> Result<(), String> {
        if !self.state.ledger.is_empty() {
            store
                .append_events(self.state.work_item_id, self.state.ledger.records())
                .map_err(|e| format!("failed to seed child WAL ledger: {e:?}"))?;
        }
        self.ledger_store = Some(store);
        Ok(())
    }

    /// Forks this session's ledger at `from_event` (or `active_head`) using kernel-native
    /// [`CoreState::fork_child_state`] (`SessionLedger::fork_from_parent` + `ForkSeedBoundary`) (`O(D)`).
    pub fn fork_session(
        &self,
        new_work_item_id: u128,
        new_label: impl Into<String>,
        from_event: Option<EventId>,
        router: &ModelRouter<'_>,
    ) -> Result<Self, String> {
        let mut forked_cfg = self.cfg.clone();
        let label = new_label.into();
        forked_cfg.work_item_id = new_work_item_id;
        forked_cfg.run_id = format!("{}-{label}", self.cfg.run_id);
        forked_cfg.work_item_label = label;
        let mut child = Self::open(forked_cfg, router, None)?;
        let target_seed = match from_event {
            Some(explicit) => Some(explicit),
            None => self.state.ledger.active_head,
        };
        if let Some(seed_id) = target_seed {
            let forked_state = self
                .state
                .fork_child_state(WorkItemId(new_work_item_id), seed_id, 8)
                .map_err(|e| format!("kernel fork_from_parent failed: {e:?}"))?;
            child.active_epoch = forked_state.lease.epoch;
            child.human_turn_count = self
                .human_turn_count
                .max(u64::from(forked_state.current_turn_seq));
            child.next_request_id = self.next_request_id.max(forked_state.ledger.len() as u128);
            child.state = forked_state;
            child.recompute_projected_pressure();
        }
        child.verified_read_paths = self.verified_read_paths.clone();
        Ok(child)
    }

    /// Rewinds the most recent sealed turn via kernel [`CoreState::checkout_branch_head`]
    /// and persists an append-only `head_checkout` frame to `LedgerStorePort` WAL (`O(D)`).
    pub fn undo_last_turn(&mut self) -> Result<String, String> {
        if matches!(
            self.state.turn_status,
            TurnStatus::Active | TurnStatus::Parked
        ) {
            return Err(String::from(
                "cannot `/undo` while a turn is active or parked",
            ));
        }
        let branch: Vec<_> = self
            .state
            .ledger
            .active_branch()
            .into_iter()
            .cloned()
            .collect();
        let Some(last_tid) = branch.iter().rev().find_map(|r| r.turn_id) else {
            return Ok(String::from("Nothing to undo (ledger empty)"));
        };
        let first_of_last_turn = branch
            .iter()
            .find(|r| r.turn_id == Some(last_tid))
            .expect("last_tid originated from branch");
        let target_head = first_of_last_turn.parent_id;
        let wi = self.state.work_item_id;
        match target_head {
            Some(prev_id) => {
                self.state
                    .checkout_branch_head(prev_id)
                    .map_err(|e| format!("kernel checkout_branch_head failed: {e:?}"))?;
            }
            None => {
                self.state
                    .checkout_root_head()
                    .map_err(|e| format!("kernel checkout_root_head failed: {e:?}"))?;
            }
        }
        self.active_epoch = self.state.lease.epoch;
        self.branch_rewind_epoch = self.branch_rewind_epoch.saturating_add(1);
        if let Some(ref mut store) = self.ledger_store {
            store
                .record_head_checkout(wi, target_head)
                .map_err(|e| format!("WAL record_head_checkout failed: {e:?}"))?;
        }
        self.recompute_projected_pressure();
        Ok(format!("Rewound turn #{} (WAL head updated)", last_tid.0))
    }

    /// Aborts an active or `Parked` turn, clearing `parked_checkpoint` in both kernel state
    /// and the attached [`LedgerStorePort`] WAL (`O(1)`).
    pub fn abort_active_or_parked_turn(&mut self) {
        if self.state.phase != StepPhase::Phase1DeduplicateFence
            || self.state.turn_status == TurnStatus::Parked
        {
            let _ = kernel_step(&mut self.state, CoreInput::UserAbort);
            if let Some(ref mut store) = self.ledger_store {
                let _ = store.save_parked_checkpoint(self.state.work_item_id, None);
                let _ = store.append_events(self.state.work_item_id, self.state.ledger.records());
            }
        }
    }

    /// Executes one human turn (up to `cfg.max_turns` inner tool steps) against the
    /// persistent append-only [`CoreState`] and `SessionLedger`.
    #[allow(clippy::too_many_arguments)]
    pub fn run_user_turn<S: OsSandboxPort>(
        &mut self,
        user_text: &str,
        router: &mut ModelRouter<'_>,
        spent_nusd: &AtomicU64,
        telemetry: &dyn TelemetryPort,
        mut extra_tools: Option<&mut dyn ExtraToolHandler>,
        mut on_delta: Option<DeltaCallback<'_>>,
        sandbox: &mut S,
    ) -> SessionOutcome {
        let _posture_scope = ScopedSessionPostureGuard::enter(
            Arc::clone(&self.session_edit_posture),
            Arc::clone(&self.session_engineering_phase),
        );
        let t_start = Instant::now();
        let dialect = self.dialect;
        let convergence = self.convergence;
        let custody_str = dialect.custody.as_str();
        let fidelity_str = dialect.fidelity.as_str();
        let conv_str = convergence.as_str();

        if self.state.turn_status == TurnStatus::Parked {
            return failed_outcome(
                custody_str,
                fidelity_str,
                conv_str,
                String::from(
                    "turn_parked: resolve parked turn via resume_parked_turn before submitting a new turn",
                ),
                t_start.elapsed().as_millis(),
            );
        }
        if self.state.phase != StepPhase::Phase1DeduplicateFence {
            let _ = kernel_step(&mut self.state, CoreInput::UserAbort);
        }

        self.human_turn_count = self.human_turn_count.saturating_add(1);
        self.next_request_id = self.next_request_id.saturating_add(1);
        let cur_request_id = self.next_request_id;
        let bb_enabled = self
            .cfg
            .neurosymbolic_arm
            .contains(NeurosymbolicArm::RELATIONAL_BLACKBOARD);
        let transducer_enabled = self
            .cfg
            .neurosymbolic_arm
            .contains(NeurosymbolicArm::GROUNDED_TRANSDUCER);

        let base_user_text = if self.human_turn_count == 1 {
            match self
                .hierarchy
                .as_ref()
                .and_then(|h| h.handoff_markdown.as_deref())
                .filter(|s| !s.trim().is_empty())
            {
                Some(handoff) => {
                    format!("[Prior Session Handoff]\n{}\n\n{user_text}", handoff.trim())
                }
                None => user_text.to_owned(),
            }
        } else {
            user_text.to_owned()
        };

        let mut transducer_tokens = TokenBreakdown::default();
        let mut transducer_cost = 0u64;
        let mut plan_extra_files: Vec<String> = Vec::new();
        let mut plan_extra_symbols: Vec<String> = Vec::new();
        let mut skip_pregrounding = false;
        if transducer_enabled
            && let Some(decider) = router.decider_mut()
            && let Ok((plan, usage)) = transduce_query_plan(
                decider,
                &base_user_text,
                &self.cfg.seed_paths,
                dialect,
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
            plan_extra_files = plan.target_files;
            plan_extra_symbols = plan.target_symbols;
            if plan.intent == TransducerIntent::Chat
                && self.cfg.seed_paths.is_empty()
                && plan_extra_files.is_empty()
            {
                skip_pregrounding = true;
            }
        }

        let initial_user_text = if transducer_enabled
            && !skip_pregrounding
            && !self.cfg.repos.is_empty()
            && (!self.cfg.seed_paths.is_empty() || !plan_extra_files.is_empty())
        {
            run_grounded_transducer_pregrounding(
                &base_user_text,
                &self.cfg,
                &plan_extra_files,
                &plan_extra_symbols,
                &mut self.gate,
                &mut self.verified_read_paths,
                &mut self.blackboard,
            )
        } else {
            base_user_text
        };
        let grounded_prompt_snapshot = initial_user_text.clone();

        if let Err(err) = kernel_step(
            &mut self.state,
            CoreInput::Submit {
                request_id: RequestId(self.next_request_id),
                turn_id: TurnId(self.human_turn_count),
                text: initial_user_text,
            },
        ) {
            return failed_outcome(
                custody_str,
                fidelity_str,
                conv_str,
                err,
                t_start.elapsed().as_millis(),
            );
        }

        let cfg = &self.cfg;
        let hierarchy = &mut self.hierarchy;
        let tools = &self.tools;
        let z1_prefix = &self.z1_prefix;
        let proj_cfg = &self.proj_cfg;
        let state = &mut self.state;
        let gate = &mut self.gate;
        let step_arena = &mut self.step_arena;
        let spill_store = &mut self.spill_store;
        let active_epoch = &mut self.active_epoch;
        let last_pressure = &mut self.last_pressure;
        let prior_cached_read = &mut self.prior_cached_read;
        let prior_reasoning_present = &mut self.prior_reasoning_present;
        let verified_read_paths = &mut self.verified_read_paths;
        let next_tool_num = &mut self.next_tool_num;
        let blackboard = &mut self.blackboard;
        let ledger_store = &mut self.ledger_store;
        let shell_state = &mut self.shell_state;
        let execution_receipts = &mut self.execution_receipts;
        let session_writes_approved = &self.session_writes_approved;
        let session_net_approved = &self.session_net_approved;
        let park_ttl_ms = self.park_ttl_ms;
        let mut parked_for_confirm = false;

        let mut turns = 0u64;
        let mut total_tool_calls = 0u64;
        let mut session_tokens = transducer_tokens;
        let mut task_cost = transducer_cost;
        let mut final_visible = String::new();
        let mut last_stop_reason = StopReason::EndTurn;
        let mut last_err: Option<String> = None;
        let mut seen_tool_sigs: BTreeSet<(String, String)> = BTreeSet::new();
        let mut seen_reads: BTreeSet<String> = BTreeSet::new();
        let mut trajectory = Vec::new();
        let mut sess_model_ineff = Vec::new();
        let mut sess_harness_ineff = Vec::new();
        let mut verified_citations = 0u32;
        let mut ungrounded_citations = 0u32;
        let mut invalid_citations = 0u32;
        let mut verified_symbols = 0u32;
        let mut ungrounded_symbols = 0u32;
        let mut pinned_work_item_json: Option<String> = None;
        let mut shadow_delta_bytes: usize = 0;

        let desired_turn_reserve = cfg.pricing.cost_nusd(32_768, 0, 4_096).max(1);
        let min_turn_reserve = cfg.pricing.cost_nusd(4_096, 0, 512).max(1);
        let max_turns = cfg.max_turns.max(1);

        let mut transducer_completed = false;
        if transducer_enabled
            && !verified_read_paths.is_empty()
            && let Some(decider) = router.decider_mut()
        {
            let default_alias = cfg
                .repos
                .keys()
                .next()
                .map(String::as_str)
                .unwrap_or("repo");
            let repair_attempts = max_turns.min(3);
            let mut cex_note: Option<String> = None;
            for attempt in 0..repair_attempts {
                let attempt_id = cur_request_id
                    .saturating_mul(100)
                    .saturating_add(attempt as u128 + 10) as u64;
                match synthesize_grounded_report(
                    decider,
                    &grounded_prompt_snapshot,
                    cex_note.as_deref(),
                    dialect,
                    cfg.max_output_tokens,
                    attempt_id,
                ) {
                    Ok((report, usage, _raw)) => {
                        turns += 1;
                        session_tokens.accum_assign(&usage);
                        let p3_cost = cfg.pricing.cost_nusd(
                            usage.billed_input,
                            usage.cached_read,
                            usage.billed_output,
                        );
                        task_cost = task_cost.saturating_add(p3_cost);
                        reconcile_budget_nusd(spent_nusd, cfg.limit_nusd, 0, p3_cost);

                        let violations = verify_grounded_report(
                            &report,
                            verified_read_paths,
                            blackboard.observed_identifiers(),
                            default_alias,
                        );
                        let rendered = render_grounded_report_markdown(&report, default_alias);
                        let (vc, uc, ic) =
                            verify_grounded_citations(&rendered, &cfg.repos, verified_read_paths);
                        verified_citations = vc;
                        ungrounded_citations = uc;
                        invalid_citations = ic;
                        let sym_audit = blackboard.audit_report_symbols(&rendered);
                        verified_symbols = sym_audit.verified_symbols.len() as u32;
                        ungrounded_symbols = sym_audit.ungrounded_symbols.len() as u32;
                        final_visible = rendered.clone();
                        last_stop_reason = StopReason::EndTurn;

                        let _ = telemetry.record_turn(&TurnObservation {
                            correlation_id: cfg.correlation_id.clone(),
                            run_id: cfg.run_id.clone(),
                            work_item_id: cfg.work_item_label.clone(),
                            provider: cfg.provider_label.clone(),
                            model: cfg.model_label.clone(),
                            service_tier: cfg.service_tier_label.clone(),
                            turn_index: attempt as u32,
                            step_phase: String::from("GroundedTransducerPass3"),
                            prefix_digest: z1_prefix.prefix_hash,
                            prefix_digest_changed: false,
                            tokens: usage,
                            ttft_ns: 0,
                            stream_ns: 0,
                            sse_frames: 1,
                            capacity_retries: 0,
                            visible_output_chars: rendered.len(),
                            reasoning_chars: 0,
                            reasoning_preserved_in_payload: false,
                            tool_calls_emitted: 0,
                            stop_reason: String::from("EndTurn"),
                            model_inefficiencies: Vec::new(),
                            harness_inefficiencies: Vec::new(),
                        });
                        trajectory.push(TurnTrace {
                            turn_index: attempt as u32,
                            tokens: usage,
                            ttft_ns: 0,
                            stream_ns: 0,
                            sse_frames: 1,
                            capacity_retries: 0,
                            cache_hit_bytes: 0,
                            model_fingerprint: decider.model_fingerprint().to_owned(),
                            reasoning_content: String::new(),
                            visible_output: rendered,
                            tool_calls: Vec::new(),
                            tool_executions: Vec::new(),
                            model_inefficiencies: Vec::new(),
                            harness_inefficiencies: Vec::new(),
                        });

                        if violations.is_empty() {
                            transducer_completed = true;
                            break;
                        }
                        let joined = violations.join("; ");
                        let witness = hexcore_ports::blackboard::CounterexampleWitness::bounded(
                            OracleKind::SymbolicConstraint,
                            String::from("GROUNDED_REPORT_VIOLATION"),
                            None,
                            None,
                            &joined,
                            None,
                            true,
                        );
                        let _ = blackboard.record_counterexample(
                            String::from("grounded_transducer_verifier"),
                            witness,
                        );
                        cex_note = Some(joined);
                    }
                    Err(_) => {
                        // Gracefully fall back to the zero-tool deliberative stream loop when
                        // the endpoint rejects strict JSON Schema or times out.
                        break;
                    }
                }
            }
            if !transducer_completed && !final_visible.is_empty() {
                // Keep the best Pass 3 attempt if all repair retries exhausted without error.
                transducer_completed = true;
            }
        }

        for turn_idx in 0..if transducer_completed { 0 } else { max_turns } {
            let Some(reserved_nusd) = try_reserve_budget_nusd(
                spent_nusd,
                cfg.limit_nusd,
                desired_turn_reserve,
                min_turn_reserve,
            ) else {
                last_err = Some(String::from("budget_ceiling_reached"));
                break;
            };
            turns += 1;
            let was_active = state.has_active_lease();
            let epoch = *active_epoch;
            if let Err(err) = drive_pre_inference_phases(
                state,
                router,
                step_arena,
                proj_cfg,
                z1_prefix,
                epoch,
                cfg.usable_input_tokens,
                last_pressure,
                &mut shadow_delta_bytes,
                (turn_idx + 1) as u64,
                verified_read_paths,
                cfg,
                bb_enabled.then_some(&*blackboard),
                pinned_work_item_json.as_deref(),
                &mut session_tokens,
                &mut task_cost,
                spent_nusd,
            ) {
                reconcile_budget_nusd(spent_nusd, cfg.limit_nusd, reserved_nusd, 0);
                last_err = Some(err);
                break;
            }
            if !was_active && state.has_active_lease() {
                *active_epoch += 1;
            }

            let mut tail = VolatileTail {
                active_checklist: hierarchy
                    .as_ref()
                    .and_then(ContextHierarchy::render_active_checklist),
                ..VolatileTail::default()
            };
            let is_terminal_turn = turn_idx + 1 == max_turns && turn_idx > 0;
            let use_vendor_tool_choice_none = is_terminal_turn
                && match convergence {
                    ConvergencePolicy::ToolChoiceNone => true,
                    ConvergencePolicy::TwoStageEscalation => {
                        dialect.honors_tool_choice_none && !dialect.tool_choice_mutates_prefix
                    }
                    ConvergencePolicy::ToolResultNotice | ConvergencePolicy::ProseUserNotice => {
                        false
                    }
                };
            let detach_tools_for_synthesis = is_terminal_turn
                && convergence == ConvergencePolicy::TwoStageEscalation
                && !use_vendor_tool_choice_none
                && dialect.supports_toolless_synthesis_turn;
            let escalate_terminal_user = is_terminal_turn
                && (convergence == ConvergencePolicy::ProseUserNotice
                    || (convergence == ConvergencePolicy::TwoStageEscalation
                        && !use_vendor_tool_choice_none));
            let notice_text = build_final_turn_notice(verified_read_paths);
            if escalate_terminal_user {
                tail.steering_feedback
                    .push(format!("[System Notice: {notice_text}]"));
            }

            let turn_tools = if detach_tools_for_synthesis {
                Vec::new()
            } else {
                tools.clone()
            };
            let tool_choice = if use_vendor_tool_choice_none {
                ToolChoiceMode::None
            } else {
                ToolChoiceMode::Auto
            };
            let tool_grammar = if use_vendor_tool_choice_none {
                ToolGrammarMode::None
            } else {
                ToolGrammarMode::Auto
            };

            let prompt = {
                let ctx = match project_context_in(
                    &state.ledger,
                    z1_prefix,
                    state.active_turn,
                    state.turn_status,
                    tail,
                    proj_cfg,
                    &*step_arena,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        reconcile_budget_nusd(spent_nusd, cfg.limit_nusd, reserved_nusd, 0);
                        last_err = Some(format!("project_context_in failed: {e:?}"));
                        break;
                    }
                };

                let mut wp = to_structured_wire_prompt(
                    &ctx,
                    turn_tools,
                    tool_choice,
                    dialect,
                    Some(cfg.run_id.clone()),
                    cfg.max_output_tokens,
                    (turn_idx + 1) as u64,
                );
                wp.cache_breakpoint_id = wp
                    .cache_breakpoint_id
                    .saturating_add(self.branch_rewind_epoch);
                wp
            };
            if let Err(err) = step_arena.reset() {
                reconcile_budget_nusd(spent_nusd, cfg.limit_nusd, reserved_nusd, 0);
                last_err = Some(format!("step_arena reset failed: {err}"));
                break;
            }

            let reasoning_preserved = !*prior_reasoning_present
                || prompt.structured.as_ref().is_some_and(|v| {
                    v.messages.iter().any(|m| {
                        matches!(
                            m,
                            ProjectedMessage::Assistant {
                                reasoning_content: Some(rc),
                                ..
                            } if !rc.is_empty()
                        )
                    })
                });

            let mut model_fingerprint = router.deliberative().model_fingerprint().to_owned();
            let stream =
                match router
                    .deliberative_mut()
                    .stream_turn_dyn(&prompt, tool_grammar, cfg.sampling)
                {
                    Ok(s) => s,
                    Err(e) => {
                        reconcile_budget_nusd(spent_nusd, cfg.limit_nusd, reserved_nusd, 0);
                        last_err = Some(format!("stream_start: {e:?}"));
                        break;
                    }
                };

            let mut visible = String::new();
            let mut reasoning = String::new();
            let mut tool_acc: BTreeMap<u16, ToolCallRecord> = BTreeMap::new();
            let mut turn_tokens = TokenBreakdown::default();
            let mut stop_reason = StopReason::EndTurn;
            let mut stop_reason_str = String::from("EndTurn");
            let mut ttft_ns = 0u64;
            let mut stream_ns = 0u64;
            let mut sse_frames = 0u32;
            let mut capacity_retries = 0u32;
            let mut cache_hit_bytes = 0usize;
            let mut saw_usage_telemetry = false;

            for item_delta in stream {
                match item_delta {
                    Ok(delta) => {
                        match &delta {
                            ModelStreamDelta::ReasoningDelta(r) => reasoning.push_str(r),
                            ModelStreamDelta::VisibleTextDelta(v) => visible.push_str(v),
                            ModelStreamDelta::ToolCallFragment {
                                index,
                                call_id,
                                tool_name,
                                json_args_fragment,
                            } => {
                                let entry =
                                    tool_acc.entry(*index).or_insert_with(|| ToolCallRecord {
                                        id: String::new(),
                                        name: String::new(),
                                        arguments_json: String::new(),
                                    });
                                if !call_id.is_empty() {
                                    entry.id = call_id.clone();
                                }
                                if !tool_name.is_empty() && entry.name != *tool_name {
                                    entry.name.push_str(tool_name);
                                }
                                entry.arguments_json.push_str(json_args_fragment);
                            }
                            ModelStreamDelta::UsageTelemetry {
                                input_tokens,
                                cached_input_tokens,
                                output_tokens,
                                reasoning_tokens,
                                pressure_tokens,
                            } => {
                                saw_usage_telemetry = true;
                                turn_tokens = TokenBreakdown::from_provider_usage(
                                    *input_tokens,
                                    *cached_input_tokens,
                                    *output_tokens,
                                    *reasoning_tokens,
                                );
                                *last_pressure = *pressure_tokens;
                                shadow_delta_bytes = 0;
                            }
                            ModelStreamDelta::StreamTiming {
                                ttft_ns: t,
                                stream_ns: s,
                                sse_frames: f,
                                capacity_retries: r,
                            } => {
                                ttft_ns = *t;
                                stream_ns = *s;
                                sse_frames = *f;
                                capacity_retries = *r;
                            }
                            ModelStreamDelta::MoeEscalate(_) => {}
                            ModelStreamDelta::TurnSealed(receipt) => {
                                turn_tokens = receipt.usage;
                                ttft_ns = receipt.timing.ttft_ns;
                                stream_ns = receipt.timing.stream_ns;
                                sse_frames = receipt.timing.sse_frames;
                                capacity_retries = receipt.timing.capacity_retries;
                                cache_hit_bytes = receipt.cache_hit_bytes;
                                model_fingerprint = receipt.model_fingerprint.to_string();
                                stop_reason = receipt.output.clone();
                                stop_reason_str = format_stop_reason(&receipt.output);
                                if !saw_usage_telemetry {
                                    *last_pressure = receipt
                                        .usage
                                        .billed_input
                                        .saturating_add(receipt.usage.billed_output);
                                    shadow_delta_bytes = 0;
                                }
                            }
                            ModelStreamDelta::Terminal(reason) => {
                                stop_reason = reason.clone();
                                stop_reason_str = format_stop_reason(reason);
                            }
                        }
                        if let Some(cb) = on_delta.as_deref_mut()
                            && let Err(cb_err) = cb(&delta)
                        {
                            last_err = Some(cb_err);
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = Some(format!("stream_delta: {e:?}"));
                        break;
                    }
                }
            }

            let mut calls: Vec<ToolCallRecord> = tool_acc
                .into_values()
                .enumerate()
                .map(|(i, mut c)| {
                    if c.id.is_empty() {
                        c.id = format!("call_{}_{}_{}", cfg.work_item_label, turn_idx, i);
                    }
                    c
                })
                .collect();

            let mut spurious_detached_tool_call = false;
            if detach_tools_for_synthesis && !calls.is_empty() {
                spurious_detached_tool_call = true;
                if !visible.trim().is_empty() {
                    calls.clear();
                }
            }

            session_tokens.accum_assign(&turn_tokens);
            let turn_cost = cfg.pricing.cost_nusd(
                turn_tokens.billed_input,
                turn_tokens.cached_read,
                turn_tokens.billed_output,
            );
            task_cost = task_cost.saturating_add(turn_cost);
            reconcile_budget_nusd(spent_nusd, cfg.limit_nusd, reserved_nusd, turn_cost);

            if last_err.is_some() {
                break;
            }

            let attempt_id = AttemptId((turn_idx + 1) as u32);
            if (!visible.is_empty() || !reasoning.is_empty())
                && let Err(err) = kernel_step(
                    state,
                    CoreInput::ModelDelta {
                        attempt_id,
                        reasoning_delta: (!reasoning.is_empty()).then_some(reasoning.clone()),
                        visible_delta: (!visible.is_empty()).then_some(visible.clone()),
                    },
                )
            {
                last_err = Some(err);
                break;
            }

            let proposed: Vec<(ToolCallId, String, String)> = calls
                .iter()
                .map(|c| {
                    let id = ToolCallId(*next_tool_num);
                    *next_tool_num += 1;
                    (id, c.name.clone(), c.arguments_json.clone())
                })
                .collect();
            if let Err(err) = kernel_step(
                state,
                CoreInput::ModelStreamFinished {
                    attempt_id,
                    proposed_tools: proposed.clone(),
                },
            ) {
                last_err = Some(err);
                break;
            }

            if calls.is_empty() {
                let (vc, uc, ic) =
                    verify_grounded_citations(&visible, &cfg.repos, verified_read_paths);
                verified_citations = vc;
                ungrounded_citations = uc;
                invalid_citations = ic;
                let sym_audit = blackboard.audit_report_symbols(&visible);
                verified_symbols = sym_audit.verified_symbols.len() as u32;
                ungrounded_symbols = sym_audit.ungrounded_symbols.len() as u32;
                final_visible = visible.clone();
                last_stop_reason = stop_reason.clone();

                let integrity_fault =
                    detect_output_integrity_fault(&visible, &stop_reason, transducer_enabled);
                let transducer_repair_limit = max_turns.min(3);
                let needs_transducer_repair = transducer_enabled
                    && (turn_idx + 1 < transducer_repair_limit)
                    && (!sym_audit.ungrounded_symbols.is_empty()
                        || ic > 0
                        || integrity_fault.is_some());

                let steer_payload = if needs_transducer_repair {
                    let bad_syms: Vec<&str> = sym_audit
                        .ungrounded_symbols
                        .iter()
                        .take(10)
                        .map(String::as_str)
                        .collect();
                    let mut cex_msg =
                        String::from("[COUNTEREXAMPLE] Your draft violated grounded evidence:");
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
                    let witness = hexcore_ports::blackboard::CounterexampleWitness::bounded(
                        OracleKind::SymbolicConstraint,
                        String::from("GROUNDING_VIOLATION"),
                        None,
                        None,
                        &cex_msg,
                        None,
                        true,
                    );
                    let _ = blackboard.record_counterexample(
                        String::from("grounded_transducer_verifier"),
                        witness,
                    );
                    Some((
                        RequestId(
                            self.next_request_id
                                .saturating_mul(1_000)
                                .saturating_add(turn_idx as u128 + 1),
                        ),
                        cex_msg,
                    ))
                } else {
                    None
                };

                let completion_verified = steer_payload.is_none();
                if let Err(err) = kernel_step(
                    state,
                    CoreInput::InboxChecked {
                        steer: steer_payload,
                        completion_verified,
                    },
                ) {
                    last_err = Some(err);
                    break;
                }

                let (model_ineff, mut harness_ineff) =
                    classify_turn_inefficiencies(&TurnClassificationInput {
                        turn_index: turn_idx as u32,
                        tokens: turn_tokens,
                        prior_cached_read: *prior_cached_read,
                        visible_output_chars: visible.len(),
                        tool_calls_emitted: u32::from(spurious_detached_tool_call),
                        repeated_tool_signature_count: 0,
                        redundant_read_count: 0,
                        citation_failure: ic > 0,
                        prefix_digest_changed: false,
                        prior_reasoning_present: *prior_reasoning_present,
                        reasoning_preserved_in_payload: reasoning_preserved,
                        tool_choice_none_requested: tool_choice == ToolChoiceMode::None
                            || spurious_detached_tool_call,
                        ..TurnClassificationInput::default()
                    });
                let receipt = telemetry.record_turn(&TurnObservation {
                    correlation_id: cfg.correlation_id.clone(),
                    run_id: cfg.run_id.clone(),
                    work_item_id: cfg.work_item_label.clone(),
                    provider: cfg.provider_label.clone(),
                    model: cfg.model_label.clone(),
                    service_tier: cfg.service_tier_label.clone(),
                    turn_index: turn_idx as u32,
                    step_phase: format!("{:?}", state.phase),
                    prefix_digest: z1_prefix.prefix_hash,
                    prefix_digest_changed: false,
                    tokens: turn_tokens,
                    ttft_ns,
                    stream_ns,
                    sse_frames,
                    capacity_retries,
                    visible_output_chars: visible.len(),
                    reasoning_chars: reasoning.len(),
                    reasoning_preserved_in_payload: reasoning_preserved,
                    tool_calls_emitted: 0,
                    stop_reason: stop_reason_str,
                    model_inefficiencies: model_ineff.clone(),
                    harness_inefficiencies: harness_ineff.clone(),
                });
                if receipt.dropped_backpressure {
                    harness_ineff.push(HarnessInefficiencyClass::ChannelBackpressure);
                }
                if !receipt.accepted && receipt.error.is_some() {
                    harness_ineff.push(HarnessInefficiencyClass::SpindleCustodyError);
                }
                push_unique(&mut sess_model_ineff, &model_ineff);
                push_unique(&mut sess_harness_ineff, &harness_ineff);
                trajectory.push(TurnTrace {
                    turn_index: turn_idx as u32,
                    tokens: turn_tokens,
                    ttft_ns,
                    stream_ns,
                    sse_frames,
                    capacity_retries,
                    cache_hit_bytes,
                    model_fingerprint,
                    reasoning_content: reasoning,
                    visible_output: visible,
                    tool_calls: Vec::new(),
                    tool_executions: Vec::new(),
                    model_inefficiencies: model_ineff,
                    harness_inefficiencies: harness_ineff,
                });
                if completion_verified {
                    break;
                }
                *prior_cached_read = turn_tokens.cached_read;
                *prior_reasoning_present = false;
                continue;
            }

            let this_turn_had_reasoning = !reasoning.is_empty();
            let mut repeated_sigs = 0u32;
            let mut redundant_reads = 0u32;
            let mut policy_denied_count = 0u32;
            let mut schema_failed = false;
            let mut turn_execs = Vec::with_capacity(calls.len());
            let inject_notice_in_last_tool =
                convergence == ConvergencePolicy::ToolResultNotice && turn_idx + 2 == max_turns;
            let inject_budget_in_last_tool =
                convergence == ConvergencePolicy::TwoStageEscalation && turn_idx + 1 < max_turns;

            for (c_idx, ((tc_id, _, _), call)) in proposed.iter().zip(calls.iter()).enumerate() {
                if !seen_tool_sigs.insert((call.name.clone(), call.arguments_json.clone())) {
                    repeated_sigs += 1;
                }
                if matches!(call.name.as_str(), "read_slice" | "read_file_slice")
                    && !seen_reads.insert(call.arguments_json.clone())
                {
                    redundant_reads += 1;
                }

                let tool_t0 = Instant::now();
                let decision = gate.evaluate(ResolvedArgs {
                    tool_name: call.name.clone(),
                    call_id: format!("call_{}", tc_id.0),
                    canonical_json: call.arguments_json.clone(),
                });

                let (result_json, tool_ok, policy_denied, err_code) = match decision {
                    GateDecision::Denied { rule_id, reason } => {
                        policy_denied_count += 1;
                        let combined_reason = format!("{rule_id}: {reason}");
                        match kernel_step(
                            state,
                            CoreInput::InterventionResolved {
                                tool_call_id: *tc_id,
                                verdict: KernelVerdict::Deny {
                                    reason: combined_reason.clone(),
                                },
                            },
                        ) {
                            Ok(out) if out.next_phase == StepPhase::Phase9VerifySealReclaim => {
                                if let Err(err) = kernel_step(
                                    state,
                                    CoreInput::InboxChecked {
                                        steer: None,
                                        completion_verified: false,
                                    },
                                ) {
                                    last_err = Some(err);
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                last_err = Some(err);
                                break;
                            }
                        }
                        let mut preview =
                            String::from("{\"ok\":false,\"error\":\"policy_denied\",\"reason\":");
                        push_json_escaped(&mut preview, &combined_reason);
                        preview.push('}');
                        (preview, false, true, Some(rule_id))
                    }
                    GateDecision::Guided { notes } => {
                        policy_denied_count += 1;
                        let feedback: String = notes
                            .iter()
                            .map(|n| format!("{}: {}", n.handler_id, n.message))
                            .collect::<Vec<_>>()
                            .join("; ");
                        match kernel_step(
                            state,
                            CoreInput::InterventionResolved {
                                tool_call_id: *tc_id,
                                verdict: KernelVerdict::Guide {
                                    feedback: feedback.clone(),
                                },
                            },
                        ) {
                            Ok(out) if out.next_phase == StepPhase::Phase9VerifySealReclaim => {
                                if let Err(err) = kernel_step(
                                    state,
                                    CoreInput::InboxChecked {
                                        steer: None,
                                        completion_verified: false,
                                    },
                                ) {
                                    last_err = Some(err);
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(err) => {
                                last_err = Some(err);
                                break;
                            }
                        }
                        let mut preview = String::from(
                            "{\"ok\":false,\"error\":\"intervention_guided\",\"feedback\":",
                        );
                        push_json_escaped(&mut preview, &feedback);
                        preview.push('}');
                        (
                            preview,
                            false,
                            true,
                            Some(String::from("intervention_guided")),
                        )
                    }
                    GateDecision::ConfirmPending {
                        rule_id,
                        prompt: confirm_prompt,
                        ..
                    } => {
                        policy_denied_count += 1;
                        let prompt_digest = compute_confirm_prompt_digest(
                            &rule_id,
                            &call.name,
                            &call.arguments_json,
                            &confirm_prompt,
                        );
                        state.next_park_expires_at_ms = park_ttl_ms;
                        if let Err(err) = kernel_step(
                            state,
                            CoreInput::InterventionResolved {
                                tool_call_id: *tc_id,
                                verdict: KernelVerdict::Confirm { prompt_digest },
                            },
                        ) {
                            last_err = Some(err);
                            break;
                        }
                        if let Err(err) = kernel_step(
                            state,
                            CoreInput::PreExecClaimPersisted {
                                tool_call_id: *tc_id,
                            },
                        ) {
                            last_err = Some(err);
                            break;
                        }
                        if let Some(store) = ledger_store.as_mut() {
                            if let Err(e) = flush_ledger_events(Some(store), state) {
                                last_err = Some(e);
                                break;
                            }
                            if let Err(e) = store.save_parked_checkpoint(
                                state.work_item_id,
                                state.parked_checkpoint.as_ref(),
                            ) {
                                last_err = Some(format!(
                                    "ledger store save_parked_checkpoint failed: {e:?}"
                                ));
                                break;
                            }
                        }
                        parked_for_confirm = true;
                        (
                            json_error(&format!("confirm_parked ({rule_id}): {confirm_prompt}")),
                            false,
                            true,
                            Some(rule_id),
                        )
                    }
                    GateDecision::Cleared { args, proof } => {
                        if let Err(err) = kernel_step(
                            state,
                            CoreInput::InterventionResolved {
                                tool_call_id: *tc_id,
                                verdict: KernelVerdict::Proceed,
                            },
                        ) {
                            last_err = Some(err);
                            break;
                        }
                        if let Err(err) = persist_pre_exec_claim(
                            ledger_store.as_mut(),
                            state,
                            c_idx as u16,
                            *tc_id,
                            &call.name,
                            &args.canonical_json,
                        ) {
                            last_err = Some(err);
                            break;
                        }
                        let claim_out = match kernel_step(
                            state,
                            CoreInput::PreExecClaimPersisted {
                                tool_call_id: *tc_id,
                            },
                        ) {
                            Ok(o) => o,
                            Err(err) => {
                                last_err = Some(err);
                                break;
                            }
                        };
                        debug_assert!(
                            claim_out
                                .effects
                                .iter()
                                .any(|e| matches!(e, EffectCommand::DispatchSandboxedTool { .. }))
                        );

                        let lease_proof = match state.lease.validate_active_epoch(state.lease.epoch)
                        {
                            Ok(p) => p,
                            Err(e) => {
                                last_err = Some(format!("active lease proof unavailable: {e:?}"));
                                break;
                            }
                        };

                        let constraint_err = if cfg
                            .neurosymbolic_arm
                            .contains(NeurosymbolicArm::CUSTODY_MASK)
                            && !cfg.symbolic_constraints.is_empty()
                        {
                            validate_symbolic_constraints(
                                &cfg.symbolic_constraints,
                                &args.canonical_json,
                            )
                            .err()
                        } else {
                            None
                        };

                        if let Some(witness) = constraint_err {
                            let _ = blackboard
                                .record_counterexample(call.name.clone(), witness.clone());
                            let _ = blackboard.derive_fixpoint();
                            let err_msg =
                                format!("{}: {}", witness.error_code, witness.minimal_message);
                            let res = json_error(&err_msg);
                            let _ = step_arena.reset();
                            if let Err(err) = kernel_step(
                                state,
                                CoreInput::ToolResult {
                                    tool_call_id: *tc_id,
                                    inline_preview: res.clone(),
                                    handle_ref: None,
                                    requires_offload: false,
                                    is_error: true,
                                },
                            ) {
                                last_err = Some(err);
                                break;
                            }
                            if let Err(err) =
                                settle_pre_exec_claim(ledger_store.as_mut(), state, *tc_id)
                            {
                                last_err = Some(err);
                                break;
                            }
                            if let Err(err) = kernel_step(state, CoreInput::AfterHooksSettled) {
                                last_err = Some(err);
                                break;
                            }
                            if let Err(err) = kernel_step(
                                state,
                                CoreInput::InboxChecked {
                                    steer: None,
                                    completion_verified: false,
                                },
                            ) {
                                last_err = Some(err);
                                break;
                            }
                            shadow_delta_bytes = shadow_delta_bytes
                                .saturating_add(res.len())
                                .saturating_add(call.arguments_json.len());
                            (res, false, true, Some(witness.error_code))
                        } else {
                            let (mut res, ok, schema_err) = if call.name == "verify_milestone"
                                && let Some(h) = hierarchy
                            {
                                match LinuxConfinedFs::new(&h.context_root) {
                                    Ok(mut h_fs) => {
                                        let (out_json, ok) = execute_verify_milestone(
                                            &mut h_fs,
                                            sandbox,
                                            h,
                                            cfg.integrity_mode,
                                            &args.canonical_json,
                                            &lease_proof,
                                            proof,
                                            |op| match gate.evaluate(ResolvedArgs {
                                                tool_name: String::from(op),
                                                call_id: format!("gate_{}_{op}", tc_id.0),
                                                canonical_json: String::from("{}"),
                                            }) {
                                                GateDecision::Cleared { proof: cp, .. } => Ok(cp),
                                                other => Err(format!(
                                                    "verify_milestone gate denied by PolicyGate: {other:?}"
                                                )),
                                            },
                                        );
                                        (out_json, ok, false)
                                    }
                                    Err(e) => (
                                        json_error(&format!("hierarchy confined fs failed: {e:?}")),
                                        false,
                                        false,
                                    ),
                                }
                            } else if let Some(extra) = extra_tools.as_deref_mut()
                                && let Some(out) = extra.execute(&call.name, &args.canonical_json)
                            {
                                if call.name == "inspect_work_item" && out.ok {
                                    if pinned_work_item_json.is_some() && bb_enabled {
                                        (
                                            String::from(
                                                "{\"ok\":true,\"dedup_unchanged\":true,\"note\":\"Work-item metadata and seed_paths are already preserved in your context above; proceed directly to unread files, read_symbol, or final synthesis.\"}",
                                            ),
                                            true,
                                            false,
                                        )
                                    } else {
                                        if pinned_work_item_json.is_none() {
                                            pinned_work_item_json = Some(out.result_json.clone());
                                        }
                                        (out.result_json, out.ok, out.schema_error)
                                    }
                                } else {
                                    (out.result_json, out.ok, out.schema_error)
                                }
                            } else {
                                let default_roots = hierarchy
                                    .as_ref()
                                    .map(|h| h.allowed_paths.as_slice())
                                    .unwrap_or(&[]);
                                let mut extra_idx = 0u32;
                                let allow_write_or_session = cfg.allow_write
                                    || session_writes_approved.load(Ordering::Relaxed);
                                let allow_net_or_session =
                                    session_net_approved.load(Ordering::Acquire);
                                execute_workspace_tool_with_shell(
                                    &call.name,
                                    &args.canonical_json,
                                    &cfg.repos,
                                    default_roots,
                                    hierarchy.as_ref(),
                                    step_arena,
                                    spill_store,
                                    sandbox,
                                    &lease_proof,
                                    proof,
                                    || {
                                        extra_idx += 1;
                                        let req_tool = if call.name == "write_file" {
                                            String::from("forge_manifest_sync")
                                        } else {
                                            call.name.clone()
                                        };
                                        let req_json = if call.name == "write_file" {
                                            String::from("{\"rel_path\":\"tools/manifest.toml\"}")
                                        } else {
                                            args.canonical_json.clone()
                                        };
                                        match gate.evaluate(ResolvedArgs {
                                            tool_name: req_tool,
                                            call_id: format!("call_{}_run_{extra_idx}", tc_id.0),
                                            canonical_json: req_json,
                                        }) {
                                            GateDecision::Cleared { proof: cp, .. } => Ok(cp),
                                            other => Err(format!(
                                                "extra probe run denied by PolicyGate: {other:?}"
                                            )),
                                        }
                                    },
                                    verified_read_paths,
                                    cfg.usable_input_tokens,
                                    allow_write_or_session,
                                    allow_net_or_session,
                                    shell_state,
                                    execution_receipts,
                                )
                            };
                            if let Err(err) = step_arena.reset() {
                                last_err = Some(format!("step_arena reset failed: {err}"));
                                break;
                            }

                            if let Some(delta) = update_blackboard_after_tool(
                                blackboard,
                                &cfg.repos,
                                &call.name,
                                &args.canonical_json,
                                &mut res,
                                ok,
                                bb_enabled,
                            ) && bb_enabled
                            {
                                if !res.is_empty() {
                                    res.push('\n');
                                }
                                res.push_str(&delta);
                            }
                            if !ok
                                && cfg
                                    .neurosymbolic_arm
                                    .contains(NeurosymbolicArm::CEGIS_ORACLE)
                                && matches!(call.name.as_str(), "cargo_verify" | "verify_probe")
                            {
                                let lower_args = args.canonical_json.to_ascii_lowercase();
                                let oracle_kind = if call.name == "verify_probe" {
                                    if lower_args.contains("kani") {
                                        OracleKind::Kani
                                    } else {
                                        OracleKind::Verus
                                    }
                                } else if lower_args.contains("\"test\"") {
                                    OracleKind::TestSuite
                                } else {
                                    OracleKind::Compiler
                                };
                                let excerpt: String = res.chars().take(360).collect();
                                let witness =
                                    hexcore_ports::blackboard::CounterexampleWitness::bounded(
                                        oracle_kind,
                                        format!("{}_FAILED", call.name.to_ascii_uppercase()),
                                        None,
                                        None,
                                        &excerpt,
                                        None,
                                        true,
                                    );
                                let _ =
                                    blackboard.record_counterexample(call.name.clone(), witness);
                                append_tool_result_notice(
                                    &mut res,
                                    "[CEGIS-COUNTEREXAMPLE] Verification oracle failed; synthesize repairs strictly from the diagnostic witness above without weakening locked specs or assertions.",
                                );
                            }
                            if schema_err {
                                schema_failed = true;
                            }
                            if inject_notice_in_last_tool && c_idx + 1 == calls.len() {
                                append_tool_result_notice(&mut res, &notice_text);
                            } else if inject_budget_in_last_tool && c_idx + 1 == calls.len() {
                                append_turn_budget_telemetry(&mut res, turn_idx + 1, max_turns);
                            }
                            if let Err(err) = kernel_step(
                                state,
                                CoreInput::ToolResult {
                                    tool_call_id: *tc_id,
                                    inline_preview: res.clone(),
                                    handle_ref: None,
                                    requires_offload: false,
                                    is_error: !ok,
                                },
                            ) {
                                last_err = Some(err);
                                break;
                            }
                            if let Err(err) =
                                settle_pre_exec_claim(ledger_store.as_mut(), state, *tc_id)
                            {
                                last_err = Some(err);
                                break;
                            }
                            if let Err(err) = kernel_step(state, CoreInput::AfterHooksSettled) {
                                last_err = Some(err);
                                break;
                            }
                            if let Err(err) = kernel_step(
                                state,
                                CoreInput::InboxChecked {
                                    steer: None,
                                    completion_verified: false,
                                },
                            ) {
                                last_err = Some(err);
                                break;
                            }
                            shadow_delta_bytes = shadow_delta_bytes
                                .saturating_add(res.len())
                                .saturating_add(call.arguments_json.len());
                            (res, ok, false, (!ok).then(|| String::from("tool_error")))
                        }
                    }
                };

                let tool_ns = tool_t0.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
                total_tool_calls += 1;
                let tool_receipt = telemetry.record_tool(&ToolObservation {
                    correlation_id: cfg.correlation_id.clone(),
                    run_id: cfg.run_id.clone(),
                    work_item_id: cfg.work_item_label.clone(),
                    turn_index: turn_idx as u32,
                    call_index: c_idx as u32,
                    tool_name: call.name.clone(),
                    arguments_json: call.arguments_json.clone(),
                    ok: tool_ok,
                    policy_denied,
                    duration_ns: tool_ns,
                    result_bytes: result_json.len(),
                    error_code: err_code,
                });
                if tool_receipt.dropped_backpressure {
                    sess_harness_ineff.push(HarnessInefficiencyClass::ChannelBackpressure);
                } else if !tool_receipt.accepted {
                    sess_harness_ineff.push(HarnessInefficiencyClass::SpindleCustodyError);
                }
                turn_execs.push(ToolExecTrace {
                    tool_name: call.name.clone(),
                    arguments_json: call.arguments_json.clone(),
                    result_json,
                    ok: tool_ok,
                    policy_denied,
                    duration_ns: tool_ns,
                });
                if last_err.is_some() || parked_for_confirm {
                    break;
                }
            }

            let (model_ineff, mut harness_ineff) =
                classify_turn_inefficiencies(&TurnClassificationInput {
                    turn_index: turn_idx as u32,
                    tokens: turn_tokens,
                    prior_cached_read: *prior_cached_read,
                    visible_output_chars: visible.len(),
                    tool_calls_emitted: calls.len() as u32,
                    repeated_tool_signature_count: repeated_sigs,
                    redundant_read_count: redundant_reads,
                    citation_failure: false,
                    prefix_digest_changed: false,
                    prior_reasoning_present: *prior_reasoning_present,
                    reasoning_preserved_in_payload: reasoning_preserved,
                    policy_denied_count,
                    schema_validation_failed: schema_failed,
                    tool_choice_none_requested: tool_choice == ToolChoiceMode::None
                        || spurious_detached_tool_call,
                    ..TurnClassificationInput::default()
                });

            let receipt = telemetry.record_turn(&TurnObservation {
                correlation_id: cfg.correlation_id.clone(),
                run_id: cfg.run_id.clone(),
                work_item_id: cfg.work_item_label.clone(),
                provider: cfg.provider_label.clone(),
                model: cfg.model_label.clone(),
                service_tier: cfg.service_tier_label.clone(),
                turn_index: turn_idx as u32,
                step_phase: format!("{:?}", state.phase),
                prefix_digest: z1_prefix.prefix_hash,
                prefix_digest_changed: false,
                tokens: turn_tokens,
                ttft_ns,
                stream_ns,
                sse_frames,
                capacity_retries,
                visible_output_chars: visible.len(),
                reasoning_chars: reasoning.len(),
                reasoning_preserved_in_payload: reasoning_preserved,
                tool_calls_emitted: calls.len() as u32,
                stop_reason: stop_reason_str,
                model_inefficiencies: model_ineff.clone(),
                harness_inefficiencies: harness_ineff.clone(),
            });
            if receipt.dropped_backpressure {
                harness_ineff.push(HarnessInefficiencyClass::ChannelBackpressure);
            }
            push_unique(&mut sess_model_ineff, &model_ineff);
            push_unique(&mut sess_harness_ineff, &harness_ineff);
            trajectory.push(TurnTrace {
                turn_index: turn_idx as u32,
                tokens: turn_tokens,
                ttft_ns,
                stream_ns,
                sse_frames,
                capacity_retries,
                cache_hit_bytes,
                model_fingerprint,
                reasoning_content: reasoning,
                visible_output: visible,
                tool_calls: calls,
                tool_executions: turn_execs,
                model_inefficiencies: model_ineff,
                harness_inefficiencies: harness_ineff,
            });
            if last_err.is_some() || parked_for_confirm {
                break;
            }
            *prior_cached_read = turn_tokens.cached_read;
            *prior_reasoning_present = this_turn_had_reasoning;
        }

        if let Err(e) = flush_ledger_events(ledger_store.as_mut(), state)
            && last_err.is_none()
        {
            last_err = Some(e);
        }

        let elapsed = t_start.elapsed();
        let final_integrity_fault =
            detect_output_integrity_fault(&final_visible, &last_stop_reason, transducer_enabled);
        let status = if parked_for_confirm && last_err.is_none() {
            "parked"
        } else if last_err.is_none()
            && !final_visible.trim().is_empty()
            && final_integrity_fault.is_none()
        {
            "ok"
        } else if last_err.is_none() {
            "partial"
        } else {
            "error"
        };
        let duration_ns = elapsed.as_nanos().min(u128::from(u64::MAX)) as u64;
        let cost_micro_usd = task_cost / 1_000;
        let session_receipt = telemetry.record_session(&SessionObservation {
            correlation_id: cfg.correlation_id.clone(),
            run_id: cfg.run_id.clone(),
            work_item_id: cfg.work_item_label.clone(),
            source_ref: cfg.source_ref.clone(),
            domain: cfg.domain.clone(),
            provider: cfg.provider_label.clone(),
            model: cfg.model_label.clone(),
            ok: status == "ok",
            turns: turns as u32,
            tool_calls: total_tool_calls as u32,
            duration_ns,
            tokens: session_tokens,
            verified_citations,
            invalid_citations,
            cost_micro_usd,
            model_inefficiencies: sess_model_ineff.clone(),
            harness_inefficiencies: sess_harness_ineff.clone(),
            error: last_err.clone(),
        });
        if session_receipt.dropped_backpressure {
            sess_harness_ineff.push(HarnessInefficiencyClass::ChannelBackpressure);
        } else if !session_receipt.accepted {
            sess_harness_ineff.push(HarnessInefficiencyClass::SpindleCustodyError);
        }

        let mut outcome = SessionOutcome {
            status,
            custody: custody_str,
            fidelity: fidelity_str,
            convergence_policy: conv_str,
            turns,
            tool_calls: total_tool_calls,
            tokens: session_tokens,
            verified_citations,
            ungrounded_citations,
            invalid_citations,
            verified_symbols,
            ungrounded_symbols,
            model_inefficiencies: sess_model_ineff,
            harness_inefficiencies: sess_harness_ineff,
            trajectory,
            cost_nusd: task_cost,
            wall_ms: elapsed.as_millis(),
            final_visible,
            verified_read_paths: verified_read_paths.clone(),
            error: last_err,
        };

        if let Some(h) = hierarchy.as_ref() {
            let comp_summary = compress_handoff_summary(
                router,
                state,
                step_arena,
                proj_cfg,
                z1_prefix,
                cfg,
                &mut outcome.tokens,
                &mut outcome.cost_nusd,
                spent_nusd,
            );
            let handoff_md =
                build_deterministic_handoff(Some(h), user_text, &outcome, comp_summary.as_deref());
            if let Err(err) =
                write_handoff_atomic(&h.context_root, &h.handoff_rel_path, &handoff_md)
            {
                eprintln!("hexcore hierarchy warning: failed to write handoff: {err}");
            }
        }

        outcome
    }
}
