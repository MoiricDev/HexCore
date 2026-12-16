//! Pure `#![no_std]` Sans-I/O programmatic capability workflows for Layer-3 `hexcore-app`.
//!
//! Every kernel capability (`warrant`, `voc`, `reasoning_budget`, `tool_call`, `council`,
//! `prefix_slot`, and `step`) has an explicit, deterministic programmatic facade here.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use hexcore_kernel::council::{
    CouncilDisagreementGrader, CouncilError, CouncilGradeReport, DeterministicVerifierRules,
    TeacherTrace,
};
use hexcore_kernel::cows::{
    CowsError, CowsGateReport, CowsSpeculationRequest, NocturnalHarvestReport,
    NocturnalHarvestRequest, OnlineNocturnalLoopReport, OnlineNocturnalLoopRequest,
    gate_speculative_tree as kernel_gate_speculative_tree,
    gate_speculative_tree_with_resolver as kernel_gate_speculative_tree_with_resolver,
    harvest_rejection_trace as kernel_harvest_rejection_trace,
    run_online_nocturnal_loop as kernel_run_online_nocturnal_loop,
    run_online_nocturnal_loop_with_resolver as kernel_run_online_nocturnal_loop_with_resolver,
};
use hexcore_kernel::prefix_slot::{
    PREFIX_SLOT_CAPACITY, PrefixRestorePlan, PrefixSlotEntry, PrefixSlotKey, PrefixSlotTable,
};
use hexcore_kernel::reasoning_budget::{
    ReasoningBudgetConfig, ReasoningBudgetController, ReasoningEffort, ReasoningEffortDecision,
    ReasoningTurnSignal,
};
use hexcore_kernel::step::{CoreInput, CoreState, StepError, StepOutcome, step};
use hexcore_kernel::telemetry::EnergyJoules;
use hexcore_kernel::tool_call::{
    JsonObjectToolCallParser, ToolCallDecision, ToolCallEnvelope, ToolCallParseError,
    ToolCallParser, ToolGrammar, validate_tool_call_envelope,
};

use crate::dialect_registry::DialectRegistry;
use hexcore_kernel::voc::{
    EpistemicStepFrame, StepEnergySample, ThermodynamicAction, ThermodynamicBudgetConfig,
    ThermodynamicDecision, VocHaltConfig, VocThermodynamicMonitor,
};
use hexcore_kernel::warrant::{
    SlotRequirement, SlotWarrantReport, ToolArgBinding, ToolSlotSpec, assess_slot_warrants,
};

/// Owned slot specification for JSON/CLI callers feeding [`assess_warrants_owned`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedToolSlotSpec {
    pub name: String,
    pub requirement: SlotRequirement,
}

/// Owned tool argument binding for JSON/CLI callers feeding [`assess_warrants_owned`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedToolArgBinding {
    pub name: String,
    pub value: String,
}

/// Assesses 3-valued tool slot warrants against `grounded_facts`.
///
/// Complexity: `O(P * (log P + log |F|))` time, `O(P)` auxiliary space.
#[must_use]
pub fn assess_warrants(
    specs: &[ToolSlotSpec<'_>],
    args: &[ToolArgBinding<'_>],
    grounded_facts: &BTreeSet<String>,
) -> SlotWarrantReport {
    assess_slot_warrants(specs, args, grounded_facts)
}

/// Assesses 3-valued tool slot warrants from owned specs and argument bindings.
///
/// Complexity: `O(P * (log P + log |F|))` time, `O(P)` auxiliary space.
#[must_use]
pub fn assess_warrants_owned(
    specs: &[OwnedToolSlotSpec],
    args: &[OwnedToolArgBinding],
    grounded_facts: &BTreeSet<String>,
) -> SlotWarrantReport {
    let borrowed_specs: Vec<ToolSlotSpec<'_>> = specs
        .iter()
        .map(|s| ToolSlotSpec {
            name: s.name.as_str(),
            requirement: s.requirement,
        })
        .collect();
    let borrowed_args: Vec<ToolArgBinding<'_>> = args
        .iter()
        .map(|a| ToolArgBinding {
            name: a.name.as_str(),
            value: a.value.as_str(),
        })
        .collect();
    assess_slot_warrants(&borrowed_specs, &borrowed_args, grounded_facts)
}

/// Aggregated result returned by [`evaluate_voc`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VocEvaluationReport {
    pub decisions: Vec<ThermodynamicDecision>,
    pub final_action: ThermodynamicAction,
    pub halted: bool,
    pub total_energy: EnergyJoules,
    pub tokens_generated: u64,
    pub joules_per_warranted_answer_uj: Option<u64>,
    pub joules_per_token_uj: Option<u64>,
}

/// Runs [`VocThermodynamicMonitor`] across `steps` and optionally seals the turn verdict.
///
/// Complexity: `O(S)` time and `O(S)` auxiliary space where `S = steps.len()`.
#[must_use]
pub fn evaluate_voc(
    voc_config: VocHaltConfig,
    thermo_config: ThermodynamicBudgetConfig,
    steps: &[(EpistemicStepFrame, StepEnergySample)],
    finish_turn_warranted: Option<bool>,
) -> VocEvaluationReport {
    let mut monitor = VocThermodynamicMonitor::new(voc_config, thermo_config);
    let mut decisions = Vec::with_capacity(steps.len());
    let mut final_action = ThermodynamicAction::ContinueThink;
    for (frame, sample) in steps {
        let dec = monitor.step_with_energy(frame, *sample);
        final_action = dec.action;
        decisions.push(dec);
    }
    if let Some(warranted) = finish_turn_warranted {
        monitor.finish_turn(warranted);
    }
    let budgeter = monitor.budgeter();
    VocEvaluationReport {
        decisions,
        final_action,
        halted: final_action.is_halt(),
        total_energy: budgeter.total_energy(),
        tokens_generated: budgeter.tokens_generated(),
        joules_per_warranted_answer_uj: budgeter.joules_per_warranted_answer_uj(),
        joules_per_token_uj: budgeter.joules_per_token_uj(),
    }
}

/// Aggregated result returned by [`step_reasoning_budget`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReasoningBudgetReport {
    pub decisions: Vec<ReasoningEffortDecision>,
    pub current_effort: ReasoningEffort,
    pub think_token_budget: u32,
    pub verified_streak: u32,
    pub rejection_streak: u32,
    pub total_escalations: u64,
    pub total_deescalations: u64,
}

/// Runs [`ReasoningBudgetController`] across `signals` deterministically.
///
/// Complexity: `O(T)` time and `O(T)` auxiliary space where `T = signals.len()`.
#[must_use]
pub fn step_reasoning_budget(
    config: ReasoningBudgetConfig,
    signals: &[ReasoningTurnSignal],
) -> ReasoningBudgetReport {
    let mut ctrl = ReasoningBudgetController::new(config);
    let mut decisions = Vec::with_capacity(signals.len());
    for &sig in signals {
        decisions.push(ctrl.observe_turn(sig));
    }
    ReasoningBudgetReport {
        decisions,
        current_effort: ctrl.current_effort(),
        think_token_budget: ctrl.current_think_budget(),
        verified_streak: ctrl.verified_streak(),
        rejection_streak: ctrl.rejection_streak(),
        total_escalations: ctrl.total_escalations(),
        total_deescalations: ctrl.total_deescalations(),
    }
}

/// Result returned by [`parse_tool_envelope`].
#[derive(Debug, Clone, PartialEq)]
pub struct ToolEnvelopeReport {
    pub syntax_name: &'static str,
    pub envelopes: Vec<ToolCallEnvelope>,
    pub decisions: Vec<ToolCallDecision>,
}

/// Parses raw model output through `parser` and optionally validates every envelope
/// against `grammar` and `grounded_facts`.
///
/// Complexity: `O(B + C * (T + P * (log P + log |F|)))` time, `O(B + C * P)` auxiliary space.
pub fn parse_tool_envelope(
    raw: &str,
    parser: &dyn ToolCallParser,
    grammar: Option<&ToolGrammar>,
    grounded_facts: Option<&BTreeSet<String>>,
    strip_unwarranted_optional: bool,
) -> Result<ToolEnvelopeReport, ToolCallParseError> {
    let envelopes = parser.parse_tool_calls(raw)?;
    let mut decisions = Vec::new();
    if let Some(g) = grammar {
        let empty = BTreeSet::new();
        let facts = grounded_facts.unwrap_or(&empty);
        decisions.reserve(envelopes.len());
        for env in &envelopes {
            decisions.push(validate_tool_call_envelope(
                env,
                g,
                facts,
                strip_unwarranted_optional,
            )?);
        }
    }
    Ok(ToolEnvelopeReport {
        syntax_name: parser.syntax_name(),
        envelopes,
        decisions,
    })
}

/// Grades a multi-teacher council via `parser` and seals a canonical `signet-kernel` `SGNTCOUN` receipt.
///
/// Complexity: `O(V log V + sum_i (B_i + F_i log |G|))` time, `O(V + sum_i B_i)` space.
pub fn grade_council_disagreement(
    prompt_corpus_sha256: [u8; 32],
    candidate_artifact_sha256: [u8; 32],
    timestamp_ns: u64,
    rules: &DeterministicVerifierRules,
    traces: &[TeacherTrace],
    parser: &dyn ToolCallParser,
) -> Result<CouncilGradeReport, CouncilError> {
    CouncilDisagreementGrader::grade_with_parser(
        prompt_corpus_sha256,
        candidate_artifact_sha256,
        timestamp_ns,
        rules,
        traces,
        parser,
    )
}

/// Deterministic operation applied to a [`PrefixSlotTable`] by [`plan_prefix_slots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixSlotOperation {
    Commit {
        key: PrefixSlotKey,
        slot_id: u32,
        kv_epoch: u64,
        cached_prefix_tokens: u64,
    },
    PlanRestore {
        key: PrefixSlotKey,
    },
    InvalidateSlot {
        slot_id: u32,
    },
    InvalidateKey {
        key: PrefixSlotKey,
    },
}

/// Per-operation outcome produced by [`plan_prefix_slots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixOpOutcome {
    Committed(PrefixSlotEntry),
    Plan(PrefixRestorePlan),
    Invalidated(bool),
}

/// Aggregated result returned by [`plan_prefix_slots`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixPlanReport {
    pub outcomes: Vec<PrefixOpOutcome>,
    pub occupied_slots: usize,
    pub capacity: usize,
}

/// Replays a deterministic sequence of prefix KV-slot operations over [`PrefixSlotTable`].
///
/// Complexity: `O(N)` time and `O(N)` auxiliary space where `N = operations.len()`.
#[must_use]
pub fn plan_prefix_slots(operations: &[PrefixSlotOperation]) -> PrefixPlanReport {
    let mut table = PrefixSlotTable::new();
    let mut outcomes = Vec::with_capacity(operations.len());
    for op in operations {
        match *op {
            PrefixSlotOperation::Commit {
                key,
                slot_id,
                kv_epoch,
                cached_prefix_tokens,
            } => {
                let entry = table.record_commit(key, slot_id, kv_epoch, cached_prefix_tokens);
                outcomes.push(PrefixOpOutcome::Committed(entry));
            }
            PrefixSlotOperation::PlanRestore { key } => {
                outcomes.push(PrefixOpOutcome::Plan(table.plan_restore(key)));
            }
            PrefixSlotOperation::InvalidateSlot { slot_id } => {
                outcomes.push(PrefixOpOutcome::Invalidated(table.invalidate_slot(slot_id)));
            }
            PrefixSlotOperation::InvalidateKey { key } => {
                outcomes.push(PrefixOpOutcome::Invalidated(table.invalidate_key(key)));
            }
        }
    }
    PrefixPlanReport {
        outcomes,
        occupied_slots: table.len(),
        capacity: PREFIX_SLOT_CAPACITY,
    }
}

/// Drives one pure Sans-I/O transition of `hexcore-kernel`'s nine-phase [`CoreState`].
///
/// Complexity: `O(H + K + B)` time, `O(D + W + B)` active state.
pub fn step_kernel_session(
    state: &mut CoreState,
    input: CoreInput,
) -> Result<StepOutcome, StepError> {
    step(state, input)
}

/// Evaluates a `B = 1..=8` speculative `MTP` draft tree against slot warrants and tool-call
/// envelopes, returning the longest warrant-approved commit path (`commit_node_ids`) and
/// zero-copy rejected branches (`rollback_bytes_copied == 0`).
///
/// Complexity: `O(B^2 + sum_i (L_i + P_i * (log P_i + log |F_i|)))` time,
/// `O(B + sum_i (L_i + P_i))` auxiliary space.
pub fn gate_speculative_tree(
    request: &CowsSpeculationRequest,
    parser: &dyn ToolCallParser,
) -> Result<CowsGateReport, CowsError> {
    kernel_gate_speculative_tree(request, parser)
}

/// Evaluates a `B = 1..=8` speculative draft tree resolving each node's dialect parser via
/// [`DialectRegistry`] (falling back to `default_parser` when a node's dialect is empty).
///
/// Complexity: `O(B^2 + sum_i (L_i + P_i * (log P_i + log |F_i|)))` time,
/// `O(B + sum_i (L_i + P_i))` auxiliary space.
pub fn gate_speculative_tree_with_registry(
    request: &CowsSpeculationRequest,
    default_parser: &dyn ToolCallParser,
    registry: &DialectRegistry,
) -> Result<CowsGateReport, CowsError> {
    kernel_gate_speculative_tree_with_resolver(request, |dialect| {
        let trimmed = dialect.trim();
        if trimmed.is_empty() {
            return Some(default_parser);
        }
        if matches!(trimmed, "json" | "generic") {
            return Some(&JsonObjectToolCallParser);
        }
        registry
            .find_by_family(trimmed)
            .map(|adapter| adapter.tool_call_parser())
    })
}

/// Converts rejected `COWS` branches into deterministic `signet_kernel::wire::AssociativeSignature256`
/// (`SkillEngram`) `SGNTSIG\0` frames and structured disagreement records ready for `< 64 KiB`
/// ternary `SGNTCAPS` / `HWW` distillation.
///
/// Complexity: `O(R log R + sum_j L_j)` time, `O(R + sum_j L_j)` auxiliary space.
pub fn harvest_rejection_trace(
    request: &NocturnalHarvestRequest,
) -> Result<NocturnalHarvestReport, CowsError> {
    kernel_harvest_rejection_trace(request)
}

/// Orchestrates the pure deterministic two-turn online nocturnal self-sharpening loop:
/// Turn-1 `Bushy` (`d <= 4`) `COWS` gating (`0 B` rollback), canonical `SGNTSIG` disagreement
/// harvesting, `1-uop` `HWW` `SkillCapsule` epoch transition validation (`<= 8,192 B` /
/// `<= 4,096` uops), strict grounded-fact conservation, and Turn-2 first-try warrant pass.
///
/// Complexity: `O(B^2 + R log R + sum_i (L_i + P_i * (log P_i + log |F_i|)))` time,
/// `O(B + R + sum_i (L_i + P_i))` auxiliary space.
pub fn run_online_nocturnal_loop(
    request: &OnlineNocturnalLoopRequest,
    parser: &dyn ToolCallParser,
) -> Result<OnlineNocturnalLoopReport, CowsError> {
    kernel_run_online_nocturnal_loop(request, parser)
}

/// Orchestrates the pure deterministic two-turn online nocturnal self-sharpening loop
/// resolving per-node dialect parsers via [`DialectRegistry`].
///
/// Complexity: `O(B^2 + R log R + sum_i (L_i + P_i * (log P_i + log |F_i|)))` time,
/// `O(B + R + sum_i (L_i + P_i))` auxiliary space.
pub fn run_online_nocturnal_loop_with_registry(
    request: &OnlineNocturnalLoopRequest,
    default_parser: &dyn ToolCallParser,
    registry: &DialectRegistry,
) -> Result<OnlineNocturnalLoopReport, CowsError> {
    kernel_run_online_nocturnal_loop_with_resolver(request, |dialect| {
        let trimmed = dialect.trim();
        if trimmed.is_empty() {
            return Some(default_parser);
        }
        if matches!(trimmed, "json" | "generic") {
            return Some(&JsonObjectToolCallParser);
        }
        registry
            .find_by_family(trimmed)
            .map(|adapter| adapter.tool_call_parser())
    })
}
