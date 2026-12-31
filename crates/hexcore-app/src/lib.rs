#![no_std]
#![forbid(unsafe_code)]

//! Pure Layer-3 Sans-I/O application layer for HexCore.
//!
//! Compiles strictly `#![no_std]` + `alloc` with `#![forbid(unsafe_code)]`,
//! depending exclusively on Layer-1 (`hexcore-kernel`) and Layer-2
//! (`hexcore-ports`) with zero adapter dependencies and zero ambient I/O.

extern crate alloc;

pub mod capabilities;
pub mod catalog;
pub mod composite_profile;
pub mod dialect_registry;
pub mod lineage;
pub mod workflows;
pub use capabilities::{
    CAPABILITY_DESCRIPTORS, CapabilityDescriptor, parse_json_document, parse_json_document_strict,
};
pub use catalog::{
    default_usable_input_tokens, default_usable_input_tokens_with_base,
    resolve_custody_and_fidelity, resolve_effective_catalog_model, resolve_model_descriptor,
    resolve_model_descriptor_with_base, resolve_model_dialect, resolve_model_dialect_with_base,
};
pub use composite_profile::{ComputeTopology, CustodyMode, is_topology_compatible};
pub use dialect_registry::DialectRegistry;
pub use hexcore_kernel::context::{
    CapabilityMask, ConvergencePolicy, ModelDescriptor, ModelDialect, ReasoningWireMode,
    ServingCustody, SignatureDomain, ToolCallPrior, WeightFidelity,
};
pub use hexcore_kernel::council::{
    COUNCIL_RECEIPT_MAGIC, COUNCIL_RECEIPT_MAX_BYTES, CouncilDisagreementGrader, CouncilError,
    CouncilGradeReport, CouncilVerdict, DeterministicVerifierRules, DisagreementContrastRecord,
    GradedTeacherOutcome, Sha256Hasher, TeacherCouncilReceipt, TeacherTrace, TeacherVote,
    compute_council_receipt_sha256, decode_teacher_council_receipt, encode_teacher_council_receipt,
    sha256_digest, verify_teacher_council_receipt,
};
pub use hexcore_kernel::cows::{
    ASSOC_SIG_BITS, ASSOC_SIG_MAGIC, ASSOC_SIG_TOTAL_LEN, ASSOC_SIG_VERSION, ASSOC_SIG_WORDS,
    AssociativeDomain, AssociativeSignature256, CAPSULE_MAGIC, CAPSULE_TOTAL_LEN,
    COWS_BUSHY_MAX_DEPTH, COWS_DEFAULT_SIMHASH_SEED, COWS_MAX_BRANCH_WIDTH, COWS_MIN_BRANCH_WIDTH,
    CowsArgBinding, CowsBranchStatus, CowsDraftNode, CowsError, CowsGateReport, CowsNodeEvaluation,
    CowsRejectedBranch, CowsSlotSpec, CowsSpeculationRequest, HWW_CAPSULE_MAX_CODE_BYTES,
    HWW_CAPSULE_MAX_UOPS, HWW_CAPSULE_REQUIRED_UOPS_PER_OP, HwwCapsuleTransition,
    HwwCapsuleTransitionReceipt, NOCTURNAL_CAPSULE_BUDGET_BYTES, NOCTURNAL_MAX_HARVEST_BATCH,
    NOCTURNAL_TARGET_CAPSULE_FORMAT, NOCTURNAL_TARGET_DISTILL_MODE, NocturnalDisagreementRecord,
    NocturnalHarvestReport, NocturnalHarvestRequest, ONLINE_LOOP_MAX_ALLOC_BYTES,
    OnlineNocturnalLoopReport, OnlineNocturnalLoopRequest, SkillCapsule, VSA_WORDS,
    compute_associative_signature, compute_associative_signature_tokens,
    decode_associative_signature, decode_skill_capsule, encode_associative_signature,
    encode_skill_capsule, hamming_distance_words, validate_hww_capsule_transition,
};
pub use hexcore_kernel::json::{Json, json_quote, push_json_escaped};
pub use hexcore_kernel::ledger::{RequestId, TurnId, WorkItemId};
pub use hexcore_kernel::prefix_slot::{
    PREFIX_SLOT_CAPACITY, PrefixRestorePlan, PrefixSlotEntry, PrefixSlotKey, PrefixSlotTable,
};
pub use hexcore_kernel::reasoning_budget::{
    ReasoningBudgetConfig, ReasoningBudgetController, ReasoningEffort, ReasoningEffortDecision,
    ReasoningTurnSignal,
};
pub use hexcore_kernel::step::{
    CoreInput, CoreState, EffectCommand, InterventionVerdict, StepError, StepOutcome, StepPhase,
    StepStatus, TokenBudgetSnapshot,
};
pub use hexcore_kernel::substrate::{
    DeterministicRelationVerdict, DeterministicStateTable, DirectedFactEdge,
    MAX_PREGROUND_REGISTERS, RegisterOp, RegisterSlot, RegisterTransition,
    SUBSTRATE_CAP_COMPRESSOR, SUBSTRATE_CAP_DELIBERATIVE, SUBSTRATE_CAP_EMBED,
    SUBSTRATE_CAP_STRUCTURED_DECISION, SUBSTRATE_CAP_VERIFY, StateDeltaError,
    SubstrateEndpointMetrics, compute_net_voc_q16, project_deterministic_state_delta,
    select_substrate_endpoint_index, verify_directed_relation_against_facts,
};
pub use hexcore_kernel::telemetry::{
    EnergyJoules, HEXCORE_FAST_PATH_BUDGET_US, HexCoreStageTimingsUs, MICROJOULES_PER_JOULE,
    TelemetryMetric,
};
pub use hexcore_kernel::tool_call::{
    JsonObjectToolCallParser, RawToolArgValue, ToolCallDecision, ToolCallEnvelope,
    ToolCallParseError, ToolCallParser, ToolCallSyntax, ToolGrammar, ToolParamSpec, ToolParamType,
    ToolSchema, validate_tool_call_envelope,
};
pub use hexcore_kernel::voc::{
    EpistemicStepFrame, EpistemicThermodynamicBudgeter, StepEnergySample, ThermodynamicAction,
    ThermodynamicBudgetConfig, ThermodynamicDecision, VocAction, VocHaltConfig, VocHaltDecision,
    VocThermodynamicMonitor, VocThinkMonitor,
};
pub use hexcore_kernel::warrant::{
    SlotAssessment, SlotRequirement, SlotWarrantClass, SlotWarrantReport, ToolArgBinding,
    ToolSlotSpec,
};
pub use hexcore_ports::dialect::ModelDialectAdapterPort;
pub use lineage::{
    ModelLineageKey, is_custom_account_adapter, is_custom_account_adapter_with_catalog,
    is_language_chat_model, parse_model_increment, prune_healthy_chat_models,
    prune_healthy_chat_models_with_catalog, prune_superseded_increments,
    prune_superseded_increments_with_catalog,
};
pub use workflows::{
    OwnedToolArgBinding, OwnedToolSlotSpec, PrefixOpOutcome, PrefixPlanReport, PrefixSlotOperation,
    ReasoningBudgetReport, ToolEnvelopeReport, VocEvaluationReport, assess_warrants,
    assess_warrants_owned, evaluate_voc, gate_speculative_tree,
    gate_speculative_tree_with_registry, grade_council_disagreement, harvest_rejection_trace,
    parse_tool_envelope, plan_prefix_slots, run_online_nocturnal_loop,
    run_online_nocturnal_loop_with_registry, step_kernel_session, step_reasoning_budget,
};
