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
pub mod dialect_registry;
pub mod workflows;

pub use capabilities::{CAPABILITY_DESCRIPTORS, CapabilityDescriptor, parse_json_document};
pub use catalog::{
    default_usable_input_tokens, resolve_custody_and_fidelity, resolve_model_descriptor,
    resolve_model_dialect,
};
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
pub use hexcore_kernel::telemetry::{EnergyJoules, MICROJOULES_PER_JOULE, TelemetryMetric};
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
pub use workflows::{
    OwnedToolArgBinding, OwnedToolSlotSpec, PrefixOpOutcome, PrefixPlanReport, PrefixSlotOperation,
    ReasoningBudgetReport, ToolEnvelopeReport, VocEvaluationReport, assess_warrants,
    assess_warrants_owned, evaluate_voc, grade_council_disagreement, parse_tool_envelope,
    plan_prefix_slots, step_kernel_session, step_reasoning_budget,
};
