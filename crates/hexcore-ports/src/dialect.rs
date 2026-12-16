#![forbid(unsafe_code)]

//! Driven dialect adapter port (`ModelDialectAdapterPort`) and model-agnostic
//! re-exports for reasoning budget control, tool-call envelopes, and council grading.
//!
//! Model-specific wire syntaxes (`<tool_call>`, reasoning delimiters, context-window
//! defaults) live strictly in outer adapter crates (`adapters/dialect-*`), never inside
//! `hexcore-kernel`, `hexcore-ports`, or `hexcore-runtime`.

use alloc::string::String;
use alloc::vec::Vec;

pub use hexcore_kernel::context::{ModelDialect, ServingCustody, WeightFidelity};
pub use hexcore_kernel::council::{
    COUNCIL_RECEIPT_MAGIC, COUNCIL_RECEIPT_MAX_BYTES, CouncilDisagreementGrader, CouncilError,
    CouncilGradeReport, CouncilVerdict, DeterministicVerifierRules, DisagreementContrastRecord,
    GradedTeacherOutcome, TeacherCouncilReceipt, TeacherTrace, TeacherVote,
    compute_council_receipt_sha256, decode_teacher_council_receipt, encode_teacher_council_receipt,
    sha256_digest, verify_teacher_council_receipt,
};
pub use hexcore_kernel::reasoning_budget::{
    ReasoningBudgetConfig, ReasoningBudgetController, ReasoningEffort, ReasoningEffortDecision,
    ReasoningTurnSignal,
};
pub use hexcore_kernel::tool_call::{
    JsonObjectToolCallParser, RawToolArgValue, ToolCallDecision, ToolCallEnvelope,
    ToolCallParseError, ToolCallParser, ToolCallSyntax, ToolGrammar, ToolParamSpec, ToolParamType,
    ToolSchema, is_valid_tool_identifier, parse_structured_json_tool_call,
    validate_tool_call_envelope,
};

/// Driven hexagonal port isolating model-family dialect behavior outside the inner runtime.
pub trait ModelDialectAdapterPort: Send + Sync {
    /// Canonical model family identifier (e.g., `"generic"`, `"synthetic-hybrid"`).
    fn family_id(&self) -> &'static str;

    /// Returns `true` when this outer adapter owns `model_id`.
    fn matches_model(&self, model_id: &str) -> bool;

    /// Resolves the [`ModelDialect`] for a matched `model_id` under `custody` and `fidelity`.
    fn resolve_dialect(
        &self,
        custody: ServingCustody,
        fidelity: WeightFidelity,
        model_id: &str,
    ) -> ModelDialect;

    /// Returns the conservative usable input token budget for `model_id`.
    fn usable_input_tokens(&self, model_id: &str) -> u64;

    /// Formats a kernel [`ReasoningEffort`] into the dialect's wire effort string.
    fn format_reasoning_effort(&self, effort: ReasoningEffort) -> &'static str;

    /// Formats a dialect-specific think/reasoning budget directive.
    fn format_think_block(&self, effort: ReasoningEffort, think_budget: u32) -> String;

    /// Returns the dialect's strict [`ToolCallParser`].
    fn tool_call_parser(&self) -> &dyn ToolCallParser;

    /// Convenience wrapper delegating raw output parsing to [`Self::tool_call_parser`].
    fn parse_tool_calls(&self, raw: &str) -> Result<Vec<ToolCallEnvelope>, ToolCallParseError> {
        self.tool_call_parser().parse_tool_calls(raw)
    }
}
