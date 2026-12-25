//! Regime-specific `ModelDialect` construction and tool-call isolation guards.

use hexcore_kernel::context::{
    ConvergencePolicy, ModelDialect, ReasoningWireMode, ServingCustody, SignatureDomain,
    ToolCallPrior, WeightFidelity,
};
use hexcore_ports::dialect::{
    ArchitectureRegime, ToolCallEnvelope, ToolCallParseError, ToolCallParser,
};

use crate::bindings::ModelMechanismBinding;

/// Deterministic fail-closed tool parser for regimes forbidden from emitting tool calls
/// (e.g., `ArchitectureRegime::BlockDiffusion`).
#[derive(Debug, Default)]
pub struct DisabledToolCallParser;

impl ToolCallParser for DisabledToolCallParser {
    fn syntax_name(&self) -> &'static str {
        "disabled-proposal-only"
    }

    fn parse_tool_calls(&self, _raw: &str) -> Result<Vec<ToolCallEnvelope>, ToolCallParseError> {
        Err(ToolCallParseError::MalformedSyntax(String::from(
            "structured tool calls are disabled for proposal-only regime",
        )))
    }
}

/// Builds a [`ModelDialect`] directly from a declarative [`ModelMechanismBinding`].
#[must_use]
pub fn dialect_from_binding(
    binding: &ModelMechanismBinding,
    custody: ServingCustody,
    fidelity: WeightFidelity,
) -> ModelDialect {
    let is_pinned = matches!(custody, ServingCustody::PinnedEngine { .. });
    let (reasoning_wire_mode, convergence_policy, tool_call_prior) = match binding.execution.regime
    {
        ArchitectureRegime::BlockDiffusion => (
            ReasoningWireMode::None,
            ConvergencePolicy::ToolChoiceNone,
            ToolCallPrior::SerialPrior,
        ),
        ArchitectureRegime::LinearHybrid => (
            ReasoningWireMode::SeparateField("reasoning_content"),
            ConvergencePolicy::TwoStageEscalation,
            ToolCallPrior::SerialPrior,
        ),
        ArchitectureRegime::LoopedRecurrent | ArchitectureRegime::StandardAttention => (
            ReasoningWireMode::SeparateField("reasoning_content"),
            ConvergencePolicy::TwoStageEscalation,
            ToolCallPrior::NativeParallel,
        ),
    };
    ModelDialect {
        family_id: binding.family_id,
        signature_domain: SignatureDomain::None,
        custody,
        fidelity,
        reasoning_wire_mode,
        user_msg_folds_prior_reasoning: binding.user_msg_folds_prior_reasoning,
        convergence_policy,
        tool_call_prior,
        require_sticky_session_affinity: true,
        omit_temperature_when_thinking: binding.omit_temperature_when_thinking,
        system_role_name: "system",
        honors_tool_choice_none: is_pinned
            || binding.execution.regime == ArchitectureRegime::BlockDiffusion,
        tool_choice_mutates_prefix: binding.execution.regime != ArchitectureRegime::BlockDiffusion,
        supports_toolless_synthesis_turn: true,
        execution: binding.execution,
    }
}
