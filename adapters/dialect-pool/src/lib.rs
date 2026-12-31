#![forbid(unsafe_code)]

//! Pooled architectural-mechanism dialect adapter (`LoopedRecurrent`, `LinearHybrid`,
//! `StandardAttention`, `BlockDiffusion`) implementing [`ModelDialectAdapterPort`].
//!
//! Decouples forward-pass compute/KV-state physics from vendor model names via declarative
//! [`ModelMechanismBinding`] entries registered at the composition root.

pub mod bindings;
pub mod catalog;
pub mod regime;

pub use bindings::{
    DEFAULT_MECHANISM_BINDINGS, ModelMechanismBinding, usable_input_from_advertised_context,
};
pub use regime::{DisabledToolCallParser, dialect_from_binding};

use hexcore_ports::dialect::{
    ArchitectureRegime, JsonObjectToolCallParser, ModelDialect, ModelDialectAdapterPort,
    ReasoningEffort, ServingCustody, ToolCallEnvelope, ToolCallParseError, ToolCallParser,
    WeightFidelity,
};

/// Canonical adapter family identifier for the pooled mechanism registry.
pub const POOLED_MECHANISM_FAMILY_ID: &str = "mechanism-pool";

/// Outer hexagonal adapter pooling looped, linear-hybrid, standard, and block-diffusion regimes.
pub struct PooledMechanismDialectAdapter {
    custom_bindings: Vec<ModelMechanismBinding>,
    json_parser: JsonObjectToolCallParser,
    disabled_parser: DisabledToolCallParser,
}

impl Default for PooledMechanismDialectAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl PooledMechanismDialectAdapter {
    /// Creates the pooled adapter preloaded with [`DEFAULT_MECHANISM_BINDINGS`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            custom_bindings: Vec::new(),
            json_parser: JsonObjectToolCallParser,
            disabled_parser: DisabledToolCallParser,
        }
    }

    /// Prepends a custom binding checked ahead of built-in defaults.
    pub fn register_binding(&mut self, binding: ModelMechanismBinding) {
        self.custom_bindings.push(binding);
    }

    /// Resolves the matching [`ModelMechanismBinding`] for `model_id`, if any.
    #[must_use]
    pub fn find_binding(&self, model_id: &str) -> Option<&ModelMechanismBinding> {
        let lower = model_id.to_ascii_lowercase();
        self.custom_bindings
            .iter()
            .rev()
            .find(|b| lower.contains(b.pattern))
            .or_else(|| {
                DEFAULT_MECHANISM_BINDINGS
                    .iter()
                    .find(|b| lower.contains(b.pattern))
            })
    }

    /// Parses tool calls honoring regime tool-call isolation (e.g., failing closed on diffusion).
    pub fn parse_tool_calls_for_model(
        &self,
        model_id: &str,
        raw: &str,
    ) -> Result<Vec<ToolCallEnvelope>, ToolCallParseError> {
        if self
            .find_binding(model_id)
            .is_some_and(|b| !b.execution.allows_structured_tool_calls)
        {
            return self.disabled_parser.parse_tool_calls(raw);
        }
        self.json_parser.parse_tool_calls(raw)
    }

    /// Returns the architectural regime resolved for `model_id`, defaulting to `StandardAttention`.
    #[must_use]
    pub fn regime_for_model(&self, model_id: &str) -> ArchitectureRegime {
        self.find_binding(model_id)
            .map_or(ArchitectureRegime::StandardAttention, |b| {
                b.execution.regime
            })
    }
}

impl ModelDialectAdapterPort for PooledMechanismDialectAdapter {
    fn family_id(&self) -> &'static str {
        POOLED_MECHANISM_FAMILY_ID
    }

    fn matches_model(&self, model_id: &str) -> bool {
        self.find_binding(model_id).is_some()
    }

    fn resolve_dialect(
        &self,
        custody: ServingCustody,
        fidelity: WeightFidelity,
        model_id: &str,
    ) -> ModelDialect {
        if let Some(binding) = self.find_binding(model_id) {
            return dialect_from_binding(binding, custody, fidelity);
        }
        let mut fallback = ModelDialect::generic();
        fallback.custody = custody;
        fallback.fidelity = fidelity;
        fallback
    }

    fn usable_input_tokens(&self, model_id: &str) -> u64 {
        self.find_binding(model_id)
            .map_or(229_376, |b| b.usable_input_tokens)
    }

    fn format_reasoning_effort(&self, effort: ReasoningEffort) -> &'static str {
        effort.as_str()
    }

    fn format_think_block(&self, effort: ReasoningEffort, think_budget: u32) -> String {
        format!(
            "<think effort=\"{}\" budget=\"{think_budget}\">",
            effort.as_str()
        )
    }

    fn tool_call_parser(&self) -> &dyn ToolCallParser {
        &self.json_parser
    }
}
