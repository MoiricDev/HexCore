//! Dialect-driven wire serialization (`reasoning_effort` codec, `reasoning_history`),
//! looped-regime read-timeout floors, and streaming runaway-thinking circuit breaker.

use hexcore_ports::dialect::{ArchitectureRegime, ReasoningEffortCodec};
use hexcore_ports::json::push_json_escaped as push_json_str;
use hexcore_ports::model::{CapabilityMask, ModelDescriptor, ModelDialect, ServingCustody};
use hexcore_ports::provider::{ReasoningEffort, ReasoningWireValue};

/// Infers baseline [`ModelDescriptor`] capabilities and serving custody for an OpenAI-compat endpoint.
pub(crate) fn infer_openai_descriptor(
    base_url: &str,
    model: &str,
    is_pinned_local: bool,
) -> ModelDescriptor {
    let mut desc = ModelDescriptor::default();
    let lower = model.to_ascii_lowercase();
    let base_lower = base_url.to_ascii_lowercase();
    if lower.contains("embed") || lower.contains("bge") || lower.contains("nomic-embed") {
        desc.capabilities = CapabilityMask::EMBEDDING;
    }
    if is_pinned_local
        || base_lower.contains("vllm")
        || base_lower.contains("ollama")
        || base_lower.contains("mistral")
    {
        desc.custody = ServingCustody::PinnedEngine {
            non_folding_template: false,
        };
        desc.dialect.custody = desc.custody;
    }
    desc
}

fn fallback_codec_for_wire_model(model: &str) -> ReasoningEffortCodec {
    let lower = model.to_ascii_lowercase();
    if lower.contains("deepseek-v4p1")
        || lower.contains("deepseek-v4.1")
        || lower.contains("deepseek-v4-1")
    {
        ReasoningEffortCodec::ContinuousScale100
    } else if lower.contains("glm-5p4") || lower.contains("glm-5.4") {
        ReasoningEffortCodec::TriLevelLowHighMax
    } else if lower.contains("glm-5p3") || lower.contains("glm-5.3") {
        ReasoningEffortCodec::StandardLevelsNoNone
    } else {
        ReasoningEffortCodec::StandardLevels
    }
}

/// Serializes `service_tier`, codec-governed `reasoning_effort`, `reasoning_history`,
/// and `prompt_cache_key` strictly from the resolved [`ModelDialect`].
pub(crate) fn push_dialect_wire_fields(
    out: &mut String,
    wire_model: &str,
    wire_tier: Option<&str>,
    effort: ReasoningEffort,
    dialect: &ModelDialect,
    prompt_cache_key: Option<&str>,
) {
    if let Some(tier) = wire_tier {
        out.push_str(",\"service_tier\":");
        push_json_str(out, tier);
    }
    let resolved = if dialect.family_id == "generic"
        && dialect.execution.effort_codec == ReasoningEffortCodec::StandardLevels
    {
        effort.wire_value_for_codec(fallback_codec_for_wire_model(wire_model))
    } else {
        effort.wire_value_for_codec(dialect.execution.effort_codec)
    };
    match resolved {
        ReasoningWireValue::Omit => {}
        ReasoningWireValue::Str(level) => {
            out.push_str(",\"reasoning_effort\":");
            push_json_str(out, level);
        }
        ReasoningWireValue::Int(num) => {
            out.push_str(",\"reasoning_effort\":");
            out.push_str(&num.to_string());
        }
    }
    if let Some(history) = dialect.execution.reasoning_history.wire_value() {
        out.push_str(",\"reasoning_history\":");
        push_json_str(out, history);
    }
    if let Some(key) = prompt_cache_key
        && !key.is_empty()
    {
        out.push_str(",\"prompt_cache_key\":");
        push_json_str(out, key);
    }
}

/// Computes the effective per-read timeout ceiling honoring looped high/max reflection budgets.
#[must_use]
pub const fn effective_timeout_secs(
    base_timeout_secs: u64,
    effort: ReasoningEffort,
    dialect: &ModelDialect,
) -> u64 {
    let base = if base_timeout_secs == 0 {
        1
    } else {
        base_timeout_secs
    };
    if matches!(
        dialect.execution.regime,
        ArchitectureRegime::LoopedRecurrent
    ) && matches!(
        effort,
        ReasoningEffort::High | ReasoningEffort::XHigh | ReasoningEffort::Max
    ) && dialect.execution.max_effort_timeout_secs > base
    {
        return dialect.execution.max_effort_timeout_secs;
    }
    base
}

/// Steps reasoning effort down one discrete rung after a runaway-thinking fault.
#[must_use]
pub const fn step_down_effort_for_codec(
    effort: ReasoningEffort,
    codec: ReasoningEffortCodec,
) -> Option<ReasoningEffort> {
    match codec {
        ReasoningEffortCodec::TriLevelLowHighMax => match effort {
            ReasoningEffort::XHigh | ReasoningEffort::Max => Some(ReasoningEffort::High),
            ReasoningEffort::Auto | ReasoningEffort::Medium | ReasoningEffort::High => {
                Some(ReasoningEffort::Low)
            }
            ReasoningEffort::Scale(n) if n > 89 => Some(ReasoningEffort::High),
            ReasoningEffort::Scale(n) if n > 55 => Some(ReasoningEffort::Low),
            ReasoningEffort::BudgetTokens(t) if t > 4_096 => Some(ReasoningEffort::High),
            ReasoningEffort::BudgetTokens(t) if t > 1_024 => Some(ReasoningEffort::Low),
            _ => None,
        },
        ReasoningEffortCodec::Unsupported => None,
        _ => match effort {
            ReasoningEffort::Max | ReasoningEffort::XHigh => Some(ReasoningEffort::High),
            ReasoningEffort::High => Some(ReasoningEffort::Medium),
            ReasoningEffort::Medium | ReasoningEffort::Auto => Some(ReasoningEffort::Low),
            _ => None,
        },
    }
}

/// Streaming circuit breaker halting runaway internal reasoning loops emitting zero visible output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunawayThinkingGuard {
    token_cap: Option<u32>,
    reasoning_bytes: usize,
}

impl RunawayThinkingGuard {
    /// Creates a guard with an optional estimated reasoning-token ceiling before visible output.
    #[must_use]
    pub const fn new(token_cap: Option<u32>) -> Self {
        Self {
            token_cap,
            reasoning_bytes: 0,
        }
    }

    /// Observes a streamed reasoning delta; returns a fault reason when the ceiling is exceeded
    /// with zero visible bytes and zero tool calls.
    pub fn observe_reasoning_bytes(
        &mut self,
        added_bytes: usize,
        visible_bytes: usize,
        saw_tool_call: bool,
    ) -> Option<String> {
        self.reasoning_bytes = self.reasoning_bytes.saturating_add(added_bytes);
        let cap = self.token_cap?;
        if visible_bytes > 0 || saw_tool_call {
            return None;
        }
        let est_tokens = (self.reasoning_bytes / 4) as u32;
        if est_tokens > cap {
            Some(format!(
                "loop_thinking_runaway: estimated {est_tokens} reasoning tokens exceeded cap {cap} with 0 visible output"
            ))
        } else {
            None
        }
    }
}

/// Returns `true` when an HTTP transport error warrants a single timeout retry.
#[must_use]
pub fn should_retry_timeout(
    attempt: u8,
    policy: hexcore_ports::provider::RetryPolicy,
    err_msg: &str,
) -> bool {
    attempt == 0
        && policy.max_capacity_retries > 0
        && err_msg.to_ascii_lowercase().contains("timeout")
}
