//! Pure `#![no_std]` model-dialect fallback catalog for Layer-3 `hexcore-app`.
//!
//! Maps provider/model strings to pure kernel [`ModelDialect`], [`ModelDescriptor`],
//! and conservative usable input token windows without depending on concrete adapters
//! or vendor-isolated model-family crates.
//!
//! Time complexity: `O(|provider| + |model_id|)` per lookup.
//! Space complexity: `O(|provider| + |model_id|)`.

use hexcore_kernel::context::{
    CapabilityMask, ConvergencePolicy, ExecutionProfile, ModelDescriptor, ModelDialect,
    ReasoningEffortCodec, ReasoningHistoryMode, ReasoningWireMode, ServingCustody, SignatureDomain,
    ToolCallPrior, WeightFidelity,
};

/// Resolves serving custody and weight fidelity from provider and model strings (`O(B)`).
#[must_use]
pub fn resolve_custody_and_fidelity(
    provider: &str,
    model_id: &str,
) -> (ServingCustody, WeightFidelity) {
    let prov = provider.to_ascii_lowercase();
    let lower = model_id.to_ascii_lowercase();

    let is_local_engine = prov.contains("local")
        || prov.contains("acumen")
        || prov.contains("127.0.0.1")
        || prov.contains("localhost")
        || prov.contains("vllm")
        || prov.contains("ollama")
        || prov.contains("llama.cpp")
        || prov.contains("mistral.rs")
        || prov.contains("mistralrs")
        || prov.contains("10.77.")
        || prov.contains("://10.")
        || prov.contains("://192.168.")
        || prov.contains("://100.")
        || prov.contains(".ts.net")
        || prov.contains("g15");

    let is_fireworks = prov.contains("fireworks") || lower.contains("fireworks");
    let is_third_party_cloud = is_fireworks
        || prov.contains("together")
        || prov.contains("openrouter")
        || prov.contains("baseten")
        || prov.contains("deepinfra")
        || prov.contains("groq");

    let is_proprietary_first_party = lower.contains("claude")
        || lower.contains("gemini")
        || lower.contains("gpt-5")
        || lower.contains("o1")
        || lower.contains("o3")
        || lower.contains("o4");

    let custody = if is_local_engine {
        ServingCustody::PinnedEngine {
            non_folding_template: false,
        }
    } else if is_third_party_cloud {
        ServingCustody::ManagedOpenWeights
    } else if is_proprietary_first_party {
        ServingCustody::OpaqueVendorApi
    } else {
        ServingCustody::ManagedOpenWeights
    };

    let is_compressed = lower.contains("lightning")
        || lower.contains("fp4")
        || lower.contains("fp8")
        || lower.contains("int4")
        || lower.contains("int8")
        || lower.contains("gguf")
        || lower.contains("uqff")
        || lower.contains("q4_")
        || lower.contains("q8_")
        || lower.contains("distill")
        || lower.contains("-mini")
        || lower.contains("-flash")
        || lower.contains("-turbo");

    let fidelity = if is_compressed {
        WeightFidelity::CompressedOrDistilled
    } else if is_local_engine {
        WeightFidelity::ReferencePrecision
    } else {
        WeightFidelity::UndisclosedVendorStack
    };

    (custody, fidelity)
}

/// Resolves a [`ModelDialect`] from provider endpoint context and model identifier (`O(B)`).
#[must_use]
pub fn resolve_model_dialect(provider: &str, model_id: &str) -> ModelDialect {
    let prov = provider.to_ascii_lowercase();
    let lower = model_id.to_ascii_lowercase();
    let is_fireworks = prov.contains("fireworks") || lower.contains("fireworks");
    let is_third_party_cloud = is_fireworks
        || prov.contains("together")
        || prov.contains("openrouter")
        || prov.contains("baseten")
        || prov.contains("deepinfra")
        || prov.contains("groq");
    let (custody, fidelity) = resolve_custody_and_fidelity(provider, model_id);

    let is_pinned = matches!(custody, ServingCustody::PinnedEngine { .. });

    if lower.contains("nemotron") {
        let degraded_tool_choice =
            !is_pinned && (is_fireworks || fidelity == WeightFidelity::CompressedOrDistilled);
        ModelDialect {
            family_id: "nemotron",
            signature_domain: SignatureDomain::None,
            custody,
            fidelity,
            reasoning_wire_mode: ReasoningWireMode::SeparateField("reasoning_content"),
            user_msg_folds_prior_reasoning: true,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            tool_call_prior: ToolCallPrior::SerialPrior,
            require_sticky_session_affinity: true,
            omit_temperature_when_thinking: false,
            system_role_name: "system",
            honors_tool_choice_none: !degraded_tool_choice,
            tool_choice_mutates_prefix: true,
            supports_toolless_synthesis_turn: true,
            execution: ExecutionProfile::standard(),
        }
    } else if lower.contains("firefunction") {
        ModelDialect {
            family_id: "firefunction",
            custody,
            fidelity,
            reasoning_wire_mode: ReasoningWireMode::None,
            tool_choice_mutates_prefix: true,
            ..ModelDialect::generic()
        }
    } else if lower.contains("deepseek") {
        let is_v4_family = lower.contains("deepseek-v4")
            || lower.contains("deepseek-v4p1")
            || lower.contains("deepseek/deepseek-v4");
        let exec = if lower.contains("deepseek-v4p1") || lower.contains("deepseek-v4.1") {
            ExecutionProfile::standard()
                .with_effort_codec(ReasoningEffortCodec::ContinuousScale100)
                .with_reasoning_history(ReasoningHistoryMode::Preserved)
        } else {
            ExecutionProfile::standard()
        };
        ModelDialect {
            family_id: "deepseek",
            custody,
            fidelity,
            user_msg_folds_prior_reasoning: !is_v4_family,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            omit_temperature_when_thinking: true,
            honors_tool_choice_none: is_pinned || !is_third_party_cloud,
            tool_choice_mutates_prefix: true,
            execution: exec,
            ..ModelDialect::generic()
        }
    } else if lower.contains("qwen3") || lower.contains("qwq") {
        let is_non_thinking = lower.contains("instruct") || lower.contains("barb-qwen3");
        ModelDialect {
            family_id: "qwen3",
            custody,
            fidelity,
            reasoning_wire_mode: if is_non_thinking {
                ReasoningWireMode::None
            } else {
                ReasoningWireMode::SeparateField("reasoning")
            },
            user_msg_folds_prior_reasoning: !is_non_thinking,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            honors_tool_choice_none: is_pinned || !is_third_party_cloud,
            tool_choice_mutates_prefix: true,
            ..ModelDialect::generic()
        }
    } else if lower.contains("glm") {
        let is_looped = lower.contains("glm-5p4") || lower.contains("glm-5.4");
        let exec = if is_looped {
            ExecutionProfile::looped_recurrent()
        } else if lower.contains("glm-5p3") || lower.contains("glm-5.3") {
            ExecutionProfile::standard()
                .with_effort_codec(ReasoningEffortCodec::StandardLevelsNoNone)
                .with_reasoning_history(ReasoningHistoryMode::Interleaved)
        } else {
            ExecutionProfile::standard()
        };
        ModelDialect {
            family_id: "glm",
            custody,
            fidelity,
            user_msg_folds_prior_reasoning: !is_looped,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            honors_tool_choice_none: is_pinned || !is_third_party_cloud,
            tool_choice_mutates_prefix: true,
            execution: exec,
            ..ModelDialect::generic()
        }
    } else if lower.contains("minimax") {
        ModelDialect {
            family_id: "minimax",
            custody,
            fidelity,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            honors_tool_choice_none: is_pinned || !is_third_party_cloud,
            tool_choice_mutates_prefix: true,
            ..ModelDialect::generic()
        }
    } else if lower.contains("gpt-oss") {
        ModelDialect {
            family_id: "gpt-oss",
            custody,
            fidelity,
            user_msg_folds_prior_reasoning: true,
            convergence_policy: ConvergencePolicy::TwoStageEscalation,
            honors_tool_choice_none: is_pinned || !is_third_party_cloud,
            tool_choice_mutates_prefix: true,
            ..ModelDialect::generic()
        }
    } else if lower.contains("kimi") {
        ModelDialect {
            family_id: "kimi",
            custody,
            fidelity,
            ..ModelDialect::generic()
        }
    } else if lower.contains("claude") {
        ModelDialect {
            family_id: "claude",
            signature_domain: SignatureDomain::OpaqueDomain(1),
            custody,
            fidelity,
            reasoning_wire_mode: ReasoningWireMode::SeparateField("thinking"),
            require_sticky_session_affinity: false,
            omit_temperature_when_thinking: true,
            ..ModelDialect::generic()
        }
    } else if lower.contains("gpt-5")
        || lower.contains("o1")
        || lower.contains("o3")
        || lower.contains("o4")
    {
        ModelDialect {
            family_id: "openai-reasoning",
            custody,
            fidelity,
            reasoning_wire_mode: ReasoningWireMode::None,
            require_sticky_session_affinity: false,
            omit_temperature_when_thinking: true,
            system_role_name: "developer",
            ..ModelDialect::generic()
        }
    } else if lower.contains("gemini") {
        ModelDialect {
            family_id: "gemini",
            signature_domain: SignatureDomain::OpaqueDomain(2),
            custody,
            fidelity,
            reasoning_wire_mode: ReasoningWireMode::SeparateField("thought"),
            require_sticky_session_affinity: false,
            ..ModelDialect::generic()
        }
    } else {
        let mut fallback = ModelDialect::generic();
        fallback.custody = custody;
        fallback.fidelity = fidelity;
        fallback
    }
}

/// Resolves the effective base model identifier for catalog lookup (`O(|model_id|)`).
///
/// Precedence:
/// 1. Explicit non-empty `base_model_override`.
/// 2. Inline `@base=<base_id>` suffix on `model_id`.
/// 3. `model_id` itself.
#[must_use]
pub fn resolve_effective_catalog_model<'a>(
    model_id: &'a str,
    base_model_override: Option<&'a str>,
) -> &'a str {
    if let Some(ov) = base_model_override.map(str::trim).filter(|s| !s.is_empty()) {
        return ov;
    }
    if let Some((_, tail)) = model_id.rsplit_once("@base=") {
        let trimmed = tail.trim();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    model_id
}

/// Resolves a [`ModelDialect`] using an optional backing `base_model` for custom API adapters.
#[must_use]
pub fn resolve_model_dialect_with_base(
    provider: &str,
    model_id: &str,
    base_model: Option<&str>,
) -> ModelDialect {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    resolve_model_dialect(provider, effective)
}

/// Resolves a [`ModelDescriptor`] using an optional backing `base_model` for custom API adapters.
#[must_use]
pub fn resolve_model_descriptor_with_base(
    provider: &str,
    model_id: &str,
    base_model: Option<&str>,
) -> ModelDescriptor {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    resolve_model_descriptor(provider, effective)
}

/// Resolves usable input tokens using an optional backing `base_model` for custom API adapters.
#[must_use]
pub fn default_usable_input_tokens_with_base(model_id: &str, base_model: Option<&str>) -> u64 {
    let effective = resolve_effective_catalog_model(model_id, base_model);
    default_usable_input_tokens(effective)
}

/// Resolves a [`ModelDescriptor`] from provider endpoint context and model identifier (`O(B)`).
#[must_use]
pub fn resolve_model_descriptor(provider: &str, model_id: &str) -> ModelDescriptor {
    let dialect = resolve_model_dialect(provider, model_id);
    let lower = model_id.to_ascii_lowercase();
    let capabilities =
        if lower.contains("embed") || lower.contains("bge") || lower.contains("nomic-embed") {
            CapabilityMask::EMBEDDING
        } else {
            CapabilityMask::ALL_LANGUAGE
        };
    ModelDescriptor {
        custody: dialect.custody,
        fidelity: dialect.fidelity,
        capabilities,
        supports_logit_tool_subset: false,
        dialect,
    }
}

/// Conservative usable-input token budget derived from the model identifier (`O(|model_id|)`).
#[must_use]
pub fn default_usable_input_tokens(model_id: &str) -> u64 {
    let lower = model_id.to_ascii_lowercase();
    if lower.contains("deepseek-v4")
        || lower.contains("glm-5")
        || lower.contains("kimi-k3")
        || lower.contains("minimax-m4")
        || lower.contains("minimax-m3p1")
        || lower.contains("ember-1")
        || lower.contains("inkling")
    {
        983_040
    } else if lower.contains("minimax-m3") || lower.contains("hy4") {
        458_752
    } else if lower.contains("gpt-oss-120b") {
        114_688
    } else {
        229_376
    }
}
