//! Dialect descriptor resolution and effective read-timeout HTTP agent builder
//! for [`crate::OpenAiCompatAdapter`].
//!
//! Keeps model-family execution profiles (e.g., `glm-5p4` `LoopedRecurrent` and
//! `minimax` family identity) intact across adapter construction, `switch_model`,
//! and wire calls, and enforces `effective_timeout_secs` on the `ureq::Agent`.

use std::time::Duration;

use hexcore_ports::json::push_json_escaped as push_json_str;
use hexcore_ports::model::{
    ConvergencePolicy, ExecutionProfile, ModelDescriptor, ModelDialect, ReasoningEffortCodec,
    ReasoningHistoryMode, ReasoningWireMode, SamplingPolicy, ServingCustody, SignatureDomain,
    StratifiedPrompt, ToolCallPrior, WeightFidelity,
};
use hexcore_ports::provider::ReasoningEffort;

use crate::dialect_wire::{
    effective_timeout_secs, infer_openai_descriptor, push_dialect_wire_fields,
};

/// Resolves the [`ModelDescriptor`] and model-family [`ModelDialect`] for an OpenAI-compat endpoint.
pub(crate) fn resolve_openai_descriptor(
    base_url: &str,
    model: &str,
    is_pinned_local: bool,
) -> ModelDescriptor {
    let mut desc = infer_openai_descriptor(base_url, model, is_pinned_local);
    let prov = base_url.to_ascii_lowercase();
    let lower = model.to_ascii_lowercase();
    let is_fireworks = prov.contains("fireworks") || lower.contains("fireworks");
    let is_third_party_cloud = is_fireworks
        || prov.contains("together")
        || prov.contains("openrouter")
        || prov.contains("baseten")
        || prov.contains("deepinfra")
        || prov.contains("groq");
    let is_proprietary = lower.contains("claude")
        || lower.contains("gemini")
        || lower.contains("gpt-5")
        || lower.contains("o1")
        || lower.contains("o3")
        || lower.contains("o4");
    let is_pinned = matches!(desc.custody, ServingCustody::PinnedEngine { .. });
    let custody = if is_pinned {
        desc.custody
    } else if is_third_party_cloud {
        ServingCustody::ManagedOpenWeights
    } else if is_proprietary {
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
    } else if is_pinned {
        WeightFidelity::ReferencePrecision
    } else {
        WeightFidelity::UndisclosedVendorStack
    };
    let dialect = resolve_family_dialect(
        &lower,
        custody,
        fidelity,
        is_pinned,
        is_fireworks,
        is_third_party_cloud,
    );
    desc.custody = dialect.custody;
    desc.fidelity = dialect.fidelity;
    desc.dialect = dialect;
    desc
}

fn resolve_family_dialect(
    lower: &str,
    custody: ServingCustody,
    fidelity: WeightFidelity,
    is_pinned: bool,
    is_fireworks: bool,
    is_third_party_cloud: bool,
) -> ModelDialect {
    if lower.contains("nemotron") {
        let degraded =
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
            honors_tool_choice_none: !degraded,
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
        let is_v4 = lower.contains("deepseek-v4")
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
            user_msg_folds_prior_reasoning: !is_v4,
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

/// Prefers the adapter's resolved [`ModelDialect`] whenever the caller passed a generic prompt dialect.
#[must_use]
pub(crate) fn effective_prompt_dialect<'a>(
    prompt_dialect: &'a ModelDialect,
    adapter_dialect: &'a ModelDialect,
) -> &'a ModelDialect {
    if prompt_dialect.family_id == "generic" && adapter_dialect.family_id != "generic" {
        adapter_dialect
    } else {
        prompt_dialect
    }
}

/// Builds a [`ureq::Agent`] honoring [`effective_timeout_secs`] for looped high/max reflection budgets.
#[must_use]
pub(crate) fn build_ureq_agent(
    base_timeout_secs: u64,
    effort: ReasoningEffort,
    dialect: &ModelDialect,
    is_private_or_local: bool,
) -> ureq::Agent {
    let eff_secs = effective_timeout_secs(base_timeout_secs, effort, dialect);
    let timeout = Duration::from_secs(eff_secs);
    let connect_timeout = Duration::from_secs(eff_secs.min(15));
    let tls_cfg = ureq::tls::TlsConfig::builder()
        .root_certs(ureq::tls::RootCerts::PlatformVerifier)
        .build();
    let mut builder = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_connect(Some(connect_timeout))
        .timeout_recv_response(Some(timeout))
        .timeout_per_read(Some(timeout))
        .tls_config(tls_cfg);
    if is_private_or_local {
        builder = builder.proxy(None);
    }
    ureq::Agent::new_with_config(builder.build())
}

/// Builds a streaming chat-completions JSON payload using an explicitly resolved [`ModelDialect`].
pub(crate) fn build_chat_payload_with_dialect(
    target: (&str, Option<&str>),
    reasoning_effort: ReasoningEffort,
    prompt_cache_key: Option<&str>,
    prompt: &StratifiedPrompt,
    dialect: &ModelDialect,
    sampling: SamplingPolicy,
) -> String {
    let (model, wire_tier) = target;
    let z1 = String::from_utf8_lossy(&prompt.zone1_immutable_prefix);
    let z2 = String::from_utf8_lossy(&prompt.zone2_event_surface);
    let z3 = String::from_utf8_lossy(&prompt.zone3_volatile_tail);
    let mut user_content = String::with_capacity(z2.len() + z3.len() + 2);
    user_content.push_str(&z2);
    if !z2.is_empty() && !z3.is_empty() {
        user_content.push_str("\n\n");
    }
    user_content.push_str(&z3);

    let mut out = String::with_capacity(320 + z1.len() + user_content.len());
    out.push_str("{\"model\":");
    push_json_str(&mut out, model);
    push_dialect_wire_fields(
        &mut out,
        model,
        wire_tier,
        reasoning_effort,
        dialect,
        prompt_cache_key,
    );
    out.push_str(",\"stream\":true,\"stream_options\":{\"include_usage\":true}");
    if prompt.max_output_tokens > 0 {
        out.push_str(",\"max_tokens\":");
        out.push_str(&prompt.max_output_tokens.to_string());
    }
    crate::push_sampling_fields(&mut out, sampling, dialect.omit_temperature_when_thinking);
    out.push_str(",\"messages\":[");
    let mut need_comma = false;
    if !z1.is_empty() {
        out.push_str("{\"role\":\"system\",\"content\":");
        push_json_str(&mut out, &z1);
        out.push('}');
        need_comma = true;
    }
    if need_comma {
        out.push(',');
    }
    out.push_str("{\"role\":\"user\",\"content\":");
    push_json_str(&mut out, &user_content);
    out.push_str("}]}");
    out
}
