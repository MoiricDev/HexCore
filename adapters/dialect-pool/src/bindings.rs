//! Declarative mechanism bindings mapping model IDs to orthogonal execution regimes
//! (`LoopedRecurrent`, `LinearHybrid`, `StandardAttention`, `BlockDiffusion`).

use hexcore_ports::dialect::{
    ExecutionProfile, ReasoningEffortCodec, ReasoningHistoryMode,
};

/// Single declarative binding from a case-insensitive model-ID substring to an execution mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelMechanismBinding {
    pub pattern: &'static str,
    pub family_id: &'static str,
    pub execution: ExecutionProfile,
    pub user_msg_folds_prior_reasoning: bool,
    pub omit_temperature_when_thinking: bool,
    pub usable_input_tokens: u64,
}

/// Built-in mechanism bindings ordered from most specific to general architectural patterns.
pub const DEFAULT_MECHANISM_BINDINGS: &[ModelMechanismBinding] = &[
    // Looped transformers: shared middle block, hybrid KV cache, tri-level effort, preserved history.
    ModelMechanismBinding {
        pattern: "glm-5p4",
        family_id: "looped",
        execution: ExecutionProfile::looped_recurrent(),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 983_040,
    },
    ModelMechanismBinding {
        pattern: "glm-5.4",
        family_id: "looped",
        execution: ExecutionProfile::looped_recurrent(),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 983_040,
    },
    ModelMechanismBinding {
        pattern: "looped",
        family_id: "looped",
        execution: ExecutionProfile::looped_recurrent(),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 983_040,
    },
    // Thinking-only standard transformers (non-looped, rejects reasoning_effort="none").
    ModelMechanismBinding {
        pattern: "glm-5p3",
        family_id: "standard",
        execution: ExecutionProfile::standard()
            .with_effort_codec(ReasoningEffortCodec::StandardLevelsNoNone)
            .with_reasoning_history(ReasoningHistoryMode::Interleaved),
        user_msg_folds_prior_reasoning: true,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 983_040,
    },
    ModelMechanismBinding {
        pattern: "glm-5.3",
        family_id: "standard",
        execution: ExecutionProfile::standard()
            .with_effort_codec(ReasoningEffortCodec::StandardLevelsNoNone)
            .with_reasoning_history(ReasoningHistoryMode::Interleaved),
        user_msg_folds_prior_reasoning: true,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 983_040,
    },
    // Continuous 1..=100 reasoning scale standard MoE transformers.
    ModelMechanismBinding {
        pattern: "deepseek-v4p1",
        family_id: "standard",
        execution: ExecutionProfile::standard()
            .with_effort_codec(ReasoningEffortCodec::ContinuousScale100)
            .with_reasoning_history(ReasoningHistoryMode::Preserved),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: true,
        usable_input_tokens: 983_040,
    },
    ModelMechanismBinding {
        pattern: "deepseek-v4.1",
        family_id: "standard",
        execution: ExecutionProfile::standard()
            .with_effort_codec(ReasoningEffortCodec::ContinuousScale100)
            .with_reasoning_history(ReasoningHistoryMode::Preserved),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: true,
        usable_input_tokens: 983_040,
    },
    // Linear / SSM / conv-attention hybrid models (non-forkable recurrent state S_t).
    ModelMechanismBinding {
        pattern: "jamba",
        family_id: "linear-hybrid",
        execution: ExecutionProfile::linear_hybrid(),
        user_msg_folds_prior_reasoning: true,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 245_760,
    },
    ModelMechanismBinding {
        pattern: "mamba",
        family_id: "linear-hybrid",
        execution: ExecutionProfile::linear_hybrid(),
        user_msg_folds_prior_reasoning: true,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 245_760,
    },
    ModelMechanismBinding {
        pattern: "hybrid-ssm",
        family_id: "linear-hybrid",
        execution: ExecutionProfile::linear_hybrid(),
        user_msg_folds_prior_reasoning: true,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 245_760,
    },
    ModelMechanismBinding {
        pattern: "linear-",
        family_id: "linear-hybrid",
        execution: ExecutionProfile::linear_hybrid(),
        user_msg_folds_prior_reasoning: true,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 245_760,
    },
    // Masked block-diffusion models: proposal/policy isolated from structured tool calls.
    ModelMechanismBinding {
        pattern: "fast_dllm",
        family_id: "block-diffusion",
        execution: ExecutionProfile::block_diffusion(),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 3_840,
    },
    ModelMechanismBinding {
        pattern: "fast-dllm",
        family_id: "block-diffusion",
        execution: ExecutionProfile::block_diffusion(),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 3_840,
    },
    ModelMechanismBinding {
        pattern: "dllm",
        family_id: "block-diffusion",
        execution: ExecutionProfile::block_diffusion(),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 3_840,
    },
];

/// Converts an advertised `/v1/models` `context_length` into a conservative `15/16` usable input cap.
#[must_use]
pub const fn usable_input_from_advertised_context(advertised_context_len: u64) -> u64 {
    advertised_context_len.saturating_mul(15) / 16
}
