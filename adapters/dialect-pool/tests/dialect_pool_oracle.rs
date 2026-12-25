#![forbid(unsafe_code)]

//! Room 1 black-box verifier oracle for the pooled architectural-mechanism dialect adapter
//! (`LoopedRecurrent`, `LinearHybrid`, `StandardAttention`, `BlockDiffusion`).

use hexcore_dialect_pool::{
    ModelMechanismBinding, PooledMechanismDialectAdapter, usable_input_from_advertised_context,
};
use hexcore_ports::dialect::{
    ArchitectureRegime, ExecutionProfile, ModelDialectAdapterPort, ReasoningEffortCodec,
    ReasoningHistoryMode, ServingCustody, WeightFidelity,
};
use hexcore_ports::provider::{ReasoningEffort, ReasoningWireValue};

#[test]
fn pooled_adapter_separates_looped_glm5p4_from_standard_glm5p3_and_other_regimes() {
    let adapter = PooledMechanismDialectAdapter::new();
    let custody = ServingCustody::ManagedOpenWeights;
    let fidelity = WeightFidelity::ReferencePrecision;

    // 1. LoopedRecurrent: glm-5p4 (empirically verified Fireworks wire physics).
    assert!(adapter.matches_model("accounts/fireworks/models/glm-5p4"));
    let d54 = adapter.resolve_dialect(custody, fidelity, "accounts/fireworks/models/glm-5p4");
    assert_eq!(d54.execution.regime, ArchitectureRegime::LoopedRecurrent);
    assert_eq!(
        d54.execution.effort_codec,
        ReasoningEffortCodec::TriLevelLowHighMax
    );
    assert_eq!(
        d54.execution.reasoning_history,
        ReasoningHistoryMode::Preserved
    );
    assert!(
        !d54.user_msg_folds_prior_reasoning,
        "preserved reasoning_history on looped glm-5p4 must not fold prior reasoning on user turn"
    );
    assert!(d54.execution.allows_structured_tool_calls);
    assert!(d54.execution.max_reasoning_tokens_before_visible.is_some());
    assert!(d54.execution.max_effort_timeout_secs >= 240);

    // 2. StandardAttention (thinking-only, non-looped): glm-5p3.
    assert!(adapter.matches_model("accounts/fireworks/models/glm-5p3"));
    let d53 = adapter.resolve_dialect(custody, fidelity, "accounts/fireworks/models/glm-5p3");
    assert_eq!(d53.execution.regime, ArchitectureRegime::StandardAttention);
    assert_eq!(
        d53.execution.effort_codec,
        ReasoningEffortCodec::StandardLevelsNoNone
    );
    assert!(d53.execution.max_reasoning_tokens_before_visible.is_none());

    // 3. StandardAttention with continuous 1..=100 reasoning scale: DeepSeek V4.1.
    let d1214 = adapter.resolve_dialect(
        custody,
        fidelity,
        "accounts/fireworks/models/deepseek-v4p1-flash-1214",
    );
    assert_eq!(
        d1214.execution.regime,
        ArchitectureRegime::StandardAttention
    );
    assert_eq!(
        d1214.execution.effort_codec,
        ReasoningEffortCodec::ContinuousScale100
    );
    assert!(d1214.omit_temperature_when_thinking);
    assert!(!d1214.user_msg_folds_prior_reasoning);

    // 4. LinearHybrid (SSM / GatedDeltaNet / conv-attention hybrid): constant recurrent state.
    let dlin = adapter.resolve_dialect(custody, fidelity, "ai21/jamba-1.5-large");
    assert_eq!(dlin.execution.regime, ArchitectureRegime::LinearHybrid);
    assert!(
        !dlin.execution.supports_prefix_branch_fork,
        "linear/SSM hybrid cannot freely fork mid-sequence recurrent state without snapshots"
    );
    assert!(dlin.require_sticky_session_affinity);

    // 5. BlockDiffusion (Fast-dLLM v2): hard-gated away from structured tool calls.
    let ddiff =
        adapter.resolve_dialect(custody, fidelity, "Efficient-Large-Model/Fast_dLLM_v2_1.5B");
    assert_eq!(ddiff.execution.regime, ArchitectureRegime::BlockDiffusion);
    assert_eq!(
        ddiff.execution.effort_codec,
        ReasoningEffortCodec::Unsupported
    );
    assert!(!ddiff.execution.allows_structured_tool_calls);
    assert!(
        adapter
            .parse_tool_calls_for_model(
                "Efficient-Large-Model/Fast_dLLM_v2_1.5B",
                r#"{"name":"write_file","arguments":{"path":"a.rs"}}"#
            )
            .is_err(),
        "BlockDiffusion regime must deterministically reject structured tool calls"
    );
}

#[test]
fn effort_codecs_prevent_live_http_400_and_silent_auto_marathon_loops() {
    // TriLevelLowHighMax (looped thinking-only):
    // - None must clamp to "low" (never "none" -> HTTP 400 on Fireworks!)
    // - Auto must emit explicit "high" (never Omit -> silent "max" marathon loop!)
    // - Scale and BudgetTokens map to discrete string buckets (never raw ints -> silent "max"!)
    let tri = ReasoningEffortCodec::TriLevelLowHighMax;
    assert_eq!(
        ReasoningEffort::None.wire_value_for_codec(tri),
        ReasoningWireValue::Str("low")
    );
    assert_eq!(
        ReasoningEffort::Low.wire_value_for_codec(tri),
        ReasoningWireValue::Str("low")
    );
    assert_eq!(
        ReasoningEffort::Auto.wire_value_for_codec(tri),
        ReasoningWireValue::Str("high")
    );
    assert_eq!(
        ReasoningEffort::Medium.wire_value_for_codec(tri),
        ReasoningWireValue::Str("high")
    );
    assert_eq!(
        ReasoningEffort::High.wire_value_for_codec(tri),
        ReasoningWireValue::Str("high")
    );
    assert_eq!(
        ReasoningEffort::XHigh.wire_value_for_codec(tri),
        ReasoningWireValue::Str("max")
    );
    assert_eq!(
        ReasoningEffort::Max.wire_value_for_codec(tri),
        ReasoningWireValue::Str("max")
    );
    assert_eq!(
        ReasoningEffort::Scale(40).wire_value_for_codec(tri),
        ReasoningWireValue::Str("low")
    );
    assert_eq!(
        ReasoningEffort::Scale(75).wire_value_for_codec(tri),
        ReasoningWireValue::Str("high")
    );
    assert_eq!(
        ReasoningEffort::Scale(95).wire_value_for_codec(tri),
        ReasoningWireValue::Str("max")
    );
    assert_eq!(
        ReasoningEffort::BudgetTokens(2_048).wire_value_for_codec(tri),
        ReasoningWireValue::Str("high")
    );

    // StandardLevelsNoNone (glm-5p3 thinking-only standard):
    let no_none = ReasoningEffortCodec::StandardLevelsNoNone;
    assert_eq!(
        ReasoningEffort::None.wire_value_for_codec(no_none),
        ReasoningWireValue::Str("low")
    );
    assert_eq!(
        ReasoningEffort::Auto.wire_value_for_codec(no_none),
        ReasoningWireValue::Omit
    );

    // ContinuousScale100 (DeepSeek V4.1):
    let ds = ReasoningEffortCodec::ContinuousScale100;
    assert_eq!(
        ReasoningEffort::Scale(85).wire_value_for_codec(ds),
        ReasoningWireValue::Int(85)
    );
    assert_eq!(
        ReasoningEffort::None.wire_value_for_codec(ds),
        ReasoningWireValue::Str("none")
    );

    // Unsupported (diffusion / decision):
    assert_eq!(
        ReasoningEffort::Max.wire_value_for_codec(ReasoningEffortCodec::Unsupported),
        ReasoningWireValue::Omit
    );
}

#[test]
fn custom_declarative_bindings_and_advertised_context_window_work_without_hardcoding() {
    let mut adapter = PooledMechanismDialectAdapter::new();
    adapter.register_binding(ModelMechanismBinding {
        pattern: "sovereign-recurrent-7b",
        family_id: "looped",
        execution: ExecutionProfile::looped_recurrent(),
        user_msg_folds_prior_reasoning: false,
        omit_temperature_when_thinking: false,
        usable_input_tokens: 524_288,
    });
    assert!(adapter.matches_model("local/sovereign-recurrent-7b-q8"));
    let d = adapter.resolve_dialect(
        ServingCustody::PinnedEngine {
            non_folding_template: true,
        },
        WeightFidelity::CompressedOrDistilled,
        "local/sovereign-recurrent-7b-q8",
    );
    assert_eq!(d.execution.regime, ArchitectureRegime::LoopedRecurrent);
    assert_eq!(
        adapter.usable_input_tokens("local/sovereign-recurrent-7b-q8"),
        524_288
    );

    // Advertised /v1/models context_length -> conservative 15/16 usable input budget.
    assert_eq!(usable_input_from_advertised_context(1_048_576), 983_040);
    assert_eq!(usable_input_from_advertised_context(262_144), 245_760);
    assert_eq!(usable_input_from_advertised_context(0), 0);
}
