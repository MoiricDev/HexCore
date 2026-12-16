#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests verifying `SessionConfig` dialect and usable
//! context-window resolution through outer `Qwen 4` and `LFM` dialect adapters
//! registered in `DialectRegistry`.

use std::collections::BTreeMap;

use hexcore_dialect_lfm::LfmDialectAdapter;
use hexcore_dialect_qwen4::Qwen4DialectAdapter;
use hexcore_ports::model::{ReasoningWireMode, ToolCallPrior};
use hexcore_runtime::{DialectRegistry, SessionConfig};

fn build_cli_dialect_registry() -> DialectRegistry {
    let mut registry = DialectRegistry::new();
    registry.register(Box::new(Qwen4DialectAdapter::new()));
    registry.register(Box::new(LfmDialectAdapter::new()));
    registry
}

#[test]
fn session_config_resolves_qwen4_and_lfm_dialects_and_context_limits() {
    let dialects = build_cli_dialect_registry();

    // Qwen 4 thinking model over local pinned Acumen UDS.
    let mut qwen4_uds = SessionConfig::new(
        "cli-run",
        "system",
        "prompt",
        "acumen-uds",
        "Qwen/Qwen4-35B-A3B",
        4,
        1024,
        BTreeMap::new(),
        false,
        false,
    );
    qwen4_uds.apply_dialect_registry(&dialects);
    assert_eq!(qwen4_uds.dialect.family_id, "qwen4");
    assert_eq!(
        qwen4_uds.dialect.reasoning_wire_mode,
        ReasoningWireMode::SeparateField("reasoning_content")
    );
    assert!(qwen4_uds.dialect.user_msg_folds_prior_reasoning);
    assert!(qwen4_uds.dialect.honors_tool_choice_none);
    assert_eq!(qwen4_uds.usable_input_tokens, 983_040);

    // Qwen 4 non-thinking Instruct variant over OpenAI-compat cloud endpoint.
    let mut qwen4_instruct = SessionConfig::new(
        "cli-run",
        "system",
        "prompt",
        "https://api.fireworks.ai/inference/v1",
        "Qwen/Qwen4-35B-A3B-Instruct",
        4,
        1024,
        BTreeMap::new(),
        false,
        false,
    );
    qwen4_instruct.apply_dialect_registry(&dialects);
    assert_eq!(qwen4_instruct.dialect.family_id, "qwen4");
    assert_eq!(
        qwen4_instruct.dialect.reasoning_wire_mode,
        ReasoningWireMode::None
    );
    assert!(!qwen4_instruct.dialect.user_msg_folds_prior_reasoning);
    assert!(!qwen4_instruct.dialect.honors_tool_choice_none);
    assert_eq!(qwen4_instruct.usable_input_tokens, 983_040);

    // LFM 2.5 edge model over local Acumen UDS (32K window -> 28,672 usable tokens).
    let mut lfm_uds = SessionConfig::new(
        "hexcore-tui",
        "system",
        "",
        "acumen-uds",
        "lfm2.5-8b-a1b",
        8,
        512,
        BTreeMap::new(),
        false,
        false,
    );
    lfm_uds.apply_dialect_registry(&dialects);
    assert_eq!(lfm_uds.dialect.family_id, "lfm");
    assert_eq!(
        lfm_uds.dialect.reasoning_wire_mode,
        ReasoningWireMode::SeparateField("reasoning_content")
    );
    assert_eq!(lfm_uds.dialect.tool_call_prior, ToolCallPrior::SerialPrior);
    assert!(lfm_uds.dialect.honors_tool_choice_none);
    assert_eq!(lfm_uds.usable_input_tokens, 28_672);

    // Unregistered model falls back cleanly to generic catalog defaults.
    let mut unknown = SessionConfig::new(
        "hexcore-daemon",
        "system",
        "",
        "acumen-uds",
        "custom-unknown-7b",
        4,
        512,
        BTreeMap::new(),
        false,
        false,
    );
    unknown.apply_dialect_registry(&dialects);
    assert_eq!(unknown.dialect.family_id, "generic");
    assert!(!unknown.dialect.user_msg_folds_prior_reasoning);
    assert_eq!(unknown.usable_input_tokens, 229_376);
}
