#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for the outer `hexcore-dialect-lfm` adapter:
//! - `ModelDialectAdapterPort` conformance (`family_id == "lfm"`)
//! - Strict LFM Pythonic `<|tool_call_start|>[fn(k="v", n=1, b=True)]<|tool_call_end|>` parsing
//! - 3-valued slot-warrant enforcement via `validate_tool_call_envelope` preserving abstention
//!   on missing/ungrounded required slots and stripping ungrounded optional slots

use std::collections::BTreeSet;

use hexcore_dialect_lfm::{
    LFM_FAMILY_ID, LFM_USABLE_INPUT_TOKENS, LfmDialectAdapter, LfmToolCallParser,
};
use hexcore_ports::dialect::{
    ModelDialectAdapterPort, ReasoningEffort, ToolCallDecision, ToolCallParser, ToolCallSyntax,
    ToolGrammar, ToolParamSpec, ToolParamType, ToolSchema, validate_tool_call_envelope,
};
use hexcore_ports::model::{ServingCustody, WeightFidelity};

fn budget_grammar() -> ToolGrammar {
    ToolGrammar::new(vec![ToolSchema {
        name: String::from("nomos_ctl_budget"),
        params: vec![
            ToolParamSpec {
                name: String::from("db_path"),
                param_type: ToolParamType::String,
                required: true,
            },
            ToolParamSpec {
                name: String::from("window_days"),
                param_type: ToolParamType::Integer,
                required: false,
            },
            ToolParamSpec {
                name: String::from("include_spot"),
                param_type: ToolParamType::Boolean,
                required: false,
            },
        ],
        additional_properties: false,
    }])
}

#[test]
fn lfm_dialect_adapter_metadata_and_reasoning_formatting() {
    let adapter = LfmDialectAdapter::new();
    assert_eq!(adapter.family_id(), LFM_FAMILY_ID);
    assert_eq!(LFM_FAMILY_ID, "lfm");
    assert!(adapter.matches_model("lfm2.5-8b-a1b"));
    assert!(adapter.matches_model("LiquidAI/LFM2-8B-A1B"));
    assert!(!adapter.matches_model("Qwen/Qwen4-35B-A3B"));

    let dialect = adapter.resolve_dialect(
        ServingCustody::PinnedEngine {
            non_folding_template: false,
        },
        WeightFidelity::ReferencePrecision,
        "lfm2.5-8b-a1b",
    );
    assert_eq!(dialect.family_id, "lfm");
    assert_eq!(
        adapter.usable_input_tokens("lfm2.5-8b-a1b"),
        LFM_USABLE_INPUT_TOKENS
    );
    assert_eq!(adapter.format_reasoning_effort(ReasoningEffort::Low), "low");
    assert!(
        adapter
            .format_think_block(ReasoningEffort::Medium, 512)
            .contains("512")
    );
}

#[test]
fn lfm_pythonic_tool_call_parser_extracts_and_enforces_warrant_tri_state() {
    let parser = LfmToolCallParser;
    let grammar = budget_grammar();
    let grounded = BTreeSet::from([
        String::from("/var/lib/nomos/offload.sqlite3"),
        String::from("true"),
    ]);

    // 1. Grounded required slot + grounded optional + ungrounded optional -> strips ungrounded optional
    let vis_ok = r#"<|tool_call_start|>[nomos_ctl_budget(db_path="/var/lib/nomos/offload.sqlite3", window_days=99, include_spot=True)]<|tool_call_end|>"#;
    let calls = parser.parse_tool_calls(vis_ok).expect("parse LFM call");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].tool_name, "nomos_ctl_budget");
    assert_eq!(calls[0].syntax, ToolCallSyntax::Custom("lfm_pythonic"));

    match validate_tool_call_envelope(&calls[0], &grammar, &grounded, true).expect("validate") {
        ToolCallDecision::Execute {
            sanitized_args_json,
            stripped_optional_slots,
            ..
        } => {
            assert_eq!(stripped_optional_slots, vec![String::from("window_days")]);
            assert!(sanitized_args_json.contains("/var/lib/nomos/offload.sqlite3"));
            assert!(sanitized_args_json.contains("\"include_spot\":true"));
            assert!(!sanitized_args_json.contains("window_days"));
        }
        other => panic!("expected Execute with stripped optional, got {other:?}"),
    }

    // 2. Missing required slot (`nomos_ctl_budget()`) -> AbstainMissingEvidence
    let vis_missing = "<|tool_call_start|>[nomos_ctl_budget()]<|tool_call_end|>";
    let missing_calls = parser.parse_tool_calls(vis_missing).expect("empty kwargs");
    assert_eq!(missing_calls.len(), 1);
    assert_eq!(missing_calls[0].canonical_args_json(), "{}");
    assert!(matches!(
        validate_tool_call_envelope(&missing_calls[0], &grammar, &grounded, true),
        Ok(ToolCallDecision::AbstainMissingEvidence {
            missing_or_ungrounded_slots,
            ..
        }) if missing_or_ungrounded_slots == vec![String::from("db_path")]
    ));

    // 3. Ungrounded hallucinated required slot -> AbstainMissingEvidence
    let vis_halluc =
        "<|tool_call_start|>[nomos_ctl_budget(db_path='/etc/guessed.sqlite3')]<|tool_call_end|>";
    let halluc_calls = parser.parse_tool_calls(vis_halluc).expect("single quotes");
    assert!(matches!(
        validate_tool_call_envelope(&halluc_calls[0], &grammar, &grounded, true),
        Ok(ToolCallDecision::AbstainMissingEvidence {
            missing_or_ungrounded_slots,
            ..
        }) if missing_or_ungrounded_slots == vec![String::from("db_path")]
    ));

    // 4. Plain prose without tool call returns empty list cleanly
    assert!(
        parser
            .parse_tool_calls("Missing database path; please specify db_path.")
            .expect("plain prose")
            .is_empty()
    );
}
