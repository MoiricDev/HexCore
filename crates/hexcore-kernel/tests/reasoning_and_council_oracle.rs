#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for model-agnostic kernel reasoning budget control,
//! generic tool-call grammar validation, and multi-teacher `SGNTCOUN` council grading.

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;

use hexcore_kernel::council::{
    COUNCIL_RECEIPT_MAGIC, CouncilDisagreementGrader, CouncilError, CouncilVerdict,
    DeterministicVerifierRules, TeacherTrace, decode_teacher_council_receipt, sha256_digest,
    verify_teacher_council_receipt,
};
use hexcore_kernel::reasoning_budget::{
    ReasoningBudgetConfig, ReasoningBudgetController, ReasoningEffort, ReasoningTurnSignal,
};
use hexcore_kernel::tool_call::{
    JsonObjectToolCallParser, ToolCallDecision, ToolCallParseError, ToolCallParser, ToolCallSyntax,
    ToolGrammar, ToolParamSpec, ToolParamType, ToolSchema, validate_tool_call_envelope,
};

fn sample_budget_grammar() -> ToolGrammar {
    ToolGrammar::new(vec![ToolSchema {
        name: String::from("budget_check"),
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
            ToolParamSpec {
                name: String::from("cap_usd"),
                param_type: ToolParamType::Number,
                required: false,
            },
        ],
        additional_properties: false,
    }])
}

#[test]
fn reasoning_budget_controller_dials_up_on_rejection_and_down_on_routine_verified_turns() {
    let cfg = ReasoningBudgetConfig::default();
    assert_eq!(cfg.initial_effort, ReasoningEffort::Medium);
    assert!(cfg.low_think_budget < cfg.medium_think_budget);
    assert!(cfg.medium_think_budget < cfg.high_think_budget);

    let mut ctrl = ReasoningBudgetController::new(cfg);
    assert_eq!(ctrl.current_effort(), ReasoningEffort::Medium);
    assert_eq!(ctrl.current_effort().as_str(), "medium");
    assert_eq!(ReasoningEffort::parse("low"), Some(ReasoningEffort::Low));
    assert_eq!(
        ReasoningEffort::parse("medium"),
        Some(ReasoningEffort::Medium)
    );
    assert_eq!(ReasoningEffort::parse("high"), Some(ReasoningEffort::High));
    assert_eq!(ReasoningEffort::parse("turbo"), None);

    let d1 = ctrl.observe_turn(ReasoningTurnSignal::VerifierRejected { severe: false });
    assert_eq!(d1.previous, ReasoningEffort::Medium);
    assert_eq!(d1.next, ReasoningEffort::High);
    assert_eq!(d1.think_token_budget, cfg.high_think_budget);
    assert_eq!(ctrl.total_escalations(), 1);

    let d2 = ctrl.observe_turn(ReasoningTurnSignal::VerifierRejected { severe: false });
    assert_eq!(d2.previous, ReasoningEffort::High);
    assert_eq!(d2.next, ReasoningEffort::High);
    assert_eq!(ctrl.rejection_streak(), 2);

    let d3 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: false });
    assert_eq!(d3.next, ReasoningEffort::High);
    assert_eq!(ctrl.rejection_streak(), 0);
    assert_eq!(ctrl.verified_streak(), 0);

    let d4 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    assert_eq!(d4.next, ReasoningEffort::High);
    assert_eq!(ctrl.verified_streak(), 1);

    let d5 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    assert_eq!(d5.previous, ReasoningEffort::High);
    assert_eq!(d5.next, ReasoningEffort::Medium);
    assert_eq!(d5.think_token_budget, cfg.medium_think_budget);
    assert_eq!(ctrl.total_deescalations(), 1);

    let _ = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    let d6 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    assert_eq!(d6.previous, ReasoningEffort::Medium);
    assert_eq!(d6.next, ReasoningEffort::Low);
    assert_eq!(d6.think_token_budget, cfg.low_think_budget);
    assert_eq!(ctrl.total_deescalations(), 2);

    let d_abs = ctrl.observe_turn(ReasoningTurnSignal::AbstainedMissingEvidence);
    assert_eq!(d_abs.previous, ReasoningEffort::Low);
    assert_eq!(d_abs.next, ReasoningEffort::Low);

    let d_sev = ctrl.observe_turn(ReasoningTurnSignal::VerifierRejected { severe: true });
    assert_eq!(d_sev.previous, ReasoningEffort::Low);
    assert_eq!(d_sev.next, ReasoningEffort::High);

    ctrl.reset();
    assert_eq!(ctrl.current_effort(), cfg.initial_effort);
    assert_eq!(ctrl.verified_streak(), 0);
    assert_eq!(ctrl.rejection_streak(), 0);
}

#[test]
fn generic_tool_call_envelope_validates_types_strips_ungrounded_optionals_and_abstains() {
    let parser = JsonObjectToolCallParser;
    let grammar = sample_budget_grammar();
    let grounded = BTreeSet::from([
        String::from("/var/lib/nomos/offload.sqlite3"),
        String::from("true"),
        String::from("1.33"),
    ]);

    let raw_ok = r#"{"name":"budget_check","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3","window_days":99,"include_spot":true,"cap_usd":1.33}}"#;
    let calls = parser.parse_tool_calls(raw_ok).expect("parse json call");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].syntax, ToolCallSyntax::StructuredJson);

    let dec = validate_tool_call_envelope(&calls[0], &grammar, &grounded, true)
        .expect("validate tool envelope");
    match dec {
        ToolCallDecision::Execute {
            tool_name,
            sanitized_args_json,
            stripped_optional_slots,
            syntax,
        } => {
            assert_eq!(tool_name, "budget_check");
            assert_eq!(syntax, ToolCallSyntax::StructuredJson);
            assert_eq!(stripped_optional_slots, vec![String::from("window_days")]);
            assert!(sanitized_args_json.contains("/var/lib/nomos/offload.sqlite3"));
            assert!(!sanitized_args_json.contains("window_days"));
        }
        other => panic!("expected Execute, got {other:?}"),
    }

    // Wrong type rejected.
    let bad_type = parser
        .parse_tool_calls(
            r#"{"name":"budget_check","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3","window_days":"seven"}}"#,
        )
        .expect("parse syntax ok");
    assert!(matches!(
        validate_tool_call_envelope(&bad_type[0], &grammar, &grounded, true),
        Err(ToolCallParseError::InvalidParameterType { ref param, .. }) if param == "window_days"
    ));

    // Unknown tool rejected.
    let unknown_tool = parser
        .parse_tool_calls(r#"{"name":"rm_rf","arguments":{}}"#)
        .expect("parse syntax ok");
    assert!(matches!(
        validate_tool_call_envelope(&unknown_tool[0], &grammar, &grounded, true),
        Err(ToolCallParseError::UnknownTool(ref t)) if t == "rm_rf"
    ));

    // Missing required slot preserves abstention.
    let missing_req = parser
        .parse_tool_calls(r#"{"name":"budget_check","arguments":{}}"#)
        .expect("parse empty args");
    assert!(matches!(
        validate_tool_call_envelope(&missing_req[0], &grammar, &grounded, true),
        Ok(ToolCallDecision::AbstainMissingEvidence {
            missing_or_ungrounded_slots,
            ..
        }) if missing_or_ungrounded_slots == vec![String::from("db_path")]
    ));
}

#[test]
fn council_disagreement_grader_is_model_agnostic_and_emits_sgntcoun_frames() {
    let prompt_sha = sha256_digest(b"generic-prompt-corpus");
    let candidate_sha = sha256_digest(b"generic-candidate-artifact");
    let rules = DeterministicVerifierRules {
        required_tool_grammar: Some(sample_budget_grammar()),
        grounded_facts: BTreeSet::from([String::from("/var/lib/nomos/offload.sqlite3")]),
        required_substrings: vec![String::from("offload.sqlite3")],
        forbidden_substrings: vec![String::from("/tmp/")],
        expect_abstention: false,
        min_approval_score_bps: 7_000,
        min_quorum: 2,
        approval_threshold_bps: 6_666,
    };

    let traces = vec![
        TeacherTrace {
            teacher_id: String::from("teacher-alpha"),
            model_revision: String::from("teacher-alpha@rev1"),
            reasoning_trace: String::from("Grounded path confirmed."),
            output_text: String::from("Checking /var/lib/nomos/offload.sqlite3."),
            tool_calls_raw: Some(String::from(
                r#"{"name":"budget_check","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3"}}"#,
            )),
            claimed_facts: vec![String::from("/var/lib/nomos/offload.sqlite3")],
            abstained: false,
        },
        TeacherTrace {
            teacher_id: String::from("teacher-beta"),
            model_revision: String::from("teacher-beta@rev1"),
            reasoning_trace: String::from("Guessing /tmp path."),
            output_text: String::from("Checking /tmp/guessed.sqlite3."),
            tool_calls_raw: Some(String::from(
                r#"{"name":"budget_check","arguments":{"db_path":"/tmp/guessed.sqlite3"}}"#,
            )),
            claimed_facts: vec![String::from("/tmp/guessed.sqlite3")],
            abstained: false,
        },
        TeacherTrace {
            teacher_id: String::from("teacher-gamma"),
            model_revision: String::from("teacher-gamma@rev1"),
            reasoning_trace: String::from("Verified path."),
            output_text: String::from("Reading /var/lib/nomos/offload.sqlite3."),
            tool_calls_raw: Some(String::from(
                r#"{"name":"budget_check","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3"}}"#,
            )),
            claimed_facts: vec![String::from("/var/lib/nomos/offload.sqlite3")],
            abstained: false,
        },
    ];

    let report = CouncilDisagreementGrader::grade(
        prompt_sha,
        candidate_sha,
        1_770_000_000_000_000_000,
        &rules,
        &traces,
    )
    .expect("grade model-agnostic council");

    assert_eq!(report.receipt.final_verdict, CouncilVerdict::Approved);
    assert_eq!(report.contrasts.len(), 1);
    assert_eq!(report.contrasts[0].rejected_teacher_id, "teacher-beta");
    assert_eq!(&report.sgntcoun_wire_bytes[0..8], COUNCIL_RECEIPT_MAGIC);
    assert_eq!(report.sgntcoun_wire_bytes.len(), 104 + 3 * 72 + 32);

    let decoded = decode_teacher_council_receipt(&report.sgntcoun_wire_bytes).expect("decode");
    assert_eq!(decoded, report.receipt);
    verify_teacher_council_receipt(&decoded).expect("verify");

    let mut tampered = report.sgntcoun_wire_bytes.clone();
    tampered[90] ^= 0x01;
    assert!(matches!(
        decode_teacher_council_receipt(&tampered),
        Err(CouncilError::ProofMismatch)
    ));
}
