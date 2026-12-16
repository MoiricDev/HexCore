#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for Wave 10 native `Qwen 4` adaptive `reasoning_effort`
//! control and strict XML/JSON tool-call parsing & grammar validation.

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;

use hexcore_kernel::qwen4::{
    Qwen4ParamSpec, Qwen4ParamType, Qwen4ReasoningConfig, Qwen4ReasoningController,
    Qwen4ReasoningEffort, Qwen4ToolDecision, Qwen4ToolGrammar, Qwen4ToolParseError,
    Qwen4ToolSchema, Qwen4ToolWireFormat, ReasoningTurnSignal, parse_qwen4_tool_calls,
    validate_qwen4_tool_call,
};

fn sample_budget_grammar() -> Qwen4ToolGrammar {
    Qwen4ToolGrammar::new(vec![Qwen4ToolSchema {
        name: String::from("nomos_ctl_budget"),
        params: vec![
            Qwen4ParamSpec {
                name: String::from("db_path"),
                param_type: Qwen4ParamType::String,
                required: true,
            },
            Qwen4ParamSpec {
                name: String::from("window_days"),
                param_type: Qwen4ParamType::Integer,
                required: false,
            },
            Qwen4ParamSpec {
                name: String::from("include_spot"),
                param_type: Qwen4ParamType::Boolean,
                required: false,
            },
            Qwen4ParamSpec {
                name: String::from("cap_usd"),
                param_type: Qwen4ParamType::Number,
                required: false,
            },
        ],
        additional_properties: false,
    }])
}

#[test]
fn qwen4_reasoning_effort_dials_up_on_rejection_and_down_on_routine_verified_turns() {
    let cfg = Qwen4ReasoningConfig::default();
    assert_eq!(cfg.initial_effort, Qwen4ReasoningEffort::Medium);
    assert!(cfg.low_think_budget < cfg.medium_think_budget);
    assert!(cfg.medium_think_budget < cfg.high_think_budget);

    let mut ctrl = Qwen4ReasoningController::new(cfg);
    assert_eq!(ctrl.current_effort(), Qwen4ReasoningEffort::Medium);
    assert_eq!(ctrl.current_effort().as_str(), "medium");
    assert_eq!(
        Qwen4ReasoningEffort::parse("low"),
        Some(Qwen4ReasoningEffort::Low)
    );
    assert_eq!(
        Qwen4ReasoningEffort::parse("medium"),
        Some(Qwen4ReasoningEffort::Medium)
    );
    assert_eq!(
        Qwen4ReasoningEffort::parse("high"),
        Some(Qwen4ReasoningEffort::High)
    );
    assert_eq!(Qwen4ReasoningEffort::parse("turbo"), None);

    // Non-severe verifier rejection dials Medium -> High immediately (rejections_to_step_up = 1).
    let d1 = ctrl.observe_turn(ReasoningTurnSignal::VerifierRejected { severe: false });
    assert_eq!(d1.previous, Qwen4ReasoningEffort::Medium);
    assert_eq!(d1.next, Qwen4ReasoningEffort::High);
    assert_eq!(d1.think_token_budget, cfg.high_think_budget);
    assert_eq!(ctrl.total_escalations(), 1);

    // Another rejection stays clamped at High without panicking or double-counting escalation.
    let d2 = ctrl.observe_turn(ReasoningTurnSignal::VerifierRejected { severe: false });
    assert_eq!(d2.previous, Qwen4ReasoningEffort::High);
    assert_eq!(d2.next, Qwen4ReasoningEffort::High);
    assert_eq!(ctrl.rejection_streak(), 2);

    // Non-routine verified turn clears rejection streak but does NOT dial down prematurely.
    let d3 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: false });
    assert_eq!(d3.next, Qwen4ReasoningEffort::High);
    assert_eq!(ctrl.rejection_streak(), 0);
    assert_eq!(ctrl.verified_streak(), 0);

    // Two consecutive routine verified turns dial High -> Medium.
    let d4 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    assert_eq!(d4.next, Qwen4ReasoningEffort::High);
    assert_eq!(ctrl.verified_streak(), 1);
    let d5 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    assert_eq!(d5.previous, Qwen4ReasoningEffort::High);
    assert_eq!(d5.next, Qwen4ReasoningEffort::Medium);
    assert_eq!(d5.think_token_budget, cfg.medium_think_budget);
    assert_eq!(ctrl.total_deescalations(), 1);

    // Two more routine verified turns dial Medium -> Low.
    let _ = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    let d6 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    assert_eq!(d6.previous, Qwen4ReasoningEffort::Medium);
    assert_eq!(d6.next, Qwen4ReasoningEffort::Low);
    assert_eq!(d6.think_token_budget, cfg.low_think_budget);
    assert_eq!(ctrl.total_deescalations(), 2);

    // Further routine passes clamp at Low.
    let _ = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    let d7 = ctrl.observe_turn(ReasoningTurnSignal::VerifierPassed { routine: true });
    assert_eq!(d7.next, Qwen4ReasoningEffort::Low);

    // Epistemic abstention on missing evidence preserves current effort without penalizing.
    let d_abs = ctrl.observe_turn(ReasoningTurnSignal::AbstainedMissingEvidence);
    assert_eq!(d_abs.previous, Qwen4ReasoningEffort::Low);
    assert_eq!(d_abs.next, Qwen4ReasoningEffort::Low);

    // Severe verifier rejection jumps directly from Low -> High.
    let d_sev = ctrl.observe_turn(ReasoningTurnSignal::VerifierRejected { severe: true });
    assert_eq!(d_sev.previous, Qwen4ReasoningEffort::Low);
    assert_eq!(d_sev.next, Qwen4ReasoningEffort::High);
    assert_eq!(d_sev.think_token_budget, cfg.high_think_budget);

    // Reset restores initial state.
    ctrl.reset();
    assert_eq!(ctrl.current_effort(), cfg.initial_effort);
    assert_eq!(ctrl.verified_streak(), 0);
    assert_eq!(ctrl.rejection_streak(), 0);
}

#[test]
fn qwen4_strict_xml_and_json_tool_calls_parse_validate_and_strip_ungrounded_optionals() {
    let grammar = sample_budget_grammar();
    let grounded = BTreeSet::from([
        String::from("/var/lib/nomos/offload.sqlite3"),
        String::from("true"),
        String::from("1.33"),
    ]);

    // 1. Native Qwen 4 XML function/parameter call
    let xml_raw = concat!(
        "<think>Check budget database with grounded path.</think>\n",
        "<tool_call>\n",
        "<function=nomos_ctl_budget>\n",
        "<parameter=db_path>/var/lib/nomos/offload.sqlite3</parameter>\n",
        "<parameter=window_days>99</parameter>\n",
        "<parameter=include_spot>true</parameter>\n",
        "<parameter=cap_usd>1.33</parameter>\n",
        "</function>\n",
        "</tool_call>"
    );
    let calls = parse_qwen4_tool_calls(xml_raw).expect("parse valid Qwen4 XML tool call");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].tool_name, "nomos_ctl_budget");
    assert_eq!(calls[0].format, Qwen4ToolWireFormat::XmlFunction);

    let decision = validate_qwen4_tool_call(&calls[0], &grammar, &grounded, true)
        .expect("validate XML tool call");
    match decision {
        Qwen4ToolDecision::Execute {
            tool_name,
            sanitized_args_json,
            stripped_optional_slots,
            format,
        } => {
            assert_eq!(tool_name, "nomos_ctl_budget");
            assert_eq!(format, Qwen4ToolWireFormat::XmlFunction);
            assert_eq!(stripped_optional_slots, vec![String::from("window_days")]);
            assert!(sanitized_args_json.contains("/var/lib/nomos/offload.sqlite3"));
            assert!(sanitized_args_json.contains("\"include_spot\":true"));
            assert!(!sanitized_args_json.contains("window_days"));
        }
        other => panic!("expected Execute, got {other:?}"),
    }

    // 2. Native Qwen 4 XML-wrapped JSON tool call
    let json_raw = r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3","include_spot":true}}</tool_call>"#;
    let json_calls = parse_qwen4_tool_calls(json_raw).expect("parse valid Qwen4 JSON tool call");
    assert_eq!(json_calls.len(), 1);
    assert_eq!(json_calls[0].format, Qwen4ToolWireFormat::XmlJson);
    let json_decision = validate_qwen4_tool_call(&json_calls[0], &grammar, &grounded, true)
        .expect("validate JSON tool call");
    assert!(matches!(
        json_decision,
        Qwen4ToolDecision::Execute {
            stripped_optional_slots,
            ..
        } if stripped_optional_slots.is_empty()
    ));

    // 3. Plain text abstention without tool_call returns empty call list cleanly.
    let plain = "I cannot execute nomos_ctl_budget because no database path was provided.";
    assert!(
        parse_qwen4_tool_calls(plain)
            .expect("plain text ok")
            .is_empty()
    );
}

#[test]
fn qwen4_tool_parser_rejects_malformed_args_and_preserves_abstention_on_missing_evidence() {
    let grammar = sample_budget_grammar();
    let grounded = BTreeSet::from([String::from("/var/lib/nomos/offload.sqlite3")]);

    // Malformed: unclosed <tool_call>
    assert!(matches!(
        parse_qwen4_tool_calls(r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{}}"#),
        Err(Qwen4ToolParseError::UnclosedToolCallTag)
    ));

    // Malformed: empty body
    assert!(matches!(
        parse_qwen4_tool_calls("<tool_call>   </tool_call>"),
        Err(Qwen4ToolParseError::EmptyToolCallBody)
    ));

    // Malformed JSON inside <tool_call>
    assert!(matches!(
        parse_qwen4_tool_calls(
            r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{broken}</tool_call>"#
        ),
        Err(Qwen4ToolParseError::MalformedJson(_))
    ));

    // Malformed: arguments is not an object
    assert!(matches!(
        parse_qwen4_tool_calls(
            r#"<tool_call>{"name":"nomos_ctl_budget","arguments":["x"]}</tool_call>"#
        ),
        Err(Qwen4ToolParseError::MissingArgumentsObject)
    ));

    // Malformed XML: duplicate parameter
    assert!(matches!(
        parse_qwen4_tool_calls(
            "<tool_call><function=nomos_ctl_budget><parameter=db_path>/a</parameter><parameter=db_path>/b</parameter></function></tool_call>"
        ),
        Err(Qwen4ToolParseError::DuplicateParameter(ref k)) if k == "db_path"
    ));

    // Malformed XML: unclosed parameter tag
    assert!(matches!(
        parse_qwen4_tool_calls(
            "<tool_call><function=nomos_ctl_budget><parameter=db_path>/a</function></tool_call>"
        ),
        Err(Qwen4ToolParseError::MalformedXml(_))
    ));

    // Grammar rejection: unknown tool
    let unknown_tool = parse_qwen4_tool_calls(
        r#"<tool_call>{"name":"rm_rf_root","arguments":{"path":"/"}}</tool_call>"#,
    )
    .expect("syntactically valid json call");
    assert!(matches!(
        validate_qwen4_tool_call(&unknown_tool[0], &grammar, &grounded, true),
        Err(Qwen4ToolParseError::UnknownTool(ref t)) if t == "rm_rf_root"
    ));

    // Grammar rejection: unknown parameter when additional_properties == false
    let unknown_param = parse_qwen4_tool_calls(
        r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3","sneaky_flag":1}}</tool_call>"#,
    )
    .expect("syntactically valid json call");
    assert!(matches!(
        validate_qwen4_tool_call(&unknown_param[0], &grammar, &grounded, true),
        Err(Qwen4ToolParseError::UnknownParameter { ref param, .. }) if param == "sneaky_flag"
    ));

    // Grammar rejection: wrong parameter type (non-integer string for Integer slot)
    let bad_type = parse_qwen4_tool_calls(
        "<tool_call><function=nomos_ctl_budget><parameter=db_path>/var/lib/nomos/offload.sqlite3</parameter><parameter=window_days>seven</parameter></function></tool_call>",
    )
    .expect("syntactically valid xml call");
    assert!(matches!(
        validate_qwen4_tool_call(&bad_type[0], &grammar, &grounded, true),
        Err(Qwen4ToolParseError::InvalidParameterType { ref param, .. }) if param == "window_days"
    ));

    // Preserves abstention: missing required slot -> AbstainMissingEvidence
    let missing_req = parse_qwen4_tool_calls(
        r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{}}</tool_call>"#,
    )
    .expect("empty args json");
    match validate_qwen4_tool_call(&missing_req[0], &grammar, &grounded, true)
        .expect("missing required yields abstention decision")
    {
        Qwen4ToolDecision::AbstainMissingEvidence {
            missing_or_ungrounded_slots,
            ..
        } => {
            assert_eq!(missing_or_ungrounded_slots, vec![String::from("db_path")]);
        }
        other => panic!("expected AbstainMissingEvidence, got {other:?}"),
    }

    // Preserves abstention: hallucinated/ungrounded required slot -> AbstainMissingEvidence
    let ungrounded_req = parse_qwen4_tool_calls(
        "<tool_call><function=nomos_ctl_budget><parameter=db_path>/etc/fabricated.sqlite3</parameter></function></tool_call>",
    )
    .expect("xml with fabricated path");
    match validate_qwen4_tool_call(&ungrounded_req[0], &grammar, &grounded, true)
        .expect("ungrounded required yields abstention decision")
    {
        Qwen4ToolDecision::AbstainMissingEvidence {
            missing_or_ungrounded_slots,
            ..
        } => {
            assert_eq!(missing_or_ungrounded_slots, vec![String::from("db_path")]);
        }
        other => panic!("expected AbstainMissingEvidence, got {other:?}"),
    }
}
