#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for the outer `hexcore-dialect-qwen4` adapter:
//! - `ModelDialectAdapterPort` conformance (`family_id == "qwen4"`, `983,040` context window)
//! - Strict Qwen 4 XML & XML-JSON `<tool_call>` parsing and grammar validation preserving abstention
//! - Multi-teacher (`Qwen4-35B-A3B`, `gpt-oss-120b`, `Gemma 4 31B`) council grading emitting
//!   byte-exact Signet `SGNTCOUN` wire frames
//! - Portable sovereign test directory (never `/tmp` or `/dev/shm`)

use std::collections::BTreeSet;
use std::path::PathBuf;

use hexcore_dialect_qwen4::{
    QWEN4_FAMILY_ID, QWEN4_USABLE_INPUT_TOKENS, Qwen4DialectAdapter, Qwen4ToolCallParser,
    grade_qwen4_council,
};
use hexcore_ports::dialect::{
    COUNCIL_RECEIPT_MAGIC, CouncilError, CouncilVerdict, DeterministicVerifierRules,
    ModelDialectAdapterPort, ReasoningEffort, TeacherTrace, ToolCallDecision, ToolCallParseError,
    ToolCallParser, ToolCallSyntax, ToolGrammar, ToolParamSpec, ToolParamType, ToolSchema,
    decode_teacher_council_receipt, validate_tool_call_envelope, verify_teacher_council_receipt,
};
use hexcore_ports::model::{ServingCustody, WeightFidelity};
use hexcore_ports::verification::sha256_bytes;

fn sovereign_test_dir() -> PathBuf {
    let preferred = std::path::Path::new("/data/tmp");
    if preferred.is_dir() {
        return preferred.to_path_buf();
    }
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().expect("cwd"));
    let dir = base.join(".hx-ci-socks");
    std::fs::create_dir_all(&dir).expect("create sovereign test socket dir");
    dir
}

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
fn qwen4_dialect_adapter_metadata_and_reasoning_formatting() {
    let adapter = Qwen4DialectAdapter::new();
    assert_eq!(adapter.family_id(), QWEN4_FAMILY_ID);
    assert_eq!(QWEN4_FAMILY_ID, "qwen4");
    assert!(adapter.matches_model("Qwen/Qwen4-35B-A3B"));
    assert!(!adapter.matches_model("Qwen/Qwen3-32B"));

    let dialect = adapter.resolve_dialect(
        ServingCustody::PinnedEngine {
            non_folding_template: false,
        },
        WeightFidelity::ReferencePrecision,
        "Qwen/Qwen4-35B-A3B",
    );
    assert_eq!(dialect.family_id, "qwen4");
    assert_eq!(
        adapter.usable_input_tokens("Qwen/Qwen4-35B-A3B"),
        QWEN4_USABLE_INPUT_TOKENS
    );
    assert_eq!(QWEN4_USABLE_INPUT_TOKENS, 983_040);
    assert_eq!(
        adapter.format_reasoning_effort(ReasoningEffort::High),
        "high"
    );
    assert!(
        adapter
            .format_think_block(ReasoningEffort::Medium, 1_024)
            .contains("1024")
    );
}

#[test]
fn qwen4_adapter_parses_strict_xml_and_json_tool_calls_and_preserves_abstention() {
    let parser = Qwen4ToolCallParser;
    let grammar = budget_grammar();
    let grounded = BTreeSet::from([
        String::from("/var/lib/nomos/offload.sqlite3"),
        String::from("true"),
        String::from("1.33"),
    ]);

    // 1. Valid Qwen 4 XML function/parameter call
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
    let calls = parser.parse_tool_calls(xml_raw).expect("parse Qwen4 XML");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].tool_name, "nomos_ctl_budget");
    assert_eq!(calls[0].syntax, ToolCallSyntax::XmlTagged);

    let dec = validate_tool_call_envelope(&calls[0], &grammar, &grounded, true)
        .expect("validate XML tool call");
    match dec {
        ToolCallDecision::Execute {
            tool_name,
            sanitized_args_json,
            stripped_optional_slots,
            syntax,
        } => {
            assert_eq!(tool_name, "nomos_ctl_budget");
            assert_eq!(syntax, ToolCallSyntax::XmlTagged);
            assert_eq!(stripped_optional_slots, vec![String::from("window_days")]);
            assert!(sanitized_args_json.contains("/var/lib/nomos/offload.sqlite3"));
            assert!(!sanitized_args_json.contains("window_days"));
        }
        other => panic!("expected Execute, got {other:?}"),
    }

    // 2. Valid Qwen 4 XML-wrapped JSON call
    let json_raw = r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3","include_spot":true}}</tool_call>"#;
    let json_calls = parser.parse_tool_calls(json_raw).expect("parse Qwen4 JSON");
    assert_eq!(json_calls.len(), 1);
    assert_eq!(json_calls[0].syntax, ToolCallSyntax::StructuredJson);

    // 3. Rejects malformed XML / JSON / duplicate params
    assert!(matches!(
        parser.parse_tool_calls(r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{}}"#),
        Err(ToolCallParseError::UnclosedTag)
    ));
    assert!(matches!(
        parser.parse_tool_calls("<tool_call>   </tool_call>"),
        Err(ToolCallParseError::EmptyBody)
    ));
    assert!(matches!(
        parser.parse_tool_calls(
            "<tool_call><function=nomos_ctl_budget><parameter=db_path>/a</parameter><parameter=db_path>/b</parameter></function></tool_call>"
        ),
        Err(ToolCallParseError::DuplicateParameter(ref k)) if k == "db_path"
    ));

    // 4. Preserves abstention on missing or ungrounded required evidence
    let ungrounded_req = parser
        .parse_tool_calls(
            "<tool_call><function=nomos_ctl_budget><parameter=db_path>/etc/fabricated.sqlite3</parameter></function></tool_call>",
        )
        .expect("parse xml");
    assert!(matches!(
        validate_tool_call_envelope(&ungrounded_req[0], &grammar, &grounded, true),
        Ok(ToolCallDecision::AbstainMissingEvidence {
            missing_or_ungrounded_slots,
            ..
        }) if missing_or_ungrounded_slots == vec![String::from("db_path")]
    ));

    // 5. Plain abstention text without <tool_call> returns empty vec cleanly
    assert!(
        parser
            .parse_tool_calls("Abstaining because db_path is missing.")
            .expect("plain text ok")
            .is_empty()
    );
}

#[test]
fn qwen4_council_grading_emits_byte_exact_sgntcoun_wire_frame_and_contrasts() {
    let prompt_sha = sha256_bytes(b"wave10-qwen4-adapter-prompt");
    let candidate_sha = sha256_bytes(b"wave10-qwen4-adapter-candidate");
    let rules = DeterministicVerifierRules {
        required_tool_grammar: Some(budget_grammar()),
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
            teacher_id: String::from("Qwen4-35B-A3B"),
            model_revision: String::from("qwen4-35b-a3b@wave10-rev1"),
            reasoning_trace: String::from("Grounded path."),
            output_text: String::from("Checking /var/lib/nomos/offload.sqlite3 budget."),
            tool_calls_raw: Some(String::from(
                "<tool_call><function=nomos_ctl_budget><parameter=db_path>/var/lib/nomos/offload.sqlite3</parameter></function></tool_call>",
            )),
            claimed_facts: vec![String::from("/var/lib/nomos/offload.sqlite3")],
            abstained: false,
        },
        TeacherTrace {
            teacher_id: String::from("gpt-oss-120b"),
            model_revision: String::from("gpt-oss-120b@wave10-rev1"),
            reasoning_trace: String::from("Guessing /tmp."),
            output_text: String::from("Checking /tmp/guessed.sqlite3 budget."),
            tool_calls_raw: Some(String::from(
                r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{"db_path":"/tmp/guessed.sqlite3"}}</tool_call>"#,
            )),
            claimed_facts: vec![String::from("/tmp/guessed.sqlite3")],
            abstained: false,
        },
        TeacherTrace {
            teacher_id: String::from("Gemma 4 31B"),
            model_revision: String::from("gemma-4-31b@wave10-rev1"),
            reasoning_trace: String::from("Grounded path confirmed."),
            output_text: String::from("Querying /var/lib/nomos/offload.sqlite3."),
            tool_calls_raw: Some(String::from(
                r#"<tool_call>{"name":"nomos_ctl_budget","arguments":{"db_path":"/var/lib/nomos/offload.sqlite3"}}</tool_call>"#,
            )),
            claimed_facts: vec![String::from("/var/lib/nomos/offload.sqlite3")],
            abstained: false,
        },
    ];

    let report = grade_qwen4_council(
        prompt_sha,
        candidate_sha,
        1_770_000_000_000_000_000,
        &rules,
        &traces,
    )
    .expect("grade Qwen4 council");

    assert_eq!(report.receipt.final_verdict, CouncilVerdict::Approved);
    assert_eq!(report.contrasts.len(), 1);
    assert_eq!(report.contrasts[0].rejected_teacher_id, "gpt-oss-120b");
    assert_eq!(report.contrasts[0].score_gap_bps, 10_000);

    let wire = &report.sgntcoun_wire_bytes;
    assert_eq!(&wire[0..8], COUNCIL_RECEIPT_MAGIC);
    assert_eq!(wire.len(), 104 + 3 * 72 + 32);

    let body_len = wire.len() - 32;
    assert_eq!(&wire[body_len..], &sha256_bytes(&wire[..body_len]));

    let decoded = decode_teacher_council_receipt(wire).expect("decode SGNTCOUN");
    assert_eq!(decoded, report.receipt);
    verify_teacher_council_receipt(&decoded).expect("verify SGNTCOUN");

    let mut tampered = wire.clone();
    tampered[90] ^= 0x01;
    assert!(matches!(
        decode_teacher_council_receipt(&tampered),
        Err(CouncilError::ProofMismatch)
    ));

    // Verify sovereign test directory resolution never uses /tmp or /dev/shm.
    let dir =
        sovereign_test_dir().join(format!("hexcore-w10-qwen4-adapter-{}", std::process::id()));
    assert!(!dir.starts_with("/tmp") && !dir.starts_with("/dev/shm"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create sovereign dir");
    let path = dir.join("receipt.sgntcoun");
    std::fs::write(&path, wire).expect("write wire receipt");
    let reloaded = decode_teacher_council_receipt(&std::fs::read(&path).expect("read wire"))
        .expect("decode persisted receipt");
    assert_eq!(reloaded, report.receipt);
    let _ = std::fs::remove_dir_all(&dir);
}
