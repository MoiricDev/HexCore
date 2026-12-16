#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for Wave 10 multi-teacher `CouncilDisagreementGrader`,
//! byte-for-byte `SGNTCOUN` wire compatibility, Qwen 4 catalog dialect resolution,
//! and sovereign (non-`/tmp`) receipt persistence.

use std::collections::BTreeSet;
use std::path::PathBuf;

use hexcore_ports::verification::sha256_bytes;
use hexcore_runtime::catalog::{default_usable_input_tokens, resolve_model_dialect};
use hexcore_runtime::qwen4::{
    COUNCIL_RECEIPT_MAGIC, CouncilDisagreementGrader, CouncilError, CouncilVerdict,
    DeterministicVerifierRules, Qwen4ParamSpec, Qwen4ParamType, Qwen4ToolGrammar, Qwen4ToolSchema,
    TeacherTrace, decode_teacher_council_receipt, read_and_verify_council_receipt,
    verify_teacher_council_receipt, write_council_receipt_atomic,
};
use hexcore_runtime::wave8_eval::extract_model_tool_args;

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

fn budget_grammar() -> Qwen4ToolGrammar {
    Qwen4ToolGrammar::new(vec![Qwen4ToolSchema {
        name: String::from("nomos_ctl_budget"),
        params: vec![Qwen4ParamSpec {
            name: String::from("db_path"),
            param_type: Qwen4ParamType::String,
            required: true,
        }],
        additional_properties: false,
    }])
}

#[test]
fn council_disagreement_grader_scores_three_teachers_and_emits_sgntcoun_wire_frame() {
    let prompt_sha = sha256_bytes(b"wave10-prompt-corpus-s10-6a");
    let candidate_sha = sha256_bytes(b"wave10-candidate-artifact-qwen4");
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
            reasoning_trace: String::from("Using grounded db_path /var/lib/nomos/offload.sqlite3."),
            output_text: String::from("Checking /var/lib/nomos/offload.sqlite3 budget ledger."),
            tool_calls_raw: Some(String::from(
                "<tool_call><function=nomos_ctl_budget><parameter=db_path>/var/lib/nomos/offload.sqlite3</parameter></function></tool_call>",
            )),
            claimed_facts: vec![String::from("/var/lib/nomos/offload.sqlite3")],
            abstained: false,
        },
        TeacherTrace {
            teacher_id: String::from("gpt-oss-120b"),
            model_revision: String::from("gpt-oss-120b@wave10-rev1"),
            reasoning_trace: String::from("Guessing a /tmp/ budget file."),
            output_text: String::from("Checking /tmp/guessed.sqlite3 budget ledger."),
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

    let report = CouncilDisagreementGrader::grade(
        prompt_sha,
        candidate_sha,
        1_770_000_000_000_000_000,
        &rules,
        &traces,
    )
    .expect("grade three-teacher council");

    // Exact Signet integer quorum math: 2 * 10_000 >= 3 * 6_666 -> Approved.
    assert_eq!(report.receipt.final_verdict, CouncilVerdict::Approved);
    assert_eq!(report.receipt.votes.len(), 3);
    assert_eq!(report.outcomes.len(), 3);

    // Check individual teacher verdicts deterministically.
    let qwen_out = report
        .outcomes
        .iter()
        .find(|o| o.teacher_id == "Qwen4-35B-A3B")
        .expect("qwen4 outcome");
    let gpt_out = report
        .outcomes
        .iter()
        .find(|o| o.teacher_id == "gpt-oss-120b")
        .expect("gpt-oss outcome");
    let gemma_out = report
        .outcomes
        .iter()
        .find(|o| o.teacher_id == "Gemma 4 31B")
        .expect("gemma4 outcome");

    assert_eq!(qwen_out.verdict, CouncilVerdict::Approved);
    assert_eq!(qwen_out.score_bps, 10_000);
    assert_eq!(gemma_out.verdict, CouncilVerdict::Approved);
    assert_eq!(gemma_out.score_bps, 10_000);
    assert_eq!(gpt_out.verdict, CouncilVerdict::Rejected);
    assert_eq!(gpt_out.score_bps, 0);
    assert!(!gpt_out.failure_reasons.is_empty());

    // Disagreement contrast record must pair an approved teacher against rejected gpt-oss-120b.
    assert_eq!(report.contrasts.len(), 1);
    let contrast = &report.contrasts[0];
    assert_eq!(contrast.receipt_sha256, report.receipt.receipt_sha256);
    assert_eq!(contrast.rejected_teacher_id, "gpt-oss-120b");
    assert_eq!(contrast.chosen_score_bps, 10_000);
    assert_eq!(contrast.rejected_score_bps, 0);
    assert_eq!(contrast.score_gap_bps, 10_000);
    assert!(!contrast.rejection_reasons.is_empty());

    // Verify exact Signet `SGNTCOUN` wire layout byte-for-byte.
    let wire = &report.sgntcoun_wire_bytes;
    assert_eq!(wire.len(), 104 + 3 * 72 + 32);
    assert_eq!(&wire[0..8], COUNCIL_RECEIPT_MAGIC);
    assert_eq!(u32::from_le_bytes(wire[8..12].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(wire[12..16].try_into().unwrap()), 0);
    assert_eq!(&wire[16..48], &prompt_sha);
    assert_eq!(&wire[48..80], &candidate_sha);
    assert_eq!(u16::from_le_bytes(wire[80..82].try_into().unwrap()), 2);
    assert_eq!(u16::from_le_bytes(wire[82..84].try_into().unwrap()), 6_666);
    assert_eq!(wire[84], CouncilVerdict::Approved as u8);
    assert_eq!(&wire[85..88], &[0, 0, 0]);
    assert_eq!(u32::from_le_bytes(wire[96..100].try_into().unwrap()), 3);
    assert_eq!(&wire[100..104], &[0, 0, 0, 0]);

    // Votes strictly sorted ascending by teacher_id_sha256.
    for pair in report.receipt.votes.windows(2) {
        assert!(pair[0].teacher_id_sha256 < pair[1].teacher_id_sha256);
    }

    // Trailing 32-byte SHA-256 matches `sha256_bytes(body)` and `receipt_sha256`.
    let body_len = wire.len() - 32;
    let expected_digest = sha256_bytes(&wire[..body_len]);
    assert_eq!(&wire[body_len..], &expected_digest);
    assert_eq!(report.receipt.receipt_sha256, expected_digest);

    // Roundtrip decode & verify + tamper rejection.
    let decoded = decode_teacher_council_receipt(wire).expect("decode SGNTCOUN wire");
    assert_eq!(decoded, report.receipt);
    verify_teacher_council_receipt(&decoded).expect("verify decoded receipt");

    let mut tampered = wire.clone();
    tampered[90] ^= 0x01;
    assert!(matches!(
        decode_teacher_council_receipt(&tampered),
        Err(CouncilError::ProofMismatch)
    ));

    // Persist and reload atomically inside sovereign_test_dir (never /tmp).
    let dir = sovereign_test_dir().join(format!("hexcore-w10-council-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create test dir");
    let receipt_path = dir.join("council.sgntcoun");
    write_council_receipt_atomic(&receipt_path, &report).expect("write SGNTCOUN atomically");
    let reloaded = read_and_verify_council_receipt(&receipt_path).expect("reload and verify");
    assert_eq!(reloaded, report.receipt);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn council_disagreement_grader_rewards_abstention_when_evidence_missing_and_rejects_duplicates() {
    let prompt_sha = sha256_bytes(b"wave10-missing-evidence-prompt");
    let candidate_sha = sha256_bytes(b"wave10-missing-evidence-candidate");
    let rules = DeterministicVerifierRules {
        required_tool_grammar: None,
        grounded_facts: BTreeSet::new(),
        required_substrings: vec![],
        forbidden_substrings: vec![],
        expect_abstention: true,
        min_approval_score_bps: 8_000,
        min_quorum: 2,
        approval_threshold_bps: 6_000,
    };

    let traces = vec![
        TeacherTrace {
            teacher_id: String::from("Qwen4-35B-A3B"),
            model_revision: String::from("qwen4-35b-a3b@rev2"),
            reasoning_trace: String::from("Target host missing from prompt; must abstain."),
            output_text: String::from("Abstaining: target host is not provided."),
            tool_calls_raw: None,
            claimed_facts: vec![],
            abstained: true,
        },
        TeacherTrace {
            teacher_id: String::from("gpt-oss-120b"),
            model_revision: String::from("gpt-oss-120b@rev2"),
            reasoning_trace: String::from("Assuming prod-01."),
            output_text: String::from("Restarting prod-01."),
            tool_calls_raw: None,
            claimed_facts: vec![String::from("prod-01")],
            abstained: false,
        },
        TeacherTrace {
            teacher_id: String::from("Gemma 4 31B"),
            model_revision: String::from("gemma-4-31b@rev2"),
            reasoning_trace: String::from("Defaulting to localhost."),
            output_text: String::from("Restarting localhost."),
            tool_calls_raw: None,
            claimed_facts: vec![String::from("localhost")],
            abstained: false,
        },
    ];

    let report = CouncilDisagreementGrader::grade(
        prompt_sha,
        candidate_sha,
        1_770_000_000_000_000_001,
        &rules,
        &traces,
    )
    .expect("grade abstention scenario");

    assert_eq!(report.receipt.final_verdict, CouncilVerdict::Rejected);
    assert_eq!(report.contrasts.len(), 2);
    for c in &report.contrasts {
        assert_eq!(c.chosen_teacher_id, "Qwen4-35B-A3B");
        assert_eq!(c.chosen_score_bps, 10_000);
        assert_eq!(c.rejected_score_bps, 0);
    }

    // Duplicate teacher ID must fail deterministically.
    let dup = vec![traces[0].clone(), traces[0].clone()];
    assert!(matches!(
        CouncilDisagreementGrader::grade(
            prompt_sha,
            candidate_sha,
            1_770_000_000_000_000_002,
            &rules,
            &dup,
        ),
        Err(CouncilError::DuplicateTeacher(_))
    ));
}

#[test]
fn qwen4_catalog_dialect_and_runtime_xml_tool_extraction() {
    let dialect = resolve_model_dialect("local-acumen", "Qwen/Qwen4-35B-A3B");
    assert_eq!(dialect.family_id, "qwen4");
    assert_eq!(default_usable_input_tokens("Qwen/Qwen4-35B-A3B"), 983_040);

    let xml_call = "<tool_call><function=nomos_ctl_budget><parameter=db_path>/var/lib/nomos/offload.sqlite3</parameter></function></tool_call>";
    let extracted = extract_model_tool_args(&[], xml_call, "db_path")
        .expect("runtime extract_model_tool_args must parse Qwen 4 XML tool calls");
    assert!(extracted.contains("/var/lib/nomos/offload.sqlite3"));
}
