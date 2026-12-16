#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for the 1:1 exhaustive, Unix-pipeable `hexcore` CLI.
//!
//! Verifies:
//! - `hexcore capabilities --format json|ndjson|text`
//! - `hexcore dialect {list,resolve,parse-tools}`
//! - `hexcore council grade --binary-sgnt` (canonical Signet `SGNTCOUN` wire framing) & JSON exit-3 rejection
//! - `hexcore warrant assess`, `hexcore reasoning step`, `hexcore voc evaluate`, `hexcore prefix plan`
//! - Carbon High checklist: unknown/dangling flags -> exit 2, malformed/trailing JSON -> exit 2,
//!   deterministic exit 3 with structured JSON on stdout, and zero stderr noise on clean pipes.

use std::io::Write as _;
use std::process::{Command, Output, Stdio};

use hexcore_app::{
    COUNCIL_RECEIPT_MAGIC, CouncilVerdict, Json, decode_teacher_council_receipt,
    verify_teacher_council_receipt,
};

fn hexcore_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hexcore")
}

fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(hexcore_bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn hexcore");
    if let Some(bytes) = stdin_bytes {
        let mut handle = child.stdin.take().expect("stdin pipe");
        if let Err(err) = handle.write_all(bytes)
            && err.kind() != std::io::ErrorKind::BrokenPipe
        {
            panic!("write stdin: {err}");
        }
        drop(handle);
    }
    child.wait_with_output().expect("wait hexcore")
}

#[test]
fn capabilities_command_emits_clean_json_ndjson_text_and_rejects_bogus_flags() {
    let out = run_cli(&["capabilities", "--format", "json"], None);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stderr.is_empty(),
        "unexpected stderr noise: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc =
        Json::parse(std::str::from_utf8(&out.stdout).expect("utf8").trim()).expect("valid JSON");
    assert_eq!(doc.field("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(doc.field("binary").and_then(Json::as_str), Some("hexcore"));
    let caps = doc
        .field("capabilities")
        .and_then(Json::as_array)
        .expect("capabilities array");
    assert!(caps.len() >= 12);

    let ndjson = run_cli(&["capabilities", "--format", "ndjson"], None);
    assert_eq!(ndjson.status.code(), Some(0));
    assert!(ndjson.stderr.is_empty());
    let lines: Vec<&str> = std::str::from_utf8(&ndjson.stdout)
        .expect("utf8")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(lines.len(), caps.len());
    for line in lines {
        assert!(Json::parse(line).is_ok());
    }

    let text = run_cli(&["capabilities", "--format", "text"], None);
    assert_eq!(text.status.code(), Some(0));
    assert!(text.stderr.is_empty());
    assert!(String::from_utf8_lossy(&text.stdout).contains("dialect-registry"));

    let bogus = run_cli(&["capabilities", "--bogus-flag"], None);
    assert_eq!(bogus.status.code(), Some(2));
}

#[test]
fn dialect_list_resolve_and_parse_tools_work_and_enforce_exit_codes() {
    let list_out = run_cli(&["dialect", "list", "--format", "json"], None);
    assert_eq!(list_out.status.code(), Some(0));
    assert!(list_out.stderr.is_empty());
    let list_doc = Json::parse(std::str::from_utf8(&list_out.stdout).unwrap().trim()).unwrap();
    let families: Vec<&str> = list_doc
        .field("dialects")
        .and_then(Json::as_array)
        .unwrap()
        .iter()
        .filter_map(|d| d.field("family_id").and_then(Json::as_str))
        .collect();
    assert!(families.contains(&"qwen4"));
    assert!(families.contains(&"lfm"));

    let resolve_out = run_cli(
        &[
            "dialect",
            "resolve",
            "--provider",
            "acumen-uds",
            "--model",
            "Qwen/Qwen4-35B-A3B",
            "--format",
            "json",
        ],
        None,
    );
    assert_eq!(resolve_out.status.code(), Some(0));
    assert!(resolve_out.stderr.is_empty());
    let res_doc = Json::parse(std::str::from_utf8(&resolve_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        res_doc.field("family_id").and_then(Json::as_str),
        Some("qwen4")
    );
    assert_eq!(
        res_doc.field("usable_input_tokens").and_then(Json::as_u64),
        Some(983_040)
    );

    let qwen_raw =
        br#"<tool_call>{"name":"read_file","arguments":{"path":"src/lib.rs"}}</tool_call>"#;
    let parse_ok = run_cli(
        &[
            "dialect",
            "parse-tools",
            "--dialect",
            "qwen4",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(qwen_raw),
    );
    assert_eq!(parse_ok.status.code(), Some(0));
    assert!(parse_ok.stderr.is_empty());
    let parsed_doc = Json::parse(std::str::from_utf8(&parse_ok.stdout).unwrap().trim()).unwrap();
    assert_eq!(parsed_doc.field("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(
        parsed_doc
            .field("calls")
            .and_then(Json::as_array)
            .map(<[_]>::len),
        Some(1)
    );

    let lfm_raw = br#"<|tool_call_start|>[read_file(path="src/lib.rs")]<|tool_call_end|>"#;
    let lfm_ok = run_cli(
        &[
            "dialect",
            "parse-tools",
            "--dialect",
            "lfm",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(lfm_raw),
    );
    assert_eq!(lfm_ok.status.code(), Some(0));
    assert!(lfm_ok.stderr.is_empty());

    // Malformed tool call returns exit 3 with structured JSON on stdout and empty stderr.
    let bad_tool = run_cli(
        &[
            "dialect",
            "parse-tools",
            "--dialect",
            "qwen4",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(b"<tool_call>unclosed"),
    );
    assert_eq!(bad_tool.status.code(), Some(3));
    assert!(bad_tool.stderr.is_empty());
    let rej = Json::parse(std::str::from_utf8(&bad_tool.stdout).unwrap().trim()).unwrap();
    assert_eq!(rej.field("ok").and_then(Json::as_bool), Some(false));
    assert_eq!(rej.field("status").and_then(Json::as_str), Some("rejected"));
}

#[test]
fn council_grade_emits_verifiable_binary_sgntcoun_and_handles_rejections() {
    let approved_req = r#"{
        "prompt_corpus": "wave11-council-prompt",
        "candidate_artifact": "wave11-council-candidate",
        "timestamp_ns": 1770000000000000001,
        "rules": {
            "grounded_facts": ["src/lib.rs"],
            "required_substrings": ["src/lib.rs"],
            "forbidden_substrings": ["/tmp/"],
            "expect_abstention": false,
            "min_approval_score_bps": 7000,
            "min_quorum": 2,
            "approval_threshold_bps": 6666
        },
        "traces": [
            {
                "teacher_id": "teacher-a",
                "model_revision": "teacher-a@r1",
                "reasoning_trace": "checked",
                "output_text": "Verified src/lib.rs",
                "tool_calls_raw": "<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"src/lib.rs\"}}</tool_call>",
                "claimed_facts": ["src/lib.rs"],
                "abstained": false
            },
            {
                "teacher_id": "teacher-b",
                "model_revision": "teacher-b@r1",
                "reasoning_trace": "checked",
                "output_text": "Inspected src/lib.rs",
                "tool_calls_raw": "<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"src/lib.rs\"}}</tool_call>",
                "claimed_facts": ["src/lib.rs"],
                "abstained": false
            }
        ]
    }"#;

    let bin_out = run_cli(
        &[
            "council",
            "grade",
            "--dialect",
            "qwen4",
            "--input",
            "-",
            "--binary-sgnt",
            "--output",
            "-",
        ],
        Some(approved_req.as_bytes()),
    );
    assert_eq!(bin_out.status.code(), Some(0));
    assert!(
        bin_out.stderr.is_empty(),
        "binary pipe emitted stderr: {}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    assert!(bin_out.stdout.starts_with(COUNCIL_RECEIPT_MAGIC));
    let receipt =
        decode_teacher_council_receipt(&bin_out.stdout).expect("decode SGNTCOUN from stdout");
    verify_teacher_council_receipt(&receipt).expect("verify SGNTCOUN from stdout");
    assert_eq!(receipt.final_verdict, CouncilVerdict::Approved);
    assert_eq!(receipt.votes.len(), 2);

    // Rejected council in JSON mode exits 3 with structured JSON on stdout and empty stderr.
    let rejected_req = r#"{
        "prompt_corpus": "wave11-council-prompt",
        "candidate_artifact": "wave11-council-candidate",
        "timestamp_ns": 1770000000000000002,
        "rules": {
            "grounded_facts": ["src/lib.rs"],
            "required_substrings": ["src/lib.rs"],
            "forbidden_substrings": ["/tmp/"],
            "expect_abstention": false,
            "min_approval_score_bps": 7000,
            "min_quorum": 2,
            "approval_threshold_bps": 6666
        },
        "traces": [
            {
                "teacher_id": "teacher-a",
                "model_revision": "teacher-a@r1",
                "reasoning_trace": "bad",
                "output_text": "Reading /tmp/bad",
                "claimed_facts": ["/tmp/bad"],
                "abstained": false
            },
            {
                "teacher_id": "teacher-b",
                "model_revision": "teacher-b@r1",
                "reasoning_trace": "bad",
                "output_text": "Reading /tmp/other",
                "claimed_facts": ["/tmp/other"],
                "abstained": false
            }
        ]
    }"#;
    let rej_out = run_cli(
        &["council", "grade", "--input", "-", "--format", "json"],
        Some(rejected_req.as_bytes()),
    );
    assert_eq!(rej_out.status.code(), Some(3));
    assert!(rej_out.stderr.is_empty());
    let rej_doc = Json::parse(std::str::from_utf8(&rej_out.stdout).unwrap().trim()).unwrap();
    assert_eq!(rej_doc.field("ok").and_then(Json::as_bool), Some(false));
    assert_eq!(
        rej_doc.field("status").and_then(Json::as_str),
        Some("rejected")
    );
}

#[test]
fn warrant_reasoning_voc_and_prefix_commands_and_strict_parse_gates() {
    // Warrant: warranted -> 0, indeterminate -> 3
    let w_ok = run_cli(
        &["warrant", "assess", "--input", "-", "--format", "json"],
        Some(
            br#"{"specs":[{"name":"path","requirement":"required"}],"args":[{"name":"path","value":"src/lib.rs"}],"grounded_facts":["src/lib.rs"]}"#,
        ),
    );
    assert_eq!(w_ok.status.code(), Some(0));
    assert!(w_ok.stderr.is_empty());

    let w_rej = run_cli(
        &["warrant", "assess", "--input", "-", "--format", "json"],
        Some(
            br#"{"specs":[{"name":"path","requirement":"required"}],"args":[{"name":"path","value":"hallucinated.rs"}],"grounded_facts":["src/lib.rs"]}"#,
        ),
    );
    assert_eq!(w_rej.status.code(), Some(3));
    assert!(w_rej.stderr.is_empty());
    let w_rej_doc = Json::parse(std::str::from_utf8(&w_rej.stdout).unwrap().trim()).unwrap();
    assert_eq!(w_rej_doc.field("ok").and_then(Json::as_bool), Some(false));
    assert_eq!(
        w_rej_doc.field("status").and_then(Json::as_str),
        Some("rejected")
    );

    // Reasoning step
    let r_ok = run_cli(
        &["reasoning", "step", "--input", "-", "--format", "json"],
        Some(br#"{"signals":[{"kind":"verifier_rejected","severe":false}]}"#),
    );
    assert_eq!(r_ok.status.code(), Some(0));
    assert!(r_ok.stderr.is_empty());
    let r_doc = Json::parse(std::str::from_utf8(&r_ok.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        r_doc.field("current_effort").and_then(Json::as_str),
        Some("high")
    );

    // VoC evaluate
    let v_ok = run_cli(
        &["voc", "evaluate", "--input", "-", "--format", "json"],
        Some(
            br#"{"steps":[{"top32_entropy_micronats":500000,"moe_router_dispersion_ppm":100000,"think_cycle_hamming_q16":32768,"gpu_power_mw":30000,"cpu_power_mw":10000,"step_duration_us":100000}],"warranted":true}"#,
        ),
    );
    assert_eq!(v_ok.status.code(), Some(0));
    assert!(v_ok.stderr.is_empty());
    let v_doc = Json::parse(std::str::from_utf8(&v_ok.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        v_doc.field("total_energy_uj").and_then(Json::as_u64),
        Some(4_000_000)
    );

    // Prefix plan
    let p_ok = run_cli(
        &["prefix", "plan", "--input", "-", "--format", "json"],
        Some(
            br#"{"operations":[{"op":"commit","zone1":"sys","zone2":"ctx","slot_id":1,"kv_epoch":4,"cached_prefix_tokens":256},{"op":"plan_restore","zone1":"sys","zone2":"ctx"}]}"#,
        ),
    );
    assert_eq!(p_ok.status.code(), Some(0));
    assert!(p_ok.stderr.is_empty());
    let p_doc = Json::parse(std::str::from_utf8(&p_ok.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        p_doc.field("occupied_slots").and_then(Json::as_u64),
        Some(1)
    );

    // Carbon High negative controls: malformed/trailing JSON -> exit 2, bogus/dangling flags -> exit 2
    for sub in [
        vec!["warrant", "assess", "--input", "-"],
        vec!["reasoning", "step", "--input", "-"],
        vec!["voc", "evaluate", "--input", "-"],
        vec!["prefix", "plan", "--input", "-"],
        vec!["council", "grade", "--input", "-"],
        vec!["dialect", "resolve", "--input", "-"],
        vec![
            "dialect",
            "parse-tools",
            "--dialect",
            "qwen4",
            "--input",
            "-",
        ],
    ] {
        let bad_json = run_cli(&sub, Some(br#"{"valid":true} trailing_garbage"#));
        assert_eq!(
            bad_json.status.code(),
            Some(2),
            "trailing JSON must exit 2 for {sub:?}"
        );
        let truncated = run_cli(&sub, Some(br#"{"truncated":"#));
        assert_eq!(
            truncated.status.code(),
            Some(2),
            "truncated JSON must exit 2 for {sub:?}"
        );
        let mut bogus_args = sub[..2].to_vec();
        bogus_args.push("--bogus-flag");
        let bogus = run_cli(&bogus_args, None);
        assert_eq!(
            bogus.status.code(),
            Some(2),
            "unknown flag must exit 2 for {bogus_args:?}"
        );
        let mut dangling_args = sub[..2].to_vec();
        dangling_args.push("--input");
        let dangling = run_cli(&dangling_args, None);
        assert_eq!(
            dangling.status.code(),
            Some(2),
            "dangling flag must exit 2 for {dangling_args:?}"
        );
    }
}

#[test]
fn large_stdin_to_early_exit_flag_error_tolerates_epipe_and_exits_2() {
    let payload = vec![b'x'; 256 * 1024];
    let out = run_cli(&["council", "grade", "--bogus-flag"], Some(&payload));
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn dialect_parse_tools_never_fails_open_on_malformed_or_missing_raw_json_envelopes() {
    // 1. Valid JSON envelope with grammar + grounded_facts rejects ungrounded path with exit 3.
    let valid_ungrounded = r#"{"raw":"<|tool_call_start|>[read_file(path=\"hallucinated.rs\")]<|tool_call_end|>","grammar":{"tools":[{"name":"read_file","params":[{"name":"path","type":"string","required":true}],"additional_properties":false}]},"grounded_facts":["src/lib.rs"]}"#;
    let rej = run_cli(
        &[
            "dialect",
            "parse-tools",
            "--dialect",
            "lfm",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(valid_ungrounded.as_bytes()),
    );
    assert_eq!(rej.status.code(), Some(3));
    assert!(rej.stderr.is_empty());
    let rej_doc = Json::parse(std::str::from_utf8(&rej.stdout).unwrap().trim()).unwrap();
    assert_eq!(
        rej_doc.field("code").and_then(Json::as_str),
        Some("tool_call_ungrounded")
    );

    // 2. Trailing garbage after JSON envelope MUST exit 2 (never drop grammar/grounded_facts and exit 0).
    let trailing_bypass = format!("{valid_ungrounded} trailing");
    let trailing_out = run_cli(
        &[
            "dialect",
            "parse-tools",
            "--dialect",
            "lfm",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(trailing_bypass.as_bytes()),
    );
    assert_eq!(trailing_out.status.code(), Some(2));

    // 3. Truncated JSON MUST exit 2 across qwen4, lfm, and json dialects.
    for dialect in ["qwen4", "lfm", "json"] {
        let trunc = run_cli(
            &[
                "dialect",
                "parse-tools",
                "--dialect",
                dialect,
                "--input",
                "-",
            ],
            Some(br#"{"truncated":"#),
        );
        assert_eq!(
            trunc.status.code(),
            Some(2),
            "truncated JSON must exit 2 for --dialect {dialect}"
        );
    }

    // 4. JSON object missing `raw` on non-json dialects MUST exit 2 (never scan unrelated string fields).
    let lfm_note = br#"{"note":"<|tool_call_start|>[read_file(path=\"a\")]<|tool_call_end|>"}"#;
    let lfm_missing = run_cli(
        &["dialect", "parse-tools", "--dialect", "lfm", "--input", "-"],
        Some(lfm_note),
    );
    assert_eq!(lfm_missing.status.code(), Some(2));

    let qwen_note =
        br#"{"note":"<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"a\"}}</tool_call>"}"#;
    let qwen_missing = run_cli(
        &[
            "dialect",
            "parse-tools",
            "--dialect",
            "qwen4",
            "--input",
            "-",
        ],
        Some(qwen_note),
    );
    assert_eq!(qwen_missing.status.code(), Some(2));

    // 5. Standalone JSON tool call still succeeds for `--dialect json`.
    let standalone_json = br#"{"name":"read_file","arguments":{"path":"src/lib.rs"}}"#;
    let json_ok = run_cli(
        &[
            "dialect",
            "parse-tools",
            "--dialect",
            "json",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(standalone_json),
    );
    assert_eq!(json_ok.status.code(), Some(0));
    assert!(json_ok.stderr.is_empty());
}
