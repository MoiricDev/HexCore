#![forbid(unsafe_code)]

//! Room 1 black-box CLI oracle tests for Wave 12 Slice W12-3b:
//! - `hexcore cows gate --dialect <d> --input - --format json`
//! - `hexcore cows harvest --input - --format json`
//! - End-to-end Unix pipe `hexcore cows gate ... | hexcore cows harvest ...`
//! - `0 B` rollback telemetry (`rollback_bytes_copied == 0`) & deterministic exit `3` with `0 B` `stderr`
//! - Cryptographic verification of `SGNTSIG\0` `AssociativeSignature256` (`SkillEngram`) wire frames
//! - Strict sequential flag parsing (exit `2`), fail-closed lexical JSON (duplicate keys, `null`,
//!   wrong types, unknown keys, trailing garbage -> exit `2`), `EPIPE`-safe `256 KiB` stdin helper,
//!   `0 B` `stderr` on pipes, and `14/14` capability parity.

use std::io::Write as _;
use std::process::{Command, Output, Stdio};

use hexcore_app::{
    ASSOC_SIG_MAGIC, ASSOC_SIG_TOTAL_LEN, AssociativeDomain, Json, NOCTURNAL_CAPSULE_BUDGET_BYTES,
    decode_associative_signature,
};

fn hexcore_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hexcore")
}

/// EPIPE-safe CLI harness using a dedicated writer thread so large `> 64 KiB` stdin + stdout
/// pipes can never deadlock and early exit-2 `BrokenPipe` errors are handled deterministically.
fn run_cli(args: &[&str], stdin_bytes: Option<&[u8]>) -> Output {
    let mut cmd = Command::new(hexcore_bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn hexcore");
    let writer = stdin_bytes.map(|bytes| {
        let owned = bytes.to_vec();
        let mut handle = child.stdin.take().expect("stdin pipe");
        std::thread::spawn(move || {
            if let Err(err) = handle.write_all(&owned) {
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe,
                    "unexpected stdin write error: {err}"
                );
            }
            drop(handle);
        })
    });
    let output = child.wait_with_output().expect("wait hexcore");
    if let Some(handle) = writer {
        handle.join().expect("join stdin writer thread");
    }
    output
}

fn decode_hex_bytes(raw: &str) -> Vec<u8> {
    assert_eq!(raw.len() % 2, 0, "hex string must have even length");
    let mut out = Vec::with_capacity(raw.len() / 2);
    let (chunks, _) = raw.as_bytes().as_chunks::<2>();
    for chunk in chunks {
        let pair = std::str::from_utf8(chunk).expect("ascii hex");
        out.push(u8::from_str_radix(pair, 16).expect("valid hex byte"));
    }
    out
}

#[test]
fn cows_gate_and_harvest_pipe_end_to_end_across_qwen4_and_lfm_dialects() {
    let qwen4_tree = r#"{
        "prompt_corpus": "wave12-qwen4-cows-tree",
        "grounded_facts": ["src/lib.rs", "Cargo.toml"],
        "grammar": {
            "tools": [
                {
                    "name": "read_file",
                    "params": [
                        {"name": "path", "type": "string", "required": true},
                        {"name": "filter", "type": "string", "required": false}
                    ],
                    "additional_properties": false
                }
            ]
        },
        "nodes": [
            {
                "node_id": 0,
                "candidate_text": "Inspecting src/lib.rs",
                "tool_call_raw": "<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"src/lib.rs\"}}</tool_call>"
            },
            {
                "node_id": 1,
                "parent_id": 0,
                "candidate_text": "Inspecting Cargo.toml",
                "tool_call_raw": "<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"Cargo.toml\",\"filter\":\"hallucinated_opt\"}}</tool_call>"
            },
            {
                "node_id": 2,
                "parent_id": 0,
                "candidate_text": "Hallucinated path branch",
                "tool_call_raw": "<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"ghost/file.rs\"}}</tool_call>"
            }
        ]
    }"#;

    let gate_out = run_cli(
        &[
            "cows",
            "gate",
            "--dialect",
            "qwen4",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(qwen4_tree.as_bytes()),
    );
    assert_eq!(
        gate_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&gate_out.stderr)
    );
    assert!(
        gate_out.stderr.is_empty(),
        "expected 0 B stderr on pipe, got: {}",
        String::from_utf8_lossy(&gate_out.stderr)
    );

    let gate_doc =
        Json::parse(std::str::from_utf8(&gate_out.stdout).unwrap().trim()).expect("valid JSON");
    assert_eq!(gate_doc.field("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(
        gate_doc.field("status").and_then(Json::as_str),
        Some("committed")
    );
    assert_eq!(
        gate_doc
            .field("rollback_bytes_copied")
            .and_then(Json::as_u64),
        Some(0)
    );
    let commit_ids: Vec<u64> = gate_doc
        .field("commit_node_ids")
        .and_then(Json::as_array)
        .expect("commit_node_ids")
        .iter()
        .filter_map(Json::as_u64)
        .collect();
    assert_eq!(commit_ids, vec![0, 1]);
    let rejected = gate_doc
        .field("rejected_zero_copy")
        .and_then(Json::as_array)
        .expect("rejected_zero_copy");
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].field("node_id").and_then(Json::as_u64), Some(2));

    // Pipe `hexcore cows gate` stdout directly into `hexcore cows harvest --input - --format json`
    let harvest_out = run_cli(
        &["cows", "harvest", "--input", "-", "--format", "json"],
        Some(&gate_out.stdout),
    );
    assert_eq!(
        harvest_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&harvest_out.stderr)
    );
    assert!(harvest_out.stderr.is_empty(), "expected 0 B stderr");

    let harvest_doc =
        Json::parse(std::str::from_utf8(&harvest_out.stdout).unwrap().trim()).expect("valid JSON");
    assert_eq!(harvest_doc.field("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(
        harvest_doc.field("domain").and_then(Json::as_str),
        Some("SkillEngram")
    );
    assert_eq!(
        harvest_doc
            .field("target_capsule_format")
            .and_then(Json::as_str),
        Some("SGNTCAPS")
    );
    assert_eq!(
        harvest_doc
            .field("target_distill_mode")
            .and_then(Json::as_str),
        Some("ternary_hww")
    );
    assert_eq!(
        harvest_doc
            .field("rollback_bytes_copied")
            .and_then(Json::as_u64),
        Some(0)
    );
    assert_eq!(
        harvest_doc
            .field("within_capsule_budget")
            .and_then(Json::as_bool),
        Some(true)
    );
    assert!(
        harvest_doc
            .field("total_wire_bytes")
            .and_then(Json::as_u64)
            .expect("total_wire_bytes")
            < NOCTURNAL_CAPSULE_BUDGET_BYTES as u64
    );

    let records = harvest_doc
        .field("records")
        .and_then(Json::as_array)
        .expect("records");
    assert_eq!(records.len(), 1);
    let sig_obj = records[0].field("signature").expect("signature object");
    let wire_hex = sig_obj
        .field("sgntsig_hex")
        .and_then(Json::as_str)
        .expect("sgntsig_hex");
    let wire_bytes = decode_hex_bytes(wire_hex);
    assert_eq!(wire_bytes.len(), ASSOC_SIG_TOTAL_LEN);
    assert!(wire_bytes.starts_with(ASSOC_SIG_MAGIC));
    let decoded = decode_associative_signature(&wire_bytes).expect("valid SGNTSIG frame");
    assert_eq!(decoded.domain, AssociativeDomain::SkillEngram);
    let bits_json: Vec<u64> = sig_obj
        .field("bits_u64")
        .and_then(Json::as_array)
        .expect("bits_u64")
        .iter()
        .filter_map(Json::as_u64)
        .collect();
    assert_eq!(bits_json, decoded.bits.to_vec());

    // LFM dialect support
    let lfm_tree = r#"{
        "grounded_facts": ["src/main.rs"],
        "nodes": [
            {
                "node_id": 0,
                "candidate_text": "LFM grounded call",
                "tool_call_raw": "<|tool_call_start|>[read_file(path=\"src/main.rs\")]<|tool_call_end|>"
            }
        ]
    }"#;
    let lfm_out = run_cli(
        &[
            "cows",
            "gate",
            "--dialect",
            "lfm",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(lfm_tree.as_bytes()),
    );
    assert_eq!(lfm_out.status.code(), Some(0));
    assert!(lfm_out.stderr.is_empty());
}

#[test]
fn cows_gate_exits_3_with_zero_stderr_and_zero_copy_rollback_when_all_branches_ungrounded() {
    let all_bad = r#"{
        "prompt_corpus": "wave12-all-ungrounded",
        "grounded_facts": ["src/lib.rs"],
        "nodes": [
            {
                "node_id": 0,
                "candidate_text": "Hallucinated root call",
                "tool_call_raw": "{\"name\":\"read_file\",\"arguments\":{\"path\":\"/etc/shadow\"}}"
            },
            {
                "node_id": 1,
                "parent_id": 0,
                "candidate_text": "Child referencing src/lib.rs"
            }
        ]
    }"#;

    let out = run_cli(
        &[
            "cows",
            "gate",
            "--dialect",
            "json",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(all_bad.as_bytes()),
    );
    assert_eq!(out.status.code(), Some(3));
    assert!(
        out.stderr.is_empty(),
        "exit-3 rejection must emit 0 B stderr, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc = Json::parse(std::str::from_utf8(&out.stdout).unwrap().trim()).expect("valid JSON");
    assert_eq!(doc.field("ok").and_then(Json::as_bool), Some(false));
    assert_eq!(doc.field("status").and_then(Json::as_str), Some("rejected"));
    assert_eq!(
        doc.field("code").and_then(Json::as_str),
        Some("cows_all_branches_ungrounded")
    );
    assert_eq!(
        doc.field("rollback_bytes_copied").and_then(Json::as_u64),
        Some(0)
    );
    assert!(
        doc.field("commit_node_ids")
            .and_then(Json::as_array)
            .expect("commit_node_ids")
            .is_empty()
    );
    assert_eq!(
        doc.field("rejected_zero_copy")
            .and_then(Json::as_array)
            .map(<[_]>::len),
        Some(2)
    );

    // Exit-3 JSON pipes directly into `hexcore cows harvest` cleanly with exit 0 and 0 B stderr!
    let harvested = run_cli(
        &["cows", "harvest", "--input", "-", "--format", "json"],
        Some(&out.stdout),
    );
    assert_eq!(harvested.status.code(), Some(0));
    assert!(harvested.stderr.is_empty());
    let hdoc =
        Json::parse(std::str::from_utf8(&harvested.stdout).unwrap().trim()).expect("valid JSON");
    assert_eq!(
        hdoc.field("harvested_count").and_then(Json::as_u64),
        Some(2)
    );
}

#[test]
fn cows_enforces_strict_flags_fail_closed_lexical_json_epipe_and_14_capabilities() {
    // 1. Strict sequential flag parsing -> exit 2
    for bad_args in [
        vec!["cows"],
        vec!["cows", "bogus"],
        vec!["cows", "gate", "--bogus-flag"],
        vec!["cows", "harvest", "--bogus-flag"],
        vec!["cows", "gate", "--dialect"],
        vec!["cows", "gate", "--input"],
        vec!["cows", "gate", "--output"],
        vec!["cows", "gate", "--format"],
        vec!["cows", "harvest", "--seed"],
        vec!["cows", "harvest", "--seed", "not_a_u64"],
        vec!["cows", "gate", "--dialect", "unknown-vendor"],
        vec!["cows", "gate", "--format", "binary"],
        vec!["cows", "harvest", "--format", "binary"],
        vec!["cows", "gate", "--dialect", "json", "--dialect", "qwen4"],
        vec!["cows", "gate", "--format", "json", "--format", "text"],
        vec!["cows", "harvest", "--seed", "1", "--seed", "2"],
    ] {
        let out = run_cli(&bad_args, None);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}, got {:?}",
            out.status.code()
        );
    }

    // 2. Fail-closed lexical JSON on `cows gate`: duplicate keys, null, wrong types, unknown keys, trailing garbage, B=0, B=9
    let gate_invalid_payloads: &[(&str, &str)] = &[
        (
            "duplicate root key",
            r#"{"nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}],"nodes":[{"node_id":1,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "duplicate nested key",
            r#"{"nodes":[{"node_id":0,"node_id":1,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "null grounded_facts",
            r#"{"grounded_facts":null,"nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "null parent_id",
            r#"{"nodes":[{"node_id":0,"parent_id":null,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "wrong type node_id string",
            r#"{"nodes":[{"node_id":"0","candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "wrong type node_id negative",
            r#"{"nodes":[{"node_id":-1,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "unknown root key",
            r#"{"bogus":123,"nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "unknown node key",
            r#"{"nodes":[{"node_id":0,"candidate_text":"src/lib.rs","sneaky":true}]}"#,
        ),
        (
            "trailing garbage",
            r#"{"nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}]} trailing"#,
        ),
        ("truncated json", r#"{"nodes":[{"node_id":0"#),
        ("empty B=0", r#"{"nodes":[]}"#),
        (
            "conflicting dialect flag vs JSON",
            r#"{"dialect":"lfm","nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}]}"#,
        ),
        // BLOCKER-1 RFC 8259 lexical regressions
        (
            "leading zero 00",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":00,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "leading zero 01",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":01,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "negative zero node_id",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":-0,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "trailing decimal dot",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":1.,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "missing exponent digits",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":1e+,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "float overflow 1e999",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":1e999,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "raw tab control byte in string",
            "{\"grounded_facts\":[\"src/lib.rs\"],\"nodes\":[{\"node_id\":0,\"candidate_text\":\"src/lib.rs\tbad\"}]}",
        ),
        (
            "raw newline control byte in string",
            "{\"grounded_facts\":[\"src/lib.rs\"],\"nodes\":[{\"node_id\":0,\"candidate_text\":\"src/lib.rs\nbad\"}]}",
        ),
        (
            "unpaired high surrogate",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":0,"candidate_text":"src/lib.rs \uD800"}]}"#,
        ),
        (
            "unpaired low surrogate",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":0,"candidate_text":"src/lib.rs \uDC00"}]}"#,
        ),
        // BLOCKER-2 multi-root disconnected forest
        (
            "disconnected multi-root forest",
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":0,"candidate_text":"hallucinated"},{"node_id":1,"candidate_text":"src/lib.rs"}]}"#,
        ),
    ];
    for (label, payload) in gate_invalid_payloads {
        let out = run_cli(
            &[
                "cows",
                "gate",
                "--dialect",
                "json",
                "--input",
                "-",
                "--format",
                "json",
            ],
            Some(payload.as_bytes()),
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "cows gate must exit 2 on `{label}`, got {:?}",
            out.status.code()
        );
    }

    // 3. Fail-closed lexical JSON on `cows harvest`: duplicate keys, null, wrong types, unknown keys, trailing garbage, non-zero rollback_bytes_copied
    let harvest_invalid_payloads: &[(&str, &str)] = &[
        (
            "duplicate key",
            r#"{"rejected_zero_copy":[],"rejected_zero_copy":[]}"#,
        ),
        ("null rejected_zero_copy", r#"{"rejected_zero_copy":null}"#),
        ("null seed", r#"{"seed":null,"rejected_zero_copy":[]}"#),
        (
            "wrong type seed",
            r#"{"seed":"42","rejected_zero_copy":[]}"#,
        ),
        (
            "unknown root key",
            r#"{"unknown_key":true,"rejected_zero_copy":[]}"#,
        ),
        (
            "unknown branch key",
            r#"{"rejected_zero_copy":[{"node_id":1,"failure_reasons":["bad"],"extra":1}]}"#,
        ),
        (
            "non-zero rollback_bytes_copied",
            r#"{"rollback_bytes_copied":64,"rejected_zero_copy":[]}"#,
        ),
        ("trailing garbage", r#"{"rejected_zero_copy":[]} junk"#),
        (
            "conflicting seed CLI vs JSON",
            r#"{"seed":99,"rejected_zero_copy":[]}"#,
        ),
        // BLOCKER-3 strict evaluations[] validation
        (
            "unknown key in evaluations[]",
            r#"{"evaluations":[{"unknown_evil_key":123,"node_id":0,"depth":1,"dialect":"json","status":"committed"}],"rejected_zero_copy":[]}"#,
        ),
        (
            "wrong type in evaluations[]",
            r#"{"evaluations":[{"node_id":"WRONG_TYPE","depth":1,"dialect":"json","status":"committed"}],"rejected_zero_copy":[]}"#,
        ),
        (
            "invalid status in evaluations[]",
            r#"{"evaluations":[{"node_id":0,"depth":1,"dialect":"json","status":"bogus"}],"rejected_zero_copy":[]}"#,
        ),
        (
            "negative zero seed",
            r#"{"seed":-0,"rejected_zero_copy":[]}"#,
        ),
    ];
    for (label, payload) in harvest_invalid_payloads {
        let out = run_cli(
            &[
                "cows", "harvest", "--seed", "7", "--input", "-", "--format", "json",
            ],
            Some(payload.as_bytes()),
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "cows harvest must exit 2 on `{label}`, got {:?}",
            out.status.code()
        );
    }

    // 4. EPIPE-safe 256 KiB stdin to early-exit flag error -> exit 2 without panic
    let big_stdin = vec![b'x'; 256 * 1024];
    let epipe_gate = run_cli(&["cows", "gate", "--bogus-flag"], Some(&big_stdin));
    assert_eq!(epipe_gate.status.code(), Some(2));
    let epipe_harvest = run_cli(&["cows", "harvest", "--bogus-flag"], Some(&big_stdin));
    assert_eq!(epipe_harvest.status.code(), Some(2));

    // 5. `hexcore capabilities --format json` advertises all 14 capabilities
    let caps_out = run_cli(&["capabilities", "--format", "json"], None);
    assert_eq!(caps_out.status.code(), Some(0));
    assert!(caps_out.stderr.is_empty());
    let caps_doc =
        Json::parse(std::str::from_utf8(&caps_out.stdout).unwrap().trim()).expect("valid JSON");
    let caps = caps_doc
        .field("capabilities")
        .and_then(Json::as_array)
        .expect("capabilities array");
    assert_eq!(caps.len(), 14);
}
