#![forbid(unsafe_code)]

//! Room 1 black-box CLI oracle tests for `hexcore cows online-loop` and upfront
//! Carbon High CLI hardening across all composable `hexcore` subcommands:
//! - End-to-end `hexcore cows online-loop` across `qwen4`, `lfm`, and `json` dialects
//!   with `0 B` `stderr` on pipes, verified `SGNTSIG\0` harvest frames, verified `SGNTCAPS`
//!   wire frames, `1-uop` `HWW` budget enforcement (`<= 8,192 B` / `<= 4,096` uops),
//!   strict grounded-fact conservation, and Turn-2 first-try warrant pass
//! - Deterministic exit `3` (`0 B` `stderr`) on domain/budget/conservation/OOM rejections
//! - Strict exit `2` hardening: JSON `null`, `-0`/`-0.0`/`-1e-60` float underflow,
//!   leading-zero/`+` CLI numerics, duplicate & unicode-escaped keys, unknown keys,
//!   duplicate/dangling `--` flags, `--input`/CLI override smuggling, `EPIPE`-safe
//!   `256 KiB` stdin, and `15/15` capability parity.

use std::io::Write as _;
use std::process::{Command, Output, Stdio};

use hexcore_app::{
    ASSOC_SIG_MAGIC, ASSOC_SIG_TOTAL_LEN, AssociativeDomain, CAPSULE_TOTAL_LEN,
    COWS_DEFAULT_SIMHASH_SEED, Json, SkillCapsule, VSA_WORDS, decode_associative_signature,
    encode_skill_capsule, sha256_digest,
};

fn hexcore_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hexcore")
}

/// EPIPE-safe CLI harness using a dedicated stdin writer thread so large `> 64 KiB`
/// pipes never deadlock and early exit-2 `BrokenPipe` errors are tolerated deterministically.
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

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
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

fn sample_capsule_hex() -> (String, String) {
    let capsule = SkillCapsule {
        version: 1,
        flags: 0,
        base_tensor_sha256: sha256_digest(b"cli-base-tensor"),
        tier_manifest_sha256: sha256_digest(b"cli-tier-manifest"),
        lora_sha256: sha256_digest(b"cli-hww-capsule-e2"),
        vsa_seed: COWS_DEFAULT_SIMHASH_SEED,
        domain_id: sha256_digest(b"cli-skill-engram"),
        sample_count: 8,
        hamming_threshold_q16: 12_000,
        centroid: [0x1122_3344_5566_7788u64; VSA_WORDS],
    };
    let wire = encode_skill_capsule(&capsule).expect("encode SGNTCAPS");
    assert_eq!(wire.len(), CAPSULE_TOTAL_LEN);
    let sha = hex_encode(&sha256_digest(&wire));
    (hex_encode(&wire), sha)
}

fn valid_online_loop_json(wire_hex: &str, sha_hex: &str) -> String {
    format!(
        r#"{{
            "prompt_corpus": "online-nocturnal-cli-test",
            "turn1": {{
                "grounded_facts": ["src/lib.rs", "Cargo.toml"],
                "grammar": {{
                    "tools": [
                        {{
                            "name": "read_file",
                            "params": [
                                {{"name": "path", "type": "string", "required": true}},
                                {{"name": "filter", "type": "string", "required": false}}
                            ],
                            "additional_properties": false
                        }}
                    ]
                }},
                "nodes": [
                    {{
                        "node_id": 0,
                        "candidate_text": "Inspecting src/lib.rs",
                        "tool_call_raw": "<tool_call>{{\"name\":\"read_file\",\"arguments\":{{\"path\":\"src/lib.rs\"}}}}</tool_call>"
                    }},
                    {{
                        "node_id": 1,
                        "parent_id": 0,
                        "candidate_text": "Inspecting Cargo.toml",
                        "tool_call_raw": "<tool_call>{{\"name\":\"read_file\",\"arguments\":{{\"path\":\"Cargo.toml\",\"filter\":\"ungrounded_opt\"}}}}</tool_call>"
                    }},
                    {{
                        "node_id": 2,
                        "parent_id": 0,
                        "candidate_text": "Hallucinated branch",
                        "tool_call_raw": "<tool_call>{{\"name\":\"read_file\",\"arguments\":{{\"path\":\"ghost/secret.rs\"}}}}</tool_call>"
                    }}
                ]
            }},
            "capsule_transition": {{
                "prev_epoch": 1,
                "new_epoch": 2,
                "capsule_sha256": "{sha_hex}",
                "code_bytes": 7200,
                "uop_count": 3600,
                "uops_per_op": 1,
                "capsule_wire_hex": "{wire_hex}"
            }},
            "turn2": {{
                "grounded_facts": ["src/lib.rs", "Cargo.toml"],
                "grammar": {{
                    "tools": [
                        {{
                            "name": "read_file",
                            "params": [
                                {{"name": "path", "type": "string", "required": true}},
                                {{"name": "filter", "type": "string", "required": false}}
                            ],
                            "additional_properties": false
                        }}
                    ]
                }},
                "nodes": [
                    {{
                        "node_id": 0,
                        "candidate_text": "Sharpened src/lib.rs call",
                        "tool_call_raw": "<tool_call>{{\"name\":\"read_file\",\"arguments\":{{\"path\":\"src/lib.rs\"}}}}</tool_call>"
                    }},
                    {{
                        "node_id": 1,
                        "parent_id": 0,
                        "candidate_text": "Sharpened Cargo.toml call",
                        "tool_call_raw": "<tool_call>{{\"name\":\"read_file\",\"arguments\":{{\"path\":\"Cargo.toml\"}}}}</tool_call>"
                    }}
                ]
            }}
        }}"#
    )
}

#[test]
fn cows_online_loop_succeeds_across_qwen4_and_lfm_with_zero_stderr_and_verified_sgntsig() {
    let (wire_hex, sha_hex) = sample_capsule_hex();
    let payload = valid_online_loop_json(&wire_hex, &sha_hex);

    let out = run_cli(
        &[
            "cows",
            "online-loop",
            "--dialect",
            "qwen4",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(payload.as_bytes()),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        out.stderr.is_empty(),
        "expected 0 B stderr on pipe, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let doc = Json::parse(std::str::from_utf8(&out.stdout).unwrap().trim()).expect("valid JSON");
    assert_eq!(doc.field("ok").and_then(Json::as_bool), Some(true));
    assert_eq!(
        doc.field("status").and_then(Json::as_str),
        Some("sharpened")
    );
    assert_eq!(
        doc.field("rollback_bytes_copied").and_then(Json::as_u64),
        Some(0)
    );
    assert_eq!(
        doc.field("grounded_facts_conserved")
            .and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        doc.field("turn2_first_try_passed").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(doc.field("turn1_max_depth").and_then(Json::as_u64), Some(2));
    assert_eq!(doc.field("turn2_max_depth").and_then(Json::as_u64), Some(2));

    let harvest = doc.field("harvest").expect("harvest object");
    assert_eq!(
        harvest.field("harvested_count").and_then(Json::as_u64),
        Some(1)
    );
    let records = harvest
        .field("records")
        .and_then(Json::as_array)
        .expect("records");
    assert_eq!(records.len(), 1);
    let sgntsig_hex = records[0]
        .field("signature")
        .and_then(|s| s.field("sgntsig_hex"))
        .and_then(Json::as_str)
        .expect("sgntsig_hex");
    let wire_bytes = decode_hex_bytes(sgntsig_hex);
    assert_eq!(wire_bytes.len(), ASSOC_SIG_TOTAL_LEN);
    assert!(wire_bytes.starts_with(ASSOC_SIG_MAGIC));
    let decoded = decode_associative_signature(&wire_bytes).expect("valid SGNTSIG");
    assert_eq!(decoded.domain, AssociativeDomain::SkillEngram);

    let capsule = doc
        .field("capsule_transition")
        .expect("capsule_transition object");
    assert_eq!(capsule.field("prev_epoch").and_then(Json::as_u64), Some(1));
    assert_eq!(capsule.field("new_epoch").and_then(Json::as_u64), Some(2));
    assert_eq!(
        capsule.field("wire_verified").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        capsule.field("within_hww_budget").and_then(Json::as_bool),
        Some(true)
    );

    // LFM dialect end-to-end
    let lfm_payload = format!(
        r#"{{
            "turn1": {{
                "grounded_facts": ["src/main.rs"],
                "nodes": [
                    {{"node_id": 0, "candidate_text": "LFM grounded", "tool_call_raw": "<|tool_call_start|>[read_file(path=\"src/main.rs\")]<|tool_call_end|>"}},
                    {{"node_id": 1, "parent_id": 0, "candidate_text": "LFM bad", "tool_call_raw": "<|tool_call_start|>[read_file(path=\"bad.rs\")]<|tool_call_end|>"}}
                ]
            }},
            "capsule_transition": {{
                "prev_epoch": 10,
                "new_epoch": 11,
                "capsule_sha256": "{sha_hex}",
                "code_bytes": 4096,
                "uop_count": 2048,
                "uops_per_op": 1
            }},
            "turn2": {{
                "grounded_facts": ["src/main.rs"],
                "nodes": [
                    {{"node_id": 0, "candidate_text": "LFM sharpened", "tool_call_raw": "<|tool_call_start|>[read_file(path=\"src/main.rs\")]<|tool_call_end|>"}}
                ]
            }}
        }}"#
    );
    let lfm_out = run_cli(
        &[
            "cows",
            "online-loop",
            "--dialect",
            "lfm",
            "--input",
            "-",
            "--format",
            "json",
        ],
        Some(lfm_payload.as_bytes()),
    );
    assert_eq!(lfm_out.status.code(), Some(0));
    assert!(lfm_out.stderr.is_empty());
}

#[test]
fn cows_online_loop_exits_3_with_zero_stderr_on_domain_budget_conservation_and_oom_rejections() {
    let (wire_hex, sha_hex) = sample_capsule_hex();
    let valid_t1 = r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}]}"#;
    let valid_t2 = r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}]}"#;

    let mut flipped_wire = wire_hex.clone();
    flipped_wire.replace_range(40..42, "ff");
    if flipped_wire == wire_hex {
        flipped_wire.replace_range(40..42, "00");
    }

    let cases: Vec<(&str, String, &str)> = vec![
        (
            "bushy depth 5 > 4",
            format!(
                r#"{{"turn1":{{"grounded_facts":["src/lib.rs"],"nodes":[{{"node_id":0,"candidate_text":"src/lib.rs"}},{{"node_id":1,"parent_id":0,"candidate_text":"src/lib.rs"}},{{"node_id":2,"parent_id":1,"candidate_text":"src/lib.rs"}},{{"node_id":3,"parent_id":2,"candidate_text":"src/lib.rs"}},{{"node_id":4,"parent_id":3,"candidate_text":"src/lib.rs"}}]}},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512}},"turn2":{valid_t2}}}"#
            ),
            "cows_bushy_depth_exceeded",
        ),
        (
            "non-monotonic epoch",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":5,"new_epoch":5,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_epoch_not_monotonic",
        ),
        (
            "2-uop addressing rejected",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512,"uops_per_op":2}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_invalid_uops_per_op",
        ),
        (
            "code_bytes > 8192",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":8193,"uop_count":512}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_code_budget_exceeded",
        ),
        (
            "hostile u64::MAX code_bytes OOM pre-alloc guard",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":18446744073709551615,"uop_count":512}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_code_budget_exceeded",
        ),
        (
            "uop_count > 4096",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":4097}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_uop_budget_exceeded",
        ),
        (
            "hostile u64::MAX uop_count OOM pre-alloc guard",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":18446744073709551615}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_uop_budget_exceeded",
        ),
        (
            "all-zero capsule_sha256",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"0000000000000000000000000000000000000000000000000000000000000000","code_bytes":1024,"uop_count":512}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_sha256_invalid",
        ),
        (
            "corrupted SGNTCAPS wire frame",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512,"capsule_wire_hex":"{flipped_wire}"}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_wire_invalid",
        ),
        (
            "valid SGNTCAPS wire frame with mismatched sha256",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"1111111111111111111111111111111111111111111111111111111111111111","code_bytes":1024,"uop_count":512,"capsule_wire_hex":"{wire_hex}"}},"turn2":{valid_t2}}}"#
            ),
            "hww_capsule_sha256_mismatch",
        ),
        (
            "grounded facts fabricated in Turn 2",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512}},"turn2":{{"grounded_facts":["src/lib.rs","fabricated.rs"],"nodes":[{{"node_id":0,"candidate_text":"src/lib.rs"}}]}}}}"#
            ),
            "grounded_facts_not_conserved",
        ),
        (
            "grounded facts dropped in Turn 2",
            format!(
                r#"{{"turn1":{{"grounded_facts":["src/lib.rs","Cargo.toml"],"nodes":[{{"node_id":0,"candidate_text":"src/lib.rs"}}]}},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512}},"turn2":{valid_t2}}}"#
            ),
            "grounded_facts_not_conserved",
        ),
        (
            "Turn 2 ungrounded branch fails first-try pass",
            format!(
                r#"{{"turn1":{valid_t1},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512}},"turn2":{{"grounded_facts":["src/lib.rs"],"nodes":[{{"node_id":0,"candidate_text":"src/lib.rs"}},{{"node_id":1,"parent_id":0,"candidate_text":"hallucinated"}}]}}}}"#
            ),
            "turn2_first_try_warrant_failed",
        ),
    ];

    for (label, payload, expected_code) in cases {
        let out = run_cli(
            &[
                "cows",
                "online-loop",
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
            Some(3),
            "expected exit 3 on `{label}`, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "exit-3 rejection `{label}` must emit 0 B stderr, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc = Json::parse(std::str::from_utf8(&out.stdout).unwrap().trim())
            .expect("valid rejection JSON");
        assert_eq!(doc.field("ok").and_then(Json::as_bool), Some(false));
        assert_eq!(doc.field("status").and_then(Json::as_str), Some("rejected"));
        assert_eq!(
            doc.field("code").and_then(Json::as_str),
            Some(expected_code),
            "code mismatch for `{label}`"
        );
    }
}

#[test]
fn carbon_high_hardening_rejects_null_neg_zero_underflow_flags_smuggling_and_verifies_15_caps() {
    let (_, sha_hex) = sample_capsule_hex();

    // 1. Duplicate flags, dangling `--`, `--flag` value swallowing, leading-zero/`+` CLI numerics -> exit 2
    for bad_args in [
        vec!["cows", "online-loop", "--bogus-flag"],
        vec!["cows", "online-loop", "--"],
        vec!["cows", "online-loop", "--input", "--"],
        vec!["cows", "online-loop", "--output", "--"],
        vec!["cows", "online-loop", "--dialect", "--format"],
        vec!["cows", "online-loop", "--format", "binary"],
        vec![
            "cows",
            "online-loop",
            "--dialect",
            "json",
            "--dialect",
            "json",
        ],
        vec!["cows", "online-loop", "--seed", "1", "--seed", "1"],
        vec!["cows", "online-loop", "--seed", "+7"],
        vec!["cows", "online-loop", "--seed", "07"],
        vec!["cows", "online-loop", "--seed", "00"],
        vec!["cows", "online-loop", "--seed", "-0"],
        vec!["cows", "harvest", "--seed", "+7"],
        vec!["cows", "harvest", "--seed", "07"],
        vec!["cows", "harvest", "--seed", "00"],
        vec!["cows", "harvest", "--input", "--"],
        vec!["cows", "gate", "--input", "--"],
        vec!["cows", "gate", "--output", "--"],
        vec!["capabilities", "--format", "json", "--format", "json"],
        vec!["capabilities", "--output", "--"],
        vec!["dialect", "list", "--format", "json", "--format", "json"],
        vec!["dialect", "resolve", "--model", "a", "--model", "b"],
        vec!["dialect", "resolve", "--input", "--"],
        vec![
            "dialect",
            "parse-tools",
            "--dialect",
            "json",
            "--dialect",
            "json",
        ],
        vec!["council", "grade", "--binary-sgnt", "--binary-sgnt"],
        vec!["council", "grade", "--input", "--"],
        vec!["warrant", "assess", "--format", "json", "--format", "json"],
        vec!["warrant", "assess", "--input", "--"],
        vec!["reasoning", "step", "--output", "--"],
        vec!["voc", "evaluate", "--format", "json", "--format", "json"],
        vec!["prefix", "plan", "--input", "--"],
    ] {
        let out = run_cli(&bad_args, None);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad_args:?}, got {:?}",
            out.status.code()
        );
    }

    // 2. Hostile JSON on `cows online-loop`: null, -0/-0.0/-1e-60/-1e-400, duplicate/unicode keys,
    //    unknown keys, CLI override smuggling -> exit 2
    let base_t = r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":0,"candidate_text":"src/lib.rs"}]}"#;
    let base_cap = format!(
        r#"{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512}}"#
    );
    let online_loop_bad_json: Vec<(&str, String)> = vec![
        (
            "null seed",
            format!(
                r#"{{"seed":null,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "neg zero seed",
            format!(
                r#"{{"seed":-0,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "neg zero float",
            format!(
                r#"{{"seed":-0.0,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "neg float underflow -1e-60",
            format!(
                r#"{{"seed":-1e-60,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "neg float underflow -1e-400",
            format!(
                r#"{{"seed":-1e-400,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "unicode-escaped duplicate key",
            format!(
                r#"{{"seed":7,"\u0073eed":7,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "unknown root key",
            format!(
                r#"{{"smuggled":123,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "unknown capsule_transition key",
            format!(
                r#"{{"turn1":{base_t},"capsule_transition":{{"prev_epoch":1,"new_epoch":2,"capsule_sha256":"{sha_hex}","code_bytes":1024,"uop_count":512,"evil":true}},"turn2":{base_t}}}"#
            ),
        ),
        (
            "conflicting dialect CLI vs JSON",
            format!(
                r#"{{"dialect":"lfm","turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
        (
            "conflicting seed CLI vs JSON",
            format!(
                r#"{{"seed":99,"turn1":{base_t},"capsule_transition":{base_cap},"turn2":{base_t}}}"#
            ),
        ),
    ];

    for (label, payload) in online_loop_bad_json {
        let out = run_cli(
            &[
                "cows",
                "online-loop",
                "--dialect",
                "json",
                "--seed",
                "7",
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
            "online-loop must exit 2 on `{label}`, got {:?}",
            out.status.code()
        );
    }

    // 3. Float underflow -1e-60 in `cows gate` / `cows harvest` and JSON `null`/unknown keys/smuggling
    //    across earlier composable commands -> exit 2
    for (label, args, payload) in [
        (
            "cows gate -1e-60",
            vec!["cows", "gate", "--dialect", "json", "--input", "-"],
            r#"{"grounded_facts":["src/lib.rs"],"nodes":[{"node_id":-1e-60,"candidate_text":"src/lib.rs"}]}"#,
        ),
        (
            "cows harvest -1e-60 in evaluations",
            vec!["cows", "harvest", "--input", "-"],
            r#"{"rejected_zero_copy":[],"evaluations":[{"node_id":0,"depth":1,"dialect":"json","status":"committed","sanitized_args_json":{"x":-1e-60}}]}"#,
        ),
        (
            "warrant assess null & unknown key",
            vec!["warrant", "assess", "--input", "-"],
            r#"{"specs":[{"name":"p","requirement":"required"}],"args":[{"name":"p","value":"a"}],"grounded_facts":null,"extra":1}"#,
        ),
        (
            "reasoning step unknown key",
            vec!["reasoning", "step", "--input", "-"],
            r#"{"signals":[{"kind":"verifier_passed"}],"evil":1}"#,
        ),
        (
            "voc evaluate null",
            vec!["voc", "evaluate", "--input", "-"],
            r#"{"steps":[],"warranted":null}"#,
        ),
        (
            "prefix plan unknown key",
            vec!["prefix", "plan", "--input", "-"],
            r#"{"operations":[],"smuggled":1}"#,
        ),
        (
            "dialect resolve CLI override smuggling with --input",
            vec!["dialect", "resolve", "--input", "-", "--model", "foo"],
            r#"{"model":123,"evil":true}"#,
        ),
        (
            "dialect parse-tools conflicting dialect",
            vec!["dialect", "parse-tools", "--dialect", "lfm", "--input", "-"],
            r#"{"dialect":"qwen4","raw":"<tool_call>{\"name\":\"read_file\",\"arguments\":{\"path\":\"a\"}}</tool_call>"}"#,
        ),
    ] {
        let out = run_cli(&args, Some(payload.as_bytes()));
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 on `{label}`, got {:?}",
            out.status.code()
        );
    }

    // 4. EPIPE-safe 256 KiB stdin to early-exit flag error -> exit 2
    let big_stdin = vec![b'x'; 256 * 1024];
    let epipe = run_cli(&["cows", "online-loop", "--bogus-flag"], Some(&big_stdin));
    assert_eq!(epipe.status.code(), Some(2));

    // 5. `hexcore capabilities --format json` advertises all 15 capabilities with 0 B stderr
    let caps_out = run_cli(&["capabilities", "--format", "json"], None);
    assert_eq!(caps_out.status.code(), Some(0));
    assert!(caps_out.stderr.is_empty());
    let caps_doc =
        Json::parse(std::str::from_utf8(&caps_out.stdout).unwrap().trim()).expect("valid JSON");
    let caps = caps_doc
        .field("capabilities")
        .and_then(Json::as_array)
        .expect("capabilities array");
    assert_eq!(caps.len(), 15);
    assert!(caps.iter().any(|c| {
        c.field("id").and_then(Json::as_str) == Some("online-nocturnal-self-sharpening")
            && c.field("cli_command").and_then(Json::as_str) == Some("hexcore cows online-loop")
    }));
}
