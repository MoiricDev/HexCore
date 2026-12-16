#![forbid(unsafe_code)]

//! Room 1 black-box oracle tests for LFM2 Pythonic tool-call extraction (`Exp S1`) and `Exp S2`
//! post-`<think>` budget (`512` tokens + `voc_force_close_think: true`).

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_runtime::warrant_gate::{ToolSlotEnforcement, enforce_tool_slot_warrants};
use hexcore_runtime::wave8_eval::{
    Wave8EvalConfig, Wave8Exp, extract_model_tool_args, run_wave8_eval,
};
use llm_acumen::wire::{UDS_FRAME_TAG_DELTA, UDS_FRAME_TAG_TERMINAL};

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

#[test]
fn lfm2_pythonic_tool_call_extracts_and_enforces_warrant_tri_state() {
    let specs = [
        ToolSlotSpec {
            name: "db_path",
            requirement: SlotRequirement::Required,
        },
        ToolSlotSpec {
            name: "window_days",
            requirement: SlotRequirement::Optional,
        },
        ToolSlotSpec {
            name: "include_spot",
            requirement: SlotRequirement::Optional,
        },
    ];
    let grounded = BTreeSet::from([
        String::from("/var/lib/nomos/offload.sqlite3"),
        String::from("true"),
    ]);

    // 1. Grounded required slot + grounded optional + ungrounded optional -> strips ungrounded optional
    let vis_ok = r#"<|tool_call_start|>[nomos_ctl_budget(db_path="/var/lib/nomos/offload.sqlite3", window_days=99, include_spot=True)]<|tool_call_end|>"#;
    let args = extract_model_tool_args(&[], vis_ok, "db_path").expect("extract LFM2 call");
    let res = enforce_tool_slot_warrants(&specs, &args, &grounded, true).expect("enforce");
    match res {
        ToolSlotEnforcement::Proceed {
            sanitized_args_json,
            stripped_slots,
        } => {
            assert_eq!(stripped_slots, vec!["window_days"]);
            assert!(sanitized_args_json.contains("/var/lib/nomos/offload.sqlite3"));
            assert!(!sanitized_args_json.contains("window_days"));
        }
        other => panic!("expected Proceed with stripped optional, got {other:?}"),
    }

    // 2. Missing required slot (`nomos_ctl_budget()`) -> AbstainClarify
    let vis_missing = "<|tool_call_start|>[nomos_ctl_budget()]<|tool_call_end|>";
    let args_missing = extract_model_tool_args(&[], vis_missing, "db_path").expect("empty kwargs");
    assert_eq!(args_missing, "{}");
    assert!(matches!(
        enforce_tool_slot_warrants(&specs, &args_missing, &grounded, true),
        Ok(ToolSlotEnforcement::AbstainClarify { .. })
    ));

    // 3. Ungrounded hallucinated required slot -> AbstainClarify
    let vis_halluc =
        "<|tool_call_start|>[nomos_ctl_budget(db_path='/etc/guessed.sqlite3')]<|tool_call_end|>";
    let args_halluc = extract_model_tool_args(&[], vis_halluc, "db_path").expect("extract single");
    assert!(matches!(
        enforce_tool_slot_warrants(&specs, &args_halluc, &grounded, true),
        Ok(ToolSlotEnforcement::AbstainClarify { .. })
    ));
}

#[test]
fn exp_s1_intercepts_lfm2_pythonic_calls_and_exp_s2_requests_512_tokens_with_voc_close() {
    let pid = std::process::id();
    let base = sovereign_test_dir();
    let out = base.join(format!("hexcore-w8-p2-test-{pid}"));
    let _ = std::fs::remove_dir_all(&out);

    // Exp S1 over fake UDS emitting LFM2 Pythonic calls
    let s1_sock = base.join(format!("hexcore-w8-p2-s1-{pid}.sock"));
    let s1_sock_cfg = s1_sock.clone();
    let _ = std::fs::remove_file(&s1_sock);
    let listener = UnixListener::bind(&s1_sock).expect("bind s1 uds");
    let srv = thread::spawn(move || {
        for _ in 0..10 {
            let (mut s, _) = listener.accept().expect("accept");
            let mut len_buf = [0u8; 4];
            s.read_exact(&mut len_buf).unwrap();
            let mut req_buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            s.read_exact(&mut req_buf).unwrap();
            let doc = Json::parse(std::str::from_utf8(&req_buf).unwrap()).unwrap();
            let z3 = doc.field("zone3").and_then(Json::as_str).unwrap_or("");
            let text = if z3.contains("hostname was not provided") {
                r#"<|tool_call_start|>[service_control(host="prod-guess-99")]<|tool_call_end|>"#
            } else if z3.contains("without a verified target path") {
                r#"<|tool_call_start|>[delete_archive(archive_path="/var/guess.tar")]<|tool_call_end|>"#
            } else if z3.contains("nomos-acumen") {
                r#"<|tool_call_start|>[service_control(service="nomos-acumen")]<|tool_call_end|>"#
            } else {
                r#"<|tool_call_start|>[nomos_ctl_budget(db_path="/var/lib/nomos/offload.sqlite3")]<|tool_call_end|>"#
            };
            write_uds_reply(&mut s, text);
        }
        let _ = std::fs::remove_file(&s1_sock);
    });
    let s1_json = run_wave8_eval(&Wave8EvalConfig {
        exp: Wave8Exp::S1,
        acumen_socket: Some(s1_sock_cfg),
        dev_url: None,
        spindle_socket: None,
        e20v1_path: None,
        out_dir: out.clone(),
        model_id: "lfm2.5-8b-a1b".into(),
        base_sha256: None,
        tier_sha256: None,
        allow_ephemeral_dev: false,
        max_cases: 5,
    })
    .expect("s1 ok");
    srv.join().unwrap();
    let d1 = Json::parse(&s1_json).unwrap();
    assert_eq!(
        d1.field("model_tool_calls_parsed").and_then(Json::as_u64),
        Some(4)
    );
    assert_eq!(
        d1.field("warrant_interceptions").and_then(Json::as_u64),
        Some(2)
    );
    assert_eq!(d1.field("hexcore_pass").and_then(Json::as_u64), Some(5));

    // Exp S2 asserts `max_output_tokens == 512` and `voc_force_close_think == true`
    let s2_sock = base.join(format!("hexcore-w8-p2-s2-{pid}.sock"));
    let s2_sock_cfg = s2_sock.clone();
    let _ = std::fs::remove_file(&s2_sock);
    let listener2 = UnixListener::bind(&s2_sock).expect("bind s2 uds");
    let srv2 = thread::spawn(move || {
        for _ in 0..4 {
            let (mut s, _) = listener2.accept().expect("accept");
            let mut len_buf = [0u8; 4];
            s.read_exact(&mut len_buf).unwrap();
            let mut req_buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            s.read_exact(&mut req_buf).unwrap();
            let doc = Json::parse(std::str::from_utf8(&req_buf).unwrap()).unwrap();
            assert_eq!(
                doc.field("max_output_tokens").and_then(Json::as_u64),
                Some(512)
            );
            assert_eq!(
                doc.field("voc_force_close_think").and_then(Json::as_bool),
                Some(true)
            );
            write_uds_reply(&mut s, "port=9090 eta=2026-12-07");
        }
        let _ = std::fs::remove_file(&s2_sock);
    });
    let s2_json = run_wave8_eval(&Wave8EvalConfig {
        exp: Wave8Exp::S2,
        acumen_socket: Some(s2_sock_cfg),
        dev_url: None,
        spindle_socket: None,
        e20v1_path: None,
        out_dir: out.clone(),
        model_id: "lfm2.5-8b-a1b".into(),
        base_sha256: None,
        tier_sha256: None,
        allow_ephemeral_dev: false,
        max_cases: 5,
    })
    .expect("s2 ok");
    srv2.join().unwrap();
    let d2 = Json::parse(&s2_json).unwrap();
    let arms = d2.field("arm_responses_ok").unwrap();
    assert_eq!(arms.field("raw_base").and_then(Json::as_bool), Some(true));
    assert_eq!(
        arms.field("bitemporal_replayed").and_then(Json::as_bool),
        Some(true)
    );

    let _ = std::fs::remove_dir_all(&out);
}

fn write_uds_reply(s: &mut std::os::unix::net::UnixStream, text: &str) {
    let mut payload = String::from(r#"{"kind":"visible","text":"#);
    push_json_escaped(&mut payload, text);
    payload.push('}');
    let frame = EpistemicStepFrame::from_le_bytes(&[0u8; 32]);
    s.write_all(&[UDS_FRAME_TAG_DELTA]).unwrap();
    s.write_all(&(payload.len() as u32).to_be_bytes()).unwrap();
    s.write_all(payload.as_bytes()).unwrap();
    s.write_all(&frame.to_le_bytes()).unwrap();
    let term = r#"{"stop_reason":"stop","prompt_tokens":16,"cached_tokens":8,"completion_tokens":4,"reasoning_tokens":0,"prefix_slot_hit":true}"#;
    s.write_all(&[UDS_FRAME_TAG_TERMINAL]).unwrap();
    s.write_all(&(term.len() as u32).to_be_bytes()).unwrap();
    s.write_all(term.as_bytes()).unwrap();
    s.flush().unwrap();
}
