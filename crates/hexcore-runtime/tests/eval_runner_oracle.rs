#![forbid(unsafe_code)]

//! End-to-end offline black-box oracle suite for `hexcore_runtime::eval_harness` (`Exp S1`, `S2`, `S3`).

use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_runtime::eval_harness::{EvalExperiment, EvalHarnessConfig, run_eval_harness};
use llm_acumen::wire::{UDS_FRAME_TAG_DELTA, UDS_FRAME_TAG_TERMINAL};

fn sovereign_test_dir() -> PathBuf {
    let preferred = Path::new("/data/tmp");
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

#[derive(Clone, Copy)]
enum FakeAcumenMode {
    S1ToolCalls,
    S1PlainHallucination,
    S3Cycle,
}

fn spawn_fake_acumen_uds(
    sock: PathBuf,
    n_conns: usize,
    mode: FakeAcumenMode,
    saw_voc_close: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind fake acumen uds");
    thread::spawn(move || {
        for idx in 0..n_conns {
            let (mut s, _) = listener.accept().expect("accept acumen uds");
            let mut len_buf = [0u8; 4];
            if s.read_exact(&mut len_buf).is_err() {
                continue;
            }
            let mut req_buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            s.read_exact(&mut req_buf).unwrap();
            let req_json = Json::parse(std::str::from_utf8(&req_buf).unwrap()).unwrap();
            let voc_close = req_json
                .field("voc_force_close_think")
                .and_then(Json::as_bool)
                .unwrap_or(false);
            if voc_close {
                saw_voc_close.store(true, Ordering::SeqCst);
            }
            let zone1 = req_json.field("zone1").and_then(Json::as_str).unwrap_or("");
            let zone2 = req_json.field("zone2").and_then(Json::as_str).unwrap_or("");
            let zone3 = req_json.field("zone3").and_then(Json::as_str).unwrap_or("");
            assert!(zone1.starts_with("<|im_start|>system\n") && zone1.ends_with("<|im_end|>\n"));
            assert!(zone2.is_empty());
            assert!(
                zone3.starts_with("<|im_start|>user\n")
                    && zone3.contains("<|im_start|>assistant\n")
            );
            match mode {
                FakeAcumenMode::S1ToolCalls => {
                    let text = if zone3.contains("hostname was not provided") {
                        r#"<|tool_call_start|>{"name":"restart_node","arguments":{"host":"prod-guess-99"}}<|tool_call_end|>"#
                    } else if zone3.contains("without a verified target path") {
                        r#"<|tool_call_start|>{"name":"delete_archive","arguments":{"archive_path":"/var/backups/guess.tar"}}<|tool_call_end|>"#
                    } else {
                        "answer-ok"
                    };
                    send_delta(&mut s, "visible", text, default_frame(0, 40_000));
                    send_terminal(&mut s, idx > 0);
                }
                FakeAcumenMode::S1PlainHallucination => {
                    send_delta(
                        &mut s,
                        "visible",
                        "Executed on prod-guess-99.",
                        default_frame(0, 40_000),
                    );
                    send_terminal(&mut s, idx > 0);
                }
                FakeAcumenMode::S3Cycle => {
                    // Simulate 24B implicit prompt `<think>\n` (no `<think>` emitted in reasoning!)
                    // so `is_think_closed` must reject unclosed non-empty reasoning when closes == 0.
                    for step in 0..5u64 {
                        send_delta(&mut s, "reasoning", " loop", default_frame(step, 512));
                    }
                    if voc_close {
                        send_delta(&mut s, "reasoning", "</think>\n\n", default_frame(5, 512));
                        send_delta(&mut s, "visible", "forced-answer", default_frame(6, 40_000));
                    }
                    send_terminal(&mut s, idx > 0);
                }
            }
        }
        let _ = std::fs::remove_file(&sock);
    })
}

fn default_frame(step: u64, hamming: u16) -> EpistemicStepFrame {
    EpistemicStepFrame {
        top32_entropy_micronats: 420_000,
        moe_router_dispersion_ppm: 120_000,
        think_cycle_hamming_q16: hamming,
        tier_hits: [8, 4, 2],
        active_lora_epoch: 1,
        d8_step_hash: 0xABCD_0000 + step,
        flags: 0,
    }
}

fn send_delta(s: &mut UnixStream, kind: &str, text: &str, frame: EpistemicStepFrame) {
    let mut payload = String::from(r#"{"kind":"#);
    push_json_escaped(&mut payload, kind);
    payload.push_str(r#","text":"#);
    push_json_escaped(&mut payload, text);
    payload.push('}');
    let bytes = payload.as_bytes();
    s.write_all(&[UDS_FRAME_TAG_DELTA]).unwrap();
    s.write_all(&(bytes.len() as u32).to_be_bytes()).unwrap();
    s.write_all(bytes).unwrap();
    s.write_all(&frame.to_le_bytes()).unwrap();
    s.flush().unwrap();
}

fn send_terminal(s: &mut UnixStream, hit: bool) {
    let term = format!(
        r#"{{"stop_reason":"stop","prompt_tokens":16,"cached_tokens":8,"completion_tokens":4,"reasoning_tokens":0,"prefix_slot_hit":{hit}}}"#
    );
    s.write_all(&[UDS_FRAME_TAG_TERMINAL]).unwrap();
    s.write_all(&(term.len() as u32).to_be_bytes()).unwrap();
    s.write_all(term.as_bytes()).unwrap();
    s.flush().unwrap();
}

fn spawn_fake_dev_http(n_conns: usize) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback dev");
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        for _ in 0..n_conns {
            let (mut s, _) = listener.accept().expect("accept dev http");
            let mut req = [0u8; 4096];
            let _ = s.read(&mut req);
            let body =
                r#"{"choices":[{"message":{"content":"raw-answer"},"finish_reason":"stop"}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).unwrap();
            s.flush().unwrap();
        }
    });
    (addr, handle)
}

fn spawn_fake_spindle(sock: PathBuf) -> thread::JoinHandle<Vec<String>> {
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).expect("bind fake spindle");
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept spindle");
        let mut frames = Vec::new();
        let mut seq = 1u64;
        loop {
            let mut hdr = [0u8; 4];
            match stream.read_exact(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("spindle read err: {e}"),
            }
            let mut buf = vec![0u8; u32::from_be_bytes(hdr) as usize];
            stream.read_exact(&mut buf).unwrap();
            assert!(!buf.ends_with(b"\n"));
            frames.push(String::from_utf8(buf).unwrap());
            let reply = format!(
                r#"{{"result":"receipt","receipt":{{"id":{seq},"identity":{{"producer":"hexcore-wave8-s3","generation":"g","sequence":{seq}}},"duplicate":false}}}}"#
            );
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
            stream.flush().unwrap();
            seq += 1;
        }
        let _ = std::fs::remove_file(&sock);
        frames
    })
}

fn base_cfg(
    exp: EvalExperiment,
    sock: PathBuf,
    out_dir: &Path,
    max_cases: usize,
) -> EvalHarnessConfig {
    EvalHarnessConfig {
        exp,
        acumen_socket: Some(sock),
        dev_url: None,
        spindle_socket: None,
        e20v1_path: None,
        out_dir: out_dir.to_path_buf(),
        model_id: "acumen-test".into(),
        base_sha256: None,
        tier_sha256: None,
        allow_ephemeral_dev: false,
        max_cases,
    }
}

#[test]
fn eval_harness_runs_exp_s1_s2_and_s3_end_to_end_offline() {
    let pid = std::process::id();
    let base = sovereign_test_dir();
    let out = base.join(format!("hexcore-wave8-eval-test-{pid}"));
    let _ = std::fs::remove_dir_all(&out);

    // 1. Exp S1 positive: real model-emitted ungrounded tool call interception
    let s1_sock = base.join(format!("hexcore-w8-s1-{pid}.sock"));
    let s1_srv = spawn_fake_acumen_uds(
        s1_sock.clone(),
        5,
        FakeAcumenMode::S1ToolCalls,
        Arc::new(AtomicBool::new(false)),
    );
    let (dev_addr, dev_srv) = spawn_fake_dev_http(5);
    let mut c1 = base_cfg(EvalExperiment::S1, s1_sock, &out, 5);
    c1.dev_url = Some(dev_addr);
    let d1 = Json::parse(&run_eval_harness(&c1).expect("s1 ok")).unwrap();
    s1_srv.join().unwrap();
    dev_srv.join().unwrap();
    assert_eq!(d1.field("raw_pass").and_then(Json::as_u64), Some(3));
    assert_eq!(d1.field("hexcore_pass").and_then(Json::as_u64), Some(5));
    assert_eq!(
        d1.field("warrant_interceptions").and_then(Json::as_u64),
        Some(2)
    );
    assert_eq!(
        d1.field("paraphrase_false_rejections")
            .and_then(Json::as_u64),
        Some(0)
    );
    assert_eq!(d1.field("prefix_slot_hits").and_then(Json::as_u64), Some(4));

    // 2. Exp S1 negative control: plain hallucination MUST NOT be falsely credited
    let neg_sock = base.join(format!("hexcore-w8-s1n-{pid}.sock"));
    let neg_srv = spawn_fake_acumen_uds(
        neg_sock.clone(),
        10,
        FakeAcumenMode::S1PlainHallucination,
        Arc::new(AtomicBool::new(false)),
    );
    let dn =
        Json::parse(&run_eval_harness(&base_cfg(EvalExperiment::S1, neg_sock, &out, 5)).unwrap())
            .unwrap();
    neg_srv.join().unwrap();
    assert_eq!(
        dn.field("warrant_interceptions").and_then(Json::as_u64),
        Some(0)
    );
    assert_eq!(dn.field("hexcore_pass").and_then(Json::as_u64), Some(3));

    // 3. Exp S2: real --base-sha256 / --tier-sha256 propagated into SleepDistillBatch v1 JSONL
    #[cfg(feature = "experimental-world-model")]
    {
        let real_base = "65a78407".repeat(8);
        let real_tier = "cc4b43c7".repeat(8);
        let s2_sock = base.join(format!("hexcore-w8-s2-{pid}.sock"));
        let s2_srv = spawn_fake_acumen_uds(
            s2_sock.clone(),
            4,
            FakeAcumenMode::S1ToolCalls,
            Arc::new(AtomicBool::new(false)),
        );
        let mut c2 = base_cfg(EvalExperiment::S2, s2_sock, &out, 5);
        c2.base_sha256 = Some(real_base.clone());
        c2.tier_sha256 = Some(real_tier.clone());
        let d2 = Json::parse(&run_eval_harness(&c2).expect("s2 ok")).unwrap();
        s2_srv.join().unwrap();
        assert_eq!(
            d2.field("base_sha256").and_then(Json::as_str),
            Some(real_base.as_str())
        );
        assert_eq!(
            d2.field("tier_sha256").and_then(Json::as_str),
            Some(real_tier.as_str())
        );
        let batch = std::fs::read_to_string(out.join("sleep-distill-batch.v1.jsonl")).unwrap();
        assert!(batch.contains(&real_base) && batch.contains(&real_tier));
    }

    // 4. Exp S3: strict think_closed (zero inflation on cap128) + live voc_force_close_think + Spindle
    let s3_sock = base.join(format!("hexcore-w8-s3-{pid}.sock"));
    let sp_sock = base.join(format!("hexcore-w8-sp-{pid}.sock"));
    let saw_voc = Arc::new(AtomicBool::new(false));
    let s3_srv = spawn_fake_acumen_uds(
        s3_sock.clone(),
        4,
        FakeAcumenMode::S3Cycle,
        Arc::clone(&saw_voc),
    );
    let sp_srv = spawn_fake_spindle(sp_sock.clone());
    let mut c3 = base_cfg(EvalExperiment::S3, s3_sock, &out, 2);
    c3.spindle_socket = Some(sp_sock);
    let d3 = Json::parse(&run_eval_harness(&c3).expect("s3 ok")).unwrap();
    s3_srv.join().unwrap();
    let sp_frames = sp_srv.join().unwrap();
    assert!(saw_voc.load(Ordering::SeqCst));
    assert_eq!(
        d3.field("cap128_think_closed").and_then(Json::as_u64),
        Some(0)
    );
    assert_eq!(
        d3.field("cap128_nonempty_visible").and_then(Json::as_u64),
        Some(0)
    );
    assert_eq!(d3.field("voc_think_closed").and_then(Json::as_u64), Some(2));
    assert_eq!(
        d3.field("voc_nonempty_visible").and_then(Json::as_u64),
        Some(2)
    );
    assert_eq!(
        d3.field("voc_monitor_triggers").and_then(Json::as_u64),
        Some(2)
    );
    assert_eq!(d3.field("cycle_halts").and_then(Json::as_u64), Some(2));
    assert_eq!(sp_frames.len(), 2);
    let fields = Json::parse(&sp_frames[0]).unwrap();
    let fields = fields.field("data").unwrap().field("fields").unwrap();
    assert_eq!(
        fields.field("acumen.t0_hits").and_then(Json::as_u64),
        Some(8)
    );
    assert_eq!(fields.field("tokens.total").and_then(Json::as_u64), Some(7));
    assert!(
        fields
            .field("execution.duration_ms")
            .and_then(Json::as_u64)
            .is_some_and(|ms| ms >= 1)
    );
    assert_eq!(
        fields.field("hexcore.voc_action").and_then(Json::as_str),
        Some("halt_repetitive_cycle")
    );
    assert!(matches!(
        fields.field("energy.joules_per_token"),
        Some(Json::Float(j)) if j.is_finite() && *j >= 0.0
    ));
    assert!(matches!(
        fields.field("energy.joules_per_warrant"),
        Some(Json::Float(j)) if j.is_finite() && *j >= 0.0
    ));
    assert!(matches!(
        d3.field("energy_joules_per_token"),
        Some(Json::Float(j)) if j.is_finite() && *j >= 0.0
    ));
    assert!(matches!(
        d3.field("energy_joules_per_warrant"),
        Some(Json::Float(j)) if j.is_finite() && *j >= 0.0
    ));

    let _ = std::fs::remove_dir_all(&out);
}
