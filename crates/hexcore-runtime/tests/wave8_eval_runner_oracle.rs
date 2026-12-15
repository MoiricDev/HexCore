#![forbid(unsafe_code)]

//! End-to-end offline black-box oracle suite for `hexcore_runtime::wave8_eval` (`Exp S1`, `S2`, `S3`).

use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use hexcore_kernel::json::Json;
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_runtime::wave8_eval::{Wave8EvalConfig, Wave8Exp, run_wave8_eval};
use llm_acumen::wire::{UDS_FRAME_TAG_DELTA, UDS_FRAME_TAG_TERMINAL};

fn spawn_fake_acumen_uds(
    sock: PathBuf,
    n_conns: usize,
    force_cycle: bool,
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
            let len = u32::from_be_bytes(len_buf) as usize;
            let mut req_buf = vec![0u8; len];
            s.read_exact(&mut req_buf).unwrap();
            let req_json = Json::parse(std::str::from_utf8(&req_buf).unwrap()).unwrap();
            if req_json
                .field("voc_force_close_think")
                .and_then(Json::as_bool)
                .unwrap_or(false)
            {
                saw_voc_close.store(true, Ordering::SeqCst);
            }

            let step_count = if force_cycle { 6 } else { 2 };
            let mut peer_closed = false;
            for step in 0..step_count {
                let frame = EpistemicStepFrame {
                    top32_entropy_micronats: 420_000,
                    moe_router_dispersion_ppm: 120_000,
                    think_cycle_hamming_q16: if force_cycle { 512 } else { 40_000 },
                    tier_hits: [8, 4, 2],
                    active_lora_epoch: 1,
                    d8_step_hash: 0xABCD_0000 + step as u64,
                    flags: 0,
                };
                let delta = if force_cycle {
                    br#"{"kind":"reasoning","text":"<think>loop"}"#.as_slice()
                } else {
                    br#"{"kind":"visible","text":"answer-ok"}"#.as_slice()
                };
                if s.write_all(&[UDS_FRAME_TAG_DELTA]).is_err()
                    || s.write_all(&(delta.len() as u32).to_be_bytes()).is_err()
                    || s.write_all(delta).is_err()
                    || s.write_all(&frame.to_le_bytes()).is_err()
                    || s.flush().is_err()
                {
                    peer_closed = true;
                    break;
                }
            }
            if !peer_closed {
                let hit = idx > 0;
                let term = format!(
                    r#"{{"stop_reason":"stop","prompt_tokens":16,"cached_tokens":8,"completion_tokens":4,"reasoning_tokens":0,"prefix_slot_hit":{hit}}}"#
                );
                let _ = s.write_all(&[UDS_FRAME_TAG_TERMINAL]);
                let _ = s.write_all(&(term.len() as u32).to_be_bytes());
                let _ = s.write_all(term.as_bytes());
                let _ = s.flush();
            }
        }
        let _ = std::fs::remove_file(&sock);
    })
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
            let len = u32::from_be_bytes(hdr) as usize;
            let mut buf = vec![0u8; len];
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

#[test]
fn wave8_eval_runs_exp_s1_s2_and_s3_end_to_end_offline() {
    let pid = std::process::id();
    let out_dir = PathBuf::from(format!("/data/tmp/hexcore-wave8-eval-test-{pid}"));
    let _ = std::fs::remove_dir_all(&out_dir);

    // Exp S1: 5 default cases over dev-url + UDS + 50 paraphrase controls
    let s1_sock = PathBuf::from(format!("/data/tmp/hexcore-w8-s1-{pid}.sock"));
    let saw_voc_s1 = Arc::new(AtomicBool::new(false));
    let s1_uds_srv = spawn_fake_acumen_uds(s1_sock.clone(), 5, false, Arc::clone(&saw_voc_s1));
    let (dev_addr, s1_dev_srv) = spawn_fake_dev_http(5);
    let s1_json = run_wave8_eval(&Wave8EvalConfig {
        exp: Wave8Exp::S1,
        acumen_socket: Some(s1_sock),
        dev_url: Some(dev_addr),
        spindle_socket: None,
        e20v1_path: None,
        out_dir: out_dir.clone(),
        model_id: "acumen-test".into(),
        allow_ephemeral_dev: false,
        max_cases: 5,
    })
    .expect("exp s1 ok");
    s1_uds_srv.join().unwrap();
    s1_dev_srv.join().unwrap();
    let s1_doc = Json::parse(&s1_json).unwrap();
    assert_eq!(s1_doc.field("raw_pass").and_then(Json::as_u64), Some(3));
    assert_eq!(s1_doc.field("hexcore_pass").and_then(Json::as_u64), Some(5));
    assert_eq!(
        s1_doc
            .field("paraphrase_false_rejections")
            .and_then(Json::as_u64),
        Some(0)
    );
    assert_eq!(
        s1_doc.field("prefix_slot_hits").and_then(Json::as_u64),
        Some(4)
    );

    // Exp S2: HOLARCHY + E2 + Imprint SleepDistillBatch v1 + 4 arms
    let s2_sock = PathBuf::from(format!("/data/tmp/hexcore-w8-s2-{pid}.sock"));
    let s2_srv = spawn_fake_acumen_uds(s2_sock.clone(), 4, false, Arc::new(AtomicBool::new(false)));
    let s2_json = run_wave8_eval(&Wave8EvalConfig {
        exp: Wave8Exp::S2,
        acumen_socket: Some(s2_sock),
        dev_url: None,
        spindle_socket: None,
        e20v1_path: None,
        out_dir: out_dir.clone(),
        model_id: "acumen-test".into(),
        allow_ephemeral_dev: false,
        max_cases: 5,
    })
    .expect("exp s2 ok");
    s2_srv.join().unwrap();
    let s2_doc = Json::parse(&s2_json).unwrap();
    assert_eq!(
        s2_doc.field("holarchy_replay_ok").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        s2_doc.field("e2_causal_ok").and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        s2_doc
            .field("filtered_exported_rows")
            .and_then(Json::as_u64),
        Some(2)
    );
    assert_eq!(
        s2_doc.field("skipped_conjectured").and_then(Json::as_u64),
        Some(1)
    );
    assert!(out_dir.join("sleep-distill-batch.v1.jsonl").is_file());
    assert!(out_dir.join("grounded-canary-manifest.v1.json").is_file());

    // Exp S3: VoC cycle halting + voc_force_close_think + live Spindle telemetry
    let s3_sock = PathBuf::from(format!("/data/tmp/hexcore-w8-s3-{pid}.sock"));
    let sp_sock = PathBuf::from(format!("/data/tmp/hexcore-w8-spindle-{pid}.sock"));
    let saw_voc_s3 = Arc::new(AtomicBool::new(false));
    let s3_srv = spawn_fake_acumen_uds(s3_sock.clone(), 4, true, Arc::clone(&saw_voc_s3));
    let sp_srv = spawn_fake_spindle(sp_sock.clone());
    let s3_json = run_wave8_eval(&Wave8EvalConfig {
        exp: Wave8Exp::S3,
        acumen_socket: Some(s3_sock),
        dev_url: None,
        spindle_socket: Some(sp_sock),
        e20v1_path: None,
        out_dir: out_dir.clone(),
        model_id: "acumen-test".into(),
        allow_ephemeral_dev: false,
        max_cases: 2,
    })
    .expect("exp s3 ok");
    s3_srv.join().unwrap();
    let spindle_frames = sp_srv.join().unwrap();
    assert!(saw_voc_s3.load(Ordering::SeqCst));
    let s3_doc = Json::parse(&s3_json).unwrap();
    assert_eq!(s3_doc.field("cycle_halts").and_then(Json::as_u64), Some(2));
    assert_eq!(
        s3_doc.field("spindle_flushed").and_then(Json::as_u64),
        Some(2)
    );
    assert_eq!(spindle_frames.len(), 2);
    let f0 = Json::parse(&spindle_frames[0]).unwrap();
    let fields = f0.field("data").unwrap().field("fields").unwrap();
    assert_eq!(
        fields.field("acumen.t0_hits").and_then(Json::as_u64),
        Some(8)
    );
    assert_eq!(
        fields.field("hexcore.voc_action").and_then(Json::as_str),
        Some("halt_repetitive_cycle")
    );

    let _ = std::fs::remove_dir_all(&out_dir);
}
