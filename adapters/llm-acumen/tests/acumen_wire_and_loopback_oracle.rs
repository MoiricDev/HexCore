#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 8 `llm_acumen` UDS framing and loopback dev transport.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::thread;

use hexcore_kernel::json::Json;
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_ports::model::{
    DeliberativeStreamPort, ModelStreamDelta, SamplingPolicy, StopReason, StratifiedPrompt,
    ToolGrammarMode,
};
use llm_acumen::wire::{UDS_FRAME_TAG_DELTA, UDS_FRAME_TAG_ERROR, UDS_FRAME_TAG_TERMINAL};
use llm_acumen::{
    AcumenClient, AcumenConfig, AcumenTransportMode, compute_prefix_slot_keys,
    validate_acumen_socket_path, validate_loopback_dev_addr,
};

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

fn hex_lower_32(bytes: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[test]
fn socket_and_loopback_validators_reject_ephemeral_and_non_loopback() {
    assert_eq!(UDS_FRAME_TAG_DELTA, 0x01);
    assert_eq!(UDS_FRAME_TAG_TERMINAL, 0x02);
    assert_eq!(UDS_FRAME_TAG_ERROR, 0x03);

    for bad in [
        "/tmp/acumen.sock",
        "/dev/shm/acumen.sock",
        "/run/shm/acumen.sock",
        "relative/acumen.sock",
    ] {
        assert!(
            validate_acumen_socket_path(Path::new(bad), false).is_err(),
            "must reject {bad} when allow_ephemeral_dev=false"
        );
    }
    let valid_sock =
        validate_acumen_socket_path(Path::new("/data/tmp/hexcore-acumen/acumen.sock"), false);
    assert!(valid_sock.is_ok(), "must accept /data/tmp sovereign path");

    assert!(validate_loopback_dev_addr("0.0.0.0:8080").is_err());
    assert!(validate_loopback_dev_addr("192.168.1.5:8080").is_err());
    let valid_addr = validate_loopback_dev_addr("127.0.0.1:8080");
    assert!(valid_addr.is_ok(), "must accept 127.0.0.1:8080");
}

#[test]
fn uds_client_verifies_prefix_keys_and_decodes_delta_with_32b_step_frame() {
    let sock_path =
        sovereign_test_dir().join(format!("hexcore-test-acumen-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind test UDS socket");

    let prompt = StratifiedPrompt::flat(
        b"zone1-immutable-identity".to_vec(),
        b"zone2-committed-turns".to_vec(),
        42,
        b"zone3-volatile".to_vec(),
        128,
        7,
    );
    let (z1_bytes, z2_bytes) = compute_prefix_slot_keys(&prompt);
    let expected_z1 = hex_lower_32(z1_bytes);
    let expected_z2 = hex_lower_32(z2_bytes);
    let expected_frame = EpistemicStepFrame {
        top32_entropy_micronats: 12_345,
        moe_router_dispersion_ppm: 67_890,
        think_cycle_hamming_q16: 4_096,
        tier_hits: [1, 2, 3],
        active_lora_epoch: 9,
        d8_step_hash: 0xDEAD_BEEF_CAFE_BABE,
        flags: 0x0000_0003,
    };

    let server_z1 = expected_z1.clone();
    let server_z2 = expected_z2.clone();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept UDS client");
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf).expect("read request len");
        let req_len = u32::from_be_bytes(len_buf) as usize;
        let mut req_buf = vec![0u8; req_len];
        stream.read_exact(&mut req_buf).expect("read request json");

        let req_str = std::str::from_utf8(&req_buf).expect("utf8 request");
        let req_json = Json::parse(req_str).expect("parse request json");
        assert_eq!(
            req_json.field("zone1_sha256").and_then(Json::as_str),
            Some(server_z1.as_str())
        );
        assert_eq!(
            req_json.field("zone2_sha256").and_then(Json::as_str),
            Some(server_z2.as_str())
        );

        let delta_payload = br#"{"kind":"visible","text":"hello"}"#;
        stream.write_all(&[UDS_FRAME_TAG_DELTA]).unwrap();
        stream
            .write_all(&(delta_payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(delta_payload).unwrap();
        stream.write_all(&expected_frame.to_le_bytes()).unwrap();

        let term_payload = br#"{"stop_reason":"stop","prompt_tokens":10,"cached_tokens":4,"completion_tokens":2,"reasoning_tokens":0,"prefix_slot_hit":true}"#;
        stream.write_all(&[UDS_FRAME_TAG_TERMINAL]).unwrap();
        stream
            .write_all(&(term_payload.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(term_payload).unwrap();
        stream.flush().unwrap();
    });

    let cfg = AcumenConfig {
        transport: AcumenTransportMode::UnixSocket {
            path: sock_path.clone(),
            allow_ephemeral_dev: false,
        },
        model_id: String::from("acumen-test"),
        read_timeout_ms: 2_000,
    };
    let mut client = AcumenClient::new(cfg).expect("construct UDS AcumenClient");
    let deltas: Vec<ModelStreamDelta> = client
        .stream_turn(
            &prompt,
            ToolGrammarMode::Auto,
            SamplingPolicy::deterministic(),
        )
        .expect("start UDS stream_turn")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect UDS stream deltas");

    server.join().expect("join UDS server");
    let _ = std::fs::remove_file(&sock_path);

    assert!(
        deltas
            .iter()
            .any(|d| matches!(d, ModelStreamDelta::VisibleTextDelta(t) if t == "hello")),
        "expected VisibleTextDelta(\"hello\"), got {deltas:?}"
    );
    assert!(
        deltas.iter().any(|d| matches!(
            d,
            ModelStreamDelta::TurnSealed(receipt) if receipt.output == StopReason::EndTurn
        )),
        "expected TurnSealed(EndTurn), got {deltas:?}"
    );
    assert_eq!(client.last_step_frames(), vec![expected_frame]);
}

#[test]
fn loopback_dev_client_decodes_sse_and_json_completions() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback dev port");
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut s1, _) = listener.accept().expect("accept SSE");
        let mut req1 = [0u8; 2048];
        let _ = s1.read(&mut req1);
        let sse_body = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"dev-ok\"}}]}\n\n",
            "data: [DONE]\n\n"
        );
        let resp1 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            sse_body.len(),
            sse_body
        );
        s1.write_all(resp1.as_bytes()).unwrap();
        s1.flush().unwrap();

        let (mut s2, _) = listener.accept().expect("accept JSON");
        let mut req2 = [0u8; 2048];
        let _ = s2.read(&mut req2);
        let json_body = r#"{"choices":[{"message":{"content":"json-ok"},"finish_reason":"stop"}]}"#;
        let resp2 = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            json_body.len(),
            json_body
        );
        s2.write_all(resp2.as_bytes()).unwrap();
        s2.flush().unwrap();
    });

    let cfg = AcumenConfig {
        transport: AcumenTransportMode::LoopbackDevHttp {
            addr: addr.to_string(),
        },
        model_id: String::from("acumen-dev"),
        read_timeout_ms: 2_000,
    };
    let mut client = AcumenClient::new(cfg).expect("construct loopback AcumenClient");
    let prompt = StratifiedPrompt::flat(b"z1".to_vec(), b"z2".to_vec(), 1, b"z3".to_vec(), 32, 1);

    let sse_deltas: Vec<ModelStreamDelta> = client
        .stream_turn(
            &prompt,
            ToolGrammarMode::Auto,
            SamplingPolicy::deterministic(),
        )
        .expect("start SSE stream_turn")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect SSE deltas");
    assert!(
        sse_deltas
            .iter()
            .any(|d| matches!(d, ModelStreamDelta::VisibleTextDelta(t) if t == "dev-ok")),
        "expected VisibleTextDelta(\"dev-ok\"), got {sse_deltas:?}"
    );

    let json_deltas: Vec<ModelStreamDelta> = client
        .stream_turn(
            &prompt,
            ToolGrammarMode::Auto,
            SamplingPolicy::deterministic(),
        )
        .expect("start JSON stream_turn")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect JSON deltas");
    assert!(
        json_deltas
            .iter()
            .any(|d| matches!(d, ModelStreamDelta::VisibleTextDelta(t) if t == "json-ok")),
        "expected VisibleTextDelta(\"json-ok\"), got {json_deltas:?}"
    );

    server.join().expect("join loopback server");
}
