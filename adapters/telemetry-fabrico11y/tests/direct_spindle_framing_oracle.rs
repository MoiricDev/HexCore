#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 8 `DirectSpindleSink` binary framing and backpressure.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use hexcore_kernel::json::Json;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_ports::telemetry::{TelemetryPort, TurnObservation};
use telemetry_fabrico11y::{
    DEFAULT_PIPELINE_CAPACITY, DirectSpindleSink, MAX_SPINDLE_FRAME_BYTES, SpindleFrameTransport,
    validate_spindle_socket_path,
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

fn sample_turn_obs() -> TurnObservation {
    TurnObservation {
        correlation_id: String::from("corr-1"),
        run_id: String::from("run-1"),
        work_item_id: String::from("wi-1"),
        provider: String::from("acumen"),
        model: String::from("acumen-local"),
        service_tier: String::from("standard"),
        turn_index: 0,
        step_phase: String::from("reason"),
        prefix_digest: 0xABCD,
        prefix_digest_changed: false,
        tokens: TokenBreakdown::from_provider_usage(100, 80, 20, 10),
        ttft_ns: 1_000_000,
        stream_ns: 5_000_000,
        sse_frames: 4,
        capacity_retries: 0,
        visible_output_chars: 42,
        reasoning_chars: 120,
        reasoning_preserved_in_payload: true,
        tool_calls_emitted: 0,
        stop_reason: String::from("end_turn"),
        model_inefficiencies: Vec::new(),
        harness_inefficiencies: Vec::new(),
    }
}

struct BlockingTransport {
    started_tx: mpsc::Sender<()>,
    release_rx: mpsc::Receiver<()>,
}

impl SpindleFrameTransport for BlockingTransport {
    fn send_frame(&mut self, _payload: &[u8]) -> Result<Vec<u8>, String> {
        let _ = self.started_tx.send(());
        let _ = self.release_rx.recv_timeout(Duration::from_secs(10));
        Ok(br#"{"result":"receipt","receipt":{"id":1,"identity":{"producer":"hexcore-oracle","generation":"g1","sequence":1},"duplicate":false}}"#.to_vec())
    }
}

#[test]
fn spindle_socket_validator_rejects_ephemeral_and_traversal_paths() {
    assert_eq!(MAX_SPINDLE_FRAME_BYTES, 65_536);
    assert_eq!(DEFAULT_PIPELINE_CAPACITY, 1_024);

    for bad in [
        "/tmp/spindle.sock",
        "/dev/shm/spindle.sock",
        "/run/shm/spindle.sock",
        "/var/../tmp/spindle.sock",
        "relative/spindle.sock",
    ] {
        assert!(
            validate_spindle_socket_path(Path::new(bad)).is_err(),
            "must reject {bad}"
        );
    }

    let ok = validate_spindle_socket_path(Path::new("/data/tmp/hexcore-spindle/spindle.sock"));
    assert!(ok.is_ok(), "must accept sovereign /data/tmp spindle path");
}

#[test]
fn direct_spindle_sink_writes_4byte_be_len_plus_stored_observation_v2_without_newline() {
    let sock_path =
        sovereign_test_dir().join(format!("hexcore-test-spindle-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind test spindle UDS");

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept spindle client");
        let mut frames = Vec::new();
        let mut seq = 1u64;
        loop {
            let mut len_buf = [0u8; 4];
            match stream.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("read 4B BE frame length failed: {e}"),
            }
            let payload_len = u32::from_be_bytes(len_buf) as usize;
            assert!(payload_len > 0 && payload_len <= MAX_SPINDLE_FRAME_BYTES);

            let mut payload = vec![0u8; payload_len];
            stream
                .read_exact(&mut payload)
                .expect("read exact spindle frame payload");
            assert!(!payload.ends_with(b"\n"), "frame must NEVER end with \\n");
            frames.push(payload);

            let reply = format!(
                r#"{{"result":"receipt","receipt":{{"id":{seq},"identity":{{"producer":"hexcore-oracle","generation":"g1","sequence":{seq}}},"duplicate":false}}}}"#
            );
            stream
                .write_all(&(reply.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(reply.as_bytes()).unwrap();
            stream.flush().unwrap();
            seq += 1;
        }
        frames
    });

    let sink = DirectSpindleSink::connect(&sock_path, "hexcore-oracle")
        .expect("connect DirectSpindleSink");
    let receipt = sink.record_turn(&sample_turn_obs());
    assert!(receipt.accepted);
    assert!(!receipt.dropped_backpressure);
    assert!(receipt.sequence_id >= 1);

    let flushed = sink.flush().expect("flush DirectSpindleSink");
    assert!(flushed >= 1);
    drop(sink);

    let frames = server.join().expect("join spindle server");
    let _ = std::fs::remove_file(&sock_path);
    assert!(!frames.is_empty(), "expected at least one Spindle frame");

    for payload in frames {
        let text = std::str::from_utf8(&payload).expect("utf8 StoredObservation");
        let json = Json::parse(text).expect("parse StoredObservation v2 JSON");
        assert_eq!(json.field("version").and_then(Json::as_u64), Some(2));
        assert_eq!(
            json.field("registry").and_then(Json::as_str),
            Some("fabrico11y/2")
        );
        let identity = json.field("identity").expect("identity object");
        assert_eq!(
            identity.field("producer").and_then(Json::as_str),
            Some("hexcore-oracle")
        );
        assert!(
            identity
                .field("sequence")
                .and_then(Json::as_u64)
                .is_some_and(|s| s >= 1)
        );
        assert!(
            json.field("timestamp_ns")
                .and_then(Json::as_u64)
                .is_some_and(|t| t > 0)
        );
        assert!(
            json.field("resource")
                .and_then(Json::as_str)
                .is_some_and(|r| !r.is_empty())
        );
        assert!(
            json.field("data")
                .and_then(|d| d.field("kind"))
                .and_then(Json::as_str)
                .is_some_and(|k| !k.is_empty())
        );
    }
}

#[test]
fn direct_spindle_sink_drops_non_blocking_on_backpressure() {
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let transport = BlockingTransport {
        started_tx,
        release_rx,
    };
    let sock_path = sovereign_test_dir().join(format!(
        "hexcore-test-spindle-bp-{}.sock",
        std::process::id()
    ));

    let sink =
        DirectSpindleSink::with_transport(Box::new(transport), sock_path, "hexcore-oracle", 6);
    let obs = sample_turn_obs();

    let r1 = sink.record_turn(&obs);
    assert!(r1.accepted);
    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker started first frame");

    let _r2 = sink.record_turn(&obs);
    let start = Instant::now();
    let r3 = sink.record_turn(&obs);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(1_000),
        "backpressure drop must not block (took {elapsed:?})"
    );
    assert!(!r3.accepted);
    assert!(r3.dropped_backpressure);
    assert!(sink.dropped_backpressure() >= 1);

    drop(release_tx);
    drop(sink);
}

#[test]
fn turn_stage_timings_encode_flat_fabrico11y_v2_fields_within_64_cap() {
    use hexcore_kernel::telemetry::HexCoreStageTimingsUs;
    use telemetry_fabrico11y::{MAX_JSON_LOG_FIELDS, encode_turn_log_with_stage_timings_json};

    let stages = HexCoreStageTimingsUs {
        pre_ground_us: 120,
        anchor_detect_us: 14,
        hybrid_recall_us: 210,
        rerank_lru_us: 85,
        warrant_verify_us: 19,
        deterministic_shortcircuits: 1,
        neural_tokens_saved: 148,
    };
    let encoded =
        encode_turn_log_with_stage_timings_json(&sample_turn_obs(), &stages).expect("encode turn");
    let parsed = Json::parse(&encoded).expect("valid turn json_log");
    assert_eq!(
        parsed.field("kind").and_then(Json::as_str),
        Some("json_log")
    );
    let fields = parsed
        .field("fields")
        .and_then(Json::as_object)
        .expect("fields object");
    assert_eq!(fields.len(), 42);
    assert!(fields.len() <= MAX_JSON_LOG_FIELDS);
    let f = parsed.field("fields").expect("fields");
    assert_eq!(
        f.field("hexcore_pre_ground_us").and_then(Json::as_u64),
        Some(120)
    );
    assert_eq!(
        f.field("hexcore_anchor_detect_us").and_then(Json::as_u64),
        Some(14)
    );
    assert_eq!(
        f.field("hexcore_hybrid_recall_us").and_then(Json::as_u64),
        Some(210)
    );
    assert_eq!(
        f.field("hexcore_rerank_lru_us").and_then(Json::as_u64),
        Some(85)
    );
    assert_eq!(
        f.field("hexcore_warrant_verify_us").and_then(Json::as_u64),
        Some(19)
    );
    assert_eq!(
        f.field("hexcore_total_overhead_us").and_then(Json::as_u64),
        Some(448)
    );
    assert_eq!(
        f.field("hexcore_within_fast_path_budget")
            .and_then(Json::as_bool),
        Some(true)
    );
    assert_eq!(
        f.field("hexcore_deterministic_shortcircuits")
            .and_then(Json::as_u64),
        Some(1)
    );
    assert_eq!(
        f.field("hexcore_neural_tokens_saved")
            .and_then(Json::as_u64),
        Some(148)
    );
}
