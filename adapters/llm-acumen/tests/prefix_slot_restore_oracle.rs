#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 9 `AcumenClient` physical GPU `PrefixSlotTable`
//! restore (`restore_prefix_slot`, `restore_kv_epoch`, `PrefixSlotReceipt`) and live
//! `PrefixSlotModelPort::stream_turn_observing_steps` early VoC halting.

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use hexcore_kernel::json::Json;
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_ports::model::{
    DeliberativeStreamPort, ModelStreamDelta, PrefixSlotModelPort, SamplingPolicy,
    StratifiedPrompt, ToolGrammarMode,
};
use llm_acumen::wire::{UDS_FRAME_TAG_DELTA, UDS_FRAME_TAG_TERMINAL};
use llm_acumen::{AcumenClient, AcumenConfig, AcumenTransportMode};

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn read_uds_request(stream: &mut UnixStream) -> Json {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).expect("read request len");
    let req_len = u32::from_be_bytes(len_buf) as usize;
    let mut req_buf = vec![0u8; req_len];
    stream.read_exact(&mut req_buf).expect("read request body");
    let req_str = std::str::from_utf8(&req_buf).expect("utf8 request");
    Json::parse(req_str).expect("parse request json")
}

fn write_delta(stream: &mut UnixStream, text: &str, frame: &EpistemicStepFrame) {
    let payload = format!(r#"{{"kind":"visible","text":"{text}"}}"#);
    stream.write_all(&[UDS_FRAME_TAG_DELTA]).unwrap();
    stream
        .write_all(&(payload.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(payload.as_bytes()).unwrap();
    stream.write_all(&frame.to_le_bytes()).unwrap();
}

fn write_terminal(stream: &mut UnixStream, term_json: &str) {
    stream.write_all(&[UDS_FRAME_TAG_TERMINAL]).unwrap();
    stream
        .write_all(&(term_json.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(term_json.as_bytes()).unwrap();
    stream.flush().unwrap();
}

#[test]
fn acumen_client_restores_prefix_slot_across_turns_and_halts_on_step_callback() {
    let sock_path = std::env::temp_dir().join(format!(
        "hexcore-w9-verif-prefix-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let _guard = SocketGuard(sock_path.clone());
    let listener = UnixListener::bind(&sock_path).expect("bind UDS listener");

    let step_frame = EpistemicStepFrame {
        top32_entropy_micronats: 900_000,
        moe_router_dispersion_ppm: 120_000,
        think_cycle_hamming_q16: 32_768,
        tier_hits: [1, 2, 3],
        active_lora_epoch: 3,
        d8_step_hash: 0x1122_3344_5566_7788,
        flags: 0,
    };

    let server = thread::spawn(move || {
        // Turn 1: cold miss, no restore_prefix_slot in request.
        let (mut s1, _) = listener.accept().expect("accept turn 1");
        let req1 = read_uds_request(&mut s1);
        assert_eq!(req1.field("restore_prefix_slot"), None);
        assert_eq!(req1.field("restore_kv_epoch"), None);
        write_delta(&mut s1, "turn1", &step_frame);
        write_terminal(
            &mut s1,
            r#"{"stop_reason":"stop","prompt_tokens":128,"cached_tokens":0,"completion_tokens":4,"reasoning_tokens":0,"prefix_slot_hit":false,"prefix_slot":2,"kv_epoch":11,"active_lora_epoch":3}"#,
        );

        // Turn 2: same Zone 1 + Zone 2, expects restore_prefix_slot=2 and restore_kv_epoch=11.
        let (mut s2, _) = listener.accept().expect("accept turn 2");
        let req2 = read_uds_request(&mut s2);
        assert_eq!(
            req2.field("restore_prefix_slot").and_then(Json::as_u64),
            Some(2)
        );
        assert_eq!(
            req2.field("restore_kv_epoch").and_then(Json::as_u64),
            Some(11)
        );
        write_delta(&mut s2, "turn2", &step_frame);
        write_terminal(
            &mut s2,
            r#"{"stop_reason":"stop","prompt_tokens":160,"cached_tokens":128,"completion_tokens":5,"reasoning_tokens":0,"prefix_slot_hit":true,"prefix_slot":2,"kv_epoch":11,"active_lora_epoch":3}"#,
        );

        // Turn 3: stream 3 delta frames; client halts on step 2.
        let (mut s3, _) = listener.accept().expect("accept turn 3");
        let req3 = read_uds_request(&mut s3);
        assert_eq!(
            req3.field("restore_prefix_slot").and_then(Json::as_u64),
            Some(2)
        );
        write_delta(&mut s3, "f1", &step_frame);
        write_delta(&mut s3, "f2", &step_frame);
        let _ = write_delta_ignoring_broken_pipe(&mut s3, "f3", &step_frame);
    });

    let cfg = AcumenConfig {
        transport: AcumenTransportMode::UnixSocket {
            path: sock_path,
            allow_ephemeral_dev: true,
        },
        model_id: String::from("acumen-w9-oracle"),
        read_timeout_ms: 2_000,
    };
    let mut client = AcumenClient::new(cfg).expect("construct AcumenClient");

    let turn1_prompt = StratifiedPrompt::flat(
        b"zone1-immutable-sys".to_vec(),
        b"zone2-grounded-evidence".to_vec(),
        1,
        b"zone3-turn-1".to_vec(),
        128,
        1,
    );
    let _deltas1: Vec<ModelStreamDelta> = client
        .stream_turn(
            &turn1_prompt,
            ToolGrammarMode::Auto,
            SamplingPolicy::deterministic(),
        )
        .expect("turn 1 stream")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect turn 1");

    let r1 = client.last_prefix_slot_receipt();
    assert!(!r1.hit);
    assert_eq!(r1.slot_id, Some(2));
    assert_eq!(r1.kv_epoch, 11);
    assert_eq!(r1.active_lora_epoch, 3);
    assert_eq!(r1.cached_prefix_tokens, 0);
    assert_eq!(client.prefix_slot_table().len(), 1);

    // Turn 2: same Zone 1 + Zone 2, new Zone 3.
    let turn2_prompt = StratifiedPrompt::flat(
        b"zone1-immutable-sys".to_vec(),
        b"zone2-grounded-evidence".to_vec(),
        1,
        b"zone3-turn-2".to_vec(),
        128,
        2,
    );
    let deltas2: Vec<ModelStreamDelta> = client
        .stream_turn(
            &turn2_prompt,
            ToolGrammarMode::Auto,
            SamplingPolicy::deterministic(),
        )
        .expect("turn 2 stream")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect turn 2");

    let r2 = client.last_prefix_slot_receipt();
    assert!(r2.hit);
    assert_eq!(r2.slot_id, Some(2));
    assert_eq!(r2.kv_epoch, 11);
    assert_eq!(r2.cached_prefix_tokens, 128);
    let sealed = deltas2
        .iter()
        .find_map(|d| match d {
            ModelStreamDelta::TurnSealed(s) => Some(s),
            _ => None,
        })
        .expect("TurnSealed present on turn 2");
    assert_eq!(sealed.cache_hit_bytes, 128);

    // Turn 3: stream_turn_observing_steps halts on step 2.
    let turn3_prompt = StratifiedPrompt::flat(
        b"zone1-immutable-sys".to_vec(),
        b"zone2-grounded-evidence".to_vec(),
        1,
        b"zone3-turn-3".to_vec(),
        128,
        3,
    );
    let observed = AtomicUsize::new(0);
    let (_deltas3, _r3, halted) = PrefixSlotModelPort::stream_turn_observing_steps(
        &mut client,
        &turn3_prompt,
        ToolGrammarMode::Auto,
        SamplingPolicy::deterministic(),
        &mut |_frame| {
            let count = observed.fetch_add(1, Ordering::SeqCst) + 1;
            count < 2
        },
    )
    .expect("turn 3 stream_turn_observing_steps");

    server.join().expect("join server thread");
    assert!(halted);
    assert_eq!(observed.load(Ordering::SeqCst), 2);
    assert_eq!(client.last_step_frames().len(), 2);
}

fn write_delta_ignoring_broken_pipe(
    stream: &mut UnixStream,
    text: &str,
    frame: &EpistemicStepFrame,
) -> std::io::Result<()> {
    let payload = format!(r#"{{"kind":"visible","text":"{text}"}}"#);
    stream.write_all(&[UDS_FRAME_TAG_DELTA])?;
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(payload.as_bytes())?;
    stream.write_all(&frame.to_le_bytes())?;
    stream.flush()
}
