#![forbid(unsafe_code)]

//! Independent real-daemon behavioral verifier for `hexcore-protocol` v1.
//!
//! Executes all 13 non-v0 scenario vectors under `crates/hexcore-protocol/vectors/scenarios/*.json`
//! against `env!("CARGO_BIN_EXE_hexcore")` (`daemon --llm-fake`), verifies M5 v1-only rejection of
//! unversioned lines and §7.4 retirement of HTTP pairing ops to `milieu-gateway`, and checks
//! adversarial `resolve_park` invariants.

mod protocol_uds_support;

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use protocol_uds_support::json::{Val, parse_json};
use protocol_uds_support::{Conn, DaemonEnv, ScenarioConfig, run_scenario};

const WRITE_FILE_PARK_AND_FINISH_SCRIPT: &str = r#"{"turns":[{"visible":"Preparing workspace write.","tool_calls":[{"call_id":"call-write-1","tool_name":"write_file","args_json":"{\"rel_path\":\"src/lib.rs\",\"content\":\"pub fn ok() -> bool { true }\\n\"}"}]},{"visible":"Write completed."}]}"#;

const TWO_WRITE_FILES_SCRIPT: &str = r#"{"turns":[{"visible":"First write.","tool_calls":[{"call_id":"call-w1","tool_name":"write_file","args_json":"{\"rel_path\":\"src/a.rs\",\"content\":\"pub fn a() -> u8 { 1 }\\n\"}"}]},{"visible":"Second write.","tool_calls":[{"call_id":"call-w2","tool_name":"write_file","args_json":"{\"rel_path\":\"src/b.rs\",\"content\":\"pub fn b() -> u8 { 2 }\\n\"}"}]},{"visible":"Both done."}]}"#;

const DETACH_MULTI_CHUNK_SCRIPT: &str = r#"{"turns":[{"reasoning":"Thinking through multi-chunk turn.","visible":"Streaming a deliberately long multi-chunk response across sixteen-byte boundaries so client c1 can observe turn_started and close cleanly mid-turn while client c2 later observes turn_done with stop_reason completed and status sealed."}]}"#;

const RESTART_POST_SCRIPT: &str = r#"{"turns":[{"visible":"Completed after daemon restart."}]}"#;

fn park_script_cfg() -> ScenarioConfig {
    ScenarioConfig {
        initial_script_json: String::from(WRITE_FILE_PARK_AND_FINISH_SCRIPT),
        ..ScenarioConfig::default()
    }
}

#[test]
fn scenario_01_over_long_line() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/over_long_line.json"),
        ScenarioConfig::default(),
    );
}

#[test]
fn scenario_02_op_before_hello() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/op_before_hello.json"),
        ScenarioConfig::default(),
    );
}

#[test]
fn scenario_03_m5_v1_only_rejects_unversioned_lines() {
    let mut env = DaemonEnv::new(ScenarioConfig::default());
    env.start();

    // Unversioned line 1 (no "v") must be rejected with v1 bad_request (no v0 mode latch).
    let mut c0 = Conn::connect(&env.sock_path);
    c0.send_raw(r#"{"op":"list_devices"}"#);
    let r0 = parse_json(&c0.read_line_trimmed().expect("line 1 reply")).expect("json");
    assert_eq!(r0.field("v"), Some(&Val::Uint(1)));
    assert_eq!(r0.field("ok"), Some(&Val::Bool(false)));
    assert_eq!(
        r0.field("error")
            .and_then(|e| e.field("code"))
            .and_then(Val::as_str),
        Some("bad_request")
    );

    // Unversioned line after v1 hello must also return v1 bad_request with id:null.
    let mut c1 = Conn::connect(&env.sock_path);
    c1.send_raw(
        r#"{"v":1,"id":1,"op":"hello","major":1,"minor":0,"client_kind":"verifier-harness","caps":["soft_interrupt"]}"#,
    );
    let h1 = parse_json(&c1.read_line_trimmed().expect("hello")).expect("json");
    assert_eq!(h1.field("ok"), Some(&Val::Bool(true)));
    c1.send_raw(r#"{"op":"list_devices"}"#);
    let r1 = parse_json(&c1.read_line_trimmed().expect("unversioned reply")).expect("json");
    assert_eq!(r1.field("v"), Some(&Val::Uint(1)));
    assert_eq!(r1.field("id"), Some(&Val::Null));
    assert_eq!(r1.field("ok"), Some(&Val::Bool(false)));
    assert_eq!(
        r1.field("error")
            .and_then(|e| e.field("code"))
            .and_then(Val::as_str),
        Some("bad_request")
    );
}

#[test]
fn scenario_04_stream_epoch_changed_after_restart() {
    run_scenario(
        include_str!(
            "../../hexcore-protocol/vectors/scenarios/stream_epoch_changed_after_restart.json"
        ),
        ScenarioConfig::default(),
    );
}

#[test]
fn scenario_05_concurrent_resolve_park() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/concurrent_resolve_park.json"),
        park_script_cfg(),
    );
}

#[test]
fn scenario_06_park_expiry() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/park_expiry.json"),
        ScenarioConfig {
            initial_script_json: String::from(WRITE_FILE_PARK_AND_FINISH_SCRIPT),
            park_ttl_ms: Some(500),
            use_clock_file: true,
            ..ScenarioConfig::default()
        },
    );
}

#[test]
fn scenario_07_restart_reemits_turn_parked() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/restart_reemits_turn_parked.json"),
        ScenarioConfig {
            initial_script_json: String::from(WRITE_FILE_PARK_AND_FINISH_SCRIPT),
            restart_script_json: Some(String::from(RESTART_POST_SCRIPT)),
            ..ScenarioConfig::default()
        },
    );
}

#[test]
fn scenario_08_detach_mid_turn() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/detach_mid_turn.json"),
        ScenarioConfig {
            initial_script_json: String::from(DETACH_MULTI_CHUNK_SCRIPT),
            ..ScenarioConfig::default()
        },
    );
}

#[test]
fn scenario_09_single_instance_refusal() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/single_instance_refusal.json"),
        ScenarioConfig::default(),
    );
}

#[test]
fn scenario_10_resolve_park_dedup_before_validation() {
    run_scenario(
        include_str!(
            "../../hexcore-protocol/vectors/scenarios/resolve_park_dedup_before_validation.json"
        ),
        park_script_cfg(),
    );
}

#[test]
fn scenario_11_resolve_park_scope_class_mismatch() {
    run_scenario(
        include_str!(
            "../../hexcore-protocol/vectors/scenarios/resolve_park_scope_class_mismatch.json"
        ),
        park_script_cfg(),
    );
}

#[test]
fn scenario_12_reject_expired_park_ok() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/reject_expired_park_ok.json"),
        ScenarioConfig {
            initial_script_json: String::from(WRITE_FILE_PARK_AND_FINISH_SCRIPT),
            park_ttl_ms: Some(500),
            disable_auto_expiry: true,
            use_clock_file: true,
            ..ScenarioConfig::default()
        },
    );
}

#[test]
fn scenario_13_inactive_work_item() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/inactive_work_item.json"),
        ScenarioConfig::default(),
    );
}

#[test]
fn scenario_14_switch_away_and_back_reemits_park() {
    run_scenario(
        include_str!(
            "../../hexcore-protocol/vectors/scenarios/switch_away_and_back_reemits_park.json"
        ),
        park_script_cfg(),
    );
}

#[test]
fn scenario_inventory_covers_all_14_files() {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../hexcore-protocol/vectors/scenarios");
    let count = fs::read_dir(&dir)
        .expect("read scenarios dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .count();
    assert_eq!(
        count,
        14,
        "expected 14 scenario JSON files in {}",
        dir.display()
    );
}

fn poll_until_parked(conn: &mut Conn, epoch: &str, since: u64, req_id: u64) -> (u64, u64, String) {
    let mut cursor = since;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        conn.send_raw(&format!(
            "{{\"v\":1,\"id\":{req_id},\"op\":\"poll_deltas\",\"work_item_id\":\"1\",\"since_seq\":{cursor},\"stream_epoch\":\"{epoch}\",\"max_batch\":64,\"wait_ms\":250}}"
        ));
        let line = conn.read_line_trimmed().expect("poll reply");
        let v = parse_json(&line).expect("parse poll");
        assert_eq!(v.field("ok"), Some(&Val::Bool(true)), "poll failed: {line}");
        if let Some(hs) = v.field("head_seq").and_then(Val::as_u64) {
            cursor = hs;
        }
        if let Some(evs) = v.field("events").and_then(Val::as_arr) {
            for ev in evs {
                if ev.field("type").and_then(Val::as_str) == Some("turn_parked") {
                    let seq = ev.field("seq").and_then(Val::as_u64).expect("park seq");
                    let tid = ev
                        .field("turn_id")
                        .and_then(Val::as_u64)
                        .expect("park turn_id");
                    let digest = ev
                        .field("approval")
                        .and_then(|a| a.field("digest"))
                        .and_then(Val::as_str)
                        .expect("park digest")
                        .to_owned();
                    return (seq, tid, digest);
                }
            }
        }
    }
    panic!("timed out waiting for turn_parked");
}

#[test]
fn adversarial_resolve_park_rejects_missing_or_wrong_digest_and_keeps_note_inert() {
    let mut env = DaemonEnv::new(ScenarioConfig {
        initial_script_json: String::from(TWO_WRITE_FILES_SCRIPT),
        ..ScenarioConfig::default()
    });
    env.start();
    let mut conn = Conn::connect(&env.sock_path);
    conn.send_raw(
        r#"{"v":1,"id":1,"op":"hello","major":1,"minor":0,"client_kind":"verifier-harness","caps":["soft_interrupt"]}"#,
    );
    let hello = parse_json(&conn.read_line_trimmed().expect("hello")).expect("hello json");
    assert_eq!(hello.field("ok"), Some(&Val::Bool(true)));
    let epoch = hello
        .field("stream_epoch")
        .and_then(Val::as_str)
        .expect("epoch")
        .to_owned();

    conn.send_raw(
        r#"{"v":1,"id":2,"op":"submit","submission":{"request_id":"90001","work_item_id":"1","kind":{"type":"new_turn","text":"Two writes"}}}"#,
    );
    let sub = parse_json(&conn.read_line_trimmed().expect("submit")).expect("submit json");
    assert_eq!(sub.field("ok"), Some(&Val::Bool(true)));

    let (park_seq_1, turn_id, digest_1) = poll_until_parked(&mut conn, &epoch, 0, 3);

    // 1. Missing approved_digest with approved:true -> bad_request; park remains intact.
    conn.send_raw(&format!(
        "{{\"v\":1,\"id\":4,\"op\":\"submit\",\"submission\":{{\"request_id\":\"90002\",\"work_item_id\":\"1\",\"kind\":{{\"type\":\"resolve_park\",\"turn_id\":{turn_id},\"expected_seq\":{park_seq_1},\"approved\":true,\"scope\":\"once\"}}}}}}"
    ));
    let missing_resp =
        parse_json(&conn.read_line_trimmed().expect("missing digest")).expect("json");
    assert_eq!(missing_resp.field("ok"), Some(&Val::Bool(false)));
    assert_eq!(
        missing_resp
            .field("error")
            .and_then(|e| e.field("code"))
            .and_then(Val::as_str),
        Some("bad_request")
    );

    // 2. Wrong approved_digest -> digest_mismatch; park remains intact.
    let wrong_digest = "0".repeat(64);
    conn.send_raw(&format!(
        "{{\"v\":1,\"id\":5,\"op\":\"submit\",\"submission\":{{\"request_id\":\"90002\",\"work_item_id\":\"1\",\"kind\":{{\"type\":\"resolve_park\",\"turn_id\":{turn_id},\"expected_seq\":{park_seq_1},\"approved\":true,\"approved_digest\":\"{wrong_digest}\",\"scope\":\"once\"}}}}}}"
    ));
    let wrong_resp = parse_json(&conn.read_line_trimmed().expect("wrong digest")).expect("json");
    assert_eq!(wrong_resp.field("ok"), Some(&Val::Bool(false)));
    assert_eq!(
        wrong_resp
            .field("error")
            .and_then(|e| e.field("code"))
            .and_then(Val::as_str),
        Some("digest_mismatch")
    );

    // 3. Valid digest + scope:"once" + note:"session": must succeed, and note:"session" MUST NOT auto-approve write #2.
    conn.send_raw(&format!(
        "{{\"v\":1,\"id\":6,\"op\":\"submit\",\"submission\":{{\"request_id\":\"90002\",\"work_item_id\":\"1\",\"kind\":{{\"type\":\"resolve_park\",\"turn_id\":{turn_id},\"expected_seq\":{park_seq_1},\"approved\":true,\"approved_digest\":\"{digest_1}\",\"scope\":\"once\",\"note\":\"session\"}}}}}}"
    ));
    let ok_resp = parse_json(&conn.read_line_trimmed().expect("approve 1")).expect("json");
    assert_eq!(ok_resp.field("ok"), Some(&Val::Bool(true)));

    let (park_seq_2, turn_id_2, digest_2) = poll_until_parked(&mut conn, &epoch, park_seq_1, 7);
    assert!(park_seq_2 > park_seq_1);
    assert_eq!(turn_id_2, turn_id);

    conn.send_raw(&format!(
        "{{\"v\":1,\"id\":8,\"op\":\"submit\",\"submission\":{{\"request_id\":\"90003\",\"work_item_id\":\"1\",\"kind\":{{\"type\":\"resolve_park\",\"turn_id\":{turn_id_2},\"expected_seq\":{park_seq_2},\"approved\":true,\"approved_digest\":\"{digest_2}\",\"scope\":\"once\"}}}}}}"
    ));
    let ok_resp_2 = parse_json(&conn.read_line_trimmed().expect("approve 2")).expect("json");
    assert_eq!(ok_resp_2.field("ok"), Some(&Val::Bool(true)));
}

#[test]
fn retired_device_admin_ops_return_unknown_op_citing_milieu_gateway() {
    let mut env = DaemonEnv::new(ScenarioConfig::default());
    env.start();
    let mut conn = Conn::connect(&env.sock_path);
    conn.send_raw(
        r#"{"v":1,"id":1,"op":"hello","major":1,"minor":0,"client_kind":"verifier-harness","caps":["soft_interrupt"]}"#,
    );
    let hello = parse_json(&conn.read_line_trimmed().expect("hello")).expect("json");
    assert_eq!(hello.field("ok"), Some(&Val::Bool(true)));

    for (req_id, frame) in [
        (2, r#"{"v":1,"id":2,"op":"mint_pair"}"#),
        (3, r#"{"v":1,"id":3,"op":"list_devices"}"#),
        (
            4,
            r#"{"v":1,"id":4,"op":"revoke_device","subject":"dev-1"}"#,
        ),
    ] {
        conn.send_raw(frame);
        let resp = parse_json(&conn.read_line_trimmed().expect("admin reply")).expect("json");
        assert_eq!(resp.field("id"), Some(&Val::Uint(req_id)));
        assert_eq!(resp.field("ok"), Some(&Val::Bool(false)));
        let err = resp.field("error").expect("error object");
        assert_eq!(
            err.field("code").and_then(Val::as_str),
            Some("unknown_op"),
            "expected unknown_op for {frame}: {resp:?}"
        );
        let detail = err
            .field("detail")
            .and_then(Val::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            detail.contains("milieu-gateway") || detail.contains("milieu"),
            "expected detail citing retirement to milieu-gateway for {frame}, got `{detail}`"
        );
    }
}

#[test]
fn snapshot_after_parked_daemon_restart_includes_in_flight_for_turn_status_parked() {
    let mut env = DaemonEnv::new(ScenarioConfig {
        initial_script_json: String::from(WRITE_FILE_PARK_AND_FINISH_SCRIPT),
        restart_script_json: Some(String::from(RESTART_POST_SCRIPT)),
        ..ScenarioConfig::default()
    });
    env.start();

    {
        let mut c1 = Conn::connect(&env.sock_path);
        c1.send_raw(
            r#"{"v":1,"id":1,"op":"hello","major":1,"minor":0,"client_kind":"verifier-harness","caps":["soft_interrupt"]}"#,
        );
        let h1 = parse_json(&c1.read_line_trimmed().expect("hello 1")).expect("hello 1 json");
        assert_eq!(h1.field("ok"), Some(&Val::Bool(true)));
        let epoch1 = h1
            .field("stream_epoch")
            .and_then(Val::as_str)
            .expect("epoch 1")
            .to_owned();
        c1.send_raw(
            r#"{"v":1,"id":2,"op":"submit","submission":{"request_id":"91001","work_item_id":"1","kind":{"type":"new_turn","text":"Park across restart"}}}"#,
        );
        let sub = parse_json(&c1.read_line_trimmed().expect("submit")).expect("submit json");
        assert_eq!(sub.field("ok"), Some(&Val::Bool(true)));
        let (_seq, _tid, _digest) = poll_until_parked(&mut c1, &epoch1, 0, 3);
    }

    env.restart();

    let mut c2 = Conn::connect(&env.sock_path);
    c2.send_raw(
        r#"{"v":1,"id":1,"op":"hello","major":1,"minor":0,"client_kind":"verifier-harness","caps":["soft_interrupt"]}"#,
    );
    let h2 = parse_json(&c2.read_line_trimmed().expect("hello 2")).expect("hello 2 json");
    assert_eq!(h2.field("ok"), Some(&Val::Bool(true)));

    c2.send_raw(r#"{"v":1,"id":2,"op":"snapshot","work_item_id":"1"}"#);
    let raw_snap = c2.read_line_trimmed().expect("snapshot after restart");
    let snap = parse_json(&raw_snap).expect("snapshot json");
    assert_eq!(snap.field("ok"), Some(&Val::Bool(true)), "{raw_snap}");
    assert_eq!(
        snap.field("turn_status").and_then(Val::as_str),
        Some("parked"),
        "{raw_snap}"
    );
    let in_flight_tid = snap
        .field("in_flight")
        .and_then(|inf| inf.field("turn_id"))
        .and_then(Val::as_u64)
        .expect("parked snapshot must contain in_flight.turn_id");
    let parked_tid = snap
        .field("parked")
        .and_then(|pk| pk.field("turn_id"))
        .and_then(Val::as_u64)
        .expect("parked snapshot must contain parked.turn_id");
    assert_eq!(in_flight_tid, parked_tid, "{raw_snap}");
}
