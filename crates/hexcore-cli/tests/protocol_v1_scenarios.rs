#![forbid(unsafe_code)]

//! Independent real-daemon behavioral verifier for `hexcore-protocol` v1.
//!
//! Executes all 14 scenario vectors under `crates/hexcore-protocol/vectors/scenarios/*.json`
//! against `env!("CARGO_BIN_EXE_hexcore")` (`daemon --llm-fake`), plus `hexcore attach`
//! v1 wire verification and adversarial `resolve_park` invariants.

mod protocol_v1_support;

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use protocol_v1_support::json::{Val, parse_json};
use protocol_v1_support::{Conn, DaemonEnv, ScenarioConfig, hexcore_bin, run_scenario};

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
fn scenario_03_mixed_v0_v1_lines() {
    run_scenario(
        include_str!("../../hexcore-protocol/vectors/scenarios/mixed_v0_v1_lines.json"),
        ScenarioConfig::default(),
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

#[cfg(target_os = "linux")]
#[test]
fn hexcore_attach_speaks_protocol_v1_over_uds_against_real_daemon() {
    let mut env = DaemonEnv::new(ScenarioConfig::default());
    env.start();

    let proxy_sock = env.root.join("p.sock");
    assert!(proxy_sock.as_os_str().len() < 108);
    let listener = UnixListener::bind(&proxy_sock).expect("bind proxy uds");
    listener.set_nonblocking(true).expect("nonblocking proxy");

    let stop = Arc::new(AtomicBool::new(false));
    let recorded: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stop_bg = Arc::clone(&stop);
    let rec_bg = Arc::clone(&recorded);
    let daemon_sock = env.sock_path.clone();

    let proxy_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((client, _)) => {
                    let stop_c = Arc::clone(&stop_bg);
                    let rec_c = Arc::clone(&rec_bg);
                    let dsock = daemon_sock.clone();
                    thread::spawn(move || {
                        let Ok(mut upstream) = UnixStream::connect(&dsock) else {
                            return;
                        };
                        let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut c_read = BufReader::new(client.try_clone().expect("clone c"));
                        let mut c_write = client;
                        let mut u_read = BufReader::new(upstream.try_clone().expect("clone u"));
                        while !stop_c.load(Ordering::Acquire) {
                            let mut req = String::new();
                            match c_read.read_line(&mut req) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let trimmed = req.trim_end_matches(['\r', '\n']).to_owned();
                                    rec_c.lock().expect("lock").push(trimmed);
                                    if upstream.write_all(req.as_bytes()).is_err()
                                        || upstream.flush().is_err()
                                    {
                                        break;
                                    }
                                    let mut resp = String::new();
                                    match u_read.read_line(&mut resp) {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {
                                            if c_write.write_all(resp.as_bytes()).is_err()
                                                || c_write.flush().is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let mut cmd = Command::new(hexcore_bin());
    cmd.args(["attach", "--socket"])
        .arg(&proxy_sock)
        .env("XDG_RUNTIME_DIR", &env.runtime_dir)
        .env("HEXCORE_STATE_DIR", &env.state_dir)
        .env("HEXCORE_CONFIG_PATH", &env.config_path)
        .env("HEXCORE_CREDENTIALS_PATH", &env.creds_path)
        .env("HEXCORE_AGENT_HOME", &env.home_dir);

    let mut pty_child =
        protocol_v1_support::pty::spawn_in_pty(cmd).expect("spawn hexcore attach in pty");

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if rec_len(&recorded) >= 2 {
            break;
        }
        if let Some(status) = pty_child.child.try_wait().expect("try_wait attach") {
            panic!("hexcore attach exited prematurely with {status}");
        }
        thread::sleep(Duration::from_millis(25));
    }

    // Send Ctrl+C / Ctrl+D to exit TUI cleanly.
    let _ = pty_child.master.write_all(&[0x03, 0x04]);
    let _ = pty_child.master.flush();
    stop.store(true, Ordering::Release);
    drop(pty_child);
    let _ = proxy_thread.join();

    let lines = recorded.lock().expect("lock recorded").clone();
    assert!(
        lines.len() >= 2,
        "expected hexcore attach to emit >= 2 v1 requests (hello + snapshot/poll_deltas), got {lines:?}"
    );
    let first = parse_json(&lines[0]).expect("parse first attach line");
    assert_eq!(
        first.field("v"),
        Some(&Val::Uint(1)),
        "line 0: {}",
        lines[0]
    );
    assert_eq!(
        first.field("op").and_then(Val::as_str),
        Some("hello"),
        "attach must send v1 hello first: {}",
        lines[0]
    );
    for (idx, line) in lines.iter().enumerate() {
        let v = parse_json(line).unwrap_or_else(|e| panic!("invalid JSON at {idx}: {e}: {line}"));
        assert_eq!(
            v.field("v"),
            Some(&Val::Uint(1)),
            "attach line {idx} must be v1: {line}"
        );
        assert!(
            !line.contains("\"submission_json\""),
            "attach must not emit v0 submission_json: {line}"
        );
    }
}

fn rec_len(rec: &Arc<Mutex<Vec<String>>>) -> usize {
    rec.lock().expect("lock").len()
}
