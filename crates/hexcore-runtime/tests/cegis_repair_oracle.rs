#![forbid(unsafe_code)]

//! Room 1 black-box oracle suite for Wave 9 bounded 1-step `[COUNTEREXAMPLE]` CEGIS
//! repair loops (`enforce_and_repair_tool_slot_warrants` and
//! `synthesize_grounded_report_with_cegis_repair`) over live `AcumenClient` passed as
//! `&mut dyn DynPrefixSlotDecisionPort`.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use hexcore_kernel::context::ModelDialect;
use hexcore_kernel::json::Json;
use hexcore_kernel::voc::EpistemicStepFrame;
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_ports::model::{
    CanonicalJsonSchema, DynDecisionPort, SamplingPolicy, StratifiedPrompt,
};
use hexcore_runtime::transducer::{
    CegisSlotRepairOutcome, enforce_and_repair_tool_slot_warrants,
    synthesize_grounded_report_with_cegis_repair,
};
use llm_acumen::wire::{UDS_FRAME_TAG_DELTA, UDS_FRAME_TAG_TERMINAL};
use llm_acumen::{AcumenClient, AcumenConfig, AcumenTransportMode};

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn slot<'a>(name: &'a str, requirement: SlotRequirement) -> ToolSlotSpec<'a> {
    ToolSlotSpec { name, requirement }
}

fn grounded_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| String::from(*s)).collect()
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

fn write_json_response(
    stream: &mut UnixStream,
    visible_json: &str,
    prefix_hit: bool,
    slot_id: u32,
    kv_epoch: u64,
    cached_tokens: u64,
) {
    let frame = EpistemicStepFrame {
        top32_entropy_micronats: 500_000,
        moe_router_dispersion_ppm: 100_000,
        think_cycle_hamming_q16: 32_768,
        tier_hits: [1, 1, 1],
        active_lora_epoch: 1,
        d8_step_hash: 0x99,
        flags: 0,
    };
    let mut delta_json = String::from(r#"{"kind":"visible","text":"#);
    hexcore_kernel::json::push_json_escaped(&mut delta_json, visible_json);
    delta_json.push('}');
    stream.write_all(&[UDS_FRAME_TAG_DELTA]).unwrap();
    stream
        .write_all(&(delta_json.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(delta_json.as_bytes()).unwrap();
    stream.write_all(&frame.to_le_bytes()).unwrap();

    let term = format!(
        r#"{{"stop_reason":"stop","prompt_tokens":100,"cached_tokens":{cached_tokens},"completion_tokens":12,"reasoning_tokens":0,"prefix_slot_hit":{prefix_hit},"prefix_slot":{slot_id},"kv_epoch":{kv_epoch},"active_lora_epoch":1}}"#
    );
    stream.write_all(&[UDS_FRAME_TAG_TERMINAL]).unwrap();
    stream
        .write_all(&(term.len() as u32).to_be_bytes())
        .unwrap();
    stream.write_all(term.as_bytes()).unwrap();
    stream.flush().unwrap();
}

fn new_client(sock_path: PathBuf) -> AcumenClient {
    AcumenClient::new(AcumenConfig {
        transport: AcumenTransportMode::UnixSocket {
            path: sock_path,
            allow_ephemeral_dev: true,
        },
        model_id: String::from("acumen-cegis-oracle"),
        read_timeout_ms: 2_000,
    })
    .expect("construct AcumenClient")
}

#[test]
fn cegis_tool_slot_repair_preserves_zones_and_hits_prefix_slot_once() {
    let sock_path = std::env::temp_dir().join(format!(
        "hexcore-w9-verif-cegis-tool-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let _guard = SocketGuard(sock_path.clone());
    let listener = UnixListener::bind(&sock_path).expect("bind tool-slot listener");

    let server = thread::spawn(move || {
        // Call 1: initial priming turn (Populates slot_id = 1, kv_epoch = 7)
        let (mut s1, _) = listener.accept().expect("accept initial turn");
        let req1 = read_uds_request(&mut s1);
        let z1_init = req1
            .field("zone1")
            .and_then(Json::as_str)
            .unwrap()
            .to_owned();
        let z2_init = req1
            .field("zone2")
            .and_then(Json::as_str)
            .unwrap()
            .to_owned();
        assert_eq!(req1.field("restore_prefix_slot"), None);
        write_json_response(
            &mut s1,
            r#"{"path":"src/lib.rs","filter":"invented"}"#,
            false,
            1,
            7,
            0,
        );

        // Call 2: CEGIS [COUNTEREXAMPLE] repair pass
        let (mut s2, _) = listener.accept().expect("accept repair turn");
        let req2 = read_uds_request(&mut s2);
        assert_eq!(
            req2.field("zone1").and_then(Json::as_str),
            Some(z1_init.as_str())
        );
        assert_eq!(
            req2.field("zone2").and_then(Json::as_str),
            Some(z2_init.as_str())
        );
        let z3_repair = req2.field("zone3").and_then(Json::as_str).unwrap();
        assert!(z3_repair.contains("[COUNTEREXAMPLE]"));
        assert_eq!(
            req2.field("restore_prefix_slot").and_then(Json::as_u64),
            Some(1)
        );
        assert_eq!(
            req2.field("restore_kv_epoch").and_then(Json::as_u64),
            Some(7)
        );
        write_json_response(&mut s2, r#"{"path":"src/lib.rs"}"#, true, 1, 7, 96);
    });

    let mut client = new_client(sock_path);
    let base_prompt = StratifiedPrompt::flat(
        b"z1-system-warrant".to_vec(),
        b"z2-grounded-facts: src/lib.rs".to_vec(),
        1,
        b"z3-tool-call".to_vec(),
        256,
        1,
    );
    let prime_schema =
        CanonicalJsonSchema::new("prime", r#"{"type":"object"}"#, true).expect("valid schema");
    let first_decision = client
        .decide_dyn(&base_prompt, &prime_schema, SamplingPolicy::deterministic())
        .expect("priming turn succeeds");

    let specs = [
        slot("path", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let facts = grounded_set(&["src/lib.rs"]);

    let outcome = enforce_and_repair_tool_slot_warrants(
        &mut client,
        &base_prompt,
        &specs,
        &first_decision.output.raw_json,
        &facts,
    )
    .expect("cegis tool slot repair succeeds");

    server.join().expect("join server");

    match outcome {
        CegisSlotRepairOutcome::Proceed {
            sanitized_args_json,
            stripped_slots,
            repairs_used,
            prefix_slot_receipt,
            ..
        } => {
            assert_eq!(repairs_used, 1);
            assert!(stripped_slots.is_empty());
            assert!(prefix_slot_receipt.hit);
            assert_eq!(prefix_slot_receipt.slot_id, Some(1));
            let parsed = Json::parse(&sanitized_args_json).expect("valid repaired JSON");
            assert_eq!(
                parsed.field("path").and_then(Json::as_str),
                Some("src/lib.rs")
            );
            assert_eq!(parsed.field("filter"), None);
        }
        other => panic!("expected Proceed, got {other:?}"),
    }
}

#[test]
fn cegis_tool_slot_abstains_with_zero_calls_on_ungrounded_required_and_caps_stubborn_optional() {
    // 1. Ungrounded required -> AbstainClarify with 0 model calls.
    let sock_abstain = std::env::temp_dir().join(format!(
        "hexcore-w9-verif-cegis-abstain-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_abstain);
    let _guard1 = SocketGuard(sock_abstain.clone());
    let _listener_unused = UnixListener::bind(&sock_abstain).expect("bind abstain listener");

    let mut client1 = new_client(sock_abstain);
    let base_prompt = StratifiedPrompt::flat(
        b"z1-sys".to_vec(),
        b"z2-facts".to_vec(),
        1,
        b"z3-call".to_vec(),
        128,
        1,
    );
    let specs = [
        slot("path", SlotRequirement::Required),
        slot("filter", SlotRequirement::Optional),
    ];
    let facts = grounded_set(&["src/lib.rs"]);
    let outcome = enforce_and_repair_tool_slot_warrants(
        &mut client1,
        &base_prompt,
        &specs,
        r#"{"path":"src/missing.rs"}"#,
        &facts,
    )
    .expect("abstain check succeeds");
    match outcome {
        CegisSlotRepairOutcome::AbstainClarify {
            indeterminate_slots,
            repairs_used,
            ..
        } => {
            assert_eq!(repairs_used, 0);
            assert_eq!(indeterminate_slots, vec![String::from("path")]);
        }
        other => panic!("expected AbstainClarify, got {other:?}"),
    }

    // 2. Stubborn optional fabrication after 1 repair -> caps at repairs_used == 1 & strips optional.
    let sock_stubborn = std::env::temp_dir().join(format!(
        "hexcore-w9-verif-cegis-stubborn-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_stubborn);
    let _guard2 = SocketGuard(sock_stubborn.clone());
    let listener2 = UnixListener::bind(&sock_stubborn).expect("bind stubborn listener");
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let calls_srv = calls.clone();

    let server = thread::spawn(move || {
        let (mut s, _) = listener2.accept().expect("accept single repair");
        calls_srv.fetch_add(1, Ordering::SeqCst);
        let req = read_uds_request(&mut s);
        assert!(
            req.field("zone3")
                .and_then(Json::as_str)
                .unwrap()
                .contains("[COUNTEREXAMPLE]")
        );
        // Stubbornly keep fabricating optional `filter`
        write_json_response(
            &mut s,
            r#"{"path":"src/lib.rs","filter":"still_fabricated"}"#,
            true,
            1,
            9,
            64,
        );
    });

    let mut client2 = new_client(sock_stubborn);
    let stubborn_outcome = enforce_and_repair_tool_slot_warrants(
        &mut client2,
        &base_prompt,
        &specs,
        r#"{"path":"src/lib.rs","filter":"fabricated"}"#,
        &facts,
    )
    .expect("stubborn optional repair completes");

    server.join().expect("join stubborn server");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    match stubborn_outcome {
        CegisSlotRepairOutcome::Proceed {
            sanitized_args_json,
            stripped_slots,
            repairs_used,
            ..
        } => {
            assert_eq!(repairs_used, 1);
            assert_eq!(stripped_slots, vec![String::from("filter")]);
            let parsed = Json::parse(&sanitized_args_json).expect("valid sanitized JSON");
            assert_eq!(
                parsed.field("path").and_then(Json::as_str),
                Some("src/lib.rs")
            );
            assert_eq!(parsed.field("filter"), None);
        }
        other => panic!("expected Proceed with stripped optional, got {other:?}"),
    }
}

#[test]
fn cegis_grounded_report_repairs_fabricated_symbol_and_caps_stubborn_fabrication() {
    // 1. Repaired on 1st [COUNTEREXAMPLE] pass with Zone 2 preserved and PrefixSlot hit.
    let sock_ok = std::env::temp_dir().join(format!(
        "hexcore-w9-verif-cegis-rep-ok-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_ok);
    let _guard1 = SocketGuard(sock_ok.clone());
    let listener1 = UnixListener::bind(&sock_ok).expect("bind report ok listener");

    let server1 = thread::spawn(move || {
        // Initial Pass 3: fabricates `ghost_symbol`
        let (mut s1, _) = listener1.accept().expect("accept initial report");
        let req1 = read_uds_request(&mut s1);
        let z2_1 = req1
            .field("zone2")
            .and_then(Json::as_str)
            .unwrap()
            .to_owned();
        let bad_report = r#"{"claims":[{"topic":"symbols","statement":"Uses ghost_symbol","cited_files":["src/lib.rs"],"cited_symbols":["ghost_symbol"],"epistemic_status":"verified"}],"gaps":[],"next_checks":[]}"#;
        write_json_response(&mut s1, bad_report, false, 1, 5, 0);

        // Repair Pass: Zone 2 identical, Zone 3 has [COUNTEREXAMPLE], restore_prefix_slot=1
        let (mut s2, _) = listener1.accept().expect("accept repair report");
        let req2 = read_uds_request(&mut s2);
        assert_eq!(
            req2.field("zone2").and_then(Json::as_str),
            Some(z2_1.as_str())
        );
        assert!(
            req2.field("zone3")
                .and_then(Json::as_str)
                .unwrap()
                .contains("[COUNTEREXAMPLE")
        );
        assert_eq!(
            req2.field("restore_prefix_slot").and_then(Json::as_u64),
            Some(1)
        );
        let fixed_report = r#"{"claims":[{"topic":"symbols","statement":"Uses real_fn","cited_files":["src/lib.rs"],"cited_symbols":["real_fn"],"epistemic_status":"verified"}],"gaps":[],"next_checks":[]}"#;
        write_json_response(&mut s2, fixed_report, true, 1, 5, 256);
    });

    let mut client1 = new_client(sock_ok);
    let paths = grounded_set(&["local:src/lib.rs"]);
    let idents = grounded_set(&["real_fn"]);
    let outcome1 = synthesize_grounded_report_with_cegis_repair(
        &mut client1,
        "FILE src/lib.rs: pub fn real_fn() {}",
        &paths,
        &idents,
        "local",
        ModelDialect::generic(),
        512,
        1,
    )
    .expect("report repair succeeds");
    server1.join().expect("join report ok server");

    assert_eq!(outcome1.repairs_used, 1);
    assert!(outcome1.remaining_violations.is_empty());
    assert!(outcome1.repair_prefix_receipt.expect("repair receipt").hit);

    // 2. Stubborn report fabrication stops at repairs_used == 1 with non-empty remaining_violations.
    let sock_bad = std::env::temp_dir().join(format!(
        "hexcore-w9-verif-cegis-rep-bad-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&sock_bad);
    let _guard2 = SocketGuard(sock_bad.clone());
    let listener2 = UnixListener::bind(&sock_bad).expect("bind report bad listener");

    let server2 = thread::spawn(move || {
        for idx in 0..2 {
            let (mut s, _) = listener2.accept().expect("accept stubborn report");
            let _ = read_uds_request(&mut s);
            let bad = r#"{"claims":[{"topic":"symbols","statement":"Uses phantom_sym","cited_files":["src/lib.rs"],"cited_symbols":["phantom_sym"],"epistemic_status":"verified"}],"gaps":[],"next_checks":[]}"#;
            write_json_response(&mut s, bad, idx > 0, 1, 6, if idx > 0 { 256 } else { 0 });
        }
    });

    let mut client2 = new_client(sock_bad);
    let outcome2 = synthesize_grounded_report_with_cegis_repair(
        &mut client2,
        "FILE src/lib.rs: pub fn real_fn() {}",
        &paths,
        &idents,
        "local",
        ModelDialect::generic(),
        512,
        1,
    )
    .expect("stubborn report returns bounded outcome");
    server2.join().expect("join report bad server");

    assert_eq!(outcome2.repairs_used, 1);
    assert!(!outcome2.remaining_violations.is_empty());
}
