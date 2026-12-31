#![forbid(unsafe_code)]

//! Room-1 frozen black-box oracle for `W16-H5` narrowed `"latent_memory"` protocol:
//! - Negotiable capability `"latent_memory"` (never `"latent_memory_v1"`).
//! - Integer-only `EventPayload::LatentMemory` roundtrip & strict invalid-field rejection.
//! - `ControlCommand::{PinLatentPacket, EvictLatentPacket, ForceColdSearch}` roundtrips & rejection.
//! - Negative proofs: `EvidenceAdmission` never admits `CompressedLatent`; killed
//!   `PromoteLatentPacket` and `OffContextRouterVerdict` are strictly rejected.

use hexcore_protocol::{
    CAP_LATENT_MEMORY, ControlCommand, ErrorCode, EventPayload, EvidenceAdmission, Lane,
    MAX_ENGRAM_HIT_BPS, RequestEnvelope, RequestOp, ResponseBody, ResponseEnvelope, ResponseResult,
    SequencedEvent, Submission, SubmissionKind, decode_event, decode_request, decode_response,
    encode_event, encode_request, encode_response,
};

#[test]
fn latent_memory_capability_is_evergreen_and_rejects_v1_suffix() {
    assert_eq!(CAP_LATENT_MEMORY, "latent_memory");
    assert_eq!(MAX_ENGRAM_HIT_BPS, 10_000);

    // Hello request with canonical `"latent_memory"` capability roundtrips byte-identically.
    let hello_req = RequestEnvelope {
        id: 7,
        op: RequestOp::Hello {
            major: 1,
            minor: 0,
            client_kind: String::from("milieu-bridge"),
            caps: vec![
                String::from("soft_interrupt"),
                String::from(CAP_LATENT_MEMORY),
            ],
        },
    };
    let wire_req = encode_request(&hello_req);
    assert!(wire_req.contains("\"latent_memory\""));
    assert!(!wire_req.contains("latent_memory_v1"));
    assert_eq!(decode_request(&wire_req).expect("decode hello"), hello_req);

    // Hello response advertising `"latent_memory"` roundtrips byte-identically.
    let hello_resp = ResponseEnvelope {
        id: Some(7),
        body: ResponseBody::Ok(ResponseResult::Hello {
            client_id: String::from("c-1"),
            server_major: 1,
            server_minor: 0,
            stream_epoch: String::from("0123456789abcdef0123456789abcdef"),
            server_caps: vec![
                String::from("soft_interrupt"),
                String::from(CAP_LATENT_MEMORY),
            ],
            active_work_item_id: 1,
            head_seq: alloc_btree_one(1, 0),
        }),
    };
    let wire_resp = encode_response(&hello_resp);
    assert_eq!(
        decode_response(&wire_resp).expect("decode hello resp"),
        hello_resp
    );

    // Forbidden versioned capability `"latent_memory_v1"` is rejected on both request & response.
    let bad_req = r#"{"v":1,"id":8,"op":"hello","major":1,"minor":0,"client_kind":"milieu","caps":["latent_memory_v1"]}"#;
    assert_eq!(
        decode_request(bad_req).unwrap_err().code,
        ErrorCode::BadRequest
    );
    let bad_resp = r#"{"v":1,"id":8,"ok":true,"client_id":"c-1","server_major":1,"server_minor":0,"stream_epoch":"0123456789abcdef0123456789abcdef","server_caps":["latent_memory_v1"],"active_work_item_id":"1","head_seq":{"1":0}}"#;
    assert_eq!(
        decode_response(bad_resp).unwrap_err().code,
        ErrorCode::BadRequest
    );
}

#[test]
fn latent_memory_event_roundtrips_integer_only_and_rejects_invalid_fields() {
    let ev = SequencedEvent {
        seq: 42,
        work_item_id: 9,
        payload: EventPayload::LatentMemory {
            gdn_state_bytes: 16 * 1024 * 1024,
            hola_active_slots: 6,
            hlpt_shared_kv_bytes: 64 * 1024 * 1024,
            loop_dedup_pruned_tokens: 128,
            engram_hit_bps: 8_750,
            conformal_wealth_q16: 131_072,
            ville_alarm: true,
            loop_kl_shift_q16: None,
            council_jsd_q16: None,
        },
    };
    let wire = encode_event(&ev);
    let expected = r#"{"seq":42,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":16777216,"hola_active_slots":6,"hlpt_shared_kv_bytes":67108864,"loop_dedup_pruned_tokens":128,"engram_hit_bps":8750,"conformal_wealth_q16":131072,"ville_alarm":true}"#;
    assert_eq!(wire, expected);
    assert_eq!(decode_event(&wire).expect("decode latent_memory"), ev);

    // Optional loop_kl_shift_q16 and council_jsd_q16 roundtrip cleanly and accept explicit null.
    let ev_with_shifts = SequencedEvent {
        seq: 43,
        work_item_id: 9,
        payload: EventPayload::LatentMemory {
            gdn_state_bytes: 16 * 1024 * 1024,
            hola_active_slots: 6,
            hlpt_shared_kv_bytes: 64 * 1024 * 1024,
            loop_dedup_pruned_tokens: 128,
            engram_hit_bps: 8_750,
            conformal_wealth_q16: 131_072,
            ville_alarm: false,
            loop_kl_shift_q16: Some(16_384),
            council_jsd_q16: Some(24_000),
        },
    };
    let wire_shifts = encode_event(&ev_with_shifts);
    assert!(wire_shifts.contains("\"loop_kl_shift_q16\":16384"));
    assert!(wire_shifts.contains("\"council_jsd_q16\":24000"));
    assert_eq!(
        decode_event(&wire_shifts).expect("decode latent_memory with shifts"),
        ev_with_shifts
    );

    let wire_null_jsd = r#"{"seq":44,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":16,"hola_active_slots":2,"hlpt_shared_kv_bytes":32,"loop_dedup_pruned_tokens":4,"engram_hit_bps":9000,"conformal_wealth_q16":65536,"ville_alarm":false,"loop_kl_shift_q16":4096,"council_jsd_q16":null}"#;
    assert_eq!(
        decode_event(wire_null_jsd).expect("decode null council_jsd_q16"),
        SequencedEvent {
            seq: 44,
            work_item_id: 9,
            payload: EventPayload::LatentMemory {
                gdn_state_bytes: 16,
                hola_active_slots: 2,
                hlpt_shared_kv_bytes: 32,
                loop_dedup_pruned_tokens: 4,
                engram_hit_bps: 9_000,
                conformal_wealth_q16: 65_536,
                ville_alarm: false,
                loop_kl_shift_q16: Some(4_096),
                council_jsd_q16: None,
            },
        }
    );

    for bad_opt in [
        r#"{"seq":45,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":1,"hola_active_slots":1,"hlpt_shared_kv_bytes":1,"loop_dedup_pruned_tokens":0,"engram_hit_bps":1000,"conformal_wealth_q16":65536,"ville_alarm":false,"loop_kl_shift_q16":-1}"#,
        r#"{"seq":45,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":1,"hola_active_slots":1,"hlpt_shared_kv_bytes":1,"loop_dedup_pruned_tokens":0,"engram_hit_bps":1000,"conformal_wealth_q16":65536,"ville_alarm":false,"loop_kl_shift_q16":0.25}"#,
        r#"{"seq":45,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":1,"hola_active_slots":1,"hlpt_shared_kv_bytes":1,"loop_dedup_pruned_tokens":0,"engram_hit_bps":1000,"conformal_wealth_q16":65536,"ville_alarm":false,"loop_kl_shift_q16":"16384"}"#,
        r#"{"seq":45,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":1,"hola_active_slots":1,"hlpt_shared_kv_bytes":1,"loop_dedup_pruned_tokens":0,"engram_hit_bps":1000,"conformal_wealth_q16":65536,"ville_alarm":false,"loop_kl_shift_q16":4294967296}"#,
        r#"{"seq":45,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":1,"hola_active_slots":1,"hlpt_shared_kv_bytes":1,"loop_dedup_pruned_tokens":0,"engram_hit_bps":1000,"conformal_wealth_q16":65536,"ville_alarm":false,"council_jsd_q16":-8}"#,
        r#"{"seq":45,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":1,"hola_active_slots":1,"hlpt_shared_kv_bytes":1,"loop_dedup_pruned_tokens":0,"engram_hit_bps":1000,"conformal_wealth_q16":65536,"ville_alarm":false,"council_jsd_q16":true}"#,
        r#"{"seq":45,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":1,"hola_active_slots":1,"hlpt_shared_kv_bytes":1,"loop_dedup_pruned_tokens":0,"engram_hit_bps":1000,"conformal_wealth_q16":65536,"ville_alarm":false,"council_jsd_q16":4294967296}"#,
    ] {
        assert_eq!(
            decode_event(bad_opt).unwrap_err().code,
            ErrorCode::BadRequest
        );
    }

    // Reject float fields (integer-only invariant).
    let float_wealth = r#"{"seq":42,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":16,"hola_active_slots":1,"hlpt_shared_kv_bytes":32,"loop_dedup_pruned_tokens":0,"engram_hit_bps":5000,"conformal_wealth_q16":1.5,"ville_alarm":false}"#;
    assert_eq!(
        decode_event(float_wealth).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // Reject negative integer fields.
    let neg_pruned = r#"{"seq":42,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":16,"hola_active_slots":1,"hlpt_shared_kv_bytes":32,"loop_dedup_pruned_tokens":-1,"engram_hit_bps":5000,"conformal_wealth_q16":65536,"ville_alarm":false}"#;
    assert_eq!(
        decode_event(neg_pruned).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // Reject out-of-range engram_hit_bps (> 10_000).
    let bad_bps = r#"{"seq":42,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":16,"hola_active_slots":1,"hlpt_shared_kv_bytes":32,"loop_dedup_pruned_tokens":0,"engram_hit_bps":10001,"conformal_wealth_q16":65536,"ville_alarm":false}"#;
    assert_eq!(
        decode_event(bad_bps).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // Reject non-bool ville_alarm.
    let bad_alarm = r#"{"seq":42,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":16,"hola_active_slots":1,"hlpt_shared_kv_bytes":32,"loop_dedup_pruned_tokens":0,"engram_hit_bps":5000,"conformal_wealth_q16":65536,"ville_alarm":1}"#;
    assert_eq!(
        decode_event(bad_alarm).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // Reject missing required field.
    let missing_field = r#"{"seq":42,"work_item_id":"9","type":"latent_memory","gdn_state_bytes":16,"hola_active_slots":1,"hlpt_shared_kv_bytes":32,"loop_dedup_pruned_tokens":0,"engram_hit_bps":5000,"ville_alarm":false}"#;
    assert_eq!(
        decode_event(missing_field).unwrap_err().code,
        ErrorCode::BadRequest
    );
}

#[test]
fn latent_memory_control_commands_roundtrip_and_reject_invalid_and_killed_variants() {
    let cmds = [
        (
            ControlCommand::PinLatentPacket {
                packet_id: String::from("pkt-9f1a"),
            },
            r#"{"op":"pin_latent_packet","packet_id":"pkt-9f1a"}"#,
        ),
        (
            ControlCommand::EvictLatentPacket {
                packet_id: String::from("pkt-9f1a"),
            },
            r#"{"op":"evict_latent_packet","packet_id":"pkt-9f1a"}"#,
        ),
        (
            ControlCommand::ForceColdSearch,
            r#"{"op":"force_cold_search"}"#,
        ),
    ];

    for (idx, (cmd, expected_cmd_json)) in cmds.iter().enumerate() {
        let req = RequestEnvelope {
            id: 100 + idx as u64,
            op: RequestOp::Submit {
                submission: Submission {
                    request_id: 500 + idx as u128,
                    work_item_id: 1,
                    kind: SubmissionKind::Control {
                        command: cmd.clone(),
                    },
                },
            },
        };
        let wire = encode_request(&req);
        assert!(
            wire.contains(expected_cmd_json),
            "expected `{expected_cmd_json}` in `{wire}`"
        );
        assert_eq!(decode_request(&wire).expect("roundtrip control cmd"), req);
    }

    // Reject empty/whitespace packet_id on PinLatentPacket and EvictLatentPacket.
    for op in ["pin_latent_packet", "evict_latent_packet"] {
        let empty_pkt = format!(
            r#"{{"v":1,"id":200,"op":"submit","submission":{{"request_id":"1","work_item_id":"1","kind":{{"type":"control","command":{{"op":"{op}","packet_id":"   "}}}}}}}}"#
        );
        assert_eq!(
            decode_request(&empty_pkt).unwrap_err().code,
            ErrorCode::BadRequest
        );
    }

    // Killed variants MUST be rejected: PromoteLatentPacket & OffContextRouterVerdict.
    let killed_cmd = r#"{"v":1,"id":201,"op":"submit","submission":{"request_id":"2","work_item_id":"1","kind":{"type":"control","command":{"op":"promote_latent_packet","packet_id":"pkt-1"}}}}"#;
    assert_eq!(
        decode_request(killed_cmd).unwrap_err().code,
        ErrorCode::BadRequest
    );

    let killed_event =
        r#"{"seq":50,"work_item_id":"1","type":"off_context_router_verdict","route":"cold"}"#;
    assert_eq!(
        decode_event(killed_event).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // EvidenceAdmission MUST NOT accept CompressedLatent.
    assert_eq!(EvidenceAdmission::parse("compressed_latent"), None);
    assert_eq!(EvidenceAdmission::parse("CompressedLatent"), None);
    let bad_admission_ev = r#"{"seq":51,"work_item_id":"1","type":"evidence_published","turn_id":1,"title":"t","summary":"s","admission":"compressed_latent"}"#;
    assert_eq!(
        decode_event(bad_admission_ev).unwrap_err().code,
        ErrorCode::BadRequest
    );

    // Verify Lane::Control stays valid.
    assert_eq!(Lane::Control.as_str(), "control");
}

fn alloc_btree_one(k: u128, v: u64) -> std::collections::BTreeMap<u128, u64> {
    let mut m = std::collections::BTreeMap::new();
    m.insert(k, v);
    m
}
