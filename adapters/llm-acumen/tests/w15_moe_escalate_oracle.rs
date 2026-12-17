#![forbid(unsafe_code)]

//! Wave 15 Frozen-Proof black-box verifier oracles for `adapters/llm-acumen`
//! (`W15-H4`): SSE `event: moe_escalate` parsing, all 3 escalation postures
//! (`auto_escalate`, `confirm_escalate`, `two_band_hysteresis`), and `1214-spot`
//! teacher capture hook emission.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hexcore_ports::escalation::{
    MoeEscalationAction, MoeEscalationBand, MoeEscalationPosture, MoeEscalationSignal,
};
use hexcore_ports::model::{DeliberativeStreamPort, ModelStreamDelta};
use llm_acumen::escalation::{
    EscalationPolicyConfig, build_teacher_capture_record, evaluate_moe_escalation,
};
use llm_acumen::{AcumenClient, AcumenConfig, AcumenTransportMode};

#[test]
fn acumen_sse_stream_parses_moe_escalate_event_incrementally() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut req_buf = [0u8; 4096];
        let _ = stream.read(&mut req_buf);
        let body = concat!(
            "event: moe_escalate\n",
            "data: {\"layer\":39,\"score_bps\":8950,\"band\":\"high\",\"posture\":\"auto_escalate\",\"recommended_model\":\"accounts/fireworks/models/deepseek-v4p1-flash-1214\"}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"handoff ready\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n"
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).expect("write sse");
        stream.flush().expect("flush");
    });

    let mut client = AcumenClient::new(AcumenConfig {
        transport: AcumenTransportMode::LoopbackDevHttp {
            addr: addr.to_string(),
        },
        model_id: String::from("qwen4-35b-a3b"),
        read_timeout_ms: 5_000,
    })
    .expect("acumen client");

    let prompt = hexcore_ports::model::StratifiedPrompt::flat(
        b"system".to_vec(),
        Vec::new(),
        0,
        b"prove non-interference".to_vec(),
        64,
        1,
    );

    let deltas: Vec<ModelStreamDelta> = client
        .stream_turn(
            &prompt,
            hexcore_ports::model::ToolGrammarMode::Auto,
            hexcore_ports::model::SamplingPolicy::deterministic(),
        )
        .expect("stream start")
        .collect::<Result<Vec<_>, _>>()
        .expect("stream deltas");
    server.join().expect("server join");

    let esc = deltas.iter().find_map(|d| match d {
        ModelStreamDelta::MoeEscalate(sig) => Some(sig),
        _ => None,
    });
    let sig = esc.expect("expected ModelStreamDelta::MoeEscalate from SSE stream");
    assert_eq!(sig.layer, 39);
    assert_eq!(sig.score_bps, 8_950);
    assert_eq!(sig.band, MoeEscalationBand::High);
    assert_eq!(sig.posture, MoeEscalationPosture::AutoEscalate);
    assert_eq!(
        sig.recommended_model,
        "accounts/fireworks/models/deepseek-v4p1-flash-1214"
    );
}

#[test]
fn escalation_policy_evaluates_all_three_postures_and_teacher_capture_hook() {
    let high_sig = MoeEscalationSignal {
        layer: 39,
        score_bps: 8_800,
        band: MoeEscalationBand::High,
        posture: MoeEscalationPosture::AutoEscalate,
        recommended_model: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
    };
    let mid_sig = MoeEscalationSignal {
        layer: 27,
        score_bps: 6_100,
        band: MoeEscalationBand::Mid,
        posture: MoeEscalationPosture::TwoBandHysteresis,
        recommended_model: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
    };
    let low_sig = MoeEscalationSignal {
        layer: 15,
        score_bps: 1_900,
        band: MoeEscalationBand::Low,
        posture: MoeEscalationPosture::TwoBandHysteresis,
        recommended_model: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
    };

    let auto_cfg = EscalationPolicyConfig {
        posture: MoeEscalationPosture::AutoEscalate,
        tau_low_bps: 4_500,
        tau_high_bps: 7_500,
        teacher_capture_spot: true,
    };
    assert_eq!(
        evaluate_moe_escalation(&auto_cfg, &high_sig),
        MoeEscalationAction::EscalateImmediate {
            target_model: high_sig.recommended_model.clone(),
        }
    );
    assert_eq!(
        evaluate_moe_escalation(&auto_cfg, &low_sig),
        MoeEscalationAction::StayLocal
    );

    let confirm_cfg = EscalationPolicyConfig {
        posture: MoeEscalationPosture::ConfirmEscalate,
        ..auto_cfg
    };
    assert_eq!(
        evaluate_moe_escalation(&confirm_cfg, &high_sig),
        MoeEscalationAction::RequireConfirmation {
            target_model: high_sig.recommended_model.clone(),
        }
    );

    let hyst_cfg = EscalationPolicyConfig {
        posture: MoeEscalationPosture::TwoBandHysteresis,
        ..auto_cfg
    };
    assert_eq!(
        evaluate_moe_escalation(&hyst_cfg, &low_sig),
        MoeEscalationAction::StayLocal
    );
    assert_eq!(
        evaluate_moe_escalation(&hyst_cfg, &mid_sig),
        MoeEscalationAction::LocalDraftWithWarrantFallback {
            target_model: mid_sig.recommended_model.clone(),
        }
    );
    assert_eq!(
        evaluate_moe_escalation(&hyst_cfg, &high_sig),
        MoeEscalationAction::EscalateImmediate {
            target_model: high_sig.recommended_model.clone(),
        }
    );

    let capture = build_teacher_capture_record(&hyst_cfg, &high_sig, [0xAB; 32], true, true)
        .expect("teacher capture hook must emit when enabled");
    assert_eq!(capture.layer, 39);
    assert_eq!(capture.score_bps, 8_800);
    assert_eq!(capture.teacher_model, high_sig.recommended_model);
    assert!(capture.local_failed && capture.teacher_passed);
}
