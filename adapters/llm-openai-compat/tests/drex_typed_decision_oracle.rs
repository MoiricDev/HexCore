use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hexcore_ports::composite::{TypedDecisionPort, TypedQuestion};
use hexcore_ports::model::{ModelDialect, StratifiedPrompt};
use hexcore_ports::provider::ProviderPreset;
use llm_openai_compat::typed_decision::{
    build_typed_decision_payload, parse_typed_decision_with_usage, resolve_systemone_endpoint,
};
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

fn sample_prompt(tail: &str) -> StratifiedPrompt {
    StratifiedPrompt {
        zone1_immutable_prefix: b"ZONE1_SYS".to_vec(),
        zone2_event_surface: b"CPK1_SORTED_FILES".to_vec(),
        zone3_volatile_tail: tail.as_bytes().to_vec(),
        cache_breakpoint_id: 1,
        active_turn_id: Some(1),
        sealed_zone2_bytes_len: 17,
        max_output_tokens: 0,
        attempt_id: 1,
        dialect: ModelDialect::generic(),
        session_affinity_key: Some(String::from("sess1:drex")),
        structured: None,
    }
}

#[test]
fn typed_decision_targets_systemone_and_preserves_zones_1_and_2() {
    let url = resolve_systemone_endpoint("https://api.fireworks.ai/inference/v1", true)
        .expect("systemone url");
    assert_eq!(url, "https://api.fireworks.ai/inference/v1/systemone");

    let p1 = sample_prompt("gate1_prompt");
    let p2 = sample_prompt("gate3_rustc_err");
    let q = vec![
        TypedQuestion::TrueFalse {
            id: String::from("context_sufficient"),
            prompt: String::from("Enough context?"),
        },
        TypedQuestion::MultiChoice {
            id: String::from("route_class"),
            prompt: String::from("Which route?"),
            options: vec![
                String::from("DirectRunner"),
                String::from("ArchitectThenRunner"),
            ],
        },
        TypedQuestion::GradedScale {
            id: String::from("blast_radius"),
            prompt: String::from("Blast radius"),
            min: 1,
            max: 5,
        },
    ];
    let payload_1 = build_typed_decision_payload("accounts/fireworks/models/drex", &p1, &q);
    assert!(payload_1.contains("\"state\":"));
    assert!(payload_1.contains("CPK1_SORTED_FILES"));
    assert!(payload_1.contains("\"context_sufficient\":{\"type\":\"choice\""));
    assert!(payload_1.contains("\"blast_radius\":{\"type\":\"score\""));

    let real_body = r#"{
        "model": "accounts/fireworks/models/drex",
        "answers": {
            "context_sufficient": {"type": "choice", "probabilities": {"false": 0.02, "true": 0.98}},
            "route_class": {"type": "choice", "probabilities": {"ArchitectThenRunner": 0.01, "DirectRunner": 0.99}},
            "blast_radius": {"type": "score", "probabilities": {"0": 0.80, "1": 0.11, "2": 0.09, "3": 0.0, "4": 0.0}}
        },
        "usage": {"input_tokens": 532, "cached_input_tokens": 0, "output_tokens": 0}
    }"#;
    let parsed = parse_typed_decision_with_usage(real_body, &q).expect("parse live shape");
    assert_eq!(parsed.input_tokens, 532);
    assert_eq!(parsed.output_tokens, 0);
    assert_eq!(parsed.answers[0].prob_true(), Some(0.98));
    assert_eq!(parsed.answers[1].probs, vec![0.99, 0.01]);
    assert_eq!(parsed.answers[2].probs.len(), 5);

    let bad_out = real_body.replace("\"output_tokens\": 0", "\"output_tokens\": 1");
    assert!(parse_typed_decision_with_usage(&bad_out, &q).is_err());

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let body_owned = real_body.to_owned();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.starts_with("POST /v1/systemone HTTP/1.1"),
                "expected /v1/systemone request, got: {req}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_owned}",
                body_owned.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
        }
    });

    let mut cfg = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    cfg.base_url = format!("http://{addr}/v1");
    cfg.model = String::from("accounts/fireworks/models/drex");
    let mut adapter = OpenAiCompatAdapter::new(cfg).expect("adapter");

    let a1 = adapter.decide_typed(&p1, &q).expect("gate 1");
    let a2 = adapter.decide_typed(&p2, &q).expect("gate 3");
    assert_eq!(a1[0].prob_true(), Some(0.98));
    assert_eq!(a2[0].prob_true(), Some(0.98));

    let mut bad = p2;
    bad.zone2_event_surface = b"RESORTED_FILES".to_vec();
    assert!(adapter.decide_typed(&bad, &q).is_err());

    handle.join().expect("server");
}
