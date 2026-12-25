use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hexcore_ports::composite::{TypedDecisionPort, TypedQuestion};
use hexcore_ports::model::{ModelDialect, StratifiedPrompt};
use hexcore_ports::provider::ProviderPreset;
use llm_openai_compat::typed_decision::build_typed_decision_payload;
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
fn typed_decision_keeps_zones_1_and_2_immutable_and_puts_questions_in_zone3() {
    let p1 = sample_prompt("gate1_prompt");
    let p2 = sample_prompt("gate3_rustc_err");
    let q = vec![TypedQuestion::TrueFalse {
        id: String::from("context_sufficient"),
        prompt: String::from("Enough context?"),
    }];
    let payload_1 = build_typed_decision_payload("accounts/fireworks/models/drex", &p1, &q);
    assert!(payload_1.contains("\"max_tokens\":0"));
    assert!(payload_1.contains("CPK1_SORTED_FILES"));
    assert!(payload_1.contains("\"context_sufficient\""));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf).expect("read");
            let body = r#"{"answers":[{"id":"context_sufficient","probs":[0.15,0.85]}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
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
    assert_eq!(a1[0].prob_true(), Some(0.85));
    assert_eq!(a2[0].prob_true(), Some(0.85));

    // Mutating Zone 2 must fail closed BEFORE hitting the socket.
    let mut bad = p2;
    bad.zone2_event_surface = b"RESORTED_FILES".to_vec();
    assert!(adapter.decide_typed(&bad, &q).is_err());

    handle.join().expect("server");
}
