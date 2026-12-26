#![forbid(unsafe_code)]

//! Room-1 verifier oracle for dialect preservation (`LoopedRecurrent` for `glm-5p4`
//! and `minimax` family identity) across `OpenAiCompatAdapter::new`, `switch_model`,
//! and wire calls, plus `effective_timeout_secs` enforcement on HTTP clients/requests.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use hexcore_ports::dialect::{ArchitectureRegime, ReasoningEffortCodec, ReasoningHistoryMode};
use hexcore_ports::model::{
    CanonicalJsonSchema, DeliberativeStreamPort, ModelBackendPort, SamplingPolicy,
    StochasticModelPort, StratifiedPrompt, StructuredDecisionPort, ToolGrammarMode,
};
use hexcore_ports::provider::{
    ProviderPreset, ReasoningEffort, RetryPolicy, ServiceTier, SpotFallback,
};
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig, effective_timeout_secs};

fn read_full_http_post_body(sock: &mut TcpStream) -> String {
    let mut buf = Vec::with_capacity(8_192);
    let mut chunk = [0u8; 2_048];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = sock.read(&mut chunk).expect("read http request");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let h_end = pos + 4;
            header_end = Some(h_end);
            let headers = String::from_utf8_lossy(&buf[..h_end]);
            for line in headers.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse::<usize>().expect("valid content-length");
                }
            }
        }
        if let Some(h_end) = header_end
            && buf.len() >= h_end + content_len
        {
            break;
        }
    }
    let h_end = header_end.expect("missing HTTP header terminator");
    String::from_utf8_lossy(&buf[h_end..]).into_owned()
}

fn spawn_loopback_server(
    delay: Duration,
    is_json_completion: bool,
) -> (String, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let body = read_full_http_post_body(&mut sock);
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        if is_json_completion {
            let json_body = r#"{"choices":[{"message":{"content":"{\"verdict\":\"approved\"}"}}],"usage":{"prompt_tokens":32,"completion_tokens":8}}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                json_body.len(),
                json_body
            );
            sock.write_all(resp.as_bytes())
                .expect("write json response");
        } else {
            let sse = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "Connection: close\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"think\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":32,\"completion_tokens\":6}}\n\n",
                "data: [DONE]\n\n"
            );
            sock.write_all(sse.as_bytes()).expect("write sse response");
        }
        body
    });
    (format!("http://{addr}/fireworks.ai/inference/v1"), handle)
}

fn zero_retry() -> RetryPolicy {
    RetryPolicy {
        max_capacity_retries: 0,
        base_backoff_ms: 0,
        max_backoff_ms: 0,
        spot_fallback: SpotFallback::None,
    }
}

fn flat_unpatched_prompt() -> StratifiedPrompt {
    StratifiedPrompt::flat(
        b"You are HexCore.".to_vec(),
        b"Inspect dialect wire serialization.".to_vec(),
        0,
        Vec::new(),
        256,
        1,
    )
}

#[test]
fn switch_model_and_adapter_calls_preserve_looped_glm5p4_and_minimax_dialects() {
    // 1. Direct construction for `glm-5p4` must resolve LoopedRecurrent, not generic().
    let mut direct_cfg = OpenAiCompatConfig::from_preset(
        ProviderPreset::Fireworks,
        Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
    );
    direct_cfg.base_url = String::from("http://127.0.0.1:9/fireworks.ai/inference/v1");
    direct_cfg.model = String::from("accounts/fireworks/models/glm-5p4");
    direct_cfg.retry_policy = zero_retry();
    let direct_glm54 = OpenAiCompatAdapter::new(direct_cfg).expect("init glm-5p4");
    assert_eq!(
        direct_glm54.descriptor().dialect.execution.regime,
        ArchitectureRegime::LoopedRecurrent,
        "OpenAiCompatAdapter::new for glm-5p4 must resolve LoopedRecurrent"
    );
    assert_eq!(
        direct_glm54.descriptor().dialect.execution.effort_codec,
        ReasoningEffortCodec::TriLevelLowHighMax
    );
    assert_eq!(
        direct_glm54
            .descriptor()
            .dialect
            .execution
            .reasoning_history,
        ReasoningHistoryMode::Preserved
    );

    // 2. Switching from DeepSeek V4.1 to `glm-5p4` must NOT wipe dialect back to generic(),
    // and both `stream_turn` and `decide` must emit TriLevelLowHighMax + preserved history on wire!
    let (stream_url, stream_srv) = spawn_loopback_server(Duration::ZERO, false);
    let mut adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: stream_url,
        model: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        api_key: Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        service_tier: ServiceTier::Standard,
        reasoning_effort: ReasoningEffort::Auto,
        retry_policy: zero_retry(),
        timeout_secs: 5,
    })
    .expect("init deepseek adapter");

    adapter
        .switch_model("accounts/fireworks/models/glm-5p4")
        .expect("switch_model to glm-5p4");
    assert_eq!(
        adapter.descriptor().dialect.execution.regime,
        ArchitectureRegime::LoopedRecurrent,
        "switch_model(glm-5p4) must preserve/resolve LoopedRecurrent instead of generic()"
    );
    assert_ne!(
        adapter.descriptor().dialect.family_id,
        "generic",
        "switch_model(glm-5p4) must not fall back to generic family_id"
    );

    let prompt = flat_unpatched_prompt();
    let stream = adapter
        .stream_turn(&prompt, ToolGrammarMode::Auto, SamplingPolicy::default())
        .expect("stream_turn after switch_model to glm-5p4");
    for item in stream {
        item.expect("stream delta");
    }
    let stream_body = stream_srv.join().expect("join stream server");
    assert!(
        stream_body.contains("\"reasoning_effort\":\"high\""),
        "glm-5p4 Auto after switch_model must serialize reasoning_effort:\"high\": {stream_body}"
    );
    assert!(
        stream_body.contains("\"reasoning_history\":\"preserved\""),
        "glm-5p4 after switch_model must serialize reasoning_history:\"preserved\": {stream_body}"
    );

    // Verify `decide` also preserves `glm-5p4` dialect after `switch_model`.
    let (decide_url, decide_srv) = spawn_loopback_server(Duration::ZERO, true);
    let mut dec_adapter = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: decide_url,
        model: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        api_key: Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        service_tier: ServiceTier::Standard,
        reasoning_effort: ReasoningEffort::None,
        retry_policy: zero_retry(),
        timeout_secs: 5,
    })
    .expect("init decider adapter");
    dec_adapter
        .switch_model("accounts/fireworks/models/glm-5p4")
        .expect("switch decider to glm-5p4");
    let schema = CanonicalJsonSchema::new(
        "verdict_schema",
        r#"{"type":"object","properties":{"verdict":{"type":"string"}},"required":["verdict"]}"#,
        true,
    )
    .expect("schema");
    let receipt = dec_adapter
        .decide(&prompt, &schema, SamplingPolicy::deterministic())
        .expect("decide on glm-5p4");
    assert!(receipt.output.raw_json.contains("approved"));
    let decide_body = decide_srv.join().expect("join decide server");
    assert!(
        decide_body.contains("\"reasoning_effort\":\"low\"")
            && !decide_body.contains("\"reasoning_effort\":\"none\""),
        "glm-5p4 None effort on decide must clamp to low via TriLevelLowHighMax: {decide_body}"
    );
    assert!(
        decide_body.contains("\"reasoning_history\":\"preserved\""),
        "glm-5p4 decide must emit reasoning_history:\"preserved\": {decide_body}"
    );

    // 3. `minimax` family dialect preservation across `switch_model` and `new`.
    adapter
        .switch_model("accounts/fireworks/models/minimax-m4-1209")
        .expect("switch_model to minimax-m4-1209");
    assert_eq!(
        adapter.descriptor().dialect.family_id,
        "minimax",
        "switch_model(minimax-m4-1209) must resolve family_id == \"minimax\", not generic()"
    );

    let direct_mm = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: String::from("http://127.0.0.1:9/fireworks.ai/inference/v1"),
        model: String::from("accounts/fireworks/models/minimax-m4"),
        api_key: Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        service_tier: ServiceTier::Standard,
        reasoning_effort: ReasoningEffort::Auto,
        retry_policy: zero_retry(),
        timeout_secs: 5,
    })
    .expect("init minimax-m4");
    assert_eq!(
        direct_mm.descriptor().dialect.family_id,
        "minimax",
        "OpenAiCompatAdapter::new(minimax-m4) must resolve family_id == \"minimax\""
    );
}

#[test]
fn effective_timeout_secs_is_applied_on_http_client_and_requests_for_looped_high_and_max() {
    // 1. Direct construction with base timeout < max_effort_timeout_secs (1s < 240s):
    // server delays 1.4s before responding; must succeed because effective_timeout_secs raises ceiling!
    let (url1, srv1) = spawn_loopback_server(Duration::from_millis(1_400), false);
    let mut looped_max = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: url1,
        model: String::from("accounts/fireworks/models/glm-5p4"),
        api_key: Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        service_tier: ServiceTier::Standard,
        reasoning_effort: ReasoningEffort::Max,
        retry_policy: zero_retry(),
        timeout_secs: 1,
    })
    .expect("init glm-5p4 max");
    assert!(
        effective_timeout_secs(120, ReasoningEffort::Max, &looped_max.descriptor().dialect) >= 240,
        "default 120s timeout on LoopedRecurrent Max must raise to >= 240s"
    );

    let prompt = flat_unpatched_prompt();
    let stream1 = looped_max
        .stream_turn(&prompt, ToolGrammarMode::Auto, SamplingPolicy::default())
        .expect(
            "1.4s delayed response must NOT time out at 1s when effective_timeout_secs is applied",
        );
    for d in stream1 {
        d.expect("delta after 1.4s reflection delay");
    }
    srv1.join().expect("join srv1");

    // 2. Dynamic `switch_model` + `set_reasoning_effort(High)` from a 1s StandardAttention adapter
    // must also honor `effective_timeout_secs` on subsequent HTTP requests!
    let (url2, srv2) = spawn_loopback_server(Duration::from_millis(1_400), false);
    let mut switched = OpenAiCompatAdapter::new(OpenAiCompatConfig {
        base_url: url2,
        model: String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214"),
        api_key: Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        service_tier: ServiceTier::Standard,
        reasoning_effort: ReasoningEffort::Low,
        retry_policy: zero_retry(),
        timeout_secs: 1,
    })
    .expect("init deepseek 1s");
    switched
        .switch_model("accounts/fireworks/models/glm-5p4")
        .expect("switch to glm-5p4");
    switched
        .set_reasoning_effort(ReasoningEffort::High)
        .expect("set High effort");

    let stream2 = switched
        .stream_turn(&prompt, ToolGrammarMode::Auto, SamplingPolicy::default())
        .expect("switched glm-5p4 High must apply effective_timeout_secs on HTTP request");
    for d in stream2 {
        d.expect("delta after switch_model + set_reasoning_effort");
    }
    srv2.join().expect("join srv2");
}
