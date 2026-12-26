#![forbid(unsafe_code)]

//! End-to-end loopback HTTP wire specification tests for Fireworks Serverless modes
//! (`Standard`, `Priority`, `Spot`, `Flex`, `FlexSpot`, `Ultrafast`), `prompt_cache_key`
//! sticky KV affinity, and `ReasoningEffort` (`Max`, `Scale(1..=100)`, `BudgetTokens(>=1024)`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use hexcore_ports::model::{ModelBackendPort, ModelStreamPort, StratifiedPrompt};
use hexcore_ports::provider::{
    ProviderPreset, ReasoningEffort, ServiceTier, resolve_provider_wire_target,
};
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

fn capture_single_post_body(run_client: impl FnOnce(String)) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut buf = Vec::with_capacity(8_192);
        let mut chunk = [0u8; 2_048];
        let mut header_end = None;
        let mut content_len = 0usize;
        loop {
            let n = sock.read(&mut chunk).expect("read");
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
                        content_len = v.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }
            if let Some(h_end) = header_end
                && buf.len() >= h_end + content_len
            {
                break;
            }
        }
        let sse = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Connection: close\r\n\r\n",
            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"verified\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":64,\"completion_tokens\":8,\"prompt_tokens_details\":{\"cached_tokens\":48}}}\n\n",
            "data: [DONE]\n\n"
        );
        let _ = sock.write_all(sse.as_bytes());
        let h_end = header_end.unwrap_or(0);
        String::from_utf8_lossy(&buf[h_end..]).into_owned()
    });

    run_client(format!("http://{addr}/fireworks.ai/inference/v1"));
    server.join().expect("server thread")
}

fn sample_prompt() -> StratifiedPrompt {
    let mut prompt = StratifiedPrompt::flat(
        b"You are HexCore.".to_vec(),
        b"Verify DeepSeek V4.1 Flash 1214 wire payload.".to_vec(),
        0,
        Vec::new(),
        256,
        1,
    );
    prompt.dialect.require_sticky_session_affinity = true;
    prompt.session_affinity_key = Some(String::from("hx-sess-1214"));
    prompt
}

#[test]
fn fireworks_wire_target_splits_flex_and_ultrafast_routers_from_spot_and_priority_service_tiers() {
    let fw = "https://api.fireworks.ai/inference/v1";
    let base = "accounts/fireworks/models/deepseek-v4p1-flash-1214";

    let (m_std, t_std) = resolve_provider_wire_target(fw, base, ServiceTier::Standard);
    assert_eq!(m_std, base);
    assert_eq!(t_std, None);

    let (m_pri, t_pri) = resolve_provider_wire_target(fw, base, ServiceTier::Priority);
    assert_eq!(m_pri, base);
    assert_eq!(t_pri, Some("priority"));

    let (m_spot, t_spot) = resolve_provider_wire_target(fw, base, ServiceTier::Spot);
    assert_eq!(m_spot, base);
    assert_eq!(t_spot, Some("spot"));

    let (m_flex, t_flex) = resolve_provider_wire_target(fw, base, ServiceTier::Flex);
    assert_eq!(
        m_flex,
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"
    );
    assert_eq!(
        t_flex, None,
        "Fireworks Flex uses router ID, not service_tier"
    );

    let (m_fspot, t_fspot) = resolve_provider_wire_target(fw, base, ServiceTier::FlexSpot);
    assert_eq!(
        m_fspot,
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex"
    );
    assert_eq!(t_fspot, Some("spot"));

    let (m_uf, t_uf) = resolve_provider_wire_target(fw, base, ServiceTier::Ultrafast);
    assert_eq!(
        m_uf,
        "accounts/fireworks/routers/deepseek-v4p1-flash-1214-ultrafast"
    );
    assert_eq!(
        t_uf, None,
        "Fireworks Ultrafast uses router ID, not service_tier"
    );
}

#[test]
fn openai_compat_serializes_flex_router_prompt_cache_key_and_reasoning_strength_max_and_scale() {
    let body_max = capture_single_post_body(|base_url| {
        let mut cfg = OpenAiCompatConfig::from_preset(
            ProviderPreset::Fireworks,
            Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        );
        cfg.base_url = base_url;
        cfg.model = String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214");
        cfg.service_tier = ServiceTier::Flex;
        cfg.reasoning_effort = ReasoningEffort::Max;

        let mut adapter = OpenAiCompatAdapter::new(cfg).expect("init adapter");
        let prompt = sample_prompt();
        let cur = adapter.stream(&prompt).expect("stream flex + max");
        for d in cur {
            let _ = d.expect("delta");
        }
    });

    assert!(
        body_max.contains("\"model\":\"accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex\""),
        "expected Flex router model rewrite in body: {body_max}"
    );
    assert!(
        !body_max.contains("\"service_tier\""),
        "Flex router request must omit service_tier: {body_max}"
    );
    assert!(
        body_max.contains("\"reasoning_effort\":\"max\""),
        "expected reasoning_effort:\"max\" in body: {body_max}"
    );
    assert!(
        body_max.contains("\"prompt_cache_key\":\"hx-sess-1214\""),
        "expected Fireworks prompt_cache_key in body: {body_max}"
    );

    let body_scale = capture_single_post_body(|base_url| {
        let mut cfg = OpenAiCompatConfig::from_preset(
            ProviderPreset::Fireworks,
            Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        );
        cfg.base_url = base_url;
        cfg.model = String::from("accounts/fireworks/models/deepseek-v4p1-flash-1214");
        cfg.service_tier = ServiceTier::FlexSpot;

        let mut adapter = OpenAiCompatAdapter::new(cfg).expect("init adapter");
        adapter
            .set_reasoning_effort(ReasoningEffort::Scale(85))
            .expect("hot-swap scale 85");
        assert_eq!(adapter.reasoning_effort(), ReasoningEffort::Scale(85));
        let prompt = sample_prompt();
        let cur = adapter
            .stream(&prompt)
            .expect("stream flex-spot + scale 85");
        for d in cur {
            let _ = d.expect("delta");
        }
    });

    assert!(
        body_scale
            .contains("\"model\":\"accounts/fireworks/routers/deepseek-v4p1-flash-1214-flex\"")
            && body_scale.contains("\"service_tier\":\"spot\""),
        "expected FlexSpot router + spot service_tier in body: {body_scale}"
    );
    assert!(
        body_scale.contains("\"reasoning_effort\":85"),
        "expected integer V4.1 scale reasoning_effort:85 in body: {body_scale}"
    );
}

#[test]
fn looped_dialect_serializes_tri_level_effort_preserved_history_and_guards_runaway_thinking() {
    use hexcore_ports::dialect::{ExecutionProfile, ReasoningEffortCodec, ReasoningHistoryMode};
    use hexcore_ports::model::{ModelStreamDelta, StopReason};
    use llm_openai_compat::{
        RunawayThinkingGuard, effective_timeout_secs, step_down_effort_for_codec,
    };

    let mut looped_prompt = sample_prompt();
    looped_prompt.dialect.family_id = "looped";
    looped_prompt.dialect.execution = ExecutionProfile::looped_recurrent();
    assert_eq!(
        looped_prompt.dialect.execution.effort_codec,
        ReasoningEffortCodec::TriLevelLowHighMax
    );
    assert_eq!(
        looped_prompt.dialect.execution.reasoning_history,
        ReasoningHistoryMode::Preserved
    );

    // Auto must emit explicit "high" + "reasoning_history":"preserved" (never omit -> silent max!).
    let body_auto = capture_single_post_body(|base_url| {
        let mut cfg = OpenAiCompatConfig::from_preset(
            ProviderPreset::Fireworks,
            Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        );
        cfg.base_url = base_url;
        cfg.model = String::from("accounts/fireworks/models/glm-5p4");
        cfg.service_tier = ServiceTier::Standard;
        cfg.reasoning_effort = ReasoningEffort::Auto;
        let mut adapter = OpenAiCompatAdapter::new(cfg).expect("init looped adapter");
        for d in adapter.stream(&looped_prompt).expect("stream looped auto") {
            let _ = d.expect("delta");
        }
    });
    assert!(
        body_auto.contains("\"reasoning_effort\":\"high\""),
        "looped Auto must emit explicit high (not omit): {body_auto}"
    );
    assert!(
        body_auto.contains("\"reasoning_history\":\"preserved\""),
        "looped dialect must emit reasoning_history:\"preserved\": {body_auto}"
    );

    // None must clamp to "low" (never "none" -> HTTP 400!).
    let body_none = capture_single_post_body(|base_url| {
        let mut cfg = OpenAiCompatConfig::from_preset(
            ProviderPreset::Fireworks,
            Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        );
        cfg.base_url = base_url;
        cfg.model = String::from("accounts/fireworks/models/glm-5p4");
        cfg.service_tier = ServiceTier::Standard;
        cfg.reasoning_effort = ReasoningEffort::None;
        let mut adapter = OpenAiCompatAdapter::new(cfg).expect("init looped none");
        for d in adapter.stream(&looped_prompt).expect("stream looped none") {
            let _ = d.expect("delta");
        }
    });
    assert!(
        body_none.contains("\"reasoning_effort\":\"low\"")
            && !body_none.contains("\"reasoning_effort\":\"none\""),
        "looped None must clamp to low and never emit none: {body_none}"
    );

    // Extended timeout for looped Max + runaway-thinking guard & effort step-down.
    assert!(
        effective_timeout_secs(120, ReasoningEffort::Max, &looped_prompt.dialect) >= 240,
        "looped Max must raise read timeout >= 240s"
    );
    assert_eq!(
        step_down_effort_for_codec(
            ReasoningEffort::Max,
            ReasoningEffortCodec::TriLevelLowHighMax
        ),
        Some(ReasoningEffort::High)
    );
    assert_eq!(
        step_down_effort_for_codec(
            ReasoningEffort::High,
            ReasoningEffortCodec::TriLevelLowHighMax
        ),
        Some(ReasoningEffort::Low)
    );
    assert_eq!(
        step_down_effort_for_codec(
            ReasoningEffort::Low,
            ReasoningEffortCodec::TriLevelLowHighMax
        ),
        None
    );

    let mut guard = RunawayThinkingGuard::new(Some(32));
    assert!(guard.observe_reasoning_bytes(80, 0, false).is_none());
    let fault = guard.observe_reasoning_bytes(100, 0, false);
    assert!(
        fault.is_some(),
        "exceeding cap (180/4=45 > 32) with zero visible output must trip runaway guard"
    );
    let mut visible_guard = RunawayThinkingGuard::new(Some(32));
    assert!(
        visible_guard
            .observe_reasoning_bytes(200, 10, false)
            .is_none(),
        "once visible bytes are emitted, runaway thinking guard must stay silent"
    );

    // Verify end-to-end SSE stream trips cleanly on runaway reasoning stream.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind runaway sse");
    let addr = listener.local_addr().expect("addr");
    let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut req_buf = [0u8; 4096];
        let _ = sock.read(&mut req_buf);
        let big_think = "x".repeat(600);
        let sse = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {{\"choices\":[{{\"delta\":{{\"reasoning_content\":\"{big_think}\"}}}}]}}\n\ndata: [DONE]\n\n"
        );
        let _ = sock.write_all(sse.as_bytes());
    });
    let mut cfg = OpenAiCompatConfig::from_preset(
        ProviderPreset::Fireworks,
        Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
    );
    cfg.base_url = format!("http://{addr}/fireworks.ai/inference/v1");
    cfg.model = String::from("accounts/fireworks/models/glm-5p4");
    let mut adapter = OpenAiCompatAdapter::new(cfg).expect("adapter");
    let mut capped_prompt = looped_prompt.clone();
    capped_prompt
        .dialect
        .execution
        .max_reasoning_tokens_before_visible = Some(32);
    let deltas: Vec<_> = adapter
        .stream(&capped_prompt)
        .expect("stream")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect deltas");
    srv.join().expect("join");
    assert!(
        deltas.iter().any(|d| matches!(
            d,
            ModelStreamDelta::Terminal(StopReason::Fault(msg))
                | ModelStreamDelta::TurnSealed(hexcore_ports::model::StochasticReceipt {
                    output: StopReason::Fault(msg),
                    ..
                }) if msg.contains("loop_thinking_runaway")
        )),
        "expected loop_thinking_runaway fault delta; got {deltas:?}"
    );
}

#[test]
fn zero_retry_policy_does_not_retry_on_http_timeout() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use hexcore_ports::provider::{RetryPolicy, SpotFallback};

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("local addr");
    let accept_count = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let count_srv = Arc::clone(&accept_count);
    let done_srv = Arc::clone(&done);
    let srv = thread::spawn(move || {
        let mut held = Vec::new();
        while !done_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((sock, _)) => {
                    count_srv.fetch_add(1, Ordering::Relaxed);
                    held.push(sock);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });

    let cfg = OpenAiCompatConfig {
        base_url: format!("http://{addr}/fireworks.ai/inference/v1"),
        model: String::from("accounts/fireworks/models/glm-5p3-flash"),
        api_key: Some(OpenAiCompatConfig::bearer_secret("fw-test-key")),
        service_tier: ServiceTier::Flex,
        reasoning_effort: ReasoningEffort::Low,
        retry_policy: RetryPolicy {
            max_capacity_retries: 0,
            base_backoff_ms: 0,
            max_backoff_ms: 0,
            spot_fallback: SpotFallback::None,
        },
        timeout_secs: 1,
    };
    let mut adapter = OpenAiCompatAdapter::new(cfg).expect("adapter");
    let t0 = Instant::now();
    let res = adapter.stream(&sample_prompt());
    let elapsed = t0.elapsed();
    done.store(true, Ordering::Relaxed);
    srv.join().expect("join");

    assert!(
        res.is_err(),
        "stalled zero-retry request must fail with timeout error"
    );
    assert_eq!(
        accept_count.load(Ordering::Relaxed),
        1,
        "zero-retry adapter must not perform a second timeout retry connection"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "zero-retry timeout must fail fast (<3s), got {elapsed:?}"
    );
}
