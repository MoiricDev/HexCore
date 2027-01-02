#![forbid(unsafe_code)]

//! Room-1 verifier oracle for Wave H1: HTTP error classification, rate-limit reset headers,
//! split-pool egress HoL isolation, opt-in gzip encoding, sticky affinity, and fail-fast bounds.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hexcore_ports::egress_policy::{EgressTrafficClass, RequestCompressionPolicy};
use hexcore_ports::model::{ModelDialect, ModelPortError};
use hexcore_ports::provider::{
    FIREWORKS_DEFAULT_MODEL, ProviderPreset, ReasoningEffort, RetryPolicy, SpotFallback,
};
use llm_openai_compat::egress_pool::{
    GZIP_MIN_PAYLOAD_BYTES, SplitEgressPool, derive_sticky_affinity_key, encode_request_body,
};
use llm_openai_compat::wire_errors::{
    RetryDisposition, classify_http_error, is_retryable_status, parse_retry_after_ms,
};
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

fn headers(pairs: &[(&'static str, &'static str)]) -> ureq::http::HeaderMap {
    let mut map = ureq::http::HeaderMap::new();
    for &(k, v) in pairs {
        let name = ureq::http::HeaderName::from_static(k);
        let val = ureq::http::HeaderValue::from_static(v);
        map.insert(name, val);
    }
    map
}

#[test]
fn parses_retry_after_and_ratelimit_reset_headers() {
    assert_eq!(
        parse_retry_after_ms(&headers(&[("retry-after", "4")]), 500),
        4_000
    );
    assert_eq!(
        parse_retry_after_ms(&headers(&[("x-ratelimit-reset-requests", "250ms")]), 500),
        250
    );
    assert_eq!(
        parse_retry_after_ms(&headers(&[("x-ratelimit-reset-tokens", "2s")]), 500),
        2_000
    );
    assert_eq!(
        parse_retry_after_ms(&headers(&[("x-ratelimit-reset-requests", "1m30s")]), 500),
        90_000
    );
    assert_eq!(
        parse_retry_after_ms(&headers(&[("x-ratelimit-reset-requests", "6m0s")]), 500),
        360_000
    );
    assert_eq!(
        parse_retry_after_ms(&headers(&[("x-ratelimit-reset-tokens", "1.5")]), 500),
        1_500
    );
    assert_eq!(
        parse_retry_after_ms(&headers(&[("retry-after", "-5")]), 750),
        750
    );
    assert_eq!(
        parse_retry_after_ms(&headers(&[("retry-after", "18446744073709552")]), 500),
        u64::MAX
    );
    assert_eq!(parse_retry_after_ms(&headers(&[]), 750), 750);
}

#[test]
fn classifies_http_status_codes_and_spot_fallback_deterministically() {
    let no_fb = RetryPolicy {
        max_capacity_retries: 3,
        base_backoff_ms: 100,
        max_backoff_ms: 1_000,
        spot_fallback: SpotFallback::None,
    };
    let with_fb = RetryPolicy {
        spot_fallback: SpotFallback::Standard,
        ..no_fb
    };

    for code in [429u16, 502, 503, 504] {
        assert!(is_retryable_status(code), "status {code} must be retryable");
        assert!(matches!(
            classify_http_error(
                code,
                &headers(&[("retry-after", "2")]),
                "busy",
                false,
                no_fb
            ),
            RetryDisposition::RetryAfter {
                status,
                retry_after_ms: 2_000
            } if status == code
        ));
    }
    assert!(matches!(
        classify_http_error(503, &headers(&[]), "down", false, no_fb),
        RetryDisposition::RetryAfter {
            status: 503,
            retry_after_ms: 0
        }
    ));
    for code in [400u16, 401, 404, 422, 500] {
        assert!(!is_retryable_status(code), "status {code} must not retry");
        assert!(matches!(
            classify_http_error(code, &headers(&[]), "err", true, with_fb),
            RetryDisposition::Terminal(ModelPortError::ProviderFault { status, .. }) if status == code
        ));
    }
    assert_eq!(
        classify_http_error(403, &headers(&[]), "spot denied", true, with_fb),
        RetryDisposition::SpotFallback403
    );
    assert!(matches!(
        classify_http_error(403, &headers(&[]), "spot denied", true, no_fb),
        RetryDisposition::Terminal(ModelPortError::ProviderFault { status: 403, .. })
    ));
    assert!(matches!(
        classify_http_error(403, &headers(&[]), "forbidden", false, with_fb),
        RetryDisposition::Terminal(ModelPortError::ProviderFault { status: 403, .. })
    ));
}

#[test]
fn split_egress_pool_isolates_control_plane_from_stalled_bulk_socket() {
    let bulk_listener = TcpListener::bind("127.0.0.1:0").expect("bind bulk");
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").expect("bind ctrl");
    let bulk_addr = bulk_listener.local_addr().expect("bulk addr");
    let ctrl_addr = ctrl_listener.local_addr().expect("ctrl addr");
    let release = Arc::new(AtomicBool::new(false));
    let rel_bulk = Arc::clone(&release);

    let bulk_srv = thread::spawn(move || {
        let (mut sock, _) = bulk_listener.accept().expect("bulk accept");
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf);
        let t0 = Instant::now();
        while !rel_bulk.load(Ordering::Relaxed) && t0.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(10));
        }
        let _ =
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });
    let ctrl_srv = thread::spawn(move || {
        let (mut sock, _) = ctrl_listener.accept().expect("ctrl accept");
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf);
        let _ = sock
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfast");
    });

    let pool = SplitEgressPool::new(5, ReasoningEffort::Low, &ModelDialect::generic(), true);
    let bulk_agent = pool
        .agent_for(EgressTrafficClass::BulkAndCompaction)
        .clone();
    let bulk_client = thread::spawn(move || {
        bulk_agent
            .get(&format!("http://{bulk_addr}/bulk"))
            .call()
            .expect("bulk ok")
            .into_body()
            .read_to_string()
            .expect("bulk body")
    });
    thread::sleep(Duration::from_millis(25));

    let t0 = Instant::now();
    let ctrl_body = pool
        .agent_for(EgressTrafficClass::ControlPlane)
        .get(&format!("http://{ctrl_addr}/ctrl"))
        .call()
        .expect("ctrl ok")
        .into_body()
        .read_to_string()
        .expect("ctrl body");
    let ctrl_elapsed = t0.elapsed();
    release.store(true, Ordering::Relaxed);

    assert_eq!(ctrl_body, "fast");
    assert!(
        ctrl_elapsed < Duration::from_millis(250),
        "control plane must not wait on stalled bulk socket: {ctrl_elapsed:?}"
    );
    assert_eq!(bulk_client.join().expect("bulk client"), "ok");
    bulk_srv.join().expect("bulk srv");
    ctrl_srv.join().expect("ctrl srv");
}

#[test]
fn gzip_compression_is_opt_in_and_threshold_gated_and_affinity_is_deterministic() {
    let small = br#"{"hello":"world"}"#;
    let (raw_small, gz_small) =
        encode_request_body(small, RequestCompressionPolicy::Gzip).expect("small ok");
    assert!(!gz_small);
    assert_eq!(raw_small, small);

    let big = "a".repeat(GZIP_MIN_PAYLOAD_BYTES + 4_096);
    let (raw_none, gz_none) =
        encode_request_body(big.as_bytes(), RequestCompressionPolicy::None).expect("none ok");
    assert!(!gz_none);
    assert_eq!(raw_none.len(), big.len());

    let (raw_gz, gz_on) =
        encode_request_body(big.as_bytes(), RequestCompressionPolicy::Gzip).expect("gzip ok");
    assert!(gz_on);
    assert!(raw_gz.starts_with(&[0x1f, 0x8b]));
    assert!(raw_gz.len() < big.len() / 2);

    assert_eq!(
        derive_sticky_affinity_key(Some("explicit-key"), b"z1", 1).as_deref(),
        Some("explicit-key")
    );
    let k1 = derive_sticky_affinity_key(None, b"zone1-prefix", 3).expect("derived");
    let k2 = derive_sticky_affinity_key(None, b"zone1-prefix", 3).expect("derived2");
    let k3 = derive_sticky_affinity_key(None, b"zone1-prefix", 4).expect("derived3");
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}

#[test]
fn adapter_new_fails_fast_on_invalid_runtime_bounds() {
    let mut empty_model = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    empty_model.model = String::from("   ");
    assert!(matches!(
        OpenAiCompatAdapter::new(empty_model),
        Err(ModelPortError::InvalidSchema(_))
    ));

    let mut zero_timeout = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    zero_timeout.timeout_secs = 0;
    assert!(matches!(
        OpenAiCompatAdapter::new(zero_timeout),
        Err(ModelPortError::InvalidSchema(_))
    ));

    let mut bad_backoff = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    bad_backoff.model = String::from(FIREWORKS_DEFAULT_MODEL);
    bad_backoff.retry_policy = RetryPolicy {
        max_capacity_retries: 2,
        base_backoff_ms: 5_000,
        max_backoff_ms: 1_000,
        spot_fallback: SpotFallback::None,
    };
    assert!(matches!(
        OpenAiCompatAdapter::new(bad_backoff),
        Err(ModelPortError::InvalidSchema(_))
    ));
}

#[test]
fn persistent_502_exhausts_to_provider_fault_and_caps_huge_retry_after() {
    use hexcore_ports::model::{
        DeliberativeStreamPort, SamplingPolicy, StratifiedPrompt, ToolGrammarMode,
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 502");
    let addr = listener.local_addr().expect("addr");
    let srv = thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nRetry-After: 86400\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let mut cfg = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    cfg.base_url = format!("http://{addr}/v1");
    cfg.model = String::from("test-model");
    cfg.timeout_secs = 2;
    cfg.retry_policy = RetryPolicy {
        max_capacity_retries: 1,
        base_backoff_ms: 5,
        max_backoff_ms: 20,
        spot_fallback: SpotFallback::None,
    };
    let mut adapter = OpenAiCompatAdapter::new(cfg).expect("adapter");
    let prompt = StratifiedPrompt::flat(b"sys".to_vec(), b"usr".to_vec(), 1, vec![], 16, 1);
    let t0 = Instant::now();
    let res = adapter.stream_turn(&prompt, ToolGrammarMode::None, SamplingPolicy::default());
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "Retry-After: 86400 must be capped to max_backoff_ms, took {elapsed:?}"
    );
    assert!(matches!(
        res,
        Err(ModelPortError::ProviderFault { status: 502, .. })
    ));
    srv.join().expect("srv");
}

#[test]
fn oversized_sse_line_fails_closed() {
    use hexcore_ports::model::{
        DeliberativeStreamPort, SamplingPolicy, StratifiedPrompt, ToolGrammarMode,
    };
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind sse");
    let addr = listener.local_addr().expect("addr");
    let big_line = format!(
        "data: {}\n\n",
        "x".repeat(llm_openai_compat::egress_pool::SSE_MAX_PENDING_BYTES + 1024)
    );
    let done = Arc::new(AtomicBool::new(false));
    let done_srv = Arc::clone(&done);
    let srv = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 4096];
        let _ = sock.read(&mut buf);
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            big_line.len()
        );
        let _ = sock.write_all(hdr.as_bytes());
        let _ = sock.write_all(big_line.as_bytes());
        let _ = sock.flush();
        let t0 = Instant::now();
        while !done_srv.load(Ordering::Relaxed) && t0.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(5));
        }
    });
    let mut cfg = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    cfg.base_url = format!("http://{addr}/v1");
    cfg.model = String::from("test-model");
    cfg.timeout_secs = 2;
    let mut adapter = OpenAiCompatAdapter::new(cfg).expect("adapter");
    let prompt = StratifiedPrompt::flat(b"sys".to_vec(), b"usr".to_vec(), 1, vec![], 16, 1);
    let mut stream = adapter
        .stream_turn(&prompt, ToolGrammarMode::None, SamplingPolicy::default())
        .expect("stream opened");
    let first = stream.next().expect("item");
    done.store(true, Ordering::Relaxed);
    assert!(
        matches!(first, Err(ModelPortError::MalformedProtocolFrame(_))),
        "expected MalformedProtocolFrame, got {first:?}"
    );
    srv.join().expect("srv");
}
