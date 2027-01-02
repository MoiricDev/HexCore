#![forbid(unsafe_code)]

//! Room-1 verifier oracle for Wave H2a: atomic two-pass caller-slab `POST /embeddings`,
//! strict integer `index` validation, `CapabilityMask::EMBEDDING`, and embedding fingerprint.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use hexcore_ports::model::{CapabilityMask, EmbeddingPort, ModelPortError, StochasticModelPort};
use hexcore_ports::provider::{ProviderPreset, RetryPolicy, SpotFallback};
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig};

fn serve_once(
    status_line: &'static str,
    body: &'static str,
) -> (
    std::net::SocketAddr,
    Arc<AtomicBool>,
    thread::JoinHandle<String>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let done = Arc::new(AtomicBool::new(false));
    let done_srv = Arc::clone(&done);
    let handle = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept");
        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
        let mut req = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(n) = sock.read(&mut chunk) {
            if n == 0 {
                break;
            }
            req.extend_from_slice(&chunk[..n]);
            if req.len() > 64 * 1024 || n < chunk.len() {
                break;
            }
        }
        let resp = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes());
        let _ = sock.flush();
        let t0 = Instant::now();
        while !done_srv.load(Ordering::Relaxed) && t0.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(5));
        }
        String::from_utf8_lossy(&req).into_owned()
    });
    (addr, done, handle)
}

fn local_adapter(addr: std::net::SocketAddr) -> OpenAiCompatAdapter {
    let mut cfg = OpenAiCompatConfig::from_preset(ProviderPreset::Local, None);
    cfg.base_url = format!("http://{addr}/v1");
    cfg.model = String::from("chat-model");
    cfg.timeout_secs = 2;
    cfg.retry_policy = RetryPolicy {
        max_capacity_retries: 0,
        base_backoff_ms: 5,
        max_backoff_ms: 20,
        spot_fallback: SpotFallback::None,
    };
    OpenAiCompatAdapter::new(cfg)
        .expect("adapter")
        .with_embedding_config("  embed-test-model  ", 3)
}

#[test]
fn embeddings_writes_out_of_order_indices_into_caller_slab_and_sets_capability() {
    let body = r#"{"data":[{"index":1,"embedding":[4.0,5.0,6.0]},{"index":0,"embedding":[1.0,2.0,3.0]}],"usage":{"prompt_tokens":12,"total_tokens":12}}"#;
    let (addr, done, srv) = serve_once("200 OK", body);
    let mut adapter = local_adapter(addr);
    assert!(
        adapter
            .descriptor()
            .capabilities
            .contains(CapabilityMask::EMBEDDING)
    );
    let mut slab = [0.0f32; 6];
    let receipt = adapter
        .embed(&["alpha", "beta"], &mut slab)
        .expect("embed ok");
    done.store(true, Ordering::Relaxed);
    let raw_req = srv.join().expect("srv");
    assert!(
        raw_req.starts_with("POST /v1/embeddings "),
        "req: {raw_req}"
    );
    assert_eq!(receipt.output, 3);
    assert_eq!(receipt.usage.billed_input, 12);
    assert!(receipt.model_fingerprint.starts_with("embed-test-model@"));
    assert_eq!(slab, [1.0, 2.0, 3.0, 4.0, 5.0, 6.0]);
}

#[test]
fn embeddings_fails_atomically_on_bad_indices_non_finite_and_http_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind dummy");
    let mut adapter = local_adapter(listener.local_addr().expect("addr"));
    let mut short_slab = [0.0f32; 4];
    assert!(matches!(
        adapter.embed(&["a", "b"], &mut short_slab),
        Err(ModelPortError::EmbeddingSlabLengthMismatch {
            expected: 6,
            provided: 4
        })
    ));

    for (label, status, body) in [
        (
            "dup-idx",
            "200 OK",
            r#"{"data":[{"index":0,"embedding":[1,2,3]},{"index":0,"embedding":[4,5,6]}]}"#,
        ),
        (
            "oob-idx",
            "200 OK",
            r#"{"data":[{"index":2,"embedding":[1,2,3]},{"index":0,"embedding":[4,5,6]}]}"#,
        ),
        (
            "missing-idx",
            "200 OK",
            r#"{"data":[{"index":0,"embedding":[1,2,3]}]}"#,
        ),
        (
            "wrong-dim",
            "200 OK",
            r#"{"data":[{"index":0,"embedding":[1,2]},{"index":1,"embedding":[4,5,6]}]}"#,
        ),
        (
            "string-idx",
            "200 OK",
            r#"{"data":[{"index":"L0","embedding":[1,2,3]},{"index":1,"embedding":[4,5,6]}]}"#,
        ),
        (
            "float-idx",
            "200 OK",
            r#"{"data":[{"index":0.5,"embedding":[1,2,3]},{"index":1,"embedding":[4,5,6]}]}"#,
        ),
        (
            "neg-zero-idx",
            "200 OK",
            r#"{"data":[{"index":-0.0,"embedding":[1,2,3]},{"index":1,"embedding":[4,5,6]}]}"#,
        ),
        (
            "overflow-f32",
            "200 OK",
            r#"{"data":[{"index":0,"embedding":[1,2,3]},{"index":1,"embedding":[4,1e40,6]}]}"#,
        ),
        ("auth-401", "401 Unauthorized", r#"{"error":"nope"}"#),
        ("rate-429", "429 Too Many Requests", r#""#),
        ("gw-502", "502 Bad Gateway", r#""#),
    ] {
        let (addr, done, srv) = serve_once(status, body);
        let mut a = local_adapter(addr);
        let mut slab = [9.0f32; 6];
        let res = a.embed(&["a", "b"], &mut slab);
        done.store(true, Ordering::Relaxed);
        let _ = srv.join().expect("srv");
        assert!(res.is_err(), "case `{label}` must fail closed, got {res:?}");
        assert_eq!(
            slab, [9.0f32; 6],
            "case `{label}` corrupted caller slab on error"
        );
    }
}
