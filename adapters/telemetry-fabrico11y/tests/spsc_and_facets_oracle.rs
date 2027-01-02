//! Frozen-Proof verifier oracle for `telemetry-fabrico11y`:
//! - `#![forbid(unsafe_code)]`, 64-byte cache-line-aligned lock-free SPSC ring
//! - Non-blocking full-ring `dropped_facts_count` backpressure accounting
//! - Deterministic `fabric.facets.v1` JSON snapshot emitter matching `fabric facets check`.

use std::sync::Arc;
use std::thread;

use telemetry_fabrico11y::{
    CacheAlignedAtomicU64, InferenceTurnFacets, SpscTelemetryFact, SpscTelemetryRing,
    encode_fabric_facets_v1, sanitize_facets_model_slug,
};

#[test]
fn spsc_ring_cache_line_alignment_and_capacity_bounds() {
    assert_eq!(core::mem::align_of::<CacheAlignedAtomicU64>(), 64);
    assert!(SpscTelemetryRing::new(0).is_err());
    assert!(SpscTelemetryRing::new(1).is_err());
    assert!(SpscTelemetryRing::new(3).is_err());
    assert!(SpscTelemetryRing::new(6).is_err());
    let ring = SpscTelemetryRing::new(4).expect("power-of-two capacity 4");
    assert_eq!(ring.capacity(), 4);
    assert!(ring.is_empty());
    assert_eq!(ring.len(), 0);
    assert_eq!(ring.dropped_facts_count(), 0);
}

#[test]
fn spsc_ring_wraparound_full_drop_counter_and_cross_thread_fifo() {
    let ring = SpscTelemetryRing::new(4).expect("ring capacity 4");
    assert_eq!(ring.try_pop(), None);

    for i in 0..4u64 {
        assert!(ring.try_push(SpscTelemetryFact {
            kind_and_seq: i,
            value_ns: i * 100,
        }));
    }
    assert_eq!(ring.len(), 4);
    assert!(!ring.is_empty());
    assert!(!ring.try_push(SpscTelemetryFact {
        kind_and_seq: 99,
        value_ns: 9900,
    }));
    assert!(!ring.try_push(SpscTelemetryFact {
        kind_and_seq: 100,
        value_ns: 10000,
    }));
    assert_eq!(ring.dropped_facts_count(), 2);

    for i in 0..4u64 {
        assert_eq!(
            ring.try_pop(),
            Some(SpscTelemetryFact {
                kind_and_seq: i,
                value_ns: i * 100,
            })
        );
    }
    assert!(ring.is_empty());
    assert_eq!(ring.try_pop(), None);

    // Multi-lap cross-thread producer/consumer FIFO ordering.
    let shared = Arc::new(SpscTelemetryRing::new(16).expect("ring 16"));
    let producer_ring = Arc::clone(&shared);
    let total = 2000u64;
    let prod = thread::spawn(move || {
        for seq in 0..total {
            while !producer_ring.try_push(SpscTelemetryFact {
                kind_and_seq: seq,
                value_ns: seq.wrapping_mul(17),
            }) {
                thread::yield_now();
            }
        }
    });
    let mut got = 0u64;
    while got < total {
        if let Some(fact) = shared.try_pop() {
            assert_eq!(fact.kind_and_seq, got);
            assert_eq!(fact.value_ns, got.wrapping_mul(17));
            got += 1;
        } else {
            thread::yield_now();
        }
    }
    prod.join().expect("producer thread joined");
    assert!(shared.is_empty());
}

#[test]
fn fabric_facets_v1_validates_inputs_and_escapes_model() {
    let valid = InferenceTurnFacets {
        model: "qwen4-35b\"a3b\\test".to_string(),
        at_ms: 1_798_854_261_235,
        output_tokens_per_s: 143.25,
        requests_running: 3,
        ttft_ms: 380.0,
        inter_token_ms: 21.5,
        kv_cache_pct: 54.0,
        prompt_tokens_per_s: 2300.0,
    };
    let json = encode_fabric_facets_v1(&valid).expect("valid facets encode");
    assert!(json.contains("\"schema\":\"fabric.facets.v1\""));
    assert!(json.contains("\"model\":\"qwen4-35b\\\"a3b\\\\test\""));
    assert!(json.contains("\"at_ms\":1798854261235"));
    for id in ["tokens", "running", "first", "between", "cache", "prompt"] {
        assert!(json.contains(&format!("\"id\":\"{id}\"")), "missing {id}");
    }
    assert!(json.contains("\"hero\":true"));
    assert!(json.contains("\"worse\":\"low\""));
    assert!(json.contains("\"worse\":\"high\""));
    assert!(!json.ends_with('\n'));

    let mut bad = valid.clone();
    bad.model = "   ".to_string();
    assert!(encode_fabric_facets_v1(&bad).is_err());

    let mut bad_nan = valid.clone();
    bad_nan.output_tokens_per_s = f64::NAN;
    assert!(encode_fabric_facets_v1(&bad_nan).is_err());

    let mut bad_neg = valid.clone();
    bad_neg.ttft_ms = -1.0;
    assert!(encode_fabric_facets_v1(&bad_neg).is_err());

    let mut bad_kv = valid;
    bad_kv.kv_cache_pct = 100.1;
    assert!(encode_fabric_facets_v1(&bad_kv).is_err());
}

#[test]
fn sanitize_facets_model_slug_normalizes_fireworks_ids() {
    assert_eq!(
        sanitize_facets_model_slug("accounts/fireworks/models/deepseek-v4p1-flash"),
        "deepseek-v4p1-flash"
    );
    assert_eq!(
        sanitize_facets_model_slug("  accounts/fireworks/models/qwen4-35b-a3b/  "),
        "qwen4-35b-a3b"
    );
    assert_eq!(
        sanitize_facets_model_slug("vendor/bad\"chars\\and spaces"),
        "bad-chars-and-spaces"
    );
    for empty_or_punct in ["", "   ", "///", "---"] {
        assert_eq!(sanitize_facets_model_slug(empty_or_punct), "unknown-model");
    }

    let long_raw = "x".repeat(90);
    let slug = sanitize_facets_model_slug(&long_raw);
    assert_eq!(slug.len(), 64);
    assert_eq!(slug, "x".repeat(64));

    let json = encode_fabric_facets_v1(&InferenceTurnFacets {
        model: slug.clone(),
        at_ms: 1_798_854_261_235,
        output_tokens_per_s: 34.78,
        requests_running: 1,
        ttft_ms: 460.01,
        inter_token_ms: 47.97,
        kv_cache_pct: 0.0,
        prompt_tokens_per_s: 82.6,
    })
    .expect("sanitized slug encodes cleanly");
    assert!(json.contains(&format!("\"model\":\"{slug}\"")));
}

#[test]
fn facets_and_spsc_review_regressions_hold() {
    // Leading-dot slugs must be stripped so outputs pass FabricO11y `is_model_name`.
    let slug_cases = [
        ("vendor/.qwen4", "qwen4"),
        (".a", "a"),
        ("..model", "model"),
        ("accounts/fireworks/models/.canary-1", "canary-1"),
        ("...", "unknown-model"),
        (".---", "unknown-model"),
        ("qwen2.5_coder", "qwen2.5_coder"),
        ("qwen4-日本語", "qwen4----"),
        ("vendor/qwen\0v1", "qwen-v1"),
    ];
    for (raw, expected) in slug_cases {
        let got = sanitize_facets_model_slug(raw);
        assert_eq!(got, expected, "raw={raw:?}");
        assert!(!got.starts_with('.'), "leading dot for raw={raw:?}: {got}");
        assert!((1..=64).contains(&got.len()), "len out of range for {got}");
        assert!(
            got.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            "invalid byte in {got}"
        );
    }

    let dotted_long = format!(".{}", "x".repeat(80));
    assert_eq!(sanitize_facets_model_slug(&dotted_long), "x".repeat(64));

    let combining = "e\u{0301}".repeat(40);
    let combining_slug = sanitize_facets_model_slug(&combining);
    assert_eq!(combining_slug.len(), 64);
    assert!(!combining_slug.starts_with('.'));
    assert!(combining_slug.bytes().all(|b| b == b'e' || b == b'-'));

    // Exact numeric value assertions, -0.0 normalization, and i64::MAX at_ms bound.
    let exact = encode_fabric_facets_v1(&InferenceTurnFacets {
        model: "qwen2.5_coder".to_string(),
        at_ms: i64::MAX as u64,
        output_tokens_per_s: 143.25,
        requests_running: 3,
        ttft_ms: 380.0,
        inter_token_ms: 21.5,
        kv_cache_pct: 54.0,
        prompt_tokens_per_s: 2300.0,
    })
    .expect("i64::MAX at_ms encodes cleanly");
    assert!(exact.contains("\"value\":143.25,\"unit\":\"tok/s\""));
    assert!(exact.contains("\"value\":3,\"unit\":\"\""));
    assert!(exact.contains("\"value\":0.38,\"unit\":\"s\""));
    assert!(exact.contains("\"value\":21.5,\"unit\":\"ms\""));
    assert!(exact.contains("\"value\":54,\"unit\":\"%\""));
    assert!(exact.contains("\"value\":2300,\"unit\":\"tok/s\""));
    assert!(exact.contains(&format!("\"at_ms\":{}", i64::MAX)));

    let neg_zero = encode_fabric_facets_v1(&InferenceTurnFacets {
        model: "qwen4-35b-a3b".to_string(),
        at_ms: 0,
        output_tokens_per_s: -0.0,
        requests_running: 0,
        ttft_ms: -0.0,
        inter_token_ms: -0.0,
        kv_cache_pct: -0.0,
        prompt_tokens_per_s: -0.0,
    })
    .expect("-0.0 normalizes to 0");
    assert!(!neg_zero.contains("-0"), "leaked -0 in {neg_zero}");

    let mut bad_at_ms = InferenceTurnFacets {
        model: "qwen4-35b-a3b".to_string(),
        at_ms: (i64::MAX as u64) + 1,
        output_tokens_per_s: 1.0,
        requests_running: 1,
        ttft_ms: 1.0,
        inter_token_ms: 1.0,
        kv_cache_pct: 1.0,
        prompt_tokens_per_s: 1.0,
    };
    assert!(encode_fabric_facets_v1(&bad_at_ms).is_err());

    bad_at_ms.at_ms = 1;
    for bad_f in [f64::INFINITY, f64::NEG_INFINITY, -0.5] {
        let mut c = bad_at_ms.clone();
        c.inter_token_ms = bad_f;
        assert!(encode_fabric_facets_v1(&c).is_err());
        let mut c = bad_at_ms.clone();
        c.kv_cache_pct = bad_f;
        assert!(encode_fabric_facets_v1(&c).is_err());
        let mut c = bad_at_ms.clone();
        c.prompt_tokens_per_s = bad_f;
        assert!(encode_fabric_facets_v1(&c).is_err());
    }

    // Concurrent len() observer + multi-producer stress: len() never exceeds capacity
    // and produced == popped + dropped once threads join.
    let ring = Arc::new(SpscTelemetryRing::new(4).expect("ring 4"));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let obs_ring = Arc::clone(&ring);
    let obs_done = Arc::clone(&done);
    let obs = thread::spawn(move || {
        while !obs_done.load(std::sync::atomic::Ordering::Acquire) {
            let l = obs_ring.len();
            assert!(l <= 4, "observed len {l} > capacity 4");
            let _empty = obs_ring.is_empty();
        }
    });

    let p1_ring = Arc::clone(&ring);
    let p1 = thread::spawn(move || {
        let mut pushed = 0u64;
        for seq in 0..2_000u64 {
            if p1_ring.try_push(SpscTelemetryFact {
                kind_and_seq: seq,
                value_ns: seq ^ 0x5a5a,
            }) {
                pushed += 1;
            }
        }
        pushed
    });
    let p2_ring = Arc::clone(&ring);
    let p2 = thread::spawn(move || {
        let mut pushed = 0u64;
        for seq in 2_000..4_000u64 {
            if p2_ring.try_push(SpscTelemetryFact {
                kind_and_seq: seq,
                value_ns: seq ^ 0x5a5a,
            }) {
                pushed += 1;
            }
        }
        pushed
    });

    let mut popped = 0u64;
    let c_ring = Arc::clone(&ring);
    let consumer = thread::spawn(move || {
        let mut seen = 0u64;
        for _ in 0..20_000 {
            if let Some(fact) = c_ring.try_pop() {
                assert_eq!(fact.value_ns, fact.kind_and_seq ^ 0x5a5a);
                seen += 1;
            } else {
                thread::yield_now();
            }
        }
        seen
    });

    let pushed_total = p1.join().expect("p1") + p2.join().expect("p2");
    popped += consumer.join().expect("consumer");
    while let Some(fact) = ring.try_pop() {
        assert_eq!(fact.value_ns, fact.kind_and_seq ^ 0x5a5a);
        popped += 1;
    }
    done.store(true, std::sync::atomic::Ordering::Release);
    obs.join().expect("observer");
    assert_eq!(pushed_total + ring.dropped_facts_count(), 4_000);
    assert_eq!(popped, pushed_total);
    assert_eq!(ring.len(), 0);
    assert!(ring.is_empty());
}
