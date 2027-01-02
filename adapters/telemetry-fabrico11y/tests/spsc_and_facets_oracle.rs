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
