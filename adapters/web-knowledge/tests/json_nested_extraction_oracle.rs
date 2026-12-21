#![forbid(unsafe_code)]

//! Verifier oracle for nested JSON record extraction and envelope-noise filtering
//! in `hexcore-web-knowledge` (`hits[]`, `items[]`, `data.children[]`, flat JSON).

use hexcore_ports::knowledge::{MAX_WEB_EVIDENCE_BYTES, SourceTier, UntrustedEvidenceChunk};
use hexcore_ports::verification::sha256_bytes;
use hexcore_web_knowledge::{extract_claims_from_chunk, sanitize_payload};

fn make_json_chunk(url: &str, body: &[u8]) -> UntrustedEvidenceChunk {
    let sanitized_bytes = sanitize_payload(body, "application/json", MAX_WEB_EVIDENCE_BYTES);
    let doc_sha256 = sha256_bytes(&sanitized_bytes);
    UntrustedEvidenceChunk {
        source_url: url.to_owned(),
        final_url: url.to_owned(),
        source_tier: SourceTier::SecondaryWeb,
        content_type: String::from("application/json"),
        sanitized_bytes,
        doc_sha256,
        fetched_at_epoch_s: 1_797_000_000,
    }
}

fn verify_all_spans(
    chunk: &UntrustedEvidenceChunk,
) -> Vec<hexcore_ports::knowledge::ClaimCandidate> {
    let claims = extract_claims_from_chunk(chunk).expect("extract claims");
    let sha = sha256_bytes(&chunk.sanitized_bytes);
    for c in &claims {
        assert!(
            c.verify_into_kernel(&chunk.sanitized_bytes, sha).is_ok(),
            "span proof failed for {:?} / {:?} = {:?}",
            c.triple.subject,
            c.triple.predicate,
            c.triple.object
        );
    }
    claims
}

#[test]
fn hn_algolia_envelope_extracts_story_records_and_drops_pagination_noise() {
    let body = br#"{
        "hits": [
            {
                "title": "DeepSeek-V4.1-Flash released",
                "url": "https://example.org/deepseek-v41",
                "points": 412,
                "num_comments": 187,
                "author": "pg",
                "created_at": "2026-12-15T10:00:00Z",
                "objectID": "424242"
            },
            {
                "title": "Benchmarks of V4.1 multimodal",
                "url": "https://example.org/bench",
                "points": 95,
                "num_comments": 31,
                "author": "alice",
                "created_at": "2026-12-16T08:00:00Z",
                "objectID": "424243"
            }
        ],
        "nbHits": 3024,
        "nbPages": 50,
        "hitsPerPage": 20,
        "processingTimeMS": 9,
        "exhaustiveNbHits": true,
        "params": "query=DeepSeek"
    }"#;
    let chunk = make_json_chunk("https://hn.algolia.com/api/v1/search?query=DeepSeek", body);
    let claims = verify_all_spans(&chunk);
    assert!(!claims.is_empty(), "expected HN story claims");

    let subj = "DeepSeek-V4.1-Flash released";
    assert!(
        claims
            .iter()
            .any(|c| c.triple.subject == subj && c.triple.predicate == "title")
    );
    assert!(claims.iter().any(|c| c.triple.subject == subj
        && c.triple.predicate == "points"
        && c.triple.object == "412"));
    assert!(claims.iter().any(|c| c.triple.subject == subj
        && c.triple.predicate == "num_comments"
        && c.triple.object == "187"));
    assert!(claims.iter().any(|c| c.triple.subject == subj
        && c.triple.predicate == "author"
        && c.triple.object == "pg"));
    assert!(
        claims
            .iter()
            .any(|c| c.triple.subject == "Benchmarks of V4.1 multimodal"
                && c.triple.predicate == "points"
                && c.triple.object == "95")
    );

    for noise in [
        "nbHits",
        "nbPages",
        "hitsPerPage",
        "processingTimeMS",
        "exhaustiveNbHits",
        "params",
    ] {
        assert!(
            claims.iter().all(|c| c.triple.predicate != noise),
            "envelope noise key `{noise}` must not be emitted: {claims:?}"
        );
    }
}

#[test]
fn generic_items_envelope_extracts_items_and_drops_count_noise() {
    let body = br#"{
        "total_count": 500,
        "incomplete_results": false,
        "items": [
            {
                "full_name": "deepseek-ai/DeepSeek-V4",
                "description": "Open-weight multimodal reasoning model",
                "stargazers_count": 42000
            }
        ]
    }"#;
    let chunk = make_json_chunk("https://api.example.org/search?q=deepseek", body);
    let claims = verify_all_spans(&chunk);

    assert!(
        claims
            .iter()
            .any(|c| c.triple.subject == "deepseek-ai/DeepSeek-V4"
                && c.triple.predicate == "description"
                && c.triple.object.contains("multimodal"))
    );
    assert!(
        claims
            .iter()
            .any(|c| c.triple.subject == "deepseek-ai/DeepSeek-V4"
                && c.triple.predicate == "stargazers_count"
                && c.triple.object == "42000")
    );
    for noise in ["total_count", "incomplete_results"] {
        assert!(
            claims.iter().all(|c| c.triple.predicate != noise),
            "envelope noise key `{noise}` must not be emitted"
        );
    }
}

#[test]
fn nested_data_children_wrapper_unwraps_inner_records() {
    let body = br#"{
        "kind": "Listing",
        "data": {
            "after": "t3_xyz",
            "children": [
                {
                    "kind": "t3",
                    "data": {
                        "title": "Local quantization results for V4.1",
                        "score": 218,
                        "num_comments": 64
                    }
                }
            ]
        }
    }"#;
    let chunk = make_json_chunk("https://forum.example.org/search.json?q=deepseek", body);
    let claims = verify_all_spans(&chunk);

    let subj = "Local quantization results for V4.1";
    assert!(claims.iter().any(|c| c.triple.subject == subj
        && c.triple.predicate == "score"
        && c.triple.object == "218"));
    assert!(claims.iter().any(|c| c.triple.subject == subj
        && c.triple.predicate == "num_comments"
        && c.triple.object == "64"));
}

#[test]
fn flat_json_object_still_extracts_top_level_scalars() {
    let body = br#"{
        "name": "milieu-gateway",
        "status": "healthy",
        "uptime_s": 3600
    }"#;
    let chunk = make_json_chunk("https://status.example.org/health", body);
    let claims = verify_all_spans(&chunk);

    assert!(claims.iter().any(|c| c.triple.subject == "milieu-gateway"
        && c.triple.predicate == "status"
        && c.triple.object == "healthy"));
    assert!(claims.iter().any(|c| c.triple.subject == "milieu-gateway"
        && c.triple.predicate == "uptime_s"
        && c.triple.object == "3600"));
}
