#![forbid(unsafe_code)]

//! Wave HX2 Frozen-Proof offline verification oracles for `SurfFsm` runtime wiring
//! (`knowledge_tools.rs`) and `realms_query` CLI alignment (`plane_tools.rs`):
//! - Bare natural-language query (`{"query":"DeepSeek models"}`, no `url`/`urls`)
//!   discovers public HTTPS URLs via `build_discovery_urls`, fetches prose/JSON via
//!   `FakeWebKnowledgeAdapter`, verifies `SpanInclusionProof`s, pins to
//!   `EpistemicBlackboard`, records `surf_trace`, and caches for 0-byte Turn 2.
//! - Partial 404 on discovery URL #1 falls through cleanly to discovery URL #2 and succeeds.
//! - Bounded 1-hop `Tier1TieBreaker` resolves `Contested` secondary witnesses when a
//!   higher-tier target remains in the URL pool.
//! - `realms_query` invokes `claim search --query <q>` with null stdin cleanly.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use hexcore_kernel::epistemic::{EpistemicStatus, FactId};
use hexcore_kernel::json::Json;
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::blackboard::FactBlackboardPort;
use hexcore_ports::knowledge::SourceTier;
use hexcore_runtime::knowledge_tools::{
    build_web_knowledge_policy_gate, confined_realms_backend, exec_web_verify_fact_with_port,
};
use hexcore_runtime::plane_tools::exec_realms_query_with_bin;
use hexcore_web_knowledge::{FakeResponse, FakeWebKnowledgeAdapter, build_discovery_urls};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-hx2-rt-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn hx2_bare_natural_language_query_discovers_verifies_pins_and_caches_zero_byte_turn2() {
    let root = temp_dir("bare-query");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();

    let query = "DeepSeek models";
    let discovery_urls = build_discovery_urls(query);
    assert!(
        discovery_urls.len() >= 2,
        "expected >= 2 discovery URLs for bare query, got: {discovery_urls:?}"
    );
    let wiki_url = &discovery_urls[0];
    let hf_url = &discovery_urls[1];

    let mut fake = FakeWebKnowledgeAdapter::new();
    let wiki_body = br#"{"query":{"search":[{"title":"DeepSeek","snippet":"DeepSeek is a Chinese artificial intelligence company that develops open-weight DeepSeek models."}]}}"#;
    fake.insert(
        wiki_url.clone(),
        FakeResponse::ok("application/json", wiki_body.to_vec(), 1_797_600_000)
            .with_tier(SourceTier::SecondaryWeb),
    );
    let hf_body = br#"[{"id":"deepseek-ai/DeepSeek-V3","modelId":"deepseek-ai/DeepSeek-V3","pipeline_tag":"text-generation"}]"#;
    fake.insert(
        hf_url.clone(),
        FakeResponse::ok("application/json", hf_body.to_vec(), 1_797_600_000)
            .with_tier(SourceTier::PrimaryAuthority),
    );

    // Turn 1: Bare query with NO `url` or `urls` supplied!
    let mut allow_gate =
        build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));
    let args = r#"{"query":"DeepSeek models"}"#;
    let (t1_json, t1_ok, _) = exec_web_verify_fact_with_port(
        args,
        &fake,
        &mut allow_gate,
        &mut blackboard,
        &backend,
        1_797_600_100,
    );
    assert!(t1_ok, "bare query should succeed, got: {t1_json}");
    let parsed = Json::parse(&t1_json).expect("valid JSON");
    assert_eq!(
        parsed.field("source").and_then(Json::as_str),
        Some("external_verified")
    );
    assert!(
        parsed
            .field("warranted_facts")
            .and_then(Json::as_array)
            .is_some_and(|a| !a.is_empty()),
        "expected non-empty warranted_facts: {t1_json}"
    );
    assert!(
        t1_json.contains("DeepSeek"),
        "expected extracted DeepSeek claim: {t1_json}"
    );

    // Verify surf_trace records the full 6-state FSM walk and probed URLs.
    let trace = parsed
        .field("surf_trace")
        .expect("surf_trace must be present");
    let states: Vec<&str> = trace
        .field("states")
        .and_then(Json::as_array)
        .expect("surf_trace.states array")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert_eq!(
        states,
        vec![
            "local_check",
            "search_discover",
            "triage_urls",
            "fetch_quarantined",
            "extract_and_verify",
            "synthesize_or_backtrack",
            "done",
        ]
    );
    let probed: Vec<&str> = trace
        .field("urls_probed")
        .and_then(Json::as_array)
        .expect("surf_trace.urls_probed array")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert!(probed.contains(&wiki_url.as_str()));
    assert!(probed.contains(&hf_url.as_str()));

    // Verify fact was pinned to EpistemicBlackboard as Verified.
    assert_eq!(
        blackboard.status_of(FactId(1)),
        Some(EpistemicStatus::Verified)
    );
    let t1_fetches = fake.fetch_calls();
    let t1_bytes = fake.bytes_fetched();
    assert!(t1_fetches >= 2);
    assert!(t1_bytes > 0);

    // Turn 2: Offline locked gate hits local Realms canon with 0 additional bytes!
    let mut deny_gate =
        build_web_knowledge_policy_gate(false, false, Arc::new(AtomicBool::new(false)));
    let (t2_json, t2_ok, _) = exec_web_verify_fact_with_port(
        args,
        &fake,
        &mut deny_gate,
        &mut blackboard,
        &backend,
        1_797_600_200,
    );
    assert!(t2_ok, "Turn 2 cache hit failed: {t2_json}");
    let t2_parsed = Json::parse(&t2_json).expect("valid Turn 2 JSON");
    assert_eq!(
        t2_parsed.field("source").and_then(Json::as_str),
        Some("realms_local_canon")
    );
    assert_eq!(
        t2_parsed.field("net_bytes").and_then(Json::as_u64_lenient),
        Some(0)
    );
    assert_eq!(fake.fetch_calls(), t1_fetches);
    assert_eq!(fake.bytes_fetched(), t1_bytes);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hx2_partial_404_on_discovery_url_1_falls_through_cleanly_to_url_2() {
    let root = temp_dir("partial-404");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();

    let query = "DeepSeek models";
    let discovery_urls = build_discovery_urls(query);
    let url_1 = &discovery_urls[0];
    let url_2 = &discovery_urls[1];

    // URL #1 is intentionally NOT registered (returns 404 / FetchFailed in FakeWebKnowledgeAdapter).
    // URL #2 returns a valid HuggingFace JSON array payload.
    let mut fake = FakeWebKnowledgeAdapter::new();
    let hf_body = br#"[{"id":"deepseek-ai/DeepSeek-R1","modelId":"deepseek-ai/DeepSeek-R1","pipeline_tag":"text-generation"}]"#;
    fake.insert(
        url_2.clone(),
        FakeResponse::ok("application/json", hf_body.to_vec(), 1_797_600_000)
            .with_tier(SourceTier::PrimaryAuthority),
    );

    let mut allow_gate =
        build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));
    let (res_json, ok, _) = exec_web_verify_fact_with_port(
        r#"{"query":"DeepSeek models"}"#,
        &fake,
        &mut allow_gate,
        &mut blackboard,
        &backend,
        1_797_600_100,
    );
    assert!(
        ok,
        "partial 404 on URL #1 must fall through cleanly to URL #2, got: {res_json}"
    );
    let parsed = Json::parse(&res_json).expect("valid JSON");
    assert!(
        res_json.contains("deepseek-ai/DeepSeek-R1"),
        "expected claims from URL #2: {res_json}"
    );

    let trace = parsed.field("surf_trace").expect("surf_trace present");
    let probed: Vec<&str> = trace
        .field("urls_probed")
        .and_then(Json::as_array)
        .expect("urls_probed array")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert!(probed.contains(&url_1.as_str()));
    assert!(probed.contains(&url_2.as_str()));
    let partial_errors = trace
        .field("partial_errors")
        .and_then(Json::as_array)
        .expect("partial_errors array");
    assert!(
        !partial_errors.is_empty(),
        "expected URL #1 failure recorded in partial_errors: {res_json}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hx2_contested_secondary_claims_trigger_bounded_tier1_tie_breaker_hop() {
    let root = temp_dir("tier1-tiebreak");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();

    let sec_1 = "https://blog-a.example.org/release";
    let sec_2 = "https://blog-b.example.org/release";
    let sec_3 = "https://blog-c.example.org/empty";
    let sec_4 = "https://blog-d.example.org/empty";
    let primary_5 = "https://huggingface.co/api/models/deepseek-ai/DeepSeek-V4";

    let mut fake = FakeWebKnowledgeAdapter::new();
    fake.insert(
        sec_1,
        FakeResponse::ok("text/plain", b"author: vendor-a".to_vec(), 1_797_600_000)
            .with_tier(SourceTier::SecondaryWeb),
    );
    fake.insert(
        sec_2,
        FakeResponse::ok("text/plain", b"author: vendor-b".to_vec(), 1_797_600_000)
            .with_tier(SourceTier::SecondaryWeb),
    );
    // sec_3 and sec_4 are unregistered (404), filling the 4-URL initial hop budget so
    // primary_5 remains queued for the bounded Tier-1 tie-breaker hop.
    fake.insert(
        primary_5,
        FakeResponse::ok(
            "application/json",
            br#"{"id":"deepseek-ai/DeepSeek-V4","author":"deepseek-ai","lastModified":"2026-12-14T00:00:00Z"}"#.to_vec(),
            1_797_600_000,
        )
        .with_tier(SourceTier::PrimaryAuthority),
    );

    let args = format!(
        r#"{{"query":"DeepSeek-V4","predicate":"author","urls":["{sec_1}","{sec_2}","{sec_3}","{sec_4}","{primary_5}"]}}"#
    );
    let mut allow_gate =
        build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));
    let (res_json, ok, _) = exec_web_verify_fact_with_port(
        &args,
        &fake,
        &mut allow_gate,
        &mut blackboard,
        &backend,
        1_797_600_100,
    );
    assert!(ok, "tie-breaker hop should resolve conflict: {res_json}");
    let parsed = Json::parse(&res_json).expect("valid JSON");
    assert!(
        res_json.contains("deepseek-ai"),
        "expected Tier-1 authority object: {res_json}"
    );
    let trace = parsed.field("surf_trace").expect("surf_trace present");
    assert_eq!(
        trace.field("tie_breaker_used").and_then(Json::as_bool),
        Some(true),
        "expected tie_breaker_used=true: {res_json}"
    );
    assert_eq!(
        trace.field("hops_used").and_then(Json::as_u64_lenient),
        Some(2),
        "expected hops_used=2: {res_json}"
    );
    let probed: Vec<&str> = trace
        .field("urls_probed")
        .and_then(Json::as_array)
        .expect("urls_probed array")
        .iter()
        .filter_map(Json::as_str)
        .collect();
    assert!(probed.contains(&primary_5));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hx2_realms_query_invokes_claim_search_query_cleanly() {
    let repos = BTreeMap::new();
    let (out_json, ok, is_err) = exec_realms_query_with_bin(
        Some(Path::new("/bin/echo")),
        r#"{"query":"hx1-aletheia"}"#,
        &repos,
    );
    assert!(ok && !is_err, "realms_query failed: {out_json}");
    let parsed = Json::parse(&out_json).expect("valid JSON");
    assert_eq!(
        parsed.field("source").and_then(Json::as_str),
        Some("realms-cli")
    );
    assert_eq!(
        parsed.field("results").and_then(Json::as_str),
        Some("claim search --query hx1-aletheia"),
        "realms_query must pass `claim search --query <q>`: {out_json}"
    );
}
