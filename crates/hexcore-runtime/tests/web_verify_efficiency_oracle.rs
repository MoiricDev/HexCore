#![forbid(unsafe_code)]

//! Frozen-Proof verifier oracles for token-efficient `web_verify_fact` responses,
//! thin HTML SPA shell rejection, non-poisoning Realms writes, and query-token ranking.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use hexcore_kernel::json::Json;
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::knowledge::SourceTier;
use hexcore_runtime::knowledge_tools::{
    build_web_knowledge_policy_gate, confined_realms_backend, exec_web_verify_fact_with_port,
};
use hexcore_web_knowledge::{FakeResponse, FakeWebKnowledgeAdapter};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-wvf-eff-{}-{tag}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("remove stale temp dir");
    }
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn compact_wire_json_deduplicates_verbatim_quote_and_preserves_required_keys() {
    let root = temp_dir("compact");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();
    let mut fake = FakeWebKnowledgeAdapter::new();

    let url = "https://blog.google/innovation-and-ai/technology/ai/rss/";
    let mut xml =
        String::from(r#"<?xml version="1.0"?><rss version="2.0"><channel><title>AI</title>"#);
    for i in 1..=6 {
        xml.push_str(&format!(
            "<item><title>Google AI headline number {i}</title>\
            <link>https://blog.google/ai/item-{i}/</link>\
            <description>Concise factual update {i} covering Gemini models and developer tooling.</description>\
            <pubDate>Mon, 21 Dec 2026 16:0{i}:00 +0000</pubDate></item>"
        ));
    }
    xml.push_str("</channel></rss>");
    fake.insert(
        url,
        FakeResponse::ok("application/xml", xml.into_bytes(), 1_798_228_000)
            .with_tier(SourceTier::SecondaryWeb),
    );

    let args =
        format!(r#"{{"query":"Google AI Gemini headline","urls":["{url}"],"force_refresh":true}}"#);
    let mut gate = build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));
    let (out, ok, _) = exec_web_verify_fact_with_port(
        &args,
        &fake,
        &mut gate,
        &mut blackboard,
        &backend,
        1_798_228_100,
    );
    assert!(ok, "expected ok, got: {out}");
    assert!(
        out.len() < 4_800,
        "compact wire JSON unexpectedly large ({} chars): {out}",
        out.len()
    );
    let parsed = Json::parse(&out).expect("valid JSON");
    assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(true));
    assert!(parsed.field("surf_trace").is_some());
    assert!(
        parsed
            .field("blackboard_fact_ids")
            .and_then(Json::as_array)
            .is_some_and(|a| !a.is_empty())
    );
    let facts = parsed
        .field("warranted_facts")
        .and_then(Json::as_array)
        .expect("warranted_facts array");
    assert!(!facts.is_empty());
    assert!(
        facts.iter().all(|f| f.field("verbatim_quote").is_none()),
        "verbatim_quote equal to object should be omitted on wire: {out}"
    );
    assert!(
        !out.contains("\"realms_persisted_ids\":"),
        "persisted IDs list should be compacted to persisted_count: {out}"
    );

    // Full provenance (64-char doc_sha256 + verbatim_quote) must remain on disk in realms_canon.jsonl.
    let canon = fs::read_to_string(root.join(".hexcore/realms_canon.jsonl"))
        .expect("canon JSONL persisted");
    let first_line = canon.lines().next().expect("at least one persisted record");
    let rec = Json::parse(first_line).expect("valid canon record");
    assert_eq!(
        rec.field("doc_sha256").and_then(Json::as_str).map(str::len),
        Some(64)
    );
    assert!(
        rec.field("verbatim_quote")
            .and_then(Json::as_str)
            .is_some_and(|q| !q.is_empty())
    );

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[test]
fn thin_html_spa_shell_emits_actionable_diagnostics_and_does_not_poison_realms() {
    let root = temp_dir("thin-spa");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();
    let mut fake = FakeWebKnowledgeAdapter::new();

    let url = "https://blog.google/technology/ai/";
    let spa_html = b"<!doctype html><html><head><title>Official Google AI news and updates | Google Blog</title></head><body><div id=\"root\"></div></body></html>";
    fake.insert(
        url,
        FakeResponse::ok("text/html; charset=utf-8", spa_html.to_vec(), 1_798_228_000)
            .with_tier(SourceTier::SecondaryWeb),
    );

    let args =
        format!(r#"{{"query":"latest Google AI news","urls":["{url}"],"force_refresh":true}}"#);
    let mut gate = build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));
    let (out, ok, _) = exec_web_verify_fact_with_port(
        &args,
        &fake,
        &mut gate,
        &mut blackboard,
        &backend,
        1_798_228_100,
    );
    assert!(!ok, "thin SPA shell must fail closed: {out}");
    let parsed = Json::parse(&out).expect("valid JSON");
    assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(false));
    let diags = parsed
        .field("diagnostics")
        .and_then(Json::as_array)
        .expect("diagnostics array must be present");
    assert!(!diags.is_empty());
    let d0 = &diags[0];
    assert!(
        d0.field("content_type")
            .and_then(Json::as_str)
            .is_some_and(|ct| ct.contains("html"))
    );
    assert!(
        d0.field("hint")
            .and_then(Json::as_str)
            .is_some_and(|h| h.to_ascii_lowercase().contains("rss")
                || h.to_ascii_lowercase().contains("spa")),
        "expected SPA/RSS hint in diagnostic: {out}"
    );
    let hops = parsed
        .field("surf_trace")
        .and_then(|t| t.field("hops_used"))
        .and_then(Json::as_u64_lenient);
    assert_eq!(
        hops,
        Some(1),
        "exhausted explicit URLs must not waste a second rewrite hop: {out}"
    );
    assert!(
        !root.join(".hexcore/realms_canon.jsonl").exists(),
        "thin SPA title must not poison realms_canon.jsonl"
    );

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[test]
fn query_tokens_rank_relevant_facts_ahead_of_unrelated_lines() {
    let root = temp_dir("ranking");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();
    let mut fake = FakeWebKnowledgeAdapter::new();

    let url = "https://docs.example.org/overview";
    let mut body = String::from("<!doctype html><html><body><main>");
    for i in 1..=14 {
        body.push_str(&format!(
            "<p>Background platform note number {i} describes unrelated infrastructure deployment history.</p>"
        ));
    }
    body.push_str(
        "<p>The Gemini robotics model improves spatial reasoning across physical manipulation tasks.</p>",
    );
    body.push_str(
        "<p>Benchmarks show Gemini robotics planning reduces failure rates on multi-step assembly.</p>",
    );
    body.push_str("</main></body></html>");

    fake.insert(
        url,
        FakeResponse::ok("text/html", body.into_bytes(), 1_798_228_000)
            .with_tier(SourceTier::SecondaryWeb),
    );

    let args = format!(r#"{{"query":"Gemini robotics","urls":["{url}"],"force_refresh":true}}"#);
    let mut gate = build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));
    let (out, ok, _) = exec_web_verify_fact_with_port(
        &args,
        &fake,
        &mut gate,
        &mut blackboard,
        &backend,
        1_798_228_100,
    );
    assert!(ok, "expected ok, got: {out}");
    assert!(
        out.contains("Gemini robotics model improves spatial reasoning"),
        "expected relevant Gemini robotics excerpt ranked into output: {out}"
    );

    fs::remove_dir_all(&root).expect("cleanup temp dir");
}
