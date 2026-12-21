#![forbid(unsafe_code)]

//! Frozen-Proof offline verification oracles for `web_verify_fact` subject matching
//! against nested JSON API payloads (modeled on live Hacker News Algolia responses):
//! - Multi-word descriptive subjects (e.g. `"hn.algolia.com DeepSeek V4 stories"`)
//!   match story claims via meaningful alphanumeric tokens instead of requiring the
//!   entire descriptive string to appear verbatim inside a story title.
//! - Opaque descriptive subjects (e.g. `"hn.algolia.com api v1 search hits"`) with an
//!   explicit URL fall back to bounded kernel-verified claims from that URL rather
//!   than returning zero span-verified claims.
//! - Exact subject + predicate requests continue to take the strict Tier-1 path.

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

const HN_URL: &str =
    "https://hn.algolia.com/api/v1/search?query=DeepSeek%20V4&tags=story&hitsPerPage=5";

const HN_SAMPLE_BODY: &str = r#"{
  "exhaustive": {"nbHits": false, "typo": false},
  "exhaustiveNbHits": false,
  "exhaustiveTypo": false,
  "hits": [
    {
      "_highlightResult": {
        "author": {"matchLevel": "none", "matchedWords": [], "value": "dares2573"},
        "title": {"fullyHighlighted": false, "matchLevel": "full", "matchedWords": ["deepseek", "v4"], "value": "<em>DeepSeek</em>-<em>v4</em>.1-Flash-1214"}
      },
      "_tags": ["story", "author_dares2573", "story_50889013"],
      "author": "dares2573",
      "children": [50889101, 50889140],
      "created_at": "2026-12-14T12:40:17Z",
      "created_at_i": 1797252017,
      "num_comments": 1015,
      "objectID": "50889013",
      "points": 2373,
      "story_id": 50889013,
      "title": "DeepSeek-v4.1-Flash-1214",
      "url": "https://api-docs.deepseek.com/zh-cn/updates/"
    },
    {
      "_highlightResult": {
        "author": {"matchLevel": "none", "matchedWords": [], "value": "impact_sy"},
        "title": {"fullyHighlighted": true, "matchLevel": "full", "matchedWords": ["deepseek", "v4"], "value": "<em>DeepSeek</em> <em>v4</em>"}
      },
      "_tags": ["story", "author_impact_sy", "story_47884971"],
      "author": "impact_sy",
      "children": [47885001, 47885002],
      "created_at": "2026-04-24T03:01:21Z",
      "created_at_i": 1776999681,
      "num_comments": 1604,
      "objectID": "47884971",
      "points": 2091,
      "story_id": 47884971,
      "title": "DeepSeek v4",
      "url": "https://api-docs.deepseek.com/news/news260424"
    }
  ],
  "hitsPerPage": 5,
  "nbHits": 324,
  "nbPages": 50,
  "page": 0,
  "params": "hitsPerPage=5&query=DeepSeek+V4&tags=story",
  "processingTimeMS": 9,
  "processingTimingsMS": {"total": 9},
  "query": "DeepSeek V4",
  "serverTimeMS": 10
}"#;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hexcore-hn-subj-{}-{tag}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("remove stale temp dir");
    }
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn make_fake_hn() -> FakeWebKnowledgeAdapter {
    let mut fake = FakeWebKnowledgeAdapter::new();
    fake.insert(
        HN_URL,
        FakeResponse::ok(
            "application/json",
            HN_SAMPLE_BODY.as_bytes().to_vec(),
            1_797_866_000,
        )
        .with_tier(SourceTier::SecondaryWeb),
    );
    fake
}

fn assert_no_envelope_noise(json_text: &str) {
    assert!(
        !json_text.contains("\"predicate\":\"nbHits\""),
        "{json_text}"
    );
    assert!(
        !json_text.contains("\"predicate\":\"nbPages\""),
        "{json_text}"
    );
    assert!(
        !json_text.contains("\"predicate\":\"processingTimeMS\""),
        "{json_text}"
    );
}

#[test]
fn descriptive_multi_word_subject_returns_grounded_hn_story_and_points() {
    let root = temp_dir("descriptive");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();
    let fake = make_fake_hn();
    let mut gate = build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));

    let args = format!(
        r#"{{"query":"DeepSeek V4 Hacker News stories titles points","subject":"hn.algolia.com DeepSeek V4 stories","predicate":"has_story_titles_and_points","url":"{HN_URL}","force_refresh":true}}"#
    );
    let (out, ok, _) = exec_web_verify_fact_with_port(
        &args,
        &fake,
        &mut gate,
        &mut blackboard,
        &backend,
        1_797_866_100,
    );
    assert!(ok, "descriptive multi-word subject should succeed: {out}");
    let parsed = Json::parse(&out).expect("valid JSON");
    assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(true));
    assert!(
        out.contains("DeepSeek-v4.1-Flash-1214"),
        "expected story title in response: {out}"
    );
    assert!(out.contains("2373"), "expected points in response: {out}");
    assert_no_envelope_noise(&out);
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[test]
fn opaque_subject_with_explicit_url_falls_back_to_verified_claims() {
    let root = temp_dir("opaque");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();
    let fake = make_fake_hn();
    let mut gate = build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));

    let args = format!(
        r#"{{"query":"DeepSeek V4","subject":"hn.algolia.com api v1 search hits","predicate":"title","url":"{HN_URL}","force_refresh":true}}"#
    );
    let (out, ok, _) = exec_web_verify_fact_with_port(
        &args,
        &fake,
        &mut gate,
        &mut blackboard,
        &backend,
        1_797_866_100,
    );
    assert!(ok, "opaque subject with explicit URL should succeed: {out}");
    let parsed = Json::parse(&out).expect("valid JSON");
    assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(true));
    assert!(
        parsed
            .field("warranted_facts")
            .and_then(Json::as_array)
            .is_some_and(|a| !a.is_empty()),
        "expected non-empty warranted_facts: {out}"
    );
    assert_no_envelope_noise(&out);
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}

#[test]
fn exact_subject_and_predicate_returns_exact_points_claim() {
    let root = temp_dir("exact");
    let backend = confined_realms_backend(&root);
    let mut blackboard = EpistemicBlackboard::new();
    let fake = make_fake_hn();
    let mut gate = build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));

    let args = format!(
        r#"{{"query":"DeepSeek-v4.1-Flash-1214 points","subject":"DeepSeek-v4.1-Flash-1214","predicate":"points","url":"{HN_URL}","force_refresh":true}}"#
    );
    let (out, ok, _) = exec_web_verify_fact_with_port(
        &args,
        &fake,
        &mut gate,
        &mut blackboard,
        &backend,
        1_797_866_100,
    );
    assert!(ok, "exact subject+predicate should succeed: {out}");
    let parsed = Json::parse(&out).expect("valid JSON");
    assert_eq!(parsed.field("ok").and_then(Json::as_bool), Some(true));
    let facts = parsed
        .field("warranted_facts")
        .and_then(Json::as_array)
        .expect("warranted_facts array");
    assert_eq!(facts.len(), 1, "expected exactly 1 exact claim: {out}");
    assert_eq!(
        facts[0].field("predicate").and_then(Json::as_str),
        Some("points")
    );
    assert_eq!(
        facts[0].field("object").and_then(Json::as_str),
        Some("2373")
    );
    assert_no_envelope_noise(&out);
    fs::remove_dir_all(&root).expect("cleanup temp dir");
}
