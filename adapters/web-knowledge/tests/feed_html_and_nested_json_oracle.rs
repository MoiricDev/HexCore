#![forbid(unsafe_code)]

//! Frozen-Proof verifier oracles for RSS 2.0 / Atom multi-entry feed extraction,
//! large-`<head>` HTML main-body extraction, nested JSON object/parent+child extraction,
//! and news-query discovery ordering.

use hexcore_ports::knowledge::{MAX_WEB_EVIDENCE_BYTES, SourceTier, UntrustedEvidenceChunk};
use hexcore_ports::verification::sha256_bytes;
use hexcore_web_knowledge::{
    build_discovery_urls, extract_claims_from_chunk, parse_and_validate_https_url, sanitize_payload,
};

fn make_chunk(url: &str, content_type: &str, raw_body: &[u8]) -> UntrustedEvidenceChunk {
    let sanitized_bytes = sanitize_payload(raw_body, content_type, MAX_WEB_EVIDENCE_BYTES);
    let doc_sha256 = sha256_bytes(&sanitized_bytes);
    UntrustedEvidenceChunk {
        source_url: url.to_owned(),
        final_url: url.to_owned(),
        source_tier: SourceTier::SecondaryWeb,
        content_type: content_type.to_owned(),
        sanitized_bytes,
        doc_sha256,
        fetched_at_epoch_s: 1_798_228_000,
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
fn rss_2_0_blog_feed_extracts_multiple_dated_items_with_verified_spans() {
    let xml = concat!(
        r#"<?xml version="1.0" encoding="utf-8"?>"#,
        r#"<rss version="2.0" xmlns:media="http://search.yahoo.com/mrss/"><channel>"#,
        r#"<title>AI</title><link>https://blog.google/innovation-and-ai/technology/ai/</link>"#,
        r#"<item><title>70 of our most helpful tips and prompts of 2026</title>"#,
        r#"<link>https://blog.google/innovation-and-ai/technology/ai/google-ai-tips-2026/</link>"#,
        r#"<description>&lt;img src="https://storage.googleapis.com/img.webp"&gt;Here are 70 of Google's most helpful AI tips and prompts from 2026 for Gemini and Search.</description>"#,
        r#"<pubDate>Mon, 21 Dec 2026 16:00:00 +0000</pubDate></item>"#,
        r#"<item><title>Gemini coding updates for Rust developers</title>"#,
        r#"<link>https://blog.google/innovation-and-ai/technology/ai/gemini-coding-updates/</link>"#,
        r#"<description>&lt;img src="https://storage.googleapis.com/img2.webp"&gt;New multimodal tool improvements help teams ship reliable systems software faster.</description>"#,
        r#"<pubDate>Fri, 18 Dec 2026 12:30:00 +0000</pubDate></item>"#,
        r#"<item><title>Notebook research workflows expanded globally</title>"#,
        r#"<link>https://blog.google/innovation-and-ai/technology/ai/notebook-research/</link>"#,
        r#"<description><![CDATA[Notebook workflows now support grounded citation checks across multi-document workspaces.]]></description>"#,
        r#"<pubDate>Wed, 16 Dec 2026 09:15:00 +0000</pubDate></item>"#,
        r#"</channel></rss>"#,
    );
    let chunk = make_chunk(
        "https://blog.google/innovation-and-ai/technology/ai/rss/",
        "application/xml; charset=utf-8",
        xml.as_bytes(),
    );
    let claims = verify_all_spans(&chunk);
    let titles: Vec<_> = claims
        .iter()
        .filter(|c| c.triple.predicate == "title")
        .collect();
    assert!(
        titles.len() >= 3,
        "expected >= 3 RSS item titles, got {titles:?}"
    );
    for t in &titles {
        assert!(
            t.valid_from > 1_790_000_000,
            "expected parsed RFC-2822 valid_from epoch, got {} for {:?}",
            t.valid_from,
            t.triple.subject
        );
    }
    let summaries: Vec<_> = claims
        .iter()
        .filter(|c| c.triple.predicate == "summary")
        .collect();
    assert!(
        !summaries.is_empty(),
        "expected RSS item summaries, got {claims:?}"
    );
    for s in &summaries {
        assert!(
            !s.triple.object.contains("&lt;img") && !s.triple.object.contains("<img"),
            "summary must strip leading img markup: {:?}",
            s.triple.object
        );
    }
}

#[test]
fn google_news_rss_extracts_headlines_sources_and_skips_long_opaque_links() {
    let long_link = format!(
        "https://news.google.com/rss/articles/{}?oc=5",
        "CBMi".repeat(60)
    );
    assert!(long_link.len() > 240);
    let xml = format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>"#,
            r#"<title>"Google Gemini AI" - Google News</title>"#,
            r#"<item><title>How Google got Gemini back to the frontier - blog.google</title>"#,
            r#"<link>{long_link}</link>"#,
            r#"<pubDate>Thu, 24 Dec 2026 15:00:00 GMT</pubDate>"#,
            r#"<description>&lt;a href="{long_link}" target="_blank"&gt;How Google got Gemini back to the frontier&lt;/a&gt;&amp;nbsp;&amp;nbsp;blog.google</description>"#,
            r#"<source url="https://blog.google">blog.google</source></item>"#,
            r#"<item><title>Google expands Gemini developer API - TechNews</title>"#,
            r#"<link>{long_link}</link>"#,
            r#"<pubDate>Wed, 23 Dec 2026 10:00:00 GMT</pubDate>"#,
            r#"<source url="https://technews.example.org">TechNews</source></item>"#,
            r#"</channel></rss>"#
        ),
        long_link = long_link
    );
    let chunk = make_chunk(
        "https://news.google.com/rss/search?q=Google+Gemini+AI&hl=en-US&gl=US&ceid=US:en",
        "application/xml; charset=utf-8",
        xml.as_bytes(),
    );
    let claims = verify_all_spans(&chunk);
    assert!(
        claims.iter().any(|c| c.triple.predicate == "title"
            && c.triple
                .object
                .contains("How Google got Gemini back to the frontier")),
        "missing headline claim: {claims:?}"
    );
    assert!(
        claims
            .iter()
            .any(|c| c.triple.predicate == "source" && c.triple.object == "blog.google"),
        "missing source claim: {claims:?}"
    );
    assert!(
        claims
            .iter()
            .any(|c| c.triple.predicate == "published" && c.triple.object.contains("24 Dec 2026")),
        "missing published claim: {claims:?}"
    );
    assert!(
        claims
            .iter()
            .all(|c| !(c.triple.predicate == "url" && c.triple.object.len() > 160)),
        "opaque >160-char redirect link must be skipped: {claims:?}"
    );
}

#[test]
fn atom_feed_extracts_multiple_entries_and_caps_summary_length() {
    let long_summary = "A".repeat(1_500);
    let xml = format!(
        concat!(
            r#"<feed xmlns="http://www.w3.org/2005/Atom">"#,
            r#"<entry><id>https://arxiv.org/abs/2612.00001v1</id><published>2026-12-20T00:00:00Z</published><title>Paper One</title><summary>{long_summary}</summary></entry>"#,
            r#"<entry><id>https://arxiv.org/abs/2612.00002v1</id><published>2026-12-21T00:00:00Z</published><title>Paper Two</title><summary>Second concise summary about world models.</summary></entry>"#,
            r#"<entry><id>https://arxiv.org/abs/2612.00003v1</id><published>2026-12-22T00:00:00Z</published><title>Paper Three</title><summary>Third concise summary about retrieval.</summary></entry>"#,
            r#"<entry><id>https://arxiv.org/abs/2612.00004v1</id><published>2026-12-23T00:00:00Z</published><title>Paper Four</title><summary>Fourth concise summary about verification.</summary></entry>"#,
            r#"</feed>"#
        ),
        long_summary = long_summary
    );
    let chunk = make_chunk(
        "https://export.arxiv.org/api/query?search_query=all:JEPA&max_results=4",
        "application/atom+xml",
        xml.as_bytes(),
    );
    let claims = verify_all_spans(&chunk);
    let titles: Vec<_> = claims
        .iter()
        .filter(|c| c.triple.predicate == "title")
        .collect();
    assert_eq!(
        titles.len(),
        4,
        "expected all 4 Atom entry titles, got {titles:?}"
    );
    for s in claims.iter().filter(|c| c.triple.predicate == "summary") {
        assert!(
            s.triple.object.len() <= 280,
            "summary exceeded 280 bytes: {}",
            s.triple.object.len()
        );
    }
}

#[test]
fn large_head_html_preserves_main_body_and_strips_chrome() {
    let huge_css = ".x{color:#123456;margin:0;padding:0}".repeat(9_000);
    assert!(huge_css.len() > 300_000);
    let html = format!(
        "<!doctype html><html><head><title>Gemini News</title><style>{huge_css}</style></head>\
        <body><nav>Menu Home Sign in Products About</nav>\
        <main><article><h1>Gemini Update</h1>\
        <p>Google released Gemini model updates for developers today.</p>\
        <p>The release improves coding accuracy and grounded retrieval latency across workspaces.</p>\
        <p>Developers can access the updated endpoints immediately with standard authentication.</p>\
        </article></main>\
        <footer>Privacy Policy Terms of Use Copyright 2026</footer></body></html>"
    );
    let sanitized = sanitize_payload(html.as_bytes(), "text/html", MAX_WEB_EVIDENCE_BYTES);
    assert!(sanitized.len() <= MAX_WEB_EVIDENCE_BYTES);
    let text = std::str::from_utf8(&sanitized).expect("valid utf8");
    assert!(
        text.contains("Google released Gemini model updates for developers today."),
        "main body text must survive >300 KiB head: {text}"
    );
    assert!(!text.contains(".x{color:#123456"), "style CSS leaked");
    assert!(
        !text.contains("Menu Home Sign in"),
        "nav chrome leaked: {text}"
    );
    assert!(
        !text.contains("Privacy Policy Terms of Use"),
        "footer chrome leaked: {text}"
    );
}

#[test]
fn deep_nested_json_object_and_parent_with_children_extract_payload_fields() {
    let fxtwitter = br#"{
        "code": 200,
        "message": "OK",
        "tweet": {
            "text": "New JEPA result posted today",
            "created_at": "2026-12-20T12:00:00Z",
            "author": {
                "name": "Alice",
                "screen_name": "alice_ml"
            }
        }
    }"#;
    let c1 = make_chunk(
        "https://api.fxtwitter.com/alice_ml/status/123",
        "application/json",
        fxtwitter,
    );
    let claims1 = verify_all_spans(&c1);
    assert!(
        claims1
            .iter()
            .any(|c| c.triple.object.contains("New JEPA result posted today")),
        "missing nested tweet text: {claims1:?}"
    );
    assert!(
        claims1.iter().any(|c| c.triple.object == "alice_ml"),
        "missing nested author.screen_name: {claims1:?}"
    );
    assert!(
        claims1
            .iter()
            .all(|c| c.triple.predicate != "code" && c.triple.predicate != "message"),
        "envelope status noise leaked: {claims1:?}"
    );

    let hn_item = br#"{
        "id": 50897382,
        "title": "Has Junhan Sun cracked JEPA?",
        "author": "pg",
        "points": 144,
        "created_at": "2026-12-18T17:25:54Z",
        "children": [
            {
                "id": 50897401,
                "author": "bob",
                "text": "Interesting benchmark result on JEPA",
                "created_at": "2026-12-18T18:00:00Z"
            }
        ]
    }"#;
    let c2 = make_chunk(
        "https://hn.algolia.com/api/v1/items/50897382",
        "application/json",
        hn_item,
    );
    let claims2 = verify_all_spans(&c2);
    assert!(
        claims2
            .iter()
            .any(|c| c.triple.subject == "Has Junhan Sun cracked JEPA?"
                && c.triple.predicate == "points"
                && c.triple.object == "144"),
        "missing root item points: {claims2:?}"
    );
    assert!(
        claims2.iter().any(|c| c
            .triple
            .object
            .contains("Interesting benchmark result on JEPA")),
        "missing child comment text: {claims2:?}"
    );
}

#[test]
fn news_query_discovery_prioritizes_rss_and_hn_while_preserving_existing_routes() {
    let news = build_discovery_urls("latest Google AI news");
    assert_eq!(news.len(), 4);
    assert!(
        news[0].starts_with("https://news.google.com/rss/search?q="),
        "slot 0 should be Google News RSS: {news:?}"
    );
    assert!(
        news[1].starts_with("https://hn.algolia.com/api/v1/search_by_date?query="),
        "slot 1 should be HN search_by_date: {news:?}"
    );
    for u in &news {
        assert!(parse_and_validate_https_url(u).is_ok(), "invalid url: {u}");
    }

    let model = build_discovery_urls("DeepSeek V4 release");
    assert!(model[0].starts_with("https://en.wikipedia.org/w/api.php?"));
    assert!(model[1].starts_with("https://huggingface.co/api/models?search="));
    assert!(model[2].starts_with("https://export.arxiv.org/api/query?"));
    assert!(model[3].starts_with("https://api.duckduckgo.com/?q="));

    let general = build_discovery_urls("Rust programming language");
    assert!(general[0].starts_with("https://en.wikipedia.org/w/api.php?"));
    assert!(general[1].starts_with("https://export.arxiv.org/api/query?"));
    assert!(general[2].starts_with("https://api.duckduckgo.com/?q="));
    assert!(general[3].starts_with("https://huggingface.co/api/models?search="));
}

#[test]
#[ignore = "live network smoke"]
fn live_smoke_google_ai_feeds_and_news_discovery() {
    use hexcore_ports::knowledge::{WebFetchRequest, WebKnowledgePort};
    use hexcore_web_knowledge::UreqWebKnowledgeAdapter;

    let adapter = UreqWebKnowledgeAdapter::new();
    for url in [
        "https://blog.google/technology/ai/rss/",
        "https://news.google.com/rss/search?q=Google+Gemini+AI&hl=en-US&gl=US&ceid=US:en",
    ] {
        let req = WebFetchRequest::new(url, "latest Google AI news", SourceTier::SecondaryWeb);
        let chunk = adapter.fetch(&req).expect("live fetch");
        let claims = adapter.extract_claims(&chunk).expect("live extract");
        let titles: Vec<_> = claims
            .iter()
            .filter(|c| c.triple.predicate == "title")
            .take(5)
            .collect();
        println!(
            "LIVE {url}: bytes={} claims={} sample_titles={}",
            chunk.sanitized_bytes.len(),
            claims.len(),
            titles.len()
        );
        for t in &titles {
            println!("  - {} (valid_from={})", t.triple.object, t.valid_from);
        }
        assert!(titles.len() >= 3, "expected >= 3 live titles from {url}");
    }
}
