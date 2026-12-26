#![forbid(unsafe_code)]

//! Query-intent discovery routing for public structured endpoints (`O(|q|)`).
//!
//! Routes news/recency queries directly to Google News RSS and Hacker News
//! `search_by_date` before falling back to encyclopedic/registry sources, while
//! preserving existing Wikipedia / HuggingFace / arXiv / DuckDuckGo ordering for
//! non-news queries.

use crate::search::url_encode_query;

const NEWS_KEYWORDS: &[&str] = &[
    "news",
    "latest",
    "recent",
    "today",
    "announcement",
    "announcements",
    "headline",
    "headlines",
    "update",
    "updates",
    "breaking",
    "happening",
    "current",
    "new",
    "released",
    "launch",
    "launched",
    "publication",
    "published",
    "2025",
    "2026",
];

const MODEL_KEYWORDS: &[&str] = &[
    "model", "llm", "deepseek", "qwen", "llama", "flash", "v4", "gguf", "weights",
];

/// Returns `true` when `query` asks for current news, headlines, or recent updates (`O(|q|)`).
#[must_use]
pub fn is_news_or_fresh_query(query: &str) -> bool {
    let f = |w: &str| NEWS_KEYWORDS.iter().any(|kw| w.eq_ignore_ascii_case(kw));
    query.split(|c: char| !c.is_ascii_alphanumeric()).any(f)
}

#[must_use]
fn is_model_query(query: &str) -> bool {
    let lower = query.to_ascii_lowercase();
    MODEL_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// Builds 4 prioritized public HTTPS discovery URLs for bare natural-language queries (`O(|q|)`).
#[must_use]
pub(crate) fn build_prioritized_urls(query: &str) -> Vec<String> {
    let enc = url_encode_query(query);
    let wiki = format!(
        "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={enc}&srlimit=3&format=json&utf8=1"
    );
    let hf = format!("https://huggingface.co/api/models?search={enc}&limit=3");
    let arxiv = format!("https://export.arxiv.org/api/query?search_query=all:{enc}&max_results=3");
    let ddg = format!("https://api.duckduckgo.com/?q={enc}&format=json&no_html=1&skip_disambig=1");

    if is_news_or_fresh_query(query) {
        let gnews = format!("https://news.google.com/rss/search?q={enc}&hl=en-US&gl=US&ceid=US:en");
        let hn = format!(
            "https://hn.algolia.com/api/v1/search_by_date?query={enc}&tags=story&hitsPerPage=8"
        );
        let tail = if is_model_query(query) { hf } else { arxiv };
        return vec![gnews, hn, wiki, tail];
    }

    if is_model_query(query) {
        vec![wiki, hf, arxiv, ddg]
    } else {
        vec![wiki, arxiv, ddg, hf]
    }
}

/// Builds secondary discovery URLs for Hop-2 `RewriteQuery` fallback (`O(|q|)`).
#[must_use]
pub fn build_fallback_discovery_urls(query: &str) -> Vec<String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let enc = url_encode_query(trimmed);
    vec![
        format!("https://news.google.com/rss/search?q={enc}&hl=en-US&gl=US&ceid=US:en"),
        format!("https://hn.algolia.com/api/v1/search?query={enc}&tags=story&hitsPerPage=8"),
        format!(
            "https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch={enc}&srlimit=3&format=json&utf8=1"
        ),
        format!("https://export.arxiv.org/api/query?search_query=all:{enc}&max_results=3"),
    ]
}
