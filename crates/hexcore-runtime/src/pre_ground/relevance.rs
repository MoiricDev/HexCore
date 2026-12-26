#![forbid(unsafe_code)]

//! Query-token distinctive relevance filter for external registry facts.

use hexcore_kernel::aletheia::WarrantedFact;

use super::canon_compact::count_token_hits;

const GENERIC_DESC_TOKENS: &[&str] = &[
    "programming",
    "language",
    "framework",
    "library",
    "software",
    "system",
    "systems",
    "model",
    "models",
    "tool",
    "tools",
    "code",
    "app",
    "api",
    "data",
    "news",
    "latest",
    "recent",
    "new",
    "release",
    "released",
    "update",
    "updates",
    "publication",
    "published",
    "launch",
    "launched",
];

/// Filters `warranted_facts` by query-token relevance to eliminate off-topic registry dumps.
pub fn filter_relevant_facts(facts: &mut Vec<WarrantedFact>, tokens: &[String]) {
    if tokens.is_empty() || facts.is_empty() {
        return;
    }
    let distinctive: Vec<String> = tokens
        .iter()
        .filter(|t| !GENERIC_DESC_TOKENS.contains(&t.as_str()))
        .cloned()
        .collect();
    let min_registry_hits = if tokens.len() >= 3 { 2 } else { 1 };
    let scored: Vec<(usize, usize, WarrantedFact)> = facts
        .drain(..)
        .map(|f| {
            let hay = format!("{} {}", f.triple.subject, f.triple.object);
            let d = if distinctive.is_empty() {
                1
            } else {
                count_token_hits(&hay, &distinctive)
            };
            (count_token_hits(&hay, tokens), d, f)
        })
        .collect();
    let has_positive = scored.iter().any(|(s, d, _)| *s > 0 && *d > 0);
    for (score, dist_score, f) in scored {
        if has_positive && (score == 0 || dist_score == 0) {
            continue;
        }
        let src = f.source_id.to_ascii_lowercase();
        let is_registry = src.contains("wikipedia.org")
            || (src.contains("export.arxiv.org") && src.contains("search_query="))
            || (src.contains("huggingface.co") && src.contains("?search="));
        if is_registry && (dist_score == 0 || score < min_registry_hits) {
            continue;
        }
        facts.push(f);
    }
}
