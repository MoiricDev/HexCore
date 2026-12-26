#![forbid(unsafe_code)]

//! Thin-HTML SPA detection, query-token relevance ranking, and excerpt
//! disambiguation for `web_verify_fact`.

use std::collections::BTreeMap;

use hexcore_kernel::aletheia::{VerifiedClaimCandidate, WarrantedFact};

const RANK_STOPWORDS: &[&str] = &[
    "the", "and", "for", "with", "from", "what", "whats", "about", "that", "this", "are", "was",
    "were", "how", "why", "when", "where", "who", "new", "well", "yeah", "seems", "missed",
    "latest", "recent", "really", "thing", "some", "into", "over", "look", "like", "just", "more",
    "does", "there", "their", "they", "have", "been", "will", "would", "could", "should", "also",
];

/// Per-URL diagnostic summary emitted on empty/failed extraction.
#[derive(Clone, Debug)]
pub(crate) struct UrlDiagnostic {
    pub(crate) url: String,
    pub(crate) content_type: String,
    pub(crate) sanitized_bytes: usize,
    pub(crate) extracted_claims: usize,
    pub(crate) kept_claims: usize,
    pub(crate) hint: String,
}

/// Detects a client-rendered HTML SPA shell (`< 160` bytes sanitized, only bare `"excerpt"` claims).
#[must_use]
pub(crate) fn is_thin_html_spa_shell(
    content_type: &str,
    sanitized_len: usize,
    claims: &[VerifiedClaimCandidate],
) -> bool {
    let ct_lower = content_type.to_ascii_lowercase();
    if !ct_lower.contains("html") || sanitized_len >= 160 {
        return false;
    }
    claims.is_empty()
        || (claims.len() <= 2 && claims.iter().all(|c| c.triple.predicate == "excerpt"))
}

/// Extracts lowercase meaningful query tokens (`len >= 3`, excluding stopwords).
pub(crate) fn query_rank_tokens(query: &str, subject_opt: Option<&str>) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    for src in [Some(query), subject_opt].into_iter().flatten() {
        for raw in src.split(|c: char| !c.is_ascii_alphanumeric()) {
            let tok = raw.to_ascii_lowercase();
            if tok.len() >= 3
                && !RANK_STOPWORDS.contains(&tok.as_str())
                && !tokens.iter().any(|t| t == &tok)
            {
                tokens.push(tok);
            }
        }
    }
    tokens
}

fn score_candidate(c: &VerifiedClaimCandidate, tokens: &[String]) -> usize {
    if tokens.is_empty() {
        return 0;
    }
    let subj = c.triple.subject.to_ascii_lowercase();
    let obj = c.triple.object.to_ascii_lowercase();
    let quote = c.verbatim_quote.to_ascii_lowercase();
    let mut score = 0usize;
    for tok in tokens {
        if subj.contains(tok.as_str()) {
            score += 3;
        }
        if obj.contains(tok.as_str()) {
            score += 2;
        }
        if quote.contains(tok.as_str()) {
            score += 1;
        }
    }
    score
}

/// Ranks claims by query-token relevance (stable tie-breaking by `valid_from` desc) and
/// disambiguates multiple `"excerpt"` claims from the same `(source_id, subject)` so
/// `resolve_claim_groups` does not treat distinct article sentences as `Contested`.
pub(crate) fn rank_and_disambiguate_excerpts(
    claims: &mut [VerifiedClaimCandidate],
    tokens: &[String],
) {
    if !tokens.is_empty() {
        claims.sort_by(|a, b| {
            score_candidate(b, tokens)
                .cmp(&score_candidate(a, tokens))
                .then_with(|| b.valid_from.cmp(&a.valid_from))
        });
    }
    let mut counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for c in claims.iter_mut() {
        if c.triple.predicate == "excerpt" {
            let key = (c.source_id.clone(), c.triple.subject.clone());
            let entry = counts.entry(key).or_insert(0usize);
            *entry += 1;
            if *entry > 1 {
                c.triple.predicate = format!("excerpt_{}", *entry);
            }
        }
    }
}

/// Ranks promoted [`WarrantedFact`]s by query relevance before capping wire output.
pub(crate) fn rank_warranted_facts(facts: &mut [WarrantedFact], tokens: &[String]) {
    if tokens.is_empty() {
        return;
    }
    facts.sort_by(|a, b| {
        score_fact(b, tokens)
            .cmp(&score_fact(a, tokens))
            .then_with(|| b.valid_from.cmp(&a.valid_from))
            .then_with(|| a.tier.rank().cmp(&b.tier.rank()))
    });
}

fn score_fact(f: &WarrantedFact, tokens: &[String]) -> usize {
    let subj = f.triple.subject.to_ascii_lowercase();
    let obj = f.triple.object.to_ascii_lowercase();
    let mut score = 0usize;
    for tok in tokens {
        if subj.contains(tok.as_str()) {
            score += 3;
        }
        if obj.contains(tok.as_str()) {
            score += 2;
        }
    }
    score
}
