#![forbid(unsafe_code)]

//! Tiered claim-selection filter for `web_verify_fact`.
//!
//! Avoids discarding kernel-verified claims extracted from nested JSON APIs when
//! the caller passes a descriptive multi-word `subject` (such as
//! `"hn.algolia.com DeepSeek V4 stories"`) or an opaque endpoint label alongside
//! an explicit URL.

use hexcore_ports::knowledge::VerifiedClaimCandidate;

const LOOSE_BATCH_CAP: usize = 24;
const FALLBACK_BATCH_CAP: usize = 16;

const SUBJECT_STOPWORDS: &[&str] = &[
    "http", "https", "www", "com", "org", "net", "api", "the", "and", "for", "with", "from",
    "stories", "hits", "search", "query", "items", "results",
];

/// Selects the strongest non-empty batch of kernel-verified claim candidates.
///
/// - Tier 1 (`exact_batch`): exact `subject` substring AND exact `predicate` match.
/// - Tier 2 (`loose_batch`, cap 24): full `subject` substring OR any meaningful
///   alphanumeric token (`len >= 3`, excluding stopwords) in `subject`, `object`,
///   or `verbatim_quote` (case-insensitive).
/// - Tier 3 (`fallback_batch`, cap 16): when `allow_unmatched_fallback` is true
///   (caller supplied explicit URLs) and Tiers 1 and 2 are both empty, retain up
///   to 16 kernel-verified claims rather than failing closed with zero claims.
pub(crate) fn select_verified_claims(
    verified: Vec<VerifiedClaimCandidate>,
    subject_opt: Option<&str>,
    pred_opt: Option<&str>,
    allow_unmatched_fallback: bool,
) -> Vec<VerifiedClaimCandidate> {
    let subject_lower = subject_opt.map(str::to_ascii_lowercase);
    let subject_tokens = match subject_lower.as_deref() {
        Some(sl) => extract_subject_tokens(sl),
        None => Vec::new(),
    };

    let mut exact_batch: Vec<VerifiedClaimCandidate> = Vec::new();
    let mut loose_batch: Vec<VerifiedClaimCandidate> = Vec::new();
    let mut fallback_batch: Vec<VerifiedClaimCandidate> = Vec::new();

    for cand in verified {
        let subj_exact = match subject_lower.as_deref() {
            None => true,
            Some(sl) => cand.triple.subject.to_ascii_lowercase().contains(sl),
        };
        let pred_exact = match pred_opt {
            None => true,
            Some(p) => cand.triple.predicate.eq_ignore_ascii_case(p),
        };

        if subj_exact && pred_exact {
            exact_batch.push(cand);
            continue;
        }

        let subj_loose = match subject_lower.as_deref() {
            None => true,
            Some(sl) => matches_loose_subject(&cand, sl, &subject_tokens),
        };
        if subj_loose && loose_batch.len() < LOOSE_BATCH_CAP {
            loose_batch.push(cand);
        } else if allow_unmatched_fallback && fallback_batch.len() < FALLBACK_BATCH_CAP {
            fallback_batch.push(cand);
        }
    }

    if !exact_batch.is_empty() {
        exact_batch
    } else if !loose_batch.is_empty() {
        loose_batch
    } else if allow_unmatched_fallback {
        fallback_batch
    } else {
        Vec::new()
    }
}

fn extract_subject_tokens(subject_lower: &str) -> Vec<&str> {
    subject_lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|tok| tok.len() >= 3 && !SUBJECT_STOPWORDS.contains(tok))
        .collect()
}

fn matches_loose_subject(
    cand: &VerifiedClaimCandidate,
    subject_lower: &str,
    tokens: &[&str],
) -> bool {
    let subj = cand.triple.subject.to_ascii_lowercase();
    let obj = cand.triple.object.to_ascii_lowercase();
    let quote = cand.verbatim_quote.to_ascii_lowercase();

    if subj.contains(subject_lower) || obj.contains(subject_lower) || quote.contains(subject_lower)
    {
        return true;
    }

    tokens
        .iter()
        .any(|tok| subj.contains(tok) || obj.contains(tok) || quote.contains(tok))
}
