#![forbid(unsafe_code)]

//! Query-token distinctive relevance filter for external registry facts.

use hexcore_kernel::aletheia::WarrantedFact;
use hexcore_ports::blackboard::FactBlackboardPort;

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

/// Returns query tokens excluding generic descriptor noise words (`GENERIC_DESC_TOKENS`).
pub(crate) fn distinctive_query_tokens(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .filter(|t| !GENERIC_DESC_TOKENS.contains(&t.as_str()))
        .cloned()
        .collect()
}

/// Returns `true` when `text` matches at least one distinctive token (or when none exist).
pub(crate) fn matches_distinctive_tokens(text: &str, distinctive: &[String]) -> bool {
    distinctive.is_empty() || count_token_hits(text, distinctive) > 0
}

/// Strips legacy persisted `[PRE_GROUNDED_*]` / `[SUGGESTED_WEB_QUERIES]` preambles
/// when deriving UDS visible user messages and session titles (`O(B)`).
pub(crate) fn strip_legacy_preground_preambles(raw: &str) -> String {
    const HEADERS: &[&str] = &[
        "[PRE_GROUNDED_EVIDENCE]",
        "[PRE_GROUNDED_LOCAL_CANON]",
        "[SUGGESTED_WEB_QUERIES]",
    ];
    let mut cur = raw.trim_start();
    while HEADERS.iter().any(|h| cur.starts_with(h)) {
        if let Some((_, rest)) = cur.split_once("\n\n") {
            cur = rest.trim_start();
        } else {
            break;
        }
    }
    cur.to_owned()
}

/// Filters `warranted_facts` by query-token relevance to eliminate off-topic registry dumps.
pub fn filter_relevant_facts(facts: &mut Vec<WarrantedFact>, tokens: &[String]) {
    if tokens.is_empty() || facts.is_empty() {
        return;
    }
    let distinctive = distinctive_query_tokens(tokens);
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

/// Returns `true` when `needle` matches `hay` on ASCII alphanumeric word boundaries (`O(|hay|)`).
#[must_use]
pub(crate) fn contains_word_ci(hay: &str, needle: &str) -> bool {
    let b = hay.as_bytes();
    !needle.is_empty()
        && hay.match_indices(needle).any(|(i, _)| {
            (i == 0 || !b[i - 1].is_ascii_alphanumeric())
                && b.get(i + needle.len())
                    .is_none_or(|c| !c.is_ascii_alphanumeric())
        })
}

/// Returns `true` when `query` matches `hay_lower` by word phrase or all `>= 3`-char tokens.
#[must_use]
pub(crate) fn matches_record_query(hay_lower: &str, query: &str) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || contains_word_ci(hay_lower, &q) {
        return true;
    }
    let mut tokens = q
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.'))
        .filter(|t| t.len() >= 3)
        .peekable();
    tokens.peek().is_some() && tokens.all(|t| contains_word_ci(hay_lower, t))
}

/// Records `warranted_facts` from a successful `web_verify_fact` JSON payload into the blackboard.
pub(crate) fn record_web_verify_facts(
    bb: &mut hexcore_memory::EpistemicBlackboard,
    result_json: &str,
) -> Option<String> {
    let res_json = hexcore_kernel::json::Json::parse(result_json).ok()?;
    let facts = res_json
        .field("warranted_facts")
        .and_then(hexcore_kernel::json::Json::as_array)?;
    let mut warnings = Vec::new();
    for item in facts {
        if let (Some(s), Some(p), Some(o)) = (
            item.field("subject")
                .and_then(hexcore_kernel::json::Json::as_str),
            item.field("predicate")
                .and_then(hexcore_kernel::json::Json::as_str),
            item.field("object")
                .and_then(hexcore_kernel::json::Json::as_str),
        ) {
            let rhs = format!("{p}={o}");
            let d = hexcore_ports::verification::sha256_bytes(format!("{s}:{rhs}").as_bytes());
            let anchor = hexcore_kernel::epistemic::DigestAnchor {
                repo_hash: 0,
                path_hash: d,
                pre_image: d,
            };
            if let Err(err) = bb.ingest_observed(
                s.to_owned(),
                hexcore_ports::blackboard::RelationKind::Supports,
                rhs,
                anchor,
            ) {
                warnings.push(format!("{err:?}"));
            }
        }
    }
    if let Err(err) = bb.derive_fixpoint() {
        warnings.push(format!("{err:?}"));
    }
    (!warnings.is_empty())
        .then(|| format!("[blackboard] web fact warning: {}", warnings.join("; ")))
}

/// Records a CEGIS oracle failure witness into the blackboard and returns the notice text.
pub(crate) fn record_cegis_failure_witness(
    bb: &mut hexcore_memory::EpistemicBlackboard,
    tool_name: &str,
    canonical_args: &str,
    res: &str,
) -> String {
    let lower_args = canonical_args.to_ascii_lowercase();
    let oracle_kind = if tool_name == "verify_probe" {
        if lower_args.contains("kani") {
            hexcore_ports::blackboard::OracleKind::Kani
        } else {
            hexcore_ports::blackboard::OracleKind::Verus
        }
    } else if lower_args.contains("\"test\"") {
        hexcore_ports::blackboard::OracleKind::TestSuite
    } else {
        hexcore_ports::blackboard::OracleKind::Compiler
    };
    let excerpt: String = res.chars().take(360).collect();
    let code = format!("{}_FAILED", tool_name.to_ascii_uppercase());
    let witness = hexcore_ports::blackboard::CounterexampleWitness::bounded(
        oracle_kind,
        code,
        None,
        None,
        &excerpt,
        None,
        true,
    );
    let note = "[CEGIS-COUNTEREXAMPLE] Verification oracle failed; synthesize repairs strictly from the diagnostic witness above without weakening locked specs or assertions.";
    if let Err(err) = bb.record_counterexample(tool_name.to_owned(), witness) {
        return format!("{note} (blackboard record error: {err:?})");
    }
    note.to_owned()
}

/// Records `execution_receipt` into `EpistemicBlackboard`: `Supports` on exit code `0`,
/// `Contradicts` + `[CONTRADICTS]` delta on non-zero exit code (even when `ok: true`).
pub(crate) fn record_execution_receipt(
    bb: &mut hexcore_memory::EpistemicBlackboard,
    tool_name: &str,
    result_json: &str,
) -> Option<String> {
    let parsed = hexcore_kernel::json::Json::parse(result_json).ok()?;
    let rec = parsed.field("execution_receipt")?;
    let trace_id = rec
        .field("trace_id")
        .and_then(hexcore_kernel::json::Json::as_u64_lenient)
        .map_or(0, u64::from);
    let cmd = rec
        .field("cmd")
        .and_then(hexcore_kernel::json::Json::as_str)
        .unwrap_or("");
    let exit_code = match rec.field("exit_code") {
        Some(hexcore_kernel::json::Json::Int(n)) => *n,
        Some(hexcore_kernel::json::Json::Uint(n)) => *n as i64,
        other => other
            .and_then(hexcore_kernel::json::Json::as_u64_lenient)
            .map_or(0, |u| u as i64),
    };
    let sha = rec
        .field("stdout_sha256")
        .and_then(hexcore_kernel::json::Json::as_str)
        .unwrap_or("");
    let subj = format!("ExecutionReceipt:{trace_id}");
    let obj = format!("cmd={cmd} exit_code={exit_code} stdout_sha256={sha}");
    let anchor = hexcore_kernel::epistemic::DigestAnchor {
        repo_hash: 1,
        path_hash: hexcore_ports::verification::sha256_bytes(subj.as_bytes()),
        pre_image: hexcore_ports::verification::sha256_bytes(result_json.as_bytes()),
    };
    let rel = if exit_code == 0 {
        hexcore_ports::blackboard::RelationKind::Supports
    } else {
        hexcore_ports::blackboard::RelationKind::Contradicts
    };
    let mut err_note = String::new();
    if let Err(err) = bb.ingest_observed(subj, rel, obj, anchor) {
        err_note = format!("[blackboard] receipt ingest failed: {err:?}");
    }
    if let Err(err) = bb.derive_fixpoint()
        && err_note.is_empty()
    {
        err_note = format!("[blackboard] fixpoint failed: {err:?}");
    }
    if exit_code != 0 {
        Some(format!(
            "[CONTRADICTS] {tool_name} exited with code {exit_code} (cmd={cmd})"
        ))
    } else if !err_note.is_empty() {
        Some(err_note)
    } else {
        None
    }
}
