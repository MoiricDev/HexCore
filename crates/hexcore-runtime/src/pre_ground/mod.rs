#![forbid(unsafe_code)]

//! Pre-reasoning grounding gates: topic-overlap handoff filtering, Stage 0 local
//! Realms canon pre-grounding, Stage 1–2 sidecar web pre-fetch / query hints,
//! relevance filtering for `web_verify_fact`, and bounded per-turn savings tracking.
//!
//! Time complexity: `O(L * T)` over handoff/canon lines and query tokens.
//! Space complexity: `O(B)` bounded (`1.5 KB` local, `6.0 KB` web pre-ground, `64` stats slots).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use hexcore_kernel::aletheia::WarrantedFact;
use hexcore_kernel::json::push_json_escaped;
use hexcore_memory::EpistemicBlackboard;

pub(crate) mod canon_compact;
pub use self::canon_compact::build_multi_source_index;
use self::canon_compact::{compact_canon_hits, count_token_hits};
use crate::knowledge_rank::query_rank_tokens;
use crate::ops_tools::search_local_realms_canon;
use crate::perf_telemetry::PreGroundStats;

pub const LOCAL_PRE_GROUND_CAP_BYTES: usize = 1_500;
pub const WEB_PRE_GROUND_CAP_BYTES: usize = 6_000;
const STATS_CAP: usize = 64;

fn stats_map() -> &'static Mutex<BTreeMap<u128, PreGroundStats>> {
    static MAP: OnceLock<Mutex<BTreeMap<u128, PreGroundStats>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn record_pre_ground_stats(wi: u128, stats: PreGroundStats) {
    let mut guard = stats_map().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= STATS_CAP
        && !guard.contains_key(&wi)
        && let Some(oldest) = guard.keys().next().copied()
    {
        guard.remove(&oldest);
    }
    guard.insert(wi, stats);
}

pub(crate) fn take_pre_ground_stats(wi: u128) -> PreGroundStats {
    let mut guard = stats_map().lock().unwrap_or_else(|e| e.into_inner());
    guard.remove(&wi).unwrap_or(PreGroundStats {
        local_hits: 0,
        web_queries: 0,
        saved_bytes: 0,
    })
}

fn parse_markdown_sections(md: &str) -> Vec<(String, Vec<String>)> {
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut cur_title = String::new();
    let mut cur_lines: Vec<String> = Vec::new();
    for line in md.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            if !cur_title.is_empty() || !cur_lines.is_empty() {
                sections.push((cur_title, cur_lines));
                cur_lines = Vec::new();
            }
            cur_title = rest.trim().to_owned();
        } else {
            cur_lines.push(line.to_owned());
        }
    }
    if !cur_title.is_empty() || !cur_lines.is_empty() {
        sections.push((cur_title, cur_lines));
    }
    sections
}

/// Filters a `[Prior Session Handoff]` block against a Turn 1 user prompt.
/// Drops unrelated fresh-session handoffs and prunes unrelated `## Dead Ends Tried` bullets.
#[must_use]
pub fn filter_handoff_for_prompt(handoff: &str, user_text: &str) -> Option<String> {
    let trimmed = handoff.trim();
    if trimmed.is_empty() {
        return None;
    }
    let user_tokens = query_rank_tokens(user_text, None);
    let sections = parse_markdown_sections(trimmed);
    if user_tokens.is_empty() || sections.is_empty() {
        return Some(trimmed.to_owned());
    }
    let lower_user = user_text.to_ascii_lowercase();
    let is_explicit_continue = lower_user.starts_with("continue")
        || lower_user.starts_with("resume")
        || lower_user.contains("same task");
    let mut core_text = String::new();
    for (title, lines) in &sections {
        if !title.to_ascii_lowercase().contains("dead ends") {
            core_text.push_str(title);
            core_text.push(' ');
            for l in lines {
                core_text.push_str(l);
                core_text.push(' ');
            }
        }
    }
    let overlap = count_token_hits(&core_text, &user_tokens);
    let pct = overlap.saturating_mul(100) / user_tokens.len().max(1);
    if !is_explicit_continue
        && user_tokens.len() >= 3
        && (overlap == 0 || (user_tokens.len() >= 5 && pct < 15))
    {
        return None;
    }
    let mut out = String::new();
    for (title, lines) in sections {
        let is_dead = title.to_ascii_lowercase().contains("dead ends");
        let kept_lines: Vec<String> = if is_dead {
            lines
                .into_iter()
                .filter(|l| {
                    let t = l.trim();
                    t.is_empty() || count_token_hits(t, &user_tokens) >= 1
                })
                .collect()
        } else {
            lines
        };
        if is_dead && kept_lines.iter().all(|l| l.trim().is_empty()) {
            continue;
        }
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        if !title.is_empty() {
            out.push_str("## ");
            out.push_str(&title);
            out.push('\n');
        }
        out.push_str(kept_lines.join("\n").trim_end());
    }
    let final_s = out.trim();
    (!final_s.is_empty()).then(|| final_s.to_owned())
}

/// Stage 0 zero-LLM local pre-grounding across confined `.hexcore/realms_canon.jsonl` files.
/// Returns `(formatted_block, hit_count, est_saved_bytes)` capped at `1,500` bytes.
#[must_use]
pub fn run_local_pre_ground(
    repos: &BTreeMap<String, PathBuf>,
    user_text: &str,
) -> Option<(String, u32, u64)> {
    if repos.is_empty() || user_text.split_whitespace().count() < 5 {
        return None;
    }
    let tokens = query_rank_tokens(user_text, None);
    if tokens.is_empty() {
        return None;
    }
    let mut hits = search_local_realms_canon(repos, user_text, 6);
    if hits.is_empty() {
        return None;
    }
    let raw_bytes: u64 = hits
        .iter()
        .map(|h| (h.subject.len() + h.object.len()) as u64)
        .sum();
    compact_canon_hits(&mut hits, &tokens, 220);
    if hits.is_empty() {
        return None;
    }
    let mut block = String::from("[PRE_GROUNDED_LOCAL_CANON]\n");
    let mut count = 0u32;
    for h in hits.into_iter().take(4) {
        let line = format!("- {} ({}): {}\n", h.subject, h.tier, h.object);
        if block.len().saturating_add(line.len()) > LOCAL_PRE_GROUND_CAP_BYTES {
            break;
        }
        block.push_str(&line);
        count = count.saturating_add(1);
    }
    if count == 0 {
        return None;
    }
    let saved = raw_bytes.saturating_sub(block.len() as u64);
    Some((block.trim_end().to_owned(), count, saved))
}

/// Filters `warranted_facts` by query-token relevance to eliminate off-topic Wikipedia dumps.
pub fn filter_relevant_facts(facts: &mut Vec<WarrantedFact>, tokens: &[String]) {
    if tokens.is_empty() || facts.is_empty() {
        return;
    }
    let min_wiki_hits = if tokens.len() >= 3 { 2 } else { 1 };
    let scored: Vec<(usize, WarrantedFact)> = facts
        .drain(..)
        .map(|f| {
            let hay = format!("{} {}", f.triple.subject, f.triple.object);
            (count_token_hits(&hay, tokens), f)
        })
        .collect();
    let has_positive = scored.iter().any(|(s, _)| *s > 0);
    for (score, f) in scored {
        if has_positive && score == 0 {
            continue;
        }
        let is_wiki = f.source_id.to_ascii_lowercase().contains("wikipedia.org");
        if is_wiki && score < min_wiki_hits {
            continue;
        }
        facts.push(f);
    }
}

/// Filters off-topic facts and delegates relevance ranking to `knowledge_rank`.
pub(crate) fn filter_and_rank_facts(facts: &mut Vec<WarrantedFact>, tokens: &[String]) {
    filter_relevant_facts(facts, tokens);
    crate::knowledge_rank::rank_warranted_facts(facts, tokens);
}

/// Formats up to 3 sidecar-planned web queries so `Runner` fires one clean Step-1 batch.
#[must_use]
pub fn format_suggested_web_queries(web_queries: &[String]) -> Option<String> {
    let clean: Vec<&str> = web_queries
        .iter()
        .map(|q| q.trim())
        .filter(|q| !q.is_empty())
        .take(3)
        .collect();
    if clean.is_empty() {
        return None;
    }
    let mut out = String::from("[SUGGESTED_WEB_QUERIES]\n");
    for q in clean {
        out.push_str("- ");
        out.push_str(q);
        out.push('\n');
    }
    Some(out.trim_end().to_owned())
}

/// Stage 1–2 sidecar web pre-grounding: fetches up to 3 queries when `allow_net` is true
/// (capped at `6 KB` `[PRE_GROUNDED_EVIDENCE]`), or emits `[SUGGESTED_WEB_QUERIES]` otherwise.
pub(crate) fn run_sidecar_web_pre_ground(
    web_queries: &[String],
    repos: &BTreeMap<String, PathBuf>,
    allow_net: bool,
    blackboard: &mut EpistemicBlackboard,
) -> Option<(String, u32, u64)> {
    let clean: Vec<&str> = web_queries
        .iter()
        .map(|q| q.trim())
        .filter(|q| !q.is_empty())
        .take(3)
        .collect();
    if clean.is_empty() {
        return None;
    }
    if !allow_net {
        let hint = format_suggested_web_queries(web_queries)?;
        return Some((hint, clean.len() as u32, 0));
    }
    let mut out = String::from("[PRE_GROUNDED_EVIDENCE]\n");
    let mut ran = 0u32;
    for q in clean {
        let mut args = String::from("{\"query\":");
        push_json_escaped(&mut args, q);
        args.push('}');
        let (res, ok, _denied) = crate::knowledge_tools::exec_web_verify_fact_runtime(
            &args, repos, true, false, blackboard,
        );
        if ok && out.len().saturating_add(res.len()) <= WEB_PRE_GROUND_CAP_BYTES {
            out.push_str(&format!("### {q}\n{res}\n"));
            ran = ran.saturating_add(1);
        }
    }
    if ran == 0 {
        return format_suggested_web_queries(web_queries).map(|h| (h, 0, 0));
    }
    Some((out.trim_end().to_owned(), ran, 0))
}

/// Applies Stage 1–2 sidecar web pre-grounding and updates recorded `PreGroundStats`.
pub(crate) fn apply_sidecar_web_pre_ground(
    wi: u128,
    base_user_text: String,
    web_queries: &[String],
    repos: &BTreeMap<String, PathBuf>,
    allow_net: bool,
    blackboard: &mut EpistemicBlackboard,
) -> String {
    let Some((web_ctx, wq_count, _)) =
        run_sidecar_web_pre_ground(web_queries, repos, allow_net, blackboard)
    else {
        return base_user_text;
    };
    let mut st = take_pre_ground_stats(wi);
    st.web_queries = wq_count;
    record_pre_ground_stats(wi, st);
    format!("{web_ctx}\n\n{base_user_text}")
}

/// Combines handoff filtering and Stage 0 local canon pre-grounding into Turn 1 user text
/// while recording `PreGroundStats` for `perf · turn` telemetry.
pub(crate) fn assemble_turn_user_text(
    wi: u128,
    user_text: &str,
    handoff: Option<&str>,
    repos: &BTreeMap<String, PathBuf>,
    is_first_turn: bool,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut stats = PreGroundStats {
        local_hits: 0,
        web_queries: 0,
        saved_bytes: 0,
    };
    if is_first_turn
        && let Some(raw_h) = handoff
        && let Some(filtered) = filter_handoff_for_prompt(raw_h, user_text)
    {
        parts.push(format!("[Prior Session Handoff]\n{filtered}"));
    }
    if let Some((local_block, hits, saved)) = run_local_pre_ground(repos, user_text) {
        stats.local_hits = hits;
        stats.saved_bytes = saved;
        parts.push(local_block);
    }
    record_pre_ground_stats(wi, stats);
    parts.push(user_text.to_owned());
    parts.join("\n\n")
}
