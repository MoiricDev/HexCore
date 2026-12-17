#![forbid(unsafe_code)]

//! Quarantined `web_verify_fact` runtime tool (`HX1-H2` / `HX1-H4`).
//!
//! Workflow:
//! 1. Checks local `Realms` canon (`realms claim search --query <q>` or confined
//!    `.hexcore/realms_canon.jsonl`) first via [`evaluate_voc_net_gate`].
//!    Fresh cache hits return immediately with `0` network bytes.
//! 2. On miss or stale TTL, gates outbound HTTPS acquisition via [`PolicyGate`]
//!    (`web_fetch_external` -> `[y] allow / [a] session` in interactive sessions,
//!    or fail-closed `Deny` unless `--allow-net` / session approval is active).
//! 3. Runs [`WebKnowledgePort::fetch`] + [`WebKnowledgePort::extract_claims`],
//!    verifies every [`hexcore_kernel::aletheia::SpanInclusionProof`] via `verify_into_kernel`, resolves
//!    claims through [`hexcore_kernel::aletheia::resolve_claim_groups`], pins
//!    promoted [`WarrantedFact`]s into [`EpistemicBlackboard`], and persists
//!    verified facts into `Realms` (`realms claim assert` + confined fallback).
//! 4. Never leaks raw HTML or unverified prose into the agent prompt—returns
//!    only structured verified/contested [`WarrantedFact`] JSON.
//!
//! Time complexity: `O(R_local + B_fetch + C log C)` for `R_local` local canon
//! records, `B_fetch <= 64 KiB` sanitized bytes, and `C` extracted claims.
//! Space complexity: `O(B_fetch + C)`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hexcore_kernel::aletheia::{
    ClaimWitness, DEFAULT_VOC_NET_THRESHOLD_Q16, ResolutionOutcome, SourceTier,
    VerifiedClaimCandidate, VocNetGateDecision, VocNetGateInput, WarrantedFact,
    evaluate_voc_net_gate, resolve_claim_groups,
};
use hexcore_kernel::epistemic::{DigestAnchor, FactId, mint_oracle_warrant};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::surf_fsm::{SurfAction, SurfBudget, SurfEvent, SurfFsm, SurfResolution};
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::blackboard::{FactBlackboardPort, RelationKind};
use hexcore_ports::containment::{
    EvaluatorTier, GateDecision, InterventionVerdict, PolicyEvaluator, PolicyGate, ResolvedArgs,
};
use hexcore_ports::knowledge::{UntrustedEvidenceChunk, WebFetchRequest, WebKnowledgePort};
use hexcore_ports::verification::sha256_bytes;
use hexcore_web_knowledge::{
    UreqWebKnowledgeAdapter, build_discovery_urls, classify_primary_source,
    parse_and_validate_https_url,
};

use crate::workspace_tools::{hex_encode, json_error};

/// Default local `Realms` cache freshness TTL (`24 hours`).
pub const DEFAULT_REALMS_TTL_S: u64 = 86_400;

/// Process-wide `--allow-net` posture flag (defaults to `false`; mutated safely via atomics).
static PROCESS_ALLOW_NET: AtomicBool = AtomicBool::new(false);

/// Sets the process-wide `--allow-net` posture flag (`O(1)`).
pub fn set_process_allow_net(allow: bool) {
    PROCESS_ALLOW_NET.store(allow, Ordering::Release);
}

/// Reads the process-wide `--allow-net` posture flag (`O(1)`).
#[must_use]
pub fn process_allow_net() -> bool {
    PROCESS_ALLOW_NET.load(Ordering::Acquire)
}

/// Persistence backend for local `Realms` canon reads and writes.
#[derive(Clone, Debug)]
pub enum RealmsBackend {
    /// Prefers `~/.local/bin/realms` CLI when present and mirrors to `<dir>/.hexcore/realms_canon.jsonl`.
    AutoCliOrConfinedDir(PathBuf),
    /// Strictly confined JSONL file under `<dir>/.hexcore/realms_canon.jsonl` (for `$0` isolated tests).
    ConfinedDirOnly(PathBuf),
}

impl RealmsBackend {
    fn canon_file(&self) -> PathBuf {
        match self {
            Self::AutoCliOrConfinedDir(dir) | Self::ConfinedDirOnly(dir) => {
                dir.join(".hexcore").join("realms_canon.jsonl")
            }
        }
    }

    fn use_cli(&self) -> bool {
        matches!(self, Self::AutoCliOrConfinedDir(_))
    }
}

/// Local canon record stored in `.hexcore/realms_canon.jsonl` and mirrored to `realms claim assert`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmsCanonRecord {
    pub id: String,
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub tier: String,
    pub source_url: String,
    pub verbatim_quote: String,
    pub doc_sha256_hex: String,
    pub byte_offset: u32,
    pub byte_len: u32,
    pub observed_at: u64,
    pub valid_from: u64,
}

impl RealmsCanonRecord {
    /// Builds a [`RealmsCanonRecord`] from a promoted [`WarrantedFact`] (`O(|quote|)`).
    #[must_use]
    pub fn from_warranted(fact: &WarrantedFact) -> Self {
        let sha_hex = hex_encode(&fact.span_proof.doc_sha256);
        let id = format!(
            "aletheia:{}:{}:{}",
            sanitize_id_seg(&fact.triple.subject),
            sanitize_id_seg(&fact.triple.predicate),
            &sha_hex[..12.min(sha_hex.len())]
        );
        Self {
            id,
            subject: fact.triple.subject.clone(),
            predicate: fact.triple.predicate.clone(),
            object: fact.triple.object.clone(),
            tier: String::from(fact.tier.as_str()),
            source_url: fact.source_id.clone(),
            verbatim_quote: fact.verbatim_quote.clone(),
            doc_sha256_hex: sha_hex,
            byte_offset: fact.span_proof.byte_offset,
            byte_len: fact.span_proof.byte_len,
            observed_at: fact.observed_at,
            valid_from: fact.valid_from,
        }
    }

    /// Serializes this record to a single compact JSON line (`O(|record|)`).
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut out = String::from("{\"id\":");
        push_json_escaped(&mut out, &self.id);
        out.push_str(",\"subject\":");
        push_json_escaped(&mut out, &self.subject);
        out.push_str(",\"predicate\":");
        push_json_escaped(&mut out, &self.predicate);
        out.push_str(",\"object\":");
        push_json_escaped(&mut out, &self.object);
        out.push_str(",\"tier\":");
        push_json_escaped(&mut out, &self.tier);
        out.push_str(",\"source_url\":");
        push_json_escaped(&mut out, &self.source_url);
        out.push_str(",\"verbatim_quote\":");
        push_json_escaped(&mut out, &self.verbatim_quote);
        out.push_str(",\"doc_sha256\":");
        push_json_escaped(&mut out, &self.doc_sha256_hex);
        out.push_str(&format!(
            ",\"byte_offset\":{},\"byte_len\":{},\"observed_at\":{},\"valid_from\":{}}}",
            self.byte_offset, self.byte_len, self.observed_at, self.valid_from
        ));
        out
    }

    /// Parses a single JSON line from `.hexcore/realms_canon.jsonl` (`O(|line|)`).
    #[must_use]
    pub fn from_json_line(line: &str) -> Option<Self> {
        let parsed = Json::parse(line).ok()?;
        Some(Self {
            id: parsed.field("id")?.as_str()?.to_owned(),
            subject: parsed.field("subject")?.as_str()?.to_owned(),
            predicate: parsed.field("predicate")?.as_str()?.to_owned(),
            object: parsed.field("object")?.as_str()?.to_owned(),
            tier: parsed
                .field("tier")
                .and_then(Json::as_str)
                .unwrap_or("primary_authority")
                .to_owned(),
            source_url: parsed
                .field("source_url")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned(),
            verbatim_quote: parsed
                .field("verbatim_quote")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned(),
            doc_sha256_hex: parsed
                .field("doc_sha256")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_owned(),
            byte_offset: parsed
                .field("byte_offset")
                .and_then(Json::as_u64_lenient)
                .unwrap_or(0) as u32,
            byte_len: parsed
                .field("byte_len")
                .and_then(Json::as_u64_lenient)
                .unwrap_or(0) as u32,
            observed_at: parsed
                .field("observed_at")
                .and_then(Json::as_u64_lenient)
                .unwrap_or(0),
            valid_from: parsed
                .field("valid_from")
                .and_then(Json::as_u64_lenient)
                .unwrap_or(0),
        })
    }

    fn matches_query(
        &self,
        query: &str,
        subject_opt: Option<&str>,
        pred_opt: Option<&str>,
    ) -> bool {
        if let Some(s) = subject_opt
            && !self
                .subject
                .to_ascii_lowercase()
                .contains(&s.to_ascii_lowercase())
        {
            return false;
        }
        if let Some(p) = pred_opt
            && !self.predicate.eq_ignore_ascii_case(p)
        {
            return false;
        }
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        let hay = format!(
            "{} {} {} {} {}",
            self.subject, self.predicate, self.object, self.verbatim_quote, self.source_url
        )
        .to_ascii_lowercase();
        if hay.contains(&q) {
            return true;
        }
        // Token overlap: every significant token (>= 3 chars) matches.
        let tokens: Vec<&str> = q
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.')
            .filter(|t| t.len() >= 3)
            .collect();
        !tokens.is_empty() && tokens.iter().all(|t| hay.contains(t))
    }
}

fn sanitize_id_seg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(32));
    for ch in raw.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        String::from("fact")
    } else {
        out
    }
}

/// Tier 0 policy evaluator gating external HTTPS knowledge fetches (`web_fetch_external`).
pub struct WebNetPolicyEvaluator {
    pub allow_net: bool,
    pub interactive_confirm: bool,
    pub session_net_approved: Arc<AtomicBool>,
}

impl PolicyEvaluator for WebNetPolicyEvaluator {
    fn evaluator_id(&self) -> &'static str {
        "tier0-web-knowledge-egress"
    }

    fn tier(&self) -> EvaluatorTier {
        EvaluatorTier::Tier0FastPredicate
    }

    fn evaluate(&mut self, args: &ResolvedArgs) -> InterventionVerdict {
        if args.tool_name != "web_fetch_external" && args.tool_name != "web_verify_fact" {
            return InterventionVerdict::Proceed;
        }
        if let Ok(parsed) = Json::parse(&args.canonical_json) {
            if let Some(u) = parsed.field("url").and_then(Json::as_str)
                && let Err(err) = parse_and_validate_https_url(u)
            {
                return InterventionVerdict::Deny {
                    rule_id: String::from("tier0-ssrf-guard"),
                    reason: err.to_string(),
                };
            }
            if let Some(urls) = parsed.field("urls").and_then(Json::as_array) {
                for item in urls {
                    if let Some(u) = item.as_str()
                        && let Err(err) = parse_and_validate_https_url(u)
                    {
                        return InterventionVerdict::Deny {
                            rule_id: String::from("tier0-ssrf-guard"),
                            reason: err.to_string(),
                        };
                    }
                }
            }
        }
        if args.tool_name == "web_fetch_external" {
            let unlocked = self.allow_net
                || process_allow_net()
                || self.session_net_approved.load(Ordering::Relaxed);
            if !unlocked {
                if self.interactive_confirm {
                    return InterventionVerdict::Confirm {
                        rule_id: String::from("net-egress-approval"),
                        prompt: String::from(
                            "Approve quarantined HTTPS knowledge fetch? [y] allow once / [a] allow session / [n] deny",
                        ),
                    };
                }
                return InterventionVerdict::Deny {
                    rule_id: String::from("net-egress-approval"),
                    reason: String::from(
                        "external HTTPS fetch disabled in offline posture; pass `--allow-net` or approve interactively",
                    ),
                };
            }
        }
        InterventionVerdict::Proceed
    }
}

/// Constructs a standalone [`PolicyGate`] configured with [`WebNetPolicyEvaluator`].
#[must_use]
pub fn build_web_knowledge_policy_gate(
    allow_net: bool,
    interactive_confirm: bool,
    session_net_approved: Arc<AtomicBool>,
) -> PolicyGate {
    let mut gate = PolicyGate::new();
    gate.register(Box::new(WebNetPolicyEvaluator {
        allow_net,
        interactive_confirm,
        session_net_approved,
    }));
    gate
}

/// Pins a promoted [`WarrantedFact`] into [`EpistemicBlackboard`] as `EpistemicStatus::Verified`.
pub fn pin_warranted_fact_to_blackboard(
    blackboard: &mut EpistemicBlackboard,
    fact: &WarrantedFact,
) -> Option<FactId> {
    let anchor = DigestAnchor {
        repo_hash: 0,
        path_hash: fact.span_proof.doc_sha256,
        pre_image: fact.span_proof.doc_sha256,
    };
    let fact_id = blackboard
        .ingest_observed(
            fact.triple.subject.clone(),
            RelationKind::Supports,
            format!("{}={}", fact.triple.predicate, fact.triple.object),
            anchor,
        )
        .ok()?;
    if let Ok(warrant) = mint_oracle_warrant(0, 1, true) {
        let _ = blackboard.promote_verified(fact_id, warrant);
    }
    Some(fact_id)
}

fn find_realms_bin() -> Option<PathBuf> {
    if let Ok(home) = env::var("HOME") {
        let candidate = PathBuf::from(home).join(".local/bin/realms");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Searches local `Realms` canon (confined JSONL + optional `realms claim search --query <q>`).
#[must_use]
pub fn search_local_realms(
    backend: &RealmsBackend,
    query: &str,
    subject_opt: Option<&str>,
    pred_opt: Option<&str>,
) -> Vec<RealmsCanonRecord> {
    let mut hits = Vec::new();
    let canon_path = backend.canon_file();
    if let Ok(body) = fs::read_to_string(&canon_path) {
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rec) = RealmsCanonRecord::from_json_line(trimmed)
                && rec.matches_query(query, subject_opt, pred_opt)
            {
                hits.push(rec);
            }
        }
    }
    if !hits.is_empty() || !backend.use_cli() || query.trim().is_empty() {
        return hits;
    }

    if let Some(bin) = find_realms_bin() {
        let mut cmd = Command::new(&bin);
        cmd.args(["claim", "search", "--query", query.trim()]);
        cmd.stdin(Stdio::null());
        if let Ok(out) = cmd.output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let trimmed = text.trim();
            if let Some(parsed_hits) =
                parse_realms_cli_search_output(trimmed, query.trim(), subject_opt, pred_opt)
            {
                hits.extend(parsed_hits);
            }
        }
    }
    hits
}

fn parse_realms_cli_search_output(
    trimmed: &str,
    query: &str,
    subject_opt: Option<&str>,
    pred_opt: Option<&str>,
) -> Option<Vec<RealmsCanonRecord>> {
    if trimmed.is_empty() || trimmed == "[]" {
        return None;
    }
    let parsed = Json::parse(trimmed).ok()?;
    if parsed.field("ok").and_then(Json::as_bool) == Some(false) {
        return None;
    }
    if parsed.field("count").and_then(Json::as_u64_lenient) == Some(0) {
        return None;
    }
    let items = parsed
        .field("assertions")
        .or_else(|| parsed.field("results"))
        .or_else(|| parsed.field("claims"))
        .and_then(Json::as_array)
        .or_else(|| parsed.as_array())?;
    if items.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let subj = item
            .field("subject")
            .and_then(Json::as_str)
            .unwrap_or_else(|| subject_opt.unwrap_or(query));
        let pred = item
            .field("predicate")
            .and_then(Json::as_str)
            .unwrap_or_else(|| pred_opt.unwrap_or("realms_canon"));
        let obj = item
            .field("object")
            .and_then(Json::as_str)
            .or_else(|| {
                item.field("value").and_then(|v| {
                    v.field("value")
                        .and_then(Json::as_str)
                        .or_else(|| v.as_str())
                })
            })
            .unwrap_or(trimmed);
        let ev0 = item
            .field("evidence")
            .and_then(Json::as_array)
            .and_then(|arr| arr.first());
        let sha_hex = ev0
            .and_then(|e| e.field("doc_sha256").and_then(Json::as_str))
            .map(str::to_owned)
            .unwrap_or_else(|| hex_encode(&sha256_bytes(obj.as_bytes())));
        let src_url = ev0
            .and_then(|e| e.field("source_url").and_then(Json::as_str))
            .unwrap_or("realms://local");
        let quote = ev0
            .and_then(|e| e.field("verbatim_quote").and_then(Json::as_str))
            .unwrap_or(obj);
        let observed_at = item
            .field("observed_at")
            .or_else(|| item.field("recorded_at"))
            .and_then(Json::as_u64_lenient)
            .unwrap_or(0);
        let valid_from = item
            .field("valid_from")
            .and_then(Json::as_u64_lenient)
            .unwrap_or(observed_at);
        let tier = item
            .field("tier")
            .and_then(Json::as_str)
            .filter(|t| matches!(*t, "primary_authority" | "peer_reviewed" | "secondary_web"))
            .unwrap_or(SourceTier::SecondaryWeb.as_str());
        let id = item
            .field("id")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("realms-cli:{}", &sha_hex[..sha_hex.len().min(12)]));
        out.push(RealmsCanonRecord {
            id,
            subject: subj.to_owned(),
            predicate: pred.to_owned(),
            object: obj.chars().take(512).collect(),
            tier: tier.to_owned(),
            source_url: src_url.to_owned(),
            verbatim_quote: quote.chars().take(256).collect(),
            doc_sha256_hex: sha_hex,
            byte_offset: 0,
            byte_len: quote.len().min(256) as u32,
            observed_at,
            valid_from,
        });
    }
    Some(out)
}

/// Persists a promoted [`WarrantedFact`] to confined `.hexcore/realms_canon.jsonl` and
/// (when `AutoCliOrConfinedDir`) mirrors it via `realms claim assert`.
pub fn persist_warranted_fact_to_realms(
    backend: &RealmsBackend,
    fact: &WarrantedFact,
) -> Result<RealmsCanonRecord, String> {
    let record = RealmsCanonRecord::from_warranted(fact);
    let canon_path = backend.canon_file();
    if let Some(parent) = canon_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&canon_path)
        .map_err(|e| format!("failed to open {}: {e}", canon_path.display()))?;
    writeln!(file, "{}", record.to_json_line())
        .map_err(|e| format!("failed to write {}: {e}", canon_path.display()))?;

    // Only promote PrimaryAuthority / PeerReviewed facts to public Realms CLI canon.
    // SecondaryWeb facts remain confined to local session `.hexcore/realms_canon.jsonl`.
    if backend.use_cli()
        && fact.tier != SourceTier::SecondaryWeb
        && let Some(bin) = find_realms_bin()
    {
        let mut payload = String::from("{\"id\":");
        push_json_escaped(&mut payload, &record.id);
        payload.push_str(",\"subject\":");
        push_json_escaped(&mut payload, &record.subject);
        payload.push_str(",\"predicate\":");
        push_json_escaped(&mut payload, &record.predicate);
        payload.push_str(",\"value\":{\"kind\":\"text\",\"value\":");
        push_json_escaped(&mut payload, &record.object);
        payload.push_str("},\"evidence\":[{\"source_url\":");
        push_json_escaped(&mut payload, &record.source_url);
        payload.push_str(",\"doc_sha256\":");
        push_json_escaped(&mut payload, &record.doc_sha256_hex);
        payload.push_str(",\"verbatim_quote\":");
        push_json_escaped(&mut payload, &record.verbatim_quote);
        payload.push_str("}],\"author\":\"hexcore-aletheia\",\"epistemic_kind\":\"verified\",\"visibility\":\"public\"}");

        if let Ok(mut child) = Command::new(&bin)
            .args(["claim", "assert"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(payload.as_bytes());
            }
            let _ = child.wait();
        }
    }

    Ok(record)
}

fn current_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn tier_rank(tier: SourceTier) -> u8 {
    match tier {
        SourceTier::PrimaryAuthority => 0,
        SourceTier::PeerReviewed => 1,
        SourceTier::SecondaryWeb => 2,
    }
}

fn is_higher_tier_url(url: &str) -> bool {
    let (_, tier) = classify_primary_source(url);
    matches!(
        tier,
        SourceTier::PrimaryAuthority | SourceTier::PeerReviewed
    )
}

fn has_unprobed_higher_tier(pool: &[String], probed: &BTreeSet<String>) -> bool {
    pool.iter()
        .any(|u| !probed.contains(u) && is_higher_tier_url(u))
}

fn rewrite_query_for_fallback(query: &str, subject_opt: Option<&str>) -> String {
    if let Some(subj) = subject_opt {
        let trimmed = subj.trim();
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(query.trim()) {
            return trimmed.to_owned();
        }
    }
    let tokens: Vec<&str> = query
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.')
        .filter(|t| t.len() >= 3)
        .take(4)
        .collect();
    if tokens.is_empty() {
        query.trim().to_owned()
    } else {
        tokens.join(" ")
    }
}

struct SurfTrace<'a> {
    states: &'a [&'static str],
    urls_probed: &'a [String],
    hops_used: u8,
    tie_breaker_used: bool,
    partial_errors: &'a [String],
}

fn push_surf_trace_json(out: &mut String, trace: &SurfTrace<'_>) {
    out.push_str(",\"surf_trace\":{\"states\":[");
    for (idx, st) in trace.states.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, st);
    }
    out.push_str("],\"urls_probed\":[");
    for (idx, u) in trace.urls_probed.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, u);
    }
    out.push_str(&format!(
        "],\"hops_used\":{},\"tie_breaker_used\":{}",
        trace.hops_used, trace.tie_breaker_used
    ));
    out.push_str(",\"partial_errors\":[");
    for (idx, err) in trace.partial_errors.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(out, err);
    }
    out.push_str("]}");
}

/// Executes `web_verify_fact` with an explicit [`WebKnowledgePort`], [`PolicyGate`],
/// [`EpistemicBlackboard`], [`RealmsBackend`], and `now_epoch_s` clock (`O(R_local + B + C log C)`).
///
/// Driven by [`SurfFsm`] (`LocalCheck` -> `SearchDiscover` -> `TriageUrls` ->
/// `FetchQuarantined` -> `ExtractAndVerify` -> `SynthesizeOrBacktrack` -> `Done`),
/// supporting bare natural-language discovery via [`build_discovery_urls`], partial
/// URL failure tolerance, and 1 bounded Tier-1 tie-breaker hop on `Contested`.
pub fn exec_web_verify_fact_with_port<P: WebKnowledgePort>(
    args_json: &str,
    port: &P,
    gate: &mut PolicyGate,
    blackboard: &mut EpistemicBlackboard,
    realms: &RealmsBackend,
    now_epoch_s: u64,
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let query = parsed
        .field("query")
        .and_then(Json::as_str)
        .unwrap_or("")
        .trim();
    let subject_opt = parsed
        .field("subject")
        .and_then(Json::as_str)
        .map(str::trim);
    let pred_opt = parsed
        .field("predicate")
        .and_then(Json::as_str)
        .map(str::trim);
    let ttl_s = parsed
        .field("ttl_s")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(DEFAULT_REALMS_TTL_S);
    let force_refresh = parsed
        .field("force_refresh")
        .and_then(Json::as_bool)
        .unwrap_or(false);

    let mut explicit_urls: Vec<String> = Vec::new();
    if let Some(u) = parsed.field("url").and_then(Json::as_str) {
        let trimmed = u.trim();
        if !trimmed.is_empty() && !explicit_urls.iter().any(|x| x == trimmed) {
            explicit_urls.push(trimmed.to_owned());
        }
    }
    if let Some(arr) = parsed.field("urls").and_then(Json::as_array) {
        for item in arr {
            if let Some(u) = item.as_str() {
                let trimmed = u.trim();
                if !trimmed.is_empty() && !explicit_urls.iter().any(|x| x == trimmed) {
                    explicit_urls.push(trimmed.to_owned());
                }
            }
        }
    }

    if query.is_empty() && subject_opt.is_none() && explicit_urls.is_empty() {
        return (
            json_error("`web_verify_fact` requires `query`, `subject`, or `url`"),
            false,
            true,
        );
    }

    let mut fsm = SurfFsm::new(SurfBudget::new(3, 4));
    let mut states_visited: Vec<&'static str> = vec![fsm.state().as_str()];
    let mut urls_probed: Vec<String> = Vec::new();
    let mut probed_set: BTreeSet<String> = BTreeSet::new();
    let mut fetch_errors: Vec<String> = Vec::new();

    // 1. LocalCheck: Realms canon check first (0 network bytes on fresh hit).
    debug_assert!(fsm.capabilities().allows_local_read());
    let local_hits = search_local_realms(realms, query, subject_opt, pred_opt);
    let freshest_local = local_hits.iter().max_by_key(|r| r.observed_at);
    let (local_fresh_hit, local_age_s) = match freshest_local {
        Some(rec) if !force_refresh => (true, now_epoch_s.saturating_sub(rec.observed_at)),
        _ => (false, u64::MAX),
    };

    let voc_local = evaluate_voc_net_gate(&VocNetGateInput {
        local_fresh_hit,
        local_age_s,
        local_ttl_s: ttl_s,
        epistemic_uncertainty_q16: 58_000,
        expected_utility_q16: 58_000,
        probe_cost_q16: 8_192,
        min_voc_threshold_q16: DEFAULT_VOC_NET_THRESHOLD_Q16,
        network_permitted: true,
    });

    if voc_local.decision == VocNetGateDecision::LocalCacheHit {
        let _ = fsm.step(SurfEvent::LocalHit);
        states_visited.push(fsm.state().as_str());
        let trace = SurfTrace {
            states: &states_visited,
            urls_probed: &urls_probed,
            hops_used: fsm.budget().hops_used,
            tie_breaker_used: fsm.budget().tie_breaker_used,
            partial_errors: &fetch_errors,
        };
        return (
            render_local_cache_hit_json(
                query,
                &local_hits,
                voc_local.local_ttl_remaining_s,
                &trace,
            ),
            true,
            false,
        );
    }

    let mut action = fsm.step(SurfEvent::LocalMiss);
    states_visited.push(fsm.state().as_str());

    let discovery_seed = if !query.is_empty() {
        query
    } else {
        subject_opt.unwrap_or("")
    };
    let mut candidate_pool: Vec<String> = if explicit_urls.is_empty() {
        build_discovery_urls(discovery_seed)
    } else {
        explicit_urls.clone()
    };

    let mut verified_candidates: Vec<VerifiedClaimCandidate> = Vec::new();
    let mut warranted_facts: Vec<WarrantedFact> = Vec::new();
    let mut contested_pairs: Vec<(ClaimWitness, ClaimWitness)> = Vec::new();
    let mut total_net_bytes: usize = 0;
    let mut tie_breaker_mode = false;
    let mut hop_candidates: Vec<String> = Vec::new();
    let mut triaged_urls: Vec<String> = Vec::new();
    let mut fetched_chunks: Vec<UntrustedEvidenceChunk> = Vec::new();

    // 2. Drive SurfFsm across SearchDiscover -> TriageUrls -> FetchQuarantined ->
    //    ExtractAndVerify -> SynthesizeOrBacktrack until Done.
    while !fsm.is_done() {
        match action {
            SurfAction::DiscoverUrls | SurfAction::Tier1TieBreaker | SurfAction::RewriteQuery => {
                debug_assert!(fsm.capabilities().allows_search_discover());
                if matches!(action, SurfAction::Tier1TieBreaker) {
                    tie_breaker_mode = true;
                } else if matches!(action, SurfAction::RewriteQuery) && explicit_urls.is_empty() {
                    let rewritten = rewrite_query_for_fallback(discovery_seed, subject_opt);
                    for u in build_discovery_urls(&rewritten) {
                        if !candidate_pool.iter().any(|existing| existing == &u) {
                            candidate_pool.push(u);
                        }
                    }
                }

                hop_candidates.clear();
                for u in &candidate_pool {
                    if probed_set.contains(u) {
                        continue;
                    }
                    if tie_breaker_mode && !is_higher_tier_url(u) {
                        continue;
                    }
                    hop_candidates.push(u.clone());
                }

                let count = hop_candidates.len().min(usize::from(u8::MAX)) as u8;
                action = fsm.step(SurfEvent::UrlsDiscovered { count });
                states_visited.push(fsm.state().as_str());
            }
            SurfAction::TriageUrls { limit } => {
                if tie_breaker_mode {
                    hop_candidates.sort_by_key(|u| tier_rank(classify_primary_source(u).1));
                }
                triaged_urls = hop_candidates
                    .iter()
                    .take(usize::from(limit))
                    .cloned()
                    .collect();
                let selected = triaged_urls.len().min(usize::from(u8::MAX)) as u8;
                action = fsm.step(SurfEvent::UrlsTriaged { selected });
                states_visited.push(fsm.state().as_str());
            }
            SurfAction::FetchQuarantined { max_urls } => {
                debug_assert!(fsm.capabilities().allows_fetch_quarantined());
                let batch: Vec<String> = triaged_urls
                    .iter()
                    .take(usize::from(max_urls))
                    .cloned()
                    .collect();

                // Gate outbound HTTPS fetch via PolicyGate (`[y] allow / [a] session` or Deny).
                let mut gate_args = String::from("{\"query\":");
                push_json_escaped(&mut gate_args, query);
                gate_args.push_str(",\"urls\":[");
                for (idx, u) in batch.iter().enumerate() {
                    if idx > 0 {
                        gate_args.push(',');
                    }
                    push_json_escaped(&mut gate_args, u);
                }
                gate_args.push_str("]}");

                match gate.evaluate(ResolvedArgs {
                    tool_name: String::from("web_fetch_external"),
                    call_id: String::from("web_verify_fact_net"),
                    canonical_json: gate_args,
                }) {
                    GateDecision::Cleared { .. } | GateDecision::Guided { .. } => {}
                    GateDecision::ConfirmPending {
                        rule_id, prompt, ..
                    } => {
                        let mut out = String::from(
                            "{\"ok\":false,\"requires_confirmation\":true,\"rule_id\":",
                        );
                        push_json_escaped(&mut out, &rule_id);
                        out.push_str(",\"prompt\":");
                        push_json_escaped(&mut out, &prompt);
                        out.push_str(",\"net_bytes\":0");
                        let trace = SurfTrace {
                            states: &states_visited,
                            urls_probed: &urls_probed,
                            hops_used: fsm.budget().hops_used,
                            tie_breaker_used: fsm.budget().tie_breaker_used,
                            partial_errors: &fetch_errors,
                        };
                        push_surf_trace_json(&mut out, &trace);
                        out.push('}');
                        return (out, false, false);
                    }
                    GateDecision::Denied {
                        rule_id, reason, ..
                    } => {
                        let mut out =
                            String::from("{\"ok\":false,\"policy_denied\":true,\"rule_id\":");
                        push_json_escaped(&mut out, &rule_id);
                        out.push_str(",\"error\":");
                        push_json_escaped(&mut out, &reason);
                        out.push_str(",\"net_bytes\":0");
                        let trace = SurfTrace {
                            states: &states_visited,
                            urls_probed: &urls_probed,
                            hops_used: fsm.budget().hops_used,
                            tie_breaker_used: fsm.budget().tie_breaker_used,
                            partial_errors: &fetch_errors,
                        };
                        push_surf_trace_json(&mut out, &trace);
                        out.push('}');
                        return (out, false, false);
                    }
                }

                // Fetch each triaged URL, tolerating partial failures (e.g. 404 on URL #1).
                fetched_chunks.clear();
                for url in &batch {
                    probed_set.insert(url.clone());
                    urls_probed.push(url.clone());
                    let (_, expected_tier) = classify_primary_source(url);
                    let req = WebFetchRequest::new(url.clone(), query.to_owned(), expected_tier);
                    match port.fetch(&req) {
                        Ok(chunk) => {
                            total_net_bytes =
                                total_net_bytes.saturating_add(chunk.sanitized_bytes.len());
                            fetched_chunks.push(chunk);
                        }
                        Err(err) => {
                            fetch_errors.push(err.to_string());
                        }
                    }
                }

                let count = fetched_chunks.len().min(usize::from(u8::MAX)) as u8;
                action = fsm.step(SurfEvent::ChunksFetched { count });
                states_visited.push(fsm.state().as_str());
            }
            SurfAction::ExtractAndVerify => {
                debug_assert!(fsm.capabilities().allows_extract_claims());
                let mut exact_batch: Vec<VerifiedClaimCandidate> = Vec::new();
                let mut loose_batch: Vec<VerifiedClaimCandidate> = Vec::new();
                for chunk in &fetched_chunks {
                    let computed_sha = sha256_bytes(&chunk.sanitized_bytes);
                    let candidates = match port.extract_claims(chunk) {
                        Ok(c) => c,
                        Err(err) => {
                            fetch_errors.push(err.to_string());
                            continue;
                        }
                    };
                    for cand in candidates {
                        if let Ok(verified) =
                            cand.verify_into_kernel(&chunk.sanitized_bytes, computed_sha)
                        {
                            let subj_exact = subject_opt.is_none_or(|s| {
                                let sl = s.to_ascii_lowercase();
                                verified.triple.subject.to_ascii_lowercase().contains(&sl)
                            });
                            let pred_exact = pred_opt
                                .is_none_or(|p| verified.triple.predicate.eq_ignore_ascii_case(p));
                            if subj_exact && pred_exact {
                                exact_batch.push(verified);
                            } else {
                                let subj_loose = subject_opt.is_none_or(|s| {
                                    let sl = s.to_ascii_lowercase();
                                    verified.triple.subject.to_ascii_lowercase().contains(&sl)
                                        || verified.triple.object.to_ascii_lowercase().contains(&sl)
                                        || verified
                                            .verbatim_quote
                                            .to_ascii_lowercase()
                                            .contains(&sl)
                                });
                                if subj_loose && loose_batch.len() < 16 {
                                    loose_batch.push(verified);
                                }
                            }
                        }
                    }
                }
                if !exact_batch.is_empty() {
                    verified_candidates.extend(exact_batch);
                } else {
                    verified_candidates.extend(loose_batch);
                }
                let verified_count = verified_candidates.len().min(usize::from(u16::MAX)) as u16;
                action = fsm.step(SurfEvent::ClaimsExtracted { verified_count });
                states_visited.push(fsm.state().as_str());
            }
            SurfAction::Synthesize { .. } => {
                let outcomes = resolve_claim_groups(&verified_candidates, now_epoch_s);
                warranted_facts.clear();
                contested_pairs.clear();
                for outcome in outcomes {
                    match outcome {
                        ResolutionOutcome::Warranted(fact) => warranted_facts.push(fact),
                        ResolutionOutcome::Contested(wa, wb) => contested_pairs.push((wa, wb)),
                        ResolutionOutcome::Invalidated(_) | ResolutionOutcome::Indeterminate => {}
                    }
                }

                let resolution = if !contested_pairs.is_empty()
                    && !fsm.budget().tie_breaker_used
                    && has_unprobed_higher_tier(&candidate_pool, &probed_set)
                {
                    SurfResolution::Contested
                } else if !warranted_facts.is_empty() {
                    SurfResolution::Warranted
                } else if !contested_pairs.is_empty() {
                    SurfResolution::Contested
                } else {
                    SurfResolution::Empty
                };

                action = fsm.step(SurfEvent::SynthesisEvaluated(resolution));
                states_visited.push(fsm.state().as_str());
            }
            SurfAction::FinishLocal
            | SurfAction::EmitWarranted
            | SurfAction::EmitContested
            | SurfAction::FailClosedIndeterminate
            | SurfAction::RejectedTransition { .. } => {
                break;
            }
        }
    }

    let trace = SurfTrace {
        states: &states_visited,
        urls_probed: &urls_probed,
        hops_used: fsm.budget().hops_used,
        tie_breaker_used: fsm.budget().tie_breaker_used,
        partial_errors: &fetch_errors,
    };

    if warranted_facts.is_empty() && contested_pairs.is_empty() {
        let msg = if fetch_errors.is_empty() {
            String::from("external fetch yielded zero span-verified claims")
        } else {
            fetch_errors.join("; ")
        };
        let mut out = String::from("{\"ok\":false,\"error\":");
        push_json_escaped(&mut out, &msg);
        out.push_str(&format!(",\"net_bytes\":{total_net_bytes}"));
        push_surf_trace_json(&mut out, &trace);
        out.push('}');
        return (out, false, false);
    }

    // 3. Pin promoted WarrantedFacts into EpistemicBlackboard and persist to Realms.
    let mut persisted_ids: Vec<String> = Vec::new();
    let mut pinned_fact_ids: Vec<u64> = Vec::new();
    for fact in &warranted_facts {
        if let Some(fid) = pin_warranted_fact_to_blackboard(blackboard, fact) {
            pinned_fact_ids.push(fid.0);
        }
        if let Ok(rec) = persist_warranted_fact_to_realms(realms, fact) {
            persisted_ids.push(rec.id);
        }
    }

    let out = render_resolution_json(
        query,
        total_net_bytes,
        &warranted_facts,
        &contested_pairs,
        &persisted_ids,
        &pinned_fact_ids,
        &trace,
    );
    (
        out,
        !warranted_facts.is_empty() || !contested_pairs.is_empty(),
        false,
    )
}

/// Runtime entry point wired into `workspace_tools::execute_workspace_tool_with_shell`.
pub(crate) fn exec_web_verify_fact_runtime(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
    allow_net: bool,
    interactive_confirm: bool,
) -> (String, bool, bool) {
    let default_root = repos
        .values()
        .next()
        .cloned()
        .unwrap_or_else(|| PathBuf::from("."));
    let backend = RealmsBackend::AutoCliOrConfinedDir(default_root);
    let port = UreqWebKnowledgeAdapter::new();
    let mut gate = build_web_knowledge_policy_gate(
        allow_net || process_allow_net(),
        interactive_confirm,
        Arc::new(AtomicBool::new(allow_net || process_allow_net())),
    );
    let mut blackboard = EpistemicBlackboard::new();
    exec_web_verify_fact_with_port(
        args_json,
        &port,
        &mut gate,
        &mut blackboard,
        &backend,
        current_epoch_s(),
    )
}

fn render_local_cache_hit_json(
    query: &str,
    hits: &[RealmsCanonRecord],
    ttl_remaining_s: u64,
    trace: &SurfTrace<'_>,
) -> String {
    let mut out = String::from(
        "{\"ok\":true,\"source\":\"realms_local_canon\",\"voc_decision\":\"local_cache_hit\",\"net_bytes\":0,\"ttl_remaining_s\":",
    );
    out.push_str(&ttl_remaining_s.to_string());
    out.push_str(",\"query\":");
    push_json_escaped(&mut out, query);
    out.push_str(",\"warranted_facts\":[");
    for (idx, rec) in hits.iter().take(16).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&rec.to_json_line());
    }
    out.push_str("],\"contested\":[]");
    push_surf_trace_json(&mut out, trace);
    out.push('}');
    out
}

fn render_resolution_json(
    query: &str,
    net_bytes: usize,
    warranted: &[WarrantedFact],
    contested: &[(ClaimWitness, ClaimWitness)],
    persisted_ids: &[String],
    pinned_fact_ids: &[u64],
    trace: &SurfTrace<'_>,
) -> String {
    let mut out = String::from(
        "{\"ok\":true,\"source\":\"external_verified\",\"voc_decision\":\"external_probe_warranted\",\"net_bytes\":",
    );
    out.push_str(&net_bytes.to_string());
    out.push_str(",\"query\":");
    push_json_escaped(&mut out, query);
    out.push_str(",\"warranted_facts\":[");
    for (idx, f) in warranted.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_warranted_fact_json(&mut out, f);
    }
    out.push_str("],\"contested\":[");
    for (idx, (wa, wb)) in contested.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"witness_a\":");
        push_witness_json(&mut out, wa);
        out.push_str(",\"witness_b\":");
        push_witness_json(&mut out, wb);
        out.push('}');
    }
    out.push_str("],\"realms_persisted_ids\":[");
    for (idx, id) in persisted_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_escaped(&mut out, id);
    }
    out.push_str("],\"blackboard_fact_ids\":[");
    for (idx, fid) in pinned_fact_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&fid.to_string());
    }
    out.push(']');
    push_surf_trace_json(&mut out, trace);
    out.push('}');
    out
}

fn push_warranted_fact_json(out: &mut String, f: &WarrantedFact) {
    out.push_str("{\"subject\":");
    push_json_escaped(out, &f.triple.subject);
    out.push_str(",\"predicate\":");
    push_json_escaped(out, &f.triple.predicate);
    out.push_str(",\"object\":");
    push_json_escaped(out, &f.triple.object);
    out.push_str(",\"tier\":");
    push_json_escaped(out, f.tier.as_str());
    out.push_str(",\"source_url\":");
    push_json_escaped(out, &f.source_id);
    out.push_str(",\"verbatim_quote\":");
    push_json_escaped(out, &f.verbatim_quote);
    out.push_str(",\"doc_sha256\":");
    push_json_escaped(out, &hex_encode(&f.span_proof.doc_sha256));
    out.push_str(&format!(
        ",\"byte_offset\":{},\"byte_len\":{},\"valid_from\":{},\"observed_at\":{},\"corroborating_count\":{},\"invalidated_count\":{}}}",
        f.span_proof.byte_offset,
        f.span_proof.byte_len,
        f.valid_from,
        f.observed_at,
        f.corroborating_count,
        f.invalidated_witnesses.len()
    ));
}

fn push_witness_json(out: &mut String, w: &ClaimWitness) {
    out.push_str("{\"subject\":");
    push_json_escaped(out, &w.triple.subject);
    out.push_str(",\"predicate\":");
    push_json_escaped(out, &w.triple.predicate);
    out.push_str(",\"object\":");
    push_json_escaped(out, &w.triple.object);
    out.push_str(",\"tier\":");
    push_json_escaped(out, w.tier.as_str());
    out.push_str(",\"source_url\":");
    push_json_escaped(out, &w.source_id);
    out.push_str(",\"verbatim_quote\":");
    push_json_escaped(out, &w.verbatim_quote);
    out.push_str(",\"doc_sha256\":");
    push_json_escaped(out, &hex_encode(&w.span_proof.doc_sha256));
    out.push('}');
}

/// Validates that a `Realms` canon directory path is clean (`O(1)`).
#[must_use]
pub fn confined_realms_backend(root: &Path) -> RealmsBackend {
    RealmsBackend::ConfinedDirOnly(root.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexcore_kernel::epistemic::EpistemicStatus;
    use hexcore_web_knowledge::{FakeResponse, FakeWebKnowledgeAdapter};

    #[test]
    fn web_verify_fact_gates_egress_then_caches_in_realms_with_zero_second_turn_bytes() {
        let tmp = env::temp_dir().join(format!("hx1-knowledge-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let mut fake = FakeWebKnowledgeAdapter::new();
        let url = "https://huggingface.co/api/models/deepseek-ai/deepseek-v4p1-flash-1214";
        let body = br#"{"id":"deepseek-ai/deepseek-v4p1-flash-1214","author":"deepseek-ai","lastModified":"2026-12-14T00:00:00Z"}"#;
        fake.insert(
            url,
            FakeResponse::ok("application/json", body.to_vec(), 1_797_500_000),
        );

        let args = format!(
            "{{\"query\":\"deepseek-v4p1-flash-1214\",\"subject\":\"deepseek-v4p1-flash-1214\",\"predicate\":\"author\",\"url\":\"{url}\"}}"
        );
        let backend = confined_realms_backend(&tmp);
        let mut bb = EpistemicBlackboard::new();

        // 1. Offline locked gate denies external fetch (0 net bytes).
        let mut deny_gate =
            build_web_knowledge_policy_gate(false, false, Arc::new(AtomicBool::new(false)));
        let (denied_json, denied_ok, _) = exec_web_verify_fact_with_port(
            &args,
            &fake,
            &mut deny_gate,
            &mut bb,
            &backend,
            1_797_500_100,
        );
        assert!(!denied_ok);
        assert!(denied_json.contains("\"policy_denied\":true"));
        assert_eq!(fake.fetch_calls(), 0);
        assert_eq!(fake.bytes_fetched(), 0);

        // 2. Approved gate fetches, verifies SpanInclusionProof, pins to blackboard, persists to Realms.
        let mut allow_gate =
            build_web_knowledge_policy_gate(true, false, Arc::new(AtomicBool::new(true)));
        let (ok_json, ok, _) = exec_web_verify_fact_with_port(
            &args,
            &fake,
            &mut allow_gate,
            &mut bb,
            &backend,
            1_797_500_100,
        );
        assert!(ok, "expected ok, got: {ok_json}");
        assert!(ok_json.contains("\"source\":\"external_verified\""));
        assert!(ok_json.contains("deepseek-ai"));
        assert_eq!(fake.fetch_calls(), 1);
        assert!(fake.bytes_fetched() > 0);
        assert_eq!(bb.status_of(FactId(1)), Some(EpistemicStatus::Verified));

        // 3. Second turn answers from local Realms canon with 0 additional network bytes even under locked gate.
        let prev_bytes = fake.bytes_fetched();
        let (hit_json, hit_ok, _) = exec_web_verify_fact_with_port(
            &args,
            &fake,
            &mut deny_gate,
            &mut bb,
            &backend,
            1_797_500_200,
        );
        assert!(hit_ok, "expected cache hit, got: {hit_json}");
        assert!(hit_json.contains("\"source\":\"realms_local_canon\""));
        assert!(hit_json.contains("\"net_bytes\":0"));
        assert_eq!(fake.fetch_calls(), 1);
        assert_eq!(fake.bytes_fetched(), prev_bytes);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn realms_cli_empty_assertions_json_is_treated_as_cache_miss() {
        let miss = parse_realms_cli_search_output(
            r#"{"assertions":[],"count":0,"ok":true}"#,
            "missing-topic",
            None,
            None,
        );
        assert!(miss.is_none());

        let hit = parse_realms_cli_search_output(
            r#"{"assertions":[{"id":"c1","subject":"deepseek","predicate":"author","value":{"kind":"text","value":"deepseek-ai"}}],"count":1,"ok":true}"#,
            "deepseek",
            None,
            None,
        );
        let recs = hit.expect("expected parsed assertion hit");
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].subject, "deepseek");
        assert_eq!(recs[0].object, "deepseek-ai");
    }
}
