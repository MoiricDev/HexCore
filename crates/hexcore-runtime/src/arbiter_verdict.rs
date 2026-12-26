//! Non-tautological Arbiter trigger gating and structured JSON verdict parsing
//! (`approved | disagreed | contested`) for [`crate::profile_arbiter`].

use crate::lane_economics::truncate_utf8;
use crate::profile_sidecar::{
    ArbiterStageLanes, ResolvedLaneModels, RouteReceipt, run_arbiter_stage,
};
use crate::session::attempt::AttemptCallback;
use crate::session::{PersistentSession, SessionOutcome, ToolExecTrace};
use crate::transducer::TransducerIntent;
use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::json::Json;
use hexcore_ports::model::ModelBackendPort;
use std::sync::atomic::AtomicU64;

/// Refreshes idle pool targets and syncs the runner descriptor when its model ID changes.
pub(crate) fn refresh_pool_targets(
    runner: &mut (dyn ModelBackendPort + Send),
    opt: [Option<&mut Box<dyn ModelBackendPort + Send>>; 3],
    arbiter: &mut Option<Box<dyn ModelBackendPort + Send>>,
    tie_breaker: &mut Option<Box<dyn ModelBackendPort + Send>>,
    resolved: &mut ResolvedLaneModels,
    next: &ResolvedLaneModels,
) {
    let prev = resolved.runner.clone();
    crate::protocol_uds::tier_policy::refresh_pool_models(
        runner,
        opt,
        arbiter,
        tie_breaker,
        resolved,
        next,
    );
    if resolved.runner != prev {
        crate::profile_gate::sync_lane_descriptor(runner, &resolved.runner);
    }
}

/// Borrowed lanes evaluated by [`maybe_run_arbiter_stage`].
pub(crate) struct ArbiterMaybeLanes<'a> {
    pub runner: &'a mut dyn ModelBackendPort,
    pub arbiter: Option<&'a mut dyn ModelBackendPort>,
    pub tie_breaker: Option<&'a mut dyn ModelBackendPort>,
    pub resolved: &'a ResolvedLaneModels,
}

/// Runs the bounded cross-family Arbiter stage when active profile and triggers match.
pub(crate) fn maybe_run_arbiter_stage(
    profile: SystemProfileId,
    lanes: ArbiterMaybeLanes<'_>,
    turn: (&str, Option<TransducerIntent>),
    session: &mut PersistentSession,
    spent_nusd: &AtomicU64,
    io: (
        &mut Option<AttemptCallback<'_>>,
        &mut SessionOutcome,
        &mut RouteReceipt,
    ),
) {
    let (user_text, plan_intent) = turn;
    let (on_attempt, outcome, receipt) = io;
    if profile == SystemProfileId::Arbiter
        && session.parked_checkpoint().is_none()
        && crate::profile_arbiter::should_run_arbiter(outcome, plan_intent)
        && let Some(arb) = lanes.arbiter
    {
        let stage = ArbiterStageLanes {
            runner: lanes.runner,
            arbiter: arb,
            tie_breaker: lanes.tie_breaker,
            resolved: lanes.resolved,
        };
        run_arbiter_stage(
            stage, user_text, session, spent_nusd, on_attempt, outcome, receipt,
        );
    }
}

/// Structured cross-family Arbiter verdict kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArbiterVerdictKind {
    Approved,
    Disagreed,
    Contested,
}

/// Parsed structured JSON verdict emitted by the Arbiter or tie-breaker lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedArbiterVerdict {
    pub kind: ArbiterVerdictKind,
    pub directive: String,
    pub reason: String,
    pub issues: Vec<String>,
}

/// Resolved arbitration decision combining structured JSON verdicts with legacy prose fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedArbiterDecision {
    pub council_disagreement: bool,
    pub invoke_tie_breaker: bool,
    pub directive: String,
    pub is_structured: bool,
}

/// Returns `true` when a single tool execution settled with an error or non-zero exit status.
#[must_use]
pub(crate) fn tool_exec_is_failure(tc: &ToolExecTrace) -> bool {
    if !tc.ok {
        return true;
    }
    let Ok(root) = Json::parse(&tc.result_json) else {
        return false;
    };
    if root.field("ok").and_then(Json::as_bool) == Some(false) {
        return true;
    }
    if root
        .field("execution_receipt")
        .and_then(|r| r.field("exit_code"))
        .and_then(Json::as_u64_lenient)
        .is_some_and(|code| code != 0)
    {
        return true;
    }
    if let Some(files) = root.field("files").and_then(Json::as_array)
        && !files.is_empty()
        && files
            .iter()
            .all(|f| f.field("ok").and_then(Json::as_bool) == Some(false))
    {
        return true;
    }
    false
}

/// Counts trailing consecutive failed tool executions at the end of a turn (resets on recovery).
#[must_use]
pub(crate) fn trailing_tool_failures(outcome: &SessionOutcome) -> usize {
    let mut trailing = 0usize;
    for tr in &outcome.trajectory {
        for tc in &tr.tool_executions {
            if tool_exec_is_failure(tc) {
                trailing += 1;
            } else {
                trailing = 0;
            }
        }
    }
    trailing
}

/// Determines whether the cross-family Arbiter lane should audit `outcome`.
#[must_use]
pub(crate) fn should_run_arbiter(
    outcome: &SessionOutcome,
    plan_intent: Option<TransducerIntent>,
) -> bool {
    trailing_tool_failures(outcome) >= 2
        || outcome.invalid_citations > 0
        || outcome.ungrounded_citations > 0
        || outcome.ungrounded_symbols > 0
        || outcome.error.is_some()
        || plan_intent == Some(TransducerIntent::Verify)
}

/// Collects deterministic runner fault claims used when grading council traces.
#[must_use]
pub(crate) fn build_runner_claims(outcome: &SessionOutcome) -> Vec<String> {
    let mut claims = Vec::new();
    if trailing_tool_failures(outcome) >= 2 {
        claims.push(String::from("unverified_tool_deadlock"));
    }
    if outcome.invalid_citations > 0 {
        claims.push(String::from("invalid_citations"));
    }
    if outcome.ungrounded_citations > 0 {
        claims.push(String::from("ungrounded_citations"));
    }
    if outcome.ungrounded_symbols > 0 {
        claims.push(String::from("ungrounded_symbols"));
    }
    if outcome.error.is_some() {
        claims.push(String::from("turn_error"));
    }
    claims
}

fn extract_json_object_slice(raw: &str) -> &str {
    let trimmed = raw.trim();
    let unfenced = if let Some(rest) = trimmed.strip_prefix("```") {
        let body = rest.split_once('\n').map_or(rest, |(_, after)| after);
        body.strip_suffix("```").map_or(body, str::trim)
    } else {
        trimmed
    };
    if unfenced.starts_with('{') && unfenced.ends_with('}') {
        return unfenced;
    }
    if let (Some(start), Some(end)) = (unfenced.find('{'), unfenced.rfind('}'))
        && start < end
    {
        return &unfenced[start..=end];
    }
    unfenced
}

/// Parses a structured JSON verdict `{"verdict":"approved"|"disagreed"|"contested",...}`.
#[must_use]
pub(crate) fn parse_arbiter_verdict(raw: &str) -> Option<ParsedArbiterVerdict> {
    let slice = extract_json_object_slice(raw);
    let root = Json::parse(slice).ok()?;
    let verdict_raw = root.field("verdict").and_then(Json::as_str)?;
    let kind = match verdict_raw.trim().to_ascii_lowercase().as_str() {
        "approved" => ArbiterVerdictKind::Approved,
        "disagreed" => ArbiterVerdictKind::Disagreed,
        "contested" => ArbiterVerdictKind::Contested,
        _ => return None,
    };
    let directive = root
        .field("directive")
        .and_then(Json::as_str)
        .map_or_else(String::new, |s| s.trim().to_owned());
    let reason = root
        .field("reason")
        .and_then(Json::as_str)
        .map_or_else(String::new, |s| s.trim().to_owned());
    let mut issues = Vec::new();
    if let Some(arr) = root.field("issues").and_then(Json::as_array) {
        for item in arr {
            if let Some(t) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                issues.push(t.to_owned());
            }
        }
    }
    Some(ParsedArbiterVerdict {
        kind,
        directive,
        reason,
        issues,
    })
}

fn directive_from_parsed(parsed: &ParsedArbiterVerdict, fallback_raw: &str) -> String {
    if !parsed.directive.is_empty() {
        parsed.directive.clone()
    } else if !parsed.reason.is_empty() {
        format!("[ARBITER_DIRECTIVE] {}", parsed.reason)
    } else if !parsed.issues.is_empty() {
        format!(
            "[ARBITER_DIRECTIVE] Resolve issues: {}",
            parsed.issues.join(", ")
        )
    } else {
        fallback_raw.trim().to_owned()
    }
}

/// Resolves council disagreement, tie-breaker gating, and repair directive from arbiter output.
#[must_use]
pub(crate) fn resolve_arbiter_decision(
    raw_text: &str,
    grade_disagreement: bool,
) -> ResolvedArbiterDecision {
    if let Some(parsed) = parse_arbiter_verdict(raw_text) {
        match parsed.kind {
            ArbiterVerdictKind::Approved => ResolvedArbiterDecision {
                council_disagreement: false,
                invoke_tie_breaker: false,
                directive: String::new(),
                is_structured: true,
            },
            ArbiterVerdictKind::Disagreed => ResolvedArbiterDecision {
                council_disagreement: true,
                invoke_tie_breaker: false,
                directive: directive_from_parsed(&parsed, raw_text),
                is_structured: true,
            },
            ArbiterVerdictKind::Contested => ResolvedArbiterDecision {
                council_disagreement: true,
                invoke_tie_breaker: true,
                directive: directive_from_parsed(&parsed, raw_text),
                is_structured: true,
            },
        }
    } else {
        ResolvedArbiterDecision {
            council_disagreement: grade_disagreement,
            invoke_tie_breaker: grade_disagreement,
            directive: raw_text.to_owned(),
            is_structured: false,
        }
    }
}

/// Merges a 3rd-family tie-breaker response into the active disagreement state and directive.
#[must_use]
pub(crate) fn merge_tie_breaker_verdict(
    current_directive: &str,
    tb_raw: &str,
    grade_3v_disagreement: bool,
    was_structured: bool,
) -> (bool, String) {
    if let Some(parsed) = parse_arbiter_verdict(tb_raw) {
        if parsed.kind == ArbiterVerdictKind::Approved {
            return (false, String::new());
        }
        let tb_note = directive_from_parsed(&parsed, tb_raw);
        let merged = append_tie_breaker_note(current_directive, &tb_note);
        return (true, merged);
    }
    let dis = if was_structured {
        true
    } else {
        grade_3v_disagreement
    };
    let merged = append_tie_breaker_note(current_directive, tb_raw);
    (dis, merged)
}

fn append_tie_breaker_note(current_directive: &str, tb_note: &str) -> String {
    let trimmed = tb_note.trim();
    if trimmed.is_empty() {
        return current_directive.to_owned();
    }
    let snippet = truncate_utf8(trimmed, 1_500);
    if current_directive.trim().is_empty() {
        return snippet.to_owned();
    }
    let mut out = current_directive.to_owned();
    if snippet.starts_with("[TIE_BREAKER]") {
        out.push('\n');
    } else {
        out.push_str("\n[TIE_BREAKER] ");
    }
    out.push_str(snippet);
    out
}
