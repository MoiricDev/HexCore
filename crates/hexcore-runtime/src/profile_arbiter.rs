//! Bounded-Blackboard cross-family arbitration helper for [`crate::profile_router::ProfilePoolRouter`].

use std::sync::atomic::AtomicU64;

use hexcore_app::grade_council_disagreement;
use hexcore_kernel::council::{DeterministicVerifierRules, TeacherTrace, sha256_digest};
use hexcore_kernel::json::Json;
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_kernel::tool_call::JsonObjectToolCallParser;
use hexcore_ports::model::{ModelBackendPort, SamplingPolicy, StratifiedPrompt, ToolGrammarMode};

use crate::catalog::default_pricing_for_model_and_tier;
use crate::pricing::reconcile_budget_nusd;
use crate::profile_sidecar::{drain_visible_and_usage, short_slug};
use crate::session::{PersistentSession, SessionOutcome, ToolExecTrace};
use crate::transducer::TransducerIntent;

/// Hard token ceiling on bounded Blackboard packets sent to the cross-family `arbiter` lane.
pub const MAX_ARBITER_BLACKBOARD_TOKENS: usize = 8_192;
/// Conservative byte ceiling (`3 B/tok`) guaranteeing `<= 8,192` tokens for arbiter packets.
pub const MAX_ARBITER_BLACKBOARD_BYTES: usize = MAX_ARBITER_BLACKBOARD_TOKENS * 3;

const ARBITER_ZONE1_PREFIX: &[u8] = b"You are HexCore's cross-family Arbiter verifier. \
Inspect ONLY the bounded EpistemicBlackboard packet, failed tool witnesses, and draft. \
Emit a concise [ARBITER_DIRECTIVE] pinpointing root-cause errors and exact verified fixes.";

/// Outcome of a bounded cross-family arbitration pass.
pub(crate) struct ArbiterPassOutcome {
    pub summary: Option<String>,
    pub packet_tokens: Option<u64>,
    pub council_disagreement: bool,
    pub directive: Option<String>,
    pub usage: TokenBreakdown,
    pub cost_nusd: u64,
}

fn short_hex8(bytes: &[u8; 32]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn tool_exec_is_failure(tc: &ToolExecTrace) -> bool {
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

fn consecutive_tool_failures(outcome: &SessionOutcome) -> usize {
    let mut streak = 0usize;
    let mut max_streak = 0usize;
    for tr in &outcome.trajectory {
        for tc in &tr.tool_executions {
            if tool_exec_is_failure(tc) {
                streak += 1;
                if streak > max_streak {
                    max_streak = streak;
                }
            } else {
                streak = 0;
            }
        }
    }
    max_streak
}

pub(crate) fn should_run_arbiter(
    outcome: &SessionOutcome,
    plan_intent: Option<TransducerIntent>,
) -> bool {
    consecutive_tool_failures(outcome) >= 2
        || outcome.invalid_citations > 0
        || outcome.error.is_some()
        || (plan_intent == Some(TransducerIntent::Verify) && outcome.tool_calls > 0)
}

fn build_bounded_arbiter_packet(
    user_text: &str,
    outcome: &SessionOutcome,
    session: &PersistentSession,
) -> String {
    let mut pkt = String::from("## Goal\n");
    pkt.push_str(truncate_utf8(user_text, 1_500));
    let bb = session.blackboard_snapshot_for_arbiter(8_000);
    if !bb.is_empty() {
        pkt.push_str("\n\n## EpistemicBlackboard\n");
        pkt.push_str(&bb);
    }
    pkt.push_str("\n\n## Failed Witnesses\n");
    let mut witness_bytes = 0usize;
    for tr in &outcome.trajectory {
        for tc in &tr.tool_executions {
            if tool_exec_is_failure(tc) && witness_bytes < 8_000 {
                let snippet = truncate_utf8(&tc.result_json, 600);
                let line = format!("- {}: {}\n", tc.tool_name, snippet);
                witness_bytes = witness_bytes.saturating_add(line.len());
                pkt.push_str(&line);
            }
        }
    }
    if !outcome.final_visible.is_empty() {
        pkt.push_str("\n## Runner Draft\n");
        pkt.push_str(truncate_utf8(&outcome.final_visible, 4_000));
    }
    if pkt.len() > MAX_ARBITER_BLACKBOARD_BYTES {
        String::from(truncate_utf8(&pkt, MAX_ARBITER_BLACKBOARD_BYTES))
    } else {
        pkt
    }
}

pub(crate) fn run_bounded_arbiter_pass(
    arbiter: &mut dyn ModelBackendPort,
    lanes: &crate::profile_sidecar::ResolvedLaneModels,
    user_text: &str,
    outcome: &SessionOutcome,
    session: &mut PersistentSession,
    spent_nusd: &AtomicU64,
) -> ArbiterPassOutcome {
    let runner_model = lanes.runner.as_str();
    let arbiter_model = lanes.arbiter.as_deref();
    let empty_fail = |pkt_tokens| ArbiterPassOutcome {
        summary: None,
        packet_tokens: Some(pkt_tokens),
        council_disagreement: false,
        directive: None,
        usage: TokenBreakdown::default(),
        cost_nusd: 0,
    };
    let packet = build_bounded_arbiter_packet(user_text, outcome, session);
    let pkt_tokens = (packet.len() as u64).div_ceil(3);
    let pkt_sha = sha256_digest(packet.as_bytes());
    let mut prompt = StratifiedPrompt::flat(
        ARBITER_ZONE1_PREFIX.to_vec(),
        Vec::new(),
        0,
        packet.into_bytes(),
        512,
        1,
    );
    prompt.dialect = arbiter.as_deliberative().descriptor().dialect;
    let Ok(stream) = arbiter.as_deliberative_mut().stream_turn_dyn(
        &prompt,
        ToolGrammarMode::None,
        SamplingPolicy::deterministic(),
    ) else {
        return empty_fail(pkt_tokens);
    };
    let Some((directive, usage)) = drain_visible_and_usage(stream) else {
        return empty_fail(pkt_tokens);
    };
    let arb_full = arbiter_model.unwrap_or("glm-5p3");
    let pricing = default_pricing_for_model_and_tier(arb_full, session.config().service_tier);
    let cost_nusd = pricing.cost_nusd(usage.billed_input, usage.cached_read, usage.billed_output);
    reconcile_budget_nusd(spent_nusd, session.config().limit_nusd, 0, cost_nusd);

    let arb_slug = short_slug(arb_full);
    let mut runner_claims = Vec::new();
    if consecutive_tool_failures(outcome) >= 2 {
        runner_claims.push(String::from("unverified_tool_deadlock"));
    }
    if outcome.invalid_citations > 0 {
        runner_claims.push(String::from("invalid_citations"));
    }
    if outcome.error.is_some() {
        runner_claims.push(String::from("turn_error"));
    }
    let runner_trace = TeacherTrace {
        teacher_id: String::from("runner"),
        model_revision: String::from(runner_model),
        reasoning_trace: String::new(),
        output_text: outcome.final_visible.clone(),
        tool_calls_raw: None,
        claimed_facts: runner_claims,
        abstained: outcome.final_visible.is_empty(),
    };
    let arbiter_trace = TeacherTrace {
        teacher_id: String::from("arbiter"),
        model_revision: String::from(arb_slug),
        reasoning_trace: String::new(),
        output_text: directive.clone(),
        tool_calls_raw: None,
        claimed_facts: Vec::new(),
        abstained: directive.is_empty(),
    };
    let rules = DeterministicVerifierRules {
        required_tool_grammar: None,
        grounded_facts: session.verified_paths_snapshot(),
        required_substrings: Vec::new(),
        forbidden_substrings: Vec::new(),
        expect_abstention: false,
        min_approval_score_bps: 7_000,
        min_quorum: 1,
        approval_threshold_bps: 5_000,
    };
    let draft_sha = sha256_digest(outcome.final_visible.as_bytes());
    let parser = JsonObjectToolCallParser;
    let (council_disagreement, digest_tag) = match grade_council_disagreement(
        pkt_sha,
        draft_sha,
        1,
        &rules,
        &[runner_trace, arbiter_trace],
        &parser,
    ) {
        Ok(report) => (
            !report.contrasts.is_empty(),
            format!(" · sgntcoun={}", short_hex8(&report.receipt.receipt_sha256)),
        ),
        Err(_) => (false, String::new()),
    };
    if !directive.is_empty() {
        session.record_arbiter_counterexample("ARBITER_DIRECTIVE", &directive);
    }
    ArbiterPassOutcome {
        summary: Some(format!(
            "arbiter={arb_slug}(blackboard {:.1}k tok{digest_tag})",
            pkt_tokens as f64 / 1000.0
        )),
        packet_tokens: Some(pkt_tokens),
        council_disagreement,
        directive: (!directive.trim().is_empty()).then_some(directive),
        usage,
        cost_nusd,
    }
}

pub(crate) fn run_arbiter_repair_on_runner(
    runner: &mut dyn ModelBackendPort,
    session: &PersistentSession,
    directive: &str,
    spent_nusd: &AtomicU64,
) -> Option<(String, TokenBreakdown, u64)> {
    let prompt = session.build_arbiter_repair_prompt(directive)?;
    let stream = runner
        .as_deliberative_mut()
        .stream_turn_dyn(
            &prompt,
            ToolGrammarMode::None,
            SamplingPolicy::deterministic(),
        )
        .ok()?;
    let (visible, usage) = drain_visible_and_usage(stream)?;
    if visible.trim().is_empty() {
        return None;
    }
    let cost = session.config().pricing.cost_nusd(
        usage.billed_input,
        usage.cached_read,
        usage.billed_output,
    );
    reconcile_budget_nusd(spent_nusd, session.config().limit_nusd, 0, cost);
    Some((visible, usage, cost))
}
