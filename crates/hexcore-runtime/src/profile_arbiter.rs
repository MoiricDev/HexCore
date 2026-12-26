//! Bounded-Blackboard cross-family arbitration helper for [`crate::profile_router::ProfilePoolRouter`].

pub(crate) use crate::arbiter_verdict::should_run_arbiter;
use crate::arbiter_verdict::{
    build_runner_claims, merge_tie_breaker_verdict, resolve_arbiter_decision, tool_exec_is_failure,
};
use crate::catalog::default_pricing_for_model_and_tier;
use crate::lane_economics::{LaneEconomics, short_hex8, short_slug, truncate_utf8};
use crate::pricing::reconcile_budget_nusd;
use crate::profile_sidecar::drain_visible_and_usage;
use crate::session::{PersistentSession, SessionOutcome, ToolExecTrace};
use hexcore_app::grade_council_disagreement;
use hexcore_app::lineage::parse_model_increment;
use hexcore_kernel::council::{DeterministicVerifierRules, TeacherTrace, sha256_digest};
use hexcore_kernel::telemetry::TokenBreakdown;
use hexcore_kernel::tool_call::JsonObjectToolCallParser;
use hexcore_ports::model::{ModelBackendPort, SamplingPolicy, StratifiedPrompt, ToolGrammarMode};
use std::sync::atomic::AtomicU64;
use std::time::Instant;

/// Returns `Ok(())` when `profile` is supported by the attached lane topology.
pub(crate) fn check_profile_available(
    profile: hexcore_app::lineage::SystemProfileId,
    sovereign_only: bool,
    has_tandem: bool,
    has_arbiter: bool,
) -> Result<(), String> {
    let ok = match profile {
        hexcore_app::lineage::SystemProfileId::Sovereign => sovereign_only,
        hexcore_app::lineage::SystemProfileId::Runner => true,
        hexcore_app::lineage::SystemProfileId::Tandem => has_tandem,
        hexcore_app::lineage::SystemProfileId::Arbiter => has_arbiter,
    };
    if !ok {
        return Err(format!(
            "Profile `{}` is unavailable on active provider",
            profile.as_str()
        ));
    }
    Ok(())
}

/// Hard token ceiling on bounded Blackboard packets sent to the cross-family `arbiter` lane.
pub const MAX_ARBITER_BLACKBOARD_TOKENS: usize = 8_192;
/// Conservative byte ceiling (`3 B/tok`) guaranteeing `<= 8,192` tokens for arbiter packets.
pub const MAX_ARBITER_BLACKBOARD_BYTES: usize = MAX_ARBITER_BLACKBOARD_TOKENS * 3;

const ARBITER_ZONE1_PREFIX: &[u8] = b"You are HexCore's cross-family Arbiter verifier. \
Inspect ONLY the bounded EpistemicBlackboard packet, failed tool witnesses, and draft. \
Emit ONLY JSON: {\"verdict\":\"approved\"|\"disagreed\"|\"contested\",\"directive\":\"...\",\"reason\":\"...\",\"issues\":[]}.";

/// Outcome of a bounded cross-family arbitration pass.
pub(crate) struct ArbiterPassOutcome {
    pub summary: Option<String>,
    pub packet_tokens: Option<u64>,
    pub council_disagreement: bool,
    pub directive: Option<String>,
    pub usage: TokenBreakdown,
    pub cost_nusd: u64,
    pub lanes: Vec<LaneEconomics>,
}

/// Formats a compact failure witness line for `## Failed Witnesses`, preferring structured
/// `cargo_verify` diagnostics before raw JSON truncation.
#[must_use]
pub fn format_failed_tool_witness(tc: &ToolExecTrace) -> String {
    crate::verify_diag::format_witness_line(&tc.tool_name, &tc.result_json)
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
                let line = format_failed_tool_witness(tc);
                witness_bytes = witness_bytes.saturating_add(line.len());
                pkt.push_str(&line);
            }
        }
    }
    if !outcome.final_visible.is_empty() {
        pkt.push_str("\n## Runner Draft\n");
        pkt.push_str(truncate_utf8(&outcome.final_visible, 4_000));
    }
    let max_pkt_bytes = MAX_ARBITER_BLACKBOARD_BYTES.saturating_sub(ARBITER_ZONE1_PREFIX.len());
    if pkt.len() > max_pkt_bytes {
        String::from(truncate_utf8(&pkt, max_pkt_bytes))
    } else {
        pkt
    }
}

fn build_blackboard_prompt(backend: &dyn ModelBackendPort, packet: &str) -> StratifiedPrompt {
    let mut prompt = StratifiedPrompt::flat(
        ARBITER_ZONE1_PREFIX.to_vec(),
        Vec::new(),
        0,
        packet.as_bytes().to_vec(),
        512,
        1,
    );
    prompt.dialect = backend.as_deliberative().descriptor().dialect;
    prompt
}

fn grade_traces(
    pkt_sha: [u8; 32],
    draft_sha: [u8; 32],
    rules: &DeterministicVerifierRules,
    traces: &[TeacherTrace],
) -> (bool, String) {
    let parser = JsonObjectToolCallParser;
    match grade_council_disagreement(pkt_sha, draft_sha, 1, rules, traces, &parser) {
        Ok(report) => (
            !report.contrasts.is_empty(),
            format!(" · sgntcoun={}", short_hex8(&report.receipt.receipt_sha256)),
        ),
        Err(_) => (false, String::new()),
    }
}

pub(crate) fn run_bounded_arbiter_pass(
    arbiter: &mut dyn ModelBackendPort,
    tie_breaker: Option<&mut dyn ModelBackendPort>,
    lanes: &crate::profile_sidecar::ResolvedLaneModels,
    user_text: &str,
    outcome: &SessionOutcome,
    session: &mut PersistentSession,
    spent_nusd: &AtomicU64,
) -> ArbiterPassOutcome {
    let (runner_model, arbiter_model) = (lanes.runner.as_str(), lanes.arbiter.as_deref());
    let empty_fail = |pkt_tokens| ArbiterPassOutcome {
        summary: None,
        packet_tokens: Some(pkt_tokens),
        council_disagreement: false,
        directive: None,
        usage: TokenBreakdown::default(),
        cost_nusd: 0,
        lanes: Vec::new(),
    };
    let packet = build_bounded_arbiter_packet(user_text, outcome, session);
    let (pkt_tokens, pkt_sha) = (
        (packet.len() as u64).div_ceil(3),
        sha256_digest(packet.as_bytes()),
    );
    let (prompt, arb_t0) = (build_blackboard_prompt(arbiter, &packet), Instant::now());
    let Ok(stream) = arbiter.as_deliberative_mut().stream_turn_dyn(
        &prompt,
        ToolGrammarMode::None,
        SamplingPolicy::deterministic(),
    ) else {
        return empty_fail(pkt_tokens);
    };
    let Some((raw_arbiter_text, mut usage)) = drain_visible_and_usage(stream) else {
        return empty_fail(pkt_tokens);
    };
    let (arb_ms, arb_full) = (
        arb_t0.elapsed().as_millis().max(1) as u64,
        arbiter_model.unwrap_or("glm-5p4"),
    );
    let pricing = default_pricing_for_model_and_tier(arb_full, session.config().service_tier);
    let mut cost_nusd =
        pricing.cost_nusd(usage.billed_input, usage.cached_read, usage.billed_output);
    reconcile_budget_nusd(spent_nusd, session.config().limit_nusd, 0, cost_nusd);
    let arb_slug = short_slug(arb_full);
    let mut pass_lanes = vec![LaneEconomics::from_usage(
        "arbiter", arb_slug, usage, cost_nusd, arb_ms,
    )];
    let runner_claims = build_runner_claims(outcome);
    let runner_abstained = outcome.final_visible.is_empty() && runner_claims.is_empty();
    let runner_trace = TeacherTrace {
        teacher_id: String::from("runner"),
        model_revision: String::from(runner_model),
        reasoning_trace: String::new(),
        output_text: outcome.final_visible.clone(),
        tool_calls_raw: None,
        claimed_facts: runner_claims,
        abstained: runner_abstained,
    };
    let arbiter_trace = TeacherTrace {
        teacher_id: String::from("arbiter"),
        model_revision: String::from(arb_slug),
        reasoning_trace: String::new(),
        output_text: raw_arbiter_text.clone(),
        tool_calls_raw: None,
        claimed_facts: Vec::new(),
        abstained: raw_arbiter_text.trim().is_empty(),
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
    let (grade_disagreement, mut digest_tag) = grade_traces(
        pkt_sha,
        draft_sha,
        &rules,
        &[runner_trace.clone(), arbiter_trace.clone()],
    );
    let decision = resolve_arbiter_decision(&raw_arbiter_text, grade_disagreement);
    let mut council_disagreement = decision.council_disagreement;
    let mut directive = decision.directive;

    let mut tb_tag = String::new();
    if decision.invoke_tie_breaker
        && let Some(tb) = tie_breaker
        && let Some(tb_full) = lanes.tie_breaker.as_deref()
    {
        let r_stem = parse_model_increment(runner_model).family_stem;
        let a_stem = parse_model_increment(arb_full).family_stem;
        let t_stem = parse_model_increment(tb_full).family_stem;
        if t_stem != r_stem && t_stem != a_stem {
            let tb_prompt = build_blackboard_prompt(tb, &packet);
            let tb_t0 = Instant::now();
            if let Ok(tb_stream) = tb.as_deliberative_mut().stream_turn_dyn(
                &tb_prompt,
                ToolGrammarMode::None,
                SamplingPolicy::deterministic(),
            ) && let Some((tb_text, tb_usage)) = drain_visible_and_usage(tb_stream)
            {
                let tb_ms = tb_t0.elapsed().as_millis().max(1) as u64;
                let tb_pricing =
                    default_pricing_for_model_and_tier(tb_full, session.config().service_tier);
                let tb_cost = tb_pricing.cost_nusd(
                    tb_usage.billed_input,
                    tb_usage.cached_read,
                    tb_usage.billed_output,
                );
                reconcile_budget_nusd(spent_nusd, session.config().limit_nusd, 0, tb_cost);
                usage.accum_assign(&tb_usage);
                cost_nusd = cost_nusd.saturating_add(tb_cost);
                let tb_slug = short_slug(tb_full);
                pass_lanes.push(LaneEconomics::from_usage(
                    "tie_breaker",
                    tb_slug,
                    tb_usage,
                    tb_cost,
                    tb_ms,
                ));
                let tb_trace = TeacherTrace {
                    teacher_id: String::from("tie_breaker"),
                    model_revision: String::from(tb_slug),
                    reasoning_trace: String::new(),
                    output_text: tb_text.clone(),
                    tool_calls_raw: None,
                    claimed_facts: Vec::new(),
                    abstained: tb_text.trim().is_empty(),
                };
                let (dis_3v, dig_3v) = grade_traces(
                    pkt_sha,
                    draft_sha,
                    &rules,
                    &[runner_trace, arbiter_trace, tb_trace],
                );
                let (merged_dis, merged_dir) =
                    merge_tie_breaker_verdict(&directive, &tb_text, dis_3v, decision.is_structured);
                council_disagreement = merged_dis;
                directive = merged_dir;
                digest_tag = dig_3v;
                tb_tag = format!(" · tie_breaker={tb_slug}");
            }
        }
    }

    if council_disagreement && !directive.trim().is_empty() {
        session.record_arbiter_counterexample("ARBITER_DIRECTIVE", &directive);
    }
    ArbiterPassOutcome {
        summary: Some(format!(
            "arbiter={arb_slug}(blackboard {:.1}k tok{tb_tag}{digest_tag})",
            pkt_tokens as f64 / 1000.0
        )),
        packet_tokens: Some(pkt_tokens),
        council_disagreement,
        directive: (council_disagreement && !directive.trim().is_empty()).then_some(directive),
        usage,
        cost_nusd,
        lanes: pass_lanes,
    }
}
