//! Bounded-Blackboard cross-family arbitration helper for [`crate::profile_router::ProfilePoolRouter`].

use hexcore_app::grade_council_disagreement;
use hexcore_app::lineage::SystemProfileId;
use hexcore_kernel::council::{DeterministicVerifierRules, TeacherTrace, sha256_digest};
use hexcore_kernel::json::Json;
use hexcore_kernel::tool_call::JsonObjectToolCallParser;
use hexcore_ports::model::{
    ModelBackendPort, ModelStreamDelta, SamplingPolicy, StratifiedPrompt, ToolGrammarMode,
};

use crate::session::{PersistentSession, SessionOutcome, ToolExecTrace};
use crate::transducer::{TransducerIntent, transduce_query_plan};

pub(crate) struct SidecarPlanOutcome {
    pub intent: Option<TransducerIntent>,
    pub tools_needed: bool,
    pub summary: Option<String>,
}

pub(crate) fn run_sidecar_query_plan(
    decider_lane: Option<&mut Box<dyn ModelBackendPort + Send>>,
    synth_model: Option<&str>,
    user_text: &str,
) -> SidecarPlanOutcome {
    let mut out = SidecarPlanOutcome {
        intent: None,
        tools_needed: true,
        summary: None,
    };
    if let Some(dec_box) = decider_lane
        && let Some(decider) = dec_box.as_decider_mut()
    {
        let dialect = decider.descriptor().dialect;
        if let Ok((plan, usage)) = transduce_query_plan(decider, user_text, &[], dialect, 1) {
            out.intent = Some(plan.intent);
            out.tools_needed = !plan.target_files.is_empty() || !plan.target_symbols.is_empty();
            let slug = synth_model.map_or("synthesis", short_slug);
            let tok = usage.billed_input.saturating_add(usage.billed_output);
            out.summary = Some(format!("plan={slug}(low, {tok} tok)"));
        }
    }
    out
}

/// Hard token ceiling on bounded Blackboard packets sent to the cross-family `arbiter` lane.
pub const MAX_ARBITER_BLACKBOARD_TOKENS: usize = 8_192;
/// Conservative byte ceiling (`3 B/tok`) guaranteeing `<= 8,192` tokens for arbiter packets.
pub const MAX_ARBITER_BLACKBOARD_BYTES: usize = MAX_ARBITER_BLACKBOARD_TOKENS * 3;

/// Latest healthy backing model identifiers resolved per specialist lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLaneModels {
    pub runner: String,
    pub synthesis: Option<String>,
    pub arbiter: Option<String>,
    pub tie_breaker: Option<String>,
}

/// Glass-box attribution receipt emitted after a routed turn completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteReceipt {
    pub profile: SystemProfileId,
    pub primary_lane: &'static str,
    pub primary_model: String,
    pub sidecar_summary: Option<String>,
    pub arbiter_summary: Option<String>,
    pub kv_hit_pct: u8,
    pub cached_tokens: u64,
    pub arbiter_packet_tokens: Option<u64>,
    pub council_disagreement: bool,
}

/// Returns `true` when routing primary output to `synthesis_lane` incurs zero KV switch tax.
#[must_use]
pub const fn turn_is_clean_synthesis_seam(
    intent: TransducerIntent,
    sealed_zone2_bytes_len: usize,
    tools_needed: bool,
) -> bool {
    matches!(intent, TransducerIntent::Chat) && !tools_needed && sealed_zone2_bytes_len == 0
}

pub(crate) fn kv_hit_pct_from(outcome: &SessionOutcome) -> u8 {
    match outcome
        .tokens
        .cached_read
        .saturating_mul(100)
        .checked_div(outcome.tokens.billed_input)
    {
        Some(pct) => pct.min(100) as u8,
        None => 0,
    }
}

const ARBITER_ZONE1_PREFIX: &[u8] = b"You are HexCore's cross-family Arbiter verifier. \
Inspect ONLY the bounded EpistemicBlackboard packet, failed tool witnesses, and draft. \
Emit a concise [ARBITER_DIRECTIVE] pinpointing root-cause errors and exact verified fixes.";

/// Outcome of a bounded cross-family arbitration pass.
pub(crate) struct ArbiterPassOutcome {
    pub summary: Option<String>,
    pub packet_tokens: Option<u64>,
    pub council_disagreement: bool,
}

fn short_slug(raw: &str) -> &str {
    raw.rsplit('/').next().unwrap_or(raw)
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
    runner_model: &str,
    arbiter_model: Option<&str>,
    user_text: &str,
    outcome: &SessionOutcome,
    session: &mut PersistentSession,
) -> ArbiterPassOutcome {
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
    let stream = match arbiter.as_deliberative_mut().stream_turn_dyn(
        &prompt,
        ToolGrammarMode::None,
        SamplingPolicy::deterministic(),
    ) {
        Ok(s) => s,
        Err(_) => {
            return ArbiterPassOutcome {
                summary: None,
                packet_tokens: Some(pkt_tokens),
                council_disagreement: false,
            };
        }
    };
    let mut directive = String::new();
    for item in stream {
        match item {
            Ok(ModelStreamDelta::VisibleTextDelta(chunk)) => directive.push_str(&chunk),
            Ok(_) => {}
            Err(_) => {
                return ArbiterPassOutcome {
                    summary: None,
                    packet_tokens: Some(pkt_tokens),
                    council_disagreement: false,
                };
            }
        }
    }

    let arb_slug = arbiter_model.map_or("arbiter", short_slug);
    let runner_trace = TeacherTrace {
        teacher_id: String::from("runner"),
        model_revision: String::from(runner_model),
        reasoning_trace: String::new(),
        output_text: outcome.final_visible.clone(),
        tool_calls_raw: None,
        claimed_facts: Vec::new(),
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
        required_substrings: vec![String::from("[ARBITER_DIRECTIVE]")],
        forbidden_substrings: Vec::new(),
        expect_abstention: false,
        min_approval_score_bps: 7_000,
        min_quorum: 1,
        approval_threshold_bps: 5_000,
    };
    let draft_sha = sha256_digest(outcome.final_visible.as_bytes());
    let parser = JsonObjectToolCallParser;
    let council_disagreement = match grade_council_disagreement(
        pkt_sha,
        draft_sha,
        1,
        &rules,
        &[runner_trace, arbiter_trace],
        &parser,
    ) {
        Ok(report) => !report.contrasts.is_empty(),
        Err(_) => false,
    };
    if !directive.is_empty() {
        session.record_arbiter_counterexample("ARBITER_DIRECTIVE", &directive);
    }
    ArbiterPassOutcome {
        summary: Some(format!(
            "arbiter={arb_slug}(blackboard {:.1}k tok)",
            pkt_tokens as f64 / 1000.0
        )),
        packet_tokens: Some(pkt_tokens),
        council_disagreement,
    }
}
