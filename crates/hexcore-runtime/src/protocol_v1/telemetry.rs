use std::time::Duration;

use hexcore_kernel::json::Json;
use hexcore_protocol::{EventPayload, EvidenceAdmission, EvidenceExit, ToolOutputTruncated};

use super::emit::emit_v1_event;
use super::state::V1ChannelState;
use crate::SessionOutcome;

pub fn emit_v1_telemetry_and_evidence(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    outcome: &SessionOutcome,
    usable_input_tokens: u64,
    elapsed: Duration,
    pricing_known: bool,
) {
    let kv_total_pct = outcome
        .tokens
        .cached_read
        .saturating_mul(100)
        .checked_div(outcome.tokens.billed_input)
        .map_or(0, |pct| pct.min(100) as u8);
    let zone2_ctx_pct = ((outcome.tokens.billed_input.saturating_mul(100))
        / usable_input_tokens.max(1))
    .min(100) as u8;
    let total_tok = outcome
        .tokens
        .billed_input
        .saturating_add(outcome.tokens.billed_output);
    let secs_ms = elapsed.as_millis().max(1) as u64;
    let tok_per_sec = (outcome.tokens.billed_output.saturating_mul(1_000)) / secs_ms;
    let turn_cost_uusd = pricing_known.then(|| outcome.cost_nusd.div_ceil(1_000));
    emit_v1_event(
        v1,
        wi,
        EventPayload::RuntimeTelemetry {
            turn_id,
            total_tokens: total_tok,
            input_tokens: outcome.tokens.billed_input,
            cached_tokens: outcome.tokens.cached_read,
            output_tokens: outcome.tokens.billed_output,
            tokens_per_sec: tok_per_sec,
            kv_z1_pct: kv_total_pct,
            kv_z2_pct: kv_total_pct,
            kv_z3_pct: 0,
            kv_total_pct,
            zone2_ctx_pct,
            turn_cost_uusd,
        },
    );

    if outcome.verified_citations > 0 || outcome.tool_calls > 0 {
        let mut call_seq: usize = 0;
        let mut saw_signal: Option<i32> = None;
        let mut last_exit: Option<i32> = None;
        for tr in &outcome.trajectory {
            for tc in &tr.tool_executions {
                let parsed = Json::parse(&tc.result_json).ok();
                let rec = parsed.as_ref().and_then(|j| j.field("execution_receipt"));
                let sig = rec
                    .and_then(|r| r.field("signal"))
                    .and_then(Json::as_u64_lenient)
                    .map(|v| v as i32);
                let exit_code = rec
                    .and_then(|r| r.field("exit_code"))
                    .and_then(Json::as_u64_lenient)
                    .map_or(if tc.ok { 0 } else { 1 }, |v| v as i32);
                if let Some(s) = sig {
                    saw_signal = Some(s);
                } else {
                    last_exit = Some(exit_code);
                }
                let sha = rec
                    .and_then(|r| r.field("stdout_sha256"))
                    .and_then(Json::as_str)
                    .map(str::to_owned);
                let diff_preview = parsed
                    .as_ref()
                    .and_then(|j| j.field("unified_diff"))
                    .and_then(Json::as_str)
                    .map(str::to_owned);
                let raw_out = if tc.tool_name == "emit_visual_graph" {
                    tc.result_json.as_str()
                } else {
                    parsed
                        .as_ref()
                        .and_then(|j| j.field("output").or_else(|| j.field("status")))
                        .and_then(Json::as_str)
                        .map_or(tc.result_json.as_str(), |s| s)
                };
                let output_preview: String = if tc.tool_name == "emit_visual_graph" {
                    raw_out.to_owned()
                } else {
                    raw_out.chars().take(160).collect()
                };
                let omitted = raw_out.len().saturating_sub(output_preview.len());
                let truncated = (omitted > 0).then(|| ToolOutputTruncated {
                    spilled_ref: format!("spill-{turn_id}-{call_seq}"),
                    omitted_bytes: omitted as u64,
                });
                emit_v1_event(
                    v1,
                    wi,
                    EventPayload::ToolCallCard {
                        turn_id,
                        running: false,
                        call_id: format!("tc-{turn_id}-{call_seq}"),
                        tool_name: tc.tool_name.clone(),
                        args_preview: tc.arguments_json.chars().take(160).collect(),
                        exit_code: Some(exit_code),
                        duration_ms: Some((tc.duration_ns / 1_000_000).max(1)),
                        stdout_sha256: sha.filter(|s| !s.is_empty()),
                        diff_preview,
                        output_preview,
                        truncated,
                    },
                );
                call_seq += 1;
            }
        }
        let (admission, exit) = if let Some(s) = saw_signal {
            (EvidenceAdmission::Assumed, Some(EvidenceExit::Signal(s)))
        } else if let Some(c) = last_exit {
            (EvidenceAdmission::Checked, Some(EvidenceExit::Code(c)))
        } else {
            (EvidenceAdmission::Checked, None)
        };
        let title = if outcome.verified_citations > 0 {
            format!("Grounded citations ({})", outcome.verified_citations)
        } else {
            format!("Tool trace ({} calls)", outcome.tool_calls)
        };
        let summary = outcome
            .trajectory
            .last()
            .and_then(|tr| tr.tool_executions.last())
            .map_or_else(
                || {
                    format!(
                        "{} verified workspace citations",
                        outcome.verified_citations
                    )
                },
                |t| format!("{} · {}B verified", t.tool_name, t.result_json.len()),
            );
        emit_v1_event(
            v1,
            wi,
            EventPayload::EvidencePublished {
                turn_id,
                title,
                summary,
                artifact_ref: None,
                admission,
                exit,
            },
        );
    }
}
