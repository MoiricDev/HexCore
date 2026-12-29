use alloc::string::String;

use crate::encode_fmt::{
    push_bool, push_control_command, push_i32, push_str_array, push_u64, push_u128_str,
};
use crate::event_enums::EvidenceExit;
use crate::events::{ApprovalPayload, EventPayload, SequencedEvent};
use crate::json::push_json_str;

pub(crate) fn push_sequenced_event(out: &mut String, ev: &SequencedEvent) {
    out.push_str("{\"seq\":");
    push_u64(out, ev.seq);
    out.push_str(",\"work_item_id\":");
    push_u128_str(out, ev.work_item_id);
    match &ev.payload {
        EventPayload::TurnStarted { turn_id } => {
            out.push_str(",\"type\":\"turn_started\",\"turn_id\":");
            push_u64(out, *turn_id);
        }
        EventPayload::ReasoningDelta { turn_id, delta } => {
            out.push_str(",\"type\":\"reasoning_delta\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"delta\":");
            push_json_str(out, delta);
        }
        EventPayload::TextDelta { turn_id, delta } => {
            out.push_str(",\"type\":\"text_delta\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"delta\":");
            push_json_str(out, delta);
        }
        EventPayload::ToolProgress {
            tool_call_id,
            preview,
        } => {
            out.push_str(",\"type\":\"tool_progress\",\"tool_call_id\":");
            push_u64(out, *tool_call_id);
            out.push_str(",\"preview\":");
            push_json_str(out, preview);
        }
        EventPayload::ToolCallCard {
            turn_id,
            running,
            call_id,
            tool_name,
            args_preview,
            exit_code,
            duration_ms,
            stdout_sha256,
            diff_preview,
            output_preview,
            truncated,
        } => {
            out.push_str(",\"type\":\"tool_call_card\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"running\":");
            push_bool(out, *running);
            out.push_str(",\"call_id\":");
            push_json_str(out, call_id);
            out.push_str(",\"tool_name\":");
            push_json_str(out, tool_name);
            out.push_str(",\"args_preview\":");
            push_json_str(out, args_preview);
            if let Some(code) = exit_code {
                out.push_str(",\"exit_code\":");
                push_i32(out, *code);
            }
            if let Some(ms) = duration_ms {
                out.push_str(",\"duration_ms\":");
                push_u64(out, *ms);
            }
            if let Some(sha) = stdout_sha256 {
                out.push_str(",\"stdout_sha256\":");
                push_json_str(out, sha);
            }
            if let Some(diff) = diff_preview {
                out.push_str(",\"diff_preview\":");
                push_json_str(out, diff);
            }
            out.push_str(",\"output_preview\":");
            push_json_str(out, output_preview);
            if let Some(tr) = truncated {
                out.push_str(",\"truncated\":{\"spilled_ref\":");
                push_json_str(out, &tr.spilled_ref);
                out.push_str(",\"omitted_bytes\":");
                push_u64(out, tr.omitted_bytes);
                out.push('}');
            }
        }
        EventPayload::WorkflowProgress {
            turn_id,
            workflow,
            label,
            completed_steps,
            total_steps,
            steps,
        } => {
            out.push_str(",\"type\":\"workflow_progress\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"workflow\":");
            push_json_str(out, workflow);
            out.push_str(",\"label\":");
            push_json_str(out, label);
            out.push_str(",\"completed_steps\":");
            push_u64(out, u64::from(*completed_steps));
            out.push_str(",\"total_steps\":");
            push_u64(out, u64::from(*total_steps));
            out.push_str(",\"steps\":[");
            for (i, s) in steps.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str("{\"label\":");
                push_json_str(out, &s.label);
                out.push_str(",\"state\":");
                push_json_str(out, s.state.as_str());
                out.push('}');
            }
            out.push(']');
        }
        EventPayload::EvidencePublished {
            turn_id,
            title,
            summary,
            artifact_ref,
            admission,
            exit,
        } => {
            out.push_str(",\"type\":\"evidence_published\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"title\":");
            push_json_str(out, title);
            out.push_str(",\"summary\":");
            push_json_str(out, summary);
            if let Some(aref) = artifact_ref {
                out.push_str(",\"artifact_ref\":");
                push_json_str(out, aref);
            }
            out.push_str(",\"admission\":");
            push_json_str(out, admission.as_str());
            if let Some(ex) = exit {
                match ex {
                    EvidenceExit::Code(c) => {
                        out.push_str(",\"exit\":{\"code\":");
                        push_i32(out, *c);
                        out.push('}');
                    }
                    EvidenceExit::Signal(s) => {
                        out.push_str(",\"exit\":{\"signal\":");
                        push_i32(out, *s);
                        out.push('}');
                    }
                }
            }
        }
        EventPayload::RuntimeTelemetry {
            turn_id,
            total_tokens,
            input_tokens,
            cached_tokens,
            output_tokens,
            tokens_per_sec,
            kv_z1_pct,
            kv_z2_pct,
            kv_z3_pct,
            kv_total_pct,
            zone2_ctx_pct,
            turn_cost_uusd,
        } => {
            out.push_str(",\"type\":\"runtime_telemetry\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"total_tokens\":");
            push_u64(out, *total_tokens);
            out.push_str(",\"input_tokens\":");
            push_u64(out, *input_tokens);
            out.push_str(",\"cached_tokens\":");
            push_u64(out, *cached_tokens);
            out.push_str(",\"output_tokens\":");
            push_u64(out, *output_tokens);
            out.push_str(",\"tokens_per_sec\":");
            push_u64(out, *tokens_per_sec);
            out.push_str(",\"kv_z1_pct\":");
            push_u64(out, u64::from(*kv_z1_pct));
            out.push_str(",\"kv_z2_pct\":");
            push_u64(out, u64::from(*kv_z2_pct));
            out.push_str(",\"kv_z3_pct\":");
            push_u64(out, u64::from(*kv_z3_pct));
            out.push_str(",\"kv_total_pct\":");
            push_u64(out, u64::from(*kv_total_pct));
            out.push_str(",\"zone2_ctx_pct\":");
            push_u64(out, u64::from(*zone2_ctx_pct));
            if let Some(cost) = turn_cost_uusd {
                out.push_str(",\"turn_cost_uusd\":");
                push_u64(out, *cost);
            }
        }
        EventPayload::TurnParked {
            turn_id,
            reason_summary,
            expires_ms,
            approval,
        } => {
            out.push_str(",\"type\":\"turn_parked\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"reason_summary\":");
            push_json_str(out, reason_summary);
            if let Some(exp) = expires_ms {
                out.push_str(",\"expires_ms\":");
                push_u64(out, *exp);
            }
            out.push_str(",\"approval\":");
            push_approval_payload(out, approval);
        }
        EventPayload::ControlApplied {
            ok,
            command,
            active_session,
            sessions,
            session_cards,
            summary,
            zone2_pct,
            reasoning_effort,
            active_work_item_id,
        } => {
            out.push_str(",\"type\":\"control_applied\",\"ok\":");
            push_bool(out, *ok);
            out.push_str(",\"command\":");
            push_control_command(out, command);
            out.push_str(",\"active_session\":");
            push_json_str(out, active_session);
            out.push_str(",\"sessions\":");
            push_str_array(out, sessions);
            out.push_str(",\"session_cards\":[");
            for (i, sc) in session_cards.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str("{\"name\":");
                push_json_str(out, &sc.name);
                out.push_str(",\"cards\":");
                push_u64(out, sc.cards);
                out.push('}');
            }
            out.push_str("],\"summary\":");
            push_json_str(out, summary);
            if let Some(z2) = zone2_pct {
                out.push_str(",\"zone2_pct\":");
                push_u64(out, u64::from(*z2));
            }
            if let Some(eff) = reasoning_effort {
                out.push_str(",\"reasoning_effort\":");
                push_json_str(out, eff);
            }
            out.push_str(",\"active_work_item_id\":");
            push_u128_str(out, *active_work_item_id);
        }
        EventPayload::BackpressureNotice { dropped_or_lagged } => {
            out.push_str(",\"type\":\"backpressure_notice\",\"dropped_or_lagged\":");
            push_u64(out, *dropped_or_lagged);
        }
        EventPayload::Retract { turn_id, to_seq } => {
            out.push_str(",\"type\":\"retract\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"to_seq\":");
            push_u64(out, *to_seq);
        }
        EventPayload::TurnStopped { turn_id, reason } => {
            out.push_str(",\"type\":\"turn_stopped\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"reason\":");
            push_json_str(out, reason.as_str());
        }
        EventPayload::TurnDone {
            turn_id,
            success,
            stop_reason,
            pending_soft_interrupts,
            status,
        } => {
            out.push_str(",\"type\":\"turn_done\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"success\":");
            push_bool(out, *success);
            out.push_str(",\"stop_reason\":");
            push_json_str(out, stop_reason.as_str());
            out.push_str(",\"pending_soft_interrupts\":");
            push_u64(out, u64::from(*pending_soft_interrupts));
            out.push_str(",\"status\":");
            push_json_str(out, status.as_str());
        }
        EventPayload::SoftInterrupt {
            source,
            client_id,
            note,
        } => {
            out.push_str(",\"type\":\"soft_interrupt\",\"source\":");
            push_json_str(out, source.as_str());
            if let Some(cid) = client_id {
                out.push_str(",\"client_id\":");
                push_json_str(out, cid);
            }
            out.push_str(",\"note\":");
            push_json_str(out, note);
        }
        EventPayload::LatentMemory {
            gdn_state_bytes,
            hola_active_slots,
            hlpt_shared_kv_bytes,
            loop_dedup_pruned_tokens,
            engram_hit_bps,
            conformal_wealth_q16,
            ville_alarm,
        } => {
            out.push_str(",\"type\":\"latent_memory\",\"gdn_state_bytes\":");
            push_u64(out, *gdn_state_bytes);
            out.push_str(",\"hola_active_slots\":");
            push_u64(out, u64::from(*hola_active_slots));
            out.push_str(",\"hlpt_shared_kv_bytes\":");
            push_u64(out, *hlpt_shared_kv_bytes);
            out.push_str(",\"loop_dedup_pruned_tokens\":");
            push_u64(out, *loop_dedup_pruned_tokens);
            out.push_str(",\"engram_hit_bps\":");
            push_u64(out, u64::from(*engram_hit_bps));
            out.push_str(",\"conformal_wealth_q16\":");
            push_u64(out, *conformal_wealth_q16);
            out.push_str(",\"ville_alarm\":");
            push_bool(out, *ville_alarm);
        }
        EventPayload::Gated => {
            out.push_str(",\"type\":\"gated\"");
        }
    }
    out.push('}');
}

fn push_approval_payload(out: &mut String, ap: &ApprovalPayload) {
    out.push_str("{\"tool_name\":");
    push_json_str(out, &ap.tool_name);
    out.push_str(",\"rule_id\":");
    push_json_str(out, &ap.rule_id);
    out.push_str(",\"canonical_args_json\":");
    push_json_str(out, &ap.canonical_args_json);
    out.push_str(",\"confirm_prompt\":");
    push_json_str(out, &ap.confirm_prompt);
    if let Some(tp) = &ap.target_path {
        out.push_str(",\"target_path\":");
        push_json_str(out, tp);
    }
    if let Some(diff) = &ap.unified_diff {
        out.push_str(",\"unified_diff\":");
        push_json_str(out, diff);
    }
    if let Some(cmd) = &ap.command_preview {
        out.push_str(",\"command_preview\":");
        push_json_str(out, cmd);
    }
    out.push_str(",\"digest\":");
    push_json_str(out, &ap.digest);
    out.push('}');
}
