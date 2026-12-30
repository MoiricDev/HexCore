use alloc::string::String;

use crate::events::ApprovalPayload;
use crate::json::push_json_str;
use crate::records::{SessionInfo, VisibleRecord, VisibleRecordKind};
use crate::types::{ControlCommand, Submission, SubmissionKind};

pub(crate) fn push_u64(out: &mut String, n: u64) {
    push_u128_raw(out, u128::from(n));
}

pub(crate) fn push_i32(out: &mut String, n: i32) {
    if n < 0 {
        out.push('-');
        let mag = (-(i64::from(n))) as u64;
        push_u128_raw(out, u128::from(mag));
    } else {
        push_u128_raw(out, u128::from(n as u64));
    }
}

pub(crate) fn push_u128_raw(out: &mut String, mut n: u128) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 40];
    let mut len = 0usize;
    while n > 0 {
        buf[len] = b'0' + (n % 10) as u8;
        n /= 10;
        len += 1;
    }
    while len > 0 {
        len -= 1;
        out.push(buf[len] as char);
    }
}

pub(crate) fn push_u128_str(out: &mut String, n: u128) {
    out.push('"');
    push_u128_raw(out, n);
    out.push('"');
}

pub(crate) fn push_bool(out: &mut String, v: bool) {
    out.push_str(if v { "true" } else { "false" });
}

pub(crate) fn push_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, item);
    }
    out.push(']');
}

pub(crate) fn push_control_command(out: &mut String, cmd: &ControlCommand) {
    out.push('{');
    match cmd {
        ControlCommand::SessionNew { name } => {
            out.push_str("\"op\":\"session_new\",\"name\":");
            push_json_str(out, name);
        }
        ControlCommand::SessionSwitch { name } => {
            out.push_str("\"op\":\"session_switch\",\"name\":");
            push_json_str(out, name);
        }
        ControlCommand::SessionFork { name, from_event } => {
            out.push_str("\"op\":\"session_fork\",\"name\":");
            push_json_str(out, name);
            if let Some(ev) = from_event {
                out.push_str(",\"from_event\":");
                push_u64(out, *ev);
            }
        }
        ControlCommand::CompactZone2 { target_pct } => {
            out.push_str("\"op\":\"compact_zone2\",\"target_pct\":");
            push_u64(out, u64::from(*target_pct));
        }
        ControlCommand::SwitchModel { model_id } => {
            out.push_str("\"op\":\"switch_model\",\"model_id\":");
            push_json_str(out, model_id);
        }
        ControlCommand::SetReasoning { effort } => {
            out.push_str("\"op\":\"set_reasoning\",\"effort\":");
            push_json_str(out, effort);
        }
        ControlCommand::SetPosture {
            posture,
            confirmed_nobars,
        } => {
            out.push_str("\"op\":\"set_posture\",\"posture\":");
            push_json_str(out, posture.as_str());
            out.push_str(",\"confirmed_nobars\":");
            push_bool(out, *confirmed_nobars);
        }
        ControlCommand::SetPhase { phase } => {
            out.push_str("\"op\":\"set_phase\",\"phase\":");
            push_json_str(out, phase);
        }
        ControlCommand::PinFact { pin_kind, value } => {
            out.push_str("\"op\":\"pin_fact\",\"pin_kind\":");
            push_json_str(out, pin_kind);
            out.push_str(",\"value\":");
            push_json_str(out, value);
        }
        ControlCommand::UndoTurn => {
            out.push_str("\"op\":\"undo_turn\"");
        }
        ControlCommand::PinLatentPacket { packet_id } => {
            out.push_str("\"op\":\"pin_latent_packet\",\"packet_id\":");
            push_json_str(out, packet_id);
        }
        ControlCommand::EvictLatentPacket { packet_id } => {
            out.push_str("\"op\":\"evict_latent_packet\",\"packet_id\":");
            push_json_str(out, packet_id);
        }
        ControlCommand::ForceColdSearch => {
            out.push_str("\"op\":\"force_cold_search\"");
        }
    }
    out.push('}');
}

pub(crate) fn push_session_info(out: &mut String, s: &SessionInfo) {
    out.push_str("{\"work_item_id\":");
    push_u128_str(out, s.work_item_id);
    out.push_str(",\"name\":");
    push_json_str(out, &s.name);
    out.push_str(",\"model_id\":");
    push_json_str(out, &s.model_id);
    out.push_str(",\"active\":");
    push_bool(out, s.active);
    out.push_str(",\"turn_status\":");
    push_json_str(out, s.turn_status.as_str());
    out.push_str(",\"created_ms\":");
    push_u64(out, s.created_ms);
    out.push_str(",\"last_activity_ms\":");
    push_u64(out, s.last_activity_ms);
    if let Some(pseq) = s.parked_seq {
        out.push_str(",\"parked_seq\":");
        push_u64(out, pseq);
    }
    out.push('}');
}

pub(crate) fn push_visible_record(out: &mut String, rec: &VisibleRecord) {
    out.push_str("{\"id\":");
    push_u64(out, rec.id);
    out.push_str(",\"seq\":");
    push_u64(out, rec.seq);
    if let Some(p) = rec.parent_id {
        out.push_str(",\"parent_id\":");
        push_u64(out, p);
    }
    if let Some(t) = rec.turn_id {
        out.push_str(",\"turn_id\":");
        push_u64(out, t);
    }
    match &rec.payload {
        VisibleRecordKind::UserMessage { content } => {
            out.push_str(",\"kind\":\"user_message\",\"content\":");
            push_json_str(out, content);
        }
        VisibleRecordKind::SteerInjected {
            request_id,
            content,
        } => {
            out.push_str(",\"kind\":\"steer_injected\",\"request_id\":");
            push_u128_str(out, *request_id);
            out.push_str(",\"content\":");
            push_json_str(out, content);
        }
        VisibleRecordKind::AssistantMessage {
            visible_text,
            reasoning_content,
            interrupted,
        } => {
            out.push_str(",\"kind\":\"assistant_message\",\"visible_text\":");
            push_json_str(out, visible_text);
            if let Some(r) = reasoning_content {
                out.push_str(",\"reasoning_content\":");
                push_json_str(out, r);
            }
            out.push_str(",\"interrupted\":");
            push_bool(out, *interrupted);
        }
        VisibleRecordKind::ToolCallProposed {
            tool_call_id,
            tool_name,
            concrete_args_json,
        } => {
            out.push_str(",\"kind\":\"tool_call_proposed\",\"tool_call_id\":");
            push_u64(out, *tool_call_id);
            out.push_str(",\"tool_name\":");
            push_json_str(out, tool_name);
            out.push_str(",\"concrete_args_json\":");
            push_json_str(out, concrete_args_json);
        }
        VisibleRecordKind::ToolCallSettled {
            tool_call_id,
            inline_preview,
            handle_ref,
            is_error,
        } => {
            out.push_str(",\"kind\":\"tool_call_settled\",\"tool_call_id\":");
            push_u64(out, *tool_call_id);
            out.push_str(",\"inline_preview\":");
            push_json_str(out, inline_preview);
            if let Some(h) = handle_ref {
                out.push_str(",\"handle_ref\":");
                push_json_str(out, h);
            }
            out.push_str(",\"is_error\":");
            push_bool(out, *is_error);
        }
        VisibleRecordKind::CompactionSummary {
            summary_text,
            covered_through_event,
        } => {
            out.push_str(",\"kind\":\"compaction_summary\",\"summary_text\":");
            push_json_str(out, summary_text);
            out.push_str(",\"covered_through_event\":");
            push_u64(out, *covered_through_event);
        }
    }
    out.push('}');
}

pub(crate) fn push_approval_payload(out: &mut String, ap: &ApprovalPayload) {
    for (k, v) in [
        ("{\"tool_name\":", ap.tool_name.as_str()),
        (",\"rule_id\":", ap.rule_id.as_str()),
        (",\"canonical_args_json\":", ap.canonical_args_json.as_str()),
        (",\"confirm_prompt\":", ap.confirm_prompt.as_str()),
    ] {
        out.push_str(k);
        push_json_str(out, v);
    }
    for (k, opt) in [
        (",\"target_path\":", ap.target_path.as_deref()),
        (",\"unified_diff\":", ap.unified_diff.as_deref()),
        (",\"command_preview\":", ap.command_preview.as_deref()),
    ] {
        if let Some(s) = opt {
            out.push_str(k);
            push_json_str(out, s);
        }
    }
    out.push_str(",\"digest\":");
    push_json_str(out, &ap.digest);
    out.push('}');
}

pub(crate) fn push_submission(out: &mut String, sub: &Submission) {
    out.push_str("{\"request_id\":");
    push_u128_str(out, sub.request_id);
    out.push_str(",\"work_item_id\":");
    push_u128_str(out, sub.work_item_id);
    out.push_str(",\"kind\":{");
    match &sub.kind {
        SubmissionKind::NewTurn { text, workflow } => {
            out.push_str("\"type\":\"new_turn\",\"text\":");
            push_json_str(out, text);
            if let Some(wf) = workflow {
                out.push_str(",\"workflow\":");
                push_json_str(out, wf.as_str());
            }
        }
        SubmissionKind::Steer { text } => {
            out.push_str("\"type\":\"steer\",\"text\":");
            push_json_str(out, text);
        }
        SubmissionKind::Followup { text } => {
            out.push_str("\"type\":\"followup\",\"text\":");
            push_json_str(out, text);
        }
        SubmissionKind::AbortTurn { turn_id } => {
            out.push_str("\"type\":\"abort_turn\",\"turn_id\":");
            push_u64(out, *turn_id);
        }
        SubmissionKind::ForkSession { from_event } => {
            out.push_str("\"type\":\"fork_session\",\"from_event\":");
            push_u64(out, *from_event);
        }
        SubmissionKind::Control { command } => {
            out.push_str("\"type\":\"control\",\"command\":");
            push_control_command(out, command);
        }
        SubmissionKind::ResolvePark {
            turn_id,
            expected_seq,
            approved,
            approved_digest,
            scope,
            note,
        } => {
            out.push_str("\"type\":\"resolve_park\",\"turn_id\":");
            push_u64(out, *turn_id);
            out.push_str(",\"expected_seq\":");
            push_u64(out, *expected_seq);
            out.push_str(",\"approved\":");
            push_bool(out, *approved);
            if *approved {
                if let Some(d) = approved_digest {
                    out.push_str(",\"approved_digest\":");
                    push_json_str(out, d);
                }
                if let Some(sc) = scope {
                    out.push_str(",\"scope\":");
                    push_json_str(out, sc.as_str());
                }
            }
            if let Some(n) = note {
                out.push_str(",\"note\":");
                push_json_str(out, n);
            }
        }
    }
    out.push_str("}}");
}
