use alloc::format;
use alloc::vec::Vec;

use crate::MAX_ENGRAM_HIT_BPS;
use crate::codec_req::decode_control_command;
use crate::decode_helpers::{
    opt_field, opt_hex32, opt_i32, opt_nullable_u32, opt_str, opt_u8, opt_u64, parse_i32_val,
    req_arr, req_bool, req_hex32, req_obj, req_str, req_str_array, req_u8, req_u16, req_u32,
    req_u64, req_u128_str,
};
use crate::error::CodecError;
use crate::event_enums::{
    EvidenceAdmission, EvidenceExit, SoftInterruptSource, StopReason, TurnDoneStatus,
    TurnStopReason, WorkflowStepState, WorkflowStepStatus,
};
use crate::events::{
    ApprovalPayload, EventPayload, SequencedEvent, SessionCardCount, ToolOutputTruncated,
};
use crate::json::Json;

pub(crate) fn decode_event_obj(doc: &Json) -> Result<SequencedEvent, CodecError> {
    let seq = req_u64(doc, "seq")?;
    let work_item_id = req_u128_str(doc, "work_item_id")?;
    let ty = req_str(doc, "type")?;
    let payload = match ty.as_str() {
        "turn_started" => EventPayload::TurnStarted {
            turn_id: req_u64(doc, "turn_id")?,
        },
        "reasoning_delta" => EventPayload::ReasoningDelta {
            turn_id: req_u64(doc, "turn_id")?,
            delta: req_str(doc, "delta")?,
        },
        "text_delta" => EventPayload::TextDelta {
            turn_id: req_u64(doc, "turn_id")?,
            delta: req_str(doc, "delta")?,
        },
        "tool_progress" => EventPayload::ToolProgress {
            tool_call_id: req_u64(doc, "tool_call_id")?,
            preview: req_str(doc, "preview")?,
        },
        "tool_call_card" => decode_tool_call_card(doc)?,
        "workflow_progress" => decode_workflow_progress(doc)?,
        "evidence_published" => decode_evidence_published(doc)?,
        "runtime_telemetry" => EventPayload::RuntimeTelemetry {
            turn_id: req_u64(doc, "turn_id")?,
            total_tokens: req_u64(doc, "total_tokens")?,
            input_tokens: req_u64(doc, "input_tokens")?,
            cached_tokens: req_u64(doc, "cached_tokens")?,
            output_tokens: req_u64(doc, "output_tokens")?,
            tokens_per_sec: req_u64(doc, "tokens_per_sec")?,
            kv_z1_pct: req_u8(doc, "kv_z1_pct")?,
            kv_z2_pct: req_u8(doc, "kv_z2_pct")?,
            kv_z3_pct: req_u8(doc, "kv_z3_pct")?,
            kv_total_pct: req_u8(doc, "kv_total_pct")?,
            zone2_ctx_pct: req_u8(doc, "zone2_ctx_pct")?,
            turn_cost_uusd: opt_u64(doc, "turn_cost_uusd")?,
        },
        "turn_parked" => EventPayload::TurnParked {
            turn_id: req_u64(doc, "turn_id")?,
            reason_summary: req_str(doc, "reason_summary")?,
            expires_ms: opt_u64(doc, "expires_ms")?,
            approval: decode_approval_payload(req_obj(doc, "approval")?)?,
        },
        "control_applied" => decode_control_applied(doc)?,
        "backpressure_notice" => EventPayload::BackpressureNotice {
            dropped_or_lagged: req_u64(doc, "dropped_or_lagged")?,
        },
        "retract" => EventPayload::Retract {
            turn_id: req_u64(doc, "turn_id")?,
            to_seq: req_u64(doc, "to_seq")?,
        },
        "turn_stopped" => {
            let reason_raw = req_str(doc, "reason")?;
            let reason = StopReason::parse(&reason_raw).ok_or_else(|| {
                CodecError::bad_request(format!("invalid turn_stopped.reason `{reason_raw}`"))
            })?;
            EventPayload::TurnStopped {
                turn_id: req_u64(doc, "turn_id")?,
                reason,
            }
        }
        "turn_done" => decode_turn_done(doc)?,
        "soft_interrupt" => {
            let source_raw = req_str(doc, "source")?;
            let source = SoftInterruptSource::parse(&source_raw).ok_or_else(|| {
                CodecError::bad_request(format!("invalid soft_interrupt.source `{source_raw}`"))
            })?;
            EventPayload::SoftInterrupt {
                source,
                client_id: opt_str(doc, "client_id")?,
                note: req_str(doc, "note")?,
            }
        }
        "latent_memory" => decode_latent_memory(doc)?,
        "gated" => EventPayload::Gated,
        other => {
            return Err(CodecError::bad_request(format!(
                "unknown event type `{other}`"
            )));
        }
    };
    Ok(SequencedEvent {
        seq,
        work_item_id,
        payload,
    })
}

fn decode_tool_call_card(doc: &Json) -> Result<EventPayload, CodecError> {
    let truncated = match opt_field(doc, "truncated") {
        None => None,
        Some(v) => {
            if v.as_object().is_none() {
                return Err(CodecError::bad_request(
                    "field `truncated` must be a JSON object",
                ));
            }
            Some(ToolOutputTruncated {
                spilled_ref: req_str(v, "spilled_ref")?,
                omitted_bytes: req_u64(v, "omitted_bytes")?,
            })
        }
    };
    Ok(EventPayload::ToolCallCard {
        turn_id: req_u64(doc, "turn_id")?,
        running: req_bool(doc, "running")?,
        call_id: req_str(doc, "call_id")?,
        tool_name: req_str(doc, "tool_name")?,
        args_preview: req_str(doc, "args_preview")?,
        exit_code: opt_i32(doc, "exit_code")?,
        duration_ms: opt_u64(doc, "duration_ms")?,
        stdout_sha256: opt_hex32(doc, "stdout_sha256")?,
        diff_preview: opt_str(doc, "diff_preview")?,
        output_preview: req_str(doc, "output_preview")?,
        truncated,
    })
}

fn decode_workflow_progress(doc: &Json) -> Result<EventPayload, CodecError> {
    let raw_steps = req_arr(doc, "steps")?;
    let mut steps = Vec::with_capacity(raw_steps.len());
    for item in raw_steps {
        if item.as_object().is_none() {
            return Err(CodecError::bad_request(
                "element of `steps` must be a JSON object",
            ));
        }
        let state_raw = req_str(item, "state")?;
        let state = WorkflowStepState::parse(&state_raw).ok_or_else(|| {
            CodecError::bad_request(format!("invalid workflow step state `{state_raw}`"))
        })?;
        steps.push(WorkflowStepStatus {
            label: req_str(item, "label")?,
            state,
        });
    }
    Ok(EventPayload::WorkflowProgress {
        turn_id: req_u64(doc, "turn_id")?,
        workflow: req_str(doc, "workflow")?,
        label: req_str(doc, "label")?,
        completed_steps: req_u32(doc, "completed_steps")?,
        total_steps: req_u32(doc, "total_steps")?,
        steps,
    })
}

fn decode_evidence_published(doc: &Json) -> Result<EventPayload, CodecError> {
    let adm_raw = req_str(doc, "admission")?;
    let admission = EvidenceAdmission::parse(&adm_raw).ok_or_else(|| {
        CodecError::bad_request(format!("invalid evidence admission `{adm_raw}`"))
    })?;
    let exit = match opt_field(doc, "exit") {
        None => None,
        Some(ex) => {
            if ex.as_object().is_none() {
                return Err(CodecError::bad_request(
                    "field `exit` must be a JSON object",
                ));
            }
            match (opt_field(ex, "code"), opt_field(ex, "signal")) {
                (Some(c), None) => Some(EvidenceExit::Code(parse_i32_val(c, "code")?)),
                (None, Some(s)) => {
                    if admission == EvidenceAdmission::Checked {
                        return Err(CodecError::bad_request(
                            "evidence_published with admission=checked cannot have exit.signal",
                        ));
                    }
                    Some(EvidenceExit::Signal(parse_i32_val(s, "signal")?))
                }
                _ => {
                    return Err(CodecError::bad_request(
                        "evidence_published.exit must contain exactly one of `code` or `signal`",
                    ));
                }
            }
        }
    };
    Ok(EventPayload::EvidencePublished {
        turn_id: req_u64(doc, "turn_id")?,
        title: req_str(doc, "title")?,
        summary: req_str(doc, "summary")?,
        artifact_ref: opt_str(doc, "artifact_ref")?,
        admission,
        exit,
    })
}

fn decode_approval_payload(ap: &Json) -> Result<ApprovalPayload, CodecError> {
    Ok(ApprovalPayload {
        tool_name: req_str(ap, "tool_name")?,
        rule_id: req_str(ap, "rule_id")?,
        canonical_args_json: req_str(ap, "canonical_args_json")?,
        confirm_prompt: req_str(ap, "confirm_prompt")?,
        target_path: opt_str(ap, "target_path")?,
        unified_diff: opt_str(ap, "unified_diff")?,
        command_preview: opt_str(ap, "command_preview")?,
        digest: req_hex32(ap, "digest")?,
    })
}

fn decode_control_applied(doc: &Json) -> Result<EventPayload, CodecError> {
    let raw_cards = req_arr(doc, "session_cards")?;
    let mut session_cards = Vec::with_capacity(raw_cards.len());
    for item in raw_cards {
        if item.as_object().is_none() {
            return Err(CodecError::bad_request(
                "element of `session_cards` must be a JSON object",
            ));
        }
        session_cards.push(SessionCardCount {
            name: req_str(item, "name")?,
            cards: req_u64(item, "cards")?,
        });
    }
    Ok(EventPayload::ControlApplied {
        ok: req_bool(doc, "ok")?,
        command: decode_control_command(req_obj(doc, "command")?)?,
        active_session: req_str(doc, "active_session")?,
        sessions: req_str_array(doc, "sessions")?,
        session_cards,
        summary: req_str(doc, "summary")?,
        zone2_pct: opt_u8(doc, "zone2_pct")?,
        reasoning_effort: opt_str(doc, "reasoning_effort")?,
        active_work_item_id: req_u128_str(doc, "active_work_item_id")?,
    })
}

fn decode_turn_done(doc: &Json) -> Result<EventPayload, CodecError> {
    let turn_id = req_u64(doc, "turn_id")?;
    let success = req_bool(doc, "success")?;
    let sr_raw = req_str(doc, "stop_reason")?;
    let stop_reason = TurnStopReason::parse(&sr_raw).ok_or_else(|| {
        CodecError::bad_request(format!("invalid turn_done.stop_reason `{sr_raw}`"))
    })?;
    let pending_soft_interrupts = req_u32(doc, "pending_soft_interrupts")?;
    let st_raw = req_str(doc, "status")?;
    let status = TurnDoneStatus::parse(&st_raw)
        .ok_or_else(|| CodecError::bad_request(format!("invalid turn_done.status `{st_raw}`")))?;
    if success != (stop_reason == TurnStopReason::Completed) {
        return Err(CodecError::bad_request(
            "turn_done.success must be true iff stop_reason is completed",
        ));
    }
    if status != stop_reason.expected_status() {
        return Err(CodecError::bad_request(
            "turn_done.status does not match stop_reason",
        ));
    }
    Ok(EventPayload::TurnDone {
        turn_id,
        success,
        stop_reason,
        pending_soft_interrupts,
        status,
    })
}

fn decode_latent_memory(doc: &Json) -> Result<EventPayload, CodecError> {
    let engram_hit_bps = req_u16(doc, "engram_hit_bps")?;
    if engram_hit_bps > MAX_ENGRAM_HIT_BPS {
        return Err(CodecError::bad_request(format!(
            "latent_memory.engram_hit_bps must be <= {MAX_ENGRAM_HIT_BPS}, got {engram_hit_bps}"
        )));
    }
    Ok(EventPayload::LatentMemory {
        gdn_state_bytes: req_u64(doc, "gdn_state_bytes")?,
        hola_active_slots: req_u32(doc, "hola_active_slots")?,
        hlpt_shared_kv_bytes: req_u64(doc, "hlpt_shared_kv_bytes")?,
        loop_dedup_pruned_tokens: req_u64(doc, "loop_dedup_pruned_tokens")?,
        engram_hit_bps,
        conformal_wealth_q16: req_u64(doc, "conformal_wealth_q16")?,
        ville_alarm: req_bool(doc, "ville_alarm")?,
        loop_kl_shift_q16: opt_nullable_u32(doc, "loop_kl_shift_q16")?,
        council_jsd_q16: opt_nullable_u32(doc, "council_jsd_q16")?,
    })
}
