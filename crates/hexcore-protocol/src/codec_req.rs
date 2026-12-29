use alloc::format;
use alloc::string::String;

use crate::PROTOCOL_MAJOR;
use crate::decode_helpers::{
    opt_str, opt_u64, req_bool, req_hex16, req_hex32, req_obj, req_str, req_str_array, req_u8,
    req_u16, req_u32, req_u64, req_u128_str,
};
use crate::encode_fmt::{push_bool, push_control_command, push_str_array, push_u64, push_u128_str};
use crate::error::CodecError;
use crate::json::{Json, push_json_str};
use crate::types::{
    ApprovalScope, ControlCommand, EditPosture, RequestEnvelope, RequestOp, Submission,
    SubmissionKind, WorkflowKind,
};

pub(crate) fn encode_request_into(out: &mut String, req: &RequestEnvelope) {
    out.push_str("{\"v\":");
    push_u64(out, u64::from(PROTOCOL_MAJOR));
    out.push_str(",\"id\":");
    push_u64(out, req.id);
    out.push_str(",\"op\":");
    match &req.op {
        RequestOp::Hello {
            major,
            minor,
            client_kind,
            caps,
        } => {
            out.push_str("\"hello\",\"major\":");
            push_u64(out, u64::from(*major));
            out.push_str(",\"minor\":");
            push_u64(out, u64::from(*minor));
            out.push_str(",\"client_kind\":");
            push_json_str(out, client_kind);
            out.push_str(",\"caps\":");
            push_str_array(out, caps);
        }
        RequestOp::ListSessions => out.push_str("\"list_sessions\""),
        RequestOp::SessionInfo { work_item_id } => {
            out.push_str("\"session_info\",\"work_item_id\":");
            push_u128_str(out, *work_item_id);
        }
        RequestOp::ListModels => out.push_str("\"list_models\""),
        RequestOp::PollDeltas {
            work_item_id,
            since_seq,
            stream_epoch,
            max_batch,
            wait_ms,
        } => {
            out.push_str("\"poll_deltas\",\"work_item_id\":");
            push_u128_str(out, *work_item_id);
            out.push_str(",\"since_seq\":");
            push_u64(out, *since_seq);
            out.push_str(",\"stream_epoch\":");
            push_json_str(out, stream_epoch);
            out.push_str(",\"max_batch\":");
            push_u64(out, u64::from(*max_batch));
            if let Some(w) = wait_ms {
                out.push_str(",\"wait_ms\":");
                push_u64(out, *w);
            }
        }
        RequestOp::Snapshot { work_item_id } => {
            out.push_str("\"snapshot\",\"work_item_id\":");
            push_u128_str(out, *work_item_id);
        }
        RequestOp::Submit { submission } => {
            out.push_str("\"submit\",\"submission\":");
            push_submission(out, submission);
        }
        RequestOp::MintPair => out.push_str("\"mint_pair\""),
        RequestOp::ListDevices => out.push_str("\"list_devices\""),
        RequestOp::RevokeDevice { subject } => {
            out.push_str("\"revoke_device\",\"subject\":");
            push_json_str(out, subject);
        }
    }
    out.push('}');
}

fn push_submission(out: &mut String, sub: &Submission) {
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

pub(crate) fn decode_request_obj(doc: &Json) -> Result<RequestEnvelope, CodecError> {
    let id = req_u64(doc, "id")?;
    let op_name = req_str(doc, "op").map_err(|e| e.with_id(Some(id)))?;
    let op = match op_name.as_str() {
        "hello" => {
            let major = req_u16(doc, "major").map_err(|e| e.with_id(Some(id)))?;
            if major != PROTOCOL_MAJOR {
                return Err(CodecError::unsupported_version(
                    Some(id),
                    format!("unsupported hello major version {major}"),
                ));
            }
            let minor = req_u16(doc, "minor").map_err(|e| e.with_id(Some(id)))?;
            let client_kind = req_str(doc, "client_kind").map_err(|e| e.with_id(Some(id)))?;
            let caps = req_str_array(doc, "caps").map_err(|e| e.with_id(Some(id)))?;
            if caps.iter().any(|c| c == "latent_memory_v1") {
                return Err(CodecError::bad_request(
                    "capability `latent_memory_v1` is forbidden; use `latent_memory`",
                )
                .with_id(Some(id)));
            }
            RequestOp::Hello {
                major,
                minor,
                client_kind,
                caps,
            }
        }
        "list_sessions" => RequestOp::ListSessions,
        "session_info" => RequestOp::SessionInfo {
            work_item_id: req_u128_str(doc, "work_item_id").map_err(|e| e.with_id(Some(id)))?,
        },
        "list_models" => RequestOp::ListModels,
        "poll_deltas" => RequestOp::PollDeltas {
            work_item_id: req_u128_str(doc, "work_item_id").map_err(|e| e.with_id(Some(id)))?,
            since_seq: req_u64(doc, "since_seq").map_err(|e| e.with_id(Some(id)))?,
            stream_epoch: req_hex16(doc, "stream_epoch").map_err(|e| e.with_id(Some(id)))?,
            max_batch: req_u32(doc, "max_batch").map_err(|e| e.with_id(Some(id)))?,
            wait_ms: opt_u64(doc, "wait_ms").map_err(|e| e.with_id(Some(id)))?,
        },
        "snapshot" => RequestOp::Snapshot {
            work_item_id: req_u128_str(doc, "work_item_id").map_err(|e| e.with_id(Some(id)))?,
        },
        "submit" => {
            let sub_obj = req_obj(doc, "submission").map_err(|e| e.with_id(Some(id)))?;
            let submission = decode_submission(sub_obj).map_err(|e| e.with_id(Some(id)))?;
            RequestOp::Submit { submission }
        }
        "mint_pair" => RequestOp::MintPair,
        "list_devices" => RequestOp::ListDevices,
        "revoke_device" => RequestOp::RevokeDevice {
            subject: req_str(doc, "subject").map_err(|e| e.with_id(Some(id)))?,
        },
        other => {
            return Err(CodecError::unknown_op(
                Some(id),
                format!("unknown request op `{other}`"),
            ));
        }
    };
    Ok(RequestEnvelope { id, op })
}

fn decode_submission(sub: &Json) -> Result<Submission, CodecError> {
    let request_id = req_u128_str(sub, "request_id")?;
    let work_item_id = req_u128_str(sub, "work_item_id")?;
    let kind_obj = req_obj(sub, "kind")?;
    let kind_type = req_str(kind_obj, "type")?;
    let kind = match kind_type.as_str() {
        "new_turn" => {
            let text = req_str(kind_obj, "text")?;
            let workflow = match opt_str(kind_obj, "workflow")? {
                None => None,
                Some(w) => {
                    let parsed = WorkflowKind::parse(&w).ok_or_else(|| {
                        CodecError::bad_request(format!("unknown new_turn.workflow `{w}`"))
                    })?;
                    Some(parsed)
                }
            };
            SubmissionKind::NewTurn { text, workflow }
        }
        "steer" => SubmissionKind::Steer {
            text: req_str(kind_obj, "text")?,
        },
        "followup" => SubmissionKind::Followup {
            text: req_str(kind_obj, "text")?,
        },
        "abort_turn" => SubmissionKind::AbortTurn {
            turn_id: req_u64(kind_obj, "turn_id")?,
        },
        "fork_session" => SubmissionKind::ForkSession {
            from_event: req_u64(kind_obj, "from_event")?,
        },
        "control" => SubmissionKind::Control {
            command: decode_control_command(req_obj(kind_obj, "command")?)?,
        },
        "resolve_park" => decode_resolve_park(kind_obj)?,
        other => {
            return Err(CodecError::bad_request(format!(
                "unknown submission kind `{other}`"
            )));
        }
    };
    Ok(Submission {
        request_id,
        work_item_id,
        kind,
    })
}

fn decode_resolve_park(kind_obj: &Json) -> Result<SubmissionKind, CodecError> {
    let turn_id = req_u64(kind_obj, "turn_id")?;
    let expected_seq = req_u64(kind_obj, "expected_seq")?;
    let approved = req_bool(kind_obj, "approved")?;
    let (approved_digest, scope) = if approved {
        let digest = req_hex32(kind_obj, "approved_digest")?;
        let scope_raw = req_str(kind_obj, "scope")?;
        let sc = ApprovalScope::parse(&scope_raw).ok_or_else(|| {
            CodecError::bad_request(format!("invalid resolve_park.scope `{scope_raw}`"))
        })?;
        (Some(digest), Some(sc))
    } else {
        (None, None)
    };
    let note = opt_str(kind_obj, "note")?;
    Ok(SubmissionKind::ResolvePark {
        turn_id,
        expected_seq,
        approved,
        approved_digest,
        scope,
        note,
    })
}

pub(crate) fn decode_control_command(cmd: &Json) -> Result<ControlCommand, CodecError> {
    let op = req_str(cmd, "op")?;
    match op.as_str() {
        "session_new" => Ok(ControlCommand::SessionNew {
            name: req_str(cmd, "name")?,
        }),
        "session_switch" => Ok(ControlCommand::SessionSwitch {
            name: req_str(cmd, "name")?,
        }),
        "session_fork" => Ok(ControlCommand::SessionFork {
            name: req_str(cmd, "name")?,
            from_event: opt_u64(cmd, "from_event")?,
        }),
        "compact_zone2" => {
            let target_pct = req_u8(cmd, "target_pct")?;
            if !(1..=100).contains(&target_pct) {
                return Err(CodecError::bad_request(format!(
                    "compact_zone2.target_pct must be in 1..=100, got {target_pct}"
                )));
            }
            Ok(ControlCommand::CompactZone2 { target_pct })
        }
        "switch_model" => {
            let model_id = req_str(cmd, "model_id")?;
            if model_id.is_empty() {
                return Err(CodecError::bad_request(
                    "switch_model.model_id must be non-empty",
                ));
            }
            Ok(ControlCommand::SwitchModel { model_id })
        }
        "set_reasoning" => Ok(ControlCommand::SetReasoning {
            effort: req_str(cmd, "effort")?,
        }),
        "set_posture" => {
            let posture_raw = req_str(cmd, "posture")?;
            let posture = EditPosture::parse(&posture_raw).ok_or_else(|| {
                CodecError::bad_request(format!(
                    "non-canonical set_posture.posture `{posture_raw}`"
                ))
            })?;
            let confirmed_nobars = req_bool(cmd, "confirmed_nobars")?;
            Ok(ControlCommand::SetPosture {
                posture,
                confirmed_nobars,
            })
        }
        "set_phase" => Ok(ControlCommand::SetPhase {
            phase: req_str(cmd, "phase")?,
        }),
        "pin_fact" => Ok(ControlCommand::PinFact {
            pin_kind: req_str(cmd, "pin_kind")?,
            value: req_str(cmd, "value")?,
        }),
        "undo_turn" => Ok(ControlCommand::UndoTurn),
        "pin_latent_packet" => {
            let packet_id = req_str(cmd, "packet_id")?;
            if packet_id.trim().is_empty() {
                return Err(CodecError::bad_request(
                    "pin_latent_packet.packet_id must be non-empty",
                ));
            }
            Ok(ControlCommand::PinLatentPacket { packet_id })
        }
        "evict_latent_packet" => {
            let packet_id = req_str(cmd, "packet_id")?;
            if packet_id.trim().is_empty() {
                return Err(CodecError::bad_request(
                    "evict_latent_packet.packet_id must be non-empty",
                ));
            }
            Ok(ControlCommand::EvictLatentPacket { packet_id })
        }
        "force_cold_search" => Ok(ControlCommand::ForceColdSearch),
        other => Err(CodecError::bad_request(format!(
            "unknown ControlCommand op `{other}`"
        ))),
    }
}
