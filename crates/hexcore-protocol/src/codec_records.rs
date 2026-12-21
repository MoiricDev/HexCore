use alloc::format;
use alloc::vec::Vec;

use crate::codec_event_dec::decode_event_obj;
use crate::decode_helpers::{
    opt_field, opt_str, opt_u64, parse_safe_u64, req_arr, req_bool, req_field, req_hex16, req_str,
    req_u64, req_u128_str,
};
use crate::error::CodecError;
use crate::events::EventPayload;
use crate::json::Json;
use crate::records::{
    InFlightTurn, SessionInfo, TurnLifecycleStatus, VisibleRecord, VisibleRecordKind,
};
use crate::types::ResponseResult;

pub(crate) fn decode_snapshot_result(doc: &Json) -> Result<ResponseResult, CodecError> {
    let snapshot_seq = req_u64(doc, "snapshot_seq")?;
    let stream_epoch = req_hex16(doc, "stream_epoch")?;
    let work_item_id = req_u128_str(doc, "work_item_id")?;
    let ts_raw = req_str(doc, "turn_status")?;
    let turn_status = TurnLifecycleStatus::parse(&ts_raw)
        .ok_or_else(|| CodecError::bad_request(format!("invalid turn_status `{ts_raw}`")))?;
    let active_head = match req_field(doc, "active_head")? {
        Json::Null => None,
        v => Some(parse_safe_u64(v, "active_head")?),
    };
    let raw_recs = req_arr(doc, "visible_records")?;
    let mut visible_records = Vec::with_capacity(raw_recs.len());
    for item in raw_recs {
        visible_records.push(decode_visible_record(item)?);
    }
    let in_flight = match opt_field(doc, "in_flight") {
        None => None,
        Some(v) => {
            if v.as_object().is_none() {
                return Err(CodecError::bad_request(
                    "field `in_flight` must be a JSON object",
                ));
            }
            Some(InFlightTurn {
                turn_id: req_u64(v, "turn_id")?,
                text: req_str(v, "text")?,
                reasoning: opt_str(v, "reasoning")?,
            })
        }
    };
    let parked = match opt_field(doc, "parked") {
        None => None,
        Some(v) => {
            if v.as_object().is_none() {
                return Err(CodecError::bad_request(
                    "field `parked` must be a JSON object",
                ));
            }
            let ev = decode_event_obj(v)?;
            if !matches!(ev.payload, EventPayload::TurnParked { .. }) {
                return Err(CodecError::bad_request(
                    "snapshot.parked must be a turn_parked event",
                ));
            }
            Some(ev)
        }
    };
    let expect_in_flight = matches!(
        turn_status,
        TurnLifecycleStatus::Active | TurnLifecycleStatus::Parked
    );
    if expect_in_flight != in_flight.is_some() {
        return Err(CodecError::bad_request(
            "snapshot.in_flight must be present iff turn_status is active or parked",
        ));
    }
    Ok(ResponseResult::Snapshot {
        snapshot_seq,
        stream_epoch,
        work_item_id,
        turn_status,
        active_head,
        visible_records,
        in_flight,
        parked,
    })
}

pub(crate) fn decode_session_info(item: &Json) -> Result<SessionInfo, CodecError> {
    if item.as_object().is_none() {
        return Err(CodecError::bad_request("SessionInfo must be a JSON object"));
    }
    let ts_raw = req_str(item, "turn_status")?;
    let turn_status = TurnLifecycleStatus::parse(&ts_raw)
        .ok_or_else(|| CodecError::bad_request(format!("invalid turn_status `{ts_raw}`")))?;
    Ok(SessionInfo {
        work_item_id: req_u128_str(item, "work_item_id")?,
        name: req_str(item, "name")?,
        model_id: req_str(item, "model_id")?,
        active: req_bool(item, "active")?,
        turn_status,
        created_ms: req_u64(item, "created_ms")?,
        last_activity_ms: req_u64(item, "last_activity_ms")?,
        parked_seq: opt_u64(item, "parked_seq")?,
    })
}

fn decode_visible_record(item: &Json) -> Result<VisibleRecord, CodecError> {
    if item.as_object().is_none() {
        return Err(CodecError::bad_request(
            "VisibleRecord must be a JSON object",
        ));
    }
    let id = req_u64(item, "id")?;
    let seq = req_u64(item, "seq")?;
    let parent_id = opt_u64(item, "parent_id")?;
    let turn_id = opt_u64(item, "turn_id")?;
    let kind_raw = req_str(item, "kind")?;
    let payload = match kind_raw.as_str() {
        "user_message" => VisibleRecordKind::UserMessage {
            content: req_str(item, "content")?,
        },
        "steer_injected" => VisibleRecordKind::SteerInjected {
            request_id: req_u128_str(item, "request_id")?,
            content: req_str(item, "content")?,
        },
        "assistant_message" => VisibleRecordKind::AssistantMessage {
            visible_text: req_str(item, "visible_text")?,
            reasoning_content: opt_str(item, "reasoning_content")?,
            interrupted: req_bool(item, "interrupted")?,
        },
        "tool_call_proposed" => VisibleRecordKind::ToolCallProposed {
            tool_call_id: req_u64(item, "tool_call_id")?,
            tool_name: req_str(item, "tool_name")?,
            concrete_args_json: req_str(item, "concrete_args_json")?,
        },
        "tool_call_settled" => VisibleRecordKind::ToolCallSettled {
            tool_call_id: req_u64(item, "tool_call_id")?,
            inline_preview: req_str(item, "inline_preview")?,
            handle_ref: opt_str(item, "handle_ref")?,
            is_error: req_bool(item, "is_error")?,
        },
        "compaction_summary" => VisibleRecordKind::CompactionSummary {
            summary_text: req_str(item, "summary_text")?,
            covered_through_event: req_u64(item, "covered_through_event")?,
        },
        other => {
            return Err(CodecError::bad_request(format!(
                "unknown VisibleRecord kind `{other}`"
            )));
        }
    };
    Ok(VisibleRecord {
        id,
        seq,
        parent_id,
        turn_id,
        payload,
    })
}
