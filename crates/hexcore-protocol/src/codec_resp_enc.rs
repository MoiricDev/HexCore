use alloc::string::String;

use crate::PROTOCOL_MAJOR;
use crate::codec_event_enc::push_sequenced_event;
use crate::encode_fmt::{
    push_bool, push_session_info, push_str_array, push_u64, push_u128_str, push_visible_record,
};
use crate::error::{WireError, WireErrorKind};
use crate::json::push_json_str;
use crate::types::{ResponseBody, ResponseEnvelope, ResponseResult};

pub(crate) fn encode_response_into(out: &mut String, resp: &ResponseEnvelope) {
    out.push_str("{\"v\":");
    push_u64(out, u64::from(PROTOCOL_MAJOR));
    out.push_str(",\"id\":");
    match resp.id {
        Some(id) => push_u64(out, id),
        None => out.push_str("null"),
    }
    match &resp.body {
        ResponseBody::Ok(res) => {
            out.push_str(",\"ok\":true");
            encode_result_fields(out, res);
        }
        ResponseBody::Err(err) => {
            out.push_str(",\"ok\":false,\"error\":");
            encode_wire_error(out, err);
        }
    }
    out.push('}');
}

fn encode_result_fields(out: &mut String, res: &ResponseResult) {
    match res {
        ResponseResult::Hello {
            client_id,
            server_major,
            server_minor,
            stream_epoch,
            server_caps,
            active_work_item_id,
            head_seq,
        } => {
            out.push_str(",\"client_id\":");
            push_json_str(out, client_id);
            out.push_str(",\"server_major\":");
            push_u64(out, u64::from(*server_major));
            out.push_str(",\"server_minor\":");
            push_u64(out, u64::from(*server_minor));
            out.push_str(",\"stream_epoch\":");
            push_json_str(out, stream_epoch);
            out.push_str(",\"server_caps\":");
            push_str_array(out, server_caps);
            out.push_str(",\"active_work_item_id\":");
            push_u128_str(out, *active_work_item_id);
            out.push_str(",\"head_seq\":{");
            for (i, (wid, seq)) in head_seq.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_u128_str(out, *wid);
                out.push(':');
                push_u64(out, *seq);
            }
            out.push('}');
        }
        ResponseResult::ListSessions { sessions } => {
            out.push_str(",\"sessions\":[");
            for (i, s) in sessions.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_session_info(out, s);
            }
            out.push(']');
        }
        ResponseResult::SessionInfo { session } => {
            out.push_str(",\"session\":");
            push_session_info(out, session);
        }
        ResponseResult::ListModels {
            models,
            active_model_id,
        } => {
            out.push_str(",\"models\":[");
            for (i, m) in models.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str("{\"model_id\":");
                push_json_str(out, &m.model_id);
                out.push_str(",\"display_name\":");
                push_json_str(out, &m.display_name);
                out.push_str(",\"context_window\":");
                push_u64(out, m.context_window);
                out.push('}');
            }
            out.push_str("],\"active_model_id\":");
            push_json_str(out, active_model_id);
        }
        ResponseResult::PollDeltasEvents { head_seq, events } => {
            out.push_str(",\"kind\":\"events\",\"head_seq\":");
            push_u64(out, *head_seq);
            out.push_str(",\"events\":[");
            for (i, ev) in events.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_sequenced_event(out, ev);
            }
            out.push(']');
        }
        ResponseResult::PollDeltasSnapshotRequired {
            earliest_retained_seq,
            head_seq,
        } => {
            out.push_str(",\"kind\":\"snapshot_required\",\"earliest_retained_seq\":");
            push_u64(out, *earliest_retained_seq);
            out.push_str(",\"head_seq\":");
            push_u64(out, *head_seq);
        }
        ResponseResult::Snapshot {
            snapshot_seq,
            stream_epoch,
            work_item_id,
            turn_status,
            active_head,
            visible_records,
            in_flight,
            parked,
        } => {
            out.push_str(",\"snapshot_seq\":");
            push_u64(out, *snapshot_seq);
            out.push_str(",\"stream_epoch\":");
            push_json_str(out, stream_epoch);
            out.push_str(",\"work_item_id\":");
            push_u128_str(out, *work_item_id);
            out.push_str(",\"turn_status\":");
            push_json_str(out, turn_status.as_str());
            out.push_str(",\"active_head\":");
            match active_head {
                Some(h) => push_u64(out, *h),
                None => out.push_str("null"),
            }
            out.push_str(",\"visible_records\":[");
            for (i, rec) in visible_records.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_visible_record(out, rec);
            }
            out.push(']');
            if let Some(inf) = in_flight {
                out.push_str(",\"in_flight\":{\"turn_id\":");
                push_u64(out, inf.turn_id);
                out.push_str(",\"text\":");
                push_json_str(out, &inf.text);
                if let Some(r) = &inf.reasoning {
                    out.push_str(",\"reasoning\":");
                    push_json_str(out, r);
                }
                out.push('}');
            }
            if let Some(pk) = parked {
                out.push_str(",\"parked\":");
                push_sequenced_event(out, pk);
            }
        }
        ResponseResult::Submit {
            request_id,
            accepted_seq,
            lane,
        } => {
            out.push_str(",\"request_id\":");
            push_u128_str(out, *request_id);
            out.push_str(",\"accepted_seq\":");
            push_u64(out, *accepted_seq);
            out.push_str(",\"lane\":");
            push_json_str(out, lane.as_str());
        }
        ResponseResult::MintPair { code, expires_ms } => {
            out.push_str(",\"code\":");
            push_json_str(out, code);
            out.push_str(",\"expires_ms\":");
            push_u64(out, *expires_ms);
        }
        ResponseResult::ListDevices { devices } => {
            out.push_str(",\"devices\":[");
            for (i, d) in devices.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str("{\"subject\":");
                push_json_str(out, &d.subject);
                out.push_str(",\"label\":");
                push_json_str(out, &d.label);
                out.push('}');
            }
            out.push(']');
        }
        ResponseResult::RevokeDevice { revoked } => {
            out.push_str(",\"revoked\":");
            push_bool(out, *revoked);
        }
    }
}

fn encode_wire_error(out: &mut String, err: &WireError) {
    out.push_str("{\"code\":");
    push_json_str(out, err.code().as_str());
    if let Some(detail) = &err.detail {
        out.push_str(",\"detail\":");
        push_json_str(out, detail);
    }
    match &err.kind {
        WireErrorKind::UnsupportedVersion { server_major } => {
            out.push_str(",\"server_major\":");
            push_u64(out, u64::from(*server_major));
        }
        WireErrorKind::InactiveWorkItem {
            active_work_item_id,
        } => {
            out.push_str(",\"active_work_item_id\":");
            push_u128_str(out, *active_work_item_id);
        }
        WireErrorKind::InvalidCursor { head_seq } => {
            out.push_str(",\"head_seq\":");
            push_u64(out, *head_seq);
        }
        WireErrorKind::StreamEpochChanged { stream_epoch } => {
            out.push_str(",\"stream_epoch\":");
            push_json_str(out, stream_epoch);
        }
        WireErrorKind::QueueFull { lane, capacity } => {
            out.push_str(",\"lane\":");
            push_json_str(out, lane.as_str());
            out.push_str(",\"capacity\":");
            push_u64(out, u64::from(*capacity));
        }
        WireErrorKind::StalePark {
            current_park_seq: Some(seq),
        } => {
            out.push_str(",\"current_park_seq\":");
            push_u64(out, *seq);
        }
        _ => {}
    }
    out.push('}');
}
