use alloc::format;
use alloc::vec::Vec;

use crate::codec_event_dec::decode_event_obj;
use crate::codec_records::{decode_session_info, decode_snapshot_result};
use crate::decode_helpers::{
    decode_head_seq_map, opt_str, opt_u64, parse_safe_u64, req_arr, req_bool, req_field, req_hex16,
    req_obj, req_str, req_str_array, req_u16, req_u32, req_u64, req_u128_str,
};
use crate::error::{CodecError, ErrorCode, WireError, WireErrorKind};
use crate::json::Json;
use crate::records::{DeviceInfo, ModelInfo};
use crate::types::{Lane, ResponseBody, ResponseEnvelope, ResponseResult};

pub(crate) fn decode_response_obj(doc: &Json) -> Result<ResponseEnvelope, CodecError> {
    let id = match req_field(doc, "id")? {
        Json::Null => None,
        v => Some(parse_safe_u64(v, "id")?),
    };
    let ok = req_bool(doc, "ok").map_err(|e| e.with_id(id))?;
    let body = if ok {
        ResponseBody::Ok(decode_response_result(doc).map_err(|e| e.with_id(id))?)
    } else {
        let err_obj = req_obj(doc, "error").map_err(|e| e.with_id(id))?;
        ResponseBody::Err(decode_wire_error(err_obj).map_err(|e| e.with_id(id))?)
    };
    Ok(ResponseEnvelope { id, body })
}

fn decode_wire_error(err_obj: &Json) -> Result<WireError, CodecError> {
    let code_raw = req_str(err_obj, "code")?;
    let code = ErrorCode::parse(&code_raw)
        .ok_or_else(|| CodecError::bad_request(format!("unknown error code `{code_raw}`")))?;
    let detail = opt_str(err_obj, "detail")?;
    let kind = match code {
        ErrorCode::BadJson => WireErrorKind::BadJson,
        ErrorCode::BadRequest => WireErrorKind::BadRequest,
        ErrorCode::UnknownOp => WireErrorKind::UnknownOp,
        ErrorCode::UnsupportedVersion => WireErrorKind::UnsupportedVersion {
            server_major: req_u16(err_obj, "server_major")?,
        },
        ErrorCode::LineTooLong => WireErrorKind::LineTooLong,
        ErrorCode::UnknownWorkItem => WireErrorKind::UnknownWorkItem,
        ErrorCode::InactiveWorkItem => WireErrorKind::InactiveWorkItem {
            active_work_item_id: req_u128_str(err_obj, "active_work_item_id")?,
        },
        ErrorCode::InvalidCursor => WireErrorKind::InvalidCursor {
            head_seq: req_u64(err_obj, "head_seq")?,
        },
        ErrorCode::StreamEpochChanged => WireErrorKind::StreamEpochChanged {
            stream_epoch: req_hex16(err_obj, "stream_epoch")?,
        },
        ErrorCode::QueueFull => {
            let lane_raw = req_str(err_obj, "lane")?;
            let lane = Lane::parse(&lane_raw)
                .ok_or_else(|| CodecError::bad_request(format!("invalid lane `{lane_raw}`")))?;
            WireErrorKind::QueueFull {
                lane,
                capacity: req_u32(err_obj, "capacity")?,
            }
        }
        ErrorCode::TurnInProgress => WireErrorKind::TurnInProgress,
        ErrorCode::NoActiveTurn => WireErrorKind::NoActiveTurn,
        ErrorCode::EmptyPayload => WireErrorKind::EmptyPayload,
        ErrorCode::NotParked => WireErrorKind::NotParked,
        ErrorCode::StalePark => WireErrorKind::StalePark {
            current_park_seq: opt_u64(err_obj, "current_park_seq")?,
        },
        ErrorCode::ParkExpired => WireErrorKind::ParkExpired,
        ErrorCode::DigestMismatch => WireErrorKind::DigestMismatch,
        ErrorCode::Internal => WireErrorKind::Internal,
    };
    Ok(WireError { detail, kind })
}

fn decode_response_result(doc: &Json) -> Result<ResponseResult, CodecError> {
    if doc.field("client_id").is_some() {
        let server_caps = req_str_array(doc, "server_caps")?;
        if server_caps.iter().any(|c| c == "latent_memory_v1") {
            return Err(CodecError::bad_request(
                "capability `latent_memory_v1` is forbidden; use `latent_memory`",
            ));
        }
        return Ok(ResponseResult::Hello {
            client_id: req_str(doc, "client_id")?,
            server_major: req_u16(doc, "server_major")?,
            server_minor: req_u16(doc, "server_minor")?,
            stream_epoch: req_hex16(doc, "stream_epoch")?,
            server_caps,
            active_work_item_id: req_u128_str(doc, "active_work_item_id")?,
            head_seq: decode_head_seq_map(doc, "head_seq")?,
        });
    }
    if doc.field("sessions").is_some() {
        let arr = req_arr(doc, "sessions")?;
        let mut sessions = Vec::with_capacity(arr.len());
        for item in arr {
            sessions.push(decode_session_info(item)?);
        }
        return Ok(ResponseResult::ListSessions { sessions });
    }
    if doc.field("session").is_some() {
        return Ok(ResponseResult::SessionInfo {
            session: decode_session_info(req_obj(doc, "session")?)?,
        });
    }
    if doc.field("models").is_some() {
        let arr = req_arr(doc, "models")?;
        let mut models = Vec::with_capacity(arr.len());
        for item in arr {
            if item.as_object().is_none() {
                return Err(CodecError::bad_request(
                    "element of `models` must be a JSON object",
                ));
            }
            models.push(ModelInfo {
                model_id: req_str(item, "model_id")?,
                display_name: req_str(item, "display_name")?,
                context_window: req_u64(item, "context_window")?,
            });
        }
        return Ok(ResponseResult::ListModels {
            models,
            active_model_id: req_str(doc, "active_model_id")?,
        });
    }
    if doc.field("kind").is_some() {
        return decode_poll_deltas_result(doc);
    }
    if doc.field("snapshot_seq").is_some() {
        return decode_snapshot_result(doc);
    }
    if doc.field("accepted_seq").is_some() {
        let lane_raw = req_str(doc, "lane")?;
        let lane = Lane::parse(&lane_raw)
            .ok_or_else(|| CodecError::bad_request(format!("invalid lane `{lane_raw}`")))?;
        return Ok(ResponseResult::Submit {
            request_id: req_u128_str(doc, "request_id")?,
            accepted_seq: req_u64(doc, "accepted_seq")?,
            lane,
        });
    }
    if doc.field("code").is_some() {
        return Ok(ResponseResult::MintPair {
            code: req_str(doc, "code")?,
            expires_ms: req_u64(doc, "expires_ms")?,
        });
    }
    if doc.field("devices").is_some() {
        let arr = req_arr(doc, "devices")?;
        let mut devices = Vec::with_capacity(arr.len());
        for item in arr {
            if item.as_object().is_none() {
                return Err(CodecError::bad_request(
                    "element of `devices` must be a JSON object",
                ));
            }
            devices.push(DeviceInfo {
                subject: req_str(item, "subject")?,
                label: req_str(item, "label")?,
            });
        }
        return Ok(ResponseResult::ListDevices { devices });
    }
    if doc.field("revoked").is_some() {
        return Ok(ResponseResult::RevokeDevice {
            revoked: req_bool(doc, "revoked")?,
        });
    }
    Err(CodecError::bad_request(
        "unrecognized success response payload",
    ))
}

fn decode_poll_deltas_result(doc: &Json) -> Result<ResponseResult, CodecError> {
    let kind = req_str(doc, "kind")?;
    match kind.as_str() {
        "events" => {
            let head_seq = req_u64(doc, "head_seq")?;
            let arr = req_arr(doc, "events")?;
            let mut events = Vec::with_capacity(arr.len());
            for item in arr {
                if item.as_object().is_none() {
                    return Err(CodecError::bad_request(
                        "element of `events` must be a JSON object",
                    ));
                }
                events.push(decode_event_obj(item)?);
            }
            Ok(ResponseResult::PollDeltasEvents { head_seq, events })
        }
        "snapshot_required" => Ok(ResponseResult::PollDeltasSnapshotRequired {
            earliest_retained_seq: req_u64(doc, "earliest_retained_seq")?,
            head_seq: req_u64(doc, "head_seq")?,
        }),
        other => Err(CodecError::bad_request(format!(
            "unknown poll_deltas kind `{other}`"
        ))),
    }
}
