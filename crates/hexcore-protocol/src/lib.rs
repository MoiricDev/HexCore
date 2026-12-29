#![no_std]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` + `alloc` wire codec, JSON parser, and SHA-256 confirm-digest
//! oracle for HexCore Protocol v1 (`docs/specs/hexcore-protocol-v1.md`).

extern crate alloc;

mod codec_event_dec;
mod codec_event_enc;
mod codec_records;
mod codec_req;
mod codec_resp;
mod codec_resp_enc;
mod decode_helpers;
mod encode_fmt;
mod error;
mod event_enums;
mod events;
pub mod json;
mod json_parser;
mod records;
mod sha256;
mod types;

use alloc::string::String;

use codec_event_dec::decode_event_obj;
use codec_event_enc::push_sequenced_event;
use codec_req::{decode_request_obj, encode_request_into};
use codec_resp::decode_response_obj;
use codec_resp_enc::encode_response_into;
use json::Json;

pub use error::{CodecError, ErrorCode, WireError, WireErrorKind};
pub use event_enums::{
    EvidenceAdmission, EvidenceExit, SoftInterruptSource, StopReason, TurnDoneStatus,
    TurnStopReason, WorkflowStepState, WorkflowStepStatus,
};
pub use events::{
    ApprovalPayload, EventPayload, SequencedEvent, SessionCardCount, ToolOutputTruncated,
};
pub use json::push_json_escaped;
pub use records::{
    DeviceInfo, InFlightTurn, ModelInfo, SessionInfo, TurnLifecycleStatus, VisibleRecord,
    VisibleRecordKind,
};
pub use sha256::{
    confirm_prompt_digest, confirm_prompt_digest_hex, decode_hex_16, decode_hex_32,
    hex_encode_lower, sha256, sha256_hex,
};
pub use types::{
    ApprovalScope, ControlCommand, EditPosture, Lane, RequestEnvelope, RequestOp, ResponseBody,
    ResponseEnvelope, ResponseResult, Submission, SubmissionKind, WireFrame, WorkflowKind,
};

/// Current HexCore Protocol v1 major version.
pub const PROTOCOL_MAJOR: u16 = 1;
/// Current HexCore Protocol v1 minor version.
pub const PROTOCOL_MINOR: u16 = 0;
/// Maximum UDS request line length in bytes (1 MiB).
pub const MAX_REQUEST_LINE_BYTES: usize = 1_048_576;
/// Maximum UDS response line length in bytes (8 MiB).
pub const MAX_RESPONSE_LINE_BYTES: usize = 8 * 1_048_576;
/// Maximum integer representable exactly in IEEE-754 / JSON (`2^53 - 1`).
pub const MAX_JSON_SAFE_INT: u64 = (1u64 << 53) - 1;
/// Pre-parse transport abort line emitted when a request line exceeds [`MAX_REQUEST_LINE_BYTES`].
pub const LINE_TOO_LONG_WIRE: &str = "{\"ok\":false,\"error\":{\"code\":\"line_too_long\"}}";
/// Negotiable capability token for soft-interrupt event delivery.
pub const CAP_SOFT_INTERRUPT: &str = "soft_interrupt";
/// Negotiable evergreen capability token for integer-only latent memory events and controls.
pub const CAP_LATENT_MEMORY: &str = "latent_memory";
/// Maximum valid Engram cache hit rate in basis points (`10_000 = 100.00%`).
pub const MAX_ENGRAM_HIT_BPS: u16 = 10_000;

/// Decodes a complete v1 request or response JSON line.
pub fn decode_frame(line: &str) -> Result<WireFrame, CodecError> {
    let doc = Json::parse_strict(line).map_err(CodecError::bad_json)?;
    if doc.as_object().is_none() {
        return Err(CodecError::bad_request("wire frame must be a JSON object"));
    }
    let opt_id = match doc.field("id") {
        Some(Json::Uint(n)) if *n <= MAX_JSON_SAFE_INT => Some(*n),
        _ => None,
    };
    match doc.field("v") {
        None => {
            return Err(CodecError::bad_request("missing required field `v`").with_id(opt_id));
        }
        Some(Json::Uint(1)) => {}
        Some(Json::Uint(_) | Json::Int(_)) => {
            return Err(CodecError::unsupported_version(
                opt_id,
                "unsupported protocol major version",
            ));
        }
        Some(_) => {
            return Err(CodecError::bad_request("field `v` must be an integer").with_id(opt_id));
        }
    }
    match (doc.field("op").is_some(), doc.field("ok").is_some()) {
        (true, false) => decode_request_obj(&doc).map(WireFrame::Request),
        (false, true) => decode_response_obj(&doc).map(WireFrame::Response),
        _ => Err(
            CodecError::bad_request("wire frame must contain either `op` or `ok`").with_id(opt_id),
        ),
    }
}

/// Encodes a [`WireFrame`] into a compact canonical single-line JSON string.
#[must_use]
pub fn encode_frame(frame: &WireFrame) -> String {
    match frame {
        WireFrame::Request(req) => encode_request(req),
        WireFrame::Response(resp) => encode_response(resp),
    }
}

/// Decodes a v1 request JSON line into [`RequestEnvelope`].
pub fn decode_request(line: &str) -> Result<RequestEnvelope, CodecError> {
    match decode_frame(line)? {
        WireFrame::Request(req) => Ok(req),
        WireFrame::Response(resp) => Err(CodecError::bad_request(
            "expected request frame, got response frame",
        )
        .with_id(resp.id)),
    }
}

/// Encodes a [`RequestEnvelope`] into a compact canonical single-line JSON string.
#[must_use]
pub fn encode_request(req: &RequestEnvelope) -> String {
    let mut out = String::with_capacity(128);
    encode_request_into(&mut out, req);
    out
}

/// Decodes a v1 response JSON line into [`ResponseEnvelope`].
pub fn decode_response(line: &str) -> Result<ResponseEnvelope, CodecError> {
    match decode_frame(line)? {
        WireFrame::Response(resp) => Ok(resp),
        WireFrame::Request(req) => Err(CodecError::bad_request(
            "expected response frame, got request frame",
        )
        .with_id(Some(req.id))),
    }
}

/// Encodes a [`ResponseEnvelope`] into a compact canonical single-line JSON string.
#[must_use]
pub fn encode_response(resp: &ResponseEnvelope) -> String {
    let mut out = String::with_capacity(192);
    encode_response_into(&mut out, resp);
    out
}

/// Decodes a standalone v1 `SequencedEvent` JSON object.
pub fn decode_event(line: &str) -> Result<SequencedEvent, CodecError> {
    let doc = Json::parse_strict(line).map_err(CodecError::bad_json)?;
    if doc.as_object().is_none() {
        return Err(CodecError::bad_request("event must be a JSON object"));
    }
    decode_event_obj(&doc)
}

/// Encodes a [`SequencedEvent`] into a compact canonical single-line JSON string.
#[must_use]
pub fn encode_event(ev: &SequencedEvent) -> String {
    let mut out = String::with_capacity(256);
    push_sequenced_event(&mut out, ev);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn strict_json_and_codec_edge_cases_reject_cleanly() {
        assert_eq!(
            decode_request(r#"{"v":1,"id":-0,"op":"list_sessions"}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            decode_request(r#"{"v":1,"id":1,"id":2,"op":"list_sessions"}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadJson
        );
        assert_eq!(
            decode_request(r#"{"v":1,"id":01,"op":"list_sessions"}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadJson
        );
        assert_eq!(
            decode_request(r#"{"v":1,"id":1,"op":"revoke_device","subject":"\uD800"}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadJson
        );
        assert_eq!(
            decode_request(r#"{"v":1,"id":1,"op":"session_info","work_item_id":"+1"}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            decode_event(r#"{"seq":1,"work_item_id":"1","type":"turn_done","turn_id":1,"success":false,"stop_reason":"completed","pending_soft_interrupts":0,"status":"sealed"}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            decode_response(r#"{"v":1,"id":1,"ok":true,"snapshot_seq":1,"stream_epoch":"0123456789abcdef0123456789abcdef","work_item_id":"1","turn_status":"idle","active_head":null,"visible_records":[],"parked":{"seq":1,"work_item_id":"1","type":"gated"}}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );

        let err = decode_request(r#"{"v":1,"id":9,"op":"nope"}"#).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnknownOp);
        assert_eq!(err.id, Some(9));
        assert!(format!("{err}").starts_with("unknown_op:"));

        let wire_err = WireError {
            detail: None,
            kind: WireErrorKind::DigestMismatch,
        };
        assert_eq!(wire_err.code(), ErrorCode::DigestMismatch);

        assert_eq!(
            decode_response(r#"{"v":1,"id":1,"ok":true,"snapshot_seq":1,"stream_epoch":"0123456789abcdef0123456789abcdef","work_item_id":"1","turn_status":"parked","active_head":null,"visible_records":[]}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        assert_eq!(
            decode_response(r#"{"v":1,"id":1,"ok":true,"snapshot_seq":1,"stream_epoch":"0123456789abcdef0123456789abcdef","work_item_id":"1","turn_status":"sealed","active_head":null,"visible_records":[],"in_flight":{"turn_id":1,"text":""}}"#)
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
        assert!(decode_response(r#"{"v":1,"id":1,"ok":true,"snapshot_seq":1,"stream_epoch":"0123456789abcdef0123456789abcdef","work_item_id":"1","turn_status":"parked","active_head":null,"visible_records":[],"in_flight":{"turn_id":1,"text":""}}"#).is_ok());
        assert!(decode_response(r#"{"v":1,"id":1,"ok":true,"snapshot_seq":1,"stream_epoch":"0123456789abcdef0123456789abcdef","work_item_id":"1","turn_status":"idle","active_head":null,"visible_records":[]}"#).is_ok());
    }
}
