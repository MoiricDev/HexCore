#![forbid(unsafe_code)]

//! Protocol v1 UDS framing, mode latching, bounded line reader, and server dispatch trait.

use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hexcore_kernel::json::Json as KernelJson;
use hexcore_protocol::json::Json as ProtoJson;
use hexcore_protocol::{
    CodecError, DeviceInfo, ErrorCode, LINE_TOO_LONG_WIRE, MAX_REQUEST_LINE_BYTES,
    MAX_RESPONSE_LINE_BYTES, PROTOCOL_MAJOR, RequestOp, ResponseBody, ResponseEnvelope,
    ResponseResult, WireError, WireErrorKind, decode_request, encode_response,
};

use crate::auth::PairingAuth;
use crate::uds_fs::{LineRead, read_uds_line_bounded};

/// Trait decoupling `hexcore-surface-http` from `hexcore-runtime::SurfaceChannel` v1 dispatch.
pub trait ProtocolV1Port: Send + Sync {
    fn dispatch_v1(
        &self,
        client_id: Option<&str>,
        op: &RequestOp,
    ) -> Option<Result<ResponseResult, WireError>>;
}

/// Closure adapter implementing [`ProtocolV1Port`] for composition roots (`O(1)`).
pub struct FnV1Port<F>(pub F);

impl<F> ProtocolV1Port for FnV1Port<F>
where
    F: Fn(Option<&str>, &RequestOp) -> Option<Result<ResponseResult, WireError>> + Send + Sync,
{
    fn dispatch_v1(
        &self,
        client_id: Option<&str>,
        op: &RequestOp,
    ) -> Option<Result<ResponseResult, WireError>> {
        (self.0)(client_id, op)
    }
}

pub(crate) enum ConnMode {
    Unlocked,
    V0,
    V1 { client_id: Option<String> },
}

pub(crate) enum UdsOutcome {
    Reply(String),
    ReplyAndClose(String),
}

fn epoch_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

fn codec_err_to_response(err: CodecError) -> (ResponseEnvelope, bool) {
    let close = err.code == ErrorCode::UnsupportedVersion;
    let kind = match err.code {
        ErrorCode::BadJson => WireErrorKind::BadJson,
        ErrorCode::BadRequest => WireErrorKind::BadRequest,
        ErrorCode::UnknownOp => WireErrorKind::UnknownOp,
        ErrorCode::UnsupportedVersion => WireErrorKind::UnsupportedVersion {
            server_major: match err.server_major {
                Some(m) => m,
                None => PROTOCOL_MAJOR,
            },
        },
        _ => WireErrorKind::Internal,
    };
    (
        ResponseEnvelope {
            id: err.id,
            body: ResponseBody::Err(WireError {
                detail: Some(err.detail),
                kind,
            }),
        },
        close,
    )
}

fn cap_v1_response(id: Option<u64>, resp: ResponseEnvelope) -> String {
    let encoded = encode_response(&resp);
    if encoded.len() <= MAX_RESPONSE_LINE_BYTES {
        return encoded;
    }
    encode_response(&ResponseEnvelope {
        id,
        body: ResponseBody::Err(WireError {
            detail: Some(String::from("response exceeds 8 MiB limit")),
            kind: WireErrorKind::Internal,
        }),
    })
}

pub(crate) fn process_uds_line(
    mode: &mut ConnMode,
    raw: &str,
    v1_port: Option<&dyn ProtocolV1Port>,
    auth: &PairingAuth,
    v0_dispatch: &mut dyn FnMut(&str) -> String,
) -> UdsOutcome {
    if matches!(mode, ConnMode::Unlocked) {
        let doc = match ProtoJson::parse_strict(raw) {
            Ok(d) => d,
            Err(detail) => {
                let resp = ResponseEnvelope {
                    id: None,
                    body: ResponseBody::Err(WireError {
                        detail: Some(detail),
                        kind: WireErrorKind::BadJson,
                    }),
                };
                return UdsOutcome::Reply(encode_response(&resp));
            }
        };
        if doc.as_object().is_none() {
            let resp = ResponseEnvelope {
                id: None,
                body: ResponseBody::Err(WireError {
                    detail: Some(String::from("request must be a JSON object")),
                    kind: WireErrorKind::BadRequest,
                }),
            };
            return UdsOutcome::Reply(encode_response(&resp));
        }
        if doc.field("v").is_some() {
            *mode = ConnMode::V1 { client_id: None };
        } else {
            *mode = ConnMode::V0;
            return UdsOutcome::Reply(v0_dispatch(raw));
        }
    }

    match mode {
        ConnMode::Unlocked => {
            UdsOutcome::Reply(String::from("{\"ok\":false,\"error\":\"internal\"}"))
        }
        ConnMode::V0 => {
            if let Ok(doc) = KernelJson::parse(raw)
                && doc.field("v").is_some()
            {
                return UdsOutcome::Reply(String::from("{\"ok\":false,\"error\":\"unknown_op\"}"));
            }
            UdsOutcome::Reply(v0_dispatch(raw))
        }
        ConnMode::V1 { client_id } => dispatch_v1_line(raw, client_id, v1_port, auth),
    }
}

pub(crate) fn serve_uds_connection(
    stream: UnixStream,
    v1_port: Option<&dyn ProtocolV1Port>,
    auth: &PairingAuth,
    v0_dispatch: &mut dyn FnMut(&str) -> String,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(300)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::with_capacity(4096);
    let mut mode = ConnMode::Unlocked;
    loop {
        match read_uds_line_bounded(&mut reader, &mut buf, MAX_REQUEST_LINE_BYTES)? {
            LineRead::Eof | LineRead::Timeout => break,
            LineRead::TooLong => {
                writer.write_all(LINE_TOO_LONG_WIRE.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
                break;
            }
            LineRead::Line => {
                let raw = match std::str::from_utf8(&buf) {
                    Ok(s) => s.trim(),
                    Err(_) => {
                        let resp = match mode {
                            ConnMode::V0 => {
                                String::from("{\"ok\":false,\"error\":\"invalid_json\"}")
                            }
                            ConnMode::Unlocked | ConnMode::V1 { .. } => {
                                encode_response(&ResponseEnvelope {
                                    id: None,
                                    body: ResponseBody::Err(WireError {
                                        detail: Some(String::from("invalid UTF-8 request line")),
                                        kind: WireErrorKind::BadJson,
                                    }),
                                })
                            }
                        };
                        writer.write_all(resp.as_bytes())?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                        continue;
                    }
                };
                match process_uds_line(&mut mode, raw, v1_port, auth, v0_dispatch) {
                    UdsOutcome::Reply(resp) => {
                        writer.write_all(resp.as_bytes())?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                    }
                    UdsOutcome::ReplyAndClose(resp) => {
                        writer.write_all(resp.as_bytes())?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

fn dispatch_v1_line(
    raw: &str,
    client_id: &mut Option<String>,
    v1_port: Option<&dyn ProtocolV1Port>,
    auth: &PairingAuth,
) -> UdsOutcome {
    let req = match decode_request(raw) {
        Ok(r) => r,
        Err(err) => {
            let req_id = err.id;
            let (resp, close) = codec_err_to_response(err);
            let encoded = cap_v1_response(req_id, resp);
            return if close {
                UdsOutcome::ReplyAndClose(encoded)
            } else {
                UdsOutcome::Reply(encoded)
            };
        }
    };
    let req_id = req.id;
    let body = match (&*client_id, &req.op) {
        (None, RequestOp::Hello { .. }) => match v1_port.and_then(|p| p.dispatch_v1(None, &req.op))
        {
            Some(Ok(res)) => {
                if let ResponseResult::Hello {
                    client_id: ref cid, ..
                } = res
                {
                    *client_id = Some(cid.clone());
                }
                ResponseBody::Ok(res)
            }
            Some(Err(e)) => ResponseBody::Err(e),
            None => ResponseBody::Err(WireError {
                detail: Some(String::from("v1 protocol backend unavailable")),
                kind: WireErrorKind::Internal,
            }),
        },
        (None, _) => ResponseBody::Err(WireError {
            detail: Some(String::from(
                "hello must be the first request on a v1 connection",
            )),
            kind: WireErrorKind::BadRequest,
        }),
        (Some(_), RequestOp::Hello { .. }) => ResponseBody::Err(WireError {
            detail: Some(String::from("duplicate hello on v1 connection")),
            kind: WireErrorKind::BadRequest,
        }),
        (Some(_), RequestOp::MintPair) => {
            let code = auth.mint_pair_code(Duration::from_secs(300));
            let expires_ms = epoch_ms_now().saturating_add(300_000);
            ResponseBody::Ok(ResponseResult::MintPair { code, expires_ms })
        }
        (Some(_), RequestOp::ListDevices) => {
            let devices = auth
                .list_devices()
                .into_iter()
                .map(|d| DeviceInfo {
                    subject: d.subject,
                    label: d.label,
                })
                .collect();
            ResponseBody::Ok(ResponseResult::ListDevices { devices })
        }
        (Some(_), RequestOp::RevokeDevice { subject }) => {
            let revoked = auth.revoke_device(subject);
            ResponseBody::Ok(ResponseResult::RevokeDevice { revoked })
        }
        (Some(cid), _) => match v1_port.and_then(|p| p.dispatch_v1(Some(cid), &req.op)) {
            Some(Ok(res)) => ResponseBody::Ok(res),
            Some(Err(e)) => ResponseBody::Err(e),
            None => ResponseBody::Err(WireError {
                detail: Some(String::from("v1 protocol backend unavailable")),
                kind: WireErrorKind::Internal,
            }),
        },
    };
    UdsOutcome::Reply(cap_v1_response(
        Some(req_id),
        ResponseEnvelope {
            id: Some(req_id),
            body,
        },
    ))
}
