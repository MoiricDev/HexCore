#![forbid(unsafe_code)]

//! Protocol v1 UDS framing, bounded line reader, and server dispatch trait.

use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use hexcore_protocol::{
    CodecError, ErrorCode, LINE_TOO_LONG_WIRE, MAX_REQUEST_LINE_BYTES, MAX_RESPONSE_LINE_BYTES,
    PROTOCOL_MAJOR, RequestOp, ResponseBody, ResponseEnvelope, ResponseResult, WireError,
    WireErrorKind, decode_request, encode_response,
};

use crate::uds_fs::{LineRead, read_uds_line_bounded};

/// Trait decoupling `hexcore-surface-http` from `hexcore-runtime::SurfaceChannel` v1 dispatch.
pub trait ProtocolV1Port: Send + Sync {
    fn dispatch_v1(
        &self,
        client_id: Option<&str>,
        op: &RequestOp,
    ) -> Option<Result<ResponseResult, WireError>>;

    /// Notifies the backend when a greeted UDS client disconnects so client state can be pruned.
    fn disconnect_v1(&self, _client_id: &str) {}
}

struct ClientDisconnectGuard<'a> {
    client_id: Option<String>,
    v1_port: &'a dyn ProtocolV1Port,
}

impl Drop for ClientDisconnectGuard<'_> {
    fn drop(&mut self) {
        if let Some(ref cid) = self.client_id {
            self.v1_port.disconnect_v1(cid);
        }
    }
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

pub(crate) enum UdsOutcome {
    Reply(String),
    ReplyAndClose(String),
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
    client_id: &mut Option<String>,
    raw: &str,
    v1_port: &dyn ProtocolV1Port,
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
        (None, RequestOp::Hello { .. }) => match v1_port.dispatch_v1(None, &req.op) {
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
        (
            Some(_),
            RequestOp::MintPair | RequestOp::ListDevices | RequestOp::RevokeDevice { .. },
        ) => ResponseBody::Err(WireError {
            detail: Some(String::from("op retired to milieu-gateway in M5 (§7.4)")),
            kind: WireErrorKind::UnknownOp,
        }),
        (Some(cid), _) => match v1_port.dispatch_v1(Some(cid), &req.op) {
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

pub(crate) fn serve_uds_connection(
    stream: UnixStream,
    v1_port: &dyn ProtocolV1Port,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(300)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::with_capacity(4096);
    let mut conn = ClientDisconnectGuard {
        client_id: None,
        v1_port,
    };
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
                        let resp = encode_response(&ResponseEnvelope {
                            id: None,
                            body: ResponseBody::Err(WireError {
                                detail: Some(String::from("invalid UTF-8 request line")),
                                kind: WireErrorKind::BadJson,
                            }),
                        });
                        writer.write_all(resp.as_bytes())?;
                        writer.write_all(b"\n")?;
                        writer.flush()?;
                        continue;
                    }
                };
                match process_uds_line(&mut conn.client_id, raw, v1_port) {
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct StubV1Port;

    impl ProtocolV1Port for StubV1Port {
        fn dispatch_v1(
            &self,
            _client_id: Option<&str>,
            op: &RequestOp,
        ) -> Option<Result<ResponseResult, WireError>> {
            match op {
                RequestOp::Hello { .. } => Some(Ok(ResponseResult::Hello {
                    client_id: String::from("c-1"),
                    server_major: 1,
                    server_minor: 0,
                    stream_epoch: String::from("0123456789abcdef0123456789abcdef"),
                    server_caps: vec![String::from("soft_interrupt")],
                    active_work_item_id: 1,
                    head_seq: BTreeMap::from([(1, 0)]),
                })),
                _ => None,
            }
        }
    }

    #[test]
    fn rejects_unversioned_line_one_and_retires_device_admin_ops() {
        let port = StubV1Port;
        let mut cid = None;

        let UdsOutcome::Reply(line1) =
            process_uds_line(&mut cid, r#"{"op":"list_devices"}"#, &port)
        else {
            panic!("expected open reply on unversioned line 1");
        };
        assert!(line1.contains(r#""v":1"#), "{line1}");
        assert!(line1.contains(r#""id":null"#), "{line1}");
        assert!(line1.contains(r#""code":"bad_request""#), "{line1}");
        assert!(cid.is_none());

        let UdsOutcome::Reply(hello) = process_uds_line(
            &mut cid,
            r#"{"v":1,"id":1,"op":"hello","major":1,"minor":0,"client_kind":"test","caps":[]}"#,
            &port,
        ) else {
            panic!("expected hello reply");
        };
        assert!(hello.contains(r#""ok":true"#), "{hello}");
        assert_eq!(cid.as_deref(), Some("c-1"));

        for req in [
            r#"{"v":1,"id":2,"op":"mint_pair"}"#,
            r#"{"v":1,"id":3,"op":"list_devices"}"#,
            r#"{"v":1,"id":4,"op":"revoke_device","subject":"dev-1"}"#,
        ] {
            let UdsOutcome::Reply(resp) = process_uds_line(&mut cid, req, &port) else {
                panic!("expected reply for {req}");
            };
            assert!(resp.contains(r#""code":"unknown_op""#), "{resp}");
            assert!(resp.contains("milieu-gateway"), "{resp}");
        }

        let UdsOutcome::ReplyAndClose(ver_err) =
            process_uds_line(&mut cid, r#"{"v":2,"id":5,"op":"list_sessions"}"#, &port)
        else {
            panic!("expected close on v != 1");
        };
        assert!(
            ver_err.contains(r#""code":"unsupported_version""#),
            "{ver_err}"
        );
    }

    #[test]
    fn serve_uds_connection_notifies_disconnect_when_client_closes() {
        use std::sync::{Arc, Mutex};

        struct RecordingPort {
            disconnected: Arc<Mutex<Vec<String>>>,
        }

        impl ProtocolV1Port for RecordingPort {
            fn dispatch_v1(
                &self,
                _client_id: Option<&str>,
                op: &RequestOp,
            ) -> Option<Result<ResponseResult, WireError>> {
                match op {
                    RequestOp::Hello { .. } => Some(Ok(ResponseResult::Hello {
                        client_id: String::from("c-42"),
                        server_major: 1,
                        server_minor: 0,
                        stream_epoch: String::from("0123456789abcdef0123456789abcdef"),
                        server_caps: vec![String::from("soft_interrupt")],
                        active_work_item_id: 1,
                        head_seq: BTreeMap::from([(1, 0)]),
                    })),
                    _ => None,
                }
            }

            fn disconnect_v1(&self, client_id: &str) {
                self.disconnected
                    .lock()
                    .expect("lock")
                    .push(client_id.to_owned());
            }
        }

        let (mut client_end, server_end) = UnixStream::pair().expect("unix pair");
        let disconnected = Arc::new(Mutex::new(Vec::new()));
        let port = RecordingPort {
            disconnected: Arc::clone(&disconnected),
        };
        let srv = std::thread::spawn(move || serve_uds_connection(server_end, &port));
        client_end
            .write_all(
                b"{\"v\":1,\"id\":1,\"op\":\"hello\",\"major\":1,\"minor\":0,\"client_kind\":\"test\",\"caps\":[]}\n",
            )
            .expect("write hello");
        client_end.flush().expect("flush");
        let mut reader = BufReader::new(client_end);
        let mut line = String::new();
        std::io::BufRead::read_line(&mut reader, &mut line).expect("read reply");
        assert!(line.contains("\"client_id\":\"c-42\""), "{line}");
        drop(reader);
        srv.join().expect("join").expect("serve ok");
        assert_eq!(*disconnected.lock().expect("lock"), vec!["c-42"]);
    }
}
