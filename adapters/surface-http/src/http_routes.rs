#![forbid(unsafe_code)]

//! Authenticated HTTP/1.1 + SSE route dispatcher and submission handler for `hexcore-surface-http`.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use hexcore_kernel::json::push_json_escaped;
use hexcore_ports::surface::{
    DeltaBatch, EventStreamPort, SubmissionKind, SubmissionPort, SurfaceEvent, wire,
};
use hexcore_protocol::{RequestOp, ResponseResult, WireErrorKind};

use crate::auth::PairingAuth;
use crate::server::{
    HttpReq, ParsedHeaders, StaticWebAsset, query_param, query_work_item, write_http_response,
};
use crate::uds_v1::ProtocolV1Port;
use crate::v1_map::{port_sub_to_v1, v1_submit_res_to_port, v1_wire_err_to_sub_err};
use crate::warrant_routes::{
    encode_devices_json, handle_device_revoke, handle_passkey_register, handle_warrant_challenge,
    json_err_detail, required_warrant_scope, write_json,
};

pub(crate) struct HttpCtx<'a> {
    pub(crate) v1_port: Option<&'a dyn ProtocolV1Port>,
    pub(crate) auth: &'a PairingAuth,
    pub(crate) assets: &'a BTreeMap<String, StaticWebAsset>,
    pub(crate) render_index: &'a (dyn Fn() -> String + Send + Sync),
    pub(crate) shutdown: &'a AtomicBool,
}

pub(crate) fn dispatch_http_route<P>(
    writer: &mut TcpStream,
    req: &HttpReq<'_>,
    surface: &mut P,
    ctx: &HttpCtx<'_>,
) -> std::io::Result<()>
where
    P: SubmissionPort + EventStreamPort,
{
    let HttpReq {
        method,
        path,
        query_str,
        hdrs,
        body,
    } = *req;
    let HttpCtx {
        v1_port,
        auth,
        assets,
        render_index,
        shutdown,
    } = *ctx;
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => write_http_response(
            writer,
            "200 OK",
            "text/html; charset=utf-8",
            render_index().as_bytes(),
        ),
        ("GET", "/api/v1/devices") => {
            write_json(writer, "200 OK", encode_devices_json(auth).as_bytes())
        }
        ("POST", "/api/v1/devices/revoke") => handle_device_revoke(writer, hdrs, body, auth),
        ("POST", "/api/v1/passkey/register") => handle_passkey_register(writer, hdrs, body, auth),
        ("POST", "/api/v1/warrant/challenge") => handle_warrant_challenge(writer, hdrs, body, auth),
        ("POST", "/api/v1/submit") => {
            handle_http_submit(writer, hdrs, body, surface, v1_port, auth)
        }
        ("GET", "/api/v1/snapshot") => match surface.snapshot(query_work_item(query_str)) {
            Ok(snap) => write_json(writer, "200 OK", wire::encode_snapshot(&snap).as_bytes()),
            Err(e) => write_json(
                writer,
                "404 Not Found",
                format!("{{\"ok\":false,\"error\":\"{e:?}\"}}").as_bytes(),
            ),
        },
        ("GET", "/api/v1/deltas") => {
            let wid = query_work_item(query_str);
            let mut since = 0u64;
            if let Some(n) = query_param(query_str, "since_seq").and_then(|s| s.parse::<u64>().ok())
            {
                since = n;
            }
            match surface.poll_deltas(wid, since, 128) {
                Ok(batch) => write_json(
                    writer,
                    "200 OK",
                    wire::encode_delta_batch(&batch).as_bytes(),
                ),
                Err(e) => write_json(
                    writer,
                    "400 Bad Request",
                    format!("{{\"ok\":false,\"error\":\"{e:?}\"}}").as_bytes(),
                ),
            }
        }
        ("GET", "/api/v1/events") => stream_sse_events(writer, query_str, hdrs, surface, shutdown),
        ("GET", asset_path) => match assets.get(asset_path) {
            Some(asset) => write_http_response(writer, "200 OK", &asset.content_type, &asset.body),
            None => write_http_response(
                writer,
                "404 Not Found",
                "text/plain; charset=utf-8",
                b"not found",
            ),
        },
        _ => write_http_response(
            writer,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed",
        ),
    }
}

fn handle_http_submit<P>(
    writer: &mut TcpStream,
    hdrs: &ParsedHeaders,
    body: &[u8],
    surface: &mut P,
    v1_port: Option<&dyn ProtocolV1Port>,
    auth: &PairingAuth,
) -> std::io::Result<()>
where
    P: SubmissionPort + EventStreamPort,
{
    let raw = String::from_utf8_lossy(body);
    let sub = match wire::decode_submission(&raw) {
        Ok(s) => s,
        Err(e) => {
            return write_json(
                writer,
                "400 Bad Request",
                json_err_detail("bad_request", &e).as_bytes(),
            );
        }
    };

    if let Some(tok) = hdrs.auth_token.as_deref()
        && auth.device_requires_warrant(tok)
        && let Some(scope_res) = required_warrant_scope(&sub.kind)
    {
        let Ok(scope) = scope_res else {
            return write_json(
                writer,
                "403 Forbidden",
                b"{\"ok\":false,\"error\":\"approved_digest_required_for_passkey_warrant\"}",
            );
        };
        let Some(warrant_hdr) = hdrs.warrant.as_deref() else {
            return write_json(
                writer,
                "403 Forbidden",
                b"{\"ok\":false,\"error\":\"warrant_signature_required\"}",
            );
        };
        if let Err(err) = auth.consume_and_verify_warrant(tok, &scope, warrant_hdr) {
            let out = json_err_detail("warrant_verification_failed", &format!("{err:?}"));
            return write_json(writer, "403 Forbidden", out.as_bytes());
        }
    }

    if let Some(v1) = v1_port {
        let mut expected_seq = 0u64;
        if matches!(sub.kind, SubmissionKind::ResolvePark { .. })
            && let Some(Ok(ResponseResult::Snapshot {
                parked: Some(ev), ..
            })) = v1.dispatch_v1(
                None,
                &RequestOp::Snapshot {
                    work_item_id: sub.work_item_id.0,
                },
            )
        {
            expected_seq = ev.seq;
        }
        let v1_sub = match port_sub_to_v1(&sub, expected_seq, None, false) {
            Ok(s) => s,
            Err(e) => {
                return write_json(
                    writer,
                    "400 Bad Request",
                    json_err_detail("bad_request", &e).as_bytes(),
                );
            }
        };
        if let Some(res) = v1.dispatch_v1(None, &RequestOp::Submit { submission: v1_sub }) {
            return match res {
                Ok(ok_res) => match v1_submit_res_to_port(ok_res) {
                    Ok(receipt) => {
                        write_json(writer, "200 OK", wire::encode_receipt(&receipt).as_bytes())
                    }
                    Err(err) => write_json(
                        writer,
                        "409 Conflict",
                        wire::encode_submission_error(&err).as_bytes(),
                    ),
                },
                Err(wire_err) => {
                    let is_v0_mapped = matches!(
                        wire_err.kind,
                        WireErrorKind::QueueFull { .. }
                            | WireErrorKind::TurnInProgress
                            | WireErrorKind::NoActiveTurn
                            | WireErrorKind::EmptyPayload
                            | WireErrorKind::NotParked
                    );
                    if is_v0_mapped {
                        let sub_err = v1_wire_err_to_sub_err(wire_err);
                        write_json(
                            writer,
                            "409 Conflict",
                            wire::encode_submission_error(&sub_err).as_bytes(),
                        )
                    } else {
                        let code = wire_err.code().as_str();
                        let detail = wire_err.detail.as_deref().unwrap_or(code);
                        let status = if matches!(wire_err.kind, WireErrorKind::BadRequest) {
                            "400 Bad Request"
                        } else {
                            "409 Conflict"
                        };
                        write_json(writer, status, json_err_detail(code, detail).as_bytes())
                    }
                }
            };
        }
    }

    match surface.submit(sub) {
        Ok(receipt) => write_json(writer, "200 OK", wire::encode_receipt(&receipt).as_bytes()),
        Err(err) => write_json(
            writer,
            "409 Conflict",
            wire::encode_submission_error(&err).as_bytes(),
        ),
    }
}

fn stream_sse_events<P>(
    writer: &mut TcpStream,
    query_str: &str,
    hdrs: &ParsedHeaders,
    surface: &mut P,
    shutdown: &AtomicBool,
) -> std::io::Result<()>
where
    P: EventStreamPort,
{
    let wid = query_work_item(query_str);
    let mut cursor = 0u64;
    if let Some(n) = hdrs
        .last_event_id
        .or_else(|| query_param(query_str, "since_seq").and_then(|s| s.parse::<u64>().ok()))
    {
        cursor = n;
    }
    writer.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nConnection: close\r\n\r\n: connected\n\n",
    )?;
    writer.flush()?;

    let mut idle_ticks = 0u32;
    while !shutdown.load(Ordering::SeqCst) {
        match surface.poll_deltas(wid, cursor, 64) {
            Ok(DeltaBatch::Events { events, head_seq }) => {
                if events.is_empty() {
                    idle_ticks = idle_ticks.wrapping_add(1);
                    if idle_ticks.is_multiple_of(40) {
                        writer.write_all(b": keepalive\n\n")?;
                        writer.flush()?;
                    }
                    thread::sleep(Duration::from_millis(30));
                } else {
                    idle_ticks = 0;
                    cursor = head_seq;
                    for ev in &events {
                        writer.write_all(wire::encode_sse_frame(ev).as_bytes())?;
                        if let SurfaceEvent::TurnParked {
                            turn_id,
                            reason_summary,
                            ..
                        } = &ev.payload
                        {
                            let mut wake = format!(
                                "event: wakeup\ndata: {{\"turn_id\":{},\"reason\":",
                                turn_id.0
                            );
                            push_json_escaped(&mut wake, reason_summary);
                            wake.push_str("}\n\n");
                            writer.write_all(wake.as_bytes())?;
                        }
                    }
                    writer.flush()?;
                }
            }
            Ok(DeltaBatch::SnapshotRequired { head_seq, .. }) => {
                cursor = head_seq;
                writer.write_all(b"event: resync\ndata: {\"mode\":\"snapshot_required\"}\n\n")?;
                writer.flush()?;
            }
            Err(_) => break,
        }
    }
    Ok(())
}
