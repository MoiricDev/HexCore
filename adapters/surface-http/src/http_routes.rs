#![forbid(unsafe_code)]

//! Authenticated HTTP/1.1 + SSE route handlers, Passkey registration, and step-up
//! WebAuthn `P-256` warrant enforcement for `hexcore-surface-http`.

use std::collections::BTreeMap;
use std::io::Write;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::surface::{
    ControlCommand, DeltaBatch, EventStreamPort, SubmissionKind, SubmissionPort, SurfaceEvent, wire,
};

use crate::auth::PairingAuth;
use crate::server::{
    HttpReq, ParsedHeaders, StaticWebAsset, encode_devices_json, json_err_detail, query_param,
    query_work_item, strip_host_port, write_http_response,
};
use crate::webauthn::{compute_nobars_warrant_challenge, decode_base64url};

pub(crate) fn dispatch_http_route<P>(
    writer: &mut TcpStream,
    req: &HttpReq<'_>,
    surface: &mut P,
    auth: &PairingAuth,
    assets: &BTreeMap<String, StaticWebAsset>,
    render_index: &(dyn Fn() -> String + Send + Sync),
    shutdown: &AtomicBool,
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
    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let html = render_index();
            write_http_response(
                writer,
                "200 OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            )
        }
        ("GET", "/api/v1/devices") => {
            let json = encode_devices_json(auth);
            write_http_response(writer, "200 OK", "application/json", json.as_bytes())
        }
        ("POST", "/api/v1/devices/revoke") => {
            let raw = String::from_utf8_lossy(body);
            let Ok(doc) = Json::parse(&raw) else {
                return write_http_response(
                    writer,
                    "400 Bad Request",
                    "application/json",
                    b"{\"ok\":false,\"error\":\"bad_json\"}",
                );
            };
            let subj = doc.field("subject").and_then(Json::as_str).unwrap_or("");
            let out = format!("{{\"ok\":true,\"revoked\":{}}}", auth.revoke_device(subj));
            write_http_response(writer, "200 OK", "application/json", out.as_bytes())
        }
        ("POST", "/api/v1/passkey/register") => handle_passkey_register(writer, hdrs, body, auth),
        ("POST", "/api/v1/submit") => handle_http_submit(writer, hdrs, body, surface, auth),
        ("GET", "/api/v1/snapshot") => match surface.snapshot(query_work_item(query_str)) {
            Ok(snap) => {
                let json = wire::encode_snapshot(&snap);
                write_http_response(writer, "200 OK", "application/json", json.as_bytes())
            }
            Err(e) => write_http_response(
                writer,
                "404 Not Found",
                "application/json",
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
                Ok(batch) => {
                    let json = wire::encode_delta_batch(&batch);
                    write_http_response(writer, "200 OK", "application/json", json.as_bytes())
                }
                Err(e) => write_http_response(
                    writer,
                    "400 Bad Request",
                    "application/json",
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

fn handle_passkey_register(
    writer: &mut TcpStream,
    hdrs: &ParsedHeaders,
    body: &[u8],
    auth: &PairingAuth,
) -> std::io::Result<()> {
    let Some(tok) = hdrs.auth_token.as_deref() else {
        return write_http_response(
            writer,
            "401 Unauthorized",
            "application/json",
            b"{\"ok\":false,\"error\":\"paired_token_required\"}",
        );
    };
    let raw = String::from_utf8_lossy(body);
    let Ok(doc) = Json::parse(&raw) else {
        return write_http_response(
            writer,
            "400 Bad Request",
            "application/json",
            b"{\"ok\":false,\"error\":\"invalid_json\"}",
        );
    };
    let cred_id = doc.field("cred_id").and_then(Json::as_str).unwrap_or("");
    let rp_id = doc.field("rp_id").and_then(Json::as_str).unwrap_or("");
    let pk_b64 = doc
        .field("pubkey_sec1_b64")
        .and_then(Json::as_str)
        .unwrap_or("");
    let host_name = hdrs.host.as_deref().map(strip_host_port).unwrap_or("");
    if rp_id.is_empty() || !host_name.eq_ignore_ascii_case(rp_id) {
        return write_http_response(
            writer,
            "403 Forbidden",
            "application/json",
            b"{\"ok\":false,\"error\":\"rp_id_host_mismatch\"}",
        );
    }
    let Ok(pk_bytes) = decode_base64url(pk_b64) else {
        return write_http_response(
            writer,
            "400 Bad Request",
            "application/json",
            b"{\"ok\":false,\"error\":\"invalid_pubkey_base64\"}",
        );
    };
    match auth.register_device_passkey(tok, cred_id, rp_id, &pk_bytes) {
        Ok(()) => write_http_response(writer, "200 OK", "application/json", b"{\"ok\":true}"),
        Err(e) => {
            let msg = json_err_detail("passkey_rejected", &format!("{e:?}"));
            write_http_response(
                writer,
                "400 Bad Request",
                "application/json",
                msg.as_bytes(),
            )
        }
    }
}

fn handle_http_submit<P>(
    writer: &mut TcpStream,
    hdrs: &ParsedHeaders,
    body: &[u8],
    surface: &mut P,
    auth: &PairingAuth,
) -> std::io::Result<()>
where
    P: SubmissionPort + EventStreamPort,
{
    let raw = String::from_utf8_lossy(body);
    let sub = match wire::decode_submission(&raw) {
        Ok(s) => s,
        Err(e) => {
            let out = json_err_detail("bad_request", &e);
            return write_http_response(
                writer,
                "400 Bad Request",
                "application/json",
                out.as_bytes(),
            );
        }
    };

    if let Some(tok) = hdrs.auth_token.as_deref()
        && auth.device_requires_warrant(tok)
        && let Some(challenge) = required_warrant_challenge(&sub.kind, tok)
    {
        let Ok(expected) = challenge else {
            return write_http_response(
                writer,
                "403 Forbidden",
                "application/json",
                b"{\"ok\":false,\"error\":\"approved_digest_required_for_passkey_warrant\"}",
            );
        };
        let Some(warrant_hdr) = hdrs.warrant.as_deref() else {
            return write_http_response(
                writer,
                "403 Forbidden",
                "application/json",
                b"{\"ok\":false,\"error\":\"warrant_signature_required\"}",
            );
        };
        if let Err(err) = auth.verify_device_warrant(tok, &expected, warrant_hdr) {
            let out = json_err_detail("warrant_verification_failed", &format!("{err:?}"));
            return write_http_response(
                writer,
                "403 Forbidden",
                "application/json",
                out.as_bytes(),
            );
        }
    }

    match surface.submit(sub) {
        Ok(receipt) => {
            let json = wire::encode_receipt(&receipt);
            write_http_response(writer, "200 OK", "application/json", json.as_bytes())
        }
        Err(err) => {
            let json = wire::encode_submission_error(&err);
            write_http_response(writer, "409 Conflict", "application/json", json.as_bytes())
        }
    }
}

fn required_warrant_challenge(
    kind: &SubmissionKind,
    session_token: &str,
) -> Option<Result<[u8; 32], ()>> {
    match kind {
        SubmissionKind::ResolvePark {
            approved: true,
            approved_digest,
            ..
        } => Some(approved_digest.ok_or(())),
        SubmissionKind::Control(ControlCommand::SetPosture { posture, .. })
            if posture.trim().eq_ignore_ascii_case("no-bars")
                || posture.trim().eq_ignore_ascii_case("no_bars") =>
        {
            Some(Ok(compute_nobars_warrant_challenge(session_token)))
        }
        _ => None,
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
                        let frame = wire::encode_sse_frame(ev);
                        writer.write_all(frame.as_bytes())?;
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
