#![forbid(unsafe_code)]

//! Device revocation, WebAuthn Passkey enrollment, and single-use warrant challenge routes.

use std::net::TcpStream;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::surface::{ControlCommand, SubmissionKind, wire};

use crate::auth::PairingAuth;
use crate::server::{ParsedHeaders, strip_host_port, write_http_response};
use crate::webauthn::{WarrantScope, WarrantVerifyError, decode_base64url, encode_base64url};

pub(crate) fn write_json(writer: &mut TcpStream, status: &str, body: &[u8]) -> std::io::Result<()> {
    write_http_response(writer, status, "application/json", body)
}

pub(crate) fn encode_devices_json(auth: &PairingAuth) -> String {
    let devices = auth.list_devices();
    let mut out = String::from("{\"ok\":true,\"devices\":[");
    for (idx, d) in devices.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"subject\":");
        push_json_escaped(&mut out, &d.subject);
        out.push_str(",\"label\":");
        push_json_escaped(&mut out, &d.label);
        out.push_str(",\"passkey_enrolled\":");
        out.push_str(if d.passkey_enrolled { "true" } else { "false" });
        if let Some(ref rp) = d.rp_id {
            out.push_str(",\"rp_id\":");
            push_json_escaped(&mut out, rp);
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

pub(crate) fn json_err_detail(code: &str, detail: &str) -> String {
    let mut out = String::from("{\"ok\":false,\"error\":");
    push_json_escaped(&mut out, code);
    out.push_str(",\"detail\":");
    push_json_escaped(&mut out, detail);
    out.push('}');
    out
}

pub(crate) fn handle_device_revoke(
    writer: &mut TcpStream,
    hdrs: &ParsedHeaders,
    body: &[u8],
    auth: &PairingAuth,
) -> std::io::Result<()> {
    let raw = String::from_utf8_lossy(body);
    let Ok(doc) = Json::parse(&raw) else {
        return write_json(
            writer,
            "400 Bad Request",
            b"{\"ok\":false,\"error\":\"bad_json\"}",
        );
    };
    let subj = doc
        .field("subject")
        .and_then(Json::as_str)
        .unwrap_or("")
        .trim();
    if let Some(tok) = hdrs.auth_token.as_deref() {
        let Some(caller) = auth.verify_session_subject(tok) else {
            return write_json(
                writer,
                "401 Unauthorized",
                b"{\"ok\":false,\"error\":\"unauthorized\"}",
            );
        };
        if caller != subj {
            return write_json(
                writer,
                "403 Forbidden",
                b"{\"ok\":false,\"error\":\"cannot_revoke_other_device_over_http\"}",
            );
        }
    }
    let out = format!("{{\"ok\":true,\"revoked\":{}}}", auth.revoke_device(subj));
    write_json(writer, "200 OK", out.as_bytes())
}

pub(crate) fn handle_passkey_register(
    writer: &mut TcpStream,
    hdrs: &ParsedHeaders,
    body: &[u8],
    auth: &PairingAuth,
) -> std::io::Result<()> {
    let Some(tok) = hdrs.auth_token.as_deref() else {
        return write_json(
            writer,
            "401 Unauthorized",
            b"{\"ok\":false,\"error\":\"paired_token_required\"}",
        );
    };
    let raw = String::from_utf8_lossy(body);
    let Ok(doc) = Json::parse(&raw) else {
        return write_json(
            writer,
            "400 Bad Request",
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
        return write_json(
            writer,
            "403 Forbidden",
            b"{\"ok\":false,\"error\":\"rp_id_host_mismatch\"}",
        );
    }
    let Ok(pk_bytes) = decode_base64url(pk_b64) else {
        return write_json(
            writer,
            "400 Bad Request",
            b"{\"ok\":false,\"error\":\"invalid_pubkey_base64\"}",
        );
    };
    match auth.register_device_passkey(tok, cred_id, rp_id, &pk_bytes) {
        Ok(()) => write_json(writer, "200 OK", b"{\"ok\":true}"),
        Err(WarrantVerifyError::AlreadyEnrolled) => write_json(
            writer,
            "409 Conflict",
            b"{\"ok\":false,\"error\":\"passkey_already_enrolled\"}",
        ),
        Err(e) => {
            let msg = json_err_detail("passkey_rejected", &format!("{e:?}"));
            write_json(writer, "400 Bad Request", msg.as_bytes())
        }
    }
}

pub(crate) fn handle_warrant_challenge(
    writer: &mut TcpStream,
    hdrs: &ParsedHeaders,
    body: &[u8],
    auth: &PairingAuth,
) -> std::io::Result<()> {
    let Some(tok) = hdrs.auth_token.as_deref() else {
        return write_json(
            writer,
            "401 Unauthorized",
            b"{\"ok\":false,\"error\":\"paired_token_required\"}",
        );
    };
    if !auth.device_requires_warrant(tok) {
        return write_json(
            writer,
            "404 Not Found",
            b"{\"ok\":false,\"error\":\"passkey_not_enrolled\"}",
        );
    }
    let raw = String::from_utf8_lossy(body);
    let Ok(doc) = Json::parse(&raw) else {
        return write_json(
            writer,
            "400 Bad Request",
            b"{\"ok\":false,\"error\":\"invalid_json\"}",
        );
    };
    let scope = match doc.field("scope").and_then(Json::as_str) {
        Some("no_bars") => WarrantScope::NoBars,
        Some("resolve_park") => {
            let Some(hex_str) = doc.field("digest").and_then(Json::as_str) else {
                return write_json(
                    writer,
                    "400 Bad Request",
                    b"{\"ok\":false,\"error\":\"digest_required\"}",
                );
            };
            let Ok(digest) = wire::decode_hex_32(hex_str) else {
                return write_json(
                    writer,
                    "400 Bad Request",
                    b"{\"ok\":false,\"error\":\"invalid_digest_hex\"}",
                );
            };
            WarrantScope::ResolvePark(digest)
        }
        _ => {
            return write_json(
                writer,
                "400 Bad Request",
                b"{\"ok\":false,\"error\":\"invalid_warrant_scope\"}",
            );
        }
    };
    match auth.mint_warrant_challenge(tok, scope) {
        Ok((chall, rp_id, cred_id)) => {
            let mut out = String::from("{\"ok\":true,\"challenge\":");
            push_json_escaped(&mut out, &encode_base64url(&chall));
            out.push_str(",\"rp_id\":");
            push_json_escaped(&mut out, &rp_id);
            out.push_str(",\"cred_id\":");
            push_json_escaped(&mut out, &cred_id);
            out.push('}');
            write_json(writer, "200 OK", out.as_bytes())
        }
        Err(e) => {
            let msg = json_err_detail("warrant_challenge_failed", &format!("{e:?}"));
            write_json(writer, "400 Bad Request", msg.as_bytes())
        }
    }
}

pub(crate) fn required_warrant_scope(kind: &SubmissionKind) -> Option<Result<WarrantScope, ()>> {
    match kind {
        SubmissionKind::ResolvePark {
            approved: true,
            approved_digest,
            ..
        } => Some(approved_digest.map(WarrantScope::ResolvePark).ok_or(())),
        SubmissionKind::Control(ControlCommand::SetPosture { posture, .. })
            if posture.trim().eq_ignore_ascii_case("no-bars")
                || posture.trim().eq_ignore_ascii_case("no_bars") =>
        {
            Some(Ok(WarrantScope::NoBars))
        }
        _ => None,
    }
}
