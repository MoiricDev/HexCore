#![forbid(unsafe_code)]

//! W3C WebAuthn Level 2 `AuthenticatorAssertionResponse` warrant codec and verifier
//! binding hardware Passkeys (e.g., Pixel Titan M2 `ES256`) to `ApprovalPayload` digests.

use std::time::Instant;

use hexcore_kernel::json::Json;
use hexcore_ports::verification::sha256_bytes;

use crate::auth::ct_eq_32;
use crate::p256::{U256, u256_from_be, verify_p256_sha256};
use crate::server::strip_host_port;

/// Hardware Passkey (`ES256` / `P-256`) enrolled for a paired mobile/remote device.
#[derive(Clone, Debug)]
pub struct EnrolledPasskey {
    pub credential_id: String,
    pub rp_id: String,
    pub pubkey_sec1: [u8; 65],
    pub sign_count: u32,
}

/// High-risk action bound to a single-use WebAuthn Passkey warrant challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarrantScope {
    ResolvePark([u8; 32]),
    NoBars,
}

#[derive(Clone, Debug)]
pub(crate) struct PendingWarrantChallenge {
    pub(crate) challenge: [u8; 32],
    pub(crate) subject: String,
    pub(crate) scope: WarrantScope,
    pub(crate) expires_at: Instant,
}

/// Errors emitted when validating a `P-256` signature or WebAuthn Passkey warrant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarrantVerifyError {
    InvalidPublicKey,
    MalformedSignature,
    SignatureMismatch,
    MalformedWebAuthnPayload,
    RpIdMismatch,
    OriginMismatch,
    CrossOriginRejected,
    UserPresenceMissing,
    UserVerificationMissing,
    ChallengeMismatch,
    ChallengeNotFound,
    SignCountRegression,
    AlreadyEnrolled,
}

/// Decoded WebAuthn assertion envelope transmitted in `X-HexCore-Warrant`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnAssertion {
    pub credential_id: String,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

impl WebAuthnAssertion {
    /// Parses a JSON warrant header (`{"cred_id":"...","auth_data":"...","client_data":"...","sig":"..."}`).
    pub fn parse_json(raw: &str) -> Result<Self, WarrantVerifyError> {
        let doc = Json::parse(raw).map_err(|_| WarrantVerifyError::MalformedWebAuthnPayload)?;
        let cred_id = doc
            .field("cred_id")
            .and_then(Json::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or(WarrantVerifyError::MalformedWebAuthnPayload)?;
        let auth_b64 = doc
            .field("auth_data")
            .and_then(Json::as_str)
            .ok_or(WarrantVerifyError::MalformedWebAuthnPayload)?;
        let client_b64 = doc
            .field("client_data")
            .and_then(Json::as_str)
            .ok_or(WarrantVerifyError::MalformedWebAuthnPayload)?;
        let sig_b64 = doc
            .field("sig")
            .and_then(Json::as_str)
            .ok_or(WarrantVerifyError::MalformedWebAuthnPayload)?;
        Ok(Self {
            credential_id: cred_id.to_owned(),
            authenticator_data: decode_base64url(auth_b64)?,
            client_data_json: decode_base64url(client_b64)?,
            signature: decode_base64url(sig_b64)?,
        })
    }
}

/// Computes the deterministic 32-byte challenge required to escalate a remote session to `no-bars`.
#[must_use]
pub fn compute_nobars_warrant_challenge(session_token: &str) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + session_token.len());
    msg.extend_from_slice(b"HEXCORE:WARRANT:SET_POSTURE:NO_BARS:");
    msg.extend_from_slice(session_token.trim().as_bytes());
    sha256_bytes(&msg)
}

/// Verifies a W3C WebAuthn Level 2 `webauthn.get` assertion bound to `expected_challenge_32`,
/// returning the authenticator's new monotonic `signCount`.
pub fn verify_webauthn_warrant(
    pubkey_sec1: &[u8; 65],
    expected_rp_id: &str,
    expected_challenge_32: &[u8; 32],
    prev_sign_count: u32,
    require_uv: bool,
    assertion: &WebAuthnAssertion,
) -> Result<u32, WarrantVerifyError> {
    if assertion.authenticator_data.len() < 37 {
        return Err(WarrantVerifyError::MalformedWebAuthnPayload);
    }
    let mut rp_hash = [0u8; 32];
    rp_hash.copy_from_slice(&assertion.authenticator_data[..32]);
    let expected_rp_hash = sha256_bytes(expected_rp_id.trim().as_bytes());
    if !ct_eq_32(&rp_hash, &expected_rp_hash) {
        return Err(WarrantVerifyError::RpIdMismatch);
    }
    let flags = assertion.authenticator_data[32];
    if (flags & 0x01) == 0 {
        return Err(WarrantVerifyError::UserPresenceMissing);
    }
    if require_uv && (flags & 0x04) == 0 {
        return Err(WarrantVerifyError::UserVerificationMissing);
    }
    let new_count = u32::from_be_bytes([
        assertion.authenticator_data[33],
        assertion.authenticator_data[34],
        assertion.authenticator_data[35],
        assertion.authenticator_data[36],
    ]);
    if prev_sign_count > 0 && new_count <= prev_sign_count {
        return Err(WarrantVerifyError::SignCountRegression);
    }

    let client_str = core::str::from_utf8(&assertion.client_data_json)
        .map_err(|_| WarrantVerifyError::MalformedWebAuthnPayload)?;
    let client_doc =
        Json::parse(client_str).map_err(|_| WarrantVerifyError::MalformedWebAuthnPayload)?;
    if client_doc.field("type").and_then(Json::as_str) != Some("webauthn.get") {
        return Err(WarrantVerifyError::MalformedWebAuthnPayload);
    }
    if client_doc.field("crossOrigin").and_then(Json::as_bool) == Some(true) {
        return Err(WarrantVerifyError::CrossOriginRejected);
    }
    let origin = client_doc
        .field("origin")
        .and_then(Json::as_str)
        .ok_or(WarrantVerifyError::OriginMismatch)?;
    if !origin_matches_rp_id(origin, expected_rp_id) {
        return Err(WarrantVerifyError::OriginMismatch);
    }
    let chall_arr = extract_challenge_from_doc(&client_doc)?;
    if !ct_eq_32(&chall_arr, expected_challenge_32) {
        return Err(WarrantVerifyError::ChallengeMismatch);
    }

    let client_hash = sha256_bytes(&assertion.client_data_json);
    let mut signed_msg = Vec::with_capacity(assertion.authenticator_data.len() + 32);
    signed_msg.extend_from_slice(&assertion.authenticator_data);
    signed_msg.extend_from_slice(&client_hash);
    verify_p256_sha256(pubkey_sec1, &signed_msg, &assertion.signature)?;
    Ok(new_count)
}

pub(crate) fn extract_client_challenge_32(
    client_data_json: &[u8],
) -> Result<[u8; 32], WarrantVerifyError> {
    let client_str = core::str::from_utf8(client_data_json)
        .map_err(|_| WarrantVerifyError::MalformedWebAuthnPayload)?;
    let client_doc =
        Json::parse(client_str).map_err(|_| WarrantVerifyError::MalformedWebAuthnPayload)?;
    extract_challenge_from_doc(&client_doc)
}

fn extract_challenge_from_doc(client_doc: &Json) -> Result<[u8; 32], WarrantVerifyError> {
    let chall_b64 = client_doc
        .field("challenge")
        .and_then(Json::as_str)
        .ok_or(WarrantVerifyError::MalformedWebAuthnPayload)?;
    let chall_bytes = decode_base64url(chall_b64)?;
    if chall_bytes.len() != 32 {
        return Err(WarrantVerifyError::ChallengeMismatch);
    }
    let mut chall_arr = [0u8; 32];
    chall_arr.copy_from_slice(&chall_bytes);
    Ok(chall_arr)
}

fn origin_matches_rp_id(origin: &str, expected_rp_id: &str) -> bool {
    let rp = expected_rp_id.trim();
    if rp.is_empty() {
        return false;
    }
    let Some((scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    if authority.is_empty() || authority.contains(['/', '?', '#', '@']) {
        return false;
    }
    let host = strip_host_port(authority);
    if !host.eq_ignore_ascii_case(rp) {
        return false;
    }
    if scheme.eq_ignore_ascii_case("https") {
        return true;
    }
    scheme.eq_ignore_ascii_case("http")
        && (host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()))
}

/// Encodes bytes as unpadded RFC 4648 base64url.
#[must_use]
pub fn encode_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

/// Decodes RFC 4648 URL-safe (or standard) Base64 with valid or omitted `=` padding.
pub fn decode_base64url(input: &str) -> Result<Vec<u8>, WarrantVerifyError> {
    let trimmed = input.trim();
    let pad = trimmed.bytes().rev().take_while(|&b| b == b'=').count();
    if pad > 2 || (pad > 0 && !trimmed.len().is_multiple_of(4)) {
        return Err(WarrantVerifyError::MalformedWebAuthnPayload);
    }
    let clean = &trimmed[..trimmed.len() - pad];
    if clean.len() % 4 == 1 {
        return Err(WarrantVerifyError::MalformedWebAuthnPayload);
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for b in clean.bytes() {
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(WarrantVerifyError::MalformedWebAuthnPayload),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return Err(WarrantVerifyError::MalformedWebAuthnPayload);
    }
    Ok(out)
}

pub(crate) fn decode_ecdsa_sig(sig: &[u8]) -> Result<(U256, U256), WarrantVerifyError> {
    if sig.len() >= 8 && sig[0] == 0x30 && usize::from(sig[1]) + 2 == sig.len() {
        return decode_asn1_ecdsa_der(sig);
    }
    if sig.len() == 64 {
        return Ok((u256_from_be(&sig[..32]), u256_from_be(&sig[32..64])));
    }
    Err(WarrantVerifyError::MalformedSignature)
}

fn decode_asn1_ecdsa_der(sig: &[u8]) -> Result<(U256, U256), WarrantVerifyError> {
    if sig[2] != 0x02 {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    let r_len = usize::from(sig[3]);
    if r_len == 0 || 4 + r_len + 2 > sig.len() {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    let r = parse_asn1_uint(&sig[4..4 + r_len])?;
    let s_pos = 4 + r_len;
    if sig[s_pos] != 0x02 {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    let s_len = usize::from(sig[s_pos + 1]);
    if s_len == 0 || s_pos + 2 + s_len != sig.len() {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    let s = parse_asn1_uint(&sig[s_pos + 2..])?;
    Ok((r, s))
}

fn parse_asn1_uint(bytes: &[u8]) -> Result<U256, WarrantVerifyError> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    if bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    let stripped = bytes.strip_prefix(&[0x00]).unwrap_or(bytes);
    if stripped.len() > 32 {
        return Err(WarrantVerifyError::MalformedSignature);
    }
    let mut padded = [0u8; 32];
    padded[32 - stripped.len()..].copy_from_slice(stripped);
    Ok(u256_from_be(&padded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::PairingAuth;

    #[test]
    fn base64url_and_64byte_der_signature_decoding_are_strict() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            &[0xff, 0x00, 0x7f, 0x80],
        ] {
            let enc = encode_base64url(sample);
            let dec = decode_base64url(&enc).expect("decode valid base64url");
            assert_eq!(dec, sample);
        }
        assert_eq!(
            decode_base64url("abcde"),
            Err(WarrantVerifyError::MalformedWebAuthnPayload)
        );
        assert_eq!(
            decode_base64url("ab==="),
            Err(WarrantVerifyError::MalformedWebAuthnPayload)
        );
        // 64-byte valid ASN.1 DER sequence (0x30 0x3e, two 29-byte positive ints) must parse as DER, not raw r||s.
        let mut der64 = vec![0x30, 62, 0x02, 29];
        der64.extend_from_slice(&[0x11; 29]);
        der64.extend_from_slice(&[0x02, 29]);
        der64.extend_from_slice(&[0x22; 29]);
        assert_eq!(der64.len(), 64);
        let (r, s) = decode_ecdsa_sig(&der64).expect("64-byte DER parses cleanly");
        assert_eq!(r[3] >> 40, 0, "29-byte integer must be zero-padded at MSB");
        assert_eq!(s[3] >> 40, 0);
    }

    #[test]
    fn reverse_proxy_https_and_live_p256_passkey_warrants_enforce_step_up_and_replay_lock() {
        use crate::p256::tests::test_sign_p256_sha256;
        use crate::server::{SurfaceDaemonConfig, SurfaceDaemonHandle};
        use hexcore_ports::surface::{
            BoundedSurfaceQueue, EventStreamPort, InboxLane, QueueDepth, StreamError, Submission,
            SubmissionError, SubmissionPort, SubmissionReceipt, SurfaceSnapshot, TurnId,
            TurnStatus, WorkItemId, wire::decode_hex_32,
        };
        use std::collections::BTreeMap;
        use std::io::{Read, Write};
        use std::net::TcpStream;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct TestSurface(Arc<Mutex<BoundedSurfaceQueue>>);
        impl SubmissionPort for TestSurface {
            fn submit(&mut self, s: Submission) -> Result<SubmissionReceipt, SubmissionError> {
                self.0.lock().unwrap().submit(s)
            }
            fn queue_depth(&self, l: InboxLane) -> QueueDepth {
                self.0.lock().unwrap().queue_depth(l)
            }
        }
        impl EventStreamPort for TestSurface {
            fn snapshot(&self, wid: WorkItemId) -> Result<SurfaceSnapshot, StreamError> {
                self.0.lock().unwrap().snapshot(wid)
            }
            fn poll_deltas(
                &mut self,
                wid: WorkItemId,
                s: u64,
                m: usize,
            ) -> Result<hexcore_ports::surface::DeltaBatch, StreamError> {
                self.0.lock().unwrap().poll_deltas(wid, s, m)
            }
        }

        let wid = WorkItemId(1);
        let mut q = BoundedSurfaceQueue::new(wid, 16, 64);
        q.set_status(TurnStatus::Parked, Some(TurnId(7)));
        let surf = TestSurface(Arc::new(Mutex::new(q)));
        let reg_path =
            std::env::temp_dir().join(format!("hexcore-passkey-reg-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&reg_path);
        let secret = [0xA7; 32];
        let auth = Arc::new(
            PairingAuth::with_persistence(
                secret,
                false,
                std::time::Duration::from_secs(3600),
                reg_path.clone(),
            )
            .expect("init persistent registry"),
        );
        let mut daemon = SurfaceDaemonHandle::start(
            SurfaceDaemonConfig {
                unix_socket_path: None,
                tcp_bind_addr: Some(String::from("127.0.0.1:0")),
                auth: Arc::clone(&auth),
                static_assets: BTreeMap::new(),
                render_index_html: Arc::new(|| String::from("<html>PocketDeck</html>")),
            },
            surf,
        )
        .expect("start tcp daemon");
        let addr = daemon.endpoints().tcp_addr.unwrap();
        let send = |req: &str| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut r = String::new();
            s.read_to_string(&mut r).unwrap();
            r
        };
        let extract_json_body = |resp: &str| -> Json {
            let (_, body) = resp.split_once("\r\n\r\n").expect("http body");
            Json::parse(body).expect("json body")
        };

        // 1. Reverse-proxy forwarding (`X-Forwarded-Proto: https`) with `Host: localhost` MUST NOT bypass auth!
        let proxy_bypass = send(
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n",
        );
        assert!(proxy_bypass.starts_with("HTTP/1.1 401"), "{proxy_bypass}");

        // 2. Pairing over HTTPS proxy sets `; Secure` and registers `Pixel 11 Pro XL` for `blade.tailnet.ts.net`.
        let code = auth.mint_pair_code(std::time::Duration::from_secs(60));
        let pair_res = send(&format!(
            "GET /pair?code={code}&device=Pixel11ProXL HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nX-Forwarded-Proto: https\r\nConnection: close\r\n\r\n"
        ));
        assert!(pair_res.starts_with("HTTP/1.1 303"), "{pair_res}");
        assert!(pair_res.contains("; Secure"), "{pair_res}");
        let tok = pair_res
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: hx_session="))
            .and_then(|v| v.split(';').next())
            .unwrap()
            .to_owned();

        // 3. Register RFC 6979 P-256 Passkey; second overwrite attempt MUST fail closed (`409 Conflict`).
        let priv_d =
            decode_hex_32("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
                .unwrap();
        let nonce_k =
            decode_hex_32("a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60")
                .unwrap();
        let ux = decode_hex_32("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6")
            .unwrap();
        let uy = decode_hex_32("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
            .unwrap();
        let mut pk_sec1 = [0u8; 65];
        pk_sec1[0] = 0x04;
        pk_sec1[1..33].copy_from_slice(&ux);
        pk_sec1[33..65].copy_from_slice(&uy);
        let reg_body = format!(
            "{{\"cred_id\":\"titan-m2-01\",\"rp_id\":\"blade.tailnet.ts.net\",\"pubkey_sec1_b64\":\"{}\"}}",
            encode_base64url(&pk_sec1)
        );
        let reg_res = send(&format!(
            "POST /api/v1/passkey/register HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nContent-Length: {}\r\n\r\n{reg_body}",
            reg_body.len()
        ));
        assert!(reg_res.starts_with("HTTP/1.1 200"), "{reg_res}");
        let overwrite_res = send(&format!(
            "POST /api/v1/passkey/register HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nContent-Length: {}\r\n\r\n{reg_body}",
            reg_body.len()
        ));
        assert!(overwrite_res.starts_with("HTTP/1.1 409"), "{overwrite_res}");

        let build_warrant = |chall: &[u8; 32],
                             origin: &str,
                             cross: bool,
                             sign_cnt: u32|
         -> String {
            let mut auth_data = Vec::with_capacity(37);
            auth_data.extend_from_slice(&sha256_bytes(b"blade.tailnet.ts.net"));
            auth_data.push(0x05);
            auth_data.extend_from_slice(&sign_cnt.to_be_bytes());
            let client_json = format!(
                "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"{origin}\",\"crossOrigin\":{cross}}}",
                encode_base64url(chall)
            );
            let mut signed = auth_data.clone();
            signed.extend_from_slice(&sha256_bytes(client_json.as_bytes()));
            let sig = test_sign_p256_sha256(&priv_d, &nonce_k, &signed);
            format!(
                "{{\"cred_id\":\"titan-m2-01\",\"auth_data\":\"{}\",\"client_data\":\"{}\",\"sig\":\"{}\"}}",
                encode_base64url(&auth_data),
                encode_base64url(client_json.as_bytes()),
                encode_base64url(&sig)
            )
        };
        let mint_chall = |scope_json: &str| -> [u8; 32] {
            let resp = send(&format!(
                "POST /api/v1/warrant/challenge HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nContent-Length: {}\r\n\r\n{scope_json}",
                scope_json.len()
            ));
            assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
            let doc = extract_json_body(&resp);
            let raw =
                decode_base64url(doc.field("challenge").and_then(Json::as_str).unwrap()).unwrap();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            arr
        };

        // 4. Reject unsigned, wrong-origin, and crossOrigin:true assertions on ResolvePark!
        let digest_hex = "9f4c2a1bc8047e31d520a69f01be44297c8310dfa24811ce90b3f7714a62e804";
        let sub_body = format!(
            "{{\"request_id\":\"501\",\"work_item_id\":\"1\",\"kind\":\"resolve_park\",\"turn_id\":7,\"approved\":true,\"approved_digest\":\"{digest_hex}\"}}"
        );
        let unsigned = send(&format!(
            "POST /api/v1/submit HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nContent-Length: {}\r\n\r\n{sub_body}",
            sub_body.len()
        ));
        assert!(unsigned.starts_with("HTTP/1.1 403"), "{unsigned}");

        let park_scope = format!("{{\"scope\":\"resolve_park\",\"digest\":\"{digest_hex}\"}}");
        let chall_evil = mint_chall(&park_scope);
        let evil_origin_w = build_warrant(&chall_evil, "https://evil.example", false, 0);
        let evil_res = send(&format!(
            "POST /api/v1/submit HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nX-HexCore-Warrant: {evil_origin_w}\r\nContent-Length: {}\r\n\r\n{sub_body}",
            sub_body.len()
        ));
        assert!(
            evil_res.starts_with("HTTP/1.1 403") && evil_res.contains("OriginMismatch"),
            "{evil_res}"
        );

        let chall_cross = mint_chall(&park_scope);
        let cross_w = build_warrant(&chall_cross, "https://blade.tailnet.ts.net", true, 0);
        let cross_res = send(&format!(
            "POST /api/v1/submit HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nX-HexCore-Warrant: {cross_w}\r\nContent-Length: {}\r\n\r\n{sub_body}",
            sub_body.len()
        ));
        assert!(
            cross_res.starts_with("HTTP/1.1 403") && cross_res.contains("CrossOriginRejected"),
            "{cross_res}"
        );

        // 5. Valid synced Passkey (`signCount = 0`) succeeds ONCE and cannot be replayed!
        let chall_1 = mint_chall(&park_scope);
        let warrant_1 = build_warrant(&chall_1, "https://blade.tailnet.ts.net", false, 0);
        let ok_park = send(&format!(
            "POST /api/v1/submit HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nX-HexCore-Warrant: {warrant_1}\r\nContent-Length: {}\r\n\r\n{sub_body}",
            sub_body.len()
        ));
        assert!(ok_park.starts_with("HTTP/1.1 200"), "{ok_park}");

        let replay_zero = send(&format!(
            "POST /api/v1/submit HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nX-HexCore-Warrant: {warrant_1}\r\nContent-Length: {}\r\n\r\n{sub_body}",
            sub_body.len()
        ));
        assert!(
            replay_zero.starts_with("HTTP/1.1 403") && replay_zero.contains("ChallengeNotFound"),
            "{replay_zero}"
        );

        // 6. `no-bars` works over HttpOnly Cookie via `/api/v1/warrant/challenge`, and enforces monotonic `signCount`!
        let nobars_body = "{\"request_id\":\"502\",\"work_item_id\":\"1\",\"kind\":\"control\",\"command\":{\"op\":\"set_posture\",\"posture\":\"no-bars\",\"confirmed_nobars\":true}}";
        let chall_nb1 = mint_chall("{\"scope\":\"no_bars\"}");
        let w_nb1 = build_warrant(&chall_nb1, "https://blade.tailnet.ts.net", false, 1);
        let nb1_ok = send(&format!(
            "POST /api/v1/submit HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nX-HexCore-Warrant: {w_nb1}\r\nContent-Length: {}\r\n\r\n{nobars_body}",
            nobars_body.len()
        ));
        assert!(nb1_ok.starts_with("HTTP/1.1 200"), "{nb1_ok}");

        let chall_nb2 = mint_chall("{\"scope\":\"no_bars\"}");
        let w_nb_regress = build_warrant(&chall_nb2, "https://blade.tailnet.ts.net", false, 1);
        let regress_res = send(&format!(
            "POST /api/v1/submit HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nX-HexCore-Warrant: {w_nb_regress}\r\nContent-Length: {}\r\n\r\n{nobars_body}",
            nobars_body.len()
        ));
        assert!(
            regress_res.starts_with("HTTP/1.1 403") && regress_res.contains("SignCountRegression"),
            "{regress_res}"
        );

        // 7. Remote paired device cannot revoke another subject over HTTP (`403`).
        let revoke_other_body = "{\"subject\":\"dev-999\"}";
        let revoke_other = send(&format!(
            "POST /api/v1/devices/revoke HTTP/1.1\r\nHost: blade.tailnet.ts.net\r\nCookie: hx_session={tok}\r\nContent-Length: {}\r\n\r\n{revoke_other_body}",
            revoke_other_body.len()
        ));
        assert!(revoke_other.starts_with("HTTP/1.1 403"), "{revoke_other}");

        daemon.shutdown();

        // 8. Daemon restart preserves device + Passkey + signCount; unpersisted fresh daemon fails closed!
        let reloaded = PairingAuth::with_persistence(
            secret,
            false,
            std::time::Duration::from_secs(3600),
            reg_path.clone(),
        )
        .expect("reload persisted registry");
        assert!(reloaded.verify_session_token(&tok));
        assert!(reloaded.device_requires_warrant(&tok));

        let unpersisted = PairingAuth::new(secret, false);
        assert!(
            !unpersisted.verify_session_token(&tok),
            "unknown device must fail closed"
        );
        let _ = std::fs::remove_file(&reg_path);
    }
}
