#![forbid(unsafe_code)]

//! Atomic `0600` persistence for HexCore paired mobile devices and enrolled `P-256` Passkeys.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hexcore_kernel::json::{Json, push_json_escaped};

use crate::auth::{MAX_PENDING_WARRANTS, PairedDeviceRecord, PairingAuth, ct_eq_32, os_random};
use crate::p256::validate_p256_pubkey_sec1;
use crate::webauthn::{
    EnrolledPasskey, PendingWarrantChallenge, WarrantScope, WarrantVerifyError, WebAuthnAssertion,
    decode_base64url, encode_base64url, extract_client_challenge_32, verify_webauthn_warrant,
};

const WARRANT_CHALLENGE_TTL: Duration = Duration::from_secs(120);

/// Current Unix wall-clock epoch seconds (bounded to `>= 1` on clock skew).
pub(crate) fn now_epoch_s() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs().max(1),
        Err(_) => 1,
    }
}

/// Loads persisted `(counter, active_devices)` from `path`, pruning expired entries.
pub(crate) fn load_registry(
    path: &Path,
) -> Result<(u64, BTreeMap<String, PairedDeviceRecord>), String> {
    if !path.exists() {
        return Ok((1, BTreeMap::new()));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read device registry {}: {e}", path.display()))?;
    let doc = Json::parse(&raw)
        .map_err(|e| format!("corrupt device registry {}: {e}", path.display()))?;
    let counter = doc
        .field("counter")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(1)
        .max(1);
    let now_s = now_epoch_s();
    let mut devices = BTreeMap::new();
    if let Some(arr) = doc.field("devices").and_then(Json::as_array) {
        for item in arr {
            let Some(subject) = item.field("subject").and_then(Json::as_str) else {
                continue;
            };
            let Some(expires_epoch_s) =
                item.field("expires_epoch_s").and_then(Json::as_u64_lenient)
            else {
                continue;
            };
            if subject.is_empty() || expires_epoch_s <= now_s {
                continue;
            }
            let label = item
                .field("label")
                .and_then(Json::as_str)
                .unwrap_or("Mobile Surface")
                .to_owned();
            let passkey = match item.field("passkey") {
                Some(Json::Object(_)) => Some(parse_passkey_json(item.field("passkey").unwrap())?),
                _ => None,
            };
            devices.insert(
                subject.to_owned(),
                PairedDeviceRecord {
                    label,
                    expires_epoch_s,
                    passkey,
                },
            );
        }
    }
    Ok((counter, devices))
}

fn parse_passkey_json(pk: &Json) -> Result<EnrolledPasskey, String> {
    let credential_id = pk
        .field("cred_id")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| String::from("persisted passkey missing cred_id"))?
        .to_owned();
    let rp_id = pk
        .field("rp_id")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| String::from("persisted passkey missing rp_id"))?
        .to_owned();
    let pk_b64 = pk
        .field("pubkey_sec1_b64")
        .and_then(Json::as_str)
        .ok_or_else(|| String::from("persisted passkey missing pubkey_sec1_b64"))?;
    let pk_raw = decode_base64url(pk_b64)
        .map_err(|_| String::from("persisted passkey has invalid base64url public key"))?;
    let pubkey_sec1 = validate_p256_pubkey_sec1(&pk_raw)
        .map_err(|_| String::from("persisted passkey failed P-256 curve validation"))?;
    let sign_count_u64 = pk
        .field("sign_count")
        .and_then(Json::as_u64_lenient)
        .ok_or_else(|| String::from("persisted passkey missing sign_count"))?;
    let sign_count = u32::try_from(sign_count_u64)
        .map_err(|_| String::from("persisted passkey sign_count overflows u32"))?;
    Ok(EnrolledPasskey {
        credential_id,
        rp_id,
        pubkey_sec1,
        sign_count,
    })
}

/// Atomically persists `(counter, devices)` to `path` with `0o600` permissions.
pub(crate) fn save_registry(
    path: &Path,
    counter: u64,
    devices: &BTreeMap<String, PairedDeviceRecord>,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create registry dir {}: {e}", parent.display()))?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod 0700 {}: {e}", parent.display()))?;
    }
    let payload = encode_registry_json(counter, devices);
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("failed to create temp registry {}: {e}", tmp.display()))?;
    file.write_all(payload.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed to write temp registry {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("failed to rename registry {}: {e}", path.display()))
}

fn encode_registry_json(counter: u64, devices: &BTreeMap<String, PairedDeviceRecord>) -> String {
    let mut out = format!("{{\"counter\":{counter},\"devices\":[");
    for (idx, (subject, rec)) in devices.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"subject\":");
        push_json_escaped(&mut out, subject);
        out.push_str(",\"label\":");
        push_json_escaped(&mut out, &rec.label);
        out.push_str(&format!(
            ",\"expires_epoch_s\":{},\"passkey\":",
            rec.expires_epoch_s
        ));
        match rec.passkey {
            Some(ref pk) => {
                out.push_str("{\"cred_id\":");
                push_json_escaped(&mut out, &pk.credential_id);
                out.push_str(",\"rp_id\":");
                push_json_escaped(&mut out, &pk.rp_id);
                out.push_str(",\"pubkey_sec1_b64\":");
                push_json_escaped(&mut out, &encode_base64url(&pk.pubkey_sec1));
                out.push_str(&format!(",\"sign_count\":{}}}", pk.sign_count));
            }
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

impl PairingAuth {
    /// Enrolls a hardware WebAuthn `P-256` Passkey for the authenticated device `token`.
    /// Fails closed with [`WarrantVerifyError::AlreadyEnrolled`] if a Passkey is already bound.
    pub fn register_device_passkey(
        &self,
        token: &str,
        credential_id: &str,
        rp_id: &str,
        pubkey_sec1: &[u8],
    ) -> Result<(), WarrantVerifyError> {
        let Some(subject) = self.verify_session_subject(token) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        let cred = credential_id.trim();
        let rp = rp_id.trim();
        if cred.is_empty() || rp.is_empty() {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        }
        let valid_pk = validate_p256_pubkey_sec1(pubkey_sec1)?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.devices.get_mut(&subject) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        if entry.passkey.is_some() {
            return Err(WarrantVerifyError::AlreadyEnrolled);
        }
        entry.passkey = Some(EnrolledPasskey {
            credential_id: cred.to_owned(),
            rp_id: rp.to_owned(),
            pubkey_sec1: valid_pk,
            sign_count: 0,
        });
        if let Err(err) = self.persist_locked(&guard) {
            eprintln!("hexcore surface-http: failed to persist enrolled passkey: {err}");
            if let Some(rec) = guard.devices.get_mut(&subject) {
                rec.passkey = None;
            }
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        }
        Ok(())
    }

    /// Returns `true` when `token` has an enrolled Passkey and must sign high-risk warrants.
    #[must_use]
    pub fn device_requires_warrant(&self, token: &str) -> bool {
        let Some(subject) = self.verify_session_subject(token) else {
            return false;
        };
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .devices
            .get(&subject)
            .is_some_and(|rec| rec.passkey.is_some())
    }

    /// Mints a single-use random 32-byte WebAuthn warrant challenge bound to `(device, scope)`.
    pub fn mint_warrant_challenge(
        &self,
        token: &str,
        scope: WarrantScope,
    ) -> Result<([u8; 32], String, String), WarrantVerifyError> {
        let Some(subject) = self.verify_session_subject(token) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        let challenge =
            os_random::<32>().map_err(|_| WarrantVerifyError::MalformedWebAuthnPayload)?;
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pk) = guard.devices.get(&subject).and_then(|r| r.passkey.as_ref()) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        let (rp_id, cred_id) = (pk.rp_id.clone(), pk.credential_id.clone());
        guard.pending_warrants.retain(|w| w.expires_at > now);
        if guard.pending_warrants.len() >= MAX_PENDING_WARRANTS {
            guard.pending_warrants.pop_front();
        }
        guard.pending_warrants.push_back(PendingWarrantChallenge {
            challenge,
            subject,
            scope,
            expires_at: now + WARRANT_CHALLENGE_TTL,
        });
        Ok((challenge, rp_id, cred_id))
    }

    /// Consumes a server-issued single-use warrant challenge for `expected_scope` and verifies it.
    pub fn consume_and_verify_warrant(
        &self,
        token: &str,
        expected_scope: &WarrantScope,
        assertion_json: &str,
    ) -> Result<(), WarrantVerifyError> {
        let Some(subject) = self.verify_session_subject(token) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        let assertion = WebAuthnAssertion::parse_json(assertion_json)?;
        let chall = extract_client_challenge_32(&assertion.client_data_json)?;
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_warrants.retain(|w| w.expires_at > now);
        let Some(pos) = guard.pending_warrants.iter().position(|w| {
            w.subject == subject && w.scope == *expected_scope && ct_eq_32(&w.challenge, &chall)
        }) else {
            return Err(WarrantVerifyError::ChallengeNotFound);
        };
        guard.pending_warrants.remove(pos);
        let Some(rec) = guard.devices.get_mut(&subject) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        let Some(ref mut pk) = rec.passkey else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        if pk.credential_id != assertion.credential_id {
            return Err(WarrantVerifyError::SignatureMismatch);
        }
        pk.sign_count = verify_webauthn_warrant(
            &pk.pubkey_sec1,
            &pk.rp_id,
            &chall,
            pk.sign_count,
            true,
            &assertion,
        )?;
        if let Err(err) = self.persist_locked(&guard) {
            eprintln!("hexcore surface-http: failed to persist warrant signCount: {err}");
        }
        Ok(())
    }

    /// Verifies a WebAuthn `P-256` warrant header over an explicit `challenge_32` and advances `signCount`.
    pub fn verify_device_warrant(
        &self,
        token: &str,
        challenge_32: &[u8; 32],
        assertion_json: &str,
    ) -> Result<(), WarrantVerifyError> {
        let Some(subject) = self.verify_session_subject(token) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        let assertion = WebAuthnAssertion::parse_json(assertion_json)?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard.devices.get_mut(&subject) else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        let Some(ref mut pk) = rec.passkey else {
            return Err(WarrantVerifyError::MalformedWebAuthnPayload);
        };
        if pk.credential_id != assertion.credential_id {
            return Err(WarrantVerifyError::SignatureMismatch);
        }
        pk.sign_count = verify_webauthn_warrant(
            &pk.pubkey_sec1,
            &pk.rp_id,
            challenge_32,
            pk.sign_count,
            true,
            &assertion,
        )?;
        if let Err(err) = self.persist_locked(&guard) {
            eprintln!("hexcore surface-http: failed to persist warrant signCount: {err}");
        }
        Ok(())
    }
}
