#![forbid(unsafe_code)]

//! `E4` Canary-gated `SleepDistillBatch v1` & `GroundedCanary` manifest exporter for `Imprint`.
//!
//! Exports strictly grounded active triples (`epistemic_status in {Observed, Verified}` and
//! `valid_to.is_none()`), rejecting `Conjectured`, `Derived`, `Invalidated`, and closed
//! temporal records, and failing closed whenever any held-out [`GroundedCanary`] regresses.
//!
//! Time complexity: `O(T + C)` over `T` memory triples and `C` canary probes.
//! Space complexity: `O(T + C)` for JSONL output and canary manifest serialization.

use hexcore_kernel::epistemic::EpistemicStatus;
use hexcore_kernel::json::push_json_escaped;
use hexcore_ports::verification::sha256_bytes;
use hexcore_ports::world_model::{CanaryVerdict, GroundedCanary, WorldModelPort};

use crate::wake_sleep::WakeSleepWorldModel;

/// Schema tag emitted on every `SleepDistillBatch v1` JSONL trajectory row.
pub const SLEEP_DISTILL_BATCH_SCHEMA_V1: &str = "sleep_distill_batch.v1";

/// Schema tag emitted on every `GroundedCanary` manifest JSON payload.
pub const GROUNDED_CANARY_MANIFEST_SCHEMA_V1: &str = "grounded_canary_manifest.v1";

/// Errors emitted by [`WakeSleepWorldModel::export_imprint_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImprintExportError {
    CanaryRegressed(CanaryVerdict),
    InvalidMetadata(String),
}

/// Serialized `GroundedCanary` forgetting-guard manifest handed to `Imprint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroundedCanaryManifest {
    pub schema: &'static str,
    pub world_model_digest_hex: String,
    pub canary_verdict: CanaryVerdict,
    pub canaries: Vec<GroundedCanary>,
    pub manifest_json: String,
}

/// Complete canary-gated sleep distillation export bundle for `Imprint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImprintExportBundle {
    pub schema: &'static str,
    pub base_tensor_sha256: String,
    pub tier_manifest_sha256: String,
    pub jsonl_lines: Vec<String>,
    pub exported_count: usize,
    pub skipped_conjectured: usize,
    pub skipped_closed: usize,
    pub canary_manifest: GroundedCanaryManifest,
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Builds a canary-gated `SleepDistillBatch v1` + `GroundedCanary` export bundle (`O(T + C)`).
pub(crate) fn build_imprint_export_bundle(
    ws: &WakeSleepWorldModel,
    base_tensor_sha256: &str,
    tier_manifest_sha256: &str,
    canaries: &[GroundedCanary],
) -> Result<ImprintExportBundle, ImprintExportError> {
    if !is_valid_sha256_hex(base_tensor_sha256) {
        return Err(ImprintExportError::InvalidMetadata(String::from(
            "base_tensor_sha256 must be 64 hex characters",
        )));
    }
    if !is_valid_sha256_hex(tier_manifest_sha256) {
        return Err(ImprintExportError::InvalidMetadata(String::from(
            "tier_manifest_sha256 must be 64 hex characters",
        )));
    }

    let canary_verdict = ws.evaluate_canaries(canaries);
    if !canary_verdict.is_ok() {
        return Err(ImprintExportError::CanaryRegressed(canary_verdict));
    }

    let wm_digest = ws.current_digest().0;
    let wm_digest_hex = hex32(&wm_digest);
    let mut jsonl_lines = Vec::new();
    let mut skipped_conjectured = 0usize;
    let mut skipped_closed = 0usize;

    for triple in ws.memory.all_triples() {
        if triple.valid_to.is_some() {
            skipped_closed += 1;
            continue;
        }
        let status_str = match triple.status {
            EpistemicStatus::Observed => "Observed",
            EpistemicStatus::Verified => "Verified",
            EpistemicStatus::Conjectured => {
                skipped_conjectured += 1;
                continue;
            }
            EpistemicStatus::Derived | EpistemicStatus::Invalidated => continue,
        };

        let mut warrant_preimage =
            Vec::with_capacity(96 + triple.subject.len() + triple.object.len());
        warrant_preimage.extend_from_slice(&wm_digest);
        warrant_preimage.extend_from_slice(&triple.id.to_le_bytes());
        warrant_preimage.extend_from_slice(&triple.source_seq.to_le_bytes());
        warrant_preimage.extend_from_slice(status_str.as_bytes());
        warrant_preimage.extend_from_slice(triple.subject.as_bytes());
        warrant_preimage.extend_from_slice(triple.predicate.as_bytes());
        warrant_preimage.extend_from_slice(triple.object.as_bytes());
        let warrant_digest = hex32(&sha256_bytes(&warrant_preimage));

        let mut line = String::with_capacity(320);
        line.push_str(r#"{"schema":"#);
        push_json_escaped(&mut line, SLEEP_DISTILL_BATCH_SCHEMA_V1);
        line.push_str(r#","prompt":"#);
        push_json_escaped(
            &mut line,
            &format!(
                "Explain relation: {} -> {}",
                triple.subject, triple.predicate
            ),
        );
        line.push_str(r#","completion":"#);
        push_json_escaped(&mut line, &triple.object);
        line.push_str(r#","epistemic_status":"#);
        push_json_escaped(&mut line, status_str);
        line.push_str(r#","valid_to":null,"warrant_digest_sha256":"#);
        push_json_escaped(&mut line, &warrant_digest);
        line.push_str(r#","base_tensor_sha256":"#);
        push_json_escaped(&mut line, base_tensor_sha256);
        line.push_str(r#","tier_manifest_sha256":"#);
        push_json_escaped(&mut line, tier_manifest_sha256);
        line.push('}');
        jsonl_lines.push(line);
    }

    let manifest_json = encode_canary_manifest_json(&wm_digest_hex, canary_verdict, canaries);
    let exported_count = jsonl_lines.len();
    Ok(ImprintExportBundle {
        schema: SLEEP_DISTILL_BATCH_SCHEMA_V1,
        base_tensor_sha256: base_tensor_sha256.to_owned(),
        tier_manifest_sha256: tier_manifest_sha256.to_owned(),
        jsonl_lines,
        exported_count,
        skipped_conjectured,
        skipped_closed,
        canary_manifest: GroundedCanaryManifest {
            schema: GROUNDED_CANARY_MANIFEST_SCHEMA_V1,
            world_model_digest_hex: wm_digest_hex,
            canary_verdict,
            canaries: canaries.to_vec(),
            manifest_json,
        },
    })
}

fn encode_canary_manifest_json(
    wm_digest_hex: &str,
    verdict: CanaryVerdict,
    canaries: &[GroundedCanary],
) -> String {
    let mut out = String::with_capacity(192 + canaries.len() * 192);
    out.push_str(r#"{"schema":"#);
    push_json_escaped(&mut out, GROUNDED_CANARY_MANIFEST_SCHEMA_V1);
    out.push_str(r#","world_model_digest":"#);
    push_json_escaped(&mut out, wm_digest_hex);
    out.push_str(&format!(
        r#","passed":{},"failed":{},"canaries":["#,
        verdict.passed, verdict.failed
    ));
    for (idx, c) in canaries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            r#"{{"locus_id":{},"state_action_digest":"#,
            c.locus_id.0
        ));
        push_json_escaped(&mut out, &hex32(&c.state_action_digest));
        out.push_str(r#","expected_observation_digest":"#);
        push_json_escaped(&mut out, &hex32(&c.expected_observation_digest));
        out.push('}');
    }
    out.push_str("]}");
    out
}
