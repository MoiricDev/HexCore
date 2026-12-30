#![forbid(unsafe_code)]

//! JSON WAL encoding and decoding helpers for [`crate::store::PersistentMemoryStore`].

use hexcore_kernel::epistemic::{DigestAnchor, EpistemicStatus};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::verification::sha256_bytes;

use crate::store::{BiTemporalTriple, EpisodicRecord, MemoryStoreError};

pub(crate) enum DecodedWalRecord {
    Episodic(EpisodicRecord),
    Triple(BiTemporalTriple),
}

fn status_from_code(code: u8) -> EpistemicStatus {
    match code {
        0 => EpistemicStatus::Conjectured,
        1 => EpistemicStatus::Observed,
        2 => EpistemicStatus::Derived,
        3 => EpistemicStatus::Verified,
        _ => EpistemicStatus::Invalidated,
    }
}

fn u64_or(field: Option<&Json>, fallback: u64) -> u64 {
    match field.and_then(Json::as_u64) {
        Some(v) => v,
        None => fallback,
    }
}

fn str_or<'a>(field: Option<&'a Json>, fallback: &'a str) -> &'a str {
    match field.and_then(Json::as_str) {
        Some(s) => s,
        None => fallback,
    }
}

pub(crate) fn decode_wal_line(
    trimmed: &str,
    line_no: usize,
    default_seq: u64,
    default_triple_id: u64,
) -> Result<DecodedWalRecord, MemoryStoreError> {
    let parsed = Json::parse(trimmed).map_err(|e| MemoryStoreError::CorruptWalLine {
        line: line_no,
        detail: e,
    })?;
    let kind = parsed.field("kind").and_then(Json::as_str).ok_or_else(|| {
        MemoryStoreError::CorruptWalLine {
            line: line_no,
            detail: String::from("missing `kind`"),
        }
    })?;
    match kind {
        "episodic" => {
            let seq = u64_or(parsed.field("seq"), default_seq);
            let session_id = str_or(parsed.field("session_id"), "default").to_owned();
            let epoch = u64_or(parsed.field("epoch"), 0);
            let role = str_or(parsed.field("role"), "user").to_owned();
            let content = str_or(parsed.field("content"), "").to_owned();
            let status = status_from_code(u64_or(parsed.field("status"), 1) as u8);
            let warrant_digest = parse_optional_warrant_digest(&parsed, status)?;
            let anchor = parse_optional_anchor(&parsed, line_no)?;
            Ok(DecodedWalRecord::Episodic(EpisodicRecord {
                seq,
                session_id,
                epoch,
                role,
                content_digest: sha256_bytes(content.as_bytes()),
                content,
                status,
                warrant_digest,
                anchor,
            }))
        }
        "triple" => {
            let id = u64_or(parsed.field("id"), default_triple_id);
            let subject = str_or(parsed.field("subject"), "").to_owned();
            let predicate = str_or(parsed.field("predicate"), "").to_owned();
            let object = str_or(parsed.field("object"), "").to_owned();
            let valid_from = u64_or(parsed.field("valid_from"), 0);
            let valid_to = parsed.field("valid_to").and_then(Json::as_u64);
            let status = status_from_code(u64_or(parsed.field("status"), 0) as u8);
            let confidence_q16 = u64_or(parsed.field("confidence_q16"), 32_768) as u16;
            let source_seq = u64_or(parsed.field("source_seq"), 0);
            let warrant_digest = parse_optional_warrant_digest(&parsed, status)?;
            let anchor = parse_optional_anchor(&parsed, line_no)?;
            Ok(DecodedWalRecord::Triple(BiTemporalTriple {
                id,
                subject,
                predicate,
                object,
                valid_from,
                valid_to,
                status,
                confidence_q16,
                source_seq,
                warrant_digest,
                anchor,
            }))
        }
        other => Err(MemoryStoreError::CorruptWalLine {
            line: line_no,
            detail: format!("unknown record kind `{other}`"),
        }),
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = (bytes[idx * 2] as char).to_digit(16)? as u8;
        let lo = (bytes[idx * 2 + 1] as char).to_digit(16)? as u8;
        *slot = hi * 16 + lo;
    }
    Some(out)
}

fn parse_optional_warrant_digest(
    parsed: &Json,
    status: EpistemicStatus,
) -> Result<Option<[u8; 32]>, MemoryStoreError> {
    match parsed.field("warrant_digest").and_then(Json::as_str) {
        Some(hex) => {
            let dig = hex_decode_32(hex).ok_or(MemoryStoreError::UnwarrantedVerifiedWrite)?;
            if dig == [0u8; 32] {
                return Err(MemoryStoreError::UnwarrantedVerifiedWrite);
            }
            Ok(Some(dig))
        }
        None if status == EpistemicStatus::Verified => {
            Err(MemoryStoreError::UnwarrantedVerifiedWrite)
        }
        None => Ok(None),
    }
}

fn parse_optional_anchor(
    parsed: &Json,
    line_no: usize,
) -> Result<Option<DigestAnchor>, MemoryStoreError> {
    let Some(repo_hash) = parsed.field("anchor_repo").and_then(Json::as_u64) else {
        return Ok(None);
    };
    let path_hex = parsed
        .field("anchor_path")
        .and_then(Json::as_str)
        .ok_or_else(|| MemoryStoreError::CorruptWalLine {
            line: line_no,
            detail: String::from("missing `anchor_path`"),
        })?;
    let pre_hex = parsed
        .field("anchor_pre")
        .and_then(Json::as_str)
        .ok_or_else(|| MemoryStoreError::CorruptWalLine {
            line: line_no,
            detail: String::from("missing `anchor_pre`"),
        })?;
    let path_hash = hex_decode_32(path_hex).ok_or_else(|| MemoryStoreError::CorruptWalLine {
        line: line_no,
        detail: String::from("malformed `anchor_path` hex"),
    })?;
    let pre_image = hex_decode_32(pre_hex).ok_or_else(|| MemoryStoreError::CorruptWalLine {
        line: line_no,
        detail: String::from("malformed `anchor_pre` hex"),
    })?;
    Ok(Some(DigestAnchor {
        repo_hash,
        path_hash,
        pre_image,
    }))
}

fn push_optional_provenance_json(
    out: &mut String,
    warrant_digest: Option<[u8; 32]>,
    anchor: Option<DigestAnchor>,
) {
    if let Some(wd) = warrant_digest {
        out.push_str(r#","warrant_digest":"#);
        push_json_escaped(out, &hex_encode_32(&wd));
    }
    if let Some(anc) = anchor {
        out.push_str(r#","anchor_repo":"#);
        out.push_str(&anc.repo_hash.to_string());
        out.push_str(r#","anchor_path":"#);
        push_json_escaped(out, &hex_encode_32(&anc.path_hash));
        out.push_str(r#","anchor_pre":"#);
        push_json_escaped(out, &hex_encode_32(&anc.pre_image));
    }
}

pub(crate) fn encode_episodic_json(rec: &EpisodicRecord) -> String {
    let mut out = String::with_capacity(rec.content.len() + 256);
    out.push_str(r#"{"kind":"episodic","seq":"#);
    out.push_str(&rec.seq.to_string());
    out.push_str(r#","session_id":"#);
    push_json_escaped(&mut out, &rec.session_id);
    out.push_str(r#","epoch":"#);
    out.push_str(&rec.epoch.to_string());
    out.push_str(r#","role":"#);
    push_json_escaped(&mut out, &rec.role);
    out.push_str(r#","status":"#);
    out.push_str(&rec.status.code().to_string());
    push_optional_provenance_json(&mut out, rec.warrant_digest, rec.anchor);
    out.push_str(r#","content":"#);
    push_json_escaped(&mut out, &rec.content);
    out.push('}');
    out
}

pub(crate) fn encode_triple_json(t: &BiTemporalTriple) -> String {
    let mut out = String::with_capacity(t.subject.len() + t.predicate.len() + t.object.len() + 288);
    out.push_str(r#"{"kind":"triple","id":"#);
    out.push_str(&t.id.to_string());
    out.push_str(r#","subject":"#);
    push_json_escaped(&mut out, &t.subject);
    out.push_str(r#","predicate":"#);
    push_json_escaped(&mut out, &t.predicate);
    out.push_str(r#","object":"#);
    push_json_escaped(&mut out, &t.object);
    out.push_str(r#","valid_from":"#);
    out.push_str(&t.valid_from.to_string());
    if let Some(vt) = t.valid_to {
        out.push_str(r#","valid_to":"#);
        out.push_str(&vt.to_string());
    }
    out.push_str(r#","status":"#);
    out.push_str(&t.status.code().to_string());
    out.push_str(r#","confidence_q16":"#);
    out.push_str(&t.confidence_q16.to_string());
    out.push_str(r#","source_seq":"#);
    out.push_str(&t.source_seq.to_string());
    push_optional_provenance_json(&mut out, t.warrant_digest, t.anchor);
    out.push('}');
    out
}
