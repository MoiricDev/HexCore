//! Always-on `O(B)` pre-seal integrity/grounding checks, bounded `1`-step warm-KV Zone-3
//! repair, pre-edit `warrant_gate` enforcement, per-lane affinity keys, and oversized
//! tool-output spilling into [`SessionSpillStore`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use hexcore_arena::SessionSpillStore;
use hexcore_kernel::context::{ModelDialect, ProjectionConfig};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::warrant::{SlotRequirement, ToolSlotSpec};
use hexcore_memory::EpistemicBlackboard;
use hexcore_ports::blackboard::{CounterexampleWitness, OracleKind};
use hexcore_ports::model::DynDeliberativePort;
use hexcore_ports::verification::sha256_bytes;

use crate::composite_lanes::lane_session_affinity_key;
use crate::warrant_gate::{ToolSlotEnforcement, enforce_tool_slot_warrants};

/// Maximum warm-KV Zone-3 pre-seal repair attempts per human turn (`1` step).
pub(crate) const MAX_PRE_SEAL_REPAIRS: u8 = 1;

const SPILL_HEAD_BYTES: usize = 1_200;
const SPILL_TAIL_BYTES: usize = 1_200;

/// Checks in `O(B)` whether `visible` contains any unclosed or invalid fenced ```` ```visual ```` block.
#[must_use]
pub(crate) fn has_malformed_visual_fence(visible: &str) -> bool {
    if !visible.contains("```visual") {
        return false;
    }
    let mut in_visual = false;
    let mut buf = String::new();
    for line in visible.lines() {
        let trimmed = line.trim();
        if !in_visual {
            if trimmed == "```visual"
                || trimmed.starts_with("```visual ")
                || trimmed.starts_with("```visual\t")
            {
                in_visual = true;
                buf.clear();
            }
        } else if trimmed.starts_with("```") {
            let valid = match graph_ir::decode_document(buf.trim()) {
                Ok(doc) => graph_ir::validate_document(&doc).is_ok(),
                Err(_) => false,
            };
            if !valid {
                return true;
            }
            in_visual = false;
            buf.clear();
        } else {
            buf.push_str(line);
            buf.push('\n');
        }
    }
    in_visual
}

/// Derives a specialist-lane-isolated sticky session affinity key (`O(|run_id| + |lane|)`).
#[must_use]
pub(super) fn lane_affinity_key(
    run_id: &str,
    cfg_model: &str,
    dialect: ModelDialect,
    deliberative: &dyn DynDeliberativePort,
) -> String {
    let fp = deliberative.model_fingerprint().trim();
    let desc_fam = deliberative.descriptor().dialect.family_id;
    let fam = if desc_fam != "generic" {
        desc_fam
    } else {
        dialect.family_id
    };
    let lane_label = if fp.is_empty() {
        format!("{cfg_model}:{fam}")
    } else if fp.contains(fam) {
        fp.to_owned()
    } else {
        format!("{fp}:{fam}")
    };
    lane_session_affinity_key(run_id, &lane_label)
}

fn clamp_utf8_prefix(s: &str, max_bytes: usize) -> usize {
    let mut end = s.len().min(max_bytes);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn clamp_utf8_suffix(s: &str, max_bytes: usize) -> usize {
    let mut start = s.len().saturating_sub(max_bytes);
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    start
}

/// Auto-spills tool outputs exceeding `proj_cfg.inline_tool_token_cap` into [`SessionSpillStore`],
/// returning `(inline_preview, handle_ref, requires_offload)` with head/tail digest preview (`O(B)`).
pub(super) fn spill_oversized_tool_result(
    tool_name: &str,
    res: &str,
    proj_cfg: &ProjectionConfig,
    spill_store: &mut SessionSpillStore,
) -> (String, Option<String>, bool) {
    let bpt = u64::from(proj_cfg.shadow_bytes_per_token.max(1));
    let est_tokens = (res.len() as u64).div_ceil(bpt);
    if tool_name == "emit_visual" || est_tokens <= u64::from(proj_cfg.inline_tool_token_cap) {
        return (res.to_owned(), None, false);
    }

    let extracted = Json::parse(res).ok().and_then(|j| {
        j.field("content")
            .and_then(Json::as_str)
            .map(ToOwned::to_owned)
    });
    let payload = extracted.as_deref().unwrap_or(res);
    let digest_hex = crate::workspace_tools::hex_encode(&sha256_bytes(payload.as_bytes()));
    let short_sha = &digest_hex[..digest_hex.len().min(16)];

    let head_end = clamp_utf8_prefix(payload, SPILL_HEAD_BYTES);
    let tail_start = clamp_utf8_suffix(payload, SPILL_TAIL_BYTES).max(head_end);
    let (head, tail) = (&payload[..head_end], &payload[tail_start..]);

    match spill_store.put(payload.as_bytes()) {
        Ok(handle) => {
            let locator = handle.to_locator();
            let preview = format!(
                "{head}\n... [spilled {}B -> {locator} sha256={short_sha}; page with arena_slice(handle={}, start_line, end_line, regex)] ...\n{tail}",
                payload.len(),
                handle.0
            );
            (preview, Some(locator), true)
        }
        Err(_) => (
            format!(
                "{head}\n... [truncated {}B sha256={short_sha}] ...\n{tail}",
                payload.len()
            ),
            None,
            false,
        ),
    }
}

fn target_repo_alias<'a>(
    parsed: &'a Json,
    repos: &'a BTreeMap<String, PathBuf>,
) -> Option<&'a str> {
    parsed.field("repo").and_then(Json::as_str).or_else(|| {
        (repos.len() == 1)
            .then(|| repos.keys().next().map(String::as_str))
            .flatten()
    })
}

fn edit_warrant_witness(path: Option<String>, msg: &str) -> CounterexampleWitness {
    let code = String::from("UNWARRANTED_EDIT_TARGET");
    let kind = OracleKind::SymbolicConstraint;
    CounterexampleWitness::bounded(kind, code, path, None, msg, None, true)
}

/// Records paths written via `write_file` so subsequent `edit_file` calls in the same session
/// hold a valid content warrant without polluting `verified_read_paths`.
pub(super) fn record_written_path(
    tool_name: &str,
    canonical_args: &str,
    repos: &BTreeMap<String, PathBuf>,
    written_paths: &mut BTreeSet<String>,
) {
    if tool_name != "write_file" {
        return;
    }
    let Ok(parsed) = Json::parse(canonical_args) else {
        return;
    };
    let Some(trimmed) = parsed
        .field("rel_path")
        .or_else(|| parsed.field("path"))
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return;
    };
    if Path::new(trimmed).is_absolute() {
        written_paths.insert(trimmed.to_owned());
        return;
    }
    let norm = trimmed.trim_start_matches("./");
    if let Some(alias) = target_repo_alias(&parsed, repos) {
        written_paths.insert(format!("{alias}:{norm}"));
    }
    written_paths.insert(norm.to_owned());
}

/// Enforces pre-edit read/write warrant via [`enforce_tool_slot_warrants`] before `edit_file`
/// touches disk. Returns a [`CounterexampleWitness`] when `rel_path` has not been observed.
pub(super) fn check_pre_edit_warrant(
    tool_name: &str,
    canonical_args: &str,
    repos: &BTreeMap<String, PathBuf>,
    verified_read_paths: &BTreeSet<String>,
    written_paths: &BTreeSet<String>,
) -> Option<CounterexampleWitness> {
    if tool_name != "edit_file" {
        return None;
    }
    let parsed = match Json::parse(canonical_args) {
        Ok(j) => j,
        Err(err) => return Some(edit_warrant_witness(None, &err)),
    };
    let raw_rel = parsed
        .field("rel_path")
        .or_else(|| parsed.field("path"))
        .and_then(Json::as_str)
        .map(str::trim)
        .unwrap_or("");
    let norm_rel = if Path::new(raw_rel).is_absolute() {
        raw_rel
    } else {
        raw_rel.trim_start_matches("./")
    };
    let target_alias = target_repo_alias(&parsed, repos);

    let mut grounded_facts: BTreeSet<String> = BTreeSet::new();
    for entry in verified_read_paths.iter().chain(written_paths.iter()) {
        grounded_facts.insert(entry.clone());
        if let Some((alias, path)) = entry.split_once(':') {
            if target_alias.is_none() || target_alias == Some(alias) {
                grounded_facts.insert(path.trim_start_matches("./").to_owned());
            }
        } else {
            grounded_facts.insert(entry.trim_start_matches("./").to_owned());
        }
    }

    let mut slot_json = String::from("{\"rel_path\":");
    push_json_escaped(&mut slot_json, norm_rel);
    slot_json.push('}');
    let specs = [ToolSlotSpec {
        name: "rel_path",
        requirement: SlotRequirement::Required,
    }];
    match enforce_tool_slot_warrants(&specs, &slot_json, &grounded_facts, false) {
        Ok(ToolSlotEnforcement::Proceed { .. }) => None,
        Ok(
            ToolSlotEnforcement::AbstainClarify { message, .. }
            | ToolSlotEnforcement::Counterexample { message, .. },
        ) => Some(edit_warrant_witness(
            (!norm_rel.is_empty()).then(|| norm_rel.to_owned()),
            &format!(
                "[COUNTEREXAMPLE] {message} — call `read_file` on `{norm_rel}` before `edit_file`."
            ),
        )),
        Err(err) => Some(edit_warrant_witness(None, &err)),
    }
}

/// Inputs for always-on `O(B)` pre-seal integrity and grounding verification.
pub(super) struct PreSealAudit<'a> {
    pub ungrounded_symbols: &'a [String],
    pub invalid_citations: u32,
    pub integrity_fault: Option<&'a str>,
    pub turn_idx: usize,
    pub max_turns: usize,
    pub next_request_id: u128,
}

/// Evaluates always-on `O(B)` pre-seal checks and emits at most `1` warm-KV Zone-3 repair
/// counterexample when citations, symbols, XML tags, or fenced `visual` blocks fail checks.
pub(super) fn evaluate_pre_seal_repair(
    blackboard: &mut EpistemicBlackboard,
    audit: PreSealAudit<'_>,
    pre_seal_repairs: &mut u8,
) -> Option<String> {
    let has_fault = !audit.ungrounded_symbols.is_empty()
        || audit.invalid_citations > 0
        || audit.integrity_fault.is_some();
    if !has_fault
        || *pre_seal_repairs >= MAX_PRE_SEAL_REPAIRS
        || audit.turn_idx + 1 >= audit.max_turns
    {
        return None;
    }
    *pre_seal_repairs = pre_seal_repairs.saturating_add(1);
    let (_req_id, cex_msg) = super::attempt::build_transducer_repair_steer(
        blackboard,
        audit.ungrounded_symbols,
        audit.invalid_citations,
        audit.integrity_fault,
        audit.next_request_id,
        audit.turn_idx,
    );
    Some(cex_msg)
}
