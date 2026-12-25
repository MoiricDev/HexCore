#![forbid(unsafe_code)]

//! Read-only allowlisted ops tools (`service_status`, `journal_tail`) and shared
//! `realms_query` spec + `.hexcore/realms_canon.jsonl` fallback search.

use std::collections::BTreeMap;
use std::path::PathBuf;

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::model::ToolSpec;

use crate::knowledge_rank::query_rank_tokens;
use crate::shell_tools::run_host_cli_bounded;
use crate::workspace_tools::{json_error, redact_host_secrets};

/// Strictly allowlisted systemd user units exposed to `service_status` and `journal_tail`.
pub const ALLOWED_OPS_UNITS: &[&str] = &[
    "hexcore-daemon",
    "milieu-gateway",
    "spindle",
    "fabric-daemon",
    "fabric-server",
    "acumen",
];

/// Local `.hexcore/realms_canon.jsonl` entry surfaced by `realms_query`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalCanonHit {
    pub(crate) repo: String,
    pub(crate) subject: String,
    pub(crate) predicate: String,
    pub(crate) object: String,
    pub(crate) source_url: String,
    pub(crate) tier: String,
    pub(crate) doc_sha256: String,
    pub(crate) recorded_at: Option<u64>,
}

/// Shared Zone-1 tool specification for `realms_query` (`Coding`, `Research`, `Ops`, `Full`).
#[must_use]
pub fn realms_query_tool_spec() -> ToolSpec {
    ToolSpec {
        name: String::from("realms_query"),
        description: String::from(
            "Queries local Realms graph and `.hexcore/realms_canon.jsonl` index for typed grounding facts.",
        ),
        parameters_json: String::from(
            "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"query\":{\"type\":\"string\"},\"limit\":{\"type\":\"integer\"}},\"required\":[]}",
        ),
    }
}

/// Read-only system/ops tool specifications mounted by `ToolbeltProfile::ops()` / `full()`.
#[must_use]
pub fn ops_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: String::from("service_status"),
            description: String::from(
                "Checks read-only systemd user status for allowlisted Moiric units (hexcore-daemon, milieu-gateway, spindle, fabric-daemon, fabric-server, acumen).",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"unit\":{\"type\":\"string\"}},\"required\":[]}",
            ),
        },
        ToolSpec {
            name: String::from("journal_tail"),
            description: String::from(
                "Reads the last 1..=100 redacted journald lines for an allowlisted Moiric user unit.",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"unit\":{\"type\":\"string\"},\"lines\":{\"type\":\"integer\"}},\"required\":[\"unit\"]}",
            ),
        },
    ]
}

/// Dispatches `service_status` or `journal_tail`, or returns `None` for other tool names.
#[must_use]
pub fn exec_ops_tool(name: &str, args_json: &str) -> Option<(String, bool, bool)> {
    match name {
        "service_status" => Some(exec_service_status(args_json)),
        "journal_tail" => Some(exec_journal_tail(args_json)),
        _ => None,
    }
}

fn validate_ops_unit(raw: &str) -> Result<&'static str, String> {
    let trimmed = raw.trim();
    let base = trimmed.strip_suffix(".service").unwrap_or(trimmed);
    ALLOWED_OPS_UNITS
        .iter()
        .copied()
        .find(|u| *u == base)
        .ok_or_else(|| {
            format!(
                "unit `{trimmed}` is not in allowlist ({})",
                ALLOWED_OPS_UNITS.join(", ")
            )
        })
}

fn exec_service_status(args_json: &str) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let units: Vec<&'static str> = match parsed.field("unit").and_then(Json::as_str) {
        Some(raw) if !raw.trim().is_empty() => match validate_ops_unit(raw) {
            Ok(u) => vec![u],
            Err(msg) => return (json_error(&msg), false, false),
        },
        _ => ALLOWED_OPS_UNITS.to_vec(),
    };

    let sysctl = PathBuf::from("/usr/bin/systemctl");
    let bin = if sysctl.is_file() {
        sysctl
    } else {
        PathBuf::from("systemctl")
    };
    let mut out = String::from("{\"ok\":true,\"units\":[");
    for (idx, unit) in units.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let svc = format!("{unit}.service");
        let props = run_host_cli_bounded(
            &bin,
            &[
                "--user",
                "show",
                &svc,
                "--property=LoadState,ActiveState,SubState,MainPID,MemoryCurrent",
                "--no-pager",
            ],
            2_000,
            16_384,
        );
        out.push_str("{\"unit\":");
        push_json_escaped(&mut out, unit);
        if let Some(body) = props {
            let mut kv: BTreeMap<&str, &str> = BTreeMap::new();
            for line in body.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    kv.insert(k.trim(), v.trim());
                }
            }
            for (json_k, prop_k) in [
                ("load_state", "LoadState"),
                ("active_state", "ActiveState"),
                ("sub_state", "SubState"),
            ] {
                let val = kv.get(prop_k).copied().unwrap_or("unknown");
                out.push_str(&format!(",\"{json_k}\":"));
                push_json_escaped(&mut out, val);
            }
            let pid_str = kv
                .get("MainPID")
                .and_then(|v| v.parse::<u64>().ok())
                .map_or_else(|| String::from("null"), |n| n.to_string());
            let mem_str = kv
                .get("MemoryCurrent")
                .and_then(|v| v.parse::<u64>().ok())
                .map_or_else(|| String::from("null"), |n| n.to_string());
            out.push_str(&format!(
                ",\"main_pid\":{pid_str},\"memory_bytes\":{mem_str}}}"
            ));
        } else {
            out.push_str(",\"load_state\":\"unavailable\",\"active_state\":\"unknown\",\"sub_state\":\"unknown\",\"main_pid\":0,\"memory_bytes\":0}");
        }
    }
    out.push_str("]}");
    (out, true, false)
}

fn exec_journal_tail(args_json: &str) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let Some(raw_unit) = parsed.field("unit").and_then(Json::as_str) else {
        return (json_error("missing required `unit` field"), false, true);
    };
    let unit = match validate_ops_unit(raw_unit) {
        Ok(u) => u,
        Err(msg) => return (json_error(&msg), false, false),
    };
    let lines_cap = parsed
        .field("lines")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(30)
        .clamp(1, 100);
    let n_str = lines_cap.to_string();
    let svc = format!("{unit}.service");
    let jctl = PathBuf::from("/usr/bin/journalctl");
    let bin = if jctl.is_file() {
        jctl
    } else {
        PathBuf::from("journalctl")
    };
    let Some(raw_out) = run_host_cli_bounded(
        &bin,
        &[
            "--user",
            "-u",
            &svc,
            "-n",
            &n_str,
            "--no-pager",
            "-o",
            "short-iso",
        ],
        2_000,
        32_768,
    ) else {
        return (
            json_error("journalctl unavailable or timed out"),
            false,
            false,
        );
    };
    let mut out = String::from("{\"ok\":true,\"unit\":");
    push_json_escaped(&mut out, unit);
    out.push_str(&format!(",\"requested_lines\":{lines_cap},\"lines\":["));
    for (idx, line) in raw_out.lines().take(lines_cap as usize).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let redacted = redact_host_secrets(line);
        push_json_escaped(&mut out, &redacted);
    }
    out.push_str("]}");
    (out, true, false)
}

/// Scans `<repo>/.hexcore/realms_canon.jsonl` across confined repos and ranks hits by token overlap.
///
/// Time complexity: `O(L * T + L log L)` over lines `L` and query tokens `T`.
/// Space complexity: `O(limit)` bounded returned hits.
pub(crate) fn search_local_realms_canon(
    repos: &BTreeMap<String, PathBuf>,
    query: &str,
    limit: usize,
) -> Vec<LocalCanonHit> {
    if limit == 0 {
        return Vec::new();
    }
    let tokens = query_rank_tokens(query, None);
    let needle = query.trim().to_ascii_lowercase();
    let mut scored: Vec<(usize, Option<u64>, LocalCanonHit)> = Vec::new();
    for (alias, root) in repos {
        let canon = root.join(".hexcore/realms_canon.jsonl");
        let Ok(body) = std::fs::read_to_string(&canon) else {
            continue;
        };
        for line in body.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('{') {
                continue;
            }
            let Ok(obj) = Json::parse(trimmed) else {
                continue;
            };
            let sf = |k: &str, def: &str| {
                obj.field(k)
                    .and_then(Json::as_str)
                    .unwrap_or(def)
                    .to_owned()
            };
            let subject = sf("subject", "");
            let predicate = sf("predicate", "excerpt");
            let object = sf("object", "");
            let source_url = sf("source_url", "");
            let tier = sf("tier", "SecondaryWeb");
            let doc_sha256 = sf("doc_sha256", "");
            let recorded_at = obj
                .field("observed_at")
                .or_else(|| obj.field("valid_from"))
                .or_else(|| obj.field("recorded_at"))
                .and_then(Json::as_u64_lenient);
            let hay = format!("{subject} {predicate} {object} {source_url}").to_ascii_lowercase();
            let score = if tokens.is_empty() {
                usize::from(needle.is_empty() || hay.contains(&needle))
            } else {
                tokens.iter().filter(|t| hay.contains(t.as_str())).count()
            };
            if score == 0 {
                continue;
            }
            scored.push((
                score,
                recorded_at,
                LocalCanonHit {
                    repo: alias.clone(),
                    subject,
                    predicate,
                    object,
                    source_url,
                    tier,
                    doc_sha256,
                    recorded_at,
                },
            ));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    scored.into_iter().take(limit).map(|(_, _, h)| h).collect()
}

/// Appends JSON-encoded `local_canon_hits` array fields to an open JSON object buffer.
pub(crate) fn push_canon_hits_json(out: &mut String, hits: &[LocalCanonHit]) {
    out.push_str(",\"canon_count\":");
    out.push_str(&hits.len().to_string());
    out.push_str(",\"local_canon_hits\":[");
    for (idx, h) in hits.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"repo\":");
        push_json_escaped(out, &h.repo);
        out.push_str(",\"subject\":");
        push_json_escaped(out, &h.subject);
        out.push_str(",\"predicate\":");
        push_json_escaped(out, &h.predicate);
        out.push_str(",\"object\":");
        push_json_escaped(out, &h.object);
        out.push_str(",\"source_url\":");
        push_json_escaped(out, &h.source_url);
        out.push_str(",\"tier\":");
        push_json_escaped(out, &h.tier);
        out.push_str(",\"doc_sha256\":");
        push_json_escaped(out, &h.doc_sha256);
        match h.recorded_at {
            Some(ts) => out.push_str(&format!(",\"recorded_at\":{ts}}}")),
            None => out.push_str(",\"recorded_at\":null}"),
        }
    }
    out.push(']');
}
