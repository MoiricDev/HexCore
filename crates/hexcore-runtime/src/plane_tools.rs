#![forbid(unsafe_code)]

//! Sovereign plane query & Moirai routing tools (`realms_query`, `hephaestus_status`,
//! `fabric_signals`, `acumen_status`, `moirai_route`) registered in the default
//! `W16-H2` toolbelt.
//!
//! Strictly model-agnostic (`xtask arch` rule compliant) and never prints or
//! forwards raw secrets.
//!
//! Time complexity: `O(1)` for local routing & bounded probe dispatch (`<= 256 KiB`).
//! Space complexity: `O(B_out)` bounded probe responses.

use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};

use hexcore_kernel::json::{Json, push_json_escaped};

use crate::platonic::{PlatonicWarrantStatus, assess_platonic_handoff};
use crate::workspace_tools::json_error;

/// Dispatches `realms_query`, `hephaestus_status`, `fabric_signals`, `acumen_status`,
/// and `moirai_route` (`W16-H2`).
pub fn exec_plane_tool(
    name: &str,
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
) -> Option<(String, bool, bool)> {
    match name {
        "realms_query" => Some(exec_realms_query(args_json, repos)),
        "hephaestus_status" => Some(exec_hephaestus_status(args_json, repos)),
        "fabric_signals" => Some(exec_fabric_signals(args_json)),
        "acumen_status" => Some(exec_acumen_status(args_json)),
        "moirai_route" => Some(exec_moirai_route(args_json)),
        _ => None,
    }
}

fn find_local_bin(name: &str) -> Option<PathBuf> {
    if let Ok(home) = env::var("HOME") {
        let candidate = PathBuf::from(home).join(".local/bin").join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn exec_realms_query(args_json: &str, repos: &BTreeMap<String, PathBuf>) -> (String, bool, bool) {
    let bin = find_local_bin("realms");
    exec_realms_query_with_bin(bin.as_deref(), args_json, repos)
}

/// Executes `realms_query` using an explicit `realms` binary path (or confined vault fallback
/// when `bin` is `None`). Exposed for deterministic offline verification (`O(1)` dispatch).
pub fn exec_realms_query_with_bin(
    bin: Option<&Path>,
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let query = parsed
        .field("query")
        .and_then(Json::as_str)
        .unwrap_or("")
        .trim();
    let visibility = parsed
        .field("visibility")
        .and_then(Json::as_str)
        .unwrap_or("public");
    if visibility.eq_ignore_ascii_case("private")
        && parsed.field("allow_private").and_then(Json::as_bool) != Some(true)
    {
        return (
            json_error("private Realms query requires explicit `allow_private: true`"),
            false,
            false,
        );
    }

    let limit = parsed
        .field("limit")
        .and_then(Json::as_u64_lenient)
        .map_or(8usize, |n| (n as usize).clamp(1, 25));
    let local_canon = crate::ops_tools::search_local_realms_canon(repos, query, limit);
    let resolved_bin = bin.map(|b| {
        if !b.exists()
            && matches!(b.parent().and_then(Path::to_str), Some("/bin" | "/usr/bin"))
            && let Some(name) = b.file_name()
        {
            Path::new(name)
        } else {
            b
        }
    });
    if let Some(bin) = resolved_bin
        && let Some(text) = crate::shell_tools::run_host_cli_bounded(
            bin,
            &["claim", "search", "--query", query],
            5_000,
            262_144,
        )
    {
        let trimmed = text.trim();
        let mut json = String::from("{\"ok\":true,\"source\":\"realms-cli\",\"query\":");
        push_json_escaped(&mut json, query);
        json.push_str(",\"visibility\":");
        push_json_escaped(&mut json, visibility);
        json.push_str(",\"results\":");
        if let Ok(cli_obj) = Json::parse(trimmed)
            && (trimmed.starts_with('{') || trimmed.starts_with('['))
        {
            json.push_str(trimmed);
            let empty_assertions = cli_obj
                .field("assertions")
                .and_then(Json::as_array)
                .is_some_and(<[_]>::is_empty);
            if empty_assertions && !local_canon.is_empty() {
                crate::ops_tools::push_canon_hits_json(&mut json, &local_canon);
            }
        } else {
            push_json_escaped(&mut json, trimmed);
        }
        json.push('}');
        return (json, true, false);
    }

    // Offline fallback: scan `.hexcore/realms_canon.jsonl` plus vault/ and playbooks/ inside confined repos.
    let mut hits = Vec::new();
    let needle = query.to_ascii_lowercase();
    for (alias, root) in repos {
        for sub in ["playbooks", "vault"] {
            let dir = root.join(sub);
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_file()
                        && let Ok(body) = std::fs::read_to_string(&p)
                        && (needle.is_empty() || body.to_ascii_lowercase().contains(&needle))
                    {
                        let rel = format!("{alias}:{sub}/{}", entry.file_name().to_string_lossy());
                        hits.push((rel, body.lines().next().unwrap_or("").to_owned()));
                    }
                }
            }
        }
    }
    let mut out = String::from("{\"ok\":true,\"source\":\"confined-vault\",\"query\":");
    push_json_escaped(&mut out, query);
    out.push_str(",\"hits\":[");
    for (idx, (path, preview)) in hits.iter().take(limit).enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"path\":");
        push_json_escaped(&mut out, path);
        out.push_str(",\"preview\":");
        push_json_escaped(&mut out, preview);
        out.push('}');
    }
    out.push(']');
    crate::ops_tools::push_canon_hits_json(&mut out, &local_canon);
    out.push('}');
    (out, true, false)
}

fn exec_hephaestus_status(
    args_json: &str,
    repos: &BTreeMap<String, PathBuf>,
) -> (String, bool, bool) {
    let Ok(_parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let bin_available = find_local_bin("hephaestus").is_some();
    let mut repos_json = Vec::new();
    for (alias, root) in repos {
        let has_jj = root.join(".jj").is_dir();
        let has_git = root.join(".git").is_dir();
        let has_vault = root.join("vault").is_dir();
        let mut entry = String::from("{\"alias\":");
        push_json_escaped(&mut entry, alias);
        entry.push_str(&format!(
            ",\"jj\":{has_jj},\"git\":{has_git},\"private_vault\":{has_vault}}}"
        ));
        repos_json.push(entry);
    }
    let out = format!(
        "{{\"ok\":true,\"hephaestus_cli_present\":{bin_available},\"custody\":\"blake3-cas+ltx1\",\"repos\":[{}]}}",
        repos_json.join(",")
    );
    (out, true, false)
}

fn exec_fabric_signals(args_json: &str) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let signal = parsed
        .field("signal")
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("progress");
    let sock_arg = parsed.field("socket").and_then(Json::as_str);
    let sock_path = telemetry_fabrico11y::resolve_spindle_socket(sock_arg);
    let socket_live = sock_path.as_deref().is_some_and(Path::exists);
    let xdg_rt = env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let daemon_live = xdg_rt
        .as_deref()
        .is_some_and(|d| d.join("fabrico11y/daemon.sock").exists());
    let ingest_live = xdg_rt
        .as_deref()
        .is_some_and(|d| d.join("fabrico11y/ingest.sock").exists());
    let mut out = String::from("{\"ok\":true,\"signal\":");
    push_json_escaped(&mut out, signal);
    out.push_str(&format!(
        ",\"spindle_socket_live\":{socket_live},\"daemon_sock_live\":{daemon_live},\"ingest_sock_live\":{ingest_live}"
    ));
    if let Some(p) = sock_path {
        out.push_str(",\"socket\":");
        push_json_escaped(&mut out, &p.to_string_lossy());
    }
    if let Some(bin) = find_local_bin("fabric-query") {
        out.push_str(",\"fabric_query_bin\":");
        push_json_escaped(&mut out, &bin.to_string_lossy());
        if matches!(signal, "progress" | "capabilities") {
            let qres = crate::shell_tools::run_host_cli_bounded(&bin, &[signal], 2_000, 65_536);
            out.push_str(&format!(",\"query_ok\":{}", qres.is_some()));
            if let Some(text) = qres {
                let trimmed = text.trim();
                out.push_str(",\"query_output\":");
                if Json::parse(trimmed).is_ok() && trimmed.starts_with('{') {
                    out.push_str(trimmed);
                } else {
                    push_json_escaped(&mut out, trimmed);
                }
            }
        }
    }
    out.push_str(",\"signal_contract\":\"tier0-5x3-no-mean-latency\"}");
    (out, true, false)
}

fn exec_acumen_status(args_json: &str) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let env_endpoint = env::var("ACUMEN_ENDPOINT").ok();
    let endpoint = parsed
        .field("endpoint")
        .and_then(Json::as_str)
        .or(env_endpoint.as_deref())
        .unwrap_or("http://127.0.0.1:8090");
    let sock_live = env::var_os("ACUMEN_SOCKET")
        .filter(|v| !v.is_empty())
        .is_some_and(|p| Path::new(&p).exists());
    let parsed_ep = match llm_acumen::validate_mesh_http_endpoint(endpoint) {
        Ok(ep) => ep,
        Err(err) => {
            let mut out = String::from("{\"ok\":false,\"reachable\":false,\"endpoint\":");
            push_json_escaped(&mut out, endpoint);
            out.push_str(",\"error\":");
            push_json_escaped(&mut out, &format!("{err:?}"));
            out.push('}');
            return (out, false, false);
        }
    };
    match llm_acumen::http_dev::verify_edge_status(&parsed_ep, None, 1_500) {
        Ok(report) => {
            let mut out = String::from("{\"ok\":true,\"reachable\":true,\"endpoint\":");
            push_json_escaped(&mut out, endpoint);
            out.push_str(",\"appliance_state\":");
            push_json_escaped(&mut out, &report.appliance_state);
            out.push_str(&format!(
                ",\"socket_live\":{sock_live},\"vram_used_mib\":{},\"vram_total_mib\":{},\"ram_used_mib\":{}}}",
                report.t0_vram_used_mib, report.t0_vram_total_mib, report.t1_ram_used_mib
            ));
            (out, true, false)
        }
        Err(err) => {
            let mut out = String::from("{\"ok\":false,\"reachable\":false,\"endpoint\":");
            push_json_escaped(&mut out, endpoint);
            out.push_str(&format!(",\"socket_live\":{sock_live},\"error\":"));
            push_json_escaped(&mut out, &format!("{err:?}"));
            out.push('}');
            (out, false, false)
        }
    }
}

fn exec_moirai_route(args_json: &str) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let summary = parsed
        .field("task_summary")
        .or_else(|| parsed.field("task_kind"))
        .and_then(Json::as_str)
        .unwrap_or("");
    let score = extract_f64(parsed.field("complexity_score")).unwrap_or(0.45);
    let residual_ratio = extract_f64(parsed.field("residual_ratio"))
        .or_else(|| extract_f64(parsed.field("orthogonal_residual")))
        .or_else(|| extract_f64(parsed.field("cosine_sim")).map(|c| (1.0 - c).clamp(0.0, 1.0)))
        .unwrap_or(0.18);
    let tau_warrant = extract_f64(parsed.field("tau_warrant")).unwrap_or(0.45);
    let tau_low = 0.35_f64;
    let tau_high = 0.68_f64;

    let warrant = assess_platonic_handoff(residual_ratio, tau_warrant);
    let indeterminate = warrant.status == PlatonicWarrantStatus::Indeterminate;
    let (target_endpoint, band) = if indeterminate || score >= tau_high {
        ("endpoint:escalated-deliberative", "escalate")
    } else if score < tau_low {
        ("endpoint:local-edge", "local")
    } else {
        ("endpoint:two-band-hysteresis", "draft_and_verify")
    };

    let mut out = String::from("{\"ok\":true,\"target\":");
    push_json_escaped(&mut out, target_endpoint);
    out.push_str(",\"band\":");
    push_json_escaped(&mut out, band);
    out.push_str(&format!(
        ",\"complexity_score\":{score:.4},\"tau_low\":{tau_low:.2},\"tau_high\":{tau_high:.2},\"residual_ratio\":{residual_ratio:.4},\"tau_warrant\":{tau_warrant:.4},\"indeterminate\":{},\"fallback_full_text\":{},\"reason\":",
        indeterminate, warrant.fallback_full_text
    ));
    push_json_escaped(&mut out, &warrant.reason);
    if !summary.is_empty() {
        out.push_str(",\"task_summary\":");
        push_json_escaped(&mut out, summary);
    }
    out.push('}');
    (out, true, false)
}

fn extract_f64(val: Option<&Json>) -> Option<f64> {
    match val? {
        Json::Float(f) => Some(*f),
        Json::Uint(u) => Some(*u as f64),
        Json::Int(i) => Some(*i as f64),
        Json::Str(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}
