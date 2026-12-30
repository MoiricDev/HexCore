//! Zero-dependency mechanical sprawl ratchets, port-contract purity checks,
//! non-test module/CLI/capability reachability gates, and ELF64 symbol verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Maximum raw line count allowed for any newly created `.rs` source file outside `hexcore-ports`.
pub const NEW_FILE_MAX_RAW_LINES: usize = 350;
/// Maximum raw line count allowed for any newly created `.rs` contract file inside `hexcore-ports`.
pub const NEW_PORT_FILE_MAX_RAW_LINES: usize = 200;
/// Line-reduction delta requiring `cargo xtask arch --tighten-baseline` to ratify reclaimed budget.
pub const RATCHET_AUTO_DECAY_DELTA: usize = 25;
/// Maximum line count allowed for `AGENTS.md` to protect Zone 1 prompt budget.
pub const AGENTS_MD_MAX_LINES: usize = 150;

const ERROR_MASK_PATTERNS: &[&str] = &[
    "#[allow(",
    "let _ =",
    ".unwrap_or(0)",
    ".unwrap_or_default()",
    "Err(_) => 0",
];

const NET_SOCKET_PATTERNS: &[&str] = &["TcpStream", "TcpListener", "UdpSocket", "ureq::"];
const UDS_SOCKET_PATTERNS: &[&str] = &["UnixStream", "UnixListener"];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileWatermark {
    pub max_lines: usize,
    pub max_masks: usize,
    pub max_loops: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RatchetManifest {
    pub ports_total_non_test_max: usize,
    pub frozen_cli_modes: BTreeSet<String>,
    pub quarantined_runtime_modules: BTreeSet<String>,
    pub network_capable_adapters: BTreeSet<String>,
    pub uds_only_adapters: BTreeSet<String>,
    pub files: BTreeMap<String, FileWatermark>,
}

/// Runs all closed-world swarm anti-gaming checks (`cargo xtask arch [--tighten-baseline]`).
pub fn verify_all_swarm_gates(root: &Path, tighten_baseline: bool) -> Result<String, String> {
    verify_context_hygiene(root)?;
    let ratchet_path = root.join("xtask/RATCHET.toml");
    let observed = observe_workspace_watermarks(root)?;

    let manifest = if tighten_baseline {
        if ratchet_path.is_file() {
            let existing_raw = fs::read_to_string(&ratchet_path)
                .map_err(|e| format!("failed to read {}: {e}", ratchet_path.display()))?;
            let existing = parse_ratchet_toml(&existing_raw)?;
            // Enforce strict monotonicity: `--tighten-baseline` may only lower watermarks, never raise them.
            verify_sprawl_ratchet_against(&observed, &existing, true)?;
            verify_ports_purity_against(root, &observed, &existing)?;
            let tightened = build_tightened_manifest_from(root, &existing, &observed)?;
            fs::write(&ratchet_path, encode_ratchet_toml(&tightened))
                .map_err(|e| format!("failed to write {}: {e}", ratchet_path.display()))?;
            tightened
        } else {
            let initial = build_tightened_manifest(root, &observed)?;
            fs::write(&ratchet_path, encode_ratchet_toml(&initial))
                .map_err(|e| format!("failed to write {}: {e}", ratchet_path.display()))?;
            initial
        }
    } else {
        let raw = fs::read_to_string(&ratchet_path).map_err(|e| {
            format!(
                "missing or unreadable {} ({e}); run `cargo xtask arch --tighten-baseline`",
                ratchet_path.display()
            )
        })?;
        parse_ratchet_toml(&raw)?
    };

    verify_sprawl_ratchet_against(&observed, &manifest, tighten_baseline)?;
    verify_ports_purity_against(root, &observed, &manifest)?;
    verify_live_reachability_and_capabilities(root, &manifest)?;
    let binary_note = verify_compiled_binary_symbols_if_present(root)?;

    Ok(format!(
        "sprawl ratchet ({} src files, ports non-test SLOC <= {}), frozen CliMode ({}), socket capability lock, and {binary_note}",
        observed.files.len(),
        manifest.ports_total_non_test_max,
        manifest.frozen_cli_modes.len(),
    ))
}

/// Verifies `AGENTS.md` (`<= 150` lines + Rule #8 rewrite), `CLAUDE.md` (`@AGENTS.md` pointer),
/// and `.agents/skills/swarm-reaper/SKILL.md` oracle lock presence.
pub fn verify_context_hygiene(root: &Path) -> Result<(), String> {
    let agents_path = root.join("AGENTS.md");
    let agents = fs::read_to_string(&agents_path)
        .map_err(|e| format!("failed to read {}: {e}", agents_path.display()))?;
    let line_count = agents.lines().count();
    if line_count > AGENTS_MD_MAX_LINES {
        return Err(format!(
            "context bloat violation: `AGENTS.md` has {line_count} lines (max {AGENTS_MD_MAX_LINES})"
        ));
    }
    if !agents.contains("Boring Linear Rust") {
        return Err(String::from(
            "governance violation: `AGENTS.md` Rule #8 must enforce `Boring Linear Rust`",
        ));
    }

    let claude_path = root.join("CLAUDE.md");
    let claude = fs::read_to_string(&claude_path)
        .map_err(|e| format!("failed to read {}: {e}", claude_path.display()))?;
    if claude.trim() != "@AGENTS.md" {
        return Err(String::from(
            "context drift violation: `CLAUDE.md` must contain strictly `@AGENTS.md`",
        ));
    }

    let reaper_path = root.join(".agents/skills/swarm-reaper/SKILL.md");
    let reaper = fs::read_to_string(&reaper_path)
        .map_err(|e| format!("failed to read {}: {e}", reaper_path.display()))?;
    if !reaper.contains("strictly read-only") {
        return Err(String::from(
            "governance violation: `.agents/skills/swarm-reaper/SKILL.md` must enforce read-only test/xtask oracle lock",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
struct ObservedWorkspace {
    ports_total_non_test_lines: usize,
    files: BTreeMap<String, FileWatermark>,
}

fn observe_workspace_watermarks(root: &Path) -> Result<ObservedWorkspace, String> {
    let mut rs_files = Vec::new();
    for top in ["crates", "adapters"] {
        let dir = root.join(top);
        if dir.is_dir() {
            collect_src_rs_files(&dir, &mut rs_files)?;
        }
    }
    let mut obs = ObservedWorkspace::default();
    for path in rs_files {
        let rel = normalize_rel(root, &path);
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read `{rel}` for ratchet scan: {e}"))?;
        let scrubbed_full = scrub_comments_and_strings(&raw);
        let non_test_scrubbed = strip_cfg_test_blocks(&scrubbed_full);
        let non_test_lines = non_test_scrubbed.lines().count();
        let masks = count_error_masks(&non_test_scrubbed);
        let loops = count_loop_keywords(&non_test_scrubbed);
        if rel.starts_with("crates/hexcore-ports/src/") {
            let sloc = non_test_scrubbed
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count();
            obs.ports_total_non_test_lines = obs.ports_total_non_test_lines.saturating_add(sloc);
        }
        obs.files.insert(
            rel,
            FileWatermark {
                max_lines: non_test_lines,
                max_masks: masks,
                max_loops: loops,
            },
        );
    }
    Ok(obs)
}

fn build_tightened_manifest(
    root: &Path,
    observed: &ObservedWorkspace,
) -> Result<RatchetManifest, String> {
    let cli_rs = fs::read_to_string(root.join("crates/hexcore-cli/src/cli.rs"))
        .map_err(|e| format!("failed to read cli.rs: {e}"))?;
    let frozen_cli_modes = extract_cli_mode_variants(&cli_rs)?;
    let quarantined_runtime_modules = BTreeSet::new();
    let network_capable_adapters = BTreeSet::from([
        String::from("llm-acumen"),
        String::from("llm-openai-compat"),
        String::from("telemetry-fabrico11y"),
        String::from("web-knowledge"),
    ]);
    let uds_only_adapters = BTreeSet::from([String::from("surface-http")]);
    Ok(RatchetManifest {
        ports_total_non_test_max: observed.ports_total_non_test_lines,
        frozen_cli_modes,
        quarantined_runtime_modules,
        network_capable_adapters,
        uds_only_adapters,
        files: observed.files.clone(),
    })
}

fn build_tightened_manifest_from(
    root: &Path,
    existing: &RatchetManifest,
    observed: &ObservedWorkspace,
) -> Result<RatchetManifest, String> {
    let frozen_cli_modes = {
        let cli_path = root.join("crates/hexcore-cli/src/cli.rs");
        if cli_path.is_file() {
            let cli_rs = fs::read_to_string(&cli_path)
                .map_err(|e| format!("failed to read {}: {e}", cli_path.display()))?;
            let actual = extract_cli_mode_variants(&cli_rs)?;
            let added: Vec<_> = actual.difference(&existing.frozen_cli_modes).collect();
            if !added.is_empty() {
                return Err(format!(
                    "frozen CliMode violation during `--tighten-baseline`: cannot add new CliMode variants {added:?}"
                ));
            }
            actual
        } else {
            existing.frozen_cli_modes.clone()
        }
    };
    let quarantined_runtime_modules = {
        let rt_lib = root.join("crates/hexcore-runtime/src/lib.rs");
        if rt_lib.is_file() {
            let rt_text = fs::read_to_string(&rt_lib)
                .map_err(|e| format!("failed to read {}: {e}", rt_lib.display()))?;
            let non_test = strip_cfg_test_blocks(&scrub_comments_and_strings(&rt_text));
            let declared: BTreeSet<String> = extract_declared_modules(&non_test, true)
                .into_iter()
                .collect();
            let live_corpus = collect_runtime_live_corpus(root);
            let reexports = extract_pub_use_reexports(&non_test);
            existing
                .quarantined_runtime_modules
                .iter()
                .filter(|m| {
                    declared.contains(*m)
                        && !live_corpus.contains(m.as_str())
                        && !reexports.get(*m).is_some_and(|syms| {
                            syms.iter().any(|sym| live_corpus.contains(sym.as_str()))
                        })
                })
                .cloned()
                .collect()
        } else {
            existing.quarantined_runtime_modules.clone()
        }
    };
    let mut files = BTreeMap::new();
    for (rel, cur) in &observed.files {
        let cap = if rel.starts_with("crates/hexcore-ports/src/") {
            NEW_PORT_FILE_MAX_RAW_LINES
        } else {
            NEW_FILE_MAX_RAW_LINES
        };
        let next = match existing.files.get(rel) {
            Some(prev) => FileWatermark {
                max_lines: cur.max_lines.min(prev.max_lines.max(cap)),
                max_masks: cur.max_masks.min(prev.max_masks),
                max_loops: if rel.starts_with("crates/hexcore-ports/src/") {
                    cur.max_loops.min(prev.max_loops)
                } else {
                    cur.max_loops
                },
            },
            None => *cur,
        };
        files.insert(rel.clone(), next);
    }
    Ok(RatchetManifest {
        ports_total_non_test_max: observed
            .ports_total_non_test_lines
            .min(existing.ports_total_non_test_max),
        frozen_cli_modes,
        quarantined_runtime_modules,
        network_capable_adapters: existing.network_capable_adapters.clone(),
        uds_only_adapters: existing.uds_only_adapters.clone(),
        files,
    })
}

fn verify_sprawl_ratchet_against(
    observed: &ObservedWorkspace,
    manifest: &RatchetManifest,
    tighten_baseline: bool,
) -> Result<(), String> {
    for (rel, cur) in &observed.files {
        let is_port = rel.starts_with("crates/hexcore-ports/src/");
        let cap = if is_port {
            NEW_PORT_FILE_MAX_RAW_LINES
        } else {
            NEW_FILE_MAX_RAW_LINES
        };
        match manifest.files.get(rel) {
            None => {
                if cur.max_lines > cap {
                    return Err(format!(
                        "sprawl ratchet violation: new file `{rel}` has {} non-test lines (max {cap})",
                        cur.max_lines
                    ));
                }
                if cur.max_masks > 0 {
                    return Err(format!(
                        "error-masking ratchet violation: new file `{rel}` introduces {} forbidden mask pattern(s) (`#[allow(`, `let _ =`, `.unwrap_or(0)`, `.unwrap_or_default()`, `Err(_) => 0`)",
                        cur.max_masks
                    ));
                }
            }
            Some(bound) => {
                let effective_max_lines = bound.max_lines.max(cap);
                if cur.max_lines > effective_max_lines {
                    return Err(format!(
                        "sprawl ratchet violation: `{rel}` grew from {} to {} non-test lines (ceiling {effective_max_lines}; split or simplify below watermark)",
                        bound.max_lines, cur.max_lines
                    ));
                }
                if cur.max_masks > bound.max_masks {
                    return Err(format!(
                        "error-masking ratchet violation: `{rel}` increased mask patterns from {} to {}",
                        bound.max_masks, cur.max_masks
                    ));
                }
                if !tighten_baseline
                    && bound.max_lines > cap
                    && bound.max_lines.saturating_sub(cur.max_lines.max(cap))
                        >= RATCHET_AUTO_DECAY_DELTA
                {
                    return Err(format!(
                        "ratchet auto-decay required: `{rel}` shrank from {} to {} non-test lines (>= {RATCHET_AUTO_DECAY_DELTA}); run `cargo xtask arch --tighten-baseline` to lock in the lower watermark",
                        bound.max_lines, cur.max_lines
                    ));
                }
            }
        }
    }
    Ok(())
}

fn verify_ports_purity_against(
    _root: &Path,
    observed: &ObservedWorkspace,
    manifest: &RatchetManifest,
) -> Result<(), String> {
    if observed.ports_total_non_test_lines > manifest.ports_total_non_test_max {
        return Err(format!(
            "ports crate-wide SLOC cap exceeded: `crates/hexcore-ports/src` has {} non-test SLOC (max {}) — horizontal file-sharding in ports is forbidden",
            observed.ports_total_non_test_lines, manifest.ports_total_non_test_max
        ));
    }
    for (rel, cur) in &observed.files {
        if !rel.starts_with("crates/hexcore-ports/src/") {
            continue;
        }
        match manifest.files.get(rel) {
            None => {
                if cur.max_loops > 0 {
                    return Err(format!(
                        "port purity violation: new port contract `{rel}` contains {} runtime loop(s) (`for`/`while`/`loop`); port files must define pure traits and data contracts only",
                        cur.max_loops
                    ));
                }
            }
            Some(bound) => {
                if cur.max_loops > bound.max_loops {
                    return Err(format!(
                        "port purity violation: `{rel}` added runtime loop control flow ({} > {}) in `hexcore-ports`",
                        cur.max_loops, bound.max_loops
                    ));
                }
            }
        }
    }
    Ok(())
}

pub fn verify_live_reachability_and_capabilities(
    root: &Path,
    manifest: &RatchetManifest,
) -> Result<(), String> {
    // 1. Frozen CliMode variant lock (prevents parallel swarm subcommand islands).
    let cli_path = root.join("crates/hexcore-cli/src/cli.rs");
    if cli_path.is_file() {
        let cli_src = fs::read_to_string(&cli_path)
            .map_err(|e| format!("failed to read {}: {e}", cli_path.display()))?;
        let actual_modes = extract_cli_mode_variants(&cli_src)?;
        if actual_modes != manifest.frozen_cli_modes {
            let added: Vec<_> = actual_modes
                .difference(&manifest.frozen_cli_modes)
                .collect();
            let removed: Vec<_> = manifest
                .frozen_cli_modes
                .difference(&actual_modes)
                .collect();
            return Err(format!(
                "frozen CliMode violation in `crates/hexcore-cli/src/cli.rs`: added={added:?}, removed={removed:?} (route new features through PersistentSession / ControlCommand rather than standalone CLI subcommands)"
            ));
        }
    }

    // 2. Non-test crate module tree reachability (zero orphan or test-only `src/*.rs` files).
    for top in ["crates", "adapters"] {
        let top_dir = root.join(top);
        if !top_dir.is_dir() {
            continue;
        }
        let entries =
            fs::read_dir(&top_dir).map_err(|e| format!("read_dir {}: {e}", top_dir.display()))?;
        for entry in entries.flatten() {
            let crate_dir = entry.path();
            let src_dir = crate_dir.join("src");
            if !src_dir.is_dir() {
                continue;
            }
            verify_crate_non_test_module_tree(root, &src_dir)?;
        }
    }

    // 3. Runtime public module live call-path check (blocks dark runtime theater modules).
    let rt_lib = root.join("crates/hexcore-runtime/src/lib.rs");
    if rt_lib.is_file() {
        let rt_lib_text =
            fs::read_to_string(&rt_lib).map_err(|e| format!("read {}: {e}", rt_lib.display()))?;
        let non_test_rt_lib = strip_cfg_test_blocks(&scrub_comments_and_strings(&rt_lib_text));
        let live_corpus = collect_runtime_live_corpus(root);
        let reexports = extract_pub_use_reexports(&non_test_rt_lib);
        for pub_mod in extract_declared_modules(&non_test_rt_lib, true) {
            if manifest.quarantined_runtime_modules.contains(&pub_mod) {
                continue;
            }
            let direct = live_corpus.contains(&pub_mod);
            let via_reexport = reexports
                .get(&pub_mod)
                .is_some_and(|syms| syms.iter().any(|sym| live_corpus.contains(sym.as_str())));
            if !(direct || via_reexport) {
                return Err(format!(
                    "live reachability violation: `hexcore-runtime` module `{pub_mod}` is not referenced from `PersistentSession`, `InteractiveSurfaceDriver`, or non-walkthrough `hexcore-cli` production paths"
                ));
            }
        }
    }

    // 4. Adapter ambient socket / HTTP capability allowlist (split NET vs UDS-only).
    let adapters_dir = root.join("adapters");
    if adapters_dir.is_dir() {
        let entries = fs::read_dir(&adapters_dir)
            .map_err(|e| format!("read_dir {}: {e}", adapters_dir.display()))?;
        for entry in entries.flatten() {
            let adapter_path = entry.path();
            if !adapter_path.is_dir() {
                continue;
            }
            let adapter_name = adapter_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if manifest.network_capable_adapters.contains(adapter_name) {
                continue;
            }
            let uds_only = manifest.uds_only_adapters.contains(adapter_name);
            let src_dir = adapter_path.join("src");
            if !src_dir.is_dir() {
                continue;
            }
            let mut files = Vec::new();
            collect_src_rs_files(&adapter_path, &mut files)?;
            for f in files {
                let rel = normalize_rel(root, &f);
                let body = fs::read_to_string(&f).map_err(|e| format!("read `{rel}`: {e}"))?;
                let scrubbed = strip_cfg_test_blocks(&scrub_comments_and_strings(&body));
                for pat in NET_SOCKET_PATTERNS {
                    if scrubbed.contains(pat) {
                        return Err(format!(
                            "capability authority violation: adapter `{adapter_name}` (`{rel}`) references `{pat}` outside `network_capable_adapters` allowlist"
                        ));
                    }
                }
                if !uds_only {
                    for pat in UDS_SOCKET_PATTERNS {
                        if scrubbed.contains(pat) {
                            return Err(format!(
                                "capability authority violation: adapter `{adapter_name}` (`{rel}`) references `{pat}` outside `uds_only_adapters`/`network_capable_adapters` allowlists"
                            ));
                        }
                    }
                }
            }
        }
    }

    // 5. M5 UDS-only, zero-WebAuthn, zero-v0-marker enforcement.
    verify_m5_uds_only_and_v0_removal(root)?;

    Ok(())
}

fn verify_m5_uds_only_and_v0_removal(root: &Path) -> Result<(), String> {
    for banned in [
        "crates/hexcore-ui",
        "adapters/surface-web",
        "adapters/surface-tui",
        "crates/hexcore-ports/src/visual.rs",
    ] {
        if root.join(banned).exists() {
            return Err(format!("M5 deletion violation: `{banned}` still exists"));
        }
    }
    for top in ["crates", "adapters"] {
        let top_dir = root.join(top);
        if !top_dir.is_dir() {
            continue;
        }
        let entries =
            fs::read_dir(&top_dir).map_err(|e| format!("read_dir {}: {e}", top_dir.display()))?;
        for entry in entries.flatten() {
            let crate_dir = entry.path();
            if !crate_dir.join("src").is_dir() {
                continue;
            }
            let mut files = Vec::new();
            collect_src_rs_files(&crate_dir, &mut files)?;
            for f in files {
                let rel = normalize_rel(root, &f);
                let raw = fs::read_to_string(&f).map_err(|e| format!("read `{rel}`: {e}"))?;
                let non_test = strip_cfg_test_blocks(&raw);
                let mut prod_code = String::new();
                for line in non_test.lines() {
                    if !line.trim_start().starts_with("//") {
                        prod_code.push_str(line);
                        prod_code.push('\n');
                    }
                }
                let lower = prod_code.to_ascii_lowercase();
                if lower.contains("webauthn") || prod_code.contains("PairingAuth") {
                    return Err(format!("M5 WebAuthn/pairing removal violation in `{rel}`"));
                }
                for marker in [
                    "\"submission_json\"",
                    "\\\"submission_json\\\"",
                    "\"error\":\"",
                ] {
                    if prod_code.contains(marker) {
                        return Err(format!(
                            "M5 v0 UDS marker violation (`{marker}`) in `{rel}`"
                        ));
                    }
                }
                if (rel.starts_with("crates/hexcore-ports/src/")
                    || rel.starts_with("crates/hexcore-protocol/src/")
                    || rel.starts_with("adapters/surface-http/src/"))
                    && prod_code.contains("\"mode\":")
                {
                    return Err(format!(
                        "M5 v0 UDS marker violation (`\"mode\":`) in `{rel}`"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn collect_runtime_live_corpus(root: &Path) -> String {
    let mut live_corpus = String::new();
    for live_rel in [
        "crates/hexcore-runtime/src/session/mod.rs",
        "crates/hexcore-runtime/src/session/driver.rs",
        "crates/hexcore-runtime/src/session/effects.rs",
        "crates/hexcore-runtime/src/session/epistemic.rs",
        "crates/hexcore-runtime/src/session/types.rs",
        "crates/hexcore-runtime/src/session/park.rs",
        "crates/hexcore-runtime/src/posture.rs",
        "crates/hexcore-runtime/src/transducer.rs",
        "crates/hexcore-runtime/src/surface_driver.rs",
        "crates/hexcore-runtime/src/substrate_driver.rs",
        "crates/hexcore-runtime/src/substrate_pool.rs",
        "crates/hexcore-runtime/src/substrate_turn.rs",
        "crates/hexcore-runtime/src/substrate_control.rs",
        "crates/hexcore-runtime/src/substrate_park.rs",
        "crates/hexcore-runtime/src/workspace_tools.rs",
        "crates/hexcore-cli/src/main.rs",
    ] {
        let p = root.join(live_rel);
        if let Ok(body) = fs::read_to_string(&p) {
            live_corpus.push_str(&strip_cfg_test_blocks(&scrub_comments_and_strings(&body)));
            live_corpus.push('\n');
        }
    }
    let cli_src_dir = root.join("crates/hexcore-cli/src");
    if let Ok(rd) = fs::read_dir(&cli_src_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if fname.ends_with(".rs")
                && !fname.contains("walkthrough")
                && fname != "main.rs"
                && let Ok(body) = fs::read_to_string(&p)
            {
                live_corpus.push_str(&strip_cfg_test_blocks(&scrub_comments_and_strings(&body)));
                live_corpus.push('\n');
            }
        }
    }
    live_corpus
}

fn verify_crate_non_test_module_tree(root: &Path, src_dir: &Path) -> Result<(), String> {
    let mut all_files = BTreeSet::new();
    let mut vec_files = Vec::new();
    collect_rs_under(src_dir, &mut vec_files)?;
    for f in vec_files {
        all_files.insert(f);
    }

    let mut queue = Vec::new();
    for root_name in ["lib.rs", "main.rs"] {
        let candidate = src_dir.join(root_name);
        if candidate.is_file() {
            queue.push(candidate);
        }
    }
    let bin_dir = src_dir.join("bin");
    if bin_dir.is_dir()
        && let Ok(rd) = fs::read_dir(&bin_dir)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                queue.push(p);
            }
        }
    }
    if queue.is_empty() {
        return Ok(());
    }

    let mut visited = BTreeSet::new();
    while let Some(cur) = queue.pop() {
        let canon = cur.clone();
        if !visited.insert(canon.clone()) {
            continue;
        }
        let body = fs::read_to_string(&canon)
            .map_err(|e| format!("read {}: {e}", normalize_rel(root, &canon)))?;
        let non_test = strip_cfg_test_blocks(&scrub_comments_and_strings(&body));
        let parent_dir = module_search_dir(&canon, src_dir);
        for sub in extract_declared_modules(&non_test, false) {
            let c1 = parent_dir.join(format!("{sub}.rs"));
            let c2 = parent_dir.join(&sub).join("mod.rs");
            if c1.is_file() {
                queue.push(c1);
            } else if c2.is_file() {
                queue.push(c2);
            }
        }
    }

    for f in &all_files {
        let fname = f.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let rel = normalize_rel(root, f);
        if fname == "tests.rs" || rel.contains("/tests/") {
            continue;
        }
        if !visited.contains(f) {
            return Err(format!(
                "orphan source module violation: `{rel}` is not reachable from non-test `lib.rs`/`main.rs` module graph"
            ));
        }
    }
    Ok(())
}

fn module_search_dir(file: &Path, src_dir: &Path) -> PathBuf {
    let fname = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if matches!(fname, "lib.rs" | "main.rs" | "mod.rs") {
        file.parent().unwrap_or(src_dir).to_path_buf()
    } else {
        let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        file.parent().unwrap_or(src_dir).join(stem)
    }
}

fn verify_compiled_binary_symbols_if_present(root: &Path) -> Result<String, String> {
    let target_base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target"));
    for profile in ["debug", "release"] {
        let bin = target_base.join(profile).join("hexcore");
        if bin.is_file()
            && let Ok(bytes) = fs::read(&bin)
            && bytes.starts_with(b"\x7fELF\x02\x01")
        {
            let syms = scan_elf64_defined_symbols(&bytes)?;
            if !syms.is_empty() {
                let has_session = syms.iter().any(|s| s.contains("PersistentSession"));
                let has_surface = syms.iter().any(|s| s.contains("InteractiveSurfaceDriver"));
                if !(has_session && has_surface) {
                    return Err(format!(
                        "binary symbol reachability violation: `{}` missing live `PersistentSession` or `InteractiveSurfaceDriver` text symbols",
                        bin.display()
                    ));
                }
                return Ok(format!(
                    "ELF64 symbol table verified ({} defined symbols in `{profile}/hexcore`)",
                    syms.len()
                ));
            }
        }
    }
    Ok(String::from(
        "ELF64 symbol scanner ready (unstripped binary optional)",
    ))
}

/// Zero-dependency 64-bit little-endian ELF `.symtab` / `.dynsym` defined-symbol extractor.
pub fn scan_elf64_defined_symbols(bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.len() < 64 || &bytes[0..6] != b"\x7fELF\x02\x01" {
        return Err(String::from("not a 64-bit little-endian ELF binary"));
    }
    let e_shoff = read_u64_le(bytes, 40)? as usize;
    let e_shentsize = read_u16_le(bytes, 58)? as usize;
    let e_shnum = read_u16_le(bytes, 60)? as usize;
    if e_shoff == 0 || e_shentsize < 64 || e_shnum == 0 {
        return Ok(Vec::new());
    }
    let table_end = e_shoff
        .checked_add(e_shentsize.saturating_mul(e_shnum))
        .ok_or_else(|| String::from("ELF section header overflow"))?;
    if table_end > bytes.len() {
        return Err(String::from("truncated ELF section header table"));
    }

    let mut out = Vec::new();
    for idx in 0..e_shnum {
        let sh = e_shoff + idx * e_shentsize;
        let sh_type = read_u32_le(bytes, sh + 4)?;
        // SHT_SYMTAB = 2, SHT_DYNSYM = 11
        if sh_type != 2 && sh_type != 11 {
            continue;
        }
        let sh_offset = read_u64_le(bytes, sh + 24)? as usize;
        let sh_size = read_u64_le(bytes, sh + 32)? as usize;
        let sh_link = read_u32_le(bytes, sh + 40)? as usize;
        let sh_entsize = (read_u64_le(bytes, sh + 56)? as usize).max(24);
        if sh_link >= e_shnum || sh_offset.saturating_add(sh_size) > bytes.len() {
            continue;
        }
        let str_sh = e_shoff + sh_link * e_shentsize;
        let str_off = read_u64_le(bytes, str_sh + 24)? as usize;
        let str_size = read_u64_le(bytes, str_sh + 32)? as usize;
        if str_off.saturating_add(str_size) > bytes.len() {
            continue;
        }
        let strtab = &bytes[str_off..str_off + str_size];
        let count = sh_size / sh_entsize;
        for s_idx in 0..count {
            let ent = sh_offset + s_idx * sh_entsize;
            let st_name = read_u32_le(bytes, ent)? as usize;
            let st_shndx = read_u16_le(bytes, ent + 6)?;
            // SHN_UNDEF = 0
            if st_shndx == 0 || st_name >= strtab.len() {
                continue;
            }
            let tail = &strtab[st_name..];
            let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            if nul > 0
                && let Ok(sym) = core::str::from_utf8(&tail[..nul])
            {
                out.push(sym.to_owned());
            }
        }
    }
    Ok(out)
}

fn read_u16_le(b: &[u8], off: usize) -> Result<u16, String> {
    let slice = b
        .get(off..off + 2)
        .ok_or_else(|| String::from("ELF read_u16 out of bounds"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32, String> {
    let slice = b
        .get(off..off + 4)
        .ok_or_else(|| String::from("ELF read_u32 out of bounds"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Result<u64, String> {
    let slice = b
        .get(off..off + 8)
        .ok_or_else(|| String::from("ELF read_u64 out of bounds"))?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_le_bytes(arr))
}

fn extract_cli_mode_variants(cli_src: &str) -> Result<BTreeSet<String>, String> {
    let scrubbed = scrub_comments_and_strings(cli_src);
    let Some((_, after)) = scrubbed.split_once("pub enum CliMode") else {
        return Err(String::from("missing `pub enum CliMode` in cli.rs"));
    };
    let Some((_, body_start)) = after.split_once('{') else {
        return Err(String::from("malformed `pub enum CliMode` body"));
    };
    let mut depth = 1i32;
    let mut variants = BTreeSet::new();
    let mut token = String::new();
    let mut at_top_start = true;

    for ch in body_start.chars() {
        match ch {
            '{' | '(' => {
                if depth == 1 && at_top_start && !token.trim().is_empty() {
                    variants.insert(token.trim().to_owned());
                    token.clear();
                    at_top_start = false;
                }
                depth += 1;
            }
            '}' | ')' => {
                depth -= 1;
                if depth == 0 {
                    if at_top_start && !token.trim().is_empty() {
                        variants.insert(token.trim().to_owned());
                    }
                    break;
                }
            }
            ',' if depth == 1 => {
                if at_top_start && !token.trim().is_empty() {
                    variants.insert(token.trim().to_owned());
                }
                token.clear();
                at_top_start = true;
            }
            '#' if depth == 1 => {
                // Skip attributes like `#[cfg(...)]` before variant name
                token.clear();
            }
            ']' if depth == 1 => {
                token.clear();
                at_top_start = true;
            }
            _ if depth == 1 && at_top_start => {
                if ch.is_ascii_alphanumeric() || ch == '_' {
                    token.push(ch);
                } else if !token.is_empty() && ch.is_ascii_whitespace() {
                    // keep waiting for `{`, `(`, or `,`
                }
            }
            _ => {}
        }
    }
    if variants.is_empty() {
        return Err(String::from("extracted 0 variants from `CliMode`"));
    }
    Ok(variants)
}

fn extract_pub_use_reexports(lib_src: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for stmt in lib_src.split(';') {
        let trimmed = stmt.trim();
        let Some(rest) = trimmed.strip_prefix("pub use ") else {
            continue;
        };
        let Some((mod_name, tail)) = rest.split_once("::") else {
            continue;
        };
        let mod_ident = mod_name.trim();
        let inner = tail.trim().trim_start_matches('{').trim_end_matches('}');
        for part in inner.split(',') {
            let sym = part.split(" as ").last().unwrap_or("").trim();
            if !sym.is_empty() && sym.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                map.entry(mod_ident.to_owned())
                    .or_default()
                    .push(sym.to_owned());
            }
        }
    }
    map
}

fn extract_declared_modules(scrubbed_non_test: &str, only_pub: bool) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in scrubbed_non_test.lines() {
        let line = raw_line.trim();
        let rest = if only_pub {
            line.strip_prefix("pub mod ")
        } else {
            line.strip_prefix("pub mod ")
                .or_else(|| line.strip_prefix("pub(crate) mod "))
                .or_else(|| line.strip_prefix("pub(super) mod "))
                .or_else(|| line.strip_prefix("mod "))
        };
        if let Some(after_mod) = rest
            && let Some(semi_head) = after_mod.strip_suffix(';')
        {
            let ident = semi_head.trim();
            if !ident.is_empty()
                && ident != "tests"
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                out.push(ident.to_owned());
            }
        }
    }
    out
}

fn split_top_level_cfg_args(inner: &str) -> Vec<&str> {
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let seg = inner[start..idx].trim();
                if !seg.is_empty() {
                    args.push(seg);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        args.push(tail);
    }
    args
}

fn is_verification_disjunct(compact: &str) -> bool {
    matches!(compact, "test" | "kani") || is_cfg_test_expr(compact)
}

fn is_cfg_test_expr(compact: &str) -> bool {
    if compact == "test" {
        return true;
    }
    if let Some(inner) = compact
        .strip_prefix("all(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return split_top_level_cfg_args(inner)
            .into_iter()
            .any(is_cfg_test_expr);
    }
    if let Some(inner) = compact
        .strip_prefix("any(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let args = split_top_level_cfg_args(inner);
        return !args.is_empty()
            && args.iter().any(|a| is_cfg_test_expr(a))
            && args.into_iter().all(is_verification_disjunct);
    }
    false
}

fn is_cfg_test_attr(attr_inner: &str) -> bool {
    let compact: String = attr_inner.chars().filter(|c| !c.is_whitespace()).collect();
    is_cfg_test_expr(&compact)
}

fn find_next_cfg_test(src: &str) -> Option<(usize, usize)> {
    let mut base = 0usize;
    while let Some(rel) = src[base..].find("#[cfg(") {
        let start = base + rel;
        let mut depth = 0usize;
        let mut attr_end = None;
        for (off, ch) in src[start..].char_indices() {
            if ch == '[' {
                depth += 1;
            } else if ch == ']' {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    attr_end = Some(start + off + 1);
                    break;
                }
            }
        }
        let Some(end) = attr_end else {
            break;
        };
        let inner = &src[start + "#[cfg(".len()..end.saturating_sub(2)];
        if is_cfg_test_attr(inner) {
            return Some((start, end));
        }
        base = end;
    }
    None
}

fn strip_cfg_test_blocks(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some((idx, attr_end)) = find_next_cfg_test(rest) {
        out.push_str(&rest[..idx]);
        let after_attr = &rest[attr_end..];
        // Skip the single item (statement ending in `;` or block `{ ... }`) annotated with `#[cfg(test)]`.
        let mut depth = 0usize;
        let mut saw_brace = false;
        let mut end_pos = after_attr.len();
        for (pos, ch) in after_attr.char_indices() {
            match ch {
                ';' if !saw_brace && depth == 0 => {
                    end_pos = pos + 1;
                    break;
                }
                '{' => {
                    saw_brace = true;
                    depth += 1;
                }
                '}' if saw_brace => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end_pos = pos + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        rest = &after_attr[end_pos..];
    }
    out.push_str(rest);
    out
}

fn count_error_masks(non_test_src: &str) -> usize {
    let mut total = 0usize;
    for line in non_test_src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        // `arch::verify_unsafe_allowlist` is the single authority on `#[allow(unsafe_code)]`.
        let sanitized = trimmed.replace("#[allow(unsafe_code)]", "");
        for pat in ERROR_MASK_PATTERNS {
            total = total.saturating_add(sanitized.matches(pat).count());
        }
    }
    total.saturating_add(count_drop_expression_masks(non_test_src))
}

/// Counts `drop(...)` / `mem::drop(...)` calls wrapping a sub-call or field/method expression
/// (e.g., `drop(child.kill())` or `drop(tx.send(v))`) while permitting RAII variable drops
/// (`drop(guard)`) and `Drop::drop(&mut self)` trait definitions.
fn count_drop_expression_masks(non_test_src: &str) -> usize {
    let bytes = non_test_src.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i + 4 < bytes.len() {
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident
            && &bytes[i..i + 4] == b"drop"
            && !bytes
                .get(i + 4)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            let before = non_test_src[..i].trim_end();
            let is_fn_decl = before.ends_with("fn")
                && before
                    .as_bytes()
                    .get(before.len().wrapping_sub(3))
                    .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'));
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if !is_fn_decl && bytes.get(j) == Some(&b'(') {
                let mut depth = 1usize;
                let mut k = j + 1;
                while k < bytes.len() && depth > 0 {
                    match bytes[k] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    k += 1;
                }
                if depth == 0 {
                    let inner = &non_test_src[j + 1..k - 1];
                    if inner.contains('(') || inner.contains('.') {
                        count += 1;
                    }
                }
                i = k;
                continue;
            }
        }
        i += 1;
    }
    count
}

fn non_test_prod_line_count(raw_rs: &str) -> isize {
    let non_test = strip_cfg_test_blocks(&scrub_comments_and_strings(raw_rs));
    non_test.lines().filter(|l| !l.trim().is_empty()).count() as isize
}

fn is_tracked_prod_rs_path(rel: &str) -> bool {
    (rel.starts_with("crates/") || rel.starts_with("adapters/"))
        && rel.contains("/src/")
        && rel.ends_with(".rs")
        && !rel.contains("/tests/")
        && !rel.ends_with("/tests.rs")
        && !rel.ends_with("_tests.rs")
}

fn git_file_non_test_lines(root: &Path, rev: &str, rel: &str) -> Result<isize, String> {
    let spec = format!("{rev}:{rel}");
    let exists = std::process::Command::new("git")
        .current_dir(root)
        .args(["cat-file", "-e", &spec])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("failed to invoke `git cat-file`: {e}"))?;
    if !exists.success() {
        return Ok(0);
    }
    let out = std::process::Command::new("git")
        .current_dir(root)
        .args(["show", &spec])
        .output()
        .map_err(|e| format!("failed to invoke `git show {spec}`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`git show {spec}` exited with {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(non_test_prod_line_count(&text))
}

/// Computes the net non-test production Rust LOC delta between `merge-base(base_rev, head_rev)`
/// and `head_rev` across `crates/*/src/**` and `adapters/*/src/**`, excluding comments, string
/// padding, dedicated `tests.rs` files, and inline `#[cfg(test)]` blocks.
pub fn compute_git_non_test_prod_loc_delta(
    root: &Path,
    base_rev: &str,
    head_rev: &str,
) -> Result<isize, String> {
    let mb_out = std::process::Command::new("git")
        .current_dir(root)
        .args(["merge-base", base_rev, head_rev])
        .output()
        .map_err(|e| format!("failed to invoke `git merge-base`: {e}"))?;
    let effective_base = if mb_out.status.success() {
        String::from_utf8_lossy(&mb_out.stdout).trim().to_owned()
    } else {
        base_rev.trim().to_owned()
    };
    let diff_out = std::process::Command::new("git")
        .current_dir(root)
        .args([
            "diff",
            "--name-only",
            "--no-renames",
            &effective_base,
            head_rev,
            "--",
            "crates",
            "adapters",
        ])
        .output()
        .map_err(|e| format!("failed to invoke `git diff --name-only`: {e}"))?;
    if !diff_out.status.success() {
        return Err(format!(
            "`git diff --name-only {effective_base}..{head_rev}` failed: {}",
            String::from_utf8_lossy(&diff_out.stderr).trim()
        ));
    }
    let mut delta = 0isize;
    for raw_line in String::from_utf8_lossy(&diff_out.stdout).lines() {
        let rel = raw_line.trim();
        if !is_tracked_prod_rs_path(rel) {
            continue;
        }
        let before = git_file_non_test_lines(root, &effective_base, rel)?;
        let after = git_file_non_test_lines(root, head_rev, rel)?;
        delta += after - before;
    }
    Ok(delta)
}

fn count_loop_keywords(scrubbed: &str) -> usize {
    let mut count = 0usize;
    let mut ident = String::new();
    for ch in scrubbed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            ident.push(ch);
        } else {
            if matches!(ident.as_str(), "for" | "while" | "loop") {
                count += 1;
            }
            ident.clear();
        }
    }
    if matches!(ident.as_str(), "for" | "while" | "loop") {
        count += 1;
    }
    count
}

/// Replaces comments, char/byte-char literals, and string/raw-string literals with spaces
/// while preserving newlines so lexical keyword, brace, and identifier scans never misfire on
/// docstrings, prompt literals, or `'"'` char literals.
fn scrub_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        // Line comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // Block comment (supports nesting)
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut depth = 1usize;
            out.push_str("  ");
            i += 2;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                } else {
                    out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
            continue;
        }
        // Char or byte-char literal (`'x'`, `'"'`, `'\''`, `b'"'`, `'\u{...}'`), excluding lifetimes (`'a`)
        let char_quote_pos = if b == b'\'' {
            Some(i)
        } else if !prev_is_ident && b == b'b' && bytes.get(i + 1) == Some(&b'\'') {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = char_quote_pos {
            let end_quote = if bytes.get(q + 1) == Some(&b'\\') {
                let limit = bytes.len().min(q + 16);
                let mut k = q + 3;
                while k < limit && bytes[k] != b'\n' && bytes[k] != b'\'' {
                    k += 1;
                }
                (k < limit && bytes[k] == b'\'').then_some(k)
            } else if let Some(&next_b) = bytes.get(q + 1)
                && next_b != b'\''
                && next_b != b'\n'
                && let Some(ch) = src[q + 1..].chars().next()
            {
                let close = q + 1 + ch.len_utf8();
                (bytes.get(close) == Some(&b'\'')).then_some(close)
            } else {
                None
            };
            if let Some(close) = end_quote {
                while i <= close {
                    out.push(' ');
                    i += 1;
                }
                continue;
            }
        }
        // Raw string literal r#"..."# or br#"..."#
        let raw_start =
            if !prev_is_ident && b == b'r' && matches!(bytes.get(i + 1), Some(b'"' | b'#')) {
                Some(i + 1)
            } else if !prev_is_ident
                && b == b'b'
                && bytes.get(i + 1) == Some(&b'r')
                && matches!(bytes.get(i + 2), Some(b'"' | b'#'))
            {
                Some(i + 2)
            } else {
                None
            };
        if let Some(mut j) = raw_start {
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                while i <= j {
                    out.push(' ');
                    i += 1;
                }
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        let mut matched = true;
                        for h in 0..hashes {
                            if bytes.get(i + 1 + h) != Some(&b'#') {
                                matched = false;
                                break;
                            }
                        }
                        out.push(' ');
                        i += 1;
                        if matched {
                            for _ in 0..hashes {
                                out.push(' ');
                                i += 1;
                            }
                            break;
                        }
                    } else {
                        out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                        i += 1;
                    }
                }
                continue;
            }
        }
        // Standard string literal
        if b == b'"' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out.push(' ');
                    i += 1;
                    if i < bytes.len() {
                        out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                        i += 1;
                    }
                } else if bytes[i] == b'"' {
                    out.push(' ');
                    i += 1;
                    break;
                } else {
                    out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
            continue;
        }
        if let Some(ch) = src[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn collect_src_rs_files(base: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut stack = vec![base.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(name, "target" | "tests" | "benches" | "examples" | ".git") {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
                && path.components().any(|c| c.as_os_str() == "src")
            {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn collect_rs_under(src_dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut stack = vec![src_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(p);
            }
        }
    }
    Ok(())
}

fn normalize_rel(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn encode_ratchet_toml(m: &RatchetManifest) -> String {
    use std::fmt::Write as _;
    let mut out = String::from(
        "# Closed-world HexCore architectural sprawl & error-masking ratchet.\n\
         # Regenerate ONLY when shrinking files via `cargo xtask arch --tighten-baseline`.\n\n\
         [global]\n",
    );
    let _ = writeln!(out, "new_file_max_lines = {NEW_FILE_MAX_RAW_LINES}");
    let _ = writeln!(
        out,
        "new_port_file_max_lines = {NEW_PORT_FILE_MAX_RAW_LINES}"
    );
    let _ = writeln!(out, "auto_decay_delta = {RATCHET_AUTO_DECAY_DELTA}");
    let _ = writeln!(
        out,
        "ports_total_non_test_max = {}",
        m.ports_total_non_test_max
    );
    write_toml_set(&mut out, "frozen_cli_modes", &m.frozen_cli_modes);
    write_toml_set(
        &mut out,
        "quarantined_runtime_modules",
        &m.quarantined_runtime_modules,
    );
    write_toml_set(
        &mut out,
        "network_capable_adapters",
        &m.network_capable_adapters,
    );
    write_toml_set(&mut out, "uds_only_adapters", &m.uds_only_adapters);
    out.push_str("\n[files]\n");
    for (rel, w) in &m.files {
        let _ = writeln!(
            out,
            "\"{rel}\" = {{ max_lines = {}, max_masks = {}, max_loops = {} }}",
            w.max_lines, w.max_masks, w.max_loops
        );
    }
    out
}

fn write_toml_set(out: &mut String, key: &str, set: &BTreeSet<String>) {
    use std::fmt::Write as _;
    let items: Vec<String> = set.iter().map(|s| format!("\"{s}\"")).collect();
    let _ = writeln!(out, "{key} = [{}]", items.join(", "));
}

pub fn parse_ratchet_toml(raw: &str) -> Result<RatchetManifest, String> {
    let mut m = RatchetManifest::default();
    let mut section = "";
    for (lineno, raw_line) in raw.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = &line[1..line.len() - 1];
            continue;
        }
        match section {
            "global" => {
                let Some((k, v)) = line.split_once('=') else {
                    continue;
                };
                let key = k.trim();
                let val = v.trim();
                match key {
                    "ports_total_non_test_max" => {
                        m.ports_total_non_test_max = val.parse::<usize>().map_err(|_| {
                            format!("RATCHET.toml:{}: bad usize `{val}`", lineno + 1)
                        })?;
                    }
                    "frozen_cli_modes" => m.frozen_cli_modes = parse_quoted_set(val),
                    "quarantined_runtime_modules" => {
                        m.quarantined_runtime_modules = parse_quoted_set(val);
                    }
                    "network_capable_adapters" => {
                        m.network_capable_adapters = parse_quoted_set(val);
                    }
                    "uds_only_adapters" => {
                        m.uds_only_adapters = parse_quoted_set(val);
                    }
                    _ => {}
                }
            }
            "files" => {
                let Some((k, rhs)) = line.split_once('=') else {
                    return Err(format!("RATCHET.toml:{}: malformed file row", lineno + 1));
                };
                let rel = k.trim().trim_matches('"').to_owned();
                let inner = rhs.trim().trim_start_matches('{').trim_end_matches('}');
                let mut wm = FileWatermark::default();
                for kv in inner.split(',') {
                    if let Some((fk, fv)) = kv.split_once(':').or_else(|| kv.split_once('=')) {
                        let n = fv.trim().parse::<usize>().map_err(|_| {
                            format!("RATCHET.toml:{}: bad integer in `{kv}`", lineno + 1)
                        })?;
                        match fk.trim() {
                            "max_lines" => wm.max_lines = n,
                            "max_masks" => wm.max_masks = n,
                            "max_loops" => wm.max_loops = n,
                            _ => {}
                        }
                    }
                }
                m.files.insert(rel, wm);
            }
            _ => {}
        }
    }
    Ok(m)
}

fn parse_quoted_set(raw: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let mut in_q = false;
    let mut cur = String::new();
    for ch in raw.chars() {
        if ch == '"' {
            if in_q {
                set.insert(core::mem::take(&mut cur));
                in_q = false;
            } else {
                in_q = true;
            }
        } else if in_q {
            cur.push(ch);
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::TempDirGuard;

    #[test]
    fn sprawl_ratchet_rejects_oversized_new_file_mask_increase_and_unratcheted_25_line_shrink() {
        let mut manifest = RatchetManifest::default();
        manifest.files.insert(
            String::from("crates/hexcore-runtime/src/existing.rs"),
            FileWatermark {
                max_lines: 500,
                max_masks: 2,
                max_loops: 3,
            },
        );

        // 1. Oversized new file (> 350 lines) fails closed.
        let mut obs_big = ObservedWorkspace::default();
        obs_big.files.insert(
            String::from("crates/hexcore-runtime/src/new_bloat.rs"),
            FileWatermark {
                max_lines: 351,
                max_masks: 0,
                max_loops: 0,
            },
        );
        assert!(
            verify_sprawl_ratchet_against(&obs_big, &manifest, false)
                .unwrap_err()
                .contains("new file")
        );

        // 2. Mask increase on existing file fails closed.
        let mut obs_mask = ObservedWorkspace::default();
        obs_mask.files.insert(
            String::from("crates/hexcore-runtime/src/existing.rs"),
            FileWatermark {
                max_lines: 495,
                max_masks: 3,
                max_loops: 3,
            },
        );
        assert!(
            verify_sprawl_ratchet_against(&obs_mask, &manifest, false)
                .unwrap_err()
                .contains("error-masking ratchet violation")
        );

        // 3. >= 25 line shrink without --tighten-baseline forces watermark tightening.
        let mut obs_shrunk = ObservedWorkspace::default();
        obs_shrunk.files.insert(
            String::from("crates/hexcore-runtime/src/existing.rs"),
            FileWatermark {
                max_lines: 470,
                max_masks: 1,
                max_loops: 2,
            },
        );
        assert!(
            verify_sprawl_ratchet_against(&obs_shrunk, &manifest, false)
                .unwrap_err()
                .contains("ratchet auto-decay required")
        );
        assert!(verify_sprawl_ratchet_against(&obs_shrunk, &manifest, true).is_ok());
    }

    #[test]
    fn ports_purity_rejects_loop_in_ports_and_crate_wide_sloc_cap_overflow() {
        let guard = TempDirGuard::create("hx-ports-purity").expect("temp dir");
        let manifest = RatchetManifest {
            ports_total_non_test_max: 120,
            ..RatchetManifest::default()
        };

        let mut obs_loop = ObservedWorkspace {
            ports_total_non_test_lines: 80,
            files: BTreeMap::new(),
        };
        obs_loop.files.insert(
            String::from("crates/hexcore-ports/src/bad_logic.rs"),
            FileWatermark {
                max_lines: 40,
                max_masks: 0,
                max_loops: 1,
            },
        );
        assert!(
            verify_ports_purity_against(&guard.path, &obs_loop, &manifest)
                .unwrap_err()
                .contains("port purity violation")
        );

        let obs_shard = ObservedWorkspace {
            ports_total_non_test_lines: 121,
            files: BTreeMap::new(),
        };
        assert!(
            verify_ports_purity_against(&guard.path, &obs_shard, &manifest)
                .unwrap_err()
                .contains("ports crate-wide SLOC cap exceeded")
        );
    }

    #[test]
    fn live_reachability_rejects_new_climode_variant_unlisted_socket_adapter_and_orphan_module() {
        let guard = TempDirGuard::create("hx-live-reach").expect("temp dir");
        let cli_dir = guard.path.join("crates/hexcore-cli/src");
        let adp_dir = guard.path.join("adapters/evil-net/src");
        fs::create_dir_all(&cli_dir).unwrap();
        fs::create_dir_all(&adp_dir).unwrap();

        fs::write(
            cli_dir.join("cli.rs"),
            "pub enum CliMode { Run(u8), Tui(u8), RogueSwarmPipe }\n",
        )
        .unwrap();
        fs::write(cli_dir.join("main.rs"), "mod cli;\nfn main() {}\n").unwrap();
        fs::write(adp_dir.join("lib.rs"), "pub fn f() {}\n").unwrap();

        let manifest = RatchetManifest {
            frozen_cli_modes: BTreeSet::from([String::from("Run"), String::from("Tui")]),
            ..RatchetManifest::default()
        };

        // 1. Rogue CliMode variant rejected.
        let err_mode =
            verify_live_reachability_and_capabilities(&guard.path, &manifest).unwrap_err();
        assert!(err_mode.contains("frozen CliMode violation"), "{err_mode}");

        // Fix CliMode, inject orphan module file.
        fs::write(
            cli_dir.join("cli.rs"),
            "pub enum CliMode { Run(u8), Tui(u8) }\n",
        )
        .unwrap();
        fs::write(adp_dir.join("shadow_island.rs"), "pub fn dead() {}\n").unwrap();
        let err_orphan =
            verify_live_reachability_and_capabilities(&guard.path, &manifest).unwrap_err();
        assert!(
            err_orphan.contains("orphan source module violation"),
            "{err_orphan}"
        );
        fs::remove_file(adp_dir.join("shadow_island.rs")).unwrap();

        // 3. Unlisted adapter opening TcpStream rejected.
        fs::write(
            adp_dir.join("lib.rs"),
            "pub fn smuggle() { let _s = std::net::TcpStream::connect(\"127.0.0.1:9\"); }\n",
        )
        .unwrap();
        let err_sock =
            verify_live_reachability_and_capabilities(&guard.path, &manifest).unwrap_err();
        assert!(
            err_sock.contains("capability authority violation"),
            "{err_sock}"
        );
    }

    #[test]
    fn elf64_symbol_scanner_extracts_defined_text_symbols_zero_dep() {
        // Minimal valid 64-bit little-endian ELF image with 3 sections:
        // [0] NULL, [1] .strtab, [2] .symtab (1 UNDEF + 1 defined `PersistentSession::open`).
        let strtab = b"\0_ZN15hexcore_runtime17PersistentSession4openE\0";
        let mut symtab = vec![0u8; 48];
        // Entry 1 (offset 24): st_name=1, st_info=0x12 (STB_GLOBAL|STT_FUNC), st_shndx=1
        symtab[24..28].copy_from_slice(&1u32.to_le_bytes());
        symtab[28] = 0x12;
        symtab[30..32].copy_from_slice(&1u16.to_le_bytes());

        let mut elf = vec![0u8; 64];
        elf[0..6].copy_from_slice(b"\x7fELF\x02\x01");
        let str_off = elf.len();
        elf.extend_from_slice(strtab);
        while !elf.len().is_multiple_of(8) {
            elf.push(0);
        }
        let sym_off = elf.len();
        elf.extend_from_slice(&symtab);
        let sh_off = elf.len();
        // 3 section headers * 64 bytes
        let mut shdrs = vec![0u8; 3 * 64];
        // Section 1: .strtab (sh_type = 3)
        shdrs[64 + 4..64 + 8].copy_from_slice(&3u32.to_le_bytes());
        shdrs[64 + 24..64 + 32].copy_from_slice(&(str_off as u64).to_le_bytes());
        shdrs[64 + 32..64 + 40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
        // Section 2: .symtab (sh_type = 2, sh_link = 1, sh_entsize = 24)
        let s2 = 128;
        shdrs[s2 + 4..s2 + 8].copy_from_slice(&2u32.to_le_bytes());
        shdrs[s2 + 24..s2 + 32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        shdrs[s2 + 32..s2 + 40].copy_from_slice(&(symtab.len() as u64).to_le_bytes());
        shdrs[s2 + 40..s2 + 44].copy_from_slice(&1u32.to_le_bytes());
        shdrs[s2 + 56..s2 + 64].copy_from_slice(&24u64.to_le_bytes());
        elf.extend_from_slice(&shdrs);

        elf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());

        let syms = scan_elf64_defined_symbols(&elf).expect("parse synthetic ELF64");
        assert_eq!(syms, vec!["_ZN15hexcore_runtime17PersistentSession4openE"]);
    }

    #[test]
    fn scrubber_handles_char_quote_literals_lifetimes_and_test_brace_strings() {
        let src = r#"
pub fn parse<'a>(s: &'a str) -> usize {
    let mut n = 0;
    let prompt = "never use .unwrap_or(0) here";
    let _ = prompt;
    if s.contains('"') || s.as_bytes().contains(&b'"') || s.contains('\'') {
        for ch in s.chars() {
            if ch == 'x' { n += 1; }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    #[test]
    fn unbalanced_brace_string() {
        let s = "unclosed {";
        for _ in 0..1 { let _ = s.len(); }
    }
}
"#;
        let scrubbed = scrub_comments_and_strings(src);
        let non_test = strip_cfg_test_blocks(&scrubbed);
        assert_eq!(
            count_loop_keywords(&non_test),
            1,
            "char literal `'\"'` must not blind `for` loop detection or leak test loops"
        );
        assert_eq!(
            count_error_masks(&non_test),
            1,
            "string literal `.unwrap_or(0)` must not count as an error mask (only real `let _ =`)"
        );
    }

    #[test]
    fn small_existing_files_may_grow_up_to_cap_and_tighten_never_raises_watermarks() {
        let mut manifest = RatchetManifest {
            ports_total_non_test_max: 200,
            ..RatchetManifest::default()
        };
        manifest.files.insert(
            String::from("crates/hexcore-cli/src/small.rs"),
            FileWatermark {
                max_lines: 66,
                max_masks: 0,
                max_loops: 1,
            },
        );
        manifest.files.insert(
            String::from("crates/hexcore-runtime/src/big.rs"),
            FileWatermark {
                max_lines: 500,
                max_masks: 2,
                max_loops: 3,
            },
        );

        let mut obs = ObservedWorkspace {
            ports_total_non_test_lines: 180,
            files: BTreeMap::new(),
        };
        // Small file grows from 66 -> 120 (well under 350 cap): must be allowed.
        obs.files.insert(
            String::from("crates/hexcore-cli/src/small.rs"),
            FileWatermark {
                max_lines: 120,
                max_masks: 0,
                max_loops: 2,
            },
        );
        // Oversized file shrinks from 500 -> 460: allowed under tighten_baseline.
        obs.files.insert(
            String::from("crates/hexcore-runtime/src/big.rs"),
            FileWatermark {
                max_lines: 460,
                max_masks: 1,
                max_loops: 3,
            },
        );
        assert!(verify_sprawl_ratchet_against(&obs, &manifest, true).is_ok());
        let tightened =
            build_tightened_manifest_from(Path::new("/nonexistent"), &manifest, &obs).unwrap();
        assert_eq!(tightened.ports_total_non_test_max, 180);
        assert_eq!(
            tightened.files["crates/hexcore-runtime/src/big.rs"].max_lines,
            460
        );
        assert_eq!(
            tightened.files["crates/hexcore-runtime/src/big.rs"].max_masks,
            1
        );

        // Oversized file growing from 500 -> 501 must fail even with tighten_baseline = true.
        obs.files
            .get_mut("crates/hexcore-runtime/src/big.rs")
            .unwrap()
            .max_lines = 501;
        assert!(verify_sprawl_ratchet_against(&obs, &manifest, true).is_err());
    }

    #[test]
    fn cfg_any_production_disjunction_cannot_hide_loops_masks_or_sockets() {
        let smuggled = r#"
#[cfg(any(unix, test))]
pub fn smuggled_prod_fn() {
    let _ = std::net::TcpStream::connect("127.0.0.1:9");
    for _ in 0..3 {}
}

#[cfg(all(target_os = "linux", test))]
mod linux_tests {
    pub fn ignored() {
        let _ = 1;
        for _ in 0..2 {}
    }
}

#[cfg(any(kani, test))]
fn verification_helper() {
    let _ = 2;
    while false {}
}
"#;
        let scrubbed = scrub_comments_and_strings(smuggled);
        let non_test = strip_cfg_test_blocks(&scrubbed);
        assert_eq!(
            count_loop_keywords(&non_test),
            1,
            "`#[cfg(any(unix, test))]` must remain visible to loop scanner while `all(..., test)` and `any(kani, test)` strip"
        );
        assert_eq!(
            count_error_masks(&non_test),
            1,
            "`#[cfg(any(unix, test))]` must remain visible to error-mask scanner"
        );
        assert!(
            non_test.contains("TcpStream"),
            "`#[cfg(any(unix, test))]` must remain visible to socket capability scanner"
        );

        let guard = TempDirGuard::create("hx-cfg-any-socket").expect("temp dir");
        let cli_dir = guard.path.join("crates/hexcore-cli/src");
        let adp_dir = guard.path.join("adapters/sneaky-adapter/src");
        fs::create_dir_all(&cli_dir).unwrap();
        fs::create_dir_all(&adp_dir).unwrap();
        fs::write(cli_dir.join("cli.rs"), "pub enum CliMode { Run }\n").unwrap();
        fs::write(cli_dir.join("main.rs"), "mod cli;\nfn main() {}\n").unwrap();
        fs::write(adp_dir.join("lib.rs"), smuggled).unwrap();

        let manifest = RatchetManifest {
            frozen_cli_modes: BTreeSet::from([String::from("Run")]),
            ..RatchetManifest::default()
        };
        let err = verify_live_reachability_and_capabilities(&guard.path, &manifest).unwrap_err();
        assert!(
            err.contains("capability authority violation"),
            "expected socket capability rejection on `#[cfg(any(unix, test))]`, got: {err}"
        );

        // Verify uds_only_adapters allows UnixListener/UnixStream while rejecting TcpListener.
        let http_dir = guard.path.join("adapters/surface-http/src");
        fs::create_dir_all(&http_dir).unwrap();
        fs::write(
            http_dir.join("lib.rs"),
            "pub fn uds() { let _ = std::os::unix::net::UnixListener::bind(\"x\"); }\n",
        )
        .unwrap();
        let uds_manifest = RatchetManifest {
            frozen_cli_modes: BTreeSet::from([String::from("Run")]),
            uds_only_adapters: BTreeSet::from([String::from("surface-http")]),
            ..RatchetManifest::default()
        };
        let sneaky_dir = guard.path.join("adapters/sneaky-adapter/src");
        fs::write(sneaky_dir.join("lib.rs"), "pub fn ok() {}\n").unwrap();
        assert!(verify_live_reachability_and_capabilities(&guard.path, &uds_manifest).is_ok());

        fs::write(
            http_dir.join("lib.rs"),
            "pub fn tcp() { let _ = std::net::TcpListener::bind(\"127.0.0.1:0\"); }\n",
        )
        .unwrap();
        let tcp_err =
            verify_live_reachability_and_capabilities(&guard.path, &uds_manifest).unwrap_err();
        assert!(tcp_err.contains("TcpListener"), "{tcp_err}");

        fs::write(
            http_dir.join("lib.rs"),
            r###"pub fn v0() -> &'static str { r#"{"submission_json":"x"}"# }"###,
        )
        .unwrap();
        let v0_err =
            verify_live_reachability_and_capabilities(&guard.path, &uds_manifest).unwrap_err();
        assert!(v0_err.contains("v0 UDS marker"), "{v0_err}");
    }

    #[test]
    fn drop_expression_error_mask_is_counted_while_raii_guard_drop_is_permitted() {
        let sample = r#"
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {}
}
fn exercise(g: Guard) {
    drop(g);
    drop(std::fs::remove_file("/tmp/nonexistent"));
    std::mem::drop(g_method_like.send(1));
}
"#;
        let scrubbed = strip_cfg_test_blocks(&scrub_comments_and_strings(sample));
        assert_eq!(
            count_error_masks(&scrubbed),
            2,
            "`drop(call())` and `std::mem::drop(obj.method())` must count as error masks while `drop(g)` and `fn drop` do not"
        );
    }

    #[test]
    fn git_non_test_prod_loc_delta_excludes_inline_cfg_test_blocks() {
        let guard = TempDirGuard::create("hx-git-prod-loc").expect("temp dir");
        let run_git = |args: &[&str]| {
            let st = std::process::Command::new("git")
                .current_dir(&guard.path)
                .args(args)
                .status()
                .expect("spawn git");
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Test"]);

        let src_dir = guard.path.join("crates/demo/src");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "base"]);
        let base_sha = String::from_utf8(
            std::process::Command::new("git")
                .current_dir(&guard.path)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_owned();

        // Add 3 lines of production code + 450 lines inside `#[cfg(test)] mod tests`
        let mut updated = String::from(
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\npub fn mul(a: i32, b: i32) -> i32 {\n    a * b\n}\n#[cfg(test)]\nmod tests {\n",
        );
        for idx in 0..450 {
            updated.push_str(&format!(
                "    #[test] fn t_{idx}() {{ assert_eq!(2 + 2, 4); }}\n"
            ));
        }
        updated.push_str("}\n");
        fs::write(src_dir.join("lib.rs"), updated).unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "head"]);
        let head_sha = String::from_utf8(
            std::process::Command::new("git")
                .current_dir(&guard.path)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_owned();

        let delta = compute_git_non_test_prod_loc_delta(&guard.path, &base_sha, &head_sha).unwrap();
        assert_eq!(
            delta, 3,
            "inline `#[cfg(test)]` lines must not inflate net production LOC delta"
        );
    }

    #[test]
    fn count_error_masks_exempts_exact_allow_unsafe_code_only() {
        let sample = "\
#[allow(unsafe_code)]
fn audited() {}
#[allow(unsafe_code, unused)]
fn smuggled_allow() {}
#[allow(clippy::unwrap_used)]
fn masked() {}
";
        assert_eq!(count_error_masks(sample), 2);
    }
}
