//! Architecture fitness checks (`cargo xtask arch`) for HexCore.
//!
//! Enforces:
//! 1. Inward-only hexagonal dependency edge rules + Runtime <-> UI disjointness
//!    via `cargo metadata --format-version 1`.
//! 2. Source-level `#![no_std]` + `alloc` + `#![forbid(unsafe_code)]` invariants.
//! 3. Seeded negative ambient-effect fixture proving `crates/hexcore-kernel/clippy.toml`
//!    fails compilation when disallowed ambient I/O symbols are referenced.
//!
//! Time complexity: O(V + E + B_meta + C_probe), where V is workspace crates,
//! E is dependency edges, B_meta is `cargo metadata` JSON bytes, and C_probe is
//! single-file clippy compilation of the negative fixture.
//! Space complexity: O(V + E + B_meta).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use hexcore_kernel::json::Json;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Hexagonal ring classification of a workspace crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ring {
    Kernel,
    Protocol,
    Ports,
    App,
    Adapter,
    Runtime,
    Cli,
    Xtask,
}

#[derive(Debug, Clone)]
struct MemberNode {
    name: String,
    ring: Ring,
    workspace_deps: BTreeSet<String>,
    external_normal_deps: BTreeSet<String>,
    dev_deps: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
struct ExtractedGraph {
    members: BTreeMap<String, MemberNode>,
    external_pkg_deps: BTreeMap<String, BTreeSet<String>>,
}

pub(crate) struct TempDirGuard {
    pub(crate) path: PathBuf,
}

fn candidate_scratch_bases(
    tmpdir_env: Option<&std::ffi::OsStr>,
    data_tmp: &Path,
    fallback: PathBuf,
) -> Vec<PathBuf> {
    let mut bases = Vec::with_capacity(3);
    if let Some(dir) = tmpdir_env
        && !dir.is_empty()
    {
        bases.push(PathBuf::from(dir));
    }
    if data_tmp.is_dir() && !bases.iter().any(|p| p == data_tmp) {
        bases.push(data_tmp.to_path_buf());
    }
    if !bases.iter().any(|p| p == &fallback) {
        bases.push(fallback);
    }
    bases
}

impl TempDirGuard {
    pub(crate) fn create(prefix: &str) -> Result<Self, String> {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir_name = format!("{prefix}-{}-{seq}", std::process::id());
        let env_tmp = env::var_os("TMPDIR");
        let bases =
            candidate_scratch_bases(env_tmp.as_deref(), Path::new("/data/tmp"), env::temp_dir());
        let mut last_err = String::from("no scratch directory candidates available");
        for base in bases {
            let path = base.join(&dir_name);
            if path.exists()
                && let Err(e) = fs::remove_dir_all(&path)
            {
                last_err = format!("failed to clear probe dir {}: {e}", path.display());
                continue;
            }
            match fs::create_dir_all(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) => {
                    last_err = format!("failed to create probe dir {}: {e}", path.display());
                }
            }
        }
        Err(last_err)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Runs all architecture fitness gates and returns a concise summary scope.
pub fn run_arch(root: &Path) -> Result<String, String> {
    run_arch_with_options(root, false)
}

/// Runs all architecture fitness gates, optionally rewriting `xtask/RATCHET.toml` watermarks.
pub fn run_arch_with_options(root: &Path, tighten_baseline: bool) -> Result<String, String> {
    let members_count = verify_workspace_edges(root)?;
    verify_crate_invariants(root)?;
    verify_unsafe_allowlist(root)?;
    verify_single_brain_invariants(root)?;
    verify_evergreen_file_naming(root)?;
    verify_zone1_toolbelt_budget()?;
    verify_composition_root_reachability(root)?;
    verify_model_agnostic_inner_crates(root)?;
    verify_governance_metadata(root)?;
    let capabilities_count = verify_capabilities_1to1(root)?;
    let ratchet_summary = crate::ratchet::verify_all_swarm_gates(root, tighten_baseline)?;
    let formal_summary = crate::prove::verify_formal_mirror_and_anticheat(root)?;
    verify_negative_ambient_fixture(root)?;
    Ok(format!(
        "edge, pure hexcore-app & UDS-only rules verified across {members_count} workspace crates; inner no_std/dev-deps, allowlisted zero-dep foundation crates, unsafe allowlist, single-brain boundaries, model-agnostic inner crates, {capabilities_count}/{capabilities_count} 1:1 capabilities, {ratchet_summary}, {formal_summary}, and negative ambient-effect fixture verified"
    ))
}

fn verify_workspace_edges(root: &Path) -> Result<usize, String> {
    let mut output = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--offline"])
        .output()
        .map_err(|e| format!("failed to invoke cargo metadata: {e}"))?;
    if !output.status.success() {
        output = Command::new("cargo")
            .current_dir(root)
            .args(["metadata", "--format-version", "1"])
            .output()
            .map_err(|e| format!("failed to invoke cargo metadata: {e}"))?;
    }
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let json_text = String::from_utf8(output.stdout)
        .map_err(|e| format!("cargo metadata emitted invalid UTF-8: {e}"))?;
    let meta = Json::parse(&json_text)?;
    let graph = extract_graph(root, &meta)?;
    let allowed_kernel_ext = parse_kernel_allowed_external_deps(root)?;
    let count = graph.members.len();
    validate_edge_rules(
        &graph.members,
        &allowed_kernel_ext,
        &graph.external_pkg_deps,
    )?;
    Ok(count)
}

fn parse_toml_string_list(raw_list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_str = false;
    let mut current = String::new();
    for ch in raw_list.chars() {
        if ch == '"' {
            if in_str {
                out.push(core::mem::take(&mut current));
                in_str = false;
            } else {
                in_str = true;
            }
        } else if in_str {
            current.push(ch);
        }
    }
    out
}

fn parse_kernel_allowed_external_deps(root: &Path) -> Result<BTreeSet<String>, String> {
    let path = root.join("crates/hexcore-kernel/PURITY.toml");
    let body =
        fs::read_to_string(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let mut in_kernel_section = false;
    for raw_line in body.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_kernel_section = line == "[crates.hexcore-kernel]";
            continue;
        }
        if in_kernel_section
            && let Some(rhs) = line.strip_prefix("allowed_external_deps")
            && let Some((_, list_part)) = rhs.split_once('=')
        {
            return Ok(parse_toml_string_list(list_part).into_iter().collect());
        }
    }
    Ok(BTreeSet::new())
}

fn extract_graph(root: &Path, meta: &Json) -> Result<ExtractedGraph, String> {
    let workspace_ids: BTreeSet<String> = meta
        .field("workspace_members")
        .and_then(Json::as_array)
        .ok_or("missing workspace_members in cargo metadata")?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();

    let packages = meta
        .field("packages")
        .and_then(Json::as_array)
        .ok_or("missing packages in cargo metadata")?;

    let mut id_to_name = BTreeMap::new();
    let mut name_to_manifest = BTreeMap::new();
    let mut non_dev_deps_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut dev_deps_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for pkg in packages {
        let Some(id) = pkg.field("id").and_then(Json::as_str) else {
            continue;
        };
        let Some(name) = pkg.field("name").and_then(Json::as_str) else {
            continue;
        };
        id_to_name.insert(id.to_owned(), name.to_owned());

        if workspace_ids.contains(id) {
            let manifest = pkg
                .field("manifest_path")
                .and_then(Json::as_str)
                .ok_or_else(|| format!("missing manifest_path for {name}"))?;
            name_to_manifest.insert(name.to_owned(), PathBuf::from(manifest));

            let mut direct_non_dev = BTreeSet::new();
            let mut direct_dev = BTreeSet::new();
            if let Some(deps) = pkg.field("dependencies").and_then(Json::as_array) {
                for dep in deps {
                    let kind = dep.field("kind").and_then(Json::as_str);
                    if let Some(dep_name) = dep.field("name").and_then(Json::as_str) {
                        if kind == Some("dev") {
                            direct_dev.insert(dep_name.to_owned());
                        } else {
                            direct_non_dev.insert(dep_name.to_owned());
                        }
                    }
                }
            }
            non_dev_deps_by_pkg.insert(name.to_owned(), direct_non_dev);
            dev_deps_by_pkg.insert(name.to_owned(), direct_dev);
        }
    }

    let nodes = meta
        .field("resolve")
        .and_then(|r| r.field("nodes"))
        .and_then(Json::as_array)
        .ok_or("missing resolve.nodes in cargo metadata")?;

    let mut graph = BTreeMap::new();
    let mut external_pkg_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in nodes {
        let Some(id) = node.field("id").and_then(Json::as_str) else {
            continue;
        };
        if !workspace_ids.contains(id) {
            if let Some(ext_name) = id_to_name.get(id) {
                let mut ext_normal = BTreeSet::new();
                if let Some(deps) = node.field("deps").and_then(Json::as_array) {
                    for dep in deps {
                        let Some(pkg_id) = dep.field("pkg").and_then(Json::as_str) else {
                            continue;
                        };
                        let is_non_dev = dep
                            .field("dep_kinds")
                            .and_then(Json::as_array)
                            .map(|kinds| {
                                kinds
                                    .iter()
                                    .any(|k| k.field("kind").and_then(Json::as_str) != Some("dev"))
                            })
                            .unwrap_or(true);
                        if is_non_dev && let Some(dep_name) = id_to_name.get(pkg_id) {
                            ext_normal.insert(dep_name.clone());
                        }
                    }
                }
                external_pkg_deps.insert(ext_name.clone(), ext_normal);
            }
            continue;
        }
        let name = id_to_name
            .get(id)
            .ok_or_else(|| format!("unknown workspace package id: {id}"))?
            .clone();
        let manifest = name_to_manifest
            .get(&name)
            .ok_or_else(|| format!("missing manifest path for {name}"))?;
        let ring = classify_ring(root, &name, manifest)?;

        let mut workspace_deps = BTreeSet::new();
        let mut external_normal_deps = BTreeSet::new();
        if let Some(deps) = node.field("deps").and_then(Json::as_array) {
            for dep in deps {
                let Some(pkg_id) = dep.field("pkg").and_then(Json::as_str) else {
                    continue;
                };
                let dep_name = id_to_name
                    .get(pkg_id)
                    .ok_or_else(|| format!("unknown dependency id: {pkg_id}"))?
                    .clone();
                let is_non_dev = dep
                    .field("dep_kinds")
                    .and_then(Json::as_array)
                    .map(|kinds| {
                        kinds
                            .iter()
                            .any(|k| k.field("kind").and_then(Json::as_str) != Some("dev"))
                    })
                    .unwrap_or(true);
                if !is_non_dev {
                    continue;
                }
                if workspace_ids.contains(pkg_id) {
                    workspace_deps.insert(dep_name);
                } else {
                    external_normal_deps.insert(dep_name);
                }
            }
        } else if let Some(direct) = non_dev_deps_by_pkg.get(&name) {
            for dep_name in direct {
                if name_to_manifest.contains_key(dep_name) {
                    workspace_deps.insert(dep_name.clone());
                } else {
                    external_normal_deps.insert(dep_name.clone());
                }
            }
        }

        let dev_deps = dev_deps_by_pkg.remove(&name).unwrap_or_default();
        graph.insert(
            name.clone(),
            MemberNode {
                name,
                ring,
                workspace_deps,
                external_normal_deps,
                dev_deps,
            },
        );
    }

    Ok(ExtractedGraph {
        members: graph,
        external_pkg_deps,
    })
}

fn classify_ring(root: &Path, name: &str, manifest: &Path) -> Result<Ring, String> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let canon_manifest = fs::canonicalize(manifest).unwrap_or_else(|_| manifest.to_path_buf());
    let rel = canon_manifest
        .strip_prefix(&canon_root)
        .unwrap_or(&canon_manifest);
    if rel.starts_with("adapters") {
        return Ok(Ring::Adapter);
    }
    match name {
        "hexcore-kernel" => Ok(Ring::Kernel),
        "hexcore-protocol" | "graph-ir" => Ok(Ring::Protocol),
        "hexcore-ports" => Ok(Ring::Ports),
        "hexcore-app" => Ok(Ring::App),
        "hexcore-runtime" => Ok(Ring::Runtime),
        "hexcore-cli" => Ok(Ring::Cli),
        "xtask" => Ok(Ring::Xtask),
        other => Err(format!(
            "unclassified workspace crate '{other}' at {}: assign to adapters/* or update arch rings",
            rel.display()
        )),
    }
}

fn validate_edge_rules(
    graph: &BTreeMap<String, MemberNode>,
    allowed_kernel_ext: &BTreeSet<String>,
    external_pkg_deps: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), String> {
    for banned in ["hexcore-ui", "hexcore-surface-web", "hexcore-surface-tui"] {
        if graph.contains_key(banned) {
            return Err(format!(
                "M5 retirement violation: banned legacy UI crate `{banned}` must not exist in workspace"
            ));
        }
    }
    for required in [
        "hexcore-kernel",
        "hexcore-protocol",
        "graph-ir",
        "hexcore-ports",
        "hexcore-app",
        "hexcore-runtime",
        "hexcore-cli",
        "xtask",
    ] {
        if !graph.contains_key(required) {
            return Err(format!("missing required workspace crate: {required}"));
        }
    }

    for node in graph.values() {
        // Rule 5: xtask must never be depended on by any workspace member.
        if node.workspace_deps.contains("xtask") {
            return Err(format!(
                "rule 5 violation: workspace member '{}' depends on xtask",
                node.name
            ));
        }

        match node.ring {
            Ring::Kernel => {
                // Rule 1: hexcore-kernel declares zero workspace or dev dependencies, and external
                // normal dependencies are restricted to explicitly allowlisted zero-ext-dep
                // `#![no_std]` sovereign foundation crates in `PURITY.toml` (e.g. `signet-kernel`).
                let forbidden_ext: Vec<&String> = node
                    .external_normal_deps
                    .iter()
                    .filter(|d| !allowed_kernel_ext.contains(d.as_str()))
                    .collect();
                if !node.workspace_deps.is_empty()
                    || !forbidden_ext.is_empty()
                    || !node.dev_deps.is_empty()
                {
                    return Err(format!(
                        "rule 1 violation: hexcore-kernel may depend only on allowlisted zero-dep foundation crates {:?} (workspace={:?}, forbidden_external={:?}, dev={:?})",
                        allowed_kernel_ext, node.workspace_deps, forbidden_ext, node.dev_deps
                    ));
                }
                for ext in &node.external_normal_deps {
                    if let Some(trans) = external_pkg_deps.get(ext)
                        && !trans.is_empty()
                    {
                        return Err(format!(
                            "rule 1 violation: allowlisted foundation crate '{ext}' must have zero external dependencies, found {trans:?}"
                        ));
                    }
                }
            }
            Ring::Protocol => {
                // Zero-dep protocol wire crate: `#![no_std]` + `alloc` with zero workspace/external/dev deps.
                if !node.workspace_deps.is_empty()
                    || !node.external_normal_deps.is_empty()
                    || !node.dev_deps.is_empty()
                {
                    return Err(format!(
                        "rule 1 violation: hexcore-protocol must have zero dependencies (workspace={:?}, external={:?}, dev={:?})",
                        node.workspace_deps, node.external_normal_deps, node.dev_deps
                    ));
                }
            }
            Ring::Ports => {
                // Rule 2: hexcore-ports depends only on hexcore-kernel (including dev-dependencies).
                let invalid_ws: Vec<&String> = node
                    .workspace_deps
                    .iter()
                    .filter(|d| d.as_str() != "hexcore-kernel")
                    .collect();
                let invalid_dev: Vec<&String> = node
                    .dev_deps
                    .iter()
                    .filter(|d| d.as_str() != "hexcore-kernel")
                    .collect();
                if !invalid_ws.is_empty()
                    || !node.external_normal_deps.is_empty()
                    || !invalid_dev.is_empty()
                {
                    return Err(format!(
                        "rule 2 violation: hexcore-ports may depend only on hexcore-kernel (workspace={:?}, external={:?}, dev={:?})",
                        node.workspace_deps, node.external_normal_deps, node.dev_deps
                    ));
                }
            }
            Ring::App => {
                // Rule 7: Pure Layer-3 Sans-I/O `hexcore-app` depends ONLY on `hexcore-kernel`,
                // `hexcore-ports`, and `hexcore-protocol`, with zero external dependencies and zero adapter/runtime edges.
                let invalid_ws: Vec<&String> = node
                    .workspace_deps
                    .iter()
                    .filter(|d| {
                        !matches!(
                            d.as_str(),
                            "hexcore-kernel" | "hexcore-ports" | "hexcore-protocol"
                        )
                    })
                    .collect();
                let invalid_dev: Vec<&String> = node
                    .dev_deps
                    .iter()
                    .filter(|d| {
                        !matches!(
                            d.as_str(),
                            "hexcore-kernel" | "hexcore-ports" | "hexcore-protocol"
                        )
                    })
                    .collect();
                if !invalid_ws.is_empty()
                    || !node.external_normal_deps.is_empty()
                    || !invalid_dev.is_empty()
                {
                    return Err(format!(
                        "FORBIDDEN [app-depends-outside-core-and-ports]: '{}' must depend only on hexcore-kernel and hexcore-ports with zero external deps (workspace={:?}, external={:?}, dev={:?})",
                        node.name, node.workspace_deps, node.external_normal_deps, node.dev_deps
                    ));
                }
            }
            Ring::Adapter => {
                // Rule 3: adapters/* depend only inward on hexcore-ports, hexcore-kernel, or hexcore-protocol,
                // never laterally or on runtime.
                for dep in &node.workspace_deps {
                    let ok = matches!(
                        dep.as_str(),
                        "hexcore-ports" | "hexcore-kernel" | "hexcore-protocol"
                    );
                    if !ok {
                        return Err(format!(
                            "rule 3 violation: adapter '{}' has forbidden workspace edge to '{}'",
                            node.name, dep
                        ));
                    }
                }
            }
            Ring::Runtime => {
                // Rule 4: hexcore-runtime may depend inward on kernel, protocol, ports, app, and adapters,
                // never cli.
                for dep in &node.workspace_deps {
                    if let Some(target) = graph.get(dep)
                        && !matches!(
                            target.ring,
                            Ring::Kernel | Ring::Protocol | Ring::Ports | Ring::App | Ring::Adapter
                        )
                    {
                        return Err(format!(
                            "rule 4 violation: hexcore-runtime has non-inward edge to '{}'",
                            dep
                        ));
                    }
                }
                if !node.external_normal_deps.is_empty() {
                    return Err(format!(
                        "sovereign zero-dep violation: default hexcore-runtime has external normal deps {:?}",
                        node.external_normal_deps
                    ));
                }
            }
            Ring::Cli => {
                // Rule 4: hexcore-cli orchestrates through hexcore-app, hexcore-runtime, ports, ui,
                // and adapters, never depending directly on hexcore-kernel (prevents split-brain loops).
                for dep in &node.workspace_deps {
                    if let Some(target) = graph.get(dep)
                        && matches!(target.ring, Ring::Kernel | Ring::Cli | Ring::Xtask)
                    {
                        return Err(format!(
                            "rule 4 violation: hexcore-cli has forbidden edge to '{}' (must orchestrate via hexcore-app/hexcore-runtime)",
                            dep
                        ));
                    }
                }
                if !node.external_normal_deps.is_empty() {
                    return Err(format!(
                        "sovereign zero-dep violation: default hexcore-cli has external normal deps {:?}",
                        node.external_normal_deps
                    ));
                }
            }
            Ring::Xtask => {}
        }
    }

    Ok(())
}

fn verify_crate_invariants(root: &Path) -> Result<(), String> {
    let root_toml = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| format!("failed to read Cargo.toml: {e}"))?;
    if !root_toml.contains("unsafe_code = \"deny\"") {
        return Err(
            "root Cargo.toml must set [workspace.lints.rust] unsafe_code = \"deny\"".into(),
        );
    }
    if root_toml.contains("unsafe_code = \"forbid\"") {
        return Err(
            "root Cargo.toml must use unsafe_code = \"deny\" (not forbid) to allow audited outer adapters"
                .into(),
        );
    }

    let kernel_lib = fs::read_to_string(root.join("crates/hexcore-kernel/src/lib.rs"))
        .map_err(|e| format!("failed to read crates/hexcore-kernel/src/lib.rs: {e}"))?;
    for required in [
        "#![no_std]",
        "#![forbid(unsafe_code)]",
        "extern crate alloc;",
    ] {
        if !kernel_lib.contains(required) {
            return Err(format!(
                "crates/hexcore-kernel/src/lib.rs must declare `{required}`"
            ));
        }
    }

    let protocol_lib = fs::read_to_string(root.join("crates/hexcore-protocol/src/lib.rs"))
        .map_err(|e| format!("failed to read crates/hexcore-protocol/src/lib.rs: {e}"))?;
    for required in [
        "#![no_std]",
        "#![forbid(unsafe_code)]",
        "extern crate alloc;",
    ] {
        if !protocol_lib.contains(required) {
            return Err(format!(
                "crates/hexcore-protocol/src/lib.rs must declare `{required}`"
            ));
        }
    }

    let graph_ir_lib = fs::read_to_string(root.join("crates/graph-ir/src/lib.rs"))
        .map_err(|e| format!("failed to read crates/graph-ir/src/lib.rs: {e}"))?;
    for required in [
        "#![no_std]",
        "#![forbid(unsafe_code)]",
        "extern crate alloc;",
    ] {
        if !graph_ir_lib.contains(required) {
            return Err(format!(
                "crates/graph-ir/src/lib.rs must declare `{required}`"
            ));
        }
    }

    let ports_lib = fs::read_to_string(root.join("crates/hexcore-ports/src/lib.rs"))
        .map_err(|e| format!("failed to read crates/hexcore-ports/src/lib.rs: {e}"))?;
    for required in [
        "#![no_std]",
        "#![forbid(unsafe_code)]",
        "extern crate alloc;",
    ] {
        if !ports_lib.contains(required) {
            return Err(format!(
                "crates/hexcore-ports/src/lib.rs must declare `{required}`"
            ));
        }
    }

    let app_lib = fs::read_to_string(root.join("crates/hexcore-app/src/lib.rs"))
        .map_err(|e| format!("failed to read crates/hexcore-app/src/lib.rs: {e}"))?;
    for required in [
        "#![no_std]",
        "#![forbid(unsafe_code)]",
        "extern crate alloc;",
    ] {
        if !app_lib.contains(required) {
            return Err(format!(
                "crates/hexcore-app/src/lib.rs must declare `{required}`"
            ));
        }
    }
    verify_app_no_ambient_io(root)?;

    for retired in [
        "crates/hexcore-ui",
        "adapters/surface-web",
        "adapters/surface-tui",
        "crates/hexcore-ports/src/visual.rs",
    ] {
        if root.join(retired).exists() {
            return Err(format!(
                "M5 retirement violation: `{retired}` must be deleted"
            ));
        }
    }

    let clippy_toml = fs::read_to_string(root.join("crates/hexcore-kernel/clippy.toml"))
        .map_err(|e| format!("failed to read crates/hexcore-kernel/clippy.toml: {e}"))?;
    if !(clippy_toml.contains("disallowed-types") && clippy_toml.contains("disallowed-methods")) {
        return Err(
            "crates/hexcore-kernel/clippy.toml must configure disallowed-types and disallowed-methods"
                .into(),
        );
    }
    Ok(())
}

/// Ensures `crates/hexcore-app/src/` remains strictly Sans-I/O with zero ambient I/O calls.
fn verify_app_no_ambient_io(root: &Path) -> Result<(), String> {
    const FORBIDDEN_AMBIENT: &[&str] = &[
        "std::fs",
        "Command::new",
        "std::env",
        "Instant::now",
        "SystemTime::now",
        "std::net",
        "std::process",
    ];
    let app_src = root.join("crates/hexcore-app/src");
    if !app_src.is_dir() {
        return Err("missing crates/hexcore-app/src directory".into());
    }
    let mut files = Vec::new();
    collect_rs_files_recursive(&app_src, &mut files)?;
    for path in files {
        let body = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        for forbidden in FORBIDDEN_AMBIENT {
            if body.contains(forbidden) {
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                return Err(format!(
                    "FORBIDDEN [app-ambient-io]: `{rel}` references forbidden ambient I/O token `{forbidden}`"
                ));
            }
        }
    }
    Ok(())
}

fn collect_rs_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = map_io(entry, dir)?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files_recursive(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn map_io<T>(res: std::io::Result<T>, dir: &Path) -> Result<T, String> {
    res.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))
}

fn verify_unsafe_allowlist(root: &Path) -> Result<(), String> {
    const ALLOWED_PREFIXES: &[&str] = &[
        "adapters/arena/",
        "adapters/sandbox/",
        "adapters/surface-http/src/peercred.rs",
        "crates/hexcore-cli/",
    ];
    for top in ["crates", "adapters"] {
        let dir = root.join(top);
        if !dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_rs_files_recursive(&dir, &mut files)?;
        for path in files {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if ALLOWED_PREFIXES.iter().any(|p| rel.starts_with(p)) {
                continue;
            }
            let body = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            if body.contains("allow(unsafe_code)") {
                return Err(format!(
                    "unsafe allowlist violation: `{rel}` uses `allow(unsafe_code)` outside audited crates ({ALLOWED_PREFIXES:?})"
                ));
            }
        }
    }
    Ok(())
}

fn verify_single_brain_invariants(root: &Path) -> Result<(), String> {
    let cli_src = root.join("crates/hexcore-cli/src");
    let mut cli_files = Vec::new();
    collect_rs_files_recursive(&cli_src, &mut cli_files)?;
    for path in cli_files {
        let body = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        for forbidden in [
            "hexcore_kernel::step",
            "stream_conversation",
            "StratifiedPrompt::flat",
            "port.stream(",
        ] {
            if body.contains(forbidden) {
                return Err(format!(
                    "single-brain violation: {} references `{forbidden}` outside hexcore-runtime",
                    path.display()
                ));
            }
        }
    }

    let openai_src = root.join("adapters/llm-openai-compat/src");
    let mut openai_files = Vec::new();
    collect_rs_files_recursive(&openai_src, &mut openai_files)?;
    for path in openai_files {
        let body = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if body.contains("fn stream_conversation") {
            return Err(format!(
                "single-brain violation: {} defines side-door `stream_conversation` bypassing ModelStreamPort::stream",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Prevents sprint/wave-numbered (`w7_*`, `w16_*`, `wave8_*`, `cmd_w16_*`) and version-stamped
/// (`v010_alpha_*`, `v0_1_*`) Rust file accretion across `crates/` and `adapters/`.
fn verify_evergreen_file_naming(root: &Path) -> Result<(), String> {
    fn has_digit_prefix_underscore(rest: &str) -> bool {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0 && rest.as_bytes().get(digits) == Some(&b'_')
    }

    fn is_banned_wave_or_version_stem(stem: &str) -> bool {
        let lower = stem.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix('w')
            && has_digit_prefix_underscore(rest)
        {
            return true;
        }
        if let Some(rest) = lower.strip_prefix("wave")
            && has_digit_prefix_underscore(rest)
        {
            return true;
        }
        if let Some(rest) = lower.strip_prefix("hx")
            && has_digit_prefix_underscore(rest)
        {
            return true;
        }
        if let Some(rest) = lower.strip_prefix("cmd_w")
            && has_digit_prefix_underscore(rest)
        {
            return true;
        }
        if let Some(rest) = lower.strip_prefix('v')
            && rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && (lower.contains("_alpha") || lower.contains("_beta") || lower.contains("_rc"))
        {
            return true;
        }
        if let Some((_, suffix)) = lower.rsplit_once("_v")
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
        false
    }

    let mut rs_files = Vec::new();
    for top in ["crates", "adapters"] {
        let dir = root.join(top);
        if dir.is_dir() {
            collect_rs_files_recursive(&dir, &mut rs_files)?;
        }
    }
    for path in rs_files {
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            && is_banned_wave_or_version_stem(stem)
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            return Err(format!(
                "evergreen naming violation: `{rel}` uses wave-numbered or version-stamped filename `{stem}.rs`; name modules and tests after enduring domain invariants"
            ));
        }
    }
    Ok(())
}

/// Enforces `HX-SPEC-09` / `HX-SPEC-10`: default Zone 1 toolbelt (`workspace_tool_specs`)
/// must stay `<= 13` canonical tools and `<= 12_288` serialized schema bytes with zero duplicate wave aliases.
fn verify_zone1_toolbelt_budget() -> Result<(), String> {
    let core_specs = hexcore_runtime::workspace_tool_specs(true);
    if core_specs.is_empty() || core_specs.len() > 13 {
        return Err(format!(
            "Zone-1 core toolbelt budget violation: expected 1..=13 core tools, found {}",
            core_specs.len()
        ));
    }
    let core_bytes: usize = core_specs
        .iter()
        .map(|s| s.name.len() + s.description.len() + s.parameters_json.len() + 48)
        .sum();
    if core_bytes > 12_288 {
        return Err(format!(
            "Zone-1 core toolbelt schema byte budget exceeded: {core_bytes} bytes > 12_288 bytes"
        ));
    }
    let full_specs = hexcore_runtime::workspace_tool_specs_with_profile(
        true,
        hexcore_runtime::ToolbeltProfile::full(),
    );
    let full_bytes: usize = full_specs
        .iter()
        .map(|s| s.name.len() + s.description.len() + s.parameters_json.len() + 48)
        .sum();
    if full_specs.len() < core_specs.len() || full_specs.len() > 30 || full_bytes > 22_528 {
        return Err(format!(
            "Zone-1 full-featured toolbelt budget exceeded: {} tools ({full_bytes} bytes > 22_528)",
            full_specs.len()
        ));
    }
    for banned_dup in [
        "read_slice",
        "patch_apply",
        "search_files",
        "search_literals",
        "read_outline",
        "exec_command",
    ] {
        if full_specs.iter().any(|s| s.name == banned_dup) {
            return Err(format!(
                "Zone-1 toolbelt duplicate alias violation: legacy `{banned_dup}` still injected into Zone 1"
            ));
        }
    }
    Ok(())
}

/// Enforces `HX-SPEC-10`: positive composition-root reachability so critical runtime capabilities
/// (`WalLedgerStore`, `CEGIS_ORACLE`, `ModelRouter::from_backend`, `detect_enclosing_vcs_root`,
/// `SessionSupervisor`, `ControlCommand`) cannot regress into unreferenced dark code.
fn verify_composition_root_reachability(root: &Path) -> Result<(), String> {
    let cli_main = fs::read_to_string(root.join("crates/hexcore-cli/src/main.rs"))
        .map_err(|e| format!("failed to read hexcore-cli/src/main.rs: {e}"))?;
    for required in [
        "WalLedgerStore",
        "CEGIS_ORACLE",
        "ModelRouter::from_backend",
        "detect_enclosing_vcs_root",
    ] {
        if !cli_main.contains(required) {
            return Err(format!(
                "composition-root reachability violation: `crates/hexcore-cli/src/main.rs` fails to wire `{required}`"
            ));
        }
    }
    for forbidden_global in ["set_process_edit_posture", "set_process_allow_net"] {
        if cli_main.contains(forbidden_global) {
            return Err(format!(
                "composition-root session isolation violation: `crates/hexcore-cli/src/main.rs` mutates global `{forbidden_global}`"
            ));
        }
    }

    let driver_src = fs::read_to_string(root.join("crates/hexcore-runtime/src/surface_driver.rs"))
        .map_err(|e| format!("failed to read surface_driver.rs: {e}"))?;
    for required in [
        "SessionSupervisor",
        "ControlCommand",
        "SubmissionKind::Control",
    ] {
        if !driver_src.contains(required) {
            return Err(format!(
                "CQRS control-plane reachability violation: `surface_driver.rs` fails to wire `{required}`"
            ));
        }
    }
    Ok(())
}

fn collect_source_and_manifest_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = map_io(entry, dir)?;
        let path = entry.path();
        if path.is_dir() {
            collect_source_and_manifest_files(&path, out)?;
        } else if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("rs" | "toml")
        ) {
            out.push(path);
        }
    }
    Ok(())
}

/// Ensures inner hexagon crates (`hexcore-kernel`, `hexcore-ports`, `hexcore-app`, `hexcore-runtime`)
/// remain strictly model-agnostic and never reference `qwen4`/`qwen_4`/`lfm2`/`lfm_2` identifiers.
fn verify_model_agnostic_inner_crates(root: &Path) -> Result<(), String> {
    const INNER_CRATES: &[&str] = &[
        "crates/hexcore-kernel",
        "crates/hexcore-ports",
        "crates/hexcore-app",
        "crates/hexcore-runtime",
    ];
    const FORBIDDEN_VENDORS: &[&str] = &["qwen4", "qwen_4", "lfm2", "lfm_2"];
    for rel_dir in INNER_CRATES {
        let dir = root.join(rel_dir);
        if !dir.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_source_and_manifest_files(&dir, &mut files)?;
        for path in files {
            let body = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let lower = body.to_ascii_lowercase();
            for forbidden in FORBIDDEN_VENDORS {
                if lower.contains(forbidden) {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    return Err(format!(
                        "model-agnostic inner-crate violation: `{rel}` references forbidden `{forbidden}` symbol (move model specifics to `adapters/dialect-*`)"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Ensures Sovereign Hexagonal Standardization governance manifests exist and declare required sections.
fn verify_governance_metadata(root: &Path) -> Result<(), String> {
    let required_files = [
        ("docs/architecture/capabilities.toml", "[capabilities."),
        ("crates/hexcore-kernel/PURITY.toml", "no_std = true"),
        ("verification/trust-boundary.toml", "[protected.verifier]"),
    ];
    for (rel, marker) in required_files {
        let path = root.join(rel);
        let body = fs::read_to_string(&path)
            .map_err(|e| format!("missing governance manifest `{rel}`: {e}"))?;
        if !body.contains(marker) {
            return Err(format!(
                "governance manifest `{rel}` missing required marker `{marker}`"
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CapabilitySpec {
    id: String,
    owner: String,
    layer: String,
    status: String,
    api_surface: String,
    cli_command: String,
    forbid_redefinition: Vec<String>,
}

fn parse_toml_quoted_value(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim();
    let rest = trimmed.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn parse_capabilities_toml(body: &str) -> Result<Vec<CapabilitySpec>, String> {
    let mut specs = Vec::new();
    let mut current: Option<CapabilitySpec> = None;

    for raw_line in body.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(id) = line
            .strip_prefix("[capabilities.")
            .and_then(|s| s.strip_suffix(']'))
        {
            if let Some(prev) = current.take() {
                specs.push(prev);
            }
            current = Some(CapabilitySpec {
                id: id.trim().to_owned(),
                owner: String::new(),
                layer: String::new(),
                status: String::new(),
                api_surface: String::new(),
                cli_command: String::new(),
                forbid_redefinition: Vec::new(),
            });
            continue;
        }
        let Some(spec) = current.as_mut() else {
            continue;
        };
        if let Some((key, rhs)) = line.split_once('=') {
            match key.trim() {
                "owner" => spec.owner = parse_toml_quoted_value(rhs).unwrap_or_default(),
                "layer" => spec.layer = parse_toml_quoted_value(rhs).unwrap_or_default(),
                "status" => spec.status = parse_toml_quoted_value(rhs).unwrap_or_default(),
                "api_surface" => {
                    spec.api_surface = parse_toml_quoted_value(rhs).unwrap_or_default();
                }
                "cli_command" => {
                    spec.cli_command = parse_toml_quoted_value(rhs).unwrap_or_default();
                }
                "forbid_redefinition" => {
                    spec.forbid_redefinition = parse_toml_string_list(rhs);
                }
                _ => {}
            }
        }
    }
    if let Some(last) = current.take() {
        specs.push(last);
    }
    if specs.is_empty() {
        return Err("docs/architecture/capabilities.toml declares zero capabilities".into());
    }
    for spec in &specs {
        if spec.status == "active" {
            if spec.owner.is_empty() || spec.layer.is_empty() {
                return Err(format!(
                    "capability `{}` missing required `owner` or `layer`",
                    spec.id
                ));
            }
            if spec.api_surface.is_empty() {
                return Err(format!(
                    "capability `{}` missing required `api_surface`",
                    spec.id
                ));
            }
            if spec.cli_command.is_empty() {
                return Err(format!(
                    "capability `{}` missing required `cli_command`",
                    spec.id
                ));
            }
        }
    }
    Ok(specs)
}

fn owner_crate_dir(owner: &str) -> &str {
    owner.split("::").next().unwrap_or("")
}

/// Verifies `docs/architecture/capabilities.toml` 1:1 against `hexcore capabilities --format json`
/// and scans non-owner crates for forbidden redefinitions.
pub fn verify_capabilities_1to1(root: &Path) -> Result<usize, String> {
    let body = fs::read_to_string(root.join("docs/architecture/capabilities.toml"))
        .map_err(|e| format!("failed to read docs/architecture/capabilities.toml: {e}"))?;
    let specs = parse_capabilities_toml(&body)?;
    let active: Vec<&CapabilitySpec> = specs.iter().filter(|s| s.status == "active").collect();

    // Scan workspace source files for forbidden duplicate definitions outside the owner crate.
    let mut source_files = Vec::new();
    for top in ["crates", "adapters"] {
        let dir = root.join(top);
        if dir.is_dir() {
            collect_rs_files_recursive(&dir, &mut source_files)?;
        }
    }
    for path in &source_files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.contains("/tests/") {
            continue;
        }
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read `{rel}` during capability scan: {e}"))?;
        for spec in &active {
            let owner_crate = owner_crate_dir(&spec.owner);
            let owner_prefix = format!("crates/{owner_crate}/");
            if rel.starts_with(&owner_prefix) {
                continue;
            }
            for pattern in &spec.forbid_redefinition {
                if !pattern.is_empty() && text.contains(pattern.as_str()) {
                    return Err(format!(
                        "capability redefinition violation: `{rel}` defines `{pattern}` owned by `{}` ({})",
                        spec.owner, spec.id
                    ));
                }
            }
        }
    }

    // Verify 1:1 live CLI parity by executing `hexcore capabilities --format json`.
    let output = Command::new("cargo")
        .current_dir(root)
        .args([
            "run",
            "--locked",
            "--quiet",
            "-p",
            "hexcore-cli",
            "--",
            "capabilities",
            "--format",
            "json",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to execute `hexcore capabilities --format json`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`hexcore capabilities --format json` exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if !output.stderr.is_empty() {
        return Err(format!(
            "`hexcore capabilities --format json` emitted stderr noise on stdout pipe: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("`hexcore capabilities` emitted invalid UTF-8: {e}"))?;
    let parsed = Json::parse(stdout.trim())
        .map_err(|e| format!("`hexcore capabilities` emitted invalid JSON: {e}"))?;
    if parsed.field("ok").and_then(Json::as_bool) != Some(true) {
        return Err("`hexcore capabilities --format json` did not return `\"ok\":true`".into());
    }
    if parsed.field("binary").and_then(Json::as_str) != Some("hexcore") {
        return Err(
            "`hexcore capabilities --format json` did not return `\"binary\":\"hexcore\"`".into(),
        );
    }
    let cli_caps = parsed
        .field("capabilities")
        .and_then(Json::as_array)
        .ok_or("`hexcore capabilities --format json` missing `capabilities` array")?;

    let mut cli_by_id: BTreeMap<String, &Json> = BTreeMap::new();
    for entry in cli_caps {
        let Some(id) = entry.field("id").and_then(Json::as_str) else {
            return Err("`hexcore capabilities` entry missing `id` string".into());
        };
        if cli_by_id.insert(id.to_owned(), entry).is_some() {
            return Err(format!(
                "`hexcore capabilities` emitted duplicate capability id `{id}`"
            ));
        }
    }

    for spec in &active {
        let Some(entry) = cli_by_id.remove(&spec.id) else {
            return Err(format!(
                "capability `{}` in capabilities.toml is missing from `hexcore capabilities --format json`",
                spec.id
            ));
        };
        for (field, expected) in [
            ("owner", spec.owner.as_str()),
            ("layer", spec.layer.as_str()),
            ("api_surface", spec.api_surface.as_str()),
            ("cli_command", spec.cli_command.as_str()),
        ] {
            let actual = entry.field(field).and_then(Json::as_str).unwrap_or("");
            if actual != expected {
                return Err(format!(
                    "capability `{}` mismatch on `{field}`: capabilities.toml=`{expected}` vs CLI=`{actual}`",
                    spec.id
                ));
            }
        }
    }
    if !cli_by_id.is_empty() {
        let extra: Vec<&String> = cli_by_id.keys().collect();
        return Err(format!(
            "`hexcore capabilities --format json` advertises unregistered capability IDs: {extra:?}"
        ));
    }

    Ok(active.len())
}

/// Proves `crates/hexcore-kernel/clippy.toml` actually rejects ambient I/O paths.
fn verify_negative_ambient_fixture(root: &Path) -> Result<(), String> {
    let guard = TempDirGuard::create("hexcore-arch-negative-probe")?;
    let probe_dir = &guard.path;
    fs::create_dir_all(probe_dir.join("src"))
        .map_err(|e| format!("failed to create probe src dir: {e}"))?;

    fs::copy(
        root.join("crates/hexcore-kernel/clippy.toml"),
        probe_dir.join("clippy.toml"),
    )
    .map_err(|e| format!("failed to copy clippy.toml into negative probe: {e}"))?;
    if root.join("rust-toolchain.toml").is_file() {
        fs::copy(
            root.join("rust-toolchain.toml"),
            probe_dir.join("rust-toolchain.toml"),
        )
        .map_err(|e| format!("failed to copy rust-toolchain.toml into negative probe: {e}"))?;
    }

    fs::write(
        probe_dir.join("Cargo.toml"),
        "[workspace]\n\n[package]\nname = \"ambient-effect-negative-probe\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
    )
    .map_err(|e| format!("failed to write negative probe Cargo.toml: {e}"))?;

    fs::write(
        probe_dir.join("src/lib.rs"),
        r#"#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

pub fn forbidden_clock_and_fs() -> bool {
    let _now = std::time::Instant::now();
    std::fs::read_to_string("forbidden").is_ok()
}
"#,
    )
    .map_err(|e| format!("failed to write negative probe src/lib.rs: {e}"))?;

    let target_dir = probe_dir.join("target");
    let output = Command::new("cargo")
        .current_dir(probe_dir)
        .env("TMPDIR", probe_dir)
        .arg("clippy")
        .arg("--offline")
        .arg("--target-dir")
        .arg(&target_dir)
        .args(["--", "-D", "warnings"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to execute negative ambient-effect probe: {e}"))?;

    if output.status.success() {
        return Err(
            "negative ambient-effect fixture compiled unexpectedly; clippy.toml deny list failed to fire"
                .into(),
        );
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    if !(stderr.contains("disallowed_methods") || stderr.contains("disallowed_types")) {
        return Err(format!(
            "negative ambient-effect fixture failed for an unexpected reason instead of Clippy disallowed lints:\n{stderr}"
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, ring: Ring, deps: &[&str]) -> (String, MemberNode) {
        (
            name.to_owned(),
            MemberNode {
                name: name.to_owned(),
                ring,
                workspace_deps: deps.iter().map(|s| (*s).to_owned()).collect(),
                external_normal_deps: BTreeSet::new(),
                dev_deps: BTreeSet::new(),
            },
        )
    }

    fn valid_graph() -> BTreeMap<String, MemberNode> {
        let mut kernel = node("hexcore-kernel", Ring::Kernel, &[]);
        kernel.1.external_normal_deps.insert("signet-kernel".into());
        BTreeMap::from([
            kernel,
            node("hexcore-protocol", Ring::Protocol, &[]),
            node("graph-ir", Ring::Protocol, &[]),
            node("hexcore-ports", Ring::Ports, &["hexcore-kernel"]),
            node(
                "hexcore-app",
                Ring::App,
                &["hexcore-kernel", "hexcore-ports"],
            ),
            node(
                "llm-fake",
                Ring::Adapter,
                &["hexcore-ports", "hexcore-kernel"],
            ),
            node(
                "hexcore-runtime",
                Ring::Runtime,
                &["hexcore-kernel", "hexcore-ports", "hexcore-app", "llm-fake"],
            ),
            node(
                "hexcore-cli",
                Ring::Cli,
                &["hexcore-app", "hexcore-runtime", "hexcore-protocol"],
            ),
            node("xtask", Ring::Xtask, &[]),
        ])
    }

    fn allowed_kernel_ext() -> BTreeSet<String> {
        BTreeSet::from(["signet-kernel".into()])
    }

    fn valid_ext_deps() -> BTreeMap<String, BTreeSet<String>> {
        BTreeMap::from([("signet-kernel".into(), BTreeSet::new())])
    }

    #[test]
    fn accepts_valid_inward_and_disjoint_ui_graph() {
        assert!(
            validate_edge_rules(&valid_graph(), &allowed_kernel_ext(), &valid_ext_deps()).is_ok()
        );
    }

    #[test]
    fn rejects_app_depending_outside_core_and_ports() {
        let mut g1 = valid_graph();
        g1.get_mut("hexcore-app")
            .unwrap()
            .workspace_deps
            .insert("llm-fake".into());
        let err1 = validate_edge_rules(&g1, &allowed_kernel_ext(), &valid_ext_deps()).unwrap_err();
        assert!(err1.contains("FORBIDDEN [app-depends-outside-core-and-ports]"));

        let mut g2 = valid_graph();
        g2.get_mut("hexcore-app")
            .unwrap()
            .workspace_deps
            .insert("hexcore-runtime".into());
        let err2 = validate_edge_rules(&g2, &allowed_kernel_ext(), &valid_ext_deps()).unwrap_err();
        assert!(err2.contains("FORBIDDEN [app-depends-outside-core-and-ports]"));

        let mut g3 = valid_graph();
        g3.get_mut("hexcore-app")
            .unwrap()
            .external_normal_deps
            .insert("serde".into());
        let err3 = validate_edge_rules(&g3, &allowed_kernel_ext(), &valid_ext_deps()).unwrap_err();
        assert!(err3.contains("FORBIDDEN [app-depends-outside-core-and-ports]"));
    }

    #[test]
    fn rejects_non_allowlisted_or_impure_kernel_external_dep() {
        let mut g1 = valid_graph();
        g1.get_mut("hexcore-kernel")
            .unwrap()
            .external_normal_deps
            .insert("tokio".into());
        assert!(
            validate_edge_rules(&g1, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 1")
        );

        let impure_ext =
            BTreeMap::from([("signet-kernel".into(), BTreeSet::from(["serde".into()]))]);
        assert!(
            validate_edge_rules(&valid_graph(), &allowed_kernel_ext(), &impure_ext)
                .unwrap_err()
                .contains("rule 1")
        );
    }

    #[test]
    fn rejects_retired_legacy_ui_crates_in_graph() {
        for banned in ["hexcore-ui", "hexcore-surface-web", "hexcore-surface-tui"] {
            let mut g = valid_graph();
            g.insert(
                banned.to_string(),
                node(banned, Ring::Adapter, &["hexcore-ports"]).1,
            );
            assert!(
                validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                    .unwrap_err()
                    .contains("M5 retirement violation")
            );
        }
    }

    #[test]
    fn rejects_kernel_workspace_dependency() {
        let mut g = valid_graph();
        g.get_mut("hexcore-kernel")
            .unwrap()
            .workspace_deps
            .insert("hexcore-ports".into());
        assert!(
            validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 1")
        );
    }

    #[test]
    fn rejects_ports_depending_on_adapter() {
        let mut g = valid_graph();
        g.get_mut("hexcore-ports")
            .unwrap()
            .workspace_deps
            .insert("llm-fake".into());
        assert!(
            validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 2")
        );
    }

    #[test]
    fn rejects_lateral_adapter_edge() {
        let mut g = valid_graph();
        g.insert(
            "arena".into(),
            node("arena", Ring::Adapter, &["hexcore-ports"]).1,
        );
        g.get_mut("llm-fake")
            .unwrap()
            .workspace_deps
            .insert("arena".into());
        assert!(
            validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 3")
        );
    }

    #[test]
    fn rejects_runtime_depending_on_cli() {
        let mut g = valid_graph();
        g.get_mut("hexcore-runtime")
            .unwrap()
            .workspace_deps
            .insert("hexcore-cli".into());
        assert!(
            validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 4")
        );
    }

    #[test]
    fn rejects_cli_depending_directly_on_kernel() {
        let mut g = valid_graph();
        g.get_mut("hexcore-cli")
            .unwrap()
            .workspace_deps
            .insert("hexcore-kernel".into());
        assert!(
            validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 4")
        );
    }

    #[test]
    fn rejects_dependency_on_xtask() {
        let mut g = valid_graph();
        g.get_mut("hexcore-cli")
            .unwrap()
            .workspace_deps
            .insert("xtask".into());
        assert!(
            validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 5")
        );
    }

    #[test]
    fn single_brain_scan_catches_nested_submodules() {
        let guard = TempDirGuard::create("hexcore-nested-scan").unwrap();
        let nested_cli = guard.path.join("crates/hexcore-cli/src/cmd");
        let nested_adp = guard.path.join("adapters/llm-openai-compat/src/wire");
        fs::create_dir_all(&nested_cli).unwrap();
        fs::create_dir_all(&nested_adp).unwrap();
        fs::write(
            nested_cli.join("mod.rs"),
            "pub fn bad() { let _ = \"hexcore_kernel::step\"; }\n",
        )
        .unwrap();
        fs::write(nested_adp.join("mod.rs"), "pub fn ok() {}\n").unwrap();
        let err = verify_single_brain_invariants(&guard.path).unwrap_err();
        assert!(err.contains("single-brain violation"));
    }

    #[test]
    fn rejects_inner_crate_dev_dependencies() {
        let mut g = valid_graph();
        g.get_mut("hexcore-kernel")
            .unwrap()
            .dev_deps
            .insert("tempfile".into());
        assert!(
            validate_edge_rules(&g, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 1")
        );

        let mut g2 = valid_graph();
        g2.get_mut("hexcore-ports")
            .unwrap()
            .dev_deps
            .insert("proptest".into());
        assert!(
            validate_edge_rules(&g2, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 2")
        );
    }

    #[test]
    fn rejects_disallowed_unsafe_code_allowlist() {
        let guard = TempDirGuard::create("hexcore-unsafe-allowlist").unwrap();
        let rt_src = guard.path.join("crates/hexcore-runtime/src");
        fs::create_dir_all(&rt_src).unwrap();
        fs::write(rt_src.join("bad.rs"), "#[allow(unsafe_code)]\nfn f() {}\n").unwrap();
        let err = verify_unsafe_allowlist(&guard.path).unwrap_err();
        assert!(err.contains("unsafe allowlist violation"));
    }

    #[test]
    fn rejects_ambient_io_in_hexcore_app() {
        let guard = TempDirGuard::create("hexcore-app-ambient-guard").unwrap();
        let app_src = guard.path.join("crates/hexcore-app/src");
        fs::create_dir_all(&app_src).unwrap();
        fs::write(
            app_src.join("bad.rs"),
            "pub fn bad() { let _ = std::fs::read(\"x\"); }\n",
        )
        .unwrap();
        let err = verify_app_no_ambient_io(&guard.path).unwrap_err();
        assert!(err.contains("FORBIDDEN [app-ambient-io]"));
    }

    #[test]
    fn rejects_capabilities_missing_api_or_cli_command() {
        let toml = r#"
[capabilities.missing-cli]
owner = "hexcore-kernel::json::Json"
layer = "kernel"
status = "active"
api_surface = "hexcore_app::parse_json_document"
"#;
        let err = parse_capabilities_toml(toml).unwrap_err();
        assert!(err.contains("missing required `cli_command`"));
    }

    #[test]
    fn rejects_qwen4_and_lfm2_leak_in_inner_crates() {
        let guard = TempDirGuard::create("hexcore-model-agnostic-guard").unwrap();
        let rt_src = guard.path.join("crates/hexcore-runtime/src");
        fs::create_dir_all(&rt_src).unwrap();
        fs::write(rt_src.join("leak.rs"), "pub const BAD: &str = \"Qwen4\";\n").unwrap();
        let err = verify_model_agnostic_inner_crates(&guard.path).unwrap_err();
        assert!(err.contains("model-agnostic inner-crate violation"));

        fs::write(rt_src.join("leak.rs"), "pub const BAD: &str = \"lfm2\";\n").unwrap();
        let err2 = verify_model_agnostic_inner_crates(&guard.path).unwrap_err();
        assert!(err2.contains("model-agnostic inner-crate violation"));
    }

    #[test]
    fn protocol_ring_enforces_zero_deps_and_allows_outer_callers_except_ports() {
        let mut g_ok = valid_graph();
        g_ok.get_mut("hexcore-app")
            .unwrap()
            .workspace_deps
            .insert("hexcore-protocol".into());
        g_ok.get_mut("hexcore-runtime")
            .unwrap()
            .workspace_deps
            .insert("hexcore-protocol".into());
        g_ok.get_mut("hexcore-cli")
            .unwrap()
            .workspace_deps
            .insert("hexcore-protocol".into());
        assert!(validate_edge_rules(&g_ok, &allowed_kernel_ext(), &valid_ext_deps()).is_ok());

        let mut g_proto_dep = valid_graph();
        g_proto_dep
            .get_mut("hexcore-protocol")
            .unwrap()
            .workspace_deps
            .insert("hexcore-kernel".into());
        assert!(
            validate_edge_rules(&g_proto_dep, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("hexcore-protocol must have zero dependencies")
        );

        let mut g_ports_dep = valid_graph();
        g_ports_dep
            .get_mut("hexcore-ports")
            .unwrap()
            .workspace_deps
            .insert("hexcore-protocol".into());
        assert!(
            validate_edge_rules(&g_ports_dep, &allowed_kernel_ext(), &valid_ext_deps())
                .unwrap_err()
                .contains("rule 2")
        );
    }

    #[test]
    fn rejects_version_suffixed_rust_filenames_in_evergreen_gate() {
        let guard = TempDirGuard::create("hexcore-evergreen-v-suffix").unwrap();
        let rt_src = guard.path.join("crates/hexcore-runtime/src");
        fs::create_dir_all(&rt_src).unwrap();
        fs::write(rt_src.join("protocol_uds.rs"), "pub fn ok() {}\n").unwrap();
        assert!(verify_evergreen_file_naming(&guard.path).is_ok());

        for bad in ["uds_v1.rs", "protocol_v2.rs", "turn_v10.rs"] {
            let p = rt_src.join(bad);
            fs::write(&p, "pub fn bad() {}\n").unwrap();
            let err = verify_evergreen_file_naming(&guard.path).unwrap_err();
            assert!(
                err.contains("evergreen naming violation"),
                "expected rejection for {bad}, got: {err}"
            );
            fs::remove_file(&p).unwrap();
        }
    }

    #[test]
    fn scratch_base_prefers_tmpdir_then_data_tmp_then_fallback() {
        let guard = TempDirGuard::create("hexcore-scratch-order").unwrap();
        let fake_data = guard.path.join("data-tmp");
        let fake_env = guard.path.join("env-tmp");
        let fake_fallback = guard.path.join("sys-tmp");
        fs::create_dir_all(&fake_data).unwrap();

        let with_env = candidate_scratch_bases(
            Some(fake_env.as_os_str()),
            &fake_data,
            fake_fallback.clone(),
        );
        assert_eq!(
            with_env,
            vec![fake_env, fake_data.clone(), fake_fallback.clone()]
        );

        let without_env = candidate_scratch_bases(None, &fake_data, fake_fallback.clone());
        assert_eq!(without_env, vec![fake_data, fake_fallback.clone()]);

        let missing_data = guard.path.join("does-not-exist");
        let fallback_only = candidate_scratch_bases(None, &missing_data, fake_fallback.clone());
        assert_eq!(fallback_only, vec![fake_fallback]);
    }
}
