#![forbid(unsafe_code)]

//! Pure-Rust repository automation, architecture fitness checks, and CI runner.
//!
//! Commands:
//! - `cargo xtask arch`: Verify 5 hexagonal dependency rules + negative ambient-effect probe.
//! - `cargo xtask policy`: Run formatting, governance, `zero_scripts`, and PR complexity checks.
//! - `cargo xtask lint-doc`: Run workspace `clippy -D warnings` and `rustdoc -D warnings`.
//! - `cargo xtask tests`: Run workspace tests (`nextest` + `--doc` doctests, or `cargo test`).
//! - `cargo xtask ci`: Fast lane (`policy`, `arch`, `lint-doc`, `tests`).
//! - `cargo xtask verify`: Slow lane (`wasm32` `no_std` check, workspace tests, `arch`, optional `cargo-deny`/`zizmor`).
//! - `cargo xtask preflight-tag <tag>`: Validate SemVer release tag channel (`alpha`/`beta`/`rc`/`stable`) and version parity.
//! - `cargo xtask package <tag> [--out <dir>]`: Build stripped release binary, scan for host-path leaks, emit `SHA256SUMS` and `RELEASE-MANIFEST.json`.
//! - `cargo xtask bench [iters]`: Run release-profile offline 7-scenario state-machine profiler & benchmark (`$0` spend).
//! - `cargo xtask prove [--skip-kani | --only-kani | --skip-verus | --only-verus] [--harness <name>]`: Run `proptest` suites, `Kani` bounded model-checking proofs, and `Verus` SMT proofs.
//! - `cargo xtask profile [--iters <n>] [--out <dir>] [--cpu]`: Run profiling benchmarks, DHAT heap audit, and optional `perf` sampling.
//! - `cargo xtask eval <suite|soak|verify-cohort>`: Run evaluation suites, 50-task A/B soak harness, and verification cohort sweeps.
//!
//! Time complexity: O(F + B + C_ws), where F is repository files scanned,
//! B is bytes read across docs/SVGs/metadata, and C_ws is workspace compilation/test cost.
//! Space complexity: O(D + V + E + B_meta), where D is directory depth and V, E are workspace crates/edges.

mod arch;
mod eval;
mod profile;
mod prove;
mod ratchet;
mod release;
mod trust;

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Passed,
    Failed,
    NotRun,
    Skipped,
    #[allow(dead_code)]
    Inconclusive,
}

impl Status {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::NotRun => "not_run",
            Self::Skipped => "skipped",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Debug)]
pub(crate) struct CheckResult {
    pub(crate) name: &'static str,
    pub(crate) status: Status,
    pub(crate) scope: String,
}

const REQUIRED_DOCS: &[&str] = &[
    "README.md",
    "AGENTS.md",
    "CLAUDE.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    ".agents/README.md",
    ".agents/skills/jj-stack-and-pr/SKILL.md",
    ".agents/skills/fakes-and-verification/SKILL.md",
    ".agents/skills/boundary-review/SKILL.md",
    ".agents/skills/swarm-reaper/SKILL.md",
    "assets/logo/README.md",
    "docs/philosophy.md",
    "docs/emergence/README.md",
    "docs/research/00-rust-native-agentic-harness-synthesis.md",
    "docs/architecture/01-sans-io-hexagonal-architecture.md",
    "docs/architecture/02-delivery-sequence.md",
    "docs/architecture/03-model-dialect-and-single-brain-execution.md",
    "docs/architecture/diagrams.md",
];

const AVAILABLE_COMMANDS: &[&str] = &[
    "arch",
    "capabilities",
    "check-trust-boundary",
    "policy",
    "lint-doc",
    "tests",
    "ci",
    "verify",
    "prove",
    "profile",
    "bench",
    "eval",
    "preflight-tag",
    "package",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Subcommand {
    Arch,
    Capabilities,
    CheckTrustBoundary,
    Policy,
    LintDoc,
    Tests,
    Ci,
    Verify,
    Prove,
    Profile,
    Bench,
    Eval,
    PreflightTag,
    Package,
}

impl Subcommand {
    fn parse(raw: Option<&str>) -> Option<Self> {
        match raw {
            Some("arch") => Some(Self::Arch),
            Some("capabilities") => Some(Self::Capabilities),
            Some("check-trust-boundary") => Some(Self::CheckTrustBoundary),
            Some("policy") => Some(Self::Policy),
            Some("lint-doc") => Some(Self::LintDoc),
            Some("tests") => Some(Self::Tests),
            Some("ci") => Some(Self::Ci),
            Some("verify") => Some(Self::Verify),
            Some("prove") => Some(Self::Prove),
            Some("profile") => Some(Self::Profile),
            Some("bench") => Some(Self::Bench),
            Some("eval") => Some(Self::Eval),
            Some("preflight-tag") => Some(Self::PreflightTag),
            Some("package") => Some(Self::Package),
            _ => None,
        }
    }
}

fn unknown_command_message(other: Option<&str>) -> String {
    format!(
        "xtask: unknown command {other:?}. Available commands: {}",
        AVAILABLE_COMMANDS.join(", ")
    )
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let raw_cmd = args.next();
    let result = match Subcommand::parse(raw_cmd.as_deref()) {
        Some(Subcommand::Arch) => run_arch_cmd(&mut args),
        Some(Subcommand::Capabilities) => run_capabilities_cmd(&mut args),
        Some(Subcommand::CheckTrustBoundary) => run_check_trust_boundary_cmd(&mut args),
        Some(Subcommand::Policy) => run_policy_cmd(),
        Some(Subcommand::LintDoc) => run_lint_doc_cmd(),
        Some(Subcommand::Tests) => run_tests_cmd(),
        Some(Subcommand::Ci) => run_ci(),
        Some(Subcommand::Verify) => run_verify(),
        Some(Subcommand::PreflightTag) => run_preflight_tag_cmd(&mut args),
        Some(Subcommand::Package) => run_package_cmd(&mut args),
        Some(Subcommand::Bench) => run_bench_cmd(&mut args),
        Some(Subcommand::Prove) => run_prove_cmd(&mut args),
        Some(Subcommand::Profile) => run_profile_cmd(&mut args),
        Some(Subcommand::Eval) => run_eval_cmd(&mut args),
        None => {
            eprintln!("{}", unknown_command_message(raw_cmd.as_deref()));
            return ExitCode::FAILURE;
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xtask failed: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_arch_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let mut tighten_baseline = false;
    for arg in args {
        match arg.as_str() {
            "--tighten-baseline" => tighten_baseline = true,
            other => {
                return Err(format!(
                    "unexpected argument `{other}` for `xtask arch` (supported: `--tighten-baseline`)"
                ));
            }
        }
    }
    let root = repo_root()?;
    let scope = arch::run_arch_with_options(&root, tighten_baseline)?;
    let results = vec![CheckResult {
        name: "arch",
        status: Status::Passed,
        scope,
    }];
    report_results("HexCore Architecture Fitness Receipt", &results)
}

fn run_check_trust_boundary_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let mut base = String::from("HEAD");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--base" => {
                base = args
                    .next()
                    .ok_or_else(|| "--base requires a revision argument".to_string())?;
            }
            other => {
                return Err(format!(
                    "unexpected argument `{other}` for `xtask check-trust-boundary` (supported: `--base <ref>`)"
                ));
            }
        }
    }
    let root = repo_root()?;
    let scope = trust::run_check_trust_boundary(&root, &base)?;
    let results = vec![CheckResult {
        name: "check-trust-boundary",
        status: Status::Passed,
        scope,
    }];
    report_results("HexCore Trust-Boundary Receipt", &results)
}

fn run_capabilities_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    match args.next().as_deref() {
        Some("check") => {
            if let Some(extra) = args.next() {
                return Err(format!(
                    "unexpected argument `{extra}` for `xtask capabilities check`"
                ));
            }
            let root = repo_root()?;
            let count = arch::verify_capabilities_1to1(&root)?;
            let results = vec![CheckResult {
                name: "capabilities",
                status: Status::Passed,
                scope: format!(
                    "{count}/{count} active capabilities verified 1:1 against `hexcore capabilities --format json`"
                ),
            }];
            report_results("HexCore Capabilities 1:1 Receipt", &results)
        }
        other => Err(format!(
            "usage: cargo xtask capabilities check (got {other:?})"
        )),
    }
}

fn run_preflight_tag_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let tag = args.next().ok_or_else(|| {
        "usage: cargo xtask preflight-tag <vX.Y.Z[-alpha.N|-beta.N|-rc.N]>".to_string()
    })?;
    let root = repo_root()?;
    release::preflight_tag(&root, &tag)?;
    Ok(())
}

fn run_package_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let tag = args
        .next()
        .ok_or_else(|| "usage: cargo xtask package <tag> [--out <dir>]".to_string())?;
    let root = repo_root()?;
    let mut out_dir = root.join("dist");
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--out requires a directory path".to_string())?;
                out_dir = PathBuf::from(val);
            }
            other => {
                return Err(format!("unknown argument for package: {other}"));
            }
        }
    }
    release::package_release(&root, &tag, &out_dir)
}

fn run_eval_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let root = repo_root()?;
    eval::run_eval_cmd(&root, args)
}

fn run_prove_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let root = repo_root()?;
    prove::run_prove(&root, args)
}

fn run_profile_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let root = repo_root()?;
    profile::run_profile(&root, args)
}

fn run_bench_cmd(args: &mut impl Iterator<Item = String>) -> Result<(), String> {
    let iters = match args.next() {
        Some(raw) => {
            let n = raw
                .parse::<u32>()
                .map_err(|_| format!("invalid bench iteration count `{raw}`"))?;
            if n == 0 {
                return Err(String::from("bench iteration count must be >= 1"));
            }
            n
        }
        None => 250,
    };
    let root = repo_root()?;
    let iters_str = iters.to_string();
    run_cargo(
        &root,
        &[
            "run",
            "--release",
            "--locked",
            "--package",
            "xtask",
            "--",
            "eval",
            "suite",
            "--llm-fake",
            "--bench-iters",
            &iters_str,
        ],
    )
}

fn run_policy_cmd() -> Result<(), String> {
    let root = repo_root()?;
    let require_workflow_linters = env::var_os("CI").is_some();
    let results = collect_policy_checks(&root, require_workflow_linters)?;
    report_results("HexCore Repository Policy Receipt", &results)
}

fn run_lint_doc_cmd() -> Result<(), String> {
    let root = repo_root()?;
    let locked = env::var_os("CI").is_some();
    let results = collect_lint_doc_checks(&root, locked)?;
    report_results("HexCore Clippy & Rustdoc Receipt", &results)
}

fn run_tests_cmd() -> Result<(), String> {
    let root = repo_root()?;
    let locked = env::var_os("CI").is_some();
    let results = collect_test_checks(&root, locked)?;
    report_results("HexCore Workspace Tests Receipt", &results)
}

fn collect_policy_checks(
    root: &Path,
    require_workflow_linters: bool,
) -> Result<Vec<CheckResult>, String> {
    let mut results = Vec::new();

    run_cargo(root, &["fmt", "--all", "--check"])?;
    results.push(CheckResult {
        name: "fmt",
        status: Status::Passed,
        scope: "cargo fmt --all --check".into(),
    });

    results.extend(run_governance(root)?);

    let scanned = check_zero_scripts(root)?;
    results.push(CheckResult {
        name: "zero_scripts",
        status: Status::Passed,
        scope: format!("0 .py/.sh files across {scanned} repository files"),
    });

    results.extend(run_workflow_audits(root, require_workflow_linters)?);
    results.push(check_pr_complexity_gate(root)?);

    Ok(results)
}

fn collect_lint_doc_checks(root: &Path, locked: bool) -> Result<Vec<CheckResult>, String> {
    let mut results = Vec::new();

    let clippy_args = build_clippy_args(locked);
    run_cargo(root, &clippy_args)?;
    results.push(CheckResult {
        name: "clippy",
        status: Status::Passed,
        scope: format!("cargo {}", clippy_args.join(" ")),
    });

    let rustdoc_args = build_rustdoc_args(locked);
    run_rustdoc_check(root, &rustdoc_args)?;
    results.push(CheckResult {
        name: "rustdoc",
        status: Status::Passed,
        scope: format!("RUSTDOCFLAGS=-D warnings cargo {}", rustdoc_args.join(" ")),
    });

    Ok(results)
}

fn collect_test_checks(root: &Path, locked: bool) -> Result<Vec<CheckResult>, String> {
    let test_scope = run_tests(root, &["--workspace"], locked)?;
    Ok(vec![CheckResult {
        name: "workspace_tests",
        status: Status::Passed,
        scope: test_scope,
    }])
}

fn run_ci() -> Result<(), String> {
    let root = repo_root()?;
    let locked = env::var_os("CI").is_some();
    let mut results = collect_policy_checks(&root, locked)?;

    let arch_scope = arch::run_arch(&root)?;
    results.push(CheckResult {
        name: "arch",
        status: Status::Passed,
        scope: arch_scope,
    });

    results.extend(collect_lint_doc_checks(&root, locked)?);
    results.extend(collect_test_checks(&root, locked)?);

    report_results("HexCore Fast-Lane CI Receipt", &results)
}

fn run_verify() -> Result<(), String> {
    let root = repo_root()?;
    let locked = env::var_os("CI").is_some();
    let mut results = Vec::new();

    let mut wasm_args = vec![
        "check",
        "-p",
        "hexcore-kernel",
        "-p",
        "hexcore-protocol",
        "-p",
        "graph-ir",
        "--target",
        "wasm32-unknown-unknown",
    ];
    if locked {
        wasm_args.push("--locked");
    }
    run_cargo(&root, &wasm_args)?;
    results.push(CheckResult {
        name: "wasm32_no_std",
        status: Status::Passed,
        scope: "hexcore-kernel, hexcore-protocol, and graph-ir compiled for wasm32-unknown-unknown"
            .into(),
    });

    let test_scope = run_tests(&root, &["--workspace"], locked)?;
    results.push(CheckResult {
        name: "workspace_tests",
        status: Status::Passed,
        scope: test_scope,
    });

    let arch_scope = arch::run_arch(&root)?;
    results.push(CheckResult {
        name: "arch",
        status: Status::Passed,
        scope: arch_scope,
    });

    results.extend(run_governance(&root)?);

    let scanned = check_zero_scripts(&root)?;
    results.push(CheckResult {
        name: "zero_scripts",
        status: Status::Passed,
        scope: format!("0 .py/.sh files across {scanned} repository files"),
    });

    if root.join("deny.toml").is_file() && tool_available("cargo-deny") {
        run_cargo(&root, &["deny", "check"])?;
        results.push(CheckResult {
            name: "cargo_deny",
            status: Status::Passed,
            scope: "cargo deny check".into(),
        });
    } else {
        results.push(CheckResult {
            name: "cargo_deny",
            status: Status::NotRun,
            scope: "deny.toml or cargo-deny not installed".into(),
        });
    }

    results.extend(run_workflow_audits(&root, locked)?);

    report_results("HexCore Slow-Lane Verify Receipt", &results)
}

fn run_workflow_audits(root: &Path, require_installed: bool) -> Result<Vec<CheckResult>, String> {
    Ok(vec![
        run_optional_workflow_tool(
            root,
            "zizmor",
            &["--offline", ".github/workflows"],
            require_installed,
        )?,
        run_optional_workflow_tool(root, "actionlint", &[], require_installed)?,
    ])
}

fn missing_workflow_tool_result(
    tool: &'static str,
    require_installed: bool,
) -> Result<CheckResult, String> {
    if require_installed {
        return Err(format!(
            "required workflow auditor `{tool}` is not installed in CI environment"
        ));
    }
    Ok(CheckResult {
        name: tool,
        status: Status::NotRun,
        scope: format!("{tool} not installed in environment"),
    })
}

fn run_optional_workflow_tool(
    root: &Path,
    tool: &'static str,
    args: &[&str],
    require_installed: bool,
) -> Result<CheckResult, String> {
    if !tool_available(tool) {
        return missing_workflow_tool_result(tool, require_installed);
    }
    let output = Command::new(tool)
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| format!("failed to run `{tool}`: {e}"))?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("`{tool}` workflow audit failed:\n{stdout}{stderr}"));
    }
    let scope = if args.is_empty() {
        tool.to_string()
    } else {
        format!("{tool} {}", args.join(" "))
    };
    Ok(CheckResult {
        name: tool,
        status: Status::Passed,
        scope,
    })
}

fn run_governance(root: &Path) -> Result<Vec<CheckResult>, String> {
    let mut results = Vec::new();

    let license = fs::read_to_string(root.join("LICENSE"))
        .map_err(|e| format!("failed to read LICENSE: {e}"))?;
    if !(license.contains("Apache License") && license.contains("Version 2.0")) {
        return Err("LICENSE must contain Apache License, Version 2.0".into());
    }
    results.push(CheckResult {
        name: "license",
        status: Status::Passed,
        scope: "Apache-2.0 text verified".into(),
    });

    let toolchain = fs::read_to_string(root.join("rust-toolchain.toml"))
        .map_err(|e| format!("failed to read rust-toolchain.toml: {e}"))?;
    if !toolchain.contains("channel = \"1.101.0\"") {
        return Err("rust-toolchain.toml must pin channel = \"1.101.0\"".into());
    }
    results.push(CheckResult {
        name: "toolchain",
        status: Status::Passed,
        scope: "rust-toolchain.toml pinned to 1.101.0".into(),
    });

    let cargo_cfg = fs::read_to_string(root.join(".cargo/config.toml"))
        .map_err(|e| format!("failed to read .cargo/config.toml: {e}"))?;
    for required in [
        "min-publish-age = \"7 days\"",
        "incompatible-publish-age = \"deny\"",
    ] {
        if !cargo_cfg.contains(required) {
            return Err(format!(".cargo/config.toml must set `{required}`"));
        }
    }
    results.push(CheckResult {
        name: "supply_chain_policy",
        status: Status::Passed,
        scope: ".cargo/config.toml min-publish-age=7 days & incompatible-publish-age=deny".into(),
    });

    for rel in REQUIRED_DOCS {
        let meta = fs::metadata(root.join(rel))
            .map_err(|e| format!("missing required document {rel}: {e}"))?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(format!("required document is empty or not a file: {rel}"));
        }
    }
    results.push(CheckResult {
        name: "required_docs",
        status: Status::Passed,
        scope: format!("{} documents present and non-empty", REQUIRED_DOCS.len()),
    });

    let logo_count = check_svgs(&root.join("assets/logo"))?;
    let diagram_count = check_svgs(&root.join("assets/diagrams"))?;
    results.push(CheckResult {
        name: "svg_assets",
        status: Status::Passed,
        scope: format!(
            "{} SVG assets verified ({logo_count} logo, {diagram_count} diagrams)",
            logo_count + diagram_count
        ),
    });

    Ok(results)
}

fn check_pr_complexity_gate(root: &Path) -> Result<CheckResult, String> {
    let event_name = env::var("EVENT_NAME").unwrap_or_default();
    if event_name == "pull_request" {
        let pr_body = env::var("PR_BODY").unwrap_or_default();
        let net_loc = resolve_pr_net_prod_loc(root)?;
        let epic_approved = env::var("PR_EPIC_APPROVED")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        check_pr_complexity_with_limits(&pr_body, net_loc, epic_approved)?;
        Ok(CheckResult {
            name: "pr_complexity_gate",
            status: Status::Passed,
            scope: match net_loc {
                Some(loc) => {
                    format!("PR Time and Space Complexity verified (non-test net prod LOC = {loc})")
                }
                None => "PR Time and Space Complexity section verified".into(),
            },
        })
    } else {
        let scope = if event_name.is_empty() {
            "Local invocation (non-PR)".into()
        } else {
            format!("Non-PR event ({event_name})")
        };
        Ok(CheckResult {
            name: "pr_complexity_gate",
            status: Status::Skipped,
            scope,
        })
    }
}

fn build_clippy_args(locked: bool) -> Vec<&'static str> {
    let mut args = vec!["clippy", "--workspace", "--all-targets"];
    if locked {
        args.push("--locked");
    }
    args.extend(["--", "-D", "warnings"]);
    args
}

fn build_rustdoc_args(locked: bool) -> Vec<&'static str> {
    let mut args = vec!["doc", "--workspace", "--no-deps"];
    if locked {
        args.push("--locked");
    }
    args
}

fn build_test_invocations<'a>(
    targets: &[&'a str],
    locked: bool,
    use_nextest: bool,
) -> Vec<Vec<&'a str>> {
    if use_nextest {
        let mut nextest_args = vec!["nextest", "run"];
        nextest_args.extend_from_slice(targets);
        if locked {
            nextest_args.push("--locked");
        }
        let mut doctest_args = vec!["test"];
        doctest_args.extend_from_slice(targets);
        doctest_args.push("--doc");
        if locked {
            doctest_args.push("--locked");
        }
        vec![nextest_args, doctest_args]
    } else {
        let mut test_args = vec!["test"];
        test_args.extend_from_slice(targets);
        if locked {
            test_args.push("--locked");
        }
        vec![test_args]
    }
}

fn run_tests(root: &Path, targets: &[&str], locked: bool) -> Result<String, String> {
    let use_nextest = tool_available("cargo-nextest");
    let invocations = build_test_invocations(targets, locked, use_nextest);
    let mut scopes = Vec::with_capacity(invocations.len());
    for args in &invocations {
        run_cargo(root, args)?;
        scopes.push(format!("cargo {}", args.join(" ")));
    }
    Ok(scopes.join(" && "))
}

fn run_rustdoc_check(root: &Path, args: &[&str]) -> Result<(), String> {
    let status = Command::new("cargo")
        .current_dir(root)
        .env("RUSTDOCFLAGS", "-D warnings")
        .args(args)
        .status()
        .map_err(|e| format!("failed to run `cargo {}`: {e}", args.join(" ")))?;
    if !status.success() {
        return Err(format!("`cargo {}` exited with {status}", args.join(" ")));
    }
    Ok(())
}

pub(crate) fn run_cargo(root: &Path, args: &[&str]) -> Result<(), String> {
    let status = Command::new("cargo")
        .current_dir(root)
        .args(args)
        .status()
        .map_err(|e| format!("failed to run `cargo {}`: {e}", args.join(" ")))?;
    if !status.success() {
        return Err(format!("`cargo {}` exited with {status}", args.join(" ")));
    }
    Ok(())
}

pub(crate) fn tool_available(name: &str) -> bool {
    Command::new(name)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn repo_root() -> Result<PathBuf, String> {
    let cwd = env::current_dir().ok();
    resolve_repo_root(cwd.as_deref(), Path::new(env!("CARGO_MANIFEST_DIR")))
}

/// Resolves the repository root from `cwd` ancestors before falling back to
/// the compile-time `CARGO_MANIFEST_DIR` parent so shared `target-dir` binaries
/// operate on the caller's active checkout.
fn resolve_repo_root(cwd: Option<&Path>, manifest_dir: &Path) -> Result<PathBuf, String> {
    if let Some(root) = cwd.and_then(find_workspace_root) {
        return Ok(root);
    }
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve repository root from cwd or CARGO_MANIFEST_DIR".into())
}

/// Walks ancestors of `start` to locate a checkout with both `Cargo.toml` and
/// `xtask/Cargo.toml`.
fn find_workspace_root(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|dir| dir.join("Cargo.toml").is_file() && dir.join("xtask/Cargo.toml").is_file())
        .map(Path::to_path_buf)
}

fn check_svgs(dir: &Path) -> Result<usize, String> {
    let mut count = 0usize;
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|s| s.to_str()) == Some("svg") {
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("invalid UTF-8 in {}: {e}", path.display()))?;
            let trimmed = text.trim();
            if !(trimmed.starts_with("<svg") && trimmed.ends_with("</svg>")) {
                return Err(format!("malformed SVG envelope in {}", path.display()));
            }
            count += 1;
        }
    }
    if count < 3 {
        return Err(format!(
            "expected at least 3 SVG assets in {}, found {count}",
            dir.display()
        ));
    }
    Ok(count)
}

fn check_zero_scripts(root: &Path) -> Result<usize, String> {
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        let entries =
            fs::read_dir(&dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(name, ".git" | ".jj" | "target") {
                continue;
            }
            let file_type = entry.file_type().map_err(|e| e.to_string())?;
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                scanned += 1;
                if matches!(path.extension().and_then(|s| s.to_str()), Some("py" | "sh")) {
                    return Err(format!(
                        "forbidden script file found (use Rust xtask instead): {}",
                        path.display()
                    ));
                }
            }
        }
    }
    Ok(scanned)
}

fn resolve_pr_net_prod_loc(root: &Path) -> Result<Option<isize>, String> {
    let base = env::var("PR_BASE_SHA").unwrap_or_default();
    let head = env::var("PR_HEAD_SHA").unwrap_or_default();
    if !base.trim().is_empty() && !head.trim().is_empty() {
        return ratchet::compute_git_non_test_prod_loc_delta(root, base.trim(), head.trim())
            .map(Some);
    }
    Ok(env::var("PR_NET_PROD_LOC")
        .ok()
        .and_then(|raw| raw.trim().parse::<isize>().ok()))
}

#[cfg(test)]
fn check_pr_complexity(pr_body: &str) -> Result<(), String> {
    let epic_approved = env::var("PR_EPIC_APPROVED")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let net_prod_loc = env::var("PR_NET_PROD_LOC")
        .ok()
        .and_then(|raw| raw.trim().parse::<isize>().ok());
    check_pr_complexity_with_limits(pr_body, net_prod_loc, epic_approved)
}

fn check_pr_complexity_with_limits(
    pr_body: &str,
    net_prod_loc: Option<isize>,
    epic_approved: bool,
) -> Result<(), String> {
    const HEADING: &str = "## Time and Space Complexity";
    const MAX_PR_NET_PROD_LOC: isize = 400;
    let Some((_, after)) = pr_body.split_once(HEADING) else {
        return Err(format!("PR description must include a '{HEADING}' section"));
    };
    let section = after.split("\n## ").next().unwrap_or("").trim();
    if section.len() < 20 {
        return Err(format!(
            "'{HEADING}' section in PR description must not be empty"
        ));
    }
    if section.contains("State worst-case and amortized bounds") {
        return Err(format!(
            "replace template placeholder text in '{HEADING}' with concrete bounds or 'N/A (documentation-only)'"
        ));
    }
    for required_field in ["Live Call Path:", "Reused / Deleted:"] {
        if !section.contains(required_field) {
            return Err(format!(
                "'{HEADING}' section must include `{required_field}` proving live reachability and sprawl control"
            ));
        }
    }
    if !epic_approved
        && let Some(net_loc) = net_prod_loc
        && net_loc > MAX_PR_NET_PROD_LOC
    {
        return Err(format!(
            "PR net production LOC ({net_loc}) exceeds {MAX_PR_NET_PROD_LOC} line swarm cap without maintainer `epic-approved` GitHub label"
        ));
    }
    Ok(())
}

pub(crate) fn report_results(title: &str, results: &[CheckResult]) -> Result<(), String> {
    write_step_summary(title, results)?;
    for r in results {
        println!("[{}] {}: {}", r.status.as_str(), r.name, r.scope);
    }
    if results.iter().any(|r| r.status == Status::Failed) {
        return Err("one or more checks failed".into());
    }
    Ok(())
}

fn write_step_summary(title: &str, results: &[CheckResult]) -> Result<(), String> {
    let Ok(summary_path) = env::var("GITHUB_STEP_SUMMARY") else {
        return Ok(());
    };
    if summary_path.is_empty() {
        return Ok(());
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&summary_path)
        .map_err(|e| format!("failed to open GITHUB_STEP_SUMMARY: {e}"))?;
    writeln!(file, "### {title}\n").map_err(|e| e.to_string())?;
    writeln!(file, "| Check | Status | Scope |").map_err(|e| e.to_string())?;
    writeln!(file, "| :--- | :--- | :--- |").map_err(|e| e.to_string())?;
    for r in results {
        writeln!(
            file,
            "| `{}` | `{}` | {} |",
            r.name,
            r.status.as_str(),
            r.scope
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::TempDirGuard;

    #[test]
    fn resolves_repo_root_from_root_and_nested_subdirs_ignoring_stale_manifest_dir() {
        let guard = TempDirGuard::create("hexcore-repo-root-ancestors").expect("temp dir");
        let fake_root = guard.path.join("worktree-a");
        let xtask_dir = fake_root.join("xtask");
        let nested_dir = fake_root.join("crates/hexcore-kernel/src");
        let unrelated_dir = guard.path.join("outside-cargo-project/sub");
        let stale_manifest_dir = guard.path.join("worktree-b/xtask");

        fs::create_dir_all(&xtask_dir).expect("create xtask dir");
        fs::create_dir_all(&nested_dir).expect("create nested dir");
        fs::create_dir_all(&unrelated_dir).expect("create unrelated dir");
        fs::write(fake_root.join("Cargo.toml"), "[workspace]\n").expect("write root Cargo.toml");
        fs::write(
            xtask_dir.join("Cargo.toml"),
            "[package]\nname = \"xtask\"\n",
        )
        .expect("write xtask Cargo.toml");
        fs::write(
            guard.path.join("outside-cargo-project/Cargo.toml"),
            "[package]\nname = \"other\"\n",
        )
        .expect("write unrelated Cargo.toml");

        assert_eq!(
            resolve_repo_root(Some(&fake_root), &stale_manifest_dir).expect("from root"),
            fake_root
        );
        assert_eq!(
            resolve_repo_root(Some(&xtask_dir), &stale_manifest_dir).expect("from xtask subdir"),
            fake_root
        );
        assert_eq!(
            resolve_repo_root(Some(&nested_dir), &stale_manifest_dir).expect("from nested subdir"),
            fake_root
        );
        assert_eq!(
            resolve_repo_root(Some(&unrelated_dir), &stale_manifest_dir)
                .expect("fallback from unrelated dir"),
            stale_manifest_dir.parent().expect("parent")
        );
        assert_eq!(
            resolve_repo_root(None, &stale_manifest_dir).expect("fallback when cwd missing"),
            stale_manifest_dir.parent().expect("parent")
        );
    }

    #[test]
    fn subcommand_parser_matches_available_commands_and_unknown_help() {
        for &name in AVAILABLE_COMMANDS {
            assert!(
                Subcommand::parse(Some(name)).is_some(),
                "AVAILABLE_COMMANDS entry `{name}` must parse in Subcommand::parse"
            );
        }
        assert_eq!(Subcommand::parse(Some("policy")), Some(Subcommand::Policy));
        assert_eq!(
            Subcommand::parse(Some("lint-doc")),
            Some(Subcommand::LintDoc)
        );
        assert_eq!(Subcommand::parse(Some("tests")), Some(Subcommand::Tests));
        assert_eq!(Subcommand::parse(Some("nonexistent")), None);
        assert_eq!(Subcommand::parse(None), None);

        let help = unknown_command_message(Some("bogus"));
        for required in ["arch", "policy", "lint-doc", "tests", "ci", "verify"] {
            assert!(
                help.contains(required),
                "unknown command message must list `{required}`: {help}"
            );
        }
    }

    #[test]
    fn lint_doc_and_test_command_builders_respect_locked_and_nextest_doctests() {
        assert_eq!(
            build_clippy_args(false),
            vec![
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ]
        );
        assert_eq!(
            build_clippy_args(true),
            vec![
                "clippy",
                "--workspace",
                "--all-targets",
                "--locked",
                "--",
                "-D",
                "warnings",
            ]
        );

        assert_eq!(
            build_rustdoc_args(false),
            vec!["doc", "--workspace", "--no-deps"]
        );
        assert_eq!(
            build_rustdoc_args(true),
            vec!["doc", "--workspace", "--no-deps", "--locked"]
        );

        assert_eq!(
            build_test_invocations(&["--workspace"], false, true),
            vec![
                vec!["nextest", "run", "--workspace"],
                vec!["test", "--workspace", "--doc"],
            ]
        );
        assert_eq!(
            build_test_invocations(&["--workspace"], true, true),
            vec![
                vec!["nextest", "run", "--workspace", "--locked"],
                vec!["test", "--workspace", "--doc", "--locked"],
            ]
        );
        assert_eq!(
            build_test_invocations(&["--workspace"], false, false),
            vec![vec!["test", "--workspace"]]
        );
        assert_eq!(
            build_test_invocations(&["--workspace"], true, false),
            vec![vec!["test", "--workspace", "--locked"]]
        );
    }

    #[test]
    fn missing_workflow_tool_fails_closed_in_ci_and_reports_not_run_locally() {
        let local = missing_workflow_tool_result("zizmor", false)
            .expect("local run should mark missing workflow linter not_run");
        assert_eq!(local.name, "zizmor");
        assert_eq!(local.status, Status::NotRun);

        let ci_err = missing_workflow_tool_result("actionlint", true)
            .expect_err("CI run must fail closed when workflow linter is missing");
        assert!(ci_err.contains("actionlint"), "{ci_err}");
    }

    #[test]
    fn pr_complexity_gate_requires_live_call_path_and_reused_deleted_fields() {
        let missing = "## Time and Space Complexity\n- Time: O(N)\n- Space: O(1)\n";
        assert!(
            check_pr_complexity(missing)
                .unwrap_err()
                .contains("Live Call Path:")
        );
        let valid = "## Time and Space Complexity\n- Time: O(N)\n- Space: O(1)\n- Live Call Path: SubmissionPort -> InteractiveSurfaceDriver -> PersistentSession\n- Reused / Deleted: consolidated shell reaper into adapters/sandbox\n";
        assert!(check_pr_complexity(valid).is_ok());
    }

    #[test]
    fn pr_complexity_gate_enforces_400_loc_cap_and_rejects_body_self_stamp() {
        let body_with_self_stamp = "[EPIC-APPROVED]\n## Time and Space Complexity\n- Time: O(N)\n- Space: O(1)\n- Live Call Path: SubmissionPort -> InteractiveSurfaceDriver -> PersistentSession\n- Reused / Deleted: evicted swarm gutter\n";
        let err = check_pr_complexity_with_limits(body_with_self_stamp, Some(401), false)
            .expect_err("body text [EPIC-APPROVED] must not bypass PR_EPIC_APPROVED label");
        assert!(err.contains("epic-approved"), "{err}");
        assert!(check_pr_complexity_with_limits(body_with_self_stamp, Some(400), false).is_ok());
        assert!(check_pr_complexity_with_limits(body_with_self_stamp, Some(950), true).is_ok());
    }
}
