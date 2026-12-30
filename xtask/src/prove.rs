//! Property-based (`proptest`), bounded model-checking (`Kani`), and unbounded SMT (`Verus`)
//! verification (`cargo xtask prove`).
//!
//! Time complexity: `O(C_prop + C_kani + C_verus)` where `C_prop` runs property tests, `C_kani`
//! verifies staged inner crates (`hexcore-kernel`, `hexcore-ports`) inside an ephemeral temp tree,
//! and `C_verus` verifies standalone specs under `formal/verus/*_verus.rs`.
//! Space complexity: `O(B_inner_src)` temporary staged copy removed automatically on `Drop`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use hexcore_kernel::json::Json;

use crate::arch::TempDirGuard;
use crate::{CheckResult, Status, report_results, run_cargo, tool_available};

const MIN_KANI_HARNESSES: usize = 29;
const MIN_VERUS_OBLIGATIONS: usize = 68;

/// Static Red-Team / Blue-Team formal integrity gate run on every `cargo xtask arch` and
/// `cargo xtask prove` invocation (`O(F * B)`):
/// 1. Verifies every `formal/verus/*_verus.rs` pins an up-to-date `// @verus-mirror: <path> sha256=<hex>`
///    matching the exact production kernel source file (prevents silent mirror drift).
/// 2. Scans all Verus specs for forbidden proof-escape primitives (`admit(`, `assume(`, `external_body`,
///    `verifier::external`, `exec_allows_no_decreases_clause`, `unsafe`).
/// 3. Scans all `#[cfg(kani)]` blocks in `crates/hexcore-kernel/src` and `crates/hexcore-ports/src`
///    for vacuous `kani::assume(false)` escapes or assertion-free `#[kani::proof]` harnesses.
pub(crate) fn verify_formal_mirror_and_anticheat(root: &Path) -> Result<String, String> {
    let verus_dir = root.join("formal").join("verus");
    let verus_files = collect_verus_specs(&verus_dir)?;
    let mut mirror_count = 0usize;
    for file in &verus_files {
        let rel = file.strip_prefix(root).unwrap_or(file);
        let src = fs::read_to_string(file)
            .map_err(|e| format!("failed to read {}: {e}", rel.display()))?;
        mirror_count += audit_verus_spec_source(root, rel, &src)?;
    }

    let mut kani_proof_count = 0usize;
    for crate_dir in ["crates/hexcore-kernel/src", "crates/hexcore-ports/src"] {
        let dir = root.join(crate_dir);
        if dir.is_dir() {
            kani_proof_count += audit_kani_dir(root, &dir)?;
        }
    }
    if kani_proof_count < MIN_KANI_HARNESSES {
        return Err(format!(
            "formal proof floor regression: found {kani_proof_count} #[kani::proof] harnesses, minimum required is {MIN_KANI_HARNESSES}"
        ));
    }

    Ok(format!(
        "{mirror_count} Verus SHA-256 mirrors & anti-cheat rules + {kani_proof_count} Kani harnesses audited"
    ))
}

fn collect_verus_specs(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read Verus spec directory {}: {e}", dir.display()))?;
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with("_verus.rs"))
        {
            files.push(path);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!("no *_verus.rs specs found in {}", dir.display()));
    }
    Ok(files)
}

fn audit_verus_spec_source(root: &Path, rel: &Path, src: &str) -> Result<usize, String> {
    let mut mirrors_verified = 0usize;
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("// @verus-mirror:") {
            let mut parts = rest.split_whitespace();
            let target_rel = parts.next().ok_or_else(|| {
                format!(
                    "{}: malformed `@verus-mirror` directive (missing target path)",
                    rel.display()
                )
            })?;
            let hash_part = parts.next().ok_or_else(|| {
                format!(
                    "{}: malformed `@verus-mirror` directive (missing `sha256=<hex>`)",
                    rel.display()
                )
            })?;
            let expected_hex = hash_part.strip_prefix("sha256=").ok_or_else(|| {
                format!(
                    "{}: `@verus-mirror` hash must use `sha256=<64-hex>`",
                    rel.display()
                )
            })?;
            if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "{}: invalid `@verus-mirror` sha256 digest `{expected_hex}`",
                    rel.display()
                ));
            }
            let target_path = root.join(target_rel);
            let target_bytes = fs::read(&target_path).map_err(|e| {
                format!(
                    "{}: failed to read mirrored target `{target_rel}`: {e}",
                    rel.display()
                )
            })?;
            let actual_hex = crate::release::sha256_bytes_hex(&target_bytes);
            if actual_hex != expected_hex.to_ascii_lowercase() {
                return Err(format!(
                    "Verus mirror drift detected for `{}`: `{target_rel}` actual sha256={actual_hex} != pinned sha256={expected_hex}. Audit and update the paired Verus spec before bumping the mirror digest.",
                    rel.display()
                ));
            }
            mirrors_verified += 1;
        }
    }
    if mirrors_verified == 0 {
        return Err(format!(
            "{}: missing mandatory `// @verus-mirror: <target> sha256=<64-hex>` directive",
            rel.display()
        ));
    }

    let code_only = strip_rust_comments(src);
    const FORBIDDEN_VERUS_PATTERNS: &[(&str, &str)] = &[
        ("admit(", "Verus `admit()` escape hatch is forbidden"),
        ("assume(", "Verus `assume()` axiom injection is forbidden"),
        (
            "external_body",
            "Verus `#[verifier::external_body]` bypass is forbidden",
        ),
        (
            "verifier::external",
            "Verus `#[verifier::external]` bypass is forbidden",
        ),
        (
            "exec_allows_no_decreases_clause",
            "Verus termination bypass `exec_allows_no_decreases_clause` is forbidden",
        ),
        (
            "unsafe",
            "`unsafe` code is forbidden inside formal Verus specs",
        ),
    ];
    for (needle, reason) in FORBIDDEN_VERUS_PATTERNS {
        if contains_code_pattern(&code_only, needle) {
            return Err(format!(
                "formal anti-cheat violation in {}: {reason}",
                rel.display()
            ));
        }
    }
    Ok(mirrors_verified)
}

fn audit_kani_dir(root: &Path, dir: &Path) -> Result<usize, String> {
    let mut count = 0usize;
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_dir() {
            count += audit_kani_dir(root, &path)?;
        } else if ft.is_file() && path.extension().is_some_and(|e| e == "rs") {
            let src = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let rel = path.strip_prefix(root).unwrap_or(&path);
            count += audit_kani_source(rel, &src)?;
        }
    }
    Ok(count)
}

fn audit_kani_source(rel: &Path, src: &str) -> Result<usize, String> {
    let code_only = strip_rust_comments(src);
    if !code_only.contains("#[kani::proof]") {
        return Ok(0);
    }
    let compact: String = code_only.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("kani::assume(false)") {
        return Err(format!(
            "formal anti-cheat violation in {}: vacuous `kani::assume(false)` is forbidden",
            rel.display()
        ));
    }
    let mut count = 0usize;
    let mut cursor = 0usize;
    while let Some(pos) = code_only[cursor..].find("#[kani::proof]") {
        let start = cursor + pos;
        let after = &code_only[start..];
        let fn_pos = after.find("fn ").ok_or_else(|| {
            format!(
                "{}: `#[kani::proof]` attribute not followed by `fn`",
                rel.display()
            )
        })?;
        let brace_rel = after[fn_pos..]
            .find('{')
            .ok_or_else(|| format!("{}: `#[kani::proof]` function missing body", rel.display()))?;
        let body_start = start + fn_pos + brace_rel;
        let body_end = find_matching_brace(&code_only, body_start).ok_or_else(|| {
            format!(
                "{}: unbalanced braces in `#[kani::proof]` harness",
                rel.display()
            )
        })?;
        let body = &code_only[body_start..=body_end];
        if !body.contains("assert!(")
            && !body.contains("assert_eq!(")
            && !body.contains("assert_ne!(")
        {
            return Err(format!(
                "formal anti-cheat violation in {}: `#[kani::proof]` harness lacks any `assert!`/`assert_eq!`/`assert_ne!` check",
                rel.display()
            ));
        }
        count += 1;
        cursor = body_end + 1;
    }
    Ok(count)
}

fn find_matching_brace(src: &str, open_idx: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn contains_code_pattern(code: &str, needle: &str) -> bool {
    let mut offset = 0usize;
    while let Some(rel) = code[offset..].find(needle) {
        let idx = offset + rel;
        let prev_ok = idx == 0
            || !code[..idx]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        let after_idx = idx + needle.len();
        let next_ok = needle.ends_with('(')
            || after_idx >= code.len()
            || !code[after_idx..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if prev_ok && next_ok {
            return true;
        }
        offset = idx + 1;
    }
    false
}

/// Scope of a `cargo xtask prove` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProveScope {
    All,
    OnlyKani,
    OnlyVerus,
}

impl ProveScope {
    fn receipt_title(self) -> &'static str {
        match self {
            Self::All => "HexCore Formal & Property Verification Receipt",
            Self::OnlyKani => "HexCore Kani Bounded Verification Receipt",
            Self::OnlyVerus => "HexCore Verus SMT Verification Receipt",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ProveOptions {
    scope: ProveScope,
    skip_kani: bool,
    skip_verus: bool,
    harnesses: Vec<String>,
}

fn parse_prove_args(args: &mut impl Iterator<Item = String>) -> Result<ProveOptions, String> {
    let mut skip_kani = false;
    let mut only_kani = false;
    let mut skip_verus = false;
    let mut only_verus = false;
    let mut harnesses: Vec<String> = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--skip-kani" => skip_kani = true,
            "--only-kani" => only_kani = true,
            "--skip-verus" => skip_verus = true,
            "--only-verus" => only_verus = true,
            "--harness" => {
                let name = args
                    .next()
                    .ok_or_else(|| String::from("missing value after `--harness`"))?;
                harnesses.push(name);
            }
            other => {
                return Err(format!(
                    "unknown argument for prove: `{other}` (expected `--skip-kani`, `--only-kani`, `--skip-verus`, `--only-verus`, or `--harness <name>`)"
                ));
            }
        }
    }
    if skip_kani && only_kani {
        return Err(String::from(
            "cannot pass both `--skip-kani` and `--only-kani`",
        ));
    }
    if skip_verus && only_verus {
        return Err(String::from(
            "cannot pass both `--skip-verus` and `--only-verus`",
        ));
    }
    if only_kani && only_verus {
        return Err(String::from(
            "cannot pass both `--only-kani` and `--only-verus`",
        ));
    }
    let scope = if only_kani {
        ProveScope::OnlyKani
    } else if only_verus {
        ProveScope::OnlyVerus
    } else {
        ProveScope::All
    };
    Ok(ProveOptions {
        scope,
        skip_kani,
        skip_verus,
        harnesses,
    })
}

fn missing_prover_result(
    check_name: &'static str,
    binary: &str,
    require_installed: bool,
) -> CheckResult {
    if require_installed {
        CheckResult {
            name: check_name,
            status: Status::Failed,
            scope: format!("required formal verifier `{binary}` is not installed on PATH"),
        }
    } else {
        CheckResult {
            name: check_name,
            status: Status::NotRun,
            scope: format!("{binary} not installed in environment"),
        }
    }
}

fn collect_prove_results<FTool, FProp, FKani, FVerus>(
    opts: &ProveOptions,
    in_ci: bool,
    audit_scope: String,
    mut has_tool: FTool,
    mut run_proptests: FProp,
    mut run_kani: FKani,
    mut run_verus: FVerus,
) -> Result<Vec<CheckResult>, String>
where
    FTool: FnMut(&str) -> bool,
    FProp: FnMut(&mut Vec<CheckResult>) -> Result<(), String>,
    FKani: FnMut(&[String]) -> Result<String, String>,
    FVerus: FnMut() -> Result<String, String>,
{
    let mut results = vec![CheckResult {
        name: "formal_mirror_and_anticheat",
        status: Status::Passed,
        scope: audit_scope,
    }];

    if opts.scope == ProveScope::All {
        run_proptests(&mut results)?;
    }

    match opts.scope {
        ProveScope::OnlyVerus => {}
        ProveScope::OnlyKani => {
            if !has_tool("cargo-kani") {
                results.push(missing_prover_result(
                    "kani_bounded_proofs",
                    "cargo-kani",
                    true,
                ));
            } else {
                let kani_scope = run_kani(&opts.harnesses)?;
                results.push(CheckResult {
                    name: "kani_bounded_proofs",
                    status: Status::Passed,
                    scope: kani_scope,
                });
            }
        }
        ProveScope::All => {
            if opts.skip_kani {
                results.push(CheckResult {
                    name: "kani_bounded_proofs",
                    status: Status::Skipped,
                    scope: String::from("skipped via --skip-kani"),
                });
            } else if !has_tool("cargo-kani") {
                results.push(missing_prover_result(
                    "kani_bounded_proofs",
                    "cargo-kani",
                    in_ci,
                ));
            } else {
                let kani_scope = run_kani(&opts.harnesses)?;
                results.push(CheckResult {
                    name: "kani_bounded_proofs",
                    status: Status::Passed,
                    scope: kani_scope,
                });
            }
        }
    }

    match opts.scope {
        ProveScope::OnlyKani => {}
        ProveScope::OnlyVerus => {
            if !has_tool("verus") {
                results.push(missing_prover_result("verus_smt_proofs", "verus", true));
            } else {
                let verus_scope = run_verus()?;
                results.push(CheckResult {
                    name: "verus_smt_proofs",
                    status: Status::Passed,
                    scope: verus_scope,
                });
            }
        }
        ProveScope::All => {
            if opts.skip_verus {
                results.push(CheckResult {
                    name: "verus_smt_proofs",
                    status: Status::Skipped,
                    scope: String::from("skipped via --skip-verus"),
                });
            } else if !has_tool("verus") {
                results.push(missing_prover_result("verus_smt_proofs", "verus", in_ci));
            } else {
                let verus_scope = run_verus()?;
                results.push(CheckResult {
                    name: "verus_smt_proofs",
                    status: Status::Passed,
                    scope: verus_scope,
                });
            }
        }
    }

    Ok(results)
}

fn verus_command() -> Command {
    let mut cmd = Command::new("verus");
    cmd.env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("LD_LIBRARY_PATH");
    cmd
}

fn verus_available() -> bool {
    verus_command()
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Executes `proptest` suites, `Kani` bounded model-checking harnesses, and `Verus` SMT specs.
pub(crate) fn run_prove(
    root: &Path,
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
    let opts = parse_prove_args(args)?;
    let in_ci = std::env::var_os("CI").is_some();
    let audit_scope = verify_formal_mirror_and_anticheat(root)?;
    let results = collect_prove_results(
        &opts,
        in_ci,
        audit_scope,
        |tool| {
            if tool == "verus" {
                verus_available()
            } else {
                tool_available(tool)
            }
        },
        |out| {
            for (name, pkg, target) in [
                (
                    "proptest_kernel_and_gates",
                    "hexcore-runtime",
                    "prop_kernel_and_gates",
                ),
                ("proptest_workspace", "hexcore-workspace", "prop_workspace"),
                ("proptest_arena", "hexcore-arena", "prop_arena"),
            ] {
                run_cargo(root, &["test", "-p", pkg, "--test", target])?;
                out.push(CheckResult {
                    name,
                    status: Status::Passed,
                    scope: format!("cargo test -p {pkg} --test {target}"),
                });
            }
            Ok(())
        },
        |harnesses| run_kani_staged(root, harnesses),
        || run_verus_suite(root),
    )?;
    report_results(opts.scope.receipt_title(), &results)
}

fn run_verus_suite(root: &Path) -> Result<String, String> {
    let dir = root.join("formal").join("verus");
    let files = collect_verus_specs(&dir)?;

    let mut summaries = Vec::with_capacity(files.len());
    let mut total_verified = 0usize;
    for file in &files {
        let rel = file.strip_prefix(root).unwrap_or(file);
        let output = verus_command()
            .current_dir(root)
            .args(["--crate-type=lib"])
            .arg(rel)
            .output()
            .map_err(|e| format!("failed to execute `verus` on {}: {e}", rel.display()))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(format!(
                "verus failed on {} ({}):\n{}\n{}",
                rel.display(),
                output.status,
                stdout,
                stderr
            ));
        }
        let res_line = stdout
            .lines()
            .find(|l| l.contains("verification results::"))
            .map(str::trim)
            .ok_or_else(|| {
                format!(
                    "verus output for {} missing `verification results::` summary",
                    rel.display()
                )
            })?;
        let count =
            parse_leading_count_after(res_line, "verification results::").ok_or_else(|| {
                format!(
                    "could not parse verified obligation count from `{res_line}` in {}",
                    rel.display()
                )
            })?;
        if !res_line.contains("0 errors") {
            return Err(format!(
                "verus reported non-zero errors on {}: `{res_line}`",
                rel.display()
            ));
        }
        total_verified += count;
        summaries.push(format!("{}: {res_line}", rel.display()));
    }
    if total_verified < MIN_VERUS_OBLIGATIONS {
        return Err(format!(
            "Verus obligation floor regression: verified {total_verified} < minimum required {MIN_VERUS_OBLIGATIONS}"
        ));
    }
    Ok(format!(
        "{total_verified} total obligations verified ({})",
        summaries.join("; ")
    ))
}

fn parse_leading_count_after(line: &str, marker: &str) -> Option<usize> {
    let rest = line.split_once(marker)?.1.trim();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn resolve_signet_kernel_src(root: &Path) -> Result<PathBuf, String> {
    let output = Command::new("cargo")
        .current_dir(root)
        .args(["metadata", "--format-version", "1", "--locked"])
        .output()
        .map_err(|e| format!("failed to run `cargo metadata`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`cargo metadata` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let body = String::from_utf8(output.stdout)
        .map_err(|e| format!("`cargo metadata` emitted non-UTF-8 output: {e}"))?;
    let parsed =
        Json::parse(&body).map_err(|e| format!("failed to parse `cargo metadata` JSON: {e}"))?;
    let packages = parsed
        .field("packages")
        .and_then(Json::as_array)
        .ok_or_else(|| String::from("`cargo metadata` missing `packages` array"))?;
    for pkg in packages {
        if pkg.field("name").and_then(Json::as_str) == Some("signet-kernel") {
            let manifest = pkg
                .field("manifest_path")
                .and_then(Json::as_str)
                .ok_or_else(|| String::from("signet-kernel missing manifest_path"))?;
            let dir = Path::new(manifest)
                .parent()
                .ok_or_else(|| format!("invalid signet-kernel manifest path: {manifest}"))?;
            return Ok(dir.join("src"));
        }
    }
    Err(String::from(
        "could not locate `signet-kernel` in `cargo metadata` packages",
    ))
}

fn run_kani_staged(root: &Path, harnesses: &[String]) -> Result<String, String> {
    let stage = TempDirGuard::create("hexcore-kani-stage")?;
    let signet_src = resolve_signet_kernel_src(root)?;

    let ws_toml = "\
[workspace]
resolver = \"3\"
members = [\"crates/signet-kernel\", \"crates/hexcore-kernel\", \"crates/hexcore-ports\"]

[workspace.package]
edition = \"2024\"
version = \"0.1.0\"
license = \"Apache-2.0\"

[workspace.lints.rust]
unsafe_code = \"deny\"
unexpected_cfgs = { level = \"warn\", check-cfg = ['cfg(kani)'] }

[workspace.dependencies]
signet-kernel = { path = \"crates/signet-kernel\" }
hexcore-kernel = { path = \"crates/hexcore-kernel\" }
";
    fs::write(stage.path.join("Cargo.toml"), ws_toml)
        .map_err(|e| format!("failed to write staged Cargo.toml: {e}"))?;

    let signet_dst = stage.path.join("crates").join("signet-kernel");
    copy_dir_recursive(&signet_src, &signet_dst.join("src"))?;
    let signet_toml = "\
[package]
name = \"signet-kernel\"
version.workspace = true
edition.workspace = true
license.workspace = true

[lints]
workspace = true
";
    fs::write(signet_dst.join("Cargo.toml"), signet_toml)
        .map_err(|e| format!("failed to write staged signet-kernel Cargo.toml: {e}"))?;

    for (pkg, deps) in [
        (
            "hexcore-kernel",
            "[dependencies]\nsignet-kernel.workspace = true\n",
        ),
        (
            "hexcore-ports",
            "[dependencies]\nhexcore-kernel.workspace = true\n",
        ),
    ] {
        let src_dir = root.join("crates").join(pkg).join("src");
        let dst_crate = stage.path.join("crates").join(pkg);
        let dst_src = dst_crate.join("src");
        copy_dir_recursive(&src_dir, &dst_src)?;

        let pkg_toml = format!(
            "[package]\nname = \"{pkg}\"\nversion.workspace = true\nedition.workspace = true\nlicense.workspace = true\n\n{deps}\n[lints]\nworkspace = true\n"
        );
        fs::write(dst_crate.join("Cargo.toml"), pkg_toml)
            .map_err(|e| format!("failed to write staged {pkg} Cargo.toml: {e}"))?;

        let lib_rs_path = dst_src.join("lib.rs");
        let existing = fs::read_to_string(&lib_rs_path)
            .map_err(|e| format!("failed to read staged {}: {e}", lib_rs_path.display()))?;
        let patched = format!(
            "#![cfg_attr(kani, feature(allocator_api, drop_guard, never_type))]\n{existing}"
        );
        fs::write(&lib_rs_path, patched)
            .map_err(|e| format!("failed to patch staged {}: {e}", lib_rs_path.display()))?;
    }

    let mut cmd = Command::new("cargo");
    cmd.current_dir(&stage.path)
        .env("TMPDIR", &stage.path)
        .env_remove("CARGO_TARGET_DIR")
        .args(["kani", "-p", "hexcore-kernel", "-p", "hexcore-ports"]);
    for harness in harnesses {
        cmd.args(["--harness", harness]);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("failed to execute `cargo kani`: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "cargo kani failed ({}):\n{}\n{}",
            output.status, stdout, stderr
        ));
    }

    let summaries: Vec<&str> = stdout
        .lines()
        .filter(|l| l.contains("successfully verified harnesses"))
        .map(str::trim)
        .collect();
    if harnesses.is_empty() {
        let mut total_harnesses = 0usize;
        for line in &summaries {
            if let Some(n) = parse_leading_count_after(line, "Complete -") {
                total_harnesses += n;
            }
        }
        if total_harnesses < MIN_KANI_HARNESSES {
            return Err(format!(
                "Kani harness floor regression: verified {total_harnesses} < minimum required {MIN_KANI_HARNESSES}"
            ));
        }
    }
    let scope = if summaries.is_empty() {
        String::from("cargo kani -p hexcore-kernel -p hexcore-ports passed")
    } else {
        summaries.join("; ")
    };
    Ok(scope)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("failed to create {}: {e}", dst.display()))?;
    let entries =
        fs::read_dir(src).map_err(|e| format!("failed to read {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_dir() {
            copy_dir_recursive(&path, &target)?;
        } else if ft.is_file() {
            fs::copy(&path, &target).map_err(|e| {
                format!(
                    "failed to copy {} -> {}: {e}",
                    path.display(),
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_verus_mirror_drift() {
        let tmp = TempDirGuard::create("hexcore-verus-drift-test").expect("temp dir");
        let prod = tmp.path.join("crates/hexcore-kernel/src");
        fs::create_dir_all(&prod).expect("mkdir");
        fs::write(prod.join("sample.rs"), "pub fn f() -> u64 { 1 }\n").expect("write prod");
        let bad_hash = "0".repeat(64);
        let spec = format!(
            "// @verus-mirror: crates/hexcore-kernel/src/sample.rs sha256={bad_hash}\nverus! {{ pub fn f() -> u64 {{ 1 }} }}\n"
        );
        let err = audit_verus_spec_source(&tmp.path, Path::new("formal/verus/s.rs"), &spec)
            .expect_err("drift must fail");
        assert!(err.contains("Verus mirror drift detected"), "got: {err}");
    }

    #[test]
    fn rejects_verus_cheat_primitives_but_allows_comments() {
        let tmp = TempDirGuard::create("hexcore-verus-cheat-test").expect("temp dir");
        let prod = tmp.path.join("crates/hexcore-kernel/src");
        fs::create_dir_all(&prod).expect("mkdir");
        let prod_bytes = b"pub fn ok() -> u64 { 42 }\n";
        fs::write(prod.join("ok.rs"), prod_bytes).expect("write prod");
        let digest = crate::release::sha256_bytes_hex(prod_bytes);

        let clean = format!(
            "// @verus-mirror: crates/hexcore-kernel/src/ok.rs sha256={digest}\n// never call admit() or assume(false)\nverus! {{ pub fn ok() -> u64 {{ 42 }} }}\n"
        );
        assert_eq!(
            audit_verus_spec_source(&tmp.path, Path::new("formal/verus/ok_verus.rs"), &clean)
                .expect("clean spec passes"),
            1
        );

        for cheat in [
            "admit();",
            "assume(false);",
            "#[verifier::external_body] pub fn ok() {}",
            "unsafe { let _ = 1; }",
        ] {
            let bad = format!(
                "// @verus-mirror: crates/hexcore-kernel/src/ok.rs sha256={digest}\nverus! {{ {cheat} }}\n"
            );
            let err =
                audit_verus_spec_source(&tmp.path, Path::new("formal/verus/bad_verus.rs"), &bad)
                    .expect_err("cheat must fail");
            assert!(err.contains("formal anti-cheat violation"), "got: {err}");
        }
    }

    #[test]
    fn rejects_vacuous_or_assertionless_kani_harness() {
        let vacuous = r#"
            #[kani::proof]
            fn bad_vacuous() {
                kani::assume(false);
                assert!(true);
            }
        "#;
        let err = audit_kani_source(Path::new("vac.rs"), vacuous).expect_err("vacuous must fail");
        assert!(err.contains("kani::assume(false)"), "got: {err}");

        let empty = r#"
            #[kani::proof]
            fn bad_empty() {
                let x: u8 = kani::any();
                let _ = x;
            }
        "#;
        let err = audit_kani_source(Path::new("empty.rs"), empty).expect_err("empty must fail");
        assert!(err.contains("lacks any `assert!`"), "got: {err}");

        let good = r#"
            #[kani::proof]
            fn ok_harness() {
                let x: u8 = kani::any();
                assert_eq!(x, x);
            }
        "#;
        assert_eq!(
            audit_kani_source(Path::new("good.rs"), good).expect("valid harness passes"),
            1
        );
    }

    #[test]
    fn scoped_prove_fails_closed_when_requested_prover_is_missing_and_omits_sibling_skips() {
        let verus_opts = parse_prove_args(&mut ["--only-verus".to_owned()].into_iter())
            .expect("parse --only-verus");
        assert_eq!(verus_opts.scope, ProveScope::OnlyVerus);
        assert_eq!(
            verus_opts.scope.receipt_title(),
            "HexCore Verus SMT Verification Receipt"
        );
        let missing_verus = collect_prove_results(
            &verus_opts,
            false,
            String::from("audit ok"),
            |_| false,
            |_| panic!("proptest must not run under --only-verus"),
            |_| panic!("kani must not run under --only-verus"),
            || panic!("verus must not run when missing"),
        )
        .expect("collect results");
        assert_eq!(missing_verus.len(), 2);
        assert_eq!(missing_verus[1].name, "verus_smt_proofs");
        assert_eq!(missing_verus[1].status, Status::Failed);
        assert!(missing_verus.iter().all(|r| r.status != Status::Skipped));

        let passed_verus = collect_prove_results(
            &verus_opts,
            true,
            String::from("audit ok"),
            |tool| tool == "verus",
            |_| panic!("proptest must not run under --only-verus"),
            |_| panic!("kani must not run under --only-verus"),
            || Ok(String::from("68 total obligations verified")),
        )
        .expect("collect passed verus");
        assert_eq!(passed_verus.len(), 2);
        assert_eq!(passed_verus[1].name, "verus_smt_proofs");
        assert_eq!(passed_verus[1].status, Status::Passed);
        assert!(passed_verus.iter().all(|r| r.status != Status::Skipped));

        let kani_opts = parse_prove_args(&mut ["--only-kani".to_owned()].into_iter())
            .expect("parse --only-kani");
        assert_eq!(kani_opts.scope, ProveScope::OnlyKani);
        assert_eq!(
            kani_opts.scope.receipt_title(),
            "HexCore Kani Bounded Verification Receipt"
        );
        let missing_kani = collect_prove_results(
            &kani_opts,
            false,
            String::from("audit ok"),
            |_| false,
            |_| panic!("proptest must not run under --only-kani"),
            |_| panic!("kani must not run when missing"),
            || panic!("verus must not run under --only-kani"),
        )
        .expect("collect missing kani");
        assert_eq!(missing_kani.len(), 2);
        assert_eq!(missing_kani[1].name, "kani_bounded_proofs");
        assert_eq!(missing_kani[1].status, Status::Failed);
        assert!(missing_kani.iter().all(|r| r.status != Status::Skipped));
    }

    #[test]
    fn full_prove_fails_closed_in_ci_and_reports_not_run_locally() {
        let opts = parse_prove_args(&mut std::iter::empty()).expect("parse default prove");
        assert_eq!(opts.scope, ProveScope::All);

        let ci_missing = collect_prove_results(
            &opts,
            true,
            String::from("audit ok"),
            |_| false,
            |_| Ok(()),
            |_| panic!("kani missing"),
            || panic!("verus missing"),
        )
        .expect("ci missing");
        assert_eq!(ci_missing[1].status, Status::Failed);
        assert_eq!(ci_missing[2].status, Status::Failed);

        let local_missing = collect_prove_results(
            &opts,
            false,
            String::from("audit ok"),
            |_| false,
            |_| Ok(()),
            |_| panic!("kani missing"),
            || panic!("verus missing"),
        )
        .expect("local missing");
        assert_eq!(local_missing[1].status, Status::NotRun);
        assert_eq!(local_missing[2].status, Status::NotRun);

        let explicit_skips = parse_prove_args(
            &mut ["--skip-kani".to_owned(), "--skip-verus".to_owned()].into_iter(),
        )
        .expect("parse explicit skips");
        let skipped = collect_prove_results(
            &explicit_skips,
            true,
            String::from("audit ok"),
            |_| false,
            |_| Ok(()),
            |_| panic!("kani skipped"),
            || panic!("verus skipped"),
        )
        .expect("explicit skip");
        assert_eq!(skipped[1].status, Status::Skipped);
        assert_eq!(skipped[2].status, Status::Skipped);
    }
}
