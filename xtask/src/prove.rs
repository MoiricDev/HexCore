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

/// Executes `proptest` suites, `Kani` bounded model-checking harnesses, and `Verus` SMT specs.
pub(crate) fn run_prove(
    root: &Path,
    args: &mut impl Iterator<Item = String>,
) -> Result<(), String> {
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

    let mut results = Vec::new();
    if only_kani || only_verus {
        results.push(CheckResult {
            name: "proptest_suites",
            status: Status::Skipped,
            scope: String::from(if only_kani {
                "skipped via --only-kani"
            } else {
                "skipped via --only-verus"
            }),
        });
    } else {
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
            results.push(CheckResult {
                name: Box::leak(name.to_owned().into_boxed_str()),
                status: Status::Passed,
                scope: format!("cargo test -p {pkg} --test {target}"),
            });
        }
    }

    if skip_kani || only_verus {
        results.push(CheckResult {
            name: "kani_bounded_proofs",
            status: Status::Skipped,
            scope: String::from(if only_verus {
                "skipped via --only-verus"
            } else {
                "skipped via --skip-kani"
            }),
        });
    } else if !tool_available("cargo-kani") {
        results.push(CheckResult {
            name: "kani_bounded_proofs",
            status: Status::NotRun,
            scope: String::from("cargo-kani not installed in environment"),
        });
    } else {
        let kani_scope = run_kani_staged(root, &harnesses)?;
        results.push(CheckResult {
            name: "kani_bounded_proofs",
            status: Status::Passed,
            scope: kani_scope,
        });
    }

    if skip_verus || only_kani {
        results.push(CheckResult {
            name: "verus_smt_proofs",
            status: Status::Skipped,
            scope: String::from(if only_kani {
                "skipped via --only-kani"
            } else {
                "skipped via --skip-verus"
            }),
        });
    } else if !tool_available("verus") {
        results.push(CheckResult {
            name: "verus_smt_proofs",
            status: Status::NotRun,
            scope: String::from("verus not installed in environment"),
        });
    } else {
        let verus_scope = run_verus_suite(root)?;
        results.push(CheckResult {
            name: "verus_smt_proofs",
            status: Status::Passed,
            scope: verus_scope,
        });
    }

    report_results("HexCore Formal & Property Verification Receipt", &results)
}

fn run_verus_suite(root: &Path) -> Result<String, String> {
    let dir = root.join("formal").join("verus");
    let entries = fs::read_dir(&dir)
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

    let mut summaries = Vec::with_capacity(files.len());
    for file in &files {
        let rel = file.strip_prefix(root).unwrap_or(file);
        let output = Command::new("verus")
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
            .unwrap_or("verified");
        summaries.push(format!("{}: {res_line}", rel.display()));
    }
    Ok(summaries.join("; "))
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
