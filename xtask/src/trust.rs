//! Two-Room Frozen-Proof trust-boundary verification (`cargo xtask check-trust-boundary --base <ref>`).

use std::fs;
use std::path::Path;
use std::process::Command;

#[derive(Default)]
struct TrustBoundaryPolicy {
    spec_paths: Vec<String>,
    verifier_paths: Vec<String>,
    impl_paths: Vec<String>,
}

pub(crate) fn run_check_trust_boundary(root: &Path, base_ref: &str) -> Result<String, String> {
    let policy_raw = fs::read_to_string(root.join("verification/trust-boundary.toml"))
        .map_err(|e| format!("failed to read verification/trust-boundary.toml: {e}"))?;
    let policy = parse_policy_toml(&policy_raw);

    let commits = if root.join(".jj").is_dir() && tool_ok("jj", &["--version"]) {
        collect_jj_commits(root, base_ref)?
    } else {
        collect_git_commits(root, base_ref)?
    };

    if commits.is_empty() {
        return Ok(format!(
            "0 commits in `{base_ref}..HEAD` (nothing to check)"
        ));
    }

    let mut errors = Vec::new();
    for (commit_id, message, files) in &commits {
        let short = &commit_id[..commit_id.len().min(12)];
        let touches_spec = files.iter().any(|f| matches_any(f, &policy.spec_paths));
        let touches_ver = files
            .iter()
            .any(|f| !matches_any(f, &policy.spec_paths) && matches_any(f, &policy.verifier_paths));
        let touches_impl = files.iter().any(|f| {
            !matches_any(f, &policy.spec_paths)
                && !matches_any(f, &policy.verifier_paths)
                && matches_any(f, &policy.impl_paths)
        });

        let trailers: Vec<&str> = message
            .lines()
            .filter_map(|line| line.trim().strip_prefix("Trust-Boundary:"))
            .map(str::trim)
            .collect();

        if touches_spec || touches_ver {
            if trailers.len() != 1 {
                errors.push(format!(
                    "{short}: touches protected paths; requires exactly one `Trust-Boundary:` trailer"
                ));
                continue;
            }
            let kind = trailers[0];
            if touches_impl {
                errors.push(format!(
                    "{short}: `Trust-Boundary: {kind}` commit must not also touch `[implementation]` paths"
                ));
            }
            if touches_spec && kind != "specification" && !(touches_ver && kind == "verifier") {
                errors.push(format!(
                    "{short}: touches `[protected.specification]` paths with trailer `{kind}`"
                ));
            }
            if touches_ver && !touches_spec && kind != "verifier" {
                errors.push(format!(
                    "{short}: touches `[protected.verifier]` paths with trailer `{kind}`"
                ));
            }
            if kind != "specification" && kind != "verifier" {
                errors.push(format!("{short}: unknown Trust-Boundary class `{kind}`"));
            }
        } else if !trailers.is_empty() {
            errors.push(format!(
                "{short}: `[implementation]`/neutral commit must not carry `Trust-Boundary:` trailer (got {:?})",
                trailers
            ));
        }
    }

    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(format!(
        "{} commit(s) from `{base_ref}` obey Two-Room Trust-Boundary separation",
        commits.len()
    ))
}

fn parse_policy_toml(raw: &str) -> TrustBoundaryPolicy {
    let mut policy = TrustBoundaryPolicy::default();
    let mut section = String::new();
    let mut in_paths = false;

    for raw_line in raw.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_owned();
            in_paths = false;
            continue;
        }
        if let Some((_, rhs)) = line.split_once('=')
            && line.starts_with("paths")
        {
            in_paths = !rhs.contains(']');
            extract_quoted_into(rhs, target_vec(&mut policy, &section));
            continue;
        }
        if in_paths {
            extract_quoted_into(line, target_vec(&mut policy, &section));
            if line.contains(']') {
                in_paths = false;
            }
        }
    }
    policy
}

fn target_vec<'a>(policy: &'a mut TrustBoundaryPolicy, section: &str) -> &'a mut Vec<String> {
    match section {
        "protected.specification" => &mut policy.spec_paths,
        "protected.verifier" => &mut policy.verifier_paths,
        _ => &mut policy.impl_paths,
    }
}

fn extract_quoted_into(text: &str, out: &mut Vec<String>) {
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            break;
        };
        let item = after[..end].trim();
        if !item.is_empty() {
            out.push(item.to_owned());
        }
        rest = &after[end + 1..];
    }
}

fn matches_any(file: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| match_pattern(file, p.as_str()))
}

fn match_pattern(file: &str, pattern: &str) -> bool {
    if !pattern.contains('*') {
        return if pattern.ends_with('/') {
            file.starts_with(pattern)
        } else {
            file == pattern
        };
    }
    let is_dir_prefix = pattern.ends_with('/');
    let pat_segs: Vec<&str> = pattern.trim_end_matches('/').split('/').collect();
    let file_segs: Vec<&str> = file.split('/').collect();
    if is_dir_prefix {
        if file_segs.len() <= pat_segs.len() {
            return false;
        }
    } else if file_segs.len() != pat_segs.len() {
        return false;
    }
    pat_segs
        .iter()
        .zip(file_segs.iter())
        .all(|(p, f)| *p == "*" || p == f)
}

fn tool_ok(bin: &str, args: &[&str]) -> bool {
    Command::new(bin)
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn run_stdout(bin: &str, root: &Path, args: &[&str]) -> Result<String, String> {
    let out = Command::new(bin)
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute `{bin} {}`: {e}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "`{bin} {}` failed: {}",
            args.join(" "),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn collect_jj_commits(
    root: &Path,
    base_ref: &str,
) -> Result<Vec<(String, String, Vec<String>)>, String> {
    let revset = format!("({base_ref}..@) & ~empty()");
    let ids_raw = run_stdout(
        "jj",
        root,
        &[
            "--no-pager",
            "log",
            "-r",
            &revset,
            "--reversed",
            "--no-graph",
            "-T",
            "commit_id ++ \"\\n\"",
        ],
    )?;
    let mut out = Vec::new();
    for cid in ids_raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let desc = run_stdout(
            "jj",
            root,
            &[
                "--no-pager",
                "log",
                "-r",
                cid,
                "--no-graph",
                "-T",
                "description",
            ],
        )?;
        let names = run_stdout(
            "jj",
            root,
            &["--no-pager", "diff", "-r", cid, "--name-only"],
        )?;
        let files: Vec<String> = names
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        out.push((cid.to_owned(), desc, files));
    }
    Ok(out)
}

fn collect_git_commits(
    root: &Path,
    base_ref: &str,
) -> Result<Vec<(String, String, Vec<String>)>, String> {
    let range = format!("{base_ref}..HEAD");
    let ids_raw = run_stdout(
        "git",
        root,
        &["rev-list", "--no-merges", "--reverse", &range],
    )?;
    let mut out = Vec::new();
    for cid in ids_raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
        let desc = run_stdout("git", root, &["show", "-s", "--format=%B", cid])?;
        let names = run_stdout(
            "git",
            root,
            &[
                "diff-tree",
                "--no-commit-id",
                "--name-only",
                "-r",
                "--root",
                cid,
            ],
        )?;
        let files: Vec<String> = names
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        out.push((cid.to_owned(), desc, files));
    }
    Ok(out)
}
