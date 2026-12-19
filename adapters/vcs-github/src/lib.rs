#![forbid(unsafe_code)]

//! Host-side brokered GitHub Forge adapter (`gh` CLI) and deterministic offline fake.
//!
//! Enforces HexCore's split-trust dual-account maker contract:
//! - Mutating calls (`create_pr`, `comment_pr`) fail closed unless `gh api user --jq .login`
//!   matches [`MAKER_PERSONA`] (`kennmosoti-maker`).
//! - Never invokes `gh auth token`, never accepts raw token strings in arguments, never
//!   permits force-push flags, always closes child stdin (`Stdio::null()`), and redacts
//!   any `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, or `github_pat_` shapes from stdout/stderr.
//!
//! Time complexity: `O(B)` over `B` CLI output bytes for token redaction and RFC 8259 JSON
//! parsing; `O(N)` over `N` seeded items for [`FakeGitHubForgeAdapter`].
//! Space complexity: `O(B)` bounded by CLI output size or in-memory fake records.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use hexcore_kernel::json::Json;
use hexcore_ports::github_forge::{
    CommentPrReceipt, CreatePrReceipt, CreatePrRequest, ForgeRepo, GitHubForgeError,
    GitHubForgePort, IssueSummary, MAKER_PERSONA, PrCheckRun, PrStatus, validate_pr_request,
};

const GH_TOKEN_PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];

/// Redacts any accidental GitHub personal/OAuth/fine-grained token substrings in `text` (`O(|text|)`).
#[must_use]
pub fn redact_github_tokens(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &text[i..];
        if let Some(&prefix) = GH_TOKEN_PREFIXES.iter().find(|&&p| rest.starts_with(p)) {
            let mut end = i + prefix.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
            {
                end += 1;
            }
            if end.saturating_sub(i) >= prefix.len() + 4 {
                out.push_str("[REDACTED_GH_TOKEN]");
                i = end;
                continue;
            }
        }
        let ch = rest.chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Rejects forbidden `gh` CLI arguments (force-push flags, `gh auth token`, or raw token values)
/// before process spawning (`O(sum |arg|)`).
pub fn reject_forbidden_args(args: &[&str]) -> Result<(), GitHubForgeError> {
    if args.len() >= 2 && args[0] == "auth" && args[1] == "token" {
        return Err(GitHubForgeError::CommandFailed(String::from(
            "`gh auth token` is unconditionally forbidden",
        )));
    }
    for &arg in args {
        let lower = arg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "--force" | "-f" | "--force-with-lease" | "--force-if-includes"
        ) || lower.starts_with("--force-with-lease=")
        {
            return Err(GitHubForgeError::ForcePushForbidden);
        }
        if GH_TOKEN_PREFIXES.iter().any(|p| arg.contains(p)) {
            return Err(GitHubForgeError::CommandFailed(String::from(
                "raw GitHub token arguments are forbidden",
            )));
        }
    }
    Ok(())
}

/// Host-side capability broker wrapping the `gh` CLI with `Stdio::null()` stdin,
/// strict [`MAKER_PERSONA`] enforcement, and automatic secret redaction.
#[derive(Clone, Debug)]
pub struct GhCliForgeAdapter {
    gh_bin: PathBuf,
}

impl Default for GhCliForgeAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl GhCliForgeAdapter {
    /// Creates a broker targeting `gh` on `PATH` (`O(1)`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            gh_bin: PathBuf::from("gh"),
        }
    }

    /// Creates a broker targeting an explicit `gh` executable path (`O(1)`).
    #[must_use]
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: path.into(),
        }
    }

    fn run_gh(&self, args: &[&str]) -> Result<String, GitHubForgeError> {
        use std::time::{Duration, Instant};

        const GH_TIMEOUT: Duration = Duration::from_secs(30);
        const GH_MAX_CAPTURE_BYTES: u64 = 1_048_576;

        reject_forbidden_args(args)?;
        let mut child = Command::new(&self.gh_bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                GitHubForgeError::CommandFailed(redact_github_tokens(&format!(
                    "failed to spawn `{}`: {e}",
                    self.gh_bin.display()
                )))
            })?;

        fn drain_bounded<R: std::io::Read>(mut r: R, cap: usize) -> Vec<u8> {
            let mut captured = Vec::with_capacity(cap.min(8_192));
            let mut chunk = [0u8; 8_192];
            loop {
                match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let rem = cap.saturating_sub(captured.len());
                        if rem > 0 {
                            captured.extend_from_slice(&chunk[..n.min(rem)]);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            captured
        }

        let out_pipe = child.stdout.take();
        let err_pipe = child.stderr.take();
        let cap = GH_MAX_CAPTURE_BYTES as usize;
        let (out_tx, out_rx) = std::sync::mpsc::sync_channel(1);
        let (err_tx, err_rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let buf = out_pipe.map_or_else(Vec::new, |r| drain_bounded(r, cap));
            let _ = out_tx.send(buf);
        });
        std::thread::spawn(move || {
            let buf = err_pipe.map_or_else(Vec::new, |r| drain_bounded(r, cap));
            let _ = err_tx.send(buf);
        });

        let deadline = Instant::now() + GH_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_rx.recv_timeout(Duration::from_millis(50));
                        let _ = err_rx.recv_timeout(Duration::from_millis(50));
                        return Err(GitHubForgeError::CommandFailed(String::from(
                            "gh subprocess timed out after 30s (fail-closed)",
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(GitHubForgeError::CommandFailed(format!(
                        "gh wait failed: {e}"
                    )));
                }
            }
        };

        let raw_out = out_rx
            .recv_timeout(Duration::from_millis(500))
            .unwrap_or_default();
        let raw_err = err_rx
            .recv_timeout(Duration::from_millis(500))
            .unwrap_or_default();
        let stdout = redact_github_tokens(&String::from_utf8_lossy(&raw_out));
        let stderr = redact_github_tokens(&String::from_utf8_lossy(&raw_err));
        if !status.success() {
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            return Err(GitHubForgeError::CommandFailed(format!(
                "gh exited with {status}: {detail}",
            )));
        }
        Ok(stdout)
    }

    fn verify_maker_persona(&self) -> Result<String, GitHubForgeError> {
        let actor = self.active_actor()?;
        if actor != MAKER_PERSONA {
            return Err(GitHubForgeError::PersonaViolation {
                expected: String::from(MAKER_PERSONA),
                actual: actor,
            });
        }
        Ok(actor)
    }
}

impl GitHubForgePort for GhCliForgeAdapter {
    fn active_actor(&self) -> Result<String, GitHubForgeError> {
        let raw = self.run_gh(&["api", "user", "--jq", ".login"])?;
        let login = raw.trim();
        if login.is_empty() {
            return Err(GitHubForgeError::ParseFailed(String::from(
                "empty login returned by `gh api user --jq .login`",
            )));
        }
        Ok(String::from(login))
    }

    fn list_issues(
        &self,
        repo: &ForgeRepo,
        state: &str,
        limit: u32,
    ) -> Result<Vec<IssueSummary>, GitHubForgeError> {
        let slug = repo.slug();
        let norm_state = normalize_issue_state(state)?;
        let limit_str = limit.clamp(1, 100).to_string();
        let stdout = self.run_gh(&[
            "issue",
            "list",
            "--repo",
            &slug,
            "--state",
            norm_state,
            "--limit",
            &limit_str,
            "--json",
            "number,title,state,labels,url",
        ])?;
        parse_issues_json(&stdout)
    }

    fn pr_status(&self, repo: &ForgeRepo, pr_number: u64) -> Result<PrStatus, GitHubForgeError> {
        let slug = repo.slug();
        let pr_str = pr_number.to_string();
        let stdout = self.run_gh(&[
            "pr",
            "view",
            &pr_str,
            "--repo",
            &slug,
            "--json",
            "number,title,state,headRefName,baseRefName,mergeStateStatus,url",
        ])?;
        parse_pr_status_json(&stdout)
    }

    fn pr_checks(
        &self,
        repo: &ForgeRepo,
        pr_number: u64,
    ) -> Result<Vec<PrCheckRun>, GitHubForgeError> {
        let slug = repo.slug();
        let pr_str = pr_number.to_string();
        let stdout = self.run_gh(&[
            "pr",
            "view",
            &pr_str,
            "--repo",
            &slug,
            "--json",
            "statusCheckRollup",
        ])?;
        parse_pr_checks_json(&stdout)
    }

    fn create_pr(&mut self, req: &CreatePrRequest) -> Result<CreatePrReceipt, GitHubForgeError> {
        validate_pr_request(req)?;
        let actor = self.verify_maker_persona()?;
        let slug = req.repo.slug();
        let stdout = self.run_gh(&[
            "pr",
            "create",
            "--repo",
            &slug,
            "--base",
            req.base_branch.trim(),
            "--head",
            req.head_branch.trim(),
            "--title",
            req.title.trim(),
            "--body",
            &req.body,
        ])?;
        let url = extract_last_url(&stdout).unwrap_or_else(|| stdout.trim().to_owned());
        let number = extract_pr_number_from_url(&url).unwrap_or(0);
        Ok(CreatePrReceipt {
            number,
            url,
            actor,
            head_branch: req.head_branch.trim().to_owned(),
            base_branch: req.base_branch.trim().to_owned(),
        })
    }

    fn comment_pr(
        &mut self,
        repo: &ForgeRepo,
        pr_number: u64,
        body: &str,
    ) -> Result<CommentPrReceipt, GitHubForgeError> {
        if body.trim().is_empty() {
            return Err(GitHubForgeError::ParseFailed(String::from(
                "PR comment body must not be empty",
            )));
        }
        let actor = self.verify_maker_persona()?;
        let slug = repo.slug();
        let pr_str = pr_number.to_string();
        let stdout = self.run_gh(&["pr", "comment", &pr_str, "--repo", &slug, "--body", body])?;
        let url = extract_last_url(&stdout)
            .unwrap_or_else(|| format!("https://github.com/{slug}/pull/{pr_number}"));
        Ok(CommentPrReceipt {
            pr_number,
            actor,
            url,
        })
    }
}

fn normalize_issue_state(state: &str) -> Result<&'static str, GitHubForgeError> {
    match state.trim().to_ascii_lowercase().as_str() {
        "" | "open" => Ok("open"),
        "closed" => Ok("closed"),
        "all" => Ok("all"),
        other => Err(GitHubForgeError::ParseFailed(format!(
            "invalid issue state `{other}` (expected open|closed|all)"
        ))),
    }
}

fn extract_last_url(text: &str) -> Option<String> {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with("https://"))
        .map(String::from)
}

fn extract_pr_number_from_url(url: &str) -> Option<u64> {
    let (_, tail) = url.rsplit_once("/pull/")?;
    let digits = tail.split(['/', '#', '?']).next()?;
    digits.parse::<u64>().ok()
}

/// Parses `gh issue list --json number,title,state,labels,url` output (`O(B)`).
pub fn parse_issues_json(raw: &str) -> Result<Vec<IssueSummary>, GitHubForgeError> {
    let doc = Json::parse(raw).map_err(GitHubForgeError::ParseFailed)?;
    let arr = doc.as_array().ok_or_else(|| {
        GitHubForgeError::ParseFailed(String::from("expected JSON array for issue list"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let number = item
            .field("number")
            .and_then(Json::as_u64)
            .ok_or_else(|| GitHubForgeError::ParseFailed(String::from("missing issue `number`")))?;
        let title = item
            .field("title")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let state = item
            .field("state")
            .and_then(Json::as_str)
            .unwrap_or("OPEN")
            .to_owned();
        let url = item
            .field("url")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        let labels = item
            .field("labels")
            .and_then(Json::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|lbl| {
                        lbl.as_str()
                            .or_else(|| lbl.field("name").and_then(Json::as_str))
                            .map(String::from)
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(IssueSummary {
            number,
            title,
            state,
            labels,
            url,
        });
    }
    Ok(out)
}

/// Parses `gh pr view --json number,title,state,headRefName,baseRefName,mergeStateStatus,url` output (`O(B)`).
pub fn parse_pr_status_json(raw: &str) -> Result<PrStatus, GitHubForgeError> {
    let doc = Json::parse(raw).map_err(GitHubForgeError::ParseFailed)?;
    let number = doc
        .field("number")
        .and_then(Json::as_u64)
        .ok_or_else(|| GitHubForgeError::ParseFailed(String::from("missing PR `number`")))?;
    Ok(PrStatus {
        number,
        title: doc
            .field("title")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned(),
        state: doc
            .field("state")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned(),
        head_ref: doc
            .field("headRefName")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned(),
        base_ref: doc
            .field("baseRefName")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned(),
        merge_state: doc
            .field("mergeStateStatus")
            .and_then(Json::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned(),
        url: doc
            .field("url")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned(),
    })
}

/// Parses `gh pr view --json statusCheckRollup` output (`O(B)`).
pub fn parse_pr_checks_json(raw: &str) -> Result<Vec<PrCheckRun>, GitHubForgeError> {
    let doc = Json::parse(raw).map_err(GitHubForgeError::ParseFailed)?;
    let arr = doc
        .field("statusCheckRollup")
        .and_then(Json::as_array)
        .ok_or_else(|| {
            GitHubForgeError::ParseFailed(String::from("missing `statusCheckRollup` array"))
        })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let name = item
            .field("name")
            .or_else(|| item.field("context"))
            .and_then(Json::as_str)
            .unwrap_or("unnamed-check")
            .to_owned();
        let status = item
            .field("status")
            .or_else(|| item.field("state"))
            .and_then(Json::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned();
        let conclusion = item
            .field("conclusion")
            .or_else(|| item.field("state"))
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_owned();
        out.push(PrCheckRun {
            name,
            status,
            conclusion,
        });
    }
    Ok(out)
}

/// Deterministic in-memory fake implementing [`GitHubForgePort`] for `$0` offline tests.
#[derive(Clone, Debug)]
pub struct FakeGitHubForgeAdapter {
    pub actor: String,
    pub issues: Vec<IssueSummary>,
    pub prs: Vec<PrStatus>,
    pub checks: BTreeMap<u64, Vec<PrCheckRun>>,
    pub comments: Vec<(u64, String, String)>,
    next_pr_number: u64,
}

impl FakeGitHubForgeAdapter {
    /// Creates an empty fake signed in as [`MAKER_PERSONA`] (`kennmosoti-maker`) (`O(1)`).
    #[must_use]
    pub fn new_maker() -> Self {
        Self::with_actor(MAKER_PERSONA)
    }

    /// Creates an empty fake signed in as an arbitrary `actor` (e.g. `"kmosoti"` to test
    /// fail-closed [`GitHubForgeError::PersonaViolation`]) (`O(1)`).
    #[must_use]
    pub fn with_actor(actor: impl Into<String>) -> Self {
        Self {
            actor: actor.into(),
            issues: Vec::new(),
            prs: Vec::new(),
            checks: BTreeMap::new(),
            comments: Vec::new(),
            next_pr_number: 100,
        }
    }

    /// Seeds an issue into the in-memory fake (`O(1)`).
    pub fn push_issue(&mut self, issue: IssueSummary) {
        self.issues.push(issue);
    }

    /// Seeds a pull request into the in-memory fake (`O(1)`).
    pub fn push_pr(&mut self, pr: PrStatus) {
        if pr.number >= self.next_pr_number {
            self.next_pr_number = pr.number.saturating_add(1);
        }
        self.prs.push(pr);
    }

    /// Seeds check runs for `pr_number` (`O(log P)`).
    pub fn set_checks(&mut self, pr_number: u64, runs: Vec<PrCheckRun>) {
        self.checks.insert(pr_number, runs);
    }

    fn verify_maker_persona(&self) -> Result<String, GitHubForgeError> {
        if self.actor != MAKER_PERSONA {
            return Err(GitHubForgeError::PersonaViolation {
                expected: String::from(MAKER_PERSONA),
                actual: self.actor.clone(),
            });
        }
        Ok(self.actor.clone())
    }
}

impl GitHubForgePort for FakeGitHubForgeAdapter {
    fn active_actor(&self) -> Result<String, GitHubForgeError> {
        Ok(self.actor.clone())
    }

    fn list_issues(
        &self,
        _repo: &ForgeRepo,
        state: &str,
        limit: u32,
    ) -> Result<Vec<IssueSummary>, GitHubForgeError> {
        let norm_state = normalize_issue_state(state)?;
        let cap = limit.clamp(1, 100) as usize;
        Ok(self
            .issues
            .iter()
            .filter(|issue| norm_state == "all" || issue.state.eq_ignore_ascii_case(norm_state))
            .take(cap)
            .cloned()
            .collect())
    }

    fn pr_status(&self, _repo: &ForgeRepo, pr_number: u64) -> Result<PrStatus, GitHubForgeError> {
        self.prs
            .iter()
            .find(|pr| pr.number == pr_number)
            .cloned()
            .ok_or_else(|| {
                GitHubForgeError::CommandFailed(format!("PR #{pr_number} not found in fake forge"))
            })
    }

    fn pr_checks(
        &self,
        _repo: &ForgeRepo,
        pr_number: u64,
    ) -> Result<Vec<PrCheckRun>, GitHubForgeError> {
        Ok(self.checks.get(&pr_number).cloned().unwrap_or_default())
    }

    fn create_pr(&mut self, req: &CreatePrRequest) -> Result<CreatePrReceipt, GitHubForgeError> {
        validate_pr_request(req)?;
        let actor = self.verify_maker_persona()?;
        let number = self.next_pr_number;
        self.next_pr_number = self.next_pr_number.saturating_add(1);
        let url = format!("https://github.com/{}/pull/{number}", req.repo.slug());
        self.prs.push(PrStatus {
            number,
            title: req.title.trim().to_owned(),
            state: String::from("OPEN"),
            head_ref: req.head_branch.trim().to_owned(),
            base_ref: req.base_branch.trim().to_owned(),
            merge_state: String::from("CLEAN"),
            url: url.clone(),
        });
        Ok(CreatePrReceipt {
            number,
            url,
            actor,
            head_branch: req.head_branch.trim().to_owned(),
            base_branch: req.base_branch.trim().to_owned(),
        })
    }

    fn comment_pr(
        &mut self,
        repo: &ForgeRepo,
        pr_number: u64,
        body: &str,
    ) -> Result<CommentPrReceipt, GitHubForgeError> {
        if body.trim().is_empty() {
            return Err(GitHubForgeError::ParseFailed(String::from(
                "PR comment body must not be empty",
            )));
        }
        let actor = self.verify_maker_persona()?;
        self.comments
            .push((pr_number, actor.clone(), body.to_owned()));
        let url = format!(
            "https://github.com/{}/pull/{pr_number}#issuecomment-{}",
            repo.slug(),
            self.comments.len()
        );
        Ok(CommentPrReceipt {
            pr_number,
            actor,
            url,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_pr_request(head: &str) -> CreatePrRequest {
        CreatePrRequest {
            repo: ForgeRepo::new("MoiricDev", "HexCore"),
            base_branch: String::from("develop"),
            head_branch: String::from(head),
            title: String::from("feat(vcs-github): add brokered forge adapter"),
            body: String::from(
                "Adds brokered GitHubForgePort.\n\n## Time and Space Complexity\n- O(B) time and space.",
            ),
        }
    }

    #[test]
    fn kmosoti_actor_is_rejected_on_mutating_calls() {
        let mut fake = FakeGitHubForgeAdapter::with_actor("kmosoti");
        let err = fake
            .create_pr(&valid_pr_request("feat/github-forge"))
            .expect_err("kmosoti must be rejected for create_pr");
        assert_eq!(
            err,
            GitHubForgeError::PersonaViolation {
                expected: String::from(MAKER_PERSONA),
                actual: String::from("kmosoti"),
            }
        );

        let comment_err = fake
            .comment_pr(&ForgeRepo::new("MoiricDev", "HexCore"), 42, "LGTM?")
            .expect_err("kmosoti must be rejected for comment_pr");
        assert_eq!(
            comment_err,
            GitHubForgeError::PersonaViolation {
                expected: String::from(MAKER_PERSONA),
                actual: String::from("kmosoti"),
            }
        );
    }

    #[test]
    fn protected_head_branches_are_rejected() {
        let mut fake = FakeGitHubForgeAdapter::new_maker();
        for branch in ["main", "develop", "release/v1"] {
            let err = fake
                .create_pr(&valid_pr_request(branch))
                .expect_err("protected head branch must be rejected");
            assert_eq!(
                err,
                GitHubForgeError::ProtectedBranchDenied(String::from(branch))
            );
        }
    }

    #[test]
    fn missing_complexity_heading_is_rejected() {
        let mut fake = FakeGitHubForgeAdapter::new_maker();
        let mut req = valid_pr_request("feat/github-forge");
        req.body = String::from("No complexity heading here.");
        let err = fake
            .create_pr(&req)
            .expect_err("missing complexity heading must be rejected");
        assert_eq!(err, GitHubForgeError::MissingComplexitySection);
    }

    #[test]
    fn fake_adapter_happy_paths_work_offline() {
        let repo = ForgeRepo::new("MoiricDev", "HexCore");
        let mut fake = FakeGitHubForgeAdapter::new_maker();
        fake.push_issue(IssueSummary {
            number: 17,
            title: String::from("Add brokered GitHub forge adapter"),
            state: String::from("OPEN"),
            labels: vec![String::from("hx4"), String::from("security")],
            url: String::from("https://github.com/MoiricDev/HexCore/issues/17"),
        });
        fake.set_checks(
            100,
            vec![PrCheckRun {
                name: String::from("cargo-test"),
                status: String::from("COMPLETED"),
                conclusion: String::from("SUCCESS"),
            }],
        );

        assert_eq!(fake.active_actor().unwrap(), MAKER_PERSONA);
        let issues = fake.list_issues(&repo, "open", 10).unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].number, 17);

        let receipt = fake
            .create_pr(&valid_pr_request("feat/github-forge"))
            .unwrap();
        assert_eq!(receipt.number, 100);
        assert_eq!(receipt.actor, MAKER_PERSONA);

        let status = fake.pr_status(&repo, 100).unwrap();
        assert_eq!(status.head_ref, "feat/github-forge");
        assert_eq!(status.base_ref, "develop");

        let checks = fake.pr_checks(&repo, 100).unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].conclusion, "SUCCESS");

        let comment = fake.comment_pr(&repo, 100, "Verified offline.").unwrap();
        assert_eq!(comment.pr_number, 100);
        assert_eq!(comment.actor, MAKER_PERSONA);
        assert_eq!(fake.comments.len(), 1);
    }

    #[test]
    fn token_redaction_and_forbidden_args_guards_hold() {
        let leaked = "err ghp_abc1234567890 and gho_xyz987654321 and github_pat_11AABBCCDD";
        let clean = redact_github_tokens(leaked);
        assert!(!clean.contains("ghp_"));
        assert!(!clean.contains("gho_"));
        assert!(!clean.contains("github_pat_"));
        assert_eq!(clean.matches("[REDACTED_GH_TOKEN]").count(), 3);

        assert_eq!(
            reject_forbidden_args(&["pr", "create", "--force"]),
            Err(GitHubForgeError::ForcePushForbidden)
        );
        assert!(reject_forbidden_args(&["auth", "token"]).is_err());
        assert!(reject_forbidden_args(&["api", "user", "ghp_secret12345"]).is_err());
    }

    #[test]
    fn parsers_handle_gh_cli_json_shapes() {
        let issues = parse_issues_json(
            r#"[{"number":9,"title":"Fix bug","state":"OPEN","labels":[{"name":"bug"}],"url":"https://github.com/MoiricDev/HexCore/issues/9"}]"#,
        )
        .unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].labels, vec!["bug"]);

        let pr = parse_pr_status_json(
            r#"{"number":12,"title":"Add forge","state":"OPEN","headRefName":"feat/forge","baseRefName":"develop","mergeStateStatus":"CLEAN","url":"https://github.com/MoiricDev/HexCore/pull/12"}"#,
        )
        .unwrap();
        assert_eq!(pr.number, 12);
        assert_eq!(pr.merge_state, "CLEAN");

        let checks = parse_pr_checks_json(
            r#"{"statusCheckRollup":[{"name":"xtask-arch","status":"COMPLETED","conclusion":"SUCCESS"}]}"#,
        )
        .unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].name, "xtask-arch");
    }

    #[cfg(unix)]
    #[test]
    fn gh_cli_adapter_enforces_maker_persona_forbidden_args_and_parsing() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("hexcore-gh-mock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        // 1. Mock returning `kmosoti` must fail closed on mutating calls.
        let bad_actor_bin = dir.join("gh-kmosoti");
        fs::write(
            &bad_actor_bin,
            "#!/bin/sh\nif [ \"$1\" = \"api\" ]; then echo kmosoti; exit 0; fi\nexit 1\n",
        )
        .expect("write bad actor mock");
        fs::set_permissions(&bad_actor_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let mut bad_adapter = GhCliForgeAdapter::with_binary(&bad_actor_bin);
        assert_eq!(bad_adapter.active_actor().expect("actor"), "kmosoti");
        let err = bad_adapter
            .create_pr(&valid_pr_request("feat/redteam"))
            .expect_err("kmosoti must be denied by real GhCliForgeAdapter");
        assert_eq!(
            err,
            GitHubForgeError::PersonaViolation {
                expected: String::from(MAKER_PERSONA),
                actual: String::from("kmosoti"),
            }
        );

        // 2. Forbidden args gate blocks `--force`, `-f`, and `auth token`.
        assert_eq!(
            reject_forbidden_args(&["pr", "create", "--force"]),
            Err(GitHubForgeError::ForcePushForbidden)
        );
        assert!(matches!(
            reject_forbidden_args(&["auth", "token"]),
            Err(GitHubForgeError::CommandFailed(_))
        ));

        // 3. Mock returning `kennmosoti-maker` exercises full live read + create + comment + error paths.
        let ok_bin = dir.join("gh-maker");
        fs::write(
            &ok_bin,
            concat!(
                "#!/bin/sh\n",
                "if [ \"$1\" = \"api\" ]; then echo kennmosoti-maker; exit 0; fi\n",
                "if [ \"$1\" = \"issue\" ]; then echo '[{\"number\":7,\"title\":\"Bug\",\"state\":\"OPEN\",\"labels\":[{\"name\":\"sec\"}],\"url\":\"https://github.com/MoiricDev/HexCore/issues/7\"}]'; exit 0; fi\n",
                "if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"view\" ]; then echo '{\"statusCheckRollup\":[{\"name\":\"verus\",\"status\":\"COMPLETED\",\"conclusion\":\"SUCCESS\"}]}'; exit 0; fi\n",
                "if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"create\" ]; then echo 'https://github.com/MoiricDev/HexCore/pull/105'; exit 0; fi\n",
                "if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"comment\" ]; then echo 'https://github.com/MoiricDev/HexCore/pull/105#issuecomment-1'; exit 0; fi\n",
                "echo 'unexpected ghp_1234567890abcdef123456' >&2; exit 2\n",
            ),
        )
        .expect("write ok actor mock");
        fs::set_permissions(&ok_bin, fs::Permissions::from_mode(0o755)).expect("chmod");
        let mut ok_adapter = GhCliForgeAdapter::with_binary(&ok_bin);
        let repo = ForgeRepo::new("MoiricDev", "HexCore");

        let issues = ok_adapter.list_issues(&repo, "open", 10).expect("issues");
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].number, 7);

        let checks = ok_adapter.pr_checks(&repo, 105).expect("checks");
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].name, "verus");

        let created = ok_adapter
            .create_pr(&valid_pr_request("feat/blue-team"))
            .expect("create_pr");
        assert_eq!(created.number, 105);
        assert_eq!(created.actor, MAKER_PERSONA);
        assert_eq!(created.url, "https://github.com/MoiricDev/HexCore/pull/105");

        let commented = ok_adapter
            .comment_pr(&repo, 105, "Verified.")
            .expect("comment_pr");
        assert_eq!(commented.pr_number, 105);
        assert!(commented.url.contains("#issuecomment-1"));

        // Non-zero exit path redacts tokens from stderr.
        let fail_err = ok_adapter
            .run_gh(&["unknown-subcmd"])
            .expect_err("non-zero exit must fail");
        let msg = format!("{fail_err}");
        assert!(msg.contains("[REDACTED_GH_TOKEN]") && !msg.contains("ghp_1234567890"));

        // Short non-token prefix must NOT be redacted (kills >= -> < mutant).
        assert_eq!(redact_github_tokens("ghp_abc"), "ghp_abc");

        let _ = fs::remove_dir_all(&dir);
    }
}
