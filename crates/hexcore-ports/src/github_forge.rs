#![forbid(unsafe_code)]

//! Host-side brokered GitHub Forge port and pure `#![no_std]` guardrails.
//!
//! Enforces HexCore's dual-account owner/maker invariant: every mutating forge
//! operation (`create_pr`, `comment_pr`) must execute as [`MAKER_PERSONA`]
//! (`kennmosoti-maker`), never target [`PROTECTED_BRANCHES`] (`main`, `develop`,
//! or `release/*`) as a PR head branch, never use force push, and include the
//! required `## Time and Space Complexity` section in PR bodies.
//!
//! Time complexity: `O(|body| + |branch|)` for [`validate_pr_request`] and
//! [`ForgeRepo::parse_slug`]; `O(1)` for [`is_protected_branch`].
//! Space complexity: `O(1)` auxiliary space beyond owned request/response fields.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Hard-pinned GitHub actor login required for all mutating forge operations.
pub const MAKER_PERSONA: &str = "kennmosoti-maker";

/// Exact branch names forbidden as pull-request head branches or direct pushes.
pub const PROTECTED_BRANCHES: &[&str] = &["main", "develop"];

/// Branch prefix forbidden as a pull-request head branch.
pub const RELEASE_BRANCH_PREFIX: &str = "release/";

/// Mandatory Markdown heading enforced in HexCore PR descriptions.
pub const COMPLEXITY_SECTION_HEADING: &str = "## Time and Space Complexity";

/// Repository identifier (`owner/name`) on GitHub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForgeRepo {
    pub owner: String,
    pub name: String,
}

impl ForgeRepo {
    /// Constructs a [`ForgeRepo`] from `owner` and `name` (`O(1)`).
    #[must_use]
    pub fn new(owner: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            owner: owner.into(),
            name: name.into(),
        }
    }

    /// Formats this repository as `owner/name` (`O(|owner| + |name|)`).
    #[must_use]
    pub fn slug(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }

    /// Parses an `owner/name` slug, rejecting empty segments, whitespace, or extra slashes (`O(|raw|)`).
    pub fn parse_slug(raw: &str) -> Result<Self, GitHubForgeError> {
        let trimmed = raw.trim();
        let Some((owner, name)) = trimmed.split_once('/') else {
            return Err(GitHubForgeError::ParseFailed(format!(
                "expected `owner/name` repository slug, got `{trimmed}`"
            )));
        };
        if owner.is_empty()
            || name.is_empty()
            || name.contains('/')
            || !is_valid_repo_segment(owner)
            || !is_valid_repo_segment(name)
        {
            return Err(GitHubForgeError::ParseFailed(format!(
                "invalid GitHub repository slug `{trimmed}`"
            )));
        }
        Ok(Self {
            owner: String::from(owner),
            name: String::from(name),
        })
    }
}

fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Summary of a GitHub issue returned by [`GitHubForgePort::list_issues`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueSummary {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub labels: Vec<String>,
    pub url: String,
}

/// Pull-request status metadata returned by [`GitHubForgePort::pr_status`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrStatus {
    pub number: u64,
    pub title: String,
    pub state: String,
    pub head_ref: String,
    pub base_ref: String,
    pub merge_state: String,
    pub url: String,
}

/// Single CI check-run status returned by [`GitHubForgePort::pr_checks`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrCheckRun {
    pub name: String,
    pub status: String,
    pub conclusion: String,
}

/// Request payload for creating a pull request via [`GitHubForgePort::create_pr`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatePrRequest {
    pub repo: ForgeRepo,
    pub base_branch: String,
    pub head_branch: String,
    pub title: String,
    pub body: String,
}

/// Receipt returned after successfully creating a pull request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatePrReceipt {
    pub number: u64,
    pub url: String,
    pub actor: String,
    pub head_branch: String,
    pub base_branch: String,
}

/// Receipt returned after posting a pull-request comment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommentPrReceipt {
    pub pr_number: u64,
    pub actor: String,
    pub url: String,
}

/// Fail-closed error variants for [`GitHubForgePort`] operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GitHubForgeError {
    /// Active GitHub actor does not match [`MAKER_PERSONA`].
    PersonaViolation { expected: String, actual: String },
    /// Attempted to use a protected branch (`main`, `develop`, `release/*`) as a PR head branch.
    ProtectedBranchDenied(String),
    /// Force-push flag or operation is unconditionally forbidden.
    ForcePushForbidden,
    /// PR body is missing the required `## Time and Space Complexity` section.
    MissingComplexitySection,
    /// Underlying `gh` CLI invocation failed (with any token shapes redacted).
    CommandFailed(String),
    /// Malformed request argument or `gh` CLI output payload.
    ParseFailed(String),
}

impl fmt::Display for GitHubForgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PersonaViolation { expected, actual } => write!(
                f,
                "GitHub persona violation: expected `{expected}`, active actor is `{actual}`"
            ),
            Self::ProtectedBranchDenied(branch) => {
                write!(f, "protected branch `{branch}` is denied for PR head")
            }
            Self::ForcePushForbidden => write!(f, "force push is unconditionally forbidden"),
            Self::MissingComplexitySection => write!(
                f,
                "PR body must include the `{COMPLEXITY_SECTION_HEADING}` section"
            ),
            Self::CommandFailed(msg) => write!(f, "GitHub forge command failed: {msg}"),
            Self::ParseFailed(msg) => write!(f, "GitHub forge parse error: {msg}"),
        }
    }
}

impl core::error::Error for GitHubForgeError {}

/// Returns `true` when `branch` is `main`, `develop`, or matches `release/*` (`O(1)`).
#[must_use]
pub fn is_protected_branch(branch: &str) -> bool {
    let trimmed = branch.trim();
    PROTECTED_BRANCHES.contains(&trimmed) || trimmed.starts_with(RELEASE_BRANCH_PREFIX)
}

/// Validates a [`CreatePrRequest`] against HexCore's branch and complexity invariants
/// (`O(|body| + |branch|)`).
pub fn validate_pr_request(req: &CreatePrRequest) -> Result<(), GitHubForgeError> {
    if !is_valid_repo_segment(req.repo.owner.trim()) || !is_valid_repo_segment(req.repo.name.trim())
    {
        return Err(GitHubForgeError::ParseFailed(String::from(
            "repository owner and name must be non-empty valid identifiers",
        )));
    }
    let title = req.title.trim();
    let head = req.head_branch.trim();
    let base = req.base_branch.trim();
    if title.is_empty() {
        return Err(GitHubForgeError::ParseFailed(String::from(
            "PR title must not be empty",
        )));
    }
    if head.is_empty() {
        return Err(GitHubForgeError::ParseFailed(String::from(
            "PR head_branch must not be empty",
        )));
    }
    if base.is_empty() {
        return Err(GitHubForgeError::ParseFailed(String::from(
            "PR base_branch must not be empty",
        )));
    }
    if is_protected_branch(head) {
        return Err(GitHubForgeError::ProtectedBranchDenied(String::from(head)));
    }
    if head == base {
        return Err(GitHubForgeError::ParseFailed(format!(
            "PR head_branch `{head}` must differ from base_branch `{base}`"
        )));
    }
    if !req.body.contains(COMPLEXITY_SECTION_HEADING) {
        return Err(GitHubForgeError::MissingComplexitySection);
    }
    Ok(())
}

/// Driven port for host-side brokered GitHub Forge operations.
///
/// Implementations must never expose raw credentials to callers or sandboxes
/// and must enforce [`MAKER_PERSONA`] before any mutating operation.
pub trait GitHubForgePort {
    /// Returns the currently authenticated GitHub actor login.
    fn active_actor(&self) -> Result<String, GitHubForgeError>;

    /// Lists issues for `repo` filtered by `state` (`open`, `closed`, `all`) up to `limit`.
    fn list_issues(
        &self,
        repo: &ForgeRepo,
        state: &str,
        limit: u32,
    ) -> Result<Vec<IssueSummary>, GitHubForgeError>;

    /// Returns pull-request metadata and mergeability state for `pr_number`.
    fn pr_status(&self, repo: &ForgeRepo, pr_number: u64) -> Result<PrStatus, GitHubForgeError>;

    /// Returns CI check-run entries for `pr_number`.
    fn pr_checks(
        &self,
        repo: &ForgeRepo,
        pr_number: u64,
    ) -> Result<Vec<PrCheckRun>, GitHubForgeError>;

    /// Creates a pull request after validating [`validate_pr_request`] and [`MAKER_PERSONA`].
    fn create_pr(&mut self, req: &CreatePrRequest) -> Result<CreatePrReceipt, GitHubForgeError>;

    /// Posts a comment on `pr_number` after verifying [`MAKER_PERSONA`].
    fn comment_pr(
        &mut self,
        repo: &ForgeRepo,
        pr_number: u64,
        body: &str,
    ) -> Result<CommentPrReceipt, GitHubForgeError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req(head: &str, body: &str) -> CreatePrRequest {
        CreatePrRequest {
            repo: ForgeRepo::new("MoiricDev", "HexCore"),
            base_branch: String::from("develop"),
            head_branch: String::from(head),
            title: String::from("feat(vcs-github): brokered adapter"),
            body: String::from(body),
        }
    }

    #[test]
    fn validate_pr_request_rejects_protected_head_branches() {
        let valid_body = "Summary\n\n## Time and Space Complexity\n- O(1) time, O(1) space.";
        for branch in ["main", "develop", "release/v0.1-rc.1"] {
            let err = validate_pr_request(&sample_req(branch, valid_body))
                .expect_err("protected head branch must be denied");
            assert_eq!(
                err,
                GitHubForgeError::ProtectedBranchDenied(String::from(branch))
            );
        }
    }

    #[test]
    fn validate_pr_request_rejects_missing_complexity_heading() {
        let err = validate_pr_request(&sample_req("feat/github-forge", "Summary without heading"))
            .expect_err("missing complexity section must fail");
        assert_eq!(err, GitHubForgeError::MissingComplexitySection);
    }

    #[test]
    fn validate_pr_request_accepts_valid_feature_branch_and_heading() {
        let body = "Summary\n\n## Time and Space Complexity\n- Time: O(n), Space: O(n).";
        assert!(validate_pr_request(&sample_req("feat/github-forge", body)).is_ok());
    }

    #[test]
    fn parse_slug_validates_owner_and_name() {
        let repo = ForgeRepo::parse_slug("MoiricDev/HexCore").expect("valid slug");
        assert_eq!(repo.owner, "MoiricDev");
        assert_eq!(repo.name, "HexCore");
        assert_eq!(repo.slug(), "MoiricDev/HexCore");
        assert!(ForgeRepo::parse_slug("invalid").is_err());
        assert!(ForgeRepo::parse_slug("a/b/c").is_err());
        assert!(ForgeRepo::parse_slug("../HexCore").is_err());
    }
}
