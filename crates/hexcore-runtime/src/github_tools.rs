#![forbid(unsafe_code)]

//! Host-side brokered GitHub Forge runtime tools (`gh_issue_list`, `gh_pr_status`,
//! `gh_pr_checks`, `gh_pr_create`, `gh_pr_comment`).
//!
//! Read-only tools inspect issues, PR metadata, and CI check status.
//! Mutating tools (`gh_pr_create`, `gh_pr_comment`) MUST pass Tier 0 [`PolicyGate`]
//! evaluation (denied in `EditPosture::ReadOnly`; confirmation-gated in `AskEdits`),
//! and are further guarded by [`hexcore_vcs_github::GhCliForgeAdapter`]'s hard-pinned
//! `kennmosoti-maker` persona check, protected-branch denial, and complexity-heading gate.
//!
//! Time complexity: `O(B)` over `B` JSON input/output bytes.
//! Space complexity: `O(B)` for bounded JSON response serialization.

use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_ports::containment::{GateDecision, PolicyGate, ResolvedArgs};
use hexcore_ports::github_forge::{CreatePrRequest, ForgeRepo, GitHubForgePort};
use hexcore_ports::model::ToolSpec;
use hexcore_vcs_github::GhCliForgeAdapter;

use crate::workspace_tools::json_error;

/// Returns the 5 bounded GitHub Forge [`ToolSpec`] declarations (`O(1)`).
///
/// Read-only: `gh_issue_list`, `gh_pr_status`, `gh_pr_checks`.
/// Mutating (`PolicyGate`-guarded): `gh_pr_create`, `gh_pr_comment`.
#[must_use]
pub fn github_tool_specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec {
            name: String::from("gh_issue_list"),
            description: String::from(
                "Lists GitHub issues for an `owner/name` repository via the host-side `gh` broker (read-only).",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"state\":{\"type\":\"string\",\"enum\":[\"open\",\"closed\",\"all\"]},\"limit\":{\"type\":\"integer\"}},\"required\":[\"repo\"]}",
            ),
        },
        ToolSpec {
            name: String::from("gh_pr_status"),
            description: String::from(
                "Inspects GitHub pull-request metadata and mergeability state for `owner/name` (read-only).",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"pr_number\":{\"type\":\"integer\"}},\"required\":[\"repo\",\"pr_number\"]}",
            ),
        },
        ToolSpec {
            name: String::from("gh_pr_checks"),
            description: String::from(
                "Inspects CI check-run statuses for a GitHub pull request (read-only).",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"pr_number\":{\"type\":\"integer\"}},\"required\":[\"repo\",\"pr_number\"]}",
            ),
        },
        ToolSpec {
            name: String::from("gh_pr_create"),
            description: String::from(
                "Creates a GitHub pull request as `kennmosoti-maker` after PolicyGate approval, protected-branch check, and `## Time and Space Complexity` verification.",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"base_branch\":{\"type\":\"string\"},\"head_branch\":{\"type\":\"string\"},\"title\":{\"type\":\"string\"},\"body\":{\"type\":\"string\"}},\"required\":[\"repo\",\"base_branch\",\"head_branch\",\"title\",\"body\"]}",
            ),
        },
        ToolSpec {
            name: String::from("gh_pr_comment"),
            description: String::from(
                "Posts a comment on a GitHub pull request as `kennmosoti-maker` after PolicyGate approval.",
            ),
            parameters_json: String::from(
                "{\"type\":\"object\",\"properties\":{\"repo\":{\"type\":\"string\"},\"pr_number\":{\"type\":\"integer\"},\"body\":{\"type\":\"string\"}},\"required\":[\"repo\",\"pr_number\",\"body\"]}",
            ),
        },
    ]
}

/// Dispatches a `gh_*` tool against the live host-side [`GhCliForgeAdapter`].
pub(crate) fn exec_github_tool(name: &str, args_json: &str) -> Option<(String, bool, bool)> {
    if !matches!(
        name,
        "gh_issue_list" | "gh_pr_status" | "gh_pr_checks" | "gh_pr_create" | "gh_pr_comment"
    ) {
        return None;
    }
    let mut adapter = GhCliForgeAdapter::new();
    exec_github_tool_with_port(name, args_json, &mut adapter)
}

/// Evaluates `gate` for `name` + `args_json` and dispatches to `port` only when
/// [`PolicyGate::evaluate`] yields [`GateDecision::Cleared`] (`O(B)`).
pub fn exec_github_tool_gated(
    name: &str,
    args_json: &str,
    gate: &mut PolicyGate,
    port: &mut dyn GitHubForgePort,
) -> Result<(String, bool, bool), GateDecision> {
    let resolved = ResolvedArgs {
        tool_name: String::from(name),
        call_id: String::from("gh-broker"),
        canonical_json: String::from(args_json),
    };
    match gate.evaluate(resolved) {
        GateDecision::Cleared { args, proof: _ } => {
            Ok(
                exec_github_tool_with_port(&args.tool_name, &args.canonical_json, port)
                    .unwrap_or_else(|| (json_error("unknown github tool"), false, true)),
            )
        }
        other => Err(other),
    }
}

/// Dispatches a `gh_*` tool against any [`GitHubForgePort`] implementation (including
/// [`hexcore_vcs_github::FakeGitHubForgeAdapter`] for `$0` offline verification) (`O(B)`).
pub fn exec_github_tool_with_port(
    name: &str,
    args_json: &str,
    port: &mut dyn GitHubForgePort,
) -> Option<(String, bool, bool)> {
    match name {
        "gh_issue_list" => Some(exec_gh_issue_list(args_json, port)),
        "gh_pr_status" => Some(exec_gh_pr_status(args_json, port)),
        "gh_pr_checks" => Some(exec_gh_pr_checks(args_json, port)),
        "gh_pr_create" => Some(exec_gh_pr_create(args_json, port)),
        "gh_pr_comment" => Some(exec_gh_pr_comment(args_json, port)),
        _ => None,
    }
}

fn parse_repo_arg(parsed: &Json) -> Result<ForgeRepo, (String, bool, bool)> {
    let Some(raw) = parsed.field("repo").and_then(Json::as_str) else {
        return Err((
            json_error("missing required `repo` (`owner/name`)"),
            false,
            true,
        ));
    };
    ForgeRepo::parse_slug(raw).map_err(|e| (json_error(&e.to_string()), false, true))
}

fn exec_gh_issue_list(args_json: &str, port: &mut dyn GitHubForgePort) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let repo = match parse_repo_arg(&parsed) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let state = parsed
        .field("state")
        .and_then(Json::as_str)
        .unwrap_or("open");
    let limit = parsed
        .field("limit")
        .and_then(Json::as_u64_lenient)
        .unwrap_or(20)
        .clamp(1, 50) as u32;
    match port.list_issues(&repo, state, limit) {
        Ok(issues) => {
            let mut out = String::from("{\"ok\":true,\"repo\":");
            push_json_escaped(&mut out, &repo.slug());
            out.push_str(",\"issues\":[");
            for (idx, issue) in issues.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&format!("{{\"number\":{},\"title\":", issue.number));
                push_json_escaped(&mut out, &issue.title);
                out.push_str(",\"state\":");
                push_json_escaped(&mut out, &issue.state);
                out.push_str(",\"labels\":[");
                for (lidx, lbl) in issue.labels.iter().enumerate() {
                    if lidx > 0 {
                        out.push(',');
                    }
                    push_json_escaped(&mut out, lbl);
                }
                out.push_str("],\"url\":");
                push_json_escaped(&mut out, &issue.url);
                out.push('}');
            }
            out.push_str("]}");
            (out, true, false)
        }
        Err(err) => (json_error(&err.to_string()), false, false),
    }
}

fn exec_gh_pr_status(args_json: &str, port: &mut dyn GitHubForgePort) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let repo = match parse_repo_arg(&parsed) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let Some(pr_number) = parsed.field("pr_number").and_then(Json::as_u64_lenient) else {
        return (
            json_error("missing required integer `pr_number`"),
            false,
            true,
        );
    };
    match port.pr_status(&repo, pr_number) {
        Ok(pr) => {
            let mut out = format!("{{\"ok\":true,\"number\":{},\"title\":", pr.number);
            push_json_escaped(&mut out, &pr.title);
            out.push_str(",\"state\":");
            push_json_escaped(&mut out, &pr.state);
            out.push_str(",\"head_ref\":");
            push_json_escaped(&mut out, &pr.head_ref);
            out.push_str(",\"base_ref\":");
            push_json_escaped(&mut out, &pr.base_ref);
            out.push_str(",\"merge_state\":");
            push_json_escaped(&mut out, &pr.merge_state);
            out.push_str(",\"url\":");
            push_json_escaped(&mut out, &pr.url);
            out.push('}');
            (out, true, false)
        }
        Err(err) => (json_error(&err.to_string()), false, false),
    }
}

fn exec_gh_pr_checks(args_json: &str, port: &mut dyn GitHubForgePort) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let repo = match parse_repo_arg(&parsed) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let Some(pr_number) = parsed.field("pr_number").and_then(Json::as_u64_lenient) else {
        return (
            json_error("missing required integer `pr_number`"),
            false,
            true,
        );
    };
    match port.pr_checks(&repo, pr_number) {
        Ok(checks) => {
            let mut out = format!("{{\"ok\":true,\"pr_number\":{pr_number},\"checks\":[");
            for (idx, run) in checks.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str("{\"name\":");
                push_json_escaped(&mut out, &run.name);
                out.push_str(",\"status\":");
                push_json_escaped(&mut out, &run.status);
                out.push_str(",\"conclusion\":");
                push_json_escaped(&mut out, &run.conclusion);
                out.push('}');
            }
            out.push_str("]}");
            (out, true, false)
        }
        Err(err) => (json_error(&err.to_string()), false, false),
    }
}

fn exec_gh_pr_create(args_json: &str, port: &mut dyn GitHubForgePort) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let repo = match parse_repo_arg(&parsed) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let Some(base_branch) = parsed.field("base_branch").and_then(Json::as_str) else {
        return (json_error("missing required `base_branch`"), false, true);
    };
    let Some(head_branch) = parsed.field("head_branch").and_then(Json::as_str) else {
        return (json_error("missing required `head_branch`"), false, true);
    };
    let Some(title) = parsed.field("title").and_then(Json::as_str) else {
        return (json_error("missing required `title`"), false, true);
    };
    let Some(body) = parsed.field("body").and_then(Json::as_str) else {
        return (json_error("missing required `body`"), false, true);
    };
    let req = CreatePrRequest {
        repo,
        base_branch: String::from(base_branch),
        head_branch: String::from(head_branch),
        title: String::from(title),
        body: String::from(body),
    };
    match port.create_pr(&req) {
        Ok(receipt) => {
            let mut out = format!("{{\"ok\":true,\"number\":{},\"url\":", receipt.number);
            push_json_escaped(&mut out, &receipt.url);
            out.push_str(",\"actor\":");
            push_json_escaped(&mut out, &receipt.actor);
            out.push_str(",\"head_branch\":");
            push_json_escaped(&mut out, &receipt.head_branch);
            out.push_str(",\"base_branch\":");
            push_json_escaped(&mut out, &receipt.base_branch);
            out.push('}');
            (out, true, false)
        }
        Err(err) => (json_error(&err.to_string()), false, false),
    }
}

fn exec_gh_pr_comment(args_json: &str, port: &mut dyn GitHubForgePort) -> (String, bool, bool) {
    let Ok(parsed) = Json::parse(args_json) else {
        return (json_error("invalid arguments JSON"), false, true);
    };
    let repo = match parse_repo_arg(&parsed) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let Some(pr_number) = parsed.field("pr_number").and_then(Json::as_u64_lenient) else {
        return (
            json_error("missing required integer `pr_number`"),
            false,
            true,
        );
    };
    let Some(body) = parsed.field("body").and_then(Json::as_str) else {
        return (json_error("missing required `body`"), false, true);
    };
    match port.comment_pr(&repo, pr_number, body) {
        Ok(receipt) => {
            let mut out = format!(
                "{{\"ok\":true,\"pr_number\":{},\"actor\":",
                receipt.pr_number
            );
            push_json_escaped(&mut out, &receipt.actor);
            out.push_str(",\"url\":");
            push_json_escaped(&mut out, &receipt.url);
            out.push('}');
            (out, true, false)
        }
        Err(err) => (json_error(&err.to_string()), false, false),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use hexcore_ports::containment::{EditPosture, GateDecision};
    use hexcore_ports::github_forge::{IssueSummary, MAKER_PERSONA, PrCheckRun};
    use hexcore_vcs_github::FakeGitHubForgeAdapter;

    use super::*;
    use crate::workspace_tools::build_workspace_policy_gate_session;

    fn gate_with_posture(
        posture: EditPosture,
        allow_forge_write: bool,
        interactive_confirm: bool,
    ) -> PolicyGate {
        let repos = BTreeMap::from([(String::from("hexcore"), PathBuf::from("."))]);
        build_workspace_policy_gate_session(
            &repos,
            false,
            interactive_confirm,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(allow_forge_write)),
            Arc::new(AtomicBool::new(false)),
            None,
            None,
            None,
            Some(posture),
            None,
        )
    }

    #[test]
    fn readonly_posture_denies_mutating_gh_tools_but_allows_reads() {
        let mut gate = gate_with_posture(EditPosture::ReadOnly, false, false);
        let mut fake = FakeGitHubForgeAdapter::new_maker();
        fake.push_issue(IssueSummary {
            number: 5,
            title: String::from("Read-only issue check"),
            state: String::from("OPEN"),
            labels: vec![String::from("hx4")],
            url: String::from("https://github.com/MoiricDev/HexCore/issues/5"),
        });

        let (read_json, read_ok, _) = exec_github_tool_gated(
            "gh_issue_list",
            r#"{"repo":"MoiricDev/HexCore","state":"open","limit":5}"#,
            &mut gate,
            &mut fake,
        )
        .expect("gh_issue_list must proceed in ReadOnly posture");
        assert!(read_ok);
        assert!(read_json.contains("Read-only issue check"));

        let create_verdict = exec_github_tool_gated(
            "gh_pr_create",
            r###"{"repo":"MoiricDev/HexCore","base_branch":"develop","head_branch":"feat/x","title":"feat: x","body":"## Time and Space Complexity\nO(1)"}"###,
            &mut gate,
            &mut fake,
        )
        .expect_err("gh_pr_create must be denied in ReadOnly posture");
        assert!(matches!(create_verdict, GateDecision::Denied { .. }));

        let comment_verdict = exec_github_tool_gated(
            "gh_pr_comment",
            r#"{"repo":"MoiricDev/HexCore","pr_number":5,"body":"comment"}"#,
            &mut gate,
            &mut fake,
        )
        .expect_err("gh_pr_comment must be denied in ReadOnly posture");
        assert!(matches!(comment_verdict, GateDecision::Denied { .. }));
    }

    #[test]
    fn interactive_ask_edits_requests_confirmation_for_mutating_gh_tools() {
        let mut gate = gate_with_posture(EditPosture::AskEdits, false, true);
        let mut fake = FakeGitHubForgeAdapter::new_maker();
        let verdict = exec_github_tool_gated(
            "gh_pr_create",
            r###"{"repo":"MoiricDev/HexCore","base_branch":"develop","head_branch":"feat/x","title":"feat: x","body":"## Time and Space Complexity\nO(1)"}"###,
            &mut gate,
            &mut fake,
        )
        .expect_err("AskEdits without approval must request Confirm");
        assert!(matches!(verdict, GateDecision::ConfirmPending { .. }));
    }

    #[test]
    fn kmosoti_actor_and_protected_branch_and_missing_complexity_are_rejected_through_tools() {
        let mut gate = gate_with_posture(EditPosture::AskEdits, true, false);

        // 1. kmosoti actor rejected
        let mut kmosoti_fake = FakeGitHubForgeAdapter::with_actor("kmosoti");
        let (out, ok, _) = exec_github_tool_gated(
            "gh_pr_create",
            r###"{"repo":"MoiricDev/HexCore","base_branch":"develop","head_branch":"feat/x","title":"feat: x","body":"## Time and Space Complexity\nO(1)"}"###,
            &mut gate,
            &mut kmosoti_fake,
        )
        .expect("PolicyGate proceeds when write approved");
        assert!(!ok);
        assert!(out.contains("persona violation"));

        // 2. Protected branches denied at PolicyGate Tier 0
        let mut maker_fake = FakeGitHubForgeAdapter::new_maker();
        for branch in ["main", "develop", "release/v1.0"] {
            let args = format!(
                r###"{{"repo":"MoiricDev/HexCore","base_branch":"develop","head_branch":"{branch}","title":"bad","body":"## Time and Space Complexity\nO(1)"}}"###
            );
            let verdict = exec_github_tool_gated("gh_pr_create", &args, &mut gate, &mut maker_fake)
                .expect_err("protected branch must be denied");
            assert!(matches!(verdict, GateDecision::Denied { .. }));
        }

        // 3. Missing ## Time and Space Complexity rejected
        let (out, ok, _) = exec_github_tool_gated(
            "gh_pr_create",
            r#"{"repo":"MoiricDev/HexCore","base_branch":"develop","head_branch":"feat/ok","title":"feat: ok","body":"Missing heading"}"#,
            &mut gate,
            &mut maker_fake,
        )
        .expect("PolicyGate proceeds");
        assert!(!ok);
        assert!(out.contains("## Time and Space Complexity"));
    }

    #[test]
    fn maker_happy_path_create_status_checks_and_comment() {
        let mut gate = gate_with_posture(EditPosture::AskEdits, true, false);
        let mut fake = FakeGitHubForgeAdapter::new_maker();
        fake.set_checks(
            100,
            vec![PrCheckRun {
                name: String::from("clippy"),
                status: String::from("COMPLETED"),
                conclusion: String::from("SUCCESS"),
            }],
        );

        let (create_out, create_ok, _) = exec_github_tool_gated(
            "gh_pr_create",
            r#"{"repo":"MoiricDev/HexCore","base_branch":"develop","head_branch":"feat/forge","title":"feat(vcs-github): broker","body":"Summary\n\n## Time and Space Complexity\nO(B)"}"#,
            &mut gate,
            &mut fake,
        )
        .expect("create_pr proceeds");
        assert!(create_ok);
        assert!(create_out.contains(MAKER_PERSONA));
        assert!(create_out.contains("\"number\":100"));

        let (status_out, status_ok, _) = exec_github_tool_gated(
            "gh_pr_status",
            r#"{"repo":"MoiricDev/HexCore","pr_number":100}"#,
            &mut gate,
            &mut fake,
        )
        .expect("pr_status proceeds");
        assert!(status_ok);
        assert!(status_out.contains("\"head_ref\":\"feat/forge\""));

        let (checks_out, checks_ok, _) = exec_github_tool_gated(
            "gh_pr_checks",
            r#"{"repo":"MoiricDev/HexCore","pr_number":100}"#,
            &mut gate,
            &mut fake,
        )
        .expect("pr_checks proceeds");
        assert!(checks_ok);
        assert!(checks_out.contains("\"conclusion\":\"SUCCESS\""));

        let (comment_out, comment_ok, _) = exec_github_tool_gated(
            "gh_pr_comment",
            r#"{"repo":"MoiricDev/HexCore","pr_number":100,"body":"All offline checks passed."}"#,
            &mut gate,
            &mut fake,
        )
        .expect("comment_pr proceeds");
        assert!(comment_ok);
        assert!(comment_out.contains(MAKER_PERSONA));
    }
}
