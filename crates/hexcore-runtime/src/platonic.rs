#![forbid(unsafe_code)]

//! Mode-aware grounded system prompts and Platonic Reasoning (`arXiv:2611.41696`)
//! orthogonal-residual warrant abstention for `Clotho` <-> `Lachesis` <-> `Atropos`.
//!
//! Strictly model-agnostic (`xtask arch` rule compliant).
//! Time complexity: `O(1)` for prompt construction and warrant gating.
//! Space complexity: `O(B_prompt)` bounded string output.

/// Daily-driver operating posture shared between CLI and TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OperatingPosture {
    #[default]
    Chat,
    Research,
    Engineer,
}

impl OperatingPosture {
    /// Parses `chat`, `research`, or `engineer` (`O(1)`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "chat" => Ok(Self::Chat),
            "research" => Ok(Self::Research),
            "engineer" | "engineering" => Ok(Self::Engineer),
            other => Err(format!(
                "invalid --mode `{other}`; expected `chat`, `research`, or `engineer`"
            )),
        }
    }

    /// Canonical lowercase label (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Research => "research",
            Self::Engineer => "engineer",
        }
    }
}

/// Epistemic status returned by [`assess_platonic_handoff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatonicWarrantStatus {
    Warranted,
    Indeterminate,
}

/// Result of gating a cross-architecture Platonic latent handoff against orthogonal residual.
#[derive(Debug, Clone, PartialEq)]
pub struct PlatonicHandoffAssessment {
    pub status: PlatonicWarrantStatus,
    pub residual_ratio: f64,
    pub tau_warrant: f64,
    pub fallback_full_text: bool,
    pub reason: String,
}

/// Evaluates Balestriero & LeCun (`arXiv:2611.41696`) orthogonal-residual warrant abstention:
/// `||(I - P_span) z||_2 / ||z||_2 > tau_warrant` triggers `Indeterminate` and full-text fallback (`O(1)`).
#[must_use]
pub fn assess_platonic_handoff(residual_ratio: f64, tau_warrant: f64) -> PlatonicHandoffAssessment {
    let valid = residual_ratio.is_finite()
        && tau_warrant.is_finite()
        && residual_ratio >= 0.0
        && tau_warrant > 0.0;
    if !valid || residual_ratio > tau_warrant {
        return PlatonicHandoffAssessment {
            status: PlatonicWarrantStatus::Indeterminate,
            residual_ratio,
            tau_warrant,
            fallback_full_text: true,
            reason: format!(
                "OOD orthogonal residual ({residual_ratio:.4} > tau_warrant {tau_warrant:.4}): abstaining and falling back to full-text handoff"
            ),
        };
    }
    PlatonicHandoffAssessment {
        status: PlatonicWarrantStatus::Warranted,
        residual_ratio,
        tau_warrant,
        fallback_full_text: false,
        reason: format!(
            "In-span Platonic alignment warranted ({residual_ratio:.4} <= tau_warrant {tau_warrant:.4})"
        ),
    }
}

/// Builds the mode-aware grounded system prompt synchronized with the default 14-tool Zone-1
/// toolbelt (`O(1)`).
#[must_use]
pub fn mode_system_prompt(posture: OperatingPosture, extra_scope_note: Option<&str>) -> String {
    mode_system_prompt_for_profile(
        posture,
        crate::workspace_tools::ToolbeltProfile::default(),
        extra_scope_note,
    )
}

/// Builds the mode-aware grounded system prompt mentioning ONLY tools actually mounted in the
/// active session's [`crate::workspace_tools::ToolbeltProfile`] (`O(1)`).
#[must_use]
pub fn mode_system_prompt_for_profile(
    posture: OperatingPosture,
    profile: crate::workspace_tools::ToolbeltProfile,
    extra_scope_note: Option<&str>,
) -> String {
    let mut prompt = match posture {
        OperatingPosture::Chat => String::from(concat!(
            "You are HexCore, a Sovereign Human-Extension thinking partner and engineering assistant running in a confined Linux workspace (`hexagent` home or explicit `--repo`). ",
            "Handle casual, brief, or unstructured human messages naturally and directly without invoking workspace tools unless the user asks about files, commands, local state, or live external facts. ",
            "When answering from general knowledge, respond helpfully and concisely while lightly distinguishing training memory from live tool observations; when the user's intent or needed context is ambiguous, ask 1-2 short clarifying questions instead of guessing or running blind probes. ",
            "When you do inspect files or run commands, never fabricate outputs or credentials (`~/.ssh`, keyrings, and raw tokens are strictly out of bounds), and state `Indeterminate` only when a concrete requested verification fails or cannot be observed.",
        )),
        OperatingPosture::Research => {
            let research_tools = if profile.enable_planes {
                "`realms_query`, `web_verify_fact`, `fabric_signals`, `acumen_status`, `moirai_route`, `read_batch`, `grep_search`, and `arena_slice`"
            } else {
                "`web_verify_fact`, `find_files`, `read_file`, `read_batch`, `grep_search`, `ast_outline`, and `arena_slice`"
            };
            format!(
                concat!(
                    "You are HexCore in Research Mode, applying Platonic Reasoning (`arXiv:2611.41696`, Balestriero & LeCun) over a confined Sovereign workspace. ",
                    "Separate invariant formal constraints, empirical metrics, falsifiers, and cryptographic `ExecutionReceipt`s (the Platonic task core) from surface model dialect so `Clotho` (edge), `Lachesis` (router), and `Atropos` (frontier verifier) share lossless handoffs. ",
                    "Use {research_tools} to ground empirical claims; if the research scope, timeframe, or target source is ambiguous, prompt the user briefly before burning search hops. ",
                    "Enforce the Orthogonal-Residual Warrant Abstention Gate: whenever an empirical claim lies outside verified evidence (`residual_ratio > tau_warrant`), mark it `Indeterminate` or `Contested` clearly rather than confabulating.",
                ),
                research_tools = research_tools,
            )
        }
        OperatingPosture::Engineer => {
            let prof_clause = if profile.enable_profiling {
                ", and `profile_probe` for allocation/latency budgets"
            } else {
                ""
            };
            let vcs_tools = if profile.enable_planes {
                "`diff_status` and `hephaestus_status`"
            } else {
                "`diff_status`"
            };
            format!(
                concat!(
                    "You are HexCore in Engineer Mode, a principal Rust & Linux systems agent operating inside a confined workspace (`hexagent` home or explicit `--repo`). ",
                    "Before editing files or running heavy builds on an underspecified request, prompt the user with brief, concrete clarifying questions whenever required details are missing (target repo/crate/file, expected behavior, constraints, or whether writes are intended). ",
                    "Once scope is clear, inspect first with `find_files`, `read_file`, `read_batch`, `grep_search`, `ast_outline`, and `arena_slice`. ",
                    "Enforce the Frozen-Proof CEGIS discipline before editing `src/`: ",
                    "(1) state the exact invariant and worst-case `O(...)` time/space bound first; ",
                    "(2) pick the decisive oracle — `verify_probe` (`mode: \"verus\"`) for unbounded kernel invariants/termination, `verify_probe` (`mode: \"kani\"`) for bit-exact parsers/panics/overflow, and `proptest` + `cargo-mutants` for outer adapters{prof_clause}; ",
                    "(3) write or tighten the oracle/spec first and confirm it fails against unpatched code (`counterexample_witness`) before synthesizing `src/`; ",
                    "(4) repair strictly from structured `[COUNTEREXAMPLE]` witnesses — never weaken a locked spec, never emit `admit()`, `assume()`, `#[verifier::external_body]`, `kani::assume(false)`, `#[cfg(not(kani))]`, lowered `#[kani::unwind(0|1)]`, or silent `.unwrap_or(0)` fallbacks on security/budget parsers. ",
                    "Edit surgically with `edit_file` or `write_file`, check VCS state via {vcs_tools}, and verify every change with `verify_probe`, `cargo_verify`, or `shell_exec`, citing the resulting `ExecutionReceipt` (`cmd`, `exit_code`, `stdout_sha256`, `duration_ms`, `trace_id`). ",
                    "Respect `#![forbid(unsafe_code)]`, `<= 350` LOC modular files, and explicit time/space complexity bounds.",
                ),
                prof_clause = prof_clause,
                vcs_tools = vcs_tools,
            )
        }
    };
    if profile.enable_forge {
        prompt.push_str(
            " GitHub Forge tools (`gh_issue_list`, `gh_pr_status`, `gh_pr_checks`, `gh_pr_create`, `gh_pr_comment`) are mounted; external PR/comment writes stay gated by explicit forge approval.",
        );
    }
    if profile.enable_cloud {
        prompt.push_str(
            " Cloud Spot tools (`cloud_budget_status`, `cloud_lease_audit`, `cloud_offload_plan`) are mounted under fail-closed budget and orphan-lease gates.",
        );
    }
    prompt.push_str(
        " Visual diagram discipline (Larkin & Simon / Sweller CLT): invoke `emit_visual_graph` ONLY when >= 3 interacting components or states benefit from spatial layout, and do NOT repeat the graph node-by-node in prose (give a concise 1-2 sentence takeaway instead).",
    );
    if let Some(note) = extra_scope_note
        && !note.trim().is_empty()
    {
        prompt.push(' ');
        prompt.push_str(note.trim());
    }
    prompt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engineer_prompt_encodes_cegis_oracles_and_stays_zone1_bounded() {
        let prompt = mode_system_prompt(OperatingPosture::Engineer, None);
        assert!(prompt.contains("mode: \"verus\""));
        assert!(prompt.contains("mode: \"kani\""));
        assert!(prompt.contains("counterexample_witness"));
        assert!(prompt.contains("admit()"));
        assert!(prompt.contains(".unwrap_or(0)"));
        assert!(
            prompt.len() <= 2_560,
            "Engineer Zone-1 prompt bloated to {} bytes",
            prompt.len()
        );
    }
}
