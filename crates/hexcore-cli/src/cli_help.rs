//! Help reference text, toolbelt preset types, and shorthand flag/repo helpers for `hexcore` CLI.

use hexcore_ports::provider::ProviderPreset;
use hexcore_runtime::{OperatingPosture, ToolbeltProfile};

/// CLI preset governing Zone-1 toolbelt breadth before per-group `--enable-*` / `--no-*` overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolbeltCliPreset {
    /// Mode- & context-window-aware default: full 27-tool profile in `Engineer`/`Research` on `>= 32,768`-token models;
    /// lean 14-tool `<= 12 KiB` core in `Chat` or on `< 32,768`-token edge models.
    #[default]
    Auto,
    /// Force all 27 tools (`--full-tools`).
    Full,
    /// Force the 14-tool `<= 12 KiB` core (`--minimal-tools`).
    Minimal,
}

/// Explicit CLI toolbelt preset and per-group `--no-*` opt-out flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ToolbeltCliOptions {
    pub preset: ToolbeltCliPreset,
    pub no_forge: bool,
    pub no_cloud: bool,
    pub no_planes: bool,
    pub no_profiling: bool,
}

pub(crate) fn is_shorthand_session_flag(flag: &str) -> bool {
    matches!(
        flag,
        "-i" | "--interactive"
            | "-p"
            | "--profile"
            | "--provider"
            | "-m"
            | "--model"
            | "--base-url"
            | "--llm-fake"
            | "--no-fabric"
            | "--no-hierarchy"
            | "--show-reasoning"
            | "--no-reasoning"
            | "-r"
            | "--reasoning"
            | "--reasoning-effort"
            | "--system"
            | "--max-tokens"
            | "-t"
            | "--tier"
            | "--service-tier"
            | "--spot-fallback"
            | "--max-retries"
            | "-C"
            | "--cd"
            | "--repo"
            | "--confined-home"
            | "--max-turns"
            | "--allow-write"
            | "--allow-net"
            | "--allow-forge-write"
            | "--read-only"
            | "--ask"
            | "--auto"
            | "--edit-mode"
            | "--no-bars"
            | "--phase"
            | "--budget-usd"
            | "--mode"
            | "--improve"
            | "--full-tools"
            | "--minimal-tools"
            | "--no-forge"
            | "--no-cloud"
            | "--no-planes"
            | "--no-profiling"
            | "--enable-forge"
            | "--enable-cloud"
            | "--enable-planes"
            | "--enable-profiling"
    )
}

pub(crate) fn parse_repo_arg(spec: &str) -> Result<(String, String), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(String::from("--repo requires `<dir>` or `<alias>=<dir>`"));
    }
    if let Some((alias, dir)) = trimmed.split_once('=') {
        if alias.trim().is_empty() || dir.trim().is_empty() {
            return Err(format!(
                "invalid --repo `{spec}`; alias and directory must be non-empty"
            ));
        }
        return Ok((alias.trim().to_owned(), dir.trim().to_owned()));
    }
    let path = std::path::Path::new(trimmed);
    let raw_name = if trimmed == "." {
        std::env::current_dir()
            .ok()
            .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
            .unwrap_or_else(|| String::from("workspace"))
    } else {
        path.file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
            .unwrap_or_else(|| String::from("workspace"))
    };
    let clean: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let alias = if clean.trim_matches('_').is_empty() {
        String::from("workspace")
    } else {
        clean
    };
    Ok((alias, trimmed.to_owned()))
}

pub const fn usage_text() -> &'static str {
    concat!(
        "HexCore — Confined single-brain engineering & research runtime\n\n",
        "Quick Start:\n",
        "  hexcore [flags]                       Launch interactive TUI (auto-detects .jj/.git workspace)\n",
        "  hexcore -i [flags] \"<prompt>\"         Launch interactive TUI and start immediately with <prompt>\n",
        "  hexcore [flags] \"<prompt>\"            Run a one-shot prompt using saved profile defaults\n",
        "  hexcore tui [flags] [\"<prompt>\"]      Explicit interactive 3-column TUI\n",
        "  hexcore run [flags] \"<prompt>\"        Explicit non-interactive / CI one-shot run\n\n",
        "Common Flags (mode- & context-aware toolbelt under AskEdits safety gates):\n",
        "  -p, --profile <name>                  Use a saved named profile (`hexcore config profile ...`)\n",
        "  -m, --model <id>                      Override model ID (default Fireworks: deepseek-v4p1-flash-1214)\n",
        "  -t, --tier <tier>                     Service tier: standard | flex | spot | flex-spot | priority | ultrafast\n",
        "  -r, --reasoning <level>               Thinking depth: auto | none | low | medium | high | xhigh | max | 1..100 | >=1024\n",
        "  -C, --cd, --repo <dir | alias=dir>    Bind workspace directory (default: enclosing .jj/.git root or confined home)\n",
        "      --mode <chat|research|engineer>   Operating posture & Platonic/CEGIS prompt discipline\n",
        "      --phase <open|spec-lock|synthesize> Engineer two-phase spec/impl capability lock\n",
        "      --budget-usd <usd>                Per-session spend ceiling (default: 1.00)\n",
        "      --show-reasoning | --no-reasoning Toggle visible thinking traces\n",
        "      --full-tools | --minimal-tools    Force full 27-tool profile or lean 14-tool core (or --no-forge/--no-cloud/...)\n\n",
        "Safety & Approval Defaults (AskEdits active unless overridden):\n",
        "      --ask                             Prompt [y] allow / [a] session / [n] deny on writes, shell & HTTPS (default)\n",
        "      --read-only                       Hard-deny all file mutations, writable shell, Forge writes, and network fetches\n",
        "      --auto, --allow-write             Auto-approve confined workspace edits (Forge PRs & HTTPS stay confirmation-gated)\n",
        "      --allow-forge-write               Pre-approve GitHub PR/comment mutations (@kennmosoti-maker & branch guards stay on)\n",
        "      --allow-net                       Pre-approve quarantined HTTPS fact verification on Realms cache misses\n",
        "      --confined-home                   Ignore enclosing VCS repo and run inside isolated ~/.local/share/hexcore/agent-home\n",
        "      --no-bars                         Unrestricted host filesystem, shell, and network access (prints red warning)\n\n",
        "Setup, Profiles & Resident Surfaces:\n",
        "  hexcore auth <set [fireworks|local|acumen] | status | clear [provider]>\n",
        "  hexcore config <show | set [--provider ...] [--model ...] [--service-tier ...] [--reasoning ...] | clear>\n",
        "  hexcore config profile <list | show [name] | use <name> | set <name> [...] | remove <name>>\n",
        "  hexcore models [--provider fireworks|local|acumen] [--base-url <url>] [--filter <substr>]\n",
        "  hexcore context <init [--dir <path>] [--initiative <slug>] | status [--dir <path>]>\n",
        "  hexcore home <init | status | bootstrap-spec> [--dir <path>]\n",
        "  hexcore daemon [--bind <ip:port>] [--socket <path>] [session flags]\n",
        "  hexcore attach [--socket <path>] [--profile <name>] | hexcore pair | hexcore desktop [--install]\n",
        "  hexcore capabilities [--format json|ndjson|text] [--output <path|->] | hexcore <ci | mcp | rpc>"
    )
}

const FULL_TOOLBELT_MIN_USABLE_INPUT_TOKENS: u64 = 32_768;

pub(crate) fn resolve_budget_model_id(
    llm_fake: bool,
    has_acumen_socket: bool,
    provider: Option<ProviderPreset>,
    explicit_model: Option<&str>,
) -> String {
    if llm_fake {
        String::from("llm-fake")
    } else if let Some(m) = explicit_model {
        m.to_owned()
    } else if has_acumen_socket {
        String::from("acumen-local")
    } else {
        provider
            .unwrap_or(ProviderPreset::Fireworks)
            .default_model()
            .to_owned()
    }
}

pub(crate) fn resolve_effective_toolbelt_profile(
    mode: Option<OperatingPosture>,
    repos_present: bool,
    usable_input_tokens: u64,
    toolbelt: ToolbeltCliOptions,
    explicit_enables: (bool, bool, bool, bool, bool),
) -> ToolbeltProfile {
    let (enable_forge, allow_forge_write, enable_cloud, enable_planes, enable_profiling) =
        explicit_enables;
    let effective_posture = mode.unwrap_or(if repos_present {
        OperatingPosture::Engineer
    } else {
        OperatingPosture::Chat
    });
    let base = match toolbelt.preset {
        ToolbeltCliPreset::Full => ToolbeltProfile::full(),
        ToolbeltCliPreset::Minimal => ToolbeltProfile::default(),
        ToolbeltCliPreset::Auto => {
            if usable_input_tokens >= FULL_TOOLBELT_MIN_USABLE_INPUT_TOKENS
                && matches!(
                    effective_posture,
                    OperatingPosture::Engineer | OperatingPosture::Research
                )
            {
                ToolbeltProfile::full()
            } else {
                ToolbeltProfile::default()
            }
        }
    };
    ToolbeltProfile {
        enable_forge: !toolbelt.no_forge
            && (base.enable_forge || enable_forge || allow_forge_write),
        enable_cloud: !toolbelt.no_cloud && (base.enable_cloud || enable_cloud),
        enable_planes: !toolbelt.no_planes
            && (base.enable_planes
                || enable_planes
                || (toolbelt.preset != ToolbeltCliPreset::Minimal
                    && effective_posture == OperatingPosture::Research)),
        enable_profiling: !toolbelt.no_profiling && (base.enable_profiling || enable_profiling),
    }
}

#[cfg(test)]
mod toolbelt_resolution_tests {
    use super::*;

    #[test]
    fn mode_and_context_window_govern_default_toolbelt_breadth() {
        let mut dialects = hexcore_runtime::DialectRegistry::new();
        dialects.register(Box::new(hexcore_dialect_qwen4::Qwen4DialectAdapter::new()));
        dialects.register(Box::new(hexcore_dialect_lfm::LfmDialectAdapter::new()));
        let qwen_tokens = dialects.usable_input_tokens("Qwen/Qwen4-35B-A3B");
        let lfm_tokens = dialects.usable_input_tokens("lfm2.5-8b-a1b");
        assert!(qwen_tokens >= FULL_TOOLBELT_MIN_USABLE_INPUT_TOKENS);
        assert!(lfm_tokens < FULL_TOOLBELT_MIN_USABLE_INPUT_TOKENS);

        // Engineer inside repo on >=32K model -> full 27-tool profile by default.
        let eng_full = resolve_effective_toolbelt_profile(
            None,
            true,
            qwen_tokens,
            ToolbeltCliOptions::default(),
            (false, false, false, false, false),
        );
        assert_eq!(eng_full, ToolbeltProfile::full());

        // Chat outside repo -> lean 14-tool core by default.
        let chat_lean = resolve_effective_toolbelt_profile(
            None,
            false,
            qwen_tokens,
            ToolbeltCliOptions::default(),
            (false, false, false, false, false),
        );
        assert_eq!(chat_lean, ToolbeltProfile::default());

        // <32K local edge model (`lfm2.5-8b-a1b`, 28,672 tokens) -> lean 14-tool core unless `--full-tools`.
        let edge_lean = resolve_effective_toolbelt_profile(
            Some(OperatingPosture::Engineer),
            true,
            lfm_tokens,
            ToolbeltCliOptions::default(),
            (false, false, false, false, false),
        );
        assert_eq!(edge_lean, ToolbeltProfile::default());

        let edge_forced_full = resolve_effective_toolbelt_profile(
            Some(OperatingPosture::Engineer),
            true,
            lfm_tokens,
            ToolbeltCliOptions {
                preset: ToolbeltCliPreset::Full,
                ..ToolbeltCliOptions::default()
            },
            (false, false, false, false, false),
        );
        assert_eq!(edge_forced_full, ToolbeltProfile::full());
    }
}
