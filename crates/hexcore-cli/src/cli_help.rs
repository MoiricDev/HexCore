//! Help reference text, toolbelt preset types, and shorthand flag/repo helpers for `hexcore` CLI.

use hexcore_ports::provider::ProviderPreset;
use hexcore_runtime::{OperatingPosture, ToolbeltProfile};

/// CLI preset governing Zone-1 toolbelt breadth before per-group `--enable-*` / `--no-*` overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ToolbeltCliPreset {
    /// Mode- & context-window-aware default: `Coding` (15 tools) in `Engineer`, planes+visual in
    /// `Research` on `>= 32,768`-token models, and lean 13-tool core in `Chat` or edge models.
    #[default]
    Auto,
    /// Coding pack: 13 canonical tools plus `emit_visual` and `realms_query` (15 tools).
    Coding,
    /// Ops pack: core + planes + cloud + allowlisted systemd/journald + visual (24 tools).
    Ops,
    /// Force all 30 tools (`--full-tools`).
    Full,
    /// Force the 13-tool `<= 12 KiB` core (`--minimal-tools`).
    Minimal,
    /// Disable all core and optional tools (`--toolbelt none` / `--no-tools`).
    None,
}

impl ToolbeltCliPreset {
    /// Parses `--toolbelt <auto|none|minimal|coding|ops|full>`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "none" => Ok(Self::None),
            "minimal" => Ok(Self::Minimal),
            "coding" => Ok(Self::Coding),
            "ops" => Ok(Self::Ops),
            "full" => Ok(Self::Full),
            other => Err(format!(
                "invalid --toolbelt preset `{other}`; expected `auto`, `none`, `minimal`, `coding`, `ops`, or `full`"
            )),
        }
    }
}

/// Explicit CLI toolbelt preset and per-group `--no-*` / `--enable-ops` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ToolbeltCliOptions {
    pub preset: ToolbeltCliPreset,
    pub no_forge: bool,
    pub no_cloud: bool,
    pub no_planes: bool,
    pub no_profiling: bool,
    pub no_ops: bool,
    pub enable_ops: bool,
}

pub(crate) fn try_parse_toolbelt_flag<I: Iterator<Item = String>>(
    flag: &str,
    iter: &mut I,
    toolbelt: &mut ToolbeltCliOptions,
) -> Result<bool, String> {
    let set_once = |slot: &mut bool, name: &str| -> Result<(), String> {
        if *slot {
            return Err(format!("duplicate flag `{name}`"));
        }
        *slot = true;
        Ok(())
    };
    let set_preset =
        |tb: &mut ToolbeltCliOptions, preset: ToolbeltCliPreset| -> Result<(), String> {
            if tb.preset != ToolbeltCliPreset::Auto {
                return Err(String::from("conflicting or duplicate toolbelt preset"));
            }
            tb.preset = preset;
            Ok(())
        };
    match flag {
        "--toolbelt" => {
            let raw = iter.next().ok_or_else(|| {
                String::from("--toolbelt requires auto|none|minimal|coding|ops|full")
            })?;
            set_preset(toolbelt, ToolbeltCliPreset::parse(&raw)?)?;
        }
        "--full-tools" => set_preset(toolbelt, ToolbeltCliPreset::Full)?,
        "--minimal-tools" => set_preset(toolbelt, ToolbeltCliPreset::Minimal)?,
        "--no-tools" => set_preset(toolbelt, ToolbeltCliPreset::None)?,
        "--enable-ops" => set_once(&mut toolbelt.enable_ops, "--enable-ops")?,
        "--no-ops" => set_once(&mut toolbelt.no_ops, "--no-ops")?,
        "--no-forge" => set_once(&mut toolbelt.no_forge, "--no-forge")?,
        "--no-cloud" => set_once(&mut toolbelt.no_cloud, "--no-cloud")?,
        "--no-planes" => set_once(&mut toolbelt.no_planes, "--no-planes")?,
        "--no-profiling" => set_once(&mut toolbelt.no_profiling, "--no-profiling")?,
        _ => return Ok(false),
    }
    Ok(true)
}

pub(crate) fn is_shorthand_session_flag(flag: &str) -> bool {
    matches!(
        flag,
        "-p" | "--profile"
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
            | "--toolbelt"
            | "--full-tools"
            | "--minimal-tools"
            | "--no-tools"
            | "--no-forge"
            | "--no-cloud"
            | "--no-planes"
            | "--no-profiling"
            | "--no-ops"
            | "--enable-ops"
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
        "  hexcore [flags] \"<prompt>\"            Run a one-shot prompt using saved profile defaults\n",
        "  hexcore run [flags] \"<prompt>\"        Explicit non-interactive / CI one-shot run\n",
        "  hexcore daemon [--socket <path>]      Start the UDS-only resident daemon (use `milieu` for TUI/gateway)\n\n",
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
        "      --toolbelt <preset>               Capability pack: auto | none | minimal | coding | ops | full\n",
        "      --full-tools | --minimal-tools | --no-tools  Force full 30-tool, lean 13-tool core, or zero-tool mode\n\n",
        "Safety & Approval Defaults (AskEdits active unless overridden):\n",
        "      --ask                             Prompt [y] allow / [a] session / [n] deny on writes, shell & HTTPS (default)\n",
        "      --read-only                       Hard-deny all file mutations, writable shell, Forge writes, and network fetches\n",
        "      --auto, --allow-write             Auto-approve confined workspace edits (Forge PRs & HTTPS stay confirmation-gated)\n",
        "      --allow-forge-write               Pre-approve GitHub PR/comment mutations (@kennmosoti-maker & branch guards stay on)\n",
        "      --allow-net                       Pre-approve quarantined HTTPS fact verification on Realms cache misses\n",
        "      --confined-home                   Ignore enclosing VCS repo and run inside isolated ~/.local/share/hexcore/agent-home\n",
        "      --no-bars                         Unrestricted host filesystem, shell, and network access (prints red warning)\n\n",
        "Setup, Profiles & Resident Daemon:\n",
        "  hexcore auth <set [fireworks|local|acumen] | status | clear [provider]>\n",
        "  hexcore config <show | set [--provider ...] [--model ...] [--service-tier ...] [--reasoning ...] | clear>\n",
        "  hexcore config profile <list | show [name] | use <name> | set <name> [...] | remove <name>>\n",
        "  hexcore models [--provider fireworks|local|acumen] [--base-url <url>] [--filter <substr>]\n",
        "  hexcore context <init [--dir <path>] [--initiative <slug>] | status [--dir <path>]>\n",
        "  hexcore home <init | status | bootstrap-spec> [--dir <path>]\n",
        "  hexcore daemon [--socket <path>] [session flags]\n",
        "  hexcore capabilities [--format json|ndjson|text] [--output <path|->]"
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
        ToolbeltCliPreset::None => return ToolbeltProfile::none(),
        ToolbeltCliPreset::Full => ToolbeltProfile::full(),
        ToolbeltCliPreset::Ops => ToolbeltProfile::ops(),
        ToolbeltCliPreset::Coding => ToolbeltProfile::coding(),
        ToolbeltCliPreset::Minimal => ToolbeltProfile::default(),
        ToolbeltCliPreset::Auto => {
            if usable_input_tokens >= FULL_TOOLBELT_MIN_USABLE_INPUT_TOKENS {
                match effective_posture {
                    OperatingPosture::Engineer => ToolbeltProfile::coding(),
                    OperatingPosture::Research => ToolbeltProfile {
                        enable_planes: true,
                        enable_realms: true,
                        enable_visual: true,
                        ..ToolbeltProfile::default()
                    },
                    OperatingPosture::Chat => ToolbeltProfile::default(),
                }
            } else {
                ToolbeltProfile::default()
            }
        }
    };
    let planes_on = !toolbelt.no_planes
        && (base.enable_planes
            || enable_planes
            || (toolbelt.preset != ToolbeltCliPreset::Minimal
                && effective_posture == OperatingPosture::Research));
    ToolbeltProfile {
        disable_core_tools: false,
        enable_forge: !toolbelt.no_forge
            && (base.enable_forge || enable_forge || allow_forge_write),
        enable_cloud: !toolbelt.no_cloud && (base.enable_cloud || enable_cloud),
        enable_planes: planes_on,
        enable_profiling: !toolbelt.no_profiling && (base.enable_profiling || enable_profiling),
        enable_visual: base.enable_visual,
        enable_realms: base.enable_realms || planes_on,
        enable_ops: !toolbelt.no_ops && (base.enable_ops || toolbelt.enable_ops),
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

        // Engineer inside repo on >=32K model -> Coding 15-tool pack by default.
        let eng_coding = resolve_effective_toolbelt_profile(
            None,
            true,
            qwen_tokens,
            ToolbeltCliOptions::default(),
            (false, false, false, false, false),
        );
        assert_eq!(eng_coding, ToolbeltProfile::coding());

        let ops_pack = resolve_effective_toolbelt_profile(
            Some(OperatingPosture::Engineer),
            true,
            qwen_tokens,
            ToolbeltCliOptions {
                preset: ToolbeltCliPreset::Ops,
                ..ToolbeltCliOptions::default()
            },
            (false, false, false, false, false),
        );
        assert_eq!(ops_pack, ToolbeltProfile::ops());

        // Chat outside repo -> lean 13-tool core by default.
        let chat_lean = resolve_effective_toolbelt_profile(
            None,
            false,
            qwen_tokens,
            ToolbeltCliOptions::default(),
            (false, false, false, false, false),
        );
        assert_eq!(chat_lean, ToolbeltProfile::default());

        // <32K local edge model (`lfm2.5-8b-a1b`, 28,672 tokens) -> lean 13-tool core unless `--full-tools`.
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
