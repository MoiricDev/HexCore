//! Single fat-LTO CLI entrypoint and composition root for `hexcore`.

mod bootstrap;
mod cli;
mod cmd_composable;
mod cmd_cows;
mod cmd_home;
mod cmd_walkthrough;
mod cmd_walkthrough_frames;
mod cmd_workflows;
mod config;
mod credentials;
mod pipe_io;
mod surfaces;

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, IsTerminal as _, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::thread;

use hexcore_app::push_json_escaped;
use hexcore_dialect_lfm::LfmDialectAdapter;
use hexcore_dialect_qwen4::Qwen4DialectAdapter;
use hexcore_ports::containment::{EditPosture, SandboxBootstrapPort};
use hexcore_ports::model::{ModelBackendPort as _, ModelStreamDelta, StopReason};
use hexcore_ports::provider::{ProviderPreset, ReasoningEffort, ServiceTier, SpotFallback};
use hexcore_ports::surface::WorkItemId;
use hexcore_ports::telemetry::{NoopTelemetryPort, TelemetryPort};
use hexcore_runtime::eval_harness::{
    EvalExperiment, EvalHarnessConfig, run_eval_harness_with_parser,
};
use hexcore_runtime::{
    AcumenClient, AcumenConfig, AcumenEdgeStatusReport, AcumenTransportMode, ContextHierarchy,
    DialectRegistry, InteractiveSurfaceDriver, ModelRouter, NeurosymbolicArm, OperatingPosture,
    SessionConfig, SessionDriver, SurfaceChannel, ToolbeltProfile, WalLedgerStore,
    canonicalize_repos, mode_system_prompt_for_profile, resolve_or_bootstrap_agent_home,
    scaffold_context_dir,
};
use hexcore_surface_tui::TuiConfig;
use hexcore_ui::build_improve_prompt;
use llm_fake::{FakeLlmAdapter, FakeToolCall, FakeTurnScript};
#[cfg(feature = "cloud-openai")]
use llm_openai_compat::{OpenAiCompatAdapter, OpenAiCompatConfig, RetryPolicy, suggest_models};
use telemetry_fabrico11y::{FabricSpindlePipeline, resolve_spindle_socket};

use crate::bootstrap::CliSandboxBootstrap;
use crate::cli::{
    AuthCommand, CliAction, CliMode, ConfigCommand, ContextCommand, DaemonOptions, ModelsOptions,
    ProfileCommand, RunOptions, TuiOptions, Wave8EvalCliOptions,
};

fn build_toolbelt_profile(
    mode: Option<OperatingPosture>,
    enable_forge: bool,
    allow_forge_write: bool,
    enable_cloud: bool,
    enable_planes: bool,
    enable_profiling: bool,
) -> ToolbeltProfile {
    ToolbeltProfile {
        enable_forge: enable_forge || allow_forge_write,
        enable_cloud,
        enable_planes: enable_planes || mode == Some(OperatingPosture::Research),
        enable_profiling,
    }
}

fn resolve_reasoning_effort(
    cli_effort: Option<ReasoningEffort>,
    cfg_effort: Option<ReasoningEffort>,
) -> Result<ReasoningEffort, String> {
    if let Some(explicit) = cli_effort {
        return Ok(explicit);
    }
    if let Ok(env_raw) = env::var("HEXCORE_REASONING_EFFORT")
        && !env_raw.trim().is_empty()
    {
        return ReasoningEffort::parse(&env_raw);
    }
    Ok(cfg_effort.unwrap_or(ReasoningEffort::Auto))
}

fn resolve_grounded_system_prompt(
    explicit: Option<&str>,
    mode: Option<OperatingPosture>,
    repos: &BTreeMap<String, std::path::PathBuf>,
    improve: Option<&str>,
    max_turns: usize,
    profile: ToolbeltProfile,
) -> String {
    if let Some(s) = explicit {
        return s.to_owned();
    }
    let posture = mode.unwrap_or(if repos.is_empty() {
        OperatingPosture::Chat
    } else {
        OperatingPosture::Engineer
    });
    let tool_rounds = max_turns.saturating_sub(1);
    let budget_note = format!(
        "Tool-call budget per human prompt: {tool_rounds} tool rounds (plus 1 final synthesis turn). You know this budget ahead of time—plan your inspections, edits, and verification steps accordingly."
    );
    let extra = match improve.map(build_improve_prompt) {
        Some(imp) => format!("{imp}\n{budget_note}"),
        None => budget_note,
    };
    mode_system_prompt_for_profile(posture, profile, Some(&extra))
}

fn resolve_initial_tui_mode(
    mode: Option<OperatingPosture>,
    repos: &BTreeMap<String, std::path::PathBuf>,
) -> hexcore_surface_tui::OperatingMode {
    match mode.unwrap_or(if repos.is_empty() {
        OperatingPosture::Chat
    } else {
        OperatingPosture::Engineer
    }) {
        OperatingPosture::Chat => hexcore_surface_tui::OperatingMode::Chat,
        OperatingPosture::Research => hexcore_surface_tui::OperatingMode::Research,
        OperatingPosture::Engineer => hexcore_surface_tui::OperatingMode::Engineer,
    }
}

/// Builds the composition-root [`DialectRegistry`] registering outer model-dialect
/// adapters (`hexcore-dialect-qwen4`, `hexcore-dialect-lfm`) strictly at `hexcore-cli` (`O(1)`).
fn build_default_dialect_registry() -> DialectRegistry {
    let mut registry = DialectRegistry::new();
    registry.register(Box::new(Qwen4DialectAdapter::new()));
    registry.register(Box::new(LfmDialectAdapter::new()));
    registry
}

/// Constructs a [`SessionConfig`] and applies registered outer dialect adapters
/// (`dialect` + `usable_input_tokens`) for all live (non-`llm_fake`) sessions (`O(A)`).
/// Walks upward from `start` to locate an enclosing Jujutsu (`.jj`) or Git (`.git`) workspace root (`HX-SPEC-05`).
fn detect_enclosing_vcs_root(start: &Path) -> Option<(String, std::path::PathBuf)> {
    let canon_home = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .map(|h| std::fs::canonicalize(&h).unwrap_or(h));
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".jj").exists() || dir.join(".git").exists() {
            let canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
            if canon == Path::new("/") || canon_home.as_ref() == Some(&canon) {
                return None;
            }
            let raw_alias = canon
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace");
            let alias: String = raw_alias
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let clean_alias = if alias.is_empty() {
                String::from("workspace")
            } else {
                alias
            };
            return Some((clean_alias, canon));
        }
        cur = dir.parent();
    }
    None
}

/// Enforces 4-tier workspace root precedence (`HX-SPEC-05`):
/// `(1) explicit --repo` > `(2) --confined-home or HEXCORE_AGENT_HOME` >
/// `(3) enclosing .jj/.git root iff != $HOME and != /` > `(4) confined hexagent home`.
fn resolve_repos_or_detect_vcs(
    explicit_repos: &[(String, String)],
    confined_home: bool,
) -> Result<BTreeMap<String, std::path::PathBuf>, String> {
    if !explicit_repos.is_empty() {
        return canonicalize_repos(explicit_repos);
    }
    let has_agent_home_env =
        env::var_os("HEXCORE_AGENT_HOME").is_some_and(|v| !v.to_string_lossy().trim().is_empty());
    if confined_home || has_agent_home_env {
        return Ok(BTreeMap::new());
    }
    if let Ok(cwd) = env::current_dir()
        && let Some((alias, root)) = detect_enclosing_vcs_root(&cwd)
    {
        return Ok(BTreeMap::from([(alias, root)]));
    }
    Ok(BTreeMap::new())
}

fn default_sessions_wal_dir() -> Option<std::path::PathBuf> {
    let base = env::var_os("HEXCORE_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            env::var_os("XDG_STATE_HOME")
                .filter(|v| !v.is_empty())
                .map(|p| std::path::PathBuf::from(p).join("hexcore"))
        })
        .or_else(|| {
            env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".local/state/hexcore"))
        })?;
    let dir = base.join("sessions");
    let _ = std::fs::create_dir_all(&dir);
    // Probe WalLedgerStore health on bootstrap directory creation.
    let probe = dir.join(".bootstrap.wal");
    if WalLedgerStore::open(&probe).is_ok() {
        let _ = std::fs::remove_file(&probe);
        Some(dir)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn build_session_config(
    work_item_label: &str,
    system_prompt: &str,
    user_prompt: &str,
    provider_label: &str,
    model_label: &str,
    max_turns: usize,
    max_output_tokens: u32,
    repos: BTreeMap<String, std::path::PathBuf>,
    allow_write: bool,
    llm_fake: bool,
    dialects: &DialectRegistry,
) -> SessionConfig {
    let has_repos = !repos.is_empty();
    let mut session_cfg = SessionConfig::new(
        work_item_label,
        system_prompt,
        user_prompt,
        provider_label,
        model_label,
        max_turns,
        max_output_tokens,
        repos,
        allow_write,
        llm_fake,
    );
    if has_repos {
        session_cfg.neurosymbolic_arm =
            NeurosymbolicArm::RELATIONAL_BLACKBOARD | NeurosymbolicArm::CEGIS_ORACLE;
    }
    if !llm_fake {
        session_cfg.apply_dialect_registry(dialects);
    }
    session_cfg
}

fn collect_autocomplete_files_for_surface(
    repos: &BTreeMap<String, std::path::PathBuf>,
) -> Vec<String> {
    if !repos.is_empty() {
        return cmd_home::collect_confined_files(repos, 512);
    }
    if let Ok(home) = resolve_or_bootstrap_agent_home(None) {
        let map = BTreeMap::from([(String::from("hexagent"), home.root)]);
        return cmd_home::collect_confined_files(&map, 512);
    }
    Vec::new()
}

fn main() -> ExitCode {
    let mut bootstrap = CliSandboxBootstrap::new();
    if let Err(err) = bootstrap.harden_pre_main() {
        bootstrap.fail_closed(err);
    }
    let dialects = build_default_dialect_registry();

    let action = match cli::parse_args(env::args().skip(1)) {
        Ok(action) => action,
        Err(err) => {
            eprintln!("hexcore error: {err}");
            return ExitCode::from(2);
        }
    };

    match action {
        CliAction::Help => {
            println!("{}", cli::usage_text());
            ExitCode::SUCCESS
        }
        CliAction::Version => {
            println!("hexcore {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        CliAction::Execute(CliMode::InternalSandboxReexec { pipe_fd }) => {
            bootstrap::execute_sandbox_reexec(pipe_fd, &mut bootstrap)
        }
        CliAction::Execute(CliMode::Auth(cmd)) => match dispatch_auth(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore auth error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::Config(cmd)) => match dispatch_config(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore config error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::Context(cmd)) => match dispatch_context(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore context error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::Home(cmd)) => match cmd_home::dispatch_home(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore home error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::Models(opts)) => match dispatch_models(opts) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore models error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::UiWalkthrough {
            out_dir,
            offline,
            pass_label,
            audit_json,
        }) => {
            match cmd_walkthrough::dispatch_ui_walkthrough(cmd_walkthrough::UiWalkthroughOptions {
                out_dir,
                offline,
                pass_label,
                audit_json,
            }) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("hexcore ui walkthrough error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliAction::Execute(CliMode::Run(opts)) => match dispatch_run(*opts, &dialects) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore run error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::Wave8Eval(opts)) => {
            match dispatch_wave8_eval(*opts, &dialects) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("hexcore wave8-eval error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliAction::Execute(CliMode::Tui(opts)) => match dispatch_tui(*opts, &dialects) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore tui error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::AttachTui {
            socket,
            profile,
            verify,
            base_url,
            format,
        }) => {
            let res = if verify {
                dispatch_attach_verify(profile, base_url, format)
            } else {
                load_user_config_fail_closed(profile.is_some()).and_then(|saved| {
                    let effective = saved.resolve_effective(profile.as_deref())?;
                    let model_lbl = effective.model.unwrap_or_else(|| String::from("resident"));
                    surfaces::dispatch_attach_tui(socket.as_deref(), &model_lbl)
                })
            };
            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("hexcore attach error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliAction::Execute(CliMode::Daemon(opts)) => match dispatch_daemon(*opts, &dialects) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("hexcore daemon error: {err}");
                ExitCode::FAILURE
            }
        },
        CliAction::Execute(CliMode::Pair { socket, url_hint }) => {
            match surfaces::dispatch_pair(socket.as_deref(), url_hint.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("hexcore pair error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliAction::Execute(CliMode::Desktop { install_xdg, url }) => {
            match surfaces::dispatch_desktop(install_xdg, &url, None, false) {
                Ok(_) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("hexcore desktop error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        CliAction::Execute(CliMode::Composable { subcommand, args }) => {
            cmd_composable::run(&subcommand, &args, &dialects)
        }
        CliAction::Execute(mode) => dispatch_unimplemented_surface(mode),
    }
}

fn dispatch_wave8_eval(
    opts: Wave8EvalCliOptions,
    dialects: &DialectRegistry,
) -> Result<(), String> {
    let exp = EvalExperiment::parse(&opts.exp)?;
    let cfg = EvalHarnessConfig {
        exp,
        acumen_socket: opts.acumen_socket.map(std::path::PathBuf::from),
        dev_url: opts.dev_url,
        spindle_socket: opts.spindle_socket.map(std::path::PathBuf::from),
        e20v1_path: opts.e20v1.map(std::path::PathBuf::from),
        out_dir: std::path::PathBuf::from(opts.out),
        model_id: opts
            .model
            .unwrap_or_else(|| String::from("acumen-sovereign")),
        base_sha256: opts.base_sha256,
        tier_sha256: opts.tier_sha256,
        allow_ephemeral_dev: opts.allow_ephemeral_dev,
        max_cases: opts.max_cases,
    };
    let parser = dialects
        .find_for_model(&cfg.model_id)
        .map(|adapter| adapter.tool_call_parser());
    let receipt_json = run_eval_harness_with_parser(&cfg, parser)?;
    println!("{receipt_json}");
    Ok(())
}

fn dispatch_auth(cmd: AuthCommand) -> Result<(), String> {
    let store_path = credentials::default_store_path()?;
    match cmd {
        AuthCommand::Set { provider } => {
            let name = provider.as_str();
            let key = credentials::prompt_secret(&format!("Enter API key for {name}: "))?;
            credentials::store_provider_key(&store_path, name, &key)?;
            println!(
                "Stored API key for `{name}` in {} (owner-only 0600).",
                store_path.display()
            );
            Ok(())
        }
        AuthCommand::Status => {
            let entries = credentials::load_store(&store_path)?;
            println!("Credential store: {}", store_path.display());
            for preset in [
                ProviderPreset::Fireworks,
                ProviderPreset::Local,
                ProviderPreset::Acumen,
            ] {
                let name = preset.as_str();
                let env_name = preset.env_var_name();
                let in_env = env::var(env_name).is_ok_and(|v| !v.trim().is_empty());
                let in_store = entries.contains_key(name) || entries.contains_key(env_name);
                let state = match (in_env, in_store) {
                    (true, true) => format!("configured ({env_name} env + store)"),
                    (true, false) => format!("configured ({env_name} env)"),
                    (false, true) => String::from("configured (store 0600)"),
                    (false, false) => String::from("not configured"),
                };
                println!("  {name:<10} {state}");
            }
            Ok(())
        }
        AuthCommand::Clear { provider } => {
            let name = provider.as_str();
            let removed = credentials::clear_provider_key(&store_path, name)?;
            if removed {
                println!("Removed stored API key for `{name}`.");
            } else {
                println!("No stored API key found for `{name}`.");
            }
            Ok(())
        }
    }
}

fn dispatch_config(cmd: ConfigCommand) -> Result<(), String> {
    let cfg_path = config::default_config_path()?;
    match cmd {
        ConfigCommand::Show => {
            let cfg = config::load_config(&cfg_path)?;
            println!("Config file: {}", cfg_path.display());
            println!(
                "  provider       = {}",
                cfg.provider
                    .map_or("(default: fireworks)", ProviderPreset::as_str)
            );
            println!(
                "  model          = {}",
                cfg.model.as_deref().unwrap_or("(preset default)")
            );
            println!(
                "  base_url       = {}",
                cfg.base_url.as_deref().unwrap_or("(preset default)")
            );
            println!(
                "  service_tier   = {}",
                cfg.service_tier.map_or("standard", ServiceTier::as_str)
            );
            println!(
                "  spot_fallback  = {}",
                cfg.spot_fallback.map_or("none", SpotFallback::as_str)
            );
            match cfg.max_tokens {
                Some(n) => println!("  max_tokens     = {n}"),
                None => println!("  max_tokens     = (model context window)"),
            }
            println!("  max_retries    = {}", cfg.max_retries.unwrap_or(3));
            println!("  show_reasoning = {}", cfg.show_reasoning.unwrap_or(false));
            println!(
                "  reasoning      = {}",
                cfg.reasoning_effort
                    .unwrap_or(ReasoningEffort::Auto)
                    .as_config_string()
            );
            if let Some(ref active) = cfg.active_profile {
                println!("  active_profile = {active}");
            }
            if !cfg.profiles.is_empty() {
                let names: Vec<&str> = cfg.profiles.keys().map(String::as_str).collect();
                println!("  profiles       = {}", names.join(", "));
            }
            Ok(())
        }
        ConfigCommand::Clear => {
            if cfg_path.exists() {
                fs::remove_file(&cfg_path)
                    .map_err(|e| format!("failed to remove {}: {e}", cfg_path.display()))?;
                println!("Cleared config file {}.", cfg_path.display());
            } else {
                println!("No config file found at {}.", cfg_path.display());
            }
            Ok(())
        }
        ConfigCommand::Set {
            provider,
            model,
            base_url,
            service_tier,
            spot_fallback,
            max_tokens,
            max_retries,
            show_reasoning,
            reasoning_effort,
        } => {
            let mut cfg = config::load_config(&cfg_path)?;
            if let Some(v) = provider {
                cfg.provider = Some(v);
            }
            if let Some(v) = model {
                cfg.model = Some(v);
            }
            if let Some(v) = base_url {
                cfg.base_url = Some(v);
            }
            if let Some(v) = service_tier {
                cfg.service_tier = Some(v);
            }
            if let Some(v) = spot_fallback {
                cfg.spot_fallback = Some(v);
            }
            if let Some(v) = max_tokens {
                cfg.max_tokens = Some(v);
            }
            if let Some(v) = max_retries {
                cfg.max_retries = Some(v);
            }
            if let Some(v) = show_reasoning {
                cfg.show_reasoning = Some(v);
            }
            if let Some(v) = reasoning_effort {
                cfg.reasoning_effort = Some(v);
            }
            config::save_config(&cfg_path, &cfg)?;
            println!("Saved defaults to {}.", cfg_path.display());
            Ok(())
        }
        ConfigCommand::Profile(pcmd) => dispatch_config_profile(&cfg_path, pcmd),
    }
}

fn load_user_config_fail_closed(require_path: bool) -> Result<config::UserConfig, String> {
    match config::default_config_path() {
        Ok(path) => config::load_config(&path),
        Err(err) if require_path => Err(err),
        Err(_) => Ok(config::UserConfig::default()),
    }
}

fn format_micro_decimal(micro: u64) -> String {
    format!("{}.{:06}", micro / 1_000_000, micro % 1_000_000)
}

fn format_uj_as_mj(uj: u64) -> String {
    format!("{}.{:03}", uj / 1_000, uj % 1_000)
}

fn render_edge_status_json(profile: Option<&str>, report: &AcumenEdgeStatusReport) -> String {
    let mut out = String::from("{\"ok\":true,\"verified\":");
    let _ = write!(&mut out, "{}", report.verified);
    if let Some(p) = profile {
        out.push_str(",\"profile\":");
        push_json_escaped(&mut out, p);
    }
    out.push_str(",\"endpoint\":");
    push_json_escaped(&mut out, &report.endpoint);
    let _ = write!(&mut out, ",\"health_ok\":{}", report.health_ok);
    out.push_str(",\"appliance_state\":");
    push_json_escaped(&mut out, &report.appliance_state);
    if let Some(ref scope) = report.mesh_bind_scope {
        out.push_str(",\"mesh_bind_scope\":");
        push_json_escaped(&mut out, scope);
    }
    let _ = write!(
        &mut out,
        ",\"t0_vram_used_mib\":{},\"t0_vram_total_mib\":{},\"t0_vram_headroom_mib\":{},\"t1_ram_used_mib\":{}",
        report.t0_vram_used_mib,
        report.t0_vram_total_mib,
        report.t0_vram_headroom_mib,
        report.t1_ram_used_mib
    );
    if let Some(ram_tot) = report.t1_ram_total_mib {
        let _ = write!(&mut out, ",\"t1_ram_total_mib\":{ram_tot}");
    }
    let _ = write!(
        &mut out,
        ",\"t2_nvme_cold_fetches\":{},\"t2_queue_slack_skipped\":{},\"active_capsule_epoch\":{},\"draft_accepted_tau_micro\":{},\"turn_gpu_nvml_uj\":{},\"turn_cpu_rapl_uj\":{},\"turn_total_uj\":{},\"turn_total_mj\":",
        report.t2_nvme_cold_fetches,
        report.t2_queue_slack_skipped,
        report.active_capsule_epoch,
        report.draft_accepted_tau_micro,
        report.turn_gpu_nvml_uj,
        report.turn_cpu_rapl_uj,
        report.turn_total_uj
    );
    push_json_escaped(&mut out, &format_uj_as_mj(report.turn_total_uj));
    out.push('}');
    out
}

fn dispatch_attach_verify(
    profile: Option<String>,
    base_url: Option<String>,
    format: Option<String>,
) -> Result<(), String> {
    let saved = load_user_config_fail_closed(profile.is_some())?;
    let effective = saved.resolve_effective(profile.as_deref())?;
    if let Some(preset) = effective.provider
        && preset != ProviderPreset::Acumen
        && base_url.is_none()
    {
        return Err(format!(
            "`attach --verify` requires an `acumen` profile or explicit `--base-url` (resolved provider `{}`)",
            preset.as_str()
        ));
    }
    let endpoint = base_url
        .or(effective.base_url)
        .unwrap_or_else(|| ProviderPreset::Acumen.default_base_url().to_owned());
    let model_id = effective
        .model
        .unwrap_or_else(|| ProviderPreset::Acumen.default_model().to_owned());
    let bearer_token = credentials::resolve_api_key_noninteractive(ProviderPreset::Acumen)?
        .ok_or_else(|| {
            String::from(
                "missing ACUMEN_API_KEY: set ACUMEN_API_KEY env or run `hexcore auth set acumen`",
            )
        })?;
    let client = AcumenClient::new(AcumenConfig {
        transport: AcumenTransportMode::AuthenticatedMeshHttp {
            endpoint,
            bearer_token,
        },
        model_id,
        read_timeout_ms: 10_000,
    })
    .map_err(|err| format!("acumen mesh client init failed: {err:?}"))?;
    let report = client
        .verify_edge_status()
        .map_err(|err| format!("edge verification failed: {err:?}"))?;

    let use_json = match format.as_deref() {
        Some("json") => true,
        Some("text") => false,
        _ => !io::stdout().is_terminal(),
    };
    if use_json {
        println!(
            "{}",
            render_edge_status_json(effective.active_profile.as_deref(), &report)
        );
    } else {
        println!(
            "Edge verified: {} (state={}, health=ok)",
            report.endpoint, report.appliance_state
        );
        println!(
            "  T0 VRAM        = {} / {} MiB (headroom {} MiB)",
            report.t0_vram_used_mib, report.t0_vram_total_mib, report.t0_vram_headroom_mib
        );
        println!("  T1 RAM         = {} MiB", report.t1_ram_used_mib);
        println!(
            "  T2 NVMe        = {} cold fetches ({} queue-slack skipped)",
            report.t2_nvme_cold_fetches, report.t2_queue_slack_skipped
        );
        println!("  SkillCapsule   = epoch {}", report.active_capsule_epoch);
        println!(
            "  Draft tau      = {}",
            format_micro_decimal(report.draft_accepted_tau_micro)
        );
        println!(
            "  Dual-rail      = {} mJ/turn (GPU {} uJ + CPU {} uJ)",
            format_uj_as_mj(report.turn_total_uj),
            report.turn_gpu_nvml_uj,
            report.turn_cpu_rapl_uj
        );
    }
    Ok(())
}

fn dispatch_config_profile(cfg_path: &Path, cmd: ProfileCommand) -> Result<(), String> {
    let mut cfg = config::load_config(cfg_path)?;
    match cmd {
        ProfileCommand::List { format } => {
            let use_json = match format.as_deref() {
                Some("json") => true,
                Some("text") => false,
                _ => !io::stdout().is_terminal(),
            };
            if use_json {
                let mut out = String::from("{\"ok\":true");
                if let Some(ref active) = cfg.active_profile {
                    out.push_str(",\"active_profile\":");
                    push_json_escaped(&mut out, active);
                }
                out.push_str(",\"profiles\":[");
                for (idx, (name, prof)) in cfg.profiles.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    let is_active = cfg.active_profile.as_deref() == Some(name.as_str());
                    out.push_str("{\"name\":");
                    push_json_escaped(&mut out, name);
                    let _ = write!(&mut out, ",\"active\":{is_active}");
                    if let Some(p) = prof.provider {
                        out.push_str(",\"provider\":");
                        push_json_escaped(&mut out, p.as_str());
                    }
                    if let Some(ref m) = prof.model {
                        out.push_str(",\"model\":");
                        push_json_escaped(&mut out, m);
                    }
                    if let Some(ref u) = prof.base_url {
                        out.push_str(",\"base_url\":");
                        push_json_escaped(&mut out, u);
                    }
                    out.push('}');
                }
                out.push_str("]}");
                println!("{out}");
            } else if cfg.profiles.is_empty() {
                println!("No named profiles defined in {}.", cfg_path.display());
            } else {
                println!("Named profiles ({}):", cfg_path.display());
                for (name, prof) in &cfg.profiles {
                    let marker = if cfg.active_profile.as_deref() == Some(name.as_str()) {
                        "*"
                    } else {
                        " "
                    };
                    println!(
                        "  {marker} {name:<16} provider={} model={} base_url={}",
                        prof.provider.map_or("(inherit)", ProviderPreset::as_str),
                        prof.model.as_deref().unwrap_or("(default)"),
                        prof.base_url.as_deref().unwrap_or("(default)")
                    );
                }
            }
            Ok(())
        }
        ProfileCommand::Show { name, format } => {
            let target = name.or_else(|| cfg.active_profile.clone()).ok_or_else(|| {
                String::from("no profile specified and no `active_profile` is set in config.toml")
            })?;
            let Some(prof) = cfg.profiles.get(&target) else {
                return Err(format!(
                    "unknown profile `{target}` in {}",
                    cfg_path.display()
                ));
            };
            let is_active = cfg.active_profile.as_deref() == Some(target.as_str());
            let use_json = match format.as_deref() {
                Some("json") => true,
                Some("text") => false,
                _ => !io::stdout().is_terminal(),
            };
            if use_json {
                let mut out = String::from("{\"ok\":true,\"name\":");
                push_json_escaped(&mut out, &target);
                let _ = write!(&mut out, ",\"active\":{is_active}");
                if let Some(p) = prof.provider {
                    out.push_str(",\"provider\":");
                    push_json_escaped(&mut out, p.as_str());
                }
                if let Some(ref m) = prof.model {
                    out.push_str(",\"model\":");
                    push_json_escaped(&mut out, m);
                }
                if let Some(ref u) = prof.base_url {
                    out.push_str(",\"base_url\":");
                    push_json_escaped(&mut out, u);
                }
                if let Some(t) = prof.service_tier {
                    out.push_str(",\"service_tier\":");
                    push_json_escaped(&mut out, t.as_str());
                }
                if let Some(f) = prof.spot_fallback {
                    out.push_str(",\"spot_fallback\":");
                    push_json_escaped(&mut out, f.as_str());
                }
                if let Some(n) = prof.max_tokens {
                    let _ = write!(&mut out, ",\"max_tokens\":{n}");
                }
                if let Some(n) = prof.max_retries {
                    let _ = write!(&mut out, ",\"max_retries\":{n}");
                }
                if let Some(b) = prof.show_reasoning {
                    let _ = write!(&mut out, ",\"show_reasoning\":{b}");
                }
                if let Some(r) = prof.reasoning_effort {
                    out.push_str(",\"reasoning_effort\":");
                    push_json_escaped(&mut out, &r.as_config_string());
                }
                out.push('}');
                println!("{out}");
            } else {
                println!(
                    "Profile `{target}` (active={is_active}) in {}:",
                    cfg_path.display()
                );
                println!(
                    "  provider       = {}",
                    prof.provider.map_or("(inherit)", ProviderPreset::as_str)
                );
                println!(
                    "  model          = {}",
                    prof.model.as_deref().unwrap_or("(default)")
                );
                println!(
                    "  base_url       = {}",
                    prof.base_url.as_deref().unwrap_or("(default)")
                );
                if let Some(n) = prof.max_tokens {
                    println!("  max_tokens     = {n}");
                }
                if let Some(b) = prof.show_reasoning {
                    println!("  show_reasoning = {b}");
                }
                if let Some(r) = prof.reasoning_effort {
                    println!("  reasoning      = {}", r.as_config_string());
                }
            }
            Ok(())
        }
        ProfileCommand::Use { name } => {
            if !cfg.profiles.contains_key(&name) {
                return Err(format!(
                    "unknown profile `{name}` in {}",
                    cfg_path.display()
                ));
            }
            cfg.active_profile = Some(name.clone());
            config::save_config(cfg_path, &cfg)?;
            println!(
                "Activated profile `{name}` in {} (top-level defaults preserved).",
                cfg_path.display()
            );
            Ok(())
        }
        ProfileCommand::Set {
            name,
            provider,
            model,
            base_url,
            service_tier,
            spot_fallback,
            max_tokens,
            max_retries,
            show_reasoning,
            reasoning_effort,
        } => {
            let entry = cfg.profiles.entry(name.clone()).or_default();
            if let Some(v) = provider {
                entry.provider = Some(v);
            }
            if let Some(v) = model {
                entry.model = Some(v);
            }
            if let Some(v) = base_url {
                entry.base_url = Some(v);
            }
            if let Some(v) = service_tier {
                entry.service_tier = Some(v);
            }
            if let Some(v) = spot_fallback {
                entry.spot_fallback = Some(v);
            }
            if let Some(v) = max_tokens {
                entry.max_tokens = Some(v);
            }
            if let Some(v) = max_retries {
                entry.max_retries = Some(v);
            }
            if let Some(v) = show_reasoning {
                entry.show_reasoning = Some(v);
            }
            if let Some(v) = reasoning_effort {
                entry.reasoning_effort = Some(v);
            }
            config::save_config(cfg_path, &cfg)?;
            println!(
                "Saved profile `{name}` in {} (top-level defaults preserved).",
                cfg_path.display()
            );
            Ok(())
        }
        ProfileCommand::Remove { name } => {
            if cfg.profiles.remove(&name).is_none() {
                return Err(format!(
                    "unknown profile `{name}` in {}",
                    cfg_path.display()
                ));
            }
            if cfg.active_profile.as_deref() == Some(name.as_str()) {
                cfg.active_profile = None;
            }
            config::save_config(cfg_path, &cfg)?;
            println!("Removed profile `{name}` from {}.", cfg_path.display());
            Ok(())
        }
    }
}

fn dispatch_context(cmd: ContextCommand) -> Result<(), String> {
    match cmd {
        ContextCommand::Init { dir, initiative } => {
            let root = Path::new(dir.as_deref().unwrap_or("."));
            let created = scaffold_context_dir(root, initiative.as_deref())?;
            if created.is_empty() {
                println!(
                    "Context hierarchy already initialized under {}.",
                    root.join(".hexcore").display()
                );
            } else {
                println!(
                    "Initialized .hexcore hierarchy under {}:",
                    root.join(".hexcore").display()
                );
                for path in created {
                    println!("  {}", path.display());
                }
            }
            Ok(())
        }
        ContextCommand::Status { dir } => {
            let root = Path::new(dir.as_deref().unwrap_or("."));
            let Some(h) = ContextHierarchy::load_from_dir(root)? else {
                println!(
                    "No .hexcore/ hierarchy found under {} (run `hexcore context init`).",
                    root.display()
                );
                return Ok(());
            };
            println!("Context root: {}", h.context_root.display());
            println!(
                "  initiative     = {}",
                h.active_initiative.as_deref().unwrap_or("(default)")
            );
            println!(
                "  out_of_scope   = {}",
                if h.out_of_scope_prefixes.is_empty() {
                    String::from("(none)")
                } else {
                    h.out_of_scope_prefixes.join(", ")
                }
            );
            println!(
                "  allowed_paths  = {}",
                if h.allowed_paths.is_empty() {
                    String::from("(unrestricted)")
                } else {
                    h.allowed_paths.join(", ")
                }
            );
            if h.milestones.is_empty() {
                println!("  milestones     = (none)");
            } else {
                println!("  milestones:");
                for m in &h.milestones {
                    let mark = if m.completed { 'x' } else { ' ' };
                    println!("    [{mark}] {}: {} (`{}`)", m.id, m.description, m.command);
                }
                if let Some(next) = h.active_milestone() {
                    println!("  next_gate      = {} (`{}`)", next.id, next.command);
                } else {
                    println!("  next_gate      = (all complete)");
                }
            }
            match &h.handoff_markdown {
                Some(md) => {
                    let words = md.split_whitespace().count();
                    println!("  handoff        = {} ({words} words)", h.handoff_rel_path);
                    for line in md.lines().take(6) {
                        println!("    {line}");
                    }
                }
                None => println!("  handoff        = (none)"),
            }
            Ok(())
        }
    }
}

#[cfg(not(feature = "cloud-openai"))]
const CLOUD_OPENAI_DISABLED_MSG: &str = "cloud OpenAI-compatible HTTP transport is disabled in the zero-dependency sovereign build; pass `--acumen-socket <path>` or `--llm-fake`, or rebuild with `--features cloud-openai`";

#[cfg(feature = "cloud-openai")]
fn dispatch_models(opts: ModelsOptions) -> Result<(), String> {
    let saved = config::default_config_path()
        .and_then(|p| config::load_config(&p))
        .unwrap_or_default();
    let preset = opts
        .provider
        .or(saved.provider)
        .unwrap_or(ProviderPreset::Fireworks);
    let api_key = credentials::resolve_api_key(preset, false, false)?;
    let mut cfg = OpenAiCompatConfig::from_preset(preset, api_key);
    if let Some(url) = opts.base_url.or(saved.base_url) {
        cfg.base_url = url;
    }
    let adapter =
        OpenAiCompatAdapter::new(cfg).map_err(|err| format!("adapter init failed: {err:?}"))?;
    let models = adapter
        .list_models()
        .map_err(|err| format!("failed to list models: {err:?}"))?;

    let filter_lower = opts.filter.as_deref().map(str::to_ascii_lowercase);
    let mut shown = 0usize;
    for m in &models {
        if let Some(needle) = &filter_lower
            && !m.id.to_ascii_lowercase().contains(needle)
        {
            continue;
        }
        if let Some(ctx) = m.context_length {
            println!("{}  (ctx={ctx})", m.id);
        } else {
            println!("{}", m.id);
        }
        shown += 1;
    }
    eprintln!(
        "({shown} model(s) shown out of {} from {})",
        models.len(),
        preset.as_str()
    );
    Ok(())
}

#[cfg(not(feature = "cloud-openai"))]
fn dispatch_models(_opts: ModelsOptions) -> Result<(), String> {
    Err(String::from(CLOUD_OPENAI_DISABLED_MSG))
}

fn resolve_edit_posture(explicit: Option<EditPosture>, allow_write: bool) -> EditPosture {
    match explicit {
        Some(posture) => posture,
        None if allow_write => EditPosture::AutoWorkspace,
        None => EditPosture::AskEdits,
    }
}

fn emit_edit_posture_warning(posture: EditPosture) {
    if let Some(banner) = posture.warning_banner() {
        if io::stderr().is_terminal() {
            eprintln!(
                "\x1b[1;31m{banner}\nWARNING: NO_BARS mode enabled — full host filesystem, shell, and network access active without sandbox confinement!\x1b[0m"
            );
        } else {
            eprintln!(
                "{banner}\nWARNING: NO_BARS mode enabled — full host filesystem, shell, and network access active without sandbox confinement!"
            );
        }
    }
}

fn dispatch_run(opts: RunOptions, dialects: &DialectRegistry) -> Result<(), String> {
    let edit_posture = resolve_edit_posture(opts.edit_mode, opts.allow_write);
    let effective_allow_write = match edit_posture {
        EditPosture::ReadOnly => false,
        EditPosture::AskEdits => opts.allow_write,
        EditPosture::AutoWorkspace | EditPosture::NoBars => true,
    };
    let effective_allow_net = match edit_posture {
        EditPosture::ReadOnly => false,
        EditPosture::NoBars => true,
        EditPosture::AskEdits | EditPosture::AutoWorkspace => opts.allow_net,
    };
    let active_phase = opts.phase.unwrap_or_default();
    hexcore_runtime::knowledge_tools::set_process_allow_net(effective_allow_net);
    emit_edit_posture_warning(edit_posture);
    let saved = load_user_config_fail_closed(opts.profile.is_some())?;
    let effective = saved.resolve_effective(opts.profile.as_deref())?;

    let telemetry: Arc<dyn TelemetryPort> = if opts.no_fabric {
        Arc::new(NoopTelemetryPort)
    } else if let Some(sock) = resolve_spindle_socket(opts.fabric_socket.as_deref()) {
        match FabricSpindlePipeline::connect(&sock, "hexcore-run") {
            Ok(pipeline) => {
                eprintln!(
                    "FabricO11y telemetry active: hexcore-run -> {}",
                    pipeline.socket().display()
                );
                Arc::new(pipeline)
            }
            Err(err) => {
                if opts.fabric_socket.is_some() {
                    return Err(err);
                }
                eprintln!("FabricO11y unavailable (continuing without telemetry): {err}");
                Arc::new(NoopTelemetryPort)
            }
        }
    } else {
        Arc::new(NoopTelemetryPort)
    };

    let repos = resolve_repos_or_detect_vcs(&opts.repos, opts.confined_home)?;
    let toolbelt_profile = build_toolbelt_profile(
        opts.mode,
        opts.enable_forge,
        opts.allow_forge_write,
        opts.enable_cloud,
        opts.enable_planes,
        opts.enable_profiling,
    );
    let reasoning_effort =
        resolve_reasoning_effort(opts.reasoning_effort, effective.reasoning_effort)?;
    let resolved_tier = opts
        .service_tier
        .or(effective.service_tier)
        .unwrap_or(ServiceTier::Standard);
    let hierarchy = if opts.no_hierarchy {
        None
    } else {
        let cwd = env::current_dir().map_err(|e| format!("failed to read cwd: {e}"))?;
        ContextHierarchy::discover(opts.context_dir.as_deref().map(Path::new), &repos, &cwd)?
    };
    let max_tokens = opts.max_tokens.or(effective.max_tokens).unwrap_or(0);
    let show_reasoning = opts
        .show_reasoning
        .or(effective.show_reasoning)
        .unwrap_or(false);
    let system = resolve_grounded_system_prompt(
        opts.system.as_deref(),
        opts.mode,
        &repos,
        opts.improve.as_deref(),
        opts.max_turns,
        toolbelt_profile,
    );
    let effective_prompt = match &opts.improve {
        Some(target) => format!("{}\n\n{}", build_improve_prompt(target), opts.prompt),
        None => opts.prompt.clone(),
    };
    let limit_nusd = if opts.budget_usd.is_finite() && opts.budget_usd > 0.0 {
        (opts.budget_usd * 1_000_000_000.0) as u64
    } else {
        0
    };

    if opts.llm_fake {
        let mut fake = build_fake_run_adapter(&opts, &repos);
        let mut cfg = build_session_config(
            "cli-run",
            &system,
            &effective_prompt,
            "fake",
            "llm-fake",
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            true,
            dialects,
        );
        let _ = fake.set_reasoning_effort(reasoning_effort);
        cfg.set_service_tier(resolved_tier, true);
        cfg.reasoning_effort = reasoning_effort;
        cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        cfg.preapprove_forge_writes = opts.allow_forge_write;
        cfg.limit_nusd = limit_nusd;
        cfg.hierarchy = hierarchy;
        cfg.edit_posture = Some(edit_posture);
        cfg.engineering_phase = Some(active_phase);
        let mut router = ModelRouter::from_backend(&mut fake);
        let res = drive_and_render(&mut router, &cfg, &*telemetry, show_reasoning);
        let _ = telemetry.flush();
        return res;
    }

    if let Some(acumen_sock) = opts.acumen_socket {
        let model_id = opts
            .model
            .or(effective.model)
            .unwrap_or_else(|| String::from("acumen-local"));
        let mut client = AcumenClient::new(AcumenConfig {
            transport: AcumenTransportMode::UnixSocket {
                path: std::path::PathBuf::from(&acumen_sock),
                allow_ephemeral_dev: opts.allow_ephemeral_dev,
            },
            model_id: model_id.clone(),
            read_timeout_ms: 30_000,
        })
        .map_err(|err| format!("acumen UDS client init failed: {err:?}"))?;
        let mut session_cfg = build_session_config(
            "cli-run",
            &system,
            &effective_prompt,
            "acumen-uds",
            &model_id,
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            false,
            dialects,
        );
        let _ = client.set_reasoning_effort(reasoning_effort);
        session_cfg.set_service_tier(resolved_tier, false);
        session_cfg.reasoning_effort = reasoning_effort;
        session_cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            session_cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        session_cfg.preapprove_forge_writes = opts.allow_forge_write;
        session_cfg.limit_nusd = limit_nusd;
        session_cfg.hierarchy = hierarchy;
        session_cfg.edit_posture = Some(edit_posture);
        session_cfg.engineering_phase = Some(active_phase);
        let mut router = ModelRouter::from_backend(&mut client);
        let res = drive_and_render(&mut router, &session_cfg, &*telemetry, show_reasoning);
        let _ = telemetry.flush();
        return res;
    }

    let preset = opts
        .provider
        .or(effective.provider)
        .unwrap_or(ProviderPreset::Fireworks);

    if preset == ProviderPreset::Acumen {
        let endpoint = opts
            .base_url
            .or(effective.base_url)
            .unwrap_or_else(|| ProviderPreset::Acumen.default_base_url().to_owned());
        let model_id = opts
            .model
            .or(effective.model)
            .unwrap_or_else(|| ProviderPreset::Acumen.default_model().to_owned());
        let bearer_token = credentials::resolve_api_key(
            ProviderPreset::Acumen,
            opts.ask_key,
            opts.save_key,
        )?
        .ok_or_else(|| {
            String::from(
                "missing ACUMEN_API_KEY: set ACUMEN_API_KEY env or run `hexcore auth set acumen`",
            )
        })?;
        let mut client = AcumenClient::new(AcumenConfig {
            transport: AcumenTransportMode::AuthenticatedMeshHttp {
                endpoint: endpoint.clone(),
                bearer_token,
            },
            model_id: model_id.clone(),
            read_timeout_ms: 30_000,
        })
        .map_err(|err| format!("acumen mesh client init failed: {err:?}"))?;
        let mut session_cfg = build_session_config(
            "cli-run",
            &system,
            &effective_prompt,
            &endpoint,
            &model_id,
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            false,
            dialects,
        );
        let _ = client.set_reasoning_effort(reasoning_effort);
        session_cfg.set_service_tier(resolved_tier, false);
        session_cfg.reasoning_effort = reasoning_effort;
        session_cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            session_cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        session_cfg.preapprove_forge_writes = opts.allow_forge_write;
        session_cfg.limit_nusd = limit_nusd;
        session_cfg.hierarchy = hierarchy;
        session_cfg.edit_posture = Some(edit_posture);
        session_cfg.engineering_phase = Some(active_phase);
        let mut router = ModelRouter::from_backend(&mut client);
        let res = drive_and_render(&mut router, &session_cfg, &*telemetry, show_reasoning);
        let _ = telemetry.flush();
        return res;
    }

    #[cfg(feature = "cloud-openai")]
    {
        let api_key = credentials::resolve_api_key(preset, opts.ask_key, opts.save_key)?;
        let mut cfg = OpenAiCompatConfig::from_preset(preset, api_key);
        if let Some(url) = opts.base_url.or(effective.base_url) {
            cfg.base_url = url;
        }
        if let Some(model) = opts.model.or(effective.model) {
            cfg.model = model;
        }
        cfg.service_tier = resolved_tier;
        cfg.reasoning_effort = reasoning_effort;
        cfg.retry_policy = RetryPolicy {
            max_capacity_retries: opts.max_retries.or(effective.max_retries).unwrap_or(3),
            spot_fallback: opts
                .spot_fallback
                .or(effective.spot_fallback)
                .unwrap_or(SpotFallback::None),
            ..RetryPolicy::default()
        };
        let requested_model = cfg.model.clone();
        let provider_url = cfg.base_url.clone();

        let mut adapter =
            OpenAiCompatAdapter::new(cfg).map_err(|err| format!("adapter init failed: {err:?}"))?;
        let mut session_cfg = build_session_config(
            "cli-run",
            &system,
            &effective_prompt,
            &provider_url,
            &requested_model,
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            false,
            dialects,
        );
        session_cfg.set_service_tier(resolved_tier, false);
        session_cfg.reasoning_effort = reasoning_effort;
        session_cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            session_cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        session_cfg.preapprove_forge_writes = opts.allow_forge_write;
        session_cfg.limit_nusd = limit_nusd;
        session_cfg.hierarchy = hierarchy;
        session_cfg.edit_posture = Some(edit_posture);
        session_cfg.engineering_phase = Some(active_phase);

        let mut router = ModelRouter::from_backend(&mut adapter);
        let res = drive_and_render(&mut router, &session_cfg, &*telemetry, show_reasoning);
        let _ = telemetry.flush();

        if let Err(ref err_msg) = res
            && (err_msg.contains("status: 404") || err_msg.contains("status:404"))
            && let Ok(available) = adapter.list_models()
        {
            let suggestions = suggest_models(&requested_model, &available, 5);
            if !suggestions.is_empty() {
                eprintln!("Model `{requested_model}` not found. Closest available models:");
                for s in suggestions {
                    eprintln!("  {s}");
                }
                eprintln!("Tip: run `hexcore config set --model <id>` to save your default.");
            }
        }
        res
    }
    #[cfg(not(feature = "cloud-openai"))]
    {
        let _ = telemetry.flush();
        Err(String::from(CLOUD_OPENAI_DISABLED_MSG))
    }
}

fn build_fake_run_adapter(
    opts: &RunOptions,
    repos: &BTreeMap<String, std::path::PathBuf>,
) -> FakeLlmAdapter {
    let mut fake = FakeLlmAdapter::new(16);
    if !repos.is_empty() && opts.max_turns > 1 {
        let first_alias = repos.keys().next().map(String::as_str).unwrap_or("repo");
        fake.push_script(FakeTurnScript::reasoning_with_tools(
            "Listing workspace files via find_files.",
            None,
            vec![FakeToolCall {
                call_id: String::from("fake_find_0"),
                tool_name: String::from("find_files"),
                args_json: format!("{{\"repo\":\"{first_alias}\",\"glob\":\"*\",\"max_hits\":10}}"),
            }],
        ));
    }
    fake.push_script(FakeTurnScript::text(format!(
        "[hexcore llm-fake] echoed prompt: {}",
        opts.prompt
    )));
    fake
}

fn drive_and_render(
    router: &mut ModelRouter<'_>,
    cfg: &SessionConfig,
    telemetry: &dyn TelemetryPort,
    show_reasoning: bool,
) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let mut printed_visible = false;
    let mut printed_reasoning = false;
    let spent_nusd = AtomicU64::new(0);

    let outcome = SessionDriver::run(
        router,
        cfg,
        &spent_nusd,
        telemetry,
        None,
        Some(&mut |delta: &ModelStreamDelta| {
            match delta {
                ModelStreamDelta::ReasoningDelta(text) => {
                    if show_reasoning {
                        if !printed_reasoning {
                            let _ = write!(stderr, "[reasoning] ");
                            printed_reasoning = true;
                        }
                        let _ = write!(stderr, "{text}");
                        let _ = stderr.flush();
                    }
                }
                ModelStreamDelta::VisibleTextDelta(text) => {
                    if printed_reasoning && !printed_visible {
                        let _ = writeln!(stderr);
                    }
                    let _ = write!(stdout, "{text}");
                    let _ = stdout.flush();
                    printed_visible = true;
                }
                ModelStreamDelta::ToolCallFragment {
                    index,
                    call_id,
                    tool_name,
                    json_args_fragment,
                } => {
                    let _ = writeln!(
                        stderr,
                        "\n[tool_call #{index} id={call_id} name={tool_name}] {json_args_fragment}"
                    );
                }
                ModelStreamDelta::MoeEscalate(sig) => {
                    let _ = writeln!(
                        stderr,
                        "\n[moe_escalate] layer={} score_bps={} band={} posture={} target={}",
                        sig.layer,
                        sig.score_bps,
                        sig.band.as_str(),
                        sig.posture.as_str(),
                        sig.recommended_model
                    );
                }
                ModelStreamDelta::TurnSealed(receipt) => {
                    if printed_visible {
                        let _ = writeln!(stdout);
                    }
                    let _ = writeln!(
                        stderr,
                        "[usage] input={} cached={} output={} reasoning={} cache_hit_bytes={} stop={}",
                        receipt.usage.billed_input,
                        receipt.usage.cached_read,
                        receipt.usage.billed_output,
                        receipt.usage.reasoning_tokens,
                        receipt.cache_hit_bytes,
                        match &receipt.output {
                            StopReason::EndTurn => "EndTurn",
                            StopReason::ToolUse => "ToolUse",
                            StopReason::MaxTokens => "MaxTokens",
                            StopReason::UserAborted => "UserAborted",
                            StopReason::Fault(_) => "Fault",
                        }
                    );
                }
                ModelStreamDelta::StreamTiming {
                    stream_ns,
                    sse_frames,
                    ..
                } => {
                    if !printed_visible && !show_reasoning && *stream_ns >= 10_000_000_000 {
                        let _ = writeln!(
                            stderr,
                            "[heartbeat] elapsed={:.1}s frames={sse_frames}",
                            *stream_ns as f64 / 1_000_000_000.0
                        );
                    }
                }
                ModelStreamDelta::UsageTelemetry { .. } | ModelStreamDelta::Terminal(_) => {}
            }
            Ok(())
        }),
    );

    if printed_visible {
        let _ = writeln!(stdout);
    }
    if let Some(err) = outcome.error {
        return Err(err);
    }
    Ok(())
}

fn dispatch_tui(opts: TuiOptions, dialects: &DialectRegistry) -> Result<(), String> {
    dispatch_interactive_surface(opts, None, dialects)
}

fn dispatch_daemon(dopts: DaemonOptions, dialects: &DialectRegistry) -> Result<(), String> {
    let bind = dopts.bind_addr;
    let sock = dopts.socket_path;
    let req_auth = dopts.require_loopback_auth;
    dispatch_interactive_surface(
        dopts.tui,
        Some((bind.as_str(), sock.as_deref(), req_auth)),
        dialects,
    )
}

fn dispatch_interactive_surface(
    opts: TuiOptions,
    daemon_bind: Option<(&str, Option<&str>, bool)>,
    dialects: &DialectRegistry,
) -> Result<(), String> {
    let edit_posture = resolve_edit_posture(opts.edit_mode, opts.allow_write);
    let effective_allow_write = match edit_posture {
        EditPosture::ReadOnly => false,
        EditPosture::AskEdits => opts.allow_write,
        EditPosture::AutoWorkspace | EditPosture::NoBars => true,
    };
    let effective_allow_net = match edit_posture {
        EditPosture::ReadOnly => false,
        EditPosture::NoBars => true,
        EditPosture::AskEdits | EditPosture::AutoWorkspace => opts.allow_net,
    };
    let active_phase = opts.phase.unwrap_or_default();
    let wal_dir = default_sessions_wal_dir();
    hexcore_runtime::knowledge_tools::set_process_allow_net(effective_allow_net);
    emit_edit_posture_warning(edit_posture);
    let saved = load_user_config_fail_closed(opts.profile.is_some())?;
    let effective = saved.resolve_effective(opts.profile.as_deref())?;

    let spindle_app = if daemon_bind.is_some() {
        "hexcore-daemon"
    } else {
        "hexcore-tui"
    };
    let telemetry: Arc<dyn TelemetryPort> = if opts.no_fabric {
        Arc::new(NoopTelemetryPort)
    } else if let Some(sock) = resolve_spindle_socket(opts.fabric_socket.as_deref()) {
        match FabricSpindlePipeline::connect(&sock, spindle_app) {
            Ok(pipeline) => Arc::new(pipeline),
            Err(err) => {
                if opts.fabric_socket.is_some() {
                    return Err(err);
                }
                Arc::new(NoopTelemetryPort)
            }
        }
    } else {
        Arc::new(NoopTelemetryPort)
    };

    let repos = resolve_repos_or_detect_vcs(&opts.repos, opts.confined_home)?;
    let toolbelt_profile = build_toolbelt_profile(
        opts.mode,
        opts.enable_forge,
        opts.allow_forge_write,
        opts.enable_cloud,
        opts.enable_planes,
        opts.enable_profiling,
    );
    let reasoning_effort =
        resolve_reasoning_effort(opts.reasoning_effort, effective.reasoning_effort)?;
    let resolved_tier = opts
        .service_tier
        .or(effective.service_tier)
        .unwrap_or(ServiceTier::Standard);
    let hierarchy = if opts.no_hierarchy {
        None
    } else {
        let cwd = env::current_dir().map_err(|e| format!("failed to read cwd: {e}"))?;
        ContextHierarchy::discover(opts.context_dir.as_deref().map(Path::new), &repos, &cwd)?
    };
    let max_tokens = opts.max_tokens.or(effective.max_tokens).unwrap_or(0);
    let show_reasoning = opts
        .show_reasoning
        .or(effective.show_reasoning)
        .unwrap_or(false);
    let system = resolve_grounded_system_prompt(
        opts.system.as_deref(),
        opts.mode,
        &repos,
        opts.improve.as_deref(),
        opts.max_turns,
        toolbelt_profile,
    );
    let initial_ui_mode = resolve_initial_tui_mode(opts.mode, &repos);
    let workspace_files = collect_autocomplete_files_for_surface(&repos);
    let limit_nusd = if opts.budget_usd.is_finite() && opts.budget_usd > 0.0 {
        (opts.budget_usd * 1_000_000_000.0) as u64
    } else {
        0
    };
    let posture_label = edit_posture.tui_label().to_owned();

    let work_item_id = WorkItemId(1);
    let channel = SurfaceChannel::new(work_item_id, 64, 512);
    let spent_nusd = AtomicU64::new(0);

    if opts.llm_fake {
        let mut fake = FakeLlmAdapter::new(32);
        for idx in 1..=32u32 {
            fake.push_script(FakeTurnScript::text(format!(
                "[hexcore interactive llm-fake] response #{idx}"
            )));
        }
        let mut session_cfg = build_session_config(
            spindle_app,
            &system,
            "",
            "fake",
            "llm-fake",
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            true,
            dialects,
        );
        session_cfg.interactive_confirm = true;
        session_cfg.set_service_tier(resolved_tier, opts.llm_fake);
        session_cfg.reasoning_effort = reasoning_effort;
        session_cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            session_cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        session_cfg.preapprove_forge_writes = opts.allow_forge_write;
        session_cfg.limit_nusd = limit_nusd;
        session_cfg.hierarchy = hierarchy;
        session_cfg.edit_posture = Some(edit_posture);
        session_cfg.engineering_phase = Some(active_phase);
        session_cfg.wal_dir = wal_dir.clone();

        let res = if let Some((bind_addr, sock_path, req_auth)) = daemon_bind {
            surfaces::run_resident_daemon(
                bind_addr,
                sock_path,
                req_auth,
                "llm-fake",
                "fake",
                &posture_label,
                &session_cfg,
                &spent_nusd,
                &*telemetry,
                &mut fake,
            )
        } else {
            let tui_cfg = TuiConfig {
                work_item_id: work_item_id.0,
                provider_label: String::from("fake"),
                model_label: String::from("llm-fake"),
                posture_label,
                show_reasoning,
            };
            run_tui_with_worker(
                &channel,
                tui_cfg,
                initial_ui_mode,
                workspace_files,
                &session_cfg,
                &spent_nusd,
                &*telemetry,
                &mut fake,
            )
        };
        let _ = telemetry.flush();
        return res;
    }

    if let Some(acumen_sock) = opts.acumen_socket {
        let model_id = opts
            .model
            .or(effective.model)
            .unwrap_or_else(|| String::from("acumen-local"));
        let mut client = AcumenClient::new(AcumenConfig {
            transport: AcumenTransportMode::UnixSocket {
                path: std::path::PathBuf::from(&acumen_sock),
                allow_ephemeral_dev: opts.allow_ephemeral_dev,
            },
            model_id: model_id.clone(),
            read_timeout_ms: 30_000,
        })
        .map_err(|err| format!("acumen UDS client init failed: {err:?}"))?;
        let mut session_cfg = build_session_config(
            "cli-tui",
            &system,
            "",
            "acumen-uds",
            &model_id,
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            false,
            dialects,
        );
        session_cfg.interactive_confirm = true;
        session_cfg.set_service_tier(resolved_tier, opts.llm_fake);
        session_cfg.reasoning_effort = reasoning_effort;
        session_cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            session_cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        session_cfg.preapprove_forge_writes = opts.allow_forge_write;
        session_cfg.limit_nusd = limit_nusd;
        session_cfg.hierarchy = hierarchy;
        session_cfg.edit_posture = Some(edit_posture);
        session_cfg.engineering_phase = Some(active_phase);
        session_cfg.wal_dir = wal_dir.clone();
        let tui_cfg = TuiConfig {
            work_item_id: work_item_id.0,
            provider_label: String::from("acumen-uds"),
            model_label: model_id,
            posture_label,
            show_reasoning,
        };
        let res = run_tui_with_worker(
            &channel,
            tui_cfg,
            initial_ui_mode,
            workspace_files,
            &session_cfg,
            &spent_nusd,
            &*telemetry,
            &mut client,
        );
        let _ = telemetry.flush();
        return res;
    }

    let preset = opts
        .provider
        .or(effective.provider)
        .unwrap_or(ProviderPreset::Fireworks);

    if preset == ProviderPreset::Acumen {
        let endpoint = opts
            .base_url
            .or(effective.base_url)
            .unwrap_or_else(|| ProviderPreset::Acumen.default_base_url().to_owned());
        let model_id = opts
            .model
            .or(effective.model)
            .unwrap_or_else(|| ProviderPreset::Acumen.default_model().to_owned());
        let bearer_token = credentials::resolve_api_key(
            ProviderPreset::Acumen,
            opts.ask_key,
            opts.save_key,
        )?
        .ok_or_else(|| {
            String::from(
                "missing ACUMEN_API_KEY: set ACUMEN_API_KEY env or run `hexcore auth set acumen`",
            )
        })?;
        let mut client = AcumenClient::new(AcumenConfig {
            transport: AcumenTransportMode::AuthenticatedMeshHttp {
                endpoint: endpoint.clone(),
                bearer_token,
            },
            model_id: model_id.clone(),
            read_timeout_ms: 30_000,
        })
        .map_err(|err| format!("acumen mesh client init failed: {err:?}"))?;
        let mut session_cfg = build_session_config(
            spindle_app,
            &system,
            "",
            &endpoint,
            &model_id,
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            false,
            dialects,
        );
        session_cfg.interactive_confirm = true;
        session_cfg.set_service_tier(resolved_tier, opts.llm_fake);
        session_cfg.reasoning_effort = reasoning_effort;
        session_cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            session_cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        session_cfg.preapprove_forge_writes = opts.allow_forge_write;
        session_cfg.limit_nusd = limit_nusd;
        session_cfg.hierarchy = hierarchy;
        session_cfg.edit_posture = Some(edit_posture);
        session_cfg.engineering_phase = Some(active_phase);
        session_cfg.wal_dir = wal_dir.clone();
        let res = if let Some((bind_addr, sock_path, req_auth)) = daemon_bind {
            surfaces::run_resident_daemon(
                bind_addr,
                sock_path,
                req_auth,
                &model_id,
                "acumen",
                &posture_label,
                &session_cfg,
                &spent_nusd,
                &*telemetry,
                &mut client,
            )
        } else {
            let tui_cfg = TuiConfig {
                work_item_id: work_item_id.0,
                provider_label: String::from("acumen"),
                model_label: model_id,
                posture_label,
                show_reasoning,
            };
            run_tui_with_worker(
                &channel,
                tui_cfg,
                initial_ui_mode,
                workspace_files,
                &session_cfg,
                &spent_nusd,
                &*telemetry,
                &mut client,
            )
        };
        let _ = telemetry.flush();
        return res;
    }

    #[cfg(feature = "cloud-openai")]
    {
        let api_key = credentials::resolve_api_key(preset, opts.ask_key, opts.save_key)?;
        let mut cfg = OpenAiCompatConfig::from_preset(preset, api_key);
        if let Some(url) = opts.base_url.or(effective.base_url) {
            cfg.base_url = url;
        }
        if let Some(model) = opts.model.or(effective.model) {
            cfg.model = model;
        }
        cfg.service_tier = resolved_tier;
        cfg.reasoning_effort = reasoning_effort;
        cfg.retry_policy = RetryPolicy {
            max_capacity_retries: opts.max_retries.or(effective.max_retries).unwrap_or(3),
            spot_fallback: opts
                .spot_fallback
                .or(effective.spot_fallback)
                .unwrap_or(SpotFallback::None),
            ..RetryPolicy::default()
        };
        let requested_model = cfg.model.clone();
        let provider_url = cfg.base_url.clone();

        let mut adapter =
            OpenAiCompatAdapter::new(cfg).map_err(|err| format!("adapter init failed: {err:?}"))?;
        let mut session_cfg = build_session_config(
            spindle_app,
            &system,
            "",
            &provider_url,
            &requested_model,
            opts.max_turns,
            max_tokens,
            repos,
            effective_allow_write,
            false,
            dialects,
        );
        session_cfg.interactive_confirm = true;
        session_cfg.set_service_tier(resolved_tier, false);
        session_cfg.reasoning_effort = reasoning_effort;
        session_cfg.toolbelt_profile = toolbelt_profile;
        if opts.mode.unwrap_or_default() == OperatingPosture::Chat {
            session_cfg.neurosymbolic_arm = NeurosymbolicArm::RELATIONAL_BLACKBOARD;
        }
        session_cfg.preapprove_forge_writes = opts.allow_forge_write;
        session_cfg.limit_nusd = limit_nusd;
        session_cfg.hierarchy = hierarchy;
        session_cfg.edit_posture = Some(edit_posture);
        session_cfg.engineering_phase = Some(active_phase);
        session_cfg.wal_dir = wal_dir;

        let res = if let Some((bind_addr, sock_path, req_auth)) = daemon_bind {
            surfaces::run_resident_daemon(
                bind_addr,
                sock_path,
                req_auth,
                &requested_model,
                preset.as_str(),
                &posture_label,
                &session_cfg,
                &spent_nusd,
                &*telemetry,
                &mut adapter,
            )
        } else {
            let tui_cfg = TuiConfig {
                work_item_id: work_item_id.0,
                provider_label: preset.as_str().to_owned(),
                model_label: requested_model,
                posture_label,
                show_reasoning,
            };
            run_tui_with_worker(
                &channel,
                tui_cfg,
                initial_ui_mode,
                workspace_files,
                &session_cfg,
                &spent_nusd,
                &*telemetry,
                &mut adapter,
            )
        };
        let _ = telemetry.flush();
        res
    }
    #[cfg(not(feature = "cloud-openai"))]
    {
        let _ = daemon_bind;
        let _ = spindle_app;
        let _ = telemetry.flush();
        Err(String::from(CLOUD_OPENAI_DISABLED_MSG))
    }
}

#[allow(clippy::too_many_arguments)]
fn run_tui_with_worker<M>(
    channel: &SurfaceChannel,
    tui_cfg: TuiConfig,
    initial_mode: hexcore_surface_tui::OperatingMode,
    workspace_files: Vec<String>,
    session_cfg: &SessionConfig,
    spent_nusd: &AtomicU64,
    telemetry: &dyn TelemetryPort,
    model_port: &mut M,
) -> Result<(), String>
where
    M: hexcore_ports::model::ModelBackendPort + Send,
{
    let mut ui_result = Ok(());
    let initial_phase = session_cfg
        .engineering_phase
        .unwrap_or_default()
        .as_str()
        .to_owned();
    thread::scope(|scope| {
        let _shutdown = channel.shutdown_guard();
        let worker_chan = channel.clone();
        scope.spawn(move || {
            let mut router = ModelRouter::from_backend(model_port);
            InteractiveSurfaceDriver::run_loop(
                &worker_chan,
                &mut router,
                session_cfg,
                spent_nusd,
                telemetry,
            );
        });

        let mut sub_handle = channel.clone();
        let mut evt_handle = channel.clone();
        ui_result = hexcore_surface_tui::run_tui_with_hooks(
            tui_cfg,
            workspace_files,
            initial_mode,
            &initial_phase,
            &mut sub_handle,
            &mut evt_handle,
        )
        .map_err(|e| format!("terminal UI error: {e}"));
    });
    ui_result
}
fn dispatch_unimplemented_surface(mode: CliMode) -> ExitCode {
    let label = match mode {
        CliMode::Rpc => "rpc",
        CliMode::Mcp => "mcp",
        CliMode::Ci { .. } => "ci",
        _ => "surface",
    };
    eprintln!(
        "hexcore error: driving surface `{label}` is not yet wired (`not_run`); use `hexcore run` or `hexcore tui`"
    );
    ExitCode::from(2)
}

#[cfg(test)]
mod tests {
    use hexcore_runtime::mode_system_prompt;

    use super::*;

    #[test]
    fn unimplemented_surface_fails_closed_and_fake_run_routes_via_runtime() {
        assert_eq!(
            dispatch_unimplemented_surface(CliMode::Rpc),
            ExitCode::from(2)
        );
        assert_eq!(
            dispatch_unimplemented_surface(CliMode::Mcp),
            ExitCode::from(2)
        );

        let dialects = build_default_dialect_registry();
        dispatch_run(
            RunOptions {
                prompt: String::from("test single-brain cli"),
                llm_fake: true,
                profile: None,
                provider: None,
                base_url: None,
                model: None,
                service_tier: None,
                spot_fallback: None,
                max_retries: None,
                system: None,
                max_tokens: Some(64),
                ask_key: false,
                save_key: false,
                show_reasoning: Some(false),
                repos: Vec::new(),
                max_turns: 4,
                allow_write: false,
                allow_net: false,
                edit_mode: None,
                phase: None,
                budget_usd: 1.00,
                fabric_socket: None,
                acumen_socket: None,
                allow_ephemeral_dev: false,
                no_fabric: true,
                context_dir: None,
                no_hierarchy: true,
                mode: None,
                improve: None,
                reasoning_effort: None,
                confined_home: false,
                enable_forge: false,
                allow_forge_write: false,
                enable_cloud: false,
                enable_planes: false,
                enable_profiling: false,
            },
            &dialects,
        )
        .expect("llm-fake run succeeds via hexcore-runtime");

        let tmp = std::env::temp_dir().join(format!("hexcore-cli-repo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        fs::write(tmp.join("README.md"), "# Sample\n").expect("write");
        dispatch_run(
            RunOptions {
                prompt: String::from("inspect sample repo"),
                llm_fake: true,
                profile: None,
                provider: None,
                base_url: None,
                model: None,
                service_tier: None,
                spot_fallback: None,
                max_retries: None,
                system: None,
                max_tokens: Some(64),
                ask_key: false,
                save_key: false,
                show_reasoning: Some(false),
                repos: vec![(String::from("sample"), tmp.to_string_lossy().into_owned())],
                max_turns: 4,
                allow_write: false,
                allow_net: false,
                edit_mode: None,
                phase: None,
                budget_usd: 1.00,
                fabric_socket: None,
                acumen_socket: None,
                allow_ephemeral_dev: false,
                no_fabric: true,
                context_dir: None,
                no_hierarchy: true,
                mode: None,
                improve: None,
                reasoning_effort: None,
                confined_home: false,
                enable_forge: false,
                allow_forge_write: false,
                enable_cloud: false,
                enable_planes: false,
                enable_profiling: false,
            },
            &dialects,
        )
        .expect("llm-fake grounded run succeeds via hexcore-runtime");

        dispatch_context(ContextCommand::Init {
            dir: Some(tmp.to_string_lossy().into_owned()),
            initiative: Some(String::from("demo")),
        })
        .expect("context init");
        dispatch_context(ContextCommand::Status {
            dir: Some(tmp.to_string_lossy().into_owned()),
        })
        .expect("context status");
        dispatch_run(
            RunOptions {
                prompt: String::from("run with hierarchy"),
                llm_fake: true,
                profile: None,
                provider: None,
                base_url: None,
                model: None,
                service_tier: None,
                spot_fallback: None,
                max_retries: None,
                system: None,
                max_tokens: Some(64),
                ask_key: false,
                save_key: false,
                show_reasoning: Some(false),
                repos: Vec::new(),
                max_turns: 2,
                allow_write: false,
                allow_net: false,
                edit_mode: None,
                phase: None,
                budget_usd: 1.00,
                fabric_socket: None,
                acumen_socket: None,
                allow_ephemeral_dev: false,
                no_fabric: true,
                context_dir: Some(tmp.to_string_lossy().into_owned()),
                no_hierarchy: false,
                mode: None,
                improve: None,
                reasoning_effort: None,
                confined_home: false,
                enable_forge: false,
                allow_forge_write: false,
                enable_cloud: false,
                enable_planes: false,
                enable_profiling: false,
            },
            &dialects,
        )
        .expect("llm-fake hierarchy run succeeds");
        assert!(tmp.join(".hexcore/state/session_handoff.md").is_file());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cli_composition_root_registers_outer_qwen4_dialect_adapter() {
        let registry = build_default_dialect_registry();
        let dialect = registry.resolve_dialect("local-acumen", "Qwen/Qwen4-35B-A3B");
        assert_eq!(dialect.family_id, "qwen4");
        assert_eq!(registry.usable_input_tokens("Qwen/Qwen4-35B-A3B"), 983_040);
        let extracted = registry
            .extract_tool_args(
                "Qwen/Qwen4-35B-A3B",
                "<tool_call><function=nomos_ctl_budget><parameter=db_path>/var/lib/nomos/offload.sqlite3</parameter></function></tool_call>",
                "db_path",
            )
            .expect("extract via outer dialect adapter");
        assert!(extracted.contains("/var/lib/nomos/offload.sqlite3"));

        let lfm_dialect = registry.resolve_dialect("local-acumen", "lfm2.5-8b-a1b");
        assert_eq!(lfm_dialect.family_id, "lfm");
        let lfm_extracted = registry
            .extract_tool_args(
                "lfm2.5-8b-a1b",
                r#"<|tool_call_start|>[nomos_ctl_budget(db_path="/var/lib/nomos/offload.sqlite3")]<|tool_call_end|>"#,
                "db_path",
            )
            .expect("extract via outer LFM dialect adapter");
        assert!(lfm_extracted.contains("/var/lib/nomos/offload.sqlite3"));
    }

    #[test]
    fn cli_session_config_applies_registered_qwen4_and_lfm_dialects() {
        use hexcore_ports::model::{ReasoningWireMode, ToolCallPrior};

        let dialects = build_default_dialect_registry();

        let qwen4_cfg = build_session_config(
            "cli-run",
            &mode_system_prompt(OperatingPosture::Engineer, None),
            "verify dialect",
            "acumen-uds",
            "Qwen/Qwen4-35B-A3B",
            4,
            1024,
            BTreeMap::new(),
            false,
            false,
            &dialects,
        );
        assert_eq!(qwen4_cfg.dialect.family_id, "qwen4");
        assert_eq!(
            qwen4_cfg.dialect.reasoning_wire_mode,
            ReasoningWireMode::SeparateField("reasoning_content")
        );
        assert_eq!(qwen4_cfg.usable_input_tokens, 983_040);

        let lfm_cfg = build_session_config(
            "hexcore-daemon",
            &mode_system_prompt(OperatingPosture::Chat, None),
            "",
            "acumen-uds",
            "lfm2.5-8b-a1b",
            4,
            512,
            BTreeMap::new(),
            false,
            false,
            &dialects,
        );
        assert_eq!(lfm_cfg.dialect.family_id, "lfm");
        assert_eq!(
            lfm_cfg.dialect.reasoning_wire_mode,
            ReasoningWireMode::SeparateField("reasoning_content")
        );
        assert_eq!(lfm_cfg.dialect.tool_call_prior, ToolCallPrior::SerialPrior);
        assert_eq!(lfm_cfg.usable_input_tokens, 28_672);

        let fake_cfg = build_session_config(
            "cli-run",
            &mode_system_prompt(OperatingPosture::Chat, None),
            "fake",
            "fake",
            "Qwen/Qwen4-35B-A3B",
            4,
            64,
            BTreeMap::new(),
            false,
            true,
            &dialects,
        );
        assert_eq!(fake_cfg.dialect.family_id, "generic");
    }

    #[test]
    fn cli_edit_posture_resolution_and_nobars_label() {
        assert_eq!(resolve_edit_posture(None, false), EditPosture::AskEdits);
        assert_eq!(resolve_edit_posture(None, true), EditPosture::AutoWorkspace);
        assert_eq!(
            resolve_edit_posture(Some(EditPosture::ReadOnly), true),
            EditPosture::ReadOnly
        );
        assert_eq!(
            resolve_edit_posture(Some(EditPosture::NoBars), false),
            EditPosture::NoBars
        );
        assert_eq!(EditPosture::NoBars.tui_label(), "NO_BARS (FULL HOST)");
        assert_eq!(
            EditPosture::NoBars.warning_banner(),
            Some("⚠ NO_BARS · FULL HOST ACCESS")
        );
    }
}
