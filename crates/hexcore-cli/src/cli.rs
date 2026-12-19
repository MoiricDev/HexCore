//! CLI argument parsing and environment allowlist filtering for `hexcore`.

use hexcore_ports::containment::EditPosture;
use hexcore_ports::provider::{ProviderPreset, ReasoningEffort, ServiceTier, SpotFallback};
use hexcore_runtime::{EngineeringPhase, OperatingPosture};

use crate::config::validate_profile_name;

/// Parsed CLI command action.
#[derive(Debug, Clone, PartialEq)]
pub enum CliAction {
    Help,
    Version,
    Execute(CliMode),
}

/// Credential management subcommands (`hexcore auth ...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCommand {
    Set { provider: ProviderPreset },
    Status,
    Clear { provider: ProviderPreset },
}

/// Named profile subcommands (`hexcore config profile <list|show|use|set|remove>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileCommand {
    List {
        format: Option<String>,
    },
    Show {
        name: Option<String>,
        format: Option<String>,
    },
    Use {
        name: String,
    },
    Set {
        name: String,
        provider: Option<ProviderPreset>,
        model: Option<String>,
        base_url: Option<String>,
        service_tier: Option<ServiceTier>,
        spot_fallback: Option<SpotFallback>,
        max_tokens: Option<u32>,
        max_retries: Option<u32>,
        show_reasoning: Option<bool>,
        reasoning_effort: Option<ReasoningEffort>,
    },
    Remove {
        name: String,
    },
}

/// Persistent default config subcommands (`hexcore config ...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigCommand {
    Show,
    Clear,
    Set {
        provider: Option<ProviderPreset>,
        model: Option<String>,
        base_url: Option<String>,
        service_tier: Option<ServiceTier>,
        spot_fallback: Option<SpotFallback>,
        max_tokens: Option<u32>,
        max_retries: Option<u32>,
        show_reasoning: Option<bool>,
        reasoning_effort: Option<ReasoningEffort>,
    },
    Profile(ProfileCommand),
}

/// Model discovery options (`hexcore models ...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelsOptions {
    pub provider: Option<ProviderPreset>,
    pub base_url: Option<String>,
    pub filter: Option<String>,
}

/// Context hierarchy management subcommands (`hexcore context ...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextCommand {
    Init {
        dir: Option<String>,
        initiative: Option<String>,
    },
    Status {
        dir: Option<String>,
    },
}

/// Confined agent home management subcommands (`hexcore home <init|status|bootstrap-spec>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HomeCommand {
    Init { dir: Option<String> },
    Status { dir: Option<String> },
    BootstrapSpec { dir: Option<String> },
}

/// Options for `hexcore run` (or shorthand `hexcore "<prompt>"`).
#[derive(Debug, Clone, PartialEq)]
pub struct RunOptions {
    pub prompt: String,
    pub llm_fake: bool,
    pub profile: Option<String>,
    pub provider: Option<ProviderPreset>,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub service_tier: Option<ServiceTier>,
    pub spot_fallback: Option<SpotFallback>,
    pub max_retries: Option<u32>,
    pub system: Option<String>,
    pub max_tokens: Option<u32>,
    pub ask_key: bool,
    pub save_key: bool,
    pub show_reasoning: Option<bool>,
    pub repos: Vec<(String, String)>,
    pub max_turns: usize,
    pub allow_write: bool,
    pub allow_net: bool,
    pub edit_mode: Option<EditPosture>,
    pub phase: Option<EngineeringPhase>,
    pub budget_usd: f64,
    pub fabric_socket: Option<String>,
    pub acumen_socket: Option<String>,
    pub allow_ephemeral_dev: bool,
    pub no_fabric: bool,
    pub context_dir: Option<String>,
    pub no_hierarchy: bool,
    pub mode: Option<OperatingPosture>,
    pub improve: Option<String>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub confined_home: bool,
    pub enable_forge: bool,
    pub allow_forge_write: bool,
    pub enable_cloud: bool,
    pub enable_planes: bool,
    pub enable_profiling: bool,
}

/// Options for interactive multi-turn `hexcore tui` (or bare `hexcore`).
#[derive(Debug, Clone, PartialEq)]
pub struct TuiOptions {
    pub llm_fake: bool,
    pub profile: Option<String>,
    pub provider: Option<ProviderPreset>,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub service_tier: Option<ServiceTier>,
    pub spot_fallback: Option<SpotFallback>,
    pub max_retries: Option<u32>,
    pub system: Option<String>,
    pub max_tokens: Option<u32>,
    pub ask_key: bool,
    pub save_key: bool,
    pub show_reasoning: Option<bool>,
    pub repos: Vec<(String, String)>,
    pub max_turns: usize,
    pub allow_write: bool,
    pub allow_net: bool,
    pub edit_mode: Option<EditPosture>,
    pub phase: Option<EngineeringPhase>,
    pub budget_usd: f64,
    pub fabric_socket: Option<String>,
    pub acumen_socket: Option<String>,
    pub allow_ephemeral_dev: bool,
    pub no_fabric: bool,
    pub context_dir: Option<String>,
    pub no_hierarchy: bool,
    pub mode: Option<OperatingPosture>,
    pub improve: Option<String>,
    pub reasoning_effort: Option<ReasoningEffort>,
    pub confined_home: bool,
    pub enable_forge: bool,
    pub allow_forge_write: bool,
    pub enable_cloud: bool,
    pub enable_planes: bool,
    pub enable_profiling: bool,
}

impl Default for TuiOptions {
    fn default() -> Self {
        Self {
            llm_fake: false,
            profile: None,
            provider: None,
            base_url: None,
            model: None,
            service_tier: None,
            spot_fallback: None,
            max_retries: None,
            system: None,
            max_tokens: None,
            ask_key: false,
            save_key: false,
            show_reasoning: None,
            repos: Vec::new(),
            max_turns: 51,
            allow_write: false,
            allow_net: false,
            edit_mode: None,
            phase: None,
            budget_usd: 1.00,
            fabric_socket: None,
            acumen_socket: None,
            allow_ephemeral_dev: false,
            no_fabric: false,
            context_dir: None,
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
        }
    }
}

/// Options for resident `hexcore daemon` (`UnixListener` `0600` + HTTP/1.1 SSE + Embedded PWA).
#[derive(Debug, Clone, PartialEq)]
pub struct DaemonOptions {
    pub bind_addr: String,
    pub socket_path: Option<String>,
    pub require_loopback_auth: bool,
    pub tui: TuiOptions,
}

impl Default for DaemonOptions {
    fn default() -> Self {
        Self {
            bind_addr: String::from("127.0.0.1:7420"),
            socket_path: None,
            require_loopback_auth: false,
            tui: TuiOptions::default(),
        }
    }
}

/// Options for `hexcore wave8-eval --exp s1|s2|s3 ...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wave8EvalCliOptions {
    pub exp: String,
    pub acumen_socket: Option<String>,
    pub dev_url: Option<String>,
    pub spindle_socket: Option<String>,
    pub e20v1: Option<String>,
    pub out: String,
    pub model: Option<String>,
    pub base_sha256: Option<String>,
    pub tier_sha256: Option<String>,
    pub max_cases: usize,
    pub allow_ephemeral_dev: bool,
}

/// Driving surface, auth/config/models/context command, or internal sandbox re-exec mode.
#[derive(Debug, Clone, PartialEq)]
pub enum CliMode {
    Tui(Box<TuiOptions>),
    AttachTui {
        socket: Option<String>,
        profile: Option<String>,
        verify: bool,
        base_url: Option<String>,
        format: Option<String>,
    },
    Daemon(Box<DaemonOptions>),
    Pair {
        socket: Option<String>,
        url_hint: Option<String>,
    },
    Desktop {
        install_xdg: bool,
        url: String,
    },
    Run(Box<RunOptions>),
    Wave8Eval(Box<Wave8EvalCliOptions>),
    Ci {
        work_item: String,
        llm_fake: bool,
    },
    Auth(AuthCommand),
    Config(ConfigCommand),
    Context(ContextCommand),
    Home(HomeCommand),
    Models(ModelsOptions),
    Composable {
        subcommand: String,
        args: Vec<String>,
    },
    UiWalkthrough {
        out_dir: String,
        offline: bool,
        pass_label: String,
        audit_json: Option<String>,
    },
    Rpc,
    Mcp,
    InternalSandboxReexec {
        pipe_fd: i32,
    },
}

/// Default allowlisted non-secret environment variable keys propagated to sandboxed children.
pub const CHILD_ENV_ALLOWLIST: &[&str] = &["PATH", "TERM", "LANG", "LC_ALL"];

/// Dynamic-linker injection environment variables rejected during pre-main hardening.
pub const FORBIDDEN_LOADER_VARS: &[&str] = &["LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES"];

/// Parses command-line arguments (excluding `argv[0]`).
pub fn parse_args<I>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(CliAction::Execute(CliMode::Tui(Box::default())));
    };

    match first.as_str() {
        "-h" | "--help" | "help" => Ok(CliAction::Help),
        "-V" | "--version" => Ok(CliAction::Version),
        "tui" => parse_tui(iter),
        "attach" => parse_attach(iter),
        "daemon" | "serve" => parse_daemon(iter),
        "pair" => parse_pair(iter),
        "desktop" => parse_desktop(iter),
        "rpc" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for `rpc`: {extra}"));
            }
            Ok(CliAction::Execute(CliMode::Rpc))
        }
        "mcp" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for `mcp`: {extra}"));
            }
            Ok(CliAction::Execute(CliMode::Mcp))
        }
        "auth" => parse_auth(iter),
        "config" => parse_config(iter),
        "context" => parse_context(iter),
        "home" => parse_home(iter),
        "models" => parse_models(iter),
        "run" => parse_run(iter, None),
        "eval" | "wave8-eval" => parse_wave8_eval(iter),
        "capabilities" | "dialect" | "council" | "warrant" | "reasoning" | "voc" | "prefix"
        | "cows" => Ok(CliAction::Execute(CliMode::Composable {
            subcommand: first,
            args: iter.collect(),
        })),
        "ci" => parse_ci(iter),
        "ui" => parse_ui(iter),
        "--internal-sandbox-reexec" => parse_reexec(iter),
        flag if is_shorthand_run_flag(flag) => parse_run(std::iter::once(first).chain(iter), None),
        flag if flag.starts_with('-') => Err(format!("unknown flag `{flag}` (use --help)")),
        shorthand_prompt => parse_run(iter, Some(shorthand_prompt.to_owned())),
    }
}

fn is_shorthand_run_flag(flag: &str) -> bool {
    matches!(
        flag,
        "--profile"
            | "--provider"
            | "--model"
            | "--base-url"
            | "--llm-fake"
            | "--no-fabric"
            | "--no-hierarchy"
            | "--show-reasoning"
            | "--no-reasoning"
            | "--system"
            | "--max-tokens"
            | "--service-tier"
            | "--spot-fallback"
            | "--allow-write"
            | "--allow-net"
            | "--edit-mode"
            | "--no-bars"
            | "--phase"
            | "--budget-usd"
            | "--mode"
            | "--improve"
    )
}

fn parse_ui<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Err(String::from(
            "missing `ui` subcommand; expected `walkthrough`",
        ));
    };
    if sub != "walkthrough" {
        return Err(format!(
            "unknown `ui` subcommand `{sub}`; expected `walkthrough`"
        ));
    }
    let mut out_dir = String::from(".");
    let mut offline = false;
    let mut pass_label = String::from("pass1");
    let mut audit_json = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--offline" => offline = true,
            "--out-dir" => {
                out_dir = next_flag_value(&mut iter, "--out-dir", "--out-dir requires a path")?;
            }
            "--pass" => {
                pass_label = next_flag_value(&mut iter, "--pass", "--pass requires a label")?;
            }
            "--audit-json" => {
                audit_json = Some(next_flag_value(
                    &mut iter,
                    "--audit-json",
                    "--audit-json requires a path",
                )?);
            }
            other => {
                return Err(format!("unknown argument for `ui walkthrough`: `{other}`"));
            }
        }
    }
    Ok(CliAction::Execute(CliMode::UiWalkthrough {
        out_dir,
        offline,
        pass_label,
        audit_json,
    }))
}

fn parse_auth<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Err(String::from(
            "missing auth subcommand; expected `set`, `status`, or `clear`",
        ));
    };
    let cmd = match sub.as_str() {
        "set" => {
            let provider = match iter.next() {
                Some(p) => ProviderPreset::parse(&p)?,
                None => ProviderPreset::Fireworks,
            };
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for `auth set`: {extra}"));
            }
            AuthCommand::Set { provider }
        }
        "status" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for `auth status`: {extra}"));
            }
            AuthCommand::Status
        }
        "clear" => {
            let provider = match iter.next() {
                Some(p) => ProviderPreset::parse(&p)?,
                None => ProviderPreset::Fireworks,
            };
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for `auth clear`: {extra}"));
            }
            AuthCommand::Clear { provider }
        }
        other => {
            return Err(format!(
                "unknown auth subcommand `{other}`; expected `set`, `status`, or `clear`"
            ));
        }
    };
    Ok(CliAction::Execute(CliMode::Auth(cmd)))
}

fn next_flag_value<I>(iter: &mut I, flag: &str, missing_msg: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    let val = iter.next().ok_or_else(|| missing_msg.to_owned())?;
    if val == "--" || val.starts_with("--") {
        return Err(format!("{flag} requires a value before `{val}`"));
    }
    Ok(val)
}

fn set_once_opt<T>(slot: &mut Option<T>, val: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag `{flag}`"));
    }
    *slot = Some(val);
    Ok(())
}

fn set_bool_flag_once(slot: &mut bool, flag: &str) -> Result<(), String> {
    if *slot {
        return Err(format!("duplicate flag `{flag}`"));
    }
    *slot = true;
    Ok(())
}

fn validate_canonical_uint_str(raw: &str, flag: &str) -> Result<(), String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid canonical integer for `{flag}`: `{raw}`"));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(format!("leading zero forbidden for `{flag}`: `{raw}`"));
    }
    Ok(())
}

fn parse_canonical_u32(raw: &str, flag: &str) -> Result<u32, String> {
    validate_canonical_uint_str(raw, flag)?;
    raw.parse::<u32>()
        .map_err(|_| format!("invalid {flag} integer `{raw}`"))
}

fn parse_canonical_usize(raw: &str, flag: &str) -> Result<usize, String> {
    validate_canonical_uint_str(raw, flag)?;
    raw.parse::<usize>()
        .map_err(|_| format!("invalid {flag} `{raw}`"))
}

fn parse_canonical_positive_f64(raw: &str, flag: &str) -> Result<f64, String> {
    if raw.is_empty() || raw.starts_with('+') || raw.starts_with('-') {
        return Err(format!("invalid {flag} `{raw}`"));
    }
    let significand = raw.split(['e', 'E']).next().unwrap_or(raw);
    let int_part = significand.split('.').next().unwrap_or(significand);
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid {flag} `{raw}`"));
    }
    if int_part.len() > 1 && int_part.starts_with('0') {
        return Err(format!("leading zero forbidden for `{flag}`: `{raw}`"));
    }
    let parsed = raw
        .parse::<f64>()
        .map_err(|_| format!("invalid {flag} `{raw}`"))?;
    if !parsed.is_finite() || !(parsed as f32).is_finite() || parsed <= 0.0 {
        return Err(format!("{flag} must be a positive finite number"));
    }
    Ok(parsed)
}

fn parse_config<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Show)));
    };
    match sub.as_str() {
        "show" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for `config show`: {extra}"));
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Show)))
        }
        "clear" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument for `config clear`: {extra}"));
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Clear)))
        }
        "set" => {
            let mut provider = None;
            let mut model = None;
            let mut base_url = None;
            let mut service_tier = None;
            let mut spot_fallback = None;
            let mut max_tokens = None;
            let mut max_retries = None;
            let mut show_reasoning = None;
            let mut reasoning_effort = None;
            let mut any_set = false;

            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--provider" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--provider",
                            "--provider requires `fireworks`, `local`, or `acumen`",
                        )?;
                        set_once_opt(&mut provider, ProviderPreset::parse(&raw)?, "--provider")?;
                        any_set = true;
                    }
                    "--model" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--model",
                            "--model requires a model identifier",
                        )?;
                        set_once_opt(&mut model, raw, "--model")?;
                        any_set = true;
                    }
                    "--base-url" => {
                        let raw =
                            next_flag_value(&mut iter, "--base-url", "--base-url requires a URL")?;
                        set_once_opt(&mut base_url, raw, "--base-url")?;
                        any_set = true;
                    }
                    "--service-tier" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--service-tier",
                            "--service-tier requires `standard`, `spot`, or `priority`",
                        )?;
                        set_once_opt(
                            &mut service_tier,
                            ServiceTier::parse(&raw)?,
                            "--service-tier",
                        )?;
                        any_set = true;
                    }
                    "--spot-fallback" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--spot-fallback",
                            "--spot-fallback requires `none` or `standard`",
                        )?;
                        set_once_opt(
                            &mut spot_fallback,
                            SpotFallback::parse(&raw)?,
                            "--spot-fallback",
                        )?;
                        any_set = true;
                    }
                    "--max-tokens" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--max-tokens",
                            "--max-tokens requires a positive integer",
                        )?;
                        let n = parse_canonical_u32(&raw, "--max-tokens")?;
                        if n == 0 {
                            return Err(String::from("--max-tokens must be >= 1"));
                        }
                        set_once_opt(&mut max_tokens, n, "--max-tokens")?;
                        any_set = true;
                    }
                    "--max-retries" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--max-retries",
                            "--max-retries requires an integer",
                        )?;
                        let n = parse_canonical_u32(&raw, "--max-retries")?;
                        set_once_opt(&mut max_retries, n, "--max-retries")?;
                        any_set = true;
                    }
                    "--reasoning" | "--reasoning-effort" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--reasoning",
                            "--reasoning requires `auto`, `none`, `low`, `medium`, `high`, `xhigh`, `max`, `1..100`, or `>=1024`",
                        )?;
                        set_once_opt(
                            &mut reasoning_effort,
                            ReasoningEffort::parse(&raw)?,
                            "--reasoning",
                        )?;
                        any_set = true;
                    }
                    "--show-reasoning" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--show-reasoning",
                            "--show-reasoning requires `true` or `false`",
                        )?;
                        let val = match raw.trim().to_ascii_lowercase().as_str() {
                            "true" | "1" | "yes" => true,
                            "false" | "0" | "no" => false,
                            other => {
                                return Err(format!(
                                    "invalid --show-reasoning value `{other}`; expected `true` or `false`"
                                ));
                            }
                        };
                        set_once_opt(&mut show_reasoning, val, "--show-reasoning")?;
                        any_set = true;
                    }
                    other => return Err(format!("unknown flag for `config set`: `{other}`")),
                }
            }
            if !any_set {
                return Err(String::from(
                    "`config set` requires at least one option (--provider, --model, --base-url, --service-tier, --spot-fallback, --max-tokens, --max-retries, --show-reasoning)",
                ));
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Set {
                provider,
                model,
                base_url,
                service_tier,
                spot_fallback,
                max_tokens,
                max_retries,
                show_reasoning,
                reasoning_effort,
            })))
        }
        "profile" => parse_config_profile(iter),
        other => Err(format!(
            "unknown config subcommand `{other}`; expected `show`, `set`, `clear`, or `profile`"
        )),
    }
}

fn parse_text_or_json_format(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "json" => Ok(String::from("json")),
        "text" => Ok(String::from("text")),
        other => Err(format!(
            "invalid --format `{other}`; expected `json` or `text`"
        )),
    }
}

fn parse_config_profile<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Err(String::from(
            "missing `config profile` subcommand; expected `list`, `show`, `use`, `set`, or `remove`",
        ));
    };
    match sub.as_str() {
        "list" => {
            let mut format = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--format" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--format",
                            "--format requires `json` or `text`",
                        )?;
                        set_once_opt(&mut format, parse_text_or_json_format(&raw)?, "--format")?;
                    }
                    other => {
                        return Err(format!(
                            "unknown argument for `config profile list`: `{other}`"
                        ));
                    }
                }
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Profile(
                ProfileCommand::List { format },
            ))))
        }
        "show" => {
            let mut name = None;
            let mut format = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--format" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--format",
                            "--format requires `json` or `text`",
                        )?;
                        set_once_opt(&mut format, parse_text_or_json_format(&raw)?, "--format")?;
                    }
                    flag if flag.starts_with('-') => {
                        return Err(format!("unknown flag for `config profile show`: `{flag}`"));
                    }
                    positional => {
                        validate_profile_name(positional)?;
                        set_once_opt(&mut name, positional.to_owned(), "<profile>")?;
                    }
                }
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Profile(
                ProfileCommand::Show { name, format },
            ))))
        }
        "use" => {
            let Some(name) = iter.next() else {
                return Err(String::from("`config profile use` requires <name>"));
            };
            if name.starts_with('-') {
                return Err(format!(
                    "invalid profile name `{name}` for `config profile use`"
                ));
            }
            validate_profile_name(&name)?;
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "unexpected argument `{extra}` for `config profile use`"
                ));
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Profile(
                ProfileCommand::Use { name },
            ))))
        }
        "remove" | "delete" => {
            let Some(name) = iter.next() else {
                return Err(String::from("`config profile remove` requires <name>"));
            };
            if name.starts_with('-') {
                return Err(format!(
                    "invalid profile name `{name}` for `config profile remove`"
                ));
            }
            validate_profile_name(&name)?;
            if let Some(extra) = iter.next() {
                return Err(format!(
                    "unexpected argument `{extra}` for `config profile remove`"
                ));
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Profile(
                ProfileCommand::Remove { name },
            ))))
        }
        "set" => {
            let Some(name) = iter.next() else {
                return Err(String::from("`config profile set` requires <name>"));
            };
            if name.starts_with('-') {
                return Err(format!(
                    "invalid profile name `{name}` for `config profile set`"
                ));
            }
            validate_profile_name(&name)?;
            let mut provider = None;
            let mut model = None;
            let mut base_url = None;
            let mut service_tier = None;
            let mut spot_fallback = None;
            let mut max_tokens = None;
            let mut max_retries = None;
            let mut show_reasoning = None;
            let mut reasoning_effort = None;
            let mut any_set = false;

            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--provider" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--provider",
                            "--provider requires `fireworks`, `local`, or `acumen`",
                        )?;
                        set_once_opt(&mut provider, ProviderPreset::parse(&raw)?, "--provider")?;
                        any_set = true;
                    }
                    "--model" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--model",
                            "--model requires a model identifier",
                        )?;
                        set_once_opt(&mut model, raw, "--model")?;
                        any_set = true;
                    }
                    "--base-url" => {
                        let raw =
                            next_flag_value(&mut iter, "--base-url", "--base-url requires a URL")?;
                        set_once_opt(&mut base_url, raw, "--base-url")?;
                        any_set = true;
                    }
                    "--service-tier" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--service-tier",
                            "--service-tier requires `standard`, `spot`, or `priority`",
                        )?;
                        set_once_opt(
                            &mut service_tier,
                            ServiceTier::parse(&raw)?,
                            "--service-tier",
                        )?;
                        any_set = true;
                    }
                    "--spot-fallback" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--spot-fallback",
                            "--spot-fallback requires `none` or `standard`",
                        )?;
                        set_once_opt(
                            &mut spot_fallback,
                            SpotFallback::parse(&raw)?,
                            "--spot-fallback",
                        )?;
                        any_set = true;
                    }
                    "--max-tokens" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--max-tokens",
                            "--max-tokens requires a positive integer",
                        )?;
                        let n = parse_canonical_u32(&raw, "--max-tokens")?;
                        if n == 0 {
                            return Err(String::from("--max-tokens must be >= 1"));
                        }
                        set_once_opt(&mut max_tokens, n, "--max-tokens")?;
                        any_set = true;
                    }
                    "--max-retries" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--max-retries",
                            "--max-retries requires an integer",
                        )?;
                        let n = parse_canonical_u32(&raw, "--max-retries")?;
                        set_once_opt(&mut max_retries, n, "--max-retries")?;
                        any_set = true;
                    }
                    "--reasoning" | "--reasoning-effort" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--reasoning",
                            "--reasoning requires `auto`, `none`, `low`, `medium`, `high`, `xhigh`, `max`, `1..100`, or `>=1024`",
                        )?;
                        set_once_opt(
                            &mut reasoning_effort,
                            ReasoningEffort::parse(&raw)?,
                            "--reasoning",
                        )?;
                        any_set = true;
                    }
                    "--show-reasoning" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--show-reasoning",
                            "--show-reasoning requires `true` or `false`",
                        )?;
                        let val = match raw.trim().to_ascii_lowercase().as_str() {
                            "true" | "1" | "yes" => true,
                            "false" | "0" | "no" => false,
                            other => {
                                return Err(format!(
                                    "invalid --show-reasoning value `{other}`; expected `true` or `false`"
                                ));
                            }
                        };
                        set_once_opt(&mut show_reasoning, val, "--show-reasoning")?;
                        any_set = true;
                    }
                    other => {
                        return Err(format!("unknown flag for `config profile set`: `{other}`"));
                    }
                }
            }
            if !any_set {
                return Err(String::from(
                    "`config profile set <name>` requires at least one option (--provider, --model, --base-url, --service-tier, --spot-fallback, --max-tokens, --max-retries, --show-reasoning)",
                ));
            }
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Profile(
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
                },
            ))))
        }
        other => Err(format!(
            "unknown `config profile` subcommand `{other}`; expected `list`, `show`, `use`, `set`, or `remove`"
        )),
    }
}

fn parse_models<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut provider = None;
    let mut base_url = None;
    let mut filter = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--provider" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--provider",
                    "--provider requires `fireworks`, `local`, or `acumen`",
                )?;
                set_once_opt(&mut provider, ProviderPreset::parse(&raw)?, "--provider")?;
            }
            "--base-url" => {
                let raw = next_flag_value(&mut iter, "--base-url", "--base-url requires a URL")?;
                set_once_opt(&mut base_url, raw, "--base-url")?;
            }
            "--filter" => {
                let raw = next_flag_value(&mut iter, "--filter", "--filter requires a substring")?;
                set_once_opt(&mut filter, raw, "--filter")?;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag for `models`: `{flag}`"));
            }
            positional => {
                if filter.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}` for `models`"
                    ));
                }
                filter = Some(positional.to_owned());
            }
        }
    }

    Ok(CliAction::Execute(CliMode::Models(ModelsOptions {
        provider,
        base_url,
        filter,
    })))
}

fn parse_context<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Ok(CliAction::Execute(CliMode::Context(
            ContextCommand::Status { dir: None },
        )));
    };
    match sub.as_str() {
        "init" => {
            let mut dir = None;
            let mut initiative = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--dir" => {
                        let raw =
                            next_flag_value(&mut iter, "--dir", "--dir requires a directory path")?;
                        set_once_opt(&mut dir, raw, "--dir")?;
                    }
                    "--initiative" => {
                        let raw = next_flag_value(
                            &mut iter,
                            "--initiative",
                            "--initiative requires a slug",
                        )?;
                        set_once_opt(&mut initiative, raw, "--initiative")?;
                    }
                    other => return Err(format!("unknown flag for `context init`: `{other}`")),
                }
            }
            Ok(CliAction::Execute(CliMode::Context(ContextCommand::Init {
                dir,
                initiative,
            })))
        }
        "status" => {
            let mut dir = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--dir" => {
                        let raw =
                            next_flag_value(&mut iter, "--dir", "--dir requires a directory path")?;
                        set_once_opt(&mut dir, raw, "--dir")?;
                    }
                    other => return Err(format!("unknown flag for `context status`: `{other}`")),
                }
            }
            Ok(CliAction::Execute(CliMode::Context(
                ContextCommand::Status { dir },
            )))
        }
        other => Err(format!(
            "unknown context subcommand `{other}`; expected `init` or `status`"
        )),
    }
}

fn parse_attach<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut socket = None;
    let mut profile = None;
    let mut verify = false;
    let mut base_url = None;
    let mut format = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => {
                let raw = next_flag_value(&mut iter, "--socket", "--socket requires a path")?;
                set_once_opt(&mut socket, raw, "--socket")?;
            }
            "--profile" => {
                let raw =
                    next_flag_value(&mut iter, "--profile", "--profile requires a profile name")?;
                validate_profile_name(&raw)?;
                set_once_opt(&mut profile, raw, "--profile")?;
            }
            "--verify" => {
                set_bool_flag_once(&mut verify, "--verify")?;
            }
            "--base-url" => {
                let raw = next_flag_value(&mut iter, "--base-url", "--base-url requires a URL")?;
                set_once_opt(&mut base_url, raw, "--base-url")?;
            }
            "--format" => {
                let raw =
                    next_flag_value(&mut iter, "--format", "--format requires `json` or `text`")?;
                set_once_opt(&mut format, parse_text_or_json_format(&raw)?, "--format")?;
            }
            other => return Err(format!("unknown flag for `attach`: `{other}`")),
        }
    }
    if verify && socket.is_some() {
        return Err(String::from(
            "`attach --verify` cannot be combined with `--socket`",
        ));
    }
    if !verify && (format.is_some() || base_url.is_some()) {
        return Err(String::from(
            "`--format` and `--base-url` on `attach` require `--verify`",
        ));
    }
    Ok(CliAction::Execute(CliMode::AttachTui {
        socket,
        profile,
        verify,
        base_url,
        format,
    }))
}

fn parse_home<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let Some(sub) = iter.next() else {
        return Err(String::from(
            "missing `home` subcommand; expected `init`, `status`, or `bootstrap-spec`",
        ));
    };
    let mut dir = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--dir" => {
                let raw = next_flag_value(&mut iter, "--dir", "--dir requires a directory path")?;
                set_once_opt(&mut dir, raw, "--dir")?;
            }
            other => return Err(format!("unknown flag for `home {sub}`: `{other}`")),
        }
    }
    let cmd = match sub.as_str() {
        "init" => HomeCommand::Init { dir },
        "status" => HomeCommand::Status { dir },
        "bootstrap-spec" => HomeCommand::BootstrapSpec { dir },
        _ => {
            return Err(format!(
                "unknown `home` subcommand `{sub}`; expected `init`, `status`, or `bootstrap-spec`"
            ));
        }
    };
    Ok(CliAction::Execute(CliMode::Home(cmd)))
}

fn parse_pair<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut socket = None;
    let mut url_hint = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--socket" => {
                let raw = next_flag_value(&mut iter, "--socket", "--socket requires a path")?;
                set_once_opt(&mut socket, raw, "--socket")?;
            }
            "--url" => {
                let raw = next_flag_value(&mut iter, "--url", "--url requires an http(s) URL")?;
                set_once_opt(&mut url_hint, raw, "--url")?;
            }
            other => return Err(format!("unknown flag for `pair`: `{other}`")),
        }
    }
    Ok(CliAction::Execute(CliMode::Pair { socket, url_hint }))
}

fn parse_desktop<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut install_xdg = false;
    let mut url: Option<String> = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--install" => set_bool_flag_once(&mut install_xdg, "--install")?,
            "--url" => {
                let raw = next_flag_value(&mut iter, "--url", "--url requires an http(s) URL")?;
                set_once_opt(&mut url, raw, "--url")?;
            }
            other => return Err(format!("unknown flag for `desktop`: `{other}`")),
        }
    }
    Ok(CliAction::Execute(CliMode::Desktop {
        install_xdg,
        url: url.unwrap_or_else(|| String::from("http://127.0.0.1:7420")),
    }))
}

fn parse_daemon<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut bind_addr: Option<String> = None;
    let mut socket_path = None;
    let mut require_loopback_auth = false;
    let mut passthrough = Vec::new();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--bind" => {
                let raw = next_flag_value(&mut iter, "--bind", "--bind requires `<ip>:<port>`")?;
                set_once_opt(&mut bind_addr, raw, "--bind")?;
            }
            "--socket" => {
                let raw = next_flag_value(&mut iter, "--socket", "--socket requires a path")?;
                set_once_opt(&mut socket_path, raw, "--socket")?;
            }
            "--require-loopback-auth" => {
                set_bool_flag_once(&mut require_loopback_auth, "--require-loopback-auth")?;
            }
            _ => passthrough.push(arg),
        }
    }
    let CliAction::Execute(CliMode::Tui(tui)) = parse_tui(passthrough.into_iter())? else {
        return Err(String::from("internal error parsing `daemon` options"));
    };
    Ok(CliAction::Execute(CliMode::Daemon(Box::new(
        DaemonOptions {
            bind_addr: bind_addr.unwrap_or_else(|| String::from("127.0.0.1:7420")),
            socket_path,
            require_loopback_auth,
            tui: *tui,
        },
    ))))
}

fn parse_tui<I>(iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let vec_args: Vec<String> = iter.collect();
    if vec_args.first().map(String::as_str) == Some("--attach") {
        return parse_attach(vec_args.into_iter().skip(1));
    }
    let explicit_max_turns = vec_args
        .iter()
        .any(|a| a == "--max-turns" || a.starts_with("--max-turns="));
    let CliAction::Execute(CliMode::Run(mut run)) =
        parse_run(vec_args.into_iter(), Some(String::new()))?
    else {
        return Err(String::from("internal error parsing `tui` options"));
    };
    if !explicit_max_turns {
        run.max_turns = 51;
    }
    if !run.prompt.is_empty() {
        return Err(format!(
            "unexpected positional argument for `tui`: {}",
            run.prompt
        ));
    }
    Ok(CliAction::Execute(CliMode::Tui(Box::new(TuiOptions {
        llm_fake: run.llm_fake,
        profile: run.profile,
        provider: run.provider,
        base_url: run.base_url,
        model: run.model,
        service_tier: run.service_tier,
        spot_fallback: run.spot_fallback,
        max_retries: run.max_retries,
        system: run.system,
        max_tokens: run.max_tokens,
        ask_key: run.ask_key,
        save_key: run.save_key,
        show_reasoning: run.show_reasoning,
        repos: run.repos,
        max_turns: run.max_turns,
        allow_write: run.allow_write,
        allow_net: run.allow_net,
        edit_mode: run.edit_mode,
        phase: run.phase,
        budget_usd: run.budget_usd,
        fabric_socket: run.fabric_socket,
        acumen_socket: run.acumen_socket,
        allow_ephemeral_dev: run.allow_ephemeral_dev,
        no_fabric: run.no_fabric,
        context_dir: run.context_dir,
        no_hierarchy: run.no_hierarchy,
        mode: run.mode,
        improve: run.improve,
        reasoning_effort: run.reasoning_effort,
        confined_home: run.confined_home,
        enable_forge: run.enable_forge,
        allow_forge_write: run.allow_forge_write,
        enable_cloud: run.enable_cloud,
        enable_planes: run.enable_planes,
        enable_profiling: run.enable_profiling,
    }))))
}

fn parse_run<I>(mut iter: I, initial_prompt: Option<String>) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut llm_fake = false;
    let mut profile = None;
    let mut provider = None;
    let mut base_url = None;
    let mut model = None;
    let mut service_tier = None;
    let mut spot_fallback = None;
    let mut max_retries = None;
    let mut system = None;
    let mut max_tokens = None;
    let mut ask_key = false;
    let mut save_key = false;
    let mut show_reasoning = None;
    let mut repos: Vec<(String, String)> = Vec::new();
    let mut max_turns: Option<usize> = None;
    let mut allow_write = false;
    let mut allow_net = false;
    let mut edit_mode = None;
    let mut phase = None;
    let mut budget_usd: Option<f64> = None;
    let mut fabric_socket = None;
    let mut acumen_socket = None;
    let mut allow_ephemeral_dev = false;
    let mut no_fabric = false;
    let mut context_dir = None;
    let mut no_hierarchy = false;
    let mut mode = None;
    let mut improve = None;
    let mut reasoning_effort = None;
    let mut confined_home = false;
    let mut enable_forge = false;
    let mut allow_forge_write = false;
    let mut enable_cloud = false;
    let mut enable_planes = false;
    let mut enable_profiling = false;
    let mut prompt = initial_prompt;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--llm-fake" => set_bool_flag_once(&mut llm_fake, "--llm-fake")?,
            "--ask-key" => set_bool_flag_once(&mut ask_key, "--ask-key")?,
            "--save-key" => set_bool_flag_once(&mut save_key, "--save-key")?,
            "--reasoning" | "--reasoning-effort" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--reasoning",
                    "--reasoning requires `auto`, `none`, `low`, `medium`, `high`, `xhigh`, `max`, `1..100`, or `>=1024`",
                )?;
                set_once_opt(
                    &mut reasoning_effort,
                    ReasoningEffort::parse(&raw)?,
                    "--reasoning",
                )?;
            }
            "--confined-home" => set_bool_flag_once(&mut confined_home, "--confined-home")?,
            "--enable-forge" | "--enable-forge-write" => {
                set_bool_flag_once(&mut enable_forge, "--enable-forge")?;
            }
            "--allow-forge-write" => {
                set_bool_flag_once(&mut allow_forge_write, "--allow-forge-write")?;
                enable_forge = true;
            }
            "--enable-cloud" => set_bool_flag_once(&mut enable_cloud, "--enable-cloud")?,
            "--enable-planes" => set_bool_flag_once(&mut enable_planes, "--enable-planes")?,
            "--enable-profiling" => {
                set_bool_flag_once(&mut enable_profiling, "--enable-profiling")?
            }
            "--show-reasoning" => set_once_opt(&mut show_reasoning, true, "--show-reasoning")?,
            "--no-reasoning" => set_once_opt(&mut show_reasoning, false, "--no-reasoning")?,
            "--allow-write" => set_bool_flag_once(&mut allow_write, "--allow-write")?,
            "--allow-net" => set_bool_flag_once(&mut allow_net, "--allow-net")?,
            "--edit-mode" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--edit-mode",
                    "--edit-mode requires `read-only`, `ask-edits`, `auto-workspace`, or `no-bars`",
                )?;
                let parsed = EditPosture::parse(&raw)?;
                set_once_opt(&mut edit_mode, parsed, "--edit-mode")?;
            }
            "--no-bars" => set_once_opt(&mut edit_mode, EditPosture::NoBars, "--no-bars")?,
            "--phase" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--phase",
                    "--phase requires `open`, `spec-lock`, or `synthesize`",
                )?;
                let parsed = EngineeringPhase::parse(&raw)?;
                set_once_opt(&mut phase, parsed, "--phase")?;
            }
            "--no-fabric" => set_bool_flag_once(&mut no_fabric, "--no-fabric")?,
            "--no-hierarchy" => set_bool_flag_once(&mut no_hierarchy, "--no-hierarchy")?,
            "--context-dir" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--context-dir",
                    "--context-dir requires a directory path",
                )?;
                set_once_opt(&mut context_dir, raw, "--context-dir")?;
            }
            "--profile" => {
                let raw =
                    next_flag_value(&mut iter, "--profile", "--profile requires a profile name")?;
                validate_profile_name(&raw)?;
                set_once_opt(&mut profile, raw, "--profile")?;
            }
            "--provider" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--provider",
                    "--provider requires `fireworks`, `local`, or `acumen`",
                )?;
                set_once_opt(&mut provider, ProviderPreset::parse(&raw)?, "--provider")?;
            }
            "--base-url" => {
                let raw = next_flag_value(&mut iter, "--base-url", "--base-url requires a URL")?;
                set_once_opt(&mut base_url, raw, "--base-url")?;
            }
            "--model" => {
                let raw =
                    next_flag_value(&mut iter, "--model", "--model requires a model identifier")?;
                set_once_opt(&mut model, raw, "--model")?;
            }
            "--service-tier" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--service-tier",
                    "--service-tier requires `standard`, `spot`, or `priority`",
                )?;
                set_once_opt(
                    &mut service_tier,
                    ServiceTier::parse(&raw)?,
                    "--service-tier",
                )?;
            }
            "--spot-fallback" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--spot-fallback",
                    "--spot-fallback requires `none` or `standard`",
                )?;
                set_once_opt(
                    &mut spot_fallback,
                    SpotFallback::parse(&raw)?,
                    "--spot-fallback",
                )?;
            }
            "--max-retries" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--max-retries",
                    "--max-retries requires an integer",
                )?;
                let n = parse_canonical_u32(&raw, "--max-retries")?;
                set_once_opt(&mut max_retries, n, "--max-retries")?;
            }
            "--system" => {
                let raw =
                    next_flag_value(&mut iter, "--system", "--system requires a prompt string")?;
                set_once_opt(&mut system, raw, "--system")?;
            }
            "--max-tokens" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--max-tokens",
                    "--max-tokens requires a positive integer",
                )?;
                let n = parse_canonical_u32(&raw, "--max-tokens")?;
                if n == 0 {
                    return Err(String::from("--max-tokens must be >= 1"));
                }
                set_once_opt(&mut max_tokens, n, "--max-tokens")?;
            }
            "--repo" => {
                let spec =
                    next_flag_value(&mut iter, "--repo", "--repo requires `<alias>=<directory>`")?;
                let (alias, dir) = spec
                    .split_once('=')
                    .ok_or_else(|| format!("invalid --repo `{spec}`; expected `<alias>=<dir>`"))?;
                if alias.trim().is_empty() || dir.trim().is_empty() {
                    return Err(format!(
                        "invalid --repo `{spec}`; alias and directory must be non-empty"
                    ));
                }
                repos.push((alias.trim().to_owned(), dir.trim().to_owned()));
            }
            "--max-turns" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--max-turns",
                    "--max-turns requires a positive integer",
                )?;
                let n = parse_canonical_usize(&raw, "--max-turns")?;
                if n == 0 {
                    return Err(String::from("--max-turns must be >= 1"));
                }
                set_once_opt(&mut max_turns, n, "--max-turns")?;
            }
            "--budget-usd" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--budget-usd",
                    "--budget-usd requires a dollar amount",
                )?;
                let parsed = parse_canonical_positive_f64(&raw, "--budget-usd")?;
                set_once_opt(&mut budget_usd, parsed, "--budget-usd")?;
            }
            "--fabric-socket" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--fabric-socket",
                    "--fabric-socket requires a socket path",
                )?;
                set_once_opt(&mut fabric_socket, raw, "--fabric-socket")?;
            }
            "--acumen-socket" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--acumen-socket",
                    "--acumen-socket requires a socket path",
                )?;
                set_once_opt(&mut acumen_socket, raw, "--acumen-socket")?;
            }
            "--allow-ephemeral-dev" => {
                set_bool_flag_once(&mut allow_ephemeral_dev, "--allow-ephemeral-dev")?;
            }
            "--mode" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--mode",
                    "--mode requires `chat`, `research`, or `engineer`",
                )?;
                let parsed = OperatingPosture::parse(&raw)?;
                set_once_opt(&mut mode, parsed, "--mode")?;
            }
            "--improve" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--improve",
                    "--improve requires a plane or repo target",
                )?;
                set_once_opt(&mut improve, raw, "--improve")?;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}`"));
            }
            positional => {
                if prompt.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                prompt = Some(positional.to_owned());
            }
        }
    }

    let Some(prompt) = prompt else {
        return Err(String::from("missing required <prompt> argument"));
    };

    Ok(CliAction::Execute(CliMode::Run(Box::new(RunOptions {
        prompt,
        llm_fake,
        profile,
        provider,
        base_url,
        model,
        service_tier,
        spot_fallback,
        max_retries,
        system,
        max_tokens,
        ask_key,
        save_key,
        show_reasoning,
        repos,
        max_turns: max_turns.unwrap_or(if mode == Some(OperatingPosture::Engineer) {
            51
        } else {
            8
        }),
        allow_write,
        allow_net,
        edit_mode,
        phase,
        budget_usd: budget_usd.unwrap_or(1.00),
        fabric_socket,
        acumen_socket,
        allow_ephemeral_dev,
        no_fabric,
        context_dir,
        no_hierarchy,
        mode,
        improve,
        reasoning_effort,
        confined_home,
        enable_forge,
        allow_forge_write,
        enable_cloud,
        enable_planes,
        enable_profiling,
    }))))
}

fn parse_wave8_eval<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut exp: Option<String> = None;
    let mut acumen_socket = None;
    let mut dev_url = None;
    let mut spindle_socket = None;
    let mut e20v1 = None;
    let mut out: Option<String> = None;
    let mut model = None;
    let mut base_sha256 = None;
    let mut tier_sha256 = None;
    let mut max_cases: Option<usize> = None;
    let mut allow_ephemeral_dev = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--exp" => {
                let raw =
                    next_flag_value(&mut iter, "--exp", "--exp requires `s1`, `s2`, or `s3`")?;
                set_once_opt(&mut exp, raw, "--exp")?;
            }
            "--acumen-socket" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--acumen-socket",
                    "--acumen-socket requires a path",
                )?;
                set_once_opt(&mut acumen_socket, raw, "--acumen-socket")?;
            }
            "--dev-url" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--dev-url",
                    "--dev-url requires `127.0.0.1:<port>`",
                )?;
                set_once_opt(&mut dev_url, raw, "--dev-url")?;
            }
            "--spindle-socket" | "--fabric-socket" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--spindle-socket",
                    "--spindle-socket requires a path",
                )?;
                set_once_opt(&mut spindle_socket, raw, "--spindle-socket")?;
            }
            "--e20v1" => {
                let raw = next_flag_value(&mut iter, "--e20v1", "--e20v1 requires a JSONL path")?;
                set_once_opt(&mut e20v1, raw, "--e20v1")?;
            }
            "--out" => {
                let raw = next_flag_value(&mut iter, "--out", "--out requires a directory path")?;
                set_once_opt(&mut out, raw, "--out")?;
            }
            "--model" => {
                let raw = next_flag_value(&mut iter, "--model", "--model requires a model id")?;
                set_once_opt(&mut model, raw, "--model")?;
            }
            "--base-sha256" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--base-sha256",
                    "--base-sha256 requires a 64-hex digest",
                )?;
                set_once_opt(&mut base_sha256, raw, "--base-sha256")?;
            }
            "--tier-sha256" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--tier-sha256",
                    "--tier-sha256 requires a 64-hex digest",
                )?;
                set_once_opt(&mut tier_sha256, raw, "--tier-sha256")?;
            }
            "--max-cases" => {
                let raw =
                    next_flag_value(&mut iter, "--max-cases", "--max-cases requires an integer")?;
                let n = parse_canonical_usize(&raw, "--max-cases")?;
                set_once_opt(&mut max_cases, n, "--max-cases")?;
            }
            "--allow-ephemeral-dev" => {
                set_bool_flag_once(&mut allow_ephemeral_dev, "--allow-ephemeral-dev")?;
            }
            other => return Err(format!("unknown wave8-eval argument `{other}`")),
        }
    }
    let Some(exp) = exp else {
        return Err(String::from("wave8-eval requires --exp s1|s2|s3"));
    };
    Ok(CliAction::Execute(CliMode::Wave8Eval(Box::new(
        Wave8EvalCliOptions {
            exp,
            acumen_socket,
            dev_url,
            spindle_socket,
            e20v1,
            out: out.unwrap_or_else(|| String::from("./wave8-eval-out")),
            model,
            base_sha256,
            tier_sha256,
            max_cases: max_cases.unwrap_or(0),
            allow_ephemeral_dev,
        },
    ))))
}

fn parse_ci<I>(iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut llm_fake = false;
    let mut value: Option<String> = None;

    for arg in iter {
        match arg.as_str() {
            "--llm-fake" => set_bool_flag_once(&mut llm_fake, "--llm-fake")?,
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag `{flag}`"));
            }
            positional => {
                if value.is_some() {
                    return Err(format!(
                        "unexpected extra positional argument `{positional}`"
                    ));
                }
                value = Some(positional.to_owned());
            }
        }
    }

    let Some(work_item) = value else {
        return Err(String::from("missing required <work_item> argument"));
    };

    Ok(CliAction::Execute(CliMode::Ci {
        work_item,
        llm_fake,
    }))
}

fn parse_reexec<I>(mut iter: I) -> Result<CliAction, String>
where
    I: Iterator<Item = String>,
{
    let mut pipe_fd: Option<i32> = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--pipe-fd" => {
                let raw = next_flag_value(
                    &mut iter,
                    "--pipe-fd",
                    "--pipe-fd requires an integer descriptor",
                )?;
                let parsed_u32 = parse_canonical_u32(&raw, "--pipe-fd")?;
                let parsed = i32::try_from(parsed_u32)
                    .map_err(|_| format!("--pipe-fd out of range: `{raw}`"))?;
                if parsed < 3 {
                    return Err(format!("--pipe-fd must be >= 3, got {parsed}"));
                }
                set_once_opt(&mut pipe_fd, parsed, "--pipe-fd")?;
            }
            other => return Err(format!("unexpected reexec flag `{other}`")),
        }
    }

    let pipe_fd =
        pipe_fd.ok_or_else(|| String::from("--internal-sandbox-reexec requires --pipe-fd <fd>"))?;
    Ok(CliAction::Execute(CliMode::InternalSandboxReexec {
        pipe_fd,
    }))
}

/// Filters an inherited environment iterator down to non-secret allowlisted keys (`O(E_env)`).
#[must_use]
pub fn scrub_child_env_allowlist<'a, I>(vars: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    vars.into_iter()
        .filter(|(k, _)| CHILD_ENV_ALLOWLIST.contains(k))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// Returns concise usage text for `hexcore`.
#[must_use]
pub const fn usage_text() -> &'static str {
    concat!(
        "Usage:\n",
        "  hexcore \"<prompt>\"                                  # shorthand using saved defaults\n",
        "  hexcore auth <set [fireworks|local|acumen] | status | clear [fireworks|local|acumen]>\n",
        "  hexcore models [--provider fireworks|local|acumen] [--base-url <url>] [--filter <substr>]\n",
        "  hexcore config <show | set [--provider ...] [--model ...] [--service-tier ...] ... | clear>\n",
        "  hexcore config profile <list | show [name] | use <name> | set <name> [...] | remove <name>>\n",
        "  hexcore context <init [--dir <path>] [--initiative <slug>] | status [--dir <path>]>\n",
        "  hexcore home <init | status | bootstrap-spec> [--dir <path>]\n",
        "  hexcore run [--llm-fake] [--profile <name>] [--provider fireworks|local|acumen] [--base-url <url>]\n",
        "              [--model <id>] [--service-tier standard|spot|priority|flex|flex-spot|ultrafast]\n",
        "              [--reasoning auto|none|low|medium|high|xhigh|max|1..100|>=1024]\n",
        "              [--spot-fallback none|standard] [--max-retries <n>]\n",
        "              [--repo <alias>=<dir> | --confined-home]... [--max-turns <n>] [--allow-write]\n",
        "              [--enable-forge] [--allow-forge-write] [--enable-cloud] [--enable-planes] [--enable-profiling]\n",
        "              [--edit-mode read-only|ask-edits|auto-workspace|no-bars] [--no-bars]\n",
        "              [--phase open|spec-lock|synthesize]\n",
        "              [--context-dir <dir> | --no-hierarchy]\n",
        "              [--budget-usd <usd>] [--fabric-socket <sock> | --no-fabric]\n",
        "              [--acumen-socket <sock>] [--allow-ephemeral-dev]\n",
        "              [--system <text>] [--mode chat|research|engineer] [--improve <plane|repo>]\n",
        "              [--max-tokens <n>] [--ask-key] [--save-key]\n",
        "              [--show-reasoning | --no-reasoning] <prompt>\n",
        "  hexcore wave8-eval --exp <s1|s2|s3> [--acumen-socket <sock>] [--dev-url <url>]\n",
        "                     [--spindle-socket <sock>] [--e20v1 <path>] --out <dir>\n",
        "                     [--model <id>] [--base-sha256 <hex>] [--tier-sha256 <hex>]\n",
        "                     [--max-cases <n>] [--allow-ephemeral-dev]\n",
        "  hexcore ci [--llm-fake] <work_item>\n",
        "  hexcore tui [--llm-fake] [--profile <name>] [--provider fireworks|local|acumen] [--model <id>]\n",
        "              [--repo <alias>=<dir>]... [--max-turns <n>] [--allow-write]\n",
        "              [--edit-mode read-only|ask-edits|auto-workspace|no-bars] [--no-bars]\n",
        "              [--phase open|spec-lock|synthesize]\n",
        "              [--context-dir <dir> | --no-hierarchy] [--budget-usd <usd>]\n",
        "              [--show-reasoning | --no-reasoning]\n",
        "  hexcore daemon [--bind <ip:port>] [--socket <path>] [--llm-fake | --profile <name> | --provider ...]\n",
        "  hexcore attach [--socket <path>] [--profile <name>] # attach 3-col TUI to resident daemon\n",
        "  hexcore attach --verify [--profile <name>] [--base-url <url>] [--format json|text]\n",
        "  hexcore pair [--socket <path>] [--url <lan-url>]    # mint one-time mobile PWA pairing code\n",
        "  hexcore desktop [--install] [--url <url>]           # Linux XDG desktop launcher & window\n",
        "  hexcore capabilities [--format json|ndjson|text] [--output <path|->]\n",
        "  hexcore dialect <list|resolve|parse-tools> [--dialect qwen4|lfm|json] [--input <path|->]\n",
        "  hexcore council grade --input <path|-> [--output <path|->] [--dialect qwen4|lfm|json] [--binary-sgnt|--format json]\n",
        "  hexcore warrant assess --input <path|-> [--output <path|->] [--format json|ndjson|text]\n",
        "  hexcore reasoning step --input <path|-> [--output <path|->] [--format json|ndjson|text]\n",
        "  hexcore voc evaluate --input <path|-> [--output <path|->] [--format json|ndjson|text]\n",
        "  hexcore prefix plan --input <path|-> [--output <path|->] [--format json|ndjson|text]\n",
        "  hexcore cows gate [--dialect qwen4|lfm|json] --input <path|-> [--output <path|->] [--format json|ndjson|text]\n",
        "  hexcore cows harvest --input <path|-> [--seed <u64>] [--output <path|->] [--format json|ndjson|text]\n",
        "  hexcore cows online-loop [--dialect qwen4|lfm|json] [--seed <u64>] --input <path|-> [--output <path|->] [--format json|ndjson|text]\n",
        "  hexcore <rpc | mcp>"
    )
}

#[cfg(test)]
mod tests {
    use hexcore_ports::provider::{ProviderPreset, ServiceTier, SpotFallback};

    use super::{
        AuthCommand, CliAction, CliMode, ConfigCommand, ContextCommand, ModelsOptions, RunOptions,
        TuiOptions, parse_args, scrub_child_env_allowlist,
    };

    #[test]
    fn parses_default_and_surface_modes() {
        assert_eq!(
            parse_args(Vec::<String>::new()),
            Ok(CliAction::Execute(CliMode::Tui(Box::default())))
        );
        assert_eq!(
            parse_args(
                ["tui", "--llm-fake", "--allow-write"]
                    .into_iter()
                    .map(str::to_owned)
            ),
            Ok(CliAction::Execute(CliMode::Tui(Box::new(TuiOptions {
                llm_fake: true,
                allow_write: true,
                ..TuiOptions::default()
            }))))
        );
        assert_eq!(
            parse_args(["Explain HexCore"].into_iter().map(str::to_owned)),
            Ok(CliAction::Execute(CliMode::Run(Box::new(RunOptions {
                prompt: String::from("Explain HexCore"),
                llm_fake: false,
                profile: None,
                provider: None,
                base_url: None,
                model: None,
                service_tier: None,
                spot_fallback: None,
                max_retries: None,
                system: None,
                max_tokens: None,
                ask_key: false,
                save_key: false,
                show_reasoning: None,
                repos: Vec::new(),
                max_turns: 8,
                allow_write: false,
                allow_net: false,
                edit_mode: None,
                phase: None,
                budget_usd: 1.00,
                fabric_socket: None,
                acumen_socket: None,
                allow_ephemeral_dev: false,
                no_fabric: false,
                context_dir: None,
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
            }))))
        );
        assert_eq!(
            parse_args(
                [
                    "run",
                    "--llm-fake",
                    "--repo",
                    "hexcore=.",
                    "--max-turns",
                    "12",
                    "--allow-write",
                    "--context-dir",
                    ".",
                    "--budget-usd",
                    "0.25",
                    "--no-fabric",
                    "audit repo"
                ]
                .into_iter()
                .map(str::to_owned)
            ),
            Ok(CliAction::Execute(CliMode::Run(Box::new(RunOptions {
                prompt: String::from("audit repo"),
                llm_fake: true,
                profile: None,
                provider: None,
                base_url: None,
                model: None,
                service_tier: None,
                spot_fallback: None,
                max_retries: None,
                system: None,
                max_tokens: None,
                ask_key: false,
                save_key: false,
                show_reasoning: None,
                repos: vec![(String::from("hexcore"), String::from("."))],
                max_turns: 12,
                allow_write: true,
                allow_net: false,
                edit_mode: None,
                phase: None,
                budget_usd: 0.25,
                fabric_socket: None,
                acumen_socket: None,
                allow_ephemeral_dev: false,
                no_fabric: true,
                context_dir: Some(String::from(".")),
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
            }))))
        );
        assert_eq!(
            parse_args(
                ["context", "init", "--dir", ".", "--initiative", "alpha"]
                    .into_iter()
                    .map(str::to_owned)
            ),
            Ok(CliAction::Execute(CliMode::Context(ContextCommand::Init {
                dir: Some(String::from(".")),
                initiative: Some(String::from("alpha")),
            })))
        );
        assert_eq!(
            parse_args(
                ["models", "--filter", "nemotron"]
                    .into_iter()
                    .map(str::to_owned)
            ),
            Ok(CliAction::Execute(CliMode::Models(ModelsOptions {
                provider: None,
                base_url: None,
                filter: Some(String::from("nemotron")),
            })))
        );
        assert_eq!(
            parse_args(
                [
                    "config",
                    "set",
                    "--provider",
                    "fireworks",
                    "--service-tier",
                    "spot",
                    "--spot-fallback",
                    "none"
                ]
                .into_iter()
                .map(str::to_owned)
            ),
            Ok(CliAction::Execute(CliMode::Config(ConfigCommand::Set {
                provider: Some(ProviderPreset::Fireworks),
                model: None,
                base_url: None,
                service_tier: Some(ServiceTier::Spot),
                spot_fallback: Some(SpotFallback::None),
                max_tokens: None,
                max_retries: None,
                show_reasoning: None,
                reasoning_effort: None,
            })))
        );
        assert_eq!(
            parse_args(["auth", "set", "fireworks"].into_iter().map(str::to_owned)),
            Ok(CliAction::Execute(CliMode::Auth(AuthCommand::Set {
                provider: ProviderPreset::Fireworks,
            })))
        );
        assert_eq!(
            parse_args(["ci", "task.json"].into_iter().map(str::to_owned)),
            Ok(CliAction::Execute(CliMode::Ci {
                work_item: String::from("task.json"),
                llm_fake: false,
            }))
        );
        assert_eq!(
            parse_args(
                [
                    "wave8-eval",
                    "--exp",
                    "s3",
                    "--acumen-socket",
                    "/run/acumen/acumen.sock",
                    "--spindle-socket",
                    "/run/spindle/spindle.sock",
                    "--out",
                    "/data/tmp/out",
                    "--max-cases",
                    "20"
                ]
                .into_iter()
                .map(str::to_owned)
            ),
            Ok(CliAction::Execute(CliMode::Wave8Eval(Box::new(
                super::Wave8EvalCliOptions {
                    exp: String::from("s3"),
                    acumen_socket: Some(String::from("/run/acumen/acumen.sock")),
                    dev_url: None,
                    spindle_socket: Some(String::from("/run/spindle/spindle.sock")),
                    e20v1: None,
                    out: String::from("/data/tmp/out"),
                    model: None,
                    base_sha256: None,
                    tier_sha256: None,
                    max_cases: 20,
                    allow_ephemeral_dev: false,
                }
            ))))
        );
    }

    #[test]
    fn rejects_farm_experiment_and_invalid_flags() {
        assert!(
            parse_args(
                ["farm", "--manifest", "m.jsonl"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args(
                ["experiment", "--bench-iters", "5"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args(
                ["run", "--repo", "missing_equals", "hi"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args(
                ["run", "--max-turns", "0", "hi"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args(
                ["run", "--budget-usd", "-1", "hi"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args(
                ["--internal-sandbox-reexec", "--pipe-fd", "2"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert_eq!(
            parse_args(
                ["--internal-sandbox-reexec", "--pipe-fd", "5"]
                    .into_iter()
                    .map(str::to_owned)
            ),
            Ok(CliAction::Execute(CliMode::InternalSandboxReexec {
                pipe_fd: 5
            }))
        );
        assert!(parse_args(["--bogus"].into_iter().map(str::to_owned)).is_err());
    }

    #[test]
    fn scrubs_secrets_and_loader_vars_from_child_env() {
        let env = [
            ("PATH", "/usr/bin"),
            ("OPENAI_API_KEY", "sk-secret"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("TERM", "xterm-256color"),
            ("AWS_SECRET_ACCESS_KEY", "aws-secret"),
        ];
        let clean = scrub_child_env_allowlist(env);
        assert_eq!(
            clean,
            vec![
                (String::from("PATH"), String::from("/usr/bin")),
                (String::from("TERM"), String::from("xterm-256color")),
            ]
        );
    }

    #[test]
    fn parses_edit_mode_and_no_bars_flags() {
        use hexcore_ports::containment::EditPosture;

        for (flag_val, expected) in [
            ("read-only", EditPosture::ReadOnly),
            ("ask-edits", EditPosture::AskEdits),
            ("auto-workspace", EditPosture::AutoWorkspace),
            ("no-bars", EditPosture::NoBars),
        ] {
            let parsed = parse_args(
                ["tui", "--edit-mode", flag_val]
                    .into_iter()
                    .map(str::to_owned),
            )
            .expect("parse --edit-mode");
            assert_eq!(
                parsed,
                CliAction::Execute(CliMode::Tui(Box::new(TuiOptions {
                    edit_mode: Some(expected),
                    ..TuiOptions::default()
                })))
            );
        }

        let nobars_tui = parse_args(["tui", "--no-bars"].into_iter().map(str::to_owned))
            .expect("parse tui --no-bars");
        assert_eq!(
            nobars_tui,
            CliAction::Execute(CliMode::Tui(Box::new(TuiOptions {
                edit_mode: Some(EditPosture::NoBars),
                ..TuiOptions::default()
            })))
        );

        let nobars_shorthand = parse_args(
            ["--no-bars", "run full host check"]
                .into_iter()
                .map(str::to_owned),
        )
        .expect("parse shorthand --no-bars");
        match nobars_shorthand {
            CliAction::Execute(CliMode::Run(opts)) => {
                assert_eq!(opts.edit_mode, Some(EditPosture::NoBars));
                assert_eq!(opts.prompt, "run full host check");
            }
            other => panic!("unexpected action: {other:?}"),
        }

        assert!(
            parse_args(
                ["tui", "--edit-mode", "bogus"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
        assert!(
            parse_args(
                ["tui", "--edit-mode", "read-only", "--no-bars"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_err()
        );
    }

    #[test]
    fn parses_engineering_phase_flags() {
        use super::{EngineeringPhase, OperatingPosture};
        for (raw, expected) in [
            ("open", EngineeringPhase::Open),
            ("spec-lock", EngineeringPhase::SpecLock),
            ("synthesize", EngineeringPhase::Synthesize),
        ] {
            let parsed = parse_args(
                ["tui", "--mode", "engineer", "--phase", raw]
                    .into_iter()
                    .map(str::to_owned),
            )
            .expect("parse --phase");
            match parsed {
                CliAction::Execute(CliMode::Tui(opts)) => {
                    assert_eq!(opts.phase, Some(expected));
                    assert_eq!(opts.mode, Some(OperatingPosture::Engineer));
                }
                other => panic!("unexpected action: {other:?}"),
            }
        }
        assert!(parse_args(["tui", "--phase", "bogus"].into_iter().map(str::to_owned)).is_err());
    }
}
