//! Sovereign evaluation harness (`Exp S1`, `Exp S2`, `Exp S3`) over `AcumenClient` UDS,
//! loopback `dev-serve`, `DirectSpindleSink`, and the 4 Metron cognitive protocols.
//!
//! Time complexity: `O(N_cases * (T_gen + P log |F|))` for `Exp S1`/`S3`;
//! `O(N_ep * (log N_ep + D_dep) + T + C)` for `Exp S2`.
//! Space complexity: `O(N_cases + B_resp + T)`.

mod cases;
pub mod s1;
#[cfg(feature = "experimental-world-model")]
pub mod s2;
pub mod s3;
pub(crate) mod tool_extract;

use std::fs;
use std::path::PathBuf;

use hexcore_kernel::tool_call::ToolCallParser;
use hexcore_ports::model::{ModelStreamDelta, StratifiedPrompt};
use llm_acumen::{AcumenClient, AcumenConfig, AcumenTransportMode};

pub use cases::EvalCase;
pub(crate) use cases::load_e20v1_cases;
pub use tool_extract::{extract_model_tool_args, extract_model_tool_args_with_parser};

/// Experiment selector for `eval_harness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalExperiment {
    S1,
    S2,
    S3,
}

impl EvalExperiment {
    /// Parses `s1`, `s2`, or `s3` (case-insensitive, `O(1)`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "s1" | "exp-s1" => Ok(Self::S1),
            "s2" | "exp-s2" => Ok(Self::S2),
            "s3" | "exp-s3" => Ok(Self::S3),
            other => Err(format!(
                "unknown --exp `{other}`; expected `s1`, `s2`, or `s3`"
            )),
        }
    }

    /// Returns canonical experiment label (`O(1)`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S1 => "s1",
            Self::S2 => "s2",
            Self::S3 => "s3",
        }
    }
}

/// Configuration for [`run_eval_harness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalHarnessConfig {
    pub exp: EvalExperiment,
    pub acumen_socket: Option<PathBuf>,
    pub dev_url: Option<String>,
    pub spindle_socket: Option<PathBuf>,
    pub e20v1_path: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub model_id: String,
    pub base_sha256: Option<String>,
    pub tier_sha256: Option<String>,
    pub allow_ephemeral_dev: bool,
    pub max_cases: usize,
}

/// Validates and normalizes an optional 64-character hex SHA-256 digest (`O(1)`).
pub fn resolve_sha256_or_default(
    flag: &str,
    raw: Option<&str>,
    fallback_char: char,
) -> Result<String, String> {
    match raw {
        None => Ok(std::iter::repeat_n(fallback_char, 64).collect()),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid {flag}: expected 64 ASCII hex chars, got `{trimmed}`"
                ));
            }
            Ok(trimmed.to_ascii_lowercase())
        }
    }
}

/// Executes the requested evaluation experiment, writes its JSON receipt under `cfg.out_dir`,
/// and returns the canonical JSON receipt string (`O(N_cases * B_resp)`).
pub fn run_eval_harness(cfg: &EvalHarnessConfig) -> Result<String, String> {
    run_eval_harness_with_parser(cfg, None)
}

/// Executes the requested evaluation experiment using an optional outer dialect [`ToolCallParser`].
pub fn run_eval_harness_with_parser(
    cfg: &EvalHarnessConfig,
    dialect_parser: Option<&dyn ToolCallParser>,
) -> Result<String, String> {
    fs::create_dir_all(&cfg.out_dir)
        .map_err(|e| format!("create --out dir `{}`: {e}", cfg.out_dir.display()))?;
    match cfg.exp {
        EvalExperiment::S1 => s1::run_exp_s1_with_parser(cfg, dialect_parser),
        #[cfg(feature = "experimental-world-model")]
        EvalExperiment::S2 => s2::run_exp_s2(cfg),
        #[cfg(not(feature = "experimental-world-model"))]
        EvalExperiment::S2 => Err(String::from(
            "Exp S2 requires `--features experimental-world-model`",
        )),
        EvalExperiment::S3 => s3::run_exp_s3(cfg),
    }
}

pub(crate) fn make_uds_client(
    cfg: &EvalHarnessConfig,
    voc_force_close: bool,
) -> Result<AcumenClient, String> {
    let sock = cfg
        .acumen_socket
        .as_ref()
        .ok_or_else(|| String::from("missing required --acumen-socket <path>"))?;
    let mut client = AcumenClient::new(AcumenConfig {
        transport: AcumenTransportMode::UnixSocket {
            path: sock.clone(),
            allow_ephemeral_dev: cfg.allow_ephemeral_dev,
        },
        model_id: cfg.model_id.clone(),
        read_timeout_ms: 30_000,
    })
    .map_err(|e| format!("acumen UDS client init: {e:?}"))?;
    client.set_voc_force_close_think(voc_force_close);
    Ok(client)
}

pub(crate) fn make_dev_client(cfg: &EvalHarnessConfig) -> Result<AcumenClient, String> {
    let raw = cfg
        .dev_url
        .as_deref()
        .ok_or_else(|| String::from("missing --dev-url <127.0.0.1:port>"))?;
    let stripped = raw
        .trim()
        .strip_prefix("http://")
        .unwrap_or(raw.trim())
        .split('/')
        .next()
        .unwrap_or(raw.trim());
    AcumenClient::new(AcumenConfig {
        transport: AcumenTransportMode::LoopbackDevHttp {
            addr: stripped.to_owned(),
        },
        model_id: cfg.model_id.clone(),
        read_timeout_ms: 30_000,
    })
    .map_err(|e| format!("acumen loopback dev client init: {e:?}"))
}

pub(crate) fn collect_output_text(deltas: &[ModelStreamDelta]) -> (String, String) {
    let mut visible = String::new();
    let mut reasoning = String::new();
    for d in deltas {
        match d {
            ModelStreamDelta::VisibleTextDelta(t) => visible.push_str(t),
            ModelStreamDelta::ReasoningDelta(r) => reasoning.push_str(r),
            _ => {}
        }
    }
    (visible, reasoning)
}

/// Builds a ChatML-framed [`StratifiedPrompt`] for `acumen-cli serve-uds` (`O(|system| + |user|)`).
///
/// Keeps `zone2` empty so `(zone1_sha256, zone2_sha256)` hits Acumen's `PrefixSlotTable`, and
/// appends `<think>\n` for `24b` models to match `native_backend_24b` (`in_think = true`).
pub(crate) fn make_uds_chatml_prompt(
    system: &str,
    user: &str,
    model_id: &str,
    version: u64,
    max_tokens: u32,
    turn_id: u64,
) -> StratifiedPrompt {
    let zone1 = format!("<|im_start|>system\n{system}<|im_end|>\n");
    let think_suffix = if model_id.to_ascii_lowercase().contains("24b") {
        "<think>\n"
    } else {
        ""
    };
    let zone3 =
        format!("<|im_start|>user\n{user}<|im_end|>\n<|im_start|>assistant\n{think_suffix}");
    StratifiedPrompt::flat(
        zone1.into_bytes(),
        Vec::new(),
        version,
        zone3.into_bytes(),
        max_tokens,
        turn_id,
    )
}

/// Builds a raw role-separated [`StratifiedPrompt`] for `acumen-cli dev-serve` HTTP `/v1/chat/completions`,
/// where `dev-serve` applies ChatML wrapping itself (`O(|system| + |user|)`).
pub(crate) fn make_dev_chat_prompt(
    system: &str,
    user: &str,
    version: u64,
    max_tokens: u32,
    turn_id: u64,
) -> StratifiedPrompt {
    StratifiedPrompt::flat(
        system.as_bytes().to_vec(),
        Vec::new(),
        version,
        user.as_bytes().to_vec(),
        max_tokens,
        turn_id,
    )
}

pub(crate) fn is_think_closed(visible: &str, reasoning: &str) -> bool {
    let opens = visible.matches("<think>").count() + reasoning.matches("<think>").count();
    let closes = visible.matches("</think>").count() + reasoning.matches("</think>").count();
    closes >= opens && (reasoning.is_empty() || closes > 0)
}
