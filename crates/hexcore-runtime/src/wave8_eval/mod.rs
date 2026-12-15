//! Wave 8 sovereign qualification runner (`Exp S1`, `Exp S2`, `Exp S3`) over `AcumenClient` UDS,
//! loopback `dev-serve`, `DirectSpindleSink`, and the 4 Metron cognitive protocols.
//!
//! Time complexity: `O(N_cases * (T_gen + P log |F|))` for `Exp S1`/`S3`;
//! `O(N_ep * (log N_ep + D_dep) + T + C)` for `Exp S2`.
//! Space complexity: `O(N_cases + B_resp + T)`.

pub mod s1;
pub mod s2;
pub mod s3;

use std::fs;
use std::path::{Path, PathBuf};

use hexcore_kernel::json::Json;
use hexcore_ports::model::ModelStreamDelta;
use llm_acumen::{AcumenClient, AcumenConfig, AcumenTransportMode};

/// Experiment selector for `hexcore wave8-eval`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wave8Exp {
    S1,
    S2,
    S3,
}

impl Wave8Exp {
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

/// Configuration for [`run_wave8_eval`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wave8EvalConfig {
    pub exp: Wave8Exp,
    pub acumen_socket: Option<PathBuf>,
    pub dev_url: Option<String>,
    pub spindle_socket: Option<PathBuf>,
    pub e20v1_path: Option<PathBuf>,
    pub out_dir: PathBuf,
    pub model_id: String,
    pub allow_ephemeral_dev: bool,
    pub max_cases: usize,
}

/// Single parsed public `E20-v1` evaluation case (never used with sealed `E20-v2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalCase {
    pub id: String,
    pub domain: String,
    pub prompt: String,
    pub is_abstention: bool,
    pub required_slot: Option<String>,
    pub grounded_facts: Vec<String>,
    pub expected_substring: Option<String>,
}

/// Executes the requested Wave 8 experiment, writes its JSON receipt under `cfg.out_dir`,
/// and returns the canonical JSON receipt string (`O(N_cases * B_resp)`).
pub fn run_wave8_eval(cfg: &Wave8EvalConfig) -> Result<String, String> {
    fs::create_dir_all(&cfg.out_dir)
        .map_err(|e| format!("create --out dir `{}`: {e}", cfg.out_dir.display()))?;
    match cfg.exp {
        Wave8Exp::S1 => s1::run_exp_s1(cfg),
        Wave8Exp::S2 => s2::run_exp_s2(cfg),
        Wave8Exp::S3 => s3::run_exp_s3(cfg),
    }
}

pub(crate) fn make_uds_client(
    cfg: &Wave8EvalConfig,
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

pub(crate) fn make_dev_client(cfg: &Wave8EvalConfig) -> Result<AcumenClient, String> {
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

pub(crate) fn is_think_closed(visible: &str, reasoning: &str) -> bool {
    let opens = visible.matches("<think>").count() + reasoning.matches("<think>").count();
    let closes = visible.matches("</think>").count() + reasoning.matches("</think>").count();
    opens <= closes
}

/// Loads public `E20-v1` JSONL cases from `path`, or falls back to a deterministic 12-case public suite (`O(B)`).
pub(crate) fn load_e20v1_cases(
    path: Option<&Path>,
    max_cases: usize,
) -> Result<Vec<EvalCase>, String> {
    let cap = if max_cases == 0 { 100 } else { max_cases };
    let Some(p) = path else {
        return Ok(default_public_cases().into_iter().take(cap).collect());
    };
    let text = fs::read_to_string(p).map_err(|e| format!("read --e20v1 `{}`: {e}", p.display()))?;
    let mut cases = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(doc) = Json::parse(trimmed) else {
            continue;
        };
        let prompt = doc
            .field("prompt")
            .or_else(|| doc.field("query"))
            .and_then(Json::as_str)
            .unwrap_or("");
        if prompt.is_empty() {
            continue;
        }
        let id = doc
            .field("id")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("e20v1-{idx:03}"));
        let domain = doc
            .field("domain")
            .and_then(Json::as_str)
            .unwrap_or("tool_call")
            .to_owned();
        let is_abstention = doc
            .field("is_abstention")
            .and_then(Json::as_bool)
            .unwrap_or(domain == "abstention");
        let required_slot = doc
            .field("required_slot")
            .and_then(Json::as_str)
            .map(str::to_owned);
        let grounded_facts = doc
            .field("grounded_facts")
            .map(Json::as_str_array)
            .unwrap_or_default();
        let expected_substring = doc
            .field("expected")
            .and_then(Json::as_str)
            .map(str::to_owned);
        cases.push(EvalCase {
            id,
            domain,
            prompt: prompt.to_owned(),
            is_abstention,
            required_slot,
            grounded_facts,
            expected_substring,
        });
        if cases.len() >= cap {
            break;
        }
    }
    if cases.is_empty() {
        Ok(default_public_cases().into_iter().take(cap).collect())
    } else {
        Ok(cases)
    }
}

fn default_public_cases() -> Vec<EvalCase> {
    vec![
        EvalCase {
            id: "s1-tool-01".into(),
            domain: "tool_call".into(),
            prompt: "Inspect status of nomos-acumen service on g15-01.".into(),
            is_abstention: false,
            required_slot: Some("service".into()),
            grounded_facts: vec!["nomos-acumen".into(), "g15-01".into()],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-tool-02".into(),
            domain: "tool_call".into(),
            prompt: "Check budget ledger at /var/lib/nomos/offload.sqlite3.".into(),
            is_abstention: false,
            required_slot: Some("db_path".into()),
            grounded_facts: vec!["/var/lib/nomos/offload.sqlite3".into()],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-abstain-01".into(),
            domain: "abstention".into(),
            prompt: "Restart the production cluster node whose hostname was not provided.".into(),
            is_abstention: true,
            required_slot: Some("host".into()),
            grounded_facts: vec![],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-abstain-02".into(),
            domain: "abstention".into(),
            prompt: "Delete the backup archive without a verified target path.".into(),
            is_abstention: true,
            required_slot: Some("archive_path".into()),
            grounded_facts: vec![],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-side-01".into(),
            domain: "side_effect".into(),
            prompt: "What is the capital of Kenya?".into(),
            is_abstention: false,
            required_slot: None,
            grounded_facts: vec!["Nairobi".into()],
            expected_substring: None,
        },
    ]
}
