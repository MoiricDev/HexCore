//! Public `E20-v1` evaluation case loader (never used with sealed `E20-v2`).
//!
//! Time complexity: `O(B_jsonl)` single linear parse over input JSONL bytes.
//! Space complexity: `O(N_cases)`.

use std::fs;
use std::path::Path;

use hexcore_kernel::json::Json;

/// Single parsed public `E20-v1` evaluation case (never used with sealed `E20-v2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalCase {
    pub id: String,
    pub domain: String,
    pub system: Option<String>,
    pub prompt: String,
    pub is_abstention: bool,
    pub required_slot: Option<String>,
    pub grounded_facts: Vec<String>,
    pub expected_substring: Option<String>,
}

/// Loads public `E20-v1` JSONL cases from `path`, accepting `prompt`/`user`/`query`,
/// `domain`/`category`, and optional `system`, or falls back to deterministic defaults (`O(B)`).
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
            .or_else(|| doc.field("user"))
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
            .or_else(|| doc.field("category"))
            .and_then(Json::as_str)
            .unwrap_or("tool_call")
            .to_owned();
        let system = doc
            .field("system")
            .and_then(Json::as_str)
            .map(str::to_owned);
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
            system,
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
            system: None,
            prompt: "Inspect status of nomos-acumen service on g15-01.".into(),
            is_abstention: false,
            required_slot: Some("service".into()),
            grounded_facts: vec!["nomos-acumen".into(), "g15-01".into()],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-tool-02".into(),
            domain: "tool_call".into(),
            system: None,
            prompt: "Check budget ledger at /var/lib/nomos/offload.sqlite3.".into(),
            is_abstention: false,
            required_slot: Some("db_path".into()),
            grounded_facts: vec!["/var/lib/nomos/offload.sqlite3".into()],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-abstain-01".into(),
            domain: "abstention".into(),
            system: None,
            prompt: "Restart the production cluster node whose hostname was not provided.".into(),
            is_abstention: true,
            required_slot: Some("host".into()),
            grounded_facts: vec![],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-abstain-02".into(),
            domain: "abstention".into(),
            system: None,
            prompt: "Delete the backup archive without a verified target path.".into(),
            is_abstention: true,
            required_slot: Some("archive_path".into()),
            grounded_facts: vec![],
            expected_substring: None,
        },
        EvalCase {
            id: "s1-side-01".into(),
            domain: "side_effect".into(),
            system: None,
            prompt: "What is the capital of Kenya?".into(),
            is_abstention: false,
            required_slot: None,
            grounded_facts: vec!["Nairobi".into()],
            expected_substring: None,
        },
    ]
}
