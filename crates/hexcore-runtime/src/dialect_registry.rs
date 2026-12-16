//! Model-agnostic runtime [`DialectRegistry`] and atomic `SGNTCOUN` receipt persistence.
//!
//! Outer dialect adapters (`adapters/dialect-*`) register against
//! [`hexcore_ports::dialect::ModelDialectAdapterPort`] at the composition root
//! (`hexcore-cli`), keeping `hexcore-runtime` completely free of model-specific crates.

use std::fs;
use std::io::Write as _;
use std::path::Path;

pub use hexcore_ports::dialect::{
    COUNCIL_RECEIPT_MAGIC, COUNCIL_RECEIPT_MAX_BYTES, CouncilDisagreementGrader, CouncilError,
    CouncilGradeReport, CouncilVerdict, DeterministicVerifierRules, DisagreementContrastRecord,
    GradedTeacherOutcome, JsonObjectToolCallParser, ModelDialectAdapterPort, RawToolArgValue,
    ReasoningBudgetConfig, ReasoningBudgetController, ReasoningEffort, ReasoningEffortDecision,
    ReasoningTurnSignal, TeacherCouncilReceipt, TeacherTrace, TeacherVote, ToolCallDecision,
    ToolCallEnvelope, ToolCallParseError, ToolCallParser, ToolCallSyntax, ToolGrammar,
    ToolParamSpec, ToolParamType, ToolSchema, compute_council_receipt_sha256,
    decode_teacher_council_receipt, encode_teacher_council_receipt, sha256_digest,
    validate_tool_call_envelope, verify_teacher_council_receipt,
};

use hexcore_kernel::context::ModelDialect;

use crate::catalog::{
    default_usable_input_tokens, resolve_custody_and_fidelity, resolve_model_dialect,
};

/// Dynamic runtime registry dispatching to outer [`ModelDialectAdapterPort`] implementations.
#[derive(Default)]
pub struct DialectRegistry {
    adapters: Vec<Box<dyn ModelDialectAdapterPort>>,
}

impl DialectRegistry {
    /// Creates an empty registry (`O(1)`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            adapters: Vec::new(),
        }
    }

    /// Registers an outer dialect adapter (`O(1)` amortized).
    pub fn register(&mut self, adapter: Box<dyn ModelDialectAdapterPort>) {
        self.adapters.push(adapter);
    }

    /// Returns the number of registered outer adapters (`O(1)`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.adapters.len()
    }

    /// Returns `true` when no outer adapters are registered (`O(1)`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    /// Finds the first registered outer adapter matching `model_id` (`O(A * |model_id|)`).
    #[must_use]
    pub fn find_for_model(&self, model_id: &str) -> Option<&dyn ModelDialectAdapterPort> {
        self.adapters
            .iter()
            .find(|a| a.matches_model(model_id))
            .map(Box::as_ref)
    }

    /// Resolves a [`ModelDialect`] via registered outer adapters first, falling back to `catalog` (`O(A)`).
    #[must_use]
    pub fn resolve_dialect(&self, provider: &str, model_id: &str) -> ModelDialect {
        if let Some(adapter) = self.find_for_model(model_id) {
            let (custody, fidelity) = resolve_custody_and_fidelity(provider, model_id);
            return adapter.resolve_dialect(custody, fidelity, model_id);
        }
        resolve_model_dialect(provider, model_id)
    }

    /// Resolves usable input token budget via registered outer adapters first (`O(A)`).
    #[must_use]
    pub fn usable_input_tokens(&self, model_id: &str) -> u64 {
        if let Some(adapter) = self.find_for_model(model_id) {
            return adapter.usable_input_tokens(model_id);
        }
        default_usable_input_tokens(model_id)
    }

    /// Extracts canonical JSON tool arguments using the registered adapter for `model_id` (`O(A + B)`).
    #[must_use]
    pub fn extract_tool_args(
        &self,
        model_id: &str,
        visible: &str,
        req_slot: &str,
    ) -> Option<String> {
        let adapter = self.find_for_model(model_id)?;
        let calls = adapter.parse_tool_calls(visible).ok()?;
        let mut first_valid: Option<String> = None;
        for call in &calls {
            let encoded = call.canonical_args_json();
            if call.raw_args.contains_key(req_slot) {
                return Some(encoded);
            }
            if first_valid.is_none() {
                first_valid = Some(encoded);
            }
        }
        first_valid
    }
}

/// Atomically writes a verified `SGNTCOUN` wire receipt to `path` via a sibling
/// staging file + `sync_all` + `rename` (`O(B)` time & space).
pub fn write_council_receipt_atomic(
    path: &Path,
    report: &CouncilGradeReport,
) -> Result<(), String> {
    verify_teacher_council_receipt(&report.receipt)
        .map_err(|e| format!("council receipt verification failed before write: {e:?}"))?;
    let wire = encode_teacher_council_receipt(&report.receipt)
        .map_err(|e| format!("council receipt encoding failed: {e:?}"))?;
    if wire != report.sgntcoun_wire_bytes {
        return Err(String::from(
            "council report wire bytes diverged from canonical re-encoding",
        ));
    }

    let parent = path
        .parent()
        .ok_or_else(|| format!("receipt path `{}` has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create receipt dir `{}`: {e}", parent.display()))?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("invalid receipt file name `{}`", path.display()))?;
    let staging = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut file = fs::File::create(&staging)
        .map_err(|e| format!("failed to create staging `{}`: {e}", staging.display()))?;
    file.write_all(&wire)
        .map_err(|e| format!("failed to write staging `{}`: {e}", staging.display()))?;
    file.sync_all()
        .map_err(|e| format!("failed to fsync staging `{}`: {e}", staging.display()))?;
    drop(file);

    fs::rename(&staging, path).map_err(|e| {
        let _ = fs::remove_file(&staging);
        format!("failed to rename staging to `{}`: {e}", path.display())
    })
}

/// Reads and cryptographically verifies an `SGNTCOUN` wire receipt from `path` (`O(B)`).
pub fn read_and_verify_council_receipt(path: &Path) -> Result<TeacherCouncilReceipt, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to stat receipt `{}`: {e}", path.display()))?;
    if meta.len() as usize > COUNCIL_RECEIPT_MAX_BYTES {
        return Err(format!(
            "receipt `{}` exceeds max wire size ({} > {})",
            path.display(),
            meta.len(),
            COUNCIL_RECEIPT_MAX_BYTES
        ));
    }
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read receipt `{}`: {e}", path.display()))?;
    decode_teacher_council_receipt(&bytes).map_err(|e| {
        format!(
            "SGNTCOUN verification failed for `{}`: {e:?}",
            path.display()
        )
    })
}
