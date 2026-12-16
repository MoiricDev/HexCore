//! Runtime re-export of Layer-3 [`DialectRegistry`] plus atomic `SGNTCOUN`
//! filesystem receipt persistence.
//!
//! Pure [`DialectRegistry`] lives in Layer-3 `hexcore-app::dialect_registry`;
//! this module re-exports it for backward compatibility alongside host-side
//! atomic file I/O helpers.

use std::fs;
use std::io::Write as _;
use std::path::Path;

pub use hexcore_app::dialect_registry::DialectRegistry;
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
