//! Runtime `Qwen 4` composition facade and atomic `SGNTCOUN` receipt persistence.
//!
//! Re-exports pure `#![no_std]` kernel types from [`hexcore_kernel::qwen4`] and
//! [`hexcore_kernel::council`], and isolates filesystem persistence strictly at
//! the runtime boundary (never touching `/tmp` or `/dev/shm`).

use std::fs;
use std::io::Write as _;
use std::path::Path;

pub use hexcore_kernel::council::{
    COUNCIL_RECEIPT_MAGIC, COUNCIL_RECEIPT_MAX_BYTES, CouncilDisagreementGrader, CouncilError,
    CouncilGradeReport, CouncilVerdict, DeterministicVerifierRules, DisagreementContrastRecord,
    GradedTeacherOutcome, TeacherCouncilReceipt, TeacherTrace, TeacherVote,
    compute_council_receipt_sha256, decode_teacher_council_receipt, encode_teacher_council_receipt,
    sha256_digest, verify_teacher_council_receipt,
};
pub use hexcore_kernel::qwen4::{
    ParsedQwen4ToolCall, Qwen4ParamSpec, Qwen4ParamType, Qwen4RawArgValue, Qwen4ReasoningConfig,
    Qwen4ReasoningController, Qwen4ReasoningEffort, Qwen4ToolDecision, Qwen4ToolGrammar,
    Qwen4ToolParseError, Qwen4ToolSchema, Qwen4ToolWireFormat, ReasoningEffortDecision,
    ReasoningTurnSignal, parse_qwen4_tool_calls, validate_qwen4_tool_call,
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
