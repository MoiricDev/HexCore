//! Structured parser for `cargo check --message-format=json` compiler diagnostics.

use hexcore_kernel::json::Json;

/// Minimal compiler diagnostic span extracted from `rustc` JSON messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustcDiagnosticSpan {
    pub level: String,
    pub code: Option<String>,
    pub message: String,
    pub file_name: String,
    pub line_start: u32,
    pub line_end: u32,
}

impl RustcDiagnosticSpan {
    /// Formats a compact Zone-2 summary line suitable for Gate 3 deadlock arbitration (`O(|msg|)`).
    #[must_use]
    pub fn to_summary_line(&self) -> String {
        let code_tag = self.code.as_deref().unwrap_or("E????");
        format!(
            "[{}] {} {}:{}-{}: {}",
            self.level, code_tag, self.file_name, self.line_start, self.line_end, self.message
        )
    }
}

/// Parses newline-delimited `cargo check --message-format=json` output into structured spans
/// (`O(B)` time & auxiliary space). Skips non-diagnostic JSON lines cleanly.
#[must_use]
pub fn parse_rustc_json_diagnostics(stdout: &str) -> Vec<RustcDiagnosticSpan> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(root) = Json::parse(trimmed) else {
            continue;
        };
        if root.field("reason").and_then(Json::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(msg_obj) = root.field("message") else {
            continue;
        };
        let Some(level) = msg_obj.field("level").and_then(Json::as_str) else {
            continue;
        };
        if level != "error" && level != "warning" {
            continue;
        }
        let code = msg_obj
            .field("code")
            .and_then(|c| c.field("code"))
            .and_then(Json::as_str)
            .map(str::to_owned);
        let message = msg_obj
            .field("message")
            .and_then(Json::as_str)
            .map(str::to_owned)
            .unwrap_or_else(String::new);
        let (file_name, line_start, line_end) = match msg_obj
            .field("spans")
            .and_then(Json::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|s| s.field("is_primary").and_then(Json::as_bool) == Some(true))
                    .or_else(|| arr.first())
            }) {
            Some(span) => (
                span.field("file_name")
                    .and_then(Json::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(String::new),
                span.field("line_start")
                    .and_then(Json::as_u64)
                    .and_then(|u| u32::try_from(u).ok())
                    .unwrap_or(1),
                span.field("line_end")
                    .and_then(Json::as_u64)
                    .and_then(|u| u32::try_from(u).ok())
                    .unwrap_or(1),
            ),
            None => (String::new(), 1, 1),
        };
        out.push(RustcDiagnosticSpan {
            level: level.to_owned(),
            code,
            message,
            file_name,
            line_start,
            line_end,
        });
    }
    out
}

/// Returns `true` when any diagnostic indicates a cross-boundary error (lifetime, trait coherence,
/// borrow-checker, or missing type) rather than a trivial warning (`O(D)`).
#[must_use]
pub fn has_error_diagnostics(diags: &[RustcDiagnosticSpan]) -> bool {
    diags.iter().any(|d| d.level == "error")
}
