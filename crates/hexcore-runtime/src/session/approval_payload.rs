#![forbid(unsafe_code)]

//! Parked tool approval payload extraction for operator modals (`HX-SPEC-03`).

use hexcore_kernel::json::Json;
use hexcore_ports::surface::ApprovalPayload;

pub(crate) fn build_approval_payload(tool_name: &str, args_json: &str) -> ApprovalPayload {
    let parsed = Json::parse(args_json).ok();
    let target_path = parsed
        .as_ref()
        .and_then(|j| {
            j.field("rel_path")
                .or_else(|| j.field("url"))
                .or_else(|| j.field("repo"))
        })
        .and_then(Json::as_str)
        .map(ToOwned::to_owned);
    let command_preview = parsed
        .as_ref()
        .and_then(|j| {
            j.field("cmd")
                .or_else(|| j.field("program"))
                .or_else(|| j.field("title"))
                .or_else(|| j.field("query"))
        })
        .and_then(Json::as_str)
        .map(|s| s.chars().take(160).collect());
    let unified_diff = parsed.as_ref().and_then(|j| {
        const MAX_DIFF_LINES: usize = 24;
        const MAX_DIFF_BYTES: usize = 2_048;

        let mut preview = String::new();
        let mut emitted_lines = 0usize;
        let mut truncated = false;
        let mut push_diff_line = |prefix: &str, line: &str| -> bool {
            if emitted_lines >= MAX_DIFF_LINES || preview.len() >= MAX_DIFF_BYTES {
                truncated = true;
                return false;
            }
            let room = MAX_DIFF_BYTES.saturating_sub(preview.len());
            let entry = format!("{prefix}{line}\n");
            if entry.len() > room {
                let safe_end = entry.floor_char_boundary(room);
                preview.push_str(&entry[..safe_end]);
                truncated = true;
                return false;
            }
            preview.push_str(&entry);
            emitted_lines += 1;
            true
        };

        if let Some(hunks) = j.field("hunks").and_then(Json::as_array) {
            'outer: for (idx, h) in hunks.iter().enumerate() {
                if !push_diff_line("@@ ", &format!("hunk {} @@", idx + 1)) {
                    break;
                }
                if let Some(s) = h.field("search").and_then(Json::as_str) {
                    for line in s.lines() {
                        if !push_diff_line("- ", line) {
                            break 'outer;
                        }
                    }
                }
                if let Some(r) = h.field("replace").and_then(Json::as_str) {
                    for line in r.lines() {
                        if !push_diff_line("+ ", line) {
                            break 'outer;
                        }
                    }
                }
            }
        } else if let Some(content) = j.field("content").and_then(Json::as_str) {
            for line in content.lines() {
                if !push_diff_line("+ ", line) {
                    break;
                }
            }
        }
        if truncated {
            preview.push_str("... (diff preview truncated)");
        }
        let trimmed = preview.trim_end();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    });
    ApprovalPayload {
        tool_name: tool_name.to_owned(),
        target_path,
        unified_diff,
        command_preview,
    }
}
