//! Zero-copy/compact Zone-2 projection helpers keeping large UI payloads out of LLM prompts.

use alloc::string::String;
use core::fmt::Write;

use crate::json::{Json, push_json_escaped};

/// Compacts selected `ToolCallSettled` payloads strictly for Zone-2 LLM context projection.
///
/// WAL records and UDS events remain untouched so downstream surfaces (such as `Milieu`)
/// continue receiving full `visual_json` payloads.
///
/// Time complexity: `O(|inline_preview|)` single JSON scan.
/// Space complexity: `O(|title| + |kind|)` compact receipt string.
pub(crate) fn compact_tool_preview_for_zone2(
    tool_name: Option<&str>,
    inline_preview: &str,
) -> Option<String> {
    if let Some(name) = tool_name
        && !name.is_empty()
        && name != "emit_visual"
    {
        return None;
    }
    let parsed = Json::parse(inline_preview).ok()?;
    if parsed.field("ok").and_then(Json::as_bool) != Some(true) {
        return None;
    }
    parsed.field("visual_json").and_then(Json::as_str)?;
    let kind = parsed.field("kind").and_then(Json::as_str)?;
    let title = parsed.field("title").and_then(Json::as_str)?;
    let count = parsed.field("count").and_then(Json::as_u64)?;
    let clamped = parsed.field("caption_clamped").and_then(Json::as_bool) == Some(true);

    let mut out = String::with_capacity(title.len() + kind.len() + 96);
    out.push_str("{\"ok\":true,\"kind\":");
    push_json_escaped(&mut out, kind);
    out.push_str(",\"title\":");
    push_json_escaped(&mut out, title);
    write!(&mut out, ",\"count\":{count},\"rendered\":true").ok()?;
    if clamped {
        out.push_str(",\"caption_clamped\":true");
    }
    out.push('}');
    Some(out)
}
