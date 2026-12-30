//! Read-only, schema-validated `emit_visual` tool backed by zero-dep `graph-ir`.

use graph_ir::{VISUAL_DOCUMENT_JSON_SCHEMA, decode_document, encode_document, validate_document};
use hexcore_kernel::json::{Json, push_json_escaped};
use hexcore_kernel::ledger::TurnId;
use hexcore_ports::model::ToolSpec;
use hexcore_ports::surface::SurfaceEvent;
use hexcore_protocol::{EventPayload, EvidenceAdmission};

use crate::protocol_uds::emit::emit_v1_event;
use crate::protocol_uds::state::V1ChannelState;
use crate::session::SessionOutcome;
use crate::surface_driver::SurfaceChannel;

/// Returns the compact Zone-1 tool declaration for `emit_visual`.
#[must_use]
pub fn emit_visual_tool_spec() -> ToolSpec {
    ToolSpec {
        name: String::from("emit_visual"),
        description: String::from(
            "Emits a validated `graph-ir` visual card (`pipeline`, `layers`, `matrix`, `sequence`, or `graph`) rendered natively by Milieu Web, Mobile, and TUI. Validates IDs, edges, groups, and density budgets before publishing.",
        ),
        parameters_json: String::from(VISUAL_DOCUMENT_JSON_SCHEMA),
    }
}

/// Appends the concise visual-first guidance sentence to a Zone-1 system prompt when enabled.
pub(crate) fn append_visual_prompt_note(prompt: &mut String, enabled: bool) {
    if enabled {
        prompt.push_str(
            " When explaining architectures, pipelines, trade-off matrices, or execution flows, prefer calling `emit_visual` (or emitting a fenced ```visual JSON block) with concise labels instead of walls of prose or Mermaid.",
        );
    }
}

fn clamp_chars_ellipsis(input: &str, max_chars: usize) -> (String, bool) {
    if input.chars().count() <= max_chars {
        return (String::from(input), false);
    }
    let keep = max_chars.saturating_sub(1);
    let end = input
        .char_indices()
        .nth(keep)
        .map_or(input.len(), |(idx, _)| idx);
    let mut out = String::with_capacity(end + 3);
    out.push_str(&input[..end]);
    out.push('…');
    (out, true)
}

/// Decodes and validates an `emit_visual` JSON payload without touching the filesystem.
///
/// Returns `(result_json, ok, policy_denied)`.
#[must_use]
pub fn exec_emit_visual(args_json: &str) -> (String, bool, bool) {
    let mut doc = match decode_document(args_json) {
        Ok(d) => d,
        Err(err) => {
            let mut out = String::from("{\"ok\":false,\"errors\":[");
            push_json_escaped(&mut out, &format!("decode_error: {err}"));
            out.push_str("]}");
            return (out, false, false);
        }
    };
    let (clamped_title, title_clamped) =
        clamp_chars_ellipsis(&doc.title, graph_ir::validate::MAX_TITLE_CHARS);
    doc.title = clamped_title;
    let mut caption_clamped = title_clamped;
    if let Some(cap) = doc.caption.take() {
        let (clamped_cap, did_clamp) =
            clamp_chars_ellipsis(&cap, graph_ir::validate::MAX_CAPTION_CHARS);
        doc.caption = Some(clamped_cap);
        caption_clamped |= did_clamp;
    }
    if let Err(errs) = validate_document(&doc) {
        let mut out = String::from("{\"ok\":false,\"errors\":[");
        for (i, e) in errs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, &e.to_string());
        }
        out.push_str("]}");
        return (out, false, false);
    }
    let canonical = encode_document(&doc);
    let kind = doc.spec.kind_str();
    let count = doc.spec.primary_count();
    let mut out = String::with_capacity(canonical.len() + 160);
    out.push_str("{\"ok\":true,\"kind\":");
    push_json_escaped(&mut out, kind);
    out.push_str(",\"title\":");
    push_json_escaped(&mut out, &doc.title);
    out.push_str(&format!(",\"count\":{count}"));
    if caption_clamped {
        out.push_str(",\"caption_clamped\":true");
    }
    out.push_str(",\"visual_json\":");
    push_json_escaped(&mut out, &canonical);
    out.push('}');
    (out, true, false)
}

/// Extracts validated `graph-ir` visual payloads produced by `emit_visual` tool calls.
#[must_use]
pub fn extract_visual_evidence(outcome: &SessionOutcome) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for tr in &outcome.trajectory {
        for tc in &tr.tool_executions {
            if tc.tool_name != "emit_visual" || !tc.ok {
                continue;
            }
            let Ok(parsed) = Json::parse(&tc.result_json) else {
                continue;
            };
            if parsed.field("ok").and_then(Json::as_bool) != Some(true) {
                continue;
            }
            if let (Some(kind), Some(vjson)) = (
                parsed.field("kind").and_then(Json::as_str),
                parsed.field("visual_json").and_then(Json::as_str),
            ) {
                out.push((format!("visual · {kind}"), String::from(vjson)));
            }
        }
    }
    out
}

/// Emits `substrate · *` and any validated `visual · <kind>` `EvidencePublished` cards for a turn.
pub(crate) fn emit_v1_post_turn_cards(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    receipt: &crate::substrate_pool::SubstrateRouteReceipt,
    outcome: &SessionOutcome,
) {
    crate::protocol_uds::route_evidence::emit_v1_route_evidence(v1, wi, turn_id, receipt);
    emit_v1_visual_evidence(v1, wi, turn_id, outcome);
}

/// Emits `visual · <kind>` `EvidencePublished` cards for every validated `emit_visual` call.
pub fn emit_v1_visual_evidence(
    v1: &V1ChannelState,
    wi: u128,
    turn_id: u64,
    outcome: &SessionOutcome,
) {
    for (title, summary) in extract_visual_evidence(outcome) {
        emit_v1_event(
            v1,
            wi,
            EventPayload::EvidencePublished {
                turn_id,
                title,
                summary,
                artifact_ref: None,
                admission: EvidenceAdmission::Checked,
                exit: None,
            },
        );
    }
}

/// Pushes standard turn evidence plus any validated `emit_visual` cards onto a [`SurfaceChannel`].
pub(crate) fn push_surface_turn_evidence(
    channel: &SurfaceChannel,
    turn_id: TurnId,
    outcome: &SessionOutcome,
) {
    let title = if outcome.verified_citations > 0 {
        format!("Grounded citations ({})", outcome.verified_citations)
    } else {
        format!("Tool trace ({} calls)", outcome.tool_calls)
    };
    let summary = outcome
        .trajectory
        .last()
        .and_then(|tr| tr.tool_executions.last())
        .map(|t| format!("{} · {}B verified", t.tool_name, t.result_json.len()))
        .unwrap_or_else(|| {
            if outcome.verified_citations > 0 {
                format!(
                    "{} verified workspace citations",
                    outcome.verified_citations
                )
            } else {
                format!("{} tool calls executed", outcome.tool_calls)
            }
        });
    channel.push_event(SurfaceEvent::EvidencePublished {
        turn_id,
        title,
        summary,
        artifact_ref: None,
    });
    for (vtitle, vsummary) in extract_visual_evidence(outcome) {
        channel.push_event(SurfaceEvent::EvidencePublished {
            turn_id,
            title: vtitle,
            summary: vsummary,
            artifact_ref: None,
        });
    }
}
