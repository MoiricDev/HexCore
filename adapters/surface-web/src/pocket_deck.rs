#![forbid(unsafe_code)]

//! Pure `#![no_std]`-compatible / `wasm32-unknown-unknown` Pocket Deck state reducer
//! and deterministic A2UI Swipeable Hunk Deck HTML emitter (`hexcore_surface_web::pocket_deck`).

use hexcore_ports::seam::SeamDirectory;
use hexcore_ports::surface::{
    ApprovalPayload, DeltaBatch, EventStreamPort, SurfaceEvent, SurfaceSnapshot, TurnStatus,
    WorkItemId,
};
use hexcore_ui::{
    DiffHunk, DiffLineKind, InteractionState, MobileTab, UiConfig, UiWorkspaceStore,
    filter_at_candidates, format_line_steer_anchor, mount_default_ui_seams, parse_unified_diff,
};

use crate::{push_html_escaped, render_workspace_html};

/// WASM-portable single-store Pocket Deck engine sharing [`UiWorkspaceStore`],
/// [`parse_unified_diff`], and [`filter_at_candidates`] with the TUI without lateral coupling.
pub struct PocketDeckEngine {
    store: UiWorkspaceStore,
    seams: SeamDirectory,
}

impl PocketDeckEngine {
    /// Creates a new [`PocketDeckEngine`] initialized with default UI extension seams.
    #[must_use]
    pub fn new(cfg: UiConfig, workspace_files: Vec<String>) -> Self {
        let mut seams = SeamDirectory::new();
        mount_default_ui_seams(&mut seams);
        let mut store = UiWorkspaceStore::new(cfg);
        if !workspace_files.is_empty() {
            store.set_workspace_files(workspace_files);
        }
        Self { store, seams }
    }

    /// Borrowed reference to the underlying [`UiWorkspaceStore`].
    #[must_use]
    pub const fn store(&self) -> &UiWorkspaceStore {
        &self.store
    }

    /// Mutable reference to the underlying [`UiWorkspaceStore`].
    pub fn store_mut(&mut self) -> &mut UiWorkspaceStore {
        &mut self.store
    }

    /// Applies an authoritative [`SurfaceSnapshot`] resync.
    pub fn apply_snapshot(&mut self, snapshot: SurfaceSnapshot) {
        self.store.apply_snapshot(snapshot);
    }

    /// Re-applies retained `RuntimeTelemetry` and `WorkflowProgress` so a fresh page load shows the
    /// last turn's tokens, cache hits, zone pressure, and workflow steps (snapshots carry records only).
    pub fn replay_run_state(&mut self, stream: &mut dyn EventStreamPort, wi: WorkItemId) {
        let Ok(DeltaBatch::Events { events, .. }) = stream.poll_deltas(wi, 0, 4_096) else {
            return;
        };
        let mut replayed_workflow = false;
        for ev in events {
            let wf = matches!(ev.payload, SurfaceEvent::WorkflowProgress { .. });
            if wf || matches!(ev.payload, SurfaceEvent::RuntimeTelemetry { .. }) {
                replayed_workflow |= wf;
                self.store.apply_surface_event(ev.payload);
            }
        }
        if replayed_workflow && self.store.turn_status == TurnStatus::Sealed {
            self.store.runtime.progress_pct = 100;
        }
    }

    /// Applies a sequenced [`SurfaceEvent`] delta identically to `surface-tui`.
    pub fn apply_event(&mut self, event: SurfaceEvent) {
        self.store.apply_surface_event(event);
    }

    /// Filters registered `@file` candidates using subsequence fuzzy ranking.
    #[must_use]
    pub fn fuzzy_workspace_files(&self, query: &str, limit: usize) -> Vec<&str> {
        filter_at_candidates(&self.store.daily.workspace_files, query, limit.max(1))
    }

    /// Projects the current [`UiWorkspaceStore`] into responsive Desktop + Mobile Pocket Deck HTML.
    #[must_use]
    pub fn render_html(&self) -> String {
        render_workspace_html(&self.store, Some(&self.seams))
    }
}

/// Renders a unified diff (`ApprovalPayload.unified_diff`) into a deterministic A2UI
/// Swipeable Hunk Deck with `@file:L<line>` tap-line-to-steer rows (`0` LLM markup tokens).
#[must_use]
pub fn render_diff_hunk_deck_html(
    turn_id: u64,
    raw_diff: &str,
    fallback_path: Option<&str>,
) -> String {
    let hunks = parse_unified_diff(raw_diff, fallback_path);
    if hunks.is_empty() {
        return String::new();
    }
    let total = hunks.len();
    let mut out = String::with_capacity(1024 + raw_diff.len());
    out.push_str("<div class=\"hx-hunk-deck\" data-hunk-deck=\"");
    push_u64_str(&mut out, turn_id);
    out.push_str("\" data-hunk-count=\"");
    push_u64_str(&mut out, total as u64);
    out.push_str("\" data-hunk-idx=\"0\"><div class=\"hx-hunk-top\"><span class=\"b pt\">Swipeable Hunk Deck</span><span class=\"mut\" style=\"font-size:0.8rem\">Tap any line to steer · ");
    push_u64_str(&mut out, total as u64);
    out.push_str(" hunk(s)</span></div>");

    for (idx, hunk) in hunks.iter().enumerate() {
        render_single_hunk_panel(&mut out, idx, total, hunk);
    }

    if total > 1 {
        out.push_str("<div class=\"hx-hunk-nav\"><button type=\"button\" class=\"btn\" data-hunk-prev=\"1\">← Prev</button><span class=\"mut\" data-hunk-counter=\"1\">1 / ");
        push_u64_str(&mut out, total as u64);
        out.push_str("</span><button type=\"button\" class=\"btn\" data-hunk-next=\"1\">Next →</button></div>");
    }
    out.push_str("</div>");
    out
}

fn render_single_hunk_panel(out: &mut String, idx: usize, total: usize, hunk: &DiffHunk) {
    out.push_str("<div class=\"hx-hunk-panel\" data-hunk-slide=\"");
    push_u64_str(out, idx as u64);
    out.push('"');
    if idx > 0 {
        out.push_str(" hidden");
    }
    out.push_str("><div class=\"hx-hunk-hdr\"><span class=\"b\">");
    push_html_escaped(out, &hunk.file_path);
    out.push_str("</span><span class=\"mut\">Hunk ");
    push_u64_str(out, (idx + 1) as u64);
    out.push('/');
    push_u64_str(out, total as u64);
    out.push_str(" · +");
    push_u64_str(out, u64::from(hunk.additions));
    out.push_str(" -");
    push_u64_str(out, u64::from(hunk.deletions));
    out.push_str("</span></div><div class=\"hx-diff-scroll\"><table class=\"hx-diff-tbl\"><tbody>");

    for line in &hunk.lines {
        let row_cls = match line.kind {
            DiffLineKind::Addition => "hx-diff-row is-add",
            DiffLineKind::Deletion => "hx-diff-row is-del",
            DiffLineKind::Context => "hx-diff-row",
        };
        let anchor_ln = line.anchor_line().unwrap_or(1);
        let anchor = format_line_steer_anchor(&hunk.file_path, anchor_ln);
        out.push_str("<tr class=\"");
        out.push_str(row_cls);
        out.push_str("\" data-steer-anchor=\"");
        push_html_escaped(out, &anchor);
        out.push_str("\"><td class=\"hx-diff-ln\">");
        if let Some(o) = line.old_line {
            push_u64_str(out, u64::from(o));
        }
        out.push_str("</td><td class=\"hx-diff-ln\">");
        if let Some(n) = line.new_line {
            push_u64_str(out, u64::from(n));
        }
        out.push_str("</td><td class=\"hx-diff-sig\">");
        out.push(line.kind.glyph());
        out.push_str("</td><td class=\"hx-diff-code\">");
        push_html_escaped(out, &line.content);
        out.push_str("</td></tr>");
    }
    out.push_str("</tbody></table></div></div>");
}

fn push_u64_str(out: &mut String, mut n: u64) {
    if n == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut pos = 20usize;
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    for &b in &buf[pos..] {
        out.push(b as char);
    }
}

pub(crate) fn render_approval_card(
    out: &mut String,
    turn_id: u64,
    question: &str,
    consequence: &str,
    digest_hex: Option<&str>,
    state: InteractionState,
    approval: Option<&ApprovalPayload>,
) {
    let dis_attr = if matches!(
        state,
        InteractionState::Pending | InteractionState::Disabled
    ) {
        " disabled aria-disabled=\"true\""
    } else {
        ""
    };
    let d_str = digest_hex.unwrap_or("");
    let applying = if matches!(state, InteractionState::Pending) {
        "Applying… "
    } else {
        ""
    };
    out.push_str("<section class=\"sf approval-card\" data-park-turn=\"");
    push_u64_str(out, turn_id);
    out.push_str("\"><div class=\"b pt\">Approval required</div><div>");
    push_html_escaped(out, question);
    out.push_str("</div>");
    if let Some(ap) = approval {
        if let Some(ref diff) = ap.unified_diff {
            out.push_str(&render_diff_hunk_deck_html(
                turn_id,
                diff,
                ap.target_path.as_deref(),
            ));
        } else if let Some(ref cmd) = ap.command_preview {
            out.push_str("<pre class=\"mut\" style=\"font-size:0.82rem;margin:6px 0;white-space:pre-wrap\">cmd: ");
            push_html_escaped(out, cmd);
            out.push_str("</pre>");
        }
    }
    out.push_str("<div class=\"mut\" style=\"font-size:0.87rem\">");
    push_html_escaped(out, consequence);
    out.push_str("</div><div style=\"display:flex;gap:8px;margin-top:10px;flex-wrap:wrap\"><button type=\"button\" class=\"btn btn-pri\" data-approve=\"");
    push_u64_str(out, turn_id);
    out.push_str("\" data-digest=\"");
    push_html_escaped(out, d_str);
    out.push('"');
    out.push_str(dis_attr);
    out.push('>');
    out.push_str(applying);
    out.push_str("Approve ✓</button><button type=\"button\" class=\"btn\" data-approve-session=\"");
    push_u64_str(out, turn_id);
    out.push_str("\" data-digest=\"");
    push_html_escaped(out, d_str);
    out.push('"');
    out.push_str(dis_attr);
    out.push_str(">Allow Session</button><button type=\"button\" class=\"btn\" data-reject=\"");
    push_u64_str(out, turn_id);
    out.push_str("\" data-digest=\"");
    push_html_escaped(out, d_str);
    out.push('"');
    out.push_str(dis_attr);
    out.push_str(">Reject ✕</button><button type=\"button\" class=\"btn\" data-review=\"");
    push_u64_str(out, turn_id);
    out.push_str("\">Review</button></div></section>");
}

pub(crate) fn push_pocket_deck_tail(html: &mut String, store: &UiWorkspaceStore) {
    html.push_str("<nav class=\"hx-bottom-nav\" aria-label=\"Mobile navigation\">");
    for tab in MobileTab::ALL {
        let sel = if store.mobile_tab == tab {
            " is-selected"
        } else {
            ""
        };
        let key = match tab {
            MobileTab::Chat => "chat",
            MobileTab::Runs => "runs",
            MobileTab::System => "system",
            MobileTab::Settings => "settings",
        };
        html.push_str("<button type=\"button\" class=\"hx-bnav-btn");
        html.push_str(sel);
        html.push_str("\" data-mobile-nav=\"");
        html.push_str(key);
        html.push_str("\">");
        html.push_str(tab.label());
        html.push_str("</button>");
    }
    html.push_str("</nav><dialog id=\"hx-pocket-sheet\" class=\"hx-pocket-sheet\" closedby=\"any\" aria-label=\"Pocket Deck palette\"><div id=\"hx-pocket-sheet-body\"></div></dialog></div><script id=\"hx-ws-files\" type=\"application/json\">[");
    for (idx, f) in store.daily.workspace_files.iter().enumerate() {
        if idx > 0 {
            html.push(',');
        }
        html.push('"');
        for ch in f.chars() {
            match ch {
                '"' => html.push_str("\\\""),
                '\\' => html.push_str("\\\\"),
                '\n' => html.push_str("\\n"),
                '\r' => html.push_str("\\r"),
                '\t' => html.push_str("\\t"),
                '<' => html.push_str("\\u003c"),
                '>' => html.push_str("\\u003e"),
                c if (c as u32) < 0x20 => {}
                other => html.push(other),
            }
        }
        html.push('"');
    }
    html.push_str("]</script><script src=\"/pocket.js\" defer></script><script src=\"/app.js\" defer></script></body></html>");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pocket_engine_and_hunk_deck_emit_steer_anchors_and_fuzzy_candidates() {
        let mut engine = PocketDeckEngine::new(
            UiConfig::default(),
            vec![
                String::from("crates/hexcore-ports/src/surface.rs"),
                String::from("adapters/surface-http/src/webauthn.rs"),
            ],
        );
        let hits = engine.fuzzy_workspace_files("authn", 4);
        assert_eq!(
            hits,
            vec![String::from("adapters/surface-http/src/webauthn.rs")]
        );

        engine.apply_event(SurfaceEvent::TurnParked {
            turn_id: hexcore_ports::surface::TurnId(3),
            reason_summary: String::from("Apply edit?"),
            prompt_digest: Some([0xAB; 32]),
            approval: Some(hexcore_ports::surface::ApprovalPayload {
                tool_name: String::from("write_file"),
                target_path: Some(String::from("src/lib.rs")),
                unified_diff: Some(String::from(
                    "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -10,2 +10,3 @@\n pub fn ok() {}\n+pub fn verified() {}\n",
                )),
                command_preview: None,
            }),
        });
        let rendered = engine.render_html();
        assert!(rendered.contains("interactive-widget=resizes-content"));
        assert!(rendered.contains("<dialog id=\"hx-pocket-sheet\""));
        assert!(rendered.contains("Swipeable Hunk Deck"));
        assert!(rendered.contains("data-steer-anchor=\"@src/lib.rs:L11\""));
    }
}
