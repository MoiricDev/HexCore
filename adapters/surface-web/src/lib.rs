#![forbid(unsafe_code)]

//! Zero-framework Web & Progressive Web App (`hexcore-surface-web`) adapter
//! serving both the Linux Desktop Workspace (`1280x880`, 3-column grid) and
//! Android Mobile PWA (`390x844`, single-column below `900px` with bottom nav
//! and swipe-up Inspector sheet) directly from [`hexcore_ui`].
//!
//! Compiles identically on `x86_64-unknown-linux-gnu` and `wasm32-unknown-unknown`
//! with `#![forbid(unsafe_code)]` and zero external CSS/JS dependencies:
//! - CSS tokens are emitted directly from [`hexcore_ui::emit_tokens_css`] (zero hex duplication).
//! - Implements all 14 `v0.2` components (`docs/03-components.md`), all 9 interaction
//!   states (`docs/06-states-and-accessibility.md`), adjustable theme (`Dark`, `Light`,
//!   `System`), text scale (`100%..=200%`), density, reduced motion, vertical DAG
//!   inspector graph, and `EventSource` (`Last-Event-ID`) `rAF` 60 Hz streaming hydration.
//!
//! Time complexity: `O(C_visible)` per HTML snapshot render; `O(1)` static asset table lookup.
//! Space complexity: `O(B_html)` output buffer.

use core::fmt::Write as _;

use hexcore_ports::seam::SeamDirectory;
use hexcore_ports::surface::WorkflowStepState;
use hexcore_ui::{
    HxComponent, InteractionState, NavSection, StatusTone, UiWorkspaceStore, emit_tokens_css,
    project_workspace,
};

/// Dual-hexagon HexCore brand emblem SVG (`reference-html/desktop-dark.html`).
pub const HEXCORE_ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="192" height="192" viewBox="0 0 28 28">
  <rect width="28" height="28" rx="6" fill="#201A17"/>
  <polygon points="14,2 25,8 25,20 14,26 3,20 3,8" fill="none" stroke="#E7A16C" stroke-width="2.5"/>
  <polygon points="14,8 20,11.5 20,16.5 14,20 8,16.5 8,11.5" fill="#E7A16C"/>
</svg>"##;

/// Standalone Android WebAPK / Desktop PWA manifest (`manifest.webmanifest`).
pub const PWA_MANIFEST_JSON: &str = r##"{
  "name": "HexCore Intelligence Workspace",
  "short_name": "HexCore",
  "description": "Sans-I/O Agentic Runtime Workspace for Linux Desktop and Android",
  "start_url": "/",
  "display": "standalone",
  "background_color": "#201A17",
  "theme_color": "#201A17",
  "icons": [
    {
      "src": "/icon.svg",
      "sizes": "any",
      "type": "image/svg+xml",
      "purpose": "any maskable"
    }
  ]
}"##;

/// Offline-shell Service Worker caching immutable UI assets while passing `/api/v1/*` straight to network.
pub const SERVICE_WORKER_JS: &str = r##"const CACHE = 'hexcore-ui-v0.2';
const SHELL = ['/', '/tokens.css', '/app.css', '/pocket.js', '/app.js', '/manifest.webmanifest', '/icon.svg'];
self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(self.clients.claim());
});
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (u.pathname.startsWith('/api/') || u.pathname.startsWith('/pair')) return;
  e.respondWith(fetch(e.request).catch(() => caches.match(e.request)));
});
"##;

mod client_js;
pub mod pocket_deck;
mod pocket_js;
mod styles_css;

pub use client_js::APP_CLIENT_JS;
pub use pocket_deck::{PocketDeckEngine, render_diff_hunk_deck_html};
pub use pocket_js::POCKET_DECK_JS;
pub use styles_css::APP_STYLES_CSS;

/// Static asset bundle served by `adapters/surface-http` without lateral adapter coupling.
#[derive(Clone, Debug)]
pub struct WebStaticBundle {
    pub tokens_css: String,
    pub app_css: &'static str,
    pub pocket_js: &'static str,
    pub app_js: &'static str,
    pub manifest_json: &'static str,
    pub sw_js: &'static str,
    pub icon_svg: &'static str,
}

/// Builds the immutable static asset table directly from `hexcore_ui::emit_tokens_css` (`O(T)`).
#[must_use]
pub fn build_static_bundle() -> WebStaticBundle {
    WebStaticBundle {
        tokens_css: emit_tokens_css(),
        app_css: APP_STYLES_CSS,
        pocket_js: POCKET_DECK_JS,
        app_js: APP_CLIENT_JS,
        manifest_json: PWA_MANIFEST_JSON,
        sw_js: SERVICE_WORKER_JS,
        icon_svg: HEXCORE_ICON_SVG,
    }
}

pub(crate) fn push_html_escaped(out: &mut String, raw: &str) {
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

fn render_step_icon_svg(state: WorkflowStepState) -> &'static str {
    match state {
        WorkflowStepState::Done => {
            r#"<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="var(--hx-ok)" stroke-width="1.8" aria-hidden="true"><circle cx="8" cy="8" r="6.5"/><path d="M5 8.2l2 2 4-4.2"/></svg>"#
        }
        WorkflowStepState::Active => {
            r#"<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="var(--hx-primary)" stroke-width="2.2" aria-hidden="true"><circle class="ring-spin" cx="8" cy="8" r="6" stroke-dasharray="26 12"/></svg>"#
        }
        WorkflowStepState::Queued => {
            r#"<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="var(--hx-muted)" stroke-width="1.8" aria-hidden="true"><circle cx="8" cy="8" r="6.5"/></svg>"#
        }
    }
}

fn render_component(out: &mut String, comp: &HxComponent) {
    match comp {
        HxComponent::StatusPill {
            tone,
            accent,
            label,
        } => {
            let cls = if *accent { "pill pill-accent" } else { "pill" };
            let dot_color = match tone {
                StatusTone::Ok => "var(--hx-ok)",
                StatusTone::Warn | StatusTone::Attention => "var(--hx-warn)",
                StatusTone::Crit => "var(--hx-crit)",
                StatusTone::Running => "var(--hx-primary)",
                _ => "var(--hx-info)",
            };
            let _ = write!(
                out,
                "<span class=\"{cls}\"><svg width=\"10\" height=\"10\" aria-hidden=\"true\"><circle cx=\"5\" cy=\"5\" r=\"4.5\" fill=\"{dot_color}\"/></svg>"
            );
            push_html_escaped(out, label);
            out.push_str("</span>");
        }
        HxComponent::NavItem {
            section,
            count,
            selected,
        } => {
            let sel_cls = if *selected { " is-selected" } else { "" };
            let _ = write!(
                out,
                "<button type=\"button\" class=\"nav-item{sel_cls}\" aria-current=\"{}\"><span>{}</span>",
                if *selected { "page" } else { "false" },
                section.label()
            );
            if let Some(n) = count {
                let _ = write!(
                    out,
                    "<span class=\"pill\" style=\"min-height:24px\">{n}</span>"
                );
            }
            out.push_str("</button>");
        }
        HxComponent::TabItem { label, selected } => {
            let sel_cls = if *selected { " is-selected" } else { "" };
            let _ = write!(
                out,
                "<button type=\"button\" role=\"tab\" aria-selected=\"{selected}\" class=\"tab-btn{sel_cls}\">"
            );
            push_html_escaped(out, label);
            out.push_str("</button>");
        }
        HxComponent::MessageCard {
            is_user,
            author,
            age,
            body,
            reasoning,
            artifact_count,
            streaming,
        } => {
            let role_cls = if *is_user { "b" } else { "b pt" };
            let stream_attr = if *streaming {
                " data-streaming=\"true\""
            } else {
                ""
            };
            let _ = write!(
                out,
                "<article class=\"sf\"{stream_attr}><header><span class=\"{role_cls}\">"
            );
            push_html_escaped(out, author);
            out.push_str("</span> <span class=\"mut\" style=\"font-size:0.87rem\">· ");
            push_html_escaped(out, age);
            out.push_str("</span></header>");
            if let Some(r) = reasoning
                && !r.is_empty()
            {
                out.push_str("<div class=\"mut\" data-role=\"reasoning\" style=\"font-size:0.87rem;margin-top:4px\">");
                push_html_escaped(out, r);
                out.push_str("</div>");
            }
            out.push_str("<div data-role=\"body\" style=\"margin-top:4px\">");
            push_html_escaped(out, body);
            out.push_str("</div>");
            if *artifact_count > 0 {
                let _ = write!(
                    out,
                    "<div class=\"mut\" style=\"display:flex;justify-content:space-between;margin-top:6px;font-size:0.9rem\"><span>▾ Key findings</span><span>{artifact_count} artifacts</span></div>"
                );
            }
            out.push_str("</article>");
        }
        HxComponent::WorkflowStepper {
            title,
            pct,
            steps,
            status_line,
        } => {
            out.push_str("<section class=\"sf\"><div style=\"display:flex;justify-content:space-between;align-items:center\"><span><span class=\"b\">Workflow execution</span> <span class=\"mut\">· ");
            push_html_escaped(out, title);
            let _ = write!(
                out,
                "</span></span><span class=\"pill pill-accent\">{pct}%</span></div><div class=\"bar\" style=\"margin:8px 0 10px\"><i style=\"width:{pct}%\"></i></div><div class=\"stepper\">"
            );
            for s in steps {
                let active_cls = if s.state == WorkflowStepState::Active {
                    " is-active"
                } else {
                    ""
                };
                let _ = write!(
                    out,
                    "<div class=\"step-chip{active_cls}\">{}<span>",
                    render_step_icon_svg(s.state)
                );
                push_html_escaped(out, &s.label);
                out.push_str("</span></div>");
            }
            out.push_str("</div><div class=\"mut\" style=\"font-size:0.87rem;margin-top:8px\">");
            push_html_escaped(out, status_line);
            out.push_str("</div></section>");
        }
        HxComponent::ProgressBar {
            label,
            pct,
            amber_meter,
        } => {
            let amber_cls = if *amber_meter { " is-amber" } else { "" };
            out.push_str("<div><div class=\"b\" style=\"margin-bottom:4px\">");
            push_html_escaped(out, label);
            let _ = write!(
                out,
                "</div><div class=\"bar{amber_cls}\"><i style=\"width:{pct}%\"></i></div></div>"
            );
        }
        HxComponent::ApprovalCard {
            turn_id,
            question,
            consequence,
            digest_hex,
            state,
        } => {
            let disabled = matches!(
                state,
                InteractionState::Pending | InteractionState::Disabled
            );
            let dis_attr = if disabled {
                " disabled aria-disabled=\"true\""
            } else {
                ""
            };
            let d_str = digest_hex.as_deref().unwrap_or("");
            let _ = write!(
                out,
                "<section class=\"sf approval-card\" data-park-turn=\"{turn_id}\"><div class=\"b pt\">Approval required</div><div>"
            );
            push_html_escaped(out, question);
            out.push_str("</div><div class=\"mut\" style=\"font-size:0.87rem\">");
            push_html_escaped(out, consequence);
            let _ = write!(
                out,
                "</div><div style=\"display:flex;gap:8px;margin-top:10px;flex-wrap:wrap\"><button type=\"button\" class=\"btn btn-pri\" data-approve=\"{turn_id}\" data-digest=\"{d_str}\"{dis_attr}>{}Approve ✓</button><button type=\"button\" class=\"btn\" data-reject=\"{turn_id}\" data-digest=\"{d_str}\"{dis_attr}>Reject ✕</button><button type=\"button\" class=\"btn\" data-review=\"{turn_id}\">Review</button></div></section>",
                if matches!(state, InteractionState::Pending) {
                    "Applying… "
                } else {
                    ""
                }
            );
        }
        HxComponent::EvidenceRow {
            turn_id,
            title,
            summary,
        } => {
            let _ = write!(
                out,
                "<section class=\"sf\" style=\"display:flex;justify-content:space-between;align-items:center;gap:10px\"><div><span class=\"b\">Evidence</span> · "
            );
            push_html_escaped(out, title);
            out.push_str(" <span class=\"mut\">· ");
            push_html_escaped(out, summary);
            let _ = write!(
                out,
                "</span></div><button type=\"button\" class=\"btn\" data-review=\"{turn_id}\">View</button></section>"
            );
        }
        HxComponent::DagNodeList { nodes } => {
            out.push_str("<div><div class=\"b\" style=\"margin:8px 0 6px\">Workflow Graph</div><div class=\"dag-vert\">");
            for n in nodes {
                let cls = if n.state == WorkflowStepState::Active {
                    " is-active"
                } else {
                    ""
                };
                let _ = write!(
                    out,
                    "<div class=\"dag-node{cls}\">{}<span>",
                    render_step_icon_svg(n.state)
                );
                push_html_escaped(out, &n.label);
                out.push_str("</span></div>");
            }
            out.push_str("</div></div>");
        }
        HxComponent::KeyValueList { rows } => {
            out.push_str("<div>");
            for (k, v) in rows {
                out.push_str("<div class=\"kv-row\"><span class=\"mut\">");
                push_html_escaped(out, k);
                out.push_str("</span><span>");
                push_html_escaped(out, v);
                out.push_str("</span></div>");
            }
            out.push_str("</div>");
        }
        HxComponent::EventList { rows } => {
            out.push_str("<div><div class=\"b\" style=\"margin:8px 0 4px\">Recent events</div>");
            for (tone, text, age) in rows {
                let dot = match tone {
                    StatusTone::Ok => "var(--hx-ok)",
                    StatusTone::Warn | StatusTone::Attention => "var(--hx-warn)",
                    StatusTone::Crit => "var(--hx-crit)",
                    StatusTone::Running => "var(--hx-primary)",
                    _ => "var(--hx-info)",
                };
                let _ = write!(
                    out,
                    "<div class=\"ev-row\"><svg width=\"10\" height=\"10\" aria-hidden=\"true\"><circle cx=\"5\" cy=\"5\" r=\"4.5\" fill=\"{dot}\"/></svg><span style=\"flex:1\">"
                );
                push_html_escaped(out, text);
                out.push_str("</span><span class=\"mut\">");
                push_html_escaped(out, age);
                out.push_str("</span></div>");
            }
            out.push_str("</div>");
        }
        HxComponent::HealthCard {
            healthy,
            kv_total_pct,
            kv_zones_pct,
            vram_label,
            uptime_label,
        } => {
            let dot = if *healthy {
                "var(--hx-ok)"
            } else {
                "var(--hx-warn)"
            };
            let title = if *healthy {
                "System healthy"
            } else {
                "Connection stale"
            };
            let _ = write!(
                out,
                "<div class=\"sf\" style=\"margin-top:8px;font-size:0.87rem;background:var(--hx-canvas)\"><div class=\"b\" style=\"display:flex;align-items:center;gap:6px\"><svg width=\"10\" height=\"10\" aria-hidden=\"true\"><circle cx=\"5\" cy=\"5\" r=\"4.5\" fill=\"{dot}\"/></svg>{title}</div><div class=\"mut\" style=\"margin-top:4px\">KV cache {kv_total_pct}% (Z1 {}% · Z2 {}% · Z3 {}%)<br>VRAM ",
                kv_zones_pct[0], kv_zones_pct[1], kv_zones_pct[2]
            );
            push_html_escaped(out, vram_label);
            out.push_str("<br>Uptime ");
            push_html_escaped(out, uptime_label);
            out.push_str("</div></div>");
        }
    }
}

/// Renders the complete responsive HTML document for [`UiWorkspaceStore`] (`1280x880` Desktop
/// 3-column workspace above `900px` and `390x844` Mobile PWA below `900px`) (`O(C_visible)`).
#[must_use]
pub fn render_workspace_html(store: &UiWorkspaceStore, seams: Option<&SeamDirectory>) -> String {
    let proj = project_workspace(store, seams);
    let theme = store.prefs.resolved_theme.as_str();
    let scale_f = f64::from(store.prefs.text_scale_pct) / 100.0;
    let density = match store.prefs.density {
        hexcore_ui::DensityMode::Comfortable => "comfortable",
        hexcore_ui::DensityMode::Compact => "compact",
    };
    let reduced = store.prefs.reduced_motion;
    let turn_str = hexcore_ports::surface::wire::turn_status_str(store.turn_status);

    let mut html = String::with_capacity(8192);
    let _ = write!(
        html,
        "<!doctype html><html lang=\"en\" data-theme=\"{theme}\" data-density=\"{density}\" data-reduced-motion=\"{reduced}\" data-cursor-seq=\"{}\" data-turn-status=\"{turn_str}\" style=\"--hx-scale:{scale_f:.2}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover,interactive-widget=resizes-content\"><meta name=\"theme-color\" content=\"#201A17\"><link rel=\"manifest\" href=\"/manifest.webmanifest\"><link rel=\"icon\" href=\"/icon.svg\" type=\"image/svg+xml\"><link rel=\"stylesheet\" href=\"/tokens.css\"><link rel=\"stylesheet\" href=\"/app.css\"><title>HexCore Workspace</title></head><body><div class=\"hx-shell\">",
        store.cursor_seq
    );

    // 1. App Bar (56 px)
    html.push_str("<header class=\"hx-appbar\"><svg width=\"28\" height=\"28\" viewBox=\"0 0 28 28\" aria-hidden=\"true\"><polygon points=\"14,2 25,8 25,20 14,26 3,20 3,8\" fill=\"none\" stroke=\"var(--hx-primary)\" stroke-width=\"2.5\"/><polygon points=\"14,8 20,11.5 20,16.5 14,20 8,16.5 8,11.5\" fill=\"var(--hx-primary)\"/></svg><span class=\"hx-wordmark\">HexCore</span>");
    for (idx, pill) in proj.app_bar_pills.iter().enumerate() {
        if idx == 0 {
            html.push_str(
                "<span id=\"hx-conn-pill\" class=\"pill ok-txt b\">● Connected · Local</span>",
            );
        } else {
            render_component(&mut html, pill);
        }
    }
    html.push_str("<span class=\"hx-spacer\"></span><button type=\"button\" class=\"btn\" data-theme-toggle=\"1\" aria-label=\"Toggle theme\">Theme</button><button type=\"button\" class=\"btn\" data-scale-step=\"1\" aria-label=\"Adjust text size\">Aa</button><button type=\"button\" class=\"btn\" data-motion-toggle=\"1\" aria-label=\"Toggle reduced motion\">Motion</button><input type=\"search\" class=\"hx-search\" aria-label=\"Search workspace\" placeholder=\"Search…  Ctrl+K\"></header>");

    // 2. Three-column responsive workspace
    html.push_str("<div class=\"hx-grid\"><nav class=\"hx-sidebar\" aria-label=\"Primary\">");
    for item in &proj.nav_items {
        if let HxComponent::NavItem {
            section: NavSection::Settings,
            ..
        } = item
        {
            html.push_str("<div class=\"hx-spacer\"></div>");
        }
        render_component(&mut html, item);
    }
    render_component(&mut html, &proj.health_card);
    html.push_str("</nav>");

    // Center Stage + Mobile Chip Row + Timeline + Lane-Aware Composer
    html.push_str("<main class=\"hx-stage\"><div class=\"hx-mobile-chips\"><select id=\"hx-workflow-select\" class=\"pill pill-accent\" aria-label=\"Workflow composite\"><option value=\"generalist\">Generalist</option><option value=\"planning\">Planning</option><option value=\"research\">Research</option><option value=\"engineering\">Engineering</option><option value=\"bounded_rsi\">Bounded RSI</option></select><button type=\"button\" class=\"pill\" data-sheet-open=\"files\">@file</button><button type=\"button\" class=\"pill\" data-sheet-open=\"controls\">/cmd · MAX</button><button type=\"button\" class=\"pill\" data-passkey-enroll=\"1\">Passkey</button><button type=\"button\" class=\"pill\" data-mobile-nav=\"system\">Inspector ▴</button><span id=\"hx-outbox-pill\" class=\"pill warn-txt\" hidden></span></div>");

    html.push_str("<section class=\"sf hx-desktop-only\" style=\"display:flex;justify-content:space-between;align-items:center;gap:12px\"><div><div class=\"b\" style=\"font-size:1.13rem\">");
    push_html_escaped(&mut html, &store.task_title);
    html.push_str("</div><div class=\"mut\" style=\"font-size:0.93rem\">");
    push_html_escaped(&mut html, &store.task_subtitle);
    html.push_str("</div></div><div style=\"display:flex;align-items:center;gap:8px\"><span id=\"hx-run-status\" class=\"pill pill-accent\">");
    push_html_escaped(&mut html, turn_str);
    html.push_str("</span><button type=\"button\" id=\"hx-stop-btn\" class=\"btn\" aria-label=\"Stop active run\">Stop</button></div></section>");

    html.push_str("<div class=\"tab-row\" role=\"tablist\">");
    for tab in &proj.stage_tabs {
        render_component(&mut html, tab);
    }
    html.push_str("</div><div id=\"hx-timeline\" class=\"hx-timeline\">");
    for item in &proj.stage_items {
        render_component(&mut html, item);
    }
    html.push_str("</div>");

    // Composer (Steer, Follow-up, Send)
    html.push_str("<section class=\"sf\" style=\"padding:10px\"><div id=\"hx-steer-anchor\" class=\"hx-anchor-bar\" hidden><span><strong class=\"pt\">Steer Anchor:</strong> <code id=\"hx-steer-anchor-txt\"></code></span><button type=\"button\" class=\"btn\" style=\"min-height:28px;padding:0 8px\" data-clear-anchor=\"1\">✕</button></div><textarea id=\"hx-composer-input\" rows=\"1\" aria-label=\"Message\" placeholder=\"Ask a follow-up, tap a diff line, or steer the workflow…\" style=\"width:100%;min-height:44px;max-height:112px;border:0;background:transparent;padding:6px;resize:none\"></textarea><div style=\"display:flex;gap:8px;justify-content:space-between;align-items:center;flex-wrap:wrap;margin-top:6px\"><div style=\"display:flex;gap:8px;flex-wrap:wrap\"><button type=\"button\" class=\"btn\" data-lane=\"steer\">Steer</button><button type=\"button\" class=\"btn\" data-lane=\"followup\">Follow-up</button><button type=\"button\" class=\"btn\" data-sheet-open=\"files\">@file</button><button type=\"button\" class=\"btn\" data-sheet-open=\"controls\">/cmd</button></div><button type=\"button\" id=\"hx-send-btn\" class=\"btn btn-pri\">Send</button></div></section></main>");

    // Right Inspector / Mobile Swipe-Up Sheet
    let sheet_cls = if store.inspector_sheet != hexcore_ui::InspectorSheetState::Closed {
        " is-sheet-open"
    } else {
        ""
    };
    let _ = write!(
        html,
        "<aside id=\"hx-inspector\" class=\"hx-inspector{sheet_cls}\" aria-label=\"Inspector\"><div class=\"tab-row\" role=\"tablist\">"
    );
    for tab in &proj.inspector_tabs {
        render_component(&mut html, tab);
    }
    html.push_str("</div>");
    for item in &proj.inspector_items {
        render_component(&mut html, item);
    }
    html.push_str("</aside></div>");

    pocket_deck::push_pocket_deck_tail(&mut html, store);
    html
}

#[cfg(test)]
mod tests {
    use hexcore_ports::surface::{SurfaceEvent, TurnId, WorkflowKind, WorkflowStepSnapshot};
    use hexcore_ui::{
        InspectorSheetState, InspectorTab, StageTab, ThemePref, UiConfig, mount_default_ui_seams,
    };

    use super::*;

    #[test]
    fn renders_v02_desktop_and_mobile_pwa_regions_tokens_and_accessibility_states() {
        let mut dir = SeamDirectory::new();
        mount_default_ui_seams(&mut dir);

        let mut store = UiWorkspaceStore::new(UiConfig::default());
        store.set_theme(ThemePref::Light, true);
        store.set_text_scale_pct(125);
        store.prefs.reduced_motion = true;
        store.inspector_sheet = InspectorSheetState::Expanded;
        store.apply_surface_event(SurfaceEvent::WorkflowProgress {
            turn_id: TurnId(1),
            workflow: WorkflowKind::Research,
            label: String::from("analyze_scheduler_path"),
            completed_steps: 2,
            total_steps: 4,
            steps: vec![
                WorkflowStepSnapshot {
                    label: String::from("Plan"),
                    state: WorkflowStepState::Done,
                },
                WorkflowStepSnapshot {
                    label: String::from("Optimize"),
                    state: WorkflowStepState::Active,
                },
            ],
        });
        store.apply_surface_event(SurfaceEvent::TurnParked {
            turn_id: TurnId(1),
            reason_summary: String::from("Apply the proposed scheduler optimizations?"),
            prompt_digest: Some([0x33; 32]),
            approval: None,
        });

        let html = render_workspace_html(&store, Some(&dir));
        assert!(html.contains("data-theme=\"light\""));
        assert!(html.contains("data-reduced-motion=\"true\""));
        assert!(html.contains("--hx-scale:1.25"));
        assert!(html.contains("Workflow execution"));
        assert!(html.contains("Workflow Graph"));
        assert!(html.contains("Approval required"));
        assert!(html.contains("Approve ✓"));
        assert!(html.contains("Reject ✕"));
        assert!(html.contains("Review"));
        assert!(html.contains("is-sheet-open"));
        assert_eq!(store.stage_tab, StageTab::Conversation);
        assert_eq!(store.inspector_tab, InspectorTab::Execution);

        let bundle = build_static_bundle();
        assert!(bundle.app_js.contains("parseSlashControl"));
        assert!(bundle.app_js.contains("resyncTimelineFromSnapshot"));
        assert!(bundle.app_js.contains("Number.isFinite(parsed)"));
        assert!(bundle.app_js.contains("head === \"/mode\""));
        assert!(bundle.app_js.contains("preservedApproval"));
        assert!(bundle.app_js.contains("resyncChain"));
        assert!(bundle.app_js.contains("snap.turn_status === \"parked\""));
        assert!(bundle.app_js.contains("ev.cached_tokens"));
        assert!(bundle.app_js.contains("command: ctrl.command"));
        assert!(bundle.app_js.contains("ev.command.op"));
        assert!(!bundle.app_js.contains("control_op"));
        assert!(bundle.tokens_css.contains("--hx-primary-text: #9A5329;"));
        assert!(bundle.manifest_json.contains("\"display\": \"standalone\""));
    }

    #[test]
    fn client_js_control_payloads_match_surface_wire_codec() {
        use hexcore_ports::surface::{
            ControlCommand, SequencedEvent, SubmissionKind, WorkItemId, wire,
        };

        for (raw, expected) in [
            (
                r#"{"request_id":"1","work_item_id":"1","kind":"control","command":{"op":"session_new","name":"s2"}}"#,
                ControlCommand::SessionNew {
                    name: String::from("s2"),
                },
            ),
            (
                r#"{"request_id":"2","work_item_id":"1","kind":"control","command":{"op":"session_switch","name":"default"}}"#,
                ControlCommand::SessionSwitch {
                    name: String::from("default"),
                },
            ),
            (
                r#"{"request_id":"3","work_item_id":"1","kind":"control","command":{"op":"compact_zone2","target_pct":10}}"#,
                ControlCommand::CompactZone2 { target_pct: 10 },
            ),
            (
                r#"{"request_id":"4","work_item_id":"1","kind":"control","command":{"op":"set_posture","posture":"no-bars","confirmed_nobars":true}}"#,
                ControlCommand::SetPosture {
                    posture: String::from("no-bars"),
                    confirmed_nobars: true,
                },
            ),
            (
                r#"{"request_id":"5","work_item_id":"1","kind":"control","command":{"op":"pin_fact","pin_kind":"fact","value":"k=v"}}"#,
                ControlCommand::PinFact {
                    kind: String::from("fact"),
                    value: String::from("k=v"),
                },
            ),
            (
                r#"{"request_id":"6","work_item_id":"1","kind":"control","command":{"op":"undo_turn"}}"#,
                ControlCommand::UndoTurn,
            ),
        ] {
            let sub = wire::decode_submission(raw).expect("control submission must decode");
            assert_eq!(sub.kind, SubmissionKind::Control(expected));
        }

        // Verify flat `control_op` payload is rejected by the wire codec.
        assert!(
            wire::decode_submission(
                r#"{"request_id":"9","work_item_id":"1","kind":"control","control_op":"undo_turn"}"#
            )
            .is_err()
        );

        let ev_json = wire::encode_sequenced_event(&SequencedEvent {
            seq: 7,
            work_item_id: WorkItemId(1),
            payload: SurfaceEvent::ControlApplied {
                command: ControlCommand::SessionSwitch {
                    name: String::from("s2"),
                },
                ok: true,
                active_session: String::from("s2"),
                sessions: vec![String::from("default"), String::from("s2")],
                session_cards: vec![(String::from("default"), 1), (String::from("s2"), 0)],
                summary: String::from("switched"),
                zone2_pct: Some(0),
                reasoning_effort: None,
            },
        });
        assert!(ev_json.contains("\"command\":{\"op\":\"session_switch\""));
    }
}
