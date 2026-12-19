#![forbid(unsafe_code)]

//! Wave 16 (`W16-2`) populated TUI frame builder for `hexcore ui walkthrough`.
//!
//! Produces crisp multi-turn streaming conversation, collapsible thinking blocks,
//! syntax-highlighted Markdown & diffs, live `ToolCallCard`s with exit-code & SHA-256
//! badges, `[y] allow / [a] session / [n] deny` approval modals, `@file` autocomplete,
//! and `/mode research` Platonic Reasoning (`arXiv:2611.41696`) + `Realms` views.
//!
//! Time complexity: `O(W * H)` per rasterized frame.
//! Space complexity: `O(W * H)` framebuffer pixels.

use std::fs;
use std::path::{Path, PathBuf};

use hexcore_ports::surface::{SurfaceEvent, TurnId, TurnStatus};
use hexcore_surface_tui::png_raster::{PngRasterConfig, rasterize_framebuffer_png};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::daily_driver::WorkbenchTab;
use hexcore_ui::tokens::HxTheme;
use hexcore_ui::{
    MoeEscalationBanner, NavSection, OperatingMode, RealmsRecord, ThemePref, TimelineCard,
};

/// Constructs the Wave 16 populated [`TuiApp`] showcasing `W16-H2` capabilities (`O(1)`).
#[must_use]
pub fn build_walkthrough_app() -> TuiApp {
    let mut app = TuiApp::new(TuiConfig {
        work_item_id: 16,
        provider_label: String::from("fireworks"),
        model_label: String::from("deepseek-v4p1-flash-1214"),
        posture_label: String::from("confined-hexagent"),
        show_reasoning: true,
    });
    app.store_mut().set_operating_mode(OperatingMode::Engineer);
    app.store_mut().set_workspace_files(vec![
        String::from("crates/hexcore-runtime/src/shell_tools.rs"),
        String::from("crates/hexcore-runtime/src/platonic.rs"),
        String::from("adapters/surface-tui/src/cards.rs"),
        String::from("adapters/surface-tui/src/markdown.rs"),
        String::from("tools/manifest.toml"),
    ]);
    app.store_mut()
        .pin_warranted_fact("W16-H2: Confined /home/hexagent (0 access to ~/.ssh)");
    app.store_mut()
        .pin_warranted_fact("ExecutionReceipt: trace_id=1 exit=0 sha256=8f3c..b19a");
    app.store_mut().upsert_realms_record(RealmsRecord {
        id: String::from("W16-H2"),
        title: String::from("Sovereign Agent Shell + 16 Default Grounding Tools"),
        visibility: String::from("PRIVATE"),
        summary: String::from("Confined bwrap shell_exec, ExecutionReceipt -> WarrantedFacts."),
    });
    app.store_mut().upsert_realms_record(RealmsRecord {
        id: String::from("arXiv:2611.41696"),
        title: String::from("Platonic Reasoning Orthogonal-Residual Warrant Gate"),
        visibility: String::from("PUBLIC"),
        summary: String::from(
            "Clotho <-> Atropos lossless handoff; Indeterminate fallback on residual > tau_warrant.",
        ),
    });
    app.store_mut().set_moe_escalation(MoeEscalationBanner {
        layer: 39,
        score_bps: 9_120,
        band: String::from("high"),
        posture: String::from("platonic_research"),
        recommended_model: String::from("deepseek-v4p1-flash-1214"),
    });

    for i in 0..120usize {
        app.store_mut().push_card(TimelineCard::Message {
            is_user: i % 2 == 0,
            author_label: String::from(if i % 2 == 0 { "You" } else { "HexCore" }),
            age_label: String::from("log"),
            body: format!("History card {i}: FenwickViewport + Zone 2 WarrantedFacts intact."),
            reasoning: None,
            artifact_count: 0,
            streaming: false,
        });
    }

    app.store_mut().push_card(TimelineCard::Message {
        is_user: true,
        author_label: String::from("You"),
        age_label: String::from("12s"),
        body: String::from(
            "Inspect @crates/hexcore-runtime/src/platonic.rs and verify confined shell.",
        ),
        reasoning: None,
        artifact_count: 0,
        streaming: false,
    });
    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 16,
        call_id: String::from("tc-shell-1"),
        tool_name: String::from("shell_exec"),
        args_preview: String::from(r#"{"cmd":"cargo check -p hexcore-runtime --locked"}"#),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(412),
        stdout_sha256: Some(String::from(
            "8f3c91a40d7e22c8154b90e7a2f1d6c40b8e5529a19c71e30d84a9b2f7e6b19a",
        )),
        diff_preview: Some(String::from(
            "@@ -12,4 +12,6 @@ pub enum OperatingPosture {\n+    /// Confined Platonic mode\n     Research,\n     Engineer,",
        )),
        output_preview: String::from("Finished `dev` profile target(s) in 0.41s · confined=true"),
    });
    app.store_mut().push_card(TimelineCard::Message {
        is_user: false,
        author_label: String::from("HexCore"),
        age_label: String::from("now"),
        body: String::from(
            "### Confined Verification\n- `shell_exec` bound `/home/hexagent` `--ro-bind` with zero `~/.ssh` exposure.\n```rust\nlet verdict = assess_platonic_handoff(0.18, 0.45);\n```\n- `ExecutionReceipt` pinned cleanly as a `WarrantedFact`.",
        ),
        reasoning: Some(String::from(
            "Platonic core separated: ExecutionReceipt verified, checking @file candidates and next diff.",
        )),
        artifact_count: 1,
        streaming: false,
    });
    app.store_mut().auto_scroll = true;
    app.store_mut().composer_input = String::from("Check @crates/hexcore-runtime/src/pl");
    app
}

/// Renders additional Wave 16 TUI walkthrough PNGs (`tool_diff`, `approval`, `research_realms`).
pub fn render_walkthrough_extra_frames(
    app: &mut TuiApp,
    prefix: &str,
    out_dir: &Path,
    raster_cfg: &PngRasterConfig,
    written_tui_pngs: &mut Vec<PathBuf>,
) -> Result<(), String> {
    // Frame A: Live ToolCall card (expanded so unified diff is visible) + Markdown + Rust.
    app.store_mut().nav_section = NavSection::Conversations;
    app.store_mut().set_operating_mode(OperatingMode::Engineer);
    app.store_mut().daily.workbench_tab = WorkbenchTab::Trace;
    app.store_mut().auto_scroll = true;
    app.store_mut().composer_input.clear();
    app.set_show_tools(true);
    let tool_diff_path = out_dir.join(format!("{prefix}_160x45_tool_diff.png"));
    fs::write(
        &tool_diff_path,
        rasterize_framebuffer_png(&app.render(160, 45), raster_cfg),
    )
    .map_err(|e| format!("failed to write PNG `{}`: {e}", tool_diff_path.display()))?;
    written_tui_pngs.push(tool_diff_path);
    app.set_show_tools(false);

    // Frame B: Interactive `[y] allow / [a] session / [n] deny` approval modal via TurnParked.
    app.store_mut()
        .apply_surface_event(SurfaceEvent::TurnParked {
            turn_id: TurnId(17),
            reason_summary: String::from(
                "Approve writable shell_exec? `cargo test -p hexcore-runtime --locked`",
            ),
            prompt_digest: Some([0xa4; 32]),
            approval: Some(hexcore_ports::surface::ApprovalPayload {
                tool_name: String::from("shell_exec"),
                target_path: None,
                unified_diff: None,
                command_preview: Some(String::from("cargo test -p hexcore-runtime --locked")),
            }),
        });
    let approval_path = out_dir.join(format!("{prefix}_160x45_approval.png"));
    fs::write(
        &approval_path,
        rasterize_framebuffer_png(&app.render(160, 45), raster_cfg),
    )
    .map_err(|e| format!("failed to write PNG `{}`: {e}", approval_path.display()))?;
    written_tui_pngs.push(approval_path);

    // Frame C: `/mode research` Platonic Reasoning (`arXiv:2611.41696`) + `Realms` tab.
    // (`pending = true` marks the approval card resolved so the modal closes.)
    for card in &mut app.store_mut().cards {
        if let TimelineCard::ApprovalRequired { pending, .. } = card {
            *pending = true;
        }
    }
    app.store_mut().turn_status = TurnStatus::Idle;
    app.store_mut().status_notice = None;
    app.store_mut().set_operating_mode(OperatingMode::Research);
    app.store_mut().daily.workbench_tab = WorkbenchTab::Realms;
    app.store_mut().nav_section = NavSection::Knowledge;
    let res_realms_path = out_dir.join(format!("{prefix}_160x45_research_realms.png"));
    fs::write(
        &res_realms_path,
        rasterize_framebuffer_png(&app.render(160, 45), raster_cfg),
    )
    .map_err(|e| format!("failed to write PNG `{}`: {e}", res_realms_path.display()))?;
    written_tui_pngs.push(res_realms_path);

    // Frame D & E: Live 2D Spatial Inline Diagram (`VisualRenderFsm`, 13 nodes) in both
    // Warm Paper Light and Obsidian Dark themes so visual review catches diagram defects.
    app.store_mut().set_operating_mode(OperatingMode::Engineer);
    app.store_mut().daily.workbench_tab = WorkbenchTab::Trace;
    app.store_mut().push_card(TimelineCard::ToolCall {
        turn_id: 18,
        call_id: String::from("tc-vis-fsm"),
        tool_name: String::from("emit_visual_graph"),
        args_preview: String::from(r#"{"title":"VisualRenderFsm lifecycle"}"#),
        running: false,
        exit_code: Some(0),
        duration_ms: Some(142),
        stdout_sha256: None,
        diff_preview: None,
        output_preview: String::from(
            r#"{"ok":true,"png_path":"/home/agent/.local/state/hexcore/diagrams/visualrenderfsm-lifecycle_761324d4e558d3d7.png","svg_path":"/home/agent/.local/state/hexcore/diagrams/visualrenderfsm-lifecycle_761324d4e558d3d7.svg","spec":{"title":"VisualRenderFsm lifecycle","direction":"top_down","nodes":[{"id":"idle","label":"Idle","status":"built"},{"id":"valid","label":"SpecValidated","status":"built"},{"id":"dot","label":"dot -Tsvg","status":"built"},{"id":"rej","label":"Rejected","status":"blocked"},{"id":"vg","label":"VectorReady: Graphviz","status":"built"},{"id":"vr","label":"VectorReady: RustSvg","status":"built"},{"id":"ras","label":"Rasterize PNG ladder","status":"built"},{"id":"rp","label":"RasterReady: PNG","status":"built"},{"id":"rn","label":"RasterReady: None","status":"planned"},{"id":"pres","label":"Present (probe TTY)","status":"built"},{"id":"kitty","label":"InlineKittyPng","status":"built"},{"id":"sixel","label":"InlineSixel","status":"built"},{"id":"plain","label":"Inline2DCanvas","status":"built"}],"edges":[{"from":"idle","to":"valid"},{"from":"valid","to":"dot","label":"ok"},{"from":"valid","to":"rej","label":"bad spec/write"},{"from":"dot","to":"vg","label":"bounded ok"},{"from":"dot","to":"vr","label":"absent/fail"},{"from":"vg","to":"ras"},{"from":"vr","to":"ras","label":"via SVG"},{"from":"ras","to":"rp","label":"verified"},{"from":"ras","to":"rn","label":"all fail"},{"from":"rp","to":"pres"},{"from":"rn","to":"pres"},{"from":"rn","to":"plain","label":"degrades"},{"from":"pres","to":"kitty","label":"png+Kitty"},{"from":"pres","to":"sixel","label":"png+Sixel"},{"from":"pres","to":"plain","label":"!png or Plain"}]},"unicode_lines":["VisualRenderFsm lifecycle"]}"#,
        ),
    });
    app.store_mut().auto_scroll = true;

    let diag_dark_path = out_dir.join(format!("{prefix}_160x54_diagram_dark.png"));
    fs::write(
        &diag_dark_path,
        rasterize_framebuffer_png(&app.render(160, 54), raster_cfg),
    )
    .map_err(|e| format!("failed to write PNG `{}`: {e}", diag_dark_path.display()))?;
    written_tui_pngs.push(diag_dark_path);

    let prev_pref = app.store().prefs.theme_pref;
    let prev_theme = app.store().prefs.resolved_theme;
    app.store_mut().prefs.theme_pref = ThemePref::Light;
    app.store_mut().prefs.resolved_theme = HxTheme::Light;
    let light_cfg = PngRasterConfig::for_theme(HxTheme::Light);
    let diag_light_path = out_dir.join(format!("{prefix}_160x54_diagram_light.png"));
    fs::write(
        &diag_light_path,
        rasterize_framebuffer_png(&app.render(160, 54), &light_cfg),
    )
    .map_err(|e| format!("failed to write PNG `{}`: {e}", diag_light_path.display()))?;
    written_tui_pngs.push(diag_light_path);

    let diag_120_path = out_dir.join(format!("{prefix}_120x44_diagram_light.png"));
    fs::write(
        &diag_120_path,
        rasterize_framebuffer_png(&app.render(120, 44), &light_cfg),
    )
    .map_err(|e| format!("failed to write PNG `{}`: {e}", diag_120_path.display()))?;
    written_tui_pngs.push(diag_120_path);
    app.store_mut().prefs.theme_pref = prev_pref;
    app.store_mut().prefs.resolved_theme = prev_theme;

    Ok(())
}
