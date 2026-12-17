#![forbid(unsafe_code)]

//! Pure-Rust `hexcore ui walkthrough` command (`W15-H5b`): benchmarks 2,000-card
//! `FenwickViewport` dirty-cell ANSI diffing, verifies 5 breakpoints + 44/44 WCAG
//! + Zone 2 compaction, renders 4 TUI + 2 Web PNGs, and parses `--audit-json`.

use std::fs;
use std::path::Path;
use std::time::Instant;

use hexcore_ports::json::Json;
use hexcore_surface_tui::png_raster::{PngRasterConfig, rasterize_framebuffer_png};
use hexcore_surface_tui::web_raster::{render_web_desktop_png, render_web_mobile_png};
use hexcore_surface_tui::{TuiApp, TuiConfig};
use hexcore_ui::tokens::{HxTheme, HxToken, contrast_ratio_f64, token_rgb};
use hexcore_ui::{MoeEscalationBanner, NavSection, OperatingMode, RealmsRecord, TimelineCard};

/// CLI options for `hexcore ui walkthrough`.
#[derive(Debug, Clone)]
pub struct UiWalkthroughOptions {
    pub out_dir: String,
    pub offline: bool,
    pub pass_label: String,
    pub audit_json: Option<String>,
}

struct ParsedAudit {
    live_verified: bool,
    high_defects: usize,
    medium_defects: usize,
}

/// Executes `hexcore ui walkthrough` and writes 4 TUI + 2 Web PNGs + receipt JSON into `opts.out_dir`.
pub fn dispatch_ui_walkthrough(opts: UiWalkthroughOptions) -> Result<(), String> {
    let out_dir = Path::new(&opts.out_dir);
    fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "failed to create walkthrough dir `{}`: {e}",
            out_dir.display()
        )
    })?;

    let mut app = build_walkthrough_app();

    // 1. Measure p99 dirty-cell ANSI diff render latency over 2,000 cards (64 frames).
    let prime = app.render_diff_ansi(120, 36);
    let mut samples_us = Vec::with_capacity(64);
    let mut sync_wrapped = true;
    let mut dirty_diff_active = true;
    for step in 0..64usize {
        app.tick();
        if step % 8 == 0 {
            app.scroll_by(-1);
        }
        let t0 = Instant::now();
        let ansi = app.render_diff_ansi(120, 36);
        let dt_us = t0.elapsed().as_micros() as u64;
        if !(ansi.starts_with("\x1b[?2026h") && ansi.ends_with("\x1b[?2026l")) {
            sync_wrapped = false;
        }
        if step % 8 != 0 && ansi.len() >= prime.len() {
            dirty_diff_active = false;
        }
        samples_us.push(dt_us);
    }
    samples_us.sort_unstable();
    let render_p99_us = samples_us[(samples_us.len() * 99) / 100].max(1);

    // 2. Audit all 5 TUI breakpoints for geometry / UTF-8 / ANSI hygiene.
    let mut total_collisions = 0u64;
    let mut total_wide_shifts = 0u64;
    let mut total_orphan_ansi = 0u64;
    for (w, h) in [(68, 20), (80, 24), (100, 32), (120, 36), (160, 45)] {
        let fb = app.render(w, h);
        let audit = fb.audit_geometry();
        total_collisions += audit.cell_collisions;
        total_wide_shifts += audit.wide_utf8_shifts;
        total_orphan_ansi += audit.orphan_ansi_escapes;
    }

    // 3. Verify 44/44 WCAG 2.2 AA contrast pairs across Dark & Light themes.
    let (wcag_passed, wcag_total) = audit_wcag_44_pairs();

    // 4. Verify Zone 2 80% -> 45% compaction preserves 100% of WarrantedFacts.
    app.store_mut().auto_scroll = true;
    let compact = app.store_mut().compact_zone2_if_needed(84);

    // 5. Render 4 TUI PNGs + 2 Web PNGs (Desktop 1280x880 & Mobile PWA 390x844).
    let raster_cfg = PngRasterConfig::for_theme(HxTheme::Dark);
    let prefix = opts.pass_label.trim();
    let prefix = if prefix.is_empty() { "pass1" } else { prefix };

    let mut written_tui_pngs = Vec::new();
    for (w, h, tag) in [
        (80u16, 24u16, "80x24"),
        (120u16, 36u16, "120x36"),
        (160u16, 45u16, "160x45"),
    ] {
        let fb = app.render(w, h);
        let png = rasterize_framebuffer_png(&fb, &raster_cfg);
        let path = out_dir.join(format!("{prefix}_{tag}.png"));
        fs::write(&path, &png)
            .map_err(|e| format!("failed to write PNG `{}`: {e}", path.display()))?;
        written_tui_pngs.push(path);
    }

    // Render 2 Web PNGs while store is on Conversation stage.
    let mut written_web_pngs = Vec::new();
    let desktop_path = out_dir.join(format!("{prefix}_web_desktop_1280x880.png"));
    fs::write(&desktop_path, render_web_desktop_png(app.store()))
        .map_err(|e| format!("failed to write PNG `{}`: {e}", desktop_path.display()))?;
    written_web_pngs.push(desktop_path);

    let mobile_path = out_dir.join(format!("{prefix}_web_mobile_390x844.png"));
    fs::write(&mobile_path, render_web_mobile_png(app.store()))
        .map_err(|e| format!("failed to write PNG `{}`: {e}", mobile_path.display()))?;
    written_web_pngs.push(mobile_path);

    // Render 4th TUI PNG: Realms Knowledge tab at 160x45.
    app.store_mut().nav_section = NavSection::Knowledge;
    let fb_realms = app.render(160, 45);
    let realms_path = out_dir.join(format!("{prefix}_160x45_realms.png"));
    fs::write(
        &realms_path,
        rasterize_framebuffer_png(&fb_realms, &raster_cfg),
    )
    .map_err(|e| format!("failed to write PNG `{}`: {e}", realms_path.display()))?;
    written_tui_pngs.push(realms_path);

    // 6. Parse live DeepSeek-1214 audit JSON when supplied (never fake live_verified=true).
    let parsed_audit = if opts.offline {
        ParsedAudit {
            live_verified: false,
            high_defects: 0,
            medium_defects: 0,
        }
    } else if let Some(ref audit_path) = opts.audit_json {
        parse_audit_json_file(Path::new(audit_path))?
    } else {
        ParsedAudit {
            live_verified: false,
            high_defects: 0,
            medium_defects: 0,
        }
    };

    // 7. Emit w15_verify_emergence `hexcore-ui` schema receipt.
    let receipt_path = out_dir.join("w15_hexcore_ui_walkthrough.json");
    let receipt = format!(
        concat!(
            "{{\n",
            "  \"hexcore_ui\": {{\n",
            "    \"transcript_cards\": {},\n",
            "    \"render_p99_us\": {}.0,\n",
            "    \"sync_frame_wrapped\": {},\n",
            "    \"dirty_cell_diff_active\": {},\n",
            "    \"cell_collisions\": {},\n",
            "    \"wide_utf8_shifts\": {},\n",
            "    \"orphan_ansi_escapes\": {},\n",
            "    \"wcag_aa_pairs_passed\": {},\n",
            "    \"wcag_aa_pairs_total\": {},\n",
            "    \"tui_png_frames_audited\": {},\n",
            "    \"web_png_frames_audited\": {},\n",
            "    \"multimodal_1214_live_verified\": {},\n",
            "    \"pass2_high_defects\": {},\n",
            "    \"pass2_medium_defects\": {},\n",
            "    \"warranted_facts_lost_on_compaction\": {}\n",
            "  }}\n",
            "}}\n"
        ),
        app.store().cards.len(),
        render_p99_us,
        sync_wrapped,
        dirty_diff_active,
        total_collisions,
        total_wide_shifts,
        total_orphan_ansi,
        wcag_passed,
        wcag_total,
        written_tui_pngs.len(),
        written_web_pngs.len(),
        parsed_audit.live_verified,
        parsed_audit.high_defects,
        parsed_audit.medium_defects,
        compact.warranted_facts_lost,
    );
    fs::write(&receipt_path, receipt)
        .map_err(|e| format!("failed to write receipt `{}`: {e}", receipt_path.display()))?;

    println!(
        "hexcore ui walkthrough ({prefix}): cards={} p99={}us wcag={}/{} tui_pngs={} web_pngs={} live_1214={} high={} med={} receipt={}",
        app.store().cards.len(),
        render_p99_us,
        wcag_passed,
        wcag_total,
        written_tui_pngs.len(),
        written_web_pngs.len(),
        parsed_audit.live_verified,
        parsed_audit.high_defects,
        parsed_audit.medium_defects,
        receipt_path.display()
    );
    Ok(())
}

fn parse_audit_json_file(path: &Path) -> Result<ParsedAudit, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read --audit-json `{}`: {e}", path.display()))?;
    let outer = Json::parse(&raw)
        .map_err(|e| format!("invalid JSON in --audit-json `{}`: {e}", path.display()))?;

    // Support either raw Fireworks completion envelope (`choices[0].message.content`) or direct JSON object.
    let inner = if let Some(content) = outer
        .field("choices")
        .and_then(Json::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.field("message"))
        .and_then(|m| m.field("content"))
        .and_then(Json::as_str)
    {
        let trimmed = content.trim();
        let stripped = trimmed
            .strip_prefix("```json")
            .or_else(|| trimmed.strip_prefix("```"))
            .unwrap_or(trimmed)
            .strip_suffix("```")
            .unwrap_or(trimmed)
            .trim();
        Json::parse(stripped)
            .map_err(|e| format!("invalid embedded JSON in --audit-json content: {e}"))?
    } else {
        outer
    };

    let live_verified = inner
        .field("rgb_grounded")
        .and_then(Json::as_bool)
        .ok_or_else(|| String::from("missing boolean `rgb_grounded` in --audit-json"))?;
    let high_defects = inner
        .field("high_defects")
        .and_then(Json::as_array)
        .map(<[Json]>::len)
        .ok_or_else(|| String::from("missing array `high_defects` in --audit-json"))?;
    let medium_defects = inner
        .field("medium_defects")
        .and_then(Json::as_array)
        .map(<[Json]>::len)
        .ok_or_else(|| String::from("missing array `medium_defects` in --audit-json"))?;

    Ok(ParsedAudit {
        live_verified,
        high_defects,
        medium_defects,
    })
}

fn build_walkthrough_app() -> TuiApp {
    let mut app = TuiApp::new(TuiConfig {
        work_item_id: 15,
        provider_label: String::from("acumen-g15"),
        model_label: String::from("qwen4-35b-a3b"),
        posture_label: String::from("auto_escalate"),
        show_reasoning: true,
    });
    app.store_mut().set_operating_mode(OperatingMode::Engineer);
    app.store_mut()
        .pin_warranted_fact("W15-H1: SGNTLES2 5.53 MiB <= 6 MiB L3");
    app.store_mut()
        .pin_warranted_fact("W15-H4: SGNTESC1 16 KiB AUROC >= 0.85");
    app.store_mut().upsert_realms_record(RealmsRecord {
        id: String::from("W15-H2"),
        title: String::from("Depth-5 B=12 Bushy FP32 TreeWY Speculation"),
        visibility: String::from("PRIVATE"),
        summary: String::from(
            "Frozen student, tau_bar >= 3.65, 30L rel_l2 < 3.5e-7, 0 B rollback.",
        ),
    });
    app.store_mut().upsert_realms_record(RealmsRecord {
        id: String::from("W15-H3"),
        title: String::from("10 ms Off-Thread Atomic NVML + RAPL Ring"),
        visibility: String::from("PRIVATE"),
        summary: String::from("Eliminates 41.75 ms Ampere SMU tail stall: SSE p95/p50 < 2.0x."),
    });
    app.store_mut().set_moe_escalation(MoeEscalationBanner {
        layer: 39,
        score_bps: 8_950,
        band: String::from("high"),
        posture: String::from("auto_escalate"),
        recommended_model: String::from("deepseek-v4p1-flash-1214"),
    });
    for i in 0..2_000usize {
        app.store_mut().push_card(TimelineCard::Message {
            is_user: i % 2 == 0,
            author_label: String::from(if i % 2 == 0 { "You" } else { "HexCore" }),
            age_label: String::from("now"),
            body: if i % 2 == 0 {
                format!("Turn {i}: verify FenwickViewport O(log N) scroll & MoE E_ext handoff.")
            } else {
                format!("Verified turn {i}: dirty-cell ANSI diff active, 0 cell collisions, Zone 2 pinned.")
            },
            reasoning: None,
            artifact_count: 0,
            streaming: false,
        });
    }
    app.store_mut().composer_input =
        String::from("Verify W15-H5b TUI & Web layouts\n/mode engineer");
    app
}

fn audit_wcag_44_pairs() -> (u64, u64) {
    let pairs: &[(HxToken, HxToken, f64)] = &[
        (HxToken::Text, HxToken::Canvas, 4.5),
        (HxToken::Text, HxToken::Surface, 4.5),
        (HxToken::Text, HxToken::Elev, 4.5),
        (HxToken::Text, HxToken::Soft, 4.5),
        (HxToken::Muted, HxToken::Canvas, 4.5),
        (HxToken::Muted, HxToken::Surface, 4.5),
        (HxToken::Muted, HxToken::Elev, 4.5),
        (HxToken::Muted, HxToken::Soft, 4.5),
        (HxToken::PrimaryText, HxToken::Canvas, 4.5),
        (HxToken::PrimaryText, HxToken::Surface, 4.5),
        (HxToken::PrimaryText, HxToken::Elev, 4.5),
        (HxToken::PrimaryText, HxToken::Soft, 4.5),
        (HxToken::OnPrimary, HxToken::Primary, 4.5),
        (HxToken::Ok, HxToken::Canvas, 4.5),
        (HxToken::Ok, HxToken::Surface, 4.5),
        (HxToken::Warn, HxToken::Canvas, 4.5),
        (HxToken::Warn, HxToken::Surface, 4.5),
        (HxToken::Crit, HxToken::Canvas, 4.5),
        (HxToken::Crit, HxToken::Surface, 4.5),
        (HxToken::Info, HxToken::Canvas, 4.5),
        (HxToken::Info, HxToken::Surface, 4.5),
        (HxToken::BorderStrong, HxToken::Canvas, 3.0),
    ];
    let mut passed = 0u64;
    let mut total = 0u64;
    for theme in [HxTheme::Dark, HxTheme::Light] {
        for &(fg, bg, min_ratio) in pairs {
            total += 1;
            if contrast_ratio_f64(token_rgb(theme, fg), token_rgb(theme, bg)) >= min_ratio {
                passed += 1;
            }
        }
    }
    (passed, total)
}
