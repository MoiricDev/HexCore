//! Polish layer appended after the base stylesheet: scrollbars, composer, launchpad, approvals.

/// Appended to [`crate::APP_STYLES_CSS`] by `build_static_bundle`.
pub const APP_POLISH_CSS: &str = r##"
:root { color-scheme: dark; }
[data-theme="light"] { color-scheme: light; }
* { scrollbar-width: thin; scrollbar-color: var(--hx-border-strong) transparent; }
.hx-appbar, .hx-mobile-chips, .tab-row, .hx-lanes { scrollbar-width: none; }
.hx-appbar::-webkit-scrollbar, .hx-mobile-chips::-webkit-scrollbar,
.tab-row::-webkit-scrollbar, .hx-lanes::-webkit-scrollbar { display: none; }

.hx-composer-in {
  width: 100%;
  min-height: 44px;
  max-height: 112px;
  border: 0;
  background: transparent;
  padding: 6px;
  resize: none;
  field-sizing: content;
  overflow-y: auto;
}
.hx-composer-row { display: flex; gap: 8px; align-items: center; justify-content: space-between; margin-top: 6px; }
.hx-lanes { display: flex; gap: 8px; overflow-x: auto; min-width: 0; }
.hx-composer-row .btn-pri { flex-shrink: 0; min-width: 72px; }

.hx-launch { display: flex; flex-direction: column; gap: 12px; padding: 8px 2px; }
.hx-launch-h { margin: 0; font-size: 1.25rem; font-weight: 600; }
.hx-launch-p { margin: 0; font-size: 0.93rem; }
.hx-launch-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px; }
.hx-wf-card {
  display: flex; flex-direction: column; gap: 4px; align-items: flex-start; text-align: left;
  min-height: 72px; padding: 10px 12px; border-radius: 12px;
  border: 1.5px solid var(--hx-border-strong); background: var(--hx-surface); cursor: pointer;
}
.hx-wf-card .mut { font-size: 0.85rem; }
.hx-wf-card.is-rsi, .hx-wf-card.is-picked { border-color: var(--hx-primary); background: var(--hx-soft); }
.hx-rsi { border: 1.5px solid var(--hx-border); border-radius: 12px; padding: 10px 12px; background: var(--hx-surface); }
.hx-rsi code { color: var(--hx-primary-text); font-weight: 400; }
.hx-rsi-loop { list-style: none; counter-reset: s; margin: 8px 0 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }
.hx-rsi-loop li { counter-increment: s; display: flex; flex-direction: column; gap: 2px; font-size: 0.85rem; }
.hx-rsi-loop li::before { content: counter(s); color: var(--hx-muted); font-size: 0.75rem; }

.approval-card { position: sticky; bottom: 0; border-left-width: 6px; box-shadow: 0 -6px 0 var(--hx-canvas); }
@keyframes hx-attn { 0%, 100% { border-color: var(--hx-primary); } 50% { border-color: var(--hx-border-strong); } }
.approval-card { animation: hx-attn 1.6s ease-in-out 3; }
[data-reduced-motion="true"] .approval-card { animation: none; }
@media (prefers-reduced-motion: reduce) { .approval-card { animation: none; } }

/* Density: chat gets the room; controls stay quiet until needed. */
.hx-shell { height: 100dvh; min-height: 0; grid-template-rows: auto minmax(0, 1fr); }
.hx-grid { min-height: 0; overflow: hidden; }
.hx-stage { overflow: hidden; }
.hx-timeline { min-height: 0; }
.hx-sidebar, .hx-inspector { overflow-y: auto; min-height: 0; }
html { font-size: calc(14px * var(--hx-scale, 1)); }
.hx-appbar { min-height: 44px; gap: 8px; }
.hx-appbar .btn { min-height: 30px; padding: 0 10px; font-size: 0.85rem; font-weight: 500; }
.hx-search { width: 200px; min-height: 30px; font-size: 0.85rem; }
.pill { min-height: 28px; padding: 0 10px; font-size: 0.8rem; }
.btn { min-height: 32px; padding: 0 12px; font-size: 0.88rem; font-weight: 500; border-radius: 8px; }
.btn-pri { font-weight: 600; }
.nav-item { min-height: 34px; font-size: 0.93rem; }
.tab-btn { min-height: 36px; font-size: 0.9rem; }
.hx-sidebar { padding: 10px 8px; }
.hx-stage { padding: 10px 14px; gap: 8px; }
.hx-timeline { gap: 8px; }
.hx-inspector { padding: 8px 14px; gap: 6px; }
.sf { padding: 10px 12px; border-radius: 10px; }
.hx-sessbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 6px 12px; }
.hx-sess-t { font-size: 0.98rem; }
.hx-sess-s { font-size: 0.8rem; }
.hx-sess-r { display: flex; align-items: center; gap: 8px; }
.hx-composer { padding: 6px 8px; }
.hx-composer .hx-composer-in { min-height: 40px; }
.hx-lanes .btn { min-height: 28px; padding: 0 10px; font-size: 0.82rem; border-color: transparent; background: transparent; color: var(--hx-muted); }
.hx-lanes .btn:hover:not(:disabled), .hx-lanes .btn.is-selected { color: var(--hx-primary-text); background: var(--hx-soft); }
.hx-composer-row .btn-pri { min-height: 34px; min-width: 64px; }
.hx-composer-row { margin-top: 2px; }

html:not([data-turn-status="active"]):not([data-turn-status="parked"]) #hx-stop-btn { opacity: 0.35; pointer-events: none; }

@media (max-width: 900px) {
  .step-chip { flex: 1 1 72px; min-height: 34px; padding: 0 4px; font-size: 0.8rem; }
  .hx-sessbar, .hx-appbar .btn { display: none; }
  .hx-wf-card { min-height: 44px; padding: 8px 10px; }
  .hx-wf-card .mut { display: none; }
  .hx-launch { gap: 8px; padding: 2px; }
  .hx-launch-h { font-size: 1.05rem; }
  .hx-launch-p { display: none; }
  .hx-rsi-loop { grid-template-columns: 1fr 1fr; }
  .hx-shell { grid-template-rows: auto minmax(0, 1fr) auto; }
  .hx-appbar { min-height: 40px; }
  .hx-stage { padding: 6px 8px; gap: 6px; }
  .hx-mobile-chips .pill, .hx-mobile-chips select { min-height: 30px; }
  .tab-btn { min-height: 34px; padding: 0 10px; }
  .hx-bnav-btn { min-height: 44px; }
  .hx-composer-in { min-height: 36px; }
  .hx-appbar .pill-accent, .hx-appbar [data-scale-step], .hx-appbar [data-motion-toggle] { display: none; }
  .hx-lanes [data-sheet-open] { display: none; }
  .hx-lanes .btn { min-height: 40px; padding: 0 10px; }
  .hx-launch-grid { grid-template-columns: 1fr 1fr; }
}
"##;
