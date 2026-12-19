//! Warm-obsidian mobile-first PWA & Pixel 11 Pro XL Pocket Deck stylesheet mirroring `hexcore-ui` tokens.

/// Complete semantic stylesheet built over `--hx-*` custom properties (`docs/01..06`, zero glow, `>= 44px` hit targets).
pub const APP_STYLES_CSS: &str = r##"*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { font-size: calc(15px * var(--hx-scale, 1)); }
body {
  margin: 0;
  font: 400 1rem/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
  background: var(--hx-canvas);
  color: var(--hx-text);
  overflow-x: hidden;
}
[data-density="compact"] { --hx-pad: 8px 10px; --hx-gap: 6px; }
:root { --hx-pad: 12px 14px; --hx-gap: 10px; }

button, input, select, textarea { font: inherit; color: inherit; }
button:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible, [tabindex]:focus-visible {
  outline: 3px solid var(--hx-primary-text);
  outline-offset: 2px;
}
button:hover:not(:disabled) { background: var(--hx-elev); }
button:active:not(:disabled) { background: var(--hx-elev); transform: translateY(1px); }
button:disabled, [aria-disabled="true"] {
  color: var(--hx-muted);
  border-color: var(--hx-border);
  cursor: not-allowed;
}

.hx-shell {
  min-height: 100dvh;
  display: grid;
  grid-template-rows: auto 1fr;
}
.hx-appbar {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 56px;
  padding: env(safe-area-inset-top, 0px) 16px 0;
  background: var(--hx-surface);
  border-bottom: 1px solid var(--hx-border);
}
.hx-wordmark { font-size: 1.13rem; font-weight: 600; }
.hx-spacer { flex: 1; }
.hx-search {
  width: 230px;
  min-height: 44px;
  border-radius: 10px;
  border: 1.5px solid var(--hx-border-strong);
  background: var(--hx-canvas);
  padding: 0 12px;
  font-size: 0.93rem;
}
.hx-grid {
  display: grid;
  grid-template-columns: 210px minmax(0, 1fr) 300px;
  min-height: 0;
}
.hx-sidebar {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 14px 10px;
  background: var(--hx-surface);
  border-right: 1px solid var(--hx-border);
}
.hx-stage {
  display: flex;
  flex-direction: column;
  gap: var(--hx-gap);
  padding: 16px;
  min-width: 0;
  min-height: 0;
}
.hx-timeline {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: var(--hx-gap);
  overflow-y: auto;
  min-height: 200px;
}
.hx-timeline > * { flex-shrink: 0; }
.hx-inspector {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 16px;
  background: var(--hx-surface);
  border-left: 1px solid var(--hx-border);
}

.sf {
  background: var(--hx-surface);
  border: 1px solid var(--hx-border);
  border-radius: 12px;
  padding: var(--hx-pad);
}
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-height: 36px;
  padding: 0 12px;
  border: 1.5px solid var(--hx-border-strong);
  border-radius: 18px;
  font-size: 0.85rem;
  background: var(--hx-surface);
  white-space: nowrap;
  cursor: pointer;
}
.pill-accent { color: var(--hx-primary-text); font-weight: 600; border-color: var(--hx-primary); background: var(--hx-soft); }
.btn {
  min-height: 44px;
  padding: 0 14px;
  border-radius: 10px;
  border: 1.5px solid var(--hx-border-strong);
  background: var(--hx-surface);
  font-weight: 600;
  cursor: pointer;
}
.btn-pri {
  background: var(--hx-primary);
  border-color: var(--hx-primary);
  color: var(--hx-on-primary);
}
.nav-item {
  min-height: 44px;
  border: 0;
  border-radius: 10px;
  background: transparent;
  text-align: left;
  padding: 0 12px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  cursor: pointer;
}
.nav-item.is-selected {
  background: var(--hx-soft);
  color: var(--hx-primary-text);
  font-weight: 600;
}
.tab-row {
  display: flex;
  align-items: center;
  border-bottom: 1px solid var(--hx-border);
  overflow-x: auto;
}
.tab-btn {
  min-height: 44px;
  border: 0;
  background: transparent;
  color: var(--hx-muted);
  padding: 0 14px;
  cursor: pointer;
}
.hx-inspector .tab-btn { flex: 1; padding: 0 8px; }
.tab-btn.is-selected {
  color: var(--hx-primary-text);
  font-weight: 600;
  box-shadow: inset 0 -3px 0 var(--hx-primary);
}
.bar {
  height: 8px;
  border-radius: 4px;
  background: var(--hx-elev);
  overflow: hidden;
}
.bar > i { display: block; height: 100%; background: var(--hx-primary); }
.bar.is-amber > i { background: var(--hx-amber); }
.stepper { display: flex; flex-wrap: wrap; gap: 8px; }
.step-chip {
  flex: 1 1 92px;
  min-height: 44px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  border: 1.5px solid var(--hx-border);
  border-radius: 10px;
  background: var(--hx-canvas);
  font-size: 0.87rem;
  padding: 0 8px;
}
.step-chip.is-active { border-color: var(--hx-primary); background: var(--hx-soft); font-weight: 600; }
.approval-card { background: var(--hx-soft); border: 1.5px solid var(--hx-primary); }
.dag-vert { display: flex; flex-direction: column; gap: 6px; }
.dag-node {
  min-height: 38px;
  padding: 6px 10px;
  border-radius: 10px;
  border: 1.5px solid var(--hx-border);
  background: var(--hx-canvas);
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 0.87rem;
}
.dag-node.is-active { border-color: var(--hx-primary); background: var(--hx-soft); font-weight: 600; }
.kv-row, .ev-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; font-size: 0.9rem; padding: 4px 0; }
.mut { color: var(--hx-muted); }
.pt { color: var(--hx-primary-text); }
.b { font-weight: 600; }
.ok-txt { color: var(--hx-ok); }
.warn-txt { color: var(--hx-warn); }
.crit-txt { color: var(--hx-crit); }

/* Swipeable Diff Hunk Deck & Tap-Line-to-Steer */
.hx-hunk-deck {
  margin-top: 8px;
  border: 1.5px solid var(--hx-border-strong);
  border-radius: 12px;
  background: var(--hx-canvas);
  overflow: hidden;
  touch-action: pan-y pinch-zoom;
}
.hx-hunk-top, .hx-hunk-hdr, .hx-hunk-nav {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 10px;
  background: var(--hx-surface);
  border-bottom: 1px solid var(--hx-border);
  font-size: 0.82rem;
}
.hx-hunk-nav { border-bottom: 0; border-top: 1px solid var(--hx-border); }
.hx-diff-scroll { overflow-x: auto; }
.hx-diff-tbl { width: 100%; border-collapse: collapse; font: 0.78rem/1.45 ui-monospace, monospace; }
.hx-diff-row { cursor: pointer; }
.hx-diff-row.is-add { background: color-mix(in srgb, var(--hx-ok) 15%, transparent); }
.hx-diff-row.is-del { background: color-mix(in srgb, var(--hx-crit) 16%, transparent); }
.hx-diff-ln { width: 34px; padding: 2px 6px; text-align: right; color: var(--hx-muted); border-right: 1px solid var(--hx-border); user-select: none; }
.hx-diff-sig { width: 18px; text-align: center; font-weight: 700; user-select: none; }
.hx-diff-code { padding: 2px 10px 2px 4px; white-space: pre; }
.hx-anchor-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 10px;
  margin-bottom: 6px;
  border-radius: 9px;
  border: 1px solid var(--hx-primary);
  background: var(--hx-soft);
  font-size: 0.82rem;
}

/* Pocket Deck Bottom Sheet (native <dialog> top-layer modal) */
dialog.hx-pocket-sheet {
  position: fixed;
  inset: auto 0 0 0;
  margin: auto 0 0 0;
  width: 100%;
  max-width: 100%;
  max-height: 78dvh;
  padding: 14px 16px calc(16px + env(safe-area-inset-bottom, 0px));
  background: var(--hx-surface);
  color: var(--hx-text);
  border: 0;
  border-top: 1.5px solid var(--hx-primary);
  border-radius: 18px 18px 0 0;
}
dialog.hx-pocket-sheet:modal { overscroll-behavior: contain; }
dialog.hx-pocket-sheet::backdrop {
  background: rgba(12, 9, 7, 0.62);
  overflow: hidden;
  overscroll-behavior: contain;
}
.hx-sheet-search {
  width: 100%;
  min-height: 44px;
  padding: 0 12px;
  border-radius: 10px;
  border: 1.5px solid var(--hx-border-strong);
  background: var(--hx-canvas);
  color: var(--hx-text);
}
#hx-pocket-sheet-body { display: flex; flex-direction: column; gap: 10px; }

@keyframes hx-spin { to { transform: rotate(360deg); } }
.ring-spin { animation: hx-spin 1.8s linear infinite; transform-origin: 8px 8px; }
[data-reduced-motion="true"] .ring-spin { animation: none; }
@media (prefers-reduced-motion: reduce) { .ring-spin { animation: none; } }

/* Mobile & Pixel 11 Pro XL Viewport (< 900px) */
.hx-mobile-chips, .hx-bottom-nav { display: none; }
@media (max-width: 900px) {
  .hx-appbar { overflow-x: auto; padding-left: 12px; padding-right: 12px; }
  .hx-grid { grid-template-columns: 1fr; }
  .hx-sidebar, .hx-search, .hx-desktop-only { display: none; }
  .hx-stage { padding: 10px; }
  .hx-mobile-chips { display: flex; gap: 8px; padding: 2px 0; overflow-x: auto; }
  .hx-bottom-nav {
    display: flex;
    justify-content: space-around;
    padding-bottom: env(safe-area-inset-bottom, 0px);
    border-top: 1px solid var(--hx-border);
    background: var(--hx-surface);
    position: sticky;
    bottom: 0;
    z-index: 20;
  }
  .hx-bnav-btn { flex: 1; min-height: 48px; border: 0; background: transparent; color: var(--hx-muted); font-size: 0.87rem; }
  .hx-bnav-btn.is-selected { color: var(--hx-primary-text); font-weight: 600; box-shadow: inset 0 3px 0 var(--hx-primary); }
  .hx-inspector {
    position: fixed;
    left: 0;
    right: 0;
    bottom: calc(48px + env(safe-area-inset-bottom, 0px));
    max-height: 72dvh;
    overflow-y: auto;
    border-left: 0;
    border-top: 1.5px solid var(--hx-border-strong);
    border-radius: 16px 16px 0 0;
    transform: translateY(110%);
    transition: transform 0.2s ease;
    z-index: 30;
  }
  .hx-inspector.is-sheet-open { transform: translateY(0); }
}
"##;
