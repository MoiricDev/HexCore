//! Warm-obsidian mobile-first PWA stylesheet mirroring `hexcore-ui` tokens.

/// Complete semantic stylesheet built over `--hx-*` custom properties (`docs/01..06`, zero glow, `>= 44px` hit targets).
pub const APP_STYLES_CSS: &str = r##"*, *::before, *::after { box-sizing: border-box; }
html { font-size: calc(15px * var(--hx-scale, 1)); }
body {
  margin: 0;
  font: 400 1rem/1.55 system-ui, -apple-system, "Segoe UI", sans-serif;
  background: var(--hx-canvas);
  color: var(--hx-text);
}
[data-density="compact"] { --hx-pad: 8px 10px; --hx-gap: 6px; }
:root { --hx-pad: 12px 14px; --hx-gap: 10px; }

/* Focus & Comfort States (docs/06-states-and-accessibility.md) */
button, input, select { font: inherit; color: inherit; }
button:focus-visible, input:focus-visible, select:focus-visible, [tabindex]:focus-visible {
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
  grid-template-rows: 56px 1fr;
}
.hx-appbar {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 0 20px;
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
}
.hx-timeline {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: var(--hx-gap);
  overflow-y: auto;
  min-height: 240px;
}
.hx-inspector {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 16px;
  background: var(--hx-surface);
  border-left: 1px solid var(--hx-border);
}

/* 14 Canonical Components (docs/03-components.md) */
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
  min-height: 30px;
  padding: 0 12px;
  border: 1.5px solid var(--hx-border-strong);
  border-radius: 15px;
  font-size: 0.87rem;
  background: var(--hx-surface);
  white-space: nowrap;
}
.pill-accent { color: var(--hx-primary-text); font-weight: 600; }
.btn {
  min-height: 44px;
  padding: 0 16px;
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
.bar > i {
  display: block;
  height: 100%;
  background: var(--hx-primary);
}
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
.step-chip.is-active {
  border-color: var(--hx-primary);
  background: var(--hx-soft);
  font-weight: 600;
}
.approval-card {
  background: var(--hx-soft);
  border: 1.5px solid var(--hx-primary);
}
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
.dag-node.is-active {
  border-color: var(--hx-primary);
  background: var(--hx-soft);
  font-weight: 600;
}
.kv-row, .ev-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.9rem;
  padding: 4px 0;
}
.mut { color: var(--hx-muted); }
.pt { color: var(--hx-primary-text); }
.b { font-weight: 600; }
.ok-txt { color: var(--hx-ok); }
.warn-txt { color: var(--hx-warn); }
.crit-txt { color: var(--hx-crit); }

@keyframes hx-spin { to { transform: rotate(360deg); } }
.ring-spin { animation: hx-spin 1.8s linear infinite; transform-origin: 8px 8px; }
[data-reduced-motion="true"] .ring-spin { animation: none; }
@media (prefers-reduced-motion: reduce) { .ring-spin { animation: none; } }

/* Mobile & Narrow Viewport (< 900px — docs/04-screens.md) */
.hx-mobile-chips, .hx-bottom-nav, .hx-sheet-backdrop { display: none; }
@media (max-width: 900px) {
  .hx-grid { grid-template-columns: 1fr; }
  .hx-sidebar, .hx-search, .hx-desktop-only { display: none; }
  .hx-mobile-chips {
    display: flex;
    gap: 8px;
    padding: 8px 16px 0;
    overflow-x: auto;
  }
  .hx-bottom-nav {
    display: flex;
    justify-content: space-around;
    border-top: 1px solid var(--hx-border);
    background: var(--hx-surface);
    position: sticky;
    bottom: 0;
    z-index: 20;
  }
  .hx-bnav-btn {
    flex: 1;
    min-height: 48px;
    border: 0;
    background: transparent;
    color: var(--hx-muted);
    font-size: 0.87rem;
  }
  .hx-bnav-btn.is-selected {
    color: var(--hx-primary-text);
    font-weight: 600;
    box-shadow: inset 0 3px 0 var(--hx-primary);
  }
  /* Swipe-up Mobile Inspector Sheet */
  .hx-inspector {
    position: fixed;
    left: 0;
    right: 0;
    bottom: 48px;
    max-height: 72dvh;
    overflow-y: auto;
    border-left: 0;
    border-top: 1.5px solid var(--hx-border-strong);
    border-radius: 16px 16px 0 0;
    transform: translateY(105%);
    z-index: 30;
  }
  .hx-inspector.is-sheet-open { transform: translateY(0); }
}
"##;
