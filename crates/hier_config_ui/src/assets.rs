//! Self-contained CSS design system and vanilla JavaScript interactive engine
//! for `hier_config` Studio (zero external CDNs, dark/light theme, interactive
//! pan/zoom/spotlight topology canvas, slide-over inspector drawer, animated
//! hop playback, `⌘K` command palette, dataset switcher modal, and sortable tables).

/// Complete self-contained Studio CSS design system with dark-first palette and light theme toggle.
pub const STUDIO_CSS: &str = r#"
:root {
  color-scheme: dark;
  --bg: #070b14;
  --bg-subtle: #0c1322;
  --surface: #0f172a;
  --surface-2: #151f33;
  --surface-3: #1c2942;
  --glass: rgba(15, 23, 42, 0.84);
  --border: rgba(148, 163, 184, 0.16);
  --border-strong: rgba(148, 163, 184, 0.28);
  --text: #f1f5f9;
  --text-2: #cbd5e1;
  --muted: #8b9bb4;
  --accent: #38bdf8;
  --accent-strong: #0284c7;
  --accent-soft: rgba(56, 189, 248, 0.14);
  --ok: #22c55e;
  --ok-soft: rgba(34, 197, 94, 0.15);
  --warn: #f59e0b;
  --warn-soft: rgba(245, 158, 11, 0.15);
  --err: #ef4444;
  --err-soft: rgba(239, 68, 68, 0.15);
  --purple: #a78bfa;
  --purple-soft: rgba(167, 139, 250, 0.16);
  --rose: #fb7185;
  --teal: #2dd4bf;
  --shadow-sm: 0 2px 8px rgba(2, 6, 23, 0.35);
  --shadow-md: 0 10px 28px rgba(2, 6, 23, 0.55);
  --shadow-lg: 0 20px 56px rgba(2, 6, 23, 0.72);
  --radius-sm: 6px;
  --radius-md: 10px;
  --radius-lg: 14px;
  --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, system-ui, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
}

[data-theme="light"] {
  color-scheme: light;
  --bg: #f1f5f9;
  --bg-subtle: #e2e8f0;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --surface-3: #e2e8f0;
  --glass: rgba(255, 255, 255, 0.88);
  --border: rgba(15, 23, 42, 0.11);
  --border-strong: rgba(15, 23, 42, 0.22);
  --text: #0f172a;
  --text-2: #334155;
  --muted: #64748b;
  --accent: #0284c7;
  --accent-strong: #0369a1;
  --accent-soft: rgba(2, 132, 199, 0.11);
  --ok: #15803d;
  --ok-soft: rgba(21, 128, 61, 0.12);
  --warn: #b45309;
  --warn-soft: rgba(180, 83, 9, 0.12);
  --err: #dc2626;
  --err-soft: rgba(220, 38, 38, 0.12);
  --purple: #7c3aed;
  --purple-soft: rgba(124, 58, 237, 0.12);
  --shadow-sm: 0 2px 6px rgba(15, 23, 42, 0.06);
  --shadow-md: 0 10px 24px rgba(15, 23, 42, 0.1);
  --shadow-lg: 0 20px 48px rgba(15, 23, 42, 0.16);
}

*, *::before, *::after { box-sizing: border-box; }

html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  background: var(--bg);
  color: var(--text);
  font-family: var(--font-sans);
  font-size: 13.5px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

a { color: var(--accent); text-decoration: none; transition: color 140ms ease; }
a:hover { color: var(--text); }

.mono, code, pre, .num {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
}

/* Header & Navigation */
.studio-header {
  position: sticky;
  top: 0;
  z-index: 40;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 20px;
  background: var(--glass);
  backdrop-filter: blur(14px);
  -webkit-backdrop-filter: blur(14px);
  border-bottom: 1px solid var(--border);
}

.header-left, .header-right {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  font-weight: 700;
  font-size: 15px;
  letter-spacing: -0.01em;
  color: var(--text);
  margin-right: 4px;
}

.brand-mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  border-radius: 8px;
  background: linear-gradient(135deg, #0284c7, #6366f1);
  color: #fff;
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 800;
  box-shadow: 0 2px 10px rgba(56, 189, 248, 0.35);
}

.studio-nav {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 0 20px;
  background: var(--surface);
  border-bottom: 1px solid var(--border);
  overflow-x: auto;
}

.nav-tabs {
  display: flex;
  gap: 4px;
}

.nav-tabs a {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 11px 14px;
  font-size: 13px;
  font-weight: 500;
  color: var(--muted);
  white-space: nowrap;
  transition: color 150ms ease, background 150ms ease;
}

.nav-tabs a:hover {
  color: var(--text);
  background: var(--accent-soft);
}

.nav-tabs a.active {
  color: var(--accent);
  font-weight: 600;
}

.nav-tabs a.active::after {
  content: "";
  position: absolute;
  left: 10px;
  right: 10px;
  bottom: 0;
  height: 2px;
  border-radius: 2px 2px 0 0;
  background: var(--accent);
}

/* Pills, Badges, Buttons, Inputs */
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 10px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 500;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-2);
  white-space: nowrap;
}

.pill-accent { background: var(--accent-soft); border-color: rgba(56, 189, 248, 0.35); color: var(--accent); }
.pill-ok { background: var(--ok-soft); border-color: rgba(34, 197, 94, 0.35); color: var(--ok); }
.pill-warn { background: var(--warn-soft); border-color: rgba(245, 158, 11, 0.35); color: var(--warn); }
.pill-err { background: var(--err-soft); border-color: rgba(239, 68, 68, 0.35); color: var(--err); }
.pill-purple { background: var(--purple-soft); border-color: rgba(167, 139, 250, 0.35); color: var(--purple); }
.pill-ro { background: rgba(190, 24, 93, 0.18); border-color: rgba(244, 114, 182, 0.45); color: #f9a8d4; font-weight: 700; letter-spacing: 0.04em; }
[data-theme="light"] .pill-ro { background: #fce7f3; border-color: #db2777; color: #9d174d; }

.dot { width: 7px; height: 7px; border-radius: 50%; display: inline-block; flex-shrink: 0; }
.dot-ok { background: var(--ok); box-shadow: 0 0 6px var(--ok); }
.dot-warn { background: var(--warn); box-shadow: 0 0 6px var(--warn); }
.dot-err { background: var(--err); box-shadow: 0 0 6px var(--err); }

input, select, textarea {
  background: var(--surface-2);
  color: var(--text);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  padding: 6px 10px;
  font-size: 12.5px;
  font-family: inherit;
  transition: border-color 140ms ease, box-shadow 140ms ease;
}

input:focus, select:focus, textarea:focus {
  outline: none;
  border-color: var(--accent);
  box-shadow: 0 0 0 3px var(--accent-soft);
}

button, .btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 6px 12px;
  border-radius: var(--radius-sm);
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
  border: 1px solid transparent;
  background: var(--accent-strong);
  color: #ffffff;
  transition: transform 110ms ease, background 140ms ease, border-color 140ms ease;
  white-space: nowrap;
}

button:hover, .btn:hover { background: var(--accent); color: #fff; }
button:active, .btn:active { transform: translateY(1px); }

.btn-ghost {
  background: var(--surface-2);
  border: 1px solid var(--border-strong);
  color: var(--text-2);
}
.btn-ghost:hover {
  background: var(--surface-3);
  border-color: var(--accent);
  color: var(--text);
}

.btn-sm { padding: 4px 9px; font-size: 11.5px; }

.kbd {
  display: inline-flex;
  align-items: center;
  padding: 1px 5px;
  border-radius: 4px;
  font-family: var(--font-mono);
  font-size: 10.5px;
  background: var(--surface-3);
  border: 1px solid var(--border-strong);
  color: var(--muted);
}

/* Main Workspace */
.studio-main {
  padding: 16px 20px 36px;
  max-width: 1760px;
  margin: 0 auto;
}

.banner {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 14px;
  border-radius: var(--radius-md);
  background: var(--surface);
  border: 1px solid var(--border);
  border-left: 4px solid var(--warn);
  margin-bottom: 14px;
  font-size: 13px;
  box-shadow: var(--shadow-sm);
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-lg);
  padding: 16px;
  margin-bottom: 16px;
  box-shadow: var(--shadow-sm);
}

.card-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}

.card h2, .card h3 {
  margin: 0;
  font-size: 14px;
  font-weight: 650;
  color: var(--text);
  letter-spacing: -0.01em;
}

.muted { color: var(--muted); }

.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.grid-3 { display: grid; grid-template-columns: 280px minmax(0, 1fr) minmax(0, 1fr); gap: 16px; }
.grid-3-explorer { display: grid; grid-template-columns: minmax(380px, 1.35fr) minmax(0, 1fr) minmax(0, 0.85fr); gap: 16px; }
.grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 16px; }

.kpi-card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 14px 16px;
  box-shadow: var(--shadow-sm);
}
.kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 600; }
.kpi-value { font-size: 26px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; }
.kpi-sub { font-size: 11.5px; color: var(--muted); margin-top: 2px; }

/* Topology Centerpiece */
.topology-shell {
  position: relative;
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 14px;
}

.lens-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.lens-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 500;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-2);
  transition: all 140ms ease;
}
.lens-pill:hover { border-color: var(--accent); color: var(--text); }
.lens-pill.active {
  background: var(--accent-strong);
  border-color: var(--accent);
  color: #fff;
  font-weight: 600;
  box-shadow: 0 2px 10px rgba(2, 132, 199, 0.35);
}

.canvas-stage {
  position: relative;
  overflow: hidden;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: #090e1a;
  min-height: 460px;
  height: 62vh;
  max-height: 760px;
  cursor: grab;
  user-select: none;
}
.canvas-stage.is-panning { cursor: grabbing; }
[data-theme="light"] .canvas-stage { background: #f8fafc; }

.canvas-stage svg.viz-svg {
  width: 100%;
  height: 100%;
  display: block;
}

[data-theme="light"] .canvas-stage svg.viz-svg .viz-bg { fill: #f8fafc; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-card { fill: #ffffff; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-title { fill: #0f172a; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-sub { fill: #475569; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-edge-pill { fill: #ffffff; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-edge-label { fill: #1e293b; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-tier-label { fill: #475569; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-meta { fill: #0369a1; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-proto { fill: #4f46e5; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-epi-pill { fill: #f1f5f9; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-iface-badge rect { fill: #ffffff; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-iface-badge text { fill: #334155; }

.canvas-stage.is-compact .viz-detail-only { display: none; }

.epistemic-banner {
  padding: 12px 14px;
  border-radius: var(--radius-md);
  background: var(--surface-2);
  border: 1px solid rgba(56, 189, 248, 0.32);
  border-left: 4px solid var(--accent);
  margin-bottom: 10px;
}

.is-problem-row {
  background: rgba(239, 68, 68, 0.08);
}
.is-problem-row:hover {
  background: rgba(239, 68, 68, 0.16) !important;
}

.status-banner {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 12px;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  margin-bottom: 12px;
  font-size: 12.5px;
}
.status-banner.is-ok { background: var(--ok-soft); border-color: rgba(34, 197, 94, 0.45); color: var(--ok); }
.status-banner.is-err { background: var(--err-soft); border-color: rgba(239, 68, 68, 0.5); color: var(--err); }
.status-banner.is-warn { background: var(--warn-soft); border-color: rgba(245, 158, 11, 0.5); color: var(--warn); }
.status-banner.is-blocked { background: var(--purple-soft); border-color: rgba(167, 139, 250, 0.5); color: var(--purple); }

/* Structured Neutral Model Explorer */
.nm-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
}
.nm-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: var(--radius-sm);
  font-size: 11.5px;
  font-weight: 500;
  background: var(--surface-2);
  border: 1px solid var(--border);
  color: var(--text-2);
  cursor: pointer;
  transition: all 130ms ease;
}
.nm-tab:hover { border-color: var(--accent); color: var(--text); }
.nm-tab.active {
  background: var(--accent-strong);
  border-color: var(--accent);
  color: #fff;
  font-weight: 600;
}
.nm-card {
  padding: 10px 12px;
  border-radius: var(--radius-md);
  background: var(--surface-2);
  border: 1px solid var(--border);
  margin-bottom: 8px;
}
.nm-card-title {
  font-size: 12px;
  font-weight: 650;
  color: var(--text);
  margin-bottom: 6px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.nm-empty {
  padding: 18px 14px;
  border-radius: var(--radius-md);
  background: var(--surface-2);
  border: 1px dashed var(--border-strong);
  color: var(--muted);
  font-size: 12.5px;
  text-align: center;
}
.nm-wide-modal {
  width: min(1140px, 96vw);
  max-height: 86vh;
}

/* Assertions Checklist */
.assertion-row {
  padding: 12px 14px;
  border-radius: var(--radius-md);
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-left: 4px solid var(--ok);
}
.assertion-row.is-fail {
  border-left-color: var(--err);
  background: rgba(239, 68, 68, 0.06);
  border-color: rgba(239, 68, 68, 0.35);
}
.assertion-row-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}
.assertion-badge-pass { font-weight: 700; letter-spacing: 0.04em; }
.assertion-badge-fail { font-weight: 700; letter-spacing: 0.04em; }

/* Dataset Switcher Directory Loader */
.dir-loader-bar {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--surface);
}

.viz-node { cursor: pointer; transition: opacity 160ms ease; }
.viz-edge { cursor: pointer; transition: opacity 160ms ease; }
.viz-node:hover .viz-node-card { filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.45)); }
.viz-edge:hover .viz-edge-path { stroke-width: 3.4; }

.viz-svg.is-spotlight .viz-node,
.viz-svg.is-spotlight .viz-edge { opacity: 0.16; }
.viz-svg.is-spotlight .viz-node.is-lit,
.viz-svg.is-spotlight .viz-edge.is-lit { opacity: 1; }
.viz-node.is-selected .viz-node-card { stroke: #38bdf8; stroke-width: 3; filter: drop-shadow(0 0 12px rgba(56, 189, 248, 0.65)); }
.viz-edge.is-selected .viz-edge-path { stroke-width: 3.6; filter: drop-shadow(0 0 6px rgba(56, 189, 248, 0.6)); }

@keyframes flowDash {
  from { stroke-dashoffset: 32; }
  to { stroke-dashoffset: 0; }
}
.viz-flow-path {
  fill: none;
  stroke: #38bdf8;
  stroke-width: 4;
  stroke-dasharray: 10 6;
  stroke-linecap: round;
  animation: flowDash 0.85s linear infinite;
  filter: drop-shadow(0 0 6px rgba(56, 189, 248, 0.8));
}

.canvas-toolbar {
  position: absolute;
  top: 12px;
  right: 12px;
  z-index: 12;
  display: flex;
  align-items: center;
  gap: 4px;
  padding: 5px;
  border-radius: var(--radius-md);
  background: var(--glass);
  backdrop-filter: blur(10px);
  border: 1px solid var(--border-strong);
  box-shadow: var(--shadow-md);
}

.canvas-legend {
  position: absolute;
  left: 12px;
  bottom: 12px;
  z-index: 12;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding: 6px 12px;
  border-radius: var(--radius-md);
  background: var(--glass);
  backdrop-filter: blur(10px);
  border: 1px solid var(--border);
  font-size: 11px;
  color: var(--text-2);
  pointer-events: none;
}

.legend-item { display: inline-flex; align-items: center; gap: 5px; }
.legend-swatch { width: 12px; height: 3px; border-radius: 2px; display: inline-block; }

/* Slide-Over Inspector Drawer */
.inspector-drawer {
  position: fixed;
  top: 56px;
  right: 0;
  bottom: 0;
  width: min(420px, 94vw);
  z-index: 50;
  background: var(--surface);
  border-left: 1px solid var(--border-strong);
  box-shadow: var(--shadow-lg);
  transform: translateX(104%);
  transition: transform 220ms cubic-bezier(0.16, 1, 0.3, 1);
  display: flex;
  flex-direction: column;
}
.inspector-drawer.is-open { transform: translateX(0); }

.drawer-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  padding: 16px 18px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-2);
}

.drawer-body {
  padding: 16px 18px;
  overflow-y: auto;
  flex: 1;
}

.drawer-section {
  margin-bottom: 16px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--border);
}
.drawer-section:last-child { border-bottom: none; margin-bottom: 0; }
.drawer-section-title {
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--muted);
  margin: 0 0 8px 0;
}

.peer-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 10px;
  border-radius: var(--radius-sm);
  background: var(--surface-2);
  border: 1px solid var(--border);
  margin-bottom: 6px;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease;
}
.peer-item:hover { border-color: var(--accent); background: var(--surface-3); }

.kv-grid {
  display: grid;
  grid-template-columns: auto 1fr;
  gap: 6px 12px;
  font-size: 12px;
}
.kv-key { color: var(--muted); font-weight: 500; }
.kv-val { color: var(--text); font-family: var(--font-mono); word-break: break-word; }

/* Hop Playback Timeline */
.hop-timeline {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  padding: 12px 14px;
  border-radius: var(--radius-md);
  background: var(--surface-2);
  border: 1px solid rgba(56, 189, 248, 0.35);
  margin-top: 12px;
}

.hop-step {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 10px;
  border-radius: 999px;
  background: var(--surface);
  border: 1px solid var(--border-strong);
  font-size: 12px;
  cursor: pointer;
  transition: all 140ms ease;
}
.hop-step.is-active {
  background: var(--accent-strong);
  border-color: var(--accent);
  color: #fff;
  box-shadow: 0 0 12px rgba(56, 189, 248, 0.45);
}

/* Code / CLI / JSON Panes */
pre {
  background: #040812;
  color: #e2e8f0;
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 12px;
  overflow-x: auto;
  font-size: 12px;
  line-height: 1.55;
  margin: 0;
}
[data-theme="light"] pre {
  background: #0f172a;
  color: #e2e8f0;
}

.cli-viewer { max-height: 560px; overflow-y: auto; }
.cli-line { display: flex; gap: 12px; padding: 1px 4px; border-radius: 3px; }
.cli-line:hover { background: rgba(56, 189, 248, 0.08); }
.cli-ln { color: #475569; min-width: 34px; text-align: right; user-select: none; }
.cli-kw { color: #38bdf8; font-weight: 600; }
.cli-ip { color: #34d399; }
.cli-warn { color: #fb7185; font-weight: 600; }
.cli-comment { color: #64748b; font-style: italic; }
.secret-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 0 6px;
  border-radius: 4px;
  background: rgba(245, 158, 11, 0.18);
  border: 1px solid rgba(245, 158, 11, 0.45);
  color: #fbbf24;
  font-size: 11px;
  font-weight: 600;
}

/* Tables */
.table-wrap { overflow-x: auto; max-height: 520px; border: 1px solid var(--border); border-radius: var(--radius-md); }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { text-align: left; padding: 8px 11px; border-bottom: 1px solid var(--border); }
th {
  position: sticky;
  top: 0;
  z-index: 2;
  color: var(--muted);
  font-weight: 600;
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  background: var(--surface-2);
  cursor: pointer;
  user-select: none;
  white-space: nowrap;
}
th:hover { color: var(--text); }
tbody tr { transition: background 110ms ease; }
tbody tr:hover { background: var(--accent-soft); }

/* Modals (Command Palette & Dataset Switcher) */
.modal-backdrop {
  position: fixed;
  inset: 0;
  z-index: 80;
  background: rgba(2, 6, 23, 0.68);
  backdrop-filter: blur(6px);
  display: none;
  align-items: flex-start;
  justify-content: center;
  padding: 9vh 16px 24px;
}
.modal-backdrop.is-open { display: flex; }

.modal-panel {
  width: min(720px, 96vw);
  max-height: 78vh;
  background: var(--surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-lg);
  box-shadow: var(--shadow-lg);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}

.modal-search {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--border);
  background: var(--surface-2);
}

.modal-search input {
  flex: 1;
  border: none;
  background: transparent;
  font-size: 14.5px;
  padding: 4px;
}
.modal-search input:focus { box-shadow: none; }

.modal-list {
  overflow-y: auto;
  padding: 8px;
  flex: 1;
}

.cmd-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 12px;
  border-radius: var(--radius-sm);
  cursor: pointer;
  color: var(--text);
}
.cmd-item:hover, .cmd-item.is-active { background: var(--accent-soft); }

.dataset-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  gap: 10px;
  padding: 12px;
  overflow-y: auto;
}

.dataset-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 8px;
  padding: 12px;
  border-radius: var(--radius-md);
  background: var(--surface-2);
  border: 1px solid var(--border);
  transition: border-color 140ms ease;
}
.dataset-card:hover { border-color: var(--accent); }

/* What-If Diff Overlays */
.diff-summary {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
  margin: 12px 0;
}
.diff-box {
  padding: 10px 12px;
  border-radius: var(--radius-md);
  border: 1px solid var(--border);
  background: var(--surface-2);
}
.diff-box.is-reg { border-color: rgba(239, 68, 68, 0.45); background: var(--err-soft); }
.diff-box.is-exp { border-color: rgba(34, 197, 94, 0.45); background: var(--ok-soft); }

.canvas-hint {
  position: absolute;
  right: 12px;
  bottom: 12px;
  z-index: 12;
  padding: 5px 10px;
  border-radius: var(--radius-sm);
  background: var(--glass);
  backdrop-filter: blur(8px);
  border: 1px solid var(--border);
  font-size: 11px;
  color: var(--muted);
  pointer-events: none;
}

.proto-filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-bottom: 10px;
}

.proto-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-family: var(--font-mono);
  font-weight: 600;
  background: var(--surface-2);
  border: 1px solid var(--border-strong);
  color: var(--text-2);
  cursor: pointer;
  transition: opacity 130ms ease, border-color 130ms ease;
}
.proto-chip.is-off { opacity: 0.38; text-decoration: line-through; }

.cohort-card {
  padding: 12px 14px;
  border-radius: var(--radius-md);
  background: var(--surface-2);
  border: 1px solid var(--border);
  margin-bottom: 10px;
}
.cohort-card.is-snowflake {
  border-color: rgba(245, 158, 11, 0.45);
  background: var(--warn-soft);
}
.empty-ok {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 12px 14px;
  border-radius: var(--radius-md);
  background: var(--ok-soft);
  border: 1px solid rgba(34, 197, 94, 0.35);
  color: var(--ok);
  font-weight: 600;
  font-size: 12.5px;
}

@media (max-width: 1120px) {
  .grid-3, .grid-3-explorer { grid-template-columns: 1fr; }
}
@media (max-width: 900px) {
  .grid-2 { grid-template-columns: 1fr; }
  .canvas-stage { height: 50vh; min-height: 360px; }
}
"#;

/// Self-contained vanilla JavaScript engine powering theme persistence, interactive
/// pan/zoom/spotlight SVG canvas, slide-over device & relationship inspector drawer,
/// animated flow playback, `⌘K` command palette, dataset switcher, CLI syntax
/// highlighting, and sortable/filterable tables.
pub const STUDIO_JS: &str = r##"
(() => {
  'use strict';

  // 1. Theme Persistence (Dark-first + Crisp Light Mode)
  const THEME_KEY = 'hc-studio-theme';
  const applyTheme = (theme) => {
    document.documentElement.dataset.theme = theme;
    const btn = document.getElementById('studio-theme-toggle');
    if (btn) btn.textContent = theme === 'light' ? '☾ Dark' : '☀ Light';
  };
  const savedTheme = (() => {
    try { return localStorage.getItem(THEME_KEY); } catch { return null; }
  })();
  applyTheme(savedTheme === 'light' ? 'light' : 'dark');
  document.getElementById('studio-theme-toggle')?.addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    try { localStorage.setItem(THEME_KEY, next); } catch {}
    applyTheme(next);
  });

  // Safe JSON script loader
  const loadJson = (id) => {
    const el = document.getElementById(id);
    if (!el) return null;
    try { return JSON.parse(el.textContent || 'null'); } catch { return null; }
  };

  const escapeHtml = (s) => String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const meta = loadJson('studio-meta-data') || {};
  const graph = loadJson('studio-graph-data');
  const catalog = loadJson('studio-catalog-data') || [];
  let traceData = loadJson('studio-trace-data');
  const initialDeviceModel = loadJson('studio-device-model-data');
  const deviceModelCache = new Map();
  let relationshipsCache = null;

  const DOMAIN_DEFS = [
    ['system', 'System Identity'],
    ['vrfs', 'VRFs'],
    ['interfaces', 'Interfaces'],
    ['routing', 'Routing (BGP/OSPF/IS-IS)'],
    ['policy', 'Route Policies'],
    ['switching', 'L2 / Switching / STP'],
    ['security', 'Security / ACLs / NAT'],
    ['overlays', 'Overlays / MPLS / SRv6'],
    ['services', 'Services / VIP LB / QoS'],
    ['management', 'Management Plane'],
  ];

  const formatRedacted = (val) => {
    const s = String(val ?? '');
    if (s.includes('<REDACTED>')) {
      return `${escapeHtml(s.replace(/<REDACTED>/g, ''))}<span class="secret-badge">🔒 REDACTED</span>`;
    }
    return escapeHtml(s);
  };

  const domainCount = (neutral, slug) => {
    const val = neutral && neutral[slug];
    if (val === undefined || val === null) return 0;
    if (Array.isArray(val)) return val.length;
    if (typeof val === 'object') {
      if (slug === 'vrfs' || slug === 'interfaces') return Object.keys(val).length;
      return Object.values(val).reduce((acc, v) => {
        if (v === null || v === undefined) return acc;
        if (Array.isArray(v)) return acc + v.length;
        if (typeof v === 'object') return acc + Object.keys(v).length;
        return acc + 1;
      }, 0);
    }
    return 1;
  };

  const renderKvCard = (title, entries, badge) => {
    const rows = entries.filter(([, v]) => v !== undefined && v !== null && v !== '');
    if (!rows.length) return '';
    return `<div class="nm-card"><div class="nm-card-title"><span>${escapeHtml(title)}</span>${badge || ''}</div>` +
      `<div class="kv-grid">` +
      rows.map(([k, v]) => `<span class="kv-key">${escapeHtml(k)}</span><span class="kv-val">${formatRedacted(typeof v === 'object' ? JSON.stringify(v) : v)}</span>`).join('') +
      `</div></div>`;
  };

  const renderNeutralDomainHtml = (neutral, domain, deviceName) => {
    const data = neutral && neutral[domain];
    if (!data || domainCount(neutral, domain) === 0) {
      return `<div class="nm-empty">No <strong>${escapeHtml(domain)}</strong> configuration modeled on <span class="mono">${escapeHtml(deviceName || 'this device')}</span>.</div>`;
    }

    if (domain === 'system') {
      const entries = Object.entries(data).map(([k, v]) => [k.replace(/_/g, ' '), v]);
      return renderKvCard('System Identity', entries, '<span class="pill pill-accent">Ring 1</span>');
    }

    if (domain === 'vrfs') {
      const vrfs = Object.entries(data);
      return `<div class="table-wrap" style="max-height:360px;"><table><thead><tr><th>VRF</th><th>RD</th><th>Import RTs</th><th>Export RTs</th><th>Details</th></tr></thead><tbody>` +
        vrfs.map(([name, v]) => {
          const rd = v?.rd || v?.route_distinguisher || '—';
          const imp = Array.isArray(v?.import_route_targets) ? v.import_route_targets.join(', ') : '—';
          const exp = Array.isArray(v?.export_route_targets) ? v.export_route_targets.join(', ') : '—';
          const extra = v?.description || (v?.leak_policy ? 'leak-policy' : '—');
          return `<tr><td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(rd)}</td><td class="mono">${escapeHtml(imp)}</td><td class="mono">${escapeHtml(exp)}</td><td class="muted">${escapeHtml(extra)}</td></tr>`;
        }).join('') + `</tbody></table></div>`;
    }

    if (domain === 'interfaces') {
      const ifaces = Object.entries(data);
      return `<div class="table-wrap" style="max-height:400px;"><table><thead><tr><th>Interface</th><th>Admin</th><th>VRF</th><th>IPv4 / IPv6</th><th>VLAN / Trunk</th><th>MTU</th><th>ACLs</th><th>Description</th></tr></thead><tbody>` +
        ifaces.map(([name, iface]) => {
          const up = iface?.enabled !== false;
          const stPill = up ? '<span class="pill pill-ok">up</span>' : '<span class="pill pill-err">down</span>';
          const vrf = iface?.l3?.vrf || 'default';
          const ips = [...(iface?.l3?.ipv4_addresses || []), ...(iface?.l3?.ipv6_addresses || [])].join(', ') || '—';
          const l2 = iface?.l2 || {};
          const vlanParts = [];
          if (l2.mode) vlanParts.push(l2.mode);
          if (l2.access_vlan) vlanParts.push(`vlan ${l2.access_vlan}`);
          if (l2.native_vlan) vlanParts.push(`native ${l2.native_vlan}`);
          const sec = iface?.security || {};
          const acls = [
            sec.ingress_ipv4_acl ? `in:${sec.ingress_ipv4_acl}` : '',
            sec.egress_ipv4_acl ? `out:${sec.egress_ipv4_acl}` : '',
            sec.ingress_ipv6_acl ? `in6:${sec.ingress_ipv6_acl}` : '',
            sec.egress_ipv6_acl ? `out6:${sec.egress_ipv6_acl}` : '',
          ].filter(Boolean).join(', ') || '—';
          return `<tr><td class="mono"><strong>${escapeHtml(name)}</strong></td><td>${stPill}</td><td class="mono">${escapeHtml(vrf)}</td><td class="mono">${escapeHtml(ips)}</td><td class="mono">${escapeHtml(vlanParts.join(' · ') || '—')}</td><td class="mono">${escapeHtml(iface?.mtu ?? '—')}</td><td class="mono">${escapeHtml(acls)}</td><td class="muted">${escapeHtml(iface?.description || '—')}</td></tr>`;
        }).join('') + `</tbody></table></div>`;
    }

    if (domain === 'routing') {
      let html = '';
      const bgps = data.bgp_processes || [];
      bgps.forEach((p) => {
        const nbrs = Array.isArray(p.neighbors) ? p.neighbors : Object.values(p.neighbors || {});
        html += `<div class="nm-card"><div class="nm-card-title"><span>BGP Process · AS ${escapeHtml(p.local_as)}</span><span class="pill pill-accent mono">${nbrs.length} neighbor(s)</span></div>` +
          `<div class="kv-grid" style="margin-bottom:8px;">` +
          `<span class="kv-key">Router ID</span><span class="kv-val">${escapeHtml(p.router_id || '—')}</span>` +
          `<span class="kv-key">VRF</span><span class="kv-val">${escapeHtml(p.vrf || 'default')}</span>` +
          `</div>` +
          (nbrs.length ? `<div class="table-wrap" style="max-height:220px;"><table><thead><tr><th>Neighbor</th><th>Remote AS</th><th>Description</th><th>Policy / Auth</th></tr></thead><tbody>` +
            nbrs.map((n) => {
              const peerIp = n.peer_ip || n.ip || n.address || '—';
              const ras = n.remote_as ?? '—';
              const auth = n.md5_password || n.password ? '<span class="secret-badge">🔒 REDACTED</span>' : '';
              const pol = [n.route_map_in ? `in:${n.route_map_in}` : '', n.route_map_out ? `out:${n.route_map_out}` : '', auth].filter(Boolean).join(' ');
              return `<tr><td class="mono">${escapeHtml(peerIp)}</td><td class="mono">${escapeHtml(ras)}</td><td class="muted">${escapeHtml(n.description || '—')}</td><td class="mono">${pol || '—'}</td></tr>`;
            }).join('') + `</tbody></table></div>` : '') + `</div>`;
      });
      const ospfs = data.ospf_processes || [];
      ospfs.forEach((o) => {
        const areas = Array.isArray(o.areas) ? o.areas : Object.entries(o.areas || {});
        html += renderKvCard(`OSPF Process ${o.process_id ?? ''}`, [
          ['Router ID', o.router_id || '—'],
          ['VRF', o.vrf || 'default'],
          ['Areas', areas.length],
          ['Reference BW', o.reference_bandwidth_mbps ? `${o.reference_bandwidth_mbps} Mbps` : ''],
        ], '<span class="pill pill-ok">OSPF</span>');
      });
      const isises = data.isis_processes || [];
      isises.forEach((is) => {
        html += renderKvCard(`IS-IS Process ${is.tag || is.name || ''}`, [
          ['NET', is.net || (is.nets && is.nets.join(', ')) || '—'],
          ['Level', is.level || '—'],
          ['VRF', is.vrf || 'default'],
        ], '<span class="pill pill-purple">IS-IS</span>');
      });
      const statics = data.static_routes || [];
      if (statics.length) {
        html += `<div class="nm-card"><div class="nm-card-title"><span>Static Routes</span><span class="pill mono">${statics.length}</span></div>` +
          `<div class="table-wrap" style="max-height:200px;"><table><thead><tr><th>Prefix</th><th>Next-Hop / Interface</th><th>VRF</th><th>AD</th></tr></thead><tbody>` +
          statics.slice(0, 60).map((r) => `<tr><td class="mono">${escapeHtml(r.prefix || r.network || '—')}</td><td class="mono">${escapeHtml(r.next_hop || r.next_hop_ip || r.next_hop_interface || '—')}</td><td class="mono">${escapeHtml(r.vrf || 'default')}</td><td class="mono">${escapeHtml(r.admin_distance ?? r.preference ?? '—')}</td></tr>`).join('') +
          `</tbody></table></div></div>`;
      }
      if (!html) {
        html = Object.entries(data).map(([k, v]) => renderKvCard(k.replace(/_/g, ' '), [[k, v]])).join('');
      }
      return html || `<div class="nm-empty">No routing entries modeled.</div>`;
    }

    if (domain === 'policy') {
      let html = '';
      for (const [key, title] of [
        ['route_policies', 'Route Maps / Route Policies'],
        ['prefix_lists', 'Prefix Lists'],
        ['community_lists', 'Community Lists'],
        ['as_path_lists', 'AS-Path Lists'],
      ]) {
        const bucket = data[key];
        const entries = bucket ? (Array.isArray(bucket) ? bucket.map((v, i) => [v.name || `#${i + 1}`, v]) : Object.entries(bucket)) : [];
        if (entries.length) {
          html += `<div class="nm-card"><div class="nm-card-title"><span>${title}</span><span class="pill pill-accent mono">${entries.length}</span></div>` +
            `<div style="display:flex;flex-wrap:wrap;gap:6px;">` +
            entries.map(([name, obj]) => {
              const cnt = Array.isArray(obj?.terms) ? obj.terms.length : Array.isArray(obj?.entries) ? obj.entries.length : Array.isArray(obj?.rules) ? obj.rules.length : null;
              return `<span class="pill mono">${escapeHtml(name)}${cnt !== null ? ` (${cnt})` : ''}</span>`;
            }).join('') + `</div></div>`;
        }
      }
      return html || `<div class="nm-empty">No route policies configured on this device.</div>`;
    }

    if (domain === 'switching') {
      let html = '';
      const vlans = data.vlans ? Object.entries(data.vlans) : [];
      if (vlans.length) {
        html += `<div class="nm-card"><div class="nm-card-title"><span>VLANs</span><span class="pill pill-accent mono">${vlans.length}</span></div>` +
          `<div class="table-wrap" style="max-height:200px;"><table><thead><tr><th>VLAN ID</th><th>Name</th><th>State</th></tr></thead><tbody>` +
          vlans.map(([id, v]) => `<tr><td class="mono"><strong>${escapeHtml(id)}</strong></td><td class="mono">${escapeHtml(v?.name || '—')}</td><td><span class="pill pill-ok">${escapeHtml(v?.state || 'active')}</span></td></tr>`).join('') +
          `</tbody></table></div></div>`;
      }
      if (data.stp) {
        html += renderKvCard('Spanning Tree (STP)', Object.entries(data.stp).map(([k, v]) => [k.replace(/_/g, ' '), v]), '<span class="pill pill-warn">STP</span>');
      }
      if (data.mlag) {
        html += renderKvCard('MLAG / vPC', Object.entries(data.mlag).map(([k, v]) => [k.replace(/_/g, ' '), v]), '<span class="pill pill-accent">MLAG</span>');
      }
      return html || `<div class="nm-empty">No switching configuration modeled.</div>`;
    }

    if (domain === 'security') {
      let html = '';
      for (const [key, title, badge] of [
        ['ipv4_acls', 'IPv4 Access Control Lists', 'pill-accent'],
        ['ipv6_acls', 'IPv6 Access Control Lists', 'pill-accent'],
        ['security_zones', 'Security Zones', 'pill-purple'],
        ['zone_policies', 'Zone Firewall Policies', 'pill-warn'],
        ['nat_rules', 'NAT Rules', 'pill-ok'],
      ]) {
        const bucket = data[key];
        const entries = bucket ? (Array.isArray(bucket) ? bucket.map((v, i) => [v.name || `Rule #${i + 1}`, v]) : Object.entries(bucket)) : [];
        if (entries.length) {
          html += `<div class="nm-card"><div class="nm-card-title"><span>${title}</span><span class="pill ${badge} mono">${entries.length}</span></div>` +
            `<div style="display:flex;flex-wrap:wrap;gap:6px;">` +
            entries.map(([name, obj]) => {
              const cnt = Array.isArray(obj?.lines) ? obj.lines.length : Array.isArray(obj?.rules) ? obj.rules.length : Array.isArray(obj?.entries) ? obj.entries.length : null;
              return `<span class="pill mono">${escapeHtml(name)}${cnt !== null ? ` (${cnt} rules)` : ''}</span>`;
            }).join('') + `</div></div>`;
        }
      }
      return html || `<div class="nm-empty">No security / ACL / NAT policies modeled.</div>`;
    }

    // Overlays, Services, Management (with automatic <REDACTED> badge rendering)
    const cards = Object.entries(data).map(([k, v]) => {
      if (v === null || v === undefined) return '';
      if (Array.isArray(v) && !v.length) return '';
      if (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length) return '';
      const subEntries = (typeof v === 'object' && !Array.isArray(v))
        ? Object.entries(v).map(([sk, sv]) => [sk.replace(/_/g, ' '), sv])
        : [[k.replace(/_/g, ' '), Array.isArray(v) ? v.map((x) => typeof x === 'object' ? JSON.stringify(x) : x).join(', ') : v]];
      return renderKvCard(k.replace(/_/g, ' ').toUpperCase(), subEntries);
    }).filter(Boolean).join('');
    return cards || `<div class="nm-empty">No ${escapeHtml(domain)} entries modeled.</div>`;
  };

  const mountNeutralModelExplorer = (containerEl, deviceModel, initialDomain) => {
    if (!containerEl || !deviceModel) return;
    const neutral = deviceModel.neutral || {};
    let activeDom = initialDomain || 'interfaces';
    if (domainCount(neutral, activeDom) === 0) {
      const firstPopulated = DOMAIN_DEFS.find(([slug]) => domainCount(neutral, slug) > 0);
      if (firstPopulated) activeDom = firstPopulated[0];
    }
    const renderInto = (dom) => {
      activeDom = dom;
      const rawObj = neutral[dom];
      const rawStr = rawObj !== undefined
        ? JSON.stringify(rawObj, null, 2)
        : `{ /* no '${dom}' configuration on ${deviceModel.device} */ }`;
      containerEl.innerHTML =
        `<div class="nm-tabs" style="margin-bottom:12px;">` +
        DOMAIN_DEFS.map(([slug, label]) => {
          const cnt = domainCount(neutral, slug);
          const act = slug === activeDom ? ' active' : '';
          const cntCls = cnt > 0 ? 'pill pill-accent mono' : 'pill mono';
          return `<button type="button" class="nm-tab${act}" data-nm-modal-tab="${slug}">${escapeHtml(label)} <span class="${cntCls}" style="padding:1px 6px;font-size:10px;">${cnt}</span></button>`;
        }).join('') +
        `</div>` +
        `<div>${renderNeutralDomainHtml(neutral, activeDom, deviceModel.device)}</div>` +
        `<details style="margin-top:12px;"><summary class="muted" style="cursor:pointer;font-size:12px;font-weight:600;">Raw JSON: ${escapeHtml(activeDom)}</summary>` +
        `<pre style="max-height:280px;margin-top:6px;">${escapeHtml(rawStr)}</pre></details>` +
        (deviceModel.residual_lines?.length
          ? `<details style="margin-top:10px;"><summary class="muted" style="cursor:pointer;font-size:12px;font-weight:600;">ResidualConfig (${deviceModel.residual_lines.length} unmodeled lines)</summary><pre style="max-height:200px;margin-top:6px;">${escapeHtml(deviceModel.residual_lines.join('\n'))}</pre></details>`
          : '');
      containerEl.querySelectorAll('[data-nm-modal-tab]').forEach((btn) => {
        btn.addEventListener('click', () => renderInto(btn.getAttribute('data-nm-modal-tab') || 'interfaces'));
      });
    };
    renderInto(activeDom);
  };

  // Wire 3-Pane Provenance Explorer instant domain tab switching
  const explorerHost = document.getElementById('explorer-neutral-host');
  if (explorerHost && initialDeviceModel) {
    const rawPre = document.getElementById('explorer-raw-json-pre');
    const rawSummary = document.getElementById('explorer-raw-json-summary');
    const hiddenDomInput = document.getElementById('explorer-domain-input');
    const activateExplorerDomain = (slug, pushUrl) => {
      const neutral = initialDeviceModel.neutral || {};
      explorerHost.setAttribute('data-active-domain', slug);
      explorerHost.innerHTML = renderNeutralDomainHtml(neutral, slug, initialDeviceModel.device);
      if (rawSummary) rawSummary.textContent = `Raw JSON: ${slug}`;
      if (rawPre) {
        const val = neutral[slug];
        rawPre.textContent = val !== undefined
          ? JSON.stringify(val, null, 2)
          : `{ /* no '${slug}' configuration on ${initialDeviceModel.device} */ }`;
      }
      if (hiddenDomInput) hiddenDomInput.value = slug;
      document.querySelectorAll('#explorer-domain-tabs [data-domain-tab]').forEach((tabEl) => {
        const isAct = tabEl.getAttribute('data-domain-tab') === slug;
        tabEl.classList.toggle('active', isAct);
        tabEl.setAttribute('aria-selected', isAct ? 'true' : 'false');
      });
      if (pushUrl && window.history && window.history.replaceState) {
        const url = new URL(window.location.href);
        url.searchParams.set('domain', slug);
        window.history.replaceState({}, '', url.toString());
      }
    };
    activateExplorerDomain(explorerHost.getAttribute('data-active-domain') || meta.domain || 'interfaces', false);
    document.querySelectorAll('#explorer-domain-tabs [data-domain-tab]').forEach((tabEl) => {
      tabEl.addEventListener('click', (ev) => {
        ev.preventDefault();
        const slug = tabEl.getAttribute('data-domain-tab');
        if (slug) activateExplorerDomain(slug, true);
      });
    });
  }

  // Wide Full Neutral Model Modal controls
  const modelModal = document.getElementById('studio-model-modal');
  const modelModalTitle = document.getElementById('model-modal-title');
  const modelModalSub = document.getElementById('model-modal-sub');
  const modelModalBody = document.getElementById('model-modal-body');
  const closeModelModal = () => modelModal?.classList.remove('is-open');
  document.getElementById('model-modal-close')?.addEventListener('click', closeModelModal);
  modelModal?.addEventListener('click', (ev) => { if (ev.target === modelModal) closeModelModal(); });

  const fetchDeviceModel = async (deviceId) => {
    if (!meta.snapshot || !deviceId) return null;
    if (deviceModelCache.has(deviceId)) return deviceModelCache.get(deviceId);
    try {
      const res = await fetch(`/api/v1/snapshots/${encodeURIComponent(meta.snapshot)}/devices/${encodeURIComponent(deviceId)}`);
      if (!res.ok) return null;
      const data = await res.json();
      deviceModelCache.set(deviceId, data);
      return data;
    } catch { return null; }
  };

  const fetchRelationships = async () => {
    if (!meta.snapshot) return [];
    if (relationshipsCache !== null) return relationshipsCache;
    try {
      const res = await fetch(`/api/v1/snapshots/${encodeURIComponent(meta.snapshot)}/relationships`);
      if (!res.ok) { relationshipsCache = []; return []; }
      const payload = await res.json();
      relationshipsCache = Array.isArray(payload) ? payload : (payload.relationships || []);
      return relationshipsCache;
    } catch { relationshipsCache = []; return []; }
  };

  // 2. Interactive Topology Canvas (Pan, Zoom, Spotlight, Slide-Over Inspector, Hop Playback)
  const stage = document.getElementById('viz-stage');
  const svg = stage ? stage.querySelector('svg.viz-svg') : null;
  const viewport = svg ? svg.querySelector('#viz-viewport') : null;
  const drawer = document.getElementById('studio-inspector');
  const drawerTitle = document.getElementById('inspector-title');
  const drawerSub = document.getElementById('inspector-sub');
  const drawerBody = document.getElementById('inspector-body');

  let tx = 0, ty = 0, scale = 1;
  let selectedNodeId = null;
  let selectedEdgeId = null;
  let playTimer = null;

  const updateTransform = () => {
    if (viewport) viewport.setAttribute('transform', `translate(${tx.toFixed(1)},${ty.toFixed(1)}) scale(${scale.toFixed(3)})`);
    const zLabel = document.getElementById('viz-zoom-pct');
    if (zLabel) zLabel.textContent = `${Math.round(scale * 100)}%`;
  };

  const fitCanvas = () => {
    tx = 0; ty = 0; scale = 1;
    updateTransform();
  };

  const zoomAt = (factor, cx, cy) => {
    const next = Math.min(3.5, Math.max(0.32, scale * factor));
    const ratio = next / scale;
    tx = cx - (cx - tx) * ratio;
    ty = cy - (cy - ty) * ratio;
    scale = next;
    updateTransform();
  };

  const focusNode = (nodeId) => {
    if (!graph || !svg) return;
    const node = graph.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    const vb = svg.viewBox.baseVal;
    const targetScale = Math.max(scale, 1.15);
    scale = Math.min(2.2, targetScale);
    tx = (vb.width / 2) - node.x * scale;
    ty = (vb.height / 2) - node.y * scale;
    updateTransform();
  };

  const clearSpotlight = () => {
    if (!svg) return;
    svg.classList.remove('is-spotlight');
    svg.querySelectorAll('.is-lit, .is-selected').forEach((el) => {
      el.classList.remove('is-lit', 'is-selected');
    });
  };

  const spotlightNode = (nodeId, sticky) => {
    if (!svg || !graph) return;
    clearSpotlight();
    svg.classList.add('is-spotlight');
    const peers = new Set([nodeId]);
    graph.edges.forEach((e) => {
      if (e.source === nodeId || e.target === nodeId) {
        peers.add(e.source);
        peers.add(e.target);
        const edgeEl = svg.querySelector(`.viz-edge[data-edge-id="${CSS.escape(e.id)}"]`);
        if (edgeEl) edgeEl.classList.add('is-lit');
      }
    });
    peers.forEach((pid) => {
      const nEl = svg.querySelector(`.viz-node[data-node-id="${CSS.escape(pid)}"]`);
      if (nEl) {
        nEl.classList.add('is-lit');
        if (sticky && pid === nodeId) nEl.classList.add('is-selected');
      }
    });
  };

  const spotlightEdge = (edgeId, sticky) => {
    if (!svg || !graph) return;
    const edge = graph.edges.find((e) => e.id === edgeId);
    if (!edge) return;
    clearSpotlight();
    svg.classList.add('is-spotlight');
    const eEl = svg.querySelector(`.viz-edge[data-edge-id="${CSS.escape(edge.id)}"]`);
    if (eEl) {
      eEl.classList.add('is-lit');
      if (sticky) eEl.classList.add('is-selected');
    }
    [edge.source, edge.target].forEach((pid) => {
      const nEl = svg.querySelector(`.viz-node[data-node-id="${CSS.escape(pid)}"]`);
      if (nEl) nEl.classList.add('is-lit');
    });
  };

  const hoverOverlay = svg ? svg.querySelector('#viz-hover-overlay') : null;

  const clearHoverOverlay = () => {
    if (hoverOverlay) hoverOverlay.innerHTML = '';
  };

  const raiseEdgeToOverlay = (edgeId) => {
    if (!svg || !hoverOverlay || !edgeId) return;
    const edgeEl = svg.querySelector(`.viz-edge[data-edge-id="${CSS.escape(edgeId)}"]`);
    if (!edgeEl) return;
    const clone = edgeEl.cloneNode(true);
    clone.removeAttribute('id');
    clone.classList.add('is-lit');
    clone.setAttribute('pointer-events', 'none');
    const pathEl = clone.querySelector('.viz-edge-path');
    if (pathEl) pathEl.setAttribute('stroke-width', '3.6');
    hoverOverlay.innerHTML = '';
    hoverOverlay.appendChild(clone);
  };

  const closeDrawer = () => {
    selectedNodeId = null;
    selectedEdgeId = null;
    clearHoverOverlay();
    clearSpotlight();
    drawer?.classList.remove('is-open');
  };
  document.getElementById('inspector-close')?.addEventListener('click', closeDrawer);

  const openDeviceInspector = (nodeId) => {
    if (!graph || !drawer || !drawerBody) return;
    const node = graph.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    selectedNodeId = nodeId;
    selectedEdgeId = null;
    spotlightNode(nodeId, true);

    const verdictCls = node.epistemic_verdict === 'unverifiable' ? 'pill-err'
      : node.epistemic_verdict === 'conditional' ? 'pill-warn' : 'pill-ok';
    const snapEnc = encodeURIComponent(meta.snapshot || '');
    const devEnc = encodeURIComponent(node.id);
    const lensEnc = encodeURIComponent(meta.lens || 'l3_routing');

    if (drawerTitle) drawerTitle.textContent = node.label;
    if (drawerSub) {
      drawerSub.innerHTML = [
        `<span class="pill pill-accent">${escapeHtml(node.role)}</span>`,
        node.platform ? `<span class="pill mono">${escapeHtml(node.platform)}</span>` : '',
        node.tier_label ? `<span class="pill">${escapeHtml(node.tier_label)}</span>` : '',
        `<span class="pill ${verdictCls}">${escapeHtml(node.epistemic_verdict)}</span>`
      ].join(' ');
    }

    const incident = graph.edges.filter((e) => e.source === node.id || e.target === node.id);
    const m = node.metadata || {};
    const protocols = (m.protocols || '').split(',').map((s) => s.trim()).filter(Boolean);
    const vrfs = (m.vrf_list || '').split(',').map((s) => s.trim()).filter(Boolean);
    const ifaces = (m.iface_summary || '').split('|').map((s) => s.trim()).filter(Boolean);

    let html = '';
    if (node.is_snowflake && node.snowflake_diffs?.length) {
      html += `<div class="drawer-section"><div class="drawer-section-title">❄ Structural Snowflake Deltas</div>` +
        `<pre>${escapeHtml(node.snowflake_diffs.join('\n'))}</pre></div>`;
    }

    if (node.kind === 'folded_cohort' && node.folded_members?.length) {
      const cohortId = m.cohort_id || node.id.replace(/^cohort:/, '');
      const expandHref = `/?snapshot=${snapEnc}&tab=topology&lens=${lensEnc}&fold=true&expand_cohort=${encodeURIComponent(cohortId)}`;
      const extraCount = Math.max(0, (node.folded_count || 0) - node.folded_members.length);
      html += `<div class="drawer-section"><div class="drawer-section-title">Fleet Cohort (×${node.folded_count})</div>` +
        `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;">` +
        node.folded_members.map((mem) => {
          const coiHref = `/?snapshot=${snapEnc}&tab=topology&lens=${lensEnc}&coi=${encodeURIComponent(mem)}&coi_hops=2`;
          return `<a class="pill mono" href="${coiHref}" title="Focus Cone-of-Influence on ${escapeHtml(mem)}">${escapeHtml(mem)}</a>`;
        }).join('') +
        (extraCount > 0 ? `<span class="pill muted">+${extraCount} more · press ⌘K to search</span>` : '') +
        `</div><a class="btn btn-sm" href="${expandHref}">Expand Cohort on Canvas</a></div>`;
    }

    html += `<div class="drawer-section"><div class="drawer-section-title">Device Overview</div>` +
      `<div class="kv-grid">` +
      `<span class="kv-key">Interfaces</span><span class="kv-val">${escapeHtml(m.interfaces || '0')}</span>` +
      `<span class="kv-key">VRFs</span><span class="kv-val">${escapeHtml(m.vrfs || '0')}</span>` +
      (m.bgp_as ? `<span class="kv-key">BGP Local AS</span><span class="kv-val">AS ${escapeHtml(m.bgp_as)}</span>` : '') +
      (m.router_id ? `<span class="kv-key">Router ID</span><span class="kv-val">${escapeHtml(m.router_id)}</span>` : '') +
      `<span class="kv-key">Unknowns</span><span class="kv-val">${node.unknown_count}</span>` +
      `</div>`;

    if (protocols.length) {
      html += `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:10px;">` +
        protocols.map((p) => `<span class="pill pill-purple">${escapeHtml(p)}</span>`).join('') + `</div>`;
    }
    if (vrfs.length) {
      html += `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:8px;">` +
        vrfs.map((v) => `<span class="pill mono">VRF ${escapeHtml(v)}</span>`).join('') + `</div>`;
    }
    html += `</div>`;

    html += `<div class="drawer-section"><div class="drawer-section-title">Peer Relationships (${incident.length})</div>`;
    if (!incident.length) {
      html += `<p class="muted" style="margin:0;font-size:12px;">No visible edges in this semantic lens.</p>`;
    } else {
      html += incident.map((e) => {
        const peer = e.source === node.id ? e.target : e.source;
        const statusCls = e.status === 'down' ? 'dot-err' : e.status === 'degraded' || e.status === 'blocked' ? 'dot-warn' : 'dot-ok';
        return `<div class="peer-item" data-jump-node="${escapeHtml(peer)}">` +
          `<div><span class="dot ${statusCls}" style="margin-right:6px;"></span><strong>${escapeHtml(peer)}</strong>` +
          `<div class="muted mono" style="font-size:11px;">${escapeHtml(e.label)}</div></div>` +
          `<span class="pill mono">${escapeHtml(e.protocol.toUpperCase())}</span></div>`;
      }).join('');
    }
    html += `</div>`;

    if (ifaces.length) {
      html += `<div class="drawer-section"><div class="drawer-section-title">Interfaces &amp; Addressing</div>` +
        `<div class="mono" style="font-size:11.5px;display:flex;flex-direction:column;gap:4px;">` +
        ifaces.map((line) => `<div style="padding:3px 6px;border-radius:4px;background:var(--surface-2);">${escapeHtml(line)}</div>`).join('') +
        `</div></div>`;
    }

    html += `<div class="drawer-section"><div class="drawer-section-title">Quick Actions</div>` +
      `<div style="display:flex;flex-wrap:wrap;gap:8px;">` +
      (node.kind === 'device' ? `<button type="button" class="btn btn-sm" id="btn-expand-full-model">⊞ Expand Full Neutral Model</button>` : '') +
      (node.kind === 'device' ? `<a class="btn btn-ghost btn-sm" href="/?snapshot=${snapEnc}&tab=explorer&device=${devEnc}">3-Pane Explorer</a>` : '') +
      `<a class="btn btn-ghost btn-sm" href="/?snapshot=${snapEnc}&tab=topology&lens=${lensEnc}&coi=${devEnc}&coi_hops=1">CoI 1-Hop</a>` +
      `<a class="btn btn-ghost btn-sm" href="/?snapshot=${snapEnc}&tab=topology&lens=${lensEnc}&coi=${devEnc}&coi_hops=2">CoI 2-Hop</a>` +
      `</div></div>`;

    if (node.kind === 'device') {
      html += `<div class="drawer-section"><div class="drawer-section-title">Structured Neutral Model</div>` +
        `<div id="drawer-neutral-model-host" class="muted" style="font-size:12px;">Loading NeutralConfig model...</div></div>`;
    }

    drawerBody.innerHTML = html;
    drawer.classList.add('is-open');

    drawerBody.querySelectorAll('[data-jump-node]').forEach((el) => {
      el.addEventListener('click', () => {
        const target = el.getAttribute('data-jump-node');
        if (target) { focusNode(target); openDeviceInspector(target); }
      });
    });

    if (node.kind === 'device') {
      const openFullModel = (model) => {
        if (!model || !modelModal || !modelModalBody) return;
        if (modelModalTitle) modelModalTitle.textContent = `${node.label} — Full Neutral Model`;
        if (modelModalSub) {
          modelModalSub.innerHTML = [
            `<span class="pill pill-accent">${escapeHtml(node.role)}</span>`,
            node.platform ? `<span class="pill mono">${escapeHtml(node.platform)}</span>` : '',
            `<span class="pill ${verdictCls}">Epistemic: ${escapeHtml(model.epistemic_verdict || node.epistemic_verdict)}</span>`,
            `<span class="secret-badge">🔒 Redacted</span>`,
          ].join(' ');
        }
        mountNeutralModelExplorer(modelModalBody, model, 'interfaces');
        modelModal.classList.add('is-open');
      };

      document.getElementById('btn-expand-full-model')?.addEventListener('click', async () => {
        const model = await fetchDeviceModel(node.id);
        openFullModel(model);
      });

      fetchDeviceModel(node.id).then((model) => {
        if (selectedNodeId !== node.id) return;
        const host = document.getElementById('drawer-neutral-model-host');
        if (!model) {
          if (host) host.innerHTML = `<div class="nm-empty">Full model unavailable via API.</div>`;
          return;
        }
        if (host) mountNeutralModelExplorer(host, model, 'interfaces');
      });
    }
  };

  const openEdgeInspector = (edgeId) => {
    if (!graph || !drawer || !drawerBody) return;
    const edge = graph.edges.find((e) => e.id === edgeId);
    if (!edge) return;
    selectedEdgeId = edgeId;
    selectedNodeId = null;
    spotlightEdge(edgeId, true);
    raiseEdgeToOverlay(edgeId);

    const statusLower = String(edge.status || 'up').toLowerCase();
    const statusCls = statusLower === 'down' ? 'pill-err'
      : statusLower === 'degraded' ? 'pill-warn'
      : statusLower === 'blocked' ? 'pill-purple' : 'pill-ok';
    const bannerCls = statusLower === 'down' ? 'is-err'
      : statusLower === 'degraded' ? 'is-warn'
      : statusLower === 'blocked' ? 'is-blocked' : 'is-ok';

    if (drawerTitle) drawerTitle.textContent = `${edge.source} ↔ ${edge.target}`;
    if (drawerSub) {
      drawerSub.innerHTML = `<span class="pill pill-accent mono">${escapeHtml(edge.protocol.toUpperCase())}</span> ` +
        `<span class="pill ${statusCls}">${escapeHtml(edge.status)}</span>`;
    }

    const renderEdgeContent = (richRel) => {
      const m = edge.metadata || {};
      const problemReason = richRel?.problem_reason || m.problem_reason || m.reason || '';
      const srcIface = richRel?.source_interface || edge.source_iface || '—';
      const dstIface = richRel?.target_interface || edge.target_iface || '—';
      const srcIp = (richRel?.source_ips?.length ? richRel.source_ips.join(', ') : null) || m.source_ip || m.local_ip || '—';
      const dstIp = (richRel?.target_ips?.length ? richRel.target_ips.join(', ') : null) || m.target_ip || m.remote_ip || '—';
      const srcAdmin = richRel?.source_admin_up === false ? 'down' : (m.source_admin || 'up');
      const dstAdmin = richRel?.target_admin_up === false ? 'down' : (m.target_admin || 'up');
      const srcMtu = m.source_mtu || richRel?.mtu || '—';
      const dstMtu = m.target_mtu || richRel?.mtu || '—';

      const statusBannerTitle = statusLower === 'up'
        ? '✓ Healthy / Compatible Relationship'
        : `⚠ Unhealthy Relationship (${statusLower.toUpperCase()})`;
      let html = `<div class="status-banner ${bannerCls}">` +
        `<strong>${escapeHtml(statusBannerTitle)}</strong>` +
        (problemReason ? `<span style="font-size:12px;">${escapeHtml(problemReason)}</span>` : `<span class="muted" style="font-size:11.5px;">${escapeHtml(edge.label)}</span>`) +
        `</div>`;

      html += `<div class="drawer-section"><div class="drawer-section-title">Endpoints</div>` +
        `<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">` +
        `<div class="nm-card" style="cursor:pointer;margin:0;" data-jump-node="${escapeHtml(edge.source)}">` +
        `<div class="nm-card-title"><strong>${escapeHtml(edge.source)}</strong><span class="pill ${srcAdmin === 'down' ? 'pill-err' : 'pill-ok'}" style="padding:1px 6px;font-size:10px;">${escapeHtml(srcAdmin)}</span></div>` +
        `<div class="mono muted" style="font-size:11px;">${escapeHtml(srcIface)}</div>` +
        `<div class="mono" style="font-size:11px;margin-top:3px;">${escapeHtml(srcIp)}</div>` +
        `<div class="muted mono" style="font-size:10.5px;margin-top:3px;">MTU: ${escapeHtml(srcMtu)}${m.source_vrf ? ` · VRF ${escapeHtml(m.source_vrf)}` : ''}</div>` +
        (m.source_acls ? `<div class="muted mono" style="font-size:10px;margin-top:2px;">ACLs: ${escapeHtml(m.source_acls)}</div>` : '') +
        `</div>` +
        `<div class="nm-card" style="cursor:pointer;margin:0;" data-jump-node="${escapeHtml(edge.target)}">` +
        `<div class="nm-card-title"><strong>${escapeHtml(edge.target)}</strong><span class="pill ${dstAdmin === 'down' ? 'pill-err' : 'pill-ok'}" style="padding:1px 6px;font-size:10px;">${escapeHtml(dstAdmin)}</span></div>` +
        `<div class="mono muted" style="font-size:11px;">${escapeHtml(dstIface)}</div>` +
        `<div class="mono" style="font-size:11px;margin-top:3px;">${escapeHtml(dstIp)}</div>` +
        `<div class="muted mono" style="font-size:10.5px;margin-top:3px;">MTU: ${escapeHtml(dstMtu)}${m.target_vrf ? ` · VRF ${escapeHtml(m.target_vrf)}` : ''}</div>` +
        (m.target_acls ? `<div class="muted mono" style="font-size:10px;margin-top:2px;">ACLs: ${escapeHtml(m.target_acls)}</div>` : '') +
        `</div></div></div>`;

      const protoRows = [];
      if (richRel?.subnet) protoRows.push(['Shared Subnet', richRel.subnet]);
      if (m.vrf) protoRows.push(['VRF', m.vrf]);
      if (m.local_as || m.remote_as) protoRows.push(['BGP ASNs', `AS ${m.local_as || '?'} ↔ AS ${m.remote_as || '?'}`]);
      if (m.area) protoRows.push(['OSPF Area', m.area]);
      if (m.network_type) protoRows.push(['OSPF Network Type', m.network_type]);
      if (m.cost) protoRows.push(['OSPF Cost', m.cost]);
      if (m.level) protoRows.push(['IS-IS Level', m.level]);
      if (m.metric) protoRows.push(['IS-IS Metric', m.metric]);
      if (m.stp_state) protoRows.push(['STP State', m.stp_state]);
      if (m.access_vlan) protoRows.push(['Access VLAN', m.access_vlan]);
      if (m.native_vlan) protoRows.push(['Native VLAN', m.native_vlan]);
      if (m.allowed_vlans) protoRows.push(['Allowed VLANs', m.allowed_vlans]);
      if (richRel?.vlans?.length) protoRows.push(['VLANs', richRel.vlans.join(', ')]);
      if (m.link_origin) protoRows.push(['Link Discovery', m.link_origin === 'explicit_l1' ? 'Explicit L1 Topology' : m.link_origin === 'inferred_l3' ? 'Inferred L3 Subnet' : m.link_origin]);
      if (richRel?.bgp) Object.entries(richRel.bgp).forEach(([k, v]) => protoRows.push([`BGP ${k.replace(/_/g, ' ')}`, typeof v === 'object' ? JSON.stringify(v) : v]));
      if (richRel?.ospf) Object.entries(richRel.ospf).forEach(([k, v]) => protoRows.push([`OSPF ${k.replace(/_/g, ' ')}`, typeof v === 'object' ? JSON.stringify(v) : v]));
      if (richRel?.isis) Object.entries(richRel.isis).forEach(([k, v]) => protoRows.push([`IS-IS ${k.replace(/_/g, ' ')}`, typeof v === 'object' ? JSON.stringify(v) : v]));
      if (richRel?.stp) Object.entries(richRel.stp).forEach(([k, v]) => protoRows.push([`STP ${k.replace(/_/g, ' ')}`, typeof v === 'object' ? JSON.stringify(v) : v]));
      if (richRel?.vxlan) Object.entries(richRel.vxlan).forEach(([k, v]) => protoRows.push([`VXLAN ${k.replace(/_/g, ' ')}`, typeof v === 'object' ? JSON.stringify(v) : v]));
      if (richRel?.security) {
        const sec = richRel.security;
        if (sec.ingress_acls?.length) protoRows.push(['Ingress ACLs', sec.ingress_acls.join(', ')]);
        if (sec.egress_acls?.length) protoRows.push(['Egress ACLs', sec.egress_acls.join(', ')]);
        if (sec.nat_rules?.length) protoRows.push(['NAT Rules', sec.nat_rules.join(', ')]);
        if (sec.zone_policies?.length) protoRows.push(['Zone Policies', sec.zone_policies.join(', ')]);
      }

      Object.entries(m).forEach(([k, v]) => {
        if (!['source_ip', 'target_ip', 'local_ip', 'remote_ip', 'source_mtu', 'target_mtu', 'source_admin', 'target_admin', 'source_vrf', 'target_vrf', 'source_acls', 'target_acls', 'vrf', 'local_as', 'remote_as', 'area', 'network_type', 'cost', 'level', 'metric', 'stp_state', 'access_vlan', 'native_vlan', 'allowed_vlans', 'link_origin', 'problem_reason'].includes(k)) {
          protoRows.push([k.replace(/_/g, ' '), v]);
        }
      });

      html += `<div class="drawer-section"><div class="drawer-section-title">Protocol & Link Attributes</div>` +
        `<div class="kv-grid">` +
        protoRows.map(([k, v]) => `<span class="kv-key">${escapeHtml(k)}</span><span class="kv-val">${formatRedacted(v)}</span>`).join('') +
        `</div></div>` +
        `<div class="drawer-section"><div class="drawer-section-title">Flow Diagnostics</div>` +
        `<button type="button" class="btn btn-sm" id="btn-trace-across-link">⚡ Trace Flow Across Link</button></div>`;

      drawerBody.innerHTML = html;
      drawer.classList.add('is-open');

      drawerBody.querySelectorAll('[data-jump-node]').forEach((el) => {
        el.addEventListener('click', () => {
          const target = el.getAttribute('data-jump-node');
          if (target) { focusNode(target); openDeviceInspector(target); }
        });
      });

      const traceSrcIp = String(srcIp).split(',')[0].split('/')[0].trim();
      const traceDstIp = String(dstIp).split(',')[0].split('/')[0].trim();
      document.getElementById('btn-trace-across-link')?.addEventListener('click', () => {
        const form = document.getElementById('studio-trace-form');
        if (!form) return;
        const srcSel = form.querySelector('[name="trace_src_node"]');
        const srcIn = form.querySelector('[name="trace_src_ip"]');
        const dstIn = form.querySelector('[name="trace_dst_ip"]');
        if (srcSel) srcSel.value = edge.source;
        if (srcIn && traceSrcIp && traceSrcIp !== '—') srcIn.value = traceSrcIp;
        if (dstIn && traceDstIp && traceDstIp !== '—') dstIn.value = traceDstIp;
        form.scrollIntoView({ behavior: 'smooth', block: 'center' });
        if (traceSrcIp && traceDstIp && traceSrcIp !== '—' && traceDstIp !== '—') form.requestSubmit();
      });
    };

    renderEdgeContent(null);
    fetchRelationships().then((rels) => {
      if (selectedEdgeId !== edgeId || !rels.length) return;
      const match = rels.find((r) =>
        r.id === edge.id ||
        ((r.source === edge.source && r.target === edge.target) || (r.source === edge.target && r.target === edge.source)) &&
        (!r.kind || r.kind.toLowerCase() === edge.protocol.toLowerCase())
      );
      if (match) renderEdgeContent(match);
    });
  };

  if (stage && svg && graph) {
    let panning = false, startX = 0, startY = 0, startTx = 0, startTy = 0;

    // Mac trackpad gestures: plain two-finger scroll PANS; ctrlKey pinch ZOOMS
    stage.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const rect = stage.getBoundingClientRect();
      const vb = svg.viewBox.baseVal;
      if (ev.ctrlKey) {
        const cx = ((ev.clientX - rect.left) / rect.width) * vb.width;
        const cy = ((ev.clientY - rect.top) / rect.height) * vb.height;
        const factor = Math.exp(-ev.deltaY * 0.012);
        zoomAt(factor, cx, cy);
      } else if (!ev.metaKey) {
        const dx = (ev.deltaX / rect.width) * vb.width;
        const dy = (ev.deltaY / rect.height) * vb.height;
        tx -= dx;
        ty -= dy;
        updateTransform();
      }
    }, { passive: false });

    // Safari trackpad pinch gesture events
    let gestureStartScale = 1;
    stage.addEventListener('gesturestart', (ev) => {
      ev.preventDefault();
      gestureStartScale = scale;
    });
    stage.addEventListener('gesturechange', (ev) => {
      ev.preventDefault();
      const vb = svg.viewBox.baseVal;
      const targetScale = Math.min(3.5, Math.max(0.32, gestureStartScale * (ev.scale || 1)));
      zoomAt(targetScale / scale, vb.width / 2, vb.height / 2);
    });

    // Compact / Detailed density toggle
    const DENSITY_KEY = 'hc-studio-density';
    const densityBtn = document.getElementById('viz-density-toggle');
    const applyDensity = (compact) => {
      stage.classList.toggle('is-compact', compact);
      if (densityBtn) densityBtn.textContent = compact ? 'Compact' : 'Detailed';
    };
    const savedDensity = (() => { try { return localStorage.getItem(DENSITY_KEY); } catch { return null; } })();
    applyDensity(savedDensity === 'compact');
    densityBtn?.addEventListener('click', () => {
      const nextCompact = !stage.classList.contains('is-compact');
      try { localStorage.setItem(DENSITY_KEY, nextCompact ? 'compact' : 'detailed'); } catch {}
      applyDensity(nextCompact);
    });

    stage.addEventListener('pointerdown', (ev) => {
      if (ev.target.closest('.viz-node, .viz-edge, .canvas-toolbar')) return;
      panning = true;
      stage.classList.add('is-panning');
      startX = ev.clientX; startY = ev.clientY;
      startTx = tx; startTy = ty;
    });

    window.addEventListener('pointermove', (ev) => {
      if (!panning) return;
      const rect = stage.getBoundingClientRect();
      const vb = svg.viewBox.baseVal;
      tx = startTx + ((ev.clientX - startX) / rect.width) * vb.width;
      ty = startTy + ((ev.clientY - startY) / rect.height) * vb.height;
      updateTransform();
    });

    window.addEventListener('pointerup', () => {
      panning = false;
      stage.classList.remove('is-panning');
    });

    svg.querySelectorAll('.viz-node').forEach((nEl) => {
      const id = nEl.getAttribute('data-node-id');
      nEl.addEventListener('mouseenter', () => { if (!selectedNodeId && !selectedEdgeId && id) spotlightNode(id, false); });
      nEl.addEventListener('mouseleave', () => { if (!selectedNodeId && !selectedEdgeId) clearSpotlight(); });
      nEl.addEventListener('click', (ev) => { ev.stopPropagation(); if (id) openDeviceInspector(id); });
      nEl.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && id) openDeviceInspector(id); });
    });

    svg.querySelectorAll('.viz-edge').forEach((eEl) => {
      const id = eEl.getAttribute('data-edge-id');
      eEl.addEventListener('mouseenter', () => {
        if (id) raiseEdgeToOverlay(id);
        if (!selectedNodeId && !selectedEdgeId && id) spotlightEdge(id, false);
      });
      eEl.addEventListener('mouseleave', () => {
        if (selectedEdgeId) raiseEdgeToOverlay(selectedEdgeId);
        else clearHoverOverlay();
        if (!selectedNodeId && !selectedEdgeId) clearSpotlight();
      });
      eEl.addEventListener('click', (ev) => { ev.stopPropagation(); if (id) openEdgeInspector(id); });
    });

    svg.addEventListener('click', (ev) => {
      if (!ev.target.closest('.viz-node, .viz-edge')) closeDrawer();
    });

    document.getElementById('viz-zoom-in')?.addEventListener('click', () => {
      const vb = svg.viewBox.baseVal;
      zoomAt(1.22, vb.width / 2, vb.height / 2);
    });
    document.getElementById('viz-zoom-out')?.addEventListener('click', () => {
      const vb = svg.viewBox.baseVal;
      zoomAt(0.82, vb.width / 2, vb.height / 2);
    });
    document.getElementById('viz-fit')?.addEventListener('click', fitCanvas);
    document.getElementById('viz-reset')?.addEventListener('click', () => { fitCanvas(); closeDrawer(); });
  }

  // 3. Animated Flow / Policy-Path Playback
  const renderFlowPlayback = (report) => {
    const timelineHost = document.getElementById('flow-timeline-host');
    const flowLayer = document.getElementById('viz-flow-layer');
    if (!timelineHost || !report) return;
    if (playTimer) { clearInterval(playTimer); playTimer = null; }
    if (flowLayer) flowLayer.innerHTML = '';

    const hops = [];
    const traces = Array.isArray(report.traces) ? report.traces : [];
    const firstTrace = traces[0];
    if (firstTrace && Array.isArray(firstTrace.hops)) {
      firstTrace.hops.forEach((h) => {
        const node = h.node || h.device || h.hostname || '';
        const action = h.disposition || h.action || (h.steps && h.steps[h.steps.length - 1]?.action) || 'FORWARD';
        if (node) hops.push({ node, action });
      });
    }
    if (!hops.length && report.table && Array.isArray(report.table.rows)) {
      report.table.rows.forEach((r) => {
        const vals = r.values || r;
        const node = vals.node || vals.hop_node || vals.start_node;
        const disp = vals.disposition || vals.status || 'HOP';
        if (node && !hops.some((x) => x.node === node)) hops.push({ node: String(node), action: String(disp) });
      });
    }

    const acceptedCls = report.accepted ? 'pill-ok' : 'pill-err';
    const acceptedTxt = report.accepted ? 'ACCEPTED / DELIVERED' : 'DROPPED / UNREACHABLE';

    if (!hops.length) {
      timelineHost.innerHTML = `<div class="hop-timeline"><span class="pill ${acceptedCls}">${acceptedTxt}</span>` +
        `<span class="muted">Epistemic: ${escapeHtml(report.epistemic_verdict || 'proven')}</span></div>`;
      return;
    }

    let activeStep = 0;
    const drawOverlay = (upTo) => {
      if (!flowLayer || !graph) return;
      const byId = new Map(graph.nodes.map((n) => [n.id, n]));
      let svgMarkup = '';
      for (let i = 0; i < Math.min(upTo, hops.length - 1); i++) {
        const a = byId.get(hops[i].node);
        const b = byId.get(hops[i + 1].node);
        if (a && b) {
          svgMarkup += `<line class="viz-flow-path" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" marker-end="url(#viz-arrow-flow)"/>`;
        }
      }
      for (let i = 0; i <= Math.min(upTo, hops.length - 1); i++) {
        const n = byId.get(hops[i].node);
        if (n) {
          svgMarkup += `<g><circle cx="${n.x - 74}" cy="${n.y - 24}" r="11" fill="#0284c7" stroke="#fff" stroke-width="1.8"/>` +
            `<text x="${n.x - 74}" y="${n.y - 20}" fill="#fff" font-family="ui-monospace,monospace" font-size="10" font-weight="700" text-anchor="middle">${i + 1}</text></g>`;
        }
      }
      flowLayer.innerHTML = svgMarkup;
      timelineHost.querySelectorAll('.hop-step').forEach((el, idx) => {
        el.classList.toggle('is-active', idx === upTo);
      });
    };

    timelineHost.innerHTML =
      `<div class="hop-timeline">` +
      `<span class="pill ${acceptedCls}">${acceptedTxt}</span>` +
      `<button type="button" class="btn btn-ghost btn-sm" id="hop-play-btn">▶ Play</button>` +
      `<button type="button" class="btn btn-ghost btn-sm" id="hop-clear-btn">Clear</button>` +
      hops.map((h, i) => `<button type="button" class="hop-step" data-hop-idx="${i}"><span class="mono">${i + 1}.</span> ${escapeHtml(h.node)} <span class="muted">${escapeHtml(h.action)}</span></button>`).join('<span class="muted">→</span>') +
      `</div>`;

    drawOverlay(hops.length - 1);
    timelineHost.querySelectorAll('.hop-step').forEach((el) => {
      el.addEventListener('click', () => {
        activeStep = Number(el.getAttribute('data-hop-idx') || 0);
        drawOverlay(activeStep);
        focusNode(hops[activeStep].node);
      });
    });
    document.getElementById('hop-play-btn')?.addEventListener('click', () => {
      if (playTimer) { clearInterval(playTimer); playTimer = null; return; }
      activeStep = 0;
      drawOverlay(0);
      playTimer = setInterval(() => {
        activeStep = (activeStep + 1) % hops.length;
        drawOverlay(activeStep);
      }, 900);
    });
    document.getElementById('hop-clear-btn')?.addEventListener('click', () => {
      if (playTimer) { clearInterval(playTimer); playTimer = null; }
      if (flowLayer) flowLayer.innerHTML = '';
      timelineHost.innerHTML = '';
    });
  };

  if (traceData) renderFlowPlayback(traceData);

  // 3b. Live AJAX Flow Trace / Policy-Path submission (preserves canvas zoom & pan!)
  const traceForm = document.getElementById('studio-trace-form');
  if (traceForm && meta.snapshot) {
    traceForm.addEventListener('submit', async (ev) => {
      const startNode = traceForm.querySelector('[name="trace_src_node"]')?.value?.trim() || '';
      const srcIp = traceForm.querySelector('[name="trace_src_ip"]')?.value?.trim() || '';
      const dstIp = traceForm.querySelector('[name="trace_dst_ip"]')?.value?.trim() || '';
      const mode = traceForm.querySelector('[name="trace_mode"]')?.value || 'trace';
      if (!startNode || !srcIp || !dstIp) return;
      ev.preventDefault();
      const endpoint = mode === 'policy_path'
        ? `/api/v1/snapshots/${encodeURIComponent(meta.snapshot)}/policy-path`
        : `/api/v1/snapshots/${encodeURIComponent(meta.snapshot)}/trace`;
      const timelineHost = document.getElementById('flow-timeline-host');
      if (timelineHost) {
        timelineHost.innerHTML = `<div class="hop-timeline"><span class="muted">Running ${escapeHtml(mode)} from ${escapeHtml(startNode)} (${escapeHtml(srcIp)} → ${escapeHtml(dstIp)})...</span></div>`;
      }
      try {
        const res = await fetch(endpoint, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            start_node: startNode,
            src_ip: srcIp,
            dst_ip: dstIp,
            protocol: 'tcp',
            dst_port: 443
          })
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const payload = await res.json();
        traceData = payload;
        renderFlowPlayback(payload);
      } catch (err) {
        if (timelineHost) {
          timelineHost.innerHTML = `<div class="hop-timeline"><span class="pill pill-err">Trace failed: ${escapeHtml(err.message || err)}</span></div>`;
        }
      }
    });
  }

  // 3c. Instant Protocol Layer Filter Chips on Topology Canvas
  const hiddenProtos = new Set();
  document.querySelectorAll('[data-proto-toggle]').forEach((chip) => {
    chip.addEventListener('click', () => {
      const proto = chip.getAttribute('data-proto-toggle') || '';
      if (hiddenProtos.has(proto)) {
        hiddenProtos.delete(proto);
        chip.classList.remove('is-off');
      } else {
        hiddenProtos.add(proto);
        chip.classList.add('is-off');
      }
      if (svg) {
        svg.querySelectorAll('.viz-edge').forEach((edgeEl) => {
          const ep = edgeEl.getAttribute('data-protocol') || '';
          edgeEl.style.display = hiddenProtos.has(ep) ? 'none' : '';
        });
      }
    });
  });

  // 4. Global Command Palette (⌘K / Ctrl+K / '/')
  const cmdModal = document.getElementById('studio-cmd-modal');
  const cmdInput = document.getElementById('studio-cmd-input');
  const cmdList = document.getElementById('studio-cmd-list');
  let cmdItems = [];
  let cmdIndex = 0;

  const buildCommandItems = () => {
    const out = [];
    const snapEnc = encodeURIComponent(meta.snapshot || '');
    if (graph && Array.isArray(graph.nodes)) {
      graph.nodes.forEach((n) => {
        const extra = [n.role, n.platform, n.metadata?.ips, n.metadata?.vrf_list].filter(Boolean).join(' ');
        out.push({
          type: 'Device',
          title: n.label,
          sub: extra || n.epistemic_verdict,
          action: () => { closeCmd(); focusNode(n.id); openDeviceInspector(n.id); }
        });
      });
    }
    if (graph && Array.isArray(graph.edges)) {
      graph.edges.forEach((e) => {
        out.push({
          type: 'Link',
          title: `${e.source} ↔ ${e.target}`,
          sub: `${e.protocol.toUpperCase()} · ${e.label}`,
          action: () => { closeCmd(); openEdgeInspector(e.id); }
        });
      });
    }
    (catalog || []).forEach((c) => {
      out.push({
        type: c.kind === 'example_dir' ? 'Example' : 'Scenario',
        title: c.id,
        sub: `${c.device_count} devices · ${c.preset_count} presets${c.loaded ? ' · loaded' : ''}`,
        action: () => {
          const f = document.createElement('form');
          f.method = 'post'; f.action = '/ui/load-dataset';
          f.innerHTML = `<input type="hidden" name="dataset_id" value="${escapeHtml(c.id)}"/><input type="hidden" name="tab" value="${escapeHtml(meta.tab || 'topology')}"/>`;
          document.body.appendChild(f);
          f.submit();
        }
      });
    });
    if (meta.snapshot) {
      ['routes', 'bgp_session_compatibility', 'ospf_session_compatibility', 'interfaces', 'site_symmetry', 'unknowns'].forEach((q) => {
        out.push({
          type: 'Question',
          title: q,
          sub: 'Run in Question Workbench',
          action: () => { window.location.href = `/?snapshot=${snapEnc}&tab=workbench&question=${encodeURIComponent(q)}`; }
        });
      });
    }
    return out;
  };

  let cmdSearchTimer = null;
  let cmdRemoteItems = [];
  let cmdLastRemoteQuery = '';

  const renderCmdItemsNow = (needle) => {
    if (!cmdList) return;
    const localFiltered = cmdItems.filter((it) =>
      !needle || `${it.type} ${it.title} ${it.sub}`.toLowerCase().includes(needle)
    );
    const combined = [...cmdRemoteItems, ...localFiltered].slice(0, 40);
    cmdIndex = Math.min(cmdIndex, Math.max(0, combined.length - 1));
    if (!combined.length) {
      cmdList.innerHTML = `<div class="muted" style="padding:18px;text-align:center;">No matching devices, links, datasets, or questions.</div>`;
      cmdList._filtered = [];
      return;
    }
    cmdList.innerHTML = combined.map((it, idx) =>
      `<div class="cmd-item${idx === cmdIndex ? ' is-active' : ''}" data-cmd-idx="${idx}">` +
      `<div><strong>${escapeHtml(it.title)}</strong><div class="muted" style="font-size:11.5px;">${escapeHtml(it.sub)}</div></div>` +
      `<span class="pill">${escapeHtml(it.type)}</span></div>`
    ).join('');
    cmdList.querySelectorAll('.cmd-item').forEach((el) => {
      el.addEventListener('click', () => {
        const it = combined[Number(el.getAttribute('data-cmd-idx'))];
        if (it) it.action();
      });
    });
    cmdList._filtered = combined;
  };

  const renderCmdList = (q) => {
    if (!cmdList) return;
    const needle = (q || '').trim().toLowerCase();
    if (!needle) {
      cmdRemoteItems = [];
      cmdLastRemoteQuery = '';
    }
    renderCmdItemsNow(needle);
    if (meta.largeFleet && meta.snapshot && needle.length >= 1 && needle !== cmdLastRemoteQuery) {
      clearTimeout(cmdSearchTimer);
      cmdSearchTimer = setTimeout(async () => {
        cmdLastRemoteQuery = needle;
        const snapEnc = encodeURIComponent(meta.snapshot);
        const lensEnc = encodeURIComponent(meta.lens || 'l3_routing');
        try {
          const res = await fetch(`/api/v1/snapshots/${snapEnc}/devices?q=${encodeURIComponent(needle)}&limit=25`);
          if (!res.ok) return;
          const devs = await res.json();
          if (cmdLastRemoteQuery !== needle) return;
          cmdRemoteItems = (Array.isArray(devs) ? devs : []).map((dev) => ({
            type: 'Focus CoI',
            title: dev,
            sub: 'Hydrate device + 2-hop Cone of Influence on canvas',
            action: () => {
              window.location.href = `/?snapshot=${snapEnc}&tab=topology&lens=${lensEnc}&coi=${encodeURIComponent(dev)}&coi_hops=2`;
            }
          }));
          renderCmdItemsNow(needle);
        } catch (_) {}
      }, 120);
    }
  };

  const openCmd = () => {
    if (!cmdModal) return;
    cmdItems = buildCommandItems();
    cmdIndex = 0;
    cmdModal.classList.add('is-open');
    if (cmdInput) { cmdInput.value = ''; cmdInput.focus(); }
    renderCmdList('');
  };
  const closeCmd = () => cmdModal?.classList.remove('is-open');

  document.getElementById('studio-cmd-trigger')?.addEventListener('click', openCmd);
  cmdModal?.addEventListener('click', (ev) => { if (ev.target === cmdModal) closeCmd(); });
  cmdInput?.addEventListener('input', () => { cmdIndex = 0; renderCmdList(cmdInput.value); });
  cmdInput?.addEventListener('keydown', (ev) => {
    const list = cmdList?._filtered || [];
    if (ev.key === 'ArrowDown') { ev.preventDefault(); cmdIndex = Math.min(list.length - 1, cmdIndex + 1); renderCmdList(cmdInput.value); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); cmdIndex = Math.max(0, cmdIndex - 1); renderCmdList(cmdInput.value); }
    else if (ev.key === 'Enter' && list[cmdIndex]) { ev.preventDefault(); list[cmdIndex].action(); }
    else if (ev.key === 'Escape') { closeCmd(); }
  });

  // 5. Dataset Switcher Modal
  const dsModal = document.getElementById('studio-dataset-modal');
  const dsInput = document.getElementById('studio-dataset-search');
  let dsCat = 'all';
  const filterDatasets = () => {
    const q = (dsInput?.value || '').trim().toLowerCase();
    document.querySelectorAll('.dataset-card').forEach((card) => {
      const text = (card.getAttribute('data-ds-search') || '').toLowerCase();
      const kind = card.getAttribute('data-ds-kind') || '';
      const loaded = card.getAttribute('data-ds-loaded') === 'true';
      const catOk = dsCat === 'all' || (dsCat === 'loaded' ? loaded : kind === dsCat);
      card.style.display = (catOk && (!q || text.includes(q))) ? '' : 'none';
    });
  };
  document.getElementById('studio-dataset-trigger')?.addEventListener('click', () => {
    dsModal?.classList.add('is-open');
    dsInput?.focus();
    filterDatasets();
  });
  document.getElementById('studio-dataset-close')?.addEventListener('click', () => dsModal?.classList.remove('is-open'));
  dsModal?.addEventListener('click', (ev) => { if (ev.target === dsModal) dsModal.classList.remove('is-open'); });
  dsInput?.addEventListener('input', filterDatasets);
  document.querySelectorAll('[data-ds-filter]').forEach((btn) => {
    btn.addEventListener('click', () => {
      dsCat = btn.getAttribute('data-ds-filter') || 'all';
      document.querySelectorAll('[data-ds-filter]').forEach((b) => b.classList.toggle('active', b === btn));
      filterDatasets();
    });
  });

  // Global Keyboard Shortcuts (⌘K, /, +, -, 0, Esc)
  window.addEventListener('keydown', (ev) => {
    const tag = (ev.target?.tagName || '').toLowerCase();
    const inField = tag === 'input' || tag === 'textarea' || tag === 'select';
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
      ev.preventDefault(); openCmd(); return;
    }
    if (ev.key === 'Escape') {
      closeCmd(); closeModelModal(); dsModal?.classList.remove('is-open'); closeDrawer(); return;
    }
    if (inField) return;
    if (ev.key === '/') { ev.preventDefault(); openCmd(); }
    else if (ev.key === '+' || ev.key === '=') { document.getElementById('viz-zoom-in')?.click(); }
    else if (ev.key === '-') { document.getElementById('viz-zoom-out')?.click(); }
    else if (ev.key === '0') { fitCanvas(); }
  });

  // 6. Sortable & Filterable Tables (Workbench + Relationship Table)
  document.querySelectorAll('[data-table-filter]').forEach((inp) => {
    const targetId = inp.getAttribute('data-table-filter');
    const tbl = targetId ? document.getElementById(targetId) : null;
    if (!tbl) return;
    inp.addEventListener('input', () => {
      const q = inp.value.trim().toLowerCase();
      tbl.querySelectorAll('tbody tr').forEach((tr) => {
        tr.style.display = !q || tr.textContent.toLowerCase().includes(q) ? '' : 'none';
      });
    });
  });

  document.querySelectorAll('table[data-sortable="true"] th').forEach((th, colIdx) => {
    let asc = true;
    th.addEventListener('click', () => {
      const tbody = th.closest('table')?.querySelector('tbody');
      if (!tbody) return;
      const rows = Array.from(tbody.querySelectorAll('tr'));
      rows.sort((a, b) => {
        const av = a.children[colIdx]?.textContent?.trim() || '';
        const bv = b.children[colIdx]?.textContent?.trim() || '';
        const na = Number(av), nb = Number(bv);
        const cmp = (!Number.isNaN(na) && !Number.isNaN(nb) && av !== '' && bv !== '')
          ? na - nb : av.localeCompare(bv);
        return asc ? cmp : -cmp;
      });
      asc = !asc;
      rows.forEach((r) => tbody.appendChild(r));
    });
  });

  // Clickable relationship table rows jump directly to edge inspector
  document.querySelectorAll('tr[data-edge-row]').forEach((tr) => {
    tr.style.cursor = 'pointer';
    tr.addEventListener('click', () => {
      const eid = tr.getAttribute('data-edge-row');
      if (eid) openEdgeInspector(eid);
    });
  });

  // 7. Copy-to-Clipboard buttons & CLI Filter
  document.querySelectorAll('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const el = document.getElementById(btn.getAttribute('data-copy-target') || '');
      if (!el) return;
      try {
        await navigator.clipboard.writeText(el.textContent || '');
        const prev = btn.textContent;
        btn.textContent = '✓ Copied';
        setTimeout(() => { btn.textContent = prev; }, 1400);
      } catch {}
    });
  });

  const cliSearch = document.getElementById('cli-search-input');
  cliSearch?.addEventListener('input', () => {
    const q = cliSearch.value.trim().toLowerCase();
    document.querySelectorAll('.cli-line').forEach((line) => {
      line.style.display = !q || line.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
  });

  // 8. Dataset Switcher — Generic Local Config Directory Loader
  const loadDirForm = document.getElementById('studio-load-dir-form');
  if (loadDirForm) {
    loadDirForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const pathInp = document.getElementById('studio-load-dir-path');
      const nameInp = document.getElementById('studio-load-dir-name');
      const statusEl = document.getElementById('studio-load-dir-status');
      const path = (pathInp?.value || '').trim();
      const name = (nameInp?.value || '').trim();
      if (!path) return;
      if (statusEl) statusEl.textContent = 'Loading directory...';
      try {
        const res = await fetch('/api/v1/datasets/load-directory', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(name ? { path, name } : { path })
        });
        if (!res.ok) {
          const errText = await res.text();
          throw new Error(errText || `HTTP ${res.status}`);
        }
        const summary = await res.json();
        const targetId = summary.id || '';
        window.location.href = `/?snapshot=${encodeURIComponent(targetId)}&tab=${encodeURIComponent(meta.tab || 'topology')}`;
      } catch (err) {
        if (statusEl) {
          statusEl.style.color = 'var(--err)';
          statusEl.textContent = `Load failed: ${err.message || err}`;
        }
      }
    });
  }

  // 9. Assertions (Pass / Fail) Tab Interactivity
  const assertionsView = document.getElementById('assertions-view');
  if (assertionsView) {
    let activeAssertFilter = 'all';
    const applyAssertFilter = () => {
      assertionsView.querySelectorAll('.assertion-row').forEach((row) => {
        const cat = (row.getAttribute('data-assert-cat') || '').toLowerCase();
        const passed = row.getAttribute('data-assert-passed') === 'true';
        const show = activeAssertFilter === 'all'
          || (activeAssertFilter === 'failed' ? !passed : cat === activeAssertFilter);
        row.style.display = show ? '' : 'none';
      });
    };

    assertionsView.querySelectorAll('[data-assert-filter]').forEach((btn) => {
      btn.addEventListener('click', () => {
        activeAssertFilter = btn.getAttribute('data-assert-filter') || 'all';
        assertionsView.querySelectorAll('[data-assert-filter]').forEach((b) => b.classList.toggle('active', b === btn));
        applyAssertFilter();
      });
    });

    const renderAssertionsPayload = (payload, sourceLabel) => {
      const items = Array.isArray(payload?.assertions) ? payload.assertions.slice() : [];
      items.sort((a, b) => Number(Boolean(a.passed)) - Number(Boolean(b.passed)));
      const total = items.length;
      const passedCnt = items.filter((a) => a.passed).length;
      const failedCnt = total - passedCnt;
      const rate = total === 0 ? 100 : Math.round((passedCnt * 100) / total);
      const setText = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = String(v); };
      setText('assert-kpi-total', total);
      setText('assert-kpi-passed', passedCnt);
      setText('assert-kpi-failed', failedCnt);
      setText('assert-kpi-rate', `${rate}%`);
      if (sourceLabel) setText('assertions-source-pill', sourceLabel);
      const listEl = document.getElementById('assertions-list');
      if (listEl) {
        listEl.innerHTML = items.map((item) => {
          const passed = Boolean(item.passed);
          const rowCls = passed ? 'assertion-row is-pass' : 'assertion-row is-fail';
          const badgeCls = passed ? 'pill pill-ok assertion-badge-pass' : 'pill pill-err assertion-badge-fail';
          return `<div class="${rowCls}" data-assert-cat="${escapeHtml(item.category || 'hygiene')}" data-assert-passed="${passed}">` +
            `<div class="assertion-row-head">` +
            `<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">` +
            `<span class="${badgeCls}">${passed ? 'PASS' : 'FAIL'}</span>` +
            `<strong style="font-size:13.5px;">${escapeHtml(item.name)}</strong>` +
            `<span class="pill mono">${escapeHtml(item.category || 'general')}</span>` +
            `<span class="pill">${escapeHtml(item.severity || 'info')}</span>` +
            `</div><span class="muted" style="font-size:12px;">${escapeHtml(item.summary || '')}</span></div>` +
            `<details class="assertion-details"${passed ? '' : ' open'}>` +
            `<summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">Witness & Expected vs. Actual</summary>` +
            `<div class="kv-grid" style="margin:8px 0;">` +
            `<span class="kv-key">Expected</span><span class="kv-val">${escapeHtml(item.expected || '—')}</span>` +
            `<span class="kv-key">Actual</span><span class="kv-val">${escapeHtml(item.actual || '—')}</span>` +
            `</div><pre style="max-height:220px;">${escapeHtml(typeof item.details === 'string' ? item.details : JSON.stringify(item.details || {}, null, 2))}</pre>` +
            `</details></div>`;
        }).join('');
        applyAssertFilter();
      }
    };

    const loadServerAssertions = async () => {
      if (!meta.snapshot) return;
      try {
        const res = await fetch(`/api/v1/snapshots/${encodeURIComponent(meta.snapshot)}/assertions`);
        if (!res.ok) return;
        const payload = await res.json();
        if (payload && Array.isArray(payload.assertions)) {
          renderAssertionsPayload(payload, 'Live Server API');
        }
      } catch {}
    };

    loadServerAssertions();
    document.getElementById('assertions-rerun-btn')?.addEventListener('click', loadServerAssertions);

    const customForm = document.getElementById('assertions-custom-form');
    customForm?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!meta.snapshot) return;
      const txt = (document.getElementById('assertions-custom-json')?.value || '').trim();
      const statusEl = document.getElementById('assertions-custom-status');
      let parsed;
      try {
        parsed = txt ? JSON.parse(txt) : {};
      } catch (e) {
        if (statusEl) { statusEl.style.color = 'var(--err)'; statusEl.textContent = `Invalid JSON: ${e.message}`; }
        return;
      }
      if (statusEl) { statusEl.style.color = 'var(--muted)'; statusEl.textContent = 'Running audit policy...'; }
      try {
        let res = await fetch(`/api/v1/snapshots/${encodeURIComponent(meta.snapshot)}/assertions/run`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ suite: parsed })
        });
        if (res.status === 404) {
          res = await fetch(`/api/v1/snapshots/${encodeURIComponent(meta.snapshot)}/audit`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify(parsed)
          });
        }
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const payload = await res.json();
        if (Array.isArray(payload.assertions)) {
          renderAssertionsPayload(payload, 'Custom Audit Policy');
        }
        if (statusEl) { statusEl.style.color = 'var(--ok)'; statusEl.textContent = `Evaluated successfully (${payload.passed ? 'ALL PASSED' : 'FAILURES DETECTED'})`; }
      } catch (err) {
        if (statusEl) { statusEl.style.color = 'var(--err)'; statusEl.textContent = `Evaluation failed: ${err.message || err}`; }
      }
    });
  }
})();
"##;
