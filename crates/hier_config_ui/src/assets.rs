//! Self-contained CSS design system and vanilla JavaScript interactive engine
//! for `hier_config` Studio (zero external CDNs, dark/light theme, interactive
//! pan/zoom/spotlight topology canvas, slide-over inspector drawer, animated
//! hop playback, `⌘K` command palette, dataset switcher modal, and sortable tables).

/// Complete self-contained Studio CSS design system with dark-first palette and light theme toggle.
pub const STUDIO_CSS: &str = r#"
:root {
  color-scheme: dark;
  --bg: #070b14; --bg-subtle: #0c1322; --surface: #0f172a; --surface-2: #151f33; --surface-3: #1c2942;
  --glass: rgba(15, 23, 42, 0.84); --border: rgba(148, 163, 184, 0.16); --border-strong: rgba(148, 163, 184, 0.28);
  --text: #f1f5f9; --text-2: #cbd5e1; --muted: #8b9bb4;
  --accent: #38bdf8; --accent-strong: #0284c7; --accent-soft: rgba(56, 189, 248, 0.14);
  --ok: #22c55e; --ok-soft: rgba(34, 197, 94, 0.15);
  --warn: #f59e0b; --warn-soft: rgba(245, 158, 11, 0.15);
  --err: #ef4444; --err-soft: rgba(239, 68, 68, 0.15);
  --purple: #a78bfa; --purple-soft: rgba(167, 139, 250, 0.16);
  --rose: #fb7185; --teal: #2dd4bf;
  --shadow-sm: 0 2px 8px rgba(2, 6, 23, 0.35); --shadow-md: 0 10px 28px rgba(2, 6, 23, 0.55); --shadow-lg: 0 20px 56px rgba(2, 6, 23, 0.72);
  --radius-sm: 6px; --radius-md: 10px; --radius-lg: 14px;
  --font-sans: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, system-ui, sans-serif;
  --font-mono: ui-monospace, "SFMono-Regular", Menlo, Monaco, Consolas, monospace;
}

[data-theme="light"] {
  color-scheme: light;
  --bg: #f1f5f9; --bg-subtle: #e2e8f0; --surface: #ffffff; --surface-2: #f8fafc; --surface-3: #e2e8f0;
  --glass: rgba(255, 255, 255, 0.88); --border: rgba(15, 23, 42, 0.11); --border-strong: rgba(15, 23, 42, 0.22);
  --text: #0f172a; --text-2: #334155; --muted: #64748b;
  --accent: #0284c7; --accent-strong: #0369a1; --accent-soft: rgba(2, 132, 199, 0.11);
  --ok: #15803d; --ok-soft: rgba(21, 128, 61, 0.12);
  --warn: #b45309; --warn-soft: rgba(180, 83, 9, 0.12);
  --err: #dc2626; --err-soft: rgba(220, 38, 38, 0.12);
  --purple: #7c3aed; --purple-soft: rgba(124, 58, 237, 0.12);
  --shadow-sm: 0 2px 6px rgba(15, 23, 42, 0.06); --shadow-md: 0 10px 24px rgba(15, 23, 42, 0.1); --shadow-lg: 0 20px 48px rgba(15, 23, 42, 0.16);
}

*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; padding: 0; min-height: 100%; background: var(--bg); color: var(--text); font-family: var(--font-sans); font-size: 13.5px; line-height: 1.5; -webkit-font-smoothing: antialiased; }
a { color: var(--accent); text-decoration: none; transition: color 140ms ease; }
a:hover { color: var(--text); }
.mono, code, pre, .num { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
.muted { color: var(--muted); }

/* Shared Layout & Surface Primitives */
.header-left, .header-right, .lens-bar, .proto-filter-bar, .nm-tabs { display: flex; flex-wrap: wrap; align-items: center; }
.header-left, .header-right { gap: 8px; }
.lens-bar, .proto-filter-bar { gap: 6px; }
.proto-filter-bar { margin-bottom: 10px; }
.nm-tabs { gap: 5px; }
.studio-header, .studio-nav, .card-header, .assertion-row-head, .peer-item, .cmd-item, .nm-card-title { display: flex; align-items: center; justify-content: space-between; }
.drawer-header, .modal-search, .dir-loader-bar, .studio-header, .studio-nav { border-bottom: 1px solid var(--border); }
.card, .kpi-card, .banner { background: var(--surface); border: 1px solid var(--border); box-shadow: var(--shadow-sm); }
.nm-card, .cohort-card, .diff-box, .assertion-row, .dataset-card, .epistemic-banner, .nm-empty { border-radius: var(--radius-md); background: var(--surface-2); border: 1px solid var(--border); }
.pill, .lens-pill, .hop-step, .proto-chip, .nm-tab { display: inline-flex; align-items: center; background: var(--surface-2); border: 1px solid var(--border); color: var(--text-2); }

/* Header & Navigation */
.studio-header { position: sticky; top: 0; z-index: 40; flex-wrap: wrap; gap: 10px; padding: 10px 20px; background: var(--glass); backdrop-filter: blur(14px); -webkit-backdrop-filter: blur(14px); }
.brand { display: inline-flex; align-items: center; gap: 9px; font-weight: 700; font-size: 15px; letter-spacing: -0.01em; color: var(--text); margin-right: 4px; }
.brand-mark { display: inline-flex; align-items: center; justify-content: center; width: 28px; height: 28px; border-radius: 8px; background: linear-gradient(135deg, #0284c7, #6366f1); color: #fff; font-family: var(--font-mono); font-size: 12px; font-weight: 800; box-shadow: 0 2px 10px rgba(56, 189, 248, 0.35); }
.studio-nav { gap: 12px; padding: 0 20px; background: var(--surface); overflow-x: auto; }
.nav-tabs { display: flex; gap: 4px; }
.nav-tabs a { position: relative; display: inline-flex; align-items: center; gap: 7px; padding: 11px 14px; font-size: 13px; font-weight: 500; color: var(--muted); white-space: nowrap; transition: color 150ms ease, background 150ms ease; }
.nav-tabs a:hover { color: var(--text); background: var(--accent-soft); }
.nav-tabs a.active { color: var(--accent); font-weight: 600; }
.nav-tabs a.active::after { content: ""; position: absolute; left: 10px; right: 10px; bottom: 0; height: 2px; border-radius: 2px 2px 0 0; background: var(--accent); }

/* Pills, Badges, Buttons, Inputs */
.pill { gap: 6px; padding: 4px 10px; border-radius: 999px; font-size: 11.5px; font-weight: 500; white-space: nowrap; }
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
input, select, textarea { background: var(--surface-2); color: var(--text); border: 1px solid var(--border-strong); border-radius: var(--radius-sm); padding: 6px 10px; font-size: 12.5px; font-family: inherit; transition: border-color 140ms ease, box-shadow 140ms ease; }
input:focus, select:focus, textarea:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
button, .btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 6px 12px; border-radius: var(--radius-sm); font-size: 12.5px; font-weight: 600; cursor: pointer; border: 1px solid transparent; background: var(--accent-strong); color: #ffffff; transition: transform 110ms ease, background 140ms ease, border-color 140ms ease; white-space: nowrap; }
button:hover, .btn:hover { background: var(--accent); color: #fff; }
button:active, .btn:active { transform: translateY(1px); }
.btn-ghost { background: var(--surface-2); border: 1px solid var(--border-strong); color: var(--text-2); }
.btn-ghost:hover { background: var(--surface-3); border-color: var(--accent); color: var(--text); }
.btn-sm { padding: 4px 9px; font-size: 11.5px; }
.kbd { display: inline-flex; align-items: center; padding: 1px 5px; border-radius: 4px; font-family: var(--font-mono); font-size: 10.5px; background: var(--surface-3); border: 1px solid var(--border-strong); color: var(--muted); }

/* Main Workspace */
.studio-main { padding: 16px 20px 36px; max-width: 1760px; margin: 0 auto; box-sizing: border-box; }
body.has-drawer-open .studio-main { margin-right: var(--drawer-reserve-w, 0px); max-width: calc(100vw - var(--drawer-reserve-w, 0px)); transition: margin-right 180ms cubic-bezier(0.16, 1, 0.3, 1), max-width 180ms cubic-bezier(0.16, 1, 0.3, 1); }
body.is-resizing .studio-main { transition: none; }
.banner { display: flex; align-items: center; gap: 10px; padding: 10px 14px; border-radius: var(--radius-md); border-left: 4px solid var(--warn); margin-bottom: 14px; font-size: 13px; }
.card { border-radius: var(--radius-lg); padding: 16px; margin-bottom: 16px; }
.card-header { flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
.card h2, .card h3 { margin: 0; font-size: 14px; font-weight: 650; color: var(--text); letter-spacing: -0.01em; }
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.grid-3 { display: grid; grid-template-columns: 280px minmax(0, 1fr) minmax(0, 1fr); gap: 16px; }
.grid-3-explorer { display: grid; grid-template-columns: minmax(380px, 1.35fr) minmax(0, 1fr) minmax(0, 0.85fr); gap: 16px; }
.grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 12px; margin-bottom: 16px; }
.kpi-card { border-radius: var(--radius-md); padding: 14px 16px; }
.kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); font-weight: 600; }
.kpi-value { font-size: 26px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; letter-spacing: -0.02em; }
.kpi-sub { font-size: 11.5px; color: var(--muted); margin-top: 2px; }

/* Topology Centerpiece */
.topology-shell { position: relative; display: grid; grid-template-columns: minmax(0, 1fr); gap: 14px; }
.lens-pill { gap: 6px; padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 500; transition: all 140ms ease; }
.nm-tab { gap: 6px; padding: 5px 10px; border-radius: var(--radius-sm); font-size: 11.5px; font-weight: 500; cursor: pointer; transition: all 130ms ease; }
.lens-pill:hover, .nm-tab:hover { border-color: var(--accent); color: var(--text); }
.lens-pill.active, .nm-tab.active { background: var(--accent-strong); border-color: var(--accent); color: #fff; font-weight: 600; }
.lens-pill.active { box-shadow: 0 2px 10px rgba(2, 132, 199, 0.35); }
.canvas-stage { position: relative; overflow: hidden; border-radius: var(--radius-md); border: 1px solid var(--border); background: #090e1a; min-height: 340px; height: 62vh; max-height: 1200px; cursor: grab; user-select: none; }
.canvas-stage.is-panning { cursor: grabbing; }
[data-theme="light"] .canvas-stage { background: #f8fafc; }
.canvas-stage svg.viz-svg { width: 100%; height: 100%; max-width: none; max-height: none; display: block; }
.canvas-stage canvas.viz-canvas { width: 100%; height: 100%; display: block; }
/* Resizable Panels & Split Handles */
.resizable-split-2 { display: grid; grid-template-columns: minmax(260px, 1fr) 8px minmax(260px, 1fr); gap: 8px; align-items: stretch; }
.resizable-split-3 { display: grid; grid-template-columns: minmax(280px, 1.2fr) 8px minmax(240px, 1.15fr) 8px minmax(220px, 0.9fr); gap: 8px; align-items: stretch; }
.panel-resize-handle { position: relative; z-index: 20; transition: background 140ms ease; user-select: none; touch-action: none; }
.panel-resize-handle:hover, .panel-resize-handle.is-dragging { background: rgba(56, 189, 248, 0.35); }
.panel-resize-x { position: absolute; left: 0; top: 0; bottom: 0; width: 7px; cursor: ew-resize; }
.panel-resize-y { position: absolute; left: 0; right: 0; bottom: 0; height: 8px; cursor: ns-resize; z-index: 22; }
.panel-resize-col { width: 8px; cursor: col-resize; border-radius: 4px; background: rgba(148, 163, 184, 0.14); }
.panel-resize-col::after { content: ""; position: absolute; left: 3px; top: 50%; transform: translateY(-50%); width: 2px; height: 32px; border-radius: 2px; background: var(--border-strong); }
body.is-resizing { user-select: none !important; }
/* Saved Custom Regex Cohorts Bar */
.saved-cohorts-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 10px; padding: 6px 8px; border-radius: var(--radius-sm); background: var(--surface-2); border: 1px solid var(--border); font-size: 11.5px; }
.saved-cohort-chip { display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: 999px; background: var(--surface); border: 1px solid var(--border-strong); color: var(--text-2); cursor: pointer; font-family: var(--font-mono); font-size: 11px; }
.saved-cohort-chip:hover { border-color: var(--accent); color: var(--text); }
.saved-cohort-del { background: transparent; border: none; color: var(--muted); padding: 0 2px; font-size: 12px; cursor: pointer; line-height: 1; }
.saved-cohort-del:hover { color: var(--err); background: transparent; }
.canvas-stage.is-compact .viz-detail-only { display: none; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-bg { fill: #f8fafc; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-card, [data-theme="light"] .canvas-stage svg.viz-svg .viz-edge-pill, [data-theme="light"] .canvas-stage svg.viz-svg .viz-iface-badge rect { fill: #ffffff; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-title { fill: #0f172a; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-sub, [data-theme="light"] .canvas-stage svg.viz-svg .viz-tier-label { fill: #475569; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-edge-label { fill: #1e293b; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-meta { fill: #0369a1; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-node-proto { fill: #4f46e5; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-epi-pill { fill: #f1f5f9; }
[data-theme="light"] .canvas-stage svg.viz-svg .viz-iface-badge text { fill: #334155; }
.epistemic-banner { padding: 12px 14px; border-color: rgba(56, 189, 248, 0.32); border-left: 4px solid var(--accent); margin-bottom: 10px; }
.is-problem-row { background: rgba(239, 68, 68, 0.08); }
.is-problem-row:hover { background: rgba(239, 68, 68, 0.16) !important; }
.status-banner { display: flex; flex-direction: column; gap: 4px; padding: 10px 12px; border-radius: var(--radius-md); border: 1px solid var(--border); margin-bottom: 12px; font-size: 12.5px; }
.status-banner.is-ok { background: var(--ok-soft); border-color: rgba(34, 197, 94, 0.45); color: var(--ok); }
.status-banner.is-err { background: var(--err-soft); border-color: rgba(239, 68, 68, 0.5); color: var(--err); }
.status-banner.is-warn { background: var(--warn-soft); border-color: rgba(245, 158, 11, 0.5); color: var(--warn); }
.status-banner.is-blocked { background: var(--purple-soft); border-color: rgba(167, 139, 250, 0.5); color: var(--purple); }

/* Structured Neutral Model Explorer, Assertions & Canvas Overlays */
.nm-card { padding: 10px 12px; margin-bottom: 8px; }
.nm-card-title { font-size: 12px; font-weight: 650; color: var(--text); margin-bottom: 6px; gap: 8px; }
.nm-empty { padding: 18px 14px; border-style: dashed; border-color: var(--border-strong); color: var(--muted); font-size: 12.5px; text-align: center; }
.nm-wide-modal { width: min(1140px, 96vw); max-height: 86vh; }
.assertion-row { padding: 12px 14px; border-left: 4px solid var(--ok); }
.assertion-row.is-fail { border-left-color: var(--err); background: rgba(239, 68, 68, 0.06); border-color: rgba(239, 68, 68, 0.35); }
.assertion-row-head { gap: 10px; flex-wrap: wrap; }
.assertion-badge-pass, .assertion-badge-fail { font-weight: 700; letter-spacing: 0.04em; }
.dir-loader-bar { display: flex; align-items: center; gap: 8px; padding: 10px 16px; background: var(--surface); }
.viz-node, .viz-edge { cursor: pointer; transition: opacity 160ms ease; }
.viz-node:hover .viz-node-card { filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.45)); }
.viz-edge:hover .viz-edge-path { stroke-width: 3.4; }
.viz-svg.is-spotlight .viz-node { opacity: 0.16; }
.viz-svg.is-spotlight .viz-edge .viz-edge-path { opacity: 0.06; }
.viz-svg.is-spotlight .viz-edge .viz-edge-pill, .viz-svg.is-spotlight .viz-edge .viz-edge-label, .viz-svg.is-spotlight .viz-edge .viz-iface-badge { opacity: 0; pointer-events: none; }
.viz-svg.is-spotlight .viz-node.is-lit, .viz-svg.is-spotlight .viz-edge.is-lit .viz-edge-path, .viz-svg.is-spotlight .viz-edge.is-lit .viz-edge-pill, .viz-svg.is-spotlight .viz-edge.is-lit .viz-edge-label, .viz-svg.is-spotlight .viz-edge.is-lit .viz-iface-badge { opacity: 1; pointer-events: auto; }
.viz-svg.is-zoom-declutter .viz-edge-detail-label { opacity: 0; pointer-events: none; transition: opacity 150ms ease; }
.viz-svg.is-zoom-declutter .viz-edge:hover .viz-edge-detail-label, .viz-svg.is-zoom-declutter .viz-edge.is-lit .viz-edge-detail-label { opacity: 1; pointer-events: auto; }
.viz-node.is-selected .viz-node-card { stroke: #38bdf8; stroke-width: 3; filter: drop-shadow(0 0 12px rgba(56, 189, 248, 0.65)); }
.viz-edge.is-selected .viz-edge-path { stroke-width: 3.6; filter: drop-shadow(0 0 6px rgba(56, 189, 248, 0.6)); }
@keyframes flowDash { from { stroke-dashoffset: 32; } to { stroke-dashoffset: 0; } }
.viz-flow-path { fill: none; stroke: #38bdf8; stroke-width: 4; stroke-dasharray: 10 6; stroke-linecap: round; animation: flowDash 0.85s linear infinite; filter: drop-shadow(0 0 6px rgba(56, 189, 248, 0.8)); }
.canvas-toolbar, .canvas-legend, .canvas-hint { position: absolute; z-index: 12; background: var(--glass); backdrop-filter: blur(10px); }
.canvas-toolbar { top: 12px; right: 12px; display: flex; align-items: center; gap: 4px; padding: 5px; border-radius: var(--radius-md); border: 1px solid var(--border-strong); box-shadow: var(--shadow-md); }
.canvas-legend { left: 12px; bottom: 12px; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 6px 12px; border-radius: var(--radius-md); border: 1px solid var(--border); font-size: 11px; color: var(--text-2); pointer-events: none; }
.canvas-hint { right: 12px; bottom: 12px; padding: 5px 10px; border-radius: var(--radius-sm); backdrop-filter: blur(8px); border: 1px solid var(--border); font-size: 11px; color: var(--muted); pointer-events: none; }
.legend-item { display: inline-flex; align-items: center; gap: 5px; }
.legend-swatch { width: 12px; height: 3px; border-radius: 2px; display: inline-block; }

/* Slide-Over Inspector Drawer, Timeline, Code & Tables */
.inspector-drawer { position: fixed; top: 56px; right: 0; bottom: 0; width: min(420px, 94vw); z-index: 50; background: var(--surface); border-left: 1px solid var(--border-strong); box-shadow: var(--shadow-lg); transform: translateX(104%); transition: transform 220ms cubic-bezier(0.16, 1, 0.3, 1); display: flex; flex-direction: column; }
.inspector-drawer.is-open { transform: translateX(0); }
.drawer-header { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; padding: 16px 18px; background: var(--surface-2); }
.drawer-body { padding: 16px 18px; overflow-y: auto; flex: 1; }
.drawer-section { margin-bottom: 16px; padding-bottom: 14px; border-bottom: 1px solid var(--border); }
.drawer-section:last-child { border-bottom: none; margin-bottom: 0; }
.drawer-section-title { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 0 0 8px 0; }
.peer-item { gap: 8px; padding: 7px 10px; border-radius: var(--radius-sm); background: var(--surface-2); border: 1px solid var(--border); margin-bottom: 6px; cursor: pointer; transition: border-color 140ms ease, background 140ms ease; }
.peer-item:hover { border-color: var(--accent); background: var(--surface-3); }
.kv-grid { display: grid; grid-template-columns: auto 1fr; gap: 6px 12px; font-size: 12px; }
.kv-key { color: var(--muted); font-weight: 500; }
.kv-val { color: var(--text); font-family: var(--font-mono); word-break: break-word; }
.hop-timeline { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 12px 14px; border-radius: var(--radius-md); background: var(--surface-2); border: 1px solid rgba(56, 189, 248, 0.35); margin-top: 12px; }
.hop-step { gap: 6px; padding: 5px 10px; border-radius: 999px; background: var(--surface); border-color: var(--border-strong); font-size: 12px; cursor: pointer; transition: all 140ms ease; }
.hop-step.is-active { background: var(--accent-strong); border-color: var(--accent); color: #fff; box-shadow: 0 0 12px rgba(56, 189, 248, 0.45); }
pre { background: #040812; color: #e2e8f0; border: 1px solid var(--border); border-radius: var(--radius-md); padding: 12px; overflow-x: auto; font-size: 12px; line-height: 1.55; margin: 0; }
[data-theme="light"] pre { background: #0f172a; color: #e2e8f0; }
.cli-viewer { max-height: 560px; overflow-y: auto; }
.cli-line { display: flex; gap: 12px; padding: 1px 4px; border-radius: 3px; }
.cli-line:hover { background: rgba(56, 189, 248, 0.08); }
.cli-ln { color: #475569; min-width: 34px; text-align: right; user-select: none; }
.cli-kw { color: #38bdf8; font-weight: 600; }
.cli-ip { color: #34d399; }
.cli-warn { color: #fb7185; font-weight: 600; }
.cli-comment { color: #64748b; font-style: italic; }
.secret-badge { display: inline-flex; align-items: center; gap: 4px; padding: 0 6px; border-radius: 4px; background: rgba(245, 158, 11, 0.18); border: 1px solid rgba(245, 158, 11, 0.45); color: #fbbf24; font-size: 11px; font-weight: 600; }
.table-wrap { overflow-x: auto; max-height: 520px; border: 1px solid var(--border); border-radius: var(--radius-md); }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { text-align: left; padding: 8px 11px; border-bottom: 1px solid var(--border); }
th { position: sticky; top: 0; z-index: 2; color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.04em; background: var(--surface-2); cursor: pointer; user-select: none; white-space: nowrap; }
th:hover { color: var(--text); }
tbody tr { transition: background 110ms ease; }
tbody tr:hover { background: var(--accent-soft); }

/* Modals, What-If Diff Overlays, Chips, Cohorts */
.modal-backdrop { position: fixed; inset: 0; z-index: 80; background: rgba(2, 6, 23, 0.68); backdrop-filter: blur(6px); display: none; align-items: flex-start; justify-content: center; padding: 9vh 16px 24px; }
.modal-backdrop.is-open { display: flex; }
.modal-panel { width: min(720px, 96vw); max-height: 78vh; background: var(--surface); border: 1px solid var(--border-strong); border-radius: var(--radius-lg); box-shadow: var(--shadow-lg); display: flex; flex-direction: column; overflow: hidden; }
.modal-search { display: flex; align-items: center; gap: 10px; padding: 12px 16px; background: var(--surface-2); }
.modal-search input { flex: 1; border: none; background: transparent; font-size: 14.5px; padding: 4px; }
.modal-search input:focus { box-shadow: none; }
.modal-list { overflow-y: auto; padding: 8px; flex: 1; }
.cmd-item { gap: 10px; padding: 9px 12px; border-radius: var(--radius-sm); cursor: pointer; color: var(--text); }
.cmd-item:hover, .cmd-item.is-active { background: var(--accent-soft); }
.dataset-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 10px; padding: 12px; overflow-y: auto; }
.dataset-card { display: flex; flex-direction: column; justify-content: space-between; gap: 8px; padding: 12px; transition: border-color 140ms ease; }
.dataset-card:hover { border-color: var(--accent); }
.diff-summary { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin: 12px 0; }
.diff-box { padding: 10px 12px; }
.diff-box.is-reg { border-color: rgba(239, 68, 68, 0.45); background: var(--err-soft); }
.diff-box.is-exp { border-color: rgba(34, 197, 94, 0.45); background: var(--ok-soft); }
.proto-chip { gap: 5px; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-family: var(--font-mono); font-weight: 600; border-color: var(--border-strong); cursor: pointer; transition: opacity 130ms ease, border-color 130ms ease; }
.proto-chip.is-off { opacity: 0.38; text-decoration: line-through; }
.cohort-card { padding: 12px 14px; margin-bottom: 10px; }
.cohort-card.is-snowflake { border-color: rgba(245, 158, 11, 0.45); background: var(--warn-soft); }
.empty-ok { display: flex; align-items: center; gap: 8px; padding: 12px 14px; border-radius: var(--radius-md); background: var(--ok-soft); border: 1px solid rgba(34, 197, 94, 0.35); color: var(--ok); font-weight: 600; font-size: 12.5px; }
@media (max-width: 1120px) { .grid-3, .grid-3-explorer, .resizable-split-3, .resizable-split-2 { grid-template-columns: 1fr !important; } .panel-resize-col { display: none; } }
/* Structured Value Renderer & Drill-Down UI */
.sv-root, .sv-list { display: flex; flex-direction: column; gap: 6px; }
.sv-chips { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.sv-item { padding: 6px 8px; border-radius: var(--radius-sm); background: rgba(148, 163, 184, 0.06); border: 1px solid var(--border); display: flex; flex-direction: column; gap: 4px; }
.sv-item-head { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
.sv-subcard { padding: 7px 9px; border-radius: var(--radius-sm); background: var(--surface-2); border: 1px solid var(--border); display: flex; flex-direction: column; gap: 5px; }
.sv-subcard-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 12px; padding-bottom: 3px; border-bottom: 1px solid var(--border); }
.sv-kv { display: grid; grid-template-columns: auto 1fr; gap: 4px 10px; font-size: 11.5px; }
.sv-source-line { font-size: 10.5px; color: var(--muted); padding: 3px 6px; border-radius: 4px; background: rgba(15, 23, 42, 0.35); border: 1px solid var(--border); word-break: break-all; }
[data-theme="light"] .sv-source-line { background: rgba(15, 23, 42, 0.05); }
.sv-raw-toggle { margin-top: 4px; }
.drill-chip { cursor: pointer; border: 1px solid var(--border-strong); background: var(--surface-2); color: var(--text); transition: border-color 140ms ease, background 140ms ease, transform 120ms ease; font-size: 11px; padding: 2px 7px; border-radius: 999px; display: inline-flex; align-items: center; gap: 4px; }
.drill-chip:hover { border-color: var(--accent); background: rgba(56, 189, 248, 0.14); color: var(--text); }
.policy-chip-in { border-color: rgba(56, 189, 248, 0.45); color: var(--accent); }
.policy-chip-out { border-color: rgba(168, 85, 247, 0.45); color: #c084fc; }
.policy-chip-qos { border-color: rgba(245, 158, 11, 0.45); color: var(--warn); }
.policy-chip-pbr { border-color: rgba(34, 197, 94, 0.45); color: var(--ok); }
.policy-undef { border-color: rgba(245, 158, 11, 0.55); background: rgba(245, 158, 11, 0.12); color: var(--warn); }
tr.drill-row { cursor: pointer; transition: background 120ms ease; }
tr.drill-row:hover { background: rgba(56, 189, 248, 0.08); }
.drill-breadcrumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; font-size: 11px; color: var(--muted); margin-bottom: 4px; }
.drill-crumb { background: none; border: none; padding: 1px 4px; color: var(--accent); cursor: pointer; font-size: 11px; border-radius: 4px; }
.drill-crumb:hover { background: rgba(56, 189, 248, 0.12); text-decoration: underline; }
.bgp-nbr-table th:first-child, .bgp-nbr-table td:first-child { white-space: nowrap; min-width: 118px; }
.stp-prio-groups { display: flex; flex-direction: column; gap: 6px; }
.stp-prio-row { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 6px 10px; padding: 6px 8px; border-radius: var(--radius-sm); background: rgba(148, 163, 184, 0.05); border: 1px solid var(--border); }
.stp-ranges-wrap { display: flex; flex-direction: column; gap: 4px; flex: 1; min-width: 0; }
.stp-ranges-details { margin-top: 2px; }
.vlan-role-group { padding: 8px 10px; border-radius: var(--radius-sm); background: rgba(148, 163, 184, 0.05); border: 1px solid var(--border); margin-bottom: 8px; }
.vlan-role-group:last-child { margin-bottom: 0; }
.vlan-role-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; font-size: 11.5px; font-weight: 600; color: var(--text-2); }
.vlan-svi-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; padding: 5px 8px; border-radius: var(--radius-sm); background: var(--surface); border: 1px solid var(--border); margin-bottom: 4px; }
.vlan-svi-row:last-child { margin-bottom: 0; }
.nq-controls { display: flex; flex-wrap: wrap; gap: 10px 14px; align-items: flex-end; padding: 10px 12px; border-radius: var(--radius-sm); background: rgba(148, 163, 184, 0.05); border: 1px solid var(--border); }
.nq-field { display: flex; flex-direction: column; gap: 4px; min-width: 220px; flex: 1 1 260px; }
.nq-field-path { flex: 2 1 340px; }
.nq-field label { font-size: 11.5px; font-weight: 600; color: var(--text-2); }
.nq-label-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.nq-hint { font-size: 11px; color: var(--muted); }
.nq-check { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; color: var(--text); cursor: pointer; padding: 6px 10px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--surface); white-space: nowrap; }
.nq-check input[type="checkbox"] { width: auto; margin: 0; accent-color: var(--accent); }
.nq-examples-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(250px, 1fr)); gap: 8px; }
.nq-chip { text-align: left; display: flex; flex-direction: column; gap: 4px; padding: 9px 11px; border-radius: var(--radius-sm); border: 1px solid var(--border); background: var(--surface-2); color: var(--text); cursor: pointer; transition: border-color 140ms ease, background 140ms ease, box-shadow 140ms ease; }
.nq-chip:hover { border-color: var(--accent); background: rgba(56, 189, 248, 0.08); }
.nq-chip.active { border-color: var(--accent); background: rgba(56, 189, 248, 0.14); box-shadow: 0 0 0 1px var(--accent); }
.nq-chip-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.nq-chip-cat { font-size: 10.5px; }
.nq-chip-title { font-size: 12.5px; font-weight: 600; color: var(--text); }
.nq-chip-path { font-size: 11px; color: var(--muted); word-break: break-all; }
@media (max-width: 900px) { .grid-2 { grid-template-columns: 1fr; } .canvas-stage { height: 50vh; min-height: 360px; } }
"#;

/// Self-contained vanilla JavaScript engine powering theme persistence, interactive
/// pan/zoom/spotlight SVG canvas, slide-over device & relationship inspector drawer,
/// animated flow playback, `⌘K` command palette, dataset switcher, CLI syntax
/// highlighting, and sortable/filterable tables.
pub const STUDIO_JS: &str = r##"
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const $$ = (sel, root = document) => root.querySelectorAll(sel);
  const enc = encodeURIComponent;
  const readStore = (k) => { try { return localStorage.getItem(k); } catch { return null; } };
  const writeStore = (k, v) => { try { localStorage.setItem(k, v); } catch {} };
  const loadJson = (id) => {
    const el = $(id);
    if (!el) return null;
    try { return JSON.parse(el.textContent || 'null'); } catch { return null; }
  };
  const escapeHtml = (s) => String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  const pill = (txt, cls = '') => `<span class="pill${cls ? ' ' + cls : ''}">${escapeHtml(txt)}</span>`;
  const section = (title, body) => `<div class="drawer-section"><div class="drawer-section-title">${title}</div>${body}</div>`;
  const postJson = (url, body) => fetch(url, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body)
  });

  const onClick = (id, fn) => $(id)?.addEventListener('click', fn);
  const bindPrefToggle = (key, altVal, defVal, btnId, apply) => {
    let cur = readStore(key) === altVal;
    apply(cur);
    onClick(btnId, () => { cur = !cur; writeStore(key, cur ? altVal : defVal); apply(cur); });
  };
  const bindTextFilter = (inp, getItems) => inp?.addEventListener('input', () => {
    const q = inp.value.trim().toLowerCase();
    getItems().forEach((el) => { el.style.display = !q || el.textContent.toLowerCase().includes(q) ? '' : 'none'; });
  });

  // 1. Theme Persistence (Dark-first + Crisp Light Mode)
  bindPrefToggle('hc-studio-theme', 'light', 'dark', 'studio-theme-toggle', (isLight) => {
    document.documentElement.dataset.theme = isLight ? 'light' : 'dark';
    const btn = $('studio-theme-toggle');
    if (btn) btn.textContent = isLight ? '☾ Dark' : '☀ Light';
  });

  const meta = loadJson('studio-meta-data') || {};
  const graph = loadJson('studio-graph-data');
  const catalog = loadJson('studio-catalog-data') || [];
  let traceData = loadJson('studio-trace-data');
  const initialDeviceModel = loadJson('studio-device-model-data');
  const deviceModelCache = new Map();
  const relationshipsCache = new Map();
  const snapApi = (path) => `/api/v1/snapshots/${enc(meta.snapshot || '')}${path}`;
  const topoHref = (extra) => {
    const base = [
      `snapshot=${enc(meta.snapshot || '')}`,
      'tab=topology',
      `lens=${enc(meta.lens || 'l3_routing')}`,
      meta.groupBy ? `group_by=${enc(meta.groupBy)}` : '',
      meta.includeMgmt ? 'include_mgmt=true' : '',
      meta.cohortRegex ? `cohort_regex=${enc(meta.cohortRegex)}` : '',
      extra || '',
    ].filter(Boolean);
    return `/?${base.join('&')}`;
  };

  const DOMAIN_DEFS = [
    ['system', 'System Identity'], ['vrfs', 'VRFs'], ['interfaces', 'Interfaces'],
    ['routing', 'Routing (BGP/OSPF/IS-IS)'], ['policy', 'Route Policies'],
    ['switching', 'L2 / Switching / STP'], ['security', 'Security / ACLs / NAT'],
    ['overlays', 'Overlays / MPLS / SRv6'], ['services', 'Services / VIP LB / QoS'],
    ['management', 'Management Plane'],
  ];

  const formatRedacted = (val) => {
    const s = String(val ?? '');
    return s.includes('<REDACTED>')
      ? `${escapeHtml(s.replace(/<REDACTED>/g, ''))}<span class="secret-badge">🔒 REDACTED</span>`
      : escapeHtml(s);
  };

  const isEmptyVal = (v) =>
    v === null || v === undefined || v === '' ||
    (Array.isArray(v) && !v.length) ||
    (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length);

  const domainCount = (neutral, slug) => {
    const val = neutral && neutral[slug];
    let total = 0;
    if (val !== undefined && val !== null) {
      if (Array.isArray(val)) total = val.length;
      else if (typeof val === 'object') {
        if (slug === 'vrfs' || slug === 'interfaces') total = Object.keys(val).length;
        else {
          total = Object.values(val).reduce((acc, v) =>
            v === null || v === undefined ? acc
              : Array.isArray(v) ? acc + v.length
              : typeof v === 'object' ? acc + Object.keys(v).length : acc + 1, 0);
        }
      } else {
        total = 1;
      }
    }
    if (slug === 'management' && neutral?.secrets && typeof neutral.secrets === 'object') {
      total += Object.keys(neutral.secrets).length;
    }
    return total;
  };

  const drillChip = (kind, name, label, extraCls = '', device = '', extra = '') => {
    const devAttr = device ? ` data-drill-device="${escapeHtml(device)}"` : '';
    const extraAttr = extra ? ` data-drill-extra="${escapeHtml(extra)}"` : '';
    return `<button type="button" class="drill-chip mono${extraCls ? ' ' + extraCls : ''}" data-drill-kind="${escapeHtml(kind)}" data-drill-name="${escapeHtml(name)}"${devAttr}${extraAttr}>${escapeHtml(label ?? name)}</button>`;
  };

  const REF_KEY_KINDS = {
    vrf: 'vrf', session_vrf: 'vrf', set_next_vrf: 'vrf',
    update_source: 'interface', ntp_source_iface: 'interface', source_interface: 'interface',
    source_iface: 'interface', syslog_source_iface: 'interface', tacacs_source_interface: 'interface',
    interface: 'interface', ingress_iface: 'interface', egress_iface: 'interface',
    egress_interface: 'interface', pim_local_interface: 'interface',
    peer_group: 'bgp_peer_group',
    bfd_profile: 'bfd_profile',
    track_id: 'track_object', track_object: 'track_object',
    nat_pool: 'nat_pool', lb_pool: 'lb_pool',
    webfilter_profile: 'webfilter_profile',
    import_policy: 'route_policy', export_policy: 'route_policy',
    route_map_in: 'route_policy', route_map_out: 'route_policy',
    default_originate_route_map: 'route_policy', call_policy: 'route_policy',
    match_route_map: 'route_policy',
    prefix_list_in: 'prefix_list', prefix_list_out: 'prefix_list',
    distribute_list_in: 'ipv4_acl', distribute_list_out: 'ipv4_acl',
    filter_list_in: 'as_path_list', filter_list_out: 'as_path_list',
    ingress_ipv4_acl: 'ipv4_acl', egress_ipv4_acl: 'ipv4_acl', inbound_acl: 'ipv4_acl', outbound_acl: 'ipv4_acl',
    ingress_ipv6_acl: 'ipv6_acl', egress_ipv6_acl: 'ipv6_acl', ipv6_inbound_acl: 'ipv6_acl', ipv6_outbound_acl: 'ipv6_acl',
    host_protect_acl_v4: 'ipv4_acl', host_protect_acl_v6: 'ipv6_acl',
    acl_ipv4: 'ipv4_acl', acl_ipv6: 'ipv6_acl', acl_in_v4: 'ipv4_acl', acl_in_v6: 'ipv6_acl',
    boundary_acl: 'ipv4_acl', ssm_policy_acl: 'ipv4_acl', inline_acl: 'ipv4_acl',
    source_filter_acl: 'ipv4_acl', match_acl: 'ipv4_acl', acl: 'ipv4_acl',
    pbr_policy: 'pbr_policy', policy_route_map: 'pbr_policy',
    service_policy_in: 'qos_policy_map', service_policy_out: 'qos_policy_map', service_policy: 'qos_policy_map',
    class_name: 'qos_class_map', qos_class_map: 'qos_class_map',
    access_vlan: 'vlan', native_vlan: 'vlan', voice_vlan: 'vlan', vlan: 'vlan', vlan_id: 'vlan',
    vni: 'vxlan_vni',
    device: 'device', node: 'device', hostname: 'device',
  };

  const LIST_REF_KEY_KINDS = {
    match_prefix_lists: 'prefix_list', match_not_prefix_lists: 'prefix_list',
    match_acls: 'ipv4_acl', ingress_acls: 'ipv4_acl', egress_acls: 'ipv4_acl',
    match_ipv4_acls: 'ipv4_acl', match_ipv6_acls: 'ipv6_acl',
    match_communities: 'community_list', match_as_path_lists: 'as_path_list',
    match_policies: 'route_policy', import_policy_chain: 'route_policy', export_policy_chain: 'route_policy',
    match_conditions: 'route_condition', match_interfaces: 'interface',
    passive_interfaces: 'interface', active_interfaces: 'interface',
    src_object_groups: 'object_group', dst_object_groups: 'object_group',
  };

  const PRIMARY_ITEM_KEYS = [
    'address', 'host', 'ip', 'peer_ip', 'list_name', 'name', 'prefix',
    'device', 'node', 'interface', 'scope', 'id', 'rule', 'seq', 'sequence',
  ];

  const isPrimitive = (v) => v === null || v === undefined || typeof v !== 'object';

  const VLAN_CHIP_THRESHOLD = 12;
  const INLINE_VLAN_RANGE_LIMIT = 8;

  const compressVlanRanges = (vlans) => {
    const sorted = [...new Set(vlans.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 4095))].sort((a, b) => a - b);
    if (!sorted.length) return [];
    const ranges = [];
    let start = sorted[0], end = sorted[0];
    for (let i = 1; i < sorted.length; i++) {
      if (sorted[i] === end + 1) end = sorted[i];
      else { ranges.push([start, end]); start = sorted[i]; end = sorted[i]; }
    }
    ranges.push([start, end]);
    return ranges;
  };

  const formatVlanRange = ([s, e]) => (s === e ? String(s) : `${s}\u2013${e}`);

  const renderVlanSetHtml = (vlans, dev = '') => {
    const sorted = [...new Set(vlans.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 4095))].sort((a, b) => a - b);
    if (!sorted.length) return '<span class="muted">—</span>';
    if (sorted.length <= VLAN_CHIP_THRESHOLD) {
      return `<div class="sv-chips">${sorted.map((v) => drillChip('vlan', String(v), String(v), '', dev)).join('')}</div>`;
    }
    const ranges = compressVlanRanges(sorted);
    const pills = ranges.slice(0, INLINE_VLAN_RANGE_LIMIT).map((r) => `<span class="pill mono">${escapeHtml(formatVlanRange(r))}</span>`).join('');
    const cntLabel = `(${sorted.length.toLocaleString()} VLAN${sorted.length === 1 ? '' : 's'})`;
    const details = ranges.length > INLINE_VLAN_RANGE_LIMIT
      ? `<details class="stp-ranges-details"><summary class="muted" style="cursor:pointer;font-size:11px;">Show all ${ranges.length} ranges ${cntLabel}</summary><div class="mono" style="font-size:11px;margin-top:4px;word-break:break-word;">${escapeHtml(ranges.map(formatVlanRange).join(', '))}</div></details>`
      : '';
    return `<div class="stp-ranges-wrap"><div class="sv-chips">${pills}<span class="muted mono" style="font-size:11px;">${escapeHtml(cntLabel)}</span></div>${details}</div>`;
  };

  const renderStpVlanPriorities = (prioMap, dev = '') => {
    if (!prioMap || typeof prioMap !== 'object' || Array.isArray(prioMap)) return '<span class="muted">—</span>';
    const byPrio = new Map();
    for (const [k, v] of Object.entries(prioMap)) {
      const vid = Number(k);
      const prio = Number(v);
      if (!Number.isInteger(vid) || !Number.isInteger(prio)) continue;
      if (!byPrio.has(prio)) byPrio.set(prio, []);
      byPrio.get(prio).push(vid);
    }
    if (!byPrio.size) return '<span class="muted">—</span>';
    const sortedPrios = [...byPrio.keys()].sort((a, b) => a - b);
    return `<div class="stp-prio-groups" data-testid="stp-vlan-priorities">` + sortedPrios.map((prio) => {
      const vlans = byPrio.get(prio) || [];
      const [cls, tag] = prio <= 4096 ? ['pill-ok', ' · Root']
        : prio === 8192 ? ['pill-accent', ' · Secondary']
        : prio === 32768 ? ['', ' · Default']
        : ['pill-warn', ''];
      return `<div class="stp-prio-row"><span class="pill${cls ? ' ' + cls : ''} mono">Priority ${escapeHtml(prio)}${tag}</span>${renderVlanSetHtml(vlans, dev)}</div>`;
    }).join('') + `</div>`;
  };

  const vlanSetContains = (allowed, vlanId) => {
    const vid = Number(vlanId);
    if (!Number.isInteger(vid) || allowed === null || allowed === undefined) return false;
    if (typeof allowed === 'number') return allowed === vid;
    if (typeof allowed === 'string') {
      const s = allowed.trim().toLowerCase();
      if (!s || s === 'none') return false;
      if (s === 'all' || s === 'any') return vid >= 1 && vid <= 4094;
      for (const tok of s.split(/[\s,]+/)) {
        if (!tok) continue;
        const m = tok.match(/^(\d+)\s*[-–]\s*(\d+)$/);
        if (m) {
          const lo = Number(m[1]), hi = Number(m[2]);
          if (vid >= lo && vid <= hi) return true;
        } else if (Number(tok) === vid) {
          return true;
        }
      }
      return false;
    }
    if (Array.isArray(allowed)) {
      return allowed.some((item) => {
        if (typeof item === 'number') return item === vid;
        if (typeof item === 'string') return vlanSetContains(item, vid);
        if (Array.isArray(item) && item.length === 2) return vid >= Number(item[0]) && vid <= Number(item[1]);
        if (item && typeof item === 'object') {
          const lo = Number(item.start ?? item.min ?? item.from ?? NaN);
          const hi = Number(item.end ?? item.max ?? item.to ?? NaN);
          if (Number.isInteger(lo) && Number.isInteger(hi)) return vid >= lo && vid <= hi;
        }
        return false;
      });
    }
    if (typeof allowed === 'object') {
      if (allowed.all === true) return vid >= 1 && vid <= 4094;
      for (const key of ['ranges', 'vlans', 'items', 'ids']) {
        if (allowed[key] !== undefined && vlanSetContains(allowed[key], vid)) return true;
      }
    }
    return false;
  };

  const isSviForVlan = (ifaceName, iface, vid) => {
    const m = String(ifaceName || '').trim().match(/^(?:vlan|vl|vlanif|irb|bvi|bdi|ve|rvi|svi)[.\s/-]?0*(\d+)$/i);
    if (m && Number(m[1]) === vid) return true;
    return Number(iface?.l2?.vlan_id) === vid && Boolean(iface?.l3);
  };

  const collectVlanInterfaces = (neutral, vlanId) => {
    const vid = Number(vlanId);
    const out = { svi: [], access: [], voice: [], trunkNative: [], trunkAllowed: [], other: [], totalUnique: 0 };
    if (!Number.isInteger(vid)) return out;
    const seen = new Set();
    const entries = Object.entries(neutral?.interfaces || {}).sort(([a], [b]) => a.localeCompare(b));
    for (const [name, iface] of entries) {
      if (!iface || typeof iface !== 'object') continue;
      const l2 = iface.l2 || {};
      const svc = iface.services || {};
      const mode = String(l2.mode || iface.switchport_mode || '').toLowerCase();
      const isTunnel = mode === 'dot1q_tunnel' || mode === 'dot1q-tunnel' || mode === 'qinq';
      const accVlan = l2.access_vlan ?? iface.access_vlan;
      const voiceVlan = svc.voice_vlan ?? l2.voice_vlan ?? iface.voice_vlan;
      const natVlan = l2.native_vlan ?? iface.native_vlan;
      const allowed = l2.allowed_vlans ?? iface.allowed_vlans;
      const rewrite = l2.vlan_rewrite;
      const rewriteHit = rewrite && typeof rewrite === 'object' &&
        [rewrite.vlan, rewrite.outer_vlan, rewrite.inner_vlan, rewrite.tag].some((x) => Number(x) === vid);

      let matched = false;
      if (isSviForVlan(name, iface, vid)) { out.svi.push({ name, iface }); matched = true; }
      if (isTunnel && (Number(accVlan) === vid || Number(natVlan) === vid || vlanSetContains(allowed, vid))) {
        out.other.push({ name, iface, role: 'dot1q-tunnel' }); matched = true;
      } else {
        if (Number(accVlan) === vid) { out.access.push({ name, iface }); matched = true; }
        if (Number(natVlan) === vid) { out.trunkNative.push({ name, iface }); matched = true; }
        if (vlanSetContains(allowed, vid)) { out.trunkAllowed.push({ name, iface }); matched = true; }
      }
      if (Number(voiceVlan) === vid) { out.voice.push({ name, iface }); matched = true; }
      if (rewriteHit && !isTunnel) { out.other.push({ name, iface, role: 'vlan-rewrite' }); matched = true; }
      if (matched) seen.add(name);
    }
    out.totalUnique = seen.size;
    return out;
  };

  const formatVlanUsageBadges = (assoc) => {
    const parts = [];
    if (assoc.svi.length) parts.push(`<span class="pill pill-ok mono" style="padding:1px 6px;font-size:10.5px;">SVI${assoc.svi.length > 1 ? ` (${assoc.svi.length})` : ''}</span>`);
    if (assoc.access.length) parts.push(`<span class="pill pill-accent mono" style="padding:1px 6px;font-size:10.5px;">${assoc.access.length} access</span>`);
    if (assoc.voice.length) parts.push(`<span class="pill pill-purple mono" style="padding:1px 6px;font-size:10.5px;">${assoc.voice.length} voice</span>`);
    if (assoc.trunkNative.length) parts.push(`<span class="pill pill-warn mono" style="padding:1px 6px;font-size:10.5px;">${assoc.trunkNative.length} native</span>`);
    if (assoc.trunkAllowed.length) parts.push(`<span class="pill mono" style="padding:1px 6px;font-size:10.5px;">${assoc.trunkAllowed.length} trunk</span>`);
    if (assoc.other.length) parts.push(`<span class="pill mono" style="padding:1px 6px;font-size:10.5px;">${assoc.other.length} tunnel/other</span>`);
    return parts.length ? `<div class="sv-chips">${parts.join('')}</div>` : '<span class="muted">—</span>';
  };

  const renderVlanAssociatedInterfacesHtml = (neutral, vlanId, dev) => {
    const assoc = collectVlanInterfaces(neutral, vlanId);
    if (!assoc.totalUnique) {
      return `<div class="nm-empty" data-testid="vlan-associated-interfaces">No interfaces on <span class="mono">${escapeHtml(dev || 'this device')}</span> are associated with VLAN <span class="mono">${escapeHtml(vlanId)}</span>.</div>`;
    }
    const summaryPills = [
      assoc.svi.length ? pill(`SVI (${assoc.svi.length})`, 'pill-ok mono') : '',
      assoc.access.length ? pill(`Access (${assoc.access.length})`, 'pill-accent mono') : '',
      assoc.voice.length ? pill(`Voice (${assoc.voice.length})`, 'pill-purple mono') : '',
      assoc.trunkNative.length ? pill(`Trunk Native (${assoc.trunkNative.length})`, 'pill-warn mono') : '',
      assoc.trunkAllowed.length ? pill(`Trunk Allowed (${assoc.trunkAllowed.length})`, 'mono') : '',
      assoc.other.length ? pill(`Other / Tunnel / QinQ (${assoc.other.length})`, 'mono') : '',
    ].filter(Boolean).join('');

    const ifaceChip = ({ name, iface, role }) => {
      const down = iface?.enabled === false;
      const lbl = `${name}${role ? ` (${role})` : ''}${down ? ' [down]' : ''}`;
      return drillChip('interface', name, lbl, down ? 'policy-undef' : '', dev);
    };

    let groupsHtml = '';
    if (assoc.svi.length) {
      groupsHtml += `<div class="vlan-role-group" data-vlan-role="svi"><div class="vlan-role-head"><span>SVI / L3 Interface</span><span class="pill pill-ok mono">${assoc.svi.length}</span></div>` +
        assoc.svi.map(({ name, iface }) => {
          const up = iface?.enabled !== false;
          const ips = [...(iface?.l3?.ipv4_addresses || []), ...(iface?.l3?.ipv6_addresses || [])].join(', ');
          const vrf = iface?.l3?.vrf;
          return `<div class="vlan-svi-row">${drillChip('interface', name, name, 'policy-chip-in', dev)}` +
            `${up ? pill('up', 'pill-ok') : pill('down', 'pill-err')}` +
            `${vrf && vrf !== 'default' ? drillChip('vrf', vrf, `VRF ${vrf}`, '', dev) : pill('VRF default', 'mono')}` +
            `${ips ? `<span class="mono" style="font-size:11.5px;">${escapeHtml(ips)}</span>` : '<span class="muted mono" style="font-size:11px;">no IP</span>'}` +
            `${iface?.description ? `<span class="muted" style="font-size:11px;">— ${escapeHtml(iface.description)}</span>` : ''}</div>`;
        }).join('') + `</div>`;
    }

    for (const [roleKey, title, items, badgeCls] of [
      ['access', 'Access Ports', assoc.access, 'pill-accent'],
      ['voice', 'Voice VLAN Ports', assoc.voice, 'pill-purple'],
      ['trunk_native', 'Trunk Native VLAN Ports', assoc.trunkNative, 'pill-warn'],
      ['trunk_allowed', 'Trunk Allowed VLAN Ports', assoc.trunkAllowed, ''],
      ['other', 'Other / Tunnel / QinQ Ports', assoc.other, ''],
    ]) {
      if (!items.length) continue;
      groupsHtml += `<div class="vlan-role-group" data-vlan-role="${roleKey}"><div class="vlan-role-head"><span>${escapeHtml(title)}</span><span class="pill${badgeCls ? ' ' + badgeCls : ''} mono">${items.length}</span></div>` +
        `<div class="sv-chips">${items.map(ifaceChip).join('')}</div></div>`;
    }

    return `<div class="nm-card" data-testid="vlan-associated-interfaces">` +
      `<div class="nm-card-title"><span>Associated Interfaces by Role</span><span class="pill pill-accent mono">${assoc.totalUnique} interface${assoc.totalUnique === 1 ? '' : 's'}</span></div>` +
      `<div class="sv-chips" style="margin-bottom:8px;">${summaryPills}</div>${groupsHtml}</div>`;
  };

  const renderStructuredValue = (val, ctx = {}, depth = 0) => {
    const dev = ctx.device || '';
    const keySlug = String(ctx.key || '').toLowerCase().replace(/\s+/g, '_');
    if (val === null || val === undefined || val === '') return '<span class="muted">—</span>';
    if (keySlug === 'vlan_priorities' && typeof val === 'object' && !Array.isArray(val)) {
      return renderStpVlanPriorities(val, dev);
    }
    if (keySlug === 'allowed_vlans' && Array.isArray(val) && val.length && val.every((x) => Number.isInteger(Number(x)))) {
      return renderVlanSetHtml(val, dev);
    }
    if (depth >= 6) {
      if (Array.isArray(val)) return pill(`${val.length} item(s)`, 'mono');
      if (typeof val === 'object') return pill(`${Object.keys(val).length} field(s)`, 'mono');
      return formatRedacted(val);
    }
    if (typeof val === 'boolean') return val ? '<span class="pill pill-ok">true</span>' : '<span class="pill">false</span>';
    if (typeof val === 'number') {
      const refKind = REF_KEY_KINDS[keySlug];
      if (refKind === 'vlan' && Number.isInteger(val) && val >= 1 && val <= 4094) {
        return drillChip('vlan', String(val), `VLAN ${val}`, '', dev);
      }
      if (refKind === 'vxlan_vni' && Number.isInteger(val) && val > 0) {
        return drillChip('vxlan_vni', String(val), `VNI ${val}`, '', dev);
      }
      if (refKind === 'track_object' && Number.isInteger(val)) {
        return drillChip('track_object', String(val), `Track ${val}`, '', dev);
      }
      return `<span class="mono">${escapeHtml(val)}</span>`;
    }
    if (typeof val === 'string') {
      if (val.includes('<REDACTED>')) return formatRedacted(val);
      const refKind = REF_KEY_KINDS[keySlug];
      if (refKind && val !== '—' && val !== 'default') {
        return drillChip(refKind, val, val, '', dev);
      }
      return formatRedacted(val);
    }
    if (Array.isArray(val)) {
      if (!val.length) return '<span class="muted">—</span>';
      if (val.every(isPrimitive)) {
        const listKind = LIST_REF_KEY_KINDS[keySlug];
        return `<div class="sv-chips">` + val.map((item) => {
          const s = String(item ?? '');
          if (s.includes('<REDACTED>')) return formatRedacted(s);
          return listKind ? drillChip(listKind, s, s, '', dev) : `<span class="pill mono">${escapeHtml(s)}</span>`;
        }).join('') + `</div>`;
      }
      return `<div class="sv-list">` + val.slice(0, 100).map((item) => {
        if (!item || typeof item !== 'object' || Array.isArray(item)) {
          return `<div class="sv-item">${renderStructuredValue(item, { device: dev }, depth + 1)}</div>`;
        }
        const pKey = PRIMARY_ITEM_KEYS.find((k) => item[k] !== undefined && item[k] !== null && item[k] !== '' && isPrimitive(item[k]));
        const srcLine = typeof item.source_line === 'string' && item.source_line.trim() ? item.source_line : null;
        const entries = Object.entries(item).filter(([k, v]) => k !== pKey && k !== 'source_line' && v !== null && v !== undefined && v !== '');
        const scalarBadges = [];
        const nestedRows = [];
        entries.forEach(([k, v]) => {
          if (pKey && isPrimitive(v)) {
            const rendered = renderStructuredValue(v, { key: k, device: dev }, depth + 1);
            scalarBadges.push(`<span class="pill mono">${escapeHtml(k.replace(/_/g, ' '))}: ${rendered}</span>`);
          } else {
            nestedRows.push([k, v]);
          }
        });
        let h = `<div class="sv-item">`;
        if (pKey) {
          h += `<div class="sv-item-head"><span class="mono"><strong>${formatRedacted(item[pKey])}</strong></span>${scalarBadges.join('')}</div>`;
        }
        if (nestedRows.length) {
          h += `<div class="sv-kv">` + nestedRows.map(([k, v]) =>
            `<span class="kv-key">${escapeHtml(k.replace(/_/g, ' '))}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev }, depth + 1)}</span>`
          ).join('') + `</div>`;
        }
        if (srcLine) h += `<div class="sv-source-line mono">${formatRedacted(srcLine)}</div>`;
        return h + `</div>`;
      }).join('') + (val.length > 100 ? `<span class="muted" style="font-size:11px;">… and ${val.length - 100} more item(s)</span>` : '') + `</div>`;
    }
    // Object / Map
    const entries = Object.entries(val).filter(([, v]) =>
      v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length) && !(typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length)
    );
    if (!entries.length) return '<span class="muted">—</span>';
    const allObjects = entries.every(([, v]) => v && typeof v === 'object' && !Array.isArray(v));
    if (allObjects) {
      const mapKind = keySlug === 'server_groups' ? 'aaa_server_group' : keySlug === 'peer_groups' ? 'bgp_peer_group' : null;
      return `<div class="sv-list">` + entries.map(([k, v]) => {
        const inner = { ...v };
        if (inner.name === k) delete inner.name;
        const head = mapKind ? drillChip(mapKind, k, k, '', dev) : `<strong class="mono">${escapeHtml(k)}</strong>`;
        return `<div class="sv-subcard"><div class="sv-subcard-head">${head}</div>${renderStructuredValue(inner, { device: dev }, depth + 1)}</div>`;
      }).join('') + `</div>`;
    }
    return `<div class="sv-kv">` + entries.map(([k, v]) =>
      `<span class="kv-key">${escapeHtml(k.replace(/_/g, ' '))}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev }, depth + 1)}</span>`
    ).join('') + `</div>`;
  };

  const rawJsonToggle = (label, val, maxH = 220, marginTop = 6) => {
    const raw = typeof val === 'string' ? val : JSON.stringify(val, null, 2);
    return `<details class="sv-raw-toggle" style="margin-top:${marginTop}px;"><summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">Raw JSON: ${escapeHtml(label)}</summary>` +
      `<pre style="max-height:${maxH}px;margin-top:6px;">${escapeHtml(raw)}</pre></details>`;
  };
  const kvEntriesFrom = (obj, skip = null) =>
    Object.entries(obj || {})
      .filter(([k, v]) => (!skip || !skip.has(k)) && v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => [k.replace(/_/g, ' '), v]);
  const chipsCard = (title, chips, badgeCls = 'pill-accent') =>
    chips.length ? `<div class="nm-card"><div class="nm-card-title"><span>${title}</span><span class="pill ${badgeCls} mono">${chips.length}</span></div><div class="sv-chips">${chips.join('')}</div></div>` : '';

  const renderJsonOrTextDetails = (raw, rawLabel = 'details', dev = '') => {
    const str = typeof raw === 'string' ? raw.trim() : '';
    let parsed = null;
    if (raw && typeof raw === 'object') parsed = raw;
    else if (str && (str.startsWith('{') || str.startsWith('['))) {
      try { parsed = JSON.parse(str); } catch {}
    }
    if (parsed !== null) {
      return `<div class="sv-root">${renderStructuredValue(parsed, { device: dev })}</div>` +
        rawJsonToggle(rawLabel, typeof raw === 'string' ? raw : parsed, 220, 4);
    }
    return str
      ? `<div class="mono" style="font-size:12px;white-space:pre-wrap;">${formatRedacted(str)}</div>`
      : `<div class="muted" style="font-size:12px;">No additional details.</div>`;
  };

  const kvGrid = (entries, style = '', dev = '') => {
    const rows = entries.filter(([, v]) => v !== undefined && v !== null && v !== '');
    if (!rows.length) return '';
    return `<div class="kv-grid"${style ? ` style="${style}"` : ''}>` +
      rows.map(([k, v]) => `<span class="kv-key">${escapeHtml(k)}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev })}</span>`).join('') +
      `</div>`;
  };

  const renderKvCard = (title, entries, badge = '', dev = '') => {
    const grid = kvGrid(entries, '', dev);
    return grid ? `<div class="nm-card"><div class="nm-card-title"><span>${escapeHtml(title)}</span>${badge}</div>${grid}</div>` : '';
  };

  const renderTable = (headers, bodyHtml, maxH = 360, tableCls = '') =>
    `<div class="table-wrap" style="max-height:${maxH}px;"><table${tableCls ? ` class="${tableCls}"` : ''}><thead><tr>${headers.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${bodyHtml}</tbody></table></div>`;

  const collectInterfacePolicies = (iface, dev = '') => {
    const sec = iface?.security || {}, svc = iface?.services || {};
    return [
      ['ipv4_acl', sec.ingress_ipv4_acl || sec.inbound_acl, 'in: ', 'policy-chip-in'],
      ['ipv4_acl', sec.egress_ipv4_acl || sec.outbound_acl, 'out: ', 'policy-chip-out'],
      ['ipv6_acl', sec.ingress_ipv6_acl || sec.ipv6_inbound_acl, 'in6: ', 'policy-chip-in'],
      ['ipv6_acl', sec.egress_ipv6_acl || sec.ipv6_outbound_acl, 'out6: ', 'policy-chip-out'],
      ['pbr_policy', sec.pbr_policy || sec.policy_route_map, 'pbr: ', 'policy-chip-pbr'],
      ['qos_policy_map', svc.service_policy_in, 'qos-in: ', 'policy-chip-qos'],
      ['qos_policy_map', svc.service_policy_out, 'qos-out: ', 'policy-chip-qos'],
      ['bfd_profile', iface?.bfd_profile || svc.bfd_profile, 'bfd: ', ''],
    ].filter(([, name]) => Boolean(name)).map(([kind, name, prefix, cls]) => drillChip(kind, name, `${prefix}${name}`, cls, dev));
  };

  const collectBgpNeighborPolicies = (n, pgObj, dev = '') => {
    const chips = [], seen = new Set();
    const add = (kind, name, prefix, cls, inherited = false) => {
      if (!name) return;
      const sig = `${kind}:${prefix}:${name}`;
      if (!seen.has(sig)) { seen.add(sig); chips.push(drillChip(kind, name, `${prefix}${name}${inherited ? ' (pg)' : ''}`, cls, dev)); }
    };
    const scanObj = (obj, inherited, afTag = '') => {
      if (!obj || typeof obj !== 'object') return;
      const t = afTag ? `[${afTag}] ` : '';
      for (const [kind, val, pfx, cls] of [
        ['route_policy', obj.import_policy || obj.route_map_in, 'in: ', 'policy-chip-in'],
        ['route_policy', obj.export_policy || obj.route_map_out, 'out: ', 'policy-chip-out'],
        ['prefix_list', obj.prefix_list_in, 'pl-in: ', 'policy-chip-in'],
        ['prefix_list', obj.prefix_list_out, 'pl-out: ', 'policy-chip-out'],
        ['ipv4_acl', obj.distribute_list_in, 'dl-in: ', 'policy-chip-in'],
        ['ipv4_acl', obj.distribute_list_out, 'dl-out: ', 'policy-chip-out'],
        ['as_path_list', obj.filter_list_in, 'fl-in: ', 'policy-chip-in'],
        ['as_path_list', obj.filter_list_out, 'fl-out: ', 'policy-chip-out'],
        ['route_policy', obj.default_originate_route_map, 'def-orig: ', 'policy-chip-out'],
      ]) add(kind, val, `${t}${pfx}`, cls, inherited);
      (obj.import_policy_chain || []).forEach((p) => add('route_policy', p, `${t}in: `, 'policy-chip-in', inherited));
      (obj.export_policy_chain || []).forEach((p) => add('route_policy', p, `${t}out: `, 'policy-chip-out', inherited));
    };
    scanObj(n, false);
    for (const afMap of [n?.af_settings, n?.address_families]) {
      if (afMap && typeof afMap === 'object') Object.entries(afMap).forEach(([af, cfg]) => scanObj(cfg, false, af));
    }
    if (pgObj) scanObj(pgObj, true);
    return chips;
  };

  const BUCKET_DRILL_KINDS = {
    route_policies: 'route_policy', prefix_lists: 'prefix_list', community_lists: 'community_list',
    as_path_lists: 'as_path_list', route_conditions: 'route_condition',
    ipv4_acls: 'ipv4_acl', ipv6_acls: 'ipv6_acl', pbr_policies: 'pbr_policy',
    qos_class_maps: 'qos_class_map', qos_policy_maps: 'qos_policy_map',
    network_object_groups: 'object_group', service_object_groups: 'object_group',
    security_zones: 'security_zone', nat_pools: 'nat_pool', application_groups: 'app_group',
    webfilter_profiles: 'webfilter_profile', lb_pools: 'lb_pool', bfd_profiles: 'bfd_profile',
  };

  const renderRemainingKeysHtml = (data, handled, dev = '') => {
    if (!data || typeof data !== 'object' || Array.isArray(data)) return '';
    return Object.entries(data)
      .filter(([k, v]) => !handled.has(k) && !isEmptyVal(v))
      .map(([k, v]) => {
        const sub = (typeof v === 'object' && !Array.isArray(v))
          ? Object.entries(v).filter(([, sv]) => !isEmptyVal(sv)).map(([sk, sv]) => [sk.replace(/_/g, ' '), sv])
          : [[k.replace(/_/g, ' '), v]];
        return sub.length ? renderKvCard(k.replace(/_/g, ' ').toUpperCase(), sub, '', dev) : '';
      })
      .filter(Boolean)
      .join('');
  };

  const STRUCTURE_DRILL_MAP = {
    ipv4_acl: 'ipv4_acl', ipv6_acl: 'ipv6_acl', prefix_list: 'prefix_list',
    route_policy: 'route_policy', vrf: 'vrf', vlan: 'vlan', interface: 'interface',
    network_object_group: 'object_group', service_object_group: 'object_group',
    community_list: 'community_list', as_path_access_list: 'as_path_list',
    nat_pool: 'nat_pool', pbr_policy: 'pbr_policy', security_zone: 'security_zone',
    firewall_policy: 'zone_policy', lb_pool: 'lb_pool', virtual_server: 'virtual_server',
    nac_user_role: 'nac_user_role', route_condition: 'route_condition',
    qos_class_map: 'qos_class_map', qos_policy_map: 'qos_policy_map', bfd_profile: 'bfd_profile',
  };

  const renderDormantStructuresHtml = (neutral, dev = '') => {
    const items = Array.isArray(neutral?.dormant_structures) ? neutral.dormant_structures : [];
    if (!items.length) return '';
    const rows = items.map((s) => {
      const kind = String(s?.kind || 'unknown');
      const name = String(s?.name || '');
      const dKind = STRUCTURE_DRILL_MAP[kind] || kind;
      return drillRow(dKind, name, dev,
        `<td><span class="pill pill-warn mono">${escapeHtml(kind.replace(/_/g, ' '))}</span></td>` +
        `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
        `<td>${drillChip(dKind, name, 'Inspect ↗', '', dev)}</td>`);
    }).join('');
    return `<div class="nm-card" data-testid="dormant-structures-section" style="margin-top:10px;">` +
      `<div class="nm-card-title"><span>Dormant / Unused Structures</span><span class="pill pill-warn mono">${items.length} unused</span></div>` +
      renderTable(['Kind', 'Structure Name', 'Action'], rows, 240) + `</div>`;
  };

  const inferSecretCategory = (key) => {
    const k = String(key || '').toLowerCase();
    if (k.includes('bgp')) return 'BGP';
    if (k.includes('ospf') || k.includes('isis') || k.includes('bfd') || k.includes('eigrp') || k.includes('rip')) return 'Routing';
    if (k.includes('snmp')) return 'SNMP';
    if (k.includes('tacacs') || k.includes('radius') || k.includes('aaa') || k.includes('user') || k.includes('enable')) return 'AAA';
    if (k.includes('ntp')) return 'NTP';
    if (k.includes('pki') || k.includes('tls') || k.includes('ssl') || k.includes('cert')) return 'PKI';
    if (k.includes('ipsec') || k.includes('ike') || k.includes('vpn')) return 'VPN / Crypto';
    return 'Secret';
  };

  const renderSecretsInventoryHtml = (neutral) => {
    const secrets = neutral?.secrets;
    if (!secrets || typeof secrets !== 'object' || Array.isArray(secrets)) return '';
    const keys = Object.keys(secrets).sort();
    if (!keys.length) return '';
    const rows = keys.map((k) =>
      `<tr><td class="mono"><strong>${escapeHtml(k)}</strong></td>` +
      `<td><span class="pill mono">${escapeHtml(inferSecretCategory(k))}</span></td>` +
      `<td><span class="secret-badge">🔒 REDACTED</span></td></tr>`
    ).join('');
    return `<div class="nm-card" data-testid="secrets-inventory">` +
      `<div class="nm-card-title"><span>Secrets Inventory</span><span class="secret-badge">${keys.length} 🔒 REDACTED</span></div>` +
      renderTable(['Secret Key', 'Category', 'Value'], rows, 240) + `</div>`;
  };

  const formatIpProto = (p) => {
    const n = Number(p);
    if (n === 6) return 'TCP (6)';
    if (n === 17) return 'UDP (17)';
    if (n === 1) return 'ICMP (1)';
    if (n === 47) return 'GRE (47)';
    if (n === 50) return 'ESP (50)';
    return p !== null && p !== undefined && p !== '' ? String(p) : '—';
  };

  const formatTrackKind = (kind, dev = '') => {
    if (!kind || typeof kind !== 'object') return escapeHtml(String(kind || '—'));
    const t = String(kind.type || 'track');
    const extras = [];
    if (kind.interface) extras.push(drillChip('interface', kind.interface, kind.interface, '', dev));
    if (kind.prefix) extras.push(`<span class="pill mono">${escapeHtml(kind.prefix)}</span>`);
    if (kind.vrf) extras.push(vrfCell(kind.vrf, dev));
    if (kind.sla_id !== undefined) extras.push(`<span class="pill mono">SLA #${escapeHtml(kind.sla_id)}</span>`);
    if (Array.isArray(kind.members) && kind.members.length) {
      extras.push(...kind.members.map((m) => drillChip('track_object', String(m), `Track ${m}`, '', dev)));
    }
    return `<div class="sv-chips"><span class="pill pill-accent mono">${escapeHtml(t.replace(/_/g, ' '))}</span>${extras.join('')}</div>`;
  };

  const formatQosActions = (cls, dev = '') => {
    const parts = [];
    if (cls.priority) parts.push(`<span class="pill pill-warn mono">priority${cls.priority_kbps ? ` ${cls.priority_kbps} kbps` : ''}</span>`);
    if (cls.bandwidth_kbps) parts.push(`<span class="pill mono">bw ${cls.bandwidth_kbps} kbps</span>`);
    if (cls.bandwidth_percent) parts.push(`<span class="pill mono">bw ${cls.bandwidth_percent}%</span>`);
    if (cls.shape_average_bps) parts.push(`<span class="pill mono">shape ${cls.shape_average_bps} bps</span>`);
    if (cls.police_cir_bps) parts.push(`<span class="pill pill-err mono">police ${cls.police_cir_bps} bps</span>`);
    if (cls.set_dscp !== undefined && cls.set_dscp !== null) parts.push(`<span class="pill pill-accent mono">set dscp ${cls.set_dscp}</span>`);
    if (cls.set_cos !== undefined && cls.set_cos !== null) parts.push(`<span class="pill pill-accent mono">set cos ${cls.set_cos}</span>`);
    if (cls.queue_limit_packets) parts.push(`<span class="pill mono">q-limit ${cls.queue_limit_packets} pkts</span>`);
    if (cls.service_policy) parts.push(drillChip('qos_policy_map', cls.service_policy, `child: ${cls.service_policy}`, 'policy-chip-qos', dev));
    return parts.length ? `<div class="sv-chips">${parts.join('')}</div>` : '<span class="muted">—</span>';
  };

  const formatQosClause = (cl, dev = '') => {
    const neg = cl?.negated ? '<span class="pill pill-err mono">NOT</span>' : '';
    const c = cl?.criterion;
    if (!c || typeof c !== 'object') return `${neg}<span class="pill mono">${escapeHtml(String(c ?? '—'))}</span>`;
    const t = c.type || Object.keys(c)[0] || 'match';
    const acl = c.acl || c.access_group || c.acl_name;
    if (acl) return `${neg}${drillChip('ipv4_acl', acl, `acl: ${acl}`, 'policy-chip-in', dev)}`;
    const vals = Object.entries(c).filter(([k]) => k !== 'type').map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(',') : v}`).join(' ');
    return `${neg}<span class="pill mono">${escapeHtml(t)}${vals ? `: ${escapeHtml(vals)}` : ''}</span>`;
  };

  const renderBuckets = (data, defs, fallbackPrefix, countKeys, unit = '', dev = '') => {
    let html = '';
    for (const [key, title, badge = 'pill-accent'] of defs) {
      const bucket = data[key];
      const entries = bucket ? (Array.isArray(bucket) ? bucket.map((v, i) => [v.name || `${fallbackPrefix}${i + 1}`, v]) : Object.entries(bucket)) : [];
      if (!entries.length) continue;
      const drillKind = BUCKET_DRILL_KINDS[key];
      html += `<div class="nm-card"><div class="nm-card-title"><span>${title}</span><span class="pill ${badge} mono">${entries.length}</span></div>` +
        `<div style="display:flex;flex-wrap:wrap;gap:6px;">` +
        entries.map(([name, obj]) => {
          const found = countKeys.find((ck) => Array.isArray(obj?.[ck]));
          const cnt = found ? obj[found].length : null;
          const lbl = `${name}${cnt !== null ? ` (${cnt}${unit})` : ''}`;
          return drillKind ? drillChip(drillKind, name, lbl, '', dev) : `<span class="pill mono">${escapeHtml(lbl)}</span>`;
        }).join('') + `</div></div>`;
    }
    return html;
  };

  const vrfCell = (vrf, dev) => (vrf && vrf !== 'default') ? drillChip('vrf', vrf, vrf, '', dev) : '<span class="mono muted">default</span>';
  const drillRow = (kind, name, dev, cells, extra = '') =>
    `<tr class="drill-row" data-drill-kind="${kind}" data-drill-name="${escapeHtml(name)}" data-drill-device="${escapeHtml(dev)}"${extra ? ` data-drill-extra="${escapeHtml(extra)}"` : ''} title="Click to inspect ${kind.replace(/_/g, ' ')} ${escapeHtml(name)}">${cells}</tr>`;
  const statusPill = (st) => {
    const s = String(st || 'up').toLowerCase();
    return pill(s, s === 'down' ? 'pill-err' : (s === 'degraded' || s === 'blocked') ? 'pill-warn' : 'pill-ok');
  };
  const copyText = async (text) => {
    if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(text); return; }
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
  };

  const renderNeutralDomainHtml = (neutral, domain, deviceName) => {
    const dev = deviceName || '';
    const data = neutral && neutral[domain];
    const hasSecrets = Boolean(neutral?.secrets && typeof neutral.secrets === 'object' && Object.keys(neutral.secrets).length);
    if ((!data || domainCount(neutral, domain) === 0) && !(domain === 'management' && hasSecrets)) {
      return `<div class="nm-empty">No <strong>${escapeHtml(domain)}</strong> configuration modeled on <span class="mono">${escapeHtml(dev || 'this device')}</span>.</div>`;
    }

    if (domain === 'system') {
      const handled = new Set(['hostname', 'device_role', 'ip_forwarding']);
      let html = renderKvCard('System Identity', kvEntriesFrom(data), '<span class="pill pill-accent">Ring 1</span>', dev);
      if (hasSecrets) html += renderSecretsInventoryHtml(neutral);
      if (neutral?.custom && !isEmptyVal(neutral.custom)) {
        html += renderKvCard('Custom Metadata', kvEntriesFrom(neutral.custom), '<span class="pill mono">custom</span>', dev);
      }
      html += renderRemainingKeysHtml(data, handled, dev);
      return html;
    }

    if (domain === 'vrfs') {
      return renderTable(['VRF', 'RD', 'Import RTs', 'Export RTs', 'Details'], Object.entries(data).map(([name, v]) => {
        const rd = v?.rd || v?.route_distinguisher || '—';
        const imp = Array.isArray(v?.import_route_targets) && v.import_route_targets.length ? renderStructuredValue(v.import_route_targets, { device: dev }) : '<span class="muted">—</span>';
        const exp = Array.isArray(v?.export_route_targets) && v.export_route_targets.length ? renderStructuredValue(v.export_route_targets, { device: dev }) : '<span class="muted">—</span>';
        const extra = v?.description || (v?.leak_policy ? 'leak-policy' : '—');
        return drillRow('vrf', name, dev, `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(rd)}</td><td>${imp}</td><td>${exp}</td><td class="muted">${escapeHtml(extra)}</td>`);
      }).join(''), 360);
    }

    if (domain === 'interfaces') {
      return renderTable(['Interface', 'Admin', 'VRF', 'IPv4 / IPv6', 'VLAN / Trunk', 'MTU', 'Policies & ACLs', 'Description'], Object.entries(data).map(([name, iface]) => {
        const stPill = iface?.enabled !== false ? '<span class="pill pill-ok">up</span>' : '<span class="pill pill-err">down</span>';
        const ips = [...(iface?.l3?.ipv4_addresses || []), ...(iface?.l3?.ipv6_addresses || [])].join(', ') || '—';
        const l2 = iface?.l2 || {};
        const voiceVlan = iface?.services?.voice_vlan ?? l2.voice_vlan;
        const vlanParts = [];
        if (l2.mode) vlanParts.push(`<span class="pill mono">${escapeHtml(l2.mode)}</span>`);
        if (l2.access_vlan) vlanParts.push(drillChip('vlan', String(l2.access_vlan), `vlan ${l2.access_vlan}`, '', dev));
        if (voiceVlan) vlanParts.push(drillChip('vlan', String(voiceVlan), `voice ${voiceVlan}`, '', dev));
        if (l2.native_vlan) vlanParts.push(drillChip('vlan', String(l2.native_vlan), `native ${l2.native_vlan}`, '', dev));
        if (Array.isArray(l2.allowed_vlans) && l2.allowed_vlans.length) {
          const ranges = compressVlanRanges(l2.allowed_vlans);
          const preview = ranges.slice(0, 2).map(formatVlanRange).join(', ') + (ranges.length > 2 ? ', …' : '');
          vlanParts.push(`<span class="pill mono" title="${escapeHtml(ranges.map(formatVlanRange).join(', '))}">allowed: ${escapeHtml(preview)} (${l2.allowed_vlans.length})</span>`);
        }
        const vlanCell = vlanParts.length ? `<div class="sv-chips">${vlanParts.join('')}</div>` : '<span class="muted">—</span>';
        const polChips = collectInterfacePolicies(iface, dev);
        const polCell = polChips.length ? `<div class="sv-chips">${polChips.join('')}</div>` : '<span class="muted">—</span>';
        return drillRow('interface', name, dev, `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td>${stPill}</td><td>${vrfCell(iface?.l3?.vrf, dev)}</td><td class="mono">${escapeHtml(ips)}</td><td>${vlanCell}</td><td class="mono">${escapeHtml(iface?.mtu ?? '—')}</td><td>${polCell}</td><td class="muted">${escapeHtml(iface?.description || '—')}</td>`);
      }).join(''), 400);
    }

    if (domain === 'routing') {
      const handled = new Set([
        'bgp_processes', 'ospf_processes', 'ospfv3_processes', 'isis_processes',
        'eigrp_processes', 'rip_processes', 'static_routes', 'bfd_profiles',
        'track_objects', 'multicast',
      ]);
      let html = '';
      (data.bgp_processes || []).forEach((p, pIdx) => {
        const nbrs = Array.isArray(p.neighbors) ? p.neighbors : Object.values(p.neighbors || {});
        const pgMap = p.peer_groups || {};
        const nbrTbl = nbrs.length ? renderTable(['Neighbor', 'Remote AS', 'Description', 'Policy / BFD / Auth'], nbrs.map((n, nIdx) => {
          const peerIp = n.peer_ip || n.ip || n.address || '—';
          const pgObj = n.peer_group ? pgMap[n.peer_group] : null;
          const auth = (n.md5_password || n.password || pgObj?.password) ? '<span class="secret-badge">🔒 REDACTED</span>' : '';
          const polChips = collectBgpNeighborPolicies(n, pgObj, dev);
          if (n.peer_group) polChips.unshift(drillChip('bgp_peer_group', n.peer_group, `pg: ${n.peer_group}`, '', dev, String(pIdx)));
          const bfdProf = n.bfd_profile || pgObj?.bfd_profile;
          if (bfdProf) polChips.push(drillChip('bfd_profile', bfdProf, `bfd: ${bfdProf}`, '', dev));
          const polCell = (polChips.length || auth) ? `<div class="sv-chips">${polChips.join('')}${auth}</div>` : '<span class="muted">—</span>';
          return drillRow('bgp_neighbor', peerIp, dev, `<td class="mono"><strong>${escapeHtml(peerIp)}</strong></td><td class="mono">${escapeHtml(n.remote_as ?? pgObj?.remote_as ?? '—')}</td><td class="muted">${escapeHtml(n.description || '—')}</td><td>${polCell}</td>`, `${pIdx}:${nIdx}`);
        }).join(''), 260, 'bgp-nbr-table') : '';
        html += `<div class="nm-card"><div class="nm-card-title"><span>BGP Process · AS ${escapeHtml(p.local_as)}</span><span class="pill pill-accent mono">${nbrs.length} neighbor(s)</span></div>` +
          kvGrid([['Router ID', p.router_id || '—'], ['VRF', p.vrf || 'default']], 'margin-bottom:8px;', dev) + nbrTbl + `</div>`;
      });
      (data.ospf_processes || []).forEach((o, oIdx) => {
        const areas = Array.isArray(o.areas) ? o.areas : Object.entries(o.areas || {});
        const badge = drillChip('ospf_process', String(o.process_id ?? oIdx), 'Inspect OSPF ↗', 'pill-ok', dev, String(oIdx));
        html += renderKvCard(`OSPF Process ${o.process_id ?? ''}`, [
          ['Router ID', o.router_id || '—'], ['VRF', o.vrf || 'default'],
          ['Areas', areas.length], ['Reference BW', o.reference_bandwidth_mbps ? `${o.reference_bandwidth_mbps} Mbps` : ''],
          ['BFD Profile', o.bfd_profile || ''],
        ], badge, dev);
      });
      (data.ospfv3_processes || []).forEach((o, oIdx) => {
        const areas = Array.isArray(o.areas) ? o.areas : Object.entries(o.areas || {});
        const ifaces = Object.keys(o.interfaces || {});
        const badge = drillChip('ospfv3_process', String(o.process_id ?? oIdx), 'Inspect OSPFv3 ↗', 'pill-ok', dev, String(oIdx));
        html += renderKvCard(`OSPFv3 Process ${o.process_id ?? ''}`, [
          ['Router ID', o.router_id || '—'], ['VRF', o.vrf || 'default'],
          ['Address Family', o.address_family || 'ipv6'], ['Areas', areas.length],
          ['Interfaces', ifaces.length], ['Passive Interfaces', o.passive_interfaces],
        ], badge, dev);
      });
      (data.isis_processes || []).forEach((is, iIdx) => {
        const badge = drillChip('isis_process', String(is.tag || is.name || iIdx), 'Inspect IS-IS ↗', 'pill-purple', dev, String(iIdx));
        html += renderKvCard(`IS-IS Process ${is.tag || is.name || ''}`, [
          ['NET', is.net || (is.nets && is.nets.join(', ')) || '—'], ['Level', is.level || '—'], ['VRF', is.vrf || 'default'],
          ['BFD Profile', is.bfd_profile || ''],
        ], badge, dev);
      });
      (data.eigrp_processes || []).forEach((eg, eIdx) => {
        const badge = drillChip('eigrp_process', String(eg.asn ?? eIdx), 'Inspect EIGRP ↗', 'pill-accent', dev, String(eIdx));
        html += renderKvCard(`EIGRP Process · AS ${eg.asn ?? ''}`, [
          ['Router ID', eg.router_id || '—'], ['VRF', eg.vrf || 'default'],
          ['Wide Metrics', eg.wide_metrics], ['Auto Summary', eg.auto_summary],
          ['Internal / External AD', `${eg.internal_ad ?? 90} / ${eg.external_ad ?? 170}`],
          ['Networks', eg.networks], ['Passive Interfaces', eg.passive_interfaces],
        ], badge, dev);
      });
      (data.rip_processes || []).forEach((rp, rIdx) => {
        const badge = drillChip('rip_process', String(rp.vrf || rIdx), 'Inspect RIP ↗', 'pill-warn', dev, String(rIdx));
        html += renderKvCard(`RIP Process (v${rp.version ?? 2})`, [
          ['VRF', rp.vrf || 'default'], ['Admin Distance', rp.admin_distance ?? '—'],
          ['Default Metric', rp.default_metric ?? '—'], ['Networks', rp.networks],
          ['Passive Interfaces', rp.passive_interfaces],
        ], badge, dev);
      });
      const statics = data.static_routes || [];
      if (statics.length) {
        html += `<div class="nm-card"><div class="nm-card-title"><span>Static Routes</span><span class="pill mono">${statics.length}</span></div>` +
          renderTable(['Prefix', 'Next-Hop / Interface', 'VRF', 'AD', 'Track'], statics.slice(0, 60).map((r) => {
            const nh = r.next_hop && typeof r.next_hop === 'object'
              ? [r.next_hop.type, r.next_hop.address, r.next_hop.interface, r.next_hop.vrf].filter(Boolean).join(' ')
              : (r.next_hop || r.next_hop_ip || r.next_hop_interface || '—');
            const trk = r.track_id !== undefined && r.track_id !== null
              ? drillChip('track_object', String(r.track_id), `Track ${r.track_id}`, '', dev) : '<span class="muted">—</span>';
            return `<tr><td class="mono">${escapeHtml(r.prefix || r.network || '—')}</td><td class="mono">${escapeHtml(nh)}</td><td>${vrfCell(r.vrf, dev)}</td><td class="mono">${escapeHtml(r.admin_distance ?? r.preference ?? '—')}</td><td>${trk}</td></tr>`;
          }).join(''), 200) + `</div>`;
      }
      const bfdEntries = Object.entries(data.bfd_profiles || {});
      if (bfdEntries.length) {
        html += `<div class="nm-card" data-testid="routing-bfd-profiles"><div class="nm-card-title"><span>BFD Profiles</span><span class="pill pill-accent mono">${bfdEntries.length}</span></div>` +
          renderTable(['Profile', 'Min TX (ms)', 'Min RX (ms)', 'Multiplier', 'Echo Mode', 'Auth'], bfdEntries.map(([name, prof]) => {
            const t = prof?.timers || {};
            const auth = prof?.authentication_key ? '<span class="secret-badge">🔒 REDACTED</span>' : '<span class="muted">—</span>';
            return drillRow('bfd_profile', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(t.desired_min_tx_ms ?? '—')}</td>` +
              `<td class="mono">${escapeHtml(t.required_min_rx_ms ?? '—')}</td><td class="mono">${escapeHtml(t.detect_multiplier ?? '—')}</td>` +
              `<td>${t.echo_mode ? '<span class="pill pill-ok">echo</span>' : '<span class="muted">off</span>'}</td><td>${auth}</td>`);
          }).join(''), 220) + `</div>`;
      }
      const trackEntries = Object.entries(data.track_objects || {});
      if (trackEntries.length) {
        html += `<div class="nm-card" data-testid="routing-track-objects"><div class="nm-card-title"><span>Track Objects (IP SLA / Object Tracking)</span><span class="pill pill-accent mono">${trackEntries.length}</span></div>` +
          renderTable(['Track ID', 'Kind / Target', 'Default State'], trackEntries.map(([id, obj]) => {
            const tid = String(obj?.id ?? id);
            return drillRow('track_object', tid, dev,
              `<td class="mono"><strong>${escapeHtml(tid)}</strong></td>` +
              `<td>${formatTrackKind(obj?.kind, dev)}</td>` +
              `<td>${obj?.default_up === false ? '<span class="pill pill-err">down</span>' : '<span class="pill pill-ok">up</span>'}</td>`);
          }).join(''), 220) + `</div>`;
      }
      if (data.multicast && !isEmptyVal(data.multicast)) {
        const mc = data.multicast;
        const mcHandled = new Set(['vrfs', 'interfaces', 'igmp_snooping_vlans', 'mbgp', 'mvpn_bgp', 'mpls', 'evpn']);
        let mcHtml = '';
        const mcVrfs = Object.entries(mc.vrfs || {});
        if (mcVrfs.length) {
          mcHtml += `<div class="nm-card"><div class="nm-card-title"><span>Multicast VRF Routing (PIM / RP / MSDP / MVPN)</span><span class="pill pill-accent mono">${mcVrfs.length}</span></div>` +
            renderTable(['VRF', 'IPv4 / IPv6', 'RPF / ECMP', 'SSM', 'Static RPs / Discovery', 'MSDP / MVPN'], mcVrfs.map(([vrfName, vc]) => {
              const rps = vc?.rp_config?.static_rps || [];
              const rpSummary = rps.length
                ? rps.map((r) => `${r.address || r.rp_address || '?'}${r.group_acl ? ` (${r.group_acl})` : ''}`).join(', ')
                : (vc?.rp_config?.bsr_candidate ? 'BSR' : (vc?.rp_config?.auto_rp_listener ? 'Auto-RP' : '—'));
              const msdpMvpn = [
                vc?.msdp && !isEmptyVal(vc.msdp) ? pill('MSDP', 'pill-purple') : '',
                vc?.mvpn && !isEmptyVal(vc.mvpn) ? pill('MVPN', 'pill-accent') : '',
              ].filter(Boolean).join(' ') || '<span class="muted">—</span>';
              return `<tr><td>${vrfCell(vrfName, dev)}</td>` +
                `<td>${vc?.enabled ? pill('IPv4', 'pill-ok') : ''}${vc?.ipv6_enabled ? ' ' + pill('IPv6', 'pill-ok') : (!vc?.enabled ? '<span class="muted">off</span>' : '')}</td>` +
                `<td class="mono">${escapeHtml([vc?.rpf_lookup_mode, vc?.multipath_mode].filter(Boolean).join(' / ') || '—')}</td>` +
                `<td>${vc?.ssm_enabled ? pill('SSM', 'pill-ok') : '<span class="muted">off</span>'}</td>` +
                `<td class="mono">${escapeHtml(rpSummary)}</td><td>${msdpMvpn}</td></tr>`;
            }).join(''), 240) + `</div>`;
        }
        const mcIfaces = Object.entries(mc.interfaces || {});
        if (mcIfaces.length) {
          mcHtml += `<div class="nm-card"><div class="nm-card-title"><span>PIM / IGMP Interfaces</span><span class="pill pill-accent mono">${mcIfaces.length}</span></div>` +
            renderTable(['Interface', 'PIM Mode (v4/v6)', 'DR Prio / Hello', 'BFD', 'IGMP', 'Boundary ACL'], mcIfaces.map(([ifName, ic]) => {
              const mode = [ic?.pim_mode, ic?.pim_v6_mode].filter(Boolean).join(' / ') || '—';
              const igmp = ic?.igmp_enabled ? pill(`v${ic.igmp_version || 2}`, 'pill-ok') : '<span class="muted">off</span>';
              const acl = ic?.boundary_acl ? drillChip('ipv4_acl', ic.boundary_acl, ic.boundary_acl, 'policy-chip-in', dev) : '<span class="muted">—</span>';
              return `<tr><td>${drillChip('interface', ifName, ifName, '', dev)}</td>` +
                `<td class="mono">${escapeHtml(mode)}</td>` +
                `<td class="mono">${escapeHtml(`${ic?.dr_priority ?? '—'} / ${ic?.hello_interval_secs ?? '—'}s`)}</td>` +
                `<td>${ic?.bfd_enabled ? pill('BFD', 'pill-ok') : '<span class="muted">—</span>'}</td>` +
                `<td>${igmp}</td><td>${acl}</td></tr>`;
            }).join(''), 240) + `</div>`;
        }
        const igmpVlans = Object.entries(mc.igmp_snooping_vlans || {});
        if (igmpVlans.length) {
          mcHtml += `<div class="nm-card"><div class="nm-card-title"><span>IGMP Snooping VLANs</span><span class="pill mono">${igmpVlans.length}</span></div>` +
            renderTable(['VLAN', 'Details'], igmpVlans.map(([vid, vcfg]) =>
              `<tr><td>${drillChip('vlan', vid, `VLAN ${vid}`, '', dev)}</td><td>${renderStructuredValue(vcfg, { device: dev })}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        if (mc.mpls && !isEmptyVal(mc.mpls)) {
          mcHtml += renderKvCard('MPLS Multicast / mLDP / BIER', kvEntriesFrom(mc.mpls), '<span class="pill pill-purple">BIER / mLDP</span>', dev);
        }
        if (mc.mbgp && !isEmptyVal(mc.mbgp)) mcHtml += renderKvCard('Multicast BGP (MBGP)', kvEntriesFrom(mc.mbgp), '', dev);
        if (mc.mvpn_bgp && !isEmptyVal(mc.mvpn_bgp)) mcHtml += renderKvCard('MVPN BGP', kvEntriesFrom(mc.mvpn_bgp), '', dev);
        if (mc.evpn && !isEmptyVal(mc.evpn)) mcHtml += renderKvCard('EVPN Multicast', kvEntriesFrom(mc.evpn), '', dev);
        mcHtml += renderRemainingKeysHtml(mc, mcHandled, dev);
        if (mcHtml) html += `<div data-testid="routing-multicast">${mcHtml}</div>`;
      }
      html += renderRemainingKeysHtml(data, handled, dev);
      return html || `<div class="nm-empty">No routing entries modeled.</div>`;
    }

    if (domain === 'policy') {
      const handled = new Set(['route_policies', 'prefix_lists', 'community_lists', 'as_path_lists', 'route_conditions']);
      const html = renderBuckets(data, [
        ['route_policies', 'Route Maps / Route Policies'], ['prefix_lists', 'Prefix Lists'],
        ['community_lists', 'Community Lists'], ['as_path_lists', 'AS-Path Lists'],
        ['route_conditions', 'Route Conditions'],
      ], '#', ['statements', 'terms', 'entries', 'rules'], '', dev) + renderRemainingKeysHtml(data, handled, dev);
      return html || `<div class="nm-empty">No route policies configured on this device.</div>`;
    }

    if (domain === 'switching') {
      const handled = new Set(['vlans', 'stp', 'mlag', 'transparent_bridges']);
      let html = '';
      const vlans = data.vlans ? Object.entries(data.vlans).sort(([a], [b]) => Number(a) - Number(b)) : [];
      if (vlans.length) {
        html += `<div class="nm-card"><div class="nm-card-title"><span>VLANs</span><span class="pill pill-accent mono">${vlans.length}</span></div>` +
          renderTable(['VLAN ID', 'Name', 'State', 'Associated Interfaces'], vlans.map(([id, v]) => {
            const assocBadges = formatVlanUsageBadges(collectVlanInterfaces(neutral, id));
            return drillRow('vlan', id, dev, `<td class="mono"><strong>${escapeHtml(id)}</strong></td><td class="mono">${escapeHtml(v?.name || '—')}</td><td><span class="pill pill-ok">${escapeHtml(v?.state || 'active')}</span></td><td>${assocBadges}</td>`);
          }).join(''), 260) + `</div>`;
      }
      if (data.stp) html += renderKvCard('Spanning Tree (STP)', kvEntriesFrom(data.stp), '<span class="pill pill-warn">STP</span>', dev);
      if (data.mlag) html += renderKvCard('MLAG / vPC', kvEntriesFrom(data.mlag), '<span class="pill pill-accent">MLAG</span>', dev);
      const bridges = data.transparent_bridges || [];
      if (bridges.length) {
        html += `<div class="nm-card" data-testid="switching-transparent-bridges"><div class="nm-card-title"><span>Transparent Bridges</span><span class="pill pill-purple mono">${bridges.length}</span></div>` +
          renderTable(['Name', 'Ingress Interface', 'Egress Interface', 'Inline ACL', 'VLAN Filter', 'DSCP / Fail-Open'], bridges.map((b) => {
            const ing = b.ingress_iface ? drillChip('interface', b.ingress_iface, b.ingress_iface, '', dev) : '<span class="muted">—</span>';
            const egr = b.egress_iface ? drillChip('interface', b.egress_iface, b.egress_iface, '', dev) : '<span class="muted">—</span>';
            const acl = b.inline_acl ? drillChip('ipv4_acl', b.inline_acl, b.inline_acl, 'policy-chip-in', dev) : '<span class="muted">—</span>';
            const vf = Array.isArray(b.vlan_filter) && b.vlan_filter.length ? renderVlanSetHtml(b.vlan_filter, dev) : '<span class="muted">all</span>';
            const extra = [
              b.rewrite_dscp !== undefined && b.rewrite_dscp !== null ? pill(`DSCP ${b.rewrite_dscp}`, 'mono') : '',
              b.fail_open ? pill('fail-open', 'pill-warn') : '',
            ].filter(Boolean).join(' ') || '<span class="muted">—</span>';
            return `<tr><td class="mono"><strong>${escapeHtml(b.name || '—')}</strong></td><td>${ing}</td><td>${egr}</td><td>${acl}</td><td>${vf}</td><td>${extra}</td></tr>`;
          }).join(''), 220) + `</div>`;
      }
      html += renderRemainingKeysHtml(data, handled, dev);
      return html || `<div class="nm-empty">No switching configuration modeled.</div>`;
    }

    if (domain === 'security') {
      const handled = new Set([
        'ipv4_acls', 'ipv6_acls', 'network_object_groups', 'service_object_groups',
        'security_zones', 'nat_pools', 'nat_rules', 'application_groups',
        'zone_policies', 'webfilter_profiles', 'firewall_sessions',
      ]);
      let html = renderBuckets(data, [
        ['ipv4_acls', 'IPv4 Access Control Lists', 'pill-accent'], ['ipv6_acls', 'IPv6 Access Control Lists', 'pill-accent'],
        ['network_object_groups', 'Network Object Groups', 'pill-purple'], ['service_object_groups', 'Service Object Groups', 'pill-purple'],
        ['security_zones', 'Security Zones', 'pill-purple'],
      ], 'Rule #', ['lines', 'rules', 'entries'], ' rules', dev);

      const natPools = Object.entries(data.nat_pools || {});
      if (natPools.length) {
        html += `<div class="nm-card" data-testid="security-nat-pools"><div class="nm-card-title"><span>NAT Pools</span><span class="pill pill-ok mono">${natPools.length}</span></div>` +
          renderTable(['Pool Name', 'Start IP', 'End IP', 'Prefix Len'], natPools.map(([name, np]) =>
            drillRow('nat_pool', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(np?.start_ip || '—')}</td>` +
              `<td class="mono">${escapeHtml(np?.end_ip || '—')}</td><td class="mono">${escapeHtml(np?.prefix_len !== undefined && np?.prefix_len !== null ? `/${np.prefix_len}` : '—')}</td>`)
          ).join(''), 220) + `</div>`;
      }
      const natRules = data.nat_rules || [];
      if (natRules.length) {
        html += `<div class="nm-card" data-testid="security-nat-rules"><div class="nm-card-title"><span>NAT Rules</span><span class="pill pill-ok mono">${natRules.length}</span></div>` +
          renderTable(['Rule', 'Direction / Kind', 'Match', 'Translation / Pool', 'Interface / VRF'], natRules.map((r, idx) => {
            const matchParts = [
              r.match_acl ? drillChip('ipv4_acl', r.match_acl, `acl: ${r.match_acl}`, 'policy-chip-in', dev) : '',
              r.match_route_map ? drillChip('route_policy', r.match_route_map, `rm: ${r.match_route_map}`, '', dev) : '',
              r.match_prefix ? `<span class="pill mono">${escapeHtml(r.match_prefix)}</span>` : '',
              r.match_port ? `<span class="pill mono">:${escapeHtml(r.match_port)}</span>` : '',
            ].filter(Boolean);
            const xlatParts = [
              r.pool_name ? drillChip('nat_pool', r.pool_name, `pool: ${r.pool_name}`, 'pill-ok', dev) : '',
              r.translated_prefix ? `<span class="pill mono">${escapeHtml(r.translated_prefix)}</span>` : '',
              r.translated_port ? `<span class="pill mono">:${escapeHtml(r.translated_port)}</span>` : '',
              r.overload ? pill('overload', 'pill-accent') : '',
            ].filter(Boolean);
            const ifVrf = [
              r.interface ? drillChip('interface', r.interface, r.interface, '', dev) : '',
              r.vrf ? vrfCell(r.vrf, dev) : '',
            ].filter(Boolean);
            return `<tr><td class="mono"><strong>${escapeHtml(r.name || `Rule #${idx + 1}`)}</strong></td>` +
              `<td class="mono">${escapeHtml([r.direction, r.kind].filter(Boolean).join(' · ') || '—')}</td>` +
              `<td><div class="sv-chips">${matchParts.join('') || '<span class="muted">—</span>'}</div></td>` +
              `<td><div class="sv-chips">${xlatParts.join('') || '<span class="muted">—</span>'}</div></td>` +
              `<td><div class="sv-chips">${ifVrf.join('') || '<span class="muted">—</span>'}</div></td></tr>`;
          }).join(''), 260) + `</div>`;
      }
      const appGroups = Object.entries(data.application_groups || {});
      const appGroupNames = new Set(appGroups.map(([k]) => k));
      if (appGroups.length) {
        html += `<div class="nm-card" data-testid="security-application-groups"><div class="nm-card-title"><span>Application Groups</span><span class="pill pill-purple mono">${appGroups.length}</span></div>` +
          renderTable(['Group Name', 'Members'], appGroups.map(([name, ag]) =>
            drillRow('app_group', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
              `<td>${renderStructuredValue(ag?.members || [], { device: dev })}</td>`)
          ).join(''), 220) + `</div>`;
      }
      const zpols = data.zone_policies || [];
      if (zpols.length) {
        html += `<div class="nm-card" data-testid="security-zone-policies"><div class="nm-card-title"><span>Zone Firewall Policies</span><span class="pill pill-warn mono">${zpols.length}</span></div>` +
          renderTable(['Policy', 'Zones (Src → Dst)', 'Action', 'Applications / Profiles', 'ACLs / Groups'], zpols.map((zp, idx) => {
            const act = String(zp.action || 'permit').toLowerCase();
            const actCls = act.includes('permit') || act.includes('accept') ? 'pill-ok' : 'pill-err';
            const zones = `${(zp.src_zones || []).join(', ') || 'any'} → ${(zp.dst_zones || []).join(', ') || 'any'}`;
            const apps = [
              ...(zp.applications || []).map((a) => appGroupNames.has(a) ? drillChip('app_group', a, a, 'pill-purple', dev) : `<span class="pill mono">${escapeHtml(a)}</span>`),
              zp.webfilter_profile ? drillChip('webfilter_profile', zp.webfilter_profile, `wf: ${zp.webfilter_profile}`, 'pill-warn', dev) : '',
            ].filter(Boolean);
            const refs = [
              ...(zp.src_object_groups || []).map((g) => drillChip('object_group', g, `src:${g}`, '', dev)),
              ...(zp.dst_object_groups || []).map((g) => drillChip('object_group', g, `dst:${g}`, '', dev)),
              ...(zp.match_ipv4_acls || []).map((a) => drillChip('ipv4_acl', a, a, 'policy-chip-in', dev)),
              ...(zp.match_ipv6_acls || []).map((a) => drillChip('ipv6_acl', a, a, 'policy-chip-in', dev)),
            ];
            return `<tr><td class="mono"><strong>${escapeHtml(zp.name || `Policy #${idx + 1}`)}</strong></td>` +
              `<td class="mono">${escapeHtml(zones)}</td>` +
              `<td><span class="pill ${actCls}">${escapeHtml(act.toUpperCase())}</span>${zp.enabled === false ? ' ' + pill('disabled', 'pill-err') : ''}</td>` +
              `<td><div class="sv-chips">${apps.join('') || '<span class="muted">any</span>'}</div></td>` +
              `<td><div class="sv-chips">${refs.join('') || '<span class="muted">—</span>'}</div></td></tr>`;
          }).join(''), 260) + `</div>`;
      }
      const wfEntries = Object.entries(data.webfilter_profiles || {});
      if (wfEntries.length) {
        html += `<div class="nm-card" data-testid="security-webfilter-profiles"><div class="nm-card-title"><span>Webfilter Profiles</span><span class="pill pill-warn mono">${wfEntries.length}</span></div>` +
          renderTable(['Profile', 'URL Filter ID', 'Entries'], wfEntries.map(([name, wf]) =>
            drillRow('webfilter_profile', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
              `<td class="mono">${escapeHtml(wf?.url_filter_id ?? '—')}</td>` +
              `<td class="mono">${escapeHtml((wf?.entries || []).length)} rule(s)</td>`)
          ).join(''), 220) + `</div>`;
      }
      if (data.firewall_sessions && !isEmptyVal(data.firewall_sessions)) {
        html += `<div data-testid="security-firewall-sessions">` +
          renderKvCard('Firewall Sessions', kvEntriesFrom(data.firewall_sessions), '<span class="pill pill-accent">Stateful</span>', dev) + `</div>`;
      }
      html += renderRemainingKeysHtml(data, handled, dev);
      return html || `<div class="nm-empty">No security / ACL / NAT policies modeled.</div>`;
    }

    if (domain === 'overlays') {
      const handled = new Set(['vxlan_vnis', 'local_evpn_type2_routes', 'mpls', 'srv6', 'sdwan_overlay', 'pbr_policies']);
      let html = '';
      const vnis = Object.entries(data.vxlan_vnis || {}).sort(([a], [b]) => Number(a) - Number(b));
      if (vnis.length) {
        html += `<div class="nm-card" data-testid="overlays-vxlan-vnis"><div class="nm-card-title"><span>VXLAN VNIs</span><span class="pill pill-purple mono">${vnis.length}</span></div>` +
          renderTable(['VNI', 'Type', 'VLAN', 'VRF', 'Multicast Group', 'Source Interface', 'Flood Peers'], vnis.map(([key, v]) => {
            const vniId = String(v?.vni ?? key);
            const typePill = v?.is_l3 ? '<span class="pill pill-accent mono">L3</span>' : '<span class="pill pill-purple mono">L2</span>';
            const vlanHtml = v?.vlan ? drillChip('vlan', String(v.vlan), `VLAN ${v.vlan}`, '', dev) : '<span class="muted">—</span>';
            const srcHtml = v?.source_interface ? drillChip('interface', v.source_interface, v.source_interface, '', dev) : (v?.vtep_ip ? `<span class="mono">${escapeHtml(v.vtep_ip)}</span>` : '<span class="muted">—</span>');
            const peers = Array.isArray(v?.flood_vteps) && v.flood_vteps.length ? renderStructuredValue(v.flood_vteps, { device: dev }) : '<span class="muted">—</span>';
            return drillRow('vxlan_vni', vniId, dev,
              `<td class="mono"><strong>${escapeHtml(vniId)}</strong></td><td>${typePill}</td><td>${vlanHtml}</td>` +
              `<td>${vrfCell(v?.vrf, dev)}</td><td class="mono">${escapeHtml(v?.multicast_group || '—')}</td><td>${srcHtml}</td><td>${peers}</td>`);
          }).join(''), 280) + `</div>`;
      }
      const evpnRoutes = data.local_evpn_type2_routes || [];
      if (evpnRoutes.length) {
        html += `<div class="nm-card" data-testid="overlays-evpn-type2"><div class="nm-card-title"><span>Local EVPN Type-2 Routes</span><span class="pill pill-purple mono">${evpnRoutes.length}</span></div>` +
          renderTable(['MAC', 'IP', 'VNI', 'VLAN', 'VRF', 'Next-Hop'], evpnRoutes.map((r) => {
            const vniKey = String(r.vni ?? '');
            const vniDef = data.vxlan_vnis?.[vniKey];
            const vlanHtml = vniDef?.vlan ? drillChip('vlan', String(vniDef.vlan), `VLAN ${vniDef.vlan}`, '', dev) : '<span class="muted">—</span>';
            const vrfHtml = vrfCell(r.vrf || vniDef?.vrf, dev);
            const nh = [r.vtep_ip, r.origin_node].filter(Boolean).join(' · ') || '—';
            return `<tr><td class="mono">${escapeHtml(r.mac || '—')}</td><td class="mono">${escapeHtml(r.ip || '—')}</td>` +
              `<td>${vniKey ? drillChip('vxlan_vni', vniKey, `VNI ${vniKey}`, '', dev) : '<span class="muted">—</span>'}</td>` +
              `<td>${vlanHtml}</td><td>${vrfHtml}</td><td class="mono">${escapeHtml(nh)}</td></tr>`;
          }).join(''), 240) + `</div>`;
      }
      if (data.mpls && !isEmptyVal(data.mpls)) {
        const m = data.mpls;
        const mHandled = new Set(['srgb', 'srlb', 'maximum_sid_depth', 'affinity_map', 'flex_algos', 'ldp', 'rsvp_tunnels', 'sr_policies', 'static_lsps', 'explicit_paths', 'sr_segment_lists', 'sr_odn_colors']);
        let mHtml = '';
        const srSummary = [
          ['SRGB', m.srgb ? `${m.srgb.start}–${m.srgb.end}` : ''],
          ['SRLB', m.srlb ? `${m.srlb.start}–${m.srlb.end}` : ''],
          ['Max SID Depth', m.maximum_sid_depth ?? ''],
          ['Affinity Map', !isEmptyVal(m.affinity_map) ? m.affinity_map : ''],
          ['Flex Algos', !isEmptyVal(m.flex_algos) ? m.flex_algos : ''],
        ];
        mHtml += renderKvCard('MPLS / SR-MPLS Global', srSummary, '<span class="pill pill-accent">SR-MPLS</span>', dev);
        if (m.ldp && !isEmptyVal(m.ldp)) {
          const ldp = m.ldp;
          mHtml += renderKvCard('MPLS LDP', [
            ['Enabled', ldp.enabled], ['Router ID', ldp.router_id || ''],
            ['Explicit Null', ldp.explicit_null], ['Label Range', ldp.label_range ? `${ldp.label_range.start}–${ldp.label_range.end}` : ''],
            ['IGP Sync Delay (s)', ldp.igp_sync_delay_secs ?? ''],
            ['Interfaces', ldp.interfaces], ['Targeted Peers', ldp.targeted_peers],
          ], '<span class="pill pill-ok">LDP</span>', dev);
        }
        if (Array.isArray(m.rsvp_tunnels) && m.rsvp_tunnels.length) {
          mHtml += `<div class="nm-card"><div class="nm-card-title"><span>RSVP-TE Tunnels</span><span class="pill pill-accent mono">${m.rsvp_tunnels.length}</span></div>` +
            renderTable(['Tunnel', 'Destination', 'Source Interface', 'Bandwidth (kbps)', 'Flags', 'State'], m.rsvp_tunnels.map((t) => {
              const src = t.source_interface ? drillChip('interface', t.source_interface, t.source_interface, '', dev) : '<span class="muted">—</span>';
              const flags = [t.cspf ? pill('CSPF', 'pill-ok') : '', t.fast_reroute ? pill('FRR', 'pill-accent') : '', t.autoroute_announce ? pill('Autoroute', 'pill-purple') : ''].filter(Boolean).join(' ') || '<span class="muted">—</span>';
              return `<tr><td class="mono"><strong>${escapeHtml(t.name || '—')}</strong></td><td class="mono">${escapeHtml(t.destination || '—')}</td>` +
                `<td>${src}</td><td class="mono">${escapeHtml(t.bandwidth_kbps ?? '—')}</td><td>${flags}</td>` +
                `<td>${t.enabled === false ? pill('down', 'pill-err') : pill('up', 'pill-ok')}</td></tr>`;
            }).join(''), 220) + `</div>`;
        }
        if (Array.isArray(m.sr_policies) && m.sr_policies.length) {
          mHtml += `<div class="nm-card"><div class="nm-card-title"><span>SR-TE Policies</span><span class="pill pill-purple mono">${m.sr_policies.length}</span></div>` +
            renderTable(['Policy', 'Color', 'Endpoint', 'Binding SID', 'Candidate Paths', 'Autoroute'], m.sr_policies.map((sp) =>
              `<tr><td class="mono"><strong>${escapeHtml(sp.name || '—')}</strong></td><td class="mono">${escapeHtml(sp.color ?? '—')}</td>` +
              `<td class="mono">${escapeHtml(sp.endpoint || '—')}</td><td class="mono">${escapeHtml(sp.binding_sid ?? '—')}</td>` +
              `<td class="mono">${escapeHtml((sp.candidate_paths || []).length)}</td><td>${sp.autoroute_announce ? pill('yes', 'pill-ok') : '<span class="muted">no</span>'}</td></tr>`
            ).join(''), 220) + `</div>`;
        }
        for (const [k, lbl] of [['static_lsps', 'Static MPLS LSPs'], ['explicit_paths', 'Explicit Paths'], ['sr_segment_lists', 'SR Segment Lists'], ['sr_odn_colors', 'SR ODN Templates']]) {
          if (!isEmptyVal(m[k])) mHtml += renderKvCard(lbl, [[k, m[k]]], '', dev);
        }
        mHtml += renderRemainingKeysHtml(m, mHandled, dev);
        if (mHtml) html += `<div data-testid="overlays-mpls">${mHtml}</div>`;
      }
      if (data.srv6 && !isEmptyVal(data.srv6)) {
        const s6 = data.srv6;
        const s6Handled = new Set(['enabled', 'encap_source_address', 'max_srh_sids', 'formats', 'locators', 'static_sids', 'te_policies', 'te_segment_lists', 'odn_colors']);
        let s6Html = renderKvCard('SRv6 Global', [
          ['Enabled', s6.enabled], ['Encap Source Address', s6.encap_source_address || ''],
          ['Max SRH SIDs', s6.max_srh_sids ?? ''], ['Formats', !isEmptyVal(s6.formats) ? s6.formats : ''],
        ], '<span class="pill pill-purple">SRv6</span>', dev);
        const locs = Object.entries(s6.locators || {});
        if (locs.length) {
          s6Html += `<div class="nm-card"><div class="nm-card-title"><span>SRv6 Locators</span><span class="pill pill-accent mono">${locs.length}</span></div>` +
            renderTable(['Locator', 'Prefix', 'Algorithm', 'Flags'], locs.map(([name, loc]) =>
              `<tr><td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(loc?.prefix || '—')}</td>` +
              `<td class="mono">${escapeHtml(loc?.algorithm ?? 0)}</td>` +
              `<td>${[loc?.anycast ? pill('anycast', 'pill-accent') : '', loc?.psp_usd ? pill('PSP/USD', 'pill-ok') : ''].filter(Boolean).join(' ') || '<span class="muted">—</span>'}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        const sids = s6.static_sids || [];
        if (sids.length) {
          s6Html += `<div class="nm-card"><div class="nm-card-title"><span>SRv6 Static SIDs</span><span class="pill pill-accent mono">${sids.length}</span></div>` +
            renderTable(['SID', 'Behavior', 'VRF', 'Egress Interface', 'Next-Hop'], sids.map((sd) =>
              `<tr><td class="mono"><strong>${escapeHtml(sd.sid || '—')}</strong></td><td class="mono">${escapeHtml(sd.behavior || '—')}</td>` +
              `<td>${vrfCell(sd.vrf, dev)}</td><td>${sd.egress_iface ? drillChip('interface', sd.egress_iface, sd.egress_iface, '', dev) : '<span class="muted">—</span>'}</td>` +
              `<td class="mono">${escapeHtml(sd.next_hop || '—')}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        const tePols = s6.te_policies || [];
        if (tePols.length) {
          s6Html += `<div class="nm-card"><div class="nm-card-title"><span>SRv6 TE Policies</span><span class="pill pill-purple mono">${tePols.length}</span></div>` +
            renderTable(['Policy', 'Color', 'Endpoint', 'Locator', 'Binding SID', 'Paths'], tePols.map((tp) =>
              `<tr><td class="mono"><strong>${escapeHtml(tp.name || '—')}</strong></td><td class="mono">${escapeHtml(tp.color ?? '—')}</td>` +
              `<td class="mono">${escapeHtml(tp.endpoint || '—')}</td><td class="mono">${escapeHtml(tp.locator || '—')}</td>` +
              `<td class="mono">${escapeHtml(tp.binding_sid || '—')}</td><td class="mono">${escapeHtml((tp.candidate_paths || []).length)}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        for (const [k, lbl] of [['te_segment_lists', 'SRv6 TE Segment Lists'], ['odn_colors', 'SRv6 ODN Templates']]) {
          if (!isEmptyVal(s6[k])) s6Html += renderKvCard(lbl, [[k, s6[k]]], '', dev);
        }
        s6Html += renderRemainingKeysHtml(s6, s6Handled, dev);
        html += `<div data-testid="overlays-srv6">${s6Html}</div>`;
      }
      if (data.sdwan_overlay && !isEmptyVal(data.sdwan_overlay)) {
        const sd = data.sdwan_overlay;
        const sdHandled = new Set(['site_id', 'system_ip', 'topology_mode', 'tunnel_colors', 'sla_classes', 'path_policies']);
        let sdHtml = renderKvCard('SD-WAN Overlay', [
          ['Site ID', sd.site_id ?? ''], ['System IP', sd.system_ip || ''],
          ['Topology Mode', sd.topology_mode || ''], ['Tunnel Colors', !isEmptyVal(sd.tunnel_colors) ? sd.tunnel_colors : ''],
          ['SLA Classes', !isEmptyVal(sd.sla_classes) ? sd.sla_classes : ''],
        ], '<span class="pill pill-ok">SD-WAN</span>', dev);
        const ppols = sd.path_policies || [];
        if (ppols.length) {
          sdHtml += `<div class="nm-card"><div class="nm-card-title"><span>SD-WAN Path Policies</span><span class="pill pill-accent mono">${ppols.length}</span></div>` +
            renderTable(['Policy', 'SLA Class', 'Match DSCP / Prefix', 'Preferred Colors', 'Backup Colors'], ppols.map((pp) =>
              `<tr><td class="mono"><strong>${escapeHtml(pp.name || '—')}</strong></td><td class="mono">${escapeHtml(pp.sla_class || '—')}</td>` +
              `<td class="mono">${escapeHtml([pp.match_dscp !== undefined && pp.match_dscp !== null ? `DSCP ${pp.match_dscp}` : '', pp.match_dst_prefix].filter(Boolean).join(' · ') || 'any')}</td>` +
              `<td>${renderStructuredValue(pp.preferred_colors || [], { device: dev })}</td>` +
              `<td>${renderStructuredValue(pp.backup_colors || [], { device: dev })}</td></tr>`
            ).join(''), 220) + `</div>`;
        }
        sdHtml += renderRemainingKeysHtml(sd, sdHandled, dev);
        html += `<div data-testid="overlays-sdwan">${sdHtml}</div>`;
      }
      const pbrEntries = Object.entries(data.pbr_policies || {});
      if (pbrEntries.length) {
        html += `<div class="nm-card" data-testid="overlays-pbr-policies"><div class="nm-card-title"><span>Policy-Based Routing (PBR) Policies</span><span class="pill pill-ok mono">${pbrEntries.length}</span></div>` +
          renderTable(['Policy Name', 'Rules', 'Match ACLs', 'Set Next-Hop / VRF'], pbrEntries.map(([name, pol]) => {
            const entries = pol?.entries || [];
            const acls = [...new Set(entries.map((e) => e.match_acl).filter(Boolean))]
              .map((a) => drillChip('ipv4_acl', a, a, 'policy-chip-in', dev));
            const actions = entries.map((e) => {
              if (e.drop) return pill('DROP', 'pill-err');
              const parts = [e.set_next_hop ? `<span class="pill mono">nh:${escapeHtml(e.set_next_hop)}</span>` : '', e.set_next_vrf ? drillChip('vrf', e.set_next_vrf, `vrf:${e.set_next_vrf}`, '', dev) : ''].filter(Boolean);
              return parts.join('');
            }).filter(Boolean);
            return drillRow('pbr_policy', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${entries.length}</td>` +
              `<td><div class="sv-chips">${acls.join('') || '<span class="muted">—</span>'}</div></td>` +
              `<td><div class="sv-chips">${actions.join('') || '<span class="muted">—</span>'}</div></td>`);
          }).join(''), 240) + `</div>`;
      }
      html += renderRemainingKeysHtml(data, handled, dev);
      return html || `<div class="nm-empty">No overlays / MPLS / SRv6 entries modeled.</div>`;
    }

    if (domain === 'services') {
      const handled = new Set(['virtual_servers', 'lb_pools', 'qos_policy_maps', 'qos_class_maps', 'nac_global_enabled', 'nac_user_roles']);
      let html = '';
      const vips = Object.entries(data.virtual_servers || {});
      if (vips.length) {
        html += `<div class="nm-card" data-testid="services-virtual-servers"><div class="nm-card-title"><span>Virtual Servers (VIPs)</span><span class="pill pill-accent mono">${vips.length}</span></div>` +
          renderTable(['Name', 'VIP:Port', 'Protocol', 'Pool', 'VRF', 'SNAT / ACL', 'Status'], vips.map(([name, vs]) => {
            const vipPort = vs?.vip ? `${vs.vip}${vs.vip_port ? `:${vs.vip_port}` : ''}` : '—';
            const poolHtml = vs?.pool_name ? drillChip('lb_pool', vs.pool_name, vs.pool_name, 'pill-ok', dev) : '<span class="muted">—</span>';
            const extras = [
              vs?.snat ? pill(`SNAT: ${vs.snat}`, 'mono') : '',
              vs?.source_filter_acl ? drillChip('ipv4_acl', vs.source_filter_acl, `acl: ${vs.source_filter_acl}`, 'policy-chip-in', dev) : '',
            ].filter(Boolean);
            return drillRow('virtual_server', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(vipPort)}</td>` +
              `<td class="mono">${escapeHtml(formatIpProto(vs?.protocol))}</td><td>${poolHtml}</td>` +
              `<td>${vrfCell(vs?.vrf, dev)}</td><td><div class="sv-chips">${extras.join('') || '<span class="muted">—</span>'}</div></td>` +
              `<td>${vs?.enabled === false ? pill('disabled', 'pill-err') : pill('enabled', 'pill-ok')}</td>`);
          }).join(''), 260) + `</div>`;
      }
      const pools = Object.entries(data.lb_pools || {});
      if (pools.length) {
        html += `<div class="nm-card" data-testid="services-lb-pools"><div class="nm-card-title"><span>Load Balancer Pools</span><span class="pill pill-ok mono">${pools.length}</span></div>` +
          renderTable(['Pool Name', 'Algorithm', 'Health Monitor', 'Members'], pools.map(([name, p]) => {
            const mems = (p?.members || []).map((m) => `<span class="pill${m.enabled === false ? ' pill-err' : ''} mono">${escapeHtml(m.address || '?')}${m.port ? `:${escapeHtml(m.port)}` : ''}</span>`);
            return drillRow('lb_pool', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(p?.algorithm || '—')}</td>` +
              `<td class="mono">${escapeHtml(p?.health_monitor || '—')}</td>` +
              `<td><div class="sv-chips">${mems.join('') || '<span class="muted">none</span>'}</div></td>`);
          }).join(''), 240) + `</div>`;
      }
      const qPols = Object.entries(data.qos_policy_maps || {});
      if (qPols.length) {
        html += `<div class="nm-card" data-testid="services-qos-policy-maps"><div class="nm-card-title"><span>QoS Policy-Maps</span><span class="pill pill-warn mono">${qPols.length}</span></div>` +
          renderTable(['Policy-Map', 'Class-Maps', 'Actions Summary'], qPols.map(([name, pm]) => {
            const classes = pm?.classes || [];
            const clsChips = classes.map((c) => drillChip('qos_class_map', c.class_name, c.class_name, 'policy-chip-qos', dev));
            const acts = classes.map((c) => formatQosActions(c, dev)).filter((x) => !x.includes('muted'));
            return drillRow('qos_policy_map', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
              `<td><div class="sv-chips">${clsChips.join('') || '<span class="muted">—</span>'}</div></td>` +
              `<td>${acts[0] || '<span class="muted">—</span>'}${acts.length > 1 ? ` <span class="muted" style="font-size:11px;">(+${acts.length - 1} more)</span>` : ''}</td>`);
          }).join(''), 260) + `</div>`;
      }
      const qCls = Object.entries(data.qos_class_maps || {});
      if (qCls.length) {
        html += `<div class="nm-card" data-testid="services-qos-class-maps"><div class="nm-card-title"><span>QoS Class-Maps</span><span class="pill pill-warn mono">${qCls.length}</span></div>` +
          renderTable(['Class-Map', 'Match Mode', 'Type', 'Clauses'], qCls.map(([name, cm]) => {
            const clauses = (cm?.clauses || []).slice(0, 6).map((cl) => formatQosClause(cl, dev));
            return drillRow('qos_class_map', name, dev,
              `<td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(cm?.match_mode || '—')}</td>` +
              `<td class="mono">${escapeHtml(cm?.class_type || '—')}</td>` +
              `<td><div class="sv-chips">${clauses.join('') || '<span class="muted">—</span>'}</div></td>`);
          }).join(''), 240) + `</div>`;
      }
      const nacRoles = Object.entries(data.nac_user_roles || {});
      if (data.nac_global_enabled !== undefined || nacRoles.length) {
        const nacBadge = data.nac_global_enabled ? '<span class="pill pill-ok">NAC Global: Enabled</span>' : '<span class="pill">NAC Global: Disabled</span>';
        const rolesTbl = nacRoles.length ? renderTable(['Role Name', 'VLAN', 'Policy', 'Reauth (s)', 'Cached Reauth (s)'], nacRoles.map(([name, nr]) =>
          drillRow('nac_user_role', name, dev,
            `<td class="mono"><strong>${escapeHtml(name)}</strong></td>` +
            `<td>${nr?.vlan_id ? drillChip('vlan', String(nr.vlan_id), `VLAN ${nr.vlan_id}`, '', dev) : '<span class="muted">—</span>'}</td>` +
            `<td class="mono">${escapeHtml(nr?.policy || '—')}</td>` +
            `<td class="mono">${escapeHtml(nr?.reauth_period_secs ?? '—')}</td>` +
            `<td class="mono">${escapeHtml(nr?.cached_reauth_period_secs ?? '—')}</td>`)
        ).join(''), 220) : '<div class="muted" style="font-size:12px;">No NAC user roles defined.</div>';
        html += `<div class="nm-card" data-testid="services-nac"><div class="nm-card-title"><span>Network Access Control (NAC / 802.1X)</span>${nacBadge}</div>${rolesTbl}</div>`;
      }
      html += renderRemainingKeysHtml(data, handled, dev);
      return html || `<div class="nm-empty">No services / VIP LB / QoS entries modeled.</div>`;
    }

    if (domain === 'management') {
      const handled = new Set(['identity', 'time_and_naming', 'aaa', 'access', 'observability', 'copp', 'pki']);
      let html = '';
      if (data?.identity && !isEmptyVal(data.identity)) {
        html += `<div data-testid="mgmt-identity">` +
          renderKvCard('Identity & Banners', kvEntriesFrom(data.identity), '<span class="pill pill-accent">Identity</span>', dev) + `</div>`;
      }
      if (data?.time_and_naming && !isEmptyVal(data.time_and_naming)) {
        const tn = data.time_and_naming;
        let tnHtml = '';
        const ntpServers = tn.ntp_servers || [];
        if (ntpServers.length) {
          tnHtml += `<div class="nm-card"><div class="nm-card-title"><span>NTP Servers</span><span class="pill pill-accent mono">${ntpServers.length}</span></div>` +
            renderTable(['Address', 'VRF', 'Source Interface', 'Prefer', 'Key ID'], ntpServers.map((s) =>
              `<tr><td class="mono"><strong>${escapeHtml(s.address || '—')}</strong></td><td>${vrfCell(s.vrf, dev)}</td>` +
              `<td>${s.source_iface ? drillChip('interface', s.source_iface, s.source_iface, '', dev) : '<span class="muted">—</span>'}</td>` +
              `<td>${s.prefer ? pill('prefer', 'pill-ok') : '<span class="muted">—</span>'}</td><td class="mono">${escapeHtml(s.key_id ?? '—')}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        const ntpMeta = [
          ['NTP Source Interface', tn.ntp_source_iface || ''],
          ['NTP Keys', tn.ntp_keys && Object.keys(tn.ntp_keys).length ? Object.keys(tn.ntp_keys).map((k) => `${k}: <REDACTED>`).join(', ') : ''],
          ['NTP Block Syntax', tn.ntp_block_syntax],
        ];
        tnHtml += renderKvCard('NTP Settings', ntpMeta, '', dev);
        const dnsServers = tn.dns_servers || [];
        if (dnsServers.length) {
          tnHtml += `<div class="nm-card"><div class="nm-card-title"><span>DNS Servers</span><span class="pill pill-accent mono">${dnsServers.length}</span></div>` +
            renderTable(['Address', 'VRF', 'Source Interface'], dnsServers.map((s) =>
              `<tr><td class="mono"><strong>${escapeHtml(s.address || '—')}</strong></td><td>${vrfCell(s.vrf, dev)}</td>` +
              `<td>${s.source_iface ? drillChip('interface', s.source_iface, s.source_iface, '', dev) : '<span class="muted">—</span>'}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        tnHtml += renderRemainingKeysHtml(tn, new Set(['ntp_servers', 'ntp_keys', 'ntp_source_iface', 'dns_servers', 'ntp_block_syntax']), dev);
        html += `<div data-testid="mgmt-time-naming">${tnHtml}</div>`;
      }
      if (data?.aaa && !isEmptyVal(data.aaa)) {
        const aaa = data.aaa;
        let aaaHtml = '';
        const users = Object.entries(aaa.local_users || {});
        if (users.length) {
          aaaHtml += `<div class="nm-card"><div class="nm-card-title"><span>Local Users</span><span class="pill pill-accent mono">${users.length}</span></div>` +
            renderTable(['Username', 'Role', 'Privilege', 'Credential', 'SSH Keys'], users.map(([uname, u]) =>
              `<tr><td class="mono"><strong>${escapeHtml(u?.username || uname)}</strong></td><td class="mono">${escapeHtml(u?.role || '—')}</td>` +
              `<td class="mono">${escapeHtml(u?.privilege ?? '—')}</td>` +
              `<td>${u?.secret ? '<span class="secret-badge">🔒 REDACTED</span>' : '<span class="muted">—</span>'}</td>` +
              `<td class="mono">${escapeHtml((u?.ssh_keys || []).length)}</td></tr>`
            ).join(''), 220) + `</div>`;
        }
        const sgs = Object.entries(aaa.server_groups || {});
        if (sgs.length) {
          aaaHtml += `<div class="nm-card"><div class="nm-card-title"><span>AAA Server Groups</span><span class="pill pill-purple mono">${sgs.length}</span></div>` +
            renderTable(['Group Name', 'Protocol', 'VRF', 'Source Interface', 'Servers'], sgs.map(([gname, g]) =>
              drillRow('aaa_server_group', gname, dev,
                `<td class="mono"><strong>${escapeHtml(gname)}</strong></td><td class="mono">${escapeHtml(g?.protocol || '—')}</td>` +
                `<td>${vrfCell(g?.vrf, dev)}</td><td>${g?.source_iface ? drillChip('interface', g.source_iface, g.source_iface, '', dev) : '<span class="muted">—</span>'}</td>` +
                `<td class="mono">${escapeHtml((g?.servers || []).length)}</td>`)
            ).join(''), 200) + `</div>`;
        }
        aaaHtml += renderKvCard('AAA Method Lists & Global Settings', [
          ['Login Lists', aaa.login_lists], ['Enable Lists', aaa.enable_lists],
          ['Authorization Lists', aaa.authorization_lists], ['Accounting Lists', aaa.accounting_lists],
          ['TACACS Timeout (s)', aaa.tacacs_timeout_secs ?? ''], ['TACACS Deadtime (m)', aaa.tacacs_deadtime_mins ?? ''],
          ['TACACS Global Key', aaa.tacacs_global_key ? '<REDACTED>' : ''],
          ['RADIUS Timeout (s)', aaa.radius_timeout_secs ?? ''], ['RADIUS Deadtime (m)', aaa.radius_deadtime_mins ?? ''],
          ['Password Policy', aaa.password_policy || ''],
        ], '', dev);
        aaaHtml += renderRemainingKeysHtml(aaa, new Set([
          'local_users', 'server_groups', 'login_lists', 'enable_lists', 'authorization_lists',
          'accounting_lists', 'tacacs_timeout_secs', 'tacacs_deadtime_mins', 'tacacs_global_key',
          'tacacs_global_key_type', 'radius_timeout_secs', 'radius_deadtime_mins', 'password_policy',
        ]), dev);
        html += `<div data-testid="mgmt-aaa">${aaaHtml}</div>`;
      }
      if (data?.access && !isEmptyVal(data.access)) {
        const acc = data.access;
        let accHtml = '';
        if (acc.ssh && !isEmptyVal(acc.ssh)) accHtml += renderKvCard('SSH Service', kvEntriesFrom(acc.ssh), '<span class="pill pill-ok">SSH</span>', dev);
        const apis = acc.apis || [];
        if (apis.length) {
          accHtml += `<div class="nm-card"><div class="nm-card-title"><span>Management APIs (HTTP / HTTPS / eAPI / RESTCONF / NETCONF)</span><span class="pill pill-accent mono">${apis.length}</span></div>` +
            renderTable(['API', 'State', 'Port', 'VRF', 'TLS Profile', 'ACL'], apis.map((a) =>
              `<tr><td class="mono"><strong>${escapeHtml(a.kind || '—')}</strong></td>` +
              `<td>${a.enabled === false ? pill('disabled', 'pill-err') : pill('enabled', 'pill-ok')}</td>` +
              `<td class="mono">${escapeHtml(a.port ?? '—')}</td><td>${vrfCell(a.vrf, dev)}</td>` +
              `<td class="mono">${escapeHtml(a.tls_profile || '—')}</td>` +
              `<td>${a.acl ? drillChip('ipv4_acl', a.acl, a.acl, 'policy-chip-in', dev) : '<span class="muted">—</span>'}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        const lines = [...(acc.vty_lines || []), ...(acc.console ? [acc.console] : [])];
        if (lines.length) {
          accHtml += `<div class="nm-card"><div class="nm-card-title"><span>VTY & Console Lines</span><span class="pill mono">${lines.length}</span></div>` +
            renderTable(['Line', 'Transport In', 'ACL In (v4/v6)', 'VRF', 'Login Auth', 'Exec Timeout (s)'], lines.map((l) => {
              const acls = [
                l.acl_in_v4 ? drillChip('ipv4_acl', l.acl_in_v4, l.acl_in_v4, 'policy-chip-in', dev) : '',
                l.acl_in_v6 ? drillChip('ipv6_acl', l.acl_in_v6, l.acl_in_v6, 'policy-chip-in', dev) : '',
              ].filter(Boolean);
              return `<tr><td class="mono"><strong>${escapeHtml(l.name || 'console')}</strong></td>` +
                `<td>${renderStructuredValue(l.transport_input || [], { device: dev })}</td>` +
                `<td><div class="sv-chips">${acls.join('') || '<span class="muted">—</span>'}</div></td>` +
                `<td>${vrfCell(l.vrf, dev)}</td><td class="mono">${escapeHtml(l.login_authentication || '—')}</td>` +
                `<td class="mono">${escapeHtml(l.exec_timeout_secs ?? '—')}</td></tr>`;
            }).join(''), 200) + `</div>`;
        }
        accHtml += renderKvCard('Legacy Access Modes', [
          ['Telnet Listen Mode', acc.telnet_listen_mode || ''],
          ['Web Listen Mode', acc.web_listen_mode || ''],
          ['Web SSL', acc.web_ssl],
        ], '', dev);
        accHtml += renderRemainingKeysHtml(acc, new Set(['ssh', 'apis', 'vty_lines', 'console', 'telnet_listen_mode', 'web_listen_mode', 'web_ssl']), dev);
        html += `<div data-testid="mgmt-access">${accHtml}</div>`;
      }
      if (data?.observability && !isEmptyVal(data.observability)) {
        const obs = data.observability;
        let obsHtml = '';
        const syslogs = obs.syslog_hosts || [];
        if (syslogs.length || obs.syslog_buffer_bytes || obs.syslog_source_iface) {
          obsHtml += `<div class="nm-card"><div class="nm-card-title"><span>Syslog</span><span class="pill pill-accent mono">${syslogs.length} host(s)</span></div>` +
            kvGrid([['Buffer Bytes', obs.syslog_buffer_bytes ?? ''], ['Source Interface', obs.syslog_source_iface || '']], 'margin-bottom:6px;', dev) +
            (syslogs.length ? renderTable(['Host', 'VRF', 'Transport / Port', 'Facility / Severity', 'Source Interface'], syslogs.map((s) =>
              `<tr><td class="mono"><strong>${escapeHtml(s.host || '—')}</strong></td><td>${vrfCell(s.vrf, dev)}</td>` +
              `<td class="mono">${escapeHtml([s.transport, s.port].filter(Boolean).join(':') || '—')}</td>` +
              `<td class="mono">${escapeHtml([s.facility, s.min_severity].filter(Boolean).join(' / ') || '—')}</td>` +
              `<td>${s.source_iface ? drillChip('interface', s.source_iface, s.source_iface, '', dev) : '<span class="muted">—</span>'}</td></tr>`
            ).join(''), 200) : '') + `</div>`;
        }
        if (obs.snmp && !isEmptyVal(obs.snmp)) {
          const snmp = obs.snmp;
          const comms = (snmp.communities || []).map((c) => `<span class="secret-badge">🔒 REDACTED</span>${c?.access ? ` <span class="pill mono">${escapeHtml(c.access)}</span>` : ''}${c?.acl ? ' ' + drillChip('ipv4_acl', c.acl, c.acl, 'policy-chip-in', dev) : ''}`);
          const v3u = (snmp.v3_users || []).map((u) => `<span class="pill mono">${escapeHtml(u?.username || u?.name || 'user')}</span> <span class="secret-badge">🔒 REDACTED</span>`);
          obsHtml += `<div class="nm-card"><div class="nm-card-title"><span>SNMP</span><span class="secret-badge">🔒 Redacted</span></div>` +
            kvGrid([
              ['Contact', snmp.contact || ''], ['Location', snmp.location || ''],
              ['VRF', snmp.vrf || ''], ['Source Interface', snmp.source_iface || ''],
              ['v3 Enabled', snmp.v3_enabled], ['v3 Only', snmp.v3_only],
              ['Engine ID', snmp.engine_id || ''], ['Trap Hosts', snmp.trap_hosts],
              ['v3 Groups', snmp.v3_groups], ['v3 Views', snmp.v3_views],
            ], '', dev) +
            (comms.length ? `<div style="margin-top:6px;"><span class="kv-key">Communities:</span> <div class="sv-chips" style="margin-top:3px;">${comms.join(' ')}</div></div>` : '') +
            (v3u.length ? `<div style="margin-top:6px;"><span class="kv-key">SNMPv3 Users:</span> <div class="sv-chips" style="margin-top:3px;">${v3u.join(' ')}</div></div>` : '') +
            `</div>`;
        }
        const flows = obs.flow_exporters || [];
        if (flows.length) {
          obsHtml += `<div class="nm-card"><div class="nm-card-title"><span>Flow Exporters (sFlow / NetFlow / IPFIX)</span><span class="pill pill-purple mono">${flows.length}</span></div>` +
            renderTable(['Name', 'Protocol', 'Destination:Port', 'VRF', 'Source Interface', 'Sampling Rate'], flows.map((f) =>
              `<tr><td class="mono"><strong>${escapeHtml(f.name || '—')}</strong></td><td><span class="pill mono">${escapeHtml(f.protocol || '—')}</span></td>` +
              `<td class="mono">${escapeHtml(`${f.destination || '—'}${f.port ? `:${f.port}` : ''}`)}</td><td>${vrfCell(f.vrf, dev)}</td>` +
              `<td>${f.source_iface ? drillChip('interface', f.source_iface, f.source_iface, '', dev) : '<span class="muted">—</span>'}</td>` +
              `<td class="mono">${escapeHtml(f.sampling_rate ? `1:${f.sampling_rate}` : '—')}</td></tr>`
            ).join(''), 200) + `</div>`;
        }
        if (!isEmptyVal(obs.telemetry_subscriptions) || !isEmptyVal(obs.telemetry_sensor_groups) || !isEmptyVal(obs.telemetry_destination_groups)) {
          obsHtml += renderKvCard('gNMI / Streaming Telemetry', [
            ['Subscriptions', obs.telemetry_subscriptions],
            ['Sensor Groups', obs.telemetry_sensor_groups],
            ['Destination Groups', obs.telemetry_destination_groups],
          ], '<span class="pill pill-accent">gNMI</span>', dev);
        }
        obsHtml += renderRemainingKeysHtml(obs, new Set([
          'syslog_hosts', 'syslog_buffer_bytes', 'syslog_source_iface', 'snmp', 'flow_exporters',
          'telemetry_subscriptions', 'telemetry_sensor_groups', 'telemetry_destination_groups',
        ]), dev);
        html += `<div data-testid="mgmt-observability">${obsHtml}</div>`;
      }
      if (data?.copp && !isEmptyVal(data.copp)) {
        html += `<div data-testid="mgmt-copp">` +
          renderKvCard('Control Plane Policing (CoPP)', kvEntriesFrom(data.copp), '<span class="pill pill-warn">CoPP</span>', dev) + `</div>`;
      }
      if (data?.pki && !isEmptyVal(data.pki)) {
        const pki = data.pki;
        let pkiHtml = renderKvCard('PKI & TLS Profiles', [
          ['Trustpoints', pki.trustpoints], ['SSL/TLS Profiles', pki.ssl_profiles], ['Applications', pki.applications],
        ], '<span class="pill pill-purple">PKI</span>', dev);
        pkiHtml += renderRemainingKeysHtml(pki, new Set(['trustpoints', 'ssl_profiles', 'applications']), dev);
        html += `<div data-testid="mgmt-pki">${pkiHtml}</div>`;
      }
      if (hasSecrets) html += renderSecretsInventoryHtml(neutral);
      html += renderRemainingKeysHtml(data, handled, dev);
      return html || `<div class="nm-empty">No management plane entries modeled.</div>`;
    }

    const cards = Object.entries(data).map(([k, v]) => {
      if (isEmptyVal(v)) return '';
      const subEntries = (typeof v === 'object' && !Array.isArray(v))
        ? Object.entries(v).map(([sk, sv]) => [sk.replace(/_/g, ' '), sv])
        : [[k.replace(/_/g, ' '), v]];
      return renderKvCard(k.replace(/_/g, ' ').toUpperCase(), subEntries, '', dev);
    }).filter(Boolean).join('');
    return cards || `<div class="nm-empty">No ${escapeHtml(domain)} entries modeled.</div>`;
  };

  const formatDomainRaw = (neutral, dom, device) =>
    neutral[dom] !== undefined ? JSON.stringify(neutral[dom], null, 2) : `{ /* no '${dom}' configuration on ${device} */ }`;

  const mountNeutralModelExplorer = (containerEl, deviceModel, initialDomain) => {
    if (!containerEl || !deviceModel) return;
    const neutral = deviceModel.neutral || {};
    let activeDom = initialDomain || 'interfaces';
    if (domainCount(neutral, activeDom) === 0) {
      activeDom = DOMAIN_DEFS.find(([slug]) => domainCount(neutral, slug) > 0)?.[0] || activeDom;
    }
    const renderInto = (dom) => {
      activeDom = dom;
      containerEl.innerHTML =
        `<div class="nm-tabs" style="margin-bottom:12px;">` +
        DOMAIN_DEFS.map(([slug, label]) => {
          const cnt = domainCount(neutral, slug);
          return `<button type="button" class="nm-tab${slug === activeDom ? ' active' : ''}" data-nm-modal-tab="${slug}">${escapeHtml(label)} <span class="${cnt > 0 ? 'pill pill-accent mono' : 'pill mono'}" style="padding:1px 6px;font-size:10px;">${cnt}</span></button>`;
        }).join('') + `</div>` +
        `<div>${renderNeutralDomainHtml(neutral, activeDom, deviceModel.device)}</div>` +
        renderDormantStructuresHtml(neutral, deviceModel.device) +
        rawJsonToggle(activeDom, formatDomainRaw(neutral, activeDom, deviceModel.device), 280, 12) +
        (deviceModel.residual_lines?.length
          ? `<details style="margin-top:10px;"><summary class="muted" style="cursor:pointer;font-size:12px;font-weight:600;">ResidualConfig (${deviceModel.residual_lines.length} unmodeled lines)</summary><pre style="max-height:200px;margin-top:6px;">${escapeHtml(deviceModel.residual_lines.join('\n'))}</pre></details>`
          : '');
      $$('[data-nm-modal-tab]', containerEl).forEach((btn) =>
        btn.addEventListener('click', () => renderInto(btn.getAttribute('data-nm-modal-tab') || 'interfaces'))
      );
    };
    renderInto(activeDom);
  };

  // Wire 3-Pane Provenance Explorer instant domain tab switching
  const explorerHost = $('explorer-neutral-host');
  if (explorerHost && initialDeviceModel) {
    const rawPre = $('explorer-raw-json-pre');
    const rawSummary = $('explorer-raw-json-summary');
    const hiddenDomInput = $('explorer-domain-input');
    const activateExplorerDomain = (slug, pushUrl) => {
      const neutral = initialDeviceModel.neutral || {};
      explorerHost.setAttribute('data-active-domain', slug);
      explorerHost.innerHTML = renderNeutralDomainHtml(neutral, slug, initialDeviceModel.device);
      if (rawSummary) rawSummary.textContent = `Raw JSON: ${slug}`;
      if (rawPre) rawPre.textContent = formatDomainRaw(neutral, slug, initialDeviceModel.device);
      if (hiddenDomInput) hiddenDomInput.value = slug;
      $$('#explorer-domain-tabs [data-domain-tab]').forEach((tabEl) => {
        const isAct = tabEl.getAttribute('data-domain-tab') === slug;
        tabEl.classList.toggle('active', isAct);
        tabEl.setAttribute('aria-selected', String(isAct));
      });
      if (pushUrl && window.history?.replaceState) {
        const url = new URL(window.location.href);
        url.searchParams.set('domain', slug);
        window.history.replaceState({}, '', url.toString());
      }
    };
    activateExplorerDomain(explorerHost.getAttribute('data-active-domain') || meta.domain || 'interfaces', false);
    $$('#explorer-domain-tabs [data-domain-tab]').forEach((tabEl) => {
      tabEl.addEventListener('click', (ev) => {
        ev.preventDefault();
        const slug = tabEl.getAttribute('data-domain-tab');
        if (slug) activateExplorerDomain(slug, true);
      });
    });
  }

  const bindModal = (modal, closeId, onClose = () => modal?.classList.remove('is-open')) => {
    if (closeId) $(closeId)?.addEventListener('click', onClose);
    modal?.addEventListener('click', (ev) => { if (ev.target === modal) onClose(); });
    return onClose;
  };

  const bindFilterPills = (root, attr, onSelect) => {
    $$(`[${attr}]`, root).forEach((btn) => {
      btn.addEventListener('click', () => {
        $$(`[${attr}]`, root).forEach((b) => b.classList.toggle('active', b === btn));
        onSelect(btn.getAttribute(attr) || 'all');
      });
    });
  };

  const modelModal = $('studio-model-modal');
  const modelModalTitle = $('model-modal-title');
  const modelModalSub = $('model-modal-sub');
  const modelModalBody = $('model-modal-body');
  const closeModelModal = bindModal(modelModal, 'model-modal-close');

  // Unified Click-to-Dive-Deeper Drill-Down Modal with Breadcrumb History
  const drillModal = $('studio-drill-modal');
  const drillCrumbs = $('drill-breadcrumbs');
  const drillTitle = $('drill-title');
  const drillSub = $('drill-sub');
  const drillBack = $('drill-back');
  const drillBody = $('drill-body');
  let drillHistory = [];
  const closeDrillModal = bindModal(drillModal, 'drill-close', () => {
    drillHistory = [];
    drillModal?.classList.remove('is-open');
  });

  const resolveDeviceModel = async (deviceName) => {
    const target = deviceName || initialDeviceModel?.device || selectedNodeId || '';
    if (!target) return initialDeviceModel || null;
    if (initialDeviceModel && initialDeviceModel.device === target) return initialDeviceModel;
    return await fetchDeviceModel(target);
  };

  const lookupPolicyDefinition = (neutral, kind, name) => {
    const pol = neutral?.policy || {};
    const sec = neutral?.security || {};
    const ov = neutral?.overlays || {};
    const svc = neutral?.services || {};
    const mapByKind = {
      route_policy: [pol.route_policies, 'Route Policy'],
      prefix_list: [pol.prefix_lists, 'Prefix List'],
      community_list: [pol.community_lists, 'Community List'],
      as_path_list: [pol.as_path_lists, 'AS-Path List'],
      route_condition: [pol.route_conditions, 'Route Condition'],
      ipv4_acl: [sec.ipv4_acls, 'IPv4 ACL'],
      ipv6_acl: [sec.ipv6_acls, 'IPv6 ACL'],
      pbr_policy: [ov.pbr_policies || pol.route_policies, 'PBR Policy'],
      qos_policy: [svc.qos_class_maps || svc.qos_policy_maps, 'QoS Policy'],
      object_group: [sec.network_object_groups?.[name] ? sec.network_object_groups : sec.service_object_groups, 'Object Group'],
    };
    const pair = mapByKind[kind];
    if (pair && pair[0] && pair[0][name]) return { def: pair[0][name], kindLabel: pair[1] };
    // Fallback cross-search across policy/security buckets
    for (const [bucket, lbl] of [
      [pol.route_policies, 'Route Policy'], [pol.prefix_lists, 'Prefix List'],
      [sec.ipv4_acls, 'IPv4 ACL'], [sec.ipv6_acls, 'IPv6 ACL'],
      [pol.community_lists, 'Community List'], [pol.as_path_lists, 'AS-Path List'],
      [ov.pbr_policies, 'PBR Policy'], [svc.qos_class_maps, 'QoS Class-Map'],
    ]) {
      if (bucket && bucket[name]) return { def: bucket[name], kindLabel: lbl };
    }
    return { def: null, kindLabel: pair ? pair[1] : kind.replace(/_/g, ' ') };
  };

  const renderPolicyStatementsHtml = (def, kind, dev) => {
    const rows = def.statements || def.lines || def.entries || def.clauses || def.terms || def.rules;
    let html = '';
    const metaEntries = Object.entries(def).filter(([k, v]) =>
      !['statements', 'lines', 'entries', 'clauses', 'terms', 'rules', 'name'].includes(k) && v !== null && v !== undefined && v !== ''
    );
    if (metaEntries.length) html += renderKvCard('Definition Metadata', metaEntries.map(([k, v]) => [k.replace(/_/g, ' '), v]), '', dev);
    if (Array.isArray(rows) && rows.length) {
      html += `<div class="nm-card"><div class="nm-card-title"><span>Rules / Statements</span><span class="pill pill-accent mono">${rows.length}</span></div>` +
        `<div class="sv-list">` + rows.map((st, idx) => {
          const seq = st.sequence ?? st.seq ?? st.line_number ?? (idx + 1);
          const action = String(st.action || st.disposition || '').toLowerCase();
          const actCls = action.includes('permit') || action.includes('accept') ? 'pill-ok' : action.includes('deny') || action.includes('drop') || action.includes('reject') ? 'pill-err' : 'pill-accent';
          const headBadges = [
            `<span class="pill mono">#${escapeHtml(seq)}</span>`,
            action ? `<span class="pill ${actCls}">${escapeHtml(action.toUpperCase())}</span>` : '',
            st.name ? `<span class="mono"><strong>${escapeHtml(st.name)}</strong></span>` : '',
            st.remark ? `<span class="muted">! ${escapeHtml(st.remark)}</span>` : '',
          ].filter(Boolean).join('');
          const rest = Object.entries(st).filter(([k, v]) =>
            !['sequence', 'seq', 'line_number', 'action', 'disposition', 'name', 'remark', 'source_line'].includes(k) &&
            v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length)
          );
          return `<div class="sv-item"><div class="sv-item-head">${headBadges}</div>` +
            (rest.length ? `<div class="sv-kv">${rest.map(([k, v]) => `<span class="kv-key">${escapeHtml(k.replace(/_/g, ' '))}</span><span class="kv-val">${renderStructuredValue(v, { key: k, device: dev })}</span>`).join('')}</div>` : '') +
            (st.source_line ? `<div class="sv-source-line mono">${formatRedacted(st.source_line)}</div>` : '') +
            `</div>`;
        }).join('') + `</div></div>`;
    } else if (!metaEntries.length) {
      html += renderStructuredValue(def, { device: dev });
    }
    return html + rawJsonToggle(kind, def, 240, 10);
  };

  const renderDrillContent = async (entry) => {
    if (!drillBody || !drillTitle || !drillSub) return;
    const { kind, name, extra } = entry;
    const dev = entry.device || initialDeviceModel?.device || selectedNodeId || '';
    if (drillCrumbs) {
      drillCrumbs.innerHTML = drillHistory.map((h, i) =>
        (i > 0 ? '<span>›</span>' : '') +
        (i === drillHistory.length - 1
          ? `<span class="mono" style="color:var(--text);font-weight:600;">${escapeHtml(h.label || h.name)}</span>`
          : `<button type="button" class="drill-crumb mono" data-crumb-idx="${i}">${escapeHtml(h.label || h.name)}</button>`)
      ).join('');
      $$('[data-crumb-idx]', drillCrumbs).forEach((b) => b.addEventListener('click', () => {
        const idx = Number(b.getAttribute('data-crumb-idx'));
        if (!Number.isNaN(idx) && idx < drillHistory.length) {
          drillHistory = drillHistory.slice(0, idx + 1);
          renderDrillContent(drillHistory[drillHistory.length - 1]);
        }
      }));
    }
    if (drillBack) drillBack.style.display = drillHistory.length > 1 ? '' : 'none';

    if (kind === 'device') {
      if (graph?.nodes?.some((n) => n.id === name)) {
        closeDrillModal();
        focusNode(name);
        openDeviceInspector(name);
        return;
      }
      const model = await fetchDeviceModel(name);
      if (model && modelModal && modelModalBody) {
        closeDrillModal();
        if (modelModalTitle) modelModalTitle.textContent = `${name} — Full Neutral Model`;
        if (modelModalSub) modelModalSub.innerHTML = pill(`Epistemic: ${model.epistemic_verdict || 'proven'}`, 'pill-accent');
        mountNeutralModelExplorer(modelModalBody, model, 'interfaces');
        modelModal.classList.add('is-open');
        return;
      }
      window.location.href = `/?snapshot=${enc(meta.snapshot || '')}&tab=explorer&device=${enc(name)}`;
      return;
    }

    drillTitle.textContent = name;
    drillSub.innerHTML = `${pill(kind.replace(/_/g, ' '), 'pill-accent')}${dev ? ' ' + drillChip('device', dev, dev, '', dev) : ''}`;
    drillBody.innerHTML = '<div class="muted" style="font-size:12px;">Loading detail...</div>';
    drillModal?.classList.add('is-open');

    const model = await resolveDeviceModel(dev);
    const neutral = model?.neutral || {};
    const activeDev = model?.device || dev;

    if (['route_policy', 'prefix_list', 'community_list', 'as_path_list', 'route_condition', 'ipv4_acl', 'ipv6_acl', 'object_group'].includes(kind)) {
      const { def, kindLabel } = lookupPolicyDefinition(neutral, kind, name);
      drillSub.innerHTML = `${pill(kindLabel, 'pill-accent')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!def) {
        drillBody.innerHTML = `<div class="nm-card"><div class="nm-card-title"><span>Reference Not Defined</span><span class="pill policy-undef">⚠ Undefined reference</span></div>` +
          `<p class="muted" style="margin:0;font-size:12.5px;">Referenced ${escapeHtml(kindLabel)} <strong class="mono">${escapeHtml(name)}</strong> was not found in <span class="mono">${escapeHtml(activeDev || 'this device')}</span>'s NeutralConfig model.</p></div>`;
      } else {
        drillBody.innerHTML = renderPolicyStatementsHtml(def, kind, activeDev);
      }
      return;
    }

    if (kind === 'pbr_policy') {
      const def = neutral?.overlays?.pbr_policies?.[name] || neutral?.policy?.route_policies?.[name];
      drillTitle.textContent = `PBR Policy ${name}`;
      drillSub.innerHTML = `${pill('PBR Policy', 'pill-ok')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!def) {
        drillBody.innerHTML = `<div class="nm-card"><div class="nm-card-title"><span>Reference Not Defined</span><span class="pill policy-undef">⚠ Undefined reference</span></div><p class="muted" style="margin:0;font-size:12.5px;">PBR policy <strong class="mono">${escapeHtml(name)}</strong> not found.</p></div>`;
        return;
      }
      const entries = def.entries || [];
      const tbl = entries.length ? `<div class="nm-card"><div class="nm-card-title"><span>PBR Rules</span><span class="pill pill-accent mono">${entries.length}</span></div>` +
        renderTable(['Seq', 'Match ACL', 'Set Next-Hop', 'Set Next-VRF', 'Action'], entries.map((e, i) =>
          `<tr><td class="mono">${escapeHtml(e.sequence ?? (i + 1))}</td>` +
          `<td>${e.match_acl ? drillChip('ipv4_acl', e.match_acl, e.match_acl, 'policy-chip-in', activeDev) : '<span class="muted">any</span>'}</td>` +
          `<td class="mono">${escapeHtml(e.set_next_hop || '—')}</td>` +
          `<td>${e.set_next_vrf ? drillChip('vrf', e.set_next_vrf, e.set_next_vrf, '', activeDev) : '<span class="muted">—</span>'}</td>` +
          `<td>${e.drop ? pill('DROP', 'pill-err') : pill('FORWARD', 'pill-ok')}</td></tr>`
        ).join(''), 280) + `</div>` : renderPolicyStatementsHtml(def, kind, activeDev);
      drillBody.innerHTML = tbl + rawJsonToggle('pbr_policy', def, 220, 10);
      return;
    }

    if (kind === 'lb_pool') {
      const pool = neutral?.services?.lb_pools?.[name];
      drillTitle.textContent = `LB Pool ${name}`;
      drillSub.innerHTML = `${pill('Load Balancer Pool', 'pill-ok')} ${pool?.algorithm ? pill(pool.algorithm, 'mono') : ''} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!pool) { drillBody.innerHTML = `<div class="nm-empty">LB Pool <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const members = pool.members || [];
      const memTbl = members.length ? `<div class="nm-card"><div class="nm-card-title"><span>Backend Members</span><span class="pill pill-accent mono">${members.length}</span></div>` +
        renderTable(['Address', 'Port', 'Weight', 'Track', 'State'], members.map((m) =>
          `<tr><td class="mono"><strong>${escapeHtml(m.address || '—')}</strong></td><td class="mono">${escapeHtml(m.port ?? '—')}</td>` +
          `<td class="mono">${escapeHtml(m.weight ?? 1)}</td>` +
          `<td>${m.track_id !== undefined && m.track_id !== null ? drillChip('track_object', String(m.track_id), `Track ${m.track_id}`, '', activeDev) : '<span class="muted">—</span>'}</td>` +
          `<td>${m.enabled === false ? pill('disabled', 'pill-err') : pill('enabled', 'pill-ok')}</td></tr>`
        ).join(''), 260) + `</div>` : '';
      const refVips = Object.entries(neutral?.services?.virtual_servers || {})
        .filter(([, vs]) => vs?.pool_name === name)
        .map(([vn]) => drillChip('virtual_server', vn, vn, '', activeDev));
      drillBody.innerHTML = renderKvCard('Pool Configuration', [
        ['Algorithm', pool.algorithm || '—'], ['Health Monitor', pool.health_monitor || '—'],
      ], '', activeDev) + memTbl + chipsCard('Referencing Virtual Servers', refVips) + rawJsonToggle('lb_pool', pool, 220, 10);
      return;
    }

    if (kind === 'nat_pool') {
      const np = neutral?.security?.nat_pools?.[name];
      drillTitle.textContent = `NAT Pool ${name}`;
      drillSub.innerHTML = `${pill('NAT Pool', 'pill-ok')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!np) { drillBody.innerHTML = `<div class="nm-empty">NAT Pool <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const refs = (neutral?.security?.nat_rules || []).filter((r) => r.pool_name === name);
      drillBody.innerHTML = renderKvCard('NAT Pool Range', kvEntriesFrom(np, new Set(['name'])), '', activeDev) +
        (refs.length ? renderKvCard(`Referencing NAT Rules (${refs.length})`, [['rules', refs]], '', activeDev) : '') +
        rawJsonToggle('nat_pool', np, 220, 10);
      return;
    }

    if (kind === 'app_group') {
      const ag = neutral?.security?.application_groups?.[name];
      drillTitle.textContent = `Application Group ${name}`;
      drillSub.innerHTML = `${pill('Application Group', 'pill-purple')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!ag) { drillBody.innerHTML = `<div class="nm-empty">Application Group <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const refPols = (neutral?.security?.zone_policies || [])
        .filter((zp) => (zp.applications || []).includes(name))
        .map((zp, i) => `<span class="pill mono">${escapeHtml(zp.name || `Policy #${i + 1}`)}</span>`);
      drillBody.innerHTML = renderKvCard('Members', [['members', ag.members || []]], '', activeDev) +
        chipsCard('Referencing Zone Policies', refPols, 'pill-warn') +
        rawJsonToggle('app_group', ag, 220, 10);
      return;
    }

    if (kind === 'bfd_profile') {
      const prof = neutral?.routing?.bfd_profiles?.[name];
      drillTitle.textContent = `BFD Profile ${name}`;
      drillSub.innerHTML = `${pill('BFD Profile', 'pill-accent')} ${prof?.authentication_key ? '<span class="secret-badge">🔒 REDACTED</span>' : ''} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!prof) { drillBody.innerHTML = `<div class="nm-empty">BFD Profile <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const t = prof.timers || {};
      drillBody.innerHTML = renderKvCard('BFD Timers & Auth', [
        ['Desired Min TX (ms)', t.desired_min_tx_ms ?? '—'],
        ['Required Min RX (ms)', t.required_min_rx_ms ?? '—'],
        ['Detect Multiplier', t.detect_multiplier ?? '—'],
        ['Echo Mode', t.echo_mode],
        ['Authentication', prof.authentication_key ? '<REDACTED>' : ''],
      ], '', activeDev) + rawJsonToggle('bfd_profile', { ...prof, authentication_key: prof.authentication_key ? '<REDACTED>' : undefined }, 220, 10);
      return;
    }

    if (kind === 'track_object') {
      const obj = neutral?.routing?.track_objects?.[name] || Object.values(neutral?.routing?.track_objects || {}).find((t) => String(t?.id) === String(name));
      drillTitle.textContent = `Track Object #${name}`;
      drillSub.innerHTML = `${pill('Track Object', 'pill-accent')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!obj) { drillBody.innerHTML = `<div class="nm-empty">Track Object <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      drillBody.innerHTML = `<div class="nm-card"><div class="nm-card-title"><span>Target</span>${obj.default_up === false ? pill('default down', 'pill-err') : pill('default up', 'pill-ok')}</div>${formatTrackKind(obj.kind, activeDev)}</div>` +
        renderKvCard('Track Attributes', kvEntriesFrom(obj), '', activeDev) +
        rawJsonToggle('track_object', obj, 220, 10);
      return;
    }

    if (kind === 'vxlan_vni') {
      const v = neutral?.overlays?.vxlan_vnis?.[name];
      drillTitle.textContent = `VXLAN VNI ${name}`;
      drillSub.innerHTML = `${v?.is_l3 ? pill('L3 VNI', 'pill-accent') : pill('L2 VNI', 'pill-purple')} ${v?.vlan ? drillChip('vlan', String(v.vlan), `VLAN ${v.vlan}`, '', activeDev) : ''} ${v?.vrf ? drillChip('vrf', v.vrf, `VRF ${v.vrf}`, '', activeDev) : ''} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!v) { drillBody.innerHTML = `<div class="nm-empty">VXLAN VNI <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const evpn = (neutral?.overlays?.local_evpn_type2_routes || []).filter((r) => String(r.vni) === String(name));
      const evpnTbl = evpn.length ? `<div class="nm-card"><div class="nm-card-title"><span>Local EVPN Type-2 Routes</span><span class="pill pill-purple mono">${evpn.length}</span></div>` +
        renderTable(['MAC', 'IP', 'VTEP IP', 'Origin'], evpn.map((r) =>
          `<tr><td class="mono">${escapeHtml(r.mac || '—')}</td><td class="mono">${escapeHtml(r.ip || '—')}</td><td class="mono">${escapeHtml(r.vtep_ip || '—')}</td><td class="mono">${escapeHtml(r.origin_node || '—')}</td></tr>`
        ).join(''), 200) + `</div>` : '';
      drillBody.innerHTML = renderKvCard('VNI Configuration', kvEntriesFrom(v), '', activeDev) + evpnTbl + rawJsonToggle('vxlan_vni', v, 220, 10);
      return;
    }

    if (kind === 'qos_class_map') {
      const cm = neutral?.services?.qos_class_maps?.[name];
      drillTitle.textContent = `QoS Class-Map ${name}`;
      drillSub.innerHTML = `${pill('QoS Class-Map', 'pill-warn')} ${cm?.match_mode ? pill(cm.match_mode, 'mono') : ''} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!cm) { drillBody.innerHTML = `<div class="nm-empty">QoS Class-Map <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const clauses = cm.clauses || [];
      const clauseHtml = clauses.length
        ? `<div class="nm-card"><div class="nm-card-title"><span>Match Clauses</span><span class="pill pill-accent mono">${clauses.length}</span></div><div class="sv-chips">${clauses.map((cl) => formatQosClause(cl, activeDev)).join('')}</div></div>`
        : '';
      const refPms = Object.entries(neutral?.services?.qos_policy_maps || {})
        .filter(([, pm]) => (pm?.classes || []).some((c) => c.class_name === name))
        .map(([pn]) => drillChip('qos_policy_map', pn, pn, 'policy-chip-qos', activeDev));
      drillBody.innerHTML = renderKvCard('Class-Map Metadata', [
        ['Match Mode', cm.match_mode || '—'], ['Class Type', cm.class_type || '—'], ['Description', cm.description || ''],
      ], '', activeDev) + clauseHtml + chipsCard('Referencing Policy-Maps', refPms, 'pill-warn') + rawJsonToggle('qos_class_map', cm, 220, 10);
      return;
    }

    if (kind === 'qos_policy_map' || kind === 'qos_policy') {
      const pm = neutral?.services?.qos_policy_maps?.[name];
      if (!pm && neutral?.services?.qos_class_maps?.[name]) {
        return renderDrillContent({ ...entry, kind: 'qos_class_map' });
      }
      drillTitle.textContent = `QoS Policy-Map ${name}`;
      drillSub.innerHTML = `${pill('QoS Policy-Map', 'pill-warn')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      if (!pm) { drillBody.innerHTML = `<div class="nm-empty">QoS Policy-Map <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const classes = pm.classes || [];
      const clsTbl = classes.length ? `<div class="nm-card"><div class="nm-card-title"><span>Policy Classes & Actions</span><span class="pill pill-warn mono">${classes.length}</span></div>` +
        renderTable(['Class-Map', 'Shaping / Policing / Queueing Actions'], classes.map((c) =>
          `<tr><td>${drillChip('qos_class_map', c.class_name, c.class_name, 'policy-chip-qos', activeDev)}</td><td>${formatQosActions(c, activeDev)}</td></tr>`
        ).join(''), 280) + `</div>` : '';
      drillBody.innerHTML = clsTbl + rawJsonToggle('qos_policy_map', pm, 220, 10);
      return;
    }

    if (['security_zone', 'webfilter_profile', 'virtual_server', 'nac_user_role'].includes(kind)) {
      const lookup = {
        security_zone: [neutral?.security?.security_zones?.[name], 'Security Zone'],
        webfilter_profile: [neutral?.security?.webfilter_profiles?.[name], 'Webfilter Profile'],
        virtual_server: [neutral?.services?.virtual_servers?.[name], 'Virtual Server'],
        nac_user_role: [neutral?.services?.nac_user_roles?.[name], 'NAC User Role'],
      }[kind];
      const [obj, lbl] = lookup;
      drillTitle.textContent = `${lbl} ${name}`;
      drillSub.innerHTML = `${pill(lbl, 'pill-accent')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      drillBody.innerHTML = obj
        ? renderKvCard(`${lbl} Details`, kvEntriesFrom(obj, new Set(['name'])), '', activeDev) + rawJsonToggle(kind, obj, 220, 10)
        : `<div class="nm-empty">${escapeHtml(lbl)} <span class="mono">${escapeHtml(name)}</span> not defined.</div>`;
      return;
    }

    if (['ospfv3_process', 'eigrp_process', 'rip_process'].includes(kind)) {
      const list = kind === 'ospfv3_process' ? neutral?.routing?.ospfv3_processes
        : kind === 'eigrp_process' ? neutral?.routing?.eigrp_processes : neutral?.routing?.rip_processes;
      const obj = (list || [])[Number(extra)] || (list || [])[0];
      const lbl = kind === 'ospfv3_process' ? 'OSPFv3' : kind === 'eigrp_process' ? 'EIGRP' : 'RIP';
      drillTitle.textContent = `${lbl} Process ${name}`;
      drillBody.innerHTML = obj
        ? renderKvCard(`${lbl} Process Details`, kvEntriesFrom(obj), '', activeDev) + rawJsonToggle(kind, obj, 220, 10)
        : `<div class="nm-empty">${lbl} process not found.</div>`;
      return;
    }

    if (kind === 'bgp_neighbor') {
      const procs = neutral?.routing?.bgp_processes || [];
      let proc = null, nbr = null;
      if (extra && extra.includes(':')) {
        const [pi, ni] = extra.split(':').map(Number);
        proc = procs[pi];
        const list = Array.isArray(proc?.neighbors) ? proc.neighbors : Object.values(proc?.neighbors || {});
        nbr = list[ni];
      }
      if (!nbr) {
        for (const p of procs) {
          const list = Array.isArray(p.neighbors) ? p.neighbors : Object.values(p.neighbors || {});
          const found = list.find((n) => (n.peer_ip || n.ip || n.address) === name);
          if (found) { proc = p; nbr = found; break; }
        }
      }
      if (!nbr) { drillBody.innerHTML = `<div class="nm-empty">BGP neighbor <span class="mono">${escapeHtml(name)}</span> not found.</div>`; return; }
      const pgObj = nbr.peer_group ? proc?.peer_groups?.[nbr.peer_group] : null;
      const polChips = collectBgpNeighborPolicies(nbr, pgObj, activeDev);
      const auth = (nbr.md5_password || nbr.password || pgObj?.password) ? '<span class="secret-badge">🔒 REDACTED</span>' : '';
      const peerMatch = graph?.nodes?.find((gn) => gn.id !== activeDev && String(gn.metadata?.iface_summary || '').includes(name));
      drillTitle.textContent = `BGP Neighbor ${name}`;
      drillSub.innerHTML = [
        pill(`AS ${nbr.remote_as ?? pgObj?.remote_as ?? '?'}`, 'pill-accent mono'),
        proc?.vrf ? drillChip('vrf', proc.vrf, `VRF ${proc.vrf}`, '', activeDev) : pill('VRF default', 'mono'),
        auth,
        peerMatch ? drillChip('device', peerMatch.id, `Jump to ${peerMatch.id} ↗`, 'pill-ok', peerMatch.id) : '',
      ].filter(Boolean).join(' ');
      const rows = kvEntriesFrom(nbr, new Set(['peer_ip', 'password', 'md5_password']));
      drillBody.innerHTML = chipsCard('Applied Policies', polChips) +
        renderKvCard('Neighbor Attributes', rows, '', activeDev) +
        rawJsonToggle('bgp_neighbor', nbr, 220, 10);
      return;
    }

    if (kind === 'bgp_peer_group') {
      const procs = neutral?.routing?.bgp_processes || [];
      let proc = procs[Number(extra)] || procs.find((p) => p.peer_groups?.[name]);
      const pg = proc?.peer_groups?.[name];
      if (!pg) { drillBody.innerHTML = `<div class="nm-empty">Peer group <span class="mono">${escapeHtml(name)}</span> not defined.</div>`; return; }
      const members = (Array.isArray(proc.neighbors) ? proc.neighbors : Object.values(proc.neighbors || {})).filter((n) => n.peer_group === name);
      drillTitle.textContent = `BGP Peer Group ${name}`;
      drillBody.innerHTML = renderKvCard('Peer Group Settings', kvEntriesFrom(pg), '', activeDev) +
        chipsCard('Member Neighbors', members.map((m) => drillChip('bgp_neighbor', m.peer_ip || m.ip || '', m.peer_ip || m.ip || '', '', activeDev)), '');
      return;
    }

    if (kind === 'interface') {
      const iface = neutral?.interfaces?.[name];
      if (!iface) { drillBody.innerHTML = `<div class="nm-empty">Interface <span class="mono">${escapeHtml(name)}</span> not found on <span class="mono">${escapeHtml(activeDev)}</span>.</div>`; return; }
      const up = iface.enabled !== false;
      const polChips = collectInterfacePolicies(iface, activeDev);
      drillTitle.textContent = `Interface ${name}`;
      drillSub.innerHTML = `${up ? pill('up', 'pill-ok') : pill('down', 'pill-err')} ${iface.l3?.vrf ? drillChip('vrf', iface.l3.vrf, `VRF ${iface.l3.vrf}`, '', activeDev) : pill('VRF default', 'mono')} ${activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : ''}`;
      drillBody.innerHTML = chipsCard('Applied Policies & ACLs', polChips) +
        renderKvCard('Interface Configuration', kvEntriesFrom(iface, new Set(['name'])), '', activeDev) +
        rawJsonToggle('interface', iface, 220, 10);
      return;
    }

    if (kind === 'vrf') {
      const def = neutral?.vrfs?.[name];
      const memberIfaces = Object.entries(neutral?.interfaces || {})
        .filter(([, i]) => i?.l3?.vrf === name)
        .map(([n]) => drillChip('interface', n, n, '', activeDev));
      drillTitle.textContent = `VRF ${name}`;
      drillBody.innerHTML =
        (def ? renderKvCard('VRF Definition', kvEntriesFrom(def), '', activeDev) : `<div class="nm-empty">VRF <span class="mono">${escapeHtml(name)}</span> has no explicit VRF stanza.</div>`) +
        chipsCard('Member Interfaces', memberIfaces);
      return;
    }

    if (kind === 'vlan') {
      const def = neutral?.switching?.vlans?.[name];
      const stpPrio = neutral?.switching?.stp?.vlan_priorities?.[name];
      const assoc = collectVlanInterfaces(neutral, name);
      drillTitle.textContent = def?.name ? `VLAN ${name} — ${def.name}` : `VLAN ${name}`;
      drillSub.innerHTML = [
        pill(def?.state || 'active', 'pill-ok'),
        pill(`${assoc.totalUnique} interface${assoc.totalUnique === 1 ? '' : 's'}`, 'pill-accent mono'),
        stpPrio !== undefined ? pill(`STP Priority ${stpPrio}`, Number(stpPrio) <= 4096 ? 'pill-ok mono' : 'pill-warn mono') : '',
        activeDev ? drillChip('device', activeDev, activeDev, '', activeDev) : '',
      ].filter(Boolean).join(' ');
      drillBody.innerHTML =
        (def ? renderKvCard('VLAN Definition', kvEntriesFrom(def), '', activeDev) : '') +
        renderVlanAssociatedInterfacesHtml(neutral, name, activeDev);
      return;
    }

    if (kind === 'ospf_process' || kind === 'isis_process' || kind === 'aaa_server_group') {
      const isAaa = kind === 'aaa_server_group';
      const obj = isAaa
        ? neutral?.management?.aaa?.server_groups?.[name]
        : ((kind === 'ospf_process' ? neutral?.routing?.ospf_processes : neutral?.routing?.isis_processes) || [])[Number(extra)] || ((kind === 'ospf_process' ? neutral?.routing?.ospf_processes : neutral?.routing?.isis_processes) || [])[0];
      drillTitle.textContent = isAaa ? `AAA Server Group ${name}` : `${kind === 'ospf_process' ? 'OSPF' : 'IS-IS'} Process ${name}`;
      drillBody.innerHTML = obj
        ? renderKvCard(isAaa ? 'Server Group Details' : 'Process Details', kvEntriesFrom(obj), '', activeDev)
        : `<div class="nm-empty">${isAaa ? 'AAA server group' : 'Process'} not found.</div>`;
      return;
    }

    drillBody.innerHTML = `<div class="nm-empty">No detail view available for ${escapeHtml(kind)}:${escapeHtml(name)}.</div>`;
  };

  const openDrillDown = (entry, reset = false) => {
    if (reset || !drillModal?.classList.contains('is-open')) drillHistory = [entry];
    else drillHistory.push(entry);
    renderDrillContent(entry);
  };

  drillBack?.addEventListener('click', () => {
    if (drillHistory.length > 1) {
      drillHistory.pop();
      renderDrillContent(drillHistory[drillHistory.length - 1]);
    }
  });

  // Delegated click handler for all clickable chips & drill-down rows across the entire Studio UI
  document.addEventListener('click', (ev) => {
    const chip = ev.target.closest('button[data-drill-kind], a[data-drill-kind]');
    if (chip) {
      ev.preventDefault();
      ev.stopPropagation();
      openDrillDown({
        kind: chip.getAttribute('data-drill-kind') || '',
        name: chip.getAttribute('data-drill-name') || '',
        device: chip.getAttribute('data-drill-device') || '',
        extra: chip.getAttribute('data-drill-extra') || '',
        label: chip.textContent?.trim() || chip.getAttribute('data-drill-name') || '',
      }, !drillModal?.classList.contains('is-open'));
      return;
    }
    const row = ev.target.closest('tr[data-drill-kind]');
    if (row && !ev.target.closest('button, a, input')) {
      openDrillDown({
        kind: row.getAttribute('data-drill-kind') || '',
        name: row.getAttribute('data-drill-name') || '',
        device: row.getAttribute('data-drill-device') || '',
        extra: row.getAttribute('data-drill-extra') || '',
        label: row.getAttribute('data-drill-name') || '',
      }, !drillModal?.classList.contains('is-open'));
    }
  });

  // Clean URL submission for Topology Projection form (preserves all regex, cohort, group_by, mgmt & CoI params)
  const topoProjectionForm = $('topo-projection-form');
  if (topoProjectionForm) {
    const initialNodeRegex = (topoProjectionForm.querySelector('[name="node_regex"]')?.value || '').trim();
    const initialCohortRegex = (topoProjectionForm.querySelector('[name="cohort_regex"]')?.value || '').trim();
    const clearStaleExpandCohort = () => {
      const ecInput = topoProjectionForm.querySelector('[name="expand_cohort"]');
      if (ecInput) ecInput.value = '';
    };
    topoProjectionForm.querySelector('[name="node_regex"]')?.addEventListener('input', (ev) => {
      if ((ev.currentTarget.value || '').trim() !== initialNodeRegex) clearStaleExpandCohort();
    });
    topoProjectionForm.querySelector('[name="cohort_regex"]')?.addEventListener('input', (ev) => {
      if ((ev.currentTarget.value || '').trim() !== initialCohortRegex) clearStaleExpandCohort();
    });
    const submitProjectionForm = () => {
      if (typeof topoProjectionForm.requestSubmit === 'function') {
        topoProjectionForm.requestSubmit();
      } else {
        topoProjectionForm.submit();
      }
    };
    for (const sel of ['select[name="group_by"]', 'input[name="fold"]', 'input[name="expand_all"]']) {
      topoProjectionForm.querySelector(sel)?.addEventListener('change', submitProjectionForm);
    }
    topoProjectionForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const form = ev.currentTarget;
      const params = new URLSearchParams();
      const snap = form.querySelector('[name="snapshot"]')?.value || meta.snapshot || '';
      const lens = form.querySelector('[name="lens"]')?.value || meta.lens || 'l3_routing';
      const groupBy = form.querySelector('[name="group_by"]')?.value || '';
      const includeMgmt = form.querySelector('[name="include_mgmt"]')?.value || '';
      const foldChecked = Boolean(form.querySelector('[name="fold"]')?.checked);
      const expandAllChecked = Boolean(form.querySelector('[name="expand_all"]')?.checked);
      const nodeRegex = (form.querySelector('[name="node_regex"]')?.value || '').trim();
      const cohortRegex = (form.querySelector('[name="cohort_regex"]')?.value || '').trim();
      const expandCohortRaw = (form.querySelector('[name="expand_cohort"]')?.value || '').trim();
      const regexChanged = nodeRegex !== initialNodeRegex || cohortRegex !== initialCohortRegex;
      const expandCohort = regexChanged ? '' : expandCohortRaw;
      const coiVal = (form.querySelector('[name="coi"]')?.value || '').trim();
      const hopsVal = form.querySelector('[name="coi_hops"]')?.value || '2';
      if (snap) params.set('snapshot', snap);
      params.set('tab', 'topology');
      params.set('lens', lens);
      if (groupBy) params.set('group_by', groupBy);
      if (includeMgmt === 'true') params.set('include_mgmt', 'true');
      params.set('fold', String(foldChecked));
      if (expandAllChecked) params.set('expand_all', 'true');
      if (nodeRegex) params.set('node_regex', nodeRegex);
      if (cohortRegex) params.set('cohort_regex', cohortRegex);
      if (expandCohort && !expandAllChecked && !coiVal) {
        params.set('expand_cohort', expandCohort);
      }
      if (coiVal) {
        params.set('coi', coiVal);
        params.set('coi_hops', hopsVal);
      }
      window.location.href = `/?${params.toString()}`;
    });
  }

  const fetchDeviceModel = async (deviceId) => {
    if (!meta.snapshot || !deviceId) return null;
    if (deviceModelCache.has(deviceId)) return deviceModelCache.get(deviceId);
    try {
      const res = await fetch(snapApi(`/devices/${enc(deviceId)}`));
      if (!res.ok) return null;
      const data = await res.json();
      deviceModelCache.set(deviceId, data);
      return data;
    } catch { return null; }
  };

  const fetchRelationships = async (scopeQuery) => {
    if (!meta.snapshot) return [];
    const key = meta.largeFleet && scopeQuery ? String(scopeQuery) : '__all__';
    if (relationshipsCache.has(key)) return relationshipsCache.get(key);
    try {
      const suffix = key === '__all__' ? '/relationships' : `/relationships?q=${enc(key)}&limit=50`;
      const res = await fetch(snapApi(suffix));
      if (!res.ok) { relationshipsCache.set(key, []); return []; }
      const payload = await res.json();
      const rows = Array.isArray(payload) ? payload : (payload.relationships || []);
      relationshipsCache.set(key, rows);
      return rows;
    } catch { relationshipsCache.set(key, []); return []; }
  };

  // 2. Interactive Topology Canvas (Pan, Zoom, Spotlight, Slide-Over Inspector, Hop Playback)
  const stage = $('viz-stage');
  const svg = stage?.querySelector('svg.viz-svg') || null;
  const viewport = svg?.querySelector('#viz-viewport') || null;
  const hoverOverlay = svg?.querySelector('#viz-hover-overlay') || null;
  const drawer = $('studio-inspector');
  const drawerTitle = $('inspector-title');
  const drawerSub = $('inspector-sub');
  const drawerBody = $('inspector-body');

  let tx = 0, ty = 0, scale = 1, selectedNodeId = null, selectedEdgeId = null, playTimer = null, labelsAll = false;

  const updateZoomDeclutter = () => {
    if (!svg) return;
    const edgeCount = graph?.edges?.length || 0;
    svg.classList.toggle('is-zoom-declutter', !labelsAll && edgeCount > 24 && scale < 1.15);
  };
  const updateTransform = () => {
    if (viewport) viewport.setAttribute('transform', `translate(${tx.toFixed(1)},${ty.toFixed(1)}) scale(${scale.toFixed(3)})`);
    const zLabel = $('viz-zoom-pct');
    if (zLabel) zLabel.textContent = `${Math.round(scale * 100)}%`;
    updateZoomDeclutter();
  };
  const initialSvgVb = svg?.viewBox?.baseVal;
  const graphNativeW = (initialSvgVb && initialSvgVb.width > 0) ? initialSvgVb.width : 0;
  const graphNativeH = (initialSvgVb && initialSvgVb.height > 0) ? initialSvgVb.height : 0;

  const fitCanvas = (initial = false) => {
    if (!svg || !stage) { tx = 0; ty = 0; scale = 1; updateTransform(); return; }
    const rect = stage.getBoundingClientRect();
    const gw = graphNativeW || svg.viewBox?.baseVal?.width || 0;
    const gh = graphNativeH || svg.viewBox?.baseVal?.height || 0;
    if (gw <= 0 || gh <= 0 || rect.width <= 0 || rect.height <= 0) {
      tx = 0; ty = 0; scale = 1; updateTransform(); return;
    }
    // Sync SVG viewBox to stage pixel dimensions (1 SVG unit = 1 CSS pixel) so
    // #viz-viewport transform is the SOLE scale — eliminates double-scaling postage stamp.
    svg.setAttribute('viewBox', `0 0 ${rect.width.toFixed(1)} ${rect.height.toFixed(1)}`);
    svg.setAttribute('width', String(Math.round(rect.width)));
    svg.setAttribute('height', String(Math.round(rect.height)));
    const bgRect = svg.querySelector('.viz-bg');
    if (bgRect) { bgRect.setAttribute('width', '100%'); bgRect.setAttribute('height', '100%'); }

    const padX = Math.max(16, rect.width * 0.04);
    const padY = Math.max(16, rect.height * 0.04);
    const fitRatio = Math.min((rect.width - padX * 2) / gw, (rect.height - padY * 2) / gh);
    const tightFit = Math.max(0.15, Math.min(1.15, fitRatio > 0 ? fitRatio : 1));
    if (initial && tightFit < 0.55) {
      scale = 0.55;
      tx = (rect.width - gw * scale) / 2;
      ty = padY;
    } else {
      scale = tightFit;
      tx = (rect.width - gw * scale) / 2;
      ty = (rect.height - gh * scale) / 2;
    }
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
    const node = graph?.nodes.find((n) => n.id === nodeId);
    if (!node || !svg) return;
    const vb = svg.viewBox.baseVal;
    scale = Math.min(2.2, Math.max(scale, 1.15));
    tx = (vb.width / 2) - node.x * scale;
    ty = (vb.height / 2) - node.y * scale;
    updateTransform();
  };

  const clearSpotlight = () => {
    if (!svg) return;
    svg.classList.remove('is-spotlight');
    $$('.is-lit, .is-selected', svg).forEach((el) => el.classList.remove('is-lit', 'is-selected'));
  };
  const litEl = (sel, selected = false) => {
    const el = svg?.querySelector(sel);
    if (el) { el.classList.add('is-lit'); if (selected) el.classList.add('is-selected'); }
  };
  const spotlightNode = (nodeId, sticky) => {
    if (!svg || !graph) return;
    clearSpotlight();
    svg.classList.add('is-spotlight');
    const peers = new Set([nodeId]);
    graph.edges.forEach((e) => {
      if (e.source === nodeId || e.target === nodeId) {
        peers.add(e.source); peers.add(e.target);
        litEl(`.viz-edge[data-edge-id="${CSS.escape(e.id)}"]`);
      }
    });
    peers.forEach((pid) => litEl(`.viz-node[data-node-id="${CSS.escape(pid)}"]`, sticky && pid === nodeId));
  };
  const spotlightEdge = (edgeId, sticky) => {
    const edge = graph?.edges.find((e) => e.id === edgeId);
    if (!svg || !edge) return;
    clearSpotlight();
    svg.classList.add('is-spotlight');
    litEl(`.viz-edge[data-edge-id="${CSS.escape(edge.id)}"]`, sticky);
    [edge.source, edge.target].forEach((pid) => litEl(`.viz-node[data-node-id="${CSS.escape(pid)}"]`));
  };

  const clearHoverOverlay = () => { if (hoverOverlay) hoverOverlay.innerHTML = ''; };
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

  const syncDrawerReserve = () => {
    let maxW = 0;
    $$('.inspector-drawer.is-open').forEach((el) => {
      const w = el.offsetWidth || parseInt(el.style.width || '0', 10) || 420;
      if (w > maxW) maxW = w;
    });
    const clamped = maxW > 0 ? Math.min(maxW, Math.max(0, window.innerWidth - 360)) : 0;
    document.documentElement.style.setProperty('--drawer-reserve-w', `${clamped}px`);
    document.body.classList.toggle('has-drawer-open', clamped > 0);
    if (typeof window.__hcCanvasRedraw === 'function') {
      window.__hcCanvasRedraw();
      requestAnimationFrame(() => window.__hcCanvasRedraw?.());
    }
  };
  window.__hcSyncDrawerReserve = syncDrawerReserve;
  window.addEventListener('resize', () => {
    if (document.body.classList.contains('has-drawer-open')) syncDrawerReserve();
  });

  const closeDrawer = () => {
    selectedNodeId = null; selectedEdgeId = null;
    clearHoverOverlay(); clearSpotlight();
    drawer?.classList.remove('is-open');
    syncDrawerReserve();
  };
  onClick('inspector-close', closeDrawer);

  const bindJumpNodes = (root) => {
    $$('[data-jump-node]', root).forEach((el) => {
      el.addEventListener('click', () => {
        const target = el.getAttribute('data-jump-node');
        if (target) { focusNode(target); openDeviceInspector(target); }
      });
    });
  };

  const openDeviceInspector = (nodeId) => {
    const node = graph?.nodes.find((n) => n.id === nodeId);
    if (!node || !drawer || !drawerBody) return;
    selectedNodeId = nodeId; selectedEdgeId = null;
    spotlightNode(nodeId, true);

    const verdictCls = node.epistemic_verdict === 'unverifiable' ? 'pill-err'
      : node.epistemic_verdict === 'conditional' ? 'pill-warn' : 'pill-ok';
    const snapEnc = enc(meta.snapshot || ''), devEnc = enc(node.id);

    if (drawerTitle) drawerTitle.textContent = node.label;
    if (drawerSub) {
      drawerSub.innerHTML = [
        pill(node.role, 'pill-accent'),
        node.platform ? pill(node.platform, 'mono') : '',
        node.tier_label ? pill(node.tier_label) : '',
        pill(node.epistemic_verdict, verdictCls),
      ].join(' ');
    }

    const incident = graph.edges.filter((e) => e.source === node.id || e.target === node.id);
    const m = node.metadata || {};
    const splitList = (raw, sep) => (raw || '').split(sep).map((s) => s.trim()).filter(Boolean);
    const [protocols, vrfs, ifaces] = [splitList(m.protocols, ','), splitList(m.vrf_list, ','), splitList(m.iface_summary, '|')];

    let html = '';
    if (node.is_snowflake && node.snowflake_diffs?.length) {
      html += section('❄ Structural Snowflake Deltas', `<pre>${escapeHtml(node.snowflake_diffs.join('\n'))}</pre>`);
    }
    if (node.kind === 'folded_cohort' && node.folded_members?.length) {
      const cohortId = m.cohort_id || node.id.replace(/^cohort:/, '');
      const extraCount = Math.max(0, (node.folded_count || 0) - node.folded_members.length);
      html += section(`Fleet Cohort (×${node.folded_count})`,
        `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;">` +
        node.folded_members.map((mem) =>
          `<a class="pill mono" href="${topoHref(`coi=${enc(mem)}&coi_hops=2`)}" title="Focus Cone-of-Influence on ${escapeHtml(mem)}">${escapeHtml(mem)}</a>`
        ).join('') +
        (extraCount > 0 ? `<span class="pill muted">+${extraCount} more · press ⌘K to search</span>` : '') +
        `</div><a class="btn btn-sm" href="${topoHref(`fold=true&expand_cohort=${enc(cohortId)}`)}">Expand Cohort on Canvas</a>`
      );
    }

    html += section('Device Overview',
      kvGrid([
        ['Layer Placement', node.tier_label ? `${node.tier_label}${node.tier_reason ? ` — ${node.tier_reason}` : ''}` : (node.tier_reason || '')],
        ['Site / Pod', node.site_pod || ''],
        ['Interfaces', m.interfaces || '0'], ['VRFs', m.vrfs || '0'],
        ['BGP Local AS', m.bgp_as ? `AS ${m.bgp_as}` : ''], ['Router ID', m.router_id || ''],
        ['Unknowns', node.unknown_count],
      ]) +
      (protocols.length ? `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:10px;">${protocols.map((p) => pill(p, 'pill-purple')).join('')}</div>` : '') +
      (vrfs.length ? `<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:8px;">${vrfs.map((v) => pill(`VRF ${v}`, 'mono')).join('')}</div>` : '')
    );

    html += section(`Peer Relationships (${incident.length})`, !incident.length
      ? `<p class="muted" style="margin:0;font-size:12px;">No visible edges in this semantic lens.</p>`
      : incident.map((e) => {
          const peer = e.source === node.id ? e.target : e.source;
          const dot = e.status === 'down' ? 'dot-err' : (e.status === 'degraded' || e.status === 'blocked') ? 'dot-warn' : 'dot-ok';
          return `<div class="peer-item" data-jump-node="${escapeHtml(peer)}"><div><span class="dot ${dot}" style="margin-right:6px;"></span><strong>${escapeHtml(peer)}</strong>` +
            `<div class="muted mono" style="font-size:11px;">${escapeHtml(e.label)}</div></div>${pill(e.protocol.toUpperCase(), 'mono')}</div>`;
        }).join('')
    );

    if (ifaces.length && node.kind !== 'device') {
      html += section('Interfaces &amp; Addressing',
        `<div class="mono" style="font-size:11.5px;display:flex;flex-direction:column;gap:4px;">` +
        ifaces.map((line) => `<div style="padding:3px 6px;border-radius:4px;background:var(--surface-2);">${escapeHtml(line)}</div>`).join('') + `</div>`
      );
    }

    html += section('Quick Actions', `<div style="display:flex;flex-wrap:wrap;gap:8px;">` +
      (node.kind === 'device' ? `<button type="button" class="btn btn-sm" id="btn-expand-full-model">⊞ Expand Full Neutral Model</button><a class="btn btn-ghost btn-sm" href="/?snapshot=${snapEnc}&tab=explorer&device=${devEnc}">3-Pane Explorer</a>` : '') +
      `<a class="btn btn-ghost btn-sm" href="${topoHref(`coi=${devEnc}&coi_hops=1`)}">CoI 1-Hop</a>` +
      `<a class="btn btn-ghost btn-sm" href="${topoHref(`coi=${devEnc}&coi_hops=2`)}">CoI 2-Hop</a></div>`
    );

    if (node.kind === 'device') {
      html += section('Structured Neutral Model', `<div id="drawer-neutral-model-host" class="muted" style="font-size:12px;">Loading NeutralConfig model...</div>`);
    }

    drawerBody.innerHTML = html;
    drawer.classList.add('is-open');
    syncDrawerReserve();
    bindJumpNodes(drawerBody);

    if (node.kind === 'device') {
      $('btn-expand-full-model')?.addEventListener('click', async () => {
        const model = await fetchDeviceModel(node.id);
        if (!model || !modelModal || !modelModalBody) return;
        if (modelModalTitle) modelModalTitle.textContent = `${node.label} — Full Neutral Model`;
        if (modelModalSub) {
          modelModalSub.innerHTML = [
            pill(node.role, 'pill-accent'), node.platform ? pill(node.platform, 'mono') : '',
            pill(`Epistemic: ${model.epistemic_verdict || node.epistemic_verdict}`, verdictCls),
            `<span class="secret-badge">🔒 Redacted</span>`,
          ].join(' ');
        }
        mountNeutralModelExplorer(modelModalBody, model, 'interfaces');
        modelModal.classList.add('is-open');
      });

      fetchDeviceModel(node.id).then((model) => {
        if (selectedNodeId !== node.id) return;
        const host = $('drawer-neutral-model-host');
        if (!host) return;
        if (!model) host.innerHTML = `<div class="nm-empty">Full model unavailable via API.</div>`;
        else mountNeutralModelExplorer(host, model, 'interfaces');
      });
    }
  };

  const renderEndpointCard = (name, admin, iface, ip, mtu, vrf, acls) =>
    `<div class="nm-card" style="cursor:pointer;margin:0;" data-jump-node="${escapeHtml(name)}">` +
    `<div class="nm-card-title"><strong>${escapeHtml(name)}</strong><span class="pill ${admin === 'down' ? 'pill-err' : 'pill-ok'}" style="padding:1px 6px;font-size:10px;">${escapeHtml(admin)}</span></div>` +
    `<div class="mono muted" style="font-size:11px;">${escapeHtml(iface)}</div>` +
    `<div class="mono" style="font-size:11px;margin-top:3px;">${escapeHtml(ip)}</div>` +
    `<div class="muted mono" style="font-size:10.5px;margin-top:3px;">MTU: ${escapeHtml(mtu)}${vrf ? ` · VRF ${escapeHtml(vrf)}` : ''}</div>` +
    (acls ? `<div class="muted mono" style="font-size:10px;margin-top:2px;">ACLs: ${escapeHtml(acls)}</div>` : '') + `</div>`;

  const EDGE_KNOWN_KEYS = new Set([
    'source_ip', 'target_ip', 'local_ip', 'remote_ip', 'source_mtu', 'target_mtu', 'source_admin', 'target_admin',
    'source_vrf', 'target_vrf', 'source_acls', 'target_acls', 'vrf', 'local_as', 'remote_as', 'area', 'network_type',
    'cost', 'level', 'metric', 'stp_state', 'access_vlan', 'native_vlan', 'allowed_vlans', 'link_origin', 'problem_reason',
  ]);

  const openEdgeInspector = (edgeId) => {
    const edge = graph?.edges.find((e) => e.id === edgeId);
    if (!edge || !drawer || !drawerBody) return;
    selectedEdgeId = edgeId; selectedNodeId = null;
    spotlightEdge(edgeId, true);
    raiseEdgeToOverlay(edgeId);

    const statusLower = String(edge.status || 'up').toLowerCase();
    const statusMap = { down: ['pill-err', 'is-err'], degraded: ['pill-warn', 'is-warn'], blocked: ['pill-purple', 'is-blocked'] };
    const [statusCls, bannerCls] = statusMap[statusLower] || ['pill-ok', 'is-ok'];

    if (drawerTitle) drawerTitle.textContent = `${edge.source} ↔ ${edge.target}`;
    if (drawerSub) drawerSub.innerHTML = `${pill(edge.protocol.toUpperCase(), 'pill-accent mono')} ${pill(edge.status, statusCls)}`;

    const renderEdgeContent = (richRel) => {
      const m = edge.metadata || {};
      const problemReason = richRel?.problem_reason || m.problem_reason || m.reason || '';
      const srcIp = (richRel?.source_ips?.length ? richRel.source_ips.join(', ') : null) || m.source_ip || m.local_ip || '—';
      const dstIp = (richRel?.target_ips?.length ? richRel.target_ips.join(', ') : null) || m.target_ip || m.remote_ip || '—';
      const bannerTitle = statusLower === 'up' ? '✓ Healthy / Compatible Relationship' : `⚠ Unhealthy Relationship (${statusLower.toUpperCase()})`;

      let html = `<div class="status-banner ${bannerCls}"><strong>${escapeHtml(bannerTitle)}</strong>` +
        (problemReason ? `<span style="font-size:12px;">${escapeHtml(problemReason)}</span>` : `<span class="muted" style="font-size:11.5px;">${escapeHtml(edge.label)}</span>`) + `</div>`;

      html += section('Endpoints', `<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">` +
        renderEndpointCard(edge.source, richRel?.source_admin_up === false ? 'down' : (m.source_admin || 'up'), richRel?.source_interface || edge.source_iface || '—', srcIp, m.source_mtu || richRel?.mtu || '—', m.source_vrf, m.source_acls) +
        renderEndpointCard(edge.target, richRel?.target_admin_up === false ? 'down' : (m.target_admin || 'up'), richRel?.target_interface || edge.target_iface || '—', dstIp, m.target_mtu || richRel?.mtu || '—', m.target_vrf, m.target_acls) +
        `</div>`
      );

      if ((edge.bundle_count || 1) > 1 && Array.isArray(edge.bundled_items) && edge.bundled_items.length) {
        const rowsHtml = edge.bundled_items.map((item) => {
          const pairStr = `${item.source_iface || '—'} ↔ ${item.target_iface || '—'}`;
          return `<tr><td class="mono">${escapeHtml(pairStr)}</td><td class="mono">${escapeHtml(item.subnet_or_vlan || item.label || '—')}</td><td>${statusPill(item.status)}</td></tr>`;
        }).join('');
        html += section(`Bundled Links (×${edge.bundle_count})`,
          `<div class="table-wrap" style="max-height:240px;" data-testid="bundled-links-table">` +
          `<table data-sortable="true"><thead><tr><th>Interfaces</th><th>Subnet / VLAN</th><th>Status</th></tr></thead><tbody>${rowsHtml}</tbody></table></div>`
        );
      }

      const protoRows = [
        ['Shared Subnet', richRel?.subnet], ['VRF', m.vrf],
        ['BGP ASNs', (m.local_as || m.remote_as) ? `AS ${m.local_as || '?'} ↔ AS ${m.remote_as || '?'}` : ''],
        ['OSPF Area', m.area], ['OSPF Network Type', m.network_type], ['OSPF Cost', m.cost],
        ['IS-IS Level', m.level], ['IS-IS Metric', m.metric], ['STP State', m.stp_state],
        ['Access VLAN', m.access_vlan], ['Native VLAN', m.native_vlan], ['Allowed VLANs', m.allowed_vlans],
        ['VLANs', richRel?.vlans?.length ? richRel.vlans.join(', ') : ''],
        ['Link Discovery', m.link_origin === 'explicit_l1' ? 'Explicit L1 Topology' : m.link_origin === 'inferred_l3' ? 'Inferred L3 Subnet' : m.link_origin],
      ];
      for (const [key, prefix] of [['bgp', 'BGP'], ['ospf', 'OSPF'], ['isis', 'IS-IS'], ['stp', 'STP'], ['vxlan', 'VXLAN']]) {
        if (richRel?.[key]) Object.entries(richRel[key]).forEach(([k, v]) => protoRows.push([`${prefix} ${k.replace(/_/g, ' ')}`, v]));
      }
      if (richRel?.security) {
        for (const [k, lbl] of [['ingress_acls', 'Ingress ACLs'], ['egress_acls', 'Egress ACLs'], ['nat_rules', 'NAT Rules'], ['zone_policies', 'Zone Policies']]) {
          if (richRel.security[k]?.length) protoRows.push([lbl, richRel.security[k].join(', ')]);
        }
      }
      Object.entries(m).forEach(([k, v]) => { if (!EDGE_KNOWN_KEYS.has(k)) protoRows.push([k.replace(/_/g, ' '), v]); });

      html += section('Protocol & Link Attributes', kvGrid(protoRows)) +
        section('Flow Diagnostics', `<button type="button" class="btn btn-sm" id="btn-trace-across-link">⚡ Trace Flow Across Link</button>`);

      drawerBody.innerHTML = html;
      drawer.classList.add('is-open');
      syncDrawerReserve();
      bindJumpNodes(drawerBody);

      const cleanIp = (raw) => String(raw).split(',')[0].split('/')[0].trim();
      const traceSrcIp = cleanIp(srcIp), traceDstIp = cleanIp(dstIp);
      $('btn-trace-across-link')?.addEventListener('click', () => {
        const form = $('studio-trace-form');
        if (!form) return;
        const setVal = (name, val) => { const el = form.querySelector(`[name="${name}"]`); if (el && val && val !== '—') el.value = val; };
        setVal('trace_src_node', edge.source);
        setVal('trace_src_ip', traceSrcIp);
        setVal('trace_dst_ip', traceDstIp);
        form.scrollIntoView({ behavior: 'smooth', block: 'center' });
        if (traceSrcIp && traceDstIp && traceSrcIp !== '—' && traceDstIp !== '—') form.requestSubmit();
      });
    };

    renderEdgeContent(null);
    fetchRelationships(edge.source).then((rels) => {
      if (selectedEdgeId !== edgeId || !rels.length) return;
      const match = rels.find((r) =>
        r.id === edge.id ||
        (((r.source === edge.source && r.target === edge.target) || (r.source === edge.target && r.target === edge.source)) &&
        (!r.kind || r.kind.toLowerCase() === edge.protocol.toLowerCase()))
      );
      if (match) renderEdgeContent(match);
    });
  };

  if (stage && svg && graph) {
    let panning = false, startX = 0, startY = 0, startTx = 0, startTy = 0, gestureStartScale = 1;

    // Mac trackpad gestures: plain two-finger scroll PANS; ctrlKey pinch ZOOMS
    stage.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const rect = stage.getBoundingClientRect(), vb = svg.viewBox.baseVal;
      if (ev.ctrlKey) {
        const cx = ((ev.clientX - rect.left) / rect.width) * vb.width;
        const cy = ((ev.clientY - rect.top) / rect.height) * vb.height;
        zoomAt(Math.exp(-ev.deltaY * 0.012), cx, cy);
      } else if (!ev.metaKey) {
        const dx = (ev.deltaX / rect.width) * vb.width;
        const dy = (ev.deltaY / rect.height) * vb.height;
        tx -= dx;
        ty -= dy;
        updateTransform();
      }
    }, { passive: false });

    // Safari trackpad pinch gesture events
    stage.addEventListener('gesturestart', (ev) => { ev.preventDefault(); gestureStartScale = scale; });
    stage.addEventListener('gesturechange', (ev) => {
      ev.preventDefault();
      const vb = svg.viewBox.baseVal;
      const targetScale = Math.min(3.5, Math.max(0.32, gestureStartScale * (ev.scale || 1)));
      zoomAt(targetScale / scale, vb.width / 2, vb.height / 2);
    });

    // Compact / Detailed density toggle
    bindPrefToggle('hc-studio-density', 'compact', 'detailed', 'viz-density-toggle', (compact) => {
      stage.classList.toggle('is-compact', compact);
      const btn = $('viz-density-toggle');
      if (btn) btn.textContent = compact ? 'Compact' : 'Detailed';
    });
    // Semantic-Zoom Auto / All edge label toggle
    bindPrefToggle('hc-studio-labels', 'all', 'auto', 'viz-labels-toggle', (all) => {
      labelsAll = all;
      const btn = $('viz-labels-toggle');
      if (btn) btn.textContent = all ? 'Labels: All' : 'Labels: Auto';
      updateZoomDeclutter();
    });
    // Swimlane ⓘ info badge click -> explain lane classification rule in inspector
    $$('.viz-tier-info', svg).forEach((infoEl) => {
      infoEl.addEventListener('click', (ev) => {
        ev.stopPropagation();
        const label = infoEl.getAttribute('data-tier-label') || 'Layer';
        const desc = infoEl.getAttribute('data-tier-info') || '';
        if (drawerTitle) drawerTitle.textContent = `Layer: ${label}`;
        if (drawerSub) drawerSub.innerHTML = pill('Classification Rule', 'pill-accent');
        if (drawerBody) drawerBody.innerHTML = section('How devices are placed in this lane', `<p style="margin:0;font-size:13px;line-height:1.5;">${escapeHtml(desc)}</p>`);
        drawer?.classList.add('is-open');
      });
    });
    // Auto-fit wide graphs cleanly on initial mount with readable default zoom floor
    fitCanvas(true);

    stage.addEventListener('pointerdown', (ev) => {
      if (ev.target.closest('.viz-node, .viz-edge, .canvas-toolbar')) return;
      panning = true; stage.classList.add('is-panning');
      startX = ev.clientX; startY = ev.clientY; startTx = tx; startTy = ty;
    });
    window.addEventListener('pointermove', (ev) => {
      if (!panning) return;
      const rect = stage.getBoundingClientRect(), vb = svg.viewBox.baseVal;
      tx = startTx + ((ev.clientX - startX) / rect.width) * vb.width;
      ty = startTy + ((ev.clientY - startY) / rect.height) * vb.height;
      updateTransform();
    });
    window.addEventListener('pointerup', () => { panning = false; stage.classList.remove('is-panning'); });

    $$('.viz-node', svg).forEach((nEl) => {
      const id = nEl.getAttribute('data-node-id');
      nEl.addEventListener('mouseenter', () => { if (!selectedNodeId && !selectedEdgeId && id) spotlightNode(id, false); });
      nEl.addEventListener('mouseleave', () => { if (!selectedNodeId && !selectedEdgeId) clearSpotlight(); });
      nEl.addEventListener('click', (ev) => { ev.stopPropagation(); if (id) openDeviceInspector(id); });
      nEl.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' && id) openDeviceInspector(id); });
    });

    $$('.viz-edge', svg).forEach((eEl) => {
      const id = eEl.getAttribute('data-edge-id');
      eEl.addEventListener('mouseenter', () => {
        if (id) raiseEdgeToOverlay(id);
        if (!selectedNodeId && !selectedEdgeId && id) spotlightEdge(id, false);
      });
      eEl.addEventListener('mouseleave', () => {
        if (selectedEdgeId) raiseEdgeToOverlay(selectedEdgeId); else clearHoverOverlay();
        if (!selectedNodeId && !selectedEdgeId) clearSpotlight();
      });
      eEl.addEventListener('click', (ev) => { ev.stopPropagation(); if (id) openEdgeInspector(id); });
    });

    svg.addEventListener('click', (ev) => { if (!ev.target.closest('.viz-node, .viz-edge')) closeDrawer(); });

    const zoomCenter = (factor) => () => { const vb = svg.viewBox.baseVal; zoomAt(factor, vb.width / 2, vb.height / 2); };
    onClick('viz-zoom-in', zoomCenter(1.22));
    onClick('viz-zoom-out', zoomCenter(0.82));
    onClick('viz-fit', () => fitCanvas(false));
    onClick('viz-reset', () => { fitCanvas(); closeDrawer(); });
  }

  // 2b. Hardware-Accelerated 60fps HTML5 <canvas> 2D Renderer (Organic Force + Curved Highway Bundling + AJAX Swaps)
  (() => {
    const canvasEl = $('viz-canvas');
    const svgHost = $('viz-svg-host');
    const toggleBtn = $('viz-renderer-toggle');
    if (!stage || !canvasEl || !graph || !Array.isArray(graph.nodes)) return;

    const ctx = canvasEl.getContext('2d');
    if (!ctx) return;

    let currentGraph = graph;
    let canvasActive = stage.dataset.renderMode === 'canvas' || !svg;
    let cTx = 0, cTy = 0, cScale = 1;
    let cCompact = readStore('hc-studio-density') === 'compact';
    let cLabelsAll = readStore('hc-studio-labels') === 'all';
    let bundleBeta = 0.78;
    let physicsLive = true;
    let condenseLeafFans = false;
    let hoveredNodeId = null, hoveredEdgeId = null, hoveredClusterId = null;
    let rafPending = false;
    let dashOffset = 0;
    const hiddenProtos = new Set();
    const collapsedClusters = new Set();
    const expandedFanKeys = new Set();

    const NODE_W = 192, NODE_H = 58, CELL_SIZE = 260;
    const CLUSTER_COLORS = [
      { fill: 'rgba(56,189,248,0.06)', stroke: 'rgba(56,189,248,0.28)', pill: '#38bdf8' },
      { fill: 'rgba(52,211,153,0.06)', stroke: 'rgba(52,211,153,0.28)', pill: '#34d399' },
      { fill: 'rgba(167,139,250,0.06)', stroke: 'rgba(167,139,250,0.28)', pill: '#a78bfa' },
      { fill: 'rgba(251,146,60,0.06)', stroke: 'rgba(251,146,60,0.28)', pill: '#fb923c' },
      { fill: 'rgba(244,114,182,0.06)', stroke: 'rgba(244,114,182,0.28)', pill: '#f472b6' },
      { fill: 'rgba(45,212,191,0.06)', stroke: 'rgba(45,212,191,0.28)', pill: '#2dd4bf' },
    ];

    const isOrganic = () => currentGraph && (currentGraph.layout_mode === 'organic_clustered' || currentGraph.layout_mode === 'radial_hub_spoke');

    const nodeMap = new Map();
    const adjMap = new Map();
    const spatialGrid = new Map();
    const clusterMap = new Map();
    const clusterHeaderBoxes = new Map();
    let resolvedEdges = [];
    let leafFanGroups = new Map();
    let hiddenByLeafFan = new Set();
    const gridKey = (cx, cy) => `${cx},${cy}`;

    const orient2d = (a, b, c) => (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0]);
    const computeHullPadded = (pts, pad) => {
      if (!pts.length) return [];
      const exp = [];
      for (let i = 0; i < pts.length; i++) {
        const [px, py] = pts[i];
        for (let k = 0; k < 8; k++) {
          const ang = (k * Math.PI * 2) / 8;
          exp.push([px + pad * Math.cos(ang), py + pad * Math.sin(ang)]);
        }
      }
      exp.sort((a, b) => (a[0] - b[0]) || (a[1] - b[1]));
      const lower = [];
      for (const p of exp) {
        while (lower.length >= 2 && orient2d(lower[lower.length - 2], lower[lower.length - 1], p) <= 0) lower.pop();
        lower.push(p);
      }
      const upper = [];
      for (let i = exp.length - 1; i >= 0; i--) {
        const p = exp[i];
        while (upper.length >= 2 && orient2d(upper[upper.length - 2], upper[upper.length - 1], p) <= 0) upper.pop();
        upper.push(p);
      }
      lower.pop(); upper.pop();
      return lower.concat(upper);
    };

    const rebuildSpatialGrid = () => {
      spatialGrid.clear();
      for (const n of currentGraph.nodes) {
        const cx = Math.floor(n.x / CELL_SIZE), cy = Math.floor(n.y / CELL_SIZE);
        const k = gridKey(cx, cy);
        if (!spatialGrid.has(k)) spatialGrid.set(k, []);
        spatialGrid.get(k).push(n);
      }
    };

    const recomputeClusterGeometry = (cl) => {
      const pts = [];
      let sx = 0, sy = 0;
      for (const mid of (cl.member_ids || [])) {
        const n = nodeMap.get(mid);
        if (!n) continue;
        pts.push([n.x, n.y]);
        sx += n.x; sy += n.y;
      }
      if (!pts.length) return;
      cl.cx = sx / pts.length;
      cl.cy = sy / pts.length;
      let maxD = 0;
      for (const [px, py] of pts) {
        const d = Math.hypot(px - cl.cx, py - cl.cy);
        if (d > maxD) maxD = d;
      }
      cl.radius = maxD + 34;
      cl.hull = computeHullPadded(pts, 28);
    };

    const rebuildLeafFans = () => {
      leafFanGroups = new Map();
      hiddenByLeafFan = new Set();
      if (!condenseLeafFans) return;
      const byHubSig = new Map();
      for (const n of currentGraph.nodes) {
        if (n.kind === 'folded_cohort' || n.kind === 'shared_segment') continue;
        const peers = adjMap.get(n.id);
        if (!peers) continue;
        const nbrs = Array.from(peers).filter((id) => id !== n.id).sort();
        if (nbrs.length >= 1 && nbrs.length <= 2 && (n.tier >= 4 || nbrs.length === 1)) {
          const sig = nbrs.join('|');
          if (!byHubSig.has(sig)) byHubSig.set(sig, { sig, hubs: nbrs, members: [] });
          byHubSig.get(sig).members.push(n);
        }
      }
      for (const [sig, grp] of byHubSig.entries()) {
        if (grp.members.length >= 6 && !expandedFanKeys.has(sig)) {
          let sx = 0, sy = 0;
          for (const m of grp.members) { sx += m.x; sy += m.y; hiddenByLeafFan.add(m.id); }
          grp.x = sx / grp.members.length;
          grp.y = sy / grp.members.length;
          leafFanGroups.set(sig, grp);
        }
      }
    };

    const indexGraph = (g) => {
      currentGraph = g;
      nodeMap.clear();
      adjMap.clear();
      clusterMap.clear();
      resolvedEdges = [];
      (g.nodes || []).forEach((n) => {
        nodeMap.set(n.id, n);
        adjMap.set(n.id, new Set([n.id]));
      });
      (g.edges || []).forEach((e) => {
        const s = nodeMap.get(e.source), t = nodeMap.get(e.target);
        if (!s || !t) return;
        adjMap.get(s.id)?.add(t.id);
        adjMap.get(t.id)?.add(s.id);
        resolvedEdges.push({ edge: e, s, t });
      });
      (g.clusters || []).forEach((cl, idx) => {
        cl._colorIdx = idx;
        clusterMap.set(cl.id, cl);
      });
      rebuildSpatialGrid();
      rebuildLeafFans();
      stage.dataset.nodeCount = String((g.nodes || []).length);
      const statsPill = $('viz-stats-pill');
      if (statsPill && g.stats) {
        statsPill.textContent = `${g.stats.visible_nodes} visible nodes · ${g.stats.visible_edges} edges · ${g.stats.folded_cohorts} cohorts · ${g.stats.snowflake_count} snowflakes`;
      }
    };

    indexGraph(currentGraph);

    const protoColor = (proto, status) => {
      if (status === 'down') return '#f87171';
      if (status === 'degraded') return '#f59e0b';
      if (status === 'blocked') return '#a855f7';
      switch ((proto || '').toLowerCase()) {
        case 'bgp': return '#38bdf8';
        case 'ospf': return '#34d399';
        case 'isis': return '#a78bfa';
        case 'stp': return '#f59e0b';
        case 'mlag': return '#fb923c';
        case 'vxlan': case 'evpn': return '#c084fc';
        case 'l1': return '#22c55e';
        default: return '#60a5fa';
      }
    };
    const verdictColor = (v) => v === 'unverifiable' ? '#ef4444' : v === 'conditional' ? '#f59e0b' : '#22c55e';
    const roleAccent = (n) => {
      if (n.is_snowflake) return '#f59e0b';
      if (n.kind === 'folded_cohort') return '#818cf8';
      if (n.kind === 'shared_segment') return '#22d3ee';
      if (n.kind === 'virtual_server') return '#a78bfa';
      switch (n.role) {
        case 'firewall': return '#fb7185';
        case 'load_balancer': return '#c084fc';
        case 'switch': return '#2dd4bf';
        case 'router': return '#38bdf8';
        default: return '#60a5fa';
      }
    };
    const roleGlyphChar = (n) => {
      if (n.kind === 'folded_cohort') return '⊞';
      if (n.kind === 'shared_segment') return '⇌';
      if (n.kind === 'virtual_server') return '◈';
      if (n.kind === 'host') return '▭';
      switch (n.role) {
        case 'firewall': return '⛨';
        case 'load_balancer': return '⇄';
        case 'switch': return '▤';
        case 'router': return '◎';
        default: return '●';
      }
    };

    const resizeCanvas = () => {
      const rect = stage.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.floor(rect.width));
      const h = Math.max(1, Math.floor(rect.height));
      if (canvasEl.width !== Math.floor(w * dpr) || canvasEl.height !== Math.floor(h * dpr)) {
        canvasEl.width = Math.floor(w * dpr);
        canvasEl.height = Math.floor(h * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      return { w, h };
    };

    const fitCanvas2D = (initial = false) => {
      const { w, h } = resizeCanvas();
      if (!currentGraph.nodes.length) { cTx = 0; cTy = 0; cScale = 1; scheduleDraw(); return; }
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      currentGraph.nodes.forEach((n) => {
        if (n.x < minX) minX = n.x;
        if (n.x > maxX) maxX = n.x;
        if (n.y < minY) minY = n.y;
        if (n.y > maxY) maxY = n.y;
      });
      const bw = Math.max(240, (maxX - minX) + NODE_W + 100);
      const bh = Math.max(180, (maxY - minY) + NODE_H + 100);
      const padX = Math.max(16, w * 0.04);
      const padY = Math.max(16, h * 0.04);
      const tightFit = Math.max(0.05, Math.min(1.35, Math.min((w - padX * 2) / bw, (h - padY * 2) / bh)));
      const midX = (minX + maxX) / 2, midY = (minY + maxY) / 2;
      if (initial && !isOrganic() && tightFit < 0.55 && currentGraph.nodes.length <= 120) {
        cScale = 0.55;
        cTx = w / 2 - midX * cScale;
        cTy = padY - (minY - NODE_H / 2) * cScale;
      } else {
        cScale = tightFit;
        cTx = w / 2 - midX * cScale;
        cTy = h / 2 - midY * cScale;
      }
      const zLabel = $('viz-zoom-pct');
      if (zLabel && canvasActive) zLabel.textContent = `${Math.round(cScale * 100)}%`;
      scheduleDraw();
    };

    const zoomCanvasAt = (factor, sx, sy) => {
      const next = Math.min(3.5, Math.max(0.04, cScale * factor));
      const ratio = next / cScale;
      cTx = sx - (sx - cTx) * ratio;
      cTy = sy - (sy - cTy) * ratio;
      cScale = next;
      const zLabel = $('viz-zoom-pct');
      if (zLabel && canvasActive) zLabel.textContent = `${Math.round(cScale * 100)}%`;
      scheduleDraw();
    };

    const screenToWorld = (sx, sy) => ({ wx: (sx - cTx) / cScale, wy: (sy - cTy) / cScale });

    const hitTestClusterHeader = (wx, wy) => {
      for (const [cid, box] of clusterHeaderBoxes.entries()) {
        if (wx >= box.x && wx <= box.x + box.w && wy >= box.y && wy <= box.y + box.h) return cid;
      }
      return null;
    };

    const hitTestLeafFan = (wx, wy) => {
      for (const [sig, grp] of leafFanGroups.entries()) {
        if (Math.hypot(wx - grp.x, wy - grp.y) <= 28) return sig;
      }
      return null;
    };

    const hitTestNode = (wx, wy) => {
      const organic = isOrganic();
      const cx = Math.floor(wx / CELL_SIZE), cy = Math.floor(wy / CELL_SIZE);
      const hw = organic ? Math.max(24, 16 / cScale) : (cScale < 0.25 ? Math.max(28, 12 / cScale) : NODE_W / 2);
      const hh = organic ? Math.max(24, 16 / cScale) : (cScale < 0.25 ? Math.max(28, 12 / cScale) : NODE_H / 2);
      for (let dx = -1; dx <= 1; dx++) {
        for (let dy = -1; dy <= 1; dy++) {
          const bucket = spatialGrid.get(gridKey(cx + dx, cy + dy));
          if (!bucket) continue;
          for (let i = bucket.length - 1; i >= 0; i--) {
            const n = bucket[i];
            if (hiddenByLeafFan.has(n.id)) continue;
            if (n.cluster_id && collapsedClusters.has(n.cluster_id)) continue;
            if (organic) {
              if (Math.hypot(wx - n.x, wy - n.y) <= hw) return n;
            } else if (Math.abs(wx - n.x) <= hw && Math.abs(wy - n.y) <= hh) {
              return n;
            }
          }
        }
      }
      return null;
    };

    const hitTestEdge = (wx, wy) => {
      const tol = Math.max(6, 8 / cScale);
      const tol2 = tol * tol;
      let best = null, bestD2 = tol2;
      for (let i = 0; i < resolvedEdges.length; i++) {
        const { edge, s, t } = resolvedEdges[i];
        if (hiddenProtos.has(edge.protocol)) continue;
        if (hiddenByLeafFan.has(s.id) || hiddenByLeafFan.has(t.id)) continue;
        const minX = Math.min(s.x, t.x) - tol, maxX = Math.max(s.x, t.x) + tol;
        const minY = Math.min(s.y, t.y) - tol, maxY = Math.max(s.y, t.y) + tol;
        if (wx < minX || wx > maxX || wy < minY || wy > maxY) continue;
        const dx = t.x - s.x, dy = t.y - s.y;
        const len2 = dx * dx + dy * dy || 1;
        const u = Math.max(0, Math.min(1, ((wx - s.x) * dx + (wy - s.y) * dy) / len2));
        const px = s.x + u * dx, py = s.y + u * dy;
        const d2 = (wx - px) * (wx - px) + (wy - py) * (wy - py);
        if (d2 < bestD2) { bestD2 = d2; best = edge; }
      }
      return best;
    };

    const clusterGatewayPortal = (a, b) => {
      const dx = b.cx - a.cx, dy = b.cy - a.cy;
      const d = Math.hypot(dx, dy) || 1;
      const r = Math.min((a.radius || 60) * 0.86, d * 0.45);
      return { x: a.cx + (dx / d) * r, y: a.cy + (dy / d) * r };
    };

    const traceSmoothHull = (hull) => {
      const n = hull.length;
      if (n < 3) return;
      const sx = 0.5 * (hull[n - 1][0] + hull[0][0]);
      const sy = 0.5 * (hull[n - 1][1] + hull[0][1]);
      ctx.beginPath();
      ctx.moveTo(sx, sy);
      for (let i = 0; i < n; i++) {
        const cur = hull[i], nxt = hull[(i + 1) % n];
        ctx.quadraticCurveTo(cur[0], cur[1], 0.5 * (cur[0] + nxt[0]), 0.5 * (cur[1] + nxt[1]));
      }
      ctx.closePath();
    };

    const draw = () => {
      rafPending = false;
      if (!canvasActive) return;
      const { w, h } = resizeCanvas();
      const isLight = document.documentElement.dataset.theme === 'light';
      const organic = isOrganic();
      ctx.fillStyle = isLight ? '#f8fafc' : '#090e1a';
      ctx.fillRect(0, 0, w, h);

      const vMinX = -cTx / cScale - NODE_W;
      const vMaxX = (w - cTx) / cScale + NODE_W;
      const vMinY = -cTy / cScale - NODE_H;
      const vMaxY = (h - cTy) / cScale + NODE_H;

      const focusNodeId = selectedNodeId || hoveredNodeId;
      const focusPeers = focusNodeId ? adjMap.get(focusNodeId) : null;
      const focusEdgeObj = selectedEdgeId ? resolvedEdges.find((r) => r.edge.id === selectedEdgeId)
        : hoveredEdgeId ? resolvedEdges.find((r) => r.edge.id === hoveredEdgeId) : null;
      const focusCluster = hoveredClusterId ? clusterMap.get(hoveredClusterId) : null;
      const focusClusterSet = focusCluster ? new Set(focusCluster.member_ids || []) : null;
      const hasSpotlight = Boolean(focusPeers || focusEdgeObj || focusClusterSet);

      ctx.save();
      ctx.translate(cTx, cTy);
      ctx.scale(cScale, cScale);
      clusterHeaderBoxes.clear();

      // 1. Cluster Hulls (Organic/Radial) or Pod Frames (Hierarchical)
      if (organic && Array.isArray(currentGraph.clusters)) {
        for (let ci = 0; ci < currentGraph.clusters.length; ci++) {
          const cl = currentGraph.clusters[ci];
          const pal = CLUSTER_COLORS[ci % CLUSTER_COLORS.length];
          const isCollapsed = collapsedClusters.has(cl.id);
          if (isCollapsed) {
            ctx.save();
            ctx.beginPath();
            ctx.arc(cl.cx, cl.cy, 34, 0, Math.PI * 2);
            ctx.fillStyle = isLight ? 'rgba(255,255,255,0.94)' : 'rgba(15,23,42,0.92)';
            ctx.strokeStyle = pal.pill;
            ctx.lineWidth = 2.4;
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = isLight ? '#0f172a' : '#f8fafc';
            ctx.font = '700 11px ui-sans-serif, system-ui, sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(`×${(cl.member_ids || []).length}`, cl.cx, cl.cy - 4);
            ctx.font = '500 9.5px ui-monospace, monospace';
            ctx.fillStyle = pal.pill;
            const shortC = cl.label.length > 14 ? `${cl.label.slice(0, 13)}…` : cl.label;
            ctx.fillText(shortC, cl.cx, cl.cy + 11);
            clusterHeaderBoxes.set(cl.id, { x: cl.cx - 36, y: cl.cy - 36, w: 72, h: 72 });
            ctx.restore();
            continue;
          }
          if (!cl.hull || cl.hull.length < 3) continue;
          let minY = Infinity;
          for (const p of cl.hull) { if (p[1] < minY) minY = p[1]; }
          traceSmoothHull(cl.hull);
          ctx.fillStyle = isLight ? 'rgba(56,189,248,0.05)' : pal.fill;
          ctx.strokeStyle = hoveredClusterId === cl.id ? pal.pill : pal.stroke;
          ctx.lineWidth = (hoveredClusterId === cl.id ? 2.2 : 1.3) / Math.max(0.4, Math.min(1.5, cScale));
          ctx.fill();
          ctx.stroke();

          // Cluster header pill (double-click to collapse/expand, drag to move cluster)
          if (cScale >= 0.16) {
            const count = (cl.member_ids || []).length;
            const pillTxt = `${cl.label.length > 22 ? `${cl.label.slice(0, 21)}…` : cl.label} · ${count}`;
            ctx.font = '600 10.5px ui-sans-serif, system-ui, sans-serif';
            const pw = ctx.measureText(pillTxt).width + 18;
            const ph = 20;
            const px = cl.cx - pw / 2;
            const py = minY - ph / 2 - 2;
            clusterHeaderBoxes.set(cl.id, { x: px, y: py, w: pw, h: ph });
            ctx.fillStyle = isLight ? 'rgba(255,255,255,0.92)' : 'rgba(15,23,42,0.9)';
            ctx.strokeStyle = pal.stroke;
            ctx.lineWidth = 1.1;
            ctx.beginPath();
            ctx.roundRect(px, py, pw, ph, 10);
            ctx.fill();
            ctx.stroke();
            ctx.fillStyle = isLight ? '#0f172a' : '#e2e8f0';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(pillTxt, cl.cx, py + ph / 2);
          }
        }
      } else if (cScale >= 0.35 && Array.isArray(currentGraph.groups)) {
        ctx.lineWidth = 1.2 / cScale;
        ctx.setLineDash([6 / cScale, 4 / cScale]);
        currentGraph.groups.forEach((gr) => {
          if (gr.kind !== 'pod' || !gr.member_ids?.length) return;
          let gx1 = Infinity, gy1 = Infinity, gx2 = -Infinity, gy2 = -Infinity;
          gr.member_ids.forEach((mid) => {
            const n = nodeMap.get(mid);
            if (!n) return;
            if (n.x < gx1) gx1 = n.x; if (n.x > gx2) gx2 = n.x;
            if (n.y < gy1) gy1 = n.y; if (n.y > gy2) gy2 = n.y;
          });
          if (!isFinite(gx1) || gx2 + NODE_W < vMinX || gx1 - NODE_W > vMaxX || gy2 + NODE_H < vMinY || gy1 - NODE_H > vMaxY) return;
          const pad = 18;
          ctx.strokeStyle = isLight ? 'rgba(56,189,248,0.45)' : 'rgba(56,189,248,0.28)';
          ctx.fillStyle = isLight ? 'rgba(56,189,248,0.04)' : 'rgba(56,189,248,0.05)';
          ctx.fillRect(gx1 - NODE_W / 2 - pad, gy1 - NODE_H / 2 - pad, (gx2 - gx1) + NODE_W + pad * 2, (gy2 - gy1) + NODE_H + pad * 2);
          ctx.strokeRect(gx1 - NODE_W / 2 - pad, gy1 - NODE_H / 2 - pad, (gx2 - gx1) + NODE_W + pad * 2, (gy2 - gy1) + NODE_H + pad * 2);
        });
        ctx.setLineDash([]);
      }

      // 2. Frustum-culled Edges (Hierarchical Cubic Bézier Bundling in Organic Mode)
      const denseEdges = resolvedEdges.length > 80;
      const endpointPos = (n) => {
        if (n.cluster_id && collapsedClusters.has(n.cluster_id)) {
          const cl = clusterMap.get(n.cluster_id);
          if (cl) return { x: cl.cx, y: cl.cy };
        }
        return n;
      };

      for (let i = 0; i < resolvedEdges.length; i++) {
        const { edge, s, t } = resolvedEdges[i];
        if (hiddenProtos.has(edge.protocol)) continue;
        if (hiddenByLeafFan.has(s.id) || hiddenByLeafFan.has(t.id)) continue;
        if (s.cluster_id && s.cluster_id === t.cluster_id && collapsedClusters.has(s.cluster_id)) continue;
        const ps = endpointPos(s), pt = endpointPos(t);
        if (Math.max(ps.x, pt.x) < vMinX || Math.min(ps.x, pt.x) > vMaxX || Math.max(ps.y, pt.y) < vMinY || Math.min(ps.y, pt.y) > vMaxY) continue;
        const isProblem = edge.status === 'down' || edge.status === 'degraded' || edge.status === 'blocked';
        const lit = !hasSpotlight
          || (focusPeers && (edge.source === focusNodeId || edge.target === focusNodeId))
          || (focusEdgeObj && focusEdgeObj.edge.id === edge.id)
          || (focusClusterSet && (focusClusterSet.has(edge.source) || focusClusterSet.has(edge.target)));

        if (lit && hasSpotlight) {
          ctx.globalAlpha = 0.95;
        } else if (!lit) {
          ctx.globalAlpha = 0.05;
        } else if (isProblem) {
          ctx.globalAlpha = 0.92;
        } else if (organic && denseEdges) {
          ctx.globalAlpha = 0.18;
        } else {
          ctx.globalAlpha = cScale < 0.25 ? 0.5 : 0.78;
        }

        ctx.strokeStyle = protoColor(edge.protocol, edge.status);
        const baseW = isProblem ? 2.4 : (lit && hasSpotlight ? 2.6 : (edge.bundle_count > 1 ? 1.8 : 1.1));
        ctx.lineWidth = baseW / Math.max(0.45, Math.min(1.5, cScale));
        if (lit && hasSpotlight) {
          ctx.setLineDash([7, 5]);
          ctx.lineDashOffset = -dashOffset;
        } else {
          ctx.setLineDash([]);
        }

        ctx.beginPath();
        ctx.moveTo(ps.x, ps.y);
        let labelX = (ps.x + pt.x) / 2, labelY = (ps.y + pt.y) / 2;
        if (organic) {
          const ca = s.cluster_id ? clusterMap.get(s.cluster_id) : null;
          const cb = t.cluster_id ? clusterMap.get(t.cluster_id) : null;
          if (ca && cb && ca.id !== cb.id && bundleBeta > 0.01) {
            const g1 = clusterGatewayPortal(ca, cb);
            const g2 = clusterGatewayPortal(cb, ca);
            const p1x = ps.x + (g1.x - ps.x) * bundleBeta;
            const p1y = ps.y + (g1.y - ps.y) * bundleBeta;
            const p2x = pt.x + (g2.x - pt.x) * bundleBeta;
            const p2y = pt.y + (g2.y - pt.y) * bundleBeta;
            ctx.bezierCurveTo(p1x, p1y, p2x, p2y, pt.x, pt.y);
            labelX = 0.125 * ps.x + 0.375 * p1x + 0.375 * p2x + 0.125 * pt.x;
            labelY = 0.125 * ps.y + 0.375 * p1y + 0.375 * p2y + 0.125 * pt.y;
          } else {
            const dx = pt.x - ps.x, dy = pt.y - ps.y;
            const qx = (ps.x + pt.x) / 2 - dy * 0.12;
            const qy = (ps.y + pt.y) / 2 + dx * 0.12;
            ctx.quadraticCurveTo(qx, qy, pt.x, pt.y);
            labelX = 0.25 * ps.x + 0.5 * qx + 0.25 * pt.x;
            labelY = 0.25 * ps.y + 0.5 * qy + 0.25 * pt.y;
          }
        } else {
          ctx.lineTo(pt.x, pt.y);
        }
        ctx.stroke();
        ctx.setLineDash([]);

        // Edge labels at high zoom or spotlight
        if (lit && (cLabelsAll || cScale >= 0.9 || (hasSpotlight && cScale >= 0.45)) && edge.label) {
          ctx.globalAlpha = 0.95;
          ctx.font = '600 10px ui-monospace, SFMono-Regular, monospace';
          const lbl = edge.bundle_count > 1 ? `${edge.label} ×${edge.bundle_count}` : edge.label;
          const tw = ctx.measureText(lbl).width + 10;
          ctx.fillStyle = isLight ? 'rgba(255,255,255,0.92)' : 'rgba(15,23,42,0.9)';
          ctx.fillRect(labelX - tw / 2, labelY - 8, tw, 16);
          ctx.fillStyle = isLight ? '#0f172a' : '#e2e8f0';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(lbl, labelX, labelY);
        }
      }

      // 2b. Leaf Fan Satellite Badges (when Condense Leaf Fans is active)
      for (const [, grp] of leafFanGroups.entries()) {
        ctx.globalAlpha = 0.85;
        for (const hid of grp.hubs) {
          const hub = nodeMap.get(hid);
          if (!hub) continue;
          ctx.strokeStyle = '#38bdf8';
          ctx.lineWidth = 2.0 / Math.max(0.5, Math.min(1.5, cScale));
          ctx.beginPath();
          ctx.moveTo(hub.x, hub.y);
          ctx.lineTo(grp.x, grp.y);
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(grp.x, grp.y, 24, 0, Math.PI * 2);
        ctx.fillStyle = isLight ? '#ffffff' : '#0f172a';
        ctx.strokeStyle = '#2dd4bf';
        ctx.lineWidth = 2.2;
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = '#2dd4bf';
        ctx.font = '700 10.5px ui-monospace, monospace';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(`×${grp.members.length}`, grp.x, grp.y - 4);
        ctx.font = '600 8.5px ui-sans-serif, system-ui, sans-serif';
        ctx.fillStyle = isLight ? '#334155' : '#cbd5e1';
        ctx.fillText('Access', grp.x, grp.y + 8);
      }

      // 3. Frustum-culled Nodes (Compact Circular Role Glyphs in Organic Mode, 3-Tier Cards in Hierarchical)
      for (let i = 0; i < currentGraph.nodes.length; i++) {
        const n = currentGraph.nodes[i];
        if (hiddenByLeafFan.has(n.id)) continue;
        if (n.cluster_id && collapsedClusters.has(n.cluster_id)) continue;
        if (n.x < vMinX || n.x > vMaxX || n.y < vMinY || n.y > vMaxY) continue;
        const lit = !hasSpotlight
          || (focusPeers && focusPeers.has(n.id))
          || (focusEdgeObj && (focusEdgeObj.s.id === n.id || focusEdgeObj.t.id === n.id))
          || (focusClusterSet && focusClusterSet.has(n.id));
        const isSel = n.id === selectedNodeId || n.id === hoveredNodeId;
        ctx.globalAlpha = lit ? 1 : 0.16;

        if (organic) {
          const r = n.kind === 'folded_cohort' ? 22 : (n.kind === 'shared_segment' ? 15 : 18);
          const accent = roleAccent(n);
          const halo = verdictColor(n.epistemic_verdict);
          // Epistemic status halo ring
          ctx.beginPath();
          ctx.arc(n.x, n.y, r + 3.2, 0, Math.PI * 2);
          ctx.strokeStyle = isSel ? '#38bdf8' : halo;
          ctx.lineWidth = isSel ? 3.0 : 2.0;
          ctx.stroke();
          // Compact circular glyph body
          ctx.beginPath();
          ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
          ctx.fillStyle = isLight ? '#ffffff' : '#0f172a';
          ctx.strokeStyle = isSel ? '#38bdf8' : accent;
          ctx.lineWidth = isSel ? 2.4 : 1.6;
          ctx.fill();
          ctx.stroke();
          // Role icon inside circle
          if (cScale >= 0.22) {
            ctx.fillStyle = accent;
            ctx.font = '700 13px ui-sans-serif, system-ui, sans-serif';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(roleGlyphChar(n), n.x, n.y + 0.5);
          }
          // Zoom-aware clean pill label below glyph
          if (isSel || cScale >= 0.38 || (hasSpotlight && lit)) {
            const shortLbl = n.label.length > 20 ? `${n.label.slice(0, 19)}…` : n.label;
            ctx.font = '600 10px ui-monospace, SFMono-Regular, monospace';
            const tw = ctx.measureText(shortLbl).width + 10;
            const ly = n.y + r + 11;
            ctx.fillStyle = isLight ? 'rgba(255,255,255,0.9)' : 'rgba(15,23,42,0.88)';
            ctx.beginPath();
            ctx.roundRect(n.x - tw / 2, ly - 7.5, tw, 15, 7);
            ctx.fill();
            ctx.fillStyle = isLight ? '#0f172a' : '#f1f5f9';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText(shortLbl, n.x, ly);
            if ((isSel || cScale >= 0.8) && !cCompact && n.role) {
              ctx.font = '500 9px ui-sans-serif, system-ui, sans-serif';
              ctx.fillStyle = isLight ? '#475569' : '#94a3b8';
              ctx.fillText([n.role, n.platform || ''].filter(Boolean).join(' · '), n.x, ly + 13);
            }
          }
        } else if (cScale < 0.25) {
          const r = n.kind === 'folded_cohort' ? 24 : 14;
          ctx.beginPath();
          ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
          ctx.fillStyle = isSel ? '#38bdf8' : (n.kind === 'folded_cohort' ? '#6366f1' : verdictColor(n.epistemic_verdict));
          ctx.fill();
          if (isSel) { ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 4; ctx.stroke(); }
        } else if (cScale < 0.65 || cCompact) {
          const bw = 172, bh = 36, bx = n.x - bw / 2, by = n.y - bh / 2;
          ctx.fillStyle = isLight ? '#ffffff' : '#111827';
          ctx.strokeStyle = isSel ? '#38bdf8' : (n.kind === 'folded_cohort' ? '#818cf8' : (isLight ? '#cbd5e1' : '#334155'));
          ctx.lineWidth = isSel ? 2.6 : 1.4;
          ctx.fillRect(bx, by, bw, bh);
          ctx.strokeRect(bx, by, bw, bh);
          ctx.fillStyle = verdictColor(n.epistemic_verdict);
          ctx.fillRect(bx, by, 4, bh);
          ctx.fillStyle = isLight ? '#0f172a' : '#f1f5f9';
          ctx.font = '600 11.5px ui-monospace, SFMono-Regular, monospace';
          ctx.textAlign = 'left';
          ctx.textBaseline = 'middle';
          const shortLbl = n.label.length > 22 ? `${n.label.slice(0, 21)}…` : n.label;
          ctx.fillText(shortLbl, bx + 11, n.y);
        } else {
          const bx = n.x - NODE_W / 2, by = n.y - NODE_H / 2;
          ctx.fillStyle = isLight ? '#ffffff' : '#0f172a';
          ctx.strokeStyle = isSel ? '#38bdf8' : (n.is_snowflake ? '#f59e0b' : (n.kind === 'folded_cohort' ? '#818cf8' : (isLight ? '#cbd5e1' : '#334155')));
          ctx.lineWidth = isSel ? 2.8 : 1.4;
          ctx.fillRect(bx, by, NODE_W, NODE_H);
          ctx.strokeRect(bx, by, NODE_W, NODE_H);
          ctx.fillStyle = verdictColor(n.epistemic_verdict);
          ctx.fillRect(bx, by, 5, NODE_H);
          ctx.fillStyle = isLight ? '#0f172a' : '#f8fafc';
          ctx.font = '600 12px ui-monospace, SFMono-Regular, monospace';
          ctx.textAlign = 'left';
          ctx.textBaseline = 'top';
          const title = n.label.length > 24 ? `${n.label.slice(0, 23)}…` : n.label;
          ctx.fillText(title, bx + 12, by + 10);
          ctx.fillStyle = isLight ? '#475569' : '#94a3b8';
          ctx.font = '500 10.5px -apple-system, BlinkMacSystemFont, sans-serif';
          const sub = [n.role, n.platform || '', n.tier_label || ''].filter(Boolean).join(' · ');
          ctx.fillText(sub.length > 30 ? `${sub.slice(0, 29)}…` : sub, bx + 12, by + 30);
        }
      }
      ctx.restore();

      if (hasSpotlight && canvasActive) {
        dashOffset = (dashOffset + 0.45) % 24;
        scheduleDraw();
      }
    };

    const scheduleDraw = () => {
      if (!rafPending && canvasActive) {
        rafPending = true;
        requestAnimationFrame(draw);
      }
    };
    window.__hcCanvasRedraw = scheduleDraw;

    // Velocity-Verlet local drag relaxation (60fps) for dragged node neighbors
    const relaxLocalPhysics = (draggedNode) => {
      if (!physicsLive || !draggedNode) return;
      const peers = adjMap.get(draggedNode.id);
      if (!peers) return;
      const nbrs = Array.from(peers).filter((id) => id !== draggedNode.id).map((id) => nodeMap.get(id)).filter(Boolean);
      const rest = 88;
      for (const nb of nbrs) {
        const dx = nb.x - draggedNode.x, dy = nb.y - draggedNode.y;
        const d = Math.hypot(dx, dy) || 1;
        const f = (rest - d) * 0.09;
        nb._vx = ((nb._vx || 0) + (dx / d) * f) * 0.72;
        nb._vy = ((nb._vy || 0) + (dy / d) * f) * 0.72;
        nb.x += nb._vx;
        nb.y += nb._vy;
      }
      // Gentle pairwise repulsion among immediate neighbors so they glide around each other
      for (let i = 0; i < nbrs.length; i++) {
        for (let j = i + 1; j < nbrs.length; j++) {
          const a = nbrs[i], b = nbrs[j];
          const dx = b.x - a.x, dy = b.y - a.y;
          const d = Math.hypot(dx, dy) || 1;
          if (d < 52) {
            const push = (52 - d) * 0.18;
            a.x -= (dx / d) * push; a.y -= (dy / d) * push;
            b.x += (dx / d) * push; b.y += (dy / d) * push;
          }
        }
      }
      if (draggedNode.cluster_id) {
        const cl = clusterMap.get(draggedNode.cluster_id);
        if (cl) recomputeClusterGeometry(cl);
      }
    };

    const setCanvasMode = (enabled) => {
      canvasActive = enabled || !svg;
      stage.dataset.renderMode = canvasActive ? 'canvas' : 'svg';
      canvasEl.style.display = canvasActive ? 'block' : 'none';
      if (svgHost) svgHost.style.display = canvasActive ? 'none' : 'block';
      if (toggleBtn) toggleBtn.textContent = canvasActive ? 'Canvas (60fps)' : 'SVG / Canvas';
      if (canvasActive) fitCanvas2D(true);
    };

    if (toggleBtn) {
      toggleBtn.addEventListener('click', () => {
        if (!svg) return;
        setCanvasMode(!canvasActive);
      });
    }

    // Wire new Phase 3 Canvas controls: Bundle Tightness (β), Physics Pin, Condense Leaf Fans
    const betaSlider = $('viz-bundle-beta');
    if (betaSlider) {
      betaSlider.addEventListener('input', () => {
        bundleBeta = Number(betaSlider.value) || 0;
        scheduleDraw();
      });
    }
    const physicsBtn = $('viz-physics-toggle');
    if (physicsBtn) {
      physicsBtn.addEventListener('click', () => {
        physicsLive = !physicsLive;
        physicsBtn.textContent = physicsLive ? 'Physics: Live' : 'Physics: Pinned';
        physicsBtn.classList.toggle('is-active', !physicsLive);
      });
    }
    const leafFansBtn = $('viz-leaf-fans-toggle');
    if (leafFansBtn) {
      leafFansBtn.addEventListener('click', () => {
        condenseLeafFans = !condenseLeafFans;
        expandedFanKeys.clear();
        leafFansBtn.classList.toggle('is-active', condenseLeafFans);
        leafFansBtn.textContent = condenseLeafFans ? 'Leaf Fans: Condensed' : 'Condense Leaf Fans';
        rebuildLeafFans();
        scheduleDraw();
      });
    }

    // Pan, Trackpad Pinch-Zoom, Node/Cluster Drag Physics, Double-Click Cluster Collapse & Click
    let cPanning = false, cMoved = false, cStartX = 0, cStartY = 0, cBaseTx = 0, cBaseTy = 0;
    let draggingNode = null, draggingCluster = null, dragLastW = { wx: 0, wy: 0 };

    canvasEl.addEventListener('wheel', (ev) => {
      if (!canvasActive) return;
      ev.preventDefault();
      const rect = canvasEl.getBoundingClientRect();
      if (ev.ctrlKey) {
        zoomCanvasAt(Math.exp(-ev.deltaY * 0.012), ev.clientX - rect.left, ev.clientY - rect.top);
      } else if (!ev.metaKey) {
        cTx -= ev.deltaX;
        cTy -= ev.deltaY;
        scheduleDraw();
      }
    }, { passive: false });

    canvasEl.addEventListener('pointerdown', (ev) => {
      if (!canvasActive) return;
      const rect = canvasEl.getBoundingClientRect();
      const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      cMoved = false;
      cStartX = ev.clientX; cStartY = ev.clientY;
      dragLastW = { wx, wy };

      if (isOrganic()) {
        const cid = hitTestClusterHeader(wx, wy);
        if (cid) {
          draggingCluster = clusterMap.get(cid) || null;
          stage.classList.add('is-panning');
          return;
        }
        const hitN = hitTestNode(wx, wy);
        if (hitN) {
          draggingNode = hitN;
          stage.classList.add('is-panning');
          return;
        }
      }
      cPanning = true;
      stage.classList.add('is-panning');
      cBaseTx = cTx; cBaseTy = cTy;
    });

    window.addEventListener('pointermove', (ev) => {
      if (!canvasActive) return;
      const rect = canvasEl.getBoundingClientRect();
      const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      if (draggingNode) {
        if (Math.abs(ev.clientX - cStartX) > 3 || Math.abs(ev.clientY - cStartY) > 3) cMoved = true;
        draggingNode.x = wx;
        draggingNode.y = wy;
        relaxLocalPhysics(draggingNode);
        scheduleDraw();
      } else if (draggingCluster) {
        if (Math.abs(ev.clientX - cStartX) > 3 || Math.abs(ev.clientY - cStartY) > 3) cMoved = true;
        const dwx = wx - dragLastW.wx, dwy = wy - dragLastW.wy;
        dragLastW = { wx, wy };
        draggingCluster.cx += dwx;
        draggingCluster.cy += dwy;
        for (const mid of (draggingCluster.member_ids || [])) {
          const m = nodeMap.get(mid);
          if (m) { m.x += dwx; m.y += dwy; }
        }
        if (Array.isArray(draggingCluster.hull)) {
          draggingCluster.hull = draggingCluster.hull.map(([hx, hy]) => [hx + dwx, hy + dwy]);
        }
        scheduleDraw();
      } else if (cPanning) {
        const dx = ev.clientX - cStartX, dy = ev.clientY - cStartY;
        if (Math.abs(dx) > 3 || Math.abs(dy) > 3) cMoved = true;
        cTx = cBaseTx + dx; cTy = cBaseTy + dy;
        scheduleDraw();
      } else if (ev.target === canvasEl) {
        const cid = isOrganic() ? hitTestClusterHeader(wx, wy) : null;
        const n = cid ? null : hitTestNode(wx, wy);
        const e = (cid || n) ? null : hitTestEdge(wx, wy);
        const nextN = n ? n.id : null, nextE = e ? e.id : null;
        if (nextN !== hoveredNodeId || nextE !== hoveredEdgeId || cid !== hoveredClusterId) {
          hoveredNodeId = nextN; hoveredEdgeId = nextE; hoveredClusterId = cid;
          canvasEl.style.cursor = (nextN || nextE || cid) ? 'pointer' : 'grab';
          scheduleDraw();
        }
      }
    });

    window.addEventListener('pointerup', () => {
      if (draggingNode || draggingCluster) {
        rebuildSpatialGrid();
        if (condenseLeafFans) rebuildLeafFans();
        draggingNode = null;
        draggingCluster = null;
        stage.classList.remove('is-panning');
        scheduleDraw();
        return;
      }
      if (!cPanning) return;
      cPanning = false;
      stage.classList.remove('is-panning');
    });

    canvasEl.addEventListener('dblclick', (ev) => {
      if (!canvasActive || !isOrganic()) return;
      const rect = canvasEl.getBoundingClientRect();
      const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      const cid = hitTestClusterHeader(wx, wy);
      if (cid) {
        if (collapsedClusters.has(cid)) collapsedClusters.delete(cid); else collapsedClusters.add(cid);
        scheduleDraw();
      }
    });

    canvasEl.addEventListener('click', (ev) => {
      if (!canvasActive || cMoved) return;
      const rect = canvasEl.getBoundingClientRect();
      const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      const fanSig = hitTestLeafFan(wx, wy);
      if (fanSig) {
        expandedFanKeys.add(fanSig);
        rebuildLeafFans();
        scheduleDraw();
        return;
      }
      const n = hitTestNode(wx, wy);
      if (n) { openDeviceInspector(n.id); scheduleDraw(); return; }
      const e = hitTestEdge(wx, wy);
      if (e) { openEdgeInspector(e.id); scheduleDraw(); return; }
      closeDrawer();
    });

    // Phase 1.3: AJAX /graph?compact=true Transitions + history.pushState + 250ms Position Interpolation
    const swapGraphAjax = async (params, pushHistory = true) => {
      const snapId = params.get('snapshot') || meta?.snapshot;
      if (!snapId) return false;
      const apiParams = new URLSearchParams();
      ['lens', 'group_by', 'layout', 'include_mgmt', 'fold', 'expand_cohort', 'node_regex', 'cohort_regex', 'expand_all', 'coi', 'coi_hops'].forEach((k) => {
        const v = params.get(k);
        if (v !== null && v !== '') apiParams.set(k, v);
      });
      apiParams.set('compact', 'true');
      try {
        const res = await fetch(`/api/v1/snapshots/${encodeURIComponent(snapId)}/graph?${apiParams.toString()}`);
        if (!res.ok) return false;
        const nextGraph = await res.json();
        const prevPos = new Map();
        (currentGraph.nodes || []).forEach((n) => prevPos.set(n.id, { x: n.x, y: n.y }));
        const targets = new Map();
        (nextGraph.nodes || []).forEach((n) => targets.set(n.id, { x: n.x, y: n.y }));

        collapsedClusters.clear();
        expandedFanKeys.clear();
        indexGraph(nextGraph);
        if (!canvasActive) setCanvasMode(true);

        if (pushHistory && window.history?.pushState) {
          const nextUrl = `/?${params.toString()}`;
          window.history.pushState({ hcTopo: params.toString() }, '', nextUrl);
        }
        // Sync active lens pill & form hidden lens input
        const nextLens = params.get('lens') || nextGraph.lens || 'l3_routing';
        $$('[data-lens-pill]').forEach((el) => el.classList.toggle('active', el.getAttribute('data-lens-pill') === nextLens));
        const form = $('topo-projection-form');
        const lensInput = form?.querySelector('input[name="lens"]');
        if (lensInput) lensInput.value = nextLens;

        // Smooth 250ms ease-out cubic position interpolation
        const startTime = performance.now();
        const dur = 250;
        const stepAnim = (now) => {
          const rawT = Math.min(1, (now - startTime) / dur);
          const ease = 1 - Math.pow(1 - rawT, 3);
          for (const n of currentGraph.nodes) {
            const p0 = prevPos.get(n.id);
            const p1 = targets.get(n.id);
            if (p0 && p1) {
              n.x = p0.x + (p1.x - p0.x) * ease;
              n.y = p0.y + (p1.y - p0.y) * ease;
            }
          }
          if (rawT < 1) {
            scheduleDraw();
            requestAnimationFrame(stepAnim);
          } else {
            for (const n of currentGraph.nodes) {
              const p1 = targets.get(n.id);
              if (p1) { n.x = p1.x; n.y = p1.y; }
            }
            rebuildSpatialGrid();
            fitCanvas2D();
          }
        };
        if (prevPos.size > 0 && currentGraph.nodes.some((n) => prevPos.has(n.id))) {
          requestAnimationFrame(stepAnim);
        } else {
          fitCanvas2D();
        }
        return true;
      } catch {
        return false;
      }
    };
    window.__hcSwapGraphAjax = swapGraphAjax;

    const projForm = $('topo-projection-form');
    if (projForm) {
      projForm.addEventListener('submit', async (ev) => {
        if (!canvasActive) return;
        ev.preventDefault();
        const fd = new FormData(projForm);
        const params = new URLSearchParams();
        for (const [k, v] of fd.entries()) {
          if (typeof v === 'string' && v.trim() !== '') params.set(k, v);
        }
        const ok = await swapGraphAjax(params, true);
        if (!ok) projForm.submit();
      });
    }
    $$('[data-lens-pill]').forEach((pill) => {
      pill.addEventListener('click', async (ev) => {
        if (!canvasActive || ev.metaKey || ev.ctrlKey || ev.shiftKey) return;
        const href = pill.getAttribute('href');
        if (!href) return;
        ev.preventDefault();
        const u = new URL(href, window.location.origin);
        const ok = await swapGraphAjax(u.searchParams, true);
        if (!ok) window.location.href = href;
      });
    });
    window.addEventListener('popstate', () => {
      if (!canvasActive) return;
      const params = new URLSearchParams(window.location.search);
      if (params.get('tab') === 'topology' || !params.get('tab')) {
        void swapGraphAjax(params, false);
      }
    });

    // Wire shared toolbar buttons & protocol chips when Canvas mode is active
    onClick('viz-zoom-in', () => { if (canvasActive) { const r = stage.getBoundingClientRect(); zoomCanvasAt(1.22, r.width / 2, r.height / 2); } });
    onClick('viz-zoom-out', () => { if (canvasActive) { const r = stage.getBoundingClientRect(); zoomCanvasAt(0.82, r.width / 2, r.height / 2); } });
    onClick('viz-fit', () => { if (canvasActive) fitCanvas2D(); });
    onClick('viz-reset', () => { if (canvasActive) { closeDrawer(); fitCanvas2D(); } });
    onClick('viz-density-toggle', () => { cCompact = !cCompact; scheduleDraw(); });
    onClick('viz-labels-toggle', () => { cLabelsAll = !cLabelsAll; scheduleDraw(); });
    $$('[data-proto-toggle]').forEach((chip) => {
      chip.addEventListener('click', () => {
        const p = chip.getAttribute('data-proto-toggle');
        if (!p) return;
        if (chip.classList.contains('is-off')) hiddenProtos.add(p); else hiddenProtos.delete(p);
        scheduleDraw();
      });
    });

    if (typeof ResizeObserver !== 'undefined') {
      new ResizeObserver(() => { if (canvasActive) scheduleDraw(); }).observe(stage);
    }
    if (canvasActive) setCanvasMode(true);
  })();

  // 2c. Saved Custom Regex Cohorts (localStorage preset chips)
  (() => {
    const bar = $('saved-cohorts-bar');
    const saveBtn = $('save-cohort-btn');
    const form = $('topo-projection-form');
    if (!bar || !form) return;
    const STORE_KEY = 'hc_saved_cohorts';
    const loadSaved = () => {
      try { const v = JSON.parse(readStore(STORE_KEY) || '[]'); return Array.isArray(v) ? v : []; }
      catch { return []; }
    };
    const persist = (items) => writeStore(STORE_KEY, JSON.stringify(items.slice(0, 20)));
    const renderBar = () => {
      const items = loadSaved();
      if (!items.length) { bar.style.display = 'none'; bar.innerHTML = ''; return; }
      bar.style.display = 'flex';
      bar.innerHTML = `<span class="muted" style="font-weight:600;">Saved Cohorts:</span>` +
        items.map((it, idx) =>
          `<span class="saved-cohort-chip" data-saved-idx="${idx}" title="Apply ${escapeHtml(it.node_regex || '')} ${escapeHtml(it.cohort_regex || '')}">${escapeHtml(it.label)}<button type="button" class="saved-cohort-del" data-del-idx="${idx}" aria-label="Delete cohort">×</button></span>`
        ).join('');
      $$('.saved-cohort-chip', bar).forEach((chip) => {
        chip.addEventListener('click', (ev) => {
          if (ev.target.closest('.saved-cohort-del')) return;
          const it = loadSaved()[Number(chip.getAttribute('data-saved-idx'))];
          if (!it) return;
          const nr = form.querySelector('[name="node_regex"]');
          const cr = form.querySelector('[name="cohort_regex"]');
          if (nr) nr.value = it.node_regex || '';
          if (cr) cr.value = it.cohort_regex || '';
          form.requestSubmit();
        });
      });
      $$('.saved-cohort-del', bar).forEach((btn) => {
        btn.addEventListener('click', (ev) => {
          ev.stopPropagation();
          const idx = Number(btn.getAttribute('data-del-idx'));
          const items = loadSaved();
          items.splice(idx, 1);
          persist(items);
          renderBar();
        });
      });
    };
    saveBtn?.addEventListener('click', () => {
      const nr = (form.querySelector('[name="node_regex"]')?.value || '').trim();
      const cr = (form.querySelector('[name="cohort_regex"]')?.value || '').trim();
      if (!nr && !cr) return;
      const defaultLabel = nr || cr;
      const label = (window.prompt('Cohort preset label:', defaultLabel) || defaultLabel).trim();
      if (!label) return;
      const items = loadSaved().filter((x) => x.label !== label);
      items.unshift({ label, node_regex: nr, cohort_regex: cr });
      persist(items);
      renderBar();
    });
    renderBar();
  })();

  // 2d. Resizable UI Panels (Drawers, Canvas Stage, 2-Pane & 3-Pane Split Grids + localStorage + dblclick reset)
  (() => {
    const sizeKey = (k) => `hc_panel_size:${k}`;
    // Restore and bind single-element x-left / y-bottom resize handles
    $$('.panel-resize-handle[data-resize-target]').forEach((handle) => {
      const key = handle.getAttribute('data-resize-key') || '';
      const target = $(handle.getAttribute('data-resize-target') || '');
      const axis = handle.getAttribute('data-resize-axis') || 'x-left';
      const minV = Number(handle.getAttribute('data-resize-min') || 260);
      const maxV = Number(handle.getAttribute('data-resize-max') || 1100);
      const defV = Number(handle.getAttribute('data-resize-default') || 420);
      if (!target) return;

      const applyVal = (v) => {
        const clamped = Math.max(minV, Math.min(maxV, Math.round(v)));
        if (axis === 'x-left') {
          target.style.width = `${clamped}px`;
          if (typeof window.__hcSyncDrawerReserve === 'function') window.__hcSyncDrawerReserve();
        } else if (axis === 'y-bottom') { target.style.height = `${clamped}px`; target.style.maxHeight = `${maxV}px`; }
        if (typeof window.__hcCanvasRedraw === 'function') window.__hcCanvasRedraw();
      };
      const saved = Number(readStore(sizeKey(key)));
      if (saved && !Number.isNaN(saved)) applyVal(saved);

      handle.addEventListener('dblclick', (ev) => {
        ev.stopPropagation();
        try { localStorage.removeItem(sizeKey(key)); } catch {}
        applyVal(defV);
      });
      handle.addEventListener('pointerdown', (ev) => {
        ev.preventDefault(); ev.stopPropagation();
        handle.classList.add('is-dragging');
        document.body.classList.add('is-resizing');
        const startX = ev.clientX, startY = ev.clientY;
        const rect = target.getBoundingClientRect();
        const startSize = axis === 'x-left' ? rect.width : rect.height;
        const onMove = (me) => {
          const delta = axis === 'x-left' ? (startX - me.clientX) : (me.clientY - startY);
          applyVal(startSize + delta);
        };
        const onUp = () => {
          handle.classList.remove('is-dragging');
          document.body.classList.remove('is-resizing');
          const cur = axis === 'x-left' ? target.getBoundingClientRect().width : target.getBoundingClientRect().height;
          if (key) writeStore(sizeKey(key), String(Math.round(cur)));
          window.removeEventListener('pointermove', onMove);
          window.removeEventListener('pointerup', onUp);
        };
        window.addEventListener('pointermove', onMove);
        window.addEventListener('pointerup', onUp);
      });
    });

    // Restore and bind multi-column CSS grid splitters (Explorer 3-pane & Topology 2-pane)
    $$('[data-split-key]').forEach((grid) => {
      const key = grid.getAttribute('data-split-key') || '';
      const defTracks = grid.getAttribute('data-split-default') || '';
      const savedTracks = readStore(sizeKey(key));
      if (savedTracks) grid.style.gridTemplateColumns = savedTracks;
      $$('.panel-resize-col[data-resize-grid]', grid).forEach((handle) => {
        const colIdx = Number(handle.getAttribute('data-resize-col') || 0);
        handle.addEventListener('dblclick', (ev) => {
          ev.stopPropagation();
          try { localStorage.removeItem(sizeKey(key)); } catch {}
          grid.style.gridTemplateColumns = '';
        });
        handle.addEventListener('pointerdown', (ev) => {
          ev.preventDefault(); ev.stopPropagation();
          handle.classList.add('is-dragging');
          document.body.classList.add('is-resizing');
          const children = Array.from(grid.children).filter((el) => !el.classList.contains('panel-resize-col'));
          const widths = children.map((el) => el.getBoundingClientRect().width);
          const startX = ev.clientX;
          const onMove = (me) => {
            const dx = me.clientX - startX;
            const next = widths.slice();
            const minCol = 200;
            const pairTotal = widths[colIdx] + widths[colIdx + 1];
            const leftW = Math.max(minCol, Math.min(pairTotal - minCol, widths[colIdx] + dx));
            next[colIdx] = leftW;
            next[colIdx + 1] = pairTotal - leftW;
            const totalW = next.reduce((a, b) => a + b, 0) || 1;
            const frs = next.map((w) => `${(w / totalW * next.length).toFixed(3)}fr`);
            grid.style.gridTemplateColumns = frs.join(' 8px ');
          };
          const onUp = () => {
            handle.classList.remove('is-dragging');
            document.body.classList.remove('is-resizing');
            if (key && grid.style.gridTemplateColumns) writeStore(sizeKey(key), grid.style.gridTemplateColumns);
            window.removeEventListener('pointermove', onMove);
            window.removeEventListener('pointerup', onUp);
          };
          window.addEventListener('pointermove', onMove);
          window.addEventListener('pointerup', onUp);
        });
      });
      if (!savedTracks && defTracks && !grid.style.gridTemplateColumns) {
        // Default CSS class handles initial columns cleanly
      }
    });
  })();

  // 3. Animated Flow / Policy-Path Playback
  const renderFlowPlayback = (report) => {
    const timelineHost = $('flow-timeline-host'), flowLayer = $('viz-flow-layer');
    if (!timelineHost || !report) return;
    if (playTimer) { clearInterval(playTimer); playTimer = null; }
    if (flowLayer) flowLayer.innerHTML = '';

    const hops = [];
    const firstTrace = Array.isArray(report.traces) ? report.traces[0] : null;
    if (firstTrace && Array.isArray(firstTrace.hops)) {
      firstTrace.hops.forEach((h) => {
        const node = h.node || h.device || h.hostname || '';
        const action = h.disposition || h.action || h.steps?.[h.steps.length - 1]?.action || 'FORWARD';
        if (node) hops.push({ node, action });
      });
    }
    if (!hops.length && Array.isArray(report.table?.rows)) {
      report.table.rows.forEach((r) => {
        const vals = r.values || r;
        const node = vals.node || vals.hop_node || vals.start_node;
        if (node && !hops.some((x) => x.node === node)) hops.push({ node: String(node), action: String(vals.disposition || vals.status || 'HOP') });
      });
    }

    const badge = `<span class="pill ${report.accepted ? 'pill-ok' : 'pill-err'}">${report.accepted ? 'ACCEPTED / DELIVERED' : 'DROPPED / UNREACHABLE'}</span>`;
    if (!hops.length) {
      timelineHost.innerHTML = `<div class="hop-timeline">${badge}<span class="muted">Epistemic: ${escapeHtml(report.epistemic_verdict || 'proven')}</span></div>`;
      return;
    }

    let activeStep = 0;
    const drawOverlay = (upTo) => {
      if (!flowLayer || !graph) return;
      const byId = new Map(graph.nodes.map((n) => [n.id, n]));
      let markup = '';
      for (let i = 0; i < Math.min(upTo, hops.length - 1); i++) {
        const a = byId.get(hops[i].node), b = byId.get(hops[i + 1].node);
        if (a && b) markup += `<line class="viz-flow-path" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" marker-end="url(#viz-arrow-flow)"/>`;
      }
      for (let i = 0; i <= Math.min(upTo, hops.length - 1); i++) {
        const n = byId.get(hops[i].node);
        if (n) {
          markup += `<g><circle cx="${n.x - 74}" cy="${n.y - 24}" r="11" fill="#0284c7" stroke="#fff" stroke-width="1.8"/>` +
            `<text x="${n.x - 74}" y="${n.y - 20}" fill="#fff" font-family="ui-monospace,monospace" font-size="10" font-weight="700" text-anchor="middle">${i + 1}</text></g>`;
        }
      }
      flowLayer.innerHTML = markup;
      $$('.hop-step', timelineHost).forEach((el, idx) => el.classList.toggle('is-active', idx === upTo));
    };

    timelineHost.innerHTML = `<div class="hop-timeline">${badge}` +
      `<button type="button" class="btn btn-ghost btn-sm" id="hop-play-btn">▶ Play</button>` +
      `<button type="button" class="btn btn-ghost btn-sm" id="hop-clear-btn">Clear</button>` +
      hops.map((h, i) => `<button type="button" class="hop-step" data-hop-idx="${i}"><span class="mono">${i + 1}.</span> ${escapeHtml(h.node)} <span class="muted">${escapeHtml(h.action)}</span></button>`).join('<span class="muted">→</span>') +
      `</div>`;

    drawOverlay(hops.length - 1);
    $$('.hop-step', timelineHost).forEach((el) => el.addEventListener('click', () => {
      activeStep = Number(el.getAttribute('data-hop-idx') || 0);
      drawOverlay(activeStep);
      focusNode(hops[activeStep].node);
    }));
    onClick('hop-play-btn', () => {
      if (playTimer) { clearInterval(playTimer); playTimer = null; return; }
      activeStep = 0; drawOverlay(0);
      playTimer = setInterval(() => { activeStep = (activeStep + 1) % hops.length; drawOverlay(activeStep); }, 900);
    });
    onClick('hop-clear-btn', () => {
      if (playTimer) { clearInterval(playTimer); playTimer = null; }
      if (flowLayer) flowLayer.innerHTML = '';
      timelineHost.innerHTML = '';
    });
  };
  if (traceData) renderFlowPlayback(traceData);

  // 3b. Live AJAX Flow Trace / Policy-Path submission
  const traceForm = $('studio-trace-form');
  if (traceForm && meta.snapshot) {
    traceForm.addEventListener('submit', async (ev) => {
      const val = (name) => traceForm.querySelector(`[name="${name}"]`)?.value?.trim() || '';
      const startNode = val('trace_src_node'), srcIp = val('trace_src_ip'), dstIp = val('trace_dst_ip'), mode = val('trace_mode') || 'trace';
      if (!startNode || !srcIp || !dstIp) return;
      ev.preventDefault();
      const timelineHost = $('flow-timeline-host');
      if (timelineHost) timelineHost.innerHTML = `<div class="hop-timeline"><span class="muted">Running ${escapeHtml(mode)} from ${escapeHtml(startNode)} (${escapeHtml(srcIp)} → ${escapeHtml(dstIp)})...</span></div>`;
      try {
        const res = await postJson(snapApi(mode === 'policy_path' ? '/policy-path' : '/trace'), {
          start_node: startNode, src_ip: srcIp, dst_ip: dstIp, protocol: 'tcp', dst_port: 443
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        traceData = await res.json();
        renderFlowPlayback(traceData);
      } catch (err) {
        if (timelineHost) timelineHost.innerHTML = `<div class="hop-timeline"><span class="pill pill-err">Trace failed: ${escapeHtml(err.message || err)}</span></div>`;
      }
    });
  }

  // 3c. Instant Protocol Layer Filter Chips
  const hiddenProtos = new Set();
  $$('[data-proto-toggle]').forEach((chip) => {
    chip.addEventListener('click', () => {
      const proto = chip.getAttribute('data-proto-toggle') || '';
      const off = !hiddenProtos.has(proto);
      if (off) hiddenProtos.add(proto); else hiddenProtos.delete(proto);
      chip.classList.toggle('is-off', off);
      if (svg) $$('.viz-edge', svg).forEach((el) => { el.style.display = hiddenProtos.has(el.getAttribute('data-protocol') || '') ? 'none' : ''; });
    });
  });

  // 4. Global Command Palette (⌘K / Ctrl+K / '/')
  const cmdModal = $('studio-cmd-modal'), cmdInput = $('studio-cmd-input'), cmdList = $('studio-cmd-list');
  let cmdItems = [], cmdIndex = 0, cmdSearchTimer = null, cmdRemoteItems = [], cmdLastRemoteQuery = '';
  const closeCmd = bindModal(cmdModal, null);

  const buildCommandItems = () => {
    const out = [], snapEnc = enc(meta.snapshot || '');
    (graph?.nodes || []).forEach((n) => out.push({
      type: 'Device', title: n.label,
      sub: [n.role, n.platform, n.metadata?.ips, n.metadata?.vrf_list].filter(Boolean).join(' ') || n.epistemic_verdict,
      action: () => { closeCmd(); focusNode(n.id); openDeviceInspector(n.id); },
    }));
    (graph?.edges || []).forEach((e) => out.push({
      type: 'Link', title: `${e.source} ↔ ${e.target}`, sub: `${e.protocol.toUpperCase()} · ${e.label}`,
      action: () => { closeCmd(); openEdgeInspector(e.id); },
    }));
    catalog.forEach((c) => out.push({
      type: c.kind === 'example_dir' ? 'Example' : 'Scenario', title: c.id,
      sub: `${c.device_count} devices · ${c.preset_count} presets${c.loaded ? ' · loaded' : ''}`,
      action: () => {
        const f = document.createElement('form');
        f.method = 'post'; f.action = '/ui/load-dataset';
        f.innerHTML = `<input type="hidden" name="dataset_id" value="${escapeHtml(c.id)}"/><input type="hidden" name="tab" value="${escapeHtml(meta.tab || 'topology')}"/>`;
        document.body.appendChild(f); f.submit();
      },
    }));
    if (meta.snapshot) {
      ['neutral_query', 'routes', 'bgp_session_compatibility', 'ospf_session_compatibility', 'interfaces', 'site_symmetry', 'unknowns'].forEach((q) => out.push({
        type: 'Question', title: q, sub: 'Run in Question Workbench',
        action: () => { window.location.href = `/?snapshot=${snapEnc}&tab=workbench&question=${enc(q)}`; },
      }));
    }
    return out;
  };

  const renderCmdItemsNow = (needle) => {
    if (!cmdList) return;
    const combined = [
      ...cmdRemoteItems,
      ...cmdItems.filter((it) => !needle || `${it.type} ${it.title} ${it.sub}`.toLowerCase().includes(needle)),
    ].slice(0, 40);
    cmdIndex = Math.min(cmdIndex, Math.max(0, combined.length - 1));
    cmdList._filtered = combined;
    if (!combined.length) {
      cmdList.innerHTML = `<div class="muted" style="padding:18px;text-align:center;">No matching devices, links, datasets, or questions.</div>`;
      return;
    }
    cmdList.innerHTML = combined.map((it, idx) =>
      `<div class="cmd-item${idx === cmdIndex ? ' is-active' : ''}" data-cmd-idx="${idx}">` +
      `<div><strong>${escapeHtml(it.title)}</strong><div class="muted" style="font-size:11.5px;">${escapeHtml(it.sub)}</div></div>${pill(it.type)}</div>`
    ).join('');
    $$('.cmd-item', cmdList).forEach((el) => el.addEventListener('click', () => combined[Number(el.getAttribute('data-cmd-idx'))]?.action()));
  };

  const renderCmdList = (q) => {
    if (!cmdList) return;
    const needle = (q || '').trim().toLowerCase();
    if (!needle) { cmdRemoteItems = []; cmdLastRemoteQuery = ''; }
    renderCmdItemsNow(needle);
    if (meta.largeFleet && meta.snapshot && needle.length >= 1 && needle !== cmdLastRemoteQuery) {
      clearTimeout(cmdSearchTimer);
      cmdSearchTimer = setTimeout(async () => {
        cmdLastRemoteQuery = needle;
        const snapEnc = enc(meta.snapshot), lensEnc = enc(meta.lens || 'l3_routing');
        try {
          const res = await fetch(snapApi(`/devices?q=${enc(needle)}&limit=25`));
          if (!res.ok || cmdLastRemoteQuery !== needle) return;
          const devs = await res.json();
          cmdRemoteItems = (Array.isArray(devs) ? devs : []).map((dev) => ({
            type: 'Focus CoI', title: dev, sub: 'Hydrate device + 2-hop Cone of Influence on canvas',
            action: () => { window.location.href = topoHref(`coi=${enc(dev)}&coi_hops=2`); },
          }));
          renderCmdItemsNow(needle);
        } catch {}
      }, 120);
    }
  };

  const openCmd = () => {
    if (!cmdModal) return;
    cmdItems = buildCommandItems(); cmdIndex = 0;
    cmdModal.classList.add('is-open');
    if (cmdInput) { cmdInput.value = ''; cmdInput.focus(); }
    renderCmdList('');
  };

  onClick('studio-cmd-trigger', openCmd);
  cmdInput?.addEventListener('input', () => { cmdIndex = 0; renderCmdList(cmdInput.value); });
  cmdInput?.addEventListener('keydown', (ev) => {
    const list = cmdList?._filtered || [];
    if (ev.key === 'ArrowDown') { ev.preventDefault(); cmdIndex = Math.min(list.length - 1, cmdIndex + 1); renderCmdList(cmdInput.value); }
    else if (ev.key === 'ArrowUp') { ev.preventDefault(); cmdIndex = Math.max(0, cmdIndex - 1); renderCmdList(cmdInput.value); }
    else if (ev.key === 'Enter' && list[cmdIndex]) { ev.preventDefault(); list[cmdIndex].action(); }
    else if (ev.key === 'Escape') closeCmd();
  });

  // 5. Dataset Switcher Modal
  const dsModal = $('studio-dataset-modal'), dsInput = $('studio-dataset-search');
  let dsCat = 'all';
  const filterDatasets = () => {
    const q = (dsInput?.value || '').trim().toLowerCase();
    $$('.dataset-card').forEach((card) => {
      const text = (card.getAttribute('data-ds-search') || '').toLowerCase();
      const kind = card.getAttribute('data-ds-kind') || '';
      const loaded = card.getAttribute('data-ds-loaded') === 'true';
      const catOk = dsCat === 'all' || (dsCat === 'loaded' ? loaded : kind === dsCat);
      card.style.display = (catOk && (!q || text.includes(q))) ? '' : 'none';
    });
  };
  const closeDsModal = bindModal(dsModal, 'studio-dataset-close');
  onClick('studio-dataset-trigger', () => { dsModal?.classList.add('is-open'); dsInput?.focus(); filterDatasets(); });
  dsInput?.addEventListener('input', filterDatasets);
  bindFilterPills(document, 'data-ds-filter', (cat) => { dsCat = cat; filterDatasets(); });

  // Global Keyboard Shortcuts (⌘K, /, +, -, 0, Esc)
  window.addEventListener('keydown', (ev) => {
    const tag = (ev.target?.tagName || '').toLowerCase();
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') { ev.preventDefault(); openCmd(); return; }
    if (ev.key === 'Escape') { closeCmd(); closeDrillModal(); closeModelModal(); closeDsModal(); closeDrawer(); return; }
    if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
    if (ev.key === '/') { ev.preventDefault(); openCmd(); }
    else if (ev.key === '+' || ev.key === '=') $('viz-zoom-in')?.click();
    else if (ev.key === '-') $('viz-zoom-out')?.click();
    else if (ev.key === '0') fitCanvas();
  });

  // 6. Sortable & Filterable Tables, Edge Row Clicks, Clipboard & CLI Filter
  $$('[data-table-filter]').forEach((inp) => {
    const tbl = $(inp.getAttribute('data-table-filter') || '');
    if (tbl) bindTextFilter(inp, () => $$('tbody tr', tbl));
  });

  $$('table[data-sortable="true"] th').forEach((th, colIdx) => {
    let asc = true;
    th.addEventListener('click', () => {
      const tbody = th.closest('table')?.querySelector('tbody');
      if (!tbody) return;
      const rows = Array.from($$('tr', tbody)).sort((a, b) => {
        const av = a.children[colIdx]?.textContent?.trim() || '', bv = b.children[colIdx]?.textContent?.trim() || '';
        const na = Number(av), nb = Number(bv);
        const cmp = (!Number.isNaN(na) && !Number.isNaN(nb) && av !== '' && bv !== '') ? na - nb : av.localeCompare(bv);
        return asc ? cmp : -cmp;
      });
      asc = !asc;
      rows.forEach((r) => tbody.appendChild(r));
    });
  });

  $$('tr[data-edge-row]').forEach((tr) => {
    tr.style.cursor = 'pointer';
    tr.addEventListener('click', () => { const eid = tr.getAttribute('data-edge-row'); if (eid) openEdgeInspector(eid); });
  });

  $$('[data-copy-target]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const el = $(btn.getAttribute('data-copy-target') || '');
      if (!el) return;
      try {
        await copyText(el.textContent || '');
        const prev = btn.textContent; btn.textContent = '✓ Copied';
        setTimeout(() => { btn.textContent = prev; }, 1400);
      } catch {}
    });
  });

  bindTextFilter($('cli-search-input'), () => $$('.cli-line'));

  // 8. Dataset Switcher — Generic Local Config Directory Loader
  $('studio-load-dir-form')?.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const path = ($('studio-load-dir-path')?.value || '').trim();
    const name = ($('studio-load-dir-name')?.value || '').trim();
    const statusEl = $('studio-load-dir-status');
    if (!path) return;
    if (statusEl) statusEl.textContent = 'Loading directory...';
    try {
      const res = await postJson('/api/v1/datasets/load-directory', name ? { path, name } : { path });
      if (!res.ok) throw new Error((await res.text()) || `HTTP ${res.status}`);
      const summary = await res.json();
      window.location.href = `/?snapshot=${enc(summary.id || '')}&tab=${enc(meta.tab || 'topology')}`;
    } catch (err) {
      if (statusEl) { statusEl.style.color = 'var(--err)'; statusEl.textContent = `Load failed: ${err.message || err}`; }
    }
  });

  // 9. Assertions (Pass / Fail) Tab Interactivity
  const assertionsView = $('assertions-view');
  if (assertionsView) {
    let activeAssertFilter = 'all';
    const applyAssertFilter = () => {
      $$('.assertion-row', assertionsView).forEach((row) => {
        const cat = (row.getAttribute('data-assert-cat') || '').toLowerCase();
        const passed = row.getAttribute('data-assert-passed') === 'true';
        const show = activeAssertFilter === 'all' || (activeAssertFilter === 'failed' ? !passed : cat === activeAssertFilter);
        row.style.display = show ? '' : 'none';
      });
    };
    bindFilterPills(assertionsView, 'data-assert-filter', (f) => { activeAssertFilter = f; applyAssertFilter(); });

    const renderAssertionsPayload = (payload, sourceLabel) => {
      const items = (Array.isArray(payload?.assertions) ? payload.assertions.slice() : [])
        .sort((a, b) => Number(Boolean(a.passed)) - Number(Boolean(b.passed)));
      const total = items.length, passedCnt = items.filter((a) => a.passed).length, failedCnt = total - passedCnt;
      const rate = total === 0 ? 100 : Math.round((passedCnt * 100) / total);
      const setText = (id, v) => { const el = $(id); if (el) el.textContent = String(v); };
      setText('assert-kpi-total', total); setText('assert-kpi-passed', passedCnt);
      setText('assert-kpi-failed', failedCnt); setText('assert-kpi-rate', `${rate}%`);
      if (sourceLabel) setText('assertions-source-pill', sourceLabel);
      const listEl = $('assertions-list');
      if (!listEl) return;
      listEl.innerHTML = items.map((item) => {
        const passed = Boolean(item.passed);
        return `<div class="assertion-row ${passed ? 'is-pass' : 'is-fail'}" data-assert-cat="${escapeHtml(item.category || 'hygiene')}" data-assert-passed="${passed}">` +
          `<div class="assertion-row-head"><div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">` +
          `<span class="pill ${passed ? 'pill-ok assertion-badge-pass' : 'pill-err assertion-badge-fail'}">${passed ? 'PASS' : 'FAIL'}</span>` +
          `<strong style="font-size:13.5px;">${escapeHtml(item.name)}</strong>${pill(item.category || 'general', 'mono')}${pill(item.severity || 'info')}</div>` +
          `<span class="muted" style="font-size:12px;">${escapeHtml(item.summary || '')}</span></div>` +
          `<details class="assertion-details"${passed ? '' : ' open'}><summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">Witness & Expected vs. Actual</summary>` +
          kvGrid([['Expected', item.expected || '—'], ['Actual', item.actual || '—']], 'margin:8px 0;') +
          renderJsonOrTextDetails(item.details, 'witness') +
          `</details></div>`;
      }).join('');
      applyAssertFilter();
    };

    const loadServerAssertions = async () => {
      if (!meta.snapshot) return;
      try {
        const res = await fetch(snapApi('/assertions'));
        if (!res.ok) return;
        const payload = await res.json();
        if (Array.isArray(payload?.assertions)) renderAssertionsPayload(payload, 'Live Server API');
      } catch {}
    };
    const ssrAssertions = readJson('studio-assertions-data', []);
    if (!Array.isArray(ssrAssertions) || ssrAssertions.length === 0) {
      loadServerAssertions();
    }
    onClick('assertions-rerun-btn', loadServerAssertions);

    $('assertions-custom-form')?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!meta.snapshot) return;
      const txt = ($('assertions-custom-json')?.value || '').trim();
      const statusEl = $('assertions-custom-status');
      const setStatus = (color, msg) => { if (statusEl) { statusEl.style.color = color; statusEl.textContent = msg; } };
      let parsed;
      try { parsed = txt ? JSON.parse(txt) : {}; } catch (e) { setStatus('var(--err)', `Invalid JSON: ${e.message}`); return; }
      setStatus('var(--muted)', 'Running audit policy...');
      try {
        let res = await postJson(snapApi('/assertions/run'), { suite: parsed });
        if (res.status === 404) res = await postJson(snapApi('/audit'), parsed);
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const payload = await res.json();
        if (Array.isArray(payload.assertions)) renderAssertionsPayload(payload, 'Custom Audit Policy');
        setStatus('var(--ok)', `Evaluated successfully (${payload.passed ? 'ALL PASSED' : 'FAILURES DETECTED'})`);
      } catch (err) { setStatus('var(--err)', `Evaluation failed: ${err.message || err}`); }
    });
  }

  // 9b. Question Workbench — Fleet Model Query (neutral_query) & Example Queries Gallery
  const wbForm = $('workbench-form');
  const wbSelect = $('wb-question-select');
  const nqControls = $('nq-controls');
  const nqPath = $('nq-path');
  const nqFilter = $('nq-filter');
  const nqDistinct = $('nq-distinct');
  const wbNodeFilter = $('wb-node-filter');
  const wbErrorBanner = $('wb-error-banner');
  const wbVerdictPill = $('wb-verdict-pill');
  const wbTableTitle = $('wb-table-title');
  const wbCsvLink = $('wb-csv-link');
  const wbTable = $('workbench-table');
  const wbSnippet = $('rust-snippet-pre');

  const syncNqControls = () => {
    if (!nqControls || !wbSelect) return;
    nqControls.style.display = wbSelect.value === 'neutral_query' ? '' : 'none';
  };
  wbSelect?.addEventListener('change', syncNqControls);
  syncNqControls();

  const nqChips = $$('[data-nq-example]');
  const setActiveNqChip = (activeEl) => {
    nqChips.forEach((el) => el.classList.toggle('active', el === activeEl));
  };
  nqChips.forEach((chip) => {
    chip.addEventListener('click', () => {
      if (wbSelect) wbSelect.value = 'neutral_query';
      syncNqControls();
      if (nqPath) nqPath.value = chip.getAttribute('data-nq-path') || '';
      if (nqFilter) nqFilter.value = chip.getAttribute('data-nq-filter') || '';
      if (nqDistinct) nqDistinct.checked = chip.getAttribute('data-nq-distinct') === 'true';
      setActiveNqChip(chip);
      if (wbErrorBanner) wbErrorBanner.style.display = 'none';
      nqPath?.focus();
    });
  });

  const renderSampleNodesHtml = (raw) => {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return '';
    const idx = trimmed.indexOf(' (+');
    const nodesPart = idx >= 0 ? trimmed.slice(0, idx) : trimmed;
    const suffix = idx >= 0 ? trimmed.slice(idx).trim() : '';
    const chips = nodesPart.split(',').map((s) => s.trim()).filter(Boolean)
      .map((n) => `<button type="button" class="pill mono drill-chip" data-drill-kind="device" data-drill-name="${escapeHtml(n)}">${escapeHtml(n)}</button>`)
      .join(' ');
    return suffix ? `${chips} <span class="muted" style="font-size:11.5px;">${escapeHtml(suffix)}</span>` : chips;
  };

  const renderWbCell = (colLower, val) => {
    if (val === null || val === undefined) return '<td class="mono"></td>';
    if (typeof val === 'string') {
      const lower = val.toLowerCase();
      if (['unique_match', 'compatible', 'permit', 'accepted', 'deny', 'dropped', 'incompatible', 'no_route', 'proven', 'conditional', 'unverifiable'].includes(lower)) {
        const cls = ['unique_match', 'compatible', 'permit', 'accepted', 'proven'].includes(lower) ? 'pill pill-ok'
          : (['conditional'].includes(lower) ? 'pill pill-warn' : 'pill pill-err');
        return `<td><span class="${cls}">${escapeHtml(val)}</span></td>`;
      }
      if (['node', 'device', 'hostname', 'local_node', 'remote_node'].includes(colLower) && val) {
        return `<td class="mono"><button type="button" class="pill mono drill-chip" data-drill-kind="device" data-drill-name="${escapeHtml(val)}">${escapeHtml(val)}</button></td>`;
      }
      if (['samplenodes', 'sample_nodes'].includes(colLower) && val) {
        return `<td class="mono">${renderSampleNodesHtml(val)}</td>`;
      }
      return `<td class="mono">${escapeHtml(val)}</td>`;
    }
    if (typeof val === 'number' || typeof val === 'boolean') {
      return `<td class="mono">${escapeHtml(String(val))}</td>`;
    }
    return `<td class="mono">${escapeHtml(JSON.stringify(val))}</td>`;
  };

  wbForm?.addEventListener('submit', async (ev) => {
    if (!meta.snapshot || !wbSelect || !wbTable) return;
    ev.preventDefault();
    const q = wbSelect.value || 'routes';
    const nodeFilter = (wbNodeFilter?.value || '').trim();
    const pathVal = (nqPath?.value || '').trim();
    const filterVal = (nqFilter?.value || '').trim();
    const distinctVal = Boolean(nqDistinct?.checked);

    const params = q === 'neutral_query'
      ? {
          path: pathVal,
          ...(filterVal ? { value_filter: filterVal } : {}),
          distinct: distinctVal,
        }
      : {};
    const payload = {
      question: q,
      nodes: nodeFilter ? [nodeFilter] : [],
      params,
    };

    const urlParams = new URLSearchParams({
      snapshot: meta.snapshot,
      tab: 'workbench',
      question: q,
    });
    if (nodeFilter) urlParams.set('node_filter', nodeFilter);
    if (q === 'neutral_query') {
      if (pathVal) urlParams.set('path', pathVal);
      if (filterVal) urlParams.set('value_filter', filterVal);
      if (distinctVal) urlParams.set('distinct', 'true');
    }
    try { history.replaceState(null, '', `/?${urlParams.toString()}`); } catch {}

    if (wbErrorBanner) { wbErrorBanner.style.display = 'none'; wbErrorBanner.textContent = ''; }
    if (wbVerdictPill) wbVerdictPill.textContent = 'Running...';

    try {
      const res = await postJson(snapApi('/questions'), payload);
      if (!res.ok) {
        let msg = `HTTP ${res.status}`;
        try {
          const errJson = await res.json();
          msg = errJson?.error || errJson?.message || msg;
        } catch {
          const txt = await res.text();
          if (txt) msg = txt;
        }
        if (wbErrorBanner) { wbErrorBanner.textContent = msg; wbErrorBanner.style.display = ''; }
        if (wbVerdictPill) wbVerdictPill.textContent = 'Error';
        return;
      }
      const data = await res.json();
      const tbl = data?.table || {};
      const cols = Array.isArray(tbl.columns) ? tbl.columns.map((c) => (typeof c === 'string' ? c : (c?.name || ''))) : [];
      const rows = Array.isArray(tbl.rows) ? tbl.rows : [];
      const totalRows = typeof data?.row_count === 'number' ? data.row_count : rows.length;
      const verdict = data?.epistemic_verdict || 'proven';

      if (wbVerdictPill) {
        wbVerdictPill.className = verdict === 'proven' ? 'pill pill-ok' : (verdict === 'conditional' ? 'pill pill-warn' : 'pill pill-err');
        wbVerdictPill.textContent = `Verdict: ${verdict} · ${totalRows} rows`;
      }
      if (wbTableTitle) wbTableTitle.textContent = `AnswerTable: ${q}`;
      if (wbCsvLink) {
        const csvP = new URLSearchParams({ snapshot: meta.snapshot, question: q, node_filter: nodeFilter });
        if (q === 'neutral_query') {
          csvP.set('path', pathVal);
          csvP.set('value_filter', filterVal);
          csvP.set('distinct', String(distinctVal));
        }
        wbCsvLink.href = `/ui/export.csv?${csvP.toString()}`;
      }
      if (wbSnippet && q === 'neutral_query') {
        wbSnippet.textContent = `curl -X POST /api/v1/snapshots/${enc(meta.snapshot)}/questions \\\n  -H 'content-type: application/json' \\\n  -d '${JSON.stringify(payload)}'`;
      }

      const thead = wbTable.querySelector('thead');
      const tbody = wbTable.querySelector('tbody');
      if (thead) thead.innerHTML = `<tr>${cols.map((c) => `<th>${escapeHtml(c)}</th>`).join('')}</tr>`;
      if (tbody) {
        const colsLower = cols.map((c) => c.toLowerCase());
        tbody.innerHTML = rows.slice(0, 250).map((row) => {
          const vals = Array.isArray(row) ? row : cols.map((c) => row?.values?.[c] ?? row?.[c]);
          return `<tr>${vals.map((v, ci) => renderWbCell(colsLower[ci] || '', v)).join('')}</tr>`;
        }).join('');
      }
    } catch (err) {
      if (wbErrorBanner) { wbErrorBanner.textContent = String(err?.message || err); wbErrorBanner.style.display = ''; }
      if (wbVerdictPill) wbVerdictPill.textContent = 'Error';
    }
  });

  /* Diagnostics Capture Mode: browser error beacon + Diag (N) drawer + Copy Agent Prompt */
  if (meta.diagEnabled) {
    const rawFetch = window.fetch.bind(window);
    const diagTrigger = $('studio-diag-trigger'), diagDrawer = $('studio-diag-drawer'),
      diagBody = $('diag-drawer-body'), diagPathEl = $('diag-log-path'), diagCopyStatus = $('diag-copy-status');
    let latestBundle = null;
    const updateDiagPill = (count) => { if (diagTrigger) diagTrigger.textContent = `Diag (${count})`; };
    const sendClientDiag = (payload) => {
      try {
        rawFetch('/api/v1/diagnostics/client', {
          method: 'POST', headers: { 'content-type': 'application/json' }, keepalive: true,
          body: JSON.stringify({ route: location.pathname + location.search, snapshot_id: meta.snapshot || null, ...payload }),
        }).then((r) => (r.ok ? r.json() : null))
          .then((d) => { if (d && typeof d.total_events === 'number') updateDiagPill(d.total_events); }).catch(() => {});
      } catch {}
    };

    window.addEventListener('error', (ev) => sendClientDiag({
      level: 'error', kind: 'window_error', message: ev.message || 'Uncaught window error',
      source: ev.filename || null, line: ev.lineno || null, column: ev.colno || null,
      stack: ev.error?.stack ? String(ev.error.stack).slice(0, 512) : null,
    }));
    window.addEventListener('unhandledrejection', (ev) => {
      const r = ev.reason;
      sendClientDiag({
        level: 'error', kind: 'unhandledrejection',
        message: r instanceof Error ? r.message : String(r || 'Unhandled promise rejection'),
        stack: r instanceof Error && r.stack ? String(r.stack).slice(0, 512) : null,
      });
    });
    window.fetch = async (...args) => {
      const reqUrl = typeof args[0] === 'string' ? args[0] : (args[0]?.url || '');
      const isDiag = reqUrl.includes('/api/v1/diagnostics/client');
      try {
        const res = await rawFetch(...args);
        if (!isDiag && !res.ok) sendClientDiag({ level: res.status >= 500 ? 'error' : 'warn', kind: 'fetch_error', route: reqUrl, status: res.status, message: `fetch ${reqUrl} failed with HTTP ${res.status}` });
        return res;
      } catch (err) {
        if (!isDiag) sendClientDiag({ level: 'error', kind: 'fetch_error', route: reqUrl, message: `fetch ${reqUrl} network error: ${err?.message || err}` });
        throw err;
      }
    };

    const renderDiagBundle = (bundle) => {
      latestBundle = bundle;
      updateDiagPill(bundle.total_events || 0);
      if (diagPathEl && bundle.log_path) diagPathEl.textContent = bundle.log_path;
      if (!diagBody) return;
      const cats = Object.entries(bundle.category_counts || {}).map(([k, v]) => pill(`${k}: ${v}`, 'mono')).join(' ');
      const groups = Array.isArray(bundle.groups) ? bundle.groups : [];
      if (!groups.length) { diagBody.innerHTML = `<div class="empty-ok">No warnings or errors captured in this session.</div>`; return; }
      const rowsHtml = groups.map((g) => {
        const eps = (g.suggested_entrypoints || []).map((p) => `<code>${escapeHtml(p)}</code>`).join(', ');
        return `<div class="nm-card"><div class="nm-card-title"><span>#${g.rank} ${pill(`${g.count}×`, 'mono')} ${pill(g.level, g.level === 'error' ? 'pill-err' : 'pill-warn')} ${pill(g.category, 'mono')}</span></div>` +
          `<div class="mono" style="font-size:11.5px;margin-bottom:4px;word-break:break-word;">${escapeHtml(g.sample_message)}</div>` +
          `<div class="muted" style="font-size:11px;">Route: <code>${escapeHtml(g.sample_route || '-')}</code>${eps ? ` • Fix: ${eps}` : ''}</div></div>`;
      }).join('');
      diagBody.innerHTML = (cats ? `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;">${cats}</div>` : '') + rowsHtml;
    };

    const refreshDiagBundle = async () => {
      try { const res = await rawFetch('/api/v1/diagnostics/bundle'); if (res.ok) renderDiagBundle(await res.json()); } catch {}
    };
    onClick('studio-diag-trigger', () => { if (diagDrawer) { diagDrawer.classList.add('is-open'); window.__hcSyncDrawerReserve?.(); refreshDiagBundle(); } });
    onClick('diag-close', () => { diagDrawer?.classList.remove('is-open'); window.__hcSyncDrawerReserve?.(); });
    onClick('diag-refresh-btn', refreshDiagBundle);
    onClick('diag-clear-btn', async () => {
      try { await rawFetch('/api/v1/diagnostics/clear', { method: 'POST' }); if (diagCopyStatus) diagCopyStatus.textContent = 'Diagnostics buffer cleared.'; refreshDiagBundle(); } catch {}
    });
    onClick('diag-copy-prompt-btn', async () => {
      if (!latestBundle) await refreshDiagBundle();
      try {
        await copyText(latestBundle?.markdown || 'No diagnostics captured.');
        if (diagCopyStatus) diagCopyStatus.textContent = 'Copied sanitized Agent Prompt (Markdown + JSONL path) to clipboard.';
      } catch {
        if (diagCopyStatus) diagCopyStatus.textContent = 'Clipboard unavailable — fetch GET /api/v1/diagnostics/bundle directly.';
      }
    });
  }
})();
"##;
