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
.studio-main { padding: 16px 20px 36px; max-width: 1760px; margin: 0 auto; }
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
.canvas-stage svg.viz-svg, .canvas-stage canvas.viz-canvas { width: 100%; height: 100%; display: block; }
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

  const domainCount = (neutral, slug) => {
    const val = neutral && neutral[slug];
    if (val === undefined || val === null) return 0;
    if (Array.isArray(val)) return val.length;
    if (typeof val === 'object') {
      if (slug === 'vrfs' || slug === 'interfaces') return Object.keys(val).length;
      return Object.values(val).reduce((acc, v) =>
        v === null || v === undefined ? acc
          : Array.isArray(v) ? acc + v.length
          : typeof v === 'object' ? acc + Object.keys(v).length : acc + 1, 0);
    }
    return 1;
  };

  const drillChip = (kind, name, label, extraCls = '', device = '', extra = '') => {
    const devAttr = device ? ` data-drill-device="${escapeHtml(device)}"` : '';
    const extraAttr = extra ? ` data-drill-extra="${escapeHtml(extra)}"` : '';
    return `<button type="button" class="drill-chip mono${extraCls ? ' ' + extraCls : ''}" data-drill-kind="${escapeHtml(kind)}" data-drill-name="${escapeHtml(name)}"${devAttr}${extraAttr}>${escapeHtml(label ?? name)}</button>`;
  };

  const REF_KEY_KINDS = {
    vrf: 'vrf', session_vrf: 'vrf',
    update_source: 'interface', ntp_source_iface: 'interface', source_interface: 'interface',
    tacacs_source_interface: 'interface', interface: 'interface',
    peer_group: 'bgp_peer_group',
    import_policy: 'route_policy', export_policy: 'route_policy',
    route_map_in: 'route_policy', route_map_out: 'route_policy',
    default_originate_route_map: 'route_policy', call_policy: 'route_policy',
    prefix_list_in: 'prefix_list', prefix_list_out: 'prefix_list',
    distribute_list_in: 'ipv4_acl', distribute_list_out: 'ipv4_acl',
    filter_list_in: 'as_path_list', filter_list_out: 'as_path_list',
    ingress_ipv4_acl: 'ipv4_acl', egress_ipv4_acl: 'ipv4_acl', inbound_acl: 'ipv4_acl', outbound_acl: 'ipv4_acl',
    ingress_ipv6_acl: 'ipv6_acl', egress_ipv6_acl: 'ipv6_acl', ipv6_inbound_acl: 'ipv6_acl', ipv6_outbound_acl: 'ipv6_acl',
    pbr_policy: 'pbr_policy', policy_route_map: 'pbr_policy',
    service_policy_in: 'qos_policy', service_policy_out: 'qos_policy',
    access_vlan: 'vlan', native_vlan: 'vlan', voice_vlan: 'vlan', vlan: 'vlan', vlan_id: 'vlan',
    device: 'device', node: 'device', hostname: 'device',
  };

  const LIST_REF_KEY_KINDS = {
    match_prefix_lists: 'prefix_list', match_not_prefix_lists: 'prefix_list',
    match_acls: 'ipv4_acl', ingress_acls: 'ipv4_acl', egress_acls: 'ipv4_acl',
    match_communities: 'community_list', match_as_path_lists: 'as_path_list',
    match_policies: 'route_policy', import_policy_chain: 'route_policy', export_policy_chain: 'route_policy',
    match_conditions: 'route_condition', match_interfaces: 'interface',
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
      ['qos_policy', svc.service_policy_in, 'qos-in: ', 'policy-chip-qos'],
      ['qos_policy', svc.service_policy_out, 'qos-out: ', 'policy-chip-qos'],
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
    qos_class_maps: 'qos_policy', network_object_groups: 'object_group', service_object_groups: 'object_group',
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
    if (!data || domainCount(neutral, domain) === 0) {
      return `<div class="nm-empty">No <strong>${escapeHtml(domain)}</strong> configuration modeled on <span class="mono">${escapeHtml(dev || 'this device')}</span>.</div>`;
    }

    if (domain === 'system') {
      return renderKvCard('System Identity', kvEntriesFrom(data), '<span class="pill pill-accent">Ring 1</span>', dev);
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
      let html = '';
      (data.bgp_processes || []).forEach((p, pIdx) => {
        const nbrs = Array.isArray(p.neighbors) ? p.neighbors : Object.values(p.neighbors || {});
        const pgMap = p.peer_groups || {};
        const nbrTbl = nbrs.length ? renderTable(['Neighbor', 'Remote AS', 'Description', 'Policy / Auth'], nbrs.map((n, nIdx) => {
          const peerIp = n.peer_ip || n.ip || n.address || '—';
          const pgObj = n.peer_group ? pgMap[n.peer_group] : null;
          const auth = (n.md5_password || n.password || pgObj?.password) ? '<span class="secret-badge">🔒 REDACTED</span>' : '';
          const polChips = collectBgpNeighborPolicies(n, pgObj, dev);
          if (n.peer_group) polChips.unshift(drillChip('bgp_peer_group', n.peer_group, `pg: ${n.peer_group}`, '', dev, String(pIdx)));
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
        ], badge, dev);
      });
      (data.isis_processes || []).forEach((is, iIdx) => {
        const badge = drillChip('isis_process', String(is.tag || is.name || iIdx), 'Inspect IS-IS ↗', 'pill-purple', dev, String(iIdx));
        html += renderKvCard(`IS-IS Process ${is.tag || is.name || ''}`, [
          ['NET', is.net || (is.nets && is.nets.join(', ')) || '—'], ['Level', is.level || '—'], ['VRF', is.vrf || 'default'],
        ], badge, dev);
      });
      const statics = data.static_routes || [];
      if (statics.length) {
        html += `<div class="nm-card"><div class="nm-card-title"><span>Static Routes</span><span class="pill mono">${statics.length}</span></div>` +
          renderTable(['Prefix', 'Next-Hop / Interface', 'VRF', 'AD'], statics.slice(0, 60).map((r) => {
            const nh = r.next_hop && typeof r.next_hop === 'object'
              ? [r.next_hop.type, r.next_hop.address, r.next_hop.interface, r.next_hop.vrf].filter(Boolean).join(' ')
              : (r.next_hop || r.next_hop_ip || r.next_hop_interface || '—');
            return `<tr><td class="mono">${escapeHtml(r.prefix || r.network || '—')}</td><td class="mono">${escapeHtml(nh)}</td><td>${vrfCell(r.vrf, dev)}</td><td class="mono">${escapeHtml(r.admin_distance ?? r.preference ?? '—')}</td></tr>`;
          }).join(''), 200) + `</div>`;
      }
      if (!html) html = Object.entries(data).map(([k, v]) => renderKvCard(k.replace(/_/g, ' '), [[k, v]], '', dev)).join('');
      return html || `<div class="nm-empty">No routing entries modeled.</div>`;
    }

    if (domain === 'policy') {
      return renderBuckets(data, [
        ['route_policies', 'Route Maps / Route Policies'], ['prefix_lists', 'Prefix Lists'],
        ['community_lists', 'Community Lists'], ['as_path_lists', 'AS-Path Lists'],
        ['route_conditions', 'Route Conditions'],
      ], '#', ['statements', 'terms', 'entries', 'rules'], '', dev) || `<div class="nm-empty">No route policies configured on this device.</div>`;
    }

    if (domain === 'switching') {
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
      return html || `<div class="nm-empty">No switching configuration modeled.</div>`;
    }

    if (domain === 'security') {
      return renderBuckets(data, [
        ['ipv4_acls', 'IPv4 Access Control Lists', 'pill-accent'], ['ipv6_acls', 'IPv6 Access Control Lists', 'pill-accent'],
        ['network_object_groups', 'Network Object Groups', 'pill-purple'], ['service_object_groups', 'Service Object Groups', 'pill-purple'],
        ['security_zones', 'Security Zones', 'pill-purple'], ['zone_policies', 'Zone Firewall Policies', 'pill-warn'],
        ['nat_rules', 'NAT Rules', 'pill-ok'],
      ], 'Rule #', ['lines', 'rules', 'entries'], ' rules', dev) || `<div class="nm-empty">No security / ACL / NAT policies modeled.</div>`;
    }

    const cards = Object.entries(data).map(([k, v]) => {
      if (v === null || v === undefined || (Array.isArray(v) && !v.length)) return '';
      if (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length) return '';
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

    if (['route_policy', 'prefix_list', 'community_list', 'as_path_list', 'route_condition', 'ipv4_acl', 'ipv6_acl', 'pbr_policy', 'qos_policy', 'object_group'].includes(kind)) {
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
  $('topo-projection-form')?.addEventListener('submit', (ev) => {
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
    if (coiVal) {
      params.set('coi', coiVal);
      params.set('coi_hops', hopsVal);
    }
    window.location.href = `/?${params.toString()}`;
  });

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
  const fitCanvas = () => {
    if (!svg || !stage) { tx = 0; ty = 0; scale = 1; updateTransform(); return; }
    const vb = svg.viewBox?.baseVal;
    const rect = stage.getBoundingClientRect();
    if (!vb || vb.width <= 0 || vb.height <= 0 || rect.width <= 0 || rect.height <= 0) {
      tx = 0; ty = 0; scale = 1; updateTransform(); return;
    }
    const pad = 24;
    const fitX = (rect.width - pad * 2) / vb.width;
    const fitY = (rect.height - pad * 2) / vb.height;
    const fitRatio = Math.min(fitX, fitY);
    scale = Math.max(0.35, Math.min(1.15, fitRatio > 0 ? fitRatio : 1));
    tx = (vb.width * (1 - scale)) / 2;
    ty = Math.max(0, (vb.height * (1 - scale)) / 2);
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

  const closeDrawer = () => {
    selectedNodeId = null; selectedEdgeId = null;
    clearHoverOverlay(); clearSpotlight();
    drawer?.classList.remove('is-open');
    if (typeof window.__hcCanvasRedraw === 'function') window.__hcCanvasRedraw();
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

    if (ifaces.length) {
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
    // Auto-fit wide graphs cleanly on initial mount
    fitCanvas();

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
    onClick('viz-fit', fitCanvas);
    onClick('viz-reset', () => { fitCanvas(); closeDrawer(); });
  }

  // 2b. Hardware-Accelerated 60fps HTML5 <canvas> 2D Renderer (Auto-engaged > 120 nodes, toggleable <= 120)
  (() => {
    const canvasEl = $('viz-canvas');
    const svgHost = $('viz-svg-host');
    const toggleBtn = $('viz-renderer-toggle');
    if (!stage || !canvasEl || !graph || !Array.isArray(graph.nodes)) return;

    const ctx = canvasEl.getContext('2d');
    if (!ctx) return;

    let canvasActive = stage.dataset.renderMode === 'canvas' || !svg;
    let cTx = 0, cTy = 0, cScale = 1;
    let cCompact = readStore('hc-studio-density') === 'compact';
    let cLabelsAll = readStore('hc-studio-labels') === 'all';
    let hoveredNodeId = null, hoveredEdgeId = null;
    let rafPending = false;
    const hiddenProtos = new Set();

    const NODE_W = 192, NODE_H = 58, CELL_SIZE = 260;
    const nodeMap = new Map();
    const adjMap = new Map();
    const spatialGrid = new Map();
    const gridKey = (cx, cy) => `${cx},${cy}`;

    graph.nodes.forEach((n) => {
      nodeMap.set(n.id, n);
      adjMap.set(n.id, new Set([n.id]));
      const cx = Math.floor(n.x / CELL_SIZE), cy = Math.floor(n.y / CELL_SIZE);
      const k = gridKey(cx, cy);
      if (!spatialGrid.has(k)) spatialGrid.set(k, []);
      spatialGrid.get(k).push(n);
    });
    const resolvedEdges = [];
    (graph.edges || []).forEach((e) => {
      const s = nodeMap.get(e.source), t = nodeMap.get(e.target);
      if (!s || !t) return;
      adjMap.get(s.id)?.add(t.id);
      adjMap.get(t.id)?.add(s.id);
      resolvedEdges.push({ edge: e, s, t });
    });

    const protoColor = (proto, status) => {
      if (status === 'down') return '#f87171';
      if (status === 'degraded') return '#f59e0b';
      if (status === 'blocked') return '#a855f7';
      switch ((proto || '').toLowerCase()) {
        case 'bgp': return '#38bdf8';
        case 'ospf': return '#34d399';
        case 'isis': return '#a78bfa';
        case 'stp': return '#f59e0b';
        case 'vxlan': case 'evpn': return '#c084fc';
        case 'l1': return '#22c55e';
        default: return '#60a5fa';
      }
    };
    const verdictColor = (v) => v === 'unverifiable' ? '#ef4444' : v === 'conditional' ? '#f59e0b' : '#22c55e';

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

    const fitCanvas2D = () => {
      const { w, h } = resizeCanvas();
      if (!graph.nodes.length) { cTx = 0; cTy = 0; cScale = 1; scheduleDraw(); return; }
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      graph.nodes.forEach((n) => {
        if (n.x < minX) minX = n.x;
        if (n.x > maxX) maxX = n.x;
        if (n.y < minY) minY = n.y;
        if (n.y > maxY) maxY = n.y;
      });
      const bw = Math.max(240, (maxX - minX) + NODE_W + 120);
      const bh = Math.max(180, (maxY - minY) + NODE_H + 120);
      cScale = Math.max(0.05, Math.min(1.35, Math.min((w - 48) / bw, (h - 48) / bh)));
      const midX = (minX + maxX) / 2, midY = (minY + maxY) / 2;
      cTx = w / 2 - midX * cScale;
      cTy = h / 2 - midY * cScale;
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

    const hitTestNode = (wx, wy) => {
      const cx = Math.floor(wx / CELL_SIZE), cy = Math.floor(wy / CELL_SIZE);
      const hw = cScale < 0.25 ? Math.max(28, 12 / cScale) : NODE_W / 2;
      const hh = cScale < 0.25 ? Math.max(28, 12 / cScale) : NODE_H / 2;
      for (let dx = -1; dx <= 1; dx++) {
        for (let dy = -1; dy <= 1; dy++) {
          const bucket = spatialGrid.get(gridKey(cx + dx, cy + dy));
          if (!bucket) continue;
          for (let i = bucket.length - 1; i >= 0; i--) {
            const n = bucket[i];
            if (Math.abs(wx - n.x) <= hw && Math.abs(wy - n.y) <= hh) return n;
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

    const draw = () => {
      rafPending = false;
      if (!canvasActive) return;
      const { w, h } = resizeCanvas();
      const isLight = document.documentElement.dataset.theme === 'light';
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
      const hasSpotlight = Boolean(focusPeers || focusEdgeObj);

      ctx.save();
      ctx.translate(cTx, cTy);
      ctx.scale(cScale, cScale);

      // 1. Pod Group Frames (when zoomed in enough to read)
      if (cScale >= 0.35 && Array.isArray(graph.groups)) {
        ctx.lineWidth = 1.2 / cScale;
        ctx.setLineDash([6 / cScale, 4 / cScale]);
        graph.groups.forEach((gr) => {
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

      // 2. Frustum-culled Edges
      for (let i = 0; i < resolvedEdges.length; i++) {
        const { edge, s, t } = resolvedEdges[i];
        if (hiddenProtos.has(edge.protocol)) continue;
        if (Math.max(s.x, t.x) < vMinX || Math.min(s.x, t.x) > vMaxX || Math.max(s.y, t.y) < vMinY || Math.min(s.y, t.y) > vMaxY) continue;
        const lit = !hasSpotlight
          || (focusPeers && (edge.source === focusNodeId || edge.target === focusNodeId))
          || (focusEdgeObj && focusEdgeObj.edge.id === edge.id);
        ctx.globalAlpha = lit ? (cScale < 0.25 ? 0.55 : 0.85) : 0.08;
        ctx.strokeStyle = protoColor(edge.protocol, edge.status);
        ctx.lineWidth = (lit && hasSpotlight ? 2.8 : (edge.bundle_count > 1 ? 2.0 : 1.3)) / Math.max(0.45, Math.min(1.5, cScale));
        ctx.beginPath();
        ctx.moveTo(s.x, s.y);
        ctx.lineTo(t.x, t.y);
        ctx.stroke();

        // Edge labels at high zoom or spotlight
        if (lit && (cLabelsAll || cScale >= 0.9 || (hasSpotlight && cScale >= 0.45)) && edge.label) {
          const mx = (s.x + t.x) / 2, my = (s.y + t.y) / 2;
          ctx.globalAlpha = 0.95;
          ctx.font = '600 10px ui-monospace, SFMono-Regular, monospace';
          const lbl = edge.bundle_count > 1 ? `${edge.label} ×${edge.bundle_count}` : edge.label;
          const tw = ctx.measureText(lbl).width + 10;
          ctx.fillStyle = isLight ? 'rgba(255,255,255,0.92)' : 'rgba(15,23,42,0.9)';
          ctx.fillRect(mx - tw / 2, my - 8, tw, 16);
          ctx.fillStyle = isLight ? '#0f172a' : '#e2e8f0';
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(lbl, mx, my);
        }
      }

      // 3. Frustum-culled Nodes with 3-tier Semantic LoD
      for (let i = 0; i < graph.nodes.length; i++) {
        const n = graph.nodes[i];
        if (n.x < vMinX || n.x > vMaxX || n.y < vMinY || n.y > vMaxY) continue;
        const lit = !hasSpotlight
          || (focusPeers && focusPeers.has(n.id))
          || (focusEdgeObj && (focusEdgeObj.s.id === n.id || focusEdgeObj.t.id === n.id));
        const isSel = n.id === selectedNodeId || n.id === hoveredNodeId;
        ctx.globalAlpha = lit ? 1 : 0.18;

        if (cScale < 0.25) {
          // LoD 0: Crisp cluster dots for 1,000–4,600+ fleet overview at 60fps
          const r = n.kind === 'folded_cohort' ? 24 : 14;
          ctx.beginPath();
          ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
          ctx.fillStyle = isSel ? '#38bdf8' : (n.kind === 'folded_cohort' ? '#6366f1' : verdictColor(n.epistemic_verdict));
          ctx.fill();
          if (isSel) { ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 4; ctx.stroke(); }
        } else if (cScale < 0.65 || cCompact) {
          // LoD 1: Compact pill cards + hostname label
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
          // LoD 2: Full detailed device cards with role/platform/verdict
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
    };

    const scheduleDraw = () => {
      if (!rafPending && canvasActive) {
        rafPending = true;
        requestAnimationFrame(draw);
      }
    };
    window.__hcCanvasRedraw = scheduleDraw;

    const setCanvasMode = (enabled) => {
      canvasActive = enabled || !svg;
      stage.dataset.renderMode = canvasActive ? 'canvas' : 'svg';
      canvasEl.style.display = canvasActive ? 'block' : 'none';
      if (svgHost) svgHost.style.display = canvasActive ? 'none' : 'block';
      if (toggleBtn) toggleBtn.textContent = canvasActive ? 'Canvas (60fps)' : 'SVG / Canvas';
      if (canvasActive) fitCanvas2D();
    };

    if (toggleBtn) {
      toggleBtn.addEventListener('click', () => {
        if (!svg) return;
        setCanvasMode(!canvasActive);
      });
    }

    // Pan, Trackpad Pinch-Zoom, Hover & Click on <canvas>
    let cPanning = false, cMoved = false, cStartX = 0, cStartY = 0, cBaseTx = 0, cBaseTy = 0;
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
      cPanning = true; cMoved = false;
      stage.classList.add('is-panning');
      cStartX = ev.clientX; cStartY = ev.clientY; cBaseTx = cTx; cBaseTy = cTy;
    });
    window.addEventListener('pointermove', (ev) => {
      if (!canvasActive) return;
      if (cPanning) {
        const dx = ev.clientX - cStartX, dy = ev.clientY - cStartY;
        if (Math.abs(dx) > 3 || Math.abs(dy) > 3) cMoved = true;
        cTx = cBaseTx + dx; cTy = cBaseTy + dy;
        scheduleDraw();
      } else if (ev.target === canvasEl) {
        const rect = canvasEl.getBoundingClientRect();
        const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
        const n = hitTestNode(wx, wy);
        const e = n ? null : hitTestEdge(wx, wy);
        const nextN = n ? n.id : null, nextE = e ? e.id : null;
        if (nextN !== hoveredNodeId || nextE !== hoveredEdgeId) {
          hoveredNodeId = nextN; hoveredEdgeId = nextE;
          canvasEl.style.cursor = (nextN || nextE) ? 'pointer' : 'grab';
          scheduleDraw();
        }
      }
    });
    window.addEventListener('pointerup', () => {
      if (!cPanning) return;
      cPanning = false;
      stage.classList.remove('is-panning');
    });
    canvasEl.addEventListener('click', (ev) => {
      if (!canvasActive || cMoved) return;
      const rect = canvasEl.getBoundingClientRect();
      const { wx, wy } = screenToWorld(ev.clientX - rect.left, ev.clientY - rect.top);
      const n = hitTestNode(wx, wy);
      if (n) { openDeviceInspector(n.id); scheduleDraw(); return; }
      const e = hitTestEdge(wx, wy);
      if (e) { openEdgeInspector(e.id); scheduleDraw(); return; }
      closeDrawer();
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
        if (axis === 'x-left') target.style.width = `${clamped}px`;
        else if (axis === 'y-bottom') { target.style.height = `${clamped}px`; target.style.maxHeight = `${maxV}px`; }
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
      ['routes', 'bgp_session_compatibility', 'ospf_session_compatibility', 'interfaces', 'site_symmetry', 'unknowns'].forEach((q) => out.push({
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
    onClick('studio-diag-trigger', () => { if (diagDrawer) { diagDrawer.classList.add('is-open'); refreshDiagBundle(); } });
    onClick('diag-close', () => diagDrawer?.classList.remove('is-open'));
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
