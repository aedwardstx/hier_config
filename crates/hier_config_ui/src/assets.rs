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
.canvas-stage { position: relative; overflow: hidden; border-radius: var(--radius-md); border: 1px solid var(--border); background: #090e1a; min-height: 460px; height: 62vh; max-height: 760px; cursor: grab; user-select: none; }
.canvas-stage.is-panning { cursor: grabbing; }
[data-theme="light"] .canvas-stage { background: #f8fafc; }
.canvas-stage svg.viz-svg { width: 100%; height: 100%; display: block; }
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
.viz-svg.is-spotlight .viz-node, .viz-svg.is-spotlight .viz-edge { opacity: 0.16; }
.viz-svg.is-spotlight .viz-node.is-lit, .viz-svg.is-spotlight .viz-edge.is-lit { opacity: 1; }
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
@media (max-width: 1120px) { .grid-3, .grid-3-explorer { grid-template-columns: 1fr; } }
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
  let relationshipsCache = null;
  const snapApi = (path) => `/api/v1/snapshots/${enc(meta.snapshot || '')}${path}`;
  const topoHref = (extra) => `/?snapshot=${enc(meta.snapshot || '')}&tab=topology&lens=${enc(meta.lens || 'l3_routing')}&${extra}`;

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

  const kvGrid = (entries, style = '') => {
    const rows = entries.filter(([, v]) => v !== undefined && v !== null && v !== '');
    if (!rows.length) return '';
    return `<div class="kv-grid"${style ? ` style="${style}"` : ''}>` +
      rows.map(([k, v]) => `<span class="kv-key">${escapeHtml(k)}</span><span class="kv-val">${formatRedacted(typeof v === 'object' ? JSON.stringify(v) : v)}</span>`).join('') +
      `</div>`;
  };

  const renderKvCard = (title, entries, badge = '') => {
    const grid = kvGrid(entries);
    return grid ? `<div class="nm-card"><div class="nm-card-title"><span>${escapeHtml(title)}</span>${badge}</div>${grid}</div>` : '';
  };

  const renderTable = (headers, bodyHtml, maxH = 360) =>
    `<div class="table-wrap" style="max-height:${maxH}px;"><table><thead><tr>${headers.map((h) => `<th>${h}</th>`).join('')}</tr></thead><tbody>${bodyHtml}</tbody></table></div>`;

  const renderBuckets = (data, defs, fallbackPrefix, countKeys, unit = '') => {
    let html = '';
    for (const [key, title, badge = 'pill-accent'] of defs) {
      const bucket = data[key];
      const entries = bucket ? (Array.isArray(bucket) ? bucket.map((v, i) => [v.name || `${fallbackPrefix}${i + 1}`, v]) : Object.entries(bucket)) : [];
      if (!entries.length) continue;
      html += `<div class="nm-card"><div class="nm-card-title"><span>${title}</span><span class="pill ${badge} mono">${entries.length}</span></div>` +
        `<div style="display:flex;flex-wrap:wrap;gap:6px;">` +
        entries.map(([name, obj]) => {
          const found = countKeys.find((ck) => Array.isArray(obj?.[ck]));
          const cnt = found ? obj[found].length : null;
          return `<span class="pill mono">${escapeHtml(name)}${cnt !== null ? ` (${cnt}${unit})` : ''}</span>`;
        }).join('') + `</div></div>`;
    }
    return html;
  };

  const renderNeutralDomainHtml = (neutral, domain, deviceName) => {
    const data = neutral && neutral[domain];
    if (!data || domainCount(neutral, domain) === 0) {
      return `<div class="nm-empty">No <strong>${escapeHtml(domain)}</strong> configuration modeled on <span class="mono">${escapeHtml(deviceName || 'this device')}</span>.</div>`;
    }

    if (domain === 'system') {
      return renderKvCard('System Identity', Object.entries(data).map(([k, v]) => [k.replace(/_/g, ' '), v]), '<span class="pill pill-accent">Ring 1</span>');
    }

    if (domain === 'vrfs') {
      return renderTable(['VRF', 'RD', 'Import RTs', 'Export RTs', 'Details'], Object.entries(data).map(([name, v]) => {
        const rd = v?.rd || v?.route_distinguisher || '—';
        const imp = Array.isArray(v?.import_route_targets) ? v.import_route_targets.join(', ') : '—';
        const exp = Array.isArray(v?.export_route_targets) ? v.export_route_targets.join(', ') : '—';
        const extra = v?.description || (v?.leak_policy ? 'leak-policy' : '—');
        return `<tr><td class="mono"><strong>${escapeHtml(name)}</strong></td><td class="mono">${escapeHtml(rd)}</td><td class="mono">${escapeHtml(imp)}</td><td class="mono">${escapeHtml(exp)}</td><td class="muted">${escapeHtml(extra)}</td></tr>`;
      }).join(''), 360);
    }

    if (domain === 'interfaces') {
      return renderTable(['Interface', 'Admin', 'VRF', 'IPv4 / IPv6', 'VLAN / Trunk', 'MTU', 'ACLs', 'Description'], Object.entries(data).map(([name, iface]) => {
        const stPill = iface?.enabled !== false ? '<span class="pill pill-ok">up</span>' : '<span class="pill pill-err">down</span>';
        const ips = [...(iface?.l3?.ipv4_addresses || []), ...(iface?.l3?.ipv6_addresses || [])].join(', ') || '—';
        const l2 = iface?.l2 || {};
        const vlan = [l2.mode, l2.access_vlan && `vlan ${l2.access_vlan}`, l2.native_vlan && `native ${l2.native_vlan}`].filter(Boolean).join(' · ') || '—';
        const sec = iface?.security || {};
        const acls = [
          sec.ingress_ipv4_acl && `in:${sec.ingress_ipv4_acl}`, sec.egress_ipv4_acl && `out:${sec.egress_ipv4_acl}`,
          sec.ingress_ipv6_acl && `in6:${sec.ingress_ipv6_acl}`, sec.egress_ipv6_acl && `out6:${sec.egress_ipv6_acl}`,
        ].filter(Boolean).join(', ') || '—';
        return `<tr><td class="mono"><strong>${escapeHtml(name)}</strong></td><td>${stPill}</td><td class="mono">${escapeHtml(iface?.l3?.vrf || 'default')}</td><td class="mono">${escapeHtml(ips)}</td><td class="mono">${escapeHtml(vlan)}</td><td class="mono">${escapeHtml(iface?.mtu ?? '—')}</td><td class="mono">${escapeHtml(acls)}</td><td class="muted">${escapeHtml(iface?.description || '—')}</td></tr>`;
      }).join(''), 400);
    }

    if (domain === 'routing') {
      let html = '';
      (data.bgp_processes || []).forEach((p) => {
        const nbrs = Array.isArray(p.neighbors) ? p.neighbors : Object.values(p.neighbors || {});
        const nbrTbl = nbrs.length ? renderTable(['Neighbor', 'Remote AS', 'Description', 'Policy / Auth'], nbrs.map((n) => {
          const auth = n.md5_password || n.password ? '<span class="secret-badge">🔒 REDACTED</span>' : '';
          const pol = [n.route_map_in && `in:${n.route_map_in}`, n.route_map_out && `out:${n.route_map_out}`, auth].filter(Boolean).join(' ');
          return `<tr><td class="mono">${escapeHtml(n.peer_ip || n.ip || n.address || '—')}</td><td class="mono">${escapeHtml(n.remote_as ?? '—')}</td><td class="muted">${escapeHtml(n.description || '—')}</td><td class="mono">${pol || '—'}</td></tr>`;
        }).join(''), 220) : '';
        html += `<div class="nm-card"><div class="nm-card-title"><span>BGP Process · AS ${escapeHtml(p.local_as)}</span><span class="pill pill-accent mono">${nbrs.length} neighbor(s)</span></div>` +
          kvGrid([['Router ID', p.router_id || '—'], ['VRF', p.vrf || 'default']], 'margin-bottom:8px;') + nbrTbl + `</div>`;
      });
      (data.ospf_processes || []).forEach((o) => {
        const areas = Array.isArray(o.areas) ? o.areas : Object.entries(o.areas || {});
        html += renderKvCard(`OSPF Process ${o.process_id ?? ''}`, [
          ['Router ID', o.router_id || '—'], ['VRF', o.vrf || 'default'],
          ['Areas', areas.length], ['Reference BW', o.reference_bandwidth_mbps ? `${o.reference_bandwidth_mbps} Mbps` : ''],
        ], '<span class="pill pill-ok">OSPF</span>');
      });
      (data.isis_processes || []).forEach((is) => {
        html += renderKvCard(`IS-IS Process ${is.tag || is.name || ''}`, [
          ['NET', is.net || (is.nets && is.nets.join(', ')) || '—'], ['Level', is.level || '—'], ['VRF', is.vrf || 'default'],
        ], '<span class="pill pill-purple">IS-IS</span>');
      });
      const statics = data.static_routes || [];
      if (statics.length) {
        html += `<div class="nm-card"><div class="nm-card-title"><span>Static Routes</span><span class="pill mono">${statics.length}</span></div>` +
          renderTable(['Prefix', 'Next-Hop / Interface', 'VRF', 'AD'], statics.slice(0, 60).map((r) =>
            `<tr><td class="mono">${escapeHtml(r.prefix || r.network || '—')}</td><td class="mono">${escapeHtml(r.next_hop || r.next_hop_ip || r.next_hop_interface || '—')}</td><td class="mono">${escapeHtml(r.vrf || 'default')}</td><td class="mono">${escapeHtml(r.admin_distance ?? r.preference ?? '—')}</td></tr>`
          ).join(''), 200) + `</div>`;
      }
      if (!html) html = Object.entries(data).map(([k, v]) => renderKvCard(k.replace(/_/g, ' '), [[k, v]])).join('');
      return html || `<div class="nm-empty">No routing entries modeled.</div>`;
    }

    if (domain === 'policy') {
      return renderBuckets(data, [
        ['route_policies', 'Route Maps / Route Policies'], ['prefix_lists', 'Prefix Lists'],
        ['community_lists', 'Community Lists'], ['as_path_lists', 'AS-Path Lists'],
      ], '#', ['terms', 'entries', 'rules']) || `<div class="nm-empty">No route policies configured on this device.</div>`;
    }

    if (domain === 'switching') {
      let html = '';
      const vlans = data.vlans ? Object.entries(data.vlans) : [];
      if (vlans.length) {
        html += `<div class="nm-card"><div class="nm-card-title"><span>VLANs</span><span class="pill pill-accent mono">${vlans.length}</span></div>` +
          renderTable(['VLAN ID', 'Name', 'State'], vlans.map(([id, v]) =>
            `<tr><td class="mono"><strong>${escapeHtml(id)}</strong></td><td class="mono">${escapeHtml(v?.name || '—')}</td><td><span class="pill pill-ok">${escapeHtml(v?.state || 'active')}</span></td></tr>`
          ).join(''), 200) + `</div>`;
      }
      if (data.stp) html += renderKvCard('Spanning Tree (STP)', Object.entries(data.stp).map(([k, v]) => [k.replace(/_/g, ' '), v]), '<span class="pill pill-warn">STP</span>');
      if (data.mlag) html += renderKvCard('MLAG / vPC', Object.entries(data.mlag).map(([k, v]) => [k.replace(/_/g, ' '), v]), '<span class="pill pill-accent">MLAG</span>');
      return html || `<div class="nm-empty">No switching configuration modeled.</div>`;
    }

    if (domain === 'security') {
      return renderBuckets(data, [
        ['ipv4_acls', 'IPv4 Access Control Lists', 'pill-accent'], ['ipv6_acls', 'IPv6 Access Control Lists', 'pill-accent'],
        ['security_zones', 'Security Zones', 'pill-purple'], ['zone_policies', 'Zone Firewall Policies', 'pill-warn'],
        ['nat_rules', 'NAT Rules', 'pill-ok'],
      ], 'Rule #', ['lines', 'rules', 'entries'], ' rules') || `<div class="nm-empty">No security / ACL / NAT policies modeled.</div>`;
    }

    const cards = Object.entries(data).map(([k, v]) => {
      if (v === null || v === undefined || (Array.isArray(v) && !v.length)) return '';
      if (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length) return '';
      const subEntries = (typeof v === 'object' && !Array.isArray(v))
        ? Object.entries(v).map(([sk, sv]) => [sk.replace(/_/g, ' '), sv])
        : [[k.replace(/_/g, ' '), Array.isArray(v) ? v.map((x) => typeof x === 'object' ? JSON.stringify(x) : x).join(', ') : v]];
      return renderKvCard(k.replace(/_/g, ' ').toUpperCase(), subEntries);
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
        `<details style="margin-top:12px;"><summary class="muted" style="cursor:pointer;font-size:12px;font-weight:600;">Raw JSON: ${escapeHtml(activeDom)}</summary>` +
        `<pre style="max-height:280px;margin-top:6px;">${escapeHtml(formatDomainRaw(neutral, activeDom, deviceModel.device))}</pre></details>` +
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

  const fetchRelationships = async () => {
    if (!meta.snapshot) return [];
    if (relationshipsCache !== null) return relationshipsCache;
    try {
      const res = await fetch(snapApi('/relationships'));
      if (!res.ok) return (relationshipsCache = []);
      const payload = await res.json();
      return (relationshipsCache = Array.isArray(payload) ? payload : (payload.relationships || []));
    } catch { return (relationshipsCache = []); }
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

  let tx = 0, ty = 0, scale = 1, selectedNodeId = null, selectedEdgeId = null, playTimer = null;

  const updateTransform = () => {
    if (viewport) viewport.setAttribute('transform', `translate(${tx.toFixed(1)},${ty.toFixed(1)}) scale(${scale.toFixed(3)})`);
    const zLabel = $('viz-zoom-pct');
    if (zLabel) zLabel.textContent = `${Math.round(scale * 100)}%`;
  };
  const fitCanvas = () => { tx = 0; ty = 0; scale = 1; updateTransform(); };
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
    fetchRelationships().then((rels) => {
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
    if (ev.key === 'Escape') { closeCmd(); closeModelModal(); closeDsModal(); closeDrawer(); return; }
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
        await navigator.clipboard.writeText(el.textContent || '');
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
        const details = typeof item.details === 'string' ? item.details : JSON.stringify(item.details || {}, null, 2);
        return `<div class="assertion-row ${passed ? 'is-pass' : 'is-fail'}" data-assert-cat="${escapeHtml(item.category || 'hygiene')}" data-assert-passed="${passed}">` +
          `<div class="assertion-row-head"><div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">` +
          `<span class="pill ${passed ? 'pill-ok assertion-badge-pass' : 'pill-err assertion-badge-fail'}">${passed ? 'PASS' : 'FAIL'}</span>` +
          `<strong style="font-size:13.5px;">${escapeHtml(item.name)}</strong>${pill(item.category || 'general', 'mono')}${pill(item.severity || 'info')}</div>` +
          `<span class="muted" style="font-size:12px;">${escapeHtml(item.summary || '')}</span></div>` +
          `<details class="assertion-details"${passed ? '' : ' open'}><summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">Witness & Expected vs. Actual</summary>` +
          kvGrid([['Expected', item.expected || '—'], ['Actual', item.actual || '—']], 'margin:8px 0;') +
          `<pre style="max-height:220px;">${escapeHtml(details)}</pre></details></div>`;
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
    loadServerAssertions();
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
    const diagTrigger = $('studio-diag-trigger');
    const diagDrawer = $('studio-diag-drawer');
    const diagBody = $('diag-drawer-body');
    const diagPathEl = $('diag-log-path');
    const diagCopyStatus = $('diag-copy-status');
    let latestBundle = null;

    const updateDiagPill = (count) => {
      if (diagTrigger) diagTrigger.textContent = `Diag (${count})`;
    };

    const sendClientDiag = (payload) => {
      try {
        rawFetch('/api/v1/diagnostics/client', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            route: location.pathname + location.search,
            snapshot_id: meta.snapshot || null,
            ...payload,
          }),
          keepalive: true,
        })
          .then((r) => (r.ok ? r.json() : null))
          .then((data) => { if (data && typeof data.total_events === 'number') updateDiagPill(data.total_events); })
          .catch(() => {});
      } catch {}
    };

    window.addEventListener('error', (ev) => {
      sendClientDiag({
        level: 'error',
        kind: 'window_error',
        message: ev.message || 'Uncaught window error',
        source: ev.filename || null,
        line: ev.lineno || null,
        column: ev.colno || null,
        stack: ev.error?.stack ? String(ev.error.stack).slice(0, 512) : null,
      });
    });

    window.addEventListener('unhandledrejection', (ev) => {
      const reason = ev.reason;
      const msg = reason instanceof Error ? reason.message : String(reason || 'Unhandled promise rejection');
      sendClientDiag({
        level: 'error',
        kind: 'unhandledrejection',
        message: msg,
        stack: reason instanceof Error && reason.stack ? String(reason.stack).slice(0, 512) : null,
      });
    });

    window.fetch = async (...args) => {
      const reqUrl = typeof args[0] === 'string' ? args[0] : (args[0]?.url || '');
      const isDiagBeacon = reqUrl.includes('/api/v1/diagnostics/client');
      try {
        const res = await rawFetch(...args);
        if (!isDiagBeacon && !res.ok) {
          sendClientDiag({
            level: res.status >= 500 ? 'error' : 'warn',
            kind: 'fetch_error',
            route: reqUrl,
            status: res.status,
            message: `fetch ${reqUrl} failed with HTTP ${res.status}`,
          });
        }
        return res;
      } catch (err) {
        if (!isDiagBeacon) {
          sendClientDiag({
            level: 'error',
            kind: 'fetch_error',
            route: reqUrl,
            message: `fetch ${reqUrl} network error: ${err?.message || err}`,
          });
        }
        throw err;
      }
    };

    const renderDiagBundle = (bundle) => {
      latestBundle = bundle;
      updateDiagPill(bundle.total_events || 0);
      if (diagPathEl && bundle.log_path) diagPathEl.textContent = bundle.log_path;
      if (!diagBody) return;
      const cats = Object.entries(bundle.category_counts || {})
        .map(([k, v]) => pill(`${k}: ${v}`, 'mono')).join(' ');
      const groups = Array.isArray(bundle.groups) ? bundle.groups : [];
      if (!groups.length) {
        diagBody.innerHTML = `<div class="empty-ok">No warnings or errors captured in this session.</div>`;
        return;
      }
      const rowsHtml = groups.map((g) => {
        const lvlCls = g.level === 'error' ? 'pill-err' : 'pill-warn';
        const eps = (g.suggested_entrypoints || []).map((p) => `<code>${escapeHtml(p)}</code>`).join(', ');
        return `<div class="nm-card"><div class="nm-card-title">` +
          `<span>#${g.rank} ${pill(`${g.count}×`, 'mono')} ${pill(g.level, lvlCls)} ${pill(g.category, 'mono')}</span>` +
          `</div><div class="mono" style="font-size:11.5px;margin-bottom:4px;word-break:break-word;">${escapeHtml(g.sample_message)}</div>` +
          `<div class="muted" style="font-size:11px;">Route: <code>${escapeHtml(g.sample_route || '-')}</code>${eps ? ` • Fix: ${eps}` : ''}</div></div>`;
      }).join('');
      diagBody.innerHTML =
        (cats ? `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px;">${cats}</div>` : '') +
        rowsHtml;
    };

    const refreshDiagBundle = async () => {
      try {
        const res = await rawFetch('/api/v1/diagnostics/bundle');
        if (!res.ok) return;
        renderDiagBundle(await res.json());
      } catch {}
    };

    onClick('studio-diag-trigger', () => {
      if (diagDrawer) {
        diagDrawer.classList.add('is-open');
        refreshDiagBundle();
      }
    });
    onClick('diag-close', () => diagDrawer?.classList.remove('is-open'));
    onClick('diag-refresh-btn', refreshDiagBundle);
    onClick('diag-clear-btn', async () => {
      try {
        await rawFetch('/api/v1/diagnostics/clear', { method: 'POST' });
        if (diagCopyStatus) diagCopyStatus.textContent = 'Diagnostics buffer cleared.';
        refreshDiagBundle();
      } catch {}
    });
    onClick('diag-copy-prompt-btn', async () => {
      if (!latestBundle) await refreshDiagBundle();
      const promptText = latestBundle?.markdown || 'No diagnostics captured.';
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(promptText);
        } else {
          const ta = document.createElement('textarea');
          ta.value = promptText;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand('copy');
          ta.remove();
        }
        if (diagCopyStatus) diagCopyStatus.textContent = 'Copied sanitized Agent Prompt (Markdown + JSONL path) to clipboard.';
      } catch {
        if (diagCopyStatus) diagCopyStatus.textContent = 'Clipboard unavailable — fetch GET /api/v1/diagnostics/bundle directly.';
      }
    });
  }
})();
"##;
