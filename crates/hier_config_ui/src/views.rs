//! Leptos 0.8 SSR views for the `hier_config` Studio UI.

#![allow(clippy::cognitive_complexity)]

use hier_config_server::{
    Capability, DatasetCatalogEntry, DatasetKind, DeviceModelResponse, FleetHealthResponse,
    Principal, QuestionResponse, SUPPORTED_QUESTIONS, SnapshotSummary, StageDiffResponse,
    StageRemediationResponse, TranslateDeviceResponse,
};
use hier_config_viz::{Lens, VisualGraph};
use leptos::prelude::*;

use crate::assets::{STUDIO_CSS, STUDIO_JS};
use crate::state::{AssertionItem, NEUTRAL_DOMAINS, StudioQuery};

const UI_PAGE_SIZE: usize = 100;
const LARGE_FLEET_UI_THRESHOLD: usize = 200;

fn format_count(n: usize) -> String {
    let raw = n.to_string();
    let mut out = String::with_capacity(raw.len() + raw.len() / 3);
    for (idx, ch) in raw.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn paginate_devices(
    devices: &[String],
    device_q: Option<&str>,
    page: usize,
) -> (Vec<String>, usize, usize) {
    let needle = device_q
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let filtered: Vec<&String> = devices
        .iter()
        .filter(|d| {
            needle
                .as_deref()
                .is_none_or(|n| d.to_ascii_lowercase().contains(n))
        })
        .collect();
    let total = filtered.len();
    let total_pages = total.div_ceil(UI_PAGE_SIZE).max(1);
    let clamped_page = page.clamp(1, total_pages);
    let start = (clamped_page - 1) * UI_PAGE_SIZE;
    let slice = filtered
        .into_iter()
        .skip(start)
        .take(UI_PAGE_SIZE)
        .cloned()
        .collect();
    (slice, total, total_pages)
}

/// Complete view-model passed to the Leptos SSR root component.
#[derive(Debug, Clone)]
pub struct StudioPageData {
    /// Authenticated caller principal.
    pub principal: Principal,
    /// Global `--read-only` flag.
    pub read_only: bool,
    /// URL query state.
    pub query: StudioQuery,
    /// All currently loaded snapshots.
    pub snapshots: Vec<SnapshotSummary>,
    /// All discoverable `examples/` and `testdata/scenarios/native/*.json` datasets.
    pub catalog: Vec<DatasetCatalogEntry>,
    /// Currently selected snapshot summary (if any).
    pub active_snapshot: Option<SnapshotSummary>,
    /// Device Explorer model payload (when on `explorer` tab).
    pub device_model: Option<DeviceModelResponse>,
    /// Cross-vendor `translate_to()` preview (when requested).
    pub translation: Option<TranslateDeviceResponse>,
    /// Question Workbench result (when on `workbench` tab).
    pub question_result: Option<QuestionResponse>,
    /// Projected `VisualGraph` + SVG (when on `topology` tab).
    pub graph: Option<VisualGraph>,
    /// Optional concrete trace / policy-path JSON summary.
    pub trace_summary: Option<String>,
    /// Optional What-If stage diff & remediation result.
    pub stage_result: Option<(StageDiffResponse, StageRemediationResponse)>,
    /// Fleet Health Dashboard aggregate (when on `health` tab).
    pub fleet_health: Option<FleetHealthResponse>,
    /// Pass / Fail assertions evaluated for the `assertions` tab (failing first).
    pub assertions: Vec<AssertionItem>,
    /// Optional user-facing status/error banner.
    pub banner: Option<String>,
}

/// Safely escapes JSON for embedding inside `<script type="application/json">`.
fn safe_script_json<T: serde::Serialize>(val: &T) -> String {
    serde_json::to_string(val)
        .unwrap_or_else(|_| "null".to_string())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// Escapes raw JSON string for safe embedding in `<script type="application/json">`.
fn escape_script_raw(raw: &str) -> String {
    raw.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

fn verdict_pill_class(verdict: &str) -> &'static str {
    match verdict.to_ascii_lowercase().as_str() {
        "unverifiable" | "down" | "deny" | "dropped" | "incompatible" | "no_route" => {
            "pill pill-err"
        }
        "conditional" | "degraded" | "blocked" | "half_open" => "pill pill-warn",
        "proven" | "up" | "permit" | "accepted" | "unique_match" | "compatible" => "pill pill-ok",
        _ => "pill",
    }
}

/// Renders the complete Leptos SSR HTML document for `hier_config` Studio.
pub fn render_studio_html(data: StudioPageData) -> String {
    let body = StudioApp(StudioAppProps { data }).to_html();
    format!("<!doctype html><html lang=\"en\" data-theme=\"dark\">{body}</html>")
}

#[component]
#[allow(clippy::too_many_lines)]
fn StudioApp(data: StudioPageData) -> impl IntoView {
    let can_mutate = !data.read_only && data.principal.capability.allows(Capability::Mutate);
    let active_id = data
        .active_snapshot
        .as_ref()
        .map_or_else(String::new, |s| s.id.clone());
    let active_tab = data.query.active_tab().to_string();

    let hydration_pill = data.active_snapshot.as_ref().map_or_else(
        || "No snapshot loaded".to_string(),
        |s| {
            format!(
                "Hydrated: {} / {} devices • {} ms",
                format_count(s.stats.hydrated_devices),
                format_count(s.stats.total_devices),
                s.load_duration_ms
            )
        },
    );
    let total_devices = data
        .active_snapshot
        .as_ref()
        .map_or(0, |s| s.stats.total_devices.max(s.devices.len()));
    let is_large_fleet = total_devices > LARGE_FLEET_UI_THRESHOLD;

    let tab_href = |tab: &str| -> String {
        let mut q = data.query.clone();
        q.tab = Some(tab.to_string());
        if !active_id.is_empty() {
            q.snapshot = Some(active_id.clone());
        }
        format!("/?{}", q.to_query_string())
    };

    let tab_explorer_href = tab_href("explorer");
    let tab_workbench_href = tab_href("workbench");
    let tab_topology_href = tab_href("topology");
    let tab_assertions_href = tab_href("assertions");
    let tab_health_href = tab_href("health");

    let loaded_opts = data.snapshots.clone();
    let catalog_for_modal = data.catalog.clone();
    let catalog_count = data.catalog.len();
    let banner = data.banner.clone();
    let read_only = data.read_only;

    let meta_json = safe_script_json(&serde_json::json!({
        "snapshot": active_id,
        "tab": active_tab,
        "lens": data.query.active_lens(),
        "domain": data.query.active_domain(),
        "readOnly": data.read_only,
        "totalDevices": total_devices,
        "largeFleet": is_large_fleet,
    }));
    let graph_json = data
        .graph
        .as_ref()
        .map_or_else(|| "null".to_string(), safe_script_json);
    let catalog_json = safe_script_json(&data.catalog);
    let trace_json = data
        .trace_summary
        .as_deref()
        .map_or_else(|| "null".to_string(), escape_script_raw);
    let device_model_json = data
        .device_model
        .as_ref()
        .map_or_else(|| "null".to_string(), safe_script_json);
    let assertions_json = safe_script_json(&data.assertions);

    view! {
        <head>
            <meta charset="utf-8"/>
            <meta name="viewport" content="width=device-width, initial-scale=1"/>
            <title>"hier_config Studio"</title>
            <style>{STUDIO_CSS}</style>
        </head>
        <body>
            <header class="studio-header">
                <div class="header-left">
                    <a class="brand" href="/">
                        <span class="brand-mark">"hc"</span>
                        <span>"hier_config Studio"</span>
                    </a>

                    <form method="get" action="/" style="display:flex;gap:6px;align-items:center;">
                        <input type="hidden" name="tab" value=active_tab.clone()/>
                        <select name="snapshot" aria-label="Active Snapshot" style="max-width:260px;">
                            <option value="">"-- Loaded Snapshots --"</option>
                            {loaded_opts.into_iter().map(|s| {
                                let selected = s.id == active_id;
                                let label = format!("{} ({} devs)", s.id, s.devices.len());
                                view! { <option value=s.id selected=selected>{label}</option> }
                            }).collect_view()}
                        </select>
                        <button type="submit" class="btn-ghost btn-sm">"Switch"</button>
                    </form>

                    <button type="button" id="studio-dataset-trigger" class="btn-ghost btn-sm" data-testid="dataset-switcher-btn">
                        {format!("⊞ Datasets ({catalog_count})")}
                    </button>

                    <button type="button" id="studio-cmd-trigger" class="btn-ghost btn-sm" data-testid="command-palette-btn">
                        <span>"⌕ Search"</span>
                        <span class="kbd">"⌘K"</span>
                    </button>
                </div>

                <div class="header-right">
                    <span class="pill mono" data-testid="lazy-stats-pill">{hydration_pill}</span>
                    {if data.read_only {
                        Some(view! { <span class="pill pill-ro" data-testid="read-only-badge">"READ-ONLY"</span> })
                    } else {
                        None
                    }}
                    <button type="button" id="studio-theme-toggle" class="btn-ghost btn-sm" data-testid="theme-toggle">"☀ Light"</button>
                    <a class="pill" href="/api/v1/openapi.json">"OpenAPI 3.1"</a>
                </div>
            </header>

            <nav class="studio-nav">
                <div class="nav-tabs">
                    <a href=tab_topology_href class=if active_tab == "topology" { "active" } else { "" }>"◎ Topology Canvas & What-If"</a>
                    <a href=tab_explorer_href class=if active_tab == "explorer" { "active" } else { "" }>"▤ 3-Pane Provenance Explorer"</a>
                    <a href=tab_workbench_href class=if active_tab == "workbench" { "active" } else { "" }>"⚡ Question Workbench"</a>
                    <a href=tab_assertions_href class=if active_tab == "assertions" { "active" } else { "" } data-testid="nav-assertions-tab">"✓ Assertions"</a>
                    <a href=tab_health_href class=if active_tab == "health" { "active" } else { "" }>"⛨ Fleet Health"</a>
                </div>
                {data.active_snapshot.as_ref().map(|s| view! {
                    <div class="muted mono" style="font-size:11.5px;white-space:nowrap;">
                        {format!("{} · {} devices · {} hosts", s.id, s.devices.len(), s.host_count)}
                    </div>
                })}
            </nav>

            <main class="studio-main">
                {banner.map(|msg| view! { <div class="banner"><span>"⚠"</span><span>{msg}</span></div> })}
                {match active_tab.as_str() {
                    "explorer" => render_explorer_section(&data).into_any(),
                    "workbench" => render_workbench_section(&data).into_any(),
                    "assertions" => render_assertions_section(&data).into_any(),
                    "health" => render_health_section(&data).into_any(),
                    _ => render_topology_section(&data, can_mutate).into_any(),
                }}
            </main>

            // Slide-over Device & Relationship Inspector Drawer
            <aside class="inspector-drawer" id="studio-inspector" data-testid="inspector-drawer" aria-label="Inspector Drawer">
                <div class="drawer-header">
                    <div>
                        <h3 id="inspector-title" style="margin:0 0 6px 0;font-size:15px;">"Inspector"</h3>
                        <div id="inspector-sub" style="display:flex;flex-wrap:wrap;gap:5px;"></div>
                    </div>
                    <button type="button" id="inspector-close" class="btn-ghost btn-sm" aria-label="Close Inspector">"✕"</button>
                </div>
                <div class="drawer-body" id="inspector-body">
                    <p class="muted">"Click any device node or relationship edge on the canvas to inspect its protocol state, peers, and provenance."</p>
                </div>
            </aside>

            // Global Command Palette Modal (⌘K / /)
            <div class="modal-backdrop" id="studio-cmd-modal" data-testid="command-palette">
                <div class="modal-panel" role="dialog" aria-label="Quick Search">
                    <div class="modal-search">
                        <span class="muted">"⌕"</span>
                        <input type="text" id="studio-cmd-input" placeholder="Jump to device, IP, VRF, link, dataset, or question..."/>
                        <span class="kbd">"ESC"</span>
                    </div>
                    <div class="modal-list" id="studio-cmd-list"></div>
                </div>
            </div>

            // Wide Full Neutral Model Explorer Modal (opened from Topology Device Inspector)
            <div class="modal-backdrop" id="studio-model-modal" data-testid="neutral-model-modal">
                <div class="modal-panel nm-wide-modal" role="dialog" aria-label="Full Neutral Model Explorer">
                    <div class="drawer-header">
                        <div>
                            <h3 id="model-modal-title" style="margin:0 0 4px 0;font-size:16px;">"Neutral Model Explorer"</h3>
                            <div id="model-modal-sub" style="display:flex;flex-wrap:wrap;gap:6px;"></div>
                        </div>
                        <button type="button" id="model-modal-close" class="btn-ghost btn-sm" aria-label="Close Neutral Model Modal">"✕"</button>
                    </div>
                    <div id="model-modal-body" class="drawer-body"></div>
                </div>
            </div>

            // Dataset Switcher Modal
            {render_dataset_modal(&catalog_for_modal, &active_tab, read_only)}

            // Embedded zero-round-trip JSON payloads + self-contained interactive JS engine
            <script type="application/json" id="studio-meta-data" inner_html=meta_json></script>
            <script type="application/json" id="studio-graph-data" inner_html=graph_json></script>
            <script type="application/json" id="studio-catalog-data" inner_html=catalog_json></script>
            <script type="application/json" id="studio-trace-data" inner_html=trace_json></script>
            <script type="application/json" id="studio-device-model-data" inner_html=device_model_json></script>
            <script type="application/json" id="studio-assertions-data" inner_html=assertions_json></script>
            <script inner_html=STUDIO_JS></script>
        </body>
    }
}

fn render_dataset_modal(
    catalog: &[DatasetCatalogEntry],
    active_tab: &str,
    read_only: bool,
) -> impl IntoView + use<> {
    let tab = active_tab.to_string();
    let items = catalog.to_vec();
    view! {
        <div class="modal-backdrop" id="studio-dataset-modal" data-testid="dataset-modal">
            <div class="modal-panel" style="width:min(920px,96vw);" role="dialog" aria-label="Dataset Switcher">
                <div class="modal-search">
                    <span class="muted">"⊞"</span>
                    <input type="text" id="studio-dataset-search" placeholder="Filter examples & native JSON scenarios..."/>
                    <div style="display:flex;gap:4px;">
                        <button type="button" class="lens-pill active" data-ds-filter="all">"All"</button>
                        <button type="button" class="lens-pill" data-ds-filter="example_dir">"Examples"</button>
                        <button type="button" class="lens-pill" data-ds-filter="declarative_scenario">"Scenarios"</button>
                        <button type="button" class="lens-pill" data-ds-filter="loaded">"Loaded"</button>
                    </div>
                    <button type="button" id="studio-dataset-close" class="btn-ghost btn-sm">"✕"</button>
                </div>
                <div class="dir-loader-bar" data-testid="load-directory-form">
                    {if read_only {
                        view! {
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;">
                                <span class="muted" style="font-size:12px;">"Load Local Config Directory is disabled in --read-only mode."</span>
                                <span class="pill pill-ro">"READ-ONLY"</span>
                            </div>
                        }.into_any()
                    } else {
                        view! {
                            <form id="studio-load-dir-form" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;width:100%;">
                                <span class="muted" style="font-size:11.5px;font-weight:600;white-space:nowrap;">"Load Local Config Directory:"</span>
                                <input type="text" id="studio-load-dir-path" name="path" placeholder="/path/to/network/configs" style="flex:1;min-width:220px;" required/>
                                <input type="text" id="studio-load-dir-name" name="name" placeholder="Optional snapshot name" style="width:180px;"/>
                                <button type="submit" class="btn-sm" id="studio-load-dir-btn">"Load Directory"</button>
                                <span id="studio-load-dir-status" class="muted" style="font-size:11.5px;"></span>
                            </form>
                        }.into_any()
                    }}
                </div>
                <div class="dataset-grid">
                    {items.into_iter().map(|entry| {
                        let kind_slug = match entry.kind {
                            DatasetKind::ExampleDir => "example_dir",
                            DatasetKind::DeclarativeScenario => "declarative_scenario",
                            DatasetKind::SnapshotDir => "snapshot_dir",
                        };
                        let kind_label = match entry.kind {
                            DatasetKind::ExampleDir => "Example",
                            DatasetKind::DeclarativeScenario => "Scenario",
                            DatasetKind::SnapshotDir => "Snapshot",
                        };
                        let search_blob = format!(
                            "{} {} {}",
                            entry.id,
                            entry.name,
                            entry.description.as_deref().unwrap_or("")
                        );
                        let desc = entry.description.unwrap_or_else(|| "Multi-vendor network topology & verification dataset".to_string());
                        let loaded_str = if entry.loaded { "true" } else { "false" };
                        let tab_val = tab.clone();
                        view! {
                            <div class="dataset-card" data-ds-search=search_blob data-ds-kind=kind_slug data-ds-loaded=loaded_str>
                                <div>
                                    <div style="display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:4px;">
                                        <strong class="mono" style="font-size:12px;word-break:break-all;">{entry.id.clone()}</strong>
                                        <span class=if entry.loaded { "pill pill-ok" } else { "pill" }>
                                            {if entry.loaded { "Loaded" } else { kind_label }}
                                        </span>
                                    </div>
                                    <div class="muted" style="font-size:11.5px;margin-bottom:8px;">{desc}</div>
                                </div>
                                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
                                    <span class="muted mono" style="font-size:11px;">
                                        {format!("{} devs · {} presets", entry.device_count, entry.preset_count)}
                                    </span>
                                    <form method="post" action="/ui/load-dataset" style="margin:0;">
                                        <input type="hidden" name="dataset_id" value=entry.id/>
                                        <input type="hidden" name="tab" value=tab_val/>
                                        <button type="submit" class="btn-sm">"Load"</button>
                                    </form>
                                </div>
                            </div>
                        }
                    }).collect_view()}
                </div>
            </div>
        </div>
    }
}

#[allow(clippy::too_many_lines)]
fn render_topology_section(data: &StudioPageData, can_mutate: bool) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card" style="text-align:center;padding:42px 20px;">
                <h2 style="font-size:18px;margin-bottom:8px;">"Welcome to hier_config Studio"</h2>
                <p class="muted" style="max-width:560px;margin:0 auto 16px;">
                    "Open the Dataset Switcher above to load any multi-vendor example or declarative JSON scenario and explore its interactive 6-lens topology, provenance, and what-if impact."
                </p>
            </div>
        }
        .into_any();
    };

    let snap_id = snap.id.clone();
    let active_lens = data.query.active_lens().to_string();
    let fold = data.query.fold.unwrap_or(false);
    let coi = data.query.coi.clone().unwrap_or_default();
    let coi_hops = data.query.coi_hops.unwrap_or(2);
    let svg_markup = data
        .graph
        .as_ref()
        .map_or_else(String::new, VisualGraph::to_svg);
    let edges = data
        .graph
        .as_ref()
        .map_or_else(Vec::new, |g| g.edges.clone());
    let mut proto_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for edge in &edges {
        *proto_counts.entry(edge.protocol.clone()).or_default() += 1;
    }
    let edges_empty = edges.is_empty();
    let stats_line = data.graph.as_ref().map_or_else(String::new, |g| {
        format!(
            "{} visible nodes · {} edges · {} cohorts · {} snowflakes",
            g.stats.visible_nodes,
            g.stats.visible_edges,
            g.stats.folded_cohorts,
            g.stats.snowflake_count
        )
    });
    let current_page = data.query.page.unwrap_or(1).max(1);
    let (paged_devices, total_matched_devices, device_pages) =
        paginate_devices(&snap.devices, data.query.device_q.as_deref(), current_page);
    let auto_folded = data.graph.as_ref().is_some_and(|g| g.auto_folded);
    let visible_nodes_count = data.graph.as_ref().map_or(0, |g| g.stats.visible_nodes);
    let total_snap_devices = snap.stats.total_devices.max(snap.devices.len());
    let total_edges = edges.len();
    let edge_pages = total_edges.div_ceil(UI_PAGE_SIZE).max(1);
    let edge_page = current_page.min(edge_pages);
    let edge_start = (edge_page - 1) * UI_PAGE_SIZE;
    let stage_result = data.stage_result.clone();

    let mermaid_href =
        format!("/api/v1/snapshots/{snap_id}/graph?lens={active_lens}&fold={fold}&format=mermaid");
    let dot_href =
        format!("/api/v1/snapshots/{snap_id}/graph?lens={active_lens}&fold={fold}&format=dot");
    let svg_href =
        format!("/api/v1/snapshots/{snap_id}/graph?lens={active_lens}&fold={fold}&format=svg");

    view! {
        <div class="topology-shell">
            <div class="card" style="padding:14px;">
                <div class="card-header" style="margin-bottom:10px;">
                    <div class="lens-bar">
                        {Lens::ALL.iter().map(|lens| {
                            let href = format!("/?snapshot={snap_id}&tab=topology&lens={}&fold={fold}", lens.as_str());
                            let cls = if lens.as_str() == active_lens { "lens-pill active" } else { "lens-pill" };
                            view! { <a href=href class=cls>{lens.label()}</a> }
                        }).collect_view()}
                    </div>
                    <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                        <span class="pill mono">{stats_line}</span>
                        <a class="pill" href=mermaid_href>"Mermaid"</a>
                        <a class="pill" href=dot_href>"DOT"</a>
                        <a class="pill" href=svg_href>"SVG"</a>
                    </div>
                </div>

                <form method="get" action="/" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
                    <input type="hidden" name="snapshot" value=snap_id.clone()/>
                    <input type="hidden" name="tab" value="topology"/>
                    <input type="hidden" name="lens" value=active_lens.clone()/>
                    <label class="pill" style="cursor:pointer;">
                        <input type="checkbox" name="fold" value="true" checked=fold style="margin:0;"/>
                        "Symmetry Folding (×N)"
                    </label>
                    <input type="text" name="coi" list="topo-nodes" value=coi placeholder="CoI root device..." style="width:190px;"/>
                    <datalist id="topo-nodes">
                        {paged_devices.iter().map(|d| view! { <option value=d.clone()/> }).collect_view()}
                    </datalist>
                    <select name="coi_hops" aria-label="CoI Hops">
                        <option value="1" selected=coi_hops == 1>"1 hop"</option>
                        <option value="2" selected=coi_hops == 2>"2 hops"</option>
                        <option value="3" selected=coi_hops == 3>"3 hops"</option>
                    </select>
                    <button type="submit" class="btn-sm">"Apply Projection"</button>
                    {if data.query.coi.is_some() || data.query.expand_cohort.is_some() {
                        let reset_href = format!("/?snapshot={snap_id}&tab=topology&lens={active_lens}&fold={fold}");
                        Some(view! { <a class="btn btn-ghost btn-sm" href=reset_href>"Clear Focus"</a> })
                    } else {
                        None
                    }}
                </form>

                {if proto_counts.is_empty() {
                    if edges_empty {
                        Some(view! {
                            <div class="proto-filter-bar">
                                <span class="pill pill-warn">"No edges in this semantic lens — try L3 / BGP & IGP or L1 / Interfaces"</span>
                            </div>
                        }.into_any())
                    } else {
                        None
                    }
                } else {
                    Some(view! {
                        <div class="proto-filter-bar" data-testid="protocol-filter-bar">
                            <span class="muted" style="font-size:11px;font-weight:600;">"Layers:"</span>
                            {proto_counts.into_iter().map(|(proto, count)| {
                                let label = format!("{} ({count})", proto.to_ascii_uppercase());
                                view! {
                                    <button type="button" class="proto-chip" data-proto-toggle=proto>{label}</button>
                                }
                            }).collect_view()}
                        </div>
                    }.into_any())
                }}

                {if auto_folded {
                    Some(view! {
                        <div class="epistemic-banner" data-testid="large-fleet-banner" style="margin-bottom:10px;">
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;">
                                <div>
                                    <strong style="font-size:13px;">"Showing folded fleet cohorts — click any cohort or press ⌘K to focus a device"</strong>
                                    <div class="muted" style="font-size:12px;margin-top:2px;">
                                        {format!(
                                            "{} devices auto-folded into {} compact cohort cards for instant canvas rendering.",
                                            format_count(total_snap_devices),
                                            format_count(visible_nodes_count)
                                        )}
                                    </div>
                                </div>
                                <span class="pill pill-accent mono">{format!("Auto-Folded · {} devs", format_count(total_snap_devices))}</span>
                            </div>
                        </div>
                    })
                } else {
                    None
                }}

                {if active_lens == "epistemic_trust" {
                    let (proven_n, cond_n, unv_n) = data.graph.as_ref().map_or((0, 0, 0), |g| {
                        g.nodes.iter().fold((0_usize, 0_usize, 0_usize), |(p, c, u), n| {
                            match n.epistemic_verdict.as_str() {
                                "unverifiable" => (p, c, u + 1),
                                "conditional" => (p, c + 1, u),
                                _ => (p + 1, c, u),
                            }
                        })
                    });
                    Some(view! {
                        <div class="epistemic-banner" data-testid="epistemic-trust-banner">
                            <div style="display:flex;align-items:flex-start;justify-content:space-between;gap:12px;flex-wrap:wrap;">
                                <div style="max-width:780px;">
                                    <div style="font-weight:650;font-size:13px;margin-bottom:4px;">"What is Epistemic Trust?"</div>
                                    <div class="muted" style="font-size:12px;line-height:1.5;">
                                        "Shows how completely each device's forwarding & control-plane config is modeled in NeutralConfig vs. unmodeled ResidualConfig — "
                                        <strong style="color:var(--ok);">"Proven"</strong>" (emerald: 0 unmodeled forwarding lines), "
                                        <strong style="color:var(--warn);">"Conditional"</strong>" (amber: partial residuals), "
                                        <strong style="color:var(--err);">"Unverifiable"</strong>" (rose: critical unmodeled lines) — and distinguishes explicit L1 physical links (solid emerald) vs. inferred L3/VLAN links (dashed sky-blue)."
                                    </div>
                                </div>
                                <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                                    <span class="pill pill-ok">{format!("Proven: {proven_n}")}</span>
                                    <span class="pill pill-warn">{format!("Conditional: {cond_n}")}</span>
                                    <span class="pill pill-err">{format!("Unverifiable: {unv_n}")}</span>
                                    <span class="pill"><span class="legend-swatch" style="background:#22c55e;"></span>"Explicit L1"</span>
                                    <span class="pill"><span class="legend-swatch" style="background:#38bdf8;border-bottom:2px dashed #38bdf8;height:0;"></span>"Inferred L3/VLAN"</span>
                                </div>
                            </div>
                        </div>
                    })
                } else {
                    None
                }}

                <div class="canvas-stage" id="viz-stage">
                    <div class="canvas-toolbar" data-testid="canvas-toolbar">
                        <button type="button" id="viz-density-toggle" class="btn-ghost btn-sm" data-testid="density-toggle" title="Toggle Compact / Detailed Node & Interface Labels">"Detailed"</button>
                        <button type="button" id="viz-zoom-out" class="btn-ghost btn-sm" title="Zoom Out (-)">"−"</button>
                        <span id="viz-zoom-pct" class="mono muted" style="font-size:11.5px;min-width:40px;text-align:center;">"100%"</span>
                        <button type="button" id="viz-zoom-in" class="btn-ghost btn-sm" title="Zoom In (+)">"+"</button>
                        <button type="button" id="viz-fit" class="btn-ghost btn-sm" title="Fit to View (0)">"Fit"</button>
                        <button type="button" id="viz-reset" class="btn-ghost btn-sm" title="Reset Selection (Esc)">"Reset"</button>
                    </div>
                    <div inner_html=svg_markup style="width:100%;height:100%;"></div>
                    <div class="canvas-legend">
                        <span class="legend-item"><span class="legend-swatch" style="background:#38bdf8;"></span>"BGP"</span>
                        <span class="legend-item"><span class="legend-swatch" style="background:#34d399;"></span>"OSPF"</span>
                        <span class="legend-item"><span class="legend-swatch" style="background:#a78bfa;"></span>"IS-IS"</span>
                        <span class="legend-item"><span class="legend-swatch" style="background:#60a5fa;"></span>"L3"</span>
                        <span class="legend-item"><span class="legend-swatch" style="background:#f59e0b;"></span>"STP"</span>
                        <span class="legend-item"><span class="legend-swatch" style="background:#c084fc;"></span>"VXLAN/EVPN"</span>
                        <span class="legend-item"><span class="legend-swatch" style="background:#f87171;"></span>"Down/Problem"</span>
                        <span class="legend-item"><span class="dot dot-ok"></span>"Proven"</span>
                        <span class="legend-item"><span class="dot dot-warn"></span>"Conditional"</span>
                        <span class="legend-item"><span class="dot dot-err"></span>"Unverifiable"</span>
                    </div>
                    <div class="canvas-hint">"Two-finger scroll / drag: pan · Pinch / +/-: zoom · Click: inspect · ⌘K: search"</div>
                </div>

                <div id="flow-timeline-host" data-testid="hop-timeline-host"></div>
            </div>

            <div class="grid-2">
                <div class="card">
                    <div class="card-header">
                        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                            <h3>"Relationship Explorer & Flow Playback"</h3>
                            {
                                let problem_cnt = edges.iter().filter(|e| e.status.is_problem()).count();
                                if problem_cnt > 0 {
                                    Some(view! { <span class="pill pill-err" data-testid="problem-links-pill">{format!("⚠ {problem_cnt} problem link(s) floated first")}</span> })
                                } else {
                                    None
                                }
                            }
                        </div>
                        <input type="text" data-table-filter="rel-table" placeholder="Filter links..." style="width:170px;"/>
                    </div>
                    <form id="studio-trace-form" method="get" action="/" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px;">
                        <input type="hidden" name="snapshot" value=snap_id.clone()/>
                        <input type="hidden" name="tab" value="topology"/>
                        <input type="hidden" name="lens" value=active_lens.clone()/>
                        <select name="trace_mode" aria-label="Trace Mode">
                            <option value="trace">"Trace Flow"</option>
                            <option value="policy_path">"Policy Path"</option>
                        </select>
                        <select name="trace_src_node">
                            {paged_devices.iter().map(|d| view! { <option value=d.clone()>{d.clone()}</option> }).collect_view()}
                        </select>
                        <input type="text" name="trace_src_ip" placeholder="src IP (10.1.0.1)" style="width:130px;"/>
                        <input type="text" name="trace_dst_ip" placeholder="dst IP (198.51.100.1)" style="width:145px;"/>
                        <button type="submit" class="btn-sm">"⚡ Run"</button>
                    </form>

                    <div class="table-wrap" style="max-height:340px;">
                        <table id="rel-table" data-sortable="true">
                            <thead>
                                <tr><th>"Source"</th><th>"Target"</th><th>"Protocol"</th><th>"Status"</th><th>"Relationship"</th></tr>
                            </thead>
                            <tbody>
                                {edges.into_iter().skip(edge_start).take(UI_PAGE_SIZE).map(|e| {
                                    let is_prob = e.status.is_problem();
                                    let row_cls = if is_prob { "is-problem-row" } else { "" };
                                    let status_str = format!("{:?}", e.status).to_ascii_lowercase();
                                    let status_cls = verdict_pill_class(&status_str);
                                    let reason = e.metadata.get("problem_reason").cloned().unwrap_or_default();
                                    let detail_lbl = if reason.is_empty() {
                                        e.label
                                    } else {
                                        format!("{} — {reason}", e.label)
                                    };
                                    view! {
                                        <tr class=row_cls data-edge-row=e.id data-problem=if is_prob { "true" } else { "false" }>
                                            <td class="mono">{e.source}</td>
                                            <td class="mono">{e.target}</td>
                                            <td><span class="pill mono">{e.protocol.to_ascii_uppercase()}</span></td>
                                            <td><span class=status_cls>{status_str}</span></td>
                                            <td class="mono muted">{detail_lbl}</td>
                                        </tr>
                                    }
                                }).collect_view()}
                            </tbody>
                        </table>
                    </div>
                    {if edge_pages > 1 || device_pages > 1 {
                        let prev_page = current_page.saturating_sub(1).max(1);
                        let next_page = (current_page + 1).min(edge_pages.max(device_pages));
                        let prev_href = format!("/?snapshot={snap_id}&tab=topology&lens={active_lens}&fold={fold}&page={prev_page}");
                        let next_href = format!("/?snapshot={snap_id}&tab=topology&lens={active_lens}&fold={fold}&page={next_page}");
                        Some(view! {
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:10px;font-size:12px;" data-testid="topology-pagination">
                                <span class="muted mono">
                                    {format!(
                                        "Page {current_page} · {} devices matched · {} relationships",
                                        format_count(total_matched_devices),
                                        format_count(total_edges)
                                    )}
                                </span>
                                <div style="display:flex;gap:6px;">
                                    <a class="btn btn-ghost btn-sm" href=prev_href>"← Prev"</a>
                                    <a class="btn btn-ghost btn-sm" href=next_href>"Next →"</a>
                                </div>
                            </div>
                        })
                    } else {
                        None
                    }}
                </div>

                {if can_mutate {
                    Some(render_whatif_card(&snap_id, &paged_devices, stage_result))
                } else {
                    None
                }}
            </div>
        </div>
    }
    .into_any()
}

fn render_whatif_card(
    snap_id: &str,
    devices: &[String],
    stage_result: Option<(StageDiffResponse, StageRemediationResponse)>,
) -> impl IntoView + use<> {
    let snap = snap_id.to_string();
    let devs = devices.to_vec();
    view! {
        <div class="card" data-testid="whatif-sandbox">
            <div class="card-header">
                <h3>"What-If Sandbox (Ephemeral StagedNetwork)"</h3>
                <span class="pill pill-purple">"In-Memory"</span>
            </div>
            <form method="post" action="/ui/stage" style="display:flex;flex-direction:column;gap:8px;">
                <input type="hidden" name="snapshot" value=snap/>
                <select name="device">
                    {devs.into_iter().map(|d| {
                        let val = d.clone();
                        view! { <option value=val>{d}</option> }
                    }).collect_view()}
                </select>
                <textarea name="cli_patch" rows="4" class="mono" placeholder="interface GigabitEthernet0/0\n  shutdown"></textarea>
                <button type="submit">"Simulate Change & Compute Remediation"</button>
            </form>
            {stage_result.map(|(diff, rem)| {
                let rem_txt = rem.devices.iter().map(|d| {
                    format!(
                        "! === {} Remediation ===\n{}\n\n! === {} Rollback ===\n{}",
                        d.device,
                        d.remediation_lines.join("\n"),
                        d.device,
                        d.rollback_lines.join("\n"),
                    )
                }).collect::<Vec<_>>().join("\n\n");
                view! {
                    <div data-testid="whatif-diff-summary">
                        <div class="diff-summary">
                            <div class="diff-box">
                                <div class="kpi-label">"Changed Flows"</div>
                                <div class="kpi-value" style="font-size:20px;">{diff.changed_flow_count}</div>
                            </div>
                            <div class="diff-box is-reg">
                                <div class="kpi-label">"Regressions"</div>
                                <div class="kpi-value" style="font-size:20px;color:var(--err);">{diff.dropped_count}</div>
                            </div>
                            <div class="diff-box is-exp">
                                <div class="kpi-label">"New Exposures"</div>
                                <div class="kpi-value" style="font-size:20px;color:var(--ok);">{diff.added_count}</div>
                            </div>
                        </div>
                        <pre>{rem_txt}</pre>
                    </div>
                }
            })}
        </div>
    }
}

fn render_cli_line_view(idx: usize, line: &str) -> impl IntoView + use<> {
    let trimmed = line.trim_start();
    let cls = if trimmed.starts_with('!') || trimmed.starts_with('#') {
        "cli-comment"
    } else if trimmed.starts_with("interface ")
        || trimmed.starts_with("router ")
        || trimmed.starts_with("vrf ")
        || trimmed.starts_with("ip access-list")
        || trimmed.starts_with("route-map ")
        || trimmed.starts_with("set ")
    {
        "cli-kw"
    } else if trimmed.contains("shutdown") || trimmed.starts_with("deny ") {
        "cli-warn"
    } else {
        ""
    };
    let has_secret = line.contains("<REDACTED>");
    let text = line.to_string();
    view! {
        <div class="cli-line">
            <span class="cli-ln">{idx + 1}</span>
            <span class=cls>
                {text}
                {if has_secret {
                    Some(view! { <span class="secret-badge" style="margin-left:6px;">"🔒 REDACTED"</span> })
                } else {
                    None
                }}
            </span>
        </div>
    }
}

fn domain_item_count(neutral: &serde_json::Value, slug: &str) -> usize {
    let Some(val) = neutral.get(slug) else {
        return 0;
    };
    match val {
        serde_json::Value::Null => 0,
        serde_json::Value::Array(arr) => arr.len(),
        serde_json::Value::Object(map) => {
            if matches!(slug, "vrfs" | "interfaces") {
                map.len()
            } else {
                map.values()
                    .map(|v| match v {
                        serde_json::Value::Array(a) => a.len(),
                        serde_json::Value::Object(o) => o.len(),
                        serde_json::Value::Null => 0,
                        _ => 1,
                    })
                    .sum()
            }
        }
        _ => 1,
    }
}

#[allow(clippy::too_many_lines)]
fn render_explorer_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card">
                <h2>"3-Pane Provenance Explorer"</h2>
                <p class="muted">"Load a snapshot, example, or JSON scenario to inspect its 3-Ring model."</p>
            </div>
        }
        .into_any();
    };

    let active_domain = data.query.active_domain().to_string();
    let active_device = data
        .device_model
        .as_ref()
        .map(|m| m.device.clone())
        .or_else(|| snap.devices.first().cloned())
        .unwrap_or_default();
    let snap_id = snap.id.clone();

    let active_domain_val = data
        .device_model
        .as_ref()
        .and_then(|m| m.neutral.get(&active_domain));
    let active_domain_empty = active_domain_val.is_none()
        || data
            .device_model
            .as_ref()
            .is_some_and(|m| domain_item_count(&m.neutral, &active_domain) == 0);
    let domain_json = active_domain_val.map_or_else(
        || format!("{{ /* no '{active_domain}' configuration on {active_device} */ }}"),
        |val| serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string()),
    );
    let vendor_ext_json = data
        .device_model
        .as_ref()
        .and_then(|m| m.vendor_ext.as_ref())
        .and_then(|v| serde_json::to_string_pretty(v).ok())
        .unwrap_or_else(|| "None".to_string());
    let cli_lines: Vec<String> = data
        .device_model
        .as_ref()
        .map_or_else(Vec::new, |m| m.source_cli_lines.clone());
    let residual_lines: Vec<String> = data
        .device_model
        .as_ref()
        .map_or_else(Vec::new, |m| m.residual_lines.clone());
    let residual_count = residual_lines.len();
    let residual_text = if residual_lines.is_empty() {
        "(zero unmodeled residual lines — 100% modeled)".to_string()
    } else {
        residual_lines.join("\n")
    };
    let verdict = data
        .device_model
        .as_ref()
        .map_or_else(|| "proven".to_string(), |m| m.epistemic_verdict.clone());
    let verdict_cls = verdict_pill_class(&verdict);
    let translated_text = data.translation.as_ref().map(|t| {
        format!(
            "! Translated to {}\n{}",
            t.target_platform,
            t.rendered_lines.join("\n")
        )
    });

    let current_page = data.query.page.unwrap_or(1).max(1);
    let device_q = data.query.device_q.clone().unwrap_or_default();
    let (mut devices, total_matched, total_pages) =
        paginate_devices(&snap.devices, data.query.device_q.as_deref(), current_page);
    if !active_device.is_empty() && !devices.contains(&active_device) {
        devices.insert(0, active_device.clone());
    }

    view! {
        <div class="card">
            <form method="get" action="/" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <input type="hidden" name="snapshot" value=snap_id.clone()/>
                <input type="hidden" name="tab" value="explorer"/>
                <input type="hidden" name="domain" id="explorer-domain-input" value=active_domain.clone()/>
                {if snap.devices.len() > UI_PAGE_SIZE {
                    Some(view! {
                        <input type="text" name="device_q" value=device_q placeholder="Filter devices..." style="width:160px;"/>
                    })
                } else {
                    None
                }}
                <label class="muted">"Device"</label>
                <select name="device">
                    {devices.into_iter().map(|dev| {
                        let sel = dev == active_device;
                        let val = dev.clone();
                        view! { <option value=val selected=sel>{dev}</option> }
                    }).collect_view()}
                </select>
                {if total_pages > 1 {
                    Some(view! {
                        <span class="pill mono">{format!("Page {current_page}/{total_pages} ({} devs)", format_count(total_matched))}</span>
                    })
                } else {
                    None
                }}
                <label class="muted">"Translate to"</label>
                <select name="translate_to">
                    <option value="">"-- none --"</option>
                    <option value="ARISTA_EOS">"Arista EOS"</option>
                    <option value="CISCO_IOS">"Cisco IOS"</option>
                    <option value="CISCO_NXOS">"Cisco NX-OS"</option>
                    <option value="CISCO_XR">"Cisco IOS-XR"</option>
                    <option value="JUNIPER_JUNOS">"Juniper Junos"</option>
                    <option value="VYOS">"VyOS"</option>
                </select>
                <button type="submit" class="btn-sm">"Inspect"</button>
                <span class=verdict_cls>{format!("Epistemic: {verdict}")}</span>
                <span class="pill mono">{format!("Residuals: {residual_count}")}</span>
            </form>
        </div>

        <div class="grid-3-explorer">
            <div class="card" data-testid="neutral-model-explorer">
                <div class="card-header">
                    <h3>"1. NeutralConfig (10 Domains)"</h3>
                    <span class="secret-badge">"🔒 Redacted"</span>
                </div>
                <div class="nm-tabs" id="explorer-domain-tabs" role="tablist" aria-label="NeutralConfig Domains">
                    {NEUTRAL_DOMAINS.iter().map(|&(slug, label)| {
                        let count = data
                            .device_model
                            .as_ref()
                            .map_or(0, |m| domain_item_count(&m.neutral, slug));
                        let q = StudioQuery {
                            snapshot: Some(snap_id.clone()),
                            tab: Some("explorer".to_string()),
                            device: Some(active_device.clone()),
                            domain: Some(slug.to_string()),
                            ..StudioQuery::default()
                        };
                        let href = format!("/?{}", q.to_query_string());
                        let is_act = slug == active_domain;
                        let cls = if is_act { "nm-tab active" } else { "nm-tab" };
                        let count_cls = if count > 0 { "pill pill-accent mono" } else { "pill mono" };
                        view! {
                            <a href=href class=cls data-domain-tab=slug role="tab" aria-selected=if is_act { "true" } else { "false" }>
                                <span>{label}</span>
                                <span class=count_cls style="padding:1px 6px;font-size:10.5px;">{count}</span>
                            </a>
                        }
                    }).collect_view()}
                </div>

                <div id="explorer-neutral-host" data-active-domain=active_domain.clone() style="margin-top:12px;">
                    {if active_domain_empty {
                        view! {
                            <div class="nm-empty">
                                {format!("No '{active_domain}' configuration modeled on {active_device}.")}
                            </div>
                        }.into_any()
                    } else {
                        view! {
                            <div class="nm-ssr-fallback muted" style="font-size:12px;margin-bottom:8px;">
                                {format!("Structured view for domain '{active_domain}' on {active_device}:")}
                            </div>
                        }.into_any()
                    }}
                </div>

                <details style="margin-top:12px;" id="explorer-raw-json-details">
                    <summary class="muted" style="cursor:pointer;margin-bottom:6px;font-weight:600;" id="explorer-raw-json-summary">
                        {format!("Raw JSON: {active_domain}")}
                    </summary>
                    <pre id="explorer-raw-json-pre" style="max-height:320px;">{domain_json}</pre>
                </details>
                <details style="margin-top:10px;">
                    <summary class="muted" style="cursor:pointer;margin-bottom:6px;font-weight:600;">"Ring 2 VendorExtension (Redacted)"</summary>
                    <pre style="max-height:220px;">{vendor_ext_json}</pre>
                </details>
            </div>

            <div class="card">
                <div class="card-header">
                    <h3>"2. Source HConfig CLI"</h3>
                    <div style="display:flex;gap:6px;align-items:center;">
                        <input type="text" id="cli-search-input" placeholder="Filter CLI..." style="width:140px;"/>
                        <button type="button" class="btn-ghost btn-sm" data-copy-target="cli-raw-block">"Copy"</button>
                    </div>
                </div>
                <pre class="cli-viewer" id="cli-raw-block">
                    {cli_lines.into_iter().enumerate().map(|(i, l)| render_cli_line_view(i, &l)).collect_view()}
                </pre>
            </div>

            <div class="card">
                <div class="card-header">
                    <h3>"3. ResidualConfig & UnknownsLedger"</h3>
                    <span class=if residual_count == 0 { "pill pill-ok" } else { "pill pill-warn" }>
                        {format!("{residual_count} lines")}
                    </span>
                </div>
                <pre style="max-height:260px;">{residual_text}</pre>
                {translated_text.map(|txt| view! {
                    <div style="margin-top:14px;">
                        <div class="card-header">
                            <h3>"Cross-Vendor translate_to() Preview"</h3>
                            <button type="button" class="btn-ghost btn-sm" data-copy-target="translated-cli-block">"Copy"</button>
                        </div>
                        <pre id="translated-cli-block" style="max-height:280px;">{txt}</pre>
                    </div>
                })}
            </div>
        </div>
    }
    .into_any()
}

#[allow(clippy::too_many_lines)]
fn render_workbench_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card">
                <h2>"Schema-Driven Question Workbench"</h2>
                <p class="muted">"Load a snapshot, example, or JSON scenario to run verification questions."</p>
            </div>
        }
        .into_any();
    };

    let snap_id = snap.id.clone();
    let active_q = data
        .query
        .question
        .clone()
        .unwrap_or_else(|| "routes".to_string());
    let node_filter = data.query.node_filter.clone().unwrap_or_default();
    let (devices, _, _) = paginate_devices(
        &snap.devices,
        data.query.device_q.as_deref(),
        data.query.page.unwrap_or(1).max(1),
    );
    let presets = snap.preset_queries.clone();

    let rust_snippet = format!(
        "let net = Network::open(\"<snapshot_dir>\")?;\nlet table = net.routing().routes(\"{node_filter}\")?; // question: {active_q}"
    );
    let csv_href =
        format!("/ui/export.csv?snapshot={snap_id}&question={active_q}&node_filter={node_filter}");

    let (columns, rows, verdict_str) = extract_answer_table(data.question_result.as_ref());
    let verdict_cls = verdict_pill_class(&verdict_str);

    view! {
        <div class="card">
            <div class="card-header">
                <h2>"Schema-Driven Question Workbench"</h2>
                <span class=verdict_cls>{format!("Verdict: {verdict_str} · {} rows", rows.len())}</span>
            </div>
            <form method="get" action="/" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                <input type="hidden" name="snapshot" value=snap_id.clone()/>
                <input type="hidden" name="tab" value="workbench"/>
                <select name="question">
                    {SUPPORTED_QUESTIONS.iter().map(|q| {
                        let sel = *q == active_q;
                        view! { <option value=*q selected=sel>{*q}</option> }
                    }).collect_view()}
                </select>
                <input type="text" name="node_filter" list="studio-nodes" value=node_filter placeholder="Node glob (optional)"/>
                <datalist id="studio-nodes">
                    {devices.into_iter().map(|d| view! { <option value=d/> }).collect_view()}
                </datalist>
                <button type="submit" class="btn-sm">"▶ Run Question"</button>
                <a class="btn btn-ghost btn-sm" href=csv_href>"Export CSV"</a>
            </form>
        </div>

        {if presets.is_empty() {
            None
        } else {
            Some(view! {
                <div class="card">
                    <div class="card-header">
                        <h3>"Preset Queries from Loaded JSON Scenario"</h3>
                        <span class="pill pill-accent">{format!("{} presets", presets.len())}</span>
                    </div>
                    <div class="lens-bar">
                        {presets.into_iter().map(|p| {
                            let href = format!("/?snapshot={snap_id}&tab=workbench&question={}", p.question);
                            let cls = if p.question == active_q { "lens-pill active" } else { "lens-pill" };
                            view! { <a class=cls href=href>{p.name}</a> }
                        }).collect_view()}
                    </div>
                </div>
            })
        }}

        <div class="card">
            <div class="card-header">
                <h3>{format!("AnswerTable: {active_q}")}</h3>
                <input type="text" data-table-filter="workbench-table" placeholder="Filter rows..." style="width:220px;"/>
            </div>
            <div class="table-wrap">
                <table id="workbench-table" data-sortable="true">
                    <thead>
                        <tr>
                            {columns.into_iter().map(|c| view! { <th>{c}</th> }).collect_view()}
                        </tr>
                    </thead>
                    <tbody>
                        {rows.into_iter().take(250).map(|row| view! {
                            <tr>
                                {row.into_iter().map(|cell| {
                                    let lower = cell.to_ascii_lowercase();
                                    if matches!(lower.as_str(), "unique_match" | "compatible" | "permit" | "accepted" | "deny" | "dropped" | "incompatible" | "no_route" | "proven" | "conditional" | "unverifiable") {
                                        let cls = verdict_pill_class(&lower);
                                        view! { <td><span class=cls>{cell}</span></td> }.into_any()
                                    } else {
                                        view! { <td class="mono">{cell}</td> }.into_any()
                                    }
                                }).collect_view()}
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <div class="card-header">
                <h3>"Copy as Rust / CLI"</h3>
                <button type="button" class="btn-ghost btn-sm" data-copy-target="rust-snippet-pre">"Copy Snippet"</button>
            </div>
            <pre id="rust-snippet-pre">{rust_snippet}</pre>
        </div>
    }
    .into_any()
}

fn extract_answer_table(
    resp: Option<&QuestionResponse>,
) -> (Vec<String>, Vec<Vec<String>>, String) {
    let Some(r) = resp else {
        return (Vec::new(), Vec::new(), "proven".to_string());
    };
    let cols: Vec<String> = r
        .table
        .get("columns")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|c| c.get("name").and_then(serde_json::Value::as_str))
                .map(ToString::to_string)
                .collect()
        });

    let rows: Vec<Vec<String>> = r
        .table
        .get("rows")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .map(|row| {
                    let obj = row.get("values").unwrap_or(row);
                    cols.iter()
                        .map(|c| {
                            obj.get(c).map_or_else(String::new, |v| {
                                v.as_str()
                                    .map_or_else(|| v.to_string(), ToString::to_string)
                            })
                        })
                        .collect()
                })
                .collect()
        });

    (cols, rows, r.epistemic_verdict.clone())
}

#[allow(clippy::too_many_lines)]
fn render_health_section(data: &StudioPageData) -> impl IntoView {
    let Some(health) = &data.fleet_health else {
        return view! {
            <div class="card">
                <h2>"Fleet Health Dashboard"</h2>
                <p class="muted">"Load a snapshot to inspect Site Symmetry cohorts, Resiliency issues, Control-Plane Security, and Unknowns coverage."</p>
            </div>
        }
        .into_any();
    };

    let total_devices = data.active_snapshot.as_ref().map_or(0, |s| s.devices.len());
    let cohort_count = health
        .symmetry
        .get("cohorts")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    let snowflake_count = health
        .symmetry
        .get("snowflakes")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    let resiliency_count = health.resiliency_issues.as_array().map_or(0, Vec::len);
    let cp_count = health.control_plane_findings.as_array().map_or(0, Vec::len);

    let snap_id = data
        .active_snapshot
        .as_ref()
        .map_or_else(String::new, |s| s.id.clone());
    let cohorts_list: Vec<(String, String, Vec<String>)> = health
        .symmetry
        .get("cohorts")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .map(|c| {
                    let id = c
                        .get("cohort_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("cohort")
                        .to_string();
                    let canon = c
                        .get("canonical_site")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(&id)
                        .to_string();
                    let members = c
                        .get("members")
                        .and_then(serde_json::Value::as_array)
                        .map_or_default(|m| {
                            m.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        });
                    (id, canon, members)
                })
                .collect()
        });
    let snowflakes_list: Vec<(String, Vec<String>, Vec<String>)> = health
        .symmetry
        .get("snowflakes")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .map(|sf| {
                    let site = sf
                        .get("site")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let missing = sf
                        .get("missing_features")
                        .and_then(serde_json::Value::as_array)
                        .map_or_default(|m| {
                            m.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        });
                    let extra = sf
                        .get("extra_features")
                        .and_then(serde_json::Value::as_array)
                        .map_or_default(|m| {
                            m.iter()
                                .filter_map(serde_json::Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        });
                    (site, missing, extra)
                })
                .collect()
        });

    let cohorts_json =
        serde_json::to_string_pretty(&health.symmetry).unwrap_or_else(|_| "{}".to_string());
    let resiliency_json = serde_json::to_string_pretty(&health.resiliency_issues)
        .unwrap_or_else(|_| "[]".to_string());
    let cp_json = serde_json::to_string_pretty(&health.control_plane_findings)
        .unwrap_or_else(|_| "[]".to_string());
    let folded_canvas_href = format!("/?snapshot={snap_id}&tab=topology&fold=true");

    let sf_style = if snowflake_count > 0 {
        "color:var(--warn);"
    } else {
        "color:var(--ok);"
    };
    let res_style = if resiliency_count > 0 {
        "color:var(--err);"
    } else {
        "color:var(--ok);"
    };
    let cp_style = if cp_count > 0 {
        "color:var(--warn);"
    } else {
        "color:var(--ok);"
    };

    view! {
        <div class="grid-kpi" data-testid="fleet-kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">"Fleet Devices"</div>
                <div class="kpi-value">{total_devices}</div>
                <div class="kpi-sub">"Active snapshot inventory"</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">"Symmetry Cohorts"</div>
                <div class="kpi-value" style="color:var(--accent);">{cohort_count}</div>
                <div class="kpi-sub">"Isomorphic site groups"</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">"Snowflakes"</div>
                <div class="kpi-value" style=sf_style>{snowflake_count}</div>
                <div class="kpi-sub">"Structural drift outliers"</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">"Resiliency Issues"</div>
                <div class="kpi-value" style=res_style>{resiliency_count}</div>
                <div class="kpi-sub">"SPOF & redundancy checks"</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">"Control-Plane Findings"</div>
                <div class="kpi-value" style=cp_style>{cp_count}</div>
                <div class="kpi-sub">"BGP / OSPF / Auth posture"</div>
            </div>
        </div>

        <div class="grid-2">
            <div class="card">
                <div class="card-header">
                    <h3>"Site Symmetry & Snowflakes"</h3>
                    <div style="display:flex;gap:6px;align-items:center;">
                        <span class="pill pill-accent">{format!("{cohort_count} cohorts · {snowflake_count} snowflakes")}</span>
                        <a class="btn btn-ghost btn-sm" href=folded_canvas_href>"Open Folded Canvas"</a>
                    </div>
                </div>
                {cohorts_list.into_iter().map(|(cid, canon, members)| {
                    let count = members.len();
                    view! {
                        <div class="cohort-card">
                            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                                <strong class="mono">{format!("{canon} ({cid})")}</strong>
                                <span class="pill pill-accent mono">{format!("×{count}")}</span>
                            </div>
                            <div style="display:flex;flex-wrap:wrap;gap:5px;">
                                {members.into_iter().map(|m| view! { <span class="pill mono">{m}</span> }).collect_view()}
                            </div>
                        </div>
                    }
                }).collect_view()}
                {snowflakes_list.into_iter().map(|(site, missing, extra)| view! {
                    <div class="cohort-card is-snowflake">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">
                            <strong class="mono">{format!("❄ {site}")}</strong>
                            <span class="pill pill-warn">"Snowflake"</span>
                        </div>
                        <div class="mono" style="font-size:11.5px;">
                            {missing.into_iter().map(|m| view! { <div style="color:var(--err);">{format!("- {m}")}</div> }).collect_view()}
                            {extra.into_iter().map(|e| view! { <div style="color:var(--ok);">{format!("+ {e}")}</div> }).collect_view()}
                        </div>
                    </div>
                }).collect_view()}
                <details style="margin-top:10px;">
                    <summary class="muted" style="cursor:pointer;font-size:12px;">"Raw Symmetry JSON"</summary>
                    <pre style="max-height:280px;margin-top:6px;">{cohorts_json}</pre>
                </details>
            </div>
            <div class="card">
                <div class="card-header">
                    <h3>"Resiliency Scanner & Control-Plane Security"</h3>
                    <span class="pill">{format!("{} total findings", resiliency_count + cp_count)}</span>
                </div>
                <h4 class="muted" style="font-size:11.5px;text-transform:uppercase;margin:0 0 8px 0;">"Resiliency Issues"</h4>
                {if resiliency_count == 0 {
                    view! { <div class="empty-ok" style="margin-bottom:14px;">"✓ Zero resiliency issues detected"</div> }.into_any()
                } else {
                    view! { <pre style="max-height:220px;margin-bottom:14px;">{resiliency_json}</pre> }.into_any()
                }}
                <h4 class="muted" style="font-size:11.5px;text-transform:uppercase;margin:0 0 8px 0;">"Control-Plane Posture"</h4>
                {if cp_count == 0 {
                    view! { <div class="empty-ok">"✓ Zero control-plane security findings"</div> }.into_any()
                } else {
                    view! { <pre style="max-height:220px;">{cp_json}</pre> }.into_any()
                }}
            </div>
        </div>
    }
    .into_any()
}

#[allow(clippy::too_many_lines)]
fn render_assertions_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card" data-testid="assertions-view">
                <h2>"Assertions (Pass / Fail)"</h2>
                <p class="muted">"Load a snapshot, example, or JSON scenario to evaluate built-in, scenario, and custom audit assertions."</p>
            </div>
        }
        .into_any();
    };

    let snap_id = snap.id.clone();
    let total = data.assertions.len();
    let passed_cnt = data.assertions.iter().filter(|a| a.passed).count();
    let failed_cnt = total.saturating_sub(passed_cnt);
    let pass_rate = (passed_cnt * 100).checked_div(total).unwrap_or(100);
    let fail_style = if failed_cnt > 0 {
        "color:var(--err);"
    } else {
        "color:var(--ok);"
    };
    let items = data.assertions.clone();

    view! {
        <div data-testid="assertions-view" id="assertions-view" data-snapshot=snap_id>
            <div class="grid-kpi" data-testid="assertions-kpi-grid">
                <div class="kpi-card">
                    <div class="kpi-label">"Total Assertions"</div>
                    <div class="kpi-value" id="assert-kpi-total">{total}</div>
                    <div class="kpi-sub">"Built-in + scenario checks"</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">"Passed"</div>
                    <div class="kpi-value" id="assert-kpi-passed" style="color:var(--ok);">{passed_cnt}</div>
                    <div class="kpi-sub">"Verified invariants"</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">"Failed"</div>
                    <div class="kpi-value" id="assert-kpi-failed" style=fail_style>{failed_cnt}</div>
                    <div class="kpi-sub">"Floated to top for triage"</div>
                </div>
                <div class="kpi-card">
                    <div class="kpi-label">"Pass Rate"</div>
                    <div class="kpi-value" id="assert-kpi-rate" style="color:var(--accent);">{format!("{pass_rate}%")}</div>
                    <div class="kpi-sub">"Snapshot compliance score"</div>
                </div>
            </div>

            <div class="card">
                <div class="card-header">
                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                        <h2>"Assertions Checklist (Pass / Fail)"</h2>
                        <span class="pill" id="assertions-source-pill">"Live + Built-In"</span>
                    </div>
                    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                        <button type="button" class="lens-pill active" data-assert-filter="all">"All"</button>
                        <button type="button" class="lens-pill" data-assert-filter="failed">"Failed Only"</button>
                        <button type="button" class="lens-pill" data-assert-filter="routing">"Routing"</button>
                        <button type="button" class="lens-pill" data-assert-filter="security">"Security"</button>
                        <button type="button" class="lens-pill" data-assert-filter="resiliency">"Resiliency"</button>
                        <button type="button" class="lens-pill" data-assert-filter="hygiene">"Hygiene"</button>
                        <button type="button" class="lens-pill" data-assert-filter="scenario">"Scenario"</button>
                        <button type="button" class="btn-sm" id="assertions-rerun-btn">"↻ Re-run Assertions"</button>
                    </div>
                </div>

                <div id="assertions-list" data-testid="assertions-list" style="display:flex;flex-direction:column;gap:8px;">
                    {items.into_iter().map(|item| {
                        let row_cls = if item.passed { "assertion-row is-pass" } else { "assertion-row is-fail" };
                        let badge_cls = if item.passed { "pill pill-ok assertion-badge-pass" } else { "pill pill-err assertion-badge-fail" };
                        let badge_txt = if item.passed { "PASS" } else { "FAIL" };
                        let cat = item.category.clone();
                        let passed_attr = if item.passed { "true" } else { "false" };
                        view! {
                            <div class=row_cls data-assert-cat=cat data-assert-passed=passed_attr>
                                <div class="assertion-row-head">
                                    <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                                        <span class=badge_cls>{badge_txt}</span>
                                        <strong style="font-size:13.5px;">{item.name}</strong>
                                        <span class="pill mono">{item.category}</span>
                                        <span class="pill">{item.severity}</span>
                                    </div>
                                    <span class="muted" style="font-size:12px;">{item.summary}</span>
                                </div>
                                <details class="assertion-details" open=!item.passed>
                                    <summary class="muted" style="cursor:pointer;font-size:11.5px;margin-top:6px;">"Witness & Expected vs. Actual"</summary>
                                    <div class="kv-grid" style="margin:8px 0;">
                                        <span class="kv-key">"Expected"</span><span class="kv-val">{item.expected}</span>
                                        <span class="kv-key">"Actual"</span><span class="kv-val">{item.actual}</span>
                                    </div>
                                    <pre style="max-height:220px;">{item.details}</pre>
                                </details>
                            </div>
                        }
                    }).collect_view()}
                </div>
            </div>

            <div class="card">
                <div class="card-header">
                    <h3>"Run Custom JSON Audit Policy"</h3>
                    <span class="pill pill-purple">"NetworkAuditSuite JSON"</span>
                </div>
                <form id="assertions-custom-form" style="display:flex;flex-direction:column;gap:8px;">
                    <textarea id="assertions-custom-json" rows="5" class="mono" placeholder="{\"name\": \"custom-policy\", \"assertions\": []}"></textarea>
                    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
                        <button type="submit" class="btn-sm" id="assertions-custom-run-btn">"▶ Evaluate Custom Audit Policy"</button>
                        <span id="assertions-custom-status" class="muted" style="font-size:12px;"></span>
                    </div>
                </form>
            </div>
        </div>
    }
    .into_any()
}
