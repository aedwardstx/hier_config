//! Leptos 0.8 SSR views for the `hier_config` Studio UI.

#![allow(clippy::cognitive_complexity)]

use hier_config_server::{
    Capability, DatasetCatalogEntry, DeviceModelResponse, FleetHealthResponse, Principal,
    QuestionResponse, SUPPORTED_QUESTIONS, SnapshotSummary, StageDiffResponse,
    StageRemediationResponse, TranslateDeviceResponse,
};
use hier_config_viz::{Lens, VisualGraph};
use leptos::prelude::*;

use crate::state::{NEUTRAL_DOMAINS, StudioQuery};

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
    /// Optional user-facing status/error banner.
    pub banner: Option<String>,
}

const STUDIO_CSS: &str = r"
:root { color-scheme: dark; --bg: #0b1120; --panel: #111827; --border: #1f2937; --text: #e5e7eb; --muted: #9ca3af; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444; }
* { box-sizing: border-box; }
body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }
a { color: var(--accent); text-decoration: none; }
header { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; padding: 12px 20px; background: var(--panel); border-bottom: 1px solid var(--border); }
.brand { font-weight: 700; font-size: 16px; letter-spacing: 0.02em; }
.pill { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; font-size: 12px; background: #1e293b; border: 1px solid #334155; color: #cbd5e1; }
.pill-ro { background: #3f1d2e; border-color: #be185d; color: #fbcfe8; }
nav.tabs { display: flex; gap: 8px; padding: 10px 20px; background: #0f172a; border-bottom: 1px solid var(--border); }
nav.tabs a { padding: 6px 12px; border-radius: 6px; font-size: 13px; color: var(--muted); }
nav.tabs a.active { background: #1e293b; color: #fff; font-weight: 600; }
main { padding: 16px 20px; max-width: 1600px; margin: 0 auto; }
.grid-3 { display: grid; grid-template-columns: 260px 1fr 1fr; gap: 14px; }
.grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 14px; margin-bottom: 14px; }
.card h2, .card h3 { margin: 0 0 10px 0; font-size: 14px; color: #f8fafc; }
pre { background: #020617; border: 1px solid #1e293b; border-radius: 6px; padding: 10px; overflow-x: auto; font-size: 12px; font-family: ui-monospace, monospace; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; background: #0f172a; }
input, select, textarea, button { background: #0f172a; color: var(--text); border: 1px solid #334155; border-radius: 6px; padding: 6px 10px; font-size: 13px; }
button { background: #0284c7; border-color: #0284c7; color: #fff; cursor: pointer; font-weight: 600; }
.banner { padding: 10px 14px; border-radius: 6px; background: #1e293b; border-left: 4px solid var(--warn); margin-bottom: 14px; font-size: 13px; }
.lens-bar { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.lens-pill { padding: 5px 10px; border-radius: 999px; font-size: 12px; background: #1e293b; color: #cbd5e1; }
.lens-pill.active { background: #0284c7; color: #fff; font-weight: 600; }
";

/// Renders the complete Leptos SSR HTML document for `hier_config` Studio.
pub fn render_studio_html(data: StudioPageData) -> String {
    let body = StudioApp(StudioAppProps { data }).to_html();
    format!("<!doctype html><html lang=\"en\">{body}</html>")
}

#[component]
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
                "Hydrated: {} / {} devices | rev {}",
                s.stats.hydrated_devices, s.stats.total_devices, s.revision
            )
        },
    );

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
    let tab_health_href = tab_href("health");

    let loaded_opts = data.snapshots.clone();
    let catalog_opts = data.catalog.clone();
    let banner = data.banner.clone();

    view! {
        <head>
            <meta charset="utf-8"/>
            <meta name="viewport" content="width=device-width, initial-scale=1"/>
            <title>"hier_config Studio"</title>
            <style>{STUDIO_CSS}</style>
        </head>
        <body>
            <header>
                <span class="brand">"hier_config Studio"</span>
                <form method="get" action="/" style="display:flex;gap:6px;align-items:center;">
                    <input type="hidden" name="tab" value=active_tab.clone()/>
                    <select name="snapshot" aria-label="Active Snapshot">
                        <option value="">"-- Loaded Snapshots --"</option>
                        {loaded_opts.into_iter().map(|s| {
                            let selected = s.id == active_id;
                            let label = format!("{} ({} devices)", s.id, s.devices.len());
                            view! { <option value=s.id selected=selected>{label}</option> }
                        }).collect_view()}
                    </select>
                    <button type="submit">"Switch"</button>
                </form>

                <form method="post" action="/ui/load-dataset" style="display:flex;gap:6px;align-items:center;">
                    <input type="hidden" name="tab" value=active_tab.clone()/>
                    <select name="dataset_id" aria-label="Dataset Catalog">
                        <option value="">"-- Load Example or JSON Scenario --"</option>
                        {catalog_opts.into_iter().map(|entry| {
                            let status = if entry.loaded { " [loaded]" } else { "" };
                            let label = format!("{} ({} devs, {} presets){status}", entry.id, entry.device_count, entry.preset_count);
                            view! { <option value=entry.id>{label}</option> }
                        }).collect_view()}
                    </select>
                    <button type="submit">"Load Dataset"</button>
                </form>

                <span class="pill" data-testid="lazy-stats-pill">{hydration_pill}</span>
                {if data.read_only {
                    Some(view! { <span class="pill pill-ro" data-testid="read-only-badge">"READ-ONLY"</span> })
                } else {
                    None
                }}
                <a class="pill" href="/api/v1/openapi.json">"OpenAPI 3.1"</a>
            </header>

            <nav class="tabs">
                <a href=tab_topology_href class=if active_tab == "topology" { "active" } else { "" }>"Topology Canvas & What-If"</a>
                <a href=tab_explorer_href class=if active_tab == "explorer" { "active" } else { "" }>"3-Pane Provenance Explorer"</a>
                <a href=tab_workbench_href class=if active_tab == "workbench" { "active" } else { "" }>"Question Workbench"</a>
                <a href=tab_health_href class=if active_tab == "health" { "active" } else { "" }>"Fleet Health"</a>
            </nav>

            <main>
                {banner.map(|msg| view! { <div class="banner">{msg}</div> })}
                {match active_tab.as_str() {
                    "explorer" => render_explorer_section(&data).into_any(),
                    "workbench" => render_workbench_section(&data).into_any(),
                    "health" => render_health_section(&data).into_any(),
                    _ => render_topology_section(&data, can_mutate).into_any(),
                }}
            </main>
        </body>
    }
}

#[allow(clippy::too_many_lines)]
fn render_explorer_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card">
                <h2>"3-Pane Provenance Explorer"</h2>
                <p>"Select or load a snapshot/example/scenario from the top bar to inspect its 3-Ring model."</p>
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

    let domain_json = data.device_model.as_ref().map_or_else(
        || "{}".to_string(),
        |m| {
            let val = m.neutral.get(&active_domain).unwrap_or(&m.neutral);
            serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".to_string())
        },
    );
    let vendor_ext_json = data
        .device_model
        .as_ref()
        .and_then(|m| m.vendor_ext.as_ref())
        .and_then(|v| serde_json::to_string_pretty(v).ok())
        .unwrap_or_else(|| "None".to_string());
    let cli_text = data.device_model.as_ref().map_or_else(String::new, |m| {
        m.source_cli_lines
            .iter()
            .enumerate()
            .map(|(i, l)| format!("{:>4} | {l}", i + 1))
            .collect::<Vec<_>>()
            .join("\n")
    });
    let residual_text = data.device_model.as_ref().map_or_else(String::new, |m| {
        if m.residual_lines.is_empty() {
            "(zero unmodeled residual lines)".to_string()
        } else {
            m.residual_lines.join("\n")
        }
    });
    let verdict = data
        .device_model
        .as_ref()
        .map_or_else(|| "proven".to_string(), |m| m.epistemic_verdict.clone());
    let translated_text = data.translation.as_ref().map(|t| {
        format!(
            "# Translated to {}\n{}",
            t.target_platform,
            t.rendered_lines.join("\n")
        )
    });

    let devices = snap.devices.clone();

    view! {
        <div class="card">
            <form method="get" action="/" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <input type="hidden" name="snapshot" value=snap_id.clone()/>
                <input type="hidden" name="tab" value="explorer"/>
                <input type="hidden" name="domain" value=active_domain.clone()/>
                <label>"Device: "</label>
                <select name="device">
                    {devices.into_iter().map(|dev| {
                        let sel = dev == active_device;
                        let val = dev.clone();
                        view! { <option value=val selected=sel>{dev}</option> }
                    }).collect_view()}
                </select>
                <label>"Translate to: "</label>
                <select name="translate_to">
                    <option value="">"-- none --"</option>
                    <option value="ARISTA_EOS">"Arista EOS"</option>
                    <option value="CISCO_IOS">"Cisco IOS"</option>
                    <option value="CISCO_NXOS">"Cisco NX-OS"</option>
                    <option value="CISCO_XR">"Cisco IOS-XR"</option>
                    <option value="JUNIPER_JUNOS">"Juniper Junos"</option>
                    <option value="VYOS">"VyOS"</option>
                </select>
                <button type="submit">"Inspect"</button>
                <span class="pill">{format!("Epistemic verdict: {verdict}")}</span>
            </form>
        </div>
        <div class="grid-3">
            <div class="card">
                <h3>"1. NeutralConfig (10 Domains) & Ring 2"</h3>
                <div style="display:flex;flex-direction:column;gap:4px;margin-bottom:10px;">
                    {NEUTRAL_DOMAINS.iter().map(|(slug, label)| {
                        let href = format!("/?snapshot={snap_id}&tab=explorer&device={active_device}&domain={slug}");
                        let cls = if *slug == active_domain { "lens-pill active" } else { "lens-pill" };
                        view! { <a href=href class=cls>{*label}</a> }
                    }).collect_view()}
                </div>
                <pre>{domain_json}</pre>
                <h3>"Ring 2 VendorExtension (Redacted)"</h3>
                <pre>{vendor_ext_json}</pre>
            </div>
            <div class="card">
                <h3>"2. Source HConfig CLI (Secrets Redacted)"</h3>
                <pre>{cli_text}</pre>
            </div>
            <div class="card">
                <h3>"3. ResidualConfig & UnknownsLedger"</h3>
                <pre>{residual_text}</pre>
                {translated_text.map(|txt| view! {
                    <div>
                        <h3>"Cross-Vendor translate_to() Preview"</h3>
                        <pre>{txt}</pre>
                    </div>
                })}
            </div>
        </div>
    }
    .into_any()
}

fn render_workbench_section(data: &StudioPageData) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card">
                <h2>"Schema-Driven Question Workbench"</h2>
                <p>"Load a snapshot, example, or JSON scenario to run verification questions."</p>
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
    let devices = snap.devices.clone();
    let presets = snap.preset_queries.clone();

    let rust_snippet = format!(
        "let net = Network::open(\"<snapshot_dir>\")?;\nlet table = net.routing().routes(\"{node_filter}\")?; // question: {active_q}"
    );
    let csv_href =
        format!("/ui/export.csv?snapshot={snap_id}&question={active_q}&node_filter={node_filter}");

    let (columns, rows, verdict_str) = extract_answer_table(data.question_result.as_ref());

    view! {
        <div class="card">
            <h2>"Schema-Driven Question Workbench"</h2>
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
                <button type="submit">"Run Question"</button>
                <a class="pill" href=csv_href>"Export CSV"</a>
                <span class="pill">{format!("Verdict: {verdict_str} | {} rows", rows.len())}</span>
            </form>
        </div>

        {if presets.is_empty() {
            None
        } else {
            Some(view! {
                <div class="card">
                    <h3>"Preset Queries from Loaded JSON Scenario"</h3>
                    <div class="lens-bar">
                        {presets.into_iter().map(|p| {
                            let href = format!("/?snapshot={snap_id}&tab=workbench&question={}", p.question);
                            view! { <a class="lens-pill" href=href>{p.name}</a> }
                        }).collect_view()}
                    </div>
                </div>
            })
        }}

        <div class="card">
            <h3>{format!("AnswerTable: {active_q}")}</h3>
            <div style="overflow-x:auto;max-height:460px;">
                <table>
                    <thead>
                        <tr>
                            {columns.into_iter().map(|c| view! { <th>{c}</th> }).collect_view()}
                        </tr>
                    </thead>
                    <tbody>
                        {rows.into_iter().take(200).map(|row| view! {
                            <tr>
                                {row.into_iter().map(|cell| view! { <td>{cell}</td> }).collect_view()}
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
            </div>
        </div>

        <div class="card">
            <h3>"Copy as Rust / CLI"</h3>
            <pre>{rust_snippet}</pre>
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
fn render_topology_section(data: &StudioPageData, can_mutate: bool) -> impl IntoView {
    let Some(snap) = &data.active_snapshot else {
        return view! {
            <div class="card">
                <h2>"Interactive VisualGraph Topology Canvas"</h2>
                <p>"Load any example directory (e.g. example:01_multivendor_change_impact) or JSON scenario (e.g. scenario:bgp_session_mcdc) above to explore all 6 semantic lenses."</p>
            </div>
        }
        .into_any();
    };

    let snap_id = snap.id.clone();
    let active_lens = data.query.active_lens().to_string();
    let fold = data.query.fold.unwrap_or(false);
    let coi = data.query.coi.clone().unwrap_or_default();
    let svg_markup = data
        .graph
        .as_ref()
        .map_or_else(String::new, VisualGraph::to_svg);
    let edges = data
        .graph
        .as_ref()
        .map_or_else(Vec::new, |g| g.edges.clone());
    let devices = snap.devices.clone();
    let trace_summary = data.trace_summary.clone();
    let stage_result = data.stage_result.clone();

    let mermaid_href =
        format!("/api/v1/snapshots/{snap_id}/graph?lens={active_lens}&fold={fold}&format=mermaid");
    let dot_href =
        format!("/api/v1/snapshots/{snap_id}/graph?lens={active_lens}&fold={fold}&format=dot");
    let svg_href =
        format!("/api/v1/snapshots/{snap_id}/graph?lens={active_lens}&fold={fold}&format=svg");

    view! {
        <div class="card">
            <div class="lens-bar">
                {Lens::ALL.iter().map(|lens| {
                    let href = format!("/?snapshot={snap_id}&tab=topology&lens={}&fold={fold}", lens.as_str());
                    let cls = if lens.as_str() == active_lens { "lens-pill active" } else { "lens-pill" };
                    view! { <a href=href class=cls>{lens.label()}</a> }
                }).collect_view()}
                <a class="pill" href=mermaid_href>"Mermaid"</a>
                <a class="pill" href=dot_href>"DOT"</a>
                <a class="pill" href=svg_href>"SVG"</a>
            </div>

            <form method="get" action="/" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:10px;">
                <input type="hidden" name="snapshot" value=snap_id.clone()/>
                <input type="hidden" name="tab" value="topology"/>
                <input type="hidden" name="lens" value=active_lens.clone()/>
                <label style="display:inline-flex;gap:4px;align-items:center;">
                    <input type="checkbox" name="fold" value="true" checked=fold/>
                    "Symmetry Folding (×N)"
                </label>
                <input type="text" name="coi" value=coi placeholder="CoI root device (optional)"/>
                <button type="submit">"Apply Projection"</button>
            </form>

            <div inner_html=svg_markup></div>
        </div>

        <div class="grid-2">
            <div class="card">
                <h3>"Relationship Inspector & Hop Playback"</h3>
                <form method="get" action="/" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px;">
                    <input type="hidden" name="snapshot" value=snap_id.clone()/>
                    <input type="hidden" name="tab" value="topology"/>
                    <input type="hidden" name="lens" value=active_lens.clone()/>
                    <select name="trace_src_node">
                        {devices.iter().map(|d| view! { <option value=d.clone()>{d.clone()}</option> }).collect_view()}
                    </select>
                    <input type="text" name="trace_src_ip" placeholder="src IP (e.g. 10.1.0.1)"/>
                    <input type="text" name="trace_dst_ip" placeholder="dst IP (e.g. 198.51.100.1)"/>
                    <button type="submit">"Trace Flow"</button>
                </form>
                {trace_summary.map(|txt| view! { <pre>{txt}</pre> })}
                <table>
                    <thead><tr><th>"Source"</th><th>"Target"</th><th>"Protocol"</th><th>"Label"</th></tr></thead>
                    <tbody>
                        {edges.into_iter().take(50).map(|e| view! {
                            <tr>
                                <td>{e.source}</td>
                                <td>{e.target}</td>
                                <td>{e.protocol}</td>
                                <td>{e.label}</td>
                            </tr>
                        }).collect_view()}
                    </tbody>
                </table>
            </div>

            {if can_mutate {
                Some(view! {
                    <div class="card" data-testid="whatif-sandbox">
                        <h3>"What-If Sandbox (Ephemeral In-Memory StagedNetwork)"</h3>
                        <form method="post" action="/ui/stage" style="display:flex;flex-direction:column;gap:8px;">
                            <input type="hidden" name="snapshot" value=snap_id.clone()/>
                            <select name="device">
                                {devices.into_iter().map(|d| {
                                    let val = d.clone();
                                    view! { <option value=val>{d}</option> }
                                }).collect_view()}
                            </select>
                            <textarea name="cli_patch" rows="4" placeholder="interface GigabitEthernet0/0&#10;  shutdown"></textarea>
                            <button type="submit">"Simulate Change & Compute Remediation"</button>
                        </form>
                        {stage_result.map(|(diff, rem)| {
                            let rem_txt = rem.devices.iter().map(|d| {
                                format!(
                                    "=== {} Remediation ===\n{}\n=== {} Rollback ===\n{}",
                                    d.device,
                                    d.remediation_lines.join("\n"),
                                    d.device,
                                    d.rollback_lines.join("\n"),
                                )
                            }).collect::<Vec<_>>().join("\n\n");
                            view! {
                                <div style="margin-top:10px;">
                                    <p>{format!("Changed flows: {} | Regressions: {} | New exposures: {}", diff.changed_flow_count, diff.dropped_count, diff.added_count)}</p>
                                    <pre>{rem_txt}</pre>
                                </div>
                            }
                        })}
                    </div>
                })
            } else {
                None
            }}
        </div>
    }
    .into_any()
}

fn render_health_section(data: &StudioPageData) -> impl IntoView {
    let Some(health) = &data.fleet_health else {
        return view! {
            <div class="card">
                <h2>"Fleet Health Dashboard"</h2>
                <p>"Load a snapshot to inspect Site Symmetry cohorts, Resiliency issues, Control-Plane Security, and Unknowns coverage."</p>
            </div>
        }
        .into_any();
    };

    let cohorts_json =
        serde_json::to_string_pretty(&health.symmetry).unwrap_or_else(|_| "{}".to_string());
    let resiliency_json = serde_json::to_string_pretty(&health.resiliency_issues)
        .unwrap_or_else(|_| "[]".to_string());
    let cp_json = serde_json::to_string_pretty(&health.control_plane_findings)
        .unwrap_or_else(|_| "[]".to_string());

    view! {
        <div class="grid-2">
            <div class="card">
                <h3>"Site Symmetry & Snowflakes"</h3>
                <pre>{cohorts_json}</pre>
            </div>
            <div class="card">
                <h3>"Resiliency Scanner & Control-Plane Security"</h3>
                <pre>{resiliency_json}</pre>
                <pre>{cp_json}</pre>
            </div>
        </div>
    }
    .into_any()
}
