//! Axum router mounting the Leptos SSR Studio UI at `/` on the same port and
//! auth boundary as `hier_config_server`.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Extension, Form, Query, State};
use axum::http::header;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use hier_config_server::{
    AppState, ApplicationService, CreateStageRequest, Principal, QuestionRequest, ServerError,
    TraceRequest, TranslateDeviceRequest, build_router_with_ui, parse_lens_param,
};
use hier_config_viz::GraphOptions;
use serde::Deserialize;

use crate::state::StudioQuery;
use crate::views::{StudioPageData, render_studio_html};

#[derive(Debug, Deserialize)]
struct LoadDatasetForm {
    dataset_id: String,
    #[serde(default)]
    tab: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StageForm {
    snapshot: String,
    device: String,
    cli_patch: String,
}

#[derive(Debug, Deserialize)]
struct CsvExportQuery {
    snapshot: String,
    question: String,
    #[serde(default)]
    node_filter: Option<String>,
}

/// Builds only the UI routes (`/`, `/ui/load-dataset`, `/ui/stage`, `/ui/export.csv`).
pub fn ui_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(studio_page_handler))
        .route("/api/fn/{*fn_name}", post(leptos_axum::handle_server_fns))
        .route("/ui/load-dataset", post(load_dataset_form_handler))
        .route("/ui/stage", post(stage_form_handler))
        .route("/ui/export.csv", get(export_csv_handler))
        .with_state(state)
}

/// Builds the unified single-port Axum router serving Leptos SSR at `/`,
/// REST/OpenAPI/SSE/SARIF at `/api/v1/*`, and opt-in MCP at `/mcp`, all under
/// the exact same pluggable auth & audit middleware.
pub fn build_app_router(state: Arc<AppState>) -> Router {
    let ui = ui_router(Arc::clone(&state));
    build_router_with_ui(state, ui)
}

async fn studio_page_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(query): Query<StudioQuery>,
) -> Result<Html<String>, ServerError> {
    let svc = ApplicationService::new(Arc::clone(&state.registry));
    let data = build_page_data(&svc, &principal, state.auth.read_only, query, None, None)?;
    Ok(Html(render_studio_html(data)))
}

async fn load_dataset_form_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Form(form): Form<LoadDatasetForm>,
) -> Result<Redirect, ServerError> {
    let svc = ApplicationService::new(Arc::clone(&state.registry));
    let tab = form.tab.unwrap_or_else(|| "topology".to_string());
    if form.dataset_id.trim().is_empty() {
        return Ok(Redirect::to(&format!("/?tab={tab}")));
    }
    let summary = svc.load_dataset(&principal, form.dataset_id.trim())?;
    let q = StudioQuery {
        snapshot: Some(summary.id),
        tab: Some(tab),
        ..StudioQuery::default()
    };
    Ok(Redirect::to(&format!("/?{}", q.to_query_string())))
}

async fn stage_form_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Form(form): Form<StageForm>,
) -> Result<Html<String>, ServerError> {
    let svc = ApplicationService::new(Arc::clone(&state.registry));
    let mut cli_patches = BTreeMap::new();
    cli_patches.insert(form.device, form.cli_patch);
    let created = svc.create_stage(
        &principal,
        &form.snapshot,
        &CreateStageRequest {
            cli_patches,
            ..CreateStageRequest::default()
        },
    )?;
    let diff = svc.stage_diff_reachability(&principal, &form.snapshot, &created.stage_id)?;
    let rem = svc.stage_remediation(&principal, &form.snapshot, &created.stage_id)?;

    let query = StudioQuery {
        snapshot: Some(form.snapshot),
        tab: Some("topology".to_string()),
        ..StudioQuery::default()
    };
    let data = build_page_data(
        &svc,
        &principal,
        state.auth.read_only,
        query,
        Some((diff, rem)),
        Some(format!("Simulated in-memory stage {}", created.stage_id)),
    )?;
    Ok(Html(render_studio_html(data)))
}

async fn export_csv_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<CsvExportQuery>,
) -> Result<Response, ServerError> {
    let svc = ApplicationService::new(Arc::clone(&state.registry));
    let nodes = q
        .node_filter
        .filter(|s| !s.trim().is_empty())
        .map_or_else(Vec::new, |s| vec![s]);
    let resp = svc.run_question(
        &principal,
        &q.snapshot,
        &QuestionRequest {
            question: q.question,
            nodes,
            params: serde_json::Value::Null,
        },
    )?;
    let csv = answer_table_to_csv(&resp.table);
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], csv).into_response())
}

fn answer_table_to_csv(table: &serde_json::Value) -> String {
    let cols: Vec<String> = table
        .get("columns")
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|c| c.get("name").and_then(serde_json::Value::as_str))
                .map(ToString::to_string)
                .collect()
        });

    let mut out = cols.join(",");
    out.push('\n');
    if let Some(rows) = table.get("rows").and_then(serde_json::Value::as_array) {
        for row in rows {
            let obj = row.get("values").unwrap_or(row);
            let line = cols
                .iter()
                .map(|c| {
                    let raw = obj.get(c).map_or_else(String::new, |v| {
                        v.as_str()
                            .map_or_else(|| v.to_string(), ToString::to_string)
                    });
                    format!("\"{}\"", raw.replace('"', "\"\""))
                })
                .collect::<Vec<_>>()
                .join(",");
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

#[allow(clippy::too_many_lines)]
fn build_page_data(
    svc: &ApplicationService,
    principal: &Principal,
    read_only: bool,
    query: StudioQuery,
    stage_result: Option<(
        hier_config_server::StageDiffResponse,
        hier_config_server::StageRemediationResponse,
    )>,
    mut banner: Option<String>,
) -> Result<StudioPageData, ServerError> {
    let snapshots = svc.list_snapshots(principal)?;
    let catalog = svc.list_datasets(principal)?;

    let active_snapshot = query
        .snapshot
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|id| svc.snapshot_summary(principal, id).ok())
        .or_else(|| snapshots.first().cloned());

    let mut device_model = None;
    let mut translation = None;
    let mut question_result = None;
    let mut graph = None;
    let mut trace_summary = None;
    let mut fleet_health = None;

    if let Some(snap) = &active_snapshot {
        match query.active_tab() {
            "explorer" => {
                if let Some(dev) = query
                    .device
                    .as_deref()
                    .filter(|d| !d.is_empty())
                    .or_else(|| snap.devices.first().map(String::as_str))
                {
                    match svc.get_device_model(principal, &snap.id, dev) {
                        Ok(m) => device_model = Some(m),
                        Err(err) => banner = Some(err.to_string()),
                    }
                    if let Some(target) = query.translate_to.as_deref().filter(|t| !t.is_empty()) {
                        match svc.translate_device(
                            principal,
                            &snap.id,
                            dev,
                            &TranslateDeviceRequest {
                                target_platform: target.to_string(),
                            },
                        ) {
                            Ok(t) => translation = Some(t),
                            Err(err) => banner = Some(err.to_string()),
                        }
                    }
                }
            }
            "workbench" => {
                let qname = query
                    .question
                    .clone()
                    .unwrap_or_else(|| "routes".to_string());
                let nodes = query
                    .node_filter
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .map_or_else(Vec::new, |s| vec![s]);
                match svc.run_question(
                    principal,
                    &snap.id,
                    &QuestionRequest {
                        question: qname,
                        nodes,
                        params: serde_json::Value::Null,
                    },
                ) {
                    Ok(res) => question_result = Some(res),
                    Err(err) => banner = Some(err.to_string()),
                }
            }
            "health" => match svc.fleet_health(principal, &snap.id) {
                Ok(h) => fleet_health = Some(h),
                Err(err) => banner = Some(err.to_string()),
            },
            _ => {
                let lens = parse_lens_param(query.lens.as_deref()).unwrap_or_default();
                let coi_nodes = query
                    .coi
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .map_or_else(Vec::new, |s| vec![s]);
                let opts = GraphOptions {
                    lens,
                    fold_symmetry: query.fold.unwrap_or(false),
                    expand_cohort: query.expand_cohort.clone().filter(|s| !s.trim().is_empty()),
                    coi_nodes,
                    coi_hops: query.coi_hops.unwrap_or(2),
                    max_elements: 300,
                };
                match svc.get_graph(principal, &snap.id, &opts) {
                    Ok(g) => graph = Some(g),
                    Err(err) => banner = Some(err.to_string()),
                }
                if let (Some(src_node), Some(src_ip), Some(dst_ip)) = (
                    query.trace_src_node.as_deref().filter(|s| !s.is_empty()),
                    query.trace_src_ip.as_deref().filter(|s| !s.is_empty()),
                    query.trace_dst_ip.as_deref().filter(|s| !s.is_empty()),
                ) {
                    let treq = TraceRequest {
                        start_node: src_node.to_string(),
                        start_vrf: None,
                        start_interface: None,
                        src_ip: src_ip.to_string(),
                        dst_ip: dst_ip.to_string(),
                        protocol: query
                            .trace_proto
                            .clone()
                            .unwrap_or_else(|| "tcp".to_string()),
                        dst_port: query.trace_port.unwrap_or(443),
                    };
                    match svc.trace_flow(principal, &snap.id, &treq) {
                        Ok(rep) => {
                            trace_summary = serde_json::to_string(&rep).ok();
                        }
                        Err(err) => banner = Some(err.to_string()),
                    }
                }
            }
        }
    }

    Ok(StudioPageData {
        principal: principal.clone(),
        read_only,
        query,
        snapshots,
        catalog,
        active_snapshot,
        device_model,
        translation,
        question_result,
        graph,
        trace_summary,
        stage_result,
        fleet_health,
        banner,
    })
}
