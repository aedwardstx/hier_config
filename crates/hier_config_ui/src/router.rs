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

use crate::state::{AssertionItem, StudioQuery};
use crate::views::{StudioPageData, extract_table_cells, render_studio_html};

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
    let svc = ApplicationService::with_diagnostics(
        Arc::clone(&state.registry),
        Arc::clone(&state.diagnostics),
    );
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
    let svc = ApplicationService::with_diagnostics(
        Arc::clone(&state.registry),
        Arc::clone(&state.diagnostics),
    );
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

fn opt_non_empty(opt: Option<&str>) -> Option<&str> {
    opt.filter(|s| !s.trim().is_empty())
}

fn opt_single_vec(opt: Option<String>) -> Vec<String> {
    opt.filter(|s| !s.trim().is_empty())
        .map_or_else(Vec::new, |s| vec![s])
}

fn run_question_simple(
    svc: &ApplicationService,
    principal: &Principal,
    snapshot_id: &str,
    question: String,
    nodes: Vec<String>,
) -> Result<hier_config_server::QuestionResponse, ServerError> {
    svc.run_question(
        principal,
        snapshot_id,
        &QuestionRequest {
            question,
            nodes,
            params: serde_json::Value::Null,
        },
    )
}

async fn export_csv_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Query(q): Query<CsvExportQuery>,
) -> Result<Response, ServerError> {
    let svc = ApplicationService::new(Arc::clone(&state.registry));
    let resp = run_question_simple(
        &svc,
        &principal,
        &q.snapshot,
        q.question,
        opt_single_vec(q.node_filter),
    )?;
    let csv = answer_table_to_csv(&resp.table);
    Ok(([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], csv).into_response())
}

fn answer_table_to_csv(table: &serde_json::Value) -> String {
    let (cols, rows) = extract_table_cells(table);
    let mut out = cols.join(",");
    out.push('\n');
    for row in rows {
        let line = row
            .into_iter()
            .map(|raw| format!("\"{}\"", raw.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

fn capture<T>(res: Result<T, ServerError>, banner: &mut Option<String>) -> Option<T> {
    match res {
        Ok(val) => Some(val),
        Err(err) => {
            *banner = Some(err.to_string());
            None
        }
    }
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

    let active_snapshot = opt_non_empty(query.snapshot.as_deref())
        .and_then(|id| svc.snapshot_summary(principal, id).ok())
        .or_else(|| snapshots.first().cloned());

    let (
        mut device_model,
        mut translation,
        mut question_result,
        mut graph,
        mut trace_summary,
        mut fleet_health,
        mut assertions,
    ) = (None, None, None, None, None, None, Vec::new());

    if let Some(snap) = &active_snapshot {
        match query.active_tab() {
            "explorer" => {
                if let Some(dev) = opt_non_empty(query.device.as_deref())
                    .or_else(|| snap.devices.first().map(String::as_str))
                {
                    device_model =
                        capture(svc.get_device_model(principal, &snap.id, dev), &mut banner);
                    if let Some(target) = opt_non_empty(query.translate_to.as_deref()) {
                        let req = TranslateDeviceRequest {
                            target_platform: target.to_string(),
                        };
                        translation = capture(
                            svc.translate_device(principal, &snap.id, dev, &req),
                            &mut banner,
                        );
                    }
                }
            }
            "workbench" => {
                let is_large_fleet = snap.devices.len() > 200;
                let has_explicit_query = opt_non_empty(query.question.as_deref()).is_some()
                    || opt_non_empty(query.node_filter.as_deref()).is_some();
                if !is_large_fleet || has_explicit_query {
                    let qname = query
                        .question
                        .clone()
                        .unwrap_or_else(|| "routes".to_string());
                    question_result = capture(
                        run_question_simple(
                            svc,
                            principal,
                            &snap.id,
                            qname,
                            opt_single_vec(query.node_filter.clone()),
                        ),
                        &mut banner,
                    );
                }
            }
            "assertions" => assertions = evaluate_ssr_assertions(svc, principal, &snap.id),
            "health" => fleet_health = capture(svc.fleet_health(principal, &snap.id), &mut banner),
            _ => {
                let opts = GraphOptions {
                    lens: parse_lens_param(query.lens.as_deref()).unwrap_or_default(),
                    fold_symmetry: query.fold.unwrap_or(false),
                    expand_cohort: opt_non_empty(query.expand_cohort.as_deref())
                        .map(ToString::to_string),
                    coi_nodes: opt_single_vec(query.coi.clone()),
                    coi_hops: query.coi_hops.unwrap_or(2),
                    max_elements: 300,
                };
                graph = capture(svc.get_graph(principal, &snap.id, &opts), &mut banner);
                if let (Some(src_node), Some(src_ip), Some(dst_ip)) = (
                    opt_non_empty(query.trace_src_node.as_deref()),
                    opt_non_empty(query.trace_src_ip.as_deref()),
                    opt_non_empty(query.trace_dst_ip.as_deref()),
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
                    trace_summary =
                        capture(svc.trace_flow(principal, &snap.id, &treq), &mut banner)
                            .and_then(|rep| serde_json::to_string(&rep).ok());
                }
            }
        }
    }

    let active_snapshot = if let Some(mut snap) = active_snapshot {
        if let Ok(fresh_stats) = svc.lazy_stats(principal, &snap.id) {
            snap.stats = fresh_stats;
        }
        Some(snap)
    } else {
        None
    };

    let diag = svc.diagnostics();
    Ok(StudioPageData {
        principal: principal.clone(),
        read_only,
        diag_enabled: diag.is_enabled(),
        diag_count: diag.event_count(),
        diag_log_path: diag.log_path().map(|p| p.display().to_string()),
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
        assertions,
        banner,
    })
}

#[allow(clippy::too_many_arguments)]
fn zero_count_assertion(
    name: &str,
    category: &str,
    fail_severity: &str,
    count: usize,
    ok_summary: &str,
    fail_summary: String,
    expected: &str,
    actual: String,
    details_val: &impl serde::Serialize,
    fallback_json: &str,
) -> AssertionItem {
    AssertionItem {
        name: name.to_string(),
        category: category.to_string(),
        passed: count == 0,
        severity: if count > 0 { fail_severity } else { "info" }.to_string(),
        summary: if count == 0 {
            ok_summary.to_string()
        } else {
            fail_summary
        },
        details: serde_json::to_string_pretty(details_val)
            .unwrap_or_else(|_| fallback_json.to_string()),
        expected: expected.to_string(),
        actual,
    }
}

fn append_fleet_health_assertions(
    svc: &ApplicationService,
    principal: &Principal,
    snapshot_id: &str,
    items: &mut Vec<AssertionItem>,
) {
    let Ok(health) = svc.fleet_health(principal, snapshot_id) else {
        return;
    };
    let res_issues = health.resiliency_issues.as_array().map_or(0, Vec::len);
    let cp_findings = health.control_plane_findings.as_array().map_or(0, Vec::len);
    let snowflakes = health
        .symmetry
        .get("snowflakes")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);

    for (name, cat, sev, count, ok, fail, exp, act, val, fb) in [
        (
            "Zero Resiliency / SPOF Issues",
            "resiliency",
            "high",
            res_issues,
            "No single points of failure or redundancy gaps detected",
            format!("{res_issues} resiliency issue(s) detected across fleet"),
            "0 resiliency issues",
            format!("{res_issues} issue(s)"),
            &health.resiliency_issues,
            "[]",
        ),
        (
            "Control-Plane Security Posture",
            "security",
            "high",
            cp_findings,
            "No unauthenticated or weak control-plane security findings",
            format!("{cp_findings} control-plane security finding(s) detected"),
            "0 control-plane findings",
            format!("{cp_findings} finding(s)"),
            &health.control_plane_findings,
            "[]",
        ),
        (
            "Site Symmetry Consistency (Zero Snowflakes)",
            "hygiene",
            "medium",
            snowflakes,
            "All peer sites conform to symmetric structural cohorts",
            format!("{snowflakes} structural snowflake outlier(s) detected"),
            "0 structural snowflakes",
            format!("{snowflakes} snowflake(s)"),
            &health.symmetry,
            "{}",
        ),
    ] {
        items.push(zero_count_assertion(
            name, cat, sev, count, ok, fail, exp, act, val, fb,
        ));
    }
}

fn append_protocol_session_assertions(
    svc: &ApplicationService,
    principal: &Principal,
    snapshot_id: &str,
    items: &mut Vec<AssertionItem>,
) {
    for (q_slug, label, cat) in [
        (
            "bgp_session_compatibility",
            "BGP Session Compatibility",
            "routing",
        ),
        (
            "ospf_session_compatibility",
            "OSPF Session Compatibility",
            "routing",
        ),
        (
            "isis_session_compatibility",
            "IS-IS Session Compatibility",
            "routing",
        ),
    ] {
        let Ok(resp) =
            run_question_simple(svc, principal, snapshot_id, q_slug.to_string(), Vec::new())
        else {
            continue;
        };
        let rows = resp
            .table
            .get("rows")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        let failing: Vec<&serde_json::Value> = rows
            .iter()
            .filter(|r| {
                let st = r
                    .get("values")
                    .unwrap_or(r)
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_ascii_uppercase();
                !st.is_empty() && !st.contains("UNIQUE_MATCH") && st != "COMPATIBLE"
            })
            .collect();
        let fail_cnt = failing.len();
        let ok_summary = if rows.is_empty() {
            format!("No {label} sessions configured in snapshot")
        } else {
            format!("All {} session(s) are compatible", rows.len())
        };
        items.push(zero_count_assertion(
            label,
            cat,
            "critical",
            fail_cnt,
            &ok_summary,
            format!(
                "{fail_cnt} of {} session(s) are incompatible or degraded",
                rows.len()
            ),
            "All sessions UNIQUE_MATCH / COMPATIBLE",
            format!("{fail_cnt} incompatible out of {}", rows.len()),
            &failing,
            "[]",
        ));
    }
}

fn evaluate_ssr_assertions(
    svc: &ApplicationService,
    principal: &Principal,
    snapshot_id: &str,
) -> Vec<AssertionItem> {
    let mut items = Vec::new();
    append_fleet_health_assertions(svc, principal, snapshot_id, &mut items);
    append_protocol_session_assertions(svc, principal, snapshot_id, &mut items);

    if let Ok(resp) = run_question_simple(
        svc,
        principal,
        snapshot_id,
        "undefined_references".to_string(),
        Vec::new(),
    ) {
        let count = resp.row_count;
        items.push(zero_count_assertion(
            "Zero Undefined References",
            "hygiene",
            "high",
            count,
            "All referenced ACLs, route-maps, VRFs, and prefix-lists are defined",
            format!("{count} undefined reference(s) found"),
            "0 undefined references",
            format!("{count} undefined reference(s)"),
            &resp.table,
            "{}",
        ));
    }

    items.sort_by(|a, b| a.passed.cmp(&b.passed).then_with(|| a.name.cmp(&b.name)));
    items
}
