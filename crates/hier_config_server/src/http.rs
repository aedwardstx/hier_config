//! Axum REST / `OpenAPI` 3.1 (`utoipa`) / SSE / SARIF v2.1.0 router and handlers.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::Stream;
use hier_config_viz::GraphOptions;
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
use utoipa::{OpenApi, ToSchema};

use crate::assertions::{AssertionItem, AssertionsResponse, RunAssertionsRequest};
use crate::auth::{Capability, Principal, auth_and_audit_middleware, extract_snapshot_from_path};
use crate::datasets::{DatasetCatalogEntry, DatasetKind, PresetQuery};
use crate::diagnostics::{
    AgentDiagnosticsBundle, CacheCounts, CacheLimits, ClearDiagnosticsResponse,
    ClientDiagnosticRequest, ClientDiagnosticResponse, DiagnosticCategory, DiagnosticGroup,
    DiagnosticLevel, DiagnosticsSink, MemoryDiagnosticsResponse, TrimCachesResponse,
};
use crate::error::{ErrorBody, ServerError};
use crate::inventory::{
    BuildInventoryRequest, DEFAULT_INVENTORY_FILENAME, DeviceInventory, InventoryBuildResponse,
    InventoryDeviceEntry, InventoryRule,
};
use crate::mcp::mcp_http_handler;
use crate::registry::{AppState, ModelEvent};
use crate::relationships::{RelationshipDetail, RelationshipSecurityDto, RelationshipsResponse};
use crate::service::{
    ApplicationService, AuditSuiteResponse, CreateStageRequest, DeviceModelResponse,
    DeviceRemediationDto, FleetHealthResponse, FlowChangeDto, LazySnapshotStatsDto,
    QuestionRequest, QuestionResponse, SnapshotSummary, StageCreatedResponse, StageDiffResponse,
    StageRemediationResponse, TraceRequest, TranslateDeviceRequest, TranslateDeviceResponse,
    parse_group_by_param, parse_layout_mode_param, parse_lens_param, to_json_val,
};

/// Request body for `POST /api/v1/datasets/load`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoadDatasetRequest {
    /// Canonical catalog ID (`example:<dir>`, `scenario:<stem>`, or `repo:<subpath>`).
    pub id: String,
}

/// Request body for `POST /api/v1/datasets/load-directory`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoadDirectoryRequest {
    /// Local directory path (relative to an allowed root, or absolute within an allowed root).
    pub path: String,
    /// Optional human-readable display name override.
    #[serde(default)]
    pub name: Option<String>,
    /// Optional snapshot ID override.
    #[serde(default)]
    pub id: Option<String>,
}

/// Query parameters for `GET /api/v1/snapshots/{id}/graph`.
#[derive(Debug, Clone, Default, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct GraphQuery {
    /// Semantic lens name (`l1_interfaces`, `l2_stp`, `l3_routing`, `vrf_evpn_multicast`, `security_nat`, `epistemic_trust`).
    pub lens: Option<String>,
    /// Swimlane grouping strategy (`architectural_layer`, `site_pod`, `bgp_asn`, `mlag_vpc`, `l2_domain`, `vrf`, `connected_component`; legacy `bgp_as_vrf`).
    pub group_by: Option<String>,
    /// Optional spatial layout engine override (`auto`, `organic_clustered`, `hierarchical`, `radial_hub_spoke`).
    pub layout: Option<String>,
    /// Include Management / OOB plane links and pure-OOB devices (default `false`).
    #[serde(default)]
    pub include_mgmt: bool,
    /// Enable symmetry folding (`×N` + snowflake pop-out).
    #[serde(default)]
    pub fold: bool,
    /// Optional cohort ID to pop open when `fold=true`.
    pub expand_cohort: Option<String>,
    /// Optional regex filtering which devices appear on the topology canvas (e.g. `^ar-`).
    pub node_regex: Option<String>,
    /// Optional regex with capture group 1 grouping devices into custom cohorts (e.g. `^([a-z]{2,4})-`).
    pub cohort_regex: Option<String>,
    /// Bypass large-fleet auto-folding to show all devices on the canvas.
    #[serde(default)]
    pub expand_all: bool,
    /// Optional comma-separated Cone-of-Influence seed nodes.
    pub coi: Option<String>,
    /// Optional `CoI` hop radius (default `2`).
    pub coi_hops: Option<usize>,
    /// Output format: `json` (default), `mermaid`, `dot`, or `svg`.
    pub format: Option<String>,
    /// When `true`, returns a slim JSON payload omitting verbose `bundled_items` when `edges > 200`.
    #[serde(default)]
    pub compact: bool,
}

/// Optional pagination and search filter parameters for list endpoints.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PaginationQuery {
    /// Optional case-insensitive substring search filter.
    #[serde(default)]
    pub q: Option<String>,
    /// Zero-based item offset (default `0`).
    #[serde(default)]
    pub offset: Option<usize>,
    /// Maximum number of items to return (omit for all items).
    #[serde(default)]
    pub limit: Option<usize>,
}

impl PaginationQuery {
    const fn is_active(&self) -> bool {
        self.q.is_some() || self.offset.is_some() || self.limit.is_some()
    }

    fn apply<T>(&self, items: Vec<T>, matches: impl Fn(&T, &str) -> bool) -> Vec<T> {
        if !self.is_active() {
            return items;
        }
        let needle = self
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let mut out: Vec<T> = items
            .into_iter()
            .filter(|item| needle.as_deref().is_none_or(|n| matches(item, n)))
            .skip(self.offset.unwrap_or(0))
            .collect();
        if let Some(limit) = self.limit {
            out.truncate(limit);
        }
        out
    }
}

/// Query parameters for `POST /api/v1/snapshots/{id}/audit`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuditQuery {
    /// Output format (`json` or `sarif`).
    pub format: Option<String>,
}

/// `OpenAPI` 3.1 specification for `hier_config_server`.
#[derive(Debug, Clone, Copy, OpenApi)]
#[openapi(
    info(
        title = "hier_config Verification Service API",
        version = "4.0.0",
        description = "Pure-Rust REST / OpenAPI 3.1, SSE, SARIF v2.1.0, and MCP API for hier_config network verification."
    ),
    paths(
        healthz,
        list_datasets,
        load_dataset,
        load_directory,
        list_snapshots,
        get_snapshot_summary,
        get_snapshot_stats,
        list_devices,
        get_device_model,
        translate_device,
        run_question,
        trace_flow,
        policy_path,
        run_audit_suite,
        get_assertions,
        run_assertions,
        get_relationships,
        get_graph,
        fleet_health,
        get_snapshot_inventory,
        build_snapshot_inventory,
        create_stage,
        stage_diff,
        stage_remediation,
        delete_stage,
        record_client_diagnostic,
        get_diagnostics_bundle,
        clear_diagnostics,
        get_diagnostics_memory,
        trim_diagnostics_caches,
    ),
    components(schemas(
        ErrorBody,
        DatasetKind,
        PresetQuery,
        DatasetCatalogEntry,
        LoadDatasetRequest,
        LoadDirectoryRequest,
        SnapshotSummary,
        LazySnapshotStatsDto,
        DeviceModelResponse,
        TranslateDeviceRequest,
        TranslateDeviceResponse,
        QuestionRequest,
        QuestionResponse,
        TraceRequest,
        AuditSuiteResponse,
        AssertionItem,
        RunAssertionsRequest,
        AssertionsResponse,
        RelationshipSecurityDto,
        RelationshipDetail,
        RelationshipsResponse,
        FleetHealthResponse,
        DeviceInventory,
        InventoryDeviceEntry,
        InventoryRule,
        BuildInventoryRequest,
        InventoryBuildResponse,
        CreateStageRequest,
        StageCreatedResponse,
        StageDiffResponse,
        FlowChangeDto,
        DeviceRemediationDto,
        StageRemediationResponse,
        ModelEvent,
        DiagnosticLevel,
        DiagnosticCategory,
        ClientDiagnosticRequest,
        ClientDiagnosticResponse,
        ClearDiagnosticsResponse,
        DiagnosticGroup,
        AgentDiagnosticsBundle,
        CacheCounts,
        CacheLimits,
        MemoryDiagnosticsResponse,
        TrimCachesResponse,
    ))
)]
pub struct ApiDoc;

/// Builds the standalone Axum router (`/api/v1/*`, optional `/mcp`, `/healthz`,
/// and a minimal landing page at `/`) wrapped in unified auth & audit middleware.
pub fn build_router(state: Arc<AppState>) -> Router {
    let fallback_ui = Router::new().route("/", get(default_landing_page));
    build_router_with_ui(state, fallback_ui)
}

/// Builds the full single-port Axum router mounting `ui_router` at `/` alongside
/// `/api/v1/*` and optional `/mcp`, all protected by the exact same auth & audit boundary.
pub fn build_router_with_ui(state: Arc<AppState>, ui_router: Router) -> Router {
    let mut api = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/openapi.json", get(openapi_json))
        .route("/api/v1/datasets", get(list_datasets))
        .route("/api/v1/datasets/load", post(load_dataset))
        .route("/api/v1/datasets/load-directory", post(load_directory))
        .route("/api/v1/snapshots", get(list_snapshots))
        .route("/api/v1/snapshots/{id}", get(get_snapshot_summary))
        .route("/api/v1/snapshots/{id}/stats", get(get_snapshot_stats))
        .route("/api/v1/snapshots/{id}/events", get(snapshot_events_sse))
        .route("/api/v1/snapshots/{id}/devices", get(list_devices))
        .route(
            "/api/v1/snapshots/{id}/devices/{node}",
            get(get_device_model),
        )
        .route(
            "/api/v1/snapshots/{id}/devices/{node}/translate",
            post(translate_device),
        )
        .route("/api/v1/snapshots/{id}/questions", post(run_question))
        .route("/api/v1/snapshots/{id}/trace", post(trace_flow))
        .route("/api/v1/snapshots/{id}/policy-path", post(policy_path))
        .route("/api/v1/snapshots/{id}/audit", post(run_audit_suite))
        .route("/api/v1/snapshots/{id}/assertions", get(get_assertions))
        .route(
            "/api/v1/snapshots/{id}/assertions/run",
            post(run_assertions),
        )
        .route(
            "/api/v1/snapshots/{id}/relationships",
            get(get_relationships),
        )
        .route("/api/v1/snapshots/{id}/graph", get(get_graph))
        .route("/api/v1/snapshots/{id}/health", get(fleet_health))
        .route(
            "/api/v1/snapshots/{id}/inventory",
            get(get_snapshot_inventory),
        )
        .route(
            "/api/v1/snapshots/{id}/inventory/build",
            post(build_snapshot_inventory),
        )
        .route("/api/v1/snapshots/{id}/stages", post(create_stage))
        .route(
            "/api/v1/snapshots/{id}/stages/{stage_id}/diff",
            get(stage_diff),
        )
        .route(
            "/api/v1/snapshots/{id}/stages/{stage_id}/remediation",
            get(stage_remediation),
        )
        .route(
            "/api/v1/snapshots/{id}/stages/{stage_id}",
            delete(delete_stage),
        )
        .route("/api/v1/diagnostics/client", post(record_client_diagnostic))
        .route("/api/v1/diagnostics/bundle", get(get_diagnostics_bundle))
        .route("/api/v1/diagnostics/clear", post(clear_diagnostics))
        .route("/api/v1/diagnostics/memory", get(get_diagnostics_memory))
        .route(
            "/api/v1/diagnostics/trim-caches",
            post(trim_diagnostics_caches),
        );

    if state.enable_mcp {
        api = api.route("/mcp", post(mcp_http_handler));
    }

    let max_body = state.max_body_bytes;
    let cors_origin = state.auth.cors_allow_origin.clone();

    let mut combined = api
        .with_state(Arc::clone(&state))
        .merge(ui_router)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_and_audit_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state,
            diagnostics_capture_middleware,
        ))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(CompressionLayer::new());

    if let Some(origin) = cors_origin
        && let Ok(val) = origin.parse::<HeaderValue>()
    {
        let cors = CorsLayer::new()
            .allow_origin(val)
            .allow_methods(Any)
            .allow_headers(Any);
        combined = combined.layer(cors);
    }

    combined
}

async fn default_landing_page() -> Html<&'static str> {
    Html(
        "<!doctype html><html><head><title>hier_config server</title></head>\
         <body><h1>hier_config Verification Service</h1>\
         <p>API: <a href=\"/api/v1/openapi.json\">/api/v1/openapi.json</a> | \
         <a href=\"/api/v1/snapshots\">/api/v1/snapshots</a> | \
         <a href=\"/api/v1/datasets\">/api/v1/datasets</a></p></body></html>",
    )
}

#[utoipa::path(
    get,
    path = "/healthz",
    responses((status = 200, description = "Service is healthy"))
)]
async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn openapi_json() -> Json<utoipa::openapi::OpenApi> {
    Json(ApiDoc::openapi())
}

async fn diagnostics_capture_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if !state.diagnostics.is_enabled() {
        return next.run(req).await;
    }

    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(ToString::to_string);
    let snapshot_id = extract_snapshot_from_path(&path).map(ToString::to_string);

    let mut response = next.run(req).await;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let status = response.status();

    if status.is_client_error() || status.is_server_error() {
        let (parts, body) = response.into_parts();
        let bytes = axum::body::to_bytes(body, 8192).await.unwrap_or_default();
        let snippet = String::from_utf8_lossy(&bytes).trim().to_string();
        let level = if status.is_server_error() {
            DiagnosticLevel::Error
        } else {
            DiagnosticLevel::Warn
        };
        let msg = if snippet.is_empty() {
            format!("HTTP {} on {method} {path}", status.as_u16())
        } else {
            format!("HTTP {} on {method} {path}: {snippet}", status.as_u16())
        };
        state.diagnostics.record(
            level,
            DiagnosticCategory::HttpError,
            Some(&path),
            snapshot_id.as_deref(),
            &msg,
            &serde_json::json!({
                "method": method,
                "status": status.as_u16(),
                "query": query,
                "duration_ms": elapsed_ms,
                "error_snippet": snippet,
            }),
        );
        response = Response::from_parts(parts, Body::from(bytes));
    }

    let is_sse = path.ends_with("/events");
    if !is_sse && elapsed_ms >= state.diagnostics.slow_request_ms() {
        state.diagnostics.record(
            DiagnosticLevel::Warn,
            DiagnosticCategory::SlowRequest,
            Some(&path),
            snapshot_id.as_deref(),
            &format!(
                "Slow request {method} {path} took {elapsed_ms}ms (threshold {}ms)",
                state.diagnostics.slow_request_ms()
            ),
            &serde_json::json!({
                "method": method,
                "status": status.as_u16(),
                "query": query,
                "duration_ms": elapsed_ms,
                "threshold_ms": state.diagnostics.slow_request_ms(),
            }),
        );
    }

    response
}

async fn run_blocking<T, F>(f: F) -> Result<T, ServerError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ServerError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|err| ServerError::Internal(format!("blocking task failed: {err}")))?
}

async fn blocking_json<T, F>(state: &Arc<AppState>, f: F) -> Result<Json<T>, ServerError>
where
    T: Send + 'static,
    F: FnOnce(ApplicationService) -> Result<T, ServerError> + Send + 'static,
{
    let svc = state.service();
    Ok(Json(run_blocking(move || f(svc)).await?))
}

fn finish_load_with_diag(
    diagnostics: &DiagnosticsSink,
    route: &str,
    err_snapshot: Option<&str>,
    noun: &str,
    field_key: &str,
    field_val: &str,
    res: Result<SnapshotSummary, ServerError>,
) -> Result<Json<SnapshotSummary>, ServerError> {
    match res {
        Ok(summary) => {
            if summary.devices.is_empty() {
                diagnostics.record(
                    DiagnosticLevel::Warn,
                    DiagnosticCategory::ParseWarning,
                    Some(route),
                    Some(&summary.id),
                    &format!(
                        "{noun} '{}' loaded with 0 devices",
                        if err_snapshot.is_some() {
                            &summary.id
                        } else {
                            field_val
                        }
                    ),
                    &serde_json::json!({ field_key: field_val }),
                );
            }
            Ok(Json(summary))
        }
        Err(err) => {
            diagnostics.record(
                DiagnosticLevel::Warn,
                DiagnosticCategory::ParseWarning,
                Some(route),
                err_snapshot,
                &format!(
                    "Failed to load {} '{field_val}': {err}",
                    noun.to_ascii_lowercase()
                ),
                &serde_json::json!({ field_key: field_val, "code": err.code() }),
            );
            Err(err)
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/datasets",
    responses((status = 200, description = "Discoverable examples and JSON scenarios", body = [DatasetCatalogEntry]))
)]
async fn list_datasets(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<DatasetCatalogEntry>>, ServerError> {
    Ok(Json(state.service().list_datasets(&principal)?))
}

#[utoipa::path(
    post,
    path = "/api/v1/datasets/load",
    request_body = LoadDatasetRequest,
    responses((status = 200, description = "Loaded dataset summary", body = SnapshotSummary))
)]
async fn load_dataset(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<LoadDatasetRequest>,
) -> Result<Json<SnapshotSummary>, ServerError> {
    let svc = state.service();
    let dataset_id = req.id.clone();
    let res = run_blocking(move || svc.load_dataset(&principal, &req.id)).await;
    finish_load_with_diag(
        &state.diagnostics,
        "/api/v1/datasets/load",
        Some(&dataset_id),
        "Dataset",
        "dataset_id",
        &dataset_id,
        res,
    )
}

#[utoipa::path(
    post,
    path = "/api/v1/datasets/load-directory",
    request_body = LoadDirectoryRequest,
    responses((status = 200, description = "Loaded config directory summary", body = SnapshotSummary))
)]
async fn load_directory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<LoadDirectoryRequest>,
) -> Result<Json<SnapshotSummary>, ServerError> {
    let svc = state.service();
    let req_path = req.path.clone();
    let res =
        run_blocking(move || svc.load_directory(&principal, &req.path, req.id, req.name)).await;
    finish_load_with_diag(
        &state.diagnostics,
        "/api/v1/datasets/load-directory",
        None,
        "Directory",
        "path",
        &req_path,
        res,
    )
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots",
    responses((status = 200, description = "Loaded snapshots", body = [SnapshotSummary]))
)]
async fn list_snapshots(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<SnapshotSummary>>, ServerError> {
    Ok(Json(state.service().list_snapshots(&principal)?))
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Snapshot summary", body = SnapshotSummary))
)]
async fn get_snapshot_summary(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<SnapshotSummary>, ServerError> {
    Ok(Json(state.service().snapshot_summary(&principal, &id)?))
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/stats",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Lazy hydration stats", body = LazySnapshotStatsDto))
)]
async fn get_snapshot_stats(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<LazySnapshotStatsDto>, ServerError> {
    Ok(Json(state.service().lazy_stats(&principal, &id)?))
}

async fn snapshot_events_sse(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ServerError> {
    principal.require(Capability::ReadOnly)?;
    let _ = state.registry.get(&id)?;
    let rx = state.registry.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |msg| {
        let Ok(ev) = msg else {
            return None;
        };
        let matches = match &ev {
            ModelEvent::SnapshotReloaded { snapshot_id, .. }
            | ModelEvent::FactsUpdated { snapshot_id, .. }
            | ModelEvent::StageUpdated { snapshot_id, .. } => snapshot_id == &id,
        };
        if !matches {
            return None;
        }
        let payload = serde_json::to_string(&ev).ok()?;
        Some(Ok(Event::default().data(payload)))
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/devices",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Device hostnames", body = [String]))
)]
async fn list_devices(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<Vec<String>>, ServerError> {
    let svc = state.service();
    if page.is_active() {
        Ok(Json(svc.list_devices_filtered(
            &principal,
            &id,
            page.q.as_deref(),
            page.offset.unwrap_or(0),
            page.limit,
        )?))
    } else {
        Ok(Json(svc.list_devices(&principal, &id)?))
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/devices/{node}",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("node" = String, Path, description = "Device hostname")
    ),
    responses((status = 200, description = "Redacted 3-Ring device model", body = DeviceModelResponse))
)]
async fn get_device_model(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, node)): Path<(String, String)>,
) -> Result<Json<DeviceModelResponse>, ServerError> {
    let svc = state.service();
    let diag_id = id.clone();
    let diag_node = node.clone();
    let model = run_blocking(move || svc.get_device_model(&principal, &id, &node)).await?;
    if !model.residual_lines.is_empty() || model.epistemic_verdict != "proven" {
        let sample_lines: Vec<&str> = model
            .residual_lines
            .iter()
            .take(5)
            .map(String::as_str)
            .collect();
        state.diagnostics.record(
            DiagnosticLevel::Warn,
            DiagnosticCategory::ResidualHotspot,
            Some(&format!("/api/v1/snapshots/{diag_id}/devices/{diag_node}")),
            Some(&diag_id),
            &format!(
                "Device '{diag_node}' has {} residual line(s) (epistemic verdict: {})",
                model.residual_lines.len(),
                model.epistemic_verdict
            ),
            &serde_json::json!({
                "device": diag_node,
                "residual_line_count": model.residual_lines.len(),
                "epistemic_verdict": model.epistemic_verdict,
                "sample_residual_lines": sample_lines,
            }),
        );
    }
    Ok(Json(model))
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/devices/{node}/translate",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("node" = String, Path, description = "Device hostname")
    ),
    request_body = TranslateDeviceRequest,
    responses((status = 200, description = "Translated vendor CLI", body = TranslateDeviceResponse))
)]
async fn translate_device(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, node)): Path<(String, String)>,
    Json(req): Json<TranslateDeviceRequest>,
) -> Result<Json<TranslateDeviceResponse>, ServerError> {
    let svc = state.service();
    let diag_id = id.clone();
    let diag_node = node.clone();
    let target_platform = req.target_platform.clone();
    match run_blocking(move || svc.translate_device(&principal, &id, &node, &req)).await {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            state.diagnostics.record(
                DiagnosticLevel::Warn,
                DiagnosticCategory::ParseWarning,
                Some(&format!(
                    "/api/v1/snapshots/{diag_id}/devices/{diag_node}/translate"
                )),
                Some(&diag_id),
                &format!("Translation failed for '{diag_node}' -> '{target_platform}': {err}"),
                &serde_json::json!({
                    "device": diag_node,
                    "target_platform": target_platform,
                    "code": err.code(),
                }),
            );
            Err(err)
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/questions",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = QuestionRequest,
    responses((status = 200, description = "Question answer table", body = QuestionResponse))
)]
async fn run_question(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<QuestionRequest>,
) -> Result<Json<QuestionResponse>, ServerError> {
    let svc = state.service();
    let diag_id = id.clone();
    let q_name = req.question.clone();
    let q_nodes = req.nodes.clone();
    match run_blocking(move || svc.run_question(&principal, &id, &req)).await {
        Ok(resp) => Ok(Json(resp)),
        Err(err) => {
            state.diagnostics.record(
                DiagnosticLevel::Error,
                DiagnosticCategory::QuestionError,
                Some(&format!("/api/v1/snapshots/{diag_id}/questions")),
                Some(&diag_id),
                &format!("Question '{q_name}' failed: {err}"),
                &serde_json::json!({
                    "question": q_name,
                    "nodes": q_nodes,
                    "code": err.code(),
                }),
            );
            Err(err)
        }
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/trace",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = TraceRequest,
    responses((status = 200, description = "Concrete packet trace report"))
)]
async fn trace_flow(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<TraceRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    blocking_json(&state, move |svc| {
        to_json_val(&svc.trace_flow(&principal, &id, &req)?)
    })
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/policy-path",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = TraceRequest,
    responses((status = 200, description = "Firewall policy-path report"))
)]
async fn policy_path(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<TraceRequest>,
) -> Result<Json<serde_json::Value>, ServerError> {
    blocking_json(&state, move |svc| {
        to_json_val(&svc.policy_path(&principal, &id, &req)?)
    })
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/audit",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Audit report (JSON or SARIF v2.1.0)", body = AuditSuiteResponse))
)]
async fn run_audit_suite(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(query): Query<AuditQuery>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, ServerError> {
    let svc = state.service();
    let resp = run_blocking(move || svc.run_audit_suite(&principal, &id, &body)).await?;
    let wants_sarif = query.format.as_deref() == Some("sarif")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("sarif"));
    if wants_sarif {
        let mut out = Json(resp.sarif).into_response();
        if let Ok(ct) = HeaderValue::from_str("application/sarif+json") {
            out.headers_mut().insert(header::CONTENT_TYPE, ct);
        }
        return Ok(out);
    }
    Ok(Json(resp).into_response())
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/assertions",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Pass/fail fleet & scenario assertions (failures sorted first)", body = AssertionsResponse))
)]
async fn get_assertions(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<AssertionsResponse>, ServerError> {
    let svc = state.service();
    let mut resp = run_blocking(move || svc.evaluate_assertions(&principal, &id, None)).await?;
    resp.assertions = page.apply(resp.assertions, |item, n| {
        item.name.to_ascii_lowercase().contains(n)
            || item.category.to_ascii_lowercase().contains(n)
            || item.summary.to_ascii_lowercase().contains(n)
    });
    Ok(Json(resp))
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/assertions/run",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = RunAssertionsRequest,
    responses((status = 200, description = "Pass/fail assertions including optional custom audit suite (failures sorted first)", body = AssertionsResponse))
)]
async fn run_assertions(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: String,
) -> Result<Json<AssertionsResponse>, ServerError> {
    let trimmed = body.trim();
    let (custom_suite, scope_nodes) = if trimmed.is_empty() || trimmed == "{}" {
        (None, Vec::new())
    } else {
        let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|err| {
            ServerError::BadRequest(format!("invalid assertions request JSON: {err}"))
        })?;
        let nodes: Vec<String> = val
            .get("nodes")
            .and_then(serde_json::Value::as_array)
            .map_or_default(|arr| {
                arr.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            });
        let suite = val
            .get("suite")
            .filter(|v| !v.is_null())
            .cloned()
            .or_else(|| val.get("assertions").is_some().then_some(val));
        (suite, nodes)
    };
    blocking_json(&state, move |svc| {
        svc.evaluate_assertions_scoped(&principal, &id, custom_suite.as_ref(), &scope_nodes)
    })
    .await
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/relationships",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Rich network relationships sorted with down/degraded/mismatched first", body = RelationshipsResponse))
)]
async fn get_relationships(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<RelationshipsResponse>, ServerError> {
    let svc = state.service();
    let scope_q = page.q.clone();
    let mut resp =
        run_blocking(move || svc.get_relationships_scoped(&principal, &id, scope_q.as_deref()))
            .await?;
    resp.relationships = page.apply(resp.relationships, |rel, n| {
        rel.source.to_ascii_lowercase().contains(n)
            || rel.target.to_ascii_lowercase().contains(n)
            || rel.kind.to_ascii_lowercase().contains(n)
            || rel.status.to_ascii_lowercase().contains(n)
    });
    Ok(Json(resp))
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/graph",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "VisualGraph projection (JSON, Mermaid, DOT, or SVG)"))
)]
async fn get_graph(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(query): Query<GraphQuery>,
) -> Result<Response, ServerError> {
    let lens = parse_lens_param(query.lens.as_deref())?;
    let group_by = parse_group_by_param(query.group_by.as_deref())?;
    let layout_mode = parse_layout_mode_param(query.layout.as_deref())?;
    let coi_nodes: Vec<String> = query.coi.as_deref().map_or_default(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .collect()
    });
    let opts = GraphOptions {
        lens,
        group_by,
        layout_mode,
        include_mgmt: query.include_mgmt,
        fold_symmetry: query.fold,
        expand_cohort: query.expand_cohort,
        node_regex: query.node_regex.clone(),
        cohort_regex: query.cohort_regex.clone(),
        expand_all: query.expand_all,
        coi_nodes,
        coi_hops: query.coi_hops.unwrap_or(2),
        max_elements: 300,
    };
    let svc = state.service();
    let graph = run_blocking(move || svc.get_graph(&principal, &id, &opts)).await?;
    let etag = format!(
        "\"rev-{}-{}-{}-{}-{}-{}-{}-{}-{}-{}\"",
        state.registry.revision(),
        lens.as_str(),
        group_by.as_str(),
        layout_mode.map_or("auto", |m| m.as_str()),
        query.include_mgmt,
        query.fold,
        query.expand_all,
        query.compact,
        query.node_regex.as_deref().unwrap_or(""),
        query.cohort_regex.as_deref().unwrap_or(""),
    );

    let mut response = match query.format.as_deref().unwrap_or("json") {
        "mermaid" => (
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            graph.to_mermaid(),
        )
            .into_response(),
        "dot" => (
            [(header::CONTENT_TYPE, "text/vnd.graphviz; charset=utf-8")],
            graph.to_dot(),
        )
            .into_response(),
        "svg" => (
            [(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")],
            graph.to_svg(),
        )
            .into_response(),
        _ => {
            let payload = if query.compact {
                graph.into_compact()
            } else {
                graph
            };
            Json(payload).into_response()
        }
    };
    if let Ok(val) = HeaderValue::from_str(&etag) {
        response.headers_mut().insert(header::ETAG, val);
    }
    Ok(response)
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/health",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Fleet Health Dashboard aggregate", body = FleetHealthResponse))
)]
async fn fleet_health(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<FleetHealthResponse>, ServerError> {
    blocking_json(&state, move |svc| svc.fleet_health(&principal, &id)).await
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/inventory",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Effective device platform/site/role inventory", body = DeviceInventory))
)]
async fn get_snapshot_inventory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<DeviceInventory>, ServerError> {
    let registry = Arc::clone(&state.registry);
    blocking_json(&state, move |_svc| {
        principal.require(Capability::ReadOnly)?;
        let ds = registry.get(&id)?;
        Ok(ds.export_inventory())
    })
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/inventory/build",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = BuildInventoryRequest,
    responses((status = 200, description = "Auto-constructed best-fit device inventory", body = InventoryBuildResponse))
)]
async fn build_snapshot_inventory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: Option<Json<BuildInventoryRequest>>,
) -> Result<Json<InventoryBuildResponse>, ServerError> {
    let req = body.map_or_else(BuildInventoryRequest::default, |Json(r)| r);
    let read_only = state.auth.read_only;
    let registry = Arc::clone(&state.registry);
    blocking_json(&state, move |_svc| {
        if req.write_sidecar {
            if read_only {
                return Err(ServerError::Forbidden(
                    "server is running in --read-only mode".to_string(),
                ));
            }
            principal.require(Capability::Mutate)?;
        } else {
            principal.require(Capability::ReadOnly)?;
        }
        let ds = registry.get(&id)?;
        let mut resp = ds.build_inventory(req.force_trial_load)?;
        if req.write_sidecar {
            let Some(source_dir) = ds.source_path.as_ref().filter(|p| p.is_dir()) else {
                return Err(ServerError::BadRequest(format!(
                    "snapshot '{id}' has no writable source directory for inventory.json"
                )));
            };
            let out_path = source_dir.join(DEFAULT_INVENTORY_FILENAME);
            resp.inventory.write_to_file(&out_path)?;
            resp.written_path = Some(out_path.display().to_string());
        }
        Ok(resp)
    })
    .await
}

#[utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/stages",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = CreateStageRequest,
    responses((status = 201, description = "Ephemeral what-if stage created", body = StageCreatedResponse))
)]
async fn create_stage(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<CreateStageRequest>,
) -> Result<(StatusCode, Json<StageCreatedResponse>), ServerError> {
    let created = blocking_json(&state, move |svc| svc.create_stage(&principal, &id, &req)).await?;
    Ok((StatusCode::CREATED, created))
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/stages/{stage_id}/diff",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("stage_id" = String, Path, description = "Stage ID")
    ),
    responses((status = 200, description = "Differential reachability report", body = StageDiffResponse))
)]
async fn stage_diff(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, stage_id)): Path<(String, String)>,
) -> Result<Json<StageDiffResponse>, ServerError> {
    blocking_json(&state, move |svc| {
        svc.stage_diff_reachability(&principal, &id, &stage_id)
    })
    .await
}

#[utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/stages/{stage_id}/remediation",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("stage_id" = String, Path, description = "Stage ID")
    ),
    responses((status = 200, description = "Minimal vendor CLI remediation & rollback", body = StageRemediationResponse))
)]
async fn stage_remediation(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, stage_id)): Path<(String, String)>,
) -> Result<Json<StageRemediationResponse>, ServerError> {
    blocking_json(&state, move |svc| {
        svc.stage_remediation(&principal, &id, &stage_id)
    })
    .await
}

#[utoipa::path(
    delete,
    path = "/api/v1/snapshots/{id}/stages/{stage_id}",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("stage_id" = String, Path, description = "Stage ID")
    ),
    responses((status = 204, description = "Stage deleted"))
)]
async fn delete_stage(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, stage_id)): Path<(String, String)>,
) -> Result<StatusCode, ServerError> {
    state.service().delete_stage(&principal, &id, &stage_id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    post,
    path = "/api/v1/diagnostics/client",
    request_body = ClientDiagnosticRequest,
    responses((status = 200, description = "Sanitized browser diagnostic beacon accepted", body = ClientDiagnosticResponse))
)]
async fn record_client_diagnostic(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<ClientDiagnosticRequest>,
) -> Result<Json<ClientDiagnosticResponse>, ServerError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.diagnostics.record_client(&req)))
}

#[utoipa::path(
    get,
    path = "/api/v1/diagnostics/bundle",
    responses((status = 200, description = "Deduplicated Pareto-ranked JSON + Markdown agent diagnostics bundle", body = AgentDiagnosticsBundle))
)]
async fn get_diagnostics_bundle(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<AgentDiagnosticsBundle>, ServerError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.diagnostics.agent_bundle()))
}

#[utoipa::path(
    post,
    path = "/api/v1/diagnostics/clear",
    responses((status = 200, description = "Diagnostics ring buffer cleared", body = ClearDiagnosticsResponse))
)]
async fn clear_diagnostics(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<ClearDiagnosticsResponse>, ServerError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.diagnostics.clear()))
}

#[utoipa::path(
    get,
    path = "/api/v1/diagnostics/memory",
    responses((status = 200, description = "Live process RSS and bounded server cache telemetry", body = MemoryDiagnosticsResponse))
)]
async fn get_diagnostics_memory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<MemoryDiagnosticsResponse>, ServerError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.registry.memory_diagnostics()))
}

#[utoipa::path(
    post,
    path = "/api/v1/diagnostics/trim-caches",
    responses((status = 200, description = "Derived server and per-dataset caches dropped on demand", body = TrimCachesResponse))
)]
async fn trim_diagnostics_caches(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<TrimCachesResponse>, ServerError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.registry.trim_caches()))
}
