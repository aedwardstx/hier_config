//! Axum REST / `OpenAPI` 3.1 (`utoipa`) / SSE / SARIF v2.1.0 router and handlers.

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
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
use crate::auth::{Principal, auth_and_audit_middleware};
use crate::datasets::{DatasetCatalogEntry, DatasetKind, PresetQuery};
use crate::error::{ErrorBody, ServerError};
use crate::mcp::mcp_http_handler;
use crate::registry::{AppState, ModelEvent};
use crate::relationships::{RelationshipDetail, RelationshipSecurityDto, RelationshipsResponse};
use crate::service::{
    ApplicationService, AuditSuiteResponse, CreateStageRequest, DeviceModelResponse,
    DeviceRemediationDto, FleetHealthResponse, FlowChangeDto, LazySnapshotStatsDto,
    QuestionRequest, QuestionResponse, SnapshotSummary, StageCreatedResponse, StageDiffResponse,
    StageRemediationResponse, TraceRequest, TranslateDeviceRequest, TranslateDeviceResponse,
    parse_group_by_param, parse_lens_param,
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
pub struct GraphQuery {
    /// Semantic lens name (`l1_interfaces`, `l2_stp`, `l3_routing`, `vrf_evpn_multicast`, `security_nat`, `epistemic_trust`).
    pub lens: Option<String>,
    /// Swimlane grouping strategy (`architectural_layer`, `site_pod`, `bgp_as_vrf`, `connected_component`).
    pub group_by: Option<String>,
    /// Include Management / OOB plane links and pure-OOB devices (default `false`).
    #[serde(default)]
    pub include_mgmt: bool,
    /// Enable symmetry folding (`×N` + snowflake pop-out).
    #[serde(default)]
    pub fold: bool,
    /// Optional cohort ID to pop open when `fold=true`.
    pub expand_cohort: Option<String>,
    /// Optional comma-separated Cone-of-Influence seed nodes.
    pub coi: Option<String>,
    /// Optional `CoI` hop radius (default `2`).
    pub coi_hops: Option<usize>,
    /// Output format: `json` (default), `mermaid`, `dot`, or `svg`.
    pub format: Option<String>,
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
        create_stage,
        stage_diff,
        stage_remediation,
        delete_stage,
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
        CreateStageRequest,
        StageCreatedResponse,
        StageDiffResponse,
        FlowChangeDto,
        DeviceRemediationDto,
        StageRemediationResponse,
        ModelEvent,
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
            state,
            auth_and_audit_middleware,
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

fn app_svc(state: &Arc<AppState>) -> ApplicationService {
    ApplicationService::new(Arc::clone(&state.registry))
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

fn to_json_val<T: Serialize>(val: &T) -> Result<Json<serde_json::Value>, ServerError> {
    serde_json::to_value(val)
        .map(Json)
        .map_err(|err| ServerError::Internal(err.to_string()))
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
    Ok(Json(app_svc(&state).list_datasets(&principal)?))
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.load_dataset(&principal, &req.id)).await?,
    ))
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.load_directory(&principal, &req.path, req.id, req.name)).await?,
    ))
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
    Ok(Json(app_svc(&state).list_snapshots(&principal)?))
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
    Ok(Json(app_svc(&state).snapshot_summary(&principal, &id)?))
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
    Ok(Json(app_svc(&state).lazy_stats(&principal, &id)?))
}

async fn snapshot_events_sse(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ServerError> {
    principal.require(crate::auth::Capability::ReadOnly)?;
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
    let svc = app_svc(&state);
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.get_device_model(&principal, &id, &node)).await?,
    ))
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.translate_device(&principal, &id, &node, &req)).await?,
    ))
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.run_question(&principal, &id, &req)).await?,
    ))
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
    let svc = app_svc(&state);
    let report = run_blocking(move || svc.trace_flow(&principal, &id, &req)).await?;
    to_json_val(&report)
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
    let svc = app_svc(&state);
    let report = run_blocking(move || svc.policy_path(&principal, &id, &req)).await?;
    to_json_val(&report)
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
    let svc = app_svc(&state);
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
    let svc = app_svc(&state);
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
    let svc = app_svc(&state);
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
        let suite = if let Some(inner) = val.get("suite") {
            if inner.is_null() {
                None
            } else {
                Some(inner.clone())
            }
        } else if val.get("assertions").is_some() {
            Some(val)
        } else {
            None
        };
        (suite, nodes)
    };
    Ok(Json(
        run_blocking(move || {
            svc.evaluate_assertions_scoped(&principal, &id, custom_suite.as_ref(), &scope_nodes)
        })
        .await?,
    ))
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
    let svc = app_svc(&state);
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
        include_mgmt: query.include_mgmt,
        fold_symmetry: query.fold,
        expand_cohort: query.expand_cohort,
        coi_nodes,
        coi_hops: query.coi_hops.unwrap_or(2),
        max_elements: 300,
    };
    let svc = app_svc(&state);
    let graph = run_blocking(move || svc.get_graph(&principal, &id, &opts)).await?;
    let etag = format!(
        "\"rev-{}-{}-{}-{}-{}\"",
        state.registry.revision(),
        lens.as_str(),
        group_by.as_str(),
        query.include_mgmt,
        query.fold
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
        _ => Json(graph).into_response(),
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.fleet_health(&principal, &id)).await?,
    ))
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
    let svc = app_svc(&state);
    let created = run_blocking(move || svc.create_stage(&principal, &id, &req)).await?;
    Ok((StatusCode::CREATED, Json(created)))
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.stage_diff_reachability(&principal, &id, &stage_id)).await?,
    ))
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
    let svc = app_svc(&state);
    Ok(Json(
        run_blocking(move || svc.stage_remediation(&principal, &id, &stage_id)).await?,
    ))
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
    app_svc(&state).delete_stage(&principal, &id, &stage_id)?;
    Ok(StatusCode::NO_CONTENT)
}
