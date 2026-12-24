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
#[cfg(feature = "compression")]
use tower_http::compression::CompressionLayer;
use tower_http::cors::{Any, CorsLayer};
#[cfg(feature = "openapi")]
use utoipa::{OpenApi, ToSchema};

#[cfg(feature = "openapi")]
use hier_config_runtime::ErrorBody;
use hier_config_runtime::assertions::AssertionsResponse;
#[cfg(feature = "openapi")]
use hier_config_runtime::assertions::{
    AssertionBlameLocation, AssertionFailureDiagnosis, AssertionItem, AssertionRuleDto,
    AssertionWitnessDto, ConfigCitationDto, RunAssertionsRequest, ZeroRowStageDiagnosis,
};
use hier_config_runtime::config::{AttachedSuiteInfo, evaluate_attached_suite_files};
use hier_config_runtime::credentials::{
    DecryptCredentialsRequest, DecryptCredentialsResponse, EncryptCredentialsRequest,
    EncryptCredentialsResponse, RedactRequest, RedactResponse, ScanCredentialsRequest,
    ScanCredentialsResponse, decrypt_credentials, encrypt_credentials, redact_credentials,
    scan_credentials,
};
#[cfg(feature = "openapi")]
use hier_config_runtime::credentials::{PlaceholderMatchDto, RedactMode, SecretFindingDto};
use hier_config_runtime::datasets::DatasetCatalogEntry;
#[cfg(feature = "openapi")]
use hier_config_runtime::datasets::{DatasetKind, PresetQuery};
use hier_config_runtime::inventory::{
    BuildInventoryRequest, DEFAULT_INVENTORY_FILENAME, DeviceInventory, InventoryBuildResponse,
};
#[cfg(feature = "openapi")]
use hier_config_runtime::inventory::{InventoryDeviceEntry, InventoryRule};
#[cfg(feature = "openapi")]
use hier_config_runtime::reachability::{
    CohortMatrixCellDto, DualStackSummaryDto, FlowChangeDto, HeaderCubeSummaryDto,
    ReachabilityPathConstraintsDto, ReachabilityWhatIfDto, ResolvedEndpointAnchor,
    RichTraceBranchDto, RichTraceHopDto, SessionCheckReportDto, SessionChecklistRowDto,
    WhatIfDiffDto,
};
use hier_config_runtime::reachability::{
    ReachabilityAnalyzeRequest, ReachabilityAnalyzeResponse, ResolveEndpointRequest,
    ResolveEndpointResponse,
};
use hier_config_runtime::relationships::RelationshipsResponse;
#[cfg(feature = "openapi")]
use hier_config_runtime::relationships::{RelationshipDetail, RelationshipSecurityDto};
use hier_config_runtime::{Capability, Principal, ServerError};

use crate::auth::{auth_and_audit_middleware, extract_snapshot_from_path};
use crate::diagnostics::{
    AgentDiagnosticsBundle, ClearDiagnosticsResponse, ClientDiagnosticRequest,
    ClientDiagnosticResponse, DiagnosticCategory, DiagnosticLevel, DiagnosticsSink,
    MemoryDiagnosticsResponse, TrimCachesResponse,
};
#[cfg(feature = "openapi")]
use crate::diagnostics::{CacheCounts, CacheLimits, DiagnosticGroup};
use crate::error::HttpError;
use crate::mcp::mcp_http_handler;
use crate::registry::{AppState, ModelEvent};
use crate::service::{
    ApplicationService, CreateStageRequest, DeviceModelResponse, FleetHealthResponse,
    ForkSnapshotRequest, LazySnapshotStatsDto, QuestionRequest, QuestionResponse,
    ReloadSnapshotResponse, SnapshotSummary, StageCreatedResponse, StageDiffResponse,
    StageRemediationResponse, TraceRequest, TranslateDeviceRequest, TranslateDeviceResponse,
    parse_group_by_param, parse_layout_mode_param, parse_lens_param, to_json_val,
};
#[cfg(feature = "openapi")]
use crate::service::{AuditSuiteResponse, DeviceRemediationDto, DeviceStructureUsage};

/// Request body for `POST /api/v1/datasets/load`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct LoadDatasetRequest {
    /// Canonical catalog ID (`example:<dir>`, `scenario:<stem>`, or `repo:<subpath>`).
    pub id: String,
}

/// Request body for `POST /api/v1/datasets/load-directory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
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
    /// Semantic lens name (`l1_interfaces`, `l2_stp`, `l3_routing`, `vrf_evpn_multicast`, `security_nat`, `epistemic_trust`, `compliance`).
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
    /// When `true`, collapses clean degree-1/2 access-switch leaf fans into `fan:<hub_sig>` cohorts.
    #[serde(default)]
    pub condense_leaf_fans: bool,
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
#[cfg(feature = "openapi")]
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
        delete_snapshot,
        fork_snapshot,
        get_snapshot_stats,
        reload_snapshot,
        list_devices,
        get_device_model,
        translate_device,
        run_question,
        resolve_reachability_endpoint,
        analyze_reachability_handler,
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
        get_snapshot_residual_bundle,
        clear_diagnostics,
        get_diagnostics_memory,
        trim_diagnostics_caches,
        post_credentials_redact,
        post_credentials_scan,
        post_credentials_encrypt,
        post_credentials_decrypt,
        crate::compliance_api::post_compliance_analyze,
        crate::segmentation_api::post_segmentation,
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
        ReloadSnapshotResponse,
        DeviceModelResponse,
        DeviceStructureUsage,
        TranslateDeviceRequest,
        TranslateDeviceResponse,
        QuestionRequest,
        ForkSnapshotRequest,
        QuestionResponse,
        crate::compliance_api::ComplianceAnalyzeRequest,
        crate::segmentation_api::SegmentationApiRequest,
        crate::segmentation_api::SegmentationApiResponse,
        crate::compliance_api::ComplianceAnalyzeResponse,
        crate::compliance_api::TagConfinementContractDto,
        ResolveEndpointRequest,
        ResolvedEndpointAnchor,
        ResolveEndpointResponse,
        ReachabilityPathConstraintsDto,
        ReachabilityWhatIfDto,
        ReachabilityAnalyzeRequest,
        DualStackSummaryDto,
        RichTraceHopDto,
        RichTraceBranchDto,
        HeaderCubeSummaryDto,
        CohortMatrixCellDto,
        SessionChecklistRowDto,
        SessionCheckReportDto,
        WhatIfDiffDto,
        ReachabilityAnalyzeResponse,
        TraceRequest,
        AuditSuiteResponse,
        AssertionBlameLocation,
        ZeroRowStageDiagnosis,
        AssertionWitnessDto,
        ConfigCitationDto,
        AssertionFailureDiagnosis,
        AssertionRuleDto,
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
        RedactMode,
        RedactRequest,
        RedactResponse,
        ScanCredentialsRequest,
        SecretFindingDto,
        PlaceholderMatchDto,
        ScanCredentialsResponse,
        EncryptCredentialsRequest,
        EncryptCredentialsResponse,
        DecryptCredentialsRequest,
        DecryptCredentialsResponse,
    ))
)]
pub struct ApiDoc;

/// Whether `hier_config_server` was compiled with the `openapi` feature and already mounts
/// `GET /api/v1/openapi.json` on the API router.
pub const HAS_OPENAPI_ROUTE: bool = cfg!(feature = "openapi");

/// Builds the standalone Axum router (`/api/v1/*`, optional `/mcp`, `/healthz`,
/// and a minimal landing page at `/`) wrapped in unified auth & audit middleware.
pub fn build_router(state: Arc<AppState>) -> Router {
    let fallback_ui = Router::new().route("/", get(default_landing_page));
    build_router_with_ui(state, fallback_ui)
}

/// Builds the full single-port Axum router mounting `ui_router` at `/` alongside
/// `/api/v1/*` and optional `/mcp`, all protected by the exact same auth & audit boundary.
#[allow(clippy::too_many_lines)]
pub fn build_router_with_ui(state: Arc<AppState>, ui_router: Router) -> Router {
    let mut api = Router::new()
        .route("/healthz", get(healthz))
        .route("/api/v1/datasets", get(list_datasets))
        .route("/api/v1/datasets/load", post(load_dataset))
        .route("/api/v1/datasets/load-directory", post(load_directory))
        .route("/api/v1/snapshots", get(list_snapshots))
        .route(
            "/api/v1/snapshots/{id}",
            get(get_snapshot_summary).delete(delete_snapshot),
        )
        .route("/api/v1/snapshots/{id}/fork", post(fork_snapshot))
        .route("/api/v1/snapshots/{id}/stats", get(get_snapshot_stats))
        .route("/api/v1/snapshots/{id}/reload", post(reload_snapshot))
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
        .route(
            "/api/v1/snapshots/{id}/reachability/resolve-endpoint",
            post(resolve_reachability_endpoint),
        )
        .route(
            "/api/v1/snapshots/{id}/reachability/analyze",
            post(analyze_reachability_handler),
        )
        .route("/api/v1/snapshots/{id}/trace", post(trace_flow))
        .route("/api/v1/snapshots/{id}/policy-path", post(policy_path))
        .route("/api/v1/snapshots/{id}/audit", post(run_audit_suite))
        .route("/api/v1/snapshots/{id}/assertions", get(get_assertions))
        .route(
            "/api/v1/snapshots/{id}/assertions/suites",
            get(list_assertion_suites),
        )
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
            "/api/v1/snapshots/{id}/scans/{scan_key}",
            post(start_fleet_scan)
                .get(get_fleet_scan)
                .delete(cancel_fleet_scan),
        )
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
        .route(
            "/api/v1/snapshots/{id}/diagnostics/residual-bundle",
            get(get_snapshot_residual_bundle),
        )
        .route(
            "/api/v1/snapshots/{id}/safe-prune",
            post(crate::prune_api::post_safe_prune),
        )
        .route(
            "/api/v1/snapshots/{id}/segmentation",
            post(crate::segmentation_api::post_segmentation),
        )
        .route("/api/v1/diagnostics/client", post(record_client_diagnostic))
        .route("/api/v1/diagnostics/bundle", get(get_diagnostics_bundle))
        .route("/api/v1/diagnostics/clear", post(clear_diagnostics))
        .route("/api/v1/diagnostics/memory", get(get_diagnostics_memory))
        .route(
            "/api/v1/diagnostics/trim-caches",
            post(trim_diagnostics_caches),
        )
        .route("/api/v1/credentials/redact", post(post_credentials_redact))
        .route("/api/v1/credentials/scan", post(post_credentials_scan))
        .route(
            "/api/v1/credentials/encrypt",
            post(post_credentials_encrypt),
        )
        .route(
            "/api/v1/credentials/decrypt",
            post(post_credentials_decrypt),
        )
        .route(
            "/api/v1/compliance/analyze",
            post(crate::compliance_api::post_compliance_analyze),
        );

    #[cfg(feature = "openapi")]
    {
        api = api.route("/api/v1/openapi.json", get(openapi_json));
    }

    if state.enable_mcp {
        api = api.route("/mcp", post(mcp_http_handler));
    }

    let max_body = state.max_body_bytes;
    let cors_origin = state.auth.cors_allow_origin.clone();

    #[allow(unused_mut)]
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
        .layer(DefaultBodyLimit::max(max_body));

    #[cfg(feature = "compression")]
    {
        combined = combined.layer(CompressionLayer::new());
    }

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

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/healthz",
    responses((status = 200, description = "Service is healthy"))
))]
async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

#[cfg(feature = "openapi")]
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
        let is_credential_route = path.starts_with("/api/v1/credentials/");
        let (parts, body) = response.into_parts();
        let bytes = axum::body::to_bytes(body, 8192).await.unwrap_or_default();
        let snippet = if is_credential_route {
            String::new()
        } else {
            String::from_utf8_lossy(&bytes).trim().to_string()
        };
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

async fn blocking_json<T, F>(state: &Arc<AppState>, f: F) -> Result<Json<T>, HttpError>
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
) -> Result<Json<SnapshotSummary>, HttpError> {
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
            Err(HttpError(err))
        }
    }
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/datasets",
    responses((status = 200, description = "Discoverable examples and JSON scenarios", body = [DatasetCatalogEntry]))
))]
async fn list_datasets(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<DatasetCatalogEntry>>, HttpError> {
    Ok(Json(state.service().list_datasets(&principal)?))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/datasets/load",
    request_body = LoadDatasetRequest,
    responses((status = 200, description = "Loaded dataset summary", body = SnapshotSummary))
))]
async fn load_dataset(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<LoadDatasetRequest>,
) -> Result<Json<SnapshotSummary>, HttpError> {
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

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/datasets/load-directory",
    request_body = LoadDirectoryRequest,
    responses((status = 200, description = "Loaded config directory summary", body = SnapshotSummary))
))]
async fn load_directory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<LoadDirectoryRequest>,
) -> Result<Json<SnapshotSummary>, HttpError> {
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

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots",
    responses((status = 200, description = "Loaded snapshots", body = [SnapshotSummary]))
))]
async fn list_snapshots(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<Vec<SnapshotSummary>>, HttpError> {
    Ok(Json(state.service().list_snapshots(&principal)?))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Snapshot summary", body = SnapshotSummary))
))]
async fn get_snapshot_summary(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<SnapshotSummary>, HttpError> {
    Ok(Json(state.service().snapshot_summary(&principal, &id)?))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/reload",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Incremental reload summary", body = ReloadSnapshotResponse))
))]
async fn reload_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<ReloadSnapshotResponse>, HttpError> {
    let svc = state.service();
    let res = run_blocking(move || svc.reload_snapshot(&principal, &id)).await?;
    Ok(Json(res))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/stats",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Lazy hydration stats", body = LazySnapshotStatsDto))
))]
async fn get_snapshot_stats(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<LazySnapshotStatsDto>, HttpError> {
    Ok(Json(state.service().lazy_stats(&principal, &id)?))
}

async fn snapshot_events_sse(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    let _ = state.registry.get(&id)?;
    let rx = state.registry.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |msg| {
        let Ok(ev) = msg else {
            return None;
        };
        let matches = match &ev {
            ModelEvent::SnapshotReloaded { snapshot_id, .. }
            | ModelEvent::SnapshotRemoved { snapshot_id, .. }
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

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/devices",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Device hostnames", body = [String]))
))]
async fn list_devices(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<Vec<String>>, HttpError> {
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

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/devices/{node}",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("node" = String, Path, description = "Device hostname")
    ),
    responses((status = 200, description = "Redacted 3-Ring device model", body = DeviceModelResponse))
))]
async fn get_device_model(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, node)): Path<(String, String)>,
) -> Result<Json<DeviceModelResponse>, HttpError> {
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

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/devices/{node}/translate",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("node" = String, Path, description = "Device hostname")
    ),
    request_body = TranslateDeviceRequest,
    responses((status = 200, description = "Translated vendor CLI", body = TranslateDeviceResponse))
))]
async fn translate_device(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, node)): Path<(String, String)>,
    Json(req): Json<TranslateDeviceRequest>,
) -> Result<Json<TranslateDeviceResponse>, HttpError> {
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
            Err(HttpError(err))
        }
    }
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/fork",
    params(("id" = String, Path, description = "Base snapshot ID")),
    request_body = ForkSnapshotRequest,
    responses((status = 200, description = "Forked what-if snapshot summary", body = SnapshotSummary))
))]
async fn fork_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<ForkSnapshotRequest>,
) -> Result<Json<SnapshotSummary>, HttpError> {
    let svc = state.service();
    Ok(Json(
        run_blocking(move || svc.fork_snapshot(&principal, &id, &req)).await?,
    ))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/api/v1/snapshots/{id}",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 204, description = "Snapshot removed"))
))]
async fn delete_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, HttpError> {
    state.service().delete_snapshot(&principal, &id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/questions",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = QuestionRequest,
    responses((status = 200, description = "Question answer table", body = QuestionResponse))
))]
async fn run_question(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<QuestionRequest>,
) -> Result<Json<QuestionResponse>, HttpError> {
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
            Err(HttpError(err))
        }
    }
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/reachability/resolve-endpoint",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = ResolveEndpointRequest,
    responses((status = 200, description = "Resolved endpoint anchors and ambiguity notices", body = ResolveEndpointResponse))
))]
async fn resolve_reachability_endpoint(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<ResolveEndpointRequest>,
) -> Result<Json<ResolveEndpointResponse>, HttpError> {
    blocking_json(&state, move |svc| {
        svc.resolve_endpoint(&principal, &id, &req)
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/reachability/analyze",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = ReachabilityAnalyzeRequest,
    responses((status = 200, description = "Unified reachability, trace, matrix, or BGP session analysis", body = ReachabilityAnalyzeResponse))
))]
async fn analyze_reachability_handler(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<ReachabilityAnalyzeRequest>,
) -> Result<Json<ReachabilityAnalyzeResponse>, HttpError> {
    blocking_json(&state, move |svc| {
        svc.analyze_reachability(&principal, &id, &req)
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/trace",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = TraceRequest,
    responses((status = 200, description = "Concrete packet trace report"))
))]
async fn trace_flow(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<TraceRequest>,
) -> Result<Json<serde_json::Value>, HttpError> {
    blocking_json(&state, move |svc| {
        to_json_val(&svc.trace_flow(&principal, &id, &req)?)
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/policy-path",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = TraceRequest,
    responses((status = 200, description = "Firewall policy-path report"))
))]
async fn policy_path(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<TraceRequest>,
) -> Result<Json<serde_json::Value>, HttpError> {
    blocking_json(&state, move |svc| {
        to_json_val(&svc.policy_path(&principal, &id, &req)?)
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/audit",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Audit report (JSON or SARIF v2.1.0)", body = AuditSuiteResponse))
))]
async fn run_audit_suite(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(query): Query<AuditQuery>,
    headers: HeaderMap,
    body: String,
) -> Result<Response, HttpError> {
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

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/assertions",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Pass/fail fleet & scenario assertions (failures sorted first)", body = AssertionsResponse))
))]
async fn get_assertions(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<AssertionsResponse>, HttpError> {
    let svc = state.service();
    let mut resp = run_blocking(move || svc.evaluate_assertions(&principal, &id, None)).await?;
    resp.assertions = page.apply(resp.assertions, |item, n| {
        item.name.to_ascii_lowercase().contains(n)
            || item.category.to_ascii_lowercase().contains(n)
            || item.summary.to_ascii_lowercase().contains(n)
    });
    Ok(Json(resp))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/assertions/run",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = RunAssertionsRequest,
    responses((status = 200, description = "Pass/fail assertions including optional custom audit suite (failures sorted first)", body = AssertionsResponse))
))]
async fn run_assertions(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: String,
) -> Result<Json<AssertionsResponse>, HttpError> {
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
        let suite_id = val
            .get("suite_id")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToString::to_string);
        if let Some(sid) = suite_id {
            let suites = Arc::clone(&state.assertion_suites);
            let registry = Arc::clone(&state.registry);
            return blocking_json(&state, move |_svc| {
                principal.require(Capability::ReadOnly)?;
                let ds = registry.get(&id)?;
                let rev = registry.revision();
                let paths = suites.resolve_suite_paths(&id, &sid)?;
                evaluate_attached_suite_files(&ds, &paths, &nodes, rev)
            })
            .await;
        }
        let suite = val
            .get("suite")
            .filter(|v| !v.is_null())
            .cloned()
            .or_else(|| val.get("assertions").is_some().then_some(val));
        (suite, nodes)
    };
    blocking_json(&state, move |svc| {
        svc.run_assertions(&principal, &id, custom_suite.as_ref(), &scope_nodes)
    })
    .await
}

async fn list_assertion_suites(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<Vec<AttachedSuiteInfo>>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.assertion_suites.list_for_snapshot(&id)))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/relationships",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Rich network relationships sorted with down/degraded/mismatched first", body = RelationshipsResponse))
))]
async fn get_relationships(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(page): Query<PaginationQuery>,
) -> Result<Json<RelationshipsResponse>, HttpError> {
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

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/graph",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "VisualGraph projection (JSON, Mermaid, DOT, or SVG)"))
))]
async fn get_graph(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<GraphQuery>,
) -> Result<Response, HttpError> {
    principal.require(Capability::ReadOnly)?;
    let _ = state.registry.get(&id)?;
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
    let coi_hops = query.coi_hops.unwrap_or(2);
    let format_str = query.format.as_deref().unwrap_or("json");
    let revision = state.registry.revision();
    let etag = compute_graph_etag(
        revision,
        &id,
        lens.as_str(),
        group_by.as_str(),
        layout_mode.map_or("auto", |m| m.as_str()),
        query.include_mgmt,
        query.fold,
        query.expand_all,
        query.expand_cohort.as_deref().unwrap_or(""),
        query.node_regex.as_deref().unwrap_or(""),
        query.cohort_regex.as_deref().unwrap_or(""),
        &coi_nodes,
        coi_hops,
        query.condense_leaf_fans,
        query.compact,
        format_str,
    );

    if if_none_match_matches(&headers, &etag) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(val) = HeaderValue::from_str(&etag) {
            resp.headers_mut().insert(header::ETAG, val);
        }
        return Ok(resp);
    }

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
        coi_hops,
        max_elements: 300,
        condense_leaf_fans: query.condense_leaf_fans,
        ..GraphOptions::default()
    };
    let svc = state.service();
    let graph = run_blocking(move || svc.get_graph(&principal, &id, &opts)).await?;

    let mut response = match format_str {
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

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn compute_graph_etag(
    revision: u64,
    snapshot_id: &str,
    lens: &str,
    group_by: &str,
    layout_mode: &str,
    include_mgmt: bool,
    fold: bool,
    expand_all: bool,
    expand_cohort: &str,
    node_regex: &str,
    cohort_regex: &str,
    coi_nodes: &[String],
    coi_hops: usize,
    condense_leaf_fans: bool,
    compact: bool,
    format: &str,
) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    let feed_str = |h: &mut Sha256, s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    hasher.update(revision.to_le_bytes());
    feed_str(&mut hasher, snapshot_id);
    feed_str(&mut hasher, lens);
    feed_str(&mut hasher, group_by);
    feed_str(&mut hasher, layout_mode);
    hasher.update([
        u8::from(include_mgmt),
        u8::from(fold),
        u8::from(expand_all),
        u8::from(condense_leaf_fans),
        u8::from(compact),
    ]);
    feed_str(&mut hasher, expand_cohort);
    feed_str(&mut hasher, node_regex);
    feed_str(&mut hasher, cohort_regex);
    hasher.update((coi_nodes.len() as u64).to_le_bytes());
    for node in coi_nodes {
        feed_str(&mut hasher, node);
    }
    hasher.update((coi_hops as u64).to_le_bytes());
    feed_str(&mut hasher, format);

    let digest = hasher.finalize();
    let hi = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let lo = u64::from_be_bytes([
        digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
        digest[15],
    ]);
    format!("\"g-{hi:016x}{lo:016x}\"")
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed == "*" {
        return true;
    }
    let norm = etag.strip_prefix("W/").unwrap_or(etag);
    trimmed.split(',').any(|candidate| {
        let c = candidate.trim();
        let c_norm = c.strip_prefix("W/").unwrap_or(c);
        c_norm == norm
    })
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/health",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Fleet Health Dashboard aggregate", body = FleetHealthResponse))
))]
async fn fleet_health(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<FleetHealthResponse>, HttpError> {
    blocking_json(&state, move |svc| svc.fleet_health(&principal, &id)).await
}

async fn start_fleet_scan(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, kind_raw)): Path<(String, String)>,
) -> Result<Json<crate::streaming::ScanJobSnapshot>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    let kind = crate::streaming::FleetScanKind::parse(&kind_raw)?;
    let ds = state.registry.get(&id)?;
    let rev = state.registry.revision();
    let job = state
        .scans
        .start_scan(Arc::clone(&state.registry), ds, id, kind, rev);
    Ok(Json(job))
}

async fn get_fleet_scan(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, job_id)): Path<(String, String)>,
) -> Result<Json<crate::streaming::ScanJobSnapshot>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.scans.get_job(&id, &job_id)?))
}

async fn cancel_fleet_scan(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, job_id)): Path<(String, String)>,
) -> Result<Json<crate::streaming::ScanJobSnapshot>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.scans.cancel_job(&id, &job_id)?))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/inventory",
    params(("id" = String, Path, description = "Snapshot ID")),
    responses((status = 200, description = "Effective device platform/site/role inventory", body = DeviceInventory))
))]
async fn get_snapshot_inventory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<Json<DeviceInventory>, HttpError> {
    let registry = Arc::clone(&state.registry);
    blocking_json(&state, move |_svc| {
        principal.require(Capability::ReadOnly)?;
        let ds = registry.get(&id)?;
        Ok(ds.export_inventory())
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/inventory/build",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = BuildInventoryRequest,
    responses((status = 200, description = "Auto-constructed best-fit device inventory", body = InventoryBuildResponse))
))]
async fn build_snapshot_inventory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    body: Option<Json<BuildInventoryRequest>>,
) -> Result<Json<InventoryBuildResponse>, HttpError> {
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

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/snapshots/{id}/stages",
    params(("id" = String, Path, description = "Snapshot ID")),
    request_body = CreateStageRequest,
    responses((status = 201, description = "Ephemeral what-if stage created", body = StageCreatedResponse))
))]
async fn create_stage(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Json(req): Json<CreateStageRequest>,
) -> Result<(StatusCode, Json<StageCreatedResponse>), HttpError> {
    let created = blocking_json(&state, move |svc| svc.create_stage(&principal, &id, &req)).await?;
    Ok((StatusCode::CREATED, created))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/stages/{stage_id}/diff",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("stage_id" = String, Path, description = "Stage ID")
    ),
    responses((status = 200, description = "Differential reachability report", body = StageDiffResponse))
))]
async fn stage_diff(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, stage_id)): Path<(String, String)>,
) -> Result<Json<StageDiffResponse>, HttpError> {
    blocking_json(&state, move |svc| {
        svc.stage_diff_reachability(&principal, &id, &stage_id)
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/stages/{stage_id}/remediation",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("stage_id" = String, Path, description = "Stage ID")
    ),
    responses((status = 200, description = "Minimal vendor CLI remediation & rollback", body = StageRemediationResponse))
))]
async fn stage_remediation(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, stage_id)): Path<(String, String)>,
) -> Result<Json<StageRemediationResponse>, HttpError> {
    blocking_json(&state, move |svc| {
        svc.stage_remediation(&principal, &id, &stage_id)
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    delete,
    path = "/api/v1/snapshots/{id}/stages/{stage_id}",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("stage_id" = String, Path, description = "Stage ID")
    ),
    responses((status = 204, description = "Stage deleted"))
))]
async fn delete_stage(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path((id, stage_id)): Path<(String, String)>,
) -> Result<StatusCode, HttpError> {
    state.service().delete_stage(&principal, &id, &stage_id)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Default, Deserialize)]
struct ResidualBundleQuery {
    #[serde(default)]
    top_n: Option<usize>,
    #[serde(default)]
    platform: Option<String>,
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/snapshots/{id}/diagnostics/residual-bundle",
    params(
        ("id" = String, Path, description = "Snapshot ID"),
        ("top_n" = Option<usize>, Query, description = "Maximum number of Pareto-ranked residual clusters to return (default: 25)"),
        ("platform" = Option<String>, Query, description = "Optional platform filter (e.g. CISCO_IOS, ARISTA_EOS)")
    ),
    responses((status = 200, description = "Privacy-safe structural residual & diagnostic agent bundle"))
))]
async fn get_snapshot_residual_bundle(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Path(id): Path<String>,
    Query(query): Query<ResidualBundleQuery>,
) -> Result<Json<serde_json::Value>, HttpError> {
    blocking_json(&state, move |svc| {
        to_json_val(&svc.residual_agent_bundle(
            &principal,
            &id,
            query.top_n,
            query.platform.as_deref(),
        )?)
    })
    .await
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/diagnostics/client",
    request_body = ClientDiagnosticRequest,
    responses((status = 200, description = "Sanitized browser diagnostic beacon accepted", body = ClientDiagnosticResponse))
))]
async fn record_client_diagnostic(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<ClientDiagnosticRequest>,
) -> Result<Json<ClientDiagnosticResponse>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.diagnostics.record_client(&req)))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/diagnostics/bundle",
    responses((status = 200, description = "Deduplicated Pareto-ranked JSON + Markdown agent diagnostics bundle", body = AgentDiagnosticsBundle))
))]
async fn get_diagnostics_bundle(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<AgentDiagnosticsBundle>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.diagnostics.agent_bundle()))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/diagnostics/clear",
    responses((status = 200, description = "Diagnostics ring buffer cleared", body = ClearDiagnosticsResponse))
))]
async fn clear_diagnostics(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<ClearDiagnosticsResponse>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.diagnostics.clear()))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    get,
    path = "/api/v1/diagnostics/memory",
    responses((status = 200, description = "Live process RSS and bounded server cache telemetry", body = MemoryDiagnosticsResponse))
))]
async fn get_diagnostics_memory(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<MemoryDiagnosticsResponse>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.registry.memory_diagnostics()))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/diagnostics/trim-caches",
    responses((status = 200, description = "Derived server and per-dataset caches dropped on demand", body = TrimCachesResponse))
))]
async fn trim_diagnostics_caches(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
) -> Result<Json<TrimCachesResponse>, HttpError> {
    principal.require(Capability::ReadOnly)?;
    Ok(Json(state.registry.trim_caches()))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/credentials/redact",
    request_body = RedactRequest,
    responses(
        (status = 200, description = "Configuration credentials redacted", body = RedactResponse),
        (status = 400, description = "Invalid platform or request", body = ErrorBody),
        (status = 403, description = "Keyed HMAC mode requires a configured keyring", body = ErrorBody),
    )
))]
async fn post_credentials_redact(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<RedactRequest>,
) -> Result<Json<RedactResponse>, HttpError> {
    let resp = redact_credentials(&state.credentials, &principal, &req)?;
    Ok(Json(resp))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/credentials/scan",
    request_body = ScanCredentialsRequest,
    responses(
        (status = 200, description = "Raw-secret and deployability scan report", body = ScanCredentialsResponse),
        (status = 400, description = "Invalid platform or request", body = ErrorBody),
    )
))]
async fn post_credentials_scan(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<ScanCredentialsRequest>,
) -> Result<Json<ScanCredentialsResponse>, HttpError> {
    let resp = scan_credentials(&state.credentials, &principal, &req)?;
    Ok(Json(resp))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/credentials/encrypt",
    request_body = EncryptCredentialsRequest,
    responses(
        (status = 200, description = "Configuration credentials encrypted into $HC_ENC$ tokens", body = EncryptCredentialsResponse),
        (status = 400, description = "Invalid platform or request", body = ErrorBody),
        (status = 403, description = "Disabled in read-only mode or when no keyring is configured", body = ErrorBody),
    )
))]
async fn post_credentials_encrypt(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<EncryptCredentialsRequest>,
) -> Result<Json<EncryptCredentialsResponse>, HttpError> {
    let resp = encrypt_credentials(&state.credentials, &principal, &req)?;
    Ok(Json(resp))
}

#[cfg_attr(feature = "openapi", utoipa::path(
    post,
    path = "/api/v1/credentials/decrypt",
    request_body = DecryptCredentialsRequest,
    responses(
        (status = 200, description = "Authenticated decryption of $HC_ENC$ tokens", body = DecryptCredentialsResponse),
        (status = 400, description = "Tampered ciphertext, unknown key version, or malformed token", body = ErrorBody),
        (status = 403, description = "Requires Admin capability and configured keyring", body = ErrorBody),
    )
))]
async fn post_credentials_decrypt(
    State(state): State<Arc<AppState>>,
    Extension(principal): Extension<Principal>,
    Json(req): Json<DecryptCredentialsRequest>,
) -> Result<Json<DecryptCredentialsResponse>, HttpError> {
    let resp = decrypt_credentials(&state.credentials, &principal, &req)?;
    Ok(Json(resp))
}
