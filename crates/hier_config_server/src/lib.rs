//! Pure-Rust Axum REST/OpenAPI 3.1, SSE, streaming scan, diagnostics, auth,
//! and MCP server shell backed by [`hier_config_runtime`].

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::assert_is_empty))]

pub mod auth;
pub mod cli;
pub mod compliance_api;
pub mod diagnostics;
pub mod error;
pub mod http;
pub mod mcp;
pub mod prune_api;
pub mod registry;
pub mod segmentation_api;
pub mod service;
pub mod streaming;

pub use auth::{AuthConfig, AuthMode, authenticate_headers, hash_bearer_token, validate_bind_addr};
pub use cli::{AuthModeArg, ServerCli, ServerCommand, run_cli_binary};
pub use compliance_api::{
    ComplianceAnalyzeRequest, ComplianceAnalyzeResponse, TagConfinementContractDto,
    analyze_compliance,
};
pub use diagnostics::{
    AgentDiagnosticsBundle, CacheCounts, CacheLimits, ClearDiagnosticsResponse,
    ClientDiagnosticRequest, ClientDiagnosticResponse, DEFAULT_CLIENT_RATE_LIMIT_PER_MIN,
    DEFAULT_RING_CAPACITY, DEFAULT_SLOW_REQUEST_MS, DiagnosticCategory, DiagnosticEvent,
    DiagnosticGroup, DiagnosticLevel, DiagnosticsConfig, DiagnosticsSink,
    MemoryDiagnosticsResponse, TrimCachesResponse, bytes_to_mib, compute_fingerprint,
    default_diag_log_path, read_process_rss_bytes, redact_json_value, redact_text,
};
pub use error::{HttpError, server_error_into_response, server_error_status_code};
#[cfg(feature = "openapi")]
pub use http::ApiDoc;
pub use http::{LoadDirectoryRequest, build_router, build_router_with_ui};
pub use mcp::{JsonRpcRequest, JsonRpcResponse, handle_mcp_request, run_mcp_stdio};
pub use prune_api::{
    SafePruneRequest, parse_safe_prune_options, post_safe_prune, run_safe_prune_for_snapshot,
};
pub use registry::{
    AppState, DEFAULT_STAGE_TTL, MAX_ASSERTIONS_CACHE_ENTRIES, MAX_DEVICE_MODEL_CACHE_ENTRIES,
    MAX_FLEET_HEALTH_CACHE_ENTRIES, MAX_GRAPH_CACHE_ENTRIES, MAX_RELATIONSHIPS_CACHE_ENTRIES,
    MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES, ModelEvent, SnapshotRegistry, StageSession,
};
pub use segmentation_api::{
    SegmentationApiRequest, SegmentationApiResponse, compliance_overlay, post_segmentation,
    run_segmentation_for_snapshot,
};
pub use service::{
    ApplicationService, AuditSuiteResponse, CreateStageRequest, DeviceModelResponse,
    DeviceRemediationDto, DeviceStructureUsage, FleetHealthResponse, ForkSnapshotRequest,
    LazySnapshotStatsDto, QuestionRequest, QuestionResponse, SnapshotSummary, StageCreatedResponse,
    StageDiffResponse, StageRemediationResponse, TraceReportDto, TraceRequest,
    TranslateDeviceRequest, TranslateDeviceResponse, parse_group_by_param, parse_layout_mode_param,
    parse_lens_param,
};
pub use streaming::{FleetScanKind, STREAMING_BATCH_SIZE, ScanJobSnapshot, StreamingScanManager};
