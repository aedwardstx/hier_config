//! Pure-Rust service core, pluggable auth, dataset loaders (`examples/` and
//! declarative JSON scenarios), REST/OpenAPI 3.1, SSE, SARIF v2.1.0, and MCP.

#![forbid(unsafe_code)]

pub mod assertions;
pub mod auth;
pub mod cli;
pub mod datasets;
pub mod diagnostics;
pub mod error;
pub mod http;
pub mod inventory;
pub mod mcp;
pub mod questions;
pub mod registry;
pub mod relationships;
pub mod sandbox;
pub mod sarif;
pub mod service;

pub use assertions::{AssertionItem, AssertionsResponse, RunAssertionsRequest};
pub use auth::{
    AuthConfig, AuthMode, Capability, Principal, authenticate_headers, hash_bearer_token,
    validate_bind_addr,
};
pub use cli::{AuthModeArg, ServerCli, ServerCommand};
pub use datasets::{
    DatasetCatalogEntry, DatasetKind, DeviceGraphSummary, LoadedDataset,
    MAX_HYDRATED_DEVICES_CACHE_ENTRIES, NetworkHolder, PresetQuery, ScenarioCheckRecord,
    build_inventory_for_dir, discover_examples, discover_repo_dirs, discover_scenarios,
    load_config_dir, load_config_dir_with_inventory, load_example_dir, load_repo_subdir,
    load_repo_subdir_with_inventory, load_scenario_by_stem, load_scenario_file, load_snapshot_dir,
};
pub use diagnostics::{
    AgentDiagnosticsBundle, CacheCounts, CacheLimits, ClearDiagnosticsResponse,
    ClientDiagnosticRequest, ClientDiagnosticResponse, DEFAULT_CLIENT_RATE_LIMIT_PER_MIN,
    DEFAULT_RING_CAPACITY, DEFAULT_SLOW_REQUEST_MS, DiagnosticCategory, DiagnosticEvent,
    DiagnosticGroup, DiagnosticLevel, DiagnosticsConfig, DiagnosticsSink,
    MemoryDiagnosticsResponse, TrimCachesResponse, bytes_to_mib, compute_fingerprint,
    default_diag_log_path, read_process_rss_bytes, redact_json_value, redact_text,
};
pub use error::{ErrorBody, ServerError};
pub use http::{ApiDoc, LoadDirectoryRequest, build_router, build_router_with_ui};
pub use inventory::{
    BuildInventoryRequest, DEFAULT_INVENTORY_FILENAME, DeviceInventory, InventoryBuildResponse,
    InventoryDeviceEntry, InventoryRule, ResolvedInventoryMatch, classify_device_for_inventory,
    glob_matches_ci, parse_inventory_platform, platform_canonical_name,
};
pub use mcp::{JsonRpcRequest, JsonRpcResponse, handle_mcp_request, run_mcp_stdio};
pub use questions::{SUPPORTED_QUESTIONS, expand_node_patterns};
pub use registry::{
    AppState, DEFAULT_STAGE_TTL, MAX_DEVICE_MODEL_CACHE_ENTRIES, MAX_GRAPH_CACHE_ENTRIES,
    MAX_RELATIONSHIPS_CACHE_ENTRIES, MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES, ModelEvent,
    SnapshotRegistry, StageSession,
};
pub use relationships::{RelationshipDetail, RelationshipSecurityDto, RelationshipsResponse};
pub use sandbox::{resolve_allowed_directory, resolve_sandboxed_path};
pub use sarif::audit_report_to_sarif;
pub use service::{
    ApplicationService, AuditSuiteResponse, CreateStageRequest, DeviceModelResponse,
    DeviceRemediationDto, FleetHealthResponse, FlowChangeDto, LazySnapshotStatsDto,
    QuestionRequest, QuestionResponse, SnapshotSummary, StageCreatedResponse, StageDiffResponse,
    StageRemediationResponse, TraceReportDto, TraceRequest, TranslateDeviceRequest,
    TranslateDeviceResponse, parse_group_by_param, parse_layout_mode_param, parse_lens_param,
};
