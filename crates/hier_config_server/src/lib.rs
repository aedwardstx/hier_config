//! Pure-Rust service core, pluggable auth, dataset loaders (`examples/` and
//! declarative JSON scenarios), REST/OpenAPI 3.1, SSE, SARIF v2.1.0, and MCP.

#![forbid(unsafe_code)]

pub mod auth;
pub mod cli;
pub mod datasets;
pub mod error;
pub mod http;
pub mod mcp;
pub mod registry;
pub mod sandbox;
pub mod sarif;
pub mod service;

pub use auth::{
    AuthConfig, AuthMode, Capability, Principal, authenticate_headers, hash_bearer_token,
    validate_bind_addr,
};
pub use cli::{AuthModeArg, ServerCli, ServerCommand};
pub use datasets::{
    DatasetCatalogEntry, DatasetKind, LoadedDataset, NetworkHolder, PresetQuery, discover_examples,
    discover_scenarios, load_example_dir, load_scenario_by_stem, load_scenario_file,
    load_snapshot_dir,
};
pub use error::{ErrorBody, ServerError};
pub use http::{ApiDoc, build_router, build_router_with_ui};
pub use mcp::{JsonRpcRequest, JsonRpcResponse, handle_mcp_request, run_mcp_stdio};
pub use registry::{AppState, DEFAULT_STAGE_TTL, ModelEvent, SnapshotRegistry, StageSession};
pub use sandbox::resolve_sandboxed_path;
pub use sarif::audit_report_to_sarif;
pub use service::{
    ApplicationService, AuditSuiteResponse, CreateStageRequest, DeviceModelResponse,
    DeviceRemediationDto, FleetHealthResponse, FlowChangeDto, LazySnapshotStatsDto,
    QuestionRequest, QuestionResponse, SUPPORTED_QUESTIONS, SnapshotSummary, StageCreatedResponse,
    StageDiffResponse, StageRemediationResponse, TraceReportDto, TraceRequest,
    TranslateDeviceRequest, TranslateDeviceResponse, parse_lens_param,
};
