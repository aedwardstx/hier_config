//! Pure-Rust service core, pluggable auth, dataset loaders (`examples/` and
//! declarative JSON scenarios), REST/OpenAPI 3.1, SSE, SARIF v2.1.0, and MCP.

#![forbid(unsafe_code)]

pub mod assertions;
pub mod auth;
pub mod cli;
pub mod compliance_api;
pub mod config;
pub mod credentials;
pub mod datasets;
pub mod diagnostics;
pub mod error;
pub mod http;
pub mod inventory;
pub mod mcp;
pub mod neutral_query;
pub mod prune_api;
pub mod questions;
pub mod reachability;
pub mod registry;
pub mod relationships;
pub mod sandbox;
pub mod sarif;
pub mod service;
pub mod skeleton;
pub mod streaming;

pub use assertions::{
    AssertionBlameLocation, AssertionFailureDiagnosis, AssertionItem, AssertionRuleDto,
    AssertionWitnessDto, AssertionsResponse, CANONICAL_ASSERTION_PILLARS, CANONICAL_PERSONA_TAGS,
    CANONICAL_TECHNICAL_TAGS, ConfigCitationDto, RunAssertionsRequest, ZeroRowStageDiagnosis,
    canonicalize_category_and_tags, format_assertion_pillar_label, format_assertion_tag_label,
};
pub use auth::{
    AuthConfig, AuthMode, Capability, Principal, authenticate_headers, hash_bearer_token,
    validate_bind_addr,
};
pub use cli::{AuthModeArg, ServerCli, ServerCommand, run_cli_binary};
pub use compliance_api::{
    ComplianceAnalyzeRequest, ComplianceAnalyzeResponse, TagConfinementContractDto,
    analyze_compliance,
};
pub use config::{
    AssertionSuiteCatalog, AttachedSuiteInfo, GlobalAssertionsConfig, ServerConfigFile,
    ServerOptionsConfig, SourceConfigEntry, SourceKind,
};
pub use credentials::{
    DecryptCredentialsRequest, DecryptCredentialsResponse, EncryptCredentialsRequest,
    EncryptCredentialsResponse, PlaceholderMatchDto, RedactMode, RedactRequest, RedactResponse,
    ScanCredentialsRequest, ScanCredentialsResponse, SecretFindingDto, decrypt_credentials,
    encrypt_credentials, redact_credentials, scan_credentials,
};
pub use datasets::{
    DatasetCatalogEntry, DatasetKind, DeviceGraphSummary, LoadedDataset,
    MAX_HYDRATED_DEVICES_CACHE_ENTRIES, NetworkHolder, PresetQuery, ScenarioCheckRecord,
    build_inventory_for_dir, configured_hydrated_cache_max_bytes, discover_examples,
    discover_repo_dirs, discover_scenarios, load_config_dir, load_config_dir_with_budget,
    load_config_dir_with_inventory, load_example_dir, load_repo_subdir,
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
#[cfg(feature = "openapi")]
pub use http::ApiDoc;
pub use http::{LoadDirectoryRequest, build_router, build_router_with_ui};
pub use inventory::{
    BuildInventoryRequest, DEFAULT_INVENTORY_FILENAME, DeviceInventory, InventoryBuildResponse,
    InventoryDeviceEntry, InventoryRule, ResolvedInventoryMatch, classify_device_for_inventory,
    glob_matches_ci, parse_inventory_platform, platform_canonical_name,
};
pub use mcp::{JsonRpcRequest, JsonRpcResponse, handle_mcp_request, run_mcp_stdio};
pub use neutral_query::{
    MAX_NEUTRAL_QUERY_ROWS, NeutralDistinctAccumulator, NeutralPathPlan, PathSegment, ValueFilter,
    is_secret_key, parse_neutral_path,
};
pub use prune_api::{
    SafePruneRequest, parse_safe_prune_options, post_safe_prune, run_safe_prune_for_snapshot,
};
pub use questions::{SUPPORTED_QUESTIONS, expand_node_patterns};
pub use reachability::{
    CohortMatrixCellDto, DualStackSummaryDto, HeaderCubeSummaryDto, ReachabilityAnalyzeRequest,
    ReachabilityAnalyzeResponse, ReachabilityPathConstraintsDto, ReachabilityWhatIfDto,
    ResolveEndpointRequest, ResolveEndpointResponse, ResolvedEndpointAnchor, RichTraceBranchDto,
    RichTraceHopDto, SessionCheckReportDto, SessionChecklistRowDto, WhatIfDiffDto,
    analyze_reachability, enrich_trace_branch, enrich_trace_hops, resolve_endpoint_spec,
};
pub use registry::{
    AppState, DEFAULT_STAGE_TTL, MAX_ASSERTIONS_CACHE_ENTRIES, MAX_DEVICE_MODEL_CACHE_ENTRIES,
    MAX_FLEET_HEALTH_CACHE_ENTRIES, MAX_GRAPH_CACHE_ENTRIES, MAX_RELATIONSHIPS_CACHE_ENTRIES,
    MAX_SCOPED_TOPOLOGY_CACHE_ENTRIES, ModelEvent, SnapshotRegistry, StageSession,
};
pub use relationships::{RelationshipDetail, RelationshipSecurityDto, RelationshipsResponse};
pub use sandbox::{resolve_allowed_directory, resolve_sandboxed_path};
pub use sarif::audit_report_to_sarif;
pub use service::{
    ApplicationService, AuditSuiteResponse, CreateStageRequest, DeviceModelResponse,
    DeviceRemediationDto, DeviceStructureUsage, FleetHealthResponse, FlowChangeDto,
    LazySnapshotStatsDto, QuestionRequest, QuestionResponse, SnapshotSummary, StageCreatedResponse,
    StageDiffResponse, StageRemediationResponse, TraceReportDto, TraceRequest,
    TranslateDeviceRequest, TranslateDeviceResponse, parse_group_by_param, parse_layout_mode_param,
    parse_lens_param,
};
pub use skeleton::{DeviceRoutingSkeleton, FleetRoutingSkeleton};
pub use streaming::{FleetScanKind, STREAMING_BATCH_SIZE, ScanJobSnapshot, StreamingScanManager};
