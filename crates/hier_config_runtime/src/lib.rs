//! Transport-agnostic sync runtime for `hier_config`: datasets, verification
//! questions, reachability analysis, policy assertions, credential hygiene,
//! inventory resolution, neutral queries, path sandboxing, and SARIF export.

#![forbid(unsafe_code)]

pub mod assertions;
pub mod cache;
pub mod config;
pub mod credentials;
pub mod datasets;
pub mod error;
pub mod inventory;
pub mod neutral_query;
pub mod principal;
pub mod questions;
pub mod reachability;
pub mod relationships;
pub mod sandbox;
pub mod sarif;

pub use assertions::{
    AssertionBlameLocation, AssertionFailureDiagnosis, AssertionItem, AssertionRuleDto,
    AssertionWitnessDto, AssertionsResponse, CANONICAL_ASSERTION_PILLARS, CANONICAL_PERSONA_TAGS,
    CANONICAL_TECHNICAL_TAGS, ConfigCitationDto, RunAssertionsRequest, ZeroRowStageDiagnosis,
    canonicalize_category_and_tags, format_assertion_pillar_label, format_assertion_tag_label,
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
    DatasetCatalogEntry, DatasetKind, LoadedDataset, MAX_HYDRATED_DEVICES_CACHE_ENTRIES,
    NetworkHolder, PresetQuery, ScenarioCheckRecord, build_inventory_for_dir,
    configured_hydrated_cache_max_bytes, discover_examples, discover_repo_dirs, discover_scenarios,
    load_config_dir, load_config_dir_with_budget, load_config_dir_with_inventory, load_example_dir,
    load_repo_subdir, load_repo_subdir_with_inventory, load_scenario_by_stem, load_scenario_file,
    load_snapshot_dir,
};
pub use error::{ErrorBody, ServerError};
pub use inventory::{
    BuildInventoryRequest, DEFAULT_INVENTORY_FILENAME, DeviceInventory, InventoryBuildResponse,
    InventoryDeviceEntry, InventoryRule, ResolvedInventoryMatch, classify_device_for_inventory,
    glob_matches_ci, parse_inventory_platform, platform_canonical_name,
};
pub use neutral_query::{
    MAX_NEUTRAL_QUERY_ROWS, NeutralDistinctAccumulator, NeutralPathPlan, PathSegment, ValueFilter,
    is_secret_key, parse_neutral_path,
};
pub use principal::{Capability, Principal};
pub use questions::{
    SUPPORTED_QUESTIONS, dispatch_question_differential, expand_node_patterns, parse_exclusions,
};
pub use reachability::{
    CohortMatrixCellDto, DualStackSummaryDto, FlowChangeDto, HeaderCubeSummaryDto, NoStages,
    ReachabilityAnalyzeRequest, ReachabilityAnalyzeResponse, ReachabilityPathConstraintsDto,
    ReachabilityWhatIfDto, ResolveEndpointRequest, ResolveEndpointResponse, ResolvedEndpointAnchor,
    RichTraceBranchDto, RichTraceHopDto, SessionCheckReportDto, SessionChecklistRowDto,
    StageLookup, StagedOverlay, WhatIfDiffDto, analyze_reachability, enrich_trace_branch,
    enrich_trace_hops, resolve_endpoint_spec,
};
pub use relationships::{RelationshipDetail, RelationshipSecurityDto, RelationshipsResponse};
pub use sandbox::{resolve_allowed_directory, resolve_sandboxed_path};
pub use sarif::audit_report_to_sarif;

/// Streaming batch size (number of devices hydrated simultaneously per chunk).
pub const STREAMING_BATCH_SIZE: usize = 64;
