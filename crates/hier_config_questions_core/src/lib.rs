//! Core question engine, tabular [`AnswerTable`] outputs, composable
//! [`Assertion`] evaluators, provenance citations, routing skeleton, sidecar
//! index, and specifier resolution for `hier_config`.

#![forbid(unsafe_code)]

#[macro_use]
#[doc(hidden)]
pub mod dsl;
#[doc(hidden)]
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_support;

pub mod answer;
pub mod assertions;
pub mod batfish_questions;
pub mod cache;
pub mod citations;
pub mod discovery;
pub mod eigrp_rip;
pub mod index_sidecar;
pub mod questions;
pub mod sandbox;
pub mod skeleton;
pub mod specifiers;
pub mod unknowns;

pub use answer::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, ColumnRole, KeyPresence,
    TableDiffOptions, diff_tables,
};
pub use assertions::{
    Assertion, AssertionResult, assert_all_flows_accepted, assert_all_flows_succeeded,
    assert_bidirectional_success, assert_disposition_equals, assert_disposition_in,
    assert_no_disposition_in, assert_no_flows_accepted, assert_no_flows_succeeded,
    assert_no_shadowed_filter_lines, assert_row_count, assert_zero_undefined_references,
};
pub use batfish_questions::{
    BgpRibQuestion, DifferentialRoutesQuestion, IpOwnersQuestion, LpmRoutesQuestion,
    RoutePolicyDirection, TestRoutePoliciesQuestion, UniqueIpAssignmentsQuestion,
};
pub use citations::{
    CitationKind, ConfigCitation, bgp_pair_tie_break_reason, citation_to_answer_value,
    citations_for_trace, citations_for_trace_hop, compute_bgp_winning_reason,
    compute_rib_winning_reason, device_raw_source, resolve_device_neutral_citations,
    resolve_route_citation, resolve_stanza_citation, resolve_stanza_in_text,
};
pub use eigrp_rip::EigrpEdgesQuestion;
pub use index_sidecar::{
    DEFAULT_INDEX_FILENAME, DeviceIndexRecord, GitDelta, HierIndexSidecar, INDEX_HEADER_BYTES,
    INDEX_MAGIC, INDEX_SCHEMA_VERSION, INDEX_TRAILER_BYTES, IndexError, IndexLoadOutcome,
    IndexSourceKind, IndexWarning, IndexWritePolicy, MAX_INDEX_DEVICES, MAX_INDEX_FILE_BYTES,
    blake3_file, cache_index_path, codec_fingerprint, git_changed_paths_since, git_diff_tree_paths,
    git_head_oid, git_status_dirty_paths, inventory_blake3_prefix, load_sidecar_with_recovery,
};
pub use questions::{
    BidirectionalTrace, BidirectionalTracerouteQuestion, DifferentialReachabilityQuestion,
    EdgeType, EdgesQuestion, FilterLineReachabilityQuestion, HeaderConstraint,
    InterfacePropertiesQuestion, IpVersion, QuestionError, ReachabilityQuestion, RoutesQuestion,
    SearchFiltersQuestion, TestFiltersQuestion, TracerouteQuestion, UndefinedReferencesQuestion,
    UnusedStructuresQuestion, disposition_name,
};
pub use skeleton::{
    CohortEdgeSummary, DEFAULT_JACCARD_MERGE_THRESHOLD, DEFAULT_MAX_MERGED_CONE_DEVICES,
    DemandBatchPlanner, DeviceGraphSummary, DeviceRoutingSkeleton, FleetRoutingSkeleton, PROTO_BGP,
    PROTO_L1, PROTO_L2, PROTO_L3, PROTO_TUNNEL, PROTO_VXLAN, PlannedDemandBatch, QuestionDemand,
    plan_demand_batches, scan_config_text_skeleton, skeleton_from_neutral,
};
pub use specifiers::{
    ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, ResolvedLocation, SpecifierExpr, parse_specifier,
    resolve_interfaces, resolve_locations, resolve_nodes,
};
pub use unknowns::{
    EpistemicVerdict, FleetUnknownsSummaryQuestion, RankedUnknown, ResidualCategory,
    ResidualImpact, UnknownEntry, UnknownsLedger, UnknownsLedgerQuestion,
    classify_residual_lineage, epistemic_verdict_for_devices, epistemic_verdict_for_traces,
};
