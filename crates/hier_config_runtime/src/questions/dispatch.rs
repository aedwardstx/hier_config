//! Question dispatch entrypoint, snapshot question router, and assertion/resiliency evaluation.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use hier_config_auditors::{
    ControlPlaneSecurityQuestion, CryptoComplianceProfile, CryptoPostureQuestion,
    DeviceServiceReachabilityQuestion, DhcpRelayReachabilityQuestion, RecoverySloPolicy,
    ResidualAgentBundleQuestion, ResiliencyProbeFlow, ResiliencyScannerQuestion, RouteLeakScenario,
    RouteLeakSimulationQuestion, SiteSymmetryQuestion,
};
use hier_config_compliance::SafePruneQuestion;
use hier_config_dataplane::evpn::{
    verify_vxlan_underlay_reachability, verify_vxlan_underlay_reachability_with_inner_mtu,
};
use hier_config_dataplane::{Dataplane, SlaEvaluator, StartLocation, TracerouteEngine};
use hier_config_forwarding::{L7FlowContext, MulticastPhase};
use hier_config_ir::DEFAULT_VRF;
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, BgpEdgesQuestion,
    BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion, BgpSessionCompatibilityQuestion,
    BgpSessionStatusQuestion, BidirectionalReachabilityQuestion, CompareFiltersQuestion,
    ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion, CompareSameNameQuestion,
    DefinedStructuresQuestion, DestinationReachabilityQuestion, DetectLoopsQuestion,
    EvpnL3VniPropertiesQuestion, EvpnMulticastSmetQuestion, EvpnRibQuestion,
    F5BigipVipConfigurationQuestion, FileParseStatusQuestion, FilterTableQuestion,
    FindMatchingFilterLinesQuestion, InitIssuesQuestion, InterfaceMtuQuestion, IpsecEdgesQuestion,
    IpsecSessionStatusQuestion, IsisEdgesQuestion, IsisProcessConfigQuestion,
    IsisSessionCompatibilityQuestion, Layer3EdgesQuestion, LinuxTcQosQuestion,
    LoopbackMultipathConsistencyQuestion, ManagementPostureQuestion, MlagPropertiesQuestion,
    MplsLfibQuestion, MplsTeTunnelsQuestion, MtuComparator, MulticastRpStatusQuestion,
    MulticastRpfAuditQuestion, MulticastTreeQuestion, MultipathConsistencyQuestion,
    MvpnPmsiStatusQuestion, NamedStructuresQuestion, NatRulesQuestion, NetworkAuditSuite,
    NfvChainsQuestion, NodePropertiesQuestion, OspfAreaConfigurationQuestion, OspfEdgesQuestion,
    OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion,
    OspfSessionCompatibilityQuestion, OutliersQuestion, ParseWarningQuestion, PbrPoliciesQuestion,
    PolicyPathQuestion, PrefixTracerQuestion, ReferencedStructuresQuestion, SdWanPathsQuestion,
    SearchRoutePoliciesQuestion, SnmpCommunityClientsQuestion, Srv6LocatorsQuestion,
    Srv6SidTableQuestion, Srv6TePoliciesQuestion, Srv6TiLfaBackupsQuestion, StpTopologyQuestion,
    SubnetMultipathConsistencyQuestion, SwitchedVlanPropertiesQuestion, TelemetryAndFlowQuestion,
    TiLfaBackupsQuestion, TransferBddValidationQuestion, UserProvidedLayer1EdgesQuestion,
    VendorExtensionsQuestion, ViConversionStatusQuestion, ViConversionWarningQuestion,
    ViModelQuestion, VirtualServersQuestion, VrrpHsrpPropertiesQuestion, VrrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion, ZonePoliciesQuestion,
};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, BgpRibQuestion,
    BidirectionalTracerouteQuestion, EdgeType, EdgesQuestion, EigrpEdgesQuestion,
    FilterLineReachabilityQuestion, FleetUnknownsSummaryQuestion, InterfacePropertiesQuestion,
    IpOwnersQuestion, LpmRoutesQuestion, ReachabilityQuestion, ResolveFilterSpecifierQuestion,
    ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutesQuestion, SearchFiltersQuestion, TestFiltersQuestion,
    TestRoutePoliciesQuestion, TracerouteQuestion, UndefinedReferencesQuestion,
    UniqueIpAssignmentsQuestion, UnknownsLedgerQuestion, UnusedStructuresQuestion,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_symbolic::{Flow, TcpFlags};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

use crate::datasets::LoadedDataset;
use crate::error::ServerError;

use super::catalog::{
    SUPPORTED_QUESTIONS, is_known_question_slug, is_node_local_snapshot_question,
    is_path_cone_question,
};
use super::inferred_tables::{
    build_adjacency_obstructions_table, build_evpn_esi_df_table, build_inferred_arp_nd_table,
    build_multicast_mfib_table, build_vrf_leaks_table,
};
use super::lazy::{
    collect_lazy_dst_and_ip_targets, execute_neutral_query, lazy_inventory_answer_table,
    try_stream_unscoped_large_fleet_question,
};
use super::params::{
    answer_cols, bad_req, default_audit_suite, expand_device_or_host_patterns,
    expand_node_patterns, param_bool, param_int, param_int_list, param_ip_list, param_str,
    param_str_list, param_str_or, parse_acl_action, parse_bgp_route_constraints,
    parse_finding_severity, parse_flow_from_params, parse_header_constraint, parse_param_or,
    parse_policy_eval_options, parse_proto_num, parse_route_policy_action,
    parse_route_policy_context, parse_route_policy_direction, parse_route_protocol,
    parse_start_location, parse_structure_kinds, rib_nodes_param,
};
use super::reachability::{execute_reachability_with_globbing, parse_start_locations_for_question};

/// Dispatches ANY supported verification question against `dataset` with full
/// `NodeSpecifier` glob expansion, demand-driven uncapped transit-cone hydration,
/// and connected-component streaming on multi-thousand-device lazy fleets.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] for unknown questions or invalid parameters.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn dispatch_question(
    dataset: &LoadedDataset,
    question: &str,
    req_nodes: &[String],
    params: &Value,
) -> Result<AnswerTable, ServerError> {
    const MAX_STREAMED_ROWS: usize = 2_000;
    let q = question.trim().to_ascii_lowercase();

    // Combine top-level `req.nodes` and `params.nodes` before touching full-fleet hydration.
    let raw_nodes = if req_nodes.is_empty() {
        param_str_list(params, "nodes")
    } else {
        req_nodes.to_vec()
    };

    if q == "neutral_query" {
        return execute_neutral_query(dataset, &raw_nodes, params);
    }

    if !is_known_question_slug(&q) {
        return Err(ServerError::BadRequest(format!(
            "unsupported question '{q}'; supported: {}",
            SUPPORTED_QUESTIONS.join(", ")
        )));
    }

    if super::segmentation::is_segmentation_question(&q) {
        let snapshot = dataset.snapshot()?;
        return super::segmentation::dispatch_segmentation_question(&q, &snapshot, params);
    }

    let mut scope_candidates = raw_nodes;
    if scope_candidates.is_empty() {
        for key in ["node", "start_node", "start"] {
            if let Some(n) = param_str(params, key).filter(|s| !s.trim().is_empty()) {
                scope_candidates.push(n.to_string());
            }
        }
        scope_candidates.extend(param_str_list(params, "src_nodes"));
    }

    if dataset.is_large_lazy_fleet() {
        let (dst_seeds, target_ips) = collect_lazy_dst_and_ip_targets(dataset, params);
        if scope_candidates.is_empty() && dst_seeds.is_empty() && target_ips.is_empty() {
            if let Some(tbl) = lazy_inventory_answer_table(dataset, &q) {
                return Ok(tbl);
            }
            if let Some(tbl) = try_stream_unscoped_large_fleet_question(dataset, &q, params)? {
                return Ok(tbl);
            }
            if q == "filter_table" {
                let source_q = param_str(params, "source_question").unwrap_or("node_properties");
                let source_table = dispatch_question(dataset, source_q, req_nodes, &Value::Null)?;
                return with_opts!(
                    FilterTableQuestion::new(),
                    nonempty with_columns(param_str_list(params, "columns")),
                    some with_filter(param_str_or(params, "filter", "filter_expr"))
                )
                .execute(&source_table)
                .map_err(bad_req);
            }

            // Stream across connected-component / site-cohort batches using ephemeral snapshots
            // so unscoped dataplane questions never refuse due to fleet size and never bloat RAM,
            // bounded to `MAX_SYNC_UNSCOPED_BATCHES` batches so interactive HTTP queries return promptly.
            let max_sync_unscoped_batches = 8_usize;
            let limit = param_int::<usize>(params, "limit")
                .filter(|&l| l > 0)
                .map_or(MAX_STREAMED_ROWS, |l| l.min(MAX_STREAMED_ROWS));
            let batches = dataset.partition_lazy_connected_batches(None, 64);
            let mut columns: Option<Vec<AnswerColumn>> = None;
            let mut merged_rows: Vec<AnswerRow> = Vec::new();
            for batch in batches.into_iter().take(max_sync_unscoped_batches) {
                if merged_rows.len() >= limit {
                    break;
                }
                let batch_snap = Arc::new(dataset.build_ephemeral_snapshot(&batch)?);
                let batch_tbl = dispatch_question_on_snapshot(
                    dataset,
                    &q,
                    req_nodes,
                    params,
                    &batch_snap,
                    true,
                )?;
                if columns.is_none() && !batch_tbl.columns().is_empty() {
                    columns = Some(batch_tbl.columns().to_vec());
                }
                for row in batch_tbl.rows() {
                    if merged_rows.len() >= limit {
                        break;
                    }
                    merged_rows.push(row.clone());
                }
            }
            return Ok(AnswerTable::new(&q, columns.unwrap_or_default()).with_rows(merged_rows));
        }

        let mut src_seeds = dataset.match_device_names(&scope_candidates);
        if src_seeds.is_empty() {
            for cand in &scope_candidates {
                src_seeds.extend(dataset.resolve_lazy_ip_or_prefix_seeds(cand));
            }
        }
        if src_seeds.is_empty()
            && !scope_candidates.is_empty()
            && dst_seeds.is_empty()
            && target_ips.is_empty()
        {
            return Ok(AnswerTable::new(&q, Vec::new()));
        }

        let scoped_devices =
            if is_path_cone_question(&q) || !dst_seeds.is_empty() || !target_ips.is_empty() {
                let mut cone: BTreeSet<String> = dataset
                    .expand_transit_cone(&src_seeds, &dst_seeds, &target_ips)
                    .into_iter()
                    .collect();
                let mut waypoint_raw = param_str_list(params, "required_transit_nodes");
                waypoint_raw.extend(param_str_list(params, "required_transit"));
                if let Some(pc_obj) = params.get("path_constraints").filter(|v| v.is_object()) {
                    waypoint_raw.extend(param_str_list(pc_obj, "required_transit_nodes"));
                }
                for wp in dataset.match_device_names(&waypoint_raw) {
                    cone.insert(wp);
                }
                cone.into_iter().collect()
            } else if is_node_local_snapshot_question(&q) {
                src_seeds
            } else {
                dataset.expand_lazy_neighborhood_uncapped(&src_seeds, 1)
            };

        if scoped_devices.is_empty() {
            return Ok(AnswerTable::new(&q, Vec::new()));
        }
        let max_single_scoped_devices = 96_usize;
        let max_scoped_stream_batches = 8_usize;
        if scoped_devices.len() > max_single_scoped_devices && !is_path_cone_question(&q) {
            let limit = param_int::<usize>(params, "limit")
                .filter(|&l| l > 0)
                .map_or(MAX_STREAMED_ROWS, |l| l.min(MAX_STREAMED_ROWS));
            let batches = dataset.partition_lazy_connected_batches(Some(&scoped_devices), 64);
            let mut columns: Option<Vec<AnswerColumn>> = None;
            let mut merged_rows: Vec<AnswerRow> = Vec::new();
            for batch in batches.into_iter().take(max_scoped_stream_batches) {
                if merged_rows.len() >= limit {
                    break;
                }
                let batch_snap = Arc::new(dataset.build_ephemeral_snapshot(&batch)?);
                let batch_tbl = dispatch_question_on_snapshot(
                    dataset,
                    &q,
                    req_nodes,
                    params,
                    &batch_snap,
                    true,
                )?;
                if columns.is_none() && !batch_tbl.columns().is_empty() {
                    columns = Some(batch_tbl.columns().to_vec());
                }
                for row in batch_tbl.rows() {
                    if merged_rows.len() >= limit {
                        break;
                    }
                    merged_rows.push(row.clone());
                }
            }
            return Ok(AnswerTable::new(&q, columns.unwrap_or_default()).with_rows(merged_rows));
        }
        let snapshot = Arc::new(dataset.build_scoped_snapshot(&scoped_devices)?);
        return dispatch_question_on_snapshot(dataset, &q, req_nodes, params, &snapshot, true);
    }

    let snapshot = dataset.snapshot()?;
    dispatch_question_on_snapshot(dataset, &q, req_nodes, params, &snapshot, false)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn dispatch_question_on_snapshot(
    dataset: &LoadedDataset,
    q: &str,
    req_nodes: &[String],
    params: &Value,
    snapshot: &Arc<NetworkSnapshot>,
    is_scoped_lazy: bool,
) -> Result<AnswerTable, ServerError> {
    let raw_nodes = if req_nodes.is_empty() {
        param_str_list(params, "nodes")
    } else {
        req_nodes.to_vec()
    };
    let snapshot = Arc::clone(snapshot);

    let mut nodes = expand_node_patterns(&snapshot, &raw_nodes);
    if !raw_nodes.is_empty() && nodes.is_empty() && !q.starts_with("resolve_") {
        nodes.push("__empty_node_scope__".to_string());
    }
    let vrfs = param_str_list(params, "vrfs");
    let vnis: Vec<u32> = param_int_list(params, "vnis");
    let vips = param_ip_list(params, "vips");
    let structure_types = param_str_list(params, "structure_types");
    let names = param_str_list(params, "names");
    let first_node = snapshot.devices().keys().next().map(String::as_str);

    macro_rules! resolve_q {
        ($ty:ident, $key:literal, $def:literal) => {
            return $ty::new(param_str_or(params, $key, "specifier").unwrap_or($def))
                .execute(&snapshot)
                .map_err(bad_req)
        };
        ($ty:ident, $key:literal, $def:literal, with_nodes) => {{
            return with_opts!(
                $ty::new(param_str_or(params, $key, "specifier").unwrap_or($def)),
                some with_nodes(param_str(params, "nodes"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }};
    }
    macro_rules! struct_types_q {
        ($ty:ident) => {
            return Ok(with_opts!(
                $ty::new(),
                nonempty with_nodes(nodes),
                nonempty with_structure_types(structure_types),
                nonempty with_names(names)
            )
            .execute(&snapshot))
        };
    }
    macro_rules! struct_kinds_q {
        ($ty:ident) => {
            return Ok(with_opts!(
                $ty::new(),
                nonempty with_nodes(nodes),
                nonempty with_structure_kinds(parse_structure_kinds(params)?)
            )
            .execute(&snapshot))
        };
    }

    // Snapshot-only questions (no Dataplane convergence needed)
    nodes_dispatch!(q, nodes, &snapshot, {
        "node_properties" => NodePropertiesQuestion,
        "bgp_peer_configuration" => BgpPeerConfigurationQuestion,
        "bgp_process_configuration" => BgpProcessConfigurationQuestion,
        "ospf_process_configuration" => OspfProcessConfigurationQuestion,
        "ospf_area_configuration" => OspfAreaConfigurationQuestion,
        "ospf_interface_configuration" => OspfInterfaceConfigurationQuestion,
        "nat_rules" => NatRulesQuestion,
        "unknowns_ledger" | "unknowns" => UnknownsLedgerQuestion,
        "aaa_authentication_login" => AaaAuthenticationLoginQuestion,
        "file_parse_status" => FileParseStatusQuestion,
        "init_issues" => InitIssuesQuestion,
        "parse_warning" => ParseWarningQuestion,
        "vi_conversion_status" => ViConversionStatusQuestion,
        "vi_conversion_warning" => ViConversionWarningQuestion,
        "user_provided_layer1_edges" => UserProvidedLayer1EdgesQuestion,
        "vi_model" => ViModelQuestion,
        "layer3_edges" | "l3_edges" => Layer3EdgesQuestion,
    });
    match q {
        "resolve_node_specifier" => resolve_q!(ResolveNodeSpecifierQuestion, "nodes", ".*"),
        "resolve_interface_specifier" => {
            resolve_q!(
                ResolveInterfaceSpecifierQuestion,
                "interfaces",
                ".*",
                with_nodes
            );
        }
        "resolve_ip_specifier" => resolve_q!(ResolveIpSpecifierQuestion, "ips", "0.0.0.0/0"),
        "resolve_filter_specifier" => {
            resolve_q!(
                ResolveFilterSpecifierQuestion,
                "filters",
                "/.*/",
                with_nodes
            );
        }
        "resolve_location_specifier" => {
            resolve_q!(ResolveLocationSpecifierQuestion, "locations", "/.*/");
        }
        "resolve_ips_of_location_specifier" => {
            resolve_q!(ResolveIpsOfLocationSpecifierQuestion, "locations", "/.*/");
        }
        "interface_properties" | "interfaces" => {
            return Ok(with_opts!(
                InterfacePropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_interfaces(param_str_list(params, "interfaces")),
                nonempty with_vrfs(vrfs),
                some with_only_active(param_bool(params, "only_active").filter(|&b| b))
            )
            .execute(&snapshot));
        }
        "interface_mtu" => {
            let mtu_bytes: u32 = param_int(params, "mtu_bytes").unwrap_or(1500);
            let cmp = MtuComparator::parse(param_str(params, "comparator").unwrap_or("<"))
                .map_err(bad_req)?;
            return Ok(exec_nodes!(
                InterfaceMtuQuestion::new(mtu_bytes, cmp),
                nodes,
                &snapshot
            ));
        }
        "switched_vlan_properties" | "vlan_properties" => {
            return Ok(with_opts!(
                SwitchedVlanPropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_vlans(param_int_list::<u16>(params, "vlans"))
            )
            .execute(&snapshot));
        }
        "evpn_l3_vni_properties" => {
            return Ok(with_opts!(
                EvpnL3VniPropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_vnis(vnis)
            )
            .execute(&snapshot));
        }
        "vrrp_properties" => {
            return Ok(with_opts!(
                VrrpPropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_interfaces(param_str_list(params, "interfaces")),
                nonempty with_virtual_addresses(param_ip_list(params, "virtual_addresses")),
                some with_exclude_shut_interfaces(param_bool(params, "exclude_shut_interfaces"))
            )
            .execute(&snapshot));
        }
        "filter_line_reachability" | "shadowed_rules" => {
            return with_opts!(
                FilterLineReachabilityQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }
        "search_filters" => {
            let action = parse_acl_action(param_str(params, "action").unwrap_or("permit"))?;
            return with_opts!(
                SearchFiltersQuestion::new(action).with_headers(parse_header_constraint(params)),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }
        "compare_filters" => {
            return with_opts!(
                CompareFiltersQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_reference_filter(param_str(params, "reference_filter"))
            )
            .execute_same_snapshot(&snapshot)
            .map_err(bad_req);
        }
        "find_matching_filter_lines" => {
            return with_opts!(
                FindMatchingFilterLinesQuestion::new()
                    .with_headers(parse_header_constraint(params)),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }
        "test_filters" => {
            return Ok(with_opts!(
                TestFiltersQuestion::new(parse_flow_from_params(params)?),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters"))
            )
            .execute(&snapshot));
        }
        "test_filters_checked" => {
            return with_opts!(
                TestFiltersQuestion::new(parse_flow_from_params(params)?),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters"))
            )
            .execute_checked(&snapshot)
            .map_err(bad_req);
        }
        "search_route_policies" => {
            let input =
                parse_bgp_route_constraints(params, "input_constraints").unwrap_or_default();
            let action =
                parse_route_policy_action(param_str(params, "action").unwrap_or("permit"))?;
            let eval_opts = parse_policy_eval_options(params, "eval_options");
            let max_witnesses = param_int::<usize>(params, "max_witnesses_per_policy");
            return Ok(with_opts!(
                SearchRoutePoliciesQuestion::new(input, action),
                nonempty with_nodes(nodes),
                nonempty with_policies(param_str_list(params, "policies")),
                some with_output_constraints(parse_bgp_route_constraints(params, "output_constraints")),
                some with_violated_output_constraints(parse_bgp_route_constraints(params, "violated_output_constraints")),
                some with_eval_options(eval_opts),
                some with_max_witnesses_per_policy(max_witnesses)
            )
            .execute(&snapshot));
        }
        "compare_route_policies" => {
            let mut cmp_q = with_opts!(
                CompareRoutePoliciesQuestion::new(
                    param_str(params, "policy_a").unwrap_or(""),
                    param_str(params, "policy_b").unwrap_or(""),
                ),
                nonempty with_nodes(nodes),
                some with_input_constraints(parse_bgp_route_constraints(params, "input_constraints"))
            );
            let opts_a = parse_policy_eval_options(params, "options_a")
                .or_else(|| parse_policy_eval_options(params, "eval_options"));
            let opts_b = parse_policy_eval_options(params, "options_b")
                .or_else(|| parse_policy_eval_options(params, "eval_options"));
            if opts_a.is_some() || opts_b.is_some() {
                cmp_q =
                    cmp_q.with_eval_options(opts_a.unwrap_or_default(), opts_b.unwrap_or_default());
            }
            return Ok(cmp_q.execute(&snapshot));
        }
        "compare_peer_group_policies" => {
            let dir = parse_route_policy_direction(param_str(params, "direction").unwrap_or("in"))?;
            return Ok(with_opts!(
                ComparePeerGroupPoliciesQuestion::new(
                    param_str(params, "peer_group_a").unwrap_or(""),
                    param_str(params, "peer_group_b").unwrap_or(""),
                    dir,
                ),
                nonempty with_nodes(nodes),
                some with_input_constraints(parse_bgp_route_constraints(params, "input_constraints")),
                some with_eval_options(parse_policy_eval_options(params, "eval_options"))
            )
            .execute(&snapshot));
        }
        "test_route_policies" => {
            let dir = parse_route_policy_direction(param_str(params, "direction").unwrap_or("in"))?;
            return Ok(with_opts!(
                TestRoutePoliciesQuestion::new(parse_route_policy_context(params))
                    .with_direction(dir),
                nonempty with_nodes(nodes),
                nonempty with_policies(param_str_list(params, "policies"))
            )
            .execute(&snapshot));
        }
        "transfer_bdd_validation" => {
            return Ok(with_opts!(
                TransferBddValidationQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_policies(param_str_list(params, "policies")),
                some with_retain_all_paths(param_bool(params, "retain_all_paths")),
                some with_seed(params.get("seed").and_then(Value::as_u64))
            )
            .execute(&snapshot));
        }
        "zone_policies" => {
            let action = param_str(params, "action")
                .map(parse_acl_action)
                .transpose()?;
            return Ok(with_opts!(
                ZonePoliciesQuestion::new(),
                some with_node(param_str(params, "node").or_else(|| nodes.first().map(String::as_str))),
                some with_src_zone(param_str(params, "src_zone")),
                some with_dst_zone(param_str(params, "dst_zone")),
                some with_action(action)
            )
            .execute(&snapshot));
        }
        "control_plane_security" => {
            return Ok(with_opts!(
                ControlPlaneSecurityQuestion::new(),
                nonempty with_nodes(nodes),
                some with_require_max_prefix_on_ibgp(param_bool(params, "require_max_prefix_on_ibgp")),
                some with_require_auth_on_ibgp(param_bool(params, "require_auth_on_ibgp")),
                some with_check_copp(param_bool(params, "check_copp"))
            )
            .execute_table(&snapshot));
        }
        "crypto_posture" => {
            let profiles: Vec<CryptoComplianceProfile> = param_str_list(params, "profiles")
                .iter()
                .filter_map(|raw| CryptoComplianceProfile::parse(raw))
                .collect();
            let min_severity = param_str(params, "min_severity").and_then(parse_finding_severity);
            return Ok(with_opts!(
                CryptoPostureQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_profiles(profiles),
                some with_cert_expiry_warning_days(param_int::<u64>(params, "cert_expiry_warning_days")),
                some with_reference_epoch_secs(params.get("reference_epoch_secs").and_then(Value::as_i64)),
                some with_min_severity(min_severity),
                some with_include_remediation(param_bool(params, "include_remediation"))
            )
            .execute(&snapshot));
        }
        "crypto_remediation_plan" => {
            let profiles: Vec<CryptoComplianceProfile> = param_str_list(params, "profiles")
                .iter()
                .filter_map(|raw| CryptoComplianceProfile::parse(raw))
                .collect();
            let min_severity = param_str(params, "min_severity").and_then(parse_finding_severity);
            return Ok(with_opts!(
                CryptoPostureQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_profiles(profiles),
                some with_cert_expiry_warning_days(param_int::<u64>(params, "cert_expiry_warning_days")),
                some with_reference_epoch_secs(params.get("reference_epoch_secs").and_then(Value::as_i64)),
                some with_min_severity(min_severity)
            )
            .execute_remediation_table(&snapshot));
        }
        "semantic_compliance" => {
            let platform_raw = param_str(params, "platform").ok_or_else(|| {
                ServerError::BadRequest(
                    "semantic_compliance requires 'platform' parameter".to_string(),
                )
            })?;
            let platform = hier_config_compliance::parse_compliance_platform(platform_raw)
                .map_err(|err| ServerError::BadRequest(err.to_string()))?;
            let running_text = param_str(params, "running")
                .or_else(|| param_str(params, "running_text"))
                .ok_or_else(|| {
                    ServerError::BadRequest(
                        "semantic_compliance requires 'running' parameter".to_string(),
                    )
                })?;
            let intended_text = param_str(params, "intended")
                .or_else(|| param_str(params, "intended_text"))
                .ok_or_else(|| {
                    ServerError::BadRequest(
                        "semantic_compliance requires 'intended' parameter".to_string(),
                    )
                })?;
            let opts = hier_config_compliance::ComplianceAnalyzeOptions {
                include_tags: param_str_list(params, "include_tags"),
                exclude_tags: param_str_list(params, "exclude_tags"),
                stepwise: param_bool(params, "stepwise").unwrap_or(false),
                reorder: param_bool(params, "reorder").unwrap_or(false),
                ..hier_config_compliance::ComplianceAnalyzeOptions::default()
            };
            let plan = hier_config_compliance::SemanticCompliancePlan::analyze_with_options(
                running_text,
                intended_text,
                platform,
                &opts,
            )
            .map_err(|err| ServerError::BadRequest(err.to_string()))?;
            let device = param_str(params, "device")
                .or_else(|| nodes.first().map(String::as_str))
                .unwrap_or("device");
            return Ok(plan.to_answer_table(device));
        }
        "site_symmetry" => {
            let site_map = params
                .get("site_map")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect::<BTreeMap<_, _>>()
                });
            return Ok(with_opts!(
                SiteSymmetryQuestion::new(),
                nonempty with_nodes(nodes),
                some with_site_map(site_map),
                some with_site_delimiter(param_str(params, "site_delimiter")),
                some with_snowflake_max_size(param_int::<usize>(params, "snowflake_max_size"))
            )
            .execute(&snapshot)
            .to_answer_table());
        }
        "unused_structures" => struct_kinds_q!(UnusedStructuresQuestion),
        "undefined_references" => struct_kinds_q!(UndefinedReferencesQuestion),
        "defined_structures" => struct_types_q!(DefinedStructuresQuestion),
        "referenced_structures" => struct_types_q!(ReferencedStructuresQuestion),
        "named_structures" => struct_types_q!(NamedStructuresQuestion),
        "compare_same_name" => struct_types_q!(CompareSameNameQuestion),
        "fleet_unknowns_summary" => {
            return Ok(FleetUnknownsSummaryQuestion::new()
                .with_include_benign(param_bool(params, "include_benign").unwrap_or(false))
                .execute(&snapshot));
        }
        "residual_agent_bundle" => {
            let mut bundle_q = ResidualAgentBundleQuestion::new();
            if let Some(top_n) = params
                .get("top_n")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
            {
                bundle_q = bundle_q.with_top_n(top_n);
            }
            if let Some(platform) = param_str(params, "platform") {
                bundle_q = bundle_q.with_platform(platform);
            }
            if let Some(include_low) = param_bool(params, "include_low") {
                bundle_q = bundle_q.with_include_low(include_low);
            }
            return Ok(bundle_q.execute(&snapshot));
        }
        "safe_prune" => {
            let mut prune_q = SafePruneQuestion::new();
            if !nodes.is_empty() {
                prune_q = prune_q.with_nodes(nodes);
            }
            let raw_cats = param_str_list(params, "categories");
            if !raw_cats.is_empty() {
                let mut cats = Vec::with_capacity(raw_cats.len());
                for raw in raw_cats {
                    let parsed = hier_config_compliance::PruneCategory::parse_loose(&raw)
                        .ok_or_else(|| {
                            ServerError::BadRequest(format!(
                                "unknown safe_prune category '{raw}'; expected unused_structures, shadowed_rules, or orphan_vlans"
                            ))
                        })?;
                    cats.push(parsed);
                }
                prune_q = prune_q.with_categories(cats);
            }
            if let Some(max_bdd) = params
                .get("max_bdd_nodes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
            {
                prune_q = prune_q.with_max_bdd_nodes(max_bdd);
            }
            if let Some(fallback) = param_bool(params, "fallback_per_candidate") {
                prune_q = prune_q.with_fallback_per_candidate(fallback);
            }
            return prune_q
                .execute(&snapshot)
                .map_err(|err| ServerError::BadRequest(err.to_string()));
        }
        "outliers" => {
            return Ok(with_opts!(
                OutliersQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_properties(param_str_list(params, "properties")),
                nonempty with_structure_types(structure_types),
                some with_hypothesis(param_str(params, "hypothesis"))
            )
            .execute(&snapshot));
        }
        "management_posture" => {
            return Ok(ManagementPostureQuestion {
                nodes,
                failures_only: param_bool(params, "failures_only").unwrap_or(false),
            }
            .evaluate(&snapshot));
        }
        "telemetry_and_flow" => return Ok(TelemetryAndFlowQuestion { nodes }.evaluate(&snapshot)),
        "vendor_extensions" => return Ok(VendorExtensionsQuestion { nodes }.evaluate(&snapshot)),
        "snmp_community_clients" => {
            return Ok(with_opts!(
                SnmpCommunityClientsQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_communities(param_str_list(params, "communities"))
            )
            .execute(&snapshot));
        }
        "modeling_coverage" => {
            let summary = snapshot.modeling_coverage();
            let columns = answer_cols(&[
                ("device", AnswerColumnType::String),
                ("platform", AnswerColumnType::String),
                ("total_lines", AnswerColumnType::Integer),
                ("residual_lines", AnswerColumnType::Integer),
                ("modeled_lines", AnswerColumnType::Integer),
                ("coverage_pct", AnswerColumnType::String),
            ]);
            let rows = summary
                .devices
                .iter()
                .map(|d| {
                    AnswerRow::new()
                        .with_value("device", d.device.clone())
                        .with_value("platform", d.platform.clone())
                        .with_value("total_lines", d.total_lines as u64)
                        .with_value("residual_lines", d.residual_lines as u64)
                        .with_value("modeled_lines", d.modeled_lines as u64)
                        .with_value("coverage_pct", format!("{:.2}", d.coverage_pct))
                })
                .collect();
            return Ok(AnswerTable::new("modeling_coverage", columns).with_rows(rows));
        }
        _ => {}
    }

    // Dataplane-backed questions
    let dataplane: Arc<Dataplane> = if is_scoped_lazy {
        Arc::new(Dataplane::from_snapshot_lazy(&snapshot))
    } else {
        dataset.dataplane()?
    };
    macro_rules! dp_nodes_and {
        ($ty:ident, $method:ident, $val:expr) => {
            with_opts!($ty::new(), nonempty with_nodes(nodes), nonempty $method($val))
                .execute(&dataplane)
        };
    }
    macro_rules! dp_multipath {
        ($ty:ident) => {{
            let start = params
                .get("start_node")
                .map(|_| parse_start_location(params, first_node))
                .transpose()?;
            let targets = expand_node_patterns(&snapshot, &param_str_list(params, "target_nodes"));
            with_opts!(
                $ty::new(),
                nonempty with_target_nodes(if targets.is_empty() { nodes } else { targets }),
                some with_start_location(start),
                some with_max_hops(param_int::<usize>(params, "max_hops")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&dataplane)
            .map_err(bad_req)?
        }};
    }

    nodes_dispatch!(q, nodes, &dataplane, {
        "bgp_session_compatibility" | "bgp_sessions" => BgpSessionCompatibilityQuestion,
        "ospf_session_compatibility" | "ospf_session_status" | "ospf_sessions" => OspfSessionCompatibilityQuestion,
        "isis_session_compatibility" | "isis_sessions" => IsisSessionCompatibilityQuestion,
        "isis_edges" => IsisEdgesQuestion,
        "isis_process_config" => IsisProcessConfigQuestion,
        "eigrp_edges" => EigrpEdgesQuestion,
        "mpls_lfib" => MplsLfibQuestion,
        "ti_lfa_backups" => TiLfaBackupsQuestion,
        "mpls_te_tunnels" => MplsTeTunnelsQuestion,
        "srv6_locators" => Srv6LocatorsQuestion,
        "srv6_sid_table" => Srv6SidTableQuestion,
        "srv6_te_policies" => Srv6TePoliciesQuestion,
        "srv6_ti_lfa_backups" => Srv6TiLfaBackupsQuestion,
        "multicast_rpf_audit" => MulticastRpfAuditQuestion,
        "multicast_rp_status" => MulticastRpStatusQuestion,
        "mvpn_pmsi_status" => MvpnPmsiStatusQuestion,
        "evpn_multicast_smet" => EvpnMulticastSmetQuestion,
        "mlag_properties" | "mlag" => MlagPropertiesQuestion,
        "vrrp_hsrp_properties" | "vrrp_hsrp" => VrrpHsrpPropertiesQuestion,
        "ipsec_edges" => IpsecEdgesQuestion,
        "nfv_chains" => NfvChainsQuestion,
    });

    let table = match q {
        "routes" => {
            let protos: Vec<RouteProtocol> = param_str_list(params, "protocols")
                .iter()
                .map(|s| parse_route_protocol(s))
                .collect::<Result<Vec<_>, _>>()?;
            let prefix = param_str(params, "prefix")
                .map(|pfx| {
                    pfx.parse().map_err(|e| {
                        ServerError::BadRequest(format!("invalid prefix '{pfx}': {e}"))
                    })
                })
                .transpose()?;
            with_opts!(
                RoutesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_vrfs(vrfs),
                nonempty with_protocols(protos),
                some with_prefix(prefix),
                some with_limit(param_int::<usize>(params, "limit"))
            )
            .execute(&dataplane)
        }
        "lpm_routes" => with_opts!(
            LpmRoutesQuestion::new(parse_param_or(params, "ip", "0.0.0.0", "ip")?),
            nonempty with_nodes(nodes),
            nonempty with_vrfs(vrfs)
        )
        .execute(&dataplane),
        "prefix_tracer" => with_opts!(
            PrefixTracerQuestion::new(parse_param_or(params, "prefix", "0.0.0.0/0", "prefix")?),
            nonempty with_nodes(nodes),
            nonempty with_vrfs(vrfs)
        )
        .execute(&dataplane),
        "bgp_rib" => {
            let mut rib_vrfs = vrfs;
            if rib_vrfs.is_empty()
                && let Some(v) = param_str(params, "vrf")
            {
                rib_vrfs.push(v.to_string());
            }
            with_opts!(
                BgpRibQuestion::new(),
                nonempty with_nodes(rib_nodes_param(&snapshot, nodes, params)),
                nonempty with_vrfs(rib_vrfs)
            )
            .execute(&dataplane)
        }
        "evpn_rib" => with_opts!(
            EvpnRibQuestion::new(),
            nonempty with_nodes(rib_nodes_param(&snapshot, nodes, params)),
            nonempty with_vnis(vnis),
            nonempty with_route_types(param_str_list(params, "route_types"))
        )
        .execute(&dataplane),
        "bgp_session_status" => dp_nodes_and!(
            BgpSessionStatusQuestion,
            with_status,
            param_str_list(params, "status")
        ),
        "bgp_edges" => dp_nodes_and!(
            BgpEdgesQuestion,
            with_remote_nodes,
            expand_node_patterns(&snapshot, &param_str_list(params, "remote_nodes"))
        ),
        "ospf_edges" => dp_nodes_and!(
            OspfEdgesQuestion,
            with_remote_nodes,
            expand_node_patterns(&snapshot, &param_str_list(params, "remote_nodes"))
        ),
        "detect_loops" | "loops" => {
            let mut lq = DetectLoopsQuestion::new().with_headers(parse_header_constraint(params));
            for loc in parse_start_locations_for_question(&snapshot, &nodes, params)? {
                lq = lq.with_start_location(loc);
            }
            with_opts!(
                lq,
                some with_max_hops(param_int::<usize>(params, "max_hops")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&dataplane)
            .map_err(bad_req)?
        }
        "dhcp_relay_reachability" => with_opts!(
            DhcpRelayReachabilityQuestion::new(),
            nonempty with_nodes(nodes),
            nonempty with_interfaces(param_str_list(params, "interfaces")),
            nonempty with_vrfs(vrfs),
            some with_failures_only(param_bool(params, "failures_only"))
        )
        .execute(&dataplane),
        "device_service_reachability" | "verify_device_services" => with_opts!(
            DeviceServiceReachabilityQuestion::new(),
            nonempty with_nodes(nodes),
            nonempty with_services(param_str_list(params, "services")),
            nonempty with_vrfs(vrfs),
            some with_failures_only(param_bool(params, "failures_only"))
        )
        .execute(&dataplane),
        "multipath_consistency" | "multipath" => {
            let mut mq =
                MultipathConsistencyQuestion::new().with_headers(parse_header_constraint(params));
            for loc in parse_start_locations_for_question(&snapshot, &nodes, params)? {
                mq = mq.with_start_location(loc);
            }
            with_opts!(
                mq,
                some with_max_hops(param_int::<usize>(params, "max_hops")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&dataplane)
            .map_err(bad_req)?
        }
        "loopback_multipath_consistency" => dp_multipath!(LoopbackMultipathConsistencyQuestion),
        "subnet_multipath_consistency" => dp_multipath!(SubnetMultipathConsistencyQuestion),
        "multicast_tree" => {
            let start_node = param_str(params, "start_node")
                .or(first_node)
                .unwrap_or_default();
            let source: IpAddr = parse_param_or(params, "source", "0.0.0.0", "source IP")?;
            let group: IpAddr = parse_param_or(params, "group", "239.0.0.1", "group IP")?;
            let phase = param_str(params, "phase").map(|phase_s| match phase_s {
                "rpt" | "shared" => MulticastPhase::SharedTree,
                "both" => MulticastPhase::Both,
                _ => MulticastPhase::ShortestPathTree,
            });
            with_opts!(
                MulticastTreeQuestion::new(start_node, source, group),
                some with_vrf(param_str(params, "vrf")),
                some with_phase(phase)
            )
            .execute(&dataplane)
        }
        "layer1_edges" | "layer2_edges" | "layer2_summary_edges" => {
            let edge_type = if q == "layer1_edges" {
                EdgeType::Layer1
            } else {
                EdgeType::Layer2
            };
            let summary = q == "layer2_summary_edges"
                || (q == "layer2_edges" && param_bool(params, "summary") == Some(true));
            with_opts!(
                EdgesQuestion::new(edge_type),
                nonempty with_nodes(nodes),
                some with_summary(summary.then_some(true)),
                some with_limit(param_int::<usize>(params, "limit"))
            )
            .execute_dataplane(&dataplane)
        }
        "stp_topology" | "stp" => with_opts!(
            StpTopologyQuestion::new(),
            nonempty with_nodes(nodes),
            nonempty with_vlans(param_int_list::<u16>(params, "vlans"))
        )
        .execute_on_dataplane(&dataplane),
        "ip_owners" => dp_nodes_and!(IpOwnersQuestion, with_vrfs, vrfs),
        "unique_ip_assignments" => with_opts!(
            UniqueIpAssignmentsQuestion::new(),
            nonempty with_vrfs(vrfs),
            nonempty with_ips(param_ip_list(params, "ips"))
        )
        .execute(&dataplane),
        "ipsec_session_status" => dp_nodes_and!(
            IpsecSessionStatusQuestion,
            with_status,
            param_str_list(params, "status")
        ),
        "pbr_policies" => dp_nodes_and!(
            PbrPoliciesQuestion,
            with_policies,
            param_str_list(params, "policies")
        ),
        "virtual_servers" => dp_nodes_and!(VirtualServersQuestion, with_vips, vips),
        "f5_bigip_vip_configuration" => {
            dp_nodes_and!(F5BigipVipConfigurationQuestion, with_vips, vips)
        }
        "a10_virtual_server_configuration" => {
            dp_nodes_and!(A10VirtualServerConfigurationQuestion, with_vips, vips)
        }
        "vxlan_edges" => dp_nodes_and!(VxlanEdgesQuestion, with_vnis, vnis),
        "vxlan_vni_properties" => dp_nodes_and!(VxlanVniPropertiesQuestion, with_vnis, vnis),
        "vxlan_underlay_reachability" => {
            let res = param_int::<u32>(params, "inner_mtu").map_or_else(
                || verify_vxlan_underlay_reachability(&dataplane),
                |inner_mtu| {
                    verify_vxlan_underlay_reachability_with_inner_mtu(&dataplane, inner_mtu)
                },
            );
            let columns = answer_cols(&[
                ("vni", AnswerColumnType::Integer),
                ("src_node", AnswerColumnType::String),
                ("dst_node", AnswerColumnType::String),
                ("src_vtep", AnswerColumnType::String),
                ("dst_vtep", AnswerColumnType::String),
                ("reachable", AnswerColumnType::Boolean),
                ("mtu_ok", AnswerColumnType::Boolean),
                ("required_outer_mtu", AnswerColumnType::Integer),
                ("encap_overhead_bytes", AnswerColumnType::Integer),
            ]);
            let rows = res
                .pairs
                .iter()
                .filter(|pair| {
                    nodes.is_empty()
                        || nodes
                            .iter()
                            .any(|n| n == &pair.src_node || n == &pair.dst_node)
                })
                .map(|pair| {
                    AnswerRow::new()
                        .with_value("vni", u64::from(pair.vni))
                        .with_value("src_node", pair.src_node.clone())
                        .with_value("dst_node", pair.dst_node.clone())
                        .with_value("src_vtep", pair.src_vtep_ip.to_string())
                        .with_value("dst_vtep", pair.dst_vtep_ip.to_string())
                        .with_value("reachable", pair.reachable)
                        .with_value("mtu_ok", pair.mtu_violations.is_empty())
                        .with_value("required_outer_mtu", u64::from(pair.required_outer_mtu))
                        .with_value("encap_overhead_bytes", u64::from(pair.encap_overhead_bytes))
                })
                .collect();
            AnswerTable::new("vxlan_underlay_reachability", columns).with_rows(rows)
        }
        "sdwan_paths" => {
            let explicit_src =
                expand_node_patterns(&snapshot, &param_str_list(params, "src_nodes"));
            let explicit_dst =
                expand_node_patterns(&snapshot, &param_str_list(params, "dst_nodes"));
            let src_nodes = if explicit_src.is_empty() && explicit_dst.is_empty() {
                nodes.clone()
            } else {
                explicit_src
            };
            with_opts!(
                SdWanPathsQuestion::new(),
                nonempty with_src_nodes(src_nodes),
                nonempty with_dst_nodes(explicit_dst)
            )
            .execute(&dataplane, &SlaEvaluator::default())
        }
        "linux_tc_qos" => {
            let node = param_str(params, "node").or(first_node).unwrap_or("");
            let iface = param_str(params, "interface").unwrap_or("eth0");
            with_opts!(
                LinuxTcQosQuestion::new(node, iface, parse_flow_from_params(params)?),
                some with_dscp(param_int::<u8>(params, "dscp")),
                some with_fwmark(param_int::<u32>(params, "fwmark"))
            )
            .execute(&dataplane)
        }
        "reachability" | "reachability_epistemic" => {
            return execute_reachability_with_globbing(
                &snapshot,
                &dataplane,
                req_nodes,
                params,
                q == "reachability_epistemic",
            );
        }
        "destination_reachability" => {
            let target = parse_header_constraint(params.get("target").unwrap_or(params));
            let mut rq = DestinationReachabilityQuestion::new(target);
            let mut raw_src_nodes = param_str_list(params, "src_nodes");
            if raw_src_nodes.is_empty() {
                raw_src_nodes = param_str_list(params, "start_nodes");
            }
            if raw_src_nodes.is_empty()
                && (params.get("start_node").is_some() || params.get("start").is_some())
            {
                rq = rq.with_start_location(parse_start_location(params, first_node)?);
            } else {
                let start_patterns = if !raw_src_nodes.is_empty() {
                    raw_src_nodes
                } else if !req_nodes.is_empty() {
                    req_nodes.to_vec()
                } else {
                    param_str_list(params, "nodes")
                };
                if !start_patterns.is_empty() {
                    let start_vrf = param_str(params, "start_vrf").unwrap_or(DEFAULT_VRF);
                    let enter = param_bool(params, "enter_interface").unwrap_or(true);
                    let start_iface = param_str(params, "start_interface").filter(|_| enter);
                    for node in expand_device_or_host_patterns(&snapshot, &start_patterns) {
                        let loc = start_iface.map_or_else(
                            || StartLocation::node_vrf(&node, start_vrf),
                            |iface| StartLocation::interface(&node, iface),
                        );
                        rq = rq.with_start_location(loc);
                    }
                }
            }
            if let Some(allowed) = params.get("allowed_flows").and_then(Value::as_array) {
                for item in allowed {
                    rq = rq.with_allowed_flow(parse_header_constraint(item));
                }
            }
            rq.execute(&dataplane).map_err(bad_req)?
        }
        "bidirectional_reachability" => {
            let mut bq = BidirectionalReachabilityQuestion::new()
                .with_headers(parse_header_constraint(params));
            let starts = parse_start_locations_for_question(&snapshot, &nodes, params)?;
            if starts.is_empty() {
                bq = bq.with_start_location(parse_start_location(params, first_node)?);
            } else {
                for loc in starts {
                    bq = bq.with_start_location(loc);
                }
            }
            with_opts!(
                bq,
                some with_require_return_success(param_bool(params, "require_return_success")),
                some with_max_hops(param_int::<usize>(params, "max_hops")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&dataplane)
            .map_err(bad_req)?
        }
        "traceroute" | "traceroute_question" => {
            let start = parse_start_location(params, first_node)?;
            if let Some(l7_val) = params.get("l7") {
                let l7_ctx: L7FlowContext = serde_json::from_value(l7_val.clone())
                    .map_err(|err| ServerError::BadRequest(format!("invalid l7 context: {err}")))?;
                let flow = parse_flow_from_params(params)?;
                let mut engine = TracerouteEngine::new(&dataplane);
                if param_bool(params, "ignore_filters") == Some(true) {
                    engine = engine.with_ignore_filters(true);
                }
                if let Some(mh) = param_int::<usize>(params, "max_hops") {
                    engine = engine.with_max_hops(mh);
                }
                let traces = engine.with_l7_context(&l7_ctx).trace(&start, flow);
                let cols = vec![
                    AnswerColumn::new("disposition", AnswerColumnType::String),
                    AnswerColumn::new("hop_count", AnswerColumnType::Integer),
                    AnswerColumn::new("path", AnswerColumnType::String),
                    AnswerColumn::new("last_step", AnswerColumnType::String),
                ];
                let trace_rows: Vec<AnswerRow> = traces
                    .iter()
                    .map(|t| {
                        let path = t
                            .hops
                            .iter()
                            .map(|h| format!("{}({})", h.node, h.vrf))
                            .collect::<Vec<_>>()
                            .join(" -> ");
                        let last_step = t
                            .hops
                            .last()
                            .and_then(|h| h.steps.last())
                            .map_or_else(String::new, |s| format!("{s:?}"));
                        AnswerRow::new()
                            .with_value(
                                "disposition",
                                hier_config_questions_core::disposition_name(t.disposition),
                            )
                            .with_value("hop_count", i64::try_from(t.hops.len()).unwrap_or(0))
                            .with_value("path", path)
                            .with_value("last_step", last_step)
                    })
                    .collect();
                AnswerTable::new("traceroute", cols).with_rows(trace_rows)
            } else {
                let tq = if param_bool(params, "from_optional_src") == Some(true) {
                    let dst_ip: IpAddr =
                        parse_param_or(params, "dst_ip", "198.51.100.1", "dst_ip")?;
                    let src_ip: Option<IpAddr> = param_str(params, "src_ip")
                        .map(|s| {
                            s.parse::<IpAddr>()
                                .map_err(|err| ServerError::BadRequest(format!("src_ip: {err}")))
                        })
                        .transpose()?;
                    let proto =
                        param_str_or(params, "ip_protocol", "protocol").map_or(6, parse_proto_num);
                    TracerouteQuestion::from_optional_src(
                        start,
                        src_ip,
                        dst_ip,
                        proto,
                        param_int::<u16>(params, "src_port").unwrap_or(49_152),
                        param_int::<u16>(params, "dst_port").unwrap_or(80),
                    )
                } else {
                    TracerouteQuestion::new(start, parse_flow_from_params(params)?)
                };
                with_opts!(
                    tq,
                    some with_ignore_filters(param_bool(params, "ignore_filters").filter(|&b| b)),
                    some with_max_hops(param_int::<usize>(params, "max_hops"))
                )
                .execute(&dataplane)
            }
        }
        "bidirectional_traceroute" => with_opts!(
            BidirectionalTracerouteQuestion::new(
                parse_start_location(params, first_node)?,
                parse_flow_from_params(params)?,
            ),
            some with_max_hops(param_int::<usize>(params, "max_hops"))
        )
        .execute(&dataplane),
        "policy_path" => with_opts!(
            PolicyPathQuestion::new(
                parse_start_location(params, first_node)?,
                parse_flow_from_params(params)?,
            )
            .with_bidirectional(param_bool(params, "bidirectional").unwrap_or(true))
            .with_ignore_filters(param_bool(params, "ignore_filters").unwrap_or(false)),
            some with_max_hops(param_int::<usize>(params, "max_hops"))
        )
        .execute(&dataplane)
        .to_answer_table(),
        "resiliency_issues" | "resiliency_scanner" => {
            build_resiliency_scanner_question(params, nodes, first_node).execute_table(&dataplane)
        }
        "route_leak_simulation" => {
            let target = param_str(params, "target_node")
                .or(first_node)
                .unwrap_or("r1");
            let scenario = match param_str(params, "scenario").unwrap_or("rfc1918") {
                "default" | "default_route_leak" => RouteLeakScenario::DefaultRouteLeak,
                "hijack" | "more_specific_hijack" => RouteLeakScenario::MoreSpecificHijack {
                    prefix: parse_param_or(params, "prefix", "10.1.0.0/24", "prefix")?,
                },
                "custom" | "custom_prefixes" => RouteLeakScenario::CustomPrefixes {
                    prefixes: param_str_list(params, "prefixes")
                        .into_iter()
                        .filter_map(|s| s.parse().ok())
                        .collect(),
                },
                _ => match param_str(params, "prefix") {
                    Some(raw) => RouteLeakScenario::Rfc1918Leak {
                        prefix: raw
                            .parse()
                            .map_err(|e| ServerError::BadRequest(format!("invalid prefix: {e}")))?,
                    },
                    None => RouteLeakScenario::rfc1918_default(),
                },
            };
            let comms: BTreeSet<_> = param_str_list(params, "communities").into_iter().collect();
            let q_nodes: BTreeSet<_> = param_str_list(params, "quarantine_nodes")
                .into_iter()
                .collect();
            with_opts!(
                RouteLeakSimulationQuestion::new(target, scenario),
                nonempty with_communities(comms),
                nonempty with_quarantine_nodes(q_nodes),
                some with_vrf(param_str(params, "vrf")),
                some with_origin_as(param_int::<u32>(params, "origin_as")),
                some with_peer_ip(param_str(params, "peer_ip").and_then(|s| s.parse().ok())),
                some with_next_hop_ip(param_str(params, "next_hop_ip").and_then(|s| s.parse().ok()))
            )
            .execute_table(&dataplane)
        }
        "filter_table" => {
            let source_q = param_str(params, "source_question").unwrap_or("node_properties");
            let source_table = dispatch_question(dataset, source_q, req_nodes, &Value::Null)?;
            with_opts!(
                FilterTableQuestion::new(),
                nonempty with_columns(param_str_list(params, "columns")),
                some with_filter(param_str_or(params, "filter", "filter_expr"))
            )
            .execute(&source_table)
            .map_err(bad_req)?
        }
        "adjacency_obstructions" => build_adjacency_obstructions_table(&dataplane, &nodes),
        "inferred_arp_nd" => build_inferred_arp_nd_table(&dataplane, &nodes, &vrfs),
        "multicast_mfib" => build_multicast_mfib_table(&dataplane, &nodes, &vrfs),
        "vrf_leaks" => build_vrf_leaks_table(&dataplane, &nodes, &vrfs),
        "evpn_esi_df" => build_evpn_esi_df_table(&dataplane, &nodes),
        "assertions" | "audit_suite" => {
            let columns = answer_cols(&[
                ("name", AnswerColumnType::String),
                ("passed", AnswerColumnType::Boolean),
                ("summary", AnswerColumnType::String),
            ]);
            if let Some(kind) = param_str(params, "kind")
                && let Some(res) =
                    evaluate_single_assertion_kind(kind, &snapshot, &dataplane, params)
            {
                let row = AnswerRow::new()
                    .with_value("name", kind.to_string())
                    .with_value("passed", res.passed)
                    .with_value("summary", res.message);
                AnswerTable::new(q, columns).with_rows(vec![row])
            } else {
                let suite = if params.is_object() && params.get("assertions").is_some() {
                    NetworkAuditSuite::from_json(&params.to_string()).map_err(|err| {
                        ServerError::BadRequest(format!("invalid audit_suite JSON: {err}"))
                    })?
                } else {
                    default_audit_suite()
                };
                let report = suite.evaluate(&snapshot, &dataplane);
                let rows = report
                    .findings
                    .into_iter()
                    .map(|f| {
                        AnswerRow::new()
                            .with_value("name", f.name)
                            .with_value("passed", f.passed)
                            .with_value("summary", f.summary)
                    })
                    .collect();
                AnswerTable::new(q, columns).with_rows(rows)
            }
        }
        other => {
            return Err(ServerError::BadRequest(format!(
                "unsupported question '{other}'; supported: {}",
                SUPPORTED_QUESTIONS.join(", ")
            )));
        }
    };
    Ok(table)
}

#[allow(clippy::too_many_lines)]
fn evaluate_single_assertion_kind(
    kind: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    p: &Value,
) -> Option<hier_config_questions_core::AssertionResult> {
    use hier_config_auditors::{
        assert_crypto_posture_clean, assert_device_services_reachable, assert_dhcp_relay_reachable,
    };
    use hier_config_questions::{
        StpTopologyQuestion, assert_qos_class, assert_stateful_bidirectional_reachability,
        assert_stp_root_bridge, assert_traffic_traverses_nfv, assert_vip_reaches_backends,
    };
    use hier_config_questions_core::{
        UndefinedReferencesQuestion, assert_no_flows_accepted, assert_no_shadowed_filter_lines,
        assert_zero_undefined_references,
    };

    let parse_flow = || {
        let src_ip = param_str(p, "src_ip")
            .and_then(|s| s.split('/').next()?.parse::<IpAddr>().ok())
            .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        let dst_ip = param_str(p, "dst_ip")
            .and_then(|s| s.split('/').next()?.parse::<IpAddr>().ok())
            .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)));
        let ip_protocol = param_str_or(p, "ip_protocol", "protocol").map_or(6u8, parse_proto_num);
        let src_port = param_int::<u16>(p, "src_port").unwrap_or(49152);
        let dst_port = param_int::<u16>(p, "dst_port").unwrap_or(443);
        Flow {
            src_ip,
            dst_ip,
            ip_protocol,
            src_port,
            dst_port,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        }
    };
    let parse_start = || {
        let node = param_str_or(p, "start_node", "node")
            .unwrap_or_default()
            .to_string();
        let vrf = param_str_or(p, "start_vrf", "vrf")
            .unwrap_or(DEFAULT_VRF)
            .to_string();
        StartLocation::node_vrf(node, vrf)
    };

    let res = match kind {
        "zero_undefined_references" => {
            assert_zero_undefined_references(&UndefinedReferencesQuestion::new().execute(snapshot))
        }
        "no_shadowed_filter_lines" => {
            let mut q = FilterLineReachabilityQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            assert_no_shadowed_filter_lines(&q.execute(snapshot).ok()?)
        }
        "stp_root_bridge" => {
            let vlan = param_int::<u16>(p, "vlan")?;
            let expected = param_str_or(p, "expected_root", "root_bridge")?;
            let table = StpTopologyQuestion::new().execute_on_dataplane(dataplane);
            assert_stp_root_bridge(&table, vlan, expected)
        }
        "stateful_bidirectional_reachability" => {
            assert_stateful_bidirectional_reachability(dataplane, &parse_start(), parse_flow())
        }
        "traffic_traverses_nfv" => {
            let nfv_node = param_str(p, "nfv_node")?;
            assert_traffic_traverses_nfv(dataplane, &parse_start(), parse_flow(), nfv_node)
        }
        "vip_reaches_backends" => {
            let backends: Vec<IpAddr> = param_str_list(p, "expected_backends")
                .into_iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            assert_vip_reaches_backends(dataplane, &parse_start(), parse_flow(), &backends)
        }
        "no_flows_accepted" => {
            let hc = parse_header_constraint(p);
            let rq = ReachabilityQuestion::new()
                .with_start_location(parse_start())
                .with_headers(hc);
            let tbl = rq.execute(dataplane).ok()?;
            assert_no_flows_accepted(&tbl)
        }
        "qos_class" => {
            let node = param_str(p, "node")?;
            let iface = param_str(p, "interface")?;
            let mut q = LinuxTcQosQuestion::new(node, iface, parse_flow());
            if let Some(dscp) = param_int::<u8>(p, "dscp") {
                q = q.with_dscp(dscp);
            }
            let tbl = q.execute(dataplane);
            assert_qos_class(
                &tbl,
                param_str(p, "expected_class"),
                param_int::<u32>(p, "max_priority"),
                param_int::<u64>(p, "min_rate_bps").unwrap_or(0),
            )
        }
        "dhcp_relay_reachable" => {
            let mut q = DhcpRelayReachabilityQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            assert_dhcp_relay_reachable(&q.execute(dataplane))
        }
        "device_services_reachable" => {
            let mut q = DeviceServiceReachabilityQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let services = param_str_list(p, "services");
            if !services.is_empty() {
                q = q.with_services(services);
            }
            assert_device_services_reachable(&q.execute(dataplane))
        }
        "segmentation_compliant" => super::segmentation::segmentation_compliant(snapshot, p),
        "crypto_posture_clean" => {
            let profiles: Vec<CryptoComplianceProfile> = param_str_list(p, "profiles")
                .iter()
                .filter_map(|raw| CryptoComplianceProfile::parse(raw))
                .collect();
            let min_severity = param_str(p, "min_severity").and_then(parse_finding_severity);
            let q = with_opts!(
                CryptoPostureQuestion::new(),
                nonempty with_nodes(param_str_list(p, "nodes")),
                nonempty with_profiles(profiles),
                some with_cert_expiry_warning_days(param_int::<u64>(p, "cert_expiry_warning_days")),
                some with_reference_epoch_secs(p.get("reference_epoch_secs").and_then(Value::as_i64)),
                some with_min_severity(min_severity)
            );
            assert_crypto_posture_clean(&q.execute(snapshot))
        }
        _ => return None,
    };
    Some(res)
}

fn build_resiliency_scanner_question(
    params: &Value,
    nodes: Vec<String>,
    first_node: Option<&str>,
) -> ResiliencyScannerQuestion {
    let mut rq = with_opts!(
        ResiliencyScannerQuestion::new(),
        nonempty with_nodes(nodes.clone()),
        some with_min_bandwidth_bps(params.get("min_bandwidth_bps").and_then(Value::as_u64))
    );
    if let (Some(det), Some(rec)) = (
        params.get("max_detection_ms").and_then(Value::as_u64),
        params.get("max_recovery_ms").and_then(Value::as_u64),
    ) {
        rq = rq.with_recovery_policy(with_opts!(
            RecoverySloPolicy::new("scenario_slo", det, rec),
            nonempty with_nodes(nodes)
        ));
    }
    if let Some(probes) = params.get("probe_flows").and_then(Value::as_array) {
        for pv in probes {
            if let (Ok(start), Ok(flow)) = (
                parse_start_location(pv, first_node),
                parse_flow_from_params(pv),
            ) {
                rq = rq.with_probe_flow(ResiliencyProbeFlow::new(start, flow));
            }
        }
    }
    rq
}

pub(crate) fn dispatch_resiliency_with_cached_failover(
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    params: &Value,
    cached_default_failover: &[hier_config_auditors::ResiliencyIssue],
) -> AnswerTable {
    let nodes = expand_node_patterns(snapshot, &param_str_list(params, "nodes"));
    let first_node = snapshot.devices().keys().next().map(String::as_str);
    build_resiliency_scanner_question(params, nodes, first_node)
        .execute_table_with_cached_default_failover(dataplane, Some(cached_default_failover))
}
