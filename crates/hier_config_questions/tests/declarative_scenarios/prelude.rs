//! Shared imports, helper macros, and connectivity-probe runner for the
//! `declarative_scenarios` and `behavioral_scenarios` integration test harnesses.

#![allow(unused_imports, dead_code)]

pub(crate) use std::collections::hash_map::DefaultHasher;
pub(crate) use std::collections::{BTreeMap, BTreeSet};
pub(crate) use std::fs;
pub(crate) use std::hash::{Hash, Hasher};
pub(crate) use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
pub(crate) use std::path::{Path, PathBuf};
pub(crate) use std::sync::{Arc, Mutex, OnceLock};
pub(crate) use std::time::Instant;

pub(crate) use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
pub(crate) use hier_config_codecs::{
    detect_platform_override, emit_a10_slb, emit_f5_bigip_lb, emit_haproxy_lb,
    emit_linux_network_config, emit_openconfig_json, emit_palo_alto_set, flatten_fortimanager_all,
    flatten_panorama_all, lower_tree_with_opts, parse_a10_slb, parse_checkpoint_config,
    parse_cisco_asa_config, parse_f5_bigip_lb, parse_f5_tmsh_config, parse_fastpath_config,
    parse_fortimanager_adom_json, parse_frr_cumulus_sonic_config, parse_haproxy_lb,
    parse_linux_network_config, parse_mrv_config, parse_nokia_sros_config, parse_openconfig_json,
    parse_palo_alto_config, parse_palo_alto_ion_config, parse_panorama_export_json,
    preprocess_config_text, render_tree,
};
pub(crate) use hier_config_core::{
    Driver, MatchRule, Platform, TagRule, TextStyle, Tree, WorkflowRemediation, config_from_text,
    config_view, convert_to_set_commands, detect_structured_format, from_dump, from_json, from_xml,
    to_json, to_xml,
};
pub(crate) use hier_config_dataplane::{
    Dataplane, FlowDisposition, SlaEvaluator, StartLocation, SymbolicReachabilityEngine,
    TracerouteEngine,
};
pub(crate) use hier_config_forwarding::L7FlowContext;
pub(crate) use hier_config_ir::{
    AclAction, AclStore, BgpOrigin, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, IsisLevel,
    LinkSlaMetrics, LoweringMode, LoweringOptions, NeutralConfig, NeutralDeviceConfig, PortRange,
    RenderMode, RoutePolicyAction, RoutePolicyContext, SdWanOverlayConfig, StructureKind,
    TransparentBridgeChain,
};
pub(crate) use hier_config_minesweeper::BgpRouteConstraints;
pub(crate) use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AdjacencyProtocol,
    BgpEdgesQuestion, BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion,
    BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion, BidirectionalReachabilityQuestion,
    CompareFiltersQuestion, ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, DestinationReachabilityQuestion,
    DetectLoopsQuestion, EndpointSelector, EvpnL3VniPropertiesQuestion, EvpnRibQuestion,
    F5BigipVipConfigurationQuestion, FileParseStatusQuestion, FilterTableQuestion,
    FindMatchingFilterLinesQuestion, InitIssuesQuestion, InterfaceMtuQuestion, IpsecEdgesQuestion,
    IpsecSessionStatusQuestion, IsisEdgesQuestion, IsisSessionCompatibilityQuestion,
    LinuxTcQosQuestion, LoopbackMultipathConsistencyQuestion, MlagPropertiesQuestion,
    MtuComparator, MultipathConsistencyQuestion, NamedStructuresQuestion, NatRulesQuestion,
    NetworkAuditSuite, NfvChainsQuestion, NodePropertiesQuestion, OspfAreaConfigurationQuestion,
    OspfEdgesQuestion, OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion,
    OspfSessionCompatibilityQuestion, OutliersQuestion, ParseWarningQuestion, PbrPoliciesQuestion,
    PrefixTracerQuestion, ReferencedStructuresQuestion, SdWanPathsQuestion,
    SearchRoutePoliciesQuestion, SnmpCommunityClientsQuestion, StpTopologyQuestion,
    SubnetMultipathConsistencyQuestion, SwitchedVlanPropertiesQuestion,
    TransferBddValidationQuestion, UserProvidedLayer1EdgesQuestion, ViConversionStatusQuestion,
    ViConversionWarningQuestion, ViModelQuestion, VirtualServersQuestion,
    VrrpHsrpPropertiesQuestion, VrrpPropertiesQuestion, VxlanEdgesQuestion,
    VxlanVniPropertiesQuestion, ZonePoliciesQuestion, assert_qos_class,
    assert_stateful_bidirectional_reachability, assert_stp_port_state, assert_stp_root_bridge,
    assert_traffic_traverses_nfv, assert_vip_reaches_backends,
};
pub(crate) use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, BgpRibQuestion,
    BidirectionalTracerouteQuestion, DifferentialReachabilityQuestion, DifferentialRoutesQuestion,
    EdgeType, EdgesQuestion, EigrpEdgesQuestion, EpistemicVerdict, FilterLineReachabilityQuestion,
    FleetUnknownsSummaryQuestion, HeaderConstraint, InterfacePropertiesQuestion, IpOwnersQuestion,
    LpmRoutesQuestion, ReachabilityQuestion, ResolveFilterSpecifierQuestion,
    ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutePolicyDirection, RoutesQuestion, SearchFiltersQuestion,
    TestFiltersQuestion, TestRoutePoliciesQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UniqueIpAssignmentsQuestion, UnknownsLedger,
    UnusedStructuresQuestion, assert_all_flows_accepted, assert_all_flows_succeeded,
    assert_bidirectional_success, assert_disposition_equals, assert_disposition_in,
    assert_no_disposition_in, assert_no_flows_accepted, assert_no_flows_succeeded,
    assert_no_shadowed_filter_lines, assert_zero_undefined_references,
};
pub(crate) use hier_config_route_arena::{
    BgpPathAttrs, BmpFeedIngestor, BmpOracleDiff, BmpStoreConfig, BmpStoreError, PackedVpnTable,
    RouteArena, RouteProtocol,
};
pub(crate) use hier_config_symbolic::{
    BddArena, FddArena, FddField, Flow, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags, TcpFlagsMatch, compile_acl_to_bdds,
    compile_acl_to_bdds_with_config, compile_ipv6_acl_to_bdds,
    filter_line_reachability_with_config, ipv6_filter_line_reachability_with_config,
    test_filter_with_config, test_ipv6_filter_with_config, test_soa_filter,
};
pub(crate) use hier_config_topology::{
    ExternalBgpAnnouncement, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, OperationalFactBundle, SnapshotAclCache, StpPortRole,
    apply_isp_configuration_json,
};
pub(crate) use serde::Deserialize;

macro_rules! opt_set {
    ($q:ident, $val:expr, $setter:ident) => {
        if let Some(v) = $val {
            $q = $q.$setter(v);
        }
    };
}

macro_rules! opt_list {
    ($q:ident, $list:expr, $setter:ident) => {{
        let vals = $list;
        if !vals.is_empty() {
            $q = $q.$setter(vals);
        }
    }};
}

macro_rules! touch {
    ($o:expr; $($m:ident),+ $(,)?) => {
        $(let _ = $o.$m();)+
    };
}

macro_rules! exec_nodes {
    ($q:ident, $nodes:expr, $target:expr) => {{
        let mut q = $q::new();
        opt_list!(q, $nodes, with_nodes);
        q.execute($target)
    }};
    ($q:expr, $nodes:expr, $target:expr) => {{
        let mut q = $q;
        opt_list!(q, $nodes, with_nodes);
        q.execute($target)
    }};
}

macro_rules! exec_nodes_list {
    ($q:ident, $nodes:expr, $list:expr, $setter:ident, $target:expr) => {{
        let mut q = $q::new();
        opt_list!(q, $nodes, with_nodes);
        opt_list!(q, $list, $setter);
        q.execute($target)
    }};
    ($q:expr, $nodes:expr, $list:expr, $setter:ident, $target:expr) => {{
        let mut q = $q;
        opt_list!(q, $nodes, with_nodes);
        opt_list!(q, $list, $setter);
        q.execute($target)
    }};
}

pub(crate) fn lock_unpoison<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub(crate) fn verify_connectivity_probes(
    scenario_label: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    probes: &[super::schema::ScenarioConnectivityProbe],
) {
    for probe in probes {
        let vrf = probe
            .vrf
            .clone()
            .or_else(|| {
                probe.source_interface.as_deref().and_then(|ifname| {
                    snapshot
                        .device(&probe.source_node)
                        .and_then(|d| d.neutral.interfaces.get(ifname))
                        .and_then(|i| i.vrf().map(str::to_owned))
                })
            })
            .or_else(|| {
                snapshot
                    .host(&probe.source_node)
                    .map(|h| h.effective_vrf().to_owned())
            })
            .unwrap_or_else(|| hier_config_ir::DEFAULT_VRF.to_string());
        let start = if probe.enter_interface
            && let Some(iface) = &probe.source_interface
        {
            StartLocation::interface(&probe.source_node, iface)
        } else {
            StartLocation::node_vrf(&probe.source_node, vrf)
        };
        let (ip_protocol, dst_port, icmp_type, tcp_flags) =
            match probe.protocol.trim().to_ascii_lowercase().as_str() {
                "tcp" => (
                    6_u8,
                    probe.dst_port.unwrap_or(80),
                    0_u8,
                    TcpFlags::from_bits(TcpFlags::SYN),
                ),
                "udp" => (17_u8, probe.dst_port.unwrap_or(53), 0_u8, TcpFlags::NONE),
                "icmpv6" => (58_u8, 0_u16, 128_u8, TcpFlags::NONE),
                _ => (1_u8, 0_u16, 8_u8, TcpFlags::NONE),
            };
        let flow = Flow {
            src_ip: probe.src_ip,
            dst_ip: probe.dst_ip,
            ip_protocol,
            src_port: 49_152,
            dst_port,
            icmp_type,
            icmp_code: 0,
            tcp_flags,
        };
        let traces =
            BidirectionalTracerouteQuestion::new(start, flow).execute_bidirectional(dataplane);
        let is_ok = |d| {
            matches!(
                d,
                FlowDisposition::Accepted
                    | FlowDisposition::DeliveredToSubnet
                    | FlowDisposition::ExitsNetwork
            )
        };
        let actual_success = traces.iter().any(|bt| {
            is_ok(bt.forward_trace.disposition)
                && bt.reverse_traces.iter().any(|rt| is_ok(rt.disposition))
        });
        assert_eq!(
            actual_success, probe.expected_success,
            "scenario '{scenario_label}' connectivity_probe '{}' ({} -> {}, {}): expected_success={}, got {actual_success}; traces={traces:?}",
            probe.command, probe.src_ip, probe.dst_ip, probe.protocol, probe.expected_success,
        );
    }
}
