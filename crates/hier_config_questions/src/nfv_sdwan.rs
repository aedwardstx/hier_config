//! Verification questions and assertions for transparent L2/SFC inline NFV
//! chaining and SD-WAN overlay / SLA path selection.
//!
//! - [`NfvChainsQuestion`]: lists synthesized transparent bump-in-the-wire inline NFV hops.
//! - [`SdWanPathsQuestion`]: evaluates SD-WAN overlay path selection under [`SlaEvaluator`].
//! - [`assert_traffic_traverses_nfv`]: asserts that all concrete trace paths for a flow
//!   traverse a specified inline NFV node.

use std::collections::BTreeMap;
use std::net::IpAddr;

use hier_config_dataplane::{Dataplane, Flow, SlaEvaluator, StartLocation, TraceHopStep};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;
use crate::questions::disposition_name;

// ---------------------------------------------------------------------------
// NfvChainsQuestion
// ---------------------------------------------------------------------------

/// Question reporting all synthesized transparent L2/SFC bump-in-the-wire inline
/// NFV chains attached to Layer 3 adjacencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NfvChainsQuestion {
    /// Optional NFV device name filter (empty inspects all NFV devices).
    pub nodes: Vec<String>,
}

impl NfvChainsQuestion {
    /// Creates a new [`NfvChainsQuestion`] covering all NFV devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to chains traversing the specified NFV node names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the inline NFV chains query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("src_node", AnswerColumnType::String),
            AnswerColumn::new("src_iface", AnswerColumnType::String),
            AnswerColumn::new("dst_node", AnswerColumnType::String),
            AnswerColumn::new("dst_iface", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("hop_index", AnswerColumnType::Integer),
            AnswerColumn::new("nfv_node", AnswerColumnType::String),
            AnswerColumn::new("chain_name", AnswerColumnType::String),
            AnswerColumn::new("nfv_ingress_iface", AnswerColumnType::String),
            AnswerColumn::new("nfv_egress_iface", AnswerColumnType::String),
            AnswerColumn::new("inline_acl", AnswerColumnType::String),
            AnswerColumn::new("rewrite_dscp", AnswerColumnType::Integer),
            AnswerColumn::new("fail_open", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for edge in dataplane.topology().layer3.edges() {
            for (hop_index, hop) in edge.inline_nfv_chain.iter().enumerate() {
                if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &hop.node) {
                    continue;
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("src_node", edge.node1.node.as_str())
                        .with_value("src_iface", edge.node1.interface.as_str())
                        .with_value("dst_node", edge.node2.node.as_str())
                        .with_value("dst_iface", edge.node2.interface.as_str())
                        .with_value("vrf", edge.vrf.as_str())
                        .with_value("hop_index", hop_index)
                        .with_value("nfv_node", hop.node.as_str())
                        .with_value("chain_name", hop.chain_name.as_str())
                        .with_value("nfv_ingress_iface", hop.ingress_iface.as_str())
                        .with_value("nfv_egress_iface", hop.egress_iface.as_str())
                        .with_value("inline_acl", hop.inline_acl.clone())
                        .with_value("rewrite_dscp", hop.rewrite_dscp)
                        .with_value("fail_open", hop.fail_open),
                );
            }
        }

        AnswerTable::new("nfv_chains", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// SdWanPathsQuestion
// ---------------------------------------------------------------------------

/// Question reporting active SD-WAN overlay path selections across site pairs
/// under a given [`SlaEvaluator`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SdWanPathsQuestion {
    /// Optional source SD-WAN edge filter (empty inspects all sources).
    pub src_nodes: Vec<String>,
    /// Optional destination SD-WAN edge filter (empty inspects all destinations).
    pub dst_nodes: Vec<String>,
    /// Optional destination IP address used for [`hier_config_ir::SdWanPathPolicy`] matching.
    pub dst_ip: Option<IpAddr>,
    /// Optional DSCP codepoint used for [`hier_config_ir::SdWanPathPolicy`] matching.
    pub dscp: Option<u8>,
}

impl SdWanPathsQuestion {
    /// Creates a new [`SdWanPathsQuestion`] inspecting all SD-WAN site pairs.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned paths to those originating from `src_nodes`.
    #[must_use]
    pub fn with_src_nodes(mut self, src_nodes: Vec<String>) -> Self {
        self.src_nodes = src_nodes;
        self
    }

    /// Restricts returned paths to those terminating at `dst_nodes`.
    #[must_use]
    pub fn with_dst_nodes(mut self, dst_nodes: Vec<String>) -> Self {
        self.dst_nodes = dst_nodes;
        self
    }

    /// Sets the destination IP address evaluated against SD-WAN path policies.
    #[must_use]
    pub const fn with_dst_ip(mut self, dst_ip: IpAddr) -> Self {
        self.dst_ip = Some(dst_ip);
        self
    }

    /// Sets the DSCP codepoint evaluated against SD-WAN path policies.
    #[must_use]
    pub const fn with_dscp(mut self, dscp: u8) -> Self {
        self.dscp = Some(dscp);
        self
    }

    /// Executes the SD-WAN path selection query over `dataplane` using `evaluator`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane, evaluator: &SlaEvaluator) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("src_node", AnswerColumnType::String),
            AnswerColumn::new("dst_node", AnswerColumnType::String),
            AnswerColumn::new("policy_name", AnswerColumnType::String),
            AnswerColumn::new("sla_class", AnswerColumnType::String),
            AnswerColumn::new("selected_color", AnswerColumnType::String),
            AnswerColumn::new("selected_iface", AnswerColumnType::String),
            AnswerColumn::new("sla_compliant", AnswerColumnType::Boolean),
            AnswerColumn::new("used_backup", AnswerColumnType::Boolean),
            AnswerColumn::new("latency_ms", AnswerColumnType::Integer),
            AnswerColumn::new("loss_pct_x100", AnswerColumnType::Integer),
            AnswerColumn::new("jitter_ms", AnswerColumnType::Integer),
        ];

        // Deduplicate (src_node, dst_node) -> remote system_ip pairs from synthesized overlay edges.
        let mut pairs: BTreeMap<(&str, &str), IpAddr> = BTreeMap::new();
        for edge in &dataplane.topology().sdwan_overlay_edges {
            if !self.src_nodes.is_empty() && !self.src_nodes.iter().any(|n| n == &edge.node1) {
                continue;
            }
            if !self.dst_nodes.is_empty() && !self.dst_nodes.iter().any(|n| n == &edge.node2) {
                continue;
            }
            pairs
                .entry((edge.node1.as_str(), edge.node2.as_str()))
                .or_insert(edge.system_ip2);
        }

        let mut rows = Vec::new();
        for ((src_node, dst_node), remote_system_ip) in pairs {
            let target_ip = self.dst_ip.unwrap_or(remote_system_ip);
            let Some(sel) =
                evaluator.select_path(dataplane, src_node, dst_node, target_ip, self.dscp)
            else {
                continue;
            };
            rows.push(
                AnswerRow::new()
                    .with_value("src_node", sel.src_node)
                    .with_value("dst_node", sel.dst_node)
                    .with_value("policy_name", sel.policy_name)
                    .with_value("sla_class", sel.sla_class)
                    .with_value("selected_color", sel.selected_color)
                    .with_value("selected_iface", sel.selected_iface)
                    .with_value("sla_compliant", sel.sla_compliant)
                    .with_value("used_backup", sel.used_backup)
                    .with_value("latency_ms", sel.metrics.map(|m| m.latency_ms))
                    .with_value("loss_pct_x100", sel.metrics.map(|m| m.loss_pct_x100))
                    .with_value("jitter_ms", sel.metrics.map(|m| m.jitter_ms)),
            );
        }

        AnswerTable::new("sdwan_paths", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// assert_traffic_traverses_nfv
// ---------------------------------------------------------------------------

/// Asserts that every concrete traceroute path for `flow` starting at `start`
/// traverses the specified inline NFV node (`nfv_node`) via a transparent
/// [`TraceHopStep::TransparentNfvBridge`] hop.
///
/// Fails if no trace paths are produced or if any trace path bypasses or is
/// dropped before traversing `nfv_node`.
pub fn assert_traffic_traverses_nfv(
    dataplane: &Dataplane,
    start: &StartLocation,
    flow: Flow,
    nfv_node: &str,
) -> AssertionResult {
    let traces = dataplane.traceroute(start, flow);
    if traces.is_empty() {
        return AssertionResult::fail(
            "assert_traffic_traverses_nfv",
            format!("no trace paths produced while checking traversal of '{nfv_node}'"),
            Vec::new(),
        );
    }

    let mut failing_rows = Vec::new();
    for (trace_index, trace) in traces.iter().enumerate() {
        let traversed = trace.hops.iter().any(|hop| {
            hop.node == nfv_node
                && hop
                    .steps
                    .iter()
                    .any(|step| matches!(step, TraceHopStep::TransparentNfvBridge { .. }))
        });
        if !traversed {
            let hop_nodes: Vec<AnswerValue> = trace
                .hops
                .iter()
                .map(|h| AnswerValue::from(h.node.as_str()))
                .collect();
            failing_rows.push(
                AnswerRow::new()
                    .with_value("trace_index", trace_index)
                    .with_value("disposition", disposition_name(trace.disposition))
                    .with_value("expected_nfv_node", nfv_node)
                    .with_value("hops", hop_nodes),
            );
        }
    }

    if failing_rows.is_empty() {
        AssertionResult::pass(
            "assert_traffic_traverses_nfv",
            format!(
                "all {} trace path(s) traversed inline NFV node '{nfv_node}'",
                traces.len()
            ),
        )
    } else {
        AssertionResult::fail(
            "assert_traffic_traverses_nfv",
            format!(
                "{} of {} trace path(s) did not traverse inline NFV node '{nfv_node}'",
                failing_rows.len(),
                traces.len()
            ),
            failing_rows,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_dataplane::TcpFlags;
    use hier_config_ir::{
        AclAction, AclLine, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, LinkSlaMetrics,
        NeutralConfig, NeutralDeviceConfig, NeutralInterface, PortRange, SdWanOverlayConfig,
        SdWanPathPolicy, SdWanSlaClass, StaticRoute, StaticRouteNextHop, TransparentBridgeChain,
    };
    use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};
    use std::net::Ipv4Addr;

    fn build_nfv_snapshot(with_vfw: bool) -> Dataplane {
        let mut r_a = NeutralConfig::new();
        let mut a_lan = NeutralInterface::new("Loopback0");
        a_lan
            .l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).expect("v4"));
        r_a.interfaces.insert("Loopback0".to_string(), a_lan);
        let mut a_eth = NeutralInterface::new("Eth1");
        a_eth
            .l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 30).expect("v4"));
        r_a.interfaces.insert("Eth1".to_string(), a_eth);
        r_a.routing.static_routes.push(StaticRoute {
            vrf: "default".to_string(),
            prefix: IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("v4")),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

        let mut r_z = NeutralConfig::new();
        let mut z_eth = NeutralInterface::new("Eth1");
        z_eth
            .l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 2), 30).expect("v4"));
        r_z.interfaces.insert("Eth1".to_string(), z_eth);
        let mut z_lan = NeutralInterface::new("Loopback0");
        z_lan
            .l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).expect("v4"));
        r_z.interfaces.insert("Loopback0".to_string(), z_lan);

        if with_vfw {
            let mut vfw = NeutralConfig::new();
            vfw.interfaces
                .insert("Eth1".to_string(), NeutralInterface::new("Eth1"));
            vfw.interfaces
                .insert("Eth2".to_string(), NeutralInterface::new("Eth2"));
            vfw.security_mut().ipv4_acls.insert(
                "VFW_INLINE".to_string(),
                IpAccessList {
                    name: "VFW_INLINE".to_string(),
                    lines: vec![AclLine {
                        name: Some("allow-https".to_string()),
                        sequence: Some(10),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Tcp,
                        src_prefix: None,
                        dst_prefix: None,
                        src_ports: Vec::new(),
                        dst_ports: vec![PortRange::single(443)],
                        tcp_flags: None,
                        icmp_type: None,
                        icmp_code: None,
                        log: false,
                        src_object_group: None,
                        dst_object_group: None,
                        service_object_group: None,
                        dscps: Vec::new(),
                        ttl: None,
                        tracked: false,
                        interface_match: None,
                    }],
                },
            );
            vfw.switching_mut().transparent_bridges.push(
                TransparentBridgeChain::new("vfw-wire", "Eth1", "Eth2")
                    .with_inline_acl("VFW_INLINE")
                    .with_rewrite_dscp(46),
            );
            let l1 = Layer1Topology::new()
                .with_bidirectional_edge(
                    NodeInterface::new("r_a", "Eth1"),
                    NodeInterface::new("vfw1", "Eth1"),
                )
                .with_bidirectional_edge(
                    NodeInterface::new("vfw1", "Eth2"),
                    NodeInterface::new("r_z", "Eth1"),
                );
            let snap = NetworkSnapshot::new()
                .with_device("r_a", NeutralDeviceConfig::from_model(r_a))
                .with_device("vfw1", NeutralDeviceConfig::from_model(vfw))
                .with_device("r_z", NeutralDeviceConfig::from_model(r_z))
                .with_layer1(l1);
            Dataplane::from_snapshot(&snap)
        } else {
            let l1 = Layer1Topology::new().with_bidirectional_edge(
                NodeInterface::new("r_a", "Eth1"),
                NodeInterface::new("r_z", "Eth1"),
            );
            let snap = NetworkSnapshot::new()
                .with_device("r_a", NeutralDeviceConfig::from_model(r_a))
                .with_device("r_z", NeutralDeviceConfig::from_model(r_z))
                .with_layer1(l1);
            Dataplane::from_snapshot(&snap)
        }
    }

    #[test]
    fn nfv_chains_question_and_assert_traffic_traverses_nfv() {
        let dp = build_nfv_snapshot(true);
        let table = NfvChainsQuestion::new()
            .with_nodes(vec!["vfw1".to_string()])
            .execute(&dp);
        assert_eq!(table.question(), "nfv_chains");
        assert_eq!(table.len(), 2); // forward + reverse directed L3 edges

        let start = StartLocation::node_vrf("r_a", "default");
        let https_flow = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            ip_protocol: 6,
            src_port: 50000,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        let pass = assert_traffic_traverses_nfv(&dp, &start, https_flow, "vfw1");
        assert!(pass.is_passed(), "{pass}");

        // Telnet (port 23) is denied by vfw1 inline ACL -> does not pass through vfw1!
        let telnet_flow = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            ip_protocol: 6,
            src_port: 50000,
            dst_port: 23,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        let denied = assert_traffic_traverses_nfv(&dp, &start, telnet_flow, "vfw1");
        assert!(denied.is_failed());

        // Direct link without NFV also fails assertion.
        let dp_direct = build_nfv_snapshot(false);
        let bypass = assert_traffic_traverses_nfv(&dp_direct, &start, https_flow, "vfw1");
        assert!(bypass.is_failed());
    }

    #[test]
    fn sdwan_paths_question_reports_failover_on_sla_violation() {
        let voice_sla = SdWanSlaClass::new("voice", 50, 100, 15);
        let voice_policy = SdWanPathPolicy::new("voice-policy", "voice")
            .with_match_dscp(46)
            .with_preferred_colors(["mpls"])
            .with_backup_colors(["biz-internet"]);

        let mut site1 = NeutralConfig::new();
        site1.overlays_mut().sdwan_overlay = Some(
            SdWanOverlayConfig::new(100, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
                .with_tunnel_color("Gig0/0", "mpls")
                .with_tunnel_color("Gig0/1", "biz-internet")
                .with_sla_class(voice_sla.clone())
                .with_path_policy(voice_policy),
        );

        let mut site2 = NeutralConfig::new();
        site2.overlays_mut().sdwan_overlay = Some(
            SdWanOverlayConfig::new(200, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
                .with_tunnel_color("Gig0/0", "mpls")
                .with_tunnel_color("Gig0/1", "biz-internet")
                .with_sla_class(voice_sla),
        );

        let snap = NetworkSnapshot::new()
            .with_device("site1", NeutralDeviceConfig::from_model(site1))
            .with_device("site2", NeutralDeviceConfig::from_model(site2));
        let dp = Dataplane::from_snapshot(&snap);

        let degraded = SlaEvaluator::new()
            .with_edge_metrics("site1", "site2", "mpls", LinkSlaMetrics::new(120, 300, 30))
            .with_edge_metrics(
                "site1",
                "site2",
                "biz-internet",
                LinkSlaMetrics::new(25, 10, 5),
            );

        let table = SdWanPathsQuestion::new()
            .with_src_nodes(vec!["site1".to_string()])
            .with_dst_nodes(vec!["site2".to_string()])
            .with_dst_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)))
            .with_dscp(46)
            .execute(&dp, &degraded);

        assert_eq!(table.len(), 1);
        let row = &table.rows()[0];
        assert_eq!(
            row.get("selected_color").and_then(AnswerValue::as_str),
            Some("biz-internet")
        );
        assert_eq!(
            row.get("used_backup").and_then(AnswerValue::as_bool),
            Some(true)
        );
        assert_eq!(
            row.get("sla_compliant").and_then(AnswerValue::as_bool),
            Some(true)
        );
    }
}
