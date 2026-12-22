//! Verification questions and assertions for transparent L2/SFC inline NFV
//! chaining and SD-WAN overlay / SLA path selection.
//!
//! - [`NfvChainsQuestion`]: lists synthesized transparent bump-in-the-wire inline NFV hops.
//! - [`SdWanPathsQuestion`]: evaluates SD-WAN overlay path selection under [`SlaEvaluator`].
//! - [`assert_traffic_traverses_nfv`]: asserts that all concrete trace paths for a flow
//!   traverse a specified inline NFV node.

use hier_config_questions_core::{answer_columns, answer_row, define_question};
use std::collections::BTreeMap;
use std::net::IpAddr;

use hier_config_dataplane::{Dataplane, SlaEvaluator, StartLocation, TraceHopStep};
use hier_config_symbolic::Flow;

use crate::answer::{AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;
use crate::questions::disposition_name;

// ---------------------------------------------------------------------------
// NfvChainsQuestion
// ---------------------------------------------------------------------------

define_question! {
    /// Question reporting all synthesized transparent L2/SFC bump-in-the-wire inline
    /// NFV chains attached to Layer 3 adjacencies.
    pub struct NfvChainsQuestion(nodes);
}

impl NfvChainsQuestion {
    /// Executes the inline NFV chains query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "src_node": Str, "src_iface": Str, "dst_node": Str, "dst_iface": Str,
            "vrf": Str, "hop_index": Int, "nfv_node": Str, "chain_name": Str,
            "nfv_ingress_iface": Str, "nfv_egress_iface": Str, "inline_acl": Str,
            "rewrite_dscp": Int, "fail_open": Bool,
        };

        let mut rows = Vec::new();
        for edge in dataplane.topology().layer3.edges() {
            for (hop_index, hop) in edge.inline_nfv_chain.iter().enumerate() {
                if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &hop.node) {
                    continue;
                }
                rows.push(answer_row! {
                    "src_node" => edge.node1.node.as_str(),
                    "src_iface" => edge.node1.interface.as_str(),
                    "dst_node" => edge.node2.node.as_str(),
                    "dst_iface" => edge.node2.interface.as_str(),
                    "vrf" => edge.vrf.as_str(), "hop_index" => hop_index,
                    "nfv_node" => hop.node.as_str(),
                    "chain_name" => hop.chain_name.as_str(),
                    "nfv_ingress_iface" => hop.ingress_iface.as_str(),
                    "nfv_egress_iface" => hop.egress_iface.as_str(),
                    "inline_acl" => hop.inline_acl.clone(),
                    "rewrite_dscp" => hop.rewrite_dscp,
                    "fail_open" => hop.fail_open,
                });
            }
        }

        AnswerTable::new("nfv_chains", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// SdWanPathsQuestion
// ---------------------------------------------------------------------------

define_question! {
    /// Question reporting active SD-WAN overlay path selections across site pairs
    /// under a given [`SlaEvaluator`].
    pub struct SdWanPathsQuestion {
        /// Optional source SD-WAN edge filter (empty inspects all sources).
        src_nodes: Vec<String> => set with_src_nodes,
        /// Optional destination SD-WAN edge filter (empty inspects all destinations).
        dst_nodes: Vec<String> => set with_dst_nodes,
        /// Optional destination IP address used for [`hier_config_ir::SdWanPathPolicy`] matching.
        dst_ip: Option<IpAddr> => const_some(IpAddr) with_dst_ip,
        /// Optional DSCP codepoint used for [`hier_config_ir::SdWanPathPolicy`] matching.
        dscp: Option<u8> => const_some(u8) with_dscp,
    }
}

impl SdWanPathsQuestion {
    /// Executes the SD-WAN path selection query over `dataplane` using `evaluator`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane, evaluator: &SlaEvaluator) -> AnswerTable {
        let columns = answer_columns! {
            "src_node": Str, "dst_node": Str, "policy_name": Str, "sla_class": Str,
            "selected_color": Str, "selected_iface": Str, "sla_compliant": Bool,
            "used_backup": Bool, "latency_ms": Int, "loss_pct_x100": Int,
            "jitter_ms": Int,
        };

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
            rows.push(answer_row! {
                "src_node" => sel.src_node, "dst_node" => sel.dst_node,
                "policy_name" => sel.policy_name, "sla_class" => sel.sla_class,
                "selected_color" => sel.selected_color,
                "selected_iface" => sel.selected_iface,
                "sla_compliant" => sel.sla_compliant,
                "used_backup" => sel.used_backup,
                "latency_ms" => sel.metrics.map(|m| m.latency_ms),
                "loss_pct_x100" => sel.metrics.map(|m| m.loss_pct_x100),
                "jitter_ms" => sel.metrics.map(|m| m.jitter_ms),
            });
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
            failing_rows.push(answer_row! {
                "trace_index" => trace_index,
                "disposition" => disposition_name(trace.disposition),
                "expected_nfv_node" => nfv_node, "hops" => hop_nodes,
            });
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
    use crate::test_support::{add_v4_iface, push_static_ip, tcp_flow, v4_ip};
    use hier_config_ir::{
        AclAction, AclLine, IpAccessList, IpProtocol, LinkSlaMetrics, NeutralConfig,
        NeutralDeviceConfig, NeutralInterface, PortRange, SdWanOverlayConfig, SdWanPathPolicy,
        SdWanSlaClass, TransparentBridgeChain,
    };
    use hier_config_symbolic::TcpFlags;
    use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

    fn build_nfv_snapshot(with_vfw: bool) -> Dataplane {
        let mut r_a = NeutralConfig::new();
        add_v4_iface(&mut r_a, "Loopback0", "198.51.100.1/32");
        add_v4_iface(&mut r_a, "Eth1", "192.0.2.1/30");
        push_static_ip(&mut r_a, "203.0.113.0/24", "192.0.2.2");

        let mut r_z = NeutralConfig::new();
        add_v4_iface(&mut r_z, "Eth1", "192.0.2.2/30");
        add_v4_iface(&mut r_z, "Loopback0", "203.0.113.10/32");

        let mut snap = NetworkSnapshot::new()
            .with_device("r_a", NeutralDeviceConfig::from_model(r_a))
            .with_device("r_z", NeutralDeviceConfig::from_model(r_z));
        if with_vfw {
            let mut vfw = NeutralConfig::new();
            for name in ["Eth1", "Eth2"] {
                vfw.interfaces
                    .insert(name.to_string(), NeutralInterface::new(name));
            }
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
            snap = snap
                .with_device("vfw1", NeutralDeviceConfig::from_model(vfw))
                .with_layer1(l1);
        } else {
            snap = snap.with_layer1(Layer1Topology::new().with_bidirectional_edge(
                NodeInterface::new("r_a", "Eth1"),
                NodeInterface::new("r_z", "Eth1"),
            ));
        }
        Dataplane::from_snapshot(&snap)
    }

    #[test]
    fn nfv_chains_question_and_assert_traffic_traverses_nfv() {
        let dp = build_nfv_snapshot(true);
        let table = NfvChainsQuestion::new()
            .with_nodes(vec!["vfw1".to_string()])
            .execute(&dp);
        assert_eq!(table.question(), "nfv_chains");
        assert_eq!(table.len(), 2);

        let start = StartLocation::node_vrf("r_a", "default");
        let https_flow = tcp_flow("198.51.100.1", "203.0.113.10", 50000, 443, TcpFlags::NONE);
        let pass = assert_traffic_traverses_nfv(&dp, &start, https_flow, "vfw1");
        assert!(pass.is_passed(), "{pass}");

        let telnet_flow = tcp_flow("198.51.100.1", "203.0.113.10", 50000, 23, TcpFlags::NONE);
        assert!(assert_traffic_traverses_nfv(&dp, &start, telnet_flow, "vfw1").is_failed());
        assert!(
            assert_traffic_traverses_nfv(&build_nfv_snapshot(false), &start, https_flow, "vfw1")
                .is_failed()
        );
    }

    #[test]
    fn sdwan_paths_question_reports_failover_on_sla_violation() {
        let voice_sla = SdWanSlaClass::new("voice", 50, 100, 15);
        let voice_policy = SdWanPathPolicy::new("voice-policy", "voice")
            .with_match_dscp(46)
            .with_preferred_colors(["mpls"])
            .with_backup_colors(["biz-internet"]);

        let make_site = |id: u32, ip: &str, policy: Option<SdWanPathPolicy>| {
            let mut m = NeutralConfig::new();
            let mut ov = SdWanOverlayConfig::new(id, v4_ip(ip))
                .with_tunnel_color("Gig0/0", "mpls")
                .with_tunnel_color("Gig0/1", "biz-internet")
                .with_sla_class(voice_sla.clone());
            if let Some(p) = policy {
                ov = ov.with_path_policy(p);
            }
            m.overlays_mut().sdwan_overlay = Some(ov);
            NeutralDeviceConfig::from_model(m)
        };

        let dp = Dataplane::from_snapshot(
            &NetworkSnapshot::new()
                .with_device("site1", make_site(100, "192.0.2.1", Some(voice_policy)))
                .with_device("site2", make_site(200, "192.0.2.2", None)),
        );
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
            .with_dst_ip(v4_ip("198.51.100.5"))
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
