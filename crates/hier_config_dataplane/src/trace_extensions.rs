//! Dataplane-dependent trace extensions (MPLS L3 ACL bypass, IPv6 ND, IPv6 PMTUD)
//! plus backward-compatible re-exports from [`hier_config_forwarding::trace_types`].

use std::net::{IpAddr, Ipv6Addr};

use hier_config_ir::{AclAction, DEFAULT_VRF};
use hier_config_topology::NodeInterface;

use crate::Dataplane;
use crate::firewall::FirewallSessionTable;
use crate::header_space::{Flow, TcpFlags};
use crate::linux_tc::PacketMeta;
use crate::traceroute::{
    StartLocation, Trace, TraceHopStep, TracerouteEngine, lookup_ipv4_acl, lookup_ipv6_acl,
};

pub use hier_config_forwarding::trace_types::{
    FailureMask, L7AssumptionMode, Nat64SessionEntry, ReturnSessionOutcome, ReturnSessionStatus,
    check_packet_mtu, device_is_stateful_firewall, effective_link_mtu, eval_concrete_nat64,
    eval_concrete_nat64_ha, extract_unverified_l7_predicates, firewall_nodes_share_state,
    resolve_firewall_ha_group, tunnel_encap_overhead_bytes,
};

/// Collects `TraceHopStep::MplsBypassedL3Acl` annotations when a pure MPLS label-switching
/// router (`MplsLabelSwapped`) forwards across interfaces carrying IPv4/IPv6 L3 ACLs.
#[must_use]
pub fn collect_mpls_bypassed_acl_steps(
    dataplane: &Dataplane,
    node: &str,
    ingress_iface: Option<&str>,
    egress_iface: &str,
    inner_is_v6: bool,
) -> Vec<TraceHopStep> {
    let mut out = Vec::new();
    for (iface_opt, ingress, dir) in [
        (ingress_iface, true, "ingress"),
        (Some(egress_iface), false, "egress"),
    ] {
        let Some(iface) = iface_opt else {
            continue;
        };
        let acl_name = if inner_is_v6 {
            lookup_ipv6_acl(dataplane, node, iface, ingress).map(|a| a.name.clone())
        } else {
            lookup_ipv4_acl(dataplane, node, iface, ingress).map(|a| a.name.clone())
        };
        if let Some(acl_name) = acl_name {
            out.push(TraceHopStep::MplsBypassedL3Acl {
                interface: iface.to_string(),
                acl_name,
                direction: dir.to_string(),
            });
        }
    }
    out
}

/// Verifies IPv6 Neighbor Discovery (`ICMPv6 Type 135 NS` & `Type 136 NA`, `Hop-Limit = 255`)
/// across `(local_node, local_iface)` and optional `(peer_node, peer_iface)`.
#[must_use]
pub fn verify_ipv6_nd_on_link(
    dataplane: &Dataplane,
    local_node: &str,
    local_iface: &str,
    peer_ep: Option<&NodeInterface>,
) -> (bool, Option<String>) {
    let meta = PacketMeta::default().with_ttl(255);
    let ns_src = IpAddr::V6("fe80::1".parse().unwrap_or(Ipv6Addr::LOCALHOST));
    let ns_dst = IpAddr::V6("ff02::1:ff00:1".parse().unwrap_or(Ipv6Addr::LOCALHOST));

    for icmp_type in [135u8, 136u8] {
        let nd_flow = Flow {
            src_ip: ns_src,
            dst_ip: ns_dst,
            ip_protocol: 58,
            src_port: 0,
            dst_port: 0,
            icmp_type,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        if let Some(acl) = lookup_ipv6_acl(dataplane, local_node, local_iface, false) {
            let cfg = dataplane.snapshot().device(local_node).map(|d| &d.neutral);
            let res =
                crate::acl::test_ipv6_filter_full(cfg, acl, nd_flow, meta, Some(local_iface), None);
            if res.action == AclAction::Deny {
                return (
                    false,
                    Some(format!(
                        "{local_node}[{local_iface}] egress ACL {}",
                        acl.name
                    )),
                );
            }
        }
        if let Some(acl) = lookup_ipv6_acl(dataplane, local_node, local_iface, true) {
            let cfg = dataplane.snapshot().device(local_node).map(|d| &d.neutral);
            let res =
                crate::acl::test_ipv6_filter_full(cfg, acl, nd_flow, meta, Some(local_iface), None);
            if res.action == AclAction::Deny {
                return (
                    false,
                    Some(format!(
                        "{local_node}[{local_iface}] ingress ACL {}",
                        acl.name
                    )),
                );
            }
        }
        if let Some(peer) = peer_ep {
            for (ingress, dir) in [(true, "ingress"), (false, "egress")] {
                if let Some(acl) = lookup_ipv6_acl(dataplane, &peer.node, &peer.interface, ingress)
                {
                    let cfg = dataplane.snapshot().device(&peer.node).map(|d| &d.neutral);
                    let res = crate::acl::test_ipv6_filter_full(
                        cfg,
                        acl,
                        nd_flow,
                        meta,
                        Some(&peer.interface),
                        None,
                    );
                    if res.action == AclAction::Deny {
                        return (
                            false,
                            Some(format!(
                                "{}[{}] {dir} ACL {}",
                                peer.node, peer.interface, acl.name
                            )),
                        );
                    }
                }
            }
        }
    }
    (true, None)
}

/// Verifies whether `ICMPv6 Type 2 (Packet Too Big)` originated by every transit router
/// along `forward_trace` can reach `forward_flow.src_ip` without being dropped by an ACL/firewall.
#[must_use]
pub fn verify_ipv6_pmtud_return(
    dataplane: &Dataplane,
    forward_flow: Flow,
    forward_trace: &Trace,
    sessions: &FirewallSessionTable,
) -> bool {
    if !forward_flow.src_ip.is_ipv6() || forward_trace.hops.len() <= 1 {
        return true;
    }
    let engine = TracerouteEngine::new(dataplane);
    // Check every downstream router (`idx >= 1`, plus hop 0 if hop 0 entered via an interface).
    for hop in &forward_trace.hops {
        let Some(dev) = dataplane.snapshot().device(&hop.node) else {
            continue;
        };
        let ingress_if = hop.steps.iter().find_map(|s| match s {
            TraceHopStep::EnteredInterface { interface } => Some(interface.as_str()),
            _ => None,
        });
        let Some(iface_name) = ingress_if else {
            continue;
        };
        let orig_v6 = dev
            .neutral
            .interfaces
            .get(iface_name)
            .and_then(|i| {
                i.ipv6_addresses()
                    .iter()
                    .find(|p| !crate::ipv6_routing::is_ipv6_link_local(p.addr()))
                    .or_else(|| i.ipv6_addresses().first())
                    .map(|p| IpAddr::V6(p.addr()))
            })
            .or_else(|| {
                dev.neutral
                    .interfaces
                    .values()
                    .filter(|i| i.is_enabled() && i.vrf().unwrap_or(DEFAULT_VRF) == hop.vrf)
                    .flat_map(hier_config_ir::NeutralInterface::ipv6_addresses)
                    .find(|p| !crate::ipv6_routing::is_ipv6_link_local(p.addr()))
                    .map(|p| IpAddr::V6(p.addr()))
            });
        let Some(src_v6) = orig_v6 else {
            continue;
        };
        let ptb_flow = Flow {
            src_ip: src_v6,
            dst_ip: forward_flow.src_ip,
            ip_protocol: 58,
            src_port: 0,
            dst_port: 0,
            icmp_type: 2,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        let mut sess_clone = sessions.clone();
        let traces = engine.trace_with_sessions(
            &StartLocation::NodeVrf {
                node: hop.node.clone(),
                vrf: hop.vrf.clone(),
            },
            ptb_flow,
            &mut sess_clone,
        );
        if traces.is_empty() || !traces.iter().all(|t| t.disposition.is_successful()) {
            return false;
        }
    }
    true
}
