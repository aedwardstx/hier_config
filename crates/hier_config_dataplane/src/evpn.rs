//! EVPN Type-2/Type-3/Type-5 re-exports and VXLAN underlay reachability verification.

use std::collections::BTreeSet;
use std::net::IpAddr;

use hier_config_topology::{NetworkSnapshot, VxlanEdge};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

pub use hier_config_control_plane::evpn::*;

use crate::Dataplane;
use crate::bdd::BddArena;
use crate::fib::FibAction;
use crate::header_space::{
    Flow, HeaderSpace, IpPrefix as HeaderIpPrefix, Ipv4Prefix as HeaderIpv4Prefix,
    Ipv6Prefix as HeaderIpv6Prefix, PortRange, TcpFlags,
};
use crate::symbolic::SymbolicReachabilityEngine;
use crate::traceroute::{FlowDisposition, StartLocation, Trace, TraceHopStep, TracerouteEngine};

/// VXLAN + UDP + outer IPv4 + inner Ethernet encapsulation overhead in bytes (RFC 7348).
pub const VXLAN_IPV4_ENCAP_OVERHEAD_BYTES: u32 = 50;

/// VXLAN + UDP + outer IPv6 + inner Ethernet encapsulation overhead in bytes (RFC 7348).
pub const VXLAN_IPV6_ENCAP_OVERHEAD_BYTES: u32 = 70;

/// Default inner payload MTU assumed when checking VXLAN underlay path MTU.
pub const DEFAULT_VXLAN_INNER_MTU_BYTES: u32 = 1500;

/// Start of the RFC 7348 recommended ephemeral UDP source port range for outer VXLAN entropy.
pub const VXLAN_EPHEMERAL_SRC_PORT_START: u16 = 49_152;

/// End of the RFC 7348 recommended ephemeral UDP source port range for outer VXLAN entropy.
pub const VXLAN_EPHEMERAL_SRC_PORT_END: u16 = 65_535;

const UDP_IP_PROTOCOL: u8 = 17;

/// Returns the VXLAN encapsulation overhead in bytes for an outer VTEP IP address
/// (`50` bytes for IPv4 outer transport, `70` bytes for IPv6 outer transport).
#[must_use]
pub const fn vxlan_encap_overhead_bytes(outer_ip: IpAddr) -> u32 {
    match outer_ip {
        IpAddr::V4(_) => VXLAN_IPV4_ENCAP_OVERHEAD_BYTES,
        IpAddr::V6(_) => VXLAN_IPV6_ENCAP_OVERHEAD_BYTES,
    }
}

/// Details of an underlay ACL or security-zone policy denial blocking outer VXLAN packets (#9190).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VxlanUnderlayAclBlock {
    /// Device where the encapsulated outer VXLAN packet was denied.
    pub node: String,
    /// VRF in which the denial occurred.
    pub vrf: String,
    /// Underlay interface where the ACL was applied, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Name of the ACL or security-zone policy that denied the packet.
    pub acl_name: String,
    /// Filter stage (`"ingress"`, `"egress"`, or `"zone_policy"`).
    pub direction: String,
    /// Zero-based matching ACL line index, or `None` for implicit deny.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_line: Option<usize>,
}

/// Underlay interface MTU violation along a VTEP-to-VTEP path (#9190).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VxlanUnderlayMtuViolation {
    /// Device owning the undersized underlay interface.
    pub node: String,
    /// Underlay interface name traversed by the outer VXLAN packet.
    pub interface: String,
    /// Configured interface MTU in bytes.
    pub configured_mtu: u32,
    /// Minimum outer MTU required (`inner_mtu + encap_overhead_bytes`).
    pub required_mtu: u32,
}

/// Per-directed-VTEP-pair underlay reachability verification result (#9190).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VxlanUnderlayPairResult {
    /// Shared VXLAN Network Identifier.
    pub vni: u32,
    /// `true` for an L3 VNI, `false` for an L2 VNI.
    pub is_l3: bool,
    /// Originating VTEP device name.
    pub src_node: String,
    /// Outer source VTEP IP address.
    pub src_vtep_ip: IpAddr,
    /// Target VTEP device name.
    pub dst_node: String,
    /// Outer destination VTEP IP address.
    pub dst_vtep_ip: IpAddr,
    /// Outer VXLAN UDP destination port (typically `4789`).
    pub udp_port: u16,
    /// Encapsulation overhead in bytes (`50` for IPv4, `70` for IPv6).
    pub encap_overhead_bytes: u32,
    /// Minimum required outer MTU (`inner_mtu + encap_overhead_bytes`).
    pub required_outer_mtu: u32,
    /// Concrete underlay dispositions observed across all ECMP paths.
    pub dispositions: BTreeSet<FlowDisposition>,
    /// Symbolic underlay dispositions observed across all ephemeral VXLAN outer UDP source ports.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbolic_dispositions: BTreeSet<FlowDisposition>,
    /// `true` iff all underlay paths are accepted at `dst_node` with no ACL blocks or MTU violations.
    pub reachable: bool,
    /// Underlay ACL or zone-policy denials blocking outer VXLAN traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by_acls: Vec<VxlanUnderlayAclBlock>,
    /// Underlay interface MTU violations encountered along traversed paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mtu_violations: Vec<VxlanUnderlayMtuViolation>,
    /// Concrete underlay traces produced by [`TracerouteEngine`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traces: Vec<Trace>,
}

/// Aggregated VXLAN underlay reachability verification report across all VTEP pairs (#9190).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VxlanUnderlayCheckResult {
    /// Assumed inner payload MTU in bytes.
    pub inner_mtu: u32,
    /// Per-directed-VTEP-pair verification results.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pairs: Vec<VxlanUnderlayPairResult>,
}

impl VxlanUnderlayCheckResult {
    /// Returns `true` if every checked VTEP pair has clean underlay reachability and MTU headroom.
    #[must_use]
    pub fn all_reachable(&self) -> bool {
        self.pairs.iter().all(|pair| pair.reachable)
    }

    /// Returns all VTEP pairs whose underlay verification failed.
    #[must_use]
    pub fn unreachable_pairs(&self) -> Vec<&VxlanUnderlayPairResult> {
        self.pairs.iter().filter(|pair| !pair.reachable).collect()
    }

    /// Returns all VTEP pairs blocked by an underlay ACL or zone policy.
    #[must_use]
    pub fn acl_blocked_pairs(&self) -> Vec<&VxlanUnderlayPairResult> {
        self.pairs
            .iter()
            .filter(|pair| !pair.blocked_by_acls.is_empty())
            .collect()
    }

    /// Returns all VTEP pairs with at least one underlay interface MTU violation.
    #[must_use]
    pub fn mtu_violating_pairs(&self) -> Vec<&VxlanUnderlayPairResult> {
        self.pairs
            .iter()
            .filter(|pair| !pair.mtu_violations.is_empty())
            .collect()
    }
}

/// Verifies outer VTEP-to-VTEP underlay reachability, underlay ACL filtering,
/// and outer MTU headroom (using [`DEFAULT_VXLAN_INNER_MTU_BYTES`] = 1500)
/// for all synthesized VXLAN VTEP pairs in `dataplane` (#9190).
#[must_use]
pub fn verify_vxlan_underlay_reachability(dataplane: &Dataplane) -> VxlanUnderlayCheckResult {
    verify_vxlan_underlay_reachability_with_inner_mtu(dataplane, DEFAULT_VXLAN_INNER_MTU_BYTES)
}

#[derive(PartialEq, Eq, Hash)]
struct UnderlayMemoKey {
    node1: String,
    underlay_vrf: String,
    vtep1: IpAddr,
    node2: String,
    vtep2: IpAddr,
    udp_port: u16,
    required_outer_mtu: u32,
}

/// Verifies outer VTEP-to-VTEP underlay reachability, underlay ACL filtering,
/// and outer MTU headroom (`inner_mtu + 50` for IPv4 outer VTEPs, `inner_mtu + 70`
/// for IPv6 outer VTEPs) for all synthesized VXLAN VTEP pairs in `dataplane` (#9190).
#[must_use]
pub fn verify_vxlan_underlay_reachability_with_inner_mtu(
    dataplane: &Dataplane,
    inner_mtu: u32,
) -> VxlanUnderlayCheckResult {
    let tracer = TracerouteEngine::new(dataplane);
    let symbolic = SymbolicReachabilityEngine::new(dataplane);
    let mut underlay_memo: FxHashMap<UnderlayMemoKey, VxlanUnderlayPairResult> =
        FxHashMap::default();
    let pairs = dataplane
        .topology()
        .vxlan_edges
        .iter()
        .map(|edge| {
            let underlay_vrf = resolve_underlay_vrf(dataplane.snapshot(), &edge.node1, edge.vni);
            let required_outer_mtu =
                inner_mtu.saturating_add(vxlan_encap_overhead_bytes(edge.vtep2));
            let memo_key = UnderlayMemoKey {
                node1: edge.node1.clone(),
                underlay_vrf,
                vtep1: edge.vtep1,
                node2: edge.node2.clone(),
                vtep2: edge.vtep2,
                udp_port: edge.udp_port,
                required_outer_mtu,
            };
            if let Some(cached) = underlay_memo.get(&memo_key) {
                let mut cloned = cached.clone();
                cloned.vni = edge.vni;
                cloned.is_l3 = edge.is_l3;
                return cloned;
            }
            let result = verify_single_vxlan_edge(dataplane, &tracer, &symbolic, edge, inner_mtu);
            underlay_memo.insert(memo_key, result.clone());
            result
        })
        .collect();

    VxlanUnderlayCheckResult { inner_mtu, pairs }
}

fn encode_vxlan_outer_header_space(
    arena: &mut BddArena,
    src_vtep_ip: IpAddr,
    dst_vtep_ip: IpAddr,
    udp_port: u16,
) -> Option<crate::bdd::BddId> {
    let src_prefix = host_ip_prefix(src_vtep_ip)?;
    let dst_prefix = host_ip_prefix(dst_vtep_ip)?;
    let src_bdd = HeaderSpace::encode_src_prefix(arena, src_prefix).ok()?;
    let dst_bdd = HeaderSpace::encode_dst_prefix(arena, dst_prefix).ok()?;
    let proto_bdd = HeaderSpace::encode_ip_protocol(arena, UDP_IP_PROTOCOL).ok()?;
    let dport_range = PortRange::new(udp_port, udp_port).ok()?;
    let dport_bdd = HeaderSpace::encode_dst_port_range(arena, dport_range).ok()?;
    let sport_range =
        PortRange::new(VXLAN_EPHEMERAL_SRC_PORT_START, VXLAN_EPHEMERAL_SRC_PORT_END).ok()?;
    let sport_bdd = HeaderSpace::encode_src_port_range(arena, sport_range).ok()?;

    let mut acc = arena.and(src_bdd, dst_bdd).ok()?;
    acc = arena.and(acc, proto_bdd).ok()?;
    acc = arena.and(acc, dport_bdd).ok()?;
    arena.and(acc, sport_bdd).ok()
}

fn host_ip_prefix(ip: IpAddr) -> Option<HeaderIpPrefix> {
    match ip {
        IpAddr::V4(v4) => HeaderIpv4Prefix::new(v4, 32).ok().map(HeaderIpPrefix::V4),
        IpAddr::V6(v6) => HeaderIpv6Prefix::new(v6, 128).ok().map(HeaderIpPrefix::V6),
    }
}

fn verify_single_vxlan_edge(
    dataplane: &Dataplane,
    engine: &TracerouteEngine<'_>,
    symbolic: &SymbolicReachabilityEngine<'_>,
    edge: &VxlanEdge,
    inner_mtu: u32,
) -> VxlanUnderlayPairResult {
    let encap_overhead_bytes = vxlan_encap_overhead_bytes(edge.vtep2);
    let required_outer_mtu = inner_mtu.saturating_add(encap_overhead_bytes);
    let build_result = |dispositions,
                        symbolic_dispositions,
                        reachable,
                        blocked_by_acls,
                        mtu_violations,
                        traces| VxlanUnderlayPairResult {
        vni: edge.vni,
        is_l3: edge.is_l3,
        src_node: edge.node1.clone(),
        src_vtep_ip: edge.vtep1,
        dst_node: edge.node2.clone(),
        dst_vtep_ip: edge.vtep2,
        udp_port: edge.udp_port,
        encap_overhead_bytes,
        required_outer_mtu,
        dispositions,
        symbolic_dispositions,
        reachable,
        blocked_by_acls,
        mtu_violations,
        traces,
    };

    if edge.vtep1.is_ipv4() != edge.vtep2.is_ipv4() {
        return build_result(
            BTreeSet::from([FlowDisposition::InsufficientInfo]),
            BTreeSet::new(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
    }

    let underlay_vrf = resolve_underlay_vrf(dataplane.snapshot(), &edge.node1, edge.vni);
    let start = StartLocation::node_vrf(edge.node1.clone(), underlay_vrf);
    let outer_flow = Flow {
        src_ip: edge.vtep1,
        dst_ip: edge.vtep2,
        ip_protocol: UDP_IP_PROTOCOL,
        src_port: VXLAN_EPHEMERAL_SRC_PORT_START,
        dst_port: edge.udp_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(0),
    };

    let traces = engine.trace(&start, outer_flow);
    let dispositions: BTreeSet<FlowDisposition> = traces.iter().map(|t| t.disposition).collect();

    let mut acl_blocks = BTreeSet::new();
    let mut mtu_violations = BTreeSet::new();
    for trace in &traces {
        collect_trace_acl_blocks(trace, &mut acl_blocks);
        collect_trace_mtu_violations(
            dataplane.snapshot(),
            trace,
            required_outer_mtu,
            &mut mtu_violations,
        );
    }

    let mut symbolic_dispositions = BTreeSet::new();
    let mut arena = BddArena::new();
    if let Some(header_bdd) =
        encode_vxlan_outer_header_space(&mut arena, edge.vtep1, edge.vtep2, edge.udp_port)
        && let Ok(sym_res) = symbolic.reachability(&mut arena, &start, header_bdd)
    {
        symbolic_dispositions.extend(sym_res.dispositions().keys().copied());
    }

    let all_concrete_accepted = !traces.is_empty()
        && traces.iter().all(|trace| {
            trace.disposition == FlowDisposition::Accepted
                && trace.hops.last().is_some_and(|hop| hop.node == edge.node2)
        });
    let symbolic_clean = symbolic_dispositions
        .iter()
        .all(|&disp| disp == FlowDisposition::Accepted);
    let reachable = all_concrete_accepted
        && symbolic_clean
        && acl_blocks.is_empty()
        && mtu_violations.is_empty();

    build_result(
        dispositions,
        symbolic_dispositions,
        reachable,
        acl_blocks.into_iter().collect(),
        mtu_violations.into_iter().collect(),
        traces,
    )
}

fn collect_trace_acl_blocks(trace: &Trace, out: &mut BTreeSet<VxlanUnderlayAclBlock>) {
    for hop in &trace.hops {
        let mut entered_iface: Option<&str> = None;
        let mut egress_iface: Option<&str> = None;
        let mut push_block =
            |interface: Option<&str>, acl_name: String, direction: &str, matched_line| {
                out.insert(VxlanUnderlayAclBlock {
                    node: hop.node.clone(),
                    vrf: hop.vrf.clone(),
                    interface: interface.map(str::to_string),
                    acl_name,
                    direction: direction.to_string(),
                    matched_line,
                });
            };
        for step in &hop.steps {
            match step {
                TraceHopStep::EnteredInterface { interface } => {
                    entered_iface = Some(interface.as_str());
                }
                TraceHopStep::Routed {
                    action:
                        FibAction::Forward {
                            egress_iface: e, ..
                        }
                        | FibAction::DeliverToSubnet { iface: e },
                    ..
                } => {
                    egress_iface = Some(e.as_str());
                }
                TraceHopStep::DeniedByIngressAcl {
                    acl_name,
                    matched_line,
                } => push_block(entered_iface, acl_name.clone(), "ingress", *matched_line),
                TraceHopStep::DeniedByEgressAcl {
                    acl_name,
                    matched_line,
                } => push_block(egress_iface, acl_name.clone(), "egress", *matched_line),
                TraceHopStep::DeniedByZonePolicy {
                    src_zone,
                    dst_zone,
                    rule_name,
                } => push_block(
                    egress_iface.or(entered_iface),
                    rule_name
                        .clone()
                        .unwrap_or_else(|| format!("{src_zone}->{dst_zone}")),
                    "zone_policy",
                    None,
                ),
                _ => {}
            }
        }
    }
}

fn check_interface_mtu(
    snapshot: &NetworkSnapshot,
    node: &str,
    interface: &str,
    required_mtu: u32,
    out: &mut BTreeSet<VxlanUnderlayMtuViolation>,
) {
    let Some(configured_mtu) = snapshot
        .device(node)
        .and_then(|dev| dev.neutral.interfaces.get(interface))
        .and_then(|iface| iface.mtu)
    else {
        return;
    };
    if configured_mtu < required_mtu {
        out.insert(VxlanUnderlayMtuViolation {
            node: node.to_string(),
            interface: interface.to_string(),
            configured_mtu,
            required_mtu,
        });
    }
}

fn collect_trace_mtu_violations(
    snapshot: &NetworkSnapshot,
    trace: &Trace,
    required_mtu: u32,
    out: &mut BTreeSet<VxlanUnderlayMtuViolation>,
) {
    for hop in &trace.hops {
        for step in &hop.steps {
            match step {
                TraceHopStep::EnteredInterface { interface } => {
                    check_interface_mtu(snapshot, &hop.node, interface, required_mtu, out);
                }
                TraceHopStep::Transmitted {
                    egress_iface,
                    next_hop_node,
                    next_hop_iface,
                } => {
                    check_interface_mtu(snapshot, &hop.node, egress_iface, required_mtu, out);
                    check_interface_mtu(snapshot, next_hop_node, next_hop_iface, required_mtu, out);
                }
                TraceHopStep::DeliveredToSubnet { egress_iface }
                | TraceHopStep::ExitsNetwork { egress_iface } => {
                    check_interface_mtu(snapshot, &hop.node, egress_iface, required_mtu, out);
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::RouteProtocol;
    use hier_config_ir::{
        BgpProcess, DEFAULT_VRF, IpPrefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        NeutralVrf, StaticRoute, StaticRouteNextHop, VxlanVniConfig,
    };
    use hier_config_topology::NetworkSnapshot;
    use std::net::Ipv4Addr;

    #[test]
    fn evpn_one_sided_does_not_leak_without_bgp_redistribute_or_export_rt() {
        let build_node = |vtep: &str,
                          underlay_ip: &str,
                          remote_vtep: &str,
                          underlay_peer: Ipv4Addr,
                          tenant_ip: &str,
                          export_rt: bool,
                          redistribute_connected: bool| {
            let mut cfg = NeutralConfig::new();
            let mut vrf = NeutralVrf {
                name: "tenant".to_string(),
                ..NeutralVrf::default()
            };
            vrf.import_route_targets.insert("auto".to_string());
            if export_rt {
                vrf.export_route_targets.insert("auto".to_string());
            }
            cfg.vrfs.insert("tenant".to_string(), vrf);

            let add_v4_if =
                |dev_cfg: &mut NeutralConfig, name: &str, vrf_opt: Option<&str>, ip: &str| {
                    let mut iface = NeutralInterface::new(name);
                    if let Some(v) = vrf_opt {
                        iface.l3_mut().vrf = Some(v.into());
                    }
                    iface.l3_mut().ipv4_addresses.push(ip.parse().expect("ip"));
                    dev_cfg.interfaces.insert(name.into(), iface);
                };
            add_v4_if(&mut cfg, "Loopback0", None, vtep);
            add_v4_if(&mut cfg, "Ethernet1/1", None, underlay_ip);
            add_v4_if(&mut cfg, "Ethernet1/2", Some("tenant"), tenant_ip);

            cfg.routing_mut().static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.into(),
                prefix: remote_vtep.parse().expect("remote vtep"),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(underlay_peer),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });

            let mut l3_vni = VxlanVniConfig::l3(10001, "tenant");
            l3_vni.source_interface = Some("Loopback0".into());
            cfg.overlays_mut().vxlan_vnis.insert(10001, l3_vni);

            let mut bgp = BgpProcess::new(65000);
            bgp.vrf = "tenant".into();
            bgp.redistribute_connected = redistribute_connected;
            cfg.routing_mut().bgp_processes.push(bgp);

            cfg
        };

        let r1 = build_node(
            "10.0.4.1/32",
            "10.0.3.1/24",
            "10.0.4.2/32",
            Ipv4Addr::new(10, 0, 3, 2),
            "10.0.1.1/24",
            false,
            false,
        );
        let r2 = build_node(
            "10.0.4.2/32",
            "10.0.3.2/24",
            "10.0.4.1/32",
            Ipv4Addr::new(10, 0, 3, 1),
            "10.0.2.1/24",
            true,
            true,
        );

        let snapshot = NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2));
        let dp = Dataplane::from_snapshot(&snapshot);
        assert!(dp.report().converged);

        let pfx_r2: IpPrefix = "10.0.2.0/24".parse().expect("pfx");
        let pfx_r1: IpPrefix = "10.0.1.0/24".parse().expect("pfx");
        assert!(
            dp.vrf_rib("r1", "tenant")
                .and_then(|rib| rib.routes_for_prefix(pfx_r2))
                .is_some_and(|rs| rs.iter().any(|r| r.protocol == RouteProtocol::EvpnType5)),
            "r1 must import 10.0.2.0/24 from r2"
        );
        assert!(
            dp.vrf_rib("r2", "tenant")
                .and_then(|rib| rib.routes_for_prefix(pfx_r1))
                .is_none(),
            "r2 must NOT learn 10.0.1.0/24 from r1"
        );
    }
}
