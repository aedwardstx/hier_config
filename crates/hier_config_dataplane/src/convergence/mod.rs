//! Strict multi-epoch 4-stage control-plane, tunnel, and overlay-routing convergence
//! (`MAX_CONVERGENCE_EPOCHS = 8`), hardware-faithful control-plane packet verifier,
//! BGP session bring-up analyzer, and structured [`AdjacencyObstructionReport`] emitter.
//!
//! Enforces the hardware control-plane packet invariant across all 9 protocol families:
//! - **Originating node (`Hop 0`)**: Router-originated control-plane packets bypass local
//!   egress user interface ACLs unless an explicit local-output filter is configured.
//! - **Transit routers (`Hop 1..N-1`)**: Full ingress + egress interface ACLs, zone-pair
//!   firewalls, NAT/NAT64 (flagging `NatCorrupted5Tuple` on peering 5-tuple mutation),
//!   encap-aware MTU, and TTL decrement.
//! - **Receiving node (`Hop N`)**: Inbound physical/tunnel interface ACL + `CoPP` / `lo0`
//!   loopback receive filter (`BlockedByCoppOrLo0` vs. `BlockedByAcl`).

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::cognitive_complexity
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, FhrpProtocol, NeutralDeviceConfig, NeutralInterface,
    infer_ospf_router_id_for_process,
};
use hier_config_topology::{
    IpOwners, Layer3Topology, NetworkSnapshot, NodeInterface, SdWanOverlayEdge,
    SynthesizedTopology, TunnelEdge, resolve_fhrp_active_owners_with_checks,
    resolve_tunnel_underlay_vrf, synthesize_tunnel_edges,
};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::Dataplane;
use crate::control_plane::{
    ControlPlaneFilters, ControlPlaneOutput, EpochConvergenceWorkspace,
    collect_effective_neighbors_with_dynamic, converge_control_plane_with_workspace,
    resolve_local_bgp_ip,
};
use crate::evpn::SYNTHETIC_L3VPN_VNI_BASE;
use crate::fib::{CompactBoundAction, FibAction, VrfFib};
use crate::header_space::{Flow, TcpFlags};
use crate::isis::{
    compute_isis_adjacencies, resolve_isis_bfd_endpoint, resolve_isis_interface_binding,
};
use crate::mpls::{
    MplsDataplane, TrafficEngineeringDb, compute_mpls_dataplane_with_filters, snapshot_has_mpls,
};
use crate::ospf_advanced::OspfShamLinkSpec;
use crate::rib::TrackEvaluator;
use crate::route_arena::{PackedVrfRib, RouteArena};
use crate::trace_extensions::tunnel_encap_overhead_bytes;
use crate::traceroute::{FlowDisposition, StartLocation, Trace, TraceHopStep, TracerouteEngine};

/// Hard upper bound on multi-epoch `Stage 1 (IGP) <-> Stage 2 (Tunnels/MPLS) <-> Stage 3 (BGP/EVPN)`
/// fixed-point iterations.
pub const MAX_CONVERGENCE_EPOCHS: usize = 8;

/// Default `DiffServ` Code Point (`CS6` = 48, RFC 2474 / RFC 4594) carried by router-originated
/// routing control-plane packets (BGP, OSPF, IS-IS, BFD, LDP, RSVP-TE, PIM, MSDP, VXLAN).
pub const DEFAULT_CONTROL_PLANE_DSCP_CS6: u8 = 48;

/// Control-plane or overlay protocol family evaluated during strict convergence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdjacencyProtocol {
    /// IPv4 or IPv6 BGP (`TCP/179`).
    Bgp,
    /// Multi-Protocol BGP (`VPNv4`/`VPNv6`/`IPv6` unicast).
    MpBgp,
    /// BGP EVPN (`L2VPN EVPN`).
    Evpn,
    /// VXLAN data-plane tunnel (`UDP/4789` or custom VXLAN UDP port).
    Vxlan,
    /// GRE / mGRE / DMVPN tunnel (`IP proto 47`).
    GreTunnel,
    /// `IPsec` / VTI / DMVPN tunnel (`UDP/500, 4500` + `ESP IP proto 50`).
    IpsecTunnel,
    /// SD-WAN overlay tunnel (`UDP/4500` / DTLS + `IPsec`).
    SdWanTunnel,
    /// `OSPFv2` (`IP proto 89`, incl. virtual-links and L3VPN sham-links).
    Ospfv2,
    /// `OSPFv3` (`IP proto 89` over IPv6).
    Ospfv3,
    /// IS-IS L1/L2 (CLNS IIH incl. padded 1497-byte MTU check).
    Isis,
    /// EIGRP (`IP proto 88`).
    Eigrp,
    /// `RIPv2` / `RIPng` (`UDP/520`, `UDP/521`).
    Rip,
    /// MPLS LDP (`UDP/646` discovery hello + `TCP/646` session transport).
    Ldp,
    /// MPLS RSVP-TE (`IP proto 46`).
    RsvpTe,
    /// BFD single-hop (`UDP/3784`, `TTL=255`) or multi-hop (`UDP/4784`).
    Bfd,
    /// VRRP (`IP proto 112`).
    Vrrp,
    /// HSRP (`UDP/1985` v1 / `UDP/2029` v2).
    Hsrp,
    /// PIM (`IP proto 103`).
    Pim,
    /// MSDP (`TCP/639`).
    Msdp,
    /// MLAG / vPC peer-keepalive link.
    MlagKeepalive,
}

impl AdjacencyProtocol {
    /// Returns the canonical `snake_case` protocol identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bgp => "bgp",
            Self::MpBgp => "mp_bgp",
            Self::Evpn => "evpn",
            Self::Vxlan => "vxlan",
            Self::GreTunnel => "gre_tunnel",
            Self::IpsecTunnel => "ipsec_tunnel",
            Self::SdWanTunnel => "sd_wan_tunnel",
            Self::Ospfv2 => "ospfv2",
            Self::Ospfv3 => "ospfv3",
            Self::Isis => "isis",
            Self::Eigrp => "eigrp",
            Self::Rip => "rip",
            Self::Ldp => "ldp",
            Self::RsvpTe => "rsvp_te",
            Self::Bfd => "bfd",
            Self::Vrrp => "vrrp",
            Self::Hsrp => "hsrp",
            Self::Pim => "pim",
            Self::Msdp => "msdp",
            Self::MlagKeepalive => "mlag_keepalive",
        }
    }
}

/// Typed root-cause classification for an obstructed control-plane session or overlay tunnel.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ObstructionCause {
    /// Underlay FIB has no route (or neighbor resolution failed) to the remote endpoint.
    NoUnderlayRoute,
    /// Underlay destination matches a `Null0` / discard blackhole route.
    NullRouted,
    /// Dropped by a transit or receiver interface ACL.
    BlockedByAcl,
    /// Dropped by a stateful/zone-pair firewall security policy.
    BlockedByZonePolicy,
    /// Dropped by the receiving router's `CoPP` (`control-plane host`) or `lo0` loopback filter.
    BlockedByCoppOrLo0,
    /// Protocol is bound to a virtual tunnel interface whose underlay is operationally down.
    BlockedByParentTunnelDown {
        /// Operational-down parent tunnel interface name (e.g. `"Tunnel0"`).
        tunnel_iface: String,
        /// Root cause preventing the parent tunnel from coming up.
        underlay_cause: String,
    },
    /// Tunnel underlay destination recursively resolves through the tunnel itself (`%TUN-5-RECURDOWN`).
    TunnelRecursiveRoutingLoop {
        /// Recursive tunnel interface locked down.
        tunnel_iface: String,
    },
    /// Multi-hop session TTL (`1` or `ebgp-multihop N`) expired before reaching the peer.
    TtlExceededMultihop {
        /// Configured outgoing IP TTL / hop-limit.
        configured_ttl: u8,
        /// Minimum L3 router hops required along the active FIB path.
        required_hops: u8,
    },
    /// Incoming TTL failed Generalized TTL Security Mechanism (`ttl-security hops M`, RFC 5082).
    GtsmTtlTooLow {
        /// Minimum expected TTL at receiver (`255 - (M - 1)`).
        min_expected_ttl: u8,
        /// Actual TTL arriving at receiver.
        observed_ttl: u8,
    },
    /// Transit SNAT/DNAT rewrote the control-plane peering 5-tuple without NAT-T compatibility.
    NatCorrupted5Tuple {
        /// Device performing the NAT translation.
        nat_node: String,
        /// Matched NAT rule name.
        rule_name: String,
    },
    /// Both BGP peers configure `transport connection-mode passive`, so neither sends TCP SYN.
    BothPeersPassive,
    /// VXLAN outer `UDP/4789` underlay reachability between VTEPs is blocked or missing.
    VxlanUnderlayBlocked {
        /// Affected 24-bit VXLAN Network Identifier.
        vni: u32,
        /// Diagnostic detail.
        detail: String,
    },
    /// Link or targeted LDP (`UDP/646` hello or `TCP/646` transport session) failed.
    LdpSessionBlocked {
        /// Diagnostic detail.
        detail: String,
    },
    /// Bound BFD session (`UDP/3784` or `UDP/4784`) failed, tearing down client via fate-sharing.
    BfdSessionDown {
        /// Diagnostic detail.
        detail: String,
    },
    /// FHRP (`VRRP` / `HSRP`) hellos blocked on shared L2 segment, causing dual-Active split-brain.
    FhrpSplitBrain {
        /// VRRP/HSRP group number.
        group_id: u16,
        /// Shared virtual IP owned simultaneously by multiple routers.
        virtual_ip: IpAddr,
    },
    /// Interface or padded CLNS MTU mismatch prevents adjacency formation.
    MtuMismatch {
        /// Local effective MTU in bytes.
        local_mtu: u32,
        /// Remote or path-minimum MTU in bytes.
        remote_mtu: u32,
    },
    /// Protocol authentication (MD5 / SHA / PSK / keychain) mismatch.
    AuthMismatch,
    /// OSPF area ID or stub/NSSA (`E`/`N`-bit) flag mismatch.
    AreaOrStubFlagMismatch {
        /// Diagnostic detail.
        detail: String,
    },
    /// Subset of ECMP underlay branches blocked while others pass (`0 < permitted < total`).
    HalfEcmpBlocked {
        /// Number of ECMP branches that delivered the control-plane packet cleanly.
        permitted_branches: usize,
        /// Total ECMP branches evaluated.
        total_branches: usize,
    },
    /// Protocol configuration incompatibility (e.g. ASN mismatch, network-type mismatch).
    ConfigIncompatible {
        /// Diagnostic detail.
        detail: String,
    },
}

impl ObstructionCause {
    /// Canonical `UPPER_SNAKE_CASE` failure token aligned with `AssertionFailureDiagnosis`.
    #[must_use]
    pub const fn cause_code(&self, protocol: AdjacencyProtocol) -> &'static str {
        match self {
            Self::NoUnderlayRoute => {
                if matches!(protocol, AdjacencyProtocol::IpsecTunnel) {
                    "IPSEC_TUNNEL_DOWN"
                } else {
                    "NO_ROUTE"
                }
            }
            Self::NullRouted => "NULL_ROUTED",
            Self::BlockedByAcl | Self::HalfEcmpBlocked { .. } => "BLOCKED_BY_ACL",
            Self::BlockedByZonePolicy => "BLOCKED_BY_ZONE_POLICY",
            Self::BlockedByCoppOrLo0 => "BLOCKED_BY_COPP_OR_LO0",
            Self::BlockedByParentTunnelDown { .. } => "BLOCKED_BY_PARENT_TUNNEL_DOWN",
            Self::TunnelRecursiveRoutingLoop { .. } => "TUNNEL_RECURSIVE_ROUTING_LOOP",
            Self::TtlExceededMultihop { .. } => "TTL_EXCEEDED_MULTIHOP",
            Self::GtsmTtlTooLow { .. } => "GTSM_TTL_TOO_LOW",
            Self::NatCorrupted5Tuple { .. } => "NAT_CORRUPTED_5TUPLE",
            Self::BothPeersPassive => "BOTH_PEERS_PASSIVE",
            Self::VxlanUnderlayBlocked { .. } => "VXLAN_UNDERLAY_BLOCKED",
            Self::LdpSessionBlocked { .. } => "LDP_SESSION_BLOCKED",
            Self::BfdSessionDown { .. } => "BFD_SESSION_DOWN",
            Self::FhrpSplitBrain { .. } => "FHRP_SPLIT_BRAIN",
            Self::MtuMismatch { .. } => "MTU_EXCEEDED",
            Self::AuthMismatch => {
                if matches!(protocol, AdjacencyProtocol::IpsecTunnel) {
                    "IPSEC_TUNNEL_DOWN"
                } else {
                    "AUTH_MISMATCH"
                }
            }
            Self::AreaOrStubFlagMismatch { .. } | Self::ConfigIncompatible { .. } => {
                "CONFIG_INCOMPATIBLE"
            }
        }
    }
}

/// Pinpointed configuration/policy blame location responsible for an obstruction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObstructionBlame {
    /// Device hostname owning the blocking ACL, firewall policy, or misconfiguration.
    pub device: String,
    /// Interface where the packet was dropped or misconfigured, if applicable.
    pub interface: Option<String>,
    /// VRF context at the point of failure, if applicable.
    pub vrf: Option<String>,
    /// Blocking ACL, zone-pair policy, NAT rule, or `CoPP` filter name.
    pub rule_name: Option<String>,
    /// Zero-based line/rule index inside `rule_name`, if matched explicitly.
    pub matched_line: Option<usize>,
}

/// Structured diagnostic report for a single obstructed control-plane session or overlay tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdjacencyObstructionReport {
    /// Affected control-plane or overlay protocol.
    pub protocol: AdjacencyProtocol,
    /// Local device hostname.
    pub local_node: String,
    /// VRF name (`"default"` for global table).
    pub vrf: String,
    /// Local physical or virtual interface, if bound.
    pub local_interface: Option<String>,
    /// Local peering / tunnel source IP address, if known.
    pub local_ip: Option<IpAddr>,
    /// Remote peer device hostname, if resolved.
    pub remote_node: Option<String>,
    /// Remote physical or virtual interface, if resolved.
    pub remote_interface: Option<String>,
    /// Remote peering / tunnel destination IP address, if known.
    pub remote_ip: Option<IpAddr>,
    /// Typed root-cause classification.
    pub cause: ObstructionCause,
    /// Canonical `UPPER_SNAKE_CASE` token for programmatic matching.
    pub cause_code: String,
    /// Concise human-readable explanation of why the adjacency failed.
    pub summary: String,
    /// Pinpointed blame location (ACL line, zone rule, NAT rule, `CoPP` filter, or tunnel).
    pub blame: Option<ObstructionBlame>,
    /// Representative control-plane witness packet probed across the dataplane.
    pub witness_flow: Option<Flow>,
    /// Packet metadata (`dscp`, `ttl`, etc.) paired with [`Self::witness_flow`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_meta: Option<crate::linux_tc::PacketMeta>,
    /// Concrete hop-by-hop witness traces proving the drop or mutation.
    pub witness_traces: Vec<Trace>,
}

impl AdjacencyObstructionReport {
    /// Returns the representative control-plane [`crate::header_space::FlowWitness`]
    /// (`Flow` + [`crate::linux_tc::PacketMeta`]), if a witness flow was recorded.
    #[must_use]
    pub fn flow_witness(&self) -> Option<crate::header_space::FlowWitness> {
        self.witness_flow
            .map(|flow| crate::header_space::FlowWitness {
                flow,
                meta: self.witness_meta.unwrap_or_default(),
            })
    }

    const fn with_witness_meta(mut self, meta: Option<crate::linux_tc::PacketMeta>) -> Self {
        if self.witness_flow.is_some() && meta.is_some() {
            self.witness_meta = meta;
        }
        self
    }
}

/// Single step in a [`BgpSessionVerificationResult`] bring-up checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpSessionCheckItem {
    /// Check identifier (e.g. `"parent_interface_up"`, `"tcp_initiator"`, `"forward_tcp_179"`).
    pub name: String,
    /// Whether this check passed.
    pub passed: bool,
    /// Human-readable detail.
    pub detail: String,
}

/// Deep single-hop / multi-hop / tunnel-riding BGP session bring-up verification result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpSessionVerificationResult {
    /// `true` iff all reciprocal config, TTL/GTSM, zero-NAT, `CoPP`, BFD, and bidirectional
    /// `TCP/179` checks succeeded for at least one active initiator direction.
    pub established: bool,
    /// Ordered checklist of evaluated bring-up invariants.
    pub checks: Vec<BgpSessionCheckItem>,
    /// Concrete `TCP/179` SYN traces from initiator to listener.
    pub forward_traces: Vec<Trace>,
    /// Concrete `TCP/179` SYN-ACK return traces from listener back to initiator.
    pub return_traces: Vec<Trace>,
    /// Structured obstruction report when `established == false` (or `HalfEcmpBlocked`).
    pub obstruction: Option<AdjacencyObstructionReport>,
}

/// Output of [`converge_strict_multi_epoch`] consumed by [`Dataplane`].
pub(crate) struct StrictConvergenceBundle {
    pub topology: Arc<SynthesizedTopology>,
    pub cp: ControlPlaneOutput,
    pub route_arena: Arc<RouteArena>,
    pub packed_ribs: Arc<BTreeMap<String, BTreeMap<String, PackedVrfRib>>>,
    pub compiled_fibs: Option<Arc<BTreeMap<String, BTreeMap<String, VrfFib>>>>,
    pub mpls: Arc<MplsDataplane>,
    pub obstructions: Vec<AdjacencyObstructionReport>,
    pub epochs: usize,
    pub blocked_pim_ifaces: BTreeSet<(String, String)>,
    pub blocked_msdp_peers: BTreeSet<(String, IpAddr)>,
    pub final_filters: ControlPlaneFilters,
    pub down_tunnel_interfaces: Vec<(String, String)>,
}

// ===========================================================================
// Fast-Path Detection & Vendor-Ext Helpers
// ===========================================================================

fn snapshot_has_fhrp(snapshot: &NetworkSnapshot) -> bool {
    snapshot.devices().values().any(|dev| {
        dev.neutral
            .interfaces
            .values()
            .any(|i| !i.fhrp_groups().is_empty())
    })
}

fn snapshot_is_filter_free(snapshot: &NetworkSnapshot, topo: &SynthesizedTopology) -> bool {
    !snapshot_has_packet_filters_or_nat(snapshot)
        && topo
            .layer3
            .edges()
            .iter()
            .all(|e| e.inline_nfv_chain.is_empty())
        && snapshot.devices().values().all(|dev| {
            let m = &dev.neutral;
            let no_local_out = dev.vendor_ext.as_deref().is_none_or(|ve| {
                !ve.data()
                    .extra_attributes
                    .contains_key("local_output_ipv4_acl")
                    && !ve
                        .data()
                        .extra_attributes
                        .contains_key("local_output_ipv6_acl")
            });
            let no_pbr_or_tc = m.interfaces.values().all(|i| {
                i.security
                    .as_deref()
                    .is_none_or(|s| s.pbr_policy.is_none() && s.ipv6_pbr_policy.is_none())
            });
            no_local_out && no_pbr_or_tc
        })
}

fn dev_has_direct_link_non_acl_hazards(
    dev: &NeutralDeviceConfig,
    ip1: IpAddr,
    ip2: IpAddr,
) -> bool {
    let m = &dev.neutral;
    if dev.vendor_ext.as_deref().is_some_and(|ve| {
        ve.data()
            .extra_attributes
            .contains_key("local_output_ipv4_acl")
            || ve
                .data()
                .extra_attributes
                .contains_key("local_output_ipv6_acl")
    }) {
        return true;
    }
    if m.management.as_deref().is_some_and(|mgmt| {
        mgmt.copp.host_protect_acl_v4.is_some() || mgmt.copp.host_protect_acl_v6.is_some()
    }) {
        return true;
    }
    if let Some(sec) = m.security.as_deref() {
        if !sec.zone_policies.is_empty() {
            return true;
        }
        // Check if any NAT rule could match ip1 or ip2; static NAT for unrelated subnets does not affect link hellos.
        for nr in &sec.nat_rules {
            if nr.match_acl.is_some() {
                return true;
            }
            let touches = |prefix: Option<hier_config_ir::IpPrefix>| {
                prefix.is_some_and(|p| {
                    crate::rib::prefix_contains(p, ip1) || crate::rib::prefix_contains(p, ip2)
                })
            };
            if (nr.match_prefix.is_none() && nr.translated_prefix.is_none())
                || touches(nr.match_prefix)
                || touches(nr.translated_prefix)
            {
                return true;
            }
        }
    }
    m.interfaces.values().any(|i| {
        i.name.eq_ignore_ascii_case("lo0")
            && i.security
                .as_deref()
                .is_some_and(|s| s.ingress_ipv4_acl.is_some() || s.ingress_ipv6_acl.is_some())
    })
}

fn eval_direct_link_ingress_acl(
    dst_node: &str,
    dst_dev: &NeutralDeviceConfig,
    dst_if: &NeutralInterface,
    vrf: &str,
    flow: Flow,
) -> Option<(ObstructionCause, Option<ObstructionBlame>, String)> {
    if flow.src_ip.is_ipv6() {
        if let Some(acl_name) = dst_if.ingress_ipv6_acl()
            && let Some(acl) = dst_dev.neutral.ipv6_acls().and_then(|m| m.get(acl_name))
        {
            let res = crate::acl::test_ipv6_filter_with_config(&dst_dev.neutral, acl, flow);
            if res.action == hier_config_ir::AclAction::Deny {
                return Some((
                    ObstructionCause::BlockedByAcl,
                    Some(ObstructionBlame {
                        device: dst_node.to_string(),
                        interface: Some(dst_if.name.to_string()),
                        vrf: Some(vrf.to_string()),
                        rule_name: Some(acl_name.to_string()),
                        matched_line: res.matched_line,
                    }),
                    format!(
                        "denied by inbound IPv6 ACL '{acl_name}' on {dst_node}[{}]",
                        dst_if.name
                    ),
                ));
            }
        }
    } else if let Some(acl_name) = dst_if.ingress_ipv4_acl()
        && let Some(acl) = dst_dev.neutral.ipv4_acls().and_then(|m| m.get(acl_name))
    {
        let res = crate::acl::test_filter_with_config(&dst_dev.neutral, acl, flow);
        if res.action == hier_config_ir::AclAction::Deny {
            return Some((
                ObstructionCause::BlockedByAcl,
                Some(ObstructionBlame {
                    device: dst_node.to_string(),
                    interface: Some(dst_if.name.to_string()),
                    vrf: Some(vrf.to_string()),
                    rule_name: Some(acl_name.to_string()),
                    matched_line: res.matched_line,
                }),
                format!(
                    "denied by inbound ACL '{acl_name}' on {dst_node}[{}]",
                    dst_if.name
                ),
            ));
        }
    }
    None
}

/// Summary of hop counts observed across all active FIB branches in
/// [`verify_control_plane_packet_fib_only`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FibProbeSummary {
    max_hops: u8,
    #[allow(dead_code)]
    min_hops: u8,
}

/// Fast FIB-only control-plane reachability probe for filter-free snapshots (zero `Trace` allocation).
/// Returns `Some(FibProbeSummary { max_hops, min_hops })` when every active FIB branch reaches
/// `expected_dst_node` within `initial_ttl`, or `None` if any branch fails (caller falls back to
/// full `verify_control_plane_packet` for exact blame).
type L3AdjIndex<'a> = FxHashMap<(&'a str, &'a str), Vec<(&'a str, &'a str, IpAddr)>>;

fn verify_control_plane_packet_fib_only(
    probe_dp: &Dataplane,
    src_node: &str,
    src_vrf: &str,
    expected_dst_node: &str,
    dst_ip: IpAddr,
    initial_ttl: u8,
    l3_adj: &L3AdjIndex<'_>,
) -> Option<FibProbeSummary> {
    let topo = probe_dp.topology();
    let mut queue: std::collections::VecDeque<(&str, &str, u8)> = std::collections::VecDeque::new();
    let mut best_hops: FxHashMap<(&str, &str), u8> = FxHashMap::default();
    queue.push_back((src_node, src_vrf, 0));
    best_hops.insert((src_node, src_vrf), 0);
    let mut max_hops = 0u8;
    let mut min_hops = u8::MAX;
    let mut accepted_any = false;

    while let Some((cur_node, cur_vrf, hops)) = queue.pop_front() {
        let fib = probe_dp.vrf_fib(cur_node, cur_vrf)?;
        let (_, actions) = fib.lookup_bound(dst_ip)?;
        if actions.is_empty() {
            return None;
        }
        let binding = fib.device_binding();
        for &action in actions {
            match action {
                CompactBoundAction::Accept => {
                    if cur_node != expected_dst_node {
                        return None;
                    }
                    accepted_any = true;
                    max_hops = max_hops.max(hops);
                    min_hops = min_hops.min(hops);
                }
                CompactBoundAction::DeliverToSubnet { iface } => {
                    let next_hops = hops.saturating_add(1);
                    if next_hops > initial_ttl {
                        return None;
                    }
                    let iface_name = binding
                        .ifaces
                        .get(usize::from(iface.0))
                        .map_or("", String::as_str);
                    let neighbors = l3_adj.get(&(cur_node, iface_name))?;
                    if neighbors.is_empty() {
                        return None;
                    }
                    let mut delivered = false;
                    for &(peer_node, peer_vrf, _) in neighbors {
                        if peer_node == expected_dst_node
                            && topo
                                .ip_owners
                                .owners_of(peer_vrf, dst_ip)
                                .is_some_and(|s| s.iter().any(|ni| ni.node == expected_dst_node))
                        {
                            delivered = true;
                            accepted_any = true;
                            max_hops = max_hops.max(next_hops);
                            min_hops = min_hops.min(next_hops);
                        }
                    }
                    if !delivered {
                        return None;
                    }
                }
                CompactBoundAction::Forward { iface, arp_ip } => {
                    let next_hops = hops.saturating_add(1);
                    if next_hops > initial_ttl {
                        return None;
                    }
                    let iface_name = binding
                        .ifaces
                        .get(usize::from(iface.0))
                        .map_or("", String::as_str);
                    let mut forwarded = false;
                    if let Some(neighbors) = l3_adj.get(&(cur_node, iface_name)) {
                        for &(peer_node, peer_vrf, ip2) in neighbors {
                            if arp_ip.is_none_or(|ip| ip2 == ip) {
                                forwarded = true;
                                let entry = best_hops.entry((peer_node, peer_vrf));
                                match entry {
                                    std::collections::hash_map::Entry::Vacant(v) => {
                                        v.insert(next_hops);
                                        queue.push_back((peer_node, peer_vrf, next_hops));
                                    }
                                    std::collections::hash_map::Entry::Occupied(mut o) => {
                                        if next_hops > *o.get() && next_hops <= initial_ttl {
                                            o.insert(next_hops);
                                            queue.push_back((peer_node, peer_vrf, next_hops));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if !forwarded {
                        return None;
                    }
                }
                CompactBoundAction::NextVrf { vrf } => {
                    let next_vrf_str = binding
                        .next_vrfs
                        .get(usize::from(vrf.0))
                        .map_or("", String::as_str);
                    if best_hops.insert((cur_node, next_vrf_str), hops).is_none() {
                        queue.push_back((cur_node, next_vrf_str, hops));
                    }
                }
                CompactBoundAction::DropNullRoute => return None,
            }
        }
    }
    if accepted_any {
        Some(FibProbeSummary { max_hops, min_hops })
    } else {
        None
    }
}

/// Memoized destination-based FIB reachability check (`any_permitted`) for filter-free VXLAN underlays.
fn fib_any_path_reaches_memo<'a>(
    probe_dp: &'a Dataplane,
    cur_node: &'a str,
    cur_vrf: &'a str,
    expected_dst_node: &'a str,
    dst_ip: IpAddr,
    ttl_left: u8,
    l3_adj: &L3AdjIndex<'a>,
    fib_cache: &mut FxHashMap<(&'a str, &'a str), Option<&'a VrfFib>>,
    memo: &mut FxHashMap<(&'a str, &'a str), bool>,
) -> bool {
    if let Some(&res) = memo.get(&(cur_node, cur_vrf)) {
        return res;
    }
    if ttl_left == 0 {
        return false;
    }
    // Insert `false` defensively to break any forwarding loops during recursion.
    memo.insert((cur_node, cur_vrf), false);
    let Some(fib) = *fib_cache
        .entry((cur_node, cur_vrf))
        .or_insert_with(|| probe_dp.vrf_fib(cur_node, cur_vrf))
    else {
        return false;
    };
    let Some((_, actions)) = fib.lookup_bound(dst_ip) else {
        return false;
    };
    let binding = fib.device_binding();
    let mut reachable = false;
    for &action in actions {
        match action {
            CompactBoundAction::Accept => {
                if cur_node == expected_dst_node {
                    reachable = true;
                    break;
                }
            }
            CompactBoundAction::DeliverToSubnet { iface } => {
                let iface_name = binding
                    .ifaces
                    .get(usize::from(iface.0))
                    .map_or("", String::as_str);
                if let Some(neighbors) = l3_adj.get(&(cur_node, iface_name)) {
                    for &(peer_node, _, _) in neighbors {
                        if peer_node == expected_dst_node {
                            reachable = true;
                            break;
                        }
                    }
                }
                if reachable {
                    break;
                }
            }
            CompactBoundAction::Forward { iface, arp_ip } => {
                let iface_name = binding
                    .ifaces
                    .get(usize::from(iface.0))
                    .map_or("", String::as_str);
                if let Some(neighbors) = l3_adj.get(&(cur_node, iface_name)) {
                    for &(peer_node, peer_vrf, ip2) in neighbors {
                        if arp_ip.is_none_or(|ip| ip2 == ip)
                            && fib_any_path_reaches_memo(
                                probe_dp,
                                peer_node,
                                peer_vrf,
                                expected_dst_node,
                                dst_ip,
                                ttl_left - 1,
                                l3_adj,
                                fib_cache,
                                memo,
                            )
                        {
                            reachable = true;
                            break;
                        }
                    }
                }
                if reachable {
                    break;
                }
            }
            CompactBoundAction::NextVrf { vrf } => {
                let next_vrf_str = binding
                    .next_vrfs
                    .get(usize::from(vrf.0))
                    .map_or("", String::as_str);
                if fib_any_path_reaches_memo(
                    probe_dp,
                    cur_node,
                    next_vrf_str,
                    expected_dst_node,
                    dst_ip,
                    ttl_left,
                    l3_adj,
                    fib_cache,
                    memo,
                ) {
                    reachable = true;
                    break;
                }
            }
            CompactBoundAction::DropNullRoute => {}
        }
    }
    memo.insert((cur_node, cur_vrf), reachable);
    reachable
}

type SharedPackedRibMap = Arc<BTreeMap<String, BTreeMap<String, PackedVrfRib>>>;
type SharedVrfFibMap = Arc<BTreeMap<String, BTreeMap<String, VrfFib>>>;
type DirectEdgeSrcMap<'a> =
    FxHashMap<(&'a str, &'a str, IpAddr), (IpAddr, &'a str, &'a str, &'a str)>;
type VxlanDstReachCache<'a> = FxHashMap<(IpAddr, &'a str), FxHashMap<(&'a str, &'a str), bool>>;
type FinalConvergedTuple = (
    ControlPlaneOutput,
    Arc<RouteArena>,
    SharedPackedRibMap,
    Option<SharedVrfFibMap>,
);

/// Precomputed joined residual command lines per device, built once per
/// snapshot before Epoch 1 so Stage 1 (IS-IS) and Stage 3 (BGP passive/GTSM/BFD)
/// never re-join `dev.residual.leaf_lineages()` inside inner neighbor loops.
#[derive(Debug, Default)]
struct ResidualLineIndex<'a> {
    per_device: FxHashMap<&'a str, Vec<String>>,
}

impl<'a> ResidualLineIndex<'a> {
    fn from_snapshot(snapshot: &'a NetworkSnapshot) -> Self {
        let mut per_device = FxHashMap::default();
        for (node, dev) in snapshot.devices() {
            if !dev.residual.is_empty() {
                per_device.insert(node.as_str(), residual_joined_lines(dev));
            }
        }
        Self { per_device }
    }

    fn lines_for(&self, device_name: &str) -> &[String] {
        self.per_device.get(device_name).map_or(&[], Vec::as_slice)
    }
}

struct BgpVerificationIndex<'a> {
    ip_to_owners: FxHashMap<IpAddr, Vec<(&'a str, &'a str, &'a str)>>,
    direct_edge_src: DirectEdgeSrcMap<'a>,
    l3_adj: L3AdjIndex<'a>,
    effective_nbrs: FxHashMap<(&'a str, &'a str), Vec<BgpNeighbor>>,
    snapshot_filter_free: bool,
    residual_lines: &'a ResidualLineIndex<'a>,
}

impl<'a> BgpVerificationIndex<'a> {
    fn build(
        snapshot: &'a NetworkSnapshot,
        topo: &'a SynthesizedTopology,
        residual_lines: &'a ResidualLineIndex<'a>,
    ) -> Self {
        let mut ip_to_owners: FxHashMap<IpAddr, Vec<(&'a str, &'a str, &'a str)>> =
            FxHashMap::default();
        let mut effective_nbrs: FxHashMap<(&'a str, &'a str), Vec<BgpNeighbor>> =
            FxHashMap::default();
        for (node, dev) in snapshot.devices() {
            for (if_name, iface) in &dev.neutral.interfaces {
                if !iface.is_enabled() {
                    continue;
                }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                for p in iface.ipv4_addresses() {
                    ip_to_owners.entry(IpAddr::V4(p.addr())).or_default().push((
                        node.as_str(),
                        if_name.as_str(),
                        vrf,
                    ));
                }
                for p in iface.ipv6_addresses() {
                    ip_to_owners.entry(IpAddr::V6(p.addr())).or_default().push((
                        node.as_str(),
                        if_name.as_str(),
                        vrf,
                    ));
                }
            }
            for bgp in &dev.neutral.routing.bgp_processes {
                let nbrs =
                    collect_effective_neighbors_with_dynamic(node, &dev.neutral, bgp, snapshot);
                effective_nbrs.insert((node.as_str(), bgp.vrf.as_str()), nbrs);
            }
        }
        let snapshot_filter_free = snapshot_is_filter_free(snapshot, topo);
        let mut direct_edge_src: DirectEdgeSrcMap<'a> = FxHashMap::default();
        let mut l3_adj: L3AdjIndex<'a> = FxHashMap::default();
        for edge in topo.layer3.edges() {
            if edge.inline_nfv_chain.is_empty() {
                direct_edge_src
                    .entry((edge.node1.node.as_str(), edge.vrf.as_str(), edge.ip2))
                    .or_insert((
                        edge.ip1,
                        edge.node1.interface.as_str(),
                        edge.node2.node.as_str(),
                        edge.node2.interface.as_str(),
                    ));
            }
            if snapshot_filter_free {
                let peer_node = edge.node2.node.as_str();
                let peer_vrf = snapshot
                    .device(peer_node)
                    .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
                    .and_then(|i| i.vrf())
                    .unwrap_or(DEFAULT_VRF);
                l3_adj
                    .entry((edge.node1.node.as_str(), edge.node1.interface.as_str()))
                    .or_default()
                    .push((peer_node, peer_vrf, edge.ip2));
            }
        }
        Self {
            ip_to_owners,
            direct_edge_src,
            l3_adj,
            effective_nbrs,
            snapshot_filter_free,
            residual_lines,
        }
    }
}

fn snapshot_has_packet_filters_or_nat(snapshot: &NetworkSnapshot) -> bool {
    snapshot.devices().values().any(|dev| {
        let m = &dev.neutral;
        if let Some(sec) = m.security.as_deref()
            && (!sec.zone_policies.is_empty() || !sec.nat_rules.is_empty())
        {
            return true;
        }
        if m.management.as_deref().is_some_and(|mgmt| {
            mgmt.copp.host_protect_acl_v4.is_some() || mgmt.copp.host_protect_acl_v6.is_some()
        }) {
            return true;
        }
        m.interfaces.values().any(|i| {
            i.security.as_deref().is_some_and(|s| {
                s.ingress_ipv4_acl.is_some()
                    || s.egress_ipv4_acl.is_some()
                    || s.ingress_ipv6_acl.is_some()
                    || s.egress_ipv6_acl.is_some()
            })
        })
    })
}

fn topology_has_strict_convergence_hazards(raw_topo: &SynthesizedTopology) -> bool {
    !raw_topo.tunnel_edges.is_empty()
        || !raw_topo.down_ipsec_tunnels.is_empty()
        || !raw_topo.vxlan_edges.is_empty()
        || !raw_topo.sdwan_overlay_edges.is_empty()
        || !raw_topo.mlag_pairs.is_empty()
}

fn snapshot_has_strict_convergence_hazards(
    snapshot: &NetworkSnapshot,
    raw_topo: &SynthesizedTopology,
) -> bool {
    if snapshot.devices().len() <= 1 {
        return false;
    }
    if snapshot_has_packet_filters_or_nat(snapshot)
        || topology_has_strict_convergence_hazards(raw_topo)
        || snapshot_has_mpls(snapshot)
    {
        return true;
    }
    snapshot.devices().values().any(|dev| {
        if dev.vendor_ext.as_deref().is_some_and(|ve| {
            !ve.data().extra_attributes.is_empty() || !ve.data().interface_extra_kv.is_empty()
        }) {
            return true;
        }
        let m = &dev.neutral;
        m.interfaces.values().any(|i| {
            i.tunnel.is_some()
                || i.bfd().is_some()
                || i.isis().is_some()
                || !i.fhrp_groups().is_empty()
        }) || m.routing.bgp_processes.iter().any(|b| {
            !b.interface_neighbors.is_empty()
                || b.neighbors.values().any(|n| {
                    let eff = b.effective_neighbor(n);
                    eff.ebgp_multihop.is_some() || eff.password.is_some()
                })
        }) || m.routing.ospf_processes.iter().any(|o| {
            o.advanced
                .as_deref()
                .is_some_and(|a| !a.virtual_links.is_empty())
        })
    })
}

fn vendor_extra_attr<'a>(dev: &'a NeutralDeviceConfig, key: &str) -> Option<&'a str> {
    dev.vendor_ext
        .as_deref()?
        .data()
        .extra_attributes
        .get(key)
        .map(String::as_str)
}

fn vendor_iface_kv<'a>(dev: &'a NeutralDeviceConfig, iface: &str, key: &str) -> Option<&'a str> {
    dev.vendor_ext
        .as_deref()?
        .data()
        .interface_extra_kv
        .get(iface)?
        .get(key)
        .map(String::as_str)
}

fn residual_joined_lines(dev: &NeutralDeviceConfig) -> Vec<String> {
    if dev.residual.is_empty() {
        return Vec::new();
    }
    dev.residual
        .leaf_lineages()
        .into_iter()
        .map(|l| l.join(" "))
        .collect()
}

fn is_bgp_neighbor_passive(
    dev: &NeutralDeviceConfig,
    peer_ip: IpAddr,
    precomputed_lines: Option<&[String]>,
) -> bool {
    if dev.vendor_ext.is_some() {
        let key = format!("bgp_passive:{peer_ip}");
        if vendor_extra_attr(dev, &key)
            .or_else(|| vendor_extra_attr(dev, "bgp_passive"))
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        {
            return true;
        }
    }
    if dev.residual.is_empty() {
        return false;
    }
    let needle = peer_ip.to_string();
    let owned_lines;
    let lines: &[String] = if let Some(slice) = precomputed_lines {
        slice
    } else {
        owned_lines = residual_joined_lines(dev);
        &owned_lines
    };
    lines.iter().any(|cmd| {
        cmd.contains(&needle)
            && (cmd.contains("connection-mode passive") || cmd.ends_with(" passive"))
    })
}

fn bgp_neighbor_ttl_security(
    dev: &NeutralDeviceConfig,
    peer_ip: IpAddr,
    precomputed_lines: Option<&[String]>,
) -> Option<u8> {
    if dev.vendor_ext.is_some() {
        let key = format!("bgp_ttl_security:{peer_ip}");
        if let Some(raw) = vendor_extra_attr(dev, &key)
            && let Ok(hops) = raw.trim().parse::<u8>()
        {
            return Some(hops.max(1));
        }
    }
    if dev.residual.is_empty() {
        return None;
    }
    let needle = peer_ip.to_string();
    let owned_lines;
    let lines: &[String] = if let Some(slice) = precomputed_lines {
        slice
    } else {
        owned_lines = residual_joined_lines(dev);
        &owned_lines
    };
    for cmd in lines {
        if cmd.contains(&needle)
            && let Some(rest) = cmd.split("ttl-security hops ").nth(1)
            && let Some(tok) = rest.split_whitespace().next()
            && let Ok(hops) = tok.parse::<u8>()
        {
            return Some(hops.max(1));
        }
    }
    None
}

fn bgp_neighbor_bfd_enabled(
    dev: &NeutralDeviceConfig,
    peer_ip: IpAddr,
    precomputed_lines: Option<&[String]>,
) -> bool {
    if dev.vendor_ext.is_some() {
        let key = format!("bgp_bfd:{peer_ip}");
        if vendor_extra_attr(dev, &key)
            .or_else(|| vendor_extra_attr(dev, "bgp_bfd"))
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        {
            return true;
        }
    }
    if dev.residual.is_empty() {
        return false;
    }
    let needle = peer_ip.to_string();
    let owned_lines;
    let lines: &[String] = if let Some(slice) = precomputed_lines {
        slice
    } else {
        owned_lines = residual_joined_lines(dev);
        &owned_lines
    };
    lines.iter().any(|cmd| {
        cmd.contains(&needle) && (cmd.contains("fall-over bfd") || cmd.ends_with(" bfd"))
    })
}

fn isis_hello_padding_disabled(
    dev: &NeutralDeviceConfig,
    iface_name: &str,
    precomputed_lines: Option<&[String]>,
) -> bool {
    if vendor_iface_kv(dev, iface_name, "isis_hello_padding").is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "false" | "disable" | "disabled" | "0"
        )
    }) {
        return true;
    }
    if dev.residual.is_empty() {
        return false;
    }
    let owned_lines;
    let lines: &[String] = if let Some(slice) = precomputed_lines {
        slice
    } else {
        owned_lines = residual_joined_lines(dev);
        &owned_lines
    };
    lines.iter().any(|cmd| {
        cmd.contains("hello")
            && cmd.contains("padding")
            && (cmd.contains("no ") || cmd.contains("disable"))
    })
}

#[derive(Debug, Clone)]
struct ConfiguredShamLink {
    local_node: String,
    vrf: String,
    area: u32,
    local_ip: IpAddr,
    remote_ip: IpAddr,
    cost: u32,
}

fn parse_configured_sham_links(snapshot: &NetworkSnapshot) -> Vec<ConfiguredShamLink> {
    let mut out = Vec::new();
    for (node, dev) in snapshot.devices() {
        let Some(ve) = dev.vendor_ext.as_deref() else {
            continue;
        };
        for (k, val) in &ve.data().extra_attributes {
            let Some(rest) = k.strip_prefix("ospf_sham_link:") else {
                continue;
            };
            let mut parts = rest.rsplitn(2, ':');
            let Some(area_str) = parts.next() else {
                continue;
            };
            let Some(vrf_str) = parts.next() else {
                continue;
            };
            let Ok(area) = area_str.trim().parse::<u32>() else {
                continue;
            };
            let cols: Vec<&str> = val.split(',').map(str::trim).collect();
            if cols.len() < 2 {
                continue;
            }
            let (Ok(local_ip), Ok(remote_ip)) =
                (cols[0].parse::<IpAddr>(), cols[1].parse::<IpAddr>())
            else {
                continue;
            };
            let cost = cols
                .get(2)
                .and_then(|c| c.parse::<u32>().ok())
                .unwrap_or(1)
                .max(1);
            out.push(ConfiguredShamLink {
                local_node: node.clone(),
                vrf: vrf_str.trim().to_string(),
                area,
                local_ip,
                remote_ip,
                cost,
            });
        }
    }
    out
}

// ===========================================================================
// Lightweight Probe Dataplane & Hardware-Faithful Control-Plane Verifier
// ===========================================================================

fn build_probe_dataplane(
    snapshot: &Arc<NetworkSnapshot>,
    topology: &Arc<SynthesizedTopology>,
    route_arena: &Arc<RouteArena>,
    packed_ribs: &Arc<BTreeMap<String, BTreeMap<String, PackedVrfRib>>>,
    compiled_fibs: Option<&Arc<BTreeMap<String, BTreeMap<String, VrfFib>>>>,
    tracks: &TrackEvaluator,
) -> Dataplane {
    Dataplane::from_probe_parts(
        Arc::clone(snapshot),
        Arc::clone(topology),
        Arc::clone(route_arena),
        Arc::clone(packed_ribs),
        compiled_fibs.map(Arc::clone),
        tracks.clone(),
    )
}

#[derive(Debug, Clone)]
struct PacketProbeOutcome {
    all_permitted: bool,
    any_permitted: bool,
    permitted_branches: usize,
    total_branches: usize,
    max_hops: u8,
    min_mtu_along_path: u32,
    failure_cause: Option<ObstructionCause>,
    blame: Option<ObstructionBlame>,
    detail: String,
    traces: Vec<Trace>,
    witness_meta: Option<crate::linux_tc::PacketMeta>,
}

fn hop_ingress_iface(hop: &crate::traceroute::TraceHop) -> Option<String> {
    hop.steps.iter().find_map(|s| {
        if let TraceHopStep::EnteredInterface { interface } = s {
            Some(interface.clone())
        } else {
            None
        }
    })
}

fn hop_egress_iface(hop: &crate::traceroute::TraceHop) -> Option<String> {
    hop.steps.iter().find_map(|s| match s {
        TraceHopStep::Transmitted { egress_iface, .. }
        | TraceHopStep::DeliveredToSubnet { egress_iface }
        | TraceHopStep::NeighborUnreachable { egress_iface, .. }
        | TraceHopStep::ExitsNetwork { egress_iface }
        | TraceHopStep::Routed {
            action:
                FibAction::Forward { egress_iface, .. }
                | FibAction::DeliverToSubnet {
                    iface: egress_iface,
                },
            ..
        } => Some(egress_iface.clone()),
        _ => None,
    })
}

mod epochs;
mod overlay;
#[cfg(test)]
mod tests;
mod tunnels;

pub(crate) use epochs::converge_strict_multi_epoch;
pub(crate) use tunnels::verify_bgp_session_internal;
