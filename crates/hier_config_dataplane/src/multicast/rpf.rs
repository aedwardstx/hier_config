#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::collapsible_if,
    clippy::option_if_let_else
)]
//! Multi-table Reverse Path Forwarding (`RPF`) resolver and `SAFI 2` (`MBGP`)
//! control-plane convergence.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, MulticastEcmpMode, PimMode, RoutePolicyContext,
    RouteSourceProtocol, RpfLookupMode, evaluate_route_policy_full,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::rib::{RibNextHop, VrfRib};
use crate::route_arena::{PackedVrfRib, RouteArena};

/// Maximum recursion depth when resolving indirect BGP/static RPF next-hops or leaked VRFs.
const MAX_RPF_RECURSION: usize = 8;

/// Converged BGP `SAFI 2` (`ipv4/ipv6 multicast`) route entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbgpRoute {
    /// Advertised source prefix.
    pub prefix: IpPrefix,
    /// Next-hop IP address.
    pub next_hop_ip: IpAddr,
    /// Immediate upstream L3 router name on the path toward `next_hop_ip`.
    pub peer_node: String,
    /// Outgoing/RPF interface on the local router toward `next_hop_ip`.
    pub rpf_iface: Option<String>,
    /// Administrative distance (`20` eBGP / `200` iBGP).
    pub admin_distance: u8,
    /// BGP local preference.
    pub local_pref: u32,
    /// AS-path length.
    pub as_path_len: usize,
}

/// Which routing table satisfied an RPF lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpfSource {
    /// Directly connected subnet on the local router.
    Connected,
    /// Static multicast route (`ip mroute` / `ipv6 mroute`).
    StaticMroute,
    /// Multiprotocol BGP `SAFI 2` (`address-family ipv4/ipv6 multicast`).
    MbgpSafi2,
    /// Converged unicast RIB (`Loc-RIB`).
    UnicastRib,
    /// BGP NG-MVPN Upstream Multicast Hop (`UMH`) via `VPNv4`/`VPNv6`.
    MvpnUmh,
}

impl RpfSource {
    /// Canonical string label for reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::StaticMroute => "static_mroute",
            Self::MbgpSafi2 => "mbgp_safi2",
            Self::UnicastRib => "unicast_rib",
            Self::MvpnUmh => "mvpn_umh",
        }
    }
}

/// Single candidate RPF next-hop before ECMP tie-breaking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpfCandidate {
    /// Incoming interface expected for packets from the target source/RP.
    pub incoming_iface: String,
    /// Optional upstream neighbor router name across L3 topology.
    pub upstream_node: Option<String>,
    /// Optional upstream neighbor IP address.
    pub upstream_ip: Option<IpAddr>,
    /// Table that provided this RPF entry.
    pub source: RpfSource,
    /// Matched prefix length (`0..=128`).
    pub prefix_len: u8,
    /// Administrative distance (lower is preferred).
    pub admin_distance: u8,
    /// Route metric (lower is preferred).
    pub metric: u32,
}

/// Outcome of an RPF lookup for `(node, vrf, target_ip)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RpfOutcome {
    /// Target source is directly connected on `incoming_iface`.
    DirectlyConnected {
        /// Local interface owning the source subnet.
        incoming_iface: String,
    },
    /// Valid RPF neighbor resolved on a PIM-enabled (or directly connected) interface.
    Resolved {
        /// Expected incoming interface.
        incoming_iface: String,
        /// Upstream neighbor node name (if resolved via L3 topology).
        upstream_node: Option<String>,
        /// Upstream neighbor IP address.
        upstream_ip: Option<IpAddr>,
        /// Winning table source.
        source: RpfSource,
        /// Matched prefix length.
        prefix_len: u8,
        /// Administrative distance.
        admin_distance: u8,
        /// Number of equal-cost RPF candidates considered.
        ecmp_count: usize,
    },
    /// Route exists via `incoming_iface`, but PIM is NOT enabled on that interface (unicast-vs-PIM blackhole!).
    InterfaceNoPim {
        /// Interface selected by unicast/mroute lookup that lacks PIM.
        incoming_iface: String,
        /// Upstream neighbor node if known.
        upstream_node: Option<String>,
        /// Table that provided the route.
        source: RpfSource,
    },
    /// No route to the source or RP exists in any RPF table.
    NoRoute,
}

impl RpfOutcome {
    /// Returns `true` if RPF succeeded (`DirectlyConnected` or `Resolved`).
    #[must_use]
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::DirectlyConnected { .. } | Self::Resolved { .. })
    }

    /// Returns the expected incoming interface if any.
    #[must_use]
    pub const fn incoming_iface(&self) -> Option<&str> {
        match self {
            Self::DirectlyConnected { incoming_iface }
            | Self::Resolved { incoming_iface, .. }
            | Self::InterfaceNoPim { incoming_iface, .. } => Some(incoming_iface.as_str()),
            Self::NoRoute => None,
        }
    }

    /// Returns the upstream neighbor node name if resolved.
    #[must_use]
    pub fn upstream_node(&self) -> Option<&str> {
        match self {
            Self::Resolved { upstream_node, .. } | Self::InterfaceNoPim { upstream_node, .. } => {
                upstream_node.as_deref()
            }
            Self::DirectlyConnected { .. } | Self::NoRoute => None,
        }
    }

    /// Short status string for question tables.
    #[must_use]
    pub const fn status_str(&self) -> &'static str {
        match self {
            Self::DirectlyConnected { .. } => "directly_connected",
            Self::Resolved { .. } => "ok",
            Self::InterfaceNoPim { .. } => "no_pim_on_rpf_interface",
            Self::NoRoute => "no_rpf_route",
        }
    }
}

fn eval_mbgp_policy(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    policy_name: Option<&str>,
    prefix: IpPrefix,
    next_hop: IpAddr,
    local_pref: &mut u32,
    as_path_len: &mut usize,
    is_ebgp: bool,
) -> bool {
    let Some(pname) = policy_name else {
        return true;
    };
    let Some(pol) = dev_cfg.neutral.policy.route_policies.get(pname) else {
        return true;
    };
    let mut ctx = RoutePolicyContext {
        prefix,
        next_hop: Some(next_hop),
        metric: 0,
        local_preference: *local_pref,
        communities: BTreeSet::new(),
        as_path: vec![65000; *as_path_len],
        origin: None,
        tag: None,
        color: None,
        color2: None,
        satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
        source_vrf: None,
        next_hop_self: false,
        protocol: None,
        weight: None,
        source_protocol: Some(RouteSourceProtocol::Bgp),
        is_external_route: is_ebgp,
    };
    let allowed = evaluate_route_policy_full(
        pol,
        &mut ctx,
        &dev_cfg.neutral.policy.prefix_lists,
        &dev_cfg.neutral.policy.community_lists,
        &dev_cfg.neutral.policy.as_path_lists,
        dev_cfg.neutral.ipv4_acls_or_empty(),
        &dev_cfg.neutral.policy.route_policies,
    );
    if allowed {
        *local_pref = ctx.local_preference;
        *as_path_len = ctx.as_path.len();
    }
    allowed
}

/// Finds the first-hop `(local_iface, immediate_neighbor_node)` from `src` toward `dst`
/// across the L3 topology (handling both direct eBGP/iBGP and multi-hop loopback sessions).
fn resolve_first_hop_toward_node(
    node: &str,
    target_node: &str,
    topology: &SynthesizedTopology,
) -> Option<(String, String)> {
    if let Some(iface) = find_local_iface_to_neighbor(node, target_node, topology) {
        return Some((iface, target_node.to_string()));
    }
    if node == target_node {
        return None;
    }
    let mut adj: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for edge in topology.layer3.edges() {
        adj.entry(edge.node1.node.clone())
            .or_default()
            .push((edge.node1.interface.clone(), edge.node2.node.clone()));
        adj.entry(edge.node2.node.clone())
            .or_default()
            .push((edge.node2.interface.clone(), edge.node1.node.clone()));
    }
    for nbrs in adj.values_mut() {
        nbrs.sort();
    }
    let mut first_hop: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    visited.insert(node.to_string());
    if let Some(nbrs) = adj.get(node) {
        for (iface, nbr) in nbrs {
            if visited.insert(nbr.clone()) {
                first_hop.insert(nbr.clone(), (iface.clone(), nbr.clone()));
                queue.push_back(nbr.clone());
            }
        }
    }
    while let Some(cur) = queue.pop_front() {
        if cur == target_node {
            return first_hop.remove(&cur);
        }
        let Some(fh) = first_hop.get(&cur).cloned() else {
            continue;
        };
        if let Some(nbrs) = adj.get(&cur) {
            for (_iface, next) in nbrs {
                if visited.insert(next.clone()) {
                    first_hop.insert(next.clone(), fh.clone());
                    queue.push_back(next.clone());
                }
            }
        }
    }
    None
}

/// Converges `SAFI 2` (`address-family ipv4/ipv6 multicast`) BGP tables across the snapshot.
#[must_use]
pub fn converge_mbgp_safi2(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>> {
    let mut ribs: BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>> = BTreeMap::new();

    // Map IP -> (device_name, iface_name) for peer resolution.
    let mut ip_to_owner: BTreeMap<IpAddr, (String, String)> = BTreeMap::new();
    let mut node_ips: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        for (if_name, iface) in &dev_cfg.neutral.interfaces {
            if !iface.is_enabled() {
                continue;
            }
            for p4 in iface.ipv4_addresses() {
                let ip = IpAddr::V4(p4.addr());
                ip_to_owner.insert(ip, (dev_name.clone(), if_name.clone()));
                node_ips.entry(dev_name.clone()).or_default().insert(ip);
            }
            for p6 in iface.ipv6_addresses() {
                let ip = IpAddr::V6(p6.addr());
                ip_to_owner.insert(ip, (dev_name.clone(), if_name.clone()));
                node_ips.entry(dev_name.clone()).or_default().insert(ip);
            }
        }
    }

    // Seed locally originated SAFI 2 networks.
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mbgp) = dev_cfg.neutral.multicast().and_then(|m| m.mbgp.as_ref()) else {
            continue;
        };
        let entry = ribs.entry(dev_name.clone()).or_default();
        for p4 in &mbgp.networks_v4 {
            let pfx = IpPrefix::V4(*p4);
            entry.insert(
                pfx,
                MbgpRoute {
                    prefix: pfx,
                    next_hop_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    peer_node: dev_name.clone(),
                    rpf_iface: None,
                    admin_distance: 0,
                    local_pref: 100,
                    as_path_len: 0,
                },
            );
        }
        for p6 in &mbgp.networks_v6 {
            let pfx = IpPrefix::V6(*p6);
            entry.insert(
                pfx,
                MbgpRoute {
                    prefix: pfx,
                    next_hop_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    peer_node: dev_name.clone(),
                    rpf_iface: None,
                    admin_distance: 0,
                    local_pref: 100,
                    as_path_len: 0,
                },
            );
        }
    }

    // Fixed-point propagation across activated SAFI 2 neighbors (bounded at 16 iterations).
    for _ in 0..16 {
        let mut changed = false;
        let current = ribs.clone();
        for (dev_name, dev_cfg) in snapshot.devices() {
            let Some(mbgp) = dev_cfg.neutral.multicast().and_then(|m| m.mbgp.as_ref()) else {
                continue;
            };
            let local_as = dev_cfg
                .neutral
                .routing
                .bgp_processes
                .first()
                .map_or(65000, |b| b.local_as);
            let local_ips = node_ips.get(dev_name);

            for nbr in &mbgp.neighbors {
                let Some((peer_node, _peer_if)) = ip_to_owner.get(&nbr.peer_ip) else {
                    continue;
                };
                if peer_node == dev_name {
                    continue;
                }
                let Some(peer_cfg) = snapshot.devices().get(peer_node) else {
                    continue;
                };
                let Some(peer_routes) = current.get(peer_node) else {
                    continue;
                };
                let peer_as = nbr.remote_as.unwrap_or_else(|| {
                    peer_cfg
                        .neutral
                        .routing
                        .bgp_processes
                        .first()
                        .map_or(local_as, |b| b.local_as)
                });
                let is_ebgp = peer_as != local_as;
                let ad = if is_ebgp { 20 } else { 200 };
                let fh = resolve_first_hop_toward_node(dev_name, peer_node, topology);
                let rpf_iface = fh.as_ref().map(|(i, _)| i.clone());
                let upstream_hop_node = fh
                    .as_ref()
                    .map_or_else(|| peer_node.clone(), |(_, n)| n.clone());

                // Check if remote peer has an outbound policy toward this router.
                let peer_out_pol = peer_cfg
                    .neutral
                    .multicast()
                    .and_then(|m| m.mbgp.as_ref())
                    .and_then(|pm| {
                        pm.neighbors
                            .iter()
                            .find(|pn| local_ips.is_some_and(|ips| ips.contains(&pn.peer_ip)))
                    })
                    .and_then(|pn| pn.route_policy_out.as_deref());

                for (pfx, r) in peer_routes {
                    if matches!(pfx, IpPrefix::V4(_)) && !nbr.activate_v4 {
                        continue;
                    }
                    if matches!(pfx, IpPrefix::V6(_)) && !nbr.activate_v6 {
                        continue;
                    }
                    if r.peer_node == *dev_name {
                        continue;
                    }
                    let mut lp = r.local_pref;
                    let mut as_len = r.as_path_len + usize::from(is_ebgp);

                    if !eval_mbgp_policy(
                        peer_cfg,
                        peer_out_pol,
                        *pfx,
                        nbr.peer_ip,
                        &mut lp,
                        &mut as_len,
                        is_ebgp,
                    ) {
                        continue;
                    }
                    if !eval_mbgp_policy(
                        dev_cfg,
                        nbr.route_policy_in.as_deref(),
                        *pfx,
                        nbr.peer_ip,
                        &mut lp,
                        &mut as_len,
                        is_ebgp,
                    ) {
                        continue;
                    }

                    let cand = MbgpRoute {
                        prefix: *pfx,
                        next_hop_ip: nbr.peer_ip,
                        peer_node: upstream_hop_node.clone(),
                        rpf_iface: rpf_iface.clone(),
                        admin_distance: ad,
                        local_pref: lp,
                        as_path_len: as_len,
                    };
                    let dev_rib = ribs.entry(dev_name.clone()).or_default();
                    let replace = match dev_rib.get(pfx) {
                        None => true,
                        Some(existing) => {
                            (
                                cand.admin_distance,
                                std::cmp::Reverse(cand.local_pref),
                                cand.as_path_len,
                                cand.next_hop_ip,
                            ) < (
                                existing.admin_distance,
                                std::cmp::Reverse(existing.local_pref),
                                existing.as_path_len,
                                existing.next_hop_ip,
                            )
                        }
                    };
                    if replace {
                        dev_rib.insert(*pfx, cand);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    ribs
}

/// Finds a local interface on `node` that connects directly to `peer_node` in `topology`.
#[must_use]
pub fn find_local_iface_to_neighbor(
    node: &str,
    peer_node: &str,
    topology: &SynthesizedTopology,
) -> Option<String> {
    for edge in topology.layer3.edges() {
        if edge.node1.node == node && edge.node2.node == peer_node {
            return Some(edge.node1.interface.clone());
        }
        if edge.node2.node == node && edge.node1.node == peer_node {
            return Some(edge.node2.interface.clone());
        }
    }
    None
}

/// Finds the remote peer `(node, interface)` across `topology.l3_edges` from `(node, iface)`.
#[must_use]
pub fn find_l3_peer_on_iface(
    node: &str,
    iface: &str,
    topology: &SynthesizedTopology,
) -> Vec<(String, String)> {
    let mut peers = Vec::new();
    for edge in topology.layer3.edges() {
        if edge.node1.node == node && edge.node1.interface == iface {
            peers.push((edge.node2.node.clone(), edge.node2.interface.clone()));
        } else if edge.node2.node == node && edge.node2.interface == iface {
            peers.push((edge.node1.node.clone(), edge.node1.interface.clone()));
        }
    }
    peers.sort();
    peers.dedup();
    peers
}

fn peer_primary_ip_on_iface(
    snapshot: &NetworkSnapshot,
    peer_node: &str,
    peer_iface: &str,
    want_v6: bool,
) -> Option<IpAddr> {
    let iface = snapshot
        .devices()
        .get(peer_node)?
        .neutral
        .interfaces
        .get(peer_iface)?;
    if want_v6 {
        iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))
    } else {
        iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
    }
}

fn ip_matches_prefix(ip: IpAddr, prefix: IpPrefix) -> bool {
    match (ip, prefix) {
        (IpAddr::V4(v4), IpPrefix::V4(p4)) => {
            let plen = p4.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u32::MAX << (32 - u32::from(plen));
                (u32::from(v4) & mask) == (u32::from(p4.addr()) & mask)
            }
        }
        (IpAddr::V6(v6), IpPrefix::V6(p6)) => {
            let plen = p6.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u128::MAX << (128 - u32::from(plen));
                (u128::from(v6) & mask) == (u128::from(p6.addr()) & mask)
            }
        }
        _ => false,
    }
}

const fn prefix_len(p: IpPrefix) -> u8 {
    match p {
        IpPrefix::V4(v4) => v4.prefix_len(),
        IpPrefix::V6(v6) => v6.prefix_len(),
    }
}

/// Deterministic FNV-1a hash for `MulticastEcmpMode::{SourceHash, SourceGroupHash}`.
fn multicast_ecmp_hash(source: IpAddr, group: Option<IpAddr>, mode: MulticastEcmpMode) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |acc: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *acc ^= u64::from(b);
            *acc = acc.wrapping_mul(0x0100_0000_01b3);
        }
    };
    match source {
        IpAddr::V4(v4) => feed(&mut h, &v4.octets()),
        IpAddr::V6(v6) => feed(&mut h, &v6.octets()),
    }
    if mode == MulticastEcmpMode::SourceGroupHash {
        if let Some(g) = group {
            match g {
                IpAddr::V4(v4) => feed(&mut h, &v4.octets()),
                IpAddr::V6(v6) => feed(&mut h, &v6.octets()),
            }
        }
    }
    h
}

/// Recursively resolves an indirect next-hop IP (e.g. iBGP loopback or static route next-hop)
/// to `(egress_iface, immediate_nh_ip, resolved_vrf)` across connected subnets and `packed_ribs`.
fn resolve_nh_recursive(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    packed_ribs: Option<&BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    vrf_key: &str,
    nh_ip: IpAddr,
    depth: usize,
    visited_ips: &mut BTreeSet<(String, IpAddr)>,
) -> Option<(String, Option<IpAddr>, String)> {
    if depth >= MAX_RPF_RECURSION || !visited_ips.insert((vrf_key.to_string(), nh_ip)) {
        return None;
    }
    if let Some(iface) = find_iface_for_ip_in_vrf(dev_cfg, vrf_key, nh_ip) {
        return Some((iface, Some(nh_ip), vrf_key.to_string()));
    }
    let packed_vrf = packed_ribs?.get(vrf_key)?;
    let rib: VrfRib = packed_vrf.to_vrf_rib(route_arena);

    // Find longest-prefix match for `nh_ip` in `rib` (excluding /32 self-loops to same nh_ip).
    let best_pfx = rib
        .routes()
        .keys()
        .copied()
        .filter(|pfx| ip_matches_prefix(nh_ip, *pfx))
        .max_by_key(|pfx| prefix_len(*pfx))?;
    let routes = rib.routes().get(&best_pfx)?;
    for r in routes {
        match &r.next_hop {
            RibNextHop::Connected { interface } | RibNextHop::Interface { interface } => {
                return Some((interface.clone(), Some(nh_ip), vrf_key.to_string()));
            }
            RibNextHop::InterfaceAndIp { interface, address } => {
                return Some((interface.clone(), Some(*address), vrf_key.to_string()));
            }
            RibNextHop::Ip { address } if *address != nh_ip => {
                if let Some(res) = resolve_nh_recursive(
                    dev_cfg,
                    packed_ribs,
                    route_arena,
                    vrf_key,
                    *address,
                    depth + 1,
                    visited_ips,
                ) {
                    return Some(res);
                }
            }
            RibNextHop::NextVrf { vrf: next_vrf } if next_vrf != vrf_key => {
                if let Some(res) = resolve_nh_recursive(
                    dev_cfg,
                    packed_ribs,
                    route_arena,
                    next_vrf,
                    nh_ip,
                    depth + 1,
                    visited_ips,
                ) {
                    return Some(res);
                }
            }
            _ => {}
        }
    }
    None
}

/// Resolves RPF for `(node, vrf, target_ip)` across connected interfaces, static mroutes,
/// `SAFI 2` `MBGP` RIB, and the converged unicast RIB (including recursive BGP next-hops
/// and extranet `NextVrf` leaked routes).
#[must_use]
#[allow(clippy::too_many_arguments, clippy::missing_panics_doc)]
pub fn resolve_rpf(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    node: &str,
    vrf: &str,
    target_ip: IpAddr,
    group_ip: Option<IpAddr>,
) -> RpfOutcome {
    let mut visited_vrfs = BTreeSet::new();
    resolve_rpf_inner(
        snapshot,
        topology,
        packed_ribs,
        route_arena,
        mbgp_ribs,
        node,
        vrf,
        target_ip,
        group_ip,
        &mut visited_vrfs,
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_rpf_inner(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    mbgp_ribs: &BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>>,
    node: &str,
    vrf: &str,
    target_ip: IpAddr,
    group_ip: Option<IpAddr>,
    visited_vrfs: &mut BTreeSet<String>,
) -> RpfOutcome {
    let Some(dev_cfg) = snapshot.devices().get(node) else {
        return RpfOutcome::NoRoute;
    };
    let vrf_key = if vrf.is_empty() { DEFAULT_VRF } else { vrf };
    if !visited_vrfs.insert(vrf_key.to_string()) {
        return RpfOutcome::NoRoute;
    }

    // 1. Check directly connected interfaces in this VRF.
    for (if_name, iface) in &dev_cfg.neutral.interfaces {
        if !iface.is_enabled() {
            continue;
        }
        let if_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        if if_vrf != vrf_key {
            continue;
        }
        match target_ip {
            IpAddr::V4(v4) => {
                if iface
                    .ipv4_addresses()
                    .iter()
                    .any(|p| ip_matches_prefix(IpAddr::V4(v4), IpPrefix::V4(*p)))
                {
                    return RpfOutcome::DirectlyConnected {
                        incoming_iface: if_name.clone(),
                    };
                }
            }
            IpAddr::V6(v6) => {
                if iface
                    .ipv6_addresses()
                    .iter()
                    .any(|p| ip_matches_prefix(IpAddr::V6(v6), IpPrefix::V6(*p)))
                {
                    return RpfOutcome::DirectlyConnected {
                        incoming_iface: if_name.clone(),
                    };
                }
            }
        }
    }

    let mcast_vrf = dev_cfg
        .neutral
        .multicast()
        .and_then(|m| m.vrfs.get(vrf_key));
    let lookup_mode =
        mcast_vrf.map_or(RpfLookupMode::LongestPrefixAcrossAll, |v| v.rpf_lookup_mode);
    let ecmp_mode = mcast_vrf.map_or(MulticastEcmpMode::Disabled, |v| v.multipath_mode);
    let node_packed_ribs = packed_ribs.get(node);

    let mut candidates: Vec<RpfCandidate> = Vec::new();
    let mut extranet_vrfs: Vec<(u8, String)> = Vec::new();

    // 2. Static mroutes (`ip mroute` / `ipv6 mroute`).
    if lookup_mode != RpfLookupMode::UnicastOnly {
        if let Some(vcfg) = mcast_vrf {
            for mr in &vcfg.static_mroutes {
                if ip_matches_prefix(target_ip, mr.source_prefix) {
                    let resolved = if let Some(ref exp_if) = mr.rpf_iface {
                        Some((exp_if.clone(), mr.rpf_neighbor))
                    } else if let Some(nh) = mr.rpf_neighbor {
                        let mut vis = BTreeSet::new();
                        resolve_nh_recursive(
                            dev_cfg,
                            node_packed_ribs,
                            route_arena,
                            vrf_key,
                            nh,
                            0,
                            &mut vis,
                        )
                        .map(|(i, ip, _)| (i, ip))
                    } else {
                        None
                    };
                    if let Some((incoming_iface, resolved_ip)) = resolved {
                        let peer_info = find_l3_peer_on_iface(node, &incoming_iface, topology)
                            .into_iter()
                            .next();
                        let upstream_ip = resolved_ip.or_else(|| {
                            peer_info.as_ref().and_then(|(pn, pif)| {
                                peer_primary_ip_on_iface(snapshot, pn, pif, target_ip.is_ipv6())
                            })
                        });
                        candidates.push(RpfCandidate {
                            incoming_iface,
                            upstream_node: peer_info.map(|(n, _)| n),
                            upstream_ip,
                            source: RpfSource::StaticMroute,
                            prefix_len: prefix_len(mr.source_prefix),
                            admin_distance: mr.admin_distance,
                            metric: 0,
                        });
                    }
                }
            }
        }
    }

    // 3. MBGP SAFI 2 routes (default VRF).
    if lookup_mode != RpfLookupMode::UnicastOnly && vrf_key == DEFAULT_VRF {
        if let Some(mbgp_rib) = mbgp_ribs.get(node) {
            for (pfx, r) in mbgp_rib {
                if ip_matches_prefix(target_ip, *pfx) {
                    let resolved_iface = r.rpf_iface.clone().or_else(|| {
                        let mut vis = BTreeSet::new();
                        resolve_nh_recursive(
                            dev_cfg,
                            node_packed_ribs,
                            route_arena,
                            vrf_key,
                            r.next_hop_ip,
                            0,
                            &mut vis,
                        )
                        .map(|(i, _, _)| i)
                    });
                    if let Some(iface) = resolved_iface {
                        candidates.push(RpfCandidate {
                            incoming_iface: iface,
                            upstream_node: Some(r.peer_node.clone()),
                            upstream_ip: Some(r.next_hop_ip),
                            source: RpfSource::MbgpSafi2,
                            prefix_len: prefix_len(*pfx),
                            admin_distance: r.admin_distance,
                            metric: r.as_path_len as u32,
                        });
                    }
                }
            }
        }
    }

    // 4. Unicast RIB routes (via unpacked VrfRib, including recursive BGP & NextVrf extranet).
    if let Some(packed_vrf) = node_packed_ribs.and_then(|m| m.get(vrf_key)) {
        let rib: VrfRib = packed_vrf.to_vrf_rib(route_arena);
        for (pfx, routes) in rib.routes() {
            if ip_matches_prefix(target_ip, *pfx) {
                for r in routes {
                    let (iface_opt, nh_ip) = match &r.next_hop {
                        RibNextHop::Connected { interface }
                        | RibNextHop::Interface { interface } => (Some(interface.clone()), None),
                        RibNextHop::InterfaceAndIp { interface, address } => {
                            (Some(interface.clone()), Some(*address))
                        }
                        RibNextHop::Ip { address } => {
                            let mut vis = BTreeSet::new();
                            if let Some((iface, imm_ip, _)) = resolve_nh_recursive(
                                dev_cfg,
                                node_packed_ribs,
                                route_arena,
                                vrf_key,
                                *address,
                                0,
                                &mut vis,
                            ) {
                                (Some(iface), imm_ip.or(Some(*address)))
                            } else {
                                (None, None)
                            }
                        }
                        RibNextHop::NextVrf { vrf: target_vrf } => {
                            extranet_vrfs.push((prefix_len(*pfx), target_vrf.clone()));
                            (None, None)
                        }
                        RibNextHop::Discard => (None, None),
                    };
                    if let Some(iface) = iface_opt {
                        let peer_info = find_l3_peer_on_iface(node, &iface, topology)
                            .into_iter()
                            .next();
                        let upstream_ip = nh_ip.or_else(|| {
                            peer_info.as_ref().and_then(|(pn, pif)| {
                                peer_primary_ip_on_iface(snapshot, pn, pif, target_ip.is_ipv6())
                            })
                        });
                        candidates.push(RpfCandidate {
                            incoming_iface: iface,
                            upstream_node: peer_info.map(|(n, _)| n),
                            upstream_ip,
                            source: RpfSource::UnicastRib,
                            prefix_len: prefix_len(*pfx),
                            admin_distance: r.admin_distance,
                            metric: r.metric,
                        });
                    }
                }
            }
        }
    }

    if candidates.is_empty() {
        // Extranet fallback: follow longest-prefix `NextVrf` leak if present.
        extranet_vrfs.sort_by_key(|(plen, _)| std::cmp::Reverse(*plen));
        for (_, next_vrf) in extranet_vrfs {
            let outcome = resolve_rpf_inner(
                snapshot,
                topology,
                packed_ribs,
                route_arena,
                mbgp_ribs,
                node,
                &next_vrf,
                target_ip,
                group_ip,
                visited_vrfs,
            );
            if outcome != RpfOutcome::NoRoute {
                return outcome;
            }
        }
        return RpfOutcome::NoRoute;
    }

    // Rank candidates according to RpfLookupMode.
    let source_priority = |s: RpfSource| -> u8 {
        match lookup_mode {
            RpfLookupMode::MbgpFirst => match s {
                RpfSource::MbgpSafi2 => 0,
                RpfSource::StaticMroute => 1,
                RpfSource::UnicastRib => 2,
                _ => 3,
            },
            RpfLookupMode::StaticMrouteFirst
            | RpfLookupMode::LongestPrefixAcrossAll
            | RpfLookupMode::UnicastOnly => match s {
                RpfSource::StaticMroute => 0,
                RpfSource::MbgpSafi2 => 1,
                RpfSource::UnicastRib => 2,
                _ => 3,
            },
        }
    };

    let best_key = |c: &RpfCandidate| match lookup_mode {
        RpfLookupMode::StaticMrouteFirst | RpfLookupMode::MbgpFirst => (
            source_priority(c.source),
            std::cmp::Reverse(c.prefix_len),
            c.admin_distance,
            c.metric,
        ),
        RpfLookupMode::LongestPrefixAcrossAll | RpfLookupMode::UnicastOnly => (
            u8::from(c.admin_distance == u8::MAX),
            std::cmp::Reverse(c.prefix_len),
            c.admin_distance,
            (u32::from(source_priority(c.source)) << 24) | (c.metric & 0x00ff_ffff),
        ),
    };

    let min_key = candidates.iter().map(best_key).min().expect("non-empty");
    let mut best: Vec<RpfCandidate> = candidates
        .into_iter()
        .filter(|c| best_key(c) == min_key)
        .collect();
    best.sort_by(|a, b| {
        a.incoming_iface
            .cmp(&b.incoming_iface)
            .then_with(|| a.upstream_ip.cmp(&b.upstream_ip))
    });
    best.dedup_by(|a, b| a.incoming_iface == b.incoming_iface && a.upstream_ip == b.upstream_ip);

    let ecmp_count = best.len();
    let chosen = if ecmp_count == 1 {
        best.remove(0)
    } else {
        match ecmp_mode {
            MulticastEcmpMode::Disabled => {
                // RFC 7761 §4.1.6: highest PIM neighbor IP wins ties.
                best.into_iter()
                    .max_by(|a, b| {
                        a.upstream_ip
                            .cmp(&b.upstream_ip)
                            .then_with(|| a.incoming_iface.cmp(&b.incoming_iface))
                    })
                    .expect("non-empty")
            }
            MulticastEcmpMode::SourceHash | MulticastEcmpMode::SourceGroupHash => {
                let idx =
                    (multicast_ecmp_hash(target_ip, group_ip, ecmp_mode) as usize) % ecmp_count;
                best.swap_remove(idx)
            }
        }
    };

    // Verify PIM neighbor adjacency capability on the chosen incoming interface
    // (detects both missing PIM and PimMode::Passive upstream RPF blackholes!).
    let pim_enabled = dev_cfg
        .neutral
        .multicast()
        .and_then(|m| m.interfaces.get(&chosen.incoming_iface))
        .is_some_and(|icfg| {
            if target_ip.is_ipv6() {
                icfg.pim_v6_mode.is_some_and(PimMode::forms_adjacency)
            } else {
                icfg.pim_mode.is_some_and(PimMode::forms_adjacency)
            }
        });

    if !pim_enabled {
        return RpfOutcome::InterfaceNoPim {
            incoming_iface: chosen.incoming_iface,
            upstream_node: chosen.upstream_node,
            source: chosen.source,
        };
    }

    RpfOutcome::Resolved {
        incoming_iface: chosen.incoming_iface,
        upstream_node: chosen.upstream_node,
        upstream_ip: chosen.upstream_ip,
        source: chosen.source,
        prefix_len: chosen.prefix_len,
        admin_distance: chosen.admin_distance,
        ecmp_count,
    }
}

fn find_iface_for_ip_in_vrf(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    vrf_key: &str,
    nh: IpAddr,
) -> Option<String> {
    for (if_name, iface) in &dev_cfg.neutral.interfaces {
        if !iface.is_enabled() {
            continue;
        }
        if iface.vrf().unwrap_or(DEFAULT_VRF) != vrf_key {
            continue;
        }
        match nh {
            IpAddr::V4(v4) => {
                if iface
                    .ipv4_addresses()
                    .iter()
                    .any(|p| ip_matches_prefix(IpAddr::V4(v4), IpPrefix::V4(*p)))
                {
                    return Some(if_name.clone());
                }
            }
            IpAddr::V6(v6) => {
                if iface
                    .ipv6_addresses()
                    .iter()
                    .any(|p| ip_matches_prefix(IpAddr::V6(v6), IpPrefix::V6(*p)))
                {
                    return Some(if_name.clone());
                }
            }
        }
    }
    None
}

/// Ensures `Ipv4Prefix` / `Ipv6Prefix` remain cleanly usable.
#[allow(dead_code)]
const fn _keep_prefix_imports() -> (usize, usize) {
    (size_of::<Ipv4Prefix>(), size_of::<Ipv6Prefix>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dataplane;
    use hier_config_ir::{
        AclAction, BgpProcess, MbgpNeighbor, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
        RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
    };

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn p4(a: u8, b: u8, c: u8, d: u8, plen: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), plen).expect("valid")
    }

    fn iface(name: &str, ip: Ipv4Prefix) -> NeutralInterface {
        let mut i = NeutralInterface::new(name);
        i.l3_mut().ipv4_addresses.push(ip);
        i
    }

    #[test]
    fn recursive_loopback_nexthop_and_passive_pim_rpf_resolution() {
        let mut r1 = NeutralConfig::new();
        r1.system.hostname = Some("r1".into());
        r1.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 0, 12, 1, 30)));
        // Route to source 192.168.50.0/24 points to indirect loopback 10.255.0.2,
        // which recursively resolves via connected next-hop 10.0.12.2 on Ethernet1.
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: IpPrefix::V4(p4(10, 255, 0, 2, 32)),
            next_hop: StaticRouteNextHop::Ip {
                address: v4(10, 0, 12, 2),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        r1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: IpPrefix::V4(p4(192, 168, 50, 0, 24)),
            next_hop: StaticRouteNextHop::Ip {
                address: v4(10, 255, 0, 2),
            },
            admin_distance: Some(200),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        r1.multicast_mut().default_vrf_mut().enabled = true;
        r1.multicast_mut().interface_mut("Ethernet1").pim_mode = Some(PimMode::Passive);

        let mut r2 = NeutralConfig::new();
        r2.system.hostname = Some("r2".into());
        r2.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 0, 12, 2, 30)));
        r2.interfaces.insert(
            "Loopback0".into(),
            iface("Loopback0", p4(10, 255, 0, 2, 32)),
        );

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("r1".into(), NeutralDeviceConfig::from_model(r1.clone())),
            ("r2".into(), NeutralDeviceConfig::from_model(r2.clone())),
        ]);
        let dp = Dataplane::from_snapshot(&snap);

        // Passive PIM must fail upstream RPF neighbor check (`InterfaceNoPim`).
        let passive_out = resolve_rpf(
            dp.snapshot(),
            dp.topology(),
            dp.packed_ribs(),
            dp.route_arena(),
            &dp.multicast().mbgp_ribs,
            "r1",
            DEFAULT_VRF,
            v4(192, 168, 50, 10),
            None,
        );
        assert!(
            matches!(passive_out, RpfOutcome::InterfaceNoPim { ref incoming_iface, .. } if incoming_iface == "Ethernet1")
        );

        // Switching Ethernet1 to Sparse resolves the recursive next-hop cleanly!
        r1.multicast_mut().interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
        let mut snap2 = NetworkSnapshot::new();
        snap2.insert_devices([
            ("r1".into(), NeutralDeviceConfig::from_model(r1)),
            ("r2".into(), NeutralDeviceConfig::from_model(r2)),
        ]);
        let dp2 = Dataplane::from_snapshot(&snap2);
        let ok_out = resolve_rpf(
            dp2.snapshot(),
            dp2.topology(),
            dp2.packed_ribs(),
            dp2.route_arena(),
            &dp2.multicast().mbgp_ribs,
            "r1",
            DEFAULT_VRF,
            v4(192, 168, 50, 10),
            None,
        );
        assert!(matches!(
            ok_out,
            RpfOutcome::Resolved {
                ref incoming_iface,
                upstream_node: Some(ref up),
                ..
            } if incoming_iface == "Ethernet1" && up == "r2"
        ));
    }

    #[test]
    fn extranet_next_vrf_leaked_route_and_mbgp_policy_work() {
        let mut r1 = NeutralConfig::new();
        r1.system.hostname = Some("r1".into());
        r1.routing.bgp_processes.push(BgpProcess::new(65001));
        r1.vrfs.insert(
            "RX_VRF".into(),
            NeutralVrf {
                name: "RX_VRF".into(),
                description: None,
                route_distinguisher: None,
                import_route_targets: BTreeSet::new(),
                export_route_targets: BTreeSet::new(),
                max_ecmp_paths: None,
                leak_policy: None,
                ipv4_routing: None,
                ipv6_routing: None,
            },
        );
        r1.vrfs.insert(
            "SRC_VRF".into(),
            NeutralVrf {
                name: "SRC_VRF".into(),
                description: None,
                route_distinguisher: None,
                import_route_targets: BTreeSet::new(),
                export_route_targets: BTreeSet::new(),
                max_ecmp_paths: None,
                leak_policy: None,
                ipv4_routing: None,
                ipv6_routing: None,
            },
        );
        let mut src_if = iface("Ethernet0", p4(172, 16, 1, 1, 24));
        src_if.l3_mut().vrf = Some("SRC_VRF".into());
        r1.interfaces.insert("Ethernet0".into(), src_if);
        r1.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 0, 12, 1, 30)));
        // Leak 172.16.1.0/24 from RX_VRF -> SRC_VRF via NextVrf static route.
        r1.routing.static_routes.push(StaticRoute {
            vrf: "RX_VRF".into(),
            prefix: IpPrefix::V4(p4(172, 16, 1, 0, 24)),
            next_hop: StaticRouteNextHop::NextVrf {
                vrf: "SRC_VRF".into(),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        // Add route-policy DENY_BAD denying 198.51.100.0/24 on MBGP inbound.
        r1.policy_mut().prefix_lists.insert(
            "BAD_PFX".into(),
            PrefixList {
                name: "BAD_PFX".into(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: IpPrefix::V4(p4(198, 51, 100, 0, 24)),
                    min_prefix_len: Some(24),
                    max_prefix_len: Some(24),
                }],
            },
        );
        let mut deny_stmt = RoutePolicyStatement::new(RoutePolicyAction::Deny);
        deny_stmt.sequence = Some(10);
        deny_stmt.match_prefix_lists.push("BAD_PFX".into());
        let mut allow_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        allow_stmt.sequence = Some(20);
        r1.policy_mut().route_policies.insert(
            "MBGP_FILTER".into(),
            RoutePolicy {
                name: "MBGP_FILTER".into(),
                statements: vec![deny_stmt, allow_stmt],
            },
        );
        let m1 = r1.multicast_mut();
        m1.vrf_mut("RX_VRF").enabled = true;
        m1.vrf_mut("SRC_VRF").enabled = true;
        m1.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
        m1.mbgp_mut().neighbors.push(MbgpNeighbor {
            peer_ip: v4(10, 0, 12, 2),
            remote_as: Some(65002),
            activate_v4: true,
            activate_v6: false,
            route_policy_in: Some("MBGP_FILTER".into()),
            route_policy_out: None,
            password: None,
        });

        let mut r2 = NeutralConfig::new();
        r2.system.hostname = Some("r2".into());
        r2.routing.bgp_processes.push(BgpProcess::new(65002));
        r2.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 0, 12, 2, 30)));
        let m2 = r2.multicast_mut();
        m2.mbgp_mut().networks_v4.push(p4(198, 51, 100, 0, 24));
        m2.mbgp_mut().networks_v4.push(p4(203, 0, 113, 0, 24));

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("r1".into(), NeutralDeviceConfig::from_model(r1)),
            ("r2".into(), NeutralDeviceConfig::from_model(r2)),
        ]);
        let dp = Dataplane::from_snapshot(&snap);

        // Extranet RPF in RX_VRF resolves to Ethernet0 in SRC_VRF!
        let extra = resolve_rpf(
            dp.snapshot(),
            dp.topology(),
            dp.packed_ribs(),
            dp.route_arena(),
            &dp.multicast().mbgp_ribs,
            "r1",
            "RX_VRF",
            v4(172, 16, 1, 55),
            None,
        );
        assert_eq!(
            extra,
            RpfOutcome::DirectlyConnected {
                incoming_iface: "Ethernet0".into()
            }
        );

        // MBGP route-policy denied 198.51.100.0/24 and permitted 203.0.113.0/24!
        let r1_mbgp = dp.multicast().mbgp_ribs.get("r1").expect("r1 mbgp rib");
        assert!(!r1_mbgp.contains_key(&IpPrefix::V4(p4(198, 51, 100, 0, 24))));
        assert!(r1_mbgp.contains_key(&IpPrefix::V4(p4(203, 0, 113, 0, 24))));
    }
}
