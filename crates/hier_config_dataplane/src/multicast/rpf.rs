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

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, MulticastEcmpMode, RpfLookupMode,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::rib::VrfRib;
use crate::route_arena::{PackedVrfRib, RouteArena};

/// Converged BGP `SAFI 2` (`ipv4/ipv6 multicast`) route entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbgpRoute {
    /// Advertised source prefix.
    pub prefix: IpPrefix,
    /// Next-hop IP address.
    pub next_hop_ip: IpAddr,
    /// Originating or advertising peer node name.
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

/// Converges `SAFI 2` (`address-family ipv4/ipv6 multicast`) BGP tables across the snapshot.
#[must_use]
pub fn converge_mbgp_safi2(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>> {
    let mut ribs: BTreeMap<String, BTreeMap<IpPrefix, MbgpRoute>> = BTreeMap::new();

    // Map IP -> (device_name, iface_name) for peer resolution.
    let mut ip_to_owner: BTreeMap<IpAddr, (String, String)> = BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        for (if_name, iface) in &dev_cfg.model.interfaces {
            if !iface.enabled {
                continue;
            }
            for p4 in &iface.ipv4_addresses {
                ip_to_owner.insert(IpAddr::V4(p4.addr()), (dev_name.clone(), if_name.clone()));
            }
            for p6 in &iface.ipv6_addresses {
                ip_to_owner.insert(IpAddr::V6(p6.addr()), (dev_name.clone(), if_name.clone()));
            }
        }
    }

    // Seed locally originated SAFI 2 networks.
    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mbgp) = dev_cfg
            .model
            .multicast
            .as_deref()
            .and_then(|m| m.mbgp.as_ref())
        else {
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
            let Some(mbgp) = dev_cfg
                .model
                .multicast
                .as_deref()
                .and_then(|m| m.mbgp.as_ref())
            else {
                continue;
            };
            let local_as = dev_cfg
                .model
                .bgp_processes
                .first()
                .map_or(65000, |b| b.local_as);

            for nbr in &mbgp.neighbors {
                let Some((peer_node, _peer_if)) = ip_to_owner.get(&nbr.peer_ip) else {
                    continue;
                };
                if peer_node == dev_name {
                    continue;
                }
                let Some(peer_routes) = current.get(peer_node) else {
                    continue;
                };
                let peer_as = snapshot
                    .devices()
                    .get(peer_node)
                    .and_then(|d| d.model.bgp_processes.first())
                    .map_or(local_as, |b| b.local_as);
                let is_ebgp = peer_as != local_as;
                let ad = if is_ebgp { 20 } else { 200 };
                let rpf_iface = find_local_iface_to_neighbor(dev_name, peer_node, topology);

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
                    let cand = MbgpRoute {
                        prefix: *pfx,
                        next_hop_ip: nbr.peer_ip,
                        peer_node: peer_node.clone(),
                        rpf_iface: rpf_iface.clone(),
                        admin_distance: ad,
                        local_pref: r.local_pref,
                        as_path_len: r.as_path_len + usize::from(is_ebgp),
                    };
                    let dev_rib = ribs.entry(dev_name.clone()).or_default();
                    let replace = match dev_rib.get(pfx) {
                        None => true,
                        Some(existing) => {
                            (
                                cand.admin_distance,
                                cand.as_path_len,
                                std::cmp::Reverse(cand.local_pref),
                            ) < (
                                existing.admin_distance,
                                existing.as_path_len,
                                std::cmp::Reverse(existing.local_pref),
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

/// Resolves RPF for `(node, vrf, target_ip)` across connected interfaces, static mroutes,
/// `SAFI 2` `MBGP` RIB, and the converged unicast RIB.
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
    let Some(dev_cfg) = snapshot.devices().get(node) else {
        return RpfOutcome::NoRoute;
    };
    let vrf_key = if vrf.is_empty() { DEFAULT_VRF } else { vrf };

    // 1. Check directly connected interfaces in this VRF.
    for (if_name, iface) in &dev_cfg.model.interfaces {
        if !iface.enabled {
            continue;
        }
        let if_vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF);
        if if_vrf != vrf_key {
            continue;
        }
        match target_ip {
            IpAddr::V4(v4) => {
                if iface
                    .ipv4_addresses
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
                    .ipv6_addresses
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
        .model
        .multicast
        .as_deref()
        .and_then(|m| m.vrfs.get(vrf_key));
    let lookup_mode =
        mcast_vrf.map_or(RpfLookupMode::LongestPrefixAcrossAll, |v| v.rpf_lookup_mode);
    let ecmp_mode = mcast_vrf.map_or(MulticastEcmpMode::Disabled, |v| v.multipath_mode);

    let mut candidates: Vec<RpfCandidate> = Vec::new();

    // 2. Static mroutes (`ip mroute` / `ipv6 mroute`).
    if lookup_mode != RpfLookupMode::UnicastOnly {
        if let Some(vcfg) = mcast_vrf {
            for mr in &vcfg.static_mroutes {
                if ip_matches_prefix(target_ip, mr.source_prefix) {
                    let iface_name = mr.rpf_iface.clone().or_else(|| {
                        mr.rpf_neighbor
                            .and_then(|nh| find_iface_for_ip_in_vrf(dev_cfg, vrf_key, nh))
                    });
                    if let Some(incoming_iface) = iface_name {
                        let upstream_node = find_l3_peer_on_iface(node, &incoming_iface, topology)
                            .into_iter()
                            .next()
                            .map(|(n, _)| n);
                        candidates.push(RpfCandidate {
                            incoming_iface,
                            upstream_node,
                            upstream_ip: mr.rpf_neighbor,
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
                    if let Some(iface) = &r.rpf_iface {
                        candidates.push(RpfCandidate {
                            incoming_iface: iface.clone(),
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

    // 4. Unicast RIB routes (via unpacked VrfRib).
    if let Some(packed_vrf) = packed_ribs.get(node).and_then(|m| m.get(vrf_key)) {
        let rib: VrfRib = packed_vrf.to_vrf_rib(route_arena);
        for (pfx, routes) in rib.routes() {
            if ip_matches_prefix(target_ip, *pfx) {
                for r in routes {
                    let (iface_opt, nh_ip) = match &r.next_hop {
                        crate::rib::RibNextHop::Connected { interface }
                        | crate::rib::RibNextHop::Interface { interface } => {
                            (Some(interface.clone()), None)
                        }
                        crate::rib::RibNextHop::InterfaceAndIp { interface, address } => {
                            (Some(interface.clone()), Some(*address))
                        }
                        crate::rib::RibNextHop::Ip { address } => (
                            find_iface_for_ip_in_vrf(dev_cfg, vrf_key, *address),
                            Some(*address),
                        ),
                        _ => (None, None),
                    };
                    if let Some(iface) = iface_opt {
                        let upstream_node = find_l3_peer_on_iface(node, &iface, topology)
                            .into_iter()
                            .next()
                            .map(|(n, _)| n);
                        candidates.push(RpfCandidate {
                            incoming_iface: iface,
                            upstream_node,
                            upstream_ip: nh_ip,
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
            0u8,
            std::cmp::Reverse(c.prefix_len),
            c.admin_distance,
            u32::from(source_priority(c.source)),
        ),
    };

    let min_key = candidates.iter().map(best_key).min().expect("non-empty");
    let mut best: Vec<RpfCandidate> = candidates
        .into_iter()
        .filter(|c| best_key(c) == min_key)
        .collect();
    best.sort_by(|a, b| a.incoming_iface.cmp(&b.incoming_iface));
    best.dedup_by(|a, b| a.incoming_iface == b.incoming_iface && a.upstream_ip == b.upstream_ip);

    let ecmp_count = best.len();
    let chosen = if ecmp_count == 1 {
        best.remove(0)
    } else {
        match ecmp_mode {
            MulticastEcmpMode::Disabled => {
                // RFC 7761: highest upstream IP wins.
                best.into_iter()
                    .max_by(|a, b| a.upstream_ip.cmp(&b.upstream_ip))
                    .expect("non-empty")
            }
            MulticastEcmpMode::SourceHash | MulticastEcmpMode::SourceGroupHash => {
                let idx =
                    (multicast_ecmp_hash(target_ip, group_ip, ecmp_mode) as usize) % ecmp_count;
                best.swap_remove(idx)
            }
        }
    };

    // Verify PIM is enabled on the chosen incoming interface (detects unicast-vs-PIM blackhole!).
    let pim_enabled = dev_cfg
        .model
        .multicast
        .as_deref()
        .and_then(|m| m.interfaces.get(&chosen.incoming_iface))
        .is_some_and(|icfg| {
            if target_ip.is_ipv6() {
                icfg.pim_v6_mode.is_some()
            } else {
                icfg.pim_mode.is_some()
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
    for (if_name, iface) in &dev_cfg.model.interfaces {
        if !iface.enabled {
            continue;
        }
        if iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf_key {
            continue;
        }
        match nh {
            IpAddr::V4(v4) => {
                if iface
                    .ipv4_addresses
                    .iter()
                    .any(|p| ip_matches_prefix(IpAddr::V4(v4), IpPrefix::V4(*p)))
                {
                    return Some(if_name.clone());
                }
            }
            IpAddr::V6(v6) => {
                if iface
                    .ipv6_addresses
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
