//! Batfish-analogous BGP and OSPF session compatibility questions.
//!
//! - [`BgpSessionCompatibilityQuestion`]: verifies local/remote AS alignment,
//!   reciprocal neighbor config, TCP MD5 password presence/value match,
//!   administrative status, and L3/RIB peer reachability.
//! - [`OspfSessionCompatibilityQuestion`]: verifies Layer 3 adjacency,
//!   OSPF area agreement, and passive-interface status across adjacent peers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::{
    CompactNextHop, Dataplane, MAX_RECURSION_DEPTH, PackedRibEntry, PackedVrfRib, RouteArena,
};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig,
    SwitchportMode,
};
use hier_config_topology::NodeInterface;
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

/// Canonical compatibility status for a configured BGP peer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BgpSessionStatus {
    /// Both peers are mutually configured, compatible, and reachable.
    #[serde(rename = "UNIQUE_MATCH")]
    UniqueMatch,
    /// Local neighbor is missing a configured `remote-as`.
    #[serde(rename = "NO_REMOTE_AS")]
    NoRemoteAs,
    /// Peers have a configuration, credential, shutdown, or reachability mismatch.
    #[serde(rename = "INCOMPATIBLE")]
    Incompatible,
}

impl BgpSessionStatus {
    /// Returns the canonical Batfish-aligned status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UniqueMatch => "UNIQUE_MATCH",
            Self::NoRemoteAs => "NO_REMOTE_AS",
            Self::Incompatible => "INCOMPATIBLE",
        }
    }
}

/// Canonical compatibility status for an OSPF interface adjacency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum OspfSessionStatus {
    /// Both adjacent interfaces run OSPF in the same area and neither is passive.
    #[serde(rename = "UNIQUE_MATCH")]
    UniqueMatch,
    /// Local or remote OSPF interface is configured as passive.
    #[serde(rename = "PASSIVE")]
    Passive,
    /// Adjacent interfaces run OSPF in different areas.
    #[serde(rename = "AREA_MISMATCH")]
    AreaMismatch,
    /// Missing Layer 3 adjacency or remote interface is not participating in OSPF.
    #[serde(rename = "INCOMPATIBLE")]
    Incompatible,
}

impl OspfSessionStatus {
    /// Returns the canonical status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UniqueMatch => "UNIQUE_MATCH",
            Self::Passive => "PASSIVE",
            Self::AreaMismatch => "AREA_MISMATCH",
            Self::Incompatible => "INCOMPATIBLE",
        }
    }
}

/// Batfish-analogous `bgpSessionCompatibility` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpSessionCompatibilityQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl BgpSessionCompatibilityQuestion {
    /// Creates a new [`BgpSessionCompatibilityQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Evaluates BGP session compatibility across `dataplane` and returns a sorted [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("local_as", AnswerColumnType::Integer),
            AnswerColumn::new("local_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_as", AnswerColumnType::Integer),
            AnswerColumn::new("remote_ip", AnswerColumnType::String),
            AnswerColumn::new("session_type", AnswerColumnType::String),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("reason", AnswerColumnType::String),
        ];

        let snapshot = dataplane.snapshot();
        let route_arena = dataplane.route_arena();
        let ip_owners = build_ip_owner_map(dataplane);
        let direct_l3 = build_direct_l3_set(dataplane);
        let mut rows = Vec::new();

        for (device_name, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == device_name) {
                continue;
            }
            for bgp in &device.model.bgp_processes {
                let local_rib = dataplane.packed_vrf_rib(device_name, &bgp.vrf);
                for nbr in bgp.neighbors.values() {
                    let row = evaluate_bgp_neighbor(
                        device_name,
                        &device.model,
                        bgp,
                        nbr,
                        local_rib,
                        route_arena,
                        dataplane,
                        &ip_owners,
                        &direct_l3,
                    );
                    rows.push(row);
                }
            }
        }

        AnswerTable::new("bgp_session_compatibility", columns).with_rows(rows)
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn evaluate_bgp_neighbor(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    dataplane: &Dataplane,
    ip_owners: &BTreeMap<(String, IpAddr), String>,
    direct_l3: &BTreeSet<(String, IpAddr, IpAddr)>,
) -> AnswerRow {
    let session_vrf = nbr.session_vrf.as_deref().unwrap_or(&bgp.vrf);
    let session_rib = if session_vrf == bgp.vrf {
        local_rib
    } else {
        dataplane.packed_vrf_rib(device_name, session_vrf)
    };
    let local_ip =
        resolve_local_bgp_ip_packed(device_model, session_vrf, nbr, session_rib, route_arena);
    let remote_node = ip_owners
        .get(&(session_vrf.to_string(), nbr.peer_ip))
        .cloned();

    let Some(remote_as) = nbr.remote_as else {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            local_ip,
            remote_node,
            None,
            nbr.peer_ip,
            "unknown",
            BgpSessionStatus::NoRemoteAs,
            "neighbor missing remote-as",
        );
    };

    let is_ebgp = bgp.local_as != remote_as;
    let session_type = if !is_ebgp {
        "ibgp"
    } else if nbr.ebgp_multihop.unwrap_or(1) > 1 {
        "ebgp_multihop"
    } else {
        "ebgp"
    };

    if !nbr.enabled {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            local_ip,
            remote_node,
            Some(remote_as),
            nbr.peer_ip,
            session_type,
            BgpSessionStatus::Incompatible,
            "local neighbor is administratively shutdown",
        );
    }

    let Some(peer_node_name) = remote_node else {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            local_ip,
            None,
            Some(remote_as),
            nbr.peer_ip,
            session_type,
            BgpSessionStatus::Incompatible,
            "peer IP not found on any device in VRF",
        );
    };

    let Some(peer_dev) = dataplane.snapshot().devices().get(&peer_node_name) else {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            local_ip,
            Some(peer_node_name),
            Some(remote_as),
            nbr.peer_ip,
            session_type,
            BgpSessionStatus::Incompatible,
            "remote device not found in snapshot",
        );
    };

    let Some(peer_bgp) = peer_dev
        .model
        .bgp_processes
        .iter()
        .find(|p| p.vrf == bgp.vrf)
    else {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            local_ip,
            Some(peer_node_name),
            Some(remote_as),
            nbr.peer_ip,
            session_type,
            BgpSessionStatus::Incompatible,
            "remote device has no BGP process in VRF",
        );
    };

    if peer_bgp.local_as != remote_as {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            local_ip,
            Some(peer_node_name),
            Some(remote_as),
            nbr.peer_ip,
            session_type,
            BgpSessionStatus::Incompatible,
            "remote AS mismatch",
        );
    }

    let Some(src_ip) = local_ip else {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            None,
            Some(peer_node_name),
            Some(remote_as),
            nbr.peer_ip,
            session_type,
            BgpSessionStatus::Incompatible,
            "unable to resolve local BGP source IP",
        );
    };

    let Some(peer_nbr) = peer_bgp.neighbors.get(&src_ip) else {
        return make_bgp_row(
            device_name,
            &bgp.vrf,
            bgp.local_as,
            Some(src_ip),
            Some(peer_node_name),
            Some(remote_as),
            nbr.peer_ip,
            session_type,
            BgpSessionStatus::Incompatible,
            "remote peer missing reciprocal neighbor configuration",
        );
    };

    let peer_session_vrf = peer_nbr.session_vrf.as_deref().unwrap_or(&peer_bgp.vrf);
    let (status, reason) = check_reciprocal_bgp_compatibility(
        session_vrf,
        bgp.local_as,
        src_ip,
        nbr,
        peer_nbr,
        is_ebgp,
        session_rib,
        dataplane.packed_vrf_rib(&peer_node_name, peer_session_vrf),
        route_arena,
        direct_l3,
    );

    make_bgp_row(
        device_name,
        &bgp.vrf,
        bgp.local_as,
        Some(src_ip),
        Some(peer_node_name),
        Some(remote_as),
        nbr.peer_ip,
        session_type,
        status,
        reason,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_reciprocal_bgp_compatibility(
    vrf: &str,
    local_as: u32,
    local_ip: IpAddr,
    nbr: &BgpNeighbor,
    peer_nbr: &BgpNeighbor,
    is_ebgp: bool,
    local_rib: Option<&PackedVrfRib>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    direct_l3: &BTreeSet<(String, IpAddr, IpAddr)>,
) -> (BgpSessionStatus, &'static str) {
    if !peer_nbr.enabled {
        return (
            BgpSessionStatus::Incompatible,
            "remote neighbor is administratively shutdown",
        );
    }
    if peer_nbr.remote_as.is_none() {
        return (
            BgpSessionStatus::Incompatible,
            "remote neighbor missing remote-as",
        );
    }
    if peer_nbr.remote_as != Some(local_as) {
        return (
            BgpSessionStatus::Incompatible,
            "remote peer expects different local AS",
        );
    }
    if nbr.password.is_some() != peer_nbr.password.is_some() {
        return (
            BgpSessionStatus::Incompatible,
            "BGP password presence mismatch",
        );
    }
    if nbr.password != peer_nbr.password {
        return (
            BgpSessionStatus::Incompatible,
            "BGP password value mismatch",
        );
    }

    let direct = direct_l3.contains(&(vrf.to_string(), local_ip, nbr.peer_ip));
    if !direct {
        if is_ebgp
            && (nbr.ebgp_multihop.unwrap_or(1) <= 1 || peer_nbr.ebgp_multihop.unwrap_or(1) <= 1)
        {
            return (
                BgpSessionStatus::Incompatible,
                "eBGP peer not directly connected without multihop on both peers",
            );
        }
        if !rib_reaches_ip(local_rib, route_arena, nbr.peer_ip)
            || !rib_reaches_ip(peer_rib, route_arena, local_ip)
        {
            return (
                BgpSessionStatus::Incompatible,
                "peer IP is not reachable in RIB",
            );
        }
    }

    (BgpSessionStatus::UniqueMatch, "compatible")
}

#[allow(clippy::too_many_arguments)]
fn make_bgp_row(
    node: &str,
    vrf: &str,
    local_as: u32,
    local_ip: Option<IpAddr>,
    remote_node: Option<String>,
    remote_as: Option<u32>,
    remote_ip: IpAddr,
    session_type: &str,
    status: BgpSessionStatus,
    reason: &str,
) -> AnswerRow {
    AnswerRow::new()
        .with_value("node", node)
        .with_value("vrf", vrf)
        .with_value("local_as", u64::from(local_as))
        .with_value("local_ip", local_ip.map(|ip| ip.to_string()))
        .with_value("remote_node", remote_node)
        .with_value("remote_as", remote_as.map(u64::from))
        .with_value("remote_ip", remote_ip.to_string())
        .with_value("session_type", session_type)
        .with_value("status", status.as_str())
        .with_value("reason", reason)
}

/// Batfish-analogous `ospfSessionCompatibility` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfSessionCompatibilityQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl OspfSessionCompatibilityQuestion {
    /// Creates a new [`OspfSessionCompatibilityQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Evaluates OSPF interface adjacencies across `dataplane` and returns a sorted [`AnswerTable`].
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("ip", AnswerColumnType::String),
            AnswerColumn::new("area", AnswerColumnType::Integer),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_interface", AnswerColumnType::String),
            AnswerColumn::new("remote_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_area", AnswerColumnType::Integer),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("reason", AnswerColumnType::String),
        ];

        let snapshot = dataplane.snapshot();
        let topology = dataplane.topology();
        let mut rows = Vec::new();

        for (device_name, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == device_name) {
                continue;
            }
            for ospf in &device.model.ospf_processes {
                for iface in device.model.interfaces.values() {
                    if !iface.enabled || iface.bundle_id.is_some() {
                        continue;
                    }
                    let iface_vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF);
                    if iface_vrf != ospf.vrf {
                        continue;
                    }
                    let Some(local_area) =
                        ospf.area_for_interface(&iface.name, &iface.ipv4_addresses)
                    else {
                        continue;
                    };
                    let local_passive = ospf.is_interface_passive(&iface.name);
                    let local_ip = iface.ipv4_addresses.first().map(|p| p.addr().to_string());
                    let endpoint = NodeInterface::new(device_name.clone(), iface.name.clone());
                    let neighbors: Vec<_> = topology
                        .layer3
                        .neighbors(&endpoint)
                        .into_iter()
                        .filter(|e| e.vrf == ospf.vrf)
                        .collect();

                    if neighbors.is_empty() {
                        let (status, reason) = if local_passive {
                            (OspfSessionStatus::Passive, "interface is passive")
                        } else {
                            (
                                OspfSessionStatus::Incompatible,
                                "no Layer 3 adjacency on interface",
                            )
                        };
                        rows.push(
                            AnswerRow::new()
                                .with_value("node", device_name.as_str())
                                .with_value("vrf", ospf.vrf.as_str())
                                .with_value("interface", iface.name.as_str())
                                .with_value("ip", local_ip)
                                .with_value("area", u64::from(local_area))
                                .with_value("remote_node", AnswerValue::Null)
                                .with_value("remote_interface", AnswerValue::Null)
                                .with_value("remote_ip", AnswerValue::Null)
                                .with_value("remote_area", AnswerValue::Null)
                                .with_value("status", status.as_str())
                                .with_value("reason", reason),
                        );
                        continue;
                    }

                    for edge in neighbors {
                        let remote_info = snapshot.devices().get(&edge.node2.node).and_then(|d| {
                            find_ospf_iface_info(&d.model, &ospf.vrf, &edge.node2.interface)
                        });

                        let (remote_area_val, status, reason) = match remote_info {
                            None => (
                                AnswerValue::Null,
                                if local_passive {
                                    OspfSessionStatus::Passive
                                } else {
                                    OspfSessionStatus::Incompatible
                                },
                                if local_passive {
                                    "local interface is passive"
                                } else {
                                    "remote interface does not participate in OSPF"
                                },
                            ),
                            Some((remote_area, remote_passive)) => {
                                let area_val = AnswerValue::from(u64::from(remote_area));
                                if local_passive || remote_passive {
                                    (
                                        area_val,
                                        OspfSessionStatus::Passive,
                                        "local or remote interface is passive",
                                    )
                                } else if local_area != remote_area {
                                    (
                                        area_val,
                                        OspfSessionStatus::AreaMismatch,
                                        "OSPF area mismatch",
                                    )
                                } else {
                                    (area_val, OspfSessionStatus::UniqueMatch, "compatible")
                                }
                            }
                        };

                        rows.push(
                            AnswerRow::new()
                                .with_value("node", device_name.as_str())
                                .with_value("vrf", ospf.vrf.as_str())
                                .with_value("interface", iface.name.as_str())
                                .with_value("ip", edge.ip1.to_string())
                                .with_value("area", u64::from(local_area))
                                .with_value("remote_node", edge.node2.node.as_str())
                                .with_value("remote_interface", edge.node2.interface.as_str())
                                .with_value("remote_ip", edge.ip2.to_string())
                                .with_value("remote_area", remote_area_val)
                                .with_value("status", status.as_str())
                                .with_value("reason", reason),
                        );
                    }
                }
            }
        }

        AnswerTable::new("ospf_session_compatibility", columns).with_rows(rows)
    }
}

fn find_ospf_iface_info(
    config: &NeutralConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(u32, bool)> {
    let iface = config.interfaces.get(iface_name)?;
    if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    for ospf in &config.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, &iface.ipv4_addresses) {
            return Some((area, ospf.is_interface_passive(iface_name)));
        }
    }
    None
}

fn build_ip_owner_map(dataplane: &Dataplane) -> BTreeMap<(String, IpAddr), String> {
    let mut owners = BTreeMap::new();
    for (device_name, device) in dataplane.snapshot().devices() {
        for iface in device.model.interfaces.values() {
            if !iface.enabled || iface.bundle_id.is_some() {
                continue;
            }
            if matches!(
                iface.switchport_mode,
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            let vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF).to_string();
            for p in &iface.ipv4_addresses {
                owners.insert((vrf.clone(), IpAddr::V4(p.addr())), device_name.clone());
            }
            for p in &iface.ipv6_addresses {
                owners.insert((vrf.clone(), IpAddr::V6(p.addr())), device_name.clone());
            }
        }
    }
    owners
}

fn build_direct_l3_set(dataplane: &Dataplane) -> BTreeSet<(String, IpAddr, IpAddr)> {
    dataplane
        .topology()
        .layer3
        .edges()
        .iter()
        .map(|e| (e.vrf.clone(), e.ip1, e.ip2))
        .collect()
}

fn longest_prefix_match_packed<'a>(
    packed: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> Option<(IpPrefix, &'a [PackedRibEntry])> {
    if packed.is_empty() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let ip_bits = v4.to_bits();
            for len in (0..=32u8).rev() {
                let net_bits = if len == 0 {
                    0
                } else {
                    ip_bits & (!0u32 << (32 - len))
                };
                let prefix = IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::from_bits(net_bits), len)
                        .unwrap_or_else(|_| unreachable!()),
                );
                let hits = packed.lookup_prefix(prefix, route_arena);
                if !hits.is_empty() {
                    return Some((prefix, hits));
                }
            }
        }
        IpAddr::V6(v6) => {
            let ip_bits = v6.to_bits();
            for len in (0..=128u8).rev() {
                let net_bits = if len == 0 {
                    0
                } else {
                    ip_bits & (!0u128 << (128 - len))
                };
                let prefix = IpPrefix::V6(
                    Ipv6Prefix::new(Ipv6Addr::from_bits(net_bits), len)
                        .unwrap_or_else(|_| unreachable!()),
                );
                let hits = packed.lookup_prefix(prefix, route_arena);
                if !hits.is_empty() {
                    return Some((prefix, hits));
                }
            }
        }
    }
    None
}

fn resolve_egress_iface_packed<'a>(
    packed: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
) -> Option<&'a str> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, ip)?;
    if visited[..visited_len].contains(&matched_prefix) {
        return None;
    }
    visited[visited_len] = matched_prefix;
    let first_entry = entries.first()?;
    let nhs = route_arena.next_hop_groups.get(first_entry.nh_group)?;
    for &nh in nhs {
        match nh {
            CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                if let Some(name) = packed.ifaces().get(usize::from(iface.0)) {
                    return Some(name.as_str());
                }
            }
            CompactNextHop::Ip { neighbor } => {
                if let Some(&addr) = packed.neighbors().get(usize::from(neighbor.0))
                    && let Some(name) = resolve_egress_iface_packed(
                        packed,
                        route_arena,
                        addr,
                        depth + 1,
                        visited,
                        visited_len + 1,
                    )
                {
                    return Some(name);
                }
            }
            CompactNextHop::Discard | CompactNextHop::NextVrf { .. } => {}
        }
    }
    None
}

fn resolve_local_bgp_ip_packed(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
) -> Option<IpAddr> {
    if let Some(ip) = nbr.local_address {
        return Some(ip);
    }
    if let Some(src_iface) = &nbr.update_source
        && let Some(iface) = config.interfaces.get(src_iface)
        && iface.enabled
    {
        return match nbr.peer_ip {
            IpAddr::V4(_) => iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr())),
            IpAddr::V6(_) => iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())),
        };
    }

    for iface in config.interfaces.values() {
        if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match nbr.peer_ip {
            IpAddr::V4(peer_v4) => {
                for p in &iface.ipv4_addresses {
                    if p.canonical().contains(peer_v4) {
                        return Some(IpAddr::V4(p.addr()));
                    }
                }
            }
            IpAddr::V6(peer_v6) => {
                for p in &iface.ipv6_addresses {
                    if p.canonical().contains(peer_v6) {
                        return Some(IpAddr::V6(p.addr()));
                    }
                }
            }
        }
    }

    if let Some(packed) = local_rib {
        let dummy = IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()),
        );
        let mut visited = [dummy; MAX_RECURSION_DEPTH + 2];
        if let Some(name) =
            resolve_egress_iface_packed(packed, route_arena, nbr.peer_ip, 0, &mut visited, 0)
            && let Some(iface) = config.interfaces.get(name)
        {
            return match nbr.peer_ip {
                IpAddr::V4(_) => iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr())),
                IpAddr::V6(_) => iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())),
            };
        }
    }

    None
}

fn rib_reaches_ip(rib: Option<&PackedVrfRib>, route_arena: &RouteArena, ip: IpAddr) -> bool {
    let Some(packed) = rib else {
        return false;
    };
    let Some((_prefix, entries)) = longest_prefix_match_packed(packed, route_arena, ip) else {
        return false;
    };
    entries.iter().any(|entry| {
        route_arena
            .next_hop_groups
            .get(entry.nh_group)
            .is_some_and(|nhs| nhs.iter().any(|nh| !matches!(nh, CompactNextHop::Discard)))
    })
}
