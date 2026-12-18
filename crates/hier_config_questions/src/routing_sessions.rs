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
    BgpNeighbor, BgpProcess, DEFAULT_OSPF_HELLO_INTERVAL_SECS, DEFAULT_OSPF_PRIORITY, DEFAULT_VRF,
    IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, NeutralInterface, OspfAdvancedConfig,
    OspfNetworkType, OspfProcess, SecretValue, SwitchportMode, is_loopback_interface_name,
    ospf_advanced_key,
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
        bgp,
        peer_bgp,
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

fn effective_bgp_password<'a>(
    bgp: &'a BgpProcess,
    nbr: &'a BgpNeighbor,
) -> Option<&'a SecretValue> {
    nbr.password.as_ref().or_else(|| {
        nbr.peer_group
            .as_deref()
            .and_then(|pg| bgp.peer_groups.get(pg))
            .and_then(|g| g.password.as_ref())
    })
}

#[allow(clippy::too_many_arguments)]
fn check_reciprocal_bgp_compatibility(
    vrf: &str,
    bgp: &BgpProcess,
    peer_bgp: &BgpProcess,
    local_ip: IpAddr,
    nbr: &BgpNeighbor,
    peer_nbr: &BgpNeighbor,
    is_ebgp: bool,
    local_rib: Option<&PackedVrfRib>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    direct_l3: &BTreeSet<(String, IpAddr, IpAddr)>,
) -> (BgpSessionStatus, &'static str) {
    let local_as = bgp.local_as;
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
    let local_password = effective_bgp_password(bgp, nbr);
    let peer_password = effective_bgp_password(peer_bgp, peer_nbr);
    if local_password.is_some() != peer_password.is_some() {
        return (
            BgpSessionStatus::Incompatible,
            "BGP password presence mismatch",
        );
    }
    if local_password != peer_password {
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
                        if let Some(mask_row) = check_l1_subnet_mask_mismatch(
                            snapshot,
                            topology.layer1.as_ref(),
                            device_name,
                            &ospf.vrf,
                            iface,
                            local_area,
                            &endpoint,
                        ) {
                            rows.push(mask_row);
                            continue;
                        }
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
                        let local_adv = device
                            .model
                            .ospf_advanced
                            .get(&ospf_advanced_key(&ospf.vrf, &ospf.process_id));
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
                            Some(remote) => {
                                let area_val = AnswerValue::from(u64::from(remote.area));
                                let (st, rsn) = evaluate_ospf_link_compatibility(
                                    &device.model,
                                    ospf,
                                    local_area,
                                    local_passive,
                                    iface,
                                    edge.ip1,
                                    local_adv,
                                    remote,
                                    edge.ip2,
                                );
                                (area_val, st, rsn)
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

const DEFAULT_IPV4_IP_MTU: u32 = 1500;

#[derive(Clone, Copy)]
struct RemoteOspfIfaceInfo<'a> {
    model: &'a NeutralConfig,
    area: u32,
    passive: bool,
    iface: &'a NeutralInterface,
    ospf: &'a OspfProcess,
    adv: Option<&'a OspfAdvancedConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveOspfLinkType {
    Broadcast,
    PointToPoint,
    NonBroadcast,
    Loopback,
}

impl EffectiveOspfLinkType {
    const fn uses_dr_election(self) -> bool {
        matches!(self, Self::Broadcast | Self::NonBroadcast)
    }
}

fn effective_ospf_link_type(
    adv: Option<&OspfAdvancedConfig>,
    iface_name: &str,
) -> EffectiveOspfLinkType {
    if adv.is_some_and(|a| a.is_non_broadcast(iface_name)) {
        return EffectiveOspfLinkType::NonBroadcast;
    }
    let net_type = adv.map_or_else(
        || {
            if is_loopback_interface_name(iface_name) {
                OspfNetworkType::Loopback
            } else {
                OspfNetworkType::Broadcast
            }
        },
        |a| a.effective_network_type(iface_name),
    );
    match net_type {
        OspfNetworkType::Broadcast => EffectiveOspfLinkType::Broadcast,
        OspfNetworkType::PointToPoint => EffectiveOspfLinkType::PointToPoint,
        OspfNetworkType::Loopback => EffectiveOspfLinkType::Loopback,
    }
}

fn effective_hello_dead(adv: Option<&OspfAdvancedConfig>, iface_name: &str) -> (u16, u16) {
    adv.map_or(
        (
            DEFAULT_OSPF_HELLO_INTERVAL_SECS,
            DEFAULT_OSPF_HELLO_INTERVAL_SECS * 4,
        ),
        |a| {
            (
                a.effective_hello_interval(iface_name),
                a.effective_dead_interval(iface_name),
            )
        },
    )
}

fn ipv4_prefix_len_for_ip(iface: &NeutralInterface, ip: IpAddr) -> Option<u8> {
    let IpAddr::V4(v4) = ip else {
        return None;
    };
    iface
        .ipv4_addresses
        .iter()
        .find(|p| p.addr() == v4)
        .map(|p| p.prefix_len())
}

#[allow(clippy::too_many_arguments)]
fn evaluate_ospf_link_compatibility(
    local_model: &NeutralConfig,
    local_ospf: &OspfProcess,
    local_area: u32,
    local_passive: bool,
    local_iface: &NeutralInterface,
    local_ip: IpAddr,
    local_adv: Option<&OspfAdvancedConfig>,
    remote: RemoteOspfIfaceInfo<'_>,
    remote_ip: IpAddr,
) -> (OspfSessionStatus, &'static str) {
    if local_passive || remote.passive {
        return (
            OspfSessionStatus::Passive,
            "local or remote interface is passive",
        );
    }
    if local_area != remote.area {
        return (OspfSessionStatus::AreaMismatch, "OSPF area mismatch");
    }
    if let (Some(local_rid), Some(remote_rid)) = (
        hier_config_ir::infer_ospf_router_id_for_process(local_model, local_ospf),
        hier_config_ir::infer_ospf_router_id_for_process(remote.model, remote.ospf),
    ) && local_rid == remote_rid
    {
        return (OspfSessionStatus::Incompatible, "duplicate OSPF router ID");
    }
    if let (Some(local_mask), Some(remote_mask)) = (
        ipv4_prefix_len_for_ip(local_iface, local_ip),
        ipv4_prefix_len_for_ip(remote.iface, remote_ip),
    ) && local_mask != remote_mask
    {
        return (OspfSessionStatus::Incompatible, "OSPF subnet mask mismatch");
    }
    let local_mtu = local_iface.mtu.unwrap_or(DEFAULT_IPV4_IP_MTU);
    let remote_mtu = remote.iface.mtu.unwrap_or(DEFAULT_IPV4_IP_MTU);
    let local_ignores_mtu =
        local_adv.is_some_and(|a| a.ospf_mtu_ignore.contains(&local_iface.name));
    let remote_ignores_mtu = remote
        .adv
        .is_some_and(|a| a.ospf_mtu_ignore.contains(&remote.iface.name));
    if (remote_mtu > local_mtu && !local_ignores_mtu)
        || (local_mtu > remote_mtu && !remote_ignores_mtu)
    {
        return (OspfSessionStatus::Incompatible, "OSPF IP MTU mismatch");
    }
    let local_bfd = hier_config_dataplane::ospf_advanced::resolve_ospf_bfd_endpoint(
        local_model,
        local_adv,
        local_iface,
    );
    let remote_bfd = hier_config_dataplane::ospf_advanced::resolve_ospf_bfd_endpoint(
        remote.model,
        remote.adv,
        remote.iface,
    );
    let bfd_ok = match (local_bfd, remote_bfd) {
        (None, None) => true,
        (Some((t1, a1)), Some((t2, a2))) => hier_config_ir::bfd::negotiate_bfd_session(
            t1,
            hier_config_ir::bfd::BfdProtocolBinding::Ospf,
            a1,
            t2,
            hier_config_ir::bfd::BfdProtocolBinding::Ospf,
            a2,
        )
        .is_ok(),
        (Some(_), None) | (None, Some(_)) => false,
    };
    if !bfd_ok {
        return (
            OspfSessionStatus::Incompatible,
            "OSPF BFD session incompatible",
        );
    }
    let local_link_type = effective_ospf_link_type(local_adv, &local_iface.name);
    let remote_link_type = effective_ospf_link_type(remote.adv, &remote.iface.name);
    if local_link_type != remote_link_type {
        return (
            OspfSessionStatus::Incompatible,
            "OSPF network type mismatch",
        );
    }
    let (local_hello, local_dead) = effective_hello_dead(local_adv, &local_iface.name);
    let (remote_hello, remote_dead) = effective_hello_dead(remote.adv, &remote.iface.name);
    if local_hello != remote_hello {
        return (
            OspfSessionStatus::Incompatible,
            "OSPF hello interval mismatch",
        );
    }
    if local_dead != remote_dead {
        return (
            OspfSessionStatus::Incompatible,
            "OSPF dead interval mismatch",
        );
    }
    let local_prio = local_adv.map_or(DEFAULT_OSPF_PRIORITY, |a| {
        a.effective_priority(&local_iface.name)
    });
    let remote_prio = remote.adv.map_or(DEFAULT_OSPF_PRIORITY, |a| {
        a.effective_priority(&remote.iface.name)
    });
    if local_link_type.uses_dr_election() && local_prio == 0 && remote_prio == 0 {
        return (
            OspfSessionStatus::Incompatible,
            "OSPF DR election failed: both peers have priority 0",
        );
    }
    (OspfSessionStatus::UniqueMatch, "compatible")
}

#[allow(clippy::too_many_arguments)]
fn check_l1_subnet_mask_mismatch(
    snapshot: &hier_config_topology::NetworkSnapshot,
    layer1: Option<&hier_config_topology::Layer1Topology>,
    device_name: &str,
    vrf: &str,
    local_iface: &NeutralInterface,
    local_area: u32,
    endpoint: &NodeInterface,
) -> Option<AnswerRow> {
    let l1 = layer1?;
    for l1_edge in l1.edges() {
        let remote_ep = if &l1_edge.node1 == endpoint {
            &l1_edge.node2
        } else if &l1_edge.node2 == endpoint {
            &l1_edge.node1
        } else {
            continue;
        };
        let remote_dev = snapshot.devices().get(&remote_ep.node)?;
        let remote_info = find_ospf_iface_info(&remote_dev.model, vrf, &remote_ep.interface)?;
        for p1 in &local_iface.ipv4_addresses {
            for p2 in &remote_info.iface.ipv4_addresses {
                if p1.prefix_len() != p2.prefix_len()
                    && (p1.canonical().contains(p2.addr()) || p2.canonical().contains(p1.addr()))
                {
                    return Some(
                        AnswerRow::new()
                            .with_value("node", device_name)
                            .with_value("vrf", vrf)
                            .with_value("interface", local_iface.name.as_str())
                            .with_value("ip", p1.addr().to_string())
                            .with_value("area", u64::from(local_area))
                            .with_value("remote_node", remote_ep.node.as_str())
                            .with_value("remote_interface", remote_ep.interface.as_str())
                            .with_value("remote_ip", p2.addr().to_string())
                            .with_value("remote_area", u64::from(remote_info.area))
                            .with_value("status", OspfSessionStatus::Incompatible.as_str())
                            .with_value("reason", "OSPF subnet mask mismatch"),
                    );
                }
            }
        }
    }
    None
}

fn find_ospf_iface_info<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<RemoteOspfIfaceInfo<'a>> {
    let iface = config.interfaces.get(iface_name)?;
    if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    for ospf in &config.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, &iface.ipv4_addresses) {
            let adv = config
                .ospf_advanced
                .get(&ospf_advanced_key(&ospf.vrf, &ospf.process_id));
            return Some(RemoteOspfIfaceInfo {
                model: config,
                area,
                passive: ospf.is_interface_passive(iface_name),
                iface,
                ospf,
                adv,
            });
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
