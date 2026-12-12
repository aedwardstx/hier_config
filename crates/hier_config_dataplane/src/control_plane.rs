//! Bounded iterative fixed-point control-plane convergence for OSPF and BGP.
//!
//! Computes steady-state per-`(Device, VRF)` OSPF and BGP routing tables atop
//! connected/static RIBs and Layer 3 topology adjacencies:
//! - OSPF intra-area and ABR inter-area route propagation with interface cost & AD 110
//! - eBGP (AD 20) and iBGP (AD 200) route origination, advertisement, AS-path loop
//!   prevention, iBGP split-horizon, [`hier_config_ir::RoutePolicy`] import/export
//!   evaluation, and deterministic BGP best-path selection
//! - Hard iteration cap ([`MAX_CONTROL_PLANE_ITERATIONS`]) surfacing convergence
//!   status and any oscillating nodes in [`DataplaneReport`]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, IpPrefix, NeutralConfig, RoutePolicyContext,
    SwitchportMode, evaluate_route_policy_with_acls,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::evpn::{EvpnTables, append_evpn_type5_rib_routes, compute_next_evpn_tables};
use crate::isis::{
    IsisAdjacency, IsisTables, append_isis_rib_routes, compute_isis_adjacencies,
    compute_next_isis_tables,
};
use crate::rib::{
    EBGP_ADMIN_DISTANCE, IBGP_ADMIN_DISTANCE, OSPF_ADMIN_DISTANCE, RibNextHop, RibRoute,
    RouteProtocol, VrfRib, canonical_prefix, compute_device_ribs, compute_device_ribs_with_dynamic,
    compute_host_ribs,
};

/// Default hard upper bound on control-plane message-passing iterations.
pub const MAX_CONTROL_PLANE_ITERATIONS: usize = 64;

/// Default BGP local preference (RFC 4271).
pub const DEFAULT_BGP_LOCAL_PREFERENCE: u32 = 100;

/// Summary of control-plane fixed-point convergence for a compiled [`crate::Dataplane`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataplaneReport {
    /// `true` if all dynamic routing tables reached a fixed point within the iteration cap.
    pub converged: bool,
    /// Number of control-plane iterations executed (`1` for static-only snapshots).
    pub iterations: usize,
    /// Sorted list of device names whose routing state still changed on the final iteration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_convergent_nodes: Vec<String>,
}

/// BGP ORIGIN path attribute ranked per RFC 4271 (`Igp < Egp < Incomplete`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BgpOrigin {
    /// Originated via `network` statement (IGP).
    Igp,
    /// Originated via EGP.
    Egp,
    /// Originated via redistribution (Incomplete).
    Incomplete,
}

/// Active BGP route stored in a router's BGP Loc-RIB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpRoute {
    /// Canonical destination prefix.
    pub prefix: IpPrefix,
    /// BGP next-hop IP address.
    pub next_hop: IpAddr,
    /// `true` if learned from an eBGP peer, `false` if iBGP or locally originated.
    pub is_ebgp: bool,
    /// BGP local preference (higher is preferred).
    pub local_preference: u32,
    /// BGP AS path (most recent AS first).
    pub as_path: Vec<u32>,
    /// BGP ORIGIN attribute (lower is preferred).
    pub origin: BgpOrigin,
    /// BGP Multi-Exit Discriminator (lower is preferred).
    pub med: u32,
    /// Attached BGP community values.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub communities: BTreeSet<String>,
    /// Advertising BGP router ID (tie-breaker).
    pub origin_router_id: Ipv4Addr,
    /// Peer IP address from which this route was received.
    pub peer_ip: IpAddr,
    /// `true` if originated locally on this router (not installed as a remote BGP route in RIB).
    pub locally_originated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct OspfRoute {
    prefix: IpPrefix,
    area: u32,
    is_inter_area: bool,
    cost: u32,
    next_hop: RibNextHop,
    locally_originated: bool,
}

type NodeVrfKey = (String, String);

/// Result of running [`converge_control_plane`].
pub(crate) struct ControlPlaneOutput {
    pub ribs: BTreeMap<String, BTreeMap<String, VrfRib>>,
    pub bgp_loc_ribs: BTreeMap<String, BTreeMap<String, BTreeMap<IpPrefix, BgpRoute>>>,
    pub isis_adjacencies: Vec<IsisAdjacency>,
    pub evpn_ribs: EvpnTables,
    pub report: DataplaneReport,
}

/// Runs bounded iterative OSPF + BGP + IS-IS + EVPN convergence over `snapshot` and `topology`.
#[allow(clippy::too_many_lines)]
pub(crate) fn converge_control_plane(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
) -> ControlPlaneOutput {
    let cap = max_iterations.max(1);
    let mut ribs: BTreeMap<String, BTreeMap<String, VrfRib>> = BTreeMap::new();

    for (device_name, device) in snapshot.devices() {
        ribs.insert(device_name.clone(), compute_device_ribs(&device.model));
    }
    for (host_name, host) in snapshot.hosts() {
        ribs.insert(host_name.clone(), compute_host_ribs(host));
    }

    let has_dynamic_routing = snapshot.devices().values().any(|d| {
        !d.model.ospf_processes.is_empty()
            || !d.model.isis_processes.is_empty()
            || !d.model.bgp_processes.is_empty()
            || !d.model.vxlan_vnis.is_empty()
    });
    if !has_dynamic_routing {
        return ControlPlaneOutput {
            ribs,
            bgp_loc_ribs: BTreeMap::new(),
            isis_adjacencies: Vec::new(),
            evpn_ribs: BTreeMap::new(),
            report: DataplaneReport {
                converged: true,
                iterations: 1,
                non_convergent_nodes: Vec::new(),
            },
        };
    }

    let ip_owner_index = build_ip_owner_index(snapshot);
    let direct_l3_pairs = build_direct_l3_pairs(topology);
    let isis_adjacencies = compute_isis_adjacencies(snapshot, topology);

    let mut ospf_tables: BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<OspfRoute>>> = BTreeMap::new();
    let mut isis_tables: IsisTables = BTreeMap::new();
    let mut bgp_tables: BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, BgpRoute>> = BTreeMap::new();
    let mut evpn_tables: EvpnTables = BTreeMap::new();

    let mut last_changed_nodes: BTreeSet<String> = BTreeSet::new();
    let mut converged = false;
    let mut iterations_run = 0;

    for iter in 1..=cap {
        iterations_run = iter;
        let next_ospf = compute_next_ospf_tables(snapshot, topology, &ribs, &ospf_tables);
        let next_isis = compute_next_isis_tables(snapshot, &isis_adjacencies, &ribs, &isis_tables);
        let next_bgp = compute_next_bgp_tables(
            snapshot,
            &ribs,
            &bgp_tables,
            &ip_owner_index,
            &direct_l3_pairs,
        );
        let next_evpn = compute_next_evpn_tables(snapshot, &ribs);

        let mut next_ribs = ribs.clone();
        let mut changed_nodes = BTreeSet::new();

        for (device_name, device) in snapshot.devices() {
            let mut dynamic_by_vrf = collect_dynamic_rib_routes(
                device_name,
                &device.model,
                &next_ospf,
                &next_isis,
                &next_bgp,
            );
            append_evpn_type5_rib_routes(device_name, &next_evpn, &ribs, &mut dynamic_by_vrf);
            let updated_device_ribs =
                compute_device_ribs_with_dynamic(&device.model, &dynamic_by_vrf);

            let rib_changed = ribs.get(device_name) != Some(&updated_device_ribs);
            let ospf_changed = device_state_changed(device_name, &ospf_tables, &next_ospf);
            let isis_changed = device_state_changed(device_name, &isis_tables, &next_isis);
            let bgp_changed = device_state_changed(device_name, &bgp_tables, &next_bgp);
            let evpn_changed = evpn_tables.get(device_name) != next_evpn.get(device_name);

            if rib_changed || ospf_changed || isis_changed || bgp_changed || evpn_changed {
                changed_nodes.insert(device_name.clone());
            }
            next_ribs.insert(device_name.clone(), updated_device_ribs);
        }

        ribs = next_ribs;
        ospf_tables = next_ospf;
        isis_tables = next_isis;
        bgp_tables = next_bgp;
        evpn_tables = next_evpn;

        if changed_nodes.is_empty() {
            converged = true;
            last_changed_nodes.clear();
            break;
        }
        last_changed_nodes = changed_nodes;
    }

    let mut bgp_loc_ribs: BTreeMap<String, BTreeMap<String, BTreeMap<IpPrefix, BgpRoute>>> =
        BTreeMap::new();
    for ((node, vrf), routes) in bgp_tables {
        if !routes.is_empty() {
            bgp_loc_ribs.entry(node).or_default().insert(vrf, routes);
        }
    }

    ControlPlaneOutput {
        ribs,
        bgp_loc_ribs,
        isis_adjacencies,
        evpn_ribs: evpn_tables,
        report: DataplaneReport {
            converged,
            iterations: iterations_run,
            non_convergent_nodes: last_changed_nodes.into_iter().collect(),
        },
    }
}

fn device_state_changed<T: PartialEq>(
    device_name: &str,
    prev: &BTreeMap<NodeVrfKey, T>,
    next: &BTreeMap<NodeVrfKey, T>,
) -> bool {
    let prev_keys: BTreeSet<&str> = prev
        .keys()
        .filter(|(n, _)| n == device_name)
        .map(|(_, v)| v.as_str())
        .collect();
    let next_keys: BTreeSet<&str> = next
        .keys()
        .filter(|(n, _)| n == device_name)
        .map(|(_, v)| v.as_str())
        .collect();
    if prev_keys != next_keys {
        return true;
    }
    for vrf in prev_keys {
        let key = (device_name.to_string(), vrf.to_string());
        if prev.get(&key) != next.get(&key) {
            return true;
        }
    }
    false
}

/// Maps `(vrf, ip)` -> list of `(device_name, interface_name)` owners (supports duplicate IPs).
type IpOwnerIndex = BTreeMap<(String, IpAddr), Vec<(String, String)>>;

fn build_ip_owner_index(snapshot: &NetworkSnapshot) -> IpOwnerIndex {
    let mut index: IpOwnerIndex = BTreeMap::new();
    for (device_name, device) in snapshot.devices() {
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
                index
                    .entry((vrf.clone(), IpAddr::V4(p.addr())))
                    .or_default()
                    .push((device_name.clone(), iface.name.clone()));
            }
            for p in &iface.ipv6_addresses {
                index
                    .entry((vrf.clone(), IpAddr::V6(p.addr())))
                    .or_default()
                    .push((device_name.clone(), iface.name.clone()));
            }
        }
    }
    index
}

/// Set of `(vrf, ip1, ip2)` pairs that have a direct Layer 3 adjacency.
type DirectL3Pairs = BTreeSet<(String, IpAddr, IpAddr)>;

fn build_direct_l3_pairs(topology: &SynthesizedTopology) -> DirectL3Pairs {
    let mut pairs = BTreeSet::new();
    for edge in topology.layer3.edges() {
        pairs.insert((edge.vrf.clone(), edge.ip1, edge.ip2));
    }
    pairs
}

// ---------------------------------------------------------------------------
// OSPF propagation
// ---------------------------------------------------------------------------

fn compute_next_ospf_tables(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev_ospf: &BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<OspfRoute>>>,
) -> BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<OspfRoute>>> {
    let mut candidates: BTreeMap<NodeVrfKey, Vec<OspfRoute>> = BTreeMap::new();
    let abr_nodes = seed_local_ospf_routes(snapshot, ribs, &mut candidates);
    propagate_ospf_across_l3_edges(snapshot, topology, prev_ospf, &abr_nodes, &mut candidates);
    rank_ospf_candidates(candidates)
}

fn seed_local_ospf_routes(
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    candidates: &mut BTreeMap<NodeVrfKey, Vec<OspfRoute>>,
) -> BTreeSet<NodeVrfKey> {
    let mut abr_nodes = BTreeSet::new();
    for (device_name, device) in snapshot.devices() {
        for ospf in &device.model.ospf_processes {
            let key = (device_name.clone(), ospf.vrf.clone());
            let mut active_areas = BTreeSet::new();
            let bucket = candidates.entry(key.clone()).or_default();

            for iface in device.model.interfaces.values() {
                if !iface.enabled || iface.bundle_id.is_some() {
                    continue;
                }
                if iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != ospf.vrf {
                    continue;
                }
                if let Some(area) = ospf.area_for_interface(&iface.name, &iface.ipv4_addresses) {
                    active_areas.insert(area);
                    let cost = ospf.cost_for_interface(&iface.name);
                    for addr in &iface.ipv4_addresses {
                        bucket.push(OspfRoute {
                            prefix: IpPrefix::V4(addr.canonical()),
                            area,
                            is_inter_area: false,
                            cost,
                            next_hop: RibNextHop::Connected {
                                interface: iface.name.clone(),
                            },
                            locally_originated: true,
                        });
                    }
                }
            }

            if active_areas.contains(&0) && active_areas.len() > 1 {
                abr_nodes.insert(key);
            }

            if (ospf.redistribute_connected || ospf.redistribute_static)
                && let Some(vrf_rib) = ribs.get(device_name).and_then(|m| m.get(&ospf.vrf))
            {
                let default_area = if active_areas.contains(&0) {
                    0
                } else {
                    active_areas.iter().next().copied().unwrap_or(0)
                };
                for route in vrf_rib.all_routes() {
                    let include = (ospf.redistribute_connected
                        && route.protocol == RouteProtocol::Connected)
                        || (ospf.redistribute_static && route.protocol == RouteProtocol::Static);
                    if include {
                        bucket.push(OspfRoute {
                            prefix: route.prefix,
                            area: default_area,
                            is_inter_area: false,
                            cost: 1,
                            next_hop: route.next_hop.clone(),
                            locally_originated: true,
                        });
                    }
                }
            }
        }
    }
    abr_nodes
}

fn propagate_ospf_across_l3_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    prev_ospf: &BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<OspfRoute>>>,
    abr_nodes: &BTreeSet<NodeVrfKey>,
    candidates: &mut BTreeMap<NodeVrfKey, Vec<OspfRoute>>,
) {
    for edge in topology.layer3.edges() {
        let (Some(src_dev), Some(dst_dev)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let Some((src_area, _)) =
            find_active_ospf_iface(&src_dev.model, &edge.vrf, &edge.node1.interface)
        else {
            continue;
        };
        let Some((dst_area, dst_cost)) =
            find_active_ospf_iface(&dst_dev.model, &edge.vrf, &edge.node2.interface)
        else {
            continue;
        };
        if src_area != dst_area {
            continue;
        }

        let src_key = (edge.node1.node.clone(), edge.vrf.clone());
        let dst_key = (edge.node2.node.clone(), edge.vrf.clone());
        let src_is_abr = abr_nodes.contains(&src_key);
        let Some(src_routes) = prev_ospf.get(&src_key) else {
            continue;
        };

        let dst_bucket = candidates.entry(dst_key).or_default();
        for routes in src_routes.values() {
            for r in routes {
                let (advertise, is_inter_area) = if r.area == dst_area && !r.is_inter_area {
                    (true, false)
                } else if src_is_abr
                    && ((dst_area == 0 && r.area != 0 && !r.is_inter_area)
                        || (dst_area != 0 && r.area == 0))
                {
                    (true, true)
                } else {
                    (false, false)
                };

                if advertise {
                    dst_bucket.push(OspfRoute {
                        prefix: r.prefix,
                        area: dst_area,
                        is_inter_area,
                        cost: r.cost.saturating_add(dst_cost),
                        next_hop: RibNextHop::InterfaceAndIp {
                            interface: edge.node2.interface.clone(),
                            address: edge.ip1,
                        },
                        locally_originated: false,
                    });
                }
            }
        }
    }
}

fn rank_ospf_candidates(
    candidates: BTreeMap<NodeVrfKey, Vec<OspfRoute>>,
) -> BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<OspfRoute>>> {
    let mut next_tables = BTreeMap::new();
    for (key, list) in candidates {
        let mut by_prefix: BTreeMap<IpPrefix, Vec<OspfRoute>> = BTreeMap::new();
        for route in list {
            by_prefix.entry(route.prefix).or_default().push(route);
        }
        let mut ranked = BTreeMap::new();
        for (prefix, mut group) in by_prefix {
            if group.iter().any(|r| !r.is_inter_area) {
                group.retain(|r| !r.is_inter_area);
            }
            let Some(min_cost) = group.iter().map(|r| r.cost).min() else {
                continue;
            };
            group.retain(|r| r.cost == min_cost);
            group.sort();
            group.dedup();
            ranked.insert(prefix, group);
        }
        next_tables.insert(key, ranked);
    }
    next_tables
}

fn find_active_ospf_iface(
    config: &NeutralConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(u32, u32)> {
    let iface = config.interfaces.get(iface_name)?;
    if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    for ospf in &config.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, &iface.ipv4_addresses) {
            if ospf.is_interface_passive(iface_name) {
                return None;
            }
            return Some((area, ospf.cost_for_interface(iface_name)));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// BGP propagation & deterministic best-path selection
// ---------------------------------------------------------------------------

fn compute_next_bgp_tables(
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev_bgp: &BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, BgpRoute>>,
    ip_owner_index: &IpOwnerIndex,
    direct_l3_pairs: &DirectL3Pairs,
) -> BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, BgpRoute>> {
    let mut next_tables: BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, BgpRoute>> = BTreeMap::new();

    for (device_name, device) in snapshot.devices() {
        for bgp in &device.model.bgp_processes {
            let vrf = &bgp.vrf;
            let key = (device_name.clone(), vrf.clone());
            let local_rib = ribs.get(device_name).and_then(|m| m.get(vrf));
            let router_id = effective_bgp_router_id(&device.model, bgp);

            let mut candidates: BTreeMap<IpPrefix, Vec<BgpRoute>> = BTreeMap::new();
            if let Some(vrf_rib) = local_rib {
                collect_local_bgp_originations(
                    &device.model,
                    bgp,
                    router_id,
                    vrf_rib,
                    &mut candidates,
                );
            }

            for nbr in bgp.neighbors.values() {
                collect_peer_bgp_routes(
                    device_name,
                    &device.model,
                    bgp,
                    nbr,
                    local_rib,
                    snapshot,
                    ribs,
                    prev_bgp,
                    ip_owner_index,
                    direct_l3_pairs,
                    &mut candidates,
                );
            }

            let mut best_table = BTreeMap::new();
            for (prefix, mut routes) in candidates {
                routes.sort_by(|a, b| compare_bgp_best_path(a, b, local_rib));
                if let Some(best) = routes.into_iter().next() {
                    best_table.insert(prefix, best);
                }
            }

            // Originate configured `aggregate-address` prefixes when at least one
            // more-specific contributing BGP route exists in this Loc-RIB.
            let self_ip = IpAddr::V4(router_id);
            for agg in &bgp.aggregates {
                let canonical_agg = canonical_prefix(agg.prefix);
                let has_contributor = best_table
                    .keys()
                    .any(|&p| prefix_is_more_specific(p, canonical_agg));
                if has_contributor {
                    best_table.entry(canonical_agg).or_insert_with(|| BgpRoute {
                        prefix: canonical_agg,
                        next_hop: self_ip,
                        is_ebgp: false,
                        local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
                        as_path: Vec::new(),
                        origin: BgpOrigin::Igp,
                        med: 0,
                        communities: BTreeSet::new(),
                        origin_router_id: router_id,
                        peer_ip: self_ip,
                        locally_originated: true,
                    });
                }
            }

            next_tables.insert(key, best_table);
        }
    }

    next_tables
}

#[allow(clippy::too_many_arguments)]
fn collect_peer_bgp_routes(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    raw_nbr: &BgpNeighbor,
    local_rib: Option<&VrfRib>,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev_bgp: &BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, BgpRoute>>,
    ip_owner_index: &IpOwnerIndex,
    direct_l3_pairs: &DirectL3Pairs,
    candidates: &mut BTreeMap<IpPrefix, Vec<BgpRoute>>,
) {
    let nbr_resolved = bgp.effective_neighbor(raw_nbr);
    let nbr = &nbr_resolved;
    if !nbr.enabled {
        return;
    }
    let Some(remote_as) = nbr.remote_as else {
        return;
    };
    let vrf = &bgp.vrf;
    let Some(local_ip) = resolve_local_bgp_ip(device_model, vrf, nbr, local_rib) else {
        return;
    };
    let Some(owners) = ip_owner_index.get(&(vrf.clone(), nbr.peer_ip)) else {
        return;
    };
    let Some((peer_node, peer_dev, peer_bgp, peer_nbr_resolved)) =
        owners.iter().find_map(|(candidate_node, _)| {
            if candidate_node == device_name {
                return None;
            }
            let dev = snapshot.devices().get(candidate_node)?;
            let p_bgp = dev
                .model
                .bgp_processes
                .iter()
                .find(|p| p.vrf == *vrf && p.local_as == remote_as)?;
            let raw_p_nbr = p_bgp.neighbors.get(&local_ip)?;
            let resolved_p_nbr = p_bgp.effective_neighbor(raw_p_nbr);
            if !resolved_p_nbr.enabled
                || resolved_p_nbr.remote_as != Some(bgp.local_as)
                || nbr.password != resolved_p_nbr.password
            {
                return None;
            }
            Some((candidate_node, dev, p_bgp, resolved_p_nbr))
        })
    else {
        return;
    };
    let peer_nbr = &peer_nbr_resolved;

    let is_ebgp = bgp.local_as != peer_bgp.local_as;
    let peer_rib = ribs.get(peer_node).and_then(|m| m.get(vrf));
    if !bgp_session_reachable(
        vrf,
        local_ip,
        nbr,
        peer_nbr,
        is_ebgp,
        local_rib,
        peer_rib,
        direct_l3_pairs,
    ) {
        return;
    }

    let peer_key = (peer_node.clone(), vrf.clone());
    let Some(peer_routes) = prev_bgp.get(&peer_key) else {
        return;
    };
    let local_router_id = effective_bgp_router_id(device_model, bgp);
    let peer_router_id = effective_bgp_router_id(&peer_dev.model, peer_bgp);

    for route in peer_routes.values() {
        if let Some(learned) = evaluate_bgp_advertisement(
            route,
            is_ebgp,
            local_ip,
            local_router_id,
            bgp,
            nbr,
            device_model,
            peer_bgp,
            peer_nbr,
            &peer_dev.model,
            peer_router_id,
            local_rib,
        ) {
            candidates.entry(route.prefix).or_default().push(learned);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_bgp_advertisement(
    route: &BgpRoute,
    is_ebgp: bool,
    local_ip: IpAddr,
    local_router_id: Ipv4Addr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    device_model: &NeutralConfig,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_model: &NeutralConfig,
    peer_router_id: Ipv4Addr,
    local_rib: Option<&VrfRib>,
) -> Option<BgpRoute> {
    // Suppress more-specific routes covered by a `summary-only` aggregate on the peer.
    if peer_bgp.aggregates.iter().any(|agg| {
        agg.summary_only && prefix_is_more_specific(route.prefix, canonical_prefix(agg.prefix))
    }) {
        return None;
    }

    let mut reflected = false;
    if !is_ebgp && !route.locally_originated && !route.is_ebgp {
        // RFC 4456 iBGP route reflection: never reflect back to the sender or originator,
        // and allow reflection only when the source peer or target peer is an RR client.
        if route.peer_ip == local_ip || route.origin_router_id == local_router_id {
            return None;
        }
        let received_from_rr_client = peer_bgp
            .neighbors
            .get(&route.peer_ip)
            .is_some_and(|src| peer_bgp.effective_neighbor(src).route_reflector_client);
        if !received_from_rr_client && !peer_nbr.route_reflector_client {
            return None;
        }
        reflected = true;
    }

    let mut ctx = RoutePolicyContext {
        prefix: route.prefix,
        local_preference: route.local_preference,
        metric: route.med,
        as_path: route.as_path.clone(),
        communities: route.communities.clone(),
        next_hop: None,
    };

    if let Some(export_name) = &peer_nbr.export_policy {
        let pol = peer_model.route_policies.get(export_name)?;
        if !evaluate_route_policy_with_acls(
            pol,
            &mut ctx,
            &peer_model.prefix_lists,
            &peer_model.community_lists,
            &peer_model.as_path_lists,
            &peer_model.ipv4_acls,
        ) {
            return None;
        }
    }

    if is_ebgp {
        ctx.as_path.insert(0, peer_bgp.local_as);
        if ctx.as_path.contains(&bgp.local_as) {
            return None;
        }
        ctx.local_preference = DEFAULT_BGP_LOCAL_PREFERENCE;
    }

    let advertised_nh = if let Some(nh) = ctx.next_hop {
        nh
    } else if is_ebgp || peer_nbr.next_hop_self || route.locally_originated {
        nbr.peer_ip
    } else {
        route.next_hop
    };
    ctx.next_hop = Some(advertised_nh);

    if let Some(import_name) = &nbr.import_policy {
        let pol = device_model.route_policies.get(import_name)?;
        if !evaluate_route_policy_with_acls(
            pol,
            &mut ctx,
            &device_model.prefix_lists,
            &device_model.community_lists,
            &device_model.as_path_lists,
            &device_model.ipv4_acls,
        ) {
            return None;
        }
    }

    let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
    if !is_ip_reachable_in_rib(local_rib, final_nh) {
        return None;
    }

    Some(BgpRoute {
        prefix: route.prefix,
        next_hop: final_nh,
        is_ebgp,
        local_preference: ctx.local_preference,
        as_path: ctx.as_path,
        origin: route.origin,
        med: ctx.metric,
        communities: ctx.communities,
        origin_router_id: if reflected {
            route.origin_router_id
        } else {
            peer_router_id
        },
        peer_ip: nbr.peer_ip,
        locally_originated: false,
    })
}

const fn prefix_is_more_specific(candidate: IpPrefix, aggregate: IpPrefix) -> bool {
    match (candidate, aggregate) {
        (IpPrefix::V4(c), IpPrefix::V4(a)) => {
            c.prefix_len() > a.prefix_len() && a.canonical().contains(c.canonical().addr())
        }
        (IpPrefix::V6(c), IpPrefix::V6(a)) => {
            c.prefix_len() > a.prefix_len() && a.canonical().contains(c.canonical().addr())
        }
        _ => false,
    }
}

fn collect_local_bgp_originations(
    config: &NeutralConfig,
    bgp: &BgpProcess,
    local_rid: Ipv4Addr,
    vrf_rib: &VrfRib,
    candidates: &mut BTreeMap<IpPrefix, Vec<BgpRoute>>,
) {
    let self_ip = IpAddr::V4(local_rid);

    for &net in &bgp.networks {
        let canonical = canonical_prefix(net);
        if vrf_rib.routes_for_prefix(canonical).is_some() {
            candidates.entry(canonical).or_default().push(BgpRoute {
                prefix: canonical,
                next_hop: self_ip,
                is_ebgp: false,
                local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
                as_path: Vec::new(),
                origin: BgpOrigin::Igp,
                med: 0,
                communities: BTreeSet::new(),
                origin_router_id: local_rid,
                peer_ip: self_ip,
                locally_originated: true,
            });
        }
    }

    for route in vrf_rib.all_routes() {
        let (enabled, policy_name) = match route.protocol {
            RouteProtocol::Connected => (
                bgp.redistribute_connected,
                bgp.redistribute_connected_policy.as_deref(),
            ),
            RouteProtocol::Static => (
                bgp.redistribute_static,
                bgp.redistribute_static_policy.as_deref(),
            ),
            RouteProtocol::Ospf | RouteProtocol::OspfInterArea => (
                bgp.redistribute_ospf,
                bgp.redistribute_ospf_policy.as_deref(),
            ),
            RouteProtocol::IsisL1
            | RouteProtocol::IsisL2
            | RouteProtocol::Ebgp
            | RouteProtocol::Ibgp
            | RouteProtocol::EvpnType5 => (false, None),
        };
        if !enabled {
            continue;
        }

        let mut ctx = RoutePolicyContext {
            prefix: route.prefix,
            local_preference: DEFAULT_BGP_LOCAL_PREFERENCE,
            metric: route.metric,
            as_path: Vec::new(),
            communities: BTreeSet::new(),
            next_hop: None,
        };
        if let Some(pol_name) = policy_name {
            let Some(pol) = config.route_policies.get(pol_name) else {
                continue;
            };
            if !evaluate_route_policy_with_acls(
                pol,
                &mut ctx,
                &config.prefix_lists,
                &config.community_lists,
                &config.as_path_lists,
                &config.ipv4_acls,
            ) {
                continue;
            }
        }

        candidates.entry(route.prefix).or_default().push(BgpRoute {
            prefix: route.prefix,
            next_hop: ctx.next_hop.unwrap_or(self_ip),
            is_ebgp: false,
            local_preference: ctx.local_preference,
            as_path: ctx.as_path,
            origin: BgpOrigin::Incomplete,
            med: ctx.metric,
            communities: ctx.communities,
            origin_router_id: local_rid,
            peer_ip: self_ip,
            locally_originated: true,
        });
    }
}

/// Deterministic BGP best-path comparator (`Ordering::Less` means `a` is preferred over `b`).
///
/// Order:
/// 1. Locally originated preferred over learned (prevents self-override)
/// 2. Highest `local_preference`
/// 3. Shortest `as_path.len()`
/// 4. Lowest `origin` (`Igp < Egp < Incomplete`)
/// 5. Lowest `med`
/// 6. eBGP preferred over iBGP
/// 7. Lowest IGP cost to `next_hop`
/// 8. Lowest `origin_router_id`
/// 9. Lowest `peer_ip`
fn compare_bgp_best_path(
    a: &BgpRoute,
    b: &BgpRoute,
    local_rib: Option<&VrfRib>,
) -> std::cmp::Ordering {
    b.locally_originated
        .cmp(&a.locally_originated)
        .then_with(|| b.local_preference.cmp(&a.local_preference))
        .then_with(|| a.as_path.len().cmp(&b.as_path.len()))
        .then_with(|| a.origin.cmp(&b.origin))
        .then_with(|| a.med.cmp(&b.med))
        .then_with(|| b.is_ebgp.cmp(&a.is_ebgp))
        .then_with(|| {
            igp_cost_to_ip(local_rib, a.next_hop).cmp(&igp_cost_to_ip(local_rib, b.next_hop))
        })
        .then_with(|| a.origin_router_id.cmp(&b.origin_router_id))
        .then_with(|| a.peer_ip.cmp(&b.peer_ip))
}

fn igp_cost_to_ip(rib: Option<&VrfRib>, ip: IpAddr) -> u32 {
    let Some(vrf_rib) = rib else {
        return u32::MAX;
    };
    let Some((_prefix, routes)) = vrf_rib.longest_prefix_match(ip) else {
        return u32::MAX;
    };
    routes.iter().map(|r| r.metric).min().unwrap_or(u32::MAX)
}

fn is_ip_reachable_in_rib(rib: Option<&VrfRib>, ip: IpAddr) -> bool {
    let Some(vrf_rib) = rib else {
        return false;
    };
    let Some((_prefix, routes)) = vrf_rib.longest_prefix_match(ip) else {
        return false;
    };
    routes
        .iter()
        .any(|r| !matches!(r.next_hop, RibNextHop::Discard))
}

#[allow(clippy::too_many_arguments)]
fn bgp_session_reachable(
    vrf: &str,
    local_ip: IpAddr,
    local_nbr: &BgpNeighbor,
    peer_nbr: &BgpNeighbor,
    is_ebgp: bool,
    local_rib: Option<&VrfRib>,
    peer_rib: Option<&VrfRib>,
    direct_l3_pairs: &DirectL3Pairs,
) -> bool {
    let direct = direct_l3_pairs.contains(&(vrf.to_string(), local_ip, local_nbr.peer_ip));
    if direct {
        return true;
    }
    if is_ebgp {
        let local_multihop = local_nbr.ebgp_multihop.unwrap_or(1) > 1;
        let peer_multihop = peer_nbr.ebgp_multihop.unwrap_or(1) > 1;
        if !local_multihop || !peer_multihop {
            return false;
        }
    }
    is_ip_reachable_in_rib(local_rib, local_nbr.peer_ip)
        && is_ip_reachable_in_rib(peer_rib, local_ip)
}

/// Resolves the local source IP used by `config` to peer with `nbr` in `vrf`.
pub fn resolve_local_bgp_ip(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
    local_rib: Option<&VrfRib>,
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

    // Check for an interface in the same subnet as peer_ip.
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

    // Fallback: egress interface of the best route to peer_ip.
    if let Some(rib) = local_rib
        && let Some((_prefix, routes)) = rib.longest_prefix_match(nbr.peer_ip)
        && let Some(first_route) = routes.first()
    {
        for resolved in rib.resolve_route(first_route) {
            let egress_name = match resolved {
                crate::rib::ResolvedNextHop::Forward { egress_iface, .. } => Some(egress_iface),
                crate::rib::ResolvedNextHop::DeliverToSubnet { iface } => Some(iface),
                _ => None,
            };
            if let Some(name) = egress_name
                && let Some(iface) = config.interfaces.get(&name)
            {
                return match nbr.peer_ip {
                    IpAddr::V4(_) => iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr())),
                    IpAddr::V6(_) => iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())),
                };
            }
        }
    }

    None
}

/// Computes the effective BGP router ID (explicit `router_id` or highest IPv4 interface address).
#[must_use]
pub fn effective_bgp_router_id(config: &NeutralConfig, bgp: &BgpProcess) -> Ipv4Addr {
    if let Some(rid) = bgp.router_id {
        return rid;
    }
    config
        .interfaces
        .values()
        .filter(|i| i.enabled)
        .flat_map(|i| i.ipv4_addresses.iter().map(|p| p.addr()))
        .max()
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

fn collect_dynamic_rib_routes(
    device_name: &str,
    config: &NeutralConfig,
    ospf_tables: &BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, Vec<OspfRoute>>>,
    isis_tables: &IsisTables,
    bgp_tables: &BTreeMap<NodeVrfKey, BTreeMap<IpPrefix, BgpRoute>>,
) -> BTreeMap<String, Vec<RibRoute>> {
    let mut dynamic_by_vrf: BTreeMap<String, Vec<RibRoute>> = BTreeMap::new();

    for ((node, vrf), routes) in ospf_tables {
        if node != device_name {
            continue;
        }
        let bucket = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for group in routes.values() {
            for r in group {
                if r.locally_originated {
                    continue;
                }
                bucket.push(RibRoute {
                    prefix: r.prefix,
                    protocol: if r.is_inter_area {
                        RouteProtocol::OspfInterArea
                    } else {
                        RouteProtocol::Ospf
                    },
                    admin_distance: OSPF_ADMIN_DISTANCE,
                    metric: r.cost,
                    next_hop: r.next_hop.clone(),
                    tag: None,
                });
            }
        }
    }

    append_isis_rib_routes(device_name, isis_tables, &mut dynamic_by_vrf);

    for ((node, vrf), routes) in bgp_tables {
        if node != device_name {
            continue;
        }
        let bucket = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for r in routes.values() {
            if r.locally_originated {
                // Install Cisco IOS / Batfish Null0 discard route for active BGP aggregates.
                let is_aggregate = config.bgp_processes.iter().any(|p| {
                    p.vrf == *vrf
                        && p.aggregates
                            .iter()
                            .any(|agg| canonical_prefix(agg.prefix) == r.prefix)
                });
                if is_aggregate {
                    bucket.push(RibRoute {
                        prefix: r.prefix,
                        protocol: RouteProtocol::Ibgp,
                        admin_distance: IBGP_ADMIN_DISTANCE,
                        metric: 0,
                        next_hop: RibNextHop::Discard,
                        tag: None,
                    });
                }
                continue;
            }
            bucket.push(RibRoute {
                prefix: r.prefix,
                protocol: if r.is_ebgp {
                    RouteProtocol::Ebgp
                } else {
                    RouteProtocol::Ibgp
                },
                admin_distance: if r.is_ebgp {
                    EBGP_ADMIN_DISTANCE
                } else {
                    IBGP_ADMIN_DISTANCE
                },
                metric: r.med,
                next_hop: RibNextHop::Ip {
                    address: r.next_hop,
                },
                tag: None,
            });
        }
    }

    dynamic_by_vrf
}
