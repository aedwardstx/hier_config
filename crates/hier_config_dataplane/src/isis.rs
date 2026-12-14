//! IS-IS (ISO 10589 / RFC 1195) adjacency discovery and L1/L2 SPF convergence.
//!
//! Computes:
//! - Directed L1/L2 IS-IS neighbor adjacencies ([`IsisAdjacency`]) across active
//!   Layer 3 and Layer 1 connected interfaces, validating IS-IS participation,
//!   non-passive status, distinct system IDs, area ID agreement (for L1),
//!   compatible [`IsisLevel`], compatible [`IsisNetworkType`], and matching
//!   authentication credentials.
//! - Iterative L1 and L2 shortest-path (Bellman-Ford / SPF) route tables with
//!   L1 area isolation, L2 backbone transit (including L1-to-L2 leaking by
//!   L1/L2 routers), cumulative outgoing interface metrics, and ECMP tie-breaking.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{
    DEFAULT_ISIS_METRIC, DEFAULT_VRF, IpPrefix, IsisInterfaceConfig, IsisLevel, IsisNetworkType,
    IsisProcess, NeutralConfig, NeutralInterface, SwitchportMode,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

use crate::control_plane::decode_packed_rib_next_hop;
use crate::rib::{ISIS_ADMIN_DISTANCE, RibNextHop, RibRoute, RouteProtocol};
use crate::route_arena::{PackedVrfRib, RouteArena};

/// Established directed IS-IS neighbor adjacency between two router interfaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IsisAdjacency {
    /// Local device hostname.
    pub node: String,
    /// VRF owning the IS-IS process and interface.
    pub vrf: String,
    /// Local interface name.
    pub interface: String,
    /// Local primary IP address on the link, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAddr>,
    /// Local parsed ISO area ID.
    pub area_id: String,
    /// Local parsed 6-byte ISO system ID.
    pub system_id: String,
    /// Remote neighbor device hostname.
    pub remote_node: String,
    /// Remote neighbor interface name.
    pub remote_interface: String,
    /// Remote primary IP address on the link, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<IpAddr>,
    /// Remote parsed ISO area ID.
    pub remote_area_id: String,
    /// Remote parsed 6-byte ISO system ID.
    pub remote_system_id: String,
    /// Established adjacency level (`Level1`, `Level2`, or `Level1_2` when both are up).
    pub level: IsisLevel,
    /// Agreed circuit network type.
    pub network_type: IsisNetworkType,
    /// Local outgoing Level 1 metric on this adjacency.
    pub metric_l1: u32,
    /// Local outgoing Level 2 metric on this adjacency.
    pub metric_l2: u32,
}

/// Resolved IS-IS participation state for a single device interface.
#[derive(Debug, Clone, Copy)]
pub struct IsisInterfaceBinding<'a> {
    /// Owning IS-IS process.
    pub process: &'a IsisProcess,
    /// Interface configuration.
    pub interface: &'a NeutralInterface,
    /// Per-interface IS-IS configuration.
    pub config: &'a IsisInterfaceConfig,
    /// Effective VRF name.
    pub vrf: &'a str,
    /// Effective level (intersection of process and interface level).
    pub effective_level: Option<IsisLevel>,
    /// Whether this interface is passive in IS-IS.
    pub passive: bool,
    /// Effective circuit network type.
    pub network_type: IsisNetworkType,
    /// Effective Level 1 outgoing metric.
    pub metric_l1: u32,
    /// Effective Level 2 outgoing metric.
    pub metric_l2: u32,
}

/// Resolves the active IS-IS binding for `iface_name` on `config`, if enabled and
/// bound to an [`IsisProcess`] in the same VRF.
#[must_use]
pub fn resolve_isis_interface_binding<'a>(
    config: &'a NeutralConfig,
    iface_name: &str,
) -> Option<IsisInterfaceBinding<'a>> {
    let iface = config.interfaces.get(iface_name)?;
    if !iface.enabled || iface.bundle_id.is_some() {
        return None;
    }
    if matches!(
        iface.switchport_mode,
        Some(SwitchportMode::Access | SwitchportMode::Trunk)
    ) {
        return None;
    }
    let iface_cfg = iface.isis.as_ref()?;
    let vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF);

    let process = config
        .isis_processes
        .iter()
        .find(|p| p.vrf == vrf && p.matches_interface_tag(iface_cfg.process_tag.as_deref()))
        .or_else(|| {
            // Fall back to the sole IS-IS process in the same VRF when interface tag is omitted.
            if iface_cfg.process_tag.as_deref().is_none_or(str::is_empty) {
                let mut same_vrf = config.isis_processes.iter().filter(|p| p.vrf == vrf);
                let first = same_vrf.next()?;
                if same_vrf.next().is_none() {
                    return Some(first);
                }
            }
            None
        })?;

    let effective_level = process.effective_interface_level(iface_cfg);
    let passive = process.is_interface_passive(iface_name, Some(iface_cfg));
    let network_type = iface_cfg.effective_network_type();
    let metric_l1 = iface_cfg.metric_l1.unwrap_or(DEFAULT_ISIS_METRIC);
    let metric_l2 = iface_cfg.metric_l2.unwrap_or(DEFAULT_ISIS_METRIC);

    Some(IsisInterfaceBinding {
        process,
        interface: iface,
        config: iface_cfg,
        vrf,
        effective_level,
        passive,
        network_type,
        metric_l1,
        metric_l2,
    })
}

/// Computes all established directed IS-IS L1/L2 adjacencies across active
/// Layer 3 and Layer 1 connected interfaces in `snapshot` and `topology`.
#[must_use]
pub fn compute_isis_adjacencies(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> Vec<IsisAdjacency> {
    let mut adjacencies = Vec::new();
    let mut seen_pairs: BTreeSet<(String, String, String, String)> = BTreeSet::new();

    for edge in topology.layer3.edges() {
        let pair_key = (
            edge.node1.node.clone(),
            edge.node1.interface.clone(),
            edge.node2.node.clone(),
            edge.node2.interface.clone(),
        );
        if !seen_pairs.insert(pair_key) {
            continue;
        }
        if let Some(adj) = evaluate_isis_link(
            snapshot,
            &edge.node1.node,
            &edge.node1.interface,
            Some(edge.ip1),
            &edge.node2.node,
            &edge.node2.interface,
            Some(edge.ip2),
        ) {
            adjacencies.push(adj);
        }
    }

    if let Some(layer1) = &topology.layer1 {
        for l1_edge in layer1.edges() {
            for (a, b) in [
                (&l1_edge.node1, &l1_edge.node2),
                (&l1_edge.node2, &l1_edge.node1),
            ] {
                let pair_key = (
                    a.node.clone(),
                    a.interface.clone(),
                    b.node.clone(),
                    b.interface.clone(),
                );
                if !seen_pairs.insert(pair_key) {
                    continue;
                }
                let ip1 = primary_interface_ip(snapshot, &a.node, &a.interface);
                let ip2 = primary_interface_ip(snapshot, &b.node, &b.interface);
                if let Some(adj) = evaluate_isis_link(
                    snapshot,
                    &a.node,
                    &a.interface,
                    ip1,
                    &b.node,
                    &b.interface,
                    ip2,
                ) {
                    adjacencies.push(adj);
                }
            }
        }
    }

    adjacencies.sort();
    adjacencies.dedup();
    adjacencies
}

fn primary_interface_ip(
    snapshot: &NetworkSnapshot,
    node: &str,
    iface_name: &str,
) -> Option<IpAddr> {
    let iface = snapshot
        .devices()
        .get(node)?
        .model
        .interfaces
        .get(iface_name)?;
    iface
        .ipv4_addresses
        .first()
        .map(|p| IpAddr::V4(p.addr()))
        .or_else(|| iface.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr())))
}

fn evaluate_isis_link(
    snapshot: &NetworkSnapshot,
    node1: &str,
    iface1: &str,
    ip1: Option<IpAddr>,
    node2: &str,
    iface2: &str,
    ip2: Option<IpAddr>,
) -> Option<IsisAdjacency> {
    if node1 == node2 {
        return None;
    }
    let dev1 = snapshot.devices().get(node1)?;
    let dev2 = snapshot.devices().get(node2)?;
    let b1 = resolve_isis_interface_binding(&dev1.model, iface1)?;
    let b2 = resolve_isis_interface_binding(&dev2.model, iface2)?;

    if b1.vrf != b2.vrf || b1.passive || b2.passive {
        return None;
    }
    let net1 = b1.process.net_address.as_ref()?;
    let net2 = b2.process.net_address.as_ref()?;
    if net1.system_id == net2.system_id {
        return None;
    }
    if b1.network_type != b2.network_type {
        return None;
    }
    if b1.config.authentication_key != b2.config.authentication_key {
        return None;
    }

    let eff1 = b1.effective_level?;
    let eff2 = b2.effective_level?;
    let l1_ok = eff1.supports_l1() && eff2.supports_l1() && net1.area_id == net2.area_id;
    let l2_ok = eff1.supports_l2() && eff2.supports_l2();
    let adj_level = match (l1_ok, l2_ok) {
        (true, true) => IsisLevel::Level1_2,
        (true, false) => IsisLevel::Level1,
        (false, true) => IsisLevel::Level2,
        (false, false) => return None,
    };

    Some(IsisAdjacency {
        node: node1.to_string(),
        vrf: b1.vrf.to_string(),
        interface: iface1.to_string(),
        ip: ip1,
        area_id: net1.area_id.clone(),
        system_id: net1.system_id.clone(),
        remote_node: node2.to_string(),
        remote_interface: iface2.to_string(),
        remote_ip: ip2,
        remote_area_id: net2.area_id.clone(),
        remote_system_id: net2.system_id.clone(),
        level: adj_level,
        network_type: b1.network_type,
        metric_l1: b1.metric_l1,
        metric_l2: b1.metric_l2,
    })
}

// ---------------------------------------------------------------------------
// Iterative IS-IS L1/L2 SPF route propagation
// ---------------------------------------------------------------------------

pub(crate) type NodeVrfKey = (String, String);
pub(crate) type IsisRouteKey = (IpPrefix, IsisLevel);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct IsisRoute {
    pub prefix: IpPrefix,
    /// Single level (`IsisLevel::Level1` or `IsisLevel::Level2`).
    pub level: IsisLevel,
    pub metric: u32,
    pub next_hop: RibNextHop,
    pub locally_originated: bool,
}

pub(crate) type IsisTables = BTreeMap<NodeVrfKey, BTreeMap<IsisRouteKey, Vec<IsisRoute>>>;

/// Computes one Bellman-Ford / SPF relaxation step of per-`(node, vrf)` IS-IS L1/L2 tables.
pub(crate) fn compute_next_isis_tables(
    snapshot: &NetworkSnapshot,
    adjacencies: &[IsisAdjacency],
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    prev_isis: &IsisTables,
) -> IsisTables {
    let mut candidates: BTreeMap<NodeVrfKey, Vec<IsisRoute>> = BTreeMap::new();
    seed_local_isis_routes(snapshot, packed_ribs, route_arena, None, &mut candidates);
    propagate_isis_across_adjacencies(adjacencies, prev_isis, None, &mut candidates);
    rank_isis_candidates(candidates)
}

/// Incrementally advances `isis_tables` in place for dirty `(node, vrf)` pairs only,
/// returning the set of `(node, vrf)` keys whose IS-IS table changed on this iteration.
#[allow(clippy::too_many_arguments)]
pub(crate) fn step_isis_tables_dirty(
    iter: usize,
    snapshot: &NetworkSnapshot,
    adjacencies: &[IsisAdjacency],
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<NodeVrfKey>,
    prev_dirty_isis_vrfs: &FxHashSet<NodeVrfKey>,
    isis_tables: &mut IsisTables,
) -> FxHashSet<NodeVrfKey> {
    if iter == 1 {
        let next =
            compute_next_isis_tables(snapshot, adjacencies, packed_ribs, route_arena, isis_tables);
        let mut changed = FxHashSet::default();
        for (key, val) in &next {
            if isis_tables.get(key) != Some(val) {
                changed.insert(key.clone());
            }
        }
        for key in isis_tables.keys() {
            if !next.contains_key(key) {
                changed.insert(key.clone());
            }
        }
        *isis_tables = next;
        return changed;
    }

    let mut dirty_keys: FxHashSet<NodeVrfKey> = FxHashSet::default();
    for key in prev_dirty_rib_vrfs {
        if let Some(dev) = snapshot.devices().get(&key.0)
            && dev.model.isis_processes.iter().any(|p| {
                p.vrf == key.1
                    && p.net_address.is_some()
                    && (p.redistribute_connected || p.redistribute_static)
            })
        {
            dirty_keys.insert(key.clone());
        }
    }
    if !prev_dirty_isis_vrfs.is_empty() {
        for adj in adjacencies {
            if prev_dirty_isis_vrfs.contains(&(adj.remote_node.clone(), adj.vrf.clone())) {
                dirty_keys.insert((adj.node.clone(), adj.vrf.clone()));
            }
        }
    }
    if dirty_keys.is_empty() {
        return FxHashSet::default();
    }

    let mut candidates: BTreeMap<NodeVrfKey, Vec<IsisRoute>> = BTreeMap::new();
    seed_local_isis_routes(
        snapshot,
        packed_ribs,
        route_arena,
        Some(&dirty_keys),
        &mut candidates,
    );
    propagate_isis_across_adjacencies(adjacencies, isis_tables, Some(&dirty_keys), &mut candidates);
    let mut ranked = rank_isis_candidates(candidates);

    let mut changed = FxHashSet::default();
    for key in dirty_keys {
        let next_entry = ranked.remove(&key);
        if isis_tables.get(&key) != next_entry.as_ref() {
            changed.insert(key.clone());
            if let Some(val) = next_entry {
                isis_tables.insert(key, val);
            } else {
                isis_tables.remove(&key);
            }
        }
    }
    changed
}

fn seed_local_isis_routes(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    dirty_filter: Option<&FxHashSet<NodeVrfKey>>,
    candidates: &mut BTreeMap<NodeVrfKey, Vec<IsisRoute>>,
) {
    for (device_name, device) in snapshot.devices() {
        for proc in &device.model.isis_processes {
            if proc.net_address.is_none() {
                continue;
            }
            let key = (device_name.clone(), proc.vrf.clone());
            if let Some(filter) = dirty_filter
                && !filter.contains(&key)
            {
                continue;
            }
            let bucket = candidates.entry(key).or_default();

            for iface in device.model.interfaces.values() {
                let Some(binding) = resolve_isis_interface_binding(&device.model, &iface.name)
                else {
                    continue;
                };
                if binding.process.vrf != proc.vrf || binding.process.tag != proc.tag {
                    continue;
                }
                let Some(eff_level) = binding.effective_level else {
                    continue;
                };

                let seed_metric_l1 = binding.config.metric_l1.unwrap_or(0);
                let seed_metric_l2 = binding.config.metric_l2.unwrap_or(0);

                for addr in &iface.ipv4_addresses {
                    push_local_isis_prefix(
                        bucket,
                        IpPrefix::V4(addr.canonical()),
                        eff_level,
                        seed_metric_l1,
                        seed_metric_l2,
                        &iface.name,
                    );
                }
                for addr in &iface.ipv6_addresses {
                    push_local_isis_prefix(
                        bucket,
                        IpPrefix::V6(addr.canonical()),
                        eff_level,
                        seed_metric_l1,
                        seed_metric_l2,
                        &iface.name,
                    );
                }
            }

            if (proc.redistribute_connected || proc.redistribute_static)
                && let Some(packed_rib) =
                    packed_ribs.get(device_name).and_then(|m| m.get(&proc.vrf))
            {
                seed_redistributed_isis_routes(proc, packed_rib, route_arena, bucket);
            }
        }
    }
}

fn seed_redistributed_isis_routes(
    proc: &IsisProcess,
    packed_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    bucket: &mut Vec<IsisRoute>,
) {
    for entry in packed_rib.iter() {
        let proto = entry.protocol();
        let include = (proc.redistribute_connected && proto == RouteProtocol::Connected)
            || (proc.redistribute_static && proto == RouteProtocol::Static);
        if !include {
            continue;
        }
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            let Some(next_hop) = decode_packed_rib_next_hop(packed_rib, nh) else {
                continue;
            };
            if proc.level.supports_l1() {
                bucket.push(IsisRoute {
                    prefix,
                    level: IsisLevel::Level1,
                    metric: 0,
                    next_hop: next_hop.clone(),
                    locally_originated: true,
                });
            }
            if proc.level.supports_l2() {
                bucket.push(IsisRoute {
                    prefix,
                    level: IsisLevel::Level2,
                    metric: 0,
                    next_hop,
                    locally_originated: true,
                });
            }
        }
    }
}

fn push_local_isis_prefix(
    bucket: &mut Vec<IsisRoute>,
    prefix: IpPrefix,
    eff_level: IsisLevel,
    seed_metric_l1: u32,
    seed_metric_l2: u32,
    iface_name: &str,
) {
    if eff_level.supports_l1() {
        bucket.push(IsisRoute {
            prefix,
            level: IsisLevel::Level1,
            metric: seed_metric_l1,
            next_hop: RibNextHop::Connected {
                interface: iface_name.to_string(),
            },
            locally_originated: true,
        });
    }
    if eff_level.supports_l2() {
        bucket.push(IsisRoute {
            prefix,
            level: IsisLevel::Level2,
            metric: seed_metric_l2,
            next_hop: RibNextHop::Connected {
                interface: iface_name.to_string(),
            },
            locally_originated: true,
        });
    }
}

fn propagate_isis_across_adjacencies(
    adjacencies: &[IsisAdjacency],
    prev_isis: &IsisTables,
    dirty_filter: Option<&FxHashSet<NodeVrfKey>>,
    candidates: &mut BTreeMap<NodeVrfKey, Vec<IsisRoute>>,
) {
    for adj in adjacencies {
        let local_key = (adj.node.clone(), adj.vrf.clone());
        if let Some(filter) = dirty_filter
            && !filter.contains(&local_key)
        {
            continue;
        }
        let remote_key = (adj.remote_node.clone(), adj.vrf.clone());
        let Some(remote_routes) = prev_isis.get(&remote_key) else {
            continue;
        };
        let local_bucket = candidates.entry(local_key).or_default();

        let next_hop = match adj.remote_ip {
            Some(address) => RibNextHop::InterfaceAndIp {
                interface: adj.interface.clone(),
                address,
            },
            None => RibNextHop::Interface {
                interface: adj.interface.clone(),
            },
        };

        for group in remote_routes.values() {
            for r in group {
                // L1 propagation: strictly over L1 adjacencies (same area).
                if adj.level.supports_l1() && r.level == IsisLevel::Level1 {
                    local_bucket.push(IsisRoute {
                        prefix: r.prefix,
                        level: IsisLevel::Level1,
                        metric: r.metric.saturating_add(adj.metric_l1),
                        next_hop: next_hop.clone(),
                        locally_originated: false,
                    });
                }

                // L2 propagation: over L2 adjacencies (backbone transit).
                // L1/L2 routers also advertise their L1 routes into L2 (RFC 1195).
                if adj.level.supports_l2()
                    && matches!(r.level, IsisLevel::Level2 | IsisLevel::Level1)
                {
                    local_bucket.push(IsisRoute {
                        prefix: r.prefix,
                        level: IsisLevel::Level2,
                        metric: r.metric.saturating_add(adj.metric_l2),
                        next_hop: next_hop.clone(),
                        locally_originated: false,
                    });
                }
            }
        }
    }
}

fn rank_isis_candidates(candidates: BTreeMap<NodeVrfKey, Vec<IsisRoute>>) -> IsisTables {
    let mut next_tables = BTreeMap::new();
    for (key, list) in candidates {
        let mut by_prefix_level: BTreeMap<IsisRouteKey, Vec<IsisRoute>> = BTreeMap::new();
        for route in list {
            by_prefix_level
                .entry((route.prefix, route.level))
                .or_default()
                .push(route);
        }
        let mut ranked = BTreeMap::new();
        for (rk, mut group) in by_prefix_level {
            let Some(min_metric) = group.iter().map(|r| r.metric).min() else {
                continue;
            };
            group.retain(|r| r.metric == min_metric);
            group.sort();
            group.dedup();
            ranked.insert(rk, group);
        }
        next_tables.insert(key, ranked);
    }
    next_tables
}

/// Converts non-locally-originated IS-IS routes for `device_name` into [`RibRoute`]s.
pub(crate) fn append_isis_rib_routes(
    device_name: &str,
    isis_tables: &IsisTables,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((node, vrf), routes) in isis_tables
        .range(lower..)
        .take_while(|((n, _), _)| n == device_name)
    {
        debug_assert_eq!(node, device_name);
        let bucket = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for group in routes.values() {
            for r in group {
                if r.locally_originated {
                    continue;
                }
                let protocol = match r.level {
                    IsisLevel::Level1 => RouteProtocol::IsisL1,
                    IsisLevel::Level2 | IsisLevel::Level1_2 => RouteProtocol::IsisL2,
                };
                bucket.push(RibRoute {
                    prefix: r.prefix,
                    protocol,
                    admin_distance: ISIS_ADMIN_DISTANCE,
                    metric: r.metric,
                    next_hop: r.next_hop.clone(),
                    tag: None,
                });
            }
        }
    }
}
