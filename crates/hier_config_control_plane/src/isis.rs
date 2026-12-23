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
use std::ops::{Deref, DerefMut};

use hier_config_ir::bfd::{
    BfdProtocolBinding, BfdTimers, negotiate_bfd_session, resolve_bfd_timers,
};
use hier_config_ir::isis::{
    IsisL2ToL1LeakPolicy, IsisMetricStyle, IsisRedistributeProtocol, IsisRedistributeRule,
};
use hier_config_ir::{
    DEFAULT_ISIS_METRIC, DEFAULT_VRF, IpPrefix, IsisInterfaceConfig, IsisLevel, IsisNetworkType,
    IsisProcess, NeutralConfig, NeutralInterface, RoutePolicyContext, SwitchportMode,
    acl_matches_route_prefix, evaluate_route_policy_with_all_acls, ipv6_acl_matches_route_prefix,
    prefix_list_matches,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::control_plane::decode_packed_rib_next_hop;
use crate::dense_bitset::DenseBitSet;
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
    /// Effective local IS-IS IIH hold-time in seconds (`#1606`).
    #[serde(default)]
    pub hold_time_secs: u32,
    /// Effective local IS-IS DIS election priority (`0..=127`, default `64`, `#1606`).
    #[serde(default)]
    pub priority: u8,
    /// `true` when the local interface is elected DIS on a broadcast LAN segment (`#1606`).
    #[serde(default)]
    pub is_dis: bool,
}

/// Default ISO 10589 DIS priority on broadcast IS-IS interfaces.
pub const DEFAULT_ISIS_PRIORITY: u8 = 64;

const fn select_level_opt<T: Copy>(level: IsisLevel, l1: Option<T>, l2: Option<T>) -> Option<T> {
    if level.supports_l2() {
        if l2.is_some() { l2 } else { l1 }
    } else if l1.is_some() {
        l1
    } else {
        l2
    }
}

/// Returns the effective DIS election priority (`0..=127`, default `64`) for `cfg` at `level`.
#[must_use]
pub fn effective_isis_priority(cfg: &IsisInterfaceConfig, level: IsisLevel) -> u8 {
    select_level_opt(level, cfg.priority_l1, cfg.priority_l2).unwrap_or(DEFAULT_ISIS_PRIORITY)
}

/// Computes the effective IS-IS hold-time in seconds (`#1606`):
/// `explicit hold-time -> hello-interval * 3 -> default_dis (9/10) if DIS on broadcast -> default_non_dis (27/30)`.
#[must_use]
pub fn compute_isis_hold_time_secs(
    cfg: &IsisInterfaceConfig,
    level: IsisLevel,
    network_type: IsisNetworkType,
    is_dis: bool,
) -> u32 {
    if let Some(hold) = select_level_opt(level, cfg.hold_time_l1_secs, cfg.hold_time_l2_secs) {
        return hold;
    }
    if let Some(hello) = select_level_opt(
        level,
        cfg.hello_interval_l1_secs,
        cfg.hello_interval_l2_secs,
    ) {
        return hello.saturating_mul(3);
    }
    if is_dis && network_type == IsisNetworkType::Broadcast {
        cfg.default_dis_hold_time_secs.unwrap_or(10)
    } else {
        cfg.default_non_dis_hold_time_secs.unwrap_or(30)
    }
}

pub(crate) fn resolve_protocol_bfd_endpoint<'a>(
    config: &'a NeutralConfig,
    iface: &'a NeutralInterface,
    proto_bfd: Option<&'a hier_config_ir::bfd::InterfaceBfdConfig>,
) -> (BfdTimers, Option<&'a str>) {
    let iface_bfd = iface.bfd().filter(|b| b.enabled);
    let proto_prof = proto_bfd
        .and_then(|pb| pb.profile.as_deref())
        .and_then(|p| config.routing.bfd_profiles.get(p));
    let iface_prof = iface_bfd
        .and_then(|ib| ib.profile.as_deref())
        .and_then(|p| config.routing.bfd_profiles.get(p));
    let explicit_timers = proto_bfd
        .and_then(|pb| pb.timers)
        .or_else(|| proto_prof.map(|p| p.timers))
        .or_else(|| iface_bfd.and_then(|ib| ib.timers));
    let timers = resolve_bfd_timers(explicit_timers, iface_prof);
    let auth_key = proto_prof
        .and_then(|pr| pr.authentication_key.as_deref())
        .or_else(|| iface_prof.and_then(|pr| pr.authentication_key.as_deref()));
    (timers, auth_key)
}

/// Resolves the active IS-IS BFD timers and optional profile authentication key for `binding`
/// when IS-IS BFD is enabled (`#1607`, `#9736`).
#[must_use]
pub fn resolve_isis_bfd_endpoint<'a>(
    config: &'a NeutralConfig,
    binding: &IsisInterfaceBinding<'a>,
) -> Option<(BfdTimers, Option<&'a str>)> {
    let isis_bfd = binding.config.bfd.as_ref().filter(|b| b.enabled)?;
    Some(resolve_protocol_bfd_endpoint(
        config,
        binding.interface,
        Some(isis_bfd),
    ))
}

/// Returns `(bfd_enabled, bfd_compatible)` for an IS-IS interface pair (`#1607`, `#9736`).
#[must_use]
pub fn evaluate_isis_bfd_compatibility(
    local_cfg: &NeutralConfig,
    local: &IsisInterfaceBinding<'_>,
    remote_cfg: Option<&NeutralConfig>,
    remote: Option<&IsisInterfaceBinding<'_>>,
) -> (bool, bool) {
    let local_bfd = resolve_isis_bfd_endpoint(local_cfg, local);
    let remote_bfd = remote_cfg
        .zip(remote)
        .and_then(|(rc, rb)| resolve_isis_bfd_endpoint(rc, rb));
    match (local_bfd, remote_bfd) {
        (None, None) => (false, true),
        (Some((t1, a1)), Some((t2, a2))) => {
            let ok = negotiate_bfd_session(
                t1,
                BfdProtocolBinding::Isis,
                a1,
                t2,
                BfdProtocolBinding::Isis,
                a2,
            )
            .is_ok();
            (true, ok)
        }
        (Some(_), None) | (None, Some(_)) => (true, false),
    }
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
    if !iface.is_enabled() || iface.bundle_id.is_some() {
        return None;
    }
    if matches!(
        iface.switchport_mode(),
        Some(SwitchportMode::Access | SwitchportMode::Trunk)
    ) {
        return None;
    }
    let iface_cfg = iface.isis()?;
    let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);

    let process = config
        .routing
        .isis_processes
        .iter()
        .find(|p| p.vrf == vrf && p.matches_interface_tag(iface_cfg.process_tag.as_deref()))
        .or_else(|| {
            // Fall back to the sole IS-IS process in the same VRF when interface tag is omitted.
            if iface_cfg.process_tag.as_deref().is_none_or(str::is_empty) {
                let mut same_vrf = config
                    .routing
                    .isis_processes
                    .iter()
                    .filter(|p| p.vrf == vrf);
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
    let metric_l1 = process
        .metric_style
        .clamp_interface_metric(iface_cfg.metric_l1.unwrap_or(DEFAULT_ISIS_METRIC));
    let metric_l2 = process
        .metric_style
        .clamp_interface_metric(iface_cfg.metric_l2.unwrap_or(DEFAULT_ISIS_METRIC));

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
    let mut try_add_link =
        |n1: &str, i1: &str, ip1: Option<IpAddr>, n2: &str, i2: &str, ip2: Option<IpAddr>| {
            let pair_key = (
                n1.to_string(),
                i1.to_string(),
                n2.to_string(),
                i2.to_string(),
            );
            if seen_pairs.insert(pair_key)
                && let Some(adj) = evaluate_isis_link(snapshot, n1, i1, ip1, n2, i2, ip2)
            {
                adjacencies.push(adj);
            }
        };

    for edge in topology.layer3.edges() {
        try_add_link(
            &edge.node1.node,
            &edge.node1.interface,
            Some(edge.ip1),
            &edge.node2.node,
            &edge.node2.interface,
            Some(edge.ip2),
        );
    }

    if let Some(layer1) = &topology.layer1 {
        for l1_edge in layer1.edges() {
            for (a, b) in [
                (&l1_edge.node1, &l1_edge.node2),
                (&l1_edge.node2, &l1_edge.node1),
            ] {
                let ip1 = primary_interface_ip(snapshot, &a.node, &a.interface);
                let ip2 = primary_interface_ip(snapshot, &b.node, &b.interface);
                try_add_link(&a.node, &a.interface, ip1, &b.node, &b.interface, ip2);
            }
        }
    }

    assign_isis_dis_and_hold_times(snapshot, &mut adjacencies);
    adjacencies.sort();
    adjacencies.dedup();
    adjacencies
}

fn assign_isis_dis_and_hold_times(snapshot: &NetworkSnapshot, adjacencies: &mut [IsisAdjacency]) {
    // Group broadcast endpoints into connected LAN segments and elect DIS per segment by
    // highest `(priority, system_id, interface)`.
    let mut bcast_adj: BTreeMap<(String, String), BTreeSet<(String, String)>> = BTreeMap::new();
    let mut endpoint_meta: BTreeMap<(String, String), (u8, String)> = BTreeMap::new();

    for adj in adjacencies.iter() {
        if adj.network_type != IsisNetworkType::Broadcast {
            continue;
        }
        let ep1 = (adj.node.clone(), adj.interface.clone());
        let ep2 = (adj.remote_node.clone(), adj.remote_interface.clone());
        bcast_adj
            .entry(ep1.clone())
            .or_default()
            .insert(ep2.clone());
        bcast_adj.entry(ep2).or_default().insert(ep1.clone());
        endpoint_meta
            .entry(ep1)
            .or_insert_with(|| (adj.priority, adj.system_id.clone()));
    }

    let mut dis_endpoints: BTreeSet<(String, String)> = BTreeSet::new();
    let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
    for start in bcast_adj.keys() {
        if !visited.insert(start.clone()) {
            continue;
        }
        let mut comp = vec![start.clone()];
        let mut idx = 0;
        while idx < comp.len() {
            let cur = comp[idx].clone();
            idx += 1;
            if let Some(nbrs) = bcast_adj.get(&cur) {
                for nbr in nbrs {
                    if visited.insert(nbr.clone()) {
                        comp.push(nbr.clone());
                    }
                }
            }
        }
        if let Some(winner) = comp.into_iter().max_by(|a, b| {
            let (pa, sa) = endpoint_meta
                .get(a)
                .map_or((DEFAULT_ISIS_PRIORITY, ""), |(p, s)| (*p, s.as_str()));
            let (pb, sb) = endpoint_meta
                .get(b)
                .map_or((DEFAULT_ISIS_PRIORITY, ""), |(p, s)| (*p, s.as_str()));
            (pa, sa, a.1.as_str(), a.0.as_str()).cmp(&(pb, sb, b.1.as_str(), b.0.as_str()))
        }) {
            dis_endpoints.insert(winner);
        }
    }

    for adj in adjacencies.iter_mut() {
        let is_dis = adj.network_type == IsisNetworkType::Broadcast
            && dis_endpoints.contains(&(adj.node.clone(), adj.interface.clone()));
        adj.is_dis = is_dis;
        if let Some(dev) = snapshot.devices().get(&adj.node)
            && let Some(binding) = resolve_isis_interface_binding(&dev.neutral, &adj.interface)
        {
            adj.hold_time_secs =
                compute_isis_hold_time_secs(binding.config, adj.level, adj.network_type, is_dis);
        }
    }
}

fn primary_interface_ip(
    snapshot: &NetworkSnapshot,
    node: &str,
    iface_name: &str,
) -> Option<IpAddr> {
    let iface = snapshot
        .devices()
        .get(node)?
        .neutral
        .interfaces
        .get(iface_name)?;
    iface
        .ipv4_addresses()
        .first()
        .map(|p| IpAddr::V4(p.addr()))
        .or_else(|| iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())))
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
    let b1 = resolve_isis_interface_binding(&dev1.neutral, iface1)?;
    let b2 = resolve_isis_interface_binding(&dev2.neutral, iface2)?;

    if b1.vrf != b2.vrf
        || b1.passive
        || b2.passive
        || b1.network_type != b2.network_type
        || b1.config.authentication_key != b2.config.authentication_key
    {
        return None;
    }
    let net1 = b1.process.net_address.as_ref()?;
    let net2 = b2.process.net_address.as_ref()?;
    if net1.system_id == net2.system_id {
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

    if !hier_config_ir::is_loopback_interface_name(iface1)
        && !hier_config_ir::is_loopback_interface_name(iface2)
        && hier_config_ir::effective_mtu(dev1, iface1).mtu
            != hier_config_ir::effective_mtu(dev2, iface2).mtu
    {
        return None;
    }

    let (_bfd_enabled, bfd_ok) =
        evaluate_isis_bfd_compatibility(&dev1.neutral, &b1, Some(&dev2.neutral), Some(&b2));
    if !bfd_ok {
        return None;
    }

    let priority = effective_isis_priority(b1.config, adj_level);
    let hold_time_secs = compute_isis_hold_time_secs(b1.config, adj_level, b1.network_type, false);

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
        hold_time_secs,
        priority,
        is_dis: false,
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

pub(crate) type IsisRouteMap = BTreeMap<NodeVrfKey, BTreeMap<IsisRouteKey, Vec<IsisRoute>>>;

#[derive(Debug, Clone)]
struct IsisOrdinalEdge {
    adj_idx: usize,
    local_ord: usize,
    remote_ord: usize,
    remote_area_ord: u32,
    vrf_name_ord: u32,
    local_style: IsisMetricStyle,
    multi_proc_in_vrf: bool,
}

#[derive(Debug)]
struct IsisOrdinalIndex {
    vrf_keys: Vec<NodeVrfKey>,
    vrf_by_node: FxHashMap<String, FxHashMap<String, usize>>,
    area_ords_by_vrf: Vec<Box<[u32]>>,
    vrf_name_ord_by_vrf: Vec<u32>,
    has_redist: DenseBitSet,
    adj_edges: Vec<IsisOrdinalEdge>,
    incoming_by_remote: Vec<Box<[usize]>>,
}

fn intern_str_ord(map: &mut FxHashMap<String, u32>, s: &str) -> u32 {
    if let Some(&id) = map.get(s) {
        return id;
    }
    let id = u32::try_from(map.len()).expect("IS-IS ordinal overflow");
    map.insert(s.to_owned(), id);
    id
}

fn collect_isis_vrf_metadata(
    snapshot: &NetworkSnapshot,
    vrf_keys: &[NodeVrfKey],
    area_intern: &mut FxHashMap<String, u32>,
    vrf_name_intern: &mut FxHashMap<String, u32>,
) -> (Vec<Box<[u32]>>, Vec<u32>, DenseBitSet) {
    let num_vrfs = vrf_keys.len();
    let mut area_ords_by_vrf = Vec::with_capacity(num_vrfs);
    let mut vrf_name_ord_by_vrf = Vec::with_capacity(num_vrfs);
    let mut has_redist = DenseBitSet::new(num_vrfs);

    for (ord, (node, vrf)) in vrf_keys.iter().enumerate() {
        vrf_name_ord_by_vrf.push(intern_str_ord(vrf_name_intern, vrf));
        let mut areas: Vec<u32> = Vec::new();
        if let Some(dev) = snapshot.devices().get(node) {
            for proc in &dev.neutral.routing.isis_processes {
                if proc.vrf != *vrf {
                    continue;
                }
                if proc.net_address.is_some() && proc.has_redistribution() {
                    has_redist.insert(ord);
                }
                if let Some(area_id) = proc.area_id() {
                    areas.push(intern_str_ord(area_intern, area_id));
                }
            }
        }
        areas.sort_unstable();
        areas.dedup();
        area_ords_by_vrf.push(areas.into_boxed_slice());
    }
    (area_ords_by_vrf, vrf_name_ord_by_vrf, has_redist)
}

fn build_isis_adj_edges(
    snapshot: &NetworkSnapshot,
    adjacencies: &[IsisAdjacency],
    num_vrfs: usize,
    vrf_by_node: &FxHashMap<String, FxHashMap<String, usize>>,
    area_intern: &mut FxHashMap<String, u32>,
    vrf_name_intern: &mut FxHashMap<String, u32>,
) -> (Vec<IsisOrdinalEdge>, Vec<Box<[usize]>>) {
    let mut incoming_lists: Vec<Vec<usize>> = vec![Vec::new(); num_vrfs];
    let mut adj_edges = Vec::with_capacity(adjacencies.len());
    for (adj_idx, adj) in adjacencies.iter().enumerate() {
        let Some(&local_ord) = vrf_by_node.get(&adj.node).and_then(|m| m.get(&adj.vrf)) else {
            continue;
        };
        let Some(&remote_ord) = vrf_by_node
            .get(&adj.remote_node)
            .and_then(|m| m.get(&adj.vrf))
        else {
            continue;
        };
        let remote_area_ord = intern_str_ord(area_intern, &adj.remote_area_id);
        let vrf_name_ord = intern_str_ord(vrf_name_intern, &adj.vrf);
        let local_style = snapshot
            .devices()
            .get(&adj.node)
            .and_then(|d| resolve_isis_interface_binding(&d.neutral, &adj.interface))
            .map_or(IsisMetricStyle::Wide, |b| b.process.metric_style);
        let multi_proc_in_vrf = snapshot.devices().get(&adj.remote_node).is_some_and(|d| {
            d.neutral
                .routing
                .isis_processes
                .iter()
                .filter(|p| p.vrf == adj.vrf)
                .count()
                > 1
        });
        incoming_lists[remote_ord].push(local_ord);
        adj_edges.push(IsisOrdinalEdge {
            adj_idx,
            local_ord,
            remote_ord,
            remote_area_ord,
            vrf_name_ord,
            local_style,
            multi_proc_in_vrf,
        });
    }

    let incoming_by_remote = incoming_lists
        .into_iter()
        .map(|mut v| {
            v.sort_unstable();
            v.dedup();
            v.into_boxed_slice()
        })
        .collect();
    (adj_edges, incoming_by_remote)
}

impl IsisOrdinalIndex {
    fn build(snapshot: &NetworkSnapshot, adjacencies: &[IsisAdjacency]) -> Self {
        let mut vrf_keys: Vec<NodeVrfKey> = Vec::new();
        let mut vrf_by_node: FxHashMap<String, FxHashMap<String, usize>> = FxHashMap::default();
        let mut area_intern: FxHashMap<String, u32> = FxHashMap::default();
        let mut vrf_name_intern: FxHashMap<String, u32> = FxHashMap::default();

        let mut intern_vrf = |node: &str, vrf: &str| -> usize {
            if let Some(&ord) = vrf_by_node.get(node).and_then(|m| m.get(vrf)) {
                return ord;
            }
            let ord = vrf_keys.len();
            vrf_keys.push((node.to_owned(), vrf.to_owned()));
            vrf_by_node
                .entry(node.to_owned())
                .or_default()
                .insert(vrf.to_owned(), ord);
            ord
        };

        for (device_name, device) in snapshot.devices() {
            for proc in &device.neutral.routing.isis_processes {
                if proc.net_address.is_some() {
                    intern_vrf(device_name, &proc.vrf);
                }
            }
        }
        for adj in adjacencies {
            intern_vrf(&adj.node, &adj.vrf);
            intern_vrf(&adj.remote_node, &adj.vrf);
        }

        let num_vrfs = vrf_keys.len();
        let (area_ords_by_vrf, vrf_name_ord_by_vrf, has_redist) =
            collect_isis_vrf_metadata(snapshot, &vrf_keys, &mut area_intern, &mut vrf_name_intern);
        let (adj_edges, incoming_by_remote) = build_isis_adj_edges(
            snapshot,
            adjacencies,
            num_vrfs,
            &vrf_by_node,
            &mut area_intern,
            &mut vrf_name_intern,
        );

        Self {
            vrf_keys,
            vrf_by_node,
            area_ords_by_vrf,
            vrf_name_ord_by_vrf,
            has_redist,
            adj_edges,
            incoming_by_remote,
        }
    }

    fn vrf_ord(&self, node: &str, vrf: &str) -> Option<usize> {
        self.vrf_by_node.get(node)?.get(vrf).copied()
    }

    const fn num_vrfs(&self) -> usize {
        self.vrf_keys.len()
    }
}

/// Ordinal-indexed IS-IS routing tables with per-VRF incremental `native_l1` tracking.
///
/// Derefs to the canonical `BTreeMap<(node, vrf), BTreeMap<(prefix, level), Vec<IsisRoute>>>`
/// view so callers read converged routes without API changes while `step_isis_tables_dirty`
/// avoids full-network `native_l1` rebuilds and per-iteration `String` cloning.
#[derive(Debug, Default)]
pub(crate) struct IsisTables {
    routes: IsisRouteMap,
    ordinal_index: Option<IsisOrdinalIndex>,
    native_l1_by_vrf: Vec<FxHashSet<IpPrefix>>,
    native_l1_counts: FxHashMap<(u32, u32), FxHashMap<IpPrefix, u32>>,
}

impl Deref for IsisTables {
    type Target = IsisRouteMap;

    fn deref(&self) -> &Self::Target {
        &self.routes
    }
}

impl DerefMut for IsisTables {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // Direct external mutation invalidates cached ordinal/native_l1 state so the next
        // `step_isis_tables_dirty` resyncs cleanly.
        self.ordinal_index = None;
        &mut self.routes
    }
}

impl IsisTables {
    fn sync_all_native_l1(&mut self, idx: &IsisOrdinalIndex) {
        self.native_l1_by_vrf = vec![FxHashSet::default(); idx.num_vrfs()];
        self.native_l1_counts.clear();
        for (ord, key) in idx.vrf_keys.iter().enumerate() {
            let Some(vrf_routes) = self.routes.get(key) else {
                continue;
            };
            let native = extract_vrf_native_l1(vrf_routes);
            if !native.is_empty() {
                let vrf_name_ord = idx.vrf_name_ord_by_vrf[ord];
                for &area_ord in &idx.area_ords_by_vrf[ord] {
                    let counts = self
                        .native_l1_counts
                        .entry((area_ord, vrf_name_ord))
                        .or_default();
                    for &pfx in &native {
                        *counts.entry(pfx).or_insert(0) += 1;
                    }
                }
                self.native_l1_by_vrf[ord] = native;
            }
        }
    }

    fn update_native_l1_for_vrf(&mut self, idx: &IsisOrdinalIndex, ord: usize) {
        let new_native = self
            .routes
            .get(&idx.vrf_keys[ord])
            .map_or_else(FxHashSet::default, extract_vrf_native_l1);
        let old_native = std::mem::replace(&mut self.native_l1_by_vrf[ord], new_native);
        let new_ref = &self.native_l1_by_vrf[ord];
        if old_native == *new_ref {
            return;
        }
        let vrf_name_ord = idx.vrf_name_ord_by_vrf[ord];
        for &area_ord in &idx.area_ords_by_vrf[ord] {
            let key = (area_ord, vrf_name_ord);
            for &pfx in old_native.difference(new_ref) {
                if let Some(counts) = self.native_l1_counts.get_mut(&key)
                    && let Some(c) = counts.get_mut(&pfx)
                {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        counts.remove(&pfx);
                    }
                }
            }
            for &pfx in new_ref.difference(&old_native) {
                *self
                    .native_l1_counts
                    .entry(key)
                    .or_default()
                    .entry(pfx)
                    .or_insert(0) += 1;
            }
        }
    }
}

fn extract_vrf_native_l1(
    vrf_routes: &BTreeMap<IsisRouteKey, Vec<IsisRoute>>,
) -> FxHashSet<IpPrefix> {
    let mut native = FxHashSet::default();
    for ((prefix, level), group) in vrf_routes {
        if *level == IsisLevel::Level1
            && group
                .iter()
                .any(|r| r.locally_originated || r.next_hop == RibNextHop::Discard)
        {
            native.insert(*prefix);
        }
    }
    native
}

#[derive(Debug, Clone)]
enum IsisCandidateNextHop<'a> {
    Connected(&'a str),
    Interface(&'a str),
    InterfaceAndIp(&'a str, IpAddr),
    Owned(RibNextHop),
}

impl IsisCandidateNextHop<'_> {
    fn into_rib_next_hop(self) -> RibNextHop {
        match self {
            Self::Connected(interface) => RibNextHop::Connected {
                interface: interface.to_owned(),
            },
            Self::Interface(interface) => RibNextHop::Interface {
                interface: interface.to_owned(),
            },
            Self::InterfaceAndIp(interface, address) => RibNextHop::InterfaceAndIp {
                interface: interface.to_owned(),
                address,
            },
            Self::Owned(nh) => nh,
        }
    }
}

#[derive(Debug, Clone)]
struct IsisCandidate<'a> {
    prefix: IpPrefix,
    level: IsisLevel,
    metric: u32,
    next_hop: IsisCandidateNextHop<'a>,
    locally_originated: bool,
}

fn is_native_l1_prefix(
    native_l1_counts: &FxHashMap<(u32, u32), FxHashMap<IpPrefix, u32>>,
    area_ord: u32,
    vrf_name_ord: u32,
    prefix: IpPrefix,
) -> bool {
    native_l1_counts
        .get(&(area_ord, vrf_name_ord))
        .and_then(|m| m.get(&prefix))
        .is_some_and(|&c| c > 0)
}

fn compute_dirty_isis_bits(
    iter: usize,
    idx: &IsisOrdinalIndex,
    prev_dirty_rib_vrfs: &FxHashSet<NodeVrfKey>,
    prev_dirty_isis_vrfs: &FxHashSet<NodeVrfKey>,
) -> DenseBitSet {
    let num_vrfs = idx.num_vrfs();
    if iter == 1 {
        return DenseBitSet::with_all_set(num_vrfs);
    }
    let mut bits = DenseBitSet::new(num_vrfs);
    for (node, vrf) in prev_dirty_rib_vrfs {
        if let Some(ord) = idx.vrf_ord(node, vrf)
            && idx.has_redist.contains(ord)
        {
            bits.insert(ord);
        }
    }
    for (node, vrf) in prev_dirty_isis_vrfs {
        if let Some(remote_ord) = idx.vrf_ord(node, vrf) {
            for &local_ord in &idx.incoming_by_remote[remote_ord] {
                bits.insert(local_ord);
            }
        }
    }
    bits
}

fn apply_isis_full_replace(
    snapshot: &NetworkSnapshot,
    idx: &IsisOrdinalIndex,
    dirty_bits: &DenseBitSet,
    has_bucket: &DenseBitSet,
    candidates: &mut [Vec<IsisCandidate<'_>>],
    isis_tables: &mut IsisTables,
) -> FxHashSet<NodeVrfKey> {
    let mut next_routes: IsisRouteMap = BTreeMap::new();
    for ord in dirty_bits.iter() {
        if !has_bucket.contains(ord) {
            continue;
        }
        let list = std::mem::take(&mut candidates[ord]);
        let mut ranked = rank_single_isis_bucket(list);
        let (node, vrf) = &idx.vrf_keys[ord];
        apply_isis_summaries_for_vrf(snapshot, node, vrf, &mut ranked);
        next_routes.insert(idx.vrf_keys[ord].clone(), ranked);
    }
    let changed = crate::eigrp_rip::diff_replace_full(&mut isis_tables.routes, next_routes);
    isis_tables.sync_all_native_l1(idx);
    changed
}

fn apply_isis_dirty_replace(
    snapshot: &NetworkSnapshot,
    idx: &IsisOrdinalIndex,
    dirty_bits: &DenseBitSet,
    has_bucket: &DenseBitSet,
    candidates: &mut [Vec<IsisCandidate<'_>>],
    isis_tables: &mut IsisTables,
) -> FxHashSet<NodeVrfKey> {
    let mut changed = FxHashSet::default();
    for ord in dirty_bits.iter() {
        let key = &idx.vrf_keys[ord];
        let next_entry = if has_bucket.contains(ord) {
            let list = std::mem::take(&mut candidates[ord]);
            let mut ranked = rank_single_isis_bucket(list);
            apply_isis_summaries_for_vrf(snapshot, &key.0, &key.1, &mut ranked);
            Some(ranked)
        } else {
            None
        };
        if isis_tables.routes.get(key) != next_entry.as_ref() {
            changed.insert(key.clone());
            if let Some(val) = next_entry {
                isis_tables.routes.insert(key.clone(), val);
            } else {
                isis_tables.routes.remove(key);
            }
            isis_tables.update_native_l1_for_vrf(idx, ord);
        }
    }
    changed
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
    if iter == 1 || isis_tables.ordinal_index.is_none() {
        let idx = IsisOrdinalIndex::build(snapshot, adjacencies);
        isis_tables.sync_all_native_l1(&idx);
        isis_tables.ordinal_index = Some(idx);
    }

    let idx = isis_tables
        .ordinal_index
        .take()
        .expect("ordinal_index initialized above");
    let dirty_bits = compute_dirty_isis_bits(iter, &idx, prev_dirty_rib_vrfs, prev_dirty_isis_vrfs);

    if dirty_bits.is_empty() {
        isis_tables.ordinal_index = Some(idx);
        return FxHashSet::default();
    }

    let num_vrfs = idx.num_vrfs();
    let mut candidates: Vec<Vec<IsisCandidate<'_>>> = (0..num_vrfs).map(|_| Vec::new()).collect();
    let mut has_bucket = DenseBitSet::new(num_vrfs);

    seed_local_isis_candidates(
        snapshot,
        packed_ribs,
        route_arena,
        &idx,
        &dirty_bits,
        &mut has_bucket,
        &mut candidates,
    );
    propagate_isis_across_adjacencies(
        snapshot,
        adjacencies,
        &isis_tables.routes,
        &isis_tables.native_l1_counts,
        &idx,
        &dirty_bits,
        &mut has_bucket,
        &mut candidates,
    );

    let changed = if iter == 1 {
        apply_isis_full_replace(
            snapshot,
            &idx,
            &dirty_bits,
            &has_bucket,
            &mut candidates,
            isis_tables,
        )
    } else {
        apply_isis_dirty_replace(
            snapshot,
            &idx,
            &dirty_bits,
            &has_bucket,
            &mut candidates,
            isis_tables,
        )
    };

    isis_tables.ordinal_index = Some(idx);
    changed
}

fn seed_local_isis_candidates<'a>(
    snapshot: &'a NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    idx: &IsisOrdinalIndex,
    dirty_bits: &DenseBitSet,
    has_bucket: &mut DenseBitSet,
    candidates: &mut [Vec<IsisCandidate<'a>>],
) {
    for ord in dirty_bits.iter() {
        let (device_name, vrf) = &idx.vrf_keys[ord];
        let Some(device) = snapshot.devices().get(device_name) else {
            continue;
        };
        let bucket = &mut candidates[ord];

        for proc in &device.neutral.routing.isis_processes {
            if proc.net_address.is_none() || proc.vrf != *vrf {
                continue;
            }
            has_bucket.insert(ord);

            for iface in device.neutral.interfaces.values() {
                let Some(binding) = resolve_isis_interface_binding(&device.neutral, &iface.name)
                else {
                    continue;
                };
                if binding.process.vrf != proc.vrf || binding.process.tag != proc.tag {
                    continue;
                }
                let Some(eff_level) = binding.effective_level else {
                    continue;
                };

                let seed_metric_l1 = binding
                    .config
                    .metric_l1
                    .map_or(0, |m| proc.metric_style.clamp_interface_metric(m));
                let seed_metric_l2 = binding
                    .config
                    .metric_l2
                    .map_or(0, |m| proc.metric_style.clamp_interface_metric(m));

                let connected_nh = IsisCandidateNextHop::Connected(iface.name.as_str());
                for prefix in iface
                    .ipv4_addresses()
                    .iter()
                    .map(|a| IpPrefix::V4(a.canonical()))
                    .chain(
                        iface
                            .ipv6_addresses()
                            .iter()
                            .map(|a| IpPrefix::V6(a.canonical())),
                    )
                {
                    push_local_isis_for_levels(
                        bucket,
                        prefix,
                        eff_level,
                        seed_metric_l1,
                        seed_metric_l2,
                        &connected_nh,
                    );
                }
            }

            if proc.has_redistribution()
                && let Some(packed_rib) =
                    packed_ribs.get(device_name).and_then(|m| m.get(&proc.vrf))
            {
                seed_redistributed_isis_routes(
                    proc,
                    &device.neutral,
                    packed_rib,
                    route_arena,
                    bucket,
                );
            }
        }
    }
}

const fn matches_redist_rib_protocol(
    rule_proto: IsisRedistributeProtocol,
    rib_proto: RouteProtocol,
) -> bool {
    match rule_proto {
        IsisRedistributeProtocol::Connected => matches!(rib_proto, RouteProtocol::Connected),
        IsisRedistributeProtocol::Static => matches!(rib_proto, RouteProtocol::Static),
        IsisRedistributeProtocol::Bgp => {
            matches!(rib_proto, RouteProtocol::Ebgp | RouteProtocol::Ibgp)
        }
        IsisRedistributeProtocol::Ospf => matches!(
            rib_proto,
            RouteProtocol::Ospf
                | RouteProtocol::OspfInterArea
                | RouteProtocol::OspfE1
                | RouteProtocol::OspfE2
        ),
        IsisRedistributeProtocol::Isis => false,
    }
}

const fn legacy_redist_matches(proc: &IsisProcess, proto: RouteProtocol) -> bool {
    match proto {
        RouteProtocol::Connected => proc.redistribute_connected,
        RouteProtocol::Static => proc.redistribute_static,
        RouteProtocol::Ebgp | RouteProtocol::Ibgp => proc.redistribute_bgp,
        RouteProtocol::Ospf
        | RouteProtocol::OspfInterArea
        | RouteProtocol::OspfE1
        | RouteProtocol::OspfE2 => proc.redistribute_ospf,
        _ => false,
    }
}

fn eval_isis_route_map(
    model: &NeutralConfig,
    route_map_name: &str,
    prefix: IpPrefix,
    initial_metric: u32,
) -> Option<u32> {
    let policy = model.policy.route_policies.get(route_map_name)?;
    let mut ctx = RoutePolicyContext::new(prefix);
    ctx.metric = initial_metric;
    let permitted = evaluate_route_policy_with_all_acls(
        policy,
        &mut ctx,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
        model.ipv6_acls_or_empty(),
    );
    permitted.then_some(ctx.metric)
}

fn push_local_isis_for_levels<'a>(
    bucket: &mut Vec<IsisCandidate<'a>>,
    prefix: IpPrefix,
    target_level: IsisLevel,
    metric_l1: u32,
    metric_l2: u32,
    next_hop: &IsisCandidateNextHop<'a>,
) {
    for (lvl, active, metric) in [
        (IsisLevel::Level1, target_level.supports_l1(), metric_l1),
        (IsisLevel::Level2, target_level.supports_l2(), metric_l2),
    ] {
        if active {
            bucket.push(IsisCandidate {
                prefix,
                level: lvl,
                metric,
                next_hop: next_hop.clone(),
                locally_originated: true,
            });
        }
    }
}

fn seed_redistributed_isis_routes(
    proc: &IsisProcess,
    model: &NeutralConfig,
    packed_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    bucket: &mut Vec<IsisCandidate<'_>>,
) {
    for entry in packed_rib.iter() {
        let proto = entry.protocol();
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };

        let matching_rules: Vec<&IsisRedistributeRule> = proc
            .redistributions
            .iter()
            .filter(|r| {
                matches_redist_rib_protocol(r.protocol, proto)
                    && r.address_family.matches_prefix(prefix)
            })
            .collect();

        let mut push_nhs = |level: IsisLevel, metric: u32| {
            for &nh in nhs {
                if let Some(next_hop) = decode_packed_rib_next_hop(packed_rib, nh) {
                    let cand_nh = IsisCandidateNextHop::Owned(next_hop);
                    push_local_isis_for_levels(bucket, prefix, level, metric, metric, &cand_nh);
                }
            }
        };

        if !matching_rules.is_empty() {
            for rule in matching_rules {
                let Some(eff_level) = proc.level.intersect(rule.level) else {
                    continue;
                };
                let seed = rule.metric.unwrap_or(0);
                let final_metric = match rule.route_map.as_deref() {
                    Some(rm) => {
                        let Some(m) = eval_isis_route_map(model, rm, prefix, seed) else {
                            continue;
                        };
                        proc.metric_style.clamp_interface_metric(m)
                    }
                    None => proc.metric_style.clamp_interface_metric(seed),
                };
                push_nhs(eff_level, final_metric);
            }
            continue;
        }

        if legacy_redist_matches(proc, proto) {
            push_nhs(proc.level, 0);
        }
    }
}

fn ip_prefix_contains(supernet: IpPrefix, subnet: IpPrefix) -> bool {
    match (supernet, subnet) {
        (IpPrefix::V4(sup), IpPrefix::V4(sub)) => {
            let len = sup.prefix_len();
            len <= sub.prefix_len()
                && (len == 0
                    || (u32::from(sup.addr()) & (!0u32 << (32 - len)))
                        == (u32::from(sub.addr()) & (!0u32 << (32 - len))))
        }
        (IpPrefix::V6(sup), IpPrefix::V6(sub)) => {
            let len = sup.prefix_len();
            len <= sub.prefix_len()
                && (len == 0
                    || (u128::from(sup.addr()) & (!0u128 << (128 - len)))
                        == (u128::from(sub.addr()) & (!0u128 << (128 - len))))
        }
        _ => false,
    }
}

fn is_suppressed_by_summary(proc: &IsisProcess, prefix: IpPrefix, out_level: IsisLevel) -> bool {
    proc.summary_addresses.iter().any(|s| {
        let level_ok = match out_level {
            IsisLevel::Level1 => s.level.supports_l1(),
            IsisLevel::Level2 => s.level.supports_l2(),
            IsisLevel::Level1_2 => true,
        };
        level_ok && s.prefix != prefix && ip_prefix_contains(s.prefix, prefix)
    })
}

fn apply_isis_summaries_for_vrf(
    snapshot: &NetworkSnapshot,
    node: &str,
    vrf: &str,
    routes: &mut BTreeMap<IsisRouteKey, Vec<IsisRoute>>,
) {
    let Some(dev) = snapshot.devices().get(node) else {
        return;
    };
    let mut to_insert: Vec<(IsisRouteKey, IsisRoute)> = Vec::new();
    for proc in &dev.neutral.routing.isis_processes {
        if proc.vrf != vrf || proc.summary_addresses.is_empty() {
            continue;
        }
        for summary in &proc.summary_addresses {
            let min_metric = routes
                .values()
                .flatten()
                .filter(|r| {
                    r.next_hop != RibNextHop::Discard
                        && ip_prefix_contains(summary.prefix, r.prefix)
                        && (summary.level.supports_l2() || r.level == IsisLevel::Level1)
                })
                .map(|r| r.metric)
                .min();
            let Some(metric) = min_metric else {
                continue;
            };
            for lvl in [IsisLevel::Level1, IsisLevel::Level2] {
                let level_active = match lvl {
                    IsisLevel::Level1 => summary.level.supports_l1() && proc.level.supports_l1(),
                    IsisLevel::Level2 => summary.level.supports_l2() && proc.level.supports_l2(),
                    IsisLevel::Level1_2 => false,
                };
                if level_active {
                    to_insert.push((
                        (summary.prefix, lvl),
                        IsisRoute {
                            prefix: summary.prefix,
                            level: lvl,
                            metric,
                            next_hop: RibNextHop::Discard,
                            locally_originated: false,
                        },
                    ));
                }
            }
        }
    }
    for (rk, summary_route) in to_insert {
        let entry = routes.entry(rk).or_default();
        if !entry.iter().any(|r| r.locally_originated) {
            *entry = vec![summary_route];
        }
    }
}

/// Collects `(area_id, vrf, prefix)` tuples that are natively originated in Level 1
/// (UP bit set). Retained for test differential verification against incremental tracking.
#[cfg(test)]
fn collect_native_l1_prefixes(
    snapshot: &NetworkSnapshot,
    prev_isis: &IsisRouteMap,
) -> BTreeSet<(String, String, IpPrefix)> {
    let mut native_l1 = BTreeSet::new();
    for ((node, vrf), routes) in prev_isis {
        let Some(dev) = snapshot.devices().get(node) else {
            continue;
        };
        let area_ids: Vec<&str> = dev
            .neutral
            .routing
            .isis_processes
            .iter()
            .filter(|p| p.vrf == *vrf)
            .filter_map(IsisProcess::area_id)
            .collect();
        if area_ids.is_empty() {
            continue;
        }
        for ((prefix, level), group) in routes {
            if *level != IsisLevel::Level1 {
                continue;
            }
            let is_origin = group
                .iter()
                .any(|r| r.locally_originated || r.next_hop == RibNextHop::Discard);
            if is_origin {
                for &area_id in &area_ids {
                    native_l1.insert((area_id.to_string(), vrf.clone(), *prefix));
                }
            }
        }
    }
    native_l1
}

fn eval_l2_to_l1_leak_policy(
    model: &NeutralConfig,
    leak: &IsisL2ToL1LeakPolicy,
    prefix: IpPrefix,
    route_metric: u32,
) -> Option<u32> {
    if !leak.address_family.matches_prefix(prefix) {
        return None;
    }
    if let Some(rm) = &leak.route_map {
        return eval_isis_route_map(model, rm, prefix, route_metric);
    }
    if let Some(pl_name) = &leak.prefix_list {
        let pl = model.policy.prefix_lists.get(pl_name)?;
        return prefix_list_matches(pl, prefix).then_some(route_metric);
    }
    if let Some(acl_name) = &leak.acl {
        let matched = match prefix {
            IpPrefix::V4(_) => model
                .ipv4_acls()
                .and_then(|m| m.get(acl_name))
                .is_some_and(|acl| acl_matches_route_prefix(acl, prefix)),
            IpPrefix::V6(_) => model
                .ipv6_acls()
                .and_then(|m| m.get(acl_name))
                .is_some_and(|acl| ipv6_acl_matches_route_prefix(acl, prefix)),
        };
        return matched.then_some(route_metric);
    }
    Some(route_metric)
}

fn route_owner_process_tag<'a>(model: &'a NeutralConfig, route: &IsisRoute) -> Option<&'a str> {
    let iface_name = match &route.next_hop {
        RibNextHop::Connected { interface }
        | RibNextHop::Interface { interface }
        | RibNextHop::InterfaceAndIp { interface, .. } => interface.as_str(),
        _ => return None,
    };
    resolve_isis_interface_binding(model, iface_name).map(|b| b.process.tag.as_str())
}

fn match_inter_process_isis_redist(
    remote_proc: &IsisProcess,
    remote_model: &NeutralConfig,
    owner_tag: &str,
    route: &IsisRoute,
) -> Option<(IsisLevel, u32)> {
    for rule in &remote_proc.redistributions {
        if rule.protocol != IsisRedistributeProtocol::Isis {
            continue;
        }
        if !rule.address_family.matches_prefix(route.prefix) {
            continue;
        }
        if let Some(src) = &rule.source_process
            && src != owner_tag
        {
            continue;
        }
        let base_metric = rule.metric.unwrap_or(route.metric);
        let metric = match rule.route_map.as_deref() {
            Some(rm) => eval_isis_route_map(remote_model, rm, route.prefix, base_metric)?,
            None => base_metric,
        };
        return Some((rule.level, metric));
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn propagate_isis_across_adjacencies<'a>(
    snapshot: &NetworkSnapshot,
    adjacencies: &'a [IsisAdjacency],
    prev_isis: &IsisRouteMap,
    native_l1_counts: &FxHashMap<(u32, u32), FxHashMap<IpPrefix, u32>>,
    idx: &IsisOrdinalIndex,
    dirty_bits: &DenseBitSet,
    has_bucket: &mut DenseBitSet,
    candidates: &mut [Vec<IsisCandidate<'a>>],
) {
    for edge in &idx.adj_edges {
        if !dirty_bits.contains(edge.local_ord) {
            continue;
        }
        let Some(remote_routes) = prev_isis.get(&idx.vrf_keys[edge.remote_ord]) else {
            continue;
        };
        let adj = &adjacencies[edge.adj_idx];
        let remote_dev = snapshot.devices().get(&adj.remote_node);
        let remote_proc = remote_dev
            .and_then(|d| resolve_isis_interface_binding(&d.neutral, &adj.remote_interface))
            .map(|b| b.process);

        has_bucket.insert(edge.local_ord);
        let local_bucket = &mut candidates[edge.local_ord];

        let next_hop = match adj.remote_ip {
            Some(address) => IsisCandidateNextHop::InterfaceAndIp(adj.interface.as_str(), address),
            None => IsisCandidateNextHop::Interface(adj.interface.as_str()),
        };

        for group in remote_routes.values() {
            for r in group {
                propagate_single_isis_route(
                    local_bucket,
                    adj,
                    edge,
                    remote_dev.map(|d| &d.neutral),
                    remote_proc,
                    native_l1_counts,
                    r,
                    &next_hop,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn propagate_single_isis_route<'a>(
    local_bucket: &mut Vec<IsisCandidate<'a>>,
    adj: &IsisAdjacency,
    edge: &IsisOrdinalEdge,
    remote_model: Option<&NeutralConfig>,
    remote_proc: Option<&IsisProcess>,
    native_l1_counts: &FxHashMap<(u32, u32), FxHashMap<IpPrefix, u32>>,
    r: &IsisRoute,
    next_hop: &IsisCandidateNextHop<'a>,
) {
    let mut push_prop = |level: IsisLevel, metric: u32| {
        local_bucket.push(IsisCandidate {
            prefix: r.prefix,
            level,
            metric,
            next_hop: next_hop.clone(),
            locally_originated: false,
        });
    };

    // Multi-process IS-IS isolation & explicit inter-process redistribution (#8759).
    if edge.multi_proc_in_vrf
        && let (Some(rmodel), Some(rproc)) = (remote_model, remote_proc)
        && let Some(owner_tag) = route_owner_process_tag(rmodel, r)
        && owner_tag != rproc.tag
    {
        if let Some((target_lvl, base_m)) =
            match_inter_process_isis_redist(rproc, rmodel, owner_tag, r)
        {
            for (lvl, adj_ok, tgt_ok, link_metric) in [
                (
                    IsisLevel::Level1,
                    adj.level.supports_l1(),
                    target_lvl.supports_l1(),
                    adj.metric_l1,
                ),
                (
                    IsisLevel::Level2,
                    adj.level.supports_l2(),
                    target_lvl.supports_l2(),
                    adj.metric_l2,
                ),
            ] {
                if adj_ok && tgt_ok && !is_suppressed_by_summary(rproc, r.prefix, lvl) {
                    push_prop(lvl, edge.local_style.add_path_metric(base_m, link_metric));
                }
            }
        }
        return;
    }

    // L1 propagation: strictly over L1 adjacencies (same area).
    if adj.level.supports_l1()
        && r.level == IsisLevel::Level1
        && !remote_proc.is_some_and(|p| is_suppressed_by_summary(p, r.prefix, IsisLevel::Level1))
    {
        push_prop(
            IsisLevel::Level1,
            edge.local_style.add_path_metric(r.metric, adj.metric_l1),
        );
    }

    // L2-to-L1 route leaking on L1/L2 border routers (#1703, RFC 5302).
    if adj.level.supports_l1()
        && r.level == IsisLevel::Level2
        && let (Some(rmodel), Some(rproc)) = (remote_model, remote_proc)
        && rproc.level == IsisLevel::Level1_2
        && !rproc.l2_to_l1_leaks.is_empty()
    {
        let is_native = is_native_l1_prefix(
            native_l1_counts,
            edge.remote_area_ord,
            edge.vrf_name_ord,
            r.prefix,
        );
        if !is_native
            && !is_suppressed_by_summary(rproc, r.prefix, IsisLevel::Level1)
            && let Some(leaked_metric) = rproc
                .l2_to_l1_leaks
                .iter()
                .find_map(|l| eval_l2_to_l1_leak_policy(rmodel, l, r.prefix, r.metric))
        {
            push_prop(
                IsisLevel::Level1,
                edge.local_style
                    .add_path_metric(leaked_metric, adj.metric_l1),
            );
        }
    }

    // L2 propagation: over L2 adjacencies (backbone transit).
    // L1/L2 routers advertise native L1-UP routes into L2 (RFC 1195),
    // but MUST NOT re-advertise L1-DOWN routes back into L2 (RFC 5302).
    let l1_allowed_into_l2 = r.level == IsisLevel::Level1
        && is_native_l1_prefix(
            native_l1_counts,
            edge.remote_area_ord,
            edge.vrf_name_ord,
            r.prefix,
        );
    if adj.level.supports_l2()
        && (r.level == IsisLevel::Level2 || l1_allowed_into_l2)
        && !remote_proc.is_some_and(|p| is_suppressed_by_summary(p, r.prefix, IsisLevel::Level2))
    {
        push_prop(
            IsisLevel::Level2,
            edge.local_style.add_path_metric(r.metric, adj.metric_l2),
        );
    }
}

fn rank_single_isis_bucket(
    mut list: Vec<IsisCandidate<'_>>,
) -> BTreeMap<IsisRouteKey, Vec<IsisRoute>> {
    list.sort_unstable_by(|a, b| {
        a.prefix
            .cmp(&b.prefix)
            .then_with(|| a.level.cmp(&b.level))
            .then_with(|| a.metric.cmp(&b.metric))
    });
    let mut ranked = BTreeMap::new();
    let mut iter = list.into_iter().peekable();
    while let Some(first) = iter.next() {
        let rk = (first.prefix, first.level);
        let min_metric = first.metric;
        let mut group = vec![IsisRoute {
            prefix: first.prefix,
            level: first.level,
            metric: first.metric,
            next_hop: first.next_hop.into_rib_next_hop(),
            locally_originated: first.locally_originated,
        }];
        while let Some(next) = iter.peek() {
            if next.prefix != rk.0 || next.level != rk.1 {
                break;
            }
            let cand = iter.next().expect("peeked element exists");
            if cand.metric == min_metric {
                group.push(IsisRoute {
                    prefix: cand.prefix,
                    level: cand.level,
                    metric: cand.metric,
                    next_hop: cand.next_hop.into_rib_next_hop(),
                    locally_originated: cand.locally_originated,
                });
            }
        }
        group.sort();
        group.dedup();
        ranked.insert(rk, group);
    }
    ranked
}

/// Converts non-locally-originated IS-IS routes for `device_name` into [`RibRoute`]s.
pub(crate) fn append_isis_rib_routes(
    device_name: &str,
    isis_tables: &IsisTables,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    crate::eigrp_rip::append_vrf_rib_routes(device_name, isis_tables, dynamic_by_vrf, |r| {
        if r.locally_originated {
            return None;
        }
        let protocol = match r.level {
            IsisLevel::Level1 => RouteProtocol::IsisL1,
            IsisLevel::Level2 | IsisLevel::Level1_2 => RouteProtocol::IsisL2,
        };
        Some(RibRoute {
            prefix: r.prefix,
            protocol,
            admin_distance: ISIS_ADMIN_DISTANCE,
            metric: r.metric,
            next_hop: r.next_hop.clone(),
            tag: None,
        })
    });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use hier_config_ir::isis::{IsisL2ToL1LeakPolicy, IsisNetAddress};
    use hier_config_ir::{
        DEFAULT_VRF, IpPrefix, Ipv4Prefix, IsisInterfaceConfig, IsisLevel, IsisProcess,
        NeutralConfig, NeutralDeviceConfig, NeutralInterface, ResidualConfig,
    };
    use hier_config_topology::NetworkSnapshot;
    use rustc_hash::FxHashSet;

    use super::{
        IsisTables, collect_native_l1_prefixes, compute_isis_adjacencies, is_native_l1_prefix,
        step_isis_tables_dirty,
    };
    use crate::route_arena::RouteArena;

    fn make_isis_router(
        name: &str,
        net: &str,
        level: IsisLevel,
        ifaces: &[(&str, &str, bool)],
        leak_l2_to_l1: bool,
    ) -> NeutralConfig {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.to_owned());
        let mut proc = IsisProcess::new("CORE");
        proc.net_address = Some(IsisNetAddress::parse(net).expect("valid NET"));
        proc.level = level;
        if leak_l2_to_l1 {
            proc.l2_to_l1_leaks.push(IsisL2ToL1LeakPolicy::default());
        }
        for &(if_name, cidr, passive) in ifaces {
            let pfx: Ipv4Prefix = cidr.parse().expect("valid IPv4 prefix");
            let mut iface = NeutralInterface::new(if_name);
            iface.l3_mut().ipv4_addresses.push(pfx);
            let mut icfg = IsisInterfaceConfig::new(Some("CORE".to_owned()));
            icfg.passive = passive;
            iface.protocols_mut().isis = Some(icfg);
            cfg.interfaces.insert(if_name.to_owned(), iface);
        }
        cfg.routing_mut().isis_processes.push(proc);
        cfg
    }

    #[test]
    fn incremental_native_l1_matches_full_scan_and_prevents_l1_down_re_advertisement() {
        // r1 (Area 49.0001, L1) -- r2 (Area 49.0001, L1/L2, leaks L2->L1) -- r3 (Area 49.0002, L2)
        let r1 = make_isis_router(
            "r1",
            "49.0001.0000.0000.0001.00",
            IsisLevel::Level1,
            &[
                ("Loopback0", "10.1.1.1/32", true),
                ("Eth0", "10.0.12.1/30", false),
            ],
            false,
        );
        let r2 = make_isis_router(
            "r2",
            "49.0001.0000.0000.0002.00",
            IsisLevel::Level1_2,
            &[
                ("Loopback0", "10.2.2.2/32", true),
                ("Eth0", "10.0.12.2/30", false),
                ("Eth1", "10.0.23.1/30", false),
            ],
            true,
        );
        let r3 = make_isis_router(
            "r3",
            "49.0002.0000.0000.0003.00",
            IsisLevel::Level2,
            &[
                ("Loopback0", "10.3.3.3/32", true),
                ("Eth1", "10.0.23.2/30", false),
            ],
            false,
        );

        let snapshot = [("r1", r1), ("r2", r2), ("r3", r3)].into_iter().fold(
            NetworkSnapshot::new(),
            |s, (name, neutral)| {
                s.with_device(
                    name,
                    NeutralDeviceConfig::new(neutral, ResidualConfig::default()),
                )
            },
        );
        let topology = snapshot.synthesize();
        let adjacencies = compute_isis_adjacencies(&snapshot, &topology);
        assert_eq!(adjacencies.len(), 4);

        let packed_ribs = BTreeMap::new();
        let arena = RouteArena::new();
        let empty_rib_dirty = FxHashSet::default();
        let mut dirty_isis = FxHashSet::default();
        let mut tables = IsisTables::default();

        for iter in 1..=8 {
            dirty_isis = step_isis_tables_dirty(
                iter,
                &snapshot,
                &adjacencies,
                &packed_ribs,
                &arena,
                &empty_rib_dirty,
                &dirty_isis,
                &mut tables,
            );

            // Assert incremental native_l1 matches full scan bit-for-bit on every iteration.
            let full_native = collect_native_l1_prefixes(&snapshot, &tables);
            let idx = tables.ordinal_index.as_ref().expect("ordinal index built");
            for pfx in [
                IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 1, 1), 32).unwrap()),
                IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 2, 2), 32).unwrap()),
                IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 3, 3, 3), 32).unwrap()),
            ] {
                for edge in &idx.adj_edges {
                    let adj = &adjacencies[edge.adj_idx];
                    let expected =
                        full_native.contains(&(adj.remote_area_id.clone(), adj.vrf.clone(), pfx));
                    let actual = is_native_l1_prefix(
                        &tables.native_l1_counts,
                        edge.remote_area_ord,
                        edge.vrf_name_ord,
                        pfx,
                    );
                    assert_eq!(actual, expected, "iter={iter} pfx={pfx}");
                }
            }
            if dirty_isis.is_empty() {
                break;
            }
        }

        let pfx_r1 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 1, 1), 32).unwrap());
        let pfx_r3 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 3, 3, 3), 32).unwrap());
        // r3 learns r1's native L1 prefix in L2 via r2.
        assert!(
            tables[&("r3".to_owned(), DEFAULT_VRF.to_owned())]
                .contains_key(&(pfx_r1, IsisLevel::Level2))
        );
        // r1 learns r3's L2 prefix leaked into L1 via r2.
        assert!(
            tables[&("r1".to_owned(), DEFAULT_VRF.to_owned())]
                .contains_key(&(pfx_r3, IsisLevel::Level1))
        );
    }
}
