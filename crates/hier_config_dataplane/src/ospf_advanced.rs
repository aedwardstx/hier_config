//! Advanced OSPF control-plane propagation engine.
//!
//! Supports:
//! - Intra-area, inter-area (Type-3), Type-1 external (`OspfE1`), and Type-2
//!   external (`OspfE2`) LSA propagation and RFC 2328 §16.4 preference ranking
//! - Stub, totally-stubby, NSSA, and totally-NSSA area filtering, automatic ABR
//!   default route origination, NSSA Type-7 -> Type-5 translation, and
//!   `area <id> nssa no-redistribution`
//! - `default-information originate [always] [metric <m>] [metric-type 1|2] [route-map <rm>]`
//! - `max-metric router-lsa` (RFC 3137 transit cost `65535`)
//! - Per-interface `OspfNetworkType` (`/32` loopback advertisement unless `PointToPoint`)
//! - Redistribution of connected, static, and BGP routes with route-policy filtering

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralConfig, OspfAdvancedConfig, OspfAreaType,
    OspfExternalMetricType, OspfNetworkType, OspfProcess, OspfRedistributePolicy,
    OspfRedistributeSource, RoutePolicyContext, evaluate_route_policy_with_acls,
    is_loopback_interface_name, ospf_advanced_key,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::rib::{OSPF_ADMIN_DISTANCE, RibNextHop, RibRoute, RouteProtocol, VrfRib};

/// RFC 3137 `max-metric router-lsa` transit cost.
pub const OSPF_MAX_METRIC_COST: u32 = 65_535;

/// Default external metric for `default-information originate` (Cisco IOS / Batfish).
pub const OSPF_DEFAULT_ORIGINATE_METRIC: u32 = 1;

/// Default seed metric for redistributed routes into OSPF (Cisco IOS / Batfish).
pub const OSPF_DEFAULT_REDISTRIBUTE_METRIC: u32 = 20;

/// OSPF route precedence tier per RFC 2328 §16.4 (`IntraArea < InterArea < ExternalE1 < ExternalE2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum OspfRouteKind {
    IntraArea,
    InterArea,
    ExternalE1,
    ExternalE2,
}

/// Compact next-hop representation for internal OSPF convergence.
///
/// Propagated routes (99%+ of table entries) store a 4-byte index into the
/// owning node's `incoming_edges` rather than duplicating `Arc<str>` + `IpAddr`.
/// Redistributed local routes box [`RibNextHop`] so the enum stays 16 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum OspfNextHop {
    /// Propagated from `ctx.nodes[node_idx].incoming_edges[adj_idx]`.
    Adjacency(u32),
    /// Locally originated connected interface (unique per-node interface ID).
    Connected(u32),
    /// Locally originated discard/summary route (ABR default or `default-information originate`).
    Discard,
    /// Locally originated redistributed route (never exported to RIB as OSPF).
    Other(Box<RibNextHop>),
}

impl OspfNextHop {
    fn to_rib_next_hop(&self, incoming_edges: &[OspfIncomingAdjacency]) -> RibNextHop {
        match self {
            Self::Adjacency(adj_idx) => {
                let adj = &incoming_edges[*adj_idx as usize];
                RibNextHop::InterfaceAndIp {
                    interface: adj.egress_iface.to_string(),
                    address: adj.peer_ip,
                }
            }
            Self::Connected(_) | Self::Discard => RibNextHop::Discard,
            Self::Other(nh) => (**nh).clone(),
        }
    }
}

/// Compact internal OSPF RIB entry stored as the value in per-node prefix maps.
///
/// The prefix itself is stored once as the map key, keeping each entry at 32 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct OspfRouteEntry {
    pub area: u32,
    /// Total cost for `IntraArea`/`InterArea`/`ExternalE1`; external metric for `ExternalE2`.
    pub cost: u32,
    /// Internal OSPF cost to the ASBR/forwarder (tie-breaker for `ExternalE2`).
    pub forwarder_cost: u32,
    pub next_hop: OspfNextHop,
    pub kind: OspfRouteKind,
    /// `true` for NSSA Type-7 external LSAs scoped to `area`.
    pub nssa_type7: bool,
    pub locally_originated: bool,
}

/// Inline-1 ECMP route group avoiding per-prefix `Vec` heap allocations for
/// single-path destinations (the common case on large OSPF fabrics).
#[derive(Debug, Clone, PartialEq, Eq)]
enum OspfRouteGroup {
    Single(OspfRouteEntry),
    Multiple(Vec<OspfRouteEntry>),
}

impl OspfRouteGroup {
    fn best(&self) -> &OspfRouteEntry {
        match self {
            Self::Single(entry) => entry,
            Self::Multiple(entries) => &entries[0],
        }
    }

    const fn as_slice(&self) -> &[OspfRouteEntry] {
        match self {
            Self::Single(entry) => std::slice::from_ref(entry),
            Self::Multiple(entries) => entries.as_slice(),
        }
    }

    fn push(&mut self, entry: OspfRouteEntry) {
        match std::mem::replace(self, Self::Multiple(Vec::new())) {
            Self::Single(first) => {
                *self = Self::Multiple(vec![first, entry]);
            }
            Self::Multiple(mut entries) => {
                entries.push(entry);
                *self = Self::Multiple(entries);
            }
        }
    }

    fn sort_and_dedup(&mut self) {
        if let Self::Multiple(entries) = self {
            if entries.len() > 1 {
                entries.sort();
                entries.dedup();
            }
            if entries.len() == 1 {
                if let Some(only) = entries.pop() {
                    *self = Self::Single(only);
                }
            } else {
                entries.shrink_to_fit();
            }
        }
    }
}

/// Copyable, next-hop-free route tuple carried in Bellman-Ford frontier deltas.
///
/// Deduplicated per prefix across ECMP paths so an N-way ECMP destination
/// produces 1 delta entry (36 bytes) instead of N full route clones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OspfDeltaRoute {
    prefix: IpPrefix,
    area: u32,
    cost: u32,
    forwarder_cost: u32,
    kind: OspfRouteKind,
    nssa_type7: bool,
    locally_originated: bool,
}

type OspfTable = FxHashMap<IpPrefix, OspfRouteGroup>;
type PrefixedOspfRoute = (IpPrefix, OspfRouteEntry);

#[derive(Debug, Clone)]
struct OspfIncomingAdjacency {
    src_idx: usize,
    dst_area: u32,
    effective_link_area_type: OspfAreaType,
    src_is_abr: bool,
    src_max_metric: bool,
    dst_cost: u32,
    egress_iface: Arc<str>,
    peer_ip: IpAddr,
}

#[derive(Debug)]
struct OspfNodeMeta {
    device_name: String,
    vrf: String,
    /// Indices into `device.model.ospf_processes` for this `(device, vrf)`.
    process_indices: Vec<usize>,
    /// Active areas per process index (parallel to `process_indices`).
    active_areas_per_proc: Vec<BTreeSet<u32>>,
    /// `true` if any process in this node has redistribution or default-information-originate.
    has_dynamic_originations: bool,
    /// Static connected & ABR default routes originated on this node.
    static_routes: Vec<PrefixedOspfRoute>,
    /// Precomputed incoming directed OSPF adjacencies into this node (for pull-based parallel SPF).
    incoming_edges: Vec<OspfIncomingAdjacency>,
}

/// Precomputed static OSPF topology and node metadata reused across all convergence iterations.
#[derive(Debug)]
pub(crate) struct OspfContext {
    nodes: Vec<OspfNodeMeta>,
    nodes_by_device: FxHashMap<String, Vec<usize>>,
    any_dynamic_originations: bool,
}

/// Per-iteration converged OSPF tables indexed by dense `OspfContext` node index.
#[derive(Debug)]
pub(crate) struct OspfState {
    tables: Vec<OspfTable>,
    /// Order-independent `(entry_count, 128-bit hash)` fingerprint per node for
    /// exact change detection without double-buffering the full 2,500-device tables.
    table_fps: Vec<(usize, u128)>,
    changed: Vec<bool>,
    /// Fingerprint of dynamic originations from the last converged step; used to
    /// skip full re-propagation when RIB changes did not alter redistributed routes.
    last_dynamic_fp: Option<(usize, u128)>,
}

impl OspfState {
    pub(crate) fn empty(ctx: &OspfContext) -> Self {
        let n = ctx.nodes.len();
        Self {
            tables: (0..n).map(|_| FxHashMap::default()).collect(),
            table_fps: vec![(0, 0); n],
            changed: vec![false; n],
            last_dynamic_fp: None,
        }
    }

    pub(crate) fn clear_changed(&mut self) {
        self.changed.fill(false);
    }

    pub(crate) fn changed_devices(&self, ctx: &OspfContext) -> FxHashSet<String> {
        let mut out = FxHashSet::default();
        for (idx, &is_changed) in self.changed.iter().enumerate() {
            if is_changed {
                out.insert(ctx.nodes[idx].device_name.clone());
            }
        }
        out
    }
}

impl OspfContext {
    pub(crate) fn any_dynamic_origination_dirty(
        &self,
        dirty_rib_vrfs: &FxHashSet<(String, String)>,
    ) -> bool {
        if !self.any_dynamic_originations || dirty_rib_vrfs.is_empty() {
            return false;
        }
        self.nodes.iter().any(|n| {
            n.has_dynamic_originations
                && dirty_rib_vrfs.contains(&(n.device_name.clone(), n.vrf.clone()))
        })
    }

    pub(crate) fn build(snapshot: &NetworkSnapshot, topology: &SynthesizedTopology) -> Self {
        let mut nodes: Vec<OspfNodeMeta> = Vec::new();
        let mut node_index: FxHashMap<(String, String), usize> = FxHashMap::default();
        let mut nodes_by_device: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut is_abr_node: Vec<bool> = Vec::new();

        for (device_name, device) in snapshot.devices() {
            for (proc_idx, ospf) in device.model.ospf_processes.iter().enumerate() {
                let idx = register_ospf_node(
                    device_name,
                    &ospf.vrf,
                    &mut nodes,
                    &mut node_index,
                    &mut nodes_by_device,
                    &mut is_abr_node,
                );
                let is_abr =
                    populate_ospf_node_process(&device.model, proc_idx, ospf, &mut nodes[idx]);
                if is_abr {
                    is_abr_node[idx] = true;
                }
            }
        }

        populate_ospf_adjacencies(snapshot, topology, &node_index, &is_abr_node, &mut nodes);

        let any_dynamic_originations = nodes.iter().any(|n| n.has_dynamic_originations);
        Self {
            nodes,
            nodes_by_device,
            any_dynamic_originations,
        }
    }
}

fn register_ospf_node(
    device_name: &str,
    vrf: &str,
    nodes: &mut Vec<OspfNodeMeta>,
    node_index: &mut FxHashMap<(String, String), usize>,
    nodes_by_device: &mut FxHashMap<String, Vec<usize>>,
    is_abr_node: &mut Vec<bool>,
) -> usize {
    let key = (device_name.to_string(), vrf.to_string());
    if let Some(&existing) = node_index.get(&key) {
        return existing;
    }
    let new_idx = nodes.len();
    node_index.insert(key, new_idx);
    nodes_by_device
        .entry(device_name.to_string())
        .or_default()
        .push(new_idx);
    nodes.push(OspfNodeMeta {
        device_name: device_name.to_string(),
        vrf: vrf.to_string(),
        process_indices: Vec::new(),
        active_areas_per_proc: Vec::new(),
        has_dynamic_originations: false,
        static_routes: Vec::new(),
        incoming_edges: Vec::new(),
    });
    is_abr_node.push(false);
    new_idx
}

fn populate_ospf_node_process(
    model: &NeutralConfig,
    proc_idx: usize,
    ospf: &OspfProcess,
    node: &mut OspfNodeMeta,
) -> bool {
    let adv = process_advanced(model, ospf);
    let mut active_areas = BTreeSet::new();

    let mut next_connected_id = u32::try_from(node.static_routes.len()).unwrap_or(0);

    for iface in model.interfaces.values() {
        if !iface.enabled || iface.bundle_id.is_some() {
            continue;
        }
        if iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != ospf.vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(&iface.name, &iface.ipv4_addresses) {
            active_areas.insert(area);
            let cost = ospf.cost_for_interface(&iface.name);
            let net_type = effective_network_type(adv, &iface.name);
            let conn_id = next_connected_id;
            next_connected_id = next_connected_id.saturating_add(1);
            for addr in &iface.ipv4_addresses {
                let advertised = if net_type == OspfNetworkType::Loopback && addr.prefix_len() < 32
                {
                    Ipv4Prefix::new(addr.addr(), 32).unwrap_or_else(|_| addr.canonical())
                } else {
                    addr.canonical()
                };
                node.static_routes.push((
                    IpPrefix::V4(advertised),
                    OspfRouteEntry {
                        area,
                        kind: OspfRouteKind::IntraArea,
                        cost,
                        forwarder_cost: 0,
                        nssa_type7: false,
                        next_hop: OspfNextHop::Connected(conn_id),
                        locally_originated: true,
                    },
                ));
            }
        }
    }

    let is_abr = active_areas.contains(&0) && active_areas.len() > 1;
    if is_abr {
        seed_abr_default_routes(ospf, adv, &active_areas, &mut node.static_routes);
    }

    let has_redist = ospf.redistribute_connected
        || ospf.redistribute_static
        || adv.is_some_and(|a| {
            a.redistribute_policies.values().any(|p| p.enabled)
                || a.default_information_originate.is_some()
        });
    if has_redist {
        node.has_dynamic_originations = true;
    }

    node.process_indices.push(proc_idx);
    node.active_areas_per_proc.push(active_areas);
    is_abr
}

fn populate_ospf_adjacencies(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    node_index: &FxHashMap<(String, String), usize>,
    is_abr_node: &[bool],
    nodes: &mut [OspfNodeMeta],
) {
    for edge in topology.layer3.edges() {
        let (Some(src_dev), Some(dst_dev)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let Some((src_proc, src_area, _src_cost)) =
            find_active_ospf_iface(&src_dev.model, &edge.vrf, &edge.node1.interface)
        else {
            continue;
        };
        let Some((dst_proc, dst_area, dst_cost)) =
            find_active_ospf_iface(&dst_dev.model, &edge.vrf, &edge.node2.interface)
        else {
            continue;
        };
        if src_area != dst_area {
            continue;
        }

        let src_adv = process_advanced(&src_dev.model, src_proc);
        let dst_adv = process_advanced(&dst_dev.model, dst_proc);
        let src_area_type = effective_area_type(src_proc, src_adv, src_area);
        let dst_area_type = effective_area_type(dst_proc, dst_adv, dst_area);
        // Stub / NSSA area flags must agree across the adjacency (RFC 2328 §10.5).
        if src_area_type.is_stub_family() != dst_area_type.is_stub_family()
            || src_area_type.is_nssa_family() != dst_area_type.is_nssa_family()
        {
            continue;
        }
        // ABR's `no-summary` setting governs summary suppression into the area.
        let effective_link_area_type = if src_area_type.blocks_inter_area_summary() {
            src_area_type
        } else {
            dst_area_type
        };

        let Some(&src_idx) = node_index.get(&(edge.node1.node.clone(), edge.vrf.clone())) else {
            continue;
        };
        let Some(&dst_idx) = node_index.get(&(edge.node2.node.clone(), edge.vrf.clone())) else {
            continue;
        };

        nodes[dst_idx].incoming_edges.push(OspfIncomingAdjacency {
            src_idx,
            dst_area,
            effective_link_area_type,
            src_is_abr: is_abr_node[src_idx],
            src_max_metric: src_adv.is_some_and(|a| a.max_metric_router_lsa),
            dst_cost,
            egress_iface: Arc::from(edge.node2.interface.as_str()),
            peer_ip: edge.ip1,
        });
    }
}

fn default_ipv4_prefix() -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()))
}

fn process_advanced<'a>(
    config: &'a NeutralConfig,
    ospf: &OspfProcess,
) -> Option<&'a OspfAdvancedConfig> {
    let key = ospf_advanced_key(&ospf.vrf, &ospf.process_id);
    config.ospf_advanced.get(&key)
}

fn effective_area_type(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    area_id: u32,
) -> OspfAreaType {
    let fallback = ospf.areas.get(&area_id);
    adv.map_or_else(
        || {
            fallback.map_or(OspfAreaType::Normal, |a| {
                if a.stub {
                    OspfAreaType::Stub
                } else if a.nssa {
                    OspfAreaType::Nssa
                } else {
                    OspfAreaType::Normal
                }
            })
        },
        |a| a.effective_area_type(area_id, fallback),
    )
}

fn effective_network_type(adv: Option<&OspfAdvancedConfig>, iface_name: &str) -> OspfNetworkType {
    adv.map_or_else(
        || {
            if is_loopback_interface_name(iface_name) {
                OspfNetworkType::Loopback
            } else {
                OspfNetworkType::Broadcast
            }
        },
        |a| a.effective_network_type(iface_name),
    )
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn hash_ospf_table_entry(prefix: IpPrefix, group: &OspfRouteGroup) -> u128 {
    use std::hash::{Hash, Hasher};

    let mut h1 = rustc_hash::FxHasher::default();
    prefix.hash(&mut h1);
    group.as_slice().hash(&mut h1);
    let lo = splitmix64(h1.finish());

    let mut h2 = rustc_hash::FxHasher::default();
    0x517c_c1b7_2722_0a95_u64.hash(&mut h2);
    group.as_slice().hash(&mut h2);
    prefix.hash(&mut h2);
    let hi = splitmix64(h2.finish());

    (u128::from(hi) << 64) | u128::from(lo)
}

fn fingerprint_ospf_table(table: &OspfTable) -> (usize, u128) {
    let mut acc: u128 = 0;
    for (&prefix, group) in table {
        acc = acc.wrapping_add(hash_ospf_table_entry(prefix, group));
    }
    (table.len(), acc)
}

fn hash_dynamic_route(node_idx: usize, prefix: IpPrefix, entry: &OspfRouteEntry) -> u128 {
    use std::hash::{Hash, Hasher};

    let mut h1 = rustc_hash::FxHasher::default();
    node_idx.hash(&mut h1);
    prefix.hash(&mut h1);
    entry.hash(&mut h1);
    let lo = splitmix64(h1.finish());

    let mut h2 = rustc_hash::FxHasher::default();
    0x9e37_79b9_7f4a_7c15_u64.hash(&mut h2);
    entry.hash(&mut h2);
    prefix.hash(&mut h2);
    node_idx.hash(&mut h2);
    let hi = splitmix64(h2.finish());

    (u128::from(hi) << 64) | u128::from(lo)
}

struct DynamicOriginations {
    per_node: FxHashMap<usize, Vec<PrefixedOspfRoute>>,
    fingerprint: (usize, u128),
}

fn collect_dynamic_originations(
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
) -> DynamicOriginations {
    let mut per_node: FxHashMap<usize, Vec<PrefixedOspfRoute>> = FxHashMap::default();
    let mut total_count: usize = 0;
    let mut acc: u128 = 0;

    for (idx, node) in ctx.nodes.iter().enumerate() {
        if !node.has_dynamic_originations {
            continue;
        }
        let Some(device) = snapshot.devices().get(&node.device_name) else {
            continue;
        };
        let Some(vrf_rib) = ribs.get(&node.device_name).and_then(|m| m.get(&node.vrf)) else {
            continue;
        };
        let mut dyn_buf = Vec::new();
        for (&proc_idx, active_areas) in node
            .process_indices
            .iter()
            .zip(node.active_areas_per_proc.iter())
        {
            let ospf = &device.model.ospf_processes[proc_idx];
            let adv = process_advanced(&device.model, ospf);
            seed_redistributed_routes(
                &device.model,
                ospf,
                adv,
                active_areas,
                vrf_rib,
                &mut dyn_buf,
            );
            seed_default_information_originate(
                &device.model,
                ospf,
                adv,
                active_areas,
                vrf_rib,
                &mut dyn_buf,
            );
        }
        if !dyn_buf.is_empty() {
            total_count += dyn_buf.len();
            for (prefix, entry) in &dyn_buf {
                acc = acc.wrapping_add(hash_dynamic_route(idx, *prefix, entry));
            }
            per_node.insert(idx, dyn_buf);
        }
    }

    DynamicOriginations {
        per_node,
        fingerprint: (total_count, acc),
    }
}

/// Converges per-`(device, vrf)` OSPF tables in-place without double-buffering
/// the full fabric [`OspfState`], returning the set of device names whose OSPF
/// tables changed.
///
/// On `iter > 1`, skips convergence entirely when no dynamic-origination node is
/// dirty or when redistributed / default-originate inputs are unchanged.
pub(crate) fn step_ospf_state_in_place(
    iter: usize,
    max_steps: usize,
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    state: &mut OspfState,
    dirty_devices: Option<&FxHashSet<String>>,
) -> FxHashSet<String> {
    if iter > 1 && !ctx.any_dynamic_originations {
        state.clear_changed();
        return FxHashSet::default();
    }
    if iter > 1
        && let Some(dirty) = dirty_devices
        && !ctx
            .nodes
            .iter()
            .any(|n| n.has_dynamic_originations && dirty.contains(&n.device_name))
    {
        state.clear_changed();
        return FxHashSet::default();
    }

    let dyn_orig = if ctx.any_dynamic_originations {
        let collected = collect_dynamic_originations(ctx, snapshot, ribs);
        if iter > 1 && state.last_dynamic_fp == Some(collected.fingerprint) {
            state.clear_changed();
            return FxHashSet::default();
        }
        state.last_dynamic_fp = Some(collected.fingerprint);
        Some(collected.per_node)
    } else {
        None
    };

    let num_nodes = ctx.nodes.len();
    for table in &mut state.tables {
        table.clear();
    }

    let default_prefix = default_ipv4_prefix();
    let mut local_defaults: Vec<Vec<OspfRouteEntry>> = vec![Vec::new(); num_nodes];
    let mut deltas: Vec<Vec<OspfDeltaRoute>> = vec![Vec::new(); num_nodes];

    seed_ospf_frontier(
        ctx,
        dyn_orig,
        default_prefix,
        &mut state.tables,
        &mut local_defaults,
        &mut deltas,
    );
    run_ospf_frontier_propagation(
        ctx,
        max_steps,
        default_prefix,
        &mut state.tables,
        &mut deltas,
    );
    drop(deltas);
    finalize_ospf_in_place(default_prefix, local_defaults, state);
    state.changed_devices(ctx)
}

/// Converges per-`(device, vrf)` OSPF tables to a fixed point using frontier-based
/// monotonic Bellman-Ford propagation over [`OspfContext`].
#[allow(dead_code)]
pub(crate) fn compute_next_ospf_state(
    iter: usize,
    max_steps: usize,
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev: &OspfState,
) -> OspfState {
    let num_nodes = ctx.nodes.len();
    if iter > 1 && !ctx.any_dynamic_originations {
        return OspfState {
            tables: prev.tables.clone(),
            table_fps: prev.table_fps.clone(),
            changed: vec![false; num_nodes],
            last_dynamic_fp: prev.last_dynamic_fp,
        };
    }

    if iter > 1 && ctx.any_dynamic_originations {
        let collected = collect_dynamic_originations(ctx, snapshot, ribs);
        if prev.last_dynamic_fp == Some(collected.fingerprint) {
            return OspfState {
                tables: prev.tables.clone(),
                table_fps: prev.table_fps.clone(),
                changed: vec![false; num_nodes],
                last_dynamic_fp: prev.last_dynamic_fp,
            };
        }
    }

    let mut next = OspfState {
        tables: (0..num_nodes)
            .map(|idx| {
                FxHashMap::with_capacity_and_hasher(
                    prev.tables[idx]
                        .len()
                        .max(ctx.nodes[idx].static_routes.len()),
                    rustc_hash::FxBuildHasher,
                )
            })
            .collect(),
        table_fps: prev.table_fps.clone(),
        changed: vec![false; num_nodes],
        last_dynamic_fp: None,
    };
    let _ = step_ospf_state_in_place(iter, max_steps, ctx, snapshot, ribs, &mut next, None);
    next
}

fn push_deduped_delta(
    dst_delta: &mut Vec<OspfDeltaRoute>,
    prefix: IpPrefix,
    entries: &[OspfRouteEntry],
) {
    let start = dst_delta.len();
    for entry in entries {
        let cand = OspfDeltaRoute {
            prefix,
            area: entry.area,
            cost: entry.cost,
            forwarder_cost: entry.forwarder_cost,
            kind: entry.kind,
            nssa_type7: entry.nssa_type7,
            locally_originated: entry.locally_originated,
        };
        if !dst_delta[start..].contains(&cand) {
            dst_delta.push(cand);
        }
    }
}

fn seed_ospf_frontier(
    ctx: &OspfContext,
    mut dyn_orig: Option<FxHashMap<usize, Vec<PrefixedOspfRoute>>>,
    default_prefix: IpPrefix,
    tables: &mut [OspfTable],
    local_defaults: &mut [Vec<OspfRouteEntry>],
    deltas: &mut [Vec<OspfDeltaRoute>],
) {
    let mut fset: FxHashSet<IpPrefix> = FxHashSet::default();
    for (idx, node) in ctx.nodes.iter().enumerate() {
        fset.clear();
        let table = &mut tables[idx];
        for (prefix, entry) in &node.static_routes {
            if *prefix == default_prefix && entry.locally_originated {
                local_defaults[idx].push(entry.clone());
                fset.insert(default_prefix);
            } else if insert_ospf_candidate(table, *prefix, entry.clone()) {
                fset.insert(*prefix);
            }
        }

        if let Some(dyn_buf) = dyn_orig.as_mut().and_then(|m| m.remove(&idx)) {
            for (prefix, entry) in dyn_buf {
                if prefix == default_prefix && entry.locally_originated {
                    local_defaults[idx].push(entry);
                    fset.insert(default_prefix);
                } else if insert_ospf_candidate(table, prefix, entry) {
                    fset.insert(prefix);
                }
            }
        }

        let delta = &mut deltas[idx];
        for &prefix in &fset {
            if let Some(group) = table.get(&prefix) {
                push_deduped_delta(delta, prefix, group.as_slice());
            }
            if prefix == default_prefix && !local_defaults[idx].is_empty() {
                push_deduped_delta(delta, default_prefix, &local_defaults[idx]);
            }
        }
    }
}

fn relax_ospf_node_chunk(
    base_idx: usize,
    nodes: &[OspfNodeMeta],
    default_prefix: IpPrefix,
    deltas: &[Vec<OspfDeltaRoute>],
    table_chunk: &mut [OspfTable],
    next_delta_chunk: &mut [Vec<OspfDeltaRoute>],
) -> bool {
    let mut any_active = false;
    let mut changed_prefixes: FxHashSet<IpPrefix> = FxHashSet::default();
    for (offset, (dst_table, dst_next_delta)) in table_chunk
        .iter_mut()
        .zip(next_delta_chunk.iter_mut())
        .enumerate()
    {
        dst_next_delta.clear();
        let in_edges = &nodes[base_idx + offset].incoming_edges;
        if in_edges.is_empty() {
            continue;
        }
        changed_prefixes.clear();
        for (adj_idx, adj) in in_edges.iter().enumerate() {
            let src_delta = &deltas[adj.src_idx];
            if src_delta.is_empty() {
                continue;
            }
            let adj_idx_u32 = u32::try_from(adj_idx).unwrap_or(u32::MAX);
            for r in src_delta {
                let hop_cost = if adj.src_max_metric && !r.locally_originated {
                    OSPF_MAX_METRIC_COST
                } else {
                    adj.dst_cost
                };
                let Some((new_kind, new_nssa_type7, new_cost, new_forwarder_cost)) =
                    evaluate_propagated_route(
                        r,
                        adj.dst_area,
                        adj.effective_link_area_type,
                        adj.src_is_abr,
                        hop_cost,
                        default_prefix,
                    )
                else {
                    continue;
                };
                if insert_propagated_ospf_candidate(
                    dst_table,
                    in_edges,
                    r.prefix,
                    adj.dst_area,
                    new_kind,
                    new_cost,
                    new_forwarder_cost,
                    new_nssa_type7,
                    adj_idx_u32,
                ) {
                    changed_prefixes.insert(r.prefix);
                }
            }
        }
        if !changed_prefixes.is_empty() {
            any_active = true;
            for &prefix in &changed_prefixes {
                if let Some(group) = dst_table.get(&prefix) {
                    push_deduped_delta(dst_next_delta, prefix, group.as_slice());
                }
            }
        }
    }
    any_active
}

fn run_ospf_frontier_propagation(
    ctx: &OspfContext,
    max_steps: usize,
    default_prefix: IpPrefix,
    tables: &mut [OspfTable],
    deltas: &mut Vec<Vec<OspfDeltaRoute>>,
) {
    let num_nodes = ctx.nodes.len();
    let mut next_deltas: Vec<Vec<OspfDeltaRoute>> = vec![Vec::new(); num_nodes];
    let workers = crate::parallel_worker_count(num_nodes);

    for _step in 0..max_steps {
        if deltas.iter().all(Vec::is_empty) {
            break;
        }
        let any_active = if workers <= 1 {
            relax_ospf_node_chunk(
                0,
                &ctx.nodes,
                default_prefix,
                deltas,
                tables,
                &mut next_deltas,
            )
        } else {
            let chunk_size = num_nodes.div_ceil(workers);
            let deltas_ref: &[Vec<OspfDeltaRoute>] = deltas;
            let nodes_ref: &[OspfNodeMeta] = &ctx.nodes;
            std::thread::scope(|s| {
                let handles: Vec<_> = tables
                    .chunks_mut(chunk_size)
                    .zip(next_deltas.chunks_mut(chunk_size))
                    .enumerate()
                    .map(|(chunk_idx, (t_chunk, d_chunk))| {
                        let base_idx = chunk_idx * chunk_size;
                        s.spawn(move || {
                            relax_ospf_node_chunk(
                                base_idx,
                                nodes_ref,
                                default_prefix,
                                deltas_ref,
                                t_chunk,
                                d_chunk,
                            )
                        })
                    })
                    .collect();
                let mut active = false;
                for h in handles {
                    if h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)) {
                        active = true;
                    }
                }
                active
            })
        };

        std::mem::swap(deltas, &mut next_deltas);
        if !any_active {
            break;
        }
    }
}

fn finalize_ospf_chunk_in_place(
    default_prefix: IpPrefix,
    tables: &mut [OspfTable],
    local_defaults: &mut [Vec<OspfRouteEntry>],
    table_fps: &mut [(usize, u128)],
    changed: &mut [bool],
) {
    for idx in 0..tables.len() {
        let table = &mut tables[idx];
        if !local_defaults[idx].is_empty() {
            let lds = std::mem::take(&mut local_defaults[idx]);
            match table.entry(default_prefix) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    let mut iter = lds.into_iter();
                    if let Some(first) = iter.next() {
                        let rest: Vec<_> = iter.collect();
                        if rest.is_empty() {
                            slot.insert(OspfRouteGroup::Single(first));
                        } else {
                            let mut entries = Vec::with_capacity(1 + rest.len());
                            entries.push(first);
                            entries.extend(rest);
                            slot.insert(OspfRouteGroup::Multiple(entries));
                        }
                    }
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    let group = slot.get_mut();
                    for ld in lds {
                        group.push(ld);
                    }
                }
            }
        }
        for group in table.values_mut() {
            group.sort_and_dedup();
        }
        let new_fp = fingerprint_ospf_table(table);
        let is_changed = new_fp != table_fps[idx];
        changed[idx] = is_changed;
        table_fps[idx] = new_fp;
    }
}

fn finalize_ospf_in_place(
    default_prefix: IpPrefix,
    mut local_defaults: Vec<Vec<OspfRouteEntry>>,
    state: &mut OspfState,
) {
    let num_nodes = state.tables.len();
    let workers = crate::parallel_worker_count(num_nodes);
    if workers <= 1 {
        finalize_ospf_chunk_in_place(
            default_prefix,
            &mut state.tables,
            &mut local_defaults,
            &mut state.table_fps,
            &mut state.changed,
        );
        return;
    }

    let chunk_size = num_nodes.div_ceil(workers);
    std::thread::scope(|s| {
        let handles: Vec<_> = state
            .tables
            .chunks_mut(chunk_size)
            .zip(local_defaults.chunks_mut(chunk_size))
            .zip(state.table_fps.chunks_mut(chunk_size))
            .zip(state.changed.chunks_mut(chunk_size))
            .map(|(((t_chunk, ld_chunk), fp_chunk), ch_chunk)| {
                s.spawn(move || {
                    finalize_ospf_chunk_in_place(
                        default_prefix,
                        t_chunk,
                        ld_chunk,
                        fp_chunk,
                        ch_chunk,
                    );
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
        }
    });
}

fn insert_ospf_candidate(table: &mut OspfTable, prefix: IpPrefix, route: OspfRouteEntry) -> bool {
    match table.entry(prefix) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(OspfRouteGroup::Single(route));
            true
        }
        std::collections::hash_map::Entry::Occupied(mut slot) => {
            let group = slot.get_mut();
            let best = group.best();
            match (route.kind, route.cost, route.forwarder_cost).cmp(&(
                best.kind,
                best.cost,
                best.forwarder_cost,
            )) {
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Less => {
                    *group = OspfRouteGroup::Single(route);
                    true
                }
                std::cmp::Ordering::Equal => {
                    if group.as_slice().contains(&route) {
                        false
                    } else {
                        group.push(route);
                        true
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn insert_propagated_ospf_candidate(
    table: &mut OspfTable,
    in_edges: &[OspfIncomingAdjacency],
    prefix: IpPrefix,
    area: u32,
    kind: OspfRouteKind,
    cost: u32,
    forwarder_cost: u32,
    nssa_type7: bool,
    adj_idx: u32,
) -> bool {
    let make_entry = || OspfRouteEntry {
        area,
        kind,
        cost,
        forwarder_cost,
        nssa_type7,
        next_hop: OspfNextHop::Adjacency(adj_idx),
        locally_originated: false,
    };

    match table.entry(prefix) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(OspfRouteGroup::Single(make_entry()));
            true
        }
        std::collections::hash_map::Entry::Occupied(mut slot) => {
            let group = slot.get_mut();
            let best = group.best();
            match (kind, cost, forwarder_cost).cmp(&(best.kind, best.cost, best.forwarder_cost)) {
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Less => {
                    *group = OspfRouteGroup::Single(make_entry());
                    true
                }
                std::cmp::Ordering::Equal => {
                    let cand_adj = &in_edges[adj_idx as usize];
                    let already_present = group.as_slice().iter().any(|existing| {
                        if existing.locally_originated
                            || existing.area != area
                            || existing.nssa_type7 != nssa_type7
                        {
                            return false;
                        }
                        match existing.next_hop {
                            OspfNextHop::Adjacency(existing_idx) => {
                                existing_idx == adj_idx || {
                                    let existing_adj = &in_edges[existing_idx as usize];
                                    existing_adj.peer_ip == cand_adj.peer_ip
                                        && existing_adj.egress_iface.as_ref()
                                            == cand_adj.egress_iface.as_ref()
                                }
                            }
                            _ => false,
                        }
                    });
                    if already_present {
                        false
                    } else {
                        group.push(make_entry());
                        true
                    }
                }
            }
        }
    }
}

/// Appends converged remote OSPF routes for `device_name` into `dynamic_by_vrf`.
pub(crate) fn append_ospf_rib_routes(
    device_name: &str,
    ctx: &OspfContext,
    ospf_state: &OspfState,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    let Some(indices) = ctx.nodes_by_device.get(device_name) else {
        return;
    };
    for &idx in indices {
        let node = &ctx.nodes[idx];
        let routes = &ospf_state.tables[idx];
        if routes.is_empty() {
            continue;
        }
        let bucket = dynamic_by_vrf.entry(node.vrf.clone()).or_default();
        bucket.reserve(routes.len());
        for (&prefix, group) in routes {
            for r in group.as_slice() {
                if r.locally_originated {
                    continue;
                }
                let protocol = match r.kind {
                    OspfRouteKind::IntraArea => RouteProtocol::Ospf,
                    OspfRouteKind::InterArea => RouteProtocol::OspfInterArea,
                    OspfRouteKind::ExternalE1 => RouteProtocol::OspfE1,
                    OspfRouteKind::ExternalE2 => RouteProtocol::OspfE2,
                };
                bucket.push(RibRoute {
                    prefix,
                    protocol,
                    admin_distance: OSPF_ADMIN_DISTANCE,
                    metric: r.cost,
                    next_hop: r.next_hop.to_rib_next_hop(&node.incoming_edges),
                    tag: None,
                });
            }
        }
    }
}

fn seed_abr_default_routes(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    for &area_id in active_areas {
        if area_id == 0 {
            continue;
        }
        let area_type = effective_area_type(ospf, adv, area_id);
        if area_type.auto_originates_abr_default() {
            bucket.push((
                default_prefix,
                OspfRouteEntry {
                    area: area_id,
                    kind: OspfRouteKind::InterArea,
                    cost: 1,
                    forwarder_cost: 0,
                    nssa_type7: false,
                    next_hop: OspfNextHop::Discard,
                    locally_originated: true,
                },
            ));
        } else if area_type.is_nssa_family()
            && adv.is_some_and(|a| a.nssa_default_originate.contains(&area_id))
        {
            bucket.push((
                default_prefix,
                OspfRouteEntry {
                    area: area_id,
                    kind: OspfRouteKind::ExternalE2,
                    cost: 1,
                    forwarder_cost: 0,
                    nssa_type7: true,
                    next_hop: OspfNextHop::Discard,
                    locally_originated: true,
                },
            ));
        }
    }
}

fn seed_redistributed_routes(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    let normal_area = active_areas
        .iter()
        .copied()
        .find(|&a| effective_area_type(ospf, adv, a) == OspfAreaType::Normal);
    let nssa_areas: Vec<u32> = active_areas
        .iter()
        .copied()
        .filter(|&a| {
            effective_area_type(ospf, adv, a).is_nssa_family()
                && !adv.is_some_and(|cfg| cfg.nssa_no_redistribution.contains(&a))
        })
        .collect();

    if normal_area.is_none() && nssa_areas.is_empty() {
        return;
    }

    for route in vrf_rib.all_routes() {
        if route.prefix == default_prefix {
            continue;
        }
        let source = match route.protocol {
            RouteProtocol::Connected => OspfRedistributeSource::Connected,
            RouteProtocol::Static => OspfRedistributeSource::Static,
            RouteProtocol::Ebgp | RouteProtocol::Ibgp => OspfRedistributeSource::Bgp,
            _ => continue,
        };
        let Some(policy) = effective_redistribute_policy(ospf, adv, source) else {
            continue;
        };

        let mut ctx = RoutePolicyContext {
            prefix: route.prefix,
            local_preference: 100,
            metric: policy.metric.unwrap_or(OSPF_DEFAULT_REDISTRIBUTE_METRIC),
            as_path: Vec::new(),
            communities: BTreeSet::new(),
            next_hop: None,
            origin: None,
            tag: None,
        };
        if let Some(rm_name) = &policy.route_map {
            let Some(pol) = config.route_policies.get(rm_name) else {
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

        let kind = match policy.metric_type {
            OspfExternalMetricType::E1 => OspfRouteKind::ExternalE1,
            OspfExternalMetricType::E2 => OspfRouteKind::ExternalE2,
        };

        if let Some(area) = normal_area {
            bucket.push((
                route.prefix,
                OspfRouteEntry {
                    area,
                    kind,
                    cost: ctx.metric,
                    forwarder_cost: 0,
                    nssa_type7: false,
                    next_hop: OspfNextHop::Other(Box::new(route.next_hop.clone())),
                    locally_originated: true,
                },
            ));
        }
        for &nssa_area in &nssa_areas {
            bucket.push((
                route.prefix,
                OspfRouteEntry {
                    area: nssa_area,
                    kind,
                    cost: ctx.metric,
                    forwarder_cost: 0,
                    nssa_type7: true,
                    next_hop: OspfNextHop::Other(Box::new(route.next_hop.clone())),
                    locally_originated: true,
                },
            ));
        }
    }
}

fn effective_redistribute_policy(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    source: OspfRedistributeSource,
) -> Option<OspfRedistributePolicy> {
    if let Some(pol) = adv.and_then(|a| a.redistribute_policies.get(&source))
        && pol.enabled
    {
        return Some(pol.clone());
    }
    let basic_enabled = match source {
        OspfRedistributeSource::Connected => ospf.redistribute_connected,
        OspfRedistributeSource::Static => ospf.redistribute_static,
        OspfRedistributeSource::Bgp => false,
    };
    basic_enabled.then_some(OspfRedistributePolicy {
        enabled: true,
        route_map: None,
        metric: None,
        metric_type: OspfExternalMetricType::E2,
    })
}

fn seed_default_information_originate(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let Some(def_cfg) = adv.and_then(|a| a.default_information_originate.as_ref()) else {
        return;
    };
    let default_prefix = default_ipv4_prefix();
    let has_non_ospf_default = vrf_rib.routes_for_prefix(default_prefix).is_some_and(|rs| {
        rs.iter().any(|r| {
            !matches!(
                r.protocol,
                RouteProtocol::Ospf
                    | RouteProtocol::OspfInterArea
                    | RouteProtocol::OspfE1
                    | RouteProtocol::OspfE2
            )
        })
    });
    if !def_cfg.always && !has_non_ospf_default {
        return;
    }

    let mut ctx = RoutePolicyContext {
        prefix: default_prefix,
        local_preference: 100,
        metric: def_cfg.metric.unwrap_or(OSPF_DEFAULT_ORIGINATE_METRIC),
        as_path: Vec::new(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: None,
        tag: None,
    };
    if let Some(rm_name) = &def_cfg.route_map {
        let Some(pol) = config.route_policies.get(rm_name) else {
            return;
        };
        if !evaluate_route_policy_with_acls(
            pol,
            &mut ctx,
            &config.prefix_lists,
            &config.community_lists,
            &config.as_path_lists,
            &config.ipv4_acls,
        ) {
            return;
        }
    }

    let kind = match def_cfg.metric_type {
        OspfExternalMetricType::E1 => OspfRouteKind::ExternalE1,
        OspfExternalMetricType::E2 => OspfRouteKind::ExternalE2,
    };
    let normal_area = active_areas
        .iter()
        .copied()
        .find(|&a| effective_area_type(ospf, adv, a) == OspfAreaType::Normal);
    if let Some(area) = normal_area {
        bucket.push((
            default_prefix,
            OspfRouteEntry {
                area,
                kind,
                cost: ctx.metric,
                forwarder_cost: 0,
                nssa_type7: false,
                next_hop: OspfNextHop::Discard,
                locally_originated: true,
            },
        ));
    }
}

fn evaluate_propagated_route(
    r: &OspfDeltaRoute,
    dst_area: u32,
    dst_area_type: OspfAreaType,
    src_is_abr: bool,
    hop_cost: u32,
    default_prefix: IpPrefix,
) -> Option<(OspfRouteKind, bool, u32, u32)> {
    let (new_kind, new_nssa_type7) = match r.kind {
        OspfRouteKind::IntraArea => {
            if r.area == dst_area {
                (OspfRouteKind::IntraArea, false)
            } else if src_is_abr
                && ((dst_area == 0 && r.area != 0) || (dst_area != 0 && r.area == 0))
            {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::InterArea => {
            if r.area == dst_area {
                if dst_area_type.blocks_inter_area_summary() && r.prefix != default_prefix {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else if src_is_abr && dst_area != 0 && r.area == 0 {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::ExternalE1 | OspfRouteKind::ExternalE2 => {
            if r.nssa_type7 {
                if r.area == dst_area && dst_area_type.is_nssa_family() {
                    (r.kind, true)
                } else if src_is_abr && dst_area == 0 && r.area != 0 && r.prefix != default_prefix {
                    // ABR translates non-default NSSA Type-7 LSAs into Type-5 LSAs in Area 0 (RFC 3101 §2.5).
                    (r.kind, false)
                } else {
                    return None;
                }
            } else {
                // Type-5 external LSA: blocked from Stub/TotallyStubby/NSSA/TotallyNssa areas.
                if dst_area_type.blocks_type5_external() {
                    return None;
                }
                (r.kind, false)
            }
        }
    };

    let (new_cost, new_forwarder_cost) = match new_kind {
        OspfRouteKind::ExternalE2 => (r.cost, r.forwarder_cost.saturating_add(hop_cost)),
        OspfRouteKind::IntraArea | OspfRouteKind::InterArea | OspfRouteKind::ExternalE1 => (
            r.cost.saturating_add(hop_cost),
            r.forwarder_cost.saturating_add(hop_cost),
        ),
    };

    Some((new_kind, new_nssa_type7, new_cost, new_forwarder_cost))
}

fn find_active_ospf_iface<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(&'a OspfProcess, u32, u32)> {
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
            return Some((ospf, area, ospf.cost_for_interface(iface_name)));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_prefix(octet: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24).expect("valid prefix"))
    }

    fn sample_entry(cost: u32, adj_idx: u32) -> OspfRouteEntry {
        OspfRouteEntry {
            area: 0,
            cost,
            forwarder_cost: cost,
            next_hop: OspfNextHop::Adjacency(adj_idx),
            kind: OspfRouteKind::IntraArea,
            nssa_type7: false,
            locally_originated: false,
        }
    }

    #[test]
    fn compact_ospf_type_sizes_stay_bounded() {
        assert!(size_of::<OspfNextHop>() <= 16);
        assert!(size_of::<OspfRouteEntry>() <= 32);
        assert!(size_of::<OspfRouteGroup>() <= 40);
        assert!(size_of::<OspfDeltaRoute>() <= 40);
    }

    #[test]
    fn route_group_inline_single_and_ecmp_transitions() {
        let p = sample_prefix(1);
        let mut table = OspfTable::default();
        assert!(insert_ospf_candidate(&mut table, p, sample_entry(10, 0)));
        assert!(matches!(table.get(&p), Some(OspfRouteGroup::Single(_))));

        // Equal-cost ECMP promotes to Multiple; duplicate and worse-cost are ignored.
        assert!(insert_ospf_candidate(&mut table, p, sample_entry(10, 1)));
        assert_eq!(table.get(&p).map(|g| g.as_slice().len()), Some(2));
        assert!(!insert_ospf_candidate(&mut table, p, sample_entry(10, 1)));
        assert!(!insert_ospf_candidate(&mut table, p, sample_entry(20, 2)));

        // Better cost demotes back to inline Single.
        assert!(insert_ospf_candidate(&mut table, p, sample_entry(5, 3)));
        assert_eq!(table.get(&p).map(|g| g.best().cost), Some(5));
    }

    #[test]
    fn route_group_sort_and_dedup_collapses_singleton() {
        let mut grp = OspfRouteGroup::Multiple(vec![sample_entry(10, 0), sample_entry(10, 0)]);
        grp.sort_and_dedup();
        assert!(matches!(grp, OspfRouteGroup::Single(_)));
    }

    #[test]
    fn push_deduped_delta_collapses_ecmp_next_hops() {
        let p = sample_prefix(2);
        let entries = vec![
            sample_entry(10, 0),
            sample_entry(10, 1),
            sample_entry(10, 2),
            sample_entry(10, 3),
        ];
        let mut delta = Vec::new();
        push_deduped_delta(&mut delta, p, &entries);
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].prefix, p);
        assert_eq!(delta[0].cost, 10);

        // Distinct area is preserved.
        let mut area1 = sample_entry(10, 4);
        area1.area = 1;
        let mut mixed = entries;
        mixed.push(area1);
        delta.clear();
        push_deduped_delta(&mut delta, p, &mixed);
        assert_eq!(delta.len(), 2);
    }

    #[test]
    fn table_fingerprint_is_order_independent_and_sensitive() {
        let p1 = sample_prefix(10);
        let p2 = sample_prefix(20);

        let mut t_a = OspfTable::default();
        t_a.insert(p1, OspfRouteGroup::Single(sample_entry(10, 0)));
        t_a.insert(p2, OspfRouteGroup::Single(sample_entry(20, 1)));

        let mut t_b = OspfTable::default();
        t_b.insert(p2, OspfRouteGroup::Single(sample_entry(20, 1)));
        t_b.insert(p1, OspfRouteGroup::Single(sample_entry(10, 0)));

        assert_eq!(fingerprint_ospf_table(&t_a), fingerprint_ospf_table(&t_b));

        // Mutating cost changes fingerprint.
        t_b.insert(p2, OspfRouteGroup::Single(sample_entry(21, 1)));
        assert_ne!(fingerprint_ospf_table(&t_a), fingerprint_ospf_table(&t_b));
    }
}
