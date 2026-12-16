//! EIGRP (RFC 7868) and RIP (RFC 2453) adjacency discovery and fixed-point
//! control-plane convergence.
//!
//! Computes:
//! - Directed EIGRP neighbor adjacencies ([`EigrpAdjacency`]) across active
//!   Layer 3 links validating same VRF, matching AS number, matching K-values,
//!   and non-passive status on both ends.
//! - DUAL-style EIGRP composite metric fixed-point propagation
//!   (`256 * (10_000_000 / min_bw_kbps + total_delay_tens_usec)`), split horizon,
//!   ECMP tie-breaking, and connected/static external redistribution.
//! - RIP fixed-point Bellman-Ford propagation with hop counts `1..=15`,
//!   `16` = infinity, split horizon, ECMP tie-breaking, and redistribution.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{
    DEFAULT_EIGRP_BANDWIDTH_KBPS, DEFAULT_EIGRP_DELAY_TENS_USEC, DEFAULT_VRF, EigrpKValues,
    EigrpProcess, IpPrefix, NeutralConfig, NeutralInterface, RipProcess, SwitchportMode,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};

use crate::control_plane::bgp_allows_redistribute_internal;
use crate::rib::{RibNextHop, RibRoute, RouteProtocol, VrfRib, canonical_prefix};
use crate::route_arena::{PackedVrfRib, RouteArena};

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct RedistSources {
    connected: bool,
    static_routes: bool,
    external_bgp: bool,
    internal_bgp: bool,
}

impl RedistSources {
    const fn matches(self, proto: RouteProtocol) -> bool {
        match proto {
            RouteProtocol::Connected => self.connected,
            RouteProtocol::Static => self.static_routes,
            RouteProtocol::Ebgp => self.external_bgp,
            RouteProtocol::Ibgp => self.internal_bgp,
            _ => false,
        }
    }
}

trait V4RedistRibSource {
    fn for_each_redist_v4(
        &self,
        device_name: &str,
        vrf: &str,
        sources: RedistSources,
        f: impl FnMut(IpPrefix),
    );
}

impl V4RedistRibSource for BTreeMap<String, BTreeMap<String, VrfRib>> {
    fn for_each_redist_v4(
        &self,
        device_name: &str,
        vrf: &str,
        sources: RedistSources,
        mut f: impl FnMut(IpPrefix),
    ) {
        let Some(vrf_rib) = self.get(device_name).and_then(|vrfs| vrfs.get(vrf)) else {
            return;
        };
        for route in vrf_rib.all_routes() {
            if !matches!(route.prefix, IpPrefix::V4(_)) {
                continue;
            }
            if sources.matches(route.protocol) {
                f(route.prefix);
            }
        }
    }
}

impl V4RedistRibSource
    for (
        &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
        &RouteArena,
    )
{
    fn for_each_redist_v4(
        &self,
        device_name: &str,
        vrf: &str,
        sources: RedistSources,
        mut f: impl FnMut(IpPrefix),
    ) {
        let (packed_ribs, route_arena) = *self;
        let Some(packed_rib) = packed_ribs.get(device_name).and_then(|vrfs| vrfs.get(vrf)) else {
            return;
        };
        for entry in packed_rib.iter() {
            if !sources.matches(entry.protocol()) {
                continue;
            }
            if let Some(prefix @ IpPrefix::V4(_)) = route_arena.prefixes.get(entry.prefix) {
                f(prefix);
            }
        }
    }
}

/// Maximum usable hop count in RIP (`1..=15`; `16` denotes infinity).
pub const RIP_MAX_HOPS: u32 = 15;

/// RIP infinity hop count (`16` = unreachable).
pub const RIP_INFINITY: u32 = 16;

/// Established directed EIGRP neighbor adjacency between two Layer 3 interfaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EigrpAdjacency {
    /// Local device hostname.
    pub node: String,
    /// VRF owning the EIGRP process and interface.
    pub vrf: String,
    /// Local interface name.
    pub interface: String,
    /// Local primary IP address on the link.
    pub ip: IpAddr,
    /// EIGRP autonomous system number.
    pub asn: u32,
    /// Remote neighbor device hostname.
    pub remote_node: String,
    /// Remote neighbor interface name.
    pub remote_interface: String,
    /// Remote neighbor IP address on the link.
    pub remote_ip: IpAddr,
    /// Effective local interface bandwidth in kbps.
    pub bandwidth_kbps: u32,
    /// Effective local interface delay in tens of microseconds.
    pub delay_tens_usec: u32,
}

/// Internal EIGRP route state tracked during fixed-point convergence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EigrpRouteEntry {
    /// Canonical destination prefix.
    pub prefix: IpPrefix,
    /// `false` for internal EIGRP (AD 90), `true` for redistributed external EIGRP (AD 170).
    pub is_external: bool,
    /// Administrative distance applied when installing into the RIB.
    pub admin_distance: u8,
    /// Minimum bandwidth in kbps along the path.
    pub min_bw_kbps: u32,
    /// Cumulative delay in tens of microseconds along the path.
    pub total_delay_tens_usec: u32,
    /// EIGRP classic composite metric (`256 * (10_000_000 / min_bw + total_delay)`).
    pub metric: u32,
    /// Egress interface name (`None` for locally originated routes).
    pub egress_iface: Option<String>,
    /// Next-hop neighbor IP (`None` for locally originated routes).
    pub next_hop_ip: Option<IpAddr>,
    /// Neighbor node that advertised this route (used for split horizon).
    pub advertiser_node: Option<String>,
}

/// Internal RIP route state tracked during fixed-point convergence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RipRouteEntry {
    /// Canonical destination prefix.
    pub prefix: IpPrefix,
    /// Administrative distance applied when installing into the RIB (default `120`).
    pub admin_distance: u8,
    /// Hop count (`0` for locally originated, `1..=15` for learned routes).
    pub hops: u32,
    /// Egress interface name (`None` for locally originated routes).
    pub egress_iface: Option<String>,
    /// Next-hop neighbor IP (`None` for locally originated routes).
    pub next_hop_ip: Option<IpAddr>,
    /// Neighbor node that advertised this route (used for split horizon).
    pub advertiser_node: Option<String>,
}

/// Per-`(node, vrf)` EIGRP routing table indexed by `(asn, prefix)` -> ECMP best routes.
pub type EigrpTables = BTreeMap<(String, String), BTreeMap<(u32, IpPrefix), Vec<EigrpRouteEntry>>>;

/// Per-`(node, vrf)` RIP routing table indexed by `prefix` -> ECMP best routes.
pub type RipTables = BTreeMap<(String, String), BTreeMap<IpPrefix, Vec<RipRouteEntry>>>;

/// Computes the classic EIGRP composite metric:
/// `256 * (k1 * (10_000_000 / min_bw_kbps) + k3 * total_delay_tens_usec)`.
///
/// With default K-values (`k1 = 1, k3 = 1`), this evaluates to
/// `256 * (10_000_000 / min_bw_kbps + total_delay_tens_usec)`.
#[must_use]
pub fn eigrp_composite_metric(
    min_bw_kbps: u32,
    total_delay_tens_usec: u32,
    k_values: EigrpKValues,
) -> u32 {
    let bw = u64::from(min_bw_kbps.max(1));
    let bw_term = u64::from(k_values.k1).saturating_mul(10_000_000 / bw);
    let delay_term = u64::from(k_values.k3).saturating_mul(u64::from(total_delay_tens_usec));
    let raw = 256u64.saturating_mul(bw_term.saturating_add(delay_term));
    u32::try_from(raw).unwrap_or(u32::MAX)
}

fn effective_interface_bw_delay(iface: &NeutralInterface) -> (u32, u32) {
    let bw = iface
        .eigrp
        .as_ref()
        .and_then(|e| e.bandwidth_kbps)
        .filter(|&b| b > 0)
        .unwrap_or(DEFAULT_EIGRP_BANDWIDTH_KBPS);
    let delay = iface
        .eigrp
        .as_ref()
        .and_then(|e| e.delay_tens_usec)
        .unwrap_or(DEFAULT_EIGRP_DELAY_TENS_USEC);
    (bw, delay)
}

const fn is_active_l3_interface(iface: &NeutralInterface) -> bool {
    iface.enabled
        && iface.bundle_id.is_none()
        && !matches!(
            iface.switchport_mode,
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        )
}

fn interface_matches_eigrp_process(iface: &NeutralInterface, proc: &EigrpProcess) -> bool {
    if !is_active_l3_interface(iface) {
        return false;
    }
    let vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF);
    if vrf != proc.vrf {
        return false;
    }
    if iface.eigrp.as_ref().and_then(|e| e.asn) == Some(proc.asn) {
        return true;
    }
    iface
        .ipv4_addresses
        .iter()
        .any(|p| proc.matches_ipv4(p.addr()))
}

fn interface_matches_rip_process(iface: &NeutralInterface, proc: &RipProcess) -> bool {
    if !is_active_l3_interface(iface) {
        return false;
    }
    let vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF);
    if vrf != proc.vrf {
        return false;
    }
    iface
        .ipv4_addresses
        .iter()
        .any(|p| proc.matches_ipv4(p.addr()))
}

fn matching_eigrp_processes<'a>(
    config: &'a NeutralConfig,
    iface: &'a NeutralInterface,
) -> Vec<&'a EigrpProcess> {
    config
        .eigrp_processes
        .iter()
        .filter(|proc| interface_matches_eigrp_process(iface, proc))
        .collect()
}

/// Computes all established directed EIGRP neighbor adjacencies across active
/// Layer 3 edges in `snapshot` and `topology`.
///
/// An adjacency forms when both endpoints:
/// - Are distinct devices on an active Layer 3 edge in the same VRF
/// - Participate in an EIGRP process with the same AS number
/// - Have identical [`EigrpKValues`]
/// - Are both non-passive
#[must_use]
pub fn compute_eigrp_adjacencies(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> Vec<EigrpAdjacency> {
    let mut adjacencies = Vec::new();
    let mut seen: BTreeSet<(String, String, u32, String, String)> = BTreeSet::new();

    for edge in topology.layer3.edges() {
        if edge.node1.node == edge.node2.node || !edge.ip1.is_ipv4() || !edge.ip2.is_ipv4() {
            continue;
        }
        let (Some(dev1), Some(dev2)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let (Some(iface1), Some(iface2)) = (
            dev1.model.interfaces.get(&edge.node1.interface),
            dev2.model.interfaces.get(&edge.node2.interface),
        ) else {
            continue;
        };

        let procs1 = matching_eigrp_processes(&dev1.model, iface1);
        let procs2 = matching_eigrp_processes(&dev2.model, iface2);
        let (bw1, delay1) = effective_interface_bw_delay(iface1);

        for p1 in &procs1 {
            if p1.is_interface_passive(&iface1.name, iface1.eigrp.as_ref()) {
                continue;
            }
            for p2 in &procs2 {
                if p1.vrf != p2.vrf || p1.asn != p2.asn || p1.k_values != p2.k_values {
                    continue;
                }
                if p2.is_interface_passive(&iface2.name, iface2.eigrp.as_ref()) {
                    continue;
                }
                let key = (
                    edge.node1.node.clone(),
                    edge.node1.interface.clone(),
                    p1.asn,
                    edge.node2.node.clone(),
                    edge.node2.interface.clone(),
                );
                if seen.insert(key) {
                    adjacencies.push(EigrpAdjacency {
                        node: edge.node1.node.clone(),
                        vrf: p1.vrf.clone(),
                        interface: edge.node1.interface.clone(),
                        ip: edge.ip1,
                        asn: p1.asn,
                        remote_node: edge.node2.node.clone(),
                        remote_interface: edge.node2.interface.clone(),
                        remote_ip: edge.ip2,
                        bandwidth_kbps: bw1,
                        delay_tens_usec: delay1,
                    });
                }
            }
        }
    }

    adjacencies.sort();
    adjacencies.dedup();
    adjacencies
}

/// Computes one fixed-point iteration of EIGRP DUAL-style composite metric tables
/// across all devices in `snapshot`.
#[must_use]
pub fn compute_next_eigrp_tables(
    snapshot: &NetworkSnapshot,
    adjacencies: &[EigrpAdjacency],
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev: &EigrpTables,
) -> EigrpTables {
    compute_next_eigrp_tables_with_source(snapshot, adjacencies, ribs, prev)
}

fn compute_next_eigrp_tables_with_source<S: V4RedistRibSource>(
    snapshot: &NetworkSnapshot,
    adjacencies: &[EigrpAdjacency],
    ribs: &S,
    prev: &EigrpTables,
) -> EigrpTables {
    let mut candidates: EigrpTables = BTreeMap::new();
    let proc_index = originate_eigrp_routes(snapshot, ribs, None, &mut candidates);
    propagate_eigrp_routes(adjacencies, &proc_index, prev, None, &mut candidates);
    select_best_eigrp_routes(candidates)
}

/// Incrementally advances `eigrp_tables` in place for dirty `(node, vrf)` pairs only,
/// returning the set of `(node, vrf)` keys whose EIGRP table changed on this iteration.
#[allow(clippy::too_many_arguments)]
pub(crate) fn step_eigrp_tables_dirty(
    iter: usize,
    snapshot: &NetworkSnapshot,
    adjacencies: &[EigrpAdjacency],
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<(String, String)>,
    prev_dirty_eigrp_vrfs: &FxHashSet<(String, String)>,
    eigrp_tables: &mut EigrpTables,
) -> FxHashSet<(String, String)> {
    let rib_source = (packed_ribs, route_arena);
    if iter == 1 {
        let next =
            compute_next_eigrp_tables_with_source(snapshot, adjacencies, &rib_source, eigrp_tables);
        let mut changed = FxHashSet::default();
        for (key, val) in &next {
            if eigrp_tables.get(key) != Some(val) {
                changed.insert(key.clone());
            }
        }
        for key in eigrp_tables.keys() {
            if !next.contains_key(key) {
                changed.insert(key.clone());
            }
        }
        *eigrp_tables = next;
        return changed;
    }

    let mut dirty_keys: FxHashSet<(String, String)> = FxHashSet::default();
    for key in prev_dirty_rib_vrfs {
        if let Some(dev) = snapshot.devices().get(&key.0)
            && dev.model.eigrp_processes.iter().any(|p| {
                p.vrf == key.1
                    && (p.redistribute_connected || p.redistribute_static || p.redistribute_bgp)
            })
        {
            dirty_keys.insert(key.clone());
        }
    }
    if !prev_dirty_eigrp_vrfs.is_empty() {
        for adj in adjacencies {
            if prev_dirty_eigrp_vrfs.contains(&(adj.remote_node.clone(), adj.vrf.clone())) {
                dirty_keys.insert((adj.node.clone(), adj.vrf.clone()));
            }
        }
    }
    if dirty_keys.is_empty() {
        return FxHashSet::default();
    }

    let mut candidates: EigrpTables = BTreeMap::new();
    let proc_index =
        originate_eigrp_routes(snapshot, &rib_source, Some(&dirty_keys), &mut candidates);
    propagate_eigrp_routes(
        adjacencies,
        &proc_index,
        eigrp_tables,
        Some(&dirty_keys),
        &mut candidates,
    );
    let mut ranked = select_best_eigrp_routes(candidates);

    let mut changed = FxHashSet::default();
    for key in dirty_keys {
        let next_entry = ranked.remove(&key);
        if eigrp_tables.get(&key) != next_entry.as_ref() {
            changed.insert(key.clone());
            if let Some(val) = next_entry {
                eigrp_tables.insert(key, val);
            } else {
                eigrp_tables.remove(&key);
            }
        }
    }
    changed
}

fn originate_eigrp_routes<'a, S: V4RedistRibSource>(
    snapshot: &'a NetworkSnapshot,
    ribs: &S,
    dirty_filter: Option<&FxHashSet<(String, String)>>,
    candidates: &mut EigrpTables,
) -> BTreeMap<(&'a str, &'a str, u32), &'a EigrpProcess> {
    let mut proc_index: BTreeMap<(&'a str, &'a str, u32), &'a EigrpProcess> = BTreeMap::new();

    for (device_name, device) in snapshot.devices() {
        for proc in &device.model.eigrp_processes {
            let key = (device_name.clone(), proc.vrf.clone());
            if let Some(filter) = dirty_filter
                && !filter.contains(&key)
            {
                continue;
            }
            proc_index.insert((device_name.as_str(), proc.vrf.as_str(), proc.asn), proc);
            let table = candidates.entry(key).or_default();
            let internal_prefixes = originate_eigrp_internal(&device.model, proc, table);
            originate_eigrp_external(
                device_name,
                &device.model,
                proc,
                ribs,
                &internal_prefixes,
                table,
            );
        }
    }

    proc_index
}

fn originate_eigrp_internal(
    model: &NeutralConfig,
    proc: &EigrpProcess,
    table: &mut BTreeMap<(u32, IpPrefix), Vec<EigrpRouteEntry>>,
) -> BTreeSet<IpPrefix> {
    let mut internal_prefixes = BTreeSet::new();
    for iface in model.interfaces.values() {
        if !interface_matches_eigrp_process(iface, proc) {
            continue;
        }
        let (bw, delay) = effective_interface_bw_delay(iface);
        let metric = eigrp_composite_metric(bw, delay, proc.k_values);
        for addr in &iface.ipv4_addresses {
            let prefix = canonical_prefix(IpPrefix::V4(*addr));
            internal_prefixes.insert(prefix);
            table
                .entry((proc.asn, prefix))
                .or_default()
                .push(EigrpRouteEntry {
                    prefix,
                    is_external: false,
                    admin_distance: proc.internal_ad,
                    min_bw_kbps: bw,
                    total_delay_tens_usec: delay,
                    metric,
                    egress_iface: None,
                    next_hop_ip: None,
                    advertiser_node: None,
                });
        }
    }
    internal_prefixes
}

fn originate_eigrp_external<S: V4RedistRibSource>(
    device_name: &str,
    model: &NeutralConfig,
    proc: &EigrpProcess,
    ribs: &S,
    internal_prefixes: &BTreeSet<IpPrefix>,
    table: &mut BTreeMap<(u32, IpPrefix), Vec<EigrpRouteEntry>>,
) {
    if !proc.redistribute_connected && !proc.redistribute_static && !proc.redistribute_bgp {
        return;
    }
    let sources = RedistSources {
        connected: proc.redistribute_connected,
        static_routes: proc.redistribute_static,
        external_bgp: proc.redistribute_bgp,
        internal_bgp: proc.redistribute_bgp && bgp_allows_redistribute_internal(model, &proc.vrf),
    };
    let seed_metric = eigrp_composite_metric(
        DEFAULT_EIGRP_BANDWIDTH_KBPS,
        DEFAULT_EIGRP_DELAY_TENS_USEC,
        proc.k_values,
    );
    ribs.for_each_redist_v4(device_name, &proc.vrf, sources, |prefix| {
        if internal_prefixes.contains(&prefix) {
            return;
        }
        table
            .entry((proc.asn, prefix))
            .or_default()
            .push(EigrpRouteEntry {
                prefix,
                is_external: true,
                admin_distance: proc.external_ad,
                min_bw_kbps: DEFAULT_EIGRP_BANDWIDTH_KBPS,
                total_delay_tens_usec: DEFAULT_EIGRP_DELAY_TENS_USEC,
                metric: seed_metric,
                egress_iface: None,
                next_hop_ip: None,
                advertiser_node: None,
            });
    });
}

fn propagate_eigrp_routes(
    adjacencies: &[EigrpAdjacency],
    proc_index: &BTreeMap<(&str, &str, u32), &EigrpProcess>,
    prev: &EigrpTables,
    dirty_filter: Option<&FxHashSet<(String, String)>>,
    candidates: &mut EigrpTables,
) {
    for adj in adjacencies {
        let local_key = (adj.node.clone(), adj.vrf.clone());
        if let Some(filter) = dirty_filter
            && !filter.contains(&local_key)
        {
            continue;
        }
        let Some(local_proc) = proc_index.get(&(adj.node.as_str(), adj.vrf.as_str(), adj.asn))
        else {
            continue;
        };
        let Some(remote_table) = prev.get(&(adj.remote_node.clone(), adj.vrf.clone())) else {
            continue;
        };
        let local_table = candidates.entry(local_key).or_default();

        for ((asn, prefix), remote_routes) in remote_table {
            if *asn != adj.asn {
                continue;
            }
            for remote_route in remote_routes {
                if remote_route.advertiser_node.as_deref() == Some(adj.node.as_str()) {
                    continue;
                }
                let new_min_bw = remote_route.min_bw_kbps.min(adj.bandwidth_kbps);
                let new_total_delay = remote_route
                    .total_delay_tens_usec
                    .saturating_add(adj.delay_tens_usec);
                let new_metric =
                    eigrp_composite_metric(new_min_bw, new_total_delay, local_proc.k_values);
                let ad = if remote_route.is_external {
                    local_proc.external_ad
                } else {
                    local_proc.internal_ad
                };
                local_table
                    .entry((adj.asn, *prefix))
                    .or_default()
                    .push(EigrpRouteEntry {
                        prefix: *prefix,
                        is_external: remote_route.is_external,
                        admin_distance: ad,
                        min_bw_kbps: new_min_bw,
                        total_delay_tens_usec: new_total_delay,
                        metric: new_metric,
                        egress_iface: Some(adj.interface.clone()),
                        next_hop_ip: Some(adj.remote_ip),
                        advertiser_node: Some(adj.remote_node.clone()),
                    });
            }
        }
    }
}

fn select_best_eigrp_routes(candidates: EigrpTables) -> EigrpTables {
    let mut next: EigrpTables = BTreeMap::new();
    for (node_vrf, prefix_map) in candidates {
        let mut selected = BTreeMap::new();
        for (asn_prefix, mut entries) in prefix_map {
            let Some(best_key) = entries
                .iter()
                .map(|r| (r.is_external, r.admin_distance, r.metric))
                .min()
            else {
                continue;
            };
            entries.retain(|r| (r.is_external, r.admin_distance, r.metric) == best_key);
            entries.sort();
            entries.dedup_by(|a, b| {
                a.egress_iface == b.egress_iface && a.next_hop_ip == b.next_hop_ip
            });
            selected.insert(asn_prefix, entries);
        }
        if !selected.is_empty() {
            next.insert(node_vrf, selected);
        }
    }
    next
}

/// Appends remote EIGRP routes for `device_name` into `dynamic_by_vrf`.
pub fn append_eigrp_rib_routes(
    device_name: &str,
    tables: &EigrpTables,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((node, vrf), routes_by_key) in tables
        .range(lower..)
        .take_while(|((n, _), _)| n == device_name)
    {
        debug_assert_eq!(node, device_name);
        let out = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for routes in routes_by_key.values() {
            for r in routes {
                let (Some(iface), Some(nh_ip)) = (&r.egress_iface, r.next_hop_ip) else {
                    continue;
                };
                out.push(RibRoute {
                    prefix: r.prefix,
                    protocol: if r.is_external {
                        RouteProtocol::EigrpExternal
                    } else {
                        RouteProtocol::EigrpInternal
                    },
                    admin_distance: r.admin_distance,
                    metric: r.metric,
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: iface.clone(),
                        address: nh_ip,
                    },
                    tag: None,
                });
            }
        }
    }
}

/// Directed RIP neighbor link between two non-passive RIP interfaces in the same VRF.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RipPeering {
    node: String,
    vrf: String,
    interface: String,
    remote_node: String,
    remote_ip: IpAddr,
}

pub(crate) fn compute_rip_peerings(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> Vec<RipPeering> {
    let mut peerings = Vec::new();
    for edge in topology.layer3.edges() {
        if edge.node1.node == edge.node2.node || !edge.ip1.is_ipv4() || !edge.ip2.is_ipv4() {
            continue;
        }
        let (Some(dev1), Some(dev2)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let (Some(iface1), Some(iface2)) = (
            dev1.model.interfaces.get(&edge.node1.interface),
            dev2.model.interfaces.get(&edge.node2.interface),
        ) else {
            continue;
        };
        let vrf1 = iface1.vrf.as_deref().unwrap_or(DEFAULT_VRF);
        let vrf2 = iface2.vrf.as_deref().unwrap_or(DEFAULT_VRF);
        if vrf1 != vrf2 {
            continue;
        }

        let active1 = dev1.model.rip_processes.iter().any(|p| {
            interface_matches_rip_process(iface1, p) && !p.is_interface_passive(&iface1.name)
        });
        let active2 = dev2.model.rip_processes.iter().any(|p| {
            interface_matches_rip_process(iface2, p) && !p.is_interface_passive(&iface2.name)
        });

        if active1 && active2 {
            peerings.push(RipPeering {
                node: edge.node1.node.clone(),
                vrf: vrf1.to_string(),
                interface: edge.node1.interface.clone(),
                remote_node: edge.node2.node.clone(),
                remote_ip: edge.ip2,
            });
        }
    }
    peerings.sort();
    peerings.dedup();
    peerings
}

/// Computes one fixed-point Bellman-Ford iteration of RIP routing tables across
/// all devices in `snapshot` (`1..=15` hops, `16` = infinity, split horizon, ECMP).
#[must_use]
pub fn compute_next_rip_tables(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev: &RipTables,
) -> RipTables {
    let mut candidates: RipTables = BTreeMap::new();
    let ad_by_node_vrf = originate_rip_routes(snapshot, ribs, None, &mut candidates);
    let peerings = compute_rip_peerings(snapshot, topology);
    propagate_rip_routes(&peerings, &ad_by_node_vrf, prev, None, &mut candidates);
    select_best_rip_routes(candidates)
}

/// Incrementally advances `rip_tables` in place for dirty `(node, vrf)` pairs only,
/// returning the set of `(node, vrf)` keys whose RIP table changed on this iteration.
#[allow(clippy::too_many_arguments)]
pub(crate) fn step_rip_tables_dirty(
    iter: usize,
    snapshot: &NetworkSnapshot,
    peerings: &[RipPeering],
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &FxHashSet<(String, String)>,
    prev_rip_changed_keys: &FxHashSet<(String, String)>,
    rip_tables: &mut RipTables,
) -> FxHashSet<(String, String)> {
    let rib_source = (packed_ribs, route_arena);
    if iter == 1 {
        let mut candidates: RipTables = BTreeMap::new();
        let ad_by_node_vrf = originate_rip_routes(snapshot, &rib_source, None, &mut candidates);
        propagate_rip_routes(peerings, &ad_by_node_vrf, rip_tables, None, &mut candidates);
        let next = select_best_rip_routes(candidates);
        let mut changed = FxHashSet::default();
        for (key, val) in &next {
            if rip_tables.get(key) != Some(val) {
                changed.insert(key.clone());
            }
        }
        for key in rip_tables.keys() {
            if !next.contains_key(key) {
                changed.insert(key.clone());
            }
        }
        *rip_tables = next;
        return changed;
    }

    let mut dirty_keys: FxHashSet<(String, String)> = FxHashSet::default();
    for key in prev_dirty_rib_vrfs {
        if let Some(dev) = snapshot.devices().get(&key.0)
            && dev
                .model
                .rip_processes
                .iter()
                .any(|p| p.vrf == key.1 && (p.redistribute_connected || p.redistribute_static))
        {
            dirty_keys.insert(key.clone());
        }
    }
    if !prev_rip_changed_keys.is_empty() {
        for peer in peerings {
            if prev_rip_changed_keys.contains(&(peer.remote_node.clone(), peer.vrf.clone())) {
                dirty_keys.insert((peer.node.clone(), peer.vrf.clone()));
            }
        }
    }
    if dirty_keys.is_empty() {
        return FxHashSet::default();
    }

    let mut candidates: RipTables = BTreeMap::new();
    let ad_by_node_vrf =
        originate_rip_routes(snapshot, &rib_source, Some(&dirty_keys), &mut candidates);
    propagate_rip_routes(
        peerings,
        &ad_by_node_vrf,
        rip_tables,
        Some(&dirty_keys),
        &mut candidates,
    );
    let mut ranked = select_best_rip_routes(candidates);

    let mut changed = FxHashSet::default();
    for key in dirty_keys {
        let next_entry = ranked.remove(&key);
        if rip_tables.get(&key) != next_entry.as_ref() {
            changed.insert(key.clone());
            if let Some(val) = next_entry {
                rip_tables.insert(key, val);
            } else {
                rip_tables.remove(&key);
            }
        }
    }
    changed
}

fn originate_rip_routes<'a, S: V4RedistRibSource>(
    snapshot: &'a NetworkSnapshot,
    ribs: &S,
    dirty_filter: Option<&FxHashSet<(String, String)>>,
    candidates: &mut RipTables,
) -> BTreeMap<(&'a str, &'a str), u8> {
    let mut ad_by_node_vrf: BTreeMap<(&'a str, &'a str), u8> = BTreeMap::new();

    for (device_name, device) in snapshot.devices() {
        for proc in &device.model.rip_processes {
            let key = (device_name.clone(), proc.vrf.clone());
            if let Some(filter) = dirty_filter
                && !filter.contains(&key)
            {
                continue;
            }
            ad_by_node_vrf.insert(
                (device_name.as_str(), proc.vrf.as_str()),
                proc.admin_distance,
            );
            let table = candidates.entry(key).or_default();

            for iface in device.model.interfaces.values() {
                if !interface_matches_rip_process(iface, proc) {
                    continue;
                }
                for addr in &iface.ipv4_addresses {
                    let prefix = canonical_prefix(IpPrefix::V4(*addr));
                    table.entry(prefix).or_default().push(RipRouteEntry {
                        prefix,
                        admin_distance: proc.admin_distance,
                        hops: 0,
                        egress_iface: None,
                        next_hop_ip: None,
                        advertiser_node: None,
                    });
                }
            }

            if proc.redistribute_connected || proc.redistribute_static {
                ribs.for_each_redist_v4(
                    device_name,
                    &proc.vrf,
                    RedistSources {
                        connected: proc.redistribute_connected,
                        static_routes: proc.redistribute_static,
                        external_bgp: false,
                        internal_bgp: false,
                    },
                    |prefix| {
                        table.entry(prefix).or_default().push(RipRouteEntry {
                            prefix,
                            admin_distance: proc.admin_distance,
                            hops: 0,
                            egress_iface: None,
                            next_hop_ip: None,
                            advertiser_node: None,
                        });
                    },
                );
            }
        }
    }

    ad_by_node_vrf
}

fn propagate_rip_routes(
    peerings: &[RipPeering],
    ad_by_node_vrf: &BTreeMap<(&str, &str), u8>,
    prev: &RipTables,
    dirty_filter: Option<&FxHashSet<(String, String)>>,
    candidates: &mut RipTables,
) {
    for peer in peerings {
        let local_key = (peer.node.clone(), peer.vrf.clone());
        if let Some(filter) = dirty_filter
            && !filter.contains(&local_key)
        {
            continue;
        }
        let Some(&local_ad) = ad_by_node_vrf.get(&(peer.node.as_str(), peer.vrf.as_str())) else {
            continue;
        };
        let Some(remote_table) = prev.get(&(peer.remote_node.clone(), peer.vrf.clone())) else {
            continue;
        };
        let local_table = candidates.entry(local_key).or_default();

        for (prefix, remote_routes) in remote_table {
            for remote_route in remote_routes {
                if remote_route.advertiser_node.as_deref() == Some(peer.node.as_str()) {
                    continue;
                }
                let next_hops = remote_route.hops.saturating_add(1);
                if next_hops >= RIP_INFINITY {
                    continue;
                }
                local_table.entry(*prefix).or_default().push(RipRouteEntry {
                    prefix: *prefix,
                    admin_distance: local_ad,
                    hops: next_hops,
                    egress_iface: Some(peer.interface.clone()),
                    next_hop_ip: Some(peer.remote_ip),
                    advertiser_node: Some(peer.remote_node.clone()),
                });
            }
        }
    }
}

fn select_best_rip_routes(candidates: RipTables) -> RipTables {
    let mut next: RipTables = BTreeMap::new();
    for (node_vrf, prefix_map) in candidates {
        let mut selected = BTreeMap::new();
        for (prefix, mut entries) in prefix_map {
            let Some(best_key) = entries.iter().map(|r| (r.hops, r.admin_distance)).min() else {
                continue;
            };
            entries.retain(|r| (r.hops, r.admin_distance) == best_key);
            entries.sort();
            entries.dedup_by(|a, b| {
                a.egress_iface == b.egress_iface && a.next_hop_ip == b.next_hop_ip
            });
            selected.insert(prefix, entries);
        }
        if !selected.is_empty() {
            next.insert(node_vrf, selected);
        }
    }
    next
}

/// Appends remote RIP routes (`hops >= 1`) for `device_name` into `dynamic_by_vrf`.
pub fn append_rip_rib_routes(
    device_name: &str,
    tables: &RipTables,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    let lower = (device_name.to_string(), String::new());
    for ((node, vrf), routes_by_prefix) in tables
        .range(lower..)
        .take_while(|((n, _), _)| n == device_name)
    {
        debug_assert_eq!(node, device_name);
        let out = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for routes in routes_by_prefix.values() {
            for r in routes {
                let (Some(iface), Some(nh_ip)) = (&r.egress_iface, r.next_hop_ip) else {
                    continue;
                };
                out.push(RibRoute {
                    prefix: r.prefix,
                    protocol: RouteProtocol::Rip,
                    admin_distance: r.admin_distance,
                    metric: r.hops,
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: iface.clone(),
                        address: nh_ip,
                    },
                    tag: None,
                });
            }
        }
    }
}
