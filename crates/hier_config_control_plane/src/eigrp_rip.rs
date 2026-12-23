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
    DEFAULT_EIGRP_BANDWIDTH_KBPS, DEFAULT_EIGRP_DELAY_TENS_USEC, DEFAULT_EIGRP_LOAD,
    DEFAULT_EIGRP_RELIABILITY, DEFAULT_VRF, EigrpKValues, EigrpProcess, IpPrefix, NeutralConfig,
    NeutralInterface, RipProcess, RoutePolicyContext, SwitchportMode,
    evaluate_route_policy_with_acls,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::control_plane::bgp_allows_redistribute_internal;
use crate::dense_bitset::DenseBitSet;
use crate::rib::{RibNextHop, RibRoute, RouteProtocol, VrfRib, canonical_prefix};
use crate::route_arena::{PackedVrfRib, RouteArena};

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct RedistSources {
    connected: bool,
    static_routes: bool,
    external_bgp: bool,
    internal_bgp: bool,
    ospf: bool,
}

impl RedistSources {
    const fn matches(self, proto: RouteProtocol) -> bool {
        match proto {
            RouteProtocol::Connected => self.connected,
            RouteProtocol::Static => self.static_routes,
            RouteProtocol::Ebgp => self.external_bgp,
            RouteProtocol::Ibgp => self.internal_bgp,
            RouteProtocol::Ospf
            | RouteProtocol::OspfInterArea
            | RouteProtocol::OspfE1
            | RouteProtocol::OspfE2 => self.ospf,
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
        f: impl FnMut(IpPrefix, RouteProtocol, u32),
    );
}

impl V4RedistRibSource for BTreeMap<String, BTreeMap<String, VrfRib>> {
    fn for_each_redist_v4(
        &self,
        device_name: &str,
        vrf: &str,
        sources: RedistSources,
        mut f: impl FnMut(IpPrefix, RouteProtocol, u32),
    ) {
        let Some(vrf_rib) = self.get(device_name).and_then(|vrfs| vrfs.get(vrf)) else {
            return;
        };
        for route in vrf_rib.all_routes() {
            if !matches!(route.prefix, IpPrefix::V4(_)) {
                continue;
            }
            if sources.matches(route.protocol) {
                f(route.prefix, route.protocol, route.metric);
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
        mut f: impl FnMut(IpPrefix, RouteProtocol, u32),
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
                let (metric, _tag) = packed_rib.decode_metric_tag(*entry);
                f(prefix, entry.protocol(), metric);
            }
        }
    }
}

/// Maximum usable hop count in RIP (`1..=15`; `16` denotes infinity).
pub const RIP_MAX_HOPS: u32 = 15;

/// RIP infinity hop count (`16` = unreachable).
pub const RIP_INFINITY: u32 = 16;

/// Default RIP redistribution seed hop count when `default-metric` is omitted.
pub const RIP_DEFAULT_REDISTRIBUTE_METRIC: u32 = 1;

/// EIGRP wide-metric scaling constant (`65536` per RFC 7868 §5.6).
pub const EIGRP_WIDE_SCALE: u64 = 65_536;

pub use hier_config_ir::{
    RouteMetricMatch as EigrpMetricMatch, RouteSourceProtocol as EigrpSourceProtocol,
};

/// Combined EIGRP route-map match rule supporting `match metric [external] <val> [+- <dev>]`
/// and `match source-protocol <proto>` for external EIGRP route filtering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EigrpExternalRouteMatchRule {
    /// Optional metric/deviation match clause.
    pub metric_match: Option<EigrpMetricMatch>,
    /// Allowed source protocols (empty means any source protocol matches).
    pub source_protocols: BTreeSet<EigrpSourceProtocol>,
}

impl EigrpExternalRouteMatchRule {
    /// Returns `true` if `route` originated from `source_protocol` matches all configured clauses.
    #[must_use]
    pub fn matches_route(
        &self,
        route: &EigrpRouteEntry,
        source_protocol: EigrpSourceProtocol,
    ) -> bool {
        if let Some(mm) = self.metric_match
            && !mm.matches(route.metric, route.is_external)
        {
            return false;
        }
        self.source_protocols.is_empty() || self.source_protocols.contains(&source_protocol)
    }
}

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

/// Per-`(asn, prefix)` EIGRP table for a single `(node, vrf)`.
type EigrpVrfTable = BTreeMap<(u32, IpPrefix), Vec<EigrpRouteEntry>>;

/// Per-`(node, vrf)` EIGRP routing table indexed by `(asn, prefix)` -> ECMP best routes.
pub type EigrpTables = BTreeMap<(String, String), EigrpVrfTable>;

/// Per-`(node, vrf)` RIP routing table indexed by `prefix` -> ECMP best routes.
pub type RipTables = BTreeMap<(String, String), BTreeMap<IpPrefix, Vec<RipRouteEntry>>>;

fn apply_k4_k5(base: u64, reliability: u8, k_values: EigrpKValues) -> u64 {
    if k_values.k5 != 0 {
        let rel_denom = u64::from(reliability)
            .saturating_add(u64::from(k_values.k4))
            .max(1);
        base.saturating_mul(u64::from(k_values.k5)) / rel_denom
    } else {
        base
    }
}

fn k1_k2_bw_sum(scaled_bw: u64, load: u8, k_values: EigrpKValues) -> u64 {
    let bw_term = u64::from(k_values.k1).saturating_mul(scaled_bw);
    let load_denom = 256u64.saturating_sub(u64::from(load)).max(1);
    let load_term = u64::from(k_values.k2).saturating_mul(scaled_bw) / load_denom;
    bw_term.saturating_add(load_term)
}

/// Computes the full RFC 7868 §5.5 classic EIGRP composite metric using K1–K5 weights,
/// link `load` (`1..=255`, default `1`), and link `reliability` (`1..=255`, default `255`):
///
/// - `base = k1 * (10_000_000 / min_bw) + (k2 * (10_000_000 / min_bw)) / (256 - load) + k3 * delay`
/// - If `k5 != 0`: `metric = 256 * (base * k5 / (reliability + k4))`
/// - Else: `metric = 256 * base`
#[must_use]
pub fn eigrp_composite_metric_full(
    min_bw_kbps: u32,
    total_delay_tens_usec: u32,
    load: u8,
    reliability: u8,
    k_values: EigrpKValues,
) -> u32 {
    let scaled_bw = 10_000_000 / u64::from(min_bw_kbps.max(1));
    let delay_term = u64::from(k_values.k3).saturating_mul(u64::from(total_delay_tens_usec));
    let base = k1_k2_bw_sum(scaled_bw, load, k_values).saturating_add(delay_term);
    let raw = 256u64.saturating_mul(apply_k4_k5(base, reliability, k_values));
    u32::try_from(raw).unwrap_or(u32::MAX)
}

/// Computes the classic EIGRP composite metric with default link load (`1`) and
/// reliability (`255`) using all K1–K5 coefficients in `k_values`.
///
/// With default K-values (`k1 = 1, k2 = 0, k3 = 1, k4 = 0, k5 = 0`), this evaluates to
/// `256 * (10_000_000 / min_bw_kbps + total_delay_tens_usec)`.
#[must_use]
pub fn eigrp_composite_metric(
    min_bw_kbps: u32,
    total_delay_tens_usec: u32,
    k_values: EigrpKValues,
) -> u32 {
    eigrp_composite_metric_full(
        min_bw_kbps,
        total_delay_tens_usec,
        DEFAULT_EIGRP_LOAD,
        DEFAULT_EIGRP_RELIABILITY,
        k_values,
    )
}

/// Computes the RFC 7868 §5.6 EIGRP wide composite metric supporting K1–K6 weights
/// (including K6 extended attributes such as jitter/energy) with `65536` scaling.
#[must_use]
pub fn eigrp_wide_composite_metric(
    min_bw_kbps: u32,
    total_delay_psec: u64,
    load: u8,
    reliability: u8,
    extended_attr: u64,
    k_values: EigrpKValues,
    k6: u8,
) -> u64 {
    let max_throughput =
        (10_000_000u64.saturating_mul(EIGRP_WIDE_SCALE)) / u64::from(min_bw_kbps.max(1));
    let latency = total_delay_psec.saturating_mul(EIGRP_WIDE_SCALE) / 1_000_000;
    let delay_term = u64::from(k_values.k3).saturating_mul(latency);
    let ext_term = u64::from(k6).saturating_mul(extended_attr);
    let base = k1_k2_bw_sum(max_throughput, load, k_values)
        .saturating_add(delay_term)
        .saturating_add(ext_term);
    apply_k4_k5(base, reliability, k_values)
}

/// Validates whether two EIGRP neighbors have compatible K1–K6 metric weights (RFC 7868 §5.5).
#[must_use]
pub const fn eigrp_k_values_compatible(
    local: EigrpKValues,
    local_k6: u8,
    remote: EigrpKValues,
    remote_k6: u8,
) -> bool {
    let k1_to_k3 = local.k1 == remote.k1 && local.k2 == remote.k2 && local.k3 == remote.k3;
    let k4_to_k6 = local.k4 == remote.k4 && local.k5 == remote.k5 && local_k6 == remote_k6;
    k1_to_k3 && k4_to_k6
}

fn effective_interface_bw_delay(iface: &NeutralInterface) -> (u32, u32) {
    let bw = iface
        .eigrp()
        .and_then(|e| e.bandwidth_kbps)
        .filter(|&b| b > 0)
        .unwrap_or(DEFAULT_EIGRP_BANDWIDTH_KBPS);
    let delay = iface
        .eigrp()
        .and_then(|e| e.delay_tens_usec)
        .unwrap_or(DEFAULT_EIGRP_DELAY_TENS_USEC);
    (bw, delay)
}

fn effective_interface_delay_psec(iface: &NeutralInterface, bw_kbps: u32) -> u64 {
    if let Some(d) = iface.eigrp().and_then(|e| e.delay_tens_usec) {
        u64::from(d).saturating_mul(10_000_000)
    } else if bw_kbps >= 1_000_000 {
        10_000_000_000_000 / u64::from(bw_kbps)
    } else {
        u64::from(DEFAULT_EIGRP_DELAY_TENS_USEC).saturating_mul(10_000_000)
    }
}

fn compute_eigrp_route_metric(
    proc: &EigrpProcess,
    min_bw_kbps: u32,
    total_delay_tens_usec: u32,
    total_delay_psec: u64,
    load: u8,
    reliability: u8,
) -> u32 {
    if proc.wide_metrics {
        let wide = eigrp_wide_composite_metric(
            min_bw_kbps,
            total_delay_psec,
            load,
            reliability,
            0,
            proc.k_values,
            proc.k_values.k6,
        );
        let scale = u64::from(proc.rib_scale.unwrap_or(128).max(1));
        u32::try_from((wide / scale).max(1)).unwrap_or(u32::MAX)
    } else {
        apply_eigrp_rib_scale(
            eigrp_composite_metric_full(
                min_bw_kbps,
                total_delay_tens_usec,
                load,
                reliability,
                proc.k_values,
            ),
            proc.rib_scale,
        )
    }
}

pub(crate) fn is_active_l3_interface(iface: &NeutralInterface) -> bool {
    iface.is_enabled()
        && iface.bundle_id.is_none()
        && !matches!(
            iface.switchport_mode(),
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        )
}

pub(crate) fn interface_matches_eigrp_process(
    iface: &NeutralInterface,
    proc: &EigrpProcess,
) -> bool {
    if !is_active_l3_interface(iface) {
        return false;
    }
    let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
    if vrf != proc.vrf {
        return false;
    }
    if iface.eigrp().and_then(|e| e.asn) == Some(proc.asn) {
        return true;
    }
    iface
        .ipv4_addresses()
        .iter()
        .any(|p| proc.matches_ipv4(p.addr()))
}

fn interface_matches_rip_process(iface: &NeutralInterface, proc: &RipProcess) -> bool {
    if !is_active_l3_interface(iface) {
        return false;
    }
    let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
    if vrf != proc.vrf {
        return false;
    }
    iface
        .ipv4_addresses()
        .iter()
        .any(|p| proc.matches_ipv4(p.addr()))
}

/// Returns the sorted list of active Layer 3 interface names on `config` matched by `proc`'s
/// `network` statements in `proc.vrf`.
#[must_use]
pub fn rip_matching_interfaces<'a>(config: &'a NeutralConfig, proc: &RipProcess) -> Vec<&'a str> {
    config
        .interfaces
        .values()
        .filter(|iface| interface_matches_rip_process(iface, proc))
        .map(|iface| iface.name.as_str())
        .collect()
}

/// Converts a configured RIP `default-metric` into the local seed hop count used before
/// neighbor propagation adds `+1` hop:
///
/// - `None` -> `Some(0)` (so direct neighbors receive `hops = 1`, i.e. [`RIP_DEFAULT_REDISTRIBUTE_METRIC`]).
/// - `Some(m)` with `1..=15` -> `Some(m - 1)` (so direct neighbors receive exact `hops = m`).
/// - `Some(0)` or `Some(m)` with `m >= 16` -> `None` (unreachable / suppressed per RFC 2453).
#[must_use]
pub const fn rip_redistribution_seed_hops(default_metric: Option<u32>) -> Option<u32> {
    match default_metric {
        None => Some(0),
        Some(0) => None,
        Some(m) if m >= RIP_INFINITY => None,
        Some(m) => Some(m - 1),
    }
}

fn matching_eigrp_processes<'a>(
    config: &'a NeutralConfig,
    iface: &'a NeutralInterface,
) -> Vec<&'a EigrpProcess> {
    config
        .routing
        .eigrp_processes
        .iter()
        .filter(|proc| interface_matches_eigrp_process(iface, proc))
        .collect()
}

fn for_each_ipv4_l3_edge_pair(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    mut f: impl FnMut(
        &hier_config_topology::Layer3Edge,
        &NeutralConfig,
        &NeutralInterface,
        &NeutralConfig,
        &NeutralInterface,
    ),
) {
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
            dev1.neutral.interfaces.get(&edge.node1.interface),
            dev2.neutral.interfaces.get(&edge.node2.interface),
        ) else {
            continue;
        };
        f(edge, &dev1.neutral, iface1, &dev2.neutral, iface2);
    }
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

    for_each_ipv4_l3_edge_pair(
        snapshot,
        topology,
        |edge, model1, iface1, model2, iface2| {
            let procs1 = matching_eigrp_processes(model1, iface1);
            let procs2 = matching_eigrp_processes(model2, iface2);
            let (bw1, delay1) = effective_interface_bw_delay(iface1);

            for p1 in &procs1 {
                if p1.is_interface_passive(&iface1.name, iface1.eigrp()) {
                    continue;
                }
                for p2 in &procs2 {
                    if p1.vrf != p2.vrf
                        || p1.asn != p2.asn
                        || p1.k_values != p2.k_values
                        || p2.is_interface_passive(&iface2.name, iface2.eigrp())
                    {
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
        },
    );

    adjacencies.sort();
    adjacencies.dedup();
    adjacencies
}

/// Borrowed dense ordinal table mapping `(node, vrf)` pairs to `0..N` integer indices
/// with zero `String` allocations.
#[derive(Default)]
struct VrfOrdinalTable<'a> {
    keys: Vec<(&'a str, &'a str)>,
    by_node: FxHashMap<&'a str, FxHashMap<&'a str, usize>>,
}

impl<'a> VrfOrdinalTable<'a> {
    fn intern(&mut self, node: &'a str, vrf: &'a str) -> usize {
        if let Some(&ord) = self.by_node.get(node).and_then(|m| m.get(vrf)) {
            return ord;
        }
        let ord = self.keys.len();
        self.keys.push((node, vrf));
        self.by_node.entry(node).or_default().insert(vrf, ord);
        ord
    }

    fn get(&self, node: &str, vrf: &str) -> Option<usize> {
        self.by_node.get(node)?.get(vrf).copied()
    }

    const fn len(&self) -> usize {
        self.keys.len()
    }

    fn index_prev<'p, V>(&self, prev: &'p BTreeMap<(String, String), V>) -> Vec<Option<&'p V>> {
        let mut indexed = vec![None; self.keys.len()];
        for ((node, vrf), table) in prev {
            if let Some(ord) = self.get(node, vrf) {
                indexed[ord] = Some(table);
            }
        }
        indexed
    }

    fn dirty_bits(&self, dirty_filter: Option<&FxHashSet<(String, String)>>) -> DenseBitSet {
        match dirty_filter {
            None => DenseBitSet::with_all_set(self.len()),
            Some(filter) => {
                let mut bits = DenseBitSet::new(self.len());
                for (node, vrf) in filter {
                    if let Some(ord) = self.get(node, vrf) {
                        bits.insert(ord);
                    }
                }
                bits
            }
        }
    }
}

/// Zero-allocation EIGRP candidate route used during origination and propagation.
/// Owned `String` fields are only materialized for surviving best-path winners.
#[derive(Clone, Copy)]
struct EigrpCandidate<'a> {
    asn: u32,
    prefix: IpPrefix,
    is_external: bool,
    admin_distance: u8,
    min_bw_kbps: u32,
    total_delay_tens_usec: u32,
    metric: u32,
    egress_iface: Option<&'a str>,
    next_hop_ip: Option<IpAddr>,
    advertiser_node: Option<&'a str>,
}

impl EigrpCandidate<'_> {
    fn into_route_entry(self) -> EigrpRouteEntry {
        EigrpRouteEntry {
            prefix: self.prefix,
            is_external: self.is_external,
            admin_distance: self.admin_distance,
            min_bw_kbps: self.min_bw_kbps,
            total_delay_tens_usec: self.total_delay_tens_usec,
            metric: self.metric,
            egress_iface: self.egress_iface.map(str::to_owned),
            next_hop_ip: self.next_hop_ip,
            advertiser_node: self.advertiser_node.map(str::to_owned),
        }
    }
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
    compute_next_eigrp_tables_with_source(snapshot, adjacencies, ribs, prev, None)
}

fn compute_next_eigrp_tables_with_source<S: V4RedistRibSource>(
    snapshot: &NetworkSnapshot,
    adjacencies: &[EigrpAdjacency],
    ribs: &S,
    prev: &EigrpTables,
    dirty_filter: Option<&FxHashSet<(String, String)>>,
) -> EigrpTables {
    let mut ordinals = VrfOrdinalTable::default();
    for (device_name, device) in snapshot.devices() {
        for proc in &device.neutral.routing.eigrp_processes {
            ordinals.intern(device_name.as_str(), proc.vrf.as_str());
        }
    }
    for adj in adjacencies {
        ordinals.intern(adj.node.as_str(), adj.vrf.as_str());
        ordinals.intern(adj.remote_node.as_str(), adj.vrf.as_str());
    }

    let dirty_bits = ordinals.dirty_bits(dirty_filter);
    if dirty_bits.is_empty() {
        return BTreeMap::new();
    }

    let prev_by_ord = ordinals.index_prev(prev);
    let mut candidates: Vec<Vec<EigrpCandidate<'_>>> =
        (0..ordinals.len()).map(|_| Vec::new()).collect();
    let proc_index = originate_eigrp_routes(
        snapshot,
        ribs,
        &ordinals,
        &prev_by_ord,
        &dirty_bits,
        &mut candidates,
    );
    propagate_eigrp_routes(
        snapshot,
        adjacencies,
        &ordinals,
        &proc_index,
        &prev_by_ord,
        &dirty_bits,
        &mut candidates,
    );
    select_best_eigrp_candidates(&ordinals, &dirty_bits, candidates)
}

pub(crate) fn diff_replace_full<V: PartialEq>(
    tables: &mut BTreeMap<(String, String), V>,
    next: BTreeMap<(String, String), V>,
) -> FxHashSet<(String, String)> {
    let mut changed = FxHashSet::default();
    for (key, val) in &next {
        if tables.get(key) != Some(val) {
            changed.insert(key.clone());
        }
    }
    for key in tables.keys() {
        if !next.contains_key(key) {
            changed.insert(key.clone());
        }
    }
    *tables = next;
    changed
}

pub(crate) fn diff_replace_dirty<V: PartialEq>(
    tables: &mut BTreeMap<(String, String), V>,
    dirty_keys: FxHashSet<(String, String)>,
    mut ranked: BTreeMap<(String, String), V>,
) -> FxHashSet<(String, String)> {
    let mut changed = FxHashSet::default();
    for key in dirty_keys {
        let next_entry = ranked.remove(&key);
        if tables.get(&key) != next_entry.as_ref() {
            changed.insert(key.clone());
            if let Some(val) = next_entry {
                tables.insert(key, val);
            } else {
                tables.remove(&key);
            }
        }
    }
    changed
}

pub(crate) fn select_best_routes<K: Ord, R: Ord, M: Ord>(
    candidates: BTreeMap<(String, String), BTreeMap<K, Vec<R>>>,
    rank_key: impl Fn(&R) -> M,
    same_nh: impl Fn(&R, &R) -> bool,
) -> BTreeMap<(String, String), BTreeMap<K, Vec<R>>> {
    let mut next = BTreeMap::new();
    for (node_vrf, prefix_map) in candidates {
        let mut selected = BTreeMap::new();
        for (key, mut entries) in prefix_map {
            let Some(best_key) = entries.iter().map(&rank_key).min() else {
                continue;
            };
            entries.retain(|r| rank_key(r) == best_key);
            entries.sort();
            entries.dedup_by(|a, b| same_nh(a, b));
            selected.insert(key, entries);
        }
        if !selected.is_empty() {
            next.insert(node_vrf, selected);
        }
    }
    next
}

pub(crate) fn append_vrf_rib_routes<K, R>(
    device_name: &str,
    tables: &BTreeMap<(String, String), BTreeMap<K, Vec<R>>>,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
    to_rib_route: impl Fn(&R) -> Option<RibRoute>,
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
                if let Some(rib_route) = to_rib_route(r) {
                    out.push(rib_route);
                }
            }
        }
    }
}

pub(crate) fn step_protocol_tables_dirty<V: PartialEq>(
    iter: usize,
    tables: &mut BTreeMap<(String, String), V>,
    compute_dirty: impl FnOnce() -> FxHashSet<(String, String)>,
    compute_next: impl FnOnce(
        &BTreeMap<(String, String), V>,
        Option<&FxHashSet<(String, String)>>,
    ) -> BTreeMap<(String, String), V>,
) -> FxHashSet<(String, String)> {
    if iter == 1 {
        let next = compute_next(tables, None);
        return diff_replace_full(tables, next);
    }
    let dirty_keys = compute_dirty();
    if dirty_keys.is_empty() {
        return FxHashSet::default();
    }
    let ranked = compute_next(tables, Some(&dirty_keys));
    diff_replace_dirty(tables, dirty_keys, ranked)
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
    step_protocol_tables_dirty(
        iter,
        eigrp_tables,
        || {
            collect_dirty_eigrp_keys(
                snapshot,
                adjacencies,
                prev_dirty_rib_vrfs,
                prev_dirty_eigrp_vrfs,
            )
        },
        |prev, filter| {
            compute_next_eigrp_tables_with_source(snapshot, adjacencies, &rib_source, prev, filter)
        },
    )
}

pub(crate) fn collect_dirty_vrf_keys<'a, A>(
    snapshot: &NetworkSnapshot,
    prev_dirty_rib_vrfs: &FxHashSet<(String, String)>,
    prev_dirty_proto_vrfs: &FxHashSet<(String, String)>,
    adjacencies: &'a [A],
    rib_affects_vrf: impl Fn(&NeutralConfig, &str) -> bool,
    adj_endpoints: impl Fn(&'a A) -> (&'a str, &'a str, &'a str),
) -> FxHashSet<(String, String)> {
    let mut dirty_keys = FxHashSet::default();
    for key in prev_dirty_rib_vrfs {
        if snapshot
            .devices()
            .get(&key.0)
            .is_some_and(|dev| rib_affects_vrf(&dev.neutral, &key.1))
        {
            dirty_keys.insert(key.clone());
        }
    }
    if !prev_dirty_proto_vrfs.is_empty() {
        let dirty_borrowed: FxHashSet<(&str, &str)> = prev_dirty_proto_vrfs
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        for adj in adjacencies {
            let (local_node, remote_node, vrf) = adj_endpoints(adj);
            if dirty_borrowed.contains(&(remote_node, vrf)) {
                dirty_keys.insert((local_node.to_string(), vrf.to_string()));
            }
        }
    }
    dirty_keys
}

fn collect_dirty_eigrp_keys(
    snapshot: &NetworkSnapshot,
    adjacencies: &[EigrpAdjacency],
    prev_dirty_rib_vrfs: &FxHashSet<(String, String)>,
    prev_dirty_eigrp_vrfs: &FxHashSet<(String, String)>,
) -> FxHashSet<(String, String)> {
    let mut dirty_keys = collect_dirty_vrf_keys(
        snapshot,
        prev_dirty_rib_vrfs,
        prev_dirty_eigrp_vrfs,
        adjacencies,
        |neutral, vrf| {
            neutral.routing.eigrp_processes.iter().any(|p| {
                p.vrf == vrf
                    && (p.redistribute_connected
                        || p.redistribute_static
                        || p.redistribute_bgp
                        || p.redistribute_ospf)
            })
        },
        |adj| {
            (
                adj.node.as_str(),
                adj.remote_node.as_str(),
                adj.vrf.as_str(),
            )
        },
    );
    for key in prev_dirty_eigrp_vrfs {
        if snapshot.devices().get(&key.0).is_some_and(|dev| {
            dev.neutral
                .routing
                .eigrp_processes
                .iter()
                .any(|p| p.vrf == key.1 && !p.redistribute_eigrp.is_empty())
        }) {
            dirty_keys.insert(key.clone());
        }
    }
    dirty_keys
}

fn originate_eigrp_routes<'a, S: V4RedistRibSource>(
    snapshot: &'a NetworkSnapshot,
    ribs: &S,
    ordinals: &VrfOrdinalTable<'a>,
    prev_by_ord: &[Option<&EigrpVrfTable>],
    dirty_bits: &DenseBitSet,
    candidates: &mut [Vec<EigrpCandidate<'a>>],
) -> FxHashMap<(usize, u32), &'a EigrpProcess> {
    let mut proc_index: FxHashMap<(usize, u32), &'a EigrpProcess> = FxHashMap::default();

    for (device_name, device) in snapshot.devices() {
        for proc in &device.neutral.routing.eigrp_processes {
            let Some(ord) = ordinals.get(device_name.as_str(), proc.vrf.as_str()) else {
                continue;
            };
            proc_index.insert((ord, proc.asn), proc);
            if !dirty_bits.contains(ord) {
                continue;
            }
            let bucket = &mut candidates[ord];
            let internal_prefixes = originate_eigrp_internal(&device.neutral, proc, bucket);
            originate_eigrp_external(
                device_name,
                &device.neutral,
                proc,
                ribs,
                prev_by_ord[ord],
                &internal_prefixes,
                bucket,
            );
        }
    }

    proc_index
}

fn apply_eigrp_rib_scale(metric: u32, rib_scale: Option<u8>) -> u32 {
    match rib_scale {
        Some(scale) if scale > 0 => (metric / u32::from(scale)).max(1),
        _ => metric,
    }
}

fn classful_major_prefix(prefix: IpPrefix) -> Option<IpPrefix> {
    let IpPrefix::V4(v4) = prefix else {
        return None;
    };
    let first = v4.addr().octets()[0];
    let class_len = if first < 128 {
        8
    } else if first < 192 {
        16
    } else if first < 224 {
        24
    } else {
        return None;
    };
    if v4.prefix_len() <= class_len {
        return None;
    }
    let mask = u32::MAX << (32 - class_len);
    let masked = std::net::Ipv4Addr::from_bits(v4.addr().to_bits() & mask);
    hier_config_ir::Ipv4Prefix::new(masked, class_len)
        .ok()
        .map(IpPrefix::V4)
}

const fn eigrp_local_candidate<'a>(
    asn: u32,
    prefix: IpPrefix,
    is_external: bool,
    admin_distance: u8,
    min_bw_kbps: u32,
    total_delay_tens_usec: u32,
    metric: u32,
) -> EigrpCandidate<'a> {
    EigrpCandidate {
        asn,
        prefix,
        is_external,
        admin_distance,
        min_bw_kbps,
        total_delay_tens_usec,
        metric,
        egress_iface: None,
        next_hop_ip: None,
        advertiser_node: None,
    }
}

fn eigrp_stored_delay(proc: &EigrpProcess, delay_tens_usec: u32, delay_psec: u64) -> u32 {
    if proc.wide_metrics {
        u32::try_from(delay_psec / 1_000).unwrap_or(u32::MAX)
    } else {
        delay_tens_usec
    }
}

fn eigrp_seed_params(
    proc: &EigrpProcess,
    override_metric: Option<hier_config_ir::EigrpSeedMetric>,
) -> (u32, u32, u32) {
    let seed = proc.effective_seed_metric(override_metric);
    let seed_delay_psec = u64::from(seed.delay_tens_usec).saturating_mul(10_000_000);
    let stored_seed_delay = eigrp_stored_delay(proc, seed.delay_tens_usec, seed_delay_psec);
    let seed_metric = compute_eigrp_route_metric(
        proc,
        seed.bandwidth_kbps,
        seed.delay_tens_usec,
        seed_delay_psec,
        seed.load,
        seed.reliability,
    );
    (seed.bandwidth_kbps, stored_seed_delay, seed_metric)
}

fn originate_eigrp_internal(
    model: &NeutralConfig,
    proc: &EigrpProcess,
    bucket: &mut Vec<EigrpCandidate<'_>>,
) -> BTreeSet<IpPrefix> {
    let mut internal_prefixes = BTreeSet::new();
    for iface in model.interfaces.values() {
        if !interface_matches_eigrp_process(iface, proc) {
            continue;
        }
        let (bw, delay) = effective_interface_bw_delay(iface);
        let delay_psec = effective_interface_delay_psec(iface, bw);
        let stored_delay = eigrp_stored_delay(proc, delay, delay_psec);
        let metric = compute_eigrp_route_metric(
            proc,
            bw,
            delay,
            delay_psec,
            DEFAULT_EIGRP_LOAD,
            DEFAULT_EIGRP_RELIABILITY,
        );
        let mut push_int = |pfx: IpPrefix| {
            internal_prefixes.insert(pfx);
            bucket.push(eigrp_local_candidate(
                proc.asn,
                pfx,
                false,
                proc.internal_ad,
                bw,
                stored_delay,
                metric,
            ));
        };
        for addr in iface.ipv4_addresses() {
            let prefix = canonical_prefix(IpPrefix::V4(*addr));
            push_int(prefix);
            if proc.auto_summary
                && let Some(summary) = classful_major_prefix(prefix)
            {
                push_int(summary);
            }
        }
    }
    internal_prefixes
}

fn originate_eigrp_external<S: V4RedistRibSource>(
    device_name: &str,
    model: &NeutralConfig,
    proc: &EigrpProcess,
    ribs: &S,
    prev_node_table: Option<&BTreeMap<(u32, IpPrefix), Vec<EigrpRouteEntry>>>,
    internal_prefixes: &BTreeSet<IpPrefix>,
    bucket: &mut Vec<EigrpCandidate<'_>>,
) {
    if proc.redistribute_connected
        || proc.redistribute_static
        || proc.redistribute_bgp
        || proc.redistribute_ospf
    {
        let sources = RedistSources {
            connected: proc.redistribute_connected,
            static_routes: proc.redistribute_static,
            external_bgp: proc.redistribute_bgp,
            internal_bgp: proc.redistribute_bgp
                && bgp_allows_redistribute_internal(model, &proc.vrf),
            ospf: proc.redistribute_ospf,
        };
        let (seed_bw, stored_seed_delay, seed_metric) = eigrp_seed_params(proc, None);
        ribs.for_each_redist_v4(
            device_name,
            &proc.vrf,
            sources,
            |prefix, src_route_proto, src_metric| {
                if internal_prefixes.contains(&prefix) {
                    return;
                }
                let Some((src_proto, is_ext, pol_name)) =
                    eigrp_redist_source_info(proc, src_route_proto)
                else {
                    return;
                };
                let Some(eff_metric) = eval_eigrp_redist_policy(
                    model,
                    pol_name,
                    prefix,
                    src_metric,
                    src_proto,
                    is_ext,
                    seed_metric,
                ) else {
                    return;
                };
                bucket.push(eigrp_local_candidate(
                    proc.asn,
                    prefix,
                    true,
                    proc.external_ad,
                    seed_bw,
                    stored_seed_delay,
                    eff_metric,
                ));
            },
        );
    }

    if !proc.redistribute_eigrp.is_empty() {
        originate_eigrp_inter_as_redistribution(
            model,
            proc,
            prev_node_table,
            internal_prefixes,
            bucket,
        );
    }
}

fn eigrp_redist_source_info(
    proc: &EigrpProcess,
    proto: RouteProtocol,
) -> Option<(EigrpSourceProtocol, bool, Option<&str>)> {
    match proto {
        RouteProtocol::Connected => Some((
            EigrpSourceProtocol::Connected,
            false,
            proc.redistribute_connected_policy.as_deref(),
        )),
        RouteProtocol::Static => Some((
            EigrpSourceProtocol::Static,
            false,
            proc.redistribute_static_policy.as_deref(),
        )),
        RouteProtocol::Ebgp | RouteProtocol::Ibgp => Some((
            EigrpSourceProtocol::Bgp,
            true,
            proc.redistribute_bgp_policy.as_deref(),
        )),
        RouteProtocol::Ospf | RouteProtocol::OspfInterArea => Some((
            EigrpSourceProtocol::Ospf,
            false,
            proc.redistribute_ospf_policy.as_deref(),
        )),
        RouteProtocol::OspfE1 | RouteProtocol::OspfE2 => Some((
            EigrpSourceProtocol::Ospf,
            true,
            proc.redistribute_ospf_policy.as_deref(),
        )),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_eigrp_redist_policy(
    model: &NeutralConfig,
    pol_name: Option<&str>,
    prefix: IpPrefix,
    src_metric: u32,
    src_proto: EigrpSourceProtocol,
    is_ext: bool,
    seed_metric: u32,
) -> Option<u32> {
    let Some(rm_name) = pol_name else {
        return Some(seed_metric);
    };
    let policy = model.policy.route_policies.get(rm_name)?;
    let mut ctx = RoutePolicyContext::new(prefix);
    ctx.metric = src_metric;
    ctx.source_protocol = Some(src_proto);
    ctx.is_external_route = is_ext;
    if !evaluate_route_policy_with_acls(
        policy,
        &mut ctx,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
    ) {
        return None;
    }
    if ctx.metric != src_metric
        || policy
            .statements
            .iter()
            .any(|s| s.set_metric == Some(src_metric))
    {
        Some(ctx.metric)
    } else {
        Some(seed_metric)
    }
}

fn collect_eigrp_source_as_prefixes(
    model: &NeutralConfig,
    vrf: &str,
    src_asn: u32,
    prev_node_table: Option<&BTreeMap<(u32, IpPrefix), Vec<EigrpRouteEntry>>>,
) -> BTreeMap<IpPrefix, (u32, bool)> {
    let mut src_candidates: BTreeMap<IpPrefix, (u32, bool)> = BTreeMap::new();
    let mut record = |prefix: IpPrefix, metric: u32, is_ext: bool| {
        src_candidates
            .entry(prefix)
            .and_modify(|cur| {
                if (is_ext, metric) < (cur.1, cur.0) {
                    *cur = (metric, is_ext);
                }
            })
            .or_insert((metric, is_ext));
    };

    // 1. Connected/network-statement prefixes owned by the source EIGRP AS process.
    for src_proc in &model.routing.eigrp_processes {
        if src_proc.vrf != vrf || src_proc.asn != src_asn {
            continue;
        }
        for iface in model.interfaces.values() {
            if !interface_matches_eigrp_process(iface, src_proc) {
                continue;
            }
            let (bw, delay) = effective_interface_bw_delay(iface);
            let delay_psec = effective_interface_delay_psec(iface, bw);
            let m = compute_eigrp_route_metric(
                src_proc,
                bw,
                delay,
                delay_psec,
                DEFAULT_EIGRP_LOAD,
                DEFAULT_EIGRP_RELIABILITY,
            );
            for addr in iface.ipv4_addresses() {
                record(canonical_prefix(IpPrefix::V4(*addr)), m, false);
            }
        }
    }

    // 2. Learned (internal and external) routes from the source EIGRP AS table.
    if let Some(prev_map) = prev_node_table {
        for ((asn, prefix), routes) in prev_map {
            if *asn == src_asn
                && let Some(best_r) = routes.iter().min_by_key(|r| (r.is_external, r.metric))
            {
                record(*prefix, best_r.metric, best_r.is_external);
            }
        }
    }

    src_candidates
}

fn originate_eigrp_inter_as_redistribution(
    model: &NeutralConfig,
    proc: &EigrpProcess,
    prev_node_table: Option<&BTreeMap<(u32, IpPrefix), Vec<EigrpRouteEntry>>>,
    internal_prefixes: &BTreeSet<IpPrefix>,
    bucket: &mut Vec<EigrpCandidate<'_>>,
) {
    for (&src_asn, entry) in &proc.redistribute_eigrp {
        if src_asn == proc.asn {
            continue;
        }
        let src_candidates =
            collect_eigrp_source_as_prefixes(model, &proc.vrf, src_asn, prev_node_table);
        let (seed_bw, stored_seed_delay, seed_metric) = eigrp_seed_params(proc, entry.metric);

        for (prefix, (src_metric, src_is_ext)) in src_candidates {
            if internal_prefixes.contains(&prefix) {
                continue;
            }
            let src_proto = if src_is_ext {
                EigrpSourceProtocol::EigrpExternal
            } else {
                EigrpSourceProtocol::EigrpInternal
            };
            let Some(eff_metric) = eval_eigrp_redist_policy(
                model,
                entry.route_map.as_deref(),
                prefix,
                src_metric,
                src_proto,
                src_is_ext,
                seed_metric,
            ) else {
                continue;
            };
            bucket.push(eigrp_local_candidate(
                proc.asn,
                prefix,
                true,
                proc.external_ad,
                seed_bw,
                stored_seed_delay,
                eff_metric,
            ));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn propagate_eigrp_routes<'a>(
    snapshot: &NetworkSnapshot,
    adjacencies: &'a [EigrpAdjacency],
    ordinals: &VrfOrdinalTable<'a>,
    proc_index: &FxHashMap<(usize, u32), &EigrpProcess>,
    prev_by_ord: &[Option<&EigrpVrfTable>],
    dirty_bits: &DenseBitSet,
    candidates: &mut [Vec<EigrpCandidate<'a>>],
) {
    for adj in adjacencies {
        let Some(local_ord) = ordinals.get(adj.node.as_str(), adj.vrf.as_str()) else {
            continue;
        };
        if !dirty_bits.contains(local_ord) {
            continue;
        }
        let Some(&local_proc) = proc_index.get(&(local_ord, adj.asn)) else {
            continue;
        };
        let Some(remote_ord) = ordinals.get(adj.remote_node.as_str(), adj.vrf.as_str()) else {
            continue;
        };
        let Some(remote_table) = prev_by_ord[remote_ord] else {
            continue;
        };
        let remote_proc_opt = proc_index.get(&(remote_ord, adj.asn)).copied();
        let remote_wide = remote_proc_opt.is_some_and(|p| p.wide_metrics);
        let remote_auto_summary = remote_proc_opt.is_some_and(|p| p.auto_summary);
        let link_major = match adj.remote_ip {
            IpAddr::V4(v4) => hier_config_ir::Ipv4Prefix::new(v4, 32)
                .ok()
                .and_then(|p| classful_major_prefix(IpPrefix::V4(p))),
            IpAddr::V6(_) => None,
        };
        let adj_delay_psec = snapshot
            .devices()
            .get(&adj.node)
            .and_then(|d| d.neutral.interfaces.get(&adj.interface))
            .map_or_else(
                || u64::from(adj.delay_tens_usec).saturating_mul(10_000_000),
                |iface| effective_interface_delay_psec(iface, adj.bandwidth_kbps),
            );
        let local_bucket = &mut candidates[local_ord];

        for ((asn, prefix), remote_routes) in remote_table {
            if *asn != adj.asn {
                continue;
            }
            if remote_auto_summary
                && let Some(route_major) = classful_major_prefix(*prefix)
                && *prefix != route_major
                && link_major != Some(route_major)
                && remote_table.contains_key(&(adj.asn, route_major))
            {
                // #8312: Suppress component subnets across major classful network boundaries
                // when `auto-summary` originates the covering classful summary.
                continue;
            }
            for remote_route in remote_routes {
                if remote_route.advertiser_node.as_deref() == Some(adj.node.as_str()) {
                    continue;
                }
                let new_min_bw = remote_route.min_bw_kbps.min(adj.bandwidth_kbps);
                let (stored_delay, new_metric) = if local_proc.wide_metrics {
                    let remote_psec = if remote_wide {
                        u64::from(remote_route.total_delay_tens_usec).saturating_mul(1_000)
                    } else {
                        u64::from(remote_route.total_delay_tens_usec).saturating_mul(10_000_000)
                    };
                    let total_psec = remote_psec.saturating_add(adj_delay_psec);
                    let m = compute_eigrp_route_metric(
                        local_proc,
                        new_min_bw,
                        0,
                        total_psec,
                        DEFAULT_EIGRP_LOAD,
                        DEFAULT_EIGRP_RELIABILITY,
                    );
                    (u32::try_from(total_psec / 1_000).unwrap_or(u32::MAX), m)
                } else {
                    let remote_tens = if remote_wide {
                        (remote_route.total_delay_tens_usec / 10_000).max(1)
                    } else {
                        remote_route.total_delay_tens_usec
                    };
                    let new_total_delay = remote_tens.saturating_add(adj.delay_tens_usec);
                    let m = apply_eigrp_rib_scale(
                        eigrp_composite_metric(new_min_bw, new_total_delay, local_proc.k_values),
                        local_proc.rib_scale,
                    );
                    (new_total_delay, m)
                };
                let ad = if remote_route.is_external {
                    local_proc.external_ad
                } else {
                    local_proc.internal_ad
                };
                local_bucket.push(EigrpCandidate {
                    asn: adj.asn,
                    prefix: *prefix,
                    is_external: remote_route.is_external,
                    admin_distance: ad,
                    min_bw_kbps: new_min_bw,
                    total_delay_tens_usec: stored_delay,
                    metric: new_metric,
                    egress_iface: Some(adj.interface.as_str()),
                    next_hop_ip: Some(adj.remote_ip),
                    advertiser_node: Some(adj.remote_node.as_str()),
                });
            }
        }
    }
}

fn select_best_eigrp_candidates(
    ordinals: &VrfOrdinalTable<'_>,
    dirty_bits: &DenseBitSet,
    mut candidates: Vec<Vec<EigrpCandidate<'_>>>,
) -> EigrpTables {
    let mut next = BTreeMap::new();
    for ord in dirty_bits.iter() {
        let mut list = std::mem::take(&mut candidates[ord]);
        if list.is_empty() {
            continue;
        }
        list.sort_unstable_by(|a, b| {
            a.asn
                .cmp(&b.asn)
                .then_with(|| a.prefix.cmp(&b.prefix))
                .then_with(|| a.is_external.cmp(&b.is_external))
                .then_with(|| a.admin_distance.cmp(&b.admin_distance))
                .then_with(|| a.metric.cmp(&b.metric))
        });
        let mut selected = BTreeMap::new();
        let mut iter = list.into_iter().peekable();
        while let Some(first) = iter.next() {
            let key = (first.asn, first.prefix);
            let best_rank = (first.is_external, first.admin_distance, first.metric);
            let mut entries = vec![first.into_route_entry()];
            while let Some(peek) = iter.peek() {
                if peek.asn != key.0 || peek.prefix != key.1 {
                    break;
                }
                let cand = iter.next().expect("peeked element exists");
                if (cand.is_external, cand.admin_distance, cand.metric) == best_rank {
                    entries.push(cand.into_route_entry());
                }
            }
            entries.sort();
            entries.dedup_by(|a, b| {
                a.egress_iface == b.egress_iface && a.next_hop_ip == b.next_hop_ip
            });
            selected.insert(key, entries);
        }
        if !selected.is_empty() {
            let (node, vrf) = ordinals.keys[ord];
            next.insert((node.to_owned(), vrf.to_owned()), selected);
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
    append_vrf_rib_routes(device_name, tables, dynamic_by_vrf, |r| {
        let (Some(iface), Some(nh_ip)) = (&r.egress_iface, r.next_hop_ip) else {
            return None;
        };
        Some(RibRoute {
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
        })
    });
}

/// Directed RIP neighbor link between two non-passive RIP interfaces in the same VRF.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RipPeering {
    pub(crate) node: String,
    pub(crate) vrf: String,
    pub(crate) interface: String,
    pub(crate) remote_node: String,
    pub(crate) remote_ip: IpAddr,
}

pub(crate) fn compute_rip_peerings(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> Vec<RipPeering> {
    let mut peerings = Vec::new();
    for_each_ipv4_l3_edge_pair(
        snapshot,
        topology,
        |edge, model1, iface1, model2, iface2| {
            let vrf1 = iface1.vrf().unwrap_or(DEFAULT_VRF);
            if vrf1 != iface2.vrf().unwrap_or(DEFAULT_VRF) {
                return;
            }
            let active1 = model1.routing.rip_processes.iter().any(|p| {
                interface_matches_rip_process(iface1, p) && !p.is_interface_passive(&iface1.name)
            });
            let active2 = model2.routing.rip_processes.iter().any(|p| {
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
        },
    );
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
    compute_next_rip_tables_with_default_metric(snapshot, topology, ribs, prev, None)
}

/// Zero-allocation RIP candidate route used during origination and propagation.
#[derive(Clone, Copy)]
struct RipCandidate<'a> {
    prefix: IpPrefix,
    admin_distance: u8,
    hops: u32,
    egress_iface: Option<&'a str>,
    next_hop_ip: Option<IpAddr>,
    advertiser_node: Option<&'a str>,
}

impl RipCandidate<'_> {
    fn into_route_entry(self) -> RipRouteEntry {
        RipRouteEntry {
            prefix: self.prefix,
            admin_distance: self.admin_distance,
            hops: self.hops,
            egress_iface: self.egress_iface.map(str::to_owned),
            next_hop_ip: self.next_hop_ip,
            advertiser_node: self.advertiser_node.map(str::to_owned),
        }
    }
}

fn compute_next_rip_tables_filtered<S: V4RedistRibSource>(
    snapshot: &NetworkSnapshot,
    peerings: &[RipPeering],
    ribs: &S,
    prev: &RipTables,
    dirty_filter: Option<&FxHashSet<(String, String)>>,
    default_metric_by_node_vrf: Option<&BTreeMap<(String, String), u32>>,
) -> RipTables {
    let mut ordinals = VrfOrdinalTable::default();
    for (device_name, device) in snapshot.devices() {
        for proc in &device.neutral.routing.rip_processes {
            ordinals.intern(device_name.as_str(), proc.vrf.as_str());
        }
    }
    for peer in peerings {
        ordinals.intern(peer.node.as_str(), peer.vrf.as_str());
        ordinals.intern(peer.remote_node.as_str(), peer.vrf.as_str());
    }

    let dirty_bits = ordinals.dirty_bits(dirty_filter);
    if dirty_bits.is_empty() {
        return BTreeMap::new();
    }

    let prev_by_ord = ordinals.index_prev(prev);
    let mut candidates: Vec<Vec<RipCandidate<'_>>> =
        (0..ordinals.len()).map(|_| Vec::new()).collect();
    let ad_by_ord = originate_rip_routes(
        snapshot,
        ribs,
        &ordinals,
        &dirty_bits,
        default_metric_by_node_vrf,
        &mut candidates,
    );
    propagate_rip_routes(
        peerings,
        &ordinals,
        &ad_by_ord,
        &prev_by_ord,
        &dirty_bits,
        &mut candidates,
    );
    select_best_rip_candidates(&ordinals, &dirty_bits, candidates)
}

/// Computes one fixed-point Bellman-Ford iteration of RIP routing tables with optional
/// per-`(device, vrf)` `default-metric` overrides for redistributed routes.
#[must_use]
pub fn compute_next_rip_tables_with_default_metric(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev: &RipTables,
    default_metric_by_node_vrf: Option<&BTreeMap<(String, String), u32>>,
) -> RipTables {
    let peerings = compute_rip_peerings(snapshot, topology);
    compute_next_rip_tables_filtered(
        snapshot,
        &peerings,
        ribs,
        prev,
        None,
        default_metric_by_node_vrf,
    )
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
    step_protocol_tables_dirty(
        iter,
        rip_tables,
        || {
            collect_dirty_vrf_keys(
                snapshot,
                prev_dirty_rib_vrfs,
                prev_rip_changed_keys,
                peerings,
                |neutral, vrf| {
                    neutral.routing.rip_processes.iter().any(|p| {
                        p.vrf == vrf && (p.redistribute_connected || p.redistribute_static)
                    })
                },
                |peer| {
                    (
                        peer.node.as_str(),
                        peer.remote_node.as_str(),
                        peer.vrf.as_str(),
                    )
                },
            )
        },
        |prev, filter| {
            compute_next_rip_tables_filtered(snapshot, peerings, &rib_source, prev, filter, None)
        },
    )
}

fn originate_rip_routes<'a, S: V4RedistRibSource>(
    snapshot: &'a NetworkSnapshot,
    ribs: &S,
    ordinals: &VrfOrdinalTable<'a>,
    dirty_bits: &DenseBitSet,
    default_metric_by_node_vrf: Option<&BTreeMap<(String, String), u32>>,
    candidates: &mut [Vec<RipCandidate<'a>>],
) -> Vec<Option<u8>> {
    let mut ad_by_ord = vec![None; ordinals.len()];
    let default_metric_by_ord = default_metric_by_node_vrf.map(|m| ordinals.index_prev(m));

    for (device_name, device) in snapshot.devices() {
        for proc in &device.neutral.routing.rip_processes {
            let Some(ord) = ordinals.get(device_name.as_str(), proc.vrf.as_str()) else {
                continue;
            };
            if !dirty_bits.contains(ord) {
                continue;
            }
            let configured_default_metric = default_metric_by_ord
                .as_ref()
                .and_then(|v| v[ord].copied())
                .or_else(|| proc.default_metric.map(u32::from));
            ad_by_ord[ord] = Some(proc.admin_distance);
            let bucket = &mut candidates[ord];

            let mut push_local = |prefix: IpPrefix, hops: u32| {
                bucket.push(RipCandidate {
                    prefix,
                    admin_distance: proc.admin_distance,
                    hops,
                    egress_iface: None,
                    next_hop_ip: None,
                    advertiser_node: None,
                });
            };
            let mut internal_prefixes = BTreeSet::new();
            for iface in device.neutral.interfaces.values() {
                if !interface_matches_rip_process(iface, proc) {
                    continue;
                }
                for addr in iface.ipv4_addresses() {
                    let prefix = canonical_prefix(IpPrefix::V4(*addr));
                    internal_prefixes.insert(prefix);
                    push_local(prefix, 0);
                }
            }

            if (proc.redistribute_connected || proc.redistribute_static)
                && let Some(seed_hops) = rip_redistribution_seed_hops(configured_default_metric)
            {
                ribs.for_each_redist_v4(
                    device_name,
                    &proc.vrf,
                    RedistSources {
                        connected: proc.redistribute_connected,
                        static_routes: proc.redistribute_static,
                        external_bgp: false,
                        internal_bgp: false,
                        ospf: false,
                    },
                    |prefix, _proto, _metric| {
                        if !internal_prefixes.contains(&prefix) {
                            push_local(prefix, seed_hops);
                        }
                    },
                );
            }
        }
    }

    ad_by_ord
}

fn propagate_rip_routes<'a>(
    peerings: &'a [RipPeering],
    ordinals: &VrfOrdinalTable<'a>,
    ad_by_ord: &[Option<u8>],
    prev_by_ord: &[Option<&BTreeMap<IpPrefix, Vec<RipRouteEntry>>>],
    dirty_bits: &DenseBitSet,
    candidates: &mut [Vec<RipCandidate<'a>>],
) {
    for peer in peerings {
        let Some(local_ord) = ordinals.get(peer.node.as_str(), peer.vrf.as_str()) else {
            continue;
        };
        if !dirty_bits.contains(local_ord) {
            continue;
        }
        let Some(local_ad) = ad_by_ord[local_ord] else {
            continue;
        };
        let Some(remote_ord) = ordinals.get(peer.remote_node.as_str(), peer.vrf.as_str()) else {
            continue;
        };
        let Some(remote_table) = prev_by_ord[remote_ord] else {
            continue;
        };
        let local_bucket = &mut candidates[local_ord];

        for (prefix, remote_routes) in remote_table {
            for remote_route in remote_routes {
                if remote_route.advertiser_node.as_deref() == Some(peer.node.as_str()) {
                    continue;
                }
                let next_hops = remote_route.hops.saturating_add(1);
                if next_hops >= RIP_INFINITY {
                    continue;
                }
                local_bucket.push(RipCandidate {
                    prefix: *prefix,
                    admin_distance: local_ad,
                    hops: next_hops,
                    egress_iface: Some(peer.interface.as_str()),
                    next_hop_ip: Some(peer.remote_ip),
                    advertiser_node: Some(peer.remote_node.as_str()),
                });
            }
        }
    }
}

fn select_best_rip_candidates(
    ordinals: &VrfOrdinalTable<'_>,
    dirty_bits: &DenseBitSet,
    mut candidates: Vec<Vec<RipCandidate<'_>>>,
) -> RipTables {
    let mut next = BTreeMap::new();
    for ord in dirty_bits.iter() {
        let mut list = std::mem::take(&mut candidates[ord]);
        if list.is_empty() {
            continue;
        }
        list.sort_unstable_by(|a, b| {
            a.prefix
                .cmp(&b.prefix)
                .then_with(|| a.hops.cmp(&b.hops))
                .then_with(|| a.admin_distance.cmp(&b.admin_distance))
        });
        let mut selected = BTreeMap::new();
        let mut iter = list.into_iter().peekable();
        while let Some(first) = iter.next() {
            let prefix = first.prefix;
            let best_rank = (first.hops, first.admin_distance);
            let mut entries = vec![first.into_route_entry()];
            while let Some(peek) = iter.peek() {
                if peek.prefix != prefix {
                    break;
                }
                let cand = iter.next().expect("peeked element exists");
                if (cand.hops, cand.admin_distance) == best_rank {
                    entries.push(cand.into_route_entry());
                }
            }
            entries.sort();
            entries.dedup_by(|a, b| {
                a.egress_iface == b.egress_iface && a.next_hop_ip == b.next_hop_ip
            });
            selected.insert(prefix, entries);
        }
        if !selected.is_empty() {
            let (node, vrf) = ordinals.keys[ord];
            next.insert((node.to_owned(), vrf.to_owned()), selected);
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
    append_vrf_rib_routes(device_name, tables, dynamic_by_vrf, |r| {
        let (Some(iface), Some(nh_ip)) = (&r.egress_iface, r.next_hop_ip) else {
            return None;
        };
        Some(RibRoute {
            prefix: r.prefix,
            protocol: RouteProtocol::Rip,
            admin_distance: r.admin_distance,
            metric: r.hops,
            next_hop: RibNextHop::InterfaceAndIp {
                interface: iface.clone(),
                address: nh_ip,
            },
            tag: None,
        })
    });
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use hier_config_ir::{
        DEFAULT_VRF, EigrpProcess, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
        NeutralInterface, ResidualConfig, RipProcess,
    };
    use hier_config_topology::NetworkSnapshot;
    use rustc_hash::FxHashSet;

    use super::{
        EigrpTables, RipTables, compute_eigrp_adjacencies, compute_next_eigrp_tables,
        compute_next_rip_tables, compute_rip_peerings, step_eigrp_tables_dirty,
        step_rip_tables_dirty,
    };
    use crate::route_arena::RouteArena;

    fn diamond_snapshot(enable_eigrp: bool, enable_rip: bool) -> NetworkSnapshot {
        // r1 -- r2 -- r4
        //  \          /
        //   -- r3 ---
        let specs: [(&str, &[(&str, &str)]); 4] = [
            (
                "r1",
                &[
                    ("Loopback0", "10.100.1.1/32"),
                    ("Eth0", "10.0.12.1/30"),
                    ("Eth1", "10.0.13.1/30"),
                ],
            ),
            ("r2", &[("Eth0", "10.0.12.2/30"), ("Eth1", "10.0.24.1/30")]),
            ("r3", &[("Eth0", "10.0.13.2/30"), ("Eth1", "10.0.34.1/30")]),
            (
                "r4",
                &[
                    ("Eth0", "10.0.24.2/30"),
                    ("Eth1", "10.0.34.2/30"),
                    ("Loopback0", "10.100.4.4/32"),
                ],
            ),
        ];

        let net10 = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap();
        specs
            .into_iter()
            .fold(NetworkSnapshot::new(), |snap, (name, ifaces)| {
                let mut cfg = NeutralConfig::new();
                cfg.system.hostname = Some(name.to_owned());
                for &(if_name, cidr) in ifaces {
                    let mut iface = NeutralInterface::new(if_name);
                    iface
                        .l3_mut()
                        .ipv4_addresses
                        .push(cidr.parse::<Ipv4Prefix>().unwrap());
                    cfg.interfaces.insert(if_name.to_owned(), iface);
                }
                if enable_eigrp {
                    let mut proc = EigrpProcess::new(100);
                    proc.networks
                        .push(hier_config_ir::EigrpNetwork { prefix: net10 });
                    cfg.routing_mut().eigrp_processes.push(proc);
                }
                if enable_rip {
                    let mut proc = RipProcess::new();
                    proc.networks.push(net10);
                    cfg.routing_mut().rip_processes.push(proc);
                }
                snap.with_device(
                    name,
                    NeutralDeviceConfig::new(cfg, ResidualConfig::default()),
                )
            })
    }

    #[test]
    fn ordinal_eigrp_dirty_step_matches_full_convergence_bit_for_bit() {
        let snapshot = diamond_snapshot(true, false);
        let topology = snapshot.synthesize();
        let adjacencies = compute_eigrp_adjacencies(&snapshot, &topology);
        assert_eq!(adjacencies.len(), 8);

        let empty_ribs = BTreeMap::new();
        let empty_packed = BTreeMap::new();
        let arena = RouteArena::new();
        let empty_dirty_rib = FxHashSet::default();

        let mut full_tables = EigrpTables::new();
        let mut dirty_tables = EigrpTables::new();
        let mut prev_dirty = FxHashSet::default();

        for iter in 1..=8 {
            full_tables =
                compute_next_eigrp_tables(&snapshot, &adjacencies, &empty_ribs, &full_tables);
            prev_dirty = step_eigrp_tables_dirty(
                iter,
                &snapshot,
                &adjacencies,
                &empty_packed,
                &arena,
                &empty_dirty_rib,
                &prev_dirty,
                &mut dirty_tables,
            );
            assert_eq!(dirty_tables, full_tables, "EIGRP mismatch at iter {iter}");
            if prev_dirty.is_empty() {
                break;
            }
        }

        // r4 must have 2-way ECMP to r1's loopback (via r2 and r3).
        let r4_table = &dirty_tables[&("r4".to_owned(), DEFAULT_VRF.to_owned())];
        let pfx_r1 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 100, 1, 1), 32).unwrap());
        assert_eq!(r4_table[&(100, pfx_r1)].len(), 2);
    }

    #[test]
    fn ordinal_rip_dirty_step_matches_full_convergence_bit_for_bit() {
        let snapshot = diamond_snapshot(false, true);
        let topology = snapshot.synthesize();
        let peerings = compute_rip_peerings(&snapshot, &topology);
        assert_eq!(peerings.len(), 8);

        let empty_ribs = BTreeMap::new();
        let empty_packed = BTreeMap::new();
        let arena = RouteArena::new();
        let empty_dirty_rib = FxHashSet::default();

        let mut full_tables = RipTables::new();
        let mut dirty_tables = RipTables::new();
        let mut prev_dirty = FxHashSet::default();

        for iter in 1..=8 {
            full_tables = compute_next_rip_tables(&snapshot, &topology, &empty_ribs, &full_tables);
            prev_dirty = step_rip_tables_dirty(
                iter,
                &snapshot,
                &peerings,
                &empty_packed,
                &arena,
                &empty_dirty_rib,
                &prev_dirty,
                &mut dirty_tables,
            );
            assert_eq!(dirty_tables, full_tables, "RIP mismatch at iter {iter}");
            if prev_dirty.is_empty() {
                break;
            }
        }

        // r4 must have 2-way ECMP (2 hops) to r1's loopback (via r2 and r3).
        let r4_table = &dirty_tables[&("r4".to_owned(), DEFAULT_VRF.to_owned())];
        let pfx_r1 = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 100, 1, 1), 32).unwrap());
        assert_eq!(r4_table[&pfx_r1].len(), 2);
        assert_eq!(r4_table[&pfx_r1][0].hops, 2);
    }
}
