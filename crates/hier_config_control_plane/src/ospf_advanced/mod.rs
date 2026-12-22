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

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::vrf_leak::OspfAreaRange;
use hier_config_ir::{
    DEFAULT_OSPF_PRIORITY, DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralInterface,
    OspfAdvancedConfig, OspfAreaType, OspfExternalMetricType, OspfNetworkType, OspfProcess,
    OspfRedistributePolicy, OspfRedistributeSource, RoutePolicyContext, RouteSourceProtocol,
    evaluate_route_policy_with_acls, infer_ospf_router_id_for_process, is_loopback_interface_name,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

use crate::rib::{OSPF_ADMIN_DISTANCE, RibNextHop, RibRoute, RouteProtocol, VrfRib};
use crate::route_arena::{CompactNextHop, PackedVrfRib, RouteArena};

mod areas;
mod lsa;
mod spf;
#[cfg(test)]
mod tests;

#[cfg(test)]
use self::areas::detect_ospf_stub_nodes;
pub use self::areas::resolve_ospf_bfd_endpoint;
use self::areas::{
    OspfIncomingAdjacency, OspfNodeMeta, PrefixedOspfRoute, ResolvedAreaRange, default_ipv4_prefix,
    effective_area_type, ipv4_range_covers, process_advanced,
};
#[cfg(test)]
use self::lsa::{
    CompactOspfEntry, DENSE_TABLE_MAX_PREFIXES, INLINE_MAX_AREA, MODE_OVERFLOW,
    decode_inline_next_hop, encode_inline_next_hop,
};
use self::lsa::{
    DirtyPrefixBitset, OspfDeltaCsr, OspfDeltaRoute, OspfTable, OspfTableStorage,
    fingerprint_ospf_table, hash_dynamic_route,
};
pub use self::spf::compute_ospf_rib_routes;
#[cfg(test)]
pub(crate) use self::spf::step_ospf_state_in_place;
pub(crate) use self::spf::{
    BorrowedOspfNextHop, OspfStubProjectionKey, append_ospf_rib_routes, for_each_device_ospf_vrf,
    for_each_ospf_stub_template_route, step_ospf_state_in_place_packed,
};
#[cfg(test)]
use self::spf::{
    OspfVrfView, converge_ospf_state_in_place, relax_ospf_node_chunk,
    run_ospf_frontier_propagation, seed_ospf_frontier,
};
use self::spf::{push_deduped_delta_entries, seed_abr_default_routes};

/// RFC 3137 `max-metric router-lsa` transit cost.
pub const OSPF_MAX_METRIC_COST: u32 = 65_535;

/// RFC 3137 §3 / Cisco IOS default metric for `max-metric router-lsa summary-lsa` (`0xFF0000`).
pub const OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT: u32 = 16_711_680;

/// RFC 3137 §3 / Cisco IOS default metric for `max-metric router-lsa external-lsa` (`0xFF0000`).
pub const OSPF_MAX_METRIC_EXTERNAL_LSA_DEFAULT: u32 = 16_711_680;

/// RFC 3137 / Cisco IOS `max-metric router-lsa` cost inflation options.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OspfMaxMetricOptions {
    /// Whether `max-metric router-lsa` transit link inflation (`65535`) is active.
    pub router_lsa: bool,
    /// Whether `include-stub` also inflates locally originated stub networks to `65535`.
    pub include_stub: bool,
    /// Optional `summary-lsa [<cost>]` Type-3 ABR summary metric override (defaults to `16_711_680`).
    pub summary_lsa_cost: Option<u32>,
    /// Optional `external-lsa [<cost>]` Type-5/7 external metric override (defaults to `16_711_680`).
    pub external_lsa_cost: Option<u32>,
}

/// Computes the effective OSPF hop or advertised metric under RFC 3137 `max-metric router-lsa`
/// options without dropping routes.
///
/// - When `is_inter_area_summary` is `true` and `summary_lsa_cost` is configured, returns that
///   summary-LSA cost (e.g. `max-metric router-lsa summary-lsa <cost>`).
/// - When `is_external` is `true` and `external_lsa_cost` is configured, returns that external
///   cost.
/// - When `router_lsa` is active, transit links (`!is_locally_originated`) and stub networks
///   (only when `include_stub` is set) are inflated to [`OSPF_MAX_METRIC_COST`] (`65535`);
///   directly attached stub networks without `include_stub` retain `normal_cost`.
#[must_use]
pub const fn effective_ospf_max_metric_hop_cost(
    opts: OspfMaxMetricOptions,
    is_locally_originated: bool,
    is_inter_area_summary: bool,
    is_external: bool,
    normal_cost: u32,
) -> u32 {
    if is_inter_area_summary && let Some(summary_cost) = opts.summary_lsa_cost {
        return summary_cost;
    }
    if is_external && let Some(ext_cost) = opts.external_lsa_cost {
        return ext_cost;
    }
    if opts.router_lsa && (!is_locally_originated || opts.include_stub) {
        return OSPF_MAX_METRIC_COST;
    }
    normal_cost
}

pub use hier_config_ir::bfd::{
    BfdCompatibilityError, BfdNegotiatedSession, BfdProfile, BfdProtocolBinding, BfdTimers,
    InterfaceBfdConfig, negotiate_bfd_session, resolve_bfd_timers,
};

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

impl OspfRouteKind {
    const fn to_bits(self) -> u16 {
        match self {
            Self::IntraArea => 0,
            Self::InterArea => 1,
            Self::ExternalE1 => 2,
            Self::ExternalE2 => 3,
        }
    }

    const fn from_bits(bits: u16) -> Self {
        match bits & 0b11 {
            0 => Self::IntraArea,
            1 => Self::InterArea,
            2 => Self::ExternalE1,
            _ => Self::ExternalE2,
        }
    }

    const fn to_route_protocol(self) -> RouteProtocol {
        match self {
            Self::IntraArea => RouteProtocol::Ospf,
            Self::InterArea => RouteProtocol::OspfInterArea,
            Self::ExternalE1 => RouteProtocol::OspfE1,
            Self::ExternalE2 => RouteProtocol::OspfE2,
        }
    }

    const fn from_external_metric_type(metric_type: OspfExternalMetricType) -> Self {
        match metric_type {
            OspfExternalMetricType::E1 => Self::ExternalE1,
            OspfExternalMetricType::E2 => Self::ExternalE2,
        }
    }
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

impl OspfRouteEntry {
    const fn local(
        area: u32,
        kind: OspfRouteKind,
        cost: u32,
        nssa_type7: bool,
        next_hop: OspfNextHop,
    ) -> Self {
        Self {
            area,
            cost,
            forwarder_cost: 0,
            next_hop,
            kind,
            nssa_type7,
            locally_originated: true,
        }
    }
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
    /// Interned unique prefixes shared across all per-node OSPF tables.
    prefixes: Vec<IpPrefix>,
    prefix_to_id: FxHashMap<IpPrefix, u32>,
    /// Interned `prefix_id` of `0.0.0.0/0` for stub-projection filtering.
    default_prefix_id: u32,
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
            prefixes: Vec::new(),
            prefix_to_id: FxHashMap::default(),
            default_prefix_id: 0,
            tables: (0..n).map(|_| OspfTable::empty()).collect(),
            table_fps: vec![(0, 0); n],
            changed: vec![false; n],
            last_dynamic_fp: None,
        }
    }

    fn intern_prefix(&mut self, prefix: IpPrefix) -> u32 {
        if let Some(&id) = self.prefix_to_id.get(&prefix) {
            return id;
        }
        let id = u32::try_from(self.prefixes.len()).unwrap_or(u32::MAX);
        self.prefixes.push(prefix);
        self.prefix_to_id.insert(prefix, id);
        id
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

/// Verified OSPF sham-link specification (`vendor_ext` `ospf_sham_link:<vrf>:<area>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OspfShamLinkSpec {
    pub local_node: String,
    pub remote_node: String,
    pub vrf: String,
    pub area: u32,
    pub cost: u32,
    pub egress_iface: String,
    pub peer_ip: IpAddr,
}
