//! Safe-Rust RIB/FIB dataplane, stateless ACL evaluator, concrete traceroute engine,
//! and BDD symbolic reachability stack for `hier_config`.
//!
//! This crate provides:
//! - [`rib`]: Per-VRF connected and static RIB computation with recursive next-hop
//!   resolution, administrative distance ranking, ECMP tie-breaking, `Null0`/discard,
//!   and inter-VRF route leaking.
//! - [`fib`]: Binary prefix-trie LPM FIBs per `(Device, VRF)` yielding [`FibAction`].
//! - [`acl`]: Concrete IPv4/IPv6 ACL evaluation (`test_filter`), BDD compilation
//!   (`compile_acl_to_bdds`), and shadowed-line detection (`filter_line_reachability`).
//! - [`traceroute`]: Hop-by-hop concrete [`TracerouteEngine`] returning multi-path
//!   [`Trace`] trees with Batfish-aligned [`FlowDisposition`] values.
//! - [`bdd`] & [`header_space`]: Arena-allocated ROBDD engine (`BddArena`) and
//!   packet header bit-vector encoding (`HeaderSpace`, `Flow`).
//! - [`symbolic`]: [`SymbolicReachabilityEngine`] for all-packets reachability,
//!   two-snapshot differential reachability, and concrete witness extraction.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

pub mod acl;
pub mod bdd;
pub mod fib;
pub mod header_space;
pub mod rib;
pub mod symbolic;
pub mod traceroute;

pub use acl::{
    CompiledAcl, FilterResult, ShadowedLine, compile_acl_to_bdds, compile_ipv6_acl_to_bdds,
    filter_line_reachability, ipv6_filter_line_reachability, test_filter, test_ipv6_filter,
};
pub use bdd::{BddArena, BddId, BddLimitError, BddVar, DEFAULT_MAX_BDD_NODES};
pub use fib::{FibAction, VrfFib, compile_device_fibs, compile_host_fibs};
pub use header_space::{
    Flow, HeaderError, HeaderSpace, IpPrefix, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
    TcpFlagsMatch,
};
pub use rib::{
    CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, MAX_RECURSION_DEPTH, ResolvedNextHop,
    RibNextHop, RibRoute, RouteProtocol, VrfRib, canonical_prefix, compute_device_ribs,
    compute_host_ribs, prefix_contains,
};
pub use symbolic::{
    DifferentialReachabilityResult, DispositionDiff, ReachabilityResult, SymbolicReachabilityEngine,
};
pub use traceroute::{
    FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, Trace, TraceHop, TraceHopStep,
    TracerouteEngine,
};

/// Compiled multi-device dataplane synthesized from a [`NetworkSnapshot`].
///
/// Holds the synthesized L1/L2/L3 topology, per-`(node, vrf)` connected/static RIBs,
/// and LPM prefix-trie FIBs ready for concrete [`TracerouteEngine`] and symbolic
/// [`SymbolicReachabilityEngine`] queries.
#[derive(Debug, Clone)]
pub struct Dataplane {
    snapshot: NetworkSnapshot,
    topology: SynthesizedTopology,
    ribs: BTreeMap<String, BTreeMap<String, VrfRib>>,
    fibs: BTreeMap<String, BTreeMap<String, VrfFib>>,
}

impl Dataplane {
    /// Synthesizes topology, per-VRF RIBs, and LPM FIBs from `snapshot`.
    pub fn from_snapshot(snapshot: &NetworkSnapshot) -> Self {
        let topology = snapshot.synthesize();
        let mut ribs = BTreeMap::new();
        let mut fibs = BTreeMap::new();

        for (device_name, device) in snapshot.devices() {
            let routing_tables = compute_device_ribs(&device.model);
            let forwarding_tables = compile_device_fibs(&device.model, &routing_tables);
            ribs.insert(device_name.clone(), routing_tables);
            fibs.insert(device_name.clone(), forwarding_tables);
        }

        for (host_name, host) in snapshot.hosts() {
            let routing_tables = compute_host_ribs(host);
            let forwarding_tables = compile_host_fibs(host, &routing_tables);
            ribs.insert(host_name.clone(), routing_tables);
            fibs.insert(host_name.clone(), forwarding_tables);
        }

        Self {
            snapshot: snapshot.clone(),
            topology,
            ribs,
            fibs,
        }
    }

    /// Returns the underlying [`NetworkSnapshot`].
    pub const fn snapshot(&self) -> &NetworkSnapshot {
        &self.snapshot
    }

    /// Returns the synthesized L1/L2/L3 topology.
    pub const fn topology(&self) -> &SynthesizedTopology {
        &self.topology
    }

    /// Returns all per-node, per-VRF RIBs.
    pub const fn ribs(&self) -> &BTreeMap<String, BTreeMap<String, VrfRib>> {
        &self.ribs
    }

    /// Returns all per-node, per-VRF FIBs.
    pub const fn fibs(&self) -> &BTreeMap<String, BTreeMap<String, VrfFib>> {
        &self.fibs
    }

    /// Returns all VRF RIBs for `node`, if present.
    pub fn device_ribs(&self, node: &str) -> Option<&BTreeMap<String, VrfRib>> {
        self.ribs.get(node)
    }

    /// Returns the [`VrfRib`] for `(node, vrf)`, if present.
    pub fn vrf_rib(&self, node: &str, vrf: &str) -> Option<&VrfRib> {
        self.ribs.get(node).and_then(|vrfs| vrfs.get(vrf))
    }

    /// Returns all VRF FIBs for `node`, if present.
    pub fn device_fibs(&self, node: &str) -> Option<&BTreeMap<String, VrfFib>> {
        self.fibs.get(node)
    }

    /// Returns the [`VrfFib`] for `(node, vrf)`, if present.
    pub fn vrf_fib(&self, node: &str, vrf: &str) -> Option<&VrfFib> {
        self.fibs.get(node).and_then(|vrfs| vrfs.get(vrf))
    }

    /// Convenience helper running [`TracerouteEngine::trace`] with default settings.
    pub fn traceroute(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        TracerouteEngine::new(self).trace(start, flow)
    }
}
