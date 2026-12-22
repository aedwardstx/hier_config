//! Concrete hop-by-hop packet traceroute engine.
//!
//! Simulates a concrete [`Flow`] across a compiled [`Dataplane`] with ingress ACL
//! evaluation, per-VRF LPM FIB lookup, deterministic ECMP branching, egress ACL
//! evaluation, L3 neighbor hopping, visited-state loop detection, and a hard
//! [`MAX_TRACEROUTE_HOPS`] cap.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub use hier_config_ir::UrpfMode;
use hier_config_ir::firewall::InterfaceFilterContext;
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpAccessList, Ipv6AccessList, NatDirection, TcDirection,
    is_loopback_interface_name,
};
use hier_config_topology::{Layer3Edge, NodeInterface, resolve_vtep_ip};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::acl::{
    FilterResult, test_filter_full_with_resolutions, test_ipv6_filter_full_with_resolutions,
};
use crate::evpn::{SYNTHETIC_L3VPN_VNI_BASE, resolve_remote_vtep_vrf};
use crate::fib::FibAction;
use crate::firewall::{
    CbacSessionEntry, FirewallSessionTable, L7FlowContext, NatSessionEntry, SessionCheckpoint,
    build_return_flow, evaluate_zone_pair_full_with_index, evaluate_zone_pair_full_with_meta,
    interface_security_zone, resolve_local_accept_zone,
};
use crate::header_space::{Flow, FlowWitness, TcpFlags};
use crate::ipv6_routing::is_ipv6_link_local;
use crate::linux_tc::{
    LinuxPolicyDecision, PacketMeta, eval_linux_mangle, eval_linux_policy_rules, eval_tc_filters,
};
use crate::load_balancer::{ConcreteLbDecision, eval_concrete_lb_with_meta};
use crate::nat_pbr::{ResolvedPbrAction, apply_concrete_nat, eval_concrete_pbr_detailed};
use crate::nfv_sdwan::eval_concrete_inline_nfv_chain_with_meta;
use crate::trace_extensions::{
    L7AssumptionMode, ReturnSessionOutcome, ReturnSessionStatus, check_packet_mtu,
    collect_mpls_bypassed_acl_steps, device_is_stateful_firewall, eval_concrete_nat64_ha,
    firewall_nodes_share_state, resolve_firewall_ha_group, tunnel_encap_overhead_bytes,
    verify_ipv6_nd_on_link, verify_ipv6_pmtud_return,
};
use crate::{Dataplane, DataplaneInterner, GlobalIfaceId, GlobalVrfId, NodeId};

mod envelope;
mod l3;
mod overlays;
mod security;
#[cfg(test)]
mod tests;

pub use envelope::*;
pub(crate) use hier_config_forwarding::trace_types::rewrite_flow_nat_dir;
pub(crate) use security::{
    find_junos_protect_re_iface, lookup_interface_vrf, lookup_ipv4_acl, lookup_ipv6_acl,
    resolve_start_location,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum OverlayPreference {
    #[default]
    Auto,
    MplsFirst,
    Srv6First,
}

const VISIT_FLAG_NATIVE: u16 = 0;
const VISIT_FLAG_MPLS: u16 = 1;
const VISIT_FLAG_SRV6: u16 = 2;

/// Compact 16-byte `Copy` visited-state key using [`DataplaneInterner`] `u32` ordinals,
/// eliminating per-hop `String` and `Vec<u32>` heap allocations during DFS loop detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CompactVisitKey {
    vrf: GlobalVrfId,
    ingress_iface: u32,
    overlay_top: u32,
    overlay_depth: u16,
    flags: u16,
}

impl CompactVisitKey {
    fn hash_str32(s: &str) -> u32 {
        let mut h: u32 = 0x811c_9dc5;
        for &b in s.as_bytes() {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
        h | 0x8000_0000
    }

    fn native(
        interner: &DataplaneInterner,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
    ) -> Self {
        let vrf_id = interner
            .vrf_id_by_name(node, vrf)
            .unwrap_or_else(|| GlobalVrfId(Self::hash_str32(node) ^ Self::hash_str32(vrf)));
        let ingress = ingress_iface.map_or(u32::MAX, |ifn| {
            interner
                .iface_id_by_name(node, ifn)
                .map_or_else(|| Self::hash_str32(ifn), |id| id.0)
        });
        Self {
            vrf: vrf_id,
            ingress_iface: ingress,
            overlay_top: 0,
            overlay_depth: 0,
            flags: VISIT_FLAG_NATIVE,
        }
    }

    fn mpls(
        interner: &DataplaneInterner,
        node: &str,
        stack: &[crate::mpls::MplsLabelEntry],
    ) -> Self {
        let node_ord = interner
            .node_id(node)
            .map_or_else(|| Self::hash_str32(node), |id| id.0);
        let top_label = stack.last().map_or(u32::MAX, |e| e.label);
        let overlay_top = match stack.len() {
            0 | 1 => 0,
            2 => stack[0].label,
            _ => {
                let mut h: u32 = 0x811c_9dc5;
                for entry in stack {
                    h ^= entry.label;
                    h = h.wrapping_mul(0x0100_0193);
                }
                h
            }
        };
        Self {
            vrf: GlobalVrfId(node_ord),
            ingress_iface: top_label,
            overlay_top,
            overlay_depth: u16::try_from(stack.len()).unwrap_or(u16::MAX),
            flags: VISIT_FLAG_MPLS,
        }
    }

    #[expect(clippy::cast_possible_truncation)]
    fn srv6(
        interner: &DataplaneInterner,
        node: &str,
        cur_da: std::net::Ipv6Addr,
        carrier_idx: usize,
    ) -> Self {
        let node_ord = interner
            .node_id(node)
            .map_or_else(|| Self::hash_str32(node), |id| id.0);
        let bits = cur_da.to_bits();
        let hi = ((bits >> 64) as u64 ^ (bits as u64)).rotate_left(17);
        let da_hi = (hi >> 32) as u32;
        let da_lo = hi as u32;
        Self {
            vrf: GlobalVrfId(node_ord),
            ingress_iface: da_hi,
            overlay_top: da_lo,
            overlay_depth: u16::try_from(carrier_idx).unwrap_or(u16::MAX),
            flags: VISIT_FLAG_SRV6,
        }
    }

    const fn bloom_bit(self) -> u64 {
        let mixed = self.vrf.0.wrapping_mul(0x9e37_79b1)
            ^ self.ingress_iface.wrapping_mul(0x85eb_ca77)
            ^ self.overlay_top.wrapping_mul(0xc2b2_ae3d)
            ^ (((self.overlay_depth as u32) << 16) | (self.flags as u32));
        1u64 << ((mixed ^ (mixed >> 16)) & 63)
    }
}

/// Reusable LIFO visited-state stack with `u64` bloom fast-reject.
struct VisitStack {
    keys: Vec<CompactVisitKey>,
    bloom: u64,
}

impl VisitStack {
    fn new() -> Self {
        Self {
            keys: Vec::with_capacity(32),
            bloom: 0,
        }
    }

    fn contains(&self, key: CompactVisitKey) -> bool {
        (self.bloom & key.bloom_bit()) != 0 && self.keys.contains(&key)
    }

    fn push(&mut self, key: CompactVisitKey) -> u64 {
        let prev_bloom = self.bloom;
        self.bloom |= key.bloom_bit();
        self.keys.push(key);
        prev_bloom
    }

    fn pop(&mut self, prev_bloom: u64) {
        self.keys.pop();
        self.bloom = prev_bloom;
    }
}

/// Pre-compiled `u32`-ordinal failure mask built once per trace invocation.
#[derive(Debug, Default)]
struct CompiledFailureMask {
    nodes: FxHashSet<NodeId>,
    edges: FxHashSet<GlobalIfaceId>,
    has_uninterned_nodes: bool,
    has_uninterned_edges: bool,
}

impl CompiledFailureMask {
    fn compile(
        interner: &DataplaneInterner,
        fail_nodes: Option<&BTreeSet<String>>,
        fail_edges: Option<&BTreeSet<(String, String)>>,
    ) -> Self {
        let mut mask = Self::default();
        if let Some(nodes) = fail_nodes {
            for n in nodes {
                if let Some(nid) = interner.node_id(n) {
                    mask.nodes.insert(nid);
                } else {
                    mask.has_uninterned_nodes = true;
                }
            }
        }
        if let Some(edges) = fail_edges {
            for (n, i) in edges {
                if let Some(gid) = interner.iface_id_by_name(n, i) {
                    mask.edges.insert(gid);
                } else {
                    mask.has_uninterned_edges = true;
                }
            }
        }
        mask
    }

    fn is_node_failed(
        &self,
        interner: &DataplaneInterner,
        raw_nodes: Option<&BTreeSet<String>>,
        node: &str,
    ) -> bool {
        if self.nodes.is_empty() && !self.has_uninterned_nodes {
            return false;
        }
        match interner.node_id(node) {
            Some(nid) => self.nodes.contains(&nid),
            None => self.has_uninterned_nodes && raw_nodes.is_some_and(|s| s.contains(node)),
        }
    }

    fn is_edge_failed(
        &self,
        interner: &DataplaneInterner,
        raw_nodes: Option<&BTreeSet<String>>,
        raw_edges: Option<&BTreeSet<(String, String)>>,
        node: &str,
        iface: &str,
    ) -> bool {
        if self.is_node_failed(interner, raw_nodes, node) {
            return true;
        }
        if self.edges.is_empty() && !self.has_uninterned_edges {
            return false;
        }
        match interner.iface_id_by_name(node, iface) {
            Some(gid) => self.edges.contains(&gid),
            None => {
                self.has_uninterned_edges
                    && raw_edges.is_some_and(|s| s.iter().any(|(n, i)| n == node && i == iface))
            }
        }
    }
}

/// Pre-compiled `GlobalIfaceId -> UrpfMode` map built once per trace invocation.
#[derive(Debug, Default)]
struct CompiledUrpf {
    modes: FxHashMap<GlobalIfaceId, UrpfMode>,
    has_uninterned: bool,
}

impl CompiledUrpf {
    fn compile(interner: &DataplaneInterner, urpf: Option<&UrpfConfig>) -> Self {
        let mut out = Self::default();
        if let Some(cfg) = urpf {
            for ((n, i), &mode) in &cfg.interface_modes {
                if let Some(gid) = interner.iface_id_by_name(n, i) {
                    out.modes.insert(gid, mode);
                } else {
                    out.has_uninterned = true;
                }
            }
        }
        out
    }

    fn lookup(
        &self,
        interner: &DataplaneInterner,
        raw: &UrpfConfig,
        node: &str,
        iface: &str,
    ) -> Option<UrpfMode> {
        if self.modes.is_empty() && !self.has_uninterned {
            return None;
        }
        match interner.iface_id_by_name(node, iface) {
            Some(gid) => self.modes.get(&gid).copied(),
            None if self.has_uninterned => raw.explicit_mode_for(node, iface),
            None => None,
        }
    }
}

/// Concrete hop-by-hop packet traceroute simulator over a [`Dataplane`].
#[expect(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy)]
pub struct TracerouteEngine<'a> {
    dataplane: &'a Dataplane,
    max_hops: usize,
    max_branches: usize,
    l7_context: Option<&'a L7FlowContext>,
    l7_assumption_mode: Option<L7AssumptionMode>,
    ignore_filters: bool,
    urpf: Option<&'a UrpfConfig>,
    interface_filter_ctx: Option<&'a InterfaceFilterContext>,
    packet_size_bytes: u32,
    df_bit: bool,
    mpls_label_stack: &'a [u32],
    mpls_ttl_mode: MplsTtlMode,
    color: Option<u32>,
    fast_reroute: bool,
    overlay_preference: OverlayPreference,
    stateful_return_check: bool,
    check_ipv6_pmtud: bool,
    check_ipv6_nd: bool,
    fail_nodes: Option<&'a BTreeSet<String>>,
    fail_edges: Option<&'a BTreeSet<(String, String)>>,
    scoped_egress_iface: Option<&'a str>,
    router_originated_control_plane: bool,
}

impl<'a> TracerouteEngine<'a> {
    /// Creates a new [`TracerouteEngine`] using [`MAX_TRACEROUTE_HOPS`] and [`DEFAULT_MAX_TRACE_BRANCHES`].
    pub const fn new(dataplane: &'a Dataplane) -> Self {
        Self {
            dataplane,
            max_hops: MAX_TRACEROUTE_HOPS,
            max_branches: DEFAULT_MAX_TRACE_BRANCHES,
            l7_context: None,
            l7_assumption_mode: None,
            ignore_filters: false,
            urpf: None,
            interface_filter_ctx: None,
            packet_size_bytes: 0,
            df_bit: false,
            mpls_label_stack: &[],
            mpls_ttl_mode: MplsTtlMode::Pipe,
            color: None,
            fast_reroute: false,
            overlay_preference: OverlayPreference::Auto,
            stateful_return_check: true,
            check_ipv6_pmtud: false,
            check_ipv6_nd: false,
            fail_nodes: None,
            fail_edges: None,
            scoped_egress_iface: None,
            router_originated_control_plane: false,
        }
    }

    /// Configures optional BGP Color (`color:0:<C>`) for SR-TE / `SRv6` policy steering.
    #[must_use]
    pub const fn with_color(mut self, color: Option<u32>) -> Self {
        self.color = color;
        self
    }

    /// Enables or disables TI-LFA / FRR fast-reroute cutover on failed primary MPLS/`SRv6` links.
    #[must_use]
    pub const fn with_fast_reroute(mut self, enabled: bool) -> Self {
        self.fast_reroute = enabled;
        self
    }

    /// Configures MPLS TTL propagation mode ([`MplsTtlMode::Pipe`] default per RFC 3443, or [`MplsTtlMode::Uniform`]).
    #[must_use]
    pub const fn with_mpls_ttl_mode(mut self, mode: MplsTtlMode) -> Self {
        self.mpls_ttl_mode = mode;
        self
    }

    /// Configures the maximum number of terminal trace branches explored before halting DFS.
    #[must_use]
    pub const fn with_max_branches(mut self, max_branches: usize) -> Self {
        self.max_branches = max_branches;
        self
    }

    /// Configures inner IP packet size in bytes and IPv4 Don't-Fragment (`DF`) bit for
    /// encap-aware MTU verification (`packet_size + 4 * mpls_labels + tunnel_overhead`).
    #[must_use]
    pub const fn with_packet_size(mut self, bytes: u32, df_bit: bool) -> Self {
        self.packet_size_bytes = bytes;
        self.df_bit = df_bit;
        self
    }

    /// Attaches an initial ingress MPLS label stack (outermost label first) for direct LFIB tracing.
    #[must_use]
    pub const fn with_mpls_label_stack(mut self, labels: &'a [u32]) -> Self {
        self.mpls_label_stack = labels;
        self
    }

    /// Configures dynamic Layer-7 (`App-ID` / `FQDN` / `ISDB` / `Webfilter`) assumption mode.
    #[must_use]
    pub const fn with_l7_assumption_mode(mut self, mode: L7AssumptionMode) -> Self {
        self.l7_assumption_mode = Some(mode);
        self
    }

    /// Enables or disables stateful vs. asymmetric firewall return classification in `trace_bidirectional`.
    #[must_use]
    pub const fn with_stateful_return_check(mut self, stateful: bool) -> Self {
        self.stateful_return_check = stateful;
        self
    }

    /// Enables `ICMPv6 Type 2 (Packet Too Big)` return-path verification in `trace_bidirectional`.
    #[must_use]
    pub const fn with_check_ipv6_pmtud(mut self, check: bool) -> Self {
        self.check_ipv6_pmtud = check;
        self
    }

    /// Enables `ICMPv6 Type 135/136 (NS/NA)` Neighbor Discovery link-ACL verification.
    #[must_use]
    pub const fn with_check_ipv6_nd(mut self, check: bool) -> Self {
        self.check_ipv6_nd = check;
        self
    }

    /// Applies an ephemeral node and `(node, interface)` failure mask during tracing.
    #[must_use]
    pub const fn with_failure_mask(
        mut self,
        fail_nodes: &'a BTreeSet<String>,
        fail_edges: &'a BTreeSet<(String, String)>,
    ) -> Self {
        self.fail_nodes = Some(fail_nodes);
        self.fail_edges = Some(fail_edges);
        self
    }

    /// Scopes hop-0 IPv6 link-local (`fe80::/10`) forwarding to `iface` (`fe80::1%iface`).
    #[must_use]
    pub const fn with_scoped_egress_interface(mut self, iface: &'a str) -> Self {
        self.scoped_egress_iface = Some(iface);
        self
    }

    /// Marks the packet as router-originated control-plane traffic (bypassing hop-0 user egress
    /// interface ACLs unless an explicit local-output policy is configured).
    #[must_use]
    pub const fn with_router_originated_control_plane(mut self, enabled: bool) -> Self {
        self.router_originated_control_plane = enabled;
        self
    }

    fn is_node_failed(&self, node: &str) -> bool {
        self.fail_nodes.is_some_and(|s| s.contains(node))
    }

    fn is_edge_failed(&self, node: &str, iface: &str) -> bool {
        self.is_node_failed(node)
            || self
                .fail_edges
                .is_some_and(|s| s.iter().any(|(n, i)| n == node && i == iface))
    }

    fn is_node_failed_ctx(&self, ctx: &TraceCtx<'_>, node: &str) -> bool {
        ctx.failure_mask
            .is_node_failed(self.dataplane.interner(), self.fail_nodes, node)
    }

    fn is_edge_failed_ctx(&self, ctx: &TraceCtx<'_>, node: &str, iface: &str) -> bool {
        ctx.failure_mask.is_edge_failed(
            self.dataplane.interner(),
            self.fail_nodes,
            self.fail_edges,
            node,
            iface,
        )
    }

    /// Attaches optional L7 flow context (TLS SNI / HTTP host / URL) for
    /// evaluating L7 webfilter / URL-filter profiles on zone policies.
    #[must_use]
    pub const fn with_l7_context(mut self, l7: &'a L7FlowContext) -> Self {
        self.l7_context = Some(l7);
        self
    }

    /// Configures whether configured ACLs and zone policies are bypassed during
    /// tracing and reported as [`TraceHopStep::FilterSkipped`] (#7884).
    #[must_use]
    pub const fn with_ignore_filters(mut self, ignore_filters: bool) -> Self {
        self.ignore_filters = ignore_filters;
        self
    }

    /// Enables Unicast Reverse Path Forwarding (uRPF) verification using `urpf` (#8078).
    #[must_use]
    pub const fn with_urpf(mut self, urpf: &'a UrpfConfig) -> Self {
        self.urpf = Some(urpf);
        self
    }

    /// Attaches Junos `from interface` / `from interface-group` filter match context (#6186).
    #[must_use]
    pub const fn with_interface_filter_context(mut self, ctx: &'a InterfaceFilterContext) -> Self {
        self.interface_filter_ctx = Some(ctx);
        self
    }

    /// Overrides the maximum hop cap per trace branch.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops;
        self
    }

    /// Infers the source IP address for a packet originating at `start` toward `dst_ip`
    /// when `src_ip` is omitted (#2292).
    ///
    /// Selection precedence:
    /// 1. If `start` is [`StartLocation::Interface`], that interface's primary IP matching
    ///    `dst_ip`'s address family.
    /// 2. The primary IP of the egress interface chosen by the matching FIB route for
    ///    `dst_ip` in the start `(node, vrf)`.
    /// 3. An enabled loopback interface IP in the same VRF.
    /// 4. Any enabled interface IP in the same VRF (or host IP if `start` is a host).
    #[must_use]
    pub fn infer_source_ip(&self, start: &StartLocation, dst_ip: IpAddr) -> Option<IpAddr> {
        let is_v6 = dst_ip.is_ipv6();
        let (node, vrf, start_iface) = resolve_start_location(self.dataplane, start)?;

        if let Some(host) = self.dataplane.snapshot().host(&node) {
            return if is_v6 {
                host.ipv6_addresses.first().map(|p| IpAddr::V6(p.addr()))
            } else {
                host.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr()))
            };
        }

        let device = self.dataplane.snapshot().device(&node)?;
        let iface_first_ip = |iface: &hier_config_ir::NeutralInterface| -> Option<IpAddr> {
            if is_v6 {
                iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))
            } else {
                iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
            }
        };
        let iface_primary_ip = |iface_name: &str| -> Option<IpAddr> {
            let iface = device.neutral.interfaces.get(iface_name)?;
            iface.is_enabled().then(|| iface_first_ip(iface)).flatten()
        };

        // 1. Explicit start interface IP if starting on an interface.
        if let Some(iface_name) = start_iface.as_deref()
            && let Some(ip) = iface_primary_ip(iface_name)
        {
            return Some(ip);
        }

        // 2. Egress interface IP of the matching FIB route in (node, vrf).
        if let Some(egress_ip) = self.fib_egress_source_ip(&node, &vrf, dst_ip, iface_primary_ip) {
            return Some(egress_ip);
        }

        // 3. Enabled loopback interface IP in the same VRF.
        let mut fallback_ip: Option<IpAddr> = None;
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
                continue;
            }
            let Some(ip) = iface_first_ip(iface) else {
                continue;
            };
            if is_loopback_interface_name(&iface.name) {
                return Some(ip);
            }
            if fallback_ip.is_none() {
                fallback_ip = Some(ip);
            }
        }

        // 4. Arbitrary enabled interface IP in the same VRF.
        fallback_ip
    }

    fn fib_egress_source_ip(
        &self,
        node: &str,
        start_vrf: &str,
        dst_ip: IpAddr,
        iface_primary_ip: impl Fn(&str) -> Option<IpAddr>,
    ) -> Option<IpAddr> {
        let mut curr_vrf = start_vrf.to_string();
        let mut visited_vrfs = BTreeSet::new();
        while visited_vrfs.insert(curr_vrf.clone()) {
            let actions = self
                .dataplane
                .vrf_fib(node, &curr_vrf)
                .and_then(|fib| fib.lookup(dst_ip))?;
            let mut next_vrf_candidate: Option<String> = None;
            for action in actions {
                match action {
                    FibAction::Forward {
                        egress_iface: iface,
                        ..
                    }
                    | FibAction::DeliverToSubnet { iface } => {
                        if let Some(ip) = iface_primary_ip(iface) {
                            return Some(ip);
                        }
                    }
                    FibAction::NextVrf(next) => {
                        if next_vrf_candidate.is_none() {
                            next_vrf_candidate = Some(next.clone());
                        }
                    }
                    FibAction::Accept | FibAction::DropNullRoute => {}
                }
            }
            if let Some(next) = next_vrf_candidate {
                curr_vrf = next;
            } else {
                break;
            }
        }
        None
    }

    /// Traces a flow from `start` toward `dst_ip`, inferring `src_ip` via
    /// [`Self::infer_source_ip`] when `src_ip` is `None` (#2292).
    ///
    /// Returns `(resolved_src_ip, traces)`. If `src_ip` cannot be inferred, returns
    /// `(None, vec![Trace { disposition: InsufficientInfo, hops: vec![] }])`.
    pub fn trace_with_optional_src(
        &self,
        start: &StartLocation,
        src_ip: Option<IpAddr>,
        dst_ip: IpAddr,
        ip_protocol: u8,
        src_port: u16,
        dst_port: u16,
    ) -> (Option<IpAddr>, Vec<Trace>) {
        let Some(resolved_src) = src_ip.or_else(|| self.infer_source_ip(start, dst_ip)) else {
            return (
                None,
                vec![Trace {
                    disposition: FlowDisposition::InsufficientInfo,
                    hops: Vec::new(),
                }],
            );
        };
        let flow = Flow {
            src_ip: resolved_src,
            dst_ip,
            ip_protocol,
            src_port,
            dst_port,
            icmp_type: if ip_protocol == 1 {
                8
            } else if ip_protocol == 58 {
                128
            } else {
                0
            },
            icmp_code: 0,
            tcp_flags: if ip_protocol == 6 {
                TcpFlags::from_bits(TcpFlags::SYN)
            } else {
                TcpFlags::NONE
            },
        };
        (Some(resolved_src), self.trace(start, flow))
    }

    /// Traces `flow` starting at `start`, returning all deterministic ECMP [`Trace`] branches.
    pub fn trace(&self, start: &StartLocation, flow: Flow) -> Vec<Trace> {
        self.trace_with_meta(start, flow, PacketMeta::default())
    }

    /// Traces `flow` starting at `start`, returning the compact arena-backed [`TraceDag`].
    pub fn trace_dag(&self, start: &StartLocation, flow: Flow) -> TraceDag {
        self.trace_envelope_dag(
            start,
            PacketEnvelope::new(flow, PacketMeta::default()).with_color(self.color),
        )
    }

    /// Traces a [`PacketEnvelope`] starting at `start`, returning the compact arena-backed [`TraceDag`].
    pub fn trace_envelope_dag(&self, start: &StartLocation, envelope: PacketEnvelope) -> TraceDag {
        self.trace_envelope_core(start, envelope, None, false).0
    }

    /// Traces a [`PacketEnvelope`] starting at `start`, materializing all explored [`Trace`] branches.
    pub fn trace_envelope(&self, start: &StartLocation, envelope: PacketEnvelope) -> Vec<Trace> {
        self.trace_envelope_dag(start, envelope)
            .materialize_traces()
    }

    fn device_owns_ip(&self, node: &str, vrf: Option<&str>, dst_ip: IpAddr) -> bool {
        self.dataplane.snapshot().device(node).is_some_and(|d| {
            d.neutral.interfaces.values().any(|i| {
                vrf.is_none_or(|v| i.vrf().unwrap_or("default") == v)
                    && (i
                        .ipv4_addresses()
                        .iter()
                        .any(|p| IpAddr::V4(p.addr()) == dst_ip)
                        || i.ipv6_addresses()
                            .iter()
                            .any(|p| IpAddr::V6(p.addr()) == dst_ip))
            })
        })
    }
}

enum TcOutcome {
    Dropped,
    Continue(Option<String>),
}

#[derive(Clone, Copy)]
struct HopState<'a> {
    node: &'a str,
    vrf: &'a str,
    ingress_iface: Option<&'a str>,
    flow: Flow,
    meta: PacketMeta,
    depth: usize,
}

struct TraceCtx<'s> {
    visited: VisitStack,
    failure_mask: CompiledFailureMask,
    compiled_urpf: CompiledUrpf,
    dag: TraceDag,
    current_parent: Option<u32>,
    max_branches: usize,
    working_sessions: Option<FirewallSessionTable>,
    union_sessions: Option<&'s mut FirewallSessionTable>,
    branch_sessions: Option<Vec<FirewallSessionTable>>,
}

impl TraceCtx<'_> {
    const fn is_truncated(&self) -> bool {
        self.dag.leaves.len() >= self.max_branches
    }

    fn checkpoint_sessions(&self) -> Option<SessionCheckpoint> {
        self.working_sessions
            .as_ref()
            .map(FirewallSessionTable::checkpoint)
    }

    fn rollback_sessions(&mut self, cp: Option<SessionCheckpoint>) {
        if let (Some(ws), Some(cp)) = (self.working_sessions.as_mut(), cp) {
            ws.rollback(cp);
        }
    }

    const fn sessions_ref(&self) -> Option<&FirewallSessionTable> {
        self.working_sessions.as_ref()
    }

    const fn sessions_mut(&mut self) -> Option<&mut FirewallSessionTable> {
        self.working_sessions.as_mut()
    }

    fn push_intermediate_hop(&mut self, hop: TraceHop) -> Option<u32> {
        let prev = self.current_parent;
        let idx = u32::try_from(self.dag.nodes.len()).unwrap_or(u32::MAX);
        self.dag.nodes.push(TraceDagNode { parent: prev, hop });
        self.current_parent = Some(idx);
        prev
    }

    fn record_leaf(&mut self, tail_node: Option<u32>, disposition: FlowDisposition) {
        if self.dag.leaves.len() >= self.max_branches {
            self.dag.truncated = true;
            return;
        }
        self.dag.leaves.push(TraceDagLeaf {
            tail_node,
            disposition,
        });
        self.dag.total_branches_explored += 1;
        if let Some(ws) = &self.working_sessions {
            if let Some(union) = self.union_sessions.as_deref_mut() {
                union.merge_from(ws);
            }
            if let Some(bs) = self.branch_sessions.as_mut() {
                bs.push(ws.clone());
            }
        }
    }

    fn record_current_leaf(&mut self, disposition: FlowDisposition) {
        self.record_leaf(self.current_parent, disposition);
    }

    fn push_terminal(
        &mut self,
        node: &str,
        vrf: &str,
        steps: Vec<TraceHopStep>,
        disposition: FlowDisposition,
    ) {
        if self.dag.leaves.len() >= self.max_branches {
            self.dag.truncated = true;
            return;
        }
        let idx = u32::try_from(self.dag.nodes.len()).unwrap_or(u32::MAX);
        self.dag.nodes.push(TraceDagNode {
            parent: self.current_parent,
            hop: TraceHop {
                node: node.to_string(),
                vrf: vrf.to_string(),
                steps,
            },
        });
        self.record_leaf(Some(idx), disposition);
    }

    fn push_hop(
        &mut self,
        hop: HopState<'_>,
        steps: Vec<TraceHopStep>,
        disposition: FlowDisposition,
    ) {
        self.push_terminal(hop.node, hop.vrf, steps, disposition);
    }

    fn push_no_route(&mut self, hop: HopState<'_>, mut steps: Vec<TraceHopStep>) {
        steps.push(TraceHopStep::NoRoute {
            vrf: hop.vrf.to_string(),
        });
        self.push_hop(hop, steps, FlowDisposition::NoRoute);
    }
}
