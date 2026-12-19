//! Batfish-analogous dataplane, reachability, filter, routing propagation, and
//! table post-processing analysis questions:
//!
//! - [`DetectLoopsQuestion`] (`detectLoops`)
//! - [`MultipathConsistencyQuestion`] (`multipathConsistency`)
//! - [`LoopbackMultipathConsistencyQuestion`] (`loopbackMultipathConsistency`)
//! - [`SubnetMultipathConsistencyQuestion`] (`subnetMultipathConsistency`)
//! - [`CompareFiltersQuestion`] (`compareFilters`)
//! - [`FindMatchingFilterLinesQuestion`] (`findMatchingFilterLines`)
//! - [`BidirectionalReachabilityQuestion`] (`bidirectionalReachability`)
//! - [`DestinationReachabilityQuestion`] (`destinationReachability`)
//! - [`PrefixTracerQuestion`] (`prefixTracer`)
//! - [`FilterTableQuestion`] (`filterTable`)

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::regex_cache::MatchRegex;
use hier_config_dataplane::{
    BddArena, BddId, BddLimitError, BgpRoute, CompactNextHop, DEFAULT_MAX_BDD_NODES, Dataplane,
    FibAction, Flow, FlowDisposition, HeaderSpace, IpPrefix as HsIpPrefix,
    Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, MAX_TRACEROUTE_HOPS, PrefixId,
    RouteProtocol, StartLocation, SymbolicReachabilityEngine, Trace, TracerouteEngine, VrfFib,
    canonical_prefix, compile_acl_to_bdds, compile_ipv6_acl_to_bdds, expand_object_groups_cow,
};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix as IrIpPrefix,
    IpProtocol, Ipv6AclLine, NatDirection, NeutralConfig, RoutePolicyContext, StaticRouteNextHop,
    acl_matches_route_prefix, evaluate_policy_chain, is_loopback_interface_name,
    prefix_list_matches,
};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::questions::{HeaderConstraint, QuestionError, disposition_name};
use crate::unknowns::UnknownsLedger;

const SUCCESS_DISPOSITIONS: [FlowDisposition; 3] = [
    FlowDisposition::Accepted,
    FlowDisposition::DeliveredToSubnet,
    FlowDisposition::ExitsNetwork,
];

const FAILURE_DISPOSITIONS: [FlowDisposition; 6] = [
    FlowDisposition::DeniedIn,
    FlowDisposition::DeniedOut,
    FlowDisposition::NoRoute,
    FlowDisposition::NullRouted,
    FlowDisposition::NeighborUnreachable,
    FlowDisposition::Loop,
];

// ============================================================================
// Shared formatting and collection helpers
// ============================================================================

const fn acl_action_name(action: AclAction) -> &'static str {
    match action {
        AclAction::Permit => "permit",
        AclAction::Deny => "deny",
    }
}

const fn route_protocol_name(protocol: RouteProtocol) -> &'static str {
    match protocol {
        RouteProtocol::Connected => "connected",
        RouteProtocol::Static => "static",
        RouteProtocol::Ospf => "ospf",
        RouteProtocol::OspfInterArea => "ospf_inter_area",
        RouteProtocol::OspfE1 => "ospf_e1",
        RouteProtocol::OspfE2 => "ospf_e2",
        RouteProtocol::IsisL1 => "isis_l1",
        RouteProtocol::IsisL2 => "isis_l2",
        RouteProtocol::Ebgp => "ebgp",
        RouteProtocol::Ibgp => "ibgp",
        RouteProtocol::EvpnType5 => "evpn_type5",
        RouteProtocol::EigrpInternal => "eigrp",
        RouteProtocol::EigrpExternal => "eigrpEX",
        RouteProtocol::Rip => "rip",
    }
}

fn format_start_location(start: &StartLocation) -> String {
    match start {
        StartLocation::NodeVrf { node, vrf } => format!("{node}[vrf={vrf}]"),
        StartLocation::Interface { node, interface } => format!("{node}[{interface}]"),
    }
}

fn matches_filter_list(allowed: &[String], candidate: &str) -> bool {
    allowed.is_empty() || allowed.iter().any(|item| item == candidate)
}

fn flow_to_value(flow: Flow) -> AnswerValue {
    let mut map = BTreeMap::new();
    map.insert(
        "src_ip".to_string(),
        AnswerValue::from(flow.src_ip.to_string()),
    );
    map.insert(
        "dst_ip".to_string(),
        AnswerValue::from(flow.dst_ip.to_string()),
    );
    map.insert(
        "ip_protocol".to_string(),
        AnswerValue::from(flow.ip_protocol),
    );
    map.insert("src_port".to_string(), AnswerValue::from(flow.src_port));
    map.insert("dst_port".to_string(), AnswerValue::from(flow.dst_port));
    map.insert("icmp_type".to_string(), AnswerValue::from(flow.icmp_type));
    map.insert("icmp_code".to_string(), AnswerValue::from(flow.icmp_code));
    map.insert(
        "tcp_flags".to_string(),
        AnswerValue::from(flow.tcp_flags.bits()),
    );
    AnswerValue::Map(map)
}

fn trace_to_value(trace: &Trace) -> AnswerValue {
    let hops = trace
        .hops
        .iter()
        .map(|h| AnswerValue::from(format!("{}({})", h.node, h.vrf)))
        .collect();
    let mut map = BTreeMap::new();
    map.insert(
        "disposition".to_string(),
        AnswerValue::from(disposition_name(trace.disposition)),
    );
    map.insert("hops".to_string(), AnswerValue::List(hops));
    AnswerValue::Map(map)
}

fn traces_to_value(traces: &[Trace]) -> AnswerValue {
    AnswerValue::List(traces.iter().map(trace_to_value).collect())
}

fn all_snapshot_start_locations(snapshot: &NetworkSnapshot) -> Vec<StartLocation> {
    let mut locs = BTreeSet::new();
    for (node, device) in snapshot.devices() {
        locs.insert(StartLocation::node_vrf(node.clone(), DEFAULT_VRF));
        for vrf in device.neutral.vrfs.keys() {
            locs.insert(StartLocation::node_vrf(node.clone(), vrf.clone()));
        }
        for iface in device.neutral.interfaces.values() {
            if let Some(vrf) = iface.vrf() {
                locs.insert(StartLocation::node_vrf(node.clone(), vrf.to_string()));
            }
        }
    }
    for (host_name, host) in snapshot.hosts() {
        locs.insert(StartLocation::node_vrf(
            host_name.clone(),
            host.effective_vrf(),
        ));
    }
    locs.into_iter().collect()
}

fn format_ip_protocol(proto: IpProtocol) -> String {
    match proto {
        IpProtocol::Any => "ip".to_string(),
        IpProtocol::Icmp => "icmp".to_string(),
        IpProtocol::Icmpv6 => "icmpv6".to_string(),
        IpProtocol::Igmp => "igmp".to_string(),
        IpProtocol::Tcp => "tcp".to_string(),
        IpProtocol::Udp => "udp".to_string(),
        IpProtocol::Esp => "esp".to_string(),
        IpProtocol::Ah => "ah".to_string(),
        IpProtocol::Gre => "gre".to_string(),
        IpProtocol::Ospf => "ospf".to_string(),
        IpProtocol::Number(n) => format!("proto-{n}"),
    }
}

fn format_port_ranges(ports: &[hier_config_ir::PortRange]) -> String {
    let mut out = String::new();
    for (idx, r) in ports.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        if r.start() == r.end() {
            let _ = write!(out, "{}", r.start());
        } else {
            let _ = write!(out, "{}-{}", r.start(), r.end());
        }
    }
    out
}

fn format_ipv4_acl_line(line: &AclLine) -> String {
    let mut out = String::new();
    if let Some(seq) = line.sequence {
        let _ = write!(out, "{seq} ");
    }
    if let Some(name) = &line.name {
        let _ = write!(out, "[{name}] ");
    }
    let _ = write!(
        out,
        "{} {}",
        acl_action_name(line.action),
        format_ip_protocol(line.protocol)
    );
    match line.src_prefix {
        Some(p) => {
            let _ = write!(out, " {p}");
        }
        None => out.push_str(" any"),
    }
    if !line.src_ports.is_empty() {
        let _ = write!(out, " sport {}", format_port_ranges(&line.src_ports));
    }
    match line.dst_prefix {
        Some(p) => {
            let _ = write!(out, " {p}");
        }
        None => out.push_str(" any"),
    }
    if !line.dst_ports.is_empty() {
        let _ = write!(out, " dport {}", format_port_ranges(&line.dst_ports));
    }
    out
}

fn format_ipv6_acl_line(line: &Ipv6AclLine) -> String {
    let mut out = String::new();
    if let Some(seq) = line.sequence {
        let _ = write!(out, "{seq} ");
    }
    if let Some(name) = &line.name {
        let _ = write!(out, "[{name}] ");
    }
    let _ = write!(
        out,
        "{} {}",
        acl_action_name(line.action),
        format_ip_protocol(line.protocol)
    );
    match line.src_prefix {
        Some(p) => {
            let _ = write!(out, " {p}");
        }
        None => out.push_str(" any"),
    }
    if !line.src_ports.is_empty() {
        let _ = write!(out, " sport {}", format_port_ranges(&line.src_ports));
    }
    match line.dst_prefix {
        Some(p) => {
            let _ = write!(out, " {p}");
        }
        None => out.push_str(" any"),
    }
    if !line.dst_ports.is_empty() {
        let _ = write!(out, " dport {}", format_port_ranges(&line.dst_ports));
    }
    out
}

fn format_static_next_hop(nh: &StaticRouteNextHop) -> String {
    match nh {
        StaticRouteNextHop::Ip { address } => address.to_string(),
        StaticRouteNextHop::Interface { interface } => interface.clone(),
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            format!("{address}@{interface}")
        }
        StaticRouteNextHop::Discard => "discard".to_string(),
        StaticRouteNextHop::NextVrf { vrf } => format!("vrf:{vrf}"),
    }
}

fn flow_traces_columns() -> Vec<AnswerColumn> {
    vec![
        AnswerColumn::new("Flow", AnswerColumnType::Object),
        AnswerColumn::new("Traces", AnswerColumnType::List),
        AnswerColumn::new("TraceCount", AnswerColumnType::Integer),
    ]
}

// ============================================================================
// 1. DetectLoopsQuestion (`detectLoops`)
// ============================================================================

/// Batfish-analogous `detectLoops` question that runs symbolic reachability across
/// snapshot devices and VRFs targeting [`FlowDisposition::Loop`], extracting concrete
/// loop witness flows and traces.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DetectLoopsQuestion {
    /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
    pub start_locations: Vec<StartLocation>,
    /// Symbolic packet header constraint (default matches all packets).
    pub headers: HeaderConstraint,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl DetectLoopsQuestion {
    /// Creates a new [`DetectLoopsQuestion`] inspecting all snapshot VRFs and headers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a [`StartLocation`] to inspect.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Sets the [`HeaderConstraint`] restricting analyzed packets.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderConstraint) -> Self {
        self.headers = headers;
        self
    }

    /// Overrides the maximum hop count per path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Executes loop detection over `dataplane`, returning an [`AnswerTable`] with
    /// columns `Flow`, `Traces`, and `TraceCount`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        const LOOP_BATCH_SIZE: usize = 64;
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let starts = if self.start_locations.is_empty() {
            all_snapshot_start_locations(dataplane.snapshot())
        } else {
            self.start_locations.clone()
        };

        // Pre-prune provably loop-free IPv4 and IPv6 destination intervals via atomic-interval
        // forwarding-graph cycle/depth analysis before running exact 5-tuple BDD verification.
        let prune = prune_loop_free_ipv4_intervals(dataplane, max_hops);
        if let Some(ref plan) = prune
            && plan.suspect_v4_prefixes.is_empty()
            && plan.suspect_v6_prefixes.is_empty()
        {
            return Ok(AnswerTable::new("detect_loops", flow_traces_columns()));
        }

        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);

        let eval_chunk = |chunk: &[StartLocation]| -> Result<Vec<AnswerRow>, QuestionError> {
            let mut local_rows = Vec::new();
            for subchunk in chunk.chunks(LOOP_BATCH_SIZE) {
                let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
                let mut header_bdd = self.headers.encode(&mut arena)?;
                if let Some(ref plan) = prune {
                    let mut scope_bdd = BddId::FALSE;
                    for &prefix in &plan.suspect_v4_prefixes {
                        let p_bdd = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, prefix)?;
                        scope_bdd = arena.or(scope_bdd, p_bdd)?;
                    }
                    for &prefix in &plan.suspect_v6_prefixes {
                        let p_bdd = HeaderSpace::encode_dst_ipv6_prefix(&mut arena, prefix)?;
                        scope_bdd = arena.or(scope_bdd, p_bdd)?;
                    }
                    header_bdd = arena.and(header_bdd, scope_bdd)?;
                    if header_bdd.is_false() {
                        continue;
                    }
                }
                let loop_bdds = sym_engine.loop_flows_many(&mut arena, subchunk, header_bdd)?;

                for (start, &loop_bdd) in subchunk.iter().zip(loop_bdds.iter()) {
                    if !loop_bdd.is_false()
                        && let Some(witness) = HeaderSpace::sat_flow(&arena, loop_bdd)
                    {
                        let loop_traces: Vec<Trace> = trace_engine
                            .trace(start, witness)
                            .into_iter()
                            .filter(|t| t.disposition == FlowDisposition::Loop)
                            .collect();
                        local_rows.push(
                            AnswerRow::new()
                                .with_value("Flow", flow_to_value(witness))
                                .with_value("Traces", traces_to_value(&loop_traces))
                                .with_value("TraceCount", loop_traces.len()),
                        );
                    }
                }
            }
            Ok(local_rows)
        };

        let workers = if starts.len() >= 16 {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .min(starts.len() / 8)
                .max(1)
        } else {
            1
        };

        let rows = if workers <= 1 {
            eval_chunk(&starts)?
        } else {
            let chunk_len = starts.len().div_ceil(workers);
            std::thread::scope(|scope| {
                let handles: Vec<_> = starts
                    .chunks(chunk_len)
                    .map(|chunk| scope.spawn(move || eval_chunk(chunk)))
                    .collect();
                let mut combined = Vec::new();
                for handle in handles {
                    let part = handle
                        .join()
                        .unwrap_or_else(|e| std::panic::resume_unwind(e))?;
                    combined.extend(part);
                }
                Ok::<Vec<AnswerRow>, QuestionError>(combined)
            })?
        };

        Ok(AnswerTable::new("detect_loops", flow_traces_columns()).with_rows(rows))
    }
}

struct LoopPrunePlan {
    suspect_v4_prefixes: Vec<HsIpv4Prefix>,
    suspect_v6_prefixes: Vec<HsIpv6Prefix>,
}

#[derive(Clone, Copy)]
struct SweepEvent {
    /// Packed `(pos << 9) | (plen << 1) | is_enter`.
    key: u64,
    /// `0..num_vrfs` for per-VRF local overlay, `num_vrfs..num_vrfs + num_groups`
    /// for shared [`hier_config_dataplane::RelativeVrfFib`] group, or `u32::MAX` for peer sentinel.
    slot_idx: u32,
    action_id: u32,
}

impl SweepEvent {
    #[inline]
    const fn new(pos: u64, is_enter: bool, plen: u8, slot_idx: u32, action_id: u32) -> Self {
        let key = (pos << 9) | ((plen as u64) << 1) | (is_enter as u64);
        Self {
            key,
            slot_idx,
            action_id,
        }
    }

    #[inline]
    const fn pos(self) -> u64 {
        self.key >> 9
    }

    #[inline]
    const fn plen(self) -> u8 {
        ((self.key >> 1) & 0xff) as u8
    }

    #[inline]
    const fn is_enter(self) -> bool {
        (self.key & 1) != 0
    }
}

#[derive(Clone, Copy)]
struct FibInterval {
    net: u32,
    plen: u8,
    slot_idx: u32,
    action_id: u32,
}

struct SharedGroupSpec<'a> {
    fib: &'a VrfFib,
    resolved_action_ids: Vec<u32>,
}

struct WorkerCollectResult {
    entries: Vec<FibInterval>,
    samples: Vec<u32>,
}

#[derive(Clone, Copy)]
struct SweepGraph<'a> {
    vrf_to_group: &'a [u32],
    local_cur_plen: &'a [i8],
    local_cur_action: &'a [u32],
    group_cur_plen: &'a [i8],
    group_cur_action: &'a [u32],
    multi_targets: &'a [Vec<usize>],
}

impl SweepGraph<'_> {
    #[inline]
    const fn num_vrfs(self) -> usize {
        self.vrf_to_group.len()
    }

    #[inline]
    const fn action(self, v: usize) -> u32 {
        let g = self.vrf_to_group[v];
        if g == u32::MAX {
            self.local_cur_action[v]
        } else {
            let g_idx = g as usize;
            if self.local_cur_plen[v] >= self.group_cur_plen[g_idx] {
                self.local_cur_action[v]
            } else {
                self.group_cur_action[g_idx]
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::cognitive_complexity)]
fn resolve_action_set_id(
    actions: &[FibAction],
    node: &str,
    vrf_idx: usize,
    vrf_indices: &HashMap<(&str, &str), usize>,
    node_nbrs: &[(&str, u32, usize)],
    num_vrfs_u32: u32,
    targets: &mut Vec<usize>,
    multi_targets: &mut Vec<Vec<usize>>,
    multi_target_intern: &mut HashMap<Vec<usize>, u32>,
    deliver_peer_targets: &mut HashMap<u32, Vec<(usize, usize)>>,
) -> u32 {
    targets.clear();
    for action in actions {
        match action {
            FibAction::Accept | FibAction::DropNullRoute => {}
            FibAction::NextVrf(next_vrf) => {
                if let Some(&dst_idx) = vrf_indices.get(&(node, next_vrf.as_str())) {
                    targets.push(dst_idx);
                }
            }
            FibAction::DeliverToSubnet { iface } => {
                let iface_str = iface.as_str();
                for &(nbr_iface, peer_bits, dst_idx) in node_nbrs {
                    if nbr_iface == iface_str {
                        let entry = deliver_peer_targets.entry(peer_bits).or_default();
                        if !entry.contains(&(vrf_idx, dst_idx)) {
                            entry.push((vrf_idx, dst_idx));
                        }
                    }
                }
            }
            FibAction::Forward {
                egress_iface,
                arp_ip,
            } => {
                let iface_str = egress_iface.as_str();
                match arp_ip {
                    Some(IpAddr::V4(want_v4)) => {
                        let want_bits = want_v4.to_bits();
                        let start = node_nbrs.partition_point(|x| x.1 < want_bits);
                        for &(nbr_iface, peer_bits, dst_idx) in &node_nbrs[start..] {
                            if peer_bits != want_bits {
                                break;
                            }
                            if nbr_iface == iface_str {
                                targets.push(dst_idx);
                            }
                        }
                    }
                    Some(IpAddr::V6(_)) => {}
                    None => {
                        for &(nbr_iface, _, dst_idx) in node_nbrs {
                            if nbr_iface == iface_str {
                                targets.push(dst_idx);
                            }
                        }
                    }
                }
            }
        }
    }

    if targets.is_empty() {
        0
    } else if targets.len() == 1 {
        u32::try_from(targets[0]).unwrap_or(u32::MAX - 1) + 1
    } else {
        targets.sort_unstable();
        targets.dedup();
        if targets.len() == 1 {
            u32::try_from(targets[0]).unwrap_or(u32::MAX - 1) + 1
        } else if let Some(&local_id) = multi_target_intern.get(targets.as_slice()) {
            num_vrfs_u32 + 1 + local_id
        } else {
            let local_id = u32::try_from(multi_targets.len()).unwrap_or(u32::MAX);
            let owned = targets.clone();
            multi_targets.push(owned.clone());
            multi_target_intern.insert(owned, local_id);
            num_vrfs_u32 + 1 + local_id
        }
    }
}

fn collect_shared_group_chunk(
    group_chunk: &[SharedGroupSpec<'_>],
    group_base_idx: usize,
    num_vrfs_u32: u32,
    sample_stride: usize,
) -> WorkerCollectResult {
    let est_entries: usize = group_chunk
        .iter()
        .map(|g| g.fib.relative_fib().v4_entry_count())
        .sum();
    let mut entries = Vec::with_capacity(est_entries);
    let mut samples = Vec::with_capacity(est_entries / sample_stride.max(1) + 1);
    let mut seen_count = 0usize;

    for (local_i, group) in group_chunk.iter().enumerate() {
        let g_idx = u32::try_from(group_base_idx + local_i).unwrap_or(u32::MAX);
        let slot_idx = num_vrfs_u32 + g_idx;
        let resolved_ids = &group.resolved_action_ids;
        group.fib.for_each_shared_v4_entry(|prefix, rel_act_id| {
            let action_id = resolved_ids[rel_act_id as usize];
            let net = prefix.network().to_bits();
            if sample_stride > 0 && seen_count.is_multiple_of(sample_stride) {
                samples.push(net);
            }
            seen_count += 1;
            entries.push(FibInterval {
                net,
                plen: prefix.prefix_len(),
                slot_idx,
                action_id,
            });
        });
    }

    WorkerCollectResult { entries, samples }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn sweep_bucket_events(
    mut events: Vec<SweepEvent>,
    bucket_end: u64,
    vrf_to_group: &[u32],
    num_groups: usize,
    multi_targets: &[Vec<usize>],
    deliver_peer_targets: &HashMap<u32, Vec<(usize, usize)>>,
    max_hops: usize,
) -> Vec<(u64, u64)> {
    if events.len() >= 256 {
        let mut keyed: Vec<(u64, u32)> = events
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                #[allow(clippy::cast_possible_truncation)]
                (e.key, idx as u32)
            })
            .collect();
        hier_config_simd::radix_sort_u64_with_u32_simd(&mut keyed);
        events = keyed
            .into_iter()
            .map(|(_, idx)| events[idx as usize])
            .collect();
    } else {
        events.sort_unstable_by_key(|e| e.key);
    }

    let num_vrfs = vrf_to_group.len();
    let mut local_stacks: Vec<Vec<(u8, u32)>> = vec![Vec::new(); num_vrfs];
    let mut local_cur_plen: Vec<i8> = vec![-1; num_vrfs];
    let mut local_cur_action: Vec<u32> = vec![0; num_vrfs];

    let mut group_stacks: Vec<Vec<(u8, u32)>> = vec![Vec::new(); num_groups];
    let mut group_cur_plen: Vec<i8> = vec![-1; num_groups];
    let mut group_cur_action: Vec<u32> = vec![0; num_groups];

    let mut dfs_state: Vec<u32> = vec![0; num_vrfs];
    let mut dfs_depth: Vec<usize> = vec![0; num_vrfs];
    let mut dfs_epoch: u32 = 0;

    let mut non_empty_local: usize = 0;
    let mut non_empty_groups: usize = 0;
    let mut prev_has_loop = false;
    let mut prev_had_peer_extra = false;
    let mut loop_intervals: Vec<(u64, u64)> = Vec::new();

    let mut idx = 0usize;
    while idx < events.len() {
        let pos = events[idx].pos();
        let mut graph_changed = false;
        let mut edge_added_or_modified = false;

        while idx < events.len() && events[idx].pos() == pos {
            let ev = events[idx];
            if ev.slot_idx != u32::MAX {
                let slot = ev.slot_idx as usize;
                let plen = ev.plen();
                let action_id = ev.action_id;
                if slot < num_vrfs {
                    let vrf_idx = slot;
                    let g = vrf_to_group[vrf_idx];
                    let old_eff = if g == u32::MAX {
                        local_cur_action[vrf_idx]
                    } else {
                        let g_idx = g as usize;
                        if local_cur_plen[vrf_idx] >= group_cur_plen[g_idx] {
                            local_cur_action[vrf_idx]
                        } else {
                            group_cur_action[g_idx]
                        }
                    };
                    let stack = &mut local_stacks[vrf_idx];
                    if ev.is_enter() {
                        stack.push((plen, action_id));
                    } else if let Some(pos_in_stack) =
                        stack.iter().rposition(|&item| item == (plen, action_id))
                    {
                        stack.swap_remove(pos_in_stack);
                    }
                    let (new_plen, new_act) = stack
                        .iter()
                        .max_by_key(|&&(l, _)| l)
                        .map_or((-1i8, 0u32), |&(l, id)| (i8::try_from(l).unwrap_or(32), id));
                    let old_local_act = local_cur_action[vrf_idx];
                    if old_local_act == 0 && new_act != 0 {
                        non_empty_local += 1;
                    } else if old_local_act != 0 && new_act == 0 {
                        non_empty_local -= 1;
                    }
                    local_cur_plen[vrf_idx] = new_plen;
                    local_cur_action[vrf_idx] = new_act;

                    let new_eff = if g == u32::MAX {
                        new_act
                    } else {
                        let g_idx = g as usize;
                        if new_plen >= group_cur_plen[g_idx] {
                            new_act
                        } else {
                            group_cur_action[g_idx]
                        }
                    };
                    if new_eff != old_eff {
                        graph_changed = true;
                        if new_eff != 0 {
                            edge_added_or_modified = true;
                        }
                    }
                } else {
                    let g_idx = slot - num_vrfs;
                    let stack = &mut group_stacks[g_idx];
                    if ev.is_enter() {
                        stack.push((plen, action_id));
                    } else if let Some(pos_in_stack) =
                        stack.iter().rposition(|&item| item == (plen, action_id))
                    {
                        stack.swap_remove(pos_in_stack);
                    }
                    let (new_plen, new_act) = stack
                        .iter()
                        .max_by_key(|&&(l, _)| l)
                        .map_or((-1i8, 0u32), |&(l, id)| (i8::try_from(l).unwrap_or(32), id));
                    let old_plen = group_cur_plen[g_idx];
                    let old_act = group_cur_action[g_idx];
                    if new_plen != old_plen || new_act != old_act {
                        if old_act == 0 && new_act != 0 {
                            non_empty_groups += 1;
                        } else if old_act != 0 && new_act == 0 {
                            non_empty_groups -= 1;
                        }
                        group_cur_plen[g_idx] = new_plen;
                        group_cur_action[g_idx] = new_act;
                        graph_changed = true;
                        if new_act != 0 || new_plen < old_plen {
                            edge_added_or_modified = true;
                        }
                    }
                }
            }
            idx += 1;
        }

        if idx >= events.len() || pos >= bucket_end {
            break;
        }
        let next_pos = events[idx].pos().min(bucket_end);
        if next_pos <= pos {
            continue;
        }

        let peer_extra = if next_pos == pos + 1 {
            u32::try_from(pos)
                .ok()
                .and_then(|bits| deliver_peer_targets.get(&bits))
        } else {
            None
        };

        let graph = SweepGraph {
            vrf_to_group,
            local_cur_plen: &local_cur_plen,
            local_cur_action: &local_cur_action,
            group_cur_plen: &group_cur_plen,
            group_cur_action: &group_cur_action,
            multi_targets,
        };

        let has_loop = if peer_extra.is_none() {
            if non_empty_local == 0 && non_empty_groups == 0 {
                false
            } else if !graph_changed && !prev_had_peer_extra {
                prev_has_loop
            } else if !prev_has_loop && !edge_added_or_modified {
                // Removing edges from a loop-free, depth-bounded DAG preserves both properties.
                false
            } else {
                forwarding_graph_has_loop_or_exceeds_hops(
                    graph,
                    None,
                    max_hops,
                    &mut dfs_state,
                    &mut dfs_depth,
                    &mut dfs_epoch,
                )
            }
        } else {
            forwarding_graph_has_loop_or_exceeds_hops(
                graph,
                peer_extra.map(Vec::as_slice),
                max_hops,
                &mut dfs_state,
                &mut dfs_depth,
                &mut dfs_epoch,
            )
        };

        prev_has_loop = has_loop;
        prev_had_peer_extra = peer_extra.is_some();

        if has_loop {
            if let Some(last) = loop_intervals.last_mut()
                && last.1 == pos
            {
                last.1 = next_pos;
            } else {
                loop_intervals.push((pos, next_pos));
            }
        }
    }

    loop_intervals
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn prune_loop_free_ipv4_intervals(dataplane: &Dataplane, max_hops: usize) -> Option<LoopPrunePlan> {
    const MAX_SWEEP_WAVE: usize = 4;

    let snapshot = dataplane.snapshot();
    let mut suspect_set: BTreeSet<HsIpv4Prefix> = BTreeSet::new();

    let mut suspect_v6_set: BTreeSet<HsIpv6Prefix> = BTreeSet::new();

    for device in snapshot.devices().values() {
        if !device.neutral.pbr_policies().is_none_or(BTreeMap::is_empty)
            || !device
                .neutral
                .virtual_servers()
                .is_none_or(BTreeMap::is_empty)
        {
            return None;
        }
        for rule in device.neutral.nat_rules() {
            if rule.direction == NatDirection::Destination {
                if rule.match_acl.is_some() {
                    return None;
                }
                match rule.match_prefix? {
                    hier_config_ir::IpPrefix::V4(prefix) => {
                        let hs_prefix =
                            HsIpv4Prefix::new(prefix.addr(), prefix.prefix_len()).ok()?;
                        suspect_set.insert(hs_prefix);
                    }
                    hier_config_ir::IpPrefix::V6(prefix) => {
                        let hs_prefix =
                            HsIpv6Prefix::new(prefix.addr(), prefix.prefix_len()).ok()?;
                        suspect_v6_set.insert(hs_prefix);
                    }
                }
            }
        }
    }

    let mut vrf_indices: HashMap<(&str, &str), usize> =
        HashMap::with_capacity(dataplane.fibs().len());
    let mut vrf_list: Vec<(&str, &str)> = Vec::with_capacity(dataplane.fibs().len());
    for (node, vrfs) in dataplane.fibs() {
        for vrf in vrfs.keys() {
            let idx = vrf_list.len();
            vrf_indices.insert((node.as_str(), vrf.as_str()), idx);
            vrf_list.push((node.as_str(), vrf.as_str()));
        }
    }
    let num_vrfs = vrf_list.len();
    if num_vrfs == 0 {
        return Some(LoopPrunePlan {
            suspect_v4_prefixes: Vec::new(),
            suspect_v6_prefixes: Vec::new(),
        });
    }
    let num_vrfs_u32 = u32::try_from(num_vrfs).ok()?;
    if num_vrfs_u32 >= u32::MAX - 1 {
        return None;
    }

    // Precompute IPv4 Layer 3 adjacency lookup `node1 -> Vec<(iface1, peer_v4_bits, dst_vrf_idx)>`
    // sorted by `peer_v4_bits` for O(log deg) lookup without per-FIB allocations.
    let mut l3_ipv4_by_node: HashMap<&str, Vec<(&str, u32, usize)>> =
        HashMap::with_capacity(dataplane.fibs().len());
    for edge in dataplane.topology().layer3.edges() {
        let IpAddr::V4(peer_v4) = edge.ip2 else {
            continue;
        };
        let dst_vrf = snapshot
            .device(&edge.node2.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
            .and_then(|i| i.vrf())
            .unwrap_or(DEFAULT_VRF);
        if let Some(&dst_idx) = vrf_indices.get(&(edge.node2.node.as_str(), dst_vrf)) {
            l3_ipv4_by_node
                .entry(edge.node1.node.as_str())
                .or_default()
                .push((edge.node1.interface.as_str(), peer_v4.to_bits(), dst_idx));
        }
    }
    for nbrs in l3_ipv4_by_node.values_mut() {
        nbrs.sort_unstable_by_key(|x| x.1);
    }

    // Group VRFs by `(Arc::as_ptr(relative_fib), resolved_shared_action_ids)` so each
    // equivalence class of shared `RelativeVrfFib` tries is walked and swept ONCE, while
    // per-VRF local overlays (`local_connected_v4` + `/32` `Accept` entries) update
    // only their individual VRF's local slot.
    let mut has_ipv6 = false;
    let mut vrf_to_group: Vec<u32> = vec![u32::MAX; num_vrfs];
    let mut groups: Vec<SharedGroupSpec<'_>> = Vec::new();
    let mut group_intern: HashMap<(usize, Vec<u32>), u32> = HashMap::new();
    let mut multi_targets: Vec<Vec<usize>> = Vec::new();
    let mut multi_target_intern: HashMap<Vec<usize>, u32> = HashMap::new();
    let mut deliver_peer_targets: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
    let mut local_intervals: Vec<FibInterval> = Vec::new();
    let mut targets_buf: Vec<usize> = Vec::new();

    for (vrf_idx, &(node, vrf)) in vrf_list.iter().enumerate() {
        let Some(fib) = dataplane.vrf_fib(node, vrf) else {
            continue;
        };
        if fib.has_ipv6_entries() {
            has_ipv6 = true;
        }
        let vrf_idx_u32 = u32::try_from(vrf_idx).unwrap_or(u32::MAX);
        let node_nbrs = l3_ipv4_by_node.get(node).map_or(&[][..], Vec::as_slice);

        if fib.relative_fib().v4_entry_count() > 0 {
            let resolved_sets = fib.resolved_action_sets();
            let mut resolved_ids = Vec::with_capacity(resolved_sets.len());
            for actions in resolved_sets {
                let id = resolve_action_set_id(
                    actions,
                    node,
                    vrf_idx,
                    &vrf_indices,
                    node_nbrs,
                    num_vrfs_u32,
                    &mut targets_buf,
                    &mut multi_targets,
                    &mut multi_target_intern,
                    &mut deliver_peer_targets,
                );
                resolved_ids.push(id);
            }
            let rel_ptr = Arc::as_ptr(fib.relative_fib()) as usize;
            let key = (rel_ptr, resolved_ids);
            let group_id = if let Some(&existing) = group_intern.get(&key) {
                existing
            } else {
                let g_id = u32::try_from(groups.len()).ok()?;
                groups.push(SharedGroupSpec {
                    fib,
                    resolved_action_ids: key.1.clone(),
                });
                group_intern.insert(key, g_id);
                g_id
            };
            vrf_to_group[vrf_idx] = group_id;
        }

        for (prefix, actions) in fib.local_v4_overlay_entries() {
            let action_id = resolve_action_set_id(
                actions,
                node,
                vrf_idx,
                &vrf_indices,
                node_nbrs,
                num_vrfs_u32,
                &mut targets_buf,
                &mut multi_targets,
                &mut multi_target_intern,
                &mut deliver_peer_targets,
            );
            local_intervals.push(FibInterval {
                net: prefix.network().to_bits(),
                plen: prefix.prefix_len(),
                slot_idx: vrf_idx_u32,
                action_id,
            });
        }
    }
    drop(group_intern);
    drop(multi_target_intern);

    let num_groups = groups.len();
    if num_vrfs
        .checked_add(num_groups)
        .is_none_or(|sum| sum >= u32::MAX as usize)
    {
        return None;
    }

    let shared_entries_count: usize = groups
        .iter()
        .map(|g| g.fib.relative_fib().v4_entry_count())
        .sum();
    let est_fib_entries = shared_entries_count + local_intervals.len();

    let max_workers = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);

    if max_workers <= 1 || est_fib_entries < 4_096 {
        let mut events =
            Vec::with_capacity(est_fib_entries.saturating_mul(2) + deliver_peer_targets.len() * 2);
        for e in local_intervals {
            let net = u64::from(e.net);
            let end = net + (1u64 << u32::from(32 - e.plen));
            events.push(SweepEvent::new(net, true, e.plen, e.slot_idx, e.action_id));
            events.push(SweepEvent::new(end, false, e.plen, e.slot_idx, e.action_id));
        }
        for (g_idx, group) in groups.iter().enumerate() {
            let slot_idx = num_vrfs_u32 + u32::try_from(g_idx).unwrap_or(u32::MAX);
            let resolved_ids = &group.resolved_action_ids;
            group.fib.for_each_shared_v4_entry(|prefix, rel_act_id| {
                let action_id = resolved_ids[rel_act_id as usize];
                let net = u64::from(prefix.network().to_bits());
                let plen = prefix.prefix_len();
                let end = net + (1u64 << u32::from(32 - plen));
                events.push(SweepEvent::new(net, true, plen, slot_idx, action_id));
                events.push(SweepEvent::new(end, false, plen, slot_idx, action_id));
            });
        }
        for &peer_bits in deliver_peer_targets.keys() {
            let p = u64::from(peer_bits);
            events.push(SweepEvent::new(p, false, 255, u32::MAX, u32::MAX));
            events.push(SweepEvent::new(p + 1, false, 255, u32::MAX, u32::MAX));
        }
        let intervals = sweep_bucket_events(
            events,
            1u64 << 32,
            &vrf_to_group,
            num_groups,
            &multi_targets,
            &deliver_peer_targets,
            max_hops,
        );
        for (start, end) in intervals {
            push_interval_as_cidrs(start, end, &mut suspect_set);
        }
        if has_ipv6 {
            collect_suspect_ipv6_prefixes(
                dataplane,
                &vrf_list,
                &vrf_indices,
                max_hops,
                &mut suspect_v6_set,
            );
        }
        return Some(LoopPrunePlan {
            suspect_v4_prefixes: suspect_set.into_iter().collect(),
            suspect_v6_prefixes: suspect_v6_set.into_iter().collect(),
        });
    }

    // Parallel Phase 1: Collect FIB intervals per shared-group chunk (plus local overlays).
    let mut worker_results: Vec<WorkerCollectResult> = if groups.is_empty() {
        Vec::new()
    } else {
        let num_workers = max_workers.min(groups.len());
        let groups_per_worker = groups.len().div_ceil(num_workers);
        std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(num_workers);
            for (chunk_idx, group_chunk) in groups.chunks(groups_per_worker).enumerate() {
                let group_base_idx = chunk_idx * groups_per_worker;
                handles.push(s.spawn(move || {
                    collect_shared_group_chunk(group_chunk, group_base_idx, num_vrfs_u32, 64)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("detect_loops collect worker panicked"))
                .collect()
        })
    };
    if !local_intervals.is_empty() {
        let samples: Vec<u32> = local_intervals.iter().step_by(64).map(|e| e.net).collect();
        worker_results.push(WorkerCollectResult {
            entries: local_intervals,
            samples,
        });
    }

    let mut all_samples: Vec<u32> = Vec::new();
    for res in &mut worker_results {
        all_samples.append(&mut res.samples);
    }

    // Build balanced disjoint IPv4 address-space partition bounds from sampled starts.
    let num_buckets = max_workers.min(16);
    all_samples.sort_unstable();
    let mut bounds: Vec<u64> = Vec::with_capacity(num_buckets + 1);
    bounds.push(0);
    if !all_samples.is_empty() && num_buckets > 1 {
        for i in 1..num_buckets {
            let sample_idx = (all_samples.len() * i) / num_buckets;
            let b = u64::from(all_samples[sample_idx]);
            if b > *bounds.last().unwrap_or(&0) && b < (1u64 << 32) {
                bounds.push(b);
            }
        }
    }
    drop(all_samples);
    bounds.push(1u64 << 32);
    let actual_buckets = bounds.len() - 1;

    // Parallel Phase 2: Consume `worker_results` by value and scatter into disjoint
    // address-space buckets, dropping each worker's `entries` immediately after scatter.
    let mut scattered: Vec<Vec<Vec<SweepEvent>>> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(worker_results.len());
        let bounds_ref = &bounds;
        for res in worker_results {
            handles.push(s.spawn(move || {
                let entries = res.entries;
                let mut local_buckets: Vec<Vec<SweepEvent>> = (0..actual_buckets)
                    .map(|_| Vec::with_capacity((entries.len() * 2) / actual_buckets + 16))
                    .collect();
                for e in entries {
                    let net = u64::from(e.net);
                    let end = net + (1u64 << u32::from(32 - e.plen));
                    let b_start = bounds_ref.partition_point(|&b| b <= net) - 1;
                    let b_end = bounds_ref.partition_point(|&b| b < end) - 1;
                    if b_start == b_end {
                        local_buckets[b_start].push(SweepEvent::new(
                            net,
                            true,
                            e.plen,
                            e.slot_idx,
                            e.action_id,
                        ));
                        local_buckets[b_start].push(SweepEvent::new(
                            end,
                            false,
                            e.plen,
                            e.slot_idx,
                            e.action_id,
                        ));
                    } else {
                        for (b, bucket) in local_buckets
                            .iter_mut()
                            .enumerate()
                            .take(b_end + 1)
                            .skip(b_start)
                        {
                            let lo = net.max(bounds_ref[b]);
                            let hi = end.min(bounds_ref[b + 1]);
                            bucket.push(SweepEvent::new(lo, true, e.plen, e.slot_idx, e.action_id));
                            bucket.push(SweepEvent::new(
                                hi,
                                false,
                                e.plen,
                                e.slot_idx,
                                e.action_id,
                            ));
                        }
                    }
                }
                local_buckets
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("detect_loops scatter worker panicked"))
            .collect()
    });

    // Assign peer sentinel events to their owning bucket.
    let mut peer_sentinels_by_bucket: Vec<Vec<u64>> = vec![Vec::new(); actual_buckets];
    for &peer_bits in deliver_peer_targets.keys() {
        let p = u64::from(peer_bits);
        let b = bounds.partition_point(|&bnd| bnd <= p) - 1;
        peer_sentinels_by_bucket[b].push(p);
    }

    // Parallel Phase 3: Sort & sweep disjoint buckets in bounded waves, draining and
    // freeing each bucket's scattered chunks via `std::mem::take` before sweeping.
    let wave_size = max_workers.clamp(1, MAX_SWEEP_WAVE);
    let mut bucket_intervals: Vec<Vec<(u64, u64)>> = Vec::with_capacity(actual_buckets);

    for wave_start in (0..actual_buckets).step_by(wave_size) {
        let wave_end = (wave_start + wave_size).min(actual_buckets);
        let wave_cols: Vec<(usize, Vec<Vec<SweepEvent>>)> = (wave_start..wave_end)
            .map(|b| {
                let chunks: Vec<Vec<SweepEvent>> = scattered
                    .iter_mut()
                    .map(|w| std::mem::take(&mut w[b]))
                    .collect();
                (b, chunks)
            })
            .collect();

        let wave_res: Vec<Vec<(u64, u64)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(wave_cols.len());
            let vrf_to_group_ref = &vrf_to_group;
            let multi_ref = &multi_targets;
            let deliver_ref = &deliver_peer_targets;
            let sentinels_ref = &peer_sentinels_by_bucket;
            for (b, chunks) in wave_cols {
                let bucket_end = bounds[b + 1];
                handles.push(s.spawn(move || {
                    let total_len: usize =
                        chunks.iter().map(Vec::len).sum::<usize>() + sentinels_ref[b].len() * 2;
                    let mut events = Vec::with_capacity(total_len);
                    for chunk in chunks {
                        events.extend(chunk);
                    }
                    for &p in &sentinels_ref[b] {
                        events.push(SweepEvent::new(p, false, 255, u32::MAX, u32::MAX));
                        events.push(SweepEvent::new(p + 1, false, 255, u32::MAX, u32::MAX));
                    }
                    sweep_bucket_events(
                        events,
                        bucket_end,
                        vrf_to_group_ref,
                        num_groups,
                        multi_ref,
                        deliver_ref,
                        max_hops,
                    )
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("detect_loops sweep worker panicked"))
                .collect()
        });
        bucket_intervals.extend(wave_res);
    }

    let mut merged: Vec<(u64, u64)> = Vec::new();
    for intervals in bucket_intervals {
        for (start, end) in intervals {
            if let Some(last) = merged.last_mut()
                && last.1 == start
            {
                last.1 = end;
            } else {
                merged.push((start, end));
            }
        }
    }
    for (start, end) in merged {
        push_interval_as_cidrs(start, end, &mut suspect_set);
    }

    if has_ipv6 {
        collect_suspect_ipv6_prefixes(
            dataplane,
            &vrf_list,
            &vrf_indices,
            max_hops,
            &mut suspect_v6_set,
        );
    }

    Some(LoopPrunePlan {
        suspect_v4_prefixes: suspect_set.into_iter().collect(),
        suspect_v6_prefixes: suspect_v6_set.into_iter().collect(),
    })
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_suspect_ipv6_prefixes(
    dataplane: &Dataplane,
    vrf_list: &[(&str, &str)],
    vrf_indices: &HashMap<(&str, &str), usize>,
    max_hops: usize,
    suspect_v6_set: &mut BTreeSet<HsIpv6Prefix>,
) {
    #[derive(Clone, Copy)]
    struct V6Event {
        pos: u128,
        is_enter: bool,
        plen: u8,
        vrf_idx: u32,
        target_id: u32,
    }

    const NO_TARGET: u32 = u32::MAX;
    let snapshot = dataplane.snapshot();
    let num_vrfs = vrf_list.len();
    let num_vrfs_u32 = u32::try_from(num_vrfs).unwrap_or(u32::MAX - 1);

    let mut l3_v6_by_node: HashMap<&str, Vec<(&str, u128, usize)>> = HashMap::new();
    for edge in dataplane.topology().layer3.edges() {
        let IpAddr::V6(peer_v6) = edge.ip2 else {
            continue;
        };
        let dst_vrf = snapshot
            .device(&edge.node2.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
            .and_then(|i| i.vrf())
            .unwrap_or(DEFAULT_VRF);
        if let Some(&dst_idx) = vrf_indices.get(&(edge.node2.node.as_str(), dst_vrf)) {
            l3_v6_by_node
                .entry(edge.node1.node.as_str())
                .or_default()
                .push((edge.node1.interface.as_str(), peer_v6.to_bits(), dst_idx));
        }
    }
    for nbrs in l3_v6_by_node.values_mut() {
        nbrs.sort_unstable_by_key(|x| x.1);
    }

    let mut multi_targets: Vec<Vec<usize>> = Vec::new();
    let mut multi_intern: HashMap<Vec<usize>, u32> = HashMap::new();
    let mut events: Vec<V6Event> = Vec::new();
    let mut targets_buf: Vec<usize> = Vec::new();

    for (vrf_idx, &(node, vrf)) in vrf_list.iter().enumerate() {
        let Some(fib) = dataplane.vrf_fib(node, vrf) else {
            continue;
        };
        if !fib.has_ipv6_entries() {
            continue;
        }
        let vrf_u32 = u32::try_from(vrf_idx).unwrap_or(u32::MAX);
        let node_nbrs = l3_v6_by_node.get(node).map_or(&[][..], Vec::as_slice);
        let vrf_event_start = events.len();
        let mut vrf_has_target = false;

        for (prefix, actions) in fib.ipv6_entries_most_specific_first() {
            targets_buf.clear();
            for action in actions {
                match action {
                    FibAction::Forward {
                        egress_iface,
                        arp_ip,
                    } => match arp_ip {
                        Some(IpAddr::V6(nh)) => {
                            let nh_bits = nh.to_bits();
                            let start = node_nbrs.partition_point(|x| x.1 < nh_bits);
                            for &(iface, bits, dst_idx) in &node_nbrs[start..] {
                                if bits != nh_bits {
                                    break;
                                }
                                if iface == egress_iface && !targets_buf.contains(&dst_idx) {
                                    targets_buf.push(dst_idx);
                                }
                            }
                        }
                        None => {
                            for &(iface, _, dst_idx) in node_nbrs {
                                if iface == egress_iface && !targets_buf.contains(&dst_idx) {
                                    targets_buf.push(dst_idx);
                                }
                            }
                        }
                        Some(IpAddr::V4(_)) => {}
                    },
                    FibAction::DeliverToSubnet { iface } => {
                        for &(nif, bits, dst_idx) in node_nbrs {
                            if nif == iface && prefix.contains(std::net::Ipv6Addr::from_bits(bits))
                            {
                                let peer_tid = u32::try_from(dst_idx).unwrap_or(NO_TARGET);
                                events.push(V6Event {
                                    pos: bits,
                                    is_enter: true,
                                    plen: 128,
                                    vrf_idx: vrf_u32,
                                    target_id: peer_tid,
                                });
                                if bits < u128::MAX {
                                    events.push(V6Event {
                                        pos: bits + 1,
                                        is_enter: false,
                                        plen: 128,
                                        vrf_idx: vrf_u32,
                                        target_id: peer_tid,
                                    });
                                }
                            }
                        }
                    }
                    FibAction::NextVrf(target_vrf) => {
                        if let Some(&dst_idx) = vrf_indices.get(&(node, target_vrf.as_str()))
                            && !targets_buf.contains(&dst_idx)
                        {
                            targets_buf.push(dst_idx);
                        }
                    }
                    FibAction::Accept | FibAction::DropNullRoute => {}
                }
            }
            targets_buf.sort_unstable();
            let target_id = match targets_buf.as_slice() {
                [] => NO_TARGET,
                [single] => u32::try_from(*single).unwrap_or(NO_TARGET),
                _ => {
                    if let Some(&id) = multi_intern.get(&targets_buf) {
                        id
                    } else {
                        let id = num_vrfs_u32 + u32::try_from(multi_targets.len()).unwrap_or(0);
                        let owned = targets_buf.clone();
                        multi_targets.push(owned.clone());
                        multi_intern.insert(owned, id);
                        id
                    }
                }
            };
            if target_id != NO_TARGET {
                vrf_has_target = true;
            }

            let plen = prefix.prefix_len();
            let lo = prefix.network().to_bits();
            let hi = if plen == 0 {
                u128::MAX
            } else if plen >= 128 {
                lo
            } else {
                lo | (u128::MAX >> plen)
            };
            events.push(V6Event {
                pos: lo,
                is_enter: true,
                plen,
                vrf_idx: vrf_u32,
                target_id,
            });
            if hi < u128::MAX {
                events.push(V6Event {
                    pos: hi + 1,
                    is_enter: false,
                    plen,
                    vrf_idx: vrf_u32,
                    target_id,
                });
            }
        }
        if !vrf_has_target {
            events.truncate(vrf_event_start);
        }
    }

    if events.is_empty() {
        return;
    }

    events.sort_unstable_by_key(|e| (e.pos, e.is_enter));

    let mut stacks: Vec<Vec<(u8, u32)>> = vec![Vec::new(); num_vrfs];
    let mut active_target: Vec<u32> = vec![NO_TARGET; num_vrfs];
    let mut active_vrfs: Vec<usize> = Vec::new();
    let mut in_active: Vec<bool> = vec![false; num_vrfs];
    let mut state: Vec<u8> = vec![0; num_vrfs];
    let mut depth_memo: Vec<usize> = vec![0; num_vrfs];

    let mut idx = 0usize;
    while idx < events.len() {
        let pos = events[idx].pos;
        let mut any_deactivated = false;
        while idx < events.len() && events[idx].pos == pos {
            let ev = events[idx];
            idx += 1;
            let v = ev.vrf_idx as usize;
            let stack = &mut stacks[v];
            if ev.is_enter {
                let ins = stack.partition_point(|&(p, _)| p <= ev.plen);
                stack.insert(ins, (ev.plen, ev.target_id));
            } else if let Some(p) = stack
                .iter()
                .rposition(|&(pl, tid)| pl == ev.plen && tid == ev.target_id)
            {
                stack.remove(p);
            }
            let new_target = stack.last().map_or(NO_TARGET, |&(_, tid)| tid);
            if new_target == NO_TARGET && active_target[v] != NO_TARGET {
                any_deactivated = true;
            }
            active_target[v] = new_target;
            if new_target != NO_TARGET && !in_active[v] {
                in_active[v] = true;
                active_vrfs.push(v);
            }
        }

        // Compact `active_vrfs` only when at least one VRF transitioned to NO_TARGET.
        if any_deactivated {
            active_vrfs.retain(|&v| {
                let keep = active_target[v] != NO_TARGET;
                if !keep {
                    in_active[v] = false;
                }
                keep
            });
        }

        let hi = if idx < events.len() {
            events[idx].pos - 1
        } else {
            u128::MAX
        };
        if active_vrfs.is_empty() {
            continue;
        }

        // Fast check: a loop or path > max_hops (max_hops >= 2) requires at least one 2-hop edge.
        let mut has_two_hop = max_hops < 2;
        if !has_two_hop {
            'outer: for &u in &active_vrfs {
                let tid = active_target[u];
                if tid < num_vrfs_u32 {
                    if active_target[tid as usize] != NO_TARGET {
                        has_two_hop = true;
                        break;
                    }
                } else {
                    for &dst in &multi_targets[(tid - num_vrfs_u32) as usize] {
                        if active_target[dst] != NO_TARGET {
                            has_two_hop = true;
                            break 'outer;
                        }
                    }
                }
            }
        }
        if !has_two_hop {
            continue;
        }

        // Exact 3-color DFS over `active_vrfs` to detect cycles or depth > max_hops.
        let mut suspect = false;
        for &u in &active_vrfs {
            state[u] = 0;
            depth_memo[u] = 0;
        }
        for &start_v in &active_vrfs {
            if state[start_v] != 0 {
                continue;
            }
            if v6_dfs_has_loop_or_deep(
                start_v,
                &active_target,
                num_vrfs_u32,
                &multi_targets,
                max_hops,
                &mut state,
                &mut depth_memo,
            ) {
                suspect = true;
                break;
            }
        }
        if suspect {
            push_v6_interval_as_cidrs(pos, hi, suspect_v6_set);
        }
    }
}

fn v6_dfs_has_loop_or_deep(
    u: usize,
    active_target: &[u32],
    num_vrfs_u32: u32,
    multi_targets: &[Vec<usize>],
    max_hops: usize,
    state: &mut [u8],
    depth_memo: &mut [usize],
) -> bool {
    state[u] = 1;
    let tid = active_target[u];
    let mut best_depth = 0usize;
    let mut check_edge = |dst: usize, best: &mut usize| -> bool {
        if active_target[dst] == u32::MAX {
            *best = (*best).max(1);
            return *best > max_hops;
        }
        let dst_state = state[dst];
        match dst_state {
            1 => return true,
            0 if v6_dfs_has_loop_or_deep(
                dst,
                active_target,
                num_vrfs_u32,
                multi_targets,
                max_hops,
                state,
                depth_memo,
            ) =>
            {
                return true;
            }
            _ => {}
        }
        *best = (*best).max(1 + depth_memo[dst]);
        *best > max_hops
    };

    if tid < num_vrfs_u32 {
        if check_edge(tid as usize, &mut best_depth) {
            return true;
        }
    } else if tid != u32::MAX {
        for &dst in &multi_targets[(tid - num_vrfs_u32) as usize] {
            if check_edge(dst, &mut best_depth) {
                return true;
            }
        }
    }
    depth_memo[u] = best_depth;
    state[u] = 2;
    false
}

fn push_v6_interval_as_cidrs(mut lo: u128, hi: u128, out: &mut BTreeSet<HsIpv6Prefix>) {
    loop {
        let trailing = lo.trailing_zeros();
        let rem = hi - lo;
        let max_len = if rem == u128::MAX {
            128
        } else {
            (rem + 1).ilog2()
        };
        let host_bits = trailing.min(max_len);
        #[allow(clippy::cast_possible_truncation)]
        let plen = (128 - host_bits) as u8;
        if let Ok(pfx) = HsIpv6Prefix::new(std::net::Ipv6Addr::from_bits(lo), plen) {
            out.insert(pfx);
        }
        if host_bits == 128 {
            break;
        }
        let step = 1u128 << host_bits;
        if lo > hi - (step - 1) || lo + (step - 1) == hi {
            break;
        }
        lo += step;
    }
}

#[allow(clippy::cognitive_complexity)]
fn forwarding_graph_has_loop_or_exceeds_hops(
    graph: SweepGraph<'_>,
    peer_extra: Option<&[(usize, usize)]>,
    max_hops: usize,
    state: &mut [u32],
    depth: &mut [usize],
    epoch: &mut u32,
) -> bool {
    if *epoch > u32::MAX - 2 {
        state.fill(0);
        *epoch = 0;
    }
    *epoch += 2;
    let visiting = *epoch - 1;
    let done = *epoch;
    let num_vrfs = graph.num_vrfs();

    // Fast path: when there are far fewer shared FIB groups than VRFs, we only need to
    // DFS from: (1) VRFs with active local overrides, (2) peer_extra sources, and
    // (3) every outgoing target of every active group. Any unvisited member of group `g`
    // has no incoming edges from any visited node (hence cannot lie on a cycle) and has
    // depth `1 + max(depth[v] for v in targets(g))`.
    if graph.group_cur_action.len() * 4 < num_vrfs {
        for (vrf_idx, &act) in graph.local_cur_action.iter().enumerate() {
            if act == 0 || state[vrf_idx] == done {
                continue;
            }
            if dfs_check_node(
                vrf_idx, graph, peer_extra, max_hops, state, depth, visiting, done,
            ) {
                return true;
            }
        }
        if let Some(extras) = peer_extra {
            for &(src, _) in extras {
                if state[src] == done {
                    continue;
                }
                if dfs_check_node(
                    src, graph, peer_extra, max_hops, state, depth, visiting, done,
                ) {
                    return true;
                }
            }
        }
        for &act_id in graph.group_cur_action {
            if act_id == 0 {
                continue;
            }
            let act_usize = act_id as usize;
            let mut max_child_depth = 0usize;
            if act_usize <= num_vrfs {
                let v = act_usize - 1;
                if graph.action(v) == 0 && peer_extra.is_none() {
                    max_child_depth = 1;
                } else {
                    if state[v] != done
                        && dfs_check_node(
                            v, graph, peer_extra, max_hops, state, depth, visiting, done,
                        )
                    {
                        return true;
                    }
                    max_child_depth = depth[v] + 1;
                }
            } else {
                for &v in &graph.multi_targets[act_usize - 1 - num_vrfs] {
                    if graph.action(v) == 0 && peer_extra.is_none() {
                        max_child_depth = max_child_depth.max(1);
                    } else {
                        if state[v] != done
                            && dfs_check_node(
                                v, graph, peer_extra, max_hops, state, depth, visiting, done,
                            )
                        {
                            return true;
                        }
                        max_child_depth = max_child_depth.max(depth[v] + 1);
                    }
                }
            }
            if max_child_depth >= max_hops {
                return true;
            }
        }
        return false;
    }

    for start in 0..num_vrfs {
        if state[start] == done {
            continue;
        }
        if graph.action(start) == 0 && peer_extra.is_none() {
            continue;
        }
        if dfs_check_node(
            start, graph, peer_extra, max_hops, state, depth, visiting, done,
        ) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn dfs_check_node(
    u: usize,
    graph: SweepGraph<'_>,
    peer_extra: Option<&[(usize, usize)]>,
    max_hops: usize,
    state: &mut [u32],
    depth: &mut [usize],
    visiting: u32,
    done: u32,
) -> bool {
    state[u] = visiting;
    let mut max_child_depth = 0usize;
    let num_vrfs = graph.num_vrfs();

    let act_id = graph.action(u);
    if act_id != 0 {
        let act_usize = act_id as usize;
        if act_usize <= num_vrfs {
            let v = act_usize - 1;
            if graph.action(v) == 0 && peer_extra.is_none() {
                max_child_depth = max_child_depth.max(1);
            } else {
                let st = state[v];
                if st == visiting {
                    return true;
                }
                if st != done
                    && dfs_check_node(v, graph, peer_extra, max_hops, state, depth, visiting, done)
                {
                    return true;
                }
                max_child_depth = max_child_depth.max(depth[v] + 1);
            }
            if max_child_depth >= max_hops {
                return true;
            }
        } else {
            for &v in &graph.multi_targets[act_usize - 1 - num_vrfs] {
                if graph.action(v) == 0 && peer_extra.is_none() {
                    max_child_depth = max_child_depth.max(1);
                    if max_child_depth >= max_hops {
                        return true;
                    }
                    continue;
                }
                let st = state[v];
                if st == visiting {
                    return true;
                }
                if st != done
                    && dfs_check_node(v, graph, peer_extra, max_hops, state, depth, visiting, done)
                {
                    return true;
                }
                max_child_depth = max_child_depth.max(depth[v] + 1);
                if max_child_depth >= max_hops {
                    return true;
                }
            }
        }
    }

    if let Some(extras) = peer_extra {
        for &(src, v) in extras {
            if src != u {
                continue;
            }
            let st = state[v];
            if st == visiting {
                return true;
            }
            if st != done
                && dfs_check_node(v, graph, peer_extra, max_hops, state, depth, visiting, done)
            {
                return true;
            }
            max_child_depth = max_child_depth.max(depth[v] + 1);
            if max_child_depth >= max_hops {
                return true;
            }
        }
    }

    depth[u] = max_child_depth;
    state[u] = done;
    false
}

fn push_interval_as_cidrs(mut start: u64, end: u64, out: &mut BTreeSet<HsIpv4Prefix>) {
    while start < end {
        let remaining = end - start;
        let max_align = if start == 0 {
            32
        } else {
            start.trailing_zeros().min(32)
        };
        let size_bits = remaining.ilog2().min(max_align);
        let prefix_len = u8::try_from(32 - size_bits).unwrap_or(32);
        if let Ok(addr_u32) = u32::try_from(start)
            && let Ok(prefix) = HsIpv4Prefix::new(Ipv4Addr::from_bits(addr_u32), prefix_len)
        {
            out.insert(prefix);
        }
        start += 1u64 << size_bits;
    }
}

// ============================================================================
// 2. MultipathConsistencyQuestion, LoopbackMultipathConsistencyQuestion,
//    SubnetMultipathConsistencyQuestion
// ============================================================================

/// Returns `true` if `node`/`iface` has zero packet-filtering, NAT, zone, PBR,
/// VIP, NFV, or `QoS` rules that could drop or rewrite packets on transit.
fn is_policy_free_transit_hop(
    dataplane: &Dataplane,
    node: &str,
    egress_iface: &str,
    peer_node: &str,
    peer_iface: &str,
) -> bool {
    let Some(src_dev) = dataplane.snapshot().device(node) else {
        return false;
    };
    let Some(dst_dev) = dataplane.snapshot().device(peer_node) else {
        return false;
    };
    let has_policy_transforms = |d: &hier_config_ir::DeviceConfig| {
        let m = &d.neutral;
        !m.nat_rules().is_empty()
            || !m.security_zones().is_none_or(BTreeMap::is_empty)
            || !m.zone_policies().is_empty()
            || !m.virtual_servers().is_none_or(BTreeMap::is_empty)
            || !d
                .vendor_ext
                .as_deref()
                .is_none_or(|e| e.data().linux_tc.is_empty())
    };
    if has_policy_transforms(src_dev)
        || has_policy_transforms(dst_dev)
        || !dst_dev
            .neutral
            .pbr_policies()
            .is_none_or(BTreeMap::is_empty)
        || dataplane.topology().layer1.is_some()
    {
        return false;
    }
    let egress_clean = src_dev
        .neutral
        .interfaces
        .get(egress_iface)
        .is_some_and(|i| {
            i.egress_ipv4_acl().is_none()
                && i.egress_ipv6_acl().is_none()
                && i.pbr_policy().is_none()
        });
    let ingress_clean = dst_dev.neutral.interfaces.get(peer_iface).is_some_and(|i| {
        i.ingress_ipv4_acl().is_none() && i.ingress_ipv6_acl().is_none() && i.pbr_policy().is_none()
    });
    egress_clean && ingress_clean
}

/// Checks whether an ECMP FIB entry `(node, vrf, dst_ip, actions)` is provably
/// disposition-symmetric: every branch traverses only policy-free L3 hops and
/// reconverges at a common `(target_node, target_vrf)` with equal hop count.
#[allow(clippy::too_many_lines)]
fn is_symmetric_ecmp_entry(
    dataplane: &Dataplane,
    node: &str,
    dst_ip: IpAddr,
    actions: &[FibAction],
) -> bool {
    if actions.len() < 2 {
        return true;
    }
    let l3 = &dataplane.topology().layer3;
    let mut branch_paths: Vec<Vec<(String, String)>> = Vec::with_capacity(actions.len());
    for action in actions {
        let FibAction::Forward {
            egress_iface,
            arp_ip,
        } = action
        else {
            return false;
        };
        let ep = hier_config_topology::NodeInterface::new(node, egress_iface);
        let mut peer_candidates = l3.neighbors(&ep).into_iter().filter(|edge| {
            edge.ip2.is_ipv6() == arp_ip.map_or_else(|| dst_ip.is_ipv6(), |nh| nh.is_ipv6())
                && arp_ip.is_none_or(|nh| {
                    dataplane
                        .snapshot()
                        .device(&edge.node2.node)
                        .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
                        .is_some_and(|i| match nh {
                            IpAddr::V4(v4) => i.ipv4_addresses().iter().any(|a| a.addr() == v4),
                            IpAddr::V6(v6) => i.ipv6_addresses().iter().any(|a| a.addr() == v6),
                        })
                })
        });
        let Some(first_edge) = peer_candidates.next() else {
            return false;
        };
        if peer_candidates.next().is_some() {
            return false;
        }
        if !is_policy_free_transit_hop(
            dataplane,
            node,
            egress_iface,
            &first_edge.node2.node,
            &first_edge.node2.interface,
        ) {
            return false;
        }
        let mut cur_node = first_edge.node2.node.clone();
        let mut cur_vrf = dataplane
            .snapshot()
            .device(&cur_node)
            .and_then(|d| d.neutral.interfaces.get(&first_edge.node2.interface))
            .and_then(|i| i.vrf().map(str::to_owned))
            .unwrap_or_else(|| DEFAULT_VRF.to_owned());
        let mut path = vec![(cur_node.clone(), cur_vrf.clone())];
        let mut visited = BTreeSet::new();
        visited.insert(node.to_owned());
        visited.insert(cur_node.clone());
        for _ in 0..16 {
            let Some(fib) = dataplane
                .fibs()
                .get(&cur_node)
                .and_then(|m| m.get(&cur_vrf))
            else {
                break;
            };
            let Some(next_actions) = fib.lookup(dst_ip) else {
                break;
            };
            if next_actions.len() != 1 {
                break;
            }
            let FibAction::Forward {
                egress_iface: next_if,
                arp_ip: next_nh,
            } = &next_actions[0]
            else {
                break;
            };
            let next_ep = hier_config_topology::NodeInterface::new(&cur_node, next_if);
            let mut peers = l3.neighbors(&next_ep).into_iter().filter(|edge| {
                edge.ip2.is_ipv6() == next_nh.map_or_else(|| dst_ip.is_ipv6(), |nh| nh.is_ipv6())
                    && next_nh.is_none_or(|nh| {
                        dataplane
                            .snapshot()
                            .device(&edge.node2.node)
                            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
                            .is_some_and(|i| match nh {
                                IpAddr::V4(v4) => i.ipv4_addresses().iter().any(|a| a.addr() == v4),
                                IpAddr::V6(v6) => i.ipv6_addresses().iter().any(|a| a.addr() == v6),
                            })
                    })
            });
            let Some(edge) = peers.next() else {
                break;
            };
            if peers.next().is_some()
                || !visited.insert(edge.node2.node.clone())
                || !is_policy_free_transit_hop(
                    dataplane,
                    &cur_node,
                    next_if,
                    &edge.node2.node,
                    &edge.node2.interface,
                )
            {
                break;
            }
            cur_node = edge.node2.node.clone();
            cur_vrf = dataplane
                .snapshot()
                .device(&cur_node)
                .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
                .and_then(|i| i.vrf().map(str::to_owned))
                .unwrap_or_else(|| DEFAULT_VRF.to_owned());
            path.push((cur_node.clone(), cur_vrf.clone()));
        }
        branch_paths.push(path);
    }

    // Check if there is a common (node, vrf) at the same hop index across all branches.
    let min_len = branch_paths.iter().map(Vec::len).min().unwrap_or(0);
    for hop_idx in 0..min_len {
        let candidate = &branch_paths[0][hop_idx];
        if branch_paths[1..].iter().all(|p| &p[hop_idx] == candidate) {
            return true;
        }
    }
    false
}

/// Resolves the first-hop `(peer_node, peer_vrf)` for each ECMP branch in `actions`
/// when every branch is a policy-free single-peer transit hop.
fn resolve_policy_free_ecmp_first_hops(
    dataplane: &Dataplane,
    node: &str,
    is_v6: bool,
    actions: &[FibAction],
) -> Option<Vec<(String, String)>> {
    if actions.len() <= 1 {
        return None;
    }
    let l3 = &dataplane.topology().layer3;
    let mut hops = Vec::with_capacity(actions.len());
    for action in actions {
        let FibAction::Forward {
            egress_iface,
            arp_ip,
        } = action
        else {
            return None;
        };
        let ep = hier_config_topology::NodeInterface::new(node, egress_iface);
        let mut peer_candidates = l3.neighbors(&ep).into_iter().filter(|edge| {
            edge.ip2.is_ipv6() == arp_ip.map_or(is_v6, |nh| nh.is_ipv6())
                && arp_ip.is_none_or(|nh| {
                    dataplane
                        .snapshot()
                        .device(&edge.node2.node)
                        .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
                        .is_some_and(|i| match nh {
                            IpAddr::V4(v4) => i.ipv4_addresses().iter().any(|a| a.addr() == v4),
                            IpAddr::V6(v6) => i.ipv6_addresses().iter().any(|a| a.addr() == v6),
                        })
                })
        });
        let first_edge = peer_candidates.next()?;
        if peer_candidates.next().is_some() {
            return None;
        }
        if !is_policy_free_transit_hop(
            dataplane,
            node,
            egress_iface,
            &first_edge.node2.node,
            &first_edge.node2.interface,
        ) {
            return None;
        }
        let peer_node = first_edge.node2.node.clone();
        let peer_vrf = dataplane
            .snapshot()
            .device(&peer_node)
            .and_then(|d| d.neutral.interfaces.get(&first_edge.node2.interface))
            .and_then(|i| i.vrf().map(str::to_owned))
            .unwrap_or_else(|| DEFAULT_VRF.to_owned());
        hops.push((peer_node, peer_vrf));
    }
    Some(hops)
}

/// Follows pre-resolved policy-free first hops for `dst_ip` and returns the common
/// meeting node if all ECMP branches reconverge symmetrically at the same hop index.
fn ecmp_reconvergence_node(
    dataplane: &Dataplane,
    origin_node: Option<&str>,
    dst_ip: IpAddr,
    first_hops: &[(String, String)],
) -> Option<String> {
    let l3 = &dataplane.topology().layer3;
    let mut branch_paths: Vec<Vec<(String, String)>> = Vec::with_capacity(first_hops.len());
    for (first_node, first_vrf) in first_hops {
        let mut cur_node = first_node.clone();
        let mut cur_vrf = first_vrf.clone();
        let mut path = vec![(cur_node.clone(), cur_vrf.clone())];
        let mut visited = BTreeSet::new();
        if let Some(orig) = origin_node {
            visited.insert(orig.to_owned());
        }
        visited.insert(cur_node.clone());
        for _ in 0..16 {
            let Some(fib) = dataplane
                .fibs()
                .get(&cur_node)
                .and_then(|m| m.get(&cur_vrf))
            else {
                break;
            };
            let Some(next_actions) = fib.lookup(dst_ip) else {
                break;
            };
            if next_actions.len() != 1 {
                break;
            }
            let FibAction::Forward {
                egress_iface: next_if,
                arp_ip: next_nh,
            } = &next_actions[0]
            else {
                break;
            };
            let next_ep = hier_config_topology::NodeInterface::new(&cur_node, next_if);
            let mut peers = l3.neighbors(&next_ep).into_iter().filter(|edge| {
                edge.ip2.is_ipv6() == next_nh.map_or_else(|| dst_ip.is_ipv6(), |nh| nh.is_ipv6())
                    && next_nh.is_none_or(|nh| {
                        dataplane
                            .snapshot()
                            .device(&edge.node2.node)
                            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
                            .is_some_and(|i| match nh {
                                IpAddr::V4(v4) => i.ipv4_addresses().iter().any(|a| a.addr() == v4),
                                IpAddr::V6(v6) => i.ipv6_addresses().iter().any(|a| a.addr() == v6),
                            })
                    })
            });
            let Some(edge) = peers.next() else {
                break;
            };
            if peers.next().is_some()
                || !visited.insert(edge.node2.node.clone())
                || !is_policy_free_transit_hop(
                    dataplane,
                    &cur_node,
                    next_if,
                    &edge.node2.node,
                    &edge.node2.interface,
                )
            {
                break;
            }
            cur_node = edge.node2.node.clone();
            cur_vrf = dataplane
                .snapshot()
                .device(&cur_node)
                .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
                .and_then(|i| i.vrf().map(str::to_owned))
                .unwrap_or_else(|| DEFAULT_VRF.to_owned());
            path.push((cur_node.clone(), cur_vrf.clone()));
        }
        branch_paths.push(path);
    }

    let min_len = branch_paths.iter().map(Vec::len).min().unwrap_or(0);
    for hop_idx in 0..min_len {
        let candidate = &branch_paths[0][hop_idx];
        if branch_paths[1..].iter().all(|p| &p[hop_idx] == candidate) {
            return Some(candidate.0.clone());
        }
    }
    None
}

struct SharedEcmpV4ScanResult {
    asymmetric: Vec<hier_config_ir::Ipv4Prefix>,
    /// Prefixes that reconverged at a specific node; any sibling device matching that
    /// meeting node must verify whether the prefix is unshadowed on itself.
    by_meeting_node: HashMap<String, Vec<hier_config_ir::Ipv4Prefix>>,
}

type SharedEcmpKey = (usize, Vec<Option<Vec<(String, String)>>>);

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn run_multipath_consistency(
    question_name: &str,
    dataplane: &Dataplane,
    start_locations: &[StartLocation],
    headers: &HeaderConstraint,
    max_hops: Option<usize>,
    max_bdd_nodes: Option<usize>,
) -> Result<AnswerTable, QuestionError> {
    const MP_BATCH_SIZE: usize = 64;
    // Quick soundness pre-check: multipath inconsistency requires at least one
    // non-symmetric ECMP FIB entry (2+ next-hops) or load-balancer VIP.
    let mut has_ecmp_or_lb = dataplane
        .snapshot()
        .devices()
        .values()
        .any(|d| !d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty));
    let mut ecmp_dst_prefixes: Vec<HsIpPrefix> = Vec::new();
    let has_dnat_or_vip = dataplane.snapshot().devices().values().any(|d| {
        !d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty)
            || d.neutral
                .nat_rules()
                .iter()
                .any(|r| matches!(r.direction, NatDirection::Destination))
    });
    let ecmp_fibs: Vec<(&str, &VrfFib)> = dataplane
        .fibs()
        .iter()
        .flat_map(|(node_name, vrf_fibs)| {
            vrf_fibs
                .values()
                .filter(|fib| fib.has_ecmp())
                .map(move |fib| (node_name.as_str(), fib))
        })
        .collect();
    let check_ecmp_chunk = |chunk: &[(&str, &VrfFib)]| -> (bool, Vec<HsIpPrefix>) {
        let mut local_has = false;
        let mut local_pfxs: Vec<HsIpPrefix> = Vec::new();
        let mut shared_v4_cache: HashMap<SharedEcmpKey, SharedEcmpV4ScanResult> = HashMap::new();
        for &(node_name, fib) in chunk {
            let rel_ptr = Arc::as_ptr(fib.relative_fib()) as usize;
            let resolved_sets = fib.resolved_action_sets();
            if resolved_sets.iter().any(|s| s.len() > 1) {
                let first_hops_key: Vec<Option<Vec<(String, String)>>> = resolved_sets
                    .iter()
                    .map(|s| {
                        if s.len() > 1 {
                            resolve_policy_free_ecmp_first_hops(dataplane, node_name, false, s)
                        } else {
                            None
                        }
                    })
                    .collect();
                let all_ecmp_policy_free = resolved_sets
                    .iter()
                    .zip(&first_hops_key)
                    .all(|(s, hops)| s.len() <= 1 || hops.is_some());
                if all_ecmp_policy_free {
                    let cache_key = (rel_ptr, first_hops_key);
                    if !shared_v4_cache.contains_key(&cache_key) {
                        let mut asymmetric = Vec::new();
                        let mut by_meeting_node: HashMap<String, Vec<hier_config_ir::Ipv4Prefix>> =
                            HashMap::new();
                        let hops_by_id = &cache_key.1;
                        fib.for_each_shared_v4_entry(|pfx, id| {
                            if let Some(Some(hops)) = hops_by_id.get(id as usize) {
                                if let Some(meeting) = ecmp_reconvergence_node(
                                    dataplane,
                                    None,
                                    IpAddr::V4(pfx.addr()),
                                    hops,
                                ) {
                                    by_meeting_node.entry(meeting).or_default().push(pfx);
                                } else {
                                    asymmetric.push(pfx);
                                }
                            }
                        });
                        shared_v4_cache.insert(
                            cache_key.clone(),
                            SharedEcmpV4ScanResult {
                                asymmetric,
                                by_meeting_node,
                            },
                        );
                    }
                    let scan = &shared_v4_cache[&cache_key];
                    for &pfx in &scan.asymmetric {
                        if let Some(acts) = fib.lookup(IpAddr::V4(pfx.addr()))
                            && acts.len() > 1
                        {
                            local_has = true;
                            if !has_dnat_or_vip
                                && headers.dst_prefixes.is_empty()
                                && let Ok(hs_pfx) = HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len())
                            {
                                local_pfxs.push(HsIpPrefix::V4(hs_pfx));
                            }
                        }
                    }
                    if let Some(self_pfxs) = scan.by_meeting_node.get(node_name) {
                        for &pfx in self_pfxs {
                            if let Some(acts) = fib.lookup(IpAddr::V4(pfx.addr()))
                                && acts.len() > 1
                                && !is_symmetric_ecmp_entry(
                                    dataplane,
                                    node_name,
                                    IpAddr::V4(pfx.addr()),
                                    acts,
                                )
                            {
                                local_has = true;
                                if !has_dnat_or_vip
                                    && headers.dst_prefixes.is_empty()
                                    && let Ok(hs_pfx) =
                                        HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len())
                                {
                                    local_pfxs.push(HsIpPrefix::V4(hs_pfx));
                                }
                            }
                        }
                    }
                } else {
                    fib.for_each_ecmp_v4_entry(|pfx, actions| {
                        if !is_symmetric_ecmp_entry(
                            dataplane,
                            node_name,
                            IpAddr::V4(pfx.addr()),
                            actions,
                        ) {
                            local_has = true;
                            if !has_dnat_or_vip
                                && headers.dst_prefixes.is_empty()
                                && let Ok(hs_pfx) = HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len())
                            {
                                local_pfxs.push(HsIpPrefix::V4(hs_pfx));
                            }
                        }
                    });
                }
            }
            for (pfx, actions) in fib.local_v4_overlay_entries() {
                if actions.len() > 1
                    && !is_symmetric_ecmp_entry(
                        dataplane,
                        node_name,
                        IpAddr::V4(pfx.addr()),
                        actions,
                    )
                {
                    local_has = true;
                    if !has_dnat_or_vip
                        && headers.dst_prefixes.is_empty()
                        && let Ok(hs_pfx) = HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len())
                    {
                        local_pfxs.push(HsIpPrefix::V4(hs_pfx));
                    }
                }
            }
            if fib.has_ipv6_entries() {
                fib.for_each_ecmp_v6_entry(|pfx, actions| {
                    if !is_symmetric_ecmp_entry(
                        dataplane,
                        node_name,
                        IpAddr::V6(pfx.addr()),
                        actions,
                    ) {
                        local_has = true;
                        if !has_dnat_or_vip
                            && headers.dst_prefixes.is_empty()
                            && let Ok(hs_pfx) = HsIpv6Prefix::new(pfx.addr(), pfx.prefix_len())
                        {
                            local_pfxs.push(HsIpPrefix::V6(hs_pfx));
                        }
                    }
                });
            }
        }
        (local_has, local_pfxs)
    };
    let ecmp_workers = if ecmp_fibs.len() >= 16 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(ecmp_fibs.len() / 8)
            .max(1)
    } else {
        1
    };
    if ecmp_workers <= 1 {
        let (h, pfxs) = check_ecmp_chunk(&ecmp_fibs);
        has_ecmp_or_lb |= h;
        ecmp_dst_prefixes.extend(pfxs);
    } else {
        let chunk_size = ecmp_fibs.len().div_ceil(ecmp_workers);
        let results: Vec<(bool, Vec<HsIpPrefix>)> = std::thread::scope(|s| {
            let handles: Vec<_> = ecmp_fibs
                .chunks(chunk_size)
                .map(|chunk| s.spawn(move || check_ecmp_chunk(chunk)))
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for h in handles {
                out.push(h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
            }
            out
        });
        for (h, pfxs) in results {
            has_ecmp_or_lb |= h;
            ecmp_dst_prefixes.extend(pfxs);
        }
    }
    if !has_ecmp_or_lb {
        return Ok(AnswerTable::new(question_name, flow_traces_columns()));
    }

    let effective_headers =
        if !has_dnat_or_vip && headers.dst_prefixes.is_empty() && !ecmp_dst_prefixes.is_empty() {
            ecmp_dst_prefixes.sort();
            ecmp_dst_prefixes.dedup();
            let mut restricted = headers.clone();
            restricted.dst_prefixes = ecmp_dst_prefixes;
            restricted
        } else {
            headers.clone()
        };

    let hops = max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
    let budget = max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
    let starts = if start_locations.is_empty() {
        all_snapshot_start_locations(dataplane.snapshot())
    } else {
        start_locations.to_vec()
    };

    let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(hops);
    let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(hops);
    let workers = if starts.len() >= 16 {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(starts.len() / 8)
            .max(1)
    } else {
        1
    };

    let eval_chunk = |chunk: &[StartLocation]| -> Result<Vec<AnswerRow>, QuestionError> {
        let mut local_rows = Vec::new();
        for subchunk in chunk.chunks(MP_BATCH_SIZE) {
            let mut arena = BddArena::with_max_nodes(budget);
            let header_bdd = effective_headers.encode(&mut arena)?;
            let results = sym_engine.reachability_many(&mut arena, subchunk, header_bdd)?;
            for (start, result) in subchunk.iter().zip(results.iter()) {
                let success_bdd = result.union_for(&mut arena, &SUCCESS_DISPOSITIONS)?;
                if success_bdd.is_false() {
                    continue;
                }
                let failure_bdd = result.union_for(&mut arena, &FAILURE_DISPOSITIONS)?;
                if failure_bdd.is_false() {
                    continue;
                }
                let inconsistent_bdd = arena.and(success_bdd, failure_bdd)?;
                if !inconsistent_bdd.is_false()
                    && let Some(witness) = HeaderSpace::sat_flow(&arena, inconsistent_bdd)
                {
                    let traces = trace_engine.trace(start, witness);
                    let has_success = traces.iter().any(|t| t.disposition.is_successful());
                    let has_failure = traces
                        .iter()
                        .any(|t| FAILURE_DISPOSITIONS.contains(&t.disposition));
                    if has_success && has_failure {
                        local_rows.push(
                            AnswerRow::new()
                                .with_value("Flow", flow_to_value(witness))
                                .with_value("Traces", traces_to_value(&traces))
                                .with_value("TraceCount", traces.len()),
                        );
                    }
                }
            }
        }
        Ok(local_rows)
    };

    let rows = if workers <= 1 {
        eval_chunk(&starts)?
    } else {
        let chunk_len = starts.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = starts
                .chunks(chunk_len)
                .map(|chunk| scope.spawn(move || eval_chunk(chunk)))
                .collect();
            let mut combined = Vec::new();
            for handle in handles {
                let part = handle
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e))?;
                combined.extend(part);
            }
            Ok::<Vec<AnswerRow>, QuestionError>(combined)
        })?
    };

    Ok(AnswerTable::new(question_name, flow_traces_columns()).with_rows(rows))
}

/// Batfish-analogous `multipathConsistency` question detecting flows where ECMP
/// branches produce both at least one successful disposition and at least one
/// failing disposition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MultipathConsistencyQuestion {
    /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
    pub start_locations: Vec<StartLocation>,
    /// Symbolic packet header constraint.
    pub headers: HeaderConstraint,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl MultipathConsistencyQuestion {
    /// Creates a new [`MultipathConsistencyQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a [`StartLocation`] to inspect.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Sets the [`HeaderConstraint`] restricting analyzed packets.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderConstraint) -> Self {
        self.headers = headers;
        self
    }

    /// Overrides the maximum hop count per path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Executes multipath consistency analysis over `dataplane`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        run_multipath_consistency(
            "multipath_consistency",
            dataplane,
            &self.start_locations,
            &self.headers,
            self.max_hops,
            self.max_bdd_nodes,
        )
    }
}

/// Batfish-analogous `loopbackMultipathConsistency` question checking ECMP
/// disposition consistency for traffic destined to loopback interface IP addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoopbackMultipathConsistencyQuestion {
    /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
    pub start_locations: Vec<StartLocation>,
    /// Optional destination device filter whose loopbacks are targeted (empty = all).
    pub target_nodes: Vec<String>,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl LoopbackMultipathConsistencyQuestion {
    /// Creates a new [`LoopbackMultipathConsistencyQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a [`StartLocation`] to inspect.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Restricts target loopback destinations to the given device names.
    #[must_use]
    pub fn with_target_nodes(mut self, nodes: Vec<String>) -> Self {
        self.target_nodes = nodes;
        self
    }

    /// Overrides the maximum hop count per path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Executes loopback multipath consistency analysis over `dataplane`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        let mut dst_prefixes = Vec::new();
        for (node_name, device) in dataplane.snapshot().devices() {
            if !matches_filter_list(&self.target_nodes, node_name) {
                continue;
            }
            for iface in device.neutral.interfaces.values() {
                if !iface.is_enabled() || !is_loopback_interface_name(&iface.name) {
                    continue;
                }
                for addr in iface.ipv4_addresses() {
                    if let Ok(p) = HsIpv4Prefix::new(addr.addr(), 32) {
                        dst_prefixes.push(HsIpPrefix::V4(p));
                    }
                }
                for addr in iface.ipv6_addresses() {
                    if let Ok(p) = HsIpv6Prefix::new(addr.addr(), 128) {
                        dst_prefixes.push(HsIpPrefix::V6(p));
                    }
                }
            }
        }

        if dst_prefixes.is_empty() {
            return Ok(AnswerTable::new(
                "loopback_multipath_consistency",
                flow_traces_columns(),
            ));
        }

        let headers = HeaderConstraint {
            dst_prefixes,
            ..HeaderConstraint::default()
        };
        run_multipath_consistency(
            "loopback_multipath_consistency",
            dataplane,
            &self.start_locations,
            &headers,
            self.max_hops,
            self.max_bdd_nodes,
        )
    }
}

/// Batfish-analogous `subnetMultipathConsistency` question checking ECMP
/// disposition consistency for traffic destined to non-loopback interface subnets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubnetMultipathConsistencyQuestion {
    /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
    pub start_locations: Vec<StartLocation>,
    /// Optional destination device/host filter whose subnets are targeted (empty = all).
    pub target_nodes: Vec<String>,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl SubnetMultipathConsistencyQuestion {
    /// Creates a new [`SubnetMultipathConsistencyQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a [`StartLocation`] to inspect.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Restricts target subnet destinations to the given device/host names.
    #[must_use]
    pub fn with_target_nodes(mut self, nodes: Vec<String>) -> Self {
        self.target_nodes = nodes;
        self
    }

    /// Overrides the maximum hop count per path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Executes subnet multipath consistency analysis over `dataplane`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        let mut dst_prefixes = Vec::new();
        for (node_name, device) in dataplane.snapshot().devices() {
            if !matches_filter_list(&self.target_nodes, node_name) {
                continue;
            }
            for iface in device.neutral.interfaces.values() {
                if !iface.is_enabled() || is_loopback_interface_name(&iface.name) {
                    continue;
                }
                for addr in iface.ipv4_addresses() {
                    if let Ok(p) = HsIpv4Prefix::new(addr.addr(), addr.prefix_len()) {
                        dst_prefixes.push(HsIpPrefix::V4(p));
                    }
                }
                for addr in iface.ipv6_addresses() {
                    if let Ok(p) = HsIpv6Prefix::new(addr.addr(), addr.prefix_len()) {
                        dst_prefixes.push(HsIpPrefix::V6(p));
                    }
                }
            }
        }
        for (host_name, host) in dataplane.snapshot().hosts() {
            if !matches_filter_list(&self.target_nodes, host_name) {
                continue;
            }
            for addr in &host.ipv4_addresses {
                if let Ok(p) = HsIpv4Prefix::new(addr.addr(), addr.prefix_len()) {
                    dst_prefixes.push(HsIpPrefix::V4(p));
                }
            }
            for addr in &host.ipv6_addresses {
                if let Ok(p) = HsIpv6Prefix::new(addr.addr(), addr.prefix_len()) {
                    dst_prefixes.push(HsIpPrefix::V6(p));
                }
            }
        }

        if dst_prefixes.is_empty() {
            return Ok(AnswerTable::new(
                "subnet_multipath_consistency",
                flow_traces_columns(),
            ));
        }

        let headers = HeaderConstraint {
            dst_prefixes,
            ..HeaderConstraint::default()
        };
        run_multipath_consistency(
            "subnet_multipath_consistency",
            dataplane,
            &self.start_locations,
            &headers,
            self.max_hops,
            self.max_bdd_nodes,
        )
    }
}

// ============================================================================
// 3. CompareFiltersQuestion (`compareFilters`)
// ============================================================================

/// Batfish-analogous `compareFilters` question comparing two named IPv4 ACLs
/// (within a single snapshot or across two snapshots) using BDD compilation and
/// `BddArena::diff`, returning lines in filter A whose matched header space
/// changed action in filter B.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompareFiltersQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// Candidate (filter A) ACL name filter (empty matches all IPv4 ACLs in differential mode).
    pub filters: Vec<String>,
    /// Optional explicit reference (filter B) ACL name (required for same-snapshot comparison).
    pub reference_filter: Option<String>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl CompareFiltersQuestion {
    /// Creates a new [`CompareFiltersQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`CompareFiltersQuestion`] comparing `filter_a` against `filter_b`.
    pub fn pair(filter_a: impl Into<String>, filter_b: impl Into<String>) -> Self {
        Self {
            nodes: Vec::new(),
            filters: vec![filter_a.into()],
            reference_filter: Some(filter_b.into()),
            max_bdd_nodes: None,
        }
    }

    /// Restricts comparison to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts comparison to the given candidate ACL names.
    #[must_use]
    pub fn with_filters(mut self, filters: Vec<String>) -> Self {
        self.filters = filters;
        self
    }

    /// Sets the explicit reference ACL name.
    #[must_use]
    pub fn with_reference_filter(mut self, filter_name: impl Into<String>) -> Self {
        self.reference_filter = Some(filter_name.into());
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Compares filter(s) in `self.filters` against `self.reference_filter` within a
    /// single [`NetworkSnapshot`].
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if `reference_filter` or `filters` is missing,
    /// or [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_same_snapshot(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        let Some(ref_name) = self.reference_filter.as_deref() else {
            return Err(QuestionError::InvalidParameter(
                "compareFilters within a single snapshot requires reference_filter".to_string(),
            ));
        };
        if self.filters.is_empty() {
            return Err(QuestionError::InvalidParameter(
                "compareFilters within a single snapshot requires at least one filter name"
                    .to_string(),
            ));
        }

        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let mut rows = Vec::new();

        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            let Some(ref_acl) = device.neutral.ipv4_acls_or_empty().get(ref_name) else {
                continue;
            };
            let ref_expanded = expand_object_groups_cow(&device.neutral, ref_acl);
            for cand_name in &self.filters {
                let Some(cand_acl) = device.neutral.ipv4_acls_or_empty().get(cand_name) else {
                    continue;
                };
                let cand_expanded = expand_object_groups_cow(&device.neutral, cand_acl);
                compare_two_ipv4_acls(
                    &mut arena,
                    node_name,
                    cand_name,
                    &cand_expanded,
                    &ref_expanded,
                    &mut rows,
                )?;
            }
        }

        Ok(AnswerTable::new("compare_filters", compare_filters_columns()).with_rows(rows))
    }

    /// Compares named IPv4 ACLs in `current` (filter A) against matching ACLs in
    /// `reference` (filter B) across two snapshots.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute_differential(
        &self,
        current: &NetworkSnapshot,
        reference: &NetworkSnapshot,
    ) -> Result<AnswerTable, QuestionError> {
        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let mut rows = Vec::new();

        for (node_name, cur_device) in current.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            let Some(ref_device) = reference.device(node_name) else {
                continue;
            };
            for (acl_name, cur_acl) in cur_device.neutral.ipv4_acls_or_empty() {
                if !matches_filter_list(&self.filters, acl_name) {
                    continue;
                }
                let ref_lookup_name = self.reference_filter.as_deref().unwrap_or(acl_name);
                let Some(ref_acl) = ref_device.neutral.ipv4_acls_or_empty().get(ref_lookup_name)
                else {
                    continue;
                };
                let cur_expanded = expand_object_groups_cow(&cur_device.neutral, cur_acl);
                let ref_expanded = expand_object_groups_cow(&ref_device.neutral, ref_acl);
                compare_two_ipv4_acls(
                    &mut arena,
                    node_name,
                    acl_name,
                    &cur_expanded,
                    &ref_expanded,
                    &mut rows,
                )?;
            }
        }

        Ok(AnswerTable::new("compare_filters", compare_filters_columns()).with_rows(rows))
    }
}

fn compare_filters_columns() -> Vec<AnswerColumn> {
    vec![
        AnswerColumn::new("Node", AnswerColumnType::String),
        AnswerColumn::new("Filter_Name", AnswerColumnType::String),
        AnswerColumn::new("Line_Index", AnswerColumnType::Integer),
        AnswerColumn::new("Line_Content", AnswerColumnType::String),
        AnswerColumn::new("Reference_Line_Index", AnswerColumnType::Integer),
        AnswerColumn::new("Reference_Line_Content", AnswerColumnType::String),
    ]
}

fn union_bdds(arena: &mut BddArena, bdds: &[BddId]) -> Result<BddId, BddLimitError> {
    let mut acc = BddId::FALSE;
    for &b in bdds {
        acc = arena.or(acc, b)?;
    }
    Ok(acc)
}

fn compare_two_ipv4_acls(
    arena: &mut BddArena,
    node_name: &str,
    filter_name: &str,
    acl_a: &IpAccessList,
    acl_b: &IpAccessList,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    let compiled_a = compile_acl_to_bdds(arena, acl_a)?;
    let compiled_b = compile_acl_to_bdds(arena, acl_b)?;
    let ipv4_only = HeaderSpace::encode_ipv4_only(arena)?;

    let explicit_a = union_bdds(arena, &compiled_a.effective_line_bdds)?;
    let implicit_deny_a = arena.diff(ipv4_only, explicit_a)?;

    let explicit_b = union_bdds(arena, &compiled_b.effective_line_bdds)?;
    let implicit_deny_b = arena.diff(ipv4_only, explicit_b)?;

    for (idx_a, line_a) in acl_a.lines.iter().enumerate() {
        let eff_a = compiled_a.effective_line_bdds[idx_a];
        if eff_a.is_false() {
            continue;
        }
        let changed = match line_a.action {
            AclAction::Permit => arena.diff(eff_a, compiled_b.permit_bdd)?,
            AclAction::Deny => arena.diff(eff_a, compiled_b.deny_bdd)?,
        };
        if changed.is_false() {
            continue;
        }
        emit_changed_reference_matches(
            arena,
            node_name,
            filter_name,
            Some(idx_a),
            &format_ipv4_acl_line(line_a),
            changed,
            acl_b,
            &compiled_b.effective_line_bdds,
            implicit_deny_b,
            rows,
        )?;
    }

    if !implicit_deny_a.is_false() {
        let changed = arena.diff(implicit_deny_a, compiled_b.deny_bdd)?;
        if !changed.is_false() {
            emit_changed_reference_matches(
                arena,
                node_name,
                filter_name,
                None,
                "implicit deny",
                changed,
                acl_b,
                &compiled_b.effective_line_bdds,
                implicit_deny_b,
                rows,
            )?;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_changed_reference_matches(
    arena: &mut BddArena,
    node_name: &str,
    filter_name: &str,
    line_index: Option<usize>,
    line_content: &str,
    changed: BddId,
    acl_b: &IpAccessList,
    eff_b_lines: &[BddId],
    implicit_deny_b: BddId,
    rows: &mut Vec<AnswerRow>,
) -> Result<(), BddLimitError> {
    for (idx_b, line_b) in acl_b.lines.iter().enumerate() {
        let overlap = arena.and(changed, eff_b_lines[idx_b])?;
        if !overlap.is_false() {
            rows.push(
                AnswerRow::new()
                    .with_value("Node", node_name)
                    .with_value("Filter_Name", filter_name)
                    .with_value("Line_Index", line_index)
                    .with_value("Line_Content", line_content)
                    .with_value("Reference_Line_Index", Some(idx_b))
                    .with_value("Reference_Line_Content", format_ipv4_acl_line(line_b)),
            );
        }
    }

    let implicit_overlap = arena.and(changed, implicit_deny_b)?;
    if !implicit_overlap.is_false() {
        rows.push(
            AnswerRow::new()
                .with_value("Node", node_name)
                .with_value("Filter_Name", filter_name)
                .with_value("Line_Index", line_index)
                .with_value("Line_Content", line_content)
                .with_value("Reference_Line_Index", AnswerValue::Null)
                .with_value("Reference_Line_Content", "implicit deny"),
        );
    }

    Ok(())
}

// ============================================================================
// 4. FindMatchingFilterLinesQuestion (`findMatchingFilterLines`)
// ============================================================================

/// Batfish-analogous `findMatchingFilterLines` question finding every ACL line
/// whose header space intersects a [`HeaderConstraint`] (optionally filtered by
/// [`AclAction`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindMatchingFilterLinesQuestion {
    /// Device name filter (empty matches all devices).
    pub nodes: Vec<String>,
    /// ACL name filter (empty matches all IPv4 and IPv6 ACLs).
    pub filters: Vec<String>,
    /// Query packet header constraint.
    pub headers: HeaderConstraint,
    /// Optional ACL action filter (`Permit` or `Deny`).
    pub action: Option<AclAction>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl FindMatchingFilterLinesQuestion {
    /// Creates a new [`FindMatchingFilterLinesQuestion`] with unconstrained headers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts search to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts search to the given ACL names.
    #[must_use]
    pub fn with_filters(mut self, filters: Vec<String>) -> Self {
        self.filters = filters;
        self
    }

    /// Sets the [`HeaderConstraint`] to intersect with ACL lines.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderConstraint) -> Self {
        self.headers = headers;
        self
    }

    /// Restricts results to lines matching `action`.
    #[must_use]
    pub const fn with_action(mut self, action: AclAction) -> Self {
        self.action = Some(action);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Executes the query against `snapshot`, returning an [`AnswerTable`] with
    /// columns `Node`, `Filter`, `Line`, `Line_Index`, and `Action`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let query_bdd = self.headers.encode(&mut arena)?;

        let columns = vec![
            AnswerColumn::new("Node", AnswerColumnType::String),
            AnswerColumn::new("Filter", AnswerColumnType::String),
            AnswerColumn::new("Line", AnswerColumnType::String),
            AnswerColumn::new("Line_Index", AnswerColumnType::Integer),
            AnswerColumn::new("Action", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node_name, device) in snapshot.devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            for (acl_name, acl) in device.neutral.ipv4_acls_or_empty() {
                if !matches_filter_list(&self.filters, acl_name) {
                    continue;
                }
                let expanded = expand_object_groups_cow(&device.neutral, acl);
                let compiled = compile_acl_to_bdds(&mut arena, &expanded)?;
                for (idx, line) in expanded.lines.iter().enumerate() {
                    if self.action.is_some_and(|want| want != line.action) {
                        continue;
                    }
                    let overlap = arena.and(compiled.line_bdds[idx], query_bdd)?;
                    if !overlap.is_false() {
                        rows.push(
                            AnswerRow::new()
                                .with_value("Node", node_name.clone())
                                .with_value("Filter", acl_name.clone())
                                .with_value("Line", format_ipv4_acl_line(line))
                                .with_value("Line_Index", idx)
                                .with_value("Action", acl_action_name(line.action)),
                        );
                    }
                }
            }
            for (acl_name, acl) in device.neutral.ipv6_acls_or_empty() {
                if !matches_filter_list(&self.filters, acl_name) {
                    continue;
                }
                let compiled = compile_ipv6_acl_to_bdds(&mut arena, acl)?;
                for (idx, line) in acl.lines.iter().enumerate() {
                    if self.action.is_some_and(|want| want != line.action) {
                        continue;
                    }
                    let overlap = arena.and(compiled.line_bdds[idx], query_bdd)?;
                    if !overlap.is_false() {
                        rows.push(
                            AnswerRow::new()
                                .with_value("Node", node_name.clone())
                                .with_value("Filter", acl_name.clone())
                                .with_value("Line", format_ipv6_acl_line(line))
                                .with_value("Line_Index", idx)
                                .with_value("Action", acl_action_name(line.action)),
                        );
                    }
                }
            }
        }

        Ok(AnswerTable::new("find_matching_filter_lines", columns).with_rows(rows))
    }
}

// ============================================================================
// 5. BidirectionalReachabilityQuestion (`bidirectionalReachability`)
// ============================================================================

/// Batfish-analogous `bidirectionalReachability` question that computes symbolic
/// forward reachability to `SUCCESS` dispositions, reverses the concrete return
/// flow from destination back to source with stateful firewall session support,
/// and reports flows that succeed in both directions or fail on return.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BidirectionalReachabilityQuestion {
    /// Start locations to analyze (empty defaults to all devices/VRFs and hosts).
    pub start_locations: Vec<StartLocation>,
    /// Symbolic forward packet header constraint.
    pub headers: HeaderConstraint,
    /// Optional filter on bidirectional outcome: `Some(true)` keeps only flows that
    /// succeed in both directions, `Some(false)` keeps only flows that succeed forward
    /// but fail on return, `None` keeps all forward-succeeding flows.
    pub require_return_success: Option<bool>,
    /// Optional hop-count cap override.
    pub max_hops: Option<usize>,
    /// Optional BDD node budget override.
    pub max_bdd_nodes: Option<usize>,
}

impl BidirectionalReachabilityQuestion {
    /// Creates a new [`BidirectionalReachabilityQuestion`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a [`StartLocation`] to analyze.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Sets the forward [`HeaderConstraint`].
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderConstraint) -> Self {
        self.headers = headers;
        self
    }

    /// Filters results by whether the return path succeeded (`true`) or failed (`false`).
    #[must_use]
    pub const fn with_require_return_success(mut self, require_success: bool) -> Self {
        self.require_return_success = Some(require_success);
        self
    }

    /// Overrides the maximum hop count per path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Executes symbolic forward reachability followed by stateful bidirectional
    /// return-path verification.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let mut arena =
            BddArena::with_max_nodes(self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES));
        let header_bdd = self.headers.encode(&mut arena)?;
        let starts = if self.start_locations.is_empty() {
            all_snapshot_start_locations(dataplane.snapshot())
        } else {
            self.start_locations.clone()
        };

        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
        let results = sym_engine.reachability_many(&mut arena, &starts, header_bdd)?;

        let columns = vec![
            AnswerColumn::new("Start_Location", AnswerColumnType::String),
            AnswerColumn::new("Forward_Flow", AnswerColumnType::Object),
            AnswerColumn::new("Reverse_Flow", AnswerColumnType::Object),
            AnswerColumn::new("Forward_Disposition", AnswerColumnType::String),
            AnswerColumn::new("Reverse_Disposition", AnswerColumnType::String),
            AnswerColumn::new("Bidirectional_Success", AnswerColumnType::Boolean),
            AnswerColumn::new("Sessions_Created", AnswerColumnType::Integer),
            AnswerColumn::new("Forward_Traces", AnswerColumnType::List),
            AnswerColumn::new("Reverse_Traces", AnswerColumnType::List),
        ];

        let mut rows = Vec::new();
        for (start, result) in starts.iter().zip(results.iter()) {
            let start_label = format_start_location(start);
            for &disp in &SUCCESS_DISPOSITIONS {
                let disp_bdd = result.bdd_for(disp);
                let Some(witness) = HeaderSpace::sat_flow(&arena, disp_bdd) else {
                    continue;
                };
                let bidir_results = trace_engine.trace_bidirectional(start, witness);
                for bt in &bidir_results {
                    if !bt.forward_trace.disposition.is_successful() {
                        continue;
                    }
                    let rev_ok = !bt.reverse_traces.is_empty()
                        && bt
                            .reverse_traces
                            .iter()
                            .all(|r| r.disposition.is_successful());
                    if self
                        .require_return_success
                        .is_some_and(|want| want != rev_ok)
                    {
                        continue;
                    }
                    let rev_disp = bt
                        .reverse_traces
                        .first()
                        .map(|r| disposition_name(r.disposition));
                    rows.push(
                        AnswerRow::new()
                            .with_value("Start_Location", start_label.clone())
                            .with_value("Forward_Flow", flow_to_value(bt.forward_flow))
                            .with_value("Reverse_Flow", bt.reverse_flow.map(flow_to_value))
                            .with_value(
                                "Forward_Disposition",
                                disposition_name(bt.forward_trace.disposition),
                            )
                            .with_value("Reverse_Disposition", rev_disp)
                            .with_value("Bidirectional_Success", rev_ok)
                            .with_value("Sessions_Created", bt.sessions.len())
                            .with_value(
                                "Forward_Traces",
                                AnswerValue::List(vec![trace_to_value(&bt.forward_trace)]),
                            )
                            .with_value("Reverse_Traces", traces_to_value(&bt.reverse_traces)),
                    );
                }
            }
        }

        Ok(AnswerTable::new("bidirectional_reachability", columns).with_rows(rows))
    }
}

// ============================================================================
// 6. PrefixTracerQuestion (`prefixTracer`)
// ============================================================================

/// Batfish-analogous `prefixTracer` question inspecting BGP, OSPF, connected,
/// static, and IS-IS route propagation plus BGP export/import policy decisions
/// for a target prefix across all nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixTracerQuestion {
    /// Target prefix to trace across the network.
    pub prefix: IrIpPrefix,
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional VRF name filter (empty inspects all VRFs).
    pub vrfs: Vec<String>,
}

impl PrefixTracerQuestion {
    /// Creates a new [`PrefixTracerQuestion`] for `prefix`.
    pub const fn new(prefix: IrIpPrefix) -> Self {
        Self {
            prefix,
            nodes: Vec::new(),
            vrfs: Vec::new(),
        }
    }

    /// Restricts inspection to the given device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts inspection to the given VRF names.
    #[must_use]
    pub fn with_vrfs(mut self, vrfs: Vec<String>) -> Self {
        self.vrfs = vrfs;
        self
    }

    /// Executes prefix tracing over `dataplane`, returning an [`AnswerTable`] with
    /// columns `Node`, `VRF`, `Prefix`, `Protocol`, `Next_Hop`, `Decision`, and `Reason`.
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let target = canonical_prefix(self.prefix);
        let target_str = target.to_string();

        let columns = vec![
            AnswerColumn::new("Node", AnswerColumnType::String),
            AnswerColumn::new("VRF", AnswerColumnType::String),
            AnswerColumn::new("Prefix", AnswerColumnType::String),
            AnswerColumn::new("Protocol", AnswerColumnType::String),
            AnswerColumn::new("Next_Hop", AnswerColumnType::String),
            AnswerColumn::new("Decision", AnswerColumnType::String),
            AnswerColumn::new("Reason", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node_name, device) in dataplane.snapshot().devices() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            trace_rib_routes_for_node(
                dataplane,
                node_name,
                &device.neutral,
                target,
                &target_str,
                &self.vrfs,
                &mut rows,
            );
            trace_bgp_policies_for_node(
                dataplane,
                node_name,
                &device.neutral,
                target,
                &target_str,
                &self.vrfs,
                &mut rows,
            );
        }

        AnswerTable::new("prefix_tracer", columns).with_rows(rows)
    }
}

const fn rib_install_reason(protocol: RouteProtocol) -> &'static str {
    match protocol {
        RouteProtocol::Connected => "originated_connected",
        RouteProtocol::Static => "originated_static",
        RouteProtocol::Ospf
        | RouteProtocol::OspfInterArea
        | RouteProtocol::OspfE1
        | RouteProtocol::OspfE2 => "learned_ospf",
        RouteProtocol::IsisL1 | RouteProtocol::IsisL2 => "learned_isis",
        RouteProtocol::Ebgp => "learned_ebgp",
        RouteProtocol::Ibgp => "learned_ibgp",
        RouteProtocol::EvpnType5 => "learned_evpn_type5",
        RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal => "learned_eigrp",
        RouteProtocol::Rip => "learned_rip",
    }
}

fn trace_backup_bgp_for_vrf(
    dataplane: &Dataplane,
    node_name: &str,
    vrf: &str,
    target: IrIpPrefix,
    target_prefix_id: Option<PrefixId>,
    target_str: &str,
    rows: &mut Vec<AnswerRow>,
) {
    let Some(pid) = target_prefix_id else {
        return;
    };
    let has_bgp_best = dataplane
        .packed_bgp_routes(node_name, vrf)
        .is_some_and(|tbl| !tbl.lookup_prefix_id(pid).is_empty());
    if !has_bgp_best {
        return;
    }
    let Some(backup_map) = dataplane.backup_bgp_routes(node_name, vrf) else {
        return;
    };
    let Some(candidates) = backup_map.get(&target) else {
        return;
    };
    for bgp_route in candidates.iter().skip(1) {
        let proto = if bgp_route.is_ebgp { "ebgp" } else { "ibgp" };
        rows.push(
            AnswerRow::new()
                .with_value("Node", node_name)
                .with_value("VRF", vrf)
                .with_value("Prefix", target_str)
                .with_value("Protocol", proto)
                .with_value("Next_Hop", bgp_route.next_hop.to_string())
                .with_value("Decision", "backup")
                .with_value("Reason", "lost_bgp_best_path"),
        );
    }
}

fn format_compact_next_hop(
    nh: CompactNextHop,
    ifaces: &[String],
    neighbors: &[IpAddr],
    next_vrfs: &[String],
) -> Option<String> {
    match nh {
        CompactNextHop::Connected { iface } => {
            let name = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
            Some(format!("connected:{name}"))
        }
        CompactNextHop::Forward { iface, neighbor } => {
            let name = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
            if neighbor.is_none() {
                Some(name.to_owned())
            } else if let Some(&addr) = neighbors.get(usize::from(neighbor.0)) {
                Some(format!("{addr}@{name}"))
            } else {
                Some(name.to_owned())
            }
        }
        CompactNextHop::Ip { neighbor } => neighbors
            .get(usize::from(neighbor.0))
            .map(ToString::to_string),
        CompactNextHop::Discard => Some("discard".to_string()),
        CompactNextHop::NextVrf { vrf } => {
            let name = next_vrfs.get(usize::from(vrf.0)).map_or("", String::as_str);
            Some(format!("vrf:{name}"))
        }
    }
}

fn trace_rib_routes_for_node(
    dataplane: &Dataplane,
    node_name: &str,
    model: &NeutralConfig,
    target: IrIpPrefix,
    target_str: &str,
    vrf_filter: &[String],
    rows: &mut Vec<AnswerRow>,
) {
    let mut installed_static_vrfs = BTreeSet::new();

    let arena = dataplane.route_arena();
    let target_prefix_id = arena.prefixes.lookup(target);

    if let Some(device_ribs) = dataplane.packed_ribs().get(node_name) {
        for (vrf, packed_rib) in device_ribs {
            if !matches_filter_list(vrf_filter, vrf) {
                continue;
            }
            if let Some(pid) = target_prefix_id {
                let entries = packed_rib.lookup_prefix_id(pid);
                if !entries.is_empty() {
                    let ifaces = packed_rib.ifaces();
                    let neighbors = packed_rib.neighbors();
                    let next_vrfs = packed_rib.next_vrfs();
                    for entry in entries {
                        let proto = entry.protocol();
                        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
                            continue;
                        };
                        for &nh in nhs {
                            let Some(nh_str) =
                                format_compact_next_hop(nh, ifaces, neighbors, next_vrfs)
                            else {
                                continue;
                            };
                            if proto == RouteProtocol::Static {
                                installed_static_vrfs.insert(vrf.clone());
                            }
                            rows.push(
                                AnswerRow::new()
                                    .with_value("Node", node_name)
                                    .with_value("VRF", vrf.as_str())
                                    .with_value("Prefix", target_str)
                                    .with_value("Protocol", route_protocol_name(proto))
                                    .with_value("Next_Hop", nh_str)
                                    .with_value("Decision", "installed")
                                    .with_value("Reason", rib_install_reason(proto)),
                            );
                        }
                    }
                }
            }
            trace_backup_bgp_for_vrf(
                dataplane,
                node_name,
                vrf,
                target,
                target_prefix_id,
                target_str,
                rows,
            );
        }
    }

    for sr in &model.routing.static_routes {
        let vrf = if sr.vrf.is_empty() {
            DEFAULT_VRF
        } else {
            sr.vrf.as_str()
        };
        if !matches_filter_list(vrf_filter, vrf) || canonical_prefix(sr.prefix) != target {
            continue;
        }
        if !installed_static_vrfs.contains(vrf) {
            let reason = if sr.track_id.is_some() {
                "tracker_down_or_uninstalled"
            } else {
                "superseded_or_unresolved"
            };
            rows.push(
                AnswerRow::new()
                    .with_value("Node", node_name)
                    .with_value("VRF", vrf)
                    .with_value("Prefix", target_str)
                    .with_value("Protocol", "static")
                    .with_value("Next_Hop", format_static_next_hop(&sr.next_hop))
                    .with_value("Decision", "rejected")
                    .with_value("Reason", reason),
            );
        }
    }
}

fn resolve_neighbor_policies(
    bgp: &BgpProcess,
    neighbor: &BgpNeighbor,
    is_export: bool,
) -> (Vec<String>, Option<String>) {
    let pg = neighbor
        .peer_group
        .as_deref()
        .and_then(|name| bgp.peer_groups.get(name));

    let (chain, single, dist) = if is_export {
        let chain = if !neighbor.export_policy_chain.is_empty() {
            neighbor.export_policy_chain.clone()
        } else if let Some(group) = pg
            && !group.export_policy_chain.is_empty()
        {
            group.export_policy_chain.clone()
        } else {
            Vec::new()
        };
        let single = neighbor
            .export_policy
            .clone()
            .or_else(|| pg.and_then(|g| g.export_policy.clone()));
        let dist = neighbor
            .distribute_list_out
            .clone()
            .or_else(|| pg.and_then(|g| g.distribute_list_out.clone()));
        (chain, single, dist)
    } else {
        let chain = if !neighbor.import_policy_chain.is_empty() {
            neighbor.import_policy_chain.clone()
        } else if let Some(group) = pg
            && !group.import_policy_chain.is_empty()
        {
            group.import_policy_chain.clone()
        } else {
            Vec::new()
        };
        let single = neighbor
            .import_policy
            .clone()
            .or_else(|| pg.and_then(|g| g.import_policy.clone()));
        let dist = neighbor
            .distribute_list_in
            .clone()
            .or_else(|| pg.and_then(|g| g.distribute_list_in.clone()));
        (chain, single, dist)
    };

    let policies = if !chain.is_empty() {
        chain
    } else if let Some(pol) = single {
        vec![pol]
    } else {
        Vec::new()
    };

    (policies, dist)
}

fn bgp_route_to_policy_context(route: &BgpRoute) -> RoutePolicyContext {
    RoutePolicyContext {
        prefix: route.prefix,
        local_preference: route.local_preference,
        metric: route.med,
        as_path: route.as_path.clone(),
        communities: route.communities.clone(),
        next_hop: Some(route.next_hop),
        origin: Some(route.origin),
        tag: route.tag,
        color: route.color,
        color2: route.color2,
        satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
        source_vrf: None,
        next_hop_self: false,
        protocol: Some("bgp"),
        weight: Some(route.weight),
        source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
        is_external_route: route.is_ebgp,
    }
}

fn evaluate_neighbor_policy(
    model: &NeutralConfig,
    policies: &[String],
    distribute_list: Option<&str>,
    ctx: &mut RoutePolicyContext,
    direction_label: &str,
) -> (&'static str, String) {
    if let Some(dl_name) = distribute_list {
        let permitted = if let Some(pl) = model.policy.prefix_lists.get(dl_name) {
            prefix_list_matches(pl, ctx.prefix)
        } else if let Some(acl) = model.ipv4_acls_or_empty().get(dl_name) {
            acl_matches_route_prefix(acl, ctx.prefix)
        } else {
            false
        };
        if !permitted {
            return (
                "denied",
                format!("distribute_list_{direction_label}:{dl_name}"),
            );
        }
    }

    if policies.is_empty() {
        return ("permitted", format!("no_{direction_label}_policy"));
    }

    let allowed = evaluate_policy_chain(
        policies,
        ctx,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
        &model.policy.route_policies,
    );
    let joined = policies.join(",");
    let decision = if allowed { "permitted" } else { "denied" };
    (decision, format!("{direction_label}_policy:{joined}"))
}

fn find_peer_bgp_route<'a>(
    dataplane: &'a Dataplane,
    vrf: &str,
    peer_ip: IpAddr,
    target: IrIpPrefix,
) -> Option<&'a BgpRoute> {
    let owners = dataplane
        .topology()
        .ip_owners
        .owners
        .get(vrf)?
        .get(&peer_ip)?;
    for ep in owners {
        if let Some(route) = dataplane
            .bgp_routes(&ep.node, vrf)
            .and_then(|map| map.get(&target))
        {
            return Some(route);
        }
    }
    None
}

fn trace_bgp_policies_for_node(
    dataplane: &Dataplane,
    node_name: &str,
    model: &NeutralConfig,
    target: IrIpPrefix,
    target_str: &str,
    vrf_filter: &[String],
    rows: &mut Vec<AnswerRow>,
) {
    for bgp in &model.routing.bgp_processes {
        if !matches_filter_list(vrf_filter, &bgp.vrf) {
            continue;
        }
        let local_route = dataplane
            .bgp_routes(node_name, &bgp.vrf)
            .and_then(|map| map.get(&target));

        for neighbor in bgp.neighbors.values() {
            if !neighbor.enabled {
                continue;
            }
            if let Some(route) = local_route {
                let (exp_policies, exp_dl) = resolve_neighbor_policies(bgp, neighbor, true);
                let mut ctx = bgp_route_to_policy_context(route);
                let (decision, reason) = evaluate_neighbor_policy(
                    model,
                    &exp_policies,
                    exp_dl.as_deref(),
                    &mut ctx,
                    "export",
                );
                rows.push(
                    AnswerRow::new()
                        .with_value("Node", node_name)
                        .with_value("VRF", bgp.vrf.as_str())
                        .with_value("Prefix", target_str)
                        .with_value("Protocol", "bgp_export")
                        .with_value("Next_Hop", neighbor.peer_ip.to_string())
                        .with_value("Decision", decision)
                        .with_value("Reason", reason),
                );
            }

            let (imp_policies, imp_dl) = resolve_neighbor_policies(bgp, neighbor, false);
            if (!imp_policies.is_empty() || imp_dl.is_some())
                && let Some(peer_route) =
                    find_peer_bgp_route(dataplane, &bgp.vrf, neighbor.peer_ip, target)
            {
                let mut ctx = bgp_route_to_policy_context(peer_route);
                let (decision, reason) = evaluate_neighbor_policy(
                    model,
                    &imp_policies,
                    imp_dl.as_deref(),
                    &mut ctx,
                    "import",
                );
                rows.push(
                    AnswerRow::new()
                        .with_value("Node", node_name)
                        .with_value("VRF", bgp.vrf.as_str())
                        .with_value("Prefix", target_str)
                        .with_value("Protocol", "bgp_import")
                        .with_value("Next_Hop", neighbor.peer_ip.to_string())
                        .with_value("Decision", decision)
                        .with_value("Reason", reason),
                );
            }
        }
    }
}

// ============================================================================
// 7. FilterTableQuestion (`filterTable`)
// ============================================================================

/// Comparison operator supported by [`TablePredicate`] in [`FilterTableQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableFilterOp {
    /// Exact string equality (`column == value`).
    Equals,
    /// Exact string inequality (`column != value`).
    NotEquals,
    /// Regular expression match (`column ~= regex`).
    RegexMatch,
}

/// Structured row predicate for [`FilterTableQuestion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TablePredicate {
    /// Column name to inspect.
    pub column: String,
    /// Comparison operator.
    pub op: TableFilterOp,
    /// Right-hand comparison value or regex pattern.
    pub value: String,
}

impl TablePredicate {
    /// Creates a new [`TablePredicate`].
    pub fn new(column: impl Into<String>, op: TableFilterOp, value: impl Into<String>) -> Self {
        Self {
            column: column.into(),
            op,
            value: value.into(),
        }
    }

    /// Parses a simple predicate expression of the form `column == value`,
    /// `column != value`, or `column ~= regex`.
    ///
    /// Surrounding matching single or double quotes on `value` are stripped.
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if the expression lacks a supported
    /// operator or specifies an empty column name.
    pub fn parse(expr: &str) -> Result<Self, QuestionError> {
        let trimmed = expr.trim();
        let candidates = [
            ("==", TableFilterOp::Equals),
            ("!=", TableFilterOp::NotEquals),
            ("~=", TableFilterOp::RegexMatch),
        ];

        let mut best: Option<(usize, &str, TableFilterOp)> = None;
        for (sym, op) in candidates {
            if let Some(pos) = trimmed.find(sym)
                && best.is_none_or(|(best_pos, _, _)| pos < best_pos)
            {
                best = Some((pos, sym, op));
            }
        }

        let Some((pos, sym, op)) = best else {
            return Err(QuestionError::InvalidParameter(format!(
                "filter predicate {expr:?} must contain '==', '!=', or '~='"
            )));
        };

        let column = trimmed[..pos].trim();
        if column.is_empty() {
            return Err(QuestionError::InvalidParameter(format!(
                "filter predicate {expr:?} is missing a column name"
            )));
        }

        let raw_val = trimmed[pos + sym.len()..].trim();
        let value = strip_matching_quotes(raw_val).to_string();
        Ok(Self {
            column: column.to_string(),
            op,
            value,
        })
    }
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Batfish-analogous `filterTable` generic post-processor over any [`AnswerTable`],
/// supporting column projection (`columns`) and simple predicate filtering
/// (`column == value`, `column != value`, `column ~= regex`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterTableQuestion {
    /// Ordered list of columns to project (empty keeps all original columns).
    pub columns: Vec<String>,
    /// Optional predicate expression string (`column == value`, `column != value`, `column ~= regex`).
    pub filter_expr: Option<String>,
    /// Optional additional structured predicates (AND-combined with `filter_expr`).
    pub predicates: Vec<TablePredicate>,
}

impl FilterTableQuestion {
    /// Creates a new [`FilterTableQuestion`] with no projection or filter.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the projected output column names.
    #[must_use]
    pub fn with_columns(mut self, columns: Vec<String>) -> Self {
        self.columns = columns;
        self
    }

    /// Sets a predicate expression string (`column == value`, `column != value`, `column ~= regex`).
    #[must_use]
    pub fn with_filter(mut self, expr: impl Into<String>) -> Self {
        self.filter_expr = Some(expr.into());
        self
    }

    /// Appends a structured [`TablePredicate`] (AND-combined with other predicates).
    #[must_use]
    pub fn with_predicate(mut self, predicate: TablePredicate) -> Self {
        self.predicates.push(predicate);
        self
    }

    /// Applies predicate filtering and column projection to `table`.
    ///
    /// # Errors
    /// Returns [`QuestionError::InvalidParameter`] if a predicate expression or regex is
    /// invalid, or if a requested projected column does not exist in `table`.
    pub fn execute(&self, table: &AnswerTable) -> Result<AnswerTable, QuestionError> {
        let mut all_predicates =
            Vec::with_capacity(self.predicates.len() + usize::from(self.filter_expr.is_some()));
        if let Some(expr) = &self.filter_expr {
            all_predicates.push(TablePredicate::parse(expr)?);
        }
        all_predicates.extend(self.predicates.iter().cloned());

        let mut compiled_regexes: Vec<Option<MatchRegex>> =
            Vec::with_capacity(all_predicates.len());
        for pred in &all_predicates {
            if pred.op == TableFilterOp::RegexMatch {
                let re =
                    MatchRegex::cached(&pred.value).map_err(QuestionError::InvalidParameter)?;
                compiled_regexes.push(Some(re));
            } else {
                compiled_regexes.push(None);
            }
        }

        let projected_columns: Vec<AnswerColumn> = if self.columns.is_empty() {
            table.columns().to_vec()
        } else {
            let mut cols = Vec::with_capacity(self.columns.len());
            for name in &self.columns {
                let Some(col) = table.columns().iter().find(|c| &c.name == name) else {
                    return Err(QuestionError::InvalidParameter(format!(
                        "unknown column {name:?} in table {:?}",
                        table.question()
                    )));
                };
                cols.push(col.clone());
            }
            cols
        };

        let mut rows = Vec::new();
        for row in table.rows() {
            let mut matched = true;
            for (pred, maybe_re) in all_predicates.iter().zip(compiled_regexes.iter()) {
                let cell_str = row
                    .get(&pred.column)
                    .map_or_else(|| "null".to_string(), ToString::to_string);
                let ok = match pred.op {
                    TableFilterOp::Equals => cell_str == pred.value,
                    TableFilterOp::NotEquals => cell_str != pred.value,
                    TableFilterOp::RegexMatch => {
                        let Some(re) = maybe_re else {
                            return Err(QuestionError::InvalidParameter(
                                "missing compiled regex".to_string(),
                            ));
                        };
                        re.is_match(&cell_str)
                            .map_err(QuestionError::InvalidParameter)?
                    }
                };
                if !ok {
                    matched = false;
                    break;
                }
            }
            if !matched {
                continue;
            }

            if self.columns.is_empty() {
                rows.push(row.clone());
            } else {
                let mut projected = AnswerRow::new();
                for col in &projected_columns {
                    let val = row.get(&col.name).cloned().unwrap_or(AnswerValue::Null);
                    projected.insert(col.name.clone(), val);
                }
                rows.push(projected);
            }
        }

        Ok(AnswerTable::new(table.question(), projected_columns).with_rows(rows))
    }
}

/// Destination-focused reachability assurance check (#5147) verifying that **only**
/// explicitly allowed flows can reach a target destination header space.
///
/// Computes the symbolic complement `destination ∧ ¬(⋃ allowed_flows)` over a
/// [`BddArena`] and runs [`SymbolicReachabilityEngine`] across `start_locations`.
/// Any flow in the complement that achieves a reaching disposition
/// (`Accepted`, `DeliveredToSubnet`, or `ExitsNetwork` by default) is reported
/// with a concrete counterexample `witness_flow` and `traces`. An empty
/// [`AnswerTable`] mathematically proves that no unauthorized flow can reach
/// the target destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationReachabilityQuestion {
    /// Target destination header space to protect (e.g. `dst_prefix = 10.20.0.10/32`).
    pub destination: HeaderConstraint,
    /// Explicitly allowed flow header constraints permitted to reach `destination`.
    pub allowed_flows: Vec<HeaderConstraint>,
    /// Start locations to evaluate (empty evaluates all snapshot VRFs).
    pub start_locations: Vec<StartLocation>,
    /// Dispositions considered as reaching the destination (empty defaults to
    /// `Accepted`, `DeliveredToSubnet`, and `ExitsNetwork`).
    pub success_dispositions: Vec<FlowDisposition>,
    /// Optional maximum hop count per symbolic path.
    pub max_hops: Option<usize>,
    /// Optional BDD node allocation budget.
    pub max_bdd_nodes: Option<usize>,
}

impl DestinationReachabilityQuestion {
    /// Creates a new [`DestinationReachabilityQuestion`] protecting `destination`
    /// with an initially empty allowlist (meaning no flow is allowed until added).
    #[must_use]
    pub const fn new(destination: HeaderConstraint) -> Self {
        Self {
            destination,
            allowed_flows: Vec::new(),
            start_locations: Vec::new(),
            success_dispositions: Vec::new(),
            max_hops: None,
            max_bdd_nodes: None,
        }
    }

    /// Adds an explicitly allowed flow constraint to the destination allowlist.
    #[must_use]
    pub fn with_allowed_flow(mut self, allowed: HeaderConstraint) -> Self {
        self.allowed_flows.push(allowed);
        self
    }

    /// Sets the list of explicitly allowed flow constraints.
    #[must_use]
    pub fn with_allowed_flows(mut self, allowed: Vec<HeaderConstraint>) -> Self {
        self.allowed_flows = allowed;
        self
    }

    /// Adds a [`StartLocation`] to inspect.
    #[must_use]
    pub fn with_start_location(mut self, start: StartLocation) -> Self {
        self.start_locations.push(start);
        self
    }

    /// Sets the list of [`StartLocation`]s to inspect.
    #[must_use]
    pub fn with_start_locations(mut self, starts: Vec<StartLocation>) -> Self {
        self.start_locations = starts;
        self
    }

    /// Overrides which [`FlowDisposition`]s count as reaching the destination.
    #[must_use]
    pub fn with_success_dispositions(mut self, dispositions: Vec<FlowDisposition>) -> Self {
        self.success_dispositions = dispositions;
        self
    }

    /// Overrides the maximum hop count per symbolic path.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = Some(max_hops);
        self
    }

    /// Overrides the BDD node allocation budget.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Returns `true` when zero unauthorized flows can reach [`Self::destination`].
    ///
    /// # Errors
    /// Propagates header encoding or BDD budget errors from [`Self::execute`].
    pub fn is_compliant(&self, dataplane: &Dataplane) -> Result<bool, QuestionError> {
        Ok(self.execute(dataplane)?.is_empty())
    }

    /// Executes the allowlist-complement destination reachability check over `dataplane`.
    ///
    /// # Errors
    /// Returns [`QuestionError::Header`] on invalid header constraints or
    /// [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        let columns = vec![
            AnswerColumn::new("start_location", AnswerColumnType::String),
            AnswerColumn::new("disposition", AnswerColumnType::String),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("witness_flow", AnswerColumnType::Object),
            AnswerColumn::new("traces", AnswerColumnType::List),
            AnswerColumn::new("trace_count", AnswerColumnType::Integer),
            AnswerColumn::new("epistemic_verdict", AnswerColumnType::String),
        ];

        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let snapshot = dataplane.snapshot();
        let starts = if self.start_locations.is_empty() {
            all_snapshot_start_locations(snapshot)
        } else {
            self.start_locations.clone()
        };
        let success_disps: &[FlowDisposition] = if self.success_dispositions.is_empty() {
            &SUCCESS_DISPOSITIONS
        } else {
            self.success_dispositions.as_slice()
        };

        let mut arena = BddArena::with_max_nodes(max_bdd_nodes);
        let target_bdd = self.destination.encode(&mut arena)?;
        let mut allowed_bdd = BddId::FALSE;
        for allow in &self.allowed_flows {
            let bdd = allow.encode(&mut arena)?;
            allowed_bdd = arena.or(allowed_bdd, bdd)?;
        }
        let not_allowed = arena.not(allowed_bdd)?;
        let disallowed_bdd = arena.and(target_bdd, not_allowed)?;
        if disallowed_bdd.is_false() {
            return Ok(AnswerTable::new("destination_reachability", columns));
        }

        let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(max_hops);
        let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(max_hops);
        let results = sym_engine.reachability_many(&mut arena, &starts, disallowed_bdd)?;

        let mut rows = Vec::new();
        for (start, result) in starts.iter().zip(results.iter()) {
            let start_label = format_start_location(start);
            for (&disp, &bdd) in result.dispositions() {
                if !success_disps.contains(&disp) {
                    continue;
                }
                if let Some(witness) = HeaderSpace::sat_flow(&arena, bdd) {
                    let traces = trace_engine.trace(start, witness);
                    let verdict = UnknownsLedger::for_traces(snapshot, &traces).verdict;
                    let matching_traces: Vec<Trace> = traces
                        .iter()
                        .filter(|t| t.disposition == disp)
                        .cloned()
                        .collect();
                    let reported_traces = if matching_traces.is_empty() {
                        traces
                    } else {
                        matching_traces
                    };
                    rows.push(
                        AnswerRow::new()
                            .with_value("start_location", start_label.clone())
                            .with_value("disposition", disposition_name(disp))
                            .with_value("status", "UNAUTHORIZED_REACHABLE")
                            .with_value("witness_flow", flow_to_value(witness))
                            .with_value("traces", traces_to_value(&reported_traces))
                            .with_value("trace_count", reported_traces.len())
                            .with_value("epistemic_verdict", verdict.as_str()),
                    );
                }
            }
        }

        Ok(AnswerTable::new("destination_reachability", columns).with_rows(rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        AclAction, AclLine, IpAccessList, IpPrefix as IrIpPrefix, IpProtocol,
        Ipv4Prefix as IrIpv4Prefix, NeutralDeviceConfig, NeutralInterface, StaticRoute,
    };

    fn make_v4_iface(name: &str, ip: Ipv4Addr, plen: u8) -> NeutralInterface {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(ip, plen).expect("valid v4 prefix"));
        iface
    }

    fn push_v4_static(
        cfg: &mut NeutralConfig,
        net: Ipv4Addr,
        plen: u8,
        egress_iface: &str,
        next_hop: Ipv4Addr,
    ) {
        cfg.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: IrIpPrefix::V4(IrIpv4Prefix::new(net, plen).expect("valid v4 prefix")),
            next_hop: StaticRouteNextHop::InterfaceAndIp {
                interface: egress_iface.to_string(),
                address: IpAddr::V4(next_hop),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }

    #[test]
    fn detect_loops_shared_leaf_spine_default_route_accept_override_and_loop() {
        // 4 symmetric leaves under a single spine, sharing one Arc<RelativeVrfFib>.
        // - All leaves have a shared 0.0.0.0/0 -> spine route.
        // - Spine has 10.254.0.0/24 -> leaf-1 (creates a loop for unowned 10.254.0.x,
        //   EXCEPT 10.254.0.1/32 which leaf-1 owns locally as Accept!).
        // - Spine has 172.16.0.0/16 -> Null0 (loop-free).
        let mut snap = NetworkSnapshot::new();

        let mut spine = NeutralConfig::new();
        for i in 1u8..=4 {
            spine.interfaces.insert(
                format!("eth{i}"),
                make_v4_iface(&format!("eth{i}"), Ipv4Addr::new(10, 100, i, 1), 30),
            );
        }
        // Spine loops 10.254.0.0/24 back to leaf-1 (10.100.1.2).
        push_v4_static(
            &mut spine,
            Ipv4Addr::new(10, 254, 0, 0),
            24,
            "eth1",
            Ipv4Addr::new(10, 100, 1, 2),
        );
        // Spine blackholes 172.16.0.0/16 so that prefix is provably loop-free.
        spine.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: IrIpPrefix::V4(
                IrIpv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16).expect("v4"),
            ),
            next_hop: StaticRouteNextHop::Discard,
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

        for i in 1u8..=4 {
            let mut leaf = NeutralConfig::new();
            leaf.interfaces.insert(
                "eth0".to_string(),
                make_v4_iface("eth0", Ipv4Addr::new(10, 100, i, 2), 30),
            );
            leaf.interfaces.insert(
                "Loopback0".to_string(),
                make_v4_iface("Loopback0", Ipv4Addr::new(10, 254, 0, i), 32),
            );
            // Shared /0 default route -> spine
            push_v4_static(
                &mut leaf,
                Ipv4Addr::UNSPECIFIED,
                0,
                "eth0",
                Ipv4Addr::new(10, 100, i, 1),
            );
            // Shared /16 route -> spine
            push_v4_static(
                &mut leaf,
                Ipv4Addr::new(172, 16, 0, 0),
                16,
                "eth0",
                Ipv4Addr::new(10, 100, i, 1),
            );
            snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
        }

        let dp = Dataplane::from_snapshot(&snap);
        let leaf1_fib = dp.vrf_fib("leaf-1", DEFAULT_VRF).expect("leaf-1 fib");
        for i in 2u8..=4 {
            let fib = dp
                .vrf_fib(&format!("leaf-{i}"), DEFAULT_VRF)
                .expect("leaf fib");
            assert!(Arc::ptr_eq(leaf1_fib.relative_fib(), fib.relative_fib()));
        }

        let plan = prune_loop_free_ipv4_intervals(&dp, MAX_TRACEROUTE_HOPS).expect("prune plan");
        assert!(plan.suspect_v6_prefixes.is_empty());
        let contains_ip = |ip: Ipv4Addr| {
            plan.suspect_v4_prefixes.iter().any(|p| {
                let net = p.addr().to_bits();
                let prefix_len = p.prefix_len();
                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };
                (ip.to_bits() & mask) == (net & mask)
            })
        };
        // 10.254.0.1 is locally Accepted on leaf-1 (overrides shared /0!) -> MUST NOT be suspect!
        assert!(
            !contains_ip(Ipv4Addr::new(10, 254, 0, 1)),
            "leaf-1 local /32 Accept must override shared /0 and avoid false loop"
        );
        // 10.254.0.99 bounces spine <-> leaf-1 -> MUST be suspect!
        assert!(
            contains_ip(Ipv4Addr::new(10, 254, 0, 99)),
            "10.254.0.99 must be detected as a loop"
        );
        // 172.16.1.1 is NullRouted on spine -> MUST NOT be suspect!
        assert!(!contains_ip(Ipv4Addr::new(172, 16, 1, 1)));

        let table = DetectLoopsQuestion::new()
            .with_start_location(StartLocation::node_vrf("spine", DEFAULT_VRF))
            .execute(&dp)
            .expect("detect loops");
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn detect_loops_deliver_to_subnet_peer_hop_and_loop_free_fabric() {
        let mut snap = NetworkSnapshot::new();
        let mut spine = NeutralConfig::new();
        for i in 1u8..=3 {
            spine.interfaces.insert(
                format!("eth{i}"),
                make_v4_iface(&format!("eth{i}"), Ipv4Addr::new(10, 10, i, 1), 30),
            );
            push_v4_static(
                &mut spine,
                Ipv4Addr::new(10, 200, i, 0),
                24,
                &format!("eth{i}"),
                Ipv4Addr::new(10, 10, i, 2),
            );
        }
        snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

        for i in 1u8..=3 {
            let mut leaf = NeutralConfig::new();
            leaf.interfaces.insert(
                "eth0".to_string(),
                make_v4_iface("eth0", Ipv4Addr::new(10, 10, i, 2), 30),
            );
            leaf.interfaces.insert(
                "eth1".to_string(),
                make_v4_iface("eth1", Ipv4Addr::new(10, 200, i, 1), 24),
            );
            push_v4_static(
                &mut leaf,
                Ipv4Addr::UNSPECIFIED,
                0,
                "eth0",
                Ipv4Addr::new(10, 10, i, 1),
            );
            snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
        }

        let dp = Dataplane::from_snapshot(&snap);
        let plan = prune_loop_free_ipv4_intervals(&dp, MAX_TRACEROUTE_HOPS).expect("prune plan");
        assert_eq!(plan.suspect_v4_prefixes, Vec::<HsIpv4Prefix>::new());
        assert!(plan.suspect_v6_prefixes.is_empty());
        let table = DetectLoopsQuestion::new()
            .execute(&dp)
            .expect("detect loops");
        assert!(table.is_empty());

        // With max_hops = 2, dst 10.10.1.2 takes leaf-2 -> spine (Forward) -> leaf-1
        // (DeliverToSubnet peer hop) = 2 hops >= max_hops, so it MUST be flagged suspect,
        // while unowned 10.10.1.3 stops at spine (1 hop) and MUST NOT be suspect.
        let tight_plan = prune_loop_free_ipv4_intervals(&dp, 2).expect("tight prune plan");
        let tight_contains = |ip: Ipv4Addr| {
            tight_plan.suspect_v4_prefixes.iter().any(|p| {
                let net = p.addr().to_bits();
                let prefix_len = p.prefix_len();
                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };
                (ip.to_bits() & mask) == (net & mask)
            })
        };
        assert!(
            tight_contains(Ipv4Addr::new(10, 10, 1, 2)),
            "DeliverToSubnet peer hop must contribute to hop-depth check"
        );
        assert!(
            !tight_contains(Ipv4Addr::new(10, 10, 1, 3)),
            "non-peer address in connected subnet must not trigger peer hop"
        );
    }

    #[test]
    fn detect_loops_parallel_bounded_wave_path_matches_exact_loop_prefix() {
        // Build > 4,096 shared prefixes so the parallel Phase 1-3 bounded-wave path executes.
        let mut snap = NetworkSnapshot::new();
        let mut spine = NeutralConfig::new();
        spine.interfaces.insert(
            "eth1".to_string(),
            make_v4_iface("eth1", Ipv4Addr::new(10, 0, 1, 1), 30),
        );
        spine.interfaces.insert(
            "eth2".to_string(),
            make_v4_iface("eth2", Ipv4Addr::new(10, 0, 2, 1), 30),
        );
        // Spine loops 198.18.0.0/24 back to leaf-1.
        push_v4_static(
            &mut spine,
            Ipv4Addr::new(198, 18, 0, 0),
            24,
            "eth1",
            Ipv4Addr::new(10, 0, 1, 2),
        );
        snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

        for i in 1u8..=2 {
            let mut leaf = NeutralConfig::new();
            leaf.interfaces.insert(
                "eth0".to_string(),
                make_v4_iface("eth0", Ipv4Addr::new(10, 0, i, 2), 30),
            );
            // Insert 4,200 /24 prefixes pointing to spine so est_fib_entries >= 4,096.
            for idx in 0u16..4_200 {
                let b1 = 198u8 + u8::try_from(idx / 256).expect("fits u8") % 2;
                let b2 = 18u8 + u8::try_from((idx / 256) / 2).expect("fits u8");
                let b3 = u8::try_from(idx % 256).expect("fits u8");
                push_v4_static(
                    &mut leaf,
                    Ipv4Addr::new(b1, b2, b3, 0),
                    24,
                    "eth0",
                    Ipv4Addr::new(10, 0, i, 1),
                );
            }
            snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
        }

        let dp = Dataplane::from_snapshot(&snap);
        let plan = prune_loop_free_ipv4_intervals(&dp, MAX_TRACEROUTE_HOPS).expect("prune plan");
        assert_eq!(
            plan.suspect_v4_prefixes,
            vec![HsIpv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24).expect("v4")]
        );
    }

    #[test]
    fn multipath_consistency_fast_skips_non_ecmp() {
        let mut clean_snap = NetworkSnapshot::new();
        let mut r1 = NeutralConfig::new();
        r1.interfaces.insert(
            "eth0".to_string(),
            make_v4_iface("eth0", Ipv4Addr::new(10, 0, 0, 1), 30),
        );
        push_v4_static(
            &mut r1,
            Ipv4Addr::new(10, 99, 0, 0),
            24,
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
        );
        let mut r2 = NeutralConfig::new();
        r2.interfaces.insert(
            "eth0".to_string(),
            make_v4_iface("eth0", Ipv4Addr::new(10, 0, 0, 2), 30),
        );
        clean_snap = clean_snap
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2));
        let clean_dp = Dataplane::from_snapshot(&clean_snap);
        assert!(
            !clean_dp
                .vrf_fib("r1", DEFAULT_VRF)
                .expect("r1 fib")
                .has_ecmp()
        );
        let clean_table = MultipathConsistencyQuestion::new()
            .execute(&clean_dp)
            .expect("multipath clean");
        assert!(clean_table.is_empty());
    }

    #[test]
    fn multipath_consistency_detects_asymmetric_ecmp() {
        // Asymmetric ECMP topology: src has 2 ECMP paths to 10.99.0.1 (via p1 and p2),
        // and p2 has an ingress deny-all ACL.
        let mut ecmp_snap = NetworkSnapshot::new();
        let mut src = NeutralConfig::new();
        src.interfaces.insert(
            "eth1".to_string(),
            make_v4_iface("eth1", Ipv4Addr::new(10, 1, 0, 1), 30),
        );
        src.interfaces.insert(
            "eth2".to_string(),
            make_v4_iface("eth2", Ipv4Addr::new(10, 2, 0, 1), 30),
        );
        push_v4_static(
            &mut src,
            Ipv4Addr::new(10, 99, 0, 0),
            24,
            "eth1",
            Ipv4Addr::new(10, 1, 0, 2),
        );
        push_v4_static(
            &mut src,
            Ipv4Addr::new(10, 99, 0, 0),
            24,
            "eth2",
            Ipv4Addr::new(10, 2, 0, 2),
        );
        ecmp_snap = ecmp_snap.with_device("src", NeutralDeviceConfig::from_model(src));

        let mut p1 = NeutralConfig::new();
        p1.interfaces.insert(
            "eth0".to_string(),
            make_v4_iface("eth0", Ipv4Addr::new(10, 1, 0, 2), 30),
        );
        p1.interfaces.insert(
            "Loopback0".to_string(),
            make_v4_iface("Loopback0", Ipv4Addr::new(10, 99, 0, 1), 32),
        );
        ecmp_snap = ecmp_snap.with_device("p1", NeutralDeviceConfig::from_model(p1));

        let mut p2 = NeutralConfig::new();
        let mut p2_eth0 = make_v4_iface("eth0", Ipv4Addr::new(10, 2, 0, 2), 30);
        p2_eth0.security_mut().ingress_ipv4_acl = Some("BLOCK".to_string());
        p2.interfaces.insert("eth0".to_string(), p2_eth0);
        p2.interfaces.insert(
            "Loopback0".to_string(),
            make_v4_iface("Loopback0", Ipv4Addr::new(10, 99, 0, 1), 32),
        );
        p2.security_mut().ipv4_acls.insert(
            "BLOCK".to_string(),
            IpAccessList {
                name: "BLOCK".to_string(),
                lines: vec![AclLine {
                    sequence: Some(10),
                    name: None,
                    action: AclAction::Deny,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    src_object_group: None,
                    dst_prefix: None,
                    dst_object_group: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    service_object_group: None,
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                }],
            },
        );
        ecmp_snap = ecmp_snap.with_device("p2", NeutralDeviceConfig::from_model(p2));

        let ecmp_dp = Dataplane::from_snapshot(&ecmp_snap);
        assert!(
            ecmp_dp
                .vrf_fib("src", DEFAULT_VRF)
                .expect("src fib")
                .has_ecmp()
        );
        let ecmp_table = MultipathConsistencyQuestion::new()
            .with_start_location(StartLocation::node_vrf("src", DEFAULT_VRF))
            .execute(&ecmp_dp)
            .expect("multipath asym");
        assert_eq!(ecmp_table.len(), 1);
    }
}
