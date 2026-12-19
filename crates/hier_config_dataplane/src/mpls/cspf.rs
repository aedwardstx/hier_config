//! Traffic Engineering Database (TED) and Constrained Shortest Path First (CSPF) solver.
//!
//! Builds a directed link-state TE graph from converged IS-IS/OSPF adjacencies and
//! per-interface [`hier_config_ir::MplsInterfaceConfig`] attributes (`te_metric`, `delay_us`,
//! `affinities`, `srlgs`, `rsvp_bandwidth_kbps`) and solves constrained shortest paths for
//! RSVP-TE tunnels, dynamic SR-TE policies, and SR-TE On-Demand Next-Hop (ODN) templates.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::IpAddr;

use hier_config_ir::{ExplicitPathHop, TeMetricType};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::isis::IsisAdjacency;

/// Directed Traffic Engineering link between two routers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TedLink {
    /// Source router hostname.
    pub from: String,
    /// Source egress interface name.
    pub from_iface: String,
    /// Destination router hostname.
    pub to: String,
    /// Destination ingress interface name.
    pub to_iface: String,
    /// Source interface IPv4/IPv6 address (if configured).
    pub from_ip: Option<IpAddr>,
    /// Destination interface IPv4/IPv6 address (if configured).
    pub to_ip: Option<IpAddr>,
    /// IGP metric (IS-IS / OSPF).
    pub igp_metric: u32,
    /// TE administrative metric (defaults to `igp_metric` when unset).
    pub te_metric: u32,
    /// Measured unidirectional link delay in microseconds (from `performance-measurement`).
    pub delay_us: Option<u32>,
    /// Link administrative group / affinity names.
    pub affinities: BTreeSet<String>,
    /// Shared Risk Link Group (SRLG) identifiers.
    pub srlgs: BTreeSet<String>,
    /// Maximum reservable RSVP bandwidth in kbps (`None` means unconstrained).
    pub max_reservable_bw_kbps: Option<u64>,
    /// Unreserved bandwidth per priority level `0..=7` (kbps).
    pub unreserved_bw_kbps: [u64; 8],
    /// Whether MPLS is enabled on this link.
    pub mpls_enabled: bool,
    /// Whether RSVP-TE is enabled on this link.
    pub rsvp_enabled: bool,
    /// Whether LDP is enabled on this link.
    pub ldp_enabled: bool,
    /// Whether the link is a broadcast LAN segment (affects RFC 9855 TI-LFA pseudonode handling).
    pub is_broadcast: bool,
}

impl TedLink {
    /// Returns the link weight for `metric_type`, or `None` if the link cannot participate
    /// (e.g., `Delay` metric requested on a link without measured `delay_us`).
    #[must_use]
    pub fn metric_cost(&self, metric_type: TeMetricType) -> Option<u64> {
        match metric_type {
            TeMetricType::Igp => Some(u64::from(self.igp_metric.max(1))),
            TeMetricType::Te => Some(u64::from(self.te_metric.max(1))),
            TeMetricType::Delay => self.delay_us.map(|d| u64::from(d.max(1))),
            TeMetricType::HopCount => Some(1),
        }
    }

    /// Checks whether this link satisfies affinity constraints (`exclude_any`, `include_any`, `include_all`).
    #[must_use]
    pub fn matches_affinities(
        &self,
        exclude_any: &BTreeSet<String>,
        include_any: &BTreeSet<String>,
        include_all: &BTreeSet<String>,
    ) -> bool {
        if exclude_any.iter().any(|a| self.affinities.contains(a)) {
            return false;
        }
        if !include_any.is_empty() && !include_any.iter().any(|a| self.affinities.contains(a)) {
            return false;
        }
        if !include_all.iter().all(|a| self.affinities.contains(a)) {
            return false;
        }
        true
    }

    /// Checks whether this link has at least `bw_kbps` available at `setup_priority` (`0..=7`).
    #[must_use]
    pub fn has_bandwidth(&self, bw_kbps: u64, setup_priority: u8) -> bool {
        if bw_kbps == 0 || self.max_reservable_bw_kbps.is_none() {
            return true;
        }
        let prio = usize::from(setup_priority.min(7));
        self.unreserved_bw_kbps[prio] >= bw_kbps
    }
}

/// Directed Traffic Engineering Database (TED) covering all routers in a snapshot.
#[derive(Debug, Clone, Default)]
pub struct TrafficEngineeringDb {
    /// Directed TE links indexed by source router hostname.
    pub links_by_node: BTreeMap<String, Vec<TedLink>>,
    /// Map from any interface/loopback IP address to owning router hostname.
    pub ip_to_node: BTreeMap<IpAddr, String>,
    /// Map from router hostname to its primary router-ID / loopback IP.
    pub node_router_id: BTreeMap<String, IpAddr>,
}

impl TrafficEngineeringDb {
    /// Builds a [`TrafficEngineeringDb`] from a converged snapshot, L3 topology, and IS-IS adjacencies.
    #[must_use]
    pub fn from_snapshot(
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
        isis_adjacencies: &[IsisAdjacency],
    ) -> Self {
        let mut ted = Self::default();
        for (hostname, dev_cfg) in snapshot.devices() {
            let dev = &dev_cfg.neutral;
            ted.links_by_node.entry(hostname.clone()).or_default();
            let mut rid: Option<IpAddr> = dev
                .routing
                .ospf_processes
                .first()
                .and_then(|p| p.router_id.map(IpAddr::V4))
                .or_else(|| {
                    dev.mpls()
                        .and_then(|m| m.ldp.as_ref()?.router_id.map(IpAddr::V4))
                });
            for (ifname, iface) in &dev.interfaces {
                for pfx in iface.ipv4_addresses() {
                    let ip = IpAddr::V4(pfx.addr());
                    ted.ip_to_node.entry(ip).or_insert_with(|| hostname.clone());
                    if rid.is_none() && ifname.to_ascii_lowercase().starts_with("loopback") {
                        rid = Some(ip);
                    }
                }
                for pfx in iface.ipv6_addresses() {
                    let ip = IpAddr::V6(pfx.addr());
                    ted.ip_to_node.entry(ip).or_insert_with(|| hostname.clone());
                }
            }
            if let Some(ip) = rid {
                ted.node_router_id.insert(hostname.clone(), ip);
            }
        }

        // Index IS-IS point-to-point / metric hints per (node, iface).
        let mut isis_metric_map: BTreeMap<(String, String), (u32, bool)> = BTreeMap::new();
        for adj in isis_adjacencies {
            let iface = snapshot
                .device(&adj.node)
                .and_then(|d| d.neutral.interfaces.get(&adj.interface));
            let metric = iface
                .and_then(|i| i.isis())
                .and_then(|ic| ic.metric_l2.or(ic.metric_l1))
                .unwrap_or(10);
            let is_p2p = iface.and_then(|i| i.isis()).is_some_and(|ic| {
                ic.network_type == Some(hier_config_ir::IsisNetworkType::PointToPoint)
            });
            isis_metric_map.insert((adj.node.clone(), adj.interface.clone()), (metric, !is_p2p));
        }

        // Add directed links for every L3 adjacency in the synthesized topology.
        let mut seen: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        for edge in topology.layer3.edges() {
            let key = (
                edge.node1.node.clone(),
                edge.node1.interface.clone(),
                edge.node2.node.clone(),
                edge.node2.interface.clone(),
            );
            if !seen.insert(key) {
                continue;
            }
            let link = build_ted_link(
                snapshot,
                &edge.node1.node,
                &edge.node1.interface,
                &edge.node2.node,
                &edge.node2.interface,
                &isis_metric_map,
            );
            ted.links_by_node
                .entry(edge.node1.node.clone())
                .or_default()
                .push(link);
        }

        for links in ted.links_by_node.values_mut() {
            links.sort_by(|a, b| {
                a.to.cmp(&b.to)
                    .then_with(|| a.from_iface.cmp(&b.from_iface))
            });
        }
        ted
    }

    /// Reserves `bw_kbps` along `path` at `holding_priority` (deducting from priorities
    /// `holding_priority..=7` per RFC 4124 / RSVP-TE priority preemption rules).
    pub fn reserve_bandwidth(&mut self, path: &CspfPath, bw_kbps: u64, holding_priority: u8) {
        if bw_kbps == 0 {
            return;
        }
        let start = usize::from(holding_priority.min(7));
        for hop in &path.hops {
            if let Some(links) = self.links_by_node.get_mut(&hop.from)
                && let Some(link) = links
                    .iter_mut()
                    .find(|l| l.from_iface == hop.from_iface && l.to == hop.to)
            {
                for slot in &mut link.unreserved_bw_kbps[start..8] {
                    *slot = slot.saturating_sub(bw_kbps);
                }
            }
        }
    }

    /// Resolves a destination IP address to its owning router hostname in the TED.
    #[must_use]
    pub fn resolve_node(&self, ip: IpAddr) -> Option<&str> {
        self.ip_to_node.get(&ip).map(String::as_str)
    }
}

fn build_ted_link(
    snapshot: &NetworkSnapshot,
    from: &str,
    from_iface: &str,
    to: &str,
    to_iface: &str,
    isis_metric_map: &BTreeMap<(String, String), (u32, bool)>,
) -> TedLink {
    let from_dev = snapshot.device(from).map(|d| &d.neutral);
    let from_if = from_dev.and_then(|d| d.interfaces.get(from_iface));
    let to_if = snapshot
        .device(to)
        .and_then(|d| d.neutral.interfaces.get(to_iface));

    let (isis_metric, is_broadcast) = isis_metric_map
        .get(&(from.to_string(), from_iface.to_string()))
        .copied()
        .unwrap_or_else(|| {
            let ospf_cost = from_dev
                .and_then(|d| {
                    d.routing
                        .ospf_processes
                        .iter()
                        .find_map(|p| p.interface_costs.get(from_iface).copied())
                })
                .unwrap_or(10);
            (ospf_cost, false)
        });
    let mpls_if = from_if.and_then(|i| i.mpls());
    let te_metric = mpls_if.and_then(|m| m.te_metric).unwrap_or(isis_metric);
    let delay_us = mpls_if.and_then(|m| m.delay_us);
    let affinities = mpls_if.map_or_default(|m| m.affinities.clone());
    let srlgs = mpls_if.map_or_default(|m| m.srlgs.clone());
    let max_bw = mpls_if.and_then(|m| m.rsvp_bandwidth_kbps);
    let unreserved = [max_bw.unwrap_or(u64::MAX); 8];

    let ldp_dev = from_dev.and_then(|d| d.mpls()).and_then(|m| m.ldp.as_ref());
    let ldp_enabled = mpls_if
        .and_then(|m| m.ldp_enabled)
        .unwrap_or_else(|| ldp_dev.is_some_and(|l| l.enabled && l.interfaces.contains(from_iface)));
    let rsvp_enabled = mpls_if.is_some_and(|m| m.rsvp_enabled);
    let mpls_enabled = mpls_if.is_some_and(|m| m.mpls_enabled)
        || ldp_enabled
        || rsvp_enabled
        || from_dev.is_some_and(|d| {
            d.routing.isis_processes.iter().any(|p| p.sr_mpls_enabled)
                || d.routing.ospf_processes.iter().any(|p| p.sr_mpls_enabled)
        });

    let src_addr = from_if
        .and_then(|i| i.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())))
        .or_else(|| from_if.and_then(|i| i.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))));
    let dst_addr = to_if
        .and_then(|i| i.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())))
        .or_else(|| to_if.and_then(|i| i.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr()))));

    TedLink {
        from: from.to_string(),
        from_iface: from_iface.to_string(),
        to: to.to_string(),
        to_iface: to_iface.to_string(),
        from_ip: src_addr,
        to_ip: dst_addr,
        igp_metric: isis_metric,
        te_metric,
        delay_us,
        affinities,
        srlgs,
        max_reservable_bw_kbps: max_bw,
        unreserved_bw_kbps: unreserved,
        mpls_enabled,
        rsvp_enabled,
        ldp_enabled,
        is_broadcast,
    }
}

/// Constraints and objective for a CSPF path computation.
#[derive(Debug, Clone)]
pub struct CspfRequest {
    /// Headend router hostname.
    pub source: String,
    /// Tailend router hostname.
    pub destination: String,
    /// Optimization metric (`Igp`, `Te`, `Delay`, `HopCount`).
    pub metric_type: TeMetricType,
    /// Optional upper bound on cumulative path metric.
    pub max_metric: Option<u64>,
    /// Required bandwidth in kbps (`0` = unconstrained).
    pub bandwidth_kbps: u64,
    /// RSVP setup priority (`0..=7`; lower is higher priority).
    pub setup_priority: u8,
    /// Require `rsvp_enabled == true` on every traversed link.
    pub require_rsvp: bool,
    /// Exclude links carrying any of these affinities.
    pub affinity_exclude_any: BTreeSet<String>,
    /// Require links carrying at least one of these affinities (empty = no restriction).
    pub affinity_include_any: BTreeSet<String>,
    /// Require links carrying all of these affinities.
    pub affinity_include_all: BTreeSet<String>,
    /// Excluded router hostnames.
    pub exclude_nodes: BTreeSet<String>,
    /// Excluded directed edges `(from_node, from_iface)`.
    pub exclude_links: BTreeSet<(String, String)>,
    /// Excluded SRLGs.
    pub exclude_srlgs: BTreeSet<String>,
    /// Optional ordered explicit-path hops (strict & loose ERO).
    pub explicit_hops: Vec<ExplicitPathHop>,
}

impl CspfRequest {
    /// Creates an unconstrained CSPF request between `source` and `destination`.
    #[must_use]
    pub fn simple(
        source: impl Into<String>,
        destination: impl Into<String>,
        metric_type: TeMetricType,
    ) -> Self {
        Self {
            source: source.into(),
            destination: destination.into(),
            metric_type,
            max_metric: None,
            bandwidth_kbps: 0,
            setup_priority: 7,
            require_rsvp: false,
            affinity_exclude_any: BTreeSet::new(),
            affinity_include_any: BTreeSet::new(),
            affinity_include_all: BTreeSet::new(),
            exclude_nodes: BTreeSet::new(),
            exclude_links: BTreeSet::new(),
            exclude_srlgs: BTreeSet::new(),
            explicit_hops: Vec::new(),
        }
    }
}

/// Single directed hop in a solved CSPF path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspfHop {
    /// Source router hostname.
    pub from: String,
    /// Source egress interface name.
    pub from_iface: String,
    /// Destination router hostname.
    pub to: String,
    /// Destination ingress interface name.
    pub to_iface: String,
    /// Next-hop IP address (if known).
    pub next_hop_ip: Option<IpAddr>,
    /// Cost of this hop under the request's metric.
    pub cost: u64,
}

/// Solved constrained shortest path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspfPath {
    /// Ordered hops from headend to tailend.
    pub hops: Vec<CspfHop>,
    /// Total cumulative metric.
    pub total_cost: u64,
    /// Ordered sequence of routers from headend to tailend (length `hops.len() + 1`).
    pub nodes: Vec<String>,
}

/// Why CSPF could not find a feasible path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CspfFailureReason {
    /// Source or destination node is absent from the TED.
    UnknownEndpoint(String),
    /// No link-feasible path exists under the requested affinity/bandwidth/SRLG/delay constraints.
    NoFeasiblePath,
    /// Shortest feasible path exceeded `max_metric`.
    MaxMetricExceeded {
        /// Actual shortest metric found.
        cost: u64,
        /// Configured upper bound.
        limit: u64,
    },
    /// Strict explicit-path hop was not directly reachable from the preceding node.
    StrictHopUnreachable {
        /// Preceding router.
        from: String,
        /// Target IP that could not be reached in one hop.
        target: IpAddr,
    },
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct DijkstraState {
    cost: u64,
    node: String,
}

impl Ord for DijkstraState {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .cmp(&self.cost)
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for DijkstraState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Solves a Constrained Shortest Path First (CSPF) query over `ted`.
///
/// # Errors
///
/// Returns [`CspfFailureReason`] if either endpoint is unknown, a strict explicit hop is
/// unreachable, no link-feasible path exists, or the best path exceeds `req.max_metric`.
pub fn solve_cspf(
    ted: &TrafficEngineeringDb,
    req: &CspfRequest,
) -> Result<CspfPath, CspfFailureReason> {
    if !ted.links_by_node.contains_key(&req.source) {
        return Err(CspfFailureReason::UnknownEndpoint(req.source.clone()));
    }
    if !ted.links_by_node.contains_key(&req.destination) {
        return Err(CspfFailureReason::UnknownEndpoint(req.destination.clone()));
    }
    if req.source == req.destination && req.explicit_hops.is_empty() {
        return Ok(CspfPath {
            hops: Vec::new(),
            total_cost: 0,
            nodes: vec![req.source.clone()],
        });
    }

    if !req.explicit_hops.is_empty() {
        return solve_explicit_path(ted, req);
    }

    let path = dijkstra_segment(ted, &req.source, &req.destination, req, &BTreeSet::new())?;
    if let Some(limit) = req.max_metric
        && path.total_cost > limit
    {
        return Err(CspfFailureReason::MaxMetricExceeded {
            cost: path.total_cost,
            limit,
        });
    }
    Ok(path)
}

fn link_is_feasible(link: &TedLink, req: &CspfRequest, visited: &BTreeSet<String>) -> Option<u64> {
    if req.require_rsvp && !link.rsvp_enabled {
        return None;
    }
    if req.exclude_nodes.contains(&link.to) || visited.contains(&link.to) {
        return None;
    }
    if req
        .exclude_links
        .contains(&(link.from.clone(), link.from_iface.clone()))
    {
        return None;
    }
    if req.exclude_srlgs.iter().any(|s| link.srlgs.contains(s)) {
        return None;
    }
    if !link.matches_affinities(
        &req.affinity_exclude_any,
        &req.affinity_include_any,
        &req.affinity_include_all,
    ) {
        return None;
    }
    if !link.has_bandwidth(req.bandwidth_kbps, req.setup_priority) {
        return None;
    }
    link.metric_cost(req.metric_type)
}

fn dijkstra_segment(
    ted: &TrafficEngineeringDb,
    start: &str,
    goal: &str,
    req: &CspfRequest,
    visited: &BTreeSet<String>,
) -> Result<CspfPath, CspfFailureReason> {
    let mut dist: BTreeMap<String, u64> = BTreeMap::new();
    let mut prev: BTreeMap<String, CspfHop> = BTreeMap::new();
    let mut heap = BinaryHeap::new();

    dist.insert(start.to_string(), 0);
    heap.push(DijkstraState {
        cost: 0,
        node: start.to_string(),
    });

    while let Some(DijkstraState { cost, node }) = heap.pop() {
        if node == goal {
            break;
        }
        if dist.get(&node).is_some_and(|&best| cost > best) {
            continue;
        }
        let Some(links) = ted.links_by_node.get(&node) else {
            continue;
        };
        for link in links {
            let Some(weight) = link_is_feasible(link, req, visited) else {
                continue;
            };
            let next_cost = cost.saturating_add(weight);
            let is_better = dist.get(&link.to).is_none_or(|&best| next_cost < best);
            if is_better {
                dist.insert(link.to.clone(), next_cost);
                prev.insert(
                    link.to.clone(),
                    CspfHop {
                        from: link.from.clone(),
                        from_iface: link.from_iface.clone(),
                        to: link.to.clone(),
                        to_iface: link.to_iface.clone(),
                        next_hop_ip: link.to_ip,
                        cost: weight,
                    },
                );
                heap.push(DijkstraState {
                    cost: next_cost,
                    node: link.to.clone(),
                });
            }
        }
    }

    let Some(&total_cost) = dist.get(goal) else {
        return Err(CspfFailureReason::NoFeasiblePath);
    };

    let mut hops = Vec::new();
    let mut cur = goal.to_string();
    while cur != start {
        let Some(hop) = prev.get(&cur) else {
            return Err(CspfFailureReason::NoFeasiblePath);
        };
        cur.clone_from(&hop.from);
        hops.push(hop.clone());
    }
    hops.reverse();
    let mut nodes = Vec::with_capacity(hops.len() + 1);
    nodes.push(start.to_string());
    for h in &hops {
        nodes.push(h.to.clone());
    }
    Ok(CspfPath {
        hops,
        total_cost,
        nodes,
    })
}

fn solve_explicit_path(
    ted: &TrafficEngineeringDb,
    req: &CspfRequest,
) -> Result<CspfPath, CspfFailureReason> {
    let mut all_hops: Vec<CspfHop> = Vec::new();
    let mut nodes: Vec<String> = vec![req.source.clone()];
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(req.source.clone());
    let mut cur = req.source.clone();
    let mut total_cost = 0u64;

    for ero in &req.explicit_hops {
        let target_node = ted
            .resolve_node(ero.target)
            .ok_or_else(|| CspfFailureReason::UnknownEndpoint(ero.target.to_string()))?
            .to_string();
        if target_node == cur {
            continue;
        }
        if ero.strict {
            let link = ted
                .links_by_node
                .get(&cur)
                .and_then(|links| {
                    links
                        .iter()
                        .filter(|l| {
                            l.to == target_node
                                && (l.to_ip == Some(ero.target)
                                    || ted.resolve_node(ero.target) == Some(l.to.as_str()))
                        })
                        .filter_map(|l| link_is_feasible(l, req, &visited).map(|w| (l, w)))
                        .min_by_key(|(_, w)| *w)
                })
                .ok_or_else(|| CspfFailureReason::StrictHopUnreachable {
                    from: cur.clone(),
                    target: ero.target,
                })?;
            total_cost = total_cost.saturating_add(link.1);
            all_hops.push(CspfHop {
                from: link.0.from.clone(),
                from_iface: link.0.from_iface.clone(),
                to: link.0.to.clone(),
                to_iface: link.0.to_iface.clone(),
                next_hop_ip: link.0.to_ip,
                cost: link.1,
            });
            visited.insert(target_node.clone());
            nodes.push(target_node.clone());
        } else {
            let seg = dijkstra_segment(ted, &cur, &target_node, req, &visited)?;
            total_cost = total_cost.saturating_add(seg.total_cost);
            for h in seg.hops {
                visited.insert(h.to.clone());
                nodes.push(h.to.clone());
                all_hops.push(h);
            }
        }
        cur = target_node;
    }

    if cur != req.destination {
        let seg = dijkstra_segment(ted, &cur, &req.destination, req, &visited)?;
        total_cost = total_cost.saturating_add(seg.total_cost);
        for h in seg.hops {
            nodes.push(h.to.clone());
            all_hops.push(h);
        }
    }

    if let Some(limit) = req.max_metric
        && total_cost > limit
    {
        return Err(CspfFailureReason::MaxMetricExceeded {
            cost: total_cost,
            limit,
        });
    }

    Ok(CspfPath {
        hops: all_hops,
        total_cost,
        nodes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn mk_link(
        from: &str,
        iface: &str,
        to: &str,
        igp: u32,
        te: u32,
        delay: Option<u32>,
        affs: &[&str],
        bw: Option<u64>,
    ) -> TedLink {
        TedLink {
            from: from.to_string(),
            from_iface: iface.to_string(),
            to: to.to_string(),
            to_iface: "eth0".to_string(),
            from_ip: None,
            to_ip: None,
            igp_metric: igp,
            te_metric: te,
            delay_us: delay,
            affinities: affs.iter().map(|s| (*s).to_string()).collect(),
            srlgs: BTreeSet::new(),
            max_reservable_bw_kbps: bw,
            unreserved_bw_kbps: [bw.unwrap_or(u64::MAX); 8],
            mpls_enabled: true,
            rsvp_enabled: true,
            ldp_enabled: true,
            is_broadcast: false,
        }
    }

    #[test]
    fn cspf_delay_metric_prunes_unmeasured_links_and_respects_affinities() {
        let mut ted = TrafficEngineeringDb::default();
        // A -> B -> D (IGP=10+10, delay=None on A->B)
        // A -> C -> D (IGP=50+50, delay=500+500, affinity="green")
        ted.links_by_node.insert(
            "A".into(),
            vec![
                mk_link("A", "e1", "B", 10, 10, None, &["red"], Some(1000)),
                mk_link("A", "e2", "C", 50, 50, Some(500), &["green"], Some(1000)),
            ],
        );
        ted.links_by_node.insert(
            "B".into(),
            vec![mk_link(
                "B",
                "e1",
                "D",
                10,
                10,
                Some(100),
                &["red"],
                Some(1000),
            )],
        );
        ted.links_by_node.insert(
            "C".into(),
            vec![mk_link(
                "C",
                "e1",
                "D",
                50,
                50,
                Some(500),
                &["green"],
                Some(1000),
            )],
        );
        ted.links_by_node.insert("D".into(), vec![]);

        let req_delay = CspfRequest::simple("A", "D", TeMetricType::Delay);
        let p = solve_cspf(&ted, &req_delay).expect("delay path via C");
        assert_eq!(p.nodes, vec!["A", "C", "D"]);
        assert_eq!(p.total_cost, 1000);

        let mut req_aff = CspfRequest::simple("A", "D", TeMetricType::Igp);
        req_aff.affinity_exclude_any.insert("red".into());
        let p2 = solve_cspf(&ted, &req_aff).expect("affinity path via C");
        assert_eq!(p2.nodes, vec!["A", "C", "D"]);
    }

    #[test]
    fn cspf_rsvp_priority_bandwidth_preemption_and_strict_loose_ero() {
        let mut ted = TrafficEngineeringDb::default();
        let mut l_ab = mk_link("A", "e1", "B", 10, 10, Some(100), &[], Some(1000));
        l_ab.to_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        ted.links_by_node.insert(
            "A".into(),
            vec![
                l_ab,
                mk_link("A", "e2", "C", 20, 20, Some(100), &[], Some(1000)),
            ],
        );
        ted.links_by_node.insert(
            "B".into(),
            vec![mk_link("B", "e1", "D", 10, 10, Some(100), &[], Some(1000))],
        );
        ted.links_by_node.insert(
            "C".into(),
            vec![mk_link("C", "e1", "D", 20, 20, Some(100), &[], Some(1000))],
        );
        ted.links_by_node.insert("D".into(), vec![]);
        ted.ip_to_node
            .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), "B".into());

        // Tunnel 1 reserves 800 kbps at holding_priority = 7.
        let mut req1 = CspfRequest::simple("A", "D", TeMetricType::Te);
        req1.bandwidth_kbps = 800;
        req1.setup_priority = 7;
        let p1 = solve_cspf(&ted, &req1).expect("tunnel 1 via B");
        assert_eq!(p1.nodes, vec!["A", "B", "D"]);
        ted.reserve_bandwidth(&p1, 800, 7);

        // Tunnel 2 at setup_priority = 7 requesting 500 kbps must avoid B and take C.
        let mut req2 = CspfRequest::simple("A", "D", TeMetricType::Te);
        req2.bandwidth_kbps = 500;
        req2.setup_priority = 7;
        let p2 = solve_cspf(&ted, &req2).expect("tunnel 2 via C");
        assert_eq!(p2.nodes, vec!["A", "C", "D"]);

        // Tunnel 3 at setup_priority = 0 requesting 500 kbps CAN preempt prio-7 and take B!
        let mut req3 = CspfRequest::simple("A", "D", TeMetricType::Te);
        req3.bandwidth_kbps = 500;
        req3.setup_priority = 0;
        req3.explicit_hops = vec![ExplicitPathHop {
            index: 10,
            target: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            strict: true,
        }];
        let p3 = solve_cspf(&ted, &req3).expect("tunnel 3 preempts prio-7 via B");
        assert_eq!(p3.nodes, vec!["A", "B", "D"]);
    }
}
