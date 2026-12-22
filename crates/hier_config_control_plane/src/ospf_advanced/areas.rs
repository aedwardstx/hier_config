use super::{
    Arc, BTreeSet, BfdProtocolBinding, BfdTimers, BinaryHeap, DEFAULT_OSPF_PRIORITY, DEFAULT_VRF,
    FxHashMap, FxHashSet, IpAddr, IpPrefix, Ipv4Addr, Ipv4Prefix, NetworkSnapshot, NeutralConfig,
    NeutralInterface, OSPF_ADMIN_DISTANCE, OSPF_MAX_METRIC_COST, OspfAdvancedConfig, OspfAreaRange,
    OspfAreaType, OspfContext, OspfNetworkType, OspfNextHop, OspfProcess, OspfRouteEntry,
    OspfRouteKind, OspfShamLinkSpec, OspfStubProjectionKey, Reverse, SynthesizedTopology,
    infer_ospf_router_id_for_process, is_loopback_interface_name, negotiate_bfd_session,
    seed_abr_default_routes,
};

pub(super) type PrefixedOspfRoute = (IpPrefix, OspfRouteEntry);

#[derive(Debug, Clone)]
pub(super) struct OspfIncomingAdjacency {
    pub(super) src_idx: usize,
    pub(super) dst_area: u32,
    pub(super) effective_link_area_type: OspfAreaType,
    pub(super) src_is_abr: bool,
    pub(super) src_max_metric: bool,
    pub(super) src_max_metric_summary_lsa: Option<u32>,
    pub(super) dst_cost: u32,
    pub(super) egress_iface: Arc<str>,
    pub(super) peer_ip: IpAddr,
}

#[derive(Debug)]
pub(super) struct OspfNodeMeta {
    pub(super) device_name: String,
    pub(super) vrf: String,
    /// Effective OSPF router ID for this `(device, vrf)` node.
    pub(super) router_id: Option<Ipv4Addr>,
    /// Indices into `device.neutral.routing.ospf_processes` for this `(device, vrf)`.
    pub(super) process_indices: Vec<usize>,
    /// Active areas per process index (parallel to `process_indices`).
    pub(super) active_areas_per_proc: Vec<BTreeSet<u32>>,
    /// ABR Type-3 summary ranges configured on this node (sorted by descending prefix length).
    pub(super) area_ranges: Vec<OspfAreaRange>,
    /// NSSA area IDs for which this node is elected the active Type-7 -> Type-5 translator.
    pub(super) nssa_translator_areas: BTreeSet<u32>,
    /// `true` if any process in this node has redistribution or default-information-originate.
    pub(super) has_dynamic_originations: bool,
    /// Static connected & ABR default routes originated on this node.
    pub(super) static_routes: Vec<PrefixedOspfRoute>,
    /// Precomputed incoming directed OSPF adjacencies into this node (for pull-based parallel SPF).
    pub(super) incoming_edges: Vec<OspfIncomingAdjacency>,
    /// Populated when this node is a degree-1 pure stub folded into its parent's table.
    pub(super) stub_meta: Option<OspfStubProjectionKey>,
    /// Effective administrative distance for internal (intra/inter-area) OSPF routes.
    pub(super) internal_ad: u8,
    /// Effective administrative distance for external (E1/E2) OSPF routes.
    pub(super) external_ad: u8,
    /// `true` when this router originates a default route via `default-information originate always`
    /// and therefore must not install a peer's OSPF `0.0.0.0/0` default route.
    pub(super) suppresses_learned_default: bool,
}

impl OspfNodeMeta {
    pub(super) fn new(device_name: impl Into<String>, vrf: impl Into<String>) -> Self {
        Self {
            device_name: device_name.into(),
            vrf: vrf.into(),
            router_id: None,
            process_indices: Vec::new(),
            active_areas_per_proc: Vec::new(),
            area_ranges: Vec::new(),
            nssa_translator_areas: BTreeSet::new(),
            has_dynamic_originations: false,
            static_routes: Vec::new(),
            incoming_edges: Vec::new(),
            stub_meta: None,
            internal_ad: OSPF_ADMIN_DISTANCE,
            external_ad: OSPF_ADMIN_DISTANCE,
            suppresses_learned_default: false,
        }
    }
}

/// Pre-resolved ABR Type-3 summary range with interned `prefix_id` for fast relaxation.
#[derive(Debug, Clone, Copy)]
pub(super) struct ResolvedAreaRange {
    pub(super) area_id: u32,
    pub(super) prefix: Ipv4Prefix,
    pub(super) prefix_id: u32,
    pub(super) not_advertise: bool,
    pub(super) cost: Option<u32>,
}

pub(super) const fn ipv4_range_covers(range: Ipv4Prefix, candidate: Ipv4Prefix) -> bool {
    if candidate.prefix_len() < range.prefix_len() {
        return false;
    }
    let len = range.prefix_len();
    if len == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - len);
    (range.addr().to_bits() & mask) == (candidate.addr().to_bits() & mask)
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
        Self::build_with_filters(snapshot, topology, &BTreeSet::new(), &BTreeSet::new(), &[])
    }

    pub(crate) fn build_with_filters(
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
        blocked_links: &BTreeSet<(String, String, String)>,
        obstructed_virtual_links: &BTreeSet<(String, String, String)>,
        sham_links: &[OspfShamLinkSpec],
    ) -> Self {
        let mut nodes: Vec<OspfNodeMeta> = Vec::new();
        let mut node_index: FxHashMap<(String, String), usize> = FxHashMap::default();
        let mut nodes_by_device: FxHashMap<String, Vec<usize>> = FxHashMap::default();
        let mut is_abr_node: Vec<bool> = Vec::new();

        for (device_name, device) in snapshot.devices() {
            for (proc_idx, ospf) in device.neutral.routing.ospf_processes.iter().enumerate() {
                let idx = register_ospf_node(
                    device_name,
                    &ospf.vrf,
                    &mut nodes,
                    &mut node_index,
                    &mut nodes_by_device,
                    &mut is_abr_node,
                );
                let is_abr =
                    populate_ospf_node_process(&device.neutral, proc_idx, ospf, &mut nodes[idx]);
                if is_abr {
                    is_abr_node[idx] = true;
                }
            }
        }

        populate_ospf_adjacencies(
            snapshot,
            topology,
            &node_index,
            &is_abr_node,
            blocked_links,
            &mut nodes,
        );
        synthesize_virtual_link_adjacencies(
            snapshot,
            obstructed_virtual_links,
            &mut is_abr_node,
            &mut nodes,
        );
        inject_sham_link_adjacencies(snapshot, &node_index, &is_abr_node, sham_links, &mut nodes);
        elect_nssa_translators(snapshot, &is_abr_node, &mut nodes);
        detect_ospf_stub_nodes(&is_abr_node, &mut nodes);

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
    nodes.push(OspfNodeMeta::new(device_name, vrf));
    is_abr_node.push(false);
    new_idx
}

pub(super) fn ospf_match_addrs<'a>(
    model: &'a NeutralConfig,
    iface: &'a NeutralInterface,
) -> &'a [Ipv4Prefix] {
    if iface.ipv4_addresses().is_empty() {
        iface
            .unnumbered_donor()
            .and_then(|d| model.interfaces.get(d))
            .filter(|di| di.is_enabled())
            .map_or_else(|| iface.ipv4_addresses(), |di| di.ipv4_addresses())
    } else {
        iface.ipv4_addresses()
    }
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
        if !iface.is_enabled() || iface.bundle_id.is_some() {
            continue;
        }
        if iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf {
            continue;
        }
        let ospf_match_addrs = ospf_match_addrs(model, iface);
        if let Some(area) = ospf.area_for_interface(&iface.name, ospf_match_addrs) {
            active_areas.insert(area);
            let base_cost = effective_ospf_interface_cost(model, ospf, adv, &iface.name);
            let cost = if adv.is_some_and(|a| a.max_metric_router_lsa && a.max_metric_include_stub)
            {
                OSPF_MAX_METRIC_COST
            } else {
                base_cost
            };
            let net_type = effective_network_type(adv, &iface.name);
            let conn_id = next_connected_id;
            next_connected_id = next_connected_id.saturating_add(1);
            for addr in iface.ipv4_addresses() {
                let advertised = if net_type == OspfNetworkType::Loopback && addr.prefix_len() < 32
                {
                    Ipv4Prefix::new(addr.addr(), 32).unwrap_or_else(|_| addr.canonical())
                } else {
                    addr.canonical()
                };
                node.static_routes.push((
                    IpPrefix::V4(advertised),
                    OspfRouteEntry::local(
                        area,
                        OspfRouteKind::IntraArea,
                        cost,
                        false,
                        OspfNextHop::Connected(conn_id),
                    ),
                ));
            }
        }
    }

    let is_abr = active_areas.contains(&0) && active_areas.len() > 1;
    if is_abr {
        seed_abr_default_routes(ospf, adv, &active_areas, &mut node.static_routes);
    }

    apply_ospf_adv_node_flags(ospf, adv, node);

    if let Some(rid) = infer_ospf_router_id_for_process(model, ospf) {
        node.router_id = Some(node.router_id.map_or(rid, |cur| cur.max(rid)));
    }
    node.process_indices.push(proc_idx);
    node.active_areas_per_proc.push(active_areas);
    is_abr
}

fn apply_ospf_adv_node_flags(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    node: &mut OspfNodeMeta,
) {
    let has_redist = ospf.redistribute_connected
        || ospf.redistribute_static
        || adv.is_some_and(|a| {
            a.redistribute_policies.values().any(|p| p.enabled)
                || a.redistribute_eigrp.values().any(|p| p.enabled)
                || a.default_information_originate.is_some()
        });
    if has_redist {
        node.has_dynamic_originations = true;
    }

    if let Some(a) = adv {
        if a.admin_distance.is_some() {
            node.internal_ad = a.effective_internal_ad();
        }
        if a.external_admin_distance.is_some() || a.admin_distance.is_some() {
            node.external_ad = a.effective_external_ad();
        }
        if a.default_information_originate
            .as_ref()
            .is_some_and(|d| d.always)
        {
            node.suppresses_learned_default = true;
        }
        if !a.area_ranges.is_empty() {
            node.area_ranges.extend(a.area_ranges.iter().copied());
            node.area_ranges
                .sort_by_key(|x| Reverse(x.prefix.prefix_len()));
        }
    }
}

const DEFAULT_BUNDLE_MEMBER_BW_KBPS: u64 = 1_000_000;

pub(super) fn effective_ospf_interface_cost(
    model: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    iface_name: &str,
) -> u32 {
    let base_cost = ospf.cost_for_interface(iface_name);
    let Some(&(fallback_cost, threshold_mbps_opt)) =
        adv.and_then(|a| a.ospf_cost_fallback.get(iface_name))
    else {
        return base_cost;
    };

    let mut member_count = 0usize;
    let mut any_member_down = false;
    let mut active_kbps = 0u64;
    for member in model.interfaces.values() {
        if member.bundle_id() == Some(iface_name) {
            member_count += 1;
            if member.is_enabled() {
                let bw = member
                    .eigrp()
                    .and_then(|e| e.bandwidth_kbps)
                    .map_or(DEFAULT_BUNDLE_MEMBER_BW_KBPS, u64::from);
                active_kbps = active_kbps.saturating_add(bw);
            } else {
                any_member_down = true;
            }
        }
    }

    if member_count > 0 {
        let bundle_bw_mbps = active_kbps / 1000;
        let triggers = match threshold_mbps_opt {
            Some(thresh) => bundle_bw_mbps <= thresh,
            None => any_member_down || bundle_bw_mbps == 0,
        };
        if triggers {
            return fallback_cost;
        }
        return base_cost;
    }

    if let Some(iface) = model.interfaces.get(iface_name) {
        if !iface.is_enabled() {
            return fallback_cost;
        }
        if let Some(thresh) = threshold_mbps_opt
            && let Some(bw_kbps) = iface.eigrp().and_then(|e| e.bandwidth_kbps).map(u64::from)
            && (bw_kbps / 1000) <= thresh
        {
            return fallback_cost;
        }
    }
    base_cost
}

/// Resolves the active OSPF BFD timers and optional profile authentication key for `iface`
/// when OSPF BFD is enabled (`#9736`).
#[must_use]
pub fn resolve_ospf_bfd_endpoint<'a>(
    config: &'a NeutralConfig,
    adv: Option<&'a OspfAdvancedConfig>,
    iface: &'a NeutralInterface,
) -> Option<(BfdTimers, Option<&'a str>)> {
    let adv_cfg = adv?;
    let ospf_if_bfd = adv_cfg.bfd_interfaces.get(iface.name.as_str());
    let enabled = ospf_if_bfd.map_or(adv_cfg.bfd_all_interfaces, |b| b.enabled);
    enabled.then(|| crate::isis::resolve_protocol_bfd_endpoint(config, iface, ospf_if_bfd))
}

fn ospf_link_mtu_and_bfd_ok(
    src_dev: &hier_config_ir::DeviceConfig,
    src_adv: Option<&OspfAdvancedConfig>,
    src_if_name: &str,
    dst_dev: &hier_config_ir::DeviceConfig,
    dst_adv: Option<&OspfAdvancedConfig>,
    dst_if_name: &str,
) -> bool {
    let src_model = &src_dev.neutral;
    let dst_model = &dst_dev.neutral;
    let (Some(src_iface), Some(dst_iface)) = (
        src_model.interfaces.get(src_if_name),
        dst_model.interfaces.get(dst_if_name),
    ) else {
        return false;
    };
    let src_mtu = hier_config_ir::effective_mtu(src_dev, src_if_name).mtu;
    let dst_mtu = hier_config_ir::effective_mtu(dst_dev, dst_if_name).mtu;
    let src_ignores_mtu = src_adv.is_some_and(|a| a.ospf_mtu_ignore.contains(src_if_name));
    let dst_ignores_mtu = dst_adv.is_some_and(|a| a.ospf_mtu_ignore.contains(dst_if_name));
    if (dst_mtu > src_mtu && !src_ignores_mtu) || (src_mtu > dst_mtu && !dst_ignores_mtu) {
        return false;
    }

    let src_bfd = resolve_ospf_bfd_endpoint(src_model, src_adv, src_iface);
    let dst_bfd = resolve_ospf_bfd_endpoint(dst_model, dst_adv, dst_iface);
    match (src_bfd, dst_bfd) {
        (None, None) => true,
        (Some((t1, a1)), Some((t2, a2))) => negotiate_bfd_session(
            t1,
            BfdProtocolBinding::Ospf,
            a1,
            t2,
            BfdProtocolBinding::Ospf,
            a2,
        )
        .is_ok(),
        (Some(_), None) | (None, Some(_)) => false,
    }
}

fn populate_ospf_adjacencies(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    node_index: &FxHashMap<(String, String), usize>,
    is_abr_node: &[bool],
    blocked_links: &BTreeSet<(String, String, String)>,
    nodes: &mut [OspfNodeMeta],
) {
    for edge in topology.layer3.edges() {
        if !edge.ip1.is_ipv4() || !edge.ip2.is_ipv4() {
            continue;
        }
        if blocked_links.contains(&(
            edge.node1.node.clone(),
            edge.node1.interface.clone(),
            edge.node2.node.clone(),
        )) || blocked_links.contains(&(
            edge.node2.node.clone(),
            edge.node2.interface.clone(),
            edge.node1.node.clone(),
        )) {
            continue;
        }
        let (Some(src_dev), Some(dst_dev)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let Some((src_proc, src_area, _src_cost)) =
            find_active_ospf_iface(&src_dev.neutral, &edge.vrf, &edge.node1.interface)
        else {
            continue;
        };
        let Some((dst_proc, dst_area, dst_cost)) =
            find_active_ospf_iface(&dst_dev.neutral, &edge.vrf, &edge.node2.interface)
        else {
            continue;
        };
        if src_area != dst_area {
            continue;
        }
        if let (Some(src_rid), Some(dst_rid)) = (
            infer_ospf_router_id_for_process(&src_dev.neutral, src_proc),
            infer_ospf_router_id_for_process(&dst_dev.neutral, dst_proc),
        ) && src_rid == dst_rid
        {
            continue;
        }

        let src_adv = process_advanced(&src_dev.neutral, src_proc);
        let dst_adv = process_advanced(&dst_dev.neutral, dst_proc);

        if !ospf_link_mtu_and_bfd_ok(
            src_dev,
            src_adv,
            &edge.node1.interface,
            dst_dev,
            dst_adv,
            &edge.node2.interface,
        ) {
            continue;
        }
        let src_area_type = effective_area_type(src_proc, src_adv, src_area);
        let dst_area_type = effective_area_type(dst_proc, dst_adv, dst_area);
        // Stub / NSSA area flags must agree across the adjacency (RFC 2328 §10.5).
        if src_area_type.is_stub_family() != dst_area_type.is_stub_family()
            || src_area_type.is_nssa_family() != dst_area_type.is_nssa_family()
        {
            continue;
        }
        // RFC 2328 §10.4: on Broadcast/NBMA segments, two priority-0 (DROTHER) interfaces
        // cannot elect a DR/BDR and do not form a Full adjacency with each other.
        let is_drother = |adv: Option<&OspfAdvancedConfig>, iface: &str| {
            let uses_dr = adv.map_or_else(
                || !is_loopback_interface_name(iface),
                |a| a.uses_dr_election(iface),
            );
            let prio = adv.map_or(DEFAULT_OSPF_PRIORITY, |a| a.effective_priority(iface));
            uses_dr && prio == 0
        };
        if is_drother(src_adv, &edge.node1.interface) && is_drother(dst_adv, &edge.node2.interface)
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
            src_max_metric_summary_lsa: src_adv.and_then(|a| a.max_metric_summary_lsa),
            dst_cost,
            egress_iface: Arc::from(edge.node2.interface.as_str()),
            peer_ip: edge.ip1,
        });
    }
}

fn node_has_virtual_link_to(
    snapshot: &NetworkSnapshot,
    node: &OspfNodeMeta,
    transit_area: u32,
    peer_rid: Ipv4Addr,
) -> bool {
    let Some(dev) = snapshot.devices().get(&node.device_name) else {
        return false;
    };
    node.process_indices.iter().any(|&proc_idx| {
        let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
        let adv = process_advanced(&dev.neutral, ospf);
        effective_area_type(ospf, adv, transit_area) == OspfAreaType::Normal
            && adv.is_some_and(|a| {
                a.virtual_links
                    .iter()
                    .any(|vl| vl.transit_area.id == transit_area && vl.peer_router_id == peer_rid)
            })
    })
}

fn node_max_metric_flags(snapshot: &NetworkSnapshot, node: &OspfNodeMeta) -> (bool, Option<u32>) {
    let Some(dev) = snapshot.devices().get(&node.device_name) else {
        return (false, None);
    };
    let mut router_lsa = false;
    let mut summary_lsa = None;
    for &proc_idx in &node.process_indices {
        let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
        if let Some(a) = process_advanced(&dev.neutral, ospf) {
            router_lsa |= a.max_metric_router_lsa;
            summary_lsa = summary_lsa.or(a.max_metric_summary_lsa);
        }
    }
    (router_lsa, summary_lsa)
}

type TransitFirstHop = (Arc<str>, IpAddr);

fn transit_area_shortest_paths(
    nodes: &[OspfNodeMeta],
    dst_idx: usize,
    src_idx: usize,
    transit_area: u32,
) -> Option<(u32, Vec<TransitFirstHop>)> {
    let n = nodes.len();
    let mut dist = vec![u32::MAX; n];
    let mut first_hops: Vec<Vec<TransitFirstHop>> = vec![Vec::new(); n];
    let mut heap: BinaryHeap<Reverse<(u32, usize)>> = BinaryHeap::new();

    dist[dst_idx] = 0;
    heap.push(Reverse((0, dst_idx)));

    while let Some(Reverse((cost_u, u))) = heap.pop() {
        if cost_u > dist[u] {
            continue;
        }
        if cost_u > dist[src_idx] {
            break;
        }
        for edge in &nodes[u].incoming_edges {
            if edge.dst_area != transit_area {
                continue;
            }
            let v = edge.src_idx;
            let step_cost = if edge.src_max_metric && v != src_idx {
                OSPF_MAX_METRIC_COST
            } else {
                edge.dst_cost
            };
            let cand = cost_u.saturating_add(step_cost);
            if cand > dist[v] {
                continue;
            }
            let incoming_hops: Vec<TransitFirstHop> = if u == dst_idx {
                vec![(Arc::clone(&edge.egress_iface), edge.peer_ip)]
            } else {
                first_hops[u].clone()
            };
            if cand < dist[v] {
                dist[v] = cand;
                first_hops[v] = incoming_hops;
                heap.push(Reverse((cand, v)));
            } else {
                for hop in incoming_hops {
                    if !first_hops[v].contains(&hop) {
                        first_hops[v].push(hop);
                    }
                }
            }
        }
    }

    if dist[src_idx] == u32::MAX || first_hops[src_idx].is_empty() {
        None
    } else {
        Some((dist[src_idx], std::mem::take(&mut first_hops[src_idx])))
    }
}

fn collect_virtual_link_edges_for_node(
    snapshot: &NetworkSnapshot,
    nodes: &[OspfNodeMeta],
    rid_index: &FxHashMap<(String, Ipv4Addr), usize>,
    blocked_vlinks: &BTreeSet<(String, String, String)>,
    dst_idx: usize,
    pending_edges: &mut Vec<(usize, OspfIncomingAdjacency)>,
    backbone_by_vl: &mut [bool],
) {
    let Some(dst_rid) = nodes[dst_idx].router_id else {
        return;
    };
    let Some(dst_dev) = snapshot.devices().get(&nodes[dst_idx].device_name) else {
        return;
    };
    let mut seen_peers: FxHashSet<(u32, usize)> = FxHashSet::default();
    for &proc_idx in &nodes[dst_idx].process_indices {
        let ospf = &dst_dev.neutral.routing.ospf_processes[proc_idx];
        let Some(adv) = process_advanced(&dst_dev.neutral, ospf) else {
            continue;
        };
        for vl in &adv.virtual_links {
            let transit_area = vl.transit_area.id;
            if transit_area == 0
                || effective_area_type(ospf, Some(adv), transit_area) != OspfAreaType::Normal
            {
                continue;
            }
            let Some(&src_idx) = rid_index.get(&(nodes[dst_idx].vrf.clone(), vl.peer_router_id))
            else {
                continue;
            };
            if src_idx == dst_idx
                || !seen_peers.insert((transit_area, src_idx))
                || !node_has_virtual_link_to(snapshot, &nodes[src_idx], transit_area, dst_rid)
                || blocked_vlinks.contains(&(
                    nodes[dst_idx].device_name.clone(),
                    nodes[dst_idx].vrf.clone(),
                    nodes[src_idx].device_name.clone(),
                ))
                || blocked_vlinks.contains(&(
                    nodes[src_idx].device_name.clone(),
                    nodes[src_idx].vrf.clone(),
                    nodes[dst_idx].device_name.clone(),
                ))
            {
                continue;
            }
            let Some((vl_cost, first_hops)) =
                transit_area_shortest_paths(nodes, dst_idx, src_idx, transit_area)
            else {
                continue;
            };
            backbone_by_vl[dst_idx] = true;
            backbone_by_vl[src_idx] = true;
            let (src_max_metric, src_max_metric_summary_lsa) =
                node_max_metric_flags(snapshot, &nodes[src_idx]);
            for (egress_iface, peer_ip) in first_hops {
                pending_edges.push((
                    dst_idx,
                    OspfIncomingAdjacency {
                        src_idx,
                        dst_area: 0,
                        effective_link_area_type: OspfAreaType::Normal,
                        src_is_abr: false,
                        src_max_metric,
                        src_max_metric_summary_lsa,
                        dst_cost: vl_cost,
                        egress_iface,
                        peer_ip,
                    },
                ));
            }
        }
    }
}

fn promote_virtual_link_abrs(
    snapshot: &NetworkSnapshot,
    backbone_by_vl: &[bool],
    is_abr_node: &mut [bool],
    nodes: &mut [OspfNodeMeta],
) {
    for (idx, &attached) in backbone_by_vl.iter().enumerate() {
        if !attached {
            continue;
        }
        let was_abr = is_abr_node[idx];
        let mut became_abr = false;
        let Some(dev) = snapshot.devices().get(&nodes[idx].device_name) else {
            continue;
        };
        let proc_indices = nodes[idx].process_indices.clone();
        for (slot, &proc_idx) in proc_indices.iter().enumerate() {
            nodes[idx].active_areas_per_proc[slot].insert(0);
            if nodes[idx].active_areas_per_proc[slot].len() > 1 {
                became_abr = true;
                if !was_abr {
                    let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
                    let adv = process_advanced(&dev.neutral, ospf);
                    let areas_clone = nodes[idx].active_areas_per_proc[slot].clone();
                    seed_abr_default_routes(ospf, adv, &areas_clone, &mut nodes[idx].static_routes);
                }
            }
        }
        if became_abr {
            is_abr_node[idx] = true;
        }
    }
}

fn synthesize_virtual_link_adjacencies(
    snapshot: &NetworkSnapshot,
    blocked_vlinks: &BTreeSet<(String, String, String)>,
    is_abr_node: &mut [bool],
    nodes: &mut [OspfNodeMeta],
) {
    let mut rid_index: FxHashMap<(String, Ipv4Addr), usize> = FxHashMap::default();
    for (idx, node) in nodes.iter().enumerate() {
        if let Some(rid) = node.router_id {
            rid_index.insert((node.vrf.clone(), rid), idx);
        }
    }

    let mut pending_edges: Vec<(usize, OspfIncomingAdjacency)> = Vec::new();
    let mut backbone_by_vl = vec![false; nodes.len()];

    for dst_idx in 0..nodes.len() {
        collect_virtual_link_edges_for_node(
            snapshot,
            nodes,
            &rid_index,
            blocked_vlinks,
            dst_idx,
            &mut pending_edges,
            &mut backbone_by_vl,
        );
    }

    if pending_edges.is_empty() {
        return;
    }

    promote_virtual_link_abrs(snapshot, &backbone_by_vl, is_abr_node, nodes);

    for (dst_idx, adj) in pending_edges {
        nodes[dst_idx].incoming_edges.push(adj);
    }

    for node in nodes.iter_mut() {
        for edge in &mut node.incoming_edges {
            edge.src_is_abr = is_abr_node[edge.src_idx];
        }
    }
}

fn inject_sham_link_adjacencies(
    snapshot: &NetworkSnapshot,
    node_index: &FxHashMap<(String, String), usize>,
    is_abr_node: &[bool],
    sham_links: &[OspfShamLinkSpec],
    nodes: &mut [OspfNodeMeta],
) {
    for sl in sham_links {
        let Some(&dst_idx) = node_index.get(&(sl.local_node.clone(), sl.vrf.clone())) else {
            continue;
        };
        let Some(&src_idx) = node_index.get(&(sl.remote_node.clone(), sl.vrf.clone())) else {
            continue;
        };
        let (src_max_metric, src_max_metric_summary_lsa) =
            node_max_metric_flags(snapshot, &nodes[src_idx]);
        for areas in &mut nodes[dst_idx].active_areas_per_proc {
            areas.insert(sl.area);
        }
        nodes[dst_idx].incoming_edges.push(OspfIncomingAdjacency {
            src_idx,
            dst_area: sl.area,
            effective_link_area_type: OspfAreaType::Normal,
            src_is_abr: is_abr_node[src_idx],
            src_max_metric,
            src_max_metric_summary_lsa,
            dst_cost: sl.cost.max(1),
            egress_iface: Arc::from(sl.egress_iface.as_str()),
            peer_ip: sl.peer_ip,
        });
    }
}

fn elect_nssa_translators(
    snapshot: &NetworkSnapshot,
    is_abr_node: &[bool],
    nodes: &mut [OspfNodeMeta],
) {
    let mut best_by_vrf_area: FxHashMap<(String, u32), (Option<Ipv4Addr>, usize)> =
        FxHashMap::default();

    for (idx, node) in nodes.iter().enumerate() {
        if !is_abr_node[idx] {
            continue;
        }
        let Some(dev) = snapshot.devices().get(&node.device_name) else {
            continue;
        };
        for (&proc_idx, active_areas) in node
            .process_indices
            .iter()
            .zip(node.active_areas_per_proc.iter())
        {
            let ospf = &dev.neutral.routing.ospf_processes[proc_idx];
            let adv = process_advanced(&dev.neutral, ospf);
            for &area_id in active_areas {
                if area_id == 0 {
                    continue;
                }
                if !effective_area_type(ospf, adv, area_id).is_nssa_family() {
                    continue;
                }
                let key = (node.vrf.clone(), area_id);
                let cand = (node.router_id, idx);
                best_by_vrf_area
                    .entry(key)
                    .and_modify(|cur| {
                        if cand.0 > cur.0
                            || (cand.0 == cur.0
                                && nodes[cand.1].device_name > nodes[cur.1].device_name)
                        {
                            *cur = cand;
                        }
                    })
                    .or_insert(cand);
            }
        }
    }

    for ((_, area_id), (_, elected_idx)) in best_by_vrf_area {
        nodes[elected_idx].nssa_translator_areas.insert(area_id);
    }
}

/// Identifies degree-1 pure OSPF stub nodes that can be virtually projected from
/// their single parent's converged table without allocating a dense `OspfTable`.
pub(super) fn detect_ospf_stub_nodes(is_abr_node: &[bool], nodes: &mut [OspfNodeMeta]) {
    let n = nodes.len();
    // Track outgoing adjacency targets per node:
    // None = no outgoing edges, Some(Some(t)) = all outgoing edges go to t,
    // Some(None) = outgoing edges go to 2+ distinct nodes.
    let mut outgoing_target: Vec<Option<Option<usize>>> = vec![None; n];
    for (dst_idx, node) in nodes.iter().enumerate() {
        for edge in &node.incoming_edges {
            let src = edge.src_idx;
            outgoing_target[src] = match outgoing_target[src] {
                None => Some(Some(dst_idx)),
                Some(Some(existing)) if existing == dst_idx => Some(Some(existing)),
                _ => Some(None),
            };
        }
    }

    let default_prefix = default_ipv4_prefix();
    let mut is_folded = vec![false; n];
    let mut has_folded_child = vec![false; n];

    for u in 0..n {
        if has_folded_child[u] || is_abr_node[u] {
            continue;
        }
        let node = &nodes[u];
        let basic_stub_ok = node.incoming_edges.len() == 1
            && node.area_ranges.is_empty()
            && node.nssa_translator_areas.is_empty()
            && !node.has_dynamic_originations;
        let default_ad_ok = !node.suppresses_learned_default
            && node.internal_ad == OSPF_ADMIN_DISTANCE
            && node.external_ad == OSPF_ADMIN_DISTANCE;
        if !basic_stub_ok || !default_ad_ok {
            continue;
        }
        let edge = &node.incoming_edges[0];
        let p = edge.src_idx;
        if p == u
            || is_folded[p]
            || !nodes[p].area_ranges.is_empty()
            || edge.src_max_metric_summary_lsa.is_some()
        {
            continue;
        }
        let non_transit = match outgoing_target[u] {
            None => true,
            Some(Some(target)) => target == p,
            Some(None) => false,
        };
        if !non_transit {
            continue;
        }
        if node
            .active_areas_per_proc
            .iter()
            .any(|areas| areas.iter().any(|&a| a != edge.dst_area))
        {
            continue;
        }
        if node.static_routes.iter().any(|(pfx, r)| {
            *pfx == default_prefix
                || r.kind != OspfRouteKind::IntraArea
                || r.forwarder_cost != 0
                || !r.locally_originated
                || r.nssa_type7
                || r.area != edge.dst_area
        }) {
            continue;
        }

        let stub_meta = OspfStubProjectionKey {
            parent_idx: p,
            dst_area: edge.dst_area,
            effective_link_area_type: edge.effective_link_area_type,
            src_is_abr: edge.src_is_abr,
            src_max_metric: edge.src_max_metric,
            dst_cost: edge.dst_cost,
        };
        nodes[u].stub_meta = Some(stub_meta);
        is_folded[u] = true;
        has_folded_child[p] = true;
    }
}

pub(super) fn default_ipv4_prefix() -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()))
}

pub(super) fn process_advanced<'a>(
    config: &'a NeutralConfig,
    ospf: &OspfProcess,
) -> Option<&'a OspfAdvancedConfig> {
    config.ospf_advanced_for(&ospf.vrf, &ospf.process_id)
}

pub(super) fn effective_area_type(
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

pub(super) fn effective_network_type(
    adv: Option<&OspfAdvancedConfig>,
    iface_name: &str,
) -> OspfNetworkType {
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

fn find_active_ospf_iface<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(&'a OspfProcess, u32, u32)> {
    let iface = config.interfaces.get(iface_name)?;
    if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    let ospf_match_addrs = ospf_match_addrs(config, iface);
    for ospf in &config.routing.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, ospf_match_addrs) {
            if ospf.is_interface_passive(iface_name) {
                return None;
            }
            let adv = process_advanced(config, ospf);
            let cost = effective_ospf_interface_cost(config, ospf, adv, iface_name);
            return Some((ospf, area, cost));
        }
    }
    None
}
