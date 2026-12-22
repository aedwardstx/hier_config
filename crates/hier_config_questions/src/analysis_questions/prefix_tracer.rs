use super::{
    AnswerRow, AnswerTable, AnswerValue, BTreeSet, BgpNeighbor, BgpProcess, BgpRoute,
    CompactNextHop, DEFAULT_VRF, Dataplane, HashMap, HostEndpoint, IpAddr, IrIpPrefix,
    NeutralConfig, PrefixId, RoutePolicyContext, RouteProtocol, acl_matches_route_prefix,
    answer_columns, answer_row, canonical_prefix, evaluate_policy_chain, format_static_next_hop,
    impl_question_builders, matches_filter_list, prefix_list_matches, route_protocol_name,
};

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

impl_question_builders!(PrefixTracerQuestion {
    set nodes: Vec<String> => with_nodes,
    set vrfs: Vec<String> => with_vrfs,
});

impl PrefixTracerQuestion {
    /// Creates a new [`PrefixTracerQuestion`] for `prefix`.
    pub const fn new(prefix: IrIpPrefix) -> Self {
        Self {
            prefix,
            nodes: Vec::new(),
            vrfs: Vec::new(),
        }
    }

    /// Restricts inspection to the given VRF names.
    /// Executes prefix tracing over `dataplane`, returning an [`AnswerTable`] with
    /// columns `Node`, `VRF`, `Prefix`, `Protocol`, `Next_Hop`, `Decision`, and `Reason`.
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let target = canonical_prefix(self.prefix);
        let target_str = target.to_string();

        let columns = answer_columns! {
            "Node": Str, "VRF": Str, "Prefix": Str, "Protocol": Str, "Next_Hop": Str,
            "Decision": Str, "Reason": Str,
        };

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

fn ip_owners_for<'a>(
    dataplane: &'a Dataplane,
    vrf: Option<&str>,
    ip: IpAddr,
) -> Vec<&'a hier_config_topology::NodeInterface> {
    let ip_owners = &dataplane.topology().ip_owners.owners;
    if let Some(v) = vrf {
        ip_owners
            .get(v)
            .and_then(|m| m.get(&ip))
            .into_iter()
            .flatten()
            .collect()
    } else {
        ip_owners
            .values()
            .filter_map(|m| m.get(&ip))
            .flatten()
            .collect()
    }
}

fn push_tunnel_neighbors<'a, K: Ord + Copy + Default>(
    dataplane: &'a Dataplane,
    vrf_indices: &HashMap<(&str, &str), usize>,
    extract_bits: &impl Fn(IpAddr) -> Option<K>,
    by_node: &mut HashMap<&'a str, Vec<(&'a str, K, usize)>>,
) {
    let snapshot = dataplane.snapshot();
    for edge in &dataplane.topology().tunnel_edges {
        let dst_iface = snapshot
            .device(&edge.node2.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface));
        let dst_vrf = dst_iface.and_then(|i| i.vrf()).unwrap_or(edge.vrf.as_str());
        let Some(&dst_idx) = vrf_indices.get(&(edge.node2.node.as_str(), dst_vrf)) else {
            continue;
        };
        let entry = by_node.entry(edge.node1.node.as_str()).or_default();
        let mut pushed = false;
        if let Some(iface) = dst_iface {
            for ip in iface
                .ipv4_addresses()
                .iter()
                .map(|p| IpAddr::V4(p.addr()))
                .chain(iface.ipv6_addresses().iter().map(|p| IpAddr::V6(p.addr())))
            {
                if let Some(bits) = extract_bits(ip) {
                    entry.push((edge.node1.interface.as_str(), bits, dst_idx));
                    pushed = true;
                }
            }
        }
        if let Some(bits) = extract_bits(edge.destination_ip) {
            entry.push((edge.node1.interface.as_str(), bits, dst_idx));
            pushed = true;
        }
        if !pushed {
            entry.push((edge.node1.interface.as_str(), K::default(), dst_idx));
        }
    }
}

fn push_host_gateway_neighbors<'a, K: Ord + Copy + Default>(
    dataplane: &'a Dataplane,
    vrf_indices: &HashMap<(&str, &str), usize>,
    extract_bits: &impl Fn(IpAddr) -> Option<K>,
    by_node: &mut HashMap<&'a str, Vec<(&'a str, K, usize)>>,
) {
    let snapshot = dataplane.snapshot();
    for (host_name, host) in snapshot.hosts() {
        let host_vrf = host.effective_vrf();
        let host_idx = vrf_indices.get(&(host_name.as_str(), host_vrf)).copied();
        let gateways = host
            .gateway_ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(host.gateway_ipv6.map(IpAddr::V6));
        for gw_ip in gateways {
            let Some(bits) = extract_bits(gw_ip) else {
                continue;
            };
            for owner in ip_owners_for(dataplane, Some(host_vrf), gw_ip) {
                let gw_vrf = snapshot
                    .device(&owner.node)
                    .and_then(|d| d.neutral.interfaces.get(&owner.interface))
                    .and_then(|i| i.vrf())
                    .unwrap_or(DEFAULT_VRF);
                if let Some(&gw_idx) = vrf_indices.get(&(owner.node.as_str(), gw_vrf)) {
                    by_node.entry(host_name.as_str()).or_default().push((
                        host.interface.as_str(),
                        bits,
                        gw_idx,
                    ));
                }
                if let Some(h_idx) = host_idx {
                    let host_ips = host
                        .ipv4_addresses
                        .iter()
                        .map(|p| IpAddr::V4(p.addr()))
                        .chain(host.ipv6_addresses.iter().map(|p| IpAddr::V6(p.addr())));
                    for h_ip in host_ips {
                        if let Some(h_bits) = extract_bits(h_ip) {
                            by_node.entry(owner.node.as_str()).or_default().push((
                                owner.interface.as_str(),
                                h_bits,
                                h_idx,
                            ));
                        }
                    }
                }
            }
        }
    }
}

fn push_overlay_peer_neighbors<'a, K: Ord + Copy + Default>(
    dataplane: &'a Dataplane,
    vrf_indices: &HashMap<(&str, &str), usize>,
    extract_bits: &impl Fn(IpAddr) -> Option<K>,
    by_node: &mut HashMap<&'a str, Vec<(&'a str, K, usize)>>,
) {
    let snapshot = dataplane.snapshot();
    if !dataplane.compact_evpn_tables().devices.is_empty() {
        for (node, evpn_rib) in dataplane.evpn_ribs() {
            let vteps = evpn_rib
                .type5_routes
                .iter()
                .map(|r| r.vtep_ip)
                .chain(evpn_rib.type2_routes.iter().map(|r| r.vtep_ip));
            for vtep in vteps {
                let Some(bits) = extract_bits(vtep) else {
                    continue;
                };
                for owner in ip_owners_for(dataplane, None, vtep) {
                    if owner.node == *node {
                        continue;
                    }
                    let peer_vrf = snapshot
                        .device(&owner.node)
                        .and_then(|d| d.neutral.interfaces.get(&owner.interface))
                        .and_then(|i| i.vrf())
                        .unwrap_or(DEFAULT_VRF);
                    if let Some(&peer_idx) = vrf_indices.get(&(owner.node.as_str(), peer_vrf)) {
                        by_node
                            .entry(node.as_str())
                            .or_default()
                            .push(("", bits, peer_idx));
                    }
                }
            }
        }
    }
    if dataplane.mpls().is_active {
        push_mpls_neighbors(dataplane, vrf_indices, extract_bits, by_node);
    }
    if dataplane.srv6().is_active {
        push_srv6_neighbors(dataplane, vrf_indices, extract_bits, by_node);
    }
}

fn push_mpls_neighbors<'a, K: Ord + Copy + Default>(
    dataplane: &'a Dataplane,
    vrf_indices: &HashMap<(&str, &str), usize>,
    extract_bits: &impl Fn(IpAddr) -> Option<K>,
    by_node: &mut HashMap<&'a str, Vec<(&'a str, K, usize)>>,
) {
    use hier_config_forwarding::mpls::NhlfeAction;

    let snapshot = dataplane.snapshot();
    for (node, lfib) in &dataplane.mpls().lfibs {
        for nh in lfib.entries.values().flat_map(|e| &e.primary) {
            let (egress_iface, next_hop_ip, next_hop_node) = match nh {
                NhlfeAction::Push {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node,
                    ..
                }
                | NhlfeAction::Swap {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node,
                    ..
                }
                | NhlfeAction::SwapAndPush {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node,
                    ..
                }
                | NhlfeAction::PopForward {
                    egress_iface,
                    next_hop_ip,
                    next_hop_node,
                } => (
                    egress_iface.as_str(),
                    *next_hop_ip,
                    next_hop_node.as_deref(),
                ),
                NhlfeAction::PopAndLookup { .. } => continue,
            };
            if let Some(nh_ip) = next_hop_ip
                && let Some(bits) = extract_bits(nh_ip)
            {
                for owner in ip_owners_for(dataplane, None, nh_ip) {
                    let peer_vrf = snapshot
                        .device(&owner.node)
                        .and_then(|d| d.neutral.interfaces.get(&owner.interface))
                        .and_then(|i| i.vrf())
                        .unwrap_or(DEFAULT_VRF);
                    if let Some(&peer_idx) = vrf_indices.get(&(owner.node.as_str(), peer_vrf)) {
                        by_node.entry(node.as_str()).or_default().push((
                            egress_iface,
                            bits,
                            peer_idx,
                        ));
                    }
                }
            } else if let Some(peer_node) = next_hop_node
                && let Some(&peer_idx) = vrf_indices.get(&(peer_node, DEFAULT_VRF))
            {
                by_node.entry(node.as_str()).or_default().push((
                    egress_iface,
                    K::default(),
                    peer_idx,
                ));
            }
        }
    }
}

fn push_srv6_neighbors<'a, K: Ord + Copy + Default>(
    dataplane: &'a Dataplane,
    vrf_indices: &HashMap<(&str, &str), usize>,
    extract_bits: &impl Fn(IpAddr) -> Option<K>,
    by_node: &mut HashMap<&'a str, Vec<(&'a str, K, usize)>>,
) {
    for (node, routes) in &dataplane.srv6().locator_routes {
        for route in routes {
            let bits = extract_bits(IpAddr::V6(route.prefix.addr())).unwrap_or_default();
            if let Some(&peer_idx) = vrf_indices.get(&(route.next_hop_node.as_str(), DEFAULT_VRF)) {
                by_node.entry(node.as_str()).or_default().push((
                    route.egress_iface.as_str(),
                    bits,
                    peer_idx,
                ));
            }
            for nh in &route.next_hops {
                if let Some(&peer_idx) = vrf_indices.get(&(nh.next_hop_node.as_str(), DEFAULT_VRF))
                {
                    by_node.entry(node.as_str()).or_default().push((
                        nh.egress_iface.as_str(),
                        bits,
                        peer_idx,
                    ));
                }
            }
        }
    }
}

pub(super) fn build_l3_neighbors_by_node<'a, K: Ord + Copy + Default>(
    dataplane: &'a Dataplane,
    vrf_indices: &HashMap<(&str, &str), usize>,
    extract_bits: impl Fn(IpAddr) -> Option<K>,
) -> HashMap<&'a str, Vec<(&'a str, K, usize)>> {
    let snapshot = dataplane.snapshot();
    let mut by_node: HashMap<&'a str, Vec<(&'a str, K, usize)>> =
        HashMap::with_capacity(dataplane.fibs().len());

    for edge in dataplane.topology().layer3.edges() {
        let Some(bits) = extract_bits(edge.ip2) else {
            continue;
        };
        let dst_vrf = snapshot
            .device(&edge.node2.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
            .and_then(|i| i.vrf())
            .or_else(|| {
                snapshot
                    .host(&edge.node2.node)
                    .map(HostEndpoint::effective_vrf)
            })
            .unwrap_or(DEFAULT_VRF);
        if let Some(&dst_idx) = vrf_indices.get(&(edge.node2.node.as_str(), dst_vrf)) {
            by_node.entry(edge.node1.node.as_str()).or_default().push((
                edge.node1.interface.as_str(),
                bits,
                dst_idx,
            ));
        }
    }

    push_tunnel_neighbors(dataplane, vrf_indices, &extract_bits, &mut by_node);
    push_host_gateway_neighbors(dataplane, vrf_indices, &extract_bits, &mut by_node);
    push_overlay_peer_neighbors(dataplane, vrf_indices, &extract_bits, &mut by_node);

    for nbrs in by_node.values_mut() {
        nbrs.sort_unstable_by_key(|x| x.1);
    }
    by_node
}

#[allow(clippy::too_many_arguments)]
fn push_prefix_tracer_row(
    rows: &mut Vec<AnswerRow>,
    node: &str,
    vrf: &str,
    prefix: &str,
    protocol: &str,
    next_hop: impl Into<AnswerValue>,
    decision: &str,
    reason: &str,
) {
    rows.push(answer_row! {
        "Node" => node, "VRF" => vrf, "Prefix" => prefix, "Protocol" => protocol,
        "Next_Hop" => next_hop.into(), "Decision" => decision, "Reason" => reason,
    });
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
        push_prefix_tracer_row(
            rows,
            node_name,
            vrf,
            target_str,
            proto,
            bgp_route.next_hop.to_string(),
            "backup",
            "lost_bgp_best_path",
        );
    }
}

fn format_compact_next_hop(
    nh: CompactNextHop,
    ifaces: &[String],
    neighbors: &[IpAddr],
    next_vrfs: &[String],
) -> Option<String> {
    match crate::dsl::decode_compact_next_hop(nh, ifaces, neighbors, next_vrfs) {
        ("connected", _, Some(name), _) => Some(format!("connected:{name}")),
        ("interface_and_ip", Some(addr), Some(name), _) => Some(format!("{addr}@{name}")),
        ("interface", _, Some(name), _) => Some(name.to_owned()),
        ("ip", Some(addr), _, _) => Some(addr.to_string()),
        ("discard", _, _, _) => Some("discard".to_string()),
        ("next_vrf", _, _, Some(name)) => Some(format!("vrf:{name}")),
        _ => None,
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
                            push_prefix_tracer_row(
                                rows,
                                node_name,
                                vrf.as_str(),
                                target_str,
                                route_protocol_name(proto),
                                nh_str,
                                "installed",
                                rib_install_reason(proto),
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
            push_prefix_tracer_row(
                rows,
                node_name,
                vrf,
                target_str,
                "static",
                format_static_next_hop(&sr.next_hop),
                "rejected",
                reason,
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
    let (n_chain, n_single, n_dist, pg_chain, pg_single, pg_dist) = if is_export {
        (
            &neighbor.export_policy_chain,
            &neighbor.export_policy,
            &neighbor.distribute_list_out,
            pg.map(|g| g.export_policy_chain.as_slice()),
            pg.and_then(|g| g.export_policy.as_ref()),
            pg.and_then(|g| g.distribute_list_out.as_ref()),
        )
    } else {
        (
            &neighbor.import_policy_chain,
            &neighbor.import_policy,
            &neighbor.distribute_list_in,
            pg.map(|g| g.import_policy_chain.as_slice()),
            pg.and_then(|g| g.import_policy.as_ref()),
            pg.and_then(|g| g.distribute_list_in.as_ref()),
        )
    };
    let policies = if !n_chain.is_empty() {
        n_chain.clone()
    } else if let Some(gc) = pg_chain
        && !gc.is_empty()
    {
        gc.to_vec()
    } else if let Some(pol) = n_single.as_ref().or(pg_single) {
        vec![pol.clone()]
    } else {
        Vec::new()
    };
    (policies, n_dist.as_ref().or(pg_dist).cloned())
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
            if !neighbor.is_enabled() {
                continue;
            }
            let mut eval_dir = |route: &BgpRoute,
                                policies: &[String],
                                dl: Option<&str>,
                                dir: &str,
                                proto: &str| {
                let mut ctx = bgp_route_to_policy_context(route);
                let (decision, reason) =
                    evaluate_neighbor_policy(model, policies, dl, &mut ctx, dir);
                push_prefix_tracer_row(
                    rows,
                    node_name,
                    bgp.vrf.as_str(),
                    target_str,
                    proto,
                    neighbor.peer_ip.to_string(),
                    decision,
                    &reason,
                );
            };
            if let Some(route) = local_route {
                let (exp_policies, exp_dl) = resolve_neighbor_policies(bgp, neighbor, true);
                eval_dir(
                    route,
                    &exp_policies,
                    exp_dl.as_deref(),
                    "export",
                    "bgp_export",
                );
            }

            let (imp_policies, imp_dl) = resolve_neighbor_policies(bgp, neighbor, false);
            if (!imp_policies.is_empty() || imp_dl.is_some())
                && let Some(peer_route) =
                    find_peer_bgp_route(dataplane, &bgp.vrf, neighbor.peer_ip, target)
            {
                eval_dir(
                    peer_route,
                    &imp_policies,
                    imp_dl.as_deref(),
                    "import",
                    "bgp_import",
                );
            }
        }
    }
}
