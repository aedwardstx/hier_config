use super::{
    ActiveProtocolFlags, Arc, BTreeMap, BTreeSet, BgpAttrCache, BgpNeighbor, BgpOrigin,
    BgpPathAttrs, BgpProcess, BgpRoute, BgpSessionKind, CompactNextHop, CompiledPolicyStore,
    DEFAULT_VRF, ExtCommunityId, FastPolicyResult, FxHashMap, FxHashSet, IpAddr, IpPrefix,
    Ipv4Addr, LOCAL_BGP_WEIGHT, NetworkSnapshot, NeutralConfig, NodeVrfKey, PackedBgpTable,
    PackedBgpTableMap, PackedPolicyCtx, PackedRibMap, PackedVrfRib, PathAttrId, RouteArena,
    RoutePolicyContext, RouteProtocol, SharedBgpAttrsHandle, SwitchportMode, SynthesizedTopology,
    apply_neighbor_policy, bgp_table_get, bgp_table_insert, canonical_prefix,
    collect_effective_neighbors_with_dynamic, effective_bgp_router_id,
    effective_default_local_pref, is_local_active_interface_ip, path_attrs_to_policy_ctx,
    precompute_static_peer_resolution, reconstruct_attrs_communities, resolve_ip_egress_interface,
    route_attrs_suppression_mask,
};

pub(super) fn model_has_custom_rib_policy(model: &NeutralConfig) -> bool {
    !model.routing.static_routes.is_empty()
        && model
            .routing
            .bgp_processes
            .iter()
            .any(|p| p.resolution_import_policy.is_some())
}

pub(super) const fn source_protocol_for_rib_entry(
    proto: RouteProtocol,
) -> (Option<hier_config_ir::RouteSourceProtocol>, bool) {
    crate::rib::route_protocol_source(proto)
}

pub(super) fn record_active_rib_exports_in_bgp_loc(
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    bgp_tables: &mut PackedBgpTableMap,
    route_arena: &mut RouteArena,
) {
    for (dev_name, dev) in snapshot.devices() {
        let model = &dev.neutral;
        for bgp in &model.routing.bgp_processes {
            if !bgp.export_active_rib_routes {
                continue;
            }
            let eff_nbrs: Vec<BgpNeighbor> = bgp
                .neighbors
                .values()
                .map(|n| bgp.effective_neighbor(n))
                .filter(|n| {
                    n.is_enabled()
                        && (n.export_policy.is_some() || !n.export_policy_chain.is_empty())
                })
                .collect();
            let mut export_chains: Vec<(Option<&str>, &[String])> = eff_nbrs
                .iter()
                .map(|n| (n.export_policy.as_deref(), n.export_policy_chain.as_slice()))
                .collect();
            if export_chains.is_empty() {
                for pg in bgp.peer_groups.values() {
                    if pg.export_policy.is_some() || !pg.export_policy_chain.is_empty() {
                        export_chains.push((
                            pg.export_policy.as_deref(),
                            pg.export_policy_chain.as_slice(),
                        ));
                    }
                }
            }
            if export_chains.is_empty() {
                continue;
            }
            let Some(packed_rib) = packed_ribs.get(dev_name).and_then(|m| m.get(&bgp.vrf)) else {
                continue;
            };
            record_bgp_process_active_rib_exports(
                dev_name,
                model,
                bgp,
                &export_chains,
                packed_rib,
                bgp_tables,
                route_arena,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn first_active_nh_iface<'a>(
    nhs: &[CompactNextHop],
    packed_rib: &'a PackedVrfRib,
) -> Option<&'a str> {
    nhs.iter().find_map(|nh| match *nh {
        CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => packed_rib
            .ifaces()
            .get(usize::from(iface.0))
            .map(String::as_str),
        _ => None,
    })
}

pub(super) fn record_bgp_process_active_rib_exports(
    dev_name: &str,
    model: &NeutralConfig,
    bgp: &BgpProcess,
    export_chains: &[(Option<&str>, &[String])],
    packed_rib: &PackedVrfRib,
    bgp_tables: &mut PackedBgpTableMap,
    route_arena: &mut RouteArena,
) {
    let mut loc_map = bgp_table_get(bgp_tables, dev_name, &bgp.vrf)
        .map_or_else(BTreeMap::new, |t| t.to_bgp_loc_rib(route_arena));
    let router_id = effective_bgp_router_id(model, bgp);
    let self_ip = IpAddr::V4(router_id);
    let default_lp = effective_default_local_pref(bgp);
    let mut changed = false;

    for entry in packed_rib.iter() {
        if matches!(
            entry.protocol(),
            RouteProtocol::Ebgp | RouteProtocol::Ibgp | RouteProtocol::EvpnType5
        ) {
            continue;
        }
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        if !nhs.iter().any(|nh| !matches!(nh, CompactNextHop::Discard)) {
            continue;
        }
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        if loc_map.contains_key(&prefix) {
            continue;
        }
        let (metric, tag) = packed_rib.decode_metric_tag(*entry);
        let nh_iface = first_active_nh_iface(nhs, packed_rib);
        let (source_protocol, is_external_route) = source_protocol_for_rib_entry(entry.protocol());
        let (st_as, st_c1, st_c2) = if entry.protocol() == RouteProtocol::Static {
            find_static_route_attrs(model, &bgp.vrf, prefix)
        } else {
            (&[][..], None, None)
        };
        for &(pol_opt, chain) in export_chains {
            let mut ctx = RoutePolicyContext {
                local_preference: default_lp,
                metric,
                as_path: st_as.to_vec(),
                origin: Some(if entry.protocol() == RouteProtocol::Connected {
                    BgpOrigin::Igp
                } else {
                    BgpOrigin::Incomplete
                }),
                tag,
                color: st_c1,
                color2: st_c2,
                source_vrf: Some(bgp.vrf.clone()),
                protocol: Some(rib_protocol_policy_name(entry.protocol())),
                source_protocol,
                is_external_route,
                ..RoutePolicyContext::new(prefix)
            };
            if apply_neighbor_policy(model, pol_opt, chain, &mut ctx, nh_iface) {
                loc_map.insert(
                    prefix,
                    BgpRoute {
                        prefix,
                        next_hop: ctx.next_hop.unwrap_or(self_ip),
                        is_ebgp: false,
                        weight: ctx.weight.unwrap_or(LOCAL_BGP_WEIGHT),
                        local_preference: ctx.local_preference,
                        as_path: ctx.as_path,
                        confed_as_path: Vec::new(),
                        origin: ctx.origin.unwrap_or(BgpOrigin::Incomplete),
                        med: ctx.metric,
                        communities: ctx.communities,
                        tag: ctx.tag,
                        aggregator: None,
                        color: ctx.color,
                        color2: ctx.color2,
                        origin_router_id: router_id,
                        peer_ip: self_ip,
                        locally_originated: true,
                    },
                );
                changed = true;
                break;
            }
        }
    }
    if changed {
        let packed_loc = PackedBgpTable::from_bgp_loc_rib(&loc_map, route_arena);
        bgp_table_insert(
            bgp_tables,
            dev_name.to_string(),
            bgp.vrf.clone(),
            packed_loc,
        );
    }
}

/// Maps `ip` -> list of `(vrf, device_name)` owners for O(1) same-VRF and cross-VRF lookup.
pub(super) type IpOwnerIndex = FxHashMap<IpAddr, Vec<(String, String)>>;

pub(super) fn build_ip_owner_index(snapshot: &NetworkSnapshot) -> IpOwnerIndex {
    let mut index: IpOwnerIndex = FxHashMap::default();
    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled()
                || iface.bundle_id.is_some()
                || (iface.ipv4_addresses().is_empty() && iface.ipv6_addresses().is_empty())
            {
                continue;
            }
            if matches!(
                iface.switchport_mode(),
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            for p in iface.ipv4_addresses() {
                index
                    .entry(IpAddr::V4(p.addr()))
                    .or_default()
                    .push((vrf.clone(), device_name.clone()));
            }
            for p in iface.ipv6_addresses() {
                index
                    .entry(IpAddr::V6(p.addr()))
                    .or_default()
                    .push((vrf.clone(), device_name.clone()));
            }
        }
        for bgp in &device.neutral.routing.bgp_processes {
            for ifname in bgp.interface_neighbors.keys() {
                if let Some(iface) = device.neutral.interfaces.get(ifname)
                    && iface.is_enabled()
                {
                    let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
                    let ll = IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
                        device_name,
                        &iface.name,
                    ));
                    let owners = index.entry(ll).or_default();
                    let pair = (vrf, device_name.clone());
                    if !owners.contains(&pair) {
                        owners.push(pair);
                    }
                }
            }
        }
    }
    index
}

/// Maps `(ip1, ip2)` -> list of VRFs with a direct Layer 3 adjacency (zero allocation lookup).
pub(super) type DirectL3Pairs = FxHashMap<(IpAddr, IpAddr), Vec<String>>;

pub(super) fn build_direct_l3_pairs(topology: &SynthesizedTopology) -> DirectL3Pairs {
    let mut pairs: DirectL3Pairs = FxHashMap::default();
    for edge in topology.layer3.edges() {
        let vrfs = pairs.entry((edge.ip1, edge.ip2)).or_default();
        if !vrfs.contains(&edge.vrf) {
            vrfs.push(edge.vrf.clone());
        }
    }
    pairs
}

#[derive(Clone, Copy)]
pub(super) struct CachedBgpNhLpm {
    pub(super) matched_prefix: IpPrefix,
    pub(super) all_direct: bool,
    pub(super) cost: Option<u32>,
}

#[derive(Default)]
pub(super) struct BgpNhResolutionCache {
    pub(super) igp_cost: FxHashMap<IpAddr, Option<u32>>,
    pub(super) lpm: FxHashMap<IpAddr, Option<CachedBgpNhLpm>>,
    pub(super) local_active_ip: FxHashMap<IpAddr, bool>,
    pub(super) egress_iface: FxHashMap<IpAddr, Option<String>>,
}

impl BgpNhResolutionCache {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn clear(&mut self) {
        self.igp_cost.clear();
        self.lpm.clear();
        self.local_active_ip.clear();
        self.egress_iface.clear();
    }

    pub(super) fn is_local_active_ip(
        &mut self,
        config: &NeutralConfig,
        vrf: &str,
        ip: IpAddr,
    ) -> bool {
        *self
            .local_active_ip
            .entry(ip)
            .or_insert_with(|| is_local_active_interface_ip(config, vrf, ip))
    }

    pub(super) fn resolve_egress_iface(
        &mut self,
        local_rib: Option<&PackedVrfRib>,
        route_arena: &RouteArena,
        ip: IpAddr,
    ) -> Option<&str> {
        self.egress_iface
            .entry(ip)
            .or_insert_with(|| {
                local_rib
                    .and_then(|rib| resolve_ip_egress_interface(rib, route_arena, ip))
                    .map(str::to_owned)
            })
            .as_deref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PeerExportCacheKey {
    pub(super) node: String,
    pub(super) vrf: String,
    pub(super) export_policy: Option<String>,
    pub(super) export_policy_chain: Vec<String>,
}

pub(super) struct SharedExportSpec {
    pub(super) key: PeerExportCacheKey,
    pub(super) consumer_procs: Vec<usize>,
}

pub(super) struct CachedExportEntry {
    pub(super) prefix: IpPrefix,
    pub(super) exported_attrs: SharedBgpAttrsHandle,
    pub(super) local_preference: u32,
    pub(super) med: u32,
    pub(super) origin: BgpOrigin,
    pub(super) tag: Option<u32>,
    pub(super) next_hop_override: Option<IpAddr>,
    pub(super) next_hop_self: bool,
    pub(super) route_peer_ip: IpAddr,
    pub(super) route_origin_router_id: Ipv4Addr,
    pub(super) route_next_hop: IpAddr,
    pub(super) is_ebgp_orig: bool,
    pub(super) locally_originated_orig: bool,
    pub(super) orig_community_suppression: u8,
}

pub(super) struct CachedPolicyExport {
    pub(super) export_policy: Option<String>,
    pub(super) export_policy_chain: Vec<String>,
    pub(super) entries: Vec<CachedExportEntry>,
}

#[derive(Default)]
pub(super) struct PeerExportCache {
    pub(super) by_node_vrf: FxHashMap<NodeVrfKey, Vec<CachedPolicyExport>>,
}

impl PeerExportCache {
    pub(super) fn get(
        &self,
        node: &str,
        vrf: &str,
        export_policy: Option<&str>,
        export_policy_chain: &[String],
    ) -> Option<&[CachedExportEntry]> {
        if self.by_node_vrf.is_empty() {
            return None;
        }
        let list = self.by_node_vrf.get(&(node.to_string(), vrf.to_string()))?;
        list.iter()
            .find(|item| {
                item.export_policy.as_deref() == export_policy
                    && item.export_policy_chain.as_slice() == export_policy_chain
            })
            .map(|item| item.entries.as_slice())
    }
}

pub(super) fn neighbor_policy_is_prefix_independent(
    model: &NeutralConfig,
    single_policy: Option<&str>,
    policy_chain: &[String],
) -> bool {
    let is_indep = |name: &str| {
        model
            .policy
            .route_policies
            .get(name)
            .is_none_or(|rp| rp.is_prefix_independent())
    };
    if !policy_chain.is_empty() {
        policy_chain.iter().all(|name| is_indep(name))
    } else if let Some(name) = single_policy {
        is_indep(name)
    } else {
        true
    }
}

#[derive(Clone)]
pub(super) struct MemoizedExportOutcome {
    pub(super) exported_attrs: SharedBgpAttrsHandle,
    pub(super) local_preference: u32,
    pub(super) med: u32,
    pub(super) origin: BgpOrigin,
    pub(super) tag: Option<u32>,
    pub(super) next_hop_override: Option<IpAddr>,
    pub(super) next_hop_self: bool,
    pub(super) orig_community_suppression: u8,
}

pub(super) fn compute_satisfied_route_conditions(
    node: &str,
    model: &NeutralConfig,
    packed_ribs: &PackedRibMap,
    prev_bgp: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> Arc<BTreeSet<String>> {
    crate::vrf_leak::compute_satisfied_conditions_with(model, |eff_vrf, canon| {
        packed_ribs
            .get(node)
            .and_then(|m| m.get(eff_vrf))
            .is_some_and(|rib| !rib.lookup_prefix(canon, route_arena).is_empty())
            || bgp_table_get(prev_bgp, node, eff_vrf)
                .is_some_and(|tbl| !tbl.lookup_prefix(canon, route_arena).is_empty())
    })
}

pub(super) fn bgp_route_export_protocol(
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    peer_bgp: Option<&BgpProcess>,
) -> &'static str {
    if route_attrs.locally_originated
        && let Some(bgp) = peer_bgp
        && bgp.export_active_rib_routes
        && bgp
            .aggregates
            .iter()
            .any(|a| canonical_prefix(a.prefix) == prefix)
    {
        "aggregate"
    } else {
        "bgp"
    }
}

pub(super) const fn rib_protocol_policy_name(proto: RouteProtocol) -> &'static str {
    crate::rib::rib_protocol_name(proto)
}

pub(super) fn find_static_route_attrs<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    prefix: IpPrefix,
) -> (&'a [u32], Option<u32>, Option<u32>) {
    config
        .routing
        .static_routes
        .iter()
        .filter(|sr| sr.vrf == vrf && canonical_prefix(sr.prefix) == prefix)
        .min_by_key(|sr| sr.admin_distance.unwrap_or(1))
        .map_or((&[], None, None), |sr| {
            (sr.as_path.as_slice(), sr.color, sr.color2)
        })
}

pub(super) fn compute_peer_export_entries(
    key: &PeerExportCacheKey,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    prev_bgp: &PackedBgpTableMap,
    route_arena: &RouteArena,
    compiled_policies: &CompiledPolicyStore,
) -> Option<Vec<CachedExportEntry>> {
    let peer_dev = snapshot.devices().get(&key.node)?;
    let peer_model = &peer_dev.neutral;
    let peer_table = bgp_table_get(prev_bgp, &key.node, &key.vrf)?;
    if peer_table.is_empty() {
        return None;
    }
    let peer_bgp = peer_model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == key.vrf);
    let peer_conditions = compute_satisfied_route_conditions(
        &key.node,
        peer_model,
        packed_ribs,
        prev_bgp,
        route_arena,
    );
    let prefix_indep = neighbor_policy_is_prefix_independent(
        peer_model,
        key.export_policy.as_deref(),
        &key.export_policy_chain,
    );
    let mut local_attr_cache = BgpAttrCache::new();
    let mut attr_memo: FxHashMap<PathAttrId, Option<MemoizedExportOutcome>> = FxHashMap::default();
    let mut out = Vec::with_capacity(peer_table.len());
    for &entry in peer_table.iter() {
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let Some(route_attrs) = route_arena.path_attrs.get(entry.attr) else {
            continue;
        };
        let Some((route_peer_ip, route_origin_router_id)) = peer_table.peer_for(entry) else {
            continue;
        };
        let Some(route_next_hop) = peer_table.next_hop_for(entry) else {
            continue;
        };

        let mut eval = || {
            evaluate_single_peer_export_policy(
                peer_model,
                peer_bgp,
                &peer_conditions,
                key,
                prefix,
                route_attrs,
                route_arena,
                compiled_policies,
                &mut local_attr_cache,
            )
        };
        let outcome = if prefix_indep {
            attr_memo.entry(entry.attr).or_insert_with(eval).clone()
        } else {
            eval()
        };

        let Some(res) = outcome else {
            continue;
        };
        out.push(CachedExportEntry {
            prefix,
            exported_attrs: res.exported_attrs,
            local_preference: res.local_preference,
            med: res.med,
            origin: res.origin,
            tag: res.tag,
            next_hop_override: res.next_hop_override,
            next_hop_self: res.next_hop_self,
            route_peer_ip,
            route_origin_router_id,
            route_next_hop,
            is_ebgp_orig: route_attrs.is_ebgp,
            locally_originated_orig: route_attrs.locally_originated,
            orig_community_suppression: res.orig_community_suppression,
        });
    }
    Some(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_single_peer_export_policy(
    peer_model: &NeutralConfig,
    peer_bgp: Option<&BgpProcess>,
    peer_conditions: &Arc<BTreeSet<String>>,
    key: &PeerExportCacheKey,
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
    compiled_policies: &CompiledPolicyStore,
    local_attr_cache: &mut BgpAttrCache,
) -> Option<MemoizedExportOutcome> {
    let orig_community_suppression = route_attrs_suppression_mask(route_attrs, route_arena);
    let protocol = bgp_route_export_protocol(prefix, route_attrs, peer_bgp);

    // Zero-unpack u64 fast path via CompiledPolicyStore.
    let mut fast_ctx = PackedPolicyCtx::from_path_attrs(
        prefix,
        route_attrs,
        None,
        &key.vrf,
        peer_conditions,
        protocol,
    );
    match compiled_policies.eval_neighbor_policy(
        peer_model,
        key.export_policy.as_deref(),
        &key.export_policy_chain,
        &mut fast_ctx,
        None,
        route_arena,
    ) {
        FastPolicyResult::Deny => return None,
        FastPolicyResult::Permit => {
            let comm_arc: Arc<[u64]> = if fast_ctx.communities.is_empty() {
                Arc::clone(&local_attr_cache.empty_communities)
            } else {
                Arc::from(fast_ctx.communities.into_owned().into_boxed_slice())
            };
            let ext_arc: Arc<[ExtCommunityId]> = if fast_ctx.ext_communities.is_empty() {
                Arc::clone(&local_attr_cache.empty_ext_communities)
            } else {
                Arc::from(fast_ctx.ext_communities.into_owned().into_boxed_slice())
            };
            let extra_arc = Arc::clone(&local_attr_cache.empty_extra_ext);
            let exported_attrs = local_attr_cache.intern_packed(
                fast_ctx.as_path.into_owned(),
                route_attrs.confed_as_path.to_vec(),
                comm_arc,
                ext_arc,
                extra_arc,
                route_attrs.aggregator,
                fast_ctx.color,
                fast_ctx.color2,
            );
            return Some(MemoizedExportOutcome {
                exported_attrs,
                local_preference: fast_ctx.local_preference,
                med: fast_ctx.metric,
                origin: fast_ctx.origin.unwrap_or(route_attrs.origin),
                tag: fast_ctx.tag,
                next_hop_override: fast_ctx.next_hop,
                next_hop_self: fast_ctx.next_hop_self,
                orig_community_suppression,
            });
        }
        FastPolicyResult::Fallback => {}
    }

    let orig_communities = reconstruct_attrs_communities(route_attrs, route_arena);
    let mut ctx = path_attrs_to_policy_ctx(
        prefix,
        route_attrs,
        orig_communities,
        None,
        &key.vrf,
        peer_conditions,
        protocol,
    );
    if !apply_neighbor_policy(
        peer_model,
        key.export_policy.as_deref(),
        &key.export_policy_chain,
        &mut ctx,
        None,
    ) {
        return None;
    }
    let exported_attrs = local_attr_cache.intern_owned_full(
        ctx.as_path,
        route_attrs.confed_as_path.to_vec(),
        ctx.communities,
        route_attrs.aggregator,
        ctx.color,
        ctx.color2,
    );
    Some(MemoizedExportOutcome {
        exported_attrs,
        local_preference: ctx.local_preference,
        med: ctx.metric,
        origin: ctx.origin.unwrap_or(route_attrs.origin),
        tag: ctx.tag,
        next_hop_override: ctx.next_hop,
        next_hop_self: ctx.next_hop_self,
        orig_community_suppression,
    })
}

pub(super) fn build_peer_export_cache(
    active_keys: &[&PeerExportCacheKey],
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    prev_bgp: &PackedBgpTableMap,
    route_arena: &RouteArena,
    compiled_policies: &CompiledPolicyStore,
) -> PeerExportCache {
    if active_keys.is_empty() {
        return PeerExportCache::default();
    }
    let workers = if active_keys.len() >= 4 {
        crate::parallel_worker_count(active_keys.len())
    } else {
        1
    };
    let computed = crate::parallel_chunk_flat_map(active_keys, workers, |chunk| {
        chunk
            .iter()
            .filter_map(|key| {
                compute_peer_export_entries(
                    key,
                    snapshot,
                    packed_ribs,
                    prev_bgp,
                    route_arena,
                    compiled_policies,
                )
                .map(|entries| ((*key).clone(), entries))
            })
            .collect()
    });
    let mut by_node_vrf: FxHashMap<NodeVrfKey, Vec<CachedPolicyExport>> = FxHashMap::default();
    for (key, entries) in computed {
        by_node_vrf
            .entry((key.node, key.vrf))
            .or_default()
            .push(CachedPolicyExport {
                export_policy: key.export_policy,
                export_policy_chain: key.export_policy_chain,
                entries,
            });
    }
    PeerExportCache { by_node_vrf }
}

pub(super) struct PrecomputedPeerMatch {
    pub(super) local_ip: IpAddr,
    pub(super) peer_node: String,
    pub(super) peer_vrf: String,
    pub(super) peer_session_vrf: String,
    pub(super) peer_proc_idx: usize,
    pub(super) peer_nbr: BgpNeighbor,
    pub(super) peer_router_id: Ipv4Addr,
    pub(super) session_kind: BgpSessionKind,
    pub(super) local_as_seen: u32,
    pub(super) peer_as_seen: u32,
    pub(super) cross_vrf_direct: bool,
}

pub(super) enum StaticPeerResolution {
    Dynamic,
    NoPeer,
    Matched(Box<PrecomputedPeerMatch>),
}

pub(super) struct PrecomputedBgpNeighbor {
    pub(super) nbr: BgpNeighbor,
    pub(super) static_peer: StaticPeerResolution,
}

#[allow(clippy::struct_excessive_bools)]
pub(super) struct PrecomputedBgpProcess {
    pub(super) device_name: String,
    pub(super) proc_idx: usize,
    pub(super) router_id: Ipv4Addr,
    pub(super) effective_neighbors: Vec<PrecomputedBgpNeighbor>,
    /// `true` only when Add-Path send is enabled on this BGP process, so peer
    /// advertisements require `bgp_all_overrides` during convergence.
    pub(super) needs_all_overrides: bool,
    /// `true` when this device is a degree-1 BGP stub that cannot feed newly-learned
    /// BGP routes back to its single peer after iteration 1 local origination.
    pub(super) is_pure_stub: bool,
    /// `true` when a BGP-only update to this device's own RIB could change its BGP
    /// next-hop resolution or origination (iBGP, eBGP multihop, import policy setting
    /// next-hop, or VRF leaking / tracked static routes).
    pub(super) bgp_rib_self_sensitive: bool,
    /// `true` when this `is_pure_stub` process can never alter what its single peer
    /// accepts after iteration 1 local origination (peer has `allowas_in == 0`,
    /// no import policy can override local `weight >= LOCAL_BGP_WEIGHT`).
    pub(super) is_silent_stub_after_iter1: bool,
}

pub(super) struct BgpPrecomputedContext {
    pub(super) ip_owner_index: IpOwnerIndex,
    pub(super) direct_l3_pairs: DirectL3Pairs,
    pub(super) compiled_policies: CompiledPolicyStore,
    pub(super) processes: Vec<PrecomputedBgpProcess>,
    pub(super) peer_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>>,
    pub(super) rib_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>>,
    pub(super) shared_export_specs: Vec<SharedExportSpec>,
    pub(super) has_external_announcements: bool,
    pub(super) tie_break_seed: Option<u64>,
}

pub(super) fn any_policy_stmt(
    model: &NeutralConfig,
    single: Option<&str>,
    chain: &[String],
    pred: impl Fn(&hier_config_ir::RoutePolicyStatement) -> bool,
) -> bool {
    single
        .into_iter()
        .chain(chain.iter().map(String::as_str))
        .any(|p| {
            model
                .policy
                .route_policies
                .get(p)
                .is_some_and(|rp| rp.statements.iter().any(&pred))
        })
}

impl BgpPrecomputedContext {
    #[cfg(test)]
    pub(super) fn build(
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
        flags: &ActiveProtocolFlags<'_>,
    ) -> Self {
        Self::build_with_filters(snapshot, topology, flags, &BTreeSet::new())
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn build_with_filters(
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
        flags: &ActiveProtocolFlags<'_>,
        blocked_bgp_sessions: &BTreeSet<(String, String, IpAddr)>,
    ) -> Self {
        let ip_owner_index = build_ip_owner_index(snapshot);
        let direct_l3_pairs = build_direct_l3_pairs(topology);
        let compiled_policies = CompiledPolicyStore::from_snapshot(snapshot);
        let has_external_announcements = !snapshot.external_bgp_announcements().is_empty();
        let ext_ann_targets: FxHashSet<(&str, &str)> = snapshot
            .external_bgp_announcements()
            .iter()
            .map(|ann| (ann.dst_node.as_str(), ann.dst_vrf.as_str()))
            .collect();
        let mut processes = Vec::new();
        let mut peer_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>> = FxHashMap::default();
        let mut rib_dependents_by_key: FxHashMap<NodeVrfKey, Vec<usize>> = FxHashMap::default();
        let mut node_procs: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
        for (device_name, device) in snapshot.devices() {
            let model = &device.neutral;
            let has_other_igp = !model.routing.isis_processes.is_empty()
                || !model.routing.eigrp_processes.is_empty()
                || !model.routing.rip_processes.is_empty()
                || !model.routing.ospfv3_processes.is_empty();
            let has_dynamic_features = flags.evpn_devices.contains(device_name.as_str())
                || flags.leaking_devices.contains(device_name.as_str())
                || flags.tracked_route_devices.contains(device_name.as_str())
                || flags.ospf_dynamic_devices.contains(device_name.as_str());
            let device_has_other_dynamic = has_other_igp || has_dynamic_features;
            let device_leak_or_track = flags.leaking_devices.contains(device_name.as_str())
                || flags.tracked_route_devices.contains(device_name.as_str());
            for (proc_idx, bgp) in model.routing.bgp_processes.iter().enumerate() {
                let router_id = effective_bgp_router_id(model, bgp);
                let mut effective_neighbors =
                    collect_effective_neighbors_with_dynamic(device_name, model, bgp, snapshot);
                if !blocked_bgp_sessions.is_empty() {
                    effective_neighbors.retain(|nbr| {
                        !blocked_bgp_sessions.contains(&(
                            device_name.clone(),
                            bgp.vrf.clone(),
                            nbr.peer_ip,
                        ))
                    });
                }
                let idx = processes.len();
                node_procs
                    .entry(device_name.as_str())
                    .or_default()
                    .push(idx);
                let self_key = (device_name.clone(), bgp.vrf.clone());
                rib_dependents_by_key.entry(self_key).or_default().push(idx);
                let mut enabled_nbr_count = 0usize;
                let mut single_nbr: Option<&BgpNeighbor> = None;
                let mut bgp_rib_self_sensitive =
                    device_leak_or_track || !model.policy.route_conditions.is_empty();
                for cond in model.policy.route_conditions.values() {
                    let cond_vrf = if cond.vrf == "master" {
                        DEFAULT_VRF
                    } else {
                        cond.vrf.as_str()
                    };
                    let cond_key = (device_name.clone(), cond_vrf.to_string());
                    rib_dependents_by_key
                        .entry(cond_key.clone())
                        .or_default()
                        .push(idx);
                    peer_dependents_by_key
                        .entry(cond_key)
                        .or_default()
                        .push(idx);
                }
                for nbr in &effective_neighbors {
                    if !nbr.is_enabled() || nbr.remote_as.is_none() {
                        continue;
                    }
                    enabled_nbr_count += 1;
                    single_nbr = Some(nbr);
                    if !bgp_rib_self_sensitive
                        && (nbr.remote_as == Some(bgp.local_as)
                            || nbr.ebgp_multihop.is_some_and(|h| h > 1)
                            || any_policy_stmt(
                                model,
                                nbr.import_policy.as_deref(),
                                &nbr.import_policy_chain,
                                |s| s.set_next_hop.is_some() || !s.match_conditions.is_empty(),
                            ))
                    {
                        bgp_rib_self_sensitive = true;
                    }
                    if let Some(owners) = ip_owner_index.get(&nbr.peer_ip) {
                        for (cand_vrf, cand_node) in owners {
                            if cand_node != device_name {
                                let cand_key = (cand_node.clone(), cand_vrf.clone());
                                peer_dependents_by_key
                                    .entry(cand_key.clone())
                                    .or_default()
                                    .push(idx);
                                if snapshot.devices().get(cand_node).is_some_and(|peer_dev| {
                                    peer_dev.neutral.routing.bgp_processes.iter().any(|pb| {
                                        &pb.vrf == cand_vrf && pb.export_active_rib_routes
                                    })
                                }) {
                                    rib_dependents_by_key.entry(cand_key).or_default().push(idx);
                                }
                            }
                        }
                    }
                }
                let needs_all_overrides = effective_neighbors
                    .iter()
                    .any(|n| n.add_path_send || n.advertise_external)
                    || bgp
                        .neighbors
                        .values()
                        .any(|n| n.add_path_send || n.advertise_external)
                    || bgp.peer_groups.values().any(|g| g.add_path_send);
                let proc_has_ext_ann =
                    ext_ann_targets.contains(&(device_name.as_str(), bgp.vrf.as_str()));
                let stub_env_ok = !proc_has_ext_ann
                    && !needs_all_overrides
                    && !device_has_other_dynamic
                    && model.routing.bgp_processes.len() == 1
                    && enabled_nbr_count == 1;
                let stub_bgp_basic = bgp.aggregates.is_empty()
                    && !bgp.redistribute_ospf
                    && !bgp.redistribute_rip
                    && !bgp.redistribute_eigrp
                    && !bgp.redistribute_isis
                    && !bgp
                        .ipv6_unicast
                        .as_ref()
                        .is_some_and(|v6| v6.redistribute_isis)
                    && bgp.maxas_limit.is_none();
                let stub_bgp_export_flags = !bgp.export_active_rib_routes
                    && !bgp.aggregate_from_main_rib
                    && !bgp.network_import_check_disabled
                    && !bgp.auto_summary;
                let stub_bgp_export = stub_bgp_export_flags
                    && bgp.interface_neighbors.is_empty()
                    && bgp.conditional_injections.is_empty()
                    && bgp.resolution_import_policy.is_none();
                let stub_bgp_defaults = bgp.default_local_weight.is_none()
                    && bgp.default_aggregate_origin.is_none()
                    && bgp.network_policies.is_empty()
                    && model.policy.route_conditions.is_empty();
                let stub_bgp_ok = stub_bgp_basic && stub_bgp_export && stub_bgp_defaults;
                let is_pure_stub = stub_env_ok
                    && stub_bgp_ok
                    && single_nbr.is_some_and(|n| {
                        let no_as_rewrites = !n.remove_private_as
                            && !n.remove_private_as_all
                            && !n.remove_private_as_replace_as
                            && !n.as_override
                            && n.local_as.is_none();
                        let no_extra_features = !n.extended_nexthop
                            && !n.suppress_peer_as_on_export
                            && n.conditional_advertisements.is_empty();
                        no_as_rewrites
                            && no_extra_features
                            && !n.default_originate
                            && !n.route_reflector_client
                            && n.filter_list_in.is_none()
                            && n.filter_list_out.is_none()
                            && n.allowas_in.unwrap_or(0) == 0
                    });
                let is_silent_stub_after_iter1 = is_pure_stub
                    && single_nbr.is_some_and(|n| {
                        if n.weight.is_some_and(|w| w >= LOCAL_BGP_WEIGHT) {
                            return false;
                        }
                        if any_policy_stmt(
                            model,
                            n.import_policy.as_deref(),
                            &n.import_policy_chain,
                            |s| s.set_weight.is_some_and(|w| w >= LOCAL_BGP_WEIGHT),
                        ) {
                            return false;
                        }
                        ip_owner_index.get(&n.peer_ip).is_some_and(|owners| {
                            owners.iter().all(|(cand_vrf, cand_node)| {
                                cand_node == device_name
                                    || snapshot.devices().get(cand_node).is_some_and(|peer_dev| {
                                        peer_dev
                                            .neutral
                                            .routing
                                            .bgp_processes
                                            .iter()
                                            .filter(|pb| &pb.vrf == cand_vrf)
                                            .all(|pb| {
                                                pb.neighbors
                                                    .values()
                                                    .filter(|pn| pn.remote_as == Some(bgp.local_as))
                                                    .all(|pn| {
                                                        pn.allowas_in.unwrap_or(0) == 0
                                                            && !pn.route_reflector_client
                                                    })
                                            })
                                    })
                            })
                        })
                    });
                let precomputed_neighbors: Vec<PrecomputedBgpNeighbor> = effective_neighbors
                    .into_iter()
                    .map(|nbr| {
                        let static_peer = precompute_static_peer_resolution(
                            device_name,
                            model,
                            bgp,
                            &nbr,
                            snapshot,
                            &ip_owner_index,
                        );
                        PrecomputedBgpNeighbor { nbr, static_peer }
                    })
                    .collect();
                processes.push(PrecomputedBgpProcess {
                    device_name: device_name.clone(),
                    proc_idx,
                    router_id,
                    effective_neighbors: precomputed_neighbors,
                    needs_all_overrides,
                    is_pure_stub,
                    bgp_rib_self_sensitive,
                    is_silent_stub_after_iter1,
                });
            }
        }
        for deps in peer_dependents_by_key.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }
        for deps in rib_dependents_by_key.values_mut() {
            deps.sort_unstable();
            deps.dedup();
        }
        let shared_export_specs =
            collect_shared_export_specs(&processes, snapshot, &ip_owner_index, &node_procs);
        Self {
            ip_owner_index,
            direct_l3_pairs,
            compiled_policies,
            processes,
            peer_dependents_by_key,
            rib_dependents_by_key,
            shared_export_specs,
            has_external_announcements,
            tie_break_seed: None,
        }
    }

    pub(super) fn all_ribs_protocol_invariant(
        &self,
        snapshot: &NetworkSnapshot,
        init_ribs: &PackedRibMap,
        route_arena: &RouteArena,
    ) -> bool {
        if self.has_external_announcements {
            return false;
        }
        for proc in &self.processes {
            if proc.bgp_rib_self_sensitive {
                return false;
            }
            let Some(dev) = snapshot.devices().get(&proc.device_name) else {
                return false;
            };
            if !dev.neutral.policy.route_conditions.is_empty() {
                return false;
            }
            let bgp = &dev.neutral.routing.bgp_processes[proc.proc_idx];
            if bgp.redistribute_ospf
                || bgp.redistribute_rip
                || bgp.redistribute_eigrp
                || bgp.redistribute_isis
            {
                return false;
            }
            for pn in &proc.effective_neighbors {
                let nbr = &pn.nbr;
                if !nbr.is_enabled() || nbr.remote_as.is_none() {
                    continue;
                }
                if nbr.default_originate_route_map.is_some()
                    || any_policy_stmt(
                        &dev.neutral,
                        nbr.export_policy.as_deref(),
                        &nbr.export_policy_chain,
                        |s| s.set_next_hop.is_some() || s.set_next_hop_self,
                    )
                {
                    return false;
                }
            }
            if !bgp.networks.is_empty() && !bgp.network_import_check_disabled {
                let Some(vrf_rib) = init_ribs
                    .get(&proc.device_name)
                    .and_then(|m| m.get(&bgp.vrf))
                else {
                    return false;
                };
                if bgp.networks.iter().any(|&net| {
                    vrf_rib
                        .lookup_prefix(canonical_prefix(net), route_arena)
                        .is_empty()
                }) {
                    return false;
                }
            }
        }
        true
    }
}

pub(super) fn collect_shared_export_specs(
    processes: &[PrecomputedBgpProcess],
    snapshot: &NetworkSnapshot,
    ip_owner_index: &IpOwnerIndex,
    node_procs: &FxHashMap<&str, Vec<usize>>,
) -> Vec<SharedExportSpec> {
    let mut export_key_consumers: FxHashMap<PeerExportCacheKey, (usize, Vec<usize>)> =
        FxHashMap::default();
    for p in processes {
        let Some(device) = snapshot.devices().get(&p.device_name) else {
            continue;
        };
        let bgp = &device.neutral.routing.bgp_processes[p.proc_idx];
        for pn in &p.effective_neighbors {
            let nbr = &pn.nbr;
            if !nbr.is_enabled() || nbr.remote_as.is_none() {
                continue;
            }
            if nbr.export_policy.is_none() && nbr.export_policy_chain.is_empty() {
                continue;
            }
            let key = PeerExportCacheKey {
                node: p.device_name.clone(),
                vrf: bgp.vrf.clone(),
                export_policy: nbr.export_policy.clone(),
                export_policy_chain: nbr.export_policy_chain.clone(),
            };
            let entry = export_key_consumers
                .entry(key)
                .or_insert_with(|| (0, Vec::new()));
            entry.0 += 1;
            if let Some(owners) = ip_owner_index.get(&nbr.peer_ip) {
                for (_, cand_node) in owners {
                    if cand_node != &p.device_name
                        && let Some(c_procs) = node_procs.get(cand_node.as_str())
                    {
                        entry.1.extend_from_slice(c_procs);
                    }
                }
            }
        }
    }
    export_key_consumers
        .into_iter()
        .filter_map(|(key, (nbr_count, mut consumer_procs))| {
            if nbr_count < 2 {
                return None;
            }
            consumer_procs.sort_unstable();
            consumer_procs.dedup();
            if consumer_procs.len() < 2 {
                return None;
            }
            Some(SharedExportSpec {
                key,
                consumer_procs,
            })
        })
        .collect()
}
