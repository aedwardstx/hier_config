use super::{
    Arc, AtomicUsize, BGP_STREAM_BATCH, BTreeMap, BTreeSet, BgpAttrCache, BgpNeighbor,
    BgpNhResolutionCache, BgpOrigin, BgpPathAttrs, BgpPrecomputedContext, BgpProcess, BgpRoute,
    BgpSessionEval, CompactNextHop, CompiledPolicyStore, ConvBgpRoute, Cow,
    DEFAULT_BGP_LOCAL_PREFERENCE, DEFAULT_VRF, DenseBitSet, DirectL3Pairs, EBGP_ADMIN_DISTANCE,
    FxHashMap, IBGP_ADMIN_DISTANCE, IpAddr, IpOwnerIndex, IpPrefix, Ipv4Addr, LOCAL_BGP_WEIGHT,
    NetworkSnapshot, NeutralConfig, NodeVrfKey, Ordering, PackedBgpTable, PackedBgpTableMap,
    PackedRibMap, PackedVrfRib, PeerExportCache, PeerExportCacheKey, PrecomputedBgpProcess,
    PrecomputedPeerMatch, RouteArena, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    RouteProtocol, SharedRibCache, StaticPeerResolution, SynthesizedTopology,
    apply_neighbor_policy, bgp_session_reachable, bgp_table_get, bgp_table_insert,
    bgp_table_remove, build_direct_l3_pairs, build_ip_owner_index, build_peer_export_cache,
    cached_igp_cost, canonical_prefix, collect_local_bgp_originations,
    compare_bgp_best_path_cached, compare_bgp_best_path_with_med_mode,
    compute_satisfied_route_conditions, deterministic_shuffle, distribute_list_permits,
    effective_bgp_router_id, eval_model_policy, ip_in_same_subnet, longest_prefix_match_packed,
    packed_suppression_mask, prefix_contains, prefix_is_more_specific, resolve_local_bgp_ip_packed,
    resolve_static_local_bgp_ip, rib_has_more_specific_prefix,
};

// ---------------------------------------------------------------------------
// BGP propagation & deterministic best-path selection
// ---------------------------------------------------------------------------

pub(super) struct BgpProcessOutcome {
    pub(super) key: NodeVrfKey,
    pub(super) best_table: BTreeMap<IpPrefix, ConvBgpRoute>,
    pub(super) mp_overrides: BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
    pub(super) all_overrides: BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn evaluate_bgp_process(
    p: &PrecomputedBgpProcess,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all_overrides: &PackedBgpTableMap,
    peer_export_cache: Option<&PeerExportCache>,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
) -> Option<BgpProcessOutcome> {
    let device_name = &p.device_name;
    let device = snapshot.devices().get(device_name)?;
    let bgp = &device.neutral.routing.bgp_processes[p.proc_idx];
    let vrf = &bgp.vrf;
    let key = (device_name.clone(), vrf.clone());
    let local_rib = packed_ribs.get(device_name).and_then(|m| m.get(vrf));
    let local_conditions = compute_satisfied_route_conditions(
        device_name,
        &device.neutral,
        packed_ribs,
        prev_bgp,
        route_arena,
    );
    let router_id = p.router_id;
    nh_cache.clear();

    let mut candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>> = FxHashMap::default();
    if let Some(vrf_rib) = local_rib {
        collect_local_bgp_originations(
            &device.neutral,
            bgp,
            router_id,
            vrf_rib,
            &local_conditions,
            route_arena,
            attr_cache,
            &mut candidates,
        );
    } else if bgp.network_import_check_disabled
        && (!bgp.networks.is_empty()
            || bgp
                .ipv6_unicast
                .as_ref()
                .is_some_and(|v6| !v6.networks.is_empty()))
    {
        let empty_rib = PackedVrfRib::from_parts(
            vrf.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        collect_local_bgp_originations(
            &device.neutral,
            bgp,
            router_id,
            &empty_rib,
            &local_conditions,
            route_arena,
            attr_cache,
            &mut candidates,
        );
    }

    for pn in &p.effective_neighbors {
        collect_peer_bgp_routes(
            device_name,
            &device.neutral,
            bgp,
            router_id,
            &pn.nbr,
            Some(&pn.static_peer),
            local_rib,
            &local_conditions,
            snapshot,
            packed_ribs,
            route_arena,
            prev_bgp,
            prev_bgp_all_overrides,
            peer_export_cache,
            &bctx.ip_owner_index,
            &bctx.direct_l3_pairs,
            Some(&bctx.compiled_policies),
            nh_cache,
            attr_cache,
            &mut candidates,
        );
    }

    if bctx.has_external_announcements
        && snapshot
            .external_bgp_announcements()
            .iter()
            .any(|ann| ann.dst_node == *device_name && ann.dst_vrf == *vrf)
    {
        let nbrs: Vec<BgpNeighbor> = p
            .effective_neighbors
            .iter()
            .map(|pn| pn.nbr.clone())
            .collect();
        collect_external_bgp_announcements(
            device_name,
            &device.neutral,
            bgp,
            &nbrs,
            &local_conditions,
            snapshot,
            nh_cache,
            attr_cache,
            &mut candidates,
        );
    }

    if let Some(seed) = bctx.tie_break_seed {
        for (idx, routes) in candidates.values_mut().enumerate() {
            deterministic_shuffle(
                routes,
                seed.wrapping_add(idx as u64).wrapping_mul(0x517C_C1B7),
            );
        }
    }

    let mut best_table = BTreeMap::new();
    let mut mp_overrides = BTreeMap::new();
    let mut all_overrides = BTreeMap::new();
    rank_bgp_candidates(
        bgp,
        local_rib,
        route_arena,
        candidates,
        &mut nh_cache.igp_cost,
        p.needs_all_overrides,
        &mut best_table,
        &mut mp_overrides,
        &mut all_overrides,
    );
    originate_bgp_aggregates(
        &device.neutral,
        bgp,
        router_id,
        local_rib,
        &local_conditions,
        route_arena,
        attr_cache,
        &mut best_table,
    );
    apply_bgp_conditional_injections(
        &device.neutral,
        bgp,
        router_id,
        &local_conditions,
        route_arena,
        attr_cache,
        &mut best_table,
    );

    Some(BgpProcessOutcome {
        key,
        best_table,
        mp_overrides,
        all_overrides,
    })
}

/// Cached topology/IP-ownership indices reused across lazy per-VRF backup BGP queries.
#[derive(Debug)]
pub struct BgpBackupIndex {
    ip_owner_index: IpOwnerIndex,
    direct_l3_pairs: DirectL3Pairs,
}

impl BgpBackupIndex {
    pub fn new(snapshot: &NetworkSnapshot, topology: &SynthesizedTopology) -> Self {
        Self {
            ip_owner_index: build_ip_owner_index(snapshot),
            direct_l3_pairs: build_direct_l3_pairs(topology),
        }
    }
}

/// Lazily computes the full ranked BGP candidate table (`best + backups`) for a single
/// `(node, vrf)` on demand when `packed_backup_bgp` was not populated during convergence.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn compute_single_vrf_bgp_backup_rib(
    snapshot: &NetworkSnapshot,
    backup_index: &BgpBackupIndex,
    packed_ribs: &PackedRibMap,
    packed_bgp_loc: &BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    packed_backup_bgp: &BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    route_arena: &RouteArena,
    node: &str,
    vrf: &str,
) -> BTreeMap<IpPrefix, Vec<BgpRoute>> {
    let mut out = packed_bgp_loc
        .get(node)
        .and_then(|m| m.get(vrf))
        .map_or_else(BTreeMap::new, |loc| loc.to_bgp_multi_rib(route_arena));
    if out.is_empty() {
        return out;
    }

    let Some(device) = snapshot.devices().get(node) else {
        return out;
    };
    let matching_procs: Vec<&BgpProcess> = device
        .neutral
        .routing
        .bgp_processes
        .iter()
        .filter(|p| p.vrf == vrf)
        .collect();
    if matching_procs.is_empty() {
        return out;
    }

    let ip_owner_index = &backup_index.ip_owner_index;
    let direct_l3_pairs = &backup_index.direct_l3_pairs;
    let has_external_announcements = !snapshot.external_bgp_announcements().is_empty();
    let local_rib = packed_ribs.get(node).and_then(|m| m.get(vrf));
    let local_conditions = compute_satisfied_route_conditions(
        node,
        &device.neutral,
        packed_ribs,
        packed_bgp_loc,
        route_arena,
    );
    let mut nh_cache = BgpNhResolutionCache::new();
    let mut attr_cache = BgpAttrCache::new();

    for bgp in matching_procs {
        let router_id = effective_bgp_router_id(&device.neutral, bgp);
        let effective_neighbors =
            collect_effective_neighbors_with_dynamic(node, &device.neutral, bgp, snapshot);
        nh_cache.clear();

        let mut candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>> = FxHashMap::default();
        if let Some(vrf_rib) = local_rib {
            collect_local_bgp_originations(
                &device.neutral,
                bgp,
                router_id,
                vrf_rib,
                &local_conditions,
                route_arena,
                &mut attr_cache,
                &mut candidates,
            );
        }
        for nbr in &effective_neighbors {
            collect_peer_bgp_routes(
                node,
                &device.neutral,
                bgp,
                router_id,
                nbr,
                None,
                local_rib,
                &local_conditions,
                snapshot,
                packed_ribs,
                route_arena,
                packed_bgp_loc,
                packed_backup_bgp,
                None,
                ip_owner_index,
                direct_l3_pairs,
                None,
                &mut nh_cache,
                &mut attr_cache,
                &mut candidates,
            );
        }
        if has_external_announcements {
            collect_external_bgp_announcements(
                node,
                &device.neutral,
                bgp,
                &effective_neighbors,
                &local_conditions,
                snapshot,
                &mut nh_cache,
                &mut attr_cache,
                &mut candidates,
            );
        }

        let mut best_table = BTreeMap::new();
        let mut mp_overrides = BTreeMap::new();
        let mut all_overrides = BTreeMap::new();
        rank_bgp_candidates(
            bgp,
            local_rib,
            route_arena,
            candidates,
            &mut nh_cache.igp_cost,
            true,
            &mut best_table,
            &mut mp_overrides,
            &mut all_overrides,
        );

        for (prefix, routes) in all_overrides {
            if routes.len() > 1 && out.contains_key(&prefix) {
                let converted: Vec<BgpRoute> =
                    routes.iter().map(|r| r.to_bgp_route(route_arena)).collect();
                // Do not clobber a BGPv6 route that replaced this prefix in `packed_bgp_loc`.
                if out
                    .get(&prefix)
                    .and_then(|existing| existing.first())
                    .is_some_and(|existing_best| existing_best == &converted[0])
                {
                    out.insert(prefix, converted);
                }
            }
        }
    }

    out
}

pub(super) fn pack_optional_bgp_multi(
    routes: BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
    route_arena: &mut RouteArena,
    _rib_cache: &mut SharedRibCache,
    _intern_shared: bool,
) -> Option<PackedBgpTable> {
    if routes.is_empty() {
        return None;
    }
    let table = PackedBgpTable::from_conv_bgp_multi_rib(&routes, route_arena);
    drop(routes);
    // Multi-entry override tables store multiple entries per `PrefixId`; skip
    // `SharedRibCache::intern_bgp` (which assumes unique `PrefixId`s for masked-base
    // binary search) so ECMP/backup paths are never dropped at >= 64 devices.
    Some(table)
}

pub(super) fn apply_optional_bgp_updates(
    target: &mut PackedBgpTableMap,
    updates: Vec<(NodeVrfKey, Option<PackedBgpTable>)>,
) {
    for ((node, vrf), maybe_table) in updates {
        if let Some(table) = maybe_table {
            bgp_table_insert(target, node, vrf, table);
        } else {
            bgp_table_remove(target, &node, &vrf);
        }
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_arguments)]
pub(super) fn select_dirty_bgp_indices(
    iter: usize,
    cap: usize,
    interner: &crate::DataplaneInterner,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    bgp_tables: &PackedBgpTableMap,
    route_arena: &RouteArena,
    prev_dirty_rib_vrfs: &DenseBitSet,
    prev_dirty_bgp_vrfs: &DenseBitSet,
    prev_non_bgp_changed_devices: &DenseBitSet,
    deferred_bgp_stubs: &mut DenseBitSet,
    enable_bgp_fast_paths: bool,
) -> Vec<usize> {
    let mut dirty_indices: Vec<usize> = if iter == 1 {
        (0..bctx.processes.len()).collect()
    } else {
        let mut set: Vec<usize> = Vec::new();
        for raw_vid in prev_dirty_bgp_vrfs.iter() {
            let (nid, vrf) = interner.vrf_parts(crate::GlobalVrfId(
                u32::try_from(raw_vid).expect("GlobalVrfId overflow"),
            ));
            let key = (interner.node_name(nid).to_owned(), vrf.to_owned());
            if enable_bgp_fast_paths
                && iter > 2
                && bctx.rib_dependents_by_key.get(&key).is_some_and(|procs| {
                    !procs.is_empty()
                        && procs
                            .iter()
                            .all(|&idx| bctx.processes[idx].is_silent_stub_after_iter1)
                })
            {
                continue;
            }
            if let Some(deps) = bctx.peer_dependents_by_key.get(&key) {
                set.extend_from_slice(deps);
            }
        }
        for raw_vid in prev_dirty_rib_vrfs.iter() {
            let (nid, vrf) = interner.vrf_parts(crate::GlobalVrfId(
                u32::try_from(raw_vid).expect("GlobalVrfId overflow"),
            ));
            let node_name = interner.node_name(nid);
            let key = (node_name.to_owned(), vrf.to_owned());
            let Some(deps) = bctx.rib_dependents_by_key.get(&key) else {
                continue;
            };
            if prev_non_bgp_changed_devices.contains(nid.0 as usize) {
                set.extend_from_slice(deps);
                if vrf != DEFAULT_VRF
                    && let Some(pdeps) = bctx.peer_dependents_by_key.get(&key)
                {
                    set.extend_from_slice(pdeps);
                }
            } else {
                let existing_tbl = bgp_table_get(bgp_tables, node_name, vrf);
                let device = snapshot.devices().get(node_name);
                for &idx in deps {
                    let proc = &bctx.processes[idx];
                    if proc.bgp_rib_self_sensitive || proc.device_name != node_name {
                        set.push(idx);
                        continue;
                    }
                    let has_unoriginated_network = device.is_some_and(|dev| {
                        let bgp = &dev.neutral.routing.bgp_processes[proc.proc_idx];
                        bgp.networks.iter().any(|&net| {
                            let canonical = canonical_prefix(net);
                            existing_tbl.is_none_or(|tbl| {
                                tbl.lookup_prefix(canonical, route_arena).is_empty()
                            })
                        })
                    });
                    if has_unoriginated_network {
                        set.push(idx);
                    }
                }
            }
        }
        set.sort_unstable();
        set.dedup();
        set
    };

    if enable_bgp_fast_paths && iter >= 2 && iter + 2 < cap {
        let has_non_stub = dirty_indices
            .iter()
            .any(|&idx| !bctx.processes[idx].is_pure_stub);
        if has_non_stub {
            let mut non_stub_only = Vec::with_capacity(dirty_indices.len());
            for idx in dirty_indices {
                if bctx.processes[idx].is_pure_stub {
                    deferred_bgp_stubs.insert(idx);
                } else {
                    non_stub_only.push(idx);
                }
            }
            return non_stub_only;
        }
    }

    if !deferred_bgp_stubs.is_empty() {
        deferred_bgp_stubs.drain_into(|idx| dirty_indices.push(idx));
        dirty_indices.sort_unstable();
        dirty_indices.dedup();
    }
    dirty_indices
}

pub(super) fn build_active_peer_export_cache(
    bctx: &BgpPrecomputedContext,
    dirty_indices: &[usize],
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    bgp_tables: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> Option<PeerExportCache> {
    if bctx.shared_export_specs.is_empty() {
        return None;
    }
    let active_export_keys: Vec<&PeerExportCacheKey> = bctx
        .shared_export_specs
        .iter()
        .filter(|spec| {
            bgp_table_get(bgp_tables, &spec.key.node, &spec.key.vrf)
                .is_some_and(|tbl| !tbl.is_empty())
                && spec
                    .consumer_procs
                    .iter()
                    .filter(|&&idx| dirty_indices.binary_search(&idx).is_ok())
                    .take(2)
                    .count()
                    >= 2
        })
        .map(|spec| &spec.key)
        .collect();
    if active_export_keys.is_empty() {
        None
    } else {
        Some(build_peer_export_cache(
            &active_export_keys,
            snapshot,
            packed_ribs,
            bgp_tables,
            route_arena,
            &bctx.compiled_policies,
        ))
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn step_bgp_tables_dirty(
    iter: usize,
    cap: usize,
    interner: &crate::DataplaneInterner,
    bctx: &BgpPrecomputedContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    prev_dirty_rib_vrfs: &DenseBitSet,
    prev_dirty_bgp_vrfs: &DenseBitSet,
    prev_non_bgp_changed_devices: &DenseBitSet,
    deferred_bgp_stubs: &mut DenseBitSet,
    bgp_tables: &mut PackedBgpTableMap,
    bgp_multipath_overrides: &mut PackedBgpTableMap,
    bgp_all_overrides: &mut PackedBgpTableMap,
    enable_bgp_fast_paths: bool,
) -> DenseBitSet {
    let dirty_indices = select_dirty_bgp_indices(
        iter,
        cap,
        interner,
        bctx,
        snapshot,
        bgp_tables,
        route_arena,
        prev_dirty_rib_vrfs,
        prev_dirty_bgp_vrfs,
        prev_non_bgp_changed_devices,
        deferred_bgp_stubs,
        enable_bgp_fast_paths,
    );

    if dirty_indices.is_empty() {
        return DenseBitSet::new(interner.vrf_count());
    }

    let peer_export_cache = if enable_bgp_fast_paths {
        build_active_peer_export_cache(
            bctx,
            &dirty_indices,
            snapshot,
            packed_ribs,
            bgp_tables,
            route_arena,
        )
    } else {
        None
    };

    let mut changed_vrfs = DenseBitSet::new(interner.vrf_count());
    let mut next_bgp_tables: Vec<(NodeVrfKey, PackedBgpTable)> = Vec::new();
    let mut next_mp_overrides: Vec<(NodeVrfKey, Option<PackedBgpTable>)> = Vec::new();
    let mut next_all_overrides: Vec<(NodeVrfKey, Option<PackedBgpTable>)> = Vec::new();

    let intern_shared = snapshot.devices().len() >= 64;
    let mut commit_outcome = |outcome: BgpProcessOutcome,
                              arena: &mut RouteArena,
                              cache: &mut SharedRibCache| {
        let mut packed_best = PackedBgpTable::from_conv_bgp_loc_rib(&outcome.best_table, arena);
        drop(outcome.best_table);
        if intern_shared {
            cache.intern_bgp(&mut packed_best);
        }

        let packed_mp = pack_optional_bgp_multi(outcome.mp_overrides, arena, cache, intern_shared);
        let packed_all =
            pack_optional_bgp_multi(outcome.all_overrides, arena, cache, intern_shared);

        let prev_best = bgp_table_get(bgp_tables, &outcome.key.0, &outcome.key.1);
        let best_changed = if packed_best.is_empty() {
            prev_best.is_some()
        } else {
            prev_best != Some(&packed_best)
        };
        let all_changed =
            bgp_table_get(bgp_all_overrides, &outcome.key.0, &outcome.key.1) != packed_all.as_ref();
        let mp_changed = bgp_table_get(bgp_multipath_overrides, &outcome.key.0, &outcome.key.1)
            != packed_mp.as_ref();

        if (best_changed || all_changed)
            && let Some(vid) = interner.vrf_id_by_name(&outcome.key.0, &outcome.key.1)
        {
            changed_vrfs.insert(vid.0 as usize);
        }
        if best_changed {
            next_bgp_tables.push((outcome.key.clone(), packed_best));
        }
        if mp_changed {
            next_mp_overrides.push((outcome.key.clone(), packed_mp));
        }
        if all_changed {
            next_all_overrides.push((outcome.key, packed_all));
        }
    };

    let workers = if dirty_indices.len() < 16 {
        1
    } else {
        crate::parallel_worker_count(dirty_indices.len())
    };
    if workers <= 1 {
        let mut nh_cache = BgpNhResolutionCache::new();
        let mut attr_cache = BgpAttrCache::new();
        let mut outcomes = Vec::with_capacity(dirty_indices.len());
        for &idx in &dirty_indices {
            if let Some(outcome) = evaluate_bgp_process(
                &bctx.processes[idx],
                bctx,
                snapshot,
                packed_ribs,
                route_arena,
                bgp_tables,
                bgp_all_overrides,
                peer_export_cache.as_ref(),
                &mut nh_cache,
                &mut attr_cache,
            ) {
                outcomes.push(outcome);
            }
        }
        for outcome in outcomes {
            commit_outcome(outcome, route_arena, rib_cache);
        }
    } else {
        let readonly_arena = route_arena.fork();
        let next_pos = AtomicUsize::new(0);
        let dirty_ref = dirty_indices.as_slice();
        let bgp_ref: &PackedBgpTableMap = bgp_tables;
        let bgp_all_ref: &PackedBgpTableMap = bgp_all_overrides;
        let export_ref = peer_export_cache.as_ref();
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<BgpProcessOutcome>>(4);
            for _ in 0..workers {
                let tx_w = tx.clone();
                let next_ref = &next_pos;
                let arena_ref = &readonly_arena;
                s.spawn(move || {
                    let mut nh_cache = BgpNhResolutionCache::new();
                    let mut attr_cache = BgpAttrCache::new();
                    loop {
                        let start = next_ref.fetch_add(BGP_STREAM_BATCH, Ordering::Relaxed);
                        if start >= dirty_ref.len() {
                            break;
                        }
                        let end = (start + BGP_STREAM_BATCH).min(dirty_ref.len());
                        let mut batch = Vec::with_capacity(end - start);
                        for &idx in &dirty_ref[start..end] {
                            if let Some(outcome) = evaluate_bgp_process(
                                &bctx.processes[idx],
                                bctx,
                                snapshot,
                                packed_ribs,
                                arena_ref,
                                bgp_ref,
                                bgp_all_ref,
                                export_ref,
                                &mut nh_cache,
                                &mut attr_cache,
                            ) {
                                batch.push(outcome);
                            }
                        }
                        if !batch.is_empty() && tx_w.send(batch).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for batch in rx {
                for outcome in batch {
                    commit_outcome(outcome, route_arena, rib_cache);
                }
            }
        });
    }

    for ((node, vrf), table) in next_bgp_tables {
        bgp_table_insert(bgp_tables, node, vrf, table);
    }
    apply_optional_bgp_updates(bgp_multipath_overrides, next_mp_overrides);
    apply_optional_bgp_updates(bgp_all_overrides, next_all_overrides);
    changed_vrfs
}

pub(super) const COMM_SUPPRESS_NO_ADVERTISE: u8 = 1 << 0;
pub(super) const COMM_SUPPRESS_NO_EXPORT: u8 = 1 << 1;
pub(super) const COMM_SUPPRESS_NO_EXPORT_SUBCONFED: u8 = 1 << 2;

#[inline]
pub(super) const fn effective_default_local_pref(bgp: &BgpProcess) -> u32 {
    match bgp.default_local_preference {
        Some(lp) => lp,
        None => DEFAULT_BGP_LOCAL_PREFERENCE,
    }
}

/// Returns `true` if `communities` carries RFC 8326 `GRACEFUL_SHUTDOWN` (`65535:0`).
pub(super) fn has_graceful_shutdown_community(communities: &BTreeSet<String>) -> bool {
    communities.iter().any(|c| {
        c == "65535:0"
            || c.eq_ignore_ascii_case("graceful-shutdown")
            || c.eq_ignore_ascii_case("gshut")
    })
}

#[inline]
pub(super) const fn effective_bgp_med(med: u32, missing_as_worst: bool) -> u32 {
    if missing_as_worst && med == 0 {
        u32::MAX
    } else {
        med
    }
}

pub(super) fn is_local_active_interface_ip(config: &NeutralConfig, vrf: &str, ip: IpAddr) -> bool {
    config.interfaces.values().any(|iface| {
        iface.is_enabled()
            && iface.vrf().unwrap_or(DEFAULT_VRF) == vrf
            && match ip {
                IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
            }
    })
}

pub(super) fn route_attrs_suppression_mask(
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
) -> u8 {
    if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty() {
        return 0;
    }
    packed_suppression_mask(
        &route_attrs.communities,
        &route_attrs.ext_communities,
        &route_arena.path_attrs,
        COMM_SUPPRESS_NO_ADVERTISE,
        COMM_SUPPRESS_NO_EXPORT,
        COMM_SUPPRESS_NO_EXPORT_SUBCONFED,
    )
}

pub(super) const fn suppression_mask_blocks_session(
    mask: u8,
    session_kind: BgpSessionKind,
) -> bool {
    if (mask & COMM_SUPPRESS_NO_ADVERTISE) != 0 {
        return true;
    }
    if (mask & COMM_SUPPRESS_NO_EXPORT) != 0 && matches!(session_kind, BgpSessionKind::ExternalEbgp)
    {
        return true;
    }
    if (mask & COMM_SUPPRESS_NO_EXPORT_SUBCONFED) != 0
        && !matches!(session_kind, BgpSessionKind::Ibgp)
    {
        return true;
    }
    false
}

pub(super) fn filter_list_permits(
    config: &NeutralConfig,
    list_name: &str,
    as_path: &[u32],
) -> bool {
    config
        .policy
        .as_path_lists
        .get(list_name)
        .is_some_and(|acl| acl.matches(as_path))
}

pub(super) fn bgp_admin_distances(config: &NeutralConfig, vrf: &str) -> (u8, u8, u8) {
    let proc = config.routing.bgp_processes.iter().find(|p| p.vrf == vrf);
    let ebgp = proc
        .and_then(|p| p.distance_ebgp)
        .unwrap_or(EBGP_ADMIN_DISTANCE);
    let ibgp = proc
        .and_then(|p| p.distance_ibgp)
        .unwrap_or(IBGP_ADMIN_DISTANCE);
    let local = proc
        .and_then(|p| p.distance_local)
        .unwrap_or(IBGP_ADMIN_DISTANCE);
    (ebgp, ibgp, local)
}

pub(super) fn bgp_aggregate_rib_policy(
    config: &NeutralConfig,
    vrf: &str,
    local_ad: u8,
) -> (u8, bool) {
    let proc = config.routing.bgp_processes.iter().find(|p| p.vrf == vrf);
    let agg_ad = proc.and_then(|p| p.distance_aggregate).unwrap_or(local_ad);
    let install_discard = proc
        .and_then(|p| p.install_aggregate_discard_route)
        .unwrap_or(true);
    (agg_ad, install_discard)
}

pub(crate) fn bgp_allows_redistribute_internal(config: &NeutralConfig, vrf: &str) -> bool {
    config
        .routing
        .bgp_processes
        .iter()
        .any(|p| p.vrf == vrf && p.redistribute_internal)
}

pub(super) fn resolve_ip_egress_interface<'a>(
    rib: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> Option<&'a str> {
    let (_, entries) = longest_prefix_match_packed(rib, route_arena, ip)?;
    for entry in entries {
        if let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) {
            for nh in nhs {
                match *nh {
                    CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                        if let Some(name) = rib.ifaces().get(usize::from(iface.0)) {
                            return Some(name.as_str());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

#[inline]
pub(super) fn bgp_primary_rank_key(r: &ConvBgpRoute, missing_med_as_worst: bool) -> u64 {
    let inv_weight = u64::from(0xFFFFu32.saturating_sub(r.weight.min(0xFFFF)));
    let inv_lp = u64::from(0xFFFFu32.saturating_sub(r.local_preference.min(0xFFFF)));
    let not_local = u64::from(!r.locally_originated);
    let as_len = u64::from(u8::try_from(r.as_path().len()).unwrap_or(u8::MAX));
    let origin = match r.origin {
        BgpOrigin::Igp => 0u64,
        BgpOrigin::Egp => 1u64,
        BgpOrigin::Incomplete => 2u64,
    };
    let med = u64::from(effective_bgp_med(r.med, missing_med_as_worst).min(0xFFFFF));
    let not_ebgp = u64::from(!r.is_ebgp);
    (inv_weight << 48)
        | (inv_lp << 32)
        | (not_local << 31)
        | (as_len << 23)
        | (origin << 21)
        | (med << 1)
        | not_ebgp
}

pub(super) fn select_single_best_bgp_simd(
    routes: &mut Vec<ConvBgpRoute>,
    rank_keys: &mut Vec<u64>,
    missing_med_as_worst: bool,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> Option<ConvBgpRoute> {
    rank_keys.clear();
    rank_keys.extend(
        routes
            .iter()
            .map(|r| bgp_primary_rank_key(r, missing_med_as_worst)),
    );
    let first_best = hier_config_simd::argmin_u64_simd(rank_keys)?;
    let min_key = rank_keys[first_best];
    let mut best_idx = first_best;
    if rank_keys[first_best + 1..].contains(&min_key) {
        for (idx, r) in routes.iter().enumerate() {
            if rank_keys[idx] == min_key {
                cached_igp_cost(local_rib, route_arena, r.next_hop, igp_cost_cache);
            }
        }
        for idx in (first_best + 1)..routes.len() {
            if rank_keys[idx] == min_key
                && compare_bgp_best_path_cached(
                    &routes[idx],
                    &routes[best_idx],
                    missing_med_as_worst,
                    igp_cost_cache,
                ) == std::cmp::Ordering::Less
            {
                best_idx = idx;
            }
        }
    }
    Some(routes.swap_remove(best_idx))
}

pub(super) fn rank_bgp_prefix_candidates(
    bgp: &BgpProcess,
    mut routes: Vec<ConvBgpRoute>,
    igp_cost_cache: &FxHashMap<IpAddr, Option<u32>>,
) -> Vec<ConvBgpRoute> {
    let missing_med_as_worst = bgp.bestpath_med_missing_as_worst;
    if routes.len() <= 1 {
        return routes;
    }
    if bgp.always_compare_med {
        routes.sort_by(|a, b| {
            compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, true, igp_cost_cache)
        });
        routes.dedup();
        return routes;
    }
    if bgp.deterministic_med {
        let mut by_nbr_as: BTreeMap<Option<u32>, Vec<ConvBgpRoute>> = BTreeMap::new();
        for r in routes {
            by_nbr_as.entry(med_leading_as(&r)).or_default().push(r);
        }
        let mut group_winners = Vec::with_capacity(by_nbr_as.len());
        let mut backups = Vec::new();
        for mut group in by_nbr_as.into_values() {
            group.sort_by(|a, b| {
                compare_bgp_best_path_with_med_mode(
                    a,
                    b,
                    missing_med_as_worst,
                    true,
                    igp_cost_cache,
                )
            });
            group.dedup();
            let mut iter = group.into_iter();
            if let Some(winner) = iter.next() {
                group_winners.push(winner);
            }
            backups.extend(iter);
        }
        group_winners.sort_by(|a, b| {
            compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, false, igp_cost_cache)
        });
        backups.sort_by(|a, b| {
            compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, true, igp_cost_cache)
        });
        group_winners.extend(backups);
        group_winners.dedup();
        return group_winners;
    }

    // Default RFC 4271 non-transitive MED: canonicalize order first so selection
    // is completely independent of candidate arrival order, then run pairwise
    // elimination comparing MED only between routes from the same neighbor AS.
    routes.sort_by(|a, b| {
        compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, false, igp_cost_cache)
            .then_with(|| {
                effective_bgp_med(a.med, missing_med_as_worst)
                    .cmp(&effective_bgp_med(b.med, missing_med_as_worst))
            })
    });
    routes.dedup();
    let mut best_idx = 0usize;
    for idx in 1..routes.len() {
        let same_as = med_leading_as(&routes[idx]) == med_leading_as(&routes[best_idx]);
        if compare_bgp_best_path_with_med_mode(
            &routes[idx],
            &routes[best_idx],
            missing_med_as_worst,
            same_as,
            igp_cost_cache,
        ) == std::cmp::Ordering::Less
        {
            best_idx = idx;
        }
    }
    if best_idx != 0 {
        let best = routes.remove(best_idx);
        routes.insert(0, best);
    }
    routes
}

#[inline]
pub(super) fn med_leading_as(r: &ConvBgpRoute) -> Option<u32> {
    r.as_path()
        .first()
        .copied()
        .or_else(|| r.attrs.confed_as_path.first().copied())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn rank_bgp_candidates(
    bgp: &BgpProcess,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    candidates: FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
    needs_all_overrides: bool,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
    mp_overrides: &mut BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
    all_overrides: &mut BTreeMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let missing_med_as_worst = bgp.bestpath_med_missing_as_worst;
    let max_any_mp = bgp
        .maximum_paths_eibgp
        .unwrap_or(1)
        .max(bgp.maximum_paths_ebgp.unwrap_or(1))
        .max(bgp.maximum_paths_ibgp.unwrap_or(1))
        .max(bgp.maximum_paths.unwrap_or(1));
    let single_best_only = !needs_all_overrides && max_any_mp <= 1;
    let mut rank_keys: Vec<u64> = Vec::new();
    for (prefix, mut routes) in candidates {
        if single_best_only
            && bgp.always_compare_med
            && routes.len() >= 4
            && let Some(best) = select_single_best_bgp_simd(
                &mut routes,
                &mut rank_keys,
                missing_med_as_worst,
                local_rib,
                route_arena,
                igp_cost_cache,
            )
        {
            best_table.insert(prefix, best);
            continue;
        }
        if routes.len() > 1 {
            for r in &routes {
                cached_igp_cost(local_rib, route_arena, r.next_hop, igp_cost_cache);
            }
            routes = rank_bgp_prefix_candidates(bgp, routes, igp_cost_cache);
        }
        if routes.len() == 1 {
            if let Some(best) = routes.pop() {
                best_table.insert(prefix, best);
            }
        } else if let Some(best) = routes.first().cloned() {
            let mp_winners =
                select_bgp_multipath_cached(bgp, &routes, local_rib, route_arena, igp_cost_cache);
            best_table.insert(prefix, best);
            if mp_winners.len() > 1 {
                mp_overrides.insert(prefix, mp_winners);
            }
            if needs_all_overrides {
                all_overrides.insert(prefix, routes);
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn originate_bgp_aggregates(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    router_id: Ipv4Addr,
    local_rib: Option<&PackedVrfRib>,
    local_conditions: &Arc<BTreeSet<String>>,
    route_arena: &RouteArena,
    attr_cache: &mut BgpAttrCache,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
) {
    if bgp.aggregates.is_empty() {
        return;
    }
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);
    let default_origin = bgp.default_aggregate_origin.unwrap_or(BgpOrigin::Igp);
    let default_lp = effective_default_local_pref(bgp);
    for agg in &bgp.aggregates {
        let canonical_agg = canonical_prefix(agg.prefix);
        if best_table.contains_key(&canonical_agg) {
            continue;
        }
        let has_contributor = best_table
            .keys()
            .any(|&pref| prefix_is_more_specific(pref, canonical_agg))
            || ((bgp.export_active_rib_routes || bgp.aggregate_from_main_rib)
                && local_rib.is_some_and(|rib| {
                    rib_has_more_specific_prefix(rib, route_arena, canonical_agg)
                }));
        if !has_contributor {
            continue;
        }
        if let Some(pol_name) = &agg.attribute_policy {
            let Some(pol) = device_model.policy.route_policies.get(pol_name) else {
                continue;
            };
            let mut ctx = RoutePolicyContext {
                local_preference: default_lp,
                origin: Some(default_origin),
                satisfied_conditions: Arc::clone(local_conditions),
                source_vrf: Some(bgp.vrf.clone()),
                protocol: Some("aggregate"),
                source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                ..RoutePolicyContext::new(canonical_agg)
            };
            if !eval_model_policy(device_model, pol, &mut ctx) {
                continue;
            }
            best_table.insert(
                canonical_agg,
                ConvBgpRoute::local_from_policy_ctx(
                    canonical_agg,
                    router_id,
                    default_weight,
                    default_origin,
                    agg.aggregator,
                    ctx,
                    attr_cache,
                ),
            );
        } else {
            let attrs = attr_cache.intern_owned_full(
                Vec::new(),
                Vec::new(),
                BTreeSet::new(),
                agg.aggregator,
                None,
                None,
            );
            best_table.insert(
                canonical_agg,
                ConvBgpRoute::local_plain(
                    canonical_agg,
                    router_id,
                    default_weight,
                    default_lp,
                    default_origin,
                    0,
                    None,
                    attrs,
                ),
            );
        }
    }
}

pub(super) fn collect_inject_map_prefixes(
    device_model: &NeutralConfig,
    inject_pol: &RoutePolicy,
) -> Vec<IpPrefix> {
    let mut prefixes = Vec::new();
    for stmt in &inject_pol.statements {
        if stmt.action != RoutePolicyAction::Permit {
            continue;
        }
        for pl_name in &stmt.match_prefix_lists {
            if let Some(pl) = device_model.policy.prefix_lists.get(pl_name) {
                for entry in &pl.entries {
                    if entry.action == hier_config_ir::AclAction::Permit {
                        prefixes.push(canonical_prefix(entry.prefix));
                    }
                }
            }
        }
    }
    prefixes.sort_unstable();
    prefixes.dedup();
    prefixes
}

#[allow(clippy::too_many_lines)]
pub(super) fn apply_bgp_conditional_injections(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    router_id: Ipv4Addr,
    local_conditions: &Arc<BTreeSet<String>>,
    route_arena: &RouteArena,
    attr_cache: &mut BgpAttrCache,
    best_table: &mut BTreeMap<IpPrefix, ConvBgpRoute>,
) {
    if bgp.conditional_injections.is_empty() {
        return;
    }
    let default_lp = effective_default_local_pref(bgp);
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);
    let snapshot_routes: Vec<ConvBgpRoute> = best_table.values().cloned().collect();
    for inj in &bgp.conditional_injections {
        let Some(exist_pol) = device_model.policy.route_policies.get(&inj.exist_map) else {
            continue;
        };
        let Some(inject_pol) = device_model.policy.route_policies.get(&inj.inject_map) else {
            continue;
        };
        let matched_agg = snapshot_routes.iter().find(|r| {
            let mut probe = r.to_policy_ctx(
                r.prefix,
                Some(r.next_hop),
                &bgp.vrf,
                local_conditions,
                route_arena,
            );
            eval_model_policy(device_model, exist_pol, &mut probe)
        });
        let Some(agg) = matched_agg else {
            continue;
        };
        for pfx in collect_inject_map_prefixes(device_model, inject_pol) {
            if !prefix_is_more_specific(pfx, agg.prefix) || best_table.contains_key(&pfx) {
                continue;
            }
            let mut ctx = if inj.copy_attributes {
                agg.to_policy_ctx(pfx, None, &bgp.vrf, local_conditions, route_arena)
            } else {
                let mut c = RoutePolicyContext::new(pfx);
                c.local_preference = default_lp;
                c.origin = Some(BgpOrigin::Igp);
                c.satisfied_conditions = Arc::clone(local_conditions);
                c.source_vrf = Some(bgp.vrf.clone());
                c.protocol = Some("bgp");
                c
            };
            if !eval_model_policy(device_model, inject_pol, &mut ctx) {
                continue;
            }
            best_table.insert(
                pfx,
                ConvBgpRoute::local_from_policy_ctx(
                    pfx,
                    router_id,
                    default_weight,
                    BgpOrigin::Igp,
                    None,
                    ctx,
                    attr_cache,
                ),
            );
        }
    }
}

pub(super) fn apply_external_bgp_import_filters(
    device_model: &NeutralConfig,
    nbr: &BgpNeighbor,
    canonical_net: IpPrefix,
    ctx: &mut RoutePolicyContext,
) -> bool {
    if let Some(dl_in) = &nbr.distribute_list_in
        && !distribute_list_permits(device_model, dl_in, canonical_net)
    {
        return false;
    }
    if let Some(fl_in) = &nbr.filter_list_in
        && !filter_list_permits(device_model, fl_in, &ctx.as_path)
    {
        return false;
    }
    apply_neighbor_policy(
        device_model,
        nbr.import_policy.as_deref(),
        &nbr.import_policy_chain,
        ctx,
        None,
    )
}

/// Collects explicit neighbors plus dynamically matched peers from `bgp.dynamic_peer_ranges`.
/// Returns `true` when `ann` is provably ignored/rejected on `snapshot` by
/// [`collect_external_bgp_announcements`] without altering any device's BGP Loc-RIB.
pub fn external_bgp_announcement_is_noop(
    snapshot: &NetworkSnapshot,
    ann: &hier_config_topology::ExternalBgpAnnouncement,
) -> bool {
    let Some(dev) = snapshot.devices().get(&ann.dst_node) else {
        return true;
    };
    let model = &dev.neutral;
    for bgp in &model.routing.bgp_processes {
        if bgp.vrf != ann.dst_vrf {
            continue;
        }
        if !bgp.dynamic_peer_ranges.is_empty() {
            return false;
        }
        let matching_nbr = ann.src_ip.and_then(|src| bgp.neighbors.get(&src));
        if let Some(nbr) = matching_nbr
            && !nbr.is_enabled()
        {
            continue;
        }
        if let Some(limit) = bgp.maxas_limit
            && ann.as_path.len() > limit as usize
        {
            continue;
        }
        let Some(nbr) = matching_nbr else {
            return false;
        };
        if !nbr.conditional_advertisements.is_empty() {
            return false;
        }
        let canonical_net = canonical_prefix(ann.network);
        let mut ctx = RoutePolicyContext {
            local_preference: if ann.local_preference == 0 {
                effective_default_local_pref(bgp)
            } else {
                ann.local_preference
            },
            metric: ann.med,
            as_path: ann.as_path.clone(),
            communities: ann.communities.clone(),
            next_hop: Some(ann.next_hop_ip),
            origin: Some(ann.origin),
            tag: ann.tag,
            satisfied_conditions: Arc::new(BTreeSet::new()),
            source_vrf: Some(bgp.vrf.clone()),
            protocol: Some("bgp"),
            source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
            is_external_route: true,
            ..RoutePolicyContext::new(canonical_net)
        };
        if apply_external_bgp_import_filters(model, nbr, canonical_net, &mut ctx) {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_external_bgp_announcements(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    effective_neighbors: &[BgpNeighbor],
    local_conditions: &Arc<BTreeSet<String>>,
    snapshot: &NetworkSnapshot,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    for ann in snapshot.external_bgp_announcements() {
        if ann.dst_node != device_name || ann.dst_vrf != bgp.vrf {
            continue;
        }
        let matching_nbr = ann
            .src_ip
            .and_then(|src| effective_neighbors.iter().find(|n| n.peer_ip == src));
        if let Some(nbr) = matching_nbr
            && !nbr.is_enabled()
        {
            continue;
        }

        let canonical_net = canonical_prefix(ann.network);
        if nh_cache.is_local_active_ip(device_model, &bgp.vrf, ann.next_hop_ip) {
            continue;
        }
        if let Some(limit) = bgp.maxas_limit
            && ann.as_path.len() > limit as usize
        {
            continue;
        }
        let mut ctx = RoutePolicyContext {
            local_preference: if ann.local_preference == 0 {
                effective_default_local_pref(bgp)
            } else {
                ann.local_preference
            },
            metric: ann.med,
            as_path: ann.as_path.clone(),
            communities: ann.communities.clone(),
            next_hop: Some(ann.next_hop_ip),
            origin: Some(ann.origin),
            tag: ann.tag,
            satisfied_conditions: Arc::clone(local_conditions),
            source_vrf: Some(bgp.vrf.clone()),
            protocol: Some("bgp"),
            source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
            is_external_route: true,
            ..RoutePolicyContext::new(canonical_net)
        };

        if let Some(nbr) = matching_nbr
            && !apply_external_bgp_import_filters(device_model, nbr, canonical_net, &mut ctx)
        {
            continue;
        }

        if ann.is_ebgp && has_graceful_shutdown_community(&ctx.communities) {
            ctx.local_preference = 0;
        }
        let final_nh = ctx.next_hop.unwrap_or(ann.next_hop_ip);
        if nh_cache.is_local_active_ip(device_model, &bgp.vrf, final_nh) {
            continue;
        }
        let attrs = attr_cache.intern_owned_full(
            ctx.as_path,
            Vec::new(),
            ctx.communities,
            None,
            ctx.color,
            ctx.color2,
        );
        let route = ConvBgpRoute {
            prefix: canonical_net,
            next_hop: final_nh,
            is_ebgp: ann.is_ebgp,
            weight: ctx
                .weight
                .or_else(|| matching_nbr.and_then(|n| n.weight))
                .unwrap_or(0),
            local_preference: ctx.local_preference,
            origin: ctx.origin.unwrap_or(ann.origin),
            med: ctx.metric,
            tag: ctx.tag,
            origin_router_id: ann.originator_ip,
            peer_ip: ann.src_ip.unwrap_or(ann.next_hop_ip),
            locally_originated: false,
            attrs,
        };
        candidates.entry(canonical_net).or_default().push(route);
    }
}

/// Overlays MP-BGP `address-family ipv6 unicast` per-neighbor attributes from
/// `bgp.ipv6_unicast` onto an already-inherited `BgpNeighbor` when `nbr.peer_ip` is IPv6.
pub(super) fn apply_ipv6_af_overlay(bgp: &BgpProcess, nbr: &mut BgpNeighbor) {
    let IpAddr::V6(peer_v6) = nbr.peer_ip else {
        return;
    };
    let Some(v6_nbr) = bgp
        .ipv6_unicast
        .as_ref()
        .and_then(|v6| v6.neighbor(peer_v6))
    else {
        return;
    };
    if v6_nbr.import_policy.is_some() {
        nbr.import_policy.clone_from(&v6_nbr.import_policy);
    }
    if v6_nbr.export_policy.is_some() {
        nbr.export_policy.clone_from(&v6_nbr.export_policy);
    }
    if !v6_nbr.import_policy_chain.is_empty() {
        nbr.import_policy_chain
            .clone_from(&v6_nbr.import_policy_chain);
    }
    if !v6_nbr.export_policy_chain.is_empty() {
        nbr.export_policy_chain
            .clone_from(&v6_nbr.export_policy_chain);
    }
    if v6_nbr.distribute_list_in.is_some() {
        nbr.distribute_list_in
            .clone_from(&v6_nbr.distribute_list_in);
    }
    if v6_nbr.distribute_list_out.is_some() {
        nbr.distribute_list_out
            .clone_from(&v6_nbr.distribute_list_out);
    }
    if v6_nbr.filter_list_in.is_some() {
        nbr.filter_list_in.clone_from(&v6_nbr.filter_list_in);
    }
    if v6_nbr.filter_list_out.is_some() {
        nbr.filter_list_out.clone_from(&v6_nbr.filter_list_out);
    }
    nbr.next_hop_self |= v6_nbr.next_hop_self;
    nbr.route_reflector_client |= v6_nbr.route_reflector_client;
    nbr.send_community |= v6_nbr.send_community;
    nbr.send_extended_community |= v6_nbr.send_extended_community;
    nbr.soft_reconfiguration_inbound |= v6_nbr.soft_reconfiguration_inbound;
    nbr.default_originate |= v6_nbr.default_originate;
    if v6_nbr.default_originate_route_map.is_some() {
        nbr.default_originate_route_map
            .clone_from(&v6_nbr.default_originate_route_map);
    }
    if v6_nbr.allowas_in.is_some() {
        nbr.allowas_in = v6_nbr.allowas_in;
    }
    nbr.as_override |= v6_nbr.as_override;
    if v6_nbr.weight.is_some() {
        nbr.weight = v6_nbr.weight;
    }
    if v6_nbr.maximum_prefix.is_some() {
        nbr.maximum_prefix = v6_nbr.maximum_prefix;
    }
    nbr.add_path_send |= v6_nbr.add_path_send;
    nbr.add_path_receive |= v6_nbr.add_path_receive;
    nbr.remove_private_as |= v6_nbr.remove_private_as;
}

pub fn collect_effective_neighbors_with_dynamic(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    snapshot: &NetworkSnapshot,
) -> Vec<BgpNeighbor> {
    let mut out: BTreeMap<IpAddr, BgpNeighbor> = BTreeMap::new();
    for (&ip, nbr) in &bgp.neighbors {
        let mut resolved = bgp.effective_neighbor(nbr);
        apply_ipv6_af_overlay(bgp, &mut resolved);
        out.insert(ip, resolved);
    }
    if !bgp.interface_neighbors.is_empty()
        && let Some(l1) = snapshot.synthesize_layer1()
    {
        materialize_bgp_interface_neighbors(
            device_name,
            device_model,
            bgp,
            snapshot,
            &l1,
            &mut out,
        );
    }
    if bgp.dynamic_peer_ranges.is_empty() {
        return out.into_values().collect();
    }

    let local_ips: BTreeSet<IpAddr> = collect_device_vrf_ips(device_model, &bgp.vrf);
    for (peer_name, peer_dev) in snapshot.devices() {
        if peer_name == device_name {
            continue;
        }
        for peer_bgp in &peer_dev.neutral.routing.bgp_processes {
            for peer_nbr in peer_bgp.neighbors.values() {
                if !local_ips.contains(&peer_nbr.peer_ip) {
                    continue;
                }
                let effective_peer_nbr = peer_bgp.effective_neighbor(peer_nbr);
                let peer_ips =
                    collect_peer_source_ips(&peer_dev.neutral, &peer_bgp.vrf, &effective_peer_nbr);
                for peer_ip in peer_ips {
                    if out.contains_key(&peer_ip) {
                        continue;
                    }
                    if let Some(range) = bgp
                        .dynamic_peer_ranges
                        .iter()
                        .find(|r| prefix_contains(r.listen_range, peer_ip))
                    {
                        let mut dyn_nbr = BgpNeighbor::new(peer_ip);
                        dyn_nbr.peer_group = Some(range.peer_group.clone());
                        let mut resolved = bgp.effective_neighbor(&dyn_nbr);
                        if resolved.remote_as.is_none() {
                            resolved.remote_as = Some(peer_bgp.local_as);
                        }
                        out.insert(peer_ip, resolved);
                    }
                }
            }
        }
    }

    out.into_values().collect()
}

pub(super) fn materialize_bgp_interface_neighbors(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    snapshot: &NetworkSnapshot,
    l1: &hier_config_topology::Layer1Topology,
    out: &mut BTreeMap<IpAddr, BgpNeighbor>,
) {
    for (ifname, if_nbr) in &bgp.interface_neighbors {
        let Some(local_if) = device_model.interfaces.get(ifname) else {
            continue;
        };
        if !local_if.is_enabled() {
            continue;
        }
        let local_ll = IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
            device_name,
            ifname,
        ));
        let mut member_ports: Vec<&str> = vec![ifname.as_str()];
        for cand in device_model.interfaces.values() {
            if cand.is_enabled() && cand.bundle_id() == Some(ifname.as_str()) {
                member_ports.push(cand.name.as_str());
            }
        }
        for port in member_ports {
            let ep =
                hier_config_topology::NodeInterface::new(device_name.to_string(), port.to_string());
            for peer_ep in l1.neighbors(&ep) {
                let Some(peer_dev) = snapshot.devices().get(&peer_ep.node) else {
                    continue;
                };
                let Some(peer_ifname) =
                    resolve_routed_iface_name(&peer_dev.neutral, &peer_ep.interface)
                else {
                    continue;
                };
                let Some(peer_bgp) = peer_dev
                    .neutral
                    .routing
                    .bgp_processes
                    .iter()
                    .find(|pb| pb.interface_neighbors.contains_key(peer_ifname))
                else {
                    continue;
                };
                let peer_ll = IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
                    &peer_ep.node,
                    peer_ifname,
                ));
                if out.contains_key(&peer_ll) {
                    continue;
                }
                let mut raw = BgpNeighbor::new(peer_ll);
                raw.local_address = Some(local_ll);
                raw.peer_group.clone_from(&if_nbr.peer_group);
                raw.remote_as = if_nbr.remote_as;
                raw.extended_nexthop = if_nbr.extended_nexthop;
                raw.activated = Some(true);
                let mut resolved = bgp.effective_neighbor(&raw);
                resolved.local_address = Some(local_ll);
                resolved.extended_nexthop |= if_nbr.extended_nexthop;
                if resolved.remote_as.is_none() {
                    let peer_presented = peer_bgp.confederation_id.unwrap_or(peer_bgp.local_as);
                    let local_presented = bgp.confederation_id.unwrap_or(bgp.local_as);
                    if !if_nbr.remote_as_external || peer_presented != local_presented {
                        resolved.remote_as = Some(peer_presented);
                    }
                }
                out.insert(peer_ll, resolved);
            }
        }
    }
}

pub(super) fn resolve_routed_iface_name<'a>(
    model: &'a NeutralConfig,
    ifname: &'a str,
) -> Option<&'a str> {
    let mut cur = model.interfaces.get(ifname)?;
    if !cur.is_enabled() {
        return None;
    }
    for _ in 0..4 {
        let Some(bundle) = cur.bundle_id() else {
            break;
        };
        cur = model.interfaces.get(bundle)?;
        if !cur.is_enabled() {
            return None;
        }
    }
    Some(cur.name.as_str())
}

pub(super) fn collect_peer_source_ips(
    config: &NeutralConfig,
    vrf: &str,
    peer_nbr: &BgpNeighbor,
) -> BTreeSet<IpAddr> {
    if let Some(ip) = peer_nbr.local_address {
        return BTreeSet::from([ip]);
    }
    if let Some(src_iface) = &peer_nbr.update_source {
        let mut ips = BTreeSet::new();
        if let Some(iface) = config.interfaces.get(src_iface)
            && iface.is_enabled()
        {
            for p in iface.ipv4_addresses() {
                ips.insert(IpAddr::V4(p.addr()));
            }
            for p in iface.ipv6_addresses() {
                ips.insert(IpAddr::V6(p.addr()));
            }
        }
        return ips;
    }
    let session_vrf = peer_nbr.session_vrf.as_deref().unwrap_or(vrf);
    collect_device_vrf_ips(config, session_vrf)
}

pub(super) fn collect_device_vrf_ips(config: &NeutralConfig, vrf: &str) -> BTreeSet<IpAddr> {
    let mut ips = BTreeSet::new();
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        for p in iface.ipv4_addresses() {
            ips.insert(IpAddr::V4(p.addr()));
        }
        for p in iface.ipv6_addresses() {
            ips.insert(IpAddr::V6(p.addr()));
        }
    }
    ips
}

pub(super) fn select_bgp_multipath_cached(
    bgp: &BgpProcess,
    ranked_routes: &[ConvBgpRoute],
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> Vec<ConvBgpRoute> {
    let Some(best) = ranked_routes.first() else {
        return Vec::new();
    };
    let max_paths = if best.is_ebgp {
        bgp.maximum_paths_eibgp
            .or(bgp.maximum_paths_ebgp)
            .or(bgp.maximum_paths)
            .unwrap_or(1)
            .max(1) as usize
    } else {
        bgp.maximum_paths_eibgp
            .or(bgp.maximum_paths_ibgp)
            .or(bgp.maximum_paths)
            .unwrap_or(1)
            .max(1) as usize
    };
    if max_paths <= 1 || best.locally_originated || ranked_routes.len() <= 1 {
        return Vec::new();
    }

    let missing_med_as_worst = bgp.bestpath_med_missing_as_worst;
    let best_med = effective_bgp_med(best.med, missing_med_as_worst);
    let best_igp =
        cached_igp_cost(local_rib, route_arena, best.next_hop, igp_cost_cache).unwrap_or(u32::MAX);
    let allow_eibgp = bgp.maximum_paths_eibgp.is_some();
    let mut winners: Vec<ConvBgpRoute> = Vec::new();
    for candidate in ranked_routes.iter().skip(1) {
        if winners.len() >= max_paths {
            break;
        }
        let primary_attrs_match = candidate.locally_originated == best.locally_originated
            && candidate.weight == best.weight
            && candidate.local_preference == best.local_preference
            && candidate.as_path().len() == best.as_path().len();
        let med_ok = if bgp.always_compare_med || med_leading_as(candidate) == med_leading_as(best)
        {
            effective_bgp_med(candidate.med, missing_med_as_worst) == best_med
        } else {
            true
        };
        let secondary_attrs_match = candidate.origin == best.origin
            && med_ok
            && cached_igp_cost(local_rib, route_arena, candidate.next_hop, igp_cost_cache)
                .unwrap_or(u32::MAX)
                == best_igp;
        if !primary_attrs_match || !secondary_attrs_match {
            continue;
        }
        if !allow_eibgp && candidate.is_ebgp != best.is_ebgp {
            continue;
        }
        if !bgp.multipath_relax && candidate.as_path() != best.as_path() {
            continue;
        }
        if winners.is_empty() {
            winners.push(best.clone());
        }
        winners.push(candidate.clone());
    }
    if winners.len() > 2 {
        winners[1..].sort_by(|a, b| {
            a.origin_router_id
                .cmp(&b.origin_router_id)
                .then_with(|| a.peer_ip.cmp(&b.peer_ip))
                .then_with(|| a.next_hop.cmp(&b.next_hop))
                .then_with(|| a.as_path().cmp(b.as_path()))
        });
    }
    winners
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BgpSessionKind {
    Ibgp,
    IntraConfedEbgp,
    ExternalEbgp,
}

pub(super) fn classify_bgp_session(
    local_bgp: &BgpProcess,
    local_nbr: &BgpNeighbor,
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
) -> Option<(BgpSessionKind, u32, u32)> {
    let local_remote_as = local_nbr.remote_as?;
    let peer_remote_as = peer_nbr.remote_as?;

    // Check intra-confederation peering first (RFC 5065): both routers share the same
    // confederation_id and explicitly peer using member ASNs.
    if let (Some(l_cid), Some(p_cid)) = (local_bgp.confederation_id, peer_bgp.confederation_id)
        && l_cid == p_cid
        && local_nbr.local_as.is_none()
        && peer_nbr.local_as.is_none()
        && local_remote_as == peer_bgp.local_as
        && peer_remote_as == local_bgp.local_as
    {
        if local_bgp.local_as == peer_bgp.local_as {
            return Some((BgpSessionKind::Ibgp, local_bgp.local_as, peer_bgp.local_as));
        }
        if local_bgp.confederation_peers.contains(&peer_bgp.local_as)
            && peer_bgp.confederation_peers.contains(&local_bgp.local_as)
        {
            return Some((
                BgpSessionKind::IntraConfedEbgp,
                local_bgp.local_as,
                peer_bgp.local_as,
            ));
        }
    }

    // External or normal iBGP peering: each router presents `nbr.local_as`, else
    // `confederation_id` (if configured), else `bgp.local_as`.
    let local_presented_as = local_nbr
        .local_as
        .or(local_bgp.confederation_id)
        .unwrap_or(local_bgp.local_as);
    let peer_presented_as = peer_nbr
        .local_as
        .or(peer_bgp.confederation_id)
        .unwrap_or(peer_bgp.local_as);

    // Also allow pure iBGP inside a confederation member AS when remote_as == local_as.
    if local_bgp.local_as == peer_bgp.local_as
        && local_nbr.local_as.is_none()
        && peer_nbr.local_as.is_none()
        && local_remote_as == local_bgp.local_as
        && peer_remote_as == peer_bgp.local_as
    {
        return Some((BgpSessionKind::Ibgp, local_bgp.local_as, peer_bgp.local_as));
    }

    if local_remote_as != peer_presented_as || peer_remote_as != local_presented_as {
        return None;
    }

    let kind = if local_presented_as == peer_presented_as {
        BgpSessionKind::Ibgp
    } else {
        BgpSessionKind::ExternalEbgp
    };
    Some((kind, local_presented_as, peer_presented_as))
}

pub(super) fn find_peer_neighbor_including_dynamic(
    peer_node: &str,
    peer_bgp: &BgpProcess,
    peer_target_ip: IpAddr,
    local_ip: IpAddr,
    local_presented_as: u32,
) -> Option<BgpNeighbor> {
    if let Some(raw) = peer_bgp.neighbors.get(&local_ip) {
        let mut resolved = peer_bgp.effective_neighbor(raw);
        apply_ipv6_af_overlay(peer_bgp, &mut resolved);
        return Some(resolved);
    }
    if !peer_bgp.interface_neighbors.is_empty()
        && matches!(local_ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
        && let Some((_, if_nbr)) = peer_bgp.interface_neighbors.iter().find(|(ifname, _)| {
            IpAddr::V6(hier_config_topology::deterministic_link_local_ipv6(
                peer_node, ifname,
            )) == peer_target_ip
        })
    {
        let mut raw = BgpNeighbor::new(local_ip);
        raw.local_address = Some(peer_target_ip);
        raw.peer_group.clone_from(&if_nbr.peer_group);
        raw.remote_as = if_nbr.remote_as;
        raw.extended_nexthop = if_nbr.extended_nexthop;
        raw.activated = Some(true);
        let mut resolved = peer_bgp.effective_neighbor(&raw);
        resolved.local_address = Some(peer_target_ip);
        resolved.extended_nexthop |= if_nbr.extended_nexthop;
        if resolved.remote_as.is_none() {
            let peer_presented = peer_bgp.confederation_id.unwrap_or(peer_bgp.local_as);
            if !if_nbr.remote_as_external || local_presented_as != peer_presented {
                resolved.remote_as = Some(local_presented_as);
            }
        }
        return Some(resolved);
    }
    let range = peer_bgp
        .dynamic_peer_ranges
        .iter()
        .find(|r| prefix_contains(r.listen_range, local_ip))?;
    let mut dyn_nbr = BgpNeighbor::new(local_ip);
    dyn_nbr.peer_group = Some(range.peer_group.clone());
    let mut resolved = peer_bgp.effective_neighbor(&dyn_nbr);
    if resolved.remote_as.is_none() {
        resolved.remote_as = Some(local_presented_as);
    }
    Some(resolved)
}

pub(super) struct MatchedBgpPeer<'a> {
    pub(super) node: &'a str,
    pub(super) vrf: &'a str,
    pub(super) session_vrf: &'a str,
    pub(super) dev: &'a hier_config_ir::NeutralDeviceConfig,
    pub(super) bgp: &'a BgpProcess,
    pub(super) nbr: Cow<'a, BgpNeighbor>,
    pub(super) session_kind: BgpSessionKind,
    pub(super) local_as_seen: u32,
    pub(super) peer_as_seen: u32,
}

pub(super) fn precompute_static_peer_resolution(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    snapshot: &NetworkSnapshot,
    ip_owner_index: &IpOwnerIndex,
) -> StaticPeerResolution {
    if !nbr.is_enabled() || nbr.remote_as.is_none() {
        return StaticPeerResolution::NoPeer;
    }
    let local_session_vrf = nbr.session_vrf.as_deref().unwrap_or(bgp.vrf.as_str());
    let Some(local_ip) = resolve_static_local_bgp_ip(device_model, local_session_vrf, nbr) else {
        return StaticPeerResolution::Dynamic;
    };
    let Some(peer) = find_matching_bgp_peer(
        device_name,
        local_session_vrf,
        local_ip,
        bgp,
        nbr,
        snapshot,
        ip_owner_index,
    ) else {
        return StaticPeerResolution::NoPeer;
    };
    let peer_proc_idx = peer
        .dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .position(|p| std::ptr::eq(p, peer.bgp))
        .unwrap_or(0);
    let peer_router_id = effective_bgp_router_id(&peer.dev.neutral, peer.bgp);
    let cross_vrf_direct = peer.session_vrf != local_session_vrf
        && ip_in_same_subnet(device_model, local_session_vrf, local_ip, nbr.peer_ip);
    StaticPeerResolution::Matched(Box::new(PrecomputedPeerMatch {
        local_ip,
        peer_node: peer.node.to_string(),
        peer_vrf: peer.vrf.to_string(),
        peer_session_vrf: peer.session_vrf.to_string(),
        peer_proc_idx,
        peer_nbr: peer.nbr.into_owned(),
        peer_router_id,
        session_kind: peer.session_kind,
        local_as_seen: peer.local_as_seen,
        peer_as_seen: peer.peer_as_seen,
        cross_vrf_direct,
    }))
}

pub(super) fn find_matching_bgp_peer<'a>(
    device_name: &str,
    local_session_vrf: &str,
    local_ip: IpAddr,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
    snapshot: &'a NetworkSnapshot,
    ip_owner_index: &'a IpOwnerIndex,
) -> Option<MatchedBgpPeer<'a>> {
    let owners = ip_owner_index.get(&nbr.peer_ip)?;
    let local_presented_as = nbr
        .local_as
        .or(bgp.confederation_id)
        .unwrap_or(bgp.local_as);
    let same_vrf_owners = owners
        .iter()
        .filter(|(cand_vrf, _)| cand_vrf == local_session_vrf)
        .map(|(cand_vrf, node)| (node.as_str(), cand_vrf.as_str()));
    let cross_vrf_owners = owners
        .iter()
        .filter(|(cand_vrf, _)| cand_vrf != local_session_vrf)
        .map(|(cand_vrf, node)| (node.as_str(), cand_vrf.as_str()));

    same_vrf_owners
        .chain(cross_vrf_owners)
        .find_map(|(candidate_node, candidate_vrf)| {
            if candidate_node == device_name {
                return None;
            }
            let (node_key, dev) = snapshot.devices().get_key_value(candidate_node)?;
            for p_bgp in &dev.neutral.routing.bgp_processes {
                let Some(resolved_p_nbr) = find_peer_neighbor_including_dynamic(
                    candidate_node,
                    p_bgp,
                    nbr.peer_ip,
                    local_ip,
                    local_presented_as,
                ) else {
                    continue;
                };
                let peer_session_vrf = resolved_p_nbr
                    .session_vrf
                    .as_deref()
                    .unwrap_or(p_bgp.vrf.as_str());
                if peer_session_vrf != candidate_vrf {
                    continue;
                }
                if !resolved_p_nbr.is_enabled() || nbr.password != resolved_p_nbr.password {
                    continue;
                }
                if let Some((session_kind, local_as_seen, peer_as_seen)) =
                    classify_bgp_session(bgp, nbr, p_bgp, &resolved_p_nbr)
                {
                    let session_vrf = if resolved_p_nbr.session_vrf.is_some() {
                        candidate_vrf
                    } else {
                        p_bgp.vrf.as_str()
                    };
                    return Some(MatchedBgpPeer {
                        node: node_key.as_str(),
                        vrf: p_bgp.vrf.as_str(),
                        session_vrf,
                        dev,
                        bgp: p_bgp,
                        nbr: Cow::Owned(resolved_p_nbr),
                        session_kind,
                        local_as_seen,
                        peer_as_seen,
                    });
                }
            }
            None
        })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn collect_peer_bgp_routes<'a>(
    device_name: &str,
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    local_router_id: Ipv4Addr,
    nbr: &BgpNeighbor,
    static_peer: Option<&'a StaticPeerResolution>,
    local_rib: Option<&PackedVrfRib>,
    local_conditions: &Arc<BTreeSet<String>>,
    snapshot: &'a NetworkSnapshot,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    prev_bgp: &PackedBgpTableMap,
    prev_bgp_all_overrides: &PackedBgpTableMap,
    peer_export_cache: Option<&PeerExportCache>,
    ip_owner_index: &'a IpOwnerIndex,
    direct_l3_pairs: &DirectL3Pairs,
    compiled_policies: Option<&CompiledPolicyStore>,
    nh_cache: &mut BgpNhResolutionCache,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    if !nbr.is_enabled() || nbr.remote_as.is_none() {
        return;
    }
    let vrf = &bgp.vrf;
    let local_session_vrf = nbr.session_vrf.as_deref().unwrap_or(vrf.as_str());
    let local_session_rib = if local_session_vrf == vrf.as_str() {
        local_rib
    } else {
        packed_ribs
            .get(device_name)
            .and_then(|m| m.get(local_session_vrf))
    };

    let (local_ip, peer, peer_router_id, cross_vrf_direct) = match static_peer {
        Some(StaticPeerResolution::NoPeer) => return,
        Some(StaticPeerResolution::Matched(m)) => {
            let Some(dev) = snapshot.devices().get(&m.peer_node) else {
                return;
            };
            let peer_bgp = &dev.neutral.routing.bgp_processes[m.peer_proc_idx];
            let peer = MatchedBgpPeer {
                node: m.peer_node.as_str(),
                vrf: m.peer_vrf.as_str(),
                session_vrf: m.peer_session_vrf.as_str(),
                dev,
                bgp: peer_bgp,
                nbr: Cow::Borrowed(&m.peer_nbr),
                session_kind: m.session_kind,
                local_as_seen: m.local_as_seen,
                peer_as_seen: m.peer_as_seen,
            };
            (m.local_ip, peer, m.peer_router_id, m.cross_vrf_direct)
        }
        Some(StaticPeerResolution::Dynamic) | None => {
            let Some(local_ip) = resolve_local_bgp_ip_packed(
                device_model,
                local_session_vrf,
                nbr,
                local_session_rib,
                route_arena,
            ) else {
                return;
            };
            let Some(peer) = find_matching_bgp_peer(
                device_name,
                local_session_vrf,
                local_ip,
                bgp,
                nbr,
                snapshot,
                ip_owner_index,
            ) else {
                return;
            };
            let peer_router_id = effective_bgp_router_id(&peer.dev.neutral, peer.bgp);
            let cross_vrf_direct = peer.session_vrf != local_session_vrf
                && ip_in_same_subnet(device_model, local_session_vrf, local_ip, nbr.peer_ip);
            (local_ip, peer, peer_router_id, cross_vrf_direct)
        }
    };

    let peer_loc_opt = bgp_table_get(prev_bgp, peer.node, peer.vrf);
    if !peer.nbr.default_originate
        && !peer.bgp.export_active_rib_routes
        && peer_loc_opt.is_none_or(PackedBgpTable::is_empty)
    {
        return;
    }

    let is_ebgp = peer.session_kind != BgpSessionKind::Ibgp;
    let peer_rib = packed_ribs.get(peer.node).and_then(|m| m.get(peer.vrf));
    let peer_session_rib = if peer.session_vrf == peer.vrf {
        peer_rib
    } else {
        packed_ribs
            .get(peer.node)
            .and_then(|m| m.get(peer.session_vrf))
    };
    let mut session_igp_cache = FxHashMap::default();
    let reachable_cache = if local_session_vrf == vrf.as_str() {
        &mut nh_cache.igp_cost
    } else {
        &mut session_igp_cache
    };
    if !cross_vrf_direct
        && !bgp_session_reachable(
            local_session_vrf,
            local_ip,
            nbr,
            &peer.nbr,
            is_ebgp,
            local_session_rib,
            peer_session_rib,
            route_arena,
            direct_l3_pairs,
            reachable_cache,
        )
    {
        return;
    }

    let peer_conditions = compute_satisfied_route_conditions(
        peer.node,
        &peer.dev.neutral,
        packed_ribs,
        prev_bgp,
        route_arena,
    );
    let eval = BgpSessionEval {
        session_kind: peer.session_kind,
        local_as_seen: peer.local_as_seen,
        peer_as_seen: peer.peer_as_seen,
        local_ip,
        local_router_id,
        bgp,
        nbr,
        device_model,
        local_conditions,
        peer_bgp: peer.bgp,
        peer_nbr: &peer.nbr,
        peer_model: &peer.dev.neutral,
        peer_vrf: peer.vrf,
        peer_conditions: &peer_conditions,
        peer_router_id,
        local_rib,
        route_arena,
        compiled_policies,
        direct_l3_pairs,
    };

    if peer.nbr.default_originate
        && let Some(default_route) =
            eval.evaluate_default_originate(peer_rib, peer_loc_opt, nh_cache, attr_cache)
    {
        candidates
            .entry(default_route.prefix)
            .or_default()
            .push(default_route);
    }

    if let Some(peer_loc) = peer_loc_opt {
        if peer.nbr.add_path_send && nbr.add_path_receive {
            let peer_all = bgp_table_get(prev_bgp_all_overrides, peer.node, peer.vrf);
            eval.ingest_peer_advertisements(
                peer_loc.iter().flat_map(|entry| {
                    let (tbl, slice) = peer_all
                        .and_then(|t| {
                            let s = t.lookup_prefix_id(entry.prefix);
                            (!s.is_empty()).then_some((t, s))
                        })
                        .unwrap_or_else(|| (peer_loc, std::slice::from_ref(entry)));
                    slice.iter().map(move |&e| (tbl, e))
                }),
                nh_cache,
                attr_cache,
                candidates,
            );
        } else if peer.session_kind == BgpSessionKind::Ibgp && peer.nbr.advertise_external {
            let peer_all = bgp_table_get(prev_bgp_all_overrides, peer.node, peer.vrf);
            eval.ingest_peer_advertisements(
                peer_loc.iter().flat_map(|&entry| {
                    let extra_ebgp = route_arena
                        .path_attrs
                        .get(entry.attr)
                        .filter(|attrs| !attrs.is_ebgp && !attrs.locally_originated)
                        .and(peer_all)
                        .and_then(|all_tbl| {
                            all_tbl
                                .lookup_prefix_id(entry.prefix)
                                .iter()
                                .copied()
                                .find(|e| {
                                    route_arena
                                        .path_attrs
                                        .get(e.attr)
                                        .is_some_and(|a| a.is_ebgp)
                                })
                                .map(|ebgp_entry| (all_tbl, ebgp_entry))
                        });
                    std::iter::once((peer_loc, entry)).chain(extra_ebgp)
                }),
                nh_cache,
                attr_cache,
                candidates,
            );
        } else if let Some(cached_entries) = peer_export_cache.and_then(|cache| {
            if (peer.nbr.export_policy.is_none() && peer.nbr.export_policy_chain.is_empty())
                || peer.nbr.filter_list_out.is_some()
                || !peer.nbr.conditional_advertisements.is_empty()
            {
                return None;
            }
            cache.get(
                peer.node,
                peer.vrf,
                peer.nbr.export_policy.as_deref(),
                &peer.nbr.export_policy_chain,
            )
        }) {
            eval.ingest_cached_peer_advertisements(
                cached_entries,
                nh_cache,
                attr_cache,
                candidates,
            );
        } else {
            eval.ingest_peer_advertisements(
                peer_loc.iter().map(|&e| (peer_loc, e)),
                nh_cache,
                attr_cache,
                candidates,
            );
        }
    }

    if peer.bgp.export_active_rib_routes
        && (peer.nbr.export_policy.is_some() || !peer.nbr.export_policy_chain.is_empty())
        && let Some(active_peer_rib) = peer_rib
    {
        eval.export_peer_active_rib_routes(active_peer_rib, nh_cache, attr_cache, candidates);
    } else if peer.vrf != DEFAULT_VRF
        && peer.session_kind == BgpSessionKind::ExternalEbgp
        && let Some(active_peer_rib) = peer_rib
    {
        let default_lp = effective_default_local_pref(peer.bgp);
        for entry in active_peer_rib.iter() {
            if entry.protocol() != RouteProtocol::EvpnType5 {
                continue;
            }
            let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let (metric, tag) = active_peer_rib.decode_metric_tag(*entry);
            eval.export_single_active_rib_candidate(
                prefix,
                metric,
                tag,
                BgpOrigin::Igp,
                "bgp",
                (Some(hier_config_ir::RouteSourceProtocol::Bgp), false),
                &[],
                None,
                None,
                None,
                default_lp,
                nh_cache,
                attr_cache,
                candidates,
            );
        }
    }
}
