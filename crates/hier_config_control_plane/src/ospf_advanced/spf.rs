use super::{
    BTreeMap, BTreeSet, CompactNextHop, DirtyPrefixBitset, FxHashMap, FxHashSet, IpAddr, IpPrefix,
    NetworkSnapshot, NeutralConfig, OSPF_DEFAULT_ORIGINATE_METRIC,
    OSPF_DEFAULT_REDISTRIBUTE_METRIC, OSPF_MAX_METRIC_COST, OspfAdvancedConfig, OspfAreaType,
    OspfContext, OspfDeltaCsr, OspfDeltaRoute, OspfExternalMetricType, OspfIncomingAdjacency,
    OspfNextHop, OspfNodeMeta, OspfProcess, OspfRedistributePolicy, OspfRedistributeSource,
    OspfRouteEntry, OspfRouteKind, OspfState, OspfTable, OspfTableStorage, PackedVrfRib,
    PrefixedOspfRoute, ResolvedAreaRange, RibNextHop, RibRoute, RouteArena, RoutePolicyContext,
    RouteProtocol, RouteSourceProtocol, SynthesizedTopology, VrfRib, default_ipv4_prefix,
    effective_area_type, evaluate_route_policy_with_acls, fingerprint_ospf_table,
    hash_dynamic_route, ipv4_range_covers, process_advanced,
};

struct DynamicOriginations {
    per_node: FxHashMap<usize, Vec<PrefixedOspfRoute>>,
    fingerprint: (usize, u128),
}

fn collect_dynamic_originations(
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
) -> DynamicOriginations {
    let mut per_node: FxHashMap<usize, Vec<PrefixedOspfRoute>> = FxHashMap::default();
    let mut total_count: usize = 0;
    let mut acc: u128 = 0;

    for (idx, node) in ctx.nodes.iter().enumerate() {
        if !node.has_dynamic_originations {
            continue;
        }
        let Some(device) = snapshot.devices().get(&node.device_name) else {
            continue;
        };
        let Some(vrf_rib) = ribs.get(&node.device_name).and_then(|m| m.get(&node.vrf)) else {
            continue;
        };
        let mut dyn_buf = Vec::new();
        for (&proc_idx, active_areas) in node
            .process_indices
            .iter()
            .zip(node.active_areas_per_proc.iter())
        {
            let ospf = &device.neutral.routing.ospf_processes[proc_idx];
            let adv = process_advanced(&device.neutral, ospf);
            seed_redistributed_routes(
                &device.neutral,
                ospf,
                adv,
                active_areas,
                vrf_rib,
                &mut dyn_buf,
            );
            seed_default_information_originate(
                &device.neutral,
                ospf,
                adv,
                active_areas,
                vrf_rib,
                &mut dyn_buf,
            );
        }
        if !dyn_buf.is_empty() {
            total_count += dyn_buf.len();
            for (prefix, entry) in &dyn_buf {
                acc = acc.wrapping_add(hash_dynamic_route(idx, *prefix, entry));
            }
            per_node.insert(idx, dyn_buf);
        }
    }

    DynamicOriginations {
        per_node,
        fingerprint: (total_count, acc),
    }
}

fn collect_dynamic_originations_packed(
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
) -> DynamicOriginations {
    let mut per_node: FxHashMap<usize, Vec<PrefixedOspfRoute>> = FxHashMap::default();
    let mut total_count: usize = 0;
    let mut acc: u128 = 0;

    for (idx, node) in ctx.nodes.iter().enumerate() {
        if !node.has_dynamic_originations {
            continue;
        }
        let Some(device) = snapshot.devices().get(&node.device_name) else {
            continue;
        };
        let Some(packed_rib) = packed_ribs
            .get(&node.device_name)
            .and_then(|m| m.get(&node.vrf))
        else {
            continue;
        };
        let mut dyn_buf = Vec::new();
        for (&proc_idx, active_areas) in node
            .process_indices
            .iter()
            .zip(node.active_areas_per_proc.iter())
        {
            let ospf = &device.neutral.routing.ospf_processes[proc_idx];
            let adv = process_advanced(&device.neutral, ospf);
            seed_redistributed_routes_packed(
                &device.neutral,
                ospf,
                adv,
                active_areas,
                packed_rib,
                route_arena,
                &mut dyn_buf,
            );
            seed_default_information_originate_packed(
                &device.neutral,
                ospf,
                adv,
                active_areas,
                packed_rib,
                route_arena,
                &mut dyn_buf,
            );
        }
        if !dyn_buf.is_empty() {
            total_count += dyn_buf.len();
            for (prefix, entry) in &dyn_buf {
                acc = acc.wrapping_add(hash_dynamic_route(idx, *prefix, entry));
            }
            per_node.insert(idx, dyn_buf);
        }
    }

    DynamicOriginations {
        per_node,
        fingerprint: (total_count, acc),
    }
}

/// Converges per-`(device, vrf)` OSPF tables in-place directly from packed RIBs
/// without materializing unpacked [`VrfRib`]s for ASBR dynamic originations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn step_ospf_state_in_place_packed(
    iter: usize,
    max_steps: usize,
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    state: &mut OspfState,
    dirty_devices: Option<&FxHashSet<String>>,
) -> FxHashSet<String> {
    if iter > 1 && !ctx.any_dynamic_originations {
        state.clear_changed();
        return FxHashSet::default();
    }
    if iter > 1
        && let Some(dirty) = dirty_devices
        && !ctx
            .nodes
            .iter()
            .any(|n| n.has_dynamic_originations && dirty.contains(&n.device_name))
    {
        state.clear_changed();
        return FxHashSet::default();
    }

    let dyn_orig = if ctx.any_dynamic_originations {
        let collected =
            collect_dynamic_originations_packed(ctx, snapshot, packed_ribs, route_arena);
        if iter > 1 && state.last_dynamic_fp == Some(collected.fingerprint) {
            state.clear_changed();
            return FxHashSet::default();
        }
        state.last_dynamic_fp = Some(collected.fingerprint);
        Some(collected.per_node)
    } else {
        None
    };

    converge_ospf_state_in_place(ctx, max_steps, dyn_orig, state);
    state.changed_devices(ctx)
}

/// Converges per-`(device, vrf)` OSPF tables in-place without double-buffering
/// the full fabric [`OspfState`], returning the set of device names whose OSPF
/// tables changed.
///
/// On `iter > 1`, skips convergence entirely when no dynamic-origination node is
/// dirty or when redistributed / default-originate inputs are unchanged.
pub(crate) fn step_ospf_state_in_place(
    iter: usize,
    max_steps: usize,
    ctx: &OspfContext,
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    state: &mut OspfState,
    dirty_devices: Option<&FxHashSet<String>>,
) -> FxHashSet<String> {
    if iter > 1 && !ctx.any_dynamic_originations {
        state.clear_changed();
        return FxHashSet::default();
    }
    if iter > 1
        && let Some(dirty) = dirty_devices
        && !ctx
            .nodes
            .iter()
            .any(|n| n.has_dynamic_originations && dirty.contains(&n.device_name))
    {
        state.clear_changed();
        return FxHashSet::default();
    }

    let dyn_orig = if ctx.any_dynamic_originations {
        let collected = collect_dynamic_originations(ctx, snapshot, ribs);
        if iter > 1 && state.last_dynamic_fp == Some(collected.fingerprint) {
            state.clear_changed();
            return FxHashSet::default();
        }
        state.last_dynamic_fp = Some(collected.fingerprint);
        Some(collected.per_node)
    } else {
        None
    };

    converge_ospf_state_in_place(ctx, max_steps, dyn_orig, state);
    state.changed_devices(ctx)
}

pub(super) fn converge_ospf_state_in_place(
    ctx: &OspfContext,
    max_steps: usize,
    dyn_orig: Option<FxHashMap<usize, Vec<PrefixedOspfRoute>>>,
    state: &mut OspfState,
) {
    let num_nodes = ctx.nodes.len();
    let default_prefix = default_ipv4_prefix();
    let default_prefix_id = state.intern_prefix(default_prefix);
    state.default_prefix_id = default_prefix_id;
    for node in &ctx.nodes {
        for (prefix, _) in &node.static_routes {
            let _ = state.intern_prefix(*prefix);
        }
        for range in &node.area_ranges {
            if !range.not_advertise {
                let _ = state.intern_prefix(IpPrefix::V4(range.prefix));
            }
        }
    }
    if let Some(dyn_map) = &dyn_orig {
        for routes in dyn_map.values() {
            for (prefix, _) in routes {
                let _ = state.intern_prefix(*prefix);
            }
        }
    }

    let resolved_ranges: Vec<Vec<ResolvedAreaRange>> = ctx
        .nodes
        .iter()
        .map(|node| {
            node.area_ranges
                .iter()
                .map(|r| ResolvedAreaRange {
                    area_id: r.area_id,
                    prefix: r.prefix,
                    prefix_id: if r.not_advertise {
                        0
                    } else {
                        state.prefix_to_id[&IpPrefix::V4(r.prefix)]
                    },
                    not_advertise: r.not_advertise,
                    cost: r.cost,
                })
                .collect()
        })
        .collect();

    let num_prefixes = state.prefixes.len();
    for (idx, table) in state.tables.iter_mut().enumerate() {
        if ctx.nodes[idx].stub_meta.is_none() {
            table.reset_for_prefix_count(num_prefixes);
        }
    }

    let mut local_defaults: Vec<Vec<OspfRouteEntry>> = vec![Vec::new(); num_nodes];
    let mut deltas = OspfDeltaCsr::new(num_nodes);

    seed_ospf_frontier(
        ctx,
        dyn_orig,
        &state.prefix_to_id,
        num_prefixes,
        default_prefix_id,
        &mut state.tables,
        &mut local_defaults,
        &mut deltas,
    );
    run_ospf_frontier_propagation(
        ctx,
        max_steps,
        num_prefixes,
        default_prefix_id,
        &state.prefixes,
        &resolved_ranges,
        &mut state.tables,
        deltas,
    );
    finalize_ospf_in_place(default_prefix_id, local_defaults, state);
}

pub(super) fn push_deduped_delta_entries(
    dst_delta: &mut Vec<OspfDeltaRoute>,
    prefix_id: u32,
    entries: &[OspfRouteEntry],
) {
    let start = dst_delta.len();
    for entry in entries {
        let cand = OspfDeltaRoute::from_entry(prefix_id, entry);
        if !dst_delta[start..].contains(&cand) {
            dst_delta.push(cand);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn seed_ospf_frontier(
    ctx: &OspfContext,
    mut dyn_orig: Option<FxHashMap<usize, Vec<PrefixedOspfRoute>>>,
    prefix_to_id: &FxHashMap<IpPrefix, u32>,
    num_prefixes: usize,
    default_prefix_id: u32,
    tables: &mut [OspfTable],
    local_defaults: &mut [Vec<OspfRouteEntry>],
    deltas: &mut OspfDeltaCsr,
) {
    let mut dirty = DirtyPrefixBitset::new(num_prefixes);
    deltas.routes.clear();
    deltas.offsets[0] = 0;
    for (idx, node) in ctx.nodes.iter().enumerate() {
        let table = &mut tables[idx];
        if let Some(stub_meta) = node.stub_meta {
            let mut local_routes: Vec<(u32, u32)> = Vec::with_capacity(node.static_routes.len());
            for (prefix, entry) in &node.static_routes {
                let prefix_id = prefix_to_id[prefix];
                if let Some(slot) = local_routes.iter_mut().find(|(pid, _)| *pid == prefix_id) {
                    if entry.cost < slot.1 {
                        slot.1 = entry.cost;
                    }
                } else {
                    local_routes.push((prefix_id, entry.cost));
                }
            }
            local_routes.sort_unstable_by_key(|&(pid, _)| pid);
            for &(prefix_id, cost) in &local_routes {
                deltas.routes.push(OspfDeltaRoute {
                    prefix_id,
                    area: stub_meta.dst_area,
                    cost,
                    forwarder_cost: 0,
                    kind: OspfRouteKind::IntraArea,
                    nssa_type7: false,
                    locally_originated: true,
                });
            }
            table.reset_for_stub(stub_meta, local_routes.into_boxed_slice());
            deltas.offsets[idx + 1] = deltas.routes.len();
            continue;
        }

        let mut seed_route = |prefix: IpPrefix, entry: OspfRouteEntry| {
            let prefix_id = prefix_to_id[&prefix];
            if prefix_id == default_prefix_id && entry.locally_originated {
                local_defaults[idx].push(entry);
                dirty.insert(default_prefix_id);
            } else if table.insert_candidate(prefix_id, entry) {
                dirty.insert(prefix_id);
            }
        };
        for (prefix, entry) in &node.static_routes {
            seed_route(*prefix, entry.clone());
        }
        if let Some(dyn_buf) = dyn_orig.as_mut().and_then(|m| m.remove(&idx)) {
            for (prefix, entry) in dyn_buf {
                seed_route(prefix, entry);
            }
        }

        dirty.drain_set_bits(|prefix_id| {
            table.push_deduped_delta(&mut deltas.routes, prefix_id);
            if prefix_id == default_prefix_id && !local_defaults[idx].is_empty() {
                push_deduped_delta_entries(
                    &mut deltas.routes,
                    default_prefix_id,
                    &local_defaults[idx],
                );
            }
        });
        deltas.offsets[idx + 1] = deltas.routes.len();
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn relax_ospf_node_chunk(
    base_idx: usize,
    nodes: &[OspfNodeMeta],
    default_prefix_id: u32,
    prefixes: &[IpPrefix],
    resolved_ranges: &[Vec<ResolvedAreaRange>],
    deltas: &OspfDeltaCsr,
    table_chunk: &mut [OspfTable],
    next_dirty_chunk: &mut [DirtyPrefixBitset],
) -> bool {
    let mut any_active = false;
    for (offset, (dst_table, dst_dirty)) in table_chunk
        .iter_mut()
        .zip(next_dirty_chunk.iter_mut())
        .enumerate()
    {
        if dst_table.is_stub() {
            continue;
        }
        let in_edges = &nodes[base_idx + offset].incoming_edges;
        if in_edges.is_empty() {
            continue;
        }
        for (adj_idx, adj) in in_edges.iter().enumerate() {
            let src_delta = deltas.node_slice(adj.src_idx);
            if src_delta.is_empty() {
                continue;
            }
            let src_ranges = &resolved_ranges[adj.src_idx];
            let src_nssa_areas = &nodes[adj.src_idx].nssa_translator_areas;
            let adj_idx_u32 = u32::try_from(adj_idx).unwrap_or(u32::MAX);
            for r in src_delta {
                let mut target_prefix_id = r.prefix_id;
                let mut eff_route = *r;
                let abr_summary_eligible = adj.src_is_abr
                    && r.kind == OspfRouteKind::IntraArea
                    && r.area != adj.dst_area
                    && !src_ranges.is_empty();
                if abr_summary_eligible
                    && let IpPrefix::V4(cand_v4) = prefixes[r.prefix_id as usize]
                    && let Some(matched) = src_ranges
                        .iter()
                        .find(|rg| rg.area_id == r.area && ipv4_range_covers(rg.prefix, cand_v4))
                {
                    if matched.not_advertise {
                        continue;
                    }
                    target_prefix_id = matched.prefix_id;
                    if let Some(explicit_cost) = matched.cost {
                        eff_route.cost = explicit_cost;
                    }
                }
                let backbone_inter_to_non_zero =
                    r.kind == OspfRouteKind::InterArea && adj.dst_area != 0 && r.area == 0;
                let is_abr_summary_crossing = adj.src_is_abr
                    && r.area != adj.dst_area
                    && (r.kind == OspfRouteKind::IntraArea || backbone_inter_to_non_zero);
                if is_abr_summary_crossing
                    && let Some(summary_cost) = adj.src_max_metric_summary_lsa
                {
                    eff_route.cost = summary_cost;
                }
                let hop_cost =
                    if is_abr_summary_crossing && adj.src_max_metric_summary_lsa.is_some() {
                        adj.dst_cost
                    } else if adj.src_max_metric && !r.locally_originated {
                        OSPF_MAX_METRIC_COST
                    } else {
                        adj.dst_cost
                    };
                let src_can_translate_nssa = r.nssa_type7 && src_nssa_areas.contains(&r.area);
                let Some((new_kind, new_nssa_type7, new_cost, new_forwarder_cost)) =
                    evaluate_propagated_route(
                        &eff_route,
                        adj.dst_area,
                        adj.effective_link_area_type,
                        adj.src_is_abr,
                        src_can_translate_nssa,
                        hop_cost,
                        default_prefix_id,
                    )
                else {
                    continue;
                };
                if target_prefix_id == default_prefix_id
                    && nodes[base_idx + offset].suppresses_learned_default
                {
                    continue;
                }
                if dst_table.insert_propagated_candidate(
                    in_edges,
                    target_prefix_id,
                    adj.dst_area,
                    new_kind,
                    new_cost,
                    new_forwarder_cost,
                    new_nssa_type7,
                    adj_idx_u32,
                ) {
                    dst_dirty.insert(target_prefix_id);
                    any_active = true;
                }
            }
        }
    }
    any_active
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_ospf_frontier_propagation(
    ctx: &OspfContext,
    max_steps: usize,
    num_prefixes: usize,
    default_prefix_id: u32,
    prefixes: &[IpPrefix],
    resolved_ranges: &[Vec<ResolvedAreaRange>],
    tables: &mut [OspfTable],
    mut deltas: OspfDeltaCsr,
) {
    if deltas.is_empty() || max_steps == 0 {
        return;
    }
    let num_nodes = ctx.nodes.len();
    let mut next_dirty: Vec<DirtyPrefixBitset> = ctx
        .nodes
        .iter()
        .map(|node| {
            if node.stub_meta.is_some() {
                DirtyPrefixBitset::new(0)
            } else {
                DirtyPrefixBitset::new(num_prefixes)
            }
        })
        .collect();
    let workers = crate::parallel_worker_count(num_nodes);

    for step in 0..max_steps {
        if deltas.is_empty() {
            break;
        }
        let any_active = if workers <= 1 {
            relax_ospf_node_chunk(
                0,
                &ctx.nodes,
                default_prefix_id,
                prefixes,
                resolved_ranges,
                &deltas,
                tables,
                &mut next_dirty,
            )
        } else {
            let chunk_size = num_nodes.div_ceil(workers);
            std::thread::scope(|s| {
                tables
                    .chunks_mut(chunk_size)
                    .zip(next_dirty.chunks_mut(chunk_size))
                    .enumerate()
                    .map(|(chunk_idx, (t_chunk, d_chunk))| {
                        let deltas_ref = &deltas;
                        let nodes_ref = &ctx.nodes;
                        s.spawn(move || {
                            relax_ospf_node_chunk(
                                chunk_idx * chunk_size,
                                nodes_ref,
                                default_prefix_id,
                                prefixes,
                                resolved_ranges,
                                deltas_ref,
                                t_chunk,
                                d_chunk,
                            )
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .fold(false, |active, h| {
                        active | h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
                    })
            })
        };

        if !any_active || step + 1 == max_steps {
            break;
        }
        deltas.materialize_from_dirty(tables, &mut next_dirty);
    }
}

fn finalize_ospf_chunk_in_place(
    default_prefix_id: u32,
    prefixes: &[IpPrefix],
    tables: &mut [OspfTable],
    local_defaults: &mut [Vec<OspfRouteEntry>],
    table_fps: &mut [(usize, u128)],
    changed: &mut [bool],
) {
    for idx in 0..tables.len() {
        let table = &mut tables[idx];
        if table.is_stub() {
            continue;
        }
        if !local_defaults[idx].is_empty() {
            let lds = std::mem::take(&mut local_defaults[idx]);
            table.append_unfiltered(default_prefix_id, lds);
        }
        table.sort_and_dedup();
        let new_fp = fingerprint_ospf_table(table, prefixes);
        let is_changed = new_fp != table_fps[idx];
        changed[idx] = is_changed;
        table_fps[idx] = new_fp;
    }
}

fn finalize_ospf_in_place(
    default_prefix_id: u32,
    mut local_defaults: Vec<Vec<OspfRouteEntry>>,
    state: &mut OspfState,
) {
    let num_nodes = state.tables.len();
    let workers = crate::parallel_worker_count(num_nodes);
    let prefixes_ref: &[IpPrefix] = &state.prefixes;
    if workers <= 1 {
        finalize_ospf_chunk_in_place(
            default_prefix_id,
            prefixes_ref,
            &mut state.tables,
            &mut local_defaults,
            &mut state.table_fps,
            &mut state.changed,
        );
    } else {
        let chunk_size = num_nodes.div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = state
                .tables
                .chunks_mut(chunk_size)
                .zip(local_defaults.chunks_mut(chunk_size))
                .zip(state.table_fps.chunks_mut(chunk_size))
                .zip(state.changed.chunks_mut(chunk_size))
                .map(|(((t_chunk, ld_chunk), fp_chunk), ch_chunk)| {
                    s.spawn(move || {
                        finalize_ospf_chunk_in_place(
                            default_prefix_id,
                            prefixes_ref,
                            t_chunk,
                            ld_chunk,
                            fp_chunk,
                            ch_chunk,
                        );
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
            }
        });
    }

    for idx in 0..num_nodes {
        if let Some(parent_idx) = state.tables[idx].stub_parent_idx() {
            let parent_fp = state.table_fps[parent_idx];
            let is_changed = state.changed[parent_idx] || state.table_fps[idx] != parent_fp;
            state.changed[idx] = is_changed;
            state.table_fps[idx] = parent_fp;
        }
    }
}

/// Borrowed view of an OSPF next-hop for zero-allocation direct [`crate::PackedVrfRib`]
/// construction.
pub(crate) enum BorrowedOspfNextHop<'a> {
    /// Adjacency index into the VRF's [`OspfVrfView::adjacencies`] sequence.
    Adjacency(usize),
    /// Discard / summary null next-hop.
    Discard,
    /// Rare fallback for non-adjacency `OspfNextHop::Other` routes.
    Other(&'a RibNextHop),
}

impl BorrowedOspfNextHop<'_> {
    pub(super) fn to_rib_next_hop(&self, incoming_edges: &[OspfIncomingAdjacency]) -> RibNextHop {
        match *self {
            Self::Adjacency(adj_idx) => {
                let adj = &incoming_edges[adj_idx];
                RibNextHop::InterfaceAndIp {
                    interface: adj.egress_iface.to_string(),
                    address: adj.peer_ip,
                }
            }
            Self::Discard => RibNextHop::Discard,
            Self::Other(nh) => nh.clone(),
        }
    }
}

fn for_each_stub_projected_route(
    prefixes: &[IpPrefix],
    default_prefix_id: u32,
    parent_table: &OspfTable,
    parent_nssa_translator_areas: &BTreeSet<u32>,
    meta: OspfStubProjectionKey,
    local_routes: &[(u32, u32)],
    mut f: impl FnMut(IpPrefix, RouteProtocol, u32),
) {
    let eval_delta = |delta: &OspfDeltaRoute| {
        let hop_cost = if meta.src_max_metric && !delta.locally_originated {
            OSPF_MAX_METRIC_COST
        } else {
            meta.dst_cost
        };
        let src_can_translate_nssa =
            delta.nssa_type7 && parent_nssa_translator_areas.contains(&delta.area);
        evaluate_propagated_route(
            delta,
            meta.dst_area,
            meta.effective_link_area_type,
            meta.src_is_abr,
            src_can_translate_nssa,
            hop_cost,
            default_prefix_id,
        )
        .map(|(new_kind, _new_nssa, new_cost, new_fc)| (new_kind, new_cost, new_fc))
    };

    parent_table.for_each_occupied(|prefix_id, entry| {
        let best = if entry.is_overflow() {
            parent_table.overflow[entry.overflow_idx()]
                .iter()
                .filter_map(|r| eval_delta(&OspfDeltaRoute::from_entry(prefix_id, r)))
                .min()
        } else {
            eval_delta(&OspfDeltaRoute::from_inline(prefix_id, entry))
        };

        let Some((new_kind, new_cost, new_fc)) = best else {
            return;
        };

        if let Ok(local_idx) = local_routes.binary_search_by_key(&prefix_id, |&(pid, _)| pid) {
            let local_cost = local_routes[local_idx].1;
            if (new_kind, new_cost, new_fc) > (OspfRouteKind::IntraArea, local_cost, 0) {
                return;
            }
        }

        f(
            prefixes[prefix_id as usize],
            new_kind.to_route_protocol(),
            new_cost,
        );
    });
}

/// Structural key identifying a stub-projected OSPF remote route table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct OspfStubProjectionKey {
    pub(crate) parent_idx: usize,
    pub(crate) dst_area: u32,
    pub(crate) effective_link_area_type: OspfAreaType,
    pub(crate) src_is_abr: bool,
    pub(crate) src_max_metric: bool,
    pub(crate) dst_cost: u32,
}

/// Visits every remote route projected from `key.parent_idx` without any per-stub
/// `local_routes` filtering (used to build shared stub templates once per unique key).
pub(crate) fn for_each_ospf_stub_template_route(
    ctx: &OspfContext,
    ospf_state: &OspfState,
    key: OspfStubProjectionKey,
    f: impl FnMut(IpPrefix, RouteProtocol, u32),
) {
    let parent_table = &ospf_state.tables[key.parent_idx];
    let parent_nssa = &ctx.nodes[key.parent_idx].nssa_translator_areas;
    for_each_stub_projected_route(
        &ospf_state.prefixes,
        ospf_state.default_prefix_id,
        parent_table,
        parent_nssa,
        key,
        &[],
        f,
    );
}

/// Read-only view over a single `(device, vrf)` converged OSPF table and its incoming adjacencies.
pub(crate) struct OspfVrfView<'a> {
    pub(super) vrf: &'a str,
    pub(super) prefixes: &'a [IpPrefix],
    pub(super) default_prefix_id: u32,
    pub(super) incoming_edges: &'a [OspfIncomingAdjacency],
    pub(super) table: &'a OspfTable,
    pub(super) parent_table: Option<&'a OspfTable>,
    pub(super) parent_nssa_translator_areas: Option<&'a BTreeSet<u32>>,
    pub(super) internal_ad: u8,
    pub(super) external_ad: u8,
}

impl<'a> OspfVrfView<'a> {
    #[inline]
    pub(crate) const fn vrf(&self) -> &'a str {
        self.vrf
    }

    /// Returns the effective administrative distance for `protocol` in this OSPF VRF.
    #[inline]
    pub(crate) const fn admin_distance_for(&self, protocol: RouteProtocol) -> u8 {
        match protocol {
            RouteProtocol::OspfE1 | RouteProtocol::OspfE2 => self.external_ad,
            _ => self.internal_ad,
        }
    }

    #[inline]
    pub(crate) fn route_count(&self) -> usize {
        self.parent_table
            .map_or_else(|| self.table.len(), OspfTable::len)
    }

    pub(crate) fn adjacencies(&self) -> impl Iterator<Item = (&'a str, IpAddr)> + 'a {
        self.incoming_edges
            .iter()
            .map(|adj| (adj.egress_iface.as_ref(), adj.peer_ip))
    }

    /// If this VRF is a single-uplink stub projection, returns its structural key,
    /// its single `(egress_iface, peer_ip)` adjacency, and its local OSPF route prefixes.
    pub(crate) fn stub_projection_info(
        &self,
    ) -> Option<(OspfStubProjectionKey, (&'a str, IpAddr), Vec<IpPrefix>)> {
        let [adj] = self.incoming_edges else {
            return None;
        };
        let OspfTableStorage::StubOf { meta, local_routes } = &self.table.storage else {
            return None;
        };
        self.parent_table?;
        let local_prefixes = local_routes
            .iter()
            .map(|&(pid, _)| self.prefixes[pid as usize])
            .collect();
        Some((
            *meta,
            (adj.egress_iface.as_ref(), adj.peer_ip),
            local_prefixes,
        ))
    }

    pub(crate) fn for_each_route(
        &self,
        mut f: impl FnMut(IpPrefix, RouteProtocol, u32, BorrowedOspfNextHop<'a>),
    ) {
        if let OspfTableStorage::StubOf { meta, local_routes } = &self.table.storage {
            if let (Some(parent_table), Some(parent_nssa)) =
                (self.parent_table, self.parent_nssa_translator_areas)
            {
                for_each_stub_projected_route(
                    self.prefixes,
                    self.default_prefix_id,
                    parent_table,
                    parent_nssa,
                    *meta,
                    local_routes,
                    |prefix, protocol, cost| {
                        f(prefix, protocol, cost, BorrowedOspfNextHop::Adjacency(0));
                    },
                );
            }
            return;
        }

        self.table
            .for_each_non_local_route(|prefix_id, protocol, cost, nh| {
                f(self.prefixes[prefix_id as usize], protocol, cost, nh);
            });
    }
}

/// Visits each non-empty converged OSPF VRF table for `device_name` without allocating `RibRoute`s.
pub(crate) fn for_each_device_ospf_vrf<'a>(
    device_name: &str,
    ctx: &'a OspfContext,
    ospf_state: &'a OspfState,
    mut f: impl FnMut(OspfVrfView<'a>),
) {
    let Some(indices) = ctx.nodes_by_device.get(device_name) else {
        return;
    };
    for &idx in indices {
        let node = &ctx.nodes[idx];
        let table = &ospf_state.tables[idx];
        let (parent_table, parent_nssa_translator_areas) =
            if let Some(parent_idx) = table.stub_parent_idx() {
                let pt = &ospf_state.tables[parent_idx];
                if pt.is_empty() {
                    continue;
                }
                (Some(pt), Some(&ctx.nodes[parent_idx].nssa_translator_areas))
            } else {
                if table.is_empty() {
                    continue;
                }
                (None, None)
            };
        f(OspfVrfView {
            vrf: node.vrf.as_str(),
            prefixes: &ospf_state.prefixes,
            default_prefix_id: ospf_state.default_prefix_id,
            incoming_edges: &node.incoming_edges,
            table,
            parent_table,
            parent_nssa_translator_areas,
            internal_ad: node.internal_ad,
            external_ad: node.external_ad,
        });
    }
}

/// Appends converged remote OSPF routes for `device_name` into `dynamic_by_vrf`.
pub(crate) fn append_ospf_rib_routes(
    device_name: &str,
    ctx: &OspfContext,
    ospf_state: &OspfState,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    for_each_device_ospf_vrf(device_name, ctx, ospf_state, |view| {
        let bucket = dynamic_by_vrf.entry(view.vrf().to_string()).or_default();
        bucket.reserve(view.route_count());
        view.for_each_route(|prefix, protocol, metric, nh| {
            bucket.push(RibRoute {
                prefix,
                protocol,
                admin_distance: view.admin_distance_for(protocol),
                metric,
                next_hop: nh.to_rib_next_hop(view.incoming_edges),
                tag: None,
            });
        });
    });
}

/// Converges `OSPFv2` across `snapshot` and `topology` and returns per-device,
/// per-VRF [`RibRoute`] lists with configured `admin_distance` and
/// `external_admin_distance` overrides applied.
#[must_use]
pub fn compute_ospf_rib_routes(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
) -> BTreeMap<String, BTreeMap<String, Vec<RibRoute>>> {
    let ctx = OspfContext::build(snapshot, topology);
    let max_steps = ctx.nodes.len().saturating_add(4);
    let mut state = OspfState::empty(&ctx);
    let _ = step_ospf_state_in_place(1, max_steps, &ctx, snapshot, ribs, &mut state, None);
    let mut out = BTreeMap::new();
    for device_name in snapshot.devices().keys() {
        let mut by_vrf = BTreeMap::new();
        append_ospf_rib_routes(device_name, &ctx, &state, &mut by_vrf);
        if !by_vrf.is_empty() {
            out.insert(device_name.clone(), by_vrf);
        }
    }
    out
}

pub(super) fn seed_abr_default_routes(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    for &area_id in active_areas {
        if area_id == 0 {
            continue;
        }
        let area_type = effective_area_type(ospf, adv, area_id);
        if area_type.auto_originates_abr_default() {
            let summary_default_cost = adv.and_then(|a| a.max_metric_summary_lsa).unwrap_or(1);
            bucket.push((
                default_prefix,
                OspfRouteEntry::local(
                    area_id,
                    OspfRouteKind::InterArea,
                    summary_default_cost,
                    false,
                    OspfNextHop::Discard,
                ),
            ));
        } else if area_type.is_nssa_family()
            && adv.is_some_and(|a| a.nssa_default_originate.contains(&area_id))
        {
            bucket.push((
                default_prefix,
                OspfRouteEntry::local(
                    area_id,
                    OspfRouteKind::ExternalE2,
                    1,
                    true,
                    OspfNextHop::Discard,
                ),
            ));
        }
    }
}

fn ospf_redistribute_policy_for_protocol(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    protocol: RouteProtocol,
) -> Option<OspfRedistributePolicy> {
    match protocol {
        RouteProtocol::Connected => {
            effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Connected)
        }
        RouteProtocol::Static => {
            effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Static)
        }
        RouteProtocol::Ebgp => {
            effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Bgp)
        }
        RouteProtocol::Ibgp => {
            if crate::control_plane::bgp_allows_redistribute_internal(config, &ospf.vrf) {
                effective_redistribute_policy(ospf, adv, OspfRedistributeSource::Bgp)
            } else {
                None
            }
        }
        RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal => {
            adv.and_then(|a| a.redistribute_eigrp.values().find(|p| p.enabled).cloned())
        }
        _ => None,
    }
}

fn find_normal_area(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
) -> Option<u32> {
    active_areas
        .iter()
        .copied()
        .find(|&a| effective_area_type(ospf, adv, a) == OspfAreaType::Normal)
}

fn seed_redistributed_routes(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    let normal_area = find_normal_area(ospf, adv, active_areas);
    let nssa_areas: Vec<u32> = active_areas
        .iter()
        .copied()
        .filter(|&a| {
            effective_area_type(ospf, adv, a).is_nssa_family()
                && !adv.is_some_and(|cfg| cfg.nssa_no_redistribution.contains(&a))
        })
        .collect();

    if normal_area.is_none() && nssa_areas.is_empty() {
        return;
    }

    let mut seeded_prefixes: BTreeSet<IpPrefix> = BTreeSet::new();
    for route in vrf_rib.all_routes() {
        if route.prefix == default_prefix {
            continue;
        }
        let Some(policy) = ospf_redistribute_policy_for_protocol(config, ospf, adv, route.protocol)
        else {
            continue;
        };

        let Some(final_metric) = eval_ospf_rib_route_redist_metric(config, adv, &policy, route)
        else {
            continue;
        };

        let kind = OspfRouteKind::from_external_metric_type(policy.metric_type);
        seeded_prefixes.insert(route.prefix);
        push_ospf_seeded_external(
            route.prefix,
            kind,
            final_metric,
            &route.next_hop,
            normal_area,
            &nssa_areas,
            bucket,
        );
    }

    // LV#26: `redistribute eigrp <asn>` in OSPF also redistributes connected subnets on active
    // interfaces participating in that EIGRP AS (even though they sit in the local RIB as Connected).
    if let Some(adv_cfg) = adv {
        seed_ospf_eigrp_connected_routes(
            config,
            ospf,
            adv_cfg,
            default_prefix,
            normal_area,
            &nssa_areas,
            &mut seeded_prefixes,
            bucket,
        );
    }
}

fn decode_compact_next_hop_for_ospf(
    packed_rib: &PackedVrfRib,
    nh: CompactNextHop,
) -> Option<RibNextHop> {
    match nh {
        CompactNextHop::Connected { iface } => Some(RibNextHop::Connected {
            interface: packed_rib.ifaces().get(usize::from(iface.0))?.clone(),
        }),
        CompactNextHop::Forward { iface, neighbor } => {
            let interface = packed_rib.ifaces().get(usize::from(iface.0))?.clone();
            if neighbor.is_none() {
                Some(RibNextHop::Interface { interface })
            } else {
                let address = *packed_rib.neighbors().get(usize::from(neighbor.0))?;
                Some(RibNextHop::InterfaceAndIp { interface, address })
            }
        }
        CompactNextHop::Ip { neighbor } => Some(RibNextHop::Ip {
            address: *packed_rib.neighbors().get(usize::from(neighbor.0))?,
        }),
        CompactNextHop::Discard => Some(RibNextHop::Discard),
        CompactNextHop::NextVrf { vrf } => Some(RibNextHop::NextVrf {
            vrf: packed_rib.next_vrfs().get(usize::from(vrf.0))?.clone(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_redistributed_routes_packed(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    packed_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    let normal_area = find_normal_area(ospf, adv, active_areas);
    let nssa_areas: Vec<u32> = active_areas
        .iter()
        .copied()
        .filter(|&a| {
            effective_area_type(ospf, adv, a).is_nssa_family()
                && !adv.is_some_and(|cfg| cfg.nssa_no_redistribution.contains(&a))
        })
        .collect();

    if normal_area.is_none() && nssa_areas.is_empty() {
        return;
    }

    let mut seeded_prefixes: BTreeSet<IpPrefix> = BTreeSet::new();
    for entry in packed_rib.iter() {
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        if prefix == default_prefix {
            continue;
        }
        let proto = entry.protocol();
        let Some(policy) = ospf_redistribute_policy_for_protocol(config, ospf, adv, proto) else {
            continue;
        };
        let (metric, tag) = packed_rib.decode_metric_tag(*entry);
        let Some(final_metric) =
            eval_ospf_redist_metric_fields(config, adv, &policy, prefix, proto, metric, tag)
        else {
            continue;
        };
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        let kind = OspfRouteKind::from_external_metric_type(policy.metric_type);
        seeded_prefixes.insert(prefix);
        for &nh in nhs {
            if let Some(rib_nh) = decode_compact_next_hop_for_ospf(packed_rib, nh) {
                push_ospf_seeded_external(
                    prefix,
                    kind,
                    final_metric,
                    &rib_nh,
                    normal_area,
                    &nssa_areas,
                    bucket,
                );
            }
        }
    }

    if let Some(adv_cfg) = adv {
        seed_ospf_eigrp_connected_routes(
            config,
            ospf,
            adv_cfg,
            default_prefix,
            normal_area,
            &nssa_areas,
            &mut seeded_prefixes,
            bucket,
        );
    }
}

fn make_route_policy_context(
    prefix: IpPrefix,
    metric: u32,
    tag: Option<u32>,
    source_protocol: Option<RouteSourceProtocol>,
    is_external_route: bool,
) -> RoutePolicyContext {
    let mut ctx = RoutePolicyContext::new(prefix);
    ctx.metric = metric;
    ctx.tag = tag;
    ctx.source_protocol = source_protocol;
    ctx.is_external_route = is_external_route;
    ctx
}

fn eval_ospf_route_map(
    config: &NeutralConfig,
    rm_name: &str,
    ctx: &mut RoutePolicyContext,
) -> Option<bool> {
    let pol = config.policy.route_policies.get(rm_name)?;
    Some(evaluate_route_policy_with_acls(
        pol,
        ctx,
        &config.policy.prefix_lists,
        &config.policy.community_lists,
        &config.policy.as_path_lists,
        config.ipv4_acls_or_empty(),
    ))
}

fn eval_ospf_rib_route_redist_metric(
    config: &NeutralConfig,
    adv: Option<&OspfAdvancedConfig>,
    policy: &OspfRedistributePolicy,
    route: &RibRoute,
) -> Option<u32> {
    eval_ospf_redist_metric_fields(
        config,
        adv,
        policy,
        route.prefix,
        route.protocol,
        route.metric,
        route.tag,
    )
}

fn eval_ospf_redist_metric_fields(
    config: &NeutralConfig,
    adv: Option<&OspfAdvancedConfig>,
    policy: &OspfRedistributePolicy,
    prefix: IpPrefix,
    protocol: RouteProtocol,
    metric: u32,
    tag: Option<u32>,
) -> Option<u32> {
    let seed_metric = policy
        .metric
        .or_else(|| adv.and_then(|a| a.default_metric))
        .unwrap_or(OSPF_DEFAULT_REDISTRIBUTE_METRIC);
    let Some(rm_name) = &policy.route_map else {
        return Some(seed_metric);
    };
    let pol = config.policy.route_policies.get(rm_name)?;
    let (src_proto, is_ext) = match protocol {
        RouteProtocol::Connected => (Some(RouteSourceProtocol::Connected), false),
        RouteProtocol::Static => (Some(RouteSourceProtocol::Static), false),
        RouteProtocol::Ebgp | RouteProtocol::Ibgp => (Some(RouteSourceProtocol::Bgp), true),
        RouteProtocol::EigrpInternal => (Some(RouteSourceProtocol::EigrpInternal), false),
        RouteProtocol::EigrpExternal => (Some(RouteSourceProtocol::EigrpExternal), true),
        _ => (None, false),
    };
    let mut ctx = make_route_policy_context(prefix, metric, tag, src_proto, is_ext);
    let before_metric = ctx.metric;
    if !eval_ospf_route_map(config, rm_name, &mut ctx)? {
        return None;
    }
    if ctx.metric != before_metric
        || pol
            .statements
            .iter()
            .any(|s| s.set_metric == Some(before_metric))
    {
        Some(ctx.metric)
    } else {
        Some(seed_metric)
    }
}

fn push_ospf_seeded_external(
    prefix: IpPrefix,
    kind: OspfRouteKind,
    cost: u32,
    nh: &RibNextHop,
    normal_area: Option<u32>,
    nssa_areas: &[u32],
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    if let Some(area) = normal_area {
        bucket.push((
            prefix,
            OspfRouteEntry::local(
                area,
                kind,
                cost,
                false,
                OspfNextHop::Other(Box::new(nh.clone())),
            ),
        ));
    }
    for &nssa_area in nssa_areas {
        bucket.push((
            prefix,
            OspfRouteEntry::local(
                nssa_area,
                kind,
                cost,
                true,
                OspfNextHop::Other(Box::new(nh.clone())),
            ),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_ospf_eigrp_connected_routes(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv_cfg: &OspfAdvancedConfig,
    default_prefix: IpPrefix,
    normal_area: Option<u32>,
    nssa_areas: &[u32],
    seeded_prefixes: &mut BTreeSet<IpPrefix>,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    for (&src_asn, policy) in &adv_cfg.redistribute_eigrp {
        if !policy.enabled {
            continue;
        }
        for eigrp_proc in &config.routing.eigrp_processes {
            if eigrp_proc.vrf != ospf.vrf || eigrp_proc.asn != src_asn {
                continue;
            }
            let seed_metric = policy
                .metric
                .or(adv_cfg.default_metric)
                .unwrap_or(OSPF_DEFAULT_REDISTRIBUTE_METRIC);
            let kind = OspfRouteKind::from_external_metric_type(policy.metric_type);
            for iface in config.interfaces.values() {
                if !crate::eigrp_rip::interface_matches_eigrp_process(iface, eigrp_proc)
                    || ospf
                        .area_for_interface(&iface.name, iface.ipv4_addresses())
                        .is_some()
                {
                    continue;
                }
                for addr in iface.ipv4_addresses() {
                    let prefix = IpPrefix::V4(addr.canonical());
                    if prefix == default_prefix || !seeded_prefixes.insert(prefix) {
                        continue;
                    }
                    let mut ctx = make_route_policy_context(
                        prefix,
                        seed_metric,
                        None,
                        Some(RouteSourceProtocol::EigrpInternal),
                        false,
                    );
                    if let Some(rm_name) = &policy.route_map
                        && eval_ospf_route_map(config, rm_name, &mut ctx) != Some(true)
                    {
                        continue;
                    }
                    let nh = RibNextHop::Connected {
                        interface: iface.name.to_string(),
                    };
                    push_ospf_seeded_external(
                        prefix,
                        kind,
                        ctx.metric,
                        &nh,
                        normal_area,
                        nssa_areas,
                        bucket,
                    );
                }
            }
        }
    }
}

fn effective_redistribute_policy(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    source: OspfRedistributeSource,
) -> Option<OspfRedistributePolicy> {
    if let Some(pol) = adv.and_then(|a| a.redistribute_policies.get(&source))
        && pol.enabled
    {
        return Some(pol.clone());
    }
    let basic_enabled = match source {
        OspfRedistributeSource::Connected => ospf.redistribute_connected,
        OspfRedistributeSource::Static => ospf.redistribute_static,
        OspfRedistributeSource::Bgp => false,
    };
    basic_enabled.then_some(OspfRedistributePolicy {
        enabled: true,
        route_map: None,
        metric: None,
        metric_type: OspfExternalMetricType::E2,
    })
}

fn seed_default_information_originate(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let Some(def_cfg) = adv.and_then(|a| a.default_information_originate.as_ref()) else {
        return;
    };
    let default_prefix = default_ipv4_prefix();
    let has_non_ospf_default = vrf_rib.routes_for_prefix(default_prefix).is_some_and(|rs| {
        rs.iter().any(|r| {
            !matches!(
                r.protocol,
                RouteProtocol::Ospf
                    | RouteProtocol::OspfInterArea
                    | RouteProtocol::OspfE1
                    | RouteProtocol::OspfE2
            )
        })
    });
    if !def_cfg.always && !has_non_ospf_default {
        return;
    }

    let mut ctx = make_route_policy_context(
        default_prefix,
        def_cfg.metric.unwrap_or(OSPF_DEFAULT_ORIGINATE_METRIC),
        None,
        None,
        false,
    );
    if let Some(rm_name) = &def_cfg.route_map
        && eval_ospf_route_map(config, rm_name, &mut ctx) != Some(true)
    {
        return;
    }

    let kind = OspfRouteKind::from_external_metric_type(def_cfg.metric_type);
    if let Some(area) = find_normal_area(ospf, adv, active_areas) {
        bucket.push((
            default_prefix,
            OspfRouteEntry::local(area, kind, ctx.metric, false, OspfNextHop::Discard),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn seed_default_information_originate_packed(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    packed_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    bucket: &mut Vec<PrefixedOspfRoute>,
) {
    let Some(def_cfg) = adv.and_then(|a| a.default_information_originate.as_ref()) else {
        return;
    };
    let default_prefix = default_ipv4_prefix();
    let has_non_ospf_default = packed_rib
        .lookup_prefix(default_prefix, route_arena)
        .iter()
        .any(|e| {
            !matches!(
                e.protocol(),
                RouteProtocol::Ospf
                    | RouteProtocol::OspfInterArea
                    | RouteProtocol::OspfE1
                    | RouteProtocol::OspfE2
            )
        });
    if !def_cfg.always && !has_non_ospf_default {
        return;
    }

    let mut ctx = make_route_policy_context(
        default_prefix,
        def_cfg.metric.unwrap_or(OSPF_DEFAULT_ORIGINATE_METRIC),
        None,
        None,
        false,
    );
    if let Some(rm_name) = &def_cfg.route_map
        && eval_ospf_route_map(config, rm_name, &mut ctx) != Some(true)
    {
        return;
    }

    let kind = OspfRouteKind::from_external_metric_type(def_cfg.metric_type);
    if let Some(area) = find_normal_area(ospf, adv, active_areas) {
        bucket.push((
            default_prefix,
            OspfRouteEntry::local(area, kind, ctx.metric, false, OspfNextHop::Discard),
        ));
    }
}

const fn evaluate_propagated_route(
    r: &OspfDeltaRoute,
    dst_area: u32,
    dst_area_type: OspfAreaType,
    src_is_abr: bool,
    src_can_translate_nssa: bool,
    hop_cost: u32,
    default_prefix_id: u32,
) -> Option<(OspfRouteKind, bool, u32, u32)> {
    let (new_kind, new_nssa_type7) = match r.kind {
        OspfRouteKind::IntraArea => {
            if r.area == dst_area {
                (OspfRouteKind::IntraArea, false)
            } else if src_is_abr {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::InterArea => {
            if r.area == dst_area {
                if dst_area_type.blocks_inter_area_summary() && r.prefix_id != default_prefix_id {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else if src_is_abr && dst_area != 0 && r.area == 0 {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::ExternalE1 | OspfRouteKind::ExternalE2 => {
            if r.nssa_type7 {
                if r.area == dst_area && dst_area_type.is_nssa_family() {
                    (r.kind, true)
                } else if src_is_abr
                    && src_can_translate_nssa
                    && dst_area == 0
                    && r.area != 0
                    && r.prefix_id != default_prefix_id
                {
                    // Elected NSSA ABR (highest router-ID per RFC 3101 §3.1) translates
                    // non-default Type-7 LSAs into Type-5 LSAs in Area 0.
                    (r.kind, false)
                } else {
                    return None;
                }
            } else {
                // Type-5 external LSA: blocked from Stub/TotallyStubby/NSSA/TotallyNssa areas.
                if dst_area_type.blocks_type5_external() {
                    return None;
                }
                (r.kind, false)
            }
        }
    };

    let (new_cost, new_forwarder_cost) = match new_kind {
        OspfRouteKind::ExternalE2 => (r.cost, r.forwarder_cost.saturating_add(hop_cost)),
        OspfRouteKind::IntraArea | OspfRouteKind::InterArea | OspfRouteKind::ExternalE1 => {
            (r.cost.saturating_add(hop_cost), 0)
        }
    };

    Some((new_kind, new_nssa_type7, new_cost, new_forwarder_cost))
}
