use super::*;

impl DetectLoopsQuestion {
    /// columns `Flow`, `Traces`, and `TraceCount`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        const LOOP_BATCH_SIZE: usize = 64;
        let max_hops = self.max_hops.unwrap_or(MAX_TRACEROUTE_HOPS);
        let max_bdd_nodes = self.max_bdd_nodes.unwrap_or(DEFAULT_MAX_BDD_NODES);
        let starts = resolve_start_locations(dataplane.snapshot(), &self.start_locations);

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
                        && let Some(witness) = HeaderSpace::sat_witness(&arena, loop_bdd)
                    {
                        let loop_traces: Vec<Trace> = trace_engine
                            .trace_with_meta(start, witness.flow, witness.meta)
                            .into_iter()
                            .filter(|t| t.disposition == FlowDisposition::Loop)
                            .collect();
                        local_rows.push(answer_row! {
                            "Flow" => flow_to_value(witness.flow),
                            "Traces" => traces_to_value(&loop_traces),
                            "TraceCount" => loop_traces.len(),
                        });
                    }
                }
            }
            Ok(local_rows)
        };

        let rows = crate::dsl::parallel_eval_chunks(&starts, eval_chunk)?;

        Ok(AnswerTable::new("detect_loops", flow_traces_columns()).with_rows(rows))
    }
}

pub(super) struct LoopPrunePlan {
    pub(super) suspect_v4_prefixes: Vec<HsIpv4Prefix>,
    pub(super) suspect_v6_prefixes: Vec<HsIpv6Prefix>,
}

#[derive(Clone, Copy)]
struct SweepEvent {
    /// Packed `(pos << 9) | (plen << 1) | is_enter`.
    key: u64,
    /// `0..num_vrfs` for per-VRF local overlay, `num_vrfs..num_vrfs + num_groups`
    /// for shared [`hier_config_route_arena::RelativeVrfFib`] group, or `u32::MAX` for peer sentinel.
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

        let update_stack = |stack: &mut Vec<(u8, u32)>,
                            is_enter: bool,
                            plen: u8,
                            action_id: u32,
                            old_act: u32,
                            non_empty: &mut usize|
         -> (i8, u32) {
            if is_enter {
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
            if old_act == 0 && new_act != 0 {
                *non_empty += 1;
            } else if old_act != 0 && new_act == 0 {
                *non_empty -= 1;
            }
            (new_plen, new_act)
        };

        while idx < events.len() && events[idx].pos() == pos {
            let ev = events[idx];
            if ev.slot_idx != u32::MAX {
                let slot = ev.slot_idx as usize;
                let plen = ev.plen();
                let action_id = ev.action_id;
                if slot < num_vrfs {
                    let vrf_idx = slot;
                    let g = vrf_to_group[vrf_idx];
                    let eff = |l_plen: i8, l_act: u32| -> u32 {
                        if g == u32::MAX || l_plen >= group_cur_plen[g as usize] {
                            l_act
                        } else {
                            group_cur_action[g as usize]
                        }
                    };
                    let old_eff = eff(local_cur_plen[vrf_idx], local_cur_action[vrf_idx]);
                    let (new_plen, new_act) = update_stack(
                        &mut local_stacks[vrf_idx],
                        ev.is_enter(),
                        plen,
                        action_id,
                        local_cur_action[vrf_idx],
                        &mut non_empty_local,
                    );
                    local_cur_plen[vrf_idx] = new_plen;
                    local_cur_action[vrf_idx] = new_act;
                    let new_eff = eff(new_plen, new_act);
                    if new_eff != old_eff {
                        graph_changed = true;
                        if new_eff != 0 {
                            edge_added_or_modified = true;
                        }
                    }
                } else {
                    let g_idx = slot - num_vrfs;
                    let old_plen = group_cur_plen[g_idx];
                    let old_act = group_cur_action[g_idx];
                    let (new_plen, new_act) = update_stack(
                        &mut group_stacks[g_idx],
                        ev.is_enter(),
                        plen,
                        action_id,
                        old_act,
                        &mut non_empty_groups,
                    );
                    if new_plen != old_plen || new_act != old_act {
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

fn has_active_l3vpn_overlay(snapshot: &NetworkSnapshot) -> bool {
    snapshot.devices().values().any(|d| {
        d.neutral
            .vrfs
            .values()
            .any(|v| !v.import_route_targets.is_empty() || !v.export_route_targets.is_empty())
            || d.neutral
                .overlays
                .as_deref()
                .is_some_and(|o| !o.vxlan_vnis.is_empty())
    })
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn prune_loop_free_ipv4_intervals(
    dataplane: &Dataplane,
    max_hops: usize,
) -> Option<LoopPrunePlan> {
    const MAX_SWEEP_WAVE: usize = 4;

    let snapshot = dataplane.snapshot();

    // Bypass interval DAG pruning whenever active EVPN, L3VPN, MPLS, or SRv6 overlays
    // are present so `SymbolicReachabilityEngine::loop_flows_many` verifies all overlay
    // prefixes soundly without false negatives.
    if dataplane.mpls().is_active
        || dataplane.srv6().is_active
        || !dataplane.compact_evpn_tables().devices.is_empty()
        || has_active_l3vpn_overlay(snapshot)
    {
        return None;
    }

    let mut suspect_set: BTreeSet<HsIpv4Prefix> = BTreeSet::new();

    let mut suspect_v6_set: BTreeSet<HsIpv6Prefix> = BTreeSet::new();

    // Mark tunnel underlay destination IPs as suspect so recursive underlay-over-overlay
    // tunnel loops are always verified symbolically.
    for edge in &dataplane.topology().tunnel_edges {
        match edge.destination_ip {
            IpAddr::V4(v4) => {
                if let Ok(pfx) = HsIpv4Prefix::new(v4, 32) {
                    suspect_set.insert(pfx);
                }
            }
            IpAddr::V6(v6) => {
                if let Ok(pfx) = HsIpv6Prefix::new(v6, 128) {
                    suspect_v6_set.insert(pfx);
                }
            }
        }
    }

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
    let l3_ipv4_by_node = build_l3_neighbors_by_node(dataplane, &vrf_indices, |ip| match ip {
        IpAddr::V4(v4) => Some(v4.to_bits()),
        IpAddr::V6(_) => None,
    });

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
    let num_vrfs = vrf_list.len();
    let num_vrfs_u32 = u32::try_from(num_vrfs).unwrap_or(u32::MAX - 1);

    let l3_v6_by_node = build_l3_neighbors_by_node(dataplane, vrf_indices, |ip| match ip {
        IpAddr::V6(v6) => Some(v6.to_bits()),
        IpAddr::V4(_) => None,
    });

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

#[allow(clippy::too_many_arguments)]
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

    let mut visit_child = |v: usize, fast_leaf: bool, max_d: &mut usize| -> bool {
        if fast_leaf && graph.action(v) == 0 && peer_extra.is_none() {
            *max_d = (*max_d).max(1);
            return *max_d >= max_hops;
        }
        let st = state[v];
        if st == visiting
            || (st != done
                && dfs_check_node(v, graph, peer_extra, max_hops, state, depth, visiting, done))
        {
            return true;
        }
        *max_d = (*max_d).max(depth[v] + 1);
        *max_d >= max_hops
    };

    let act_id = graph.action(u);
    if act_id != 0 {
        let act_usize = act_id as usize;
        if act_usize <= num_vrfs {
            if visit_child(act_usize - 1, true, &mut max_child_depth) {
                return true;
            }
        } else {
            for &v in &graph.multi_targets[act_usize - 1 - num_vrfs] {
                if visit_child(v, true, &mut max_child_depth) {
                    return true;
                }
            }
        }
    }

    if let Some(extras) = peer_extra {
        for &(src, v) in extras {
            if src == u && visit_child(v, false, &mut max_child_depth) {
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
