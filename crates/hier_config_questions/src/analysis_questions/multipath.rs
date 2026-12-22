use super::*;

// ============================================================================
// 2. MultipathConsistencyQuestion, LoopbackMultipathConsistencyQuestion,
//    SubnetMultipathConsistencyQuestion
// ============================================================================

/// Returns `true` if `dev` has a `CoPP` / `protect-RE` or `lo0` ingress filter that
/// can affect locally accepted or meeting-node packets depending on ingress path.
fn has_copp_or_lo0_filter(dev: &hier_config_ir::DeviceConfig) -> bool {
    if dev.neutral.management.as_deref().is_some_and(|m| {
        m.copp.host_protect_acl_v4.is_some()
            || m.copp.host_protect_acl_v6.is_some()
            || m.copp.service_policy_in.is_some()
    }) {
        return true;
    }
    dev.neutral.interfaces.iter().any(|(name, iface)| {
        let lower = name.to_ascii_lowercase();
        (lower == "lo0" || lower.starts_with("lo0."))
            && (iface.ingress_ipv4_acl().is_some() || iface.ingress_ipv6_acl().is_some())
    })
}

/// Returns `true` if `node`/`iface` has zero packet-filtering, NAT, zone, PBR,
/// VIP, NFV, MTU-asymmetry, `CoPP`/`lo0`, or `QoS` rules that could drop or rewrite
/// packets on transit.
pub(super) fn is_policy_free_transit_hop(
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
            || has_copp_or_lo0_filter(d)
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
    let Some(src_iface) = src_dev.neutral.interfaces.get(egress_iface) else {
        return false;
    };
    let Some(dst_iface) = dst_dev.neutral.interfaces.get(peer_iface) else {
        return false;
    };
    if src_iface.mtu.unwrap_or(1500) != dst_iface.mtu.unwrap_or(1500) {
        return false;
    }
    let egress_clean = src_iface.egress_ipv4_acl().is_none()
        && src_iface.egress_ipv6_acl().is_none()
        && src_iface.pbr_policy().is_none()
        && src_iface.ipv6_pbr_policy().is_none();
    let ingress_clean = dst_iface.ingress_ipv4_acl().is_none()
        && dst_iface.ingress_ipv6_acl().is_none()
        && dst_iface.pbr_policy().is_none()
        && dst_iface.ipv6_pbr_policy().is_none();
    egress_clean && ingress_clean
}

/// Checks whether an ECMP FIB entry `(node, vrf, dst_ip, actions)` is provably
/// disposition-symmetric: every branch traverses only policy-free L3 hops and
fn resolve_single_policy_free_hop(
    dataplane: &Dataplane,
    node: &str,
    egress_iface: &str,
    arp_ip: Option<IpAddr>,
    is_v6: bool,
) -> Option<(String, String)> {
    let l3 = &dataplane.topology().layer3;
    let ep = hier_config_topology::NodeInterface::new(node, egress_iface);
    let mut peers = l3.neighbors(&ep).into_iter().filter(|edge| {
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
    let edge = peers.next()?;
    if peers.next().is_some()
        || !edge.inline_nfv_chain.is_empty()
        || !is_policy_free_transit_hop(
            dataplane,
            node,
            egress_iface,
            &edge.node2.node,
            &edge.node2.interface,
        )
    {
        return None;
    }
    let peer_node = edge.node2.node.clone();
    let peer_vrf = dataplane
        .snapshot()
        .device(&peer_node)
        .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
        .and_then(|i| i.vrf().map(str::to_owned))
        .unwrap_or_else(|| DEFAULT_VRF.to_owned());
    Some((peer_node, peer_vrf))
}

/// reconverges at a common `(target_node, target_vrf)` with equal hop count.
fn is_symmetric_ecmp_entry(
    dataplane: &Dataplane,
    node: &str,
    dst_ip: IpAddr,
    actions: &[FibAction],
) -> bool {
    if actions.len() < 2 {
        return true;
    }
    let Some(first_hops) =
        resolve_policy_free_ecmp_first_hops(dataplane, node, dst_ip.is_ipv6(), actions)
    else {
        return false;
    };
    ecmp_reconvergence_node(dataplane, Some(node), dst_ip, &first_hops).is_some()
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
    let mut hops = Vec::with_capacity(actions.len());
    let mut expected_mtu: Option<u32> = None;
    let src_dev = dataplane.snapshot().device(node)?;
    for action in actions {
        let FibAction::Forward {
            egress_iface,
            arp_ip,
        } = action
        else {
            return None;
        };
        let leg_mtu = src_dev
            .neutral
            .interfaces
            .get(egress_iface)
            .and_then(|i| i.mtu)
            .unwrap_or(1500);
        if let Some(prev) = expected_mtu {
            if prev != leg_mtu {
                return None;
            }
        } else {
            expected_mtu = Some(leg_mtu);
        }
        hops.push(resolve_single_policy_free_hop(
            dataplane,
            node,
            egress_iface,
            *arp_ip,
            is_v6,
        )?);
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
            let Some((peer_node, peer_vrf)) = resolve_single_policy_free_hop(
                dataplane,
                &cur_node,
                next_if,
                *next_nh,
                dst_ip.is_ipv6(),
            ) else {
                break;
            };
            if !visited.insert(peer_node.clone()) {
                break;
            }
            cur_node = peer_node;
            cur_vrf = peer_vrf;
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

/// Returns `true` if `pfx` (an ECMP entry in `fib`'s shared `RelativeVrfFib`) still
/// matches at least one uncovered IPv4 address in `fib` with `> 1` next-hops, even when
/// a more-specific local overlay entry covers `pfx.addr()` (e.g., `/24` at `.0.0` inside `/16`).
pub(super) fn v4_prefix_has_uncovered_ecmp(fib: &VrfFib, pfx: hier_config_ir::Ipv4Prefix) -> bool {
    if fib
        .lookup(IpAddr::V4(pfx.addr()))
        .is_some_and(|a| a.len() > 1)
    {
        return true;
    }
    let plen = pfx.prefix_len();
    if plen >= 32 {
        return false;
    }
    let net = u64::from(pfx.network().to_bits());
    let end = net + (1u64 << (32 - plen)) - 1;
    let mut covering: Vec<(u64, u64)> = Vec::new();
    for (local_pfx, actions) in fib.local_v4_overlay_entries() {
        let l_plen = local_pfx.prefix_len();
        let l_net = u64::from(local_pfx.network().to_bits());
        let l_end = l_net + (1u64 << (32 - l_plen)) - 1;
        if l_end < net || l_net > end {
            continue;
        }
        if l_plen <= plen {
            // Same-or-shorter local override completely shadows `pfx`.
            return actions.len() > 1;
        }
        if actions.len() <= 1 {
            covering.push((l_net.max(net), l_end.min(end)));
        }
    }
    if covering.is_empty() {
        return true;
    }
    covering.sort_unstable();
    let mut covered_until = net;
    for (lo, hi) in covering {
        if lo > covered_until {
            return true;
        }
        if hi >= end {
            return false;
        }
        if hi + 1 > covered_until {
            covered_until = hi + 1;
        }
    }
    covered_until <= end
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
        let collect_pfxs = !has_dnat_or_vip && headers.dst_prefixes.is_empty();
        let mut record_pfx = |pfx: IrIpPrefix| {
            local_has = true;
            if collect_pfxs {
                match pfx {
                    IrIpPrefix::V4(v4) => {
                        if let Ok(hs) = HsIpv4Prefix::new(v4.addr(), v4.prefix_len()) {
                            local_pfxs.push(HsIpPrefix::V4(hs));
                        }
                    }
                    IrIpPrefix::V6(v6) => {
                        if let Ok(hs) = HsIpv6Prefix::new(v6.addr(), v6.prefix_len()) {
                            local_pfxs.push(HsIpPrefix::V6(hs));
                        }
                    }
                }
            }
        };
        let mut shared_v4_cache: HashMap<SharedEcmpKey, SharedEcmpV4ScanResult> = HashMap::new();
        for &(node_name, fib) in chunk {
            let rel_ptr = Arc::as_ptr(fib.relative_fib()) as usize;
            let resolved_sets = fib.resolved_action_sets();
            if resolved_sets.iter().any(|s| s.len() > 1) {
                let first_hops_key: Vec<Option<Vec<(String, String)>>> = resolved_sets
                    .iter()
                    .map(|s| {
                        (s.len() > 1)
                            .then(|| {
                                resolve_policy_free_ecmp_first_hops(dataplane, node_name, false, s)
                            })
                            .flatten()
                    })
                    .collect();
                let all_ecmp_policy_free = resolved_sets
                    .iter()
                    .zip(&first_hops_key)
                    .all(|(s, hops)| s.len() <= 1 || hops.is_some());
                if all_ecmp_policy_free {
                    let cache_key = (rel_ptr, first_hops_key);
                    let scan = shared_v4_cache.entry(cache_key.clone()).or_insert_with(|| {
                        let mut asymmetric = Vec::new();
                        let mut by_meeting_node: HashMap<String, Vec<hier_config_ir::Ipv4Prefix>> =
                            HashMap::new();
                        fib.for_each_shared_v4_entry(|pfx, id| {
                            if let Some(Some(hops)) = cache_key.1.get(id as usize) {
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
                        SharedEcmpV4ScanResult {
                            asymmetric,
                            by_meeting_node,
                        }
                    });
                    for &pfx in &scan.asymmetric {
                        if v4_prefix_has_uncovered_ecmp(fib, pfx) {
                            record_pfx(IrIpPrefix::V4(pfx));
                        }
                    }
                    if let Some(self_pfxs) = scan.by_meeting_node.get(node_name) {
                        for &pfx in self_pfxs {
                            if v4_prefix_has_uncovered_ecmp(fib, pfx) {
                                let base_sym =
                                    fib.lookup(IpAddr::V4(pfx.addr())).is_some_and(|acts| {
                                        acts.len() > 1
                                            && is_symmetric_ecmp_entry(
                                                dataplane,
                                                node_name,
                                                IpAddr::V4(pfx.addr()),
                                                acts,
                                            )
                                    });
                                if !base_sym {
                                    record_pfx(IrIpPrefix::V4(pfx));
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
                            record_pfx(IrIpPrefix::V4(pfx));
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
                    record_pfx(IrIpPrefix::V4(pfx));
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
                        record_pfx(IrIpPrefix::V6(pfx));
                    }
                });
            }
        }
        (local_has, local_pfxs)
    };
    let ecmp_workers = crate::dsl::parallel_worker_count(ecmp_fibs.len());
    if ecmp_workers <= 1 {
        let (h, pfxs) = check_ecmp_chunk(&ecmp_fibs);
        has_ecmp_or_lb |= h;
        ecmp_dst_prefixes.extend(pfxs);
    } else {
        let chunk_size = ecmp_fibs.len().div_ceil(ecmp_workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = ecmp_fibs
                .chunks(chunk_size)
                .map(|chunk| s.spawn(move || check_ecmp_chunk(chunk)))
                .collect();
            for h in handles {
                let (has, pfxs) = h.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
                has_ecmp_or_lb |= has;
                ecmp_dst_prefixes.extend(pfxs);
            }
        });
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
    let starts = resolve_start_locations(dataplane.snapshot(), start_locations);

    let sym_engine = SymbolicReachabilityEngine::new(dataplane).with_max_hops(hops);
    let trace_engine = TracerouteEngine::new(dataplane).with_max_hops(hops);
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
                    && let Some(witness) = HeaderSpace::sat_witness(&arena, inconsistent_bdd)
                {
                    let traces = trace_engine.trace_with_meta(start, witness.flow, witness.meta);
                    let has_success = traces.iter().any(|t| t.disposition.is_successful());
                    let has_failure = traces
                        .iter()
                        .any(|t| FAILURE_DISPOSITIONS.contains(&t.disposition));
                    if has_success && has_failure {
                        local_rows.push(answer_row! {
                            "Flow" => flow_to_value(witness.flow),
                            "Traces" => traces_to_value(&traces),
                            "TraceCount" => traces.len(),
                        });
                    }
                }
            }
        }
        Ok(local_rows)
    };

    let rows = crate::dsl::parallel_eval_chunks(&starts, eval_chunk)?;

    Ok(AnswerTable::new(question_name, flow_traces_columns()).with_rows(rows))
}

define_question! {
    /// Batfish-analogous `multipathConsistency` question detecting flows where ECMP
    /// branches produce both at least one successful disposition and at least one
    /// failing disposition.
    pub struct MultipathConsistencyQuestion {
        /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
        start_locations: Vec<StartLocation> => push(StartLocation) with_start_location,
        /// Symbolic packet header constraint.
        headers: HeaderConstraint => set with_headers,
        /// Optional hop-count cap override.
        max_hops: Option<usize> => const_some(usize) with_max_hops,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

impl MultipathConsistencyQuestion {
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

define_question! {
    /// Batfish-analogous `loopbackMultipathConsistency` question checking ECMP
    /// disposition consistency for traffic destined to loopback interface IP addresses.
    pub struct LoopbackMultipathConsistencyQuestion {
        /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
        start_locations: Vec<StartLocation> => push(StartLocation) with_start_location,
        /// Optional destination device filter whose loopbacks are targeted (empty = all).
        target_nodes: Vec<String> => set with_target_nodes,
        /// Optional hop-count cap override.
        max_hops: Option<usize> => const_some(usize) with_max_hops,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

fn push_hs_addr_prefixes(
    v4s: &[hier_config_ir::Ipv4Prefix],
    v6s: &[hier_config_ir::Ipv6Prefix],
    host_only: bool,
    out: &mut Vec<HsIpPrefix>,
) {
    for a in v4s {
        if let Ok(p) = HsIpv4Prefix::new(a.addr(), if host_only { 32 } else { a.prefix_len() }) {
            out.push(HsIpPrefix::V4(p));
        }
    }
    for a in v6s {
        if let Ok(p) = HsIpv6Prefix::new(a.addr(), if host_only { 128 } else { a.prefix_len() }) {
            out.push(HsIpPrefix::V6(p));
        }
    }
}

fn run_target_multipath_consistency(
    question_name: &str,
    dataplane: &Dataplane,
    start_locations: &[StartLocation],
    target_nodes: &[String],
    loopbacks_only: bool,
    max_hops: Option<usize>,
    max_bdd_nodes: Option<usize>,
) -> Result<AnswerTable, QuestionError> {
    let mut dst_prefixes = Vec::new();
    for (_, device) in crate::dsl::filtered_devices(dataplane.snapshot(), target_nodes) {
        for iface in device.neutral.interfaces.values() {
            if iface.is_enabled() && is_loopback_interface_name(&iface.name) == loopbacks_only {
                push_hs_addr_prefixes(
                    iface.ipv4_addresses(),
                    iface.ipv6_addresses(),
                    loopbacks_only,
                    &mut dst_prefixes,
                );
            }
        }
    }
    if !loopbacks_only {
        for (host_name, host) in dataplane.snapshot().hosts() {
            if matches_filter_list(target_nodes, host_name) {
                push_hs_addr_prefixes(
                    &host.ipv4_addresses,
                    &host.ipv6_addresses,
                    false,
                    &mut dst_prefixes,
                );
            }
        }
    }
    if dst_prefixes.is_empty() {
        return Ok(AnswerTable::new(question_name, flow_traces_columns()));
    }
    let headers = HeaderConstraint {
        dst_prefixes,
        ..HeaderConstraint::default()
    };
    run_multipath_consistency(
        question_name,
        dataplane,
        start_locations,
        &headers,
        max_hops,
        max_bdd_nodes,
    )
}

impl LoopbackMultipathConsistencyQuestion {
    /// Executes `loopbackMultipathConsistency` over `dataplane`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        run_target_multipath_consistency(
            "loopback_multipath_consistency",
            dataplane,
            &self.start_locations,
            &self.target_nodes,
            true,
            self.max_hops,
            self.max_bdd_nodes,
        )
    }
}

define_question! {
    /// Batfish-analogous `subnetMultipathConsistency` question checking ECMP
    /// disposition consistency for traffic destined to non-loopback interface subnets.
    pub struct SubnetMultipathConsistencyQuestion {
        /// Start locations to inspect (empty defaults to all devices/VRFs and hosts).
        start_locations: Vec<StartLocation> => push(StartLocation) with_start_location,
        /// Optional destination device/host filter whose subnets are targeted (empty = all).
        target_nodes: Vec<String> => set with_target_nodes,
        /// Optional hop-count cap override.
        max_hops: Option<usize> => const_some(usize) with_max_hops,
        /// Optional BDD node budget override.
        max_bdd_nodes: Option<usize> => const_some(usize) with_max_bdd_nodes,
    }
}

impl SubnetMultipathConsistencyQuestion {
    /// Executes `subnetMultipathConsistency` over `dataplane`.
    ///
    /// # Errors
    /// Returns [`QuestionError::BddLimit`] if BDD allocation exceeds the configured budget.
    pub fn execute(&self, dataplane: &Dataplane) -> Result<AnswerTable, QuestionError> {
        run_target_multipath_consistency(
            "subnet_multipath_consistency",
            dataplane,
            &self.start_locations,
            &self.target_nodes,
            false,
            self.max_hops,
            self.max_bdd_nodes,
        )
    }
}
