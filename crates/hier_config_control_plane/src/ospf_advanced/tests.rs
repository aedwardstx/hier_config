use super::*;

fn sample_prefix(octet: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24).expect("valid prefix"))
}

fn sample_entry(cost: u32, adj_idx: u32) -> OspfRouteEntry {
    OspfRouteEntry {
        area: 0,
        cost,
        forwarder_cost: 0,
        next_hop: OspfNextHop::Adjacency(adj_idx),
        kind: OspfRouteKind::IntraArea,
        nssa_type7: false,
        locally_originated: false,
    }
}

fn test_local_route(area: u32, kind: OspfRouteKind, cost: u32) -> OspfRouteEntry {
    OspfRouteEntry::local(area, kind, cost, false, OspfNextHop::Connected(0))
}

fn test_adj(src_idx: usize, dst_cost: u32, peer_octet: u8, iface: &str) -> OspfIncomingAdjacency {
    OspfIncomingAdjacency {
        src_idx,
        dst_area: 0,
        effective_link_area_type: OspfAreaType::Normal,
        src_is_abr: false,
        src_max_metric: false,
        src_max_metric_summary_lsa: None,
        dst_cost,
        egress_iface: Arc::from(iface),
        peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer_octet)),
    }
}

fn test_node(
    name: &str,
    router_id: Option<Ipv4Addr>,
    areas: &[u32],
    static_routes: Vec<PrefixedOspfRoute>,
    incoming_edges: Vec<OspfIncomingAdjacency>,
) -> OspfNodeMeta {
    let mut node = OspfNodeMeta::new(name, DEFAULT_VRF);
    node.router_id = router_id;
    if !areas.is_empty() {
        node.process_indices = vec![0];
        node.active_areas_per_proc = vec![areas.iter().copied().collect()];
    }
    node.static_routes = static_routes;
    node.incoming_edges = incoming_edges;
    node
}

fn collect_view_rib_routes(view: &OspfVrfView<'_>) -> Vec<RibRoute> {
    let mut out = Vec::new();
    view.for_each_route(|prefix, protocol, metric, nh| {
        out.push(RibRoute {
            prefix,
            protocol,
            admin_distance: OSPF_ADMIN_DISTANCE,
            metric,
            next_hop: nh.to_rib_next_hop(view.incoming_edges),
            tag: None,
        });
    });
    out
}

#[test]
fn compact_ospf_type_sizes_stay_bounded() {
    assert!(size_of::<OspfNextHop>() <= 16);
    assert!(size_of::<OspfRouteEntry>() <= 32);
    assert_eq!(size_of::<CompactOspfEntry>(), 8);
    assert_eq!(align_of::<CompactOspfEntry>(), 4);
    assert!(size_of::<OspfDeltaRoute>() <= 20);
}

fn assert_next_hop_u16_encoding_boundaries() {
    for (nh, expected_code) in [
        (OspfNextHop::Adjacency(0), Some(0x0000_u16)),
        (OspfNextHop::Adjacency(0x7FFF), Some(0x7FFF_u16)),
        (OspfNextHop::Adjacency(0x8000), None),
        (OspfNextHop::Connected(0), Some(0x8000_u16)),
        (OspfNextHop::Connected(0x7FFD), Some(0xFFFD_u16)),
        (OspfNextHop::Connected(0x7FFE), None),
        (OspfNextHop::Discard, Some(0xFFFE_u16)),
        (OspfNextHop::Other(Box::new(RibNextHop::Discard)), None),
    ] {
        let encoded = encode_inline_next_hop(&nh);
        assert_eq!(encoded, expected_code);
        if let Some(code) = encoded {
            assert_eq!(decode_inline_next_hop(code), nh);
        }
    }

    // 26-bit overflow index round-trip (including high bits > 16 bits).
    for idx in [0_u32, 0x0001_0005, 0x03FF_FFFF] {
        let ov_probe = CompactOspfEntry::new_overflow(&sample_entry(10, 0), idx);
        assert_eq!(ov_probe.mode(), MODE_OVERFLOW);
        assert_eq!(ov_probe.overflow_idx_u32(), idx);
        assert_eq!(ov_probe.overflow_idx(), idx as usize);
    }
}

fn verify_view_and_rib_export_match(
    prefixes: &[IpPrefix],
    in_edges: &[OspfIncomingAdjacency],
    table: &OspfTable,
    expected_rib_len: usize,
) {
    let (fp_count, fp_hash) = fingerprint_ospf_table(table, prefixes);
    assert_eq!(fp_count, prefixes.len());
    assert_ne!(fp_hash, 0);

    let view = OspfVrfView {
        vrf: DEFAULT_VRF,
        prefixes,
        default_prefix_id: 0,
        incoming_edges: in_edges,
        table,
        parent_table: None,
        parent_nssa_translator_areas: None,
        internal_ad: OSPF_ADMIN_DISTANCE,
        external_ad: OSPF_ADMIN_DISTANCE,
    };
    assert_eq!(view.route_count(), prefixes.len());
    let viewed = collect_view_rib_routes(&view);

    let mut appended = Vec::new();
    table.append_rib_routes(
        prefixes,
        in_edges,
        OSPF_ADMIN_DISTANCE,
        OSPF_ADMIN_DISTANCE,
        &mut appended,
    );
    assert_eq!(appended.len(), expected_rib_len);
    assert_eq!(viewed, appended);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn compact_8b_entry_inline_and_overflow_lossless_fidelity() {
    use OspfRouteKind::{ExternalE1, ExternalE2, InterArea, IntraArea};
    assert_eq!(size_of::<CompactOspfEntry>(), 8);
    assert_eq!(align_of::<CompactOspfEntry>(), 4);
    assert_next_hop_u16_encoding_boundaries();

    let prefixes = vec![
        sample_prefix(1),
        sample_prefix(2),
        sample_prefix(3),
        sample_prefix(4),
    ];
    let in_edges: Vec<OspfIncomingAdjacency> = (0_u8..5)
        .map(|i| {
            let mut adj = test_adj(usize::from(i), 10, i + 1, &format!("Ethernet{i}"));
            adj.peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i + 1));
            adj
        })
        .collect();

    let mut table = new_test_table(prefixes.len());
    let ins = |t: &mut OspfTable, pid, area, kind, cost, fc, adj| {
        t.insert_propagated_candidate(&in_edges, pid, area, kind, cost, fc, false, adj)
    };

    // 1. Single-NH route at max inline area (1022) stays inline with zero overflow allocations.
    assert!(ins(&mut table, 0, INLINE_MAX_AREA, InterArea, 42, 0, 2));
    assert_eq!(table.overflow.len(), 0);
    let p0 = table.get(0).expect("prefix 0");
    assert!(!p0.is_overflow());
    assert_eq!(p0.inline_nh(), 2);
    assert_eq!(p0.inline_area(), INLINE_MAX_AREA);
    assert_eq!(p0.forwarder_cost(&table.overflow), 0);

    // 2. ExternalE2 with forwarder_cost != 0 spills seamlessly and tie-breaks accurately.
    for (fc, adj_idx, expected) in [(30, 0, true), (40, 1, false), (15, 2, true), (15, 1, true)] {
        assert_eq!(ins(&mut table, 1, 0, ExternalE2, 20, fc, adj_idx), expected);
    }
    let p1 = table.get(1).expect("prefix 1");
    assert_eq!(p1.mode(), MODE_OVERFLOW);
    assert_eq!(p1.forwarder_cost(&table.overflow), 15);
    assert_eq!(table.overflow[p1.overflow_idx()].len(), 2);

    // 3. Area >= 1023 (e.g. 1023 and 16_777_217) spills seamlessly without truncating area.
    let wide_area = 16_777_217_u32;
    assert!(ins(&mut table, 2, wide_area, IntraArea, 12, 0, 0));
    let p2 = table.get(2).expect("prefix 2");
    assert!(p2.is_overflow());
    assert_eq!(table.overflow[p2.overflow_idx()][0].area, wide_area);

    // 4. 5-way ECMP starts inline at 1 path and spills cleanly on the 2nd path.
    for adj_idx in 0..5 {
        assert!(ins(&mut table, 3, 0, ExternalE1, 55, 0, adj_idx));
    }
    let p3 = table.get(3).expect("prefix 3");
    assert!(p3.is_overflow());
    assert_eq!(table.overflow[p3.overflow_idx()].len(), 5);

    table.sort_and_dedup();
    assert_eq!(table.get(0).expect("p0").inline_nh(), 2);

    let mut delta = Vec::new();
    table.push_deduped_delta(&mut delta, 1);
    assert_eq!(delta[0].forwarder_cost, 15);
    delta.clear();
    table.push_deduped_delta(&mut delta, 2);
    assert_eq!(delta[0].area, wide_area);

    verify_view_and_rib_export_match(&prefixes, &in_edges, &table, 1 + 2 + 1 + 5);
}

fn new_test_table(num_prefixes: usize) -> OspfTable {
    let mut table = OspfTable::empty();
    table.reset_for_prefix_count(num_prefixes);
    table
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn compact_table_inline_1_ecmp_and_overflow_transitions() {
    let mut table = new_test_table(4);

    // 1-way route stays completely inline with zero overflow allocations.
    assert!(table.insert_candidate(0, sample_entry(10, 0)));
    let inline_slot = table.get(0).expect("prefix 0 present");
    assert!(!inline_slot.is_overflow());
    assert_eq!(inline_slot.inline_nh(), 0);
    assert_eq!(table.overflow.len(), 0);

    // Duplicate and worse-cost candidates are ignored without spilling.
    assert!(!table.insert_candidate(0, sample_entry(10, 0)));
    assert!(!table.insert_candidate(0, sample_entry(20, 9)));
    assert_eq!(table.overflow.len(), 0);

    // 2nd..5th equal-cost ECMP paths spill cleanly to overflow.
    for adj_idx in 1..5 {
        assert!(table.insert_candidate(0, sample_entry(10, adj_idx)));
    }
    let spilled_slot = table.get(0).expect("prefix 0 present");
    assert!(spilled_slot.is_overflow());
    assert_eq!(table.overflow[spilled_slot.overflow_idx()].len(), 5);

    // Better cost demotes back to inline 1-way entry.
    assert!(table.insert_candidate(0, sample_entry(5, 7)));
    let demoted_slot = table.get(0).expect("prefix 0 present");
    assert!(!demoted_slot.is_overflow());
    assert_eq!(demoted_slot.inline_nh(), 7);
    assert_eq!(demoted_slot.cost, 5);
}

#[test]
fn compact_table_mixed_area_and_other_nh_spill_losslessly() {
    let mut table = new_test_table(4);

    // Mixed-area equal-cost ECMP spills to overflow.
    assert!(table.insert_candidate(0, sample_entry(10, 0)));
    let mut area1 = sample_entry(10, 1);
    area1.area = 1;
    assert!(table.insert_candidate(0, area1));
    let slot0 = table.get(0).expect("prefix 0 present");
    assert!(slot0.is_overflow());
    assert_eq!(table.overflow[slot0.overflow_idx()].len(), 2);

    // Redistributed Other(Box<RibNextHop>) spills to overflow.
    let other = OspfRouteEntry::local(
        0,
        OspfRouteKind::ExternalE2,
        20,
        false,
        OspfNextHop::Other(Box::new(RibNextHop::Discard)),
    );
    assert!(table.insert_candidate(1, other));
    assert!(table.get(1).expect("prefix 1 present").is_overflow());

    // Area 1023 (just above INLINE_MAX_AREA) spills to overflow.
    let mut area_1023 = sample_entry(10, 0);
    area_1023.area = INLINE_MAX_AREA + 1;
    assert!(table.insert_candidate(2, area_1023));
    let slot2 = table.get(2).expect("prefix 2 present");
    assert!(slot2.is_overflow());
    assert_eq!(table.overflow[slot2.overflow_idx()][0].area, 1023);
}

#[test]
fn compact_table_sort_and_dedup_collapses_overflow_to_inline() {
    let mut table = new_test_table(2);
    // Force overflow via duplicate entries that collapse to 1 unique entry.
    table.append_unfiltered(0, vec![sample_entry(10, 3); 3]);
    assert!(table.get(0).expect("present").is_overflow());
    table.sort_and_dedup();
    let slot = table.get(0).expect("present");
    assert!(!slot.is_overflow());
    assert_eq!(slot.inline_nh(), 3);
}

#[test]
fn push_deduped_delta_collapses_ecmp_next_hops() {
    let mut table = new_test_table(2);
    for adj_idx in 0..4 {
        assert!(table.insert_candidate(0, sample_entry(10, adj_idx)));
    }
    let mut delta = Vec::new();
    table.push_deduped_delta(&mut delta, 0);
    assert_eq!(delta.len(), 1);
    assert_eq!(delta[0].prefix_id, 0);
    assert_eq!(delta[0].cost, 10);

    // Distinct area is preserved via overflow.
    let mut area1 = sample_entry(10, 4);
    area1.area = 1;
    assert!(table.insert_candidate(0, area1));
    delta.clear();
    table.push_deduped_delta(&mut delta, 0);
    assert_eq!(delta.len(), 2);
}

#[test]
fn table_fingerprint_is_order_independent_and_dense_sparse_equivalent() {
    let prefixes = vec![sample_prefix(10), sample_prefix(20)];
    let build = |cap: usize, items: &[(u32, u32, u32)]| {
        let mut t = new_test_table(cap);
        for &(pid, cost, adj) in items {
            t.insert_candidate(pid, sample_entry(cost, adj));
        }
        t.sort_and_dedup();
        t
    };

    let t_dense_a = build(prefixes.len(), &[(0, 10, 0), (0, 10, 2), (1, 20, 1)]);
    let mut t_dense_b = build(prefixes.len(), &[(1, 20, 1), (0, 10, 2), (0, 10, 0)]);
    let t_sparse = build(
        DENSE_TABLE_MAX_PREFIXES + 1,
        &[(1, 20, 1), (0, 10, 0), (0, 10, 2)],
    );

    assert_eq!(
        fingerprint_ospf_table(&t_dense_a, &prefixes),
        fingerprint_ospf_table(&t_dense_b, &prefixes)
    );
    assert_eq!(
        fingerprint_ospf_table(&t_dense_a, &prefixes),
        fingerprint_ospf_table(&t_sparse, &prefixes)
    );

    // Mutating cost changes fingerprint.
    t_dense_b.insert_candidate(1, sample_entry(15, 1));
    assert_ne!(
        fingerprint_ospf_table(&t_dense_a, &prefixes),
        fingerprint_ospf_table(&t_dense_b, &prefixes)
    );
}

#[test]
fn dirty_prefix_bitset_dedups_and_drains_dense_and_sparse() {
    for num_prefixes in [130usize, DENSE_TABLE_MAX_PREFIXES + 1] {
        let mut bits = DirtyPrefixBitset::new(num_prefixes);
        for id in [64u32, 0, 127, 63, 64, 0, 129] {
            bits.insert(id);
        }
        let mut drained = Vec::new();
        bits.drain_set_bits(|id| drained.push(id));
        drained.sort_unstable();
        assert_eq!(drained, vec![0, 63, 64, 127, 129]);

        // Second drain after clearing must yield nothing.
        drained.clear();
        bits.drain_set_bits(|id| drained.push(id));
        assert_eq!(drained, Vec::<u32>::new());
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_neighbor_ecmp_ospf_propagation_deduplicates_deltas_and_converges() {
    // Diamond topology:
    //   node 0 (originator of 10.0.10.0/24, cost 1)
    //     ├──(cost 10)──▶ node 1 ──(cost 10)──┐
    //     ├──(cost 10)──▶ node 2 ──(cost 10)──┼──▶ node 4 ──(cost 5)──▶ node 5
    //     └──(cost 10)──▶ node 3 ──(cost 10)──┘
    let target_prefix = sample_prefix(10);
    let default_prefix = default_ipv4_prefix();
    let origin_route = test_local_route(0, OspfRouteKind::IntraArea, 1);

    let ctx = OspfContext {
        nodes: vec![
            test_node("r0", None, &[], vec![(target_prefix, origin_route)], vec![]),
            test_node("r1", None, &[], vec![], vec![test_adj(0, 10, 1, "eth0")]),
            test_node("r2", None, &[], vec![], vec![test_adj(0, 10, 2, "eth0")]),
            test_node("r3", None, &[], vec![], vec![test_adj(0, 10, 3, "eth0")]),
            test_node(
                "r4",
                None,
                &[],
                vec![],
                vec![
                    test_adj(1, 10, 11, "eth1"),
                    test_adj(2, 10, 12, "eth2"),
                    test_adj(3, 10, 13, "eth3"),
                ],
            ),
            test_node("r5", None, &[], vec![], vec![test_adj(4, 5, 14, "eth0")]),
        ],
        nodes_by_device: FxHashMap::default(),
        any_dynamic_originations: false,
    };

    let mut prefix_to_id: FxHashMap<IpPrefix, u32> = FxHashMap::default();
    prefix_to_id.insert(default_prefix, 0);
    prefix_to_id.insert(target_prefix, 1);
    let num_prefixes = 2usize;

    // First verify step-by-step that node 4 receives 3 equal-cost paths in one step
    // yet materializes only 1 deduplicated OspfDeltaRoute in the CSR buffer.
    let mut tables: Vec<OspfTable> = (0..ctx.nodes.len())
        .map(|_| new_test_table(num_prefixes))
        .collect();
    let mut local_defaults = vec![Vec::new(); ctx.nodes.len()];
    let mut deltas = OspfDeltaCsr::new(ctx.nodes.len());
    seed_ospf_frontier(
        &ctx,
        None,
        &prefix_to_id,
        num_prefixes,
        0,
        &mut tables,
        &mut local_defaults,
        &mut deltas,
    );
    let mut next_dirty: Vec<DirtyPrefixBitset> = (0..ctx.nodes.len())
        .map(|_| DirtyPrefixBitset::new(num_prefixes))
        .collect();

    let prefixes = vec![default_prefix, target_prefix];
    let resolved_ranges: Vec<Vec<ResolvedAreaRange>> = vec![Vec::new(); ctx.nodes.len()];
    let step_once =
        |tbls: &mut [OspfTable], dlts: &mut OspfDeltaCsr, nxt_dirty: &mut [DirtyPrefixBitset]| {
            assert!(relax_ospf_node_chunk(
                0,
                &ctx.nodes,
                0,
                &prefixes,
                &resolved_ranges,
                dlts,
                tbls,
                nxt_dirty,
            ));
            dlts.materialize_from_dirty(tbls, nxt_dirty);
        };

    // Step 1: r0 -> {r1, r2, r3} (cost 11).
    step_once(&mut tables, &mut deltas, &mut next_dirty);
    for mid in 1..=3 {
        assert_eq!(deltas.node_slice(mid).len(), 1);
        assert_eq!(deltas.node_slice(mid)[0].cost, 11);
    }

    // Step 2: {r1, r2, r3} -> r4 simultaneously (3-way ECMP cost 21),
    // materialized as a single deduplicated delta for r4.
    step_once(&mut tables, &mut deltas, &mut next_dirty);
    assert_eq!(deltas.node_slice(4).len(), 1);
    assert_eq!(deltas.node_slice(4)[0].prefix_id, 1);
    assert_eq!(deltas.node_slice(4)[0].cost, 21);

    // Full convergence via run_ospf_frontier_propagation propagates r4 -> r5 (cost 26)
    // and converges cleanly.
    run_ospf_frontier_propagation(
        &ctx,
        16,
        num_prefixes,
        0,
        &prefixes,
        &resolved_ranges,
        &mut tables,
        deltas,
    );

    let r4_slot = tables[4].get(1).expect("r4 has route to 10.0.10.0/24");
    assert!(r4_slot.is_overflow());
    assert_eq!(r4_slot.cost, 21);
    let mut r4_nhs: Vec<u32> = tables[4].overflow[r4_slot.overflow_idx()]
        .iter()
        .filter_map(|e| match e.next_hop {
            OspfNextHop::Adjacency(idx) => Some(idx),
            _ => None,
        })
        .collect();
    r4_nhs.sort_unstable();
    assert_eq!(r4_nhs, vec![0, 1, 2]);

    let r5_slot = tables[5].get(1).expect("r5 has route to 10.0.10.0/24");
    assert!(!r5_slot.is_overflow());
    assert_eq!(r5_slot.cost, 26);
    assert_eq!(r5_slot.inline_nh(), 0);
}

/// Helper to extract sorted RIB routes for a device via both `for_each_device_ospf_vrf`
/// and `append_ospf_rib_routes`, asserting both export paths produce identical routes.
fn collect_and_verify_device_routes(
    device: &str,
    ctx: &OspfContext,
    state: &OspfState,
) -> Vec<RibRoute> {
    let mut from_view = Vec::new();
    for_each_device_ospf_vrf(device, ctx, state, |view| {
        from_view.extend(collect_view_rib_routes(&view));
    });
    from_view.sort();

    let mut by_vrf = BTreeMap::new();
    append_ospf_rib_routes(device, ctx, state, &mut by_vrf);
    let mut from_append: Vec<RibRoute> = by_vrf.into_values().flatten().collect();
    from_append.sort();

    assert_eq!(
        from_view, from_append,
        "for_each_device_ospf_vrf and append_ospf_rib_routes diverged for {device}"
    );
    from_view
}

fn run_synthetic_convergence(ctx: &OspfContext) -> OspfState {
    let mut state = OspfState::empty(ctx);
    converge_ospf_state_in_place(ctx, 16, None, &mut state);
    state
}

fn test_ctx(nodes: Vec<OspfNodeMeta>) -> OspfContext {
    let nodes_by_device = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.device_name.clone(), vec![i]))
        .collect();
    OspfContext {
        nodes,
        nodes_by_device,
        any_dynamic_originations: false,
    }
}

fn build_stub_parity_context(enable_folding: bool) -> OspfContext {
    let mk_adj = |src_idx, src_is_abr, src_max_metric, dst_cost, octet, iface| {
        let mut adj = test_adj(src_idx, dst_cost, octet, iface);
        adj.src_is_abr = src_is_abr;
        adj.src_max_metric = src_max_metric;
        adj
    };
    let loc = |p, a, k, c| (sample_prefix(p), test_local_route(a, k, c));
    let intra = OspfRouteKind::IntraArea;
    let mut nodes = vec![
        // 0: r0 (originator of IntraArea, InterArea, E1, E2, and p_stub_beaten cost 5)
        test_node(
            "r0",
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            &[0, 1],
            vec![
                loc(1, 0, intra, 10),
                loc(2, 1, intra, 15),
                loc(3, 0, OspfRouteKind::ExternalE1, 20),
                loc(4, 0, OspfRouteKind::ExternalE2, 25),
                loc(6, 0, intra, 50),
                loc(7, 0, intra, 5),
            ],
            vec![mk_adj(1, false, false, 10, 2, "eth0")],
        ),
        // 1: r1 (parent of r2 and r3; transit router)
        test_node(
            "r1",
            Some(Ipv4Addr::new(2, 2, 2, 2)),
            &[0],
            vec![loc(5, 0, intra, 2)],
            vec![
                mk_adj(0, true, false, 10, 1, "eth0"),
                mk_adj(2, false, false, 7, 3, "eth1"),
                mk_adj(3, false, false, 9, 4, "eth2"),
            ],
        ),
        // 2: r2 (degree-1 stub, normal parent link)
        test_node(
            "r2",
            Some(Ipv4Addr::new(3, 3, 3, 3)),
            &[0],
            vec![
                loc(6, 0, intra, 10),
                loc(7, 0, intra, 100),
                loc(8, 0, intra, 3),
            ],
            vec![mk_adj(1, false, false, 7, 12, "eth0")],
        ),
        // 3: r3 (degree-1 stub, max-metric parent link)
        test_node(
            "r3",
            Some(Ipv4Addr::new(4, 4, 4, 4)),
            &[0],
            Vec::new(),
            vec![mk_adj(1, false, true, 9, 13, "eth0")],
        ),
    ];
    if enable_folding {
        detect_ospf_stub_nodes(&[true, false, false, false], &mut nodes);
    }
    test_ctx(nodes)
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn stub_folding_matches_unfolded_tables_for_intra_inter_e1_e2_max_metric_and_shadowing() {
    let p_intra = sample_prefix(1);
    let p_parent_local = sample_prefix(5);
    let p_stub_shadowed = sample_prefix(6);
    let p_stub_beaten = sample_prefix(7);
    let p_stub_only = sample_prefix(8);

    let ctx_folded = build_stub_parity_context(true);
    let ctx_unfolded = build_stub_parity_context(false);

    // Verify r2 and r3 were folded, while r0 and r1 were not.
    assert!(ctx_folded.nodes[0].stub_meta.is_none());
    assert!(ctx_folded.nodes[1].stub_meta.is_none());
    assert!(ctx_folded.nodes[2].stub_meta.is_some());
    assert!(ctx_folded.nodes[3].stub_meta.is_some());

    let state_folded = run_synthetic_convergence(&ctx_folded);
    let state_unfolded = run_synthetic_convergence(&ctx_unfolded);

    assert!(state_folded.tables[2].is_stub());
    assert!(state_folded.tables[3].is_stub());
    assert!(state_folded.changed[2]);
    assert!(state_folded.changed[3]);

    // Bit-for-bit route parity for EVERY device (originator, parent, and both stubs).
    for dev in ["r0", "r1", "r2", "r3"] {
        let folded_routes = collect_and_verify_device_routes(dev, &ctx_folded, &state_folded);
        let unfolded_routes = collect_and_verify_device_routes(dev, &ctx_unfolded, &state_unfolded);
        assert_eq!(
            folded_routes, unfolded_routes,
            "stub-folded routes diverged from unfolded routes on {dev}"
        );
    }

    // Spot-check specific semantics:
    let r0_routes = collect_and_verify_device_routes("r0", &ctx_folded, &state_folded);
    assert!(
        r0_routes
            .iter()
            .any(|r| r.prefix == p_stub_only && r.metric == 3 + 7 + 10),
        "stub connected prefix must propagate upstream through parent to r0"
    );
    let r2_routes = collect_and_verify_device_routes("r2", &ctx_folded, &state_folded);
    assert!(
        !r2_routes.iter().any(|r| r.prefix == p_stub_shadowed),
        "better local IntraArea route must shadow parent route"
    );
    assert!(
        r2_routes
            .iter()
            .any(|r| r.prefix == p_stub_beaten && r.metric == 5 + 10 + 7),
        "better parent IntraArea route must beat worse local IntraArea route"
    );
    let r3_routes = collect_and_verify_device_routes("r3", &ctx_folded, &state_folded);
    assert!(
        r3_routes
            .iter()
            .any(|r| r.prefix == p_parent_local && r.metric == 2 + 9),
        "max-metric parent locally-originated route uses normal link cost"
    );
    assert!(
        r3_routes
            .iter()
            .any(|r| r.prefix == p_intra && r.metric == (10 + 10) + OSPF_MAX_METRIC_COST),
        "max-metric parent transit route uses OSPF_MAX_METRIC_COST"
    );
}

#[test]
fn stub_folding_does_not_create_cycle_on_two_node_isolated_pair() {
    let p_a = sample_prefix(20);
    let p_b = sample_prefix(21);
    let mk_local = || test_local_route(0, OspfRouteKind::IntraArea, 1);
    let mut nodes = vec![
        test_node(
            "a",
            None,
            &[0],
            vec![(p_a, mk_local())],
            vec![test_adj(1, 10, 2, "eth0")],
        ),
        test_node(
            "b",
            None,
            &[0],
            vec![(p_b, mk_local())],
            vec![test_adj(0, 10, 1, "eth0")],
        ),
    ];
    detect_ospf_stub_nodes(&[false, false], &mut nodes);
    // Exactly one node is folded into the other (never both!).
    assert!(nodes[0].stub_meta.is_some());
    assert!(nodes[1].stub_meta.is_none());

    let ctx = test_ctx(nodes);
    let state = run_synthetic_convergence(&ctx);
    let a_routes = collect_and_verify_device_routes("a", &ctx, &state);
    let b_routes = collect_and_verify_device_routes("b", &ctx, &state);
    assert_eq!(a_routes.len(), 1);
    assert_eq!(a_routes[0].prefix, p_b);
    assert_eq!(a_routes[0].metric, 11);
    assert_eq!(b_routes.len(), 1);
    assert_eq!(b_routes[0].prefix, p_a);
    assert_eq!(b_routes[0].metric, 11);
}
