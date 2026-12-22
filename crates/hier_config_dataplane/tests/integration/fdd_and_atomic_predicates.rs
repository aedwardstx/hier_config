//! Unit and differential equivalence tests for:
//! - Phase 1: `BddArena` complement-edge ROBDD mark-and-sweep GC
//! - Phase 3: 7-level `FddArena` boolean algebra, NAT rewrite, and ACL compilation
//! - Phase 2: `DecTable`, `PolicyApBasis`, `BranchPredicateOverlay`, and
//!   `FactoredReachabilityEngine` vs `SymbolicReachabilityEngine` / `TracerouteEngine`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::{
    AtomBitSet, BranchPredicateOverlay, Dataplane, DecTable, DecTableV6,
    FactoredReachabilityEngine, FlowDisposition, PolicyApBasis, StartLocation,
    SymbolicReachabilityEngine, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpAccessList, IpProtocol, Ipv6AccessList, Ipv6Prefix as IrIpv6Prefix,
    PortRange,
};
use hier_config_symbolic::{
    BddArena, Chunk, FddArena, FddField, FddId, HeaderSpace, HybridBitSet,
    Ipv4Prefix as HsIpv4Prefix, TcpFlags, compile_acl_to_bdds, test_filter,
};
use proptest::prelude::*;

use crate::common::{
    bdd_and_all, bdd_dst_port, bdd_dst_v4, bdd_proto, bdd_src_v4, dataplane_from_configs,
    dataplane_from_devices, empty_acl_line, empty_ipv6_acl_line, eval_bdd, flow_with, hs_v6,
    ios_ospf, parse_device, v4_addr, v4_pfx, v6_addr, v6_pfx,
};

fn assert_factored_matches_sym_and_trace(
    dp: &Dataplane,
    start: &StartLocation,
    factored: &hier_config_dataplane::FactoredReachabilityResult,
    sym: &hier_config_dataplane::ReachabilityResult,
    expected_disps: &[FlowDisposition],
    require_v6: bool,
) {
    assert_eq!(
        factored.witnesses.keys().copied().collect::<Vec<_>>(),
        sym.dispositions().keys().copied().collect::<Vec<_>>(),
    );
    for d in expected_disps {
        assert!(factored.witnesses.contains_key(d), "missing {d:?}");
    }
    let trace_engine = TracerouteEngine::new(dp);
    for (disp, w) in factored.witnesses_with_meta() {
        if require_v6 {
            assert!(w.flow.src_ip.is_ipv6() && w.flow.dst_ip.is_ipv6());
        }
        assert!(
            trace_engine
                .trace_with_meta(start, w.flow, w.meta)
                .iter()
                .any(|t| t.disposition == disp)
        );
    }
}

#[test]
fn bdd_arena_mark_and_sweep_gc_reclaims_dead_intermediate_nodes() {
    let mut arena = BddArena::with_max_nodes(5_000);
    let mut keep = BddArena::FALSE;

    for oct in 0u8..120 {
        let pfx = HsIpv4Prefix::new(Ipv4Addr::new(10, 0, oct, 0), 24).expect("pfx");
        let b = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, pfx).expect("enc");
        keep = arena.or(keep, b).expect("or");
    }
    let before_gc = arena.node_count();
    let freed = arena.collect_garbage(&[keep]);
    assert!(freed > 0, "expected GC to reclaim dead intermediate nodes");
    assert_eq!(arena.node_count() + freed, before_gc);

    let extra = bdd_dst_v4(&mut arena, "192.168.1.0/24");
    let combined = arena.or(keep, extra).expect("or");

    for (oct, want) in [(0u8, true), (55, true), (119, true), (200, false)] {
        let f = flow_with(
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, oct, 42)),
            6,
            12345,
            443,
            TcpFlags::NONE,
        );
        assert_eq!(eval_bdd(&arena, combined, f), want);
    }
}

#[test]
fn fdd_matches_bdd_and_test_filter_on_complex_acl_and_nat_rewrite() {
    let make_l = |seq: u32, act, proto, src, dst: Option<&str>, ports: Vec<PortRange>| {
        let mut l = empty_acl_line(act);
        l.name = Some(seq.to_string());
        l.sequence = Some(seq);
        l.protocol = proto;
        l.src_prefix = Some(v4_pfx(src));
        l.dst_prefix = dst.map(v4_pfx);
        l.dst_ports = ports;
        l
    };
    let acl = IpAccessList {
        name: "ENT_EDGE".to_owned(),
        lines: vec![
            make_l(
                10,
                AclAction::Permit,
                IpProtocol::Tcp,
                "10.0.0.0/8",
                Some("172.24.0.0/16"),
                vec![
                    PortRange::single(443),
                    PortRange::new(8000, 8099).expect("pr"),
                ],
            ),
            make_l(
                20,
                AclAction::Deny,
                IpProtocol::Tcp,
                "10.1.0.0/16",
                Some("172.24.1.0/24"),
                vec![PortRange::single(443)],
            ),
            make_l(
                30,
                AclAction::Permit,
                IpProtocol::Udp,
                "192.168.0.0/16",
                None,
                vec![PortRange::new(5000, 5050).expect("pr")],
            ),
        ],
    };

    let mut fdd = FddArena::new();
    let compiled_fdd = fdd.compile_ipv4_acl(&acl);
    assert!(compiled_fdd.effective_lines[1].is_false());

    let mut bdd = BddArena::new();
    let bdd_acl = compile_acl_to_bdds(&mut bdd, &acl).expect("bdd acl");

    for (src, dst, proto, dport) in [
        ("10.1.1.1", "172.24.1.10", 6u8, 443u16),
        ("10.2.3.4", "172.24.5.6", 6, 8050),
        ("10.2.3.4", "172.24.5.6", 6, 8100),
        ("192.168.9.9", "8.8.8.8", 17, 5025),
        ("192.168.9.9", "8.8.8.8", 6, 5025),
    ] {
        let flow = flow_with(
            IpAddr::V4(v4_addr(src)),
            IpAddr::V4(v4_addr(dst)),
            proto,
            40000,
            dport,
            TcpFlags::NONE,
        );
        let fdd_perm = fdd.eval(compiled_fdd.permit, flow);
        assert_eq!(fdd_perm, eval_bdd(&bdd, bdd_acl.permit_bdd, flow));
        assert_eq!(
            fdd_perm,
            test_filter(&acl, flow).action == AclAction::Permit
        );
    }

    let rewritten = fdd.rewrite_ipv4_field(
        compiled_fdd.permit,
        FddField::SrcIp,
        v4_pfx("198.51.100.5/32"),
    );
    let witness = fdd.sat_flow(rewritten).expect("witness");
    assert_eq!(witness.src_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)));
    assert!(fdd.eval(rewritten, witness));
}

#[test]
fn branch_predicate_overlay_refines_without_mutating_shared_base_basis() {
    let mut arena = FddArena::new();
    let v4 = arena.encode_ipv4_only();
    let p_https = arena.encode_interval(FddField::DstPort, 443, 443);
    let p_corp = arena.encode_ipv4_prefix(FddField::SrcIp, v4_pfx("10.0.0.0/8"));
    let base_p1 = arena.and(v4, p_https);
    let base_p2 = arena.and(v4, p_corp);

    let base = Arc::new(PolicyApBasis::build(arena, v4, &[base_p1, base_p2]));
    assert_eq!(base.atoms().len(), 4);

    let mut overlay_arena = base.arena().clone();
    let pr_subnet = overlay_arena.encode_ipv4_prefix(FddField::SrcIp, v4_pfx("10.10.0.0/16"));
    let pr_pred = overlay_arena.and(v4, pr_subnet);

    let overlay = BranchPredicateOverlay::refine(Arc::clone(&base), overlay_arena, &[pr_pred]);
    assert_eq!(base.atoms().len(), 4);
    assert_eq!(overlay.refined_atoms().len(), 6);

    let lifted_p2 = overlay.lift_base_bitset(base.predicate_bitset(1));
    let pr_bits = overlay.branch_predicate_bitset(0);
    assert!(pr_bits.diff(&lifted_p2).is_empty());
    assert!(!lifted_p2.diff(pr_bits).is_empty());
    assert_eq!(
        AtomBitSet::all(overlay.refined_atoms().len()).count_ones(),
        6
    );
}

#[test]
fn factored_dec_policy_ap_engine_matches_bdd_and_traceroute_on_multi_hop_fabric() {
    let r1_cfg = ios_ospf(
        "r1",
        "10.255.0.1",
        "Lo0 10.255.0.1/32@0; Gi0/0 10.0.12.1/30@0",
        "",
    );
    let r2_cfg = format!(
        "{}ip access-list extended EDGE_IN\n permit tcp 10.255.0.0 0.0.255.255 any eq 443\n deny ip any any\n",
        ios_ospf(
            "r2",
            "10.255.0.2",
            "Gi0/0 10.0.12.2/30@0; Gi0/1 172.20.1.1/24@0",
            "",
        )
        .replacen(
            "interface GigabitEthernet0/0\n",
            "interface GigabitEthernet0/0\n ip access-group EDGE_IN in\n",
            1,
        )
    );
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [("r1", r1_cfg.as_str()), ("r2", r2_cfg.as_str())],
    );
    assert!(FactoredReachabilityEngine::is_eligible(&dp));
    assert!(DecTable::from_dataplane(&dp).len() >= 4);

    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let mut fdd = FddArena::new();
    let mut header_fdd = fdd.encode_ipv4_only();
    for term in [
        fdd.encode_ipv4_prefix(FddField::SrcIp, v4_pfx("10.255.0.1/32")),
        fdd.encode_interval(FddField::IpProtocol, 6, 6),
        fdd.encode_interval(FddField::DstPort, 443, 443),
    ] {
        header_fdd = fdd.and(header_fdd, term);
    }
    let factored = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd, header_fdd);

    let mut bdd = BddArena::new();
    let b_src = bdd_src_v4(&mut bdd, "10.255.0.1/32");
    let b_proto = bdd_proto(&mut bdd, 6);
    let b_dport = bdd_dst_port(&mut bdd, 443);
    let bdd_header = bdd_and_all(&mut bdd, &[b_src, b_proto, b_dport]);
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, bdd_header)
        .expect("sym");
    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[FlowDisposition::DeliveredToSubnet],
        false,
    );
    let _ = FddId::FALSE;
}

/// Simple reference dense `Vec<u64>` bitset for differential testing of [`HybridBitSet`].
#[derive(Clone)]
struct DenseRefBitSet {
    words: Vec<u64>,
}

impl DenseRefBitSet {
    fn empty(num_bits: usize) -> Self {
        Self {
            words: vec![0u64; num_bits.div_ceil(64)],
        }
    }

    fn all(num_bits: usize) -> Self {
        let mut words = vec![u64::MAX; num_bits.div_ceil(64)];
        let rem = num_bits % 64;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
        Self { words }
    }

    fn set(&mut self, idx: usize) {
        let w = idx / 64;
        if w >= self.words.len() {
            self.words.resize(w + 1, 0);
        }
        self.words[w] |= 1u64 << (idx % 64);
    }

    fn iter_ones(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for (wi, &word) in self.words.iter().enumerate() {
            let mut rem = word;
            while rem != 0 {
                let tz = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                out.push(wi * 64 + tz);
            }
        }
        out
    }

    fn and(&self, other: &Self) -> Self {
        let len = self.words.len().min(other.words.len());
        Self {
            words: (0..len).map(|i| self.words[i] & other.words[i]).collect(),
        }
    }

    fn or(&self, other: &Self) -> Self {
        let len = self.words.len().max(other.words.len());
        Self {
            words: (0..len)
                .map(|i| {
                    self.words.get(i).copied().unwrap_or(0)
                        | other.words.get(i).copied().unwrap_or(0)
                })
                .collect(),
        }
    }

    fn diff(&self, other: &Self) -> Self {
        Self {
            words: self
                .words
                .iter()
                .enumerate()
                .map(|(i, &a)| a & !other.words.get(i).copied().unwrap_or(0))
                .collect(),
        }
    }
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

fn assert_hybrid_matches_dense(hybrid: &HybridBitSet, dense: &DenseRefBitSet) {
    let expected = dense.iter_ones();
    assert_eq!(hybrid.iter_ones().collect::<Vec<_>>(), expected);
    assert_eq!(hybrid.count_ones(), expected.len());
    assert_eq!(hybrid.is_empty(), expected.is_empty());
    assert_eq!(hybrid.first_one(), expected.first().copied());
    for &idx in expected.iter().step_by((expected.len() / 64).max(1)) {
        assert!(hybrid.contains(idx));
    }
    if let Some(&last) = expected.last() {
        assert!(hybrid.contains(last));
    }
}

#[test]
fn hybrid_bitset_sparse_dfz_memory_and_representation_equality() {
    let mut sparse = HybridBitSet::empty(1_500_000);
    let base = 1_441_792usize;
    for offset in [
        0usize, 3, 17, 42, 100, 255, 512, 1024, 4096, 8192, 16384, 58207,
    ] {
        sparse.set(base + offset);
    }
    assert_eq!(sparse.count_ones(), 12);
    assert!(sparse.heap_bytes() < 256);

    let full = HybridBitSet::all(1_500_000);
    assert_eq!(full.count_ones(), 1_500_000);
    assert!(full.heap_bytes() < 4_096);
    assert_eq!(full.and(&sparse), sparse);

    for n in [600usize, 10] {
        let runs = HybridBitSet::all(n);
        let mut built = HybridBitSet::empty(n);
        for i in 0..n {
            built.set(i);
        }
        assert_eq!(runs, built);
        assert_eq!(hash_of(&runs), hash_of(&built));
    }

    let mut bitmap_600 = HybridBitSet::empty(600);
    for i in 0..600 {
        bitmap_600.set(i);
    }
    let diffed = bitmap_600.diff(&HybridBitSet::all(590));
    assert_eq!((diffed.count_ones(), diffed.first_one()), (10, Some(590)));
}

#[test]
fn hybrid_bitset_inline64_single_multi_transitions_and_from_range() {
    // Empty and <= 64-bit sets stay Inline64 with zero heap allocation.
    let empty = HybridBitSet::empty(0);
    assert!(matches!(empty, HybridBitSet::Inline64(0)));
    assert_eq!(empty.heap_bytes(), 0);

    let mut small = HybridBitSet::empty(64);
    for i in [0usize, 1, 7, 31, 63] {
        small.set(i);
    }
    assert!(matches!(small, HybridBitSet::Inline64(_)));
    assert_eq!(small.heap_bytes(), 0);
    assert_eq!(small.count_ones(), 5);
    assert_eq!(small.first_one(), Some(0));

    // O(1) from_range produces Inline64 for hi < 64, Single(Runs) within one chunk, Multi across chunks.
    let r_inline = HybridBitSet::from_range(5, 63);
    assert!(matches!(r_inline, HybridBitSet::Inline64(_)));
    assert_eq!(r_inline.heap_bytes(), 0);
    assert_eq!(r_inline.count_ones(), 59);
    assert_eq!(r_inline.first_one(), Some(5));

    let r_empty = HybridBitSet::from_range(10, 5);
    assert!(matches!(r_empty, HybridBitSet::Inline64(0)));
    assert!(r_empty.is_empty());

    let r_single = HybridBitSet::from_range(10, 10_000);
    assert!(matches!(r_single, HybridBitSet::Single(0, Chunk::Runs(_))));
    assert_eq!(r_single.count_ones(), 9_991);
    assert_eq!(r_single.first_one(), Some(10));

    let r_single_hi = HybridBitSet::from_range(70_000, 75_000);
    assert!(matches!(
        r_single_hi,
        HybridBitSet::Single(1, Chunk::Runs(_))
    ));
    assert_eq!(r_single_hi.count_ones(), 5_001);

    let r_multi = HybridBitSet::from_range(65_500, 65_600);
    assert!(matches!(r_multi, HybridBitSet::Multi(_)));
    assert_eq!(r_multi.count_ones(), 101);
    assert_eq!(r_multi.first_one(), Some(65_500));

    // Promotion: Inline64 -> Single(Array) -> Single(Bitmap) -> Multi -> demotion back to Single & Inline64.
    let mut s = small.clone();
    s.set(64);
    assert!(matches!(s, HybridBitSet::Single(0, Chunk::Array(_))));
    for i in 65..700 {
        s.set(i);
    }
    assert!(matches!(s, HybridBitSet::Single(0, Chunk::Bitmap(_))));

    s.set(70_000);
    assert!(matches!(s, HybridBitSet::Multi(_)));

    // Diffing away chunk 1 demotes Multi -> Single(0, _).
    let demoted_single = s.diff(&r_single_hi);
    assert!(matches!(demoted_single, HybridBitSet::Single(0, _)));

    // Intersecting with Inline64 demotes Single/Multi -> Inline64.
    let demoted_inline = s.and(&HybridBitSet::all(64));
    assert!(matches!(demoted_inline, HybridBitSet::Inline64(_)));
    assert_eq!(demoted_inline, small);
    assert_eq!(hash_of(&demoted_inline), hash_of(&small));

    // Diffing away bits >= 64 demotes Single(0, Bitmap) -> Inline64.
    let above_64 = HybridBitSet::from_range(64, 700);
    let back_to_inline = demoted_single.diff(&above_64);
    assert!(matches!(back_to_inline, HybridBitSet::Inline64(_)));
    assert_eq!(back_to_inline, small);
    assert_eq!(hash_of(&back_to_inline), hash_of(&small));

    // Canonical Eq & Hash invariance across Inline64, Single(Array/Runs/Bitmap), and Multi.
    let mut arr_range = HybridBitSet::empty(200);
    for i in 10..=100 {
        arr_range.set(i);
    }
    let runs_range = HybridBitSet::from_range(10, 100);
    assert!(matches!(
        arr_range,
        HybridBitSet::Single(0, Chunk::Array(_))
    ));
    assert!(matches!(
        runs_range,
        HybridBitSet::Single(0, Chunk::Runs(_))
    ));
    assert_eq!(arr_range, runs_range);
    assert_eq!(hash_of(&arr_range), hash_of(&runs_range));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn prop_hybrid_bitset_matches_dense_across_array_runs_and_bitmap(
        bits_a in prop::collection::vec(0usize..135_000, 0..700),
        bits_b in prop::collection::vec(0usize..135_000, 0..700),
        use_all_a in any::<bool>(),
        all_len_a in 0usize..135_000,
    ) {
        let (mut ha, mut da) = if use_all_a {
            (HybridBitSet::all(all_len_a), DenseRefBitSet::all(all_len_a))
        } else {
            (HybridBitSet::empty(135_000), DenseRefBitSet::empty(135_000))
        };
        for b in bits_a { ha.set(b); da.set(b); }

        let (mut hb, mut db) = (HybridBitSet::empty(135_000), DenseRefBitSet::empty(135_000));
        for b in bits_b { hb.set(b); db.set(b); }

        assert_hybrid_matches_dense(&ha, &da);
        assert_hybrid_matches_dense(&hb, &db);
        assert_hybrid_matches_dense(&ha.and(&hb), &da.and(&db));
        assert_hybrid_matches_dense(&ha.or(&hb), &da.or(&db));
        assert_hybrid_matches_dense(&ha.diff(&hb), &da.diff(&db));
        assert_hybrid_matches_dense(&hb.diff(&ha), &db.diff(&da));

        let mut hu = ha.clone();
        hu.union_with(&hb);
        assert_hybrid_matches_dense(&hu, &da.or(&db));
        assert_eq!(hu, ha.or(&hb));
        assert_eq!(hash_of(&hu), hash_of(&ha.or(&hb)));
    }

    #[test]
    fn prop_hybrid_bitset_inline64_single_multi_and_from_range(
        lo_a in 0usize..135_000,
        len_a in 0usize..70_000,
        bits_b in prop::collection::vec(0usize..128, 0..80),
        extra_hi in prop::collection::vec(65_500usize..65_700, 0..40),
    ) {
        let hi_a = (lo_a + len_a).min(135_000);
        let range_h = HybridBitSet::from_range(lo_a, hi_a);
        let mut range_d = DenseRefBitSet::empty(hi_a + 1);
        for i in lo_a..=hi_a {
            range_d.set(i);
        }
        assert_hybrid_matches_dense(&range_h, &range_d);

        let (mut hb, mut db) = (HybridBitSet::empty(135_000), DenseRefBitSet::empty(135_000));
        for b in bits_b.into_iter().chain(extra_hi) {
            hb.set(b);
            db.set(b);
        }

        let inter = range_h.and(&hb);
        let union = range_h.or(&hb);
        let diff_ab = range_h.diff(&hb);
        let diff_ba = hb.diff(&range_h);

        assert_hybrid_matches_dense(&inter, &range_d.and(&db));
        assert_hybrid_matches_dense(&union, &range_d.or(&db));
        assert_hybrid_matches_dense(&diff_ab, &range_d.diff(&db));
        assert_hybrid_matches_dense(&diff_ba, &db.diff(&range_d));

        // Rebuild `inter` bit-by-bit and verify canonical Eq + Hash invariance.
        let mut rebuilt = HybridBitSet::empty(135_000);
        for idx in inter.iter_ones() {
            rebuilt.set(idx);
        }
        assert_eq!(inter, rebuilt);
        assert_eq!(hash_of(&inter), hash_of(&rebuilt));

        let mut u_inplace = hb.clone();
        u_inplace.union_with(&range_h);
        assert_eq!(u_inplace, union);
        assert_eq!(hash_of(&u_inplace), hash_of(&union));
    }

    #[test]
    fn prop_dec_table_v6_partitions_full_u128_space_without_overflow(
        raw in prop::collection::vec((any::<u128>(), 0u8..=128u8), 0..24),
    ) {
        let prefixes: Vec<_> = raw
            .into_iter()
            .map(|(addr, len)| IrIpv6Prefix::new(Ipv6Addr::from_bits(addr), len).expect("v6"))
            .collect();
        let table = DecTableV6::from_prefixes(prefixes);
        prop_assert!(!table.is_empty());
        prop_assert_eq!(table.interval(0).lo, 0);
        prop_assert_eq!(table.interval(table.len() - 1).hi, u128::MAX);
        for i in 0..table.len() {
            let iv = table.interval(i);
            prop_assert!(iv.lo <= iv.hi);
            if i + 1 < table.len() {
                prop_assert_eq!(iv.hi.checked_add(1), Some(table.interval(i + 1).lo));
            }
        }
    }
}

#[test]
fn dec_table_v6_handles_default_max_u128_and_subnet_boundaries() {
    let prefixes: Vec<_> = [
        "::/0",
        "::/128",
        "2001:db8::/64",
        "fe80::/10",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
    ]
    .into_iter()
    .map(v6_pfx)
    .collect();

    let table = DecTableV6::from_prefixes(prefixes);
    let iv = |idx: usize| (table.interval(idx).lo, table.interval(idx).hi);
    assert_eq!(iv(0), (0, 0));
    assert_eq!(iv(table.len() - 1), (u128::MAX, u128::MAX));
    assert_eq!(iv(table.len() - 2), (u128::MAX - 1, u128::MAX - 1));

    for i in 0..table.len() - 1 {
        assert_eq!(iv(i).1.checked_add(1), Some(iv(i + 1).0));
    }

    let db8_lo = v6_addr("2001:db8::").to_bits();
    let db8_hi = v6_addr("2001:db8::ffff:ffff:ffff:ffff").to_bits();
    let bits = table.bitset_for_bounds(db8_lo, db8_hi);
    assert_eq!(bits.count_ones(), 1);
    assert_eq!(iv(bits.first_one().expect("db8 dec")), (db8_lo, db8_hi));
}

fn build_v6_acl_dataplane() -> Dataplane {
    let r1_cfg = "\
hostname r1
interface Loopback0
 ipv6 address 2001:db8:ff::1/128
interface GigabitEthernet0/0
 ipv6 address 2001:db8:12::1/64
 no shutdown
ipv6 route 2001:db8:20::/64 2001:db8:12::2
ipv6 route 2001:db8:dead::/48 Null0
ipv6 route ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128 Null0
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ipv6 address 2001:db8:12::2/64
 no shutdown
interface GigabitEthernet0/1
 ipv6 address 2001:db8:20::1/64
 no shutdown
";

    let r1_dev = parse_device(Platform::CiscoIos, r1_cfg);
    let mut r2_dev = parse_device(Platform::CiscoIos, r2_cfg);

    let mut l10 = empty_ipv6_acl_line(AclAction::Permit);
    l10.name = Some("10".to_owned());
    l10.sequence = Some(10);
    l10.protocol = IpProtocol::Tcp;
    l10.src_prefix = Some(v6_pfx("2001:db8:ff::/48"));
    l10.dst_ports = vec![PortRange::single(443)];

    let mut l20 = empty_ipv6_acl_line(AclAction::Deny);
    l20.name = Some("20".to_owned());
    l20.sequence = Some(20);

    r2_dev.neutral.security_mut().ipv6_acls.insert(
        "V6_EDGE_IN".to_owned(),
        Ipv6AccessList {
            name: "V6_EDGE_IN".to_owned(),
            lines: vec![l10, l20],
        },
    );
    if let Some(iface) = r2_dev.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv6_acl = Some("V6_EDGE_IN".to_owned());
    }

    dataplane_from_devices([("r1", r1_dev), ("r2", r2_dev)])
}

#[test]
fn factored_reachability_v6_matches_bdd_and_traceroute_with_acls_and_routes() {
    let dp = build_v6_acl_dataplane();
    assert!(FactoredReachabilityEngine::is_eligible(&dp));

    let decs_v6 = DecTableV6::from_dataplane(&dp);
    assert!(decs_v6.len() >= 5);
    assert_eq!(decs_v6.interval(decs_v6.len() - 1).hi, u128::MAX);

    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let mut fdd = FddArena::new();
    let v6 = fdd.encode_ipv6_only();
    let src = fdd.encode_ipv6_prefix(FddField::SrcIp, v6_pfx("2001:db8:ff::1/128"));
    let header_fdd = fdd.and(v6, src);
    let factored = FactoredReachabilityEngine::new(&dp).reachability_v6(&start, fdd, header_fdd);

    let mut bdd = BddArena::new();
    let b_v6 = HeaderSpace::encode_ipv6_only(&mut bdd).expect("v6");
    let b_src =
        HeaderSpace::encode_src_ipv6_prefix(&mut bdd, hs_v6("2001:db8:ff::1/128")).expect("src");
    let bdd_header = bdd.and(b_v6, b_src).expect("and");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, bdd_header)
        .expect("sym");
    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[
            FlowDisposition::Accepted,
            FlowDisposition::DeliveredToSubnet,
            FlowDisposition::DeniedIn,
            FlowDisposition::NullRouted,
            FlowDisposition::NoRoute,
        ],
        true,
    );
}

#[test]
fn factored_disqualifies_snat_and_matches_symbolic_with_downstream_acl() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.12.0.1 255.255.255.252
 no shutdown
ip route 10.2.0.0 255.255.255.0 10.12.0.2
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.12.0.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.0.1 255.255.255.0
 no shutdown
";
    let mut r1_dev = parse_device(Platform::CiscoIos, r1_cfg);
    let mut r2_dev = parse_device(Platform::CiscoIos, r2_cfg);

    // r1 SNATs 10.1.0.0/24 -> 198.51.100.1/32 on egress GigabitEthernet0/1.
    r1_dev
        .neutral
        .security_mut()
        .nat_rules
        .push(hier_config_ir::NatRule {
            name: "SNAT_OUT".to_owned(),
            direction: hier_config_ir::NatDirection::Source,
            kind: hier_config_ir::NatKind::Static,
            match_acl: None,
            match_prefix: Some(hier_config_ir::IpPrefix::V4(v4_pfx("10.1.0.0/24"))),
            translated_prefix: Some(hier_config_ir::IpPrefix::V4(v4_pfx("198.51.100.1/32"))),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: Some("GigabitEthernet0/1".to_owned()),
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        });

    // r2 only permits post-SNAT source 198.51.100.1/32 on ingress GigabitEthernet0/0.
    let mut permit_snat = empty_acl_line(AclAction::Permit);
    permit_snat.src_prefix = Some(v4_pfx("198.51.100.1/32"));
    let deny_all = empty_acl_line(AclAction::Deny);
    r2_dev.neutral.security_mut().ipv4_acls.insert(
        "ALLOW_SNAT".to_owned(),
        IpAccessList {
            name: "ALLOW_SNAT".to_owned(),
            lines: vec![permit_snat, deny_all],
        },
    );
    if let Some(iface) = r2_dev.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv4_acl = Some("ALLOW_SNAT".to_owned());
    }

    let dp = dataplane_from_devices([("r1", r1_dev), ("r2", r2_dev)]);
    assert!(
        !FactoredReachabilityEngine::is_eligible(&dp),
        "SNAT snapshots must delegate to Layer 1"
    );

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut fdd = FddArena::new();
    let v4 = fdd.encode_ipv4_only();
    let src = fdd.encode_ipv4_prefix(FddField::SrcIp, v4_pfx("10.1.0.0/24"));
    let dst = fdd.encode_ipv4_prefix(FddField::DstIp, v4_pfx("10.2.0.10/32"));
    let header_fdd = fdd.and(v4, src);
    let header_fdd = fdd.and(header_fdd, dst);
    let factored = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd, header_fdd);

    let mut bdd = BddArena::new();
    let b_src = bdd_src_v4(&mut bdd, "10.1.0.0/24");
    let b_dst = bdd_dst_v4(&mut bdd, "10.2.0.10/32");
    let b_header = bdd_and_all(&mut bdd, &[b_src, b_dst]);
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, b_header)
        .expect("sym");
    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[FlowDisposition::DeliveredToSubnet],
        false,
    );
}

#[test]
fn factored_evaluates_copp_and_junos_lo0_on_accept() {
    let r1_cfg = "\
hostname r1
interface Loopback0
 ip address 10.254.0.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.12.0.1 255.255.255.252
 no shutdown
";
    let mut r1_dev = parse_device(Platform::CiscoIos, r1_cfg);

    // CoPP host-protect ACL permits TCP/22 only and denies everything else.
    let mut permit_ssh = empty_acl_line(AclAction::Permit);
    permit_ssh.protocol = IpProtocol::Tcp;
    permit_ssh.dst_ports = vec![PortRange::single(22)];
    let deny_all = empty_acl_line(AclAction::Deny);
    r1_dev.neutral.security_mut().ipv4_acls.insert(
        "COPP_IN".to_owned(),
        IpAccessList {
            name: "COPP_IN".to_owned(),
            lines: vec![permit_ssh, deny_all],
        },
    );
    r1_dev.neutral.management_mut().copp.host_protect_acl_v4 = Some("COPP_IN".to_owned());

    let dp = dataplane_from_devices([("r1", r1_dev)]);
    assert!(FactoredReachabilityEngine::is_eligible(&dp));

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut fdd = FddArena::new();
    let v4 = fdd.encode_ipv4_only();
    let dst = fdd.encode_ipv4_prefix(FddField::DstIp, v4_pfx("10.254.0.1/32"));
    let header_fdd = fdd.and(v4, dst);
    let factored = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd, header_fdd);

    let mut bdd = BddArena::new();
    let b_header = bdd_dst_v4(&mut bdd, "10.254.0.1/32");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, b_header)
        .expect("sym");
    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[FlowDisposition::Accepted, FlowDisposition::DeniedIn],
        false,
    );
}

#[test]
fn factored_peerless_interface_static_route_emits_exits_network() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 no shutdown
ip route 203.0.113.0 255.255.255.0 GigabitEthernet0/1
";
    let r1_dev = parse_device(Platform::CiscoIos, r1_cfg);
    let dp = dataplane_from_devices([("r1", r1_dev)]);
    assert!(FactoredReachabilityEngine::is_eligible(&dp));

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut fdd = FddArena::new();
    let v4 = fdd.encode_ipv4_only();
    let dst = fdd.encode_ipv4_prefix(FddField::DstIp, v4_pfx("203.0.113.0/24"));
    let header_fdd = fdd.and(v4, dst);
    let factored = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd, header_fdd);

    let mut bdd = BddArena::new();
    let b_header = bdd_dst_v4(&mut bdd, "203.0.113.0/24");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, b_header)
        .expect("sym");
    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[FlowDisposition::ExitsNetwork],
        false,
    );
}

#[test]
fn factored_deliver_to_subnet_honors_static_arp_and_local_proxy_arp() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.20.0.1 255.255.255.0
 no shutdown
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.20.0.2 255.255.255.0
 no shutdown
ip route 10.20.0.50 255.255.255.255 Null0
";
    // r3 owns 10.20.0.99/32 on Loopback0 (not connected to r1), so without static ARP
    // r1 would classify 10.20.0.99 as NeighborUnreachable; static ARP delivers it.
    let r3_cfg = "\
hostname r3
interface Loopback0
 ip address 10.20.0.99 255.255.255.255
";
    let mut r1_dev = parse_device(Platform::CiscoIos, r1_cfg);
    let mut r2_dev = parse_device(Platform::CiscoIos, r2_cfg);
    let r3_dev = parse_device(Platform::CiscoIos, r3_cfg);

    // Enable local_proxy_arp on r2 GigabitEthernet0/0 so r1 forwards 10.20.0.50 to r2 -> NullRouted.
    if let Some(iface) = r2_dev.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.l3_mut().local_proxy_arp = true;
    }
    // Add static ARP entry on r1 GigabitEthernet0/1 for 10.20.0.99 -> DeliveredToSubnet.
    if let Some(iface) = r1_dev.neutral.interfaces.get_mut("GigabitEthernet0/1") {
        iface
            .l3_mut()
            .static_arp_entries
            .push(hier_config_ir::StaticArpEntry {
                ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 99)),
                mac: Some("00:11:22:33:44:55".to_owned()),
                l2_interface: None,
            });
    }

    let dp = dataplane_from_devices([("r1", r1_dev), ("r2", r2_dev), ("r3", r3_dev)]);
    assert!(FactoredReachabilityEngine::is_eligible(&dp));

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut fdd = FddArena::new();
    let v4 = fdd.encode_ipv4_only();
    let dst = fdd.encode_ipv4_prefix(FddField::DstIp, v4_pfx("10.20.0.0/24"));
    let header_fdd = fdd.and(v4, dst);
    let factored = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd, header_fdd);

    let mut bdd = BddArena::new();
    let b_header = bdd_dst_v4(&mut bdd, "10.20.0.0/24");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, b_header)
        .expect("sym");
    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[
            FlowDisposition::Accepted,
            FlowDisposition::DeliveredToSubnet,
            FlowDisposition::NullRouted,
        ],
        false,
    );
}

#[test]
fn dscp_and_ttl_acl_disqualifies_factored_and_preserves_packet_meta_witness() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.0.1 255.255.255.0
 no shutdown
";
    let mut r1_dev = parse_device(Platform::CiscoIos, r1_cfg);
    let mut permit_ef_gtsm = empty_acl_line(AclAction::Permit);
    permit_ef_gtsm.dscps = vec![46];
    permit_ef_gtsm.ttl = Some(hier_config_ir::TtlMatch::eq(255));
    let deny_all = empty_acl_line(AclAction::Deny);
    r1_dev.neutral.security_mut().ipv4_acls.insert(
        "QOS_GTSM".to_owned(),
        IpAccessList {
            name: "QOS_GTSM".to_owned(),
            lines: vec![permit_ef_gtsm, deny_all],
        },
    );
    if let Some(iface) = r1_dev.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv4_acl = Some("QOS_GTSM".to_owned());
    }

    let dp = dataplane_from_devices([("r1", r1_dev)]);
    assert!(
        FactoredReachabilityEngine::is_eligible(&dp),
        "DSCP/TTL/Tracked ACLs are natively supported in Phase 3 FddArena"
    );

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut bdd = BddArena::new();
    let b_header = bdd_dst_v4(&mut bdd, "10.2.0.10/32");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, b_header)
        .expect("sym");
    let trace_engine = TracerouteEngine::new(&dp);

    // Default-meta trace on Flow-only witness fails to reproduce DeliveredToSubnet.
    let flow_only = sym
        .witness_for(&bdd, FlowDisposition::DeliveredToSubnet)
        .expect("delivered witness");
    assert!(
        trace_engine
            .trace(&start, flow_only)
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeniedIn),
        "default PacketMeta (dscp=0, ttl=64) must be denied by QOS_GTSM"
    );

    // PacketMeta-carrying witness reproduces DeliveredToSubnet via trace_with_meta!
    let (w_flow, w_meta) =
        HeaderSpace::sat_flow_with_meta(&bdd, sym.bdd_for(FlowDisposition::DeliveredToSubnet))
            .expect("meta witness");
    assert_eq!(w_meta.dscp, 46);
    assert_eq!(w_meta.ttl, Some(255));
    assert!(
        trace_engine
            .trace_with_meta(&start, w_flow, w_meta)
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeliveredToSubnet)
    );

    // Partial TTL constraint (`ttl neq 255`) must default unconstrained TTL bits to 64, not 0.
    let mut arena = BddArena::new();
    let ttl_neq_255 = HeaderSpace::encode_ttl_match(&mut arena, hier_config_ir::TtlMatch::neq(255))
        .expect("ttl neq 255");
    let (_f, meta_neq) = HeaderSpace::sat_flow_with_meta(&arena, ttl_neq_255).expect("sat");
    assert_eq!(
        meta_neq.effective_ttl(),
        64,
        "unconstrained TTL bits should default to 64 rather than 0"
    );
}

#[test]
fn dataplane_interner_and_tunnel_index_bijection_and_fail_edges() {
    let r1 = "interface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n!\ninterface Tunnel0\n ip address 172.16.0.1 255.255.255.252\n tunnel source 10.0.12.1\n tunnel destination 10.0.12.2\n!\nip route 10.2.0.0 255.255.255.0 10.0.12.2\n";
    let r2 = "interface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n!\ninterface GigabitEthernet0/1\n ip address 10.2.0.1 255.255.255.0\n!\ninterface Tunnel0\n ip address 172.16.0.2 255.255.255.252\n tunnel source 10.0.12.2\n tunnel destination 10.0.12.1\n!\n";
    let dp = dataplane_from_configs(Platform::CiscoIos, [("r1", r1), ("r2", r2)]);

    // 1. DataplaneInterner bijective lookup for NodeId, GlobalVrfId, and GlobalIfaceId.
    let interner = dp.interner();
    assert_eq!(interner.node_count(), 2);
    let n1 = interner.node_id("r1").expect("r1 node id");
    let n2 = interner.node_id("r2").expect("r2 node id");
    assert_ne!(n1, n2);
    assert_eq!(interner.node_name(n1), "r1");
    assert_eq!(interner.node_name(n2), "r2");
    assert!(interner.node_id("nonexistent").is_none());

    let vrf1 = interner.vrf_id(n1, DEFAULT_VRF).expect("r1 default vrf");
    assert_eq!(interner.vrf_id_by_name("r1", DEFAULT_VRF), Some(vrf1));
    assert_eq!(interner.vrf_parts(vrf1), (n1, DEFAULT_VRF));
    assert!(interner.vrf_count() >= 2);

    let if1 = interner
        .iface_id(n1, "GigabitEthernet0/0")
        .expect("r1 Gi0/0");
    assert_eq!(
        interner.iface_id_by_name("r1", "GigabitEthernet0/0"),
        Some(if1)
    );
    assert_eq!(interner.iface_parts(if1), (n1, "GigabitEthernet0/0"));
    assert!(interner.iface_count() >= 5);

    // 2. SynthesizedTopology::tunnel_edges_by_src O(1) lookup and JSON roundtrip preservation.
    let topo = dp.topology();
    let tun_ep = hier_config_topology::NodeInterface::new("r1", "Tunnel0");
    assert_eq!(topo.tunnel_edges.len(), 2);
    assert_eq!(topo.tunnel_edges_by_src.get(&tun_ep).map(Vec::len), Some(1));
    assert_eq!(topo.tunnel_edges_from(&tun_ep).count(), 1);

    let json = serde_json::to_string(topo).expect("serialize topo");
    let rt: hier_config_topology::SynthesizedTopology =
        serde_json::from_str(&json).expect("deserialize topo");
    assert_eq!(&rt, topo);
    assert_eq!(rt.tunnel_edges_from(&tun_ep).count(), 1);

    // 3. Pre-converted fail_edges mask blocks traffic across failed interface.
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);
    let mut bdd = BddArena::new();
    let dst = bdd_dst_v4(&mut bdd, "10.2.0.10/32");
    let ok_res = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, dst)
        .expect("reachability without failure");
    assert!(
        !ok_res
            .bdd_for(FlowDisposition::DeliveredToSubnet)
            .is_false()
    );

    let fail_nodes = std::collections::BTreeSet::new();
    let fail_edges =
        std::collections::BTreeSet::from([("r1".to_string(), "GigabitEthernet0/0".to_string())]);
    let failed_res = SymbolicReachabilityEngine::new(&dp)
        .with_failure_mask(&fail_nodes, &fail_edges)
        .reachability(&mut bdd, &start, dst)
        .expect("reachability with failed edge");
    assert!(
        failed_res
            .bdd_for(FlowDisposition::DeliveredToSubnet)
            .is_false()
    );
    assert!(
        !failed_res
            .bdd_for(FlowDisposition::NeighborUnreachable)
            .is_false()
    );
}

#[test]
fn pathological_blacklist_keeps_dec_table_fib_only_and_matches_symbolic() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.0.1 255.255.0.0
 no shutdown
";
    let mut r1_dev = parse_device(Platform::CiscoIos, r1_cfg);
    let mut lines = Vec::with_capacity(1_025);
    // 1,024 individual /32 blacklist entries inside 10.2.0.0/16 followed by permit any.
    for i in 0u16..1_024 {
        let mut deny = empty_acl_line(AclAction::Deny);
        let octet3 = u8::try_from((i >> 8) + 10).expect("octet3");
        let octet4 = u8::try_from(i & 0xFF).expect("octet4");
        deny.dst_prefix = Some(
            hier_config_ir::Ipv4Prefix::new(Ipv4Addr::new(10, 2, octet3, octet4), 32)
                .expect("valid /32"),
        );
        lines.push(deny);
    }
    lines.push(empty_acl_line(AclAction::Permit));
    r1_dev.neutral.security_mut().ipv4_acls.insert(
        "HUGE_BLACKLIST".to_owned(),
        IpAccessList {
            name: "HUGE_BLACKLIST".to_owned(),
            lines,
        },
    );
    if let Some(iface) = r1_dev.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv4_acl = Some("HUGE_BLACKLIST".to_owned());
    }

    let dp = dataplane_from_devices([("r1", r1_dev)]);
    assert!(FactoredReachabilityEngine::is_eligible(&dp));

    // DecTableV4 must stay strictly FIB-driven (NOT fragmented by the 1,024 ACL /32 cuts!).
    let dec_v4 = DecTable::from_dataplane(&dp);
    assert!(
        dec_v4.len() < 32,
        "expected FIB-only DecTableV4 (< 32 intervals), got {}",
        dec_v4.len()
    );

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut fdd = FddArena::new();
    let header_fdd = fdd.encode_ipv4_only();
    let factored = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd, header_fdd);

    let mut bdd = BddArena::new();
    let sym_query = HeaderSpace::encode_ipv4_only(&mut bdd).expect("v4");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, sym_query)
        .expect("sym");

    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[
            FlowDisposition::Accepted,
            FlowDisposition::DeliveredToSubnet,
            FlowDisposition::DeniedIn,
            FlowDisposition::NoRoute,
        ],
        false,
    );
    assert!(
        !factored.dispositions().is_empty(),
        "FactoredReachabilityResult must preserve symbolic (DecBitSet, AtomBitSet) dispositions"
    );
    let cubes = factored.summarize_cubes(16);
    assert!(!cubes.is_empty(), "summarize_cubes must produce cubes");
}

#[test]
fn atom_cap_fallback_delegates_to_layer1_and_increments_fallback_count() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/2
 ip address 10.3.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/3
 ip address 10.4.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/4
 ip address 10.5.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/5
 ip address 10.6.0.1 255.255.255.0
 no shutdown
";
    let mut r1_dev = parse_device(Platform::CiscoIos, r1_cfg);
    // 6 independent overlapping predicates -> 2^6 = 64 atoms (> max_atoms = 16).
    let mut fdd_check = FddArena::new();
    let v4 = fdd_check.encode_ipv4_only();
    let mut preds = Vec::new();
    for i in 0u8..6 {
        let acl_name = format!("ACL_{i}");
        let mut p = empty_acl_line(AclAction::Permit);
        match i {
            0 => {
                p.src_prefix = Some(
                    hier_config_ir::Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("p"),
                );
            }
            1 => {
                p.dst_prefix = Some(
                    hier_config_ir::Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16).expect("p"),
                );
            }
            2 => p.protocol = IpProtocol::Tcp,
            3 => p.dst_ports = vec![PortRange::new(80, 443).expect("port")],
            4 => p.src_ports = vec![PortRange::new(1024, 65535).expect("port")],
            _ => p.dscps = vec![46],
        }
        let acl = IpAccessList {
            name: acl_name.clone(),
            lines: vec![p, empty_acl_line(AclAction::Deny)],
        };
        preds.push(fdd_check.compile_ipv4_acl_restricted(&acl, v4));
        r1_dev
            .neutral
            .security_mut()
            .ipv4_acls
            .insert(acl_name.clone(), acl);
        let iface_name = format!("GigabitEthernet0/{i}");
        if let Some(iface) = r1_dev.neutral.interfaces.get_mut(&iface_name) {
            iface.security_mut().ingress_ipv4_acl = Some(acl_name);
        }
    }

    // Direct PolicyApBasis::try_build_with_max_atoms must return Err(ApLimitError::AtomLimitExceeded).
    let err = PolicyApBasis::try_build_with_max_atoms(fdd_check, v4, &preds, 16)
        .expect_err("64 atoms must exceed max_atoms = 16");
    assert!(matches!(
        err,
        hier_config_dataplane::ApLimitError::AtomLimitExceeded { limit: 16, .. }
    ));

    let dp = dataplane_from_devices([("r1", r1_dev)]);
    assert_eq!(
        dp.memory_stats()
            .factored_index_bytes
            .factored_fallback_count,
        0
    );

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut fdd = FddArena::new();
    let header_fdd = fdd.encode_ipv4_only();
    let factored = FactoredReachabilityEngine::new(&dp)
        .with_max_atoms(16)
        .reachability(&start, fdd, header_fdd);

    assert_eq!(
        dp.memory_stats()
            .factored_index_bytes
            .factored_fallback_count,
        1,
        "atom-cap fallback must increment factored_fallback_count"
    );

    let mut bdd = BddArena::new();
    let sym_query = HeaderSpace::encode_ipv4_only(&mut bdd).expect("v4");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, sym_query)
        .expect("sym");

    assert_factored_matches_sym_and_trace(
        &dp,
        &start,
        &factored,
        &sym,
        &[
            FlowDisposition::Accepted,
            FlowDisposition::DeliveredToSubnet,
            FlowDisposition::DeniedIn,
            FlowDisposition::NoRoute,
        ],
        false,
    );
    assert!(
        !factored.summarize_cubes(8).is_empty(),
        "fallback result must still summarize header cubes"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn forked_snapshot_uses_branch_predicate_overlay_and_matches_symbolic_diff() {
    let r1_base = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.0.1 255.255.255.0
 no shutdown
";
    let mut dev_base = parse_device(Platform::CiscoIos, r1_base);
    let mut permit_https_ef = empty_acl_line(AclAction::Permit);
    permit_https_ef.protocol = IpProtocol::Tcp;
    permit_https_ef.dst_ports = vec![PortRange::new(443, 443).expect("port")];
    permit_https_ef.dscps = vec![46];
    permit_https_ef.ttl = Some(hier_config_ir::TtlMatch::eq(255));
    dev_base.neutral.security_mut().ipv4_acls.insert(
        "INGRESS".to_owned(),
        IpAccessList {
            name: "INGRESS".to_owned(),
            lines: vec![permit_https_ef.clone(), empty_acl_line(AclAction::Deny)],
        },
    );
    if let Some(iface) = dev_base.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv4_acl = Some("INGRESS".to_owned());
    }

    let base_snap =
        hier_config_topology::NetworkSnapshot::new().with_device("r1", dev_base.clone());
    let base_dp = Dataplane::from_snapshot(&base_snap);

    // Candidate snapshot modifies only the ACL (adds TCP/80 permit with DSCP 46, TTL 255).
    let mut dev_cand = dev_base;
    let mut permit_port80_ef = empty_acl_line(AclAction::Permit);
    permit_port80_ef.protocol = IpProtocol::Tcp;
    permit_port80_ef.dst_ports = vec![PortRange::new(80, 80).expect("port")];
    permit_port80_ef.dscps = vec![46];
    permit_port80_ef.ttl = Some(hier_config_ir::TtlMatch::eq(255));
    dev_cand.neutral.security_mut().ipv4_acls.insert(
        "INGRESS".to_owned(),
        IpAccessList {
            name: "INGRESS".to_owned(),
            lines: vec![
                permit_https_ef,
                permit_port80_ef,
                empty_acl_line(AclAction::Deny),
            ],
        },
    );
    let cand_snap = hier_config_topology::NetworkSnapshot::new().with_device("r1", dev_cand);
    assert!(base_dp.shares_routing_inputs(&cand_snap));
    let cand_dp = base_dp.fork_with_snapshot(&cand_snap);

    let start = StartLocation::interface("r1", "GigabitEthernet0/0");
    let mut fdd_ref = FddArena::new();
    let h_ref = fdd_ref.encode_ipv4_only();
    let ref_res = FactoredReachabilityEngine::new(&base_dp).reachability(&start, fdd_ref, h_ref);

    // Verify DataplaneMemoryStats reports FDD arena and factored index breakdowns.
    let base_stats = base_dp.memory_stats();
    assert!(base_stats.fdd_arena_bytes > 0);
    assert!(base_stats.factored_index_bytes.dec_v4 > 0);
    assert!(base_stats.factored_index_bytes.dec_v6 > 0);
    assert!(base_stats.factored_index_bytes.ap_basis > 0);
    assert!(base_stats.factored_index_bytes.atom_count > 0);
    assert_eq!(base_stats.factored_index_bytes.factored_fallback_count, 0);

    let mut fdd_cand = FddArena::new();
    let h_cand = fdd_cand.encode_ipv4_only();
    let cand_res = FactoredReachabilityEngine::new(&cand_dp).reachability(&start, fdd_cand, h_cand);

    let base_idx = base_dp.factored_index().expect("base factored index");
    let cand_idx = cand_dp.factored_index().expect("cand factored index");
    assert!(
        cand_idx.used_overlay(),
        "fork_with_snapshot must refine base basis via BranchPredicateOverlay"
    );
    assert!(
        Arc::ptr_eq(base_idx.dec_table_v4(), cand_idx.dec_table_v4()),
        "forked snapshot must share base DecTableV4 via Arc"
    );

    // Verify bitwise overlay diff_witnesses detects increased TCP/80 reachability and zero decrease.
    let (increased, decreased) = hier_config_dataplane::FactoredReachabilityResult::diff_witnesses(
        &ref_res,
        &cand_res,
        &[FlowDisposition::DeliveredToSubnet],
    )
    .expect("diff_witnesses");
    assert!(decreased.is_none(), "no reachability was removed");
    let inc = increased.expect("TCP/80 DSCP=46 TTL=255 reachability was added");
    assert_eq!(inc.flow.ip_protocol, 6);
    assert_eq!(inc.flow.dst_port, 80);
    assert_eq!(inc.meta.dscp, 46);
    assert_eq!(inc.meta.ttl, Some(255));
    assert!(
        TracerouteEngine::new(&base_dp)
            .trace_with_meta(&start, inc.flow, inc.meta)
            .iter()
            .all(|t| t.disposition == FlowDisposition::DeniedIn)
    );
    assert!(
        TracerouteEngine::new(&cand_dp)
            .trace_with_meta(&start, inc.flow, inc.meta)
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeliveredToSubnet)
    );
}

#[test]
fn multi_start_dscp_ttl_and_summarize_cubes_match_symbolic() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.12.0.1 255.255.255.252
 no shutdown
ip route 10.2.0.0 255.255.255.0 10.12.0.2
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.12.0.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.2.0.1 255.255.255.0
 no shutdown
ip route 10.1.0.0 255.255.255.0 10.12.0.1
";
    let mut r1 = parse_device(Platform::CiscoIos, r1_cfg);
    let r2 = parse_device(Platform::CiscoIos, r2_cfg);
    let mut permit_ef = empty_acl_line(AclAction::Permit);
    permit_ef.dscps = vec![46];
    permit_ef.ttl = Some(hier_config_ir::TtlMatch::eq(255));
    r1.neutral.security_mut().ipv4_acls.insert(
        "EF_ONLY".to_owned(),
        IpAccessList {
            name: "EF_ONLY".to_owned(),
            lines: vec![permit_ef, empty_acl_line(AclAction::Deny)],
        },
    );
    if let Some(iface) = r1.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv4_acl = Some("EF_ONLY".to_owned());
    }

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    let starts = vec![
        StartLocation::interface("r1", "GigabitEthernet0/0"),
        StartLocation::node_vrf("r1", DEFAULT_VRF),
        StartLocation::node_vrf("r2", DEFAULT_VRF),
    ];

    let mut fdd = FddArena::new();
    let dst_pfx = hier_config_ir::Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24).expect("pfx");
    let v4 = fdd.encode_ipv4_only();
    let dst_fdd = fdd.encode_ipv4_prefix(FddField::DstIp, dst_pfx);
    let header_fdd = fdd.and(v4, dst_fdd);

    let factored_results =
        FactoredReachabilityEngine::new(&dp).reachability_many(&starts, &fdd, header_fdd);
    assert_eq!(factored_results.len(), starts.len());

    let mut bdd = BddArena::new();
    let sym_query = bdd_dst_v4(&mut bdd, "10.2.0.0/24");
    let sym_results = SymbolicReachabilityEngine::new(&dp)
        .reachability_many(&mut bdd, &starts, sym_query)
        .expect("sym many");

    let trace_engine = TracerouteEngine::new(&dp);
    for ((start, factored), sym) in starts
        .iter()
        .zip(factored_results.iter())
        .zip(sym_results.iter())
    {
        assert_factored_matches_sym_and_trace(
            &dp,
            start,
            factored,
            sym,
            &[
                FlowDisposition::Accepted,
                FlowDisposition::DeliveredToSubnet,
            ],
            false,
        );
        for &disp in factored.dispositions().keys() {
            let cubes = factored.summarize_cubes_for(disp, 8);
            assert!(
                !cubes.is_empty(),
                "expected cubes for {start:?} disposition {disp:?}"
            );
            for cube in cubes {
                let w = cube.witness_with_meta();
                assert!(
                    trace_engine
                        .trace_with_meta(start, w.flow, w.meta)
                        .iter()
                        .any(|t| t.disposition == disp),
                    "cube witness {w:?} failed to reproduce {disp:?} from {start:?}"
                );
            }
        }
    }
}
