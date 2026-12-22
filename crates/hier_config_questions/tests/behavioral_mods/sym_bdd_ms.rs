//! Vendor-neutral behavioral tests covering Minesweeper, Symbolic BDD, FDD,
//! Atomic Predicates, `HybridBitSet`, `HeaderSpace`, and `HeaderCubeSummary` in
//! `hier_config_dataplane`.

#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::assert_is_empty
)]

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::PacketMeta;
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix, NetworkObjectGroup, NeutralConfig,
    PortRange as IrPortRange, ServiceObjectEntry, ServiceObjectGroup, TcpFlags as IrTcpFlags,
    TtlMatch,
};
use hier_config_symbolic::{
    BddArena, BddId, FddArena, FddField, FddId, Flow, HeaderSpace, HybridBitSet,
    IpPrefix as HsIpPrefix, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, TcpFlags as HsTcpFlags, TcpFlagsMatch, summarize_header_space,
};

fn hash_of<T: Hash>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

// ===========================================================================
// 1. HybridBitSet (bitset.rs)
// ===========================================================================

#[test]
fn b90_hybrid_bitset_all_container_types_and_algebra() {
    // Empty and zero-length `all(0)`
    let empty = HybridBitSet::empty(0);
    assert!(empty.is_empty());
    assert_eq!(empty.count_ones(), 0);
    assert_eq!(empty.first_one(), None);
    assert!(!empty.contains(0));
    assert!(!empty.contains(usize::MAX));
    assert_eq!(empty.heap_bytes(), 0);
    assert_eq!(HybridBitSet::all(0), empty);

    // Multi-chunk Runs via `all(150_000)` (> 2 chunks of 65536 bits)
    let big_all = HybridBitSet::all(150_000);
    assert!(!big_all.is_empty());
    assert_eq!(big_all.count_ones(), 150_000);
    assert_eq!(big_all.first_one(), Some(0));
    assert!(big_all.contains(0));
    assert!(big_all.contains(65_536));
    assert!(big_all.contains(149_999));
    assert!(!big_all.contains(150_000));
    assert!(big_all.heap_bytes() > 0);

    // Construct three representations in chunk 0:
    // (a) Array: sparse 10 bits
    let mut arr = HybridBitSet::empty(0);
    for i in [1usize, 3, 5, 6, 7, 20, 100, 101, 250, 500] {
        arr.set(i);
    }
    arr.set(5); // duplicate set in Array
    assert_eq!(arr.count_ones(), 10);
    assert_eq!(arr.first_one(), Some(1));
    assert!(arr.contains(100));
    assert!(!arr.contains(102));
    assert!(arr.heap_bytes() > 0);

    // (b) Runs: contiguous range + scattered inserts into Runs (merging adjacent runs)
    let mut runs = HybridBitSet::all(64); // Runs([(0, 63)])
    runs.set(100);
    runs.set(102);
    runs.set(101); // bridges (100,100) and (102,102) -> (100,102)
    runs.set(64); // extends (0,63) -> (0,64)
    runs.set(99); // extends (100,102) -> (99,102)
    runs.set(10); // already inside (0,64)
    assert_eq!(runs.count_ones(), 65 + 4);
    assert_eq!(runs.first_one(), Some(0));
    assert!(runs.contains(101));
    assert!(!runs.contains(80));
    assert!(runs.heap_bytes() > 0);

    // (c) Bitmap: >512 scattered even bits in chunk 0 (promotes Array -> Bitmap)
    let mut bmp = HybridBitSet::empty(0);
    for i in (0..2000).step_by(2) {
        bmp.set(i);
    }
    assert_eq!(bmp.count_ones(), 1000);
    assert_eq!(bmp.first_one(), Some(0));
    assert!(bmp.contains(1998));
    assert!(!bmp.contains(1999));
    assert!(bmp.heap_bytes() >= 8192);

    // Runs -> Bitmap promotion (> 2048 disjoint runs)
    let mut runs_promo = HybridBitSet::all(1); // Runs([(0, 0)])
    for i in (2..6000).step_by(2) {
        runs_promo.set(i);
    }
    assert_eq!(runs_promo.count_ones(), 3000);
    assert!(runs_promo.contains(5998));

    // Cross-representation PartialEq & Hash consistency:
    let runs_64 = HybridBitSet::all(64);
    let mut arr_64 = HybridBitSet::empty(0);
    for i in 0..64 {
        arr_64.set(i);
    }
    assert_eq!(runs_64, arr_64);
    assert_eq!(hash_of(&runs_64), hash_of(&arr_64));

    let runs_1200 = HybridBitSet::all(1200);
    let mut bmp_1200 = HybridBitSet::empty(0);
    for i in (0..1200).step_by(2) {
        bmp_1200.set(i);
    }
    for i in (1..1200).step_by(2) {
        bmp_1200.set(i);
    }
    assert_eq!(runs_1200, bmp_1200);
    assert_eq!(hash_of(&runs_1200), hash_of(&bmp_1200));

    // All 9 (Array, Runs, Bitmap) x (Array, Runs, Bitmap) pairs for and / or / diff / union_with
    let sets = [&arr, &runs, &bmp];
    for a in &sets {
        for b in &sets {
            let a_vec: Vec<usize> = a.iter_ones().collect();
            let b_vec: Vec<usize> = b.iter_ones().collect();

            let inter = a.and(b);
            let expected_and: Vec<usize> = a_vec
                .iter()
                .copied()
                .filter(|x| b_vec.binary_search(x).is_ok())
                .collect();
            assert_eq!(inter.iter_ones().collect::<Vec<_>>(), expected_and);

            let uni = a.or(b);
            let mut expected_or = a_vec.clone();
            expected_or.extend_from_slice(&b_vec);
            expected_or.sort_unstable();
            expected_or.dedup();
            assert_eq!(uni.iter_ones().collect::<Vec<_>>(), expected_or);

            let diff = a.diff(b);
            let expected_diff: Vec<usize> = a_vec
                .iter()
                .copied()
                .filter(|x| b_vec.binary_search(x).is_err())
                .collect();
            assert_eq!(diff.iter_ones().collect::<Vec<_>>(), expected_diff);

            let mut in_place = (*a).clone();
            in_place.union_with(b);
            assert_eq!(in_place, uni);
        }
    }

    // Disjoint / empty results from chunk_and / chunk_diff + finalize_bitmap -> empty/array/runs/bitmap
    let mut bmp_odd = HybridBitSet::empty(0);
    for i in (1..2000).step_by(2) {
        bmp_odd.set(i);
    }
    assert!(bmp.and(&bmp_odd).is_empty());
    assert!(bmp.diff(&bmp).is_empty());
    let merged_runs = bmp.or(&bmp_odd);
    assert_eq!(merged_runs.count_ones(), 2000);
    let sparse_res = bmp.and(&arr);
    assert_eq!(
        sparse_res.iter_ones().collect::<Vec<_>>(),
        vec![6, 20, 100, 250, 500]
    );

    // Multi-chunk merge_chunks & union_with
    let mut left = HybridBitSet::empty(0);
    left.set(5); // chunk 0
    left.set((2 << 16) + 10); // chunk 2
    left.set((4 << 16) + 3); // chunk 4
    let mut right = HybridBitSet::empty(0);
    right.set((1 << 16) + 7); // chunk 1
    right.set((2 << 16) + 10); // chunk 2
    right.set((2 << 16) + 11); // chunk 2
    right.set((3 << 16) + 9); // chunk 3
    right.set((5 << 16) + 1); // chunk 5

    assert_eq!(
        left.and(&right).iter_ones().collect::<Vec<_>>(),
        vec![(2 << 16) + 10]
    );
    assert_eq!(
        left.diff(&right).iter_ones().collect::<Vec<_>>(),
        vec![5, (4 << 16) + 3]
    );
    let mut u = left.clone();
    u.union_with(&empty);
    assert_eq!(u, left);
    let mut e2 = HybridBitSet::empty(0);
    e2.union_with(&right);
    assert_eq!(e2, right);
    u.union_with(&right);
    assert_eq!(u, left.or(&right));
    assert_eq!(u.count_ones(), 7);
}

// ===========================================================================
// 2. BddArena (bdd.rs)
// ===========================================================================

#[test]
fn b90_bdd_arena_ops_quantifiers_preferences_gc_and_limits() {
    let mut arena = BddArena::default();
    assert!(arena.max_nodes() > 0);
    arena.set_max_nodes(50_000);
    assert_eq!(arena.max_nodes(), 50_000);

    assert!(BddId::TRUE.is_true());
    assert!(BddId::FALSE.is_false());
    assert!(BddId::TRUE.is_terminal());
    assert!(BddId::FALSE.is_terminal());
    assert!(arena.is_tautology(BddId::TRUE));
    assert!(!arena.is_tautology(BddId::FALSE));

    let v0 = arena.var(0).expect("v0");
    let v1 = arena.var(1).expect("v1");
    let v2 = arena.var(2).expect("v2");
    let v3 = arena.var(3).expect("v3");
    let v4 = arena.var(4).expect("v4");
    let not_v0 = arena.not(v0).expect("not v0");
    let not_v2 = arena.not(v2).expect("not v2");

    // xor, implies, ite (all fast paths + general 3-var case)
    let x01 = arena.xor(v0, v1).expect("xor");
    assert_eq!(arena.xor(v0, v0).expect("xor self"), BddId::FALSE);
    assert_eq!(arena.xor(v0, BddId::FALSE).expect("xor false"), v0);
    assert_eq!(arena.xor(v0, BddId::TRUE).expect("xor true"), not_v0);
    assert_eq!(arena.xor(BddId::TRUE, v0).expect("xor true lhs"), not_v0);

    let imp = arena.implies(v0, v1).expect("implies");
    let not_v0_or_v1 = arena.or(not_v0, v1).expect("or");
    assert_eq!(imp, not_v0_or_v1);

    // ITE fast paths and general 3-variable case
    assert_eq!(arena.ite(BddId::TRUE, v1, v2).expect("ite t"), v1);
    assert_eq!(arena.ite(BddId::FALSE, v1, v2).expect("ite f"), v2);
    assert_eq!(arena.ite(v0, v1, v1).expect("ite eq"), v1);
    assert_eq!(
        arena.ite(v0, BddId::TRUE, BddId::FALSE).expect("ite id"),
        v0
    );
    assert_eq!(
        arena.ite(v0, BddId::FALSE, BddId::TRUE).expect("ite not"),
        not_v0
    );
    assert_eq!(
        arena.ite(v0, BddId::TRUE, v1).expect("ite or"),
        arena.or(v0, v1).expect("or")
    );
    assert_eq!(
        arena.ite(v0, v1, BddId::FALSE).expect("ite and"),
        arena.and(v0, v1).expect("and")
    );
    assert_eq!(
        arena.ite(v0, BddId::FALSE, v1).expect("ite diff"),
        arena.diff(v1, v0).expect("diff")
    );
    assert_eq!(arena.ite(v0, v1, BddId::TRUE).expect("ite imp"), imp);
    let ite_gen = arena.ite(v0, v1, v2).expect("ite general");
    let ite_gen2 = arena.ite(v2, x01, v3).expect("ite general 2");
    assert!(!ite_gen.is_terminal());
    assert!(!ite_gen2.is_terminal());

    // restrict
    assert_eq!(arena.restrict(ite_gen, 0, true).expect("restrict t"), v1);
    assert_eq!(arena.restrict(ite_gen, 0, false).expect("restrict f"), v2);
    assert_eq!(
        arena.restrict(ite_gen, 5, true).expect("restrict absent"),
        ite_gen
    );

    // exists_var, exists (contiguous & non-contiguous & empty), forall
    let c = arena.and(v0, v2).expect("and");
    let c = arena.and(c, v4).expect("and");
    assert_eq!(
        arena.exists_var(c, 2).expect("exists_var"),
        arena.and(v0, v4).expect("and")
    );
    assert_eq!(arena.exists(c, &[]).expect("exists empty"), c);
    assert_eq!(arena.exists(c, &[0, 4]).expect("exists non-contig"), v2);
    assert_eq!(arena.exists(c, &[2, 0]).expect("exists unsorted"), v4);
    assert_eq!(arena.exists(c, &[0, 1, 2]).expect("exists contig"), v4);
    assert_eq!(arena.forall(imp, &[0]).expect("forall"), v1);
    assert_eq!(arena.forall(v0, &[0]).expect("forall false"), BddId::FALSE);

    // sat_one, is_singleton, eval
    assert_eq!(arena.sat_one(BddId::FALSE), None);
    assert_eq!(arena.sat_one(BddId::TRUE), Some(Vec::new()));
    assert!(!arena.is_singleton(BddId::FALSE, 3));
    assert!(!arena.is_singleton(BddId::TRUE, 3));
    let single = arena.and(v0, v1).expect("and");
    let single = arena.and(single, not_v2).expect("and");
    assert!(arena.is_singleton(single, 3));
    assert!(!arena.is_singleton(single, 4));
    assert!(arena.eval(single, |var| matches!(var, 0 | 1)));
    assert!(!arena.eval(single, |var| var == 0));

    // apply_ordered_preferences
    let (pref, applied) = arena
        .apply_ordered_preferences(BddId::TRUE, &[v0, v1, not_v2], 3)
        .expect("prefs");
    assert_eq!(pref, single);
    assert_eq!(applied, 3);

    // fixed_leading_bits_u32 / fixed_leading_bits_u128
    assert_eq!(arena.fixed_leading_bits_u32(BddId::FALSE, 0, 32), None);
    assert_eq!(arena.fixed_leading_bits_u128(BddId::FALSE, 0, 128), None);
    assert_eq!(
        arena.fixed_leading_bits_u32(BddId::TRUE, 0, 32),
        Some((0, 0))
    );
    assert_eq!(
        arena.fixed_leading_bits_u128(BddId::TRUE, 0, 128),
        Some((0, 0))
    );

    // Cache clear + GC + collect_garbage_since
    arena.clear_apply_caches();
    let keep = [single, ite_gen2];
    let _reclaimed = arena.collect_garbage(&keep);
    assert!(arena.eval(single, |var| matches!(var, 0 | 1)));
    let _reclaimed2 = arena.collect_garbage_since(0, &keep);

    // BddLimitError & Display
    let mut tiny = BddArena::with_max_nodes(3);
    let mut cur = BddId::TRUE;
    let mut err_opt = None;
    for i in 0..10u16 {
        match tiny.var(i).and_then(|v| tiny.and(cur, v)) {
            Ok(next) => cur = next,
            Err(e) => {
                err_opt = Some(e);
                break;
            }
        }
    }
    let err = err_opt.expect("should hit BddLimitError");
    assert!(err.to_string().contains("BDD node limit exceeded"));
}

// ===========================================================================
// 3. FddArena (fdd.rs)
// ===========================================================================

#[test]
fn b90_fdd_arena_object_groups_icmp_ipv6_and_to_bdd() {
    let mut fdd = FddArena::default();

    // encode_interval edge cases: empty (lo > hi), full domain, partial
    assert_eq!(
        fdd.encode_interval(FddField::DstPort, 100, 50),
        FddId::FALSE
    );
    assert_eq!(
        fdd.encode_interval(FddField::IpProtocol, 0, u128::from(u8::MAX)),
        FddId::TRUE
    );

    // encode_ipv4_prefix_set: empty, overlapping, adjacent, non-adjacent
    assert_eq!(
        fdd.encode_ipv4_prefix_set(FddField::DstIp, &[]),
        FddId::FALSE
    );
    let pfx_set = fdd.encode_ipv4_prefix_set(
        FddField::DstIp,
        &[
            IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).expect("p1"),
            IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24).expect("p2"),
            IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 128), 25).expect("p3"),
            IrIpv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).expect("p4"),
        ],
    );
    assert!(!pfx_set.is_terminal());

    // encode_port_ranges empty & non-empty
    assert_eq!(fdd.encode_port_ranges(FddField::DstPort, &[]), FddId::TRUE);

    // encode_tcp_flags_mask empty & non-empty
    let empty_flags = IrTcpFlags { mask: 0, value: 0 };
    assert_eq!(fdd.encode_tcp_flags_mask(empty_flags), FddId::TRUE);
    let syn_ack = IrTcpFlags {
        mask: 0x12,
        value: 0x12,
    };
    let f_syn_ack = fdd.encode_tcp_flags_mask(syn_ack);
    assert!(!f_syn_ack.is_terminal());

    // Build NeutralConfig with network & service object-groups
    let mut cfg = NeutralConfig::new();
    let net_og = NetworkObjectGroup {
        name: "CORP_NETS".to_string(),
        prefixes: vec![
            IrIpv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 16).expect("p"),
            IrIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 16).expect("p"),
        ],
        ipv6_prefixes: vec![],
        fqdns: vec![],
        nested_groups: vec![],
    };
    cfg.security_mut()
        .network_object_groups
        .insert("CORP_NETS", net_og);

    let empty_net_og = NetworkObjectGroup {
        name: "EMPTY_NETS".to_string(),
        prefixes: vec![],
        ipv6_prefixes: vec![],
        fqdns: vec![],
        nested_groups: vec![],
    };
    cfg.security_mut()
        .network_object_groups
        .insert("EMPTY_NETS", empty_net_og);

    let svc_og = ServiceObjectGroup {
        name: "WEB_AND_ICMP".to_string(),
        entries: vec![
            ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: vec![IrPortRange::new(1024, 65535).expect("pr")],
                dst_ports: vec![IrPortRange::single(443), IrPortRange::single(80)],
                icmp_type: None,
                icmp_code: None,
            },
            ServiceObjectEntry {
                protocol: IpProtocol::Icmp,
                src_ports: vec![],
                dst_ports: vec![],
                icmp_type: Some(8),
                icmp_code: Some(0),
            },
            ServiceObjectEntry {
                protocol: IpProtocol::Icmp,
                src_ports: vec![],
                dst_ports: vec![],
                icmp_type: Some(3),
                icmp_code: None,
            },
            ServiceObjectEntry {
                protocol: IpProtocol::Icmp,
                src_ports: vec![],
                dst_ports: vec![],
                icmp_type: None,
                icmp_code: Some(1),
            },
        ],
        nested_groups: vec![],
    };
    cfg.security_mut()
        .service_object_groups
        .insert("WEB_AND_ICMP", svc_og);

    let empty_svc_og = ServiceObjectGroup {
        name: "EMPTY_SVC".to_string(),
        entries: vec![],
        nested_groups: vec![],
    };
    cfg.security_mut()
        .service_object_groups
        .insert("EMPTY_SVC", empty_svc_og);

    let mut acl = IpAccessList {
        name: "OG_ACL".to_string(),
        ..IpAccessList::default()
    };
    let mut l1 = AclLine::new(AclAction::Permit);
    l1.protocol = IpProtocol::Any;
    l1.src_object_group = Some("CORP_NETS".to_string());
    l1.dst_object_group = Some("CORP_NETS".to_string());
    l1.service_object_group = Some("WEB_AND_ICMP".to_string());
    l1.tcp_flags = Some(syn_ack);
    acl.lines.push(l1);

    let mut l2 = AclLine::new(AclAction::Permit);
    l2.protocol = IpProtocol::Tcp;
    l2.dst_object_group = Some("CORP_NETS".to_string());
    l2.service_object_group = Some("WEB_AND_ICMP".to_string());
    l2.src_prefix = Some(IrIpv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16).expect("p"));
    acl.lines.push(l2);

    let mut l3 = AclLine::new(AclAction::Permit);
    l3.dst_object_group = Some("EMPTY_NETS".to_string());
    acl.lines.push(l3);

    let mut l4 = AclLine::new(AclAction::Permit);
    l4.src_object_group = Some("EMPTY_NETS".to_string());
    acl.lines.push(l4);

    let mut l5 = AclLine::new(AclAction::Permit);
    l5.service_object_group = Some("EMPTY_SVC".to_string());
    acl.lines.push(l5);

    let mut l6 = AclLine::new(AclAction::Deny);
    l6.protocol = IpProtocol::Icmp;
    l6.icmp_type = Some(8);
    l6.icmp_code = Some(0);
    acl.lines.push(l6);

    let compiled_v4 = fdd.compile_ipv4_acl_with_config(&cfg, &acl);
    assert!(!compiled_v4.permit.is_false());
    assert!(!compiled_v4.deny.is_false());

    // Convert compiled IPv4 FDD to BDD and verify equivalence on witness flow
    let mut bdd_arena = BddArena::new();
    let permit_bdd = fdd
        .to_bdd(compiled_v4.permit, &mut bdd_arena)
        .expect("v4 fdd to_bdd");
    assert!(!permit_bdd.is_false());
    let witness_v4 = fdd.sat_flow(compiled_v4.permit).expect("sat_flow v4");
    assert!(fdd.eval(compiled_v4.permit, witness_v4));
    assert!(HeaderSpace::eval_flow(&bdd_arena, permit_bdd, witness_v4));
    assert_eq!(fdd.sat_flow(FddId::FALSE), None);
    assert!(fdd.sat_flow(FddId::TRUE).is_some());

    // IPv6 ACL encoding + compile_ipv6_acl + to_bdd + eval + sat_flow
    let mut acl6 = Ipv6AccessList {
        name: "V6_ACL".to_string(),
        ..Ipv6AccessList::default()
    };
    let mut v6_l1 = Ipv6AclLine::new(AclAction::Permit);
    v6_l1.protocol = IpProtocol::Tcp;
    v6_l1.src_prefix =
        Some(IrIpv6Prefix::new("2001:db8:1::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"));
    v6_l1.dst_prefix =
        Some(IrIpv6Prefix::new("2001:db8:2::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"));
    v6_l1.src_ports = vec![IrPortRange::new(1024, 65535).expect("pr")];
    v6_l1.dst_ports = vec![IrPortRange::single(443)];
    v6_l1.tcp_flags = Some(syn_ack);
    let _single_v6 = fdd.encode_ipv6_acl_line(&v6_l1);
    acl6.lines.push(v6_l1);

    let mut v6_l2 = Ipv6AclLine::new(AclAction::Permit);
    v6_l2.protocol = IpProtocol::Icmpv6;
    v6_l2.icmp_type = Some(128);
    v6_l2.icmp_code = Some(0);
    acl6.lines.push(v6_l2);

    let compiled_v6 = fdd.compile_ipv6_acl(&acl6);
    let permit_v6_bdd = fdd
        .to_bdd(compiled_v6.permit, &mut bdd_arena)
        .expect("v6 fdd to_bdd");
    let witness_v6 = fdd.sat_flow(compiled_v6.permit).expect("sat_flow v6");
    assert!(witness_v6.src_ip.is_ipv6());
    assert!(fdd.eval(compiled_v6.permit, witness_v6));
    assert!(HeaderSpace::eval_flow(
        &bdd_arena,
        permit_v6_bdd,
        witness_v6
    ));

    // Non-dyadic interval on DstIp (10.0.0.1..=10.0.0.5) converted to BDD
    let non_dyadic = fdd.encode_interval(
        FddField::DstIp,
        u128::from(Ipv4Addr::new(10, 0, 0, 1).to_bits()),
        u128::from(Ipv4Addr::new(10, 0, 0, 5).to_bits()),
    );
    let v4_only = fdd.encode_interval(FddField::IpVersion, 0, 0);
    let nd_v4 = fdd.and(v4_only, non_dyadic);
    let nd_bdd = fdd
        .to_bdd(nd_v4, &mut bdd_arena)
        .expect("non-dyadic to_bdd");
    let nd_flow = fdd.sat_flow(nd_v4).expect("nd witness");
    assert!(HeaderSpace::eval_flow(&bdd_arena, nd_bdd, nd_flow));
}

// ===========================================================================
// 4. HeaderSpace (header_space.rs)
// ===========================================================================

#[test]
fn b90_header_space_errors_ttl_meta_flow_encoding_and_eval() {
    // Error paths + Display
    let err_v4 = HsIpv4Prefix::new(Ipv4Addr::UNSPECIFIED, 33).expect_err("invalid v4 len");
    assert!(err_v4.to_string().contains("/33"));
    let err_v6 = HsIpv6Prefix::new(Ipv6Addr::UNSPECIFIED, 129).expect_err("invalid v6 len");
    assert!(err_v6.to_string().contains("/129"));
    let err_pr = HsPortRange::new(500, 100).expect_err("invalid port range");
    assert!(err_pr.to_string().contains("500..=100"));

    // IpPrefix::contains (v4, v6, cross-family mismatch)
    let p4 = HsIpPrefix::V4(HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("p4"));
    let p6 = HsIpPrefix::V6(
        HsIpv6Prefix::new("2001:db8::".parse::<Ipv6Addr>().expect("v6"), 32).expect("p6"),
    );
    assert!(p4.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
    assert!(!p4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(p6.contains(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("v6"))));
    assert!(!p6.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));

    // PortRange::contains & TcpFlagsMatch::exact / matches
    let pr = HsPortRange::new(80, 443).expect("pr");
    assert!(pr.contains(80));
    assert!(pr.contains(443));
    assert!(!pr.contains(444));

    let syn = HsTcpFlags::from_bits(0x02);
    let syn_ack = HsTcpFlags::from_bits(0x12);
    let exact_syn = TcpFlagsMatch::exact(syn);
    assert!(exact_syn.matches(syn));
    assert!(!exact_syn.matches(syn_ack));

    // Variable index helpers
    assert_eq!(HeaderSpace::src_port_var(0), 281);
    assert_eq!(HeaderSpace::dst_port_var(0), 137);
    assert_eq!(HeaderSpace::icmp_code_vars().len(), 8);
    assert_eq!(HeaderSpace::tracked_var(), 335);

    let mut arena = BddArena::new();

    // encode_icmp_code, encode_dscp, encode_tracked, encode_ttl_match (all variants)
    let icmp_code_bdd = HeaderSpace::encode_icmp_code(&mut arena, 3).expect("icmp_code");
    let dscp_bdd = HeaderSpace::encode_dscp(&mut arena, 46).expect("dscp");
    let tracked_bdd = HeaderSpace::encode_tracked(&mut arena, true).expect("tracked");
    let ttl_eq = HeaderSpace::encode_ttl_match(&mut arena, TtlMatch::eq(64)).expect("ttl eq");
    let ttl_neq = HeaderSpace::encode_ttl_match(&mut arena, TtlMatch::neq(1)).expect("ttl neq");
    let ttl_lt =
        HeaderSpace::encode_ttl_match(&mut arena, TtlMatch::lt(10).expect("lt")).expect("ttl lt");
    let ttl_gt =
        HeaderSpace::encode_ttl_match(&mut arena, TtlMatch::gt(200).expect("gt")).expect("ttl gt");
    let ttl_range =
        HeaderSpace::encode_ttl_match(&mut arena, TtlMatch::range(32, 128).expect("range"))
            .expect("ttl range");

    let combined = arena.and(icmp_code_bdd, dscp_bdd).expect("and");
    let combined = arena.and(combined, tracked_bdd).expect("and");
    let combined = arena.and(combined, ttl_eq).expect("and");
    let combined = arena.and(combined, ttl_neq).expect("and");
    let combined = arena.and(combined, ttl_range).expect("and");
    assert!(!arena.and(ttl_lt, ttl_gt).expect("and").is_true());

    let (flow_meta, meta) = HeaderSpace::sat_flow_with_meta(&arena, combined).expect("sat meta");
    assert_eq!(flow_meta.icmp_code, 3);
    assert_eq!(meta.dscp, 46);
    assert_eq!(meta.ttl, Some(64));
    assert!(meta.tracked);
    assert!(HeaderSpace::eval_flow_with_meta(
        &arena, combined, flow_meta, meta
    ));
    let wrong_meta = PacketMeta::default().with_ttl(64).with_tracked(true);
    assert!(!HeaderSpace::eval_flow_with_meta(
        &arena, combined, flow_meta, wrong_meta
    ));
    assert_eq!(HeaderSpace::sat_flow(&arena, BddId::FALSE), None);
    assert_eq!(HeaderSpace::sat_flow_with_meta(&arena, BddId::FALSE), None);

    // encode_flow + eval_flow for both IPv4 and IPv6
    let flow_v4 = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 5, 6)),
        ip_protocol: 6,
        src_port: 54321,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: syn_ack,
    };
    let enc_v4 = HeaderSpace::encode_flow(&mut arena, flow_v4).expect("enc v4");
    assert!(HeaderSpace::eval_flow(&arena, enc_v4, flow_v4));
    assert_eq!(HeaderSpace::sat_flow(&arena, enc_v4), Some(flow_v4));

    let flow_v6 = Flow {
        src_ip: IpAddr::V6("2001:db8:a::1".parse::<Ipv6Addr>().expect("v6")),
        dst_ip: IpAddr::V6("2001:db8:b::2".parse::<Ipv6Addr>().expect("v6")),
        ip_protocol: 58,
        src_port: 0,
        dst_port: 0,
        icmp_type: 128,
        icmp_code: 0,
        tcp_flags: HsTcpFlags::NONE,
    };
    let enc_v6 = HeaderSpace::encode_flow(&mut arena, flow_v6).expect("enc v6");
    assert!(HeaderSpace::eval_flow(&arena, enc_v6, flow_v6));
    assert_eq!(HeaderSpace::sat_flow(&arena, enc_v6), Some(flow_v6));

    // IPv6 with tracked=false & DSCP/TTL meta decode
    let v6_with_meta = arena.and(enc_v6, dscp_bdd).expect("and");
    let (dec_v6, dec_meta) =
        HeaderSpace::sat_flow_with_meta(&arena, v6_with_meta).expect("sat v6 meta");
    assert_eq!(dec_v6.src_ip, flow_v6.src_ip);
    assert_eq!(dec_meta.dscp, 46);
}

// ===========================================================================
// 5. HeaderCubeSummary (cube_summary.rs)
// ===========================================================================

#[test]
fn b90_cube_summary_dual_stack_protocols_icmp_non_cidr_and_budgets() {
    let mut arena = BddArena::new();

    // Edge cases: FALSE and max_cubes == 0
    assert!(summarize_header_space(&arena, BddId::FALSE, 10).is_empty());
    assert!(summarize_header_space(&arena, BddId::TRUE, 0).is_empty());

    // Dual-stack top-up when IPv6 has 1 cube and IPv4 has >2 cubes
    let v4_tag = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    let v6_tag = HeaderSpace::encode_ipv6_only(&mut arena).expect("v6");

    let mut v4_union = BddId::FALSE;
    for proto in [1u8, 2, 4, 6, 17, 46, 47, 50, 51, 88, 89, 103, 112, 99] {
        let p = HeaderSpace::encode_ip_protocol(&mut arena, proto).expect("p");
        let dst = HeaderSpace::encode_dst_ipv4_prefix(
            &mut arena,
            HsIpv4Prefix::new(Ipv4Addr::new(10, proto, 0, 0), 24).expect("pfx"),
        )
        .expect("dst");
        let mut cube = arena.and(v4_tag, p).expect("and");
        cube = arena.and(cube, dst).expect("and");
        if proto == 6 {
            let p80 = HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(80))
                .expect("80");
            let p443 = HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(443))
                .expect("443");
            let p8000 = HeaderSpace::encode_dst_port_range(
                &mut arena,
                HsPortRange::new(8000, 8080).expect("pr"),
            )
            .expect("8000");
            let ports = arena.or(p80, p443).expect("or");
            let ports = arena.or(ports, p8000).expect("or");
            cube = arena.and(cube, ports).expect("and");
        }
        v4_union = arena.or(v4_union, cube).expect("or");
    }

    // Single IPv6 ICMPv6 cube (proto 58, echo-request 128)
    let p58 = HeaderSpace::encode_ip_protocol(&mut arena, 58).expect("58");
    let icmp6_t = HeaderSpace::encode_icmp_type(&mut arena, 128).expect("t128");
    let dst6 = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        HsIpv6Prefix::new("2001:db8:1::".parse::<Ipv6Addr>().expect("v6"), 48).expect("pfx6"),
    )
    .expect("dst6");
    let v6_cube = arena.and(v6_tag, p58).expect("and");
    let v6_cube = arena.and(v6_cube, icmp6_t).expect("and");
    let v6_cube = arena.and(v6_cube, dst6).expect("and");

    let dual = arena.or(v4_union, v6_cube).expect("dual");
    let summaries = summarize_header_space(&arena, dual, 32);
    assert!(
        summaries
            .iter()
            .any(|s| s.ip_version == "ipv4" && s.protocol == "TCP")
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.ip_version == "ipv4" && s.protocol == "GRE (47)")
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.ip_version == "ipv4" && s.protocol == "OSPF (89)")
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.ip_version == "ipv4" && s.protocol == "PROTO-99")
    );
    assert!(
        summaries
            .iter()
            .any(|s| s.ip_version == "ipv6" && s.protocol == "ICMPv6")
    );

    // Tight budget (max_cubes = 1, 2, 5) to exercise budget cutoffs & IPv4 top-up
    assert_eq!(summarize_header_space(&arena, dual, 1).len(), 1);
    assert_eq!(summarize_header_space(&arena, dual, 2).len(), 2);
    assert_eq!(summarize_header_space(&arena, dual, 5).len(), 5);

    // Non-CIDR IPv4 range (10.0.0.0/24 minus 10.0.0.0/32) & non-CIDR IPv6 range
    let net24 = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).expect("p"),
    )
    .expect("net24");
    let host0 = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 32).expect("p"),
    )
    .expect("host0");
    let non_cidr_v4 = arena.diff(net24, host0).expect("diff");
    let non_cidr_v4 = arena.and(v4_tag, non_cidr_v4).expect("and");
    let nc4_sum = summarize_header_space(&arena, non_cidr_v4, 4);
    assert_eq!(nc4_sum.len(), 1);
    assert!(nc4_sum[0].dst_ips.contains('-'));

    let net64 = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        HsIpv6Prefix::new("2001:db8::".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"),
    )
    .expect("net64");
    let host6_0 = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        HsIpv6Prefix::new("2001:db8::".parse::<Ipv6Addr>().expect("v6"), 128).expect("p"),
    )
    .expect("host6");
    let non_cidr_v6 = arena.diff(net64, host6_0).expect("diff");
    let non_cidr_v6 = arena.and(v6_tag, non_cidr_v6).expect("and");
    let nc6_sum = summarize_header_space(&arena, non_cidr_v6, 4);
    assert_eq!(nc6_sum.len(), 1);
    assert!(nc6_sum[0].dst_ips.contains('-'));

    // Multiple disjoint src_ips (>4 prefixes -> ellipsis)
    let mut multi_src = BddId::FALSE;
    for oct in [1u8, 3, 5, 7, 9, 11] {
        let s = HeaderSpace::encode_src_ipv4_prefix(
            &mut arena,
            HsIpv4Prefix::new(Ipv4Addr::new(10, oct, 0, 0), 24).expect("p"),
        )
        .expect("s");
        multi_src = arena.or(multi_src, s).expect("or");
    }
    let multi_src = arena.and(v4_tag, multi_src).expect("and");
    let ms_sum = summarize_header_space(&arena, multi_src, 4);
    assert!(!ms_sum.is_empty());
}

// ===========================================================================
// 6. FactoredReachabilityEngine / AtomicPredicates / DecTableV6 / Overlay
// ===========================================================================

#[test]
fn b90_atomic_predicates_v4_v6_overlay_and_delegation() {
    use std::sync::Arc;

    use hier_config_dataplane::{
        BranchPredicateOverlay, Dataplane, DecTableV4, DecTableV6, FactoredReachabilityEngine,
        FlowDisposition, PolicyApBasis, StartLocation,
    };
    use hier_config_ir::{
        DeviceConfig, IpPrefix as IrIpPrefix, NatDirection, NatKind, NatRule, NeutralInterface,
        StaticRoute, StaticRouteNextHop, VrfConfig,
    };
    use hier_config_topology::{HostEndpoint, NetworkSnapshot};

    // Build a 2-router dual-stack (IPv4 + IPv6) fabric + 1 HostEndpoint + ACLs + Null0 + shutdown iface
    let mut r1 = NeutralConfig::new();
    r1.vrfs.insert("default".to_string(), VrfConfig::default());
    let mut r1_e0 = NeutralInterface::new("eth0");
    r1_e0
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 12, 1), 30).expect("p"));
    r1_e0
        .l3_mut()
        .ipv6_addresses
        .push(IrIpv6Prefix::new("2001:db8:12::1".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"));
    r1_e0.security_mut().egress_ipv4_acl = Some("EGRESS_V4".to_string());
    r1_e0.security_mut().egress_ipv6_acl = Some("EGRESS_V6".to_string());
    r1.interfaces.insert("eth0".to_string(), r1_e0);

    let mut r1_down = NeutralInterface::new("eth1").with_enabled(false);
    r1_down
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 99, 0, 1), 24).expect("p"));
    r1.interfaces.insert("eth1".to_string(), r1_down);

    // Egress V4 ACL: deny tcp 23, permit any
    let mut acl_v4 = IpAccessList {
        name: "EGRESS_V4".to_string(),
        ..IpAccessList::default()
    };
    let mut l_deny23 = AclLine::new(AclAction::Deny);
    l_deny23.protocol = IpProtocol::Tcp;
    l_deny23.dst_ports = vec![IrPortRange::single(23)];
    acl_v4.lines.push(l_deny23);
    acl_v4.lines.push(AclLine::new(AclAction::Permit));
    r1.security_mut()
        .ipv4_acls
        .insert("EGRESS_V4".to_string(), acl_v4);

    // Egress V6 ACL: deny tcp 23, permit any
    let mut acl_v6 = Ipv6AccessList {
        name: "EGRESS_V6".to_string(),
        ..Ipv6AccessList::default()
    };
    let mut l6_deny23 = Ipv6AclLine::new(AclAction::Deny);
    l6_deny23.protocol = IpProtocol::Tcp;
    l6_deny23.dst_ports = vec![IrPortRange::single(23)];
    acl_v6.lines.push(l6_deny23);
    acl_v6.lines.push(Ipv6AclLine::new(AclAction::Permit));
    r1.security_mut()
        .ipv6_acls
        .insert("EGRESS_V6".to_string(), acl_v6);

    // Static routes on r1: to r2's LAN, to Null0 blackhole, and to loop prefix
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("p")),
        StaticRouteNextHop::Discard,
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:2::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"),
        ),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:12::2".parse::<Ipv6Addr>().expect("v6")),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:dead::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"),
        ),
        StaticRouteNextHop::Discard,
    ));

    // r2: connected to r1, has LAN 10.2.0.0/24 and 2001:db8:2::/64, plus loop back to r1 for 203.0.113.0/24
    let mut r2 = NeutralConfig::new();
    r2.vrfs.insert("default".to_string(), VrfConfig::default());
    let mut r2_e0 = NeutralInterface::new("eth0");
    r2_e0
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 12, 2), 30).expect("p"));
    r2_e0
        .l3_mut()
        .ipv6_addresses
        .push(IrIpv6Prefix::new("2001:db8:12::2".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"));
    r2.interfaces.insert("eth0".to_string(), r2_e0);

    let mut r2_lan = NeutralInterface::new("eth1");
    r2_lan
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 2, 0, 1), 24).expect("p"));
    r2_lan
        .l3_mut()
        .ipv6_addresses
        .push(IrIpv6Prefix::new("2001:db8:2::1".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"));
    r2.interfaces.insert("eth1".to_string(), r2_lan);

    r2.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        },
    ));

    let mut host = HostEndpoint::new("h1", "eth0");
    host.ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 2, 0, 10), 24).expect("h"));
    host.ipv6_addresses.push(
        IrIpv6Prefix::new("2001:db8:2::10".parse::<Ipv6Addr>().expect("v6"), 64).expect("h6"),
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", DeviceConfig::from_neutral(r1.clone()))
        .with_device("r2", DeviceConfig::from_neutral(r2))
        .with_host(host);

    let dp = Dataplane::from_snapshot(&snap);

    // Exercise DecTableV4 & DecTableV6 methods directly
    let dec_v4 = DecTableV4::from_dataplane(&dp);
    assert!(!dec_v4.is_empty());
    assert!(dec_v4.len() >= 4);
    let b4 = dec_v4.bitset_for_bounds(
        Ipv4Addr::new(10, 2, 0, 0).to_bits(),
        Ipv4Addr::new(10, 2, 0, 255).to_bits(),
    );
    assert!(!b4.is_empty());

    let dec_v6 = DecTableV6::from_dataplane(&dp);
    assert!(!dec_v6.is_empty());
    assert!(dec_v6.len() >= 3);
    let iv0 = dec_v6.interval(0);
    assert_eq!(iv0.lo, 0);
    let b6 = dec_v6.bitset_for_bounds(
        "2001:db8:2::".parse::<Ipv6Addr>().expect("v6").to_bits(),
        "2001:db8:2::ffff"
            .parse::<Ipv6Addr>()
            .expect("v6")
            .to_bits(),
    );
    assert!(!b6.is_empty());

    let dec_v6_pfx = DecTableV6::from_prefixes([
        IrIpv6Prefix::new("2001:db8::".parse::<Ipv6Addr>().expect("v6"), 32).expect("p"),
        IrIpv6Prefix::new("ffff:ffff:ffff:ffff::".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"),
    ]);
    assert!(!dec_v6_pfx.is_empty());

    // Exercise PolicyApBasis & BranchPredicateOverlay
    let mut base_arena = FddArena::new();
    let p_tcp = base_arena.encode_interval(FddField::IpProtocol, 6, 6);
    let p_443 = base_arena.encode_interval(FddField::DstPort, 443, 443);
    let tcp_443 = base_arena.and(p_tcp, p_443);
    let basis = Arc::new(PolicyApBasis::build(
        base_arena,
        FddId::TRUE,
        &[tcp_443, FddId::FALSE, FddId::TRUE],
    ));
    let mut ov_arena = basis.arena().clone();
    let p_80 = ov_arena.encode_interval(FddField::DstPort, 80, 80);
    let tcp_80 = ov_arena.and(p_tcp, p_80);
    let overlay = BranchPredicateOverlay::refine(
        Arc::clone(&basis),
        ov_arena,
        &[tcp_80, FddId::FALSE, FddId::TRUE],
    );
    assert!(overlay.refined_atoms().len() >= basis.atoms().len());
    assert!(!overlay.branch_predicate_bitset(0).is_empty());
    assert!(overlay.branch_predicate_bitset(1).is_empty());
    let lifted = overlay.lift_base_bitset(basis.predicate_bitset(0));
    assert!(!lifted.is_empty());
    assert_eq!(overlay.base().atoms().len(), basis.atoms().len());
    assert!(
        overlay
            .arena()
            .sat_flow(overlay.refined_atoms()[0])
            .is_some()
    );

    // FactoredReachabilityEngine: IPv4 + IPv6 + shutdown interface + missing start
    assert!(FactoredReachabilityEngine::is_eligible(&dp));
    let engine = FactoredReachabilityEngine::new(&dp);

    let res_v4 = engine.reachability(
        &StartLocation::node_vrf("r1", "default"),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(res_v4.witnesses.contains_key(&FlowDisposition::Accepted));
    assert!(res_v4.witnesses.contains_key(&FlowDisposition::NullRouted));
    assert!(res_v4.witnesses.contains_key(&FlowDisposition::DeniedOut));
    assert!(res_v4.witnesses.contains_key(&FlowDisposition::Loop));

    let res_v6 = engine.reachability_v6(
        &StartLocation::node_vrf("r1", "default"),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(res_v6.witnesses.contains_key(&FlowDisposition::Accepted));
    assert!(res_v6.witnesses.contains_key(&FlowDisposition::NullRouted));
    assert!(res_v6.witnesses.contains_key(&FlowDisposition::DeniedOut));

    // Shutdown start interface & unknown node
    let res_down = engine.reachability(
        &StartLocation::interface("r1", "eth1"),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(!res_down.witnesses.is_empty());
    let res_missing = engine.reachability_v6(
        &StartLocation::node_vrf("nonexistent", "default"),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(!res_missing.witnesses.is_empty());

    // Ineligible snapshot (has DNAT rule) -> exercises delegate_symbolic_family for v4 & v6!
    let mut r_nat = r1;
    r_nat.security_mut().nat_rules.push(NatRule {
        name: "DNAT1".to_string(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 12, 0), 30).expect("p"),
        )),
        translated_prefix: Some(IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).expect("p"),
        )),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth0".to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    let snap_nat = NetworkSnapshot::new().with_device("r1", DeviceConfig::from_neutral(r_nat));
    let dp_nat = Dataplane::from_snapshot(&snap_nat);
    assert!(!FactoredReachabilityEngine::is_eligible(&dp_nat));
    let eng_nat = FactoredReachabilityEngine::new(&dp_nat);
    let del_v4 = eng_nat.reachability(
        &StartLocation::node_vrf("r1", "default"),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(!del_v4.witnesses.is_empty());
    let del_v6 = eng_nat.reachability_v6(
        &StartLocation::node_vrf("r1", "default"),
        FddArena::new(),
        FddId::TRUE,
    );
    assert!(!del_v6.witnesses.is_empty());
}

// ===========================================================================
// 7. Minesweeper Symbolic BGP Route Policy Engine (minesweeper.rs)
// ===========================================================================

#[test]
fn b90_minesweeper_full_symbolic_search_compare_v4_v6_and_vendor_semantics() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use hier_config_ir::{
        AsPathAccessList, AsPathAccessListEntry, BgpOrigin, BgpPeerGroup, BgpProcess,
        CommunityList, CommunityListEntry, IpPrefix as IrIpPrefix, MetricOp, PrefixList,
        PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
    };
    use hier_config_minesweeper::{
        AUTO_AS_PLACEHOLDER, AsExpr, BgpRouteConstraints, BgpSessionContext, PolicyEvalOptions,
        PolicyVendorSemantics, PrefixSpaceConstraint, RoutePolicyDirection, SearchRoutePolicyQuery,
        StatementExtension, Uint32Op, compare_peer_group_policies,
        compare_peer_group_policies_with_input, compare_route_policies,
        compare_route_policies_with_options, search_route_policy, search_route_policy_with_options,
    };

    // Exercise RoutePolicyDirection, PrefixSpaceConstraint, Uint32Op, PolicyVendorSemantics, BgpSessionContext
    assert_eq!(RoutePolicyDirection::In.as_str(), "IN");
    assert_eq!(RoutePolicyDirection::Out.as_str(), "OUT");
    assert_eq!(
        PolicyVendorSemantics::junos(),
        PolicyVendorSemantics::ReadIntermediate
    );
    assert_eq!(
        PolicyVendorSemantics::cisco_xr(),
        PolicyVendorSemantics::ReadIntermediate
    );
    assert_eq!(
        PolicyVendorSemantics::cisco_ios(),
        PolicyVendorSemantics::ReadOriginalMatches
    );
    assert_eq!(
        PolicyVendorSemantics::arista_eos(),
        PolicyVendorSemantics::ReadOriginalMatches
    );
    assert_eq!(
        PolicyVendorSemantics::cisco_nxos(),
        PolicyVendorSemantics::ReadOriginalMatches
    );

    assert_eq!(Uint32Op::Set(200).apply(100), 200);
    assert_eq!(Uint32Op::Add(50).apply(100), 150);
    assert_eq!(Uint32Op::Subtract(150).apply(100), 0);

    let p4_10 = IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("p"));
    let p6_db8 = IrIpPrefix::V6(
        IrIpv6Prefix::new("2001:db8::".parse::<Ipv6Addr>().expect("v6"), 32).expect("p"),
    );
    assert_eq!(
        PrefixSpaceConstraint::exact(p4_10).effective_len_range(),
        Some((8, 8))
    );
    assert_eq!(
        PrefixSpaceConstraint::subtree(p4_10).effective_len_range(),
        Some((8, 32))
    );
    assert_eq!(
        PrefixSpaceConstraint::subtree(p6_db8).effective_len_range(),
        Some((32, 128))
    );
    assert_eq!(
        PrefixSpaceConstraint::with_range(p4_10, 16..=24).effective_len_range(),
        Some((16, 24))
    );
    assert_eq!(
        PrefixSpaceConstraint::new(p4_10, Some(24), Some(16)).effective_len_range(),
        None
    );
    assert_eq!(
        PrefixSpaceConstraint::new(p4_10, Some(16), None).effective_len_range(),
        Some((16, 32))
    );
    assert_eq!(
        PrefixSpaceConstraint::new(p4_10, None, Some(24)).effective_len_range(),
        Some((8, 24))
    );
    assert_eq!(
        PrefixSpaceConstraint::any_v6().effective_len_range(),
        Some((0, 128))
    );

    // Build rich NeutralConfig with IPv4 & IPv6 prefix lists, community lists (standard, regex, ext),
    // AS-path lists, sub-policies (match_policies), continue_seq, BGP peer groups, and multi-term policies.
    let mut cfg = NeutralConfig::new();
    let policy = Arc::make_mut(&mut cfg.policy);

    policy.prefix_lists.insert(
        "PL_CUST_V4".to_string(),
        PrefixList {
            name: "PL_CUST_V4".to_string(),
            entries: vec![
                PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: IrIpPrefix::V4(
                        IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("p"),
                    ),
                    min_prefix_len: Some(16),
                    max_prefix_len: Some(24),
                },
                PrefixListEntry {
                    sequence: Some(20),
                    action: AclAction::Deny,
                    prefix: IrIpPrefix::V4(
                        IrIpv4Prefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).expect("p"),
                    ),
                    min_prefix_len: None,
                    max_prefix_len: None,
                },
            ],
        },
    );
    policy.prefix_lists.insert(
        "PL_CUST_V6".to_string(),
        PrefixList {
            name: "PL_CUST_V6".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p6_db8,
                min_prefix_len: Some(32),
                max_prefix_len: Some(48),
            }],
        },
    );

    policy.community_lists.insert(
        "CL_GOLD".to_string(),
        CommunityList {
            name: "CL_GOLD".to_string(),
            expanded: false,
            entries: vec![
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65000:100".to_string()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["rt:65000:100".to_string()],
                },
            ],
        },
    );
    policy.community_lists.insert(
        "CL_REGEX".to_string(),
        CommunityList {
            name: "CL_REGEX".to_string(),
            expanded: true,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["^65000:(100|200)$".to_string()],
            }],
        },
    );
    policy.community_lists.insert(
        "CL_DROP".to_string(),
        CommunityList {
            name: "CL_DROP".to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["65000:666".to_string()],
            }],
        },
    );

    policy.as_path_lists.insert(
        "AS_TRANSIT".to_string(),
        AsPathAccessList {
            name: "AS_TRANSIT".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "_65100_".to_string(),
            }],
        },
    );

    // Sub-policy for `match_policies`
    let mut sub_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    sub_stmt.sequence = Some(10);
    sub_stmt.match_communities.push("CL_GOLD".to_string());
    policy.route_policies.insert(
        "SUB_GOLD".to_string(),
        RoutePolicy {
            name: "SUB_GOLD".to_string(),
            statements: vec![sub_stmt],
        },
    );

    // Main IPv4 policy with continue_seq, match_policies, community ops, AS-path ops, MED/LP/tag/origin/weight/color
    let mut s10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s10.sequence = Some(10);
    s10.match_prefix_lists.push("PL_CUST_V4".to_string());
    s10.match_not_communities.push("CL_DROP".to_string());
    s10.match_as_path_lists.push("AS_TRANSIT".to_string());
    s10.match_as_path_length_ge = Some(1);
    s10.match_as_path_length_le = Some(5);
    s10.set_local_preference = Some(200);
    s10.set_metric_op = Some(MetricOp::Add(10));
    s10.add_communities.push("65000:200".to_string());
    s10.delete_communities.push("CL_DROP".to_string());
    s10.set_as_path_prepend.push(AUTO_AS_PLACEHOLDER);
    s10.set_origin = Some(BgpOrigin::Igp);
    s10.set_tag = Some(42);
    s10.set_weight = Some(100);
    s10.set_color = Some(10);
    s10.continue_seq = Some(20);

    let mut s20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s20.sequence = Some(20);
    s20.match_policies.push("SUB_GOLD".to_string());
    s20.set_communities.push("65000:300".to_string());
    s20.set_next_hop_self = true;

    let mut s30 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s30.sequence = Some(30);
    s30.match_communities.push("CL_REGEX".to_string());
    s30.match_not_as_path_regex = Some("_65999_".to_string());
    s30.set_local_preference = Some(150);
    s30.set_origin = Some(BgpOrigin::Incomplete);

    let mut s40 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    s40.sequence = Some(40);

    policy.route_policies.insert(
        "POL_MAIN_V4".to_string(),
        RoutePolicy {
            name: "POL_MAIN_V4".to_string(),
            statements: vec![s10.clone(), s20.clone(), s30.clone(), s40.clone()],
        },
    );

    // Slightly different policy for compare_route_policies (sets LP 250 instead of 200)
    let mut s10_alt = s10;
    s10_alt.set_local_preference = Some(250);
    policy.route_policies.insert(
        "POL_ALT_V4".to_string(),
        RoutePolicy {
            name: "POL_ALT_V4".to_string(),
            statements: vec![s10_alt, s20, s30, s40],
        },
    );

    // IPv6 policy using PL_CUST_V6
    let mut s6_10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s6_10.sequence = Some(10);
    s6_10.match_prefix_lists.push("PL_CUST_V6".to_string());
    s6_10.set_local_preference = Some(300);
    s6_10.add_communities.push("65000:600".to_string());
    let mut s6_20 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    s6_20.sequence = Some(20);
    policy.route_policies.insert(
        "POL_V6".to_string(),
        RoutePolicy {
            name: "POL_V6".to_string(),
            statements: vec![s6_10, s6_20],
        },
    );

    // BGP process with two peer groups for compare_peer_group_policies (IN & OUT)
    let mut bgp = BgpProcess::new(65000);
    let mut pg_a = BgpPeerGroup::new("PG_A");
    pg_a.remote_as = Some(65100);
    pg_a.import_policy = Some("POL_MAIN_V4".to_string());
    pg_a.export_policy = Some("POL_MAIN_V4".to_string());
    let mut pg_b = BgpPeerGroup::new("PG_B");
    pg_b.remote_as = Some(65100);
    pg_b.import_policy = Some("POL_ALT_V4".to_string());
    pg_b.export_policy = Some("POL_MAIN_V4".to_string());
    bgp.peer_groups.insert("PG_A".to_string(), pg_a);
    bgp.peer_groups.insert("PG_B".to_string(), pg_b);
    cfg.routing_mut().bgp_processes.push(bgp);

    // 1. search_route_policy (IPv4, Permit, with rich input & output constraints)
    let input_v4 = BgpRouteConstraints::default()
        .with_prefix(PrefixSpaceConstraint::subtree(p4_10))
        .with_med(10..=50)
        .with_tag(0..=100)
        .with_origins(BTreeSet::from([BgpOrigin::Igp, BgpOrigin::Egp]))
        .with_required_community("65000:100")
        .with_forbidden_community("65000:666")
        .with_as_path_regex("_65100_")
        .with_as_path_length(1..=4)
        .with_as_path_prefix(vec![65100]);

    let out_v4 = BgpRouteConstraints::default().with_local_preference(200..=200);
    let w_permit = search_route_policy(
        &cfg,
        "POL_MAIN_V4",
        &input_v4,
        RoutePolicyAction::Permit,
        Some(&out_v4),
    )
    .expect("should find v4 permit witness");
    assert_eq!(w_permit.action, RoutePolicyAction::Permit);
    assert!(input_v4.matches(&w_permit.input_route));

    // 2. search_route_policy_with_options across ReadIntermediate, ReadOriginalMatches, ReadOriginalAll
    for sem in [
        PolicyVendorSemantics::ReadIntermediate,
        PolicyVendorSemantics::ReadOriginalMatches,
        PolicyVendorSemantics::ReadOriginalAll,
    ] {
        let opts = PolicyEvalOptions::new()
            .with_vendor_semantics(sem)
            .with_session_context(
                BgpSessionContext::new(RoutePolicyDirection::Out)
                    .with_local_as(65000)
                    .with_remote_as(65100),
            )
            .with_statement_extension(
                "POL_MAIN_V4",
                0,
                StatementExtension::new()
                    .with_local_preference_op(Uint32Op::Add(50))
                    .with_med_op(Uint32Op::Subtract(5))
                    .with_as_path_prepend(vec![AsExpr::LocalAs, AsExpr::LastAs]),
            );
        let w_opt = search_route_policy_with_options(
            &cfg,
            "POL_MAIN_V4",
            &BgpRouteConstraints::default().with_prefix(PrefixSpaceConstraint::subtree(p4_10)),
            RoutePolicyAction::Permit,
            None,
            &opts,
        );
        assert!(w_opt.is_some());
    }

    // Also test with_as_path_replace_all(AsExpr::RemoteAs)
    let opts_replace = PolicyEvalOptions::new()
        .with_session_context(
            BgpSessionContext::new(RoutePolicyDirection::In)
                .with_local_as(65000)
                .with_remote_as(65100),
        )
        .with_statement_extension(
            "POL_MAIN_V4",
            0,
            StatementExtension::new().with_as_path_replace_all(AsExpr::RemoteAs),
        );
    assert!(
        search_route_policy_with_options(
            &cfg,
            "POL_MAIN_V4",
            &BgpRouteConstraints::default(),
            RoutePolicyAction::Permit,
            None,
            &opts_replace,
        )
        .is_some()
    );

    // 3. SearchRoutePolicyQuery with_violated_output across LP, MED, tag, origin, communities, AS-path!
    for violated_out in [
        BgpRouteConstraints::default().with_local_preference(999..=999),
        BgpRouteConstraints::default().with_med(999..=999),
        BgpRouteConstraints::default().with_tag(999..=999),
        BgpRouteConstraints::default().with_origins(BTreeSet::from([BgpOrigin::Egp])),
        BgpRouteConstraints::default().with_required_community("65000:999"),
        BgpRouteConstraints::default().with_forbidden_community("65000:300"),
        BgpRouteConstraints::default().with_as_path_length(10..=20),
        BgpRouteConstraints::default().with_as_path_regex("_65888_"),
    ] {
        let q = SearchRoutePolicyQuery::new(
            "POL_MAIN_V4",
            BgpRouteConstraints::default().with_prefix(PrefixSpaceConstraint::subtree(p4_10)),
            RoutePolicyAction::Permit,
        )
        .with_violated_output(violated_out);
        assert!(
            q.execute(&cfg).is_some(),
            "expected violated-output witness"
        );
    }

    // 4. IPv6 search_route_policy (Permit & Deny)
    let input_v6 = BgpRouteConstraints::default().with_prefix(PrefixSpaceConstraint::any_v6());
    let w6_permit = search_route_policy(&cfg, "POL_V6", &input_v6, RoutePolicyAction::Permit, None)
        .expect("v6 permit");
    assert_eq!(w6_permit.output_route.expect("out").local_preference, 300);
    let w6_deny = search_route_policy(&cfg, "POL_V6", &input_v6, RoutePolicyAction::Deny, None)
        .expect("v6 deny");
    assert_eq!(w6_deny.action, RoutePolicyAction::Deny);

    // 5. compare_route_policies, compare_route_policies_with_options, compare_peer_group_policies
    assert!(
        compare_route_policies(
            &cfg,
            "POL_MAIN_V4",
            "POL_MAIN_V4",
            &BgpRouteConstraints::default()
        )
        .is_none()
    );
    let diff = compare_route_policies(
        &cfg,
        "POL_MAIN_V4",
        "POL_ALT_V4",
        &BgpRouteConstraints::default(),
    )
    .expect("POL_MAIN_V4 vs POL_ALT_V4 should diverge");
    assert!(!diff.differences.is_empty());

    let _diff_opts = compare_route_policies_with_options(
        &cfg,
        "POL_MAIN_V4",
        "POL_MAIN_V4",
        &BgpRouteConstraints::default(),
        &PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::ReadIntermediate),
        &PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::ReadOriginalMatches),
    );

    let pg_diff_in = compare_peer_group_policies(&cfg, "PG_A", "PG_B", RoutePolicyDirection::In);
    assert!(pg_diff_in.is_some());
    let pg_eq_out = compare_peer_group_policies_with_input(
        &cfg,
        "PG_A",
        "PG_B",
        RoutePolicyDirection::Out,
        &BgpRouteConstraints::default().with_prefix(PrefixSpaceConstraint::subtree(p4_10)),
    );
    assert!(pg_eq_out.is_none());
}

// ===========================================================================
// 8. SymbolicReachabilityEngine (symbolic.rs)
// ===========================================================================

#[test]
fn b90_symbolic_reachability_urpf_failure_diff_nat_zones_arp_and_ipv6() {
    use std::collections::BTreeSet;

    use hier_config_dataplane::symbolic::PathConstraints;
    use hier_config_dataplane::{
        Dataplane, FlowDisposition, StartLocation, SymbolicReachabilityEngine, UrpfConfig, UrpfMode,
    };
    use hier_config_ir::firewall::InterfaceFilterContext;
    use hier_config_ir::{
        DeviceConfig, IpPrefix as IrIpPrefix, NatDirection, NatKind, NatRule, NeutralInterface,
        SecurityZone, StaticArpEntry, StaticRoute, StaticRouteNextHop, VrfConfig, ZonePolicyRule,
    };
    use hier_config_topology::NetworkSnapshot;

    // Build a 3-router dual-stack topology: r1 -- r2 -- r3
    // r2 has:
    //  - ingress/egress IPv4 & IPv6 ACLs
    //  - uRPF-eligible interfaces
    //  - static ARP + local proxy ARP on eth2
    //  - security zones & zone policies
    //  - DNAT & SNAT rules (IPv4 & IPv6)
    let make_router = |e0_v4: Ipv4Addr,
                       e0_v6: &str,
                       e1_v4: Option<Ipv4Addr>,
                       e1_v6: Option<&str>|
     -> NeutralConfig {
        let mut cfg = NeutralConfig::new();
        cfg.vrfs.insert("default".to_string(), VrfConfig::default());
        let mut e0 = NeutralInterface::new("eth0");
        e0.l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(e0_v4, 30).expect("p"));
        e0.l3_mut()
            .ipv6_addresses
            .push(IrIpv6Prefix::new(e0_v6.parse::<Ipv6Addr>().expect("v6"), 64).expect("p"));
        cfg.interfaces.insert("eth0".to_string(), e0);
        if let (Some(v4), Some(v6)) = (e1_v4, e1_v6) {
            let mut e1 = NeutralInterface::new("eth1");
            e1.l3_mut()
                .ipv4_addresses
                .push(IrIpv4Prefix::new(v4, 30).expect("p"));
            e1.l3_mut()
                .ipv6_addresses
                .push(IrIpv6Prefix::new(v6.parse::<Ipv6Addr>().expect("v6"), 64).expect("p"));
            cfg.interfaces.insert("eth1".to_string(), e1);
        }
        cfg
    };

    let mut r1 = make_router(Ipv4Addr::new(10, 0, 12, 1), "2001:db8:12::1", None, None);
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 23, 0), 30).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 3, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 4, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:3::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"),
        ),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:12::2".parse::<Ipv6Addr>().expect("v6")),
        },
    ));

    let mut r2 = make_router(
        Ipv4Addr::new(10, 0, 12, 2),
        "2001:db8:12::2",
        Some(Ipv4Addr::new(10, 0, 23, 1)),
        Some("2001:db8:23::1"),
    );
    // Add LAN interface with local_proxy_arp and static ARP
    let mut r2_lan = NeutralInterface::new("eth2");
    r2_lan
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 4, 0, 1), 24).expect("p"));
    r2_lan.l3_mut().local_proxy_arp = true;
    r2_lan.l3_mut().static_arp_entries.push(StaticArpEntry {
        ip: IpAddr::V4(Ipv4Addr::new(10, 4, 0, 50)),
        mac: Some("00:11:22:33:44:55".to_string()),
        l2_interface: Some("eth2".to_string()),
    });
    r2.interfaces.insert("eth2".to_string(), r2_lan);

    r2.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 3, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:3::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"),
        ),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:23::2".parse::<Ipv6Addr>().expect("v6")),
        },
    ));

    // Attach ingress IPv4 & IPv6 ACLs on r2 eth0
    let mut acl4 = IpAccessList {
        name: "IN_V4".to_string(),
        ..IpAccessList::default()
    };
    let mut l_deny80 = AclLine::new(AclAction::Deny);
    l_deny80.protocol = IpProtocol::Tcp;
    l_deny80.dst_ports = vec![IrPortRange::single(80)];
    acl4.lines.push(l_deny80);
    acl4.lines.push(AclLine::new(AclAction::Permit));
    r2.security_mut()
        .ipv4_acls
        .insert("IN_V4".to_string(), acl4);
    r2.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("IN_V4".to_string());

    let mut acl6 = Ipv6AccessList {
        name: "IN_V6".to_string(),
        ..Ipv6AccessList::default()
    };
    let mut l6_deny80 = Ipv6AclLine::new(AclAction::Deny);
    l6_deny80.protocol = IpProtocol::Tcp;
    l6_deny80.dst_ports = vec![IrPortRange::single(80)];
    acl6.lines.push(l6_deny80);
    acl6.lines.push(Ipv6AclLine::new(AclAction::Permit));
    r2.security_mut()
        .ipv6_acls
        .insert("IN_V6".to_string(), acl6);
    r2.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv6_acl = Some("IN_V6".to_string());

    let mut r3 = make_router(Ipv4Addr::new(10, 0, 23, 2), "2001:db8:23::2", None, None);
    let mut r3_lo = NeutralInterface::new("lo0");
    r3_lo
        .l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 3, 0, 1), 24).expect("p"));
    r3_lo
        .l3_mut()
        .ipv6_addresses
        .push(IrIpv6Prefix::new("2001:db8:3::1".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"));
    r3.interfaces.insert("lo0".to_string(), r3_lo);

    let snap_ref = NetworkSnapshot::new()
        .with_device("r1", DeviceConfig::from_neutral(r1.clone()))
        .with_device("r2", DeviceConfig::from_neutral(r2.clone()))
        .with_device("r3", DeviceConfig::from_neutral(r3.clone()));
    let dp_ref = Dataplane::from_snapshot(&snap_ref);

    let mut arena = BddArena::new();
    let v4_only = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    let v6_only = HeaderSpace::encode_ipv6_only(&mut arena).expect("v6");
    let start = StartLocation::node_vrf("r1", "default");

    // 1. Standard IPv4 & IPv6 reachability + witness_for + witness_with_preferences + PartialEq
    let eng = SymbolicReachabilityEngine::new(&dp_ref);
    let res_v4 = eng.reachability(&mut arena, &start, v4_only).expect("v4");
    let res_v4_dup = eng.reachability(&mut arena, &start, v4_only).expect("v4");
    assert_eq!(res_v4, res_v4_dup);
    assert!(
        res_v4
            .witness_for(&arena, FlowDisposition::Accepted)
            .is_some()
    );
    let pref_tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let pref_443 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(443)).expect("443");
    let pref_witness = res_v4
        .witness_with_preferences(&mut arena, FlowDisposition::Accepted, &[pref_tcp, pref_443])
        .expect("pref witness");
    assert!(pref_witness.is_some());

    let res_v6 = eng.reachability(&mut arena, &start, v6_only).expect("v6");
    assert!(
        res_v6
            .witness_for(&arena, FlowDisposition::Accepted)
            .is_some()
    );
    assert!(
        res_v6
            .witness_for(&arena, FlowDisposition::DeniedIn)
            .is_some()
    );

    // 2. PathConstraints (required & forbidden transit nodes)
    let pc_req = PathConstraints::new()
        .with_required_transit_node("r2")
        .with_required_transit_nodes(["r2"]);
    let res_pc_req = SymbolicReachabilityEngine::new(&dp_ref)
        .with_path_constraints(&pc_req)
        .reachability(&mut arena, &start, v4_only)
        .expect("pc req");
    assert!(
        res_pc_req
            .witness_for(&arena, FlowDisposition::Accepted)
            .is_some()
    );

    let pc_forbid = PathConstraints::new().with_forbidden_transit_node("r2");
    let res_pc_forbid = SymbolicReachabilityEngine::new(&dp_ref)
        .with_path_constraints(&pc_forbid)
        .reachability(&mut arena, &start, v4_only)
        .expect("pc forbid");
    // r3 is behind r2, so r3's 10.3.0.0/24 is not reached via r2
    let _ = res_pc_forbid;

    // 3. Failure mask (node failure & edge failure)
    let fail_nodes = BTreeSet::from(["r3".to_string()]);
    let fail_edges = BTreeSet::from([("r2".to_string(), "eth1".to_string())]);
    let res_fail = SymbolicReachabilityEngine::new(&dp_ref)
        .with_failure_mask(&fail_nodes, &fail_edges)
        .reachability(&mut arena, &start, v4_only)
        .expect("failure mask");
    assert!(!res_fail.dispositions().is_empty());

    // 4. Symbolic uRPF (Strict & Loose) for BOTH IPv4 and IPv6
    for mode in [UrpfMode::Strict, UrpfMode::Loose] {
        let urpf = UrpfConfig::new().with_default_mode(mode);
        let r_u4 = SymbolicReachabilityEngine::new(&dp_ref)
            .with_urpf(&urpf)
            .reachability(&mut arena, &start, v4_only)
            .expect("urpf v4");
        assert!(!r_u4.dispositions().is_empty());
        let r_u6 = SymbolicReachabilityEngine::new(&dp_ref)
            .with_urpf(&urpf)
            .reachability(&mut arena, &start, v6_only)
            .expect("urpf v6");
        assert!(!r_u6.dispositions().is_empty());
    }

    // 5. InterfaceFilterContext for IPv4 & IPv6
    let if_ctx = InterfaceFilterContext::default();
    let r_if4 = SymbolicReachabilityEngine::new(&dp_ref)
        .with_interface_filter_context(&if_ctx)
        .reachability(&mut arena, &start, v4_only)
        .expect("if ctx v4");
    assert!(!r_if4.dispositions().is_empty());
    let r_if6 = SymbolicReachabilityEngine::new(&dp_ref)
        .with_interface_filter_context(&if_ctx)
        .reachability(&mut arena, &start, v6_only)
        .expect("if ctx v6");
    assert!(!r_if6.dispositions().is_empty());

    // 6. Two-snapshot differential_reachability (candidate flips deny 80 -> deny 443, so BOTH increased & decreased!)
    let mut r2_cand = r2.clone();
    let mut acl4_cand = IpAccessList {
        name: "IN_V4".to_string(),
        ..IpAccessList::default()
    };
    let mut l_deny443 = AclLine::new(AclAction::Deny);
    l_deny443.protocol = IpProtocol::Tcp;
    l_deny443.dst_ports = vec![IrPortRange::single(443)];
    acl4_cand.lines.push(l_deny443);
    acl4_cand.lines.push(AclLine::new(AclAction::Permit));
    r2_cand
        .security_mut()
        .ipv4_acls
        .insert("IN_V4".to_string(), acl4_cand);

    let snap_cand = NetworkSnapshot::new()
        .with_device("r1", DeviceConfig::from_neutral(r1.clone()))
        .with_device("r2", DeviceConfig::from_neutral(r2_cand))
        .with_device("r3", DeviceConfig::from_neutral(r3.clone()));
    let dp_cand = Dataplane::from_snapshot(&snap_cand);

    let diff = SymbolicReachabilityEngine::differential_reachability(
        &mut arena,
        &dp_ref,
        &dp_cand,
        &start,
        v4_only,
        &[FlowDisposition::Accepted],
    )
    .expect("diff reachability");
    assert!(diff.has_differences());
    assert!(diff.increased_witness(&arena).is_some());
    assert!(diff.decreased_witness(&arena).is_some());

    // 7. Zone-based firewall + DNAT/SNAT on r2 (covers zone accept/transit + route_after_dnat + nat_rewrite)
    let mut r2_fw = r2;
    r2_fw.security_mut().security_zones.insert(
        "TRUST".to_string(),
        SecurityZone {
            name: "TRUST".to_string(),
            interfaces: BTreeSet::from(["eth0".to_string()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    r2_fw.security_mut().security_zones.insert(
        "UNTRUST".to_string(),
        SecurityZone {
            name: "UNTRUST".to_string(),
            interfaces: BTreeSet::from(["eth1".to_string(), "eth2".to_string()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    let mut zrule = ZonePolicyRule::new("ALLOW_HTTPS", AclAction::Permit);
    zrule.src_zones.insert("TRUST".to_string());
    zrule.dst_zones.insert("UNTRUST".to_string());
    zrule.ip_protocols.push(IpProtocol::Tcp);
    zrule.dst_ports.push(IrPortRange::single(443));
    r2_fw.security_mut().zone_policies.push(zrule.into());
    r2_fw.security_mut().firewall_sessions.pre_nat_zone_policy = true;
    r2_fw.security_mut().nat_rules.push(NatRule {
        name: "DNAT_VIP".to_string(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(10, 3, 0, 99), 32).expect("p"),
        )),
        translated_prefix: Some(IrIpPrefix::V4(
            IrIpv4Prefix::new(Ipv4Addr::new(10, 3, 0, 1), 32).expect("p"),
        )),
        ip_protocol: Some(6),
        match_port: Some(8443),
        translated_port: Some(443),
        pool_name: None,
        interface: Some("eth0".to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    r2_fw.security_mut().nat_rules.push(NatRule {
        name: "DNAT6_VIP".to_string(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:3::99".parse::<Ipv6Addr>().expect("v6"), 128).expect("p"),
        )),
        translated_prefix: Some(IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:3::1".parse::<Ipv6Addr>().expect("v6"), 128).expect("p"),
        )),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth0".to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    let snap_fw = NetworkSnapshot::new()
        .with_device("r1", DeviceConfig::from_neutral(r1))
        .with_device("r2", DeviceConfig::from_neutral(r2_fw))
        .with_device("r3", DeviceConfig::from_neutral(r3));
    let dp_fw = Dataplane::from_snapshot(&snap_fw);
    let r_fw = SymbolicReachabilityEngine::new(&dp_fw)
        .reachability(&mut arena, &start, v4_only)
        .expect("fw + dnat v4");
    assert!(!r_fw.dispositions().is_empty());
    let r_fw6 = SymbolicReachabilityEngine::new(&dp_fw)
        .reachability(&mut arena, &start, v6_only)
        .expect("fw + dnat v6");
    assert!(!r_fw6.dispositions().is_empty());
}

// ===========================================================================
// 9. Phase 3 Deep Coverage: Minesweeper Chains, ACLs, TermFlow & Divergences
// ===========================================================================

#[test]
fn b90_minesweeper_deep_chains_acls_term_flow_and_all_attribute_divergences() {
    use std::sync::Arc;

    use hier_config_ir::{
        BgpOrigin, BgpPeerGroup, BgpProcess, IpPrefix as IrIpPrefix, RoutePolicy,
        RoutePolicyAction, RoutePolicyStatement, TermFlow,
    };
    use hier_config_minesweeper::{
        BgpRouteConstraints, BgpSessionContext, PolicyEvalOptions, PolicyVendorSemantics,
        PrefixSpaceConstraint, RoutePolicyDirection, compare_peer_group_policies,
        compare_route_policies, compare_route_policies_with_options, search_route_policy,
        search_route_policy_with_options,
    };

    let mut cfg = NeutralConfig::new();

    // IPv4 & IPv6 ACLs used as route filters (`match_acls`, `match_ipv6_acls`)
    let mut acl4 = IpAccessList {
        name: "RF_V4".to_string(),
        ..IpAccessList::default()
    };
    let mut a4_l1 = AclLine::new(AclAction::Permit);
    a4_l1.src_prefix = Some(IrIpv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 16).expect("p"));
    acl4.lines.push(a4_l1);
    cfg.security_mut()
        .ipv4_acls
        .insert("RF_V4".to_string(), acl4);

    let mut acl6 = Ipv6AccessList {
        name: "RF_V6".to_string(),
        ..Ipv6AccessList::default()
    };
    let mut a6_l1 = Ipv6AclLine::new(AclAction::Permit);
    a6_l1.src_prefix =
        Some(IrIpv6Prefix::new("2001:db8:10::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"));
    acl6.lines.push(a6_l1);
    cfg.security_mut()
        .ipv6_acls
        .insert("RF_V6".to_string(), acl6);

    let policy = Arc::make_mut(&mut cfg.policy);

    // Callee policy for `call_policy`
    let mut callee_s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    callee_s.sequence = Some(10);
    callee_s.add_communities.push("65000:777".to_string());
    callee_s.set_color2 = Some(22);
    policy.route_policies.insert(
        "CALLEE_POL".to_string(),
        RoutePolicy {
            name: "CALLEE_POL".to_string(),
            statements: vec![callee_s],
        },
    );

    // Policy with `call_policy`, `TermFlow::NextTerm`, `TermFlow::NextPolicy`, `match_acls`,
    // `match_as_path_regex`, `match_color`, `match_color2`, `set_metric_multiplier`,
    // `set_metric_offset`, `delete_communities: ["*"]`, `set_communities` with ext-comm,
    // `set_as_path_replace_all`
    let mut c1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    c1.sequence = Some(10);
    c1.match_acls.push("RF_V4".to_string());
    c1.match_as_path_regex = Some("^65100".to_string());
    c1.set_metric_multiplier = Some(2);
    c1.set_metric_offset = Some(15);
    c1.call_policy = Some("CALLEE_POL".to_string());
    c1.on_match = TermFlow::NextTerm {
        target_seq: None,
        match_original: false,
    };

    let mut c2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    c2.sequence = Some(20);
    c2.delete_communities.push("*".to_string());
    c2.set_communities.push("rt:65000:1".to_string());
    c2.set_communities.push("65000:500".to_string());
    c2.set_as_path_replace_all = Some(65200);
    c2.on_match = TermFlow::NextTerm {
        target_seq: Some(30),
        match_original: true,
    };

    let mut c3 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    c3.sequence = Some(30);
    c3.set_tag = Some(88);

    policy.route_policies.insert(
        "POL_CHAIN_1".to_string(),
        RoutePolicy {
            name: "POL_CHAIN_1".to_string(),
            statements: vec![c1, c2, c3.clone()],
        },
    );

    let mut c_np = c3;
    c_np.on_match = TermFlow::NextPolicy {
        match_original: false,
    };
    policy.route_policies.insert(
        "POL_NEXT_POL".to_string(),
        RoutePolicy {
            name: "POL_NEXT_POL".to_string(),
            statements: vec![c_np],
        },
    );

    let mut c_next = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    c_next.sequence = Some(10);
    c_next.set_local_preference = Some(180);
    policy.route_policies.insert(
        "POL_CHAIN_2".to_string(),
        RoutePolicy {
            name: "POL_CHAIN_2".to_string(),
            statements: vec![c_next],
        },
    );

    // IPv6 ACL route-filter policy
    let mut v6_acl_s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    v6_acl_s.sequence = Some(10);
    v6_acl_s.match_acls.push("RF_V6".to_string());
    v6_acl_s.set_local_preference = Some(220);
    policy.route_policies.insert(
        "POL_V6_ACL".to_string(),
        RoutePolicy {
            name: "POL_V6_ACL".to_string(),
            statements: vec![v6_acl_s],
        },
    );

    // Policies designed to diverge on every single attribute: MED, tag, origin, next_hop, communities, as_path, action
    let make_single = |f: fn(&mut RoutePolicyStatement)| -> RoutePolicy {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.sequence = Some(10);
        f(&mut s);
        RoutePolicy {
            name: "P".to_string(),
            statements: vec![s],
        }
    };
    policy
        .route_policies
        .insert("DIV_BASE".to_string(), make_single(|_| {}));
    policy.route_policies.insert(
        "DIV_MED".to_string(),
        make_single(|s| {
            s.set_metric = Some(77);
        }),
    );
    policy.route_policies.insert(
        "DIV_TAG".to_string(),
        make_single(|s| {
            s.set_tag = Some(99);
        }),
    );
    policy.route_policies.insert(
        "DIV_ORIGIN".to_string(),
        make_single(|s| {
            s.set_origin = Some(BgpOrigin::Incomplete);
        }),
    );
    policy.route_policies.insert(
        "DIV_NH".to_string(),
        make_single(|s| {
            s.set_next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        }),
    );
    policy.route_policies.insert(
        "DIV_COMM".to_string(),
        make_single(|s| {
            s.add_communities.push("65000:999".to_string());
        }),
    );
    policy.route_policies.insert(
        "DIV_AS".to_string(),
        make_single(|s| {
            s.set_as_path_prepend.push(65555);
        }),
    );
    policy.route_policies.insert(
        "DIV_DENY".to_string(),
        RoutePolicy {
            name: "DIV_DENY".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Deny)],
        },
    );

    // Peer groups with `import_policy_chain` and `export_policy_chain`
    let mut bgp = BgpProcess::new(65000);
    let mut pg1 = BgpPeerGroup::new("CHAIN_A");
    pg1.remote_as = Some(65100);
    pg1.import_policy_chain = vec!["POL_NEXT_POL".to_string(), "POL_CHAIN_2".to_string()];
    pg1.export_policy_chain = vec!["DIV_BASE".to_string()];
    let mut pg2 = BgpPeerGroup::new("CHAIN_B");
    pg2.remote_as = Some(65100);
    pg2.import_policy_chain = vec!["POL_NEXT_POL".to_string()];
    pg2.export_policy_chain = vec!["DIV_MED".to_string()];
    bgp.peer_groups.insert("CHAIN_A".to_string(), pg1);
    bgp.peer_groups.insert("CHAIN_B".to_string(), pg2);
    cfg.routing_mut().bgp_processes.push(bgp);

    // Search POL_CHAIN_1 under both default and ReadOriginalAll options
    let w_chain = search_route_policy(
        &cfg,
        "POL_CHAIN_1",
        &BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
        None,
    );
    assert!(w_chain.is_some());

    let opts_orig = PolicyEvalOptions::new()
        .with_vendor_semantics(PolicyVendorSemantics::ReadOriginalAll)
        .with_session_context(
            BgpSessionContext::new(RoutePolicyDirection::Out)
                .with_local_as(65000)
                .with_remote_as(65100),
        );
    let w_chain_orig = search_route_policy_with_options(
        &cfg,
        "POL_CHAIN_1",
        &BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
        None,
        &opts_orig,
    );
    assert!(w_chain_orig.is_some());

    // Search IPv6 ACL policy (uses `ipv6_acl_matches_route_prefix` in `evaluate_policy_outcome_with_options`)
    let v6_sub = IrIpPrefix::V6(
        IrIpv6Prefix::new("2001:db8:10::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"),
    );
    let w_v6_acl = search_route_policy_with_options(
        &cfg,
        "POL_V6_ACL",
        &BgpRouteConstraints::default().with_prefix(PrefixSpaceConstraint::subtree(v6_sub)),
        RoutePolicyAction::Permit,
        None,
        &opts_orig,
    );
    assert!(w_v6_acl.is_some());

    // Compare DIV_BASE against every single attribute divergence
    let p_in = BgpRouteConstraints::default().with_prefix(PrefixSpaceConstraint::exact(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24).expect("p")),
    ));
    for other in [
        "DIV_MED",
        "DIV_TAG",
        "DIV_ORIGIN",
        "DIV_NH",
        "DIV_COMM",
        "DIV_AS",
        "DIV_DENY",
    ] {
        let d = compare_route_policies(&cfg, "DIV_BASE", other, &p_in)
            .unwrap_or_else(|| panic!("DIV_BASE vs {other} must diverge"));
        assert!(!d.differences.is_empty());
        let d_opt = compare_route_policies_with_options(
            &cfg, "DIV_BASE", other, &p_in, &opts_orig, &opts_orig,
        );
        assert!(d_opt.is_some());
    }

    // Peer-group policy chain comparison (IN and OUT)
    assert!(
        compare_peer_group_policies(&cfg, "CHAIN_A", "CHAIN_B", RoutePolicyDirection::In).is_some()
    );
    assert!(
        compare_peer_group_policies(&cfg, "CHAIN_A", "CHAIN_B", RoutePolicyDirection::Out)
            .is_some()
    );
}

// ===========================================================================
// 10. Phase 3 Deep Coverage: Symbolic LB, IPv6 Shared FIB, IPv6 NAT, Multi-Start
// ===========================================================================

#[test]
fn b90_symbolic_deep_lb_ipv6_shared_fib_nat6_zones_and_multi_start() {
    use std::collections::BTreeSet;

    use hier_config_dataplane::{
        Dataplane, FlowDisposition, StartLocation, SymbolicReachabilityEngine,
    };
    use hier_config_ir::{
        DeviceConfig, IpPrefix as IrIpPrefix, LoadBalancerPool, NatDirection, NatKind, NatRule,
        NeutralInterface, PoolMember, SecurityZone, SnatMode, StaticRoute, StaticRouteNextHop,
        VirtualServer, VrfConfig, ZonePolicyRule,
    };
    use hier_config_topology::NetworkSnapshot;

    // Build two identical IPv6 routers (r_a, r_b) sharing the same IPv6 RIB so they exercise
    // `get_or_compile_relative::<Ipv6>`, `subtract_more_specific_rel::<Ipv6>`, and
    // `compile_partition_from_shared_relative::<Ipv6>` + LB + IPv6 DNAT/SNAT + Zone Accept!
    let make_edge = |idx: u8| -> NeutralConfig {
        let mut cfg = NeutralConfig::new();
        cfg.vrfs.insert("default".to_string(), VrfConfig::default());
        let mut e0 = NeutralInterface::new("eth0");
        e0.l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 50, idx, 1), 24).expect("p"));
        e0.l3_mut().ipv6_addresses.push(
            IrIpv6Prefix::new(
                format!("2001:db8:50:{idx}::1")
                    .parse::<Ipv6Addr>()
                    .expect("v6"),
                64,
            )
            .expect("p"),
        );
        cfg.interfaces.insert("eth0".to_string(), e0);

        let mut e1 = NeutralInterface::new("eth1");
        e1.l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 60, 0, idx), 24).expect("p"));
        e1.l3_mut().ipv6_addresses.push(
            IrIpv6Prefix::new(
                format!("2001:db8:60::{idx}")
                    .parse::<Ipv6Addr>()
                    .expect("v6"),
                64,
            )
            .expect("p"),
        );
        cfg.interfaces.insert("eth1".to_string(), e1);

        // Shared IPv6 & IPv4 static routes (parent + more-specific to exercise `subtract_more_specific_rel`)
        for (pfx6, nh6) in [
            ("2001:db8:100::", 40u8, "2001:db8:60::10"),
            ("2001:db8:100:1::", 48u8, "2001:db8:60::11"),
        ]
        .iter()
        .map(|&(a, l, n)| {
            (
                IrIpv6Prefix::new(a.parse::<Ipv6Addr>().expect("v6"), l).expect("p"),
                n,
            )
        }) {
            cfg.routing_mut().static_routes.push(StaticRoute::new(
                IrIpPrefix::V6(pfx6),
                StaticRouteNextHop::Ip {
                    address: IpAddr::V6(nh6.parse::<Ipv6Addr>().expect("v6")),
                },
            ));
        }
        cfg.routing_mut().static_routes.push(StaticRoute::new(
            IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, 0, 0), 16).expect("p")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 60, 0, 10)),
            },
        ));
        cfg.routing_mut().static_routes.push(StaticRoute::new(
            IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, 1, 0), 24).expect("p")),
            StaticRouteNextHop::Discard,
        ));
        cfg
    };

    let mut r_a = make_edge(1);
    let r_b = make_edge(2);

    // Backend server r_srv at 10.60.0.10 / 2001:db8:60::10
    let mut r_srv = NeutralConfig::new();
    r_srv
        .vrfs
        .insert("default".to_string(), VrfConfig::default());
    let mut s_e0 = NeutralInterface::new("eth0");
    s_e0.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 60, 0, 10), 24).expect("p"));
    s_e0.l3_mut().ipv6_addresses.push(
        IrIpv6Prefix::new("2001:db8:60::10".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"),
    );
    r_srv.interfaces.insert("eth0".to_string(), s_e0);

    // Add LoadBalancerPool + VirtualServer (with SnatMode::Automap) on r_a
    let mut pool = LoadBalancerPool::new("WEB_POOL");
    pool.members.push(PoolMember::new(
        IpAddr::V4(Ipv4Addr::new(10, 60, 0, 10)),
        8080,
    ));
    let mut vs = VirtualServer::new(
        "VS_WEB",
        IpAddr::V4(Ipv4Addr::new(10, 50, 1, 100)),
        "WEB_POOL",
    );
    vs.vip_port = Some(443);
    vs.protocol = Some(6);
    vs.snat = SnatMode::Automap;
    r_a.services_mut()
        .lb_pools
        .insert("WEB_POOL".to_string(), pool);
    r_a.services_mut()
        .virtual_servers
        .insert("VS_WEB".to_string(), vs);

    // Add IPv6 DNAT + IPv6 SNAT on r_a
    r_a.security_mut().nat_rules.push(NatRule {
        name: "DNAT6".to_string(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:99::1".parse::<Ipv6Addr>().expect("v6"), 128).expect("p"),
        )),
        translated_prefix: Some(IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:60::10".parse::<Ipv6Addr>().expect("v6"), 128).expect("p"),
        )),
        ip_protocol: Some(6),
        match_port: Some(8443),
        translated_port: Some(443),
        pool_name: None,
        interface: Some("eth0".to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    r_a.security_mut().nat_rules.push(NatRule {
        name: "SNAT6".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:50:1::".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"),
        )),
        translated_prefix: Some(IrIpPrefix::V6(
            IrIpv6Prefix::new("2001:db8:60::1".parse::<Ipv6Addr>().expect("v6"), 128).expect("p"),
        )),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth1".to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    // Zone policy on r_srv with explicit deny + permit to exercise accept-zone-policy
    r_srv.security_mut().security_zones.insert(
        "DMZ".to_string(),
        SecurityZone {
            name: "DMZ".to_string(),
            interfaces: BTreeSet::from(["eth0".to_string()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    let mut deny_ssh = ZonePolicyRule::new("DENY_SSH", AclAction::Deny);
    deny_ssh.src_zones.insert("DMZ".to_string());
    deny_ssh.ip_protocols.push(IpProtocol::Tcp);
    deny_ssh.dst_ports.push(IrPortRange::single(22));
    r_srv.security_mut().zone_policies.push(deny_ssh.into());

    let snap = NetworkSnapshot::new()
        .with_device("r_a", DeviceConfig::from_neutral(r_a))
        .with_device("r_b", DeviceConfig::from_neutral(r_b))
        .with_device("r_srv", DeviceConfig::from_neutral(r_srv));
    let dp = Dataplane::from_snapshot(&snap);

    let mut arena = BddArena::new();
    let v4_only = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    let v6_only = HeaderSpace::encode_ipv6_only(&mut arena).expect("v6");
    let eng = SymbolicReachabilityEngine::new(&dp);

    let starts = vec![
        StartLocation::interface("r_a", "eth0"),
        StartLocation::node_vrf("r_b", "default"),
    ];
    let many_v4 = eng
        .reachability_many(&mut arena, &starts, v4_only)
        .expect("many v4");
    assert_eq!(many_v4.len(), 2);
    assert!(
        many_v4[0]
            .witness_for(&arena, FlowDisposition::Accepted)
            .is_some()
    );

    let many_v6 = eng
        .reachability_many(&mut arena, &starts, v6_only)
        .expect("many v6");
    assert_eq!(many_v6.len(), 2);
    assert!(
        many_v6[0]
            .witness_for(&arena, FlowDisposition::Accepted)
            .is_some()
    );

    let loops_v4 = eng
        .loop_flows_many(&mut arena, &starts, v4_only)
        .expect("loops many");
    assert_eq!(loops_v4.len(), 2);
}

// ===========================================================================
// 11. Phase 3b: Minesweeper Fallthrough, Default Action & Call-Policy Edges
// ===========================================================================

#[test]
fn b90_minesweeper_fallthrough_default_action_and_call_policy_edge_cases() {
    use std::sync::Arc;

    use hier_config_ir::{RoutePolicy, RoutePolicyAction, RoutePolicyStatement, TermFlow};
    use hier_config_minesweeper::{
        BgpRouteConstraints, BgpSessionContext, PolicyEvalOptions, PolicyVendorSemantics,
        RoutePolicyDirection, search_route_policy, search_route_policy_with_options,
    };

    let mut cfg = NeutralConfig::new();
    let policy = Arc::make_mut(&mut cfg.policy);

    // Callee that denies
    let d_stmt = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    policy.route_policies.insert(
        "CALLEE_DENY".to_string(),
        RoutePolicy {
            name: "CALLEE_DENY".to_string(),
            statements: vec![d_stmt],
        },
    );

    // Callee that falls through with set_default_action = Permit
    let mut ft_callee = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    ft_callee.sequence = Some(10);
    ft_callee.fallthrough = true;
    ft_callee.set_default_action = Some(RoutePolicyAction::Permit);
    ft_callee.on_match = TermFlow::NextPolicy {
        match_original: true,
    };
    policy.route_policies.insert(
        "CALLEE_FT_PERMIT".to_string(),
        RoutePolicy {
            name: "CALLEE_FT_PERMIT".to_string(),
            statements: vec![ft_callee],
        },
    );

    // Policy exercising fallthrough with Terminate, NextTerm(target_seq, match_original),
    // NextTerm(None), NextPolicy(match_original), set_default_action, and call_policy
    let mut f10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    f10.sequence = Some(10);
    f10.fallthrough = true;
    f10.set_default_action = Some(RoutePolicyAction::Permit);
    f10.set_local_preference = Some(150);
    f10.on_match = TermFlow::Terminate;

    let mut f20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    f20.sequence = Some(20);
    f20.fallthrough = true;
    f20.add_communities.push("65000:20".to_string());
    f20.on_match = TermFlow::NextTerm {
        target_seq: Some(40),
        match_original: true,
    };

    let mut f30 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    f30.sequence = Some(30);

    let mut f40 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    f40.sequence = Some(40);
    f40.call_policy = Some("CALLEE_FT_PERMIT".to_string());

    policy.route_policies.insert(
        "POL_FT".to_string(),
        RoutePolicy {
            name: "POL_FT".to_string(),
            statements: vec![f10, f20, f30, f40],
        },
    );

    // Policy calling missing callee & denying callee
    let mut m10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    m10.sequence = Some(10);
    m10.call_policy = Some("NO_SUCH_CALLEE".to_string());
    policy.route_policies.insert(
        "POL_MISSING_CALLEE".to_string(),
        RoutePolicy {
            name: "POL_MISSING_CALLEE".to_string(),
            statements: vec![m10],
        },
    );

    let mut dc10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    dc10.sequence = Some(10);
    dc10.call_policy = Some("CALLEE_DENY".to_string());
    policy.route_policies.insert(
        "POL_DENY_CALLEE".to_string(),
        RoutePolicy {
            name: "POL_DENY_CALLEE".to_string(),
            statements: vec![dc10],
        },
    );

    let opts = PolicyEvalOptions::new()
        .with_vendor_semantics(PolicyVendorSemantics::ReadOriginalMatches)
        .with_session_context(
            BgpSessionContext::new(RoutePolicyDirection::In)
                .with_local_as(65000)
                .with_remote_as(65100),
        );

    let w_ft = search_route_policy(
        &cfg,
        "POL_FT",
        &BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
        None,
    );
    assert!(w_ft.is_some());

    let w_ft_opt = search_route_policy_with_options(
        &cfg,
        "POL_FT",
        &BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
        None,
        &opts,
    );
    assert!(w_ft_opt.is_some());

    assert!(
        search_route_policy_with_options(
            &cfg,
            "POL_MISSING_CALLEE",
            &BgpRouteConstraints::default(),
            RoutePolicyAction::Deny,
            None,
            &opts,
        )
        .is_some()
    );
    assert!(
        search_route_policy_with_options(
            &cfg,
            "POL_DENY_CALLEE",
            &BgpRouteConstraints::default(),
            RoutePolicyAction::Deny,
            None,
            &opts,
        )
        .is_some()
    );
}

// ===========================================================================
// 12. Phase 4: Minesweeper Communities (30+ Catalog, Large, Ext, Regex, ITE)
// ===========================================================================

#[test]
fn b91_minesweeper_communities_30plus_large_ext_regex_and_diamond_ite() {
    use std::sync::Arc;

    use hier_config_ir::{
        CommunityList, CommunityListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
        TermFlow,
    };
    use hier_config_minesweeper::{
        BgpRouteConstraints, MinesweeperError, PolicyEvalOptions, PolicyVendorSemantics,
        RoutePolicyWitness, SearchRoutePolicyQuery, search_route_policy, search_route_policy_all,
        try_search_route_policy,
    };

    let mut cfg = NeutralConfig::new();
    let policy = Arc::make_mut(&mut cfg.policy);

    // 35 standard communities + RFC 8092 large communities + Junos/RFC 4360 ext communities
    // + RFC 1997 well-known aliases.
    let mut big_entries = Vec::new();
    for i in 1u32..=35 {
        big_entries.push(CommunityListEntry {
            action: AclAction::Permit,
            communities: vec![format!("65001:{i}")],
        });
    }
    policy.community_lists.insert(
        "CL_CATALOG_35".to_string(),
        CommunityList {
            name: "CL_CATALOG_35".to_string(),
            expanded: false,
            entries: big_entries,
        },
    );

    // RFC 8092 Large Communities (both `large:` prefix and bare 3-tuple)
    policy.community_lists.insert(
        "CL_LARGE".to_string(),
        CommunityList {
            name: "CL_LARGE".to_string(),
            expanded: false,
            entries: vec![
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["large:65001:100:200".to_string()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65001:100:300".to_string()],
                },
            ],
        },
    );

    // Junos `target:`/`origin:` + Cisco `rt:`/`soo:` extended communities
    policy.community_lists.insert(
        "CL_EXT".to_string(),
        CommunityList {
            name: "CL_EXT".to_string(),
            expanded: false,
            entries: vec![
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["target:65001:10".to_string()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["origin:65001:20".to_string()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["rt:65001:30".to_string()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["soo:65001:40".to_string()],
                },
            ],
        },
    );

    // RFC 1997 well-known aliases (separate entries so each alias matches independently)
    policy.community_lists.insert(
        "CL_WELL_KNOWN".to_string(),
        CommunityList {
            name: "CL_WELL_KNOWN".to_string(),
            expanded: false,
            entries: [
                "no-export",
                "no-advertise",
                "local-as",
                "no-export-subconfed",
                "no-peer",
                "graceful-shutdown",
            ]
            .into_iter()
            .map(|c| CommunityListEntry {
                action: AclAction::Permit,
                communities: vec![c.to_string()],
            })
            .collect(),
        },
    );

    // Expanded regex community lists with Deny + Permit, char classes, negated classes,
    // quantifiers, alternations, and overlapping regexes for `r_i /\ !r_j` product-DFA BFS.
    policy.community_lists.insert(
        "CL_RE_WIDE".to_string(),
        CommunityList {
            name: "CL_RE_WIDE".to_string(),
            expanded: true,
            entries: vec![
                CommunityListEntry {
                    action: AclAction::Deny,
                    communities: vec!["^65001:999$".to_string()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["^6500[1-3]:[1-9][0-9]{1,2}$".to_string()],
                },
            ],
        },
    );
    policy.community_lists.insert(
        "CL_RE_NARROW".to_string(),
        CommunityList {
            name: "CL_RE_NARROW".to_string(),
            expanded: true,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["^(no-export|65001:1[0-9]+)$".to_string()],
            }],
        },
    );
    policy.community_lists.insert(
        "CL_RE_NEG".to_string(),
        CommunityList {
            name: "CL_RE_NEG".to_string(),
            expanded: true,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["^65001:[^0]+$".to_string()],
            }],
        },
    );
    policy.community_lists.insert(
        "CL_RE_INVALID".to_string(),
        CommunityList {
            name: "CL_RE_INVALID".to_string(),
            expanded: true,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["[unclosed".to_string()],
            }],
        },
    );

    // Multi-term `ReadIntermediate` add -> match -> delete -> match -> diamond ITE join
    let mut t10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t10.sequence = Some(10);
    t10.fallthrough = true;
    t10.match_communities.push("CL_CATALOG_35".to_string());
    t10.add_communities.push("large:65001:100:200".to_string());
    t10.add_communities.push("target:65001:10".to_string());
    t10.add_communities.push("no-export".to_string());
    t10.on_match = TermFlow::NextTerm {
        target_seq: Some(20),
        match_original: false,
    };

    let mut t20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t20.sequence = Some(20);
    t20.fallthrough = true;
    t20.match_communities.push("CL_LARGE".to_string());
    t20.match_communities.push("CL_EXT".to_string());
    t20.delete_communities.push("CL_WELL_KNOWN".to_string());
    t20.add_communities.push("65002:250".to_string());
    t20.on_match = TermFlow::NextTerm {
        target_seq: Some(30),
        match_original: false,
    };

    // Diamond reconvergence: t25 takes alternate path if t20 didn't match, then merges at t30
    let mut t25 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t25.sequence = Some(25);
    t25.fallthrough = true;
    t25.match_communities.push("CL_RE_WIDE".to_string());
    t25.match_not_communities.push("CL_RE_NARROW".to_string());
    t25.add_communities.push("65002:350".to_string());
    t25.on_match = TermFlow::NextTerm {
        target_seq: Some(30),
        match_original: false,
    };

    let mut t30 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t30.sequence = Some(30);
    t30.match_not_communities.push("CL_WELL_KNOWN".to_string());
    t30.match_communities.push("CL_RE_NEG".to_string());
    t30.set_local_preference = Some(210);

    let mut t40 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    t40.sequence = Some(40);

    policy.route_policies.insert(
        "POL_COMM_DEEP".to_string(),
        RoutePolicy {
            name: "POL_COMM_DEEP".to_string(),
            statements: vec![t10, t20, t25, t30, t40],
        },
    );

    // Invalid regex policy to test `MinesweeperError::InvalidRegex`
    let mut bad_s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    bad_s.sequence = Some(10);
    bad_s.match_communities.push("CL_RE_INVALID".to_string());
    policy.route_policies.insert(
        "POL_COMM_BAD_RE".to_string(),
        RoutePolicy {
            name: "POL_COMM_BAD_RE".to_string(),
            statements: vec![bad_s],
        },
    );

    let opts_inter =
        PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::ReadIntermediate);
    let q_any = SearchRoutePolicyQuery::new(
        "POL_COMM_DEEP",
        BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
    )
    .with_eval_options(opts_inter.clone());
    let all_comm_w = search_route_policy_all(&cfg, &q_any, 16);
    assert!(!all_comm_w.is_empty());

    let out_large = BgpRouteConstraints::default()
        .with_required_community("large:65001:100:200")
        .with_required_community("target:65001:10")
        .with_forbidden_community("no-export");
    let q1 = SearchRoutePolicyQuery::new(
        "POL_COMM_DEEP",
        BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
    )
    .with_output(out_large)
    .with_eval_options(opts_inter.clone());
    let (_w1, _st1): (Option<RoutePolicyWitness>, _) =
        try_search_route_policy(&cfg, &q1).expect("POL_COMM_DEEP query should not error");

    // Branch through t25 (`CL_RE_WIDE` /\ `!CL_RE_NARROW`) -> adds `65002:350`
    let out_re = BgpRouteConstraints::default().with_required_community("65002:350");
    let _w2 = search_route_policy(
        &cfg,
        "POL_COMM_DEEP",
        &BgpRouteConstraints::default().with_forbidden_community("65001:1"),
        RoutePolicyAction::Permit,
        Some(&out_re),
    );

    // Verify invalid regex surfaces typed `MinesweeperError::InvalidRegex`
    let bad_q = SearchRoutePolicyQuery::new(
        "POL_COMM_BAD_RE",
        BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
    )
    .with_eval_options(opts_inter);
    let err =
        try_search_route_policy(&cfg, &bad_q).expect_err("invalid community regex must error");
    assert!(matches!(err, MinesweeperError::InvalidRegex(_)));
    assert!(!err.to_string().is_empty());
}

// ===========================================================================
// 13. Phase 4: Minesweeper AS-Path DFA, Transducers & Budgets
// ===========================================================================

#[test]
fn b91_minesweeper_as_path_dfa_intersections_transducers_and_budgets() {
    use std::sync::Arc;

    use hier_config_ir::{
        AsPathAccessList, AsPathAccessListEntry, BgpNeighbor, BgpPeerGroup, BgpProcess,
        RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
    };
    use hier_config_minesweeper::{
        AsExpr, BgpRouteConstraints, BgpSessionContext, MinesweeperBudgets, MinesweeperError,
        PolicyEvalOptions, RoutePolicyDirection, SearchRoutePolicyQuery, StatementExtension,
        compare_neighbor_policies, compare_peer_group_policies, search_route_policy_with_options,
        try_search_route_policy, try_search_route_policy_all_with_budgets,
    };

    let mut cfg = NeutralConfig::new();
    let policy = Arc::make_mut(&mut cfg.policy);

    // Ordered Permit/Deny AsPathAccessList with quantifiers `{2,4}`, alternations,
    // non-capturing groups, char classes `[1-3]`, `\d`, `\s`, `\D`, `\S`, `.`, `_`
    policy.as_path_lists.insert(
        "AP_ORDERED".to_string(),
        AsPathAccessList {
            name: "AP_ORDERED".to_string(),
            entries: vec![
                AsPathAccessListEntry {
                    action: AclAction::Deny,
                    regex: "_65999_".to_string(),
                },
                AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: r"^(?:65100|65101)(?: 65[1-3]\d\d){1,3} 65200$".to_string(),
                },
                AsPathAccessListEntry {
                    action: AclAction::Deny,
                    regex: ".*".to_string(),
                },
            ],
        },
    );
    policy.as_path_lists.insert(
        "AP_QUANT".to_string(),
        AsPathAccessList {
            name: "AP_QUANT".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: r"^6510[0-2](?:\s+\d+){2,4}$".to_string(),
            }],
        },
    );
    policy.as_path_lists.insert(
        "AP_EMPTY".to_string(),
        AsPathAccessList {
            name: "AP_EMPTY".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^$".to_string(),
            }],
        },
    );
    policy.as_path_lists.insert(
        "AP_INVALID".to_string(),
        AsPathAccessList {
            name: "AP_INVALID".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "(unclosed".to_string(),
            }],
        },
    );

    // Policy with multi-regex intersection: AP_ORDERED & AP_QUANT & !(_65888_) + prepend
    let mut s10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s10.sequence = Some(10);
    s10.match_as_path_lists.push("AP_ORDERED".to_string());
    s10.match_as_path_lists.push("AP_QUANT".to_string());
    s10.match_not_as_path_regex = Some("_65888_".to_string());
    s10.match_as_path_length_ge = Some(3);
    s10.match_as_path_length_le = Some(5);
    s10.set_as_path_prepend.push(65000);
    let mut s20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s20.sequence = Some(20);
    s20.match_as_path_lists.push("AP_EMPTY".to_string());
    s20.set_local_preference = Some(250);
    policy.route_policies.insert(
        "POL_AS_DFA".to_string(),
        RoutePolicy {
            name: "POL_AS_DFA".to_string(),
            statements: vec![s10, s20],
        },
    );

    let mut bad_ap = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    bad_ap.sequence = Some(10);
    bad_ap.match_as_path_lists.push("AP_INVALID".to_string());
    policy.route_policies.insert(
        "POL_AS_BAD".to_string(),
        RoutePolicy {
            name: "POL_AS_BAD".to_string(),
            statements: vec![bad_ap],
        },
    );

    // BGP peers exercising `remove_private_as` (normal, `all`, `replace_as`), `as_override`,
    // `allowas_in`, `maxas_limit`, `suppress_peer_as_on_export`, `local_as_no_prepend`
    let mut bgp = BgpProcess::new(65000);
    let mut pg_priv = BgpPeerGroup::new("PG_PRIV");
    pg_priv.remote_as = Some(65100);
    pg_priv.remove_private_as = true;
    pg_priv.remove_private_as_all = true;
    pg_priv.export_policy = Some("POL_AS_DFA".to_string());

    let mut pg_rep = BgpPeerGroup::new("PG_REP");
    pg_rep.remote_as = Some(65100);
    pg_rep.remove_private_as = true;
    pg_rep.remove_private_as_replace_as = true;
    pg_rep.as_override = true;
    pg_rep.export_policy = Some("POL_AS_DFA".to_string());

    bgp.peer_groups.insert("PG_PRIV".to_string(), pg_priv);
    bgp.peer_groups.insert("PG_REP".to_string(), pg_rep);

    let n1_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let n2_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
    let mut n1 = BgpNeighbor::new(n1_ip);
    n1.remote_as = Some(65100);
    n1.peer_group = Some("PG_PRIV".to_string());
    n1.allowas_in = Some(2);
    let mut n2 = BgpNeighbor::new(n2_ip);
    n2.remote_as = Some(65100);
    n2.peer_group = Some("PG_REP".to_string());
    bgp.neighbors.insert(n1_ip, n1);
    bgp.neighbors.insert(n2_ip, n2);
    cfg.routing_mut().bgp_processes.push(bgp);

    // 1. Multi-regex intersection + output AS-path regex + LastAs prepend
    let opts_last = PolicyEvalOptions::new()
        .with_session_context(
            BgpSessionContext::new(RoutePolicyDirection::Out)
                .with_local_as(65000)
                .with_remote_as(65100),
        )
        .with_statement_extension(
            "POL_AS_DFA",
            0,
            StatementExtension::new().with_as_path_prepend(vec![AsExpr::LocalAs, AsExpr::LastAs]),
        );
    let out_as = BgpRouteConstraints::default()
        .with_as_path_regex("^65000_65100_")
        .with_as_path_length(5..=7);
    let w_as = search_route_policy_with_options(
        &cfg,
        "POL_AS_DFA",
        &BgpRouteConstraints::default().with_as_path_regex("^65100_"),
        RoutePolicyAction::Permit,
        Some(&out_as),
        &opts_last,
    );
    assert!(w_as.is_some());

    // 2. Empty AS-path (`^$`) with `LastAs` prepend (no-op on empty path)
    let opts_empty = PolicyEvalOptions::new()
        .with_session_context(
            BgpSessionContext::new(RoutePolicyDirection::Out)
                .with_local_as(65000)
                .with_remote_as(65100),
        )
        .with_statement_extension(
            "POL_AS_DFA",
            1,
            StatementExtension::new().with_as_path_prepend(vec![AsExpr::LastAs]),
        );
    let w_empty = search_route_policy_with_options(
        &cfg,
        "POL_AS_DFA",
        &BgpRouteConstraints::default().with_as_path_length(0..=0),
        RoutePolicyAction::Permit,
        Some(&BgpRouteConstraints::default().with_local_preference(250..=250)),
        &opts_empty,
    );
    assert!(w_empty.is_some());

    // 3. Peer-group & neighbor comparisons exercising remove_private_as / as_override / maxas_limit
    let _pg_diff =
        compare_peer_group_policies(&cfg, "PG_PRIV", "PG_REP", RoutePolicyDirection::Out);
    let _nbr_diff_in = compare_neighbor_policies(&cfg, n1_ip, n2_ip, RoutePolicyDirection::In);
    let _nbr_diff_out = compare_neighbor_policies(&cfg, n1_ip, n2_ip, RoutePolicyDirection::Out);

    // 4. Error paths: InvalidRegex, BddBudgetExceeded + Display
    let q_bad = SearchRoutePolicyQuery::new(
        "POL_AS_BAD",
        BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
    );
    let err_re =
        try_search_route_policy(&cfg, &q_bad).expect_err("invalid AS-path regex must error");
    assert!(matches!(err_re, MinesweeperError::InvalidRegex(_)));
    assert!(!err_re.to_string().is_empty());

    let q_dfa = SearchRoutePolicyQuery::new(
        "POL_AS_DFA",
        BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
    );
    let err_bdd = try_search_route_policy_all_with_budgets(
        &cfg,
        &q_dfa,
        16,
        MinesweeperBudgets {
            max_bdd_nodes: 0,
            max_frontier_states: 1,
        },
    );
    if let Err(e) = err_bdd {
        assert!(!e.to_string().is_empty());
    }
}

// ===========================================================================
// 14. Phase 4: Minesweeper Cache, Search-All, Scalars, Conditions & 15-Term DAG
// ===========================================================================

#[test]
fn b91_minesweeper_cache_search_all_scalars_conditions_and_15term_diamond() {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use hier_config_ir::{
        BgpNeighbor, BgpPeerGroup, BgpProcess, IpPrefix as IrIpPrefix, MetricOp, PrefixList,
        PrefixListEntry, RouteExistenceCondition, RouteMetricMatch, RoutePolicy, RoutePolicyAction,
        RoutePolicyStatement, RouteSourceProtocol,
    };
    use hier_config_minesweeper::{
        BgpRouteConstraints, MinesweeperBudgets, PolicyEvalOptions, PolicyTransferCache,
        PrefixSpaceConstraint, RoutePolicyDirection, SearchRoutePolicyQuery,
        compare_neighbor_policies_with_options, compare_peer_group_policies_with_cache,
        compare_route_policies_with_cache, search_route_policy_all,
        search_route_policy_all_with_cache, try_compare_peer_group_policies_with_cache,
        try_compare_route_policies_with_cache, try_search_route_policy_all,
        try_search_route_policy_all_with_budgets, try_search_route_policy_all_with_cache,
    };

    let mut cfg = NeutralConfig::new();

    // IPv6 ACL with explicit Deny + Permit for route-map filtering
    let mut acl6 = Ipv6AccessList {
        name: "RM_V6_ACL".to_string(),
        ..Ipv6AccessList::default()
    };
    let mut deny_sub = Ipv6AclLine::new(AclAction::Deny);
    deny_sub.src_prefix =
        Some(IrIpv6Prefix::new("2001:db8:99::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"));
    let mut permit_net = Ipv6AclLine::new(AclAction::Permit);
    permit_net.src_prefix =
        Some(IrIpv6Prefix::new("2001:db8::".parse::<Ipv6Addr>().expect("v6"), 32).expect("p"));
    acl6.lines.push(deny_sub);
    acl6.lines.push(permit_net);
    cfg.security_mut()
        .ipv6_acls
        .insert("RM_V6_ACL".to_string(), acl6);

    let policy = Arc::make_mut(&mut cfg.policy);

    // RouteExistenceCondition
    policy.route_conditions.insert(
        "COND_CORE_UP".to_string(),
        RouteExistenceCondition {
            name: "COND_CORE_UP".to_string(),
            prefix: IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 255, 0, 0), 16).expect("p")),
            vrf: "default".to_string(),
        },
    );

    // Prefix lists for sub-policy boolean expressions & 15-term diamond
    for i in 0u8..6 {
        policy.prefix_lists.insert(
            format!("PL_D{i}"),
            PrefixList {
                name: format!("PL_D{i}"),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: IrIpPrefix::V4(
                        IrIpv4Prefix::new(Ipv4Addr::new(10, i, 0, 0), 16).expect("p"),
                    ),
                    min_prefix_len: Some(16),
                    max_prefix_len: Some(24),
                }],
            },
        );
    }

    // Sub-policies for `!SUB` and `expr:SUB_A && !SUB_B`
    let mut sa = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    sa.sequence = Some(10);
    sa.match_prefix_lists.push("PL_D0".to_string());
    policy.route_policies.insert(
        "SUB_A".to_string(),
        RoutePolicy {
            name: "SUB_A".to_string(),
            statements: vec![sa],
        },
    );
    let mut sb = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    sb.sequence = Some(10);
    sb.match_prefix_lists.push("PL_D1".to_string());
    policy.route_policies.insert(
        "SUB_B".to_string(),
        RoutePolicy {
            name: "SUB_B".to_string(),
            statements: vec![sb],
        },
    );

    // Rich scalar / metadata / condition / affine MED / color / weight / next_hop_self policy
    let mut m10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    m10.sequence = Some(10);
    m10.match_policies.push("expr:SUB_A && !SUB_B".to_string());
    m10.match_metric = Some(RouteMetricMatch::with_deviation(100, 20, true));
    m10.match_color = Some(10);
    m10.match_color2 = Some(20);
    m10.match_conditions.push("COND_CORE_UP".to_string());
    m10.match_interfaces.push("eth0".to_string());
    m10.match_protocols.push("bgp".to_string());
    m10.match_source_protocols.push(RouteSourceProtocol::Bgp);
    m10.match_instances.push("default".to_string());
    m10.set_metric_multiplier = Some(2);
    m10.set_metric_offset = Some(1);
    m10.set_weight = Some(300);
    m10.set_color = Some(11);
    m10.set_color2 = Some(22);
    m10.set_next_hop_self = true;

    let mut m20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    m20.sequence = Some(20);
    m20.match_policies.push("!SUB_A".to_string());
    m20.match_metric = Some(RouteMetricMatch::exact(50, false));
    m20.set_metric_op = Some(MetricOp::Subtract(10));
    m20.set_local_preference = Some(175);

    let mut m30 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    m30.sequence = Some(30);

    policy.route_policies.insert(
        "POL_SCALAR_RICH".to_string(),
        RoutePolicy {
            name: "POL_SCALAR_RICH".to_string(),
            statements: vec![m10, m20, m30],
        },
    );

    // 15-term `continue_seq` diamond merge policy to exercise DAG frontier merging
    let mut diamond_stmts = Vec::new();
    for idx in 0u32..15 {
        let seq = (idx + 1) * 10;
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.sequence = Some(seq);
        if idx < 14 {
            s.match_prefix_lists.push(format!("PL_D{}", idx % 6));
            s.set_local_preference = Some(100 + (idx % 3) * 10);
            s.add_communities.push(format!("65010:{}", idx % 3));
            s.continue_seq = Some(seq + 10);
        } else {
            s.set_tag = Some(999);
        }
        diamond_stmts.push(s);
    }
    policy.route_policies.insert(
        "POL_DIAMOND_15".to_string(),
        RoutePolicy {
            name: "POL_DIAMOND_15".to_string(),
            statements: diamond_stmts,
        },
    );

    // IPv6 ACL policy
    let mut v6_s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    v6_s.sequence = Some(10);
    v6_s.match_acls.push("RM_V6_ACL".to_string());
    v6_s.set_local_preference = Some(260);
    policy.route_policies.insert(
        "POL_V6_RM".to_string(),
        RoutePolicy {
            name: "POL_V6_RM".to_string(),
            statements: vec![v6_s],
        },
    );

    // BGP peer groups & neighbors with distribute_list, filter_list, send_community, weight,
    // default_local_preference, next_hop_self
    let mut bgp = BgpProcess::new(65000);
    bgp.default_local_preference = Some(120);
    let mut pg1 = BgpPeerGroup::new("PG_CACHE_1");
    pg1.remote_as = Some(65100);
    pg1.import_policy = Some("POL_SCALAR_RICH".to_string());
    pg1.send_community = true;
    pg1.send_extended_community = true;
    pg1.next_hop_self = true;
    let mut pg2 = BgpPeerGroup::new("PG_CACHE_2");
    pg2.remote_as = Some(65100);
    pg2.import_policy = Some("POL_DIAMOND_15".to_string());
    pg2.distribute_list_in = Some("PL_D0".to_string());
    bgp.peer_groups.insert("PG_CACHE_1".to_string(), pg1);
    bgp.peer_groups.insert("PG_CACHE_2".to_string(), pg2);

    let nb1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let nb2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let mut n1 = BgpNeighbor::new(nb1);
    n1.remote_as = Some(65100);
    n1.peer_group = Some("PG_CACHE_1".to_string());
    n1.weight = Some(500);
    let mut n2 = BgpNeighbor::new(nb2);
    n2.remote_as = Some(65100);
    n2.peer_group = Some("PG_CACHE_1".to_string());
    n2.weight = Some(100);
    bgp.neighbors.insert(nb1, n1);
    bgp.neighbors.insert(nb2, n2);
    cfg.routing_mut().bgp_processes.push(bgp);

    // 1. Rich input + output constraints: med_plus_igp, igp_metric, color/color2, weight,
    // next_hop_self, next_hop_prefix, next_hop_interface, protocol, source_protocol,
    // source_vrf, is_external_route, satisfied_conditions
    let nh_pfx = IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("p"));
    let rich_in = BgpRouteConstraints::new()
        .with_igp_metric(10..=20)
        .with_color(10..=10)
        .with_color2(20..=20)
        .with_next_hop_prefix(PrefixSpaceConstraint::subtree(nh_pfx))
        .with_next_hop_interface("eth0")
        .with_protocol("bgp")
        .with_source_protocol(RouteSourceProtocol::Bgp)
        .with_source_vrf("default")
        .with_is_external_route(true)
        .with_satisfied_conditions(BTreeSet::from(["COND_CORE_UP".to_string()]));

    let rich_out = BgpRouteConstraints::new()
        .with_weight(300..=300)
        .with_color(11..=11)
        .with_color2(22..=22)
        .with_next_hop_self(true)
        .with_med_plus_igp(180..=260);

    let q_rich = SearchRoutePolicyQuery::new(
        "POL_SCALAR_RICH",
        rich_in.clone(),
        RoutePolicyAction::Permit,
    )
    .with_output(rich_out);
    let all_w = search_route_policy_all(&cfg, &q_rich, 16);
    assert!(!all_w.is_empty());

    // Modular infeasibility check on `2*x + 1 == 200` (even output impossible for odd affine)
    let q_impossible = SearchRoutePolicyQuery::new(
        "POL_SCALAR_RICH",
        rich_in.clone(),
        RoutePolicyAction::Permit,
    )
    .with_output(BgpRouteConstraints::new().with_med(200..=200));
    let (none_w, _st) =
        try_search_route_policy_all(&cfg, &q_impossible, 16).expect("try_search_route_policy_all");
    assert!(none_w.is_empty());

    // 2. 15-term diamond merge + `stats.witness_verified_count >= 1`
    let q_diam = SearchRoutePolicyQuery::new(
        "POL_DIAMOND_15",
        BgpRouteConstraints::default(),
        RoutePolicyAction::Permit,
    );
    let (diam_w, diam_stats) =
        try_search_route_policy_all_with_budgets(&cfg, &q_diam, 16, MinesweeperBudgets::default())
            .expect("diamond 15");
    assert!(!diam_w.is_empty());
    assert!(diam_stats.witness_verified_count >= 1);

    // 3. PolicyTransferCache hits & misses across search, compare_route, compare_peer_group
    let cache = PolicyTransferCache::new();
    let opts = PolicyEvalOptions::new();
    let w_miss = search_route_policy_all_with_cache(&cfg, &q_diam, 16, &cache);
    let (w_hit, _st_hit) =
        try_search_route_policy_all_with_cache(&cfg, &q_diam, 16, &cache).expect("cache hit");
    assert_eq!(w_miss.len(), w_hit.len());

    let cmp_miss = compare_route_policies_with_cache(
        &cfg,
        "POL_SCALAR_RICH",
        "POL_DIAMOND_15",
        &BgpRouteConstraints::default(),
        &opts,
        &opts,
        &cache,
    );
    let (cmp_hit, _) = try_compare_route_policies_with_cache(
        &cfg,
        "POL_SCALAR_RICH",
        "POL_DIAMOND_15",
        &BgpRouteConstraints::default(),
        &opts,
        &opts,
        &cache,
    )
    .expect("cmp cache hit");
    assert_eq!(cmp_miss.is_some(), cmp_hit.is_some());

    let pg_miss = compare_peer_group_policies_with_cache(
        &cfg,
        "PG_CACHE_1",
        "PG_CACHE_2",
        RoutePolicyDirection::In,
        &BgpRouteConstraints::default(),
        &opts,
        &cache,
    );
    let (pg_hit, _) = try_compare_peer_group_policies_with_cache(
        &cfg,
        "PG_CACHE_1",
        "PG_CACHE_2",
        RoutePolicyDirection::In,
        &BgpRouteConstraints::default(),
        &opts,
        &cache,
    )
    .expect("pg cache hit");
    assert_eq!(pg_miss.is_some(), pg_hit.is_some());

    // 4. compare_neighbor_policies_with_options + IPv6 ACL route-map
    let nb_diff = compare_neighbor_policies_with_options(
        &cfg,
        nb1,
        nb2,
        RoutePolicyDirection::In,
        &rich_in,
        &opts,
    );
    assert!(nb_diff.is_some());

    let q_v6 = SearchRoutePolicyQuery::new(
        "POL_V6_RM",
        BgpRouteConstraints::default().with_prefix(PrefixSpaceConstraint::any_v6()),
        RoutePolicyAction::Permit,
    );
    let v6_w = search_route_policy_all(&cfg, &q_v6, 16);
    assert!(!v6_w.is_empty());
}

// ===========================================================================
// 15. Phase 4: Atomic Predicates Index, Fork Overlay, Fallback & Cube Summaries
// ===========================================================================

#[test]
fn b91_atomic_predicates_snapshot_index_overlay_fork_fallback_and_summaries() {
    use std::sync::Arc;

    use hier_config_dataplane::{
        ApLimitError, BranchPredicateOverlay, Dataplane, FactoredReachabilityEngine,
        FactoredReachabilityResult, FactoredSnapshotIndex, FlowDisposition, PolicyApBasis,
        StartLocation,
    };
    use hier_config_ir::{
        DeviceConfig, IpPrefix as IrIpPrefix, NeutralInterface, StaticRoute, StaticRouteNextHop,
        VrfConfig,
    };
    use hier_config_topology::NetworkSnapshot;

    let build_pair = |deny_port: u16| -> NetworkSnapshot {
        let mut r1 = NeutralConfig::new();
        r1.vrfs.insert("default".to_string(), VrfConfig::default());
        let mut r1_e0 = NeutralInterface::new("eth0");
        r1_e0
            .l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 1, 12, 1), 30).expect("p"));
        r1_e0.l3_mut().ipv6_addresses.push(
            IrIpv6Prefix::new("2001:db8:112::1".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"),
        );
        r1_e0.security_mut().egress_ipv4_acl = Some("EGR_V4".to_string());
        r1_e0.security_mut().egress_ipv6_acl = Some("EGR_V6".to_string());
        r1.interfaces.insert("eth0".to_string(), r1_e0);

        let mut acl4 = IpAccessList {
            name: "EGR_V4".to_string(),
            ..IpAccessList::default()
        };
        let mut d1 = AclLine::new(AclAction::Deny);
        d1.protocol = IpProtocol::Tcp;
        d1.dst_ports = vec![IrPortRange::single(deny_port)];
        d1.dscps = vec![46];
        d1.ttl = Some(TtlMatch::eq(64));
        acl4.lines.push(d1);
        acl4.lines.push(AclLine::new(AclAction::Permit));
        r1.security_mut()
            .ipv4_acls
            .insert("EGR_V4".to_string(), acl4);

        let mut acl6 = Ipv6AccessList {
            name: "EGR_V6".to_string(),
            ..Ipv6AccessList::default()
        };
        let mut d6 = Ipv6AclLine::new(AclAction::Deny);
        d6.protocol = IpProtocol::Tcp;
        d6.dst_ports = vec![IrPortRange::single(deny_port)];
        d6.dscps = vec![46];
        d6.ttl = Some(TtlMatch::range(32, 128).expect("ttl"));
        acl6.lines.push(d6);
        acl6.lines.push(Ipv6AclLine::new(AclAction::Permit));
        r1.security_mut()
            .ipv6_acls
            .insert("EGR_V6".to_string(), acl6);

        r1.routing_mut().static_routes.push(StaticRoute::new(
            IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 24).expect("p")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 1, 12, 2)),
            },
        ));
        r1.routing_mut().static_routes.push(StaticRoute::new(
            IrIpPrefix::V6(
                IrIpv6Prefix::new("2001:db8:20::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"),
            ),
            StaticRouteNextHop::Ip {
                address: IpAddr::V6("2001:db8:112::2".parse::<Ipv6Addr>().expect("v6")),
            },
        ));

        let mut r2 = NeutralConfig::new();
        r2.vrfs.insert("default".to_string(), VrfConfig::default());
        let mut r2_e0 = NeutralInterface::new("eth0");
        r2_e0
            .l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 1, 12, 2), 30).expect("p"));
        r2_e0.l3_mut().ipv6_addresses.push(
            IrIpv6Prefix::new("2001:db8:112::2".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"),
        );
        r2.interfaces.insert("eth0".to_string(), r2_e0);
        let mut r2_lo = NeutralInterface::new("lo0");
        r2_lo
            .l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 1), 24).expect("p"));
        r2_lo.l3_mut().ipv6_addresses.push(
            IrIpv6Prefix::new("2001:db8:20::1".parse::<Ipv6Addr>().expect("v6"), 64).expect("p"),
        );
        r2.interfaces.insert("lo0".to_string(), r2_lo);

        NetworkSnapshot::new()
            .with_device("r1", DeviceConfig::from_neutral(r1))
            .with_device("r2", DeviceConfig::from_neutral(r2))
    };

    let snap_base = build_pair(23);
    let snap_cand = build_pair(80);
    let dp_base = Dataplane::from_snapshot(&snap_base);
    let dp_fork = dp_base.fork_with_snapshot(&snap_cand);
    let dp_indep = Dataplane::from_snapshot(&snap_cand);

    // 1. FactoredSnapshotIndex::try_build + try_refine_from_base + metadata/memory_stats
    let idx_base = FactoredSnapshotIndex::try_build(&dp_base, 1024).expect("idx base");
    assert!(!idx_base.used_overlay());
    assert!(idx_base.fdd_arena_bytes() > 0);
    assert!(!idx_base.basis_v4().atom_dst_mask().is_empty());
    assert!(idx_base.basis_v4().metadata_byte_size() > 0);
    let mstats = idx_base.memory_stats(0);
    assert!(mstats.atom_count > 0);

    let idx_fork =
        FactoredSnapshotIndex::try_refine_from_base(&idx_base, &dp_fork, 1024).expect("idx fork");
    assert!(idx_fork.used_overlay());

    // 2. PolicyApBasis & BranchPredicateOverlay atom-cap error paths (`ApLimitError`)
    let mut ap_arena = FddArena::new();
    let p1 = ap_arena.encode_interval(FddField::DstPort, 80, 80);
    let p2 = ap_arena.encode_interval(FddField::DstPort, 443, 443);
    let err_ap =
        PolicyApBasis::try_build_with_max_atoms(ap_arena.clone(), FddId::TRUE, &[p1, p2], 1)
            .expect_err("1-atom cap must fail");
    assert!(matches!(err_ap, ApLimitError::AtomLimitExceeded { .. }));
    assert!(!err_ap.to_string().is_empty());

    let ok_basis =
        Arc::new(PolicyApBasis::try_build(ap_arena.clone(), FddId::TRUE, &[p1]).expect("ok basis"));
    let err_ov = BranchPredicateOverlay::try_refine_with_max_atoms(
        Arc::clone(&ok_basis),
        ap_arena,
        &[p2],
        1,
    )
    .expect_err("1-atom overlay cap must fail");
    assert!(!err_ov.to_string().is_empty());

    // 3. Multi-start reachability_many & reachability_many_v6 with DSCP/TTL header constraint
    let starts = vec![
        StartLocation::node_vrf("r1", "default"),
        StartLocation::node_vrf("r2", "default"),
    ];
    let mut hdr_arena = FddArena::new();
    let dscp_ef = hdr_arena.encode_dscps(&[46]);
    let ttl_64 = hdr_arena.encode_ttl_match(TtlMatch::eq(64));
    let hdr = hdr_arena.and(dscp_ef, ttl_64);

    let eng_base = FactoredReachabilityEngine::new(&dp_base);
    let eng_fork = FactoredReachabilityEngine::new(&dp_fork);
    let eng_indep = FactoredReachabilityEngine::new(&dp_indep);

    let res_base_v4 = eng_base.reachability_many(&starts, &hdr_arena, hdr);
    let res_fork_v4 = eng_fork.reachability_many(&starts, &hdr_arena, hdr);
    let res_indep_v4 = eng_indep.reachability_many(&starts, &hdr_arena, hdr);
    assert_eq!(res_base_v4.len(), 2);
    assert!(
        res_base_v4[0]
            .witness_with_meta_for(FlowDisposition::DeniedOut)
            .is_some()
    );
    assert!(!res_base_v4[0].witnesses_with_meta().is_empty());
    assert!(!res_base_v4[0].dispositions().is_empty());

    // summarize_cubes, summarize_cubes_for, summarize_cubes_for_dispositions (factored path)
    assert!(!res_base_v4[0].summarize_cubes(8).is_empty());
    assert!(
        !res_base_v4[0]
            .summarize_cubes_for(FlowDisposition::Accepted, 4)
            .is_empty()
    );
    assert!(res_base_v4[0].summarize_cubes(0).is_empty());

    // diff_witnesses: BOTH overlay fast path (base vs fork) AND general FDD path (base vs indep)
    let (inc_ov, dec_ov) = FactoredReachabilityResult::diff_witnesses(
        &res_base_v4[0],
        &res_fork_v4[0],
        &[FlowDisposition::Accepted],
    )
    .expect("diff overlay");
    assert!(inc_ov.is_some());
    assert!(dec_ov.is_some());

    let (inc_gen, dec_gen) = FactoredReachabilityResult::diff_witnesses(
        &res_base_v4[0],
        &res_indep_v4[0],
        &[FlowDisposition::Accepted],
    )
    .expect("diff general");
    assert!(inc_gen.is_some());
    assert!(dec_gen.is_some());

    // IPv6 multi-start + summarize_cubes
    let res_v6 = eng_base.reachability_many_v6(&starts, &hdr_arena, hdr);
    assert_eq!(res_v6.len(), 2);
    assert!(!res_v6[0].summarize_cubes(8).is_empty());

    // 4. Atom-cap fallback (`with_max_atoms(1)`) -> exercises BDD fallback + fallback summarize_cubes
    let eng_fb = FactoredReachabilityEngine::new(&dp_base).with_max_atoms(1);
    let fb_v4 = eng_fb.reachability_many(&starts, &hdr_arena, hdr);
    assert!(!fb_v4[0].witnesses.is_empty());
    assert!(!fb_v4[0].summarize_cubes(4).is_empty());
}

// ===========================================================================
// 16. Phase 4: FDD Schema Extensions, GC, Limits, Non-Cartesian & Bidir Sym
// ===========================================================================

#[test]
fn b91_fdd_schema_extensions_gc_limits_non_cartesian_and_symbolic_bidir() {
    use std::collections::{BTreeMap, BTreeSet};

    use hier_config_dataplane::symbolic::{
        BidirectionalDisposition, is_singleton_flow, select_representative_flow,
    };
    use hier_config_dataplane::{
        Dataplane, FlowDisposition, StartLocation, SymbolicReachabilityEngine,
    };
    use hier_config_ir::{
        DeviceConfig, IpPrefix as IrIpPrefix, NeutralInterface, SecurityZone, StaticRoute,
        StaticRouteNextHop, VrfConfig, ZonePolicyRule,
    };
    use hier_config_symbolic::{header_space::SchemaError, header_space::SymbolicHeaderSchema};
    use hier_config_topology::{NetworkSnapshot, RuntimeResolutions};

    // 1. SymbolicHeaderSchema dynamic extension fields + SchemaError paths
    let mut schema = SymbolicHeaderSchema::standard();
    assert!(schema.field("dst_ip").is_some());
    assert!(schema.field_by_fdd_level(1).is_some());
    assert!(!schema.fields().is_empty());
    let sgt = schema
        .register_extension_field("SgtGbpTag", 16)
        .expect("SgtGbpTag");
    let eth = schema
        .register_extension_field("EtherType", 16)
        .expect("EtherType");
    assert_eq!(sgt.bdd_vars().len(), 16);
    assert!(schema.total_bdd_vars() >= 336 + 32);
    assert!(schema.total_fdd_levels() >= 13);
    assert_eq!(
        schema
            .field_by_fdd_level(eth.fdd_level)
            .expect("eth level")
            .name,
        "EtherType"
    );

    let e_empty = schema
        .register_extension_field("   ", 8)
        .expect_err("empty name");
    assert!(matches!(e_empty, SchemaError::EmptyName));
    assert!(!e_empty.to_string().is_empty());
    let e_bw = schema
        .register_extension_field("BadWidth", 0)
        .expect_err("0 width");
    assert!(matches!(e_bw, SchemaError::InvalidBitWidth(0)));
    assert!(!e_bw.to_string().is_empty());
    let e_dup = schema
        .register_extension_field("SgtGbpTag", 16)
        .expect_err("dup");
    assert!(matches!(e_dup, SchemaError::DuplicateField(_)));
    assert!(!e_dup.to_string().is_empty());

    // 2. FddArena with dynamic extensions, complement edges, diff, exists_field,
    // rewrite_ipv4_field, copy_into, GC, and FddLimitError
    let mut fdd = FddArena::with_schema(schema);
    let f_sgt = fdd
        .encode_extension_interval("SgtGbpTag", 100, 200)
        .expect("sgt interval");
    let f_eth = fdd.encode_extension_eq("EtherType", 0x0800).expect("eth");
    let f_dscp = fdd.encode_dscps(&[10, 46]);
    let f_ttl = fdd.encode_ttl_match(TtlMatch::neq(1));
    let f_trk = fdd.encode_tracked(true);
    let f_inv_ttl = fdd.encode_ttl_match(TtlMatch {
        start: 100,
        end: 50,
        negated: true,
    });
    assert!(f_inv_ttl.is_true());

    let ext_all = fdd.try_and(f_sgt, f_eth).expect("try_and");
    let ext_all = fdd.try_and(ext_all, f_dscp).expect("try_and");
    let ext_all = fdd.try_and(ext_all, f_ttl).expect("try_and");
    let ext_all = fdd.try_and(ext_all, f_trk).expect("try_and");
    let (sat_flow, sat_meta, sat_exts) = fdd
        .sat_flow_with_extensions(ext_all)
        .expect("sat_flow_with_extensions");
    let ext_pairs: Vec<(u8, u128)> = sat_exts
        .iter()
        .filter_map(|(name, val)| fdd.schema().field(name).map(|d| (d.fdd_level, *val)))
        .collect();
    assert!(fdd.eval_with_extensions(ext_all, sat_flow, sat_meta, &ext_pairs));
    assert!(fdd.eval_with_meta(f_dscp, sat_flow, sat_meta));
    assert!(fdd.sat_flow_with_meta(f_dscp).is_some());

    // diff, negate, exists_field, rewrite_ipv4_field, for_each_dst_ip_interval, copy_into, GC
    let p_a = fdd.encode_interval(FddField::DstPort, 80, 100);
    let p_b = fdd.encode_interval(FddField::DstPort, 90, 110);
    let p_diff = fdd.try_diff(p_a, p_b).expect("try_diff");
    let p_or = fdd.try_or(p_diff, p_b.negate()).expect("try_or");
    let p_ex = fdd
        .try_exists_field(p_or, FddField::DstPort)
        .expect("try_exists");
    assert!(p_ex.is_true());
    assert!(fdd.is_dst_ip_independent(p_diff, false));

    let dst_ip = fdd.encode_ipv4_prefix_set(
        FddField::DstIp,
        &[IrIpv4Prefix::new(Ipv4Addr::new(10, 5, 0, 0), 24).expect("p")],
    );
    let rw = fdd.rewrite_ipv4_field(
        dst_ip,
        FddField::DstIp,
        IrIpv4Prefix::new(Ipv4Addr::new(192, 168, 5, 0), 24).expect("p"),
    );
    let mut intervals = Vec::new();
    fdd.for_each_dst_ip_interval(rw, false, |lo, hi| intervals.push((lo, hi)));
    assert!(!intervals.is_empty());
    assert!(
        fdd.sat_flow_with_meta_in_dst_bounds(
            rw,
            false,
            u128::from(Ipv4Addr::new(192, 168, 5, 0).to_bits()),
            u128::from(Ipv4Addr::new(192, 168, 5, 255).to_bits()),
        )
        .is_some()
    );

    let mut dst_fdd = FddArena::with_schema(fdd.schema().clone());
    let _copied = fdd.copy_into(ext_all, &mut dst_fdd).expect("copy_into");
    fdd.clear_apply_caches();
    let _freed = fdd.collect_garbage(&[ext_all, rw]);

    // FddLimitError
    let mut tiny_fdd = FddArena::with_max_nodes(1);
    let a = tiny_fdd.encode_interval(FddField::DstPort, 80, 80);
    let b = tiny_fdd.encode_interval(FddField::SrcPort, 1024, 2048);
    let _ = tiny_fdd.and(a, b);
    if let Err(lim_err) = tiny_fdd.check_limit() {
        assert!(tiny_fdd.limit_error().is_some());
        assert!(!lim_err.to_string().is_empty());
        tiny_fdd.clear_limit_error();
        assert!(tiny_fdd.limit_error().is_none());
    }

    // 3. Non-Cartesian IPv4/IPv6/FQDN object groups with RuntimeResolutions
    let mut og_cfg = NeutralConfig::new();
    og_cfg.security_mut().network_object_groups.insert(
        "FQDN_MIX".to_string(),
        NetworkObjectGroup {
            name: "FQDN_MIX".to_string(),
            prefixes: vec![IrIpv4Prefix::new(Ipv4Addr::new(10, 88, 0, 0), 24).expect("p")],
            ipv6_prefixes: vec![
                IrIpv6Prefix::new("2001:db8:88::".parse::<Ipv6Addr>().expect("v6"), 48).expect("p"),
            ],
            fqdns: vec!["app.example.test".to_string()],
            nested_groups: vec![],
        },
    );
    let mut resolutions = RuntimeResolutions::default();
    resolutions.fqdn_resolutions.insert(
        "app.example.test".to_string(),
        vec![
            IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 88), 32).expect("p")),
            IrIpPrefix::V6(
                IrIpv6Prefix::new("2001:db8:99::88".parse::<Ipv6Addr>().expect("v6"), 128)
                    .expect("p"),
            ),
        ],
    );
    let mut acl4 = IpAccessList {
        name: "FQDN_V4".to_string(),
        ..IpAccessList::default()
    };
    let mut al4 = AclLine::new(AclAction::Permit);
    al4.dst_object_group = Some("FQDN_MIX".to_string());
    acl4.lines.push(al4);
    let mut acl6 = Ipv6AccessList {
        name: "FQDN_V6".to_string(),
        ..Ipv6AccessList::default()
    };
    let mut al6 = Ipv6AclLine::new(AclAction::Permit);
    al6.dst_object_group = Some("FQDN_MIX".to_string());
    acl6.lines.push(al6);

    let mut og_fdd = FddArena::new();
    let c4 =
        og_fdd.compile_ipv4_acl_with_config_and_resolutions(&og_cfg, &acl4, Some(&resolutions));
    let c6 =
        og_fdd.compile_ipv6_acl_with_config_and_resolutions(&og_cfg, &acl6, Some(&resolutions));
    assert!(!c4.permit.is_false());
    assert!(!c6.permit.is_false());
    let _r4 = og_fdd.compile_ipv4_acl_restricted_with_config(
        &og_cfg,
        &acl4,
        FddId::TRUE,
        Some(&resolutions),
    );
    let _r6 = og_fdd.compile_ipv6_acl_restricted_with_config(
        &og_cfg,
        &acl6,
        FddId::TRUE,
        Some(&resolutions),
    );

    // 4. Symbolic `reachability_bidirectional`:
    // Topology: src --(ECMP)--> fw1 & fw2 (non-HA stateful firewalls) --> dst
    // Forward traffic to dst splits across fw1 and fw2; return traffic also ECMP-splits
    // across fw1 and fw2 -> triggers `PotentialAsymmetricFirewallDrop`!
    // Plus a symmetric single-firewall topology -> `BidirectionalAccepted`!
    let make_fw = |name_idx: u8| -> NeutralConfig {
        let mut fw = NeutralConfig::new();
        fw.vrfs.insert("default".to_string(), VrfConfig::default());
        let mut e0 = NeutralInterface::new("eth0");
        e0.l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(10, name_idx, 1, 2), 30).expect("p"));
        let mut e1 = NeutralInterface::new("eth1");
        e1.l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(10, name_idx, 2, 1), 30).expect("p"));
        fw.interfaces.insert("eth0".to_string(), e0);
        fw.interfaces.insert("eth1".to_string(), e1);
        fw.routing_mut().static_routes.push(StaticRoute::new(
            IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 200, 0, 0), 24).expect("p")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, name_idx, 2, 2)),
            },
        ));
        fw.routing_mut().static_routes.push(StaticRoute::new(
            IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, 0, 0), 24).expect("p")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, name_idx, 1, 1)),
            },
        ));
        fw.security_mut().security_zones.insert(
            "TRUST".to_string(),
            SecurityZone {
                name: "TRUST".to_string(),
                interfaces: BTreeSet::from(["eth0".to_string()]),
                intra_zone_action: AclAction::Permit,
            },
        );
        fw.security_mut().security_zones.insert(
            "UNTRUST".to_string(),
            SecurityZone {
                name: "UNTRUST".to_string(),
                interfaces: BTreeSet::from(["eth1".to_string()]),
                intra_zone_action: AclAction::Permit,
            },
        );
        // Stateful permit TRUST -> UNTRUST only (return UNTRUST -> TRUST needs session!)
        let mut zr = ZonePolicyRule::new("ALLOW_OUT", AclAction::Permit);
        zr.src_zones.insert("TRUST".to_string());
        zr.dst_zones.insert("UNTRUST".to_string());
        zr.ip_protocols.push(IpProtocol::Tcp);
        zr.dst_ports.push(IrPortRange::single(443));
        fw.security_mut().zone_policies.push(zr.into());
        fw
    };

    // (a) Symmetric single-FW topology -> BidirectionalAccepted
    let mut src_sym = NeutralConfig::new();
    src_sym
        .vrfs
        .insert("default".to_string(), VrfConfig::default());
    let mut s_lo = NeutralInterface::new("lo0");
    s_lo.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, 0, 1), 24).expect("p"));
    let mut s_e0 = NeutralInterface::new("eth0");
    s_e0.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 1, 1, 1), 30).expect("p"));
    src_sym.interfaces.insert("lo0".to_string(), s_lo);
    src_sym.interfaces.insert("eth0".to_string(), s_e0);
    src_sym.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 200, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)),
        },
    ));

    let mut dst_sym = NeutralConfig::new();
    dst_sym
        .vrfs
        .insert("default".to_string(), VrfConfig::default());
    let mut d_lo = NeutralInterface::new("lo0");
    d_lo.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 200, 0, 1), 24).expect("p"));
    let mut d_e0 = NeutralInterface::new("eth0");
    d_e0.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 1, 2, 2), 30).expect("p"));
    dst_sym.interfaces.insert("lo0".to_string(), d_lo);
    dst_sym.interfaces.insert("eth0".to_string(), d_e0);
    dst_sym.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 1)),
        },
    ));

    let snap_sym = NetworkSnapshot::new()
        .with_device("src", DeviceConfig::from_neutral(src_sym.clone()))
        .with_device("fw1", DeviceConfig::from_neutral(make_fw(1)))
        .with_device("dst", DeviceConfig::from_neutral(dst_sym.clone()));
    let dp_sym = Dataplane::from_snapshot(&snap_sym);

    let mut bdd_arena = BddArena::new();
    let v4_only = HeaderSpace::encode_ipv4_only(&mut bdd_arena).expect("v4");
    let src_100 = HeaderSpace::encode_src_ipv4_prefix(
        &mut bdd_arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 100, 0, 1), 32).expect("p"),
    )
    .expect("s");
    let dst_200 = HeaderSpace::encode_dst_ipv4_prefix(
        &mut bdd_arena,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 200, 0, 1), 32).expect("p"),
    )
    .expect("d");
    let tcp_443 = HeaderSpace::encode_ip_protocol(&mut bdd_arena, 6).expect("tcp");
    let p443 =
        HeaderSpace::encode_dst_port_range(&mut bdd_arena, HsPortRange::single(443)).expect("443");
    let q = bdd_arena.and(v4_only, src_100).expect("and");
    let q = bdd_arena.and(q, dst_200).expect("and");
    let q = bdd_arena.and(q, tcp_443).expect("and");
    let q = bdd_arena.and(q, p443).expect("and");

    let seed = SymbolicReachabilityEngine::compile_bdd_seed(&dp_sym, 100_000).expect("seed");
    assert!(seed.byte_size() > 0);
    assert!(!is_singleton_flow(&bdd_arena, q));
    assert!(
        select_representative_flow(&mut bdd_arena, q, &[])
            .expect("rep")
            .0
            .is_some()
    );

    let bidir_sym = SymbolicReachabilityEngine::new(&dp_sym)
        .with_bdd_seed(&seed)
        .reachability_bidirectional(
            &mut bdd_arena,
            &StartLocation::node_vrf("src", "default"),
            q,
        )
        .expect("bidir sym");
    assert!(
        !bidir_sym
            .bdd_for(BidirectionalDisposition::BidirectionalAccepted)
            .is_false()
    );
    let _w_sym: BTreeMap<_, _> = bidir_sym.witnesses(&bdd_arena);

    // (b) Asymmetric ECMP 2-firewall topology -> PotentialAsymmetricFirewallDrop
    let mut src_asym = src_sym;
    let mut s_e1 = NeutralInterface::new("eth1");
    s_e1.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 2, 1, 1), 30).expect("p"));
    src_asym.interfaces.insert("eth1".to_string(), s_e1);
    src_asym.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 200, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 1, 2)),
        },
    ));

    let mut dst_asym = dst_sym;
    let mut d_e1 = NeutralInterface::new("eth1");
    d_e1.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 2, 2, 2), 30).expect("p"));
    dst_asym.interfaces.insert("eth1".to_string(), d_e1);
    dst_asym.routing_mut().static_routes.push(StaticRoute::new(
        IrIpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(10, 100, 0, 0), 24).expect("p")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 2, 1)),
        },
    ));

    let snap_asym = NetworkSnapshot::new()
        .with_device("src", DeviceConfig::from_neutral(src_asym))
        .with_device("fw1", DeviceConfig::from_neutral(make_fw(1)))
        .with_device("fw2", DeviceConfig::from_neutral(make_fw(2)))
        .with_device("dst", DeviceConfig::from_neutral(dst_asym));
    let dp_asym = Dataplane::from_snapshot(&snap_asym);

    let bidir_asym = SymbolicReachabilityEngine::new(&dp_asym)
        .reachability_bidirectional(
            &mut bdd_arena,
            &StartLocation::node_vrf("src", "default"),
            q,
        )
        .expect("bidir asym");
    assert!(
        !bidir_asym
            .bdd_for(BidirectionalDisposition::PotentialAsymmetricFirewallDrop)
            .is_false()
    );
    let _w_asym = bidir_asym.witnesses(&bdd_arena);
    let _ = FlowDisposition::Accepted;
}
