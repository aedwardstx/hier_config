//! Unit and differential equivalence tests for:
//! - Phase 1: `BddArena` complement-edge ROBDD mark-and-sweep GC
//! - Phase 3: 7-level `FddArena` boolean algebra, NAT rewrite, and ACL compilation
//! - Phase 2: `DecTable`, `PolicyApBasis`, `BranchPredicateOverlay`, and
//!   `FactoredReachabilityEngine` vs `SymbolicReachabilityEngine` / `TracerouteEngine`.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, config_from_text};
use hier_config_dataplane::{
    AtomBitSet, BddArena, BranchPredicateOverlay, Dataplane, DecTable, DecTableV6,
    FactoredReachabilityEngine, FddArena, FddField, FddId, Flow, FlowDisposition, HeaderSpace,
    HybridBitSet, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, PolicyApBasis,
    PortRange as HsPortRange, StartLocation, SymbolicReachabilityEngine, TcpFlags,
    TracerouteEngine, compile_acl_to_bdds, test_filter,
};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpProtocol, Ipv6AccessList, Ipv6AclLine,
    Ipv6Prefix as IrIpv6Prefix, PortRange,
};
use hier_config_topology::NetworkSnapshot;
use proptest::prelude::*;

#[test]
fn bdd_arena_mark_and_sweep_gc_reclaims_dead_intermediate_nodes() {
    let mut arena = BddArena::with_max_nodes(5_000);
    let mut keep = BddArena::FALSE;

    // Build 120 disjoint /24 prefix unions; intermediate `keep` BDDs become dead.
    for oct in 0u8..120 {
        let pfx = HsIpv4Prefix::new(Ipv4Addr::new(10, 0, oct, 0), 24).expect("pfx");
        let b = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, pfx).expect("enc");
        keep = arena.or(keep, b).expect("or");
    }
    let before_gc = arena.node_count();
    let freed = arena.collect_garbage(&[keep]);
    let after_gc = arena.node_count();

    assert!(freed > 0, "expected GC to reclaim dead intermediate nodes");
    assert_eq!(after_gc + freed, before_gc);

    // Live root remains 100% semantically intact after GC and subsequent allocations.
    let extra_pfx = HsIpv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).expect("extra");
    let extra = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, extra_pfx).expect("enc");
    let combined = arena.or(keep, extra).expect("or");

    for oct in [0u8, 55, 119] {
        let hit = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, oct, 42)),
            ip_protocol: 6,
            src_port: 12345,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        assert!(HeaderSpace::eval_flow(&arena, combined, hit));
    }
    let miss = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 200, 1)),
        ip_protocol: 6,
        src_port: 12345,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    assert!(!HeaderSpace::eval_flow(&arena, combined, miss));
}

#[test]
fn fdd_matches_bdd_and_test_filter_on_complex_acl_and_nat_rewrite() {
    let mut acl = IpAccessList {
        name: "ENT_EDGE".to_owned(),
        lines: Vec::new(),
    };
    acl.lines.push(AclLine {
        name: Some("10".to_owned()),
        sequence: Some(10),
        action: AclAction::Permit,
        protocol: IpProtocol::Tcp,
        src_prefix: Some("10.0.0.0/8".parse().expect("pfx")),
        dst_prefix: Some("172.24.0.0/16".parse().expect("pfx")),
        src_ports: Vec::new(),
        dst_ports: vec![
            PortRange::new(443, 443).expect("pr"),
            PortRange::new(8000, 8099).expect("pr"),
        ],
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    });
    acl.lines.push(AclLine {
        name: Some("20".to_owned()),
        sequence: Some(20),
        action: AclAction::Deny,
        protocol: IpProtocol::Tcp,
        src_prefix: Some("10.1.0.0/16".parse().expect("pfx")),
        dst_prefix: Some("172.24.1.0/24".parse().expect("pfx")),
        src_ports: Vec::new(),
        dst_ports: vec![PortRange::new(443, 443).expect("pr")],
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    });
    acl.lines.push(AclLine {
        name: Some("30".to_owned()),
        sequence: Some(30),
        action: AclAction::Permit,
        protocol: IpProtocol::Udp,
        src_prefix: Some("192.168.0.0/16".parse().expect("pfx")),
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: vec![PortRange::new(5000, 5050).expect("pr")],
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    });

    let mut fdd = FddArena::new();
    let compiled_fdd = fdd.compile_ipv4_acl(&acl);
    // Line 20 is completely shadowed by line 10!
    assert!(compiled_fdd.effective_lines[1].is_false());

    let mut bdd = BddArena::new();
    let bdd_acl = compile_acl_to_bdds(&mut bdd, &acl).expect("bdd acl");

    let probes = [
        ("10.1.1.1", "172.24.1.10", 6u8, 443u16),
        ("10.2.3.4", "172.24.5.6", 6, 8050),
        ("10.2.3.4", "172.24.5.6", 6, 8100),
        ("192.168.9.9", "8.8.8.8", 17, 5025),
        ("192.168.9.9", "8.8.8.8", 6, 5025),
    ];
    for (src, dst, proto, dport) in probes {
        let flow = Flow {
            src_ip: IpAddr::V4(src.parse().expect("src")),
            dst_ip: IpAddr::V4(dst.parse().expect("dst")),
            ip_protocol: proto,
            src_port: 40000,
            dst_port: dport,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::NONE,
        };
        let fdd_perm = fdd.eval(compiled_fdd.permit, flow);
        let bdd_perm = HeaderSpace::eval_flow(&bdd, bdd_acl.permit_bdd, flow);
        let concrete_perm = test_filter(&acl, flow).action == AclAction::Permit;
        assert_eq!(fdd_perm, bdd_perm);
        assert_eq!(fdd_perm, concrete_perm);
    }

    // 1-level FDD SNAT rewrite: rewrite SrcIp to 198.51.100.5/32.
    let rewritten = fdd.rewrite_ipv4_field(
        compiled_fdd.permit,
        FddField::SrcIp,
        "198.51.100.5/32".parse().expect("nat"),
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
    let p_corp = arena.encode_ipv4_prefix(FddField::SrcIp, "10.0.0.0/8".parse().expect("pfx"));
    let base_p1 = arena.and(v4, p_https);
    let base_p2 = arena.and(v4, p_corp);

    let base = Arc::new(PolicyApBasis::build(arena, v4, &[base_p1, base_p2]));
    let base_atom_count = base.atoms().len();
    assert_eq!(base_atom_count, 4);

    // Fork a PR branch that adds a narrower subnet rule `10.10.0.0/16`.
    let mut overlay_arena = base.arena().clone();
    let pr_subnet =
        overlay_arena.encode_ipv4_prefix(FddField::SrcIp, "10.10.0.0/16".parse().expect("pfx"));
    let pr_pred = overlay_arena.and(v4, pr_subnet);

    let overlay = BranchPredicateOverlay::refine(Arc::clone(&base), overlay_arena, &[pr_pred]);
    // Base basis is completely untouched!
    assert_eq!(base.atoms().len(), base_atom_count);
    // Overlay split only the 2 `10.0.0.0/8` atoms into 4 sub-atoms (total 6).
    assert_eq!(overlay.refined_atoms().len(), 6);

    let lifted_p2 = overlay.lift_base_bitset(base.predicate_bitset(1));
    let pr_bits = overlay.branch_predicate_bitset(0);
    // `pr_pred` (10.10.0.0/16) is a strict subset of lifted `base_p2` (10.0.0.0/8).
    assert!(pr_bits.diff(&lifted_p2).is_empty());
    assert!(!lifted_p2.diff(pr_bits).is_empty());
    assert_eq!(
        AtomBitSet::all(overlay.refined_atoms().len()).count_ones(),
        6
    );
}

#[test]
fn factored_dec_policy_ap_engine_matches_bdd_and_traceroute_on_multi_hop_fabric() {
    let r1_cfg = "\
hostname r1
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 no shutdown
router ospf 1
 router-id 10.255.0.1
 network 10.255.0.1 0.0.0.0 area 0
 network 10.0.12.0 0.0.0.3 area 0
";
    let r2_cfg = "\
hostname r2
ip access-list extended EDGE_IN
 permit tcp 10.255.0.0 0.0.255.255 any eq 443
 deny ip any any
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 ip access-group EDGE_IN in
 no shutdown
interface GigabitEthernet0/1
 ip address 172.20.1.1 255.255.255.0
 no shutdown
router ospf 1
 router-id 10.255.0.2
 network 10.0.12.0 0.0.0.3 area 0
 network 172.20.1.0 0.0.0.255 area 0
";

    let mut snap = NetworkSnapshot::new();
    for (name, text) in [("r1", r1_cfg), ("r2", r2_cfg)] {
        let tree = config_from_text(Platform::CiscoIos, text).expect("parse");
        let dev = lower_tree(&tree).expect("lower");
        snap = snap.with_device(name, dev);
    }
    let dp = Dataplane::from_snapshot(&snap);
    assert!(FactoredReachabilityEngine::is_eligible(&dp));
    let decs = DecTable::from_dataplane(&dp);
    assert!(decs.len() >= 4);

    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    // Unconstrained `* -> *` destination sweep with TCP/443 from 10.255.0.1.
    let mut fdd = FddArena::new();
    let v4 = fdd.encode_ipv4_only();
    let src = fdd.encode_ipv4_prefix(FddField::SrcIp, "10.255.0.1/32".parse().expect("src"));
    let proto = fdd.encode_interval(FddField::IpProtocol, 6, 6);
    let dport = fdd.encode_interval(FddField::DstPort, 443, 443);
    let h1 = fdd.and(v4, src);
    let h2 = fdd.and(h1, proto);
    let header_fdd = fdd.and(h2, dport);

    let factored = FactoredReachabilityEngine::new(&dp).reachability(&start, fdd, header_fdd);

    // Compare against Phase 1 BDD SymbolicReachabilityEngine AND concrete TracerouteEngine!
    let mut bdd = BddArena::new();
    let b_src = HeaderSpace::encode_src_ipv4_prefix(
        &mut bdd,
        HsIpv4Prefix::new(Ipv4Addr::new(10, 255, 0, 1), 32).expect("src"),
    )
    .expect("enc");
    let b_proto = HeaderSpace::encode_ip_protocol(&mut bdd, 6).expect("enc");
    let b_dport =
        HeaderSpace::encode_dst_port_range(&mut bdd, HsPortRange::single(443)).expect("enc");
    let bh1 = bdd.and(b_src, b_proto).expect("and");
    let bdd_header = bdd.and(bh1, b_dport).expect("and");

    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, bdd_header)
        .expect("sym");
    let trace_engine = TracerouteEngine::new(&dp);

    assert_eq!(
        factored.witnesses.keys().copied().collect::<Vec<_>>(),
        sym.dispositions().keys().copied().collect::<Vec<_>>(),
        "Factored DEC×Policy-AP dispositions must match ROBDD exactly"
    );
    assert!(
        factored
            .witnesses
            .contains_key(&FlowDisposition::DeliveredToSubnet)
    );
    for (&disp, &witness) in &factored.witnesses {
        let traces = trace_engine.trace(&start, witness);
        assert!(
            traces.iter().any(|t| t.disposition == disp),
            "factored witness {witness:?} must reproduce {disp:?} in concrete traceroute"
        );
    }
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
        let mut words = Vec::with_capacity(len);
        for i in 0..len {
            words.push(self.words[i] & other.words[i]);
        }
        Self { words }
    }

    fn or(&self, other: &Self) -> Self {
        let len = self.words.len().max(other.words.len());
        let mut words = Vec::with_capacity(len);
        for i in 0..len {
            let a = self.words.get(i).copied().unwrap_or(0);
            let b = other.words.get(i).copied().unwrap_or(0);
            words.push(a | b);
        }
        Self { words }
    }

    fn diff(&self, other: &Self) -> Self {
        let mut words = Vec::with_capacity(self.words.len());
        for (i, &a) in self.words.iter().enumerate() {
            let b = other.words.get(i).copied().unwrap_or(0);
            words.push(a & !b);
        }
        Self { words }
    }
}

fn hash_of<T: Hash>(value: &T) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

fn assert_hybrid_matches_dense(hybrid: &HybridBitSet, dense: &DenseRefBitSet) {
    let expected = dense.iter_ones();
    let actual: Vec<usize> = hybrid.iter_ones().collect();
    assert_eq!(actual, expected);
    assert_eq!(hybrid.count_ones(), expected.len());
    assert_eq!(hybrid.is_empty(), expected.is_empty());
    assert_eq!(hybrid.first_one(), expected.first().copied());
    let step = (expected.len() / 64).max(1);
    for &idx in expected.iter().step_by(step) {
        assert!(hybrid.contains(idx));
    }
    if let Some(&last) = expected.last() {
        assert!(hybrid.contains(last));
    }
}

#[test]
fn hybrid_bitset_sparse_dfz_memory_and_representation_equality() {
    // 12 bits set in a 1,500,000-bit DFZ space must stay strictly under 256 heap bytes.
    let mut sparse = HybridBitSet::empty(1_500_000);
    let base = 1_441_792usize; // chunk 22 (high = 22)
    for offset in [
        0usize, 3, 17, 42, 100, 255, 512, 1024, 4096, 8192, 16384, 58207,
    ] {
        sparse.set(base + offset);
    }
    assert_eq!(sparse.count_ones(), 12);
    assert!(
        sparse.heap_bytes() < 256,
        "expected sparse 12-bit set in 1.5M DFZ space to use < 256 heap bytes, got {}",
        sparse.heap_bytes()
    );

    // Compact `all(1_500_000)` uses Runs containers instead of 188 KiB dense words.
    let full = HybridBitSet::all(1_500_000);
    assert_eq!(full.count_ones(), 1_500_000);
    assert!(full.heap_bytes() < 4_096);
    assert_eq!(full.and(&sparse), sparse);

    // Cross-representation equality and Hash consistency (Runs vs Array vs Bitmap).
    let runs_600 = HybridBitSet::all(600);
    let mut bitmap_600 = HybridBitSet::empty(600);
    for i in 0..600 {
        bitmap_600.set(i);
    }
    assert_eq!(runs_600, bitmap_600);
    assert_eq!(hash_of(&runs_600), hash_of(&bitmap_600));

    let runs_10 = HybridBitSet::all(10);
    let mut array_10 = HybridBitSet::empty(10);
    for i in 0..10 {
        array_10.set(i);
    }
    assert_eq!(runs_10, array_10);
    assert_eq!(hash_of(&runs_10), hash_of(&array_10));

    // Demotion back to Array on diff from Bitmap and Runs.
    let diffed = bitmap_600.diff(&HybridBitSet::all(590));
    assert_eq!(diffed.count_ones(), 10);
    assert_eq!(diffed.first_one(), Some(590));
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
        let mut ha = if use_all_a {
            HybridBitSet::all(all_len_a)
        } else {
            HybridBitSet::empty(135_000)
        };
        let mut da = if use_all_a {
            DenseRefBitSet::all(all_len_a)
        } else {
            DenseRefBitSet::empty(135_000)
        };
        for b in bits_a {
            ha.set(b);
            da.set(b);
        }

        let mut hb = HybridBitSet::empty(135_000);
        let mut db = DenseRefBitSet::empty(135_000);
        for b in bits_b {
            hb.set(b);
            db.set(b);
        }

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
    fn prop_dec_table_v6_partitions_full_u128_space_without_overflow(
        raw in prop::collection::vec((any::<u128>(), 0u8..=128u8), 0..24),
    ) {
        let prefixes: Vec<IrIpv6Prefix> = raw
            .into_iter()
            .map(|(addr, len)| {
                IrIpv6Prefix::new(Ipv6Addr::from_bits(addr), len).expect("valid v6 prefix")
            })
            .collect();
        let table = DecTableV6::from_prefixes(prefixes);
        prop_assert!(!table.is_empty());
        prop_assert_eq!(table.interval(0).lo, 0);
        prop_assert_eq!(table.interval(table.len() - 1).hi, u128::MAX);
        for i in 0..table.len() {
            let iv = table.interval(i);
            prop_assert!(iv.lo <= iv.hi);
            if i + 1 < table.len() {
                let next = table.interval(i + 1);
                prop_assert_eq!(iv.hi.checked_add(1), Some(next.lo));
            }
        }
    }
}

#[test]
fn dec_table_v6_handles_default_max_u128_and_subnet_boundaries() {
    let prefixes: Vec<IrIpv6Prefix> = [
        "::/0",
        "::/128",
        "2001:db8::/64",
        "fe80::/10",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
    ]
    .into_iter()
    .map(|s| s.parse().expect("v6 prefix"))
    .collect();

    let table = DecTableV6::from_prefixes(prefixes);
    assert_eq!(table.interval(0).lo, 0);
    assert_eq!(table.interval(0).hi, 0);
    assert_eq!(table.interval(table.len() - 1).lo, u128::MAX);
    assert_eq!(table.interval(table.len() - 1).hi, u128::MAX);
    assert_eq!(table.interval(table.len() - 2).lo, u128::MAX - 1);
    assert_eq!(table.interval(table.len() - 2).hi, u128::MAX - 1);

    for i in 0..table.len() - 1 {
        assert_eq!(
            table.interval(i).hi.checked_add(1),
            Some(table.interval(i + 1).lo)
        );
    }

    let db8_lo = "2001:db8::".parse::<Ipv6Addr>().expect("lo").to_bits();
    let db8_hi = "2001:db8::ffff:ffff:ffff:ffff"
        .parse::<Ipv6Addr>()
        .expect("hi")
        .to_bits();
    let bits = table.bitset_for_bounds(db8_lo, db8_hi);
    assert_eq!(bits.count_ones(), 1);
    let dec_id = bits.first_one().expect("db8 dec");
    assert_eq!(table.interval(dec_id).lo, db8_lo);
    assert_eq!(table.interval(dec_id).hi, db8_hi);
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

    let r1_dev = lower_tree(&config_from_text(Platform::CiscoIos, r1_cfg).expect("parse r1"))
        .expect("lower r1");
    let mut r2_dev = lower_tree(&config_from_text(Platform::CiscoIos, r2_cfg).expect("parse r2"))
        .expect("lower r2");

    r2_dev.neutral.security_mut().ipv6_acls.insert(
        "V6_EDGE_IN".to_owned(),
        Ipv6AccessList {
            name: "V6_EDGE_IN".to_owned(),
            lines: vec![
                Ipv6AclLine {
                    name: Some("10".to_owned()),
                    sequence: Some(10),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: Some("2001:db8:ff::/48".parse().expect("pfx")),
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: vec![PortRange::new(443, 443).expect("pr")],
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
                Ipv6AclLine {
                    name: Some("20".to_owned()),
                    sequence: Some(20),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
            ],
        },
    );
    if let Some(iface) = r2_dev.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv6_acl = Some("V6_EDGE_IN".to_owned());
    }

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device("r2", r2_dev);
    Dataplane::from_snapshot(&snap)
}

#[test]
fn factored_reachability_v6_matches_bdd_and_traceroute_with_acls_and_routes() {
    let dp = build_v6_acl_dataplane();
    assert!(FactoredReachabilityEngine::is_eligible(&dp));

    let decs_v6 = DecTableV6::from_dataplane(&dp);
    assert!(decs_v6.len() >= 5);
    assert_eq!(decs_v6.interval(decs_v6.len() - 1).hi, u128::MAX);

    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    // Unconstrained IPv6 destination sweep from 2001:db8:ff::1/128 (any protocol/port).
    let mut fdd = FddArena::new();
    let v6 = fdd.encode_ipv6_only();
    let src = fdd.encode_ipv6_prefix(
        FddField::SrcIp,
        "2001:db8:ff::1/128".parse().expect("src v6"),
    );
    let header_fdd = fdd.and(v6, src);

    let factored = FactoredReachabilityEngine::new(&dp).reachability_v6(&start, fdd, header_fdd);

    // Compare against SymbolicReachabilityEngine (ROBDD) and concrete TracerouteEngine.
    let mut bdd = BddArena::new();
    let b_v6 = HeaderSpace::encode_ipv6_only(&mut bdd).expect("v6");
    let b_src = HeaderSpace::encode_src_ipv6_prefix(
        &mut bdd,
        HsIpv6Prefix::new("2001:db8:ff::1".parse().expect("ip"), 128).expect("pfx"),
    )
    .expect("src");
    let bdd_header = bdd.and(b_v6, b_src).expect("and");

    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, bdd_header)
        .expect("sym");
    let trace_engine = TracerouteEngine::new(&dp);

    assert_eq!(
        factored.witnesses.keys().copied().collect::<Vec<_>>(),
        sym.dispositions().keys().copied().collect::<Vec<_>>(),
        "Factored IPv6 DEC×Policy-AP dispositions must match ROBDD exactly"
    );
    for expected_disp in [
        FlowDisposition::Accepted,
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::DeniedIn,
        FlowDisposition::NullRouted,
        FlowDisposition::NoRoute,
    ] {
        assert!(
            factored.witnesses.contains_key(&expected_disp),
            "expected IPv6 disposition {expected_disp:?} in factored witnesses"
        );
    }
    for (&disp, &witness) in &factored.witnesses {
        assert!(witness.src_ip.is_ipv6() && witness.dst_ip.is_ipv6());
        let traces = trace_engine.trace(&start, witness);
        assert!(
            traces.iter().any(|t| t.disposition == disp),
            "factored IPv6 witness {witness:?} must reproduce {disp:?} in concrete traceroute"
        );
    }
}
