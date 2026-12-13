//! Unit and differential equivalence tests for:
//! - Phase 1: `BddArena` complement-edge ROBDD mark-and-sweep GC
//! - Phase 3: 7-level `FddArena` boolean algebra, NAT rewrite, and ACL compilation
//! - Phase 2: `DecTable`, `PolicyApBasis`, `BranchPredicateOverlay`, and
//!   `FactoredReachabilityEngine` vs `SymbolicReachabilityEngine` / `TracerouteEngine`.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, config_from_text};
use hier_config_dataplane::{
    AtomBitSet, BddArena, BranchPredicateOverlay, Dataplane, DecTable, FactoredReachabilityEngine,
    FddArena, FddField, FddId, Flow, FlowDisposition, HeaderSpace, Ipv4Prefix as HsIpv4Prefix,
    PolicyApBasis, PortRange as HsPortRange, StartLocation, SymbolicReachabilityEngine, TcpFlags,
    TracerouteEngine, compile_acl_to_bdds, test_filter,
};
use hier_config_ir::{AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpProtocol, PortRange};
use hier_config_topology::NetworkSnapshot;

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
