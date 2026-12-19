//! Metamorphic verification suite asserting semantics-preserving transformations
//! yield identical dataplane reachability and epistemic verdicts.
//!
//! These invariants test the engine without relying on hand-written expected
//! tables: if two configurations are semantically equivalent, their compiled
//! symbolic ROBDD reachability sets must be identical.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    BddArena, BddId, Dataplane, Flow, FlowDisposition, HeaderSpace, Ipv4Prefix, Ipv6Prefix,
    PortRange as HsPortRange, StartLocation, SymbolicReachabilityEngine, TcpFlags,
    TracerouteEngine,
};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, IpPrefix as IrIpPrefix, IpProtocol,
    Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix,
    NatDirection, NatKind, NatRule, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    PortRange as IrPortRange, RenderMode, SecurityZone, StaticRoute, StaticRouteNextHop,
    ZonePolicyRule,
};
use hier_config_questions::{
    AnswerValue, EpistemicVerdict, HeaderConstraint, SearchFiltersQuestion, TestFiltersQuestion,
    UnknownsLedger,
};
use hier_config_topology::NetworkSnapshot;

fn build_snapshot(devices: &[(&str, Platform, &str)]) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    for &(name, platform, cfg) in devices {
        let tree = Tree::from_str(platform, cfg).expect("parse vendor config");
        let dev = lower_tree(&tree).expect("lower vendor config");
        snap = snap.with_device(name.to_string(), dev);
    }
    snap
}

fn reachability_bdd_fingerprint(
    snap: &NetworkSnapshot,
    start: &StartLocation,
    dst_prefix: Ipv4Prefix,
) -> BTreeMap<FlowDisposition, bool> {
    let dp = Dataplane::from_snapshot(snap);
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("encode ipv4");
    let dst = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, dst_prefix).expect("encode dst");
    let constraint = arena.and(ipv4, dst).expect("and constraint");

    let engine = SymbolicReachabilityEngine::new(&dp);
    let result = engine
        .reachability(&mut arena, start, constraint)
        .expect("symbolic reachability");

    result
        .dispositions()
        .iter()
        .map(|(&disp, &bdd)| (disp, bdd != BddId::FALSE))
        .collect()
}

fn assert_same_bdd(
    snap_a: &NetworkSnapshot,
    snap_b: &NetworkSnapshot,
    start: &StartLocation,
    dst_prefix: Ipv4Prefix,
    label: &str,
) {
    let dp_a = Dataplane::from_snapshot(snap_a);
    let dp_b = Dataplane::from_snapshot(snap_b);
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("encode ipv4");
    let dst = HeaderSpace::encode_dst_ipv4_prefix(&mut arena, dst_prefix).expect("encode dst");
    let constraint = arena.and(ipv4, dst).expect("and constraint");

    let res_a = SymbolicReachabilityEngine::new(&dp_a)
        .reachability(&mut arena, start, constraint)
        .expect("reachability A");
    let res_b = SymbolicReachabilityEngine::new(&dp_b)
        .reachability(&mut arena, start, constraint)
        .expect("reachability B");

    assert_eq!(
        res_a.dispositions(),
        res_b.dispositions(),
        "metamorphic invariant failed for {label}: BDD dispositions diverged"
    );
}

#[test]
fn metamorphic_reordering_non_overlapping_acl_lines_preserves_bdd() {
    let r2_cfg = concat!(
        "hostname r2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 203.0.113.1 255.255.255.255\n",
    );

    let r1_order_a = concat!(
        "hostname r1\n",
        "ip access-list extended EDGE_OUT\n",
        " permit tcp any host 203.0.113.1 eq 443\n",
        " permit tcp any host 203.0.113.1 eq 80\n",
        " permit icmp any host 203.0.113.1\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group EDGE_OUT out\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );

    // Non-overlapping permit lines reordered arbitrarily; final deny unchanged.
    let r1_order_b = concat!(
        "hostname r1\n",
        "ip access-list extended EDGE_OUT\n",
        " permit icmp any host 203.0.113.1\n",
        " permit tcp any host 203.0.113.1 eq 80\n",
        " permit tcp any host 203.0.113.1 eq 443\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group EDGE_OUT out\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );

    let snap_a = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_order_a),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);
    let snap_b = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_order_b),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);

    assert_same_bdd(
        &snap_a,
        &snap_b,
        &StartLocation::node_vrf("r1", "default"),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix"),
        "non-overlapping ACL reorder",
    );
}

#[test]
fn metamorphic_consistent_vrf_and_acl_renaming_preserves_bdd() {
    let r1_orig = concat!(
        "hostname r1\n",
        "vrf definition CORP\n",
        " address-family ipv4\n",
        "ip access-list extended ACL_ALPHA\n",
        " permit tcp any 203.0.113.0 0.0.0.255 eq 443\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " vrf forwarding CORP\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group ACL_ALPHA out\n",
        " no shutdown\n",
        "ip route vrf CORP 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let r2_orig = concat!(
        "hostname r2\n",
        "vrf definition CORP\n",
        " address-family ipv4\n",
        "interface GigabitEthernet0/0\n",
        " vrf forwarding CORP\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " vrf forwarding CORP\n",
        " ip address 203.0.113.1 255.255.255.255\n",
    );

    let r1_renamed = r1_orig
        .replace("CORP", "TENANT_Z")
        .replace("ACL_ALPHA", "ACL_OMEGA");
    let r2_renamed = r2_orig.replace("CORP", "TENANT_Z");

    let snap_a = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_orig),
        ("r2", Platform::CiscoIos, r2_orig),
    ]);
    let snap_b = build_snapshot(&[
        ("r1", Platform::CiscoIos, &r1_renamed),
        ("r2", Platform::CiscoIos, &r2_renamed),
    ]);

    let dp_a = Dataplane::from_snapshot(&snap_a);
    let dp_b = Dataplane::from_snapshot(&snap_b);
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("ipv4");
    let dst = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix"),
    )
    .expect("dst");
    let constraint = arena.and(ipv4, dst).expect("and");

    let res_a = SymbolicReachabilityEngine::new(&dp_a)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("r1", "CORP"),
            constraint,
        )
        .expect("reachability A");
    let res_b = SymbolicReachabilityEngine::new(&dp_b)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("r1", "TENANT_Z"),
            constraint,
        )
        .expect("reachability B");

    assert_eq!(
        res_a.dispositions(),
        res_b.dispositions(),
        "VRF and ACL rename must produce identical BDDs"
    );
}

#[test]
fn metamorphic_splitting_static_route_prefix_preserves_bdd() {
    let r2_cfg = concat!(
        "hostname r2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 198.51.100.1 255.255.255.0\n",
        "interface Loopback1\n",
        " ip address 198.51.101.1 255.255.255.0\n",
    );

    let r1_combined = concat!(
        "hostname r1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 198.51.100.0 255.255.254.0 192.0.2.2\n",
    );

    let r1_split = concat!(
        "hostname r1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 198.51.100.0 255.255.255.0 192.0.2.2\n",
        "ip route 198.51.101.0 255.255.255.0 192.0.2.2\n",
    );

    let snap_a = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_combined),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);
    let snap_b = build_snapshot(&[
        ("r1", Platform::CiscoIos, r1_split),
        ("r2", Platform::CiscoIos, r2_cfg),
    ]);

    assert_same_bdd(
        &snap_a,
        &snap_b,
        &StartLocation::node_vrf("r1", "default"),
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 23).expect("prefix"),
        "splitting /23 into two /24 routes",
    );
}

#[test]
fn metamorphic_vendor_round_trip_preserves_dataplane_reachability() {
    let ios_r1 = concat!(
        "hostname r1\n",
        "ip access-list extended OUT_FILTER\n",
        " permit tcp any 203.0.113.0 0.0.0.255 eq 443\n",
        " deny ip any any\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip access-group OUT_FILTER out\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let eos_r2 = concat!(
        "hostname r2\n",
        "interface Ethernet1\n",
        " no switchport\n",
        " ip address 192.0.2.2/30\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 203.0.113.1/32\n",
    );

    let snap_orig = build_snapshot(&[
        ("r1", Platform::CiscoIos, ios_r1),
        ("r2", Platform::AristaEos, eos_r2),
    ]);

    // Round-trip both devices: Vendor -> Neutral -> Vendor -> Neutral.
    let mut snap_rt = NetworkSnapshot::new();
    for (name, platform) in [("r1", Platform::CiscoIos), ("r2", Platform::AristaEos)] {
        let dev = snap_orig.device(name).expect("orig device");
        let rendered = render_tree(dev, platform, RenderMode::Strict).expect("render strict");
        let reparsed = lower_tree(&rendered.tree).expect("re-lower rendered tree");
        snap_rt = snap_rt.with_device(name.to_string(), reparsed);
    }

    assert_same_bdd(
        &snap_orig,
        &snap_rt,
        &StartLocation::node_vrf("r1", "default"),
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix"),
        "IOS + EOS bidirectional round-trip",
    );
}

#[test]
fn metamorphic_benign_residuals_preserve_bdd_and_proven_verdict() {
    let base_r1 = concat!(
        "hostname r1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let with_benign = concat!(
        "hostname r1\n",
        "ntp server 198.51.100.5\n",
        "logging host 198.51.100.6\n",
        "interface GigabitEthernet0/0\n",
        " description Core transit link\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let with_critical = concat!(
        "hostname r1\n",
        "ip multicast-routing\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " ip nhrp network-id 1\n",
        " no shutdown\n",
        "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    );
    let r2 = concat!(
        "hostname r2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 203.0.113.1 255.255.255.255\n",
    );

    let snap_base = build_snapshot(&[
        ("r1", Platform::CiscoIos, base_r1),
        ("r2", Platform::CiscoIos, r2),
    ]);
    let snap_benign = build_snapshot(&[
        ("r1", Platform::CiscoIos, with_benign),
        ("r2", Platform::CiscoIos, r2),
    ]);
    let snap_critical = build_snapshot(&[
        ("r1", Platform::CiscoIos, with_critical),
        ("r2", Platform::CiscoIos, r2),
    ]);

    let dst = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("prefix");
    let start = StartLocation::node_vrf("r1", "default");
    assert_same_bdd(
        &snap_base,
        &snap_benign,
        &start,
        dst,
        "benign management residual invariance",
    );
    assert!(
        reachability_bdd_fingerprint(&snap_benign, &start, dst)
            .get(&FlowDisposition::Accepted)
            .copied()
            .unwrap_or(false)
    );

    assert_eq!(
        UnknownsLedger::for_snapshot(&snap_benign).verdict,
        EpistemicVerdict::Proven
    );
    assert_eq!(
        UnknownsLedger::for_snapshot(&snap_critical).verdict,
        EpistemicVerdict::Unverifiable
    );
}

fn assert_all_symbolic_witnesses_replay_identically(
    dp: &Dataplane,
    start: &StartLocation,
    witnesses: &BTreeMap<FlowDisposition, Flow>,
    label: &str,
) {
    assert!(
        !witnesses.is_empty(),
        "{label}: expected at least one symbolic witness"
    );
    let tracer = TracerouteEngine::new(dp);
    for (&expected_disp, &witness) in witnesses {
        let traces = tracer.trace(start, witness);
        assert!(
            !traces.is_empty(),
            "{label}: traceroute produced no traces for {expected_disp:?} witness {witness:?}"
        );
        assert!(
            traces.iter().any(|t| t.disposition == expected_disp),
            "{label}: symbolic witness {witness:?} had disposition {expected_disp:?}, but traceroute returned {:?}",
            traces.iter().map(|t| t.disposition).collect::<Vec<_>>()
        );
    }
}

fn answer_value_to_flow(val: &AnswerValue) -> Flow {
    let AnswerValue::Map(map) = val else {
        panic!("expected witness_flow to be AnswerValue::Map, got {val:?}");
    };
    let src_ip: IpAddr = map
        .get("src_ip")
        .and_then(AnswerValue::as_str)
        .expect("src_ip")
        .parse()
        .expect("valid src_ip");
    let dst_ip: IpAddr = map
        .get("dst_ip")
        .and_then(AnswerValue::as_str)
        .expect("dst_ip")
        .parse()
        .expect("valid dst_ip");
    let ip_protocol = u8::try_from(
        map.get("ip_protocol")
            .and_then(AnswerValue::as_u64)
            .expect("ip_protocol"),
    )
    .expect("u8 ip_protocol");
    let src_port = u16::try_from(
        map.get("src_port")
            .and_then(AnswerValue::as_u64)
            .expect("src_port"),
    )
    .expect("u16 src_port");
    let dst_port = u16::try_from(
        map.get("dst_port")
            .and_then(AnswerValue::as_u64)
            .expect("dst_port"),
    )
    .expect("u16 dst_port");
    let icmp_type = u8::try_from(
        map.get("icmp_type")
            .and_then(AnswerValue::as_u64)
            .expect("icmp_type"),
    )
    .expect("u8 icmp_type");
    let icmp_code = u8::try_from(
        map.get("icmp_code")
            .and_then(AnswerValue::as_u64)
            .expect("icmp_code"),
    )
    .expect("u8 icmp_code");
    let tcp_flags = TcpFlags::from_bits(
        u8::try_from(
            map.get("tcp_flags")
                .and_then(AnswerValue::as_u64)
                .expect("tcp_flags"),
        )
        .expect("u8 tcp_flags"),
    );
    Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags,
    }
}

#[test]
fn metamorphic_negated_zone_policy_symbolic_witnesses_replay_identically() {
    let mut fw1 = NeutralConfig::new();
    fw1.system.hostname = Some("fw1".to_string());
    let mut port1 = NeutralInterface::new("port1");
    port1
        .l3_mut()
        .ipv4_addresses
        .push("10.0.0.1/24".parse::<IrIpv4Prefix>().expect("cidr"));
    fw1.interfaces.insert("port1".to_string(), port1);

    let mut port2 = NeutralInterface::new("port2");
    port2
        .l3_mut()
        .ipv4_addresses
        .push("10.0.12.1/30".parse::<IrIpv4Prefix>().expect("cidr"));
    fw1.interfaces.insert("port2".to_string(), port2);

    fw1.security_mut().security_zones.insert(
        "TRUST".to_string(),
        SecurityZone::new("TRUST").with_interface("port1"),
    );
    fw1.security_mut().security_zones.insert(
        "UNTRUST".to_string(),
        SecurityZone::new("UNTRUST").with_interface("port2"),
    );

    // Permit traffic where:
    //   src NOT in 10.0.1.0/24
    //   dst NOT in 198.51.100.0/24
    //   service NOT HTTPS (tcp/443)
    fw1.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-negated", AclAction::Permit)
            .with_src_zone("TRUST")
            .with_dst_zone("UNTRUST")
            .with_src_prefix("10.0.1.0/24".parse().expect("src"))
            .with_negate_src_addresses(true)
            .with_dst_prefix("198.51.100.0/24".parse().expect("dst"))
            .with_negate_dst_addresses(true)
            .with_application("HTTPS")
            .with_negate_services(true),
    ));
    fw1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IrIpPrefix::V4("192.0.2.0/24".parse().expect("pfx")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    fw1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IrIpPrefix::V4("198.51.100.0/24".parse().expect("pfx")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut r_dst = NeutralConfig::new();
    r_dst.system.hostname = Some("r_dst".to_string());
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut()
        .ipv4_addresses
        .push("10.0.12.2/30".parse::<IrIpv4Prefix>().expect("cidr"));
    r_dst.interfaces.insert("eth0".to_string(), eth0);
    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/32".parse::<IrIpv4Prefix>().expect("cidr"));
    r_dst.interfaces.insert("Loopback0".to_string(), lo0);
    let mut lo1 = NeutralInterface::new("Loopback1");
    lo1.l3_mut()
        .ipv4_addresses
        .push("198.51.100.1/32".parse::<IrIpv4Prefix>().expect("cidr"));
    r_dst.interfaces.insert("Loopback1".to_string(), lo1);

    let snap = NetworkSnapshot::new()
        .with_device("fw1", NeutralDeviceConfig::from_model(fw1))
        .with_device("r_dst", NeutralDeviceConfig::from_model(r_dst));
    let dp = Dataplane::from_snapshot(&snap);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::interface("fw1", "port1");

    // 1. General traffic toward 192.0.2.1/32 splits across Accepted (non-negated) & DeniedOut
    //    (matching negated src 10.0.1.0/24 or negated service tcp/443).
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("ipv4");
    let dst_ok = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 32).expect("dst"),
    )
    .expect("dst");
    let base_ok = arena.and(ipv4, dst_ok).expect("and");
    let res_ok = sym
        .reachability(&mut arena, &start, base_ok)
        .expect("reachability ok");
    let w_ok = res_ok.witnesses(&arena);
    assert!(
        w_ok.contains_key(&FlowDisposition::Accepted),
        "non-negated traffic must have Accepted witness"
    );
    assert!(
        w_ok.contains_key(&FlowDisposition::DeniedOut),
        "negated src/service traffic must have DeniedOut witness"
    );
    assert_all_symbolic_witnesses_replay_identically(
        &dp,
        &start,
        &w_ok,
        "negated zone policy (general dst 192.0.2.1)",
    );

    // 2. Isolate negated src (10.0.1.0/24 -> 192.0.2.1, TCP/80): must be DeniedOut only.
    let src_neg = HeaderSpace::encode_src_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24).expect("src"),
    )
    .expect("src_neg");
    let tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let port80 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(80)).expect("p80");
    let q_src_neg = arena.and(base_ok, src_neg).expect("and");
    let q_src_neg = arena.and(q_src_neg, tcp).expect("and");
    let q_src_neg = arena.and(q_src_neg, port80).expect("and");
    let res_src_neg = sym
        .reachability(&mut arena, &start, q_src_neg)
        .expect("reachability src_neg");
    let w_src_neg = res_src_neg.witnesses(&arena);
    assert!(!w_src_neg.contains_key(&FlowDisposition::Accepted));
    assert!(w_src_neg.contains_key(&FlowDisposition::DeniedOut));
    assert_all_symbolic_witnesses_replay_identically(
        &dp,
        &start,
        &w_src_neg,
        "negated zone policy (negate_src_addresses)",
    );

    // 3. Isolate negated dst (10.0.2.0/24 -> 198.51.100.1, TCP/80): must be DeniedOut only.
    let src_ok = HeaderSpace::encode_src_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 2, 0), 24).expect("src"),
    )
    .expect("src_ok");
    let dst_neg = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).expect("dst"),
    )
    .expect("dst_neg");
    let q_dst_neg = arena.and(ipv4, src_ok).expect("and");
    let q_dst_neg = arena.and(q_dst_neg, dst_neg).expect("and");
    let q_dst_neg = arena.and(q_dst_neg, tcp).expect("and");
    let q_dst_neg = arena.and(q_dst_neg, port80).expect("and");
    let res_dst_neg = sym
        .reachability(&mut arena, &start, q_dst_neg)
        .expect("reachability dst_neg");
    let w_dst_neg = res_dst_neg.witnesses(&arena);
    assert!(!w_dst_neg.contains_key(&FlowDisposition::Accepted));
    assert!(w_dst_neg.contains_key(&FlowDisposition::DeniedOut));
    assert_all_symbolic_witnesses_replay_identically(
        &dp,
        &start,
        &w_dst_neg,
        "negated zone policy (negate_dst_addresses)",
    );

    // 4. Isolate negated service (10.0.2.0/24 -> 192.0.2.1, TCP/443 HTTPS): must be DeniedOut only.
    let port443 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(443)).expect("p443");
    let q_svc_neg = arena.and(base_ok, src_ok).expect("and");
    let q_svc_neg = arena.and(q_svc_neg, tcp).expect("and");
    let q_svc_neg = arena.and(q_svc_neg, port443).expect("and");
    let res_svc_neg = sym
        .reachability(&mut arena, &start, q_svc_neg)
        .expect("reachability svc_neg");
    let w_svc_neg = res_svc_neg.witnesses(&arena);
    assert!(!w_svc_neg.contains_key(&FlowDisposition::Accepted));
    assert!(w_svc_neg.contains_key(&FlowDisposition::DeniedOut));
    assert_all_symbolic_witnesses_replay_identically(
        &dp,
        &start,
        &w_svc_neg,
        "negated zone policy (negate_services)",
    );
}

#[test]
fn metamorphic_dual_stack_ipv6_and_nat66_symbolic_witnesses_replay_identically() {
    let mut gw = NeutralConfig::new();
    gw.system.hostname = Some("gw".to_string());
    let mut eth0 = NeutralInterface::new("eth0");
    eth0.l3_mut()
        .ipv4_addresses
        .push("10.0.0.1/24".parse::<IrIpv4Prefix>().expect("v4"));
    eth0.l3_mut()
        .ipv6_addresses
        .push("2001:db8:1::1/64".parse::<IrIpv6Prefix>().expect("v6"));
    gw.interfaces.insert("eth0".to_string(), eth0);

    let mut eth1 = NeutralInterface::new("eth1");
    eth1.l3_mut()
        .ipv4_addresses
        .push("10.0.12.1/30".parse::<IrIpv4Prefix>().expect("v4"));
    eth1.l3_mut()
        .ipv6_addresses
        .push("2001:db8:12::1/64".parse::<IrIpv6Prefix>().expect("v6"));
    eth1.security_mut().egress_ipv6_acl = Some("POST_NAT66_OUT".to_string());
    gw.interfaces.insert("eth1".to_string(), eth1);

    // Static dual-stack routes to srv.
    gw.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IrIpPrefix::V4("198.51.100.0/24".parse().expect("v4")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    gw.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IrIpPrefix::V6("2001:db8:200::/64".parse().expect("v6")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:12::2".parse::<Ipv6Addr>().expect("v6")),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    // DNAT66 on ingress eth0: 2001:db8:100::/64 -> 2001:db8:200::/64
    gw.security_mut().nat_rules.push(NatRule {
        name: "dnat66".to_string(),
        vrf: None,
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        interface: Some("eth0".to_string()),
        match_acl: None,
        match_prefix: Some(IrIpPrefix::V6("2001:db8:100::/64".parse().expect("v6"))),
        translated_prefix: Some(IrIpPrefix::V6("2001:db8:200::/64".parse().expect("v6"))),
        pool_name: None,
        overload: false,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        match_route_map: None,
        reversible: false,
    });
    // SNAT66 on egress eth1: 2001:db8:1::/64 -> 2001:db8:99::/64
    gw.security_mut().nat_rules.push(NatRule {
        name: "snat66".to_string(),
        vrf: None,
        direction: NatDirection::Source,
        kind: NatKind::Static,
        interface: Some("eth1".to_string()),
        match_acl: None,
        match_prefix: Some(IrIpPrefix::V6("2001:db8:1::/64".parse().expect("v6"))),
        translated_prefix: Some(IrIpPrefix::V6("2001:db8:99::/64".parse().expect("v6"))),
        pool_name: None,
        overload: false,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        match_route_map: None,
        reversible: false,
    });

    // Post-SNAT66 / post-DNAT66 egress IPv6 ACL: permit translated src+dst on TCP/443, deny all else.
    gw.security_mut().ipv6_acls.insert(
        "POST_NAT66_OUT".to_string(),
        Ipv6AccessList {
            name: "POST_NAT66_OUT".to_string(),
            lines: vec![
                Ipv6AclLine {
                    name: Some("ALLOW_NAT66_HTTPS".to_string()),
                    sequence: Some(10),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: Some("2001:db8:99::/64".parse().expect("v6")),
                    dst_prefix: Some("2001:db8:200::/64".parse().expect("v6")),
                    src_ports: Vec::new(),
                    dst_ports: vec![IrPortRange::single(443)],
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
                    name: Some("DENY_REST".to_string()),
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

    let mut srv = NeutralConfig::new();
    srv.system.hostname = Some("srv".to_string());
    let mut srv_eth0 = NeutralInterface::new("eth0");
    srv_eth0
        .l3_mut()
        .ipv4_addresses
        .push("10.0.12.2/30".parse::<IrIpv4Prefix>().expect("v4"));
    srv_eth0
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:12::2/64".parse::<IrIpv6Prefix>().expect("v6"));
    srv.interfaces.insert("eth0".to_string(), srv_eth0);
    let mut srv_lo0 = NeutralInterface::new("Loopback0");
    srv_lo0
        .l3_mut()
        .ipv4_addresses
        .push("198.51.100.1/32".parse::<IrIpv4Prefix>().expect("v4"));
    srv_lo0
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:200::1/128".parse::<IrIpv6Prefix>().expect("v6"));
    srv.interfaces.insert("Loopback0".to_string(), srv_lo0);

    let snap = NetworkSnapshot::new()
        .with_device("gw", NeutralDeviceConfig::from_model(gw))
        .with_device("srv", NeutralDeviceConfig::from_model(srv));
    let dp = Dataplane::from_snapshot(&snap);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::interface("gw", "eth0");

    // 1. Dual-stack IPv4 leg toward srv Loopback0 (198.51.100.1/32)
    let mut arena = BddArena::new();
    let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    let dst_v4 = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32).expect("pfx"),
    )
    .expect("dst_v4");
    let q_v4 = arena.and(ipv4, dst_v4).expect("and");
    let res_v4 = sym
        .reachability(&mut arena, &start, q_v4)
        .expect("v4 reach");
    let w_v4 = res_v4.witnesses(&arena);
    assert!(w_v4.contains_key(&FlowDisposition::Accepted));
    assert_all_symbolic_witnesses_replay_identically(
        &dp,
        &start,
        &w_v4,
        "dual-stack IPv4 forwarding",
    );

    // 2. IPv6 + DNAT66 + SNAT66 leg targeting pre-NAT66 VIP 2001:db8:100::1/128
    let ipv6 = HeaderSpace::encode_ipv6_only(&mut arena).expect("v6");
    let src_v6 = HeaderSpace::encode_src_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("2001:db8:1::".parse().expect("v6"), 64).expect("src_v6"),
    )
    .expect("src_v6");
    let dst_vip = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        Ipv6Prefix::new("2001:db8:100::1".parse().expect("v6"), 128).expect("dst_vip"),
    )
    .expect("dst_vip");
    let q_v6 = arena.and(ipv6, src_v6).expect("and");
    let q_v6 = arena.and(q_v6, dst_vip).expect("and");
    let res_v6 = sym
        .reachability(&mut arena, &start, q_v6)
        .expect("v6 reach");
    let w_v6 = res_v6.witnesses(&arena);
    assert!(
        w_v6.contains_key(&FlowDisposition::Accepted),
        "NAT66 HTTPS traffic must produce an Accepted witness"
    );
    assert!(
        w_v6.contains_key(&FlowDisposition::DeniedOut),
        "NAT66 non-HTTPS traffic must produce a DeniedOut witness"
    );
    assert_all_symbolic_witnesses_replay_identically(
        &dp,
        &start,
        &w_v6,
        "dual-stack IPv6 + NAT66 forwarding",
    );
}

#[test]
fn metamorphic_junos_lo0_protect_re_symbolic_and_filter_witnesses_replay_identically() {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some("r1".to_string());
    let mut ge0 = NeutralInterface::new("ge-0/0/0.0");
    ge0.l3_mut()
        .ipv4_addresses
        .push("10.0.0.1/30".parse::<IrIpv4Prefix>().expect("cidr"));
    model.interfaces.insert("ge-0/0/0.0".to_string(), ge0);

    let mut lo0 = NeutralInterface::new("lo0.0");
    lo0.l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/32".parse::<IrIpv4Prefix>().expect("cidr"));
    lo0.security_mut().ingress_ipv4_acl = Some("PROTECT_RE".to_string());
    model.interfaces.insert("lo0.0".to_string(), lo0);

    model.security_mut().ipv4_acls.insert(
        "PROTECT_RE".to_string(),
        IpAccessList {
            name: "PROTECT_RE".to_string(),
            lines: vec![
                AclLine {
                    name: Some("ALLOW_SSH".to_string()),
                    sequence: Some(10),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: vec![IrPortRange::single(22)],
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
                AclLine {
                    name: Some("DENY_ALL".to_string()),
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

    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(model));
    let dp = Dataplane::from_snapshot(&snap);
    let sym = SymbolicReachabilityEngine::new(&dp);
    let start = StartLocation::interface("r1", "ge-0/0/0.0");

    // 1. SymbolicReachabilityEngine -> TracerouteEngine cross-check for BOTH local IPs
    //    (ge-0/0/0.0 IP 10.0.0.1 and lo0.0 IP 192.0.2.1).
    for (target_ip, label) in [
        (
            Ipv4Addr::new(10, 0, 0, 1),
            "Junos lo0 protect-RE (ge-0/0/0.0 local IP)",
        ),
        (
            Ipv4Addr::new(192, 0, 2, 1),
            "Junos lo0 protect-RE (lo0.0 local IP)",
        ),
    ] {
        let mut arena = BddArena::new();
        let ipv4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("ipv4");
        let dst = HeaderSpace::encode_dst_ipv4_prefix(
            &mut arena,
            Ipv4Prefix::new(target_ip, 32).expect("dst"),
        )
        .expect("dst");
        let constraint = arena.and(ipv4, dst).expect("and");
        let res = sym
            .reachability(&mut arena, &start, constraint)
            .expect("symbolic reachability");
        let witnesses = res.witnesses(&arena);
        assert!(
            witnesses.contains_key(&FlowDisposition::Accepted),
            "{label}: SSH traffic must produce an Accepted witness"
        );
        assert!(
            witnesses.contains_key(&FlowDisposition::DeniedIn),
            "{label}: non-SSH traffic must produce a DeniedIn witness via lo0.0 PROTECT_RE"
        );
        assert_all_symbolic_witnesses_replay_identically(&dp, &start, &witnesses, label);
    }

    // 2. SearchFiltersQuestion -> TestFiltersQuestion + TracerouteEngine cross-check on PROTECT_RE.
    let tracer = TracerouteEngine::new(&dp);
    for (action, expected_action_str, expected_disp) in [
        (AclAction::Permit, "permit", FlowDisposition::Accepted),
        (AclAction::Deny, "deny", FlowDisposition::DeniedIn),
    ] {
        let sf = SearchFiltersQuestion::new(action)
            .with_nodes(vec!["r1".to_string()])
            .with_filters(vec!["PROTECT_RE".to_string()])
            .with_headers(
                HeaderConstraint::ipv4()
                    .with_dst_ipv4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 32).expect("dst")),
            )
            .execute(&snap)
            .expect("search_filters");
        assert_eq!(sf.rows().len(), 1, "expected 1 witness row for {action:?}");
        let witness = answer_value_to_flow(
            sf.rows()[0]
                .get("witness_flow")
                .expect("witness_flow column"),
        );

        let tf = TestFiltersQuestion::new(witness)
            .with_nodes(vec!["r1".to_string()])
            .with_filters(vec!["PROTECT_RE".to_string()])
            .execute(&snap);
        assert_eq!(tf.rows().len(), 1);
        assert_eq!(
            tf.rows()[0].get("action").and_then(AnswerValue::as_str),
            Some(expected_action_str),
            "TestFiltersQuestion must match SearchFiltersQuestion witness for {action:?}"
        );

        let traces = tracer.trace(&start, witness);
        assert_eq!(traces.len(), 1);
        assert_eq!(
            traces[0].disposition, expected_disp,
            "TracerouteEngine must match lo0.0 PROTECT_RE verdict for {action:?} witness"
        );
    }
}
