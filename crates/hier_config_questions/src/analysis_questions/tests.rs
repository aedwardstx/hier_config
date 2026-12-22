use super::detect_loops::prune_loop_free_ipv4_intervals;
use super::multipath::{is_policy_free_transit_hop, v4_prefix_has_uncovered_ecmp};
use super::*;
use crate::test_support::{add_v4_iface, deny_all_acl, push_static_discard, push_static_iface_ip};
use hier_config_ir::NeutralDeviceConfig;

fn suspect_contains_ip(prefixes: &[HsIpv4Prefix], ip: Ipv4Addr) -> bool {
    prefixes.iter().any(|p| {
        let mask = if p.prefix_len() == 0 {
            0
        } else {
            !0u32 << (32 - p.prefix_len())
        };
        (ip.to_bits() & mask) == (p.addr().to_bits() & mask)
    })
}

#[test]
fn detect_loops_shared_leaf_spine_default_route_accept_override_and_loop() {
    let mut snap = NetworkSnapshot::new();
    let mut spine = NeutralConfig::new();
    for i in 1u8..=4 {
        add_v4_iface(&mut spine, &format!("eth{i}"), &format!("10.100.{i}.1/30"));
    }
    push_static_iface_ip(&mut spine, "10.254.0.0/24", "eth1", "10.100.1.2");
    push_static_discard(&mut spine, "172.16.0.0/16");
    snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

    for i in 1u8..=4 {
        let mut leaf = NeutralConfig::new();
        add_v4_iface(&mut leaf, "eth0", &format!("10.100.{i}.2/30"));
        add_v4_iface(&mut leaf, "Loopback0", &format!("10.254.0.{i}/32"));
        push_static_iface_ip(&mut leaf, "0.0.0.0/0", "eth0", &format!("10.100.{i}.1"));
        push_static_iface_ip(&mut leaf, "172.16.0.0/16", "eth0", &format!("10.100.{i}.1"));
        snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
    }

    let dp = Dataplane::from_snapshot(&snap);
    let leaf1_fib = dp.vrf_fib("leaf-1", DEFAULT_VRF).expect("leaf-1 fib");
    for i in 2u8..=4 {
        let fib = dp
            .vrf_fib(&format!("leaf-{i}"), DEFAULT_VRF)
            .expect("leaf fib");
        assert!(Arc::ptr_eq(leaf1_fib.relative_fib(), fib.relative_fib()));
    }

    let plan = prune_loop_free_ipv4_intervals(&dp, MAX_TRACEROUTE_HOPS).expect("prune plan");
    assert_eq!(plan.suspect_v6_prefixes.len(), 0);
    assert!(
        !suspect_contains_ip(&plan.suspect_v4_prefixes, Ipv4Addr::new(10, 254, 0, 1)),
        "leaf-1 local /32 Accept must override shared /0 and avoid false loop"
    );
    assert!(
        suspect_contains_ip(&plan.suspect_v4_prefixes, Ipv4Addr::new(10, 254, 0, 99)),
        "10.254.0.99 must be detected as a loop"
    );
    assert!(!suspect_contains_ip(
        &plan.suspect_v4_prefixes,
        Ipv4Addr::new(172, 16, 1, 1)
    ));

    let table = DetectLoopsQuestion::new()
        .with_start_location(StartLocation::node_vrf("spine", DEFAULT_VRF))
        .execute(&dp)
        .expect("detect loops");
    assert_eq!(table.len(), 1);
}

#[test]
fn detect_loops_deliver_to_subnet_peer_hop_and_loop_free_fabric() {
    let mut snap = NetworkSnapshot::new();
    let mut spine = NeutralConfig::new();
    for i in 1u8..=3 {
        let iface = format!("eth{i}");
        add_v4_iface(&mut spine, &iface, &format!("10.10.{i}.1/30"));
        push_static_iface_ip(
            &mut spine,
            &format!("10.200.{i}.0/24"),
            &iface,
            &format!("10.10.{i}.2"),
        );
    }
    snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

    for i in 1u8..=3 {
        let mut leaf = NeutralConfig::new();
        add_v4_iface(&mut leaf, "eth0", &format!("10.10.{i}.2/30"));
        add_v4_iface(&mut leaf, "eth1", &format!("10.200.{i}.1/24"));
        push_static_iface_ip(&mut leaf, "0.0.0.0/0", "eth0", &format!("10.10.{i}.1"));
        snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
    }

    let dp = Dataplane::from_snapshot(&snap);
    let plan = prune_loop_free_ipv4_intervals(&dp, MAX_TRACEROUTE_HOPS).expect("prune plan");
    assert_eq!(plan.suspect_v4_prefixes, Vec::<HsIpv4Prefix>::new());
    assert_eq!(plan.suspect_v6_prefixes.len(), 0);
    assert!(
        DetectLoopsQuestion::new()
            .execute(&dp)
            .expect("detect loops")
            .is_empty()
    );

    let tight_plan = prune_loop_free_ipv4_intervals(&dp, 2).expect("tight prune plan");
    assert!(
        suspect_contains_ip(&tight_plan.suspect_v4_prefixes, Ipv4Addr::new(10, 10, 1, 2)),
        "DeliverToSubnet peer hop must contribute to hop-depth check"
    );
    assert!(
        !suspect_contains_ip(&tight_plan.suspect_v4_prefixes, Ipv4Addr::new(10, 10, 1, 3)),
        "non-peer address in connected subnet must not trigger peer hop"
    );
}

#[test]
fn detect_loops_parallel_bounded_wave_path_matches_exact_loop_prefix() {
    let mut snap = NetworkSnapshot::new();
    let mut spine = NeutralConfig::new();
    add_v4_iface(&mut spine, "eth1", "10.0.1.1/30");
    add_v4_iface(&mut spine, "eth2", "10.0.2.1/30");
    push_static_iface_ip(&mut spine, "198.18.0.0/24", "eth1", "10.0.1.2");
    snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

    for i in 1u8..=2 {
        let mut leaf = NeutralConfig::new();
        add_v4_iface(&mut leaf, "eth0", &format!("10.0.{i}.2/30"));
        let gw = format!("10.0.{i}.1");
        for idx in 0u16..4_200 {
            let b1 = 198u8 + u8::try_from(idx / 256).expect("fits u8") % 2;
            let b2 = 18u8 + u8::try_from((idx / 256) / 2).expect("fits u8");
            let b3 = u8::try_from(idx % 256).expect("fits u8");
            push_static_iface_ip(&mut leaf, &format!("{b1}.{b2}.{b3}.0/24"), "eth0", &gw);
        }
        snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
    }

    let dp = Dataplane::from_snapshot(&snap);
    let plan = prune_loop_free_ipv4_intervals(&dp, MAX_TRACEROUTE_HOPS).expect("prune plan");
    assert_eq!(
        plan.suspect_v4_prefixes,
        vec![HsIpv4Prefix::new(Ipv4Addr::new(198, 18, 0, 0), 24).expect("v4")]
    );
}

#[test]
fn multipath_consistency_fast_skips_non_ecmp() {
    let mut r1 = NeutralConfig::new();
    add_v4_iface(&mut r1, "eth0", "10.0.0.1/30");
    push_static_iface_ip(&mut r1, "10.99.0.0/24", "eth0", "10.0.0.2");
    let mut r2 = NeutralConfig::new();
    add_v4_iface(&mut r2, "eth0", "10.0.0.2/30");
    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2)),
    );
    assert!(!dp.vrf_fib("r1", DEFAULT_VRF).expect("r1 fib").has_ecmp());
    assert!(
        MultipathConsistencyQuestion::new()
            .execute(&dp)
            .expect("multipath clean")
            .is_empty()
    );
}

#[test]
fn multipath_consistency_detects_asymmetric_ecmp() {
    let mut src = NeutralConfig::new();
    add_v4_iface(&mut src, "eth1", "10.1.0.1/30");
    add_v4_iface(&mut src, "eth2", "10.2.0.1/30");
    push_static_iface_ip(&mut src, "10.99.0.0/24", "eth1", "10.1.0.2");
    push_static_iface_ip(&mut src, "10.99.0.0/24", "eth2", "10.2.0.2");

    let mut p1 = NeutralConfig::new();
    add_v4_iface(&mut p1, "eth0", "10.1.0.2/30");
    add_v4_iface(&mut p1, "Loopback0", "10.99.0.1/32");

    let mut p2 = NeutralConfig::new();
    add_v4_iface(&mut p2, "eth0", "10.2.0.2/30")
        .security_mut()
        .ingress_ipv4_acl = Some("BLOCK".to_string());
    add_v4_iface(&mut p2, "Loopback0", "10.99.0.1/32");
    p2.security_mut()
        .ipv4_acls
        .insert("BLOCK".to_string(), deny_all_acl("BLOCK"));

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("src", NeutralDeviceConfig::from_model(src))
            .with_device("p1", NeutralDeviceConfig::from_model(p1))
            .with_device("p2", NeutralDeviceConfig::from_model(p2)),
    );
    assert!(dp.vrf_fib("src", DEFAULT_VRF).expect("src fib").has_ecmp());
    let table = MultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("src", DEFAULT_VRF))
        .execute(&dp)
        .expect("multipath asym");
    assert_eq!(table.len(), 1);
}

#[test]
fn bidirectional_reachability_refines_witnesses_for_positive_and_negative_return_paths() {
    use hier_config_ir::{AclAction, AclLine, IpAccessList, IpProtocol, PortRange};

    let mut client = NeutralConfig::new();
    add_v4_iface(&mut client, "eth0", "10.10.0.1/30")
        .security_mut()
        .ingress_ipv4_acl = Some("ALLOW_TCP_RETURN_ONLY".to_string());
    // Stateless ingress ACL on client: permits TCP (e.g. from port 443), blocks UDP/ICMP return!
    client.security_mut().ipv4_acls.insert(
        "ALLOW_TCP_RETURN_ONLY".to_string(),
        IpAccessList {
            name: "ALLOW_TCP_RETURN_ONLY".to_string(),
            lines: vec![
                AclLine {
                    sequence: Some(10),
                    protocol: IpProtocol::Tcp,
                    src_ports: vec![PortRange::single(443)],
                    ..AclLine::new(AclAction::Permit)
                },
                AclLine {
                    sequence: Some(20),
                    protocol: IpProtocol::Any,
                    ..AclLine::new(AclAction::Deny)
                },
            ],
        },
    );

    let mut server = NeutralConfig::new();
    add_v4_iface(&mut server, "eth0", "10.10.0.2/30");

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("client", NeutralDeviceConfig::from_model(client))
            .with_device("server", NeutralDeviceConfig::from_model(server)),
    );

    let dst_pfx =
        hier_config_symbolic::Ipv4Prefix::new("10.10.0.2".parse().unwrap(), 32).expect("pfx");
    let src_pfx =
        hier_config_symbolic::Ipv4Prefix::new("10.10.0.1".parse().unwrap(), 32).expect("pfx");
    let headers = HeaderConstraint::ipv4()
        .with_src_ipv4(src_pfx)
        .with_dst_ipv4(dst_pfx);

    // Positive bidirectional check: finds TCP dst_port=443 even if arbitrary first witness is non-TCP/non-443!
    let pos = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(headers.clone())
        .with_require_return_success(true)
        .execute(&dp)
        .expect("positive bidir");
    assert!(
        !pos.is_empty(),
        "expected positive bidirectional flow to be found"
    );
    assert!(hier_config_questions_core::assert_bidirectional_success(&pos, true).is_passed());

    // Negative bidirectional check: finds a forward-accepted flow whose return is blocked!
    let neg = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(headers)
        .with_require_return_success(false)
        .execute(&dp)
        .expect("negative bidir");
    assert!(
        !neg.is_empty(),
        "expected asymmetric return-blocked flow to be found"
    );
    assert!(hier_config_questions_core::assert_bidirectional_success(&neg, false).is_passed());
}

#[test]
fn detect_loops_finds_gre_tunnel_overlay_loop() {
    use hier_config_ir::{
        NeutralDeviceConfig, NeutralInterface, StaticRoute, TunnelConfig, TunnelMode,
    };

    let make_router = |underlay_cidr: &str,
                       tun_cidr: &str,
                       tun_src: &str,
                       tun_dst: &str,
                       peer_underlay: &str,
                       peer_tun_ip: &str| {
        let mut cfg = NeutralConfig::new();
        let mut eth = NeutralInterface::new("GigabitEthernet0/0");
        eth.l3_mut()
            .ipv4_addresses
            .push(underlay_cidr.parse().expect("underlay cidr"));
        cfg.interfaces.insert("GigabitEthernet0/0".to_string(), eth);

        let mut tun = NeutralInterface::new("Tunnel0");
        tun.l3_mut()
            .ipv4_addresses
            .push(tun_cidr.parse().expect("tun cidr"));
        tun.tunnel = Some(Box::new(TunnelConfig {
            mode: Some(TunnelMode::GreIp),
            source_ip: Some(tun_src.parse().expect("src ip")),
            destination_ip: Some(tun_dst.parse().expect("dst ip")),
            ..Default::default()
        }));
        cfg.interfaces.insert("Tunnel0".to_string(), tun);

        // Underlay reachability to remote tunnel endpoint.
        cfg.routing_mut().static_routes.push(StaticRoute::new(
            format!("{tun_dst}/32").parse().expect("underlay route"),
            StaticRouteNextHop::Ip {
                address: peer_underlay.parse().expect("peer underlay"),
            },
        ));
        // Overlay loop over Tunnel0 for 198.51.100.0/24.
        cfg.routing_mut().static_routes.push(StaticRoute::new(
            "198.51.100.0/24".parse().expect("overlay pfx"),
            StaticRouteNextHop::Ip {
                address: peer_tun_ip.parse().expect("peer tun ip"),
            },
        ));
        NeutralDeviceConfig::from_model(cfg)
    };

    let r1 = make_router(
        "10.0.0.1/30",
        "172.16.0.1/30",
        "10.0.0.1",
        "10.0.0.2",
        "10.0.0.2",
        "172.16.0.2",
    );
    let r2 = make_router(
        "10.0.0.2/30",
        "172.16.0.2/30",
        "10.0.0.2",
        "10.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
    );
    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let loops = DetectLoopsQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .execute(&dp)
        .expect("detect loops");
    assert!(
        !loops.is_empty(),
        "GRE tunnel overlay loop must be detected and not falsely pruned"
    );
}

#[test]
fn multipath_consistency_detects_slash16_ecmp_when_slash24_covers_base_address() {
    use hier_config_ir::{NeutralDeviceConfig, NeutralInterface, StaticRoute};

    let mut r1 = NeutralConfig::new();
    for (name, cidr) in [
        ("eth0", "10.0.1.1/30"),
        ("eth1", "10.0.2.1/30"),
        ("eth2", "10.50.0.1/24"),
    ] {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(cidr.parse().expect("cidr"));
        r1.interfaces.insert(name.to_string(), iface);
    }
    // ECMP /16 via r2 (succeeds) and r3 (blackholes), while 10.50.0.0/24 is locally connected!
    for nh in ["10.0.1.2", "10.0.2.2"] {
        r1.routing_mut().static_routes.push(StaticRoute::new(
            "10.50.0.0/16".parse().expect("slash16"),
            StaticRouteNextHop::Ip {
                address: nh.parse().expect("nh"),
            },
        ));
    }

    let mut r2 = NeutralConfig::new();
    for (name, cidr) in [("eth0", "10.0.1.2/30"), ("eth1", "10.50.1.1/24")] {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(cidr.parse().expect("cidr"));
        r2.interfaces.insert(name.to_string(), iface);
    }

    let mut r3 = NeutralConfig::new();
    let mut r3_e0 = NeutralInterface::new("eth0");
    r3_e0
        .l3_mut()
        .ipv4_addresses
        .push("10.0.2.2/30".parse().expect("cidr"));
    r3.interfaces.insert("eth0".to_string(), r3_e0);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3));
    let dp = Dataplane::from_snapshot(&snap);

    let fib = dp.vrf_fib("r1", DEFAULT_VRF).expect("r1 fib");
    assert!(
        v4_prefix_has_uncovered_ecmp(fib, "10.50.0.0/16".parse().expect("pfx")),
        "10.50.0.0/16 still has uncovered ECMP sub-intervals despite 10.50.0.0/24 covering base addr"
    );

    let mp = MultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .execute(&dp)
        .expect("multipath");
    assert!(
        !mp.is_empty(),
        "ECMP inconsistency on 10.50.1.0/24 must be detected"
    );
}

#[test]
fn is_policy_free_transit_hop_rejects_mtu_asymmetry_and_lo0_copp() {
    use hier_config_ir::{NeutralDeviceConfig, NeutralInterface};

    let make_pair = |mtu1: Option<u32>, mtu2: Option<u32>, lo0_acl: Option<&str>| {
        let mut r1 = NeutralConfig::new();
        let mut e1 = NeutralInterface::new("eth0");
        e1.l3_mut()
            .ipv4_addresses
            .push("10.0.0.1/30".parse().expect("cidr"));
        e1.mtu = mtu1;
        r1.interfaces.insert("eth0".to_string(), e1);

        let mut r2 = NeutralConfig::new();
        let mut e2 = NeutralInterface::new("eth0");
        e2.l3_mut()
            .ipv4_addresses
            .push("10.0.0.2/30".parse().expect("cidr"));
        e2.mtu = mtu2;
        r2.interfaces.insert("eth0".to_string(), e2);
        if let Some(acl) = lo0_acl {
            let lo0 = NeutralInterface::new("lo0.0").with_ingress_ipv4_acl(acl);
            r2.interfaces.insert("lo0.0".to_string(), lo0);
        }
        Dataplane::from_snapshot(
            &NetworkSnapshot::new()
                .with_device("r1", NeutralDeviceConfig::from_model(r1))
                .with_device("r2", NeutralDeviceConfig::from_model(r2)),
        )
    };

    let clean = make_pair(Some(1500), Some(1500), None);
    assert!(is_policy_free_transit_hop(
        &clean, "r1", "eth0", "r2", "eth0"
    ));

    let asym_mtu = make_pair(Some(9000), Some(1500), None);
    assert!(!is_policy_free_transit_hop(
        &asym_mtu, "r1", "eth0", "r2", "eth0"
    ));

    let with_lo0 = make_pair(Some(1500), Some(1500), Some("PROTECT_RE"));
    assert!(!is_policy_free_transit_hop(
        &with_lo0, "r1", "eth0", "r2", "eth0"
    ));
}

#[test]
fn compare_filters_and_find_matching_lines_support_ipv6_fqdn_and_zone_policies() {
    use hier_config_ir::{NetworkObjectGroup, NeutralDeviceConfig, ZonePolicyRule};

    let mut cur_cfg = NeutralConfig::new();
    {
        let sec = cur_cfg.security_mut();
        sec.network_object_groups.insert(
            "V6_API".to_string(),
            Arc::new(NetworkObjectGroup {
                name: "V6_API".to_string(),
                fqdns: vec!["v6api.example.com".to_string()],
                ..Default::default()
            }),
        );
        let mut l6 = Ipv6AclLine::new(AclAction::Permit);
        l6.dst_object_group = Some("V6_API".to_string());
        sec.ipv6_acls.insert(
            "V6_IN".to_string(),
            Ipv6AccessList {
                name: "V6_IN".to_string(),
                lines: vec![l6],
            },
        );
        sec.zone_policies.push(Arc::new(
            ZonePolicyRule::new("ALLOW_WEB", AclAction::Permit)
                .with_src_zone("trust")
                .with_dst_zone("untrust"),
        ));
    }

    let mut ref_cfg = NeutralConfig::new();
    {
        let sec = ref_cfg.security_mut();
        sec.ipv6_acls.insert(
            "V6_IN".to_string(),
            Ipv6AccessList {
                name: "V6_IN".to_string(),
                lines: vec![Ipv6AclLine::new(AclAction::Deny)],
            },
        );
        sec.zone_policies.push(Arc::new(
            ZonePolicyRule::new("DENY_ALL", AclAction::Deny)
                .with_src_zone("trust")
                .with_dst_zone("untrust"),
        ));
    }

    let v6_addr: std::net::Ipv6Addr = "2001:db8::42".parse().expect("v6");
    let cur_snap = NetworkSnapshot::new()
        .with_device("fw1", NeutralDeviceConfig::from_model(cur_cfg))
        .with_fqdn_resolution(
            "v6api.example.com",
            vec![IrIpPrefix::V6(
                hier_config_ir::Ipv6Prefix::new(v6_addr, 128).expect("v6 pfx"),
            )],
        );
    let ref_snap =
        NetworkSnapshot::new().with_device("fw1", NeutralDeviceConfig::from_model(ref_cfg));

    let diff = CompareFiltersQuestion::new()
        .execute_differential(&cur_snap, &ref_snap)
        .expect("compare filters");
    let filter_names: Vec<&str> = diff
        .rows()
        .iter()
        .filter_map(|r| r.get("Filter_Name").and_then(AnswerValue::as_str))
        .collect();
    assert!(
        filter_names.contains(&"V6_IN"),
        "CompareFiltersQuestion must detect IPv6 ACL diff: {filter_names:?}"
    );
    assert!(
        filter_names.contains(&"trust->untrust"),
        "CompareFiltersQuestion must detect zone_policies diff: {filter_names:?}"
    );

    let matched = FindMatchingFilterLinesQuestion::new()
        .with_headers(
            HeaderConstraint::ipv6().with_dst_ipv6(HsIpv6Prefix::new(v6_addr, 128).expect("hs v6")),
        )
        .execute(&cur_snap)
        .expect("find matching filter lines");
    assert_eq!(
        matched.len(),
        1,
        "FindMatchingFilterLinesQuestion must hydrate IPv6 FQDN object groups"
    );
}
