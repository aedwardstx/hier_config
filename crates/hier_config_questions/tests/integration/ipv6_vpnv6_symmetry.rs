//! End-to-end IPv4/IPv6 and VPNv4/VPNv6 feature symmetry tests covering:
//! - IPv6 ACL object-groups (`NetworkObjectGroup.ipv6_prefixes`, `Ipv6AclLine.*_object_group`),
//! - Fast bounding-box `ipv6_filter_line_reachability` & direct-witness `SearchFiltersQuestion`,
//! - IPv6 PBR (`eval_concrete_pbr` and `partition_symbolic_pbr`),
//! - IPv6 symbolic NAT66 (`symbolic_rewrite_ipv6` and `symbolic_preimage_ipv6`),
//! - IPv6 route-policy ACL matching (`evaluate_route_policy_with_all_acls`) + VRF leak,
//! - VPNv6 EVPN Type-5 export via `BgpIpv6UnicastConfig`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_dataplane::{
    BddArena, Dataplane, Flow, HeaderSpace, Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange,
    ResolvedPbrAction, TcpFlags, eval_concrete_pbr, partition_symbolic_pbr, symbolic_preimage_ipv6,
    symbolic_rewrite_ipv6,
};
use hier_config_ir::{
    AclAction, BgpIpv6UnicastConfig, BgpProcess, IpPrefix, IpProtocol, Ipv6AccessList, Ipv6AclLine,
    Ipv6Prefix, NatDirection, NetworkObjectGroup, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVrf, PbrEntry, PbrPolicy, PortRange, RoutePolicy, RoutePolicyAction,
    RoutePolicyContext, RoutePolicyStatement, ServiceObjectEntry, ServiceObjectGroup,
    VxlanVniConfig, evaluate_route_policy_with_all_acls,
};
use hier_config_questions::{
    EpistemicVerdict, FilterLineReachabilityQuestion, HeaderConstraint, RoutesQuestion,
    SearchFiltersQuestion, TestFiltersQuestion, UnknownsLedger,
};
use hier_config_topology::NetworkSnapshot;

fn v6_line(
    action: AclAction,
    protocol: IpProtocol,
    src_prefix: Option<&str>,
    dst_prefix: Option<&str>,
    dst_port: Option<u16>,
) -> Ipv6AclLine {
    Ipv6AclLine {
        name: None,
        sequence: None,
        action,
        protocol,
        src_prefix: src_prefix.map(|s| s.parse().expect("valid v6 prefix")),
        dst_prefix: dst_prefix.map(|s| s.parse().expect("valid v6 prefix")),
        src_ports: Vec::new(),
        dst_ports: dst_port.into_iter().map(PortRange::single).collect(),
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
    }
}

#[test]
fn ipv6_acl_object_groups_shadowing_search_and_unknowns_symmetry() {
    let mut cfg = NeutralConfig::new();
    cfg.security_mut().network_object_groups.insert(
        "CORP_V6".to_string(),
        Arc::new(
            NetworkObjectGroup::new("CORP_V6")
                .with_ipv6_prefix("2001:db8:10::/48".parse().expect("v6")),
        ),
    );
    cfg.security_mut().network_object_groups.insert(
        "FQDN_V6".to_string(),
        Arc::new(NetworkObjectGroup::new("FQDN_V6").with_fqdn("api6.example.com")),
    );
    cfg.security_mut().service_object_groups.insert(
        "HTTPS_SVC".to_string(),
        Arc::new(ServiceObjectGroup {
            name: "HTTPS_SVC".to_string(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(443)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: Vec::new(),
        }),
    );

    let mut line0 = v6_line(AclAction::Permit, IpProtocol::Any, None, None, None);
    line0.src_object_group = Some("CORP_V6".to_string());
    line0.service_object_group = Some("HTTPS_SVC".to_string());

    // Shadowed by line0 (2001:db8:10:1::/64 is inside 2001:db8:10::/48 on tcp/443)
    let line1 = v6_line(
        AclAction::Deny,
        IpProtocol::Tcp,
        Some("2001:db8:10:1::/64"),
        None,
        Some(443),
    );

    // References FQDN_V6 object-group
    let mut line2 = v6_line(AclAction::Permit, IpProtocol::Tcp, None, None, Some(8443));
    line2.dst_object_group = Some("FQDN_V6".to_string());

    let line3 = v6_line(AclAction::Deny, IpProtocol::Any, None, None, None);

    cfg.security_mut().ipv6_acls.insert(
        "EDGE_V6_IN".to_string(),
        Ipv6AccessList {
            name: "EDGE_V6_IN".to_string(),
            lines: vec![line0, line1, line2, line3],
        },
    );

    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(cfg));

    // 1. UnknownsLedger flags unresolved FQDN referenced by IPv6 ACL
    let ledger = UnknownsLedger::for_snapshot(&snap);
    assert_eq!(ledger.verdict, EpistemicVerdict::Conditional);
    assert!(
        ledger
            .entries
            .iter()
            .any(|e| e.lineage == vec!["unresolved_fqdn", "FQDN_V6", "api6.example.com"])
    );

    // 2. TestFiltersQuestion expands IPv6 object-groups
    let flow = Flow {
        src_ip: IpAddr::V6("2001:db8:10:1::5".parse().expect("v6")),
        dst_ip: IpAddr::V6("2001:db8:20::1".parse().expect("v6")),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let tf = TestFiltersQuestion::new(flow).execute(&snap);
    assert_eq!(tf.len(), 1);
    assert_eq!(
        tf.row_at(0)
            .and_then(|r| r.get("action").and_then(|v| v.as_str().map(str::to_owned)))
            .as_deref(),
        Some("permit")
    );

    // 3. FilterLineReachabilityQuestion detects shadowed IPv6 line 1 blocked by line 0
    let flr = FilterLineReachabilityQuestion::new()
        .execute(&snap)
        .expect("flr");
    assert_eq!(flr.len(), 1, "expected exactly line 1 shadowed: {flr:?}");

    // 4. SearchFiltersQuestion finds IPv6 permit witness via O(1) direct fast-path
    let sf = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(
            HeaderConstraint::ipv6()
                .with_src_ipv6(
                    HsIpv6Prefix::new("2001:db8:10::".parse().expect("v6"), 48).expect("pfx"),
                )
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&snap)
        .expect("searchFilters v6");
    assert_eq!(sf.len(), 1);
}

#[test]
fn ipv6_pbr_concrete_and_symbolic_and_nat66_symbolic_symmetry() {
    // 1. Symbolic NAT66 forward rewrite & exact preimage
    let mut arena = BddArena::new();
    let v6_only = HeaderSpace::encode_ipv6_only(&mut arena).expect("v6");
    let src_in = HeaderSpace::encode_src_ipv6_prefix(
        &mut arena,
        HsIpv6Prefix::new("2001:db8:1::".parse().expect("v6"), 64).expect("pfx"),
    )
    .expect("src");
    let matched = arena.and(v6_only, src_in).expect("and");
    let target: Ipv6Prefix = "2001:db8:2::/64".parse().expect("v6");

    let transformed =
        symbolic_rewrite_ipv6(&mut arena, matched, NatDirection::Source, target, 64).expect("rw");
    let witness = HeaderSpace::sat_flow(&arena, transformed).expect("witness");
    assert!(target.contains(match witness.src_ip {
        IpAddr::V6(v6) => v6,
        IpAddr::V4(_) => panic!("expected IPv6 witness"),
    }));

    let pre = symbolic_preimage_ipv6(
        &mut arena,
        matched,
        transformed,
        NatDirection::Source,
        target,
        64,
    )
    .expect("preimage");
    assert_eq!(pre, matched);

    // 2. Concrete + Symbolic IPv6 PBR
    let mut cfg = NeutralConfig::new();
    cfg.vrfs.insert(
        "ALT".to_string(),
        NeutralVrf {
            name: "ALT".to_string(),
            ..NeutralVrf::default()
        },
    );
    let mut eth0 = NeutralInterface::new("Ethernet0");
    eth0.l3_mut()
        .ipv6_addresses
        .push("2001:db8:a::1/64".parse().expect("v6"));
    eth0.security_mut().pbr_policy = Some("PBR_V6".to_string());
    cfg.interfaces.insert(eth0.name.clone(), eth0);

    let mut lo1 = NeutralInterface::new("Loopback1");
    lo1.l3_mut().vrf = Some("ALT".to_string());
    lo1.l3_mut()
        .ipv6_addresses
        .push("2001:db8:b::1/128".parse().expect("v6"));
    cfg.interfaces.insert(lo1.name.clone(), lo1);

    cfg.security_mut().ipv6_acls.insert(
        "MATCH_V6_WEB".to_string(),
        Ipv6AccessList {
            name: "MATCH_V6_WEB".to_string(),
            lines: vec![v6_line(
                AclAction::Permit,
                IpProtocol::Tcp,
                Some("2001:db8:a::/64"),
                None,
                Some(443),
            )],
        },
    );
    cfg.overlays_mut().pbr_policies.insert(
        "PBR_V6".to_string(),
        PbrPolicy {
            name: "PBR_V6".to_string(),
            entries: vec![PbrEntry {
                sequence: Some(10),
                match_acl: Some("MATCH_V6_WEB".to_string()),
                set_next_hop: None,
                set_next_vrf: Some("ALT".to_string()),
                drop: false,
            }],
        },
    );

    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(cfg));
    let dp = Dataplane::from_snapshot(&snap);

    let v6_flow = Flow {
        src_ip: IpAddr::V6("2001:db8:a::10".parse().expect("v6")),
        dst_ip: IpAddr::V6("2001:db8:ff::1".parse().expect("v6")),
        ip_protocol: 6,
        src_port: 40000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let concrete = eval_concrete_pbr(&dp, "r1", "default", "Ethernet0", v6_flow);
    assert_eq!(
        concrete,
        Some(ResolvedPbrAction::NextVrf("ALT".to_string()))
    );

    let (sym_actions, _fallback) =
        partition_symbolic_pbr(&mut arena, &dp, "r1", "default", "Ethernet0", v6_only)
            .expect("sym pbr");
    assert_eq!(sym_actions.len(), 1);
    assert_eq!(
        sym_actions[0].0,
        ResolvedPbrAction::NextVrf("ALT".to_string())
    );
}

#[test]
fn ipv6_route_policy_acl_and_vpnv6_evpn_type5_export_symmetry() {
    // 1. Route-policy match ipv6 address <acl>
    let mut cfg = NeutralConfig::new();
    cfg.security_mut().ipv6_acls.insert(
        "ALLOW_V6_TENANT".to_string(),
        Ipv6AccessList {
            name: "ALLOW_V6_TENANT".to_string(),
            lines: vec![v6_line(
                AclAction::Permit,
                IpProtocol::Any,
                Some("2001:db8:100::/48"),
                None,
                None,
            )],
        },
    );
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_acls = vec!["ALLOW_V6_TENANT".to_string()];
    let pol = RoutePolicy {
        name: "EXPORT_V6".to_string(),
        statements: vec![stmt],
    };
    let mut ctx_ok = RoutePolicyContext::new("2001:db8:100:1::/64".parse().expect("v6"));
    assert!(evaluate_route_policy_with_all_acls(
        &pol,
        &mut ctx_ok,
        &cfg.policy.prefix_lists,
        &cfg.policy.community_lists,
        &cfg.policy.as_path_lists,
        cfg.ipv4_acls_or_empty(),
        cfg.ipv6_acls_or_empty(),
    ));
    let mut ctx_deny = RoutePolicyContext::new("2001:db8:200:1::/64".parse().expect("v6"));
    assert!(!evaluate_route_policy_with_all_acls(
        &pol,
        &mut ctx_deny,
        &cfg.policy.prefix_lists,
        &cfg.policy.community_lists,
        &cfg.policy.as_path_lists,
        cfg.ipv4_acls_or_empty(),
        cfg.ipv6_acls_or_empty(),
    ));

    // 2. VPNv6 EVPN Type-5 export via BgpIpv6UnicastConfig
    let make_pe = |lo_ip: &str, link_ip: &str, peer_ip: &str, tenant_v6: &str| {
        let mut m = NeutralConfig::new();
        let mut vrf = NeutralVrf {
            name: "TENANT_A".to_string(),
            route_distinguisher: Some(format!("{lo_ip}:100")),
            ..NeutralVrf::default()
        };
        vrf.import_route_targets.insert("65000:100".to_string());
        vrf.export_route_targets.insert("65000:100".to_string());
        m.vrfs.insert(vrf.name.clone(), vrf);

        let mut lo0 = NeutralInterface::new("Loopback0");
        lo0.l3_mut()
            .ipv4_addresses
            .push(format!("{lo_ip}/32").parse().expect("v4"));
        m.interfaces.insert(lo0.name.clone(), lo0);

        let mut eth0 = NeutralInterface::new("Ethernet0");
        eth0.l3_mut()
            .ipv4_addresses
            .push(format!("{link_ip}/30").parse().expect("v4"));
        m.interfaces.insert(eth0.name.clone(), eth0);

        let mut eth1 = NeutralInterface::new("Ethernet1");
        eth1.l3_mut().vrf = Some("TENANT_A".to_string());
        eth1.l3_mut()
            .ipv6_addresses
            .push(tenant_v6.parse().expect("v6"));
        m.interfaces.insert(eth1.name.clone(), eth1);

        // Underlay static route to remote VTEP
        m.routing.static_routes.push(hier_config_ir::StaticRoute {
            vrf: "default".to_string(),
            prefix: format!("{peer_ip}/32").parse().expect("v4"),
            next_hop: hier_config_ir::StaticRouteNextHop::Ip {
                address: if link_ip.ends_with(".1") {
                    "192.0.2.2"
                } else {
                    "192.0.2.1"
                }
                .parse()
                .expect("ip"),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

        let mut vrf_bgp = BgpProcess::new(65000);
        vrf_bgp.vrf = "TENANT_A".to_string();
        vrf_bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
            networks: Vec::new(),
            activated_neighbors: Vec::new(),
            redistribute_connected: true,
            redistribute_static: false,
        });
        m.routing.bgp_processes.push(vrf_bgp);

        let mut l3vni = VxlanVniConfig::l3(50100, "TENANT_A");
        l3vni.source_interface = Some("Loopback0".to_string());
        l3vni.vtep_ip = Some(IpAddr::V4(lo_ip.parse::<Ipv4Addr>().expect("v4")));
        m.overlays_mut().vxlan_vnis.insert(50100, l3vni);

        NeutralDeviceConfig::from_model(m)
    };

    let snap = NetworkSnapshot::new()
        .with_device(
            "pe1",
            make_pe(
                "198.51.100.1",
                "192.0.2.1",
                "198.51.100.2",
                "2001:db8:1::1/64",
            ),
        )
        .with_device(
            "pe2",
            make_pe(
                "198.51.100.2",
                "192.0.2.2",
                "198.51.100.1",
                "2001:db8:2::1/64",
            ),
        );

    let dp = Dataplane::from_snapshot(&snap);
    let routes = RoutesQuestion::new()
        .with_nodes(vec!["pe1".to_string()])
        .with_vrfs(vec!["TENANT_A".to_string()])
        .execute(&dp);

    let learned_v6_evpn = (0..routes.len())
        .filter_map(|i| routes.row_at(i))
        .any(|row| {
            row.get("network").and_then(|v| v.as_str()) == Some("2001:db8:2::/64")
                && row.get("protocol").and_then(|v| v.as_str()) == Some("evpn_type5")
        });
    assert!(
        learned_v6_evpn,
        "pe1 TENANT_A must learn pe2's 2001:db8:2::/64 via EVPN Type-5 (VPNv6)"
    );

    let _unused: (BTreeSet<String>, IpPrefix, Ipv6Addr) = (
        BTreeSet::new(),
        "2001:db8::/32".parse().expect("v6"),
        Ipv6Addr::LOCALHOST,
    );
}
