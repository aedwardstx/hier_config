use super::*;

// =============================================================================
// Cluster 1: trace_extensions.rs, linux_tc.rs, nfv_sdwan.rs, load_balancer.rs
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_trace_extensions_full_matrix() {
    // 1. FailureMask methods
    let mut fm = FailureMask::new();
    assert!(fm.is_empty());
    assert!(!fm.is_node_failed("r1"));
    assert!(!fm.is_interface_failed("r1", "eth0"));
    fm.fail_nodes.insert("r1".into());
    fm.fail_edges.insert(("r2".into(), "eth1".into()));
    assert!(!fm.is_empty());
    assert!(fm.is_node_failed("r1"));
    assert!(fm.is_interface_failed("r1", "eth99"));
    assert!(fm.is_interface_failed("r2", "eth1"));
    assert!(!fm.is_interface_failed("r2", "eth0"));

    // 2. HA group resolution, stateful firewall detection, and shared state
    let mut fw1 = NeutralConfig::new().with_hostname("fw1");
    fw1.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.0.0.1/24".parse().expect("v4")),
    );
    fw1.security_mut()
        .zone_policies
        .push(Arc::new(ZonePolicyRule::new(
            "allow-all",
            AclAction::Permit,
        )));
    let mut fw1_dev = NeutralDeviceConfig::from_model(fw1);
    fw1_dev
        .vendor_ext_mut(Platform::Generic)
        .data_mut()
        .extra_attributes
        .insert("ha_group".into(), "ha-cluster-1".into());

    let mut fw2 = NeutralConfig::new().with_hostname("fw2");
    fw2.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.0.0.2/24".parse().expect("v4")),
    );
    fw2.switching_mut().mlag = Some(MlagDomain {
        domain_id: "mlag-ha-2".into(),
        peer_link: Some("Port-Channel1".into()),
        ..MlagDomain::default()
    });
    let mut fw2_dev = NeutralDeviceConfig::from_model(fw2);
    fw2_dev
        .vendor_ext_mut(Platform::Generic)
        .data_mut()
        .fabric_redundancy_mode = Some(FabricRedundancyMode::IncreasedBandwidth);
    fw2_dev
        .vendor_ext_mut(Platform::Generic)
        .data_mut()
        .cbac_groups
        .insert(
            "CBAC1".into(),
            CbacInspectGroup {
                name: "CBAC1".into(),
                protocols: BTreeSet::from(["tcp".to_string()]),
            },
        );

    let mut fw3 = NeutralConfig::new().with_hostname("fw3");
    fw3.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.0.0.3/24".parse().expect("v4")),
    );
    let mut tracked_line = AclLine::new(AclAction::Permit);
    tracked_line.tracked = true;
    fw3.security_mut().ipv4_acls.insert(
        "TRACKED",
        IpAccessList {
            name: "TRACKED".into(),
            lines: vec![tracked_line],
        },
    );
    let mut fw3_dev = NeutralDeviceConfig::from_model(fw3);
    fw3_dev
        .vendor_ext_mut(Platform::Generic)
        .data_mut()
        .extra_attributes
        .insert("session_sync_group".into(), "ha-cluster-1".into());

    let mut snap = NetworkSnapshot::new()
        .with_device("fw1", fw1_dev)
        .with_device("fw2", fw2_dev)
        .with_device("fw3", fw3_dev);

    assert_eq!(
        resolve_firewall_ha_group(&snap, "fw1").as_deref(),
        Some("ha-cluster-1")
    );
    assert_eq!(
        resolve_firewall_ha_group(&snap, "fw2").as_deref(),
        Some("mlag-ha-2")
    );
    assert!(firewall_nodes_share_state(&snap, "fw1", "fw1"));
    assert!(firewall_nodes_share_state(&snap, "fw1", "fw3"));
    assert!(!firewall_nodes_share_state(&snap, "fw1", "fw2"));
    assert!(device_is_stateful_firewall(&snap, "fw1"));
    assert!(device_is_stateful_firewall(&snap, "fw2"));
    assert!(device_is_stateful_firewall(&snap, "fw3"));
    assert!(!device_is_stateful_firewall(&snap, "missing"));

    // 3. extract_unverified_l7_predicates (App-ID, app-groups, well-known, ISDB, FQDN, webfilter)
    let mut l7_cfg = NeutralConfig::new().with_hostname("l7-fw");
    l7_cfg.security_mut().application_groups.insert(
        "WEB-APPS",
        ApplicationGroup {
            name: "WEB-APPS".into(),
            members: vec!["https".into(), "salesforce-base".into(), "any".into()],
        },
    );
    l7_cfg.security_mut().service_object_groups.insert(
        "CUSTOM-SVC",
        Arc::new(ServiceObjectGroup {
            name: "CUSTOM-SVC".into(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: vec![],
                dst_ports: vec![PortRange::single(8443)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: vec![],
        }),
    );
    l7_cfg.security_mut().network_object_groups.insert(
        "FQDN-GRP",
        Arc::new(NetworkObjectGroup {
            name: "FQDN-GRP".into(),
            prefixes: vec![],
            ipv6_prefixes: vec![],
            nested_groups: vec![],
            fqdns: vec!["api.example.com".into(), "resolved.example.com".into()],
        }),
    );
    let mut rule = ZonePolicyRule::new("l7-rule", AclAction::Permit);
    rule.applications = str_set(&["WEB-APPS", "CUSTOM-SVC", "tcp-8080", "ssh", "zoom-meetings"]);
    rule.internet_services = str_set(&["Microsoft-Office365", "AWS-S3"]);
    rule.src_object_groups = str_set(&["FQDN-GRP", "*.unres.example.org"]);
    rule.webfilter_profile = Some("strict-web".into());

    let mut resolutions = RuntimeResolutions::new();
    resolutions.insert_fqdn(
        "resolved.example.com",
        vec!["198.51.100.10/32".parse().expect("pfx")],
    );
    resolutions.insert_isdb(
        "AWS-S3",
        vec![IsdbServiceEndpoint::new(
            "52.216.0.0/15".parse().expect("pfx"),
            IpProtocol::Tcp,
            Some(PortRange::single(443)),
        )],
    );

    let preds = extract_unverified_l7_predicates(&l7_cfg, &rule, Some(&resolutions), None);
    assert!(preds.iter().any(|p| p == "application=salesforce-base"));
    assert!(preds.iter().any(|p| p == "application=zoom-meetings"));
    assert!(
        preds
            .iter()
            .any(|p| p == "internet_service=Microsoft-Office365")
    );
    assert!(!preds.iter().any(|p| p == "internet_service=AWS-S3"));
    assert!(preds.iter().any(|p| p == "fqdn=api.example.com"));
    assert!(!preds.iter().any(|p| p == "fqdn=resolved.example.com"));
    assert!(preds.iter().any(|p| p == "fqdn=*.unres.example.org"));
    assert!(preds.iter().any(|p| p == "webfilter_profile=strict-web"));

    let l7_ctx = L7FlowContext::with_host("example.com");
    let preds_with_ctx =
        extract_unverified_l7_predicates(&l7_cfg, &rule, Some(&resolutions), Some(&l7_ctx));
    assert!(
        !preds_with_ctx
            .iter()
            .any(|p| p.starts_with("webfilter_profile="))
    );
    let l7_url = L7FlowContext::with_url("https://example.com/admin");
    assert_eq!(
        l7_url.http_url.as_deref(),
        Some("https://example.com/admin")
    );

    // 4. eval_concrete_nat64 (forward WKP /96, non-/96 with pool, ICMPv6<->ICMPv4, reverse NAT64)
    let mut nat64_cfg = NeutralConfig::new().with_hostname("nat64-gw");
    nat64_cfg.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("198.51.100.1/24".parse().expect("v4")),
    );
    nat64_cfg.security_mut().nat_pools.insert(
        "POOL64".into(),
        NatPool {
            name: "POOL64".into(),
            start_ip: Ipv4Addr::new(198, 51, 100, 50),
            end_ip: Ipv4Addr::new(198, 51, 100, 60),
            prefix_len: 24,
        },
    );
    nat64_cfg.security_mut().nat_rules.push(NatRule {
        name: "nat64-wkp".into(),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix: Some("64:ff9b::/96".parse().expect("pfx")),
        translated_prefix: Some("198.51.100.10/32".parse().expect("pfx")),
        ip_protocol: Some(58),
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth0".into()),
        vrf: Some(DEFAULT_VRF.into()),
        overload: true,
        match_route_map: None,
        reversible: true,
    });
    nat64_cfg.security_mut().nat_rules.push(NatRule {
        name: "nat64-pool".into(),
        direction: NatDirection::Destination,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix: Some("2001:db8:64::/64".parse().expect("pfx")),
        translated_prefix: Some("203.0.113.20/32".parse().expect("pfx")),
        ip_protocol: None,
        match_port: None,
        translated_port: Some(8080),
        pool_name: Some("POOL64".into()),
        interface: None,
        vrf: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });
    let mut sess = FirewallSessionTable::new();
    let icmp6_echo = Flow {
        src_ip: "2001:db8:1::10".parse().expect("v6"),
        dst_ip: "64:ff9b::cb00:7105".parse().expect("v6"),
        ip_protocol: 58,
        src_port: 100,
        dst_port: 0,
        icmp_type: 128,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let (v4_out, step_fwd) = eval_concrete_nat64(
        &nat64_cfg,
        "nat64-gw",
        DEFAULT_VRF,
        Some("eth1"),
        Some("eth0"),
        icmp6_echo,
        Some(&mut sess),
    )
    .expect("forward nat64 icmp6");
    assert_eq!(v4_out.ip_protocol, 1);
    assert_eq!(v4_out.icmp_type, 8);
    assert_eq!(v4_out.dst_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    assert!(matches!(step_fwd, TraceHopStep::Nat64Translated { .. }));

    let icmp4_reply = Flow {
        src_ip: v4_out.dst_ip,
        dst_ip: v4_out.src_ip,
        ip_protocol: 1,
        src_port: 0,
        dst_port: 100,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let (v6_back, step_rev) = eval_concrete_nat64(
        &nat64_cfg,
        "nat64-gw",
        DEFAULT_VRF,
        Some("eth0"),
        Some("eth1"),
        icmp4_reply,
        Some(&mut sess),
    )
    .expect("reverse nat64 icmp4");
    assert_eq!(v6_back.ip_protocol, 58);
    assert_eq!(v6_back.icmp_type, 129);
    assert!(matches!(step_rev, TraceHopStep::Nat64Translated { .. }));

    // Non-/96 prefix with pool
    let tcp6_pool = tcp_v6_flow("2001:db8:1::20", "2001:db8:64::1", 40000, 80);
    let (v4_pool_out, _) = eval_concrete_nat64(
        &nat64_cfg,
        "nat64-gw",
        DEFAULT_VRF,
        None,
        None,
        tcp6_pool,
        Some(&mut sess),
    )
    .expect("nat64 pool");
    assert_eq!(
        v4_pool_out.src_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50))
    );
    assert_eq!(v4_pool_out.dst_port, 8080);

    // 5. tunnel_encap_overhead_bytes, effective_link_mtu, check_packet_mtu
    let plain_if = NeutralInterface::new("eth0");
    assert_eq!(tunnel_encap_overhead_bytes(&plain_if), 0);

    let mut gre_if = NeutralInterface::new("Tunnel0");
    gre_if.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        tunnel_key: Some(42),
        ..TunnelConfig::default()
    }));
    assert_eq!(tunnel_encap_overhead_bytes(&gre_if), 28);

    let mut ipsec6_if = NeutralInterface::new("Tunnel1");
    ipsec6_if.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv6),
        ..TunnelConfig::default()
    }));
    assert_eq!(tunnel_encap_overhead_bytes(&ipsec6_if), 76);

    let mut ipip_if = NeutralInterface::new("Tunnel2");
    ipip_if.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::Ipip),
        ..TunnelConfig::default()
    }));
    assert_eq!(tunnel_encap_overhead_bytes(&ipip_if), 20);

    let mut mtu_cfg = NeutralConfig::new().with_hostname("mtu-r1");
    let mut mtu_if =
        NeutralInterface::new("eth0").with_ipv4_address("10.1.0.1/24".parse().expect("v4"));
    mtu_if.mtu = Some(1500);
    mtu_cfg.interfaces.insert("eth0".into(), mtu_if);
    let mut mtu_dev = NeutralDeviceConfig::from_model(mtu_cfg);
    mtu_dev
        .vendor_ext_mut(Platform::Generic)
        .data_mut()
        .interface_extra_kv
        .entry("eth0".into())
        .or_default()
        .insert("mpls_mtu".into(), "1480".into());
    snap = snap.with_device("mtu-r1", mtu_dev);

    assert_eq!(effective_link_mtu(&snap, "mtu-r1", "eth0", 0), Some(1500));
    assert_eq!(effective_link_mtu(&snap, "mtu-r1", "eth0", 2), Some(1480));
    assert!(check_packet_mtu(&snap, "mtu-r1", "eth0", (0, 0, 0), true, false).is_none());
    let mtu_step = check_packet_mtu(&snap, "mtu-r1", "eth0", (1476, 8, 2), false, false)
        .expect("mpls mtu exceeded");
    assert!(matches!(
        mtu_step,
        TraceHopStep::MtuExceeded {
            effective_mtu: 1480,
            ..
        }
    ));

    // 6. collect_mpls_bypassed_acl_steps, verify_ipv6_nd_on_link, verify_ipv6_pmtud_return
    let mut r1 = NeutralConfig::new().with_hostname("v6-r1");
    let mut r1_if0 =
        NeutralInterface::new("eth0").with_ipv6_address("2001:db8:1::1/64".parse().expect("v6"));
    r1_if0.security_mut().egress_ipv6_acl = Some("DENY-ND".into());
    r1.interfaces.insert("eth0".into(), r1_if0);
    let mut r1_if1 =
        NeutralInterface::new("eth1").with_ipv6_address("2001:db8:12::1/64".parse().expect("v6"));
    r1_if1.security_mut().ingress_ipv6_acl = Some("DENY-PTB".into());
    r1.interfaces.insert("eth1".into(), r1_if1);
    r1.security_mut().ipv6_acls.insert(
        "DENY-ND",
        Ipv6AccessList {
            name: "DENY-ND".into(),
            lines: vec![Ipv6AclLine {
                action: AclAction::Deny,
                protocol: IpProtocol::Icmpv6,
                icmp_type: Some(135),
                ..Ipv6AclLine::new(AclAction::Permit)
            }],
        },
    );
    r1.security_mut().ipv6_acls.insert(
        "DENY-PTB",
        Ipv6AccessList {
            name: "DENY-PTB".into(),
            lines: vec![Ipv6AclLine {
                action: AclAction::Deny,
                protocol: IpProtocol::Icmpv6,
                icmp_type: Some(2),
                ..Ipv6AclLine::new(AclAction::Permit)
            }],
        },
    );
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:2::/64".parse().expect("v6"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::2".parse().expect("v6"),
        },
    ));

    let mut r2 = NeutralConfig::new().with_hostname("v6-r2");
    r2.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv6_address("2001:db8:12::2/64".parse().expect("v6")),
    );
    r2.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1").with_ipv6_address("2001:db8:2::1/64".parse().expect("v6")),
    );
    r2.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:1::/64".parse().expect("v6"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::1".parse().expect("v6"),
        },
    ));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("v6-r1", "eth1"),
        NodeInterface::new("v6-r2", "eth0"),
    ));
    let v6_snap = NetworkSnapshot::new()
        .with_device("v6-r1", NeutralDeviceConfig::from_model(r1))
        .with_device("v6-r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);
    let v6_dp = Dataplane::from_snapshot(&v6_snap);

    let bypassed = collect_mpls_bypassed_acl_steps(&v6_dp, "v6-r1", Some("eth1"), "eth0", true);
    assert_eq!(bypassed.len(), 2);

    let (nd_ok, nd_reason) = verify_ipv6_nd_on_link(&v6_dp, "v6-r1", "eth0", None);
    assert!(!nd_ok);
    assert!(nd_reason.expect("reason").contains("DENY-ND"));

    let peer_ep = NodeInterface::new("v6-r1", "eth0");
    let (nd_peer_ok, _) = verify_ipv6_nd_on_link(&v6_dp, "v6-r2", "eth0", Some(&peer_ep));
    assert!(!nd_peer_ok);

    let (nd_clean, _) = verify_ipv6_nd_on_link(&v6_dp, "v6-r2", "eth1", None);
    assert!(nd_clean);

    // PMTUD return verification: forward trace v6-r1 -> v6-r2, return ICMPv6 Type 2 blocked by DENY-PTB on v6-r1[eth1]
    let fwd_flow = tcp_v6_flow("2001:db8:1::1", "2001:db8:2::1", 50000, 443);
    let traces = TracerouteEngine::new(&v6_dp)
        .trace(&StartLocation::node_vrf("v6-r1", DEFAULT_VRF), fwd_flow);
    assert!(!traces.is_empty());
    let empty_sess = FirewallSessionTable::new();
    assert!(!verify_ipv6_pmtud_return(
        &v6_dp,
        fwd_flow,
        &traces[0],
        &empty_sess
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_linux_tc_mangle_policy_and_qos() {
    let meta = PacketMeta::with_dscp(46)
        .with_packet_length(1200)
        .with_ttl(32)
        .with_tracked(true);
    assert_eq!(meta.dscp, 46);
    assert_eq!(meta.packet_length, Some(1200));
    assert_eq!(meta.effective_ttl(), 32);
    assert!(meta.tracked);

    let mut cfg = NeutralConfig::new().with_hostname("linux-gw");
    cfg.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.0.0.1/24".parse().expect("v4")),
    );
    cfg.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1")
            .with_ipv4_address("10.1.0.1/24".parse().expect("v4"))
            .with_vrf("T100"),
    );
    let mut sr = StaticRoute::new(
        "192.168.50.0/24".parse().expect("v4"),
        StaticRouteNextHop::Interface {
            interface: "eth1".into(),
        },
    );
    sr.vrf = "T100".into();
    cfg.routing_mut().static_routes.push(sr);

    let mut dev = NeutralDeviceConfig::from_model(cfg);
    {
        let ext = dev.vendor_ext_mut(Platform::Generic).data_mut();
        ext.linux_mangle_rules.push(LinuxMangleRule {
            interface: Some("eth0".into()),
            matcher: TcMatch {
                dst_prefix: Some("192.168.50.0/24".parse().expect("pfx")),
                protocol: Some(IpProtocol::Tcp),
                dst_port: Some(PortRange::single(443)),
                ..TcMatch::default()
            },
            set_mark: Some(100),
            set_dscp: Some(34),
        });
        ext.linux_policy_rules.push(LinuxPolicyRule {
            priority: 100,
            fwmark: Some(100),
            src_prefix: None,
            dst_prefix: None,
            iif: Some("eth0".into()),
            action: LinuxRuleAction::Lookup {
                table: "T100".into(),
            },
        });
        ext.linux_policy_rules.push(LinuxPolicyRule {
            priority: 200,
            fwmark: Some(666),
            src_prefix: None,
            dst_prefix: None,
            iif: None,
            action: LinuxRuleAction::Blackhole,
        });
        ext.linux_policy_rules.push(LinuxPolicyRule {
            priority: 300,
            fwmark: Some(777),
            src_prefix: None,
            dst_prefix: None,
            iif: None,
            action: LinuxRuleAction::Unreachable,
        });
        ext.linux_tc.qdiscs.push(TcQdisc {
            interface: "eth1".into(),
            handle: "1:".into(),
            parent: None,
            kind: TcQdiscKind::Htb,
            default_class: Some("1:30".into()),
            delay_ms: None,
            loss_pct_x100: None,
        });
        ext.linux_tc.qdiscs.push(TcQdisc {
            interface: "eth1".into(),
            handle: "10:".into(),
            parent: Some("1:10".into()),
            kind: TcQdiscKind::FqCodel,
            default_class: None,
            delay_ms: None,
            loss_pct_x100: None,
        });
        ext.linux_tc.classes.push(TcClass {
            interface: "eth1".into(),
            handle: "1:10".into(),
            parent: "1:".into(),
            rate_bps: 100_000_000,
            ceil_bps: Some(500_000_000),
            priority: Some(1),
        });
        ext.linux_tc.filters.push(TcFilter {
            interface: "eth0".into(),
            direction: TcDirection::Ingress,
            priority: 10,
            matcher: TcMatch {
                src_prefix: Some("10.0.0.0/24".parse().expect("pfx")),
                ..TcMatch::default()
            },
            actions: vec![
                TcAction::Nat {
                    direction: NatDirection::Source,
                    translated_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                },
                TcAction::Nat {
                    direction: NatDirection::Destination,
                    translated_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 50, 10)),
                },
                TcAction::SkbEditMark(100),
                TcAction::SetDscp(46),
                TcAction::Police {
                    rate_bps: 10_000_000,
                    exceed_drop: true,
                },
            ],
        });
        ext.linux_tc.filters.push(TcFilter {
            interface: "eth1".into(),
            direction: TcDirection::Egress,
            priority: 10,
            matcher: TcMatch {
                dscp: Some(46),
                fwmark: Some(100),
                ..TcMatch::default()
            },
            actions: vec![TcAction::Classify("1:10".into())],
        });
        ext.linux_tc.filters.push(TcFilter {
            interface: "eth0".into(),
            direction: TcDirection::Ingress,
            priority: 20,
            matcher: TcMatch {
                dst_port: Some(PortRange::single(23)),
                ..TcMatch::default()
            },
            actions: vec![TcAction::Police {
                rate_bps: 0,
                exceed_drop: true,
            }],
        });
    }

    let flow = tcp_v4_flow("10.0.0.5", "192.168.50.10", 51000, 443);
    let mangled = eval_linux_mangle(&dev, Some("eth0"), flow, PacketMeta::default());
    assert_eq!(mangled.fwmark, 100);
    assert_eq!(mangled.dscp, 34);

    let tc_in = eval_tc_filters(
        &dev,
        "eth0",
        TcDirection::Ingress,
        flow,
        PacketMeta::default(),
    );
    assert!(!tc_in.dropped);
    assert_eq!(tc_in.nat_transforms.len(), 2);
    assert_eq!(
        tc_in.flow.src_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))
    );
    assert_eq!(tc_in.meta.fwmark, 100);
    assert_eq!(tc_in.meta.dscp, 46);
    assert_eq!(tc_in.policed_rate_bps, Some(10_000_000));

    let telnet = tcp_v4_flow("10.9.9.9", "192.168.50.10", 51000, 23);
    let tc_drop = eval_tc_filters(
        &dev,
        "eth0",
        TcDirection::Ingress,
        telnet,
        PacketMeta::default(),
    );
    assert!(tc_drop.dropped);
    assert_eq!(tc_drop.drop_priority, Some(20));

    let qos =
        classify_tc_qos(&dev, "eth1", tc_in.flow, tc_in.meta.dscp, tc_in.meta.fwmark).expect("qos");
    assert_eq!(qos.class_handle.as_deref(), Some("1:10"));
    assert_eq!(qos.leaf_qdisc.as_deref(), Some("fq_codel"));
    assert_eq!(qos.rate_bps, Some(100_000_000));

    let snap = NetworkSnapshot::new().with_device("linux-gw", dev);
    let dp = Dataplane::from_snapshot(&snap);

    assert_eq!(
        eval_linux_policy_rules(&dp, "linux-gw", Some("eth0"), flow, mangled),
        Some((100, LinuxPolicyDecision::LookupTable("T100".into())))
    );
    let bh_meta = PacketMeta {
        fwmark: 666,
        ..PacketMeta::default()
    };
    assert_eq!(
        eval_linux_policy_rules(&dp, "linux-gw", Some("eth0"), flow, bh_meta),
        Some((200, LinuxPolicyDecision::Blackhole))
    );
    let unreach_meta = PacketMeta {
        fwmark: 777,
        ..PacketMeta::default()
    };
    assert_eq!(
        eval_linux_policy_rules(&dp, "linux-gw", Some("eth0"), flow, unreach_meta),
        Some((300, LinuxPolicyDecision::Unreachable))
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_nfv_sdwan_and_load_balancer_full_matrix() {
    // 1. Inline NFV bump-in-the-wire concrete + symbolic (IPv4 & IPv6, ACL + ZonePolicy + fail_open/closed)
    let mut nfv = NeutralConfig::new().with_hostname("nfv-1");
    nfv.interfaces
        .insert("eth0".into(), NeutralInterface::new("eth0"));
    nfv.interfaces
        .insert("eth1".into(), NeutralInterface::new("eth1"));
    nfv.security_mut().ipv4_acls.insert(
        "NFV-V4",
        IpAccessList {
            name: "NFV-V4".into(),
            lines: vec![
                AclLine {
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    dst_ports: vec![PortRange::single(443)],
                    ..AclLine::new(AclAction::Permit)
                },
                AclLine::new(AclAction::Deny),
            ],
        },
    );
    nfv.security_mut().ipv6_acls.insert(
        "NFV-V6",
        Ipv6AccessList {
            name: "NFV-V6".into(),
            lines: vec![
                Ipv6AclLine {
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    dst_ports: vec![PortRange::single(443)],
                    ..Ipv6AclLine::new(AclAction::Permit)
                },
                Ipv6AclLine::new(AclAction::Deny),
            ],
        },
    );
    nfv.security_mut()
        .security_zones
        .insert("in".into(), SecurityZone::new("in").with_interface("eth0"));
    nfv.security_mut().security_zones.insert(
        "out".into(),
        SecurityZone::new("out").with_interface("eth1"),
    );
    nfv.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-https", AclAction::Permit)
            .with_src_zone("in")
            .with_dst_zone("out")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(443)),
    ));

    // SD-WAN edge devices
    let mut edge1 = NeutralConfig::new().with_hostname("sdwan-1");
    edge1.interfaces.insert(
        "ge0/0".into(),
        NeutralInterface::new("ge0/0").with_ipv4_address("198.51.100.1/30".parse().expect("v4")),
    );
    edge1.interfaces.insert(
        "ge0/1".into(),
        NeutralInterface::new("ge0/1").with_ipv4_address("203.0.113.1/30".parse().expect("v4")),
    );
    let sla = SdWanSlaClass::new("voice-sla", 50, 100, 10);
    let mut pol = SdWanPathPolicy::new("voice-pol", "voice-sla");
    pol.match_dscp = Some(46);
    pol.preferred_colors = vec!["mpls".into()];
    pol.backup_colors = vec!["biz-internet".into()];
    let mut ov1 = SdWanOverlayConfig::new(1, IpAddr::V4(Ipv4Addr::new(10, 255, 1, 1)))
        .with_tunnel_color("ge0/0", "mpls")
        .with_tunnel_color("ge0/1", "biz-internet")
        .with_sla_class(sla);
    ov1.path_policies.push(pol);
    edge1.overlays_mut().sdwan_overlay = Some(ov1);

    let mut edge2 = NeutralConfig::new().with_hostname("sdwan-2");
    edge2.interfaces.insert(
        "ge0/0".into(),
        NeutralInterface::new("ge0/0").with_ipv4_address("198.51.100.2/30".parse().expect("v4")),
    );
    edge2.interfaces.insert(
        "ge0/1".into(),
        NeutralInterface::new("ge0/1").with_ipv4_address("203.0.113.2/30".parse().expect("v4")),
    );
    edge2.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(2, IpAddr::V4(Ipv4Addr::new(10, 255, 1, 2)))
            .with_tunnel_color("ge0/0", "mpls")
            .with_tunnel_color("ge0/1", "biz-internet"),
    );

    // Load Balancer device (IPv4 + IPv6 VIPs, source ACL, deny_self_hairpin, disabled/unhealthy)
    let mut lb = NeutralConfig::new().with_hostname("lb-1");
    lb.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0")
            .with_ipv4_address("10.50.0.1/24".parse().expect("v4"))
            .with_ipv6_address("2001:db8:50::1/64".parse().expect("v6")),
    );
    lb.security_mut().ipv4_acls.insert(
        "VIP-SRC-V4",
        IpAccessList {
            name: "VIP-SRC-V4".into(),
            lines: vec![
                AclLine {
                    action: AclAction::Deny,
                    src_prefix: Some("10.99.0.0/16".parse().expect("v4")),
                    ..AclLine::new(AclAction::Deny)
                },
                AclLine::new(AclAction::Permit),
            ],
        },
    );
    lb.security_mut().ipv6_acls.insert(
        "VIP-SRC-V6",
        Ipv6AccessList {
            name: "VIP-SRC-V6".into(),
            lines: vec![
                Ipv6AclLine {
                    action: AclAction::Deny,
                    src_prefix: Some("2001:db8:99::/48".parse().expect("v6")),
                    ..Ipv6AclLine::new(AclAction::Deny)
                },
                Ipv6AclLine::new(AclAction::Permit),
            ],
        },
    );
    let mut pool4 = LoadBalancerPool::new("POOL-V4");
    pool4.members.push(
        PoolMember::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10)), 8443)
            .with_weight(10)
            .with_enabled(true),
    );
    pool4.members.push(
        PoolMember::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 11)), 8443)
            .with_enabled(false)
            .with_track_id(1),
    );
    lb.services_mut().lb_pools.insert("POOL-V4".into(), pool4);
    let mut vs4 = VirtualServer::new(
        "VS-V4",
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 80)),
        "POOL-V4",
    );
    vs4.vip_port = Some(443);
    vs4.source_filter_acl = Some("VIP-SRC-V4".into());
    vs4.deny_self_hairpin = true;
    lb.services_mut()
        .virtual_servers
        .insert("VS-V4".into(), vs4);

    let mut pool6 = LoadBalancerPool::new("POOL-V6");
    pool6.members.push(PoolMember::new(
        "2001:db8:50::10".parse().expect("v6"),
        8443,
    ));
    lb.services_mut().lb_pools.insert("POOL-V6".into(), pool6);
    let mut vs6 = VirtualServer::new("VS-V6", "2001:db8:100::80".parse().expect("v6"), "POOL-V6");
    vs6.vip_port = Some(443);
    vs6.source_filter_acl = Some("VIP-SRC-V6".into());
    lb.services_mut()
        .virtual_servers
        .insert("VS-V6".into(), vs6);

    let snap = NetworkSnapshot::new()
        .with_device("nfv-1", NeutralDeviceConfig::from_model(nfv))
        .with_device("sdwan-1", NeutralDeviceConfig::from_model(edge1))
        .with_device("sdwan-2", NeutralDeviceConfig::from_model(edge2))
        .with_device("lb-1", NeutralDeviceConfig::from_model(lb));
    let dp = Dataplane::from_snapshot(&snap);

    // Inline NFV concrete & symbolic
    let chain = vec![
        InlineNfvHop {
            chain_name: "svc-chain".into(),
            node: "nfv-1".into(),
            ingress_iface: "eth0".into(),
            egress_iface: "eth1".into(),
            inline_acl: Some("NFV-V4".into()),
            fail_open: false,
            rewrite_dscp: Some(26),
        },
        InlineNfvHop {
            chain_name: "svc-chain-missing".into(),
            node: "nfv-1".into(),
            ingress_iface: "eth0".into(),
            egress_iface: "eth1".into(),
            inline_acl: Some("MISSING-ACL".into()),
            fail_open: true,
            rewrite_dscp: None,
        },
    ];
    let ok_res = eval_concrete_inline_nfv_chain(
        &dp,
        &chain,
        tcp_v4_flow("10.0.0.1", "10.0.0.2", 50000, 443),
    );
    assert!(ok_res.permitted);
    let deny_res =
        eval_concrete_inline_nfv_chain(&dp, &chain, tcp_v4_flow("10.0.0.1", "10.0.0.2", 50000, 22));
    assert!(!deny_res.permitted);

    let chain_fail_closed = vec![InlineNfvHop {
        chain_name: "closed".into(),
        node: "nfv-1".into(),
        ingress_iface: "eth0".into(),
        egress_iface: "eth1".into(),
        inline_acl: Some("MISSING-ACL".into()),
        fail_open: false,
        rewrite_dscp: None,
    }];
    assert!(
        !eval_concrete_inline_nfv_chain(
            &dp,
            &chain_fail_closed,
            tcp_v4_flow("10.0.0.1", "10.0.0.2", 50000, 443)
        )
        .permitted
    );

    let mut arena = BddArena::new();
    let (perm_bdd, deny_bdd) =
        apply_symbolic_inline_nfv_chain(&mut arena, &dp, &chain, BddId::TRUE)
            .expect("symbolic nfv");
    assert!(!perm_bdd.is_false());
    assert!(!deny_bdd.is_false());

    // SD-WAN SLA evaluator
    let sla_eval = SlaEvaluator::new()
        .with_edge_metrics(
            "sdwan-1",
            "sdwan-2",
            "mpls",
            LinkSlaMetrics::new(95, 500, 20),
        )
        .with_color_metrics("biz-internet", LinkSlaMetrics::new(20, 0, 2));
    let sel = sla_eval
        .select_path(
            &dp,
            "sdwan-1",
            "sdwan-2",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            Some(46),
        )
        .expect("sdwan path");
    assert_eq!(sel.selected_color, "biz-internet");
    assert!(sel.used_backup);
    assert!(sel.sla_compliant);

    // Load balancer concrete + symbolic (v4 & v6, source ACL deny, hairpin deny, healthy members)
    let lb_dev = &snap.device("lb-1").expect("lb").neutral;
    assert_eq!(ordered_virtual_servers(lb_dev, DEFAULT_VRF).len(), 2);
    let empty_ribs = BTreeMap::new();
    let healthy4 = healthy_pool_members(lb_dev, &empty_ribs, dp.tracks(), "POOL-V4");
    assert_eq!(healthy4.len(), 1);
    let _ = resolve_snat_ip(
        lb_dev,
        SnatMode::Automap,
        &FibAction::DeliverToSubnet {
            iface: "eth0".into(),
        },
        IpAddr::V4(Ipv4Addr::new(10, 50, 0, 10)),
    );

    let lb_ok = eval_concrete_lb(
        &dp,
        "lb-1",
        DEFAULT_VRF,
        tcp_v4_flow("10.1.0.5", "198.51.100.80", 40000, 443),
    );
    assert!(matches!(lb_ok, Some(ConcreteLbDecision::FanOut(ref b)) if !b.is_empty()));
    let lb_acl_deny = eval_concrete_lb(
        &dp,
        "lb-1",
        DEFAULT_VRF,
        tcp_v4_flow("10.99.0.5", "198.51.100.80", 40000, 443),
    );
    assert!(matches!(
        lb_acl_deny,
        Some(ConcreteLbDecision::DeniedBySourceAcl { .. })
    ));
    let lb_hairpin = eval_concrete_lb(
        &dp,
        "lb-1",
        DEFAULT_VRF,
        tcp_v4_flow("10.50.0.10", "198.51.100.80", 40000, 443),
    );
    assert!(matches!(
        lb_hairpin,
        Some(ConcreteLbDecision::DeniedBySourceAcl { .. })
    ));
    let lb_v6_deny = eval_concrete_lb(
        &dp,
        "lb-1",
        DEFAULT_VRF,
        tcp_v6_flow("2001:db8:99::5", "2001:db8:100::80", 40000, 443),
    );
    assert!(matches!(
        lb_v6_deny,
        Some(ConcreteLbDecision::DeniedBySourceAcl { .. })
    ));

    let sym_lb =
        partition_symbolic_lb(&mut arena, &dp, "lb-1", DEFAULT_VRF, BddId::TRUE).expect("sym lb");
    assert!(!sym_lb.branches.is_empty());
    assert!(!sym_lb.denied_in.is_false());
}

// =============================================================================
// Cluster 2: acl.rs + hier_config_dataplane/src/lib.rs
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_acl_object_groups_interface_and_ipv6_full_matrix() {
    let mut cfg = NeutralConfig::new().with_hostname("acl-r1");
    cfg.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0")
            .with_ipv4_address("10.1.0.1/24".parse().expect("v4"))
            .with_ipv6_address("2001:db8:1::1/64".parse().expect("v6")),
    );
    cfg.security_mut().network_object_groups.insert(
        "NET-CHILD",
        Arc::new(NetworkObjectGroup {
            name: "NET-CHILD".into(),
            prefixes: vec!["10.10.0.0/16".parse::<Ipv4Prefix>().expect("v4")],
            ipv6_prefixes: vec!["2001:db8:10::/48".parse::<Ipv6Prefix>().expect("v6")],
            nested_groups: vec!["NET-PARENT".into()], // intentional cycle
            fqdns: vec![],
        }),
    );
    cfg.security_mut().network_object_groups.insert(
        "NET-PARENT",
        Arc::new(NetworkObjectGroup {
            name: "NET-PARENT".into(),
            prefixes: vec!["10.20.0.0/16".parse::<Ipv4Prefix>().expect("v4")],
            ipv6_prefixes: vec!["2001:db8:20::/48".parse::<Ipv6Prefix>().expect("v6")],
            nested_groups: vec!["NET-CHILD".into()],
            fqdns: vec![],
        }),
    );
    cfg.security_mut().service_object_groups.insert(
        "SVC-CHILD",
        Arc::new(ServiceObjectGroup {
            name: "SVC-CHILD".into(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: vec![PortRange::new(1024, 65535).expect("pr")],
                dst_ports: vec![PortRange::single(443)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: vec!["SVC-PARENT".into()],
        }),
    );
    cfg.security_mut().service_object_groups.insert(
        "SVC-PARENT",
        Arc::new(ServiceObjectGroup {
            name: "SVC-PARENT".into(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Udp,
                src_ports: vec![],
                dst_ports: vec![PortRange::single(53)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: vec!["SVC-CHILD".into()],
        }),
    );

    let acl4 = IpAccessList {
        name: "OG-V4".into(),
        lines: vec![
            AclLine {
                action: AclAction::Permit,
                src_object_group: Some("NET-PARENT".into()),
                dst_object_group: Some("NET-CHILD".into()),
                service_object_group: Some("SVC-PARENT".into()),
                ..AclLine::new(AclAction::Permit)
            },
            AclLine {
                action: AclAction::Permit,
                src_prefix: Some("10.10.1.0/24".parse::<Ipv4Prefix>().expect("v4")),
                dst_prefix: Some("10.20.1.0/24".parse::<Ipv4Prefix>().expect("v4")),
                protocol: IpProtocol::Tcp,
                dst_ports: vec![PortRange::single(443)],
                ..AclLine::new(AclAction::Permit)
            },
            AclLine {
                action: AclAction::Permit,
                src_prefix: Some("10.10.1.0/24".parse::<Ipv4Prefix>().expect("v4")),
                dst_prefix: Some("10.20.1.0/24".parse::<Ipv4Prefix>().expect("v4")),
                protocol: IpProtocol::Tcp,
                dst_ports: vec![PortRange::single(443)],
                ..AclLine::new(AclAction::Permit)
            },
            AclLine::new(AclAction::Deny),
        ],
    };
    let acl6 = Ipv6AccessList {
        name: "OG-V6".into(),
        lines: vec![
            Ipv6AclLine {
                action: AclAction::Permit,
                src_object_group: Some("NET-PARENT".into()),
                dst_object_group: Some("NET-CHILD".into()),
                service_object_group: Some("SVC-PARENT".into()),
                ..Ipv6AclLine::new(AclAction::Permit)
            },
            Ipv6AclLine {
                action: AclAction::Permit,
                src_prefix: Some("2001:db8:10::/64".parse::<Ipv6Prefix>().expect("v6")),
                dst_prefix: Some("2001:db8:20::/64".parse::<Ipv6Prefix>().expect("v6")),
                protocol: IpProtocol::Tcp,
                dst_ports: vec![PortRange::single(443)],
                ..Ipv6AclLine::new(AclAction::Permit)
            },
            Ipv6AclLine {
                action: AclAction::Permit,
                src_prefix: Some("2001:db8:10::/64".parse::<Ipv6Prefix>().expect("v6")),
                dst_prefix: Some("2001:db8:20::/64".parse::<Ipv6Prefix>().expect("v6")),
                protocol: IpProtocol::Tcp,
                dst_ports: vec![PortRange::single(443)],
                ..Ipv6AclLine::new(AclAction::Permit)
            },
            Ipv6AclLine::new(AclAction::Deny),
        ],
    };

    let fctx = InterfaceFilterContext::default();
    let f4 = tcp_v4_flow("10.20.1.5", "10.10.1.5", 50000, 443);
    assert_eq!(
        test_filter_with_config(&cfg, &acl4, f4).action,
        AclAction::Permit
    );
    let _ = test_filter_on_interface(&acl4, f4, "eth0", &fctx);

    let f6 = tcp_v6_flow("2001:db8:20::5", "2001:db8:10::5", 50000, 443);
    assert_eq!(
        test_ipv6_filter_with_config(&cfg, &acl6, f6).action,
        AclAction::Permit
    );
    let _ = test_ipv6_filter_on_interface(&acl6, f6, "eth0", &fctx);

    let mut arena = BddArena::new();
    let c4 = compile_acl_to_bdds_with_config(&mut arena, &cfg, &acl4).expect("c4");
    assert!(!c4.permit_bdd.is_false());
    let _ = compile_acl_to_bdds_for_interface(&mut arena, &acl4, "eth0", &fctx).expect("c4 if");
    let _ = compile_acl_to_bdds_with_config_for_interface(
        &mut arena,
        Some(&cfg),
        &acl4,
        "eth0",
        Some(&fctx),
    )
    .expect("c4 cfg if");

    let c6 = compile_ipv6_acl_to_bdds_with_config_for_interface(
        &mut arena,
        Some(&cfg),
        &acl6,
        "eth0",
        Some(&fctx),
    )
    .expect("c6 cfg if");
    assert!(!c6.permit_bdd.is_false());
    let _ =
        compile_ipv6_acl_to_bdds_for_interface(&mut arena, &acl6, "eth0", &fctx).expect("c6 if");
    let line_bdd = encode_ipv6_acl_line(&mut arena, &acl6.lines[1]).expect("encode v6 line");
    assert!(!line_bdd.is_false());

    let shadowed4 = filter_line_reachability_with_config(&mut arena, &cfg, &acl4).expect("reach4");
    assert!(!shadowed4.is_empty());
    let shadowed6 =
        ipv6_filter_line_reachability_with_config(&mut arena, &cfg, &acl6).expect("reach6");
    assert!(!shadowed6.is_empty());
    let _ = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4 only");
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_dataplane_lib_constructors_parallel_and_failure_overlay() {
    let make_router = |name: &str, lo: &str, eth0: &str, peer_ip: &str, asn: u32, peer_as: u32| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        cfg.interfaces.insert(
            "Loopback0".into(),
            NeutralInterface::new("Loopback0").with_ipv4_address(lo.parse().expect("lo")),
        );
        cfg.interfaces.insert(
            "eth0".into(),
            NeutralInterface::new("eth0").with_ipv4_address(eth0.parse().expect("eth0")),
        );
        let mut bgp = BgpProcess::new(asn);
        bgp.router_id = Some(lo.split('/').next().expect("ip").parse().expect("rid"));
        let p_ip: IpAddr = peer_ip.parse().expect("peer");
        let mut nbr = BgpNeighbor::new(p_ip);
        nbr.remote_as = Some(peer_as);
        bgp.neighbors.insert(p_ip, nbr);
        cfg.routing_mut().bgp_processes.push(bgp);
        NeutralDeviceConfig::from_model(cfg)
    };

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dp-r1", "eth0"),
        NodeInterface::new("dp-r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device(
            "dp-r1",
            make_router(
                "dp-r1",
                "10.255.0.1/32",
                "10.0.12.1/30",
                "10.0.12.2",
                65001,
                65002,
            ),
        )
        .with_device(
            "dp-r2",
            make_router(
                "dp-r2",
                "10.255.0.2/32",
                "10.0.12.2/30",
                "10.0.12.1",
                65002,
                65001,
            ),
        )
        .with_host(
            HostEndpoint::new("dp-h1", "eth0")
                .with_ipv4("10.0.12.10/24".parse().expect("h1"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 0, 12, 1)),
        )
        .with_layer1(l1);

    // Exercise parallel worker chunking path safely
    set_test_parallel_threshold(2);
    let topo = Arc::new(snap.synthesize());
    let dp_topo = Dataplane::from_snapshot_with_topology(&snap, topo, false);
    let _dp_tracks = Dataplane::from_snapshot_with_tracks(&snap, dp_topo.tracks());
    let dp_verified = Dataplane::from_snapshot_with_verified_tunnels(&snap);
    set_test_parallel_threshold(0);

    let _ = dp_topo.has_unpacked_ribs();
    let _ = dp_topo.device_ribs("dp-r1");
    assert!(dp_topo.has_unpacked_ribs());
    let _ = dp_topo.report();
    let _ = dp_topo.compact_evpn_tables();
    let _ = dp_topo.vrf_leaks();
    let _ = dp_topo.vrf_leak_provenance("dp-r1");
    assert!(dp_topo.device_fibs("dp-r1").is_some());
    assert!(dp_topo.convergence_epochs() >= 1);
    assert!(dp_topo.shares_routing_inputs(&snap));
    assert!(!dp_verified.device_fibs("dp-r1").expect("fibs").is_empty());

    let bgp_ver = dp_topo.verify_bgp_session(
        "dp-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
    );
    assert!(bgp_ver.established);
    let hypo_ver = dp_topo.verify_hypothetical_bgp_session(
        "dp-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        "dp-r2",
        65002,
    );
    assert!(hypo_ver.established);

    // Failure overlay: empty, node failure, and edge failure
    let empty_nodes = BTreeSet::new();
    let empty_edges = BTreeSet::new();
    let _ = dp_topo.with_failure_overlay(&empty_nodes, &empty_edges);

    let fail_edges = BTreeSet::from([("dp-r1".to_string(), "dp-r2".to_string())]);
    let dp_edge_fail = dp_topo.with_failure_overlay(&empty_nodes, &fail_edges);
    assert!(
        !dp_edge_fail
            .verify_bgp_session(
                "dp-r1",
                DEFAULT_VRF,
                IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))
            )
            .established
    );

    let fail_nodes = BTreeSet::from(["dp-r2".to_string()]);
    let dp_node_fail = dp_topo.with_failure_overlay(&fail_nodes, &empty_edges);
    assert!(dp_node_fail.device_fibs("dp-r2").is_some());
}

// =============================================================================
// Cluster 3: firewall.rs (L7, Webfilter, HA sessions, CBAC, BDD, shadowing)
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_firewall_l7_webfilter_ha_cbac_and_shadowing() {
    use hier_config_dataplane::L7AssumptionMode;
    use hier_config_forwarding::{
        firewall::CbacSessionEntry, firewall::build_return_flow,
        firewall::compile_zone_policy_to_bdds_with_resolutions, firewall::evaluate_zone_pair_full,
        firewall::resolve_local_accept_zone,
        firewall::zone_policy_line_reachability_with_resolutions,
    };
    use hier_config_ir::{
        WebfilterProfile, WebfilterUrlAction, WebfilterUrlEntry, WebfilterUrlMatchType,
    };

    let mut fw = NeutralConfig::new().with_hostname("fw-a");
    fw.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.1.0.1/24".parse().expect("v4")),
    );
    fw.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1").with_ipv4_address("10.2.0.1/24".parse().expect("v4")),
    );
    fw.security_mut().security_zones.insert(
        "trust".into(),
        SecurityZone::new("trust")
            .with_interface("eth0")
            .with_intra_zone_action(AclAction::Permit),
    );
    fw.security_mut().security_zones.insert(
        "untrust".into(),
        SecurityZone::new("untrust")
            .with_interface("eth1")
            .with_intra_zone_action(AclAction::Deny),
    );
    fw.security_mut()
        .security_zones
        .insert("junos-host".into(), SecurityZone::new("junos-host"));

    fw.security_mut().webfilter_profiles.insert(
        "corp-web".into(),
        WebfilterProfile::new("corp-web")
            .with_entry(WebfilterUrlEntry {
                url: "malware.bad.example".into(),
                match_type: WebfilterUrlMatchType::Simple,
                action: WebfilterUrlAction::Block,
                enabled: true,
            })
            .with_entry(WebfilterUrlEntry {
                url: "*.example.com".into(),
                match_type: WebfilterUrlMatchType::Wildcard,
                action: WebfilterUrlAction::Allow,
                enabled: true,
            }),
    );
    fw.security_mut().application_groups.insert(
        "APP-GRP",
        ApplicationGroup {
            name: "APP-GRP".into(),
            members: vec!["https".into(), "slack-base".into()],
        },
    );
    fw.security_mut().network_object_groups.insert(
        "UNRES-FQDN",
        Arc::new(NetworkObjectGroup {
            name: "UNRES-FQDN".into(),
            prefixes: vec![],
            ipv6_prefixes: vec![],
            nested_groups: vec![],
            fqdns: vec!["dynamic.saas.example".into()],
        }),
    );
    fw.security_mut().network_object_groups.insert(
        "RES-FQDN",
        Arc::new(NetworkObjectGroup {
            name: "RES-FQDN".into(),
            prefixes: vec![],
            ipv6_prefixes: vec![],
            nested_groups: vec![],
            fqdns: vec!["good.example.com".into()],
        }),
    );

    let mut r_web = ZonePolicyRule::new("web-filtered", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(443))
        .with_webfilter_profile("corp-web");
    r_web.dst_object_groups = str_set(&["RES-FQDN"]);

    let mut r_l7_cond = ZonePolicyRule::new("l7-app-rule", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(8443));
    r_l7_cond.applications = str_set(&["APP-GRP"]);
    r_l7_cond.dst_object_groups = str_set(&["UNRES-FQDN"]);

    let mut r_l7_deny = ZonePolicyRule::new("l7-deny-isdb", AclAction::Deny)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(9000));
    r_l7_deny.internet_services = str_set(&["Unknown-SaaS-App"]);

    let mut r_neg = ZonePolicyRule::new("negated-src-allow", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(80));
    r_neg.src_prefixes = vec!["10.1.0.99/32".parse().expect("pfx")];
    r_neg.negate_src_addresses = true;

    let r_shadowed = ZonePolicyRule::new("shadowed-http", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(80));

    let mut r_disabled = ZonePolicyRule::new("disabled-rule", AclAction::Deny)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    r_disabled.enabled = false;

    fw.security_mut().zone_policies.extend([
        Arc::new(r_web),
        Arc::new(r_l7_cond),
        Arc::new(r_l7_deny),
        Arc::new(r_neg),
        Arc::new(r_shadowed),
        Arc::new(r_disabled),
    ]);

    assert_eq!(
        resolve_local_accept_zone(&fw, DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))),
        Some("trust")
    );
    assert_eq!(
        resolve_local_accept_zone(&fw, DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))),
        Some("junos-host")
    );

    let mut fw_a = NeutralDeviceConfig::from_model(fw.clone());
    fw_a.vendor_ext_mut(Platform::Generic)
        .data_mut()
        .extra_attributes
        .insert("ha_group".into(), "ha-1".into());
    let mut fw_b = NeutralDeviceConfig::from_model(fw.clone());
    fw_b.vendor_ext_mut(Platform::Generic)
        .data_mut()
        .extra_attributes
        .insert("ha_group".into(), "ha-1".into());

    let mut resolutions = RuntimeResolutions::new();
    resolutions.insert_fqdn(
        "good.example.com",
        vec!["10.2.0.50/32".parse().expect("pfx")],
    );
    let snap = NetworkSnapshot::new()
        .with_device("fw-a", fw_a)
        .with_device("fw-b", fw_b);

    let mut sessions = FirewallSessionTable::new();

    // Webfilter Block vs Allow with L7FlowContext
    let https_flow = tcp_v4_flow("10.1.0.10", "10.2.0.50", 50000, 443);
    let bad_l7 = L7FlowContext::with_host("malware.bad.example");
    let (dec_blk, _) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-a",
        &fw,
        "trust",
        "untrust",
        https_flow,
        Some(&mut sessions),
        Some(&resolutions),
        Some(&bad_l7),
        Some(L7AssumptionMode::Optimistic),
    );
    assert_eq!(dec_blk.action, AclAction::Deny);

    let good_l7 = L7FlowContext::with_host("app.example.com");
    let (dec_ok, _) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-a",
        &fw,
        "trust",
        "untrust",
        https_flow,
        Some(&mut sessions),
        Some(&resolutions),
        Some(&good_l7),
        Some(L7AssumptionMode::Optimistic),
    );
    assert_eq!(dec_ok.action, AclAction::Permit);

    // HA synced return session hit on fw-b!
    let ret_flow = build_return_flow(https_flow);
    let (dec_ret, _) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-b",
        &fw,
        "untrust",
        "trust",
        ret_flow,
        Some(&mut sessions),
        Some(&resolutions),
        None,
        Some(L7AssumptionMode::Optimistic),
    );
    assert_eq!(dec_ret.action, AclAction::Permit);
    assert!(dec_ret.matched_session);

    // Conditional L7 match: Optimistic vs Conservative on Permit & Deny rules
    let app_flow = tcp_v4_flow("10.1.0.10", "198.51.100.77", 51000, 8443);
    let (opt_dec, opt_step) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-a",
        &fw,
        "trust",
        "untrust",
        app_flow,
        Some(&mut sessions),
        Some(&resolutions),
        None,
        Some(L7AssumptionMode::Optimistic),
    );
    assert_eq!(opt_dec.action, AclAction::Permit);
    assert!(matches!(
        opt_step,
        Some(TraceHopStep::ConditionalL7Match {
            assumed_permit: true,
            ..
        })
    ));

    let (con_dec, con_step) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-a",
        &fw,
        "trust",
        "untrust",
        app_flow,
        Some(&mut sessions),
        Some(&resolutions),
        None,
        Some(L7AssumptionMode::Conservative),
    );
    assert_eq!(con_dec.action, AclAction::Deny);
    assert!(matches!(
        con_step,
        Some(TraceHopStep::ConditionalL7Match {
            assumed_permit: false,
            ..
        })
    ));

    let isdb_flow = tcp_v4_flow("10.1.0.10", "198.51.100.88", 51001, 9000);
    let (opt_deny_skip, _) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-a",
        &fw,
        "trust",
        "untrust",
        isdb_flow,
        None,
        Some(&resolutions),
        None,
        Some(L7AssumptionMode::Optimistic),
    );
    assert_eq!(opt_deny_skip.action, AclAction::Deny); // default inter-zone deny
    let (con_deny, con_deny_step) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-a",
        &fw,
        "trust",
        "untrust",
        isdb_flow,
        None,
        Some(&resolutions),
        None,
        Some(L7AssumptionMode::Conservative),
    );
    assert_eq!(con_deny.action, AclAction::Deny);
    assert!(con_deny_step.is_some());

    // Intra-zone default action
    let (intra_dec, _) = evaluate_zone_pair_full(
        Some(&snap),
        "fw-a",
        &fw,
        "trust",
        "trust",
        app_flow,
        None,
        None,
        None,
        Some(L7AssumptionMode::Optimistic),
    );
    assert_eq!(intra_dec.action, AclAction::Permit);

    // CBAC session matching
    let cbac = CbacSessionEntry {
        node: "fw-a".into(),
        inspected_iface: "eth1".into(),
        inspected_on_egress: true,
        src_ip: https_flow.src_ip,
        dst_ip: https_flow.dst_ip,
        ip_protocol: https_flow.ip_protocol,
        src_port: https_flow.src_port,
        dst_port: https_flow.dst_port,
        group_name: "CBAC1".into(),
    };
    assert!(cbac.matches_return("fw-a", "eth1", true, ret_flow));
    assert!(!cbac.matches_return("fw-b", "eth1", true, ret_flow));
    assert!(!cbac.matches_return("fw-a", "eth1", false, ret_flow));

    // BDD compilation + shadowed zone-policy reachability
    let mut arena = BddArena::new();
    let compiled = compile_zone_policy_to_bdds_with_resolutions(
        &mut arena,
        &fw,
        "trust",
        "untrust",
        Some(&resolutions),
    )
    .expect("compile zone bdds");
    assert!(!compiled.permit_bdd.is_false());
    let shadowed = zone_policy_line_reachability_with_resolutions(
        &mut arena,
        &fw,
        "trust",
        "untrust",
        Some(&resolutions),
    )
    .expect("zone reachability");
    assert!(!shadowed.is_empty());
}

// =============================================================================
// Cluster 4: nat_pbr.rs (Negated OGs, Route-map NAT, Reversible DNAT, PBR v4/v6)
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_nat_pbr_reversible_routemap_object_groups_and_symbolic() {
    use hier_config_dataplane::nat_pbr::{
        ResolvedPbrAction, apply_concrete_nat, eval_concrete_pbr, eval_concrete_pbr_detailed,
        expand_ipv6_object_groups, expand_ipv6_object_groups_with_resolutions,
        partition_symbolic_nat, partition_symbolic_pbr, resolve_network_object_group,
        resolve_network_object_group_v4_with_resolutions,
        resolve_network_object_group_v6_with_resolutions, resolve_service_object_group,
        symbolic_rewrite_ipv4, symbolic_rewrite_ipv6,
    };
    use hier_config_ir::{
        PbrEntry, PbrNextHop, PbrPolicy, PrefixList, PrefixListEntry, RoutePolicy,
        RoutePolicyAction, RoutePolicyStatement,
    };

    let mut cfg = NeutralConfig::new().with_hostname("nat-pbr-r1");
    cfg.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0")
            .with_ipv4_address("10.1.0.1/24".parse().expect("v4"))
            .with_ipv6_address("2001:db8:1::1/64".parse().expect("v6")),
    );
    cfg.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1")
            .with_ipv4_address("198.51.100.1/24".parse().expect("v4"))
            .with_ipv6_address("2001:db8:100::1/64".parse().expect("v6")),
    );
    cfg.interfaces.insert(
        "eth2".into(),
        NeutralInterface::new("eth2")
            .with_ipv4_address("10.2.0.1/24".parse().expect("v4"))
            .with_vrf("ALT"),
    );

    // Object groups with IPv4, IPv6, FQDN, and !negated complement tests
    cfg.security_mut().network_object_groups.insert(
        "CORP-NET",
        Arc::new(NetworkObjectGroup {
            name: "CORP-NET".into(),
            prefixes: vec!["10.1.0.0/24".parse().expect("v4")],
            ipv6_prefixes: vec!["2001:db8:1::/64".parse().expect("v6")],
            fqdns: vec!["host.corp.local".into()],
            nested_groups: vec![],
        }),
    );
    cfg.security_mut().service_object_groups.insert(
        "WEB-SVC",
        Arc::new(ServiceObjectGroup {
            name: "WEB-SVC".into(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: vec![],
                dst_ports: vec![PortRange::single(443)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: vec![],
        }),
    );

    let mut resolutions = RuntimeResolutions::new();
    resolutions.insert_fqdn(
        "host.corp.local",
        vec![
            "10.1.99.5/32".parse().expect("v4"),
            "2001:db8:99::5/128".parse().expect("v6"),
        ],
    );
    assert_eq!(resolve_network_object_group(&cfg, "CORP-NET").len(), 1);
    assert_eq!(
        resolve_network_object_group_v4_with_resolutions(&cfg, "CORP-NET", Some(&resolutions))
            .len(),
        2
    );
    assert_eq!(
        resolve_network_object_group_v6_with_resolutions(&cfg, "CORP-NET", Some(&resolutions))
            .len(),
        2
    );
    // Complement (!CORP-NET) for IPv4 & IPv6
    assert!(!resolve_network_object_group_v4_with_resolutions(&cfg, "!CORP-NET", None).is_empty());
    assert!(!resolve_network_object_group_v6_with_resolutions(&cfg, "!CORP-NET", None).is_empty());
    assert_eq!(resolve_service_object_group(&cfg, "WEB-SVC").len(), 1);

    let v6_og_acl = Ipv6AccessList {
        name: "V6-OG".into(),
        lines: vec![Ipv6AclLine {
            action: AclAction::Permit,
            src_object_group: Some("CORP-NET".into()),
            service_object_group: Some("WEB-SVC".into()),
            ..Ipv6AclLine::new(AclAction::Permit)
        }],
    };
    assert_eq!(expand_ipv6_object_groups(&cfg, &v6_og_acl).lines.len(), 1);
    assert_eq!(
        expand_ipv6_object_groups_with_resolutions(&cfg, &v6_og_acl, Some(&resolutions))
            .lines
            .len(),
        2
    );

    // Reversible Route-Map NAT with ACL + Prefix-List + Not-Prefix-List + Pool
    cfg.security_mut().ipv4_acls.insert(
        "NAT-ACL",
        IpAccessList {
            name: "NAT-ACL".into(),
            lines: vec![AclLine {
                action: AclAction::Permit,
                src_prefix: Some("10.1.0.0/24".parse().expect("v4")),
                dst_prefix: Some("203.0.113.0/24".parse().expect("v4")),
                protocol: IpProtocol::Tcp,
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );
    cfg.policy_mut().prefix_lists.insert(
        "PL-INSIDE",
        PrefixList {
            name: "PL-INSIDE".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "10.1.0.0/24".parse().expect("v4"),
                min_prefix_len: None,
                max_prefix_len: Some(32),
            }],
        },
    );
    cfg.policy_mut().prefix_lists.insert(
        "PL-EXCL",
        PrefixList {
            name: "PL-EXCL".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "10.1.0.250/32".parse().expect("v4"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_interfaces = vec!["eth1".into()];
    stmt.match_acls = vec!["NAT-ACL".into()];
    stmt.match_prefix_lists = vec!["PL-INSIDE".into()];
    stmt.match_not_prefix_lists = vec!["PL-EXCL".into()];
    cfg.policy_mut().route_policies.insert(
        "RM-NAT",
        RoutePolicy {
            name: "RM-NAT".into(),
            statements: vec![stmt],
        },
    );
    cfg.security_mut().nat_pools.insert(
        "NAT-POOL-1".into(),
        NatPool {
            name: "NAT-POOL-1".into(),
            start_ip: Ipv4Addr::new(198, 51, 100, 10),
            end_ip: Ipv4Addr::new(198, 51, 100, 20),
            prefix_len: 24,
        },
    );
    cfg.security_mut().nat_rules.push(NatRule {
        name: "rev-snat-rm".into(),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix: None,
        translated_prefix: None,
        ip_protocol: Some(6),
        match_port: None,
        translated_port: None,
        pool_name: Some("NAT-POOL-1".into()),
        interface: Some("eth1".into()),
        vrf: None,
        overload: false,
        match_route_map: Some("RM-NAT".into()),
        reversible: true,
    });
    // IPv6 NAT66 rule
    cfg.security_mut().nat_rules.push(NatRule {
        name: "nat66-static".into(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some("2001:db8:1::/64".parse().expect("v6")),
        translated_prefix: Some("2001:db8:200::/64".parse().expect("v6")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth1".into()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    // Concrete forward SNAT via route-map + reversible inbound DNAT
    let fwd = tcp_v4_flow("10.1.0.5", "203.0.113.10", 40000, 443);
    let snat_res = apply_concrete_nat(&cfg, DEFAULT_VRF, Some("eth1"), NatDirection::Source, fwd)
        .expect("forward route-map snat");
    assert_eq!(
        snat_res.translated_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
    );

    let inb = tcp_v4_flow("203.0.113.10", "198.51.100.15", 443, 40000);
    let rev_dnat = apply_concrete_nat(
        &cfg,
        DEFAULT_VRF,
        Some("eth1"),
        NatDirection::Destination,
        inb,
    )
    .expect("reversible inbound dnat");
    assert_eq!(
        rev_dnat.translated_ip,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5))
    );

    // Symbolic NAT partitioning (forward route-map SNAT + reversible inbound DNAT + IPv6 NAT66)
    let mut arena = BddArena::new();
    let v4_all = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4");
    let v6_all = HeaderSpace::encode_ipv6_only(&mut arena).expect("v6");
    let (snat_matches, _) = partition_symbolic_nat(
        &mut arena,
        &cfg,
        DEFAULT_VRF,
        Some("eth1"),
        NatDirection::Source,
        v4_all,
    )
    .expect("sym snat");
    assert!(!snat_matches.is_empty());
    let (dnat_matches, _) = partition_symbolic_nat(
        &mut arena,
        &cfg,
        DEFAULT_VRF,
        Some("eth1"),
        NatDirection::Destination,
        v4_all,
    )
    .expect("sym rev dnat");
    assert!(!dnat_matches.is_empty());

    let rw4 = symbolic_rewrite_ipv4(
        &mut arena,
        v4_all,
        NatDirection::Source,
        "198.51.100.0/24".parse().expect("v4"),
        24,
    )
    .expect("rw4");
    assert!(!rw4.is_false());
    let rw6 = symbolic_rewrite_ipv6(
        &mut arena,
        v6_all,
        NatDirection::Source,
        "2001:db8:200::/64".parse().expect("v6"),
        64,
    )
    .expect("rw6");
    assert!(!rw6.is_false());

    // PBR policy: bypass, drop, next-vrf, set-interface, default-next-hop, packet_length, IPv6
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        "172.16.0.0/16".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        },
    ));
    cfg.overlays_mut().pbr_policies.insert(
        "PBR-FULL".into(),
        PbrPolicy {
            name: "PBR-FULL".into(),
            entries: vec![
                PbrEntry {
                    name: Some("bypass-mgmt".into()),
                    sequence: Some(5),
                    bypass: true,
                    src_prefixes: vec!["10.1.0.2/32".parse().expect("v4")],
                    ..PbrEntry::default()
                },
                PbrEntry {
                    name: Some("drop-telnet".into()),
                    sequence: Some(10),
                    protocol: Some(IpProtocol::Tcp),
                    dst_ports: vec![PortRange::single(23)],
                    drop: true,
                    ..PbrEntry::default()
                },
                PbrEntry {
                    name: Some("next-vrf-alt".into()),
                    sequence: Some(20),
                    dscps: vec![46],
                    set_next_vrf: Some("ALT".into()),
                    ..PbrEntry::default()
                },
                PbrEntry {
                    name: Some("default-nh".into()),
                    sequence: Some(30),
                    packet_length_min: Some(100),
                    packet_length_max: Some(1500),
                    default_next_hop: true,
                    next_hops: vec![PbrNextHop::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))],
                    ..PbrEntry::default()
                },
                PbrEntry {
                    name: Some("set-iface".into()),
                    sequence: Some(40),
                    src_prefixes: vec!["10.1.0.0/24".parse().expect("v4")],
                    set_interface: Some("eth1".into()),
                    ..PbrEntry::default()
                },
            ],
        },
    );
    cfg.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .pbr_policy = Some("PBR-FULL".into());

    let snap =
        NetworkSnapshot::new().with_device("nat-pbr-r1", NeutralDeviceConfig::from_model(cfg));
    let dp = Dataplane::from_snapshot(&snap);

    // Bypass
    let f_bypass = tcp_v4_flow("10.1.0.2", "198.51.100.99", 40000, 443);
    assert!(eval_concrete_pbr(&dp, "nat-pbr-r1", DEFAULT_VRF, "eth0", f_bypass).is_none());
    // Drop
    let f_drop = tcp_v4_flow("10.1.0.5", "198.51.100.99", 40000, 23);
    assert!(matches!(
        eval_concrete_pbr(&dp, "nat-pbr-r1", DEFAULT_VRF, "eth0", f_drop),
        Some(ResolvedPbrAction::Drop)
    ));
    // Next-VRF via DSCP
    let f_vrf = tcp_v4_flow("10.1.0.5", "10.2.0.50", 40000, 443);
    let det_vrf = eval_concrete_pbr_detailed(
        &dp,
        "nat-pbr-r1",
        DEFAULT_VRF,
        "eth0",
        f_vrf,
        PacketMeta::with_dscp(46),
    );
    assert!(det_vrf.is_some());
    // Default-NH skipped when explicit FIB route exists (`172.16.1.1`) vs applied when no explicit route (`8.8.8.8`)
    let f_explicit = tcp_v4_flow("10.1.0.5", "172.16.1.1", 40000, 443);
    let _ = eval_concrete_pbr_detailed(
        &dp,
        "nat-pbr-r1",
        DEFAULT_VRF,
        "eth0",
        f_explicit,
        PacketMeta::default().with_packet_length(500),
    );
    let f_no_explicit = tcp_v4_flow("10.1.0.5", "8.8.8.8", 40000, 443);
    let _ = eval_concrete_pbr_detailed(
        &dp,
        "nat-pbr-r1",
        DEFAULT_VRF,
        "eth0",
        f_no_explicit,
        PacketMeta::default().with_packet_length(500),
    );

    // Symbolic PBR partitioning
    let (pbr_parts, _) =
        partition_symbolic_pbr(&mut arena, &dp, "nat-pbr-r1", DEFAULT_VRF, "eth0", v4_all)
            .expect("sym pbr");
    assert!(!pbr_parts.is_empty());
}
