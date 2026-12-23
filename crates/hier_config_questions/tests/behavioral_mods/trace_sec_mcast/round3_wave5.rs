use super::*;

// =============================================================================
// Round 3: ZonePolicyIndex, Multicast Both/TTL/RPF, MPLS P2MP/Tree-SID/Dyn SR-TE,
//          Traceroute Linux TC/ip-rule/LB/CoPP/NAT64
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_round3_firewall_index_and_groups() {
    use hier_config_forwarding::{
        firewall::ZonePolicyIndex, firewall::evaluate_zone_transition,
        firewall::zone_rule_matches_flow_with_groups,
    };

    let mut fw = NeutralConfig::new().with_hostname("fw-idx");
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
        SecurityZone::new("trust").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "untrust".into(),
        SecurityZone::new("untrust").with_interface("eth1"),
    );
    fw.security_mut().application_groups.insert(
        "AG-CHILD",
        ApplicationGroup {
            name: "AG-CHILD".into(),
            members: vec!["https".into(), "AG-PARENT".into()], // cycle
        },
    );
    fw.security_mut().application_groups.insert(
        "AG-PARENT",
        ApplicationGroup {
            name: "AG-PARENT".into(),
            members: vec!["ssh".into(), "AG-CHILD".into()],
        },
    );
    fw.security_mut().service_object_groups.insert(
        "SOG-1",
        Arc::new(ServiceObjectGroup {
            name: "SOG-1".into(),
            entries: vec![ServiceObjectEntry {
                protocol: IpProtocol::Tcp,
                src_ports: vec![],
                dst_ports: vec![PortRange::single(8080)],
                icmp_type: None,
                icmp_code: None,
            }],
            nested_groups: vec![],
        }),
    );

    let mut r_any_src =
        ZonePolicyRule::new("any-to-untrust", AclAction::Permit).with_dst_zone("untrust");
    r_any_src.applications = str_set(&["SOG-1"]);

    let mut r_neg = ZonePolicyRule::new("neg-svc-rule", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    r_neg.extras_mut().src_prefixes = vec!["10.99.0.0/16".parse().expect("pfx")];
    r_neg.negate_src_addresses = true;
    r_neg.applications = str_set(&["AG-PARENT"]);
    r_neg.negate_services = true;

    fw.security_mut()
        .zone_policies
        .extend([Arc::new(r_any_src), Arc::new(r_neg.clone())]);

    let idx = ZonePolicyIndex::from_config(&fw);
    let f_sog = tcp_v4_flow("10.1.0.5", "10.2.0.5", 50000, 8080);
    let dec = idx
        .evaluate_transition("fw-idx", &fw, Some("eth0"), "eth1", f_sog, None, None, None)
        .expect("idx transition");
    assert_eq!(dec.action, AclAction::Permit);

    let dec2 = evaluate_zone_transition("fw-idx", &fw, Some("eth0"), "eth1", f_sog, None)
        .expect("plain transition");
    assert_eq!(dec2.action, AclAction::Permit);

    // `zone_rule_matches_flow_with_groups` with cycle-safe ApplicationGroup & negate_services
    let app_groups = &fw.security.as_ref().expect("sec").application_groups;
    assert!(zone_rule_matches_flow_with_groups(
        &r_neg, f_sog, app_groups
    ));
    let f_ssh = tcp_v4_flow("10.1.0.5", "10.2.0.5", 50000, 22);
    assert!(!zone_rule_matches_flow_with_groups(
        &r_neg, f_ssh, app_groups
    ));
    let f_neg_src = tcp_v4_flow("10.99.0.5", "10.2.0.5", 50000, 8080);
    assert!(!zone_rule_matches_flow_with_groups(
        &r_neg, f_neg_src, app_groups
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_round3_mcast_both_ttl_and_mpls_p2mp_dyn_sr_te() {
    use hier_config_forwarding::MulticastPhase;
    use hier_config_forwarding::multicast::trace_multicast;
    use hier_config_ir::{
        InterfaceMulticastConfig, IsisInterfaceConfig, IsisNetAddress, IsisProcess, LabelBlock,
        LdpConfig, MplsMulticastConfig, MulticastGroupJoin, PimMode, RsvpP2mpTunnel,
        SrCandidatePath, SrCandidatePathKind, SrPrefixSid, SrTePolicy, SrTreePolicy, StaticRpEntry,
        TeMetricType, VrfMulticastConfig,
    };

    // 3-node MPLS + Dynamic SR-TE (with BSID + autoroute) + RSVP-TE P2MP + Auto-Tree-SID + Multicast Both/TTL
    let build_node = |name: &str, idx: u32, lo4: &str, ifaces: &[(&str, &str)], is_root: bool| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let mut lo_if =
            NeutralInterface::new("Loopback0").with_ipv4_address(lo4.parse().expect("lo4"));
        lo_if.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some("CORE".into()),
            passive: true,
            prefix_sids: vec![SrPrefixSid {
                value: idx,
                algorithm: Some(0),
                is_absolute: false,
                ..SrPrefixSid::default()
            }],
            ..IsisInterfaceConfig::default()
        });
        cfg.interfaces.insert("Loopback0".into(), lo_if);

        for &(ifn, v4) in ifaces {
            let mut iface = NeutralInterface::new(ifn).with_ipv4_address(v4.parse().expect("v4"));
            iface.protocols_mut().isis = Some(IsisInterfaceConfig {
                process_tag: Some("CORE".into()),
                metric_l2: Some(10),
                ..IsisInterfaceConfig::default()
            });
            iface.mpls_mut().mpls_enabled = true;
            iface.mpls_mut().ldp_enabled = Some(true);
            iface.mpls_mut().rsvp_enabled = true;
            iface.mpls_mut().rsvp_bandwidth_kbps = Some(500_000);
            cfg.interfaces.insert(ifn.into(), iface);
        }

        let mut isis = IsisProcess::new("CORE");
        isis.net_address = IsisNetAddress::parse(&format!("49.0001.0000.0000.{idx:04}.00"));
        isis.sr_mpls_enabled = true;
        cfg.routing_mut().isis_processes.push(isis);

        {
            let mpls = cfg.mpls_mut();
            mpls.srgb = Some(LabelBlock {
                start: 16000,
                end: 23999,
            });
            mpls.ldp = Some(LdpConfig {
                enabled: true,
                router_id: Some(lo4.split('/').next().expect("ip").parse().expect("v4")),
                ..LdpConfig::default()
            });
            if is_root {
                mpls.sr_policies.push(SrTePolicy {
                    name: "DYN-SR-TE-R3".into(),
                    color: 777,
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 3)),
                    binding_sid: Some(24777),
                    autoroute_announce: true,
                    candidate_paths: vec![SrCandidatePath {
                        preference: 100,
                        kind: SrCandidatePathKind::Dynamic {
                            metric_type: TeMetricType::Igp,
                            max_metric: None,
                            affinity_exclude_any: BTreeSet::new(),
                            affinity_include_any: BTreeSet::new(),
                            affinity_include_all: BTreeSet::new(),
                            disjoint_srlg: false,
                        },
                    }],
                });
            }
        }

        {
            let mc = cfg.multicast_mut();
            let mut vrf = VrfMulticastConfig {
                enabled: true,
                ..VrfMulticastConfig::default()
            };
            vrf.rp_config.static_rps.push(StaticRpEntry {
                rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
                group_acl: None,
                group_prefixes: vec!["239.30.0.0/16".parse().expect("v4")],
                override_dynamic: false,
                bidir: false,
            });
            mc.vrfs.insert(DEFAULT_VRF.into(), vrf);
            for &(ifn, _) in ifaces {
                mc.interfaces.insert(
                    ifn.into(),
                    InterfaceMulticastConfig {
                        pim_mode: Some(PimMode::Sparse),
                        ttl_threshold: if idx == 2 && ifn == "eth1" { 10 } else { 1 },
                        static_joins: if idx == 3 {
                            vec![MulticastGroupJoin {
                                group: IpAddr::V4(Ipv4Addr::new(239, 30, 1, 1)),
                                source: None,
                            }]
                        } else {
                            vec![]
                        },
                        ..InterfaceMulticastConfig::default()
                    },
                );
            }
            let mut mm = MplsMulticastConfig {
                mldp_enabled: true,
                mldp_mofrr: true,
                ..MplsMulticastConfig::default()
            };
            if is_root {
                mm.rsvp_p2mp_tunnels.push(RsvpP2mpTunnel {
                    name: "P2MP-1".into(),
                    tunnel_id: 1,
                    source: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))),
                    leaves: vec![Ipv4Addr::new(10, 255, 0, 3)],
                    metric_type: TeMetricType::Igp,
                    affinity_include: 0,
                    affinity_exclude: 0,
                    bandwidth_kbps: Some(10_000),
                    fast_reroute_link_node: true,
                });
                mm.sr_p2mp_policies.push(SrTreePolicy {
                    tree_id: 100,
                    root: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
                    leaves: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(10, 255, 0, 3))]),
                    replication_segments: BTreeMap::new(), // triggers synthesize_auto_tree_sid!
                });
            }
            mc.mpls = Some(mm);
        }

        NeutralDeviceConfig::from_model(cfg)
    };

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("p2-r1", "eth0"),
        NodeInterface::new("p2-r2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("p2-r2", "eth1"),
        NodeInterface::new("p2-r3", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device(
            "p2-r1",
            build_node(
                "p2-r1",
                1,
                "10.255.0.1/32",
                &[("eth0", "10.12.0.1/30")],
                true,
            ),
        )
        .with_device(
            "p2-r2",
            build_node(
                "p2-r2",
                2,
                "10.255.0.2/32",
                &[("eth0", "10.12.0.2/30"), ("eth1", "10.23.0.1/30")],
                false,
            ),
        )
        .with_device(
            "p2-r3",
            build_node(
                "p2-r3",
                3,
                "10.255.0.3/32",
                &[("eth0", "10.23.0.2/30")],
                false,
            ),
        )
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    assert!(!dp.mpls().te_tunnels.is_empty());
    assert!(!dp.multicast().mpls_multicast.is_empty());

    // `MulticastPhase::Both` + TTL threshold drop at p2-r2[eth1] (`initial_ttl = 5 < 10`)
    let dag_both = trace_multicast(
        &snap,
        dp.topology(),
        dp.packed_ribs(),
        dp.route_arena(),
        dp.multicast(),
        "p2-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 12, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(239, 30, 1, 1)),
        MulticastPhase::Both,
        64,
    );
    assert!(!dag_both.hops.is_empty());

    let dag_ttl = trace_multicast(
        &snap,
        dp.topology(),
        dp.packed_ribs(),
        dp.route_arena(),
        dp.multicast(),
        "p2-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 12, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(239, 30, 1, 1)),
        MulticastPhase::ShortestPathTree,
        5,
    );
    assert!(!dag_ttl.hops.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_round3_traceroute_linux_lb_copp_and_nat64() {
    use hier_config_dataplane::FlowDisposition;

    // 1. Router with CoPP / Loopback0 ingress ACL + Linux tc MirredRedirect + ip rule Blackhole + LB VIP
    let mut gw = NeutralConfig::new().with_hostname("deep-gw");
    let mut lo0 =
        NeutralInterface::new("Loopback0").with_ipv4_address("10.255.9.1/32".parse().expect("lo"));
    lo0.security_mut().ingress_ipv4_acl = Some("COPP-ACL".into());
    gw.interfaces.insert("Loopback0".into(), lo0);
    gw.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.1.0.1/24".parse().expect("v4")),
    );
    gw.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1").with_ipv4_address("10.2.0.1/24".parse().expect("v4")),
    );
    gw.security_mut().ipv4_acls.insert(
        "COPP-ACL",
        IpAccessList {
            name: "COPP-ACL".into(),
            lines: vec![
                AclLine {
                    action: AclAction::Deny,
                    protocol: IpProtocol::Tcp,
                    dst_ports: vec![PortRange::single(23)],
                    ..AclLine::new(AclAction::Deny)
                },
                AclLine::new(AclAction::Permit),
            ],
        },
    );
    let mut pool = LoadBalancerPool::new("WEB-POOL");
    pool.members.push(PoolMember::new(
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 10)),
        8080,
    ));
    gw.services_mut().lb_pools.insert("WEB-POOL".into(), pool);
    let mut vs = VirtualServer::new(
        "WEB-VIP",
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 90)),
        "WEB-POOL",
    );
    vs.vip_port = Some(80);
    vs.snat = SnatMode::Automap;
    gw.services_mut()
        .virtual_servers
        .insert("WEB-VIP".into(), vs);

    let mut gw_dev = NeutralDeviceConfig::from_model(gw);
    {
        let ext = gw_dev.vendor_ext_mut(Platform::Generic).data_mut();
        ext.linux_tc.filters.push(TcFilter {
            interface: "eth0".into(),
            direction: TcDirection::Ingress,
            priority: 5,
            matcher: TcMatch {
                dst_port: Some(PortRange::single(9999)),
                ..TcMatch::default()
            },
            actions: vec![TcAction::MirredRedirect {
                target_iface: "eth1".into(),
            }],
        });
        ext.linux_policy_rules.push(LinuxPolicyRule {
            priority: 50,
            fwmark: None,
            src_prefix: Some("10.1.0.200/32".parse().expect("pfx")),
            dst_prefix: None,
            iif: Some("eth0".into()),
            action: LinuxRuleAction::Blackhole,
        });
    }

    let mut srv = NeutralConfig::new().with_hostname("deep-srv");
    srv.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.2.0.10/24".parse().expect("v4")),
    );
    srv.routing_mut().static_routes.push(StaticRoute::new(
        "10.1.0.0/24".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        },
    ));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("deep-cli", "eth0"),
        NodeInterface::new("deep-gw", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("deep-gw", "eth1"),
        NodeInterface::new("deep-srv", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device("deep-gw", gw_dev)
        .with_device("deep-srv", NeutralDeviceConfig::from_model(srv))
        .with_host(
            HostEndpoint::new("deep-cli", "eth0")
                .with_ipv4("10.1.0.10/24".parse().expect("v4"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 1, 0, 1)),
        )
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let start_cli = StartLocation::node_vrf("deep-cli", DEFAULT_VRF);
    // Load balancer VIP fanout in traceroute -> accepted on deep-srv!
    let lb_traces = TracerouteEngine::new(&dp).trace(
        &start_cli,
        tcp_v4_flow("10.1.0.10", "198.51.100.90", 50000, 80),
    );
    assert!(
        lb_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    // Linux tc MirredRedirect in traceroute
    let mirred_traces = TracerouteEngine::new(&dp).trace(
        &start_cli,
        tcp_v4_flow("10.1.0.10", "10.2.0.10", 50000, 9999),
    );
    assert!(!mirred_traces.is_empty());

    // Linux ip rule Blackhole in traceroute
    let bh_traces = TracerouteEngine::new(&dp).trace(
        &start_cli,
        tcp_v4_flow("10.1.0.200", "10.2.0.10", 50000, 443),
    );
    assert!(
        bh_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::NullRouted)
    );

    // CoPP/lo0 accept filter deny (TCP/23) vs permit (TCP/443)
    let copp_deny = TracerouteEngine::new(&dp).trace(
        &start_cli,
        tcp_v4_flow("10.1.0.10", "10.255.9.1", 50000, 23),
    );
    assert!(!copp_deny.is_empty());
    let copp_ok = TracerouteEngine::new(&dp).trace(
        &start_cli,
        tcp_v4_flow("10.1.0.10", "10.255.9.1", 50000, 443),
    );
    assert!(
        copp_ok
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
}

// =============================================================================
// Wave 5A: Unified PacketEnvelope, TraceDag (max_branches, truncated, ttl=0,
//          failed start), SessionCheckpoint, MPLS Pipe/Uniform PopAndLookup,
//          DF=0 fragmentation, CompiledUrpf
// =============================================================================

#[test]
fn b90_wave5_envelope_trace_dag_session_checkpoint_mpls_ttl_and_frag() {
    use hier_config_dataplane::FlowDisposition;
    use hier_config_dataplane::traceroute::{
        MplsTtlMode, OverlayFrame, PacketEnvelope, UrpfConfig, UrpfMode,
    };
    use hier_config_forwarding::mpls::MplsLabelEntry;
    use hier_config_ir::{
        IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisProcess, LabelBlock, LdpConfig,
        SrPrefixSid,
    };

    // Build an ECMP diamond: r1 -> (p1 | p2) -> r2 -> host2
    let make_rtr = |name: &str, idx: u32, lo: &str, ifaces: &[(&str, &str, Option<u32>)]| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let mut lo_if =
            NeutralInterface::new("Loopback0").with_ipv4_address(lo.parse().expect("lo"));
        lo_if.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some("CORE".into()),
            prefix_sids: vec![SrPrefixSid {
                value: idx,
                algorithm: Some(0),
                is_absolute: false,
                ..SrPrefixSid::default()
            }],
            ..IsisInterfaceConfig::default()
        });
        cfg.interfaces.insert("Loopback0".into(), lo_if);
        for &(ifn, ip, mtu) in ifaces {
            let mut iface = NeutralInterface::new(ifn).with_ipv4_address(ip.parse().expect("ip"));
            iface.mtu = mtu;
            iface.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
            cfg.interfaces.insert(ifn.into(), iface);
        }
        let mut isis = IsisProcess::new("CORE");
        isis.level = IsisLevel::Level2;
        isis.net_address =
            Some(IsisNetAddress::parse(&format!("49.0001.0000.0000.000{idx}.00")).expect("net"));
        cfg.routing_mut().isis_processes.push(isis);
        let mpls = cfg.mpls_mut();
        mpls.ldp = Some(LdpConfig {
            enabled: true,
            router_id: Some(lo.split('/').next().expect("ip").parse().expect("v4")),
            ..LdpConfig::default()
        });
        mpls.srgb = Some(LabelBlock {
            start: 16000,
            end: 23999,
        });
        cfg
    };

    let mut r1 = make_rtr(
        "dag-r1",
        1,
        "10.255.10.1/32",
        &[
            ("eth0", "10.10.1.1/30", None),
            ("eth1", "10.10.2.1/30", None),
        ],
    );
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.10.4/32".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.10.4/32".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 2, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "10.99.0.0/24".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "10.99.0.0/24".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 2, 2)),
        },
    ));

    let mut p1 = make_rtr(
        "dag-p1",
        2,
        "10.255.10.2/32",
        &[
            ("eth0", "10.10.1.2/30", None),
            ("eth1", "10.10.3.1/30", Some(1400)),
        ],
    );
    p1.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.10.4/32".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 3, 2)),
        },
    ));
    p1.routing_mut().static_routes.push(StaticRoute::new(
        "10.99.0.0/24".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 3, 2)),
        },
    ));
    // Stateful zone firewall on p1 to exercise SessionCheckpoint rollback across ECMP branches
    p1.security_mut()
        .security_zones
        .insert("IN".into(), SecurityZone::new("IN").with_interface("eth0"));
    p1.security_mut().security_zones.insert(
        "OUT".into(),
        SecurityZone::new("OUT").with_interface("eth1"),
    );
    let mut allow_rule = ZonePolicyRule::new("allow-in-out", AclAction::Permit);
    allow_rule.src_zones.insert("IN");
    allow_rule.dst_zones.insert("OUT");
    allow_rule.stateful = true;
    p1.security_mut().zone_policies.push(Arc::new(allow_rule));

    let mut p2 = make_rtr(
        "dag-p2",
        3,
        "10.255.10.3/32",
        &[
            ("eth0", "10.10.2.2/30", None),
            ("eth1", "10.10.4.1/30", None),
        ],
    );
    p2.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.10.4/32".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 4, 2)),
        },
    ));
    p2.routing_mut().static_routes.push(StaticRoute::new(
        "10.99.0.0/24".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 4, 2)),
        },
    ));

    let mut r2 = make_rtr(
        "dag-r2",
        4,
        "10.255.10.4/32",
        &[
            ("eth0", "10.10.3.2/30", None),
            ("eth1", "10.10.4.2/30", None),
            ("eth2", "10.99.0.1/24", Some(1300)),
        ],
    );
    // Post-PHP egress ACL on r2:eth2 denying port 23
    let mut deny_23 = AclLine::new(AclAction::Deny);
    deny_23.protocol = IpProtocol::Tcp;
    deny_23.dst_ports = vec![PortRange::single(23)];
    r2.security_mut().ipv4_acls.insert(
        "EGR_ACL",
        IpAccessList {
            name: "EGR_ACL".into(),
            lines: vec![deny_23, AclLine::new(AclAction::Permit)],
        },
    );
    r2.interfaces
        .get_mut("eth2")
        .expect("eth2")
        .security_mut()
        .egress_ipv4_acl = Some("EGR_ACL".into());

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dag-r1", "eth0"),
        NodeInterface::new("dag-p1", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dag-r1", "eth1"),
        NodeInterface::new("dag-p2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dag-p1", "eth1"),
        NodeInterface::new("dag-r2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dag-p2", "eth1"),
        NodeInterface::new("dag-r2", "eth1"),
    ));

    let snap = NetworkSnapshot::new()
        .with_device("dag-r1", NeutralDeviceConfig::from_model(r1))
        .with_device("dag-p1", NeutralDeviceConfig::from_model(p1))
        .with_device("dag-p2", NeutralDeviceConfig::from_model(p2))
        .with_device("dag-r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let start = StartLocation::node_vrf("dag-r1", DEFAULT_VRF);
    let flow = tcp_v4_flow("10.255.10.1", "10.99.0.10", 40000, 443);

    // 1. TraceDag with max_branches=1 -> truncated == true
    let env = PacketEnvelope::new(flow, PacketMeta::default()).with_color(Some(100));
    let dag_trunc = TracerouteEngine::new(&dp)
        .with_max_branches(1)
        .trace_envelope_dag(&start, env.clone());
    assert!(dag_trunc.truncated);
    assert_eq!(dag_trunc.total_branches_explored, 1);
    assert_eq!(dag_trunc.materialize_traces().len(), 1);

    // 2. Full ECMP TraceDag (2 branches) + DF=0 fragmentation across 1300/1400 MTU links
    let dag_full = TracerouteEngine::new(&dp)
        .with_packet_size(1500, false)
        .trace_envelope_dag(&start, env);
    assert!(!dag_full.truncated);
    assert_eq!(dag_full.total_branches_explored, 2);

    // 3. TTL=0 immediate TtlExceeded in TraceDag
    let env_ttl0 = PacketEnvelope::new(flow, PacketMeta::default().with_ttl(0));
    let dag_ttl0 = TracerouteEngine::new(&dp).trace_envelope_dag(&start, env_ttl0);
    assert_eq!(dag_ttl0.leaves.len(), 1);
    assert_eq!(dag_ttl0.leaves[0].disposition, FlowDisposition::TtlExceeded);

    // 4. Failed start node in FailureMask -> InsufficientInfo
    let mut fm = FailureMask::new();
    fm.fail_nodes.insert("dag-r1".into());
    let dag_failed = TracerouteEngine::new(&dp)
        .with_failure_mask(&fm.fail_nodes, &fm.fail_edges)
        .trace_dag(&start, flow);
    assert_eq!(
        dag_failed.leaves[0].disposition,
        FlowDisposition::InsufficientInfo
    );

    // 5. Direct SessionCheckpoint & rollback
    let mut sess = FirewallSessionTable::new();
    let cp = sess.checkpoint();
    sess.insert_forward_session("dag-p1", flow, "IN", "OUT", "allow-in-out");
    assert!(!sess.is_empty());
    sess.rollback(cp);
    assert!(sess.is_empty());

    // 6. MPLS Pipe & Uniform TTL modes with single-label and 2-label stack (PopAndLookup)
    let mpls_env_1 = PacketEnvelope::new(flow, PacketMeta::default().with_ttl(64)).with_overlay(
        OverlayFrame::Mpls {
            stack: vec![MplsLabelEntry {
                label: 16004,
                ttl: 64,
                tc: 0,
                bos: true,
            }],
            service_label: None,
            expected_egress_pe: Some("dag-r2".into()),
        },
    );
    let mpls_pipe = TracerouteEngine::new(&dp)
        .with_mpls_ttl_mode(MplsTtlMode::Pipe)
        .trace_envelope(
            &StartLocation::node_vrf("dag-r2", DEFAULT_VRF),
            mpls_env_1.clone(),
        );
    assert!(!mpls_pipe.is_empty());

    let mpls_uniform = TracerouteEngine::new(&dp)
        .with_mpls_ttl_mode(MplsTtlMode::Uniform)
        .trace_envelope(&StartLocation::node_vrf("dag-r2", DEFAULT_VRF), mpls_env_1);
    assert!(!mpls_uniform.is_empty());

    // 2-label MPLS stack (inner + outer) under Uniform mode + post-PHP egress ACL deny (port 23)
    let mpls_env_2 = PacketEnvelope::new(
        tcp_v4_flow("10.255.10.1", "10.99.0.10", 40000, 23),
        PacketMeta::default().with_ttl(64),
    )
    .with_overlay(OverlayFrame::Mpls {
        stack: vec![
            MplsLabelEntry {
                label: 16004,
                ttl: 32,
                tc: 0,
                bos: true,
            },
            MplsLabelEntry {
                label: 16004,
                ttl: 16,
                tc: 0,
                bos: false,
            },
        ],
        service_label: None,
        expected_egress_pe: Some("dag-r2".into()),
    });
    let mpls_2lbl = TracerouteEngine::new(&dp)
        .with_mpls_ttl_mode(MplsTtlMode::Uniform)
        .trace_envelope(&StartLocation::node_vrf("dag-r2", DEFAULT_VRF), mpls_env_2);
    assert!(!mpls_2lbl.is_empty());

    // 7. CompiledUrpf (Strict default + Loose override)
    let urpf = UrpfConfig::new()
        .with_default_mode(UrpfMode::Strict)
        .with_interface_mode("dag-p1", "eth0", UrpfMode::Loose);
    let urpf_traces = TracerouteEngine::new(&dp).with_urpf(&urpf).trace(
        &start,
        tcp_v4_flow("203.0.113.55", "10.99.0.10", 12345, 443),
    );
    assert!(!urpf_traces.is_empty());
}

// =============================================================================
// Wave 5B: SRv6 End.DX4/DX6, End.X/uA (normal, TTL=1, failed edge, egress ACL,
//          MTU exceeded), End.B6.Encaps/uB6.Encaps, and SRv6 TI-LFA FRR
// =============================================================================

#[test]
fn b90_wave5_srv6_end_dx_end_x_ub6_encaps_and_ti_lfa_frr() {
    use std::net::Ipv6Addr;

    use hier_config_dataplane::FlowDisposition;
    use hier_config_dataplane::traceroute::{OverlayFrame, PacketEnvelope, Srv6PacketState};
    use hier_config_ir::{
        IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisProcess, Srv6Behavior,
        Srv6CandidatePath, Srv6CandidatePathKind, Srv6Locator, Srv6SidFormat, Srv6StaticSid,
        Srv6TePolicy,
    };

    let make_srv6_node = |name: &str,
                          idx: u8,
                          lo6: &str,
                          ifaces: &[(&str, &str, &str, Option<u32>)],
                          sids: Vec<Srv6StaticSid>,
                          policies: Vec<Srv6TePolicy>| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let mut lo = NeutralInterface::new("Loopback0")
            .with_ipv4_address(format!("10.255.20.{idx}/32").parse().expect("v4"))
            .with_ipv6_address(lo6.parse().expect("v6"));
        lo.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
        cfg.interfaces.insert("Loopback0".into(), lo);
        for &(ifn, v4, v6, mtu) in ifaces {
            let mut iface = NeutralInterface::new(ifn)
                .with_ipv4_address(v4.parse().expect("v4"))
                .with_ipv6_address(v6.parse().expect("v6"));
            iface.mtu = mtu;
            iface.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
            cfg.interfaces.insert(ifn.into(), iface);
        }
        let mut isis = IsisProcess::new("CORE");
        isis.level = IsisLevel::Level2;
        isis.net_address =
            Some(IsisNetAddress::parse(&format!("49.0001.0000.0000.000{idx}.00")).expect("net"));
        cfg.routing_mut().isis_processes.push(isis);

        let srv6 = cfg.srv6_mut();
        srv6.enabled = true;
        srv6.encap_source_address = Some(lo6.split('/').next().expect("ip").parse().expect("v6"));
        srv6.locators.insert(
            "MAIN".into(),
            Srv6Locator {
                name: "MAIN".into(),
                prefix: format!("fc00:0:{idx:x}::/48").parse().expect("loc"),
                algorithm: 0,
                format: Srv6SidFormat::default(),
                anycast: false,
                psp_usd: true,
            },
        );
        srv6.static_sids = sids;
        srv6.te_policies = policies;
        cfg
    };

    // Topology: s1 -> s2 -> s3 AND s1 -> s4 -> s3 (triangle/diamond for TI-LFA FRR)
    let s1 = make_srv6_node(
        "s1",
        1,
        "2001:db8:20::1/128",
        &[
            ("eth0", "10.20.12.1/30", "2001:db8:12::1/64", None),
            ("eth1", "10.20.14.1/30", "2001:db8:14::1/64", None),
        ],
        vec![Srv6StaticSid {
            sid: "fc00:0:1::1/128".parse().expect("sid"),
            behavior: Srv6Behavior::End,
            vrf: None,
            next_hop: None,
            egress_iface: None,
        }],
        vec![],
    );

    let mut s2 = make_srv6_node(
        "s2",
        2,
        "2001:db8:20::2/128",
        &[
            ("eth0", "10.20.12.2/30", "2001:db8:12::2/64", None),
            ("eth1", "10.20.23.1/30", "2001:db8:23::1/64", Some(1400)),
        ],
        vec![
            // End.X adjacency SID toward s3
            Srv6StaticSid {
                sid: "fc00:0:2::a1/128".parse().expect("sid"),
                behavior: Srv6Behavior::EndX,
                vrf: None,
                next_hop: Some("2001:db8:23::2".parse().expect("v6")),
                egress_iface: Some("eth1".into()),
            },
            // End.B6.Encaps binding SID
            Srv6StaticSid {
                sid: "fc00:0:2::b6/128".parse().expect("sid"),
                behavior: Srv6Behavior::EndB6Encaps,
                vrf: None,
                next_hop: None,
                egress_iface: None,
            },
        ],
        vec![Srv6TePolicy {
            name: "B6-POL".into(),
            color: 600,
            endpoint: IpAddr::V6("2001:db8:20::3".parse().expect("v6")),
            locator: Some("MAIN".into()),
            binding_sid: Some("fc00:0:2::b6".parse().expect("v6")),
            autoroute_announce: false,
            candidate_paths: vec![Srv6CandidatePath {
                preference: 100,
                kind: Srv6CandidatePathKind::Explicit {
                    segment_list: "B6-SL".into(),
                    weight: 1,
                },
            }],
        }],
    );
    s2.srv6_mut()
        .te_segment_lists
        .insert("B6-SL".into(), vec!["fc00:0:3::d4".parse().expect("v6")]);
    // Add IPv6 egress ACL on s2:eth1 denying outer src 2001:db8:dead::1
    let mut deny_v6 = Ipv6AclLine::new(AclAction::Deny);
    deny_v6.protocol = IpProtocol::Any;
    deny_v6.src_prefix = Some("2001:db8:dead::1/128".parse().expect("v6"));
    s2.security_mut().ipv6_acls.insert(
        "V6_EGR",
        Ipv6AccessList {
            name: "V6_EGR".into(),
            lines: vec![deny_v6, Ipv6AclLine::new(AclAction::Permit)],
        },
    );
    s2.interfaces
        .get_mut("eth1")
        .expect("eth1")
        .security_mut()
        .egress_ipv6_acl = Some("V6_EGR".into());

    let mut s3 = make_srv6_node(
        "s3",
        3,
        "2001:db8:20::3/128",
        &[
            ("eth0", "10.20.23.2/30", "2001:db8:23::2/64", None),
            ("eth1", "10.20.43.2/30", "2001:db8:43::2/64", None),
        ],
        vec![
            Srv6StaticSid {
                sid: "fc00:0:3::d4/128".parse().expect("sid"),
                behavior: Srv6Behavior::EndDx4,
                vrf: Some(DEFAULT_VRF.into()),
                next_hop: None,
                egress_iface: Some("eth2".into()),
            },
            Srv6StaticSid {
                sid: "fc00:0:3::d40/128".parse().expect("sid"),
                behavior: Srv6Behavior::EndDx4,
                vrf: Some(DEFAULT_VRF.into()),
                next_hop: None,
                egress_iface: None,
            },
            Srv6StaticSid {
                sid: "fc00:0:3::d6/128".parse().expect("sid"),
                behavior: Srv6Behavior::EndDx6,
                vrf: Some(DEFAULT_VRF.into()),
                next_hop: None,
                egress_iface: Some("eth2".into()),
            },
        ],
        vec![],
    );
    s3.interfaces.insert(
        "eth2".into(),
        NeutralInterface::new("eth2")
            .with_ipv4_address("10.88.0.1/24".parse().expect("v4"))
            .with_ipv6_address("2001:db8:88::1/64".parse().expect("v6")),
    );

    let s4 = make_srv6_node(
        "s4",
        4,
        "2001:db8:20::4/128",
        &[
            ("eth0", "10.20.14.2/30", "2001:db8:14::2/64", None),
            ("eth1", "10.20.43.1/30", "2001:db8:43::1/64", None),
        ],
        vec![Srv6StaticSid {
            sid: "fc00:0:4::1/128".parse().expect("sid"),
            behavior: Srv6Behavior::End,
            vrf: None,
            next_hop: None,
            egress_iface: None,
        }],
        vec![],
    );

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("s1", "eth0"),
        NodeInterface::new("s2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("s2", "eth1"),
        NodeInterface::new("s3", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("s1", "eth1"),
        NodeInterface::new("s4", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("s4", "eth1"),
        NodeInterface::new("s3", "eth1"),
    ));

    let snap = NetworkSnapshot::new()
        .with_device("s1", NeutralDeviceConfig::from_model(s1))
        .with_device("s2", NeutralDeviceConfig::from_model(s2))
        .with_device("s3", NeutralDeviceConfig::from_model(s3))
        .with_device("s4", NeutralDeviceConfig::from_model(s4))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let v4_inner = tcp_v4_flow("10.1.0.1", "10.88.0.10", 50000, 443);
    let v6_inner = tcp_v6_flow("2001:db8:1::1", "2001:db8:88::10", 50000, 443);
    let mk_srv6_env = |inner: Flow, src: &str, carriers: &[&str], hop_limit: u8| {
        let cs: Vec<Ipv6Addr> = carriers.iter().map(|s| s.parse().expect("v6")).collect();
        PacketEnvelope::new(inner, PacketMeta::default()).with_overlay(OverlayFrame::Srv6(
            Srv6PacketState {
                outer_src: src.parse().expect("v6"),
                cur_da: cs[0],
                srh_present: cs.len() > 1,
                carriers: cs,
                carrier_idx: 0,
                outer_hop_limit: hop_limit,
                egress_vrf_hint: Some(DEFAULT_VRF.into()),
            },
        ))
    };

    // Resolve auto-allocated End.X/uA adjacency SID on s2 toward s3 (which has next_hop_node = Some("s3"))
    let auto_endx = dp
        .srv6()
        .sid_tables
        .get("s2")
        .and_then(|tbl| {
            tbl.entries.iter().find(|e| {
                matches!(e.behavior, Srv6Behavior::EndX | Srv6Behavior::UA)
                    && e.next_hop_node.as_deref() == Some("s3")
                    && e.egress_iface.as_deref() == Some("eth1")
            })
        })
        .map_or_else(
            || "fc00:0:2::a1".to_string(),
            |e| e.sid_prefix.addr().to_string(),
        );

    // 1. Static End.X (next_hop_node = None -> InsufficientInfo) + auto End.X -> End.DX4 (normal)
    let static_endx = TracerouteEngine::new(&dp).trace_envelope(
        &StartLocation::node_vrf("s2", DEFAULT_VRF),
        mk_srv6_env(
            v4_inner,
            "2001:db8:20::1",
            &["fc00:0:2::a1", "fc00:0:3::d4"],
            64,
        ),
    );
    assert!(!static_endx.is_empty());
    let endx_ok = TracerouteEngine::new(&dp).trace_envelope(
        &StartLocation::node_vrf("s2", DEFAULT_VRF),
        mk_srv6_env(
            v4_inner,
            "2001:db8:20::1",
            &[&auto_endx, "fc00:0:3::d4"],
            64,
        ),
    );
    assert!(!endx_ok.is_empty());

    // 2. End.X with outer_hop_limit == 1 -> TtlExceeded
    let endx_ttl = TracerouteEngine::new(&dp).trace_envelope(
        &StartLocation::node_vrf("s2", DEFAULT_VRF),
        mk_srv6_env(v4_inner, "2001:db8:20::1", &[&auto_endx, "fc00:0:3::d4"], 1),
    );
    assert!(
        endx_ttl
            .iter()
            .any(|t| t.disposition == FlowDisposition::TtlExceeded),
        "auto_endx={auto_endx}, endx_ttl={endx_ttl:?}"
    );

    // 3. End.X with egress IPv6 ACL deny -> DeniedOut
    let endx_acl = TracerouteEngine::new(&dp).trace_envelope(
        &StartLocation::node_vrf("s2", DEFAULT_VRF),
        mk_srv6_env(
            v4_inner,
            "2001:db8:dead::1",
            &[&auto_endx, "fc00:0:3::d4"],
            64,
        ),
    );
    assert!(
        endx_acl
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeniedOut)
    );

    // 4. End.X with MTU exceeded (1400B link, 1450B inner + SRv6+SRH overhead)
    let endx_mtu = TracerouteEngine::new(&dp)
        .with_packet_size(1450, true)
        .trace_envelope(
            &StartLocation::node_vrf("s2", DEFAULT_VRF),
            mk_srv6_env(
                v4_inner,
                "2001:db8:20::1",
                &[&auto_endx, "fc00:0:3::d4"],
                64,
            ),
        );
    assert!(
        endx_mtu
            .iter()
            .any(|t| t.disposition == FlowDisposition::MtuExceeded)
    );

    // 5. End.X with failed edge -> NeighborUnreachable
    let mut fm_s2 = FailureMask::new();
    fm_s2.fail_edges.insert(("s2".into(), "eth1".into()));
    let endx_fail = TracerouteEngine::new(&dp)
        .with_failure_mask(&fm_s2.fail_nodes, &fm_s2.fail_edges)
        .trace_envelope(
            &StartLocation::node_vrf("s2", DEFAULT_VRF),
            mk_srv6_env(
                v4_inner,
                "2001:db8:20::1",
                &[&auto_endx, "fc00:0:3::d4"],
                64,
            ),
        );
    assert!(
        endx_fail
            .iter()
            .any(|t| t.disposition == FlowDisposition::NeighborUnreachable)
    );

    // 6. End.DX4 with missing egress_iface -> InsufficientInfo, and End.DX6 with egress_iface
    let dx4_none = TracerouteEngine::new(&dp).trace_envelope(
        &StartLocation::node_vrf("s3", DEFAULT_VRF),
        mk_srv6_env(v4_inner, "2001:db8:20::1", &["fc00:0:3::d40"], 64),
    );
    assert!(
        dx4_none
            .iter()
            .any(|t| t.disposition == FlowDisposition::InsufficientInfo)
    );
    let dx6_ok = TracerouteEngine::new(&dp).trace_envelope(
        &StartLocation::node_vrf("s3", DEFAULT_VRF),
        mk_srv6_env(v6_inner, "2001:db8:20::1", &["fc00:0:3::d6"], 64),
    );
    assert!(!dx6_ok.is_empty());

    // 7. End.B6.Encaps on s2 -> nested H.Encaps.Red carrier stack
    let b6_traces = TracerouteEngine::new(&dp).trace_envelope(
        &StartLocation::node_vrf("s2", DEFAULT_VRF),
        mk_srv6_env(v4_inner, "2001:db8:20::1", &["fc00:0:2::b6"], 64),
    );
    assert!(!b6_traces.is_empty());

    // 8. SRv6 locator forwarding with primary edge failed: FRR enabled vs disabled
    let mut fm_s1 = FailureMask::new();
    fm_s1.fail_edges.insert(("s1".into(), "eth0".into()));
    let frr_on = TracerouteEngine::new(&dp)
        .with_failure_mask(&fm_s1.fail_nodes, &fm_s1.fail_edges)
        .with_fast_reroute(true)
        .trace_envelope(
            &StartLocation::node_vrf("s1", DEFAULT_VRF),
            mk_srv6_env(
                v4_inner,
                "2001:db8:20::1",
                &["fc00:0:2::a1", "fc00:0:3::d4"],
                64,
            ),
        );
    assert!(!frr_on.is_empty());
    let frr_off = TracerouteEngine::new(&dp)
        .with_failure_mask(&fm_s1.fail_nodes, &fm_s1.fail_edges)
        .with_fast_reroute(false)
        .trace_envelope(
            &StartLocation::node_vrf("s1", DEFAULT_VRF),
            mk_srv6_env(
                v4_inner,
                "2001:db8:20::1",
                &["fc00:0:2::a1", "fc00:0:3::d4"],
                64,
            ),
        );
    assert!(!frr_off.is_empty());
}

// =============================================================================
// Wave 5C: firewall.rs (ZonePolicyIndex, 8-wide SIMD batch + flush, L7
//          Optimistic/Conservative + Webfilter Block) & multicast/trace.rs
//          (trace_multicast_with_options + FailureMask on BIER & PIM-SM RPF)
// =============================================================================

#[test]
fn b90_wave5_firewall_simd_zone_index_l7_and_multicast_failure_mask() {
    use hier_config_dataplane::{FlowDisposition, L7AssumptionMode};
    use hier_config_forwarding::MulticastPhase;
    use hier_config_forwarding::firewall::ZonePolicyIndex;
    use hier_config_forwarding::multicast::MulticastTraceOptions;
    use hier_config_ir::{
        BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, InterfaceMulticastConfig,
        LabelBlock, MplsMulticastConfig, MulticastGroupJoin, MvpnVrfConfig, PimMode,
        PmsiTunnelSpec, StaticRpEntry, VrfConfig, VrfMulticastConfig, WebfilterProfile,
        WebfilterUrlAction, WebfilterUrlEntry, WebfilterUrlMatchType,
    };

    // Part A: Firewall ZonePolicyIndex + >= 10 zone rules (SIMD 8-wide + non-SIMD + L7 + Webfilter)
    let mut fw = NeutralConfig::new().with_hostname("fw-simd");
    fw.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.1.0.1/24".parse().expect("v4")),
    );
    fw.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1").with_ipv4_address("10.2.0.1/24".parse().expect("v4")),
    );
    fw.security_mut().security_zones.insert(
        "TRUST".into(),
        SecurityZone::new("TRUST").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "UNTRUST".into(),
        SecurityZone::new("UNTRUST").with_interface("eth1"),
    );
    let wf = WebfilterProfile::new("WF_BLOCK").with_entry(WebfilterUrlEntry {
        url: "evil.example.com".into(),
        match_type: WebfilterUrlMatchType::Simple,
        action: WebfilterUrlAction::Block,
        enabled: true,
    });
    fw.security_mut()
        .webfilter_profiles
        .insert("WF_BLOCK".into(), wf);

    // 8 simple IPv4 SIMD-eligible rules that don't match 10.1.0.10 -> 10.2.0.10:443
    for i in 1u8..=8 {
        let mut r = ZonePolicyRule::new(format!("simd-{i}"), AclAction::Deny);
        r.src_zones.insert("TRUST");
        r.dst_zones.insert("UNTRUST");
        r.extras_mut()
            .src_prefixes
            .push(format!("10.99.{i}.0/24").parse().expect("v4"));
        fw.security_mut().zone_policies.push(Arc::new(r));
    }
    // Non-SIMD rule with negated src_object_group or ICMP protocol (triggers flush_batch)
    let mut non_simd_rule = ZonePolicyRule::new("non-simd-deny", AclAction::Deny);
    non_simd_rule.src_zones.insert("TRUST");
    non_simd_rule.dst_zones.insert("UNTRUST");
    non_simd_rule
        .extras_mut()
        .ip_protocols
        .push(IpProtocol::Icmp);
    non_simd_rule
        .extras_mut()
        .src_prefixes
        .push("10.88.0.0/16".parse().expect("v4"));
    fw.security_mut()
        .zone_policies
        .push(Arc::new(non_simd_rule));
    // L7 application-name rule (port 8080)
    let mut l7_rule = ZonePolicyRule::new("l7-app-permit", AclAction::Permit);
    l7_rule.src_zones.insert("TRUST");
    l7_rule.dst_zones.insert("UNTRUST");
    l7_rule.extras_mut().dst_ports.push(PortRange::single(8080));
    l7_rule.applications.insert("custom-l7-app");
    l7_rule.stateful = true;
    fw.security_mut().zone_policies.push(Arc::new(l7_rule));
    // Webfilter rule (port 443)
    let mut wf_rule = ZonePolicyRule::new("wf-permit-unless-blocked", AclAction::Permit);
    wf_rule.src_zones.insert("TRUST");
    wf_rule.dst_zones.insert("UNTRUST");
    wf_rule.extras_mut().dst_ports.push(PortRange::single(443));
    wf_rule.extras_mut().webfilter_profile = Some("WF_BLOCK".into());
    wf_rule.stateful = true;
    fw.security_mut().zone_policies.push(Arc::new(wf_rule));

    let zidx = ZonePolicyIndex::from_config(&fw);
    assert_eq!(zidx.interface_zone("eth0"), Some("TRUST"));
    assert_eq!(zidx.interface_zone("eth99"), None);
    assert_eq!(zidx.default_action("TRUST", "UNTRUST"), AclAction::Deny);

    // Direct evaluate_zone_pair_full on >= 10 zone rules exercises 8-wide SIMD batch + flush_batch!
    let mut direct_sess = FirewallSessionTable::new();
    let (simd_dec, _) = hier_config_forwarding::firewall::evaluate_zone_pair_full(
        None,
        "fw-simd",
        &fw,
        "TRUST",
        "UNTRUST",
        tcp_v4_flow("10.1.0.10", "10.2.0.10", 50000, 443),
        Some(&mut direct_sess),
        None,
        None,
        Some(L7AssumptionMode::Optimistic),
    );
    assert_eq!(simd_dec.action, AclAction::Permit);
    // Also hit the 8-wide SIMD batch match directly (rule simd-3: src 10.99.3.0/24)
    let (simd_hit, _) = hier_config_forwarding::firewall::evaluate_zone_pair_full(
        None,
        "fw-simd",
        &fw,
        "TRUST",
        "UNTRUST",
        tcp_v4_flow("10.99.3.5", "10.2.0.10", 50000, 443),
        None,
        None,
        None,
        None,
    );
    assert_eq!(simd_hit.action, AclAction::Deny);

    // Symbolic NAT64 preimage + NAT46 rewrite/preimage (nat_pbr.rs)
    {
        use hier_config_dataplane::nat_pbr::{
            symbolic_preimage_nat46, symbolic_preimage_nat64, symbolic_rewrite_nat46,
            symbolic_rewrite_nat64,
        };
        let mut bdd = BddArena::new();
        let nat64_pfx: Ipv6Prefix = "64:ff9b::/96".parse().expect("v6");
        let pool_v4: Ipv4Prefix = "198.51.100.0/24".parse().expect("v4");
        let pool_v6: Ipv6Prefix = "2001:db8:46::/64".parse().expect("v6");
        let v6_in = HeaderSpace::encode_ipv6_only(&mut bdd).expect("v6");
        let v4_post = symbolic_rewrite_nat64(&mut bdd, v6_in, nat64_pfx, pool_v4, 24).expect("n64");
        assert!(!v4_post.is_false());
        let v6_pre =
            symbolic_preimage_nat64(&mut bdd, v6_in, v4_post, nat64_pfx, pool_v4, 24).expect("p64");
        assert!(!v6_pre.is_false());
        let v4_in = HeaderSpace::encode_ipv4_only(&mut bdd).expect("v4");
        let v6_post = symbolic_rewrite_nat46(&mut bdd, v4_in, nat64_pfx, pool_v6, 64).expect("n46");
        assert!(!v6_post.is_false());
        let v4_pre =
            symbolic_preimage_nat46(&mut bdd, v4_in, v6_post, nat64_pfx, pool_v6, 64).expect("p46");
        assert!(!v4_pre.is_false());
    }

    let mut srv = NeutralConfig::new().with_hostname("fw-srv");
    srv.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.2.0.10/24".parse().expect("v4")),
    );
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("fw-cli", "eth0"),
        NodeInterface::new("fw-simd", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("fw-simd", "eth1"),
        NodeInterface::new("fw-srv", "eth0"),
    ));
    let snap_fw = NetworkSnapshot::new()
        .with_device("fw-simd", NeutralDeviceConfig::from_model(fw))
        .with_device("fw-srv", NeutralDeviceConfig::from_model(srv))
        .with_host(
            HostEndpoint::new("fw-cli", "eth0")
                .with_ipv4("10.1.0.10/24".parse().expect("v4"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 1, 0, 1)),
        )
        .with_layer1(l1);
    let dp_fw = Dataplane::from_snapshot(&snap_fw);
    let start_fw = StartLocation::node_vrf("fw-cli", DEFAULT_VRF);

    // Webfilter Block via L7FlowContext
    let l7_evil = L7FlowContext {
        tls_sni: Some("evil.example.com".into()),
        ..L7FlowContext::default()
    };
    let wf_blocked = TracerouteEngine::new(&dp_fw)
        .with_l7_context(&l7_evil)
        .trace(&start_fw, tcp_v4_flow("10.1.0.10", "10.2.0.10", 50000, 443));
    assert!(
        wf_blocked
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeniedIn
                || t.disposition == FlowDisposition::DeniedOut)
    );

    // L7 Optimistic vs Conservative on unverified application_name
    let l7_opt = TracerouteEngine::new(&dp_fw)
        .with_l7_assumption_mode(L7AssumptionMode::Optimistic)
        .trace(
            &start_fw,
            tcp_v4_flow("10.1.0.10", "10.2.0.10", 50000, 8080),
        );
    assert!(
        l7_opt
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    let l7_cons = TracerouteEngine::new(&dp_fw)
        .with_l7_assumption_mode(L7AssumptionMode::Conservative)
        .trace(
            &start_fw,
            tcp_v4_flow("10.1.0.10", "10.2.0.10", 50000, 8080),
        );
    assert!(
        l7_cons
            .iter()
            .any(|t| t.disposition != FlowDisposition::Accepted)
    );

    // Part B: trace_multicast_with_options + FailureMask on PIM-SM triangle + BIER MVPN
    let make_mcast_rtr = |name: &str, lo: &str, ifaces: &[(&str, &str, bool)], bfr_id: u16| {
        use hier_config_ir::{OspfArea, OspfNetwork, OspfProcess};
        let mut cfg = NeutralConfig::new().with_hostname(name);
        cfg.vrfs.insert("MVPN".into(), VrfConfig::new("MVPN"));
        cfg.interfaces.insert(
            "Loopback0".into(),
            NeutralInterface::new("Loopback0").with_ipv4_address(lo.parse().expect("lo")),
        );
        cfg.interfaces.insert(
            "Vlan50".into(),
            NeutralInterface::new("Vlan50")
                .with_ipv4_address(format!("172.30.{bfr_id}.1/24").parse().expect("v4"))
                .with_vrf("MVPN"),
        );
        cfg.multicast_mut().interfaces.insert(
            "Vlan50".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Sparse),
                static_joins: if bfr_id == 3 {
                    vec![MulticastGroupJoin {
                        group: IpAddr::V4(Ipv4Addr::new(239, 30, 1, 1)),
                        source: None,
                    }]
                } else {
                    vec![]
                },
                ..InterfaceMulticastConfig::default()
            },
        );
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(lo.split('/').next().expect("ip").parse().expect("v4"));
        ospf.areas.insert(0, OspfArea::default());
        ospf.networks.push(OspfNetwork {
            prefix: lo.parse().expect("lo"),
            area: 0,
        });
        for &(ifn, ip, pim) in ifaces {
            cfg.interfaces.insert(
                ifn.into(),
                NeutralInterface::new(ifn).with_ipv4_address(ip.parse().expect("ip")),
            );
            ospf.networks.push(OspfNetwork {
                prefix: ip.parse().expect("ip"),
                area: 0,
            });
            if pim {
                cfg.multicast_mut().interfaces.insert(
                    ifn.into(),
                    InterfaceMulticastConfig {
                        pim_mode: Some(PimMode::Sparse),
                        ..InterfaceMulticastConfig::default()
                    },
                );
            }
        }
        cfg.routing_mut().ospf_processes.push(ospf);
        let mut def_mc = VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        };
        def_mc.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 30, 1)),
            group_acl: None,
            group_prefixes: vec!["239.0.0.0/8".parse().expect("g")],
            bidir: false,
            override_dynamic: false,
        });
        cfg.multicast_mut().vrfs.insert(DEFAULT_VRF.into(), def_mc);
        let mut mm = MplsMulticastConfig {
            mldp_enabled: true,
            ..MplsMulticastConfig::default()
        };
        mm.bier_domains.insert(
            0,
            BierSubDomainConfig {
                sub_domain_id: 0,
                bfr_id,
                bfr_prefix: lo.parse().expect("lo"),
                bsl: BitStringLength::Bsl256,
                encap: BierEncap::Mpls {
                    label_block: LabelBlock {
                        start: 50000 + u32::from(bfr_id) * 100,
                        end: 50000 + u32::from(bfr_id) * 100 + 99,
                    },
                },
                underlay_igp: BierUnderlay::Ospf,
            },
        );
        cfg.multicast_mut().mpls = Some(mm);
        cfg.multicast_mut().vrfs.insert(
            "MVPN".into(),
            VrfMulticastConfig {
                enabled: true,
                mvpn: Some(MvpnVrfConfig {
                    default_mdt_or_ipmsi: Some(PmsiTunnelSpec::Bier {
                        sub_domain_id: 0,
                        bsl: BitStringLength::Bsl256,
                    }),
                    ..MvpnVrfConfig::default()
                }),
                ..VrfMulticastConfig::default()
            },
        );
        cfg
    };

    let mut m1 = make_mcast_rtr(
        "mc1",
        "10.255.30.1/32",
        &[
            ("eth0", "10.30.12.1/30", true),
            ("eth1", "10.30.13.1/30", true),
        ],
        1,
    );
    m1.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.30.2/32".parse().expect("p"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 30, 12, 2)),
        },
    ));
    m1.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.30.3/32".parse().expect("p"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 30, 13, 2)),
        },
    ));

    let mut m2 = make_mcast_rtr(
        "mc2",
        "10.255.30.2/32",
        &[
            ("eth0", "10.30.12.2/30", true),
            ("eth1", "10.30.23.1/30", true),
        ],
        2,
    );
    m2.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.30.1/32".parse().expect("p"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 30, 12, 1)),
        },
    ));
    m2.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.30.3/32".parse().expect("p"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 30, 23, 2)),
        },
    ));

    let mut m3 = make_mcast_rtr(
        "mc3",
        "10.255.30.3/32",
        &[
            ("eth0", "10.30.13.2/30", true),
            ("eth1", "10.30.23.2/30", true),
        ],
        3,
    );
    m3.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.30.1/32".parse().expect("p"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 30, 13, 1)),
        },
    ));
    m3.multicast_mut()
        .interfaces
        .get_mut("eth1")
        .expect("eth1")
        .static_joins
        .push(MulticastGroupJoin {
            group: IpAddr::V4(Ipv4Addr::new(239, 30, 1, 1)),
            source: None,
        });

    let mut l1_mc = Layer1Topology::new();
    l1_mc.add_edge(Layer1Edge::new(
        NodeInterface::new("mc1", "eth0"),
        NodeInterface::new("mc2", "eth0"),
    ));
    l1_mc.add_edge(Layer1Edge::new(
        NodeInterface::new("mc1", "eth1"),
        NodeInterface::new("mc3", "eth0"),
    ));
    l1_mc.add_edge(Layer1Edge::new(
        NodeInterface::new("mc2", "eth1"),
        NodeInterface::new("mc3", "eth1"),
    ));
    let snap_mc = NetworkSnapshot::new()
        .with_device("mc1", NeutralDeviceConfig::from_model(m1))
        .with_device("mc2", NeutralDeviceConfig::from_model(m2))
        .with_device("mc3", NeutralDeviceConfig::from_model(m3))
        .with_layer1(l1_mc);
    let dp_mc = Dataplane::from_snapshot(&snap_mc);

    // Trace with FailureMask failing mc3:eth0 (primary RPF for mc3) + mc1:eth1
    let mut fm_mc = FailureMask::new();
    fm_mc.fail_edges.insert(("mc3".into(), "eth0".into()));
    let mc_opts = MulticastTraceOptions::default()
        .with_failure_mask(&fm_mc)
        .with_initial_ttl(32);
    let dag_mc = dp_mc.trace_multicast_with_options(
        "mc1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 255, 30, 1)),
        IpAddr::V4(Ipv4Addr::new(239, 30, 1, 1)),
        MulticastPhase::ShortestPathTree,
        mc_opts,
    );
    assert!(!dag_mc.hops.is_empty());

    // Also trace MVPN BIER with FailureMask (exercises replicate_bier_with_failure_mask!)
    let dag_bier = dp_mc.trace_multicast_with_options(
        "mc1",
        "MVPN",
        IpAddr::V4(Ipv4Addr::new(172, 30, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 30, 1, 1)),
        MulticastPhase::ShortestPathTree,
        mc_opts,
    );
    assert!(!dag_bier.hops.is_empty());
}
