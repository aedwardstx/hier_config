use super::*;

// =============================================================================
// Cluster 5: traceroute.rs (uRPF, MTU/DF, TTL, Asymmetric FW, Static ARP, v6)
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_traceroute_urpf_mtu_ttl_asym_fw_static_arp_and_v6_extensions() {
    use hier_config_dataplane::{
        FlowDisposition, L7AssumptionMode, ReturnSessionStatus, UrpfConfig, UrpfMode,
    };
    use hier_config_ir::StaticArpEntry;

    // 1. UrpfConfig builders + Strict/Loose uRPF evaluation on a 2-router topology
    let urpf_cfg = UrpfConfig::new()
        .with_default_mode(UrpfMode::Loose)
        .with_interface_mode("tr-r2", "eth0", UrpfMode::Strict);
    assert_eq!(urpf_cfg.mode_for("tr-r2", "eth0"), UrpfMode::Strict);
    assert_eq!(urpf_cfg.mode_for("tr-r1", "eth0"), UrpfMode::Loose);

    let mut r1 = NeutralConfig::new().with_hostname("tr-r1");
    let mut r1_e0 = NeutralInterface::new("eth0")
        .with_ipv4_address("10.1.0.1/24".parse().expect("v4"))
        .with_ipv6_address("2001:db8:1::1/64".parse().expect("v6"));
    r1_e0.mtu = Some(1500);
    r1.interfaces.insert("eth0".into(), r1_e0);
    let mut r1_e1 = NeutralInterface::new("eth1")
        .with_ipv4_address("10.12.0.1/30".parse().expect("v4"))
        .with_ipv6_address("2001:db8:12::1/64".parse().expect("v6"))
        .with_ipv6_address("fe80::1/64".parse().expect("ll"));
    r1_e1.mtu = Some(1400);
    r1_e1.l3_mut().static_arp_entries.push(StaticArpEntry {
        ip: IpAddr::V4(Ipv4Addr::new(10, 12, 0, 2)),
        mac: Some("00:11:22:33:44:55".into()),
        l2_interface: Some("eth1".into()),
    });
    r1.interfaces.insert("eth1".into(), r1_e1);
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "10.2.0.0/24".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 12, 0, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:2::/64".parse().expect("v6"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::2".parse().expect("v6"),
        },
    ));

    let mut r2 = NeutralConfig::new().with_hostname("tr-r2");
    r2.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0")
            .with_ipv4_address("10.12.0.2/30".parse().expect("v4"))
            .with_ipv6_address("2001:db8:12::2/64".parse().expect("v6"))
            .with_ipv6_address("fe80::2/64".parse().expect("ll")),
    );
    r2.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1")
            .with_ipv4_address("10.2.0.1/24".parse().expect("v4"))
            .with_ipv6_address("2001:db8:2::1/64".parse().expect("v6")),
    );
    r2.routing_mut().static_routes.push(StaticRoute::new(
        "10.1.0.0/24".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 12, 0, 1)),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:1::/64".parse().expect("v6"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::1".parse().expect("v6"),
        },
    ));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("tr-r1", "eth1"),
        NodeInterface::new("tr-r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device("tr-r1", NeutralDeviceConfig::from_model(r1))
        .with_device("tr-r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let start_r1 = StartLocation::node_vrf("tr-r1", DEFAULT_VRF);
    let valid_flow = tcp_v4_flow("10.1.0.1", "10.2.0.1", 50000, 443);

    // Normal accepted trace
    let traces_ok = TracerouteEngine::new(&dp).trace(&start_r1, valid_flow);
    assert!(
        traces_ok
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    // MTU/DF exceeded on tr-r1[eth1] (MTU 1400 < packet 1500)
    let traces_mtu = TracerouteEngine::new(&dp)
        .with_packet_size(1500, true)
        .trace(&start_r1, valid_flow);
    assert!(traces_mtu.iter().any(|t| t.hops.iter().any(|h| {
        h.steps
            .iter()
            .any(|s| matches!(s, TraceHopStep::MtuExceeded { .. }))
    })));

    // uRPF strict drop for spoofed source 198.51.100.99 (no route on tr-r2)
    let spoofed = tcp_v4_flow("198.51.100.99", "10.2.0.1", 50000, 443);
    let traces_urpf = TracerouteEngine::new(&dp)
        .with_urpf(&urpf_cfg)
        .trace(&start_r1, spoofed);
    assert!(
        traces_urpf
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeniedIn)
    );

    // TTL exceeded (ttl = 1 expires at hop 1)
    let ttl_traces = TracerouteEngine::new(&dp).trace_with_meta(
        &start_r1,
        valid_flow,
        PacketMeta::default().with_ttl(1),
    );
    assert!(!ttl_traces.is_empty());

    // Ephemeral FailureMask (failing tr-r2 or (tr-r1, eth1))
    let fail_nodes = BTreeSet::from(["tr-r2".to_string()]);
    let empty_edges = BTreeSet::new();
    let fail_traces = TracerouteEngine::new(&dp)
        .with_failure_mask(&fail_nodes, &empty_edges)
        .trace(&start_r1, valid_flow);
    assert!(
        fail_traces
            .iter()
            .all(|t| t.disposition != FlowDisposition::Accepted)
    );

    // trace_with_optional_src (v4 ICMP, v6 ICMPv6, TCP, and missing start)
    let (src_v4, tr_v4) = TracerouteEngine::new(&dp).trace_with_optional_src(
        &start_r1,
        None,
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        1,
        0,
        0,
    );
    assert!(src_v4.is_some());
    assert!(!tr_v4.is_empty());
    let (src_v6, tr_v6) = TracerouteEngine::new(&dp).trace_with_optional_src(
        &start_r1,
        None,
        "2001:db8:2::1".parse().expect("v6"),
        58,
        0,
        0,
    );
    assert!(src_v6.is_some());
    assert!(!tr_v6.is_empty());
    let (src_missing, tr_missing) = TracerouteEngine::new(&dp).trace_with_optional_src(
        &StartLocation::node_vrf("no-such-node", DEFAULT_VRF),
        None,
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        6,
        1234,
        443,
    );
    assert!(src_missing.is_none());
    assert_eq!(tr_missing[0].disposition, FlowDisposition::InsufficientInfo);

    // Scoped IPv6 link-local forwarding (`fe80::2%eth1`) + IPv6 PMTUD & ND checks + InterfaceFilterContext
    let fctx = InterfaceFilterContext::default();
    let ll_flow = tcp_v6_flow("fe80::1", "fe80::2", 50000, 443);
    let ll_traces = TracerouteEngine::new(&dp)
        .with_scoped_egress_interface("eth1")
        .with_interface_filter_context(&fctx)
        .with_check_ipv6_nd(true)
        .with_l7_assumption_mode(L7AssumptionMode::Optimistic)
        .trace(&start_r1, ll_flow);
    assert!(!ll_traces.is_empty());

    let v6_flow = tcp_v6_flow("2001:db8:1::1", "2001:db8:2::1", 50000, 443);
    let bidir_v6 = TracerouteEngine::new(&dp)
        .with_check_ipv6_pmtud(true)
        .with_check_ipv6_nd(true)
        .with_stateful_return_check(true)
        .trace_bidirectional(&start_r1, v6_flow);
    assert!(!bidir_v6.is_empty());
    assert_eq!(
        bidir_v6[0].return_session_status,
        ReturnSessionStatus::NotApplicable
    );

    // 2. Asymmetric stateful firewall drop vs. HA-synced return permit in `trace_bidirectional`
    let build_fw = |name: &str, left_ip: &str, right_ip: &str, ha: Option<&str>| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        cfg.interfaces.insert(
            "eth0".into(),
            NeutralInterface::new("eth0").with_ipv4_address(left_ip.parse().expect("v4")),
        );
        cfg.interfaces.insert(
            "eth1".into(),
            NeutralInterface::new("eth1").with_ipv4_address(right_ip.parse().expect("v4")),
        );
        cfg.security_mut().security_zones.insert(
            "trust".into(),
            SecurityZone::new("trust").with_interface("eth0"),
        );
        cfg.security_mut().security_zones.insert(
            "untrust".into(),
            SecurityZone::new("untrust").with_interface("eth1"),
        );
        cfg.security_mut().zone_policies.push(Arc::new(
            ZonePolicyRule::new("allow-out", AclAction::Permit)
                .with_src_zone("trust")
                .with_dst_zone("untrust")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ));
        cfg.routing_mut().static_routes.push(StaticRoute::new(
            "10.10.0.0/24".parse().expect("v4"),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
            },
        ));
        cfg.routing_mut().static_routes.push(StaticRoute::new(
            "10.20.0.0/24".parse().expect("v4"),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
            },
        ));
        let mut dev = NeutralDeviceConfig::from_model(cfg);
        if let Some(group) = ha {
            dev.vendor_ext_mut(Platform::Generic)
                .data_mut()
                .extra_attributes
                .insert("ha_group".into(), group.into());
        }
        dev
    };

    let mut left_r = NeutralConfig::new().with_hostname("asym-left");
    left_r.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.10.0.1/24".parse().expect("v4")),
    );
    left_r.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1").with_ipv4_address("10.1.0.1/24".parse().expect("v4")),
    );
    // Forward goes via fw1 (10.1.0.2)
    left_r.routing_mut().static_routes.push(StaticRoute::new(
        "10.20.0.0/24".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
        },
    ));

    let mut right_r = NeutralConfig::new().with_hostname("asym-right");
    right_r.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.20.0.1/24".parse().expect("v4")),
    );
    right_r.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1").with_ipv4_address("10.2.0.1/24".parse().expect("v4")),
    );
    // Return goes via fw2 (10.2.0.3) -> asymmetric!
    right_r.routing_mut().static_routes.push(StaticRoute::new(
        "10.10.0.0/24".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 3)),
        },
    ));

    let asym_snap = NetworkSnapshot::new()
        .with_device("asym-left", NeutralDeviceConfig::from_model(left_r.clone()))
        .with_device(
            "asym-right",
            NeutralDeviceConfig::from_model(right_r.clone()),
        )
        .with_device(
            "asym-fw1",
            build_fw("asym-fw1", "10.1.0.2/24", "10.2.0.2/24", None),
        )
        .with_device(
            "asym-fw2",
            build_fw("asym-fw2", "10.1.0.3/24", "10.2.0.3/24", None),
        );
    let asym_dp = Dataplane::from_snapshot(&asym_snap);
    let asym_flow = tcp_v4_flow("10.10.0.1", "10.20.0.1", 55000, 443);
    let asym_res = TracerouteEngine::new(&asym_dp)
        .with_stateful_return_check(true)
        .trace_bidirectional(
            &StartLocation::node_vrf("asym-left", DEFAULT_VRF),
            asym_flow,
        );
    assert!(
        asym_res
            .iter()
            .any(|r| r.return_session_status == ReturnSessionStatus::AsymmetricFirewallDrop)
    );

    // Now sync fw1 + fw2 in the same HA group -> return permitted!
    let ha_snap = NetworkSnapshot::new()
        .with_device("asym-left", NeutralDeviceConfig::from_model(left_r))
        .with_device("asym-right", NeutralDeviceConfig::from_model(right_r))
        .with_device(
            "asym-fw1",
            build_fw("asym-fw1", "10.1.0.2/24", "10.2.0.2/24", Some("ha-pair")),
        )
        .with_device(
            "asym-fw2",
            build_fw("asym-fw2", "10.1.0.3/24", "10.2.0.3/24", Some("ha-pair")),
        );
    let ha_dp = Dataplane::from_snapshot(&ha_snap);
    let ha_res = TracerouteEngine::new(&ha_dp)
        .with_stateful_return_check(true)
        .trace_bidirectional(
            &StartLocation::node_vrf("asym-left", DEFAULT_VRF),
            asym_flow,
        );
    assert!(
        ha_res
            .iter()
            .any(|r| r.return_session_status == ReturnSessionStatus::StatefulSessionPermitted)
    );
}

// =============================================================================
// Cluster 6: Multicast (Bidir, DR/DF, RPF, ACL, MVPN, Trace) + MPLS/BIER/SRv6
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_multicast_bidir_acl_rpf_mvpn_and_trace() {
    use hier_config_forwarding::{
        multicast::MulticastDisposition, multicast::MvpnDataplane, multicast::MvpnRouteType,
        multicast::RpfOutcome, multicast::RpfSource, multicast::iface_blocks_multicast,
        multicast::is_group_in_ssm_range, multicast::rfc5059_bsr_hash,
    };
    use hier_config_ir::{
        BsrCandidate, InterfaceMulticastConfig, MulticastGroupJoin, PimMode, StaticRpEntry,
        VrfMulticastConfig,
    };

    // 1. Enum & helper coverage: MvpnRouteType, RpfSource, RpfOutcome, MulticastDisposition, BSR hash
    for rt in [
        MvpnRouteType::Type1IntraAsIpmsi,
        MvpnRouteType::Type2InterAsIpmsi,
        MvpnRouteType::Type3SpmsiAd,
        MvpnRouteType::Type4LeafAd,
        MvpnRouteType::Type5SourceActive,
        MvpnRouteType::Type6SharedTreeJoin,
        MvpnRouteType::Type7SourceTreeJoin,
    ] {
        assert!((1..=7).contains(&rt.type_code()));
        assert!(!rt.as_str().is_empty());
    }
    for rs in [
        RpfSource::Connected,
        RpfSource::StaticMroute,
        RpfSource::MbgpSafi2,
        RpfSource::UnicastRib,
        RpfSource::MvpnUmh,
    ] {
        assert!(!rs.as_str().is_empty());
    }
    assert!(MulticastDisposition::DeliveredToReceiver.is_delivered());
    assert!(MulticastDisposition::DeliveredViaL2Snooping.is_delivered());
    assert!(!MulticastDisposition::RpfFailure.is_delivered());
    for disp in [
        MulticastDisposition::Replicated,
        MulticastDisposition::DeliveredToReceiver,
        MulticastDisposition::DeliveredViaL2Snooping,
        MulticastDisposition::RpfFailure,
        MulticastDisposition::NoPimOnInterface,
        MulticastDisposition::BoundaryAclDenied,
        MulticastDisposition::DeniedByAcl,
        MulticastDisposition::TtlThresholdExceeded,
        MulticastDisposition::NoReceiversPruned,
        MulticastDisposition::RpUnreachable,
        MulticastDisposition::LoopDetected,
        MulticastDisposition::MplsLabelBlackhole,
        MulticastDisposition::BierBfrUnknown,
    ] {
        assert!(!disp.as_str().is_empty());
    }
    assert!(MvpnDataplane::default().is_empty());
    assert_ne!(
        rfc5059_bsr_hash(Ipv4Addr::new(224, 1, 1, 1), 30, Ipv4Addr::new(10, 0, 0, 1),),
        0
    );

    let rpf_fail = RpfOutcome::NoRoute;
    assert!(!rpf_fail.is_ok());
    assert!(rpf_fail.incoming_iface().is_none());
    assert!(!rpf_fail.status_str().is_empty());

    // 2. 2-router Bidir-PIM + IPv4/IPv6 Multicast ACL + BSR v6 + IGMP join + TTL/ACL/RPF trace
    let mut r1 = NeutralConfig::new().with_hostname("mc-r1");
    let mut r1_e0 = NeutralInterface::new("eth0")
        .with_ipv4_address("10.1.0.1/24".parse().expect("v4"))
        .with_ipv6_address("2001:db8:1::1/64".parse().expect("v6"));
    r1_e0.security_mut().ingress_ipv4_acl = Some("MCAST-DENY-V4".into());
    r1_e0.security_mut().ingress_ipv6_acl = Some("MCAST-DENY-V6".into());
    r1.interfaces.insert("eth0".into(), r1_e0);
    r1.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1")
            .with_ipv4_address("10.12.0.1/30".parse().expect("v4"))
            .with_ipv6_address("2001:db8:12::1/64".parse().expect("v6")),
    );
    r1.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.255.0.1/32".parse().expect("v4"))
            .with_ipv6_address("2001:db8:ff::1/128".parse().expect("v6")),
    );
    r1.security_mut().ipv4_acls.insert(
        "MCAST-DENY-V4",
        IpAccessList {
            name: "MCAST-DENY-V4".into(),
            lines: vec![
                AclLine {
                    action: AclAction::Deny,
                    dst_prefix: Some("239.99.0.0/16".parse().expect("v4")),
                    ..AclLine::new(AclAction::Deny)
                },
                AclLine::new(AclAction::Permit),
            ],
        },
    );
    r1.security_mut().ipv6_acls.insert(
        "MCAST-DENY-V6",
        Ipv6AccessList {
            name: "MCAST-DENY-V6".into(),
            lines: vec![
                Ipv6AclLine {
                    action: AclAction::Deny,
                    dst_prefix: Some("ff0e::99:0/112".parse().expect("v6")),
                    ..Ipv6AclLine::new(AclAction::Deny)
                },
                Ipv6AclLine::new(AclAction::Permit),
            ],
        },
    );
    r1.security_mut().ipv4_acls.insert(
        "BIDIR-GRP",
        IpAccessList {
            name: "BIDIR-GRP".into(),
            lines: vec![AclLine {
                action: AclAction::Permit,
                dst_prefix: Some("239.10.0.0/16".parse().expect("v4")),
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.0.2/32".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 12, 0, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:ff::2/128".parse().expect("v6"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::2".parse().expect("v6"),
        },
    ));
    {
        let mc1 = r1.multicast_mut();
        let mut vrf1 = VrfMulticastConfig {
            enabled: true,
            ipv6_enabled: true,
            ssm_enabled: true,
            ..VrfMulticastConfig::default()
        };
        vrf1.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
            group_acl: Some("BIDIR-GRP".into()),
            group_prefixes: vec!["239.10.0.0/16".parse().expect("v4")],
            override_dynamic: false,
            bidir: true,
        });
        vrf1.rp_config.bsr_candidate = Some(BsrCandidate {
            source_iface: "Loopback0".into(),
            priority: 100,
            hash_mask_len: 126,
            scope_prefix: None,
        });
        mc1.vrfs.insert(DEFAULT_VRF.into(), vrf1);
        mc1.interfaces.insert(
            "eth0".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Bidir),
                pim_v6_mode: Some(PimMode::Sparse),
                dr_priority: 50,
                ttl_threshold: 16,
                boundary_acl: Some("MCAST-DENY-V4".into()),
                ..InterfaceMulticastConfig::default()
            },
        );
        mc1.interfaces.insert(
            "eth1".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Bidir),
                pim_v6_mode: Some(PimMode::Sparse),
                dr_priority: 100,
                ..InterfaceMulticastConfig::default()
            },
        );
    }

    let mut r2 = NeutralConfig::new().with_hostname("mc-r2");
    r2.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0")
            .with_ipv4_address("10.12.0.2/30".parse().expect("v4"))
            .with_ipv6_address("2001:db8:12::2/64".parse().expect("v6")),
    );
    r2.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1")
            .with_ipv4_address("10.2.0.1/24".parse().expect("v4"))
            .with_ipv6_address("2001:db8:2::1/64".parse().expect("v6")),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.255.0.2/32".parse().expect("v4"))
            .with_ipv6_address("2001:db8:ff::2/128".parse().expect("v6")),
    );
    r2.routing_mut().static_routes.push(StaticRoute::new(
        "10.1.0.0/24".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 12, 0, 1)),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:1::/64".parse().expect("v6"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::1".parse().expect("v6"),
        },
    ));
    {
        let mc2 = r2.multicast_mut();
        let mut vrf2 = VrfMulticastConfig {
            enabled: true,
            ipv6_enabled: true,
            ..VrfMulticastConfig::default()
        };
        vrf2.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
            group_acl: None,
            group_prefixes: vec!["239.10.0.0/16".parse().expect("v4")],
            override_dynamic: false,
            bidir: true,
        });
        vrf2.rp_config.bsr_candidate = Some(BsrCandidate {
            source_iface: "Loopback0".into(),
            priority: 200,
            hash_mask_len: 126,
            scope_prefix: None,
        });
        mc2.vrfs.insert(DEFAULT_VRF.into(), vrf2);
        mc2.interfaces.insert(
            "eth0".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Bidir),
                pim_v6_mode: Some(PimMode::Sparse),
                dr_priority: 200,
                ..InterfaceMulticastConfig::default()
            },
        );
        mc2.interfaces.insert(
            "eth1".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Bidir),
                pim_v6_mode: Some(PimMode::Sparse),
                static_joins: vec![MulticastGroupJoin {
                    group: IpAddr::V4(Ipv4Addr::new(239, 10, 1, 1)),
                    source: None,
                }],
                ..InterfaceMulticastConfig::default()
            },
        );
    }

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("mc-r1", "eth1"),
        NodeInterface::new("mc-r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device("mc-r1", NeutralDeviceConfig::from_model(r1))
        .with_device("mc-r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    assert!(!dp.multicast().is_empty());
    assert!(is_group_in_ssm_range(
        snap.device("mc-r1").expect("r1"),
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(232, 1, 1, 1)),
    ));
    assert!(is_group_in_ssm_range(
        snap.device("mc-r1").expect("r1"),
        DEFAULT_VRF,
        "ff3e::1".parse().expect("v6"),
    ));

    // iface_blocks_multicast for IPv4 & IPv6 denied vs permitted groups
    let r1_cfg = &snap.device("mc-r1").expect("r1").neutral;
    assert!(
        iface_blocks_multicast(
            r1_cfg,
            "eth0",
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5))),
            IpAddr::V4(Ipv4Addr::new(239, 99, 1, 1)),
            true,
        )
        .is_some()
    );
    assert!(
        iface_blocks_multicast(
            r1_cfg,
            "eth0",
            Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5))),
            IpAddr::V4(Ipv4Addr::new(239, 10, 1, 1)),
            true,
        )
        .is_none()
    );
    assert!(
        iface_blocks_multicast(
            r1_cfg,
            "eth0",
            Some("2001:db8:1::5".parse().expect("v6")),
            "ff0e::99:1".parse().expect("v6"),
            true,
        )
        .is_some()
    );

    // Bidir PIM trace mc-r1 -> mc-r2
    let dag_ok = dp.trace_multicast(
        "mc-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(239, 10, 1, 1)),
        hier_config_forwarding::MulticastPhase::default(),
    );
    assert!(!dag_ok.hops.is_empty());

    // Unsubscribed / ACL-blocked group
    let dag_blocked = dp.trace_multicast(
        "mc-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(239, 99, 1, 1)),
        hier_config_forwarding::MulticastPhase::default(),
    );
    assert!(!dag_blocked.hops.is_empty());

    // PIM DR election helper
    let dr = hier_config_forwarding::multicast::mfib::elect_pim_dr(
        &snap,
        dp.topology(),
        "mc-r1",
        "eth1",
        false,
    );
    assert_eq!(dr.as_deref(), Some("mc-r2"));
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_mpls_cspf_bier_sr_te_and_srv6_matrix() {
    use hier_config_forwarding::srv6::Srv6Dataplane;
    use hier_config_forwarding::{
        mpls::BierDataplane, mpls::CspfRequest, mpls::MplsLabelEntry, mpls::MplsMulticastDataplane,
        mpls::TrafficEngineeringDb, mpls::compute_mpls_dataplane, mpls::solve_cspf,
    };
    use hier_config_ir::{
        BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, IsisInterfaceConfig,
        IsisNetAddress, IsisProcess, LabelBlock, LdpConfig, MplsMulticastConfig, SrCandidatePath,
        SrCandidatePathKind, SrExplicitSegment, SrPrefixSid, SrTePolicy, Srv6Behavior, Srv6Locator,
        Srv6SidFormat, Srv6StaticSid, TeMetricType,
    };

    // 1. MplsLabelEntry, empty checks
    let lbl = MplsLabelEntry::new(16001, true);
    assert_eq!(lbl.label, 16001);
    assert!(BierDataplane::default().is_empty());
    assert!(MplsMulticastDataplane::default().is_empty());
    assert!(
        Srv6Dataplane::empty()
            .lookup_local_sid("r1", "fc00::1".parse().expect("v6"))
            .is_none()
    );
    assert!(
        Srv6Dataplane::empty()
            .lookup_locator_route("r1", "fc00::1".parse().expect("v6"))
            .is_none()
    );

    // 2. 3-node MPLS / SR-MPLS / BIER / SRv6 topology
    let build_mpls_node = |name: &str,
                           idx: u32,
                           lo4: &str,
                           lo6: &str,
                           ifaces: &[(&str, &str, &str)],
                           bfr_id: u16,
                           add_sr_te: bool| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let mut lo_if = NeutralInterface::new("Loopback0")
            .with_ipv4_address(lo4.parse().expect("lo4"))
            .with_ipv6_address(lo6.parse().expect("lo6"));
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
        for &(ifn, v4, v6) in ifaces {
            let mut iface = NeutralInterface::new(ifn)
                .with_ipv4_address(v4.parse().expect("v4"))
                .with_ipv6_address(v6.parse().expect("v6"));
            iface.protocols_mut().isis = Some(IsisInterfaceConfig {
                process_tag: Some("CORE".into()),
                metric_l2: Some(10),
                ..IsisInterfaceConfig::default()
            });
            iface.mpls_mut().mpls_enabled = true;
            iface.mpls_mut().ldp_enabled = Some(true);
            iface.mpls_mut().rsvp_enabled = true;
            iface.mpls_mut().rsvp_bandwidth_kbps = Some(100_000);
            iface.mpls_mut().affinities.insert("red".into());
            iface.mpls_mut().srlgs.insert("srlg-10".into());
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
            if add_sr_te {
                mpls.sr_segment_lists.insert(
                    "SL-R2-R3".into(),
                    vec![
                        SrExplicitSegment::MplsLabel {
                            index: 10,
                            label: 16002,
                        },
                        SrExplicitSegment::MplsLabel {
                            index: 20,
                            label: 16003,
                        },
                    ],
                );
                mpls.sr_policies.push(SrTePolicy {
                    name: "POL-TO-R3".into(),
                    color: 100,
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 3)),
                    binding_sid: None,
                    autoroute_announce: false,
                    candidate_paths: vec![SrCandidatePath {
                        preference: 100,
                        kind: SrCandidatePathKind::Explicit {
                            segment_list: "SL-R2-R3".into(),
                            weight: 1,
                        },
                    }],
                });
                mpls.sr_policies.push(SrTePolicy {
                    name: "POL-DOWN".into(),
                    color: 200,
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 99)),
                    binding_sid: None,
                    autoroute_announce: false,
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
            let mcast = cfg.multicast_mut();
            let mut mm = MplsMulticastConfig {
                mldp_enabled: true,
                ..MplsMulticastConfig::default()
            };
            mm.bier_domains.insert(
                0,
                BierSubDomainConfig {
                    sub_domain_id: 0,
                    bfr_id,
                    bfr_prefix: lo4.parse().expect("lo4"),
                    bsl: BitStringLength::Bsl256,
                    encap: BierEncap::Mpls {
                        label_block: LabelBlock {
                            start: 30000 + idx * 100,
                            end: 30000 + idx * 100 + 99,
                        },
                    },
                    underlay_igp: BierUnderlay::Isis,
                },
            );
            mcast.mpls = Some(mm);
        }

        {
            let srv6 = cfg.srv6_mut();
            srv6.enabled = true;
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
            srv6.static_sids.push(Srv6StaticSid {
                sid: format!("fc00:0:{idx:x}::1/128").parse().expect("sid"),
                behavior: Srv6Behavior::End,
                vrf: None,
                next_hop: None,
                egress_iface: None,
            });
        }

        NeutralDeviceConfig::from_model(cfg)
    };

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("mp-r1", "eth0"),
        NodeInterface::new("mp-r2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("mp-r2", "eth1"),
        NodeInterface::new("mp-r3", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device(
            "mp-r1",
            build_mpls_node(
                "mp-r1",
                1,
                "10.255.0.1/32",
                "fc00:0:1::1/128",
                &[("eth0", "10.12.0.1/30", "2001:db8:12::1/64")],
                1,
                true,
            ),
        )
        .with_device(
            "mp-r2",
            build_mpls_node(
                "mp-r2",
                2,
                "10.255.0.2/32",
                "fc00:0:2::1/128",
                &[
                    ("eth0", "10.12.0.2/30", "2001:db8:12::2/64"),
                    ("eth1", "10.23.0.1/30", "2001:db8:23::1/64"),
                ],
                2,
                false,
            ),
        )
        .with_device(
            "mp-r3",
            build_mpls_node(
                "mp-r3",
                3,
                "10.255.0.3/32",
                "fc00:0:3::1/128",
                &[("eth0", "10.23.0.2/30", "2001:db8:23::2/64")],
                3,
                false,
            ),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let mpls_direct = compute_mpls_dataplane(&snap, dp.topology(), dp.isis_adjacencies());
    assert!(!mpls_direct.lfibs.is_empty());

    // BIER stateless packet replication
    let (delivered, hops) = dp.multicast().bier.replicate_packet("mp-r1", 0, &[2, 3]);
    assert!(!delivered.is_empty() || !hops.is_empty());

    // SRv6 local SID & locator lookup
    let _ = dp
        .srv6()
        .lookup_local_sid("mp-r1", "fc00:0:1::1".parse().expect("v6"));
    let _ = dp
        .srv6()
        .lookup_locator_route("mp-r1", "fc00:0:3::1".parse().expect("v6"));

    // CSPF success + bandwidth / affinity / SRLG / max_metric failure reasons
    let ted = TrafficEngineeringDb::from_snapshot(&snap, dp.topology(), dp.isis_adjacencies());
    let req_ok = CspfRequest::simple("mp-r1", "mp-r3", TeMetricType::Igp);
    assert!(solve_cspf(&ted, &req_ok).is_ok());

    let mut req_bw = CspfRequest::simple("mp-r1", "mp-r3", TeMetricType::Te);
    req_bw.bandwidth_kbps = 999_999_999;
    assert!(solve_cspf(&ted, &req_bw).is_err());

    let mut req_aff = CspfRequest::simple("mp-r1", "mp-r3", TeMetricType::Igp);
    req_aff.affinity_include_all.insert("blue".into());
    assert!(solve_cspf(&ted, &req_aff).is_err());

    let mut req_srlg = CspfRequest::simple("mp-r1", "mp-r3", TeMetricType::Igp);
    req_srlg.exclude_srlgs.insert("srlg-10".into());
    assert!(solve_cspf(&ted, &req_srlg).is_err());

    let mut req_metric = CspfRequest::simple("mp-r1", "mp-r3", TeMetricType::HopCount);
    req_metric.max_metric = Some(1);
    assert!(solve_cspf(&ted, &req_metric).is_err());

    // Traceroute with explicit MPLS label stack
    let flow = tcp_v4_flow("10.255.0.1", "10.255.0.3", 50000, 443);
    let mpls_traces = TracerouteEngine::new(&dp)
        .with_mpls_label_stack(&[16003])
        .trace(&StartLocation::node_vrf("mp-r1", DEFAULT_VRF), flow);
    assert!(!mpls_traces.is_empty());
}

// =============================================================================
// Round 2: trace_mpls, trace_srv6, verified tunnels, Firewall ACL/ISDB BDD,
//          Multicast OISM/SMET, MSDP SA-filter ACLs, Bidir DF election
// =============================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn b90_round2_traceroute_mpls_srv6_ti_lfa_and_tunnels() {
    use hier_config_ir::{
        IsisInterfaceConfig, IsisNetAddress, IsisProcess, LabelBlock, LdpConfig, SrOdnTemplate,
        SrPrefixSid, Srv6Behavior, Srv6CandidatePath, Srv6CandidatePathKind, Srv6Locator,
        Srv6OdnTemplate, Srv6SidFormat, Srv6StaticSid, Srv6TePolicy, TeMetricType,
    };

    // 1. Verified GRE tunnels + `from_snapshot_with_seed` + `is_tunnel_endpoint_reachable_fib`
    let mut t1 = NeutralConfig::new().with_hostname("tun-r1");
    t1.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.255.1.1/32".parse().expect("lo")),
    );
    t1.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.0.12.1/30".parse().expect("v4")),
    );
    let mut gre1 =
        NeutralInterface::new("Tunnel0").with_ipv4_address("172.16.0.1/30".parse().expect("v4"));
    gre1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 1, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 1, 2))),
        mode: Some(TunnelMode::GreIp),
        ..TunnelConfig::default()
    }));
    t1.interfaces.insert("Tunnel0".into(), gre1);
    t1.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.1.2/32".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));

    let mut t2 = NeutralConfig::new().with_hostname("tun-r2");
    t2.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.255.1.2/32".parse().expect("lo")),
    );
    t2.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.0.12.2/30".parse().expect("v4")),
    );
    let mut gre2 =
        NeutralInterface::new("Tunnel0").with_ipv4_address("172.16.0.2/30".parse().expect("v4"));
    gre2.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 1, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 1, 1))),
        mode: Some(TunnelMode::GreIp),
        ..TunnelConfig::default()
    }));
    t2.interfaces.insert("Tunnel0".into(), gre2);
    t2.routing_mut().static_routes.push(StaticRoute::new(
        "10.255.1.1/32".parse().expect("v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        },
    ));

    let mut l1_tun = Layer1Topology::new();
    l1_tun.add_edge(Layer1Edge::new(
        NodeInterface::new("tun-r1", "eth0"),
        NodeInterface::new("tun-r2", "eth0"),
    ));
    let tun_snap = NetworkSnapshot::new()
        .with_device("tun-r1", NeutralDeviceConfig::from_model(t1))
        .with_device("tun-r2", NeutralDeviceConfig::from_model(t2))
        .with_layer1(l1_tun);
    let dp_seed = Dataplane::from_snapshot_with_seed(&tun_snap, 42);
    assert!(dp_seed.is_tunnel_endpoint_reachable_fib(
        "tun-r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 255, 1, 2)),
    ));
    let dp_verified = Dataplane::from_snapshot_with_verified_tunnels(&tun_snap);
    assert!(!dp_verified.topology().tunnel_edges.is_empty());

    // 2. 4-node Diamond MPLS + SR-MPLS ODN + SRv6 TE/ODN + TI-LFA -> trace_mpls & trace_srv6
    let build_diamond_node = |name: &str,
                              idx: u32,
                              lo4: &str,
                              lo6: &str,
                              ifaces: &[(&str, &str, &str)],
                              headend: bool| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let mut lo_if = NeutralInterface::new("Loopback0")
            .with_ipv4_address(lo4.parse().expect("lo4"))
            .with_ipv6_address(lo6.parse().expect("lo6"));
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

        for &(ifn, v4, v6) in ifaces {
            let mut iface = NeutralInterface::new(ifn)
                .with_ipv4_address(v4.parse().expect("v4"))
                .with_ipv6_address(v6.parse().expect("v6"));
            iface.protocols_mut().isis = Some(IsisInterfaceConfig {
                process_tag: Some("CORE".into()),
                metric_l2: Some(10),
                frr_ti_lfa: true,
                ..IsisInterfaceConfig::default()
            });
            iface.mpls_mut().mpls_enabled = true;
            iface.mpls_mut().ldp_enabled = Some(true);
            iface.mpls_mut().rsvp_enabled = true;
            iface.mpls_mut().rsvp_bandwidth_kbps = Some(100_000);
            // Add an ingress L3 ACL on transit p1 so `MplsBypassedL3Acl` fires
            if name == "dm-p1" {
                iface.security_mut().ingress_ipv4_acl = Some("TRANSIT-ACL".into());
            }
            cfg.interfaces.insert(ifn.into(), iface);
        }
        if name == "dm-p1" {
            cfg.security_mut().ipv4_acls.insert(
                "TRANSIT-ACL",
                IpAccessList {
                    name: "TRANSIT-ACL".into(),
                    lines: vec![AclLine::new(AclAction::Deny)],
                },
            );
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
            if headend {
                mpls.sr_odn_colors.insert(
                    300,
                    SrOdnTemplate {
                        color: 300,
                        metric_type: TeMetricType::Igp,
                        max_metric: None,
                        affinity_exclude_any: BTreeSet::new(),
                        affinity_include_any: BTreeSet::new(),
                        affinity_include_all: BTreeSet::new(),
                        maximum_sid_depth: None,
                    },
                );
            }
        }

        {
            let srv6 = cfg.srv6_mut();
            srv6.enabled = true;
            srv6.encap_source_address =
                Some(lo6.split('/').next().expect("ip").parse().expect("v6"));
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
            srv6.static_sids.push(Srv6StaticSid {
                sid: format!("fc00:0:{idx:x}::1/128").parse().expect("sid"),
                behavior: Srv6Behavior::End,
                vrf: None,
                next_hop: None,
                egress_iface: None,
            });
            srv6.static_sids.push(Srv6StaticSid {
                sid: format!("fc00:0:{idx:x}::d4/128").parse().expect("sid"),
                behavior: Srv6Behavior::EndDt4,
                vrf: Some(DEFAULT_VRF.into()),
                next_hop: None,
                egress_iface: None,
            });
            if headend {
                srv6.te_policies.push(Srv6TePolicy {
                    name: "SRV6-POL-TO-PE2".into(),
                    color: 400,
                    endpoint: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 4)),
                    locator: Some("MAIN".into()),
                    binding_sid: None,
                    autoroute_announce: true,
                    candidate_paths: vec![Srv6CandidatePath {
                        preference: 100,
                        kind: Srv6CandidatePathKind::Dynamic {
                            metric_type: TeMetricType::Igp,
                            max_metric: None,
                            affinity_exclude_any: BTreeSet::new(),
                            affinity_include_any: BTreeSet::new(),
                            affinity_include_all: BTreeSet::new(),
                        },
                    }],
                });
                srv6.odn_colors.insert(
                    500,
                    Srv6OdnTemplate {
                        color: 500,
                        locator: Some("MAIN".into()),
                        metric_type: TeMetricType::Igp,
                        max_metric: None,
                        affinity_exclude_any: BTreeSet::new(),
                        affinity_include_any: BTreeSet::new(),
                        affinity_include_all: BTreeSet::new(),
                    },
                );
            }
        }

        NeutralDeviceConfig::from_model(cfg)
    };

    let mut l1 = Layer1Topology::new();
    // Diamond: pe1 -> p1 -> pe2 AND pe1 -> p2 -> pe2
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dm-pe1", "eth0"),
        NodeInterface::new("dm-p1", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dm-pe1", "eth1"),
        NodeInterface::new("dm-p2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dm-p1", "eth1"),
        NodeInterface::new("dm-pe2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("dm-p2", "eth1"),
        NodeInterface::new("dm-pe2", "eth1"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device(
            "dm-pe1",
            build_diamond_node(
                "dm-pe1",
                1,
                "10.255.0.1/32",
                "fc00:0:1::1/128",
                &[
                    ("eth0", "10.1.2.1/30", "2001:db8:12::1/64"),
                    ("eth1", "10.1.3.1/30", "2001:db8:13::1/64"),
                ],
                true,
            ),
        )
        .with_device(
            "dm-p1",
            build_diamond_node(
                "dm-p1",
                2,
                "10.255.0.2/32",
                "fc00:0:2::1/128",
                &[
                    ("eth0", "10.1.2.2/30", "2001:db8:12::2/64"),
                    ("eth1", "10.2.4.1/30", "2001:db8:24::1/64"),
                ],
                false,
            ),
        )
        .with_device(
            "dm-p2",
            build_diamond_node(
                "dm-p2",
                3,
                "10.255.0.3/32",
                "fc00:0:3::1/128",
                &[
                    ("eth0", "10.1.3.2/30", "2001:db8:13::2/64"),
                    ("eth1", "10.3.4.1/30", "2001:db8:34::1/64"),
                ],
                false,
            ),
        )
        .with_device(
            "dm-pe2",
            build_diamond_node(
                "dm-pe2",
                4,
                "10.255.0.4/32",
                "fc00:0:4::1/128",
                &[
                    ("eth0", "10.2.4.2/30", "2001:db8:24::2/64"),
                    ("eth1", "10.3.4.2/30", "2001:db8:34::2/64"),
                ],
                false,
            ),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let start = StartLocation::node_vrf("dm-pe1", DEFAULT_VRF);
    let flow = tcp_v4_flow("10.255.0.1", "10.255.0.4", 50000, 443);

    // MPLS trace: normal, ODN color 300, failed edge with TI-LFA fast_reroute=true & false
    let mpls_ok = TracerouteEngine::new(&dp).trace_mpls(&start, flow, None, &[], false);
    assert!(!mpls_ok.is_empty());
    let mpls_odn = TracerouteEngine::new(&dp).trace_mpls(&start, flow, Some(300), &[], false);
    assert!(!mpls_odn.is_empty());
    let failed = vec![("dm-pe1".to_string(), "eth0".to_string())];
    let mpls_frr = TracerouteEngine::new(&dp).trace_mpls(&start, flow, None, &failed, true);
    assert!(!mpls_frr.is_empty());
    let mpls_no_frr =
        TracerouteEngine::new(&dp).trace_mpls(&start, flow, Some(300), &failed, false);
    assert!(!mpls_no_frr.is_empty());

    // SRv6 trace: normal color 400, ODN color 500, failed edge with fast_reroute=true & false
    let srv6_ok = TracerouteEngine::new(&dp).trace_srv6(&start, flow, Some(400), &[], false);
    assert!(!srv6_ok.is_empty());
    let srv6_odn = TracerouteEngine::new(&dp).trace_srv6(&start, flow, Some(500), &[], false);
    assert!(!srv6_odn.is_empty());
    let srv6_frr = TracerouteEngine::new(&dp).trace_srv6(&start, flow, Some(400), &failed, true);
    assert!(!srv6_frr.is_empty());
    let srv6_no_frr =
        TracerouteEngine::new(&dp).trace_srv6(&start, flow, Some(400), &failed, false);
    assert!(!srv6_no_frr.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_round2_firewall_zone_bdd_acls_isdb_and_services() {
    use hier_config_forwarding::{
        firewall::compile_zone_policy_to_bdds_with_resolutions,
        firewall::evaluate_zone_transition_with_context,
    };

    let mut fw = NeutralConfig::new().with_hostname("fw-bdd");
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
    fw.security_mut().ipv4_acls.insert(
        "Z-ACL-V4",
        IpAccessList {
            name: "Z-ACL-V4".into(),
            lines: vec![AclLine {
                action: AclAction::Permit,
                src_prefix: Some("10.1.0.0/24".parse().expect("v4")),
                protocol: IpProtocol::Tcp,
                dst_ports: vec![PortRange::single(443)],
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );
    fw.security_mut().ipv6_acls.insert(
        "Z-ACL-V6",
        Ipv6AccessList {
            name: "Z-ACL-V6".into(),
            lines: vec![Ipv6AclLine {
                action: AclAction::Permit,
                src_prefix: Some("2001:db8:1::/64".parse().expect("v6")),
                protocol: IpProtocol::Tcp,
                dst_ports: vec![PortRange::single(443)],
                ..Ipv6AclLine::new(AclAction::Permit)
            }],
        },
    );
    fw.security_mut().service_object_groups.insert(
        "APP-SVC-GRP",
        Arc::new(ServiceObjectGroup {
            name: "APP-SVC-GRP".into(),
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

    let mut r1 = ZonePolicyRule::new("acl-or-rule", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    r1.extras_mut().match_ipv4_acls = vec!["Z-ACL-V4".into()];
    r1.extras_mut().match_ipv6_acls = vec!["Z-ACL-V6".into()];
    r1.match_all_selectors = false;

    let mut r2 = ZonePolicyRule::new("acl-and-both-af", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    r2.extras_mut().match_ipv4_acls = vec!["Z-ACL-V4".into()];
    r2.extras_mut().match_ipv6_acls = vec!["Z-ACL-V6".into()];
    r2.match_all_selectors = true;

    let mut r3 = ZonePolicyRule::new("isdb-and-apps", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    r3.extras_mut().internet_services = str_set(&["SaaS-Cloud"]);
    r3.applications = str_set(&["dns", "https", "APP-SVC-GRP"]);

    let mut r4 = ZonePolicyRule::new("acl-and-missing", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust");
    r4.extras_mut().match_ipv4_acls = vec!["NO-SUCH-ACL".into()];
    r4.match_all_selectors = true;

    fw.security_mut().zone_policies.extend([
        Arc::new(r1),
        Arc::new(r2),
        Arc::new(r3),
        Arc::new(r4),
    ]);

    let mut resolutions = RuntimeResolutions::new();
    resolutions.insert_isdb(
        "SaaS-Cloud",
        vec![IsdbServiceEndpoint::new(
            "198.51.100.0/24".parse().expect("pfx"),
            IpProtocol::Tcp,
            Some(PortRange::single(443)),
        )],
    );

    let mut arena = BddArena::new();
    let compiled = compile_zone_policy_to_bdds_with_resolutions(
        &mut arena,
        &fw,
        "trust",
        "untrust",
        Some(&resolutions),
    )
    .expect("compile bdd");
    assert!(!compiled.permit_bdd.is_false());

    let f4 = tcp_v4_flow("10.1.0.5", "198.51.100.10", 50000, 443);
    let dec = evaluate_zone_transition_with_context(
        "fw-bdd",
        &fw,
        Some("eth0"),
        "eth1",
        f4,
        None,
        Some(&resolutions),
        None,
    )
    .expect("zone decision");
    assert_eq!(dec.action, AclAction::Permit);
}

#[test]
#[allow(clippy::too_many_lines)]
fn b90_round2_multicast_oism_msdp_acl_and_bidir_df() {
    use hier_config_ir::{
        EvpnMulticastConfig, InterfaceMulticastConfig, MsdpPeer, MulticastActiveSource,
        MulticastGroupJoin, PimMode, StaticRpEntry, VrfMulticastConfig, VxlanVniConfig,
    };

    // 2 EVPN VTEPs with OISM SBD VNI 50000 + MSDP SA-filter ACLs (IPv4 & IPv6)
    let build_vtep = |name: &str, lo: &str, eth0: &str, peer_lo: &str, is_rx: bool| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        cfg.interfaces.insert(
            "Loopback0".into(),
            NeutralInterface::new("Loopback0").with_ipv4_address(lo.parse().expect("lo")),
        );
        cfg.interfaces.insert(
            "eth0".into(),
            NeutralInterface::new("eth0").with_ipv4_address(eth0.parse().expect("eth0")),
        );
        cfg.interfaces.insert(
            "Vlan10".into(),
            NeutralInterface::new("Vlan10")
                .with_ipv4_address(
                    if is_rx {
                        "10.10.10.2/24"
                    } else {
                        "10.10.10.1/24"
                    }
                    .parse()
                    .expect("svi"),
                )
                .with_vrf("TENANT"),
        );
        cfg.security_mut().ipv4_acls.insert(
            "SA-FILT",
            IpAccessList {
                name: "SA-FILT".into(),
                lines: vec![AclLine {
                    action: AclAction::Permit,
                    src_prefix: Some("10.10.10.0/24".parse().expect("v4")),
                    dst_prefix: Some("239.20.0.0/16".parse().expect("v4")),
                    ..AclLine::new(AclAction::Permit)
                }],
            },
        );
        cfg.security_mut().ipv6_acls.insert(
            "RP-V6-ACL",
            Ipv6AccessList {
                name: "RP-V6-ACL".into(),
                lines: vec![Ipv6AclLine {
                    action: AclAction::Permit,
                    dst_prefix: Some("ff0e::/16".parse().expect("v6")),
                    ..Ipv6AclLine::new(AclAction::Permit)
                }],
            },
        );
        let mut vni = VxlanVniConfig::l2(50000, 10);
        vni.vrf = Some("TENANT".into());
        vni.source_interface = Some("Loopback0".into());
        vni.flood_vteps.insert(peer_lo.parse().expect("v4"));
        cfg.overlays_mut().vxlan_vnis.insert(50000, vni);

        let mc = cfg.multicast_mut();
        let mut vrf = VrfMulticastConfig {
            enabled: true,
            ipv6_enabled: true,
            ..VrfMulticastConfig::default()
        };
        vrf.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: lo.split('/').next().expect("ip").parse().expect("v4"),
            group_acl: None,
            group_prefixes: vec!["239.20.0.0/16".parse().expect("v4")],
            override_dynamic: false,
            bidir: false,
        });
        vrf.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: "2001:db8:ff::1".parse().expect("v6"),
            group_acl: Some("RP-V6-ACL".into()),
            group_prefixes: vec![],
            override_dynamic: false,
            bidir: false,
        });
        vrf.msdp.get_or_insert_default().peers.push(MsdpPeer {
            peer_ip: peer_lo.parse().expect("v4"),
            connect_source: Some("Loopback0".into()),
            mesh_group: Some("MG1".into()),
            sa_filter_in: Some("SA-FILT".into()),
            sa_filter_out: Some("SA-FILT".into()),
            default_peer: false,
            password: None,
        });
        if !is_rx {
            vrf.active_sources.push(MulticastActiveSource {
                source: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 50)),
                group: IpAddr::V4(Ipv4Addr::new(239, 20, 1, 1)),
                ingress_iface: Some("Vlan10".into()),
                rate_kbps: Some(1000),
            });
        }
        mc.vrfs.insert(DEFAULT_VRF.into(), vrf);
        mc.interfaces.insert(
            "eth0".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Sparse),
                ..InterfaceMulticastConfig::default()
            },
        );
        mc.interfaces.insert(
            "Vlan10".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Sparse),
                igmp_enabled: true,
                static_joins: if is_rx {
                    vec![MulticastGroupJoin {
                        group: IpAddr::V4(Ipv4Addr::new(239, 20, 1, 1)),
                        source: None,
                    }]
                } else {
                    vec![]
                },
                ..InterfaceMulticastConfig::default()
            },
        );
        mc.evpn = Some(EvpnMulticastConfig {
            igmp_snooping_proxy: true,
            mld_snooping_proxy: false,
            smet_enabled: true,
            oism_enabled: true,
            sbd_vni: Some(50000),
            underlay_tunnel: None,
        });
        NeutralDeviceConfig::from_model(cfg)
    };

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("oism-v1", "eth0"),
        NodeInterface::new("oism-v2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_device(
            "oism-v1",
            build_vtep(
                "oism-v1",
                "10.255.10.1/32",
                "10.0.12.1/30",
                "10.255.10.2",
                false,
            ),
        )
        .with_device(
            "oism-v2",
            build_vtep(
                "oism-v2",
                "10.255.10.2/32",
                "10.0.12.2/30",
                "10.255.10.1",
                true,
            ),
        )
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(!dp.multicast().is_empty());

    // Exercise `elect_pim_assert_or_bidir_df`
    let lan_routers = vec![
        ("oism-v1".to_string(), "eth0".to_string()),
        ("oism-v2".to_string(), "eth0".to_string()),
    ];
    let _ = hier_config_forwarding::multicast::mfib::elect_pim_assert_or_bidir_df(
        &snap,
        dp.packed_ribs(),
        dp.route_arena(),
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        &lan_routers,
    );
}
