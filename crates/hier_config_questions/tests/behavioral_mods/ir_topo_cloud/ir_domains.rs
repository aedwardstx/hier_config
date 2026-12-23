//! Vendor-neutral behavioral tests for `hier_config_ir` domain modules:
//! `multicast`, `firewall`, `policy_fwd`, `qos`, `nfv_sdwan`, `mpls`,
//! `load_balancer`, `stp`, `nac`, `srv6`, and `evpn`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::firewall::ApplicationGroup;
use hier_config_ir::mpls::TeMetricType;
use hier_config_ir::{
    AclAction, BitStringLength, CbacInspectGroup, FilterInterfaceMatch, InterfaceFilterContext,
    InterfaceMulticastConfig, IpProtocol, IrLabelMode, LabelBlock, LbAlgorithm, LinkSlaMetrics,
    MplsConfig, MulticastConfig, NacUserRole, NatDirection, NatKind, NatRule, NetworkObjectGroup,
    PbrEntry, PbrNextHop, PbrPolicy, PimMode, PmsiTunnelSpec, PoolMember, PortRange, QosClassMap,
    QosClassMatchClause, QosClassMatchMode, QosMatchCriterion, QosPolicyClass, QosPolicyMap,
    SdWanOverlayConfig, SdWanPathPolicy, SdWanSlaClass, SecurityZone, ServiceObjectGroup,
    Srv6Behavior, Srv6SidFormat, StpConfig, StpInterfaceConfig, StpMode, SwitchportNacPolicy,
    TransparentBridgeChain, VirtualServer, VlanRewrite, WebfilterProfile, WebfilterUrlAction,
    WebfilterUrlEntry, WebfilterUrlMatchType, ZonePolicyRule, extract_ipv6_embedded_rp,
    is_multicast_ip, resolve_firewall_application,
};

#[test]
fn ir_domains_multicast_and_firewall_coverage() {
    // Multicast: PimMode, BitStringLength, PmsiTunnelSpec, MulticastConfig builders & refs
    for (mode, adj, s) in [
        (PimMode::Sparse, true, "sparse"),
        (PimMode::Dense, true, "dense"),
        (PimMode::SparseDense, true, "sparse_dense"),
        (PimMode::SsmOnly, true, "ssm_only"),
        (PimMode::Bidir, true, "bidir"),
        (PimMode::Passive, false, "passive"),
    ] {
        assert_eq!(mode.forms_adjacency(), adj);
        assert_eq!(mode.as_str(), s);
    }

    for (bsl, bits) in [
        (BitStringLength::Bsl64, 64),
        (BitStringLength::Bsl128, 128),
        (BitStringLength::Bsl256, 256),
    ] {
        assert_eq!(bsl.bits(), bits);
        assert_eq!(BitStringLength::from_bits(bits), Some(bsl));
    }
    assert_eq!(BitStringLength::from_bits(99), None);

    for spec in [
        PmsiTunnelSpec::IngressReplication {
            label_mode: IrLabelMode::PerVrf,
        },
        PmsiTunnelSpec::RsvpTeP2mp {
            template_name: "T1".to_string(),
        },
        PmsiTunnelSpec::MldpP2mp {
            in_band_signaling: false,
            recursive_fec: false,
        },
        PmsiTunnelSpec::GreDefaultMdt {
            group: IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1)),
        },
        PmsiTunnelSpec::Bier {
            sub_domain_id: 0,
            bsl: BitStringLength::Bsl256,
        },
    ] {
        assert!(spec.rfc6514_tunnel_type() <= 11);
        assert!(!spec.kind_name().is_empty());
    }

    let mut mc = MulticastConfig::default();
    assert!(mc.is_empty());
    mc.default_vrf_mut().ssm_enabled = true;
    assert_eq!(mc.default_vrf_mut().effective_ssm_ranges_v6().len(), 1);
    mc.vrf_mut("BLUE").ssm_enabled = true;
    let if_mc = mc.interface_mut("Eth1");
    assert!(!if_mc.has_pim());
    assert!(!if_mc.has_joins());
    if_mc.pim_mode = Some(PimMode::Sparse);
    assert!(if_mc.has_pim());
    assert!(mc.mbgp_mut().is_empty());
    assert!(mc.mvpn_bgp_mut().is_empty());
    assert!(mc.mpls_mut().is_empty());
    assert!(mc.evpn_mut().is_empty());
    let _refs = mc.collect_structure_refs();
    assert!(
        InterfaceMulticastConfig::default()
            .igmp_join_groups
            .is_empty()
    );

    // Embedded-RP & is_multicast_ip
    assert!(is_multicast_ip(IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1))));
    assert!(!is_multicast_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(is_multicast_ip(IpAddr::V6("ff0e::1".parse().expect("v6"))));
    let embedded_grp: Ipv6Addr = "ff7e:440:2001:db8:1234::1".parse().expect("v6");
    assert_eq!(
        extract_ipv6_embedded_rp(embedded_grp),
        Some("2001:db8:1234::4".parse().expect("rp"))
    );
    assert_eq!(
        extract_ipv6_embedded_rp("ff0e::1".parse().expect("v6")),
        None
    );

    // Firewall: SecurityZone, ZonePolicyRule, ApplicationGroup, WebfilterProfile,
    // CbacInspectGroup, FilterInterfaceMatch, InterfaceFilterContext, resolve_firewall_application
    let zone = SecurityZone::new("DMZ")
        .with_interface("Eth1")
        .with_intra_zone_action(AclAction::Deny);
    assert_eq!(zone.intra_zone_action, AclAction::Deny);

    let zpr = ZonePolicyRule::new("ALLOW_WEB", AclAction::Permit)
        .with_src_zone("TRUST")
        .with_dst_zone("UNTRUST")
        .with_src_prefix("10.0.0.0/8".parse().expect("pfx"))
        .with_dst_prefix("0.0.0.0/0".parse().expect("pfx"))
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(443))
        .with_application("HTTPS")
        .with_src_object_group("OG1")
        .with_dst_object_group("OG2")
        .with_internet_service("Office365")
        .with_webfilter_profile("CORP_WEB")
        .with_negate_src_addresses(false)
        .with_negate_dst_addresses(false)
        .with_negate_services(false)
        .with_enabled(true)
        .with_stateful(true)
        .with_log(true)
        .with_match_ipv4_acl("ACL1")
        .with_match_ipv6_acl("ACL6")
        .with_match_all_selectors(true);
    assert!(zpr.matches_zones("TRUST", "UNTRUST"));
    assert!(!zpr.matches_zones("DMZ", "UNTRUST"));

    let _ag = ApplicationGroup::new("WEB_APPS");

    let wf = WebfilterProfile::new("CORP_WEB")
        .with_entry(WebfilterUrlEntry::new(
            "*.example.com",
            WebfilterUrlMatchType::Wildcard,
            WebfilterUrlAction::Allow,
        ))
        .with_entry(WebfilterUrlEntry::new(
            "evil.org",
            WebfilterUrlMatchType::Simple,
            WebfilterUrlAction::Block,
        ))
        .with_entry(WebfilterUrlEntry::new(
            "^https://bad\\.test/.*",
            WebfilterUrlMatchType::Regex,
            WebfilterUrlAction::Block,
        ));
    assert!(wf.entries[0].matches_l7(Some("sub.example.com"), None));
    assert!(wf.entries[1].matches_l7(Some("evil.org"), None));
    assert!(wf.entries[2].matches_l7(None, Some("https://bad.test/login")));

    let cbac = CbacInspectGroup::new("CBAC_OUT")
        .with_protocol("tcp")
        .with_protocol("udp")
        .with_protocol("icmp")
        .with_protocol("http")
        .with_protocol("https")
        .with_protocol("dns")
        .with_protocol("ftp")
        .with_protocol("ssh")
        .with_protocol("smtp");
    assert!(cbac.matches_packet(6, 50000, 443));
    assert!(cbac.matches_packet(17, 50000, 53));
    assert!(cbac.matches_packet(1, 0, 0));

    let fim = FilterInterfaceMatch::new()
        .with_interface("Eth1")
        .with_interface_group(1)
        .with_interface_group_except(2)
        .with_group_token("3")
        .with_group_except_token("4");
    assert!(!fim.is_empty());
    let g1 = BTreeSet::from([1u8]);
    assert!(fim.matches("Eth1", Some(&g1)));
    assert!(!fim.matches_with_filter_group("Eth2", None, Some(&g1)));

    let ifc = InterfaceFilterContext::new()
        .with_interface_group("Eth1", 1)
        .with_line_match("ACL1", 0, fim);
    assert!(ifc.line_matches_interface("ACL1", 0, "Eth1"));
    assert!(ifc.line_matches_interface("ACL_OTHER", 0, "Eth9"));

    for app in ["HTTP", "HTTPS", "SSH", "DNS", "BGP", "NTP", "ICMP", "ALL"] {
        assert!(
            resolve_firewall_application(app).is_some(),
            "app {app} should resolve"
        );
    }
    for app in [
        "SMTP",
        "SNMP",
        "SYSLOG",
        "PING",
        "TELNET",
        "FTP",
        "LDAP",
        "LDAPS",
        "RDP",
        "SMB",
        "MYSQL",
        "POSTGRESQL",
        "junos-https",
        "junos-ssh",
        "junos-dns-udp",
        "junos-icmp-all",
        "ms-rdp",
    ] {
        let _ = resolve_firewall_application(app);
    }
    assert!(resolve_firewall_application("UNKNOWN_APP_XYZ").is_none());
}

#[test]
fn ir_domains_policy_qos_sdwan_mpls_lb_stp_nac_srv6_evpn() {
    // policy_fwd
    let og = NetworkObjectGroup::new("OG1")
        .with_ipv6_prefix("2001:db8::/32".parse().expect("v6"))
        .with_fqdn("api.example.com");
    assert_eq!(og.ipv6_prefixes().len(), 1);
    let _sog = ServiceObjectGroup::new("SOG1");

    let nat64 = NatRule {
        name: "NAT64".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some("2001:db8::/96".parse().expect("pfx")),
        translated_prefix: Some("198.51.100.0/24".parse().expect("pfx")),
        ip_protocol: Some(6),
        match_port: Some(8080),
        translated_port: Some(80),
        pool_name: None,
        interface: None,
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: true,
    };
    assert!(nat64.is_nat64());
    assert!(!nat64.is_nat66());
    assert!(nat64.has_port_translation());
    assert!(nat64.match_ipv6_prefix().is_some());
    assert!(nat64.translated_ipv4_prefix().is_some());
    assert!(nat64.match_ipv4_prefix().is_none());
    assert!(nat64.translated_ipv6_prefix().is_none());

    let nh = PbrNextHop::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
        .with_track_id(5)
        .with_vrf("BLUE");
    assert_eq!(nh.track_id, Some(5));
    let mut pe = PbrEntry {
        name: Some("E1".to_string()),
        sequence: Some(10),
        bypass: false,
        match_acl: Some("ACL1".to_string()),
        match_acls: vec!["ACL2".to_string()],
        match_prefix_lists: Vec::new(),
        src_prefixes: Vec::new(),
        dst_prefixes: Vec::new(),
        protocol: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        dscps: Vec::new(),
        packet_length_min: None,
        packet_length_max: None,
        set_next_hop: None,
        next_hops: vec![nh],
        default_next_hop: false,
        set_next_vrf: None,
        set_interface: None,
        drop: false,
    };
    assert_eq!(pe.effective_acls(), vec!["ACL1", "ACL2"]);
    assert!(pe.has_match_criteria());
    assert!(pe.has_action());
    pe.next_hops.clear();
    assert!(!pe.has_action());
    let _pp = PbrPolicy::new("PBR1");

    // qos
    let c_pos = QosClassMatchClause::positive(QosMatchCriterion::Dscp(vec![46]));
    let c_neg = QosClassMatchClause::negated(QosMatchCriterion::Cos(vec![3]));
    assert!(c_pos.matches(46, Some(0), None, 6, None, &|_, _| false));
    assert!(c_neg.matches(46, Some(0), None, 6, None, &|_, _| false));
    assert!(!c_neg.matches(46, Some(3), None, 6, None, &|_, _| false));
    let mut cm_all = QosClassMap::new("VOICE", QosClassMatchMode::MatchAll);
    cm_all.clauses.push(c_pos);
    cm_all.clauses.push(c_neg);
    assert!(cm_all.matches(46, Some(5), None, 6, None, |_, _| false));
    let mut cm_any = QosClassMap::new("ANY_CLS", QosClassMatchMode::MatchAny);
    cm_any.clauses.push(QosClassMatchClause::positive(
        QosMatchCriterion::Precedence(vec![5]),
    ));
    assert!(cm_any.matches(0, None, Some(5), 6, None, |_, _| false));
    let _pc = QosPolicyClass::new("VOICE");
    let _pm = QosPolicyMap::new("PM1");

    // nfv_sdwan
    let _br = TransparentBridgeChain::new("BR1", "Eth1", "Eth2");
    let sla = SdWanSlaClass::new("REALTIME", 50, 100, 10);
    assert!(sla.is_satisfied_by(LinkSlaMetrics::new(20, 10, 5)));
    assert!(!sla.is_satisfied_by(LinkSlaMetrics::new(100, 10, 5)));
    let _path_pol = SdWanPathPolicy::new("VOICE_POL", "REALTIME");
    let sdwan = SdWanOverlayConfig::new(100, IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)))
        .with_tunnel_color("Eth1", "mpls")
        .with_sla_class(sla);
    assert_eq!(sdwan.site_id, 100);

    // mpls
    let srgb = LabelBlock::default_srgb();
    let srlb = LabelBlock::default_srlb();
    let dyn_blk = LabelBlock::default_dynamic();
    assert!(srgb.size() > 0 && srlb.size() > 0 && dyn_blk.size() > 0);
    assert!(srgb.contains(16000));
    assert_eq!(srgb.resolve_index(10), Some(16010));
    assert_eq!(LabelBlock::new(100, 105).resolve_index(99), None);
    let mpls_cfg = MplsConfig::default();
    assert_eq!(mpls_cfg.effective_srgb(), srgb);
    assert_eq!(mpls_cfg.effective_srlb(), srlb);
    assert!(mpls_cfg.effective_msd() > 0);
    let _ = TeMetricType::parse_token("igp");
    let _ = TeMetricType::parse_token("te");
    let _ = TeMetricType::parse_token("latency");
    assert!(TeMetricType::parse_token("invalid").is_none());

    // load_balancer
    for alg in [
        LbAlgorithm::RoundRobin,
        LbAlgorithm::WeightedRoundRobin,
        LbAlgorithm::LeastConnections,
        LbAlgorithm::SourceIpHash,
    ] {
        assert!(!alg.as_str().is_empty());
    }
    let member = PoolMember::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)), 8080)
        .with_weight(10)
        .with_enabled(true)
        .with_track_id(1);
    assert_eq!(member.weight, 10);
    let _vs = VirtualServer::new("VS1", IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), "POOL1");

    // stp
    let stp = StpConfig::new(StpMode::RapidPvst)
        .with_bridge_priority(4096)
        .with_vlan_priority(10, 8192)
        .with_bridge_mac("00:11:22:33:44:55");
    assert_eq!(stp.effective_priority(10), 8192);
    assert_eq!(stp.effective_priority(20), 4096);
    let stp_if = StpInterfaceConfig::default();
    assert!(stp_if.is_empty());
    assert!(stp_if.effective_port_priority() > 0);
    assert!(stp_if.effective_cost() > 0);

    // nac
    assert!(SwitchportNacPolicy::default().is_empty());
    let _role = NacUserRole::new("GUEST");

    // srv6
    for fmt in [
        Srv6SidFormat::Full128,
        Srv6SidFormat::UsidF3216,
        Srv6SidFormat::UsidF3232,
        Srv6SidFormat::Custom {
            block_len: 32,
            node_len: 16,
            func_len: 16,
        },
    ] {
        let _ = fmt.bit_lengths();
        let _ = fmt.is_usid();
        let _ = fmt.max_usids_per_carrier();
        let s = fmt.as_xr_str();
        let _ = Srv6SidFormat::parse_token(s);
    }
    assert!(Srv6SidFormat::parse_token("unknown").is_none());
    for beh in [
        Srv6Behavior::End,
        Srv6Behavior::UN,
        Srv6Behavior::EndX,
        Srv6Behavior::UA,
        Srv6Behavior::EndDt4,
        Srv6Behavior::UDt4,
        Srv6Behavior::EndDt6,
        Srv6Behavior::UDt6,
        Srv6Behavior::EndDt46,
        Srv6Behavior::UDt46,
        Srv6Behavior::EndDx4,
        Srv6Behavior::EndDx6,
        Srv6Behavior::EndB6Encaps,
        Srv6Behavior::UB6Encaps,
    ] {
        assert!(!beh.as_str().is_empty());
    }

    // evpn VlanRewrite
    assert_eq!(VlanRewrite::Push(100).to_wire_vlan(10), Some(10));
    assert_eq!(VlanRewrite::Pop.to_wire_vlan(10), Some(10));
    let _ = VlanRewrite::Swap(10, 200).to_wire_vlan(10);
    let _ = VlanRewrite::Push(100).from_wire_vlan(Some(100));
    let _ = VlanRewrite::Pop.from_wire_vlan(None);
    let _ = VlanRewrite::Swap(10, 200).from_wire_vlan(Some(200));
}
