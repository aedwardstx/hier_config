#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::shadow_unrelated,
    clippy::default_trait_access
)]
//! Exhaustive cross-vendor `translate_device` reference rewriter and
//! `StructureGraph` strict validation gate tests (Plan #5 Phase 2 / I-03).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_codecs::{
    InterfaceNamingPolicy, MigrationSpec, TranslationError, translate_device,
};
use hier_config_core::Platform;
use hier_config_ir::isis::{IsisL2ToL1LeakPolicy, IsisRedistributeProtocol, IsisRedistributeRule};
use hier_config_ir::routing::{AsPathAccessListEntry, BgpConditionalAdvertisement};
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, BfdProfile, BgpInterfaceNeighbor, BgpNeighbor,
    BgpPeerGroup, BgpProcess, BsrCandidate, CommunityList, CommunityListEntry, DhcpHelperAddress,
    DnsServerEntry, EigrpProcess, IpAccessList, IpPrefix, Ipv4Prefix, Ipv6AccessList, Ipv6AclLine,
    Ipv6Prefix, IsisProcess, LineAccessConfig, LoadBalancerPool, ManagementConfig, MlagDomain,
    MulticastConfig, NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVrf, NtpServerEntry, OspfAdvancedConfig,
    OspfDefaultOriginate, OspfNetworkType, OspfProcess, OspfRedistributePolicy,
    OspfRedistributeSource, Ospfv3InterfaceConfig, Ospfv3Process, PbrEntry, PbrNextHop, PbrPolicy,
    PrefixList, PrefixListEntry, QosClassMap, QosClassMatchClause, QosClassMatchMode,
    QosMatchCriterion, QosPolicyClass, QosPolicyMap, RenderMode, ResidualConfig, RipProcess,
    RouteExistenceCondition, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, RpCandidate,
    SecurityZone, ServiceObjectGroup, SshServiceConfig, StaticArpEntry, StaticMroute, StaticRoute,
    StaticRouteNextHop, StructureGraph, StructureKind, SyslogTarget, TrackKind, TrackObject,
    TransparentBridgeChain, VirtualServer, VrfLeakConfig, VxlanVniConfig, ZonePolicyRule,
};

const fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn pfx4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix")
}

fn pfx6(addr: Ipv6Addr, len: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(addr, len).expect("valid v6 prefix")
}

fn make_device(neutral: NeutralConfig) -> NeutralDeviceConfig {
    NeutralDeviceConfig {
        neutral,
        vendor_ext: None,
        residual: ResidualConfig::empty_for_platform(Platform::CiscoIos),
        provenance: None,
    }
}

#[test]
fn translate_rewrites_all_interface_references() {
    let mut model = NeutralConfig::new().with_hostname("r-iface-test");

    // Define interfaces.
    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut().ipv4_addresses.push(pfx4(10, 255, 0, 1, 32));
    model.interfaces.insert(lo0.name.to_string(), lo0);

    let mut po1 = NeutralInterface::new("Port-Channel1");
    po1.l3_mut().ipv4_addresses.push(pfx4(10, 0, 1, 1, 30));
    model.interfaces.insert(po1.name.to_string(), po1);

    let mut gi1 = NeutralInterface::new("GigabitEthernet0/1");
    gi1.set_bundle_id("Port-Channel1");
    gi1.l3_mut().unnumbered_donor = Some("Loopback0".to_string());
    gi1.l3_mut().static_arp_entries.push(StaticArpEntry {
        ip: v4(10, 0, 1, 2),
        mac: Some("00:11:22:33:44:55".to_string()),
        l2_interface: Some("GigabitEthernet0/2".to_string()),
    });
    gi1.services_mut().dhcp_helpers.push(DhcpHelperAddress {
        address: v4(192, 0, 2, 67),
        source_interface: Some("Loopback0".to_string()),
        vrf: None,
    });
    model.interfaces.insert(gi1.name.to_string(), gi1);

    let mut gi2 = NeutralInterface::new("GigabitEthernet0/2");
    gi2.l3_mut().ipv4_addresses.push(pfx4(10, 0, 2, 1, 30));
    model.interfaces.insert(gi2.name.to_string(), gi2);

    // Switching: VLAN 10, MLAG, LLDP, transparent bridges.
    let sw = model.switching_mut();
    sw.vlans.insert(
        10,
        hier_config_ir::NeutralVlan {
            id: 10,
            name: Some("VXLAN_10".to_string()),
            active: Some(true),
            extensions: None,
        },
    );
    let mut mlag = MlagDomain {
        domain_id: "MLAG1".to_string(),
        local_interface: Some("GigabitEthernet0/2".to_string()),
        peer_link: Some("Port-Channel1".to_string()),
        ..MlagDomain::default()
    };
    mlag.member_lags.insert(10, "Port-Channel1".to_string());
    sw.mlag = Some(mlag);
    let mut lldp = hier_config_ir::LldpConfig::default();
    lldp.interfaces.insert("GigabitEthernet0/1".to_string());
    lldp.med_interfaces.insert("GigabitEthernet0/2".to_string());
    sw.lldp = Some(Box::new(lldp));
    sw.transparent_bridges.push(TransparentBridgeChain::new(
        "vwire-1",
        "GigabitEthernet0/1",
        "GigabitEthernet0/2",
    ));

    // Routing: static routes, BGP, OSPF, OSPFv3, IS-IS, EIGRP, RIP, track, multicast.
    model.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V4(pfx4(198, 51, 100, 0, 24)),
        StaticRouteNextHop::Interface {
            interface: "GigabitEthernet0/1".to_string(),
        },
    ));
    model.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V4(pfx4(203, 0, 113, 0, 24)),
        StaticRouteNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/2".to_string(),
            address: v4(10, 0, 2, 2),
        },
    ));

    let mut bgp = BgpProcess::new(65001);
    let mut pg = BgpPeerGroup::new("UNDERLAY");
    pg.update_source = Some("Loopback0".to_string());
    bgp.peer_groups.insert("UNDERLAY".to_string(), pg);
    let mut nbr = BgpNeighbor::new(v4(10, 255, 0, 2));
    nbr.update_source = Some("Loopback0".to_string());
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    bgp.interface_neighbors.insert(
        "GigabitEthernet0/1".to_string(),
        BgpInterfaceNeighbor {
            interface: "GigabitEthernet0/1".to_string(),
            peer_group: Some("UNDERLAY".to_string()),
            remote_as: Some(65002),
            remote_as_external: false,
            extended_nexthop: true,
            enabled: Some(true),
        },
    );
    model.routing_mut().bgp_processes.push(bgp);

    let mut ospf = OspfProcess::new("1");
    ospf.passive_interfaces.insert("Loopback0".to_string());
    ospf.active_interfaces
        .insert("GigabitEthernet0/1".to_string());
    ospf.interface_areas
        .insert("GigabitEthernet0/1".to_string(), 0);
    ospf.interface_costs
        .insert("GigabitEthernet0/1".to_string(), 10);
    let mut adv = OspfAdvancedConfig::default();
    adv.ospf_network_type.insert(
        "GigabitEthernet0/1".to_string(),
        OspfNetworkType::PointToPoint,
    );
    adv.ospf_non_broadcast_interfaces
        .insert("GigabitEthernet0/2".to_string());
    adv.ospf_priority
        .insert("GigabitEthernet0/1".to_string(), 100);
    adv.ospf_hello_interval
        .insert("GigabitEthernet0/1".to_string(), 5);
    adv.ospf_dead_interval
        .insert("GigabitEthernet0/1".to_string(), 20);
    adv.bfd_interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        hier_config_ir::InterfaceBfdConfig::default(),
    );
    adv.ospf_mtu_ignore.insert("GigabitEthernet0/1".to_string());
    adv.ospf_cost_fallback
        .insert("GigabitEthernet0/1".to_string(), (50, None));
    ospf.advanced = Some(Box::new(adv));
    model.routing_mut().ospf_processes.push(ospf);

    let mut ospfv3 = Ospfv3Process::new("1");
    ospfv3.passive_interfaces.insert("Loopback0".to_string());
    ospfv3.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        Ospfv3InterfaceConfig::new("1", 0),
    );
    model.routing_mut().ospfv3_processes.push(ospfv3);

    let mut isis = IsisProcess::new("CORE");
    isis.passive_interfaces.insert("Loopback0".to_string());
    isis.active_interfaces
        .insert("GigabitEthernet0/1".to_string());
    model.routing_mut().isis_processes.push(isis);

    let mut eigrp = EigrpProcess::new(100);
    eigrp.passive_interfaces.insert("Loopback0".to_string());
    eigrp
        .active_interfaces
        .insert("GigabitEthernet0/1".to_string());
    model.routing_mut().eigrp_processes.push(eigrp);

    let mut rip = RipProcess::new();
    rip.passive_interfaces.insert("Loopback0".to_string());
    rip.active_interfaces
        .insert("GigabitEthernet0/1".to_string());
    model.routing_mut().rip_processes.push(rip);

    model.routing_mut().track_objects.insert(
        1,
        TrackObject::new(
            1,
            TrackKind::InterfaceLineProtocol {
                interface: "GigabitEthernet0/1".to_string(),
            },
        ),
    );

    let mut mcast = MulticastConfig::default();
    mcast.interface_mut("GigabitEthernet0/1");
    let vrf_mc = mcast.default_vrf_mut();
    vrf_mc.static_mroutes.push(StaticMroute {
        source_prefix: IpPrefix::V4(pfx4(192, 0, 2, 0, 24)),
        rpf_neighbor: None,
        rpf_iface: Some("GigabitEthernet0/1".to_string()),
        admin_distance: 1,
    });
    vrf_mc.rp_config.bsr_candidate = Some(BsrCandidate {
        source_iface: "Loopback0".to_string(),
        hash_mask_len: 30,
        priority: 64,
        scope_prefix: None,
    });
    vrf_mc.rp_config.rp_candidates.push(RpCandidate {
        source_iface: "Loopback0".to_string(),
        group_acl: None,
        group_prefixes: Vec::new(),
        priority: 192,
        bidir: false,
        holdtime_secs: None,
    });
    vrf_mc.rp_config.auto_rp_mapping_agent = Some("Loopback0".to_string());
    model.routing_mut().multicast = Some(Box::new(mcast));

    // Security: security zones & NAT rules.
    let sec = model.security_mut();
    sec.security_zones.insert(
        "TRUST".to_string(),
        SecurityZone::new("TRUST").with_interface("GigabitEthernet0/1"),
    );
    sec.nat_rules.push(NatRule {
        name: "SNAT_1".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(pfx4(10, 0, 0, 0, 8))),
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("GigabitEthernet0/2".to_string()),
        vrf: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });

    // Overlays: VXLAN VNI & PBR policy.
    let ov = model.overlays_mut();
    let mut vni = VxlanVniConfig::l2(10010, 10);
    vni.source_interface = Some("Loopback0".to_string());
    ov.vxlan_vnis.insert(10010, vni);
    let mut pbr = PbrPolicy::new("PBR_1");
    pbr.entries.push(PbrEntry {
        set_interface: Some("GigabitEthernet0/2".to_string()),
        ..PbrEntry::default()
    });
    ov.pbr_policies.insert(pbr.name.clone(), pbr);

    // Policy: route_policy match_interfaces.
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_interfaces.push("GigabitEthernet0/1".to_string());
    Arc::make_mut(&mut model.policy).route_policies.insert(
        "RP_IFACE".to_string(),
        RoutePolicy {
            name: "RP_IFACE".to_string(),
            statements: vec![stmt],
        },
    );

    // Translate IOS -> EOS with explicit interface map.
    let mut spec = MigrationSpec::new(Platform::AristaEos);
    spec.naming_policy = InterfaceNamingPolicy::PreserveNames;
    spec.interface_map
        .insert("GigabitEthernet0/1".to_string(), "Ethernet1".to_string());
    spec.interface_map
        .insert("GigabitEthernet0/2".to_string(), "Ethernet2".to_string());
    spec.interface_map
        .insert("Loopback0".to_string(), "Loopback10".to_string());
    spec.interface_map
        .insert("Port-Channel1".to_string(), "Port-Channel10".to_string());

    let out = translate_device(&make_device(model), &spec, RenderMode::Strict)
        .expect("strict interface rewrite translation");
    let n = &out.config.neutral;

    // Verify zero undefined references in StructureGraph.
    let graph = StructureGraph::from_device(&out.config);
    let undef = graph.undefined_references();
    assert!(undef.is_empty(), "unexpected undefined refs: {undef:?}");

    // Verify every single interface reference was rewritten.
    let eth1 = n.interfaces.get("Ethernet1").expect("Ethernet1");
    assert_eq!(eth1.bundle_id(), Some("Port-Channel10"));
    assert_eq!(eth1.unnumbered_donor(), Some("Loopback10"));
    assert_eq!(
        eth1.static_arp_entries()[0].l2_interface.as_deref(),
        Some("Ethernet2")
    );
    assert_eq!(
        eth1.services.as_deref().unwrap().dhcp_helpers[0]
            .source_interface
            .as_deref(),
        Some("Loopback10")
    );

    let sw = n.switching.as_deref().unwrap();
    let mlag = sw.mlag.as_ref().unwrap();
    assert_eq!(mlag.local_interface.as_deref(), Some("Ethernet2"));
    assert_eq!(mlag.peer_link.as_deref(), Some("Port-Channel10"));
    assert_eq!(
        mlag.member_lags.get(&10).map(String::as_str),
        Some("Port-Channel10")
    );
    assert!(sw.lldp.as_deref().unwrap().interfaces.contains("Ethernet1"));
    assert!(
        sw.lldp
            .as_deref()
            .unwrap()
            .med_interfaces
            .contains("Ethernet2")
    );
    assert_eq!(sw.transparent_bridges[0].ingress_iface, "Ethernet1");
    assert_eq!(sw.transparent_bridges[0].egress_iface, "Ethernet2");

    let bgp = &n.routing.bgp_processes[0];
    assert_eq!(
        bgp.peer_groups["UNDERLAY"].update_source.as_deref(),
        Some("Loopback10")
    );
    assert_eq!(
        bgp.neighbors[&v4(10, 255, 0, 2)].update_source.as_deref(),
        Some("Loopback10")
    );
    assert!(bgp.interface_neighbors.contains_key("Ethernet1"));
    assert_eq!(bgp.interface_neighbors["Ethernet1"].interface, "Ethernet1");

    let ospf = &n.routing.ospf_processes[0];
    assert!(ospf.passive_interfaces.contains("Loopback10"));
    assert!(ospf.active_interfaces.contains("Ethernet1"));
    assert_eq!(ospf.interface_areas.get("Ethernet1"), Some(&0));
    assert_eq!(ospf.interface_costs.get("Ethernet1"), Some(&10));
    let adv = ospf.advanced.as_deref().unwrap();
    assert!(adv.ospf_network_type.contains_key("Ethernet1"));
    assert!(adv.ospf_non_broadcast_interfaces.contains("Ethernet2"));
    assert!(adv.ospf_priority.contains_key("Ethernet1"));
    assert!(adv.ospf_hello_interval.contains_key("Ethernet1"));
    assert!(adv.ospf_dead_interval.contains_key("Ethernet1"));
    assert!(adv.bfd_interfaces.contains_key("Ethernet1"));
    assert!(adv.ospf_mtu_ignore.contains("Ethernet1"));
    assert!(adv.ospf_cost_fallback.contains_key("Ethernet1"));

    assert!(
        n.routing.ospfv3_processes[0]
            .passive_interfaces
            .contains("Loopback10")
    );
    assert!(
        n.routing.ospfv3_processes[0]
            .interfaces
            .contains_key("Ethernet1")
    );
    assert!(
        n.routing.isis_processes[0]
            .passive_interfaces
            .contains("Loopback10")
    );
    assert!(
        n.routing.isis_processes[0]
            .active_interfaces
            .contains("Ethernet1")
    );
    assert!(
        n.routing.eigrp_processes[0]
            .passive_interfaces
            .contains("Loopback10")
    );
    assert!(
        n.routing.eigrp_processes[0]
            .active_interfaces
            .contains("Ethernet1")
    );
    assert!(
        n.routing.rip_processes[0]
            .passive_interfaces
            .contains("Loopback10")
    );
    assert!(
        n.routing.rip_processes[0]
            .active_interfaces
            .contains("Ethernet1")
    );
    assert_eq!(
        n.routing.track_objects[&1].kind,
        TrackKind::InterfaceLineProtocol {
            interface: "Ethernet1".to_string()
        }
    );

    let mc = n.routing.multicast.as_deref().unwrap();
    assert!(mc.interfaces.contains_key("Ethernet1"));
    let vmc = &mc.vrfs["default"];
    assert_eq!(
        vmc.static_mroutes[0].rpf_iface.as_deref(),
        Some("Ethernet1")
    );
    assert_eq!(
        vmc.rp_config.bsr_candidate.as_ref().unwrap().source_iface,
        "Loopback10"
    );
    assert_eq!(vmc.rp_config.rp_candidates[0].source_iface, "Loopback10");
    assert_eq!(
        vmc.rp_config.auto_rp_mapping_agent.as_deref(),
        Some("Loopback10")
    );

    let sec = n.security.as_deref().unwrap();
    assert!(sec.security_zones["TRUST"].interfaces.contains("Ethernet1"));
    assert!(
        !sec.security_zones["TRUST"]
            .interfaces
            .contains("GigabitEthernet0/1")
    );
    assert_eq!(sec.nat_rules[0].interface.as_deref(), Some("Ethernet2"));

    let ov = n.overlays.as_deref().unwrap();
    assert_eq!(
        ov.vxlan_vnis[&10010].source_interface.as_deref(),
        Some("Loopback10")
    );
    assert_eq!(
        ov.pbr_policies["PBR_1"].entries[0].set_interface.as_deref(),
        Some("Ethernet2")
    );

    assert_eq!(
        n.policy.route_policies["RP_IFACE"].statements[0].match_interfaces,
        vec!["Ethernet1".to_string()]
    );
}

#[test]
fn translate_rewrites_all_vrf_references() {
    let mut model = NeutralConfig::new().with_hostname("r-vrf-test");

    let mut vrf_corp = NeutralVrf::new("CORP_OLD");
    vrf_corp.leak_policy = Some(Box::new(VrfLeakConfig {
        vrf: "CORP_OLD".to_string(),
        ..VrfLeakConfig::default()
    }));
    model.vrfs.insert(vrf_corp.name.clone(), vrf_corp);
    model
        .vrfs
        .insert("DMZ_OLD".to_string(), NeutralVrf::new("DMZ_OLD"));

    let mut gi1 = NeutralInterface::new("Ethernet1");
    gi1.l3_mut().vrf = Some("CORP_OLD".to_string());
    gi1.l3_mut().ipv4_addresses.push(pfx4(10, 10, 1, 1, 24));
    gi1.services_mut().dhcp_helpers.push(DhcpHelperAddress {
        address: v4(10, 10, 1, 254),
        source_interface: None,
        vrf: Some("CORP_OLD".to_string()),
    });
    model.interfaces.insert(gi1.name.to_string(), gi1);

    model.switching_mut().mlag = Some(MlagDomain {
        domain_id: "10".to_string(),
        keepalive_vrf: Some("CORP_OLD".to_string()),
        ..MlagDomain::default()
    });

    let mut sr = StaticRoute::new(
        IpPrefix::V4(pfx4(198, 51, 100, 0, 24)),
        StaticRouteNextHop::NextVrf {
            vrf: "DMZ_OLD".to_string(),
        },
    );
    sr.vrf = "CORP_OLD".to_string();
    model.routing_mut().static_routes.push(sr);

    let mut bgp = BgpProcess::new(65001);
    bgp.vrf = "CORP_OLD".to_string();
    let mut nbr = BgpNeighbor::new(v4(10, 10, 1, 2));
    nbr.session_vrf = Some("DMZ_OLD".to_string());
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    model.routing_mut().bgp_processes.push(bgp);

    let mut ospf = OspfProcess::new("1");
    ospf.vrf = "CORP_OLD".to_string();
    model.routing_mut().ospf_processes.push(ospf);

    let mut ospfv3 = Ospfv3Process::new("1");
    ospfv3.vrf = "CORP_OLD".to_string();
    model.routing_mut().ospfv3_processes.push(ospfv3);

    let mut isis = IsisProcess::new("CORE");
    isis.vrf = "CORP_OLD".to_string();
    model.routing_mut().isis_processes.push(isis);

    let mut eigrp = EigrpProcess::new(100);
    eigrp.vrf = "CORP_OLD".to_string();
    model.routing_mut().eigrp_processes.push(eigrp);

    let mut rip = RipProcess::new();
    rip.vrf = "CORP_OLD".to_string();
    model.routing_mut().rip_processes.push(rip);

    model.routing_mut().track_objects.insert(
        2,
        TrackObject::new(
            2,
            TrackKind::IpRouteReachability {
                prefix: IpPrefix::V4(pfx4(10, 20, 0, 0, 16)),
                vrf: Some("CORP_OLD".to_string()),
            },
        ),
    );

    let mut mcast = MulticastConfig::default();
    mcast.vrf_mut("CORP_OLD").enabled = true;
    model.routing_mut().multicast = Some(Box::new(mcast));

    model.security_mut().nat_rules.push(NatRule {
        name: "NAT_VRF".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(pfx4(10, 10, 1, 5, 32))),
        translated_prefix: Some(IpPrefix::V4(pfx4(192, 0, 2, 5, 32))),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: None,
        vrf: Some("CORP_OLD".to_string()),
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    let ov = model.overlays_mut();
    ov.vxlan_vnis
        .insert(50001, VxlanVniConfig::l3(50001, "CORP_OLD"));
    let mut pbr = PbrPolicy::new("PBR_VRF");
    pbr.entries.push(PbrEntry {
        set_next_vrf: Some("DMZ_OLD".to_string()),
        next_hops: vec![PbrNextHop::new(v4(10, 10, 1, 9)).with_vrf("CORP_OLD")],
        ..PbrEntry::default()
    });
    ov.pbr_policies.insert(pbr.name.clone(), pbr);

    let svc = model.services_mut();
    svc.lb_pools
        .insert("POOL1".to_string(), LoadBalancerPool::new("POOL1"));
    svc.virtual_servers.insert(
        "VIP1".to_string(),
        VirtualServer {
            name: "VIP1".to_string(),
            vrf: "CORP_OLD".to_string(),
            vip: v4(192, 0, 2, 80),
            vip_port: Some(443),
            protocol: Some(6),
            pool_name: "POOL1".to_string(),
            snat: Default::default(),
            enabled: true,
            source_filter_acl: None,
            deny_self_hairpin: false,
            snat_pool_ips: Vec::new(),
        },
    );

    let policy = Arc::make_mut(&mut model.policy);
    policy.route_conditions.insert(
        "COND1".to_string(),
        RouteExistenceCondition {
            name: "COND1".to_string(),
            prefix: IpPrefix::V4(pfx4(10, 0, 0, 0, 8)),
            vrf: "CORP_OLD".to_string(),
        },
    );
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_instances.push("DMZ_OLD".to_string());
    policy.route_policies.insert(
        "RP_VRF".to_string(),
        RoutePolicy {
            name: "RP_VRF".to_string(),
            statements: vec![stmt],
        },
    );

    let mut mgmt = ManagementConfig::default();
    mgmt.time_and_naming.ntp_servers.push(NtpServerEntry {
        address: "192.0.2.10".to_string(),
        vrf: Some("CORP_OLD".to_string()),
        source_iface: None,
        prefer: false,
        key_id: None,
    });
    mgmt.time_and_naming.dns_servers.push(DnsServerEntry {
        address: "192.0.2.53".to_string(),
        vrf: Some("CORP_OLD".to_string()),
        source_iface: None,
    });
    mgmt.access.ssh = Some(SshServiceConfig {
        vrf: Some("CORP_OLD".to_string()),
        vrf_overrides: vec![("DMZ_OLD".to_string(), true)],
        ..SshServiceConfig::default()
    });
    mgmt.access.vty_lines.push(LineAccessConfig {
        name: "vty 0 4".to_string(),
        vrf: Some("CORP_OLD".to_string()),
        ..LineAccessConfig::default()
    });
    mgmt.observability.syslog_hosts.push(SyslogTarget {
        host: "192.0.2.51".to_string(),
        vrf: Some("CORP_OLD".to_string()),
        transport: None,
        port: None,
        facility: None,
        min_severity: None,
        source_iface: None,
    });
    mgmt.observability.snmp.vrf = Some("CORP_OLD".to_string());
    model.management = Some(Arc::new(mgmt));

    let mut spec = MigrationSpec::new(Platform::HpProcurve);
    spec.naming_policy = InterfaceNamingPolicy::PreserveNames;
    spec.vrf_map
        .insert("CORP_OLD".to_string(), "CORP_NEW".to_string());
    spec.vrf_map
        .insert("DMZ_OLD".to_string(), "DMZ_NEW".to_string());

    let out = translate_device(&make_device(model), &spec, RenderMode::Strict)
        .expect("strict VRF rewrite translation");
    let n = &out.config.neutral;

    let graph = StructureGraph::from_device(&out.config);
    let undef = graph.undefined_references();
    assert!(undef.is_empty(), "unexpected undefined refs: {undef:?}");

    assert!(n.vrfs.contains_key("CORP_NEW"));
    assert_eq!(
        n.vrfs["CORP_NEW"].leak_policy.as_deref().unwrap().vrf,
        "CORP_NEW"
    );
    assert_eq!(n.interfaces["Ethernet1"].vrf(), Some("CORP_NEW"));
    assert_eq!(
        n.interfaces["Ethernet1"]
            .services
            .as_deref()
            .unwrap()
            .dhcp_helpers[0]
            .vrf
            .as_deref(),
        Some("CORP_NEW")
    );
    assert_eq!(
        n.switching
            .as_deref()
            .unwrap()
            .mlag
            .as_ref()
            .unwrap()
            .keepalive_vrf
            .as_deref(),
        Some("CORP_NEW")
    );
    assert_eq!(n.routing.static_routes[0].vrf, "CORP_NEW");
    assert_eq!(
        n.routing.static_routes[0].next_hop,
        StaticRouteNextHop::NextVrf {
            vrf: "DMZ_NEW".to_string()
        }
    );
    assert_eq!(n.routing.bgp_processes[0].vrf, "CORP_NEW");
    assert_eq!(
        n.routing.bgp_processes[0].neighbors[&v4(10, 10, 1, 2)]
            .session_vrf
            .as_deref(),
        Some("DMZ_NEW")
    );
    assert_eq!(n.routing.ospf_processes[0].vrf, "CORP_NEW");
    assert_eq!(n.routing.ospfv3_processes[0].vrf, "CORP_NEW");
    assert_eq!(n.routing.isis_processes[0].vrf, "CORP_NEW");
    assert_eq!(n.routing.eigrp_processes[0].vrf, "CORP_NEW");
    assert_eq!(n.routing.rip_processes[0].vrf, "CORP_NEW");
    assert_eq!(
        n.routing.track_objects[&2].kind,
        TrackKind::IpRouteReachability {
            prefix: IpPrefix::V4(pfx4(10, 20, 0, 0, 16)),
            vrf: Some("CORP_NEW".to_string()),
        }
    );
    assert!(
        n.routing
            .multicast
            .as_deref()
            .unwrap()
            .vrfs
            .contains_key("CORP_NEW")
    );
    assert_eq!(
        n.security.as_deref().unwrap().nat_rules[0].vrf.as_deref(),
        Some("CORP_NEW")
    );
    assert_eq!(
        n.overlays.as_deref().unwrap().vxlan_vnis[&50001]
            .vrf
            .as_deref(),
        Some("CORP_NEW")
    );
    let pbr_entry = &n.overlays.as_deref().unwrap().pbr_policies["PBR_VRF"].entries[0];
    assert_eq!(pbr_entry.set_next_vrf.as_deref(), Some("DMZ_NEW"));
    assert_eq!(pbr_entry.next_hops[0].vrf.as_deref(), Some("CORP_NEW"));
    assert_eq!(
        n.services.as_deref().unwrap().virtual_servers["VIP1"].vrf,
        "CORP_NEW"
    );
    assert_eq!(n.policy.route_conditions["COND1"].vrf, "CORP_NEW");
    assert_eq!(
        n.policy.route_policies["RP_VRF"].statements[0].match_instances,
        vec!["DMZ_NEW".to_string()]
    );

    let mgmt = n.management.as_deref().unwrap();
    assert_eq!(
        mgmt.access.ssh.as_ref().unwrap().vrf.as_deref(),
        Some("CORP_NEW")
    );
    assert_eq!(
        mgmt.access.ssh.as_ref().unwrap().vrf_overrides,
        vec![("DMZ_NEW".to_string(), true)]
    );
    assert_eq!(mgmt.access.vty_lines[0].vrf.as_deref(), Some("CORP_NEW"));
    assert_eq!(mgmt.observability.snmp.vrf.as_deref(), Some("CORP_NEW"));
}

#[test]
fn translate_rewrites_all_named_structures_via_structure_map() {
    let mut model = NeutralConfig::new().with_hostname("r-struct-test");

    // Define structures across PolicyCatalog, SecurityConfig, Overlays, Services, Routing.
    {
        let pol = Arc::make_mut(&mut model.policy);
        pol.prefix_lists.insert(
            "PL_OLD".to_string(),
            PrefixList {
                name: "PL_OLD".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: IpPrefix::V4(pfx4(10, 0, 0, 0, 8)),
                    min_prefix_len: None,
                    max_prefix_len: None,
                }],
            },
        );
        pol.community_lists.insert(
            "CL_OLD".to_string(),
            CommunityList {
                name: "CL_OLD".to_string(),
                expanded: false,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65001:100".to_string()],
                }],
            },
        );
        pol.as_path_lists.insert(
            "AS_OLD".to_string(),
            AsPathAccessList {
                name: "AS_OLD".to_string(),
                entries: vec![AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: "^65002_".to_string(),
                }],
            },
        );
        pol.route_conditions.insert(
            "COND_OLD".to_string(),
            RouteExistenceCondition {
                name: "COND_OLD".to_string(),
                prefix: IpPrefix::V4(pfx4(10, 0, 0, 0, 8)),
                vrf: "default".to_string(),
            },
        );
        pol.route_policies.insert(
            "SUB_OLD".to_string(),
            RoutePolicy {
                name: "SUB_OLD".to_string(),
                statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_prefix_lists.push("PL_OLD".to_string());
        stmt.match_acls.push("ACL4_OLD".to_string());
        stmt.match_communities.push("CL_OLD".to_string());
        stmt.match_as_path_lists.push("AS_OLD".to_string());
        stmt.match_conditions.push("COND_OLD".to_string());
        stmt.call_policy = Some("SUB_OLD".to_string());
        pol.route_policies.insert(
            "RP_OLD".to_string(),
            RoutePolicy {
                name: "RP_OLD".to_string(),
                statements: vec![stmt],
            },
        );
    }

    {
        let sec = model.security_mut();
        sec.network_object_groups.insert(
            "OG_NET_OLD",
            Arc::new(
                NetworkObjectGroup::new("OG_NET_OLD".to_string())
                    .with_prefixes(vec![pfx4(10, 1, 0, 0, 16)]),
            ),
        );
        sec.service_object_groups.insert(
            "OG_SVC_OLD",
            Arc::new(ServiceObjectGroup {
                name: "OG_SVC_OLD".to_string().into(),
                entries: Vec::new(),
                nested_groups: Vec::new(),
            }),
        );
        sec.ipv4_acls.insert(
            "ACL4_OLD".to_string(),
            IpAccessList {
                name: "ACL4_OLD".to_string(),
                lines: vec![AclLine {
                    src_object_group: Some("OG_NET_OLD".to_string()),
                    service_object_group: Some("OG_SVC_OLD".to_string()),
                    ..AclLine::new(AclAction::Permit)
                }],
            },
        );
        sec.ipv6_acls.insert(
            "ACL6_OLD".to_string(),
            Ipv6AccessList {
                name: "ACL6_OLD".to_string(),
                lines: vec![Ipv6AclLine::new(AclAction::Permit)],
            },
        );
        sec.nat_pools.insert(
            "NATP_OLD".to_string(),
            NatPool {
                name: "NATP_OLD".to_string(),
                start_ip: Ipv4Addr::new(198, 51, 100, 1),
                end_ip: Ipv4Addr::new(198, 51, 100, 10),
                prefix_len: 24,
            },
        );
        sec.nat_rules.push(NatRule {
            name: "NAT1".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: Some("ACL4_OLD".to_string()),
            match_prefix: None,
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: Some("NATP_OLD".to_string()),
            interface: None,
            vrf: None,
            overload: true,
            match_route_map: Some("RP_OLD".to_string()),
            reversible: false,
        });
        sec.security_zones
            .insert("ZONE_OLD".to_string(), SecurityZone::new("ZONE_OLD"));
        let mut zrule = ZonePolicyRule::new("ZPOL1", AclAction::Permit)
            .with_src_zone("ZONE_OLD")
            .with_src_object_group("OG_NET_OLD");
        zrule
            .extras_mut()
            .match_ipv4_acls
            .push("ACL4_OLD".to_string());
        zrule
            .extras_mut()
            .match_ipv6_acls
            .push("ACL6_OLD".to_string());
        sec.zone_policies.push(Arc::new(zrule));
    }

    {
        let ov = model.overlays_mut();
        let mut pbr = PbrPolicy::new("PBR_OLD");
        pbr.entries.push(PbrEntry {
            match_acl: Some("ACL4_OLD".to_string()),
            match_prefix_lists: vec!["PL_OLD".to_string()],
            ..PbrEntry::default()
        });
        ov.pbr_policies.insert("PBR_OLD".to_string(), pbr);
    }

    {
        let svc = model.services_mut();
        svc.lb_pools
            .insert("LB_OLD".to_string(), LoadBalancerPool::new("LB_OLD"));
        svc.virtual_servers.insert(
            "VS1".to_string(),
            VirtualServer {
                name: "VS1".to_string(),
                vrf: "default".to_string(),
                vip: v4(192, 0, 2, 100),
                vip_port: Some(80),
                protocol: Some(6),
                pool_name: "LB_OLD".to_string(),
                snat: Default::default(),
                enabled: true,
                source_filter_acl: Some("ACL4_OLD".to_string()),
                deny_self_hairpin: false,
                snat_pool_ips: Vec::new(),
            },
        );
        let mut cm = QosClassMap::new("CM_OLD", QosClassMatchMode::MatchAll);
        cm.clauses.push(QosClassMatchClause::positive(
            QosMatchCriterion::Ipv4AccessGroup("ACL4_OLD".to_string()),
        ));
        svc.qos_class_maps.insert("CM_OLD".to_string(), cm);
        let mut pm = QosPolicyMap::new("PM_OLD");
        pm.classes.push(QosPolicyClass {
            class_name: "CM_OLD".to_string(),
            ..QosPolicyClass::default()
        });
        svc.qos_policy_maps.insert("PM_OLD".to_string(), pm);
    }

    model.routing_mut().bfd_profiles.insert(
        "BFD_OLD".to_string(),
        BfdProfile {
            name: "BFD_OLD".to_string(),
            timers: Default::default(),
            authentication_key: None,
        },
    );

    let mut iface = NeutralInterface::new("Ethernet1");
    iface.l3_mut().ipv4_addresses.push(pfx4(10, 0, 0, 1, 30));
    iface
        .l3_mut()
        .ipv6_addresses
        .push(pfx6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1), 64));
    iface.security_mut().ingress_ipv4_acl = Some("ACL4_OLD".to_string());
    iface.security_mut().ingress_ipv6_acl = Some("ACL6_OLD".to_string());
    iface.security_mut().pbr_policy = Some("PBR_OLD".to_string());
    iface.services_mut().service_policy_in = Some("PM_OLD".to_string());
    iface.protocols_mut().bfd = Some(hier_config_ir::InterfaceBfdConfig {
        profile: Some("BFD_OLD".to_string()),
        ..Default::default()
    });
    model.interfaces.insert(iface.name.to_string(), iface);

    let mut vrf = NeutralVrf::new("V1");
    vrf.leak_policy = Some(Box::new(VrfLeakConfig {
        vrf: "V1".to_string(),
        import_route_map: Some("RP_OLD".to_string()),
        export_route_map: Some("SUB_OLD".to_string()),
        ..VrfLeakConfig::default()
    }));
    model.vrfs.insert(vrf.name.clone(), vrf);

    let mut bgp = BgpProcess::new(65001);
    let mut nbr = BgpNeighbor::new(v4(10, 0, 0, 2));
    nbr.import_policy = Some("RP_OLD".to_string());
    nbr.export_policy = Some("SUB_OLD".to_string());
    nbr.filter_list_in = Some("AS_OLD".to_string());
    nbr.distribute_list_in = Some("PL_OLD".to_string());
    nbr.conditional_advertisements
        .push(BgpConditionalAdvertisement {
            advertise_map: "RP_OLD".to_string(),
            condition_map: "SUB_OLD".to_string(),
            advertise_when_exists: true,
        });
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    model.routing_mut().bgp_processes.push(bgp);

    let mut ospf = OspfProcess::new("1");
    let mut adv = OspfAdvancedConfig::default();
    adv.redistribute_policies.insert(
        OspfRedistributeSource::Static,
        OspfRedistributePolicy {
            enabled: true,
            route_map: Some("RP_OLD".to_string()),
            ..Default::default()
        },
    );
    adv.default_information_originate = Some(OspfDefaultOriginate {
        route_map: Some("SUB_OLD".to_string()),
        ..Default::default()
    });
    ospf.advanced = Some(Box::new(adv));
    model.routing_mut().ospf_processes.push(ospf);

    let mut isis = IsisProcess::new("CORE");
    isis.redistributions.push(IsisRedistributeRule {
        protocol: IsisRedistributeProtocol::Static,
        source_process: None,
        level: Default::default(),
        metric: None,
        route_map: Some("RP_OLD".to_string()),
        address_family: Default::default(),
    });
    isis.l2_to_l1_leaks.push(IsisL2ToL1LeakPolicy {
        route_map: Some("RP_OLD".to_string()),
        prefix_list: Some("PL_OLD".to_string()),
        acl: Some("ACL4_OLD".to_string()),
        address_family: Default::default(),
    });
    model.routing_mut().isis_processes.push(isis);

    let mut mgmt = ManagementConfig::default();
    mgmt.access.ssh = Some(SshServiceConfig {
        acl_ipv4: Some("ACL4_OLD".to_string()),
        acl_ipv6: Some("ACL6_OLD".to_string()),
        ..SshServiceConfig::default()
    });
    mgmt.access.vty_lines.push(LineAccessConfig {
        name: "vty 0 4".to_string(),
        acl_in_v4: Some("ACL4_OLD".to_string()),
        acl_in_v6: Some("ACL6_OLD".to_string()),
        ..LineAccessConfig::default()
    });
    mgmt.copp.host_protect_acl_v4 = Some("ACL4_OLD".to_string());
    mgmt.copp.host_protect_acl_v6 = Some("ACL6_OLD".to_string());
    mgmt.copp.service_policy_in = Some("PM_OLD".to_string());
    model.management = Some(Arc::new(mgmt));

    let mut structure_map = BTreeMap::new();
    structure_map.insert(
        (StructureKind::Ipv4Acl, "ACL4_OLD".to_string()),
        "ACL4_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::Ipv6Acl, "ACL6_OLD".to_string()),
        "ACL6_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::PrefixList, "PL_OLD".to_string()),
        "PL_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::RoutePolicy, "RP_OLD".to_string()),
        "RP_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::RoutePolicy, "SUB_OLD".to_string()),
        "SUB_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::CommunityList, "CL_OLD".to_string()),
        "CL_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::AsPathAccessList, "AS_OLD".to_string()),
        "AS_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::RouteCondition, "COND_OLD".to_string()),
        "COND_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::NetworkObjectGroup, "OG_NET_OLD".to_string()),
        "OG_NET_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::ServiceObjectGroup, "OG_SVC_OLD".to_string()),
        "OG_SVC_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::NatPool, "NATP_OLD".to_string()),
        "NATP_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::SecurityZone, "ZONE_OLD".to_string()),
        "ZONE_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::PbrPolicy, "PBR_OLD".to_string()),
        "PBR_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::LbPool, "LB_OLD".to_string()),
        "LB_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::QosClassMap, "CM_OLD".to_string()),
        "CM_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::QosPolicyMap, "PM_OLD".to_string()),
        "PM_NEW".to_string(),
    );
    structure_map.insert(
        (StructureKind::BfdProfile, "BFD_OLD".to_string()),
        "BFD_NEW".to_string(),
    );

    let mut spec = MigrationSpec::new(Platform::AristaEos).with_structure_map(structure_map);
    spec.naming_policy = InterfaceNamingPolicy::PreserveNames;

    let out = translate_device(&make_device(model), &spec, RenderMode::Strict)
        .expect("strict structure_map translation");
    let n = &out.config.neutral;

    let graph = StructureGraph::from_device(&out.config);
    let undef = graph.undefined_references();
    assert!(undef.is_empty(), "unexpected undefined refs: {undef:?}");

    assert!(n.policy.prefix_lists.contains_key("PL_NEW"));
    assert!(n.policy.community_lists.contains_key("CL_NEW"));
    assert!(n.policy.as_path_lists.contains_key("AS_NEW"));
    assert!(n.policy.route_conditions.contains_key("COND_NEW"));
    assert!(n.policy.route_policies.contains_key("RP_NEW"));
    assert!(n.policy.route_policies.contains_key("SUB_NEW"));
    let stmt = &n.policy.route_policies["RP_NEW"].statements[0];
    assert_eq!(stmt.match_prefix_lists, vec!["PL_NEW".to_string()]);
    assert_eq!(stmt.match_acls, vec!["ACL4_NEW".to_string()]);
    assert_eq!(stmt.match_communities, vec!["CL_NEW".to_string()]);
    assert_eq!(stmt.match_as_path_lists, vec!["AS_NEW".to_string()]);
    assert_eq!(stmt.match_conditions, vec!["COND_NEW".to_string()]);
    assert_eq!(stmt.call_policy.as_deref(), Some("SUB_NEW"));

    let sec = n.security.as_deref().unwrap();
    assert!(sec.ipv4_acls.contains_key("ACL4_NEW"));
    assert!(sec.ipv6_acls.contains_key("ACL6_NEW"));
    assert!(sec.network_object_groups.contains_key("OG_NET_NEW"));
    assert!(sec.service_object_groups.contains_key("OG_SVC_NEW"));
    assert!(sec.nat_pools.contains_key("NATP_NEW"));
    assert!(sec.security_zones.contains_key("ZONE_NEW"));
    assert_eq!(
        sec.ipv4_acls["ACL4_NEW"].lines[0]
            .src_object_group
            .as_deref(),
        Some("OG_NET_NEW")
    );
    assert_eq!(
        sec.ipv4_acls["ACL4_NEW"].lines[0]
            .service_object_group
            .as_deref(),
        Some("OG_SVC_NEW")
    );
    assert_eq!(sec.nat_rules[0].match_acl.as_deref(), Some("ACL4_NEW"));
    assert_eq!(sec.nat_rules[0].pool_name.as_deref(), Some("NATP_NEW"));
    assert_eq!(sec.nat_rules[0].match_route_map.as_deref(), Some("RP_NEW"));
    assert!(sec.zone_policies[0].src_zones.contains("ZONE_NEW"));
    assert!(
        sec.zone_policies[0]
            .src_object_groups
            .contains("OG_NET_NEW")
    );
    assert_eq!(sec.zone_policies[0].match_ipv4_acls(), vec!["ACL4_NEW"]);
    assert_eq!(sec.zone_policies[0].match_ipv6_acls(), vec!["ACL6_NEW"]);

    assert!(
        n.overlays
            .as_deref()
            .unwrap()
            .pbr_policies
            .contains_key("PBR_NEW")
    );
    assert!(
        n.services
            .as_deref()
            .unwrap()
            .lb_pools
            .contains_key("LB_NEW")
    );
    assert_eq!(
        n.services.as_deref().unwrap().virtual_servers["VS1"].pool_name,
        "LB_NEW"
    );
    assert!(
        n.services
            .as_deref()
            .unwrap()
            .qos_class_maps
            .contains_key("CM_NEW")
    );
    assert!(
        n.services
            .as_deref()
            .unwrap()
            .qos_policy_maps
            .contains_key("PM_NEW")
    );
    assert!(n.routing.bfd_profiles.contains_key("BFD_NEW"));

    let eth1 = &n.interfaces["Ethernet1"];
    assert_eq!(eth1.ingress_ipv4_acl(), Some("ACL4_NEW"));
    assert_eq!(eth1.ingress_ipv6_acl(), Some("ACL6_NEW"));
    assert_eq!(eth1.pbr_policy(), Some("PBR_NEW"));
    assert_eq!(
        eth1.services
            .as_deref()
            .unwrap()
            .service_policy_in
            .as_deref(),
        Some("PM_NEW")
    );
    assert_eq!(
        eth1.bfd().and_then(|b| b.profile.as_deref()),
        Some("BFD_NEW")
    );

    let mgmt = n.management.as_deref().unwrap();
    assert_eq!(
        mgmt.access.ssh.as_ref().unwrap().acl_ipv4.as_deref(),
        Some("ACL4_NEW")
    );
    assert_eq!(
        mgmt.access.ssh.as_ref().unwrap().acl_ipv6.as_deref(),
        Some("ACL6_NEW")
    );
    assert_eq!(
        mgmt.access.vty_lines[0].acl_in_v4.as_deref(),
        Some("ACL4_NEW")
    );
    assert_eq!(
        mgmt.access.vty_lines[0].acl_in_v6.as_deref(),
        Some("ACL6_NEW")
    );
    assert_eq!(mgmt.copp.host_protect_acl_v4.as_deref(), Some("ACL4_NEW"));
    assert_eq!(mgmt.copp.host_protect_acl_v6.as_deref(), Some("ACL6_NEW"));
    assert_eq!(mgmt.copp.service_policy_in.as_deref(), Some("PM_NEW"));
}

#[test]
fn strict_mode_validates_ipv6_management_acls_and_structure_graph() {
    let spec = MigrationSpec::new(Platform::AristaEos);

    // 1. Undefined ssh.acl_ipv6 -> fails closed in Strict.
    let mut m_ssh = NeutralConfig::new().with_hostname("bad-ssh-v6");
    let mut mgmt = ManagementConfig::default();
    mgmt.access.ssh = Some(SshServiceConfig {
        acl_ipv6: Some("MISSING_SSH_V6".to_string()),
        ..SshServiceConfig::default()
    });
    m_ssh.management = Some(Arc::new(mgmt));
    let err = translate_device(&make_device(m_ssh), &spec, RenderMode::Strict).unwrap_err();
    assert!(
        matches!(
            err,
            TranslationError::UnmappedManagementReference {
                ref kind,
                ref name,
                ..
            } if kind == "ipv6_acl" && name == "MISSING_SSH_V6"
        ),
        "unexpected error: {err:?}"
    );

    // 2. Undefined vty_lines[*].acl_in_v6 -> fails closed in Strict.
    let mut m_vty = NeutralConfig::new().with_hostname("bad-vty-v6");
    let mut mgmt = ManagementConfig::default();
    mgmt.access.vty_lines.push(LineAccessConfig {
        name: "vty 0 4".to_string(),
        acl_in_v6: Some("MISSING_VTY_V6".to_string()),
        ..LineAccessConfig::default()
    });
    m_vty.management = Some(Arc::new(mgmt));
    let err = translate_device(&make_device(m_vty), &spec, RenderMode::Strict).unwrap_err();
    assert!(
        matches!(
            err,
            TranslationError::UnmappedManagementReference {
                ref kind,
                ref name,
                ..
            } if kind == "ipv6_acl" && name == "MISSING_VTY_V6"
        ),
        "unexpected error: {err:?}"
    );

    // 3. Undefined copp.host_protect_acl_v6 -> fails closed in Strict.
    let mut m_copp = NeutralConfig::new().with_hostname("bad-copp-v6");
    let mut mgmt = ManagementConfig::default();
    mgmt.copp.host_protect_acl_v6 = Some("MISSING_COPP_V6".to_string());
    m_copp.management = Some(Arc::new(mgmt));
    let err = translate_device(&make_device(m_copp), &spec, RenderMode::Strict).unwrap_err();
    assert!(
        matches!(
            err,
            TranslationError::UnmappedManagementReference {
                ref kind,
                ref name,
                ..
            } if kind == "ipv6_acl" && name == "MISSING_COPP_V6"
        ),
        "unexpected error: {err:?}"
    );

    // 4. Undefined non-management reference (interface referencing missing IPv4 ACL)
    //    -> fails closed in Strict via StructureGraph gate, reported in AuditDropResidual.
    let mut m_dangling = NeutralConfig::new().with_hostname("dangling-acl");
    let mut iface = NeutralInterface::new("GigabitEthernet0/1");
    iface.l3_mut().ipv4_addresses.push(pfx4(192, 0, 2, 1, 30));
    iface.security_mut().ingress_ipv4_acl = Some("UNDEFINED_IFACE_ACL".to_string());
    m_dangling.interfaces.insert(iface.name.to_string(), iface);

    let err =
        translate_device(&make_device(m_dangling.clone()), &spec, RenderMode::Strict).unwrap_err();
    assert!(
        matches!(err, TranslationError::ManualHardwareReviewRequired { .. }),
        "expected strict StructureGraph failure, got: {err:?}"
    );
    let audited = translate_device(
        &make_device(m_dangling),
        &spec,
        RenderMode::AuditDropResidual,
    )
    .expect("audit mode should succeed");
    assert!(
        audited
            .report
            .manual_reviews
            .iter()
            .any(|r| r.key.contains("UNDEFINED_IFACE_ACL")),
        "expected undefined reference in manual_reviews: {:?}",
        audited.report.manual_reviews
    );
}
