//! Vendor-neutral behavioral tests for `hier_config_ir`:
//! `schema` (closure/pruning/builders/bandwidth), `merge`, `semantic_diff`,
//! `validate`, and `structure_graph`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, BfdProfile, BfdTimers, BgpAggregate,
    BgpInterfaceNeighbor, BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpNeighbor, BgpPeerGroup,
    BgpProcess, ChangeKind, CommunityList, DEFAULT_VRF, DeviceConfig, DhcpHelperAddress,
    DiagnosticSeverity, EigrpProcess, EigrpRedistributeEntry, InterfaceBfdConfig, IpAccessList,
    IpProtocol, Ipv6AccessList, Ipv6AclLine, IsisInterfaceConfig, IsisProcess, ListMergePolicy,
    LoadBalancerPool, MergeOptions, NacUserRole, NatDirection, NatKind, NatPool, NatRule,
    NetworkObjectGroup, NeutralConfig, NeutralInterface, NeutralVlan, NeutralVrf,
    OspfAdvancedConfig, OspfArea, OspfDefaultOriginate, OspfExternalMetricType, OspfProcess,
    OspfRedistributePolicy, OspfRedistributeSource, Ospfv3InterfaceConfig, Ospfv3Process, PbrEntry,
    PbrNextHop, PbrPolicy, PrefixList, QosClassMap, QosClassMatchClause, QosClassMatchMode,
    QosMatchCriterion, QosPolicyClass, QosPolicyMap, RibGroup, RipProcess, RouteExistenceCondition,
    RoutePolicy, RoutePolicyAction, RoutePolicyStatement, SecretValue, SecurityZone,
    ServiceObjectGroup, SourceProvenance, StaticRoute, StaticRouteNextHop, StructureGraph,
    StructureId, StructureKind, SwitchportMode, SwitchportNacPolicy, TrackKind, TrackObject,
    TransparentBridgeChain, VendorExtension, VirtualServer, VlanSet, VxlanVniConfig,
    ZonePolicyRule, effective_interface_bandwidth_kbps,
    effective_interface_bandwidth_kbps_with_ext,
};

#[test]
fn ir_schema_closure_pruning_builders_and_bandwidth() {
    let mut cfg = NeutralConfig::new();

    // VRFs with builders & leak policy
    let mut vrf_blue = NeutralVrf::new("BLUE")
        .with_description("Blue tenant")
        .with_route_distinguisher("65001:100")
        .with_import_route_target("65001:100")
        .with_export_route_target("65001:100")
        .with_max_ecmp_paths(4);
    vrf_blue.leak_policy_mut().import_route_map = Some("RP_LEAK_IN".to_string());
    vrf_blue.leak_policy_mut().export_route_map = Some("RP_LEAK_OUT".to_string());
    cfg.vrfs.insert("BLUE".to_string(), vrf_blue);

    let mut vlan10 = NeutralVlan::new(10);
    assert!(vlan10.is_active());
    vlan10.extensions_mut().voice = true;
    cfg.switching_mut().vlans.insert(10, vlan10);

    // Interfaces exercising NAC, QoS, BFD, ISIS, PBR, ACLs, VLANs, bundles
    let mut eth1 = NeutralInterface::new("Eth1")
        .with_vrf("BLUE")
        .with_access_vlan(10)
        .with_ingress_ipv4_acl("ACL_V4_USED")
        .with_egress_ipv4_acl("ACL_V4_USED");
    eth1.security_mut().pbr_policy = Some("PBR_USED".to_string());
    eth1.security_mut().ipv6_pbr_policy = Some("PBR_USED".to_string());
    eth1.security_mut().ingress_ipv6_acl = Some("ACL_V6_USED".to_string());
    eth1.security_mut().egress_ipv6_acl = Some("ACL_V6_USED".to_string());
    eth1.l2_mut().native_vlan = Some(10);
    eth1.l2_mut().allowed_vlans = VlanSet::from([10u16, 20]);
    eth1.services_mut().service_policy_in = Some("PM_IN".to_string());
    eth1.services_mut().service_policy_out = Some("PM_OUT".to_string());
    eth1.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        profile: Some("BFD_USED".to_string()),
        ..InterfaceBfdConfig::default()
    });
    eth1.protocols_mut().isis = Some(IsisInterfaceConfig {
        bfd: Some(InterfaceBfdConfig {
            enabled: true,
            profile: Some("BFD_USED".to_string()),
            ..InterfaceBfdConfig::default()
        }),
        ..IsisInterfaceConfig::default()
    });
    eth1.protocols_mut().nac_policy = Some(SwitchportNacPolicy {
        unauth_vlan: Some(99),
        auth_vlan: Some(10),
        critical_auth_action: Some("ROLE_CRIT".to_string()),
        server_alive_action: Some("ROLE_ALIVE".to_string()),
        ..SwitchportNacPolicy::default()
    });
    cfg.interfaces.insert("Eth1".to_string(), eth1);

    // Overlays: VXLAN + PBR + Transparent bridge
    let mut vni = VxlanVniConfig::l2(10010, 10);
    vni.vrf = Some("BLUE".to_string());
    vni.source_interface = Some("Loopback0".to_string());
    cfg.overlays_mut().vxlan_vnis.insert(10010, vni);

    let mut br = TransparentBridgeChain::new("BR1", "Eth1", "Eth2");
    br.inline_acl = Some("ACL_V6_USED".to_string());
    br.vlan_filter = BTreeSet::from([10u16]);
    cfg.switching_mut().transparent_bridges.push(br);

    // Static routes & track objects
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        "10.0.0.0/8".parse().expect("pfx"),
        StaticRouteNextHop::Interface {
            interface: "Eth1".to_string(),
        },
    ));
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        "10.1.0.0/16".parse().expect("pfx"),
        StaticRouteNextHop::NextVrf {
            vrf: "BLUE".to_string(),
        },
    ));
    cfg.routing_mut().track_objects.insert(
        1,
        TrackObject {
            id: 1,
            kind: TrackKind::InterfaceLineProtocol {
                interface: "Eth1".to_string(),
            },
            default_up: true,
        },
    );
    cfg.routing_mut().track_objects.insert(
        2,
        TrackObject {
            id: 2,
            kind: TrackKind::IpRouteReachability {
                prefix: "10.0.0.0/8".parse().expect("pfx"),
                vrf: Some("BLUE".to_string()),
            },
            default_up: true,
        },
    );

    // OSPF + Advanced + OSPFv3 + ISIS + EIGRP + RIP + BGP
    let mut ospf_adv = OspfAdvancedConfig::default();
    ospf_adv.default_information_originate = Some(OspfDefaultOriginate {
        always: true,
        metric: None,
        metric_type: OspfExternalMetricType::E2,
        route_map: Some("RP_USED".to_string()),
    });
    ospf_adv.redistribute_policies.insert(
        OspfRedistributeSource::Static,
        OspfRedistributePolicy {
            route_map: Some("RP_USED".to_string()),
            ..OspfRedistributePolicy::default()
        },
    );
    ospf_adv.bfd_interfaces.insert(
        "Eth1".to_string(),
        InterfaceBfdConfig {
            enabled: true,
            profile: Some("BFD_USED".to_string()),
            ..InterfaceBfdConfig::default()
        },
    );
    let mut ospf = OspfProcess::new("1");
    ospf.interface_areas.insert("Eth1".to_string(), 0);
    ospf.advanced = Some(Box::new(ospf_adv));
    cfg.routing_mut().ospf_processes.push(ospf);

    let mut ospfv3 = Ospfv3Process::new("1");
    ospfv3
        .interfaces
        .insert("Eth1".to_string(), Ospfv3InterfaceConfig::new("1", 0));
    cfg.routing_mut().ospfv3_processes.push(ospfv3);

    let mut isis = IsisProcess::new("CORE");
    isis.active_interfaces.insert("Eth1".to_string());
    cfg.routing_mut().isis_processes.push(isis);

    let mut eigrp = EigrpProcess::new(100);
    eigrp.active_interfaces.insert("Eth1".to_string());
    eigrp.redistribute_static_policy = Some("RP_USED".to_string());
    eigrp.redistribute_eigrp.insert(
        200,
        EigrpRedistributeEntry {
            route_map: Some("RP_USED".to_string()),
            ..EigrpRedistributeEntry::default()
        },
    );
    cfg.routing_mut().eigrp_processes.push(eigrp);

    let mut rip = RipProcess::new();
    rip.active_interfaces.insert("Eth1".to_string());
    cfg.routing_mut().rip_processes.push(rip);

    let mut bgp = BgpProcess::new(65001);
    bgp.redistribute_connected_policy = Some("RP_USED".to_string());
    bgp.network_policies
        .insert("10.0.0.0/24".parse().expect("pfx"), "RP_USED".to_string());
    bgp.aggregates.push(BgpAggregate {
        prefix: "10.0.0.0/16".parse().expect("pfx"),
        summary_only: true,
        aggregator: None,
        attribute_policy: Some("RP_USED".to_string()),
    });
    let mut pg = BgpPeerGroup::new("PG1");
    pg.import_policy = Some("RP_USED".to_string());
    pg.distribute_list_in = Some("ACL_V4_USED".to_string());
    pg.filter_list_in = Some("AS_USED".to_string());
    bgp.peer_groups.insert("PG1".to_string(), pg);
    let mut nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    nbr.remote_as = Some(65002);
    nbr.export_policy = Some("RP_USED".to_string());
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    let mut v6_nbr = BgpIpv6Neighbor::new("2001:db8::2".parse().expect("v6"));
    v6_nbr.import_policy = Some("RP_USED".to_string());
    v6_nbr.export_policy = Some("RP_USED".to_string());
    bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        activated_neighbors: vec![v6_nbr],
        ..BgpIpv6UnicastConfig::default()
    });
    cfg.routing_mut().bgp_processes.push(bgp);

    // Security: ACLs, object groups, NAT, zone policies (enabled + disabled), dormant objects
    let mut acl_v4 = IpAccessList {
        name: "ACL_V4_USED".to_string(),
        ..IpAccessList::default()
    };
    let mut acl_line = AclLine::new(AclAction::Permit);
    acl_line.protocol = IpProtocol::Tcp;
    acl_line.src_object_group = Some("OG_NET_USED".to_string());
    acl_line.service_object_group = Some("OG_SVC_USED".to_string());
    acl_v4.lines.push(acl_line);
    cfg.security_mut()
        .ipv4_acls
        .insert("ACL_V4_USED".to_string(), acl_v4);
    cfg.security_mut().ipv4_acls.insert(
        "ACL_V4_DORMANT".to_string(),
        IpAccessList {
            name: "ACL_V4_DORMANT".to_string(),
            ..IpAccessList::default()
        },
    );

    let mut acl_v6 = Ipv6AccessList {
        name: "ACL_V6_USED".to_string(),
        ..Ipv6AccessList::default()
    };
    acl_v6.lines.push(Ipv6AclLine::new(AclAction::Permit));
    cfg.security_mut()
        .ipv6_acls
        .insert("ACL_V6_USED".to_string(), acl_v6);
    cfg.security_mut().ipv6_acls.insert(
        "ACL_V6_DORMANT".to_string(),
        Ipv6AccessList {
            name: "ACL_V6_DORMANT".to_string(),
            ..Ipv6AccessList::default()
        },
    );

    let mut og_net = NetworkObjectGroup::new("OG_NET_USED");
    og_net
        .extra_mut()
        .nested_groups
        .push("OG_NET_NESTED".to_string().into());
    cfg.security_mut()
        .network_object_groups
        .insert("OG_NET_USED", Arc::new(og_net));
    cfg.security_mut().network_object_groups.insert(
        "OG_NET_NESTED",
        Arc::new(NetworkObjectGroup::new("OG_NET_NESTED")),
    );
    cfg.security_mut().network_object_groups.insert(
        "OG_NET_DORMANT",
        Arc::new(NetworkObjectGroup::new("OG_NET_DORMANT")),
    );

    let mut og_svc = ServiceObjectGroup::new("OG_SVC_USED");
    og_svc.nested_groups.push("OG_SVC_NESTED".to_string());
    cfg.security_mut()
        .service_object_groups
        .insert("OG_SVC_USED", Arc::new(og_svc));
    cfg.security_mut().service_object_groups.insert(
        "OG_SVC_NESTED",
        Arc::new(ServiceObjectGroup::new("OG_SVC_NESTED")),
    );

    cfg.security_mut().nat_pools.insert(
        "NAT_USED".to_string(),
        NatPool {
            name: "NAT_USED".to_string(),
            start_ip: Ipv4Addr::new(198, 51, 100, 1),
            end_ip: Ipv4Addr::new(198, 51, 100, 10),
            prefix_len: 24,
        },
    );
    cfg.security_mut().nat_pools.insert(
        "NAT_DORMANT".to_string(),
        NatPool {
            name: "NAT_DORMANT".to_string(),
            start_ip: Ipv4Addr::new(198, 51, 100, 20),
            end_ip: Ipv4Addr::new(198, 51, 100, 30),
            prefix_len: 24,
        },
    );
    cfg.security_mut().nat_rules.push(NatRule {
        name: "NR1".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: Some("ACL_V4_USED".to_string()),
        match_prefix: None,
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: Some("NAT_USED".to_string()),
        interface: Some("Eth1".to_string()),
        vrf: Some("BLUE".to_string()),
        overload: true,
        match_route_map: Some("RP_USED".to_string()),
        reversible: false,
    });

    cfg.security_mut().security_zones.insert(
        "TRUST".to_string(),
        SecurityZone::new("TRUST").with_interface("Eth1"),
    );
    cfg.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("ZP_ACTIVE", AclAction::Permit)
            .with_src_zone("TRUST")
            .with_src_object_group("OG_NET_USED")
            .with_application("OG_SVC_USED")
            .with_match_ipv4_acl("ACL_V4_USED")
            .with_match_ipv6_acl("ACL_V6_USED"),
    ));
    cfg.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("ZP_DISABLED", AclAction::Deny).with_enabled(false),
    ));

    // Services: LB, NAC, QoS + CoPP in management
    cfg.services_mut().nac_global_enabled = true;
    let mut role_crit = NacUserRole::new("ROLE_CRIT");
    role_crit.vlan_id = Some(10);
    role_crit.policy = Some("ACL_V4_USED".to_string());
    cfg.services_mut()
        .nac_user_roles
        .insert("ROLE_CRIT".to_string(), role_crit);
    cfg.services_mut()
        .lb_pools
        .insert("LB_USED".to_string(), LoadBalancerPool::new("LB_USED"));
    cfg.services_mut().lb_pools.insert(
        "LB_DORMANT".to_string(),
        LoadBalancerPool::new("LB_DORMANT"),
    );
    let mut vs = VirtualServer::new(
        "VS1",
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
        "LB_USED",
    );
    vs.vrf = "BLUE".to_string();
    vs.source_filter_acl = Some("ACL_V4_USED".to_string());
    cfg.services_mut()
        .virtual_servers
        .insert("VS1".to_string(), vs);

    let mut cm = QosClassMap::new("CM_V4", QosClassMatchMode::MatchAll);
    cm.clauses.push(QosClassMatchClause {
        negated: false,
        criterion: QosMatchCriterion::Ipv4AccessGroup("ACL_V4_USED".to_string()),
    });
    cm.clauses.push(QosClassMatchClause {
        negated: false,
        criterion: QosMatchCriterion::Ipv6AccessGroup("ACL_V6_USED".to_string()),
    });
    cm.clauses.push(QosClassMatchClause {
        negated: false,
        criterion: QosMatchCriterion::Dscp(vec![46]),
    });
    cfg.services_mut()
        .qos_class_maps
        .insert("CM_V4".to_string(), cm);

    let mut pm_in = QosPolicyMap::new("PM_IN");
    let mut pcls = QosPolicyClass::new("CM_V4");
    pcls.service_policy = Some("PM_CHILD".to_string());
    pm_in.classes.push(pcls);
    cfg.services_mut()
        .qos_policy_maps
        .insert("PM_IN".to_string(), pm_in);
    cfg.services_mut()
        .qos_policy_maps
        .insert("PM_CHILD".to_string(), QosPolicyMap::new("PM_CHILD"));
    cfg.services_mut()
        .qos_policy_maps
        .insert("PM_DORMANT".to_string(), QosPolicyMap::new("PM_DORMANT"));
    cfg.management_mut().copp.service_policy_in = Some("PM_IN".to_string());

    // Policy catalog
    let pol = cfg.policy_mut();
    pol.prefix_lists.insert(
        "PL_USED".to_string(),
        PrefixList {
            name: "PL_USED".to_string(),
            entries: Vec::new(),
        },
    );
    pol.prefix_lists.insert(
        "PL_DORMANT".to_string(),
        PrefixList {
            name: "PL_DORMANT".to_string(),
            entries: Vec::new(),
        },
    );
    pol.community_lists.insert(
        "CL_USED".to_string(),
        CommunityList {
            name: "CL_USED".to_string(),
            expanded: false,
            entries: Vec::new(),
        },
    );
    pol.as_path_lists.insert(
        "AS_USED".to_string(),
        AsPathAccessList {
            name: "AS_USED".to_string(),
            entries: Vec::new(),
        },
    );
    pol.route_conditions.insert(
        "RC_USED".to_string(),
        RouteExistenceCondition {
            name: "RC_USED".to_string(),
            vrf: "BLUE".to_string(),
            prefix: "10.0.0.0/8".parse().expect("pfx"),
        },
    );
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_prefix_lists.push("PL_USED".to_string());
    stmt.match_acls.push("ACL_V4_USED".to_string());
    stmt.match_communities.push("CL_USED".to_string());
    stmt.set_communities.push("CL_USED".to_string());
    stmt.match_as_path_lists.push("AS_USED".to_string());
    stmt.call_policy = Some("!RP_CALLEE".to_string());
    stmt.match_policies.push("RP_CALLEE".to_string());
    stmt.match_conditions.push("RC_USED".to_string());
    stmt.match_instances.push("master".to_string());
    stmt.match_instances.push("BLUE".to_string());
    pol.route_policies.insert(
        "RP_USED".to_string(),
        RoutePolicy {
            name: "RP_USED".to_string(),
            statements: vec![stmt],
            ..RoutePolicy::default()
        },
    );
    pol.route_policies.insert(
        "RP_CALLEE".to_string(),
        RoutePolicy {
            name: "RP_CALLEE".to_string(),
            ..RoutePolicy::default()
        },
    );
    pol.route_policies.insert(
        "RP_DORMANT".to_string(),
        RoutePolicy {
            name: "RP_DORMANT".to_string(),
            ..RoutePolicy::default()
        },
    );

    // PBR policy
    let mut pbr = PbrPolicy::new("PBR_USED");
    let mut nh1 = PbrNextHop::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    nh1.vrf = Some("BLUE".to_string());
    nh1.track_id = Some(1);
    let mut nh2 = PbrNextHop::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    nh2.track_id = Some(2);
    pbr.entries.push(PbrEntry {
        name: None,
        sequence: Some(10),
        bypass: false,
        match_acl: Some("ACL_V4_USED".to_string()),
        match_acls: Vec::new(),
        match_prefix_lists: vec!["PL_USED".to_string()],
        src_prefixes: Vec::new(),
        dst_prefixes: Vec::new(),
        protocol: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        dscps: Vec::new(),
        packet_length_min: None,
        packet_length_max: None,
        set_next_hop: None,
        next_hops: vec![nh1, nh2],
        default_next_hop: false,
        set_next_vrf: Some("BLUE".to_string()),
        set_interface: Some("Eth1".to_string()),
        drop: false,
    });
    cfg.overlays_mut()
        .pbr_policies
        .insert("PBR_USED".to_string(), pbr);
    cfg.overlays_mut()
        .pbr_policies
        .insert("PBR_DORMANT".to_string(), PbrPolicy::new("PBR_DORMANT"));

    cfg.routing_mut().bfd_profiles.insert(
        "BFD_USED".to_string(),
        BfdProfile {
            name: "BFD_USED".to_string(),
            timers: BfdTimers::default(),
            authentication_key: None,
        },
    );
    cfg.routing_mut().bfd_profiles.insert(
        "BFD_DORMANT".to_string(),
        BfdProfile {
            name: "BFD_DORMANT".to_string(),
            timers: BfdTimers::default(),
            authentication_key: None,
        },
    );

    // VendorExtension with RIB group
    let mut ext = VendorExtension::for_platform(Platform::JuniperJunos);
    ext.data_mut().rib_groups.insert(
        "RG1".to_string(),
        RibGroup {
            name: "RG1".to_string(),
            source_vrf: Some(DEFAULT_VRF.to_string()),
            target_vrfs: vec!["BLUE".to_string()],
            import_policy: Some("RP_USED".to_string()),
        },
    );

    let active = cfg.compute_active_structure_closure_with_ext(Some(&ext));
    assert!(active.contains(&StructureId::new(StructureKind::Ipv4Acl, "ACL_V4_USED")));
    assert!(active.contains(&StructureId::new(StructureKind::RoutePolicy, "RP_CALLEE")));
    assert!(active.contains(&StructureId::new(
        StructureKind::NetworkObjectGroup,
        "OG_NET_NESTED"
    )));

    let pruned = cfg.prune_unreachable_structures(&active);
    assert!(pruned.contains(&StructureId::new(StructureKind::Ipv4Acl, "ACL_V4_DORMANT")));
    assert!(pruned.contains(&StructureId::new(StructureKind::RoutePolicy, "RP_DORMANT")));
    assert!(pruned.contains(&StructureId::new(
        StructureKind::FirewallPolicy,
        "ZP_DISABLED"
    )));
    assert!(pruned.contains(&StructureId::new(StructureKind::BfdProfile, "BFD_DORMANT")));

    // effective_interface_bandwidth_kbps including Junos reth active/standby & IncreasedBandwidth
    let mut bw_cfg = NeutralConfig::new();
    bw_cfg.interfaces.insert(
        "ge-0/0/0".to_string(),
        NeutralInterface::new("ge-0/0/0").with_bundle_id("reth0"),
    );
    bw_cfg.interfaces.insert(
        "ge-7/0/0".to_string(),
        NeutralInterface::new("ge-7/0/0").with_bundle_id("reth0"),
    );
    bw_cfg
        .interfaces
        .insert("reth0".to_string(), NeutralInterface::new("reth0"));
    bw_cfg
        .interfaces
        .insert("reth0.100".to_string(), NeutralInterface::new("reth0.100"));
    assert_eq!(
        effective_interface_bandwidth_kbps(&bw_cfg, "reth0.100"),
        Some(1_000_000)
    );
    assert_eq!(
        effective_interface_bandwidth_kbps(&bw_cfg, "unknown0"),
        None
    );
    let mut reth_ext = VendorExtension::for_platform(Platform::JuniperJunos);
    reth_ext.data_mut().fabric_redundancy_mode =
        Some(hier_config_ir::FabricRedundancyMode::IncreasedBandwidth);
    assert_eq!(
        effective_interface_bandwidth_kbps_with_ext(&bw_cfg, Some(&reth_ext), "reth0"),
        Some(2_000_000)
    );
}

#[test]
fn ir_merge_semantic_diff_validate_and_structure_graph() {
    // Deep merge with MergeOptions, tombstones, Replace, bool_overrides
    let mut base = NeutralConfig::new();
    base.system.hostname = Some("base-r1".to_string());
    let mut eth1 = NeutralInterface::new("Eth1")
        .with_ipv4_address("10.0.0.1/24".parse().expect("v4"))
        .with_vrf(DEFAULT_VRF);
    eth1.services_mut().dhcp_helpers.push(DhcpHelperAddress {
        address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
        source_interface: None,
        vrf: None,
    });
    base.interfaces.insert("Eth1".to_string(), eth1);
    base.interfaces
        .insert("Eth2".to_string(), NeutralInterface::new("Eth2"));
    base.vrfs
        .insert("VRF_DROP".to_string(), NeutralVrf::new("VRF_DROP"));
    base.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    base.switching_mut().vlans.insert(20, NeutralVlan::new(20));
    let mut bgp_base = BgpProcess::new(65001);
    let nbr_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut nbr = BgpNeighbor::new(nbr_ip);
    nbr.remote_as = Some(65002);
    bgp_base.neighbors.insert(nbr_ip, nbr);
    bgp_base.interface_neighbors.insert(
        "Eth1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Eth1".to_string(),
            peer_group: None,
            remote_as: Some(65002),
            remote_as_external: false,
            extended_nexthop: false,
            enabled: Some(true),
        },
    );
    base.routing_mut().bgp_processes.push(bgp_base);
    let mut ospf_base = OspfProcess::new("1");
    ospf_base.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    base.routing_mut().ospf_processes.push(ospf_base);
    base.routing_mut()
        .ospfv3_processes
        .push(Ospfv3Process::new("1"));
    base.routing_mut()
        .isis_processes
        .push(IsisProcess::new("CORE"));
    base.secrets_mut()
        .insert("api_key".to_string(), SecretValue::from("old_secret"));

    let mut overlay = NeutralConfig::new();
    overlay.system.hostname = Some("leaf-r1".to_string());
    let mut eth1_ov =
        NeutralInterface::new("Eth1").with_ipv4_address("10.0.1.1/24".parse().expect("v4"));
    eth1_ov.services_mut().dhcp_helpers.push(DhcpHelperAddress {
        address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)),
        source_interface: Some("Loopback0".to_string()),
        vrf: None,
    });
    overlay.interfaces.insert("Eth1".to_string(), eth1_ov);
    let mut bgp_ov = BgpProcess::new(65001);
    bgp_ov.interface_neighbors.insert(
        "Eth1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Eth1".to_string(),
            peer_group: Some("PG1".to_string()),
            remote_as: None,
            remote_as_external: true,
            extended_nexthop: true,
            enabled: None,
        },
    );
    overlay.routing_mut().bgp_processes.push(bgp_ov);
    let mut ospf_ov = OspfProcess::new("1");
    ospf_ov.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: true,
            nssa: false,
        },
    );
    overlay.routing_mut().ospf_processes.push(ospf_ov);
    overlay
        .routing_mut()
        .ospfv3_processes
        .push(Ospfv3Process::new("1"));
    overlay
        .routing_mut()
        .isis_processes
        .push(IsisProcess::new("CORE"));
    overlay
        .secrets_mut()
        .insert("api_key".to_string(), SecretValue::from("new_secret"));
    overlay
        .overlays_mut()
        .vxlan_vnis
        .insert(5000, VxlanVniConfig::l2(5000, 10));

    let opts = MergeOptions::with_list_policy(ListMergePolicy::Replace)
        .without_interface("Eth2")
        .without_vrf("VRF_DROP")
        .without_vlan(20)
        .without_bgp_neighbor(DEFAULT_VRF, nbr_ip)
        .with_bool_override("interfaces.Eth1.enabled", false);

    let merged = base.merge_with_opts(&overlay, opts);
    assert!(!merged.interfaces.contains_key("Eth2"));
    assert!(!merged.vrfs.contains_key("VRF_DROP"));
    assert!(!merged.switching.as_deref().unwrap().vlans.contains_key(&20));
    assert!(merged.routing.bgp_processes[0].neighbors.is_empty());

    // SemanticDiff across domains + secrets + ChangeKind::as_str
    let diff = base.semantic_diff(&merged);
    assert!(!diff.is_empty());
    assert!(diff.len() >= 3);
    assert!(!diff.by_domain("system").is_empty());
    assert_eq!(ChangeKind::Added.as_str(), "added");
    assert_eq!(ChangeKind::Removed.as_str(), "removed");
    assert_eq!(ChangeKind::Modified.as_str(), "modified");
    let diff_secrets = base.semantic_diff_with_options(&merged, true);
    assert!(!diff_secrets.by_domain("secrets").is_empty());

    // Validation diagnostics
    let mut bad = NeutralConfig::new();
    bad.switching_mut().vlans.insert(0, NeutralVlan::new(0));
    bad.switching_mut().vlans.insert(
        50,
        NeutralVlan {
            id: 50,
            name: Some("SUSP".to_string()),
            active: Some(false),
            extensions: None,
        },
    );
    let mut if_bad = NeutralInterface::new("Eth1")
        .with_switchport_mode(SwitchportMode::Access)
        .with_access_vlan(50)
        .with_ipv4_address("10.10.0.1/24".parse().expect("v4"))
        .with_bundle_id("Eth1");
    if_bad.l3_mut().unnumbered_donor = Some("Eth2".to_string());
    bad.interfaces.insert("Eth1".to_string(), if_bad);

    let mut if_bad2 = NeutralInterface::new("Eth2")
        .with_ipv4_address("10.10.0.2/24".parse().expect("v4"))
        .with_enabled(false);
    if_bad2.l3_mut().unnumbered_donor = Some("Eth1".to_string());
    bad.interfaces.insert("Eth2".to_string(), if_bad2);

    let mut bad_acl = IpAccessList {
        name: "BAD_DSCP".to_string(),
        ..IpAccessList::default()
    };
    let mut l = AclLine::new(AclAction::Permit);
    l.dscps.push(99);
    bad_acl.lines.push(l);
    bad.security_mut()
        .ipv4_acls
        .insert("BAD_DSCP".to_string(), bad_acl);

    let mut bad_ospf = OspfProcess::new("1");
    bad_ospf.areas.insert(
        1,
        OspfArea {
            id: 1,
            stub: true,
            nssa: true,
        },
    );
    bad.routing_mut().ospf_processes.push(bad_ospf);

    let mut bad_bgp = BgpProcess::new(65001);
    let missing_as_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    bad_bgp
        .neighbors
        .insert(missing_as_ip, BgpNeighbor::new(missing_as_ip));
    bad.routing_mut().bgp_processes.push(bad_bgp);

    let diags = bad.validate();
    assert!(diags.iter().any(|d| d.code == "invalid_vlan_id"));
    assert!(diags.iter().any(|d| d.code == "suspended_vlan_assigned"));
    assert!(diags.iter().any(|d| d.code == "invalid_dscp"));
    assert!(
        diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error)
    );
    assert!(
        diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Warning)
    );

    // StructureGraph::from_device with provenance
    let mut dev = DeviceConfig::from_neutral(bad);
    let mut prov = SourceProvenance::default();
    prov.definition_lines.insert(
        StructureId::new(StructureKind::Ipv4Acl, "BAD_DSCP"),
        vec!["ip access-list extended BAD_DSCP".to_string()],
    );
    dev.provenance = Some(Arc::new(prov));
    let sg = StructureGraph::from_device(&dev);
    assert!(
        sg.defined
            .contains(&StructureId::new(StructureKind::Ipv4Acl, "BAD_DSCP"))
    );
}
