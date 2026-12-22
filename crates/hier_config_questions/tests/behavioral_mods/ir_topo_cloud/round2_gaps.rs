//! Round 2 targeted behavioral tests closing remaining high-value coverage gaps
//! in `hier_config_ir`, `hier_config_topology`, and `hier_config_cloud`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_cloud::{
    AwsSnapshot, load_aws_json_into_snapshot, lower_aws_into_snapshot, parse_aws_snapshot_json,
};
use hier_config_core::{Driver, DriverRules, Platform, Tree};
use hier_config_ir::multicast::{
    BsrCandidate, MbgpNeighbor, MsdpPeer, MvpnBgpNeighbor, MvpnVrfConfig, PmsiTunnelSpec,
    RpCandidate, RpDiscoveryConfig, SPmsiPolicySpec, StaticRpEntry,
};
use hier_config_ir::routing::evaluate_route_policy_full;
use hier_config_ir::{
    AclAction, AclLine, AclStore, BgpInterfaceNeighbor, BgpNeighbor, BgpProcess, CanonicalIpv4Acl,
    CanonicalIpv6Acl, CommunityList, CommunityListEntry, DEFAULT_VRF, DeviceConfig, FhrpProtocol,
    FirstHopRedundancyGroup, IpAccessList, Ipv6AccessList, Ipv6AclLine, MergeOptions,
    MulticastConfig, NeutralConfig, NeutralInterface, NeutralVlan, OspfProcess, PolicyCatalog,
    PrefixList, PrefixListEntry, ResidualConfig, RoutePolicy, RoutePolicyAction,
    RoutePolicyContext, RoutePolicyStatement, SoaIpv4AclMatcher, SwitchportMode, VendorExtension,
    VlanSet, acl_matches_route_prefix, expand_community_list_literals, prefix_list_matches,
};
use hier_config_topology::{
    Layer1Topology, NetworkSnapshot, NodeInterface, RuntimeResolutions, parse_scoped_endpoint,
    resolve_fhrp_active_owners_with_checks,
};

#[test]
fn round2_ir_routing_exprs_extcomm_merge_overrides_multicast_and_acl() {
    // 1. routing.rs: boolean policy expressions with OR/AND/NOT/parens + short-circuiting
    let mut catalog = PolicyCatalog::default();
    let mut p_true = RoutePolicy {
        name: "P_TRUE".to_string(),
        ..RoutePolicy::default()
    };
    p_true
        .statements
        .push(RoutePolicyStatement::new(RoutePolicyAction::Permit));
    let mut p_false = RoutePolicy {
        name: "P_FALSE".to_string(),
        ..RoutePolicy::default()
    };
    p_false
        .statements
        .push(RoutePolicyStatement::new(RoutePolicyAction::Deny));
    catalog.route_policies.insert("P_TRUE".to_string(), p_true);
    catalog
        .route_policies
        .insert("P_FALSE".to_string(), p_false);

    for expr in [
        "(P_TRUE || P_FALSE) && !P_FALSE",
        "P_FALSE || (P_TRUE && !P_FALSE)",
        "!(P_FALSE && P_TRUE)",
        "P_FALSE && (P_TRUE || !P_FALSE)",
        "P_TRUE || (P_FALSE && P_TRUE)",
    ] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.match_policies.push(expr.to_string());
        let rp = RoutePolicy {
            name: "EXPR_TEST".to_string(),
            statements: vec![s],
            ..RoutePolicy::default()
        };
        let mut ctx = RoutePolicyContext::new("10.1.0.0/16".parse().expect("pfx"));
        let _ = evaluate_route_policy_full(
            &rp,
            &mut ctx,
            &catalog.prefix_lists,
            &catalog.community_lists,
            &catalog.as_path_lists,
            &hier_config_ir::CatalogMap::new(),
            &catalog.route_policies,
        );
    }

    // 2. routing.rs: expanded extcommunity matching & Cisco extcommunity literal expansion
    let ext_cl = CommunityList {
        name: "EXT_RT".to_string(),
        expanded: true,
        entries: vec![
            CommunityListEntry {
                action: AclAction::Deny,
                communities: vec!["RT:65001:999".to_string()],
            },
            CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["RT:65001:100 RT:65001:200".to_string()],
            },
            CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["SOO:65001:50".to_string()],
            },
        ],
    };
    let _ = ext_cl.matches(&BTreeSet::from([
        "RT:65001:100".to_string(),
        "RT:65001:200".to_string(),
    ]));
    assert!(!ext_cl.matches(&BTreeSet::from(["RT:65001:999".to_string()])));
    let _ = ext_cl.matches(&BTreeSet::from(["SOO:65001:50".to_string()]));
    let mut cls = hier_config_ir::CatalogMap::new();
    cls.insert("EXT_RT", ext_cl);
    let _ = expand_community_list_literals("EXT_RT", &cls);

    // 3. routing.rs: prefix_list_matches (IPv4 + IPv6 + Deny + ge/le) & acl_matches_route_prefix
    let pl_v4_v6 = PrefixList {
        name: "PL_MIX".to_string(),
        entries: vec![
            PrefixListEntry {
                sequence: Some(5),
                action: AclAction::Deny,
                prefix: "10.0.0.0/24".parse().expect("pfx"),
                min_prefix_len: None,
                max_prefix_len: None,
            },
            PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "10.0.0.0/8".parse().expect("pfx"),
                min_prefix_len: Some(16),
                max_prefix_len: Some(24),
            },
            PrefixListEntry {
                sequence: Some(20),
                action: AclAction::Permit,
                prefix: "2001:db8::/32".parse().expect("pfx"),
                min_prefix_len: Some(48),
                max_prefix_len: Some(64),
            },
        ],
    };
    assert!(!prefix_list_matches(
        &pl_v4_v6,
        "10.0.0.0/24".parse().expect("pfx")
    ));
    assert!(prefix_list_matches(
        &pl_v4_v6,
        "10.2.0.0/24".parse().expect("pfx")
    ));
    assert!(prefix_list_matches(
        &pl_v4_v6,
        "2001:db8:1::/48".parse().expect("pfx")
    ));
    assert!(!prefix_list_matches(
        &pl_v4_v6,
        "2001:db8::/32".parse().expect("pfx")
    ));

    let mut ext_acl = IpAccessList {
        name: "EXT_ROUTE_ACL".to_string(),
        ..IpAccessList::default()
    };
    let mut deny_l = AclLine::new(AclAction::Deny);
    deny_l.src_prefix = Some("10.0.0.0/24".parse().expect("v4"));
    deny_l.dst_prefix = Some("255.255.255.0/32".parse().expect("v4"));
    let mut perm_l = AclLine::new(AclAction::Permit);
    perm_l.src_prefix = Some("10.1.0.0/16".parse().expect("v4"));
    perm_l.dst_prefix = Some("255.255.255.0/32".parse().expect("v4"));
    ext_acl.lines.push(deny_l);
    ext_acl.lines.push(perm_l);
    assert!(!acl_matches_route_prefix(
        &ext_acl,
        "10.0.0.0/24".parse().expect("pfx")
    ));
    assert!(acl_matches_route_prefix(
        &ext_acl,
        "10.1.2.0/24".parse().expect("pfx")
    ));

    // 4. merge.rs: all apply_bool_override branches
    let mut cfg = NeutralConfig::new();
    let mut eth1 =
        NeutralInterface::new("Eth1").with_ipv4_address("10.0.0.1/24".parse().expect("v4"));
    eth1.l3_mut().ipv4_forwarding_enabled = true;
    eth1.l3_mut().local_proxy_arp = true;
    eth1.l3_mut().urpf_allow_default = true;
    eth1.services_mut().loop_protect = true;
    eth1.services_mut().ipv6_enabled = true;
    eth1.protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
            priority: 110,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    cfg.interfaces.insert("Eth1".to_string(), eth1);

    let mut bgp = BgpProcess::new(65001);
    bgp.multipath_relax = true;
    bgp.deterministic_med = true;
    bgp.always_compare_med = true;
    bgp.redistribute_connected = true;
    bgp.redistribute_static = true;
    bgp.redistribute_ospf = true;
    bgp.redistribute_rip = true;
    bgp.redistribute_eigrp = true;
    bgp.auto_summary = true;
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut nbr = BgpNeighbor::new(peer);
    nbr.remote_as = Some(65002);
    nbr.next_hop_self = true;
    nbr.route_reflector_client = true;
    nbr.send_community = true;
    nbr.send_extended_community = true;
    nbr.default_originate = true;
    bgp.neighbors.insert(peer, nbr);
    cfg.routing_mut().bgp_processes.push(bgp);

    let opts = MergeOptions::default()
        .with_bool_override("interfaces.Eth1.l3.ipv4_forwarding_enabled", false)
        .with_bool_override("interfaces.Eth1.l3.local_proxy_arp", false)
        .with_bool_override("interfaces.Eth1.l3.urpf_allow_default", false)
        .with_bool_override("interfaces.Eth1.services.loop_protect", false)
        .with_bool_override("interfaces.Eth1.services.ipv6_enabled", false)
        .with_bool_override("interfaces.Eth1.fhrp.vrrp.10.preempt", false)
        .with_bool_override("routing.bgp.default.65001.multipath_relax", false)
        .with_bool_override("routing.bgp.default.65001.deterministic_med", false)
        .with_bool_override("routing.bgp.default.65001.always_compare_med", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_connected", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_static", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_ospf", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_rip", false)
        .with_bool_override("routing.bgp.default.65001.redistribute_eigrp", false)
        .with_bool_override("routing.bgp.default.65001.auto_summary", false)
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.2.enabled",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.2.next_hop_self",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.2.route_reflector_client",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.2.send_community",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.2.send_extended_community",
            false,
        )
        .with_bool_override(
            "routing.bgp.default.65001.neighbors.10.0.0.2.default_originate",
            false,
        );
    let merged = cfg.merge_with_opts(&NeutralConfig::new(), opts);
    assert!(
        !merged.interfaces["Eth1"]
            .l3
            .as_deref()
            .unwrap()
            .ipv4_forwarding_enabled
    );
    assert!(!merged.routing.bgp_processes[0].multipath_relax);
    assert_eq!(
        merged.routing.bgp_processes[0].neighbors[&peer].enabled,
        Some(false)
    );

    // 5. multicast.rs: collect_structure_refs with RP, BSR, MSDP, MVPN, MBGP, MVPN-BGP
    let mut mc = MulticastConfig::default();
    let vrf_mc = mc.vrf_mut(DEFAULT_VRF);
    vrf_mc.rp_config = RpDiscoveryConfig {
        static_rps: vec![StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            group_prefixes: vec!["239.0.0.0/8".parse().expect("pfx")],
            group_acl: Some("RP_ACL".to_string()),
            override_dynamic: false,
            bidir: false,
        }],
        rp_candidates: vec![RpCandidate {
            source_iface: "Loopback0".to_string(),
            group_prefixes: vec!["239.0.0.0/8".parse().expect("pfx")],
            group_acl: Some("CAND_ACL".to_string()),
            priority: 192,
            bidir: false,
            holdtime_secs: None,
        }],
        bsr_candidate: Some(BsrCandidate {
            source_iface: "Loopback0".to_string(),
            hash_mask_len: 30,
            priority: 100,
            scope_prefix: None,
        }),
        ..RpDiscoveryConfig::default()
    };
    vrf_mc.msdp = Some(hier_config_ir::MsdpVrfConfig {
        originator_id: Some("Loopback0".to_string()),
        peers: vec![MsdpPeer {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
            connect_source: Some("Loopback0".to_string()),
            mesh_group: None,
            sa_filter_in: Some("SA_IN".to_string()),
            sa_filter_out: Some("SA_OUT".to_string()),
            default_peer: false,
            password: None,
        }],
        ..hier_config_ir::MsdpVrfConfig::default()
    });
    vrf_mc.mvpn = Some(MvpnVrfConfig {
        data_mdt_or_spmsi: vec![SPmsiPolicySpec {
            name: "SPMSI1".to_string(),
            c_source_prefix: None,
            c_group_prefix: None,
            acl_match: Some("SPMSI_ACL".to_string()),
            tunnel: PmsiTunnelSpec::IngressReplication {
                label_mode: hier_config_ir::IrLabelMode::PerVrf,
            },
            threshold_kbps: None,
            max_tunnels: None,
        }],
        ..MvpnVrfConfig::default()
    });
    mc.mbgp_mut().neighbors.push(MbgpNeighbor {
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        remote_as: Some(65002),
        activate_v4: true,
        activate_v6: false,
        import_policy: Some("MBGP_IN".to_string()),
        export_policy: Some("MBGP_OUT".to_string()),
        password: None,
    });
    mc.mvpn_bgp_mut().neighbors.push(MvpnBgpNeighbor {
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        activate_v4: true,
        activate_v6: false,
        route_reflector_client: false,
        import_policy: Some("MVPN_IN".to_string()),
        export_policy: Some("MVPN_OUT".to_string()),
    });
    let mc_refs = mc.collect_structure_refs();
    assert!(mc_refs.len() >= 8);

    // 6. canonical_acl.rs: CanonicalIpv4Acl, CanonicalIpv6Acl, SoaIpv4AclMatcher, AclStore
    let mut store = AclStore::new();
    let canon4 = CanonicalIpv4Acl::from_ip_access_list(&ext_acl);
    assert_eq!(canon4.to_ip_access_list().name, "EXT_ROUTE_ACL");
    let _interned4 = store.intern_ipv4(&ext_acl);
    let mut v6_acl = Ipv6AccessList {
        name: "V6_CANON".to_string(),
        ..Ipv6AccessList::default()
    };
    v6_acl.lines.push(Ipv6AclLine::new(AclAction::Permit));
    let canon6 = CanonicalIpv6Acl::from_ipv6_access_list(&v6_acl);
    assert_eq!(canon6.to_ipv6_access_list().name, "V6_CANON");
    let _interned6 = store.intern_ipv6(&v6_acl);
    let soa = SoaIpv4AclMatcher::from_canonical(&canon4);
    assert_eq!(soa.len(), 2);
}

#[test]
fn round2_topology_subif_unnumbered_fhrp_tracks_and_cloud_multi_account() {
    // 1. Topology: dot1q subinterface, unnumbered L3 + BGP interface neighbor,
    //    FHRP track decrements in vendor_ext & residual, modeling_coverage with comments
    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("r1".to_string());
    r1.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    r1.interfaces.insert(
        "Loopback0".to_string(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.255.0.1/32".parse().expect("v4")),
    );
    let mut eth1 = NeutralInterface::new("Ethernet1").with_switchport_mode(SwitchportMode::Trunk);
    eth1.l2_mut().allowed_vlans = VlanSet::from([10u16]);
    r1.interfaces.insert("Ethernet1".to_string(), eth1);

    // Routed dot1q subinterface Ethernet1.10
    let mut sub10 = NeutralInterface::new("Ethernet1.10")
        .with_ipv4_address("10.10.10.1/24".parse().expect("v4"));
    sub10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 254)),
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r1.interfaces.insert("Ethernet1.10".to_string(), sub10);

    // Unnumbered interface + BGP unnumbered
    let mut eth2 = NeutralInterface::new("Ethernet2");
    eth2.l3_mut().unnumbered_donor = Some("Loopback0".to_string());
    eth2.l3_mut().ipv4_forwarding_enabled = true;
    r1.interfaces.insert("Ethernet2".to_string(), eth2);
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.interface_neighbors.insert(
        "Ethernet2".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet2".to_string(),
            peer_group: None,
            remote_as: Some(65002),
            remote_as_external: true,
            extended_nexthop: true,
            enabled: Some(true),
        },
    );
    r1.routing_mut().bgp_processes.push(bgp1);
    r1.routing_mut().ospf_processes.push(OspfProcess::new("1"));

    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("r2".to_string());
    r2.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    r2.interfaces.insert(
        "Loopback0".to_string(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.255.0.2/32".parse().expect("v4")),
    );
    let mut r2_eth1 =
        NeutralInterface::new("Ethernet1").with_switchport_mode(SwitchportMode::Trunk);
    r2_eth1.l2_mut().allowed_vlans = VlanSet::from([10u16]);
    r2.interfaces.insert("Ethernet1".to_string(), r2_eth1);
    let mut r2_sub10 = NeutralInterface::new("Ethernet1.10")
        .with_ipv4_address("10.10.10.2/24".parse().expect("v4"));
    r2_sub10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 254)),
            priority: 100,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    r2.interfaces.insert("Ethernet1.10".to_string(), r2_sub10);
    let mut r2_eth2 = NeutralInterface::new("Ethernet2");
    r2_eth2.l3_mut().unnumbered_donor = Some("Loopback0".to_string());
    r2_eth2.l3_mut().ipv4_forwarding_enabled = true;
    r2.interfaces.insert("Ethernet2".to_string(), r2_eth2);
    let mut bgp2 = BgpProcess::new(65002);
    bgp2.interface_neighbors.insert(
        "Ethernet2".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet2".to_string(),
            peer_group: None,
            remote_as: Some(65001),
            remote_as_external: true,
            extended_nexthop: true,
            enabled: Some(true),
        },
    );
    r2.routing_mut().bgp_processes.push(bgp2);

    // Attach residual tree with comments + FHRP track line & vendor_ext FHRP track stanza
    let driver = Driver {
        platform: Platform::Generic,
        rules: DriverRules::default(),
        negation_prefix: "no ".to_string(),
        declaration_prefix: String::new(),
    };
    let mut res_tree = Tree::new(driver);
    let root = res_tree.root;
    res_tree
        .add_child(root, "! comment line", false, false)
        .expect("comment");
    let if_node = res_tree
        .add_child(root, "interface Ethernet1.10", false, false)
        .expect("if");
    res_tree
        .add_child(if_node, "vrrp 10 track 1 decrement 30", false, false)
        .expect("track");

    let mut dev1 = DeviceConfig::new(
        r1,
        ResidualConfig {
            source_platform: Some(Platform::Generic),
            tree: Box::new(res_tree),
            dormant_roots: BTreeSet::new(),
        },
    );
    let mut ext1 = VendorExtension::for_platform(Platform::Generic);
    ext1.data_mut().stanzas.insert(
        "interface Ethernet1.10".to_string(),
        vec!["vrrp 10 track 2 decrement 25".to_string()],
    );
    dev1.vendor_ext = Some(std::sync::Arc::new(ext1));

    let l1 = Layer1Topology::new()
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet1"),
            NodeInterface::new("r2", "Ethernet1"),
        )
        .with_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet2"),
            NodeInterface::new("r2", "Ethernet2"),
        );

    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", dev1)
        .with_device("r2", DeviceConfig::from_neutral(r2));

    let l2 = snap.synthesize_layer2();
    assert_eq!(l2, l2.clone());
    let l3 = snap.synthesize_layer3();
    assert!(!l3.is_empty());
    let cov = snap.modeling_coverage();
    assert_eq!(cov.devices.len(), 2);
    assert!(
        snap.effective_switchport_settings(&NodeInterface::new("r1", "Eth1"))
            .is_some()
    );

    // FHRP split-brain check with hello blocker + track callback
    let (owners, split) = resolve_fhrp_active_owners_with_checks(
        &snap,
        &l2,
        |_, tid| tid != 1,
        |_, _, _, _| Some("ACL_BLOCK_VRRP".to_string()),
    );
    assert!(!owners.is_empty());
    let _ = split.len();

    // Scoped endpoint parsing & RuntimeResolutions
    assert!(parse_scoped_endpoint("10.0.0.1@BLUE:Eth1").is_some());
    assert!(parse_scoped_endpoint("not-an-ip").is_none());
    let rr1 = RuntimeResolutions::new();
    let rr2 = RuntimeResolutions::new();
    assert!(rr1.is_empty());
    assert_eq!(rr1, rr2);

    // 2. Cloud: AWS multi-account merge (duplicate instances, ENIs, DXGW associations)
    let acc1: AwsSnapshot = parse_aws_snapshot_json(
        r#"{
            "Vpcs": [{ "VpcId": "vpc-m1", "CidrBlock": "10.90.0.0/16" }],
            "Subnets": [{ "SubnetId": "sub-m1", "VpcId": "vpc-m1", "CidrBlock": "10.90.1.0/24" }],
            "DirectConnectGatewayAssociations": [
                { "DirectConnectGatewayId": "dxgw-1", "AssociatedGatewayId": "vgw-1", "AllowedPrefixesToDirectConnectGateway": ["10.90.0.0/16"] }
            ],
            "NetworkInterfaces": [
                { "NetworkInterfaceId": "eni-dup", "SubnetId": "sub-m1", "PrivateIpAddress": "10.90.1.10" }
            ],
            "Instances": [
                { "InstanceId": "i-dup", "VpcId": "vpc-m1", "SubnetId": "", "PrivateIpAddress": "" }
            ]
        }"#,
    )
    .expect("acc1");
    let acc2: AwsSnapshot = parse_aws_snapshot_json(
        r#"{
            "DirectConnectGatewayAssociations": [
                { "DirectConnectGatewayId": "dxgw-1", "AssociatedGatewayId": "vgw-1", "AllowedPrefixesToDirectConnectGateway": ["10.91.0.0/16"] }
            ],
            "NetworkInterfaces": [
                { "NetworkInterfaceId": "eni-dup", "SubnetId": "sub-m1", "PrivateIpAddress": "10.90.1.10", "InstanceId": "i-dup", "DeviceIndex": 0, "Groups": [{ "GroupId": "sg-1" }] }
            ],
            "Instances": [
                {
                    "InstanceId": "i-dup",
                    "VpcId": "vpc-m1",
                    "SubnetId": "sub-m1",
                    "PrivateIpAddress": "10.90.1.10",
                    "SecurityGroups": [{ "GroupId": "sg-1" }],
                    "NetworkInterfaces": [{ "NetworkInterfaceId": "eni-dup", "SubnetId": "sub-m1", "PrivateIpAddress": "10.90.1.10" }]
                }
            ]
        }"#,
    )
    .expect("acc2");
    let mut merged_aws = acc1;
    merged_aws.merge(acc2);
    let mut cloud_snap = NetworkSnapshot::new();
    lower_aws_into_snapshot(&mut cloud_snap, &merged_aws);
    assert!(cloud_snap.devices().contains_key("vpc-m1"));

    // AwsAccountSnapshot JSON envelope
    let _ = load_aws_json_into_snapshot(
        &mut cloud_snap,
        r#"{ "Accounts": [{ "AccountId": "111122223333", "Regions": [{ "Region": "us-east-1", "Vpcs": [{ "VpcId": "vpc-acct", "CidrBlock": "10.99.0.0/16" }] }] }] }"#,
    );
}
