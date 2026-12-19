//! Integration tests for [`SiteSymmetryQuestion`], cohort clustering,
//! automated snowflake detection, site grouping, and deterministic
//! [`AnswerTable`] output.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpPeerGroup, BgpProcess, DEFAULT_VRF, FhrpProtocol,
    FirstHopRedundancyGroup, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, NatDirection, NatKind,
    NatRule, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf, OspfArea,
    OspfNetwork, OspfProcess, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, SecurityZone,
    StaticRoute, StaticRouteNextHop, StpConfig, StpMode, SwitchportMode, VxlanVniConfig,
    ZonePolicyRule,
};
use hier_config_questions::{AnswerValue, SiteSymmetryQuestion, jaccard_similarity};
use hier_config_topology::NetworkSnapshot;

fn build_standard_branch_router(site_idx: u8, asn: u32) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(format!("site{site_idx:02}-rtr1"));

    model.vrfs.insert(
        "CORP".to_string(),
        NeutralVrf {
            name: "CORP".to_string(),
            description: Some(format!("Branch {site_idx} Corporate")),
            route_distinguisher: Some(format!("{asn}:100")),
            ..NeutralVrf::default()
        },
    );
    model.vrfs.insert(
        "GUEST".to_string(),
        NeutralVrf {
            name: "GUEST".to_string(),
            description: Some(format!("Branch {site_idx} Guest")),
            route_distinguisher: Some(format!("{asn}:200")),
            ..NeutralVrf::default()
        },
    );

    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut().ipv4_addresses.push(
        format!("10.255.{site_idx}.1/32")
            .parse::<Ipv4Prefix>()
            .expect("valid loopback ip"),
    );
    model.interfaces.insert("Loopback0".to_string(), lo0);

    let mut wan = NeutralInterface::new("GigabitEthernet0/0");
    wan.l2_mut().mode = Some(SwitchportMode::Routed);
    wan.l3_mut().ipv4_addresses.push(
        format!("198.51.100.{}/30", u16::from(site_idx) * 4 + 1)
            .parse::<Ipv4Prefix>()
            .expect("valid wan ip"),
    );
    wan.security_mut().ingress_ipv4_acl = Some("WAN-INGRESS".to_string());
    model
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), wan);

    let mut po1 = NeutralInterface::new("Port-Channel1");
    po1.l2_mut().mode = Some(SwitchportMode::Trunk);
    model.interfaces.insert("Port-Channel1".to_string(), po1);

    let mut svi10 = NeutralInterface::new("Vlan10");
    svi10.l3_mut().vrf = Some("CORP".to_string());
    svi10.l3_mut().ipv4_addresses.push(
        format!("10.{site_idx}.10.1/24")
            .parse::<Ipv4Prefix>()
            .expect("valid svi10 ip"),
    );
    svi10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, site_idx, 10, 254)),
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    model.interfaces.insert("Vlan10".to_string(), svi10);

    let mut ospf = OspfProcess::new("1");
    ospf.router_id = Some(Ipv4Addr::new(10, 255, site_idx, 1));
    ospf.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    ospf.networks.push(OspfNetwork {
        prefix: format!("10.{site_idx}.0.0/16")
            .parse::<Ipv4Prefix>()
            .expect("ospf net"),
        area: 0,
    });
    model.routing.ospf_processes.push(ospf);

    let mut bgp = BgpProcess::new(asn);
    bgp.router_id = Some(Ipv4Addr::new(10, 255, site_idx, 1));
    let mut pg = BgpPeerGroup::new("HUB-WAN");
    pg.remote_as = Some(65000);
    pg.import_policy = Some("RM-HUB-IN".to_string());
    pg.export_policy = Some("RM-HUB-OUT".to_string());
    bgp.peer_groups.insert("HUB-WAN".to_string(), pg);

    let peer_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, site_idx * 4 + 2));
    let mut nbr = BgpNeighbor::new(peer_ip);
    nbr.remote_as = Some(65000);
    nbr.import_policy = Some("RM-HUB-IN".to_string());
    nbr.export_policy = Some("RM-HUB-OUT".to_string());
    bgp.neighbors.insert(peer_ip, nbr);
    model.routing.bgp_processes.push(bgp);

    model.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: "0.0.0.0/0".parse::<IpPrefix>().expect("default route"),
        next_hop: StaticRouteNextHop::Ip { address: peer_ip },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    model.security_mut().ipv4_acls.insert(
        "WAN-INGRESS".to_string(),
        IpAccessList {
            name: "WAN-INGRESS".to_string(),
            lines: vec![
                AclLine {
                    name: None,
                    sequence: Some(10),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: None,
                    dst_prefix: Some(
                        format!("10.{site_idx}.0.0/16")
                            .parse::<Ipv4Prefix>()
                            .expect("dst"),
                    ),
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
                AclLine {
                    name: None,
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
                    log: true,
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

    model.policy_mut().route_policies.insert(
        "RM-HUB-IN".to_string(),
        RoutePolicy {
            name: "RM-HUB-IN".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    model.policy_mut().route_policies.insert(
        "RM-HUB-OUT".to_string(),
        RoutePolicy {
            name: "RM-HUB-OUT".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );

    model
        .security_mut()
        .security_zones
        .insert("inside".to_string(), SecurityZone::new("inside"));
    model
        .security_mut()
        .security_zones
        .insert("outside".to_string(), SecurityZone::new("outside"));
    model
        .security_mut()
        .zone_policies
        .push(Arc::new(ZonePolicyRule::new(
            "CORP-TO-INET",
            AclAction::Permit,
        )));

    model.security_mut().nat_rules.push(NatRule {
        name: "PAT-OUT".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: None,
        match_prefix: Some(
            format!("10.{site_idx}.0.0/16")
                .parse::<IpPrefix>()
                .expect("nat match prefix"),
        ),
        translated_prefix: Some(
            format!("198.51.100.{}/32", u16::from(site_idx) * 4 + 1)
                .parse::<IpPrefix>()
                .expect("nat translated prefix"),
        ),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("GigabitEthernet0/0".to_string()),
        vrf: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });
    model.switching_mut().stp = Some(StpConfig::new(StpMode::RapidPvst).with_bridge_priority(4096));
    model
        .overlays_mut()
        .vxlan_vnis
        .insert(10010, VxlanVniConfig::l3(10010, "CORP"));

    NeutralDeviceConfig::from_model(model)
}

fn build_standard_branch_switch(site_idx: u8) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(format!("site{site_idx:02}-sw1"));
    model.switching_mut().stp =
        Some(StpConfig::new(StpMode::RapidPvst).with_bridge_priority(32_768));

    let mut uplink = NeutralInterface::new("Port-Channel1");
    uplink.l2_mut().mode = Some(SwitchportMode::Trunk);
    model.interfaces.insert("Port-Channel1".to_string(), uplink);

    for port_num in 1..=2_u8 {
        let name = format!("GigabitEthernet0/{port_num}");
        let mut access = NeutralInterface::new(&name);
        access.l2_mut().mode = Some(SwitchportMode::Access);
        access.l2_mut().access_vlan = Some(10);
        model.interfaces.insert(name, access);
    }

    NeutralDeviceConfig::from_model(model)
}

#[test]
fn five_isomorphic_sites_collapse_into_single_canonical_cohort() {
    let mut snapshot = NetworkSnapshot::new();
    for idx in 1..=5_u8 {
        let asn = 65100 + u32::from(idx);
        snapshot = snapshot
            .with_device(
                format!("site{idx:02}-rtr1"),
                build_standard_branch_router(idx, asn),
            )
            .with_device(
                format!("site{idx:02}-sw1"),
                build_standard_branch_switch(idx),
            );
    }

    let report = SiteSymmetryQuestion::new().execute(&snapshot);

    assert_eq!(report.total_devices, 10);
    assert_eq!(report.total_sites, 5);
    assert_eq!(report.cohorts.len(), 1);
    assert_eq!(report.canonical_cohort_count(), 1);
    assert!(report.snowflakes.is_empty());
    assert!((report.compression_ratio - 5.0).abs() < f64::EPSILON);

    let cohort = &report.cohorts[0];
    assert_eq!(cohort.cohort_id, "cohort-1");
    assert_eq!(cohort.canonical_site, "site01");
    assert_eq!(cohort.device_count_per_site, 2);
    assert!(!cohort.is_snowflake);
    assert_eq!(
        cohort.members,
        vec!["site01", "site02", "site03", "site04", "site05"]
    );
    assert!((jaccard_similarity(&cohort.features, &cohort.features) - 1.0).abs() < f64::EPSILON);
}

#[test]
fn drifted_snowflake_site_flagged_with_exact_delta_and_nearest_cohort() {
    let mut snapshot = NetworkSnapshot::new();
    for idx in 1..=5_u8 {
        let asn = 65100 + u32::from(idx);
        snapshot = snapshot.with_device(
            format!("site{idx:02}-rtr1"),
            build_standard_branch_router(idx, asn),
        );
    }

    // Site 06 drifts: drops VRF GUEST, adds extra ACL TEMP-BYPASS, and swaps BGP export policy.
    let mut drifted = build_standard_branch_router(6, 65106);
    drifted.neutral.vrfs.remove("GUEST");
    drifted.neutral.security_mut().ipv4_acls.insert(
        "TEMP-BYPASS".to_string(),
        IpAccessList {
            name: "TEMP-BYPASS".to_string(),
            lines: Vec::new(),
        },
    );
    if let Some(bgp) = drifted.neutral.routing.bgp_processes.first_mut()
        && let Some(pg) = bgp.peer_groups.get_mut("HUB-WAN")
    {
        pg.export_policy = Some("RM-CUSTOM-OUT".to_string());
    }
    snapshot = snapshot.with_device("site06-rtr1", drifted);

    let report = SiteSymmetryQuestion::new().execute(&snapshot);

    assert_eq!(report.total_sites, 6);
    assert_eq!(report.cohorts.len(), 2);
    assert_eq!(report.canonical_cohort_count(), 1);
    assert_eq!(report.snowflakes.len(), 1);

    let sf = &report.snowflakes[0];
    assert_eq!(sf.site, "site06");
    assert_eq!(sf.cohort_id, "cohort-2");
    assert_eq!(sf.nearest_cohort, "cohort-1");
    assert_eq!(sf.nearest_canonical_site, "site01");
    assert!(sf.similarity > 0.5 && sf.similarity < 1.0);

    assert!(
        sf.missing_features.contains(&"vrf:GUEST".to_string()),
        "expected missing vrf:GUEST, got {:?}",
        sf.missing_features
    );
    assert!(
        sf.missing_features
            .contains(&"bgp.peer_group_export:default:HUB-WAN:RM-HUB-OUT".to_string()),
        "expected missing RM-HUB-OUT export policy, got {:?}",
        sf.missing_features
    );
    assert!(
        sf.extra_features
            .contains(&"acl.ipv4:TEMP-BYPASS".to_string()),
        "expected extra acl.ipv4:TEMP-BYPASS, got {:?}",
        sf.extra_features
    );
    assert!(
        sf.extra_features
            .contains(&"bgp.peer_group_export:default:HUB-WAN:RM-CUSTOM-OUT".to_string()),
        "expected extra RM-CUSTOM-OUT export policy, got {:?}",
        sf.extra_features
    );
}

#[test]
fn explicit_site_map_vs_automatic_prefix_and_deterministic_answer_table() {
    let mut snapshot = NetworkSnapshot::new();
    // Devices with non-standard hostnames that require explicit site_map grouping.
    snapshot = snapshot
        .with_device("nyc_core_a", build_standard_branch_router(1, 65201))
        .with_device("nyc_acc_a", build_standard_branch_switch(1))
        .with_device("sfo_core_b", build_standard_branch_router(2, 65202))
        .with_device("sfo_acc_b", build_standard_branch_switch(2))
        .with_device("lon_core_c", build_standard_branch_router(3, 65203))
        .with_device("lon_acc_c", build_standard_branch_switch(3));

    // Add a drifted 4th site with an extra static route.
    let mut chi_rtr = build_standard_branch_router(4, 65204);
    chi_rtr.neutral.routing.static_routes.push(StaticRoute {
        vrf: "CORP".to_string(),
        prefix: "10.99.0.0/16".parse::<IpPrefix>().expect("prefix"),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    snapshot = snapshot
        .with_device("chi_core_d", chi_rtr)
        .with_device("chi_acc_d", build_standard_branch_switch(4));

    // 1. Explicit site_map grouping
    let site_map = BTreeMap::from([
        ("nyc_core_a".to_string(), "campus-nyc".to_string()),
        ("nyc_acc_a".to_string(), "campus-nyc".to_string()),
        ("sfo_core_b".to_string(), "campus-sfo".to_string()),
        ("sfo_acc_b".to_string(), "campus-sfo".to_string()),
        ("lon_core_c".to_string(), "campus-lon".to_string()),
        ("lon_acc_c".to_string(), "campus-lon".to_string()),
        ("chi_core_d".to_string(), "campus-chi".to_string()),
        ("chi_acc_d".to_string(), "campus-chi".to_string()),
    ]);
    let explicit_q = SiteSymmetryQuestion::new().with_site_map(site_map);
    let explicit_report = explicit_q.execute(&snapshot);
    assert_eq!(explicit_report.total_sites, 4);
    assert_eq!(explicit_report.cohorts.len(), 2);
    assert_eq!(explicit_report.snowflakes.len(), 1);
    assert_eq!(explicit_report.snowflakes[0].site, "campus-chi");

    // 2. Automatic underscore delimiter grouping yields the same symmetry structure
    let auto_q = SiteSymmetryQuestion::new().with_site_delimiter("_");
    let auto_report = auto_q.execute(&snapshot);
    assert_eq!(auto_report.total_sites, 4);
    assert_eq!(auto_report.cohorts.len(), 2);
    assert_eq!(auto_report.snowflakes.len(), 1);
    assert_eq!(auto_report.snowflakes[0].site, "chi");
    assert_eq!(
        explicit_report.cohorts[0].fingerprint,
        auto_report.cohorts[0].fingerprint
    );

    // 3. Deterministic AnswerTable output
    let table_1 = auto_q.execute_table(&snapshot);
    let table_2 = auto_q.execute_table(&snapshot);
    assert_eq!(table_1, table_2);
    assert_eq!(table_1.len(), 4);

    let chi_row = table_1
        .rows()
        .iter()
        .find(|r| r.get("site").and_then(AnswerValue::as_str) == Some("chi"))
        .expect("chi row present");
    assert_eq!(
        chi_row.get("is_snowflake").and_then(AnswerValue::as_bool),
        Some(true)
    );
    assert_eq!(
        chi_row.get("nearest_cohort").and_then(AnswerValue::as_str),
        Some("cohort-1")
    );
    let extra = chi_row
        .get("extra_features")
        .and_then(AnswerValue::as_list)
        .expect("extra_features list");
    assert!(
        extra
            .iter()
            .filter_map(AnswerValue::as_str)
            .any(|s| s == "static_route.vrf:CORP"),
        "expected static_route.vrf:CORP in extra_features, got {extra:?}"
    );
}
