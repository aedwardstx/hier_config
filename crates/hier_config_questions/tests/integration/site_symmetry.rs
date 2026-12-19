//! Integration tests for [`SiteSymmetryQuestion`], cohort clustering,
//! automated snowflake detection, site grouping, and deterministic
//! [`AnswerTable`] output.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::common::{
    add_v4, ipv4_line, nat_rule, row_bool, row_list, row_str, static_route_ip, v4_str,
};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpPeerGroup, BgpProcess, DEFAULT_VRF, FhrpProtocol,
    FirstHopRedundancyGroup, IpAccessList, IpPrefix, IpProtocol, NatDirection, NatKind, NatRule,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf, OspfArea, OspfNetwork,
    OspfProcess, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, SecurityZone, StaticRoute,
    StaticRouteNextHop, StpConfig, StpMode, SwitchportMode, VxlanVniConfig, ZonePolicyRule,
};
use hier_config_questions::{AnswerValue, SiteSymmetryQuestion, jaccard_similarity};
use hier_config_topology::NetworkSnapshot;

fn build_standard_branch_router(site_idx: u8, asn: u32) -> NeutralDeviceConfig {
    let mut model = NeutralConfig::new();
    model.system.hostname = Some(format!("site{site_idx:02}-rtr1"));

    for (vrf, desc, rd_s) in [
        ("CORP", format!("Branch {site_idx} Corporate"), 100),
        ("GUEST", format!("Branch {site_idx} Guest"), 200),
    ] {
        model.vrfs.insert(
            vrf.to_string(),
            NeutralVrf {
                name: vrf.to_string(),
                description: Some(desc),
                route_distinguisher: Some(format!("{asn}:{rd_s}")),
                ..NeutralVrf::default()
            },
        );
    }

    add_v4(&mut model, "Loopback0", &format!("10.255.{site_idx}.1/32"));
    add_v4(
        &mut model,
        "GigabitEthernet0/0",
        &format!("198.51.100.{}/30", u16::from(site_idx) * 4 + 1),
    );
    let wan = model.interfaces.get_mut("GigabitEthernet0/0").unwrap();
    wan.l2_mut().mode = Some(SwitchportMode::Routed);
    wan.security_mut().ingress_ipv4_acl = Some("WAN-INGRESS".to_string());

    let mut po1 = NeutralInterface::new("Port-Channel1");
    po1.l2_mut().mode = Some(SwitchportMode::Trunk);
    model.interfaces.insert("Port-Channel1".to_string(), po1);

    add_v4(&mut model, "Vlan10", &format!("10.{site_idx}.10.1/24"));
    let svi10 = model.interfaces.get_mut("Vlan10").unwrap();
    svi10.l3_mut().vrf = Some("CORP".to_string());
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
        prefix: v4_str(&format!("10.{site_idx}.0.0/16")),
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

    model.routing.static_routes.push(static_route_ip(
        DEFAULT_VRF,
        "0.0.0.0/0",
        &peer_ip.to_string(),
    ));

    model.security_mut().ipv4_acls.insert(
        "WAN-INGRESS".into(),
        IpAccessList {
            name: "WAN-INGRESS".into(),
            lines: vec![
                AclLine {
                    sequence: Some(10),
                    dst_prefix: Some(v4_str(&format!("10.{site_idx}.0.0/16"))),
                    ..ipv4_line(AclAction::Permit, IpProtocol::Tcp)
                },
                AclLine {
                    sequence: Some(20),
                    log: true,
                    ..ipv4_line(AclAction::Deny, IpProtocol::Any)
                },
            ],
        },
    );

    for name in ["RM-HUB-IN", "RM-HUB-OUT"] {
        model.policy_mut().route_policies.insert(
            name.into(),
            RoutePolicy {
                name: name.into(),
                statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
            },
        );
    }

    for zone in ["inside", "outside"] {
        model
            .security_mut()
            .security_zones
            .insert(zone.into(), SecurityZone::new(zone));
    }
    model
        .security_mut()
        .zone_policies
        .push(Arc::new(ZonePolicyRule::new(
            "CORP-TO-INET",
            AclAction::Permit,
        )));

    let pat_src = format!("10.{site_idx}.0.0/16");
    let pat_dst = format!("198.51.100.{}/32", u16::from(site_idx) * 4 + 1);
    model.security_mut().nat_rules.push(NatRule {
        interface: Some("GigabitEthernet0/0".into()),
        overload: true,
        ..nat_rule(
            "PAT-OUT",
            NatDirection::Source,
            NatKind::DynamicPool,
            Some(&pat_src),
            Some(&pat_dst),
        )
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
    let site_map: BTreeMap<String, String> = [
        ("nyc_core_a", "campus-nyc"),
        ("nyc_acc_a", "campus-nyc"),
        ("sfo_core_b", "campus-sfo"),
        ("sfo_acc_b", "campus-sfo"),
        ("lon_core_c", "campus-lon"),
        ("lon_acc_c", "campus-lon"),
        ("chi_core_d", "campus-chi"),
        ("chi_acc_d", "campus-chi"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let explicit_report = SiteSymmetryQuestion::new()
        .with_site_map(site_map)
        .execute(&snapshot);
    let auto_q = SiteSymmetryQuestion::new().with_site_delimiter("_");
    let auto_report = auto_q.execute(&snapshot);
    for (rep, exp_site) in [(&explicit_report, "campus-chi"), (&auto_report, "chi")] {
        assert_eq!(
            (rep.total_sites, rep.cohorts.len(), rep.snowflakes.len()),
            (4, 2, 1)
        );
        assert_eq!(rep.snowflakes[0].site, exp_site);
    }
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
        .find(|r| row_str(r, "site") == Some("chi"))
        .expect("chi row present");
    assert_eq!(row_bool(chi_row, "is_snowflake"), Some(true));
    assert_eq!(row_str(chi_row, "nearest_cohort"), Some("cohort-1"));
    let extra = row_list(chi_row, "extra_features").expect("extra_features list");
    assert!(
        extra
            .iter()
            .filter_map(AnswerValue::as_str)
            .any(|s| s == "static_route.vrf:CORP"),
        "expected static_route.vrf:CORP in extra_features, got {extra:?}"
    );
}
