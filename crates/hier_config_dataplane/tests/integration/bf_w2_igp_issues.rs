//! Wave 2 IGP regression tests covering Batfish issues:
//! `#8567`, `#8313`, `#6071`, `#6070`, `#7280`, `#936`, `#9736`, `#4090`, `#2070`, `#1946`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::Platform;
use hier_config_dataplane::eigrp_rip::{
    EigrpAdjacency, EigrpExternalRouteMatchRule, EigrpMetricMatch, EigrpRouteEntry,
    EigrpSourceProtocol, RipTables, compute_eigrp_adjacencies,
    compute_next_rip_tables_with_default_metric, eigrp_composite_metric,
    eigrp_composite_metric_full, eigrp_k_values_compatible, eigrp_wide_composite_metric,
    rip_matching_interfaces, rip_redistribution_seed_hops,
};
use hier_config_dataplane::ospf_advanced::{
    BfdCompatibilityError, BfdProfile, BfdProtocolBinding, BfdTimers,
    OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT, OspfMaxMetricOptions, effective_ospf_max_metric_hop_cost,
    negotiate_bfd_session, resolve_bfd_timers,
};
use hier_config_dataplane::{Dataplane, OSPF_MAX_METRIC_COST, RouteProtocol};
use hier_config_ir::{
    BgpProcess, DEFAULT_VRF, EigrpInterfaceConfig, EigrpKValues, EigrpRedistributeEntry,
    EigrpSeedMetric, NeutralConfig, OspfAdvancedConfig, RenderMode, RipProcess, RoutePolicyAction,
    RoutePolicyStatement, StaticRouteNextHop, TunnelConfig,
};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    dataplane_from_devices, dataplane_from_models, from_model, insert_policy, insert_prefix_list,
    ip_pfx, make_bgp_neighbor, make_eigrp, make_iface, make_ospf, model_with_ifaces, parse_device,
    pl_entry, static_route, v4_addr, v4_pfx as v4,
};

fn snapshot_from_models<'a>(
    devs: impl IntoIterator<Item = (&'a str, NeutralConfig)>,
) -> NetworkSnapshot {
    devs.into_iter().fold(NetworkSnapshot::new(), |s, (n, c)| {
        s.with_device(n, from_model(c))
    })
}

// ===========================================================================
// #8567: EIGRP inter-AS redistribution (connected + learned routes + policy)
// ===========================================================================

#[test]
fn bf_8567_eigrp_inter_as_redistribution_advertises_connected_and_learned_routes() {
    let mut r1 = model_with_ifaces(
        "r1",
        &[("Loopback0", "10.1.0.1/24"), ("Gig0/0", "192.0.2.1/30")],
    );
    r1.routing
        .eigrp_processes
        .push(make_eigrp(10, &["10.1.0.0/24", "192.0.2.0/30"]));

    let mut r2 = model_with_ifaces(
        "r2",
        &[
            ("Gig0/0", "192.0.2.2/30"),
            ("Gig0/1", "198.51.100.1/30"),
            ("Loopback10", "10.2.10.1/24"),
            ("Loopback99", "10.2.99.1/24"),
        ],
    );
    r2.routing.eigrp_processes.push(make_eigrp(
        10,
        &["192.0.2.0/30", "10.2.10.0/24", "10.2.99.0/24"],
    ));
    insert_prefix_list(
        &mut r2,
        "ALLOW_AS10",
        vec![
            pl_entry(10, "10.1.0.0/24", None),
            pl_entry(20, "10.2.10.0/24", None),
        ],
    );
    insert_policy(
        &mut r2,
        "AS10_TO_AS20",
        vec![RoutePolicyStatement {
            sequence: Some(10),
            match_prefix_lists: vec!["ALLOW_AS10".into()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );

    let mut e20_r2 = make_eigrp(20, &["198.51.100.0/30"]);
    e20_r2.add_redistribute_eigrp(
        10,
        EigrpRedistributeEntry {
            metric: Some(EigrpSeedMetric {
                bandwidth_kbps: 100_000,
                delay_tens_usec: 100,
                reliability: 255,
                load: 1,
                mtu: 1500,
            }),
            route_map: Some("AS10_TO_AS20".into()),
        },
    );
    r2.routing.eigrp_processes.push(e20_r2);

    let mut r3 = model_with_ifaces("r3", &[("Gig0/0", "198.51.100.2/30")]);
    r3.routing
        .eigrp_processes
        .push(make_eigrp(20, &["198.51.100.0/30"]));

    let dp = dataplane_from_models([("r1", r1), ("r2", r2), ("r3", r3)]);
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    for pfx in ["10.1.0.0/24", "10.2.10.0/24"] {
        assert_eq!(
            r3_rib.routes()[&ip_pfx(pfx)][0].protocol,
            RouteProtocol::EigrpExternal
        );
    }
    assert!(
        !r3_rib.routes().contains_key(&ip_pfx("10.2.99.0/24")),
        "route-map denied prefix must not be redistributed into AS 20"
    );
}

// ===========================================================================
// #8313: Bidirectional EIGRP-to-BGP and iBGP-to-EIGRP redistribution
// ===========================================================================

#[test]
fn bf_8313_bidirectional_eigrp_to_bgp_and_ibgp_to_eigrp_redistribution() {
    let build_dp = |redistribute_internal: bool| {
        let mut r1 = model_with_ifaces(
            "r1",
            &[("Loopback0", "10.10.0.1/24"), ("Gig0/0", "192.0.2.1/30")],
        );
        r1.routing
            .eigrp_processes
            .push(make_eigrp(100, &["10.10.0.0/24", "192.0.2.0/30"]));

        let mut r2 = model_with_ifaces(
            "r2",
            &[("Gig0/0", "192.0.2.2/30"), ("Gig0/1", "198.51.100.1/30")],
        );
        let mut e_r2 = make_eigrp(100, &["192.0.2.0/30"]);
        e_r2.redistribute_bgp = true;
        e_r2.default_metric = Some(EigrpSeedMetric {
            bandwidth_kbps: 50_000,
            delay_tens_usec: 50,
            reliability: 255,
            load: 1,
            mtu: 1500,
        });
        r2.routing.eigrp_processes.push(e_r2);
        let mut b_r2 = BgpProcess::new(65000);
        b_r2.router_id = Some(v4_addr("198.51.100.1"));
        b_r2.redistribute_eigrp = true;
        b_r2.redistribute_internal = redistribute_internal;
        let peer_r3 = IpAddr::V4(v4_addr("198.51.100.2"));
        b_r2.neighbors
            .insert(peer_r3, make_bgp_neighbor(peer_r3, 65000));
        r2.routing.bgp_processes.push(b_r2);

        let mut r3 = model_with_ifaces(
            "r3",
            &[("Loopback0", "10.30.0.1/24"), ("Gig0/0", "198.51.100.2/30")],
        );
        let mut b_r3 = BgpProcess::new(65000);
        b_r3.router_id = Some(v4_addr("198.51.100.2"));
        b_r3.networks.push(ip_pfx("10.30.0.0/24"));
        let peer_r2 = IpAddr::V4(v4_addr("198.51.100.1"));
        b_r3.neighbors
            .insert(peer_r2, make_bgp_neighbor(peer_r2, 65000));
        r3.routing.bgp_processes.push(b_r3);

        dataplane_from_models([("r1", r1), ("r2", r2), ("r3", r3)])
    };

    let dp_enabled = build_dp(true);
    let r3_from_eigrp =
        &dp_enabled.vrf_rib("r3", DEFAULT_VRF).expect("r3").routes()[&ip_pfx("10.10.0.0/24")];
    assert_eq!(r3_from_eigrp[0].protocol, RouteProtocol::Ibgp);

    let r1_from_ibgp =
        &dp_enabled.vrf_rib("r1", DEFAULT_VRF).expect("r1").routes()[&ip_pfx("10.30.0.0/24")];
    assert_eq!(r1_from_ibgp[0].protocol, RouteProtocol::EigrpExternal);
    assert_eq!(
        r1_from_ibgp[0].metric,
        eigrp_composite_metric(50_000, 60, EigrpKValues::default())
    );

    let dp_disabled = build_dp(false);
    assert!(
        dp_disabled
            .vrf_rib("r3", DEFAULT_VRF)
            .expect("r3")
            .routes()
            .contains_key(&ip_pfx("10.10.0.0/24"))
    );
    assert!(
        !dp_disabled
            .vrf_rib("r1", DEFAULT_VRF)
            .expect("r1")
            .routes()
            .contains_key(&ip_pfx("10.30.0.0/24"))
    );
}

// ===========================================================================
// #6070 & #6071: OSPF max-metric router-lsa (stub vs transit, summary-lsa, multi-router)
// ===========================================================================

#[test]
fn bf_6070_and_6071_ospf_max_metric_stub_vs_transit_and_multi_router_selection() {
    let plain = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: false,
        summary_lsa_cost: None,
        external_lsa_cost: None,
    };
    assert_eq!(
        effective_ospf_max_metric_hop_cost(plain, true, false, false, 10),
        10
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(plain, false, false, false, 10),
        OSPF_MAX_METRIC_COST
    );

    let with_summary = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: true,
        summary_lsa_cost: Some(OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT),
        external_lsa_cost: Some(100_000),
    };
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_summary, true, false, false, 10),
        OSPF_MAX_METRIC_COST
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_summary, false, true, false, 10),
        OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_summary, false, false, true, 10),
        100_000
    );

    let mk_ospf_router = |name: &str, rid: &str, links: &[(&str, &str)], max_metric: bool| {
        let mut dev = model_with_ifaces(name, links);
        let nets: Vec<_> = links.iter().map(|&(_, cidr)| (cidr, 0)).collect();
        let mut ospf = make_ospf(v4_addr(rid), &[0], &nets);
        if max_metric {
            ospf.advanced = Some(Box::new(OspfAdvancedConfig {
                max_metric_router_lsa: true,
                ..OspfAdvancedConfig::default()
            }));
        }
        dev.routing.ospf_processes.push(ospf);
        dev
    };

    let dp = dataplane_from_models([
        (
            "r1",
            mk_ospf_router("r1", "10.1.1.1", &[("Gig0/0", "192.0.2.1/30")], false),
        ),
        (
            "r2",
            mk_ospf_router(
                "r2",
                "10.2.2.2",
                &[
                    ("Loopback0", "10.2.2.2/32"),
                    ("Gig0/0", "192.0.2.2/30"),
                    ("Gig0/1", "192.0.2.5/30"),
                ],
                true,
            ),
        ),
        (
            "r3",
            mk_ospf_router(
                "r3",
                "10.3.3.3",
                &[("Gig0/0", "192.0.2.6/30"), ("Gig0/1", "192.0.2.9/30")],
                true,
            ),
        ),
        (
            "r4",
            mk_ospf_router(
                "r4",
                "10.4.4.4",
                &[("Loopback0", "10.4.4.4/32"), ("Gig0/0", "192.0.2.10/30")],
                false,
            ),
        ),
    ]);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert!(r1_rib.routes()[&ip_pfx("10.2.2.2/32")][0].metric < OSPF_MAX_METRIC_COST);
    assert!(r1_rib.routes()[&ip_pfx("10.4.4.4/32")][0].metric >= OSPF_MAX_METRIC_COST * 2);
}

// ===========================================================================
// #7280 & #936: RIP network matching & RIP default-metric redistribution
// ===========================================================================

#[test]
fn bf_7280_and_936_rip_network_matching_and_default_metric_redistribution() {
    let mut r1 = model_with_ifaces(
        "r1",
        &[("Loopback0", "10.9.9.1/32"), ("Gig0/1", "203.0.113.1/24")],
    );
    r1.interfaces.insert(
        "Gig0/0".into(),
        make_iface("Gig0/0", &["10.1.12.1/30", "172.16.5.1/24"]),
    );
    r1.routing.static_routes.push(static_route(
        DEFAULT_VRF,
        "198.51.100.0/24",
        StaticRouteNextHop::Discard,
    ));

    let mut rip1 = RipProcess::new();
    rip1.networks.push(v4("10.0.0.0/8"));
    rip1.passive_interfaces.insert("Loopback0".into());
    rip1.redistribute_static = true;
    r1.routing.rip_processes.push(rip1.clone());
    assert_eq!(
        rip_matching_interfaces(&r1, &rip1),
        vec!["Gig0/0", "Loopback0"]
    );

    let mut r2 = model_with_ifaces("r2", &[("Gig0/0", "10.1.12.2/30")]);
    let mut rip2 = RipProcess::new();
    rip2.networks.push(v4("10.1.12.0/24"));
    r2.routing.rip_processes.push(rip2);

    let snap = snapshot_from_models([("r1", r1), ("r2", r2)]);
    let topo = snap.synthesize();
    let dp = Dataplane::from_snapshot(&snap);
    let mut ribs = BTreeMap::new();
    for dev in ["r1", "r2"] {
        let mut by_vrf = BTreeMap::new();
        if let Some(vrf_rib) = dp.vrf_rib(dev, DEFAULT_VRF) {
            by_vrf.insert(DEFAULT_VRF.to_string(), vrf_rib.clone());
        }
        ribs.insert(dev.to_string(), by_vrf);
    }

    for (input, expected) in [
        (None, Some(0)),
        (Some(1), Some(0)),
        (Some(5), Some(4)),
        (Some(15), Some(14)),
        (Some(16), None),
        (Some(0), None),
    ] {
        assert_eq!(rip_redistribution_seed_hops(input), expected);
    }

    let default_metrics = BTreeMap::from([(("r1".to_string(), DEFAULT_VRF.to_string()), 5u32)]);
    let mut tables = RipTables::new();
    for _ in 0..3 {
        tables = compute_next_rip_tables_with_default_metric(
            &snap,
            &topo,
            &ribs,
            &tables,
            Some(&default_metrics),
        );
    }

    let r2_rip = &tables[&("r2".to_string(), DEFAULT_VRF.to_string())];
    assert_eq!(r2_rip[&ip_pfx("10.9.9.1/32")][0].hops, 1);
    assert_eq!(r2_rip[&ip_pfx("198.51.100.0/24")][0].hops, 5);
}

// ===========================================================================
// #9736: Vendor-independent BFD timer/profile compatibility helper
// ===========================================================================

#[test]
fn bf_9736_bfd_profile_resolution_and_rfc5880_negotiation() {
    let profile = BfdProfile {
        name: "FAST_IGP".into(),
        timers: BfdTimers::new(100, 150, 3, true),
        authentication_key: Some("secret-key".into()),
    };
    assert_eq!(resolve_bfd_timers(None, Some(&profile)), profile.timers);
    let iface_override = BfdTimers::from_minimum_interval(250, None);
    assert_eq!(iface_override.detect_multiplier, 3);
    assert_eq!(
        resolve_bfd_timers(Some(iface_override), Some(&profile)),
        iface_override
    );

    let negotiated = negotiate_bfd_session(
        profile.timers,
        BfdProtocolBinding::Ospf,
        profile.authentication_key.as_deref(),
        BfdTimers::new(200, 50, 5, true),
        BfdProtocolBinding::Ospf,
        Some("secret-key"),
    )
    .expect("compatible BFD peers must negotiate");
    assert_eq!(
        (
            negotiated.tx_local_to_remote_ms,
            negotiated.tx_remote_to_local_ms,
            negotiated.local_detect_time_ms,
            negotiated.remote_detect_time_ms,
            negotiated.echo_enabled,
        ),
        (100, 200, 600, 500, true)
    );

    for (lt, lp, lk, rt, rp, rk, err) in [
        (
            BfdTimers::new(0, 50, 3, false),
            BfdProtocolBinding::Ospf,
            None,
            BfdTimers::default(),
            BfdProtocolBinding::Ospf,
            None,
            BfdCompatibilityError::InvalidLocalTimers,
        ),
        (
            BfdTimers::default(),
            BfdProtocolBinding::Ospf,
            None,
            BfdTimers::default(),
            BfdProtocolBinding::Eigrp,
            None,
            BfdCompatibilityError::ProtocolBindingMismatch,
        ),
        (
            BfdTimers::default(),
            BfdProtocolBinding::Isis,
            Some("k1"),
            BfdTimers::default(),
            BfdProtocolBinding::Isis,
            Some("k2"),
            BfdCompatibilityError::AuthenticationMismatch,
        ),
    ] {
        assert_eq!(negotiate_bfd_session(lt, lp, lk, rt, rp, rk), Err(err));
    }
}

// ===========================================================================
// #4090: EIGRP neighbor adjacency over GRE/IPsec tunnel interfaces
// ===========================================================================

#[test]
fn bf_4090_eigrp_adjacency_and_routes_over_gre_ipsec_tunnel() {
    let mk_tun = |cidr: &str, src: &str, dst: &str| {
        let mut tun = make_iface("Tunnel0", &[cidr]);
        tun.tunnel = Some(Box::new(TunnelConfig {
            source_ip: Some(IpAddr::V4(v4_addr(src))),
            destination_ip: Some(IpAddr::V4(v4_addr(dst))),
            tunnel_key: Some(42),
            ipsec_profile: Some("IPSEC_PROF".into()),
            pre_shared_key: None,
        }));
        tun
    };

    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("Gig0/0", "198.51.100.1/30"),
            ("Loopback0", "10.100.1.1/24"),
        ],
    );
    let mut tun1 = mk_tun("172.16.0.1/30", "198.51.100.1", "198.51.100.2");
    tun1.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
        asn: Some(50),
        ..EigrpInterfaceConfig::default()
    });
    r1.interfaces.insert("Tunnel0".into(), tun1);
    r1.routing
        .eigrp_processes
        .push(make_eigrp(50, &["10.100.1.0/24"]));

    let mut r2 = model_with_ifaces(
        "r2",
        &[
            ("Gig0/0", "198.51.100.2/30"),
            ("Loopback0", "10.200.2.1/24"),
        ],
    );
    r2.interfaces.insert(
        "Tunnel0".into(),
        mk_tun("172.16.0.2/30", "198.51.100.2", "198.51.100.1"),
    );
    r2.routing
        .eigrp_processes
        .push(make_eigrp(50, &["172.16.0.0/30", "10.200.2.0/24"]));

    let snap = snapshot_from_models([("r1", r1), ("r2", r2)]);
    let topo = snap.synthesize();
    let adjs: Vec<EigrpAdjacency> = compute_eigrp_adjacencies(&snap, &topo);
    assert!(
        adjs.iter()
            .any(|a| a.node == "r1" && a.interface == "Tunnel0" && a.remote_node == "r2")
    );

    let dp = Dataplane::from_snapshot(&snap);
    let learned = &dp.vrf_rib("r2", DEFAULT_VRF).expect("r2").routes()[&ip_pfx("10.100.1.0/24")];
    assert_eq!(learned[0].protocol, RouteProtocol::EigrpInternal);
}

// ===========================================================================
// #2070: EIGRP route-map match metric [external] <val> [+- dev] & source-protocol
// ===========================================================================

#[test]
fn bf_2070_eigrp_metric_deviation_and_source_protocol_matching() {
    let ext_route = EigrpRouteEntry {
        prefix: ip_pfx("10.50.0.0/24"),
        is_external: true,
        admin_distance: 170,
        min_bw_kbps: 100_000,
        total_delay_tens_usec: 100,
        metric: 51_200,
        egress_iface: Some("Gig0/0".into()),
        next_hop_ip: Some(IpAddr::V4(v4_addr("192.0.2.2"))),
        advertiser_node: Some("r2".into()),
    };
    let int_route = EigrpRouteEntry {
        is_external: false,
        admin_distance: 90,
        ..ext_route.clone()
    };

    let rule = EigrpExternalRouteMatchRule {
        metric_match: Some(EigrpMetricMatch::with_deviation(50_000, 1_500, true)),
        source_protocols: BTreeSet::from([EigrpSourceProtocol::Bgp, EigrpSourceProtocol::Static]),
    };

    assert!(rule.matches_route(&ext_route, EigrpSourceProtocol::Bgp));
    assert!(!rule.matches_route(&ext_route, EigrpSourceProtocol::Ospf));
    assert!(!rule.matches_route(&int_route, EigrpSourceProtocol::Bgp));

    let exact = EigrpMetricMatch::exact(51_200, false);
    assert!(exact.matches(51_200, false));
    assert!(!exact.matches(51_201, false));
    let low_dev = EigrpMetricMatch::with_deviation(10, 50, false);
    assert!(low_dev.matches(0, false));
    assert!(low_dev.matches(60, false));
    assert!(!low_dev.matches(61, false));
}

// ===========================================================================
// #1946: EIGRP metric weights K1–K6 composite metric & K-value mismatch
// ===========================================================================

#[test]
fn bf_1946_eigrp_k1_to_k6_composite_metric_and_neighbor_mismatch() {
    assert_eq!(
        eigrp_composite_metric(100_000, 100, EigrpKValues::default()),
        51_200
    );
    assert_eq!(
        eigrp_composite_metric_full(100_000, 100, 128, 200, EigrpKValues::new(1, 1, 1, 1, 255)),
        64_768
    );

    let wide_no_k6 =
        eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, EigrpKValues::default(), 0);
    let wide_with_k6 =
        eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, EigrpKValues::default(), 2);
    assert_eq!(wide_with_k6 - wide_no_k6, 1_000);

    assert!(eigrp_k_values_compatible(
        EigrpKValues::default(),
        0,
        EigrpKValues::default(),
        0
    ));
    assert!(!eigrp_k_values_compatible(
        EigrpKValues::default(),
        0,
        EigrpKValues::default(),
        1
    ));

    let mut r1 = model_with_ifaces("r1", &[("Gig0/0", "192.0.2.1/30")]);
    let mut e1 = make_eigrp(100, &["192.0.2.0/30"]);
    e1.k_values = EigrpKValues::new(1, 1, 1, 0, 0);
    r1.routing.eigrp_processes.push(e1);

    let mut r2 = model_with_ifaces("r2", &[("Gig0/0", "192.0.2.2/30")]);
    r2.routing
        .eigrp_processes
        .push(make_eigrp(100, &["192.0.2.0/30"]));

    let snap = snapshot_from_models([("r1", r1), ("r2", r2)]);
    assert_eq!(
        compute_eigrp_adjacencies(&snap, &snap.synthesize()),
        Vec::new()
    );
}

#[test]
fn bf_936_8315_8312_6336_6337_6070_6071_cli_to_dataplane_e2e_fixes() {
    let rip_r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.1.12.1 255.255.255.252
ip route 198.51.100.0 255.255.255.0 Null0
router rip
 version 2
 network 10.0.0.0
 redistribute static
 default-metric 5
";
    let rip_r2 = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.1.12.2 255.255.255.252
router rip
 version 2
 network 10.0.0.0
";
    let r1_dev = parse_device(Platform::CiscoIos, rip_r1);
    assert_eq!(
        r1_dev.neutral.routing.rip_processes[0].default_metric,
        Some(5)
    );
    let r1_rt = render_tree(&r1_dev, Platform::CiscoIos, RenderMode::Strict).expect("render");
    assert_eq!(
        lower_tree(&r1_rt.tree)
            .expect("relower")
            .neutral
            .routing
            .rip_processes,
        r1_dev.neutral.routing.rip_processes
    );
    let rip_dp = dataplane_from_devices([
        ("r1", r1_dev),
        ("r2", parse_device(Platform::CiscoIos, rip_r2)),
    ]);
    let rip_static = rip_dp
        .vrf_rib("r2", DEFAULT_VRF)
        .expect("r2")
        .routes_for_prefix(ip_pfx("198.51.100.0/24"))
        .expect("rip");
    assert_eq!(
        (rip_static[0].protocol, rip_static[0].metric),
        (RouteProtocol::Rip, 5)
    );

    let eigrp_r1 = "\
hostname e1
interface Loopback0
 ip address 10.50.1.1 255.255.255.0
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
router eigrp 100
 network 10.50.1.0 0.0.0.255
 network 192.0.2.0 0.0.0.3
 auto-summary
 metric weights 0 1 0 1 0 0 2
 metric rib-scale 128
";
    let eigrp_r2 = "\
hostname e2
interface GigabitEthernet0/0
 ip address 192.0.2.2 255.255.255.252
router eigrp 100
 network 192.0.2.0 0.0.0.3
 metric weights 0 1 0 1 0 0 2
 metric rib-scale 128
";
    let e1_dev = parse_device(Platform::CiscoIos, eigrp_r1);
    let e2_dev = parse_device(Platform::CiscoIos, eigrp_r2);
    assert_eq!(
        e1_dev.neutral.routing.eigrp_processes[0].rib_scale,
        Some(128)
    );
    assert!(e1_dev.neutral.routing.eigrp_processes[0].auto_summary);
    assert_eq!(e1_dev.neutral.routing.eigrp_processes[0].k_values.k6, 2);
    let eigrp_dp = dataplane_from_devices([("e1", e1_dev), ("e2", e2_dev)]);
    let classful = eigrp_dp
        .vrf_rib("e2", DEFAULT_VRF)
        .expect("e2")
        .routes_for_prefix(ip_pfx("10.0.0.0/8"))
        .expect("classful");
    assert_eq!(
        classful[0].metric,
        eigrp_composite_metric(1_000_000, 20, EigrpKValues::default()) / 128
    );

    let ospf_cfg = "\
hostname o1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip ospf network non-broadcast
 ip ospf priority 0
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
router ospf 1
 network 10.0.12.0 0.0.0.3 area 0
 default-metric 55
 redistribute connected
 max-metric router-lsa include-stub summary-lsa 16711680
";
    let o1_dev = parse_device(Platform::CiscoIos, ospf_cfg);
    let adv = o1_dev
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("ospf advanced");
    assert_eq!(adv.default_metric, Some(55));
    assert_eq!(adv.ospf_priority.get("GigabitEthernet0/0"), Some(&0));
    assert!(
        adv.ospf_non_broadcast_interfaces
            .contains("GigabitEthernet0/0")
    );
    assert!(adv.max_metric_router_lsa);
    assert!(adv.max_metric_include_stub);
    assert_eq!(adv.max_metric_summary_lsa, Some(16_711_680));
    let o1_rt = render_tree(&o1_dev, Platform::CiscoIos, RenderMode::Strict).expect("render");
    assert_eq!(
        lower_tree(&o1_rt.tree)
            .expect("relower")
            .neutral
            .ospf_advanced_for(DEFAULT_VRF, "1"),
        o1_dev.neutral.ospf_advanced_for(DEFAULT_VRF, "1")
    );
}
