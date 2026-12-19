//! Wave 2 IGP regression tests covering Batfish issues:
//! - `#8567`: EIGRP inter-AS redistribution (connected/network-statement + learned routes)
//! - `#8313`: Bidirectional EIGRP-to-BGP and iBGP-to-EIGRP redistribution
//! - `#6071`: OSPF `max-metric router-lsa summary-lsa <cost>` & multi-router max-metric selection
//! - `#6070`: Cisco IOS OSPF `max-metric router-lsa` cost inflation on stub vs transit links
//! - `#7280`: RIP `network` statement-to-interface matching & neighbor peering
//! - `#936`: RIP `default-metric` redistribution metric calculation
//! - `#9736`: Vendor-independent BFD timer/profile resolution & RFC 5880 session negotiation
//! - `#4090`: EIGRP neighbor adjacency & route propagation over GRE/IPsec tunnel interfaces
//! - `#2070`: EIGRP route-map `match metric [external] <val> [+- dev]` & source-protocol matching
//! - `#1946`: EIGRP `metric weights` K1–K6 composite metric & K-value mismatch validation

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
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
    AclAction, BgpNeighbor, BgpProcess, DEFAULT_VRF, EigrpInterfaceConfig, EigrpKValues,
    EigrpNetwork, EigrpProcess, EigrpRedistributeEntry, EigrpSeedMetric, IpPrefix, Ipv4Prefix,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfAdvancedConfig, OspfArea,
    OspfNetwork, OspfProcess, PrefixList, PrefixListEntry, RenderMode, ResidualConfig, RipProcess,
    RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
    TunnelConfig,
};
use hier_config_topology::NetworkSnapshot;

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn ip4(s: &str) -> Ipv4Addr {
    s.parse().expect("valid IPv4 addr")
}

fn mk_device(hostname: &str) -> NeutralConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(hostname.to_string());
    cfg
}

fn mk_iface(name: &str, cidr: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(cidr));
    iface
}

fn add_device(snapshot: NetworkSnapshot, cfg: NeutralConfig) -> NetworkSnapshot {
    let name = cfg.system.hostname.clone().expect("hostname");
    snapshot.with_device(
        name,
        NeutralDeviceConfig::new(cfg, ResidualConfig::default()),
    )
}

// ===========================================================================
// #8567: EIGRP inter-AS redistribution (connected + learned routes + policy)
// ===========================================================================

#[test]
fn bf_8567_eigrp_inter_as_redistribution_advertises_connected_and_learned_routes() {
    // Topology: r1 (AS 10) -- r2 (AS 10 & AS 20, redist AS 10 -> AS 20) -- r3 (AS 20)
    // r1 has Loopback0 10.1.0.1/24 (learned by r2 via AS 10).
    // r2 has Loopback10 10.2.10.1/24 (connected/network-statement in AS 10)
    //   and Loopback99 10.2.99.1/24 (denied by route-map).
    // r3 must learn BOTH 10.1.0.0/24 (learned in AS 10) and 10.2.10.0/24 (connected in AS 10)
    // as EigrpExternal routes in AS 20, while 10.2.99.0/24 is filtered by route-map.
    let mut r1 = mk_device("r1");
    r1.interfaces
        .insert("Loopback0".into(), mk_iface("Loopback0", "10.1.0.1/24"));
    r1.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "192.0.2.1/30"));
    let mut e10_r1 = EigrpProcess::new(10);
    e10_r1.networks.push(EigrpNetwork::new(v4("10.1.0.0/24")));
    e10_r1.networks.push(EigrpNetwork::new(v4("192.0.2.0/30")));
    r1.routing.eigrp_processes.push(e10_r1);

    let mut r2 = mk_device("r2");
    r2.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "192.0.2.2/30"));
    r2.interfaces
        .insert("Gig0/1".into(), mk_iface("Gig0/1", "198.51.100.1/30"));
    r2.interfaces
        .insert("Loopback10".into(), mk_iface("Loopback10", "10.2.10.1/24"));
    r2.interfaces
        .insert("Loopback99".into(), mk_iface("Loopback99", "10.2.99.1/24"));

    let mut e10_r2 = EigrpProcess::new(10);
    e10_r2.networks.push(EigrpNetwork::new(v4("192.0.2.0/30")));
    e10_r2.networks.push(EigrpNetwork::new(v4("10.2.10.0/24")));
    e10_r2.networks.push(EigrpNetwork::new(v4("10.2.99.0/24")));
    r2.routing.eigrp_processes.push(e10_r2);

    // Prefix-list & route-map permitting 10.1.0.0/24 and 10.2.10.0/24, denying 10.2.99.0/24.
    let pl = PrefixList {
        name: "ALLOW_AS10".into(),
        entries: vec![
            PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IpPrefix::V4(v4("10.1.0.0/24")),
                min_prefix_len: None,
                max_prefix_len: None,
            },
            PrefixListEntry {
                sequence: Some(20),
                action: AclAction::Permit,
                prefix: IpPrefix::V4(v4("10.2.10.0/24")),
                min_prefix_len: None,
                max_prefix_len: None,
            },
        ],
    };
    r2.policy_mut().prefix_lists.insert("ALLOW_AS10".into(), pl);

    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = Some(10);
    stmt.match_prefix_lists.push("ALLOW_AS10".into());
    let rm = RoutePolicy {
        name: "AS10_TO_AS20".into(),
        statements: vec![stmt],
    };
    r2.policy_mut()
        .route_policies
        .insert("AS10_TO_AS20".into(), rm);

    let mut e20_r2 = EigrpProcess::new(20);
    e20_r2
        .networks
        .push(EigrpNetwork::new(v4("198.51.100.0/30")));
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

    let mut r3 = mk_device("r3");
    r3.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "198.51.100.2/30"));
    let mut e20_r3 = EigrpProcess::new(20);
    e20_r3
        .networks
        .push(EigrpNetwork::new(v4("198.51.100.0/30")));
    r3.routing.eigrp_processes.push(e20_r3);

    let snap = NetworkSnapshot::new();
    let snap = add_device(snap, r1);
    let snap = add_device(snap, r2);
    let snap = add_device(snap, r3);

    let dp = Dataplane::from_snapshot(&snap);
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");

    let learned_r1 = r3_rib
        .routes()
        .get(&IpPrefix::V4(v4("10.1.0.0/24")))
        .expect("r3 must learn AS 10 learned route 10.1.0.0/24");
    assert_eq!(learned_r1[0].protocol, RouteProtocol::EigrpExternal);

    let conn_r2 = r3_rib
        .routes()
        .get(&IpPrefix::V4(v4("10.2.10.0/24")))
        .expect("r3 must learn AS 10 connected/network-statement route 10.2.10.0/24");
    assert_eq!(conn_r2[0].protocol, RouteProtocol::EigrpExternal);

    assert!(
        !r3_rib
            .routes()
            .contains_key(&IpPrefix::V4(v4("10.2.99.0/24"))),
        "route-map denied prefix must not be redistributed into AS 20"
    );
}

// ===========================================================================
// #8313: Bidirectional EIGRP-to-BGP and iBGP-to-EIGRP redistribution
// ===========================================================================

#[test]
fn bf_8313_bidirectional_eigrp_to_bgp_and_ibgp_to_eigrp_redistribution() {
    // Topology: r1 (EIGRP 100) -- r2 (EIGRP 100 + iBGP 65000) -- r3 (iBGP 65000)
    let build_snapshot = |redistribute_internal: bool| {
        let mut r1 = mk_device("r1");
        r1.interfaces
            .insert("Loopback0".into(), mk_iface("Loopback0", "10.10.0.1/24"));
        r1.interfaces
            .insert("Gig0/0".into(), mk_iface("Gig0/0", "192.0.2.1/30"));
        let mut e_r1 = EigrpProcess::new(100);
        e_r1.networks.push(EigrpNetwork::new(v4("10.10.0.0/24")));
        e_r1.networks.push(EigrpNetwork::new(v4("192.0.2.0/30")));
        r1.routing.eigrp_processes.push(e_r1);

        let mut r2 = mk_device("r2");
        r2.interfaces
            .insert("Gig0/0".into(), mk_iface("Gig0/0", "192.0.2.2/30"));
        r2.interfaces
            .insert("Gig0/1".into(), mk_iface("Gig0/1", "198.51.100.1/30"));
        let mut e_r2 = EigrpProcess::new(100);
        e_r2.networks.push(EigrpNetwork::new(v4("192.0.2.0/30")));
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
        b_r2.router_id = Some(ip4("198.51.100.1"));
        b_r2.redistribute_eigrp = true;
        b_r2.redistribute_internal = redistribute_internal;
        let peer_r3 = IpAddr::V4(ip4("198.51.100.2"));
        let mut n_r3 = BgpNeighbor::new(peer_r3);
        n_r3.remote_as = Some(65000);
        b_r2.neighbors.insert(peer_r3, n_r3);
        r2.routing.bgp_processes.push(b_r2);

        let mut r3 = mk_device("r3");
        r3.interfaces
            .insert("Loopback0".into(), mk_iface("Loopback0", "10.30.0.1/24"));
        r3.interfaces
            .insert("Gig0/0".into(), mk_iface("Gig0/0", "198.51.100.2/30"));
        let mut b_r3 = BgpProcess::new(65000);
        b_r3.router_id = Some(ip4("198.51.100.2"));
        b_r3.networks.push(IpPrefix::V4(v4("10.30.0.0/24")));
        let peer_r2 = IpAddr::V4(ip4("198.51.100.1"));
        let mut n_r2 = BgpNeighbor::new(peer_r2);
        n_r2.remote_as = Some(65000);
        b_r3.neighbors.insert(peer_r2, n_r2);
        r3.routing.bgp_processes.push(b_r3);

        let snap = NetworkSnapshot::new();
        let snap = add_device(snap, r1);
        let snap = add_device(snap, r2);
        add_device(snap, r3)
    };

    // With bgp.redistribute_internal = true: bidirectional propagation succeeds!
    let dp_enabled = Dataplane::from_snapshot(&build_snapshot(true));
    let r3_rib = dp_enabled.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    let r3_from_eigrp = r3_rib
        .routes()
        .get(&IpPrefix::V4(v4("10.10.0.0/24")))
        .expect("r3 must learn EIGRP route redistributed into iBGP");
    assert_eq!(r3_from_eigrp[0].protocol, RouteProtocol::Ibgp);

    let r1_rib = dp_enabled.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    let r1_from_ibgp = r1_rib
        .routes()
        .get(&IpPrefix::V4(v4("10.30.0.0/24")))
        .expect("r1 must learn iBGP route redistributed into EIGRP");
    assert_eq!(r1_from_ibgp[0].protocol, RouteProtocol::EigrpExternal);
    // Verify default_metric seed (bw=50_000, delay=50 + link delay 10 = 60) was used:
    let expected_metric = eigrp_composite_metric(50_000, 60, EigrpKValues::default());
    assert_eq!(r1_from_ibgp[0].metric, expected_metric);

    // With bgp.redistribute_internal = false: EIGRP->iBGP works, iBGP->EIGRP is suppressed.
    let dp_disabled = Dataplane::from_snapshot(&build_snapshot(false));
    let r3_rib_dis = dp_disabled.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    assert!(
        r3_rib_dis
            .routes()
            .contains_key(&IpPrefix::V4(v4("10.10.0.0/24")))
    );
    let r1_rib_dis = dp_disabled.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert!(
        !r1_rib_dis
            .routes()
            .contains_key(&IpPrefix::V4(v4("10.30.0.0/24"))),
        "iBGP->EIGRP must remain suppressed without bgp redistribute-internal"
    );
}

// ===========================================================================
// #6070 & #6071: OSPF max-metric router-lsa (stub vs transit, summary-lsa, multi-router)
// ===========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn bf_6070_and_6071_ospf_max_metric_stub_vs_transit_and_multi_router_selection() {
    // Helper verification for #6071 (`summary-lsa <cost>`) and #6070 (`include-stub`):
    let plain = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: false,
        summary_lsa_cost: None,
        external_lsa_cost: None,
    };
    assert_eq!(
        effective_ospf_max_metric_hop_cost(plain, true, false, false, 10),
        10,
        "directly attached stub without include-stub retains normal cost"
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(plain, false, false, false, 10),
        OSPF_MAX_METRIC_COST,
        "transit link on max-metric router inflates to 65535"
    );

    let with_summary = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: true,
        summary_lsa_cost: Some(OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT),
        external_lsa_cost: Some(100_000),
    };
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_summary, true, false, false, 10),
        OSPF_MAX_METRIC_COST,
        "include-stub inflates directly attached stub to 65535"
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_summary, false, true, false, 10),
        OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT,
        "summary-lsa overrides Type-3 summary cost"
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_summary, false, false, true, 10),
        100_000,
        "external-lsa overrides Type-5/7 external cost"
    );

    // Multi-router OSPF max-metric topology:
    //   r1 -- r2 (max-metric) -- r3 (max-metric) -- r4 (10.4.4.4/32)
    // Verify:
    //   1. r1 still reaches r4's 10.4.4.4/32 even through TWO max-metric routers (no dropped routes!).
    //   2. r1 reaches r2's directly attached Loopback0 (10.2.2.2/32) at normal cost (NOT 65535).
    let mk_ospf_router = |name: &str, rid: &str, links: &[(&str, &str)], max_metric: bool| {
        let mut dev = mk_device(name);
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(ip4(rid));
        ospf.areas.insert(
            0,
            OspfArea {
                id: 0,
                stub: false,
                nssa: false,
            },
        );
        for &(if_name, cidr) in links {
            dev.interfaces
                .insert(if_name.into(), mk_iface(if_name, cidr));
            ospf.networks.push(OspfNetwork {
                prefix: v4(cidr),
                area: 0,
            });
        }
        if max_metric {
            let adv = OspfAdvancedConfig {
                max_metric_router_lsa: true,
                ..OspfAdvancedConfig::default()
            };
            ospf.advanced = Some(Box::new(adv));
        }
        dev.routing.ospf_processes.push(ospf);
        dev
    };

    let r1 = mk_ospf_router("r1", "10.1.1.1", &[("Gig0/0", "192.0.2.1/30")], false);
    let r2 = mk_ospf_router(
        "r2",
        "10.2.2.2",
        &[
            ("Loopback0", "10.2.2.2/32"),
            ("Gig0/0", "192.0.2.2/30"),
            ("Gig0/1", "192.0.2.5/30"),
        ],
        true,
    );
    let r3 = mk_ospf_router(
        "r3",
        "10.3.3.3",
        &[("Gig0/0", "192.0.2.6/30"), ("Gig0/1", "192.0.2.9/30")],
        true,
    );
    let r4 = mk_ospf_router(
        "r4",
        "10.4.4.4",
        &[("Loopback0", "10.4.4.4/32"), ("Gig0/0", "192.0.2.10/30")],
        false,
    );

    let snap = NetworkSnapshot::new();
    let snap = add_device(snap, r1);
    let snap = add_device(snap, r2);
    let snap = add_device(snap, r3);
    let snap = add_device(snap, r4);

    let dp = Dataplane::from_snapshot(&snap);
    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");

    let r2_stub = r1_rib
        .routes()
        .get(&IpPrefix::V4(v4("10.2.2.2/32")))
        .expect("r1 must reach r2 directly attached stub");
    assert!(
        r2_stub[0].metric < OSPF_MAX_METRIC_COST,
        "directly attached stub on max-metric router must not be inflated to 65535 (got {})",
        r2_stub[0].metric
    );

    let r4_transit = r1_rib
        .routes()
        .get(&IpPrefix::V4(v4("10.4.4.4/32")))
        .expect("r1 must reach r4 through two max-metric routers without dropping routes");
    assert!(
        r4_transit[0].metric >= OSPF_MAX_METRIC_COST * 2,
        "two max-metric transit hops must accumulate >= 2 * 65535 (got {})",
        r4_transit[0].metric
    );
}

// ===========================================================================
// #7280 & #936: RIP network matching & RIP default-metric redistribution
// ===========================================================================

#[test]
fn bf_7280_and_936_rip_network_matching_and_default_metric_redistribution() {
    let mut r1 = mk_device("r1");
    let mut g0 = mk_iface("Gig0/0", "10.1.12.1/30");
    // Secondary IP matched by a classful network statement
    g0.l3_mut().ipv4_addresses.push(v4("172.16.5.1/24"));
    r1.interfaces.insert("Gig0/0".into(), g0);
    r1.interfaces
        .insert("Loopback0".into(), mk_iface("Loopback0", "10.9.9.1/32"));
    r1.interfaces
        .insert("Gig0/1".into(), mk_iface("Gig0/1", "203.0.113.1/24"));
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(v4("198.51.100.0/24")),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut rip1 = RipProcess::new();
    // Classful /8 network statement matches both Gig0/0 (10.1.12.1) and Loopback0 (10.9.9.1)
    rip1.networks.push(v4("10.0.0.0/8"));
    rip1.passive_interfaces.insert("Loopback0".into());
    rip1.redistribute_static = true;
    r1.routing.rip_processes.push(rip1.clone());

    let matched = rip_matching_interfaces(&r1, &rip1);
    assert_eq!(matched, vec!["Gig0/0", "Loopback0"]);

    let mut r2 = mk_device("r2");
    r2.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "10.1.12.2/30"));
    let mut rip2 = RipProcess::new();
    rip2.networks.push(v4("10.1.12.0/24"));
    r2.routing.rip_processes.push(rip2);

    let snap = NetworkSnapshot::new();
    let snap = add_device(snap, r1);
    let snap = add_device(snap, r2);
    let topo = snap.synthesize();

    // Seed static/connected RIBs for RIP computation
    let dp = Dataplane::from_snapshot(&snap);
    let mut ribs = BTreeMap::new();
    for dev in ["r1", "r2"] {
        let mut by_vrf = BTreeMap::new();
        if let Some(vrf_rib) = dp.vrf_rib(dev, DEFAULT_VRF) {
            by_vrf.insert(DEFAULT_VRF.to_string(), vrf_rib.clone());
        }
        ribs.insert(dev.to_string(), by_vrf);
    }

    // Check seed hop helper edge cases (#936)
    assert_eq!(rip_redistribution_seed_hops(None), Some(0));
    assert_eq!(rip_redistribution_seed_hops(Some(1)), Some(0));
    assert_eq!(rip_redistribution_seed_hops(Some(5)), Some(4));
    assert_eq!(rip_redistribution_seed_hops(Some(15)), Some(14));
    assert_eq!(rip_redistribution_seed_hops(Some(16)), None);
    assert_eq!(rip_redistribution_seed_hops(Some(0)), None);

    // Run two RIP iterations with default-metric = 5 on r1
    let mut default_metrics = BTreeMap::new();
    default_metrics.insert(("r1".to_string(), DEFAULT_VRF.to_string()), 5u32);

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

    let r2_rip = tables
        .get(&("r2".to_string(), DEFAULT_VRF.to_string()))
        .expect("r2 RIP table");
    // Network-statement matched Loopback0 stays at hops = 1
    let lo_route = &r2_rip[&IpPrefix::V4(v4("10.9.9.1/32"))][0];
    assert_eq!(lo_route.hops, 1);
    // Redistributed static route receives default-metric = 5 on direct neighbor r2
    let static_route = &r2_rip[&IpPrefix::V4(v4("198.51.100.0/24"))][0];
    assert_eq!(static_route.hops, 5);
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

    // local->remote = max(100, 50) = 100ms; remote->local = max(200, 150) = 200ms
    assert_eq!(negotiated.tx_local_to_remote_ms, 100);
    assert_eq!(negotiated.tx_remote_to_local_ms, 200);
    assert_eq!(negotiated.local_detect_time_ms, 600);
    assert_eq!(negotiated.remote_detect_time_ms, 500);
    assert!(negotiated.echo_enabled);

    assert_eq!(
        negotiate_bfd_session(
            BfdTimers::new(0, 50, 3, false),
            BfdProtocolBinding::Ospf,
            None,
            BfdTimers::default(),
            BfdProtocolBinding::Ospf,
            None,
        ),
        Err(BfdCompatibilityError::InvalidLocalTimers)
    );
    assert_eq!(
        negotiate_bfd_session(
            BfdTimers::default(),
            BfdProtocolBinding::Ospf,
            None,
            BfdTimers::default(),
            BfdProtocolBinding::Eigrp,
            None,
        ),
        Err(BfdCompatibilityError::ProtocolBindingMismatch)
    );
    assert_eq!(
        negotiate_bfd_session(
            BfdTimers::default(),
            BfdProtocolBinding::Isis,
            Some("k1"),
            BfdTimers::default(),
            BfdProtocolBinding::Isis,
            Some("k2"),
        ),
        Err(BfdCompatibilityError::AuthenticationMismatch)
    );
}

// ===========================================================================
// #4090: EIGRP neighbor adjacency over GRE/IPsec tunnel interfaces
// ===========================================================================

#[test]
fn bf_4090_eigrp_adjacency_and_routes_over_gre_ipsec_tunnel() {
    let mut r1 = mk_device("r1");
    r1.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "198.51.100.1/30"));
    r1.interfaces
        .insert("Loopback0".into(), mk_iface("Loopback0", "10.100.1.1/24"));
    let mut tun1 = mk_iface("Tunnel0", "172.16.0.1/30");
    tun1.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(ip4("198.51.100.1"))),
        destination_ip: Some(IpAddr::V4(ip4("198.51.100.2"))),
        tunnel_key: Some(42),
        ipsec_profile: Some("IPSEC_PROF".into()),
        pre_shared_key: None,
    }));
    tun1.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
        asn: Some(50),
        ..EigrpInterfaceConfig::default()
    });
    r1.interfaces.insert("Tunnel0".into(), tun1);

    let mut e1 = EigrpProcess::new(50);
    e1.networks.push(EigrpNetwork::new(v4("10.100.1.0/24")));
    r1.routing.eigrp_processes.push(e1);

    let mut r2 = mk_device("r2");
    r2.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "198.51.100.2/30"));
    r2.interfaces
        .insert("Loopback0".into(), mk_iface("Loopback0", "10.200.2.1/24"));
    let mut tun2 = mk_iface("Tunnel0", "172.16.0.2/30");
    tun2.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(ip4("198.51.100.2"))),
        destination_ip: Some(IpAddr::V4(ip4("198.51.100.1"))),
        tunnel_key: Some(42),
        ipsec_profile: Some("IPSEC_PROF".into()),
        pre_shared_key: None,
    }));
    r2.interfaces.insert("Tunnel0".into(), tun2);

    let mut e2 = EigrpProcess::new(50);
    e2.networks.push(EigrpNetwork::new(v4("172.16.0.0/30")));
    e2.networks.push(EigrpNetwork::new(v4("10.200.2.0/24")));
    r2.routing.eigrp_processes.push(e2);

    let snap = NetworkSnapshot::new();
    let snap = add_device(snap, r1);
    let snap = add_device(snap, r2);
    let topo = snap.synthesize();

    let adjs: Vec<EigrpAdjacency> = compute_eigrp_adjacencies(&snap, &topo);
    assert!(
        adjs.iter()
            .any(|a| a.node == "r1" && a.interface == "Tunnel0" && a.remote_node == "r2"),
        "EIGRP adjacency must form over GRE/IPsec Tunnel0"
    );

    let dp = Dataplane::from_snapshot(&snap);
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    let learned = r2_rib
        .routes()
        .get(&IpPrefix::V4(v4("10.100.1.0/24")))
        .expect("r2 must learn r1 Loopback0 over Tunnel0");
    assert_eq!(learned[0].protocol, RouteProtocol::EigrpInternal);
}

// ===========================================================================
// #2070: EIGRP route-map match metric [external] <val> [+- dev] & source-protocol
// ===========================================================================

#[test]
fn bf_2070_eigrp_metric_deviation_and_source_protocol_matching() {
    let ext_route = EigrpRouteEntry {
        prefix: IpPrefix::V4(v4("10.50.0.0/24")),
        is_external: true,
        admin_distance: 170,
        min_bw_kbps: 100_000,
        total_delay_tens_usec: 100,
        metric: 51_200,
        egress_iface: Some("Gig0/0".into()),
        next_hop_ip: Some(IpAddr::V4(ip4("192.0.2.2"))),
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
    assert!(
        !rule.matches_route(&int_route, EigrpSourceProtocol::Bgp),
        "external_only metric match must reject internal EIGRP route"
    );

    let exact = EigrpMetricMatch::exact(51_200, false);
    assert!(exact.matches(51_200, false));
    assert!(!exact.matches(51_201, false));
    // Saturation safety near 0 and u32::MAX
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
    // Default K1=1, K3=1 matches classic formula: 256 * (10_000_000 / 100_000 + 100) = 51_200
    assert_eq!(
        eigrp_composite_metric(100_000, 100, EigrpKValues::default()),
        51_200
    );

    // Full K1–K5 with K2=1 (load), K4=1, K5=255 (reliability):
    // scaled_bw = 10_000_000 / 100_000 = 100
    // load_term = (1 * 100) / (256 - 128) = 100 / 128 = 0
    // delay_term = 1 * 100 = 100
    // base = 200; scaled = (200 * 255) / (200 + 1) = 51_000 / 201 = 253; metric = 256 * 253 = 64_768
    let k_all = EigrpKValues::new(1, 1, 1, 1, 255);
    assert_eq!(
        eigrp_composite_metric_full(100_000, 100, 128, 200, k_all),
        64_768
    );

    // Wide metric with K6 extended attribute
    let wide_no_k6 =
        eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, EigrpKValues::default(), 0);
    let wide_with_k6 =
        eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, EigrpKValues::default(), 2);
    assert_eq!(wide_with_k6 - wide_no_k6, 1_000);

    // K1-K6 compatibility validation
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

    // Live neighbor K-value mismatch prevents EIGRP adjacency formation
    let mut r1 = mk_device("r1");
    r1.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "192.0.2.1/30"));
    let mut e1 = EigrpProcess::new(100);
    e1.k_values = EigrpKValues::new(1, 1, 1, 0, 0);
    e1.networks.push(EigrpNetwork::new(v4("192.0.2.0/30")));
    r1.routing.eigrp_processes.push(e1);

    let mut r2 = mk_device("r2");
    r2.interfaces
        .insert("Gig0/0".into(), mk_iface("Gig0/0", "192.0.2.2/30"));
    let mut e2 = EigrpProcess::new(100);
    e2.k_values = EigrpKValues::default();
    e2.networks.push(EigrpNetwork::new(v4("192.0.2.0/30")));
    r2.routing.eigrp_processes.push(e2);

    let snap = NetworkSnapshot::new();
    let snap = add_device(snap, r1);
    let snap = add_device(snap, r2);
    let topo = snap.synthesize();
    assert!(
        compute_eigrp_adjacencies(&snap, &topo).is_empty(),
        "mismatched EIGRP K-values must prevent adjacency formation"
    );
}

#[test]
fn bf_936_8315_8312_6336_6337_6070_6071_cli_to_dataplane_e2e_fixes() {
    // 1. #936: Cisco IOS `router rip` + `default-metric 5` propagates through CLI -> IR -> Dataplane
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
    let r1_dev =
        lower_tree(&Tree::from_str(Platform::CiscoIos, rip_r1).expect("parse")).expect("lower");
    assert_eq!(
        r1_dev.neutral.routing.rip_processes[0].default_metric,
        Some(5)
    );
    let r1_rt = render_tree(&r1_dev, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let r1_re = lower_tree(&r1_rt.tree).expect("relower");
    assert_eq!(
        r1_re.neutral.routing.rip_processes,
        r1_dev.neutral.routing.rip_processes
    );
    let r2_dev =
        lower_tree(&Tree::from_str(Platform::CiscoIos, rip_r2).expect("parse")).expect("lower");
    let rip_snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device("r2", r2_dev);
    let rip_dp = Dataplane::from_snapshot(&rip_snap);
    let rip_static = rip_dp
        .vrf_rib("r2", DEFAULT_VRF)
        .expect("r2 rib")
        .routes_for_prefix(IpPrefix::V4(v4("198.51.100.0/24")))
        .expect("r2 must learn redistributed static via RIP");
    assert_eq!(rip_static[0].protocol, RouteProtocol::Rip);
    assert_eq!(rip_static[0].metric, 5);

    // 2. #8315 & #8312 & #1946: EIGRP rib-scale divisor, auto-summary classful aggregation, and K6 matching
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
    let e1_dev =
        lower_tree(&Tree::from_str(Platform::CiscoIos, eigrp_r1).expect("parse")).expect("lower");
    let e2_dev =
        lower_tree(&Tree::from_str(Platform::CiscoIos, eigrp_r2).expect("parse")).expect("lower");
    assert_eq!(
        e1_dev.neutral.routing.eigrp_processes[0].rib_scale,
        Some(128)
    );
    assert!(e1_dev.neutral.routing.eigrp_processes[0].auto_summary);
    assert_eq!(e1_dev.neutral.routing.eigrp_processes[0].k_values.k6, 2);
    let eigrp_snap = NetworkSnapshot::new()
        .with_device("e1", e1_dev)
        .with_device("e2", e2_dev);
    let eigrp_dp = Dataplane::from_snapshot(&eigrp_snap);
    let e2_rib = eigrp_dp.vrf_rib("e2", DEFAULT_VRF).expect("e2 rib");
    let classful = e2_rib
        .routes_for_prefix(IpPrefix::V4(v4("10.0.0.0/8")))
        .expect("auto-summary must originate classful 10.0.0.0/8");
    let unscaled = eigrp_composite_metric(1_000_000, 20, EigrpKValues::default());
    assert_eq!(classful[0].metric, unscaled / 128);

    // 3. #6336, #6337, #6070, #6071: OSPF CLI parsing & lossless round-trip for default-metric,
    //    ip ospf priority 0, ip ospf network non-broadcast, and max-metric router-lsa options.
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
    let o1_dev =
        lower_tree(&Tree::from_str(Platform::CiscoIos, ospf_cfg).expect("parse")).expect("lower");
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
    let o1_re = lower_tree(&o1_rt.tree).expect("relower");
    assert_eq!(
        o1_re.neutral.ospf_advanced_for(DEFAULT_VRF, "1"),
        o1_dev.neutral.ospf_advanced_for(DEFAULT_VRF, "1")
    );
}
