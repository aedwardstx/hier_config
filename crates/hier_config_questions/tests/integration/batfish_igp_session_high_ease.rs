//! Integration tests for Direct P1 High-Ease Batfish IGP and session parity issues:
//! - #6337: OSPF interface priority 0 DR election failure on broadcast/NBMA segments
//! - #6336: OSPF `default_metric` interaction with `redistribute connected`
//! - #6076: OSPF `external_admin_distance` override for E1/E2 routes
//! - #6075: OSPF `area_range` `override_metric` for Type-3 summaries
//! - #6068: OSPF `default-information originate always` suppresses peer default route
//! - #6065: OSPF `admin_distance` override instead of hardcoded AD 110
//! - #7868: OSPF automatic router-ID inference across platforms
//! - #8203 & #8568: EIGRP redistribution without explicit metric & multiple distinct EIGRP ASes
//! - #5119 & #4318: `ospf_session_compatibility` MTU, subnet mask, network type, hello/dead intervals
//! - #5145 & #4150: `bgp_peer_configuration` address families & `bgp_session_compatibility` MD5 password

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::ospf_advanced::compute_ospf_rib_routes;
use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::vrf_leak::OspfAreaRange;
use hier_config_ir::{
    BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpNeighbor, BgpPeerGroup, BgpProcess, DEFAULT_VRF,
    EigrpNetwork, EigrpProcess, EigrpRedistributeEntry, EigrpSeedMetric, IpPrefix, Ipv4Prefix,
    Ipv6Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfAdvancedConfig,
    OspfDefaultOriginate, OspfExternalMetricType, OspfNetworkType, OspfProcess,
    OspfRedistributePolicy, OspfRedistributeSource, SecretValue, StaticRoute, StaticRouteNextHop,
    SwitchportMode, VrfLeakConfig, VxlanVniConfig, infer_ospf_router_id, ospf_advanced_key,
};
use hier_config_questions::{
    AnswerValue, BgpPeerConfigurationQuestion, BgpSessionCompatibilityQuestion, BgpSessionStatus,
    OspfEdgesQuestion, OspfProcessConfigurationQuestion, OspfSessionCompatibilityQuestion,
    OspfSessionStatus,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn v6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

fn iface_v4(name: &str, cidr: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(cidr));
    iface
}

fn build_two_router_ospf_snapshot(
    r1_adv: OspfAdvancedConfig,
    r2_adv: OspfAdvancedConfig,
    r1_mtu: Option<u32>,
    r2_mtu: Option<u32>,
    r1_link_cidr: &str,
    r2_link_cidr: &str,
) -> NetworkSnapshot {
    let mut r1 = NeutralConfig::new();
    let mut r1_eth = iface_v4("GigabitEthernet0/0", r1_link_cidr);
    r1_eth.mtu = r1_mtu;
    r1.interfaces.insert(r1_eth.name.clone(), r1_eth);
    let r1_lo = iface_v4("Loopback0", "10.1.0.1/32");
    r1.interfaces.insert(r1_lo.name.clone(), r1_lo);
    let mut ospf1 = OspfProcess::new("1");
    ospf1
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    ospf1.interface_areas.insert("Loopback0".to_string(), 0);
    if !r1_adv.is_empty() {
        ospf1.advanced = Some(Box::new(r1_adv));
    }
    r1.routing.ospf_processes.push(ospf1);

    let mut r2 = NeutralConfig::new();
    let mut r2_eth = iface_v4("GigabitEthernet0/0", r2_link_cidr);
    r2_eth.mtu = r2_mtu;
    r2.interfaces.insert(r2_eth.name.clone(), r2_eth);
    let r2_lo = iface_v4("Loopback0", "10.2.0.1/32");
    r2.interfaces.insert(r2_lo.name.clone(), r2_lo);
    let mut ospf2 = OspfProcess::new("1");
    ospf2
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    ospf2.interface_areas.insert("Loopback0".to_string(), 0);
    if !r2_adv.is_empty() {
        ospf2.advanced = Some(Box::new(r2_adv));
    }
    r2.routing.ospf_processes.push(ospf2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("r1", "GigabitEthernet0/0"),
            NodeInterface::new("r2", "GigabitEthernet0/0"),
        ));
    snap
}

#[test]
fn ospf_priority_zero_blocks_dr_election_on_broadcast_and_nbma_but_allows_p2p() {
    // 1. Both priority 0 on Broadcast segment -> DR election fails, no adjacency or routes.
    let mut adv1 = OspfAdvancedConfig::default();
    adv1.ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 0);
    let mut adv2 = OspfAdvancedConfig::default();
    adv2.ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 0);
    let snap =
        build_two_router_ospf_snapshot(adv1, adv2, None, None, "10.0.12.1/30", "10.0.12.2/30");
    let dp = Dataplane::from_snapshot(&snap);

    let compat = OspfSessionCompatibilityQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .execute(&dp);
    let link_row = compat
        .rows()
        .iter()
        .find(|r| r.get("interface").and_then(AnswerValue::as_str) == Some("GigabitEthernet0/0"))
        .expect("r1 link row");
    assert_eq!(
        link_row.get("status").and_then(AnswerValue::as_str),
        Some(OspfSessionStatus::Incompatible.as_str())
    );
    assert!(
        link_row
            .get("reason")
            .and_then(AnswerValue::as_str)
            .unwrap_or_default()
            .contains("priority 0")
    );
    assert!(OspfEdgesQuestion::new().execute(&dp).is_empty());
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    assert!(
        r2_rib
            .routes_for_prefix(IpPrefix::V4(v4("10.1.0.1/32")))
            .is_none(),
        "no OSPF routes should be exchanged when all peers on broadcast segment have priority 0"
    );

    // 2. Both priority 0 on NBMA segment -> DR election also fails.
    let mut nbma1 = OspfAdvancedConfig::default();
    nbma1
        .ospf_non_broadcast_interfaces
        .insert("GigabitEthernet0/0".to_string());
    nbma1
        .ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 0);
    let mut nbma2 = OspfAdvancedConfig::default();
    nbma2
        .ospf_non_broadcast_interfaces
        .insert("GigabitEthernet0/0".to_string());
    nbma2
        .ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 0);
    let snap_nbma =
        build_two_router_ospf_snapshot(nbma1, nbma2, None, None, "10.0.12.1/30", "10.0.12.2/30");
    let dp_nbma = Dataplane::from_snapshot(&snap_nbma);
    assert!(OspfEdgesQuestion::new().execute(&dp_nbma).is_empty());

    // 3. One peer priority 0, other priority 1 on Broadcast -> DR elected, routes exchanged.
    let mut mixed1 = OspfAdvancedConfig::default();
    mixed1
        .ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 0);
    let mut mixed2 = OspfAdvancedConfig::default();
    mixed2
        .ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 1);
    let snap_mixed =
        build_two_router_ospf_snapshot(mixed1, mixed2, None, None, "10.0.12.1/30", "10.0.12.2/30");
    let dp_mixed = Dataplane::from_snapshot(&snap_mixed);
    assert_eq!(OspfEdgesQuestion::new().execute(&dp_mixed).len(), 2);
    assert!(
        dp_mixed
            .vrf_rib("r2", DEFAULT_VRF)
            .expect("r2 rib")
            .routes_for_prefix(IpPrefix::V4(v4("10.1.0.1/32")))
            .is_some()
    );

    // 4. Both priority 0 on Point-to-Point -> no DR election needed, routes exchanged.
    let mut p2p1 = OspfAdvancedConfig::default();
    p2p1.ospf_network_type.insert(
        "GigabitEthernet0/0".to_string(),
        OspfNetworkType::PointToPoint,
    );
    p2p1.ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 0);
    let mut p2p2 = OspfAdvancedConfig::default();
    p2p2.ospf_network_type.insert(
        "GigabitEthernet0/0".to_string(),
        OspfNetworkType::PointToPoint,
    );
    p2p2.ospf_priority
        .insert("GigabitEthernet0/0".to_string(), 0);
    let snap_p2p =
        build_two_router_ospf_snapshot(p2p1, p2p2, None, None, "10.0.12.1/30", "10.0.12.2/30");
    let dp_p2p = Dataplane::from_snapshot(&snap_p2p);
    assert_eq!(OspfEdgesQuestion::new().execute(&dp_p2p).len(), 2);
    assert!(
        dp_p2p
            .vrf_rib("r2", DEFAULT_VRF)
            .expect("r2 rib")
            .routes_for_prefix(IpPrefix::V4(v4("10.1.0.1/32")))
            .is_some()
    );
}

#[test]
fn ospf_default_metric_applies_to_redistribute_connected_with_default_20() {
    let make_snap = |default_metric: Option<u32>, explicit_metric: Option<u32>| {
        let mut r1 = NeutralConfig::new();
        r1.interfaces.insert(
            "GigabitEthernet0/0".to_string(),
            iface_v4("GigabitEthernet0/0", "10.0.12.1/30"),
        );
        // Connected subnet NOT participating in OSPF directly, redistributed via redistribute connected.
        r1.interfaces.insert(
            "GigabitEthernet0/1".to_string(),
            iface_v4("GigabitEthernet0/1", "192.0.2.1/24"),
        );
        let mut ospf1 = OspfProcess::new("1");
        ospf1
            .interface_areas
            .insert("GigabitEthernet0/0".to_string(), 0);
        ospf1.redistribute_connected = true;
        r1.routing.ospf_processes.push(ospf1);

        let mut adv1 = OspfAdvancedConfig {
            default_metric,
            ..OspfAdvancedConfig::default()
        };
        if let Some(m) = explicit_metric {
            adv1.redistribute_policies.insert(
                OspfRedistributeSource::Connected,
                OspfRedistributePolicy {
                    enabled: true,
                    route_map: None,
                    metric: Some(m),
                    metric_type: OspfExternalMetricType::E2,
                },
            );
        }
        if !adv1.is_empty() {
            r1.routing.ospf_processes[0].advanced = Some(Box::new(adv1));
        }

        let mut r2 = NeutralConfig::new();
        r2.interfaces.insert(
            "GigabitEthernet0/0".to_string(),
            iface_v4("GigabitEthernet0/0", "10.0.12.2/30"),
        );
        let mut ospf2 = OspfProcess::new("1");
        ospf2
            .interface_areas
            .insert("GigabitEthernet0/0".to_string(), 0);
        r2.routing.ospf_processes.push(ospf2);

        NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2))
    };

    // Unset default_metric -> default seed metric 20.
    let dp_default = Dataplane::from_snapshot(&make_snap(None, None));
    let route_default = &dp_default
        .vrf_rib("r2", DEFAULT_VRF)
        .expect("r2 rib")
        .routes_for_prefix(IpPrefix::V4(v4("192.0.2.0/24")))
        .expect("redistributed connected route")[0];
    assert_eq!(route_default.protocol, RouteProtocol::OspfE2);
    assert_eq!(route_default.metric, 20);

    // Configured default_metric = 55 -> redistributed connected carries 55.
    let dp_seed = Dataplane::from_snapshot(&make_snap(Some(55), None));
    let route_seed = &dp_seed
        .vrf_rib("r2", DEFAULT_VRF)
        .expect("r2 rib")
        .routes_for_prefix(IpPrefix::V4(v4("192.0.2.0/24")))
        .expect("redistributed connected route")[0];
    assert_eq!(route_seed.metric, 55);

    // Per-source explicit metric = 88 overrides default_metric = 55.
    let dp_override = Dataplane::from_snapshot(&make_snap(Some(55), Some(88)));
    let route_override = &dp_override
        .vrf_rib("r2", DEFAULT_VRF)
        .expect("r2 rib")
        .routes_for_prefix(IpPrefix::V4(v4("192.0.2.0/24")))
        .expect("redistributed connected route")[0];
    assert_eq!(route_override.metric, 88);
}

#[test]
fn ospf_admin_distance_and_external_admin_distance_overrides() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.1/30"),
    );
    r1.interfaces.insert(
        "Loopback0".to_string(),
        iface_v4("Loopback0", "10.1.1.1/32"),
    );
    r1.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        iface_v4("GigabitEthernet0/1", "198.51.100.1/24"),
    );
    let mut ospf1 = OspfProcess::new("1");
    ospf1
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    ospf1.interface_areas.insert("Loopback0".to_string(), 0);
    ospf1.redistribute_connected = true;
    r1.routing.ospf_processes.push(ospf1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.2/30"),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    r2.routing.ospf_processes.push(ospf2);
    let adv2 = OspfAdvancedConfig {
        admin_distance: Some(95),
        external_admin_distance: Some(150),
        ..OspfAdvancedConfig::default()
    };
    let json = serde_json::to_string(&adv2).expect("serialize");
    let round_trip: OspfAdvancedConfig = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(round_trip, adv2);
    assert_eq!(round_trip.effective_internal_ad(), 95);
    assert_eq!(round_trip.effective_external_ad(), 150);
    r2.routing.ospf_processes[0].advanced = Some(Box::new(adv2));

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));

    let dp = Dataplane::from_snapshot(&snap);
    let mut ribs: BTreeMap<String, BTreeMap<String, _>> = BTreeMap::new();
    for dev in snap.devices().keys() {
        if let Some(vrf_rib) = dp.vrf_rib(dev, DEFAULT_VRF) {
            let mut by_vrf = BTreeMap::new();
            by_vrf.insert(DEFAULT_VRF.to_string(), vrf_rib.clone());
            ribs.insert(dev.clone(), by_vrf);
        }
    }
    let ospf_routes = compute_ospf_rib_routes(&snap, dp.topology(), &ribs);
    let r2_routes = &ospf_routes["r2"][DEFAULT_VRF];

    let intra = r2_routes
        .iter()
        .find(|r| r.prefix == IpPrefix::V4(v4("10.1.1.1/32")))
        .expect("intra-area route");
    assert_eq!(intra.protocol, RouteProtocol::Ospf);
    assert_eq!(intra.admin_distance, 95);

    let ext = r2_routes
        .iter()
        .find(|r| r.prefix == IpPrefix::V4(v4("198.51.100.0/24")))
        .expect("external E2 route");
    assert_eq!(ext.protocol, RouteProtocol::OspfE2);
    assert_eq!(ext.admin_distance, 150);
}

#[test]
fn ospf_area_range_override_metric_sets_type3_summary_cost() {
    // Verify serde alias `override_metric` on OspfAreaRange.
    let parsed: OspfAreaRange =
        serde_json::from_str(r#"{"area_id":1,"prefix":"10.10.0.0/16","override_metric":42}"#)
            .expect("deserialize override_metric alias");
    assert_eq!(parsed.override_metric(), Some(42));

    // Area 1 router (r1) -- ABR (r2) -- Area 0 router (r3).
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.1/30"),
    );
    r1.interfaces.insert(
        "Loopback0".to_string(),
        iface_v4("Loopback0", "10.10.1.1/24"),
    );
    let mut ospf1 = OspfProcess::new("1");
    ospf1
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 1);
    ospf1.interface_areas.insert("Loopback0".to_string(), 1);
    r1.routing.ospf_processes.push(ospf1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.2/30"),
    );
    r2.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        iface_v4("GigabitEthernet0/1", "10.0.23.1/30"),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 1);
    ospf2
        .interface_areas
        .insert("GigabitEthernet0/1".to_string(), 0);
    r2.routing.ospf_processes.push(ospf2);
    let mut adv2 = OspfAdvancedConfig::default();
    adv2.area_ranges.push(
        OspfAreaRange {
            area_id: 1,
            prefix: v4("10.10.0.0/16"),
            not_advertise: false,
            cost: None,
        }
        .with_override_metric(42),
    );
    r2.routing.ospf_processes[0].advanced = Some(Box::new(adv2));

    let mut r3 = NeutralConfig::new();
    r3.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.23.2/30"),
    );
    let mut ospf3 = OspfProcess::new("1");
    ospf3
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    ospf3
        .interface_costs
        .insert("GigabitEthernet0/0".to_string(), 5);
    r3.routing.ospf_processes.push(ospf3);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3));

    let dp = Dataplane::from_snapshot(&snap);
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    let summary = &r3_rib
        .routes_for_prefix(IpPrefix::V4(v4("10.10.0.0/16")))
        .expect("Type-3 summary route")[0];
    assert_eq!(summary.protocol, RouteProtocol::OspfInterArea);
    assert_eq!(summary.metric, 47); // override_metric 42 + link cost 5
    assert!(
        r3_rib
            .routes_for_prefix(IpPrefix::V4(v4("10.10.1.1/32")))
            .is_none(),
        "specific route covered by area_range should be summarized"
    );
}

#[test]
fn ospf_default_information_originate_always_blocks_peer_default_route() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.1/30"),
    );
    let mut ospf1 = OspfProcess::new("1");
    ospf1
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    r1.routing.ospf_processes.push(ospf1);
    let adv1 = OspfAdvancedConfig {
        default_information_originate: Some(OspfDefaultOriginate {
            always: true,
            metric: Some(1),
            metric_type: OspfExternalMetricType::E2,
            route_map: None,
        }),
        ..OspfAdvancedConfig::default()
    };
    r1.routing.ospf_processes[0].advanced = Some(Box::new(adv1));

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.2/30"),
    );
    r2.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        iface_v4("GigabitEthernet0/1", "10.0.23.1/30"),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    ospf2
        .interface_areas
        .insert("GigabitEthernet0/1".to_string(), 0);
    r2.routing.ospf_processes.push(ospf2);
    let adv2 = OspfAdvancedConfig {
        default_information_originate: Some(OspfDefaultOriginate {
            always: true,
            metric: Some(10),
            metric_type: OspfExternalMetricType::E2,
            route_map: None,
        }),
        ..OspfAdvancedConfig::default()
    };
    r2.routing.ospf_processes[0].advanced = Some(Box::new(adv2));

    let mut r3 = NeutralConfig::new();
    r3.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.23.2/30"),
    );
    let mut ospf3 = OspfProcess::new("1");
    ospf3
        .interface_areas
        .insert("GigabitEthernet0/0".to_string(), 0);
    r3.routing.ospf_processes.push(ospf3);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3));

    let dp = Dataplane::from_snapshot(&snap);
    let default_pfx = IpPrefix::V4(v4("0.0.0.0/0"));
    assert!(
        dp.vrf_rib("r2", DEFAULT_VRF)
            .expect("r2 rib")
            .routes_for_prefix(default_pfx)
            .is_none(),
        "router originating OSPF default with `always` must not install peer's OSPF default route"
    );
    assert!(
        dp.vrf_rib("r3", DEFAULT_VRF)
            .expect("r3 rib")
            .routes_for_prefix(default_pfx)
            .is_some(),
        "non-originating peer r3 must still receive OSPF default route"
    );
}

#[test]
fn ospf_automatic_router_id_inference_highest_loopback_else_highest_non_loopback() {
    // Device 1: multiple loopbacks (one shutdown) + higher physical IP -> highest active loopback wins.
    let mut d1 = NeutralConfig::new();
    d1.interfaces.insert(
        "Loopback0".to_string(),
        iface_v4("Loopback0", "10.0.0.1/32"),
    );
    d1.interfaces.insert(
        "Loopback1".to_string(),
        iface_v4("Loopback1", "10.0.0.9/32"),
    );
    let mut shut_lo = iface_v4("Loopback2", "10.0.0.99/32");
    shut_lo.enabled = false;
    d1.interfaces.insert(shut_lo.name.clone(), shut_lo);
    d1.interfaces.insert(
        "GigabitEthernet0/0/0/0".to_string(),
        iface_v4("GigabitEthernet0/0/0/0", "192.168.100.1/24"),
    );
    let ospf1 = OspfProcess::new("CORE");
    assert_eq!(
        infer_ospf_router_id(&d1, &ospf1),
        Some(Ipv4Addr::new(10, 0, 0, 9))
    );
    d1.routing.ospf_processes.push(ospf1);

    // Device 2: no active loopbacks -> highest active L3 non-loopback IPv4 wins (ignoring switchports).
    let mut d2 = NeutralConfig::new();
    d2.interfaces.insert(
        "GigabitEthernet0/0/0/0".to_string(),
        iface_v4("GigabitEthernet0/0/0/0", "172.16.1.1/24"),
    );
    d2.interfaces.insert(
        "GigabitEthernet0/0/0/1".to_string(),
        iface_v4("GigabitEthernet0/0/0/1", "172.16.9.1/24"),
    );
    let mut sw = iface_v4("GigabitEthernet0/0/0/2", "192.168.250.1/24");
    sw.l2_mut().mode = Some(SwitchportMode::Access);
    d2.interfaces.insert(sw.name.clone(), sw);
    let ospf2 = OspfProcess::new("CORE");
    assert_eq!(
        infer_ospf_router_id(&d2, &ospf2),
        Some(Ipv4Addr::new(172, 16, 9, 1))
    );
    d2.routing.ospf_processes.push(ospf2);

    let snap = NetworkSnapshot::new()
        .with_device("xr1", NeutralDeviceConfig::from_model(d1))
        .with_device("xr2", NeutralDeviceConfig::from_model(d2));

    let table = OspfProcessConfigurationQuestion::new().execute(&snap);
    let r1_row = table
        .rows()
        .iter()
        .find(|r| r.get("node").and_then(AnswerValue::as_str) == Some("xr1"))
        .expect("xr1 row");
    assert_eq!(
        r1_row.get("router_id").and_then(AnswerValue::as_str),
        Some("10.0.0.9")
    );
    let r2_row = table
        .rows()
        .iter()
        .find(|r| r.get("node").and_then(AnswerValue::as_str) == Some("xr2"))
        .expect("xr2 row");
    assert_eq!(
        r2_row.get("router_id").and_then(AnswerValue::as_str),
        Some("172.16.9.1")
    );
}

#[test]
fn eigrp_redistribute_without_explicit_metric_and_multiple_distinct_asns() {
    // 1. Static/connected redistribution into EIGRP without explicit metric clause uses default seed metric.
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.1/30"),
    );
    r1.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        iface_v4("GigabitEthernet0/1", "192.0.2.1/24"),
    );
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(v4("203.0.113.0/24")),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: Some(1),
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut eigrp1 = EigrpProcess::new(100);
    eigrp1.networks.push(EigrpNetwork::new(v4("10.0.12.0/30")));
    eigrp1.redistribute_connected = true;
    eigrp1.redistribute_static = true;
    // Verify multi-AS redistribution retains all distinct ASes without overwriting earlier entries.
    eigrp1.add_redistribute_eigrp(10, EigrpRedistributeEntry::default());
    eigrp1.add_redistribute_eigrp(
        20,
        EigrpRedistributeEntry {
            metric: Some(EigrpSeedMetric {
                bandwidth_kbps: 100_000,
                delay_tens_usec: 100,
                ..EigrpSeedMetric::default()
            }),
            route_map: Some("RM_AS20".to_string()),
        },
    );
    eigrp1.add_redistribute_eigrp(30, EigrpRedistributeEntry::default());
    assert_eq!(eigrp1.redistribute_eigrp.len(), 3);
    assert!(eigrp1.redistribute_eigrp.contains_key(&10));
    assert!(eigrp1.redistribute_eigrp.contains_key(&20));
    assert!(eigrp1.redistribute_eigrp.contains_key(&30));
    assert_eq!(
        eigrp1.effective_seed_metric(None),
        EigrpSeedMetric::default()
    );
    r1.routing.eigrp_processes.push(eigrp1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        iface_v4("GigabitEthernet0/0", "10.0.12.2/30"),
    );
    let mut eigrp2 = EigrpProcess::new(100);
    eigrp2.networks.push(EigrpNetwork::new(v4("10.0.12.0/30")));
    r2.routing.eigrp_processes.push(eigrp2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));

    let dp = Dataplane::from_snapshot(&snap);
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    let conn_ext = &r2_rib
        .routes_for_prefix(IpPrefix::V4(v4("192.0.2.0/24")))
        .expect("redistributed connected EIGRP route")[0];
    assert_eq!(conn_ext.protocol, RouteProtocol::EigrpExternal);
    assert_eq!(conn_ext.admin_distance, 170);

    let static_ext = &r2_rib
        .routes_for_prefix(IpPrefix::V4(v4("203.0.113.0/24")))
        .expect("redistributed static EIGRP route")[0];
    assert_eq!(static_ext.protocol, RouteProtocol::EigrpExternal);
    assert_eq!(static_ext.admin_distance, 170);

    // 2. OspfAdvancedConfig::redistribute_eigrp also preserves multiple distinct ASes simultaneously.
    let mut ospf_adv = OspfAdvancedConfig::default();
    ospf_adv.redistribute_eigrp.insert(
        100,
        OspfRedistributePolicy {
            enabled: true,
            route_map: None,
            metric: Some(30),
            metric_type: OspfExternalMetricType::E2,
        },
    );
    ospf_adv.redistribute_eigrp.insert(
        200,
        OspfRedistributePolicy {
            enabled: true,
            route_map: None,
            metric: Some(40),
            metric_type: OspfExternalMetricType::E1,
        },
    );
    assert_eq!(ospf_adv.redistribute_eigrp.len(), 2);
}

#[test]
fn ospf_session_compatibility_validates_mtu_mask_network_type_and_timers() {
    let check_link_status = |snap: &NetworkSnapshot| -> (String, String) {
        let dp = Dataplane::from_snapshot(snap);
        let table = OspfSessionCompatibilityQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .execute(&dp);
        let row = table
            .rows()
            .iter()
            .find(|r| {
                r.get("interface").and_then(AnswerValue::as_str) == Some("GigabitEthernet0/0")
            })
            .expect("r1 GigabitEthernet0/0 row");
        (
            row.get("status")
                .and_then(AnswerValue::as_str)
                .unwrap_or_default()
                .to_string(),
            row.get("reason")
                .and_then(AnswerValue::as_str)
                .unwrap_or_default()
                .to_string(),
        )
    };

    // Baseline compatible link -> UNIQUE_MATCH.
    let (st, _) = check_link_status(&build_two_router_ospf_snapshot(
        OspfAdvancedConfig::default(),
        OspfAdvancedConfig::default(),
        Some(1500),
        Some(1500),
        "10.0.12.1/30",
        "10.0.12.2/30",
    ));
    assert_eq!(st, OspfSessionStatus::UniqueMatch.as_str());

    // IP MTU mismatch -> INCOMPATIBLE.
    let (st, reason) = check_link_status(&build_two_router_ospf_snapshot(
        OspfAdvancedConfig::default(),
        OspfAdvancedConfig::default(),
        Some(1500),
        Some(9000),
        "10.0.12.1/30",
        "10.0.12.2/30",
    ));
    assert_eq!(st, OspfSessionStatus::Incompatible.as_str());
    assert!(reason.contains("MTU"), "unexpected reason: {reason}");

    // Subnet mask mismatch (/24 vs /25) -> INCOMPATIBLE.
    let (st, reason) = check_link_status(&build_two_router_ospf_snapshot(
        OspfAdvancedConfig::default(),
        OspfAdvancedConfig::default(),
        None,
        None,
        "10.0.12.1/24",
        "10.0.12.2/25",
    ));
    assert_eq!(st, OspfSessionStatus::Incompatible.as_str());
    assert!(
        reason.contains("subnet mask"),
        "unexpected reason: {reason}"
    );

    // Network type mismatch (PointToPoint vs Broadcast) -> INCOMPATIBLE.
    let mut p2p = OspfAdvancedConfig::default();
    p2p.ospf_network_type.insert(
        "GigabitEthernet0/0".to_string(),
        OspfNetworkType::PointToPoint,
    );
    let (st, reason) = check_link_status(&build_two_router_ospf_snapshot(
        p2p,
        OspfAdvancedConfig::default(),
        None,
        None,
        "10.0.12.1/30",
        "10.0.12.2/30",
    ));
    assert_eq!(st, OspfSessionStatus::Incompatible.as_str());
    assert!(
        reason.contains("network type"),
        "unexpected reason: {reason}"
    );

    // Hello interval mismatch (5s vs default 10s) -> INCOMPATIBLE.
    let mut hello = OspfAdvancedConfig::default();
    hello
        .ospf_hello_interval
        .insert("GigabitEthernet0/0".to_string(), 5);
    hello
        .ospf_dead_interval
        .insert("GigabitEthernet0/0".to_string(), 40);
    let (st, reason) = check_link_status(&build_two_router_ospf_snapshot(
        hello,
        OspfAdvancedConfig::default(),
        None,
        None,
        "10.0.12.1/30",
        "10.0.12.2/30",
    ));
    assert_eq!(st, OspfSessionStatus::Incompatible.as_str());
    assert!(
        reason.contains("hello interval"),
        "unexpected reason: {reason}"
    );

    // Dead interval mismatch (30s vs default 40s) -> INCOMPATIBLE.
    let mut dead = OspfAdvancedConfig::default();
    dead.ospf_dead_interval
        .insert("GigabitEthernet0/0".to_string(), 30);
    let (st, reason) = check_link_status(&build_two_router_ospf_snapshot(
        dead,
        OspfAdvancedConfig::default(),
        None,
        None,
        "10.0.12.1/30",
        "10.0.12.2/30",
    ));
    assert_eq!(st, OspfSessionStatus::Incompatible.as_str());
    assert!(
        reason.contains("dead interval"),
        "unexpected reason: {reason}"
    );
}

#[test]
fn bgp_peer_configuration_reports_enabled_address_families() {
    let mut model = NeutralConfig::new();
    let mut eth = iface_v4("Ethernet1", "10.0.12.1/30");
    eth.l3_mut().ipv6_addresses.push(v6("2001:db8:12::1/64"));
    model.interfaces.insert(eth.name.clone(), eth);

    // Enable EVPN (VXLAN VNI) and VPNv4 (VRF route-target leaking).
    model.overlays_mut().vxlan_vnis.insert(
        10100,
        VxlanVniConfig {
            vni: 10100,
            is_l3: false,
            vlan: Some(100),
            vrf: None,
            source_interface: Some("Loopback0".to_string()),
            vtep_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            udp_port: 4789,
            flood_vteps: BTreeSet::new(),
            route_distinguisher: None,
            import_rts: BTreeSet::new(),
            export_rts: BTreeSet::new(),
        },
    );
    model
        .vrfs
        .entry("CUST_A".to_string())
        .or_default()
        .leak_policy = Some(Box::new(VrfLeakConfig {
        vrf: "CUST_A".to_string(),
        import_route_targets: BTreeSet::from(["65001:100".to_string()]),
        export_route_targets: BTreeSet::from(["65001:100".to_string()]),
        import_route_map: None,
        export_route_map: None,
    }));

    let mut bgp = BgpProcess::new(65001);
    let peer_v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2));
    let mut n4 = BgpNeighbor::new(peer_v4);
    n4.remote_as = Some(65002);
    bgp.neighbors.insert(peer_v4, n4);

    let peer_v6_addr = Ipv6Addr::new(0x2001, 0x0db8, 0x0012, 0, 0, 0, 0, 2);
    let peer_v6 = IpAddr::V6(peer_v6_addr);
    let mut n6 = BgpNeighbor::new(peer_v6);
    n6.remote_as = Some(65002);
    bgp.neighbors.insert(peer_v6, n6);
    bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
        activated_neighbors: vec![BgpIpv6Neighbor::new(peer_v6_addr)],
        ..BgpIpv6UnicastConfig::default()
    });
    model.routing.bgp_processes.push(bgp);

    let snap = NetworkSnapshot::new().with_device("leaf1", NeutralDeviceConfig::from_model(model));

    let table = BgpPeerConfigurationQuestion::new().execute(&snap);
    assert_eq!(table.len(), 2);

    let v4_row = table
        .rows()
        .iter()
        .find(|r| r.get("remote_ip").and_then(AnswerValue::as_str) == Some("10.0.12.2"))
        .expect("v4 peer row");
    assert_eq!(
        v4_row.get("address_families"),
        Some(&AnswerValue::List(vec![
            AnswerValue::String("IPv4".to_string()),
            AnswerValue::String("EVPN".to_string()),
            AnswerValue::String("VPNv4".to_string()),
        ]))
    );

    let v6_row = table
        .rows()
        .iter()
        .find(|r| r.get("remote_ip").and_then(AnswerValue::as_str) == Some("2001:db8:12::2"))
        .expect("v6 peer row");
    assert_eq!(
        v6_row.get("address_families"),
        Some(&AnswerValue::List(vec![
            AnswerValue::String("IPv6".to_string()),
            AnswerValue::String("EVPN".to_string()),
            AnswerValue::String("VPNv4".to_string()),
        ]))
    );
}

#[test]
fn bgp_session_compatibility_checks_md5_password_direct_and_peer_group() {
    let build_bgp_snap = |pw1: Option<&str>, pw2: Option<&str>, use_peer_group: bool| {
        let mut r1 = NeutralConfig::new();
        r1.interfaces.insert(
            "Ethernet1".to_string(),
            iface_v4("Ethernet1", "10.0.12.1/30"),
        );
        let mut bgp1 = BgpProcess::new(65001);
        let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
        n1.remote_as = Some(65002);
        if use_peer_group {
            let mut pg = BgpPeerGroup::new("EBGP");
            pg.password = pw1.map(SecretValue::from);
            bgp1.peer_groups.insert("EBGP".to_string(), pg);
            n1.peer_group = Some("EBGP".to_string());
        } else {
            n1.password = pw1.map(SecretValue::from);
        }
        bgp1.neighbors.insert(n1.peer_ip, n1);
        r1.routing.bgp_processes.push(bgp1);

        let mut r2 = NeutralConfig::new();
        r2.interfaces.insert(
            "Ethernet1".to_string(),
            iface_v4("Ethernet1", "10.0.12.2/30"),
        );
        let mut bgp2 = BgpProcess::new(65002);
        let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
        n2.remote_as = Some(65001);
        n2.password = pw2.map(SecretValue::from);
        bgp2.neighbors.insert(n2.peer_ip, n2);
        r2.routing.bgp_processes.push(bgp2);

        NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2))
    };

    let eval_r1 = |snap: &NetworkSnapshot| -> (String, String) {
        let dp = Dataplane::from_snapshot(snap);
        let table = BgpSessionCompatibilityQuestion::new()
            .with_nodes(vec!["r1".to_string()])
            .execute(&dp);
        let row = &table.rows()[0];
        (
            row.get("status")
                .and_then(AnswerValue::as_str)
                .unwrap_or_default()
                .to_string(),
            row.get("reason")
                .and_then(AnswerValue::as_str)
                .unwrap_or_default()
                .to_string(),
        )
    };

    // Matching direct MD5 passwords -> UNIQUE_MATCH.
    let (st, _) = eval_r1(&build_bgp_snap(Some("s3cr3t"), Some("s3cr3t"), false));
    assert_eq!(st, BgpSessionStatus::UniqueMatch.as_str());

    // Password presence mismatch -> INCOMPATIBLE.
    let (st, reason) = eval_r1(&build_bgp_snap(Some("s3cr3t"), None, false));
    assert_eq!(st, BgpSessionStatus::Incompatible.as_str());
    assert!(reason.contains("presence mismatch"));

    // Password value mismatch -> INCOMPATIBLE.
    let (st, reason) = eval_r1(&build_bgp_snap(Some("s3cr3t"), Some("other"), false));
    assert_eq!(st, BgpSessionStatus::Incompatible.as_str());
    assert!(reason.contains("value mismatch"));

    // Peer-group inherited MD5 password matching & mismatching.
    let (st, _) = eval_r1(&build_bgp_snap(Some("pg-key"), Some("pg-key"), true));
    assert_eq!(st, BgpSessionStatus::UniqueMatch.as_str());
    let (st, reason) = eval_r1(&build_bgp_snap(Some("pg-key"), Some("wrong"), true));
    assert_eq!(st, BgpSessionStatus::Incompatible.as_str());
    assert!(reason.contains("value mismatch"));
}
