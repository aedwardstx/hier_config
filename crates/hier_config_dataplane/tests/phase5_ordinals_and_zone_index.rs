//! Phase 5 TDD tests: `DataplaneInterner` `u32` ordinals, cached `ZonePolicyIndex`,
//! `PackedVrfRib` LPM provenance helper, `CompactVisitKey` loop detection, and
//! `next_hop_iface` population.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_dataplane::{
    Dataplane, FlowDisposition, L7AssumptionMode, PacketMeta, StartLocation, TraceHopStep,
    TracerouteEngine, UrpfConfig, UrpfMode,
};
use hier_config_forwarding::{
    ZonePolicyIndex, evaluate_zone_pair_full_with_index, evaluate_zone_pair_full_with_meta,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, FirewallSessionConfig, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix,
    NeutralConfig, NeutralDeviceConfig, NeutralInterface, OspfNetwork, OspfProcess, PortRange,
    ResidualConfig, SecurityConfig, SecurityZone, StaticRoute, StaticRouteNextHop, ZonePolicyRule,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_symbolic::{Flow, TcpFlags};
use hier_config_topology::NetworkSnapshot;

fn make_iface(name: &str, v4: Option<&str>, v6: Option<&str>) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    if let Some(p) = v4 {
        iface = iface.with_ipv4_address(p.parse::<Ipv4Prefix>().expect("valid v4"));
    }
    if let Some(p) = v6 {
        iface = iface.with_ipv6_address(p.parse::<Ipv6Prefix>().expect("valid v6"));
    }
    iface
}

fn with_dev(snap: NetworkSnapshot, name: &str, cfg: NeutralConfig) -> NetworkSnapshot {
    snap.with_device(
        name,
        NeutralDeviceConfig::new(cfg, ResidualConfig::default()),
    )
}

fn static_ip(prefix: IpPrefix, address: IpAddr) -> StaticRoute {
    StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix,
        next_hop: StaticRouteNextHop::Ip { address },
        admin_distance: Some(1),
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

const fn tcp_flow(src_ip: IpAddr, dst_ip: IpAddr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip,
        dst_ip,
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

#[test]
#[expect(clippy::too_many_lines)]
fn zone_policy_index_cached_parity_and_memory_stats() {
    let mut cfg = NeutralConfig::new();
    cfg.interfaces.insert(
        "ge-0/0/0".to_string(),
        make_iface("ge-0/0/0", Some("10.1.0.1/24"), None),
    );
    cfg.interfaces.insert(
        "ge-0/0/1".to_string(),
        make_iface("ge-0/0/1", Some("10.2.0.1/24"), None),
    );

    let mut sec = SecurityConfig {
        firewall_sessions: FirewallSessionConfig {
            enabled: true,
            match_return_flows: true,
            ..FirewallSessionConfig::default()
        },
        ..SecurityConfig::default()
    };
    let mut trust = SecurityZone::new("trust");
    trust.interfaces.insert("ge-0/0/0".to_string());
    let mut untrust = SecurityZone::new("untrust");
    untrust.interfaces.insert("ge-0/0/1".to_string());
    let mut self_zone = SecurityZone::new("SELF");
    self_zone.intra_zone_action = AclAction::Permit;
    sec.security_zones.insert("trust".to_string(), trust);
    sec.security_zones.insert("untrust".to_string(), untrust);
    sec.security_zones.insert("SELF".to_string(), self_zone);

    // Add 15 unrelated zones + rules to verify O(|applicable|) filtering.
    for i in 0..15 {
        let zname = format!("zone_{i}");
        sec.security_zones
            .insert(zname.clone(), SecurityZone::new(&zname));
        let mut r = ZonePolicyRule::new(format!("unrelated_{i}"), AclAction::Deny);
        r.src_zones.insert(zname);
        r.dst_zones.insert(format!("zone_{}", (i + 1) % 15));
        sec.zone_policies.push(Arc::new(r));
    }

    // Specific permit rule with L7 application predicate.
    let mut l7_rule = ZonePolicyRule::new("allow-web-app", AclAction::Permit);
    l7_rule.src_zones.insert("trust".to_string());
    l7_rule.dst_zones.insert("untrust".to_string());
    l7_rule.applications.insert("custom-l7-saas".to_string());
    l7_rule.stateful = true;
    sec.zone_policies.push(Arc::new(l7_rule));

    // Wildcard fallback rule for trust -> any.
    let mut wildcard_rule = ZonePolicyRule::new("allow-tcp-443", AclAction::Permit);
    wildcard_rule.src_zones.insert("trust".to_string());
    wildcard_rule.dst_zones.insert("any".to_string());
    wildcard_rule
        .extras_mut()
        .ip_protocols
        .push(IpProtocol::Tcp);
    wildcard_rule
        .extras_mut()
        .dst_ports
        .push(PortRange::single(443));
    wildcard_rule.stateful = true;
    sec.zone_policies.push(Arc::new(wildcard_rule));

    cfg.security = Some(Box::new(sec).into());

    let snap = with_dev(NetworkSnapshot::new(), "fw1", cfg);
    let dp = Dataplane::from_snapshot(&snap);

    assert_eq!(dp.memory_stats().zone_policy_index_bytes, 0);
    let idx = dp
        .zone_policy_index("fw1")
        .expect("fw1 should have a cached ZonePolicyIndex");
    assert!(dp.memory_stats().zone_policy_index_bytes > 0);
    assert_eq!(idx.interface_zone("ge-0/0/0"), Some("trust"));
    assert_eq!(idx.interface_zone("ge-0/0/1"), Some("untrust"));

    let flow = tcp_flow(
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 20)),
        50000,
        443,
    );
    let meta = PacketMeta::default();
    let fw_cfg = &dp.snapshot().device("fw1").expect("fw1").neutral;

    for l7_mode in [
        None,
        Some(L7AssumptionMode::Optimistic),
        Some(L7AssumptionMode::Conservative),
    ] {
        let baseline = evaluate_zone_pair_full_with_meta(
            Some(dp.snapshot()),
            "fw1",
            fw_cfg,
            "trust",
            "untrust",
            flow,
            meta,
            None,
            Some(dp.snapshot().resolutions()),
            None,
            l7_mode,
        );
        let indexed = evaluate_zone_pair_full_with_index(
            Some(dp.snapshot()),
            "fw1",
            fw_cfg,
            idx,
            "trust",
            "untrust",
            flow,
            meta,
            None,
            Some(dp.snapshot().resolutions()),
            None,
            l7_mode,
        );
        assert_eq!(baseline, indexed, "mismatch for l7_mode={l7_mode:?}");
    }

    let standalone = ZonePolicyIndex::from_config(fw_cfg);
    assert!(standalone.approx_bytes() > 0);
}

#[test]
fn lookup_lpm_route_provenance_prefers_specific_prefix_without_unpacking_ribs() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        make_iface(
            "GigabitEthernet0/0",
            Some("10.0.12.1/30"),
            Some("2001:db8:12::1/64"),
        ),
    );
    r1.routing_mut().static_routes.push(static_ip(
        IpPrefix::V4("0.0.0.0/0".parse().expect("v4")),
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
    ));
    r1.routing_mut().static_routes.push(static_ip(
        IpPrefix::V6("::/0".parse().expect("v6")),
        IpAddr::V6("2001:db8:12::2".parse().expect("v6")),
    ));
    r1.routing_mut().static_routes.push(static_ip(
        IpPrefix::V6("2001:db8:50::/64".parse().expect("v6")),
        IpAddr::V6("2001:db8:12::2".parse().expect("v6")),
    ));

    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    ospf1.networks.push(OspfNetwork {
        prefix: "10.0.12.0/30".parse().expect("v4"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(ospf1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        make_iface(
            "GigabitEthernet0/0",
            Some("10.0.12.2/30"),
            Some("2001:db8:12::2/64"),
        ),
    );
    r2.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        make_iface(
            "GigabitEthernet0/1",
            Some("10.50.0.1/24"),
            Some("2001:db8:50::1/64"),
        ),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    ospf2.networks.push(OspfNetwork {
        prefix: "10.0.12.0/30".parse().expect("v4"),
        area: 0,
    });
    ospf2.networks.push(OspfNetwork {
        prefix: "10.50.0.0/24".parse().expect("v4"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(ospf2);

    let snap = with_dev(with_dev(NetworkSnapshot::new(), "r1", r1), "r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    assert!(!dp.has_unpacked_ribs());

    let hit_v4 =
        dp.lookup_lpm_route_provenance("r1", DEFAULT_VRF, IpAddr::V4(Ipv4Addr::new(10, 50, 0, 42)));
    assert_eq!(
        hit_v4,
        Some((
            IpPrefix::V4("10.50.0.0/24".parse().expect("v4")),
            RouteProtocol::Ospf
        ))
    );

    let default_v4 = dp.lookup_lpm_route_provenance(
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
    );
    assert_eq!(
        default_v4,
        Some((
            IpPrefix::V4("0.0.0.0/0".parse().expect("v4")),
            RouteProtocol::Static
        ))
    );

    let hit_v6 = dp.lookup_lpm_route_provenance(
        "r1",
        DEFAULT_VRF,
        IpAddr::V6("2001:db8:50::99".parse::<Ipv6Addr>().expect("v6")),
    );
    assert_eq!(
        hit_v6,
        Some((
            IpPrefix::V6("2001:db8:50::/64".parse().expect("v6")),
            RouteProtocol::Static
        ))
    );

    assert!(
        !dp.has_unpacked_ribs(),
        "lookup_lpm_route_provenance must not unpack VrfRib"
    );
}

#[test]
fn transmitted_steps_populate_next_hop_iface_and_loop_and_failure_mask_work() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        make_iface("GigabitEthernet0/0", Some("10.0.12.1/30"), None),
    );
    r1.routing_mut().static_routes.push(static_ip(
        IpPrefix::V4("10.99.0.0/24".parse().expect("v4")),
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
    ));

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/1".to_string(),
        make_iface("GigabitEthernet0/1", Some("10.0.12.2/30"), None),
    );
    r2.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", Some("10.99.0.1/24"), None),
    );

    let snap = with_dev(with_dev(NetworkSnapshot::new(), "r1", r1), "r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let flow = tcp_flow(
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
        12345,
        80,
    );
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);

    let mut saw_transmitted = false;
    for hop in &traces[0].hops {
        for step in &hop.steps {
            if let TraceHopStep::Transmitted {
                egress_iface,
                next_hop_node,
                next_hop_iface,
            } = step
            {
                saw_transmitted = true;
                assert_eq!(egress_iface, "GigabitEthernet0/0");
                assert_eq!(next_hop_node, "r2");
                assert_eq!(next_hop_iface, "GigabitEthernet0/1");
            }
        }
    }
    assert!(saw_transmitted);

    let fail_nodes = BTreeSet::from(["r2".to_string()]);
    let fail_edges = BTreeSet::new();
    let failed_traces = TracerouteEngine::new(&dp)
        .with_failure_mask(&fail_nodes, &fail_edges)
        .trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), flow);
    assert_eq!(failed_traces.len(), 1);
    assert_ne!(failed_traces[0].disposition, FlowDisposition::Accepted);

    let urpf = UrpfConfig::new()
        .with_default_mode(UrpfMode::Loose)
        .with_interface_mode("r1", "GigabitEthernet0/0", UrpfMode::Strict);
    assert_eq!(urpf.mode_for("r1", "GigabitEthernet0/0"), UrpfMode::Strict);
    assert_eq!(urpf.mode_for("r2", "GigabitEthernet0/1"), UrpfMode::Loose);
}

#[test]
fn compact_visit_key_detects_forwarding_loop() {
    let mut r1 = NeutralConfig::new();
    r1.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        make_iface("GigabitEthernet0/0", Some("10.0.12.1/30"), None),
    );
    r1.routing_mut().static_routes.push(static_ip(
        IpPrefix::V4("192.0.2.0/24".parse().expect("v4")),
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
    ));

    let mut r2 = NeutralConfig::new();
    r2.interfaces.insert(
        "GigabitEthernet0/0".to_string(),
        make_iface("GigabitEthernet0/0", Some("10.0.12.2/30"), None),
    );
    r2.routing_mut().static_routes.push(static_ip(
        IpPrefix::V4("192.0.2.0/24".parse().expect("v4")),
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
    ));

    let snap = with_dev(with_dev(NetworkSnapshot::new(), "r1", r1), "r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let flow = tcp_flow(
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        10000,
        443,
    );
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Loop);
}
