//! Integration tests for Zero-Config Resiliency Scanner (`ResiliencyScannerQuestion` /
//! `find_resiliency_issues`), Control-Plane Security Assertions
//! (`ControlPlaneSecurityQuestion`), and Route-Leak Fault Injection
//! (`RouteLeakSimulationQuestion`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, Flow, StartLocation, TcpFlags};
use hier_config_ir::{
    AclAction, DeviceRole, EigrpInterfaceConfig, FhrpProtocol, FirstHopRedundancyGroup, IpPrefix,
    Ipv4Prefix, MlagDomain, NeutralConfig, NeutralDeviceConfig, NeutralInterface, SecurityZone,
    StaticRoute, StaticRouteNextHop, StpConfig, SwitchportMode, ZonePolicyRule,
};
use hier_config_questions::{
    ControlPlaneSecurityKind, ControlPlaneSecurityQuestion, RecoverySloPolicy, ResiliencyIssueKind,
    ResiliencyProbeFlow, ResiliencyScannerQuestion, RouteLeakScenario, RouteLeakSimulationQuestion,
    find_resiliency_issues,
};
use hier_config_topology::{HostEndpoint, Layer1Topology, NetworkSnapshot, NodeInterface};

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse config");
    lower_tree(&tree).expect("lower config")
}

fn ipv4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid ipv4 prefix")
}

fn make_dev(hostname: &str) -> NeutralDeviceConfig {
    let mut dev = NeutralDeviceConfig::from_model(NeutralConfig::new());
    dev.neutral.system.hostname = Some(hostname.to_string());
    dev
}

fn tcp_flow(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(0x02),
    }
}

#[test]
fn spof_bridge_detection_and_table_rendering() {
    let r1 = parse_device(
        Platform::AristaEos,
        "\
hostname r1
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
",
    );
    let r2 = parse_device(
        Platform::AristaEos,
        "\
hostname r2
interface Ethernet1
 no switchport
 ip address 192.0.2.2/30
interface Ethernet2
 no switchport
 ip address 192.0.2.5/30
",
    );
    let r3 = parse_device(
        Platform::AristaEos,
        "\
hostname r3
interface Ethernet1
 no switchport
 ip address 192.0.2.6/30
",
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3);
    let dp = Dataplane::from_snapshot(&snap);

    let issues = find_resiliency_issues(&dp);
    let spofs: Vec<_> = issues
        .iter()
        .filter(|i| i.kind == ResiliencyIssueKind::SinglePointOfFailure)
        .collect();
    assert_eq!(spofs.len(), 2, "chain of 3 routers has 2 bridge links");

    let table = ResiliencyScannerQuestion::new().execute_table(&dp);
    assert_eq!(table.question(), "resiliency_issues");
    assert_eq!(table.len(), issues.len());
}

#[test]
fn mlag_orphan_port_detected_and_cleared_when_remediated() {
    let mut leaf = make_dev("leaf1");
    let mut mlag = MlagDomain {
        domain_id: "DC-LEAF".to_string(),
        local_interface: Some("Vlan4094".to_string()),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(10, 255, 255, 2))),
        peer_link: Some("Port-Channel1000".to_string()),
        member_lags: std::collections::BTreeMap::new(),
        ..MlagDomain::default()
    };
    mlag.member_lags.insert(20, "Port-Channel20".to_string());
    leaf.neutral.switching_mut().mlag = Some(mlag);

    let mut orphan = NeutralInterface::new("Ethernet10");
    orphan.l2_mut().mode = Some(SwitchportMode::Access);
    orphan.l2_mut().access_vlan = Some(100);
    leaf.neutral
        .interfaces
        .insert("Ethernet10".to_string(), orphan);

    let snap_broken = NetworkSnapshot::new().with_device("leaf1", leaf.clone());
    let dp_broken = Dataplane::from_snapshot(&snap_broken);
    let broken_orphans: Vec<_> = find_resiliency_issues(&dp_broken)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::MlagOrphanPort)
        .collect();
    assert_eq!(broken_orphans.len(), 1);
    assert_eq!(broken_orphans[0].resource.as_deref(), Some("Ethernet10"));

    // Remediate: bind Ethernet10 to MLAG Port-Channel20.
    leaf.neutral
        .interfaces
        .get_mut("Ethernet10")
        .expect("eth10")
        .set_bundle_id("Port-Channel20");
    let snap_fixed = NetworkSnapshot::new().with_device("leaf1", leaf);
    let dp_fixed = Dataplane::from_snapshot(&snap_fixed);
    let fixed_orphans: Vec<_> = find_resiliency_issues(&dp_fixed)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::MlagOrphanPort)
        .collect();
    assert!(fixed_orphans.is_empty());
}

#[test]
fn untracked_static_route_detected_and_cleared_with_track_object() {
    let raw_untracked = "\
hostname edge1
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
ip route 198.51.100.0/24 192.0.2.2
";
    let mut dev = parse_device(Platform::AristaEos, raw_untracked);
    let snap_broken = NetworkSnapshot::new().with_device("edge1", dev.clone());
    let dp_broken = Dataplane::from_snapshot(&snap_broken);
    let untracked: Vec<_> = find_resiliency_issues(&dp_broken)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::UntrackedStaticRoute)
        .collect();
    assert_eq!(untracked.len(), 1);

    // Remediate: attach track_id = Some(1)
    for r in &mut dev.neutral.routing.static_routes {
        r.track_id = Some(1);
    }
    let snap_fixed = NetworkSnapshot::new().with_device("edge1", dev);
    let dp_fixed = Dataplane::from_snapshot(&snap_fixed);
    let fixed: Vec<_> = find_resiliency_issues(&dp_fixed)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::UntrackedStaticRoute)
        .collect();
    assert!(fixed.is_empty());
}

#[test]
fn fhrp_stp_trombone_detected_and_cleared_when_aligned() {
    let build_pair = |sw1_vrrp_prio: u16, sw2_vrrp_prio: u16| {
        let mut sw1 = make_dev("sw1");
        sw1.neutral.switching_mut().stp = Some(StpConfig {
            bridge_priority: Some(4096),
            ..StpConfig::default()
        });
        let mut sw1_e1 = NeutralInterface::new("Ethernet1");
        sw1_e1.l2_mut().mode = Some(SwitchportMode::Trunk);
        sw1_e1.l2_mut().allowed_vlans.insert(20);
        sw1.neutral
            .interfaces
            .insert("Ethernet1".to_string(), sw1_e1);
        let mut sw1_v20 = NeutralInterface::new("Vlan20");
        sw1_v20.l3_mut().ipv4_addresses.push(ipv4(10, 20, 0, 2, 24));
        sw1_v20
            .protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 20,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
                priority: sw1_vrrp_prio,
                preempt: true,
                virtual_mac: None,
                auth: None,
            });
        sw1.neutral.interfaces.insert("Vlan20".to_string(), sw1_v20);

        let mut sw2 = make_dev("sw2");
        sw2.neutral.switching_mut().stp = Some(StpConfig {
            bridge_priority: Some(32_768),
            ..StpConfig::default()
        });
        let mut sw2_e1 = NeutralInterface::new("Ethernet1");
        sw2_e1.l2_mut().mode = Some(SwitchportMode::Trunk);
        sw2_e1.l2_mut().allowed_vlans.insert(20);
        sw2.neutral
            .interfaces
            .insert("Ethernet1".to_string(), sw2_e1);
        let mut sw2_v20 = NeutralInterface::new("Vlan20");
        sw2_v20.l3_mut().ipv4_addresses.push(ipv4(10, 20, 0, 3, 24));
        sw2_v20
            .protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 20,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
                priority: sw2_vrrp_prio,
                preempt: true,
                virtual_mac: None,
                auth: None,
            });
        sw2.neutral.interfaces.insert("Vlan20".to_string(), sw2_v20);

        let l1 = Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet1"),
            NodeInterface::new("sw2", "Ethernet1"),
        );
        NetworkSnapshot::new()
            .with_device("sw1", sw1)
            .with_device("sw2", sw2)
            .with_layer1(l1)
    };

    // Misaligned: sw1 is STP root, sw2 is VRRP active.
    let dp_bad = Dataplane::from_snapshot(&build_pair(100, 200));
    let bad: Vec<_> = find_resiliency_issues(&dp_bad)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::FhrpStpTrombone)
        .collect();
    assert_eq!(bad.len(), 1);

    // Aligned: sw1 is both STP root and VRRP active.
    let dp_ok = Dataplane::from_snapshot(&build_pair(200, 100));
    let ok: Vec<_> = find_resiliency_issues(&dp_ok)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::FhrpStpTrombone)
        .collect();
    assert!(ok.is_empty());
}

#[test]
fn asymmetric_stateful_failover_detected_across_dual_firewalls() {
    // Topology:
    //   host-a (192.0.2.10) -- r-left -- fw-a -- r-right -- host-b (198.51.100.10)
    //                                 \-- fw-b --/
    // Forward path from r-left always prefers fw-a (AD 10) over fw-b (AD 20).
    // Reverse path from r-right normally prefers fw-a via link r-right[e1]--fw-a[e2] (AD 10),
    // with floating static backup via fw-b (AD 20).
    // When r-right's direct return link to fw-a fails, forward still tries fw-a? Wait: if fw-a[e2]
    // fails, forward shifts to fw-b too. To create true asymmetry on single-link failure, give
    // r-right two links to fw-a: or give r-left/fw-a a separate return interface!
    // Even simpler: r-left has 1 link to fw-a (10.1.1.0/30) and 1 link to fw-b (10.1.2.0/30).
    // fw-a has 2 links to r-right: e2 (10.2.1.0/30, used for forward) and e3 (10.2.3.0/30, used for return).
    // If link (fw-a[e3] <-> r-right[e3]) fails:
    //   - forward still crosses fw-a via e2 (10.2.1.0/30) and creates a stateful session on fw-a!
    //   - reverse on r-right loses its primary route via 10.2.3.1 (AD 10) and fails over to fw-b (10.2.2.1, AD 20),
    //     where fw-b has NO session for the return packet -> stateful drop + asymmetric firewall bypass!
    let mut r_left = make_dev("r-left");
    let mut rl_lan = NeutralInterface::new("Ethernet0");
    rl_lan.l3_mut().ipv4_addresses.push(ipv4(192, 0, 2, 1, 24));
    let mut rl_fwa = NeutralInterface::new("Ethernet1");
    rl_fwa.l3_mut().ipv4_addresses.push(ipv4(10, 1, 1, 1, 30));
    let mut rl_fwb = NeutralInterface::new("Ethernet2");
    rl_fwb.l3_mut().ipv4_addresses.push(ipv4(10, 1, 2, 1, 30));
    r_left
        .neutral
        .interfaces
        .insert("Ethernet0".to_string(), rl_lan);
    r_left
        .neutral
        .interfaces
        .insert("Ethernet1".to_string(), rl_fwa);
    r_left
        .neutral
        .interfaces
        .insert("Ethernet2".to_string(), rl_fwb);
    r_left.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(198, 51, 100, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)),
        },
        admin_distance: Some(10),
        tag: None,
        track_id: Some(1),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    r_left.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(198, 51, 100, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 2)),
        },
        admin_distance: Some(20),
        tag: None,
        track_id: Some(2),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let allow_trust_to_untrust = Arc::new(
        ZonePolicyRule::new("allow-outbound", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust"),
    );

    let mut fw_a = make_dev("fw-a");
    fw_a.neutral.system.device_role = Some(DeviceRole::Firewall);
    let mut fwa_e1 = NeutralInterface::new("Ethernet1");
    fwa_e1.l3_mut().ipv4_addresses.push(ipv4(10, 1, 1, 2, 30));
    let mut fwa_e2 = NeutralInterface::new("Ethernet2");
    fwa_e2.l3_mut().ipv4_addresses.push(ipv4(10, 2, 1, 1, 30));
    let mut fwa_e3 = NeutralInterface::new("Ethernet3");
    fwa_e3.l3_mut().ipv4_addresses.push(ipv4(10, 2, 3, 1, 30));
    fw_a.neutral
        .interfaces
        .insert("Ethernet1".to_string(), fwa_e1);
    fw_a.neutral
        .interfaces
        .insert("Ethernet2".to_string(), fwa_e2);
    fw_a.neutral
        .interfaces
        .insert("Ethernet3".to_string(), fwa_e3);
    fw_a.neutral.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone {
            name: "trust".to_string(),
            interfaces: ["Ethernet1".to_string()].into_iter().collect(),
            intra_zone_action: AclAction::Permit,
        },
    );
    fw_a.neutral.security_mut().security_zones.insert(
        "untrust".to_string(),
        SecurityZone {
            name: "untrust".to_string(),
            interfaces: ["Ethernet2".to_string(), "Ethernet3".to_string()]
                .into_iter()
                .collect(),
            intra_zone_action: AclAction::Permit,
        },
    );
    fw_a.neutral
        .security_mut()
        .zone_policies
        .push(Arc::clone(&allow_trust_to_untrust));
    fw_a.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(198, 51, 100, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 1, 2)),
        },
        admin_distance: Some(10),
        tag: None,
        track_id: Some(1),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    fw_a.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(192, 0, 2, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
        },
        admin_distance: Some(10),
        tag: None,
        track_id: Some(1),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut fw_b = make_dev("fw-b");
    fw_b.neutral.system.device_role = Some(DeviceRole::Firewall);
    let mut fwb_e1 = NeutralInterface::new("Ethernet1");
    fwb_e1.l3_mut().ipv4_addresses.push(ipv4(10, 1, 2, 2, 30));
    let mut fwb_e2 = NeutralInterface::new("Ethernet2");
    fwb_e2.l3_mut().ipv4_addresses.push(ipv4(10, 2, 2, 1, 30));
    fw_b.neutral
        .interfaces
        .insert("Ethernet1".to_string(), fwb_e1);
    fw_b.neutral
        .interfaces
        .insert("Ethernet2".to_string(), fwb_e2);
    fw_b.neutral.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone {
            name: "trust".to_string(),
            interfaces: ["Ethernet1".to_string()].into_iter().collect(),
            intra_zone_action: AclAction::Permit,
        },
    );
    fw_b.neutral.security_mut().security_zones.insert(
        "untrust".to_string(),
        SecurityZone {
            name: "untrust".to_string(),
            interfaces: ["Ethernet2".to_string()].into_iter().collect(),
            intra_zone_action: AclAction::Permit,
        },
    );
    fw_b.neutral
        .security_mut()
        .zone_policies
        .push(allow_trust_to_untrust);
    fw_b.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(198, 51, 100, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2)),
        },
        admin_distance: Some(10),
        tag: None,
        track_id: Some(1),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    fw_b.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(192, 0, 2, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 1)),
        },
        admin_distance: Some(10),
        tag: None,
        track_id: Some(1),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut r_right = make_dev("r-right");
    let mut rr_lan = NeutralInterface::new("Ethernet0");
    rr_lan
        .l3_mut()
        .ipv4_addresses
        .push(ipv4(198, 51, 100, 1, 24));
    let mut rr_fwa = NeutralInterface::new("Ethernet1");
    rr_fwa.l3_mut().ipv4_addresses.push(ipv4(10, 2, 1, 2, 30));
    let mut rr_fwb = NeutralInterface::new("Ethernet2");
    rr_fwb.l3_mut().ipv4_addresses.push(ipv4(10, 2, 2, 2, 30));
    let mut rr_fwa_ret = NeutralInterface::new("Ethernet3");
    rr_fwa_ret
        .l3_mut()
        .ipv4_addresses
        .push(ipv4(10, 2, 3, 2, 30));
    r_right
        .neutral
        .interfaces
        .insert("Ethernet0".to_string(), rr_lan);
    r_right
        .neutral
        .interfaces
        .insert("Ethernet1".to_string(), rr_fwa);
    r_right
        .neutral
        .interfaces
        .insert("Ethernet2".to_string(), rr_fwb);
    r_right
        .neutral
        .interfaces
        .insert("Ethernet3".to_string(), rr_fwa_ret);
    r_right.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(192, 0, 2, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 3, 1)),
        },
        admin_distance: Some(10),
        tag: None,
        track_id: Some(1),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    r_right.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(192, 0, 2, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 2, 1)),
        },
        admin_distance: Some(20),
        tag: None,
        track_id: Some(2),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let host_a = HostEndpoint::new("host-a", "eth0")
        .with_ipv4(ipv4(192, 0, 2, 10, 24))
        .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1));
    let host_b = HostEndpoint::new("host-b", "eth0")
        .with_ipv4(ipv4(198, 51, 100, 10, 24))
        .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1));

    let snap = NetworkSnapshot::new()
        .with_device("r-left", r_left)
        .with_device("fw-a", fw_a)
        .with_device("fw-b", fw_b)
        .with_device("r-right", r_right)
        .with_host(host_a)
        .with_host(host_b);
    let dp = Dataplane::from_snapshot(&snap);

    let flow = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        50_000,
        443,
    );
    let issues = ResiliencyScannerQuestion::new()
        .with_probe_flow(ResiliencyProbeFlow::new(
            StartLocation::node_vrf("host-a", "default"),
            flow,
        ))
        .execute(&dp);
    let asym: Vec<_> = issues
        .iter()
        .filter(|i| i.kind == ResiliencyIssueKind::AsymmetricStatefulFailover)
        .collect();
    assert!(
        !asym.is_empty(),
        "expected AsymmetricStatefulFailover when fw-a return link fails: {issues:?}"
    );
}

#[test]
fn recovery_slo_policy_checks_ospf_and_bgp_timers_and_passes_with_bfd() {
    let slow_router = parse_device(
        Platform::CiscoIos,
        "\
hostname r-slow
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
router ospf 1
 network 192.0.2.0 0.0.0.3 area 0
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
",
    );
    let snap_slow = NetworkSnapshot::new().with_device("r-slow", slow_router);
    let dp_slow = Dataplane::from_snapshot(&snap_slow);
    let slo = RecoverySloPolicy::new("voice-failover", 1_000, 2_000);
    let slow_violations: Vec<_> = ResiliencyScannerQuestion::new()
        .with_recovery_policy(slo.clone())
        .execute(&dp_slow)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::RecoveryTimerViolation)
        .collect();
    assert_eq!(slow_violations.len(), 2);

    // Enable BFD (250ms x 3 = 750ms <= 1000ms, + 500ms = 1250ms <= 2000ms).
    let fast_router = parse_device(
        Platform::CiscoIos,
        "\
hostname r-fast
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 bfd interval 250 min_rx 250 multiplier 3
 ip ospf bfd
router ospf 1
 network 192.0.2.0 0.0.0.3 area 0
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 fall-over bfd
",
    );
    let snap_fast = NetworkSnapshot::new().with_device("r-fast", fast_router);
    let dp_fast = Dataplane::from_snapshot(&snap_fast);
    let fast_violations: Vec<_> = ResiliencyScannerQuestion::new()
        .with_recovery_policy(slo)
        .execute(&dp_fast)
        .into_iter()
        .filter(|i| i.kind == ResiliencyIssueKind::RecoveryTimerViolation)
        .collect();
    assert!(
        fast_violations.is_empty(),
        "BFD-enabled router should satisfy SLO: {fast_violations:?}"
    );
}

#[test]
fn post_failover_capacity_violation_detects_10g_to_100m_backup_failover() {
    let mut r1 = make_dev("r1");
    let mut r1_pri = NeutralInterface::new("TenGigabitEthernet0/1");
    r1_pri.l3_mut().ipv4_addresses.push(ipv4(10, 0, 1, 1, 30));
    r1_pri.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
        bandwidth_kbps: Some(10_000_000), // 10 Gbps
        ..EigrpInterfaceConfig::default()
    });
    let mut r1_bak = NeutralInterface::new("FastEthernet0/1");
    r1_bak.l3_mut().ipv4_addresses.push(ipv4(10, 0, 2, 1, 30));
    r1_bak.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
        bandwidth_kbps: Some(100_000), // 100 Mbps
        ..EigrpInterfaceConfig::default()
    });
    let mut r1_lan = NeutralInterface::new("Ethernet0");
    r1_lan.l3_mut().ipv4_addresses.push(ipv4(192, 0, 2, 1, 24));
    r1.neutral
        .interfaces
        .insert("TenGigabitEthernet0/1".to_string(), r1_pri);
    r1.neutral
        .interfaces
        .insert("FastEthernet0/1".to_string(), r1_bak);
    r1.neutral
        .interfaces
        .insert("Ethernet0".to_string(), r1_lan);
    r1.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(198, 51, 100, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        },
        admin_distance: Some(10),
        tag: None,
        track_id: Some(1),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    r1.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: IpPrefix::V4(ipv4(198, 51, 100, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)),
        },
        admin_distance: Some(20),
        tag: None,
        track_id: Some(2),
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let mut r2 = make_dev("r2");
    let mut r2_pri = NeutralInterface::new("TenGigabitEthernet0/1");
    r2_pri.l3_mut().ipv4_addresses.push(ipv4(10, 0, 1, 2, 30));
    let mut r2_bak = NeutralInterface::new("FastEthernet0/1");
    r2_bak.l3_mut().ipv4_addresses.push(ipv4(10, 0, 2, 2, 30));
    let mut r2_lan = NeutralInterface::new("Ethernet0");
    r2_lan
        .l3_mut()
        .ipv4_addresses
        .push(ipv4(198, 51, 100, 1, 24));
    r2.neutral
        .interfaces
        .insert("TenGigabitEthernet0/1".to_string(), r2_pri);
    r2.neutral
        .interfaces
        .insert("FastEthernet0/1".to_string(), r2_bak);
    r2.neutral
        .interfaces
        .insert("Ethernet0".to_string(), r2_lan);

    let host_a = HostEndpoint::new("host-a", "eth0")
        .with_ipv4(ipv4(192, 0, 2, 10, 24))
        .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1));
    let host_b = HostEndpoint::new("host-b", "eth0")
        .with_ipv4(ipv4(198, 51, 100, 10, 24))
        .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1));

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_host(host_a)
        .with_host(host_b);
    let dp = Dataplane::from_snapshot(&snap);

    let flow = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        40_000,
        443,
    );

    let issues = ResiliencyScannerQuestion::new()
        .with_min_bandwidth_bps(1_000_000_000) // Require >= 1 Gbps after failover
        .with_probe_flow(ResiliencyProbeFlow::new(
            StartLocation::node_vrf("host-a", "default"),
            flow,
        ))
        .execute(&dp);
    let cap: Vec<_> = issues
        .iter()
        .filter(|i| i.kind == ResiliencyIssueKind::PostFailoverCapacityViolation)
        .collect();
    assert!(
        !cap.is_empty(),
        "10G->100M failover should violate 1 Gbps threshold: {issues:?}"
    );
}

#[test]
fn control_plane_security_audits_unhardened_and_passes_hardened_ebgp() {
    let r1_weak = parse_device(
        Platform::CiscoIos,
        "\
hostname r1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
",
    );
    let r2_weak = parse_device(
        Platform::CiscoIos,
        "\
hostname r2
interface GigabitEthernet0/1
 ip address 192.0.2.2 255.255.255.252
router bgp 65002
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 password $HC_HMAC$0123456789abcdef
",
    );
    let snap_weak = NetworkSnapshot::new()
        .with_device("r1", r1_weak)
        .with_device("r2", r2_weak);
    let q = ControlPlaneSecurityQuestion::new();
    let weak_findings = q.execute(&snap_weak);
    let weak_kinds: BTreeSet<ControlPlaneSecurityKind> =
        weak_findings.iter().map(|f| f.kind).collect();
    assert!(weak_kinds.contains(&ControlPlaneSecurityKind::MissingBgpMaxPrefix));
    assert!(weak_kinds.contains(&ControlPlaneSecurityKind::MissingBgpAuth));
    assert!(weak_kinds.contains(&ControlPlaneSecurityKind::MismatchedBgpAuth));
    assert!(weak_kinds.contains(&ControlPlaneSecurityKind::MissingEbgpImportPolicy));
    assert!(weak_kinds.contains(&ControlPlaneSecurityKind::MissingEbgpExportPolicy));
    assert!(weak_kinds.contains(&ControlPlaneSecurityKind::MissingControlPlanePolicy));

    let table = q.execute_table(&snap_weak);
    assert_eq!(table.question(), "control_plane_security");
    assert_eq!(table.len(), weak_findings.len());

    // Hardened configs on both sides -> zero findings!
    let r1_hardened = parse_device(
        Platform::CiscoIos,
        "\
hostname r1
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip access-group PROTECT_RE in
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
ip access-list extended PROTECT_RE
 permit tcp any any eq 179
 deny ip any any
route-map EBGP_IN permit 10
route-map EBGP_OUT permit 10
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 password $HC_HMAC$0123456789abcdef
 neighbor 192.0.2.2 maximum-prefix 1000
 neighbor 192.0.2.2 route-map EBGP_IN in
 neighbor 192.0.2.2 route-map EBGP_OUT out
control-plane
 service-policy input COPP_POLICY
",
    );
    let r2_hardened = parse_device(
        Platform::CiscoIos,
        "\
hostname r2
interface GigabitEthernet0/1
 ip address 192.0.2.2 255.255.255.252
route-map EBGP_IN permit 10
route-map EBGP_OUT permit 10
router bgp 65002
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.1 password $HC_HMAC$0123456789abcdef
 neighbor 192.0.2.1 maximum-prefix 1000
 neighbor 192.0.2.1 route-map EBGP_IN in
 neighbor 192.0.2.1 route-map EBGP_OUT out
control-plane
 service-policy input COPP_POLICY
",
    );
    let snap_hardened = NetworkSnapshot::new()
        .with_device("r1", r1_hardened)
        .with_device("r2", r2_hardened);
    let hardened_findings = q.execute(&snap_hardened);
    assert!(
        hardened_findings.is_empty(),
        "hardened routers should have zero security findings: {hardened_findings:?}"
    );
}

#[test]
fn route_leak_simulation_propagates_across_as_when_unfiltered_and_is_contained_when_filtered() {
    let core_raw = "\
hostname core
interface Ethernet1
 no switchport
 ip address 192.0.2.2/30
router bgp 65001
 router-id 10.255.0.2
 neighbor 192.0.2.1 remote-as 65001
";
    let edge_open_raw = "\
hostname edge
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
interface Ethernet2
 no switchport
 ip address 198.51.100.1/30
router bgp 65001
 router-id 10.255.0.1
 neighbor 192.0.2.2 remote-as 65001
 neighbor 192.0.2.2 next-hop-self
 neighbor 198.51.100.2 remote-as 65500
";
    let snap_open = NetworkSnapshot::new()
        .with_device("edge", parse_device(Platform::AristaEos, edge_open_raw))
        .with_device("core", parse_device(Platform::AristaEos, core_raw));
    let dp_open = Dataplane::from_snapshot(&snap_open);

    // 1. Unfiltered RFC 1918 leak propagates from edge to core!
    let sim_rfc1918 =
        RouteLeakSimulationQuestion::new("edge", RouteLeakScenario::rfc1918_default())
            .with_peer_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
    let radius_open = sim_rfc1918.execute(&dp_open);
    assert!(!radius_open.contained);
    assert_eq!(
        radius_open.affected_devices,
        vec!["core".to_string(), "edge".to_string()]
    );
    let table_open = sim_rfc1918.execute_table(&dp_open);
    assert_eq!(table_open.question(), "route_leak_simulation");
    assert_eq!(table_open.len(), 2);

    // 2. Unfiltered more-specific /24 hijack also propagates!
    let hijack_prefix = IpPrefix::V4(ipv4(203, 0, 113, 0, 24));
    let sim_hijack = RouteLeakSimulationQuestion::new(
        "edge",
        RouteLeakScenario::MoreSpecificHijack {
            prefix: hijack_prefix,
        },
    )
    .with_peer_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
    let radius_hijack = sim_hijack.execute(&dp_open);
    assert!(!radius_hijack.contained);
    assert!(radius_hijack.affected_devices.contains(&"core".to_string()));

    // 3. Filtered edge blocks RFC 1918, default, and hijacked /24 on ingress -> contained!
    let edge_filtered_raw = "\
hostname edge
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
interface Ethernet2
 no switchport
 ip address 198.51.100.1/30
ip prefix-list EDGE_GUARD seq 10 deny 0.0.0.0/0
ip prefix-list EDGE_GUARD seq 20 deny 10.0.0.0/8 le 32
ip prefix-list EDGE_GUARD seq 30 deny 203.0.113.0/24
ip prefix-list EDGE_GUARD seq 40 permit 0.0.0.0/0 le 32
route-map EBGP_IN permit 10
 match ip address prefix-list EDGE_GUARD
router bgp 65001
 router-id 10.255.0.1
 neighbor 192.0.2.2 remote-as 65001
 neighbor 192.0.2.2 next-hop-self
 neighbor 198.51.100.2 remote-as 65500
 neighbor 198.51.100.2 route-map EBGP_IN in
";
    let snap_filtered = NetworkSnapshot::new()
        .with_device("edge", parse_device(Platform::AristaEos, edge_filtered_raw))
        .with_device("core", parse_device(Platform::AristaEos, core_raw));
    let dp_filtered = Dataplane::from_snapshot(&snap_filtered);

    let radius_rfc1918_ok = sim_rfc1918.execute(&dp_filtered);
    assert!(radius_rfc1918_ok.contained);
    assert!(radius_rfc1918_ok.affected_devices.is_empty());

    let radius_hijack_ok = sim_hijack.execute(&dp_filtered);
    assert!(radius_hijack_ok.contained);
    assert!(radius_hijack_ok.affected_devices.is_empty());

    let sim_default = RouteLeakSimulationQuestion::new("edge", RouteLeakScenario::DefaultRouteLeak)
        .with_peer_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)));
    let radius_default_ok = sim_default.execute(&dp_filtered);
    assert!(radius_default_ok.contained);
    assert!(radius_default_ok.affected_devices.is_empty());

    // 4. Quarantine boundary: edge accepts route locally, blocks export to core -> contained in {"edge"}!
    let edge_quarantine_raw = "\
hostname edge
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
interface Ethernet2
 no switchport
 ip address 198.51.100.1/30
route-map DENY_ALL deny 10
router bgp 65001
 router-id 10.255.0.1
 neighbor 192.0.2.2 remote-as 65001
 neighbor 192.0.2.2 route-map DENY_ALL out
 neighbor 198.51.100.2 remote-as 65500
";
    let snap_quarantine = NetworkSnapshot::new()
        .with_device(
            "edge",
            parse_device(Platform::AristaEos, edge_quarantine_raw),
        )
        .with_device("core", parse_device(Platform::AristaEos, core_raw));
    let dp_quarantine = Dataplane::from_snapshot(&snap_quarantine);
    let sim_quarantine =
        RouteLeakSimulationQuestion::new("edge", RouteLeakScenario::DefaultRouteLeak)
            .with_peer_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
            .with_quarantine_nodes(["edge".to_string()].into_iter().collect());
    let radius_quarantine = sim_quarantine.execute(&dp_quarantine);
    assert!(radius_quarantine.contained);
    assert_eq!(radius_quarantine.affected_devices, vec!["edge".to_string()]);
}
