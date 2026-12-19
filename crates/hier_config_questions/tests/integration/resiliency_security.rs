//! Integration tests for Zero-Config Resiliency Scanner (`ResiliencyScannerQuestion` /
//! `find_resiliency_issues`), Control-Plane Security Assertions
//! (`ControlPlaneSecurityQuestion`), and Route-Leak Fault Injection
//! (`RouteLeakSimulationQuestion`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::{Dataplane, StartLocation};
use hier_config_ir::{
    AclAction, DeviceRole, EigrpInterfaceConfig, FhrpProtocol, FirstHopRedundancyGroup, IpPrefix,
    Ipv4Prefix, MlagDomain, NeutralDeviceConfig, NeutralInterface, SecurityZone, StaticRoute,
    StpConfig, SwitchportMode, ZonePolicyRule,
};
use hier_config_questions::{
    ControlPlaneSecurityKind, ControlPlaneSecurityQuestion, RecoverySloPolicy, ResiliencyIssueKind,
    ResiliencyProbeFlow, ResiliencyScannerQuestion, RouteLeakScenario, RouteLeakSimulationQuestion,
    find_resiliency_issues,
};
use hier_config_topology::{Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    add_v4, host_v4, iface_v4, named_config, parse_device, static_route_v4_ad,
    tcp_syn_flow as tcp_flow, v4 as ipv4,
};

fn make_dev(hostname: &str) -> NeutralDeviceConfig {
    NeutralDeviceConfig::from_model(named_config(hostname))
}

fn issues_of(
    dp: &Dataplane,
    kind: ResiliencyIssueKind,
) -> Vec<hier_config_questions::ResiliencyIssue> {
    find_resiliency_issues(dp)
        .into_iter()
        .filter(|i| i.kind == kind)
        .collect()
}

fn make_zone(name: &str, ifaces: &[&str]) -> SecurityZone {
    SecurityZone {
        name: name.to_string(),
        interfaces: ifaces.iter().map(|s| (*s).to_string()).collect(),
        intra_zone_action: AclAction::Permit,
    }
}

fn tracked_route(prefix: Ipv4Prefix, nh: Ipv4Addr, ad: u8, track_id: u32) -> StaticRoute {
    StaticRoute {
        track_id: Some(track_id),
        ..static_route_v4_ad(prefix, nh, Some(ad))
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
    let broken_orphans = issues_of(
        &Dataplane::from_snapshot(&snap_broken),
        ResiliencyIssueKind::MlagOrphanPort,
    );
    assert_eq!(broken_orphans.len(), 1);
    assert_eq!(broken_orphans[0].resource.as_deref(), Some("Ethernet10"));

    // Remediate: bind Ethernet10 to MLAG Port-Channel20.
    leaf.neutral
        .interfaces
        .get_mut("Ethernet10")
        .expect("eth10")
        .set_bundle_id("Port-Channel20");
    let snap_fixed = NetworkSnapshot::new().with_device("leaf1", leaf);
    assert!(
        issues_of(
            &Dataplane::from_snapshot(&snap_fixed),
            ResiliencyIssueKind::MlagOrphanPort
        )
        .is_empty()
    );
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
    assert_eq!(
        issues_of(
            &Dataplane::from_snapshot(&snap_broken),
            ResiliencyIssueKind::UntrackedStaticRoute
        )
        .len(),
        1
    );

    // Remediate: attach track_id = Some(1)
    for r in &mut dev.neutral.routing.static_routes {
        r.track_id = Some(1);
    }
    let snap_fixed = NetworkSnapshot::new().with_device("edge1", dev);
    assert!(
        issues_of(
            &Dataplane::from_snapshot(&snap_fixed),
            ResiliencyIssueKind::UntrackedStaticRoute
        )
        .is_empty()
    );
}

#[test]
fn fhrp_stp_trombone_detected_and_cleared_when_aligned() {
    let mk_sw = |name: &str, stp_prio: u16, cidr: &str, vrrp_prio: u16| {
        let mut sw = make_dev(name);
        sw.neutral.switching_mut().stp = Some(StpConfig {
            bridge_priority: Some(stp_prio),
            ..StpConfig::default()
        });
        let mut e1 = NeutralInterface::new("Ethernet1");
        e1.l2_mut().mode = Some(SwitchportMode::Trunk);
        e1.l2_mut().allowed_vlans.insert(20);
        sw.neutral.interfaces.insert("Ethernet1".to_string(), e1);
        let mut v20 = iface_v4("Vlan20", cidr);
        v20.protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 20,
                virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
                priority: vrrp_prio,
                preempt: true,
                auth: None,
                virtual_mac: None,
            });
        sw.neutral.interfaces.insert("Vlan20".to_string(), v20);
        sw
    };
    let build_pair = |sw1_vrrp_prio: u16, sw2_vrrp_prio: u16| {
        let l1 = Layer1Topology::new().with_bidirectional_edge(
            NodeInterface::new("sw1", "Ethernet1"),
            NodeInterface::new("sw2", "Ethernet1"),
        );
        NetworkSnapshot::new()
            .with_device("sw1", mk_sw("sw1", 4096, "10.20.0.2/24", sw1_vrrp_prio))
            .with_device("sw2", mk_sw("sw2", 32_768, "10.20.0.3/24", sw2_vrrp_prio))
            .with_layer1(l1)
    };

    // Misaligned: sw1 is STP root, sw2 is VRRP active.
    assert_eq!(
        issues_of(
            &Dataplane::from_snapshot(&build_pair(100, 200)),
            ResiliencyIssueKind::FhrpStpTrombone
        )
        .len(),
        1
    );

    // Aligned: sw1 is both STP root and VRRP active.
    assert!(
        issues_of(
            &Dataplane::from_snapshot(&build_pair(200, 100)),
            ResiliencyIssueKind::FhrpStpTrombone
        )
        .is_empty()
    );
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
    for (n, c) in [
        ("Ethernet0", "192.0.2.1/24"),
        ("Ethernet1", "10.1.1.1/30"),
        ("Ethernet2", "10.1.2.1/30"),
    ] {
        add_v4(&mut r_left.neutral, n, c);
    }
    r_left.neutral.routing.static_routes.extend([
        tracked_route(ipv4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 1, 1, 2), 10, 1),
        tracked_route(ipv4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 1, 2, 2), 20, 2),
    ]);

    let allow_trust_to_untrust = Arc::new(
        ZonePolicyRule::new("allow-outbound", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust"),
    );

    let mk_fw =
        |name: &str, ifaces: &[(&str, &str)], untrust_ifs: &[&str], routes: [StaticRoute; 2]| {
            let mut fw = make_dev(name);
            fw.neutral.system.device_role = Some(DeviceRole::Firewall);
            for &(n, c) in ifaces {
                add_v4(&mut fw.neutral, n, c);
            }
            fw.neutral
                .security_mut()
                .security_zones
                .insert("trust".to_string(), make_zone("trust", &["Ethernet1"]));
            fw.neutral
                .security_mut()
                .security_zones
                .insert("untrust".to_string(), make_zone("untrust", untrust_ifs));
            fw.neutral
                .security_mut()
                .zone_policies
                .push(Arc::clone(&allow_trust_to_untrust));
            fw.neutral.routing.static_routes.extend(routes);
            fw
        };
    let fw_a = mk_fw(
        "fw-a",
        &[
            ("Ethernet1", "10.1.1.2/30"),
            ("Ethernet2", "10.2.1.1/30"),
            ("Ethernet3", "10.2.3.1/30"),
        ],
        &["Ethernet2", "Ethernet3"],
        [
            tracked_route(ipv4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 2, 1, 2), 10, 1),
            tracked_route(ipv4(192, 0, 2, 0, 24), Ipv4Addr::new(10, 1, 1, 1), 10, 1),
        ],
    );
    let fw_b = mk_fw(
        "fw-b",
        &[("Ethernet1", "10.1.2.2/30"), ("Ethernet2", "10.2.2.1/30")],
        &["Ethernet2"],
        [
            tracked_route(ipv4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 2, 2, 2), 10, 1),
            tracked_route(ipv4(192, 0, 2, 0, 24), Ipv4Addr::new(10, 1, 2, 1), 10, 1),
        ],
    );

    let mut r_right = make_dev("r-right");
    for (n, c) in [
        ("Ethernet0", "198.51.100.1/24"),
        ("Ethernet1", "10.2.1.2/30"),
        ("Ethernet2", "10.2.2.2/30"),
        ("Ethernet3", "10.2.3.2/30"),
    ] {
        add_v4(&mut r_right.neutral, n, c);
    }
    r_right.neutral.routing.static_routes.extend([
        tracked_route(ipv4(192, 0, 2, 0, 24), Ipv4Addr::new(10, 2, 3, 1), 10, 1),
        tracked_route(ipv4(192, 0, 2, 0, 24), Ipv4Addr::new(10, 2, 2, 1), 20, 2),
    ]);

    let snap = NetworkSnapshot::new()
        .with_device("r-left", r_left)
        .with_device("fw-a", fw_a)
        .with_device("fw-b", fw_b)
        .with_device("r-right", r_right)
        .with_host(host_v4("host-a", "eth0", "192.0.2.10/24", "192.0.2.1"))
        .with_host(host_v4(
            "host-b",
            "eth0",
            "198.51.100.10/24",
            "198.51.100.1",
        ));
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
    let mk_bw_if = |name: &str, cidr: &str, bw_kbps: u32| {
        let mut i = iface_v4(name, cidr);
        i.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
            bandwidth_kbps: Some(bw_kbps),
            ..EigrpInterfaceConfig::default()
        });
        i
    };
    let mut r1 = make_dev("r1");
    r1.neutral.interfaces.insert(
        "TenGigabitEthernet0/1".into(),
        mk_bw_if("TenGigabitEthernet0/1", "10.0.1.1/30", 10_000_000),
    );
    r1.neutral.interfaces.insert(
        "FastEthernet0/1".into(),
        mk_bw_if("FastEthernet0/1", "10.0.2.1/30", 100_000),
    );
    add_v4(&mut r1.neutral, "Ethernet0", "192.0.2.1/24");
    r1.neutral.routing.static_routes.extend([
        tracked_route(ipv4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 0, 1, 2), 10, 1),
        tracked_route(ipv4(198, 51, 100, 0, 24), Ipv4Addr::new(10, 0, 2, 2), 20, 2),
    ]);

    let mut r2 = make_dev("r2");
    for (n, c) in [
        ("TenGigabitEthernet0/1", "10.0.1.2/30"),
        ("FastEthernet0/1", "10.0.2.2/30"),
        ("Ethernet0", "198.51.100.1/24"),
    ] {
        add_v4(&mut r2.neutral, n, c);
    }

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_host(host_v4("host-a", "eth0", "192.0.2.10/24", "192.0.2.1"))
        .with_host(host_v4(
            "host-b",
            "eth0",
            "198.51.100.10/24",
            "198.51.100.1",
        ));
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
