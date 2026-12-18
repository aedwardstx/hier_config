//! Integration tests for [`IsisEdgesQuestion`],
//! [`IsisSessionCompatibilityQuestion`], and IS-IS [`RoutesQuestion`] filtering.

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::NeutralDeviceConfig;
use hier_config_questions::{
    AnswerValue, IsisEdgesQuestion, IsisSessionCompatibilityQuestion, IsisSessionStatus,
    OspfSessionCompatibilityQuestion, RoutesQuestion,
};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse config");
    lower_tree(&tree).expect("lower config")
}

#[test]
#[allow(clippy::too_many_lines)]
fn isis_session_compatibility_diagnoses_all_statuses() {
    // r1 has interfaces covering every IsisSessionStatus:
    //   - Eth1 (198.51.100.1/30) -> r2 (Eth1): matching L1/L2, same area, p2p, same auth -> UNIQUE_MATCH
    //   - Eth2 (198.51.100.5/30) -> r3 (Eth1): L1-only, area 49.0001 vs 49.0002 -> AREA_MISMATCH
    //   - Eth3 (198.51.100.9/30) -> r4 (Eth1): L1-only vs L2-only -> LEVEL_MISMATCH
    //   - Eth4 (198.51.100.13/30) -> r5 (Eth1): point-to-point vs broadcast -> NETWORK_TYPE_MISMATCH
    //   - Eth5 (198.51.100.17/30) -> r6 (Eth1): auth key mismatch -> AUTH_MISMATCH
    //   - Eth6 (198.51.100.21/30) -> r7 (Eth1): r7 does not run IS-IS -> INCOMPATIBLE
    //   - Eth7 (198.51.100.25/30) -> r8 (Eth1): r8 interface is passive -> PASSIVE
    //   - Loopback0 (192.0.2.1/32): local passive -> PASSIVE
    //   - Eth8 (198.51.100.29/30): no L3/L1 neighbor -> INCOMPATIBLE
    let r1 = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1/32
 isis enable CORE
 isis passive
interface Ethernet1
 no switchport
 ip address 198.51.100.1/30
 isis enable CORE
 isis network point-to-point
 isis authentication key SharedSecret
interface Ethernet2
 no switchport
 ip address 198.51.100.5/30
 isis enable CORE
 isis circuit-type level-1
interface Ethernet3
 no switchport
 ip address 198.51.100.9/30
 isis enable CORE
 isis circuit-type level-1
interface Ethernet4
 no switchport
 ip address 198.51.100.13/30
 isis enable CORE
 isis network point-to-point
interface Ethernet5
 no switchport
 ip address 198.51.100.17/30
 isis enable CORE
 isis authentication key KeyA
interface Ethernet6
 no switchport
 ip address 198.51.100.21/30
 isis enable CORE
interface Ethernet7
 no switchport
 ip address 198.51.100.25/30
 isis enable CORE
interface Ethernet8
 no switchport
 ip address 198.51.100.29/30
 isis enable CORE
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-1-2
";

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
 isis enable CORE
 isis network point-to-point
 isis authentication key SharedSecret
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 198.51.100.6/30
 isis enable CORE
 isis circuit-type level-1
router isis CORE
 net 49.0002.0000.0000.0003.00
 is-type level-1
";

    let r4 = "\
hostname r4
interface Ethernet1
 no switchport
 ip address 198.51.100.10/30
 isis enable CORE
 isis circuit-type level-2
router isis CORE
 net 49.0001.0000.0000.0004.00
 is-type level-2
";

    let r5 = "\
hostname r5
interface Ethernet1
 no switchport
 ip address 198.51.100.14/30
 isis enable CORE
router isis CORE
 net 49.0001.0000.0000.0005.00
 is-type level-1-2
";

    let r6 = "\
hostname r6
interface Ethernet1
 no switchport
 ip address 198.51.100.18/30
 isis enable CORE
 isis authentication key KeyB
router isis CORE
 net 49.0001.0000.0000.0006.00
 is-type level-1-2
";

    let r7 = "\
hostname r7
interface Ethernet1
 no switchport
 ip address 198.51.100.22/30
";

    let r8 = "\
hostname r8
interface Ethernet1
 no switchport
 ip address 198.51.100.26/30
 isis enable CORE
 isis passive
router isis CORE
 net 49.0001.0000.0000.0008.00
 is-type level-1-2
";

    let mut snapshot = NetworkSnapshot::new();
    for (name, cfg) in [
        ("r1", r1),
        ("r2", r2),
        ("r3", r3),
        ("r4", r4),
        ("r5", r5),
        ("r6", r6),
        ("r7", r7),
        ("r8", r8),
    ] {
        snapshot = snapshot.with_device(name, parse_device(Platform::AristaEos, cfg));
    }

    let dp = Dataplane::from_snapshot(&snapshot);

    // Only r1 <-> r2 forms an established IS-IS edge!
    let edges = IsisEdgesQuestion::new().execute(&dp);
    assert_eq!(edges.rows().len(), 2);
    let r1_edges = IsisEdgesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .execute(&dp);
    assert_eq!(r1_edges.rows().len(), 1);
    assert_eq!(
        r1_edges.rows()[0]
            .get("remote_node")
            .and_then(|v| v.as_str()),
        Some("r2")
    );
    assert_eq!(
        r1_edges.rows()[0].get("level").and_then(|v| v.as_str()),
        Some("level_1_2")
    );

    // Inspect all r1 session compatibility rows
    let table = IsisSessionCompatibilityQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .execute(&dp);

    let status_for = |iface: &str| -> String {
        table
            .rows()
            .iter()
            .find(|r| r.get("interface").and_then(|v| v.as_str()) == Some(iface))
            .and_then(|r| r.get("status"))
            .and_then(|v| v.as_str())
            .expect("row found")
            .to_string()
    };

    assert_eq!(
        status_for("Ethernet1"),
        IsisSessionStatus::UniqueMatch.as_str()
    );
    assert_eq!(
        status_for("Ethernet2"),
        IsisSessionStatus::AreaMismatch.as_str()
    );
    assert_eq!(
        status_for("Ethernet3"),
        IsisSessionStatus::LevelMismatch.as_str()
    );
    assert_eq!(
        status_for("Ethernet4"),
        IsisSessionStatus::NetworkTypeMismatch.as_str()
    );
    assert_eq!(
        status_for("Ethernet5"),
        IsisSessionStatus::AuthMismatch.as_str()
    );
    assert_eq!(
        status_for("Ethernet6"),
        IsisSessionStatus::Incompatible.as_str()
    );
    assert_eq!(status_for("Ethernet7"), IsisSessionStatus::Passive.as_str());
    assert_eq!(status_for("Loopback0"), IsisSessionStatus::Passive.as_str());
    assert_eq!(
        status_for("Ethernet8"),
        IsisSessionStatus::Incompatible.as_str()
    );
}

#[test]
fn isis_routes_question_filters_isis_l1_and_l2() {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis
 isis passive
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip router isis
router isis
 net 49.0001.0000.0000.0001.00
 is-type level-1
";

    let r2 = "\
hostname r2
interface Loopback0
 ip address 192.0.2.2/32
 isis enable CORE
 isis passive
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
 isis enable CORE
interface Ethernet2
 no switchport
 ip address 198.51.100.5/30
 isis enable CORE
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
";

    let r3 = "\
set system host-name r3
set interfaces lo0 unit 0 family inet address 192.0.2.3/32
set interfaces lo0 unit 0 family iso address 49.0002.0000.0000.0003.00
set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.6/30
set interfaces ge-0/0/0 unit 0 family iso
set protocols isis level 1 disable
set protocols isis interface lo0.0 passive
set protocols isis interface ge-0/0/0.0 level 2 metric 10
";

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::JuniperJunos, r3));

    let dp = Dataplane::from_snapshot(&snapshot);

    let l1_routes = RoutesQuestion::new()
        .with_nodes(vec!["r2".to_string()])
        .with_protocols(vec![RouteProtocol::IsisL1])
        .execute(&dp);
    assert!(l1_routes.rows().iter().any(|r| {
        r.get("network").and_then(|v| v.as_str()) == Some("192.0.2.1/32")
            && r.get("protocol").and_then(|v| v.as_str()) == Some("isis_l1")
    }));

    let l2_routes = RoutesQuestion::new()
        .with_nodes(vec!["r3".to_string()])
        .with_protocols(vec![RouteProtocol::IsisL2])
        .execute(&dp);
    assert!(l2_routes.rows().iter().any(|r| {
        r.get("network").and_then(|v| v.as_str()) == Some("192.0.2.1/32")
            && r.get("protocol").and_then(|v| v.as_str()) == Some("isis_l2")
    }));
}

#[test]
#[allow(clippy::too_many_lines)]
fn isis_and_ospf_session_compatibility_expose_bfd_hold_time_dis_mtu_and_xr_router_id() {
    // #1607, #9736, #1606: Junos IS-IS BFD + DIS election & 9s/27s hold-times in IsisSessionCompatibilityQuestion.
    let j1 = "\
set system host-name j1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00
set protocols isis interface ge-0/0/0.0 level 2 priority 100
set protocols isis interface ge-0/0/0.0 bfd-liveness-detection minimum-interval 100
";
    let j2 = "\
set system host-name j2
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00
set protocols isis interface ge-0/0/0.0 level 2 priority 64
set protocols isis interface ge-0/0/0.0 bfd-liveness-detection minimum-interval 100
";
    let dp_isis = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("j1", parse_device(Platform::JuniperJunos, j1))
            .with_device("j2", parse_device(Platform::JuniperJunos, j2)),
    );
    let table = IsisSessionCompatibilityQuestion::new().execute(&dp_isis);
    let row_j1 = table
        .rows()
        .iter()
        .find(|r| {
            r.get("node").and_then(AnswerValue::as_str) == Some("j1")
                && r.get("interface").and_then(AnswerValue::as_str) == Some("ge-0/0/0.0")
        })
        .expect("j1 row");
    assert_eq!(
        row_j1.get("status").and_then(AnswerValue::as_str),
        Some("UNIQUE_MATCH")
    );
    assert_eq!(
        row_j1.get("is_dis").and_then(AnswerValue::as_bool),
        Some(true)
    );
    assert_eq!(
        row_j1.get("hold_time").and_then(AnswerValue::as_u64),
        Some(9)
    );
    assert_eq!(
        row_j1.get("priority").and_then(AnswerValue::as_u64),
        Some(100)
    );
    assert_eq!(
        row_j1.get("bfd_enabled").and_then(AnswerValue::as_bool),
        Some(true)
    );
    assert_eq!(
        row_j1.get("bfd_compatible").and_then(AnswerValue::as_bool),
        Some(true)
    );

    let row_j2 = table
        .rows()
        .iter()
        .find(|r| {
            r.get("node").and_then(AnswerValue::as_str) == Some("j2")
                && r.get("interface").and_then(AnswerValue::as_str) == Some("ge-0/0/0.0")
        })
        .expect("j2 row");
    assert_eq!(
        row_j2.get("is_dis").and_then(AnswerValue::as_bool),
        Some(false)
    );
    assert_eq!(
        row_j2.get("hold_time").and_then(AnswerValue::as_u64),
        Some(27)
    );

    // LV#39 & #7868: OspfSessionCompatibilityQuestion enforces asymmetric `ip ospf mtu-ignore`
    // and IOS-XR LowestLoopbackIndex router-id collision check.
    let xr1 = "\
hostname xr1
interface Loopback0
 ipv4 address 10.0.0.1 255.255.255.255
!
interface Loopback10
 ipv4 address 10.255.0.1 255.255.255.255
!
interface GigabitEthernet0/0/0/0
 mtu 1500
 ipv4 address 10.0.12.1 255.255.255.252
!
router ospf 1
 area 0
  interface GigabitEthernet0/0/0/0
  !
 !
!
";
    let eos2 = "\
hostname eos2
interface Loopback0
 ip address 10.0.0.2/32
!
interface Ethernet1
 no switchport
 mtu 9000
 ip address 10.0.12.2/30
 ip ospf mtu-ignore
!
router ospf 1
 network 10.0.12.0/30 area 0
!
";
    let dp_mtu = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("xr1", parse_device(Platform::CiscoXr, xr1))
            .with_device("eos2", parse_device(Platform::AristaEos, eos2)),
    );
    let ospf_tbl = OspfSessionCompatibilityQuestion::new().execute(&dp_mtu);
    let xr1_row = ospf_tbl
        .rows()
        .iter()
        .find(|r| r.get("node").and_then(AnswerValue::as_str) == Some("xr1"))
        .expect("xr1 ospf row");
    assert_eq!(
        xr1_row.get("status").and_then(AnswerValue::as_str),
        Some("INCOMPATIBLE")
    );
    assert_eq!(
        xr1_row.get("reason").and_then(AnswerValue::as_str),
        Some("OSPF IP MTU mismatch")
    );
}
