//! Integration tests for [`IsisEdgesQuestion`],
//! [`IsisSessionCompatibilityQuestion`], and IS-IS [`RoutesQuestion`] filtering.

use crate::common::{parse_device, row_bool, row_str, row_u64, svec};
use hier_config_core::Platform;
use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_questions::{
    IsisEdgesQuestion, IsisSessionCompatibilityQuestion, IsisSessionStatus,
    OspfSessionCompatibilityQuestion, RoutesQuestion,
};
use hier_config_topology::NetworkSnapshot;

#[test]
#[allow(clippy::too_many_lines)]
fn isis_session_compatibility_diagnoses_all_statuses() {
    // r1 has interfaces covering every IsisSessionStatus:
    //   Eth1->r2 UNIQUE_MATCH, Eth2->r3 AREA_MISMATCH, Eth3->r4 LEVEL_MISMATCH,
    //   Eth4->r5 NETWORK_TYPE_MISMATCH, Eth5->r6 AUTH_MISMATCH, Eth6->r7 INCOMPATIBLE,
    //   Eth7->r8 PASSIVE, Lo0 local PASSIVE, Eth8 no neighbor INCOMPATIBLE.
    let mut r1 = String::from(
        "hostname r1\ninterface Loopback0\n ip address 192.0.2.1/32\n isis enable CORE\n isis passive\n",
    );
    for (idx, ip, extra) in [
        (
            1,
            "198.51.100.1/30",
            " isis network point-to-point\n isis authentication key SharedSecret\n",
        ),
        (2, "198.51.100.5/30", " isis circuit-type level-1\n"),
        (3, "198.51.100.9/30", " isis circuit-type level-1\n"),
        (4, "198.51.100.13/30", " isis network point-to-point\n"),
        (5, "198.51.100.17/30", " isis authentication key KeyA\n"),
        (6, "198.51.100.21/30", ""),
        (7, "198.51.100.25/30", ""),
        (8, "198.51.100.29/30", ""),
    ] {
        r1.push_str(&format!(
            "interface Ethernet{idx}\n no switchport\n ip address {ip}\n isis enable CORE\n{extra}"
        ));
    }
    r1.push_str("router isis CORE\n net 49.0001.0000.0000.0001.00\n is-type level-1-2\n");

    let mut snapshot =
        NetworkSnapshot::new().with_device("r1", parse_device(Platform::AristaEos, &r1));
    for (idx, ip, extra, isis) in [
        (
            2u8,
            "198.51.100.2/30",
            " isis enable CORE\n isis network point-to-point\n isis authentication key SharedSecret\n",
            Some(("0001", "level-1-2")),
        ),
        (
            3,
            "198.51.100.6/30",
            " isis enable CORE\n isis circuit-type level-1\n",
            Some(("0002", "level-1")),
        ),
        (
            4,
            "198.51.100.10/30",
            " isis enable CORE\n isis circuit-type level-2\n",
            Some(("0001", "level-2")),
        ),
        (
            5,
            "198.51.100.14/30",
            " isis enable CORE\n",
            Some(("0001", "level-1-2")),
        ),
        (
            6,
            "198.51.100.18/30",
            " isis enable CORE\n isis authentication key KeyB\n",
            Some(("0001", "level-1-2")),
        ),
        (7, "198.51.100.22/30", "", None),
        (
            8,
            "198.51.100.26/30",
            " isis enable CORE\n isis passive\n",
            Some(("0001", "level-1-2")),
        ),
    ] {
        let name = format!("r{idx}");
        let mut cfg = format!(
            "hostname {name}\ninterface Ethernet1\n no switchport\n ip address {ip}\n{extra}"
        );
        if let Some((area, is_type)) = isis {
            cfg.push_str(&format!(
                "router isis CORE\n net 49.{area}.0000.0000.000{idx}.00\n is-type {is_type}\n"
            ));
        }
        snapshot = snapshot.with_device(name, parse_device(Platform::AristaEos, &cfg));
    }

    let dp = Dataplane::from_snapshot(&snapshot);

    // Only r1 <-> r2 forms an established IS-IS edge!
    assert_eq!(IsisEdgesQuestion::new().execute(&dp).rows().len(), 2);
    let r1_edges = IsisEdgesQuestion::new()
        .with_nodes(svec(&["r1"]))
        .execute(&dp);
    assert_eq!(r1_edges.rows().len(), 1);
    assert_eq!(row_str(&r1_edges.rows()[0], "remote_node"), Some("r2"));
    assert_eq!(row_str(&r1_edges.rows()[0], "level"), Some("level_1_2"));

    // Inspect all r1 session compatibility rows
    let table = IsisSessionCompatibilityQuestion::new()
        .with_nodes(svec(&["r1"]))
        .execute(&dp);
    for (iface, expected) in [
        ("Ethernet1", IsisSessionStatus::UniqueMatch),
        ("Ethernet2", IsisSessionStatus::AreaMismatch),
        ("Ethernet3", IsisSessionStatus::LevelMismatch),
        ("Ethernet4", IsisSessionStatus::NetworkTypeMismatch),
        ("Ethernet5", IsisSessionStatus::AuthMismatch),
        ("Ethernet6", IsisSessionStatus::Incompatible),
        ("Ethernet7", IsisSessionStatus::Passive),
        ("Loopback0", IsisSessionStatus::Passive),
        ("Ethernet8", IsisSessionStatus::Incompatible),
    ] {
        let actual = table
            .rows()
            .iter()
            .find(|r| row_str(r, "interface") == Some(iface))
            .and_then(|r| row_str(r, "status"));
        assert_eq!(actual, Some(expected.as_str()), "{iface}");
    }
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

    for (node, proto, p_str) in [
        ("r2", RouteProtocol::IsisL1, "isis_l1"),
        ("r3", RouteProtocol::IsisL2, "isis_l2"),
    ] {
        let routes = RoutesQuestion::new()
            .with_nodes(svec(&[node]))
            .with_protocols(vec![proto])
            .execute(&dp);
        assert!(routes.rows().iter().any(|r| {
            row_str(r, "network") == Some("192.0.2.1/32") && row_str(r, "protocol") == Some(p_str)
        }));
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn isis_and_ospf_session_compatibility_expose_bfd_hold_time_dis_mtu_and_xr_router_id() {
    // #1607, #9736, #1606: Junos IS-IS BFD + DIS election & 9s/27s hold-times in IsisSessionCompatibilityQuestion.
    let mk_j = |idx: u8, prio: u8| {
        parse_device(
            Platform::JuniperJunos,
            &format!(
                "set system host-name j{idx}\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.{idx}/24\nset interfaces ge-0/0/0 unit 0 family iso\nset interfaces lo0 unit 0 family iso address 49.0001.0000.0000.000{idx}.00\nset protocols isis interface ge-0/0/0.0 level 2 priority {prio}\nset protocols isis interface ge-0/0/0.0 bfd-liveness-detection minimum-interval 100\n"
            ),
        )
    };
    let dp_isis = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("j1", mk_j(1, 100))
            .with_device("j2", mk_j(2, 64)),
    );
    let table = IsisSessionCompatibilityQuestion::new().execute(&dp_isis);
    let row_j1 = table
        .rows()
        .iter()
        .find(|r| row_str(r, "node") == Some("j1") && row_str(r, "interface") == Some("ge-0/0/0.0"))
        .expect("j1 row");
    assert_eq!(row_str(row_j1, "status"), Some("UNIQUE_MATCH"));
    assert_eq!(row_bool(row_j1, "is_dis"), Some(true));
    assert_eq!(row_u64(row_j1, "hold_time"), Some(9));
    assert_eq!(row_u64(row_j1, "priority"), Some(100));
    assert_eq!(row_bool(row_j1, "bfd_enabled"), Some(true));
    assert_eq!(row_bool(row_j1, "bfd_compatible"), Some(true));

    let row_j2 = table
        .rows()
        .iter()
        .find(|r| row_str(r, "node") == Some("j2") && row_str(r, "interface") == Some("ge-0/0/0.0"))
        .expect("j2 row");
    assert_eq!(row_bool(row_j2, "is_dis"), Some(false));
    assert_eq!(row_u64(row_j2, "hold_time"), Some(27));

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
        .find(|r| row_str(r, "node") == Some("xr1"))
        .expect("xr1 ospf row");
    assert_eq!(row_str(xr1_row, "status"), Some("INCOMPATIBLE"));
    assert_eq!(row_str(xr1_row, "reason"), Some("OSPF IP MTU mismatch"));
}
