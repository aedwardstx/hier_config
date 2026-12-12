//! Integration tests for [`BgpSessionCompatibilityQuestion`],
//! [`OspfSessionCompatibilityQuestion`], and dynamic [`RoutesQuestion`] output.

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::NeutralDeviceConfig;
use hier_config_questions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatus, OspfSessionCompatibilityQuestion,
    OspfSessionStatus, RoutesQuestion,
};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse config");
    lower_tree(&tree).expect("lower config")
}

#[test]
#[allow(clippy::too_many_lines)]
fn bgp_session_compatibility_detects_unique_match_no_remote_as_and_mismatches() {
    // r1 (AS 65001) has:
    //   - 10.0.12.2 -> r2 (AS 65002): compatible with matching password -> UNIQUE_MATCH
    //   - 10.0.13.2 -> r3 (AS 65003): password presence mismatch -> INCOMPATIBLE
    //   - 10.0.14.2 -> r4 (AS 65999 vs 65004): remote AS mismatch -> INCOMPATIBLE
    //   - 10.0.15.2 -> missing remote-as (only description configured) -> NO_REMOTE_AS
    //   - 10.0.16.2 -> shutdown neighbor -> INCOMPATIBLE
    //   - 192.0.2.99 -> nonexistent peer IP -> INCOMPATIBLE
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 10.0.12.1/30
interface Ethernet2
 no switchport
 ip address 10.0.13.1/30
interface Ethernet3
 no switchport
 ip address 10.0.14.1/30
interface Ethernet4
 no switchport
 ip address 10.0.15.1/30
interface Ethernet5
 no switchport
 ip address 10.0.16.1/30
router bgp 65001
 router-id 10.0.0.1
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 password 0 SharedKey
 neighbor 10.0.13.2 remote-as 65003
 neighbor 10.0.13.2 password 0 OnlyOnR1
 neighbor 10.0.14.2 remote-as 65999
 neighbor 10.0.15.2 description IncompletePeer
 neighbor 10.0.16.2 remote-as 65006
 neighbor 10.0.16.2 shutdown
 neighbor 192.0.2.99 remote-as 65099
";

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 10.0.12.2/30
router bgp 65002
 router-id 10.0.0.2
 neighbor 10.0.12.1 remote-as 65001
 neighbor 10.0.12.1 password 0 SharedKey
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 10.0.13.2/30
router bgp 65003
 router-id 10.0.0.3
 neighbor 10.0.13.1 remote-as 65001
";

    let r4 = "\
hostname r4
interface Ethernet1
 no switchport
 ip address 10.0.14.2/30
router bgp 65004
 router-id 10.0.0.4
 neighbor 10.0.14.1 remote-as 65001
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::AristaEos, r3))
        .with_device("r4", parse_device(Platform::AristaEos, r4));

    let dp = Dataplane::from_snapshot(&snap);
    let table = BgpSessionCompatibilityQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .execute(&dp);

    assert_eq!(table.question(), "bgp_session_compatibility");
    assert_eq!(table.len(), 6);

    let status_for = |peer: &str| -> String {
        table
            .rows()
            .iter()
            .find(|r| r.get("remote_ip").and_then(|v| v.as_str()) == Some(peer))
            .and_then(|r| r.get("status").and_then(|v| v.as_str()))
            .expect("peer row present")
            .to_string()
    };

    assert_eq!(
        status_for("10.0.12.2"),
        BgpSessionStatus::UniqueMatch.as_str()
    );
    assert_eq!(
        status_for("10.0.13.2"),
        BgpSessionStatus::Incompatible.as_str()
    );
    assert_eq!(
        status_for("10.0.14.2"),
        BgpSessionStatus::Incompatible.as_str()
    );
    assert_eq!(
        status_for("10.0.15.2"),
        BgpSessionStatus::NoRemoteAs.as_str()
    );
    assert_eq!(
        status_for("10.0.16.2"),
        BgpSessionStatus::Incompatible.as_str()
    );
    assert_eq!(
        status_for("192.0.2.99"),
        BgpSessionStatus::Incompatible.as_str()
    );
}

#[test]
fn bgp_session_compatibility_checks_multihop_and_password_value_mismatch() {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 10.255.0.1/32
interface Ethernet1
 no switchport
 ip address 10.0.12.1/30
ip route 10.255.0.2/32 10.0.12.2
router bgp 65001
 neighbor 10.255.0.2 remote-as 65002
 neighbor 10.255.0.2 update-source Loopback0
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 password 0 SecretA
";
    let r2 = "\
hostname r2
interface Loopback0
 ip address 10.255.0.2/32
interface Ethernet1
 no switchport
 ip address 10.0.12.2/30
ip route 10.255.0.1/32 10.0.12.1
router bgp 65002
 neighbor 10.255.0.1 remote-as 65001
 neighbor 10.255.0.1 update-source Loopback0
 neighbor 10.0.12.1 remote-as 65001
 neighbor 10.0.12.1 password 0 SecretB
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2));

    let dp = Dataplane::from_snapshot(&snap);
    let table = BgpSessionCompatibilityQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .execute(&dp);

    for row in table.rows() {
        assert_eq!(
            row.get("status").and_then(|v| v.as_str()),
            Some(BgpSessionStatus::Incompatible.as_str()),
            "expected INCOMPATIBLE for row: {row:?}"
        );
    }
}

#[test]
fn ospf_session_compatibility_and_dynamic_routes_question() {
    // r1 <-> r2: both Area 0, non-passive -> UNIQUE_MATCH
    // r1 <-> r3: r1 Area 0 vs r3 Area 1 -> AREA_MISMATCH
    // r1 Loopback0: passive -> PASSIVE
    // r1 <-> r4: r4 has no OSPF -> INCOMPATIBLE
    let r1 = "\
hostname r1
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.13.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 10.0.14.1 255.255.255.252
 no shutdown
router ospf 1
 router-id 10.255.0.1
 passive-interface Loopback0
 network 10.255.0.1 0.0.0.0 area 0
 network 10.0.12.0 0.0.0.3 area 0
 network 10.0.13.0 0.0.0.3 area 0
 network 10.0.14.0 0.0.0.3 area 0
";

    let r2 = "\
hostname r2
interface Loopback0
 ip address 10.255.0.2/32
interface Ethernet1
 no switchport
 ip address 10.0.12.2/30
router ospf 1
 router-id 10.255.0.2
 passive-interface Loopback0
 network 10.255.0.2/32 area 0
 network 10.0.12.0/30 area 0
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 10.0.13.2/30
router ospf 1
 router-id 10.255.0.3
 network 10.0.13.0/30 area 1
";

    let r4 = "\
hostname r4
interface Ethernet1
 no switchport
 ip address 10.0.14.2/30
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::AristaEos, r3))
        .with_device("r4", parse_device(Platform::AristaEos, r4));

    let dp = Dataplane::from_snapshot(&snap);
    let table = OspfSessionCompatibilityQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .execute(&dp);

    assert_eq!(table.question(), "ospf_session_compatibility");
    assert_eq!(table.len(), 4);

    let status_for = |iface: &str| -> String {
        table
            .rows()
            .iter()
            .find(|r| r.get("interface").and_then(|v| v.as_str()) == Some(iface))
            .and_then(|r| r.get("status").and_then(|v| v.as_str()))
            .expect("iface row present")
            .to_string()
    };

    assert_eq!(
        status_for("GigabitEthernet0/0"),
        OspfSessionStatus::UniqueMatch.as_str()
    );
    assert_eq!(
        status_for("GigabitEthernet0/1"),
        OspfSessionStatus::AreaMismatch.as_str()
    );
    assert_eq!(
        status_for("GigabitEthernet0/2"),
        OspfSessionStatus::Incompatible.as_str()
    );
    assert_eq!(status_for("Loopback0"), OspfSessionStatus::Passive.as_str());

    // RoutesQuestion should report the OSPF-learned 10.255.0.2/32 route on r1.
    let routes_table = RoutesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_protocols(vec![RouteProtocol::Ospf])
        .execute(&dp);
    assert!(
        routes_table
            .rows()
            .iter()
            .any(
                |r| r.get("network").and_then(|v| v.as_str()) == Some("10.255.0.2/32")
                    && r.get("protocol").and_then(|v| v.as_str()) == Some("ospf")
            )
    );
}
