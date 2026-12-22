//! Integration tests for [`BgpSessionCompatibilityQuestion`],
//! [`OspfSessionCompatibilityQuestion`], and dynamic [`RoutesQuestion`] output.

use std::fmt::Write as _;

use hier_config_dataplane::Dataplane;
use hier_config_questions::{
    AdjacencyObstructionsQuestion, BgpSessionCompatibilityQuestion, BgpSessionStatus,
    OspfSessionCompatibilityQuestion, OspfSessionStatus,
};
use hier_config_questions_core::RoutesQuestion;
use hier_config_route_arena::RouteProtocol;
use hier_config_topology::NetworkSnapshot;

use crate::common::{find_row, has_row, parse_eos, parse_ios, row_str, svec};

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
    let mut r1 = String::from("hostname r1\n");
    for (idx, oct) in [(1, 12), (2, 13), (3, 14), (4, 15), (5, 16)] {
        let _ = write!(
            r1,
            "interface Ethernet{idx}\n no switchport\n ip address 10.0.{oct}.1/30\n"
        );
    }
    r1.push_str(
        "router bgp 65001\n router-id 10.0.0.1\n neighbor 10.0.12.2 remote-as 65002\n neighbor 10.0.12.2 password 0 SharedKey\n neighbor 10.0.13.2 remote-as 65003\n neighbor 10.0.13.2 password 0 OnlyOnR1\n neighbor 10.0.14.2 remote-as 65999\n neighbor 10.0.15.2 description IncompletePeer\n neighbor 10.0.16.2 remote-as 65006\n neighbor 10.0.16.2 shutdown\n neighbor 192.0.2.99 remote-as 65099\n",
    );

    let mut snap = NetworkSnapshot::new().with_device("r1", parse_eos(&r1));
    for (idx, oct, asn, pw) in [
        (
            2u8,
            12u8,
            65002u32,
            " neighbor 10.0.12.1 password 0 SharedKey\n",
        ),
        (3, 13, 65003, ""),
        (4, 14, 65004, ""),
    ] {
        let name = format!("r{idx}");
        let cfg = format!(
            "hostname {name}\ninterface Ethernet1\n no switchport\n ip address 10.0.{oct}.2/30\nrouter bgp {asn}\n router-id 10.0.0.{idx}\n neighbor 10.0.{oct}.1 remote-as 65001\n{pw}"
        );
        snap = snap.with_device(name, parse_eos(&cfg));
    }

    let dp = Dataplane::from_snapshot(&snap);
    let table = BgpSessionCompatibilityQuestion::new()
        .with_nodes(svec(&["r1"]))
        .execute(&dp);

    assert_eq!(table.question(), "bgp_session_compatibility");
    assert_eq!(table.len(), 6);

    for (peer, expected) in [
        ("10.0.12.2", BgpSessionStatus::UniqueMatch),
        ("10.0.13.2", BgpSessionStatus::Incompatible),
        ("10.0.14.2", BgpSessionStatus::Incompatible),
        ("10.0.15.2", BgpSessionStatus::NoRemoteAs),
        ("10.0.16.2", BgpSessionStatus::Incompatible),
        ("192.0.2.99", BgpSessionStatus::Incompatible),
    ] {
        assert_eq!(
            row_str(find_row(&table, "remote_ip", peer), "status"),
            Some(expected.as_str()),
            "peer {peer}"
        );
    }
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
        .with_device("r1", parse_eos(r1))
        .with_device("r2", parse_eos(r2));

    let dp = Dataplane::from_snapshot(&snap);
    let table = BgpSessionCompatibilityQuestion::new()
        .with_nodes(svec(&["r1"]))
        .execute(&dp);

    for row in table.rows() {
        assert_eq!(
            row_str(row, "status"),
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
        .with_device("r1", parse_ios(r1))
        .with_device("r2", parse_eos(r2))
        .with_device("r3", parse_eos(r3))
        .with_device("r4", parse_eos(r4));

    let dp = Dataplane::from_snapshot(&snap);
    let table = OspfSessionCompatibilityQuestion::new()
        .with_nodes(svec(&["r1"]))
        .execute(&dp);

    assert_eq!(table.question(), "ospf_session_compatibility");
    assert_eq!(table.len(), 4);

    for (iface, expected) in [
        ("GigabitEthernet0/0", OspfSessionStatus::UniqueMatch),
        ("GigabitEthernet0/1", OspfSessionStatus::AreaMismatch),
        ("GigabitEthernet0/2", OspfSessionStatus::Incompatible),
        ("Loopback0", OspfSessionStatus::Passive),
    ] {
        assert_eq!(
            row_str(find_row(&table, "interface", iface), "status"),
            Some(expected.as_str()),
            "{iface}"
        );
    }

    // RoutesQuestion should report the OSPF-learned 10.255.0.2/32 route on r1.
    let routes_table = RoutesQuestion::new()
        .with_nodes(svec(&["r1"]))
        .with_protocols(vec![RouteProtocol::Ospf])
        .execute(&dp);
    assert!(has_row(
        &routes_table,
        &[("network", "10.255.0.2/32"), ("protocol", "ospf")]
    ));
}

#[test]
fn adjacency_obstructions_and_session_questions_surface_acl_blocks_without_unpacking_ribs() {
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 10.0.12.1/30
router ospf 1
 router-id 10.0.0.1
 network 10.0.12.0/30 area 0
router bgp 65001
 router-id 10.0.0.1
 neighbor 10.0.12.2 remote-as 65002
";
    let r2 = "\
hostname r2
ip access-list BLOCK_CP
 10 deny ospf any any
 20 deny tcp any any eq 179
 30 deny tcp any eq 179 any
 40 permit ip any any
interface Ethernet1
 no switchport
 ip address 10.0.12.2/30
 ip access-group BLOCK_CP in
router ospf 1
 router-id 10.0.0.2
 network 10.0.12.0/30 area 0
router bgp 65002
 router-id 10.0.0.2
 neighbor 10.0.12.1 remote-as 65001
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_eos(r1))
        .with_device("r2", parse_eos(r2));
    let dp = Dataplane::from_snapshot(&snap);

    let obs_table = AdjacencyObstructionsQuestion::new().execute(&dp);
    assert_eq!(obs_table.question(), "adjacency_obstructions");
    assert!(
        has_row(
            &obs_table,
            &[("protocol", "ospfv2"), ("cause_code", "BLOCKED_BY_ACL")]
        ),
        "expected ospfv2 BLOCKED_BY_ACL in {obs_table:?}"
    );
    assert!(
        has_row(
            &obs_table,
            &[("protocol", "bgp"), ("cause_code", "BLOCKED_BY_ACL")]
        ),
        "expected bgp BLOCKED_BY_ACL in {obs_table:?}"
    );

    let bgp_table = BgpSessionCompatibilityQuestion::new()
        .with_nodes(svec(&["r1"]))
        .execute(&dp);
    assert_eq!(
        row_str(find_row(&bgp_table, "remote_ip", "10.0.12.2"), "status"),
        Some(BgpSessionStatus::Incompatible.as_str())
    );

    let ospf_table = OspfSessionCompatibilityQuestion::new()
        .with_nodes(svec(&["r1"]))
        .execute(&dp);
    assert_eq!(
        row_str(find_row(&ospf_table, "interface", "Ethernet1"), "status"),
        Some(OspfSessionStatus::Incompatible.as_str())
    );
}
