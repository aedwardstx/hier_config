//! End-to-end integration tests for vendor- and hierarchy-aware implicit MTU
//! resolution (`effective_mtu`) across OSPF, IS-IS, Layer 3 edges,
//! `InterfacePropertiesQuestion`, and `InterfaceMtuQuestion`.

use crate::common::{row_bool, row_str, row_u64};
use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{EffectiveMtu, MtuSource, effective_mtu};
use hier_config_questions::{
    InterfaceMtuQuestion, InterfacePropertiesQuestion, IsisSessionCompatibilityQuestion,
    Layer3EdgesQuestion, MtuComparator, OspfSessionCompatibilityQuestion,
};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, cfg: &str) -> hier_config_ir::DeviceConfig {
    let tree = Tree::from_str(platform, cfg).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

#[test]
fn arista_eos_interface_defaults_prevents_false_ospf_and_l3_mtu_mismatch() {
    let eos_a_cfg = "\
hostname eos-a
interface defaults
   mtu 9214
interface Loopback0
   ip address 10.255.0.1/32
interface Ethernet1
   no switchport
   ip address 10.0.12.1/30
   ip ospf area 0.0.0.0
router ospf 1
   router-id 10.255.0.1
";
    let eos_b_cfg = "\
hostname eos-b
interface Loopback0
   ip address 10.255.0.2/32
interface Ethernet1
   no switchport
   mtu 9214
   ip address 10.0.12.2/30
   ip ospf area 0.0.0.0
router ospf 1
   router-id 10.255.0.2
";

    let dev_a = parse_device(Platform::AristaEos, eos_a_cfg);
    let dev_b = parse_device(Platform::AristaEos, eos_b_cfg);

    assert_eq!(
        effective_mtu(&dev_a, "Ethernet1"),
        EffectiveMtu::new(9214, MtuSource::DeviceDefault)
    );
    assert_eq!(
        effective_mtu(&dev_a, "Loopback0"),
        EffectiveMtu::new(65535, MtuSource::VendorDefault)
    );
    assert_eq!(
        effective_mtu(&dev_b, "Ethernet1"),
        EffectiveMtu::new(9214, MtuSource::Explicit)
    );

    let snap = NetworkSnapshot::new()
        .with_device("eos-a", dev_a)
        .with_device("eos-b", dev_b);
    let dp = Dataplane::from_snapshot(&snap);

    // No false OSPF IP MTU mismatch between implicit 9214 (interface defaults) and explicit 9214.
    let ospf_tbl = OspfSessionCompatibilityQuestion::new().execute(&dp);
    assert_eq!(ospf_tbl.len(), 2);
    for row in ospf_tbl.rows() {
        assert_eq!(row_str(row, "status"), Some("UNIQUE_MATCH"));
    }

    // Layer 3 edges report resolved effective MTUs with mtu_mismatch == false.
    let l3_tbl = Layer3EdgesQuestion::new().execute_dataplane(&dp);
    assert_eq!(l3_tbl.len(), 2);
    for row in l3_tbl.rows() {
        assert_eq!(row_u64(row, "mtu1"), Some(9214));
        assert_eq!(row_u64(row, "mtu2"), Some(9214));
        assert_eq!(row_bool(row, "mtu_mismatch"), Some(false));
    }
    assert!(dp.topology().layer3.mtu_mismatches(&snap).is_empty());

    // InterfacePropertiesQuestion exposes resolved MTU and provenance.
    let props = InterfacePropertiesQuestion::new()
        .with_nodes(vec!["eos-a".into()])
        .with_interfaces(vec!["Ethernet1".into()])
        .execute(&snap);
    assert_eq!(props.len(), 1);
    assert_eq!(row_u64(&props.rows()[0], "mtu"), Some(9214));
    assert_eq!(
        row_str(&props.rows()[0], "mtu_source"),
        Some("device_default")
    );
}

#[test]
fn isis_session_compatibility_respects_effective_mtu_and_flags_real_mismatch() {
    let isis_a_match = "\
hostname isis-a
interface defaults
   mtu 9214
interface Ethernet1
   no switchport
   ip address 10.1.0.1/30
   isis enable CORE
   isis network point-to-point
router isis CORE
   net 49.0001.0000.0000.0001.00
   is-type level-2
";
    let isis_b_explicit_9214 = "\
hostname isis-b
interface Ethernet1
   no switchport
   mtu 9214
   ip address 10.1.0.2/30
   isis enable CORE
   isis network point-to-point
router isis CORE
   net 49.0001.0000.0000.0002.00
   is-type level-2
";
    let isis_b_default_1500 = "\
hostname isis-b
interface Ethernet1
   no switchport
   ip address 10.1.0.2/30
   isis enable CORE
   isis network point-to-point
router isis CORE
   net 49.0001.0000.0000.0002.00
   is-type level-2
";

    let snap_ok = NetworkSnapshot::new()
        .with_device("isis-a", parse_device(Platform::AristaEos, isis_a_match))
        .with_device(
            "isis-b",
            parse_device(Platform::AristaEos, isis_b_explicit_9214),
        );
    let dp_ok = Dataplane::from_snapshot(&snap_ok);
    assert_eq!(dp_ok.isis_adjacencies().len(), 2);
    let compat_ok = IsisSessionCompatibilityQuestion::new().execute(&dp_ok);
    assert_eq!(compat_ok.len(), 2);
    for row in compat_ok.rows() {
        assert_eq!(row_str(row, "status"), Some("UNIQUE_MATCH"));
    }

    let snap_bad = NetworkSnapshot::new()
        .with_device("isis-a", parse_device(Platform::AristaEos, isis_a_match))
        .with_device(
            "isis-b",
            parse_device(Platform::AristaEos, isis_b_default_1500),
        );
    let dp_bad = Dataplane::from_snapshot(&snap_bad);
    assert!(dp_bad.isis_adjacencies().is_empty());
    let compat_bad = IsisSessionCompatibilityQuestion::new().execute(&dp_bad);
    assert_eq!(compat_bad.len(), 2);
    for row in compat_bad.rows() {
        assert_eq!(row_str(row, "status"), Some("INCOMPATIBLE"));
        assert_eq!(row_str(row, "reason"), Some("IS-IS IP MTU mismatch"));
    }
}

#[test]
fn cisco_ios_system_mtu_and_subinterface_parent_inheritance() {
    let ios_r1_cfg = "\
hostname ios-r1
system mtu jumbo 9000
interface GigabitEthernet0/0
 mtu 9000
 no ip address
interface GigabitEthernet0/0.100
 encapsulation dot1Q 100
 ip address 10.10.10.1 255.255.255.252
interface GigabitEthernet0/1
 ip address 10.20.20.1 255.255.255.252
router ospf 1
 router-id 10.255.1.1
 network 10.10.10.0 0.0.0.3 area 0
";
    let ios_r2_cfg = "\
hostname ios-r2
system mtu 1500
interface GigabitEthernet0/0.100
 encapsulation dot1Q 100
 mtu 9000
 ip address 10.10.10.2 255.255.255.252
interface GigabitEthernet0/1
 ip address 10.20.20.2 255.255.255.252
router ospf 1
 router-id 10.255.1.2
 network 10.10.10.0 0.0.0.3 area 0
";

    let dev1 = parse_device(Platform::CiscoIos, ios_r1_cfg);
    let dev2 = parse_device(Platform::CiscoIos, ios_r2_cfg);

    // Subinterface inherits parent's explicit 9000 MTU.
    assert_eq!(
        effective_mtu(&dev1, "GigabitEthernet0/0.100"),
        EffectiveMtu::new(9000, MtuSource::ParentInherited)
    );
    // Implicit physical interfaces resolve device-level `system mtu jumbo 9000` / `system mtu 1500`.
    assert_eq!(
        effective_mtu(&dev1, "GigabitEthernet0/1"),
        EffectiveMtu::new(9000, MtuSource::DeviceDefault)
    );
    assert_eq!(
        effective_mtu(&dev2, "GigabitEthernet0/1"),
        EffectiveMtu::new(1500, MtuSource::DeviceDefault)
    );

    let snap = NetworkSnapshot::new()
        .with_device("ios-r1", dev1)
        .with_device("ios-r2", dev2);
    let dp = Dataplane::from_snapshot(&snap);

    // OSPF on Gi0/0.100 is compatible (9000 inherited vs 9000 explicit).
    let ospf_tbl = OspfSessionCompatibilityQuestion::new().execute(&dp);
    assert_eq!(ospf_tbl.len(), 2);
    for row in ospf_tbl.rows() {
        assert_eq!(row_str(row, "status"), Some("UNIQUE_MATCH"));
    }

    // L3 edge on Gi0/1 has a real MTU mismatch (9000 vs 1500), while Gi0/0.100 matches.
    let mismatches = dp.topology().layer3.mtu_mismatches(&snap);
    assert_eq!(mismatches.len(), 2);
    assert!(
        mismatches
            .iter()
            .all(|m| m.node1.interface == "GigabitEthernet0/1")
    );
}

#[test]
fn gre_and_ipsec_tunnel_implicit_mtu_and_explicit_override() {
    let ios_tun_cfg = "\
hostname tun-r1
interface Tunnel0
 ip address 172.16.0.1 255.255.255.252
 tunnel source 198.51.100.1
 tunnel destination 198.51.100.2
 tunnel mode gre ip
interface Tunnel1
 ip address 172.16.1.1 255.255.255.252
 tunnel source 198.51.100.1
 tunnel destination 198.51.100.2
 tunnel mode ipsec ipv4
interface Tunnel2
 ip address 172.16.2.1 255.255.255.252
 ip mtu 1360
 tunnel source 198.51.100.1
 tunnel destination 198.51.100.2
 tunnel mode gre ip
";

    let dev = parse_device(Platform::CiscoIos, ios_tun_cfg);

    assert_eq!(
        effective_mtu(&dev, "Tunnel0"),
        EffectiveMtu::new(1476, MtuSource::TunnelEncapDefault)
    );
    assert_eq!(
        effective_mtu(&dev, "Tunnel1"),
        EffectiveMtu::new(1420, MtuSource::TunnelEncapDefault)
    );
    assert_eq!(
        effective_mtu(&dev, "Tunnel2"),
        EffectiveMtu::new(1360, MtuSource::Explicit)
    );

    let snap = NetworkSnapshot::new().with_device("tun-r1", dev);

    let lt_1500 = InterfaceMtuQuestion::new(1500, MtuComparator::Lt).execute(&snap);
    assert_eq!(lt_1500.len(), 3);
    let tun0_row = lt_1500
        .rows()
        .iter()
        .find(|r| row_str(r, "interface_name") == Some("Tunnel0"))
        .expect("Tunnel0 row");
    assert_eq!(row_u64(tun0_row, "mtu"), Some(1476));
    assert_eq!(
        row_str(tun0_row, "mtu_source"),
        Some("tunnel_encap_default")
    );
}
