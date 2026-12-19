//! Lossless round-trip tests for Spanning Tree Protocol (STP / RSTP / MSTP)
//! lowering and emission across Cisco IOS, Arista EOS, Cisco NX-OS, and Juniper Junos.

use crate::common::{assert_all, assert_eqs, assert_zero_residual_roundtrip};
use hier_config_core::Platform;
use hier_config_ir::{NeutralDeviceConfig, StpMode};

fn assert_stp_roundtrip(
    platform: Platform,
    raw: &str,
    expected_mode: StpMode,
) -> NeutralDeviceConfig {
    let ir = assert_zero_residual_roundtrip(platform, raw);
    assert_eq!(
        ir.neutral.stp().expect("model.stp populated").mode,
        expected_mode
    );
    ir
}

#[test]
fn cisco_ios_stp_roundtrip() {
    let cfg = "\
hostname sw-ios-1
vlan 10
 name USERS
spanning-tree mode rapid-pvst
spanning-tree priority 8192
spanning-tree vlan 10 priority 4096
spanning-tree vlan 20,30-31 priority 16384
interface GigabitEthernet0/1
 switchport mode trunk
 switchport trunk allowed vlan 10,20
 spanning-tree cost 19
 spanning-tree port-priority 64
 spanning-tree guard root
interface GigabitEthernet0/2
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 spanning-tree bpduguard enable
";
    let ir = assert_stp_roundtrip(Platform::CiscoIos, cfg, StpMode::RapidPvst);
    let stp = ir.neutral.stp().expect("stp");
    let g1 = ir.neutral.interfaces["GigabitEthernet0/1"]
        .stp()
        .expect("g1");
    let g2 = ir.neutral.interfaces["GigabitEthernet0/2"]
        .stp()
        .expect("g2");
    assert_all!(g1.root_guard; !g1.portfast; g2.portfast; g2.bpdu_guard);
    assert_eqs!(
        stp.bridge_priority => Some(8192); stp.vlan_priorities.get(&10) => Some(&4096);
        stp.vlan_priorities.get(&20) => Some(&16384); stp.vlan_priorities.get(&30) => Some(&16384);
        stp.vlan_priorities.get(&31) => Some(&16384);
        g1.cost => Some(19); g1.port_priority => Some(64);
    );
}

#[test]
fn arista_eos_stp_roundtrip() {
    let cfg = "\
hostname sw-eos-1
vlan 10
spanning-tree mode mst
spanning-tree priority 4096
spanning-tree vlan 10 priority 4096
interface Ethernet1
 switchport mode trunk
 spanning-tree cost 4
 spanning-tree port-priority 112
 spanning-tree guard root
interface Ethernet2
 switchport mode access
 switchport access vlan 10
 spanning-tree portfast
 spanning-tree bpduguard enable
";
    assert_stp_roundtrip(Platform::AristaEos, cfg, StpMode::Mstp);
}

#[test]
fn cisco_nxos_stp_roundtrip() {
    let cfg = "\
hostname sw-nxos-1
vlan 10
spanning-tree mode pvst
spanning-tree vlan 10 priority 4096
interface Ethernet1/1
 switchport mode trunk
 spanning-tree cost 4
 spanning-tree port-priority 64
 spanning-tree port type edge
 spanning-tree bpduguard enable
 spanning-tree guard root
";
    assert_stp_roundtrip(Platform::CiscoNxos, cfg, StpMode::Pvst);
}

#[test]
fn juniper_junos_stp_roundtrip() {
    let cfg = "\
set system host-name sw-junos-1
set protocols rstp bridge-priority 4k
set protocols vstp vlan 10 bridge-priority 4096
set protocols rstp interface ge-0/0/0 cost 19
set protocols rstp interface ge-0/0/0 priority 64
set protocols rstp interface ge-0/0/0 no-root-port
set protocols rstp interface ge-0/0/1 edge
set protocols layer2-control bpdu-block interface ge-0/0/1
";
    assert_stp_roundtrip(Platform::JuniperJunos, cfg, StpMode::RapidPvst);

    let disabled_cfg = "\
set system host-name sw-junos-2
set protocols rstp disable
";
    assert_stp_roundtrip(Platform::JuniperJunos, disabled_cfg, StpMode::Disabled);
}

#[test]
fn no_spanning_tree_sets_disabled_mode() {
    let cfg = "\
hostname sw-disabled
no spanning-tree
";
    assert_stp_roundtrip(Platform::CiscoIos, cfg, StpMode::Disabled);
}
