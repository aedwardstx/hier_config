//! Bidirectional gap-audit tests for the next-wave codec gaps across
//! `Platform::ArubaAoscx`, `Platform::HpProcurve`, `Platform::AristaEos`,
//! and `Platform::CiscoIos`.
//!
//! Every test verifies all three reversibility invariants:
//! 1. `lower(emit(model)) == model`
//! 2. `render_tree(Strict)` round-trips both `model` and `residual` losslessly
//! 3. `emit(lower(emit(model))) == emit(model)` (idempotent second emit)

use crate::common::{
    assert_all, assert_eqs, assert_full_reversibility, assert_zero_residual_and_lossless,
    render_lines, residual_lines, v6_pfx,
};
use hier_config_core::Platform;
use hier_config_ir::SwitchportMode;

// ============================================================================
// 1. Aruba AOS-CX: MC-LAG, LACP rate, trunk native tag, trunk allowed all,
//    vlan vsx-sync, and lossless residual for ip igmp snooping enable
// ============================================================================

#[test]
fn aoscx_mc_lag_trunk_lacp_and_vlan_vsx_sync() {
    let raw = "\
hostname cx-vsx-01
vsx
    inter-switch-link lag 256
    keepalive peer 10.0.0.2
vlan 10
    name USERS
    vsx-sync
    ip igmp snooping enable
vlan 20
    name SERVERS
interface lag 10 multi-chassis
    no shutdown
    no routing
    vlan trunk native 10 tag
    vlan trunk allowed all
    lacp mode active
    lacp rate fast
interface lag 20 multi-chassis
    no shutdown
    no routing
    vlan trunk native 10
    vlan trunk allowed 10,20
    lacp mode active
    lacp rate slow
interface 1/1/1
    no shutdown
    lag 10
";
    let lowered = assert_zero_residual_and_lossless(Platform::ArubaAoscx, raw);
    let m = &lowered.neutral;
    let mlag = m.mlag().expect("mlag domain");
    let (lag10, lag20) = (&m.interfaces["lag 10"], &m.interfaces["lag 20"]);
    assert_all!(
        lag20.allowed_vlans().is_some_and(|v| v.contains(&10) && v.contains(&20));
        m.multicast().and_then(|mc| mc.igmp_snooping_vlans.get(&10)).is_some_and(|s| s.enabled);
    );
    assert_eqs!(
        mlag.peer_link.as_deref() => Some("lag 256");
        mlag.member_lags.get(&10).map(String::as_str) => Some("lag 10");
        mlag.member_lags.get(&20).map(String::as_str) => Some("lag 20");
        lag10.switchport_mode() => Some(SwitchportMode::Trunk); lag10.native_vlan() => Some(10);
        lag10.allowed_vlans().map_or(0, hier_config_ir::VlanSet::len) => 4094;
        lag20.switchport_mode() => Some(SwitchportMode::Trunk); lag20.native_vlan() => Some(10);
        lag20.allowed_vlans().map_or(0, hier_config_ir::VlanSet::len) => 2;
        m.interfaces["1/1/1"].bundle_id() => Some("lag 10");
    );
}

#[test]
fn aoscx_mc_lag_without_vsx_stanza_reversible() {
    let raw = "\
hostname cx-mclag-only
vlan 10
    name USERS
interface lag 5 multi-chassis
    no shutdown
    no routing
    vlan access 10
    lacp mode active
    lacp rate fast
";
    let lowered = assert_zero_residual_and_lossless(Platform::ArubaAoscx, raw);
    let mlag = lowered.neutral.mlag().expect("mlag domain populated");
    assert_eq!(mlag.member_lags.get(&5).map(String::as_str), Some("lag 5"));
    assert!(lowered.neutral.interfaces.contains_key("lag 5"));

    let lines = render_lines(&lowered, Platform::ArubaAoscx);
    assert!(
        lines
            .iter()
            .any(|l| l.trim() == "interface lag 5 multi-chassis"),
        "expected emitted multi-chassis header, got: {lines:?}"
    );
}

// ============================================================================
// 2. HP ProCurve: VLAN IPv6 SVI (`ipv6 enable`, `ipv6 address <prefix>`) and
//    lossless residual for unmodeled DHCPv6 (`ipv6 address dhcp full`)
// ============================================================================

#[test]
fn hp_procurve_vlan_ipv6_svi_and_dhcpv6_residual() {
    let raw = "\
hostname \"procurve-v6-svi\"
vlan 10
 name \"CORP\"
 untagged 1-2
 ipv6 enable
 ipv6 address 2001:db8:10::1/64
vlan 20
 name \"DHCPV6_ONLY\"
 ipv6 enable
 ipv6 address dhcp full
vlan 30
 name \"MIXED_V6\"
 ipv6 enable
 ipv6 address 2001:db8:30::1/64
 ipv6 address dhcp full
";
    let lowered = assert_zero_residual_and_lossless(Platform::HpProcurve, raw);
    let m = &lowered.neutral;
    let v20 = m.interfaces["Vlan20"].services().expect("Vlan20 services");
    assert!(v20.ipv6_enabled);
    assert_eqs!(
        m.interfaces["Vlan10"].ipv6_addresses() => vec![v6_pfx("2001:db8:10::1/64")];
        v20.ipv6_dhcp_mode.as_deref() => Some("full");
        m.interfaces["Vlan30"].ipv6_addresses() => vec![v6_pfx("2001:db8:30::1/64")];
        m.interfaces["Vlan30"].services().and_then(|s| s.ipv6_dhcp_mode.as_deref()) => Some("full");
    );
}

// ============================================================================
// 3. Arista EOS: `no ip routing vrf <name>` with Management interface + static
//    route, and `interface defaults` (`mtu <n>`, `ethernet / shutdown`)
// ============================================================================

#[test]
fn arista_eos_no_ip_routing_vrf_with_mgmt_interface_and_static_route() {
    let raw = "\
hostname eos-mgmt-vrf
vrf instance MGMT
vrf instance TENANT
 description Customer VRF
interface Management1
 vrf MGMT
 ip address 10.0.0.10/24
interface Ethernet1
 no switchport
 vrf TENANT
 ip address 192.0.2.1/30
ip route vrf MGMT 0.0.0.0/0 10.0.0.1
no ip routing vrf MGMT
ip routing vrf TENANT
";
    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, raw);
    assert!(lowered.neutral.vrfs.contains_key("MGMT"));
    assert!(lowered.neutral.vrfs.contains_key("TENANT"));

    let lines = render_lines(&lowered, Platform::AristaEos);
    assert!(lines.iter().any(|l| l.trim() == "no ip routing vrf MGMT"));
    assert!(!lines.iter().any(|l| l.trim() == "ip routing vrf MGMT"));
    assert!(lines.iter().any(|l| l.trim() == "ip routing vrf TENANT"));
}

#[test]
fn arista_eos_interface_defaults_mtu_and_ethernet_shutdown() {
    let raw = "\
hostname eos-defaults-mtu
interface defaults
 mtu 9214
 ethernet
  shutdown
interface Ethernet1
 description Uplink
 no switchport
 ip address 192.0.2.1/30
";
    let lowered = assert_full_reversibility(Platform::AristaEos, raw);
    assert!(
        !lowered.neutral.interfaces.contains_key("defaults"),
        "interface defaults must never create a bogus NeutralInterface"
    );
    assert!(lowered.neutral.interfaces.contains_key("Ethernet1"));
    assert!(residual_lines(&lowered).is_empty());

    let stanzas = &lowered
        .vendor_ext
        .as_ref()
        .expect("vendor_ext")
        .data()
        .stanzas;
    let defaults = stanzas
        .get("interface defaults")
        .expect("interface defaults stanza");
    for expected in ["mtu 9214", "shutdown"] {
        assert!(defaults.iter().any(|l| l.trim() == expected), "{expected}");
    }
}

// ============================================================================
// 4. Cisco IOS: `vrf definition <name>` with empty `address-family ipv4/ipv6`
//    blocks (`address-family ipv4` + `exit-address-family` with no RTs)
// ============================================================================

#[test]
fn cisco_ios_vrf_definition_empty_address_family_blocks() {
    let raw = "\
hostname ios-vrf-empty-af
vrf definition MGMT
 !
 address-family ipv4
 exit-address-family
 !
 address-family ipv6
 exit-address-family
vrf definition TENANT
 rd 65001:100
 address-family ipv4
  exit-address-family
";
    let lowered = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    assert!(lowered.neutral.vrfs.contains_key("MGMT"));
    assert_eq!(
        lowered.neutral.vrfs["TENANT"]
            .route_distinguisher
            .as_deref(),
        Some("65001:100")
    );

    let lines = render_lines(&lowered, Platform::CiscoIos);
    for expected in ["address-family ipv4", "address-family ipv6"] {
        assert!(lines.iter().any(|l| l.trim() == expected), "{expected}");
    }
}
