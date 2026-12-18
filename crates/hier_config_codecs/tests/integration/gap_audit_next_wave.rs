//! Bidirectional gap-audit tests for the next-wave codec gaps across
//! `Platform::ArubaAoscx`, `Platform::HpProcurve`, `Platform::AristaEos`,
//! and `Platform::CiscoIos`.
//!
//! Every test verifies all three reversibility invariants:
//! 1. `lower(emit(model)) == model`
//! 2. `render_tree(Strict)` round-trips both `model` and `residual` losslessly
//! 3. `emit(lower(emit(model))) == emit(model)` (idempotent second emit)

use hier_config_codecs::{codec_for_platform, lower_tree, lower_tree_model_only_ref, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{Ipv6Prefix, NeutralDeviceConfig, RenderMode, SwitchportMode};

fn tree_lines(tree: &Tree) -> Vec<String> {
    tree.lines(tree.root, false)
}

fn assert_all_reversibility_invariants(platform: Platform, raw_cfg: &str) -> NeutralDeviceConfig {
    let codec = codec_for_platform(platform).expect("codec for platform");
    let tree = Tree::from_str(platform, raw_cfg).expect("parse vendor config");
    let lowered = lower_tree(&tree).expect("lower vendor config");

    // 1. Model-only reversibility: lower(emit(model)) == model.
    let emitted = codec
        .emit(&lowered.neutral, lowered.vendor_ext.as_deref())
        .expect("emit model");
    let re_lowered_model = lower_tree_model_only_ref(&emitted).expect("re-lower emitted model");
    assert_eq!(
        re_lowered_model.neutral,
        lowered.neutral,
        "{platform:?}: lower(emit(model)) != model\n--- emitted ---\n{}",
        tree_lines(&emitted).join("\n")
    );

    // 2. Full lossless Strict round-trip (model + residual).
    let rendered =
        render_tree(&lowered, platform, RenderMode::Strict).expect("render strict same-vendor");
    assert!(
        rendered.dropped_residual.is_none(),
        "{platform:?}: unexpected dropped residual in Strict mode"
    );
    let round_tripped = lower_tree(&rendered.tree).expect("re-lower strict render");
    assert_eq!(
        round_tripped.neutral,
        lowered.neutral,
        "{platform:?}: strict round-trip mutated model\n--- rendered ---\n{}",
        tree_lines(&rendered.tree).join("\n")
    );
    assert_eq!(
        tree_lines(&round_tripped.residual.tree),
        tree_lines(&lowered.residual.tree),
        "{platform:?}: strict round-trip mutated residual"
    );

    // 3. Idempotent second emit: emit(lower(emit(model))) == emit(model).
    let second_emit = codec
        .emit(
            &re_lowered_model.neutral,
            re_lowered_model.vendor_ext.as_deref(),
        )
        .expect("second emit");
    assert_eq!(
        tree_lines(&second_emit),
        tree_lines(&emitted),
        "{platform:?}: emit is not idempotent"
    );

    lowered
}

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
    let lowered = assert_all_reversibility_invariants(Platform::ArubaAoscx, raw);
    let model = &lowered.neutral;

    let mlag = model.mlag().expect("mlag domain populated");
    assert_eq!(mlag.peer_link.as_deref(), Some("lag 256"));
    assert_eq!(
        mlag.member_lags.get(&10).map(String::as_str),
        Some("lag 10")
    );
    assert_eq!(
        mlag.member_lags.get(&20).map(String::as_str),
        Some("lag 20")
    );

    let lag10 = &model.interfaces["lag 10"];
    assert_eq!(lag10.switchport_mode(), Some(SwitchportMode::Trunk));
    assert_eq!(lag10.native_vlan(), Some(10));
    assert_eq!(
        lag10
            .allowed_vlans()
            .map_or(0, hier_config_ir::VlanSet::len),
        4094
    );

    let lag20 = &model.interfaces["lag 20"];
    assert_eq!(lag20.switchport_mode(), Some(SwitchportMode::Trunk));
    assert_eq!(lag20.native_vlan(), Some(10));
    assert!(lag20.allowed_vlans().is_some_and(|v| v.contains(&10)));
    assert!(lag20.allowed_vlans().is_some_and(|v| v.contains(&20)));
    assert_eq!(
        lag20
            .allowed_vlans()
            .map_or(0, hier_config_ir::VlanSet::len),
        2
    );

    assert_eq!(model.interfaces["1/1/1"].bundle_id(), Some("lag 10"));

    // Non-forwarding `ip igmp snooping enable` must remain losslessly in residual,
    // while `vsx-sync`, `multi-chassis`, `lacp rate`, `native ... tag`, and `allowed all`
    // must NOT leak into residual.
    let residual_lines = tree_lines(&lowered.residual.tree);
    assert!(
        residual_lines
            .iter()
            .any(|l| l.trim() == "ip igmp snooping enable"),
        "expected ip igmp snooping enable in residual, got: {residual_lines:?}"
    );
    assert!(
        !residual_lines.iter().any(|l| l.contains("vsx-sync")
            || l.contains("multi-chassis")
            || l.contains("lacp rate")
            || l.contains("vlan trunk")),
        "modeled AOS-CX lines leaked into residual: {residual_lines:?}"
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
    let lowered = assert_all_reversibility_invariants(Platform::ArubaAoscx, raw);
    assert!(
        lowered.residual.is_empty(),
        "unexpected residual: {:?}",
        tree_lines(&lowered.residual.tree)
    );
    let mlag = lowered.neutral.mlag().expect("mlag domain populated");
    assert_eq!(mlag.member_lags.get(&5).map(String::as_str), Some("lag 5"));
    assert!(lowered.neutral.interfaces.contains_key("lag 5"));

    let codec = codec_for_platform(Platform::ArubaAoscx).expect("aoscx codec");
    let emitted = codec
        .emit(&lowered.neutral, lowered.vendor_ext.as_deref())
        .expect("emit model");
    let lines = tree_lines(&emitted);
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
    let lowered = assert_all_reversibility_invariants(Platform::HpProcurve, raw);
    let model = &lowered.neutral;

    assert_eq!(
        model.interfaces["Vlan10"].ipv6_addresses(),
        vec!["2001:db8:10::1/64".parse::<Ipv6Prefix>().unwrap()]
    );
    assert!(
        !model.interfaces.contains_key("Vlan20"),
        "DHCPv6-only VLAN should not fabricate an empty SVI"
    );
    assert_eq!(
        model.interfaces["Vlan30"].ipv6_addresses(),
        vec!["2001:db8:30::1/64".parse::<Ipv6Prefix>().unwrap()]
    );

    let residual_lines = tree_lines(&lowered.residual.tree);
    assert!(
        !residual_lines.iter().any(|l| l.contains("2001:db8:")),
        "modeled static IPv6 addresses leaked into residual: {residual_lines:?}"
    );
    assert!(
        residual_lines
            .iter()
            .filter(|l| l.trim() == "ipv6 address dhcp full")
            .count()
            == 2,
        "expected both unmodeled DHCPv6 lines preserved in residual, got: {residual_lines:?}"
    );
    assert!(
        residual_lines.iter().any(|l| l.trim() == "ipv6 enable"),
        "standalone ipv6 enable on DHCPv6-only VLAN must remain in residual: {residual_lines:?}"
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
    let lowered = assert_all_reversibility_invariants(Platform::AristaEos, raw);
    assert!(
        lowered.residual.is_empty(),
        "no ip routing vrf MGMT must not leak into residual, got: {:?}",
        tree_lines(&lowered.residual.tree)
    );
    assert!(lowered.neutral.vrfs.contains_key("MGMT"));
    assert!(lowered.neutral.vrfs.contains_key("TENANT"));

    let codec = codec_for_platform(Platform::AristaEos).expect("eos codec");
    let emitted = codec
        .emit(&lowered.neutral, lowered.vendor_ext.as_deref())
        .expect("emit model");
    let lines = tree_lines(&emitted);
    assert!(
        lines.iter().any(|l| l.trim() == "no ip routing vrf MGMT"),
        "expected emitted `no ip routing vrf MGMT`, got: {lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.trim() == "ip routing vrf MGMT"),
        "must not emit `ip routing vrf MGMT` when disabled: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.trim() == "ip routing vrf TENANT"),
        "expected emitted `ip routing vrf TENANT`, got: {lines:?}"
    );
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
    let lowered = assert_all_reversibility_invariants(Platform::AristaEos, raw);
    assert!(
        !lowered.neutral.interfaces.contains_key("defaults"),
        "interface defaults must never create a bogus NeutralInterface"
    );
    assert!(lowered.neutral.interfaces.contains_key("Ethernet1"));

    let residual_lines = tree_lines(&lowered.residual.tree);
    assert!(
        residual_lines
            .iter()
            .any(|l| l.trim() == "interface defaults")
    );
    assert!(residual_lines.iter().any(|l| l.trim() == "mtu 9214"));
    assert!(residual_lines.iter().any(|l| l.trim() == "shutdown"));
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
    let lowered = assert_all_reversibility_invariants(Platform::CiscoIos, raw);
    assert!(
        lowered.residual.is_empty(),
        "empty VRF address-family blocks must not leak into residual, got: {:?}",
        tree_lines(&lowered.residual.tree)
    );
    assert!(lowered.neutral.vrfs.contains_key("MGMT"));
    assert_eq!(
        lowered.neutral.vrfs["TENANT"]
            .route_distinguisher
            .as_deref(),
        Some("65001:100")
    );

    let codec = codec_for_platform(Platform::CiscoIos).expect("ios codec");
    let emitted = codec
        .emit(&lowered.neutral, lowered.vendor_ext.as_deref())
        .expect("emit model");
    let lines = tree_lines(&emitted);
    assert!(
        lines.iter().any(|l| l.trim() == "address-family ipv4"),
        "expected emitted address-family ipv4, got: {lines:?}"
    );
    assert!(
        lines.iter().any(|l| l.trim() == "address-family ipv6"),
        "expected emitted address-family ipv6, got: {lines:?}"
    );
}
