//! Integration tests for `SRv6` (RFC 8986 / RFC 9800 uSID / RFC 9252 / RFC 9352)
//! lowering and lossless round-trip across IOS-XR, Arista EOS, Juniper Junos, Nokia SR-OS, and FRR.

use hier_config_codecs::{
    lower_tree, parse_frr_cumulus_sonic_config, parse_nokia_sros_config, render_tree,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{RenderMode, Srv6BgpAllocMode, Srv6SidFormat};

#[test]
fn cisco_xr_srv6_usid_isis_bgp_lossless_zero_residuals() {
    let cfg = "\
hostname xr-pe1
interface Loopback0
 ipv6 address fc00:0:1::1/128
segment-routing
 srv6
  encapsulation
   source-address fc00:0:1::1
  formats
   format usid-f3216
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:1::/48
   locator LOW-LAT
    micro-segment behavior unode psp-usd
    prefix fc00:0:101::/48
    algorithm 128
router isis CORE
 net 49.0001.0010.0000.0001.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
   locator LOW-LAT
router bgp 65000
 bgp router-id 10.0.0.1
 vrf CUST_A
  address-family ipv4 unicast
   segment-routing srv6
    locator MAIN
    alloc mode per-vrf
";

    let tree1 = Tree::from_str(Platform::CiscoXr, cfg).expect("parse xr srv6");
    let ir1 = lower_tree(&tree1).expect("lower xr srv6");
    assert!(
        ir1.residual.is_empty(),
        "expected zero residuals on IOS-XR SRv6, got: {:?}",
        ir1.residual
    );

    let srv6 = ir1.neutral.srv6().expect("srv6 config populated");
    assert!(srv6.enabled);
    assert_eq!(
        srv6.encap_source_address,
        Some("fc00:0:1::1".parse().expect("v6"))
    );
    assert_eq!(srv6.locators.len(), 2);
    assert_eq!(srv6.locators["MAIN"].format, Srv6SidFormat::UsidF3216);
    assert_eq!(srv6.locators["LOW-LAT"].algorithm, 128);
    assert_eq!(
        ir1.neutral.routing.isis_processes[0].srv6_locators,
        vec!["MAIN".to_string(), "LOW-LAT".to_string()]
    );
    let vrf_bgp = ir1
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "CUST_A")
        .expect("CUST_A bgp");
    assert_eq!(vrf_bgp.srv6_locator.as_deref(), Some("MAIN"));
    assert_eq!(vrf_bgp.srv6_alloc_mode, Some(Srv6BgpAllocMode::PerVrf));

    let rendered = render_tree(&ir1, Platform::CiscoXr, RenderMode::Strict).expect("emit xr srv6");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower xr srv6");
    assert_eq!(
        ir1.neutral.srv6(),
        ir2.neutral.srv6(),
        "SRv6 IR must round-trip losslessly"
    );
}

#[test]
fn eos_junos_sros_frr_srv6_lowering() {
    // Arista EOS
    let eos_tree = Tree::from_str(
        Platform::AristaEos,
        "\
hostname eos-pe1
router traffic-engineering
 segment-routing
  srv6
   encapsulation source-address fc00:0:2::1
   locator MAIN prefix fc00:0:2::/48 micro-segment
",
    )
    .expect("parse eos srv6");
    let eos_ir = lower_tree(&eos_tree).expect("lower eos srv6");
    let eos_s6 = eos_ir.neutral.srv6().expect("eos srv6");
    assert!(eos_s6.enabled);
    assert_eq!(eos_s6.locators["MAIN"].format, Srv6SidFormat::UsidF3216);

    // Juniper Junos
    let junos_tree = Tree::from_str(
        Platform::JuniperJunos,
        "\
set system host-name junos-pe1
set routing-options source-packet-routing srv6 locator MAIN fc00:0:3::/48 micro-sid
set routing-options source-packet-routing srv6 encapsulation source-address fc00:0:3::1
",
    )
    .expect("parse junos srv6");
    let junos_ir = lower_tree(&junos_tree).expect("lower junos srv6");
    let j_s6 = junos_ir.neutral.srv6().expect("junos srv6");
    assert!(j_s6.enabled);
    assert_eq!(j_s6.locators["MAIN"].format, Srv6SidFormat::UsidF3216);

    // Nokia SR-OS
    let sros = parse_nokia_sros_config(
        "\
configure
    system
        name \"sros-pe1\"
    exit
    router
        segment-routing
            srv6
                source-address fc00:0:4::1
                locator \"MAIN\"
                    prefix fc00:0:4::/48
                exit
            exit
        exit
    exit
exit all
",
    );
    let sros_s6 = sros.srv6().expect("sros srv6");
    assert!(sros_s6.enabled);
    assert!(sros_s6.locators.contains_key("MAIN"));

    // FRR
    let frr = parse_frr_cumulus_sonic_config(
        "\
hostname frr-pe1
segment-routing
 srv6
  encapsulation
   source-address fc00:0:5::1
  locators
   locator MAIN
    prefix fc00:0:5::/48 format usid-f3216
   exit
 exit
",
    );
    let frr_s6 = frr.srv6().expect("frr srv6");
    assert!(frr_s6.enabled);
    assert_eq!(frr_s6.locators["MAIN"].format, Srv6SidFormat::UsidF3216);
}
