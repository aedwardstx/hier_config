//! Integration tests for `SRv6` (RFC 8986 / RFC 9800 uSID / RFC 9252 / RFC 9352)
//! lowering and lossless round-trip across IOS-XR, Arista EOS, Juniper Junos, Nokia SR-OS, and FRR.

use crate::common::{
    assert_all, assert_eqs, assert_zero_residual, isis0, lower_raw, render_and_relower, strs,
    v6_addr,
};
use hier_config_codecs::{parse_frr_cumulus_sonic_config, parse_nokia_sros_config};
use hier_config_core::Platform;
use hier_config_ir::{Srv6BgpAllocMode, Srv6SidFormat};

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

    let ir1 = lower_raw(Platform::CiscoXr, cfg);
    assert_zero_residual(&ir1, "IOS-XR SRv6");
    let srv6 = ir1.neutral.srv6().expect("srv6");
    let vrf_bgp = ir1
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "CUST_A")
        .expect("CUST_A");
    let (_, ir2) = render_and_relower(&ir1, Platform::CiscoXr);
    assert!(srv6.enabled);
    assert_eqs!(
        srv6.encap_source_address => Some(v6_addr("fc00:0:1::1")); srv6.locators.len() => 2;
        srv6.locators["MAIN"].format => Srv6SidFormat::UsidF3216;
        srv6.locators["LOW-LAT"].algorithm => 128;
        isis0(&ir1.neutral).srv6_locators => strs(&["MAIN", "LOW-LAT"]);
        vrf_bgp.srv6_locator.as_deref() => Some("MAIN");
        vrf_bgp.srv6_alloc_mode => Some(Srv6BgpAllocMode::PerVrf);
        ir1.neutral.srv6() => ir2.neutral.srv6();
    );
}

#[test]
fn eos_junos_sros_frr_srv6_lowering() {
    let eos = lower_raw(
        Platform::AristaEos,
        "hostname eos-pe1\nrouter traffic-engineering\n segment-routing\n  srv6\n   encapsulation source-address fc00:0:2::1\n   locator MAIN prefix fc00:0:2::/48 micro-segment\n",
    );
    let junos = lower_raw(
        Platform::JuniperJunos,
        "set system host-name junos-pe1\nset routing-options source-packet-routing srv6 locator MAIN fc00:0:3::/48 micro-sid\nset routing-options source-packet-routing srv6 encapsulation source-address fc00:0:3::1\n",
    );
    let sros = parse_nokia_sros_config(
        "configure\n system\n  name \"sros-pe1\"\n exit\n router\n  segment-routing\n   srv6\n    source-address fc00:0:4::1\n    locator \"MAIN\"\n     prefix fc00:0:4::/48\n    exit\n   exit\n  exit\n exit\nexit all\n",
    );
    let frr = parse_frr_cumulus_sonic_config(
        "hostname frr-pe1\nsegment-routing\n srv6\n  encapsulation\n   source-address fc00:0:5::1\n  locators\n   locator MAIN\n    prefix fc00:0:5::/48 format usid-f3216\n   exit\n exit\n",
    );
    let (es, js, ss, fs) = (
        eos.neutral.srv6().expect("eos"),
        junos.neutral.srv6().expect("junos"),
        sros.srv6().expect("sros"),
        frr.srv6().expect("frr"),
    );
    assert_all!(es.enabled; js.enabled; ss.enabled; ss.locators.contains_key("MAIN"); fs.enabled);
    assert_eqs!(
        es.locators["MAIN"].format => Srv6SidFormat::UsidF3216;
        js.locators["MAIN"].format => Srv6SidFormat::UsidF3216;
        fs.locators["MAIN"].format => Srv6SidFormat::UsidF3216;
    );
}
