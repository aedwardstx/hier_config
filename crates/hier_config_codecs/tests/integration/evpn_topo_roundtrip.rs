//! Lossless round-trip and secret-redaction tests for EVPN/VXLAN, MLAG/vPC,
//! VRRP/HSRP, GRE/`IPsec` tunnels, and VLAN tag rewrite codecs across EOS, NX-OS,
//! IOS, and Junos.

use crate::common::{assert_eqs, assert_password_redacted, assert_zero_residual_roundtrip, ip4};
use hier_config_core::Platform;
use hier_config_ir::{FhrpProtocol, VlanRewrite};

#[test]
fn eos_vxlan_mlag_vrrp_tunnel_and_vlan_swap_roundtrip() {
    let config = "\
hostname leaf1
vlan 10
   name USERS
interface Loopback1
   ip address 192.0.2.11/32
interface Ethernet1
   switchport mode trunk
   switchport trunk allowed vlan 10
   switchport vlan mapping 200 10
interface Port-Channel10
   switchport mode trunk
   mlag 10
interface Vlan10
   ip address 198.51.100.2/24
   vrrp 10 ipv4 198.51.100.1
   vrrp 10 priority-level 120
   vrrp 10 preempt
interface Tunnel0
   ip address 203.0.113.1/30
   tunnel source 192.0.2.11
   tunnel destination 192.0.2.12
   tunnel key 7
   tunnel protection ipsec profile EDGE-IPSEC
   tunnel ipsec pre-shared-key super-secret-eos-key
interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vlan 10 vni 10010
   vxlan vrf TENANT_A vni 50001
   vxlan vlan 10 flood vtep 192.0.2.12
mlag configuration
   domain-id MLAG-LEAF
   local-interface Vlan4094
   peer-address 192.0.2.254
   peer-link Port-Channel1000
";

    let ir = assert_zero_residual_roundtrip(Platform::AristaEos, config);
    let m = &ir.neutral;
    let vnis = m.vxlan_vnis().unwrap();
    let mlag = m.mlag().expect("mlag");
    assert!(vnis[&50001].is_l3);
    assert_eqs!(
        vnis.len() => 2; vnis[&10010].vlan => Some(10); vnis[&50001].vrf.as_deref() => Some("TENANT_A");
        m.interfaces["Ethernet1"].vlan_rewrite() => Some(&VlanRewrite::Swap(200, 10));
        m.interfaces["Vlan10"].fhrp_groups().len() => 1;
        m.interfaces["Vlan10"].fhrp_groups()[0].protocol => FhrpProtocol::Vrrp;
        mlag.domain_id => "MLAG-LEAF"; mlag.member_lags.get(&10).map(String::as_str) => Some("Port-Channel10");
    );
    assert_password_redacted(&ir, "super-secret-eos-key");
}

#[test]
fn nxos_nve_and_vpc_roundtrip() {
    let config = "\
hostname nx-leaf1
vlan 10
   name APP
   vn-segment 10010
vrf context TENANT_A
   vni 50001
vpc domain 100
   peer-keepalive destination 192.0.2.2
interface port-channel1000
   switchport mode trunk
   vpc peer-link
interface port-channel10
   switchport mode trunk
   vpc 10
interface nve1
   source-interface loopback1
   member vni 10010
      peer-ip 192.0.2.12
   member vni 50001 associate-vrf
";

    let ir = assert_zero_residual_roundtrip(Platform::CiscoNxos, config);
    let vnis = ir.neutral.vxlan_vnis().unwrap();
    let mlag = ir.neutral.mlag().expect("vpc");
    assert_eqs!(
        vnis[&10010].vlan => Some(10); vnis[&50001].vrf.as_deref() => Some("TENANT_A");
        mlag.domain_id => "100"; mlag.peer_link.as_deref() => Some("port-channel1000");
        mlag.member_lags.get(&10).map(String::as_str) => Some("port-channel10");
    );
}

#[test]
fn ios_hsrp_tunnel_and_vlan_rewrite_roundtrip() {
    let config = "\
hostname ios-r1
interface GigabitEthernet0/1
 ip address 192.0.2.2 255.255.255.0
 standby 20 ip 192.0.2.1
 standby 20 priority 115
 standby 20 preempt
 rewrite ingress tag push dot1q 300 symmetric
interface Tunnel0
 ip address 203.0.113.1 255.255.255.252
 tunnel source 192.0.2.2
 tunnel destination 192.0.2.3
 tunnel key 99
 tunnel protection ipsec profile DMVPN
 tunnel ipsec pre-shared-key ios-psk-secret
";

    let ir = assert_zero_residual_roundtrip(Platform::CiscoIos, config);
    let g1 = &ir.neutral.interfaces["GigabitEthernet0/1"];
    assert_eqs!(g1.vlan_rewrite() => Some(&VlanRewrite::Push(300)); g1.fhrp_groups()[0].protocol => FhrpProtocol::Hsrp);
    assert!(!ir.to_json(false).expect("json").contains("ios-psk-secret"));
}

#[test]
fn junos_vrrp_tunnel_and_vlan_rewrite_roundtrip() {
    let config = "\
set system host-name junos-r1
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24 vrrp-group 10 virtual-address 192.0.2.1
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24 vrrp-group 10 priority 130
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24 vrrp-group 10 preempt
set interfaces ge-0/0/0 unit 0 input-vlan-map pop
set interfaces gr-0/0/0 unit 0 tunnel source 192.0.2.2
set interfaces gr-0/0/0 unit 0 tunnel destination 192.0.2.3
set interfaces gr-0/0/0 unit 0 tunnel key 55
";

    let ir = assert_zero_residual_roundtrip(Platform::JuniperJunos, config);
    let g0 = &ir.neutral.interfaces["ge-0/0/0.0"];
    assert_eqs!(
        g0.vlan_rewrite() => Some(&VlanRewrite::Pop);
        g0.fhrp_groups()[0].virtual_ip => ip4(192, 0, 2, 1);
        ir.neutral.interfaces["gr-0/0/0.0"].tunnel.as_deref().expect("tunnel").tunnel_key => Some(55);
    );
}
