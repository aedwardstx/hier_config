//! Lossless round-trip and secret-redaction tests for EVPN/VXLAN, MLAG/vPC,
//! VRRP/HSRP, GRE/`IPsec` tunnels, and VLAN tag rewrite codecs across EOS, NX-OS,
//! IOS, and Junos.

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{FhrpProtocol, REDACTION_PLACEHOLDER, RenderMode, VlanRewrite};
use std::net::{IpAddr, Ipv4Addr};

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

    let tree = Tree::from_str(Platform::AristaEos, config).expect("parse EOS");
    let ir = lower_tree(&tree).expect("lower EOS");

    assert!(
        ir.residual.is_empty(),
        "residual should be empty: {:?}",
        ir.residual
    );
    assert_eq!(
        ir.neutral
            .vxlan_vnis()
            .map_or(0, std::collections::BTreeMap::len),
        2
    );
    assert_eq!(ir.neutral.vxlan_vnis().unwrap()[&10010].vlan, Some(10));
    assert!(ir.neutral.vxlan_vnis().unwrap()[&50001].is_l3);
    assert_eq!(
        ir.neutral.vxlan_vnis().unwrap()[&50001].vrf.as_deref(),
        Some("TENANT_A")
    );
    assert_eq!(
        ir.neutral.interfaces["Ethernet1"].vlan_rewrite(),
        Some(&VlanRewrite::Swap(200, 10))
    );
    assert_eq!(ir.neutral.interfaces["Vlan10"].fhrp_groups().len(), 1);
    assert_eq!(
        ir.neutral.interfaces["Vlan10"].fhrp_groups()[0].protocol,
        FhrpProtocol::Vrrp
    );
    let mlag = ir.neutral.mlag().expect("mlag");
    assert_eq!(mlag.domain_id, "MLAG-LEAF");
    assert_eq!(
        mlag.member_lags.get(&10).map(String::as_str),
        Some("Port-Channel10")
    );

    // Verify PSK redaction in default JSON serialization.
    let redacted_json = ir.to_json(false).expect("json");
    assert!(!redacted_json.contains("super-secret-eos-key"));
    assert!(redacted_json.contains(REDACTION_PLACEHOLDER));

    // Lossless round-trip: emit -> re-lower -> identical model.
    let rendered = render_tree(&ir, Platform::AristaEos, RenderMode::Strict).expect("render EOS");
    let re_ir = lower_tree(&rendered.tree).expect("re-lower EOS");
    assert_eq!(ir.neutral, re_ir.neutral);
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

    let tree = Tree::from_str(Platform::CiscoNxos, config).expect("parse NX-OS");
    let ir = lower_tree(&tree).expect("lower NX-OS");
    assert!(ir.residual.is_empty(), "residual: {:?}", ir.residual);
    assert_eq!(ir.neutral.vxlan_vnis().unwrap()[&10010].vlan, Some(10));
    assert_eq!(
        ir.neutral.vxlan_vnis().unwrap()[&50001].vrf.as_deref(),
        Some("TENANT_A")
    );
    let mlag = ir.neutral.mlag().expect("vpc");
    assert_eq!(mlag.domain_id, "100");
    assert_eq!(mlag.peer_link.as_deref(), Some("port-channel1000"));
    assert_eq!(
        mlag.member_lags.get(&10).map(String::as_str),
        Some("port-channel10")
    );

    let rendered = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render NX-OS");
    let re_ir = lower_tree(&rendered.tree).expect("re-lower NX-OS");
    assert_eq!(ir.neutral, re_ir.neutral);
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

    let tree = Tree::from_str(Platform::CiscoIos, config).expect("parse IOS");
    let ir = lower_tree(&tree).expect("lower IOS");
    assert!(ir.residual.is_empty(), "residual: {:?}", ir.residual);
    assert_eq!(
        ir.neutral.interfaces["GigabitEthernet0/1"].vlan_rewrite(),
        Some(&VlanRewrite::Push(300))
    );
    assert_eq!(
        ir.neutral.interfaces["GigabitEthernet0/1"].fhrp_groups()[0].protocol,
        FhrpProtocol::Hsrp
    );
    let json = ir.to_json(false).expect("json");
    assert!(!json.contains("ios-psk-secret"));

    let rendered = render_tree(&ir, Platform::CiscoIos, RenderMode::Strict).expect("render IOS");
    let re_ir = lower_tree(&rendered.tree).expect("re-lower IOS");
    assert_eq!(ir.neutral, re_ir.neutral);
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

    let tree = Tree::from_str(Platform::JuniperJunos, config).expect("parse Junos");
    let ir = lower_tree(&tree).expect("lower Junos");
    assert!(ir.residual.is_empty(), "residual: {:?}", ir.residual);
    assert_eq!(
        ir.neutral.interfaces["ge-0/0/0.0"].vlan_rewrite(),
        Some(&VlanRewrite::Pop)
    );
    assert_eq!(
        ir.neutral.interfaces["ge-0/0/0.0"].fhrp_groups()[0].virtual_ip,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    );
    let tun = ir.neutral.interfaces["gr-0/0/0.0"]
        .tunnel
        .as_deref()
        .expect("tunnel");
    assert_eq!(tun.tunnel_key, Some(55));

    let rendered =
        render_tree(&ir, Platform::JuniperJunos, RenderMode::Strict).expect("render Junos");
    let re_ir = lower_tree(&rendered.tree).expect("re-lower Junos");
    assert_eq!(ir.neutral, re_ir.neutral);
}
