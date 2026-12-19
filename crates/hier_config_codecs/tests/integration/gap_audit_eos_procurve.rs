//! Bidirectional gap-audit tests for Arista EOS and HP `ProCurve` codecs.
//!
//! Verifies every P1/P2 forwarding gap added in `arista_eos.rs` and
//! `hp_procurve.rs` against all three reversibility invariants:
//! 1. `lower(emit(model)) == model`
//! 2. `render_tree(Strict)` round-trips both `model` and `residual`
//! 3. `emit(lower(emit(model))) == emit(model)` (idempotent second emit)

use crate::common::{
    assert_all, assert_eqs, assert_full_reversibility, assert_lines_contain_all,
    assert_zero_residual_and_lossless, ip4, ipv4_acl, ipv6_acl, svc,
};
use hier_config_codecs::preprocess_config_text;
use hier_config_core::Platform;
use hier_config_ir::{AclAction, IpPrefix, IpProtocol, StpMode};

#[allow(clippy::cognitive_complexity)]
#[test]
fn arista_eos_prefix_lists_with_and_without_seq_and_ipv6() {
    let cfg = "\
hostname eos-gap-pl
ip prefix-list MIXED_PL seq 10 permit 10.0.0.0/8 ge 24 le 24
ip prefix-list MIXED_PL permit 192.0.2.0/24
ip prefix-list MIXED_PL seq 30 deny 0.0.0.0/0 le 32
ip prefix-list BLOCK_PL
   seq 10 permit 172.16.0.0/12 eq 24
   20 deny 198.51.100.0/24
   permit 203.0.113.0/24
ipv6 prefix-list V6_PL seq 10 permit 2001:db8::/32 ge 48 le 64
ipv6 prefix-list V6_PL deny ::/0 le 128
";
    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, cfg);
    let pls = &lowered.neutral.policy.prefix_lists;
    let (mixed, block, v6) = (&pls["MIXED_PL"], &pls["BLOCK_PL"], &pls["V6_PL"]);
    assert!(matches!(v6.entries[0].prefix, IpPrefix::V6(_)));
    assert_eqs!(
        mixed.entries.len() => 3; mixed.entries[0].sequence => Some(10);
        mixed.entries[0].min_prefix_len => Some(24); mixed.entries[0].max_prefix_len => Some(24);
        mixed.entries[1].sequence => None; mixed.entries[1].action => AclAction::Permit;
        mixed.entries[2].sequence => Some(30); mixed.entries[2].action => AclAction::Deny;
        block.entries.len() => 3; block.entries[0].min_prefix_len => Some(24);
        block.entries[0].max_prefix_len => Some(24); block.entries[1].sequence => Some(20);
        block.entries[2].sequence => None;
        v6.entries.len() => 2; v6.entries[0].min_prefix_len => Some(48);
        v6.entries[0].max_prefix_len => Some(64); v6.entries[1].sequence => None;
    );
}

#[test]
fn arista_eos_vrf_ip_routing_and_no_ip_routing() {
    let cfg = "\
hostname eos-gap-vrf
vrf instance MGMT
vrf instance TENANT
 description Customer VRF
 rd 65001:100
vrf instance BGP_ONLY
no ip routing vrf MGMT
ip routing vrf TENANT
ip routing vrf BGP_ONLY
interface Ethernet1
 no switchport
 vrf TENANT
 ip address 192.0.2.1/30
router bgp 65001
 vrf BGP_ONLY
  neighbor 198.51.100.2 remote-as 65100
";
    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, cfg);
    for vrf in ["MGMT", "TENANT", "BGP_ONLY"] {
        assert!(lowered.neutral.vrfs.contains_key(vrf), "{vrf}");
    }
}

#[test]
fn arista_eos_bgp_neighbor_knobs_and_unmodeled_residuals() {
    let cfg = "\
hostname eos-gap-bgp
router bgp 65001
 router-id 10.255.0.1
 update wait-install
 neighbor SPINE peer group
 neighbor SPINE remote-as 65002
 neighbor SPINE update-source Loopback 0
 neighbor SPINE send-community standard extended large
 neighbor SPINE next-hop-self all
 neighbor SPINE bfd
 neighbor SPINE maximum-routes 12000
 neighbor 10.0.12.2 peer group SPINE
 neighbor 10.0.12.3 remote-as 65003
 neighbor 10.0.12.3 update-source lo0
 neighbor 10.0.12.3 send-community large
 neighbor 10.0.12.3 next-hop-self
";
    let lowered = assert_full_reversibility(Platform::AristaEos, cfg);
    let bgp = &lowered.neutral.routing.bgp_processes[0];
    let pg = &bgp.peer_groups["SPINE"];
    assert_eq!(pg.update_source.as_deref(), Some("Loopback0"));
    assert!(pg.send_community && pg.next_hop_self);

    for peer in [ip4(10, 0, 12, 2), ip4(10, 0, 12, 3)] {
        let nbr = &bgp.neighbors[&peer];
        assert_eq!(nbr.update_source.as_deref(), Some("Loopback0"));
        assert!(nbr.send_community && nbr.next_hop_self);
    }

    // BGP `maximum-routes` (`BgpMaximumPrefix`) and `update wait-install`
    // (`BgpProcess.update_wait_install`) are modeled in Ring 1, while EOS
    // `neighbor <pg> bfd` is captured in Ring 2 `VendorExtension` stanzas
    // with zero residual.
    assert_eq!(pg.maximum_prefix.map(|m| m.limit), Some(12000));
    assert!(bgp.update_wait_install);
    assert!(lowered.residual.is_empty());
    let bgp_ext = &lowered
        .vendor_ext
        .as_ref()
        .expect("vendor_ext")
        .data()
        .stanzas["router bgp 65001"];
    assert_lines_contain_all(bgp_ext, &["neighbor SPINE bfd"]);
    assert!(
        !bgp_ext.iter().any(|l| l.trim() == "update wait-install"),
        "update wait-install must be promoted to Ring 1, not Ring 2: {bgp_ext:?}"
    );
}

#[test]
fn arista_eos_interface_defaults_not_treated_as_interface() {
    let cfg = "\
hostname eos-gap-defaults
interface defaults
 ethernet
  shutdown
interface Ethernet1
 description Uplink
 no switchport
 ip address 192.0.2.1/30
";
    let lowered = assert_full_reversibility(Platform::AristaEos, cfg);
    assert!(
        !lowered.neutral.interfaces.contains_key("defaults"),
        "interface defaults must not create a bogus NeutralInterface"
    );
    assert!(lowered.neutral.interfaces.contains_key("Ethernet1"));
    assert!(lowered.residual.is_empty());
    let defaults_ext = &lowered
        .vendor_ext
        .as_ref()
        .expect("vendor_ext")
        .data()
        .stanzas["interface defaults"];
    assert!(defaults_ext.iter().any(|l| l.trim() == "shutdown"));
}

#[test]
fn hp_procurve_stp_mode_and_per_port_knobs() {
    let cfg = "\
hostname \"procurve-stp-gap\"
spanning-tree
spanning-tree mode rapid-pvst
spanning-tree priority 2
spanning-tree 1-2 admin-edge-port
spanning-tree 1-2 bpdu-protection
spanning-tree 3 path-cost 2000
spanning-tree 3 priority 4
spanning-tree 4 admin-edge-port bpdu-protection
";
    let lowered = assert_zero_residual_and_lossless(Platform::HpProcurve, cfg);
    let stp = lowered.neutral.stp().expect("stp config");
    assert_eq!(stp.mode, StpMode::RapidPvst);
    assert_eq!(stp.bridge_priority, Some(8192));

    for port in ["1", "4"] {
        let p = lowered.neutral.interfaces[port].stp().expect("port stp");
        assert!(p.portfast && p.bpdu_guard, "{port}");
    }
    let p3 = lowered.neutral.interfaces["3"].stp().expect("port 3 stp");
    assert_eq!(p3.cost, Some(2000));
    assert_eq!(p3.port_priority, Some(4));
}

#[test]
fn hp_procurve_vlan_no_ip_address_and_nac_gaps() {
    let cfg = "\
hostname \"procurve-nac-gap\"
vlan 10
 name \"USERS\"
 no ip address
 untagged 1-2
policy user \"CORP_POLICY\"
 10 class ipv4 \"ALLOW_WEB\" action permit
 20 class ipv6 \"DENY_V6\" action deny
aaa port-access authenticator active
aaa port-access authenticator 1-2 client-limit 2
aaa port-access authenticator 1 control auto
";
    let lowered = assert_zero_residual_and_lossless(Platform::HpProcurve, cfg);
    assert_all!(
        lowered.neutral.vlans().is_some_and(|m| m.contains_key(&10));
        !lowered.neutral.interfaces.contains_key("Vlan10");
        lowered.neutral.interfaces["1"].nac_policy().is_some_and(|n| n.dot1x_enabled);
        lowered.neutral.interfaces["2"].nac_policy().is_some_and(|n| n.dot1x_enabled);
    );
    assert_eq!(
        svc(&lowered.neutral).nac_user_roles["CORP_POLICY"]
            .policy
            .as_deref(),
        Some("10 class ipv4 ALLOW_WEB action permit; 20 class ipv6 DENY_V6 action deny")
    );
}

#[allow(clippy::cognitive_complexity)]
#[test]
fn hp_procurve_ipv4_and_ipv6_acl_edge_lines() {
    let cfg = "\
hostname \"procurve-acl-gap\"
ip access-list standard \"MGMT_HOSTS\"
 10 permit 192.0.2.1
 20 permit 10.10.0.0 0.0.255.255
 30 deny any log
ip access-list extended \"WEB_FILTER\"
 10 permit tcp 192.0.2.0 255.255.255.0 range 1024 65535 any eq https
 20 permit udp any any eq dns
 30 deny ip any any log
ipv6 access-list \"V6_EDGE\"
 10 permit tcp 2001:db8:1::/64 any eq https
 20 permit icmpv6 any any
 30 deny ipv6 any any log
vlan 10
 name \"DATA\"
 ip address 192.0.2.1 255.255.255.0
 ip access-group \"WEB_FILTER\" in
 ipv6 access-group \"V6_EDGE\" in
";
    let lowered = assert_zero_residual_and_lossless(Platform::HpProcurve, cfg);
    let (std_acl, ext_acl, v6_acl) = (
        ipv4_acl(&lowered.neutral, "MGMT_HOSTS"),
        ipv4_acl(&lowered.neutral, "WEB_FILTER"),
        ipv6_acl(&lowered.neutral, "V6_EDGE"),
    );
    assert_all!(
        std_acl.lines[0].src_prefix.is_some(); std_acl.lines[2].src_prefix.is_none();
        std_acl.lines[2].log; ext_acl.lines[2].log; v6_acl.lines[2].log;
    );
    assert_eqs!(
        std_acl.lines.len() => 3; ext_acl.lines.len() => 3; ext_acl.lines[0].protocol => IpProtocol::Tcp;
        ext_acl.lines[0].src_ports[0].start() => 1024; ext_acl.lines[0].src_ports[0].end() => 65535;
        ext_acl.lines[0].dst_ports[0].start() => 443; ext_acl.lines[1].dst_ports[0].start() => 53;
        v6_acl.lines.len() => 3; v6_acl.lines[0].protocol => IpProtocol::Tcp;
        v6_acl.lines[0].dst_ports[0].start() => 443; v6_acl.lines[1].protocol => IpProtocol::Icmpv6;
        lowered.neutral.interfaces["Vlan10"].ingress_ipv6_acl() => Some("V6_EDGE");
    );
}

#[test]
fn arista_eos_evpn_vxlan_ebgp_multicast_banner_and_defaults_zero_residual() {
    let raw = "\
hostname eos-synth-leaf
ip dhcp relay information option
sflow interface egress enable default
interface defaults
 mtu 9214
 ethernet
  shutdown
banner login
####################################
Authorized access only.
####################################
EOF
vlan 10
 name CORP_DATA
vlan 20
 name TENANT_A
vrf instance TENANT
ip routing vrf TENANT
ip prefix-list PL-UNDERLAY
 seq 10 permit 198.51.100.0/24 le 32
ip community-list regexp CL-TENANT permit 65100:[0-9]+
route-map RM-EVPN-IN permit 10
 match ip address prefix-list PL-UNDERLAY
 set local-preference 200
interface Loopback0
 ip address 198.51.100.1/32
interface Loopback1
 ip address 198.51.100.2/32
interface Port-Channel1
 bfd per-link
 switchport mode trunk
 switchport trunk allowed vlan 10,20
interface Vlan10
 vrf TENANT
 ip address virtual 192.0.2.1/24
interface Vxlan1
 description SYNTH_LEAF_VTEP
 vxlan source-interface Loopback0
 vxlan mlag source-interface Loopback1
 vxlan virtual-router encapsulation mac-address mlag-system-id
 vxlan udp-port 4789
 vxlan vlan 10 vni 10010
 vxlan vlan 10 multicast group 239.1.1.10
 vxlan vrf TENANT vni 50001
 vxlan vrf TENANT multicast group 239.1.2.1
router bgp 65101
 router-id 198.51.100.1
 update wait-install
 neighbor EVPN-OVERLAY peer group
 neighbor EVPN-OVERLAY remote-as 65100
 neighbor EVPN-OVERLAY update-source Loopback0
 neighbor EVPN-OVERLAY next-hop-unchanged
 neighbor EVPN-OVERLAY bfd
 neighbor EVPN-OVERLAY maximum-routes 0 warning-limit 12000
 neighbor UNDERLAY peer group
 neighbor UNDERLAY remote-as 65100
 neighbor UNDERLAY maximum-routes 256000
 neighbor 198.51.100.254 peer group EVPN-OVERLAY
 neighbor 203.0.113.2 peer group UNDERLAY
 neighbor 203.0.113.6 remote-as 65200
 neighbor 203.0.113.6 bfd
 neighbor 203.0.113.6 route-map RM-EVPN-IN in
 neighbor 203.0.113.6 maximum-routes 5 warning-limit 80 percent
 address-family evpn
  neighbor EVPN-OVERLAY activate
 address-family ipv4
  no neighbor EVPN-OVERLAY activate
 vrf TENANT
  rd 198.51.100.1:50001
  route-target import evpn 65101:50001
  route-target export evpn 65101:50001
  evpn multicast
  update wait-install
  redistribute connected
";
    let preprocessed = preprocess_config_text(Platform::AristaEos, raw);
    assert!(
        !preprocessed.contains("^C"),
        "EOS EOF-terminated banner must not emit a stray ^C"
    );
    let lowered = assert_zero_residual_and_lossless(Platform::AristaEos, &preprocessed);

    // Banner lowered cleanly into management identity.
    let login_banner = lowered
        .neutral
        .management
        .as_ref()
        .and_then(|m| m.identity.login_banner.as_deref())
        .expect("login banner");
    assert!(login_banner.contains("Authorized access only."));
    assert!(login_banner.ends_with("EOF"));

    // VXLAN L2 & L3 VNIs including underlay multicast groups.
    let vnis = lowered.neutral.vxlan_vnis().expect("vxlan vnis");
    assert_eq!(vnis[&10010].vlan, Some(10));
    assert_eq!(vnis[&10010].multicast_group, Some(ip4(239, 1, 1, 10)));
    assert!(vnis[&50001].is_l3);
    assert_eq!(vnis[&50001].vrf.as_deref(), Some("TENANT"));
    assert_eq!(vnis[&50001].multicast_group, Some(ip4(239, 1, 2, 1)));

    // BGP maximum-routes, EVPN peer-group activation, and policy references.
    let default_bgp = lowered
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "default")
        .expect("default bgp");
    assert_eq!(
        default_bgp.peer_groups["EVPN-OVERLAY"]
            .maximum_prefix
            .map(|m| m.limit),
        Some(0)
    );
    assert_eq!(
        default_bgp.peer_groups["UNDERLAY"]
            .maximum_prefix
            .map(|m| m.limit),
        Some(256_000)
    );
    let edge_nbr = &default_bgp.neighbors[&ip4(203, 0, 113, 6)];
    let edge_mp = edge_nbr.maximum_prefix.expect("edge maximum-routes");
    assert_eq!(edge_mp.limit, 5);
    assert_eq!(edge_mp.threshold_pct, Some(80));
    assert_eq!(
        default_bgp.neighbors[&ip4(198, 51, 100, 254)].activated,
        Some(true)
    );
    assert!(
        lowered
            .neutral
            .policy
            .prefix_lists
            .contains_key("PL-UNDERLAY")
    );
    assert!(
        lowered
            .neutral
            .policy
            .community_lists
            .contains_key("CL-TENANT")
    );
    assert!(
        lowered
            .neutral
            .policy
            .route_policies
            .contains_key("RM-EVPN-IN")
    );
    assert!(lowered.neutral.vlans().expect("vlans").contains_key(&10));
}
