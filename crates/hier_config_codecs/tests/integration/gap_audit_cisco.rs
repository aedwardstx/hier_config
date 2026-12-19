//! Codec gap-audit TDD and bidirectional reversibility tests for the Cisco
//! platform family (`CISCO_IOS`, `CISCO_XR`, `CISCO_NXOS`).
//!
//! Every test verifies:
//! 1. Target `NeutralConfig` IR fields are populated.
//! 2. Forwarding-critical commands do not leak into `residual_config`.
//! 3. All three reversibility invariants hold:
//!    - `lower(emit(model)) == model`
//!    - `render_tree(Strict)` round-trips both `model` and `residual` identically
//!    - `emit(lower(emit(model)))` produces the exact same lines as `emit(model)`

use crate::common::{
    assert_all, assert_eqs, assert_full_reversibility, assert_render_contains,
    assert_zero_residual_and_lossless, bgp0, ip4, ipv4_acl, residual_lines,
};

use hier_config_core::Platform;
use hier_config_ir::{AclAction, IpProtocol, PortRange, StpMode, TcpFlags};

// CISCO_IOS gap audit tests

#[test]
fn cisco_ios_vrf_definition_address_family_route_targets() {
    let raw = "\
hostname ios-vrf-gap-1
vrf definition TENANT
 description Customer VRF
 rd 65001:100
 address-family ipv4
  route-target import 65001:100
  route-target export 65001:101
  exit-address-family
 address-family ipv6
  route-target both 65001:200
  exit-address-family
";
    let ir = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let vrf = &ir.neutral.vrfs["TENANT"];
    assert_all!(
        vrf.import_route_targets.contains("65001:100"); vrf.import_route_targets.contains("65001:200");
        vrf.export_route_targets.contains("65001:101"); vrf.export_route_targets.contains("65001:200");
    );
    assert_eqs!(vrf.description.as_deref() => Some("Customer VRF"); vrf.route_distinguisher.as_deref() => Some("65001:100"));
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn cisco_ios_acl_standard_extended_edge_cases() {
    let raw = "\
hostname ios-acl-gap-1
ip access-list standard MGMT_STD
 remark Management hosts
 10 permit 10.0.0.0 0.0.0.255
 20 permit 192.168.1.10 log-input
 30 permit host 198.51.100.5 log
 40 permit 203.0.113.0/24
 50 deny any log
ip access-list extended EDGE_EXT
 remark Edge filtering
 10 permit tcp 192.0.2.0 0.0.0.255 any eq www https
 20 permit tcp any any established
 30 permit icmp any any echo
 40 permit icmp any any echo-reply
 50 permit icmp any any unreachable
 60 permit icmp any any time-exceeded
 70 deny ip any any log-input
";
    let ir = assert_full_reversibility(Platform::CiscoIos, raw);

    // Only cosmetic `remark` lines may appear in residual; zero permit/deny lines.
    for line in &residual_lines(&ir) {
        let trimmed = line.trim();
        assert!(
            trimmed.starts_with("ip access-list ") || trimmed.starts_with("remark "),
            "unexpected forwarding line leaked into residual: {line}"
        );
    }

    let (std_acl, ext_acl) = (
        ipv4_acl(&ir.neutral, "MGMT_STD"),
        ipv4_acl(&ir.neutral, "EDGE_EXT"),
    );
    assert_all!(std_acl.lines[1].log; ext_acl.lines[6].log);
    assert_eqs!(
        std_acl.lines.len() => 5; std_acl.lines[1].sequence => Some(20);
        std_acl.lines[3].sequence => Some(40); std_acl.lines[4].action => AclAction::Deny;
        ext_acl.lines.len() => 7;
        ext_acl.lines[0].dst_ports => vec![PortRange::single(80), PortRange::single(443)];
        ext_acl.lines[1].protocol => IpProtocol::Tcp;
        ext_acl.lines[1].tcp_flags => Some(TcpFlags::require_all(TcpFlags::ACK));
        ext_acl.lines[2].icmp_type => Some(8); ext_acl.lines[3].icmp_type => Some(0);
        ext_acl.lines[4].icmp_type => Some(3); ext_acl.lines[5].icmp_type => Some(11);
    );
}

#[test]
fn cisco_ios_bgp_and_eigrp_redistribute() {
    let raw = "\
hostname ios-redist-gap-1
route-map CONN_TO_BGP permit 10
 set metric 50
route-map OSPF_TO_BGP permit 10
 set local-preference 200
router ospf 1
 router-id 10.255.0.1
router eigrp 100
 network 10.0.0.0 0.0.0.255
 redistribute connected metric 10000 100 255 1 1500
 redistribute static route-map CONN_TO_BGP
router bgp 65001
 bgp router-id 10.255.0.1
 redistribute connected metric 100 route-map CONN_TO_BGP
 redistribute static metric 50
 redistribute ospf 1 match internal external 1 external 2 route-map OSPF_TO_BGP
";
    let ir = assert_zero_residual_and_lossless(Platform::CiscoIos, raw);
    let (eigrp, bgp) = (&ir.neutral.routing.eigrp_processes[0], bgp0(&ir.neutral));
    assert_all!(
        eigrp.redistribute_connected; eigrp.redistribute_static;
        bgp.redistribute_connected; bgp.redistribute_static; bgp.redistribute_ospf;
    );
    assert_eqs!(
        eigrp.asn => 100;
        bgp.redistribute_connected_policy.as_deref() => Some("CONN_TO_BGP");
        bgp.redistribute_ospf_policy.as_deref() => Some("OSPF_TO_BGP");
    );
}

#[test]
fn cisco_ios_stp_extend_system_id() {
    let raw = "\
hostname ios-stp-gap-1
spanning-tree mode rapid-pvst
spanning-tree extend system-id
";
    let ir = assert_full_reversibility(Platform::CiscoIos, raw);
    assert_render_contains(&ir, Platform::CiscoIos, &["spanning-tree extend system-id"]);
    assert_eq!(
        ir.neutral.stp().expect("model.stp present").mode,
        StpMode::RapidPvst
    );

    let standalone = "\
hostname ios-stp-gap-2
spanning-tree extend system-id
";
    let ir2 = assert_full_reversibility(Platform::CiscoIos, standalone);
    assert_render_contains(
        &ir2,
        Platform::CiscoIos,
        &["spanning-tree extend system-id"],
    );
    assert!(ir2.neutral.stp().is_some());
}

// CISCO_XR gap audit tests

#[test]
fn cisco_xr_as_path_set_and_community_set() {
    let raw = "\
hostname xr-sets-gap-1
as-path-set FROM_65002
 ios-regex '_65002_',
 ios-regex '^65003_'
 end-set
community-set GOLD
 65001:100,
 65001:200
 end-set
community-set EXP_COMM
 ios-regex '^65001:'
 end-set
";
    let ir = assert_zero_residual_and_lossless(Platform::CiscoXr, raw);
    let apl = &ir.neutral.policy.as_path_lists["FROM_65002"];
    let (gold, exp) = (
        &ir.neutral.policy.community_lists["GOLD"],
        &ir.neutral.policy.community_lists["EXP_COMM"],
    );
    assert_all!(!gold.expanded; exp.expanded);
    assert_eqs!(
        apl.entries.len() => 2; apl.entries[0].regex => "_65002_"; apl.entries[1].regex => "^65003_";
        gold.entries.len() => 2; gold.entries[0].communities => vec!["65001:100"];
        gold.entries[1].communities => vec!["65001:200"];
        exp.entries.len() => 1; exp.entries[0].communities => vec!["^65001:"];
    );
}

#[test]
fn cisco_xr_bgp_neighbor_group() {
    let raw = "\
hostname xr-bgp-ng-gap-1
route-policy IN_POL
 pass
 end-policy
route-policy OUT_POL
 pass
 end-policy
router bgp 65001
 bgp router-id 10.255.0.1
 address-family ipv4 unicast
  network 10.0.0.0/24
 neighbor-group EBGP_PEERS
  remote-as 65002
  description Upstream Peers
  update-source Loopback0
  ebgp-multihop 2
  address-family ipv4 unicast
   route-policy IN_POL in
   route-policy OUT_POL out
   next-hop-self
 neighbor 192.0.2.2
  use neighbor-group EBGP_PEERS
  remote-as 65002
  address-family ipv4 unicast
   route-policy IN_POL in
";
    let ir = assert_zero_residual_and_lossless(Platform::CiscoXr, raw);
    let bgp = bgp0(&ir.neutral);
    let pg = &bgp.peer_groups["EBGP_PEERS"];
    assert!(pg.next_hop_self);
    assert_eqs!(
        pg.remote_as => Some(65002); pg.description.as_deref() => Some("Upstream Peers");
        pg.update_source.as_deref() => Some("Loopback0"); pg.ebgp_multihop => Some(2);
        pg.import_policy.as_deref() => Some("IN_POL"); pg.export_policy.as_deref() => Some("OUT_POL");
        bgp.neighbors[&ip4(192, 0, 2, 2)].peer_group.as_deref() => Some("EBGP_PEERS");
    );
}

#[test]
fn cisco_xr_bundle_ether_lacp_and_min_active() {
    let raw = "\
hostname xr-bundle-gap-1
interface Bundle-Ether1
 description Core LAG
 mtu 9000
 ipv4 address 10.0.12.1 255.255.255.252
 lacp mode active
 bundle minimum-active links 1
interface TenGigE0/0/0/0
 bundle id 1 mode active
";
    let ir = assert_zero_residual_and_lossless(Platform::CiscoXr, raw);

    let be1 = &ir.neutral.interfaces["Bundle-Ether1"];
    assert_eq!(be1.description.as_deref(), Some("Core LAG"));
    assert_eq!(be1.mtu, Some(9000));
    assert_eq!(be1.ipv4_addresses().len(), 1);

    let te0 = &ir.neutral.interfaces["TenGigE0/0/0/0"];
    assert_eq!(te0.bundle_id(), Some("Bundle-Ether1"));
}

// CISCO_NXOS gap audit tests

#[test]
fn cisco_nxos_vpc_domain_full() {
    let raw = "\
hostname nxos-vpc-gap-1
vpc domain 10
 role priority 4096
 peer-keepalive destination 10.255.0.2 source 10.255.0.1 vrf management
 peer-gateway
 auto-recovery
 auto-recovery reload-delay 240
 peer-switch
 delay restore 120
 ip arp synchronize
interface port-channel1000
 switchport mode trunk
 vpc peer-link
interface port-channel10
 switchport mode trunk
 vpc 10
";
    let ir = assert_full_reversibility(Platform::CiscoNxos, raw);
    assert_render_contains(
        &ir,
        Platform::CiscoNxos,
        &[
            "role priority 4096",
            "peer-gateway",
            "auto-recovery",
            "peer-switch",
            "delay restore 120",
        ],
    );
    let mlag = ir.neutral.mlag().expect("model.mlag present");
    assert_eqs!(
        mlag.domain_id => "10"; mlag.peer_address => Some(ip4(10, 255, 0, 2));
        mlag.peer_link.as_deref() => Some("port-channel1000");
        mlag.member_lags.get(&10).map(String::as_str) => Some("port-channel10");
    );
}

#[test]
fn cisco_nxos_stp_port_type_global_and_interface() {
    let raw = "\
hostname nxos-stp-gap-1
spanning-tree mode rapid-pvst
spanning-tree port type edge bpduguard default
spanning-tree port type edge bpdufilter default
spanning-tree port type network default
interface Ethernet1/1
 switchport mode access
 switchport access vlan 10
 spanning-tree port type edge bpduguard
interface Ethernet1/2
 switchport mode access
 switchport access vlan 10
 spanning-tree port type edge bpdufilter
interface Ethernet1/3
 switchport mode trunk
 spanning-tree port type edge trunk
interface port-channel1000
 switchport mode trunk
 spanning-tree port type network
";
    let ir = assert_full_reversibility(Platform::CiscoNxos, raw);
    assert_render_contains(
        &ir,
        Platform::CiscoNxos,
        &[
            "spanning-tree port type edge bpduguard default",
            "spanning-tree port type edge bpdufilter default",
            "spanning-tree port type network default",
        ],
    );

    assert_eq!(
        ir.neutral.stp().expect("model.stp present").mode,
        StpMode::RapidPvst
    );
    assert!(
        ir.neutral.interfaces["Ethernet1/1"]
            .stp()
            .expect("e1")
            .bpdu_guard
    );
    for iface in ["Ethernet1/1", "Ethernet1/2", "Ethernet1/3"] {
        assert!(
            ir.neutral.interfaces[iface].stp().expect("stp").portfast,
            "{iface}"
        );
    }
}
