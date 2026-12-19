//! Bidirectional gap-audit tests for Arista EOS and HP `ProCurve` codecs.
//!
//! Verifies every P1/P2 forwarding gap added in `arista_eos.rs` and
//! `hp_procurve.rs` against all three reversibility invariants:
//! 1. `lower(emit(model)) == model`
//! 2. `render_tree(Strict)` round-trips both `model` and `residual`
//! 3. `emit(lower(emit(model))) == emit(model)` (idempotent second emit)

use crate::common::{
    assert_full_reversibility, assert_lines_contain_all, assert_zero_residual_and_lossless, ip4,
    ipv4_acl, ipv6_acl, residual_lines,
};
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

    let mixed = &lowered.neutral.policy.prefix_lists["MIXED_PL"];
    assert_eq!(mixed.entries.len(), 3);
    assert_eq!(mixed.entries[0].sequence, Some(10));
    assert_eq!(mixed.entries[0].min_prefix_len, Some(24));
    assert_eq!(mixed.entries[0].max_prefix_len, Some(24));
    assert_eq!(mixed.entries[1].sequence, None);
    assert_eq!(mixed.entries[1].action, AclAction::Permit);
    assert_eq!(mixed.entries[2].sequence, Some(30));
    assert_eq!(mixed.entries[2].action, AclAction::Deny);

    let block = &lowered.neutral.policy.prefix_lists["BLOCK_PL"];
    assert_eq!(block.entries.len(), 3);
    assert_eq!(block.entries[0].min_prefix_len, Some(24));
    assert_eq!(block.entries[0].max_prefix_len, Some(24));
    assert_eq!(block.entries[1].sequence, Some(20));
    assert_eq!(block.entries[2].sequence, None);

    let v6 = &lowered.neutral.policy.prefix_lists["V6_PL"];
    assert_eq!(v6.entries.len(), 2);
    assert!(matches!(v6.entries[0].prefix, IpPrefix::V6(_)));
    assert_eq!(v6.entries[0].min_prefix_len, Some(48));
    assert_eq!(v6.entries[0].max_prefix_len, Some(64));
    assert_eq!(v6.entries[1].sequence, None);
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

    // Unmodeled BGP knobs (`update wait-install`, `bfd`, `maximum-routes`) are
    // preserved losslessly in residual rather than silently dropped.
    assert_lines_contain_all(
        &residual_lines(&lowered),
        &[
            "update wait-install",
            "neighbor SPINE bfd",
            "neighbor SPINE maximum-routes 12000",
        ],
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
    let res = residual_lines(&lowered);
    assert!(res.iter().any(|l| l.trim() == "interface defaults"));
    assert!(res.iter().any(|l| l.trim() == "shutdown"));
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
    assert!(lowered.neutral.vlans().is_some_and(|m| m.contains_key(&10)));
    assert!(!lowered.neutral.interfaces.contains_key("Vlan10"));

    let role = &lowered
        .neutral
        .services
        .as_deref()
        .expect("services")
        .nac_user_roles["CORP_POLICY"];
    assert_eq!(
        role.policy.as_deref(),
        Some("10 class ipv4 ALLOW_WEB action permit; 20 class ipv6 DENY_V6 action deny")
    );
    for port in ["1", "2"] {
        assert!(
            lowered.neutral.interfaces[port]
                .nac_policy()
                .is_some_and(|n| n.dot1x_enabled),
            "{port}"
        );
    }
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

    let std_acl = ipv4_acl(&lowered.neutral, "MGMT_HOSTS");
    assert_eq!(std_acl.lines.len(), 3);
    assert!(std_acl.lines[0].src_prefix.is_some());
    assert!(std_acl.lines[2].src_prefix.is_none());
    assert!(std_acl.lines[2].log);

    let ext_acl = ipv4_acl(&lowered.neutral, "WEB_FILTER");
    assert_eq!(ext_acl.lines.len(), 3);
    assert_eq!(ext_acl.lines[0].protocol, IpProtocol::Tcp);
    assert_eq!(ext_acl.lines[0].src_ports[0].start(), 1024);
    assert_eq!(ext_acl.lines[0].src_ports[0].end(), 65535);
    assert_eq!(ext_acl.lines[0].dst_ports[0].start(), 443);
    assert_eq!(ext_acl.lines[1].dst_ports[0].start(), 53);
    assert!(ext_acl.lines[2].log);

    let v6_acl = ipv6_acl(&lowered.neutral, "V6_EDGE");
    assert_eq!(v6_acl.lines.len(), 3);
    assert_eq!(v6_acl.lines[0].protocol, IpProtocol::Tcp);
    assert_eq!(v6_acl.lines[0].dst_ports[0].start(), 443);
    assert_eq!(v6_acl.lines[1].protocol, IpProtocol::Icmpv6);
    assert!(v6_acl.lines[2].log);

    assert_eq!(
        lowered.neutral.interfaces["Vlan10"].ingress_ipv6_acl(),
        Some("V6_EDGE")
    );
}
