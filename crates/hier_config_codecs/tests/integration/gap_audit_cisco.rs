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

use std::net::IpAddr;

use hier_config_codecs::{codec_for_platform, lower_tree, lower_tree_model_only_ref, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, IpProtocol, NeutralDeviceConfig, PortRange, RenderMode, StpMode, TcpFlags,
};

fn assert_full_reversibility(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let codec = codec_for_platform(platform).expect("codec for platform");
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    let ir1 = lower_tree(&tree).expect("initial lower_tree");

    // Invariant 1: lower(emit(model)) == model
    let emitted1 = codec
        .emit(&ir1.neutral, ir1.vendor_ext.as_deref())
        .expect("emit model");
    let re_lowered = lower_tree_model_only_ref(&emitted1).expect("re-lower emitted model");
    assert_eq!(
        ir1.neutral,
        re_lowered.neutral,
        "Invariant 1 failed (lower(emit(model)) != model) for {platform:?}\n--- emitted ---\n{}",
        emitted1.lines(emitted1.root, false).join("\n")
    );

    // Invariant 2: Strict render preserves both model and residual identically
    let strict = render_tree(&ir1, platform, RenderMode::Strict).expect("render_tree Strict");
    let ir2 = lower_tree(&strict.tree).expect("re-lower Strict render");
    assert_eq!(
        ir1.neutral,
        ir2.neutral,
        "Invariant 2 failed (Strict model mismatch) for {platform:?}\n--- strict ---\n{}",
        strict.tree.lines(strict.tree.root, false).join("\n")
    );
    assert_eq!(
        ir1.residual.tree.lines(ir1.residual.tree.root, false),
        ir2.residual.tree.lines(ir2.residual.tree.root, false),
        "Invariant 2 failed (Strict residual mismatch) for {platform:?}"
    );

    // Invariant 3: Idempotent second emit
    let emitted2 = codec
        .emit(&re_lowered.neutral, re_lowered.vendor_ext.as_deref())
        .expect("second emit");
    assert_eq!(
        emitted1.lines(emitted1.root, false),
        emitted2.lines(emitted2.root, false),
        "Invariant 3 failed (non-idempotent second emit) for {platform:?}"
    );

    ir1
}

fn assert_zero_residual(ir: &NeutralDeviceConfig, label: &str) {
    assert!(
        ir.residual.is_empty(),
        "expected zero residual for {label}, got:\n{}",
        ir.residual
            .tree
            .lines(ir.residual.tree.root, false)
            .join("\n")
    );
}

// ---------------------------------------------------------------------------
// CISCO_IOS gap audit tests
// ---------------------------------------------------------------------------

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
    let ir = assert_full_reversibility(Platform::CiscoIos, raw);
    assert_zero_residual(&ir, "cisco_ios_vrf_definition_address_family_route_targets");

    let vrf = ir.neutral.vrfs.get("TENANT").expect("TENANT VRF present");
    assert_eq!(vrf.description.as_deref(), Some("Customer VRF"));
    assert_eq!(vrf.route_distinguisher.as_deref(), Some("65001:100"));
    assert!(vrf.import_route_targets.contains("65001:100"));
    assert!(vrf.import_route_targets.contains("65001:200"));
    assert!(vrf.export_route_targets.contains("65001:101"));
    assert!(vrf.export_route_targets.contains("65001:200"));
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
    let residual_lines = ir.residual.tree.lines(ir.residual.tree.root, false);
    for line in &residual_lines {
        let trimmed = line.trim();
        assert!(
            trimmed.starts_with("ip access-list ") || trimmed.starts_with("remark "),
            "unexpected forwarding line leaked into residual: {line}"
        );
    }

    let std_acl = ir
        .neutral
        .ipv4_acls()
        .and_then(|m| m.get("MGMT_STD"))
        .expect("MGMT_STD ACL");
    assert_eq!(std_acl.lines.len(), 5);
    assert_eq!(std_acl.lines[1].sequence, Some(20));
    assert!(std_acl.lines[1].log);
    assert_eq!(std_acl.lines[3].sequence, Some(40));
    assert_eq!(std_acl.lines[4].action, AclAction::Deny);

    let ext_acl = ir
        .neutral
        .ipv4_acls()
        .and_then(|m| m.get("EDGE_EXT"))
        .expect("EDGE_EXT ACL");
    assert_eq!(ext_acl.lines.len(), 7);
    assert_eq!(
        ext_acl.lines[0].dst_ports,
        vec![PortRange::single(80), PortRange::single(443)]
    );
    assert_eq!(ext_acl.lines[1].protocol, IpProtocol::Tcp);
    assert_eq!(
        ext_acl.lines[1].tcp_flags,
        Some(TcpFlags::require_all(TcpFlags::ACK))
    );
    assert_eq!(ext_acl.lines[2].icmp_type, Some(8));
    assert_eq!(ext_acl.lines[3].icmp_type, Some(0));
    assert_eq!(ext_acl.lines[4].icmp_type, Some(3));
    assert_eq!(ext_acl.lines[5].icmp_type, Some(11));
    assert!(ext_acl.lines[6].log);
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
    let ir = assert_full_reversibility(Platform::CiscoIos, raw);
    assert_zero_residual(&ir, "cisco_ios_bgp_and_eigrp_redistribute");

    let eigrp = ir
        .neutral
        .routing
        .eigrp_processes
        .first()
        .expect("EIGRP process present");
    assert_eq!(eigrp.asn, 100);
    assert!(eigrp.redistribute_connected);
    assert!(eigrp.redistribute_static);

    let bgp = ir
        .neutral
        .routing
        .bgp_processes
        .first()
        .expect("BGP process present");
    assert!(bgp.redistribute_connected);
    assert_eq!(
        bgp.redistribute_connected_policy.as_deref(),
        Some("CONN_TO_BGP")
    );
    assert!(bgp.redistribute_static);
    assert!(bgp.redistribute_ospf);
    assert_eq!(bgp.redistribute_ospf_policy.as_deref(), Some("OSPF_TO_BGP"));
}

#[test]
fn cisco_ios_stp_extend_system_id() {
    let raw = "\
hostname ios-stp-gap-1
spanning-tree mode rapid-pvst
spanning-tree extend system-id
";
    let ir = assert_full_reversibility(Platform::CiscoIos, raw);
    let out = render_tree(&ir, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let text = out.tree.lines(out.tree.root, false).join("\n");
    assert!(
        text.contains("spanning-tree extend system-id"),
        "must preserve spanning-tree extend system-id losslessly:\n{text}"
    );
    let stp = ir.neutral.stp().expect("model.stp present");
    assert_eq!(stp.mode, StpMode::RapidPvst);

    let standalone = "\
hostname ios-stp-gap-2
spanning-tree extend system-id
";
    let ir2 = assert_full_reversibility(Platform::CiscoIos, standalone);
    let out2 = render_tree(&ir2, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let text2 = out2.tree.lines(out2.tree.root, false).join("\n");
    assert!(
        text2.contains("spanning-tree extend system-id"),
        "must preserve standalone spanning-tree extend system-id losslessly:\n{text2}"
    );
    assert!(ir2.neutral.stp().is_some());
}

// ---------------------------------------------------------------------------
// CISCO_XR gap audit tests
// ---------------------------------------------------------------------------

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
    let ir = assert_full_reversibility(Platform::CiscoXr, raw);
    assert_zero_residual(&ir, "cisco_xr_as_path_set_and_community_set");

    let apl = ir
        .neutral
        .policy
        .as_path_lists
        .get("FROM_65002")
        .expect("FROM_65002 as-path-set");
    assert_eq!(apl.entries.len(), 2);
    assert_eq!(apl.entries[0].regex, "_65002_");
    assert_eq!(apl.entries[1].regex, "^65003_");

    let gold = ir
        .neutral
        .policy
        .community_lists
        .get("GOLD")
        .expect("GOLD community-set");
    assert!(!gold.expanded);
    assert_eq!(gold.entries.len(), 2);
    assert_eq!(gold.entries[0].communities, vec!["65001:100"]);
    assert_eq!(gold.entries[1].communities, vec!["65001:200"]);

    let exp = ir
        .neutral
        .policy
        .community_lists
        .get("EXP_COMM")
        .expect("EXP_COMM community-set");
    assert!(exp.expanded);
    assert_eq!(exp.entries.len(), 1);
    assert_eq!(exp.entries[0].communities, vec!["^65001:"]);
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
    let ir = assert_full_reversibility(Platform::CiscoXr, raw);
    assert_zero_residual(&ir, "cisco_xr_bgp_neighbor_group");

    let bgp = ir
        .neutral
        .routing
        .bgp_processes
        .first()
        .expect("BGP process present");
    let pg = bgp
        .peer_groups
        .get("EBGP_PEERS")
        .expect("EBGP_PEERS peer_group");
    assert_eq!(pg.remote_as, Some(65002));
    assert_eq!(pg.description.as_deref(), Some("Upstream Peers"));
    assert_eq!(pg.update_source.as_deref(), Some("Loopback0"));
    assert_eq!(pg.ebgp_multihop, Some(2));
    assert_eq!(pg.import_policy.as_deref(), Some("IN_POL"));
    assert_eq!(pg.export_policy.as_deref(), Some("OUT_POL"));
    assert!(pg.next_hop_self);

    let nbr = bgp
        .neighbors
        .get(&"192.0.2.2".parse::<IpAddr>().expect("ip"))
        .expect("neighbor 192.0.2.2");
    assert_eq!(nbr.peer_group.as_deref(), Some("EBGP_PEERS"));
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
    let ir = assert_full_reversibility(Platform::CiscoXr, raw);
    assert_zero_residual(&ir, "cisco_xr_bundle_ether_lacp_and_min_active");

    let be1 = ir
        .neutral
        .interfaces
        .get("Bundle-Ether1")
        .expect("Bundle-Ether1 present");
    assert_eq!(be1.description.as_deref(), Some("Core LAG"));
    assert_eq!(be1.mtu, Some(9000));
    assert_eq!(be1.ipv4_addresses().len(), 1);

    let te0 = ir
        .neutral
        .interfaces
        .get("TenGigE0/0/0/0")
        .expect("TenGigE0/0/0/0 present");
    assert_eq!(te0.bundle_id(), Some("Bundle-Ether1"));
}

// ---------------------------------------------------------------------------
// CISCO_NXOS gap audit tests
// ---------------------------------------------------------------------------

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
    let out = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let text = out.tree.lines(out.tree.root, false).join("\n");
    for needle in [
        "role priority 4096",
        "peer-gateway",
        "auto-recovery",
        "peer-switch",
        "delay restore 120",
    ] {
        assert!(
            text.contains(needle),
            "must preserve `{needle}` losslessly:\n{text}"
        );
    }

    let mlag = ir.neutral.mlag().expect("model.mlag present");
    assert_eq!(mlag.domain_id, "10");
    assert_eq!(
        mlag.peer_address,
        Some("10.255.0.2".parse::<IpAddr>().expect("ip"))
    );
    assert_eq!(mlag.peer_link.as_deref(), Some("port-channel1000"));
    assert_eq!(
        mlag.member_lags.get(&10).map(String::as_str),
        Some("port-channel10")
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
    let out = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let text = out.tree.lines(out.tree.root, false).join("\n");
    for needle in [
        "spanning-tree port type edge bpduguard default",
        "spanning-tree port type edge bpdufilter default",
        "spanning-tree port type network default",
    ] {
        assert!(
            text.contains(needle),
            "must preserve `{needle}` losslessly:\n{text}"
        );
    }

    let stp = ir.neutral.stp().expect("model.stp present");
    assert_eq!(stp.mode, StpMode::RapidPvst);

    let e1_stp = ir.neutral.interfaces["Ethernet1/1"]
        .stp()
        .expect("Ethernet1/1 stp");
    assert!(e1_stp.portfast);
    assert!(e1_stp.bpdu_guard);

    let e2_stp = ir.neutral.interfaces["Ethernet1/2"]
        .stp()
        .expect("Ethernet1/2 stp");
    assert!(e2_stp.portfast);

    let e3_stp = ir.neutral.interfaces["Ethernet1/3"]
        .stp()
        .expect("Ethernet1/3 stp");
    assert!(e3_stp.portfast);
}
