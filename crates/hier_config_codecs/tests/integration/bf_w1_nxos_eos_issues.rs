//! Regression tests for Wave 1 Cisco NX-OS & Arista EOS Batfish issues:
//! - P1: #7863, #9510, #8832, #3582
//! - P2 High: #8654, #10089, #5632, #8315, #8314, #8312, #8156, #504, #7047

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    EigrpKValues, Ipv4Prefix, Ipv6Prefix, NatDirection, NatKind, RenderMode, StructureId,
    StructureKind,
};

fn lower_raw(platform: Platform, raw: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

fn tree_text(tree: &Tree) -> String {
    tree.dump_simple(false).join("\n")
}

// ---------------------------------------------------------------------------
// P1 #7863: Arista EOS VARP (ip virtual-router mac-address + ip address virtual)
// ---------------------------------------------------------------------------

#[test]
fn eos_7863_varp_virtual_router_mac_and_virtual_addresses() {
    let cfg = "\
hostname eos-varp-leaf
ip virtual-router mac-address 00:1c:73:00:dc:01
vlan 10
   name USERS
interface Vlan10
   ip address virtual 10.10.10.1/24
   ip address virtual 10.10.20.1/24 secondary
   ipv6 address virtual 2001:db8:10::1/64
interface Vlan20
   ip address 10.20.20.2/24
   ip virtual-router address 10.20.20.1
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let v10 = &ir.neutral.interfaces["Vlan10"];
    assert!(
        v10.ipv4_addresses()
            .contains(&"10.10.10.1/24".parse::<Ipv4Prefix>().expect("v4")),
        "Vlan10 must contain primary VARP anycast IPv4 address"
    );
    assert!(
        v10.ipv4_addresses()
            .contains(&"10.10.20.1/24".parse::<Ipv4Prefix>().expect("v4")),
        "Vlan10 must contain secondary VARP anycast IPv4 address"
    );
    assert!(
        v10.ipv6_addresses()
            .contains(&"2001:db8:10::1/64".parse::<Ipv6Prefix>().expect("v6")),
        "Vlan10 must contain VARP anycast IPv6 address"
    );

    let v20 = &ir.neutral.interfaces["Vlan20"];
    assert!(
        v20.ipv4_addresses()
            .contains(&"10.20.20.1/24".parse::<Ipv4Prefix>().expect("v4")),
        "Vlan20 must inherit /24 prefix length for bare ip virtual-router address"
    );

    let rendered = render_tree(&ir, Platform::AristaEos, RenderMode::Strict).expect("render");
    let rendered_text = tree_text(&rendered.tree);
    assert!(
        rendered_text.contains("ip virtual-router mac-address 00:1c:73:00:dc:01"),
        "VARP virtual-router MAC must round-trip losslessly"
    );
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        ir.neutral.interfaces["Vlan10"],
        ir2.neutral.interfaces["Vlan10"]
    );
    assert_eq!(
        ir.neutral.interfaces["Vlan20"],
        ir2.neutral.interfaces["Vlan20"]
    );
}

// ---------------------------------------------------------------------------
// P1 #9510: Arista EOS AVD-style eBGP sessions inside EVPN-enabled VRFs
// ---------------------------------------------------------------------------

#[allow(clippy::cognitive_complexity)]
#[test]
fn eos_9510_avd_ebgp_inside_evpn_vrf_inherits_peer_group_and_af() {
    let cfg = "\
hostname eos-avd-leaf1
vrf instance TENANT1
ip routing vrf TENANT1
interface Loopback1
   ip address 10.255.0.1/32
interface Vxlan1
   vxlan source-interface Loopback1
   vxlan udp-port 4789
   vxlan vrf TENANT1 vni 50001
route-map RM_MLAG_IN permit 10
   set local-preference 150
router bgp 65101
   router-id 10.255.0.1
   neighbor MLAG-IPv4-UNDERLAY-PEER peer group
   neighbor MLAG-IPv4-UNDERLAY-PEER remote-as 65102
   neighbor MLAG-IPv4-UNDERLAY-PEER next-hop-self
   neighbor MLAG-IPv4-UNDERLAY-PEER route-map RM_MLAG_IN in
   neighbor MLAG-IPv4-UNDERLAY-PEER send-community
   vrf TENANT1
      rd 10.255.0.1:50001
      route-target import evpn 50001:50001
      route-target export evpn 50001:50001
      neighbor 10.255.255.2 peer group MLAG-IPv4-UNDERLAY-PEER
      address-family ipv4
         neighbor 10.255.255.2 activate
         redistribute connected
         redistribute static
      address-family ipv6
         redistribute connected
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let vrf_bgp = ir
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "TENANT1")
        .expect("TENANT1 BGP process must exist");
    assert!(vrf_bgp.redistribute_connected);
    assert!(vrf_bgp.redistribute_static);
    assert!(
        vrf_bgp
            .ipv6_unicast
            .as_ref()
            .is_some_and(|v6| v6.redistribute_connected),
        "VRF address-family ipv6 redistribute connected must be lowered"
    );

    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 255, 255, 2));
    let nbr = vrf_bgp
        .neighbors
        .get(&peer_ip)
        .expect("VRF eBGP neighbor must exist");
    assert_eq!(
        nbr.remote_as,
        Some(65102),
        "VRF neighbor must inherit remote-as from top-level AVD peer-group"
    );
    assert_eq!(nbr.import_policy.as_deref(), Some("RM_MLAG_IN"));
    assert!(nbr.next_hop_self);
    assert!(nbr.send_community);

    let vrf = &ir.neutral.vrfs["TENANT1"];
    assert_eq!(vrf.route_distinguisher.as_deref(), Some("10.255.0.1:50001"));
    assert!(vrf.import_route_targets.contains("50001:50001"));
    assert!(vrf.export_route_targets.contains("50001:50001"));

    let l3_vni = &ir.neutral.vxlan_vnis().unwrap()[&50001];
    assert!(l3_vni.is_l3);
    assert_eq!(l3_vni.vrf.as_deref(), Some("TENANT1"));
    assert_eq!(l3_vni.source_interface.as_deref(), Some("Loopback1"));
    assert!(l3_vni.import_rts.contains("50001:50001"));
    assert!(l3_vni.export_rts.contains("50001:50001"));
}

// ---------------------------------------------------------------------------
// P1 #8832: Arista EOS EVPN RIB / Type-5 routes from external non-EVPN peers
// ---------------------------------------------------------------------------

#[test]
fn eos_8832_evpn_l3_vni_external_ebgp_peer_lowering_and_roundtrip() {
    let cfg = "\
hostname eos-border-leaf
vrf instance PROD
ip routing vrf PROD
vlan 10
interface Loopback1
   ip address 10.254.0.1/32
interface Ethernet1
   no switchport
   vrf PROD
   ip address 198.51.100.1/30
interface Vxlan1
   vxlan source-interface loopback1
   vxlan udp-port 4789
   vxlan vlan 10 vni 10010
   vxlan vrf PROD vni 50100
router bgp 65200
   router-id 10.254.0.1
   vlan 10
      rd 10.254.0.1:10010
      route-target both 65200:10010
      redistribute learned
   vrf PROD
      rd 10.254.0.1:50100
      route-target import evpn 65200:50100
      route-target export evpn 65200:50100
      neighbor 198.51.100.2 remote-as 65999
      address-family ipv4
         neighbor 198.51.100.2 activate
         redistribute connected
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let l2 = &ir.neutral.vxlan_vnis().unwrap()[&10010];
    assert!(!l2.is_l3);
    assert_eq!(l2.vlan, Some(10));
    assert_eq!(
        l2.source_interface.as_deref(),
        Some("Loopback1"),
        "lowercase loopback1 must canonicalize to Loopback1 for VTEP IP resolution"
    );
    assert!(l2.export_rts.contains("65200:10010"));

    let l3 = &ir.neutral.vxlan_vnis().unwrap()[&50100];
    assert!(l3.is_l3);
    assert_eq!(l3.vrf.as_deref(), Some("PROD"));
    assert_eq!(l3.source_interface.as_deref(), Some("Loopback1"));
    assert_eq!(l3.route_distinguisher.as_deref(), Some("10.254.0.1:50100"));
    assert!(l3.import_rts.contains("65200:50100"));
    assert!(l3.export_rts.contains("65200:50100"));

    let prod_bgp = ir
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "PROD")
        .expect("PROD BGP process");
    let ext_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    assert_eq!(prod_bgp.neighbors[&ext_peer].remote_as, Some(65999));
    assert!(prod_bgp.redistribute_connected);

    let rendered = render_tree(&ir, Platform::AristaEos, RenderMode::Strict).expect("render");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(ir.neutral.vxlan_vnis(), ir2.neutral.vxlan_vnis());
}

// ---------------------------------------------------------------------------
// P1 #3582: NX-OS standalone EVPN/VXLAN fabric configs
// ---------------------------------------------------------------------------

#[allow(clippy::cognitive_complexity)]
#[test]
fn nxos_3582_standalone_evpn_vxlan_fabric_nve_vlan_vrf_and_evpn_stanza() {
    let cfg = "\
hostname nxos-leaf-1
vlan 10
  name APP
  vn-segment 10010
vrf context TENANT1
  vni 50001
  rd 65001:50001
  address-family ipv4 unicast
    route-target both 65001:50001 evpn
interface loopback1
  ip address 10.255.0.1/32
interface nve1
  source-interface Loopback1
  member vni 10010
    ingress-replication protocol bgp
  member vni 50001 associate-vrf
evpn
  vni 10010 l2
    rd 65001:10010
    route-target import 65001:10010
    route-target export 65001:10010
router bgp 65001
  router-id 10.255.0.1
  vrf TENANT1
    address-family ipv4 unicast
      redistribute direct route-map RM_ALL
    neighbor 10.1.1.2 remote-as 65002
      address-family ipv4 unicast
";
    let ir = lower_raw(Platform::CiscoNxos, cfg);

    assert!(ir.neutral.interfaces.contains_key("loopback1"));
    let l2 = &ir.neutral.vxlan_vnis().unwrap()[&10010];
    assert!(!l2.is_l3);
    assert_eq!(l2.vlan, Some(10));
    assert_eq!(
        l2.source_interface.as_deref(),
        Some("loopback1"),
        "NX-OS source-interface Loopback1 must canonicalize to loopback1 matching model.interfaces"
    );
    assert_eq!(l2.route_distinguisher.as_deref(), Some("65001:10010"));
    assert!(l2.import_rts.contains("65001:10010"));
    assert!(l2.export_rts.contains("65001:10010"));

    let l3 = &ir.neutral.vxlan_vnis().unwrap()[&50001];
    assert!(l3.is_l3);
    assert_eq!(l3.vrf.as_deref(), Some("TENANT1"));
    assert_eq!(l3.source_interface.as_deref(), Some("loopback1"));
    assert_eq!(l3.route_distinguisher.as_deref(), Some("65001:50001"));
    assert!(l3.import_rts.contains("65001:50001"));
    assert!(l3.export_rts.contains("65001:50001"));

    let vrf_bgp = ir
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "TENANT1")
        .expect("TENANT1 BGP process");
    let peer = IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2));
    assert_eq!(vrf_bgp.neighbors[&peer].remote_as, Some(65002));

    let rendered = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(ir.neutral.vxlan_vnis(), ir2.neutral.vxlan_vnis());
}

// ---------------------------------------------------------------------------
// P2 High #8654: NX-OS `no route-map <name>` negation directives
// ---------------------------------------------------------------------------

#[test]
fn nxos_8654_no_route_map_removes_deleted_policy_and_sequence() {
    let cfg = "\
hostname nxos-rm
route-map RM_DELETED permit 10
  set local-preference 200
no route-map RM_DELETED
route-map RM_PARTIAL permit 10
  set local-preference 110
route-map RM_PARTIAL permit 20
  set local-preference 220
no route-map RM_PARTIAL permit 10
";
    let ir = lower_raw(Platform::CiscoNxos, cfg);
    assert!(
        !ir.neutral.policy.route_policies.contains_key("RM_DELETED"),
        "no route-map RM_DELETED must remove RM_DELETED from IR"
    );
    assert!(
        !ir.neutral.defined_structures.as_deref().is_some_and(
            |s| s.contains(&StructureId::new(StructureKind::RoutePolicy, "RM_DELETED"))
        ),
        "deleted route-map must also be removed from defined_structures"
    );

    let partial = &ir.neutral.policy.route_policies["RM_PARTIAL"];
    assert_eq!(partial.statements.len(), 1);
    assert_eq!(partial.statements[0].sequence, Some(20));
    assert_eq!(partial.statements[0].set_local_preference, Some(220));

    let rendered = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        ir.neutral.policy.route_policies,
        ir2.neutral.policy.route_policies
    );
}

// ---------------------------------------------------------------------------
// P2 High #10089: EOS MLAG reload-delay mode lacp standby + NX-OS OSPFv3 summary-address
// ---------------------------------------------------------------------------

#[test]
fn eos_and_nxos_10089_mlag_reload_delay_and_ospfv3_summary_address() {
    let eos_cfg = "\
hostname eos-mlag-1
mlag configuration
   domain-id MLAG1
   local-interface Vlan4094
   peer-address 10.255.255.2
   peer-link Port-Channel1000
   reload-delay mode lacp standby
";
    let eos_ir = lower_raw(Platform::AristaEos, eos_cfg);
    let mlag = eos_ir.neutral.mlag().expect("mlag domain");
    assert_eq!(mlag.domain_id, "MLAG1");
    assert_eq!(mlag.local_interface.as_deref(), Some("Vlan4094"));
    assert_eq!(mlag.peer_link.as_deref(), Some("Port-Channel1000"));
    let eos_rendered =
        render_tree(&eos_ir, Platform::AristaEos, RenderMode::Strict).expect("render eos");
    assert!(
        tree_text(&eos_rendered.tree).contains("reload-delay mode lacp standby"),
        "EOS MLAG reload-delay mode lacp standby must round-trip losslessly"
    );

    let nxos_cfg = "\
hostname nxos-ospfv3
router ospfv3 1
  router-id 10.0.0.1
  address-family ipv6 unicast
    summary-address 2001:db8::/32 not-advertise
    redistribute static
";
    let nxos_ir = lower_raw(Platform::CiscoNxos, nxos_cfg);
    assert_eq!(nxos_ir.neutral.routing.ospfv3_processes.len(), 1);
    let ospfv3 = &nxos_ir.neutral.routing.ospfv3_processes[0];
    assert_eq!(ospfv3.router_id, Some(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(ospfv3.redistribute_static);
    let nxos_rendered =
        render_tree(&nxos_ir, Platform::CiscoNxos, RenderMode::Strict).expect("render nxos");
    assert!(
        tree_text(&nxos_rendered.tree).contains("summary-address 2001:db8::/32 not-advertise"),
        "NX-OS OSPFv3 summary-address must round-trip losslessly"
    );
}

// ---------------------------------------------------------------------------
// P2 High #5632: NX-OS STP port types + BPDU guard/filter & loopguard
// ---------------------------------------------------------------------------

#[test]
fn nxos_5632_stp_port_types_bpdu_guard_filter_and_loopguard() {
    let cfg = "\
hostname nxos-stp
spanning-tree port type edge default
spanning-tree port type edge bpduguard default
spanning-tree loopguard default
interface Ethernet1/1
  switchport
  spanning-tree port type edge
  spanning-tree bpduguard enable
interface Ethernet1/2
  switchport
  spanning-tree port type edge trunk
  spanning-tree bpdufilter enable
interface Ethernet1/3
  switchport
  spanning-tree port type edge
  spanning-tree port type normal
  spanning-tree bpduguard enable
  spanning-tree bpduguard disable
  spanning-tree guard root
  spanning-tree guard none
interface Ethernet1/4
  switchport
  spanning-tree port type network
  spanning-tree guard loop
";
    let ir = lower_raw(Platform::CiscoNxos, cfg);
    assert!(ir.neutral.stp().is_some());

    let e1 = ir.neutral.interfaces["Ethernet1/1"].stp().expect("e1 stp");
    assert!(e1.portfast);
    assert!(e1.bpdu_guard);

    let e2 = ir.neutral.interfaces["Ethernet1/2"].stp().expect("e2 stp");
    assert!(e2.portfast);
    assert!(e2.bpdu_filter, "bpdufilter enable must set bpdu_filter");

    let e3 = ir.neutral.interfaces["Ethernet1/3"].stp().expect("e3 stp");
    assert!(!e3.portfast, "port type normal must clear edge/portfast");
    assert!(!e3.bpdu_guard, "bpduguard disable must clear bpdu_guard");
    assert!(!e3.root_guard, "guard none must clear root_guard");
    assert!(!e3.loop_guard, "guard none must clear loop_guard");

    let e4 = ir.neutral.interfaces["Ethernet1/4"].stp().expect("e4 stp");
    assert!(e4.network_port, "port type network must set network_port");
    assert!(e4.loop_guard, "guard loop must set loop_guard");

    let rendered = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let rendered_text = tree_text(&rendered.tree);
    assert!(rendered_text.contains("spanning-tree bpdufilter enable"));
    assert!(rendered_text.contains("spanning-tree guard loop"));
    assert!(rendered_text.contains("spanning-tree port type network"));
}

// ---------------------------------------------------------------------------
// P2 High #8314, #8315, #8312: NX-OS EIGRP metric weights k1..k6, rib-scale, auto-summary
// ---------------------------------------------------------------------------

#[test]
fn nxos_8314_8315_8312_eigrp_wide_metric_weights_rib_scale_and_auto_summary() {
    let cfg = "\
hostname nxos-eigrp
router eigrp 100
  router-id 10.0.0.1
  address-family ipv4 unicast
    metric weights 0 1 0 2 0 0 3
    metric rib-scale 128
    auto-summary
    redistribute static
router eigrp CORE
  autonomous-system 200
  address-family ipv4 unicast
    router-id 10.0.0.2
    metric weights 0 1 1 1 0 0 0
";
    let ir = lower_raw(Platform::CiscoNxos, cfg);
    let p100 = ir
        .neutral
        .routing
        .eigrp_processes
        .iter()
        .find(|p| p.asn == 100)
        .expect("EIGRP 100");
    assert_eq!(p100.router_id, Some(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(p100.k_values, EigrpKValues::new_wide(1, 0, 2, 0, 0, 3));
    assert_eq!(p100.rib_scale, Some(128));
    assert!(p100.auto_summary);
    assert!(p100.redistribute_static);

    let p200 = ir
        .neutral
        .routing
        .eigrp_processes
        .iter()
        .find(|p| p.asn == 200)
        .expect("Named EIGRP CORE with autonomous-system 200");
    assert_eq!(p200.router_id, Some(Ipv4Addr::new(10, 0, 0, 2)));
    assert_eq!(p200.k_values, EigrpKValues::new(1, 1, 1, 0, 0));

    let rendered = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let rendered_text = tree_text(&rendered.tree);
    assert!(rendered_text.contains("metric weights 0 1 0 2 0 0 3"));
    assert!(rendered_text.contains("metric rib-scale 128"));
    assert!(rendered_text.contains("auto-summary"));
}

// ---------------------------------------------------------------------------
// P2 High #8156: EOS `aaa group server tacacs+` and `server <ip> vrf <vrf>`
// ---------------------------------------------------------------------------

#[test]
fn eos_8156_aaa_group_server_tacacs_vrf_reference_and_roundtrip() {
    let cfg = "\
hostname eos-tacacs
vrf instance MGMT
aaa group server tacacs+ TACACS_CORP
   server 10.0.0.10 vrf MGMT
   server 10.0.0.11 vrf MGMT
tacacs-server host 10.0.0.10 vrf MGMT key 7 01100F175804
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let mgmt_id = StructureId::new(StructureKind::Vrf, "MGMT");
    let mgmt_ref_count = ir
        .neutral
        .structure_references
        .iter()
        .flat_map(|v| v.iter())
        .filter(|r| r.target == mgmt_id)
        .count();
    assert_eq!(
        mgmt_ref_count, 3,
        "All three TACACS+ VRF references must be tracked"
    );

    let rendered = render_tree(&ir, Platform::AristaEos, RenderMode::Strict).expect("render");
    let rendered_text = tree_text(&rendered.tree);
    assert!(rendered_text.contains("aaa group server tacacs+ TACACS_CORP"));
    assert!(rendered_text.contains("server 10.0.0.10 vrf MGMT"));
}

// ---------------------------------------------------------------------------
// P2 High #504: EOS `neighbor <x> import-localpref <y>`
// ---------------------------------------------------------------------------

#[test]
fn eos_504_bgp_neighbor_import_localpref_policy_and_roundtrip() {
    let cfg = "\
hostname eos-bgp-lp
router bgp 65001
   neighbor UPSTREAM peer group
   neighbor UPSTREAM remote-as 65002
   neighbor UPSTREAM import-localpref 150
   neighbor 10.0.0.2 remote-as 65003
   neighbor 10.0.0.2 import-localpref 250
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let bgp = &ir.neutral.routing.bgp_processes[0];
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let nbr_pol_name = bgp.neighbors[&peer]
        .import_policy
        .as_deref()
        .expect("neighbor import-localpref must materialize import_policy");
    let nbr_pol = &ir.neutral.policy.route_policies[nbr_pol_name];
    assert_eq!(nbr_pol.statements[0].set_local_preference, Some(250));

    let pg_pol_name = bgp.peer_groups["UPSTREAM"]
        .import_policy
        .as_deref()
        .expect("peer-group import-localpref must materialize import_policy");
    let pg_pol = &ir.neutral.policy.route_policies[pg_pol_name];
    assert_eq!(pg_pol.statements[0].set_local_preference, Some(150));

    let rendered = render_tree(&ir, Platform::AristaEos, RenderMode::Strict).expect("render");
    let rendered_text = tree_text(&rendered.tree);
    assert!(rendered_text.contains("neighbor 10.0.0.2 import-localpref 250"));
    assert!(rendered_text.contains("neighbor UPSTREAM import-localpref 150"));
    assert!(
        !rendered_text.contains("route-map __eos_import_localpref_"),
        "synthetic localpref route-map must not leak into rendered EOS config"
    );

    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        ir.neutral.routing.bgp_processes,
        ir2.neutral.routing.bgp_processes
    );
    assert_eq!(
        ir.neutral.policy.route_policies,
        ir2.neutral.policy.route_policies
    );
}

// ---------------------------------------------------------------------------
// P2 High #7047: EOS source NAT ACL constraints validation
// ---------------------------------------------------------------------------

#[test]
fn eos_7047_source_nat_acl_constraints_validation() {
    let cfg = "\
hostname eos-nat
ip access-list ACL_VALID_SRC
   10 permit ip 10.10.0.0/16 any
ip access-list ACL_INVALID_DST
   10 permit tcp 10.20.0.0/16 198.51.100.0/24 eq 80
ip nat pool NAT_POOL1 prefix-length 28
   range 203.0.113.1 203.0.113.14
interface Ethernet1
   no switchport
   ip address 203.0.113.254/24
   ip nat source dynamic access-list ACL_VALID_SRC pool NAT_POOL1 overload
   ip nat source dynamic access-list ACL_INVALID_DST overload
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    assert!(
        ir.neutral
            .nat_pools()
            .is_some_and(|m| m.contains_key("NAT_POOL1"))
    );
    assert_eq!(ir.neutral.nat_pools().unwrap()["NAT_POOL1"].prefix_len, 28);

    // Valid source-only ACL rule is lowered; invalid destination/port ACL rule is rejected.
    assert_eq!(ir.neutral.nat_rules().len(), 1);
    let rule = &ir.neutral.nat_rules()[0];
    assert_eq!(rule.direction, NatDirection::Source);
    assert_eq!(rule.kind, NatKind::DynamicPool);
    assert_eq!(rule.match_acl.as_deref(), Some("ACL_VALID_SRC"));
    assert_eq!(rule.pool_name.as_deref(), Some("NAT_POOL1"));
    assert!(rule.overload);
}

#[test]
fn nxos_6397_10535_bgp_redistribute_ospf_and_deterministic_med_roundtrip() {
    let cfg = "\
hostname nxos-bgp-1
route-map OSPF_TO_BGP permit 10
router bgp 65001
  router-id 10.0.0.1
  bestpath med deterministic
  bestpath med always-compare-med
  address-family ipv4 unicast
    redistribute ospf 1 route-map OSPF_TO_BGP
";
    let ir = lower_raw(Platform::CiscoNxos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual");
    let bgp = &ir.neutral.routing.bgp_processes[0];
    assert!(bgp.deterministic_med);
    assert!(bgp.always_compare_med);
    assert!(bgp.redistribute_ospf);
    assert_eq!(bgp.redistribute_ospf_policy.as_deref(), Some("OSPF_TO_BGP"));

    let rendered = render_tree(&ir, Platform::CiscoNxos, RenderMode::Strict).expect("render");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        ir.neutral.routing.bgp_processes,
        ir2.neutral.routing.bgp_processes
    );
}

#[test]
fn eos_10535_bgp_deterministic_med_and_always_compare_med_roundtrip() {
    let cfg = "\
hostname eos-bgp-med
router bgp 65001
   router-id 10.0.0.1
   bgp deterministic-med
   bgp always-compare-med
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual");
    let bgp = &ir.neutral.routing.bgp_processes[0];
    assert!(bgp.deterministic_med);
    assert!(bgp.always_compare_med);

    let rendered = render_tree(&ir, Platform::AristaEos, RenderMode::Strict).expect("render");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        ir.neutral.routing.bgp_processes,
        ir2.neutral.routing.bgp_processes
    );
}
