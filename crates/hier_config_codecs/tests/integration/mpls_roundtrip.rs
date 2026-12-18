//! Integration tests for MPLS, LDP, RSVP-TE, SR-MPLS, SR-TE, and TI-LFA codec lowering & round-trip.

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{RenderMode, SrCandidatePathKind, TeMetricType, TiLfaTiebreakerKind};

#[test]
fn cisco_xr_sr_mpls_tilfa_rsvp_srte_roundtrip_zero_residuals() {
    let cfg = "\
hostname xr-pe1
!
interface Loopback0
 ipv4 address 10.0.0.1 255.255.255.255
!
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.12.1 255.255.255.252
!
interface tunnel-te10
 ipv4 unnumbered Loopback0
 destination 10.0.0.4
 signalled-bandwidth 500000
 priority 2 2
 autoroute announce
 fast-reroute
 path-option 10 explicit name VIA-P2
 path-option 20 dynamic
!
explicit-path name VIA-P2
 index 10 next-address strict ipv4 unicast 10.1.12.2
 index 20 next-address loose ipv4 unicast 10.0.0.4
!
performance-measurement
 interface GigabitEthernet0/0/0/0
  delay-measurement
   advertise-delay 1500
!
srlg
 interface GigabitEthernet0/0/0/0
  value 42
!
segment-routing
 global-block 16000 23999
 local-block 15000 15999
 adjacency-sid
  interface GigabitEthernet0/0/0/0
   address-family ipv4 unicast
    adjacency-sid absolute 24012
 traffic-eng
  maximum-sid-depth 6
  segment-list name SL-BLUE
   index 10 mpls label 16002
   index 20 mpls label 16004
  policy POL-BLUE
   color 100 end-point ipv4 10.0.0.4
   binding-sid mpls 25100
   autoroute announce
   candidate-paths
    preference 200
     explicit segment-list SL-BLUE
    preference 100
     dynamic
      metric type latency
     constraints
      affinity
       exclude-any
        name red
  on-demand color 200
   dynamic
    metric type te
   constraints
    affinity
     exclude-any
      name maintenance
   maximum-sid-depth 5
!
mpls ldp
 router-id 10.0.0.1
 explicit-null
 interface GigabitEthernet0/0/0/0
!
mpls traffic-eng
 interface GigabitEthernet0/0/0/0
  admin-weight 50
  attribute-names blue
!
rsvp
 interface GigabitEthernet0/0/0/0
  bandwidth 1000000
!
router isis CORE
 net 49.0001.0010.0000.0001.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls sr-prefer
  microloop avoidance segment-routing
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 1 explicit-null
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
   mpls ldp sync
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa
   fast-reroute per-prefix tiebreaker node-protecting index 10
   fast-reroute per-prefix tiebreaker srlg-disjoint index 5
";

    let tree1 = Tree::from_str(Platform::CiscoXr, cfg).expect("parse xr");
    let ir1 = lower_tree(&tree1).expect("lower xr mpls");
    assert!(
        ir1.residual.is_empty(),
        "expected zero residuals, got: {:?}",
        ir1.residual
    );

    let mpls = ir1.model.mpls.as_deref().expect("mpls config populated");
    assert_eq!(mpls.srgb.map(|b| (b.start, b.end)), Some((16000, 23999)));
    assert_eq!(mpls.srlb.map(|b| (b.start, b.end)), Some((15000, 15999)));
    assert_eq!(mpls.maximum_sid_depth, Some(6));
    assert_eq!(mpls.rsvp_tunnels.len(), 1);
    assert_eq!(mpls.rsvp_tunnels[0].name, "tunnel-te10");
    assert_eq!(mpls.rsvp_tunnels[0].bandwidth_kbps, Some(500_000));
    assert_eq!(mpls.rsvp_tunnels[0].setup_priority, 2);
    assert_eq!(mpls.rsvp_tunnels[0].path_options.len(), 2);
    assert!(mpls.explicit_paths.contains_key("VIA-P2"));
    assert_eq!(mpls.sr_policies.len(), 1);
    assert_eq!(mpls.sr_policies[0].color, 100);
    assert_eq!(mpls.sr_policies[0].binding_sid, Some(25100));
    assert_eq!(mpls.sr_policies[0].candidate_paths.len(), 2);
    assert!(matches!(
        mpls.sr_policies[0].candidate_paths[1].kind,
        SrCandidatePathKind::Dynamic {
            metric_type: TeMetricType::Delay,
            ..
        }
    ));
    assert!(mpls.sr_odn_colors.contains_key(&200));

    let g0 = ir1
        .model
        .interfaces
        .get("GigabitEthernet0/0/0/0")
        .expect("Gi0/0/0/0");
    let g0_mpls = g0.mpls.as_deref().expect("Gi0/0/0/0 mpls");
    assert_eq!(g0_mpls.delay_us, Some(1500));
    assert_eq!(g0_mpls.te_metric, Some(50));
    assert_eq!(g0_mpls.rsvp_bandwidth_kbps, Some(1_000_000));
    assert!(g0_mpls.srlgs.contains("42"));
    assert!(g0_mpls.affinities.contains("blue"));
    assert!(g0_mpls.ldp_igp_sync);
    assert_eq!(g0_mpls.adj_sids.len(), 1);
    assert_eq!(g0_mpls.adj_sids[0].value, 24012);

    let g0_tl = g0
        .isis
        .as_ref()
        .and_then(|i| i.ti_lfa.as_ref())
        .expect("TI-LFA on Gi0/0/0/0");
    assert!(g0_tl.enabled);
    assert!(g0_tl.node_protection);
    assert!(g0_tl.srlg_protection);
    assert_eq!(g0_tl.tiebreakers.len(), 2);
    assert_eq!(g0_tl.tiebreakers[0].kind, TiLfaTiebreakerKind::SrlgDisjoint);

    let rendered = render_tree(&ir1, Platform::CiscoXr, RenderMode::Strict).expect("emit xr mpls");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower xr mpls");
    assert_eq!(
        ir1.model.mpls, ir2.model.mpls,
        "MPLS IR must round-trip losslessly"
    );
}

#[test]
fn ios_eos_junos_mpls_lowering() {
    // Cisco IOS
    let ios_tree = Tree::from_str(
        Platform::CiscoIos,
        "\
hostname ios-p1
mpls ip
mpls ldp router-id Loopback0
interface GigabitEthernet0/0
 ip address 10.1.12.1 255.255.255.252
 mpls ip
 mpls traffic-eng tunnels
 mpls traffic-eng administrative-weight 25
 ip rsvp bandwidth 100000
",
    )
    .expect("parse ios");
    let ios_ir = lower_tree(&ios_tree).expect("ios mpls");
    assert!(
        ios_ir
            .model
            .mpls
            .as_deref()
            .is_some_and(|m| m.ldp.is_some())
    );
    let gi = ios_ir
        .model
        .interfaces
        .get("GigabitEthernet0/0")
        .expect("Gi0/0");
    assert_eq!(gi.mpls.as_deref().and_then(|m| m.te_metric), Some(25));
    assert_eq!(
        gi.mpls.as_deref().and_then(|m| m.rsvp_bandwidth_kbps),
        Some(100_000)
    );

    // Arista EOS
    let eos_tree = Tree::from_str(
        Platform::AristaEos,
        "\
hostname eos-p1
mpls ip
interface Ethernet1
 ip address 10.1.12.1/30
 mpls ip
 isis address-family fast-reroute ti-lfa mode node-protection
",
    )
    .expect("parse eos");
    let eos_ir = lower_tree(&eos_tree).expect("eos mpls");
    let eth1 = eos_ir.model.interfaces.get("Ethernet1").expect("Eth1");
    assert!(
        eth1.mpls
            .as_deref()
            .and_then(|m| m.ti_lfa.as_ref())
            .is_some_and(|t| t.enabled && t.node_protection)
    );

    // Juniper Junos
    let junos_tree = Tree::from_str(
        Platform::JuniperJunos,
        "\
set system host-name junos-p1
set protocols mpls interface xe-0/0/0.0 te-metric 30
set protocols mpls interface xe-0/0/0.0 srlg fiber-1
set protocols mpls label-switched-path LSP-TO-PE2 to 10.0.0.2
set protocols mpls label-switched-path LSP-TO-PE2 bandwidth 250000
set protocols rsvp interface xe-0/0/0.0 bandwidth 1000000
set protocols ldp interface xe-0/0/0.0
set protocols source-packet-routing srgb start-label 16000
set protocols source-packet-routing srgb index-range 8000
",
    )
    .expect("parse junos");
    let junos_ir = lower_tree(&junos_tree).expect("junos mpls");
    let jmpls = junos_ir.model.mpls.as_deref().expect("junos mpls");
    assert_eq!(jmpls.srgb.map(|b| (b.start, b.end)), Some((16000, 23999)));
    assert_eq!(jmpls.rsvp_tunnels.len(), 1);
    assert_eq!(jmpls.rsvp_tunnels[0].bandwidth_kbps, Some(250_000));
}
