//! Integration tests for MPLS, LDP, RSVP-TE, SR-MPLS, SR-TE, and TI-LFA codec lowering & round-trip.

use crate::common::{assert_all, assert_eqs, assert_zero_residual, lower_raw, render_and_relower};
use hier_config_core::Platform;
use hier_config_ir::{SrCandidatePathKind, TeMetricType, TiLfaTiebreakerKind};

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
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

    let ir1 = lower_raw(Platform::CiscoXr, cfg);
    assert_zero_residual(&ir1, "xr mpls");
    let mpls = ir1.neutral.mpls().expect("mpls");
    let g0 = &ir1.neutral.interfaces["GigabitEthernet0/0/0/0"];
    let g0_mpls = g0.mpls().expect("Gi0/0/0/0 mpls");
    let g0_tl = g0.isis().and_then(|i| i.ti_lfa.as_ref()).expect("TI-LFA");
    let (_, ir2) = render_and_relower(&ir1, Platform::CiscoXr);
    assert_all!(
        mpls.explicit_paths.contains_key("VIA-P2"); mpls.sr_odn_colors.contains_key(&200);
        matches!(mpls.sr_policies[0].candidate_paths[1].kind, SrCandidatePathKind::Dynamic { metric_type: TeMetricType::Delay, .. });
        g0_mpls.srlgs.contains("42"); g0_mpls.affinities.contains("blue"); g0_mpls.ldp_igp_sync;
        g0_tl.enabled; g0_tl.node_protection; g0_tl.srlg_protection;
    );
    assert_eqs!(
        mpls.srgb.map(|b| (b.start, b.end)) => Some((16000, 23999));
        mpls.srlb.map(|b| (b.start, b.end)) => Some((15000, 15999));
        mpls.maximum_sid_depth => Some(6); mpls.rsvp_tunnels.len() => 1;
        mpls.rsvp_tunnels[0].name => "tunnel-te10"; mpls.rsvp_tunnels[0].bandwidth_kbps => Some(500_000);
        mpls.rsvp_tunnels[0].setup_priority => 2; mpls.rsvp_tunnels[0].path_options.len() => 2;
        mpls.sr_policies.len() => 1; mpls.sr_policies[0].color => 100;
        mpls.sr_policies[0].binding_sid => Some(25100); mpls.sr_policies[0].candidate_paths.len() => 2;
        g0_mpls.delay_us => Some(1500); g0_mpls.te_metric => Some(50);
        g0_mpls.rsvp_bandwidth_kbps => Some(1_000_000);
        g0_mpls.adj_sids.len() => 1; g0_mpls.adj_sids[0].value => 24012;
        g0_tl.tiebreakers.len() => 2; g0_tl.tiebreakers[0].kind => TiLfaTiebreakerKind::SrlgDisjoint;
        ir1.neutral.mpls() => ir2.neutral.mpls();
    );
}

#[test]
fn ios_eos_junos_mpls_lowering() {
    let ios_ir = lower_raw(
        Platform::CiscoIos,
        "hostname ios-p1\nmpls ip\nmpls ldp router-id Loopback0\ninterface GigabitEthernet0/0\n ip address 10.1.12.1 255.255.255.252\n mpls ip\n mpls traffic-eng tunnels\n mpls traffic-eng administrative-weight 25\n ip rsvp bandwidth 100000\n",
    );
    let gi = &ios_ir.neutral.interfaces["GigabitEthernet0/0"];
    let eos_ir = lower_raw(
        Platform::AristaEos,
        "hostname eos-p1\nmpls ip\ninterface Ethernet1\n ip address 10.1.12.1/30\n mpls ip\n isis address-family fast-reroute ti-lfa mode node-protection\n",
    );
    let junos_ir = lower_raw(
        Platform::JuniperJunos,
        "set system host-name junos-p1\nset protocols mpls interface xe-0/0/0.0 te-metric 30\nset protocols mpls interface xe-0/0/0.0 srlg fiber-1\nset protocols mpls label-switched-path LSP-TO-PE2 to 10.0.0.2\nset protocols mpls label-switched-path LSP-TO-PE2 bandwidth 250000\nset protocols rsvp interface xe-0/0/0.0 bandwidth 1000000\nset protocols ldp interface xe-0/0/0.0\nset protocols source-packet-routing srgb start-label 16000\nset protocols source-packet-routing srgb index-range 8000\n",
    );
    let jmpls = junos_ir.neutral.mpls().expect("junos mpls");
    assert_all!(
        ios_ir.neutral.mpls().is_some_and(|m| m.ldp.is_some());
        eos_ir.neutral.interfaces["Ethernet1"].mpls().and_then(|m| m.ti_lfa.as_ref()).is_some_and(|t| t.enabled && t.node_protection);
    );
    assert_eqs!(
        gi.mpls().and_then(|m| m.te_metric) => Some(25);
        gi.mpls().and_then(|m| m.rsvp_bandwidth_kbps) => Some(100_000);
        jmpls.srgb.map(|b| (b.start, b.end)) => Some((16000, 23999));
        jmpls.rsvp_tunnels.len() => 1; jmpls.rsvp_tunnels[0].bandwidth_kbps => Some(250_000);
    );
}
