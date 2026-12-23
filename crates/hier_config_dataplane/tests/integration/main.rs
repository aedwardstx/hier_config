//! Consolidated integration test harness for `hier_config_dataplane`.

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::assert_is_empty
)]

mod common;

mod acl_object_groups_nat_pbr;
mod acl_scale_and_object_groups;
mod batfish_bdd_and_minesweeper_parity;
mod batfish_bgp_high_ease;
mod bf_partial_and_lv_bgp;
mod bf_partial_and_lv_igp;
mod bf_partial_and_lv_sec;
mod bf_w2_bgp_issues;
mod bf_w2_igp_issues;
mod bf_w2_sec_dp_issues;
mod bf_w3_isis_issues;
mod bf_w3_minesweeper_issues;
mod bf_w4_vxlan_rib_issues;
mod control_plane_bgp_ospf;
mod dataplane_and_symbolic;
mod eigrp_and_rip;
mod envelope_and_tracedag;
mod evpn_vxlan;
mod fdd_and_atomic_predicates;
mod firewall_zones_sessions;
mod ipv6_dynamic_routing;
mod isis_convergence;
mod linux_tc_and_policy_routing;
mod load_balancer;
mod minesweeper_route_policies;
mod mpls_sr_tilfa_e2e;
mod multicast_e2e;
mod nfv_and_sdwan;
mod ospf_advanced_and_vrf_leak;
mod ospf_virtual_links_and_abr;
mod perf_dirty_and_packed;
mod phase1_soundness;
mod phase2_convergence_and_reachability;
mod phase8_fork_and_pod_fib;
mod rib_and_e2e_fidelity;
mod route_and_bmp_scale;
mod srv6_e2e;
mod topology_delta_and_cache;
