//! Consolidated integration test harness for `hier_config_codecs`.

#![forbid(unsafe_code)]

mod active_only_lowering;
mod all_platforms_and_cross_vendor;
mod batfish_cisco_eos_high_ease;
mod batfish_fortios_linux_high_ease;
mod batfish_junos_high_ease;
mod bf_w1_cisco_ios_xr_asa_issues;
mod bf_w1_fortios_pan_issues;
mod bf_w1_junos_issues;
mod bf_w1_linux_lb_other_issues;
mod bf_w1_nxos_eos_issues;
mod bf_w4_openconfig_issues;
mod bf_w4_pan_huawei_issues;
mod bf_w4_sros_cp_cum_issues;
mod cli_ir_wiring_and_guardrail;
mod common;
mod eigrp_rip_codecs;
mod evpn_topo_roundtrip;
mod f5_a10_deep_parity;
mod firewall_manager_inheritance;
mod gap_audit_cisco;
mod gap_audit_eos_procurve;
mod gap_audit_fortios_aoscx;
mod gap_audit_next_wave;
mod golden_full_box_coverage;
mod isis_codecs;
mod linux_codecs;
mod management_roundtrip;
mod mpls_roundtrip;
mod multicast_roundtrip;
mod nac_roundtrip;
mod ngfw_nat_and_app_groups;
mod p1_soundness_and_roundtrip;
mod parser_fuzz_invariants;
mod policy_fwd_roundtrip;
mod real_world_codecs;
mod residual_reduction_roundtrip;
mod reversibility_invariants;
mod roundtrip_cisco_ios;
mod roundtrip_eos_junos;
mod routing_codecs;
mod srv6_roundtrip;
mod stp_roundtrip;
mod translate_exhaustive_rewrites;
