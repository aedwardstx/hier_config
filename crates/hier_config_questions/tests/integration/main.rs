//! Consolidated integration test harness for `hier_config_questions`.

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::assert_is_empty
)]

#[path = "../common/mod.rs"]
mod common;

mod analysis_questions;
mod audit_suite;
mod batfish_75_template_parity;
mod batfish_igp_session_high_ease;
mod batfish_medium_closures;
mod bf_w3_questions_issues;
mod cross_vendor_translation;
mod dormant_and_hygiene;
mod eigrp_questions;
mod epistemic_and_coverage;
mod evpn_and_fhrp_questions;
mod fortios_fqdn_webfilter;
mod implicit_mtu;
mod introspection_and_specifiers;
mod ipv6_vpnv6_symmetry;
mod isis_questions;
mod lazy_snapshot;
mod linux_tc_qos;
mod metamorphic_invariants;
mod minesweeper_questions;
mod nat_rules_question;
mod network_api;
mod nfv_and_sdwan;
mod policy_path;
mod provenance_citations;
mod questions_and_assertions;
mod resiliency_security;
mod route_questions_fidelity;
mod routing_sessions;
mod scale_regression;
mod site_symmetry;
mod stp_question;
