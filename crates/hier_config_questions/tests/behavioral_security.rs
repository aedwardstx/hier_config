//! Vendor-neutral behavioral tests: traceroute, security/firewall, multicast,
//! MPLS, and cryptographic posture.

#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "behavioral_mods/crypto_posture_cov.rs"]
mod crypto_posture_cov;
#[path = "behavioral_mods/trace_sec_mcast/mod.rs"]
mod trace_sec_mcast;
