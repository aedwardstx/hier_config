//! Vendor-neutral behavioral tests: dataplane forwarding, NAT, PBR, MPLS,
//! and overlay waves.

#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "behavioral_mods/finish_dp/mod.rs"]
mod finish_dp;
