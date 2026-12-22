//! Vendor-neutral behavioral tests: questions engine, audit suite, and
//! high-level Network/StagedNetwork APIs.

#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "behavioral_mods/finish_q/mod.rs"]
mod finish_q;
#[path = "behavioral_mods/questions_api/mod.rs"]
mod questions_api;
