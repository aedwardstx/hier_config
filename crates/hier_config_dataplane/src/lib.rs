//! Safe-Rust BDD header-space engine and symbolic dataplane primitives for `hier_config`.
//!
//! This crate provides:
//! - [`bdd`]: A zero-dependency, arena-allocated Reduced Ordered Binary Decision Diagram
//!   ([`BddArena`]) with hash-consed unique table, operation caches, existential
//!   quantification, witness extraction, and configurable node budget enforcement.
//! - [`header_space`]: Packet header bit-vector encoding for IPv4/IPv6 prefixes, IP
//!   protocol, L4 port ranges, ICMP type/code, and TCP flags, plus concrete [`Flow`]
//!   witness decoding.

#![forbid(unsafe_code)]

pub mod bdd;
pub mod header_space;

pub use bdd::{BddArena, BddId, BddLimitError, BddVar, DEFAULT_MAX_BDD_NODES};
pub use header_space::{
    Flow, HeaderError, HeaderSpace, IpPrefix, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
    TcpFlagsMatch,
};
