//! Safe-Rust symbolic boolean algebra, packet header-space encoding, BDD/FDD
//! engines, atomic predicate basis construction, and stateless ACL compiler for
//! `hier_config`.
//!
//! This crate depends only on `hier_config_ir` and `hier_config_simd` (plus
//! pure-Rust utility crates), allowing it to compile in parallel with
//! `hier_config_codecs` and `hier_config_topology`.
//!
//! - [`bitset`] & [`dense_bitset`]: Roaring-style hybrid and dense bitsets.
//! - [`bdd`]: Arena-allocated ROBDD engine (`BddArena`).
//! - [`fdd`]: 8-level interval-edge Forwarding Decision Diagram engine (`FddArena`).
//! - [`header_space`]: Packet header bit-vector encoding (`HeaderSpace`, `Flow`,
//!   `FlowWitness`, `PacketMeta`).
//! - [`ip_family`]: Zero-cost IPv4/IPv6 family abstraction (`IpFamily`, `Ipv4`, `Ipv6`).
//! - [`cube_summary`]: Human-readable symbolic flow-set summarization.
//! - [`object_groups`]: Cycle-safe IPv4/IPv6 network & service object-group expansion.
//! - [`acl`]: Concrete IPv4/IPv6 ACL evaluation, BDD compilation, and shadowed-line detection.
//! - [`atomic_predicates`]: Disjoint Policy Atomic Predicate basis (`PolicyApBasis`)
//!   and branch-local incremental overlay refinement (`BranchPredicateOverlay`).

#![forbid(unsafe_code)]

pub mod acl;
pub mod atomic_predicates;
pub mod bdd;
pub mod bitset;
pub mod cube_summary;
pub mod dense_bitset;
pub mod fdd;
pub mod header_space;
pub mod ip_family;
pub mod object_groups;

pub use acl::{
    CompiledAcl, FilterResult, ShadowedLine, compile_acl_to_bdds, compile_acl_to_bdds_with_config,
    compile_acl_to_bdds_with_config_and_resolutions, compile_acl_to_bdds_with_config_for_interface,
    compile_ipv6_acl_to_bdds, compile_ipv6_acl_to_bdds_with_config,
    compile_ipv6_acl_to_bdds_with_config_and_resolutions,
    compile_ipv6_acl_to_bdds_with_config_for_interface, encode_ipv4_acl_line, encode_ipv6_acl_line,
    filter_line_reachability, filter_line_reachability_with_config, ipv6_filter_line_reachability,
    ipv6_filter_line_reachability_with_config, test_filter, test_filter_full,
    test_filter_with_config, test_filter_with_meta, test_ipv6_filter, test_ipv6_filter_full,
    test_ipv6_filter_with_config, test_ipv6_filter_with_meta, test_soa_filter,
};
pub use atomic_predicates::{
    ApLimitError, AtomBitSet, BranchPredicateOverlay, DecInterval, DecIntervalV4, DecIntervalV6,
    MAX_POLICY_ATOMS, PolicyApBasis,
};
pub use bdd::{BddArena, BddId, BddLimitError, BddSeed, BddVar, DEFAULT_MAX_BDD_NODES};
pub use bitset::{Chunk, HybridBitSet};
pub use cube_summary::{HeaderCubeSummary, summarize_header_space};
pub use fdd::{
    CompiledFddAcl, DEFAULT_MAX_FDD_NODES, FddArena, FddField, FddId, FddLimitError, IntervalEdge,
};
pub use header_space::{
    DEFAULT_PACKET_TTL, Flow, FlowWitness, HeaderError, HeaderSpace, IpPrefix, Ipv4Prefix,
    Ipv6Prefix, PacketMeta, PortRange, TcpFlags, TcpFlagsMatch,
};
pub use object_groups::{
    expand_ipv6_object_groups, expand_ipv6_object_groups_cow,
    expand_ipv6_object_groups_with_resolutions, expand_object_groups, expand_object_groups_cow,
    expand_object_groups_with_resolutions, resolve_network_object_group,
    resolve_network_object_group_v4_with_resolutions,
    resolve_network_object_group_v6_with_resolutions,
    resolve_network_object_group_with_resolutions, resolve_service_object_group,
};
