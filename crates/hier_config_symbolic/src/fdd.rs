//! Packed, complement-edge Multi-way Field / Interval Decision Diagram (FDD)
//! engine for network packet header spaces.
//!
//! Instead of bit-blasting IPv4/IPv6 prefixes and L4 port ranges across 336 binary
//! decision levels, an FDD has at most **11 ordered field levels** matching
//! [`crate::HeaderSpace`] variable order (`0..=335`):
//!
//! 1. [`FddField::IpVersion`] (`0..=1`: `0 = IPv4`, `1 = IPv6`)
//! 2. [`FddField::DstIp`] (`0..=u128::MAX`; IPv4 occupies `0..=u32::MAX`)
//! 3. [`FddField::IpProtocol`] (`0..=255`)
//! 4. [`FddField::DstPort`] (`0..=65535`)
//! 5. [`FddField::SrcIp`] (`0..=u128::MAX`; IPv4 occupies `0..=u32::MAX`)
//! 6. [`FddField::SrcPort`] (`0..=65535`)
//! 7. [`FddField::IcmpTypeCode`] (`0..=65535`, `(type << 8) | code`)
//! 8. [`FddField::TcpFlags`] (`0..=255`)
//! 9. [`FddField::Dscp`] (`0..=63`)
//! 10. [`FddField::Ttl`] (`0..=255`)
//! 11. [`FddField::Tracked`] (`0..=1`)
//!
//! Every internal node stores a gap-free total partition of its field's domain
//! into sorted, contiguous, maximal disjoint `[lo..=hi]` intervals mapped to
//! child [`FddId`]s inside flat `IntervalEdge32` (12B) or `IntervalEdge128` (36B)
//! pools, hash-consed in a `SwissTable` with 1-bit complement edges (`not(id)`
//! in `O(1)` with zero allocation), bounded apply cache, and mark-and-sweep GC.

use std::error::Error;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix as IrIpv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix as IrIpv6Prefix, NeutralConfig, PortRange as IrPortRange,
    RuntimeResolutions, TcpFlags as IrTcpFlags, TtlMatch,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::header_space::{
    DEFAULT_PACKET_TTL, FieldDescriptor, Flow, HeaderSpace, PacketMeta, SchemaError,
    SymbolicHeaderSchema, TcpFlags,
};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};

/// Default maximum number of live non-terminal FDD nodes allowed in an [`FddArena`].
pub const DEFAULT_MAX_FDD_NODES: usize = 1_000_000;
/// Default maximum flat interval-edge pool bytes allowed in an [`FddArena`] (`64 MiB`).
///
/// Prevents pathological multi-thousand-line firewall rulesets or object-group expansions
/// from allocating multi-gigabyte edge pools before hitting [`DEFAULT_MAX_FDD_NODES`].
pub const DEFAULT_MAX_FDD_EDGE_BYTES: usize = 64 * 1024 * 1024;

const INITIAL_BUCKET_CAP: usize = 256;
const INITIAL_APPLY_CAP: usize = 1 << 10;
const MAX_APPLY_CAP: usize = 1 << 18; // 262,144 entries (~3 MiB hard cap)
const EMPTY_SLOT: u32 = u32::MAX;
const CTRL_EMPTY_WORD: u64 = 0x8080_8080_8080_8080;

/// Ordered packet header field levels in an [`FddArena`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum FddField {
    /// Address family (`0 = IPv4`, `1 = IPv6`).
    IpVersion = 0,
    /// Destination IP address (`0..=u32::MAX` for IPv4, `0..=u128::MAX` for IPv6).
    DstIp = 1,
    /// 8-bit IP protocol number (`0..=255`).
    IpProtocol = 2,
    /// 16-bit L4 destination port (`0..=65535`).
    DstPort = 3,
    /// Source IP address (`0..=u32::MAX` for IPv4, `0..=u128::MAX` for IPv6).
    SrcIp = 4,
    /// 16-bit L4 source port (`0..=65535`).
    SrcPort = 5,
    /// Packed 16-bit ICMP `(type << 8) | code` (`0..=65535`).
    IcmpTypeCode = 6,
    /// 8-bit TCP flags byte (`0..=255`).
    TcpFlags = 7,
    /// 6-bit Differentiated Services Code Point (`0..=63`).
    Dscp = 8,
    /// 8-bit IPv4 TTL / IPv6 hop-limit (`0..=255`).
    Ttl = 9,
    /// 1-bit stateful session tracked flag (`0..=1`).
    Tracked = 10,
}

impl FddField {
    #[inline]
    const fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::IpVersion,
            1 => Self::DstIp,
            2 => Self::IpProtocol,
            3 => Self::DstPort,
            4 => Self::SrcIp,
            5 => Self::SrcPort,
            6 => Self::IcmpTypeCode,
            7 => Self::TcpFlags,
            8 => Self::Dscp,
            9 => Self::Ttl,
            _ => Self::Tracked,
        }
    }

    #[inline]
    const fn is_ip_field(self) -> bool {
        matches!(self, Self::DstIp | Self::SrcIp)
    }

    /// Inclusive upper bound of this field's domain.
    #[inline]
    pub const fn max_val(self) -> u128 {
        match self {
            Self::IpVersion | Self::Tracked => 1,
            Self::DstIp | Self::SrcIp => u128::MAX,
            Self::IpProtocol | Self::TcpFlags | Self::Ttl => u8::MAX as u128,
            Self::DstPort | Self::SrcPort | Self::IcmpTypeCode => u16::MAX as u128,
            Self::Dscp => 63,
        }
    }

    #[inline]
    fn extract(self, flow: Flow, meta: PacketMeta) -> u128 {
        match self {
            Self::IpVersion => u128::from(flow.src_ip.is_ipv6()),
            Self::DstIp => ip_to_u128(flow.dst_ip),
            Self::IpProtocol => u128::from(flow.ip_protocol),
            Self::DstPort => u128::from(flow.dst_port),
            Self::SrcIp => ip_to_u128(flow.src_ip),
            Self::SrcPort => u128::from(flow.src_port),
            Self::IcmpTypeCode => {
                u128::from((u16::from(flow.icmp_type) << 8) | u16::from(flow.icmp_code))
            }
            Self::TcpFlags => u128::from(flow.tcp_flags.bits()),
            Self::Dscp => u128::from(meta.dscp & 0x3F),
            Self::Ttl => u128::from(meta.effective_ttl()),
            Self::Tracked => u128::from(meta.tracked),
        }
    }
}

const fn is_ip_level(level: u8) -> bool {
    level == FddField::DstIp as u8 || level == FddField::SrcIp as u8
}

const fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => v4.to_bits() as u128,
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

/// Compact 32-bit canonical handle in an [`FddArena`].
///
/// Bit 0 is the complement (negation) flag; bits `1..32` store the arena slot index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FddId(u32);

impl FddId {
    /// Empty packet set (`false`).
    pub const FALSE: Self = Self(0);
    /// Universal packet set (`true`).
    pub const TRUE: Self = Self(1);

    /// Returns `true` if this handle is [`FddId::FALSE`].
    #[inline]
    pub const fn is_false(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if this handle is [`FddId::TRUE`].
    #[inline]
    pub const fn is_true(self) -> bool {
        self.0 == 1
    }

    /// Returns `true` if this handle is a terminal (`FALSE` or `TRUE`).
    #[inline]
    pub const fn is_terminal(self) -> bool {
        self.0 < 2
    }

    /// Returns `true` if the complement (negation) bit is set.
    #[inline]
    pub const fn is_complemented(self) -> bool {
        (self.0 & 1) != 0
    }

    /// Returns the logical negation `!self` in `O(1)` with zero allocation.
    #[inline]
    #[must_use]
    pub const fn negate(self) -> Self {
        Self(self.0 ^ 1)
    }

    #[inline]
    const fn from_slot(slot: u32) -> Self {
        Self(slot << 1)
    }

    #[inline]
    const fn slot(self) -> u32 {
        self.0 >> 1
    }

    #[inline]
    const fn index(self) -> usize {
        (self.0 >> 1) as usize
    }
}

/// Error returned when an FDD operation would exceed the arena's configured node budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FddLimitError {
    /// Configured maximum number of live non-terminal FDD nodes.
    pub limit: usize,
    /// Number of non-terminal FDD nodes that the operation attempted to reach.
    pub attempted: usize,
}

impl fmt::Display for FddLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FDD node limit exceeded: attempted to allocate node {} (limit {})",
            self.attempted, self.limit
        )
    }
}

impl Error for FddLimitError {}

/// Single inclusive interval edge `[lo..=hi] -> child` (unpacked view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntervalEdge {
    /// Inclusive lower bound.
    pub lo: u128,
    /// Inclusive upper bound.
    pub hi: u128,
    /// Target child FDD handle.
    pub child: FddId,
}

/// Packed 12-byte interval edge for `<= 32`-bit fields (including IPv4 `DstIp`/`SrcIp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IntervalEdge32 {
    lo: u32,
    hi: u32,
    child: FddId,
}

const _: () = assert!(size_of::<IntervalEdge32>() == 12);

/// Packed 36-byte (`align(4)`) interval edge for 128-bit IPv6 `DstIp`/`SrcIp` intervals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IntervalEdge128 {
    lo: [u32; 4],
    hi: [u32; 4],
    child: FddId,
}

const _: () = assert!(size_of::<IntervalEdge128>() == 36);
const _: () = assert!(align_of::<IntervalEdge128>() == 4);

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn u128_to_words(v: u128) -> [u32; 4] {
    [
        v as u32,
        (v >> 32) as u32,
        (v >> 64) as u32,
        (v >> 96) as u32,
    ]
}

#[inline]
const fn words_to_u128(w: [u32; 4]) -> u128 {
    (w[0] as u128) | ((w[1] as u128) << 32) | ((w[2] as u128) << 64) | ((w[3] as u128) << 96)
}

/// Packed 12-byte FDD decision node pointing into either `edges32` or `edges128`.
#[derive(Debug, Clone, Copy)]
struct FddNode {
    field: u8,
    is_wide128: u8,
    mark_gen: u16,
    edge_start: u32,
    edge_len: u32,
}

const _: () = assert!(size_of::<FddNode>() == 12);

#[derive(Debug, Clone, Copy)]
struct AndCacheEntry {
    a: FddId,
    b: FddId,
    res: FddId,
}

impl AndCacheEntry {
    const EMPTY: Self = Self {
        a: FddId(u32::MAX),
        b: FddId(u32::MAX),
        res: FddId::FALSE,
    };
}

/// Compiled IPv4/IPv6 ACL represented as canonical [`FddId`] handles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledFddAcl {
    /// Union of all packets permitted by the ACL.
    pub permit: FddId,
    /// Union of all packets explicitly or implicitly denied by the ACL.
    pub deny: FddId,
    /// Per-line effective (unshadowed) packet sets.
    pub effective_lines: Vec<FddId>,
}

/// Canonical arena-allocated Complement-Edge Field / Interval Decision Diagram manager
/// with flat `IntervalEdge32`/`IntervalEdge128` pools, SIMD-probed `SwissTable` unique
/// table, bounded direct-mapped `and_cache`, node budget enforcement, and mark-and-sweep GC.
#[derive(Debug, Clone)]
pub struct FddArena {
    nodes: Vec<FddNode>,
    edges32: Vec<IntervalEdge32>,
    edges128: Vec<IntervalEdge128>,
    ctrl: Vec<u64>,
    slots: Vec<u32>,
    free_slots: Vec<u32>,
    live_nodes: usize,
    gc_gen: u16,
    and_cache: Vec<AndCacheEntry>,
    edge_scratch: Vec<IntervalEdge>,
    max_nodes: usize,
    max_edge_bytes: usize,
    limit_error: Option<FddLimitError>,
    schema: SymbolicHeaderSchema,
}

impl Default for FddArena {
    fn default() -> Self {
        Self::new()
    }
}

impl FddArena {
    /// Creates a new empty [`FddArena`] with the default node limit ([`DEFAULT_MAX_FDD_NODES`]).
    pub fn new() -> Self {
        Self::with_max_nodes(DEFAULT_MAX_FDD_NODES)
    }

    /// Creates a new empty [`FddArena`] using `schema` and the default node limit.
    pub fn with_schema(schema: SymbolicHeaderSchema) -> Self {
        Self::with_schema_and_max_nodes(schema, DEFAULT_MAX_FDD_NODES)
    }

    /// Creates a new empty [`FddArena`] allowing at most `max_nodes` live non-terminal nodes.
    pub fn with_max_nodes(max_nodes: usize) -> Self {
        Self::with_schema_and_max_nodes(SymbolicHeaderSchema::standard(), max_nodes)
    }

    /// Creates a new empty [`FddArena`] using `schema` and allowing at most `max_nodes`
    /// live non-terminal nodes.
    pub fn with_schema_and_max_nodes(schema: SymbolicHeaderSchema, max_nodes: usize) -> Self {
        let sentinel = FddNode {
            field: FddField::Tracked as u8,
            is_wide128: 0,
            mark_gen: 0,
            edge_start: 0,
            edge_len: 0,
        };
        let node_cap = max_nodes.min(INITIAL_BUCKET_CAP);
        let mut nodes = Vec::with_capacity(node_cap.saturating_add(1));
        nodes.push(sentinel);
        let table_cap = node_cap.next_power_of_two().max(64);
        let apply_cap = INITIAL_APPLY_CAP.min(max_nodes.next_power_of_two().max(64));
        Self {
            nodes,
            edges32: Vec::with_capacity(node_cap.saturating_mul(3)),
            edges128: Vec::new(),
            ctrl: vec![CTRL_EMPTY_WORD; table_cap >> 3],
            slots: vec![EMPTY_SLOT; table_cap],
            free_slots: Vec::new(),
            live_nodes: 0,
            gc_gen: 1,
            and_cache: vec![AndCacheEntry::EMPTY; apply_cap],
            edge_scratch: Vec::with_capacity(64),
            max_nodes,
            max_edge_bytes: DEFAULT_MAX_FDD_EDGE_BYTES,
            limit_error: None,
            schema,
        }
    }

    /// Returns the unified [`SymbolicHeaderSchema`] governing this arena's field levels.
    #[inline]
    #[must_use]
    pub const fn schema(&self) -> &SymbolicHeaderSchema {
        &self.schema
    }

    /// Registers a dynamic extension field on this arena's [`SymbolicHeaderSchema`].
    ///
    /// # Errors
    /// Returns [`SchemaError`] if the field name or bit width is invalid or overflows capacity.
    pub fn register_extension_field(
        &mut self,
        name: impl Into<String>,
        bit_width: u8,
    ) -> Result<FieldDescriptor, SchemaError> {
        self.schema.register_extension_field(name, bit_width)
    }

    #[inline]
    fn level_max_val(&self, level: u8) -> u128 {
        if level <= FddField::Tracked as u8 {
            FddField::from_u8(level).max_val()
        } else {
            self.schema
                .field_by_fdd_level(level)
                .map_or(u128::MAX, FieldDescriptor::max_value)
        }
    }

    /// Returns the number of live non-terminal FDD nodes.
    #[inline]
    pub const fn node_count(&self) -> usize {
        self.live_nodes
    }

    /// Returns the approximate heap bytes occupied by this [`FddArena`] (nodes, flat edge
    /// pools, `SwissTable` unique index, apply cache, and scratch buffer).
    #[must_use]
    pub const fn byte_size(&self) -> usize {
        self.nodes.capacity() * size_of::<FddNode>()
            + self.edges32.capacity() * size_of::<IntervalEdge32>()
            + self.edges128.capacity() * size_of::<IntervalEdge128>()
            + self.ctrl.capacity() * size_of::<u64>()
            + self.slots.capacity() * size_of::<u32>()
            + self.free_slots.capacity() * size_of::<u32>()
            + self.and_cache.capacity() * size_of::<AndCacheEntry>()
            + self.edge_scratch.capacity() * size_of::<IntervalEdge>()
    }

    /// Returns the configured maximum number of live non-terminal FDD nodes.
    #[inline]
    pub const fn max_nodes(&self) -> usize {
        self.max_nodes
    }

    /// Updates the maximum number of live non-terminal FDD nodes allowed.
    #[inline]
    pub const fn set_max_nodes(&mut self, max_nodes: usize) {
        self.max_nodes = max_nodes;
    }

    /// Updates the maximum total heap bytes allowed for the flat interval-edge pools
    /// (`edges32` + `edges128`) before returning [`FddLimitError`].
    #[inline]
    pub const fn set_max_edge_bytes(&mut self, max_edge_bytes: usize) {
        self.max_edge_bytes = max_edge_bytes;
    }

    /// Returns the last [`FddLimitError`] recorded by an infallible helper, if any.
    #[inline]
    pub const fn limit_error(&self) -> Option<FddLimitError> {
        self.limit_error
    }

    /// Returns `Err(e)` if an earlier operation exceeded `max_nodes()`.
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if an earlier operation hit `max_nodes()`.
    #[inline]
    pub const fn check_limit(&self) -> Result<(), FddLimitError> {
        match self.limit_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Clears any recorded [`FddLimitError`].
    #[inline]
    pub const fn clear_limit_error(&mut self) {
        self.limit_error = None;
    }

    /// Clears the direct-mapped `and_cache` without reclaiming nodes.
    pub fn clear_apply_caches(&mut self) {
        self.and_cache.fill(AndCacheEntry::EMPTY);
    }

    /// Reclaims all non-terminal nodes and edge slices unreachable from `roots`
    /// via iterative mark-and-sweep garbage collection, returning the number of
    /// freed nodes.
    ///
    /// Live [`FddId`] handles in `roots` (and all nodes reachable from them)
    /// remain valid with unchanged slot indices.
    pub fn collect_garbage(&mut self, roots: &[FddId]) -> usize {
        if self.live_nodes == 0 {
            return 0;
        }
        let epoch = self.advance_gc_epoch();
        self.mark_reachable_slots(roots, epoch);

        let prev_live = self.live_nodes;
        let mut new_live = 0usize;
        let mut new_edges32 = Vec::with_capacity(self.edges32.len());
        let mut new_edges128 = Vec::with_capacity(self.edges128.len());
        self.ctrl.fill(CTRL_EMPTY_WORD);
        self.slots.fill(EMPTY_SLOT);
        self.clear_apply_caches();
        self.free_slots.clear();

        for idx in 1..self.nodes.len() {
            #[allow(clippy::cast_possible_truncation)]
            let slot = idx as u32;
            let node = self.nodes[idx];
            if node.mark_gen == epoch {
                let start = node.edge_start as usize;
                let len = node.edge_len as usize;
                let new_start = if node.is_wide128 == 0 {
                    #[allow(clippy::cast_possible_truncation)]
                    let ns = new_edges32.len() as u32;
                    new_edges32.extend_from_slice(&self.edges32[start..start + len]);
                    ns
                } else {
                    #[allow(clippy::cast_possible_truncation)]
                    let ns = new_edges128.len() as u32;
                    new_edges128.extend_from_slice(&self.edges128[start..start + len]);
                    ns
                };
                self.nodes[idx].edge_start = new_start;
                let updated = self.nodes[idx];
                let hash = Self::hash_stored_node(updated, &new_edges32, &new_edges128);
                Self::insert_unique_slot(&mut self.ctrl, &mut self.slots, hash, slot);
                new_live += 1;
            } else {
                self.nodes[idx].mark_gen = 0;
                self.nodes[idx].edge_len = 0;
                self.free_slots.push(slot);
            }
        }

        self.edges32 = new_edges32;
        self.edges128 = new_edges128;
        self.live_nodes = new_live;
        prev_live.saturating_sub(new_live)
    }

    fn advance_gc_epoch(&mut self) -> u16 {
        self.gc_gen = self.gc_gen.wrapping_add(1);
        if self.gc_gen == 0 {
            for node in &mut self.nodes {
                node.mark_gen = 0;
            }
            self.gc_gen = 1;
        }
        self.gc_gen
    }

    fn mark_reachable_slots(&mut self, roots: &[FddId], epoch: u16) {
        let mut stack: Vec<u32> = Vec::with_capacity(roots.len().saturating_mul(2));
        for &root in roots {
            if !root.is_terminal() {
                stack.push(root.slot());
            }
        }
        while let Some(slot) = stack.pop() {
            let Some(node) = self.nodes.get_mut(slot as usize) else {
                continue;
            };
            if node.mark_gen == epoch {
                continue;
            }
            node.mark_gen = epoch;
            let start = node.edge_start as usize;
            let end = start + node.edge_len as usize;
            if node.is_wide128 == 0 {
                for e in &self.edges32[start..end] {
                    if !e.child.is_terminal() {
                        stack.push(e.child.slot());
                    }
                }
            } else {
                for e in &self.edges128[start..end] {
                    if !e.child.is_terminal() {
                        stack.push(e.child.slot());
                    }
                }
            }
        }
    }

    #[inline]
    const fn unwrap_or_record(&mut self, res: Result<FddId, FddLimitError>) -> FddId {
        match res {
            Ok(id) => id,
            Err(err) => {
                if self.limit_error.is_none() {
                    self.limit_error = Some(err);
                }
                FddId::FALSE
            }
        }
    }

    /// Gap-free total-partition builder: constructs the canonical [`FddId`]
    /// mapping every inclusive range in `sorted_ranges` to `TRUE` and every
    /// uncovered gap in `0..=field.max_val()` to `FALSE`.
    ///
    /// Automatically clamps to `field.max_val()`, merges overlapping or adjacent
    /// positive intervals, fills `[0..lo - 1]`, inter-range gaps, and
    /// `[hi + 1..field.max_val()]` with `FALSE`, and enforces canonical
    /// complement-edge reduction.
    pub fn mk_from_positive_intervals(
        &mut self,
        field: FddField,
        sorted_ranges: &[(u128, u128)],
    ) -> FddId {
        let res = self.try_mk_from_positive_intervals(field, sorted_ranges);
        self.unwrap_or_record(res)
    }

    /// Fallible variant of [`Self::mk_from_positive_intervals`].
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if node allocation exceeds `self.max_nodes()`.
    pub fn try_mk_from_positive_intervals(
        &mut self,
        field: FddField,
        sorted_ranges: &[(u128, u128)],
    ) -> Result<FddId, FddLimitError> {
        self.try_mk_level_from_positive_intervals(field as u8, sorted_ranges)
    }

    /// Gap-free total-partition builder for any registered schema level (core or dynamic extension).
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if node allocation exceeds `self.max_nodes()`.
    pub fn try_mk_level_from_positive_intervals(
        &mut self,
        level: u8,
        sorted_ranges: &[(u128, u128)],
    ) -> Result<FddId, FddLimitError> {
        let max_v = self.level_max_val(level);
        let base = self.edge_scratch.len();
        let mut cursor = 0u128;
        let mut reached_max = false;
        let mut cur_lo: Option<u128> = None;
        let mut cur_hi = 0u128;

        for &(raw_lo, raw_hi) in sorted_ranges {
            if raw_lo > raw_hi || raw_lo > max_v {
                continue;
            }
            let lo = raw_lo;
            let hi = raw_hi.min(max_v);
            if let Some(prev_lo) = cur_lo {
                if lo <= cur_hi.saturating_add(1) {
                    if hi > cur_hi {
                        cur_hi = hi;
                    }
                    continue;
                }
                if prev_lo > cursor {
                    self.edge_scratch.push(IntervalEdge {
                        lo: cursor,
                        hi: prev_lo - 1,
                        child: FddId::FALSE,
                    });
                }
                self.edge_scratch.push(IntervalEdge {
                    lo: prev_lo,
                    hi: cur_hi,
                    child: FddId::TRUE,
                });
                if cur_hi == max_v {
                    reached_max = true;
                    cur_lo = None;
                    break;
                }
                cursor = cur_hi + 1;
            }
            cur_lo = Some(lo);
            cur_hi = hi;
        }

        if let Some(prev_lo) = cur_lo {
            if prev_lo > cursor {
                self.edge_scratch.push(IntervalEdge {
                    lo: cursor,
                    hi: prev_lo - 1,
                    child: FddId::FALSE,
                });
            }
            self.edge_scratch.push(IntervalEdge {
                lo: prev_lo,
                hi: cur_hi,
                child: FddId::TRUE,
            });
            if cur_hi == max_v {
                reached_max = true;
            } else {
                cursor = cur_hi + 1;
            }
        }

        if self.edge_scratch.len() == base {
            return Ok(FddId::FALSE);
        }
        if !reached_max {
            self.edge_scratch.push(IntervalEdge {
                lo: cursor,
                hi: max_v,
                child: FddId::FALSE,
            });
        }
        self.mk_from_scratch_level(level, base)
    }

    /// Encodes an inclusive interval `[lo..=hi]` on a dynamically registered extension field
    /// by name (e.g. `"SgtGbpTag"`, `"EtherType"`). Returns `None` if `name` is not registered.
    pub fn encode_extension_interval(&mut self, name: &str, lo: u128, hi: u128) -> Option<FddId> {
        let level = self.schema.field(name)?.fdd_level;
        let res = self.try_mk_level_from_positive_intervals(level, &[(lo, hi)]);
        Some(self.unwrap_or_record(res))
    }

    /// Encodes an exact equality predicate (`name == value`) on a dynamically registered
    /// extension field. Returns `None` if `name` is not registered.
    pub fn encode_extension_eq(&mut self, name: &str, value: u128) -> Option<FddId> {
        self.encode_extension_interval(name, value, value)
    }

    /// Encodes a single inclusive interval `field in [lo..=hi]` as an [`FddId`].
    pub fn encode_interval(&mut self, field: FddField, lo: u128, hi: u128) -> FddId {
        let res = self.try_encode_interval(field, lo, hi);
        self.unwrap_or_record(res)
    }

    /// Fallible variant of [`Self::encode_interval`].
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if node allocation exceeds `self.max_nodes()`.
    pub fn try_encode_interval(
        &mut self,
        field: FddField,
        lo: u128,
        hi: u128,
    ) -> Result<FddId, FddLimitError> {
        self.try_mk_from_positive_intervals(field, &[(lo, hi)])
    }

    /// Encodes `ip_version == IPv4` (including `dst_ip, src_ip <= u32::MAX`).
    pub fn encode_ipv4_only(&mut self) -> FddId {
        let ver = self.encode_interval(FddField::IpVersion, 0, 0);
        let dst = self.encode_interval(FddField::DstIp, 0, u128::from(u32::MAX));
        let src = self.encode_interval(FddField::SrcIp, 0, u128::from(u32::MAX));
        let vd = self.and(ver, dst);
        self.and(vd, src)
    }

    /// Encodes `ip_version == IPv6`.
    pub fn encode_ipv6_only(&mut self) -> FddId {
        self.encode_interval(FddField::IpVersion, 1, 1)
    }

    /// Encodes an IPv4 CIDR prefix on `field` (`DstIp` or `SrcIp`).
    pub fn encode_ipv4_prefix(&mut self, field: FddField, prefix: IrIpv4Prefix) -> FddId {
        self.encode_prefix::<Ipv4>(field, prefix)
    }

    #[inline]
    fn encode_prefix<F: IpFamily>(&mut self, field: FddField, prefix: F::IrPrefix) -> FddId {
        let (lo, hi) =
            F::prefix_bounds_u128(F::ir_prefix_to_bits(prefix), F::ir_prefix_len(prefix));
        self.encode_interval(field, lo, hi)
    }

    /// Encodes a union of IPv4 CIDR prefixes on `field` (`DstIp` or `SrcIp`) in
    /// a single `O(N log N)` sorted interval sweep without iterative node merging.
    pub fn encode_ipv4_prefix_set(&mut self, field: FddField, prefixes: &[IrIpv4Prefix]) -> FddId {
        self.encode_prefix_set::<Ipv4>(field, prefixes)
    }

    /// Encodes a union of IPv6 CIDR prefixes on `field` (`DstIp` or `SrcIp`) in
    /// a single `O(N log N)` sorted `u128` interval sweep without iterative node merging.
    pub fn encode_ipv6_prefix_set(&mut self, field: FddField, prefixes: &[IrIpv6Prefix]) -> FddId {
        self.encode_prefix_set::<Ipv6>(field, prefixes)
    }

    fn encode_prefix_set<F: IpFamily>(
        &mut self,
        field: FddField,
        prefixes: &[F::IrPrefix],
    ) -> FddId {
        if prefixes.is_empty() {
            return FddId::FALSE;
        }
        let max_v = field.max_val();
        let mut intervals: Vec<(u128, u128)> = prefixes
            .iter()
            .map(|&p| {
                let (lo, hi) = F::prefix_bounds_u128(F::ir_prefix_to_bits(p), F::ir_prefix_len(p));
                (lo, hi.min(max_v))
            })
            .collect();
        intervals.sort_unstable();
        self.mk_from_positive_intervals(field, &intervals)
    }

    /// Encodes an IPv6 CIDR prefix on `field` (`DstIp` or `SrcIp`).
    pub fn encode_ipv6_prefix(&mut self, field: FddField, prefix: IrIpv6Prefix) -> FddId {
        self.encode_prefix::<Ipv6>(field, prefix)
    }

    /// Encodes a union of port ranges on `field` (`DstPort` or `SrcPort`).
    pub fn encode_port_ranges(&mut self, field: FddField, ranges: &[IrPortRange]) -> FddId {
        if ranges.is_empty() {
            return FddId::TRUE;
        }
        let mut sorted: Vec<(u128, u128)> = ranges
            .iter()
            .map(|r| (u128::from(r.start()), u128::from(r.end())))
            .collect();
        sorted.sort_unstable();
        self.mk_from_positive_intervals(field, &sorted)
    }

    /// Encodes TCP flags `(value, mask)` where `(flags & mask) == (value & mask)`.
    #[allow(clippy::cast_possible_truncation)]
    pub fn encode_tcp_flags_mask(&mut self, flags: IrTcpFlags) -> FddId {
        if flags.mask == 0 {
            return FddId::TRUE;
        }
        let target = flags.value & flags.mask;
        let mut ranges = Vec::new();
        let mut lo = 0u16;
        while lo <= 255 {
            if ((lo as u8) & flags.mask) == target {
                let mut hi = lo;
                while hi < 255 && (((hi + 1) as u8) & flags.mask) == target {
                    hi += 1;
                }
                ranges.push((u128::from(lo), u128::from(hi)));
                lo = hi + 1;
            } else {
                lo += 1;
            }
        }
        self.mk_from_positive_intervals(FddField::TcpFlags, &ranges)
    }

    /// Encodes a set of 6-bit DSCP values (`0..=63`).
    pub fn encode_dscps(&mut self, dscps: &[u8]) -> FddId {
        if dscps.is_empty() {
            return FddId::TRUE;
        }
        let mut ranges: Vec<(u128, u128)> = dscps
            .iter()
            .filter(|&&d| d <= 63)
            .map(|&d| (u128::from(d), u128::from(d)))
            .collect();
        if ranges.is_empty() {
            return FddId::FALSE;
        }
        ranges.sort_unstable();
        self.mk_from_positive_intervals(FddField::Dscp, &ranges)
    }

    /// Encodes an 8-bit IPv4 TTL / IPv6 hop-limit [`TtlMatch`].
    pub fn encode_ttl_match(&mut self, ttl: TtlMatch) -> FddId {
        if ttl.start > ttl.end {
            return if ttl.negated {
                FddId::TRUE
            } else {
                FddId::FALSE
            };
        }
        let in_range =
            self.encode_interval(FddField::Ttl, u128::from(ttl.start), u128::from(ttl.end));
        if ttl.negated {
            in_range.negate()
        } else {
            in_range
        }
    }

    /// Encodes the 1-bit stateful `tracked` session flag.
    pub fn encode_tracked(&mut self, tracked: bool) -> FddId {
        let v = u128::from(tracked);
        self.encode_interval(FddField::Tracked, v, v)
    }

    fn encode_extended_meta(
        &mut self,
        mut acc: FddId,
        dscps: &[u8],
        ttl: Option<TtlMatch>,
        tracked: bool,
    ) -> FddId {
        if acc.is_false() {
            return FddId::FALSE;
        }
        if !dscps.is_empty() {
            let d = self.encode_dscps(dscps);
            acc = self.and(acc, d);
        }
        if let Some(ttl_match) = ttl {
            let t = self.encode_ttl_match(ttl_match);
            acc = self.and(acc, t);
        }
        if tracked {
            let tr = self.encode_tracked(true);
            acc = self.and(acc, tr);
        }
        acc
    }

    /// Encodes a single IPv4 [`AclLine`] (after object-group expansion) as an [`FddId`].
    pub fn encode_ipv4_acl_line(&mut self, line: &AclLine) -> FddId {
        self.encode_acl_line::<Ipv4>(line)
    }

    /// Encodes a single IPv6 [`Ipv6AclLine`] as an [`FddId`].
    pub fn encode_ipv6_acl_line(&mut self, line: &Ipv6AclLine) -> FddId {
        self.encode_acl_line::<Ipv6>(line)
    }

    #[inline]
    fn encode_acl_line<F: IpFamily>(&mut self, line: &F::AclLine) -> FddId {
        let mut acc = F::encode_family_fdd(self);
        if let Some(dst) = F::line_dst_prefix(line) {
            let d = F::encode_prefix_fdd(self, FddField::DstIp, dst);
            acc = self.and(acc, d);
        }
        if let Some(src) = F::line_src_prefix(line) {
            let s = F::encode_prefix_fdd(self, FddField::SrcIp, src);
            acc = self.and(acc, s);
        }
        let l4 = self.encode_l4_fields(
            F::line_protocol(line),
            F::line_src_ports(line),
            F::line_dst_ports(line),
            F::line_icmp_type(line),
            F::line_icmp_code(line),
        );
        acc = self.and(acc, l4);
        if let Some(flags) = F::line_tcp_flags(line) {
            let f = self.encode_tcp_flags_mask(flags);
            acc = self.and(acc, f);
        }
        self.encode_extended_meta(
            acc,
            F::line_dscps(line),
            F::line_ttl(line),
            F::line_tracked(line),
        )
    }

    fn encode_icmp(&mut self, icmp_type: Option<u8>, icmp_code: Option<u8>) -> FddId {
        match (icmp_type, icmp_code) {
            (Some(t), Some(c)) => {
                let v = u128::from((u16::from(t) << 8) | u16::from(c));
                self.encode_interval(FddField::IcmpTypeCode, v, v)
            }
            (Some(t), None) => {
                let lo = u128::from(u16::from(t) << 8);
                let hi = lo | 0xFF;
                self.encode_interval(FddField::IcmpTypeCode, lo, hi)
            }
            (None, Some(c)) => {
                let ranges: Vec<(u128, u128)> = (0u16..=255)
                    .map(|t| {
                        let v = u128::from((t << 8) | u16::from(c));
                        (v, v)
                    })
                    .collect();
                self.mk_from_positive_intervals(FddField::IcmpTypeCode, &ranges)
            }
            (None, None) => FddId::TRUE,
        }
    }

    /// Compiles an IPv4 [`IpAccessList`] into exact first-match permit/deny FDDs.
    pub fn compile_ipv4_acl(&mut self, acl: &IpAccessList) -> CompiledFddAcl {
        self.compile_acl::<Ipv4>(acl)
    }

    #[inline]
    fn compile_acl_lines<'a, L>(
        &mut self,
        family: FddId,
        lines: &'a [L],
        action_of: impl Fn(&L) -> AclAction,
        mut encode_line: impl FnMut(&mut Self, &'a L) -> FddId,
    ) -> CompiledFddAcl {
        let mut covered = FddId::FALSE;
        let mut permit = FddId::FALSE;
        let mut deny = FddId::FALSE;
        let mut effective_lines = Vec::with_capacity(lines.len());
        for line in lines {
            if self.limit_error.is_some() {
                break;
            }
            let raw = encode_line(self, line);
            let effective = self.diff(raw, covered);
            effective_lines.push(effective);
            if !effective.is_false() {
                covered = self.or(covered, effective);
                match action_of(line) {
                    AclAction::Permit => permit = self.or(permit, effective),
                    AclAction::Deny => deny = self.or(deny, effective),
                }
            }
        }
        let implicit_deny = self.diff(family, covered);
        deny = self.or(deny, implicit_deny);
        CompiledFddAcl {
            permit,
            deny,
            effective_lines,
        }
    }

    #[inline]
    fn compile_acl<F: IpFamily>(&mut self, acl: &F::Acl) -> CompiledFddAcl {
        let family = F::encode_family_fdd(self);
        self.compile_acl_lines(
            family,
            F::acl_lines(acl),
            F::line_action,
            Self::encode_acl_line::<F>,
        )
    }

    /// Compiles an IPv4 [`IpAccessList`] restricted to `universe`, returning the
    /// exact `permit & universe` FDD while short-circuiting as soon as `universe`
    /// is completely covered by earlier ACL lines.
    pub fn compile_ipv4_acl_restricted(&mut self, acl: &IpAccessList, universe: FddId) -> FddId {
        self.compile_acl_restricted::<Ipv4>(acl, universe)
    }

    #[inline]
    fn compile_acl_restricted<F: IpFamily>(&mut self, acl: &F::Acl, universe: FddId) -> FddId {
        let family = F::encode_family_fdd(self);
        let mut remaining = self.and(universe, family);
        let mut permit = FddId::FALSE;
        for line in F::acl_lines(acl) {
            if remaining.is_false() || self.limit_error.is_some() {
                break;
            }
            let raw = self.encode_acl_line::<F>(line);
            let effective = self.and(raw, remaining);
            if !effective.is_false() {
                remaining = self.diff(remaining, effective);
                if F::line_action(line) == AclAction::Permit {
                    permit = self.or(permit, effective);
                }
            }
        }
        permit
    }

    /// Compiles an IPv4 [`IpAccessList`] with object-group references resolved
    /// against `config` directly into FDDs without Cartesian expansion.
    ///
    /// Each referenced [`hier_config_ir::NetworkObjectGroup`] and
    /// [`hier_config_ir::ServiceObjectGroup`] is compiled once with a
    /// visited-set cycle guard and intersected directly (`src_og & dst_og & svc_og`)
    /// in `O(|S| + |D| + |P|)` time and space.
    pub fn compile_ipv4_acl_with_config(
        &mut self,
        config: &NeutralConfig,
        acl: &IpAccessList,
    ) -> CompiledFddAcl {
        self.compile_ipv4_acl_with_config_and_resolutions(config, acl, None)
    }

    /// Compiles an IPv4 [`IpAccessList`] with object-group and FQDN references
    /// resolved against `config` and `resolutions` directly into FDDs without
    /// Cartesian expansion.
    pub fn compile_ipv4_acl_with_config_and_resolutions(
        &mut self,
        config: &NeutralConfig,
        acl: &IpAccessList,
        resolutions: Option<&RuntimeResolutions>,
    ) -> CompiledFddAcl {
        self.compile_acl_with_config_family::<Ipv4>(config, acl, resolutions)
    }

    /// Compiles an IPv6 [`Ipv6AccessList`] with object-group references resolved
    /// against `config` directly into FDDs without Cartesian expansion.
    pub fn compile_ipv6_acl_with_config(
        &mut self,
        config: &NeutralConfig,
        acl: &Ipv6AccessList,
    ) -> CompiledFddAcl {
        self.compile_ipv6_acl_with_config_and_resolutions(config, acl, None)
    }

    /// Compiles an IPv6 [`Ipv6AccessList`] with object-group and FQDN references
    /// resolved against `config` and `resolutions` directly into FDDs without
    /// Cartesian expansion.
    pub fn compile_ipv6_acl_with_config_and_resolutions(
        &mut self,
        config: &NeutralConfig,
        acl: &Ipv6AccessList,
        resolutions: Option<&RuntimeResolutions>,
    ) -> CompiledFddAcl {
        self.compile_acl_with_config_family::<Ipv6>(config, acl, resolutions)
    }

    /// Compiles an IPv4 [`IpAccessList`] restricted to `universe` with object-group
    /// and FQDN references resolved against `config` and `resolutions` directly
    /// without Cartesian expansion.
    pub fn compile_ipv4_acl_restricted_with_config(
        &mut self,
        config: &NeutralConfig,
        acl: &IpAccessList,
        universe: FddId,
        resolutions: Option<&RuntimeResolutions>,
    ) -> FddId {
        self.compile_acl_restricted_with_config_family::<Ipv4>(config, acl, universe, resolutions)
    }

    /// Compiles an IPv6 [`Ipv6AccessList`] restricted to `universe` with object-group
    /// and FQDN references resolved against `config` and `resolutions` directly
    /// without Cartesian expansion.
    pub fn compile_ipv6_acl_restricted_with_config(
        &mut self,
        config: &NeutralConfig,
        acl: &Ipv6AccessList,
        universe: FddId,
        resolutions: Option<&RuntimeResolutions>,
    ) -> FddId {
        self.compile_acl_restricted_with_config_family::<Ipv6>(config, acl, universe, resolutions)
    }

    fn compile_acl_with_config_family<F: IpFamily>(
        &mut self,
        config: &NeutralConfig,
        acl: &F::Acl,
        resolutions: Option<&RuntimeResolutions>,
    ) -> CompiledFddAcl {
        let family = F::encode_family_fdd(self);
        let mut net_og_cache: FxHashMap<(&str, FddField), FddId> = FxHashMap::default();
        let mut svc_og_cache: FxHashMap<&str, FddId> = FxHashMap::default();
        self.compile_acl_lines(family, F::acl_lines(acl), F::line_action, |arena, line| {
            arena.encode_acl_line_with_config_family::<F>(
                config,
                line,
                family,
                resolutions,
                &mut net_og_cache,
                &mut svc_og_cache,
            )
        })
    }

    fn compile_acl_restricted_with_config_family<F: IpFamily>(
        &mut self,
        config: &NeutralConfig,
        acl: &F::Acl,
        universe: FddId,
        resolutions: Option<&RuntimeResolutions>,
    ) -> FddId {
        let family = F::encode_family_fdd(self);
        let mut remaining = self.and(universe, family);
        let mut permit = FddId::FALSE;
        let mut net_og_cache: FxHashMap<(&str, FddField), FddId> = FxHashMap::default();
        let mut svc_og_cache: FxHashMap<&str, FddId> = FxHashMap::default();
        for line in F::acl_lines(acl) {
            if remaining.is_false() || self.limit_error.is_some() {
                break;
            }
            let raw = self.encode_acl_line_with_config_family::<F>(
                config,
                line,
                family,
                resolutions,
                &mut net_og_cache,
                &mut svc_og_cache,
            );
            let effective = self.and(raw, remaining);
            if !effective.is_false() {
                remaining = self.diff(remaining, effective);
                if F::line_action(line) == AclAction::Permit {
                    permit = self.or(permit, effective);
                }
            }
        }
        permit
    }

    fn encode_acl_line_with_config_family<'a, F: IpFamily>(
        &mut self,
        config: &'a NeutralConfig,
        line: &'a F::AclLine,
        family: FddId,
        resolutions: Option<&RuntimeResolutions>,
        net_og_cache: &mut FxHashMap<(&'a str, FddField), FddId>,
        svc_og_cache: &mut FxHashMap<&'a str, FddId>,
    ) -> FddId {
        let src_og = F::line_src_object_group(line);
        let dst_og = F::line_dst_object_group(line);
        let service_og = F::line_service_object_group(line);
        if src_og.is_none() && dst_og.is_none() && service_og.is_none() {
            return self.encode_acl_line::<F>(line);
        }

        let mut encode_addr =
            |arena: &mut Self, og: Option<&'a str>, pfx: Option<F::IrPrefix>, field: FddField| {
                match og {
                    Some(name) => arena.compile_network_object_group_family::<F>(
                        config,
                        name,
                        field,
                        resolutions,
                        net_og_cache,
                    ),
                    None => pfx.map_or(FddId::TRUE, |p| F::encode_prefix_fdd(arena, field, p)),
                }
            };
        let dst_fdd = encode_addr(self, dst_og, F::line_dst_prefix(line), FddField::DstIp);
        if dst_fdd.is_false() {
            return FddId::FALSE;
        }
        let src_fdd = encode_addr(self, src_og, F::line_src_prefix(line), FddField::SrcIp);
        if src_fdd.is_false() {
            return FddId::FALSE;
        }

        let service_fdd = match service_og {
            Some(group_name) => self.compile_service_object_group(config, group_name, svc_og_cache),
            None => self.encode_l4_fields(
                F::line_protocol(line),
                F::line_src_ports(line),
                F::line_dst_ports(line),
                F::line_icmp_type(line),
                F::line_icmp_code(line),
            ),
        };
        if service_fdd.is_false() {
            return FddId::FALSE;
        }

        let mut acc = self.and(family, dst_fdd);
        acc = self.and(acc, service_fdd);
        acc = self.and(acc, src_fdd);
        if let Some(flags) = F::line_tcp_flags(line) {
            let f = self.encode_tcp_flags_mask(flags);
            acc = self.and(acc, f);
        }
        self.encode_extended_meta(
            acc,
            F::line_dscps(line),
            F::line_ttl(line),
            F::line_tracked(line),
        )
    }

    fn compile_network_object_group_family<'a, F: IpFamily>(
        &mut self,
        config: &'a NeutralConfig,
        name: &'a str,
        field: FddField,
        resolutions: Option<&RuntimeResolutions>,
        cache: &mut FxHashMap<(&'a str, FddField), FddId>,
    ) -> FddId {
        if let Some(&cached) = cache.get(&(name, field)) {
            return cached;
        }
        if let Some(base) = name.strip_prefix('!') {
            let pos = self.compile_network_object_group_family::<F>(
                config,
                base,
                field,
                resolutions,
                cache,
            );
            let neg = pos.negate();
            cache.insert((name, field), neg);
            return neg;
        }
        let mut visited = FxHashSet::default();
        let mut prefixes: Vec<F::IrPrefix> = Vec::new();
        crate::acl::collect_network_og_prefixes_family::<F>(
            config,
            name,
            resolutions,
            &mut visited,
            &mut prefixes,
        );
        let id = F::encode_prefix_set_fdd(self, field, &prefixes);
        cache.insert((name, field), id);
        id
    }

    fn compile_service_object_group<'a>(
        &mut self,
        config: &'a NeutralConfig,
        name: &'a str,
        cache: &mut FxHashMap<&'a str, FddId>,
    ) -> FddId {
        if let Some(&cached) = cache.get(name) {
            return cached;
        }
        let mut visited = FxHashSet::default();
        let mut entries = Vec::new();
        crate::acl::collect_service_og_entries(config, name, &mut visited, &mut entries);
        let entry_fdds: Vec<FddId> = entries
            .iter()
            .map(|e| {
                self.encode_l4_fields(
                    e.protocol,
                    &e.src_ports,
                    &e.dst_ports,
                    e.icmp_type,
                    e.icmp_code,
                )
            })
            .collect();
        let id = self.or_many(&entry_fdds);
        cache.insert(name, id);
        id
    }

    fn encode_l4_fields(
        &mut self,
        protocol: IpProtocol,
        src_ports: &[IrPortRange],
        dst_ports: &[IrPortRange],
        icmp_type: Option<u8>,
        icmp_code: Option<u8>,
    ) -> FddId {
        let mut acc = FddId::TRUE;
        if let Some(num) = protocol.to_number() {
            let p = self.encode_interval(FddField::IpProtocol, u128::from(num), u128::from(num));
            acc = self.and(acc, p);
        }
        if !dst_ports.is_empty() {
            let dp = self.encode_port_ranges(FddField::DstPort, dst_ports);
            acc = self.and(acc, dp);
        }
        if !src_ports.is_empty() {
            let sp = self.encode_port_ranges(FddField::SrcPort, src_ports);
            acc = self.and(acc, sp);
        }
        if icmp_type.is_some() || icmp_code.is_some() {
            let ic = self.encode_icmp(icmp_type, icmp_code);
            acc = self.and(acc, ic);
        }
        acc
    }

    fn or_many(&mut self, ids: &[FddId]) -> FddId {
        match ids.len() {
            0 => FddId::FALSE,
            1 => ids[0],
            _ => {
                let mid = ids.len() / 2;
                let left = self.or_many(&ids[..mid]);
                let right = self.or_many(&ids[mid..]);
                self.or(left, right)
            }
        }
    }

    /// Compiles an IPv6 [`Ipv6AccessList`] into exact first-match permit/deny FDDs.
    pub fn compile_ipv6_acl(&mut self, acl: &Ipv6AccessList) -> CompiledFddAcl {
        self.compile_acl::<Ipv6>(acl)
    }

    /// Compiles an IPv6 [`Ipv6AccessList`] restricted to `universe`, returning
    /// the exact `permit & universe` FDD while short-circuiting as soon as
    /// `universe` is completely covered by earlier ACL lines.
    pub fn compile_ipv6_acl_restricted(&mut self, acl: &Ipv6AccessList, universe: FddId) -> FddId {
        self.compile_acl_restricted::<Ipv6>(acl, universe)
    }

    /// Returns the logical complement `!id` in `O(1)` with zero allocation.
    #[inline]
    #[must_use]
    pub const fn not(&self, id: FddId) -> FddId {
        id.negate()
    }

    /// Returns the logical intersection `a && b`.
    pub fn and(&mut self, a: FddId, b: FddId) -> FddId {
        let res = self.try_and(a, b);
        self.unwrap_or_record(res)
    }

    /// Fallible logical intersection `a && b`.
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if node allocation exceeds `self.max_nodes()`.
    pub fn try_and(&mut self, a: FddId, b: FddId) -> Result<FddId, FddLimitError> {
        if a.is_false() || b.is_false() || a == b.negate() {
            return Ok(FddId::FALSE);
        }
        if a.is_true() {
            return Ok(b);
        }
        if b.is_true() || a == b {
            return Ok(a);
        }
        let (a, b) = if a.0 <= b.0 { (a, b) } else { (b, a) };
        let cache_idx = and_cache_index(a, b, self.and_cache.len() - 1);
        let entry = self.and_cache[cache_idx];
        if entry.a == a && entry.b == b {
            return Ok(entry.res);
        }
        let res = self.apply_and(a, b)?;
        let store_idx = and_cache_index(a, b, self.and_cache.len() - 1);
        self.and_cache[store_idx] = AndCacheEntry { a, b, res };
        Ok(res)
    }

    /// Returns the logical union `a || b` via De Morgan (`!(!a && !b)`).
    pub fn or(&mut self, a: FddId, b: FddId) -> FddId {
        let res = self.try_or(a, b);
        self.unwrap_or_record(res)
    }

    /// Fallible logical union `a || b` via De Morgan (`!(!a && !b)`).
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if node allocation exceeds `self.max_nodes()`.
    #[inline]
    pub fn try_or(&mut self, a: FddId, b: FddId) -> Result<FddId, FddLimitError> {
        Ok(self.try_and(a.negate(), b.negate())?.negate())
    }

    /// Returns the set difference `a && !b`.
    pub fn diff(&mut self, a: FddId, b: FddId) -> FddId {
        let res = self.try_diff(a, b);
        self.unwrap_or_record(res)
    }

    /// Fallible set difference `a && !b`.
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if node allocation exceeds `self.max_nodes()`.
    #[inline]
    pub fn try_diff(&mut self, a: FddId, b: FddId) -> Result<FddId, FddLimitError> {
        self.try_and(a, b.negate())
    }

    /// Existentially quantifies out `target_field` in a single 1-level union pass.
    pub fn exists_field(&mut self, id: FddId, target_field: FddField) -> FddId {
        let res = self.try_exists_field(id, target_field);
        self.unwrap_or_record(res)
    }

    /// Fallible existential quantification of `target_field`.
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if node allocation exceeds `self.max_nodes()`.
    pub fn try_exists_field(
        &mut self,
        id: FddId,
        target_field: FddField,
    ) -> Result<FddId, FddLimitError> {
        let mut cache = FxHashMap::default();
        self.exists_field_inner(id, target_field, &mut cache)
    }

    fn exists_field_inner(
        &mut self,
        id: FddId,
        target: FddField,
        cache: &mut FxHashMap<FddId, FddId>,
    ) -> Result<FddId, FddLimitError> {
        if id.is_terminal() {
            return Ok(id);
        }
        let node = self.nodes[id.index()];
        let level = node.field;
        let target_level = target as u8;
        if level > target_level {
            return Ok(id);
        }
        if let Some(&cached) = cache.get(&id) {
            return Ok(cached);
        }
        let neg = id.is_complemented();
        let res = if level == target_level {
            let mut acc = FddId::FALSE;
            for k in 0..node.edge_len {
                let edge = self.edge_at(node, k);
                let child = if neg { edge.child.negate() } else { edge.child };
                acc = self.try_or(acc, child)?;
                if acc.is_true() {
                    break;
                }
            }
            acc
        } else {
            let base = self.edge_scratch.len();
            for k in 0..node.edge_len {
                let edge = self.edge_at(node, k);
                let child = if neg { edge.child.negate() } else { edge.child };
                let mapped_child = match self.exists_field_inner(child, target, cache) {
                    Ok(c) => c,
                    Err(err) => {
                        self.edge_scratch.truncate(base);
                        return Err(err);
                    }
                };
                self.edge_scratch.push(IntervalEdge {
                    lo: edge.lo,
                    hi: edge.hi,
                    child: mapped_child,
                });
            }
            self.mk_from_scratch_level(level, base)?
        };
        cache.insert(id, res);
        Ok(res)
    }

    /// Performs a 1-level NAT rewrite on `field` (`SrcIp` or `DstIp`) to `target_prefix`.
    pub fn rewrite_ipv4_field(
        &mut self,
        id: FddId,
        field: FddField,
        target_prefix: IrIpv4Prefix,
    ) -> FddId {
        let projected = self.exists_field(id, field);
        let target = self.encode_ipv4_prefix(field, target_prefix);
        self.and(projected, target)
    }

    /// Converts an [`FddId`] in `self` into an equivalent [`crate::BddId`] in `bdd_arena`.
    ///
    /// # Errors
    /// Returns [`crate::BddLimitError`] if BDD node allocation exceeds `bdd_arena.max_nodes()`.
    pub fn to_bdd(
        &self,
        id: FddId,
        bdd_arena: &mut crate::bdd::BddArena,
    ) -> Result<crate::bdd::BddId, crate::bdd::BddLimitError> {
        let mut cache: FxHashMap<(FddId, Option<bool>), crate::bdd::BddId> = FxHashMap::default();
        self.to_bdd_rec(id, None, bdd_arena, &mut cache)
    }

    fn to_bdd_rec(
        &self,
        id: FddId,
        ip_v6_ctx: Option<bool>,
        bdd_arena: &mut crate::bdd::BddArena,
        cache: &mut FxHashMap<(FddId, Option<bool>), crate::bdd::BddId>,
    ) -> Result<crate::bdd::BddId, crate::bdd::BddLimitError> {
        use crate::bdd::BddId;
        if id.is_false() {
            return Ok(BddId::FALSE);
        }
        if id.is_true() {
            return Ok(BddId::TRUE);
        }
        // Strip complement edge first so `to_bdd(!x) == !to_bdd(x)` holds unconditionally.
        if id.is_complemented() {
            let pos = self.to_bdd_rec(id.negate(), ip_v6_ctx, bdd_arena, cache)?;
            return Ok(pos.negate());
        }
        if let Some(&cached) = cache.get(&(id, ip_v6_ctx)) {
            return Ok(cached);
        }
        let node = self.nodes[id.index()];
        let level = node.field;
        let mut acc = BddId::FALSE;
        for k in 0..node.edge_len {
            let edge = self.edge_at(node, k);
            if edge.child.is_false() {
                continue;
            }
            if level == FddField::IpVersion as u8 {
                for v in edge.lo..=edge.hi.min(1) {
                    let is_v6 = v == 1;
                    let ver_bdd = if is_v6 {
                        HeaderSpace::encode_ipv6_only(bdd_arena)?
                    } else {
                        HeaderSpace::encode_ipv4_only(bdd_arena)?
                    };
                    let child_bdd = self.to_bdd_rec(edge.child, Some(is_v6), bdd_arena, cache)?;
                    let branch = bdd_arena.and(ver_bdd, child_bdd)?;
                    acc = bdd_arena.or(acc, branch)?;
                }
            } else {
                let edge_bdd = if level <= FddField::Tracked as u8 {
                    let field = FddField::from_u8(level);
                    encode_fdd_interval_bdd(bdd_arena, field, edge.lo, edge.hi, ip_v6_ctx)?
                } else if let Some(desc) = self.schema.field_by_fdd_level(level) {
                    HeaderSpace::encode_descriptor_range(bdd_arena, desc, edge.lo, edge.hi)?
                } else {
                    BddId::FALSE
                };
                if !edge_bdd.is_false() {
                    let child_bdd = self.to_bdd_rec(edge.child, ip_v6_ctx, bdd_arena, cache)?;
                    let branch = bdd_arena.and(edge_bdd, child_bdd)?;
                    acc = bdd_arena.or(acc, branch)?;
                }
            }
        }
        cache.insert((id, ip_v6_ctx), acc);
        Ok(acc)
    }

    /// Evaluates whether `flow` (with default [`PacketMeta`]) belongs to `id`.
    #[inline]
    pub fn eval(&self, id: FddId, flow: Flow) -> bool {
        self.eval_with_meta(id, flow, PacketMeta::default())
    }

    /// Evaluates whether `(flow, meta)` belongs to the packet set `id` in at most
    /// 11 SIMD-ary interval searches.
    pub fn eval_with_meta(&self, id: FddId, flow: Flow, meta: PacketMeta) -> bool {
        self.eval_with_extensions(id, flow, meta, &[])
    }

    /// Evaluates whether `(flow, meta)` plus dynamic extension field values `(fdd_level, value)`
    /// belongs to the packet set `id`.
    pub fn eval_with_extensions(
        &self,
        id: FddId,
        flow: Flow,
        meta: PacketMeta,
        ext_values: &[(u8, u128)],
    ) -> bool {
        let mut cur = id;
        let mut negated = false;
        while !cur.is_terminal() {
            negated ^= cur.is_complemented();
            let node = self.nodes[cur.index()];
            let val = if node.field <= FddField::Tracked as u8 {
                FddField::from_u8(node.field).extract(flow, meta)
            } else {
                ext_values
                    .iter()
                    .find(|&&(lvl, _)| lvl == node.field)
                    .map_or(0, |&(_, v)| v)
            };
            let start = node.edge_start as usize;
            let len = node.edge_len as usize;
            if node.is_wide128 == 0 {
                let slice = &self.edges32[start..start + len];
                let idx = if let Ok(val32) = u32::try_from(val) {
                    hier_config_simd::partition_point_u32_key_simd(slice, val32, |e| e.hi)
                } else {
                    // For IP fields stored in edges32, the final edge extends to u128::MAX.
                    len.saturating_sub(1)
                };
                if idx >= len {
                    return negated;
                }
                cur = slice[idx].child;
            } else {
                let slice = &self.edges128[start..start + len];
                let idx = hier_config_simd::find_interval_u128_key_simd(slice, val, |e| {
                    words_to_u128(e.hi)
                });
                if idx >= len {
                    return negated;
                }
                cur = slice[idx].child;
            }
        }
        cur.is_true() ^ negated
    }

    /// Extracts one deterministic concrete `(Flow, PacketMeta, Vec<(String, u128)>)` witness
    /// including any constrained dynamic extension fields registered on `self.schema()`.
    #[allow(clippy::cast_possible_truncation, clippy::type_complexity)]
    pub fn sat_flow_with_extensions(
        &self,
        id: FddId,
    ) -> Option<(Flow, PacketMeta, Vec<(String, u128)>)> {
        if id.is_false() {
            return None;
        }
        let mut is_v6 = false;
        let mut dst_ip = 0u128;
        let mut ip_protocol = 0u8;
        let mut dst_port = 0u16;
        let mut src_ip = 0u128;
        let mut src_port = 0u16;
        let mut icmp_tc = 0u16;
        let mut tcp_flags = 0u8;
        let mut dscp = 0u8;
        let mut ttl: Option<u8> = None;
        let mut tracked = false;
        let mut exts: Vec<(String, u128)> = Vec::new();

        let mut cur = id;
        while !cur.is_terminal() {
            let neg = cur.is_complemented();
            let node = self.nodes[cur.index()];
            let mut chosen: Option<(IntervalEdge, FddId)> = None;
            for k in 0..node.edge_len {
                let edge = self.edge_at(node, k);
                let eff_child = if neg { edge.child.negate() } else { edge.child };
                if !eff_child.is_false() {
                    chosen = Some((edge, eff_child));
                    break;
                }
            }
            let (edge, eff_child) = chosen?;
            if node.field <= FddField::Tracked as u8 {
                match FddField::from_u8(node.field) {
                    FddField::IpVersion => is_v6 = edge.lo != 0,
                    FddField::DstIp => dst_ip = edge.lo,
                    FddField::IpProtocol => ip_protocol = edge.lo as u8,
                    FddField::DstPort => dst_port = edge.lo as u16,
                    FddField::SrcIp => src_ip = edge.lo,
                    FddField::SrcPort => src_port = edge.lo as u16,
                    FddField::IcmpTypeCode => icmp_tc = edge.lo as u16,
                    FddField::TcpFlags => tcp_flags = edge.lo as u8,
                    FddField::Dscp => dscp = edge.lo as u8,
                    FddField::Ttl => {
                        let default_u128 = u128::from(DEFAULT_PACKET_TTL);
                        let picked = if edge.lo <= default_u128 && default_u128 <= edge.hi {
                            DEFAULT_PACKET_TTL
                        } else if edge.lo == 0 && edge.hi > 0 {
                            edge.hi as u8
                        } else {
                            edge.lo as u8
                        };
                        ttl = Some(picked);
                    }
                    FddField::Tracked => tracked = edge.lo != 0,
                }
            } else if let Some(desc) = self.schema.field_by_fdd_level(node.field) {
                exts.push((desc.name.clone(), edge.lo));
            }
            cur = eff_child;
        }

        let (src_addr, dst_addr) = if is_v6 {
            (
                IpAddr::V6(Ipv6Addr::from_bits(src_ip)),
                IpAddr::V6(Ipv6Addr::from_bits(dst_ip)),
            )
        } else {
            (
                IpAddr::V4(Ipv4Addr::from_bits(src_ip as u32)),
                IpAddr::V4(Ipv4Addr::from_bits(dst_ip as u32)),
            )
        };

        Some((
            Flow {
                src_ip: src_addr,
                dst_ip: dst_addr,
                ip_protocol,
                src_port,
                dst_port,
                icmp_type: (icmp_tc >> 8) as u8,
                icmp_code: (icmp_tc & 0xFF) as u8,
                tcp_flags: TcpFlags::from_bits(tcp_flags),
            },
            PacketMeta {
                dscp,
                ttl,
                tracked,
                ..PacketMeta::default()
            },
            exts,
        ))
    }

    /// Extracts one deterministic concrete [`Flow`] witness from `id` in at most 11 steps.
    pub fn sat_flow(&self, id: FddId) -> Option<Flow> {
        self.sat_flow_with_meta(id).map(|(flow, _)| flow)
    }

    /// Extracts one deterministic concrete `(Flow, PacketMeta)` witness from `id`
    /// in at most 11 steps, defaulting unconstrained `ttl` to `None` (`64`).
    #[allow(clippy::cast_possible_truncation)]
    pub fn sat_flow_with_meta(&self, id: FddId) -> Option<(Flow, PacketMeta)> {
        if id.is_false() {
            return None;
        }
        let mut is_v6 = false;
        let mut dst_ip = 0u128;
        let mut ip_protocol = 0u8;
        let mut dst_port = 0u16;
        let mut src_ip = 0u128;
        let mut src_port = 0u16;
        let mut icmp_tc = 0u16;
        let mut tcp_flags = 0u8;
        let mut dscp = 0u8;
        let mut ttl: Option<u8> = None;
        let mut tracked = false;

        let mut cur = id;
        while !cur.is_terminal() {
            let neg = cur.is_complemented();
            let node = self.nodes[cur.index()];
            let field = FddField::from_u8(node.field);
            let mut chosen: Option<(IntervalEdge, FddId)> = None;
            for k in 0..node.edge_len {
                let edge = self.edge_at(node, k);
                let eff_child = if neg { edge.child.negate() } else { edge.child };
                if !eff_child.is_false() {
                    chosen = Some((edge, eff_child));
                    break;
                }
            }
            let (edge, eff_child) = chosen?;
            match field {
                FddField::IpVersion => is_v6 = edge.lo != 0,
                FddField::DstIp => dst_ip = edge.lo,
                FddField::IpProtocol => ip_protocol = edge.lo as u8,
                FddField::DstPort => dst_port = edge.lo as u16,
                FddField::SrcIp => src_ip = edge.lo,
                FddField::SrcPort => src_port = edge.lo as u16,
                FddField::IcmpTypeCode => icmp_tc = edge.lo as u16,
                FddField::TcpFlags => tcp_flags = edge.lo as u8,
                FddField::Dscp => dscp = edge.lo as u8,
                FddField::Ttl => {
                    let default_u128 = u128::from(DEFAULT_PACKET_TTL);
                    let picked = if edge.lo <= default_u128 && default_u128 <= edge.hi {
                        DEFAULT_PACKET_TTL
                    } else if edge.lo == 0 && edge.hi > 0 {
                        edge.hi as u8
                    } else {
                        edge.lo as u8
                    };
                    ttl = Some(picked);
                }
                FddField::Tracked => tracked = edge.lo != 0,
            }
            cur = eff_child;
        }

        let (src_addr, dst_addr) = if is_v6 {
            (
                IpAddr::V6(Ipv6Addr::from_bits(src_ip)),
                IpAddr::V6(Ipv6Addr::from_bits(dst_ip)),
            )
        } else {
            (
                IpAddr::V4(Ipv4Addr::from_bits(src_ip as u32)),
                IpAddr::V4(Ipv4Addr::from_bits(dst_ip as u32)),
            )
        };

        Some((
            Flow {
                src_ip: src_addr,
                dst_ip: dst_addr,
                ip_protocol,
                src_port,
                dst_port,
                icmp_type: (icmp_tc >> 8) as u8,
                icmp_code: (icmp_tc & 0xFF) as u8,
                tcp_flags: TcpFlags::from_bits(tcp_flags),
            },
            PacketMeta {
                dscp,
                ttl,
                tracked,
                ..PacketMeta::default()
            },
        ))
    }

    fn step_past_ip_version(&self, id: FddId, is_v6: bool) -> FddId {
        if id.is_terminal() {
            return id;
        }
        let node = self.nodes[id.index()];
        if FddField::from_u8(node.field) != FddField::IpVersion {
            return id;
        }
        let neg = id.is_complemented();
        let target = u128::from(is_v6);
        for k in 0..node.edge_len {
            let edge = self.edge_at(node, k);
            if edge.lo <= target && target <= edge.hi {
                return if neg { edge.child.negate() } else { edge.child };
            }
        }
        FddId::FALSE
    }

    /// Invokes `f(lo, hi)` for every satisfiable `FddField::DstIp` interval of `id` in
    /// address family `is_v6` without mutating or cloning the arena.
    pub fn for_each_dst_ip_interval(&self, id: FddId, is_v6: bool, mut f: impl FnMut(u128, u128)) {
        let after_ver = self.step_past_ip_version(id, is_v6);
        if after_ver.is_false() {
            return;
        }
        let max_ip = if is_v6 {
            u128::MAX
        } else {
            u128::from(u32::MAX)
        };
        if after_ver.is_true() {
            f(0, max_ip);
            return;
        }
        let node = self.nodes[after_ver.index()];
        let field = FddField::from_u8(node.field);
        if field > FddField::DstIp {
            f(0, max_ip);
            return;
        }
        let neg = after_ver.is_complemented();
        for k in 0..node.edge_len {
            let edge = self.edge_at(node, k);
            let eff_child = if neg { edge.child.negate() } else { edge.child };
            if !eff_child.is_false() && edge.lo <= max_ip {
                f(edge.lo, edge.hi.min(max_ip));
            }
        }
    }

    /// Returns `true` if `id` (scoped to `is_v6`) does not branch on [`FddField::DstIp`].
    #[must_use]
    pub fn is_dst_ip_independent(&self, id: FddId, is_v6: bool) -> bool {
        let after_ver = self.step_past_ip_version(id, is_v6);
        if after_ver.is_false() {
            return false;
        }
        after_ver.is_true()
            || FddField::from_u8(self.nodes[after_ver.index()].field) > FddField::DstIp
    }

    /// Computes a sound inclusive bounding box `(min_src_ip, max_src_ip)` covering every
    /// satisfiable [`FddField::SrcIp`] value of `id` in address family `is_v6`, or `None`
    /// if `id` is unsatisfiable in that family.
    #[must_use]
    pub fn src_ip_bounds(&self, id: FddId, is_v6: bool) -> Option<(u128, u128)> {
        let after_ver = self.step_past_ip_version(id, is_v6);
        if after_ver.is_false() {
            return None;
        }
        let max_ip = if is_v6 {
            u128::MAX
        } else {
            u128::from(u32::MAX)
        };
        let mut memo: FxHashMap<FddId, Option<(u128, u128)>> = FxHashMap::default();
        self.src_ip_bounds_rec(after_ver, max_ip, &mut memo)
    }

    fn src_ip_bounds_rec(
        &self,
        id: FddId,
        max_ip: u128,
        memo: &mut FxHashMap<FddId, Option<(u128, u128)>>,
    ) -> Option<(u128, u128)> {
        if id.is_false() {
            return None;
        }
        if id.is_true() {
            return Some((0, max_ip));
        }
        if let Some(&cached) = memo.get(&id) {
            return cached;
        }
        let node = self.nodes[id.index()];
        let field = FddField::from_u8(node.field);
        let neg = id.is_complemented();
        let res = match field.cmp(&FddField::SrcIp) {
            std::cmp::Ordering::Greater => Some((0, max_ip)),
            std::cmp::Ordering::Equal => {
                let mut bounds: Option<(u128, u128)> = None;
                for k in 0..node.edge_len {
                    let edge = self.edge_at(node, k);
                    if edge.lo > max_ip {
                        break;
                    }
                    let eff_child = if neg { edge.child.negate() } else { edge.child };
                    if !eff_child.is_false() {
                        let lo = edge.lo;
                        let hi = edge.hi.min(max_ip);
                        bounds = Some(match bounds {
                            Some((cur_lo, cur_hi)) => (cur_lo.min(lo), cur_hi.max(hi)),
                            None => (lo, hi),
                        });
                    }
                }
                bounds
            }
            std::cmp::Ordering::Less => {
                let mut bounds: Option<(u128, u128)> = None;
                for k in 0..node.edge_len {
                    let edge = self.edge_at(node, k);
                    let eff_child = if neg { edge.child.negate() } else { edge.child };
                    if let Some((lo, hi)) = self.src_ip_bounds_rec(eff_child, max_ip, memo) {
                        bounds = Some(match bounds {
                            Some((cur_lo, cur_hi)) => (cur_lo.min(lo), cur_hi.max(hi)),
                            None => (lo, hi),
                        });
                        if bounds == Some((0, max_ip)) {
                            break;
                        }
                    }
                }
                bounds
            }
        };
        memo.insert(id, res);
        res
    }

    /// Extracts a concrete `(Flow, PacketMeta)` witness from `id` whose `dst_ip` lies
    /// within `[dec_lo..=dec_hi]` in `O(log E)` with zero arena cloning or FDD intersections.
    pub fn sat_flow_with_meta_in_dst_bounds(
        &self,
        id: FddId,
        is_v6: bool,
        dec_lo: u128,
        dec_hi: u128,
    ) -> Option<(Flow, PacketMeta)> {
        let after_ver = self.step_past_ip_version(id, is_v6);
        if after_ver.is_false() {
            return None;
        }
        if after_ver.is_true() {
            return self.sat_flow_after_dst(after_ver, is_v6, dec_lo);
        }
        let node = self.nodes[after_ver.index()];
        let field = FddField::from_u8(node.field);
        if field > FddField::DstIp {
            return self.sat_flow_after_dst(after_ver, is_v6, dec_lo);
        }
        let neg = after_ver.is_complemented();
        let start = node.edge_start as usize;
        let len = node.edge_len as usize;
        let first_idx = if node.is_wide128 == 0 {
            let slice = &self.edges32[start..start + len];
            u32::try_from(dec_lo).map_or_else(
                |_| len.saturating_sub(1),
                |lo32| hier_config_simd::partition_point_u32_key_simd(slice, lo32, |e| e.hi),
            )
        } else {
            let slice = &self.edges128[start..start + len];
            hier_config_simd::find_interval_u128_key_simd(slice, dec_lo, |e| words_to_u128(e.hi))
        };
        #[allow(clippy::cast_possible_truncation)]
        for k in (first_idx as u32)..node.edge_len {
            let edge = self.edge_at(node, k);
            if edge.lo > dec_hi {
                break;
            }
            let eff_child = if neg { edge.child.negate() } else { edge.child };
            if !eff_child.is_false() {
                let picked_dst = dec_lo.max(edge.lo);
                return self.sat_flow_after_dst(eff_child, is_v6, picked_dst);
            }
        }
        None
    }

    #[allow(clippy::cast_possible_truncation)]
    fn sat_flow_after_dst(
        &self,
        mut cur: FddId,
        is_v6: bool,
        dst_ip: u128,
    ) -> Option<(Flow, PacketMeta)> {
        if cur.is_false() {
            return None;
        }
        let mut ip_protocol = 0u8;
        let mut dst_port = 0u16;
        let mut src_ip = 0u128;
        let mut src_port = 0u16;
        let mut icmp_tc = 0u16;
        let mut tcp_flags = 0u8;
        let mut dscp = 0u8;
        let mut ttl: Option<u8> = None;
        let mut tracked = false;

        while !cur.is_terminal() {
            let neg = cur.is_complemented();
            let node = self.nodes[cur.index()];
            let field = FddField::from_u8(node.field);
            let mut chosen: Option<(IntervalEdge, FddId)> = None;
            for k in 0..node.edge_len {
                let edge = self.edge_at(node, k);
                let eff_child = if neg { edge.child.negate() } else { edge.child };
                if !eff_child.is_false() {
                    chosen = Some((edge, eff_child));
                    break;
                }
            }
            let (edge, eff_child) = chosen?;
            match field {
                FddField::IpVersion | FddField::DstIp => {}
                FddField::IpProtocol => ip_protocol = edge.lo as u8,
                FddField::DstPort => dst_port = edge.lo as u16,
                FddField::SrcIp => src_ip = edge.lo,
                FddField::SrcPort => src_port = edge.lo as u16,
                FddField::IcmpTypeCode => icmp_tc = edge.lo as u16,
                FddField::TcpFlags => tcp_flags = edge.lo as u8,
                FddField::Dscp => dscp = edge.lo as u8,
                FddField::Ttl => {
                    let default_u128 = u128::from(DEFAULT_PACKET_TTL);
                    let picked = if edge.lo <= default_u128 && default_u128 <= edge.hi {
                        DEFAULT_PACKET_TTL
                    } else if edge.lo == 0 && edge.hi > 0 {
                        edge.hi as u8
                    } else {
                        edge.lo as u8
                    };
                    ttl = Some(picked);
                }
                FddField::Tracked => tracked = edge.lo != 0,
            }
            cur = eff_child;
        }

        let (src_addr, dst_addr) = if is_v6 {
            (
                IpAddr::V6(Ipv6Addr::from_bits(src_ip)),
                IpAddr::V6(Ipv6Addr::from_bits(dst_ip)),
            )
        } else {
            (
                IpAddr::V4(Ipv4Addr::from_bits(src_ip as u32)),
                IpAddr::V4(Ipv4Addr::from_bits(dst_ip as u32)),
            )
        };

        Some((
            Flow {
                src_ip: src_addr,
                dst_ip: dst_addr,
                ip_protocol,
                src_port,
                dst_port,
                icmp_type: (icmp_tc >> 8) as u8,
                icmp_code: (icmp_tc & 0xFF) as u8,
                tcp_flags: TcpFlags::from_bits(tcp_flags),
            },
            PacketMeta {
                dscp,
                ttl,
                tracked,
                ..PacketMeta::default()
            },
        ))
    }

    /// Copies the FDD rooted at `id` from `self` into `dst`.
    ///
    /// # Errors
    /// Returns [`FddLimitError`] if copying exceeds `dst.max_nodes()`.
    pub fn copy_into(&self, id: FddId, dst: &mut Self) -> Result<FddId, FddLimitError> {
        let mut cache: FxHashMap<FddId, FddId> = FxHashMap::default();
        self.copy_into_rec(id, dst, &mut cache)
    }

    fn copy_into_rec(
        &self,
        id: FddId,
        dst: &mut Self,
        cache: &mut FxHashMap<FddId, FddId>,
    ) -> Result<FddId, FddLimitError> {
        if id.is_terminal() {
            return Ok(id);
        }
        if id.is_complemented() {
            return Ok(self.copy_into_rec(id.negate(), dst, cache)?.negate());
        }
        if let Some(&mapped) = cache.get(&id) {
            return Ok(mapped);
        }
        let node = self.nodes[id.index()];
        let level = node.field;
        let mut edges = Vec::with_capacity(node.edge_len as usize);
        for k in 0..node.edge_len {
            let edge = self.edge_at(node, k);
            let mapped_child = self.copy_into_rec(edge.child, dst, cache)?;
            edges.push(IntervalEdge {
                lo: edge.lo,
                hi: edge.hi,
                child: mapped_child,
            });
        }
        let base = dst.edge_scratch.len();
        dst.edge_scratch.extend(edges);
        let res = dst.mk_from_scratch_level(level, base)?;
        cache.insert(id, res);
        Ok(res)
    }

    /// Summarizes `(atom, dst_intervals)` directly from this [`FddArena`] into at most
    /// `max_cubes` human-readable [`crate::cube_summary::HeaderCubeSummary`] entries.
    #[allow(clippy::too_many_lines)]
    #[doc(hidden)]
    pub fn summarize_atom_with_dst_intervals(
        &self,
        atom: FddId,
        is_v6: bool,
        dst_intervals: &[(u128, u128)],
        max_cubes: usize,
        out: &mut Vec<crate::cube_summary::HeaderCubeSummary>,
    ) {
        if out.len() >= max_cubes || dst_intervals.is_empty() {
            return;
        }
        let after_ver = self.step_past_ip_version(atom, is_v6);
        if after_ver.is_false() {
            return;
        }

        // Partition `dst_intervals` by continuation `FddId` after `DstIp`.
        let mut by_after_dst: std::collections::BTreeMap<FddId, Vec<(u128, u128)>> =
            std::collections::BTreeMap::new();
        if after_ver.is_true()
            || FddField::from_u8(self.nodes[after_ver.index()].field) > FddField::DstIp
        {
            by_after_dst.insert(after_ver, dst_intervals.to_vec());
        } else {
            let node = self.nodes[after_ver.index()];
            let neg = after_ver.is_complemented();
            let mut di = 0usize;
            let mut ei = 0u32;
            while di < dst_intervals.len() && ei < node.edge_len {
                let (d_lo, d_hi) = dst_intervals[di];
                let edge = self.edge_at(node, ei);
                if edge.hi < d_lo {
                    ei += 1;
                    continue;
                }
                if d_hi < edge.lo {
                    di += 1;
                    continue;
                }
                let eff_child = if neg { edge.child.negate() } else { edge.child };
                if !eff_child.is_false() {
                    let lo = d_lo.max(edge.lo);
                    let hi = d_hi.min(edge.hi);
                    by_after_dst.entry(eff_child).or_default().push((lo, hi));
                }
                if d_hi <= edge.hi {
                    di += 1;
                } else {
                    ei += 1;
                }
            }
        }

        let max_ip = if is_v6 {
            u128::MAX
        } else {
            u128::from(u32::MAX)
        };
        let ip_ver_label = if is_v6 { "ipv6" } else { "ipv4" };

        for (after_dst, dst_ranges) in by_after_dst {
            if out.len() >= max_cubes {
                return;
            }
            let Some(&(first_dst, _)) = dst_ranges.first() else {
                continue;
            };
            let Some((witness, witness_meta)) =
                self.sat_flow_after_dst(after_dst, is_v6, first_dst)
            else {
                continue;
            };

            let proto_ranges = self.collect_u16_field_ranges(after_dst, FddField::IpProtocol, 255);
            let dport_ranges =
                self.collect_u16_field_ranges(after_dst, FddField::DstPort, u16::MAX);
            let src_ranges = self.collect_ip_field_ranges(after_dst, FddField::SrcIp, max_ip);
            let sport_ranges =
                self.collect_u16_field_ranges(after_dst, FddField::SrcPort, u16::MAX);

            out.push(crate::cube_summary::HeaderCubeSummary {
                ip_version: ip_ver_label.to_string(),
                protocol: crate::cube_summary::format_proto_ranges(&proto_ranges),
                src_ips: crate::cube_summary::format_ip_interval_pairs(&src_ranges, is_v6),
                dst_ips: crate::cube_summary::format_ip_interval_pairs(&dst_ranges, is_v6),
                src_ports: crate::cube_summary::format_u16_ranges(&sport_ranges, u16::MAX),
                dst_ports: crate::cube_summary::format_u16_ranges(&dport_ranges, u16::MAX),
                witness,
                witness_meta,
            });
        }
    }

    fn collect_u16_field_ranges(
        &self,
        root: FddId,
        target: FddField,
        full_max: u16,
    ) -> Vec<(u16, u16)> {
        let mut ranges = Vec::new();
        let mut visited: FxHashSet<FddId> = FxHashSet::default();
        self.collect_field_ranges_rec(
            root,
            target,
            u128::from(full_max),
            &mut visited,
            &mut ranges,
        );
        if ranges.is_empty() {
            return vec![(0, full_max)];
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (lo128, hi128) in ranges {
            #[allow(clippy::cast_possible_truncation)]
            let (lo, hi) = (lo128 as u16, hi128.min(u128::from(full_max)) as u16);
            if let Some(last) = merged.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
            merged.push((lo, hi));
        }
        merged
    }

    fn collect_ip_field_ranges(
        &self,
        root: FddId,
        target: FddField,
        full_max: u128,
    ) -> Vec<(u128, u128)> {
        let mut ranges = Vec::new();
        let mut visited: FxHashSet<FddId> = FxHashSet::default();
        self.collect_field_ranges_rec(root, target, full_max, &mut visited, &mut ranges);
        if ranges.is_empty() {
            return vec![(0, full_max)];
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
        for (lo, raw_hi) in ranges {
            if lo > full_max {
                continue;
            }
            let hi = raw_hi.min(full_max);
            if let Some(last) = merged.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
            merged.push((lo, hi));
        }
        merged
    }

    fn collect_field_ranges_rec(
        &self,
        id: FddId,
        target: FddField,
        full_max: u128,
        visited: &mut FxHashSet<FddId>,
        out: &mut Vec<(u128, u128)>,
    ) {
        if id.is_false() || !visited.insert(id) {
            return;
        }
        if id.is_true() {
            out.push((0, full_max));
            return;
        }
        let node = self.nodes[id.index()];
        let field = FddField::from_u8(node.field);
        if field > target {
            out.push((0, full_max));
            return;
        }
        let neg = id.is_complemented();
        if field == target {
            for k in 0..node.edge_len {
                let edge = self.edge_at(node, k);
                let eff_child = if neg { edge.child.negate() } else { edge.child };
                if !eff_child.is_false() && edge.lo <= full_max {
                    out.push((edge.lo, edge.hi.min(full_max)));
                }
            }
            return;
        }
        for k in 0..node.edge_len {
            let edge = self.edge_at(node, k);
            let eff_child = if neg { edge.child.negate() } else { edge.child };
            if !eff_child.is_false() {
                self.collect_field_ranges_rec(eff_child, target, full_max, visited, out);
            }
        }
    }

    #[inline]
    fn edge_at(&self, node: FddNode, idx: u32) -> IntervalEdge {
        if node.is_wide128 == 0 {
            let e = self.edges32[(node.edge_start + idx) as usize];
            let hi = if idx + 1 == node.edge_len && is_ip_level(node.field) {
                u128::MAX
            } else {
                u128::from(e.hi)
            };
            IntervalEdge {
                lo: u128::from(e.lo),
                hi,
                child: e.child,
            }
        } else {
            let e = self.edges128[(node.edge_start + idx) as usize];
            IntervalEdge {
                lo: words_to_u128(e.lo),
                hi: words_to_u128(e.hi),
                child: e.child,
            }
        }
    }

    fn apply_and(&mut self, a: FddId, b: FddId) -> Result<FddId, FddLimitError> {
        let node_a = self.nodes[a.index()];
        let node_b = self.nodes[b.index()];
        let fa = node_a.field;
        let fb = node_b.field;
        let (a, b, node_a, node_b, fa, fb) = if fb < fa {
            (b, a, node_b, node_a, fb, fa)
        } else {
            (a, b, node_a, node_b, fa, fb)
        };
        let neg_a = a.is_complemented();
        let base = self.edge_scratch.len();

        if fa < fb {
            for k in 0..node_a.edge_len {
                let ea = self.edge_at(node_a, k);
                let ca = if neg_a { ea.child.negate() } else { ea.child };
                let child = match self.try_and(ca, b) {
                    Ok(c) => c,
                    Err(err) => {
                        self.edge_scratch.truncate(base);
                        return Err(err);
                    }
                };
                self.edge_scratch.push(IntervalEdge {
                    lo: ea.lo,
                    hi: ea.hi,
                    child,
                });
            }
            return self.mk_from_scratch_level(fa, base);
        }

        // Same field: linear two-pointer interval sweep directly over flat edge pools.
        let neg_b = b.is_complemented();
        let mut idx_a = 0u32;
        let mut idx_b = 0u32;
        let mut cursor = 0u128;
        while idx_a < node_a.edge_len && idx_b < node_b.edge_len {
            let ea = self.edge_at(node_a, idx_a);
            let eb = self.edge_at(node_b, idx_b);
            let hi = ea.hi.min(eb.hi);
            let ca = if neg_a { ea.child.negate() } else { ea.child };
            let cb = if neg_b { eb.child.negate() } else { eb.child };
            let child = match self.try_and(ca, cb) {
                Ok(child_id) => child_id,
                Err(err) => {
                    self.edge_scratch.truncate(base);
                    return Err(err);
                }
            };
            self.edge_scratch.push(IntervalEdge {
                lo: cursor,
                hi,
                child,
            });
            if ea.hi == hi {
                idx_a += 1;
            }
            if eb.hi == hi {
                idx_b += 1;
            }
            if hi == u128::MAX {
                break;
            }
            cursor = hi + 1;
        }
        self.mk_from_scratch_level(fa, base)
    }

    fn append_edges_from_scratch(
        &mut self,
        level: u8,
        is_wide128: u8,
        base: usize,
        write: usize,
    ) -> Result<(u32, u32), FddLimitError> {
        let slice_len = write - base;
        let Ok(edge_len) = u32::try_from(slice_len) else {
            return Err(FddLimitError {
                limit: self.max_nodes,
                attempted: self.live_nodes.saturating_add(1),
            });
        };
        let edge_start = if is_wide128 == 0 {
            let Ok(start) = u32::try_from(self.edges32.len()) else {
                return Err(FddLimitError {
                    limit: self.max_nodes,
                    attempted: self.live_nodes.saturating_add(1),
                });
            };
            let edges = &self.edge_scratch[base..write];
            let last_idx = edges.len() - 1;
            let is_ip = is_ip_level(level);
            self.edges32.reserve(edges.len());
            for (k, e) in edges.iter().enumerate() {
                #[allow(clippy::cast_possible_truncation)]
                let lo = e.lo as u32;
                #[allow(clippy::cast_possible_truncation)]
                let hi = if k == last_idx && is_ip {
                    u32::MAX
                } else {
                    e.hi as u32
                };
                self.edges32.push(IntervalEdge32 {
                    lo,
                    hi,
                    child: e.child,
                });
            }
            start
        } else {
            let Ok(start) = u32::try_from(self.edges128.len()) else {
                return Err(FddLimitError {
                    limit: self.max_nodes,
                    attempted: self.live_nodes.saturating_add(1),
                });
            };
            let edges = &self.edge_scratch[base..write];
            self.edges128.reserve(edges.len());
            for e in edges {
                self.edges128.push(IntervalEdge128 {
                    lo: u128_to_words(e.lo),
                    hi: u128_to_words(e.hi),
                    child: e.child,
                });
            }
            start
        };
        Ok((edge_start, edge_len))
    }

    #[allow(clippy::too_many_lines)]
    fn mk_from_scratch_level(&mut self, level: u8, base: usize) -> Result<FddId, FddLimitError> {
        // Coalesce adjacent edges with identical children in-place.
        let total = self.edge_scratch.len();
        debug_assert!(total > base, "FDD node must have at least one edge");
        let mut write = base;
        for read in base..total {
            let edge = self.edge_scratch[read];
            if write > base && self.edge_scratch[write - 1].child == edge.child {
                self.edge_scratch[write - 1].hi = edge.hi;
            } else {
                self.edge_scratch[write] = edge;
                write += 1;
            }
        }
        self.edge_scratch.truncate(write);

        let expected_max = self.level_max_val(level);
        // Enforce gap-free total-partition contiguity invariants.
        let slice = &mut self.edge_scratch[base..write];
        debug_assert!(
            !slice.is_empty()
                && slice[0].lo == 0
                && slice[slice.len() - 1].hi == expected_max
                && slice
                    .windows(2)
                    .all(|w| w[0].hi < u128::MAX && w[1].lo == w[0].hi + 1),
            "FDD total-partition contiguity invariant violated for level {level}"
        );

        // Reduction rule: constant partition collapses to its single child.
        if slice.len() == 1 {
            let only = slice[0].child;
            self.edge_scratch.truncate(base);
            return Ok(only);
        }

        // Complement canonicalization: `edges[0].child` is always uncomplemented.
        let negated = slice[0].child.is_complemented();
        if negated {
            for e in slice.iter_mut() {
                e.child = e.child.negate();
            }
        }

        let is_wide128 =
            u8::from(is_ip_level(level) && slice[slice.len() - 1].lo > u128::from(u32::MAX));
        let hash = hash_scratch_edges(level, is_wide128, slice);

        if let Some(existing_slot) = self.find_unique_slot(hash, level, is_wide128, base) {
            self.edge_scratch.truncate(base);
            let id = FddId::from_slot(existing_slot);
            return Ok(if negated { id.negate() } else { id });
        }

        if self.live_nodes >= self.max_nodes {
            self.edge_scratch.truncate(base);
            return Err(FddLimitError {
                limit: self.max_nodes,
                attempted: self.live_nodes.saturating_add(1),
            });
        }
        if self.max_edge_bytes < usize::MAX {
            let cur_edge_bytes = self
                .edges32
                .len()
                .saturating_mul(size_of::<IntervalEdge32>())
                .saturating_add(
                    self.edges128
                        .len()
                        .saturating_mul(size_of::<IntervalEdge128>()),
                );
            let edge_sz = if is_wide128 == 0 {
                size_of::<IntervalEdge32>()
            } else {
                size_of::<IntervalEdge128>()
            };
            let add_bytes = (write - base).saturating_mul(edge_sz);
            if cur_edge_bytes.saturating_add(add_bytes) > self.max_edge_bytes {
                self.edge_scratch.truncate(base);
                return Err(FddLimitError {
                    limit: self.max_nodes,
                    attempted: self.live_nodes.saturating_add(1),
                });
            }
        }

        if self.live_nodes.saturating_mul(4) >= self.slots.len().saturating_mul(3) {
            self.rehash_unique_table();
            self.maybe_grow_apply_cache();
        }

        let appended = self.append_edges_from_scratch(level, is_wide128, base, write);
        self.edge_scratch.truncate(base);
        let (edge_start, edge_len) = appended?;

        let new_node = FddNode {
            field: level,
            is_wide128,
            mark_gen: self.gc_gen,
            edge_start,
            edge_len,
        };
        let slot = if let Some(recycled) = self.free_slots.pop() {
            self.nodes[recycled as usize] = new_node;
            recycled
        } else {
            let next_idx = self.nodes.len();
            let Ok(raw_slot) = u32::try_from(next_idx) else {
                return Err(FddLimitError {
                    limit: self.max_nodes,
                    attempted: self.live_nodes.saturating_add(1),
                });
            };
            if raw_slot >= (1u32 << 31) {
                return Err(FddLimitError {
                    limit: self.max_nodes,
                    attempted: self.live_nodes.saturating_add(1),
                });
            }
            self.nodes.push(new_node);
            raw_slot
        };
        Self::insert_unique_slot(&mut self.ctrl, &mut self.slots, hash, slot);
        self.live_nodes += 1;

        let id = FddId::from_slot(slot);
        Ok(if negated { id.negate() } else { id })
    }

    fn find_unique_slot(
        &self,
        hash: u64,
        field: u8,
        is_wide128: u8,
        scratch_base: usize,
    ) -> Option<u32> {
        let candidate = &self.edge_scratch[scratch_base..];
        let cand_len = u32::try_from(candidate.len()).ok()?;
        let is_ip = FddField::from_u8(field).is_ip_field();
        let tag = h2_tag(hash);
        let tag_splat = u64::from(tag).wrapping_mul(0x0101_0101_0101_0101);
        let group_mask = self.ctrl.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut group = ((hash as usize) >> 3) & group_mask;
        let mut step = 0usize;
        loop {
            let w = self.ctrl[group];
            let base = group << 3;
            let mut m = swar_eq_mask_8(w, tag_splat);
            while m != 0 {
                let offset = (m.trailing_zeros() >> 3) as usize;
                m &= m - 1;
                let slot = self.slots[base + offset];
                let n = self.nodes[slot as usize];
                if n.field == field
                    && n.is_wide128 == is_wide128
                    && n.edge_len == cand_len
                    && self.stored_edges_equal(n, candidate, is_ip)
                {
                    return Some(slot);
                }
            }
            if (w & CTRL_EMPTY_WORD) != 0 {
                return None;
            }
            step += 1;
            group = (group + step) & group_mask;
        }
    }

    #[inline]
    fn stored_edges_equal(&self, node: FddNode, candidate: &[IntervalEdge], is_ip: bool) -> bool {
        let start = node.edge_start as usize;
        let len = node.edge_len as usize;
        if node.is_wide128 == 0 {
            let stored = &self.edges32[start..start + len];
            let last_idx = len - 1;
            for (k, (s, c)) in stored.iter().zip(candidate.iter()).enumerate() {
                let s_hi = if k == last_idx && is_ip {
                    u128::MAX
                } else {
                    u128::from(s.hi)
                };
                if u128::from(s.lo) != c.lo || s_hi != c.hi || s.child != c.child {
                    return false;
                }
            }
        } else {
            let stored = &self.edges128[start..start + len];
            for (s, c) in stored.iter().zip(candidate.iter()) {
                if words_to_u128(s.lo) != c.lo || words_to_u128(s.hi) != c.hi || s.child != c.child
                {
                    return false;
                }
            }
        }
        true
    }

    fn insert_unique_slot(ctrl: &mut [u64], slots: &mut [u32], hash: u64, slot: u32) {
        let tag = h2_tag(hash);
        let group_mask = ctrl.len() - 1;
        #[allow(clippy::cast_possible_truncation)]
        let mut group = ((hash as usize) >> 3) & group_mask;
        let mut step = 0usize;
        loop {
            let w = ctrl[group];
            let empty = w & CTRL_EMPTY_WORD;
            if empty != 0 {
                let offset = (empty.trailing_zeros() >> 3) as usize;
                let shift = offset << 3;
                ctrl[group] = (w & !(0xFFu64 << shift)) | (u64::from(tag) << shift);
                slots[(group << 3) + offset] = slot;
                return;
            }
            step += 1;
            group = (group + step) & group_mask;
        }
    }

    #[inline]
    fn for_each_occupied_slot(ctrl: &[u64], slots: &[u32], mut f: impl FnMut(u32)) {
        let (pairs, rem) = ctrl.as_chunks::<2>();
        debug_assert!(rem.is_empty(), "FddArena ctrl word count must be even");
        for (pair_idx, &[w0, w1]) in pairs.iter().enumerate() {
            let mut group = [0u8; 16];
            group[..8].copy_from_slice(&w0.to_le_bytes());
            group[8..].copy_from_slice(&w1.to_le_bytes());
            let mut occ = !hier_config_simd::probe_empty_group16_simd(&group);
            let base = pair_idx << 4;
            while occ != 0 {
                let offset = occ.trailing_zeros() as usize;
                occ &= occ - 1;
                f(slots[base + offset]);
            }
        }
    }

    fn hash_stored_node(
        node: FddNode,
        edges32: &[IntervalEdge32],
        edges128: &[IntervalEdge128],
    ) -> u64 {
        let start = node.edge_start as usize;
        let len = node.edge_len as usize;
        let is_ip = FddField::from_u8(node.field).is_ip_field();
        let mut h = mix64(
            (u64::from(node.field) << 48)
                ^ (u64::from(node.is_wide128) << 40)
                ^ (u64::from(node.edge_len)),
        );
        if node.is_wide128 == 0 {
            let last_idx = len - 1;
            for (k, e) in edges32[start..start + len].iter().enumerate() {
                let hi = if k == last_idx && is_ip {
                    u128::MAX
                } else {
                    u128::from(e.hi)
                };
                h = fold_edge_hash(h, u128::from(e.lo), hi, e.child);
            }
        } else {
            for e in &edges128[start..start + len] {
                h = fold_edge_hash(h, words_to_u128(e.lo), words_to_u128(e.hi), e.child);
            }
        }
        h
    }

    fn rehash_unique_table(&mut self) {
        let new_slots_len = self.slots.len().saturating_mul(2);
        let mut new_ctrl = vec![CTRL_EMPTY_WORD; new_slots_len >> 3];
        let mut new_slots = vec![EMPTY_SLOT; new_slots_len];
        Self::for_each_occupied_slot(&self.ctrl, &self.slots, |slot| {
            let node = self.nodes[slot as usize];
            let hash = Self::hash_stored_node(node, &self.edges32, &self.edges128);
            Self::insert_unique_slot(&mut new_ctrl, &mut new_slots, hash, slot);
        });
        self.ctrl = new_ctrl;
        self.slots = new_slots;
    }

    fn maybe_grow_apply_cache(&mut self) {
        let cur_len = self.and_cache.len();
        if cur_len < MAX_APPLY_CAP && self.live_nodes > cur_len {
            let new_len = (cur_len * 2).min(MAX_APPLY_CAP);
            self.and_cache = vec![AndCacheEntry::EMPTY; new_len];
        }
    }
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn fold_edge_hash(h: u64, lo: u128, hi: u128, child: FddId) -> u64 {
    let lo_mix = (lo as u64) ^ ((lo >> 64) as u64).rotate_left(17);
    let hi_mix = (hi as u64) ^ ((hi >> 64) as u64).rotate_left(31);
    mix64(h.rotate_left(13) ^ lo_mix ^ hi_mix.rotate_left(7) ^ (child.0 as u64))
}

#[inline]
fn hash_scratch_edges(field: u8, is_wide128: u8, edges: &[IntervalEdge]) -> u64 {
    #[allow(clippy::cast_possible_truncation)]
    let mut h =
        mix64((u64::from(field) << 48) ^ (u64::from(is_wide128) << 40) ^ (edges.len() as u64));
    for e in edges {
        h = fold_edge_hash(h, e.lo, e.hi, e.child);
    }
    h
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn h2_tag(hash: u64) -> u8 {
    ((hash >> 57) as u8) & 0x7F
}

#[inline]
const fn swar_eq_mask_8(word: u64, splat: u64) -> u64 {
    let x = word ^ splat;
    x.wrapping_sub(0x0101_0101_0101_0101) & !x & CTRL_EMPTY_WORD
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn and_cache_index(a: FddId, b: FddId, mask: usize) -> usize {
    let h = mix64(((a.0 as u64) << 32) | (b.0 as u64));
    (h as usize) & mask
}

fn encode_u128_dyadic_range_bdd(
    arena: &mut crate::bdd::BddArena,
    var_base: u16,
    bit_width: u8,
    lo: u128,
    hi: u128,
) -> Result<crate::bdd::BddId, crate::bdd::BddLimitError> {
    use crate::bdd::BddId;
    let max_v = if bit_width >= 128 {
        u128::MAX
    } else {
        (1u128 << bit_width) - 1
    };
    if lo > hi || lo > max_v {
        return Ok(BddId::FALSE);
    }
    let hi = hi.min(max_v);
    if lo == 0 && hi == max_v {
        return Ok(BddId::TRUE);
    }
    let mut union = BddId::FALSE;
    let mut cur = lo;
    loop {
        let tz = cur.trailing_zeros().min(u32::from(bit_width));
        let mut plen = bit_width - u8::try_from(tz).unwrap_or(bit_width);
        while plen < bit_width {
            let host_bits = bit_width - plen;
            let block_max = if host_bits >= 128 {
                u128::MAX
            } else {
                cur | ((1u128 << host_bits) - 1)
            };
            if block_max <= hi {
                break;
            }
            plen += 1;
        }
        let mut block_bdd = BddId::TRUE;
        for bit_idx in (0..plen).rev() {
            let shift = bit_width - 1 - bit_idx;
            let bit_val = ((cur >> shift) & 1) != 0;
            let lit = arena.literal(var_base + u16::from(bit_idx), bit_val)?;
            block_bdd = arena.and(block_bdd, lit)?;
        }
        union = arena.or(union, block_bdd)?;
        let host_bits = bit_width - plen;
        let block_max = if host_bits >= 128 {
            u128::MAX
        } else {
            cur | ((1u128 << host_bits) - 1)
        };
        if block_max >= hi {
            break;
        }
        cur = block_max + 1;
    }
    Ok(union)
}

fn encode_fdd_interval_bdd(
    arena: &mut crate::bdd::BddArena,
    field: FddField,
    lo: u128,
    hi: u128,
    ip_v6_ctx: Option<bool>,
) -> Result<crate::bdd::BddId, crate::bdd::BddLimitError> {
    use crate::header_space::{
        VAR_DSCP_BASE, VAR_DST_IP_BASE, VAR_DST_PORT_BASE, VAR_ICMP_TYPE_BASE,
        VAR_IP_PROTOCOL_BASE, VAR_SRC_IP_BASE, VAR_SRC_PORT_BASE, VAR_TCP_FLAGS_BASE, VAR_TRACKED,
        VAR_TTL_BASE,
    };
    let is_v6 = ip_v6_ctx.unwrap_or_else(|| hi > u128::from(u32::MAX));
    match field {
        FddField::IpVersion => Ok(crate::bdd::BddId::TRUE),
        FddField::DstIp => {
            let width = if is_v6 { 128 } else { 32 };
            encode_u128_dyadic_range_bdd(arena, VAR_DST_IP_BASE, width, lo, hi)
        }
        FddField::SrcIp => {
            let width = if is_v6 { 128 } else { 32 };
            encode_u128_dyadic_range_bdd(arena, VAR_SRC_IP_BASE, width, lo, hi)
        }
        FddField::IpProtocol => {
            encode_u128_dyadic_range_bdd(arena, VAR_IP_PROTOCOL_BASE, 8, lo, hi)
        }
        FddField::DstPort => encode_u128_dyadic_range_bdd(arena, VAR_DST_PORT_BASE, 16, lo, hi),
        FddField::SrcPort => encode_u128_dyadic_range_bdd(arena, VAR_SRC_PORT_BASE, 16, lo, hi),
        FddField::IcmpTypeCode => {
            // VAR_ICMP_TYPE_BASE (297..=304) followed immediately by VAR_ICMP_CODE_BASE (305..=312) = 16 contiguous MSB-first bits.
            encode_u128_dyadic_range_bdd(arena, VAR_ICMP_TYPE_BASE, 16, lo, hi)
        }
        FddField::TcpFlags => encode_u128_dyadic_range_bdd(arena, VAR_TCP_FLAGS_BASE, 8, lo, hi),
        FddField::Dscp => encode_u128_dyadic_range_bdd(arena, VAR_DSCP_BASE, 6, lo, hi),
        FddField::Ttl => encode_u128_dyadic_range_bdd(arena, VAR_TTL_BASE, 8, lo, hi),
        FddField::Tracked => encode_u128_dyadic_range_bdd(arena, VAR_TRACKED, 1, lo, hi),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bdd::BddArena;
    use crate::header_space::PacketMeta;
    use hier_config_ir::TtlMatch;
    use proptest::prelude::*;

    fn test_flow_v4(src: u32, dst: u32, proto: u8, sp: u16, dp: u16, flags: u8) -> Flow {
        Flow {
            src_ip: IpAddr::V4(Ipv4Addr::from_bits(src)),
            dst_ip: IpAddr::V4(Ipv4Addr::from_bits(dst)),
            ip_protocol: proto,
            src_port: sp,
            dst_port: dp,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(flags),
        }
    }

    #[test]
    fn packed_complement_edge_sizes_and_o1_not() {
        assert_eq!(size_of::<FddNode>(), 12);
        assert_eq!(size_of::<IntervalEdge32>(), 12);
        assert_eq!(size_of::<IntervalEdge128>(), 36);
        assert_eq!(align_of::<IntervalEdge128>(), 4);

        let mut arena = FddArena::new();
        let a = arena.encode_interval(FddField::DstPort, 80, 443);
        let nodes_before = arena.node_count();
        let na = arena.not(a);
        assert_eq!(
            arena.node_count(),
            nodes_before,
            "not() must be O(1) zero-alloc"
        );
        assert_eq!(arena.not(na), a);
        assert_eq!(na, a.negate());
        assert_eq!(arena.and(a, na), FddId::FALSE);
        assert_eq!(arena.or(a, na), FddId::TRUE);
    }

    #[test]
    fn dscp_ttl_tracked_acl_encoding_and_witness_meta() {
        let mut arena = FddArena::new();
        let mut line = AclLine::new(AclAction::Permit);
        line.protocol = IpProtocol::Tcp;
        line.dst_ports = vec![IrPortRange::single(443)];
        line.dscps = vec![46, 26];
        line.ttl = TtlMatch::range(250, 255);
        line.tracked = true;

        let id = arena.encode_ipv4_acl_line(&line);
        let (flow, meta) = arena.sat_flow_with_meta(id).expect("witness");
        assert!(arena.eval_with_meta(id, flow, meta));
        assert!(!arena.eval_with_meta(arena.not(id), flow, meta));
        assert!(meta.dscp == 46 || meta.dscp == 26);
        assert!((250..=255).contains(&meta.effective_ttl()));
        assert!(meta.tracked);

        // BDD parity including complement edge.
        let mut bdd = BddArena::new();
        let b_pos = arena.to_bdd(id, &mut bdd).expect("to_bdd pos");
        let b_neg = arena.to_bdd(arena.not(id), &mut bdd).expect("to_bdd neg");
        assert_eq!(b_neg, b_pos.negate());
    }

    #[test]
    fn mk_from_positive_intervals_edge32_and_edge128_boundaries() {
        let mut arena = FddArena::new();
        // Edge32 path on Dscp (0..=63)
        let dscp = arena.mk_from_positive_intervals(FddField::Dscp, &[(0, 0), (10, 12), (63, 63)]);
        let f = test_flow_v4(0x0A00_0001, 0x0A00_0002, 6, 1234, 443, 0);
        for d in 0u8..=63 {
            let meta = PacketMeta {
                dscp: d,
                ttl: Some(64),
                tracked: false,
                ..PacketMeta::default()
            };
            let expected = d == 0 || (10..=12).contains(&d) || d == 63;
            assert_eq!(arena.eval_with_meta(dscp, f, meta), expected, "dscp={d}");
        }

        // Edge128 path across u32::MAX boundary and u128::MAX
        let wide = arena.mk_from_positive_intervals(
            FddField::DstIp,
            &[
                (u128::from(u32::MAX), u128::from(u32::MAX) + 10),
                (u128::MAX - 1, u128::MAX),
            ],
        );
        let v6_in = Flow {
            src_ip: IpAddr::V6(Ipv6Addr::from_bits(1)),
            dst_ip: IpAddr::V6(Ipv6Addr::from_bits(u128::from(u32::MAX) + 5)),
            ip_protocol: 6,
            src_port: 1,
            dst_port: 1,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(0),
        };
        let v6_max = Flow {
            dst_ip: IpAddr::V6(Ipv6Addr::from_bits(u128::MAX)),
            ..v6_in
        };
        let v6_out = Flow {
            dst_ip: IpAddr::V6(Ipv6Addr::from_bits(u128::from(u32::MAX) + 11)),
            ..v6_in
        };
        assert!(arena.eval(wide, v6_in));
        assert!(arena.eval(wide, v6_max));
        assert!(!arena.eval(wide, v6_out));
        assert!(!arena.eval(arena.not(wide), v6_max));
    }

    #[test]
    fn fdd_limit_error_and_collect_garbage() {
        let mut limited = FddArena::with_max_nodes(3);
        let a = limited
            .try_encode_interval(FddField::DstPort, 10, 20)
            .expect("ok");
        let b = limited
            .try_encode_interval(FddField::SrcPort, 30, 40)
            .expect("ok");
        let c = limited
            .try_encode_interval(FddField::Dscp, 10, 20)
            .expect("ok");
        let err = limited.try_and(a, b).and_then(|ab| limited.try_and(ab, c));
        assert!(matches!(err, Err(FddLimitError { limit: 3, .. })));

        // GC reclaims unreachable nodes and compacts edge pools while keeping roots valid.
        let mut gc_arena = FddArena::new();
        let keep = gc_arena.encode_interval(FddField::DstPort, 443, 443);
        let keep_v6 = gc_arena.encode_ipv6_prefix(
            FddField::DstIp,
            IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32).expect("v6"),
        );
        let keep_combo = gc_arena.and(keep_v6, keep);
        for p in 1000u128..1050 {
            let tmp1 = gc_arena.encode_interval(FddField::DstPort, p, p);
            let tmp2 = gc_arena.encode_interval(FddField::SrcPort, p, p);
            let _dead = gc_arena.and(tmp1, tmp2);
        }
        let before = gc_arena.node_count();
        let freed = gc_arena.collect_garbage(&[keep_combo]);
        assert!(freed >= 50, "expected >= 50 freed nodes, got {freed}");
        assert_eq!(gc_arena.node_count(), before - freed);

        let f_ok = Flow {
            src_ip: IpAddr::V6(Ipv6Addr::from_bits(1)),
            dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1)),
            ip_protocol: 6,
            src_port: 12345,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(0),
        };
        let f_no = Flow {
            dst_port: 80,
            ..f_ok
        };
        assert!(gc_arena.eval(keep_combo, f_ok));
        assert!(!gc_arena.eval(keep_combo, f_no));
    }

    proptest! {
        #[test]
        fn proptest_fdd_boolean_algebra_bdd_and_eval_laws(
            dp1_lo in 0u16..=65000,
            dp1_span in 0u16..=500,
            dp2_lo in 0u16..=65000,
            dp2_span in 0u16..=500,
            dscp1 in 0u8..=63,
            dscp2 in 0u8..=63,
            ttl1_lo in 0u8..=250,
            ttl1_span in 0u8..=5,
            tracked1 in any::<bool>(),
            probe_dp in any::<u16>(),
            probe_dscp in 0u8..=63,
            probe_ttl in any::<u8>(),
            probe_tracked in any::<bool>(),
        ) {
            let mut fdd = FddArena::new();
            let a_dp = fdd.encode_interval(FddField::DstPort, u128::from(dp1_lo), u128::from(dp1_lo + dp1_span));
            let a_dscp = fdd.encode_interval(FddField::Dscp, u128::from(dscp1), u128::from(dscp1));
            let a_ttl = fdd.encode_interval(FddField::Ttl, u128::from(ttl1_lo), u128::from(ttl1_lo + ttl1_span));
            let a_dt = fdd.and(a_dscp, a_ttl);
            let a = fdd.and(a_dp, a_dt);

            let b_dp = fdd.encode_interval(FddField::DstPort, u128::from(dp2_lo), u128::from(dp2_lo + dp2_span));
            let b_dscp = fdd.encode_interval(FddField::Dscp, u128::from(dscp2), u128::from(dscp2));
            let b_trk = fdd.encode_interval(FddField::Tracked, u128::from(tracked1), u128::from(tracked1));
            let b_dt = fdd.and(b_dscp, b_trk);
            let b = fdd.or(b_dp, b_dt);

            // Double negation & De Morgan & diff
            prop_assert_eq!(fdd.not(fdd.not(a)), a);
            let a_and_b = fdd.and(a, b);
            let na_or_nb = fdd.or(fdd.not(a), fdd.not(b));
            prop_assert_eq!(fdd.not(a_and_b), na_or_nb);
            let a_or_b = fdd.or(a, b);
            let na_and_nb = fdd.and(fdd.not(a), fdd.not(b));
            prop_assert_eq!(fdd.not(a_or_b), na_and_nb);
            prop_assert_eq!(fdd.diff(a, b), fdd.and(a, fdd.not(b)));

            // exists_field soundness
            let ex_dscp = fdd.exists_field(a, FddField::Dscp);
            prop_assert_eq!(fdd.and(a, ex_dscp), a);

            // eval_with_meta complement law
            let flow = test_flow_v4(0x0A00_0001, 0x0A00_0002, 6, 40000, probe_dp, 0);
            let meta = PacketMeta {
                dscp: probe_dscp,
                ttl: Some(probe_ttl),
                tracked: probe_tracked,
                ..PacketMeta::default()
            };
            let combo = fdd.or(a, b);
            prop_assert_eq!(
                fdd.eval_with_meta(fdd.not(combo), flow, meta),
                !fdd.eval_with_meta(combo, flow, meta)
            );

            // to_bdd complement law
            let mut bdd = BddArena::new();
            let b_combo = fdd.to_bdd(combo, &mut bdd).expect("to_bdd");
            let b_not_combo = fdd.to_bdd(fdd.not(combo), &mut bdd).expect("to_bdd !");
            prop_assert_eq!(b_not_combo, b_combo.negate());
        }
    }
}
