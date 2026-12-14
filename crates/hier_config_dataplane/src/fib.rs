//! Longest-Prefix-Match (LPM) trie Forwarding Information Base (FIB) per `(Device, VRF)`.
//!
//! Compiles each [`VrfRib`] together with the device's local interface addresses into
//! immutable IPv4 and IPv6 binary prefix tries mapping destination prefixes to
//! deterministic ECMP sets of [`FibAction`].
//!
//! Non-local routes are encoded using device-relative `(IfaceOrdinal, NeighborSlot)` slots
//! inside a content-addressed [`RelativeVrfFib`] (`SharedFibTrie = Arc<RelativeVrfFib>`),
//! allowing structurally identical leaf/branch routers with distinct `/30` uplink IPs and
//! local `/32` loopbacks to share a single `Arc<RelativeVrfFib>` trie while resolving
//! concrete next-hop IPs through a tiny per-device [`FibDeviceBinding`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, SwitchportMode,
};
use hier_config_topology::HostEndpoint;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{HeaderSpace, VAR_IP_VERSION};
use crate::rib::{ResolvedNextHop, RibNextHop, VrfRib};
use crate::route_arena::{IfaceOrdinal, NeighborSlot, VrfId};

/// Forwarding action produced by an LPM FIB lookup.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FibAction {
    /// Forward packet out `egress_iface` and resolve `arp_ip` (or `dst_ip` when `None`).
    Forward {
        /// Canonical egress interface name.
        egress_iface: String,
        /// Next-hop IP address to ARP/ND for, if explicitly known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        arp_ip: Option<IpAddr>,
    },
    /// Deliver packet onto a directly connected subnet on `iface`.
    DeliverToSubnet {
        /// Canonical egress interface name.
        iface: String,
    },
    /// Accept packet locally (destination IP belongs to this device in this VRF).
    Accept,
    /// Drop packet due to a `Null0` / discard route.
    DropNullRoute,
    /// Continue forwarding lookup in another VRF (VRF route leaking).
    NextVrf(String),
}

/// Device-relative forwarding action stored inside a shared [`RelativeVrfFib`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelativeFibAction {
    /// Forward out device-local interface ordinal to device-local neighbor slot.
    Forward {
        /// Device-local egress interface ordinal.
        iface: IfaceOrdinal,
        /// Device-local neighbor slot (`NeighborSlot::NONE` when `arp_ip` is `None`).
        neighbor: NeighborSlot,
    },
    /// Deliver to directly connected subnet on device-local interface ordinal.
    DeliverToSubnet {
        /// Device-local egress interface ordinal.
        iface: IfaceOrdinal,
    },
    /// Accept packet locally.
    Accept,
    /// Drop packet due to a `Null0` / discard route.
    DropNullRoute,
    /// Continue forwarding lookup in another VRF identified by device-local ordinal.
    NextVrf {
        /// Device-local target VRF ordinal.
        vrf: VrfId,
    },
}

/// Compact per-device binding table resolving device-relative slots in a shared
/// [`RelativeVrfFib`] to concrete interface names, neighbor IPs, VRFs, and local IPs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FibDeviceBinding {
    /// Concrete interface names indexed by [`IfaceOrdinal`].
    pub ifaces: Vec<String>,
    /// Concrete next-hop neighbor IPs indexed by [`NeighborSlot`].
    pub neighbors: Vec<Option<IpAddr>>,
    /// Concrete target VRF names indexed by [`VrfId`].
    pub next_vrfs: Vec<String>,
    /// Sorted locally owned IPv4 `/32` addresses (`FibAction::Accept`).
    pub local_v4: Vec<Ipv4Addr>,
    /// Sorted locally owned IPv6 `/128` addresses (`FibAction::Accept`).
    pub local_v6: Vec<Ipv6Addr>,
}

impl FibDeviceBinding {
    /// Resolves a [`RelativeFibAction`] into a concrete [`FibAction`].
    #[must_use]
    pub fn resolve_action(&self, action: RelativeFibAction) -> FibAction {
        match action {
            RelativeFibAction::Forward { iface, neighbor } => {
                let egress_iface = self
                    .ifaces
                    .get(usize::from(iface.0))
                    .cloned()
                    .unwrap_or_default();
                let arp_ip = if neighbor.is_none() {
                    None
                } else {
                    self.neighbors
                        .get(usize::from(neighbor.0))
                        .copied()
                        .flatten()
                };
                FibAction::Forward {
                    egress_iface,
                    arp_ip,
                }
            }
            RelativeFibAction::DeliverToSubnet { iface } => FibAction::DeliverToSubnet {
                iface: self
                    .ifaces
                    .get(usize::from(iface.0))
                    .cloned()
                    .unwrap_or_default(),
            },
            RelativeFibAction::Accept => FibAction::Accept,
            RelativeFibAction::DropNullRoute => FibAction::DropNullRoute,
            RelativeFibAction::NextVrf { vrf } => FibAction::NextVrf(
                self.next_vrfs
                    .get(usize::from(vrf.0))
                    .cloned()
                    .unwrap_or_default(),
            ),
        }
    }
}

/// Reference-counted shared relative FIB trie (`Arc<RelativeVrfFib>`).
pub type SharedFibTrie = Arc<RelativeVrfFib>;

/// Shared, content-addressed relative FIB structure storing non-local IPv4/IPv6 LPM tries
/// parameterized by device-local `(IfaceOrdinal, NeighborSlot)` slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelativeVrfFib {
    action_sets: Vec<Vec<RelativeFibAction>>,
    v4: PrefixTrie,
    v6: PrefixTrie,
    structure_hash: u128,
}

impl RelativeVrfFib {
    /// Returns the deterministic 128-bit structural hash of this relative FIB.
    #[must_use]
    pub const fn structure_hash(&self) -> u128 {
        self.structure_hash
    }

    /// Returns the number of IPv4 prefixes in the shared trie.
    #[must_use]
    pub const fn v4_entry_count(&self) -> usize {
        self.v4.len
    }

    /// Returns the number of IPv6 prefixes in the shared trie.
    #[must_use]
    pub const fn v6_entry_count(&self) -> usize {
        self.v6.len
    }

    /// Collects all IPv4 `(Ipv4Prefix, action_set_id)` entries via iterative DFS over the trie.
    #[must_use]
    pub fn collect_v4_entries(&self) -> Vec<(Ipv4Prefix, u32)> {
        self.v4.collect_v4_entries()
    }

    /// Collects all IPv6 `(Ipv6Prefix, action_set_id)` entries via iterative DFS over the trie.
    #[must_use]
    pub fn collect_v6_entries(&self) -> Vec<(Ipv6Prefix, u32)> {
        self.v6.collect_v6_entries()
    }

    /// Returns the relative action sets indexed by trie node values.
    #[must_use]
    pub fn relative_action_sets(&self) -> &[Vec<RelativeFibAction>] {
        &self.action_sets
    }
}

/// Content-addressing cache deduplicating structurally identical [`RelativeVrfFib`] tries
/// by their deterministic 128-bit hash (with full structural equality verification).
#[derive(Debug, Default)]
pub struct SharedFibCache {
    buckets: FxHashMap<u128, Vec<SharedFibTrie>>,
}

impl SharedFibCache {
    /// Creates an empty [`SharedFibCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Interns `relative`, returning an existing [`SharedFibTrie`] if an identical structure
    /// is already cached, or wrapping `relative` in a new [`Arc`].
    pub fn intern(&mut self, relative: RelativeVrfFib) -> SharedFibTrie {
        let hash = relative.structure_hash;
        let bucket = self.buckets.entry(hash).or_default();
        for existing in bucket.iter() {
            if existing.as_ref() == &relative {
                return Arc::clone(existing);
            }
        }
        let arc = Arc::new(relative);
        bucket.push(Arc::clone(&arc));
        arc
    }

    /// Interns an existing [`SharedFibTrie`], replacing it with the canonical cached [`Arc`]
    /// if an equal structure was already registered.
    pub fn intern_arc(&mut self, relative: SharedFibTrie) -> SharedFibTrie {
        let hash = relative.structure_hash;
        let bucket = self.buckets.entry(hash).or_default();
        for existing in bucket.iter() {
            if existing.as_ref() == relative.as_ref() {
                return Arc::clone(existing);
            }
        }
        bucket.push(Arc::clone(&relative));
        relative
    }

    /// Returns the number of unique [`RelativeVrfFib`] tries stored in this cache.
    #[must_use]
    pub fn unique_count(&self) -> usize {
        self.buckets.values().map(Vec::len).sum()
    }
}

const ACCEPT_ACTIONS: [FibAction; 1] = [FibAction::Accept];

/// Arena-backed binary prefix trie supporting Longest-Prefix Match (LPM) lookups.
/// Stores compact `u32` action-set indices (`NO_VALUE` when a node has no entry).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrefixTrie {
    nodes: Vec<TrieNode>,
    len: usize,
}

const NO_CHILD: u32 = u32::MAX;
const NO_VALUE: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrieNode {
    children: [u32; 2],
    value: u32,
}

const _: () = assert!(size_of::<TrieNode>() == 12);

impl TrieNode {
    const fn empty() -> Self {
        Self {
            children: [NO_CHILD, NO_CHILD],
            value: NO_VALUE,
        }
    }
}

impl PrefixTrie {
    fn new() -> Self {
        Self {
            nodes: vec![TrieNode::empty()],
            len: 0,
        }
    }

    fn with_capacity(cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(cap.max(1));
        nodes.push(TrieNode::empty());
        Self { nodes, len: 0 }
    }

    fn insert_v4(&mut self, bits: u32, prefix_len: u8, value: u32) {
        let len = prefix_len.min(32);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let shift = u32::from(31 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                let next_idx = self.nodes.len();
                self.nodes.push(TrieNode::empty());
                self.nodes[idx].children[bit] =
                    u32::try_from(next_idx).unwrap_or_else(|_| unreachable!());
                idx = next_idx;
            } else {
                idx = next as usize;
            }
        }
        if self.nodes[idx].value == NO_VALUE {
            self.len += 1;
        }
        self.nodes[idx].value = value;
    }

    fn insert_v6(&mut self, bits: u128, prefix_len: u8, value: u32) {
        let len = prefix_len.min(128);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let shift = u32::from(127 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                let next_idx = self.nodes.len();
                self.nodes.push(TrieNode::empty());
                self.nodes[idx].children[bit] =
                    u32::try_from(next_idx).unwrap_or_else(|_| unreachable!());
                idx = next_idx;
            } else {
                idx = next as usize;
            }
        }
        if self.nodes[idx].value == NO_VALUE {
            self.len += 1;
        }
        self.nodes[idx].value = value;
    }

    /// Visits every `(Ipv4Prefix, value)` stored in this trie via iterative pre-order DFS
    /// (ascending bit-path order, zero recursion).
    fn for_each_v4(&self, mut f: impl FnMut(Ipv4Prefix, u32)) {
        if self.len == 0 {
            return;
        }
        let mut stack: Vec<(usize, u32, u8)> = Vec::with_capacity(33);
        stack.push((0, 0, 0));
        while let Some((idx, bits, depth)) = stack.pop() {
            let node = &self.nodes[idx];
            if node.value != NO_VALUE {
                let prefix = Ipv4Prefix::new(Ipv4Addr::from_bits(bits), depth)
                    .unwrap_or_else(|_| unreachable!());
                f(prefix, node.value);
            }
            if depth < 32 {
                let shift = u32::from(31 - depth);
                let c1 = node.children[1];
                if c1 != NO_CHILD {
                    stack.push((c1 as usize, bits | (1u32 << shift), depth + 1));
                }
                let c0 = node.children[0];
                if c0 != NO_CHILD {
                    stack.push((c0 as usize, bits, depth + 1));
                }
            }
        }
    }

    /// Visits every `(Ipv6Prefix, value)` stored in this trie via iterative pre-order DFS
    /// (ascending bit-path order, zero recursion).
    fn for_each_v6(&self, mut f: impl FnMut(Ipv6Prefix, u32)) {
        if self.len == 0 {
            return;
        }
        let mut stack: Vec<(usize, u128, u8)> = Vec::with_capacity(129);
        stack.push((0, 0, 0));
        while let Some((idx, bits, depth)) = stack.pop() {
            let node = &self.nodes[idx];
            if node.value != NO_VALUE {
                let prefix = Ipv6Prefix::new(Ipv6Addr::from_bits(bits), depth)
                    .unwrap_or_else(|_| unreachable!());
                f(prefix, node.value);
            }
            if depth < 128 {
                let shift = u32::from(127 - depth);
                let c1 = node.children[1];
                if c1 != NO_CHILD {
                    stack.push((c1 as usize, bits | (1u128 << shift), depth + 1));
                }
                let c0 = node.children[0];
                if c0 != NO_CHILD {
                    stack.push((c0 as usize, bits, depth + 1));
                }
            }
        }
    }

    fn collect_v4_entries(&self) -> Vec<(Ipv4Prefix, u32)> {
        let mut out = Vec::with_capacity(self.len);
        self.for_each_v4(|prefix, id| out.push((prefix, id)));
        out
    }

    fn collect_v6_entries(&self) -> Vec<(Ipv6Prefix, u32)> {
        let mut out = Vec::with_capacity(self.len);
        self.for_each_v6(|prefix, id| out.push((prefix, id)));
        out
    }

    fn lookup_v4_with_len(&self, bits: u32) -> (i16, u32) {
        let mut idx = 0usize;
        let root_val = self.nodes[0].value;
        let mut best_val = root_val;
        let mut best_len: i16 = if root_val == NO_VALUE { -1 } else { 0 };
        for bit_pos in 0..32u8 {
            let shift = u32::from(31 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                break;
            }
            idx = next as usize;
            let val = self.nodes[idx].value;
            if val != NO_VALUE {
                best_val = val;
                best_len = i16::from(bit_pos) + 1;
            }
        }
        (best_len, best_val)
    }

    fn lookup_v6_with_len(&self, bits: u128) -> (i16, u32) {
        let mut idx = 0usize;
        let root_val = self.nodes[0].value;
        let mut best_val = root_val;
        let mut best_len: i16 = if root_val == NO_VALUE { -1 } else { 0 };
        for bit_pos in 0..128u8 {
            let shift = u32::from(127 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                break;
            }
            idx = next as usize;
            let val = self.nodes[idx].value;
            if val != NO_VALUE {
                best_val = val;
                best_len = i16::from(bit_pos) + 1;
            }
        }
        (best_len, best_val)
    }
}

/// Immutable per-VRF Forwarding Information Base backed by a shareable
/// [`RelativeVrfFib`] (`Arc<RelativeVrfFib>`) plus a compact per-device [`FibDeviceBinding`]
/// and local connected-subnet overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfFib {
    vrf: String,
    relative: SharedFibTrie,
    binding: FibDeviceBinding,
    resolved_action_sets: Vec<Vec<FibAction>>,
    local_action_sets: Vec<Vec<FibAction>>,
    local_connected_v4: Vec<(Ipv4Prefix, u32)>,
    local_connected_v6: Vec<(Ipv6Prefix, u32)>,
}

fn is_overridden_by_local(prefix: IpPrefix, local_ips: &BTreeSet<IpAddr>) -> bool {
    match prefix {
        IpPrefix::V4(v4) if v4.prefix_len() == 32 => local_ips.contains(&IpAddr::V4(v4.addr())),
        IpPrefix::V6(v6) if v6.prefix_len() == 128 => local_ips.contains(&IpAddr::V6(v6.addr())),
        _ => false,
    }
}

fn intern_action_set<T: Eq + std::hash::Hash + Clone>(
    action_sets: &mut Vec<Vec<T>>,
    intern: &mut FxHashMap<Vec<T>, u32>,
    actions: Vec<T>,
) -> u32 {
    if let Some(&id) = intern.get(&actions) {
        return id;
    }
    let id = u32::try_from(action_sets.len()).unwrap_or_else(|_| unreachable!());
    intern.insert(actions.clone(), id);
    action_sets.push(actions);
    id
}

/// Deterministic 128-bit FNV-1a-based structural hash (two independent 64-bit lanes).
#[derive(Debug, Clone, Copy)]
struct Hasher128 {
    lo: u64,
    hi: u64,
}

impl Hasher128 {
    const fn new() -> Self {
        Self {
            lo: 0xcbf2_9ce4_8422_2325,
            hi: 0x8422_2325_cbf2_9ce4,
        }
    }

    const fn write_u64(&mut self, v: u64) {
        self.lo ^= v;
        self.lo = self.lo.wrapping_mul(0x0000_0100_0000_01b3);
        self.hi ^= v.rotate_left(31) ^ 0x9e37_79b9_7f4a_7c15;
        self.hi = self.hi.wrapping_mul(0x0000_0100_0000_01b3);
    }

    const fn write_u128(&mut self, v: u128) {
        let bytes = v.to_le_bytes();
        let lo = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let hi = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        self.write_u64(lo);
        self.write_u64(hi);
    }

    const fn finish(self) -> u128 {
        ((self.hi as u128) << 64) | (self.lo as u128)
    }
}

fn compute_relative_fib_hash(
    action_sets: &[Vec<RelativeFibAction>],
    v4: &PrefixTrie,
    v6: &PrefixTrie,
) -> u128 {
    let mut h = Hasher128::new();
    h.write_u64(action_sets.len() as u64);
    for set in action_sets {
        h.write_u64(set.len() as u64);
        for &act in set {
            match act {
                RelativeFibAction::Forward { iface, neighbor } => {
                    h.write_u64(1);
                    h.write_u64((u64::from(iface.0) << 16) | u64::from(neighbor.0));
                }
                RelativeFibAction::DeliverToSubnet { iface } => {
                    h.write_u64(2);
                    h.write_u64(u64::from(iface.0));
                }
                RelativeFibAction::Accept => h.write_u64(3),
                RelativeFibAction::DropNullRoute => h.write_u64(4),
                RelativeFibAction::NextVrf { vrf } => {
                    h.write_u64(5);
                    h.write_u64(u64::from(vrf.0));
                }
            }
        }
    }
    h.write_u64(0xA4_0000_0000_0000 | (v4.len as u64));
    v4.for_each_v4(|prefix, id| {
        h.write_u64((u64::from(prefix.network().to_bits()) << 32) | u64::from(prefix.prefix_len()));
        h.write_u64(u64::from(id));
    });
    h.write_u64(0xA6_0000_0000_0000 | (v6.len as u64));
    v6.for_each_v6(|prefix, id| {
        h.write_u128(prefix.network().to_bits());
        h.write_u64((u64::from(prefix.prefix_len()) << 32) | u64::from(id));
    });
    h.finish()
}

struct BindingBuilder {
    binding: FibDeviceBinding,
    iface_map: FxHashMap<String, IfaceOrdinal>,
    neighbor_map: FxHashMap<Option<IpAddr>, NeighborSlot>,
    vrf_map: FxHashMap<String, VrfId>,
}

impl BindingBuilder {
    fn new(local_ips: &BTreeSet<IpAddr>) -> Self {
        let mut local_v4 = Vec::new();
        let mut local_v6 = Vec::new();
        for &ip in local_ips {
            match ip {
                IpAddr::V4(v4) => local_v4.push(v4),
                IpAddr::V6(v6) => local_v6.push(v6),
            }
        }
        Self {
            binding: FibDeviceBinding {
                ifaces: Vec::new(),
                neighbors: Vec::new(),
                next_vrfs: Vec::new(),
                local_v4,
                local_v6,
            },
            iface_map: FxHashMap::default(),
            neighbor_map: FxHashMap::default(),
            vrf_map: FxHashMap::default(),
        }
    }

    fn intern_iface(&mut self, name: &str) -> IfaceOrdinal {
        if let Some(&ord) = self.iface_map.get(name) {
            return ord;
        }
        let ord = IfaceOrdinal(
            u16::try_from(self.binding.ifaces.len()).unwrap_or_else(|_| unreachable!()),
        );
        self.binding.ifaces.push(name.to_string());
        self.iface_map.insert(name.to_string(), ord);
        ord
    }

    fn intern_neighbor(&mut self, arp_ip: Option<IpAddr>) -> NeighborSlot {
        let Some(ip) = arp_ip else {
            return NeighborSlot::NONE;
        };
        if let Some(&slot) = self.neighbor_map.get(&Some(ip)) {
            return slot;
        }
        let slot = NeighborSlot(
            u16::try_from(self.binding.neighbors.len()).unwrap_or_else(|_| unreachable!()),
        );
        self.binding.neighbors.push(Some(ip));
        self.neighbor_map.insert(Some(ip), slot);
        slot
    }

    fn intern_vrf(&mut self, vrf: &str) -> VrfId {
        if let Some(&id) = self.vrf_map.get(vrf) {
            return id;
        }
        let id =
            VrfId(u16::try_from(self.binding.next_vrfs.len()).unwrap_or_else(|_| unreachable!()));
        self.binding.next_vrfs.push(vrf.to_string());
        self.vrf_map.insert(vrf.to_string(), id);
        id
    }

    fn relativize(&mut self, actions: &[FibAction]) -> Vec<RelativeFibAction> {
        let mut out: Vec<RelativeFibAction> = actions
            .iter()
            .map(|act| match act {
                FibAction::Forward {
                    egress_iface,
                    arp_ip,
                } => RelativeFibAction::Forward {
                    iface: self.intern_iface(egress_iface),
                    neighbor: self.intern_neighbor(*arp_ip),
                },
                FibAction::DeliverToSubnet { iface } => RelativeFibAction::DeliverToSubnet {
                    iface: self.intern_iface(iface),
                },
                FibAction::Accept => RelativeFibAction::Accept,
                FibAction::DropNullRoute => RelativeFibAction::DropNullRoute,
                FibAction::NextVrf(vrf) => RelativeFibAction::NextVrf {
                    vrf: self.intern_vrf(vrf),
                },
            })
            .collect();
        if out.len() > 1 {
            out.sort_unstable();
            out.dedup();
        }
        out
    }
}

struct BuiltRelativeFib {
    relative: RelativeVrfFib,
    binding: FibDeviceBinding,
    local_action_sets: Vec<Vec<FibAction>>,
    local_connected_v4: Vec<(Ipv4Prefix, u32)>,
    local_connected_v6: Vec<(Ipv6Prefix, u32)>,
}

fn build_relative_fib_components(rib: &VrfRib, local_ips: &BTreeSet<IpAddr>) -> BuiltRelativeFib {
    let route_count = rib.len();
    let mut binding_builder = BindingBuilder::new(local_ips);

    let mut concrete_sets: Vec<Vec<FibAction>> = Vec::new();
    let mut concrete_intern: FxHashMap<Vec<FibAction>, u32> = FxHashMap::default();
    let mut direct_fwd_cache: FxHashMap<(&str, Option<IpAddr>), u32> = FxHashMap::default();
    let mut ip_cache: FxHashMap<IpAddr, Option<(IpPrefix, u32)>> = FxHashMap::default();
    let mut resolved_buf: Vec<ResolvedNextHop> = Vec::new();

    let mut rel_action_sets: Vec<Vec<RelativeFibAction>> = Vec::new();
    let mut rel_action_intern: FxHashMap<Vec<RelativeFibAction>, u32> = FxHashMap::default();
    let mut concrete_to_rel: FxHashMap<u32, u32> = FxHashMap::default();

    let mut v4_trie = PrefixTrie::with_capacity(route_count.saturating_mul(2));
    let mut v6_trie = PrefixTrie::new();

    let mut local_action_sets: Vec<Vec<FibAction>> = Vec::new();
    let mut local_action_intern: FxHashMap<Vec<FibAction>, u32> = FxHashMap::default();
    let mut local_connected_v4: Vec<(Ipv4Prefix, u32)> = Vec::new();
    let mut local_connected_v6: Vec<(Ipv6Prefix, u32)> = Vec::new();

    for (&prefix, routes) in rib.routes() {
        if is_overridden_by_local(prefix, local_ips) {
            continue;
        }
        let concrete_id = resolve_or_intern_prefix_actions(
            rib,
            prefix,
            routes,
            &mut concrete_sets,
            &mut concrete_intern,
            &mut direct_fwd_cache,
            &mut ip_cache,
            &mut resolved_buf,
        );
        if concrete_id == NO_VALUE {
            continue;
        }
        let actions = &concrete_sets[concrete_id as usize];
        if actions
            .iter()
            .all(|a| matches!(a, FibAction::DeliverToSubnet { .. }))
        {
            let local_id = intern_action_set(
                &mut local_action_sets,
                &mut local_action_intern,
                actions.clone(),
            );
            match prefix {
                IpPrefix::V4(v4) => local_connected_v4.push((v4.canonical(), local_id)),
                IpPrefix::V6(v6) => local_connected_v6.push((v6.canonical(), local_id)),
            }
        } else {
            let rel_id = *concrete_to_rel.entry(concrete_id).or_insert_with(|| {
                let rel_acts = binding_builder.relativize(actions);
                intern_action_set(&mut rel_action_sets, &mut rel_action_intern, rel_acts)
            });
            match prefix {
                IpPrefix::V4(v4) => {
                    let canon = v4.canonical();
                    v4_trie.insert_v4(canon.network().to_bits(), canon.prefix_len(), rel_id);
                }
                IpPrefix::V6(v6) => {
                    let canon = v6.canonical();
                    v6_trie.insert_v6(canon.network().to_bits(), canon.prefix_len(), rel_id);
                }
            }
        }
    }

    let structure_hash = compute_relative_fib_hash(&rel_action_sets, &v4_trie, &v6_trie);
    BuiltRelativeFib {
        relative: RelativeVrfFib {
            action_sets: rel_action_sets,
            v4: v4_trie,
            v6: v6_trie,
            structure_hash,
        },
        binding: binding_builder.binding,
        local_action_sets,
        local_connected_v4,
        local_connected_v6,
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_intern_prefix_actions<'a>(
    rib: &'a VrfRib,
    prefix: IpPrefix,
    routes: &'a [crate::rib::RibRoute],
    concrete_sets: &mut Vec<Vec<FibAction>>,
    concrete_intern: &mut FxHashMap<Vec<FibAction>, u32>,
    direct_fwd_cache: &mut FxHashMap<(&'a str, Option<IpAddr>), u32>,
    ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, u32)>>,
    resolved_buf: &mut Vec<ResolvedNextHop>,
) -> u32 {
    if routes.len() == 1
        && let Some(id) = try_resolve_single_route_action_id(
            rib,
            prefix,
            &routes[0],
            concrete_sets,
            concrete_intern,
            direct_fwd_cache,
            ip_cache,
        )
    {
        return id;
    }
    let mut action_vec = resolve_prefix_actions(
        rib,
        prefix,
        routes,
        concrete_sets,
        concrete_intern,
        ip_cache,
        resolved_buf,
    );
    if action_vec.is_empty() {
        return NO_VALUE;
    }
    if action_vec.len() > 1 {
        action_vec.sort();
        action_vec.dedup();
    }
    intern_action_set(concrete_sets, concrete_intern, action_vec)
}

fn resolve_relative_action_sets(
    relative: &RelativeVrfFib,
    binding: &FibDeviceBinding,
) -> Vec<Vec<FibAction>> {
    relative
        .action_sets
        .iter()
        .map(|set| {
            let mut acts: Vec<FibAction> = set
                .iter()
                .map(|&rel_act| binding.resolve_action(rel_act))
                .collect();
            if acts.len() > 1 {
                acts.sort();
                acts.dedup();
            }
            acts
        })
        .collect()
}

/// Fast-path resolution for a single-route prefix into an interned concrete action-set ID.
fn try_resolve_single_route_action_id<'a>(
    rib: &'a VrfRib,
    prefix: IpPrefix,
    route: &'a crate::rib::RibRoute,
    action_sets: &mut Vec<Vec<FibAction>>,
    action_intern: &mut FxHashMap<Vec<FibAction>, u32>,
    direct_fwd_cache: &mut FxHashMap<(&'a str, Option<IpAddr>), u32>,
    ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, u32)>>,
) -> Option<u32> {
    match &route.next_hop {
        RibNextHop::InterfaceAndIp { interface, address } => Some(
            *direct_fwd_cache
                .entry((interface.as_str(), Some(*address)))
                .or_insert_with(|| {
                    intern_action_set(
                        action_sets,
                        action_intern,
                        vec![FibAction::Forward {
                            egress_iface: interface.clone(),
                            arp_ip: Some(*address),
                        }],
                    )
                }),
        ),
        RibNextHop::Interface { interface } => Some(
            *direct_fwd_cache
                .entry((interface.as_str(), None))
                .or_insert_with(|| {
                    intern_action_set(
                        action_sets,
                        action_intern,
                        vec![FibAction::Forward {
                            egress_iface: interface.clone(),
                            arp_ip: None,
                        }],
                    )
                }),
        ),
        RibNextHop::Ip { address } => {
            let cached = *ip_cache.entry(*address).or_insert_with(|| {
                resolve_direct_ip_actions(rib, *address).map(|(matched, mut acts)| {
                    if acts.len() > 1 {
                        acts.sort();
                        acts.dedup();
                    }
                    let id = if acts.is_empty() {
                        NO_VALUE
                    } else {
                        intern_action_set(action_sets, action_intern, acts)
                    };
                    (matched, id)
                })
            });
            match cached {
                Some((matched, id)) if matched != prefix => Some(id),
                _ => None,
            }
        }
        _ => None,
    }
}

impl VrfFib {
    /// Creates an empty [`VrfFib`] for `vrf`.
    pub fn new(vrf: impl Into<String>) -> Self {
        let empty_v4 = PrefixTrie::new();
        let empty_v6 = PrefixTrie::new();
        let structure_hash = compute_relative_fib_hash(&[], &empty_v4, &empty_v6);
        let empty_rel = RelativeVrfFib {
            action_sets: Vec::new(),
            v4: empty_v4,
            v6: empty_v6,
            structure_hash,
        };
        Self {
            vrf: vrf.into(),
            relative: Arc::new(empty_rel),
            binding: FibDeviceBinding::default(),
            resolved_action_sets: Vec::new(),
            local_action_sets: Vec::new(),
            local_connected_v4: Vec::new(),
            local_connected_v6: Vec::new(),
        }
    }

    /// Returns the VRF name.
    pub fn vrf(&self) -> &str {
        &self.vrf
    }

    /// Returns the shared [`RelativeVrfFib`] backing this VRF FIB.
    #[must_use]
    pub const fn relative_fib(&self) -> &SharedFibTrie {
        &self.relative
    }

    /// Returns the per-device [`FibDeviceBinding`] for this VRF FIB.
    #[must_use]
    pub const fn device_binding(&self) -> &FibDeviceBinding {
        &self.binding
    }

    /// Replaces the internal [`SharedFibTrie`] handle with a deduplicated canonical [`Arc`]
    /// from `cache` without changing any lookup semantics.
    pub(crate) fn dedup_relative_with(&mut self, cache: &mut SharedFibCache) {
        self.relative = cache.intern_arc(Arc::clone(&self.relative));
    }

    /// Compiles a [`VrfFib`] from a [`VrfRib`] and the set of locally owned IP addresses
    /// in this VRF (which install `/32` or `/128` [`FibAction::Accept`] entries).
    pub fn from_rib(rib: &VrfRib, local_ips: &BTreeSet<IpAddr>) -> Self {
        Self::from_rib_inner(rib, local_ips, None)
    }

    /// Compiles a [`VrfFib`] while deduplicating its non-local [`RelativeVrfFib`] through `cache`.
    pub fn from_rib_shared(
        rib: &VrfRib,
        local_ips: &BTreeSet<IpAddr>,
        cache: &mut SharedFibCache,
    ) -> Self {
        Self::from_rib_inner(rib, local_ips, Some(cache))
    }

    fn from_rib_inner(
        rib: &VrfRib,
        local_ips: &BTreeSet<IpAddr>,
        cache: Option<&mut SharedFibCache>,
    ) -> Self {
        let built = build_relative_fib_components(rib, local_ips);
        let relative = match cache {
            Some(c) => c.intern(built.relative),
            None => Arc::new(built.relative),
        };
        let resolved_action_sets = resolve_relative_action_sets(&relative, &built.binding);
        Self {
            vrf: rib.vrf().to_string(),
            relative,
            binding: built.binding,
            resolved_action_sets,
            local_action_sets: built.local_action_sets,
            local_connected_v4: built.local_connected_v4,
            local_connected_v6: built.local_connected_v6,
        }
    }

    /// Looks up the longest-prefix-matching [`FibAction`] set for `dst_ip`.
    pub fn lookup(&self, dst_ip: IpAddr) -> Option<&[FibAction]> {
        match dst_ip {
            IpAddr::V4(v4) => {
                if self.binding.local_v4.binary_search(&v4).is_ok() {
                    return Some(&ACCEPT_ACTIONS);
                }
                let bits = v4.to_bits();
                let (shared_len, shared_id) = self.relative.v4.lookup_v4_with_len(bits);
                let mut local_best_len: i16 = -1;
                let mut local_best_id = NO_VALUE;
                for &(prefix, id) in &self.local_connected_v4 {
                    if prefix.contains(v4) {
                        let plen = i16::from(prefix.prefix_len());
                        if plen > local_best_len {
                            local_best_len = plen;
                            local_best_id = id;
                        }
                    }
                }
                if local_best_len >= shared_len && local_best_id != NO_VALUE {
                    Some(self.local_action_sets[local_best_id as usize].as_slice())
                } else if shared_id != NO_VALUE {
                    Some(self.resolved_action_sets[shared_id as usize].as_slice())
                } else {
                    None
                }
            }
            IpAddr::V6(v6) => {
                if self.binding.local_v6.binary_search(&v6).is_ok() {
                    return Some(&ACCEPT_ACTIONS);
                }
                let bits = v6.to_bits();
                let (shared_len, shared_id) = self.relative.v6.lookup_v6_with_len(bits);
                let mut local_best_len: i16 = -1;
                let mut local_best_id = NO_VALUE;
                for &(prefix, id) in &self.local_connected_v6 {
                    if prefix.contains(v6) {
                        let plen = i16::from(prefix.prefix_len());
                        if plen > local_best_len {
                            local_best_len = plen;
                            local_best_id = id;
                        }
                    }
                }
                if local_best_len >= shared_len && local_best_id != NO_VALUE {
                    Some(self.local_action_sets[local_best_id as usize].as_slice())
                } else if shared_id != NO_VALUE {
                    Some(self.resolved_action_sets[shared_id as usize].as_slice())
                } else {
                    None
                }
            }
        }
    }

    pub(crate) fn compile_ipv4_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        if self.local_connected_v4.is_empty() && self.binding.local_v4.is_empty() {
            return compile_trie_bdd_partition(
                &self.relative.v4,
                &self.resolved_action_sets,
                false,
                arena,
            );
        }
        let mut merged_trie = self.relative.v4.clone();
        let mut merged_sets = self.resolved_action_sets.clone();
        let local_offset = u32::try_from(merged_sets.len()).unwrap_or_else(|_| unreachable!());
        merged_sets.extend(self.local_action_sets.iter().cloned());
        for &(prefix, local_id) in &self.local_connected_v4 {
            merged_trie.insert_v4(
                prefix.network().to_bits(),
                prefix.prefix_len(),
                local_offset + local_id,
            );
        }
        if !self.binding.local_v4.is_empty() {
            let accept_id = u32::try_from(merged_sets.len()).unwrap_or_else(|_| unreachable!());
            merged_sets.push(vec![FibAction::Accept]);
            for &ip in &self.binding.local_v4 {
                merged_trie.insert_v4(ip.to_bits(), 32, accept_id);
            }
        }
        compile_trie_bdd_partition(&merged_trie, &merged_sets, false, arena)
    }

    pub(crate) fn compile_ipv6_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        if self.local_connected_v6.is_empty() && self.binding.local_v6.is_empty() {
            return compile_trie_bdd_partition(
                &self.relative.v6,
                &self.resolved_action_sets,
                true,
                arena,
            );
        }
        let mut merged_trie = self.relative.v6.clone();
        let mut merged_sets = self.resolved_action_sets.clone();
        let local_offset = u32::try_from(merged_sets.len()).unwrap_or_else(|_| unreachable!());
        merged_sets.extend(self.local_action_sets.iter().cloned());
        for &(prefix, local_id) in &self.local_connected_v6 {
            merged_trie.insert_v6(
                prefix.network().to_bits(),
                prefix.prefix_len(),
                local_offset + local_id,
            );
        }
        if !self.binding.local_v6.is_empty() {
            let accept_id = u32::try_from(merged_sets.len()).unwrap_or_else(|_| unreachable!());
            merged_sets.push(vec![FibAction::Accept]);
            for &ip in &self.binding.local_v6 {
                merged_trie.insert_v6(ip.to_bits(), 128, accept_id);
            }
        }
        compile_trie_bdd_partition(&merged_trie, &merged_sets, true, arena)
    }

    /// Returns all IPv4 FIB entries sorted from most-specific (`/32`) to least-specific (`/0`).
    pub fn ipv4_entries_most_specific_first(&self) -> Vec<(Ipv4Prefix, &[FibAction])> {
        let mut out: Vec<(Ipv4Prefix, &[FibAction])> = Vec::with_capacity(
            self.relative.v4_entry_count()
                + self.local_connected_v4.len()
                + self.binding.local_v4.len(),
        );
        self.relative.v4.for_each_v4(|prefix, id| {
            out.push((prefix, self.resolved_action_sets[id as usize].as_slice()));
        });
        for &(prefix, id) in &self.local_connected_v4 {
            out.push((prefix, self.local_action_sets[id as usize].as_slice()));
        }
        for &ip in &self.binding.local_v4 {
            let prefix = Ipv4Prefix::new(ip, 32).unwrap_or_else(|_| unreachable!());
            out.push((prefix, &ACCEPT_ACTIONS));
        }
        out.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        out
    }

    /// Returns all IPv6 FIB entries sorted from most-specific (`/128`) to least-specific (`/0`).
    pub fn ipv6_entries_most_specific_first(&self) -> Vec<(Ipv6Prefix, &[FibAction])> {
        let mut out: Vec<(Ipv6Prefix, &[FibAction])> = Vec::with_capacity(
            self.relative.v6_entry_count()
                + self.local_connected_v6.len()
                + self.binding.local_v6.len(),
        );
        self.relative.v6.for_each_v6(|prefix, id| {
            out.push((prefix, self.resolved_action_sets[id as usize].as_slice()));
        });
        for &(prefix, id) in &self.local_connected_v6 {
            out.push((prefix, self.local_action_sets[id as usize].as_slice()));
        }
        for &ip in &self.binding.local_v6 {
            let prefix = Ipv6Prefix::new(ip, 128).unwrap_or_else(|_| unreachable!());
            out.push((prefix, &ACCEPT_ACTIONS));
        }
        out.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        out
    }
}

/// Collects locally owned interface IP addresses per VRF for `config`.
pub(crate) fn collect_device_local_ips(
    config: &NeutralConfig,
) -> BTreeMap<String, BTreeSet<IpAddr>> {
    let mut local_ips_by_vrf: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for iface in config.interfaces.values() {
        if !iface.enabled || iface.bundle_id.is_some() {
            continue;
        }
        if matches!(
            iface.switchport_mode,
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        ) {
            continue;
        }
        let vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF).to_string();
        let ips = local_ips_by_vrf.entry(vrf).or_default();
        for &p in &iface.ipv4_addresses {
            ips.insert(IpAddr::V4(p.addr()));
        }
        for &p in &iface.ipv6_addresses {
            ips.insert(IpAddr::V6(p.addr()));
        }
    }
    local_ips_by_vrf
}

/// Collects locally owned IP addresses for a [`HostEndpoint`].
pub(crate) fn collect_host_local_ips(host: &HostEndpoint) -> BTreeSet<IpAddr> {
    let mut local_ips = BTreeSet::new();
    if host.enabled {
        for &p in &host.ipv4_addresses {
            local_ips.insert(IpAddr::V4(p.addr()));
        }
        for &p in &host.ipv6_addresses {
            local_ips.insert(IpAddr::V6(p.addr()));
        }
    }
    local_ips
}

/// Compiles per-VRF FIBs for a device from its [`NeutralConfig`] and computed [`VrfRib`]s.
pub fn compile_device_fibs(
    config: &NeutralConfig,
    ribs: &BTreeMap<String, VrfRib>,
) -> BTreeMap<String, VrfFib> {
    let local_ips_by_vrf = collect_device_local_ips(config);
    let empty = BTreeSet::new();
    let mut fibs = BTreeMap::new();
    for (vrf, rib) in ribs {
        let local_ips = local_ips_by_vrf.get(vrf).unwrap_or(&empty);
        fibs.insert(vrf.clone(), VrfFib::from_rib(rib, local_ips));
    }
    fibs
}

/// Compiles per-VRF FIBs for a device while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_device_fibs_shared(
    config: &NeutralConfig,
    ribs: &BTreeMap<String, VrfRib>,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    let local_ips_by_vrf = collect_device_local_ips(config);
    let empty = BTreeSet::new();
    let mut fibs = BTreeMap::new();
    for (vrf, rib) in ribs {
        let local_ips = local_ips_by_vrf.get(vrf).unwrap_or(&empty);
        fibs.insert(vrf.clone(), VrfFib::from_rib_shared(rib, local_ips, cache));
    }
    fibs
}

/// Compiles per-VRF FIBs for a [`HostEndpoint`].
pub fn compile_host_fibs(
    host: &HostEndpoint,
    ribs: &BTreeMap<String, VrfRib>,
) -> BTreeMap<String, VrfFib> {
    let local_ips = collect_host_local_ips(host);
    let mut fibs = BTreeMap::new();
    for (vrf, rib) in ribs {
        fibs.insert(vrf.clone(), VrfFib::from_rib(rib, &local_ips));
    }
    fibs
}

/// Compiles per-VRF FIBs for a [`HostEndpoint`] while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_host_fibs_shared(
    host: &HostEndpoint,
    ribs: &BTreeMap<String, VrfRib>,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    let local_ips = collect_host_local_ips(host);
    let mut fibs = BTreeMap::new();
    for (vrf, rib) in ribs {
        fibs.insert(vrf.clone(), VrfFib::from_rib_shared(rib, &local_ips, cache));
    }
    fibs
}

fn resolve_direct_ip_actions(rib: &VrfRib, address: IpAddr) -> Option<(IpPrefix, Vec<FibAction>)> {
    let (matched, rs) = rib.longest_prefix_match(address)?;
    if !rs
        .iter()
        .all(|r| !matches!(r.next_hop, RibNextHop::Ip { .. }))
    {
        return None;
    }
    let mut acts = Vec::with_capacity(rs.len());
    for r in rs {
        match &r.next_hop {
            RibNextHop::Connected { interface } | RibNextHop::Interface { interface } => {
                acts.push(FibAction::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(address),
                });
            }
            RibNextHop::InterfaceAndIp {
                interface,
                address: nh_ip,
            } => {
                acts.push(FibAction::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(*nh_ip),
                });
            }
            RibNextHop::Discard => acts.push(FibAction::DropNullRoute),
            RibNextHop::NextVrf { vrf } => acts.push(FibAction::NextVrf(vrf.clone())),
            RibNextHop::Ip { .. } => {}
        }
    }
    Some((matched, acts))
}

fn resolve_prefix_actions(
    rib: &VrfRib,
    prefix: IpPrefix,
    routes: &[crate::rib::RibRoute],
    action_sets: &mut Vec<Vec<FibAction>>,
    action_intern: &mut FxHashMap<Vec<FibAction>, u32>,
    ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, u32)>>,
    resolved_buf: &mut Vec<ResolvedNextHop>,
) -> Vec<FibAction> {
    let mut action_vec: Vec<FibAction> = Vec::with_capacity(routes.len());
    for route in routes {
        match &route.next_hop {
            RibNextHop::Connected { interface } => {
                action_vec.push(FibAction::DeliverToSubnet {
                    iface: interface.clone(),
                });
            }
            RibNextHop::Interface { interface } => {
                action_vec.push(FibAction::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: None,
                });
            }
            RibNextHop::InterfaceAndIp { interface, address } => {
                action_vec.push(FibAction::Forward {
                    egress_iface: interface.clone(),
                    arp_ip: Some(*address),
                });
            }
            RibNextHop::Discard => action_vec.push(FibAction::DropNullRoute),
            RibNextHop::NextVrf { vrf } => action_vec.push(FibAction::NextVrf(vrf.clone())),
            RibNextHop::Ip { address } => {
                let cached = *ip_cache.entry(*address).or_insert_with(|| {
                    resolve_direct_ip_actions(rib, *address).map(|(matched, mut acts)| {
                        if acts.len() > 1 {
                            acts.sort();
                            acts.dedup();
                        }
                        let id = if acts.is_empty() {
                            NO_VALUE
                        } else {
                            intern_action_set(action_sets, action_intern, acts)
                        };
                        (matched, id)
                    })
                });
                if let Some((matched, id)) = cached
                    && matched != prefix
                {
                    if id != NO_VALUE {
                        action_vec.extend(action_sets[id as usize].iter().cloned());
                    }
                } else {
                    resolved_buf.clear();
                    rib.resolve_route_into(route, resolved_buf);
                    for resolved in resolved_buf.drain(..) {
                        action_vec.push(resolved_to_fib_action(resolved));
                    }
                }
            }
        }
    }
    action_vec
}

fn resolved_to_fib_action(resolved: ResolvedNextHop) -> FibAction {
    match resolved {
        ResolvedNextHop::Forward {
            egress_iface,
            arp_ip,
        } => FibAction::Forward {
            egress_iface,
            arp_ip,
        },
        ResolvedNextHop::DeliverToSubnet { iface } => FibAction::DeliverToSubnet { iface },
        ResolvedNextHop::DropNullRoute => FibAction::DropNullRoute,
        ResolvedNextHop::NextVrf { vrf } => FibAction::NextVrf(vrf),
    }
}

fn compile_trie_bdd_partition(
    trie: &PrefixTrie,
    action_sets: &[Vec<FibAction>],
    is_v6: bool,
    arena: &mut BddArena,
) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
    let root_entries = eval_trie_bdd(arena, trie, 0, 0, None)?;
    let mut no_route = BddId::FALSE;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();

    for (opt_id, raw_bdd) in root_entries {
        let wrapped = arena.conj_var_above(VAR_IP_VERSION, is_v6, raw_bdd)?;
        if let Some(set_id) = opt_id {
            for action in &action_sets[set_id as usize] {
                let prev = by_action.get(action).copied().unwrap_or(BddId::FALSE);
                let combined = arena.or(prev, wrapped)?;
                by_action.insert(action.clone(), combined);
            }
        } else {
            no_route = wrapped;
        }
    }

    Ok((by_action.into_iter().collect(), no_route))
}

fn eval_trie_bdd(
    arena: &mut BddArena,
    trie: &PrefixTrie,
    idx: usize,
    bit_pos: u8,
    inherited: Option<u32>,
) -> Result<Vec<(Option<u32>, BddId)>, BddLimitError> {
    let raw_val = trie.nodes[idx].value;
    let effective = if raw_val == NO_VALUE {
        inherited
    } else {
        Some(raw_val)
    };
    let [c0, c1] = trie.nodes[idx].children;
    if c0 == NO_CHILD && c1 == NO_CHILD {
        return Ok(vec![(effective, BddId::TRUE)]);
    }

    let left = if c0 == NO_CHILD {
        vec![(effective, BddId::TRUE)]
    } else {
        eval_trie_bdd(arena, trie, c0 as usize, bit_pos + 1, effective)?
    };
    let right = if c1 == NO_CHILD {
        vec![(effective, BddId::TRUE)]
    } else {
        eval_trie_bdd(arena, trie, c1 as usize, bit_pos + 1, effective)?
    };

    let var = HeaderSpace::dst_ip_var(u16::from(bit_pos));
    let mut merged = Vec::with_capacity(left.len().max(right.len()));
    let mut i = 0usize;
    let mut j = 0usize;
    while i < left.len() && j < right.len() {
        let (kl, bl) = left[i];
        let (kr, br) = right[j];
        match kl.cmp(&kr) {
            std::cmp::Ordering::Less => {
                let bdd = arena.mk_above(var, bl, BddId::FALSE)?;
                if !bdd.is_false() {
                    merged.push((kl, bdd));
                }
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                let bdd = arena.mk_above(var, BddId::FALSE, br)?;
                if !bdd.is_false() {
                    merged.push((kr, bdd));
                }
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                let bdd = arena.mk_above(var, bl, br)?;
                if !bdd.is_false() {
                    merged.push((kl, bdd));
                }
                i += 1;
                j += 1;
            }
        }
    }
    while i < left.len() {
        let (kl, bl) = left[i];
        let bdd = arena.mk_above(var, bl, BddId::FALSE)?;
        if !bdd.is_false() {
            merged.push((kl, bdd));
        }
        i += 1;
    }
    while j < right.len() {
        let (kr, br) = right[j];
        let bdd = arena.mk_above(var, BddId::FALSE, br)?;
        if !bdd.is_false() {
            merged.push((kr, bdd));
        }
        j += 1;
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::{RibRoute, RouteProtocol};

    #[test]
    fn prefix_trie_dfs_matches_exact_v4_and_v6_entries() {
        let mut v4_trie = PrefixTrie::new();
        let mut expected_v4: BTreeMap<Ipv4Prefix, u32> = BTreeMap::new();
        let v4_inputs = [
            (Ipv4Addr::new(0, 0, 0, 0), 0u8, 1u32),
            (Ipv4Addr::new(10, 0, 0, 0), 8, 2),
            (Ipv4Addr::new(10, 1, 0, 0), 16, 3),
            (Ipv4Addr::new(10, 1, 2, 0), 24, 4),
            (Ipv4Addr::new(10, 1, 2, 4), 30, 5),
            (Ipv4Addr::new(192, 168, 1, 1), 32, 6),
            (Ipv4Addr::new(255, 255, 255, 255), 32, 7),
            // Overwrite existing prefix to ensure len does not double-count.
            (Ipv4Addr::new(10, 1, 2, 0), 24, 40),
        ];
        for (addr, plen, val) in v4_inputs {
            let pfx = Ipv4Prefix::new(addr, plen).expect("valid v4");
            v4_trie.insert_v4(pfx.network().to_bits(), pfx.prefix_len(), val);
            expected_v4.insert(pfx.canonical(), val);
        }
        assert_eq!(v4_trie.len, expected_v4.len());
        let mut collected_v4 = v4_trie.collect_v4_entries();
        collected_v4.sort();
        let expected_v4_vec: Vec<(Ipv4Prefix, u32)> = expected_v4.into_iter().collect();
        assert_eq!(collected_v4, expected_v4_vec);

        let mut v6_trie = PrefixTrie::new();
        let mut expected_v6: BTreeMap<Ipv6Prefix, u32> = BTreeMap::new();
        let v6_inputs = [
            ("::", 0u8, 10u32),
            ("2001:db8::", 32, 11),
            ("2001:db8:1::", 48, 12),
            ("2001:db8:1::1", 128, 13),
            ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128, 14),
            // Overwrite existing prefix.
            ("2001:db8:1::", 48, 120),
        ];
        for (addr_str, plen, val) in v6_inputs {
            let addr: Ipv6Addr = addr_str.parse().expect("valid v6");
            let pfx = Ipv6Prefix::new(addr, plen).expect("valid v6 prefix");
            v6_trie.insert_v6(pfx.network().to_bits(), pfx.prefix_len(), val);
            expected_v6.insert(pfx.canonical(), val);
        }
        assert_eq!(v6_trie.len, expected_v6.len());
        let mut collected_v6 = v6_trie.collect_v6_entries();
        collected_v6.sort();
        let expected_v6_vec: Vec<(Ipv6Prefix, u32)> = expected_v6.into_iter().collect();
        assert_eq!(collected_v6, expected_v6_vec);
    }

    #[test]
    fn vrf_fib_entries_most_specific_first_matches_trie_dfs() {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        let p_default = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).expect("v4"));
        let p_remote = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 16).expect("v4"));
        let p_conn = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 30).expect("v4"));
        let p_v6 = IpPrefix::V6(
            Ipv6Prefix::new("2001:db8:10::".parse().expect("v6"), 48).expect("v6 pfx"),
        );

        for (pfx, proto, nh) in [
            (
                p_default,
                RouteProtocol::Static,
                RibNextHop::InterfaceAndIp {
                    interface: "Ethernet0".to_string(),
                    address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                },
            ),
            (
                p_remote,
                RouteProtocol::Ospf,
                RibNextHop::InterfaceAndIp {
                    interface: "Ethernet0".to_string(),
                    address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                },
            ),
            (
                p_conn,
                RouteProtocol::Connected,
                RibNextHop::Connected {
                    interface: "Ethernet0".to_string(),
                },
            ),
            (p_v6, RouteProtocol::Static, RibNextHop::Discard),
        ] {
            routes.insert(
                pfx,
                vec![RibRoute {
                    prefix: pfx,
                    protocol: proto,
                    admin_distance: 1,
                    metric: 0,
                    next_hop: nh,
                    tag: None,
                }],
            );
        }

        let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        let local_ips = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            IpAddr::V6("2001:db8::1".parse().expect("v6")),
        ]);
        let fib = VrfFib::from_rib(&rib, &local_ips);

        assert_eq!(fib.relative_fib().v4_entry_count(), 2);
        assert_eq!(fib.relative_fib().v6_entry_count(), 1);
        assert_eq!(fib.relative_fib().collect_v4_entries().len(), 2);
        assert_eq!(fib.relative_fib().collect_v6_entries().len(), 1);

        let v4_entries = fib.ipv4_entries_most_specific_first();
        assert_eq!(v4_entries.len(), 4);
        assert_eq!(v4_entries[0].0.prefix_len(), 32);
        assert_eq!(v4_entries[0].1, &[FibAction::Accept]);
        assert_eq!(v4_entries[1].0.prefix_len(), 30);
        assert_eq!(v4_entries[2].0.prefix_len(), 16);
        assert_eq!(v4_entries[3].0.prefix_len(), 0);

        let v6_entries = fib.ipv6_entries_most_specific_first();
        assert_eq!(v6_entries.len(), 2);
        assert_eq!(v6_entries[0].0.prefix_len(), 128);
        assert_eq!(v6_entries[0].1, &[FibAction::Accept]);
        assert_eq!(v6_entries[1].0.prefix_len(), 48);
        assert_eq!(v6_entries[1].1, &[FibAction::DropNullRoute]);
    }
}
