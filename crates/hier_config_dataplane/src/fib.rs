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
use crate::rib::{MAX_RECURSION_DEPTH, ResolvedNextHop, RibNextHop, VrfRib};
use crate::route_arena::{
    CompactNextHop, IfaceOrdinal, NeighborSlot, NextHopGroupId, PackedRibEntry, PackedVrfRib,
    RouteArena, VrfId,
};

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

    /// Visits every IPv4 `(Ipv4Prefix, action_set_id)` entry via iterative DFS without allocating.
    pub fn for_each_v4_entry(&self, f: impl FnMut(Ipv4Prefix, u32)) {
        self.v4.for_each_v4(f);
    }

    /// Visits every IPv6 `(Ipv6Prefix, action_set_id)` entry via iterative DFS without allocating.
    pub fn for_each_v6_entry(&self, f: impl FnMut(Ipv6Prefix, u32)) {
        self.v6.for_each_v6(f);
    }

    /// Returns the relative action sets indexed by trie node values.
    #[must_use]
    pub fn relative_action_sets(&self) -> &[Vec<RelativeFibAction>] {
        &self.action_sets
    }
}

/// Precompiled [`RelativeVrfFib`] for a uniform-per-family `PackedVrfRib::shared_remote` slice.
#[derive(Debug, Clone)]
pub(crate) struct RemoteBaseFib {
    relative: SharedFibTrie,
    v4_nh_groups: Vec<NextHopGroupId>,
    v6_nh_groups: Vec<NextHopGroupId>,
    v4_rel_id: Option<u32>,
    v6_rel_id: Option<u32>,
}

/// Content-addressing cache deduplicating structurally identical [`RelativeVrfFib`] tries
/// by their deterministic 128-bit hash (with full structural equality verification).
#[derive(Debug, Default)]
pub struct SharedFibCache {
    buckets: FxHashMap<u128, Vec<SharedFibTrie>>,
    remote_bases: FxHashMap<usize, Option<RemoteBaseFib>>,
}

impl SharedFibCache {
    /// Creates an empty [`SharedFibCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Precompiles [`RemoteBaseFib`] entries for any uniform-action `shared_remote` slices
    /// present in `packed_ribs` so parallel FIB compilation workers can reuse the shared
    /// [`RelativeVrfFib`] trie without rebuilding or hashing it per device.
    pub(crate) fn precompile_remote_bases(
        &mut self,
        snapshot: &hier_config_topology::NetworkSnapshot,
        packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
        arena: &RouteArena,
    ) {
        let empty = BTreeSet::new();
        for (node, vrfs) in packed_ribs {
            let mut local_ips_by_vrf: Option<BTreeMap<String, BTreeSet<IpAddr>>> = None;
            for (vrf, packed) in vrfs {
                let remote = packed.shared_remote();
                if remote.len() < 64 {
                    continue;
                }
                let ptr = remote.as_ptr() as usize;
                if self.remote_bases.contains_key(&ptr) {
                    continue;
                }
                let by_vrf = local_ips_by_vrf.get_or_insert_with(|| {
                    snapshot
                        .device(node)
                        .map_or_else(BTreeMap::new, |d| collect_device_local_ips(&d.neutral))
                });
                let local_ips = by_vrf.get(vrf).unwrap_or(&empty);
                let built = build_remote_base_fib(packed, arena, local_ips).map(
                    |(rel, v4_nh_groups, v6_nh_groups, v4_rel_id, v6_rel_id)| {
                        let relative = self.intern(rel);
                        RemoteBaseFib {
                            relative,
                            v4_nh_groups,
                            v6_nh_groups,
                            v4_rel_id,
                            v6_rel_id,
                        }
                    },
                );
                self.remote_bases.insert(ptr, built);
            }
        }
    }

    /// Returns a cloned snapshot of precompiled `shared_remote` base tries for read-only
    /// sharing across parallel worker threads.
    pub(crate) const fn remote_bases_map(&self) -> &FxHashMap<usize, Option<RemoteBaseFib>> {
        &self.remote_bases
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
            if Arc::ptr_eq(existing, &relative) || existing.as_ref() == relative.as_ref() {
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

    /// Returns `true` if the exact prefix `(bits, prefix_len)` is stored in this trie
    /// with value `expected_val`.
    fn contains_exact_v4(&self, bits: u32, prefix_len: u8, expected_val: u32) -> bool {
        if self.len == 0 {
            return false;
        }
        let len = prefix_len.min(32);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let shift = u32::from(31 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                return false;
            }
            idx = next as usize;
        }
        self.nodes[idx].value == expected_val
    }

    /// Returns `true` if the exact prefix `(bits, prefix_len)` is stored in this trie
    /// with value `expected_val`.
    fn contains_exact_v6(&self, bits: u128, prefix_len: u8, expected_val: u32) -> bool {
        if self.len == 0 {
            return false;
        }
        let len = prefix_len.min(128);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let shift = u32::from(127 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                return false;
            }
            idx = next as usize;
        }
        self.nodes[idx].value == expected_val
    }

    /// Visits every `(Ipv4Prefix, value)` stored in this trie that is strictly more specific
    /// than `(q_net_bits, q_len)`, returning the deepest fallback `(len, value)` at `depth <= q_len`.
    /// Stops early and returns `Err(())` if `f` returns `false`.
    fn query_v4_constrained(
        &self,
        q_net_bits: u32,
        q_len: u8,
        mut f: impl FnMut(Ipv4Prefix, u32) -> bool,
    ) -> Result<(i16, u32), ()> {
        if self.len == 0 {
            return Ok((-1, NO_VALUE));
        }
        let mut idx = 0usize;
        let root_val = self.nodes[0].value;
        let mut best_val = root_val;
        let mut best_len: i16 = if root_val == NO_VALUE { -1 } else { 0 };
        let mut reached = true;
        for bit_pos in 0..q_len {
            let shift = u32::from(31 - bit_pos);
            let bit = usize::from(((q_net_bits >> shift) & 1) != 0);
            let next = self.nodes[idx].children[bit];
            if next == NO_CHILD {
                reached = false;
                break;
            }
            idx = next as usize;
            let val = self.nodes[idx].value;
            if val != NO_VALUE {
                best_val = val;
                best_len = i16::from(bit_pos) + 1;
            }
        }
        if reached && q_len < 32 {
            let mut stack: Vec<(usize, u32, u8)> = Vec::with_capacity(33);
            let shift = u32::from(31 - q_len);
            let node = &self.nodes[idx];
            if node.children[1] != NO_CHILD {
                stack.push((
                    node.children[1] as usize,
                    q_net_bits | (1u32 << shift),
                    q_len + 1,
                ));
            }
            if node.children[0] != NO_CHILD {
                stack.push((node.children[0] as usize, q_net_bits, q_len + 1));
            }
            while let Some((cur, bits, depth)) = stack.pop() {
                let n = &self.nodes[cur];
                if n.value != NO_VALUE {
                    let prefix = Ipv4Prefix::new(Ipv4Addr::from_bits(bits), depth)
                        .unwrap_or_else(|_| unreachable!());
                    if !f(prefix, n.value) {
                        return Err(());
                    }
                }
                if depth < 32 {
                    let s = u32::from(31 - depth);
                    if n.children[1] != NO_CHILD {
                        stack.push((n.children[1] as usize, bits | (1u32 << s), depth + 1));
                    }
                    if n.children[0] != NO_CHILD {
                        stack.push((n.children[0] as usize, bits, depth + 1));
                    }
                }
            }
        }
        Ok((best_len, best_val))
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

    fn lookup_v4_batch8(&self, ips: [u32; 8]) -> [(i16, u32); 8] {
        let root_val = self.nodes[0].value;
        let root_len: i16 = if root_val == NO_VALUE { -1 } else { 0 };
        let mut idx = [0usize; 8];
        let mut best_val = [root_val; 8];
        let mut best_len = [root_len; 8];
        let mut active_mask: u8 = 0xFF;

        for bit_pos in 0..32u8 {
            if active_mask == 0 {
                break;
            }
            let shift = u32::from(31 - bit_pos);
            let bits = hier_config_simd::extract_bit_u32x8_simd(ips, shift);
            let mut m = active_mask;
            while m != 0 {
                let lane = m.trailing_zeros() as usize;
                m &= m - 1;
                let next = self.nodes[idx[lane]].children[bits[lane] as usize];
                if next == NO_CHILD {
                    active_mask &= !(1u8 << lane);
                } else {
                    let next_idx = next as usize;
                    idx[lane] = next_idx;
                    let val = self.nodes[next_idx].value;
                    if val != NO_VALUE {
                        best_val[lane] = val;
                        best_len[lane] = i16::from(bit_pos) + 1;
                    }
                }
            }
        }
        [
            (best_len[0], best_val[0]),
            (best_len[1], best_val[1]),
            (best_len[2], best_val[2]),
            (best_len[3], best_val[3]),
            (best_len[4], best_val[4]),
            (best_len[5], best_val[5]),
            (best_len[6], best_val[6]),
            (best_len[7], best_val[7]),
        ]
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
    if intern.is_empty() {
        if let Some(pos) = action_sets.iter().position(|existing| existing == &actions) {
            return u32::try_from(pos).unwrap_or_else(|_| unreachable!());
        }
        let id = u32::try_from(action_sets.len()).unwrap_or_else(|_| unreachable!());
        action_sets.push(actions);
        if action_sets.len() > 16 {
            for (i, existing) in action_sets.iter().enumerate() {
                intern.insert(
                    existing.clone(),
                    u32::try_from(i).unwrap_or_else(|_| unreachable!()),
                );
            }
        }
        return id;
    }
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
        if self.iface_map.is_empty() {
            if let Some(pos) = self.binding.ifaces.iter().position(|s| s == name) {
                return IfaceOrdinal(u16::try_from(pos).unwrap_or_else(|_| unreachable!()));
            }
            let ord = IfaceOrdinal(
                u16::try_from(self.binding.ifaces.len()).unwrap_or_else(|_| unreachable!()),
            );
            self.binding.ifaces.push(name.to_string());
            if self.binding.ifaces.len() > 16 {
                for (i, s) in self.binding.ifaces.iter().enumerate() {
                    self.iface_map.insert(
                        s.clone(),
                        IfaceOrdinal(u16::try_from(i).unwrap_or_else(|_| unreachable!())),
                    );
                }
            }
            return ord;
        }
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
        if self.neighbor_map.is_empty() {
            if let Some(pos) = self.binding.neighbors.iter().position(|&n| n == Some(ip)) {
                return NeighborSlot(u16::try_from(pos).unwrap_or_else(|_| unreachable!()));
            }
            let slot = NeighborSlot(
                u16::try_from(self.binding.neighbors.len()).unwrap_or_else(|_| unreachable!()),
            );
            self.binding.neighbors.push(Some(ip));
            if self.binding.neighbors.len() > 16 {
                for (i, &n) in self.binding.neighbors.iter().enumerate() {
                    self.neighbor_map.insert(
                        n,
                        NeighborSlot(u16::try_from(i).unwrap_or_else(|_| unreachable!())),
                    );
                }
            }
            return slot;
        }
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
        if self.vrf_map.is_empty() {
            if let Some(pos) = self.binding.next_vrfs.iter().position(|s| s == vrf) {
                return VrfId(u16::try_from(pos).unwrap_or_else(|_| unreachable!()));
            }
            let id = VrfId(
                u16::try_from(self.binding.next_vrfs.len()).unwrap_or_else(|_| unreachable!()),
            );
            self.binding.next_vrfs.push(vrf.to_string());
            if self.binding.next_vrfs.len() > 16 {
                for (i, s) in self.binding.next_vrfs.iter().enumerate() {
                    self.vrf_map.insert(
                        s.clone(),
                        VrfId(u16::try_from(i).unwrap_or_else(|_| unreachable!())),
                    );
                }
            }
            return id;
        }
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

    fn relativize_packed(
        &mut self,
        actions: &[PackedFibAction],
        packed: &PackedVrfRib,
    ) -> Vec<RelativeFibAction> {
        let mut out: Vec<RelativeFibAction> = actions
            .iter()
            .map(|&act| match act {
                PackedFibAction::Forward { iface, arp_ip } => RelativeFibAction::Forward {
                    iface: self.intern_iface(packed_iface_str(packed, iface)),
                    neighbor: self.intern_neighbor(arp_ip),
                },
                PackedFibAction::DeliverToSubnet { iface } => RelativeFibAction::DeliverToSubnet {
                    iface: self.intern_iface(packed_iface_str(packed, iface)),
                },
                PackedFibAction::DropNullRoute => RelativeFibAction::DropNullRoute,
                PackedFibAction::NextVrf { vrf } => RelativeFibAction::NextVrf {
                    vrf: self.intern_vrf(packed_vrf_str(packed, vrf)),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PackedFibAction {
    Forward {
        iface: IfaceOrdinal,
        arp_ip: Option<IpAddr>,
    },
    DeliverToSubnet {
        iface: IfaceOrdinal,
    },
    DropNullRoute,
    NextVrf {
        vrf: VrfId,
    },
}

fn packed_iface_str(packed: &PackedVrfRib, iface: IfaceOrdinal) -> &str {
    packed
        .ifaces()
        .get(usize::from(iface.0))
        .map_or("", String::as_str)
}

fn packed_vrf_str(packed: &PackedVrfRib, vrf: VrfId) -> &str {
    packed
        .next_vrfs()
        .get(usize::from(vrf.0))
        .map_or("", String::as_str)
}

impl PackedFibAction {
    const fn discriminant(self) -> u8 {
        match self {
            Self::Forward { .. } => 0,
            Self::DeliverToSubnet { .. } => 1,
            Self::DropNullRoute => 3,
            Self::NextVrf { .. } => 4,
        }
    }

    fn to_concrete(self, packed: &PackedVrfRib) -> FibAction {
        match self {
            Self::Forward { iface, arp_ip } => FibAction::Forward {
                egress_iface: packed_iface_str(packed, iface).to_string(),
                arp_ip,
            },
            Self::DeliverToSubnet { iface } => FibAction::DeliverToSubnet {
                iface: packed_iface_str(packed, iface).to_string(),
            },
            Self::DropNullRoute => FibAction::DropNullRoute,
            Self::NextVrf { vrf } => FibAction::NextVrf(packed_vrf_str(packed, vrf).to_string()),
        }
    }
}

fn cmp_packed_fib_action(
    a: PackedFibAction,
    b: PackedFibAction,
    packed: &PackedVrfRib,
) -> std::cmp::Ordering {
    match (a, b) {
        (
            PackedFibAction::Forward {
                iface: i1,
                arp_ip: a1,
            },
            PackedFibAction::Forward {
                iface: i2,
                arp_ip: a2,
            },
        ) => packed_iface_str(packed, i1)
            .cmp(packed_iface_str(packed, i2))
            .then_with(|| a1.cmp(&a2)),
        (
            PackedFibAction::DeliverToSubnet { iface: i1 },
            PackedFibAction::DeliverToSubnet { iface: i2 },
        ) => packed_iface_str(packed, i1).cmp(packed_iface_str(packed, i2)),
        (PackedFibAction::DropNullRoute, PackedFibAction::DropNullRoute) => {
            std::cmp::Ordering::Equal
        }
        (PackedFibAction::NextVrf { vrf: v1 }, PackedFibAction::NextVrf { vrf: v2 }) => {
            packed_vrf_str(packed, v1).cmp(packed_vrf_str(packed, v2))
        }
        _ => a.discriminant().cmp(&b.discriminant()),
    }
}

fn sort_and_dedup_packed_actions(actions: &mut Vec<PackedFibAction>, packed: &PackedVrfRib) {
    if actions.len() > 1 {
        actions.sort_by(|&a, &b| cmp_packed_fib_action(a, b, packed));
        actions.dedup_by(|a, b| cmp_packed_fib_action(*a, *b, packed) == std::cmp::Ordering::Equal);
    }
}

/// Compact sorted `(IpPrefix, &[PackedRibEntry])` index with prefix-length bitmasks
/// for zero-allocation LPM resolution directly over a [`PackedVrfRib`].
struct PackedRibIndex<'a> {
    grouped: Vec<(IpPrefix, &'a [PackedRibEntry])>,
    v4_len_mask: u64,
    v6_len_mask: [u64; 3],
}

impl<'a> PackedRibIndex<'a> {
    fn new(packed: &'a PackedVrfRib, arena: &RouteArena) -> Self {
        let mut grouped = Vec::with_capacity(packed.len());
        let mut v4_len_mask = 0u64;
        let mut v6_len_mask = [0u64; 3];
        let (remote, local) = packed.entries_slices();
        for (is_remote, slice) in [(true, remote), (false, local)] {
            let mut i = 0;
            while i < slice.len() {
                let pid = slice[i].prefix;
                let start = i;
                i += 1;
                while i < slice.len() && slice[i].prefix == pid {
                    i += 1;
                }
                if is_remote && packed.is_remote_shadowed(pid) {
                    continue;
                }
                if let Some(prefix) = arena.prefixes.get(pid) {
                    match prefix {
                        IpPrefix::V4(v4) => {
                            v4_len_mask |= 1u64 << v4.prefix_len();
                        }
                        IpPrefix::V6(v6) => {
                            let len = usize::from(v6.prefix_len());
                            v6_len_mask[len / 64] |= 1u64 << (len % 64);
                        }
                    }
                    grouped.push((prefix, &slice[start..i]));
                }
            }
        }
        if grouped.len() >= 256 {
            let mut v4_keyed: Vec<(u64, u32)> = Vec::with_capacity(grouped.len());
            let mut v6_entries: Vec<(IpPrefix, &'a [PackedRibEntry])> = Vec::new();
            for (idx, &(prefix, slice)) in grouped.iter().enumerate() {
                match prefix {
                    IpPrefix::V4(v4) => {
                        let key =
                            (u64::from(v4.addr().to_bits()) << 8) | u64::from(v4.prefix_len());
                        #[allow(clippy::cast_possible_truncation)]
                        v4_keyed.push((key, idx as u32));
                    }
                    IpPrefix::V6(_) => v6_entries.push((prefix, slice)),
                }
            }
            hier_config_simd::radix_sort_u64_with_u32_simd(&mut v4_keyed);
            if v6_entries.len() > 1 {
                v6_entries.sort_unstable_by_key(|&(prefix, _)| prefix);
            }
            let mut ordered = Vec::with_capacity(grouped.len());
            for (_, idx) in v4_keyed {
                ordered.push(grouped[idx as usize]);
            }
            ordered.extend(v6_entries);
            grouped = ordered;
        } else {
            grouped.sort_unstable_by_key(|&(prefix, _)| prefix);
        }
        Self {
            grouped,
            v4_len_mask,
            v6_len_mask,
        }
    }

    fn longest_prefix_match(&self, ip: IpAddr) -> Option<(IpPrefix, &'a [PackedRibEntry])> {
        if self.grouped.is_empty() {
            return None;
        }
        match ip {
            IpAddr::V4(v4) if self.v4_len_mask != 0 => {
                let ip_bits = v4.to_bits();
                let mut mask = self.v4_len_mask;
                while mask != 0 {
                    let len = u8::try_from(mask.ilog2()).unwrap_or_else(|_| unreachable!());
                    mask &= !(1u64 << len);
                    let net_bits = if len == 0 {
                        0
                    } else {
                        ip_bits & (!0u32 << (32 - len))
                    };
                    let prefix = IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::from_bits(net_bits), len)
                            .unwrap_or_else(|_| unreachable!()),
                    );
                    if let Ok(idx) = self.grouped.binary_search_by_key(&prefix, |&(p, _)| p) {
                        return Some(self.grouped[idx]);
                    }
                }
                None
            }
            IpAddr::V6(v6) if self.v6_len_mask != [0; 3] => {
                let ip_bits = v6.to_bits();
                for word_idx in (0..3).rev() {
                    let mut mask = self.v6_len_mask[word_idx];
                    while mask != 0 {
                        let bit = mask.ilog2();
                        mask &= !(1u64 << bit);
                        let len = u8::try_from(word_idx * 64 + bit as usize)
                            .unwrap_or_else(|_| unreachable!());
                        let net_bits = if len == 0 {
                            0
                        } else {
                            ip_bits & (!0u128 << (128 - len))
                        };
                        let prefix = IpPrefix::V6(
                            Ipv6Prefix::new(Ipv6Addr::from_bits(net_bits), len)
                                .unwrap_or_else(|_| unreachable!()),
                        );
                        if let Ok(idx) = self.grouped.binary_search_by_key(&prefix, |&(p, _)| p) {
                            return Some(self.grouped[idx]);
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }
}

struct BuiltRelativeFib {
    relative: RelativeVrfFib,
    binding: FibDeviceBinding,
    local_action_sets: Vec<Vec<FibAction>>,
    local_connected_v4: Vec<(Ipv4Prefix, u32)>,
    local_connected_v6: Vec<(Ipv6Prefix, u32)>,
}

/// Maximum number of device-specific non-dominant static routes offloaded into the
/// per-device local overlay so symmetric stub/leaf routers with local static routes
/// (e.g. LAN `/28`s or `Null0` blackholes) can share a single [`RelativeVrfFib`].
const MAX_LOCAL_STATIC_OVERLAY: usize = 64;

/// If all dynamic (non-Static) entries share a single unique action-set ID and at most
/// [`MAX_LOCAL_STATIC_OVERLAY`] Static entries have a different action-set ID, returns
/// that dominant dynamic action-set ID.
fn find_dominant_dynamic_action_id<P>(entries: &[(P, u32, bool)]) -> Option<u32> {
    let mut dom: Option<u32> = None;
    for &(_, act_id, is_static) in entries {
        if !is_static {
            match dom {
                None => dom = Some(act_id),
                Some(prev) if prev == act_id => {}
                Some(_) => return None,
            }
        }
    }
    let dom_id = dom?;
    let mut non_dom_static_count = 0usize;
    for &(_, act_id, is_static) in entries {
        if is_static && act_id != dom_id {
            non_dom_static_count += 1;
            if non_dom_static_count > MAX_LOCAL_STATIC_OVERLAY {
                return None;
            }
        }
    }
    Some(dom_id)
}

/// Returns `true` if `non_local` (sorted ascending by [`Ipv4Prefix`]) contains at least one
/// peer `/32` prefix in the same `/16` block as `host`, indicating `/32` loopbacks from this
/// pool are advertised into dynamic routing across sibling routers.
fn has_peer_host_route_v4(host: Ipv4Prefix, non_local: &[(Ipv4Prefix, u32, bool)]) -> bool {
    let block_hi = host.network().to_bits() & 0xFFFF_0000;
    let start_pfx =
        Ipv4Prefix::new(Ipv4Addr::from_bits(block_hi), 0).unwrap_or_else(|_| unreachable!());
    let start = non_local.partition_point(|&(p, _, _)| p < start_pfx);
    for &(p, _, _) in &non_local[start..] {
        if (p.network().to_bits() & 0xFFFF_0000) != block_hi {
            break;
        }
        if p.prefix_len() == 32 && p != host {
            return true;
        }
    }
    false
}

/// Returns `true` if `non_local` (sorted ascending by [`Ipv6Prefix`]) contains at least one
/// peer `/128` prefix in the same `/64` block as `host`.
fn has_peer_host_route_v6(host: Ipv6Prefix, non_local: &[(Ipv6Prefix, u32, bool)]) -> bool {
    let block_hi = host.network().to_bits() & (!0u128 << 64);
    let start_pfx =
        Ipv6Prefix::new(Ipv6Addr::from_bits(block_hi), 0).unwrap_or_else(|_| unreachable!());
    let start = non_local.partition_point(|&(p, _, _)| p < start_pfx);
    for &(p, _, _) in &non_local[start..] {
        if (p.network().to_bits() & (!0u128 << 64)) != block_hi {
            break;
        }
        if p.prefix_len() == 128 && p != host {
            return true;
        }
    }
    false
}

struct RelativeTrieAccumulator<'a> {
    rel_action_sets: &'a mut Vec<Vec<RelativeFibAction>>,
    rel_action_intern: &'a mut FxHashMap<Vec<RelativeFibAction>, u32>,
    action_to_rel: &'a mut FxHashMap<u32, u32>,
    local_action_sets: &'a mut Vec<Vec<FibAction>>,
    local_action_intern: &'a mut FxHashMap<Vec<FibAction>, u32>,
}

impl RelativeTrieAccumulator<'_> {
    fn intern_rel(
        &mut self,
        act_id: u32,
        relativize: &mut impl FnMut(u32) -> Vec<RelativeFibAction>,
    ) -> u32 {
        if let Some(&rel_id) = self.action_to_rel.get(&act_id) {
            return rel_id;
        }
        let rel_acts = relativize(act_id);
        let rel_id = intern_action_set(self.rel_action_sets, self.rel_action_intern, rel_acts);
        self.action_to_rel.insert(act_id, rel_id);
        rel_id
    }

    fn intern_local(
        &mut self,
        act_id: u32,
        to_concrete: &mut impl FnMut(u32) -> Vec<FibAction>,
    ) -> u32 {
        let concrete = to_concrete(act_id);
        intern_action_set(self.local_action_sets, self.local_action_intern, concrete)
    }
}

const MAX_STATIC_ONLY_OVERLAY: usize = 32;

fn populate_v4_trie(
    non_local: &[(Ipv4Prefix, u32, bool)],
    mut shadow: Vec<Ipv4Prefix>,
    connected_hosts: Vec<Ipv4Prefix>,
    local_overlay: &mut Vec<(Ipv4Prefix, u32)>,
    acc: &mut RelativeTrieAccumulator<'_>,
    mut relativize: impl FnMut(u32) -> Vec<RelativeFibAction>,
    mut to_concrete: impl FnMut(u32) -> Vec<FibAction>,
) -> PrefixTrie {
    let cap = (non_local.len() + shadow.len() + connected_hosts.len()).saturating_mul(12);
    let mut trie = PrefixTrie::with_capacity(cap);
    let Some(dom_act_id) = find_dominant_dynamic_action_id(non_local) else {
        let offload_static = non_local.len() <= MAX_STATIC_ONLY_OVERLAY;
        for &(canon, act_id, is_static) in non_local {
            if offload_static && is_static {
                let local_id = acc.intern_local(act_id, &mut to_concrete);
                local_overlay.push((canon, local_id));
            } else {
                let rel_id = acc.intern_rel(act_id, &mut relativize);
                trie.insert_v4(canon.network().to_bits(), canon.prefix_len(), rel_id);
            }
        }
        return trie;
    };
    let dom_rel_id = acc.intern_rel(dom_act_id, &mut relativize);
    shadow.extend(
        connected_hosts
            .into_iter()
            .filter(|&h| has_peer_host_route_v4(h, non_local)),
    );
    shadow.sort_unstable();
    shadow.dedup();
    let mut s_idx = 0usize;
    for &(canon, act_id, is_static) in non_local {
        while s_idx < shadow.len() && shadow[s_idx] < canon {
            let s = shadow[s_idx];
            trie.insert_v4(s.network().to_bits(), s.prefix_len(), dom_rel_id);
            s_idx += 1;
        }
        if s_idx < shadow.len() && shadow[s_idx] == canon {
            s_idx += 1;
        }
        if is_static && act_id != dom_act_id {
            let local_id = acc.intern_local(act_id, &mut to_concrete);
            local_overlay.push((canon, local_id));
        } else {
            trie.insert_v4(canon.network().to_bits(), canon.prefix_len(), dom_rel_id);
        }
    }
    for &s in &shadow[s_idx..] {
        trie.insert_v4(s.network().to_bits(), s.prefix_len(), dom_rel_id);
    }
    trie
}

fn populate_v6_trie(
    non_local: &[(Ipv6Prefix, u32, bool)],
    mut shadow: Vec<Ipv6Prefix>,
    connected_hosts: Vec<Ipv6Prefix>,
    local_overlay: &mut Vec<(Ipv6Prefix, u32)>,
    acc: &mut RelativeTrieAccumulator<'_>,
    mut relativize: impl FnMut(u32) -> Vec<RelativeFibAction>,
    mut to_concrete: impl FnMut(u32) -> Vec<FibAction>,
) -> PrefixTrie {
    let mut trie = PrefixTrie::new();
    let Some(dom_act_id) = find_dominant_dynamic_action_id(non_local) else {
        let offload_static = non_local.len() <= MAX_STATIC_ONLY_OVERLAY;
        for &(canon, act_id, is_static) in non_local {
            if offload_static && is_static {
                let local_id = acc.intern_local(act_id, &mut to_concrete);
                local_overlay.push((canon, local_id));
            } else {
                let rel_id = acc.intern_rel(act_id, &mut relativize);
                trie.insert_v6(canon.network().to_bits(), canon.prefix_len(), rel_id);
            }
        }
        return trie;
    };
    let dom_rel_id = acc.intern_rel(dom_act_id, &mut relativize);
    shadow.extend(
        connected_hosts
            .into_iter()
            .filter(|&h| has_peer_host_route_v6(h, non_local)),
    );
    shadow.sort_unstable();
    shadow.dedup();
    let mut s_idx = 0usize;
    for &(canon, act_id, is_static) in non_local {
        while s_idx < shadow.len() && shadow[s_idx] < canon {
            let s = shadow[s_idx];
            trie.insert_v6(s.network().to_bits(), s.prefix_len(), dom_rel_id);
            s_idx += 1;
        }
        if s_idx < shadow.len() && shadow[s_idx] == canon {
            s_idx += 1;
        }
        if is_static && act_id != dom_act_id {
            let local_id = acc.intern_local(act_id, &mut to_concrete);
            local_overlay.push((canon, local_id));
        } else {
            trie.insert_v6(canon.network().to_bits(), canon.prefix_len(), dom_rel_id);
        }
    }
    for &s in &shadow[s_idx..] {
        trie.insert_v6(s.network().to_bits(), s.prefix_len(), dom_rel_id);
    }
    trie
}

struct ClassifiedPrefixes {
    local_action_sets: Vec<Vec<FibAction>>,
    local_action_intern: FxHashMap<Vec<FibAction>, u32>,
    local_connected_v4: Vec<(Ipv4Prefix, u32)>,
    local_connected_v6: Vec<(Ipv6Prefix, u32)>,
    connected_v4_prefixes: Vec<Ipv4Prefix>,
    connected_v6_prefixes: Vec<Ipv6Prefix>,
    connected_host_v4: Vec<Ipv4Prefix>,
    connected_host_v6: Vec<Ipv6Prefix>,
    non_local_v4: Vec<(Ipv4Prefix, u32, bool)>,
    non_local_v6: Vec<(Ipv6Prefix, u32, bool)>,
}

impl ClassifiedPrefixes {
    fn with_v4_capacity(cap: usize) -> Self {
        Self {
            local_action_sets: Vec::new(),
            local_action_intern: FxHashMap::default(),
            local_connected_v4: Vec::new(),
            local_connected_v6: Vec::new(),
            connected_v4_prefixes: Vec::new(),
            connected_v6_prefixes: Vec::new(),
            connected_host_v4: Vec::new(),
            connected_host_v6: Vec::new(),
            non_local_v4: Vec::with_capacity(cap),
            non_local_v6: Vec::new(),
        }
    }

    fn push_connected_host(&mut self, prefix: IpPrefix) {
        match prefix {
            IpPrefix::V4(v4) => self.connected_host_v4.push(v4.canonical()),
            IpPrefix::V6(v6) => self.connected_host_v6.push(v6.canonical()),
        }
    }

    fn push_connected_subnet(&mut self, prefix: IpPrefix, actions: Vec<FibAction>) {
        let local_id = intern_action_set(
            &mut self.local_action_sets,
            &mut self.local_action_intern,
            actions,
        );
        match prefix {
            IpPrefix::V4(v4) => {
                let canon = v4.canonical();
                self.local_connected_v4.push((canon, local_id));
                self.connected_v4_prefixes.push(canon);
            }
            IpPrefix::V6(v6) => {
                let canon = v6.canonical();
                self.local_connected_v6.push((canon, local_id));
                self.connected_v6_prefixes.push(canon);
            }
        }
    }

    fn push_non_local(&mut self, prefix: IpPrefix, act_id: u32, is_static: bool) {
        match prefix {
            IpPrefix::V4(v4) => self.non_local_v4.push((v4.canonical(), act_id, is_static)),
            IpPrefix::V6(v6) => self.non_local_v6.push((v6.canonical(), act_id, is_static)),
        }
    }

    fn finalize(
        mut self,
        mut binding_builder: BindingBuilder,
        mut relativize: impl FnMut(&mut BindingBuilder, u32) -> Vec<RelativeFibAction>,
        mut to_concrete: impl FnMut(u32) -> Vec<FibAction>,
    ) -> BuiltRelativeFib {
        let mut rel_action_sets: Vec<Vec<RelativeFibAction>> = Vec::new();
        let mut rel_action_intern: FxHashMap<Vec<RelativeFibAction>, u32> = FxHashMap::default();
        let mut action_to_rel: FxHashMap<u32, u32> = FxHashMap::default();
        let mut acc = RelativeTrieAccumulator {
            rel_action_sets: &mut rel_action_sets,
            rel_action_intern: &mut rel_action_intern,
            action_to_rel: &mut action_to_rel,
            local_action_sets: &mut self.local_action_sets,
            local_action_intern: &mut self.local_action_intern,
        };
        let v4_trie = populate_v4_trie(
            &self.non_local_v4,
            self.connected_v4_prefixes,
            self.connected_host_v4,
            &mut self.local_connected_v4,
            &mut acc,
            |id| relativize(&mut binding_builder, id),
            &mut to_concrete,
        );
        let v6_trie = populate_v6_trie(
            &self.non_local_v6,
            self.connected_v6_prefixes,
            self.connected_host_v6,
            &mut self.local_connected_v6,
            &mut acc,
            |id| relativize(&mut binding_builder, id),
            &mut to_concrete,
        );
        self.local_connected_v4
            .sort_unstable_by_key(|&(pfx, _)| pfx);
        self.local_connected_v6
            .sort_unstable_by_key(|&(pfx, _)| pfx);
        let structure_hash = compute_relative_fib_hash(&rel_action_sets, &v4_trie, &v6_trie);
        BuiltRelativeFib {
            relative: RelativeVrfFib {
                action_sets: rel_action_sets,
                v4: v4_trie,
                v6: v6_trie,
                structure_hash,
            },
            binding: binding_builder.binding,
            local_action_sets: self.local_action_sets,
            local_connected_v4: self.local_connected_v4,
            local_connected_v6: self.local_connected_v6,
        }
    }
}

fn build_relative_fib_components(rib: &VrfRib, local_ips: &BTreeSet<IpAddr>) -> BuiltRelativeFib {
    let binding_builder = BindingBuilder::new(local_ips);
    let mut concrete_sets: Vec<Vec<FibAction>> = Vec::new();
    let mut concrete_intern: FxHashMap<Vec<FibAction>, u32> = FxHashMap::default();
    let mut direct_fwd_cache: FxHashMap<(&str, Option<IpAddr>), u32> = FxHashMap::default();
    let mut ip_cache: FxHashMap<IpAddr, Option<(IpPrefix, u32)>> = FxHashMap::default();
    let mut resolved_buf: Vec<ResolvedNextHop> = Vec::new();
    let mut classified = ClassifiedPrefixes::with_v4_capacity(rib.len());

    for (&prefix, routes) in rib.routes() {
        if is_overridden_by_local(prefix, local_ips) {
            let is_connected_host = !routes.is_empty()
                && routes.iter().all(|r| {
                    r.protocol == crate::rib::RouteProtocol::Connected
                        || matches!(r.next_hop, RibNextHop::Connected { .. })
                });
            if is_connected_host {
                classified.push_connected_host(prefix);
            }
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
            classified.push_connected_subnet(prefix, actions.clone());
        } else {
            let is_static = !routes.is_empty()
                && routes
                    .iter()
                    .all(|r| r.protocol == crate::rib::RouteProtocol::Static);
            classified.push_non_local(prefix, concrete_id, is_static);
        }
    }

    classified.finalize(
        binding_builder,
        |bb, id| bb.relativize(&concrete_sets[id as usize]),
        |id| concrete_sets[id as usize].clone(),
    )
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

    /// Returns `true` if any resolved shared or local action set in this FIB
    /// contains more than one forwarding action (ECMP).
    #[must_use]
    pub fn has_ecmp(&self) -> bool {
        self.resolved_action_sets.iter().any(|s| s.len() > 1)
            || self.local_action_sets.iter().any(|s| s.len() > 1)
    }

    /// Returns the concrete action sets resolved from the shared [`RelativeVrfFib`],
    /// indexed by shared trie action-set ID.
    #[must_use]
    pub fn resolved_action_sets(&self) -> &[Vec<FibAction>] {
        &self.resolved_action_sets
    }

    /// Iterates over per-device IPv4 overlay entries (`local_connected_v4` plus
    /// `/32` [`FibAction::Accept`] entries from `binding.local_v4`) without allocating.
    pub fn local_v4_overlay_entries(
        &self,
    ) -> impl Iterator<Item = (Ipv4Prefix, &[FibAction])> + '_ {
        self.local_connected_v4
            .iter()
            .map(|&(prefix, id)| (prefix, self.local_action_sets[id as usize].as_slice()))
            .chain(self.binding.local_v4.iter().map(|&ip| {
                let prefix = Ipv4Prefix::new(ip, 32).unwrap_or_else(|_| unreachable!());
                (prefix, ACCEPT_ACTIONS.as_slice())
            }))
    }

    /// Visits every `(Ipv4Prefix, action_set_id)` entry in the shared [`RelativeVrfFib`]
    /// IPv4 trie without allocating a `Vec`.
    pub fn for_each_shared_v4_entry(&self, f: impl FnMut(Ipv4Prefix, u32)) {
        self.relative.v4.for_each_v4(f);
    }

    /// Iterates over per-device IPv6 overlay entries (`local_connected_v6` plus
    /// `/128` [`FibAction::Accept`] entries from `binding.local_v6`) without allocating.
    pub fn local_v6_overlay_entries(
        &self,
    ) -> impl Iterator<Item = (Ipv6Prefix, &[FibAction])> + '_ {
        self.local_connected_v6
            .iter()
            .map(|&(prefix, id)| (prefix, self.local_action_sets[id as usize].as_slice()))
            .chain(self.binding.local_v6.iter().map(|&ip| {
                let prefix = Ipv6Prefix::new(ip, 128).unwrap_or_else(|_| unreachable!());
                (prefix, ACCEPT_ACTIONS.as_slice())
            }))
    }

    /// Visits every `(Ipv6Prefix, action_set_id)` entry in the shared [`RelativeVrfFib`]
    /// IPv6 trie without allocating a `Vec`.
    pub fn for_each_shared_v6_entry(&self, f: impl FnMut(Ipv6Prefix, u32)) {
        self.relative.v6.for_each_v6(f);
    }

    /// Returns `true` if this FIB contains any IPv6 entries (shared or local overlay).
    #[must_use]
    pub fn has_ipv6_entries(&self) -> bool {
        self.relative.v6.len > 0
            || !self.local_connected_v6.is_empty()
            || !self.binding.local_v6.is_empty()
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

    /// Compiles a [`VrfFib`] directly from a [`PackedVrfRib`] and [`RouteArena`] without
    /// unpacking [`VrfRib`] or [`crate::rib::RibRoute`] structures.
    #[must_use]
    pub fn from_packed_rib(
        packed: &PackedVrfRib,
        arena: &RouteArena,
        local_ips: &BTreeSet<IpAddr>,
    ) -> Self {
        Self::from_packed_rib_inner(packed, arena, local_ips, None)
    }

    /// Compiles a [`VrfFib`] directly from a [`PackedVrfRib`] and [`RouteArena`] while
    /// deduplicating its non-local [`RelativeVrfFib`] through `cache`.
    #[must_use]
    pub fn from_packed_rib_shared(
        packed: &PackedVrfRib,
        arena: &RouteArena,
        local_ips: &BTreeSet<IpAddr>,
        cache: &mut SharedFibCache,
    ) -> Self {
        Self::from_packed_rib_inner(packed, arena, local_ips, Some(cache))
    }

    fn from_rib_inner(
        rib: &VrfRib,
        local_ips: &BTreeSet<IpAddr>,
        cache: Option<&mut SharedFibCache>,
    ) -> Self {
        let built = build_relative_fib_components(rib, local_ips);
        Self::finish_from_built(rib.vrf(), built, cache)
    }

    fn from_packed_rib_inner(
        packed: &PackedVrfRib,
        arena: &RouteArena,
        local_ips: &BTreeSet<IpAddr>,
        cache: Option<&mut SharedFibCache>,
    ) -> Self {
        if let Some(c) = cache.as_deref()
            && let Some(fast) =
                try_build_vrf_fib_from_remote_base(packed, arena, local_ips, c.remote_bases_map())
        {
            return fast;
        }
        let built = build_relative_fib_components_from_packed(packed, arena, local_ips);
        Self::finish_from_built(packed.vrf(), built, cache)
    }

    /// Compiles a [`VrfFib`] using a read-only precompiled remote-base map plus a local
    /// deduplication cache.
    pub(crate) fn from_packed_rib_with_remote_bases(
        packed: &PackedVrfRib,
        arena: &RouteArena,
        local_ips: &BTreeSet<IpAddr>,
        remote_bases: &FxHashMap<usize, Option<RemoteBaseFib>>,
        cache: &mut SharedFibCache,
    ) -> Self {
        if let Some(fast) =
            try_build_vrf_fib_from_remote_base(packed, arena, local_ips, remote_bases)
        {
            return fast;
        }
        Self::from_packed_rib_inner(packed, arena, local_ips, Some(cache))
    }

    fn finish_from_built(
        vrf: &str,
        built: BuiltRelativeFib,
        cache: Option<&mut SharedFibCache>,
    ) -> Self {
        let relative = match cache {
            Some(c) => c.intern(built.relative),
            None => Arc::new(built.relative),
        };
        let resolved_action_sets = resolve_relative_action_sets(&relative, &built.binding);
        Self {
            vrf: vrf.to_string(),
            relative,
            binding: built.binding,
            resolved_action_sets,
            local_action_sets: built.local_action_sets,
            local_connected_v4: built.local_connected_v4,
            local_connected_v6: built.local_connected_v6,
        }
    }

    /// Looks up 8 IPv4 addresses simultaneously using 8-lane SIMD trie bit extraction,
    /// returning compact action-set tags resolved via [`Self::resolve_v4_action_tag`].
    ///
    /// Tag encoding:
    /// - `u32::MAX`: no route
    /// - `0`: local `/32` `Accept`
    /// - `1..=resolved_action_sets.len()`: shared action set (`tag - 1`)
    /// - `1 + resolved_action_sets.len()..`: local connected action set
    #[must_use]
    pub(crate) fn lookup_v4_tags_batch8(&self, ips: [u32; 8]) -> [u32; 8] {
        let shared = self.relative.v4.lookup_v4_batch8(ips);
        let shared_count = u32::try_from(self.resolved_action_sets.len()).unwrap_or(u32::MAX - 2);
        let mut out = [u32::MAX; 8];
        for lane in 0..8 {
            let v4 = Ipv4Addr::from_bits(ips[lane]);
            if self.binding.local_v4.binary_search(&v4).is_ok() {
                out[lane] = 0;
                continue;
            }
            let (shared_len, shared_id) = shared[lane];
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
                out[lane] = 1 + shared_count + local_best_id;
            } else if shared_id != NO_VALUE {
                out[lane] = 1 + shared_id;
            }
        }
        out
    }

    /// Resolves a tag returned by [`Self::lookup_v4_tags_batch8`] back to its concrete
    /// [`FibAction`] slice.
    #[must_use]
    pub(crate) fn resolve_v4_action_tag(&self, tag: u32) -> Option<&[FibAction]> {
        if tag == u32::MAX {
            return None;
        }
        if tag == 0 {
            return Some(&ACCEPT_ACTIONS);
        }
        let shared_count = u32::try_from(self.resolved_action_sets.len()).unwrap_or(u32::MAX - 2);
        let idx = tag - 1;
        if idx < shared_count {
            self.resolved_action_sets
                .get(idx as usize)
                .map(Vec::as_slice)
        } else {
            self.local_action_sets
                .get((idx - shared_count) as usize)
                .map(Vec::as_slice)
        }
    }

    /// Looks up the longest-prefix-matching [`FibAction`] set for `dst_ip`.
    pub fn lookup(&self, dst_ip: IpAddr) -> Option<&[FibAction]> {
        self.lookup_with_prefix_len(dst_ip)
            .map(|(_, actions)| actions)
    }

    /// Looks up the longest-prefix-matching `(prefix_len, actions)` for `dst_ip`.
    pub fn lookup_with_prefix_len(&self, dst_ip: IpAddr) -> Option<(u8, &[FibAction])> {
        match dst_ip {
            IpAddr::V4(v4) => {
                if self.binding.local_v4.binary_search(&v4).is_ok() {
                    return Some((32, &ACCEPT_ACTIONS));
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
                    Some((
                        u8::try_from(local_best_len).unwrap_or(0),
                        self.local_action_sets[local_best_id as usize].as_slice(),
                    ))
                } else if shared_id != NO_VALUE {
                    Some((
                        u8::try_from(shared_len).unwrap_or(0),
                        self.resolved_action_sets[shared_id as usize].as_slice(),
                    ))
                } else {
                    None
                }
            }
            IpAddr::V6(v6) => {
                if self.binding.local_v6.binary_search(&v6).is_ok() {
                    return Some((128, &ACCEPT_ACTIONS));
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
                    Some((
                        u8::try_from(local_best_len).unwrap_or(0),
                        self.local_action_sets[local_best_id as usize].as_slice(),
                    ))
                } else if shared_id != NO_VALUE {
                    Some((
                        u8::try_from(shared_len).unwrap_or(0),
                        self.resolved_action_sets[shared_id as usize].as_slice(),
                    ))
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
                &[],
                false,
                arena,
            );
        }
        let mut merged_trie = self.relative.v4.clone();
        let local_offset =
            u32::try_from(self.resolved_action_sets.len()).unwrap_or_else(|_| unreachable!());
        for &(prefix, local_id) in &self.local_connected_v4 {
            merged_trie.insert_v4(
                prefix.network().to_bits(),
                prefix.prefix_len(),
                local_offset + local_id,
            );
        }
        if !self.binding.local_v4.is_empty() {
            let accept_id = local_offset
                + u32::try_from(self.local_action_sets.len()).unwrap_or_else(|_| unreachable!());
            for &ip in &self.binding.local_v4 {
                merged_trie.insert_v4(ip.to_bits(), 32, accept_id);
            }
        }
        compile_trie_bdd_partition(
            &merged_trie,
            &self.resolved_action_sets,
            &self.local_action_sets,
            false,
            arena,
        )
    }

    pub(crate) fn compile_ipv6_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        if self.local_connected_v6.is_empty() && self.binding.local_v6.is_empty() {
            return compile_trie_bdd_partition(
                &self.relative.v6,
                &self.resolved_action_sets,
                &[],
                true,
                arena,
            );
        }
        let mut merged_trie = self.relative.v6.clone();
        let local_offset =
            u32::try_from(self.resolved_action_sets.len()).unwrap_or_else(|_| unreachable!());
        for &(prefix, local_id) in &self.local_connected_v6 {
            merged_trie.insert_v6(
                prefix.network().to_bits(),
                prefix.prefix_len(),
                local_offset + local_id,
            );
        }
        if !self.binding.local_v6.is_empty() {
            let accept_id = local_offset
                + u32::try_from(self.local_action_sets.len()).unwrap_or_else(|_| unreachable!());
            for &ip in &self.binding.local_v6 {
                merged_trie.insert_v6(ip.to_bits(), 128, accept_id);
            }
        }
        compile_trie_bdd_partition(
            &merged_trie,
            &self.resolved_action_sets,
            &self.local_action_sets,
            true,
            arena,
        )
    }

    /// Returns all IPv4 FIB entries sorted from most-specific (`/32`) to least-specific (`/0`).
    pub fn ipv4_entries_most_specific_first(&self) -> Vec<(Ipv4Prefix, &[FibAction])> {
        let mut out: Vec<(Ipv4Prefix, &[FibAction])> = Vec::with_capacity(
            self.relative.v4_entry_count()
                + self.local_connected_v4.len()
                + self.binding.local_v4.len(),
        );
        self.relative.v4.for_each_v4(|prefix, id| {
            let shadowed_by_accept = prefix.prefix_len() == 32
                && self
                    .binding
                    .local_v4
                    .binary_search(&prefix.network())
                    .is_ok();
            let shadowed_by_local = !shadowed_by_accept
                && self
                    .local_connected_v4
                    .binary_search_by_key(&prefix, |&(p, _)| p)
                    .is_ok();
            if !shadowed_by_accept && !shadowed_by_local {
                out.push((prefix, self.resolved_action_sets[id as usize].as_slice()));
            }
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
            let shadowed_by_accept = prefix.prefix_len() == 128
                && self
                    .binding
                    .local_v6
                    .binary_search(&prefix.network())
                    .is_ok();
            let shadowed_by_local = !shadowed_by_accept
                && self
                    .local_connected_v6
                    .binary_search_by_key(&prefix, |&(p, _)| p)
                    .is_ok();
            if !shadowed_by_accept && !shadowed_by_local {
                out.push((prefix, self.resolved_action_sets[id as usize].as_slice()));
            }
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

    /// Returns `(more_specific_entries, fallback_action)` for `query_prefix` in `O(q_len + k)`
    /// time using the prefix trie, returning `None` if more than `max_more_specific` strictly
    /// more-specific entries exist.
    #[allow(clippy::type_complexity)]
    pub(crate) fn query_v4_constrained(
        &self,
        q_addr: Ipv4Addr,
        q_len: u8,
        max_more_specific: usize,
    ) -> Option<(Vec<(Ipv4Prefix, &[FibAction])>, Option<&[FibAction]>)> {
        let q_prefix = Ipv4Prefix::new(q_addr, q_len).ok()?.canonical();
        let q_net_bits = q_prefix.network().to_bits();
        let mut more_specific: Vec<(Ipv4Prefix, &[FibAction])> = Vec::new();

        let (mut best_len, shared_best_id) = self
            .relative
            .v4
            .query_v4_constrained(q_net_bits, q_len, |prefix, id| {
                let shadowed_by_accept = prefix.prefix_len() == 32
                    && self
                        .binding
                        .local_v4
                        .binary_search(&prefix.network())
                        .is_ok();
                if shadowed_by_accept {
                    return true;
                }
                let shadowed_by_local = self
                    .local_connected_v4
                    .binary_search_by_key(&prefix, |&(p, _)| p)
                    .is_ok();
                if shadowed_by_local {
                    return true;
                }
                more_specific.push((prefix, self.resolved_action_sets[id as usize].as_slice()));
                more_specific.len() <= max_more_specific
            })
            .ok()?;

        let mut fallback: Option<&[FibAction]> = if shared_best_id == NO_VALUE {
            None
        } else {
            Some(self.resolved_action_sets[shared_best_id as usize].as_slice())
        };

        for &(prefix, id) in &self.local_connected_v4 {
            let plen = prefix.prefix_len();
            if plen > q_len {
                if q_prefix.contains(prefix.network()) {
                    more_specific.push((prefix, self.local_action_sets[id as usize].as_slice()));
                    if more_specific.len() > max_more_specific {
                        return None;
                    }
                }
            } else if prefix.contains(q_addr) && i16::from(plen) >= best_len {
                best_len = i16::from(plen);
                fallback = Some(self.local_action_sets[id as usize].as_slice());
            }
        }

        if q_len == 32 {
            if self.binding.local_v4.binary_search(&q_addr).is_ok() {
                fallback = Some(&ACCEPT_ACTIONS);
            }
        } else {
            let lo = q_net_bits;
            let hi = q_net_bits | (!0u32 >> q_len);
            let start = self
                .binding
                .local_v4
                .partition_point(|ip| ip.to_bits() < lo);
            for &ip in &self.binding.local_v4[start..] {
                if ip.to_bits() > hi {
                    break;
                }
                let prefix = Ipv4Prefix::new(ip, 32).unwrap_or_else(|_| unreachable!());
                more_specific.push((prefix, &ACCEPT_ACTIONS));
                if more_specific.len() > max_more_specific {
                    return None;
                }
            }
        }

        more_specific.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        Some((more_specific, fallback))
    }

    /// Visits every unshadowed IPv4 FIB entry with more than one ECMP action, without
    /// allocating or sorting non-ECMP entries.
    pub fn for_each_ecmp_v4_entry(&self, mut f: impl FnMut(Ipv4Prefix, &[FibAction])) {
        if self.resolved_action_sets.iter().any(|s| s.len() > 1) {
            self.relative.v4.for_each_v4(|prefix, id| {
                let actions = self.resolved_action_sets[id as usize].as_slice();
                if actions.len() <= 1 {
                    return;
                }
                let shadowed_by_accept = prefix.prefix_len() == 32
                    && self
                        .binding
                        .local_v4
                        .binary_search(&prefix.network())
                        .is_ok();
                if shadowed_by_accept {
                    return;
                }
                let shadowed_by_local = self
                    .local_connected_v4
                    .binary_search_by_key(&prefix, |&(p, _)| p)
                    .is_ok();
                if !shadowed_by_local {
                    f(prefix, actions);
                }
            });
        }
        for &(prefix, id) in &self.local_connected_v4 {
            let actions = self.local_action_sets[id as usize].as_slice();
            if actions.len() > 1 {
                f(prefix, actions);
            }
        }
    }

    /// Visits every unshadowed IPv6 FIB entry with more than one ECMP action, without
    /// allocating or sorting non-ECMP entries.
    pub fn for_each_ecmp_v6_entry(&self, mut f: impl FnMut(Ipv6Prefix, &[FibAction])) {
        if self.resolved_action_sets.iter().any(|s| s.len() > 1) {
            self.relative.v6.for_each_v6(|prefix, id| {
                let actions = self.resolved_action_sets[id as usize].as_slice();
                if actions.len() <= 1 {
                    return;
                }
                let shadowed_by_accept = prefix.prefix_len() == 128
                    && self
                        .binding
                        .local_v6
                        .binary_search(&prefix.network())
                        .is_ok();
                if shadowed_by_accept {
                    return;
                }
                let shadowed_by_local = self
                    .local_connected_v6
                    .binary_search_by_key(&prefix, |&(p, _)| p)
                    .is_ok();
                if !shadowed_by_local {
                    f(prefix, actions);
                }
            });
        }
        for &(prefix, id) in &self.local_connected_v6 {
            let actions = self.local_action_sets[id as usize].as_slice();
            if actions.len() > 1 {
                f(prefix, actions);
            }
        }
    }
}

/// Collects locally owned interface IP addresses per VRF for `config`.
pub(crate) fn collect_device_local_ips(
    config: &NeutralConfig,
) -> BTreeMap<String, BTreeSet<IpAddr>> {
    let mut local_ips_by_vrf: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.bundle_id.is_some() {
            continue;
        }
        if matches!(
            iface.switchport_mode(),
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        ) {
            continue;
        }
        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
        let ips = local_ips_by_vrf.entry(vrf).or_default();
        for &p in iface.ipv4_addresses() {
            ips.insert(IpAddr::V4(p.addr()));
        }
        for &p in iface.ipv6_addresses() {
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

/// Resolves `nh_group_id` directly using non-recursive next-hops plus `CompactNextHop::Ip`
/// lookups against the device's directly connected local subnets.
fn resolve_remote_nh_group_via_local_connected(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    nh_group_id: NextHopGroupId,
    local_v4_conn: &[(Ipv4Prefix, IfaceOrdinal)],
    local_v6_conn: &[(Ipv6Prefix, IfaceOrdinal)],
) -> Option<Vec<PackedFibAction>> {
    let nhs = arena.next_hop_groups.get(nh_group_id)?;
    if nhs.is_empty() {
        return None;
    }
    let mut acts = Vec::with_capacity(nhs.len());
    for &nh in nhs {
        match nh {
            CompactNextHop::Connected { .. } => return None,
            CompactNextHop::Ip { neighbor } => {
                let &addr = packed.neighbors().get(usize::from(neighbor.0))?;
                match addr {
                    IpAddr::V4(v4) => {
                        let mut best: Option<(u8, IfaceOrdinal)> = None;
                        for &(pfx, iface) in local_v4_conn {
                            if pfx.contains(v4) && best.is_none_or(|(bl, _)| pfx.prefix_len() > bl)
                            {
                                best = Some((pfx.prefix_len(), iface));
                            }
                        }
                        let (_, iface) = best?;
                        acts.push(PackedFibAction::Forward {
                            iface,
                            arp_ip: Some(addr),
                        });
                    }
                    IpAddr::V6(v6) => {
                        let mut best: Option<(u8, IfaceOrdinal)> = None;
                        for &(pfx, iface) in local_v6_conn {
                            if pfx.contains(v6) && best.is_none_or(|(bl, _)| pfx.prefix_len() > bl)
                            {
                                best = Some((pfx.prefix_len(), iface));
                            }
                        }
                        let (_, iface) = best?;
                        acts.push(PackedFibAction::Forward {
                            iface,
                            arp_ip: Some(addr),
                        });
                    }
                }
            }
            other => {
                let act = non_recursive_compact_nh_to_action(packed, other)?;
                acts.push(act);
            }
        }
    }
    if acts.is_empty() {
        return None;
    }
    sort_and_dedup_packed_actions(&mut acts, packed);
    Some(acts)
}

/// Collects directly-connected `(prefix, iface)` pairs from `packed.local_entries()`.
#[allow(clippy::type_complexity)]
fn collect_local_connected_ifaces(
    packed: &PackedVrfRib,
    arena: &RouteArena,
) -> (
    Vec<(Ipv4Prefix, IfaceOrdinal)>,
    Vec<(Ipv6Prefix, IfaceOrdinal)>,
) {
    let mut v4_conn = Vec::new();
    let mut v6_conn = Vec::new();
    for entry in packed.local_entries() {
        let Some(prefix) = arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            if let CompactNextHop::Connected { iface } = nh {
                match prefix {
                    IpPrefix::V4(v4) if v4.prefix_len() < 32 => {
                        v4_conn.push((v4.canonical(), iface));
                    }
                    IpPrefix::V6(v6) if v6.prefix_len() < 128 => {
                        v6_conn.push((v6.canonical(), iface));
                    }
                    _ => {}
                }
            }
        }
    }
    (v4_conn, v6_conn)
}

/// Attempts to precompile a [`RelativeVrfFib`] for a uniform-per-family `shared_remote` slice.
///
/// Returns `Some((relative, v4_nh_groups, v6_nh_groups, v4_rel_id, v6_rel_id))` when every
/// IPv4 entry in `packed.shared_remote()` resolves to a single dominant dynamic action set
/// and every IPv6 entry resolves to a single dominant dynamic action set.
#[allow(clippy::type_complexity, clippy::cognitive_complexity)]
fn build_remote_base_fib(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    local_ips: &BTreeSet<IpAddr>,
) -> Option<(
    RelativeVrfFib,
    Vec<NextHopGroupId>,
    Vec<NextHopGroupId>,
    Option<u32>,
    Option<u32>,
)> {
    let remote = packed.shared_remote().as_ref();
    if remote.is_empty() {
        return None;
    }
    let (local_v4_conn, local_v6_conn) = collect_local_connected_ifaces(packed, arena);
    let mut v4_nh_groups: Vec<NextHopGroupId> = Vec::new();
    let mut v6_nh_groups: Vec<NextHopGroupId> = Vec::new();
    let mut dom_v4_acts: Option<Vec<PackedFibAction>> = None;
    let mut dom_v6_acts: Option<Vec<PackedFibAction>> = None;

    for entry in remote {
        if entry.protocol() == crate::rib::RouteProtocol::Static
            || entry.protocol() == crate::rib::RouteProtocol::Connected
        {
            return None;
        }
        let prefix = arena.prefixes.get(entry.prefix)?;
        match prefix {
            IpPrefix::V4(_) => {
                if !v4_nh_groups.contains(&entry.nh_group) {
                    if v4_nh_groups.len() >= 8 {
                        return None;
                    }
                    let acts = resolve_remote_nh_group_via_local_connected(
                        packed,
                        arena,
                        entry.nh_group,
                        &local_v4_conn,
                        &local_v6_conn,
                    )?;
                    match &dom_v4_acts {
                        None => dom_v4_acts = Some(acts),
                        Some(prev) if *prev == acts => {}
                        Some(_) => return None,
                    }
                    v4_nh_groups.push(entry.nh_group);
                }
            }
            IpPrefix::V6(_) => {
                if !v6_nh_groups.contains(&entry.nh_group) {
                    if v6_nh_groups.len() >= 8 {
                        return None;
                    }
                    let acts = resolve_remote_nh_group_via_local_connected(
                        packed,
                        arena,
                        entry.nh_group,
                        &local_v4_conn,
                        &local_v6_conn,
                    )?;
                    match &dom_v6_acts {
                        None => dom_v6_acts = Some(acts),
                        Some(prev) if *prev == acts => {}
                        Some(_) => return None,
                    }
                    v6_nh_groups.push(entry.nh_group);
                }
            }
        }
    }

    // Build the exact canonical RelativeVrfFib for this base device (including its own
    // connected subnets and peer-advertised loopback host routes, which sibling devices
    // see as dynamic routes in their local_entries masked-base overrides).
    let built = build_relative_fib_components_from_packed(packed, arena, local_ips);
    let mut bb = BindingBuilder::new(&BTreeSet::new());
    let v4_rel_id = if let Some(acts) = &dom_v4_acts {
        let rel = bb.relativize_packed(acts, packed);
        let id = built.relative.action_sets.iter().position(|s| s == &rel)?;
        Some(u32::try_from(id).ok()?)
    } else {
        None
    };
    let v6_rel_id = if let Some(acts) = &dom_v6_acts {
        let rel = bb.relativize_packed(acts, packed);
        let id = built.relative.action_sets.iter().position(|s| s == &rel)?;
        Some(u32::try_from(id).ok()?)
    } else {
        None
    };
    Some((
        built.relative,
        v4_nh_groups,
        v6_nh_groups,
        v4_rel_id,
        v6_rel_id,
    ))
}

/// Fast-path [`VrfFib`] compilation reusing a precompiled [`RemoteBaseFib`] when `packed`
/// shares a uniform-per-family `shared_remote` slice and all device-local entries fit cleanly
/// into the local connected/static overlay without altering the shared trie topology.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn try_build_vrf_fib_from_remote_base(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    local_ips: &BTreeSet<IpAddr>,
    remote_bases: &FxHashMap<usize, Option<RemoteBaseFib>>,
) -> Option<VrfFib> {
    let remote = packed.shared_remote().as_ref();
    if remote.len() < 64 {
        return None;
    }
    let base = remote_bases.get(&(remote.as_ptr() as usize))?.as_ref()?;
    let (local_v4_conn, local_v6_conn) = collect_local_connected_ifaces(packed, arena);

    let mut dom_v4_acts: Option<Vec<PackedFibAction>> = None;
    for &nh_group in &base.v4_nh_groups {
        let acts = resolve_remote_nh_group_via_local_connected(
            packed,
            arena,
            nh_group,
            &local_v4_conn,
            &local_v6_conn,
        )?;
        match &dom_v4_acts {
            None => dom_v4_acts = Some(acts),
            Some(prev) if *prev == acts => {}
            Some(_) => return None,
        }
    }
    let mut dom_v6_acts: Option<Vec<PackedFibAction>> = None;
    for &nh_group in &base.v6_nh_groups {
        let acts = resolve_remote_nh_group_via_local_connected(
            packed,
            arena,
            nh_group,
            &local_v4_conn,
            &local_v6_conn,
        )?;
        match &dom_v6_acts {
            None => dom_v6_acts = Some(acts),
            Some(prev) if *prev == acts => {}
            Some(_) => return None,
        }
    }

    let mut binding_builder = BindingBuilder::new(local_ips);
    if let (Some(id), Some(acts)) = (base.v4_rel_id, &dom_v4_acts) {
        let rel = binding_builder.relativize_packed(acts, packed);
        if base.relative.action_sets.get(id as usize) != Some(&rel) {
            return None;
        }
    }
    if let (Some(id), Some(acts)) = (base.v6_rel_id, &dom_v6_acts) {
        let rel = binding_builder.relativize_packed(acts, packed);
        if base.relative.action_sets.get(id as usize) != Some(&rel) {
            return None;
        }
    }

    let in_base_trie = |prefix: IpPrefix| -> bool {
        match prefix {
            IpPrefix::V4(v4) => base.v4_rel_id.is_some_and(|id| {
                let c = v4.canonical();
                base.relative
                    .v4
                    .contains_exact_v4(c.network().to_bits(), c.prefix_len(), id)
            }),
            IpPrefix::V6(v6) => base.v6_rel_id.is_some_and(|id| {
                let c = v6.canonical();
                base.relative
                    .v6
                    .contains_exact_v6(c.network().to_bits(), c.prefix_len(), id)
            }),
        }
    };

    let local_entries = packed.local_entries();
    let shadowed = packed.shadowed_remote();
    let mut covered_shadowed = 0usize;
    let mut local_action_sets: Vec<Vec<FibAction>> = Vec::new();
    let mut local_action_intern: FxHashMap<Vec<FibAction>, u32> = FxHashMap::default();
    let mut local_connected_v4: Vec<(Ipv4Prefix, u32)> = Vec::new();
    let mut local_connected_v6: Vec<(Ipv6Prefix, u32)> = Vec::new();
    let mut non_dom_static_v4 = 0usize;
    let mut non_dom_static_v6 = 0usize;

    let mut i = 0usize;
    while i < local_entries.len() {
        let pid = local_entries[i].prefix;
        let start = i;
        i += 1;
        while i < local_entries.len() && local_entries[i].prefix == pid {
            i += 1;
        }
        let group = &local_entries[start..i];
        let prefix = arena.prefixes.get(pid)?;
        let is_shadowed = shadowed.binary_search(&pid).is_ok();

        if is_overridden_by_local(prefix, local_ips) {
            let is_connected_host = group.iter().all(|e| {
                e.protocol() == crate::rib::RouteProtocol::Connected
                    || arena.next_hop_groups.get(e.nh_group).is_some_and(|g| {
                        !g.is_empty()
                            && g.iter()
                                .all(|nh| matches!(nh, CompactNextHop::Connected { .. }))
                    })
            });
            if is_connected_host {
                if is_shadowed {
                    if !in_base_trie(prefix) {
                        return None;
                    }
                    covered_shadowed += 1;
                } else if !in_base_trie(prefix) {
                    // Only safe to omit from the shared trie when no peer host route
                    // exists in the same /16 (v4) or /64 (v6) block.
                    let has_peer = match prefix {
                        IpPrefix::V4(v4) => {
                            let block_hi = v4.canonical().network().to_bits() & 0xFFFF_0000;
                            let mut found = false;
                            let _ = base.relative.v4.query_v4_constrained(block_hi, 16, |p, _| {
                                if p.prefix_len() == 32 && p != v4.canonical() {
                                    found = true;
                                    return false;
                                }
                                true
                            });
                            found
                        }
                        IpPrefix::V6(_) => base.relative.v6.len > 0,
                    };
                    if has_peer {
                        return None;
                    }
                }
            } else if is_shadowed {
                return None;
            }
            continue;
        }

        let mut acts: Vec<PackedFibAction> = Vec::new();
        let mut all_connected = true;
        for entry in group {
            let entry_nhs = arena.next_hop_groups.get(entry.nh_group)?;
            for &nh in entry_nhs {
                if let CompactNextHop::Connected { iface } = nh {
                    acts.push(PackedFibAction::DeliverToSubnet { iface });
                } else {
                    all_connected = false;
                }
            }
        }
        if !all_connected {
            acts.clear();
            for entry in group {
                let resolved = resolve_remote_nh_group_via_local_connected(
                    packed,
                    arena,
                    entry.nh_group,
                    &local_v4_conn,
                    &local_v6_conn,
                )?;
                acts.extend(resolved);
            }
        }
        if acts.is_empty() {
            if is_shadowed {
                return None;
            }
            continue;
        }
        sort_and_dedup_packed_actions(&mut acts, packed);
        if all_connected {
            let needs_base_entry = match prefix {
                IpPrefix::V4(_) => base.v4_rel_id.is_some(),
                IpPrefix::V6(_) => base.v6_rel_id.is_some(),
            };
            if needs_base_entry && !in_base_trie(prefix) {
                return None;
            }
            if is_shadowed {
                covered_shadowed += 1;
            }
            let concrete: Vec<FibAction> = acts.iter().map(|&a| a.to_concrete(packed)).collect();
            let local_id =
                intern_action_set(&mut local_action_sets, &mut local_action_intern, concrete);
            match prefix {
                IpPrefix::V4(v4) => local_connected_v4.push((v4.canonical(), local_id)),
                IpPrefix::V6(v6) => local_connected_v6.push((v6.canonical(), local_id)),
            }
        } else {
            let matches_dom = match prefix {
                IpPrefix::V4(_) => dom_v4_acts.as_ref() == Some(&acts),
                IpPrefix::V6(_) => dom_v6_acts.as_ref() == Some(&acts),
            };
            if matches_dom {
                // Masked-base dynamic override (e.g. base device's connected prefix seen
                // as a remote route on sibling devices): already present in base trie.
                if !in_base_trie(prefix) {
                    return None;
                }
                if is_shadowed {
                    covered_shadowed += 1;
                }
            } else {
                let is_static = group
                    .iter()
                    .all(|e| e.protocol() == crate::rib::RouteProtocol::Static);
                if !is_static || is_shadowed {
                    return None;
                }
                let concrete: Vec<FibAction> =
                    acts.iter().map(|&a| a.to_concrete(packed)).collect();
                let local_id =
                    intern_action_set(&mut local_action_sets, &mut local_action_intern, concrete);
                match prefix {
                    IpPrefix::V4(v4) => {
                        non_dom_static_v4 += 1;
                        if non_dom_static_v4 > MAX_LOCAL_STATIC_OVERLAY {
                            return None;
                        }
                        local_connected_v4.push((v4.canonical(), local_id));
                    }
                    IpPrefix::V6(v6) => {
                        non_dom_static_v6 += 1;
                        if non_dom_static_v6 > MAX_LOCAL_STATIC_OVERLAY {
                            return None;
                        }
                        local_connected_v6.push((v6.canonical(), local_id));
                    }
                }
            }
        }
    }

    if covered_shadowed != shadowed.len() {
        return None;
    }

    local_connected_v4.sort_unstable_by_key(|&(pfx, _)| pfx);
    local_connected_v6.sort_unstable_by_key(|&(pfx, _)| pfx);
    let resolved_action_sets =
        resolve_relative_action_sets(&base.relative, &binding_builder.binding);
    Some(VrfFib {
        vrf: packed.vrf().to_string(),
        relative: Arc::clone(&base.relative),
        binding: binding_builder.binding,
        resolved_action_sets,
        local_action_sets,
        local_connected_v4,
        local_connected_v6,
    })
}

/// Compiles per-VRF FIBs for a device directly from [`PackedVrfRib`]s and [`RouteArena`]
/// using precompiled remote-base tries plus a per-thread deduplication cache.
pub(crate) fn compile_device_fibs_from_packed_with_remote_bases(
    config: &NeutralConfig,
    packed_ribs: &BTreeMap<String, PackedVrfRib>,
    arena: &RouteArena,
    remote_bases: &FxHashMap<usize, Option<RemoteBaseFib>>,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    let local_ips_by_vrf = collect_device_local_ips(config);
    let empty = BTreeSet::new();
    let mut fibs = BTreeMap::new();
    for (vrf, packed) in packed_ribs {
        let local_ips = local_ips_by_vrf.get(vrf).unwrap_or(&empty);
        fibs.insert(
            vrf.clone(),
            VrfFib::from_packed_rib_with_remote_bases(
                packed,
                arena,
                local_ips,
                remote_bases,
                cache,
            ),
        );
    }
    fibs
}

/// Compiles per-VRF FIBs for a device directly from [`PackedVrfRib`]s and [`RouteArena`]
/// while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_device_fibs_from_packed_shared(
    config: &NeutralConfig,
    packed_ribs: &BTreeMap<String, PackedVrfRib>,
    arena: &RouteArena,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    let local_ips_by_vrf = collect_device_local_ips(config);
    let empty = BTreeSet::new();
    let mut fibs = BTreeMap::new();
    for (vrf, packed) in packed_ribs {
        let local_ips = local_ips_by_vrf.get(vrf).unwrap_or(&empty);
        fibs.insert(
            vrf.clone(),
            VrfFib::from_packed_rib_shared(packed, arena, local_ips, cache),
        );
    }
    fibs
}

/// Compiles per-VRF FIBs for a [`HostEndpoint`] directly from [`PackedVrfRib`]s and
/// [`RouteArena`] while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_host_fibs_from_packed_shared(
    host: &HostEndpoint,
    packed_ribs: &BTreeMap<String, PackedVrfRib>,
    arena: &RouteArena,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    let local_ips = collect_host_local_ips(host);
    let mut fibs = BTreeMap::new();
    for (vrf, packed) in packed_ribs {
        fibs.insert(
            vrf.clone(),
            VrfFib::from_packed_rib_shared(packed, arena, &local_ips, cache),
        );
    }
    fibs
}

fn build_relative_fib_components_from_packed(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    local_ips: &BTreeSet<IpAddr>,
) -> BuiltRelativeFib {
    let index = PackedRibIndex::new(packed, arena);
    let binding_builder = BindingBuilder::new(local_ips);

    let mut packed_sets: Vec<Vec<PackedFibAction>> = Vec::new();
    let mut packed_intern: FxHashMap<Vec<PackedFibAction>, u32> = FxHashMap::default();
    let mut nh_group_cache: FxHashMap<NextHopGroupId, Option<u32>> = FxHashMap::default();
    let mut ip_cache: FxHashMap<IpAddr, Option<(IpPrefix, u32)>> = FxHashMap::default();
    let mut action_buf: Vec<PackedFibAction> = Vec::new();
    let mut classified = ClassifiedPrefixes::with_v4_capacity(index.grouped.len());

    for &(prefix, entries) in &index.grouped {
        if is_overridden_by_local(prefix, local_ips) {
            let is_connected_host = !entries.is_empty()
                && entries.iter().all(|e| {
                    e.protocol() == crate::rib::RouteProtocol::Connected
                        || arena.next_hop_groups.get(e.nh_group).is_some_and(|nhs| {
                            !nhs.is_empty()
                                && nhs
                                    .iter()
                                    .all(|nh| matches!(nh, CompactNextHop::Connected { .. }))
                        })
                });
            if is_connected_host {
                classified.push_connected_host(prefix);
            }
            continue;
        }
        let packed_id = resolve_or_intern_packed_prefix_actions(
            &index,
            packed,
            arena,
            prefix,
            entries,
            &mut packed_sets,
            &mut packed_intern,
            &mut nh_group_cache,
            &mut ip_cache,
            &mut action_buf,
        );
        if packed_id == NO_VALUE {
            continue;
        }
        let actions = &packed_sets[packed_id as usize];
        if actions
            .iter()
            .all(|a| matches!(a, PackedFibAction::DeliverToSubnet { .. }))
        {
            let concrete_local: Vec<FibAction> =
                actions.iter().map(|&a| a.to_concrete(packed)).collect();
            classified.push_connected_subnet(prefix, concrete_local);
        } else {
            let is_static = !entries.is_empty()
                && entries
                    .iter()
                    .all(|e| e.protocol() == crate::rib::RouteProtocol::Static);
            classified.push_non_local(prefix, packed_id, is_static);
        }
    }

    classified.finalize(
        binding_builder,
        |bb, id| bb.relativize_packed(&packed_sets[id as usize], packed),
        |id| {
            packed_sets[id as usize]
                .iter()
                .map(|&a| a.to_concrete(packed))
                .collect()
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn try_resolve_single_packed_entry_action_id(
    index: &PackedRibIndex<'_>,
    packed: &PackedVrfRib,
    arena: &RouteArena,
    prefix: IpPrefix,
    entry: PackedRibEntry,
    packed_sets: &mut Vec<Vec<PackedFibAction>>,
    packed_intern: &mut FxHashMap<Vec<PackedFibAction>, u32>,
    nh_group_cache: &mut FxHashMap<NextHopGroupId, Option<u32>>,
    ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, u32)>>,
) -> Option<u32> {
    let nh_group_id = entry.nh_group;
    let cached_group = *nh_group_cache.entry(nh_group_id).or_insert_with(|| {
        let nhs = arena.next_hop_groups.get(nh_group_id)?;
        if nhs.iter().any(|nh| matches!(nh, CompactNextHop::Ip { .. })) {
            return None;
        }
        if nhs.is_empty() {
            return Some(NO_VALUE);
        }
        let mut acts = Vec::with_capacity(nhs.len());
        for &nh in nhs {
            if let Some(act) = non_recursive_compact_nh_to_action(packed, nh) {
                acts.push(act);
            }
        }
        if acts.is_empty() {
            return Some(NO_VALUE);
        }
        sort_and_dedup_packed_actions(&mut acts, packed);
        Some(intern_action_set(packed_sets, packed_intern, acts))
    });
    if let Some(id) = cached_group {
        return Some(id);
    }
    // Fast path for a single recursive CompactNextHop::Ip entry (e.g. iBGP routes).
    if let Some(&[CompactNextHop::Ip { neighbor }]) = arena.next_hop_groups.get(nh_group_id)
        && let Some(&address) = packed.neighbors().get(usize::from(neighbor.0))
    {
        let cached = *ip_cache.entry(address).or_insert_with(|| {
            resolve_packed_direct_ip_actions(index, packed, arena, address).map(
                |(matched, mut acts)| {
                    sort_and_dedup_packed_actions(&mut acts, packed);
                    let id = if acts.is_empty() {
                        NO_VALUE
                    } else {
                        intern_action_set(packed_sets, packed_intern, acts)
                    };
                    (matched, id)
                },
            )
        });
        if let Some((matched, id)) = cached
            && matched != prefix
        {
            return Some(id);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_or_intern_packed_prefix_actions(
    index: &PackedRibIndex<'_>,
    packed: &PackedVrfRib,
    arena: &RouteArena,
    prefix: IpPrefix,
    entries: &[PackedRibEntry],
    packed_sets: &mut Vec<Vec<PackedFibAction>>,
    packed_intern: &mut FxHashMap<Vec<PackedFibAction>, u32>,
    nh_group_cache: &mut FxHashMap<NextHopGroupId, Option<u32>>,
    ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, u32)>>,
    action_buf: &mut Vec<PackedFibAction>,
) -> u32 {
    if entries.len() == 1
        && let Some(id) = try_resolve_single_packed_entry_action_id(
            index,
            packed,
            arena,
            prefix,
            entries[0],
            packed_sets,
            packed_intern,
            nh_group_cache,
            ip_cache,
        )
    {
        return id;
    }

    action_buf.clear();
    for entry in entries {
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            if let Some(act) = non_recursive_compact_nh_to_action(packed, nh) {
                action_buf.push(act);
            } else if let CompactNextHop::Ip { neighbor } = nh
                && let Some(&address) = packed.neighbors().get(usize::from(neighbor.0))
            {
                let cached = *ip_cache.entry(address).or_insert_with(|| {
                    resolve_packed_direct_ip_actions(index, packed, arena, address).map(
                        |(matched, mut acts)| {
                            sort_and_dedup_packed_actions(&mut acts, packed);
                            let id = if acts.is_empty() {
                                NO_VALUE
                            } else {
                                intern_action_set(packed_sets, packed_intern, acts)
                            };
                            (matched, id)
                        },
                    )
                });
                if let Some((matched, id)) = cached
                    && matched != prefix
                {
                    if id != NO_VALUE {
                        action_buf.extend_from_slice(&packed_sets[id as usize]);
                    }
                } else {
                    let mut visited = [prefix; MAX_RECURSION_DEPTH + 2];
                    resolve_packed_recursive_ip(
                        index,
                        packed,
                        arena,
                        address,
                        0,
                        &mut visited,
                        1,
                        action_buf,
                    );
                }
            }
        }
    }
    if action_buf.is_empty() {
        return NO_VALUE;
    }
    sort_and_dedup_packed_actions(action_buf, packed);
    if let Some(&id) = packed_intern.get(action_buf.as_slice()) {
        return id;
    }
    intern_action_set(packed_sets, packed_intern, action_buf.clone())
}

fn non_recursive_compact_nh_to_action(
    packed: &PackedVrfRib,
    nh: CompactNextHop,
) -> Option<PackedFibAction> {
    match nh {
        CompactNextHop::Connected { iface } => Some(PackedFibAction::DeliverToSubnet { iface }),
        CompactNextHop::Forward { iface, neighbor } => {
            let arp_ip = if neighbor.is_none() {
                None
            } else {
                packed.neighbors().get(usize::from(neighbor.0)).copied()
            };
            Some(PackedFibAction::Forward { iface, arp_ip })
        }
        CompactNextHop::Discard => Some(PackedFibAction::DropNullRoute),
        CompactNextHop::NextVrf { vrf } => Some(PackedFibAction::NextVrf { vrf }),
        CompactNextHop::Ip { .. } => None,
    }
}

fn resolve_packed_direct_ip_actions(
    index: &PackedRibIndex<'_>,
    packed: &PackedVrfRib,
    arena: &RouteArena,
    address: IpAddr,
) -> Option<(IpPrefix, Vec<PackedFibAction>)> {
    let (matched, entries) = index.longest_prefix_match(address)?;
    for entry in entries {
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            if let CompactNextHop::Ip { neighbor } = nh
                && packed.neighbors().get(usize::from(neighbor.0)).is_some()
            {
                return None;
            }
        }
    }
    let mut acts = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            match nh {
                CompactNextHop::Connected { iface } => {
                    acts.push(PackedFibAction::Forward {
                        iface,
                        arp_ip: Some(address),
                    });
                }
                CompactNextHop::Forward { iface, neighbor } => {
                    let arp_ip = if neighbor.is_none() {
                        Some(address)
                    } else if let Some(&nh_ip) = packed.neighbors().get(usize::from(neighbor.0)) {
                        Some(nh_ip)
                    } else {
                        Some(address)
                    };
                    acts.push(PackedFibAction::Forward { iface, arp_ip });
                }
                CompactNextHop::Discard => acts.push(PackedFibAction::DropNullRoute),
                CompactNextHop::NextVrf { vrf } => acts.push(PackedFibAction::NextVrf { vrf }),
                CompactNextHop::Ip { .. } => {}
            }
        }
    }
    Some((matched, acts))
}

#[allow(clippy::too_many_arguments)]
fn resolve_packed_recursive_ip(
    index: &PackedRibIndex<'_>,
    packed: &PackedVrfRib,
    arena: &RouteArena,
    target_ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
    out: &mut Vec<PackedFibAction>,
) {
    if depth >= MAX_RECURSION_DEPTH {
        return;
    }
    let Some((matched_prefix, entries)) = index.longest_prefix_match(target_ip) else {
        return;
    };
    if visited[..visited_len].contains(&matched_prefix) {
        return;
    }
    visited[visited_len] = matched_prefix;
    for entry in entries {
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            match nh {
                CompactNextHop::Connected { iface } => {
                    out.push(PackedFibAction::Forward {
                        iface,
                        arp_ip: Some(target_ip),
                    });
                }
                CompactNextHop::Forward { iface, neighbor } => {
                    let arp_ip = if neighbor.is_none() {
                        Some(target_ip)
                    } else if let Some(&nh_ip) = packed.neighbors().get(usize::from(neighbor.0)) {
                        Some(nh_ip)
                    } else {
                        Some(target_ip)
                    };
                    out.push(PackedFibAction::Forward { iface, arp_ip });
                }
                CompactNextHop::Discard => out.push(PackedFibAction::DropNullRoute),
                CompactNextHop::NextVrf { vrf } => out.push(PackedFibAction::NextVrf { vrf }),
                CompactNextHop::Ip { neighbor } => {
                    if let Some(&address) = packed.neighbors().get(usize::from(neighbor.0)) {
                        resolve_packed_recursive_ip(
                            index,
                            packed,
                            arena,
                            address,
                            depth + 1,
                            visited,
                            visited_len + 1,
                            out,
                        );
                    }
                }
            }
        }
    }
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

fn lookup_bdd_action_set<'a>(
    set_id: u32,
    resolved_sets: &'a [Vec<FibAction>],
    local_sets: &'a [Vec<FibAction>],
) -> &'a [FibAction] {
    let idx = set_id as usize;
    if idx < resolved_sets.len() {
        &resolved_sets[idx]
    } else if idx < resolved_sets.len() + local_sets.len() {
        &local_sets[idx - resolved_sets.len()]
    } else {
        &ACCEPT_ACTIONS
    }
}

fn compile_trie_bdd_partition(
    trie: &PrefixTrie,
    resolved_sets: &[Vec<FibAction>],
    local_sets: &[Vec<FibAction>],
    is_v6: bool,
    arena: &mut BddArena,
) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
    let root_entries = eval_trie_bdd(arena, trie, 0, 0, None)?;
    let mut no_route = BddId::FALSE;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();

    for (opt_id, raw_bdd) in root_entries {
        let wrapped = arena.conj_var_above(VAR_IP_VERSION, is_v6, raw_bdd)?;
        if let Some(set_id) = opt_id {
            for action in lookup_bdd_action_set(set_id, resolved_sets, local_sets) {
                if let Some(slot) = by_action.get_mut(action) {
                    *slot = arena.or(*slot, wrapped)?;
                } else {
                    by_action.insert(action.clone(), wrapped);
                }
            }
        } else {
            no_route = wrapped;
        }
    }

    Ok((by_action.into_iter().collect(), no_route))
}

fn wrap_unary_trie_bdd(
    arena: &mut BddArena,
    entries: &mut Vec<(Option<u32>, BddId)>,
    var: u16,
    effective: Option<u32>,
    child_is_right: bool,
) -> Result<(), BddLimitError> {
    let mut found_effective = false;
    for (k, bdd) in entries.iter_mut() {
        if *k == effective {
            found_effective = true;
            *bdd = if child_is_right {
                arena.mk_above(var, BddId::TRUE, *bdd)?
            } else {
                arena.mk_above(var, *bdd, BddId::TRUE)?
            };
        } else {
            *bdd = if child_is_right {
                arena.mk_above(var, BddId::FALSE, *bdd)?
            } else {
                arena.mk_above(var, *bdd, BddId::FALSE)?
            };
        }
    }
    if !found_effective {
        let bdd = if child_is_right {
            arena.mk_above(var, BddId::TRUE, BddId::FALSE)?
        } else {
            arena.mk_above(var, BddId::FALSE, BddId::TRUE)?
        };
        let pos = entries.partition_point(|&(k, _)| k < effective);
        entries.insert(pos, (effective, bdd));
    }
    Ok(())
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

    let var = HeaderSpace::dst_ip_var(u16::from(bit_pos));
    if c0 == NO_CHILD {
        let mut right = eval_trie_bdd(arena, trie, c1 as usize, bit_pos + 1, effective)?;
        wrap_unary_trie_bdd(arena, &mut right, var, effective, true)?;
        return Ok(right);
    }
    if c1 == NO_CHILD {
        let mut left = eval_trie_bdd(arena, trie, c0 as usize, bit_pos + 1, effective)?;
        wrap_unary_trie_bdd(arena, &mut left, var, effective, false)?;
        return Ok(left);
    }

    let left = eval_trie_bdd(arena, trie, c0 as usize, bit_pos + 1, effective)?;
    let right = eval_trie_bdd(arena, trie, c1 as usize, bit_pos + 1, effective)?;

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

        // Dominant-remote shadowing inserts Connected 198.51.100.0/30 into the shared v4 trie
        // (alongside 0.0.0.0/0 and 10.0.0.0/16) while local_connected_v4 overrides it losslessly.
        // Static-only IPv6 routes are kept in the per-VRF local overlay so they never defeat
        // SharedFibCache deduplication of the shared IPv4 trie.
        assert_eq!(fib.relative_fib().v4_entry_count(), 3);
        assert_eq!(fib.relative_fib().v6_entry_count(), 0);
        assert_eq!(fib.relative_fib().collect_v4_entries().len(), 3);
        assert_eq!(fib.relative_fib().collect_v6_entries().len(), 0);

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

    fn v4_pfx(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
    }

    fn v6_pfx(s: &str, len: u8) -> IpPrefix {
        IpPrefix::V6(Ipv6Prefix::new(s.parse().expect("valid v6"), len).expect("valid v6 prefix"))
    }

    fn make_route(
        prefix: IpPrefix,
        protocol: RouteProtocol,
        ad: u8,
        metric: u32,
        next_hop: RibNextHop,
        tag: Option<u32>,
    ) -> RibRoute {
        RibRoute {
            prefix,
            protocol,
            admin_distance: ad,
            metric,
            next_hop,
            tag,
        }
    }

    #[test]
    fn from_packed_rib_shared_matches_from_rib_shared_all_variants() {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();

        // Connected IPv4 & IPv6 subnets
        let p_conn_v4 = v4_pfx(192, 0, 2, 0, 30);
        routes.insert(
            p_conn_v4,
            vec![make_route(
                p_conn_v4,
                RouteProtocol::Connected,
                0,
                0,
                RibNextHop::Connected {
                    interface: "Ethernet0".to_string(),
                },
                None,
            )],
        );
        let p_conn_v4_b = v4_pfx(198, 51, 100, 0, 30);
        routes.insert(
            p_conn_v4_b,
            vec![make_route(
                p_conn_v4_b,
                RouteProtocol::Connected,
                0,
                0,
                RibNextHop::Connected {
                    interface: "Ethernet1".to_string(),
                },
                None,
            )],
        );
        let p_conn_v6 = v6_pfx("2001:db8:1::", 64);
        routes.insert(
            p_conn_v6,
            vec![make_route(
                p_conn_v6,
                RouteProtocol::Connected,
                0,
                0,
                RibNextHop::Connected {
                    interface: "Ethernet0".to_string(),
                },
                None,
            )],
        );

        // Local /32 and /128 in RIB that should be overridden by local_ips
        let p_local_v4 = v4_pfx(10, 255, 0, 1, 32);
        routes.insert(
            p_local_v4,
            vec![make_route(
                p_local_v4,
                RouteProtocol::Connected,
                0,
                0,
                RibNextHop::Connected {
                    interface: "Loopback0".to_string(),
                },
                None,
            )],
        );
        let p_local_v6 = v6_pfx("2001:db8::1", 128);
        routes.insert(
            p_local_v6,
            vec![make_route(
                p_local_v6,
                RouteProtocol::Connected,
                0,
                0,
                RibNextHop::Connected {
                    interface: "Loopback0".to_string(),
                },
                None,
            )],
        );

        // Static Interface-only, InterfaceAndIp, Discard, NextVrf (IPv4 + IPv6)
        let p_iface_only = v4_pfx(10, 1, 0, 0, 24);
        routes.insert(
            p_iface_only,
            vec![make_route(
                p_iface_only,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Interface {
                    interface: "Tunnel0".to_string(),
                },
                None,
            )],
        );
        let p_iface_ip = v4_pfx(10, 2, 0, 0, 24);
        routes.insert(
            p_iface_ip,
            vec![make_route(
                p_iface_ip,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::InterfaceAndIp {
                    interface: "Ethernet0".to_string(),
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                },
                None,
            )],
        );
        let p_discard_v4 = v4_pfx(10, 99, 0, 0, 16);
        routes.insert(
            p_discard_v4,
            vec![make_route(
                p_discard_v4,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Discard,
                None,
            )],
        );
        let p_discard_v6 = v6_pfx("2001:db8:dead::", 48);
        routes.insert(
            p_discard_v6,
            vec![make_route(
                p_discard_v6,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Discard,
                None,
            )],
        );
        let p_next_vrf_v4 = v4_pfx(172, 16, 0, 0, 16);
        routes.insert(
            p_next_vrf_v4,
            vec![make_route(
                p_next_vrf_v4,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::NextVrf {
                    vrf: "TENANT_A".to_string(),
                },
                None,
            )],
        );
        let p_next_vrf_v6 = v6_pfx("2001:db8:cafe::", 48);
        routes.insert(
            p_next_vrf_v6,
            vec![make_route(
                p_next_vrf_v6,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::NextVrf {
                    vrf: "TENANT_B".to_string(),
                },
                None,
            )],
        );

        // ECMP: same metadata (single PackedRibEntry with multi-NH group)
        let p_ecmp_same_meta = v4_pfx(10, 10, 0, 0, 16);
        routes.insert(
            p_ecmp_same_meta,
            vec![
                make_route(
                    p_ecmp_same_meta,
                    RouteProtocol::Ospf,
                    110,
                    20,
                    RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
                    },
                    None,
                ),
                make_route(
                    p_ecmp_same_meta,
                    RouteProtocol::Ospf,
                    110,
                    20,
                    RibNextHop::InterfaceAndIp {
                        interface: "Ethernet0".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                    },
                    None,
                ),
            ],
        );

        // ECMP: distinct metadata (multiple PackedRibEntry rows for the SAME PrefixId)
        let p_ecmp_multi_entry = v4_pfx(10, 11, 0, 0, 16);
        routes.insert(
            p_ecmp_multi_entry,
            vec![
                make_route(
                    p_ecmp_multi_entry,
                    RouteProtocol::Static,
                    1,
                    10,
                    RibNextHop::InterfaceAndIp {
                        interface: "Ethernet0".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                    },
                    Some(100),
                ),
                make_route(
                    p_ecmp_multi_entry,
                    RouteProtocol::Static,
                    1,
                    10,
                    RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
                    },
                    Some(200),
                ),
            ],
        );

        // Recursive IPv4: 1-hop via Connected, 1-hop via Interface, 1-hop via Discard, 1-hop via NextVrf
        let p_rec_conn = v4_pfx(10, 20, 0, 0, 24);
        routes.insert(
            p_rec_conn,
            vec![make_route(
                p_rec_conn,
                RouteProtocol::Ibgp,
                200,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                },
                None,
            )],
        );
        let p_rec_iface = v4_pfx(10, 21, 0, 0, 24);
        routes.insert(
            p_rec_iface,
            vec![make_route(
                p_rec_iface,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5)),
                },
                None,
            )],
        );
        let p_rec_discard = v4_pfx(10, 22, 0, 0, 24);
        routes.insert(
            p_rec_discard,
            vec![make_route(
                p_rec_discard,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 99, 1, 1)),
                },
                None,
            )],
        );
        let p_rec_next_vrf = v4_pfx(10, 23, 0, 0, 24);
        routes.insert(
            p_rec_next_vrf,
            vec![make_route(
                p_rec_next_vrf,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(172, 16, 5, 5)),
                },
                None,
            )],
        );

        // Multi-hop recursive IPv4 chain: 10.30.0.0/24 -> 10.20.0.1 -> 192.0.2.2 (Connected)
        let p_rec_multihop = v4_pfx(10, 30, 0, 0, 24);
        routes.insert(
            p_rec_multihop,
            vec![make_route(
                p_rec_multihop,
                RouteProtocol::Ibgp,
                200,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
                },
                None,
            )],
        );

        // Recursive IPv4 resolving to ECMP prefix (10.10.0.0/16)
        let p_rec_ecmp = v4_pfx(10, 31, 0, 0, 24);
        routes.insert(
            p_rec_ecmp,
            vec![make_route(
                p_rec_ecmp,
                RouteProtocol::Ibgp,
                200,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 10, 5, 5)),
                },
                None,
            )],
        );

        // Recursive IPv6: 1-hop via Connected
        let p_rec_v6 = v6_pfx("2001:db8:20::", 48);
        routes.insert(
            p_rec_v6,
            vec![make_route(
                p_rec_v6,
                RouteProtocol::Ibgp,
                200,
                0,
                RibNextHop::Ip {
                    address: "2001:db8:1::2".parse().expect("valid v6"),
                },
                None,
            )],
        );

        // Cycle guard: mutual cycle (10.40.0.0/24 -> 10.41.0.1 -> 10.40.0.1) + self-loop
        let p_cyc_a = v4_pfx(10, 40, 0, 0, 24);
        let p_cyc_b = v4_pfx(10, 41, 0, 0, 24);
        let p_self_loop = v4_pfx(10, 42, 0, 0, 24);
        routes.insert(
            p_cyc_a,
            vec![make_route(
                p_cyc_a,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 41, 0, 1)),
                },
                None,
            )],
        );
        routes.insert(
            p_cyc_b,
            vec![make_route(
                p_cyc_b,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 40, 0, 1)),
                },
                None,
            )],
        );
        routes.insert(
            p_self_loop,
            vec![make_route(
                p_self_loop,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)),
                },
                None,
            )],
        );

        // Unresolvable recursive IP (no matching route)
        let p_unresolvable = v4_pfx(10, 50, 0, 0, 24);
        routes.insert(
            p_unresolvable,
            vec![make_route(
                p_unresolvable,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
                },
                None,
            )],
        );

        // Depth-limit guard chain exceeding MAX_RECURSION_DEPTH (18 hops)
        for hop in 0u8..18 {
            let pfx = v4_pfx(10, 60, hop, 0, 24);
            let next_ip = if hop == 17 {
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
            } else {
                IpAddr::V4(Ipv4Addr::new(10, 60, hop + 1, 1))
            };
            routes.insert(
                pfx,
                vec![make_route(
                    pfx,
                    RouteProtocol::Static,
                    1,
                    0,
                    RibNextHop::Ip { address: next_ip },
                    None,
                )],
            );
        }

        let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        let mut arena = RouteArena::new();
        let packed = rib.to_packed(&mut arena);
        let unpacked_rib = packed.to_vrf_rib(&arena);

        let local_ips = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V6("2001:db8::1".parse().expect("valid v6")),
        ]);

        let mut cache_rib = SharedFibCache::new();
        let mut cache_packed = SharedFibCache::new();
        let fib_from_rib = VrfFib::from_rib_shared(&unpacked_rib, &local_ips, &mut cache_rib);
        let fib_from_packed =
            VrfFib::from_packed_rib_shared(&packed, &arena, &local_ips, &mut cache_packed);
        assert_eq!(fib_from_packed, fib_from_rib);

        // Also verify unshared constructors produce identical FIBs.
        let fib_unshared_rib = VrfFib::from_rib(&unpacked_rib, &local_ips);
        let fib_unshared_packed = VrfFib::from_packed_rib(&packed, &arena, &local_ips);
        assert_eq!(fib_unshared_packed, fib_unshared_rib);

        // Verify both share the exact same Arc<RelativeVrfFib> when interned into one cache.
        let mut shared_cache = SharedFibCache::new();
        let a = VrfFib::from_rib_shared(&unpacked_rib, &local_ips, &mut shared_cache);
        let b = VrfFib::from_packed_rib_shared(&packed, &arena, &local_ips, &mut shared_cache);
        assert_eq!(a, b);
        assert!(Arc::ptr_eq(a.relative_fib(), b.relative_fib()));
        assert_eq!(shared_cache.unique_count(), 1);

        // Spot-check key lookups.
        assert_eq!(
            fib_from_packed.lookup(IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5))),
            Some(
                &[FibAction::Forward {
                    egress_iface: "Ethernet0".to_string(),
                    arp_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                }][..]
            )
        );
        assert_eq!(
            fib_from_packed.lookup(IpAddr::V4(Ipv4Addr::new(10, 40, 0, 5))),
            None
        );
        assert_eq!(
            fib_from_packed.lookup(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 5))),
            None
        );
        assert_eq!(
            fib_from_packed.lookup(IpAddr::V4(Ipv4Addr::new(10, 60, 2, 5))),
            Some(
                &[FibAction::Forward {
                    egress_iface: "Ethernet0".to_string(),
                    arp_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
                }][..]
            )
        );
        assert_eq!(
            fib_from_packed.lookup("2001:db8:20::1".parse().expect("valid v6")),
            Some(
                &[FibAction::Forward {
                    egress_iface: "Ethernet0".to_string(),
                    arp_ip: Some("2001:db8:1::2".parse().expect("valid v6")),
                }][..]
            )
        );
    }

    #[test]
    fn compile_device_and_host_fibs_from_packed_shared_match_unpacked() {
        let mut config = NeutralConfig::new();
        let mut eth0 = hier_config_ir::NeutralInterface::new("Ethernet0");
        eth0.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 30).expect("v4"));
        config.interfaces.insert("Ethernet0".to_string(), eth0);

        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        let p_conn = v4_pfx(192, 0, 2, 0, 30);
        let p_def = v4_pfx(0, 0, 0, 0, 0);
        routes.insert(
            p_conn,
            vec![make_route(
                p_conn,
                RouteProtocol::Connected,
                0,
                0,
                RibNextHop::Connected {
                    interface: "Ethernet0".to_string(),
                },
                None,
            )],
        );
        routes.insert(
            p_def,
            vec![make_route(
                p_def,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::InterfaceAndIp {
                    interface: "Ethernet0".to_string(),
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                },
                None,
            )],
        );

        let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        let mut arena = RouteArena::new();
        let packed = rib.to_packed(&mut arena);

        let ribs = BTreeMap::from([(DEFAULT_VRF.to_string(), rib)]);
        let packed_ribs = BTreeMap::from([(DEFAULT_VRF.to_string(), packed)]);

        let mut cache_a = SharedFibCache::new();
        let mut cache_b = SharedFibCache::new();
        let dev_expected = compile_device_fibs_shared(&config, &ribs, &mut cache_a);
        let dev_actual =
            compile_device_fibs_from_packed_shared(&config, &packed_ribs, &arena, &mut cache_b);
        assert_eq!(dev_actual, dev_expected);

        let mut host = HostEndpoint::new("host-1", "eth0");
        host.ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 2), 30).expect("v4"));
        host.gateway_ipv4 = Some(Ipv4Addr::new(192, 0, 2, 1));
        let host_expected = compile_host_fibs_shared(&host, &ribs, &mut cache_a);
        let host_actual =
            compile_host_fibs_from_packed_shared(&host, &packed_ribs, &arena, &mut cache_b);
        assert_eq!(host_actual, host_expected);
    }

    #[test]
    fn symmetric_leaves_share_single_relative_fib_with_local_shadowing() {
        const LEAF_COUNT: u8 = 10;
        let mut arena = RouteArena::new();
        let mut cache = SharedFibCache::new();
        let mut fibs_from_rib: Vec<VrfFib> = Vec::with_capacity(usize::from(LEAF_COUNT));
        let mut fibs_from_packed: Vec<VrfFib> = Vec::with_capacity(usize::from(LEAF_COUNT));

        for i in 1..=LEAF_COUNT {
            let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
            let my_lan = v4_pfx(172, 16, i, 0, 24);
            let my_p2p = v4_pfx(10, 100, i, 0, 30);
            let my_lo = v4_pfx(10, 254, 0, i, 32);
            let spine_ip = IpAddr::V4(Ipv4Addr::new(10, 100, i, 1));
            let lan_gw = IpAddr::V4(Ipv4Addr::new(172, 16, i, 254));

            for (pfx, iface) in [(my_lan, "eth1"), (my_p2p, "eth0"), (my_lo, "lo0")] {
                routes.insert(
                    pfx,
                    vec![make_route(
                        pfx,
                        RouteProtocol::Connected,
                        0,
                        0,
                        RibNextHop::Connected {
                            interface: iface.to_string(),
                        },
                        None,
                    )],
                );
            }

            // 10 device-specific local static /28 routes via LAN next-hop + 1 Null0 /24
            for r in 1u8..=10 {
                let p_static = v4_pfx(192, 168, i, r * 16, 28);
                routes.insert(
                    p_static,
                    vec![make_route(
                        p_static,
                        RouteProtocol::Static,
                        1,
                        0,
                        RibNextHop::Ip { address: lan_gw },
                        None,
                    )],
                );
            }
            let p_null = v4_pfx(100, 64, i, 0, 24);
            routes.insert(
                p_null,
                vec![make_route(
                    p_null,
                    RouteProtocol::Static,
                    1,
                    0,
                    RibNextHop::Discard,
                    None,
                )],
            );

            // Remote OSPF/BGP routes for all other leaves' /24, /30, /32
            for j in 1..=LEAF_COUNT {
                if j == i {
                    continue;
                }
                for (pfx, proto, ad) in [
                    (v4_pfx(172, 16, j, 0, 24), RouteProtocol::Ebgp, 20),
                    (v4_pfx(10, 100, j, 0, 30), RouteProtocol::Ospf, 110),
                    (v4_pfx(10, 254, 0, j, 32), RouteProtocol::Ospf, 110),
                ] {
                    routes.insert(
                        pfx,
                        vec![make_route(
                            pfx,
                            proto,
                            ad,
                            20,
                            RibNextHop::InterfaceAndIp {
                                interface: "eth0".to_string(),
                                address: spine_ip,
                            },
                            None,
                        )],
                    );
                }
            }

            let local_ips = BTreeSet::from([
                IpAddr::V4(Ipv4Addr::new(172, 16, i, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 100, i, 2)),
                IpAddr::V4(Ipv4Addr::new(10, 254, 0, i)),
            ]);
            let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
            let packed = rib.to_packed(&mut arena);

            let fib_rib = VrfFib::from_rib_shared(&rib, &local_ips, &mut cache);
            let fib_packed =
                VrfFib::from_packed_rib_shared(&packed, &arena, &local_ips, &mut cache);
            assert_eq!(fib_packed, fib_rib);
            fibs_from_rib.push(fib_rib);
            fibs_from_packed.push(fib_packed);
        }

        // A branch/edge router with an UNADVERTISED /32 loopback (no peer /32s in 10.253.0.0/16)
        // must also share the EXACT SAME Arc<RelativeVrfFib> as the 10 leaves!
        {
            let mut branch_routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
            let branch_spine = IpAddr::V4(Ipv4Addr::new(10, 100, 1, 1));
            let branch_lo = v4_pfx(10, 253, 0, 1, 32);
            branch_routes.insert(
                branch_lo,
                vec![make_route(
                    branch_lo,
                    RouteProtocol::Connected,
                    0,
                    0,
                    RibNextHop::Connected {
                        interface: "Loopback0".to_string(),
                    },
                    None,
                )],
            );
            for j in 1..=LEAF_COUNT {
                for (pfx, proto, ad) in [
                    (v4_pfx(172, 16, j, 0, 24), RouteProtocol::Ebgp, 20),
                    (v4_pfx(10, 100, j, 0, 30), RouteProtocol::Ospf, 110),
                    (v4_pfx(10, 254, 0, j, 32), RouteProtocol::Ospf, 110),
                ] {
                    branch_routes.insert(
                        pfx,
                        vec![make_route(
                            pfx,
                            proto,
                            ad,
                            20,
                            RibNextHop::InterfaceAndIp {
                                interface: "GigabitEthernet0/0".to_string(),
                                address: branch_spine,
                            },
                            None,
                        )],
                    );
                }
            }
            let branch_local_ips = BTreeSet::from([IpAddr::V4(Ipv4Addr::new(10, 253, 0, 1))]);
            let branch_rib = VrfRib::from_routes_map(DEFAULT_VRF, branch_routes);
            let branch_packed = branch_rib.to_packed(&mut arena);
            let branch_vrf_fib = VrfFib::from_packed_rib_shared(
                &branch_packed,
                &arena,
                &branch_local_ips,
                &mut cache,
            );
            assert!(Arc::ptr_eq(
                fibs_from_rib[0].relative_fib(),
                branch_vrf_fib.relative_fib()
            ));
            assert_eq!(
                branch_vrf_fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 253, 0, 1))),
                Some(&[FibAction::Accept][..])
            );
        }

        // All 10 leaves + branch (from both from_rib_shared and from_packed_rib_shared) share ONE trie!
        assert_eq!(cache.unique_count(), 1);
        for fib in fibs_from_rib.iter().chain(fibs_from_packed.iter()) {
            assert!(Arc::ptr_eq(
                fibs_from_rib[0].relative_fib(),
                fib.relative_fib()
            ));
        }

        // Verify exact lookups, deduplicated entry listing, and BDD partition for every leaf.
        for (idx, fib) in fibs_from_packed.iter().enumerate() {
            let i = u8::try_from(idx + 1).expect("fits u8");
            let spine_ip = IpAddr::V4(Ipv4Addr::new(10, 100, i, 1));
            let lan_gw = IpAddr::V4(Ipv4Addr::new(172, 16, i, 254));
            let fwd_uplink = FibAction::Forward {
                egress_iface: "eth0".to_string(),
                arp_ip: Some(spine_ip),
            };
            let fwd_lan = FibAction::Forward {
                egress_iface: "eth1".to_string(),
                arp_ip: Some(lan_gw),
            };

            // Own local Accept IPs
            assert_eq!(
                fib.lookup(IpAddr::V4(Ipv4Addr::new(172, 16, i, 1))),
                Some(&[FibAction::Accept][..])
            );
            assert_eq!(
                fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 100, i, 2))),
                Some(&[FibAction::Accept][..])
            );
            assert_eq!(
                fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 254, 0, i))),
                Some(&[FibAction::Accept][..])
            );
            // Own Connected subnets
            assert_eq!(
                fib.lookup(IpAddr::V4(Ipv4Addr::new(172, 16, i, 50))),
                Some(
                    &[FibAction::DeliverToSubnet {
                        iface: "eth1".to_string()
                    }][..]
                )
            );
            assert_eq!(
                fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 100, i, 1))),
                Some(
                    &[FibAction::DeliverToSubnet {
                        iface: "eth0".to_string()
                    }][..]
                )
            );
            // Own 10 local static /28s + Null0 /24
            for r in 1u8..=10 {
                assert_eq!(
                    fib.lookup(IpAddr::V4(Ipv4Addr::new(192, 168, i, r * 16 + 5))),
                    Some(std::slice::from_ref(&fwd_lan))
                );
            }
            assert_eq!(
                fib.lookup(IpAddr::V4(Ipv4Addr::new(100, 64, i, 42))),
                Some(&[FibAction::DropNullRoute][..])
            );
            // Other leaves' /24, /30, /32 -> Forward(eth0, spine_ip); their local statics -> None
            for j in 1..=LEAF_COUNT {
                if j == i {
                    continue;
                }
                assert_eq!(
                    fib.lookup(IpAddr::V4(Ipv4Addr::new(172, 16, j, 50))),
                    Some(std::slice::from_ref(&fwd_uplink))
                );
                assert_eq!(
                    fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 100, j, 2))),
                    Some(std::slice::from_ref(&fwd_uplink))
                );
                assert_eq!(
                    fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 254, 0, j))),
                    Some(std::slice::from_ref(&fwd_uplink))
                );
                assert_eq!(fib.lookup(IpAddr::V4(Ipv4Addr::new(192, 168, j, 21))), None);
            }
            // Unrouted IP -> None
            assert_eq!(fib.lookup(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))), None);

            // ipv4_entries_most_specific_first must have zero shadowed duplicates:
            // 9*3 remote + 2 connected (/24, /30) + 10 static /28 + 1 Null0 /24 + 3 local /32 = 43
            let entries = fib.ipv4_entries_most_specific_first();
            assert_eq!(entries.len(), 43);
            let unique_pfxs: BTreeSet<Ipv4Prefix> = entries.iter().map(|&(p, _)| p).collect();
            assert_eq!(unique_pfxs.len(), entries.len());

            // BDD partition must be pairwise disjoint and match lookup() for every sample IP.
            let mut bdd_arena = BddArena::new();
            let (partition, no_route) = fib
                .compile_ipv4_bdd_partition(&mut bdd_arena)
                .expect("BDD partition");
            for a_idx in 0..partition.len() {
                let overlap_no_route = bdd_arena
                    .and(partition[a_idx].1, no_route)
                    .expect("bdd and");
                assert!(overlap_no_route.is_false());
                for b_idx in (a_idx + 1)..partition.len() {
                    let overlap = bdd_arena
                        .and(partition[a_idx].1, partition[b_idx].1)
                        .expect("bdd and");
                    assert!(overlap.is_false());
                }
            }
            let sample_ips = [
                Ipv4Addr::new(172, 16, i, 1),
                Ipv4Addr::new(172, 16, i, 50),
                Ipv4Addr::new(10, 100, i, 1),
                Ipv4Addr::new(10, 100, i, 2),
                Ipv4Addr::new(10, 254, 0, i),
                Ipv4Addr::new(192, 168, i, 21),
                Ipv4Addr::new(100, 64, i, 42),
                Ipv4Addr::new(172, 16, (i % LEAF_COUNT) + 1, 50),
                Ipv4Addr::new(10, 254, 0, (i % LEAF_COUNT) + 1),
                Ipv4Addr::new(203, 0, 113, 5),
            ];
            for ip in sample_ips {
                let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(
                    &mut bdd_arena,
                    crate::header_space::Ipv4Prefix::new(ip, 32).expect("valid v4 /32"),
                )
                .expect("ip bdd");
                let matched_actions: Vec<FibAction> = partition
                    .iter()
                    .filter(|&&(_, bdd)| !bdd_arena.and(bdd, dst_bdd).expect("and").is_false())
                    .map(|(act, _)| act.clone())
                    .collect();
                let is_no_route = !bdd_arena.and(no_route, dst_bdd).expect("and").is_false();
                match fib.lookup(IpAddr::V4(ip)) {
                    Some(expected) => {
                        assert!(!is_no_route, "unexpected no_route for {ip}");
                        assert_eq!(matched_actions.as_slice(), expected);
                    }
                    None => {
                        assert!(is_no_route, "expected no_route for {ip}");
                        assert!(matched_actions.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn vrf_fib_zero_alloc_helpers_and_ecmp_ipv6_predicates() {
        let mut cache = SharedFibCache::new();
        let mut routes = BTreeMap::new();
        let conn_v4 = v4_pfx(10, 0, 1, 0, 24);
        let remote_v4 = v4_pfx(192, 168, 0, 0, 16);
        let ecmp_v4 = v4_pfx(172, 16, 0, 0, 16);
        let v6_remote = IpPrefix::V6(
            Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 48).expect("v6"),
        );

        routes.insert(
            conn_v4,
            vec![make_route(
                conn_v4,
                RouteProtocol::Connected,
                0,
                0,
                RibNextHop::Connected {
                    interface: "eth0".to_string(),
                },
                None,
            )],
        );
        routes.insert(
            remote_v4,
            vec![make_route(
                remote_v4,
                RouteProtocol::Ospf,
                110,
                10,
                RibNextHop::InterfaceAndIp {
                    interface: "eth0".to_string(),
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
                },
                None,
            )],
        );

        let local_v4_only = BTreeSet::from([IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))]);
        let rib_single = VrfRib::from_routes_map(DEFAULT_VRF, routes.clone());
        let fib_single = VrfFib::from_rib_shared(&rib_single, &local_v4_only, &mut cache);

        assert!(!fib_single.has_ecmp());
        assert!(!fib_single.has_ipv6_entries());

        let mut shared_v4 = Vec::new();
        fib_single.for_each_shared_v4_entry(|pfx, id| {
            shared_v4.push((pfx, fib_single.resolved_action_sets()[id as usize].clone()));
        });
        assert!(shared_v4.iter().any(|(p, _)| IpPrefix::V4(*p) == remote_v4));

        let local_v4: Vec<(Ipv4Prefix, Vec<FibAction>)> = fib_single
            .local_v4_overlay_entries()
            .map(|(p, acts)| (p, acts.to_vec()))
            .collect();
        assert_eq!(local_v4.len(), 2);
        assert!(local_v4.iter().any(|(p, acts)| {
            *p == Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 1), 32).expect("v4")
                && acts == &[FibAction::Accept]
        }));

        // Add ECMP route and IPv6 route + local IPv6 address
        routes.insert(
            ecmp_v4,
            vec![
                make_route(
                    ecmp_v4,
                    RouteProtocol::Ospf,
                    110,
                    10,
                    RibNextHop::InterfaceAndIp {
                        interface: "eth0".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
                    },
                    None,
                ),
                make_route(
                    ecmp_v4,
                    RouteProtocol::Ospf,
                    110,
                    10,
                    RibNextHop::InterfaceAndIp {
                        interface: "eth0".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 3)),
                    },
                    None,
                ),
            ],
        );
        routes.insert(
            v6_remote,
            vec![make_route(
                v6_remote,
                RouteProtocol::Static,
                1,
                0,
                RibNextHop::Interface {
                    interface: "eth0".to_string(),
                },
                None,
            )],
        );
        let local_dual = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ]);
        let rib_ecmp = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        let fib_ecmp = VrfFib::from_rib_shared(&rib_ecmp, &local_dual, &mut cache);

        assert!(fib_ecmp.has_ecmp());
        assert!(fib_ecmp.has_ipv6_entries());

        let mut shared_v6 = Vec::new();
        fib_ecmp.for_each_shared_v6_entry(|pfx, _| shared_v6.push(pfx));
        assert_eq!(shared_v6.len(), 0);

        let local_v6: Vec<(Ipv6Prefix, Vec<FibAction>)> = fib_ecmp
            .local_v6_overlay_entries()
            .map(|(p, acts)| (p, acts.to_vec()))
            .collect();
        assert_eq!(local_v6.len(), 2);
        assert!(local_v6.iter().any(|(p, _)| IpPrefix::V6(*p) == v6_remote));
        assert!(
            local_v6
                .iter()
                .any(|(_, acts)| acts == &[FibAction::Accept])
        );
    }

    #[test]
    fn dual_stack_static_only_ipv6_preserves_shared_ipv4_fib_dedup() {
        let mut cache = SharedFibCache::new();
        let build_leaf = |leaf_id: u8, cache: &mut SharedFibCache| -> VrfFib {
            let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
            let v4_link = v4_pfx(10, 0, leaf_id, 0, 30);
            routes.insert(
                v4_link,
                vec![make_route(
                    v4_link,
                    RouteProtocol::Connected,
                    0,
                    0,
                    RibNextHop::Connected {
                        interface: "Eth1".to_string(),
                    },
                    None,
                )],
            );
            // Peer leaf's link subnet learned via OSPF (symmetric across the OSPF fabric).
            let other_id = if leaf_id == 1 { 2 } else { 1 };
            let other_link = v4_pfx(10, 0, other_id, 0, 30);
            routes.insert(
                other_link,
                vec![make_route(
                    other_link,
                    RouteProtocol::Ospf,
                    110,
                    20,
                    RibNextHop::InterfaceAndIp {
                        interface: "Eth1".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(10, 0, leaf_id, 1)),
                    },
                    None,
                )],
            );
            // Identical dynamic IPv4 routes pointing at leaf's uplink peer.
            for net_b in 1u8..=8 {
                let pfx = v4_pfx(172, 16, net_b, 0, 24);
                routes.insert(
                    pfx,
                    vec![make_route(
                        pfx,
                        RouteProtocol::Ospf,
                        110,
                        10,
                        RibNextHop::InterfaceAndIp {
                            interface: "Eth1".to_string(),
                            address: IpAddr::V4(Ipv4Addr::new(10, 0, leaf_id, 1)),
                        },
                        None,
                    )],
                );
            }
            // Unique per-leaf IPv6 static routes (no dynamic IPv6 routes).
            let v6_lan = v6_pfx(&format!("2001:db8:a:{leaf_id:x}::"), 64);
            routes.insert(
                v6_lan,
                vec![make_route(
                    v6_lan,
                    RouteProtocol::Connected,
                    0,
                    0,
                    RibNextHop::Connected {
                        interface: "Eth2".to_string(),
                    },
                    None,
                )],
            );
            let v6_static = v6_pfx(&format!("2001:db8:100:{leaf_id:x}::"), 64);
            let v6_nh = IpAddr::V6(
                format!("2001:db8:a:{leaf_id:x}::fe")
                    .parse()
                    .expect("valid v6 nh"),
            );
            routes.insert(
                v6_static,
                vec![make_route(
                    v6_static,
                    RouteProtocol::Static,
                    1,
                    0,
                    RibNextHop::Ip { address: v6_nh },
                    None,
                )],
            );
            let local_ips = BTreeSet::from([
                IpAddr::V4(Ipv4Addr::new(10, 0, leaf_id, 2)),
                IpAddr::V6(
                    format!("2001:db8:a:{leaf_id:x}::1")
                        .parse()
                        .expect("valid v6 local"),
                ),
            ]);
            let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
            VrfFib::from_rib_shared(&rib, &local_ips, cache)
        };

        let fib1 = build_leaf(1, &mut cache);
        let fib2 = build_leaf(2, &mut cache);
        assert!(
            Arc::ptr_eq(fib1.relative_fib(), fib2.relative_fib()),
            "static-only per-device IPv6 routes must not defeat SharedFibCache deduplication"
        );
        // Verify IPv6 static LPM lookup still resolves accurately on both leaves.
        let dst1: IpAddr = "2001:db8:100:1::42".parse().expect("v6");
        let dst2: IpAddr = "2001:db8:100:2::42".parse().expect("v6");
        assert!(fib1.lookup(dst1).is_some());
        assert!(fib1.lookup(dst2).is_none());
        assert!(fib2.lookup(dst2).is_some());
        assert!(fib2.lookup(dst1).is_none());
    }
}
