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
use std::sync::{Arc, OnceLock};

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, SwitchportMode,
};
use hier_config_topology::HostEndpoint;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{HeaderSpace, VAR_IP_VERSION};
use crate::ip_family::{IpFamily, Ipv4, Ipv6};
use crate::rib::{
    MAX_RECURSION_DEPTH, ResolvedNextHop, RibNextHop, VrfRib, lpm_by_len_masks,
    record_prefix_len_mask,
};
use crate::route_arena::{
    CompactNextHop, IfaceOrdinal, NeighborSlot, NextHopGroupId, PackedRibEntry, PackedVrfRib,
    RouteArena, VrfId,
};

mod builder;
mod lpm;
#[cfg(test)]
mod tests;
mod vrf;

use self::builder::{
    BuiltRelativeFib, best_local_connected, build_relative_fib_components,
    build_relative_fib_components_from_packed, build_remote_base_fib, compute_relative_fib_hash,
    is_shadowed_by_overlay, sort_most_specific_first, try_build_vrf_fib_from_remote_base,
};
pub use self::builder::{
    collect_device_local_ips, collect_host_local_ips, compile_device_fibs,
    compile_device_fibs_from_packed_shared, compile_device_fibs_from_packed_with_remote_bases,
    compile_device_fibs_shared, compile_host_fibs, compile_host_fibs_from_packed_shared,
    compile_host_fibs_shared,
};
pub use self::lpm::PrefixTrie;
use self::lpm::{NO_VALUE, compile_trie_bdd_partition_with_overlay};
pub use self::vrf::VrfFib;
use self::vrf::{build_bound_csr, pack_csr_action_sets};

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

/// Compact, zero-allocation bound FIB action stored in [`VrfFib`]'s flat CSR pool.
///
/// Uses `Copy` device-local [`IfaceOrdinal`] / [`VrfId`] indices into [`FibDeviceBinding`]
/// instead of heap-allocated `String`s so internal hot paths (`lookup_bound`, `has_ecmp`,
/// symbolic compilation) never allocate or clone [`FibAction`] strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompactBoundAction {
    /// Forward packet out of `binding.ifaces[iface]` toward optional `arp_ip`.
    Forward {
        /// Device-local egress interface ordinal.
        iface: IfaceOrdinal,
        /// Optional ARP/ND next-hop IP address.
        arp_ip: Option<IpAddr>,
    },
    /// Deliver packet directly to connected subnet on `binding.ifaces[iface]`.
    DeliverToSubnet {
        /// Device-local connected interface ordinal.
        iface: IfaceOrdinal,
    },
    /// Accept packet locally (destination IP belongs to this device in this VRF).
    Accept,
    /// Drop packet due to a `Null0` / discard route.
    DropNullRoute,
    /// Continue forwarding lookup in `binding.next_vrfs[vrf]`.
    NextVrf {
        /// Device-local target VRF ordinal.
        vrf: VrfId,
    },
}

const ACCEPT_COMPACT_ACTIONS: [CompactBoundAction; 1] = [CompactBoundAction::Accept];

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

    /// Binds a [`RelativeFibAction`] into a zero-allocation [`CompactBoundAction`].
    #[must_use]
    pub fn bind_relative_action(&self, action: RelativeFibAction) -> CompactBoundAction {
        match action {
            RelativeFibAction::Forward { iface, neighbor } => {
                let arp_ip = if neighbor.is_none() {
                    None
                } else {
                    self.neighbors
                        .get(usize::from(neighbor.0))
                        .copied()
                        .flatten()
                };
                CompactBoundAction::Forward { iface, arp_ip }
            }
            RelativeFibAction::DeliverToSubnet { iface } => {
                CompactBoundAction::DeliverToSubnet { iface }
            }
            RelativeFibAction::Accept => CompactBoundAction::Accept,
            RelativeFibAction::DropNullRoute => CompactBoundAction::DropNullRoute,
            RelativeFibAction::NextVrf { vrf } => CompactBoundAction::NextVrf { vrf },
        }
    }

    /// Resolves a [`CompactBoundAction`] into a concrete [`FibAction`].
    #[must_use]
    pub fn resolve_compact_action(&self, action: CompactBoundAction) -> FibAction {
        match action {
            CompactBoundAction::Forward { iface, arp_ip } => FibAction::Forward {
                egress_iface: self
                    .ifaces
                    .get(usize::from(iface.0))
                    .cloned()
                    .unwrap_or_default(),
                arp_ip,
            },
            CompactBoundAction::DeliverToSubnet { iface } => FibAction::DeliverToSubnet {
                iface: self
                    .ifaces
                    .get(usize::from(iface.0))
                    .cloned()
                    .unwrap_or_default(),
            },
            CompactBoundAction::Accept => FibAction::Accept,
            CompactBoundAction::DropNullRoute => FibAction::DropNullRoute,
            CompactBoundAction::NextVrf { vrf } => FibAction::NextVrf(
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
        self.v4.collect_entries::<Ipv4>()
    }

    /// Collects all IPv6 `(Ipv6Prefix, action_set_id)` entries via iterative DFS over the trie.
    #[must_use]
    pub fn collect_v6_entries(&self) -> Vec<(Ipv6Prefix, u32)> {
        self.v6.collect_entries::<Ipv6>()
    }

    /// Visits every IPv4 `(Ipv4Prefix, action_set_id)` entry via iterative DFS without allocating.
    pub fn for_each_v4_entry(&self, f: impl FnMut(Ipv4Prefix, u32)) {
        self.v4.for_each::<Ipv4>(f);
    }

    /// Visits every IPv6 `(Ipv6Prefix, action_set_id)` entry via iterative DFS without allocating.
    pub fn for_each_v6_entry(&self, f: impl FnMut(Ipv6Prefix, u32)) {
        self.v6.for_each::<Ipv6>(f);
    }

    /// Returns the relative action sets indexed by trie node values.
    #[must_use]
    pub fn relative_action_sets(&self) -> &[Vec<RelativeFibAction>] {
        &self.action_sets
    }
}

/// Precompiled [`RelativeVrfFib`] for a canonical (`K <= 64` action sets per family)
/// `PackedVrfRib::shared_remote` slice.
#[derive(Debug, Clone)]
pub struct RemoteBaseFib {
    relative: SharedFibTrie,
    v4_nh_groups: Vec<(NextHopGroupId, u32)>,
    v6_nh_groups: Vec<(NextHopGroupId, u32)>,
    v4_dom_rel_id: Option<u32>,
    v6_dom_rel_id: Option<u32>,
}

/// Content-addressing cache deduplicating structurally identical [`RelativeVrfFib`] tries
/// by their deterministic 128-bit hash (with full structural equality verification).
#[derive(Debug, Default)]
pub struct SharedFibCache {
    buckets: FxHashMap<u128, Vec<SharedFibTrie>>,
    remote_bases: FxHashMap<usize, Option<RemoteBaseFib>>,
    template_hits: usize,
}

impl SharedFibCache {
    /// Creates an empty [`SharedFibCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of [`VrfFib`] compilations satisfied by a shared pod or
    /// remote-base [`RelativeVrfFib`] template.
    #[must_use]
    pub const fn template_hits(&self) -> usize {
        self.template_hits
    }

    /// Records a fast-path remote-base template hit.
    pub(crate) const fn record_template_hit(&mut self) {
        self.template_hits += 1;
    }

    /// Precompiles [`RemoteBaseFib`] entries for any canonical-slot `shared_remote` slices
    /// shared by at least two VRFs in `packed_ribs` so parallel FIB compilation workers can
    /// reuse the shared [`RelativeVrfFib`] trie without rebuilding or hashing it per device.
    pub fn precompile_remote_bases(
        &mut self,
        snapshot: &hier_config_topology::NetworkSnapshot,
        packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
        arena: &RouteArena,
    ) {
        let mut candidates: FxHashMap<usize, (&str, &str, &PackedVrfRib, usize)> =
            FxHashMap::default();
        for (node, vrfs) in packed_ribs {
            for (vrf, packed) in vrfs {
                let remote = packed.shared_remote();
                if remote.len() < 16 {
                    continue;
                }
                let ptr = remote.as_ptr() as usize;
                if self.remote_bases.contains_key(&ptr) {
                    continue;
                }
                candidates
                    .entry(ptr)
                    .and_modify(|entry| entry.3 += 1)
                    .or_insert((node.as_str(), vrf.as_str(), packed, 1));
            }
        }
        let shared_items: Vec<(usize, &str, &str, &PackedVrfRib)> = candidates
            .into_iter()
            .filter_map(|(ptr, (node, vrf, packed, count))| {
                (count >= 2).then_some((ptr, node, vrf, packed))
            })
            .collect();
        if shared_items.is_empty() {
            return;
        }
        let build_one = |&(ptr, node, vrf, packed): &(usize, &str, &str, &PackedVrfRib)| {
            let local_ips = snapshot
                .device(node)
                .and_then(|d| collect_device_local_ips(&d.neutral).remove(vrf))
                .unwrap_or_default();
            (ptr, build_remote_base_fib(packed, arena, &local_ips))
        };
        let workers = crate::parallel_worker_count(shared_items.len());
        let built_items = if workers <= 1 {
            shared_items.iter().map(build_one).collect()
        } else {
            crate::parallel_chunk_flat_map(&shared_items, workers, |chunk| {
                chunk.iter().map(build_one).collect()
            })
        };
        for (ptr, built) in built_items {
            let entry = built.map(
                |(rel, v4_nh_groups, v6_nh_groups, v4_dom_rel_id, v6_dom_rel_id)| {
                    let relative = self.intern(rel);
                    RemoteBaseFib {
                        relative,
                        v4_nh_groups,
                        v6_nh_groups,
                        v4_dom_rel_id,
                        v6_dom_rel_id,
                    }
                },
            );
            self.remote_bases.insert(ptr, entry);
        }
    }

    /// Returns a cloned snapshot of precompiled `shared_remote` base tries for read-only
    /// sharing across parallel worker threads.
    pub const fn remote_bases_map(&self) -> &FxHashMap<usize, Option<RemoteBaseFib>> {
        &self.remote_bases
    }

    /// Interns `relative`, returning an existing [`SharedFibTrie`] if an identical structure
    /// is already cached, or wrapping `relative` in a new [`Arc`].
    pub fn intern(&mut self, relative: RelativeVrfFib) -> SharedFibTrie {
        let hash = relative.structure_hash;
        let bucket = self.buckets.entry(hash).or_default();
        for existing in bucket.iter() {
            if existing.as_ref() == &relative {
                self.template_hits += 1;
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
                self.template_hits += 1;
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
