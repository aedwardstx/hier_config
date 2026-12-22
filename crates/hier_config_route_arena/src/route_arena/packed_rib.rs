use super::packed_bgp::intern_u16_slot;
#[allow(clippy::wildcard_imports)]
use super::*;

// ---------------------------------------------------------------------------
// PackedVrfRib, PackedBgpTable, and SharedRibCache
// ---------------------------------------------------------------------------

/// Maximum number of non-Connected Static prefixes per VRF classified as device-local
/// so sibling routers with device-unique LAN static routes can still share their remote RIB.
pub const MAX_LOCAL_STATIC_ENTRIES: usize = 64;

/// Minimum remote entry count before attempting masked base-sharing in [`SharedRibCache`].
const MIN_MASKED_SHARE_LEN: usize = 64;

/// Maximum number of shadowed or extra/overridden entries allowed when sharing a base slice.
const MAX_MASKED_DIFF: usize = 64;

/// Maximum number of candidate base slices inspected during masked matching.
const MAX_SAMPLE_CANDIDATES: usize = 8;

/// Number of shift-invariant `MinHash` sample slots per indexed base slice.
const SAMPLE_SLOTS: usize = 4;

const SAMPLE_SALTS: [u64; SAMPLE_SLOTS] = [
    0x9e37_79b9_7f4a_7c15,
    0xbf58_476d_1ce4_e5b9,
    0x94d0_49bb_1331_11eb,
    0x517c_c1b7_2722_0a95,
];

pub(super) fn hash_and_sample_entries<T: Copy>(
    entries: &[T],
    words: impl Fn(&T) -> (u32, u64, u64),
) -> (u128, [Option<T>; SAMPLE_SLOTS]) {
    let (hash, sample_indices) = hier_config_simd::hash_and_minhash_entries_simd(
        entries,
        entries.len() >= MIN_MASKED_SHARE_LEN,
        SAMPLE_SALTS,
        words,
    );
    (hash, sample_indices.map(|idx| idx.map(|i| entries[i])))
}

fn hash_and_sample_rib_entries(
    entries: &[PackedRibEntry],
) -> (u128, [Option<PackedRibEntry>; SAMPLE_SLOTS]) {
    hash_and_sample_entries(entries, |e| {
        (
            e.prefix.0,
            (u64::from(e.prefix.0) << 32) | u64::from(e.nh_group.0),
            (u64::from(e.proto_ad) << 16) | u64::from(e.metric_slot),
        )
    })
}

fn hash_and_sample_bgp_entries(
    entries: &[PackedBgpEntry],
) -> (u128, [Option<PackedBgpEntry>; SAMPLE_SLOTS]) {
    hash_and_sample_entries(entries, |e| {
        (
            e.prefix.0,
            (u64::from(e.prefix.0) << 32) | u64::from(e.attr.0),
            u64::from(e.peer_nh),
        )
    })
}

#[inline]
fn prefix_group_end<T>(slice: &[T], start: usize, prefix_of: impl Fn(&T) -> PrefixId) -> usize {
    let target = prefix_of(&slice[start]);
    let mut end = start + 1;
    while end < slice.len() && prefix_of(&slice[end]) == target {
        end += 1;
    }
    end
}

fn diff_packed_against_base<T: Copy + Eq>(
    base: &[T],
    current: &[T],
    prefix_of: impl Fn(&T) -> PrefixId,
    unpack_triple: impl Fn(&T) -> [u32; 3],
) -> Option<(Vec<PrefixId>, usize, Vec<T>)> {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut shadowed_prefixes: Vec<PrefixId> = Vec::new();
    let mut shadowed_entry_count = 0usize;
    let mut extra_entries: Vec<T> = Vec::new();

    while i < base.len() && j < current.len() {
        // SIMD 96-byte (8-entry) block-skip across identical runs of packed entries.
        let mut matched = hier_config_simd::first_mismatch_u32_triples_simd(
            &base[i..],
            &current[j..],
            &unpack_triple,
        );
        if matched > 0 {
            // If the run stopped inside a multi-entry ECMP prefix group on either side,
            // step back to the start of that prefix group so the entire group is diffed.
            let boundary_prefix = if i + matched < base.len() {
                Some(prefix_of(&base[i + matched]))
            } else if j + matched < current.len() {
                Some(prefix_of(&current[j + matched]))
            } else {
                None
            };
            if let Some(bp) = boundary_prefix {
                while matched > 0 && prefix_of(&base[i + matched - 1]) == bp {
                    matched -= 1;
                }
            }
            if matched > 0 {
                i += matched;
                j += matched;
                if i >= base.len() || j >= current.len() {
                    break;
                }
            }
        }

        let p_base = prefix_of(&base[i]);
        let p_cur = prefix_of(&current[j]);
        match p_base.cmp(&p_cur) {
            std::cmp::Ordering::Less => {
                let end_i = prefix_group_end(base, i, &prefix_of);
                shadowed_prefixes.push(p_base);
                shadowed_entry_count += end_i - i;
                i = end_i;
            }
            std::cmp::Ordering::Greater => {
                let end_j = prefix_group_end(current, j, &prefix_of);
                extra_entries.extend_from_slice(&current[j..end_j]);
                j = end_j;
            }
            std::cmp::Ordering::Equal => {
                let end_i = prefix_group_end(base, i, &prefix_of);
                let end_j = prefix_group_end(current, j, &prefix_of);
                if base[i..end_i] != current[j..end_j] {
                    shadowed_prefixes.push(p_base);
                    shadowed_entry_count += end_i - i;
                    extra_entries.extend_from_slice(&current[j..end_j]);
                }
                i = end_i;
                j = end_j;
            }
        }
        if shadowed_prefixes.len() > MAX_MASKED_DIFF || extra_entries.len() > MAX_MASKED_DIFF {
            return None;
        }
    }

    while i < base.len() {
        let end_i = prefix_group_end(base, i, &prefix_of);
        shadowed_prefixes.push(prefix_of(&base[i]));
        shadowed_entry_count += end_i - i;
        i = end_i;
        if shadowed_prefixes.len() > MAX_MASKED_DIFF {
            return None;
        }
    }

    while j < current.len() {
        let end_j = prefix_group_end(current, j, &prefix_of);
        extra_entries.extend_from_slice(&current[j..end_j]);
        j = end_j;
        if extra_entries.len() > MAX_MASKED_DIFF {
            return None;
        }
    }

    Some((shadowed_prefixes, shadowed_entry_count, extra_entries))
}

fn find_exact_cached_slice<T: Eq>(
    buckets: &mut FxHashMap<u128, Vec<Weak<[T]>>>,
    hash: u128,
    target: &[T],
) -> Option<Arc<[T]>> {
    let bucket = buckets.get_mut(&hash)?;
    let mut idx = 0;
    while idx < bucket.len() {
        if let Some(upgraded) = bucket[idx].upgrade() {
            if upgraded.as_ref() == target {
                return Some(upgraded);
            }
            idx += 1;
        } else {
            bucket.swap_remove(idx);
        }
    }
    None
}

fn collect_masked_candidates<T: Eq + Hash + Copy>(
    sample_index: &mut FxHashMap<T, Vec<Weak<[T]>>>,
    samples: [Option<T>; SAMPLE_SLOTS],
    target_len: usize,
) -> Vec<Arc<[T]>> {
    let mut candidates: Vec<Arc<[T]>> = Vec::new();
    let mut seen_ptrs: Vec<usize> = Vec::new();
    for sample in samples.into_iter().flatten() {
        let Some(bucket) = sample_index.get_mut(&sample) else {
            continue;
        };
        let mut idx = 0;
        while idx < bucket.len() {
            if let Some(upgraded) = bucket[idx].upgrade() {
                let ptr = upgraded.as_ptr() as usize;
                if upgraded.len().abs_diff(target_len) <= MAX_MASKED_DIFF
                    && !seen_ptrs.contains(&ptr)
                {
                    seen_ptrs.push(ptr);
                    candidates.push(upgraded);
                    if candidates.len() >= MAX_SAMPLE_CANDIDATES {
                        return candidates;
                    }
                }
                idx += 1;
            } else {
                bucket.swap_remove(idx);
            }
        }
    }
    candidates
}

fn register_sample_index<T: Eq + Hash + Copy>(
    sample_index: &mut FxHashMap<T, Vec<Weak<[T]>>>,
    samples: [Option<T>; SAMPLE_SLOTS],
    weak: &Weak<[T]>,
) {
    let mut registered: Vec<T> = Vec::with_capacity(SAMPLE_SLOTS);
    for sample in samples.into_iter().flatten() {
        if !registered.contains(&sample) {
            registered.push(sample);
            sample_index
                .entry(sample)
                .or_default()
                .push(Weak::clone(weak));
        }
    }
}

/// Content-addressing cache deduplicating structurally identical and near-identical remote
/// [`PackedRibEntry`] slices across [`PackedVrfRib`]s and [`PackedBgpEntry`] slices across
/// [`PackedBgpTable`]s using a deterministic 128-bit hash + full slice equality verification,
/// plus shift-invariant `MinHash` masked base-sharing for near-symmetric peers.
///
/// Entries are held via [`Weak`] references so superseded slices are released as soon as all
/// owning tables are dropped rather than being pinned in memory by the cache.
#[derive(Debug, Default)]
pub struct SharedRibCache {
    rib_buckets: FxHashMap<u128, Vec<Weak<[PackedRibEntry]>>>,
    bgp_buckets: FxHashMap<u128, Vec<Weak<[PackedBgpEntry]>>>,
    rib_sample_index: FxHashMap<PackedRibEntry, Vec<Weak<[PackedRibEntry]>>>,
    bgp_sample_index: FxHashMap<PackedBgpEntry, Vec<Weak<[PackedBgpEntry]>>>,
}

fn count_live_weak<K, T>(map: &FxHashMap<K, Vec<Weak<[T]>>>) -> usize {
    map.values()
        .flat_map(|bucket| bucket.iter())
        .filter(|w| w.strong_count() > 0)
        .count()
}

fn prune_weak_map<K, T>(map: &mut FxHashMap<K, Vec<Weak<[T]>>>) {
    map.retain(|_, bucket| {
        bucket.retain(|w| w.strong_count() > 0);
        !bucket.is_empty()
    });
}

#[allow(clippy::too_many_arguments)]
fn intern_or_mask_slice<T: Copy + Eq + Hash>(
    buckets: &mut FxHashMap<u128, Vec<Weak<[T]>>>,
    sample_index: &mut FxHashMap<T, Vec<Weak<[T]>>>,
    slice: &mut Arc<[T]>,
    hash: u128,
    samples: [Option<T>; SAMPLE_SLOTS],
    eligible_for_mask: bool,
    prefix_of: impl Fn(&T) -> PrefixId,
    words_of: impl Fn(&T) -> [u32; 3],
) -> Option<(Vec<PrefixId>, usize, Vec<T>)> {
    if let Some(exact) = find_exact_cached_slice(buckets, hash, slice) {
        *slice = exact;
        return None;
    }
    if eligible_for_mask && slice.len() >= MIN_MASKED_SHARE_LEN {
        for base in collect_masked_candidates(sample_index, samples, slice.len()) {
            if let Some(diff) = diff_packed_against_base(&base, slice, &prefix_of, &words_of) {
                *slice = base;
                return Some(diff);
            }
        }
    }
    let weak = Arc::downgrade(slice);
    buckets.entry(hash).or_default().push(Weak::clone(&weak));
    if eligible_for_mask && slice.len() >= MIN_MASKED_SHARE_LEN {
        register_sample_index(sample_index, samples, &weak);
    }
    None
}

impl SharedRibCache {
    /// Creates an empty [`SharedRibCache`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Precomputes the `(hash, samples)` fingerprint of `rib`'s `shared_remote` slice.
    ///
    /// Safe to execute in parallel across worker threads before passing the result to
    /// [`Self::intern_rib_with_fingerprint`] on the main thread.
    #[must_use]
    pub fn precompute_rib_fingerprint(
        rib: &PackedVrfRib,
    ) -> (u128, [Option<PackedRibEntry>; SAMPLE_SLOTS]) {
        hash_and_sample_rib_entries(&rib.shared_remote)
    }

    /// Deduplicates `rib`'s `shared_remote` entry slice against previously interned remote
    /// RIB slices, replacing it with a shared [`Arc`] handle when structurally identical or
    /// within `MAX_MASKED_DIFF` shadowed/extra prefixes of an existing canonical base.
    pub fn intern_rib(&mut self, rib: &mut PackedVrfRib) {
        let (hash, samples) = hash_and_sample_rib_entries(&rib.shared_remote);
        self.intern_rib_with_fingerprint(rib, hash, samples);
    }

    /// Like [`Self::intern_rib`], reusing a precomputed `(hash, samples)` fingerprint.
    pub fn intern_rib_with_fingerprint(
        &mut self,
        rib: &mut PackedVrfRib,
        hash: u128,
        samples: [Option<PackedRibEntry>; SAMPLE_SLOTS],
    ) {
        if let Some((shadowed_prefixes, shadowed_entry_count, extra_entries)) = intern_or_mask_slice(
            &mut self.rib_buckets,
            &mut self.rib_sample_index,
            &mut rib.shared_remote,
            hash,
            samples,
            rib.shadowed_remote.is_empty(),
            |e| e.prefix,
            |e| {
                [
                    e.prefix.0,
                    e.nh_group.0,
                    (u32::from(e.proto_ad) << 16) | u32::from(e.metric_slot),
                ]
            },
        ) {
            rib.shadowed_remote = shadowed_prefixes.into_boxed_slice();
            rib.shadowed_remote_entry_count =
                u32::try_from(shadowed_entry_count).unwrap_or_else(|_| unreachable!());
            if !extra_entries.is_empty() {
                let mut merged = std::mem::take(&mut rib.local_entries).into_vec();
                merged.extend(extra_entries);
                merged.sort_unstable();
                rib.local_entries = merged.into_boxed_slice();
            }
        }
    }

    /// Deduplicates `table`'s [`PackedBgpEntry`] slice against previously interned BGP
    /// tables, replacing it with a shared [`Arc`] handle when structurally identical or
    /// within `MAX_MASKED_DIFF` shadowed/overridden prefixes of an existing canonical base.
    pub fn intern_bgp(&mut self, table: &mut PackedBgpTable) {
        let (hash, samples) = hash_and_sample_bgp_entries(&table.entries);
        if let Some((shadowed_prefixes, shadowed_entry_count, mut override_entries)) =
            intern_or_mask_slice(
                &mut self.bgp_buckets,
                &mut self.bgp_sample_index,
                &mut table.entries,
                hash,
                samples,
                table.shadowed_entries.is_empty() && table.local_overrides.is_empty(),
                |e| e.prefix,
                |e| [e.prefix.0, e.attr.0, e.peer_nh],
            )
        {
            override_entries.sort_by_key(|e| e.prefix);
            table.shadowed_entries = shadowed_prefixes.into_boxed_slice();
            table.shadowed_entry_count =
                u32::try_from(shadowed_entry_count).unwrap_or_else(|_| unreachable!());
            table.local_overrides = override_entries.into_boxed_slice();
        }
    }

    /// Returns the number of live unique remote [`PackedRibEntry`] slices cached.
    #[must_use]
    pub fn unique_rib_count(&self) -> usize {
        count_live_weak(&self.rib_buckets)
    }

    /// Returns the number of live unique [`PackedBgpEntry`] slices cached.
    #[must_use]
    pub fn unique_bgp_count(&self) -> usize {
        count_live_weak(&self.bgp_buckets)
    }

    /// Removes all expired [`Weak`] entries and drops any buckets that become empty.
    pub fn prune_dead(&mut self) {
        prune_weak_map(&mut self.rib_buckets);
        prune_weak_map(&mut self.bgp_buckets);
        prune_weak_map(&mut self.rib_sample_index);
        prune_weak_map(&mut self.bgp_sample_index);
    }

    #[doc(hidden)]
    #[must_use]
    pub fn internal_tables_empty(&self) -> (bool, bool, bool, bool) {
        (
            self.rib_buckets.is_empty(),
            self.bgp_buckets.is_empty(),
            self.rib_sample_index.is_empty(),
            self.bgp_sample_index.is_empty(),
        )
    }
}

fn is_connected_prefix(routes: &[RibRoute]) -> bool {
    routes.iter().any(|r| {
        r.protocol == RouteProtocol::Connected || matches!(r.next_hop, RibNextHop::Connected { .. })
    })
}

fn is_static_prefix(routes: &[RibRoute]) -> bool {
    routes.iter().any(|r| r.protocol == RouteProtocol::Static)
}

fn lookup_prefix_in_sorted<T>(
    entries: &[T],
    prefix_id: PrefixId,
    prefix_of: impl Fn(&T) -> PrefixId,
) -> &[T] {
    let start = if entries.len() < 128 {
        entries.partition_point(|e| prefix_of(e) < prefix_id)
    } else {
        hier_config_simd::partition_point_u32_key_simd(entries, prefix_id.0, |e| prefix_of(e).0)
    };
    if start >= entries.len() || prefix_of(&entries[start]) != prefix_id {
        return &[];
    }
    let end = prefix_group_end(entries, start, prefix_of);
    &entries[start..end]
}

pub(super) fn iter_unshadowed_with_local<'a, T>(
    base: &'a [T],
    shadowed: &'a [PrefixId],
    local: &'a [T],
    prefix_of: fn(&T) -> PrefixId,
) -> impl Iterator<Item = &'a T> {
    let mut si = 0usize;
    base.iter()
        .filter(move |e| {
            let p = prefix_of(e);
            while si < shadowed.len() && shadowed[si] < p {
                si += 1;
            }
            !(si < shadowed.len() && shadowed[si] == p)
        })
        .chain(local.iter())
}

pub(super) fn lookup_prefix_id_overlay<'a, T>(
    base: &'a [T],
    shadowed: &[PrefixId],
    local: &'a [T],
    prefix_id: PrefixId,
    prefix_of: impl Fn(&T) -> PrefixId,
) -> &'a [T] {
    if !local.is_empty() {
        let local_hits = lookup_prefix_in_sorted(local, prefix_id, &prefix_of);
        if !local_hits.is_empty() {
            return local_hits;
        }
    }
    if !shadowed.is_empty() && shadowed.binary_search(&prefix_id).is_ok() {
        return &[];
    }
    lookup_prefix_in_sorted(base, prefix_id, prefix_of)
}

#[derive(Default)]
pub(super) struct RibPackTables<'a> {
    ifaces: Vec<String>,
    iface_map: FxHashMap<&'a str, u16>,
    neighbors: Vec<IpAddr>,
    neighbor_map: FxHashMap<IpAddr, u16>,
    next_vrfs: Vec<String>,
    vrf_map: FxHashMap<&'a str, u16>,
    overflow: Vec<(u32, Option<u32>)>,
    overflow_map: FxHashMap<(u32, Option<u32>), u16>,
}

impl<'a> RibPackTables<'a> {
    fn iface(&mut self, name: &'a str) -> IfaceOrdinal {
        IfaceOrdinal(intern_u16_slot(
            name,
            &mut self.ifaces,
            &mut self.iface_map,
            |s| (*s).to_string(),
        ))
    }

    fn neighbor(&mut self, ip: IpAddr) -> NeighborSlot {
        NeighborSlot(intern_u16_slot(
            ip,
            &mut self.neighbors,
            &mut self.neighbor_map,
            |&k| k,
        ))
    }

    fn pack_prefix_routes(
        &mut self,
        prefix: IpPrefix,
        routes: &'a [RibRoute],
        arena: &mut RouteArena,
        out: &mut Vec<PackedRibEntry>,
    ) {
        let prefix_id = arena.prefixes.intern(prefix);
        // Group ECMP routes sharing (protocol, admin_distance, metric, tag) into one
        // PackedRibEntry; if distinct metadata exists for the same prefix, emit one
        // entry per group to preserve 100% lossless round-trip fidelity.
        let mut by_meta: BTreeMap<(RouteProtocol, u8, u32, Option<u32>), Vec<CompactNextHop>> =
            BTreeMap::new();
        for route in routes {
            let compact_nh = match &route.next_hop {
                RibNextHop::Connected { interface } => CompactNextHop::Connected {
                    iface: self.iface(interface),
                },
                RibNextHop::Interface { interface } => CompactNextHop::Forward {
                    iface: self.iface(interface),
                    neighbor: NeighborSlot::NONE,
                },
                RibNextHop::InterfaceAndIp { interface, address } => CompactNextHop::Forward {
                    iface: self.iface(interface),
                    neighbor: self.neighbor(*address),
                },
                RibNextHop::Ip { address } => CompactNextHop::Ip {
                    neighbor: self.neighbor(*address),
                },
                RibNextHop::Discard => CompactNextHop::Discard,
                RibNextHop::NextVrf { vrf } => CompactNextHop::NextVrf {
                    vrf: VrfId(intern_u16_slot(
                        vrf.as_str(),
                        &mut self.next_vrfs,
                        &mut self.vrf_map,
                        |s| (*s).to_string(),
                    )),
                },
            };
            by_meta
                .entry((
                    route.protocol,
                    route.admin_distance,
                    route.metric,
                    route.tag,
                ))
                .or_default()
                .push(compact_nh);
        }

        for ((proto, ad, metric, tag), nhs) in by_meta {
            let nh_group = arena.next_hop_groups.intern(nhs);
            let metric_slot = PackedVrfRib::encode_metric_tag(
                metric,
                tag,
                &mut self.overflow,
                &mut self.overflow_map,
            );
            out.push(PackedRibEntry {
                prefix: prefix_id,
                nh_group,
                proto_ad: PackedRibEntry::pack_proto_ad(proto, ad),
                metric_slot,
            });
        }
    }
}

/// Compact arena-backed representation of a [`VrfRib`] using `12 B` [`PackedRibEntry`] slices.
///
/// Entries are split into a shareable `shared_remote` slice (remote dynamic routes, internable
/// across symmetric and near-symmetric routers via [`SharedRibCache::intern_rib`]), an optional
/// sorted `shadowed_remote` mask of [`PrefixId`]s excluded from `shared_remote`, and a per-device
/// `local_entries` slice (Connected routes, device-local Static routes, and any masked-base
/// overrides). Unshadowed `shared_remote` entries and `local_entries` have disjoint [`PrefixId`]
/// sets and are each sorted by [`PackedRibEntry`].
#[derive(Debug, Clone)]
pub struct PackedVrfRib {
    vrf: String,
    shared_remote: Arc<[PackedRibEntry]>,
    shadowed_remote: Box<[PrefixId]>,
    shadowed_remote_entry_count: u32,
    local_entries: Box<[PackedRibEntry]>,
    ifaces: Box<[String]>,
    neighbors: Box<[IpAddr]>,
    next_vrfs: Box<[String]>,
    metric_tag_overflow: Box<[(u32, Option<u32>)]>,
}

impl PartialEq for PackedVrfRib {
    fn eq(&self, other: &Self) -> bool {
        let header_eq =
            self.vrf == other.vrf && self.len() == other.len() && self.ifaces == other.ifaces;
        let tables_eq = self.neighbors == other.neighbors
            && self.next_vrfs == other.next_vrfs
            && self.metric_tag_overflow == other.metric_tag_overflow;
        if !header_eq || !tables_eq {
            return false;
        }
        if (self.shadowed_remote.is_empty() && other.shadowed_remote.is_empty())
            || (Arc::ptr_eq(&self.shared_remote, &other.shared_remote)
                && self.shadowed_remote == other.shadowed_remote)
        {
            return self.local_entries == other.local_entries
                && (Arc::ptr_eq(&self.shared_remote, &other.shared_remote)
                    || self.shared_remote == other.shared_remote);
        }
        self.merged_sorted_iter().eq(other.merged_sorted_iter())
    }
}

impl Eq for PackedVrfRib {}

pub(super) struct MergedPackedIter<'a, T> {
    pub(super) base: &'a [T],
    pub(super) shadowed: &'a [PrefixId],
    pub(super) overrides: &'a [T],
    pub(super) bi: usize,
    pub(super) si: usize,
    pub(super) oi: usize,
    pub(super) prefix_of: fn(&T) -> PrefixId,
    pub(super) base_le_override: fn(&T, &T) -> bool,
}

impl<T: Copy> Iterator for MergedPackedIter<'_, T> {
    type Item = T;

    fn next(&mut self) -> Option<Self::Item> {
        while self.bi < self.base.len() && self.si < self.shadowed.len() {
            let bp = (self.prefix_of)(&self.base[self.bi]);
            while self.si < self.shadowed.len() && self.shadowed[self.si] < bp {
                self.si += 1;
            }
            if self.si < self.shadowed.len() && self.shadowed[self.si] == bp {
                self.bi += 1;
            } else {
                break;
            }
        }
        match (self.base.get(self.bi), self.overrides.get(self.oi)) {
            (Some(&b), Some(&o)) => {
                if (self.base_le_override)(&b, &o) {
                    self.bi += 1;
                    Some(b)
                } else {
                    self.oi += 1;
                    Some(o)
                }
            }
            (Some(&b), None) => {
                self.bi += 1;
                Some(b)
            }
            (None, Some(&o)) => {
                self.oi += 1;
                Some(o)
            }
            (None, None) => None,
        }
    }
}

impl PackedVrfRib {
    fn merged_sorted_iter(&self) -> MergedPackedIter<'_, PackedRibEntry> {
        MergedPackedIter {
            base: &self.shared_remote,
            shadowed: &self.shadowed_remote,
            overrides: &self.local_entries,
            bi: 0,
            si: 0,
            oi: 0,
            prefix_of: |e| e.prefix,
            base_le_override: |a, b| a <= b,
        }
    }

    /// Returns the metric/tag overflow table backing this packed RIB.
    #[must_use]
    pub fn metric_tag_overflow(&self) -> &[(u32, Option<u32>)] {
        &self.metric_tag_overflow
    }

    /// Constructs a [`PackedVrfRib`] directly from an already-interned `shared_remote` template
    /// plus per-device `shadowed_remote` mask and `local_entries`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_shared_template(
        vrf: String,
        shared_remote: Arc<[PackedRibEntry]>,
        mut shadowed_remote: Vec<PrefixId>,
        mut local_entries: Vec<PackedRibEntry>,
        ifaces: Vec<String>,
        neighbors: Vec<IpAddr>,
        next_vrfs: Vec<String>,
        metric_tag_overflow: Vec<(u32, Option<u32>)>,
    ) -> Self {
        shadowed_remote.sort_unstable();
        shadowed_remote.dedup();
        let mut shadowed_count = 0usize;
        for &pid in &shadowed_remote {
            shadowed_count += lookup_prefix_in_sorted(&shared_remote, pid, |e| e.prefix).len();
        }
        local_entries.sort_unstable();
        Self {
            vrf,
            shared_remote,
            shadowed_remote: shadowed_remote.into_boxed_slice(),
            shadowed_remote_entry_count: u32::try_from(shadowed_count)
                .unwrap_or_else(|_| unreachable!()),
            local_entries: local_entries.into_boxed_slice(),
            ifaces: ifaces.into_boxed_slice(),
            neighbors: neighbors.into_boxed_slice(),
            next_vrfs: next_vrfs.into_boxed_slice(),
            metric_tag_overflow: metric_tag_overflow.into_boxed_slice(),
        }
    }

    /// Packs `rib` into a [`PackedVrfRib`] by interning prefixes and relative next-hop groups
    /// into `arena`.
    ///
    /// Remote prefixes are interned before local (Connected and device-local Static) prefixes so
    /// that device-relative interface, neighbor, VRF, and metric-overflow ordinals in
    /// `shared_remote` are invariant to local subnets and can be structurally shared via
    /// [`SharedRibCache::intern_rib`].
    pub fn from_vrf_rib(rib: &VrfRib, arena: &mut RouteArena) -> Self {
        let mut tables = RibPackTables::default();

        let static_prefix_count = rib
            .routes()
            .values()
            .filter(|routes| !is_connected_prefix(routes) && is_static_prefix(routes))
            .count();
        let statics_are_local = static_prefix_count <= MAX_LOCAL_STATIC_ENTRIES;
        let is_local = |routes: &[RibRoute]| -> bool {
            is_connected_prefix(routes) || (statics_are_local && is_static_prefix(routes))
        };

        let mut remote_entries: Vec<PackedRibEntry> = Vec::with_capacity(rib.len());
        let mut local_entries: Vec<PackedRibEntry> = Vec::new();

        // Pass 1: pack remote prefixes so their device-relative slot ordinals are completely
        // independent of local Connected and device-local Static prefixes.
        for (&prefix, routes) in rib.routes() {
            if !is_local(routes) {
                tables.pack_prefix_routes(prefix, routes, arena, &mut remote_entries);
            }
        }

        // Pass 2: pack local (Connected and device-local Static) prefixes.
        for (&prefix, routes) in rib.routes() {
            if is_local(routes) {
                tables.pack_prefix_routes(prefix, routes, arena, &mut local_entries);
            }
        }

        Self::from_parts(
            rib.vrf().to_string(),
            remote_entries,
            local_entries,
            tables.ifaces,
            tables.neighbors,
            tables.next_vrfs,
            tables.overflow,
        )
    }

    /// Constructs a [`PackedVrfRib`] directly from pre-sorted remote/local entry vectors and
    /// device-local binding tables without building an intermediate [`VrfRib`].
    #[must_use]
    pub fn from_parts(
        vrf: String,
        mut remote_entries: Vec<PackedRibEntry>,
        mut local_entries: Vec<PackedRibEntry>,
        ifaces: Vec<String>,
        neighbors: Vec<IpAddr>,
        next_vrfs: Vec<String>,
        metric_tag_overflow: Vec<(u32, Option<u32>)>,
    ) -> Self {
        if remote_entries.len() >= 256 {
            let mut keyed: Vec<(u64, u32)> = remote_entries
                .iter()
                .enumerate()
                .map(|(idx, e)| {
                    let key = (u64::from(e.prefix.0) << 32) | u64::from(e.nh_group.0);
                    #[allow(clippy::cast_possible_truncation)]
                    (key, idx as u32)
                })
                .collect();
            hier_config_simd::radix_sort_u64_with_u32_simd(&mut keyed);
            let mut ordered: Vec<PackedRibEntry> = keyed
                .into_iter()
                .map(|(_, idx)| remote_entries[idx as usize])
                .collect();
            // Fix up any rare ties sharing the same (prefix, nh_group) to preserve exact Ord.
            let mut i = 1usize;
            while i < ordered.len() {
                if ordered[i] < ordered[i - 1] {
                    let mut j = i;
                    while j > 0 && ordered[j] < ordered[j - 1] {
                        ordered.swap(j - 1, j);
                        j -= 1;
                    }
                }
                i += 1;
            }
            remote_entries = ordered;
        } else {
            remote_entries.sort_unstable();
        }
        local_entries.sort_unstable();
        Self {
            vrf,
            shared_remote: Arc::from(remote_entries),
            shadowed_remote: Box::new([]),
            shadowed_remote_entry_count: 0,
            local_entries: local_entries.into_boxed_slice(),
            ifaces: ifaces.into_boxed_slice(),
            neighbors: neighbors.into_boxed_slice(),
            next_vrfs: next_vrfs.into_boxed_slice(),
            metric_tag_overflow: metric_tag_overflow.into_boxed_slice(),
        }
    }

    /// Encodes `(metric, tag)` into a `metric_slot`, inserting into `overflow` when needed.
    pub fn encode_metric_tag(
        metric: u32,
        tag: Option<u32>,
        overflow: &mut Vec<(u32, Option<u32>)>,
        overflow_map: &mut FxHashMap<(u32, Option<u32>), u16>,
    ) -> u16 {
        if tag.is_none() && metric < u32::from(OVERFLOW_FLAG) {
            u16::try_from(metric).unwrap_or_else(|_| unreachable!())
        } else {
            let idx = *overflow_map.entry((metric, tag)).or_insert_with(|| {
                let next = u16::try_from(overflow.len()).unwrap_or_else(|_| unreachable!());
                overflow.push((metric, tag));
                next
            });
            OVERFLOW_FLAG | (idx & OVERFLOW_MASK)
        }
    }

    /// Reconstructs an equivalent [`VrfRib`] using `arena`.
    #[must_use]
    pub fn to_vrf_rib(&self, arena: &RouteArena) -> VrfRib {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        for entry in self.iter() {
            let Some(prefix) = arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
                continue;
            };
            let (metric, tag) = self.decode_metric_tag(*entry);
            let bucket = routes.entry(prefix).or_default();
            for &nh in nhs {
                let next_hop = match nh {
                    CompactNextHop::Connected { iface } => RibNextHop::Connected {
                        interface: self
                            .ifaces
                            .get(usize::from(iface.0))
                            .cloned()
                            .unwrap_or_default(),
                    },
                    CompactNextHop::Forward { iface, neighbor } => {
                        let interface = self
                            .ifaces
                            .get(usize::from(iface.0))
                            .cloned()
                            .unwrap_or_default();
                        if neighbor.is_none() {
                            RibNextHop::Interface { interface }
                        } else if let Some(&address) = self.neighbors.get(usize::from(neighbor.0)) {
                            RibNextHop::InterfaceAndIp { interface, address }
                        } else {
                            RibNextHop::Interface { interface }
                        }
                    }
                    CompactNextHop::Ip { neighbor } => {
                        let Some(&address) = self.neighbors.get(usize::from(neighbor.0)) else {
                            continue;
                        };
                        RibNextHop::Ip { address }
                    }
                    CompactNextHop::Discard => RibNextHop::Discard,
                    CompactNextHop::NextVrf { vrf } => RibNextHop::NextVrf {
                        vrf: self
                            .next_vrfs
                            .get(usize::from(vrf.0))
                            .cloned()
                            .unwrap_or_default(),
                    },
                };
                bucket.push(RibRoute {
                    prefix,
                    protocol: entry.protocol(),
                    admin_distance: entry.admin_distance(),
                    metric,
                    next_hop,
                    tag,
                });
            }
        }
        for bucket in routes.values_mut() {
            bucket.sort();
            bucket.dedup();
        }
        VrfRib::from_routes_map(&self.vrf, routes)
    }

    /// Returns the VRF name.
    #[must_use]
    pub fn vrf(&self) -> &str {
        &self.vrf
    }

    /// Returns the device-local egress interface table indexed by [`IfaceOrdinal`].
    #[must_use]
    pub fn ifaces(&self) -> &[String] {
        &self.ifaces
    }

    /// Returns the device-local neighbor IP table indexed by [`NeighborSlot`].
    #[must_use]
    pub fn neighbors(&self) -> &[IpAddr] {
        &self.neighbors
    }

    /// Returns the device-local target VRF table indexed by [`VrfId`].
    #[must_use]
    pub fn next_vrfs(&self) -> &[String] {
        &self.next_vrfs
    }

    /// Decodes `(metric, tag)` for `entry` (inline 15-bit metric or overflow table lookup).
    #[must_use]
    pub fn decode_metric_tag(&self, entry: PackedRibEntry) -> (u32, Option<u32>) {
        if (entry.metric_slot & OVERFLOW_FLAG) != 0 {
            let idx = usize::from(entry.metric_slot & OVERFLOW_MASK);
            self.metric_tag_overflow
                .get(idx)
                .copied()
                .unwrap_or((0, None))
        } else {
            (u32::from(entry.metric_slot), None)
        }
    }

    /// Returns the shareable sorted `12 B` remote [`PackedRibEntry`] slice.
    #[must_use]
    pub const fn shared_remote(&self) -> &Arc<[PackedRibEntry]> {
        &self.shared_remote
    }

    /// Returns the sorted slice of [`PrefixId`]s masked out of `shared_remote`.
    #[must_use]
    pub fn shadowed_remote(&self) -> &[PrefixId] {
        &self.shadowed_remote
    }

    /// Returns `true` if `prefix_id` is masked out of `shared_remote`.
    #[inline]
    #[must_use]
    pub fn is_remote_shadowed(&self, prefix_id: PrefixId) -> bool {
        !self.shadowed_remote.is_empty() && self.shadowed_remote.binary_search(&prefix_id).is_ok()
    }

    /// Returns the device-local sorted `12 B` [`PackedRibEntry`] slice.
    #[must_use]
    pub fn local_entries(&self) -> &[PackedRibEntry] {
        &self.local_entries
    }

    /// Returns both `(shared_remote, local_entries)` slices without allocation.
    #[must_use]
    pub fn entries_slices(&self) -> (&[PackedRibEntry], &[PackedRibEntry]) {
        (&self.shared_remote, &self.local_entries)
    }

    /// Iterates over all active packed entries (unshadowed remote followed by local).
    pub fn iter(&self) -> impl Iterator<Item = &PackedRibEntry> {
        iter_unshadowed_with_local(
            &self.shared_remote,
            &self.shadowed_remote,
            &self.local_entries,
            |e| e.prefix,
        )
    }

    /// Returns the total number of active packed entries (unshadowed remote + local).
    #[must_use]
    pub fn len(&self) -> usize {
        self.shared_remote.len() - (self.shadowed_remote_entry_count as usize)
            + self.local_entries.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up all [`PackedRibEntry`] records matching `prefix_id` using
    /// branchless 8-ary `u32x8` SIMD search over the sorted local and remote tables.
    #[must_use]
    pub fn lookup_prefix_id(&self, prefix_id: PrefixId) -> &[PackedRibEntry] {
        lookup_prefix_id_overlay(
            &self.shared_remote,
            &self.shadowed_remote,
            &self.local_entries,
            prefix_id,
            |e| e.prefix,
        )
    }

    /// Looks up all [`PackedRibEntry`] records matching `prefix` by resolving
    /// its [`PrefixId`] in `arena` and running 8-ary SIMD search.
    #[must_use]
    pub fn lookup_prefix(&self, prefix: IpPrefix, arena: &RouteArena) -> &[PackedRibEntry] {
        let Some(prefix_id) = arena.prefixes.lookup(prefix) else {
            return &[];
        };
        self.lookup_prefix_id(prefix_id)
    }

    /// Returns the byte size of the shareable `shared_remote` entry slice.
    #[must_use]
    pub fn shared_remote_bytes(&self) -> usize {
        self.shared_remote.len() * size_of::<PackedRibEntry>()
    }

    /// Returns the byte size of device-local entries, shadow masks, and binding tables
    /// (excluding `shared_remote`).
    #[must_use]
    pub fn local_only_bytes(&self) -> usize {
        let iface_bytes: usize = self.ifaces.iter().map(String::len).sum();
        let vrf_bytes: usize = self.next_vrfs.iter().map(String::len).sum();
        self.local_entries.len() * size_of::<PackedRibEntry>()
            + self.shadowed_remote.len() * size_of::<PrefixId>()
            + self.ifaces.len() * size_of::<String>()
            + iface_bytes
            + self.neighbors.len() * size_of::<IpAddr>()
            + self.next_vrfs.len() * size_of::<String>()
            + vrf_bytes
            + self.metric_tag_overflow.len() * size_of::<(u32, Option<u32>)>()
    }

    /// Returns the byte size of the packed entry tables and device-local binding tables.
    #[must_use]
    pub fn packed_bytes(&self) -> usize {
        self.shared_remote_bytes() + self.local_only_bytes()
    }
}
