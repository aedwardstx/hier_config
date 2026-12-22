use super::{
    ACCEPT_ACTIONS, ACCEPT_COMPACT_ACTIONS, Arc, BTreeSet, BddArena, BddId, BddLimitError,
    BuiltRelativeFib, CompactBoundAction, FibAction, FibDeviceBinding, FxHashMap, IpAddr, IpFamily,
    Ipv4, Ipv4Addr, Ipv4Prefix, Ipv6, Ipv6Addr, Ipv6Prefix, NO_VALUE, OnceLock, PackedVrfRib,
    PrefixTrie, RelativeVrfFib, RemoteBaseFib, RouteArena, SharedFibCache, SharedFibTrie, VrfRib,
    best_local_connected, build_relative_fib_components, build_relative_fib_components_from_packed,
    compile_trie_bdd_partition_with_overlay, compute_relative_fib_hash, is_shadowed_by_overlay,
    sort_most_specific_first, try_build_vrf_fib_from_remote_base,
};

/// Immutable per-VRF Forwarding Information Base backed by a shareable
/// [`RelativeVrfFib`] (`Arc<RelativeVrfFib>`) plus a compact per-device [`FibDeviceBinding`],
/// flat CSR [`CompactBoundAction`] pools, and lazy [`OnceLock`] materialization for public
/// `&[FibAction]` borrowers.
#[derive(Debug)]
pub struct VrfFib {
    pub(super) vrf: String,
    pub(super) relative: SharedFibTrie,
    pub(super) binding: FibDeviceBinding,
    pub(super) bound_actions: Box<[CompactBoundAction]>,
    pub(super) bound_offsets: Box<[(u32, u16)]>,
    pub(super) local_bound_actions: Box<[CompactBoundAction]>,
    pub(super) local_bound_offsets: Box<[(u32, u16)]>,
    pub(super) resolved_action_sets: OnceLock<Box<[Vec<FibAction>]>>,
    pub(super) local_action_sets: OnceLock<Box<[Box<[FibAction]>]>>,
    pub(super) local_connected_v4: Vec<(Ipv4Prefix, u32)>,
    pub(super) local_connected_v6: Vec<(Ipv6Prefix, u32)>,
}

impl Clone for VrfFib {
    fn clone(&self) -> Self {
        Self {
            vrf: self.vrf.clone(),
            relative: Arc::clone(&self.relative),
            binding: self.binding.clone(),
            bound_actions: self.bound_actions.clone(),
            bound_offsets: self.bound_offsets.clone(),
            local_bound_actions: self.local_bound_actions.clone(),
            local_bound_offsets: self.local_bound_offsets.clone(),
            resolved_action_sets: OnceLock::new(),
            local_action_sets: OnceLock::new(),
            local_connected_v4: self.local_connected_v4.clone(),
            local_connected_v6: self.local_connected_v6.clone(),
        }
    }
}

impl PartialEq for VrfFib {
    fn eq(&self, other: &Self) -> bool {
        self.vrf == other.vrf
            && self.relative == other.relative
            && self.binding == other.binding
            && self.bound_actions == other.bound_actions
            && self.bound_offsets == other.bound_offsets
            && self.local_bound_actions == other.local_bound_actions
            && self.local_bound_offsets == other.local_bound_offsets
            && self.local_connected_v4 == other.local_connected_v4
            && self.local_connected_v6 == other.local_connected_v6
    }
}

impl Eq for VrfFib {}

type CsrBoundActions = (Box<[CompactBoundAction]>, Box<[(u32, u16)]>);

pub(super) fn pack_csr_action_sets(sets: &[Vec<CompactBoundAction>]) -> CsrBoundActions {
    let total: usize = sets.iter().map(Vec::len).sum();
    let mut flat = Vec::with_capacity(total);
    let mut offsets = Vec::with_capacity(sets.len());
    for set in sets {
        let start = u32::try_from(flat.len()).unwrap_or_else(|_| unreachable!());
        let len = u16::try_from(set.len()).unwrap_or(u16::MAX);
        flat.extend_from_slice(&set[..usize::from(len)]);
        offsets.push((start, len));
    }
    (flat.into_boxed_slice(), offsets.into_boxed_slice())
}

pub(super) fn build_bound_csr(
    relative: &RelativeVrfFib,
    binding: &FibDeviceBinding,
) -> CsrBoundActions {
    let mut flat = Vec::with_capacity(relative.action_sets.iter().map(Vec::len).sum());
    let mut offsets = Vec::with_capacity(relative.action_sets.len());
    let mut scratch: Vec<CompactBoundAction> = Vec::new();
    for set in &relative.action_sets {
        scratch.clear();
        for &rel_act in set {
            scratch.push(binding.bind_relative_action(rel_act));
        }
        if scratch.len() > 1 {
            // Sort by resolved concrete FibAction order so materialized slices match
            // canonical `FibAction: Ord` deterministically.
            scratch.sort_by(|&a, &b| {
                binding
                    .resolve_compact_action(a)
                    .cmp(&binding.resolve_compact_action(b))
            });
            scratch.dedup();
        }
        let start = u32::try_from(flat.len()).unwrap_or_else(|_| unreachable!());
        let len = u16::try_from(scratch.len()).unwrap_or(u16::MAX);
        flat.extend_from_slice(&scratch[..usize::from(len)]);
        offsets.push((start, len));
    }
    (flat.into_boxed_slice(), offsets.into_boxed_slice())
}

fn materialize_csr_vec(
    flat: &[CompactBoundAction],
    offsets: &[(u32, u16)],
    binding: &FibDeviceBinding,
) -> Box<[Vec<FibAction>]> {
    offsets
        .iter()
        .map(|&(start, len)| {
            let s = start as usize;
            let e = s + usize::from(len);
            flat[s..e]
                .iter()
                .map(|&act| binding.resolve_compact_action(act))
                .collect()
        })
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

fn materialize_csr_boxed(
    flat: &[CompactBoundAction],
    offsets: &[(u32, u16)],
    binding: &FibDeviceBinding,
) -> Box<[Box<[FibAction]>]> {
    offsets
        .iter()
        .map(|&(start, len)| {
            let s = start as usize;
            let e = s + usize::from(len);
            flat[s..e]
                .iter()
                .map(|&act| binding.resolve_compact_action(act))
                .collect::<Vec<_>>()
                .into_boxed_slice()
        })
        .collect::<Vec<_>>()
        .into_boxed_slice()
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
            bound_actions: Box::new([]),
            bound_offsets: Box::new([]),
            local_bound_actions: Box::new([]),
            local_bound_offsets: Box::new([]),
            resolved_action_sets: OnceLock::new(),
            local_action_sets: OnceLock::new(),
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
    /// contains more than one forwarding action (ECMP), without materializing
    /// lazy `String`-bearing [`FibAction`] caches.
    #[must_use]
    pub fn has_ecmp(&self) -> bool {
        self.bound_offsets.iter().any(|&(_, len)| len > 1)
            || self.local_bound_offsets.iter().any(|&(_, len)| len > 1)
    }

    /// Returns `true` if the lazy [`OnceLock`] cache for public `&[FibAction]` shared action
    /// sets has already been initialized.
    #[must_use]
    pub fn resolved_action_sets_initialized(&self) -> bool {
        self.resolved_action_sets.get().is_some()
    }

    /// Returns `true` if the lazy [`OnceLock`] cache for public `&[FibAction]` local overlay
    /// action sets has already been initialized.
    #[must_use]
    pub fn local_action_sets_initialized(&self) -> bool {
        self.local_action_sets.get().is_some()
    }

    /// Returns the concrete action sets resolved from the shared [`RelativeVrfFib`],
    /// indexed by shared trie action-set ID. Lazily materialized on first access.
    #[must_use]
    pub fn resolved_action_sets(&self) -> &[Vec<FibAction>] {
        self.resolved_action_sets
            .get_or_init(|| {
                materialize_csr_vec(&self.bound_actions, &self.bound_offsets, &self.binding)
            })
            .as_ref()
    }

    fn ensure_local_action_sets(&self) -> &[Box<[FibAction]>] {
        self.local_action_sets
            .get_or_init(|| {
                materialize_csr_boxed(
                    &self.local_bound_actions,
                    &self.local_bound_offsets,
                    &self.binding,
                )
            })
            .as_ref()
    }

    #[inline]
    fn csr_bound_slice(&self, id: u32) -> &[CompactBoundAction] {
        let (start, len) = self.bound_offsets[id as usize];
        let s = start as usize;
        &self.bound_actions[s..s + usize::from(len)]
    }

    #[inline]
    fn csr_local_bound_slice(&self, id: u32) -> &[CompactBoundAction] {
        let (start, len) = self.local_bound_offsets[id as usize];
        let s = start as usize;
        &self.local_bound_actions[s..s + usize::from(len)]
    }

    /// Zero-allocation internal hot-path LPM lookup returning `(prefix_len, &[CompactBoundAction])`
    /// directly from the flat CSR pool without touching lazy [`OnceLock`] `FibAction` caches.
    #[must_use]
    pub fn lookup_bound(&self, dst_ip: IpAddr) -> Option<(u8, &[CompactBoundAction])> {
        match dst_ip {
            IpAddr::V4(v4) => self.lookup_bound_family::<Ipv4>(
                v4,
                &self.relative.v4,
                &self.binding.local_v4,
                &self.local_connected_v4,
            ),
            IpAddr::V6(v6) => self.lookup_bound_family::<Ipv6>(
                v6,
                &self.relative.v6,
                &self.binding.local_v6,
                &self.local_connected_v6,
            ),
        }
    }

    #[inline]
    fn lookup_bound_family<F: IpFamily>(
        &self,
        addr: F::Addr,
        trie: &PrefixTrie,
        local_ips: &[F::Addr],
        local_connected: &[(F::IrPrefix, u32)],
    ) -> Option<(u8, &[CompactBoundAction])> {
        if local_ips.binary_search(&addr).is_ok() {
            return Some((F::BITS, &ACCEPT_COMPACT_ACTIONS));
        }
        let (shared_len, shared_id) = trie.lookup_with_len::<F>(F::addr_to_bits(addr));
        let (local_best_len, local_best_id) = best_local_connected::<F>(addr, local_connected);
        if local_best_len >= shared_len && local_best_id != NO_VALUE {
            Some((
                u8::try_from(local_best_len).unwrap_or(0),
                self.csr_local_bound_slice(local_best_id),
            ))
        } else if shared_id != NO_VALUE {
            Some((
                u8::try_from(shared_len).unwrap_or(0),
                self.csr_bound_slice(shared_id),
            ))
        } else {
            None
        }
    }

    /// Iterates over per-device IPv4 overlay entries (`local_connected_v4` plus
    /// `/32` [`FibAction::Accept`] entries from `binding.local_v4`) without allocating.
    pub fn local_v4_overlay_entries(
        &self,
    ) -> impl Iterator<Item = (Ipv4Prefix, &[FibAction])> + '_ {
        let local_sets = self.ensure_local_action_sets();
        self.local_connected_v4
            .iter()
            .map(move |&(prefix, id)| (prefix, local_sets[id as usize].as_ref()))
            .chain(self.binding.local_v4.iter().map(|&ip| {
                let prefix = Ipv4Prefix::new(ip, 32).unwrap_or_else(|_| unreachable!());
                (prefix, ACCEPT_ACTIONS.as_slice())
            }))
    }

    /// Visits every `(Ipv4Prefix, action_set_id)` entry in the shared [`RelativeVrfFib`]
    /// IPv4 trie without allocating a `Vec`.
    pub fn for_each_shared_v4_entry(&self, f: impl FnMut(Ipv4Prefix, u32)) {
        self.relative.v4.for_each::<Ipv4>(f);
    }

    /// Iterates over per-device IPv6 overlay entries (`local_connected_v6` plus
    /// `/128` [`FibAction::Accept`] entries from `binding.local_v6`) without allocating.
    pub fn local_v6_overlay_entries(
        &self,
    ) -> impl Iterator<Item = (Ipv6Prefix, &[FibAction])> + '_ {
        let local_sets = self.ensure_local_action_sets();
        self.local_connected_v6
            .iter()
            .map(move |&(prefix, id)| (prefix, local_sets[id as usize].as_ref()))
            .chain(self.binding.local_v6.iter().map(|&ip| {
                let prefix = Ipv6Prefix::new(ip, 128).unwrap_or_else(|_| unreachable!());
                (prefix, ACCEPT_ACTIONS.as_slice())
            }))
    }

    /// Visits every `(Ipv6Prefix, action_set_id)` entry in the shared [`RelativeVrfFib`]
    /// IPv6 trie without allocating a `Vec`.
    pub fn for_each_shared_v6_entry(&self, f: impl FnMut(Ipv6Prefix, u32)) {
        self.relative.v6.for_each::<Ipv6>(f);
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
    pub fn dedup_relative_with(&mut self, cache: &mut SharedFibCache) {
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
        mut cache: Option<&mut SharedFibCache>,
    ) -> Self {
        if let Some(c) = cache.as_deref_mut()
            && let Some(fast) =
                try_build_vrf_fib_from_remote_base(packed, arena, local_ips, c.remote_bases_map())
        {
            c.record_template_hit();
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
            cache.record_template_hit();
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
        let (bound_actions, bound_offsets) = build_bound_csr(&relative, &built.binding);
        Self {
            vrf: vrf.to_string(),
            relative,
            binding: built.binding,
            bound_actions,
            bound_offsets,
            local_bound_actions: built.local_bound_actions,
            local_bound_offsets: built.local_bound_offsets,
            resolved_action_sets: OnceLock::new(),
            local_action_sets: OnceLock::new(),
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
    /// - `1..=bound_offsets.len()`: shared action set (`tag - 1`)
    /// - `1 + bound_offsets.len()..`: local connected action set
    #[must_use]
    pub fn lookup_v4_tags_batch8(&self, ips: [u32; 8]) -> [u32; 8] {
        let shared = self.relative.v4.lookup_v4_batch8(ips);
        let shared_count = u32::try_from(self.bound_offsets.len()).unwrap_or(u32::MAX - 2);
        let mut out = [u32::MAX; 8];
        for lane in 0..8 {
            let v4 = Ipv4Addr::from_bits(ips[lane]);
            if self.binding.local_v4.binary_search(&v4).is_ok() {
                out[lane] = 0;
                continue;
            }
            let (shared_len, shared_id) = shared[lane];
            let (local_best_len, local_best_id) =
                best_local_connected::<Ipv4>(v4, &self.local_connected_v4);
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
    pub fn resolve_v4_action_tag(&self, tag: u32) -> Option<&[FibAction]> {
        if tag == u32::MAX {
            return None;
        }
        if tag == 0 {
            return Some(&ACCEPT_ACTIONS);
        }
        let shared_count = u32::try_from(self.bound_offsets.len()).unwrap_or(u32::MAX - 2);
        let idx = tag - 1;
        if idx < shared_count {
            self.resolved_action_sets()
                .get(idx as usize)
                .map(Vec::as_slice)
        } else {
            self.ensure_local_action_sets()
                .get((idx - shared_count) as usize)
                .map(Box::as_ref)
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
            IpAddr::V4(v4) => self.lookup_family_with_prefix_len::<Ipv4>(
                v4,
                &self.relative.v4,
                &self.binding.local_v4,
                &self.local_connected_v4,
            ),
            IpAddr::V6(v6) => self.lookup_family_with_prefix_len::<Ipv6>(
                v6,
                &self.relative.v6,
                &self.binding.local_v6,
                &self.local_connected_v6,
            ),
        }
    }

    #[inline]
    fn lookup_family_with_prefix_len<F: IpFamily>(
        &self,
        addr: F::Addr,
        trie: &PrefixTrie,
        local_ips: &[F::Addr],
        local_connected: &[(F::IrPrefix, u32)],
    ) -> Option<(u8, &[FibAction])> {
        if local_ips.binary_search(&addr).is_ok() {
            return Some((F::BITS, &ACCEPT_ACTIONS));
        }
        let (shared_len, shared_id) = trie.lookup_with_len::<F>(F::addr_to_bits(addr));
        let (local_best_len, local_best_id) = best_local_connected::<F>(addr, local_connected);
        if local_best_len >= shared_len && local_best_id != NO_VALUE {
            Some((
                u8::try_from(local_best_len).unwrap_or(0),
                self.ensure_local_action_sets()[local_best_id as usize].as_ref(),
            ))
        } else if shared_id != NO_VALUE {
            Some((
                u8::try_from(shared_len).unwrap_or(0),
                self.resolved_action_sets()[shared_id as usize].as_slice(),
            ))
        } else {
            None
        }
    }

    #[inline]
    fn compile_bdd_partition_family<F: IpFamily>(
        &self,
        trie: &PrefixTrie,
        local_ips: &[F::Addr],
        local_connected: &[(F::IrPrefix, u32)],
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        let local_offset =
            u32::try_from(self.bound_offsets.len()).unwrap_or_else(|_| unreachable!());
        let accept_id = local_offset
            + u32::try_from(self.local_bound_offsets.len()).unwrap_or_else(|_| unreachable!());
        compile_trie_bdd_partition_with_overlay::<F>(
            trie,
            local_connected,
            local_ips,
            local_offset,
            accept_id,
            &self.bound_actions,
            &self.bound_offsets,
            &self.local_bound_actions,
            &self.local_bound_offsets,
            &self.binding,
            arena,
        )
    }

    /// Compiles the IPv4 FIB into a disjoint BDD partition `(Vec<(FibAction, BddId)>, no_route)`
    /// without cloning the shared [`PrefixTrie`].
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD compilation exceeds `arena`'s node budget.
    pub fn compile_ipv4_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        self.compile_bdd_partition_family::<Ipv4>(
            &self.relative.v4,
            &self.binding.local_v4,
            &self.local_connected_v4,
            arena,
        )
    }

    /// Compiles the IPv6 FIB into a disjoint BDD partition `(Vec<(FibAction, BddId)>, no_route)`
    /// without cloning the shared [`PrefixTrie`].
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD compilation exceeds `arena`'s node budget.
    pub fn compile_ipv6_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        self.compile_bdd_partition_family::<Ipv6>(
            &self.relative.v6,
            &self.binding.local_v6,
            &self.local_connected_v6,
            arena,
        )
    }

    fn compile_explicit_dst_bdd_family<F: IpFamily>(
        arena: &mut BddArena,
        trie: &PrefixTrie,
        local_ips: &[F::Addr],
        local_connected: &[(F::IrPrefix, u32)],
    ) -> Result<BddId, BddLimitError> {
        let mut acc = trie.compile_explicit_dst_bdd::<F>(arena)?;
        for &(prefix, _) in local_connected {
            if F::ir_prefix_len(prefix) > 0
                && let Ok(hs_pfx) = F::ir_prefix_to_dp(prefix)
            {
                let bdd = F::encode_dst_prefix_bdd(arena, hs_pfx)?;
                acc = arena.or(acc, bdd)?;
            }
        }
        for &ip in local_ips {
            if let Ok(hs_pfx) = F::prefix_new(ip, F::BITS) {
                let bdd = F::encode_dst_prefix_bdd(arena, hs_pfx)?;
                acc = arena.or(acc, bdd)?;
            }
        }
        Ok(acc)
    }

    /// Compiles the exact BDD of packets whose `dst_ip` matches at least one explicit
    /// non-default (`prefix_len > 0`) entry in this `VrfFib`.
    /// Compiles explicit destination prefix BDDs for IPv4 and/or IPv6 routes.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if `arena` exceeds its configured BDD node limit.
    pub fn compile_explicit_dst_bdd(
        &self,
        arena: &mut BddArena,
        include_v4: bool,
        include_v6: bool,
    ) -> Result<BddId, BddLimitError> {
        let mut acc = BddId::FALSE;
        if include_v4 {
            let v4 = Self::compile_explicit_dst_bdd_family::<Ipv4>(
                arena,
                &self.relative.v4,
                &self.binding.local_v4,
                &self.local_connected_v4,
            )?;
            acc = arena.or(acc, v4)?;
        }
        if include_v6 {
            let v6 = Self::compile_explicit_dst_bdd_family::<Ipv6>(
                arena,
                &self.relative.v6,
                &self.binding.local_v6,
                &self.local_connected_v6,
            )?;
            acc = arena.or(acc, v6)?;
        }
        Ok(acc)
    }

    #[inline]
    fn entries_most_specific_first_family<F: IpFamily>(
        &self,
        trie: &PrefixTrie,
        local_ips: &[F::Addr],
        local_connected: &[(F::IrPrefix, u32)],
    ) -> Vec<(F::IrPrefix, &[FibAction])> {
        let resolved_sets = self.resolved_action_sets();
        let local_sets = self.ensure_local_action_sets();
        let mut out: Vec<(F::IrPrefix, &[FibAction])> =
            Vec::with_capacity(trie.len + local_connected.len() + local_ips.len());
        trie.for_each::<F>(|prefix, id| {
            if !is_shadowed_by_overlay::<F>(prefix, local_ips, local_connected) {
                out.push((prefix, resolved_sets[id as usize].as_slice()));
            }
        });
        for &(prefix, id) in local_connected {
            out.push((prefix, local_sets[id as usize].as_ref()));
        }
        for &ip in local_ips {
            let prefix = F::ir_prefix_from_bits(F::addr_to_bits(ip), F::BITS)
                .unwrap_or_else(|| unreachable!());
            out.push((prefix, &ACCEPT_ACTIONS));
        }
        sort_most_specific_first::<F, _>(&mut out);
        out
    }

    /// Returns all IPv4 FIB entries sorted from most-specific (`/32`) to least-specific (`/0`).
    pub fn ipv4_entries_most_specific_first(&self) -> Vec<(Ipv4Prefix, &[FibAction])> {
        self.entries_most_specific_first_family::<Ipv4>(
            &self.relative.v4,
            &self.binding.local_v4,
            &self.local_connected_v4,
        )
    }

    /// Returns all IPv6 FIB entries sorted from most-specific (`/128`) to least-specific (`/0`).
    pub fn ipv6_entries_most_specific_first(&self) -> Vec<(Ipv6Prefix, &[FibAction])> {
        self.entries_most_specific_first_family::<Ipv6>(
            &self.relative.v6,
            &self.binding.local_v6,
            &self.local_connected_v6,
        )
    }

    /// Returns `(more_specific_entries, fallback_action)` for `query_prefix` in `O(q_len + k)`
    /// time using the prefix trie, returning `None` if more than `max_more_specific` strictly
    /// more-specific entries exist.
    #[allow(clippy::type_complexity)]
    fn query_constrained_family<F: IpFamily>(
        &self,
        trie: &PrefixTrie,
        local_ips: &[F::Addr],
        local_connected: &[(F::IrPrefix, u32)],
        q_addr: F::Addr,
        q_len: u8,
        max_more_specific: usize,
    ) -> Option<(Vec<(F::IrPrefix, &[FibAction])>, Option<&[FibAction]>)> {
        let q_net_bits = F::mask_bits(F::addr_to_bits(q_addr), q_len);
        let q_prefix = F::ir_prefix_from_bits(q_net_bits, q_len)?;
        let mut more_specific: Vec<(F::IrPrefix, &[FibAction])> = Vec::new();

        let resolved_sets = self.resolved_action_sets();
        let local_sets = self.ensure_local_action_sets();
        let (mut best_len, shared_best_id) = trie
            .query_constrained::<F>(q_net_bits, q_len, |prefix, id| {
                if is_shadowed_by_overlay::<F>(prefix, local_ips, local_connected) {
                    return true;
                }
                more_specific.push((prefix, resolved_sets[id as usize].as_slice()));
                more_specific.len() <= max_more_specific
            })
            .ok()?;

        let mut fallback: Option<&[FibAction]> = if shared_best_id == NO_VALUE {
            None
        } else {
            Some(resolved_sets[shared_best_id as usize].as_slice())
        };

        for &(prefix, id) in local_connected {
            let plen = F::ir_prefix_len(prefix);
            if plen > q_len {
                if F::ir_prefix_contains(q_prefix, F::ir_prefix_network(prefix)) {
                    more_specific.push((prefix, local_sets[id as usize].as_ref()));
                    if more_specific.len() > max_more_specific {
                        return None;
                    }
                }
            } else if F::ir_prefix_contains(prefix, q_addr) && i16::from(plen) >= best_len {
                best_len = i16::from(plen);
                fallback = Some(local_sets[id as usize].as_ref());
            }
        }

        if q_len == F::BITS {
            if local_ips.binary_search(&q_addr).is_ok() {
                fallback = Some(&ACCEPT_ACTIONS);
            }
        } else {
            let lo = q_net_bits;
            let hi = F::prefix_hi_bits(q_net_bits, q_len);
            let start = local_ips.partition_point(|&ip| F::addr_to_bits(ip) < lo);
            for &ip in &local_ips[start..] {
                if F::addr_to_bits(ip) > hi {
                    break;
                }
                let prefix = F::ir_prefix_from_bits(F::addr_to_bits(ip), F::BITS)
                    .unwrap_or_else(|| unreachable!());
                more_specific.push((prefix, &ACCEPT_ACTIONS));
                if more_specific.len() > max_more_specific {
                    return None;
                }
            }
        }

        sort_most_specific_first::<F, _>(&mut more_specific);
        Some((more_specific, fallback))
    }

    #[allow(clippy::type_complexity)]
    pub fn query_v4_constrained(
        &self,
        q_addr: Ipv4Addr,
        q_len: u8,
        max_more_specific: usize,
    ) -> Option<(Vec<(Ipv4Prefix, &[FibAction])>, Option<&[FibAction]>)> {
        self.query_constrained_family::<Ipv4>(
            &self.relative.v4,
            &self.binding.local_v4,
            &self.local_connected_v4,
            q_addr,
            q_len,
            max_more_specific,
        )
    }

    #[allow(clippy::type_complexity)]
    pub fn query_v6_constrained(
        &self,
        q_addr: Ipv6Addr,
        q_len: u8,
        max_more_specific: usize,
    ) -> Option<(Vec<(Ipv6Prefix, &[FibAction])>, Option<&[FibAction]>)> {
        self.query_constrained_family::<Ipv6>(
            &self.relative.v6,
            &self.binding.local_v6,
            &self.local_connected_v6,
            q_addr,
            q_len,
            max_more_specific,
        )
    }

    #[inline]
    fn for_each_ecmp_entry_family<F: IpFamily>(
        &self,
        trie: &PrefixTrie,
        local_ips: &[F::Addr],
        local_connected: &[(F::IrPrefix, u32)],
        mut f: impl FnMut(F::IrPrefix, &[FibAction]),
    ) {
        if self.bound_offsets.iter().any(|&(_, len)| len > 1) {
            let resolved_sets = self.resolved_action_sets();
            trie.for_each::<F>(|prefix, id| {
                let actions = resolved_sets[id as usize].as_slice();
                if actions.len() > 1
                    && !is_shadowed_by_overlay::<F>(prefix, local_ips, local_connected)
                {
                    f(prefix, actions);
                }
            });
        }
        if self.local_bound_offsets.iter().any(|&(_, len)| len > 1) {
            let local_sets = self.ensure_local_action_sets();
            for &(prefix, id) in local_connected {
                let actions = local_sets[id as usize].as_ref();
                if actions.len() > 1 {
                    f(prefix, actions);
                }
            }
        }
    }

    /// Visits every unshadowed IPv4 FIB entry with more than one ECMP action, without
    /// allocating or sorting non-ECMP entries.
    pub fn for_each_ecmp_v4_entry(&self, f: impl FnMut(Ipv4Prefix, &[FibAction])) {
        self.for_each_ecmp_entry_family::<Ipv4>(
            &self.relative.v4,
            &self.binding.local_v4,
            &self.local_connected_v4,
            f,
        );
    }

    /// Visits every unshadowed IPv6 FIB entry with more than one ECMP action, without
    /// allocating or sorting non-ECMP entries.
    pub fn for_each_ecmp_v6_entry(&self, f: impl FnMut(Ipv6Prefix, &[FibAction])) {
        self.for_each_ecmp_entry_family::<Ipv6>(
            &self.relative.v6,
            &self.binding.local_v6,
            &self.local_connected_v6,
            f,
        );
    }
}
