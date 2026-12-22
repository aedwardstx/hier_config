#[allow(clippy::wildcard_imports)]
use super::*;

/// Bidirectional `IpPrefix <-> PrefixId(u32)` interner supporting `Arc` parent inheritance.
#[derive(Debug, Clone)]
pub struct PrefixArena {
    inner: LayeredArena<IpPrefix, PrefixId>,
    v4_index: LayeredU64Map,
    v4_len_mask: u64,
    v6_len_mask: [u64; 3],
    max_entries: u32,
}

impl Default for PrefixArena {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_PREFIXES)
    }
}

#[inline]
const fn pack_v4_key(masked_bits: u32, len: u8) -> u64 {
    ((masked_bits as u64) << 8) | (len as u64)
}

impl_layered_arena_basics!(
    PrefixArena,
    "Creates an empty [`PrefixArena`].",
    "Returns the total number of interned prefixes (parent + local).",
    "Returns `true` if no prefixes have been interned."
);

impl PrefixArena {
    /// Creates an empty [`PrefixArena`] with an explicit capacity ceiling.
    #[must_use]
    pub fn with_max_entries(max_entries: u32) -> Self {
        Self {
            inner: LayeredArena::default(),
            v4_index: LayeredU64Map::default(),
            v4_len_mask: 0,
            v6_len_mask: [0; 3],
            max_entries,
        }
    }

    /// Returns the configured maximum number of unique canonical prefixes.
    #[must_use]
    pub const fn max_entries(&self) -> u32 {
        self.max_entries
    }

    /// Updates the configured maximum number of unique canonical prefixes.
    pub const fn set_max_entries(&mut self, max_entries: u32) {
        self.max_entries = max_entries;
    }

    /// Freezes local entries (if any) into a shared parent [`Arc`] and returns a forked child
    /// in `O(1)` without cloning parent IPv4 prefix maps.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            inner: self.inner.fork(),
            v4_index: self.v4_index.fork(),
            v4_len_mask: self.v4_len_mask,
            v6_len_mask: self.v6_len_mask,
            max_entries: self.max_entries,
        }
    }

    /// Fast-path lookup for an already-masked canonical IPv4 `(masked_bits, len)` pair
    /// using a packed `u64` key without constructing or hashing an [`IpPrefix`].
    #[inline]
    #[must_use]
    pub fn lookup_v4_bits(&self, masked_bits: u32, len: u8) -> Option<PrefixId> {
        self.v4_index.lookup(pack_v4_key(masked_bits, len))
    }

    /// Looks up an already-canonicalized [`IpPrefix`] without re-masking.
    #[inline]
    #[must_use]
    pub fn lookup_canonical(&self, canon: IpPrefix) -> Option<PrefixId> {
        match canon {
            IpPrefix::V4(v4) => self.lookup_v4_bits(v4.addr().to_bits(), v4.prefix_len()),
            IpPrefix::V6(_) => self.inner.lookup(&canon),
        }
    }

    /// Looks up an existing [`PrefixId`] for `prefix` without inserting.
    #[must_use]
    pub fn lookup(&self, prefix: IpPrefix) -> Option<PrefixId> {
        self.lookup_canonical(canonical_prefix(prefix))
    }

    /// Batch-looks up up to 8 already-masked IPv4 prefixes produced by
    /// `hier_config_simd::mask_ipv4_prefix_lengths_simd`.
    #[inline]
    #[must_use]
    pub fn lookup_v4_batch8(
        &self,
        masked_ips: [u32; 8],
        lens: [u8; 8],
        count: usize,
    ) -> [Option<PrefixId>; 8] {
        let mut out = [None; 8];
        let n = count.min(8);
        for i in 0..n {
            out[i] = self.lookup_v4_bits(masked_ips[i], lens[i]);
        }
        out
    }

    /// Interns `prefix` (canonicalized) and returns its stable [`PrefixId`], or returns
    /// [`ArenaLimitError`] if inserting a new prefix would exceed `max_entries`.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::Prefixes`] if `prefix` is not already
    /// interned and `self.len() >= self.max_entries() as usize`.
    pub fn try_intern(&mut self, prefix: IpPrefix) -> Result<PrefixId, ArenaLimitError> {
        let canon = canonical_prefix(prefix);
        if let Some(id) = self.lookup_canonical(canon) {
            return Ok(id);
        }
        let id = self
            .inner
            .try_insert_new(canon, self.max_entries, ArenaKind::Prefixes)?;
        record_prefix_len_mask(canon, &mut self.v4_len_mask, &mut self.v6_len_mask);
        if let IpPrefix::V4(v4) = canon {
            self.v4_index
                .insert(pack_v4_key(v4.addr().to_bits(), v4.prefix_len()), id);
        }
        Ok(id)
    }

    /// Interns `prefix` (canonicalized) and returns its stable [`PrefixId`].
    ///
    /// # Panics
    /// Panics if inserting a new prefix exceeds `max_entries`. Use [`Self::try_intern`]
    /// to handle capacity limits fallibly.
    pub fn intern(&mut self, prefix: IpPrefix) -> PrefixId {
        self.try_intern(prefix)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Returns the bitmask of all IPv4 prefix lengths (`0..=32`) interned in this arena
    /// (including inherited parent layers).
    #[inline]
    #[must_use]
    pub const fn v4_len_mask(&self) -> u64 {
        self.v4_len_mask
    }

    /// Returns the 129-bit mask of all IPv6 prefix lengths (`0..=128`) interned in this
    /// arena (including inherited parent layers).
    #[inline]
    #[must_use]
    pub const fn v6_len_mask(&self) -> [u64; 3] {
        self.v6_len_mask
    }

    /// Resolves `id` back to its canonical [`IpPrefix`].
    #[must_use]
    pub fn get(&self, id: PrefixId) -> Option<IpPrefix> {
        self.inner.get(id.0).copied()
    }

    /// Approximate bytes consumed by this arena (including inherited parent layers).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.inner.approx_bytes(|_| 0) + self.v4_index.approx_bytes()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn shares_v4_parent_with(&self, other: &Self) -> bool {
        match (&self.v4_index.parent, &other.v4_index.parent) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn layer_depths(&self) -> (u16, u16, u16) {
        (self.v4_index.depth, self.inner.depth, MAX_LAYER_DEPTH)
    }
}

type PackedCommunities = (Box<[u64]>, Box<[ExtCommunityId]>);

/// Deduplicating BGP path-attribute arena packing standard/32-bit communities into `u64`
/// and interning rare extended string communities separately.
#[derive(Debug, Clone)]
pub struct BgpPathAttrArena {
    inner: LayeredArena<BgpPathAttrs, PathAttrId>,
    ext_communities: LayeredArena<Box<str>, ExtCommunityId>,
    max_path_attrs: u32,
    max_ext_communities: u32,
}

impl Default for BgpPathAttrArena {
    fn default() -> Self {
        Self::with_limits(DEFAULT_MAX_PATH_ATTRS, DEFAULT_MAX_EXT_COMMUNITIES)
    }
}

impl_layered_arena_basics!(
    BgpPathAttrArena,
    "Creates an empty [`BgpPathAttrArena`].",
    "Returns the total number of unique interned [`BgpPathAttrs`] entries.",
    "Returns `true` if no path attributes have been interned."
);

impl BgpPathAttrArena {
    /// Creates an empty [`BgpPathAttrArena`] with explicit capacity ceilings.
    #[must_use]
    pub fn with_limits(max_path_attrs: u32, max_ext_communities: u32) -> Self {
        Self {
            inner: LayeredArena::default(),
            ext_communities: LayeredArena::default(),
            max_path_attrs,
            max_ext_communities,
        }
    }

    /// Returns the configured maximum number of unique [`BgpPathAttrs`] entries.
    #[must_use]
    pub const fn max_path_attrs(&self) -> u32 {
        self.max_path_attrs
    }

    /// Returns the configured maximum number of unique extended community strings.
    #[must_use]
    pub const fn max_ext_communities(&self) -> u32 {
        self.max_ext_communities
    }

    /// Updates the configured capacity ceilings for path attributes and extended communities.
    pub const fn set_limits(&mut self, max_path_attrs: u32, max_ext_communities: u32) {
        self.max_path_attrs = max_path_attrs;
        self.max_ext_communities = max_ext_communities;
    }

    /// Freezes local entries into a shared [`Arc`] parent and returns a forked child.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            inner: self.inner.fork(),
            ext_communities: self.ext_communities.fork(),
            max_path_attrs: self.max_path_attrs,
            max_ext_communities: self.max_ext_communities,
        }
    }

    /// Returns the number of unique interned rare/extended string communities.
    #[must_use]
    pub const fn ext_community_len(&self) -> usize {
        self.ext_communities.len()
    }

    /// Interns a rare/extended community string into the secondary table, or returns
    /// [`ArenaLimitError`] if the extended-community cap would be exceeded.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::ExtCommunities`] if `community` is not
    /// already interned and `self.ext_community_len() >= self.max_ext_communities() as usize`.
    pub fn try_intern_ext_community(
        &mut self,
        community: &str,
    ) -> Result<ExtCommunityId, ArenaLimitError> {
        if let Some(id) = self.ext_communities.lookup(community) {
            return Ok(id);
        }
        self.ext_communities.try_insert_new(
            community.into(),
            self.max_ext_communities,
            ArenaKind::ExtCommunities,
        )
    }

    /// Interns a rare/extended community string into the secondary table.
    ///
    /// # Panics
    /// Panics if inserting a new extended community exceeds `max_ext_communities`.
    pub fn intern_ext_community(&mut self, community: &str) -> ExtCommunityId {
        self.try_intern_ext_community(community)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Resolves an [`ExtCommunityId`] back to its original string.
    #[must_use]
    pub fn get_ext_community(&self, id: ExtCommunityId) -> Option<&str> {
        self.ext_communities.get(id.0).map(Box::as_ref)
    }

    /// Looks up an existing [`PathAttrId`] without inserting.
    #[must_use]
    pub fn lookup(&self, attrs: &BgpPathAttrs) -> Option<PathAttrId> {
        self.inner.lookup(attrs)
    }

    /// Interns `attrs` and returns its stable [`PathAttrId`], or returns [`ArenaLimitError`]
    /// if inserting a new vector would exceed `max_path_attrs`.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::PathAttrs`] if `attrs` is not already
    /// interned and `self.len() >= self.max_path_attrs() as usize`.
    pub fn try_intern(&mut self, attrs: BgpPathAttrs) -> Result<PathAttrId, ArenaLimitError> {
        if let Some(id) = self.lookup(&attrs) {
            return Ok(id);
        }
        self.inner
            .try_insert_new(attrs, self.max_path_attrs, ArenaKind::PathAttrs)
    }

    /// Interns `attrs` and returns its stable [`PathAttrId`].
    ///
    /// # Panics
    /// Panics if inserting a new path-attribute vector exceeds `max_path_attrs`.
    pub fn intern(&mut self, attrs: BgpPathAttrs) -> PathAttrId {
        self.try_intern(attrs).unwrap_or_else(|err| panic!("{err}"))
    }

    fn try_pack_communities<'a>(
        &mut self,
        communities: impl IntoIterator<Item = &'a str>,
    ) -> Result<PackedCommunities, ArenaLimitError> {
        let mut packed = Vec::new();
        let mut ext = Vec::new();
        for comm in communities {
            if let Some(p) = pack_community(comm) {
                packed.push(p);
            } else {
                ext.push(self.try_intern_ext_community(comm)?);
            }
        }
        packed.sort_unstable();
        packed.dedup();
        ext.sort_unstable();
        ext.dedup();
        Ok((packed.into_boxed_slice(), ext.into_boxed_slice()))
    }

    #[cfg(test)]
    /// # Panics
    /// Panics if interning an extended community exceeds the arena limit.
    pub fn pack_communities<'a>(
        &mut self,
        communities: impl IntoIterator<Item = &'a str>,
    ) -> PackedCommunities {
        self.try_pack_communities(communities)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Builds a [`BgpPathAttrs`] from a [`BgpRoute`] (packing standard/32-bit communities
    /// into `u64` and interning rare strings) and interns it fallibly.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if either the extended-community cap or the path-attribute
    /// cap would be exceeded.
    pub fn try_intern_from_bgp_route(
        &mut self,
        route: &BgpRoute,
    ) -> Result<PathAttrId, ArenaLimitError> {
        let (communities, ext_communities) =
            self.try_pack_communities(route.communities.iter().map(String::as_str))?;
        let attrs = BgpPathAttrs {
            weight: route.weight,
            local_pref: route.local_preference,
            med: route.med,
            origin: route.origin,
            is_ebgp: route.is_ebgp,
            locally_originated: route.locally_originated,
            tag: route.tag,
            as_path: route.as_path.clone().into_boxed_slice(),
            confed_as_path: route.confed_as_path.clone().into_boxed_slice(),
            communities,
            ext_communities,
            aggregator: route.aggregator,
            color: route.color,
            color2: route.color2,
        };
        self.try_intern(attrs)
    }

    /// Builds a [`BgpPathAttrs`] from a [`BgpRoute`] (packing standard/32-bit communities
    /// into `u64` and interning rare strings) and interns it.
    ///
    /// # Panics
    /// Panics if inserting a new extended community or path-attribute vector exceeds
    /// the configured limits. Use [`Self::try_intern_from_bgp_route`] for fallible interning.
    pub fn intern_from_bgp_route(&mut self, route: &BgpRoute) -> PathAttrId {
        self.try_intern_from_bgp_route(route)
            .unwrap_or_else(|err| panic!("{err}"))
    }

    /// Builds a [`BgpPathAttrs`] directly from a convergence-internal
    /// [`ConvBgpRoute`] without cloning into a temporary [`BgpRoute`]
    /// or round-tripping packed `u64` communities through `String`s.
    pub fn intern_from_conv_bgp_route(&mut self, route: &ConvBgpRoute) -> PathAttrId {
        let communities: Box<[u64]> = route.attrs.communities.as_ref().into();
        let ext_communities: Box<[ExtCommunityId]> = if route.attrs.extra_ext_communities.is_empty()
        {
            route.attrs.ext_communities.as_ref().into()
        } else {
            let mut merged = Vec::with_capacity(
                route.attrs.ext_communities.len() + route.attrs.extra_ext_communities.len(),
            );
            merged.extend_from_slice(&route.attrs.ext_communities);
            for raw in route.attrs.extra_ext_communities.iter() {
                merged.push(self.intern_ext_community(raw));
            }
            merged.sort_unstable();
            merged.dedup();
            merged.into_boxed_slice()
        };
        let attrs = BgpPathAttrs {
            weight: route.weight,
            local_pref: route.local_preference,
            med: route.med,
            origin: route.origin,
            is_ebgp: route.is_ebgp,
            locally_originated: route.locally_originated,
            tag: route.tag,
            as_path: route.as_path().into(),
            confed_as_path: route.confed_as_path().into(),
            communities,
            ext_communities,
            aggregator: route.attrs.aggregator,
            color: route.attrs.color,
            color2: route.attrs.color2,
        };
        self.intern(attrs)
    }

    /// Resolves `id` back to its [`BgpPathAttrs`].
    #[must_use]
    pub fn get(&self, id: PathAttrId) -> Option<&BgpPathAttrs> {
        self.inner.get(id.0)
    }

    /// Reconstructs the full `BTreeSet<String>` of communities for `attrs`.
    #[must_use]
    pub fn reconstruct_communities(&self, attrs: &BgpPathAttrs) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for &packed in &attrs.communities {
            out.insert(unpack_community(packed));
        }
        for &ext_id in &attrs.ext_communities {
            if let Some(s) = self.get_ext_community(ext_id) {
                out.insert(s.to_string());
            }
        }
        out
    }

    /// Approximate bytes consumed by this arena (including extended communities and parents).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.ext_communities.approx_bytes(|s| s.len())
            + self.inner.approx_bytes(BgpPathAttrs::heap_bytes)
    }

    #[doc(hidden)]
    #[must_use]
    pub const fn entries_capacity(&self) -> usize {
        self.inner.entries.capacity()
    }
}

/// Deduplicating arena for sorted device-relative ECMP [`CompactNextHop`] groups.
#[derive(Debug, Clone)]
pub struct NextHopGroupArena {
    inner: LayeredArena<Box<[CompactNextHop]>, NextHopGroupId>,
    max_entries: u32,
}

impl Default for NextHopGroupArena {
    fn default() -> Self {
        Self::with_max_entries(DEFAULT_MAX_NH_GROUPS)
    }
}

impl_layered_arena_basics!(
    NextHopGroupArena,
    "Creates an empty [`NextHopGroupArena`].",
    "Returns the total number of unique interned next-hop groups.",
    "Returns `true` if no next-hop groups have been interned."
);

impl NextHopGroupArena {
    /// Creates an empty [`NextHopGroupArena`] with an explicit capacity ceiling.
    #[must_use]
    pub fn with_max_entries(max_entries: u32) -> Self {
        Self {
            inner: LayeredArena::default(),
            max_entries,
        }
    }

    /// Returns the configured maximum number of unique next-hop groups.
    #[must_use]
    pub const fn max_entries(&self) -> u32 {
        self.max_entries
    }

    /// Updates the configured maximum number of unique next-hop groups.
    pub const fn set_max_entries(&mut self, max_entries: u32) {
        self.max_entries = max_entries;
    }

    /// Freezes local entries into a shared [`Arc`] parent and returns a forked child.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            inner: self.inner.fork(),
            max_entries: self.max_entries,
        }
    }

    /// Looks up an existing [`NextHopGroupId`] for a canonicalized slice without inserting.
    #[must_use]
    pub fn lookup(&self, group: &[CompactNextHop]) -> Option<NextHopGroupId> {
        self.inner.lookup(group)
    }

    /// Sorts, deduplicates, and interns `group` into a stable [`NextHopGroupId`], or returns
    /// [`ArenaLimitError`] if inserting a new group would exceed `max_entries`.
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] with [`ArenaKind::NextHopGroups`] if `group` is not already
    /// interned and `self.len() >= self.max_entries() as usize`.
    pub fn try_intern(
        &mut self,
        mut group: Vec<CompactNextHop>,
    ) -> Result<NextHopGroupId, ArenaLimitError> {
        if group.len() > 1 {
            group.sort_unstable();
            group.dedup();
        }
        if let Some(id) = self.lookup(&group) {
            return Ok(id);
        }
        self.inner.try_insert_new(
            group.into_boxed_slice(),
            self.max_entries,
            ArenaKind::NextHopGroups,
        )
    }

    /// Sorts, deduplicates, and interns `group` into a stable [`NextHopGroupId`].
    ///
    /// # Panics
    /// Panics if inserting a new next-hop group exceeds `max_entries`.
    pub fn intern(&mut self, group: Vec<CompactNextHop>) -> NextHopGroupId {
        self.try_intern(group).unwrap_or_else(|err| panic!("{err}"))
    }

    /// Resolves `id` back to its slice of [`CompactNextHop`]s.
    #[must_use]
    pub fn get(&self, id: NextHopGroupId) -> Option<&[CompactNextHop]> {
        self.inner.get(id.0).map(Box::as_ref)
    }

    /// Approximate bytes consumed by this arena (including inherited parent layers).
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        self.inner
            .approx_bytes(|g| g.len() * size_of::<CompactNextHop>())
    }
}

/// Snapshot-wide append-only, `Arc`-inheritable route interning pool.
#[derive(Debug, Clone, Default)]
pub struct RouteArena {
    /// Canonical prefix interner (`IpPrefix <-> PrefixId`).
    pub prefixes: PrefixArena,
    /// BGP path-attribute interner (`BgpPathAttrs <-> PathAttrId`).
    pub path_attrs: BgpPathAttrArena,
    /// Device-relative ECMP next-hop group interner (`[CompactNextHop] <-> NextHopGroupId`).
    pub next_hop_groups: NextHopGroupArena,
}

impl RouteArena {
    /// Returns an `O(1)` forked child [`RouteArena`] inheriting every parent `PrefixId`,
    /// `PathAttrId`, and `NextHopGroupId` without remapping or copying frozen parent layers.
    #[must_use]
    pub fn fork_from_arc(parent: &Arc<Self>) -> Self {
        let mut cloned = (**parent).clone();
        cloned.fork()
    }

    /// Creates an empty [`RouteArena`] with default [`RouteArenaLimits`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty [`RouteArena`] enforcing the configured [`RouteArenaLimits`].
    #[must_use]
    pub fn with_limits(limits: RouteArenaLimits) -> Self {
        Self {
            prefixes: PrefixArena::with_max_entries(limits.max_prefixes),
            path_attrs: BgpPathAttrArena::with_limits(
                limits.max_path_attrs,
                limits.max_ext_communities,
            ),
            next_hop_groups: NextHopGroupArena::with_max_entries(limits.max_nh_groups),
        }
    }

    /// Returns the active [`RouteArenaLimits`] across all sub-arenas.
    #[must_use]
    pub const fn limits(&self) -> RouteArenaLimits {
        RouteArenaLimits {
            max_prefixes: self.prefixes.max_entries(),
            max_path_attrs: self.path_attrs.max_path_attrs(),
            max_nh_groups: self.next_hop_groups.max_entries(),
            max_ext_communities: self.path_attrs.max_ext_communities(),
        }
    }

    /// Updates the [`RouteArenaLimits`] across all sub-arenas.
    pub const fn set_limits(&mut self, limits: RouteArenaLimits) {
        self.prefixes.set_max_entries(limits.max_prefixes);
        self.path_attrs
            .set_limits(limits.max_path_attrs, limits.max_ext_communities);
        self.next_hop_groups.set_max_entries(limits.max_nh_groups);
    }

    /// Fallibly interns a canonical prefix into [`Self::prefixes`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_prefixes` would be exceeded.
    pub fn try_intern_prefix(&mut self, prefix: IpPrefix) -> Result<PrefixId, ArenaLimitError> {
        self.prefixes.try_intern(prefix)
    }

    /// Fallibly interns a BGP path-attribute vector into [`Self::path_attrs`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_path_attrs` would be exceeded.
    pub fn try_intern_path_attrs(
        &mut self,
        attrs: BgpPathAttrs,
    ) -> Result<PathAttrId, ArenaLimitError> {
        self.path_attrs.try_intern(attrs)
    }

    /// Fallibly interns a rare/extended community string into [`Self::path_attrs`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_ext_communities` would be exceeded.
    pub fn try_intern_ext_community(
        &mut self,
        community: &str,
    ) -> Result<ExtCommunityId, ArenaLimitError> {
        self.path_attrs.try_intern_ext_community(community)
    }

    /// Fallibly interns a next-hop group into [`Self::next_hop_groups`].
    ///
    /// # Errors
    /// Returns [`ArenaLimitError`] if `max_nh_groups` would be exceeded.
    pub fn try_intern_nh_group(
        &mut self,
        group: Vec<CompactNextHop>,
    ) -> Result<NextHopGroupId, ArenaLimitError> {
        self.next_hop_groups.try_intern(group)
    }

    /// Freezes all current layers into shared [`Arc`] parents and returns a forked child
    /// arena that preserves every parent [`PrefixId`], [`PathAttrId`], and [`NextHopGroupId`]
    /// without remapping.
    #[must_use]
    pub fn fork(&mut self) -> Self {
        Self {
            prefixes: self.prefixes.fork(),
            path_attrs: self.path_attrs.fork(),
            next_hop_groups: self.next_hop_groups.fork(),
        }
    }

    /// Approximate memory footprint in bytes across all sub-arenas.
    #[must_use]
    pub fn arena_bytes(&self) -> usize {
        self.prefixes.approx_bytes()
            + self.path_attrs.approx_bytes()
            + self.next_hop_groups.approx_bytes()
    }
}
