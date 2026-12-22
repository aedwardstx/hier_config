//! Factored `DEC × Policy-AP` symbolic dataplane engine with content-addressed
//! policy compilation and branch-local predicate overlay refinements.
//!
//! Separates two orthogonal packet-space dimensions:
//!
//! 1. **Destination Equivalence Classes ([`DecTableV4`] / [`DecTableV6`])**: Maximal
//!    elementary IPv4 (`u32`) and IPv6 (`u128`) destination intervals `[lo..=hi]`
//!    induced by the converged FIBs across the snapshot. Even a 500-device fabric
//!    with 567k RIB entries typically has only `~6,000–7,000` unique destination
//!    intervals.
//! 2. **Policy Atomic Predicates ([`PolicyApBasis`])**: Mutually disjoint equivalence
//!    classes compiled from unique ACLs and query header constraints using the
//!    8-level [`FddArena`] (deduplicated by ACL content).
//! 3. **Branch-Local Overlays ([`BranchPredicateOverlay`])**: Immutable-base
//!    refinement tables allowing forked branches (`pr/*`) to split only the handful
//!    of base atoms touched by modified policies without mutating `production` or
//!    `intended/composite`.

use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_ir::{
    DEFAULT_VRF, Ipv4Prefix as IrIpv4Prefix, Ipv6Prefix as IrIpv6Prefix, NeutralInterface,
};
pub use hier_config_symbolic::atomic_predicates::{
    ApLimitError, AtomBitSet, BranchPredicateOverlay, DecInterval, DecIntervalV4, DecIntervalV6,
    MAX_POLICY_ATOMS, PolicyApBasis,
};
use hier_config_symbolic::atomic_predicates::{DecSlice, bitset_from_start, lift_bitset};
use hier_config_topology::{NodeInterface, RuntimeResolutions};
use rustc_hash::{FxHashMap, FxHashSet, FxHasher};

use crate::bdd::{BddArena, BddId, DEFAULT_MAX_BDD_NODES};
use crate::bmp_store::FactoredIndexMemoryStats;
use crate::cube_summary::{HeaderCubeSummary, summarize_header_space};
use crate::fdd::{FddArena, FddField, FddId};
use crate::fib::FibAction;
use crate::header_space::{Flow, FlowWitness};
use crate::ip_family::IpFamily;
use crate::linux_tc::PacketMeta;
use crate::traceroute::{
    FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, StaticArpResolution,
    find_junos_protect_re_iface, local_proxy_arp_edges, resolve_static_arp_target,
};
use crate::{Dataplane, DataplaneInterner, GlobalIfaceId, GlobalVrfId};

/// Bounded FDD node budget for snapshot-wide Layer 2 [`PolicyApBasis`] compilation.
const FACTORED_MAX_FDD_NODES: usize = 65_536;
/// Bounded FDD interval-edge pool budget (16 MiB) for snapshot-wide Layer 2 [`PolicyApBasis`].
const FACTORED_MAX_FDD_EDGE_BYTES: usize = 16 * 1024 * 1024;

/// Snapshot-wide IPv4 Destination Equivalence Class (DEC) partition built from
/// converged FIB prefixes.
#[derive(Debug, Clone)]
pub struct DecTableV4 {
    intervals: Vec<DecIntervalV4>,
}

/// Backward-compatible alias for [`DecTableV4`].
pub type DecTable = DecTableV4;

fn collect_dataplane_fib_entries<P>(
    dataplane: &Dataplane,
    include_fib: impl Fn(&crate::fib::VrfFib) -> bool,
    for_each_shared: impl Fn(&crate::fib::VrfFib, &mut dyn FnMut(P)),
    for_each_local: impl Fn(&crate::fib::VrfFib, &mut dyn FnMut(P)),
    mut push: impl FnMut(P),
) {
    let mut seen_rel: FxHashSet<usize> = FxHashSet::default();
    for vrf_fibs in dataplane.fibs().values() {
        for fib in vrf_fibs.values() {
            if !include_fib(fib) {
                continue;
            }
            let rel_ptr = Arc::as_ptr(fib.relative_fib()) as usize;
            if seen_rel.insert(rel_ptr) {
                for_each_shared(fib, &mut push);
            }
            for_each_local(fib, &mut push);
        }
    }
}

impl DecTableV4 {
    /// Builds the coarsest elementary IPv4 destination interval partition across all
    /// FIBs in `dataplane`, walking each unique shared [`crate::fib::RelativeVrfFib`]
    /// trie at most once.
    pub fn from_dataplane(dataplane: &Dataplane) -> Self {
        let mut cuts: Vec<u64> = Vec::with_capacity(256);
        cuts.push(0);
        cuts.push(u64::from(u32::MAX) + 1);
        collect_dataplane_fib_entries(
            dataplane,
            |_| true,
            |fib, push| fib.for_each_shared_v4_entry(|pfx, _| push(pfx)),
            |fib, push| {
                for (pfx, _) in fib.local_v4_overlay_entries() {
                    push(pfx);
                }
            },
            |pfx| {
                let (lo, hi) = ipv4_bounds(pfx);
                cuts.push(u64::from(lo));
                cuts.push(u64::from(hi) + 1);
            },
        );
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv4_addresses {
                let bits = u64::from(pfx.addr().to_bits());
                cuts.push(bits);
                cuts.push(bits + 1);
            }
        }
        for dev in dataplane.snapshot().devices().values() {
            for iface in dev.neutral.interfaces.values() {
                for entry in iface.static_arp_entries() {
                    if let IpAddr::V4(v4) = entry.ip {
                        let bits = u64::from(v4.to_bits());
                        cuts.push(bits);
                        cuts.push(bits + 1);
                    }
                }
            }
        }
        Self::from_cuts(cuts)
    }

    fn from_cuts(mut cuts: Vec<u64>) -> Self {
        cuts.sort_unstable();
        cuts.dedup();
        let intervals = cuts
            .windows(2)
            .map(|pair| {
                #[allow(clippy::cast_possible_truncation)]
                DecIntervalV4 {
                    lo: pair[0] as u32,
                    hi: (pair[1] - 1) as u32,
                }
            })
            .collect();
        Self { intervals }
    }

    /// Number of elementary destination intervals.
    pub const fn len(&self) -> usize {
        self.intervals.len()
    }

    /// Returns `true` if the table has no intervals.
    pub const fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    /// Returns the interval at `dec_id`.
    pub fn interval(&self, dec_id: usize) -> DecIntervalV4 {
        self.intervals[dec_id]
    }

    /// Returns a bitset of all DECs overlapping `[lo..=hi]`.
    pub fn bitset_for_bounds(&self, lo: u32, hi: u32) -> AtomBitSet {
        let start = hier_config_simd::partition_point_u32_key_simd(&self.intervals, lo, |d| d.hi);
        bitset_from_start(&self.intervals, start, &hi, |d| d.lo)
    }

    /// Returns the approximate heap bytes occupied by this IPv4 DEC table.
    #[must_use]
    pub const fn byte_size(&self) -> usize {
        self.intervals.capacity() * size_of::<DecIntervalV4>()
    }
}

/// Snapshot-wide IPv6 Destination Equivalence Class (DEC) partition built from
/// converged FIB prefixes using overflow-safe `u128` boundary events.
#[derive(Debug, Clone)]
pub struct DecTableV6 {
    intervals: Vec<DecIntervalV6>,
}

impl DecTableV6 {
    fn push_prefix_starts(starts: &mut Vec<u128>, pfx: IrIpv6Prefix) {
        let (lo, hi) = ipv6_bounds(pfx);
        starts.push(lo);
        if let Some(after) = hi.checked_add(1) {
            starts.push(after);
        }
    }

    /// Builds the coarsest elementary IPv6 destination interval partition across all
    /// FIBs in `dataplane` without overflowing at `u128::MAX` (`ffff:.../128`),
    /// walking each unique shared [`crate::fib::RelativeVrfFib`] trie at most once.
    pub fn from_dataplane(dataplane: &Dataplane) -> Self {
        let mut starts: Vec<u128> = Vec::with_capacity(256);
        starts.push(0);
        collect_dataplane_fib_entries(
            dataplane,
            crate::fib::VrfFib::has_ipv6_entries,
            |fib, push| fib.for_each_shared_v6_entry(|pfx, _| push(pfx)),
            |fib, push| {
                for (pfx, _) in fib.local_v6_overlay_entries() {
                    push(pfx);
                }
            },
            |pfx| Self::push_prefix_starts(&mut starts, pfx),
        );
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv6_addresses {
                if let Ok(host_pfx) = IrIpv6Prefix::new(pfx.addr(), 128) {
                    Self::push_prefix_starts(&mut starts, host_pfx);
                }
            }
        }
        for dev in dataplane.snapshot().devices().values() {
            for iface in dev.neutral.interfaces.values() {
                for entry in iface.static_arp_entries() {
                    if let IpAddr::V6(v6) = entry.ip
                        && let Ok(host_pfx) = IrIpv6Prefix::new(v6, 128)
                    {
                        Self::push_prefix_starts(&mut starts, host_pfx);
                    }
                }
            }
        }
        Self::from_starts(starts)
    }

    /// Builds the coarsest elementary IPv6 destination interval partition from an
    /// arbitrary iterator of IPv6 prefixes using checked `u128` start boundaries.
    pub fn from_prefixes(prefixes: impl IntoIterator<Item = IrIpv6Prefix>) -> Self {
        let mut starts: Vec<u128> = Vec::with_capacity(256);
        starts.push(0);
        for pfx in prefixes {
            Self::push_prefix_starts(&mut starts, pfx);
        }
        Self::from_starts(starts)
    }

    fn from_starts(mut starts: Vec<u128>) -> Self {
        starts.sort_unstable();
        starts.dedup();

        let mut intervals = Vec::with_capacity(starts.len());
        for i in 0..starts.len() {
            let lo = starts[i];
            let hi = if i + 1 < starts.len() {
                starts[i + 1] - 1
            } else {
                u128::MAX
            };
            intervals.push(DecIntervalV6 { lo, hi });
        }
        Self { intervals }
    }

    /// Number of elementary IPv6 destination intervals.
    pub const fn len(&self) -> usize {
        self.intervals.len()
    }

    /// Returns `true` if the table has no intervals.
    pub const fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    /// Returns the interval at `dec_id`.
    pub fn interval(&self, dec_id: usize) -> DecIntervalV6 {
        self.intervals[dec_id]
    }

    /// Returns a bitset of all IPv6 DECs overlapping `[lo..=hi]`.
    pub fn bitset_for_bounds(&self, lo: u128, hi: u128) -> AtomBitSet {
        let start = hier_config_simd::find_interval_u128_key_simd(&self.intervals, lo, |d| d.hi);
        bitset_from_start(&self.intervals, start, &hi, |d| d.lo)
    }

    /// Returns the approximate heap bytes occupied by this IPv6 DEC table.
    #[must_use]
    pub const fn byte_size(&self) -> usize {
        self.intervals.capacity() * size_of::<DecIntervalV6>()
    }
}

#[derive(Debug, Clone)]
enum DecTableShared {
    V4(Arc<DecTableV4>),
    V6(Arc<DecTableV6>),
}

impl DecTableShared {
    fn as_ref(&self) -> DecTableRef<'_> {
        match self {
            Self::V4(t) => DecTableRef::V4(t),
            Self::V6(t) => DecTableRef::V6(t),
        }
    }

    fn ptr_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4(a), Self::V4(b)) => Arc::ptr_eq(a, b),
            (Self::V6(a), Self::V6(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

#[derive(Clone, Copy)]
enum DecTableRef<'a> {
    V4(&'a DecTableV4),
    V6(&'a DecTableV6),
}

impl<'a> DecTableRef<'a> {
    fn as_slice(self) -> DecSlice<'a> {
        match self {
            Self::V4(t) => DecSlice::V4(&t.intervals),
            Self::V6(t) => DecSlice::V6(&t.intervals),
        }
    }

    const fn len(self) -> usize {
        match self {
            Self::V4(t) => t.len(),
            Self::V6(t) => t.len(),
        }
    }

    fn bitset_for_bounds_u128(self, lo: u128, hi: u128) -> AtomBitSet {
        match self {
            Self::V4(t) => {
                if lo > u128::from(u32::MAX) {
                    return AtomBitSet::empty(t.len());
                }
                #[allow(clippy::cast_possible_truncation)]
                let lo32 = lo as u32;
                #[allow(clippy::cast_possible_truncation)]
                let hi32 = hi.min(u128::from(u32::MAX)) as u32;
                t.bitset_for_bounds(lo32, hi32)
            }
            Self::V6(t) => t.bitset_for_bounds(lo, hi),
        }
    }

    fn merged_intervals(self, decs: &AtomBitSet) -> Vec<(u128, u128)> {
        let mut out: Vec<(u128, u128)> = Vec::new();
        for dec_id in decs.iter_ones() {
            let (lo, hi) = self.bounds_u128(dec_id);
            if let Some(last) = out.last_mut()
                && lo <= last.1.saturating_add(1)
            {
                if hi > last.1 {
                    last.1 = hi;
                }
                continue;
            }
            out.push((lo, hi));
        }
        out
    }

    fn probe_addr(self, dec_id: usize) -> IpAddr {
        match self {
            Self::V4(t) => IpAddr::V4(Ipv4Addr::from_bits(t.interval(dec_id).lo)),
            Self::V6(t) => IpAddr::V6(Ipv6Addr::from_bits(t.interval(dec_id).lo)),
        }
    }

    fn bounds_u128(self, dec_id: usize) -> (u128, u128) {
        match self {
            Self::V4(t) => {
                let iv = t.interval(dec_id);
                (u128::from(iv.lo), u128::from(iv.hi))
            }
            Self::V6(t) => {
                let iv = t.interval(dec_id);
                (iv.lo, iv.hi)
            }
        }
    }

    fn acl_name(self, iface: &NeutralInterface, ingress: bool) -> Option<&str> {
        match (self, ingress) {
            (Self::V4(_), true) => iface.ingress_ipv4_acl(),
            (Self::V4(_), false) => iface.egress_ipv4_acl(),
            (Self::V6(_), true) => iface.ingress_ipv6_acl(),
            (Self::V6(_), false) => iface.egress_ipv6_acl(),
        }
    }

    fn copp_acl_name(self, cfg: &hier_config_ir::NeutralConfig) -> Option<&str> {
        let mgmt = cfg.management.as_deref()?;
        match self {
            Self::V4(_) => mgmt.copp.host_protect_acl_v4.as_deref(),
            Self::V6(_) => mgmt.copp.host_protect_acl_v6.as_deref(),
        }
    }

    fn decs_for_interface_subnets(self, iface: &NeutralInterface) -> AtomBitSet {
        let mut out = AtomBitSet::empty(self.len());
        match self {
            Self::V4(t) => {
                for &pfx in iface.ipv4_addresses() {
                    let (lo, hi) = ipv4_bounds(pfx);
                    out.union_with(&t.bitset_for_bounds(lo, hi));
                }
            }
            Self::V6(t) => {
                for &pfx in iface.ipv6_addresses() {
                    let (lo, hi) = ipv6_bounds(pfx);
                    out.union_with(&t.bitset_for_bounds(lo, hi));
                }
            }
        }
        out
    }

    const fn is_ipv6(self) -> bool {
        matches!(self, Self::V6(_))
    }

    fn peer_matches_nh(self, iface: &NeutralInterface, nh: IpAddr) -> bool {
        let _ = self;
        match nh {
            IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|a| a.addr() == v4),
            IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|a| a.addr() == v6),
        }
    }

    fn dec_for_ip(self, ip: IpAddr) -> Option<usize> {
        match (self, ip) {
            (Self::V4(t), IpAddr::V4(v4)) => {
                let bits = v4.to_bits();
                let idx =
                    hier_config_simd::partition_point_u32_key_simd(&t.intervals, bits, |d| d.hi);
                t.intervals
                    .get(idx)
                    .filter(|d| d.lo <= bits && bits <= d.hi)
                    .map(|_| idx)
            }
            (Self::V6(t), IpAddr::V6(v6)) => {
                let bits = v6.to_bits();
                let idx =
                    hier_config_simd::find_interval_u128_key_simd(&t.intervals, bits, |d| d.hi);
                t.intervals
                    .get(idx)
                    .filter(|d| d.lo <= bits && bits <= d.hi)
                    .map(|_| idx)
            }
            _ => None,
        }
    }

    fn all_owned_decs(self, dataplane: &Dataplane) -> AtomBitSet {
        let mut owned = AtomBitSet::empty(self.len());
        let mut mark_lists = |v4s: &[IrIpv4Prefix], v6s: &[IrIpv6Prefix]| {
            let mut mark = |ip: IpAddr| {
                if let Some(idx) = self.dec_for_ip(ip) {
                    owned.set(idx);
                }
            };
            match self {
                Self::V4(_) => v4s.iter().for_each(|p| mark(IpAddr::V4(p.addr()))),
                Self::V6(_) => v6s.iter().for_each(|p| mark(IpAddr::V6(p.addr()))),
            }
        };
        let snapshot = dataplane.snapshot();
        for dev in snapshot.devices().values() {
            for iface in dev.neutral.interfaces.values().filter(|i| i.is_enabled()) {
                mark_lists(iface.ipv4_addresses(), iface.ipv6_addresses());
            }
        }
        for host in snapshot.hosts().values() {
            mark_lists(&host.ipv4_addresses, &host.ipv6_addresses);
        }
        owned
    }
}

#[derive(Debug)]
struct FactoredFamilyIndex {
    dec_table: DecTableShared,
    all_owned_decs: Arc<AtomBitSet>,
    basis: Arc<PolicyApBasis>,
    device_acl_pred_idx: FxHashMap<String, FxHashMap<String, usize>>,
    unique_acls: FxHashMap<(u64, u64), usize>,
    base_basis_ptr: Option<usize>,
    base_to_refined: Option<Arc<[Vec<usize>]>>,
    used_overlay: bool,
}

impl FactoredFamilyIndex {
    fn try_build<F: ApFamily>(dataplane: &Dataplane, max_atoms: usize) -> Result<Self, ApLimitError>
    where
        F::Acl: Sized,
    {
        let dec_table = F::build_dec_shared(dataplane);
        let dec_ref = dec_table.as_ref();
        let all_owned_decs = Arc::new(dec_ref.all_owned_decs(dataplane));
        let mut fdd_arena = FddArena::with_max_nodes(FACTORED_MAX_FDD_NODES);
        fdd_arena.set_max_edge_bytes(FACTORED_MAX_FDD_EDGE_BYTES);
        let universe = F::encode_family_fdd(&mut fdd_arena);
        fdd_arena.check_limit()?;

        let mut unique_acls: FxHashMap<(u64, u64), usize> = FxHashMap::default();
        let mut acl_pred_ids: Vec<FddId> = Vec::new();
        let mut device_acl_pred_idx: FxHashMap<String, FxHashMap<String, usize>> =
            FxHashMap::default();
        let resolutions = Some(dataplane.snapshot().resolutions());

        for (node_name, dev) in dataplane.snapshot().devices() {
            let applied = collect_applied_acl_names::<F>(&dev.neutral);
            for (acl_name, acl) in F::device_acls(&dev.neutral) {
                if !applied.contains(acl_name.as_ref()) {
                    continue;
                }
                let hash_key = hash_acl_with_groups::<F>(&dev.neutral, acl, resolutions);
                let pred_idx = if let Some(&existing_idx) = unique_acls.get(&hash_key) {
                    existing_idx
                } else {
                    let permit = F::compile_acl_with_config(
                        &mut fdd_arena,
                        &dev.neutral,
                        acl,
                        universe,
                        resolutions,
                    );
                    fdd_arena.check_limit()?;
                    let idx = acl_pred_ids.len();
                    acl_pred_ids.push(permit);
                    unique_acls.insert(hash_key, idx);
                    idx
                };
                device_acl_pred_idx
                    .entry(node_name.clone())
                    .or_default()
                    .insert(acl_name.to_string(), pred_idx);
            }
        }

        let basis = Arc::new(PolicyApBasis::try_build_with_dec_slice(
            fdd_arena,
            universe,
            &acl_pred_ids,
            Some(dec_ref.as_slice()),
            max_atoms,
        )?);
        Ok(Self {
            dec_table,
            all_owned_decs,
            basis,
            device_acl_pred_idx,
            unique_acls,
            base_basis_ptr: None,
            base_to_refined: None,
            used_overlay: false,
        })
    }

    fn try_refine_from_base<F: ApFamily>(
        base: &Self,
        dataplane: &Dataplane,
        max_atoms: usize,
    ) -> Result<Self, ApLimitError>
    where
        F::Acl: Sized,
    {
        let dec_table = base.dec_table.clone();
        let dec_ref = dec_table.as_ref();
        let all_owned_decs = Arc::clone(&base.all_owned_decs);
        let resolutions = Some(dataplane.snapshot().resolutions());

        let base_pred_count = base.basis.predicate_count();
        let mut unique_acls = base.unique_acls.clone();
        let mut device_acl_pred_idx: FxHashMap<String, FxHashMap<String, usize>> =
            FxHashMap::default();
        let mut branch_pred_ids: Vec<FddId> = Vec::new();
        let mut overlay_arena: Option<FddArena> = None;
        let mut universe = FddId::TRUE;

        for (node_name, dev) in dataplane.snapshot().devices() {
            let applied = collect_applied_acl_names::<F>(&dev.neutral);
            for (acl_name, acl) in F::device_acls(&dev.neutral) {
                if !applied.contains(acl_name.as_ref()) {
                    continue;
                }
                let hash_key = hash_acl_with_groups::<F>(&dev.neutral, acl, resolutions);
                let pred_idx = if let Some(&existing_idx) = unique_acls.get(&hash_key) {
                    existing_idx
                } else {
                    let arena = overlay_arena.get_or_insert_with(|| {
                        let mut a = base.basis.arena().clone();
                        universe = F::encode_family_fdd(&mut a);
                        a
                    });
                    let permit =
                        F::compile_acl_with_config(arena, &dev.neutral, acl, universe, resolutions);
                    arena.check_limit()?;
                    let idx = base_pred_count + branch_pred_ids.len();
                    branch_pred_ids.push(permit);
                    unique_acls.insert(hash_key, idx);
                    idx
                };
                device_acl_pred_idx
                    .entry(node_name.clone())
                    .or_default()
                    .insert(acl_name.to_string(), pred_idx);
            }
        }

        let Some(arena) = overlay_arena else {
            return Ok(Self {
                dec_table,
                all_owned_decs,
                basis: Arc::clone(&base.basis),
                device_acl_pred_idx,
                unique_acls,
                base_basis_ptr: Some(Arc::as_ptr(&base.basis) as usize),
                base_to_refined: None,
                used_overlay: true,
            });
        };

        let overlay = BranchPredicateOverlay::try_refine_with_max_atoms(
            Arc::clone(&base.basis),
            arena,
            &branch_pred_ids,
            max_atoms,
        )?;
        let (refined_basis, base_to_refined) = overlay.into_refined_basis(Some(dec_ref.as_slice()));

        Ok(Self {
            dec_table,
            all_owned_decs,
            basis: Arc::new(refined_basis),
            device_acl_pred_idx,
            unique_acls,
            base_basis_ptr: Some(Arc::as_ptr(&base.basis) as usize),
            base_to_refined: Some(Arc::from(base_to_refined)),
            used_overlay: true,
        })
    }
}

fn collect_applied_acl_names<F: ApFamily>(cfg: &hier_config_ir::NeutralConfig) -> FxHashSet<&str>
where
    F::Acl: Sized,
{
    let mut applied: FxHashSet<&str> = cfg
        .interfaces
        .values()
        .flat_map(|i| {
            let (ing, eg) = F::iface_acls(i);
            ing.into_iter().chain(eg)
        })
        .collect();
    if let Some(copp) = F::copp_acl(cfg) {
        applied.insert(copp);
    }
    applied
}

/// Snapshot-wide cached Layer 2 `DEC × Policy-AP` index for IPv4 and IPv6.
///
/// Built lazily once per [`Dataplane`] via [`std::sync::OnceLock`] and reused across
/// all subsequent single-start, multi-start, differential, and Studio queries. On
/// [`Dataplane::fork_with_snapshot`] with identical routing inputs, forked snapshots
/// reuse the base [`DecTableV4`]/[`DecTableV6`] and refine only modified ACLs via
/// [`BranchPredicateOverlay::try_refine`].
#[derive(Debug)]
pub struct FactoredSnapshotIndex {
    v4: FactoredFamilyIndex,
    v6: FactoredFamilyIndex,
}

impl FactoredSnapshotIndex {
    /// Builds a fresh [`FactoredSnapshotIndex`] for `dataplane` enforcing `max_atoms`.
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if either IPv4 or IPv6 exceeds `max_atoms` or FDD node limits.
    pub fn try_build(dataplane: &Dataplane, max_atoms: usize) -> Result<Self, ApLimitError> {
        let v4 = FactoredFamilyIndex::try_build::<crate::ip_family::Ipv4>(dataplane, max_atoms)?;
        let v6 = FactoredFamilyIndex::try_build::<crate::ip_family::Ipv6>(dataplane, max_atoms)?;
        Ok(Self { v4, v6 })
    }

    /// Incrementally builds a [`FactoredSnapshotIndex`] for a forked `dataplane` sharing
    /// routing inputs with `base`, reusing base DEC tables and refining only modified ACLs
    /// via [`BranchPredicateOverlay::try_refine`].
    ///
    /// # Errors
    /// Returns [`ApLimitError`] if refined atom count exceeds `max_atoms` or FDD node limits.
    pub fn try_refine_from_base(
        base: &Self,
        dataplane: &Dataplane,
        max_atoms: usize,
    ) -> Result<Self, ApLimitError> {
        let v4 = FactoredFamilyIndex::try_refine_from_base::<crate::ip_family::Ipv4>(
            &base.v4, dataplane, max_atoms,
        )?;
        let v6 = FactoredFamilyIndex::try_refine_from_base::<crate::ip_family::Ipv6>(
            &base.v6, dataplane, max_atoms,
        )?;
        Ok(Self { v4, v6 })
    }

    /// Returns `true` if this index was built incrementally via [`BranchPredicateOverlay`].
    #[must_use]
    pub const fn used_overlay(&self) -> bool {
        self.v4.used_overlay || self.v6.used_overlay
    }

    /// Returns the cached IPv4 [`DecTableV4`].
    #[must_use]
    pub fn dec_table_v4(&self) -> &Arc<DecTableV4> {
        match &self.v4.dec_table {
            DecTableShared::V4(t) => t,
            DecTableShared::V6(_) => unreachable!("v4 index always holds DecTableV4"),
        }
    }

    /// Returns the cached IPv6 [`DecTableV6`].
    #[must_use]
    pub fn dec_table_v6(&self) -> &Arc<DecTableV6> {
        match &self.v6.dec_table {
            DecTableShared::V6(t) => t,
            DecTableShared::V4(_) => unreachable!("v6 index always holds DecTableV6"),
        }
    }

    /// Returns the cached IPv4 [`PolicyApBasis`].
    #[must_use]
    pub const fn basis_v4(&self) -> &Arc<PolicyApBasis> {
        &self.v4.basis
    }

    /// Returns the cached IPv6 [`PolicyApBasis`].
    #[must_use]
    pub const fn basis_v6(&self) -> &Arc<PolicyApBasis> {
        &self.v6.basis
    }

    /// Returns total Layer 3 [`FddArena`] bytes held by this cached index.
    #[must_use]
    pub fn fdd_arena_bytes(&self) -> usize {
        self.v4.basis.arena().byte_size() + self.v6.basis.arena().byte_size()
    }

    /// Returns a [`FactoredIndexMemoryStats`] breakdown for observability.
    #[must_use]
    pub fn memory_stats(&self, factored_fallback_count: usize) -> FactoredIndexMemoryStats {
        FactoredIndexMemoryStats {
            dec_v4: self.dec_table_v4().byte_size(),
            dec_v6: self.dec_table_v6().byte_size(),
            ap_basis: self.v4.basis.metadata_byte_size() + self.v6.basis.metadata_byte_size(),
            atom_count: self.v4.basis.atoms().len() + self.v6.basis.atoms().len(),
            factored_fallback_count,
        }
    }

    const fn family(&self, is_v6: bool) -> &FactoredFamilyIndex {
        if is_v6 { &self.v6 } else { &self.v4 }
    }
}

#[derive(Debug)]
struct FactoredQueryView {
    dec_table: DecTableShared,
    basis: Arc<PolicyApBasis>,
    snapshot_basis_ptr: usize,
    base_basis_ptr: Option<usize>,
    base_to_refined: Option<Arc<[Vec<usize>]>>,
}

#[derive(Debug)]
struct FallbackBddView {
    arena: Arc<BddArena>,
    dispositions: BTreeMap<FlowDisposition, BddId>,
}

/// Result of a factored `DEC × Policy-AP` reachability evaluation.
#[derive(Debug, Clone)]
pub struct FactoredReachabilityResult {
    /// Concrete witness [`Flow`] for each reached [`FlowDisposition`].
    pub witnesses: BTreeMap<FlowDisposition, Flow>,
    /// Optional per-disposition [`PacketMeta`] paired with [`Self::witnesses`].
    pub witness_meta: BTreeMap<FlowDisposition, PacketMeta>,
    /// Symbolic `(DecBitSet, AtomBitSet)` pairs per reached [`FlowDisposition`].
    pub dispositions: BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>>,
    query_view: Option<Arc<FactoredQueryView>>,
    fallback_bdd: Option<Arc<FallbackBddView>>,
}

impl FactoredReachabilityResult {
    const fn empty() -> Self {
        Self {
            witnesses: BTreeMap::new(),
            witness_meta: BTreeMap::new(),
            dispositions: BTreeMap::new(),
            query_view: None,
            fallback_bdd: None,
        }
    }

    /// Returns the concrete [`FlowWitness`] (`Flow` + [`PacketMeta`]) for `disposition`, if present.
    pub fn witness_with_meta_for(&self, disposition: FlowDisposition) -> Option<FlowWitness> {
        let &flow = self.witnesses.get(&disposition)?;
        let meta = self
            .witness_meta
            .get(&disposition)
            .copied()
            .unwrap_or_default();
        Some(FlowWitness { flow, meta })
    }

    /// Returns concrete [`FlowWitness`] entries for all reached dispositions.
    pub fn witnesses_with_meta(&self) -> BTreeMap<FlowDisposition, FlowWitness> {
        self.witnesses
            .iter()
            .map(|(&disp, &flow)| {
                let meta = self.witness_meta.get(&disp).copied().unwrap_or_default();
                (disp, FlowWitness { flow, meta })
            })
            .collect()
    }

    /// Returns the symbolic `(DecBitSet, AtomBitSet)` pairs per reached [`FlowDisposition`].
    pub const fn dispositions(&self) -> &BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>> {
        &self.dispositions
    }

    /// Summarizes all reached dispositions in this result into at most `max_cubes`
    /// human-readable [`HeaderCubeSummary`] entries.
    #[must_use]
    pub fn summarize_cubes(&self, max_cubes: usize) -> Vec<HeaderCubeSummary> {
        if max_cubes == 0 {
            return Vec::new();
        }
        let disps: Vec<FlowDisposition> = self.witnesses.keys().copied().collect();
        self.summarize_cubes_for_dispositions(&disps, max_cubes)
    }

    /// Summarizes a single `disposition` into at most `max_cubes` [`HeaderCubeSummary`] entries.
    #[must_use]
    pub fn summarize_cubes_for(
        &self,
        disposition: FlowDisposition,
        max_cubes: usize,
    ) -> Vec<HeaderCubeSummary> {
        if max_cubes == 0 {
            return Vec::new();
        }
        self.summarize_cubes_for_dispositions(&[disposition], max_cubes)
    }

    /// Summarizes the union of `target_dispositions` into at most `max_cubes`
    /// [`HeaderCubeSummary`] entries.
    #[must_use]
    pub fn summarize_cubes_for_dispositions(
        &self,
        target_dispositions: &[FlowDisposition],
        max_cubes: usize,
    ) -> Vec<HeaderCubeSummary> {
        if max_cubes == 0 || target_dispositions.is_empty() {
            return Vec::new();
        }
        if let Some(ref fb) = self.fallback_bdd {
            let mut out = Vec::new();
            for &disp in target_dispositions {
                if out.len() >= max_cubes {
                    break;
                }
                if let Some(&bdd) = fb.dispositions.get(&disp) {
                    let rem = max_cubes - out.len();
                    out.extend(summarize_header_space(&fb.arena, bdd, rem));
                }
            }
            out.truncate(max_cubes);
            return out;
        }
        let Some(ref view) = self.query_view else {
            return Vec::new();
        };
        let dec_ref = view.dec_table.as_ref();
        let is_v6 = dec_ref.is_ipv6();
        let mut by_atom: BTreeMap<usize, AtomBitSet> = BTreeMap::new();
        for &disp in target_dispositions {
            if let Some(pairs) = self.dispositions.get(&disp) {
                for (decs, atoms) in pairs {
                    for atom_id in atoms.iter_ones() {
                        let compat = if let Some(mask) = view.basis.atom_dst_mask().get(atom_id) {
                            decs.and(mask)
                        } else {
                            decs.clone()
                        };
                        if !compat.is_empty() {
                            by_atom
                                .entry(atom_id)
                                .and_modify(|existing| existing.union_with(&compat))
                                .or_insert(compat);
                        }
                    }
                }
            }
        }
        let mut out = Vec::new();
        for (atom_id, decs) in by_atom {
            if out.len() >= max_cubes {
                break;
            }
            let dst_intervals = dec_ref.merged_intervals(&decs);
            view.basis.arena().summarize_atom_with_dst_intervals(
                view.basis.atoms()[atom_id],
                is_v6,
                &dst_intervals,
                max_cubes,
                &mut out,
            );
        }
        out.truncate(max_cubes);
        out
    }

    /// Computes exact differential witnesses `(increased, decreased)` between `reference`
    /// and `candidate` for `target_dispositions`, where `increased = candidate - reference`
    /// and `decreased = reference - candidate`.
    ///
    /// Uses `O(1)` bitwise set-difference when `candidate` shares `DecTable` and
    /// [`PolicyApBasis`] / [`BranchPredicateOverlay`] with `reference`, and exact FDD
    /// set-difference otherwise.
    ///
    /// # Errors
    /// Returns [`ApLimitError::FddLimit`] if exact FDD differencing exceeds FDD node limits.
    pub fn diff_witnesses(
        reference: &Self,
        candidate: &Self,
        target_dispositions: &[FlowDisposition],
    ) -> Result<(Option<FlowWitness>, Option<FlowWitness>), ApLimitError> {
        let (Some(ref_view), Some(cand_view)) = (&reference.query_view, &candidate.query_view)
        else {
            return Err(ApLimitError::AtomLimitExceeded {
                limit: 0,
                attempted: 1,
            });
        };

        // Fast path: identical DecTable + identical or overlay-refined PolicyApBasis!
        if ref_view.dec_table.ptr_eq(&cand_view.dec_table) {
            let same_basis = ref_view.snapshot_basis_ptr == cand_view.snapshot_basis_ptr;
            let cand_is_overlay_of_ref =
                cand_view.base_basis_ptr == Some(ref_view.snapshot_basis_ptr);
            if same_basis || cand_is_overlay_of_ref {
                return Ok(diff_witnesses_overlay(
                    reference,
                    candidate,
                    cand_view,
                    target_dispositions,
                    cand_is_overlay_of_ref,
                ));
            }
        }

        // General path: different DecTables or unrelated bases (exact FDD set-difference).
        let mut diff_arena = FddArena::new();
        let ref_fdd = encode_target_dispositions_fdd(
            &mut diff_arena,
            reference,
            ref_view,
            target_dispositions,
        )?;
        let cand_fdd = encode_target_dispositions_fdd(
            &mut diff_arena,
            candidate,
            cand_view,
            target_dispositions,
        )?;
        let inc_fdd = diff_arena.try_diff(cand_fdd, ref_fdd)?;
        let dec_fdd = diff_arena.try_diff(ref_fdd, cand_fdd)?;
        let increased = diff_arena
            .sat_flow_with_meta(inc_fdd)
            .map(|(flow, meta)| FlowWitness { flow, meta });
        let decreased = diff_arena
            .sat_flow_with_meta(dec_fdd)
            .map(|(flow, meta)| FlowWitness { flow, meta });
        Ok((increased, decreased))
    }
}

fn collect_decs_by_atom(
    result: &FactoredReachabilityResult,
    cand_view: &FactoredQueryView,
    target_dispositions: &[FlowDisposition],
    lift_map: Option<&[Vec<usize>]>,
) -> FxHashMap<usize, AtomBitSet> {
    let mut by_atom: FxHashMap<usize, AtomBitSet> = FxHashMap::default();
    let num_atoms = cand_view.basis.atoms().len();
    for &disp in target_dispositions {
        let Some(pairs) = result.dispositions.get(&disp) else {
            continue;
        };
        for (decs, atoms) in pairs {
            let lifted;
            let iter_atoms = if let Some(map) = lift_map {
                lifted = lift_bitset(atoms, map, num_atoms);
                &lifted
            } else {
                atoms
            };
            for atom_id in iter_atoms.iter_ones() {
                let compat = cand_view
                    .basis
                    .atom_dst_mask()
                    .get(atom_id)
                    .map_or_else(|| decs.clone(), |m| decs.and(m));
                if !compat.is_empty() {
                    by_atom
                        .entry(atom_id)
                        .and_modify(|e| e.union_with(&compat))
                        .or_insert(compat);
                }
            }
        }
    }
    by_atom
}

fn find_diff_witness(
    lhs: &FxHashMap<usize, AtomBitSet>,
    rhs: &FxHashMap<usize, AtomBitSet>,
    cand_view: &FactoredQueryView,
) -> Option<FlowWitness> {
    let dec_ref = cand_view.dec_table.as_ref();
    let num_atoms = cand_view.basis.atoms().len();
    for (&atom_id, lhs_decs) in lhs {
        let diff_decs = match rhs.get(&atom_id) {
            Some(rhs_decs) => lhs_decs.diff(rhs_decs),
            None => lhs_decs.clone(),
        };
        if !diff_decs.is_empty() {
            let mut single_atom = AtomBitSet::empty(num_atoms);
            single_atom.set(atom_id);
            if let Some(w) =
                cand_view
                    .basis
                    .extract_witness(dec_ref.as_slice(), &diff_decs, &single_atom)
            {
                return Some(w);
            }
        }
    }
    None
}

fn diff_witnesses_overlay(
    reference: &FactoredReachabilityResult,
    candidate: &FactoredReachabilityResult,
    cand_view: &FactoredQueryView,
    target_dispositions: &[FlowDisposition],
    cand_is_overlay_of_ref: bool,
) -> (Option<FlowWitness>, Option<FlowWitness>) {
    let lift_map = if cand_is_overlay_of_ref {
        cand_view.base_to_refined.as_deref()
    } else {
        None
    };
    let ref_by_atom = collect_decs_by_atom(reference, cand_view, target_dispositions, lift_map);
    let cand_by_atom = collect_decs_by_atom(candidate, cand_view, target_dispositions, None);
    let increased = find_diff_witness(&cand_by_atom, &ref_by_atom, cand_view);
    let decreased = find_diff_witness(&ref_by_atom, &cand_by_atom, cand_view);
    (increased, decreased)
}

fn encode_target_dispositions_fdd(
    dst_arena: &mut FddArena,
    result: &FactoredReachabilityResult,
    view: &FactoredQueryView,
    target_dispositions: &[FlowDisposition],
) -> Result<FddId, ApLimitError> {
    let dec_ref = view.dec_table.as_ref();
    let mut by_atom: FxHashMap<usize, AtomBitSet> = FxHashMap::default();
    for &disp in target_dispositions {
        if let Some(pairs) = result.dispositions.get(&disp) {
            for (decs, atoms) in pairs {
                for atom_id in atoms.iter_ones() {
                    let compat = view
                        .basis
                        .atom_dst_mask()
                        .get(atom_id)
                        .map_or_else(|| decs.clone(), |m| decs.and(m));
                    if !compat.is_empty() {
                        by_atom
                            .entry(atom_id)
                            .and_modify(|e| e.union_with(&compat))
                            .or_insert(compat);
                    }
                }
            }
        }
    }
    let mut acc = FddId::FALSE;
    for (atom_id, decs) in by_atom {
        let intervals = dec_ref.merged_intervals(&decs);
        let dec_fdd = dst_arena.try_mk_from_positive_intervals(FddField::DstIp, &intervals)?;
        let atom_fdd = view
            .basis
            .arena()
            .copy_into(view.basis.atoms()[atom_id], dst_arena)?;
        let pair_fdd = dst_arena.try_and(atom_fdd, dec_fdd)?;
        acc = dst_arena.try_or(acc, pair_fdd)?;
    }
    Ok(acc)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FactoredMemoKey {
    vrf: GlobalVrfId,
    ingress_iface: Option<GlobalIfaceId>,
    atoms: AtomBitSet,
}

struct FactoredVisited {
    stack: Vec<GlobalVrfId>,
    vrf_bits: Vec<u64>,
}

impl FactoredVisited {
    fn new(vrf_count: usize) -> Self {
        Self {
            stack: Vec::with_capacity(8),
            vrf_bits: vec![0u64; vrf_count.div_ceil(64)],
        }
    }

    fn contains(&self, vrf: GlobalVrfId) -> bool {
        let idx = vrf.0 as usize;
        let word = idx >> 6;
        word < self.vrf_bits.len() && (self.vrf_bits[word] & (1u64 << (idx & 63))) != 0
    }

    fn push(&mut self, vrf: GlobalVrfId) {
        let idx = vrf.0 as usize;
        let word = idx >> 6;
        if word >= self.vrf_bits.len() {
            self.vrf_bits.resize(word + 1, 0);
        }
        self.vrf_bits[word] |= 1u64 << (idx & 63);
        self.stack.push(vrf);
    }

    fn pop(&mut self) {
        if let Some(vrf) = self.stack.pop() {
            let idx = vrf.0 as usize;
            let word = idx >> 6;
            if word < self.vrf_bits.len() {
                self.vrf_bits[word] &= !(1u64 << (idx & 63));
            }
        }
    }
}

struct FactoredPropCtx<'a> {
    interner: &'a DataplaneInterner,
    extra_vrfs: FxHashMap<(String, String), GlobalVrfId>,
    next_extra_vrf: u32,
    extra_ifaces: FxHashMap<(String, String), GlobalIfaceId>,
    next_extra_iface: u32,
    dec_table: DecTableRef<'a>,
    all_owned_decs: &'a AtomBitSet,
    basis: &'a PolicyApBasis,
    device_acl_pred_idx: &'a FxHashMap<String, FxHashMap<String, usize>>,
    visited: FactoredVisited,
    seen_decs: FxHashMap<FactoredMemoKey, AtomBitSet>,
    disp_pairs: BTreeMap<FlowDisposition, Vec<(AtomBitSet, AtomBitSet)>>,
    has_any_nat: bool,
    has_any_local_proxy_arp: bool,
    query_src_bounds: Option<(u128, u128)>,
    hit_active_nat: bool,
}

impl FactoredPropCtx<'_> {
    fn resolve_vrf_id(&mut self, node: &str, vrf: &str) -> GlobalVrfId {
        if let Some(id) = self.interner.vrf_id_by_name(node, vrf) {
            return id;
        }
        let key = (node.to_owned(), vrf.to_owned());
        *self.extra_vrfs.entry(key).or_insert_with(|| {
            let id = GlobalVrfId(self.next_extra_vrf);
            self.next_extra_vrf += 1;
            id
        })
    }

    fn resolve_iface_id(&mut self, node: &str, iface: &str) -> GlobalIfaceId {
        if let Some(id) = self.interner.iface_id_by_name(node, iface) {
            return id;
        }
        let key = (node.to_owned(), iface.to_owned());
        *self.extra_ifaces.entry(key).or_insert_with(|| {
            let id = GlobalIfaceId(self.next_extra_iface);
            self.next_extra_iface += 1;
            id
        })
    }

    #[allow(clippy::needless_pass_by_value)]
    fn record(&mut self, disp: FlowDisposition, decs: AtomBitSet, atoms: AtomBitSet) {
        let pruned = self.basis.prune_atoms_for_decs(&decs, &atoms);
        if !decs.is_empty() && !pruned.is_empty() {
            self.disp_pairs
                .entry(disp)
                .or_default()
                .push((decs, pruned));
        }
    }
}

/// Factored `DEC × Policy-AP` reachability engine for high-scale IPv4 and IPv6
/// topologies (especially unconstrained `* → *` all-destinations reachability).
#[derive(Debug)]
pub struct FactoredReachabilityEngine<'a> {
    dataplane: &'a Dataplane,
    max_hops: usize,
    max_atoms: usize,
}

impl<'a> FactoredReachabilityEngine<'a> {
    /// Creates a new [`FactoredReachabilityEngine`] over `dataplane`.
    pub const fn new(dataplane: &'a Dataplane) -> Self {
        Self {
            dataplane,
            max_hops: MAX_TRACEROUTE_HOPS,
            max_atoms: MAX_POLICY_ATOMS,
        }
    }

    /// Overrides the maximum hop bound.
    #[must_use]
    pub const fn with_max_hops(mut self, max_hops: usize) -> Self {
        self.max_hops = max_hops;
        self
    }

    /// Overrides the maximum policy atomic predicate cap before falling back to Layer 1.
    #[must_use]
    pub const fn with_max_atoms(mut self, max_atoms: usize) -> Self {
        self.max_atoms = max_atoms;
        self
    }

    /// Returns `true` if `dataplane` is eligible for exact translation-free factored
    /// `DEC × Policy-AP` evaluation (no stateful zones, VIPs, SNAT/DNAT, PBR, Linux
    /// tc/policy rules, EVPN/MPLS/SRv6 overlays, inline NFV chains, or ACLs using
    /// interface-match fields not encoded in Layer 3 FDDs).
    pub fn is_eligible(dataplane: &Dataplane) -> bool {
        let (structurally_eligible, has_any_nat, _) = dataplane.factored_eligibility_flags();
        structurally_eligible && !has_any_nat
    }

    /// Returns `true` if `dataplane` is structurally eligible for factored `DEC × Policy-AP`
    /// evaluation (allowing devices with static/dynamic NAT rules, which are guarded per-hop
    /// and transparently delegate to Layer 1 whenever any NAT rule may match an arriving flow).
    pub fn is_structurally_eligible(dataplane: &Dataplane) -> bool {
        dataplane.factored_eligibility_flags().0
    }

    /// Evaluates IPv4 reachability from `start` over `header_fdd` (encoded in `fdd_arena`)
    /// using factored `DEC × Policy-AP` bitwise propagation.
    #[allow(clippy::needless_pass_by_value)]
    pub fn reachability(
        &self,
        start: &StartLocation,
        fdd_arena: FddArena,
        header_fdd: FddId,
    ) -> FactoredReachabilityResult {
        self.reachability_many(std::slice::from_ref(start), &fdd_arena, header_fdd)
            .into_iter()
            .next()
            .unwrap_or_else(FactoredReachabilityResult::empty)
    }

    /// Evaluates IPv6 reachability from `start` over `header_fdd` (encoded in `fdd_arena`)
    /// using factored 128-bit `DEC × Policy-AP` bitwise propagation.
    #[allow(clippy::needless_pass_by_value)]
    pub fn reachability_v6(
        &self,
        start: &StartLocation,
        fdd_arena: FddArena,
        header_fdd: FddId,
    ) -> FactoredReachabilityResult {
        self.reachability_many_v6(std::slice::from_ref(start), &fdd_arena, header_fdd)
            .into_iter()
            .next()
            .unwrap_or_else(FactoredReachabilityResult::empty)
    }

    /// Evaluates IPv4 reachability across multiple `starts` over `header_fdd` (encoded in
    /// `fdd_arena`), reusing the cached [`FactoredSnapshotIndex`] and sharing `seen_decs`
    /// memoization across identical starts.
    pub fn reachability_many(
        &self,
        starts: &[StartLocation],
        fdd_arena: &FddArena,
        header_fdd: FddId,
    ) -> Vec<FactoredReachabilityResult> {
        self.reachability_many_family::<crate::ip_family::Ipv4>(starts, fdd_arena, header_fdd)
    }

    /// Evaluates IPv6 reachability across multiple `starts` over `header_fdd` (encoded in
    /// `fdd_arena`), reusing the cached [`FactoredSnapshotIndex`].
    pub fn reachability_many_v6(
        &self,
        starts: &[StartLocation],
        fdd_arena: &FddArena,
        header_fdd: FddId,
    ) -> Vec<FactoredReachabilityResult> {
        self.reachability_many_family::<crate::ip_family::Ipv6>(starts, fdd_arena, header_fdd)
    }

    fn delegate_symbolic_many_family(
        &self,
        starts: &[StartLocation],
        fdd_arena: &FddArena,
        header_fdd: FddId,
        is_v6: bool,
    ) -> Vec<FactoredReachabilityResult> {
        let shared_seed = (starts.len() > 1)
            .then(|| self.dataplane.symbolic_bdd_seed(DEFAULT_MAX_BDD_NODES).ok())
            .flatten();
        let mut bdd_arena = match &shared_seed {
            Some(seed) => BddArena::with_seed_and_max_nodes(
                Arc::clone(seed.bdd_seed()),
                DEFAULT_MAX_BDD_NODES,
            ),
            None => BddArena::with_max_nodes(DEFAULT_MAX_BDD_NODES),
        };
        let fam_bdd = if is_v6 {
            crate::HeaderSpace::encode_ipv6_only(&mut bdd_arena)
        } else {
            crate::HeaderSpace::encode_ipv4_only(&mut bdd_arena)
        };
        let (Ok(fb), Ok(hb)) = (fam_bdd, fdd_arena.to_bdd(header_fdd, &mut bdd_arena)) else {
            return vec![FactoredReachabilityResult::empty(); starts.len()];
        };
        let Ok(query_bdd) = bdd_arena.and(fb, hb) else {
            return vec![FactoredReachabilityResult::empty(); starts.len()];
        };
        let mut sym =
            crate::SymbolicReachabilityEngine::new(self.dataplane).with_max_hops(self.max_hops);
        if let Some(seed) = &shared_seed {
            sym = sym.with_bdd_seed(seed);
        }
        let Ok(sym_results) = sym.reachability_many(&mut bdd_arena, starts, query_bdd) else {
            return vec![FactoredReachabilityResult::empty(); starts.len()];
        };
        let shared_arena = Arc::new(bdd_arena);
        sym_results
            .into_iter()
            .map(|sym_res| {
                let mut witnesses = BTreeMap::new();
                let mut witness_meta = BTreeMap::new();
                for (&disp, &bdd) in sym_res.dispositions() {
                    if let Some((flow, meta)) =
                        crate::HeaderSpace::sat_flow_with_meta(&shared_arena, bdd)
                    {
                        witnesses.insert(disp, flow);
                        witness_meta.insert(disp, meta);
                    }
                }
                let fallback_bdd = Some(Arc::new(FallbackBddView {
                    arena: Arc::clone(&shared_arena),
                    dispositions: sym_res.dispositions().clone(),
                }));
                FactoredReachabilityResult {
                    witnesses,
                    witness_meta,
                    dispositions: BTreeMap::new(),
                    query_view: None,
                    fallback_bdd,
                }
            })
            .collect()
    }

    #[allow(clippy::too_many_lines)]
    fn reachability_many_family<F: ApFamily>(
        &self,
        starts: &[StartLocation],
        fdd_arena: &FddArena,
        header_fdd: FddId,
    ) -> Vec<FactoredReachabilityResult>
    where
        F::Acl: Sized,
    {
        if starts.is_empty() {
            return Vec::new();
        }
        if header_fdd.is_false() {
            return vec![FactoredReachabilityResult::empty(); starts.len()];
        }
        let (structurally_eligible, has_any_nat, has_any_local_proxy_arp) =
            self.dataplane.factored_eligibility_flags();
        if !structurally_eligible {
            return self.delegate_symbolic_many_family(starts, fdd_arena, header_fdd, F::IS_V6);
        }
        let query_src_bounds = has_any_nat
            .then(|| fdd_arena.src_ip_bounds(header_fdd, F::IS_V6))
            .flatten();

        let snapshot_index_res: Result<Arc<FactoredSnapshotIndex>, ApLimitError> =
            if self.max_atoms == MAX_POLICY_ATOMS {
                self.dataplane.factored_index()
            } else {
                FactoredSnapshotIndex::try_build(self.dataplane, self.max_atoms).map(Arc::new)
            };
        let Ok(snapshot_index) = snapshot_index_res else {
            self.dataplane.record_factored_fallback();
            return self.delegate_symbolic_many_family(starts, fdd_arena, header_fdd, F::IS_V6);
        };

        let fam = snapshot_index.family(F::IS_V6);
        let dec_table = fam.dec_table.as_ref();

        // Build query-scoped `FactoredQueryView` once for all starts.
        let Ok((query_basis, initial_atoms, initial_decs)) = PolicyApBasis::restrict_to_query::<F>(
            &fam.basis,
            dec_table.as_slice(),
            fdd_arena,
            header_fdd,
        ) else {
            self.dataplane.record_factored_fallback();
            return self.delegate_symbolic_many_family(starts, fdd_arena, header_fdd, F::IS_V6);
        };

        if initial_atoms.is_empty() || initial_decs.is_empty() {
            return vec![FactoredReachabilityResult::empty(); starts.len()];
        }

        let query_view = Arc::new(FactoredQueryView {
            dec_table: fam.dec_table.clone(),
            basis: Arc::clone(&query_basis),
            snapshot_basis_ptr: Arc::as_ptr(&fam.basis) as usize,
            base_basis_ptr: fam.base_basis_ptr,
            base_to_refined: fam.base_to_refined.clone(),
        });

        let interner = self.dataplane.interner();
        let mut resolved_cache: FxHashMap<
            (String, String, Option<String>),
            FactoredReachabilityResult,
        > = FxHashMap::default();
        let mut results = Vec::with_capacity(starts.len());

        for start in starts {
            let Some((start_node, start_vrf, start_iface)) = self.resolve_start(start) else {
                let mut witnesses = BTreeMap::new();
                let mut witness_meta = BTreeMap::new();
                if let Some(w) =
                    query_basis.extract_witness(dec_table.as_slice(), &initial_decs, &initial_atoms)
                {
                    witnesses.insert(FlowDisposition::InsufficientInfo, w.flow);
                    witness_meta.insert(FlowDisposition::InsufficientInfo, w.meta);
                }
                let mut dispositions = BTreeMap::new();
                dispositions.insert(
                    FlowDisposition::InsufficientInfo,
                    vec![(initial_decs.clone(), initial_atoms.clone())],
                );
                results.push(FactoredReachabilityResult {
                    witnesses,
                    witness_meta,
                    dispositions,
                    query_view: Some(Arc::clone(&query_view)),
                    fallback_bdd: None,
                });
                continue;
            };

            let start_key = (start_node.clone(), start_vrf.clone(), start_iface.clone());
            if let Some(cached) = resolved_cache.get(&start_key) {
                results.push(cached.clone());
                continue;
            }

            let mut ctx = FactoredPropCtx {
                interner,
                extra_vrfs: FxHashMap::default(),
                next_extra_vrf: u32::try_from(interner.vrf_count()).expect("GlobalVrfId overflow"),
                extra_ifaces: FxHashMap::default(),
                next_extra_iface: u32::try_from(interner.iface_count())
                    .expect("GlobalIfaceId overflow"),
                dec_table,
                all_owned_decs: &fam.all_owned_decs,
                basis: &query_basis,
                device_acl_pred_idx: &fam.device_acl_pred_idx,
                visited: FactoredVisited::new(interner.vrf_count()),
                seen_decs: FxHashMap::default(),
                disp_pairs: BTreeMap::new(),
                has_any_nat,
                has_any_local_proxy_arp,
                query_src_bounds,
                hit_active_nat: false,
            };

            self.propagate(
                &start_node,
                &start_vrf,
                start_iface.as_deref(),
                &initial_decs,
                &initial_atoms,
                0,
                &mut ctx,
            );

            if ctx.hit_active_nat {
                let fallback = self
                    .delegate_symbolic_many_family(
                        std::slice::from_ref(start),
                        fdd_arena,
                        header_fdd,
                        F::IS_V6,
                    )
                    .into_iter()
                    .next()
                    .unwrap_or_else(FactoredReachabilityResult::empty);
                if starts.len() > 1 {
                    resolved_cache.insert(start_key, fallback.clone());
                }
                results.push(fallback);
                continue;
            }

            // Extract one exact concrete FlowWitness per reached disposition in O(1)
            // using `atom_dst_mask` and pre-decoded templates (zero FddArena::clone).
            let mut witnesses = BTreeMap::new();
            let mut witness_meta = BTreeMap::new();
            for (&disp, pairs) in &ctx.disp_pairs {
                for (decs, atoms) in pairs {
                    if let Some(w) = query_basis.extract_witness(dec_table.as_slice(), decs, atoms)
                    {
                        witnesses.insert(disp, w.flow);
                        witness_meta.insert(disp, w.meta);
                        break;
                    }
                }
            }

            let res = FactoredReachabilityResult {
                witnesses,
                witness_meta,
                dispositions: ctx.disp_pairs,
                query_view: Some(Arc::clone(&query_view)),
                fallback_bdd: None,
            };
            if starts.len() > 1 {
                resolved_cache.insert(start_key, res.clone());
            }
            results.push(res);
        }

        results
    }

    fn peer_vrf(&self, edge: &hier_config_topology::Layer3Edge) -> &str {
        self.dataplane
            .snapshot()
            .device(&edge.node2.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
            .and_then(NeutralInterface::vrf)
            .unwrap_or(DEFAULT_VRF)
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn propagate(
        &self,
        node: &str,
        vrf: &str,
        ingress_iface: Option<&str>,
        decs: &AtomBitSet,
        atoms: &AtomBitSet,
        depth: usize,
        ctx: &mut FactoredPropCtx<'_>,
    ) {
        if ctx.hit_active_nat || decs.is_empty() || atoms.is_empty() {
            return;
        }
        let pruned_atoms = ctx.basis.prune_atoms_for_decs(decs, atoms);
        if pruned_atoms.is_empty() {
            return;
        }
        let vrf_id = ctx.resolve_vrf_id(node, vrf);
        if depth >= self.max_hops || ctx.visited.contains(vrf_id) {
            ctx.record(FlowDisposition::Loop, decs.clone(), pruned_atoms);
            return;
        }
        ctx.visited.push(vrf_id);

        // Apply ingress ACL BEFORE post-ingress VRF memoization so identical post-ACL
        // `(vrf_id, post_acl_atoms)` arriving across ECMP uplinks share `seen_decs`
        // while preserving exact per-interface `DeniedIn` recording.
        let post_acl_atoms = match ingress_iface {
            Some(in_if) => self.apply_acl(node, in_if, true, decs, &pruned_atoms, ctx),
            None => pruned_atoms,
        };
        if post_acl_atoms.is_empty() {
            ctx.visited.pop();
            return;
        }

        // Skip DECs already explored at this `(vrf_id, memo_ingress_id, post_acl_atoms)`
        // state (checked after `visited` so true routing loops are still detected, and
        // after pruning against `atom_dst_mask` so empty cross-products never enter `seen_decs`).
        let needs_ingress_scope = ingress_iface.is_some_and(|in_if| {
            (in_if.len() >= 2 && in_if.as_bytes()[..2].eq_ignore_ascii_case(b"lo"))
                || (ctx.has_any_local_proxy_arp
                    && self.dataplane.snapshot().device(node).is_some_and(|d| {
                        d.neutral
                            .interfaces
                            .values()
                            .any(NeutralInterface::local_proxy_arp)
                    }))
        });
        let memo_ingress_id = if needs_ingress_scope {
            ingress_iface.map(|iface| ctx.resolve_iface_id(node, iface))
        } else {
            None
        };
        let memo_key = FactoredMemoKey {
            vrf: vrf_id,
            ingress_iface: memo_ingress_id,
            atoms: post_acl_atoms.clone(),
        };
        let active_decs = if let Some(prev) = ctx.seen_decs.get_mut(&memo_key) {
            let novel = decs.diff(prev);
            if novel.is_empty() {
                ctx.visited.pop();
                return;
            }
            prev.union_with(&novel);
            novel
        } else {
            ctx.seen_decs.insert(memo_key, decs.clone());
            decs.clone()
        };

        // Re-prune atoms against `active_decs` (which may be narrower than `decs`).
        let active_atoms = ctx
            .basis
            .prune_atoms_for_decs(&active_decs, &post_acl_atoms);
        if active_atoms.is_empty() {
            ctx.visited.pop();
            return;
        }

        // Per-hop sound NAT guard: if this device has NAT rules and any rule may match
        // arriving `(active_decs, query_src_bounds)`, abort factored propagation so this
        // start delegates transparently to Layer 1 with full NAT rewrite/preimage semantics.
        if ctx.has_any_nat
            && self.dataplane.snapshot().device(node).is_some_and(|dev| {
                device_nat_may_match_flows(
                    &dev.neutral,
                    &active_decs,
                    ctx.dec_table,
                    ctx.query_src_bounds,
                )
            })
        {
            ctx.hit_active_nat = true;
            ctx.visited.pop();
            return;
        }

        // Per-hop sound NAT guard: if this device has NAT rules and any rule may match
        // arriving `(active_decs, query_src_bounds)`, abort factored propagation so this
        // start delegates transparently to Layer 1 with full NAT rewrite/preimage semantics.
        if ctx.has_any_nat
            && self.dataplane.snapshot().device(node).is_some_and(|dev| {
                device_nat_may_match_flows(
                    &dev.neutral,
                    &active_decs,
                    ctx.dec_table,
                    ctx.query_src_bounds,
                )
            })
        {
            ctx.hit_active_nat = true;
            ctx.visited.pop();
            return;
        }

        // Partition only the arriving `active_decs` against this VRF's FIB.
        let (actions, unmatched) =
            partition_active_decs(self.dataplane, node, vrf, &active_decs, ctx.dec_table);

        for (action, sub_decs) in actions {
            match action {
                FibAction::Accept => {
                    let mut accepted_atoms = active_atoms.clone();
                    if let Some(lo_name) = find_junos_protect_re_iface(
                        self.dataplane,
                        node,
                        vrf,
                        ingress_iface,
                        ctx.dec_table.is_ipv6(),
                    ) {
                        accepted_atoms =
                            self.apply_acl(node, lo_name, true, &sub_decs, &accepted_atoms, ctx);
                        if accepted_atoms.is_empty() {
                            continue;
                        }
                    }
                    if let Some(copp_name) = self
                        .dataplane
                        .snapshot()
                        .device(node)
                        .and_then(|d| ctx.dec_table.copp_acl_name(&d.neutral))
                    {
                        accepted_atoms = self.apply_named_acl(
                            node,
                            copp_name,
                            true,
                            &sub_decs,
                            &accepted_atoms,
                            ctx,
                        );
                        if accepted_atoms.is_empty() {
                            continue;
                        }
                    }
                    ctx.record(FlowDisposition::Accepted, sub_decs, accepted_atoms);
                }
                FibAction::DropNullRoute => {
                    ctx.record(FlowDisposition::NullRouted, sub_decs, active_atoms.clone());
                }
                FibAction::DeliverToSubnet { iface } => {
                    let egress_ok =
                        self.apply_acl(node, &iface, false, &sub_decs, &active_atoms, ctx);
                    if !egress_ok.is_empty() {
                        let ep = NodeInterface::new(node, &iface);
                        let is_v6 = ctx.dec_table.is_ipv6();
                        let mut matched_peer_decs = AtomBitSet::empty(ctx.dec_table.len());
                        for edge in self.dataplane.topology().layer3.neighbors(&ep) {
                            if edge.ip2.is_ipv6() == is_v6
                                && let Some(peer_dec) = ctx.dec_table.dec_for_ip(edge.ip2)
                                && sub_decs.contains(peer_dec)
                            {
                                matched_peer_decs.set(peer_dec);
                                let mut single = AtomBitSet::empty(ctx.dec_table.len());
                                single.set(peer_dec);
                                let peer_vrf = self.peer_vrf(edge);
                                self.propagate(
                                    &edge.node2.node,
                                    peer_vrf,
                                    Some(&edge.node2.interface),
                                    &single,
                                    &egress_ok,
                                    depth + 1,
                                    ctx,
                                );
                            }
                        }
                        let mut arp_failed = sub_decs.diff(&matched_peer_decs);
                        if !arp_failed.is_empty() {
                            arp_failed = self.apply_static_and_proxy_arp(
                                node,
                                vrf,
                                &iface,
                                ingress_iface,
                                arp_failed,
                                &egress_ok,
                                depth,
                                ctx,
                            );
                        }
                        if !arp_failed.is_empty() {
                            let owned_failed = arp_failed.and(ctx.all_owned_decs);
                            let unowned_failed = arp_failed.diff(ctx.all_owned_decs);
                            if !owned_failed.is_empty() {
                                ctx.record(
                                    FlowDisposition::NeighborUnreachable,
                                    owned_failed,
                                    egress_ok.clone(),
                                );
                            }
                            if !unowned_failed.is_empty() {
                                ctx.record(
                                    FlowDisposition::DeliveredToSubnet,
                                    unowned_failed,
                                    egress_ok,
                                );
                            }
                        }
                    }
                }
                FibAction::NextVrf(target_vrf) => {
                    self.propagate(
                        node,
                        &target_vrf,
                        None,
                        &sub_decs,
                        &active_atoms,
                        depth + 1,
                        ctx,
                    );
                }
                FibAction::Forward {
                    egress_iface,
                    arp_ip,
                } => {
                    let egress_ok =
                        self.apply_acl(node, &egress_iface, false, &sub_decs, &active_atoms, ctx);
                    if egress_ok.is_empty() {
                        continue;
                    }
                    let ep = NodeInterface::new(node, &egress_iface);
                    let peer_is_v6 =
                        arp_ip.map_or_else(|| ctx.dec_table.is_ipv6(), |nh| nh.is_ipv6());
                    let peers: Vec<_> = self
                        .dataplane
                        .topology()
                        .layer3
                        .neighbors(&ep)
                        .into_iter()
                        .filter(|edge| edge.ip2.is_ipv6() == peer_is_v6)
                        .collect();

                    if let Some(target_ip) = arp_ip {
                        let matching: Vec<_> = peers
                            .into_iter()
                            .filter(|edge| {
                                edge.ip2 == target_ip
                                    || self
                                        .dataplane
                                        .snapshot()
                                        .device(&edge.node2.node)
                                        .and_then(|d| {
                                            d.neutral.interfaces.get(&edge.node2.interface)
                                        })
                                        .is_some_and(|i| {
                                            ctx.dec_table.peer_matches_nh(i, target_ip)
                                        })
                            })
                            .collect();
                        if matching.is_empty() {
                            if let Some(arp_res) = resolve_static_arp_target(
                                self.dataplane,
                                node,
                                &egress_iface,
                                target_ip,
                            ) {
                                self.dispatch_static_arp_resolution(
                                    vrf, arp_res, &sub_decs, &egress_ok, depth, ctx,
                                );
                            } else {
                                ctx.record(
                                    FlowDisposition::NeighborUnreachable,
                                    sub_decs,
                                    egress_ok,
                                );
                            }
                        } else {
                            for edge in matching {
                                let peer_vrf = self.peer_vrf(edge);
                                self.propagate(
                                    &edge.node2.node,
                                    peer_vrf,
                                    Some(&edge.node2.interface),
                                    &sub_decs,
                                    &egress_ok,
                                    depth + 1,
                                    ctx,
                                );
                            }
                        }
                        continue;
                    }

                    // Interface-only static route: exact dst_ip peer matches first, remaining
                    // DECs traverse tunnel_edges / ExitsNetwork (if peerless) or all peers.
                    let mut matched_peer_decs = AtomBitSet::empty(ctx.dec_table.len());
                    for edge in &peers {
                        if let Some(peer_dec) = ctx.dec_table.dec_for_ip(edge.ip2)
                            && sub_decs.contains(peer_dec)
                        {
                            matched_peer_decs.set(peer_dec);
                            let mut single = AtomBitSet::empty(ctx.dec_table.len());
                            single.set(peer_dec);
                            let peer_vrf = self.peer_vrf(edge);
                            self.propagate(
                                &edge.node2.node,
                                peer_vrf,
                                Some(&edge.node2.interface),
                                &single,
                                &egress_ok,
                                depth + 1,
                                ctx,
                            );
                        }
                    }
                    let unmatched_decs = sub_decs.diff(&matched_peer_decs);
                    if unmatched_decs.is_empty() {
                        continue;
                    }
                    if peers.is_empty() {
                        let tunnel_peers: Vec<&hier_config_topology::TunnelEdge> =
                            self.dataplane.topology().tunnel_edges_from(&ep).collect();
                        if tunnel_peers.is_empty() {
                            ctx.record(FlowDisposition::ExitsNetwork, unmatched_decs, egress_ok);
                        } else {
                            for te in tunnel_peers {
                                let next_vrf = self
                                    .dataplane
                                    .snapshot()
                                    .device(&te.node2.node)
                                    .and_then(|d| d.neutral.interfaces.get(&te.node2.interface))
                                    .and_then(NeutralInterface::vrf)
                                    .unwrap_or(te.vrf.as_str());
                                self.propagate(
                                    &te.node2.node,
                                    next_vrf,
                                    Some(&te.node2.interface),
                                    &unmatched_decs,
                                    &egress_ok,
                                    depth + 1,
                                    ctx,
                                );
                            }
                        }
                    } else {
                        for edge in peers {
                            let peer_vrf = self.peer_vrf(edge);
                            self.propagate(
                                &edge.node2.node,
                                peer_vrf,
                                Some(&edge.node2.interface),
                                &unmatched_decs,
                                &egress_ok,
                                depth + 1,
                                ctx,
                            );
                        }
                    }
                }
            }
        }

        if !unmatched.is_empty() {
            ctx.record(FlowDisposition::NoRoute, unmatched, active_atoms);
        }

        ctx.visited.pop();
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_static_and_proxy_arp(
        &self,
        node: &str,
        vrf: &str,
        iface: &str,
        ingress_iface: Option<&str>,
        mut arp_failed: AtomBitSet,
        egress_ok: &AtomBitSet,
        depth: usize,
        ctx: &mut FactoredPropCtx<'_>,
    ) -> AtomBitSet {
        let is_v6 = ctx.dec_table.is_ipv6();
        if let Some(iface_cfg) = self
            .dataplane
            .snapshot()
            .device(node)
            .and_then(|d| d.neutral.interfaces.get(iface))
        {
            for entry in iface_cfg.static_arp_entries() {
                if entry.ip.is_ipv6() != is_v6 {
                    continue;
                }
                let Some(target_dec) = ctx.dec_table.dec_for_ip(entry.ip) else {
                    continue;
                };
                if !arp_failed.contains(target_dec) {
                    continue;
                }
                if let Some(arp_res) =
                    resolve_static_arp_target(self.dataplane, node, iface, entry.ip)
                {
                    let mut single = AtomBitSet::empty(ctx.dec_table.len());
                    single.set(target_dec);
                    arp_failed = arp_failed.diff(&single);
                    self.dispatch_static_arp_resolution(
                        vrf, arp_res, &single, egress_ok, depth, ctx,
                    );
                }
                if arp_failed.is_empty() {
                    return arp_failed;
                }
            }
        }

        let proxy_edges = local_proxy_arp_edges(self.dataplane, node, iface, ingress_iface, is_v6);
        if proxy_edges.is_empty() {
            return arp_failed;
        }
        let mut proxy_covered = AtomBitSet::empty(ctx.dec_table.len());
        for (edge, peer_if) in proxy_edges {
            let mut subnet_decs = ctx.dec_table.decs_for_interface_subnets(peer_if);
            if let Some(self_dec) = ctx.dec_table.dec_for_ip(edge.ip1) {
                let mut self_bits = AtomBitSet::empty(ctx.dec_table.len());
                self_bits.set(self_dec);
                subnet_decs = subnet_decs.diff(&self_bits);
            }
            let to_proxy = arp_failed.and(&subnet_decs);
            if !to_proxy.is_empty() {
                proxy_covered.union_with(&subnet_decs);
                let peer_vrf = self.peer_vrf(edge);
                self.propagate(
                    &edge.node2.node,
                    peer_vrf,
                    Some(&edge.node2.interface),
                    &to_proxy,
                    egress_ok,
                    depth + 1,
                    ctx,
                );
            }
        }
        arp_failed.diff(&proxy_covered)
    }

    fn dispatch_static_arp_resolution(
        &self,
        vrf: &str,
        arp_res: StaticArpResolution,
        decs: &AtomBitSet,
        atoms: &AtomBitSet,
        depth: usize,
        ctx: &mut FactoredPropCtx<'_>,
    ) {
        match arp_res {
            StaticArpResolution::Peers { peers, .. } => {
                for peer_ep in peers {
                    let next_vrf = self
                        .dataplane
                        .snapshot()
                        .device(&peer_ep.node)
                        .and_then(|d| d.neutral.interfaces.get(&peer_ep.interface))
                        .and_then(|i| i.vrf().map(str::to_owned))
                        .unwrap_or_else(|| vrf.to_owned());
                    self.propagate(
                        &peer_ep.node,
                        &next_vrf,
                        Some(&peer_ep.interface),
                        decs,
                        atoms,
                        depth + 1,
                        ctx,
                    );
                }
            }
            StaticArpResolution::Deliver { .. } => {
                ctx.record(
                    FlowDisposition::DeliveredToSubnet,
                    decs.clone(),
                    atoms.clone(),
                );
            }
        }
    }

    fn apply_acl(
        &self,
        node: &str,
        iface: &str,
        ingress: bool,
        decs: &AtomBitSet,
        atoms: &AtomBitSet,
        ctx: &mut FactoredPropCtx<'_>,
    ) -> AtomBitSet {
        if let Some(acl_name) = self
            .dataplane
            .snapshot()
            .device(node)
            .and_then(|d| d.neutral.interfaces.get(iface))
            .and_then(|i| ctx.dec_table.acl_name(i, ingress))
        {
            return self.apply_named_acl(node, acl_name, ingress, decs, atoms, ctx);
        }
        atoms.clone()
    }

    fn apply_named_acl(
        &self,
        node: &str,
        acl_name: &str,
        ingress: bool,
        decs: &AtomBitSet,
        atoms: &AtomBitSet,
        ctx: &mut FactoredPropCtx<'_>,
    ) -> AtomBitSet {
        let _ = self;
        if let Some(&pred_idx) = ctx
            .device_acl_pred_idx
            .get(node)
            .and_then(|m| m.get(acl_name))
        {
            let permit_bits = ctx.basis.predicate_bitset(pred_idx);
            let denied = atoms.diff(permit_bits);
            if !denied.is_empty() {
                let disp = if ingress {
                    FlowDisposition::DeniedIn
                } else {
                    FlowDisposition::DeniedOut
                };
                ctx.record(disp, decs.clone(), denied);
            }
            return ctx
                .basis
                .prune_atoms_for_decs(decs, &atoms.and(permit_bits));
        }
        atoms.clone()
    }

    fn resolve_start(&self, start: &StartLocation) -> Option<(String, String, Option<String>)> {
        crate::traceroute::resolve_start_location(self.dataplane, start)
    }
}

fn partition_active_decs(
    dataplane: &Dataplane,
    node: &str,
    vrf: &str,
    active_decs: &AtomBitSet,
    dec_table: DecTableRef<'_>,
) -> (Vec<(FibAction, AtomBitSet)>, AtomBitSet) {
    let Some(fib) = dataplane.fibs().get(node).and_then(|m| m.get(vrf)) else {
        return (Vec::new(), active_decs.clone());
    };
    let mut unmatched = AtomBitSet::empty(dec_table.len());

    if let DecTableRef::V4(v4_table) = dec_table {
        let mut by_tag: FxHashMap<u32, AtomBitSet> = FxHashMap::default();
        let mut batch_ids = [0usize; 8];
        let mut probe_addrs = [0u32; 8];
        let mut batch_len = 0usize;

        let mut flush_batch = |len: usize, ids: &[usize; 8], addrs: [u32; 8]| {
            let tags = fib.lookup_v4_tags_batch8(addrs);
            for lane in 0..len {
                let tag = tags[lane];
                if tag == u32::MAX {
                    unmatched.set(ids[lane]);
                } else {
                    by_tag
                        .entry(tag)
                        .or_insert_with(|| AtomBitSet::empty(v4_table.len()))
                        .set(ids[lane]);
                }
            }
        };
        for dec_id in active_decs.iter_ones() {
            batch_ids[batch_len] = dec_id;
            probe_addrs[batch_len] = v4_table.interval(dec_id).lo;
            batch_len += 1;
            if batch_len == 8 {
                flush_batch(8, &batch_ids, probe_addrs);
                batch_len = 0;
            }
        }
        if batch_len > 0 {
            flush_batch(batch_len, &batch_ids, probe_addrs);
        }

        let mut grouped: BTreeMap<FibAction, AtomBitSet> = BTreeMap::new();
        for (tag, tag_decs) in by_tag {
            if let Some(actions) = fib.resolve_v4_action_tag(tag) {
                if let [only] = actions {
                    grouped
                        .entry(only.clone())
                        .and_modify(|existing| existing.union_with(&tag_decs))
                        .or_insert(tag_decs);
                } else {
                    for action in actions {
                        grouped
                            .entry(action.clone())
                            .and_modify(|existing| existing.union_with(&tag_decs))
                            .or_insert_with(|| tag_decs.clone());
                    }
                }
            }
        }
        return (grouped.into_iter().collect(), unmatched);
    }

    let mut grouped: BTreeMap<FibAction, AtomBitSet> = BTreeMap::new();
    for dec_id in active_decs.iter_ones() {
        let probe = dec_table.probe_addr(dec_id);
        if let Some(actions) = fib.lookup(probe) {
            for action in actions {
                grouped
                    .entry(action.clone())
                    .or_insert_with(|| AtomBitSet::empty(dec_table.len()))
                    .set(dec_id);
            }
        } else {
            unmatched.set(dec_id);
        }
    }
    (grouped.into_iter().collect(), unmatched)
}

fn hash_acl_with_groups<F: IpFamily>(
    cfg: &hier_config_ir::NeutralConfig,
    acl: &F::Acl,
    resolutions: Option<&RuntimeResolutions>,
) -> (u64, u64) {
    let mut ast_hasher = FxHasher::default();
    let mut group_hasher = FxHasher::default();
    let lines = F::acl_lines(acl);
    lines.len().hash(&mut ast_hasher);

    let mut hashed_net_groups: FxHashSet<&str> = FxHashSet::default();
    let mut hashed_svc_groups: FxHashSet<&str> = FxHashSet::default();

    for line in lines {
        F::line_action(line).hash(&mut ast_hasher);
        F::line_protocol(line).hash(&mut ast_hasher);
        F::line_src_prefix(line).hash(&mut ast_hasher);
        F::line_dst_prefix(line).hash(&mut ast_hasher);
        F::line_src_ports(line).hash(&mut ast_hasher);
        F::line_dst_ports(line).hash(&mut ast_hasher);
        F::line_icmp_type(line).hash(&mut ast_hasher);
        F::line_icmp_code(line).hash(&mut ast_hasher);
        F::line_tcp_flags(line).hash(&mut ast_hasher);
        F::line_dscps(line).hash(&mut ast_hasher);
        F::line_ttl(line).hash(&mut ast_hasher);
        F::line_tracked(line).hash(&mut ast_hasher);
        let src_og = F::line_src_object_group(line);
        let dst_og = F::line_dst_object_group(line);
        let service_og = F::line_service_object_group(line);
        src_og.hash(&mut ast_hasher);
        dst_og.hash(&mut ast_hasher);
        service_og.hash(&mut ast_hasher);

        for name in [src_og, dst_og].into_iter().flatten() {
            let base = name.strip_prefix('!').unwrap_or(name);
            if hashed_net_groups.insert(base) {
                base.hash(&mut group_hasher);
                let mut visited = FxHashSet::default();
                let mut prefixes: Vec<F::IrPrefix> = Vec::new();
                crate::acl::collect_network_og_prefixes_family::<F>(
                    cfg,
                    base,
                    resolutions,
                    &mut visited,
                    &mut prefixes,
                );
                prefixes.sort_unstable_by_key(|&p| (F::ir_prefix_to_bits(p), F::ir_prefix_len(p)));
                prefixes.dedup();
                prefixes.hash(&mut group_hasher);
            }
        }
        if let Some(svc_name) = service_og
            && hashed_svc_groups.insert(svc_name)
        {
            svc_name.hash(&mut group_hasher);
            let mut visited = FxHashSet::default();
            let mut entries = Vec::new();
            crate::acl::collect_service_og_entries(cfg, svc_name, &mut visited, &mut entries);
            entries.len().hash(&mut group_hasher);
            for e in entries {
                e.protocol.hash(&mut group_hasher);
                e.src_ports.hash(&mut group_hasher);
                e.dst_ports.hash(&mut group_hasher);
                e.icmp_type.hash(&mut group_hasher);
                e.icmp_code.hash(&mut group_hasher);
            }
        }
    }

    (ast_hasher.finish(), group_hasher.finish())
}

trait ApFamily: IpFamily
where
    Self::Acl: Sized,
{
    fn build_dec_shared(dataplane: &Dataplane) -> DecTableShared;
    fn iface_acls(iface: &NeutralInterface) -> (Option<&str>, Option<&str>);
    fn copp_acl(cfg: &hier_config_ir::NeutralConfig) -> Option<&str>;
    fn device_acls(cfg: &hier_config_ir::NeutralConfig) -> &hier_config_ir::CatalogMap<Self::Acl>;
    fn compile_acl_with_config(
        arena: &mut FddArena,
        cfg: &hier_config_ir::NeutralConfig,
        acl: &Self::Acl,
        header: FddId,
        resolutions: Option<&RuntimeResolutions>,
    ) -> FddId;
}

impl ApFamily for crate::ip_family::Ipv4 {
    fn build_dec_shared(dp: &Dataplane) -> DecTableShared {
        DecTableShared::V4(Arc::new(DecTableV4::from_dataplane(dp)))
    }
    fn iface_acls(i: &NeutralInterface) -> (Option<&str>, Option<&str>) {
        (i.ingress_ipv4_acl(), i.egress_ipv4_acl())
    }
    fn copp_acl(cfg: &hier_config_ir::NeutralConfig) -> Option<&str> {
        cfg.management
            .as_deref()
            .and_then(|m| m.copp.host_protect_acl_v4.as_deref())
    }
    fn device_acls(cfg: &hier_config_ir::NeutralConfig) -> &hier_config_ir::CatalogMap<Self::Acl> {
        cfg.ipv4_acls_or_empty()
    }
    fn compile_acl_with_config(
        arena: &mut FddArena,
        cfg: &hier_config_ir::NeutralConfig,
        acl: &Self::Acl,
        header: FddId,
        resolutions: Option<&RuntimeResolutions>,
    ) -> FddId {
        arena.compile_ipv4_acl_restricted_with_config(cfg, acl, header, resolutions)
    }
}

impl ApFamily for crate::ip_family::Ipv6 {
    fn build_dec_shared(dp: &Dataplane) -> DecTableShared {
        DecTableShared::V6(Arc::new(DecTableV6::from_dataplane(dp)))
    }
    fn iface_acls(i: &NeutralInterface) -> (Option<&str>, Option<&str>) {
        (i.ingress_ipv6_acl(), i.egress_ipv6_acl())
    }
    fn copp_acl(cfg: &hier_config_ir::NeutralConfig) -> Option<&str> {
        cfg.management
            .as_deref()
            .and_then(|m| m.copp.host_protect_acl_v6.as_deref())
    }
    fn device_acls(cfg: &hier_config_ir::NeutralConfig) -> &hier_config_ir::CatalogMap<Self::Acl> {
        cfg.ipv6_acls_or_empty()
    }
    fn compile_acl_with_config(
        arena: &mut FddArena,
        cfg: &hier_config_ir::NeutralConfig,
        acl: &Self::Acl,
        header: FddId,
        resolutions: Option<&RuntimeResolutions>,
    ) -> FddId {
        arena.compile_ipv6_acl_restricted_with_config(cfg, acl, header, resolutions)
    }
}

pub(crate) fn compute_factored_eligibility_flags(dataplane: &Dataplane) -> (bool, bool, bool) {
    if dataplane.topology().layer1.is_some()
        || dataplane.mpls().is_active
        || dataplane.srv6().is_active
        || !dataplane.compact_evpn_tables().devices.is_empty()
        || dataplane
            .topology()
            .layer3
            .edges()
            .iter()
            .any(|e| !e.inline_nfv_chain.is_empty())
    {
        return (false, false, false);
    }
    let mut has_any_nat = false;
    let mut has_any_local_proxy_arp = false;
    for d in dataplane.snapshot().devices().values() {
        if !d.neutral.security_zones().is_none_or(BTreeMap::is_empty)
            || !d.neutral.zone_policies().is_empty()
            || !d.neutral.virtual_servers().is_none_or(BTreeMap::is_empty)
            || !d.neutral.pbr_policies().is_none_or(BTreeMap::is_empty)
            || d.vendor_ext.as_deref().is_some_and(|e| {
                !e.data().linux_tc.is_empty() || !e.data().linux_policy_rules.is_empty()
            })
            || d.neutral
                .ipv4_acls_or_empty()
                .values()
                .any(|acl| acl.lines.iter().any(|l| l.interface_match.is_some()))
            || d.neutral
                .ipv6_acls_or_empty()
                .values()
                .any(|acl| acl.lines.iter().any(|l| l.interface_match.is_some()))
        {
            return (false, false, false);
        }
        if !d.neutral.nat_rules().is_empty() {
            has_any_nat = true;
        }
        for iface in d.neutral.interfaces.values() {
            if iface.pbr_policy().is_some() || iface.ipv6_pbr_policy().is_some() {
                return (false, false, false);
            }
            if iface.local_proxy_arp() {
                has_any_local_proxy_arp = true;
            }
        }
    }
    (true, has_any_nat, has_any_local_proxy_arp)
}

fn ipv4_bounds(prefix: IrIpv4Prefix) -> (u32, u32) {
    crate::ip_family::Ipv4::ir_prefix_bounds(prefix).unwrap_or((0, u32::MAX))
}

fn ipv6_bounds(prefix: IrIpv6Prefix) -> (u128, u128) {
    crate::ip_family::Ipv6::ir_prefix_bounds(prefix).unwrap_or((0, u128::MAX))
}

fn ir_prefix_bounds_for_family(
    prefix: hier_config_ir::IpPrefix,
    is_v6: bool,
) -> Option<(u128, u128)> {
    match (prefix, is_v6) {
        (hier_config_ir::IpPrefix::V4(p4), false) => {
            let (lo, hi) = ipv4_bounds(p4);
            Some((u128::from(lo), u128::from(hi)))
        }
        (hier_config_ir::IpPrefix::V6(p6), true) => Some(ipv6_bounds(p6)),
        _ => None,
    }
}

fn device_nat_may_match_flows(
    cfg: &hier_config_ir::NeutralConfig,
    active_decs: &AtomBitSet,
    dec_table: DecTableRef<'_>,
    query_src_bounds: Option<(u128, u128)>,
) -> bool {
    let rules = cfg.nat_rules();
    if rules.is_empty() {
        return false;
    }
    let is_v6 = dec_table.is_ipv6();
    for rule in rules {
        if rule.match_acl.is_some() {
            return true;
        }
        match rule.direction {
            hier_config_ir::NatDirection::Destination => {
                let Some(pfx) = rule.match_prefix else {
                    return true;
                };
                if let Some((lo, hi)) = ir_prefix_bounds_for_family(pfx, is_v6)
                    && active_decs.intersects(&dec_table.bitset_for_bounds_u128(lo, hi))
                {
                    return true;
                }
            }
            hier_config_ir::NatDirection::Source => {
                let Some(pfx) = rule.match_prefix else {
                    return true;
                };
                if let Some((r_lo, r_hi)) = ir_prefix_bounds_for_family(pfx, is_v6) {
                    match query_src_bounds {
                        Some((q_lo, q_hi)) if r_hi >= q_lo && r_lo <= q_hi => return true,
                        None => return true,
                        Some(_) => {}
                    }
                }
                if rule.reversible {
                    let Some(tpfx) = rule.translated_prefix else {
                        return true;
                    };
                    if let Some((lo, hi)) = ir_prefix_bounds_for_family(tpfx, is_v6)
                        && active_decs.intersects(&dec_table.bitset_for_bounds_u128(lo, hi))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        IpPrefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, StaticRoute,
        StaticRouteNextHop,
    };
    use hier_config_topology::{HostEndpoint, NetworkSnapshot};

    fn naive_dec_v4(dataplane: &Dataplane) -> Vec<DecIntervalV4> {
        let mut cuts: Vec<u64> = vec![0, u64::from(u32::MAX) + 1];
        for vrf_fibs in dataplane.fibs().values() {
            for fib in vrf_fibs.values() {
                for (pfx, _) in fib.ipv4_entries_most_specific_first() {
                    let (lo, hi) = ipv4_bounds(pfx);
                    cuts.push(u64::from(lo));
                    cuts.push(u64::from(hi) + 1);
                }
            }
        }
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv4_addresses {
                let bits = u64::from(pfx.addr().to_bits());
                cuts.push(bits);
                cuts.push(bits + 1);
            }
        }
        DecTableV4::from_cuts(cuts).intervals
    }

    fn naive_dec_v6(dataplane: &Dataplane) -> Vec<DecIntervalV6> {
        let mut prefixes = Vec::new();
        for vrf_fibs in dataplane.fibs().values() {
            for fib in vrf_fibs.values() {
                for (pfx, _) in fib.ipv6_entries_most_specific_first() {
                    prefixes.push(pfx);
                }
            }
        }
        for host in dataplane.snapshot().hosts().values() {
            for pfx in &host.ipv6_addresses {
                if let Ok(host_pfx) = IrIpv6Prefix::new(pfx.addr(), 128) {
                    prefixes.push(host_pfx);
                }
            }
        }
        let table = DecTableV6::from_prefixes(prefixes);
        (0..table.len()).map(|i| table.interval(i)).collect()
    }

    fn dual_stack_iface(
        name: impl Into<String>,
        v4: Ipv4Addr,
        v4_len: u8,
        v6: Ipv6Addr,
        v6_len: u8,
    ) -> NeutralInterface {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(IrIpv4Prefix::new(v4, v4_len).expect("v4"));
        iface
            .l3_mut()
            .ipv6_addresses
            .push(IrIpv6Prefix::new(v6, v6_len).expect("v6"));
        iface
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dec_table_v4_and_v6_shared_fib_dedup_matches_naive_bit_for_bit() {
        let mut snap = NetworkSnapshot::new();

        // Spine with links to 4 symmetric leaves
        let mut spine = NeutralConfig::new();
        for i in 1u8..=4 {
            let name = format!("eth{i}");
            spine.interfaces.insert(
                name.clone(),
                dual_stack_iface(
                    name,
                    Ipv4Addr::new(10, 100, i, 1),
                    30,
                    Ipv6Addr::new(0x2001, 0xdb8, u16::from(i), 0, 0, 0, 0, 1),
                    64,
                ),
            );
        }
        snap = snap.with_device("spine", NeutralDeviceConfig::from_model(spine));

        // 4 symmetric leaves sharing RelativeVrfFib tries plus distinct local overlays
        for i in 1u8..=4 {
            let mut leaf = NeutralConfig::new();
            leaf.interfaces.insert(
                "eth0".to_string(),
                dual_stack_iface(
                    "eth0",
                    Ipv4Addr::new(10, 100, i, 2),
                    30,
                    Ipv6Addr::new(0x2001, 0xdb8, u16::from(i), 0, 0, 0, 0, 2),
                    64,
                ),
            );
            leaf.interfaces.insert(
                "Loopback0".to_string(),
                dual_stack_iface(
                    "Loopback0",
                    Ipv4Addr::new(10, 254, 0, i),
                    32,
                    Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, u16::from(i)),
                    128,
                ),
            );

            // Identical default + remote static routes via each leaf's spine uplink IP
            for pfx in [
                IpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).expect("v4")),
                IpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(172, 16, 0, 0), 16).expect("v4")),
                IpPrefix::V4(IrIpv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("v4")),
                IpPrefix::V6(
                    IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 0), 48)
                        .expect("v6"),
                ),
                IpPrefix::V6(IrIpv6Prefix::new(Ipv6Addr::from_bits(u128::MAX), 128).expect("v6")),
            ] {
                let nh = match pfx {
                    IpPrefix::V4(_) => StaticRouteNextHop::InterfaceAndIp {
                        interface: "eth0".to_string(),
                        address: IpAddr::V4(Ipv4Addr::new(10, 100, i, 1)),
                    },
                    IpPrefix::V6(_) => StaticRouteNextHop::InterfaceAndIp {
                        interface: "eth0".to_string(),
                        address: IpAddr::V6(Ipv6Addr::new(
                            0x2001,
                            0xdb8,
                            u16::from(i),
                            0,
                            0,
                            0,
                            0,
                            1,
                        )),
                    },
                };
                leaf.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.to_string(),
                    prefix: pfx,
                    next_hop: nh,
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
            }
            snap = snap.with_device(format!("leaf-{i}"), NeutralDeviceConfig::from_model(leaf));
        }

        // Also add a host endpoint with both IPv4 and IPv6 addresses
        let mut host = HostEndpoint::new("host-1", "eth0");
        host.ipv4_addresses
            .push(IrIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 10), 24).expect("v4"));
        host.ipv6_addresses.push(
            IrIpv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0x200, 0, 0, 0, 0, 10), 64).expect("v6"),
        );
        snap = snap.with_host(host);

        let dp = Dataplane::from_snapshot(&snap);

        // Confirm leaves actually share a single Arc<RelativeVrfFib>.
        let leaf1_fib = dp.vrf_fib("leaf-1", DEFAULT_VRF).expect("leaf-1 fib");
        for i in 2u8..=4 {
            let fib = dp
                .vrf_fib(&format!("leaf-{i}"), DEFAULT_VRF)
                .expect("leaf fib");
            assert!(Arc::ptr_eq(leaf1_fib.relative_fib(), fib.relative_fib()));
        }

        let got_v4 = DecTableV4::from_dataplane(&dp);
        let expected_v4 = naive_dec_v4(&dp);
        let got_v4_vec: Vec<DecIntervalV4> =
            (0..got_v4.len()).map(|i| got_v4.interval(i)).collect();
        assert_eq!(got_v4_vec, expected_v4);

        let got_v6 = DecTableV6::from_dataplane(&dp);
        let expected_v6 = naive_dec_v6(&dp);
        let got_v6_vec: Vec<DecIntervalV6> =
            (0..got_v6.len()).map(|i| got_v6.interval(i)).collect();
        assert_eq!(got_v6_vec, expected_v6);
    }

    #[test]
    fn factored_reachability_shutdown_start_interface_returns_insufficient_info() {
        let mut r1 = NeutralConfig::new();
        r1.interfaces.insert(
            "eth0".to_string(),
            dual_stack_iface(
                "eth0",
                Ipv4Addr::new(10, 0, 0, 1),
                30,
                Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1),
                64,
            ),
        );
        let mut down_if = dual_stack_iface(
            "eth_down",
            Ipv4Addr::new(10, 99, 0, 1),
            24,
            Ipv6Addr::new(0x2001, 0xdb8, 99, 0, 0, 0, 0, 1),
            64,
        );
        down_if.enabled = Some(false);
        r1.interfaces.insert("eth_down".to_string(), down_if);

        let mut r2 = NeutralConfig::new();
        r2.interfaces.insert(
            "eth0".to_string(),
            dual_stack_iface(
                "eth0",
                Ipv4Addr::new(10, 0, 0, 2),
                30,
                Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2),
                64,
            ),
        );

        let snap = NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2));
        let dp = Dataplane::from_snapshot(&snap);
        assert!(FactoredReachabilityEngine::is_eligible(&dp));

        let engine = FactoredReachabilityEngine::new(&dp);
        let down_start = StartLocation::interface("r1", "eth_down");

        let res_v4 = engine.reachability(&down_start, FddArena::new(), FddId::TRUE);
        assert_eq!(
            res_v4.witnesses.keys().copied().collect::<Vec<_>>(),
            vec![FlowDisposition::InsufficientInfo]
        );

        let res_v6 = engine.reachability_v6(&down_start, FddArena::new(), FddId::TRUE);
        assert_eq!(
            res_v6.witnesses.keys().copied().collect::<Vec<_>>(),
            vec![FlowDisposition::InsufficientInfo]
        );

        // Contrast with an enabled interface on the same device, which routes normally.
        let up_res = engine.reachability(
            &StartLocation::interface("r1", "eth0"),
            FddArena::new(),
            FddId::TRUE,
        );
        assert!(up_res.witnesses.contains_key(&FlowDisposition::Accepted));
        assert!(
            !up_res
                .witnesses
                .contains_key(&FlowDisposition::InsufficientInfo)
        );
    }
}
