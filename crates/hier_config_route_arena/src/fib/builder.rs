use super::{
    Arc, BTreeMap, BTreeSet, CompactBoundAction, CompactNextHop, DEFAULT_VRF, FibAction,
    FibDeviceBinding, FxHashMap, HostEndpoint, IfaceOrdinal, IpAddr, IpFamily, IpPrefix, Ipv4,
    Ipv4Prefix, Ipv6, Ipv6Prefix, MAX_RECURSION_DEPTH, NO_VALUE, NeighborSlot, NeutralConfig,
    NextHopGroupId, OnceLock, PackedRibEntry, PackedVrfRib, PrefixTrie, RelativeFibAction,
    RelativeVrfFib, RemoteBaseFib, ResolvedNextHop, RibNextHop, RouteArena, SharedFibCache,
    SwitchportMode, VrfFib, VrfId, VrfRib, build_bound_csr, lpm_by_len_masks, pack_csr_action_sets,
    record_prefix_len_mask,
};

pub(super) fn is_overridden_by_local(prefix: IpPrefix, local_ips: &BTreeSet<IpAddr>) -> bool {
    match prefix {
        IpPrefix::V4(v4) if v4.prefix_len() == 32 => local_ips.contains(&IpAddr::V4(v4.addr())),
        IpPrefix::V6(v6) if v6.prefix_len() == 128 => local_ips.contains(&IpAddr::V6(v6.addr())),
        _ => false,
    }
}

fn intern_small_vec<K: Eq + std::hash::Hash + Clone, Id: Copy>(
    vec: &mut Vec<K>,
    map: &mut FxHashMap<K, Id>,
    key: K,
    make_id: impl Fn(usize) -> Id,
) -> Id {
    if map.is_empty() {
        if let Some(pos) = vec.iter().position(|existing| existing == &key) {
            return make_id(pos);
        }
        let id = make_id(vec.len());
        vec.push(key);
        if vec.len() > 16 {
            for (i, item) in vec.iter().enumerate() {
                map.insert(item.clone(), make_id(i));
            }
        }
        return id;
    }
    if let Some(&id) = map.get(&key) {
        return id;
    }
    let id = make_id(vec.len());
    vec.push(key.clone());
    map.insert(key, id);
    id
}

fn intern_action_set<T: Eq + std::hash::Hash + Clone>(
    action_sets: &mut Vec<Vec<T>>,
    intern: &mut FxHashMap<Vec<T>, u32>,
    actions: Vec<T>,
) -> u32 {
    intern_small_vec(action_sets, intern, actions, |i| {
        u32::try_from(i).unwrap_or_else(|_| unreachable!())
    })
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

pub(super) fn compute_relative_fib_hash(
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
    v4.for_each::<Ipv4>(|prefix, id| {
        h.write_u64((u64::from(prefix.network().to_bits()) << 32) | u64::from(prefix.prefix_len()));
        h.write_u64(u64::from(id));
    });
    h.write_u64(0xA6_0000_0000_0000 | (v6.len as u64));
    v6.for_each::<Ipv6>(|prefix, id| {
        h.write_u128(prefix.network().to_bits());
        h.write_u64((u64::from(prefix.prefix_len()) << 32) | u64::from(id));
    });
    h.finish()
}

struct BindingBuilder {
    pub(super) binding: FibDeviceBinding,
    iface_map: FxHashMap<String, IfaceOrdinal>,
    neighbor_map: FxHashMap<Option<IpAddr>, NeighborSlot>,
    vrf_map: FxHashMap<String, VrfId>,
}

fn intern_small_table<K: Eq + std::hash::Hash + Clone, Id: Copy>(
    vec: &mut Vec<K>,
    map: &mut FxHashMap<K, Id>,
    key: K,
    make_id: fn(u16) -> Id,
) -> Id {
    intern_small_vec(vec, map, key, |i| {
        make_id(u16::try_from(i).unwrap_or_else(|_| unreachable!()))
    })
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
        if !self.iface_map.is_empty()
            && let Some(&ord) = self.iface_map.get(name)
        {
            return ord;
        }
        intern_small_table(
            &mut self.binding.ifaces,
            &mut self.iface_map,
            name.to_string(),
            IfaceOrdinal,
        )
    }

    fn intern_neighbor(&mut self, arp_ip: Option<IpAddr>) -> NeighborSlot {
        let Some(ip) = arp_ip else {
            return NeighborSlot::NONE;
        };
        intern_small_table(
            &mut self.binding.neighbors,
            &mut self.neighbor_map,
            Some(ip),
            NeighborSlot,
        )
    }

    /// Allocates a fresh unreachable `NeighborSlot` (`None`) for a shadowed local prefix in
    /// a per-VTEP pod template so all symmetric leaves assign identical canonical slot indices.
    fn alloc_shadow_neighbor_slot(&mut self) -> NeighborSlot {
        let idx = self.binding.neighbors.len();
        self.binding.neighbors.push(None);
        NeighborSlot(u16::try_from(idx).unwrap_or_else(|_| unreachable!()))
    }

    fn intern_vrf(&mut self, vrf: &str) -> VrfId {
        if !self.vrf_map.is_empty()
            && let Some(&id) = self.vrf_map.get(vrf)
        {
            return id;
        }
        intern_small_table(
            &mut self.binding.next_vrfs,
            &mut self.vrf_map,
            vrf.to_string(),
            VrfId,
        )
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

    fn intern_compact_actions(&mut self, actions: &[FibAction]) -> Vec<CompactBoundAction> {
        let mut out: Vec<CompactBoundAction> = actions
            .iter()
            .map(|act| match act {
                FibAction::Forward {
                    egress_iface,
                    arp_ip,
                } => CompactBoundAction::Forward {
                    iface: self.intern_iface(egress_iface),
                    arp_ip: *arp_ip,
                },
                FibAction::DeliverToSubnet { iface } => CompactBoundAction::DeliverToSubnet {
                    iface: self.intern_iface(iface),
                },
                FibAction::Accept => CompactBoundAction::Accept,
                FibAction::DropNullRoute => CompactBoundAction::DropNullRoute,
                FibAction::NextVrf(vrf) => CompactBoundAction::NextVrf {
                    vrf: self.intern_vrf(vrf),
                },
            })
            .collect();
        if out.len() > 1 {
            let binding = &self.binding;
            out.sort_by(|&a, &b| {
                binding
                    .resolve_compact_action(a)
                    .cmp(&binding.resolve_compact_action(b))
            });
            out.dedup();
        }
        out
    }

    fn intern_packed_compact_actions(
        &mut self,
        actions: &[PackedFibAction],
        packed: &PackedVrfRib,
    ) -> Vec<CompactBoundAction> {
        let mut out: Vec<CompactBoundAction> = actions
            .iter()
            .map(|&act| match act {
                PackedFibAction::Forward { iface, arp_ip } => CompactBoundAction::Forward {
                    iface: self.intern_iface(packed_iface_str(packed, iface)),
                    arp_ip,
                },
                PackedFibAction::DeliverToSubnet { iface } => CompactBoundAction::DeliverToSubnet {
                    iface: self.intern_iface(packed_iface_str(packed, iface)),
                },
                PackedFibAction::DropNullRoute => CompactBoundAction::DropNullRoute,
                PackedFibAction::NextVrf { vrf } => CompactBoundAction::NextVrf {
                    vrf: self.intern_vrf(packed_vrf_str(packed, vrf)),
                },
            })
            .collect();
        if out.len() > 1 {
            let binding = &self.binding;
            out.sort_by(|&a, &b| {
                binding
                    .resolve_compact_action(a)
                    .cmp(&binding.resolve_compact_action(b))
            });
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
                    record_prefix_len_mask(prefix, &mut v4_len_mask, &mut v6_len_mask);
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
        lpm_by_len_masks(ip, self.v4_len_mask, self.v6_len_mask, |prefix| {
            self.grouped
                .binary_search_by_key(&prefix, |&(p, _)| p)
                .ok()
                .map(|idx| self.grouped[idx].1)
        })
    }
}

pub(super) struct BuiltRelativeFib {
    pub(super) relative: RelativeVrfFib,
    pub(super) binding: FibDeviceBinding,
    pub(super) local_bound_actions: Box<[CompactBoundAction]>,
    pub(super) local_bound_offsets: Box<[(u32, u16)]>,
    pub(super) local_connected_v4: Vec<(Ipv4Prefix, u32)>,
    pub(super) local_connected_v6: Vec<(Ipv6Prefix, u32)>,
}

/// Maximum number of device-specific non-dominant static routes offloaded into the
/// per-device local overlay so symmetric stub/leaf routers with local static routes
/// (e.g. LAN `/28`s or `Null0` blackholes) can share a single [`RelativeVrfFib`].
const MAX_LOCAL_STATIC_OVERLAY: usize = 64;

/// Maximum number of distinct canonical dynamic forwarding action sets per VRF eligible
/// for pod-normalized [`RelativeVrfFib`] sharing (e.g. spine ECMP + remote VTEP ordinals
/// + border/Null0/NextVrf slots across multi-VRF EVPN Clos pods).
const MAX_CANONICAL_DYNAMIC_ACTIONS: usize = 64;

struct CanonicalDynamicPlan {
    dom_act_id: u32,
    dom_count: usize,
    dynamic_ids: Vec<u32>,
}

/// Analyzes `entries` for pod-normalized [`RelativeVrfFib`] sharing with up to
/// [`MAX_CANONICAL_DYNAMIC_ACTIONS`] (`K <= 64`) distinct dynamic forwarding action sets.
///
/// Returns `Some(CanonicalDynamicPlan)` when:
/// - `1 <= dynamic_ids.len() <= MAX_CANONICAL_DYNAMIC_ACTIONS`, and
/// - at most [`MAX_LOCAL_STATIC_OVERLAY`] Static entries use an action set outside `dynamic_ids`.
///
/// Fails closed (`None`) whenever dynamic action diversity exceeds 64 or static overlay
/// count exceeds [`MAX_LOCAL_STATIC_OVERLAY`].
fn find_canonical_dynamic_plan<P>(entries: &[(P, u32, bool)]) -> Option<CanonicalDynamicPlan> {
    let mut counts: Vec<(u32, usize)> = Vec::new();
    for &(_, act_id, is_static) in entries {
        if !is_static {
            if let Some(slot) = counts.iter_mut().find(|(id, _)| *id == act_id) {
                slot.1 += 1;
            } else {
                if counts.len() >= MAX_CANONICAL_DYNAMIC_ACTIONS {
                    return None;
                }
                counts.push((act_id, 1));
            }
        }
    }
    if counts.is_empty() {
        return None;
    }
    // Select majority/dominant dynamic action set (highest frequency; deterministic tie-break
    // by lowest action ID).
    let &(dom_act_id, dom_count) = counts
        .iter()
        .max_by(|(id_a, cnt_a), (id_b, cnt_b)| cnt_a.cmp(cnt_b).then_with(|| id_b.cmp(id_a)))?;

    let mut non_dom_static_count = 0usize;
    for &(_, act_id, is_static) in entries {
        if is_static && !counts.iter().any(|&(id, _)| id == act_id) {
            non_dom_static_count += 1;
            if non_dom_static_count > MAX_LOCAL_STATIC_OVERLAY {
                return None;
            }
        }
    }
    let dynamic_ids: Vec<u32> = counts.into_iter().map(|(id, _)| id).collect();
    Some(CanonicalDynamicPlan {
        dom_act_id,
        dom_count,
        dynamic_ids,
    })
}

/// Returns `true` if `non_local` (sorted ascending by `F::IrPrefix`) contains at least one
/// peer host route (`/32` or `/128`) in the same `/16` (IPv4) or `/64` (IPv6) block as `host`.
#[inline]
fn has_peer_host_route<F: IpFamily>(
    host: F::IrPrefix,
    non_local: &[(F::IrPrefix, u32, bool)],
) -> bool {
    let block_hi = F::mask_bits(F::ir_prefix_to_bits(host), F::PEER_HOST_BLOCK_LEN);
    let start_pfx = F::ir_prefix_from_bits(block_hi, 0).unwrap_or_else(|| unreachable!());
    let start = non_local.partition_point(|&(p, _, _)| p < start_pfx);
    for &(p, _, _) in &non_local[start..] {
        if F::mask_bits(F::ir_prefix_to_bits(p), F::PEER_HOST_BLOCK_LEN) != block_hi {
            break;
        }
        if F::ir_prefix_len(p) == F::BITS && p != host {
            return true;
        }
    }
    false
}

/// Returns `true` if `non_local` contains at least one peer route with the same prefix length
/// as connected subnet `subnet`. Prevents unadvertised point-to-point `/30` underlay links from
/// polluting shared `RelativeVrfFib` tries when `non_local` only carries `/32` loopbacks.
#[inline]
fn has_peer_subnet_len<F: IpFamily>(
    subnet: F::IrPrefix,
    non_local: &[(F::IrPrefix, u32, bool)],
) -> bool {
    let target_len = F::ir_prefix_len(subnet);
    non_local
        .iter()
        .any(|&(p, _, _)| F::ir_prefix_len(p) == target_len && p != subnet)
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

#[allow(clippy::too_many_arguments)]
fn populate_trie<F: IpFamily>(
    non_local: &[(F::IrPrefix, u32, bool)],
    mut shadow: Vec<F::IrPrefix>,
    connected_hosts: Vec<F::IrPrefix>,
    local_overlay: &mut Vec<(F::IrPrefix, u32)>,
    acc: &mut RelativeTrieAccumulator<'_>,
    binding_builder: &mut BindingBuilder,
    mut relativize: impl FnMut(&mut BindingBuilder, u32) -> Vec<RelativeFibAction>,
    mut to_concrete: impl FnMut(u32) -> Vec<FibAction>,
) -> PrefixTrie {
    let mut trie = if F::IS_V6 {
        PrefixTrie::new()
    } else {
        let cap = (non_local.len() + shadow.len() + connected_hosts.len()).saturating_mul(12);
        PrefixTrie::with_capacity(cap)
    };
    let Some(plan) = find_canonical_dynamic_plan(non_local) else {
        let offload_static = non_local.len() <= MAX_STATIC_ONLY_OVERLAY;
        for &(canon, act_id, is_static) in non_local {
            if offload_static && is_static {
                let local_id = acc.intern_local(act_id, &mut to_concrete);
                local_overlay.push((canon, local_id));
            } else {
                let rel_id = acc.intern_rel(act_id, &mut |id| relativize(binding_builder, id));
                trie.insert::<F>(F::ir_prefix_to_bits(canon), F::ir_prefix_len(canon), rel_id);
            }
        }
        return trie;
    };
    if plan.dynamic_ids.len() > 1 {
        shadow.retain(|&s| has_peer_subnet_len::<F>(s, non_local));
    }
    shadow.extend(
        connected_hosts
            .into_iter()
            .filter(|&h| has_peer_host_route::<F>(h, non_local)),
    );
    shadow.sort_unstable();
    shadow.dedup();

    // Per-VTEP EVPN pod pattern: each remote prefix maps to its own unique VTEP/neighbor
    // slot (`dom_count == 1`, `K > 1`, `K + shadow.len() <= 64`). Allocate a fresh canonical
    // self-shadow slot in sorted prefix order so every leaf in the pod assigns identical
    // slot indices `0..N` and shares a single `RelativeVrfFib` trie.
    let per_vtep_pod = plan.dynamic_ids.len() > 1
        && plan.dom_count == 1
        && !shadow.is_empty()
        && plan.dynamic_ids.len() + shadow.len() <= MAX_CANONICAL_DYNAMIC_ACTIONS;

    if per_vtep_pod {
        let mut s_idx = 0usize;
        for &(canon, act_id, is_static) in non_local {
            while s_idx < shadow.len() && shadow[s_idx] < canon {
                let s = shadow[s_idx];
                let shadow_acts = vec![RelativeFibAction::Forward {
                    iface: IfaceOrdinal(0),
                    neighbor: binding_builder.alloc_shadow_neighbor_slot(),
                }];
                let shadow_rel_id =
                    intern_action_set(acc.rel_action_sets, acc.rel_action_intern, shadow_acts);
                trie.insert::<F>(F::ir_prefix_to_bits(s), F::ir_prefix_len(s), shadow_rel_id);
                s_idx += 1;
            }
            if s_idx < shadow.len() && shadow[s_idx] == canon {
                s_idx += 1;
            }
            if is_static && !plan.dynamic_ids.contains(&act_id) {
                let local_id = acc.intern_local(act_id, &mut to_concrete);
                local_overlay.push((canon, local_id));
            } else {
                let rel_id = acc.intern_rel(act_id, &mut |id| relativize(binding_builder, id));
                trie.insert::<F>(F::ir_prefix_to_bits(canon), F::ir_prefix_len(canon), rel_id);
            }
        }
        for &s in &shadow[s_idx..] {
            let shadow_acts = vec![RelativeFibAction::Forward {
                iface: IfaceOrdinal(0),
                neighbor: binding_builder.alloc_shadow_neighbor_slot(),
            }];
            let shadow_rel_id =
                intern_action_set(acc.rel_action_sets, acc.rel_action_intern, shadow_acts);
            trie.insert::<F>(F::ir_prefix_to_bits(s), F::ir_prefix_len(s), shadow_rel_id);
        }
        return trie;
    }

    let dom_rel_id = acc.intern_rel(plan.dom_act_id, &mut |id| relativize(binding_builder, id));
    let mut s_idx = 0usize;
    for &(canon, act_id, is_static) in non_local {
        while s_idx < shadow.len() && shadow[s_idx] < canon {
            let s = shadow[s_idx];
            trie.insert::<F>(F::ir_prefix_to_bits(s), F::ir_prefix_len(s), dom_rel_id);
            s_idx += 1;
        }
        if s_idx < shadow.len() && shadow[s_idx] == canon {
            s_idx += 1;
        }
        if is_static && !plan.dynamic_ids.contains(&act_id) {
            let local_id = acc.intern_local(act_id, &mut to_concrete);
            local_overlay.push((canon, local_id));
        } else {
            let rel_id = acc.intern_rel(act_id, &mut |id| relativize(binding_builder, id));
            trie.insert::<F>(F::ir_prefix_to_bits(canon), F::ir_prefix_len(canon), rel_id);
        }
    }
    for &s in &shadow[s_idx..] {
        trie.insert::<F>(F::ir_prefix_to_bits(s), F::ir_prefix_len(s), dom_rel_id);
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
        let v4_trie = populate_trie::<Ipv4>(
            &self.non_local_v4,
            self.connected_v4_prefixes,
            self.connected_host_v4,
            &mut self.local_connected_v4,
            &mut acc,
            &mut binding_builder,
            &mut relativize,
            &mut to_concrete,
        );
        let v6_trie = populate_trie::<Ipv6>(
            &self.non_local_v6,
            self.connected_v6_prefixes,
            self.connected_host_v6,
            &mut self.local_connected_v6,
            &mut acc,
            &mut binding_builder,
            &mut relativize,
            &mut to_concrete,
        );
        self.local_connected_v4
            .sort_unstable_by_key(|&(pfx, _)| pfx);
        self.local_connected_v6
            .sort_unstable_by_key(|&(pfx, _)| pfx);
        let structure_hash = compute_relative_fib_hash(&rel_action_sets, &v4_trie, &v6_trie);
        // Convert local action sets into compact CSR ordinals AFTER `populate_trie` so
        // device-local interface names never shift shared `RelativeVrfFib` interface ordinals.
        let local_compact_sets: Vec<Vec<CompactBoundAction>> = self
            .local_action_sets
            .iter()
            .map(|acts| binding_builder.intern_compact_actions(acts))
            .collect();
        let (local_bound_actions, local_bound_offsets) = pack_csr_action_sets(&local_compact_sets);
        BuiltRelativeFib {
            relative: RelativeVrfFib {
                action_sets: rel_action_sets,
                v4: v4_trie,
                v6: v6_trie,
                structure_hash,
            },
            binding: binding_builder.binding,
            local_bound_actions,
            local_bound_offsets,
            local_connected_v4: self.local_connected_v4,
            local_connected_v6: self.local_connected_v6,
        }
    }
}

pub(super) fn build_relative_fib_components(
    rib: &VrfRib,
    local_ips: &BTreeSet<IpAddr>,
) -> BuiltRelativeFib {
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

fn cached_ip_action_id<T: Eq + std::hash::Hash + Clone>(
    ip_cache: &mut FxHashMap<IpAddr, Option<(IpPrefix, u32)>>,
    address: IpAddr,
    action_sets: &mut Vec<Vec<T>>,
    action_intern: &mut FxHashMap<Vec<T>, u32>,
    resolve: impl FnOnce() -> Option<(IpPrefix, Vec<T>)>,
    sort_dedup: impl FnOnce(&mut Vec<T>),
) -> Option<(IpPrefix, u32)> {
    *ip_cache.entry(address).or_insert_with(|| {
        resolve().map(|(matched, mut acts)| {
            sort_dedup(&mut acts);
            let id = if acts.is_empty() {
                NO_VALUE
            } else {
                intern_action_set(action_sets, action_intern, acts)
            };
            (matched, id)
        })
    })
}

fn sort_and_dedup_fib_actions(acts: &mut Vec<FibAction>) {
    if acts.len() > 1 {
        acts.sort();
        acts.dedup();
    }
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
        RibNextHop::InterfaceAndIp { interface, address } => Some(intern_direct_fwd(
            interface,
            Some(*address),
            action_sets,
            action_intern,
            direct_fwd_cache,
        )),
        RibNextHop::Interface { interface } => Some(intern_direct_fwd(
            interface,
            None,
            action_sets,
            action_intern,
            direct_fwd_cache,
        )),
        RibNextHop::Ip { address } => {
            let cached = cached_ip_action_id(
                ip_cache,
                *address,
                action_sets,
                action_intern,
                || resolve_direct_ip_actions(rib, *address),
                sort_and_dedup_fib_actions,
            );
            match cached {
                Some((matched, id)) if matched != prefix => Some(id),
                _ => None,
            }
        }
        _ => None,
    }
}

fn intern_direct_fwd<'a>(
    interface: &'a str,
    arp_ip: Option<IpAddr>,
    action_sets: &mut Vec<Vec<FibAction>>,
    action_intern: &mut FxHashMap<Vec<FibAction>, u32>,
    direct_fwd_cache: &mut FxHashMap<(&'a str, Option<IpAddr>), u32>,
) -> u32 {
    *direct_fwd_cache
        .entry((interface, arp_ip))
        .or_insert_with(|| {
            intern_action_set(
                action_sets,
                action_intern,
                vec![FibAction::Forward {
                    egress_iface: interface.to_owned(),
                    arp_ip,
                }],
            )
        })
}

#[inline]
pub(super) fn best_local_connected<F: IpFamily>(
    addr: F::Addr,
    local_connected: &[(F::IrPrefix, u32)],
) -> (i16, u32) {
    let mut best_len: i16 = -1;
    let mut best_id = NO_VALUE;
    for &(prefix, id) in local_connected {
        if F::ir_prefix_contains(prefix, addr) {
            let plen = i16::from(F::ir_prefix_len(prefix));
            if plen > best_len {
                best_len = plen;
                best_id = id;
            }
        }
    }
    (best_len, best_id)
}

#[inline]
pub(super) fn is_shadowed_by_overlay<F: IpFamily>(
    prefix: F::IrPrefix,
    local_ips: &[F::Addr],
    local_connected: &[(F::IrPrefix, u32)],
) -> bool {
    (F::ir_prefix_len(prefix) == F::BITS
        && local_ips
            .binary_search(&F::ir_prefix_network(prefix))
            .is_ok())
        || local_connected
            .binary_search_by_key(&prefix, |&(p, _)| p)
            .is_ok()
}

pub(super) fn sort_most_specific_first<F: IpFamily, V>(entries: &mut [(F::IrPrefix, V)]) {
    entries.sort_by(|(a, _), (b, _)| {
        F::ir_prefix_len(*b)
            .cmp(&F::ir_prefix_len(*a))
            .then_with(|| F::ir_prefix_addr(*a).cmp(&F::ir_prefix_addr(*b)))
    });
}

/// Collects locally owned interface IP addresses per VRF for `config`.
pub fn collect_device_local_ips(config: &NeutralConfig) -> BTreeMap<String, BTreeSet<IpAddr>> {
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
pub fn collect_host_local_ips(host: &HostEndpoint) -> BTreeSet<IpAddr> {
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

fn compile_device_vrf_map<R>(
    config: &NeutralConfig,
    ribs: &BTreeMap<String, R>,
    mut compile: impl FnMut(&R, &BTreeSet<IpAddr>) -> VrfFib,
) -> BTreeMap<String, VrfFib> {
    let local_ips_by_vrf = collect_device_local_ips(config);
    let empty = BTreeSet::new();
    ribs.iter()
        .map(|(vrf, rib)| {
            let local_ips = local_ips_by_vrf.get(vrf).unwrap_or(&empty);
            (vrf.clone(), compile(rib, local_ips))
        })
        .collect()
}

fn compile_host_vrf_map<R>(
    host: &HostEndpoint,
    ribs: &BTreeMap<String, R>,
    mut compile: impl FnMut(&R, &BTreeSet<IpAddr>) -> VrfFib,
) -> BTreeMap<String, VrfFib> {
    let local_ips = collect_host_local_ips(host);
    ribs.iter()
        .map(|(vrf, rib)| (vrf.clone(), compile(rib, &local_ips)))
        .collect()
}

/// Compiles per-VRF FIBs for a device from its [`NeutralConfig`] and computed [`VrfRib`]s.
pub fn compile_device_fibs(
    config: &NeutralConfig,
    ribs: &BTreeMap<String, VrfRib>,
) -> BTreeMap<String, VrfFib> {
    compile_device_vrf_map(config, ribs, VrfFib::from_rib)
}

/// Compiles per-VRF FIBs for a device while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_device_fibs_shared(
    config: &NeutralConfig,
    ribs: &BTreeMap<String, VrfRib>,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    compile_device_vrf_map(config, ribs, |rib, ips| {
        VrfFib::from_rib_shared(rib, ips, cache)
    })
}

/// Compiles per-VRF FIBs for a [`HostEndpoint`].
pub fn compile_host_fibs(
    host: &HostEndpoint,
    ribs: &BTreeMap<String, VrfRib>,
) -> BTreeMap<String, VrfFib> {
    compile_host_vrf_map(host, ribs, VrfFib::from_rib)
}

/// Compiles per-VRF FIBs for a [`HostEndpoint`] while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_host_fibs_shared(
    host: &HostEndpoint,
    ribs: &BTreeMap<String, VrfRib>,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    compile_host_vrf_map(host, ribs, |rib, ips| {
        VrfFib::from_rib_shared(rib, ips, cache)
    })
}

fn lpm_local_conn<F: IpFamily>(
    addr: F::Addr,
    local_conn: &[(F::IrPrefix, IfaceOrdinal)],
) -> Option<IfaceOrdinal> {
    let mut best: Option<(u8, IfaceOrdinal)> = None;
    for &(pfx, iface) in local_conn {
        let plen = F::ir_prefix_len(pfx);
        if F::ir_prefix_contains(pfx, addr) && best.is_none_or(|(bl, _)| plen > bl) {
            best = Some((plen, iface));
        }
    }
    best.map(|(_, iface)| iface)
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
                let iface = match addr {
                    IpAddr::V4(v4) => lpm_local_conn::<Ipv4>(v4, local_v4_conn)?,
                    IpAddr::V6(v6) => lpm_local_conn::<Ipv6>(v6, local_v6_conn)?,
                };
                acts.push(PackedFibAction::Forward {
                    iface,
                    arp_ip: Some(addr),
                });
            }
            other => {
                acts.push(non_recursive_compact_nh_to_action(packed, other)?);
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

/// Attempts to precompile a [`RelativeVrfFib`] for a canonical (`K <= 64` action sets
/// per family) `shared_remote` slice.
///
/// Returns `Some((relative, v4_nh_groups, v6_nh_groups, v4_dom_rel_id, v6_dom_rel_id))` when
/// IPv4 and IPv6 entries in `packed.shared_remote()` each use at most
/// [`MAX_CANONICAL_DYNAMIC_ACTIONS`] distinct dynamic action sets.
#[allow(clippy::type_complexity, clippy::cognitive_complexity)]
pub(super) fn build_remote_base_fib(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    local_ips: &BTreeSet<IpAddr>,
) -> Option<(
    RelativeVrfFib,
    Vec<(NextHopGroupId, u32)>,
    Vec<(NextHopGroupId, u32)>,
    Option<u32>,
    Option<u32>,
)> {
    let remote = packed.shared_remote().as_ref();
    if remote.is_empty() {
        return None;
    }
    let (local_v4_conn, local_v6_conn) = collect_local_connected_ifaces(packed, arena);
    let mut v4_groups: Vec<(NextHopGroupId, Vec<PackedFibAction>, usize)> = Vec::new();
    let mut v6_groups: Vec<(NextHopGroupId, Vec<PackedFibAction>, usize)> = Vec::new();

    for entry in remote {
        if entry.protocol() == crate::rib::RouteProtocol::Static
            || entry.protocol() == crate::rib::RouteProtocol::Connected
        {
            return None;
        }
        let prefix = arena.prefixes.get(entry.prefix)?;
        let groups = match prefix {
            IpPrefix::V4(_) => &mut v4_groups,
            IpPrefix::V6(_) => &mut v6_groups,
        };
        if let Some(existing) = groups.iter_mut().find(|(id, _, _)| *id == entry.nh_group) {
            existing.2 += 1;
        } else {
            if groups.len() >= MAX_CANONICAL_DYNAMIC_ACTIONS {
                return None;
            }
            let acts = resolve_remote_nh_group_via_local_connected(
                packed,
                arena,
                entry.nh_group,
                &local_v4_conn,
                &local_v6_conn,
            )?;
            groups.push((entry.nh_group, acts, 1));
        }
    }

    // Build the exact canonical RelativeVrfFib for this base device (including its own
    // connected subnets and peer-advertised loopback host routes, which sibling devices
    // see as dynamic routes in their local_entries masked-base overrides).
    let built = build_relative_fib_components_from_packed(packed, arena, local_ips);
    // Sort groups by descending frequency (dominant first) so `BindingBuilder` assigns
    // `IfaceOrdinal` and `NeighborSlot` in the exact canonical order used by `populate_trie`.
    v4_groups.sort_by_key(|a| std::cmp::Reverse(a.2));
    v6_groups.sort_by_key(|a| std::cmp::Reverse(a.2));
    let mut bb = BindingBuilder::new(&BTreeSet::new());
    let mut map_groups = |groups: &[(NextHopGroupId, Vec<PackedFibAction>, usize)]| -> Option<(Vec<(NextHopGroupId, u32)>, Option<u32>)> {
        if groups.is_empty() {
            return Some((Vec::new(), None));
        }
        let mut mapped = Vec::with_capacity(groups.len());
        let mut dom: Option<(u32, usize)> = None;
        for (nh_id, acts, count) in groups {
            let rel = bb.relativize_packed(acts, packed);
            let rel_id = u32::try_from(built.relative.action_sets.iter().position(|s| s == &rel)?)
                .ok()?;
            mapped.push((*nh_id, rel_id));
            if dom.is_none_or(|(prev_id, prev_cnt)| {
                *count > prev_cnt || (*count == prev_cnt && rel_id < prev_id)
            }) {
                dom = Some((rel_id, *count));
            }
        }
        mapped.sort_by_key(|&(_, rel_id)| rel_id);
        Some((mapped, dom.map(|(id, _)| id)))
    };
    let (v4_nh_groups, v4_dom_rel_id) = map_groups(&v4_groups)?;
    let (v6_nh_groups, v6_dom_rel_id) = map_groups(&v6_groups)?;
    // Strict fail-closed precondition: `bb` must assign the exact same prefix of
    // `(ifaces, neighbors, next_vrfs)` ordinals as `built.binding` so sibling devices
    // resolving `v4_nh_groups`/`v6_nh_groups` can never swap interface/neighbor slots.
    if !built.binding.ifaces.starts_with(&bb.binding.ifaces)
        || !built.binding.neighbors.starts_with(&bb.binding.neighbors)
        || !built.binding.next_vrfs.starts_with(&bb.binding.next_vrfs)
    {
        return None;
    }
    Some((
        built.relative,
        v4_nh_groups,
        v6_nh_groups,
        v4_dom_rel_id,
        v6_dom_rel_id,
    ))
}

/// Fast-path [`VrfFib`] compilation reusing a precompiled [`RemoteBaseFib`] when `packed`
/// shares a canonical `shared_remote` slice (`K <= 64` action sets) and passes strict
/// structural equivalence preconditions (failing closed to exact per-VRF compilation on any
/// asymmetry).
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn try_build_vrf_fib_from_remote_base(
    packed: &PackedVrfRib,
    arena: &RouteArena,
    local_ips: &BTreeSet<IpAddr>,
    remote_bases: &FxHashMap<usize, Option<RemoteBaseFib>>,
) -> Option<VrfFib> {
    let remote = packed.shared_remote().as_ref();
    if remote.len() < 16 {
        return None;
    }
    let base = remote_bases.get(&(remote.as_ptr() as usize))?.as_ref()?;
    let (local_v4_conn, local_v6_conn) = collect_local_connected_ifaces(packed, arena);

    let mut binding_builder = BindingBuilder::new(local_ips);
    let mut resolve_and_verify = |groups: &[(NextHopGroupId, u32)],
                                  dom_rel_id: Option<u32>|
     -> Option<Option<Vec<PackedFibAction>>> {
        let mut dom_acts: Option<Vec<PackedFibAction>> = None;
        for &(nh_group, expected_rel_id) in groups {
            let acts = resolve_remote_nh_group_via_local_connected(
                packed,
                arena,
                nh_group,
                &local_v4_conn,
                &local_v6_conn,
            )?;
            let rel = binding_builder.relativize_packed(&acts, packed);
            if base.relative.action_sets.get(expected_rel_id as usize) != Some(&rel) {
                return None;
            }
            if dom_rel_id == Some(expected_rel_id) && dom_acts.is_none() {
                dom_acts = Some(acts);
            }
        }
        Some(dom_acts)
    };
    let dom_v4_acts = resolve_and_verify(&base.v4_nh_groups, base.v4_dom_rel_id)?;
    let dom_v6_acts = resolve_and_verify(&base.v6_nh_groups, base.v6_dom_rel_id)?;

    let in_base_trie = |prefix: IpPrefix| -> bool {
        match prefix {
            IpPrefix::V4(v4) => base.v4_dom_rel_id.is_some_and(|id| {
                let c = v4.canonical();
                base.relative
                    .v4
                    .contains_exact::<Ipv4>(c.network().to_bits(), c.prefix_len(), id)
            }),
            IpPrefix::V6(v6) => base.v6_dom_rel_id.is_some_and(|id| {
                let c = v6.canonical();
                base.relative
                    .v6
                    .contains_exact::<Ipv6>(c.network().to_bits(), c.prefix_len(), id)
            }),
        }
    };

    let local_entries = packed.local_entries();
    let shadowed = packed.shadowed_remote();
    let mut covered_shadowed = 0usize;
    let mut local_compact_sets: Vec<Vec<CompactBoundAction>> = Vec::new();
    let mut local_compact_intern: FxHashMap<Vec<CompactBoundAction>, u32> = FxHashMap::default();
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
            if is_packed_connected_host(group, arena) {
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
                            let _ =
                                base.relative
                                    .v4
                                    .query_constrained::<Ipv4>(block_hi, 16, |p, _| {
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
        let mut push_local = |pfx: IpPrefix, local_acts: &[PackedFibAction]| {
            let compact = binding_builder.intern_packed_compact_actions(local_acts, packed);
            let local_id =
                intern_action_set(&mut local_compact_sets, &mut local_compact_intern, compact);
            match pfx {
                IpPrefix::V4(v4) => local_connected_v4.push((v4.canonical(), local_id)),
                IpPrefix::V6(v6) => local_connected_v6.push((v6.canonical(), local_id)),
            }
        };
        if all_connected {
            let needs_base_entry = match prefix {
                IpPrefix::V4(_) => base.v4_dom_rel_id.is_some(),
                IpPrefix::V6(_) => base.v6_dom_rel_id.is_some(),
            };
            if needs_base_entry && !in_base_trie(prefix) {
                return None;
            }
            if is_shadowed {
                covered_shadowed += 1;
            }
            push_local(prefix, &acts);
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
                let counter = match prefix {
                    IpPrefix::V4(_) => &mut non_dom_static_v4,
                    IpPrefix::V6(_) => &mut non_dom_static_v6,
                };
                *counter += 1;
                if *counter > MAX_LOCAL_STATIC_OVERLAY {
                    return None;
                }
                push_local(prefix, &acts);
            }
        }
    }

    if covered_shadowed != shadowed.len() {
        return None;
    }

    local_connected_v4.sort_unstable_by_key(|&(pfx, _)| pfx);
    local_connected_v6.sort_unstable_by_key(|&(pfx, _)| pfx);
    let (bound_actions, bound_offsets) = build_bound_csr(&base.relative, &binding_builder.binding);
    let (local_bound_actions, local_bound_offsets) = pack_csr_action_sets(&local_compact_sets);
    Some(VrfFib {
        vrf: packed.vrf().to_string(),
        relative: Arc::clone(&base.relative),
        binding: binding_builder.binding,
        bound_actions,
        bound_offsets,
        local_bound_actions,
        local_bound_offsets,
        resolved_action_sets: OnceLock::new(),
        local_action_sets: OnceLock::new(),
        local_connected_v4,
        local_connected_v6,
    })
}

/// Compiles per-VRF FIBs for a device directly from [`PackedVrfRib`]s and [`RouteArena`]
/// using precompiled remote-base tries plus a per-thread deduplication cache.
/// Compiles device FIBs from packed RIBs reusing precompiled remote base FIBs.
#[allow(clippy::implicit_hasher)]
pub fn compile_device_fibs_from_packed_with_remote_bases(
    config: &NeutralConfig,
    packed_ribs: &BTreeMap<String, PackedVrfRib>,
    arena: &RouteArena,
    remote_bases: &FxHashMap<usize, Option<RemoteBaseFib>>,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    compile_device_vrf_map(config, packed_ribs, |packed, ips| {
        VrfFib::from_packed_rib_with_remote_bases(packed, arena, ips, remote_bases, cache)
    })
}

/// Compiles per-VRF FIBs for a device directly from [`PackedVrfRib`]s and [`RouteArena`]
/// while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_device_fibs_from_packed_shared(
    config: &NeutralConfig,
    packed_ribs: &BTreeMap<String, PackedVrfRib>,
    arena: &RouteArena,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    compile_device_vrf_map(config, packed_ribs, |packed, ips| {
        VrfFib::from_packed_rib_shared(packed, arena, ips, cache)
    })
}

/// Compiles per-VRF FIBs for a [`HostEndpoint`] directly from [`PackedVrfRib`]s and
/// [`RouteArena`] while sharing [`RelativeVrfFib`] tries via `cache`.
pub fn compile_host_fibs_from_packed_shared(
    host: &HostEndpoint,
    packed_ribs: &BTreeMap<String, PackedVrfRib>,
    arena: &RouteArena,
    cache: &mut SharedFibCache,
) -> BTreeMap<String, VrfFib> {
    compile_host_vrf_map(host, packed_ribs, |packed, ips| {
        VrfFib::from_packed_rib_shared(packed, arena, ips, cache)
    })
}

fn is_packed_connected_host(entries: &[PackedRibEntry], arena: &RouteArena) -> bool {
    !entries.is_empty()
        && entries.iter().all(|e| {
            e.protocol() == crate::rib::RouteProtocol::Connected
                || arena.next_hop_groups.get(e.nh_group).is_some_and(|nhs| {
                    !nhs.is_empty()
                        && nhs
                            .iter()
                            .all(|nh| matches!(nh, CompactNextHop::Connected { .. }))
                })
        })
}

pub(super) fn build_relative_fib_components_from_packed(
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
            if is_packed_connected_host(entries, arena) {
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
        let cached = cached_ip_action_id(
            ip_cache,
            address,
            packed_sets,
            packed_intern,
            || resolve_packed_direct_ip_actions(index, packed, arena, address),
            |acts| sort_and_dedup_packed_actions(acts, packed),
        );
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
                let cached = cached_ip_action_id(
                    ip_cache,
                    address,
                    packed_sets,
                    packed_intern,
                    || resolve_packed_direct_ip_actions(index, packed, arena, address),
                    |acts| sort_and_dedup_packed_actions(acts, packed),
                );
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

fn push_resolved_compact_nh(
    packed: &PackedVrfRib,
    nh: CompactNextHop,
    target_ip: IpAddr,
    out: &mut Vec<PackedFibAction>,
) {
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
            } else {
                Some(
                    packed
                        .neighbors()
                        .get(usize::from(neighbor.0))
                        .copied()
                        .unwrap_or(target_ip),
                )
            };
            out.push(PackedFibAction::Forward { iface, arp_ip });
        }
        CompactNextHop::Discard => out.push(PackedFibAction::DropNullRoute),
        CompactNextHop::NextVrf { vrf } => out.push(PackedFibAction::NextVrf { vrf }),
        CompactNextHop::Ip { .. } => {}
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
        if nhs.iter().any(|&nh| {
            matches!(nh, CompactNextHop::Ip { neighbor } if packed.neighbors().get(usize::from(neighbor.0)).is_some())
        }) {
            return None;
        }
    }
    let mut acts = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) {
            for &nh in nhs {
                push_resolved_compact_nh(packed, nh, address, &mut acts);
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
            if let CompactNextHop::Ip { neighbor } = nh {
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
            } else {
                push_resolved_compact_nh(packed, nh, target_ip, out);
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
                let cached = cached_ip_action_id(
                    ip_cache,
                    *address,
                    action_sets,
                    action_intern,
                    || resolve_direct_ip_actions(rib, *address),
                    sort_and_dedup_fib_actions,
                );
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
