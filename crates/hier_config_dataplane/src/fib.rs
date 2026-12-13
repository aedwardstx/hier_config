//! Longest-Prefix-Match (LPM) trie Forwarding Information Base (FIB) per `(Device, VRF)`.
//!
//! Compiles each [`VrfRib`] together with the device's local interface addresses into
//! immutable IPv4 and IPv6 binary prefix tries mapping destination prefixes to
//! deterministic ECMP sets of [`FibAction`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, SwitchportMode,
};
use hier_config_topology::HostEndpoint;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::bdd::{BddArena, BddId, BddLimitError};
use crate::header_space::{HeaderSpace, VAR_IP_VERSION};
use crate::rib::{ResolvedNextHop, RibNextHop, VrfRib};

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

/// Arena-backed binary prefix trie supporting Longest-Prefix Match (LPM) lookups.
/// Stores compact `u32` action-set indices (`NO_VALUE` when a node has no entry).
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrefixTrie {
    nodes: Vec<TrieNode>,
}

const NO_CHILD: u32 = u32::MAX;
const NO_VALUE: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrieNode {
    children: [u32; 2],
    value: u32,
}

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
        }
    }

    fn with_capacity(cap: usize) -> Self {
        let mut nodes = Vec::with_capacity(cap.max(1));
        nodes.push(TrieNode::empty());
        Self { nodes }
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
        self.nodes[idx].value = value;
    }

    fn lookup_v4(&self, bits: u32) -> u32 {
        let mut idx = 0usize;
        let mut best = self.nodes[0].value;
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
                best = val;
            }
        }
        best
    }

    fn lookup_v6(&self, bits: u128) -> u32 {
        let mut idx = 0usize;
        let mut best = self.nodes[0].value;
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
                best = val;
            }
        }
        best
    }
}

/// Immutable per-VRF Forwarding Information Base backed by IPv4 and IPv6 LPM tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfFib {
    vrf: String,
    action_sets: Vec<Vec<FibAction>>,
    v4: PrefixTrie,
    v6: PrefixTrie,
    v4_entries: Vec<(Ipv4Prefix, u32)>,
    v6_entries: Vec<(Ipv6Prefix, u32)>,
}

fn is_overridden_by_local(prefix: IpPrefix, local_ips: &BTreeSet<IpAddr>) -> bool {
    match prefix {
        IpPrefix::V4(v4) if v4.prefix_len() == 32 => local_ips.contains(&IpAddr::V4(v4.addr())),
        IpPrefix::V6(v6) if v6.prefix_len() == 128 => local_ips.contains(&IpAddr::V6(v6.addr())),
        _ => false,
    }
}

fn intern_action_set(
    action_sets: &mut Vec<Vec<FibAction>>,
    intern: &mut FxHashMap<Vec<FibAction>, u32>,
    actions: Vec<FibAction>,
) -> u32 {
    if let Some(&id) = intern.get(&actions) {
        return id;
    }
    let id = u32::try_from(action_sets.len()).unwrap_or_else(|_| unreachable!());
    intern.insert(actions.clone(), id);
    action_sets.push(actions);
    id
}

/// Fast-path resolution for a single-route prefix into an interned action-set ID.
/// Returns `Some(NO_VALUE)` when the route resolves to an empty action set (skip prefix),
/// `Some(id)` when resolved directly from cache, or `None` to fall back to general resolution.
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
        Self {
            vrf: vrf.into(),
            action_sets: Vec::new(),
            v4: PrefixTrie::new(),
            v6: PrefixTrie::new(),
            v4_entries: Vec::new(),
            v6_entries: Vec::new(),
        }
    }

    /// Returns the VRF name.
    pub fn vrf(&self) -> &str {
        &self.vrf
    }

    /// Compiles a [`VrfFib`] from a [`VrfRib`] and the set of locally owned IP addresses
    /// in this VRF (which install `/32` or `/128` [`FibAction::Accept`] entries).
    pub fn from_rib(rib: &VrfRib, local_ips: &BTreeSet<IpAddr>) -> Self {
        let route_count = rib.len();
        let mut fib = Self {
            vrf: rib.vrf().to_string(),
            action_sets: Vec::new(),
            v4: PrefixTrie::with_capacity(route_count.saturating_mul(2) + local_ips.len() * 4),
            v6: PrefixTrie::new(),
            v4_entries: Vec::with_capacity(route_count + local_ips.len()),
            v6_entries: Vec::new(),
        };

        let mut action_intern: FxHashMap<Vec<FibAction>, u32> = FxHashMap::default();
        let mut direct_fwd_cache: FxHashMap<(&str, Option<IpAddr>), u32> = FxHashMap::default();
        let mut ip_cache: FxHashMap<IpAddr, Option<(IpPrefix, u32)>> = FxHashMap::default();
        let mut resolved_buf: Vec<ResolvedNextHop> = Vec::new();

        for (&prefix, routes) in rib.routes() {
            if is_overridden_by_local(prefix, local_ips) {
                continue;
            }

            let fast_id = if routes.len() == 1 {
                try_resolve_single_route_action_id(
                    rib,
                    prefix,
                    &routes[0],
                    &mut fib.action_sets,
                    &mut action_intern,
                    &mut direct_fwd_cache,
                    &mut ip_cache,
                )
            } else {
                None
            };

            let action_id = if let Some(id) = fast_id {
                if id == NO_VALUE {
                    continue;
                }
                id
            } else {
                let mut action_vec = resolve_prefix_actions(
                    rib,
                    prefix,
                    routes,
                    &mut fib.action_sets,
                    &mut action_intern,
                    &mut ip_cache,
                    &mut resolved_buf,
                );
                if action_vec.is_empty() {
                    continue;
                }
                if action_vec.len() > 1 {
                    action_vec.sort();
                    action_vec.dedup();
                }
                intern_action_set(&mut fib.action_sets, &mut action_intern, action_vec)
            };

            fib.insert_prefix_action(prefix, action_id);
        }

        // Local interface IPs always win with /32 (IPv4) or /128 (IPv6) Accept entries.
        if !local_ips.is_empty() {
            let accept_id = intern_action_set(
                &mut fib.action_sets,
                &mut action_intern,
                vec![FibAction::Accept],
            );
            for &ip in local_ips {
                let prefix = match ip {
                    IpAddr::V4(v4) => {
                        IpPrefix::V4(Ipv4Prefix::new(v4, 32).unwrap_or_else(|_| unreachable!()))
                    }
                    IpAddr::V6(v6) => {
                        IpPrefix::V6(Ipv6Prefix::new(v6, 128).unwrap_or_else(|_| unreachable!()))
                    }
                };
                fib.insert_prefix_action(prefix, accept_id);
            }
        }

        fib
    }

    fn insert_prefix_action(&mut self, prefix: IpPrefix, action_id: u32) {
        match prefix {
            IpPrefix::V4(v4) => {
                let canon = v4.canonical();
                self.v4
                    .insert_v4(canon.network().to_bits(), canon.prefix_len(), action_id);
                self.v4_entries.push((canon, action_id));
            }
            IpPrefix::V6(v6) => {
                let canon = v6.canonical();
                self.v6
                    .insert_v6(canon.network().to_bits(), canon.prefix_len(), action_id);
                self.v6_entries.push((canon, action_id));
            }
        }
    }

    /// Looks up the longest-prefix-matching [`FibAction`] set for `dst_ip`.
    pub fn lookup(&self, dst_ip: IpAddr) -> Option<&[FibAction]> {
        let id = match dst_ip {
            IpAddr::V4(v4) => self.v4.lookup_v4(v4.to_bits()),
            IpAddr::V6(v6) => self.v6.lookup_v6(v6.to_bits()),
        };
        (id != NO_VALUE).then(|| self.action_sets[id as usize].as_slice())
    }

    pub(crate) fn compile_ipv4_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        compile_trie_bdd_partition(&self.v4, &self.action_sets, false, arena)
    }

    pub(crate) fn compile_ipv6_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        compile_trie_bdd_partition(&self.v6, &self.action_sets, true, arena)
    }

    /// Returns all IPv4 FIB entries sorted from most-specific (`/32`) to least-specific (`/0`).
    pub fn ipv4_entries_most_specific_first(&self) -> Vec<(Ipv4Prefix, &[FibAction])> {
        let mut out: Vec<(Ipv4Prefix, &[FibAction])> = self
            .v4_entries
            .iter()
            .map(|&(prefix, id)| (prefix, self.action_sets[id as usize].as_slice()))
            .collect();
        out.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        out
    }

    /// Returns all IPv6 FIB entries sorted from most-specific (`/128`) to least-specific (`/0`).
    pub fn ipv6_entries_most_specific_first(&self) -> Vec<(Ipv6Prefix, &[FibAction])> {
        let mut out: Vec<(Ipv6Prefix, &[FibAction])> = self
            .v6_entries
            .iter()
            .map(|&(prefix, id)| (prefix, self.action_sets[id as usize].as_slice()))
            .collect();
        out.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        out
    }
}

/// Compiles per-VRF FIBs for a device from its [`NeutralConfig`] and computed [`VrfRib`]s.
pub fn compile_device_fibs(
    config: &NeutralConfig,
    ribs: &BTreeMap<String, VrfRib>,
) -> BTreeMap<String, VrfFib> {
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

    let empty = BTreeSet::new();
    let mut fibs = BTreeMap::new();
    for (vrf, rib) in ribs {
        let local_ips = local_ips_by_vrf.get(vrf).unwrap_or(&empty);
        fibs.insert(vrf.clone(), VrfFib::from_rib(rib, local_ips));
    }
    fibs
}

/// Compiles per-VRF FIBs for a [`HostEndpoint`].
pub fn compile_host_fibs(
    host: &HostEndpoint,
    ribs: &BTreeMap<String, VrfRib>,
) -> BTreeMap<String, VrfFib> {
    let mut local_ips = BTreeSet::new();
    if host.enabled {
        for &p in &host.ipv4_addresses {
            local_ips.insert(IpAddr::V4(p.addr()));
        }
        for &p in &host.ipv6_addresses {
            local_ips.insert(IpAddr::V6(p.addr()));
        }
    }

    let mut fibs = BTreeMap::new();
    for (vrf, rib) in ribs {
        fibs.insert(vrf.clone(), VrfFib::from_rib(rib, &local_ips));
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
