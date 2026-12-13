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
use crate::rib::{ResolvedNextHop, VrfRib};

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
#[derive(Debug, Clone, PartialEq, Eq)]
struct PrefixTrie<T> {
    nodes: Vec<TrieNode<T>>,
    max_bits: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrieNode<T> {
    children: [Option<usize>; 2],
    value: Option<T>,
}

impl<T> TrieNode<T> {
    const fn empty() -> Self {
        Self {
            children: [None, None],
            value: None,
        }
    }
}

impl<T> PrefixTrie<T> {
    fn new(max_bits: u8) -> Self {
        Self {
            nodes: vec![TrieNode::empty()],
            max_bits,
        }
    }

    fn insert(&mut self, bits: u128, prefix_len: u8, value: T) {
        let len = prefix_len.min(self.max_bits);
        let mut idx = 0usize;
        for bit_pos in 0..len {
            let shift = u32::from(self.max_bits - 1 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            if let Some(next) = self.nodes[idx].children[bit] {
                idx = next;
            } else {
                let next = self.nodes.len();
                self.nodes.push(TrieNode::empty());
                self.nodes[idx].children[bit] = Some(next);
                idx = next;
            }
        }
        self.nodes[idx].value = Some(value);
    }

    fn lookup(&self, bits: u128) -> Option<&T> {
        let mut idx = 0usize;
        let mut best = self.nodes[0].value.as_ref();
        for bit_pos in 0..self.max_bits {
            let shift = u32::from(self.max_bits - 1 - bit_pos);
            let bit = usize::from(((bits >> shift) & 1) != 0);
            let Some(next) = self.nodes[idx].children[bit] else {
                break;
            };
            idx = next;
            if self.nodes[idx].value.is_some() {
                best = self.nodes[idx].value.as_ref();
            }
        }
        best
    }
}

/// Immutable per-VRF Forwarding Information Base backed by IPv4 and IPv6 LPM tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfFib {
    vrf: String,
    v4: PrefixTrie<Vec<FibAction>>,
    v6: PrefixTrie<Vec<FibAction>>,
    v4_sorted: Vec<(Ipv4Prefix, Vec<FibAction>)>,
    v6_sorted: Vec<(Ipv6Prefix, Vec<FibAction>)>,
}

impl VrfFib {
    /// Creates an empty [`VrfFib`] for `vrf`.
    pub fn new(vrf: impl Into<String>) -> Self {
        Self {
            vrf: vrf.into(),
            v4: PrefixTrie::new(32),
            v6: PrefixTrie::new(128),
            v4_sorted: Vec::new(),
            v6_sorted: Vec::new(),
        }
    }

    /// Returns the VRF name.
    pub fn vrf(&self) -> &str {
        &self.vrf
    }

    /// Compiles a [`VrfFib`] from a [`VrfRib`] and the set of locally owned IP addresses
    /// in this VRF (which install `/32` or `/128` [`FibAction::Accept`] entries).
    pub fn from_rib(rib: &VrfRib, local_ips: &BTreeSet<IpAddr>) -> Self {
        let mut actions_by_prefix: BTreeMap<IpPrefix, BTreeSet<FibAction>> = BTreeMap::new();

        for (&prefix, routes) in rib.routes() {
            let entry = actions_by_prefix.entry(prefix).or_default();
            for route in routes {
                for resolved in rib.resolve_route(route) {
                    entry.insert(resolved_to_fib_action(resolved));
                }
            }
        }

        // Local interface IPs always win with /32 (IPv4) or /128 (IPv6) Accept entries.
        for &ip in local_ips {
            let host_prefix = match ip {
                IpAddr::V4(v4) => {
                    IpPrefix::V4(Ipv4Prefix::new(v4, 32).unwrap_or_else(|_| unreachable!()))
                }
                IpAddr::V6(v6) => {
                    IpPrefix::V6(Ipv6Prefix::new(v6, 128).unwrap_or_else(|_| unreachable!()))
                }
            };
            let entry = actions_by_prefix.entry(host_prefix).or_default();
            entry.clear();
            entry.insert(FibAction::Accept);
        }

        let mut fib = Self::new(rib.vrf());
        for (prefix, actions) in actions_by_prefix {
            if actions.is_empty() {
                continue;
            }
            let action_vec: Vec<FibAction> = actions.into_iter().collect();
            match prefix {
                IpPrefix::V4(v4) => {
                    let canon = v4.canonical();
                    fib.v4.insert(
                        u128::from(canon.network().to_bits()),
                        canon.prefix_len(),
                        action_vec.clone(),
                    );
                    fib.v4_sorted.push((canon, action_vec));
                }
                IpPrefix::V6(v6) => {
                    let canon = v6.canonical();
                    fib.v6.insert(
                        canon.network().to_bits(),
                        canon.prefix_len(),
                        action_vec.clone(),
                    );
                    fib.v6_sorted.push((canon, action_vec));
                }
            }
        }
        fib.v4_sorted.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        fib.v6_sorted.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        fib
    }

    /// Looks up the longest-prefix-matching [`FibAction`] set for `dst_ip`.
    pub fn lookup(&self, dst_ip: IpAddr) -> Option<&[FibAction]> {
        match dst_ip {
            IpAddr::V4(v4) => self.v4.lookup(u128::from(v4.to_bits())).map(Vec::as_slice),
            IpAddr::V6(v6) => self.v6.lookup(v6.to_bits()).map(Vec::as_slice),
        }
    }

    pub(crate) fn compile_ipv4_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        compile_trie_bdd_partition(&self.v4, false, arena)
    }

    pub(crate) fn compile_ipv6_bdd_partition(
        &self,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
        compile_trie_bdd_partition(&self.v6, true, arena)
    }

    /// Returns all IPv4 FIB entries sorted from most-specific (`/32`) to least-specific (`/0`).
    pub fn ipv4_entries_most_specific_first(&self) -> Vec<(Ipv4Prefix, &[FibAction])> {
        self.v4_sorted
            .iter()
            .map(|(prefix, actions)| (*prefix, actions.as_slice()))
            .collect()
    }

    /// Returns all IPv6 FIB entries sorted from most-specific (`/128`) to least-specific (`/0`).
    pub fn ipv6_entries_most_specific_first(&self) -> Vec<(Ipv6Prefix, &[FibAction])> {
        self.v6_sorted
            .iter()
            .map(|(prefix, actions)| (*prefix, actions.as_slice()))
            .collect()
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
    trie: &PrefixTrie<Vec<FibAction>>,
    is_v6: bool,
    arena: &mut BddArena,
) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
    let mut action_sets: Vec<&[FibAction]> = Vec::new();
    let mut intern: FxHashMap<&[FibAction], u32> = FxHashMap::default();
    for node in &trie.nodes {
        if let Some(actions) = node.value.as_deref()
            && !intern.contains_key(actions)
        {
            let id = u32::try_from(action_sets.len()).unwrap_or(u32::MAX);
            action_sets.push(actions);
            intern.insert(actions, id);
        }
    }

    let root_entries = eval_trie_bdd(arena, trie, 0, 0, None, &intern)?;
    let mut no_route = BddId::FALSE;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();

    for (opt_id, raw_bdd) in root_entries {
        let wrapped = arena.conj_var_above(VAR_IP_VERSION, is_v6, raw_bdd)?;
        if let Some(set_id) = opt_id {
            for action in action_sets[set_id as usize] {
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
    trie: &PrefixTrie<Vec<FibAction>>,
    idx: usize,
    bit_pos: u8,
    inherited: Option<u32>,
    intern: &FxHashMap<&[FibAction], u32>,
) -> Result<Vec<(Option<u32>, BddId)>, BddLimitError> {
    let effective = trie.nodes[idx]
        .value
        .as_deref()
        .and_then(|actions| intern.get(actions).copied())
        .or(inherited);
    let [c0, c1] = trie.nodes[idx].children;
    if c0.is_none() && c1.is_none() {
        return Ok(vec![(effective, BddId::TRUE)]);
    }

    let left = if let Some(l) = c0 {
        eval_trie_bdd(arena, trie, l, bit_pos + 1, effective, intern)?
    } else {
        vec![(effective, BddId::TRUE)]
    };
    let right = if let Some(r) = c1 {
        eval_trie_bdd(arena, trie, r, bit_pos + 1, effective, intern)?
    } else {
        vec![(effective, BddId::TRUE)]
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
