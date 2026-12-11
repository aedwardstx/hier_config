//! Longest-Prefix-Match (LPM) trie Forwarding Information Base (FIB) per `(Device, VRF)`.
//!
//! Compiles each [`VrfRib`] together with the device's local interface addresses into
//! immutable IPv4 and IPv6 binary prefix tries mapping destination prefixes to
//! deterministic ECMP sets of [`FibAction`].

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, SwitchportMode,
};
use hier_config_topology::HostEndpoint;
use serde::{Deserialize, Serialize};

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

    fn entries(&self) -> Vec<(u128, u8, &T)> {
        let mut out = Vec::new();
        self.collect_entries(0, 0, 0, &mut out);
        out
    }

    fn collect_entries<'a>(
        &'a self,
        node_idx: usize,
        prefix_bits: u128,
        depth: u8,
        out: &mut Vec<(u128, u8, &'a T)>,
    ) {
        let node = &self.nodes[node_idx];
        if let Some(val) = node.value.as_ref() {
            out.push((prefix_bits, depth, val));
        }
        if depth >= self.max_bits {
            return;
        }
        let shift = u32::from(self.max_bits - 1 - depth);
        if let Some(left) = node.children[0] {
            self.collect_entries(left, prefix_bits, depth + 1, out);
        }
        if let Some(right) = node.children[1] {
            self.collect_entries(right, prefix_bits | (1u128 << shift), depth + 1, out);
        }
    }
}

/// Immutable per-VRF Forwarding Information Base backed by IPv4 and IPv6 LPM tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrfFib {
    vrf: String,
    v4: PrefixTrie<Vec<FibAction>>,
    v6: PrefixTrie<Vec<FibAction>>,
}

impl VrfFib {
    /// Creates an empty [`VrfFib`] for `vrf`.
    pub fn new(vrf: impl Into<String>) -> Self {
        Self {
            vrf: vrf.into(),
            v4: PrefixTrie::new(32),
            v6: PrefixTrie::new(128),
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
                    fib.v4.insert(
                        u128::from(v4.network().to_bits()),
                        v4.prefix_len(),
                        action_vec,
                    );
                }
                IpPrefix::V6(v6) => {
                    fib.v6
                        .insert(v6.network().to_bits(), v6.prefix_len(), action_vec);
                }
            }
        }
        fib
    }

    /// Looks up the longest-prefix-matching [`FibAction`] set for `dst_ip`.
    pub fn lookup(&self, dst_ip: IpAddr) -> Option<&[FibAction]> {
        match dst_ip {
            IpAddr::V4(v4) => self.v4.lookup(u128::from(v4.to_bits())).map(Vec::as_slice),
            IpAddr::V6(v6) => self.v6.lookup(v6.to_bits()).map(Vec::as_slice),
        }
    }

    /// Returns all IPv4 FIB entries sorted from most-specific (`/32`) to least-specific (`/0`).
    pub fn ipv4_entries_most_specific_first(&self) -> Vec<(Ipv4Prefix, &[FibAction])> {
        let mut entries: Vec<(Ipv4Prefix, &[FibAction])> = self
            .v4
            .entries()
            .into_iter()
            .filter_map(|(bits, len, actions)| {
                let raw = u32::try_from(bits).ok()?;
                let prefix = Ipv4Prefix::new(Ipv4Addr::from_bits(raw), len).ok()?;
                Some((prefix, actions.as_slice()))
            })
            .collect();
        entries.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        entries
    }

    /// Returns all IPv6 FIB entries sorted from most-specific (`/128`) to least-specific (`/0`).
    pub fn ipv6_entries_most_specific_first(&self) -> Vec<(Ipv6Prefix, &[FibAction])> {
        let mut entries: Vec<(Ipv6Prefix, &[FibAction])> = self
            .v6
            .entries()
            .into_iter()
            .filter_map(|(bits, len, actions)| {
                let prefix = Ipv6Prefix::new(Ipv6Addr::from_bits(bits), len).ok()?;
                Some((prefix, actions.as_slice()))
            })
            .collect();
        entries.sort_by(|(a, _), (b, _)| {
            b.prefix_len()
                .cmp(&a.prefix_len())
                .then_with(|| a.addr().cmp(&b.addr()))
        });
        entries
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
