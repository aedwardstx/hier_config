//! Zone selector resolution against a [`NetworkSnapshot`].
//!
//! Each [`Zone`](super::policy::Zone) selector is resolved into concrete IPv4/IPv6
//! prefixes, attachment interfaces (`(device, interface)` pairs where zone traffic
//! enters the routed network), snapshot hosts, devices, and VLAN ids.
//!
//! `prefix=` selectors attach interfaces by **longest match**: an interface whose
//! connected subnet is covered by several zone prefixes belongs only to the most
//! specific zone, so a broad `10.0.0.0/8` corporate zone does not absorb the
//! attachments of a nested `10.10.50.0/24` CDE zone. Default-route prefixes
//! (`0.0.0.0/0`, `::/0`) never claim attachments: untrusted zones must name their
//! edge interfaces explicitly so internal transit links are not mistaken for
//! Internet ingress.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_ir::{
    DEFAULT_VRF, InterfaceConfig, IpPrefix, Ipv4Prefix, Ipv6Prefix, is_loopback_interface_name,
};
use hier_config_topology::NetworkSnapshot;

use super::policy::ZoneConduitPolicy;

/// `(device, interface)` attachment point.
pub type Attachment = (String, String);

/// Concrete resolution of one zone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedZone {
    /// Zone identifier.
    pub id: String,
    /// Canonical IPv4 prefixes.
    pub v4: Vec<Ipv4Prefix>,
    /// Canonical IPv6 prefixes.
    pub v6: Vec<Ipv6Prefix>,
    /// Device interfaces where zone traffic enters the network.
    pub attachments: BTreeSet<Attachment>,
    /// Snapshot hosts in this zone as `(host, vrf)`.
    pub hosts: BTreeSet<(String, String)>,
    /// Devices wholly or partially inside the zone.
    pub devices: BTreeSet<String>,
    /// VLAN ids bound by `vlan=` selectors.
    pub vlans: BTreeSet<u16>,
    /// Selectors that matched nothing in the snapshot.
    pub unresolved_selectors: Vec<String>,
}

impl ResolvedZone {
    /// `true` when the zone has at least one prefix.
    pub const fn has_prefixes(&self) -> bool {
        !self.v4.is_empty() || !self.v6.is_empty()
    }

    /// `true` when traffic can be originated from this zone (attachments or hosts).
    pub fn has_sources(&self) -> bool {
        !self.attachments.is_empty() || !self.hosts.is_empty()
    }

    /// `true` when `ip` lies inside any zone prefix.
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.iter().any(|p| p.contains(v4)),
            IpAddr::V6(v6) => self.v6.iter().any(|p| p.contains(v6)),
        }
    }

    /// Length of the longest zone prefix containing `ip` (`None` if not contained).
    pub fn match_len(&self, ip: IpAddr) -> Option<u8> {
        match ip {
            IpAddr::V4(v4) => self
                .v4
                .iter()
                .filter(|p| p.contains(v4))
                .map(|p| p.prefix_len())
                .max(),
            IpAddr::V6(v6) => self
                .v6
                .iter()
                .filter(|p| p.contains(v6))
                .map(|p| p.prefix_len())
                .max(),
        }
    }
}

/// All resolved zones keyed by zone id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneResolution {
    /// Resolved zones in policy order.
    pub zones: Vec<ResolvedZone>,
    /// Attachments explicitly claimed by more than one zone.
    pub contested_attachments: BTreeMap<Attachment, BTreeSet<String>>,
}

impl ZoneResolution {
    /// Returns the resolved zone with `id`.
    pub fn zone(&self, id: &str) -> Option<&ResolvedZone> {
        self.zones.iter().find(|z| z.id == id)
    }

    /// Zone owning `ip` by longest prefix match.
    pub fn zone_for_ip(&self, ip: IpAddr) -> Option<&ResolvedZone> {
        self.zones
            .iter()
            .filter_map(|z| z.match_len(ip).map(|len| (len, z)))
            .max_by_key(|(len, _)| *len)
            .map(|(_, z)| z)
    }

    /// Zone owning attachment `(device, interface)`.
    pub fn zone_for_attachment(&self, device: &str, interface: &str) -> Option<&ResolvedZone> {
        self.zones.iter().find(|z| {
            z.attachments
                .iter()
                .any(|(d, i)| d == device && i == interface)
        })
    }
}

/// Case-insensitive glob match supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// VRF name of an interface (`default` when unset).
pub(super) fn interface_vrf(iface: &InterfaceConfig) -> &str {
    iface
        .l3
        .as_deref()
        .and_then(|l3| l3.vrf.as_deref())
        .unwrap_or(DEFAULT_VRF)
}

/// Connected IPv4 subnets of an interface (canonical network prefixes).
pub(super) fn interface_v4_subnets(iface: &InterfaceConfig) -> Vec<Ipv4Prefix> {
    iface.l3.as_deref().map_or_else(Vec::new, |l3| {
        l3.ipv4_addresses.iter().map(|p| p.canonical()).collect()
    })
}

/// Connected IPv6 subnets of an interface (canonical network prefixes, link-local excluded).
pub(super) fn interface_v6_subnets(iface: &InterfaceConfig) -> Vec<Ipv6Prefix> {
    iface.l3.as_deref().map_or_else(Vec::new, |l3| {
        l3.ipv6_addresses
            .iter()
            .filter(|p| (p.addr().segments()[0] & 0xffc0) != 0xfe80)
            .map(|p| p.canonical())
            .collect()
    })
}

fn svi_vlan(name: &str) -> Option<u16> {
    let lower = name.to_ascii_lowercase();
    ["vlanif", "vlan-interface", "vlan", "irb.", "bvi", "ve"]
        .iter()
        .find_map(|prefix| lower.strip_prefix(prefix))
        .and_then(|rest| rest.trim().parse::<u16>().ok())
}

#[derive(Default)]
struct ZoneAccumulator {
    v4: BTreeSet<Ipv4Prefix>,
    v6: BTreeSet<Ipv6Prefix>,
    attachments: BTreeSet<Attachment>,
    hosts: BTreeSet<(String, String)>,
    devices: BTreeSet<String>,
    vlans: BTreeSet<u16>,
    unresolved: Vec<String>,
    /// Prefixes from `prefix=` selectors (attachments assigned by longest match).
    match_v4: BTreeSet<Ipv4Prefix>,
    match_v6: BTreeSet<Ipv6Prefix>,
}

impl ZoneAccumulator {
    fn attach_interface(&mut self, device: &str, name: &str, iface: &InterfaceConfig) {
        self.attachments
            .insert((device.to_string(), name.to_string()));
        self.devices.insert(device.to_string());
        self.v4.extend(interface_v4_subnets(iface));
        self.v6.extend(interface_v6_subnets(iface));
    }

    fn add_prefix(&mut self, raw: &str) -> bool {
        match raw.parse::<IpPrefix>() {
            Ok(IpPrefix::V4(p)) => {
                self.v4.insert(p.canonical());
                self.match_v4.insert(p.canonical());
                true
            }
            Ok(IpPrefix::V6(p)) => {
                self.v6.insert(p.canonical());
                self.match_v6.insert(p.canonical());
                true
            }
            Err(_) => false,
        }
    }
}

fn split_device_target(value: &str) -> (Option<&str>, &str) {
    value
        .split_once(':')
        .map_or((None, value), |(d, rest)| (Some(d), rest))
}

fn for_each_interface<F>(snapshot: &NetworkSnapshot, device_glob: Option<&str>, mut f: F)
where
    F: FnMut(&str, &str, &InterfaceConfig),
{
    for (dev_name, dev) in snapshot.devices() {
        if device_glob.is_some_and(|g| !glob_match(g, dev_name)) {
            continue;
        }
        for (if_name, iface) in &dev.neutral.interfaces {
            f(dev_name, if_name, iface);
        }
    }
}

fn resolve_fw_zone(snapshot: &NetworkSnapshot, acc: &mut ZoneAccumulator, value: &str) -> bool {
    let (device_glob, zone_name) = split_device_target(value);
    let mut hit = false;
    for (dev_name, dev) in snapshot.devices() {
        if device_glob.is_some_and(|g| !glob_match(g, dev_name)) {
            continue;
        }
        let Some(security) = dev.neutral.security.as_deref() else {
            continue;
        };
        for (name, zone) in &security.security_zones {
            if !glob_match(zone_name, name) {
                continue;
            }
            for if_name in &zone.interfaces {
                if let Some(iface) = dev.neutral.interfaces.get(if_name) {
                    acc.attach_interface(dev_name, if_name, iface);
                    hit = true;
                }
            }
        }
    }
    hit
}

fn resolve_hosts(snapshot: &NetworkSnapshot, acc: &mut ZoneAccumulator, glob: &str) -> bool {
    let mut hit = false;
    for (name, host) in snapshot.hosts() {
        if !glob_match(glob, name) {
            continue;
        }
        hit = true;
        acc.hosts
            .insert((name.clone(), host.effective_vrf().to_string()));
        for p in &host.ipv4_addresses {
            if let Ok(h) = Ipv4Prefix::new(p.addr(), 32) {
                acc.v4.insert(h);
            }
        }
        for p in &host.ipv6_addresses {
            if let Ok(h) = Ipv6Prefix::new(p.addr(), 128) {
                acc.v6.insert(h);
            }
        }
    }
    hit
}

fn resolve_interface_selector(
    snapshot: &NetworkSnapshot,
    acc: &mut ZoneAccumulator,
    key: &str,
    value: &str,
) -> bool {
    let mut hit = false;
    match key {
        "vrf" => {
            let (device_glob, vrf_glob) = split_device_target(value);
            for_each_interface(snapshot, device_glob, |d, n, i| {
                if i.l3.is_some() && glob_match(vrf_glob, interface_vrf(i)) {
                    acc.attach_interface(d, n, i);
                    hit = true;
                }
            });
        }
        "interface" | "iface" => {
            let (device_glob, if_glob) = split_device_target(value);
            for_each_interface(snapshot, device_glob, |d, n, i| {
                if glob_match(if_glob, n) {
                    acc.attach_interface(d, n, i);
                    hit = true;
                }
            });
        }
        "device" | "node" => {
            for_each_interface(snapshot, Some(value), |d, n, i| {
                acc.devices.insert(d.to_string());
                hit = true;
                if i.l3.is_some() && !is_loopback_interface_name(n) {
                    acc.attach_interface(d, n, i);
                }
            });
        }
        "description" => {
            for_each_interface(snapshot, None, |d, n, i| {
                if i.description().is_some_and(|desc| glob_match(value, desc)) {
                    acc.attach_interface(d, n, i);
                    hit = true;
                }
            });
        }
        _ => {}
    }
    hit
}

fn resolve_vlan(snapshot: &NetworkSnapshot, acc: &mut ZoneAccumulator, value: &str) -> bool {
    let Ok(vlan) = value.trim().parse::<u16>() else {
        return false;
    };
    acc.vlans.insert(vlan);
    let mut hit = false;
    for_each_interface(snapshot, None, |d, n, i| {
        if i.l3.is_some() && svi_vlan(n) == Some(vlan) {
            acc.attach_interface(d, n, i);
            hit = true;
        }
        if i.l2
            .as_deref()
            .is_some_and(|l2| l2.access_vlan == Some(vlan))
        {
            acc.devices.insert(d.to_string());
            hit = true;
        }
    });
    hit
}

fn resolve_selector(snapshot: &NetworkSnapshot, acc: &mut ZoneAccumulator, selector: &str) {
    let (key, value) = selector
        .split_once('=')
        .map_or(("prefix", selector), |(k, v)| (k.trim(), v.trim()));
    let key = key.to_ascii_lowercase();
    let hit = match key.as_str() {
        "prefix" | "subnet" | "cidr" | "ip" => acc.add_prefix(value),
        "vlan" => resolve_vlan(snapshot, acc, value),
        "fw_zone" | "security_zone" | "zone" => resolve_fw_zone(snapshot, acc, value),
        "host" => resolve_hosts(snapshot, acc, value),
        other => resolve_interface_selector(snapshot, acc, other, value),
    };
    if !hit {
        acc.unresolved.push(selector.to_string());
    }
}

fn collapse_v4(set: &BTreeSet<Ipv4Prefix>) -> Vec<Ipv4Prefix> {
    set.iter()
        .filter(|p| {
            !set.iter()
                .any(|q| q != *p && q.prefix_len() < p.prefix_len() && q.contains(p.network()))
        })
        .copied()
        .collect()
}

fn collapse_v6(set: &BTreeSet<Ipv6Prefix>) -> Vec<Ipv6Prefix> {
    set.iter()
        .filter(|p| {
            !set.iter()
                .any(|q| q != *p && q.prefix_len() < p.prefix_len() && q.contains(p.network()))
        })
        .copied()
        .collect()
}

/// Longest-match owner among `prefix=` selectors for one interface subnet.
fn longest_match_owner(
    accs: &[(String, ZoneAccumulator)],
    v4: &[Ipv4Prefix],
    v6: &[Ipv6Prefix],
) -> Option<usize> {
    let mut best: Option<(u8, usize)> = None;
    for (idx, (_, acc)) in accs.iter().enumerate() {
        let len4 = v4.iter().filter_map(|s| {
            acc.match_v4
                .iter()
                .filter(|p| {
                    p.prefix_len() > 0
                        && p.prefix_len() <= s.prefix_len()
                        && p.contains(s.network())
                })
                .map(|p| p.prefix_len())
                .max()
        });
        let len6 = v6.iter().filter_map(|s| {
            acc.match_v6
                .iter()
                .filter(|p| {
                    p.prefix_len() > 0
                        && p.prefix_len() <= s.prefix_len()
                        && p.contains(s.network())
                })
                .map(|p| p.prefix_len())
                .max()
        });
        if let Some(len) = len4.chain(len6).max()
            && best.is_none_or(|(b, _)| len > b)
        {
            best = Some((len, idx));
        }
    }
    best.map(|(_, idx)| idx)
}

fn assign_prefix_attachments(snapshot: &NetworkSnapshot, accs: &mut [(String, ZoneAccumulator)]) {
    let explicit: BTreeSet<Attachment> = accs
        .iter()
        .flat_map(|(_, a)| a.attachments.iter().cloned())
        .collect();
    for (dev_name, dev) in snapshot.devices() {
        for (if_name, iface) in &dev.neutral.interfaces {
            let key = (dev_name.clone(), if_name.clone());
            if explicit.contains(&key) || is_loopback_interface_name(if_name) {
                continue;
            }
            let v4 = interface_v4_subnets(iface);
            let v6 = interface_v6_subnets(iface);
            if let Some(idx) = longest_match_owner(accs, &v4, &v6) {
                let acc = &mut accs[idx].1;
                acc.attachments.insert(key);
                acc.devices.insert(dev_name.clone());
            }
        }
    }
    for (name, host) in snapshot.hosts() {
        let v4: Vec<Ipv4Prefix> = host
            .ipv4_addresses
            .iter()
            .filter_map(|p| Ipv4Prefix::new(p.addr(), 32).ok())
            .collect();
        let v6: Vec<Ipv6Prefix> = host
            .ipv6_addresses
            .iter()
            .filter_map(|p| Ipv6Prefix::new(p.addr(), 128).ok())
            .collect();
        if let Some(idx) = longest_match_owner(accs, &v4, &v6) {
            accs[idx]
                .1
                .hosts
                .insert((name.clone(), host.effective_vrf().to_string()));
        }
    }
}

fn contested(accs: &[(String, ZoneAccumulator)]) -> BTreeMap<Attachment, BTreeSet<String>> {
    let mut owners: BTreeMap<Attachment, BTreeSet<String>> = BTreeMap::new();
    for (id, acc) in accs {
        for att in &acc.attachments {
            owners.entry(att.clone()).or_default().insert(id.clone());
        }
    }
    owners.retain(|_, zones| zones.len() > 1);
    owners
}

/// Resolves every zone in `policy` against `snapshot`.
pub fn resolve_zones(snapshot: &NetworkSnapshot, policy: &ZoneConduitPolicy) -> ZoneResolution {
    let mut accs: Vec<(String, ZoneAccumulator)> = policy
        .zones
        .iter()
        .map(|zone| {
            let mut acc = ZoneAccumulator::default();
            for selector in &zone.selectors {
                resolve_selector(snapshot, &mut acc, selector);
            }
            (zone.id.clone(), acc)
        })
        .collect();
    let contested_attachments = contested(&accs);
    assign_prefix_attachments(snapshot, &mut accs);
    let zones = accs
        .into_iter()
        .map(|(id, acc)| ResolvedZone {
            id,
            v4: collapse_v4(&acc.v4),
            v6: collapse_v6(&acc.v6),
            attachments: acc.attachments,
            hosts: acc.hosts,
            devices: acc.devices,
            vlans: acc.vlans,
            unresolved_selectors: acc.unresolved,
        })
        .collect();
    ZoneResolution {
        zones,
        contested_attachments,
    }
}
