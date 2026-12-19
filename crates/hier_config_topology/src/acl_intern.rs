//! Snapshot-level ACL deduplication and memory accounting.
//!
//! Wraps [`hier_config_ir::AclStore`] alongside per-device `(device, acl_name)`
//! bindings so loading tens of thousands of devices sharing templated ACLs
//! stores only `O(unique templates)` canonical ACLs in memory.

use hier_config_ir::{
    AclAction, AclStore, CanonicalIpv4Acl, CanonicalIpv6Acl, CatalogMap, IpAccessList, IpPrefix,
    IpProtocol, Ipv4Prefix, Ipv6AccessList, ManagementConfig, NetworkObjectGroup,
    NeutralDeviceConfig, PolicyCatalog, PortRange, ServiceObjectEntry, ServiceObjectGroup,
    SharedStrSet, ZonePolicyRule,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::mem::size_of;
use std::sync::Arc;

/// Memory and deduplication statistics for interned snapshot ACLs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclMemoryStats {
    /// Number of unique canonical IPv4 ACLs stored in the snapshot's [`AclStore`].
    pub unique_ipv4_acls: usize,
    /// Number of unique canonical IPv6 ACLs stored in the snapshot's [`AclStore`].
    pub unique_ipv6_acls: usize,
    /// Total unique canonical ACLs (`unique_ipv4_acls + unique_ipv6_acls`).
    pub unique_acls: usize,
    /// Total number of `(device, acl_name)` bindings referencing interned ACLs.
    pub total_bindings: usize,
    /// Total deployed ACL lines across all bindings (before deduplication).
    pub total_deployed_lines: usize,
    /// Total unique ACL lines stored across deduplicated canonical ACLs.
    pub unique_lines: usize,
    /// Total in-memory bytes occupied by unique interned ACLs.
    pub interned_bytes: usize,
}

/// Snapshot-scoped ACL interner and `(device, acl_name)` binding table.
///
/// Equality is intentionally transparent because the cache is a derived
/// storage optimization over device ACLs.
#[derive(Debug, Clone, Default)]
pub struct SnapshotAclCache {
    store: AclStore,
    ipv4_bindings: BTreeMap<(String, String), Arc<CanonicalIpv4Acl>>,
    ipv6_bindings: BTreeMap<(String, String), Arc<CanonicalIpv6Acl>>,
}

impl PartialEq for SnapshotAclCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for SnapshotAclCache {}

impl SnapshotAclCache {
    /// Creates an empty [`SnapshotAclCache`].
    pub const fn new() -> Self {
        Self {
            store: AclStore::new(),
            ipv4_bindings: BTreeMap::new(),
            ipv6_bindings: BTreeMap::new(),
        }
    }

    /// Returns a shared reference to the underlying [`AclStore`].
    pub const fn store(&self) -> &AclStore {
        &self.store
    }

    /// Interns an IPv4 ACL for `device` and records its `(device, acl.name)` binding.
    pub fn intern_ipv4(
        &mut self,
        device: impl Into<String>,
        acl: &IpAccessList,
    ) -> Arc<CanonicalIpv4Acl> {
        let arc = self.store.intern_ipv4(acl);
        self.ipv4_bindings
            .insert((device.into(), acl.name.clone()), Arc::clone(&arc));
        arc
    }

    /// Interns an already-canonicalized IPv4 ACL for `device` without re-hashing.
    pub fn intern_canonical_ipv4(
        &mut self,
        device: impl Into<String>,
        acl: &Arc<CanonicalIpv4Acl>,
    ) -> Arc<CanonicalIpv4Acl> {
        let arc = self.store.intern_arc_ipv4(acl);
        self.ipv4_bindings
            .insert((device.into(), arc.name.to_string()), Arc::clone(&arc));
        arc
    }

    /// Interns an IPv6 ACL for `device` and records its `(device, acl.name)` binding.
    pub fn intern_ipv6(
        &mut self,
        device: impl Into<String>,
        acl: &Ipv6AccessList,
    ) -> Arc<CanonicalIpv6Acl> {
        let arc = self.store.intern_ipv6(acl);
        self.ipv6_bindings
            .insert((device.into(), acl.name.clone()), Arc::clone(&arc));
        arc
    }

    /// Interns an already-canonicalized IPv6 ACL for `device` without re-hashing.
    pub fn intern_canonical_ipv6(
        &mut self,
        device: impl Into<String>,
        acl: &Arc<CanonicalIpv6Acl>,
    ) -> Arc<CanonicalIpv6Acl> {
        let arc = self.store.intern_arc_ipv6(acl);
        self.ipv6_bindings
            .insert((device.into(), arc.name.to_string()), Arc::clone(&arc));
        arc
    }

    /// Interns all IPv4 and IPv6 ACLs across all supplied device configs.
    pub fn intern_devices(&mut self, devices: &BTreeMap<String, NeutralDeviceConfig>) {
        for (device_name, device) in devices {
            if let Some(sec) = device.neutral.security.as_deref() {
                for (acl_name, acl) in &sec.ipv4_acls {
                    let arc = self.store.intern_ipv4(acl);
                    self.ipv4_bindings
                        .insert((device_name.clone(), acl_name.clone()), arc);
                }
                for (acl_name, acl) in &sec.ipv6_acls {
                    let arc = self.store.intern_ipv6(acl);
                    self.ipv6_bindings
                        .insert((device_name.clone(), acl_name.clone()), arc);
                }
            }
        }
    }

    /// Looks up the interned IPv4 ACL bound to `(device, acl_name)`.
    pub fn get_ipv4(&self, device: &str, acl_name: &str) -> Option<&Arc<CanonicalIpv4Acl>> {
        self.ipv4_bindings
            .get(&(device.to_owned(), acl_name.to_owned()))
    }

    /// Looks up the interned IPv6 ACL bound to `(device, acl_name)`.
    pub fn get_ipv6(&self, device: &str, acl_name: &str) -> Option<&Arc<CanonicalIpv6Acl>> {
        self.ipv6_bindings
            .get(&(device.to_owned(), acl_name.to_owned()))
    }

    /// Computes [`AclMemoryStats`] for all interned ACLs and bindings.
    pub fn memory_stats(&self) -> AclMemoryStats {
        let v4_deployed: usize = self.ipv4_bindings.values().map(|a| a.len()).sum();
        let v6_deployed: usize = self.ipv6_bindings.values().map(|a| a.len()).sum();
        AclMemoryStats {
            unique_ipv4_acls: self.store.unique_ipv4_count(),
            unique_ipv6_acls: self.store.unique_ipv6_count(),
            unique_acls: self.store.unique_count(),
            total_bindings: self.ipv4_bindings.len() + self.ipv6_bindings.len(),
            total_deployed_lines: v4_deployed + v6_deployed,
            unique_lines: self.store.unique_line_count(),
            interned_bytes: self.store.total_interned_bytes(),
        }
    }
}

struct Fnv1a128 {
    h0: u64,
    h1: u64,
}

impl Fnv1a128 {
    const K0: u64 = 0x517c_c1b7_2722_0a95;
    const K1: u64 = 0x9e37_79b9_7f4a_7c15;

    const fn new() -> Self {
        Self {
            h0: 0xcbf2_9ce4_8422_2325,
            h1: 0x6c62_272e_07bb_0142,
        }
    }

    #[inline]
    const fn mix_u64(&mut self, v: u64) {
        self.h0 = (self.h0.rotate_left(5) ^ v).wrapping_mul(Self::K0);
        self.h1 = (self.h1.rotate_left(7) ^ v.swap_bytes()).wrapping_mul(Self::K1);
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for &chunk in chunks {
            self.mix_u64(u64::from_le_bytes(chunk));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            self.mix_u64(u64::from_le_bytes(tail) ^ (rem.len() as u64).rotate_left(56));
        }
    }

    #[inline]
    const fn write_u8(&mut self, v: u8) {
        self.mix_u64(v as u64);
    }

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    const fn write_u128(&mut self, v: u128) {
        self.mix_u64(v as u64);
        self.mix_u64((v >> 64) as u64);
    }

    #[inline]
    const fn write_usize(&mut self, v: usize) {
        self.mix_u64(v as u64);
    }

    #[inline]
    const fn write_bool(&mut self, v: bool) {
        self.mix_u64(v as u64);
    }

    fn write_str(&mut self, s: &str) {
        self.write_usize(s.len());
        self.write_bytes(s.as_bytes());
    }

    const fn write_opt_u8(&mut self, v: Option<u8>) {
        match v {
            Some(val) => {
                self.mix_u64(1);
                self.write_u8(val);
            }
            None => self.mix_u64(0),
        }
    }

    const fn write_ip_protocol(&mut self, proto: IpProtocol) {
        match proto.to_number() {
            Some(num) => {
                self.mix_u64(1);
                self.write_u8(num);
            }
            None => self.mix_u64(0),
        }
    }

    const fn write_ipv4_prefix(&mut self, prefix: Ipv4Prefix) {
        self.mix_u64(((prefix.addr().to_bits() as u64) << 8) | (prefix.prefix_len() as u64));
    }

    const fn write_ip_prefix(&mut self, prefix: IpPrefix) {
        match prefix {
            IpPrefix::V4(v4) => {
                self.mix_u64(4);
                self.write_ipv4_prefix(v4);
            }
            IpPrefix::V6(v6) => {
                self.mix_u64(6);
                self.write_u128(v6.addr().to_bits());
                self.write_u8(v6.prefix_len());
            }
        }
    }

    const fn write_port_range(&mut self, range: PortRange) {
        self.mix_u64(((range.start() as u64) << 16) | (range.end() as u64));
    }

    fn write_str_set(&mut self, set: &SharedStrSet) {
        self.write_usize(set.len());
        for s in set {
            self.write_str(s);
        }
    }

    const fn finish(self) -> u128 {
        ((self.h1 as u128) << 64) | (self.h0 as u128)
    }
}

fn hash_network_object_group(group: &NetworkObjectGroup) -> u128 {
    let mut h = Fnv1a128::new();
    h.write_str(&group.name);
    h.write_usize(group.prefixes.len());
    for &prefix in &group.prefixes {
        h.write_ipv4_prefix(prefix);
    }
    h.write_usize(group.nested_groups.len());
    for nested in &group.nested_groups {
        h.write_str(nested);
    }
    h.finish()
}

fn hash_service_object_group(group: &ServiceObjectGroup) -> u128 {
    let mut h = Fnv1a128::new();
    h.write_str(&group.name);
    h.write_usize(group.entries.len());
    for entry in &group.entries {
        h.write_ip_protocol(entry.protocol);
        h.write_usize(entry.src_ports.len());
        for &p in &entry.src_ports {
            h.write_port_range(p);
        }
        h.write_usize(entry.dst_ports.len());
        for &p in &entry.dst_ports {
            h.write_port_range(p);
        }
        h.write_opt_u8(entry.icmp_type);
        h.write_opt_u8(entry.icmp_code);
    }
    h.write_usize(group.nested_groups.len());
    for nested in &group.nested_groups {
        h.write_str(nested);
    }
    h.finish()
}

fn hash_zone_policy_rule(rule: &ZonePolicyRule) -> u128 {
    let mut h = Fnv1a128::new();
    h.write_str(&rule.name);
    h.write_str_set(&rule.src_zones);
    h.write_str_set(&rule.dst_zones);
    h.write_usize(rule.src_prefixes.len());
    for &p in &rule.src_prefixes {
        h.write_ip_prefix(p);
    }
    h.write_usize(rule.dst_prefixes.len());
    for &p in &rule.dst_prefixes {
        h.write_ip_prefix(p);
    }
    h.write_usize(rule.ip_protocols.len());
    for &proto in &rule.ip_protocols {
        h.write_ip_protocol(proto);
    }
    h.write_usize(rule.dst_ports.len());
    for &port in &rule.dst_ports {
        h.write_port_range(port);
    }
    h.write_str_set(&rule.applications);
    h.write_str_set(&rule.src_object_groups);
    h.write_str_set(&rule.dst_object_groups);
    h.write_u8(match rule.action {
        AclAction::Permit => 1,
        AclAction::Deny => 0,
    });
    h.write_bool(rule.enabled);
    h.write_bool(rule.stateful);
    h.write_bool(rule.log);
    h.finish()
}

fn hash_shared_str_set(set: &SharedStrSet) -> u128 {
    let mut h = Fnv1a128::new();
    h.write_str_set(set);
    h.finish()
}

fn hash128_serialize<T: Serialize>(value: &T) -> u128 {
    let mut h = Fnv1a128::new();
    if let Ok(bytes) = hier_config_ir::serialize_with_secrets(true, || serde_json::to_vec(value)) {
        h.write_bytes(&bytes);
    }
    h.finish()
}

fn string_vec_bytes(vec: &[String]) -> usize {
    vec.iter().map(|s| size_of::<String>() + s.len()).sum()
}

fn string_set_bytes(set: &SharedStrSet) -> usize {
    set.iter().map(|s| size_of::<Arc<str>>() + s.len()).sum()
}

fn network_object_group_bytes(group: &NetworkObjectGroup) -> usize {
    size_of::<NetworkObjectGroup>()
        + group.name.len()
        + group.prefixes.len() * size_of::<Ipv4Prefix>()
        + string_vec_bytes(&group.nested_groups)
}

const fn service_object_entry_bytes(entry: &ServiceObjectEntry) -> usize {
    size_of::<ServiceObjectEntry>()
        + entry.src_ports.len() * size_of::<PortRange>()
        + entry.dst_ports.len() * size_of::<PortRange>()
}

fn service_object_group_bytes(group: &ServiceObjectGroup) -> usize {
    size_of::<ServiceObjectGroup>()
        + group.name.len()
        + group
            .entries
            .iter()
            .map(service_object_entry_bytes)
            .sum::<usize>()
        + string_vec_bytes(&group.nested_groups)
}

fn zone_policy_rule_bytes(rule: &ZonePolicyRule) -> usize {
    size_of::<ZonePolicyRule>()
        + rule.name.len()
        + string_set_bytes(&rule.src_zones)
        + string_set_bytes(&rule.dst_zones)
        + rule.src_prefixes.len() * size_of::<IpPrefix>()
        + rule.dst_prefixes.len() * size_of::<IpPrefix>()
        + rule.ip_protocols.len() * size_of::<IpProtocol>()
        + rule.dst_ports.len() * size_of::<PortRange>()
        + string_set_bytes(&rule.applications)
        + string_set_bytes(&rule.src_object_groups)
        + string_set_bytes(&rule.dst_object_groups)
}

/// Memory and deduplication statistics for interned firewall/policy objects
/// and dormant structures across a [`crate::NetworkSnapshot`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetPolicyStats {
    /// Number of unique [`NetworkObjectGroup`] definitions stored.
    pub unique_object_groups: usize,
    /// Total number of `(device, group_name)` network object-group bindings.
    pub total_object_group_bindings: usize,
    /// Number of unique [`ServiceObjectGroup`] definitions stored.
    pub unique_service_groups: usize,
    /// Total number of `(device, group_name)` service object-group bindings.
    pub total_service_group_bindings: usize,
    /// Number of unique non-empty [`ZonePolicyRule`] sets stored.
    pub unique_zone_policy_sets: usize,
    /// Total number of dormant structures recorded across all devices in the snapshot.
    pub dormant_structures_count: usize,
    /// Total in-memory bytes occupied by unique interned object groups, service groups,
    /// and zone-policy rule sets.
    pub interned_policy_bytes: usize,
}

/// Minimum number of entries in a device catalog before cohort base+overlay
/// compression is attempted.
const COHORT_MIN_ENTRIES: usize = 64;
/// Maximum number of distinct cohort base maps retained per catalog type.
const MAX_COHORT_BASES: usize = 32;

/// Snapshot-scoped content-addressed interner for firewall/policy objects
/// ([`NetworkObjectGroup`], [`ServiceObjectGroup`], and [`ZonePolicyRule`] sets),
/// interned string slices ([`SharedStrSet`]), and cohort [`CatalogMap`] bases.
///
/// Identical templates across devices share a single [`Arc`] heap allocation.
/// Equality is intentionally transparent because the store is a derived storage
/// optimization over device configs.
#[derive(Debug, Clone, Default)]
pub struct FleetPolicyStore {
    strings: HashSet<Arc<str>>,
    str_sets: BTreeMap<u128, Vec<SharedStrSet>>,
    object_groups: BTreeMap<u128, Vec<Arc<NetworkObjectGroup>>>,
    service_groups: BTreeMap<u128, Vec<Arc<ServiceObjectGroup>>>,
    zone_policy_rules: BTreeMap<u128, Vec<Arc<ZonePolicyRule>>>,
    policy_catalogs: BTreeMap<u128, Vec<Arc<PolicyCatalog>>>,
    management_configs: BTreeMap<u128, Vec<Arc<ManagementConfig>>>,
    object_group_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<NetworkObjectGroup>>>>,
    service_group_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<ServiceObjectGroup>>>>,
    /// Per-device `(object_group_count, service_group_count, dormant_count)` counters.
    device_counts: BTreeMap<String, (usize, usize, usize)>,
    unique_object_groups: usize,
    unique_service_groups: usize,
    unique_zone_policy_sets: usize,
    interned_policy_bytes: usize,
}

impl PartialEq for FleetPolicyStore {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for FleetPolicyStore {}

fn compress_catalog_against_cohorts<V>(
    map: BTreeMap<Arc<str>, Arc<V>>,
    cohorts: &mut Vec<Arc<BTreeMap<Arc<str>, Arc<V>>>>,
) -> CatalogMap<V> {
    if map.len() < COHORT_MIN_ENTRIES {
        return CatalogMap::from_owned(map);
    }

    for base in cohorts.iter() {
        let shared = map
            .iter()
            .filter(|(k, v)| base.get(k.as_ref()).is_some_and(|bv| Arc::ptr_eq(bv, v)))
            .count();
        let union_len = map.len() + base.len() - shared;
        // Jaccard key+value overlap >= 70%
        if union_len > 0 && shared * 10 >= union_len * 7 {
            let mut overrides: BTreeMap<Arc<str>, Option<Arc<V>>> = BTreeMap::new();
            for (k, v) in &map {
                if base.get(k.as_ref()).is_none_or(|bv| !Arc::ptr_eq(bv, v)) {
                    overrides.insert(Arc::clone(k), Some(Arc::clone(v)));
                }
            }
            for bk in base.keys() {
                if !map.contains_key(bk.as_ref()) {
                    overrides.insert(Arc::clone(bk), None);
                }
            }
            return CatalogMap::from_overlay(Arc::clone(base), overrides);
        }
    }

    if cohorts.len() < MAX_COHORT_BASES {
        let base = Arc::new(map);
        cohorts.push(Arc::clone(&base));
        CatalogMap::from_overlay(base, BTreeMap::new())
    } else {
        CatalogMap::from_owned(map)
    }
}

impl FleetPolicyStore {
    /// Creates an empty [`FleetPolicyStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no devices or interned entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.device_counts.is_empty()
            && self.strings.is_empty()
            && self.str_sets.is_empty()
            && self.object_groups.is_empty()
            && self.service_groups.is_empty()
            && self.zone_policy_rules.is_empty()
    }

    /// Clears all interned entries and device counters.
    pub fn clear(&mut self) {
        self.strings.clear();
        self.str_sets.clear();
        self.object_groups.clear();
        self.service_groups.clear();
        self.zone_policy_rules.clear();
        self.object_group_cohorts.clear();
        self.service_group_cohorts.clear();
        self.device_counts.clear();
        self.unique_object_groups = 0;
        self.unique_service_groups = 0;
        self.unique_zone_policy_sets = 0;
        self.interned_policy_bytes = 0;
    }

    /// Interns a string slice and returns the canonical shared `Arc<str>`.
    pub fn intern_str(&mut self, s: &str) -> Arc<str> {
        if let Some(existing) = self.strings.get(s) {
            Arc::clone(existing)
        } else {
            let fresh: Arc<str> = Arc::from(s);
            self.strings.insert(Arc::clone(&fresh));
            fresh
        }
    }

    /// Interns a [`SharedStrSet`] so identical sorted string sets share a single
    /// `Arc<[Arc<str>]>` slice (and distinct sets still share element `Arc<str>`s).
    pub fn intern_str_set(&mut self, set: &SharedStrSet) -> SharedStrSet {
        if set.is_empty() {
            return SharedStrSet::new();
        }
        let hash = hash_shared_str_set(set);
        if let Some(bucket) = self.str_sets.get(&hash)
            && let Some(existing) = bucket.iter().find(|candidate| *candidate == set)
        {
            return existing.clone();
        }
        let interned_elems: Vec<Arc<str>> = set.iter().map(|s| self.intern_str(s)).collect();
        let fresh = SharedStrSet::from_sorted_arcs(Arc::from(interned_elems));
        self.str_sets.entry(hash).or_default().push(fresh.clone());
        fresh
    }

    /// Interns an `Arc<NetworkObjectGroup>` and returns the canonical shared [`Arc`].
    pub fn intern_object_group_arc(
        &mut self,
        group: &Arc<NetworkObjectGroup>,
    ) -> Arc<NetworkObjectGroup> {
        let hash = hash_network_object_group(group);
        let bucket = self.object_groups.entry(hash).or_default();
        if let Some(existing) = bucket.iter().find(|candidate| ***candidate == **group) {
            Arc::clone(existing)
        } else {
            let fresh = Arc::clone(group);
            self.unique_object_groups += 1;
            self.interned_policy_bytes += network_object_group_bytes(group);
            bucket.push(Arc::clone(&fresh));
            fresh
        }
    }

    /// Interns an `Arc<ServiceObjectGroup>` and returns the canonical shared [`Arc`].
    pub fn intern_service_group_arc(
        &mut self,
        group: &Arc<ServiceObjectGroup>,
    ) -> Arc<ServiceObjectGroup> {
        let hash = hash_service_object_group(group);
        let bucket = self.service_groups.entry(hash).or_default();
        if let Some(existing) = bucket.iter().find(|candidate| ***candidate == **group) {
            Arc::clone(existing)
        } else {
            let fresh = Arc::clone(group);
            self.unique_service_groups += 1;
            self.interned_policy_bytes += service_object_group_bytes(group);
            bucket.push(Arc::clone(&fresh));
            fresh
        }
    }

    /// Interns an individual `Arc<ZonePolicyRule>` and returns the canonical shared [`Arc`].
    ///
    /// Even when a rule is unique as a whole (e.g. distinct `name` or one
    /// device-local `src_zone`), its [`SharedStrSet`] fields are interned via
    /// [`Self::intern_str_set`] so shared zone, application, and object-group
    /// slices reuse one `Arc<[Arc<str>]>`.
    pub fn intern_zone_policy_rule_arc(
        &mut self,
        rule: &Arc<ZonePolicyRule>,
    ) -> Arc<ZonePolicyRule> {
        let hash = hash_zone_policy_rule(rule);
        if let Some(bucket) = self.zone_policy_rules.get(&hash)
            && let Some(existing) = bucket.iter().find(|candidate| ***candidate == **rule)
        {
            return Arc::clone(existing);
        }

        let src_zones = self.intern_str_set(&rule.src_zones);
        let dst_zones = self.intern_str_set(&rule.dst_zones);
        let applications = self.intern_str_set(&rule.applications);
        let src_object_groups = self.intern_str_set(&rule.src_object_groups);
        let dst_object_groups = self.intern_str_set(&rule.dst_object_groups);

        let fresh = if src_zones.ptr_eq(&rule.src_zones)
            && dst_zones.ptr_eq(&rule.dst_zones)
            && applications.ptr_eq(&rule.applications)
            && src_object_groups.ptr_eq(&rule.src_object_groups)
            && dst_object_groups.ptr_eq(&rule.dst_object_groups)
        {
            Arc::clone(rule)
        } else {
            let mut cloned = (**rule).clone();
            cloned.src_zones = src_zones;
            cloned.dst_zones = dst_zones;
            cloned.applications = applications;
            cloned.src_object_groups = src_object_groups;
            cloned.dst_object_groups = dst_object_groups;
            Arc::new(cloned)
        };

        self.unique_zone_policy_sets += 1;
        self.interned_policy_bytes += zone_policy_rule_bytes(&fresh);
        self.zone_policy_rules
            .entry(hash)
            .or_default()
            .push(Arc::clone(&fresh));
        fresh
    }

    /// Interns an [`Arc<PolicyCatalog>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_policy_catalog_arc(
        &mut self,
        catalog: &Arc<PolicyCatalog>,
    ) -> Arc<PolicyCatalog> {
        let hash = hash128_serialize(catalog.as_ref());
        if let Some(bucket) = self.policy_catalogs.get(&hash)
            && let Some(existing) = bucket
                .iter()
                .find(|entry| entry.as_ref() == catalog.as_ref())
        {
            return Arc::clone(existing);
        }
        let fresh = Arc::clone(catalog);
        self.policy_catalogs
            .entry(hash)
            .or_default()
            .push(Arc::clone(&fresh));
        fresh
    }

    /// Interns an [`Arc<ManagementConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_management_config_arc(
        &mut self,
        mgmt: &Arc<ManagementConfig>,
    ) -> Arc<ManagementConfig> {
        let hash = hash128_serialize(mgmt.as_ref());
        if let Some(bucket) = self.management_configs.get(&hash)
            && let Some(existing) = bucket.iter().find(|entry| entry.as_ref() == mgmt.as_ref())
        {
            return Arc::clone(existing);
        }
        let fresh = Arc::clone(mgmt);
        self.management_configs
            .entry(hash)
            .or_default()
            .push(Arc::clone(&fresh));
        fresh
    }

    /// Replaces all object groups, service groups, zone policy rules, `PolicyCatalog`,
    /// and `ManagementConfig` inside `device.neutral` with canonical shared [`Arc`] handles
    /// from this store, interning catalog keys and compressing large catalogs against cohort bases.
    pub fn intern_device_in_place(&mut self, device_name: &str, device: &mut NeutralDeviceConfig) {
        device.neutral.policy = self.intern_policy_catalog_arc(&device.neutral.policy);
        if let Some(mgmt) = &mut device.neutral.management {
            *mgmt = self.intern_management_config_arc(mgmt);
        }

        let (net_len, svc_len) = if let Some(sec) = device.neutral.security.as_deref_mut() {
            let raw_net = std::mem::take(&mut sec.network_object_groups).into_owned_map();
            let mut interned_net: BTreeMap<Arc<str>, Arc<NetworkObjectGroup>> = BTreeMap::new();
            for (key, group) in raw_net {
                let k = self.intern_str(&key);
                let v = self.intern_object_group_arc(&group);
                interned_net.insert(k, v);
            }
            sec.network_object_groups =
                compress_catalog_against_cohorts(interned_net, &mut self.object_group_cohorts);

            let raw_svc = std::mem::take(&mut sec.service_object_groups).into_owned_map();
            let mut interned_svc: BTreeMap<Arc<str>, Arc<ServiceObjectGroup>> = BTreeMap::new();
            for (key, group) in raw_svc {
                let k = self.intern_str(&key);
                let v = self.intern_service_group_arc(&group);
                interned_svc.insert(k, v);
            }
            sec.service_object_groups =
                compress_catalog_against_cohorts(interned_svc, &mut self.service_group_cohorts);

            for rule in &mut sec.zone_policies {
                *rule = self.intern_zone_policy_rule_arc(rule);
            }
            (
                sec.network_object_groups.len(),
                sec.service_object_groups.len(),
            )
        } else {
            (0, 0)
        };

        let dormant_len = device
            .neutral
            .dormant_structures
            .as_deref()
            .map_or(0, std::collections::BTreeSet::len);
        self.device_counts
            .insert(device_name.to_owned(), (net_len, svc_len, dormant_len));
    }

    /// Interns all devices in `devices` in-place so identical templates share one [`Arc`].
    pub fn intern_devices_in_place(&mut self, devices: &mut BTreeMap<String, NeutralDeviceConfig>) {
        for (device_name, device) in devices {
            self.intern_device_in_place(device_name, device);
        }
    }

    /// Computes [`FleetPolicyStats`] across all devices tracked in this store without
    /// duplicating per-device binding keys.
    pub fn memory_stats(&self) -> FleetPolicyStats {
        let mut total_object_groups = 0usize;
        let mut total_service_groups = 0usize;
        let mut total_dormant = 0usize;
        for &(object_group_count, service_group_count, dormant) in self.device_counts.values() {
            total_object_groups += object_group_count;
            total_service_groups += service_group_count;
            total_dormant += dormant;
        }
        FleetPolicyStats {
            unique_object_groups: self.unique_object_groups,
            total_object_group_bindings: total_object_groups,
            unique_service_groups: self.unique_service_groups,
            total_service_group_bindings: total_service_groups,
            unique_zone_policy_sets: self.unique_zone_policy_sets,
            dormant_structures_count: total_dormant,
            interned_policy_bytes: self.interned_policy_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{NeutralConfig, StructureId, StructureKind};
    use std::net::Ipv4Addr;

    #[test]
    fn fleet_policy_store_deduplicates_identical_templates_across_devices() {
        let mut net_group = NetworkObjectGroup::new("CORP_NETS");
        net_group
            .prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24).expect("valid prefix"));
        let mut svc_group = ServiceObjectGroup::new("WEB_PORTS");
        svc_group.entries.push(ServiceObjectEntry {
            protocol: IpProtocol::Tcp,
            src_ports: Vec::new(),
            dst_ports: vec![PortRange::single(443)],
            icmp_type: None,
            icmp_code: None,
        });
        let rule = ZonePolicyRule::new("ALLOW_WEB", AclAction::Permit);

        let mut devices = BTreeMap::new();
        for idx in 0..10 {
            let mut model = NeutralConfig::default();
            model
                .security_mut()
                .network_object_groups
                .insert("CORP_NETS".to_owned(), Arc::new(net_group.clone()));
            model
                .security_mut()
                .service_object_groups
                .insert("WEB_PORTS".to_owned(), Arc::new(svc_group.clone()));
            model
                .security_mut()
                .zone_policies
                .push(Arc::new(rule.clone()));
            model.dormant_structures_mut().insert(StructureId::new(
                StructureKind::NetworkObjectGroup,
                format!("ORPHAN_{idx}"),
            ));
            devices.insert(format!("fw-{idx}"), NeutralDeviceConfig::from_model(model));
        }

        let mut store = FleetPolicyStore::new();
        store.intern_devices_in_place(&mut devices);

        let stats = store.memory_stats();
        assert_eq!(stats.unique_object_groups, 1);
        assert_eq!(stats.total_object_group_bindings, 10);
        assert_eq!(stats.unique_service_groups, 1);
        assert_eq!(stats.total_service_group_bindings, 10);
        assert_eq!(stats.unique_zone_policy_sets, 1);
        assert_eq!(stats.dormant_structures_count, 10);
        assert!(stats.interned_policy_bytes > 0);

        let g0 = &devices["fw-0"]
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["CORP_NETS"];
        let g9 = &devices["fw-9"]
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups["CORP_NETS"];
        assert!(Arc::ptr_eq(g0, g9));

        let s0 = &devices["fw-0"]
            .neutral
            .security
            .as_deref()
            .unwrap()
            .service_object_groups["WEB_PORTS"];
        let s9 = &devices["fw-9"]
            .neutral
            .security
            .as_deref()
            .unwrap()
            .service_object_groups["WEB_PORTS"];
        assert!(Arc::ptr_eq(s0, s9));

        let z0 = &devices["fw-0"].neutral.zone_policies()[0];
        let z9 = &devices["fw-9"].neutral.zone_policies()[0];
        assert!(Arc::ptr_eq(z0, z9));
    }

    #[test]
    fn fleet_policy_store_deduplicates_1000_templated_firewalls_with_per_store_deltas() {
        let shared_groups: Vec<NetworkObjectGroup> = (0_u8..50)
            .map(|i| {
                let mut g = NetworkObjectGroup::new(format!("SHARED_GRP_{i}"));
                g.prefixes
                    .push(Ipv4Prefix::new(Ipv4Addr::new(10, 0, i, 0), 24).expect("valid prefix"));
                g
            })
            .collect();
        let shared_rules: Vec<ZonePolicyRule> = (0..20)
            .map(|i| ZonePolicyRule::new(format!("GLOBAL_RULE_{i}"), AclAction::Permit))
            .collect();

        let mut devices = BTreeMap::new();
        for idx in 0..1000 {
            let mut model = NeutralConfig::default();
            for g in &shared_groups {
                model
                    .security_mut()
                    .network_object_groups
                    .insert(g.name.clone(), Arc::new(g.clone()));
            }
            for r in &shared_rules {
                model.security_mut().zone_policies.push(Arc::new(r.clone()));
            }
            // Add one store-specific rule so every device's full rule list is distinct.
            model
                .security_mut()
                .zone_policies
                .push(Arc::new(ZonePolicyRule::new(
                    format!("LOCAL_RULE_{idx}"),
                    AclAction::Permit,
                )));
            devices.insert(format!("fw-{idx}"), NeutralDeviceConfig::from_model(model));
        }

        let mut store = FleetPolicyStore::new();
        store.intern_devices_in_place(&mut devices);

        let stats = store.memory_stats();
        assert_eq!(stats.unique_object_groups, 50);
        assert_eq!(stats.total_object_group_bindings, 50_000);
        // 20 shared global rules + 1000 distinct local rules (not 21,000!).
        assert_eq!(stats.unique_zone_policy_sets, 1020);
        assert!(Arc::ptr_eq(
            &devices["fw-0"].neutral.zone_policies()[0],
            &devices["fw-999"].neutral.zone_policies()[0]
        ));
        // 1000 devices + 1 reference held by FleetPolicyStore.
        assert_eq!(
            Arc::strong_count(&devices["fw-0"].neutral.zone_policies()[0]),
            1001
        );

        // Mutating one device via Arc::make_mut leaves the other 999 untouched.
        Arc::make_mut(
            &mut devices
                .get_mut("fw-0")
                .unwrap()
                .neutral
                .security_mut()
                .zone_policies[0],
        )
        .enabled = false;
        assert!(!devices["fw-0"].neutral.zone_policies()[0].enabled);
        assert!(devices["fw-999"].neutral.zone_policies()[0].enabled);
    }

    #[test]
    fn fleet_policy_store_distinguishes_distinct_policy_templates() {
        let mut g1 = NetworkObjectGroup::new("GRP");
        g1.prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24).expect("valid prefix"));
        let mut g2 = NetworkObjectGroup::new("GRP");
        g2.prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24).expect("valid prefix"));

        let mut store = FleetPolicyStore::new();
        let a = store.intern_object_group_arc(&Arc::new(g1.clone()));
        let b = store.intern_object_group_arc(&Arc::new(g2));
        let c = store.intern_object_group_arc(&Arc::new(g1));

        assert!(!Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(&a, &c));
        assert_eq!(store.memory_stats().unique_object_groups, 2);
    }

    fn build_cohort_test_devices(
        shared_groups: &[NetworkObjectGroup],
    ) -> BTreeMap<String, NeutralDeviceConfig> {
        let mut devices = BTreeMap::new();
        for idx in 0_u8..100 {
            let mut model = NeutralConfig::default();
            for g in shared_groups {
                model
                    .security_mut()
                    .network_object_groups
                    .insert(g.name.clone(), Arc::new(g.clone()));
            }
            for local_i in 0_u8..2 {
                let name = format!("LOCAL_FW_{idx:03}_GRP_{local_i}");
                let mut local = NetworkObjectGroup::new(name.clone());
                local.prefixes.push(
                    Ipv4Prefix::new(Ipv4Addr::new(172, 16, idx, local_i), 32)
                        .expect("valid prefix"),
                );
                model
                    .security_mut()
                    .network_object_groups
                    .insert(name, Arc::new(local));
            }
            devices.insert(
                format!("fw-{idx:03}"),
                NeutralDeviceConfig::from_model(model),
            );
        }
        devices
    }

    #[test]
    fn fleet_policy_store_shares_catalog_map_cohort_base_and_isolates_mutations() {
        let shared_groups: Vec<NetworkObjectGroup> = (0_u8..100)
            .map(|i| {
                let mut g = NetworkObjectGroup::new(format!("SHARED_GRP_{i:03}"));
                g.prefixes
                    .push(Ipv4Prefix::new(Ipv4Addr::new(10, 10, i, 0), 24).expect("valid prefix"));
                g
            })
            .collect();

        let mut devices = build_cohort_test_devices(&shared_groups);

        let mut store = FleetPolicyStore::new();
        store.intern_devices_in_place(&mut devices);

        let base_0 = devices["fw-000"]
            .neutral
            .security
            .as_deref()
            .unwrap()
            .network_object_groups
            .base_arc()
            .expect("fw-000 compressed to overlay");
        for idx in 1..100 {
            let key = format!("fw-{idx:03}");
            let catalog = &devices[&key]
                .neutral
                .security
                .as_deref()
                .unwrap()
                .network_object_groups;
            assert!(catalog.is_overlay(), "{key} should be an Overlay");
            assert_eq!(catalog.len(), 102);
            let base_i = catalog.base_arc().expect("overlay has base");
            assert!(
                Arc::ptr_eq(base_0, base_i),
                "{key} should share cohort base Arc with fw-000"
            );
            assert!(catalog.contains_key(&format!("LOCAL_FW_{idx:03}_GRP_0")));
            assert!(catalog.contains_key(&format!("LOCAL_FW_{idx:03}_GRP_1")));
            assert!(!catalog.contains_key("LOCAL_FW_000_GRP_0"));
        }

        // Mutating one firewall's catalog isolates from all other devices and preserves base sharing.
        let mut custom = NetworkObjectGroup::new("MUTATED_ONLY_FW_001");
        custom
            .prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32).expect("valid prefix"));
        let fw1_catalog = &mut devices
            .get_mut("fw-001")
            .expect("fw-001")
            .neutral
            .security_mut()
            .network_object_groups;
        fw1_catalog.insert("MUTATED_ONLY_FW_001", Arc::new(custom));
        fw1_catalog.remove("SHARED_GRP_000");

        assert!(
            devices["fw-001"]
                .neutral
                .security
                .as_deref()
                .unwrap()
                .network_object_groups
                .contains_key("MUTATED_ONLY_FW_001")
        );
        assert!(
            !devices["fw-001"]
                .neutral
                .security
                .as_deref()
                .unwrap()
                .network_object_groups
                .contains_key("SHARED_GRP_000")
        );
        assert!(
            !devices["fw-002"]
                .neutral
                .security
                .as_deref()
                .unwrap()
                .network_object_groups
                .contains_key("MUTATED_ONLY_FW_001")
        );
        assert!(
            devices["fw-002"]
                .neutral
                .security
                .as_deref()
                .unwrap()
                .network_object_groups
                .contains_key("SHARED_GRP_000")
        );
        assert!(Arc::ptr_eq(
            devices["fw-001"]
                .neutral
                .security
                .as_deref()
                .unwrap()
                .network_object_groups
                .base_arc()
                .expect("fw-001 remains overlay"),
            devices["fw-002"]
                .neutral
                .security
                .as_deref()
                .unwrap()
                .network_object_groups
                .base_arc()
                .expect("fw-002 remains overlay"),
        ));
    }

    #[test]
    fn fleet_policy_store_shares_shared_str_set_slices_across_distinct_rules() {
        let mut devices = BTreeMap::new();
        for idx in 0..10 {
            let mut model = NeutralConfig::default();
            let mut rule = ZonePolicyRule::new(format!("BRANCH_RULE_{idx}"), AclAction::Permit)
                .with_src_zone(format!("branch-{idx}-lan"))
                .with_dst_zone("corporate-wan")
                .with_application("HTTPS")
                .with_application("DNS")
                .with_src_object_group(format!("BRANCH_{idx}_SUBNET"));
            for g in 0..25 {
                rule = rule.with_dst_object_group(format!("GLOBAL_DST_GRP_{g:02}"));
            }
            model.security_mut().zone_policies.push(Arc::new(rule));
            devices.insert(format!("fw-{idx}"), NeutralDeviceConfig::from_model(model));
        }

        let mut store = FleetPolicyStore::new();
        store.intern_devices_in_place(&mut devices);

        let r0 = &devices["fw-0"].neutral.zone_policies()[0];
        let r9 = &devices["fw-9"].neutral.zone_policies()[0];
        // Whole rules are distinct because names and src_zones differ.
        assert!(!Arc::ptr_eq(r0, r9));
        // SharedStrSet slices for identical dst_object_groups, dst_zones, and applications share one Arc.
        assert!(r0.dst_object_groups.ptr_eq(&r9.dst_object_groups));
        assert!(r0.dst_zones.ptr_eq(&r9.dst_zones));
        assert!(r0.applications.ptr_eq(&r9.applications));
        // Distinct src_zones do not share the same slice pointer.
        assert!(!r0.src_zones.ptr_eq(&r9.src_zones));
    }

    #[test]
    fn fleet_policy_store_deduplicates_policy_catalog_and_management_across_1000_devices() {
        let mut devices = BTreeMap::new();
        for idx in 0..1000 {
            let mut model = NeutralConfig::new();
            model.set_hostname(format!("leaf-{idx:04}"));
            model.policy_mut().prefix_lists.insert(
                "LOOPBACKS".to_string(),
                hier_config_ir::PrefixList {
                    name: "LOOPBACKS".to_string(),
                    entries: vec![hier_config_ir::PrefixListEntry {
                        sequence: Some(10),
                        action: AclAction::Permit,
                        prefix: "10.0.0.0/16".parse().expect("prefix"),
                        min_prefix_len: Some(32),
                        max_prefix_len: Some(32),
                    }],
                },
            );
            model.management_mut().time_and_naming.ntp_servers.push(
                hier_config_ir::NtpServerEntry {
                    address: "192.0.2.123".to_string(),
                    vrf: None,
                    source_iface: None,
                    prefer: true,
                    key_id: None,
                },
            );
            devices.insert(
                format!("leaf-{idx:04}"),
                NeutralDeviceConfig::from_model(model),
            );
        }

        let mut store = FleetPolicyStore::new();
        store.intern_devices_in_place(&mut devices);

        let pol0 = &devices["leaf-0000"].neutral.policy;
        let pol999 = &devices["leaf-0999"].neutral.policy;
        assert!(Arc::ptr_eq(pol0, pol999));
        assert_eq!(Arc::strong_count(pol0), 1001);

        let mgmt0 = devices["leaf-0000"]
            .neutral
            .management
            .as_ref()
            .expect("mgmt");
        let mgmt999 = devices["leaf-0999"]
            .neutral
            .management
            .as_ref()
            .expect("mgmt");
        assert!(Arc::ptr_eq(mgmt0, mgmt999));
        assert_eq!(Arc::strong_count(mgmt0), 1001);
    }
}
