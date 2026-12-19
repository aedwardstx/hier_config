//! Snapshot-level ACL deduplication and memory accounting.
//!
//! Wraps [`hier_config_ir::AclStore`] alongside per-device `(device, acl_name)`
//! bindings so loading tens of thousands of devices sharing templated ACLs
//! stores only `O(unique templates)` canonical ACLs in memory.

use crate::snapshot::dormant_structure_count;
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

fn record_acl_binding<T>(
    bindings: &mut BTreeMap<(String, String), Arc<T>>,
    device: impl Into<String>,
    acl_name: String,
    arc: Arc<T>,
) -> Arc<T> {
    bindings.insert((device.into(), acl_name), Arc::clone(&arc));
    arc
}

macro_rules! acl_cache_v4_v6 {
    ($($(#[doc = $d1:literal])+ $intern:ident($acl_ty:ty, $store_fn:ident, $map:ident) -> $ret:ty;
       $(#[doc = $d2:literal])+ $intern_canon:ident($store_arc_fn:ident);
       $(#[doc = $d3:literal])+ $get:ident;)*) => {
        $(
            $(#[doc = $d1])+
            pub fn $intern(&mut self, device: impl Into<String>, acl: &$acl_ty) -> Arc<$ret> {
                let arc = self.store.$store_fn(acl);
                record_acl_binding(&mut self.$map, device, acl.name.clone(), arc)
            }
            $(#[doc = $d2])+
            pub fn $intern_canon(&mut self, device: impl Into<String>, acl: &Arc<$ret>) -> Arc<$ret> {
                let arc = self.store.$store_arc_fn(acl);
                let name = arc.name.to_string();
                record_acl_binding(&mut self.$map, device, name, arc)
            }
            $(#[doc = $d3])+
            pub fn $get(&self, device: &str, acl_name: &str) -> Option<&Arc<$ret>> {
                self.$map.get(&(device.to_owned(), acl_name.to_owned()))
            }
        )*
    };
}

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

    acl_cache_v4_v6! {
        /// Interns an IPv4 ACL for `device` and records its `(device, acl.name)` binding.
        intern_ipv4(IpAccessList, intern_ipv4, ipv4_bindings) -> CanonicalIpv4Acl;
        /// Interns an already-canonicalized IPv4 ACL for `device` without re-hashing.
        intern_canonical_ipv4(intern_arc_ipv4);
        /// Looks up the interned IPv4 ACL bound to `(device, acl_name)`.
        get_ipv4;
        /// Interns an IPv6 ACL for `device` and records its `(device, acl.name)` binding.
        intern_ipv6(Ipv6AccessList, intern_ipv6, ipv6_bindings) -> CanonicalIpv6Acl;
        /// Interns an already-canonicalized IPv6 ACL for `device` without re-hashing.
        intern_canonical_ipv6(intern_arc_ipv6);
        /// Looks up the interned IPv6 ACL bound to `(device, acl_name)`.
        get_ipv6;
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

    fn write_str(&mut self, s: &str) {
        self.mix_u64(s.len() as u64);
        self.write_bytes(s.as_bytes());
    }

    const fn write_opt_u8(&mut self, v: Option<u8>) {
        match v {
            Some(val) => {
                self.mix_u64(1);
                self.mix_u64(val as u64);
            }
            None => self.mix_u64(0),
        }
    }

    const fn write_ipv4_prefix(&mut self, prefix: Ipv4Prefix) {
        self.mix_u64(((prefix.addr().to_bits() as u64) << 8) | (prefix.prefix_len() as u64));
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn write_ip_prefix(&mut self, prefix: IpPrefix) {
        match prefix {
            IpPrefix::V4(v4) => {
                self.mix_u64(4);
                self.write_ipv4_prefix(v4);
            }
            IpPrefix::V6(v6) => {
                let bits = v6.addr().to_bits();
                self.mix_u64(6);
                self.mix_u64(bits as u64);
                self.mix_u64((bits >> 64) as u64);
                self.mix_u64(v6.prefix_len() as u64);
            }
        }
    }

    const fn write_port_range(&mut self, range: PortRange) {
        self.mix_u64(((range.start() as u64) << 16) | (range.end() as u64));
    }

    fn write_slice<T>(&mut self, slice: &[T], mut f: impl FnMut(&mut Self, &T)) {
        self.mix_u64(slice.len() as u64);
        for item in slice {
            f(self, item);
        }
    }

    fn write_str_set(&mut self, set: &SharedStrSet) {
        self.mix_u64(set.len() as u64);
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
    h.write_slice(&group.prefixes, |h, &p| h.write_ipv4_prefix(p));
    h.write_slice(&group.nested_groups, |h, s| h.write_str(s));
    h.finish()
}

fn hash_service_object_group(group: &ServiceObjectGroup) -> u128 {
    let mut h = Fnv1a128::new();
    h.write_str(&group.name);
    h.write_slice(&group.entries, |h, entry| {
        h.write_opt_u8(entry.protocol.to_number());
        h.write_slice(&entry.src_ports, |h, &p| h.write_port_range(p));
        h.write_slice(&entry.dst_ports, |h, &p| h.write_port_range(p));
        h.write_opt_u8(entry.icmp_type);
        h.write_opt_u8(entry.icmp_code);
    });
    h.write_slice(&group.nested_groups, |h, s| h.write_str(s));
    h.finish()
}

fn hash_zone_policy_rule(rule: &ZonePolicyRule) -> u128 {
    let mut h = Fnv1a128::new();
    h.write_str(&rule.name);
    h.write_str_set(&rule.src_zones);
    h.write_str_set(&rule.dst_zones);
    h.write_slice(&rule.src_prefixes, |h, &p| h.write_ip_prefix(p));
    h.write_slice(&rule.dst_prefixes, |h, &p| h.write_ip_prefix(p));
    h.write_slice(&rule.ip_protocols, |h, &p| h.write_opt_u8(p.to_number()));
    h.write_slice(&rule.dst_ports, |h, &p| h.write_port_range(p));
    h.write_str_set(&rule.applications);
    h.write_str_set(&rule.src_object_groups);
    h.write_str_set(&rule.dst_object_groups);
    h.mix_u64(u64::from(matches!(rule.action, AclAction::Permit)));
    h.mix_u64(u64::from(rule.enabled));
    h.mix_u64(u64::from(rule.stateful));
    h.mix_u64(u64::from(rule.log));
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

fn service_object_group_bytes(group: &ServiceObjectGroup) -> usize {
    size_of::<ServiceObjectGroup>()
        + group.name.len()
        + group
            .entries
            .iter()
            .map(|e| {
                size_of::<ServiceObjectEntry>()
                    + (e.src_ports.len() + e.dst_ports.len()) * size_of::<PortRange>()
            })
            .sum::<usize>()
        + string_vec_bytes(&group.nested_groups)
}

fn zone_policy_rule_bytes(rule: &ZonePolicyRule) -> usize {
    size_of::<ZonePolicyRule>()
        + rule.name.len()
        + [
            &rule.src_zones,
            &rule.dst_zones,
            &rule.applications,
            &rule.src_object_groups,
            &rule.dst_object_groups,
        ]
        .into_iter()
        .map(string_set_bytes)
        .sum::<usize>()
        + (rule.src_prefixes.len() + rule.dst_prefixes.len()) * size_of::<IpPrefix>()
        + rule.ip_protocols.len() * size_of::<IpProtocol>()
        + rule.dst_ports.len() * size_of::<PortRange>()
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

/// Content-addressed interner for firewall/policy objects, string sets, and cohort catalog bases.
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
        if union_len > 0 && shared * 10 >= union_len * 7 {
            let mut overrides: BTreeMap<Arc<str>, Option<Arc<V>>> = map
                .iter()
                .filter(|(k, v)| base.get(k.as_ref()).is_none_or(|bv| !Arc::ptr_eq(bv, v)))
                .map(|(k, v)| (Arc::clone(k), Some(Arc::clone(v))))
                .collect();
            for bk in base.keys().filter(|bk| !map.contains_key(bk.as_ref())) {
                overrides.insert(Arc::clone(bk), None);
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

fn intern_str_in(strings: &mut HashSet<Arc<str>>, s: &str) -> Arc<str> {
    if let Some(existing) = strings.get(s) {
        Arc::clone(existing)
    } else {
        let fresh: Arc<str> = Arc::from(s);
        strings.insert(Arc::clone(&fresh));
        fresh
    }
}

fn intern_arc_in_bucket<T: PartialEq>(
    buckets: &mut BTreeMap<u128, Vec<Arc<T>>>,
    hash: u128,
    value: &Arc<T>,
) -> (Arc<T>, bool) {
    let bucket = buckets.entry(hash).or_default();
    if let Some(existing) = bucket.iter().find(|candidate| ***candidate == **value) {
        (Arc::clone(existing), false)
    } else {
        let fresh = Arc::clone(value);
        bucket.push(Arc::clone(&fresh));
        (fresh, true)
    }
}

fn intern_counted_arc<T: PartialEq>(
    buckets: &mut BTreeMap<u128, Vec<Arc<T>>>,
    unique_count: &mut usize,
    total_bytes: &mut usize,
    value: &Arc<T>,
    hash_fn: fn(&T) -> u128,
    bytes_fn: fn(&T) -> usize,
) -> Arc<T> {
    let (arc, is_new) = intern_arc_in_bucket(buckets, hash_fn(value), value);
    if is_new {
        *unique_count += 1;
        *total_bytes += bytes_fn(value);
    }
    arc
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
        *self = Self::default();
    }

    /// Interns a string slice and returns the canonical shared `Arc<str>`.
    pub fn intern_str(&mut self, s: &str) -> Arc<str> {
        intern_str_in(&mut self.strings, s)
    }

    /// Interns a [`SharedStrSet`] so identical sorted string sets share a single `Arc<[Arc<str>]>`.
    pub fn intern_str_set(&mut self, set: &SharedStrSet) -> SharedStrSet {
        if set.is_empty() {
            return SharedStrSet::new();
        }
        let hash = hash_shared_str_set(set);
        if let Some(existing) = self
            .str_sets
            .get(&hash)
            .and_then(|b| b.iter().find(|c| *c == set))
        {
            return existing.clone();
        }
        let elems: Vec<Arc<str>> = set.iter().map(|s| self.intern_str(s)).collect();
        let fresh = SharedStrSet::from_sorted_arcs(Arc::from(elems));
        self.str_sets.entry(hash).or_default().push(fresh.clone());
        fresh
    }

    /// Interns an `Arc<NetworkObjectGroup>` and returns the canonical shared [`Arc`].
    pub fn intern_object_group_arc(
        &mut self,
        group: &Arc<NetworkObjectGroup>,
    ) -> Arc<NetworkObjectGroup> {
        intern_counted_arc(
            &mut self.object_groups,
            &mut self.unique_object_groups,
            &mut self.interned_policy_bytes,
            group,
            hash_network_object_group,
            network_object_group_bytes,
        )
    }

    /// Interns an `Arc<ServiceObjectGroup>` and returns the canonical shared [`Arc`].
    pub fn intern_service_group_arc(
        &mut self,
        group: &Arc<ServiceObjectGroup>,
    ) -> Arc<ServiceObjectGroup> {
        intern_counted_arc(
            &mut self.service_groups,
            &mut self.unique_service_groups,
            &mut self.interned_policy_bytes,
            group,
            hash_service_object_group,
            service_object_group_bytes,
        )
    }

    /// Interns an individual `Arc<ZonePolicyRule>` and its [`SharedStrSet`] fields.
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

        let interned = [
            self.intern_str_set(&rule.src_zones),
            self.intern_str_set(&rule.dst_zones),
            self.intern_str_set(&rule.applications),
            self.intern_str_set(&rule.src_object_groups),
            self.intern_str_set(&rule.dst_object_groups),
        ];
        let orig = [
            &rule.src_zones,
            &rule.dst_zones,
            &rule.applications,
            &rule.src_object_groups,
            &rule.dst_object_groups,
        ];
        let fresh = if interned.iter().zip(orig).all(|(a, b)| a.ptr_eq(b)) {
            Arc::clone(rule)
        } else {
            let [
                src_zones,
                dst_zones,
                applications,
                src_object_groups,
                dst_object_groups,
            ] = interned;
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
        intern_arc_in_bucket(&mut self.policy_catalogs, hash, catalog).0
    }

    /// Interns an [`Arc<ManagementConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_management_config_arc(
        &mut self,
        mgmt: &Arc<ManagementConfig>,
    ) -> Arc<ManagementConfig> {
        let hash = hash128_serialize(mgmt.as_ref());
        intern_arc_in_bucket(&mut self.management_configs, hash, mgmt).0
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
            macro_rules! compress {
                ($cat:expr, $cohorts:ident, $intern_fn:ident) => {{
                    let interned = std::mem::take($cat)
                        .into_owned_map()
                        .into_iter()
                        .map(|(k, v)| (self.intern_str(&k), self.$intern_fn(&v)))
                        .collect();
                    *$cat = compress_catalog_against_cohorts(interned, &mut self.$cohorts);
                }};
            }
            compress!(
                &mut sec.network_object_groups,
                object_group_cohorts,
                intern_object_group_arc
            );
            compress!(
                &mut sec.service_object_groups,
                service_group_cohorts,
                intern_service_group_arc
            );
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

        let dormant_len = dormant_structure_count(device);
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
        let (total_object_group_bindings, total_service_group_bindings, dormant_structures_count) =
            self.device_counts
                .values()
                .fold((0, 0, 0), |(o, s, d), &(no, ns, nd)| {
                    (o + no, s + ns, d + nd)
                });
        FleetPolicyStats {
            unique_object_groups: self.unique_object_groups,
            total_object_group_bindings,
            unique_service_groups: self.unique_service_groups,
            total_service_group_bindings,
            unique_zone_policy_sets: self.unique_zone_policy_sets,
            dormant_structures_count,
            interned_policy_bytes: self.interned_policy_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{NeutralConfig, StructureId, StructureKind};
    use std::net::Ipv4Addr;

    fn make_net_group(name: impl Into<String>, ip: [u8; 4], len: u8) -> NetworkObjectGroup {
        let mut g = NetworkObjectGroup::new(name);
        g.prefixes
            .push(Ipv4Prefix::new(Ipv4Addr::from(ip), len).expect("valid prefix"));
        g
    }

    fn sec<'a>(
        devices: &'a BTreeMap<String, NeutralDeviceConfig>,
        dev: &str,
    ) -> &'a hier_config_ir::SecurityConfig {
        devices[dev].neutral.security.as_deref().unwrap()
    }

    fn build_and_intern(
        count: usize,
        name_fn: impl Fn(usize) -> String,
        mut configure: impl FnMut(usize, &mut NeutralConfig),
    ) -> (BTreeMap<String, NeutralDeviceConfig>, FleetPolicyStore) {
        let mut devices: BTreeMap<String, NeutralDeviceConfig> = (0..count)
            .map(|idx| {
                let mut model = NeutralConfig::default();
                configure(idx, &mut model);
                (name_fn(idx), NeutralDeviceConfig::from_model(model))
            })
            .collect();
        let mut store = FleetPolicyStore::new();
        store.intern_devices_in_place(&mut devices);
        (devices, store)
    }

    #[test]
    fn fleet_policy_store_deduplicates_identical_templates_across_devices() {
        let net_group = make_net_group("CORP_NETS", [192, 0, 2, 0], 24);
        let mut svc_group = ServiceObjectGroup::new("WEB_PORTS");
        svc_group.entries.push(ServiceObjectEntry {
            protocol: IpProtocol::Tcp,
            src_ports: Vec::new(),
            dst_ports: vec![PortRange::single(443)],
            icmp_type: None,
            icmp_code: None,
        });
        let rule = ZonePolicyRule::new("ALLOW_WEB", AclAction::Permit);
        let (devices, store) = build_and_intern(
            10,
            |i| format!("fw-{i}"),
            |idx, model| {
                let s = model.security_mut();
                s.network_object_groups
                    .insert("CORP_NETS".to_owned(), Arc::new(net_group.clone()));
                s.service_object_groups
                    .insert("WEB_PORTS".to_owned(), Arc::new(svc_group.clone()));
                s.zone_policies.push(Arc::new(rule.clone()));
                model.dormant_structures_mut().insert(StructureId::new(
                    StructureKind::NetworkObjectGroup,
                    format!("ORPHAN_{idx}"),
                ));
            },
        );
        let stats = store.memory_stats();
        assert_eq!(stats.unique_object_groups, 1);
        assert_eq!(stats.total_object_group_bindings, 10);
        assert_eq!(stats.unique_service_groups, 1);
        assert_eq!(stats.total_service_group_bindings, 10);
        assert_eq!(stats.unique_zone_policy_sets, 1);
        assert_eq!(stats.dormant_structures_count, 10);
        assert!(stats.interned_policy_bytes > 0);
        assert!(Arc::ptr_eq(
            &sec(&devices, "fw-0").network_object_groups["CORP_NETS"],
            &sec(&devices, "fw-9").network_object_groups["CORP_NETS"],
        ));
        assert!(Arc::ptr_eq(
            &sec(&devices, "fw-0").service_object_groups["WEB_PORTS"],
            &sec(&devices, "fw-9").service_object_groups["WEB_PORTS"],
        ));
        assert!(Arc::ptr_eq(
            &devices["fw-0"].neutral.zone_policies()[0],
            &devices["fw-9"].neutral.zone_policies()[0],
        ));
    }

    #[test]
    fn fleet_policy_store_deduplicates_1000_templated_firewalls_with_per_store_deltas() {
        let shared_groups: Vec<NetworkObjectGroup> = (0_u8..50)
            .map(|i| make_net_group(format!("SHARED_GRP_{i}"), [10, 0, i, 0], 24))
            .collect();
        let shared_rules: Vec<ZonePolicyRule> = (0..20)
            .map(|i| ZonePolicyRule::new(format!("GLOBAL_RULE_{i}"), AclAction::Permit))
            .collect();

        let (mut devices, store) = build_and_intern(
            1000,
            |i| format!("fw-{i}"),
            |idx, model| {
                let sec = model.security_mut();
                for g in &shared_groups {
                    sec.network_object_groups
                        .insert(g.name.clone(), Arc::new(g.clone()));
                }
                for r in &shared_rules {
                    sec.zone_policies.push(Arc::new(r.clone()));
                }
                sec.zone_policies.push(Arc::new(ZonePolicyRule::new(
                    format!("LOCAL_RULE_{idx}"),
                    AclAction::Permit,
                )));
            },
        );

        let stats = store.memory_stats();
        assert_eq!(stats.unique_object_groups, 50);
        assert_eq!(stats.total_object_group_bindings, 50_000);
        assert_eq!(stats.unique_zone_policy_sets, 1020);
        assert!(Arc::ptr_eq(
            &devices["fw-0"].neutral.zone_policies()[0],
            &devices["fw-999"].neutral.zone_policies()[0]
        ));
        assert_eq!(
            Arc::strong_count(&devices["fw-0"].neutral.zone_policies()[0]),
            1001
        );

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
        let g1 = make_net_group("GRP", [198, 51, 100, 0], 24);
        let g2 = make_net_group("GRP", [203, 0, 113, 0], 24);

        let mut store = FleetPolicyStore::new();
        let a = store.intern_object_group_arc(&Arc::new(g1.clone()));
        let b = store.intern_object_group_arc(&Arc::new(g2));
        let c = store.intern_object_group_arc(&Arc::new(g1));

        assert!(!Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(&a, &c));
        assert_eq!(store.memory_stats().unique_object_groups, 2);
    }

    #[test]
    fn fleet_policy_store_shares_catalog_map_cohort_base_and_isolates_mutations() {
        let shared_groups: Vec<NetworkObjectGroup> = (0_u8..100)
            .map(|i| make_net_group(format!("SHARED_GRP_{i:03}"), [10, 10, i, 0], 24))
            .collect();

        let (mut devices, _) = build_and_intern(
            100,
            |i| format!("fw-{i:03}"),
            |idx, model| {
                let idx_u8 = u8::try_from(idx).expect("idx < 100");
                let net = &mut model.security_mut().network_object_groups;
                for g in &shared_groups {
                    net.insert(g.name.clone(), Arc::new(g.clone()));
                }
                for local_i in 0_u8..2 {
                    let name = format!("LOCAL_FW_{idx_u8:03}_GRP_{local_i}");
                    net.insert(
                        name.clone(),
                        Arc::new(make_net_group(name, [172, 16, idx_u8, local_i], 32)),
                    );
                }
            },
        );

        let base_0 = sec(&devices, "fw-000")
            .network_object_groups
            .base_arc()
            .expect("fw-000 compressed to overlay");
        for idx in 1..100 {
            let key = format!("fw-{idx:03}");
            let catalog = &sec(&devices, &key).network_object_groups;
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

        let custom = make_net_group("MUTATED_ONLY_FW_001", [203, 0, 113, 1], 32);
        let fw1_catalog = &mut devices
            .get_mut("fw-001")
            .expect("fw-001")
            .neutral
            .security_mut()
            .network_object_groups;
        fw1_catalog.insert("MUTATED_ONLY_FW_001", Arc::new(custom));
        fw1_catalog.remove("SHARED_GRP_000");

        let g1 = &sec(&devices, "fw-001").network_object_groups;
        let g2 = &sec(&devices, "fw-002").network_object_groups;
        assert!(g1.contains_key("MUTATED_ONLY_FW_001"));
        assert!(!g1.contains_key("SHARED_GRP_000"));
        assert!(!g2.contains_key("MUTATED_ONLY_FW_001"));
        assert!(g2.contains_key("SHARED_GRP_000"));
        assert!(Arc::ptr_eq(
            g1.base_arc().expect("fw-001 remains overlay"),
            g2.base_arc().expect("fw-002 remains overlay"),
        ));
    }

    #[test]
    fn fleet_policy_store_shares_shared_str_set_slices_across_distinct_rules() {
        let (devices, _) = build_and_intern(
            10,
            |i| format!("fw-{i}"),
            |idx, model| {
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
            },
        );

        let r0 = &devices["fw-0"].neutral.zone_policies()[0];
        let r9 = &devices["fw-9"].neutral.zone_policies()[0];
        assert!(!Arc::ptr_eq(r0, r9));
        assert!(r0.dst_object_groups.ptr_eq(&r9.dst_object_groups));
        assert!(r0.dst_zones.ptr_eq(&r9.dst_zones));
        assert!(r0.applications.ptr_eq(&r9.applications));
        assert!(!r0.src_zones.ptr_eq(&r9.src_zones));
    }

    #[test]
    fn fleet_policy_store_deduplicates_policy_catalog_and_management_across_1000_devices() {
        let (devices, _store) = build_and_intern(
            1000,
            |i| format!("leaf-{i:04}"),
            |idx, model| {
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
            },
        );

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
