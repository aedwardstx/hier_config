//! Snapshot-level ACL deduplication and memory accounting.
//!
//! Wraps [`hier_config_ir::AclStore`] alongside per-device `(device, acl_name)`
//! bindings so loading tens of thousands of devices sharing templated ACLs
//! stores only `O(unique templates)` canonical ACLs in memory.

use hier_config_ir::{
    AclAction, AclStore, CanonicalIpv4Acl, CanonicalIpv6Acl, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, Ipv6AccessList, NetworkObjectGroup, NeutralDeviceConfig, PortRange,
    ServiceObjectEntry, ServiceObjectGroup, ZonePolicyRule,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
            for (acl_name, acl) in &device.model.ipv4_acls {
                let arc = self.store.intern_ipv4(acl);
                self.ipv4_bindings
                    .insert((device_name.clone(), acl_name.clone()), arc);
            }
            for (acl_name, acl) in &device.model.ipv6_acls {
                let arc = self.store.intern_ipv6(acl);
                self.ipv6_bindings
                    .insert((device_name.clone(), acl_name.clone()), arc);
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

const FNV1A_128_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

struct Fnv1a128(u128);

impl Fnv1a128 {
    const fn new() -> Self {
        Self(FNV1A_128_OFFSET)
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 ^= u128::from(byte);
            self.0 = self.0.wrapping_mul(FNV1A_128_PRIME);
        }
    }

    fn write_u8(&mut self, v: u8) {
        self.write_bytes(&[v]);
    }

    fn write_u16(&mut self, v: u16) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_u32(&mut self, v: u32) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_u128(&mut self, v: u128) {
        self.write_bytes(&v.to_le_bytes());
    }

    fn write_usize(&mut self, v: usize) {
        self.write_bytes(&(v as u64).to_le_bytes());
    }

    fn write_bool(&mut self, v: bool) {
        self.write_u8(u8::from(v));
    }

    fn write_str(&mut self, s: &str) {
        self.write_usize(s.len());
        self.write_bytes(s.as_bytes());
    }

    fn write_opt_u8(&mut self, v: Option<u8>) {
        match v {
            Some(val) => {
                self.write_u8(1);
                self.write_u8(val);
            }
            None => self.write_u8(0),
        }
    }

    fn write_ip_protocol(&mut self, proto: IpProtocol) {
        match proto.to_number() {
            Some(num) => {
                self.write_u8(1);
                self.write_u8(num);
            }
            None => self.write_u8(0),
        }
    }

    fn write_ipv4_prefix(&mut self, prefix: Ipv4Prefix) {
        self.write_u32(prefix.addr().to_bits());
        self.write_u8(prefix.prefix_len());
    }

    fn write_ip_prefix(&mut self, prefix: IpPrefix) {
        match prefix {
            IpPrefix::V4(v4) => {
                self.write_u8(4);
                self.write_ipv4_prefix(v4);
            }
            IpPrefix::V6(v6) => {
                self.write_u8(6);
                self.write_u128(v6.addr().to_bits());
                self.write_u8(v6.prefix_len());
            }
        }
    }

    fn write_port_range(&mut self, range: PortRange) {
        self.write_u16(range.start());
        self.write_u16(range.end());
    }

    fn write_str_set(&mut self, set: &BTreeSet<String>) {
        self.write_usize(set.len());
        for s in set {
            self.write_str(s);
        }
    }

    const fn finish(self) -> u128 {
        self.0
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

fn string_vec_bytes(vec: &[String]) -> usize {
    vec.iter().map(|s| size_of::<String>() + s.len()).sum()
}

fn string_set_bytes(set: &BTreeSet<String>) -> usize {
    set.iter().map(|s| size_of::<String>() + s.len()).sum()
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

/// Snapshot-scoped content-addressed interner for firewall/policy objects
/// ([`NetworkObjectGroup`], [`ServiceObjectGroup`], and [`ZonePolicyRule`] sets).
///
/// Identical templates across devices share a single [`Arc`] heap allocation.
/// Equality is intentionally transparent because the store is a derived storage
/// optimization over device configs.
#[derive(Debug, Clone, Default)]
pub struct FleetPolicyStore {
    object_groups: BTreeMap<u128, Vec<Arc<NetworkObjectGroup>>>,
    service_groups: BTreeMap<u128, Vec<Arc<ServiceObjectGroup>>>,
    zone_policy_rules: BTreeMap<u128, Vec<Arc<ZonePolicyRule>>>,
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

impl FleetPolicyStore {
    /// Creates an empty [`FleetPolicyStore`].
    pub const fn new() -> Self {
        Self {
            object_groups: BTreeMap::new(),
            service_groups: BTreeMap::new(),
            zone_policy_rules: BTreeMap::new(),
            device_counts: BTreeMap::new(),
            unique_object_groups: 0,
            unique_service_groups: 0,
            unique_zone_policy_sets: 0,
            interned_policy_bytes: 0,
        }
    }

    /// Returns `true` if no devices or interned entries have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.device_counts.is_empty()
            && self.object_groups.is_empty()
            && self.service_groups.is_empty()
            && self.zone_policy_rules.is_empty()
    }

    /// Clears all interned entries and device counters.
    pub fn clear(&mut self) {
        self.object_groups.clear();
        self.service_groups.clear();
        self.zone_policy_rules.clear();
        self.device_counts.clear();
        self.unique_object_groups = 0;
        self.unique_service_groups = 0;
        self.unique_zone_policy_sets = 0;
        self.interned_policy_bytes = 0;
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
    pub fn intern_zone_policy_rule_arc(
        &mut self,
        rule: &Arc<ZonePolicyRule>,
    ) -> Arc<ZonePolicyRule> {
        let hash = hash_zone_policy_rule(rule);
        let bucket = self.zone_policy_rules.entry(hash).or_default();
        if let Some(existing) = bucket.iter().find(|candidate| ***candidate == **rule) {
            Arc::clone(existing)
        } else {
            let fresh = Arc::clone(rule);
            self.unique_zone_policy_sets += 1;
            self.interned_policy_bytes += zone_policy_rule_bytes(rule);
            bucket.push(Arc::clone(&fresh));
            fresh
        }
    }

    /// Replaces all object groups, service groups, and zone policy rules inside `device.model`
    /// with canonical shared [`Arc`] handles from this store, freeing duplicate allocations
    /// immediately.
    pub fn intern_device_in_place(&mut self, device_name: &str, device: &mut NeutralDeviceConfig) {
        for group in device.model.network_object_groups.values_mut() {
            *group = self.intern_object_group_arc(group);
        }
        for group in device.model.service_object_groups.values_mut() {
            *group = self.intern_service_group_arc(group);
        }
        for rule in &mut device.model.zone_policies {
            *rule = self.intern_zone_policy_rule_arc(rule);
        }
        self.device_counts.insert(
            device_name.to_owned(),
            (
                device.model.network_object_groups.len(),
                device.model.service_object_groups.len(),
                device.model.dormant_structures.len(),
            ),
        );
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
                .network_object_groups
                .insert("CORP_NETS".to_owned(), Arc::new(net_group.clone()));
            model
                .service_object_groups
                .insert("WEB_PORTS".to_owned(), Arc::new(svc_group.clone()));
            model.zone_policies.push(Arc::new(rule.clone()));
            model.dormant_structures.insert(StructureId::new(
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

        let g0 = &devices["fw-0"].model.network_object_groups["CORP_NETS"];
        let g9 = &devices["fw-9"].model.network_object_groups["CORP_NETS"];
        assert!(Arc::ptr_eq(g0, g9));

        let s0 = &devices["fw-0"].model.service_object_groups["WEB_PORTS"];
        let s9 = &devices["fw-9"].model.service_object_groups["WEB_PORTS"];
        assert!(Arc::ptr_eq(s0, s9));

        let z0 = &devices["fw-0"].model.zone_policies[0];
        let z9 = &devices["fw-9"].model.zone_policies[0];
        assert!(Arc::ptr_eq(z0, z9));
    }

    #[test]
    fn fleet_policy_store_deduplicates_1000_templated_firewalls_with_per_store_deltas() {
        let shared_groups: Vec<NetworkObjectGroup> = (0..50)
            .map(|i| {
                let mut g = NetworkObjectGroup::new(format!("SHARED_GRP_{i}"));
                g.prefixes.push(
                    Ipv4Prefix::new(Ipv4Addr::new(10, (i / 256) as u8, (i % 256) as u8, 0), 24)
                        .expect("valid prefix"),
                );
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
                    .network_object_groups
                    .insert(g.name.clone(), Arc::new(g.clone()));
            }
            for r in &shared_rules {
                model.zone_policies.push(Arc::new(r.clone()));
            }
            // Add one store-specific rule so every device's full rule list is distinct.
            model.zone_policies.push(Arc::new(ZonePolicyRule::new(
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
            &devices["fw-0"].model.zone_policies[0],
            &devices["fw-999"].model.zone_policies[0]
        ));
        // 1000 devices + 1 reference held by FleetPolicyStore.
        assert_eq!(
            Arc::strong_count(&devices["fw-0"].model.zone_policies[0]),
            1001
        );

        // Mutating one device via Arc::make_mut leaves the other 999 untouched.
        Arc::make_mut(&mut devices.get_mut("fw-0").unwrap().model.zone_policies[0]).enabled = false;
        assert!(!devices["fw-0"].model.zone_policies[0].enabled);
        assert!(devices["fw-999"].model.zone_policies[0].enabled);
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
}
