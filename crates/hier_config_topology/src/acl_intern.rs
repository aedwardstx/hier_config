//! Snapshot-level ACL deduplication and memory accounting.
//!
//! Wraps [`hier_config_ir::AclStore`] alongside per-device `(device, acl_name)`
//! bindings so loading tens of thousands of devices sharing templated ACLs
//! stores only `O(unique templates)` canonical ACLs in memory.

use hier_config_ir::{
    AclStore, CanonicalIpv4Acl, CanonicalIpv6Acl, IpAccessList, Ipv6AccessList, NeutralDeviceConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
