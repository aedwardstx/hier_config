//! Snapshot-level ACL deduplication and memory accounting.
//!
//! Wraps [`hier_config_ir::AclStore`] alongside per-device `(device, acl_name)`
//! bindings so loading tens of thousands of devices sharing templated ACLs
//! stores only `O(unique templates)` canonical ACLs in memory.

use crate::snapshot::dormant_structure_count;
use hier_config_ir::firewall::ApplicationGroup;
use hier_config_ir::{
    AclAction, AclEntry, AclStore, AsPathAccessList, AsPathAccessListEntry, BgpOrigin,
    CanonicalIpv4Acl, CanonicalIpv6Acl, CatalogMap, CommunityList, CommunityListEntry,
    FilterInterfaceMatch, InterfaceProtocols, InterfaceSecurityConfig, InterfaceServicesConfig,
    IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AccessList, Ipv6Prefix, ManagementConfig,
    MetricOp, NetworkObjectGroup, NeutralDeviceConfig, PolicyCatalog, PortRange, PrefixList,
    PrefixListEntry, RouteExistenceCondition, RouteMetricMatch, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, RouteSourceProtocol, RoutingConfig, SecurityConfig, ServiceConfig,
    ServiceObjectEntry, ServiceObjectGroup, SharedStr, SharedStrSet, SwitchingConfig,
    SwitchportConfig, SwitchportMode, TcpFlags, TermFlow, TtlMatch, VendorExtension,
    ZonePolicyRule,
};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::hash_map::Entry as HashMapEntry;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::net::IpAddr;
use std::sync::{Arc, Weak};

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

type BaseMemoMap<Raw, Canon> = BTreeMap<
    usize,
    (
        Weak<BTreeMap<Arc<str>, Arc<Raw>>>,
        Arc<BTreeMap<Arc<str>, Arc<Canon>>>,
    ),
>;

/// Snapshot-scoped ACL interner and zero-allocation `(device, acl_name)` binding table.
///
/// Equality is intentionally transparent because the cache is a derived
/// storage optimization over device ACLs.
#[derive(Debug, Clone, Default)]
pub struct SnapshotAclCache {
    store: AclStore,
    ipv4_bindings: BTreeMap<Arc<str>, CatalogMap<CanonicalIpv4Acl>>,
    ipv6_bindings: BTreeMap<Arc<str>, CatalogMap<CanonicalIpv6Acl>>,
    ipv4_ptr_memo: BTreeMap<usize, (Weak<IpAccessList>, Arc<CanonicalIpv4Acl>)>,
    ipv6_ptr_memo: BTreeMap<usize, (Weak<Ipv6AccessList>, Arc<CanonicalIpv6Acl>)>,
    ipv4_base_memo: BaseMemoMap<IpAccessList, CanonicalIpv4Acl>,
    ipv6_base_memo: BaseMemoMap<Ipv6AccessList, CanonicalIpv6Acl>,
}

impl PartialEq for SnapshotAclCache {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for SnapshotAclCache {}

fn record_acl_binding<T>(
    bindings: &mut BTreeMap<Arc<str>, CatalogMap<T>>,
    device: impl Into<String>,
    acl_name: String,
    arc: Arc<T>,
) -> Arc<T> {
    let device_str = device.into();
    if let Some(dev_map) = bindings.get_mut(device_str.as_str()) {
        dev_map.insert(acl_name, Arc::clone(&arc));
    } else {
        let mut dev_map = CatalogMap::new();
        dev_map.insert(acl_name, Arc::clone(&arc));
        bindings.insert(Arc::from(device_str), dev_map);
    }
    arc
}

fn memo_intern_acl<Raw, Canon>(
    store: &mut AclStore,
    ptr_memo: &mut BTreeMap<usize, (Weak<Raw>, Arc<Canon>)>,
    acl: &Arc<Raw>,
    intern_fn: fn(&mut AclStore, &Raw) -> Arc<Canon>,
) -> Arc<Canon> {
    let addr = Arc::as_ptr(acl) as usize;
    if let Some((weak, cached)) = ptr_memo.get(&addr)
        && weak.strong_count() > 0
        && std::ptr::eq(weak.as_ptr(), Arc::as_ptr(acl))
    {
        return Arc::clone(cached);
    }
    let canon = intern_fn(store, acl.as_ref());
    ptr_memo.insert(addr, (Arc::downgrade(acl), Arc::clone(&canon)));
    canon
}

fn intern_acl_catalog<Raw, Canon>(
    store: &mut AclStore,
    ptr_memo: &mut BTreeMap<usize, (Weak<Raw>, Arc<Canon>)>,
    base_memo: &mut BaseMemoMap<Raw, Canon>,
    src: &CatalogMap<Raw>,
    intern_fn: fn(&mut AclStore, &Raw) -> Arc<Canon>,
) -> CatalogMap<Canon> {
    if let (Some(base), Some(overrides)) = (src.base_arc(), src.overrides_map()) {
        let base_addr = Arc::as_ptr(base) as usize;
        let canon_base = if let Some((weak, cached)) = base_memo.get(&base_addr)
            && weak.strong_count() > 0
            && std::ptr::eq(weak.as_ptr(), Arc::as_ptr(base))
        {
            Arc::clone(cached)
        } else {
            let built: BTreeMap<Arc<str>, Arc<Canon>> = base
                .iter()
                .map(|(k, v)| {
                    (
                        Arc::clone(k),
                        memo_intern_acl(store, ptr_memo, v, intern_fn),
                    )
                })
                .collect();
            let arc_base = Arc::new(built);
            base_memo.insert(base_addr, (Arc::downgrade(base), Arc::clone(&arc_base)));
            arc_base
        };
        let canon_overrides: BTreeMap<Arc<str>, Option<Arc<Canon>>> = overrides
            .iter()
            .map(|(k, ov)| {
                (
                    Arc::clone(k),
                    ov.as_ref()
                        .map(|v| memo_intern_acl(store, ptr_memo, v, intern_fn)),
                )
            })
            .collect();
        CatalogMap::from_overlay(canon_base, canon_overrides)
    } else {
        let owned: BTreeMap<Arc<str>, Arc<Canon>> = src
            .iter()
            .map(|(k, v)| {
                (
                    Arc::clone(k),
                    memo_intern_acl(store, ptr_memo, v, intern_fn),
                )
            })
            .collect();
        CatalogMap::from_owned(owned)
    }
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
                self.$map.get(device)?.get(acl_name)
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
            ipv4_ptr_memo: BTreeMap::new(),
            ipv6_ptr_memo: BTreeMap::new(),
            ipv4_base_memo: BTreeMap::new(),
            ipv6_base_memo: BTreeMap::new(),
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
        /// Looks up the interned IPv4 ACL bound to `(device, acl_name)` with zero heap allocations.
        get_ipv4;
        /// Interns an IPv6 ACL for `device` and records its `(device, acl.name)` binding.
        intern_ipv6(Ipv6AccessList, intern_ipv6, ipv6_bindings) -> CanonicalIpv6Acl;
        /// Interns an already-canonicalized IPv6 ACL for `device` without re-hashing.
        intern_canonical_ipv6(intern_arc_ipv6);
        /// Looks up the interned IPv6 ACL bound to `(device, acl_name)` with zero heap allocations.
        get_ipv6;
    }

    /// Interns all IPv4 and IPv6 ACLs for a single device, preserving cohort
    /// overlay sharing when the device's ACL maps are cohort overlays.
    pub fn intern_device(&mut self, device_name: &str, device: &NeutralDeviceConfig) {
        let Some(sec) = device.neutral.security.as_deref() else {
            return;
        };
        if !sec.ipv4_acls.is_empty() {
            let catalog = intern_acl_catalog(
                &mut self.store,
                &mut self.ipv4_ptr_memo,
                &mut self.ipv4_base_memo,
                &sec.ipv4_acls,
                AclStore::intern_ipv4,
            );
            self.ipv4_bindings.insert(Arc::from(device_name), catalog);
        }
        if !sec.ipv6_acls.is_empty() {
            let catalog = intern_acl_catalog(
                &mut self.store,
                &mut self.ipv6_ptr_memo,
                &mut self.ipv6_base_memo,
                &sec.ipv6_acls,
                AclStore::intern_ipv6,
            );
            self.ipv6_bindings.insert(Arc::from(device_name), catalog);
        }
    }

    /// Interns all IPv4 and IPv6 ACLs across all supplied device configs.
    pub fn intern_devices(&mut self, devices: &BTreeMap<String, NeutralDeviceConfig>) {
        for (device_name, device) in devices {
            self.intern_device(device_name, device);
        }
    }

    /// Clears transient pointer and cohort-base memoization maps accumulated during
    /// bulk snapshot loading while preserving `store`, `ipv4_bindings`, `ipv6_bindings`,
    /// and [`Self::memory_stats`].
    pub fn compact_intern_tables(&mut self) {
        self.ipv4_ptr_memo.clear();
        self.ipv6_ptr_memo.clear();
        self.ipv4_base_memo.clear();
        self.ipv6_base_memo.clear();
    }

    /// Computes [`AclMemoryStats`] for all interned ACLs and bindings.
    pub fn memory_stats(&self) -> AclMemoryStats {
        let v4_bindings: usize = self.ipv4_bindings.values().map(CatalogMap::len).sum();
        let v6_bindings: usize = self.ipv6_bindings.values().map(CatalogMap::len).sum();
        let v4_deployed: usize = self
            .ipv4_bindings
            .values()
            .flat_map(CatalogMap::values)
            .map(|a| a.len())
            .sum();
        let v6_deployed: usize = self
            .ipv6_bindings
            .values()
            .flat_map(CatalogMap::values)
            .map(|a| a.len())
            .sum();
        AclMemoryStats {
            unique_ipv4_acls: self.store.unique_ipv4_count(),
            unique_ipv6_acls: self.store.unique_ipv6_count(),
            unique_acls: self.store.unique_count(),
            total_bindings: v4_bindings + v6_bindings,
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

    const fn write_bool(&mut self, v: bool) {
        self.mix_u64(if v { 1 } else { 0 });
    }

    fn write_opt_str(&mut self, v: Option<&str>) {
        match v {
            Some(s) => {
                self.mix_u64(1);
                self.write_str(s);
            }
            None => self.mix_u64(0),
        }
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

    const fn write_opt_u32(&mut self, v: Option<u32>) {
        match v {
            Some(val) => {
                self.mix_u64(1);
                self.mix_u64(val as u64);
            }
            None => self.mix_u64(0),
        }
    }

    const fn write_opt_i64(&mut self, v: Option<i64>) {
        match v {
            Some(val) => {
                self.mix_u64(1);
                self.mix_u64(val.cast_unsigned());
            }
            None => self.mix_u64(0),
        }
    }

    const fn write_ipv4_prefix(&mut self, prefix: Ipv4Prefix) {
        self.mix_u64(((prefix.addr().to_bits() as u64) << 8) | (prefix.prefix_len() as u64));
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn write_ipv6_prefix(&mut self, prefix: Ipv6Prefix) {
        let bits = prefix.addr().to_bits();
        self.mix_u64(bits as u64);
        self.mix_u64((bits >> 64) as u64);
        self.mix_u64(prefix.prefix_len() as u64);
    }

    const fn write_ip_prefix(&mut self, prefix: IpPrefix) {
        match prefix {
            IpPrefix::V4(v4) => {
                self.mix_u64(4);
                self.write_ipv4_prefix(v4);
            }
            IpPrefix::V6(v6) => {
                self.mix_u64(6);
                self.write_ipv6_prefix(v6);
            }
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn write_ip_addr(&mut self, addr: IpAddr) {
        match addr {
            IpAddr::V4(v4) => {
                self.mix_u64(4);
                self.mix_u64(v4.to_bits() as u64);
            }
            IpAddr::V6(v6) => {
                let bits = v6.to_bits();
                self.mix_u64(6);
                self.mix_u64(bits as u64);
                self.mix_u64((bits >> 64) as u64);
            }
        }
    }

    const fn write_port_range(&mut self, range: PortRange) {
        self.mix_u64(((range.start() as u64) << 16) | (range.end() as u64));
    }

    const fn write_acl_action(&mut self, action: AclAction) {
        self.mix_u64(match action {
            AclAction::Permit => 1,
            AclAction::Deny => 2,
        });
    }

    const fn write_route_policy_action(&mut self, action: RoutePolicyAction) {
        self.mix_u64(match action {
            RoutePolicyAction::Permit => 1,
            RoutePolicyAction::Deny => 2,
        });
    }

    const fn write_metric_op(&mut self, op: MetricOp) {
        match op {
            MetricOp::Set(v) => {
                self.mix_u64(1);
                self.mix_u64(v as u64);
            }
            MetricOp::Add(v) => {
                self.mix_u64(2);
                self.mix_u64(v as u64);
            }
            MetricOp::Subtract(v) => {
                self.mix_u64(3);
                self.mix_u64(v as u64);
            }
        }
    }

    fn write_opt<T>(&mut self, opt: Option<&T>, f: impl FnOnce(&mut Self, &T)) {
        match opt {
            Some(v) => {
                self.mix_u64(1);
                f(self, v);
            }
            None => self.mix_u64(0),
        }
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

    fn write_str_btree_set(&mut self, set: &BTreeSet<String>) {
        self.mix_u64(set.len() as u64);
        for s in set {
            self.write_str(s);
        }
    }

    fn write_u8_btree_set(&mut self, set: &BTreeSet<u8>) {
        self.mix_u64(set.len() as u64);
        for &v in set {
            self.mix_u64(u64::from(v));
        }
    }

    const fn finish(self) -> u128 {
        ((self.h1 as u128) << 64) | (self.h0 as u128)
    }
}

fn hash_network_object_group(group: &NetworkObjectGroup) -> u128 {
    let mut h = Fnv1a128::new();
    h.mix_u64(0x4e4f_4701); // domain tag: NetworkObjectGroup
    h.write_str(&group.name);
    h.mix_u64(group.prefix_count() as u64);
    for p in group.prefixes() {
        h.write_ipv4_prefix(p);
    }
    h.write_slice(group.ipv6_prefixes(), |h, &p| h.write_ipv6_prefix(p));
    h.write_slice(group.fqdns(), |h, s| h.write_str(s));
    h.write_slice(group.nested_groups(), |h, s| h.write_str(s));
    h.finish()
}

fn hash_service_object_group(group: &ServiceObjectGroup) -> u128 {
    let ServiceObjectGroup {
        name,
        entries,
        nested_groups,
    } = group;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x534f_4702); // domain tag: ServiceObjectGroup
    h.write_str(name);
    h.write_slice(entries, |h, entry| {
        let ServiceObjectEntry {
            protocol,
            src_ports,
            dst_ports,
            icmp_type,
            icmp_code,
        } = entry;
        h.write_opt_u8(protocol.to_number());
        h.write_slice(src_ports, |h, &p| h.write_port_range(p));
        h.write_slice(dst_ports, |h, &p| h.write_port_range(p));
        h.write_opt_u8(*icmp_type);
        h.write_opt_u8(*icmp_code);
    });
    h.write_slice(nested_groups, |h, s| h.write_str(s));
    h.finish()
}

fn hash_zone_policy_rule(rule: &ZonePolicyRule) -> u128 {
    let ZonePolicyRule {
        name,
        src_zones,
        dst_zones,
        applications,
        src_object_groups,
        dst_object_groups,
        extras,
        negate_src_addresses,
        negate_dst_addresses,
        negate_services,
        action,
        enabled,
        stateful,
        log,
        match_all_selectors,
    } = rule;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x5a50_5203); // domain tag: ZonePolicyRule
    h.write_str(name);
    h.write_str_set(src_zones);
    h.write_str_set(dst_zones);
    if let Some(ex) = extras.as_deref() {
        h.write_slice(&ex.src_prefixes, |h, &p| h.write_ip_prefix(p));
        h.write_slice(&ex.dst_prefixes, |h, &p| h.write_ip_prefix(p));
        h.write_slice(&ex.ip_protocols, |h, &p| h.write_opt_u8(p.to_number()));
        h.write_slice(&ex.dst_ports, |h, &p| h.write_port_range(p));
    } else {
        h.mix_u64(0);
        h.mix_u64(0);
        h.mix_u64(0);
        h.mix_u64(0);
    }
    h.write_str_set(applications);
    h.write_str_set(src_object_groups);
    h.write_str_set(dst_object_groups);
    if let Some(ex) = extras.as_deref() {
        h.write_str_set(&ex.internet_services);
        h.write_opt_str(ex.webfilter_profile.as_deref());
    } else {
        h.mix_u64(0);
        h.mix_u64(0);
    }
    h.write_bool(*negate_src_addresses);
    h.write_bool(*negate_dst_addresses);
    h.write_bool(*negate_services);
    h.write_acl_action(*action);
    h.write_bool(*enabled);
    h.write_bool(*stateful);
    h.write_bool(*log);
    if let Some(ex) = extras.as_deref() {
        h.write_slice(&ex.match_ipv4_acls, |h, s| h.write_str(s));
        h.write_slice(&ex.match_ipv6_acls, |h, s| h.write_str(s));
    } else {
        h.mix_u64(0);
        h.mix_u64(0);
    }
    h.write_bool(*match_all_selectors);
    h.finish()
}

fn hash_application_group(group: &ApplicationGroup) -> u128 {
    let ApplicationGroup { name, members } = group;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x4150_4704); // domain tag: ApplicationGroup
    h.write_str(name);
    h.write_slice(members, |h, s| h.write_str(s));
    h.finish()
}

fn hash_prefix_list(pl: &PrefixList) -> u128 {
    let PrefixList { name, entries } = pl;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x5046_4c05); // domain tag: PrefixList
    h.write_str(name);
    h.write_slice(entries, |h, entry| {
        let PrefixListEntry {
            sequence,
            action,
            prefix,
            min_prefix_len,
            max_prefix_len,
        } = *entry;
        h.write_opt_u32(sequence);
        h.write_acl_action(action);
        h.write_ip_prefix(prefix);
        h.write_opt_u8(min_prefix_len);
        h.write_opt_u8(max_prefix_len);
    });
    h.finish()
}

fn hash_community_list(cl: &CommunityList) -> u128 {
    let CommunityList {
        name,
        expanded,
        entries,
    } = cl;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x434d_4c06); // domain tag: CommunityList
    h.write_str(name);
    h.write_bool(*expanded);
    h.write_slice(entries, |h, entry| {
        let CommunityListEntry {
            action,
            communities,
        } = entry;
        h.write_acl_action(*action);
        h.write_slice(communities, |h, s| h.write_str(s));
    });
    h.finish()
}

fn hash_as_path_access_list(apl: &AsPathAccessList) -> u128 {
    let AsPathAccessList { name, entries } = apl;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x4153_5007); // domain tag: AsPathAccessList
    h.write_str(name);
    h.write_slice(entries, |h, entry| {
        let AsPathAccessListEntry { action, regex } = entry;
        h.write_acl_action(*action);
        h.write_str(regex);
    });
    h.finish()
}

fn hash_route_existence_condition(cond: &RouteExistenceCondition) -> u128 {
    let RouteExistenceCondition { name, prefix, vrf } = cond;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x5245_4308); // domain tag: RouteExistenceCondition
    h.write_str(name);
    h.write_ip_prefix(*prefix);
    h.write_str(vrf);
    h.finish()
}

#[allow(clippy::too_many_lines)]
fn hash_route_policy_statement(h: &mut Fnv1a128, stmt: &RoutePolicyStatement) {
    let RoutePolicyStatement {
        name,
        sequence,
        action,
        match_prefix_lists,
        match_acls,
        match_communities,
        match_as_path_lists,
        match_as_path_regex,
        set_local_preference,
        set_metric,
        set_next_hop,
        set_as_path_prepend,
        set_communities,
        add_communities,
        delete_communities,
        set_origin,
        set_tag,
        continue_seq,
        call_policy,
        match_as_path_length_ge,
        match_as_path_length_le,
        match_not_prefix_lists,
        match_not_communities,
        match_not_as_path_regex,
        set_as_path_replace_all,
        match_interfaces,
        match_color,
        match_color2,
        set_color,
        set_color2,
        match_policies,
        set_default_action,
        fallthrough,
        set_metric_op,
        match_conditions,
        match_instances,
        set_next_hop_self,
        set_metric_multiplier,
        set_metric_offset,
        match_protocols,
        set_weight,
        clear_communities,
        match_metric,
        match_source_protocols,
        set_local_preference_op,
        on_match,
    } = stmt;
    h.write_opt_str(name.as_deref());
    h.write_opt_u32(*sequence);
    h.write_route_policy_action(*action);
    h.write_slice(match_prefix_lists, |h, s| h.write_str(s));
    h.write_slice(match_acls, |h, s| h.write_str(s));
    h.write_slice(match_communities, |h, s| h.write_str(s));
    h.write_slice(match_as_path_lists, |h, s| h.write_str(s));
    h.write_opt_str(match_as_path_regex.as_deref());
    h.write_opt_u32(*set_local_preference);
    h.write_opt_u32(*set_metric);
    h.write_opt(set_next_hop.as_ref(), |h, &ip| h.write_ip_addr(ip));
    h.write_slice(set_as_path_prepend, |h, &asn| h.mix_u64(u64::from(asn)));
    h.write_slice(set_communities, |h, s| h.write_str(s));
    h.write_slice(add_communities, |h, s| h.write_str(s));
    h.write_slice(delete_communities, |h, s| h.write_str(s));
    h.write_opt(set_origin.as_ref(), |h, origin| {
        h.mix_u64(match origin {
            BgpOrigin::Igp => 1,
            BgpOrigin::Egp => 2,
            BgpOrigin::Incomplete => 3,
        });
    });
    h.write_opt_u32(*set_tag);
    h.write_opt_u32(*continue_seq);
    h.write_opt_str(call_policy.as_deref());
    h.write_opt_u32(*match_as_path_length_ge);
    h.write_opt_u32(*match_as_path_length_le);
    h.write_slice(match_not_prefix_lists, |h, s| h.write_str(s));
    h.write_slice(match_not_communities, |h, s| h.write_str(s));
    h.write_opt_str(match_not_as_path_regex.as_deref());
    h.write_opt_u32(*set_as_path_replace_all);
    h.write_slice(match_interfaces, |h, s| h.write_str(s));
    h.write_opt_u32(*match_color);
    h.write_opt_u32(*match_color2);
    h.write_opt_u32(*set_color);
    h.write_opt_u32(*set_color2);
    h.write_slice(match_policies, |h, s| h.write_str(s));
    h.write_opt(set_default_action.as_ref(), |h, &act| {
        h.write_route_policy_action(act);
    });
    h.write_bool(*fallthrough);
    h.write_opt(set_metric_op.as_ref(), |h, &op| h.write_metric_op(op));
    h.write_slice(match_conditions, |h, s| h.write_str(s));
    h.write_slice(match_instances, |h, s| h.write_str(s));
    h.write_bool(*set_next_hop_self);
    h.write_opt_u32(*set_metric_multiplier);
    h.write_opt_i64(*set_metric_offset);
    h.write_slice(match_protocols, |h, s| h.write_str(s));
    h.write_opt_u32(*set_weight);
    h.write_bool(*clear_communities);
    h.write_opt(match_metric.as_ref(), |h, m| {
        let RouteMetricMatch {
            target,
            deviation,
            external_only,
        } = *m;
        h.mix_u64(u64::from(target));
        h.mix_u64(u64::from(deviation));
        h.write_bool(external_only);
    });
    h.write_slice(match_source_protocols, |h, &sp| {
        h.mix_u64(match sp {
            RouteSourceProtocol::Connected => 1,
            RouteSourceProtocol::Static => 2,
            RouteSourceProtocol::Bgp => 3,
            RouteSourceProtocol::Ospf => 4,
            RouteSourceProtocol::Rip => 5,
            RouteSourceProtocol::EigrpInternal => 6,
            RouteSourceProtocol::EigrpExternal => 7,
            RouteSourceProtocol::Isis => 8,
        });
    });
    h.write_opt(set_local_preference_op.as_ref(), |h, &op| {
        h.write_metric_op(op);
    });
    match *on_match {
        TermFlow::Terminate => h.mix_u64(1),
        TermFlow::NextTerm {
            target_seq,
            match_original,
        } => {
            h.mix_u64(2);
            h.write_opt_u32(target_seq);
            h.write_bool(match_original);
        }
        TermFlow::NextPolicy { match_original } => {
            h.mix_u64(3);
            h.write_bool(match_original);
        }
    }
}

fn hash_route_policy(rp: &RoutePolicy) -> u128 {
    let RoutePolicy { name, statements } = rp;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x5250_4c09); // domain tag: RoutePolicy
    h.write_str(name);
    h.write_slice(statements, hash_route_policy_statement);
    h.finish()
}

fn hash_acl_entry<P: Copy>(
    h: &mut Fnv1a128,
    entry: &AclEntry<P>,
    write_prefix: fn(&mut Fnv1a128, P),
) {
    let AclEntry {
        name,
        sequence,
        action,
        protocol,
        src_prefix,
        dst_prefix,
        src_ports,
        dst_ports,
        tcp_flags,
        icmp_type,
        icmp_code,
        log,
        src_object_group,
        dst_object_group,
        service_object_group,
        dscps,
        ttl,
        tracked,
        interface_match,
    } = entry;
    h.write_opt_str(name.as_deref());
    h.write_opt_u32(*sequence);
    h.write_acl_action(*action);
    h.write_opt_u8(protocol.to_number());
    h.write_opt(src_prefix.as_ref(), |h, &p| write_prefix(h, p));
    h.write_opt(dst_prefix.as_ref(), |h, &p| write_prefix(h, p));
    h.write_slice(src_ports, |h, &p| h.write_port_range(p));
    h.write_slice(dst_ports, |h, &p| h.write_port_range(p));
    h.write_opt(tcp_flags.as_ref(), |h, f| {
        let TcpFlags { mask, value } = *f;
        h.mix_u64((u64::from(mask) << 8) | u64::from(value));
    });
    h.write_opt_u8(*icmp_type);
    h.write_opt_u8(*icmp_code);
    h.write_bool(*log);
    h.write_opt_str(src_object_group.as_deref());
    h.write_opt_str(dst_object_group.as_deref());
    h.write_opt_str(service_object_group.as_deref());
    h.write_slice(dscps, |h, &d| h.mix_u64(u64::from(d)));
    h.write_opt(ttl.as_ref(), |h, t| {
        let TtlMatch {
            start,
            end,
            negated,
        } = *t;
        h.mix_u64((u64::from(start) << 16) | (u64::from(end) << 8) | u64::from(negated));
    });
    h.write_bool(*tracked);
    h.write_opt(interface_match.as_ref(), |h, im| {
        let FilterInterfaceMatch {
            interfaces,
            interface_groups,
            interface_group_except,
            named_interface_groups,
            named_interface_group_except,
        } = im;
        h.write_str_btree_set(interfaces);
        h.write_u8_btree_set(interface_groups);
        h.write_u8_btree_set(interface_group_except);
        h.write_str_btree_set(named_interface_groups);
        h.write_str_btree_set(named_interface_group_except);
    });
}

fn hash_ip_access_list(acl: &IpAccessList) -> u128 {
    let IpAccessList { name, lines } = acl;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x4143_4c04); // domain tag: IpAccessList
    h.write_str(name);
    h.write_slice(lines, |h, line| {
        hash_acl_entry(h, line, Fnv1a128::write_ipv4_prefix);
    });
    h.finish()
}

fn hash_ipv6_access_list(acl: &Ipv6AccessList) -> u128 {
    let Ipv6AccessList { name, lines } = acl;
    let mut h = Fnv1a128::new();
    h.mix_u64(0x4143_4c06); // domain tag: Ipv6AccessList
    h.write_str(name);
    h.write_slice(lines, |h, line| {
        hash_acl_entry(h, line, Fnv1a128::write_ipv6_prefix);
    });
    h.finish()
}

fn hash_security_config_ptrs(sec: &SecurityConfig) -> u128 {
    let mut h = Fnv1a128::new();
    h.mix_u64(0x5345_4343); // domain tag: SecurityConfig
    macro_rules! hash_map {
        ($tag:expr, $map:expr) => {
            h.mix_u64($tag);
            h.mix_u64($map.len() as u64);
            for (k, v) in &$map {
                h.write_str(k);
                h.mix_u64(Arc::as_ptr(v) as usize as u64);
            }
        };
    }
    hash_map!(1, sec.ipv4_acls);
    hash_map!(2, sec.ipv6_acls);
    hash_map!(3, sec.l2_acls);
    hash_map!(4, sec.network_object_groups);
    hash_map!(5, sec.service_object_groups);
    hash_map!(6, sec.application_groups);
    h.mix_u64(7);
    h.mix_u64(sec.zone_policies.len() as u64);
    for rule in &sec.zone_policies {
        h.mix_u64(Arc::as_ptr(rule) as usize as u64);
    }
    let _ = sec.nat_pools.serialize(FnvSer(&mut h));
    let _ = sec.nat_rules.serialize(FnvSer(&mut h));
    let _ = sec.security_zones.serialize(FnvSer(&mut h));
    let _ = sec.webfilter_profiles.serialize(FnvSer(&mut h));
    let _ = sec.firewall_sessions.serialize(FnvSer(&mut h));
    h.finish()
}

fn hash_policy_catalog_ptrs(catalog: &PolicyCatalog) -> u128 {
    let mut h = Fnv1a128::new();
    h.mix_u64(0x5043_4154); // domain tag: PolicyCatalog
    macro_rules! hash_map {
        ($tag:expr, $map:expr) => {
            h.mix_u64($tag);
            h.mix_u64($map.len() as u64);
            for (k, v) in &$map {
                h.write_str(k);
                h.mix_u64(Arc::as_ptr(v) as usize as u64);
            }
        };
    }
    hash_map!(1, catalog.prefix_lists);
    hash_map!(2, catalog.community_lists);
    hash_map!(3, catalog.as_path_lists);
    hash_map!(4, catalog.route_policies);
    hash_map!(5, catalog.route_conditions);
    h.finish()
}

fn hash_shared_str_set(set: &SharedStrSet) -> u128 {
    let mut h = Fnv1a128::new();
    h.write_str_set(set);
    h.finish()
}

fn hash128_hash<T: std::hash::Hash>(value: &T) -> u128 {
    struct FnvHasher(Fnv1a128);
    impl std::hash::Hasher for FnvHasher {
        fn write(&mut self, bytes: &[u8]) {
            self.0.write_bytes(bytes);
        }
        fn finish(&self) -> u64 {
            self.0.h0
        }
    }
    let mut h = FnvHasher(Fnv1a128::new());
    value.hash(&mut h);
    h.0.finish()
}

#[derive(Debug)]
struct HashSerError;

impl std::fmt::Display for HashSerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("serialization error during content hashing")
    }
}

impl std::error::Error for HashSerError {}

impl serde::ser::Error for HashSerError {
    fn custom<T: std::fmt::Display>(_msg: T) -> Self {
        Self
    }
}

struct FnvSer<'a>(&'a mut Fnv1a128);

impl serde::Serializer for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, v: bool) -> Result<(), HashSerError> {
        self.0.write_bool(v);
        Ok(())
    }

    fn serialize_i8(self, v: i8) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(v.cast_unsigned()));
        Ok(())
    }

    fn serialize_i16(self, v: i16) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(v.cast_unsigned()));
        Ok(())
    }

    fn serialize_i32(self, v: i32) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(v.cast_unsigned()));
        Ok(())
    }

    fn serialize_i64(self, v: i64) -> Result<(), HashSerError> {
        self.0.mix_u64(v.cast_unsigned());
        Ok(())
    }

    #[allow(clippy::cast_possible_truncation)]
    fn serialize_i128(self, v: i128) -> Result<(), HashSerError> {
        let bits = v.cast_unsigned();
        self.0.mix_u64(bits as u64);
        self.0.mix_u64((bits >> 64) as u64);
        Ok(())
    }

    fn serialize_u8(self, v: u8) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(v));
        Ok(())
    }

    fn serialize_u16(self, v: u16) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(v));
        Ok(())
    }

    fn serialize_u32(self, v: u32) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(v));
        Ok(())
    }

    fn serialize_u64(self, v: u64) -> Result<(), HashSerError> {
        self.0.mix_u64(v);
        Ok(())
    }

    #[allow(clippy::cast_possible_truncation)]
    fn serialize_u128(self, v: u128) -> Result<(), HashSerError> {
        self.0.mix_u64(v as u64);
        self.0.mix_u64((v >> 64) as u64);
        Ok(())
    }

    fn serialize_f32(self, v: f32) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(v.to_bits()));
        Ok(())
    }

    fn serialize_f64(self, v: f64) -> Result<(), HashSerError> {
        self.0.mix_u64(v.to_bits());
        Ok(())
    }

    fn serialize_char(self, v: char) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(u32::from(v)));
        Ok(())
    }

    fn serialize_str(self, v: &str) -> Result<(), HashSerError> {
        self.0.write_str(v);
        Ok(())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<(), HashSerError> {
        self.0.mix_u64(v.len() as u64);
        self.0.write_bytes(v);
        Ok(())
    }

    fn serialize_none(self) -> Result<(), HashSerError> {
        self.0.mix_u64(0);
        Ok(())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), HashSerError> {
        self.0.mix_u64(1);
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), HashSerError> {
        self.0.mix_u64(0x554e_4954);
        Ok(())
    }

    fn serialize_unit_struct(self, name: &'static str) -> Result<(), HashSerError> {
        self.0.write_str(name);
        Ok(())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
    ) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(variant_index) ^ 0x5641_5201);
        Ok(())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), HashSerError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        value: &T,
    ) -> Result<(), HashSerError> {
        self.0.mix_u64(u64::from(variant_index) ^ 0x5641_5202);
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, HashSerError> {
        self.0.mix_u64(0x5345_5101);
        if let Some(n) = len {
            self.0.mix_u64(n as u64);
        }
        Ok(self)
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, HashSerError> {
        self.0.mix_u64(len as u64);
        Ok(self)
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, HashSerError> {
        self.0.mix_u64(len as u64);
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, HashSerError> {
        self.0.mix_u64(u64::from(variant_index) ^ 0x5641_5203);
        self.0.mix_u64(len as u64);
        Ok(self)
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, HashSerError> {
        self.0.mix_u64(0x4d41_5001);
        if let Some(n) = len {
            self.0.mix_u64(n as u64);
        }
        Ok(self)
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, HashSerError> {
        self.0.mix_u64(len as u64);
        Ok(self)
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, HashSerError> {
        self.0.mix_u64(u64::from(variant_index) ^ 0x5641_5204);
        self.0.mix_u64(len as u64);
        Ok(self)
    }
}

impl serde::ser::SerializeSeq for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), HashSerError> {
        value.serialize(FnvSer(&mut *self.0))
    }
    fn end(self) -> Result<(), HashSerError> {
        self.0.mix_u64(0x5345_51ff);
        Ok(())
    }
}

impl serde::ser::SerializeTuple for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), HashSerError> {
        value.serialize(FnvSer(&mut *self.0))
    }
    fn end(self) -> Result<(), HashSerError> {
        Ok(())
    }
}

impl serde::ser::SerializeTupleStruct for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), HashSerError> {
        value.serialize(FnvSer(&mut *self.0))
    }
    fn end(self) -> Result<(), HashSerError> {
        Ok(())
    }
}

impl serde::ser::SerializeTupleVariant for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), HashSerError> {
        value.serialize(FnvSer(&mut *self.0))
    }
    fn end(self) -> Result<(), HashSerError> {
        Ok(())
    }
}

impl serde::ser::SerializeMap for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), HashSerError> {
        key.serialize(FnvSer(&mut *self.0))
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), HashSerError> {
        value.serialize(FnvSer(&mut *self.0))
    }
    fn end(self) -> Result<(), HashSerError> {
        self.0.mix_u64(0x4d41_50ff);
        Ok(())
    }
}

impl serde::ser::SerializeStruct for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), HashSerError> {
        self.0.write_str(key);
        value.serialize(FnvSer(&mut *self.0))
    }
    fn end(self) -> Result<(), HashSerError> {
        self.0.mix_u64(0x5354_52ff);
        Ok(())
    }
}

impl serde::ser::SerializeStructVariant for FnvSer<'_> {
    type Ok = ();
    type Error = HashSerError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), HashSerError> {
        self.0.write_str(key);
        value.serialize(FnvSer(&mut *self.0))
    }
    fn end(self) -> Result<(), HashSerError> {
        self.0.mix_u64(0x5356_52ff);
        Ok(())
    }
}

fn hash128_serialize<T: Serialize>(domain: u64, value: &T) -> u128 {
    let mut h = Fnv1a128::new();
    h.mix_u64(domain);
    let _ = value.serialize(FnvSer(&mut h));
    h.finish()
}

fn hash_switchport_config(l2: &SwitchportConfig) -> u128 {
    if l2.allowed_vlans.is_empty()
        && l2.vlan_rewrite.is_none()
        && l2.mac_limit.is_none()
        && l2.mac_limit_action.is_none()
    {
        let mut h = Fnv1a128::new();
        h.mix_u64(0x4c32_5357);
        h.mix_u64(match l2.mode {
            None => 0,
            Some(SwitchportMode::Access) => 1,
            Some(SwitchportMode::Trunk) => 2,
            Some(SwitchportMode::Routed) => 3,
            Some(SwitchportMode::Dot1qTunnel) => 4,
        });
        h.mix_u64(l2.access_vlan.map_or(0, |v| (1u64 << 16) | u64::from(v)));
        h.mix_u64(l2.native_vlan.map_or(0, |v| (1u64 << 16) | u64::from(v)));
        return h.finish();
    }
    hash128_serialize(0x4c32_5358, l2)
}

fn hash_interface_security(sec: &InterfaceSecurityConfig) -> u128 {
    let mut h = Fnv1a128::new();
    h.mix_u64(0x4946_5345);
    h.write_opt_str(sec.ingress_ipv4_acl.as_deref());
    h.write_opt_str(sec.egress_ipv4_acl.as_deref());
    h.write_opt_str(sec.ingress_ipv6_acl.as_deref());
    h.write_opt_str(sec.egress_ipv6_acl.as_deref());
    h.write_opt_str(sec.pbr_policy.as_deref());
    h.write_opt_str(sec.ipv6_pbr_policy.as_deref());
    h.finish()
}

fn shared_str_slice_bytes(slice: &[SharedStr]) -> usize {
    slice.iter().map(|s| size_of::<SharedStr>() + s.len()).sum()
}

fn string_vec_bytes(vec: &[String]) -> usize {
    vec.iter().map(|s| size_of::<String>() + s.len()).sum()
}

fn string_set_bytes(set: &SharedStrSet) -> usize {
    set.iter().map(|s| size_of::<Arc<str>>() + s.len()).sum()
}

fn network_object_group_bytes(group: &NetworkObjectGroup) -> usize {
    let extra_bytes = group.extra.as_deref().map_or(0, |ex| {
        size_of::<hier_config_ir::NetworkObjectGroupExtra>()
            + ex.extra_prefixes.len() * size_of::<Ipv4Prefix>()
            + ex.ipv6_prefixes.len() * size_of::<Ipv6Prefix>()
            + shared_str_slice_bytes(&ex.fqdns)
            + shared_str_slice_bytes(&ex.nested_groups)
    });
    size_of::<NetworkObjectGroup>() + group.name.len() + extra_bytes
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
    let extras_bytes = rule.extras.as_deref().map_or(0, |ex| {
        size_of::<hier_config_ir::ZonePolicyRuleExtras>()
            + string_set_bytes(&ex.internet_services)
            + ex.webfilter_profile.as_deref().map_or(0, str::len)
            + (ex.src_prefixes.len() + ex.dst_prefixes.len()) * size_of::<IpPrefix>()
            + ex.ip_protocols.len() * size_of::<IpProtocol>()
            + ex.dst_ports.len() * size_of::<PortRange>()
            + string_vec_bytes(&ex.match_ipv4_acls)
            + string_vec_bytes(&ex.match_ipv6_acls)
    });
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
        + extras_bytes
}

fn application_group_bytes(group: &ApplicationGroup) -> usize {
    size_of::<ApplicationGroup>() + group.name.len() + string_vec_bytes(&group.members)
}

const fn prefix_list_bytes(pl: &PrefixList) -> usize {
    size_of::<PrefixList>() + pl.name.len() + pl.entries.len() * size_of::<PrefixListEntry>()
}

fn community_list_bytes(cl: &CommunityList) -> usize {
    size_of::<CommunityList>()
        + cl.name.len()
        + cl.entries
            .iter()
            .map(|e| size_of::<CommunityListEntry>() + string_vec_bytes(&e.communities))
            .sum::<usize>()
}

fn as_path_list_bytes(apl: &AsPathAccessList) -> usize {
    size_of::<AsPathAccessList>()
        + apl.name.len()
        + apl
            .entries
            .iter()
            .map(|e| size_of::<AsPathAccessListEntry>() + e.regex.len())
            .sum::<usize>()
}

const fn route_condition_bytes(cond: &RouteExistenceCondition) -> usize {
    size_of::<RouteExistenceCondition>() + cond.name.len() + cond.vrf.len()
}

fn route_policy_bytes(rp: &RoutePolicy) -> usize {
    size_of::<RoutePolicy>()
        + rp.name.len()
        + rp.statements
            .iter()
            .map(|s| {
                size_of::<RoutePolicyStatement>()
                    + s.name.as_ref().map_or(0, String::len)
                    + string_vec_bytes(&s.match_prefix_lists)
                    + string_vec_bytes(&s.match_acls)
                    + string_vec_bytes(&s.match_communities)
                    + string_vec_bytes(&s.match_as_path_lists)
                    + s.match_as_path_regex.as_ref().map_or(0, String::len)
                    + s.set_as_path_prepend.len() * size_of::<u32>()
                    + string_vec_bytes(&s.set_communities)
                    + string_vec_bytes(&s.add_communities)
                    + string_vec_bytes(&s.delete_communities)
                    + s.call_policy.as_ref().map_or(0, String::len)
                    + string_vec_bytes(&s.match_not_prefix_lists)
                    + string_vec_bytes(&s.match_not_communities)
                    + s.match_not_as_path_regex.as_ref().map_or(0, String::len)
                    + string_vec_bytes(&s.match_interfaces)
                    + string_vec_bytes(&s.match_policies)
                    + string_vec_bytes(&s.match_conditions)
                    + string_vec_bytes(&s.match_instances)
                    + string_vec_bytes(&s.match_protocols)
                    + s.match_source_protocols.len() * size_of::<RouteSourceProtocol>()
            })
            .sum::<usize>()
}

fn acl_entry_bytes<P>(entry: &AclEntry<P>) -> usize {
    size_of::<AclEntry<P>>()
        + entry.name.as_ref().map_or(0, String::len)
        + (entry.src_ports.len() + entry.dst_ports.len()) * size_of::<PortRange>()
        + entry.src_object_group.as_ref().map_or(0, String::len)
        + entry.dst_object_group.as_ref().map_or(0, String::len)
        + entry.service_object_group.as_ref().map_or(0, String::len)
        + entry.dscps.len()
}

fn ip_access_list_bytes(acl: &IpAccessList) -> usize {
    size_of::<IpAccessList>()
        + acl.name.len()
        + acl.lines.iter().map(acl_entry_bytes).sum::<usize>()
}

fn ipv6_access_list_bytes(acl: &Ipv6AccessList) -> usize {
    size_of::<Ipv6AccessList>()
        + acl.name.len()
        + acl.lines.iter().map(acl_entry_bytes).sum::<usize>()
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
    /// Total in-memory bytes occupied by unique interned policy/ACL objects.
    pub interned_policy_bytes: usize,
    /// Number of unique [`RoutePolicy`] definitions stored.
    #[serde(default)]
    pub unique_route_policies: usize,
    /// Total number of `(device, policy_name)` route-policy bindings.
    #[serde(default)]
    pub total_route_policy_bindings: usize,
    /// Number of unique [`PrefixList`] definitions stored.
    #[serde(default)]
    pub unique_prefix_lists: usize,
    /// Total number of `(device, prefix_list_name)` prefix-list bindings.
    #[serde(default)]
    pub total_prefix_list_bindings: usize,
    /// Number of unique [`CommunityList`] definitions stored.
    #[serde(default)]
    pub unique_community_lists: usize,
    /// Total number of `(device, community_list_name)` community-list bindings.
    #[serde(default)]
    pub total_community_list_bindings: usize,
    /// Number of unique [`AsPathAccessList`] definitions stored.
    #[serde(default)]
    pub unique_as_path_lists: usize,
    /// Number of unique [`RouteExistenceCondition`] definitions stored.
    #[serde(default)]
    pub unique_route_conditions: usize,
    /// Total cohort base maps retained across ACL & application-group catalogs.
    #[serde(default)]
    pub acl_cohort_bases: usize,
    /// Total cohort base maps retained across `PolicyCatalog` maps.
    #[serde(default)]
    pub policy_cohort_bases: usize,
}

/// Minimum number of entries in an object-group catalog before cohort base+overlay
/// compression is attempted.
const OBJECT_GROUP_COHORT_MIN_ENTRIES: usize = 64;
/// Minimum number of entries in a routing policy or ACL catalog before cohort
/// base+overlay compression is attempted.
const POLICY_ACL_COHORT_MIN_ENTRIES: usize = 8;
/// Maximum number of distinct cohort base maps retained per catalog type during bulk loading.
const MAX_COHORT_BASES: usize = 64;

#[derive(Debug, Clone, Copy, Default)]
struct DeviceBindingCounts {
    object_groups: usize,
    service_groups: usize,
    dormant: usize,
    route_policies: usize,
    prefix_lists: usize,
    community_lists: usize,
}

/// Inline single-entry bucket (`16 B`) avoiding a `Vec` heap allocation for the
/// 99.9%+ non-colliding 128-bit hash buckets in [`FleetPolicyStore`].
#[derive(Debug, Clone)]
#[allow(clippy::box_collection)]
enum InternBucket<T> {
    One(Arc<T>),
    Many(Box<Vec<Arc<T>>>),
}

impl<T: PartialEq> InternBucket<T> {
    fn find(&self, value: &Arc<T>) -> Option<&Arc<T>> {
        match self {
            Self::One(existing) => {
                (Arc::ptr_eq(existing, value) || **existing == **value).then_some(existing)
            }
            Self::Many(vec) => vec
                .iter()
                .find(|candidate| Arc::ptr_eq(candidate, value) || ***candidate == **value),
        }
    }

    fn push(&mut self, value: Arc<T>) {
        match self {
            Self::One(existing) => {
                let first = Arc::clone(existing);
                *self = Self::Many(Box::new(vec![first, value]));
            }
            Self::Many(vec) => vec.push(value),
        }
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::box_collection)]
enum StrSetBucket {
    One(SharedStrSet),
    Many(Box<Vec<SharedStrSet>>),
}

impl StrSetBucket {
    fn find(&self, set: &SharedStrSet) -> Option<&SharedStrSet> {
        match self {
            Self::One(existing) => (existing == set).then_some(existing),
            Self::Many(vec) => vec.iter().find(|c| *c == set),
        }
    }

    fn push(&mut self, set: SharedStrSet) {
        match self {
            Self::One(existing) => {
                let first = existing.clone();
                *self = Self::Many(Box::new(vec![first, set]));
            }
            Self::Many(vec) => vec.push(set),
        }
    }
}

/// Content-addressed interner for firewall/policy objects, string sets, and cohort catalog bases.
#[derive(Debug, Clone, Default)]
pub struct FleetPolicyStore {
    strings: FxHashSet<Arc<str>>,
    str_sets: FxHashMap<u128, StrSetBucket>,
    object_groups: FxHashMap<u128, InternBucket<NetworkObjectGroup>>,
    service_groups: FxHashMap<u128, InternBucket<ServiceObjectGroup>>,
    zone_policy_rules: FxHashMap<u128, InternBucket<ZonePolicyRule>>,
    application_groups: FxHashMap<u128, InternBucket<ApplicationGroup>>,
    ipv4_acls: FxHashMap<u128, InternBucket<IpAccessList>>,
    ipv6_acls: FxHashMap<u128, InternBucket<Ipv6AccessList>>,
    l2_acls: FxHashMap<u128, InternBucket<IpAccessList>>,
    prefix_lists: FxHashMap<u128, InternBucket<PrefixList>>,
    community_lists: FxHashMap<u128, InternBucket<CommunityList>>,
    as_path_lists: FxHashMap<u128, InternBucket<AsPathAccessList>>,
    route_policies: FxHashMap<u128, InternBucket<RoutePolicy>>,
    route_conditions: FxHashMap<u128, InternBucket<RouteExistenceCondition>>,
    policy_catalogs: FxHashMap<u128, InternBucket<PolicyCatalog>>,
    routing_configs: FxHashMap<u128, InternBucket<RoutingConfig>>,
    security_configs: FxHashMap<u128, InternBucket<SecurityConfig>>,
    management_configs: FxHashMap<u128, InternBucket<ManagementConfig>>,
    vendor_exts: FxHashMap<u128, InternBucket<VendorExtension>>,
    switching_configs: FxHashMap<u128, InternBucket<SwitchingConfig>>,
    service_configs: FxHashMap<u128, InternBucket<ServiceConfig>>,
    switchport_configs: FxHashMap<u128, InternBucket<SwitchportConfig>>,
    interface_security: FxHashMap<u128, InternBucket<InterfaceSecurityConfig>>,
    interface_services: FxHashMap<u128, InternBucket<InterfaceServicesConfig>>,
    interface_protocols: FxHashMap<u128, InternBucket<InterfaceProtocols>>,
    object_group_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<NetworkObjectGroup>>>>,
    service_group_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<ServiceObjectGroup>>>>,
    application_group_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<ApplicationGroup>>>>,
    ipv4_acl_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<IpAccessList>>>>,
    ipv6_acl_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<Ipv6AccessList>>>>,
    l2_acl_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<IpAccessList>>>>,
    prefix_list_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<PrefixList>>>>,
    community_list_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<CommunityList>>>>,
    as_path_list_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<AsPathAccessList>>>>,
    route_policy_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<RoutePolicy>>>>,
    route_condition_cohorts: Vec<Arc<BTreeMap<Arc<str>, Arc<RouteExistenceCondition>>>>,
    device_counts: BTreeMap<String, DeviceBindingCounts>,
    unique_object_groups: usize,
    unique_service_groups: usize,
    unique_zone_policy_sets: usize,
    unique_application_groups: usize,
    unique_ipv4_acls: usize,
    unique_ipv6_acls: usize,
    unique_l2_acls: usize,
    unique_prefix_lists: usize,
    unique_community_lists: usize,
    unique_as_path_lists: usize,
    unique_route_policies: usize,
    unique_route_conditions: usize,
    interned_policy_bytes: usize,
    compacted_acl_cohort_bases: usize,
    compacted_policy_cohort_bases: usize,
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
    min_entries: usize,
) -> CatalogMap<V> {
    if map.len() < min_entries {
        return CatalogMap::from_owned(map);
    }
    let mut best: Option<(usize, usize)> = None; // (cohort_idx, overrides_len)
    for (idx, base) in cohorts.iter().enumerate() {
        let shared = map
            .iter()
            .filter(|(k, v)| base.get(k.as_ref()).is_some_and(|bv| Arc::ptr_eq(bv, v)))
            .count();
        let overrides_len = (map.len() - shared) + (base.len() - shared);
        if overrides_len * 4 < map.len() * 3
            && best.is_none_or(|(_, best_ov)| overrides_len < best_ov)
        {
            best = Some((idx, overrides_len));
            if overrides_len == 0 {
                break;
            }
        }
    }
    if let Some((idx, _)) = best {
        let base = &cohorts[idx];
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
    if cohorts.len() < MAX_COHORT_BASES {
        let base = Arc::new(map);
        cohorts.push(Arc::clone(&base));
        CatalogMap::from_overlay(base, BTreeMap::new())
    } else {
        CatalogMap::from_owned(map)
    }
}

fn intern_str_in(strings: &mut FxHashSet<Arc<str>>, s: &str) -> Arc<str> {
    if let Some(existing) = strings.get(s) {
        Arc::clone(existing)
    } else {
        let fresh: Arc<str> = Arc::from(s);
        strings.insert(Arc::clone(&fresh));
        fresh
    }
}

fn intern_arc_in_bucket<T: PartialEq>(
    buckets: &mut FxHashMap<u128, InternBucket<T>>,
    hash: u128,
    value: &Arc<T>,
) -> (Arc<T>, bool) {
    match buckets.entry(hash) {
        HashMapEntry::Occupied(mut entry) => {
            if let Some(existing) = entry.get().find(value) {
                (Arc::clone(existing), false)
            } else {
                let fresh = Arc::clone(value);
                entry.get_mut().push(Arc::clone(&fresh));
                (fresh, true)
            }
        }
        HashMapEntry::Vacant(entry) => {
            let fresh = Arc::clone(value);
            entry.insert(InternBucket::One(Arc::clone(&fresh)));
            (fresh, true)
        }
    }
}

fn intern_counted_arc<T: PartialEq>(
    buckets: &mut FxHashMap<u128, InternBucket<T>>,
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

fn shrink_and_intern_network_object_group_arc(
    strings: &mut FxHashSet<Arc<str>>,
    group: &Arc<NetworkObjectGroup>,
) -> Arc<NetworkObjectGroup> {
    let mut fresh = Arc::clone(group);
    let interned_name = SharedStr::from_arc(intern_str_in(strings, &group.name));
    let name_changed = !interned_name.ptr_eq(&group.name);
    let extra_needs_work = group.extra.as_deref().is_some_and(|ex| {
        ex.is_empty()
            || ex.extra_prefixes.capacity() > ex.extra_prefixes.len()
            || ex.ipv6_prefixes.capacity() > ex.ipv6_prefixes.len()
            || ex.fqdns.capacity() > ex.fqdns.len()
            || ex.nested_groups.capacity() > ex.nested_groups.len()
            || !ex.fqdns.is_empty()
            || !ex.nested_groups.is_empty()
    });
    if name_changed || extra_needs_work {
        let g = Arc::make_mut(&mut fresh);
        if name_changed {
            g.name = interned_name;
        }
        if let Some(ex) = &mut g.extra {
            for s in &mut ex.fqdns {
                let is = SharedStr::from_arc(intern_str_in(strings, s));
                if !is.ptr_eq(s) {
                    *s = is;
                }
            }
            for s in &mut ex.nested_groups {
                let is = SharedStr::from_arc(intern_str_in(strings, s));
                if !is.ptr_eq(s) {
                    *s = is;
                }
            }
        }
        g.shrink_to_fit();
    }
    fresh
}

fn shrink_zone_policy_rule_arc(rule: &mut Arc<ZonePolicyRule>) {
    let needs_shrink = rule.extras.as_deref().is_some_and(|ex| {
        ex.is_empty()
            || ex.src_prefixes.capacity() > ex.src_prefixes.len()
            || ex.dst_prefixes.capacity() > ex.dst_prefixes.len()
            || ex.ip_protocols.capacity() > ex.ip_protocols.len()
            || ex.dst_ports.capacity() > ex.dst_ports.len()
            || ex.match_ipv4_acls.capacity() > ex.match_ipv4_acls.len()
            || ex.match_ipv6_acls.capacity() > ex.match_ipv6_acls.len()
    });
    if needs_shrink {
        Arc::make_mut(rule).shrink_to_fit();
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
            && self.policy_catalogs.is_empty()
            && self.ipv4_acls.is_empty()
            && self.ipv6_acls.is_empty()
    }

    /// Clears all interned entries and device counters.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Frees all transient content-addressed lookup maps, string-interning sets,
    /// and cohort-base search vectors after bulk snapshot loading while preserving
    /// `unique_*` counters, `interned_policy_bytes`, `device_counts`, and every
    /// shared `Arc` already held by snapshot devices.
    pub fn compact_intern_tables(&mut self) {
        self.compacted_acl_cohort_bases += self.ipv4_acl_cohorts.len()
            + self.ipv6_acl_cohorts.len()
            + self.l2_acl_cohorts.len()
            + self.application_group_cohorts.len();
        self.compacted_policy_cohort_bases += self.prefix_list_cohorts.len()
            + self.community_list_cohorts.len()
            + self.as_path_list_cohorts.len()
            + self.route_policy_cohorts.len()
            + self.route_condition_cohorts.len();

        self.strings = FxHashSet::default();
        self.str_sets = FxHashMap::default();
        self.object_groups = FxHashMap::default();
        self.service_groups = FxHashMap::default();
        self.zone_policy_rules = FxHashMap::default();
        self.application_groups = FxHashMap::default();
        self.ipv4_acls = FxHashMap::default();
        self.ipv6_acls = FxHashMap::default();
        self.l2_acls = FxHashMap::default();
        self.prefix_lists = FxHashMap::default();
        self.community_lists = FxHashMap::default();
        self.as_path_lists = FxHashMap::default();
        self.route_policies = FxHashMap::default();
        self.route_conditions = FxHashMap::default();
        self.policy_catalogs = FxHashMap::default();
        self.routing_configs = FxHashMap::default();
        self.security_configs = FxHashMap::default();
        self.management_configs = FxHashMap::default();
        self.vendor_exts = FxHashMap::default();
        self.switching_configs = FxHashMap::default();
        self.service_configs = FxHashMap::default();
        self.switchport_configs = FxHashMap::default();
        self.interface_security = FxHashMap::default();
        self.interface_services = FxHashMap::default();
        self.interface_protocols = FxHashMap::default();

        self.object_group_cohorts.clear();
        self.object_group_cohorts.shrink_to_fit();
        self.service_group_cohorts.clear();
        self.service_group_cohorts.shrink_to_fit();
        self.application_group_cohorts.clear();
        self.application_group_cohorts.shrink_to_fit();
        self.ipv4_acl_cohorts.clear();
        self.ipv4_acl_cohorts.shrink_to_fit();
        self.ipv6_acl_cohorts.clear();
        self.ipv6_acl_cohorts.shrink_to_fit();
        self.l2_acl_cohorts.clear();
        self.l2_acl_cohorts.shrink_to_fit();
        self.prefix_list_cohorts.clear();
        self.prefix_list_cohorts.shrink_to_fit();
        self.community_list_cohorts.clear();
        self.community_list_cohorts.shrink_to_fit();
        self.as_path_list_cohorts.clear();
        self.as_path_list_cohorts.shrink_to_fit();
        self.route_policy_cohorts.clear();
        self.route_policy_cohorts.shrink_to_fit();
        self.route_condition_cohorts.clear();
        self.route_condition_cohorts.shrink_to_fit();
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
        if let Some(existing) = self.str_sets.get(&hash).and_then(|b| b.find(set)) {
            return existing.clone();
        }
        let elems: Vec<Arc<str>> = set.iter().map(|s| self.intern_str(s)).collect();
        let fresh = SharedStrSet::from_sorted_arcs(Arc::from(elems));
        match self.str_sets.entry(hash) {
            HashMapEntry::Occupied(mut e) => e.get_mut().push(fresh.clone()),
            HashMapEntry::Vacant(e) => {
                e.insert(StrSetBucket::One(fresh.clone()));
            }
        }
        fresh
    }

    /// Interns an `Arc<NetworkObjectGroup>` and returns the canonical shared [`Arc`],
    /// interning `SharedStr` fields and shrinking overflow capacities before storing
    /// new canonical entries.
    pub fn intern_object_group_arc(
        &mut self,
        group: &Arc<NetworkObjectGroup>,
    ) -> Arc<NetworkObjectGroup> {
        let hash = hash_network_object_group(group);
        if let Some(existing) = self.object_groups.get(&hash).and_then(|b| b.find(group)) {
            return Arc::clone(existing);
        }
        let fresh = shrink_and_intern_network_object_group_arc(&mut self.strings, group);
        self.unique_object_groups += 1;
        self.interned_policy_bytes += network_object_group_bytes(&fresh);
        match self.object_groups.entry(hash) {
            HashMapEntry::Occupied(mut e) => e.get_mut().push(Arc::clone(&fresh)),
            HashMapEntry::Vacant(e) => {
                e.insert(InternBucket::One(Arc::clone(&fresh)));
            }
        }
        fresh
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

    /// Interns an `Arc<ApplicationGroup>` and returns the canonical shared [`Arc`].
    pub fn intern_application_group_arc(
        &mut self,
        group: &Arc<ApplicationGroup>,
    ) -> Arc<ApplicationGroup> {
        intern_counted_arc(
            &mut self.application_groups,
            &mut self.unique_application_groups,
            &mut self.interned_policy_bytes,
            group,
            hash_application_group,
            application_group_bytes,
        )
    }

    /// Interns an `Arc<IpAccessList>` (IPv4 ACL) and returns the canonical shared [`Arc`].
    pub fn intern_ipv4_acl_arc(&mut self, acl: &Arc<IpAccessList>) -> Arc<IpAccessList> {
        intern_counted_arc(
            &mut self.ipv4_acls,
            &mut self.unique_ipv4_acls,
            &mut self.interned_policy_bytes,
            acl,
            hash_ip_access_list,
            ip_access_list_bytes,
        )
    }

    /// Interns an `Arc<Ipv6AccessList>` and returns the canonical shared [`Arc`].
    pub fn intern_ipv6_acl_arc(&mut self, acl: &Arc<Ipv6AccessList>) -> Arc<Ipv6AccessList> {
        intern_counted_arc(
            &mut self.ipv6_acls,
            &mut self.unique_ipv6_acls,
            &mut self.interned_policy_bytes,
            acl,
            hash_ipv6_access_list,
            ipv6_access_list_bytes,
        )
    }

    /// Interns an `Arc<IpAccessList>` (L2 ACL) and returns the canonical shared [`Arc`].
    pub fn intern_l2_acl_arc(&mut self, acl: &Arc<IpAccessList>) -> Arc<IpAccessList> {
        intern_counted_arc(
            &mut self.l2_acls,
            &mut self.unique_l2_acls,
            &mut self.interned_policy_bytes,
            acl,
            hash_ip_access_list,
            ip_access_list_bytes,
        )
    }

    /// Interns an `Arc<PrefixList>` and returns the canonical shared [`Arc`].
    pub fn intern_prefix_list_arc(&mut self, pl: &Arc<PrefixList>) -> Arc<PrefixList> {
        intern_counted_arc(
            &mut self.prefix_lists,
            &mut self.unique_prefix_lists,
            &mut self.interned_policy_bytes,
            pl,
            hash_prefix_list,
            prefix_list_bytes,
        )
    }

    /// Interns an `Arc<CommunityList>` and returns the canonical shared [`Arc`].
    pub fn intern_community_list_arc(&mut self, cl: &Arc<CommunityList>) -> Arc<CommunityList> {
        intern_counted_arc(
            &mut self.community_lists,
            &mut self.unique_community_lists,
            &mut self.interned_policy_bytes,
            cl,
            hash_community_list,
            community_list_bytes,
        )
    }

    /// Interns an `Arc<AsPathAccessList>` and returns the canonical shared [`Arc`].
    pub fn intern_as_path_list_arc(
        &mut self,
        apl: &Arc<AsPathAccessList>,
    ) -> Arc<AsPathAccessList> {
        intern_counted_arc(
            &mut self.as_path_lists,
            &mut self.unique_as_path_lists,
            &mut self.interned_policy_bytes,
            apl,
            hash_as_path_access_list,
            as_path_list_bytes,
        )
    }

    /// Interns an `Arc<RoutePolicy>` and returns the canonical shared [`Arc`].
    pub fn intern_route_policy_arc(&mut self, rp: &Arc<RoutePolicy>) -> Arc<RoutePolicy> {
        intern_counted_arc(
            &mut self.route_policies,
            &mut self.unique_route_policies,
            &mut self.interned_policy_bytes,
            rp,
            hash_route_policy,
            route_policy_bytes,
        )
    }

    /// Interns an `Arc<RouteExistenceCondition>` and returns the canonical shared [`Arc`].
    pub fn intern_route_condition_arc(
        &mut self,
        cond: &Arc<RouteExistenceCondition>,
    ) -> Arc<RouteExistenceCondition> {
        intern_counted_arc(
            &mut self.route_conditions,
            &mut self.unique_route_conditions,
            &mut self.interned_policy_bytes,
            cond,
            hash_route_existence_condition,
            route_condition_bytes,
        )
    }

    /// Interns an individual `Arc<ZonePolicyRule>`, its `name`, and its [`SharedStrSet`]
    /// fields, shrinking internal capacities before storing new canonical entries.
    pub fn intern_zone_policy_rule_arc(
        &mut self,
        rule: &Arc<ZonePolicyRule>,
    ) -> Arc<ZonePolicyRule> {
        let hash = hash_zone_policy_rule(rule);
        if let Some(existing) = self.zone_policy_rules.get(&hash).and_then(|b| b.find(rule)) {
            return Arc::clone(existing);
        }

        let mut fresh = Arc::clone(rule);
        let interned_name = SharedStr::from_arc(self.intern_str(&rule.name));
        if !interned_name.ptr_eq(&rule.name) {
            Arc::make_mut(&mut fresh).name = interned_name;
        }
        macro_rules! intern_fields {
            ($($field:ident),+) => {
                $(
                    let interned = self.intern_str_set(&rule.$field);
                    if !interned.ptr_eq(&rule.$field) {
                        Arc::make_mut(&mut fresh).$field = interned;
                    }
                )+
            };
        }
        intern_fields!(
            src_zones,
            dst_zones,
            applications,
            src_object_groups,
            dst_object_groups
        );
        if let Some(ex) = rule.extras.as_deref() {
            let interned_isdb = self.intern_str_set(&ex.internet_services);
            let isdb_changed = !interned_isdb.ptr_eq(&ex.internet_services);
            let interned_wf = ex
                .webfilter_profile
                .as_ref()
                .map(|w| SharedStr::from_arc(self.intern_str(w)));
            let wf_changed = match (&ex.webfilter_profile, &interned_wf) {
                (Some(a), Some(b)) => !a.ptr_eq(b),
                _ => false,
            };
            if isdb_changed || wf_changed {
                let target_ex = Arc::make_mut(&mut fresh).extras_mut();
                if isdb_changed {
                    target_ex.internet_services = interned_isdb;
                }
                if wf_changed {
                    target_ex.webfilter_profile = interned_wf;
                }
            }
        }
        shrink_zone_policy_rule_arc(&mut fresh);

        self.unique_zone_policy_sets += 1;
        self.interned_policy_bytes += zone_policy_rule_bytes(&fresh);
        match self.zone_policy_rules.entry(hash) {
            HashMapEntry::Occupied(mut e) => e.get_mut().push(Arc::clone(&fresh)),
            HashMapEntry::Vacant(e) => {
                e.insert(InternBucket::One(Arc::clone(&fresh)));
            }
        }
        fresh
    }

    /// Interns an [`Arc<PolicyCatalog>`] with per-entry 128-bit field hashing and
    /// cohort `Overlay` compression across all 5 policy maps, returning a shared handle.
    pub fn intern_policy_catalog_arc(
        &mut self,
        catalog: &Arc<PolicyCatalog>,
    ) -> Arc<PolicyCatalog> {
        if catalog.is_empty() {
            return intern_arc_in_bucket(&mut self.policy_catalogs, 0, catalog).0;
        }
        macro_rules! intern_pol_map {
            ($src:expr, $cohorts:ident, $intern_fn:ident) => {{
                let interned = $src
                    .iter()
                    .map(|(k, v)| (self.intern_str(k), self.$intern_fn(v)))
                    .collect();
                compress_catalog_against_cohorts(
                    interned,
                    &mut self.$cohorts,
                    POLICY_ACL_COHORT_MIN_ENTRIES,
                )
            }};
        }
        let canonical = Arc::new(PolicyCatalog {
            prefix_lists: intern_pol_map!(
                catalog.prefix_lists,
                prefix_list_cohorts,
                intern_prefix_list_arc
            ),
            community_lists: intern_pol_map!(
                catalog.community_lists,
                community_list_cohorts,
                intern_community_list_arc
            ),
            as_path_lists: intern_pol_map!(
                catalog.as_path_lists,
                as_path_list_cohorts,
                intern_as_path_list_arc
            ),
            route_policies: intern_pol_map!(
                catalog.route_policies,
                route_policy_cohorts,
                intern_route_policy_arc
            ),
            route_conditions: intern_pol_map!(
                catalog.route_conditions,
                route_condition_cohorts,
                intern_route_condition_arc
            ),
        });
        let hash = hash_policy_catalog_ptrs(&canonical);
        intern_arc_in_bucket(&mut self.policy_catalogs, hash, &canonical).0
    }

    /// Interns an [`Arc<RoutingConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_routing_config_arc(
        &mut self,
        routing: &Arc<RoutingConfig>,
    ) -> Arc<RoutingConfig> {
        let hash = if routing.is_empty() {
            0
        } else {
            hash128_serialize(0x524f_5554, routing.as_ref())
        };
        intern_arc_in_bucket(&mut self.routing_configs, hash, routing).0
    }

    /// Interns an [`Arc<SecurityConfig>`] by canonical inner-`Arc` pointer + content hash,
    /// returning a shared handle.
    pub fn intern_security_config_arc(&mut self, sec: &Arc<SecurityConfig>) -> Arc<SecurityConfig> {
        let hash = hash_security_config_ptrs(sec);
        intern_arc_in_bucket(&mut self.security_configs, hash, sec).0
    }

    /// Interns an [`Arc<ManagementConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_management_config_arc(
        &mut self,
        mgmt: &Arc<ManagementConfig>,
    ) -> Arc<ManagementConfig> {
        intern_arc_in_bucket(
            &mut self.management_configs,
            hash128_hash(mgmt.as_ref()),
            mgmt,
        )
        .0
    }

    /// Interns an [`Arc<VendorExtension>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_vendor_ext_arc(&mut self, ext: &Arc<VendorExtension>) -> Arc<VendorExtension> {
        intern_arc_in_bucket(
            &mut self.vendor_exts,
            hash128_serialize(0x5645_5854, ext.as_ref()),
            ext,
        )
        .0
    }

    /// Interns an [`Arc<SwitchingConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_switching_config_arc(
        &mut self,
        switching: &Arc<SwitchingConfig>,
    ) -> Arc<SwitchingConfig> {
        intern_arc_in_bucket(
            &mut self.switching_configs,
            hash128_serialize(0x5357_4954, switching.as_ref()),
            switching,
        )
        .0
    }

    /// Interns an [`Arc<ServiceConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_service_config_arc(
        &mut self,
        services: &Arc<ServiceConfig>,
    ) -> Arc<ServiceConfig> {
        intern_arc_in_bucket(
            &mut self.service_configs,
            hash128_serialize(0x5356_4343, services.as_ref()),
            services,
        )
        .0
    }

    /// Interns an [`Arc<SwitchportConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_switchport_config_arc(
        &mut self,
        l2: &Arc<SwitchportConfig>,
    ) -> Arc<SwitchportConfig> {
        intern_arc_in_bucket(&mut self.switchport_configs, hash_switchport_config(l2), l2).0
    }

    /// Interns an [`Arc<InterfaceSecurityConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_interface_security_arc(
        &mut self,
        sec: &Arc<InterfaceSecurityConfig>,
    ) -> Arc<InterfaceSecurityConfig> {
        intern_arc_in_bucket(
            &mut self.interface_security,
            hash_interface_security(sec),
            sec,
        )
        .0
    }

    /// Interns an [`Arc<InterfaceServicesConfig>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_interface_services_arc(
        &mut self,
        svc: &Arc<InterfaceServicesConfig>,
    ) -> Arc<InterfaceServicesConfig> {
        intern_arc_in_bucket(
            &mut self.interface_services,
            hash128_serialize(0x4946_5356, svc.as_ref()),
            svc,
        )
        .0
    }

    /// Interns an [`Arc<InterfaceProtocols>`] by 128-bit content hash, returning a shared handle.
    pub fn intern_interface_protocols_arc(
        &mut self,
        protocols: &Arc<InterfaceProtocols>,
    ) -> Arc<InterfaceProtocols> {
        intern_arc_in_bucket(
            &mut self.interface_protocols,
            hash128_serialize(0x4946_5052, protocols.as_ref()),
            protocols,
        )
        .0
    }

    fn intern_security_in_place(
        &mut self,
        security: &mut Option<Arc<SecurityConfig>>,
    ) -> (usize, usize) {
        let Some(sec_arc) = security else {
            return (0, 0);
        };
        if sec_arc.is_empty() {
            *security = None;
            return (0, 0);
        }
        let sec = Arc::make_mut(sec_arc);
        macro_rules! compress {
            ($cat:expr, $cohorts:ident, $intern_fn:ident, $min:expr) => {{
                let interned = std::mem::take($cat)
                    .into_owned_map()
                    .into_iter()
                    .map(|(k, v)| (self.intern_str(&k), self.$intern_fn(&v)))
                    .collect();
                *$cat = compress_catalog_against_cohorts(interned, &mut self.$cohorts, $min);
            }};
        }
        compress!(
            &mut sec.network_object_groups,
            object_group_cohorts,
            intern_object_group_arc,
            OBJECT_GROUP_COHORT_MIN_ENTRIES
        );
        compress!(
            &mut sec.service_object_groups,
            service_group_cohorts,
            intern_service_group_arc,
            OBJECT_GROUP_COHORT_MIN_ENTRIES
        );
        compress!(
            &mut sec.ipv4_acls,
            ipv4_acl_cohorts,
            intern_ipv4_acl_arc,
            POLICY_ACL_COHORT_MIN_ENTRIES
        );
        compress!(
            &mut sec.ipv6_acls,
            ipv6_acl_cohorts,
            intern_ipv6_acl_arc,
            POLICY_ACL_COHORT_MIN_ENTRIES
        );
        compress!(
            &mut sec.l2_acls,
            l2_acl_cohorts,
            intern_l2_acl_arc,
            POLICY_ACL_COHORT_MIN_ENTRIES
        );
        compress!(
            &mut sec.application_groups,
            application_group_cohorts,
            intern_application_group_arc,
            POLICY_ACL_COHORT_MIN_ENTRIES
        );
        for rule in &mut sec.zone_policies {
            *rule = self.intern_zone_policy_rule_arc(rule);
        }
        sec.shrink_to_fit();
        *sec_arc = self.intern_security_config_arc(sec_arc);
        (
            sec_arc.network_object_groups.len(),
            sec_arc.service_object_groups.len(),
        )
    }

    /// Replaces all object groups, service groups, ACLs, application groups, zone policy rules,
    /// `PolicyCatalog`, `RoutingConfig`, `SecurityConfig`, `ManagementConfig`, `VendorExtension`,
    /// `SwitchingConfig`, `ServiceConfig`, and per-interface `SwitchportConfig` /
    /// `InterfaceProtocols` inside `device` with canonical shared [`Arc`] handles from this store,
    /// interning catalog keys, compressing catalogs against cohort bases, and shrinking unshared
    /// `Vec` capacities.
    pub fn intern_device_in_place(&mut self, device_name: &str, device: &mut NeutralDeviceConfig) {
        if let Some(ext) = &mut device.vendor_ext {
            *ext = self.intern_vendor_ext_arc(ext);
        }
        device.neutral.policy = self.intern_policy_catalog_arc(&device.neutral.policy);
        if let Some(pol) = Arc::get_mut(&mut device.neutral.policy) {
            pol.shrink_to_fit();
        }
        if let Some(mgmt) = &mut device.neutral.management {
            *mgmt = self.intern_management_config_arc(mgmt);
        }
        if let Some(switching) = &mut device.neutral.switching {
            if let Some(sw) = Arc::get_mut(switching) {
                sw.shrink_to_fit();
            }
            *switching = self.intern_switching_config_arc(switching);
        }
        if let Some(services) = &mut device.neutral.services {
            if let Some(svc) = Arc::get_mut(services) {
                svc.shrink_to_fit();
            }
            *services = self.intern_service_config_arc(services);
        }
        if let Some(routing) = Arc::get_mut(&mut device.neutral.routing) {
            routing.shrink_to_fit();
        }
        device.neutral.routing = self.intern_routing_config_arc(&device.neutral.routing);
        for iface in device.neutral.interfaces.values_mut() {
            iface.shrink_to_fit();
            iface.name = SharedStr::from_arc(self.intern_str(&iface.name));
            if let Some(desc) = &mut iface.description {
                *desc = SharedStr::from_arc(self.intern_str(desc));
            }
            if let Some(l2) = &mut iface.l2 {
                *l2 = self.intern_switchport_config_arc(l2);
            }
            if let Some(sec) = &mut iface.security {
                *sec = self.intern_interface_security_arc(sec);
            }
            if let Some(protocols) = &mut iface.protocols {
                *protocols = self.intern_interface_protocols_arc(protocols);
            }
            if let Some(svc) = &mut iface.services {
                *svc = self.intern_interface_services_arc(svc);
            }
        }

        let (net_len, svc_len) = self.intern_security_in_place(&mut device.neutral.security);

        let pol = device.neutral.policy.as_ref();
        let counts = DeviceBindingCounts {
            object_groups: net_len,
            service_groups: svc_len,
            dormant: dormant_structure_count(device),
            route_policies: pol.route_policies.len(),
            prefix_lists: pol.prefix_lists.len(),
            community_lists: pol.community_lists.len(),
        };
        self.device_counts.insert(device_name.to_owned(), counts);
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
        let mut total_object_group_bindings = 0;
        let mut total_service_group_bindings = 0;
        let mut dormant_structures_count = 0;
        let mut total_route_policy_bindings = 0;
        let mut total_prefix_list_bindings = 0;
        let mut total_community_list_bindings = 0;
        for c in self.device_counts.values() {
            total_object_group_bindings += c.object_groups;
            total_service_group_bindings += c.service_groups;
            dormant_structures_count += c.dormant;
            total_route_policy_bindings += c.route_policies;
            total_prefix_list_bindings += c.prefix_lists;
            total_community_list_bindings += c.community_lists;
        }
        FleetPolicyStats {
            unique_object_groups: self.unique_object_groups,
            total_object_group_bindings,
            unique_service_groups: self.unique_service_groups,
            total_service_group_bindings,
            unique_zone_policy_sets: self.unique_zone_policy_sets,
            dormant_structures_count,
            interned_policy_bytes: self.interned_policy_bytes,
            unique_route_policies: self.unique_route_policies,
            total_route_policy_bindings,
            unique_prefix_lists: self.unique_prefix_lists,
            total_prefix_list_bindings,
            unique_community_lists: self.unique_community_lists,
            total_community_list_bindings,
            unique_as_path_lists: self.unique_as_path_lists,
            unique_route_conditions: self.unique_route_conditions,
            acl_cohort_bases: self.compacted_acl_cohort_bases
                + self.ipv4_acl_cohorts.len()
                + self.ipv6_acl_cohorts.len()
                + self.l2_acl_cohorts.len()
                + self.application_group_cohorts.len(),
            policy_cohort_bases: self.compacted_policy_cohort_bases
                + self.prefix_list_cohorts.len()
                + self.community_list_cohorts.len()
                + self.as_path_list_cohorts.len()
                + self.route_policy_cohorts.len()
                + self.route_condition_cohorts.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{NeutralConfig, StructureId, StructureKind};
    use std::net::Ipv4Addr;

    fn make_net_group(name: impl Into<String>, ip: [u8; 4], len: u8) -> NetworkObjectGroup {
        NetworkObjectGroup::new(name.into())
            .with_prefix(Ipv4Prefix::new(Ipv4Addr::from(ip), len).expect("valid prefix"))
    }

    fn sec<'a>(
        devices: &'a BTreeMap<String, NeutralDeviceConfig>,
        dev: &str,
    ) -> &'a SecurityConfig {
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
                    PrefixList {
                        name: "LOOPBACKS".to_string(),
                        entries: vec![PrefixListEntry {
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

    fn assert_hash_changes<T: Clone>(
        base: &T,
        hash_fn: fn(&T) -> u128,
        label: &str,
        mutate: impl FnOnce(&mut T),
    ) {
        let mut copy = base.clone();
        mutate(&mut copy);
        assert_ne!(
            hash_fn(&copy),
            hash_fn(base),
            "{label} mutation must change 128-bit hash"
        );
    }

    #[test]
    fn hash_network_object_group_and_zone_policy_rule_cover_all_fields() {
        let base_grp = make_net_group("NET_GRP", [10, 0, 0, 0], 24);
        assert_hash_changes(&base_grp, hash_network_object_group, "ipv6_prefixes", |g| {
            g.extra_mut()
                .ipv6_prefixes
                .push("2001:db8::/48".parse().unwrap());
            assert!(network_object_group_bytes(g) > network_object_group_bytes(&base_grp));
        });
        assert_hash_changes(&base_grp, hash_network_object_group, "fqdns", |g| {
            g.extra_mut().fqdns.push("api.example.com".into());
            assert!(network_object_group_bytes(g) > network_object_group_bytes(&base_grp));
        });

        let base_rule = ZonePolicyRule::new("RULE_1", AclAction::Permit);
        assert_hash_changes(
            &base_rule,
            hash_zone_policy_rule,
            "internet_services",
            |r| {
                r.extras_mut()
                    .internet_services
                    .insert("Microsoft-Office365");
            },
        );
        assert_hash_changes(
            &base_rule,
            hash_zone_policy_rule,
            "webfilter_profile",
            |r| {
                r.extras_mut().webfilter_profile = Some("corp-web".into());
            },
        );
        assert_hash_changes(
            &base_rule,
            hash_zone_policy_rule,
            "negate_src_addresses",
            |r| r.negate_src_addresses = true,
        );
        assert_hash_changes(
            &base_rule,
            hash_zone_policy_rule,
            "negate_dst_addresses",
            |r| r.negate_dst_addresses = true,
        );
        assert_hash_changes(&base_rule, hash_zone_policy_rule, "negate_services", |r| {
            r.negate_services = true;
        });
        assert_hash_changes(&base_rule, hash_zone_policy_rule, "match_ipv4_acls", |r| {
            r.extras_mut().match_ipv4_acls.push("ACL_V4".to_string());
        });
        assert_hash_changes(&base_rule, hash_zone_policy_rule, "match_ipv6_acls", |r| {
            r.extras_mut().match_ipv6_acls.push("ACL_V6".to_string());
        });
        assert_hash_changes(
            &base_rule,
            hash_zone_policy_rule,
            "match_all_selectors",
            |r| r.match_all_selectors = true,
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn fleet_500_routers_with_1_local_prefix_list_achieves_98pct_dedup_and_preserves_overlay_on_shrink()
     {
        use hier_config_ir::{
            AclLine, CommunityList, CommunityListEntry, Ipv6AclLine, PrefixList, PrefixListEntry,
            RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
        };

        let shared_policies: Vec<RoutePolicy> = (0..20)
            .map(|i| {
                let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
                stmt.sequence = Some(10);
                stmt.set_local_preference = Some(100 + i);
                RoutePolicy {
                    name: format!("RP_SHARED_{i:02}"),
                    statements: vec![stmt],
                }
            })
            .collect();
        let shared_communities: Vec<CommunityList> = (0..15)
            .map(|i| CommunityList {
                name: format!("CL_SHARED_{i:02}"),
                expanded: false,
                entries: vec![CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![format!("65001:{i}")],
                }],
            })
            .collect();
        let shared_prefixes: Vec<PrefixList> = (0_u8..15)
            .map(|i| PrefixList {
                name: format!("PL_SHARED_{i:02}"),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: format!("10.{i}.0.0/16").parse().unwrap(),
                    min_prefix_len: None,
                    max_prefix_len: None,
                }],
            })
            .collect();
        let shared_v4_acls: Vec<IpAccessList> = (0_u8..10)
            .map(|i| {
                let mut line = AclLine::new(AclAction::Permit);
                line.sequence = Some(10);
                line.src_prefix = Some(Ipv4Prefix::new(Ipv4Addr::new(10, 100, i, 0), 24).unwrap());
                IpAccessList {
                    name: format!("ACL4_SHARED_{i:02}"),
                    lines: vec![line],
                }
            })
            .collect();
        let shared_v6_acls: Vec<Ipv6AccessList> = (0_u16..10)
            .map(|i| {
                let mut line = Ipv6AclLine::new(AclAction::Permit);
                line.sequence = Some(10);
                line.src_prefix = Some(format!("2001:db8:{i:x}::/48").parse().unwrap());
                Ipv6AccessList {
                    name: format!("ACL6_SHARED_{i:02}"),
                    lines: vec![line],
                }
            })
            .collect();

        let (mut devices, store) = build_and_intern(
            500,
            |i| format!("rtr-{i:04}"),
            |idx, model| {
                let pol = model.policy_mut();
                for rp in &shared_policies {
                    pol.route_policies.insert_val(rp.name.clone(), rp.clone());
                }
                for cl in &shared_communities {
                    pol.community_lists.insert_val(cl.name.clone(), cl.clone());
                }
                for pl in &shared_prefixes {
                    pol.prefix_lists.insert_val(pl.name.clone(), pl.clone());
                }
                // 1 unique loopback prefix-list per router!
                let o2 = u8::try_from(idx / 256).unwrap();
                let o3 = u8::try_from(idx % 256).unwrap();
                pol.prefix_lists.insert_val(
                    "LO0_SELF",
                    PrefixList {
                        name: "LO0_SELF".to_string(),
                        entries: vec![PrefixListEntry {
                            sequence: Some(10),
                            action: AclAction::Permit,
                            prefix: format!("192.0.{o2}.{o3}/32").parse().unwrap(),
                            min_prefix_len: None,
                            max_prefix_len: None,
                        }],
                    },
                );
                let sec = model.security_mut();
                for acl in &shared_v4_acls {
                    sec.ipv4_acls.insert_val(acl.name.clone(), acl.clone());
                }
                for acl in &shared_v6_acls {
                    sec.ipv6_acls.insert_val(acl.name.clone(), acl.clone());
                }
            },
        );

        // Verify cohort overlay sharing on both PolicyCatalog and SecurityConfig.
        assert!(devices["rtr-0000"].neutral.policy.prefix_lists.is_overlay());
        assert!(devices["rtr-0499"].neutral.policy.prefix_lists.is_overlay());
        assert!(Arc::ptr_eq(
            devices["rtr-0000"]
                .neutral
                .policy
                .prefix_lists
                .base_arc()
                .unwrap(),
            devices["rtr-0499"]
                .neutral
                .policy
                .prefix_lists
                .base_arc()
                .unwrap(),
        ));
        assert!(Arc::ptr_eq(
            &devices["rtr-0000"].neutral.policy.route_policies["RP_SHARED_00"],
            &devices["rtr-0499"].neutral.policy.route_policies["RP_SHARED_00"],
        ));
        assert!(Arc::ptr_eq(
            &sec(&devices, "rtr-0000").ipv4_acls["ACL4_SHARED_00"],
            &sec(&devices, "rtr-0499").ipv4_acls["ACL4_SHARED_00"],
        ));
        assert!(sec(&devices, "rtr-0499").ipv4_acls.is_overlay());

        // Verify >= 98% deduplication across 500 routers * 71 entries = 35,500 bindings vs 570 unique.
        let stats = store.memory_stats();
        assert_eq!(stats.unique_route_policies, 20);
        assert_eq!(stats.total_route_policy_bindings, 10_000);
        assert_eq!(stats.unique_community_lists, 15);
        assert_eq!(stats.total_community_list_bindings, 7_500);
        assert_eq!(stats.unique_prefix_lists, 515); // 15 shared + 500 unique LO0_SELF
        assert_eq!(stats.total_prefix_list_bindings, 8_000);
        let total_unique =
            stats.unique_route_policies + stats.unique_community_lists + stats.unique_prefix_lists;
        let total_bindings = stats.total_route_policy_bindings
            + stats.total_community_list_bindings
            + stats.total_prefix_list_bindings;
        assert!(
            total_unique * 100 <= total_bindings * 3,
            "expected >= 97% dedup across policy catalog ({total_unique}/{total_bindings})"
        );
        // Combined with ACLs (20 unique / 10_000 bindings): 570 / 35_500 = 1.6% -> 98.4% dedup!
        assert!(stats.policy_cohort_bases >= 3);
        assert!(stats.acl_cohort_bases >= 2);

        // Verify NeutralConfig::shrink_to_fit() preserves is_overlay() == true!
        devices.get_mut("rtr-0499").unwrap().neutral.shrink_to_fit();
        assert!(
            devices["rtr-0499"].neutral.policy.prefix_lists.is_overlay(),
            "shrink_to_fit must never materialize PolicyCatalog cohort overlays"
        );
        assert!(
            sec(&devices, "rtr-0499").ipv4_acls.is_overlay(),
            "shrink_to_fit must never materialize SecurityConfig cohort overlays"
        );

        // Verify SnapshotAclCache shares cohort bases and serves lookups.
        let mut acl_cache = SnapshotAclCache::new();
        acl_cache.intern_devices(&devices);
        let acl_stats = acl_cache.memory_stats();
        assert_eq!(acl_stats.unique_ipv4_acls, 10);
        assert_eq!(acl_stats.unique_ipv6_acls, 10);
        assert_eq!(acl_stats.total_bindings, 10_000);
        let a0 = acl_cache.get_ipv4("rtr-0000", "ACL4_SHARED_00").unwrap();
        let a499 = acl_cache.get_ipv4("rtr-0499", "ACL4_SHARED_00").unwrap();
        assert!(Arc::ptr_eq(a0, a499));
    }

    #[test]
    fn policy_and_acl_field_hashers_detect_single_field_mutations() {
        use hier_config_ir::{AclLine, Ipv6AclLine};

        let pl = PrefixList {
            name: "PL".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "10.0.0.0/8".parse().unwrap(),
                min_prefix_len: Some(16),
                max_prefix_len: Some(24),
            }],
        };
        assert_hash_changes(&pl, hash_prefix_list, "max_prefix_len", |m| {
            m.entries[0].max_prefix_len = Some(25);
        });
        assert_hash_changes(&pl, hash_prefix_list, "action", |m| {
            m.entries[0].action = AclAction::Deny;
        });

        let cl = CommunityList {
            name: "CL".to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["65001:100".to_string()],
            }],
        };
        assert_hash_changes(&cl, hash_community_list, "expanded", |m| m.expanded = true);
        assert_hash_changes(&cl, hash_community_list, "communities", |m| {
            m.entries[0].communities.push("65001:200".to_string());
        });

        let apl = AsPathAccessList {
            name: "AS".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^65001_".to_string(),
            }],
        };
        assert_hash_changes(&apl, hash_as_path_access_list, "regex", |m| {
            m.entries[0].regex = "^65002_".to_string();
        });

        let cond = RouteExistenceCondition {
            name: "C1".to_string(),
            prefix: "0.0.0.0/0".parse().unwrap(),
            vrf: "default".to_string(),
        };
        assert_hash_changes(&cond, hash_route_existence_condition, "vrf", |m| {
            m.vrf = "VRF_A".to_string();
        });

        let ag = ApplicationGroup {
            name: "WEB".to_string(),
            members: vec!["HTTP".to_string()],
        };
        assert_hash_changes(&ag, hash_application_group, "members", |m| {
            m.members.push("HTTPS".to_string());
        });

        let rp = RoutePolicy {
            name: "RP".to_string(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        };
        assert_hash_changes(&rp, hash_route_policy, "set_local_preference", |m| {
            m.statements[0].set_local_preference = Some(200);
        });
        assert_hash_changes(&rp, hash_route_policy, "on_match", |m| {
            m.statements[0].on_match = TermFlow::NextPolicy {
                match_original: true,
            };
        });
        assert_hash_changes(&rp, hash_route_policy, "set_metric_op", |m| {
            m.statements[0].set_metric_op = Some(MetricOp::Add(10));
        });

        let acl4 = IpAccessList {
            name: "ACL4".to_string(),
            lines: vec![AclLine::new(AclAction::Permit)],
        };
        assert_hash_changes(&acl4, hash_ip_access_list, "tracked", |m| {
            m.lines[0].tracked = true;
        });
        assert_hash_changes(&acl4, hash_ip_access_list, "dscps", |m| {
            m.lines[0].dscps.push(46);
        });

        let acl6 = Ipv6AccessList {
            name: "ACL6".to_string(),
            lines: vec![Ipv6AclLine::new(AclAction::Permit)],
        };
        assert_hash_changes(&acl6, hash_ipv6_access_list, "src_object_group", |m| {
            m.lines[0].src_object_group = Some("V6_GRP".to_string());
        });
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn fleet_policy_store_deduplicates_vendor_ext_switching_services_l2_and_protocols() {
        use hier_config_ir::{
            InterfaceConfig, NacUserRole, NeutralVlan, PlatformExtensionData, StpInterfaceConfig,
        };

        let mut devices: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
        for idx in 0..8 {
            let mut model = NeutralConfig::new();
            model.set_hostname(format!("sw-{idx:02}"));
            model.switching_mut().vlans.insert(
                10,
                NeutralVlan {
                    name: Some("USERS".to_string()),
                    ..NeutralVlan::new(10)
                },
            );
            model.switching_mut().vlans.insert(
                20,
                NeutralVlan {
                    name: Some("VOICE".to_string()),
                    ..NeutralVlan::new(20)
                },
            );
            model.services_mut().nac_global_enabled = true;
            model.services_mut().nac_user_roles.insert(
                "CORP_USER".to_string(),
                NacUserRole {
                    name: "CORP_USER".to_string(),
                    vlan_id: Some(10),
                    ..NacUserRole::default()
                },
            );
            for port in 1..=4 {
                let mut iface = InterfaceConfig::new(format!("Ethernet1/{port}"))
                    .with_switchport_mode(SwitchportMode::Access)
                    .with_access_vlan(10);
                iface.protocols_mut().stp = Some(StpInterfaceConfig {
                    portfast: true,
                    bpdu_guard: true,
                    ..StpInterfaceConfig::default()
                });
                model.interfaces.insert(iface.name.to_string(), iface);
            }
            let mut dev = NeutralDeviceConfig::from_model(model);
            let mut ext = PlatformExtensionData::default();
            ext.features.insert("bgp".to_string());
            ext.system_jumbomtu = Some(9216);
            dev.vendor_ext = Some(Arc::new(VendorExtension::CiscoIos(ext)));
            devices.insert(format!("sw-{idx:02}"), dev);
        }

        // Add one device with distinct sub-structs to ensure no false aliasing.
        let mut diff_model = NeutralConfig::new();
        diff_model
            .switching_mut()
            .vlans
            .insert(99, NeutralVlan::new(99));
        let mut diff_iface = InterfaceConfig::new("Ethernet1/1")
            .with_switchport_mode(SwitchportMode::Access)
            .with_access_vlan(99);
        diff_iface.protocols_mut().snmp_trap_link_status = Some(false);
        diff_model
            .interfaces
            .insert(diff_iface.name.to_string(), diff_iface);
        let mut diff_dev = NeutralDeviceConfig::from_model(diff_model);
        let diff_ext = PlatformExtensionData {
            system_jumbomtu: Some(1500),
            ..PlatformExtensionData::default()
        };
        diff_dev.vendor_ext = Some(Arc::new(VendorExtension::CiscoIos(diff_ext)));
        devices.insert("sw-diff".to_string(), diff_dev);

        let mut store = FleetPolicyStore::new();
        store.intern_devices_in_place(&mut devices);

        let d0 = &devices["sw-00"];
        let d7 = &devices["sw-07"];
        let dd = &devices["sw-diff"];

        assert!(Arc::ptr_eq(
            d0.vendor_ext.as_ref().unwrap(),
            d7.vendor_ext.as_ref().unwrap(),
        ));
        assert!(!Arc::ptr_eq(
            d0.vendor_ext.as_ref().unwrap(),
            dd.vendor_ext.as_ref().unwrap(),
        ));

        assert!(Arc::ptr_eq(
            d0.neutral.switching.as_ref().unwrap(),
            d7.neutral.switching.as_ref().unwrap(),
        ));
        assert!(!Arc::ptr_eq(
            d0.neutral.switching.as_ref().unwrap(),
            dd.neutral.switching.as_ref().unwrap(),
        ));

        assert!(Arc::ptr_eq(
            d0.neutral.services.as_ref().unwrap(),
            d7.neutral.services.as_ref().unwrap(),
        ));

        let i0_1 = &d0.neutral.interfaces["Ethernet1/1"];
        let i0_4 = &d0.neutral.interfaces["Ethernet1/4"];
        let i7_1 = &d7.neutral.interfaces["Ethernet1/1"];
        let diff_iface_1 = &dd.neutral.interfaces["Ethernet1/1"];
        assert!(Arc::ptr_eq(
            i0_1.l2.as_ref().unwrap(),
            i0_4.l2.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            i0_1.l2.as_ref().unwrap(),
            i7_1.l2.as_ref().unwrap()
        ));
        assert!(!Arc::ptr_eq(
            i0_1.l2.as_ref().unwrap(),
            diff_iface_1.l2.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            i0_1.protocols.as_ref().unwrap(),
            i7_1.protocols.as_ref().unwrap(),
        ));
        assert!(!Arc::ptr_eq(
            i0_1.protocols.as_ref().unwrap(),
            diff_iface_1.protocols.as_ref().unwrap(),
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn compact_intern_tables_frees_transient_maps_while_preserving_arcs_and_stats() {
        use crate::NetworkSnapshot;
        use hier_config_ir::{AclLine, InterfaceConfig, NeutralVlan, PlatformExtensionData};

        let mut acl = IpAccessList {
            name: "EDGE_IN".to_string(),
            lines: vec![AclLine::new(AclAction::Permit)],
        };
        acl.lines[0].sequence = Some(10);
        let net_grp = make_net_group("CORP", [10, 0, 0, 0], 8);

        let batch: Vec<(String, NeutralDeviceConfig)> = (0..6)
            .map(|idx| {
                let mut model = NeutralConfig::new();
                model.set_hostname(format!("r-{idx}"));
                model.switching_mut().vlans.insert(10, NeutralVlan::new(10));
                model.services_mut().nac_global_enabled = true;
                let iface = InterfaceConfig::new("Ethernet1")
                    .with_switchport_mode(SwitchportMode::Access)
                    .with_access_vlan(10);
                model.interfaces.insert(iface.name.to_string(), iface);
                let sec = model.security_mut();
                sec.ipv4_acls.insert_val("EDGE_IN", acl.clone());
                sec.network_object_groups
                    .insert("CORP".to_string(), Arc::new(net_grp.clone()));
                sec.zone_policies.push(Arc::new(ZonePolicyRule::new(
                    "ALLOW_CORP",
                    AclAction::Permit,
                )));
                let mut dev = NeutralDeviceConfig::from_model(model);
                let ext = PlatformExtensionData {
                    system_jumbomtu: Some(9216),
                    ..PlatformExtensionData::default()
                };
                dev.vendor_ext = Some(Arc::new(VendorExtension::CiscoIos(ext)));
                (format!("r-{idx}"), dev)
            })
            .collect();

        // Also test direct FleetPolicyStore + SnapshotAclCache transient map clearing.
        let mut store = FleetPolicyStore::new();
        let mut map: BTreeMap<String, NeutralDeviceConfig> = batch.iter().cloned().collect();
        store.intern_devices_in_place(&mut map);
        let store_stats_before = store.memory_stats();
        assert!(!store.strings.is_empty());
        assert!(!store.object_groups.is_empty());
        assert!(!store.vendor_exts.is_empty());
        assert!(!store.switching_configs.is_empty());
        assert!(!store.service_configs.is_empty());
        assert!(!store.switchport_configs.is_empty());

        let sc_before = Arc::strong_count(map["r-0"].vendor_ext.as_ref().unwrap());
        store.compact_intern_tables();
        assert!(store.strings.is_empty());
        assert!(store.str_sets.is_empty());
        assert!(store.object_groups.is_empty());
        assert!(store.service_groups.is_empty());
        assert!(store.zone_policy_rules.is_empty());
        assert!(store.application_groups.is_empty());
        assert!(store.ipv4_acls.is_empty());
        assert!(store.ipv6_acls.is_empty());
        assert!(store.l2_acls.is_empty());
        assert!(store.prefix_lists.is_empty());
        assert!(store.community_lists.is_empty());
        assert!(store.as_path_lists.is_empty());
        assert!(store.route_policies.is_empty());
        assert!(store.route_conditions.is_empty());
        assert!(store.policy_catalogs.is_empty());
        assert!(store.management_configs.is_empty());
        assert!(store.vendor_exts.is_empty());
        assert!(store.switching_configs.is_empty());
        assert!(store.service_configs.is_empty());
        assert!(store.switchport_configs.is_empty());
        assert!(store.interface_protocols.is_empty());
        assert_eq!(store.memory_stats(), store_stats_before);
        // Strong count drops by 1 when the store releases its transient lookup reference.
        assert_eq!(
            Arc::strong_count(map["r-0"].vendor_ext.as_ref().unwrap()),
            sc_before - 1
        );

        let mut acl_cache = SnapshotAclCache::new();
        acl_cache.intern_devices(&map);
        let acl_stats_before = acl_cache.memory_stats();
        assert!(!acl_cache.ipv4_ptr_memo.is_empty());
        acl_cache.compact_intern_tables();
        assert!(acl_cache.ipv4_ptr_memo.is_empty());
        assert!(acl_cache.ipv6_ptr_memo.is_empty());
        assert!(acl_cache.ipv4_base_memo.is_empty());
        assert!(acl_cache.ipv6_base_memo.is_empty());
        assert_eq!(acl_cache.memory_stats(), acl_stats_before);
        assert!(acl_cache.get_ipv4("r-0", "EDGE_IN").is_some());

        // End-to-end NetworkSnapshot::compact_intern_tables() check.
        let mut snap = NetworkSnapshot::new();
        snap.insert_devices(batch);
        let pol_before = snap.policy_memory_stats();
        let acl_before = snap.acl_memory_stats();
        snap.compact_intern_tables();
        assert_eq!(snap.policy_memory_stats(), pol_before);
        assert_eq!(snap.acl_memory_stats(), acl_before);
        let d0 = snap.device("r-0").unwrap();
        let d5 = snap.device("r-5").unwrap();
        assert!(Arc::ptr_eq(
            d0.vendor_ext.as_ref().unwrap(),
            d5.vendor_ext.as_ref().unwrap(),
        ));
        assert!(Arc::ptr_eq(
            d0.neutral.switching.as_ref().unwrap(),
            d5.neutral.switching.as_ref().unwrap(),
        ));
        assert!(Arc::ptr_eq(
            d0.neutral.services.as_ref().unwrap(),
            d5.neutral.services.as_ref().unwrap(),
        ));
        assert!(Arc::ptr_eq(
            d0.neutral.interfaces["Ethernet1"].l2.as_ref().unwrap(),
            d5.neutral.interfaces["Ethernet1"].l2.as_ref().unwrap(),
        ));
        assert!(Arc::ptr_eq(&d0.neutral.routing, &d5.neutral.routing));
        assert!(Arc::ptr_eq(
            d0.neutral.security.as_ref().unwrap(),
            d5.neutral.security.as_ref().unwrap(),
        ));
        assert!(snap.interned_ipv4_acl("r-0", "EDGE_IN").is_some());
    }

    #[test]
    fn pass3_interns_routing_security_and_shrinks_before_canonical_store() {
        let mut og = NetworkObjectGroup::new("CORP");
        og.push_prefix(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16).unwrap());
        og.extra_mut().extra_prefixes.reserve(32);
        og.push_prefix(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16).unwrap());

        let mut rule = ZonePolicyRule::new("ALLOW_CORP", AclAction::Permit);
        rule.extras_mut().src_prefixes.reserve(16);
        rule.extras_mut().src_prefixes.push(IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16).unwrap(),
        ));

        let (mut devices, mut store) = build_and_intern(
            4,
            |i| format!("sw-{i}"),
            |_, model| {
                let mut iface = hier_config_ir::InterfaceConfig::new("GigabitEthernet0/1")
                    .with_description("Uplink")
                    .with_ingress_ipv4_acl("EDGE_IN");
                iface.services_mut().voice_vlan = Some(100);
                model.interfaces.insert(iface.name.to_string(), iface);
                let s = model.security_mut();
                s.network_object_groups
                    .insert("CORP".to_owned(), Arc::new(og.clone()));
                s.zone_policies.push(Arc::new(rule.clone()));
            },
        );

        // Canonical SecurityConfig and RoutingConfig are pointer-shared across identical devices.
        assert!(Arc::ptr_eq(
            &devices["sw-0"].neutral.routing,
            &devices["sw-3"].neutral.routing,
        ));
        assert!(Arc::ptr_eq(
            devices["sw-0"].neutral.security.as_ref().unwrap(),
            devices["sw-3"].neutral.security.as_ref().unwrap(),
        ));
        // Interface name, description, security, and services are pointer-shared across devices.
        let if0 = &devices["sw-0"].neutral.interfaces["GigabitEthernet0/1"];
        let if3 = &devices["sw-3"].neutral.interfaces["GigabitEthernet0/1"];
        assert!(if0.name.ptr_eq(&if3.name));
        assert!(
            if0.description
                .as_ref()
                .unwrap()
                .ptr_eq(if3.description.as_ref().unwrap())
        );
        assert!(Arc::ptr_eq(
            if0.security.as_ref().unwrap(),
            if3.security.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            if0.services.as_ref().unwrap(),
            if3.services.as_ref().unwrap()
        ));

        // Canonical NetworkObjectGroup and ZonePolicyRule had excess capacity shrunk before storing.
        let stored_og = &sec(&devices, "sw-0").network_object_groups["CORP"];
        let og_extra = stored_og.extra.as_deref().unwrap();
        assert_eq!(
            og_extra.extra_prefixes.capacity(),
            og_extra.extra_prefixes.len()
        );
        let stored_rule = &devices["sw-0"].neutral.zone_policies()[0];
        let rule_extras = stored_rule.extras.as_deref().unwrap();
        assert_eq!(
            rule_extras.src_prefixes.capacity(),
            rule_extras.src_prefixes.len()
        );

        // Copy-on-write mutation via security_mut() isolates sw-0 from sw-3.
        devices
            .get_mut("sw-0")
            .unwrap()
            .neutral
            .security_mut()
            .zone_policies
            .clear();
        assert!(devices["sw-0"].neutral.zone_policies().is_empty());
        assert_eq!(devices["sw-3"].neutral.zone_policies().len(), 1);

        // Compaction clears routing_configs and security_configs lookup tables too.
        store.compact_intern_tables();
        assert!(store.routing_configs.is_empty());
        assert!(store.security_configs.is_empty());
    }
}
