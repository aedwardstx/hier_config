//! Security, packet filtering, NAT, and stateful firewall domain (`SecurityConfig`).

use crate::catalog::CatalogMap;
use crate::firewall::{
    ApplicationGroup, FirewallSessionConfig, SecurityZone, WebfilterProfile, ZonePolicyRule,
};
use crate::policy_fwd::{NatPool, NatRule, NetworkObjectGroup, ServiceObjectGroup};
use crate::schema::{IpAccessList, Ipv6AccessList};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Device-level packet filtering, object groups, NAT, and stateful zone-firewall configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Configured IPv4 ACLs keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub ipv4_acls: CatalogMap<IpAccessList>,
    /// Configured IPv6 ACLs keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub ipv6_acls: CatalogMap<Ipv6AccessList>,
    /// Configured L2 / ethernet-switching ACLs keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub l2_acls: CatalogMap<IpAccessList>,
    /// Configured IPv4 network object-groups keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub network_object_groups: CatalogMap<NetworkObjectGroup>,
    /// Configured service object-groups keyed by name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub service_object_groups: CatalogMap<ServiceObjectGroup>,
    /// Configured NAT address pools keyed by name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub nat_pools: BTreeMap<String, NatPool>,
    /// Configured ordered NAT translation rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nat_rules: Vec<NatRule>,
    /// Named security zones keyed by canonical zone name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub security_zones: BTreeMap<String, SecurityZone>,
    /// Named firewall application/service groups keyed by group name (content-addressable via [`Arc`]).
    #[serde(
        default,
        skip_serializing_if = "CatalogMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_catalog_map"
    )]
    pub application_groups: CatalogMap<ApplicationGroup>,
    /// Ordered zone-to-zone firewall policy rules (per-rule content-addressable via [`Arc`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zone_policies: Vec<Arc<ZonePolicyRule>>,
    /// Named L7 webfilter / URL-filter profiles keyed by profile name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub webfilter_profiles: BTreeMap<String, WebfilterProfile>,
    /// Device-level stateful firewall session tracking configuration.
    #[serde(default, skip_serializing_if = "FirewallSessionConfig::is_default")]
    pub firewall_sessions: FirewallSessionConfig,
}

impl SecurityConfig {
    /// Returns `true` when all security fields are empty/default.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ipv4_acls.is_empty()
            && self.ipv6_acls.is_empty()
            && self.l2_acls.is_empty()
            && self.network_object_groups.is_empty()
            && self.service_object_groups.is_empty()
            && self.nat_pools.is_empty()
            && self.nat_rules.is_empty()
            && self.security_zones.is_empty()
            && self.application_groups.is_empty()
            && self.zone_policies.is_empty()
            && self.webfilter_profiles.is_empty()
            && self.firewall_sessions.is_default()
    }

    /// Shrinks internal collection capacities to fit without materializing
    /// shared cohort overlays.
    pub fn shrink_to_fit(&mut self) {
        self.ipv4_acls.shrink_unshared(|acl| {
            acl.lines.shrink_to_fit();
            for line in &mut acl.lines {
                line.src_ports.shrink_to_fit();
                line.dst_ports.shrink_to_fit();
                line.dscps.shrink_to_fit();
            }
        });
        self.ipv6_acls.shrink_unshared(|acl| {
            acl.lines.shrink_to_fit();
            for line in &mut acl.lines {
                line.src_ports.shrink_to_fit();
                line.dst_ports.shrink_to_fit();
                line.dscps.shrink_to_fit();
            }
        });
        self.l2_acls.shrink_unshared(|acl| {
            acl.lines.shrink_to_fit();
            for line in &mut acl.lines {
                line.src_ports.shrink_to_fit();
                line.dst_ports.shrink_to_fit();
                line.dscps.shrink_to_fit();
            }
        });
        self.network_object_groups.shrink_unshared(|g| {
            g.name.shrink_to_fit();
            g.prefixes.shrink_to_fit();
            g.ipv6_prefixes.shrink_to_fit();
            g.fqdns.shrink_to_fit();
            for s in &mut g.fqdns {
                s.shrink_to_fit();
            }
            g.nested_groups.shrink_to_fit();
            for s in &mut g.nested_groups {
                s.shrink_to_fit();
            }
        });
        self.service_object_groups.shrink_unshared(|g| {
            g.entries.shrink_to_fit();
            for entry in &mut g.entries {
                entry.src_ports.shrink_to_fit();
                entry.dst_ports.shrink_to_fit();
            }
            g.nested_groups.shrink_to_fit();
        });
        self.nat_rules.shrink_to_fit();
        self.application_groups.shrink_unshared(|group| {
            group.members.shrink_to_fit();
        });
        self.zone_policies.shrink_to_fit();
        for rule_arc in &mut self.zone_policies {
            if let Some(rule) = Arc::get_mut(rule_arc) {
                rule.name.shrink_to_fit();
                rule.src_prefixes.shrink_to_fit();
                rule.dst_prefixes.shrink_to_fit();
                rule.ip_protocols.shrink_to_fit();
                rule.dst_ports.shrink_to_fit();
                rule.match_ipv4_acls.shrink_to_fit();
                rule.match_ipv6_acls.shrink_to_fit();
            }
        }
    }
}
