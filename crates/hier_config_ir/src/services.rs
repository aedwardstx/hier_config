//! Network services domain (`ServiceConfig`).

use crate::load_balancer::{LoadBalancerPool, VirtualServer};
use crate::nac::NacUserRole;
use crate::qos::{QosClassMap, QosPolicyMap};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Device-level network services: load balancing, `QoS` classification, and NAC.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    /// Configured load-balancer backend pools keyed by pool name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub lb_pools: BTreeMap<String, LoadBalancerPool>,
    /// Configured load-balancer virtual servers (VIPs) keyed by virtual-server name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub virtual_servers: BTreeMap<String, VirtualServer>,
    /// `QoS` traffic classification maps (`class-map`, #1835).
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub qos_class_maps: BTreeMap<String, QosClassMap>,
    /// `QoS` traffic policy maps (`policy-map`) keyed by policy-map name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub qos_policy_maps: BTreeMap<String, QosPolicyMap>,
    /// Whether global 802.1X / NAC authentication is enabled on the device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nac_global_enabled: bool,
    /// Whether AAA authorization user-roles are globally enabled (`aaa authorization user-role enable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nac_user_roles_enabled: bool,
    /// Named AAA authorization user roles keyed by role name.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "crate::primitives::deserialize_keyed_btree_map"
    )]
    pub nac_user_roles: BTreeMap<String, NacUserRole>,
}

impl ServiceConfig {
    /// Returns `true` when all service fields are empty/unset.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lb_pools.is_empty()
            && self.virtual_servers.is_empty()
            && self.qos_class_maps.is_empty()
            && self.qos_policy_maps.is_empty()
            && !self.nac_global_enabled
            && !self.nac_user_roles_enabled
            && self.nac_user_roles.is_empty()
    }

    /// Shrinks internal collection capacities to fit.
    pub fn shrink_to_fit(&mut self) {
        for pool in self.lb_pools.values_mut() {
            pool.members.shrink_to_fit();
        }
        for vs in self.virtual_servers.values_mut() {
            vs.snat_pool_ips.shrink_to_fit();
        }
        for cm in self.qos_class_maps.values_mut() {
            cm.clauses.shrink_to_fit();
        }
        for pm in self.qos_policy_maps.values_mut() {
            pm.classes.shrink_to_fit();
        }
    }
}
