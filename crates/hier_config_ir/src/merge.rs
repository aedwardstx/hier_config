//! AVD-style hierarchical deep-merge for [`NeutralConfig`] (`fabric -> pod -> rack -> leaf`).
//!
//! Preserves algebraic invariants:
//! - Right identity: `a.merge(&NeutralConfig::default()) == a`
//! - Left identity: `NeutralConfig::default().merge(&a) == a`
//! - Associativity: `(a.merge(&b)).merge(&c) == a.merge(&(b.merge(&c)))`
//! - `Arc::ptr_eq` fast paths avoid cloning unchanged `Arc<PolicyCatalog>` and
//!   `Arc<ManagementConfig>` subtrees.

use crate::eigrp_rip::{EigrpProcess, RipProcess};
use crate::evpn::FirstHopRedundancyGroup;
use crate::interface::{
    InterfaceConfig, InterfaceProtocols, InterfaceSecurityConfig, Layer3InterfaceConfig,
    SwitchportConfig,
};
use crate::ipv6_routing::{BgpIpv6Neighbor, BgpIpv6UnicastConfig, Ospfv3Process};
use crate::isis::IsisProcess;
use crate::management::ManagementConfig;
use crate::multicast::{
    EvpnMulticastConfig, MbgpConfig, MplsMulticastConfig, MulticastConfig, MvpnBgpConfig,
    VrfMulticastConfig,
};
use crate::overlays::OverlayTeConfig;
use crate::routing::{
    BgpInterfaceNeighbor, BgpNeighbor, BgpPeerGroup, BgpProcess, OspfArea, OspfProcess,
    PolicyCatalog, RoutingConfig,
};
use crate::schema::{InterfaceServicesConfig, NeutralConfig, NeutralVlan, NeutralVrf};
use crate::security::SecurityConfig;
use crate::services::ServiceConfig;
use crate::switching::SwitchingConfig;
use crate::system::SystemIdentity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

/// Strategy for merging ordered list domains (`static_routes`, `nat_rules`,
/// `zone_policies`, IP address lists, etc.) during [`NeutralConfig::merge_with_opts`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListMergePolicy {
    /// Append items from `overlay` that are not already present in `base` (default).
    #[default]
    AppendUnique,
    /// Replace `base` list entirely when `overlay` list is non-empty.
    Replace,
}

/// Options controlling [`NeutralConfig::merge_with_opts`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MergeOptions {
    /// Strategy applied when merging list-typed fields.
    #[serde(default)]
    pub list_policy: ListMergePolicy,
    /// Interface names to remove from the merged config (subtractive tombstones).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub remove_interfaces: BTreeSet<String>,
    /// VRF names to remove from the merged config (subtractive tombstones).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub remove_vrfs: BTreeSet<String>,
    /// VLAN IDs to remove from `switching.vlans` in the merged config.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub remove_vlans: BTreeSet<u16>,
    /// `(vrf, peer_ip)` BGP neighbors to remove from `routing.bgp_processes`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub remove_bgp_neighbors: BTreeSet<(String, IpAddr)>,
    /// Explicit path-keyed boolean overrides (e.g. `true -> false` overrides on monotonic flags).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bool_overrides: BTreeMap<String, bool>,
}

impl MergeOptions {
    /// Creates [`MergeOptions`] with the given [`ListMergePolicy`].
    #[must_use]
    pub const fn with_list_policy(list_policy: ListMergePolicy) -> Self {
        Self {
            list_policy,
            remove_interfaces: BTreeSet::new(),
            remove_vrfs: BTreeSet::new(),
            remove_vlans: BTreeSet::new(),
            remove_bgp_neighbors: BTreeSet::new(),
            bool_overrides: BTreeMap::new(),
        }
    }

    /// Adds an interface name to [`Self::remove_interfaces`].
    #[must_use]
    pub fn without_interface(mut self, name: impl Into<String>) -> Self {
        self.remove_interfaces.insert(name.into());
        self
    }

    /// Adds a VRF name to [`Self::remove_vrfs`].
    #[must_use]
    pub fn without_vrf(mut self, name: impl Into<String>) -> Self {
        self.remove_vrfs.insert(name.into());
        self
    }

    /// Adds a VLAN ID to [`Self::remove_vlans`].
    #[must_use]
    pub fn without_vlan(mut self, vlan_id: u16) -> Self {
        self.remove_vlans.insert(vlan_id);
        self
    }

    /// Adds a `(vrf, peer_ip)` BGP neighbor tombstone to [`Self::remove_bgp_neighbors`].
    #[must_use]
    pub fn without_bgp_neighbor(mut self, vrf: impl Into<String>, peer_ip: IpAddr) -> Self {
        self.remove_bgp_neighbors.insert((vrf.into(), peer_ip));
        self
    }

    /// Records an explicit path-keyed boolean override (`true -> false` or `false -> true`).
    #[must_use]
    pub fn with_bool_override(mut self, path: impl Into<String>, value: bool) -> Self {
        self.bool_overrides.insert(path.into(), value);
        self
    }
}

fn merge_vec<T: Clone + PartialEq>(base: &[T], overlay: &[T], policy: ListMergePolicy) -> Vec<T> {
    if overlay.is_empty() {
        return base.to_vec();
    }
    if base.is_empty() {
        return overlay.to_vec();
    }
    match policy {
        ListMergePolicy::Replace => overlay.to_vec(),
        ListMergePolicy::AppendUnique => {
            let mut out = base.to_vec();
            for item in overlay {
                if !out.contains(item) {
                    out.push(item.clone());
                }
            }
            out
        }
    }
}

fn merge_map_replace<K: Clone + Ord, V: Clone>(
    base: &BTreeMap<K, V>,
    overlay: &BTreeMap<K, V>,
) -> BTreeMap<K, V> {
    if overlay.is_empty() {
        return base.clone();
    }
    if base.is_empty() {
        return overlay.clone();
    }
    let mut out = base.clone();
    for (k, v) in overlay {
        out.insert(k.clone(), v.clone());
    }
    out
}

fn merge_map_deep<K: Clone + Ord, V: Clone, F>(
    base: &BTreeMap<K, V>,
    overlay: &BTreeMap<K, V>,
    merge_fn: F,
) -> BTreeMap<K, V>
where
    F: Fn(&V, &V) -> V,
{
    if overlay.is_empty() {
        return base.clone();
    }
    if base.is_empty() {
        return overlay.clone();
    }
    let mut out = base.clone();
    for (k, ov) in overlay {
        let merged = out.get(k).map_or_else(|| ov.clone(), |bv| merge_fn(bv, ov));
        out.insert(k.clone(), merged);
    }
    out
}

fn merge_opt_box<T: Clone, F>(base: Option<&T>, overlay: Option<&T>, merge_fn: F) -> Option<Box<T>>
where
    F: FnOnce(&T, &T) -> T,
{
    match (base, overlay) {
        (None, None) => None,
        (Some(b), None) => Some(Box::new(b.clone())),
        (None, Some(o)) => Some(Box::new(o.clone())),
        (Some(b), Some(o)) => Some(Box::new(merge_fn(b, o))),
    }
}

fn merge_system(base: &SystemIdentity, overlay: &SystemIdentity) -> SystemIdentity {
    SystemIdentity {
        hostname: overlay.hostname.clone().or_else(|| base.hostname.clone()),
        device_role: overlay.device_role.or(base.device_role),
        ip_forwarding: overlay.ip_forwarding.or(base.ip_forwarding),
    }
}

fn merge_vrf(base: &NeutralVrf, overlay: &NeutralVrf) -> NeutralVrf {
    let mut import_rts = base.import_route_targets.clone();
    import_rts.extend(overlay.import_route_targets.iter().cloned());
    let mut export_rts = base.export_route_targets.clone();
    export_rts.extend(overlay.export_route_targets.iter().cloned());
    NeutralVrf {
        name: if overlay.name.is_empty() {
            base.name.clone()
        } else {
            overlay.name.clone()
        },
        description: overlay
            .description
            .clone()
            .or_else(|| base.description.clone()),
        route_distinguisher: overlay
            .route_distinguisher
            .clone()
            .or_else(|| base.route_distinguisher.clone()),
        import_route_targets: import_rts,
        export_route_targets: export_rts,
        max_ecmp_paths: overlay.max_ecmp_paths.or(base.max_ecmp_paths),
        leak_policy: overlay
            .leak_policy
            .clone()
            .or_else(|| base.leak_policy.clone()),
        ipv4_routing: overlay.ipv4_routing.or(base.ipv4_routing),
        ipv6_routing: overlay.ipv6_routing.or(base.ipv6_routing),
    }
}

fn merge_l2(base: &SwitchportConfig, overlay: &SwitchportConfig) -> SwitchportConfig {
    let mut allowed = base.allowed_vlans.clone();
    allowed.extend(overlay.allowed_vlans.iter());
    SwitchportConfig {
        mode: overlay.mode.or(base.mode),
        access_vlan: overlay.access_vlan.or(base.access_vlan),
        native_vlan: overlay.native_vlan.or(base.native_vlan),
        allowed_vlans: allowed,
        vlan_rewrite: overlay.vlan_rewrite.or(base.vlan_rewrite),
    }
}

fn merge_l3(
    base: &Layer3InterfaceConfig,
    overlay: &Layer3InterfaceConfig,
    policy: ListMergePolicy,
) -> Layer3InterfaceConfig {
    Layer3InterfaceConfig {
        vrf: overlay.vrf.clone().or_else(|| base.vrf.clone()),
        ipv4_addresses: merge_vec(&base.ipv4_addresses, &overlay.ipv4_addresses, policy),
        ipv6_addresses: merge_vec(&base.ipv6_addresses, &overlay.ipv6_addresses, policy),
        unnumbered_donor: overlay
            .unnumbered_donor
            .clone()
            .or_else(|| base.unnumbered_donor.clone()),
        ipv4_forwarding_enabled: base.ipv4_forwarding_enabled || overlay.ipv4_forwarding_enabled,
        local_proxy_arp: base.local_proxy_arp || overlay.local_proxy_arp,
        urpf_mode: overlay.urpf_mode.or(base.urpf_mode),
        urpf_allow_default: base.urpf_allow_default || overlay.urpf_allow_default,
        static_arp_entries: merge_vec(
            &base.static_arp_entries,
            &overlay.static_arp_entries,
            policy,
        ),
    }
}

fn merge_iface_security(
    base: &InterfaceSecurityConfig,
    overlay: &InterfaceSecurityConfig,
) -> InterfaceSecurityConfig {
    InterfaceSecurityConfig {
        ingress_ipv4_acl: overlay
            .ingress_ipv4_acl
            .clone()
            .or_else(|| base.ingress_ipv4_acl.clone()),
        egress_ipv4_acl: overlay
            .egress_ipv4_acl
            .clone()
            .or_else(|| base.egress_ipv4_acl.clone()),
        ingress_ipv6_acl: overlay
            .ingress_ipv6_acl
            .clone()
            .or_else(|| base.ingress_ipv6_acl.clone()),
        egress_ipv6_acl: overlay
            .egress_ipv6_acl
            .clone()
            .or_else(|| base.egress_ipv6_acl.clone()),
        pbr_policy: overlay
            .pbr_policy
            .clone()
            .or_else(|| base.pbr_policy.clone()),
    }
}

fn merge_keyed_vec<T, SF, MF>(
    base: &[T],
    overlay: &[T],
    policy: ListMergePolicy,
    same_key: SF,
    merge_fn: MF,
) -> Vec<T>
where
    T: Clone,
    SF: Fn(&T, &T) -> bool,
    MF: Fn(&T, &T) -> T,
{
    if overlay.is_empty() {
        return base.to_vec();
    }
    if base.is_empty() {
        return overlay.to_vec();
    }
    match policy {
        ListMergePolicy::Replace => overlay.to_vec(),
        ListMergePolicy::AppendUnique => {
            let mut out = base.to_vec();
            for ov in overlay {
                if let Some(existing) = out.iter_mut().find(|item| same_key(item, ov)) {
                    *existing = merge_fn(existing, ov);
                } else {
                    out.push(ov.clone());
                }
            }
            out
        }
    }
}

fn merge_vlan(base: &NeutralVlan, overlay: &NeutralVlan) -> NeutralVlan {
    NeutralVlan {
        id: overlay.id,
        name: overlay.name.clone().or_else(|| base.name.clone()),
        active: overlay.active.or(base.active),
        extensions: overlay
            .extensions
            .clone()
            .or_else(|| base.extensions.clone()),
    }
}

fn merge_fhrp_group(
    base: &FirstHopRedundancyGroup,
    overlay: &FirstHopRedundancyGroup,
) -> FirstHopRedundancyGroup {
    FirstHopRedundancyGroup {
        protocol: overlay.protocol,
        group_id: overlay.group_id,
        virtual_ip: overlay.virtual_ip,
        virtual_mac: overlay
            .virtual_mac
            .clone()
            .or_else(|| base.virtual_mac.clone()),
        priority: overlay.priority,
        preempt: base.preempt || overlay.preempt,
        auth: overlay.auth.clone().or_else(|| base.auth.clone()),
    }
}

fn merge_interface_services(
    base: &InterfaceServicesConfig,
    overlay: &InterfaceServicesConfig,
    policy: ListMergePolicy,
) -> InterfaceServicesConfig {
    InterfaceServicesConfig {
        dhcp_helpers: merge_vec(&base.dhcp_helpers, &overlay.dhcp_helpers, policy),
        voice_vlan: overlay.voice_vlan.or(base.voice_vlan),
        poe_enabled: overlay.poe_enabled.or(base.poe_enabled),
        speed: overlay.speed.clone().or_else(|| base.speed.clone()),
        ip_redirects: overlay.ip_redirects.or(base.ip_redirects),
        ipv6_redirects: overlay.ipv6_redirects.or(base.ipv6_redirects),
        sflow_enabled: overlay.sflow_enabled.or(base.sflow_enabled),
        loop_protect: base.loop_protect || overlay.loop_protect,
        loop_protect_vlans: overlay
            .loop_protect_vlans
            .clone()
            .or_else(|| base.loop_protect_vlans.clone()),
        qos_trust: overlay.qos_trust.clone().or_else(|| base.qos_trust.clone()),
        ipv6_enabled: base.ipv6_enabled || overlay.ipv6_enabled,
        ipv6_dhcp_mode: overlay
            .ipv6_dhcp_mode
            .clone()
            .or_else(|| base.ipv6_dhcp_mode.clone()),
        switchport_description: overlay
            .switchport_description
            .clone()
            .or_else(|| base.switchport_description.clone()),
        udld_mode: overlay.udld_mode.clone().or_else(|| base.udld_mode.clone()),
        cdp_enabled: overlay.cdp_enabled.or(base.cdp_enabled),
        flow_monitors: merge_vec(&base.flow_monitors, &overlay.flow_monitors, policy),
        service_policy_in: overlay
            .service_policy_in
            .clone()
            .or_else(|| base.service_policy_in.clone()),
        service_policy_out: overlay
            .service_policy_out
            .clone()
            .or_else(|| base.service_policy_out.clone()),
        lacp_fallback_mode: overlay
            .lacp_fallback_mode
            .clone()
            .or_else(|| base.lacp_fallback_mode.clone()),
        lacp_fallback_timeout: overlay.lacp_fallback_timeout.or(base.lacp_fallback_timeout),
        storm_control: merge_map_replace(&base.storm_control, &overlay.storm_control),
    }
}

fn merge_remote_as(base: Option<u32>, overlay: Option<u32>) -> Option<u32> {
    overlay.filter(|&asn| asn != 0).or(base)
}

#[allow(clippy::too_many_lines)]
fn merge_bgp_peer_group(
    base: &BgpPeerGroup,
    overlay: &BgpPeerGroup,
    policy: ListMergePolicy,
) -> BgpPeerGroup {
    BgpPeerGroup {
        name: if overlay.name.is_empty() {
            base.name.clone()
        } else {
            overlay.name.clone()
        },
        remote_as: merge_remote_as(base.remote_as, overlay.remote_as),
        description: overlay
            .description
            .clone()
            .or_else(|| base.description.clone()),
        update_source: overlay
            .update_source
            .clone()
            .or_else(|| base.update_source.clone()),
        local_address: overlay.local_address.or(base.local_address),
        ebgp_multihop: overlay.ebgp_multihop.or(base.ebgp_multihop),
        import_policy: overlay
            .import_policy
            .clone()
            .or_else(|| base.import_policy.clone()),
        export_policy: overlay
            .export_policy
            .clone()
            .or_else(|| base.export_policy.clone()),
        import_policy_chain: merge_vec(
            &base.import_policy_chain,
            &overlay.import_policy_chain,
            policy,
        ),
        export_policy_chain: merge_vec(
            &base.export_policy_chain,
            &overlay.export_policy_chain,
            policy,
        ),
        distribute_list_in: overlay
            .distribute_list_in
            .clone()
            .or_else(|| base.distribute_list_in.clone()),
        distribute_list_out: overlay
            .distribute_list_out
            .clone()
            .or_else(|| base.distribute_list_out.clone()),
        filter_list_in: overlay
            .filter_list_in
            .clone()
            .or_else(|| base.filter_list_in.clone()),
        filter_list_out: overlay
            .filter_list_out
            .clone()
            .or_else(|| base.filter_list_out.clone()),
        password: overlay.password.clone().or_else(|| base.password.clone()),
        next_hop_self: base.next_hop_self || overlay.next_hop_self,
        route_reflector_client: base.route_reflector_client || overlay.route_reflector_client,
        send_community: base.send_community || overlay.send_community,
        send_extended_community: base.send_extended_community || overlay.send_extended_community,
        soft_reconfiguration_inbound: base.soft_reconfiguration_inbound
            || overlay.soft_reconfiguration_inbound,
        soft_reconfiguration_inbound_always: base.soft_reconfiguration_inbound_always
            || overlay.soft_reconfiguration_inbound_always,
        default_originate: base.default_originate || overlay.default_originate,
        default_originate_route_map: overlay
            .default_originate_route_map
            .clone()
            .or_else(|| base.default_originate_route_map.clone()),
        add_path_send: base.add_path_send || overlay.add_path_send,
        add_path_receive: base.add_path_receive || overlay.add_path_receive,
        local_as: overlay.local_as.or(base.local_as),
        local_as_no_prepend: base.local_as_no_prepend || overlay.local_as_no_prepend,
        local_as_replace_as: base.local_as_replace_as || overlay.local_as_replace_as,
        allowas_in: overlay.allowas_in.or(base.allowas_in),
        as_override: base.as_override || overlay.as_override,
        remove_private_as: base.remove_private_as || overlay.remove_private_as,
        remove_private_as_all: base.remove_private_as_all || overlay.remove_private_as_all,
        remove_private_as_replace_as: base.remove_private_as_replace_as
            || overlay.remove_private_as_replace_as,
        weight: overlay.weight.or(base.weight),
        maximum_prefix: overlay.maximum_prefix.or(base.maximum_prefix),
        extended_nexthop: base.extended_nexthop || overlay.extended_nexthop,
        suppress_peer_as_on_export: base.suppress_peer_as_on_export
            || overlay.suppress_peer_as_on_export,
        advertise_peer_as: base.advertise_peer_as || overlay.advertise_peer_as,
        conditional_advertisements: merge_vec(
            &base.conditional_advertisements,
            &overlay.conditional_advertisements,
            policy,
        ),
        enabled: overlay.enabled.or(base.enabled),
    }
}

#[allow(clippy::too_many_lines)]
fn merge_bgp_neighbor(
    base: &BgpNeighbor,
    overlay: &BgpNeighbor,
    policy: ListMergePolicy,
) -> BgpNeighbor {
    BgpNeighbor {
        peer_ip: overlay.peer_ip,
        remote_as: merge_remote_as(base.remote_as, overlay.remote_as),
        description: overlay
            .description
            .clone()
            .or_else(|| base.description.clone()),
        update_source: overlay
            .update_source
            .clone()
            .or_else(|| base.update_source.clone()),
        local_address: overlay.local_address.or(base.local_address),
        ebgp_multihop: overlay.ebgp_multihop.or(base.ebgp_multihop),
        import_policy: overlay
            .import_policy
            .clone()
            .or_else(|| base.import_policy.clone()),
        export_policy: overlay
            .export_policy
            .clone()
            .or_else(|| base.export_policy.clone()),
        import_policy_chain: merge_vec(
            &base.import_policy_chain,
            &overlay.import_policy_chain,
            policy,
        ),
        export_policy_chain: merge_vec(
            &base.export_policy_chain,
            &overlay.export_policy_chain,
            policy,
        ),
        distribute_list_in: overlay
            .distribute_list_in
            .clone()
            .or_else(|| base.distribute_list_in.clone()),
        distribute_list_out: overlay
            .distribute_list_out
            .clone()
            .or_else(|| base.distribute_list_out.clone()),
        filter_list_in: overlay
            .filter_list_in
            .clone()
            .or_else(|| base.filter_list_in.clone()),
        filter_list_out: overlay
            .filter_list_out
            .clone()
            .or_else(|| base.filter_list_out.clone()),
        password: overlay.password.clone().or_else(|| base.password.clone()),
        next_hop_self: base.next_hop_self || overlay.next_hop_self,
        route_reflector_client: base.route_reflector_client || overlay.route_reflector_client,
        send_community: base.send_community || overlay.send_community,
        send_extended_community: base.send_extended_community || overlay.send_extended_community,
        soft_reconfiguration_inbound: base.soft_reconfiguration_inbound
            || overlay.soft_reconfiguration_inbound,
        soft_reconfiguration_inbound_always: base.soft_reconfiguration_inbound_always
            || overlay.soft_reconfiguration_inbound_always,
        default_originate: base.default_originate || overlay.default_originate,
        default_originate_route_map: overlay
            .default_originate_route_map
            .clone()
            .or_else(|| base.default_originate_route_map.clone()),
        add_path_send: base.add_path_send || overlay.add_path_send,
        add_path_receive: base.add_path_receive || overlay.add_path_receive,
        local_as: overlay.local_as.or(base.local_as),
        local_as_no_prepend: base.local_as_no_prepend || overlay.local_as_no_prepend,
        local_as_replace_as: base.local_as_replace_as || overlay.local_as_replace_as,
        allowas_in: overlay.allowas_in.or(base.allowas_in),
        as_override: base.as_override || overlay.as_override,
        remove_private_as: base.remove_private_as || overlay.remove_private_as,
        remove_private_as_all: base.remove_private_as_all || overlay.remove_private_as_all,
        remove_private_as_replace_as: base.remove_private_as_replace_as
            || overlay.remove_private_as_replace_as,
        weight: overlay.weight.or(base.weight),
        maximum_prefix: overlay.maximum_prefix.or(base.maximum_prefix),
        activated: overlay.activated.or(base.activated),
        peer_group: overlay
            .peer_group
            .clone()
            .or_else(|| base.peer_group.clone()),
        session_vrf: overlay
            .session_vrf
            .clone()
            .or_else(|| base.session_vrf.clone()),
        advertise_external: base.advertise_external || overlay.advertise_external,
        extended_nexthop: base.extended_nexthop || overlay.extended_nexthop,
        suppress_peer_as_on_export: base.suppress_peer_as_on_export
            || overlay.suppress_peer_as_on_export,
        advertise_peer_as: base.advertise_peer_as || overlay.advertise_peer_as,
        conditional_advertisements: merge_vec(
            &base.conditional_advertisements,
            &overlay.conditional_advertisements,
            policy,
        ),
        enabled: overlay.enabled.or(base.enabled),
    }
}

fn merge_bgp_interface_neighbor(
    base: &BgpInterfaceNeighbor,
    overlay: &BgpInterfaceNeighbor,
) -> BgpInterfaceNeighbor {
    BgpInterfaceNeighbor {
        interface: if overlay.interface.is_empty() {
            base.interface.clone()
        } else {
            overlay.interface.clone()
        },
        peer_group: overlay
            .peer_group
            .clone()
            .or_else(|| base.peer_group.clone()),
        remote_as: merge_remote_as(base.remote_as, overlay.remote_as),
        remote_as_external: base.remote_as_external || overlay.remote_as_external,
        extended_nexthop: base.extended_nexthop || overlay.extended_nexthop,
        enabled: overlay.enabled.or(base.enabled),
    }
}

fn merge_bgp_ipv6_neighbor(
    base: &BgpIpv6Neighbor,
    overlay: &BgpIpv6Neighbor,
    policy: ListMergePolicy,
) -> BgpIpv6Neighbor {
    BgpIpv6Neighbor {
        peer_ip: overlay.peer_ip,
        import_policy: overlay
            .import_policy
            .clone()
            .or_else(|| base.import_policy.clone()),
        export_policy: overlay
            .export_policy
            .clone()
            .or_else(|| base.export_policy.clone()),
        import_policy_chain: merge_vec(
            &base.import_policy_chain,
            &overlay.import_policy_chain,
            policy,
        ),
        export_policy_chain: merge_vec(
            &base.export_policy_chain,
            &overlay.export_policy_chain,
            policy,
        ),
        distribute_list_in: overlay
            .distribute_list_in
            .clone()
            .or_else(|| base.distribute_list_in.clone()),
        distribute_list_out: overlay
            .distribute_list_out
            .clone()
            .or_else(|| base.distribute_list_out.clone()),
        filter_list_in: overlay
            .filter_list_in
            .clone()
            .or_else(|| base.filter_list_in.clone()),
        filter_list_out: overlay
            .filter_list_out
            .clone()
            .or_else(|| base.filter_list_out.clone()),
        next_hop_self: base.next_hop_self || overlay.next_hop_self,
        route_reflector_client: base.route_reflector_client || overlay.route_reflector_client,
        send_community: base.send_community || overlay.send_community,
        send_extended_community: base.send_extended_community || overlay.send_extended_community,
        soft_reconfiguration_inbound: base.soft_reconfiguration_inbound
            || overlay.soft_reconfiguration_inbound,
        default_originate: base.default_originate || overlay.default_originate,
        default_originate_route_map: overlay
            .default_originate_route_map
            .clone()
            .or_else(|| base.default_originate_route_map.clone()),
        allowas_in: overlay.allowas_in.or(base.allowas_in),
        as_override: base.as_override || overlay.as_override,
        weight: overlay.weight.or(base.weight),
        maximum_prefix: overlay.maximum_prefix.or(base.maximum_prefix),
        add_path_send: base.add_path_send || overlay.add_path_send,
        add_path_receive: base.add_path_receive || overlay.add_path_receive,
        remove_private_as: base.remove_private_as || overlay.remove_private_as,
    }
}

fn merge_bgp_ipv6_unicast(
    base: &BgpIpv6UnicastConfig,
    overlay: &BgpIpv6UnicastConfig,
    policy: ListMergePolicy,
) -> BgpIpv6UnicastConfig {
    BgpIpv6UnicastConfig {
        networks: merge_vec(&base.networks, &overlay.networks, policy),
        activated_neighbors: merge_keyed_vec(
            &base.activated_neighbors,
            &overlay.activated_neighbors,
            policy,
            |a, b| a.peer_ip == b.peer_ip,
            |b, o| merge_bgp_ipv6_neighbor(b, o, policy),
        ),
        redistribute_connected: base.redistribute_connected || overlay.redistribute_connected,
        redistribute_static: base.redistribute_static || overlay.redistribute_static,
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn merge_ospf_area(base: &OspfArea, overlay: &OspfArea) -> OspfArea {
    OspfArea {
        id: overlay.id,
        stub: base.stub || overlay.stub,
        nssa: base.nssa || overlay.nssa,
    }
}

#[allow(clippy::too_many_lines)]
fn merge_bgp_process(
    base: &BgpProcess,
    overlay: &BgpProcess,
    policy: ListMergePolicy,
) -> BgpProcess {
    BgpProcess {
        local_as: overlay.local_as,
        vrf: overlay.vrf.clone(),
        router_id: overlay.router_id.or(base.router_id),
        confederation_id: overlay.confederation_id.or(base.confederation_id),
        confederation_peers: merge_vec(
            &base.confederation_peers,
            &overlay.confederation_peers,
            policy,
        ),
        dynamic_peer_ranges: merge_vec(
            &base.dynamic_peer_ranges,
            &overlay.dynamic_peer_ranges,
            policy,
        ),
        multipath_relax: base.multipath_relax || overlay.multipath_relax,
        peer_groups: merge_map_deep(&base.peer_groups, &overlay.peer_groups, |b, o| {
            merge_bgp_peer_group(b, o, policy)
        }),
        neighbors: merge_map_deep(&base.neighbors, &overlay.neighbors, |b, o| {
            merge_bgp_neighbor(b, o, policy)
        }),
        networks: merge_vec(&base.networks, &overlay.networks, policy),
        aggregates: merge_vec(&base.aggregates, &overlay.aggregates, policy),
        maximum_paths: overlay.maximum_paths.or(base.maximum_paths),
        maximum_paths_ebgp: overlay.maximum_paths_ebgp.or(base.maximum_paths_ebgp),
        maximum_paths_ibgp: overlay.maximum_paths_ibgp.or(base.maximum_paths_ibgp),
        maximum_paths_eibgp: overlay.maximum_paths_eibgp.or(base.maximum_paths_eibgp),
        distance_ebgp: overlay.distance_ebgp.or(base.distance_ebgp),
        distance_ibgp: overlay.distance_ibgp.or(base.distance_ibgp),
        distance_local: overlay.distance_local.or(base.distance_local),
        maxas_limit: overlay.maxas_limit.or(base.maxas_limit),
        bestpath_med_missing_as_worst: base.bestpath_med_missing_as_worst
            || overlay.bestpath_med_missing_as_worst,
        redistribute_internal: base.redistribute_internal || overlay.redistribute_internal,
        default_local_preference: overlay
            .default_local_preference
            .or(base.default_local_preference),
        redistribute_connected: base.redistribute_connected || overlay.redistribute_connected,
        redistribute_static: base.redistribute_static || overlay.redistribute_static,
        redistribute_ospf: base.redistribute_ospf || overlay.redistribute_ospf,
        redistribute_rip: base.redistribute_rip || overlay.redistribute_rip,
        redistribute_eigrp: base.redistribute_eigrp || overlay.redistribute_eigrp,
        redistribute_connected_policy: overlay
            .redistribute_connected_policy
            .clone()
            .or_else(|| base.redistribute_connected_policy.clone()),
        redistribute_static_policy: overlay
            .redistribute_static_policy
            .clone()
            .or_else(|| base.redistribute_static_policy.clone()),
        redistribute_ospf_policy: overlay
            .redistribute_ospf_policy
            .clone()
            .or_else(|| base.redistribute_ospf_policy.clone()),
        redistribute_rip_policy: overlay
            .redistribute_rip_policy
            .clone()
            .or_else(|| base.redistribute_rip_policy.clone()),
        redistribute_eigrp_policy: overlay
            .redistribute_eigrp_policy
            .clone()
            .or_else(|| base.redistribute_eigrp_policy.clone()),
        ipv6_unicast: match (&base.ipv6_unicast, &overlay.ipv6_unicast) {
            (None, None) => None,
            (Some(b), None) => Some(b.clone()),
            (None, Some(o)) => Some(o.clone()),
            (Some(b), Some(o)) => Some(merge_bgp_ipv6_unicast(b, o, policy)),
        },
        deterministic_med: base.deterministic_med || overlay.deterministic_med,
        always_compare_med: base.always_compare_med || overlay.always_compare_med,
        export_active_rib_routes: base.export_active_rib_routes || overlay.export_active_rib_routes,
        auto_summary: base.auto_summary || overlay.auto_summary,
        conditional_injections: merge_vec(
            &base.conditional_injections,
            &overlay.conditional_injections,
            policy,
        ),
        resolution_import_policy: overlay
            .resolution_import_policy
            .clone()
            .or_else(|| base.resolution_import_policy.clone()),
        distance_aggregate: overlay.distance_aggregate.or(base.distance_aggregate),
        install_aggregate_discard_route: overlay
            .install_aggregate_discard_route
            .or(base.install_aggregate_discard_route),
        default_local_weight: overlay.default_local_weight.or(base.default_local_weight),
        default_aggregate_origin: overlay
            .default_aggregate_origin
            .or(base.default_aggregate_origin),
        network_policies: merge_map_replace(&base.network_policies, &overlay.network_policies),
        advertise_only_aggregates: merge_set(
            &base.advertise_only_aggregates,
            &overlay.advertise_only_aggregates,
        ),
        aggregate_from_main_rib: base.aggregate_from_main_rib || overlay.aggregate_from_main_rib,
        undefined_route_map_permits: base.undefined_route_map_permits
            || overlay.undefined_route_map_permits,
        network_import_check_disabled: base.network_import_check_disabled
            || overlay.network_import_check_disabled,
        interface_neighbors: merge_map_deep(
            &base.interface_neighbors,
            &overlay.interface_neighbors,
            merge_bgp_interface_neighbor,
        ),
        srv6_locator: overlay
            .srv6_locator
            .clone()
            .or_else(|| base.srv6_locator.clone()),
        srv6_alloc_mode: overlay.srv6_alloc_mode.or(base.srv6_alloc_mode),
    }
}

fn merge_ospf_process(
    base: &OspfProcess,
    overlay: &OspfProcess,
    policy: ListMergePolicy,
) -> OspfProcess {
    OspfProcess {
        process_id: overlay.process_id.clone(),
        vrf: overlay.vrf.clone(),
        router_id: overlay.router_id.or(base.router_id),
        areas: merge_map_deep(&base.areas, &overlay.areas, merge_ospf_area),
        networks: merge_vec(&base.networks, &overlay.networks, policy),
        interface_areas: merge_map_replace(&base.interface_areas, &overlay.interface_areas),
        passive_interfaces: merge_set(&base.passive_interfaces, &overlay.passive_interfaces),
        passive_interface_default: base.passive_interface_default
            || overlay.passive_interface_default,
        active_interfaces: merge_set(&base.active_interfaces, &overlay.active_interfaces),
        interface_costs: merge_map_replace(&base.interface_costs, &overlay.interface_costs),
        redistribute_connected: base.redistribute_connected || overlay.redistribute_connected,
        redistribute_static: base.redistribute_static || overlay.redistribute_static,
        router_id_selection: overlay.router_id_selection,
        sr_mpls_enabled: base.sr_mpls_enabled || overlay.sr_mpls_enabled,
        sr_mpls_prefer: base.sr_mpls_prefer || overlay.sr_mpls_prefer,
        srgb: overlay.srgb.or(base.srgb),
        ti_lfa: overlay.ti_lfa.clone().or_else(|| base.ti_lfa.clone()),
        advanced: overlay.advanced.clone().or_else(|| base.advanced.clone()),
    }
}

fn merge_ospfv3_process(
    base: &Ospfv3Process,
    overlay: &Ospfv3Process,
    policy: ListMergePolicy,
) -> Ospfv3Process {
    Ospfv3Process {
        process_id: overlay.process_id.clone(),
        vrf: overlay.vrf.clone(),
        router_id: overlay.router_id.or(base.router_id),
        areas: merge_map_deep(&base.areas, &overlay.areas, merge_ospf_area),
        passive_interfaces: merge_set(&base.passive_interfaces, &overlay.passive_interfaces),
        redistribute_connected: base.redistribute_connected || overlay.redistribute_connected,
        redistribute_static: base.redistribute_static || overlay.redistribute_static,
        address_family: overlay.address_family,
        interfaces: merge_map_replace(&base.interfaces, &overlay.interfaces),
        summary_addresses: merge_vec(&base.summary_addresses, &overlay.summary_addresses, policy),
        summary_not_advertise: merge_set(
            &base.summary_not_advertise,
            &overlay.summary_not_advertise,
        ),
    }
}

fn merge_isis_process(
    base: &IsisProcess,
    overlay: &IsisProcess,
    policy: ListMergePolicy,
) -> IsisProcess {
    IsisProcess {
        tag: overlay.tag.clone(),
        vrf: overlay.vrf.clone(),
        net_address: overlay
            .net_address
            .clone()
            .or_else(|| base.net_address.clone()),
        level: overlay.level,
        metric_style: overlay.metric_style,
        passive_interfaces: merge_set(&base.passive_interfaces, &overlay.passive_interfaces),
        passive_interface_default: base.passive_interface_default
            || overlay.passive_interface_default,
        active_interfaces: merge_set(&base.active_interfaces, &overlay.active_interfaces),
        redistribute_connected: base.redistribute_connected || overlay.redistribute_connected,
        redistribute_static: base.redistribute_static || overlay.redistribute_static,
        redistribute_bgp: base.redistribute_bgp || overlay.redistribute_bgp,
        redistribute_ospf: base.redistribute_ospf || overlay.redistribute_ospf,
        redistributions: merge_vec(&base.redistributions, &overlay.redistributions, policy),
        l2_to_l1_leaks: merge_vec(&base.l2_to_l1_leaks, &overlay.l2_to_l1_leaks, policy),
        summary_addresses: merge_vec(&base.summary_addresses, &overlay.summary_addresses, policy),
        ipv6_enabled: base.ipv6_enabled || overlay.ipv6_enabled,
        ipv6_multi_topology: base.ipv6_multi_topology || overlay.ipv6_multi_topology,
        distribute_link_state: base.distribute_link_state || overlay.distribute_link_state,
        nsf_mode: overlay.nsf_mode.clone().or_else(|| base.nsf_mode.clone()),
        log_adjacency_changes: base.log_adjacency_changes || overlay.log_adjacency_changes,
        affinity_map: merge_map_replace(&base.affinity_map, &overlay.affinity_map),
        flex_algos: merge_map_replace(&base.flex_algos, &overlay.flex_algos),
        explicit_metric_style: overlay.explicit_metric_style.or(base.explicit_metric_style),
        microloop_avoidance_sr: base.microloop_avoidance_sr || overlay.microloop_avoidance_sr,
        sr_mpls_enabled: base.sr_mpls_enabled || overlay.sr_mpls_enabled,
        sr_mpls_prefer: base.sr_mpls_prefer || overlay.sr_mpls_prefer,
        srgb: overlay.srgb.or(base.srgb),
        ti_lfa: overlay.ti_lfa.clone().or_else(|| base.ti_lfa.clone()),
        srv6_locators: merge_vec(&base.srv6_locators, &overlay.srv6_locators, policy),
    }
}

fn merge_eigrp_process(
    base: &EigrpProcess,
    overlay: &EigrpProcess,
    policy: ListMergePolicy,
) -> EigrpProcess {
    EigrpProcess {
        vrf: overlay.vrf.clone(),
        asn: overlay.asn,
        router_id: overlay.router_id.or(base.router_id),
        k_values: if overlay.k_values.is_default() {
            base.k_values
        } else {
            overlay.k_values
        },
        networks: merge_vec(&base.networks, &overlay.networks, policy),
        passive_interfaces: merge_set(&base.passive_interfaces, &overlay.passive_interfaces),
        passive_interface_default: base.passive_interface_default
            || overlay.passive_interface_default,
        active_interfaces: merge_set(&base.active_interfaces, &overlay.active_interfaces),
        redistribute_connected: base.redistribute_connected || overlay.redistribute_connected,
        redistribute_static: base.redistribute_static || overlay.redistribute_static,
        redistribute_bgp: base.redistribute_bgp || overlay.redistribute_bgp,
        default_metric: overlay.default_metric.or(base.default_metric),
        redistribute_eigrp: merge_map_replace(
            &base.redistribute_eigrp,
            &overlay.redistribute_eigrp,
        ),
        internal_ad: overlay.internal_ad,
        external_ad: overlay.external_ad,
        rib_scale: overlay.rib_scale.or(base.rib_scale),
        auto_summary: base.auto_summary || overlay.auto_summary,
        redistribute_connected_policy: overlay
            .redistribute_connected_policy
            .clone()
            .or_else(|| base.redistribute_connected_policy.clone()),
        redistribute_static_policy: overlay
            .redistribute_static_policy
            .clone()
            .or_else(|| base.redistribute_static_policy.clone()),
        redistribute_bgp_policy: overlay
            .redistribute_bgp_policy
            .clone()
            .or_else(|| base.redistribute_bgp_policy.clone()),
        redistribute_ospf: base.redistribute_ospf || overlay.redistribute_ospf,
        redistribute_ospf_policy: overlay
            .redistribute_ospf_policy
            .clone()
            .or_else(|| base.redistribute_ospf_policy.clone()),
        wide_metrics: base.wide_metrics || overlay.wide_metrics,
    }
}

fn merge_rip_process(
    base: &RipProcess,
    overlay: &RipProcess,
    policy: ListMergePolicy,
) -> RipProcess {
    RipProcess {
        vrf: overlay.vrf.clone(),
        version: overlay.version,
        networks: merge_vec(&base.networks, &overlay.networks, policy),
        passive_interfaces: merge_set(&base.passive_interfaces, &overlay.passive_interfaces),
        passive_interface_default: base.passive_interface_default
            || overlay.passive_interface_default,
        active_interfaces: merge_set(&base.active_interfaces, &overlay.active_interfaces),
        redistribute_connected: base.redistribute_connected || overlay.redistribute_connected,
        redistribute_static: base.redistribute_static || overlay.redistribute_static,
        admin_distance: overlay.admin_distance,
        default_metric: overlay.default_metric.or(base.default_metric),
    }
}

fn merge_vrf_multicast(
    base: &VrfMulticastConfig,
    overlay: &VrfMulticastConfig,
    policy: ListMergePolicy,
) -> VrfMulticastConfig {
    let mut rp_config = base.rp_config.clone();
    if !overlay.rp_config.is_empty() {
        rp_config.static_rps = merge_vec(
            &base.rp_config.static_rps,
            &overlay.rp_config.static_rps,
            policy,
        );
        rp_config.bsr_candidate = overlay
            .rp_config
            .bsr_candidate
            .clone()
            .or_else(|| base.rp_config.bsr_candidate.clone());
        rp_config.rp_candidates = merge_vec(
            &base.rp_config.rp_candidates,
            &overlay.rp_config.rp_candidates,
            policy,
        );
        rp_config.auto_rp_candidates = merge_vec(
            &base.rp_config.auto_rp_candidates,
            &overlay.rp_config.auto_rp_candidates,
            policy,
        );
        rp_config.auto_rp_mapping_agent = overlay
            .rp_config
            .auto_rp_mapping_agent
            .clone()
            .or_else(|| base.rp_config.auto_rp_mapping_agent.clone());
        rp_config.auto_rp_listener =
            base.rp_config.auto_rp_listener || overlay.rp_config.auto_rp_listener;
        rp_config.embedded_rp_v6 =
            base.rp_config.embedded_rp_v6 || overlay.rp_config.embedded_rp_v6;
        let mut anycast = base.rp_config.anycast_rp_peers.clone();
        for (rp_ip, peers) in &overlay.rp_config.anycast_rp_peers {
            anycast
                .entry(*rp_ip)
                .or_default()
                .extend(peers.iter().copied());
        }
        rp_config.anycast_rp_peers = anycast;
    }
    VrfMulticastConfig {
        enabled: base.enabled || overlay.enabled,
        ipv6_enabled: base.ipv6_enabled || overlay.ipv6_enabled,
        rpf_lookup_mode: overlay.rpf_lookup_mode,
        multipath_mode: overlay.multipath_mode,
        spt_switchover: overlay.spt_switchover.clone(),
        ssm_enabled: base.ssm_enabled || overlay.ssm_enabled,
        ssm_ranges_v4: merge_vec(&base.ssm_ranges_v4, &overlay.ssm_ranges_v4, policy),
        ssm_ranges_v6: merge_vec(&base.ssm_ranges_v6, &overlay.ssm_ranges_v6, policy),
        ssm_policy_acl: overlay
            .ssm_policy_acl
            .clone()
            .or_else(|| base.ssm_policy_acl.clone()),
        static_mroutes: merge_vec(&base.static_mroutes, &overlay.static_mroutes, policy),
        rp_config,
        msdp: overlay.msdp.clone().or_else(|| base.msdp.clone()),
        mvpn: overlay.mvpn.clone().or_else(|| base.mvpn.clone()),
        active_sources: merge_vec(&base.active_sources, &overlay.active_sources, policy),
    }
}

fn merge_multicast(
    base: &MulticastConfig,
    overlay: &MulticastConfig,
    policy: ListMergePolicy,
) -> MulticastConfig {
    let mut vrfs = base.vrfs.clone();
    for (name, ov) in &overlay.vrfs {
        let merged = vrfs
            .get(name)
            .map_or_else(|| ov.clone(), |bv| merge_vrf_multicast(bv, ov, policy));
        vrfs.insert(name.clone(), merged);
    }
    let mbgp = match (&base.mbgp, &overlay.mbgp) {
        (None, None) => None,
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (Some(b), Some(o)) => Some(MbgpConfig {
            networks_v4: merge_vec(&b.networks_v4, &o.networks_v4, policy),
            networks_v6: merge_vec(&b.networks_v6, &o.networks_v6, policy),
            neighbors: merge_keyed_vec(
                &b.neighbors,
                &o.neighbors,
                policy,
                |a, b| a.peer_ip == b.peer_ip,
                |_, o| o.clone(),
            ),
        }),
    };
    let mvpn_bgp = match (&base.mvpn_bgp, &overlay.mvpn_bgp) {
        (None, None) => None,
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (Some(b), Some(o)) => Some(MvpnBgpConfig {
            neighbors: merge_keyed_vec(
                &b.neighbors,
                &o.neighbors,
                policy,
                |a, b| a.peer_ip == b.peer_ip,
                |_, o| o.clone(),
            ),
            retain_route_target_all: b.retain_route_target_all || o.retain_route_target_all,
        }),
    };
    let mpls = match (&base.mpls, &overlay.mpls) {
        (None, None) => None,
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (Some(b), Some(o)) => Some(MplsMulticastConfig {
            mldp_enabled: b.mldp_enabled || o.mldp_enabled,
            mldp_in_band: b.mldp_in_band || o.mldp_in_band,
            mldp_recursive_fec: b.mldp_recursive_fec || o.mldp_recursive_fec,
            mldp_mofrr: b.mldp_mofrr || o.mldp_mofrr,
            rsvp_p2mp_tunnels: merge_vec(&b.rsvp_p2mp_tunnels, &o.rsvp_p2mp_tunnels, policy),
            sr_p2mp_policies: merge_vec(&b.sr_p2mp_policies, &o.sr_p2mp_policies, policy),
            bier_domains: merge_map_replace(&b.bier_domains, &o.bier_domains),
        }),
    };
    let evpn = match (&base.evpn, &overlay.evpn) {
        (None, None) => None,
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (Some(b), Some(o)) => Some(EvpnMulticastConfig {
            igmp_snooping_proxy: b.igmp_snooping_proxy || o.igmp_snooping_proxy,
            mld_snooping_proxy: b.mld_snooping_proxy || o.mld_snooping_proxy,
            smet_enabled: b.smet_enabled || o.smet_enabled,
            oism_enabled: b.oism_enabled || o.oism_enabled,
            sbd_vni: o.sbd_vni.or(b.sbd_vni),
            underlay_tunnel: o
                .underlay_tunnel
                .clone()
                .or_else(|| b.underlay_tunnel.clone()),
        }),
    };
    MulticastConfig {
        vrfs,
        interfaces: merge_map_replace(&base.interfaces, &overlay.interfaces),
        igmp_snooping_vlans: merge_map_replace(
            &base.igmp_snooping_vlans,
            &overlay.igmp_snooping_vlans,
        ),
        mbgp,
        mvpn_bgp,
        mpls,
        evpn,
    }
}

fn merge_iface_protocols(
    base: &InterfaceProtocols,
    overlay: &InterfaceProtocols,
    policy: ListMergePolicy,
) -> InterfaceProtocols {
    InterfaceProtocols {
        isis: overlay.isis.clone().or_else(|| base.isis.clone()),
        eigrp: overlay.eigrp.or(base.eigrp),
        ospfv3: overlay.ospfv3.clone().or_else(|| base.ospfv3.clone()),
        mpls: overlay.mpls.clone().or_else(|| base.mpls.clone()),
        bfd: overlay.bfd.clone().or_else(|| base.bfd.clone()),
        fhrp_groups: merge_keyed_vec(
            &base.fhrp_groups,
            &overlay.fhrp_groups,
            policy,
            |a, b| a.protocol == b.protocol && a.group_id == b.group_id,
            merge_fhrp_group,
        ),
        stp: overlay.stp.or(base.stp),
        nac_policy: overlay
            .nac_policy
            .clone()
            .or_else(|| base.nac_policy.clone()),
        evpn_esi: overlay.evpn_esi.clone().or_else(|| base.evpn_esi.clone()),
        snmp_trap_link_status: overlay.snmp_trap_link_status.or(base.snmp_trap_link_status),
    }
}

fn merge_interface(
    base: &InterfaceConfig,
    overlay: &InterfaceConfig,
    policy: ListMergePolicy,
) -> InterfaceConfig {
    InterfaceConfig {
        name: if overlay.name.is_empty() {
            base.name.clone()
        } else {
            overlay.name.clone()
        },
        description: overlay
            .description
            .clone()
            .or_else(|| base.description.clone()),
        enabled: overlay.enabled.or(base.enabled),
        mtu: overlay.mtu.or(base.mtu),
        bandwidth_kbps: overlay.bandwidth_kbps.or(base.bandwidth_kbps),
        bundle_id: overlay.bundle_id.clone().or_else(|| base.bundle_id.clone()),
        l2: merge_opt_box(base.l2.as_deref(), overlay.l2.as_deref(), merge_l2),
        l3: merge_opt_box(base.l3.as_deref(), overlay.l3.as_deref(), |b, o| {
            merge_l3(b, o, policy)
        }),
        security: merge_opt_box(
            base.security.as_deref(),
            overlay.security.as_deref(),
            merge_iface_security,
        ),
        protocols: merge_opt_box(
            base.protocols.as_deref(),
            overlay.protocols.as_deref(),
            |b, o| merge_iface_protocols(b, o, policy),
        ),
        tunnel: overlay.tunnel.clone().or_else(|| base.tunnel.clone()),
        services: merge_opt_box(
            base.services.as_deref(),
            overlay.services.as_deref(),
            |b, o| merge_interface_services(b, o, policy),
        ),
    }
}

fn merge_routing(
    base: &RoutingConfig,
    overlay: &RoutingConfig,
    policy: ListMergePolicy,
) -> RoutingConfig {
    if overlay.is_empty() {
        return base.clone();
    }
    if base.is_empty() {
        return overlay.clone();
    }
    RoutingConfig {
        static_routes: merge_vec(&base.static_routes, &overlay.static_routes, policy),
        bgp_processes: merge_keyed_vec(
            &base.bgp_processes,
            &overlay.bgp_processes,
            policy,
            |a, b| a.vrf == b.vrf && a.local_as == b.local_as,
            |b, o| merge_bgp_process(b, o, policy),
        ),
        ospf_processes: merge_keyed_vec(
            &base.ospf_processes,
            &overlay.ospf_processes,
            policy,
            |a, b| a.vrf == b.vrf && a.process_id == b.process_id,
            |b, o| merge_ospf_process(b, o, policy),
        ),
        ospfv3_processes: merge_keyed_vec(
            &base.ospfv3_processes,
            &overlay.ospfv3_processes,
            policy,
            |a, b| a.vrf == b.vrf && a.process_id == b.process_id,
            |b, o| merge_ospfv3_process(b, o, policy),
        ),
        isis_processes: merge_keyed_vec(
            &base.isis_processes,
            &overlay.isis_processes,
            policy,
            |a, b| a.vrf == b.vrf && a.tag == b.tag,
            |b, o| merge_isis_process(b, o, policy),
        ),
        eigrp_processes: merge_keyed_vec(
            &base.eigrp_processes,
            &overlay.eigrp_processes,
            policy,
            |a, b| a.vrf == b.vrf && a.asn == b.asn,
            |b, o| merge_eigrp_process(b, o, policy),
        ),
        rip_processes: merge_keyed_vec(
            &base.rip_processes,
            &overlay.rip_processes,
            policy,
            |a, b| a.vrf == b.vrf,
            |b, o| merge_rip_process(b, o, policy),
        ),
        bfd_profiles: merge_map_replace(&base.bfd_profiles, &overlay.bfd_profiles),
        track_objects: merge_map_replace(&base.track_objects, &overlay.track_objects),
        multicast: merge_opt_box(
            base.multicast.as_deref(),
            overlay.multicast.as_deref(),
            |b, o| merge_multicast(b, o, policy),
        ),
    }
}

fn merge_policy_arc(base: &Arc<PolicyCatalog>, overlay: &Arc<PolicyCatalog>) -> Arc<PolicyCatalog> {
    if Arc::ptr_eq(base, overlay) || overlay.is_empty() {
        return Arc::clone(base);
    }
    if base.is_empty() {
        return Arc::clone(overlay);
    }
    Arc::new(PolicyCatalog {
        prefix_lists: merge_map_replace(&base.prefix_lists, &overlay.prefix_lists),
        community_lists: merge_map_replace(&base.community_lists, &overlay.community_lists),
        as_path_lists: merge_map_replace(&base.as_path_lists, &overlay.as_path_lists),
        route_policies: merge_map_replace(&base.route_policies, &overlay.route_policies),
        route_conditions: merge_map_replace(&base.route_conditions, &overlay.route_conditions),
    })
}

fn merge_switching(
    base: &SwitchingConfig,
    overlay: &SwitchingConfig,
    policy: ListMergePolicy,
) -> SwitchingConfig {
    let mut vlans = base.vlans.clone();
    for (&vid, ov) in &overlay.vlans {
        let merged = vlans
            .get(&vid)
            .map_or_else(|| ov.clone(), |bv| merge_vlan(bv, ov));
        vlans.insert(vid, merged);
    }
    SwitchingConfig {
        vlans,
        stp: overlay.stp.clone().or_else(|| base.stp.clone()),
        mlag: overlay.mlag.clone().or_else(|| base.mlag.clone()),
        transparent_bridges: merge_vec(
            &base.transparent_bridges,
            &overlay.transparent_bridges,
            policy,
        ),
    }
}

fn merge_security(
    base: &SecurityConfig,
    overlay: &SecurityConfig,
    policy: ListMergePolicy,
) -> SecurityConfig {
    let mut net_groups = base.network_object_groups.clone();
    for (k, v) in &overlay.network_object_groups {
        net_groups.insert(Arc::clone(k), Arc::clone(v));
    }
    let mut svc_groups = base.service_object_groups.clone();
    for (k, v) in &overlay.service_object_groups {
        svc_groups.insert(Arc::clone(k), Arc::clone(v));
    }
    let firewall_sessions = if overlay.firewall_sessions.is_default() {
        base.firewall_sessions
    } else {
        overlay.firewall_sessions
    };
    SecurityConfig {
        ipv4_acls: merge_map_replace(&base.ipv4_acls, &overlay.ipv4_acls),
        ipv6_acls: merge_map_replace(&base.ipv6_acls, &overlay.ipv6_acls),
        network_object_groups: net_groups,
        service_object_groups: svc_groups,
        nat_pools: merge_map_replace(&base.nat_pools, &overlay.nat_pools),
        nat_rules: merge_vec(&base.nat_rules, &overlay.nat_rules, policy),
        security_zones: merge_map_replace(&base.security_zones, &overlay.security_zones),
        application_groups: merge_map_replace(
            &base.application_groups,
            &overlay.application_groups,
        ),
        zone_policies: merge_vec(&base.zone_policies, &overlay.zone_policies, policy),
        webfilter_profiles: merge_map_replace(
            &base.webfilter_profiles,
            &overlay.webfilter_profiles,
        ),
        firewall_sessions,
    }
}

fn merge_overlays(
    base: &OverlayTeConfig,
    overlay: &OverlayTeConfig,
    policy: ListMergePolicy,
) -> OverlayTeConfig {
    OverlayTeConfig {
        vxlan_vnis: merge_map_replace(&base.vxlan_vnis, &overlay.vxlan_vnis),
        local_evpn_type2_routes: merge_vec(
            &base.local_evpn_type2_routes,
            &overlay.local_evpn_type2_routes,
            policy,
        ),
        mpls: overlay.mpls.clone().or_else(|| base.mpls.clone()),
        srv6: overlay.srv6.clone().or_else(|| base.srv6.clone()),
        sdwan_overlay: overlay
            .sdwan_overlay
            .clone()
            .or_else(|| base.sdwan_overlay.clone()),
        pbr_policies: merge_map_replace(&base.pbr_policies, &overlay.pbr_policies),
    }
}

fn merge_services(base: &ServiceConfig, overlay: &ServiceConfig) -> ServiceConfig {
    ServiceConfig {
        lb_pools: merge_map_replace(&base.lb_pools, &overlay.lb_pools),
        virtual_servers: merge_map_replace(&base.virtual_servers, &overlay.virtual_servers),
        qos_class_maps: merge_map_replace(&base.qos_class_maps, &overlay.qos_class_maps),
        qos_policy_maps: merge_map_replace(&base.qos_policy_maps, &overlay.qos_policy_maps),
        nac_global_enabled: base.nac_global_enabled || overlay.nac_global_enabled,
        nac_user_roles: merge_map_replace(&base.nac_user_roles, &overlay.nac_user_roles),
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn merge_management_arc(
    base: Option<&Arc<ManagementConfig>>,
    overlay: Option<&Arc<ManagementConfig>>,
    policy: ListMergePolicy,
) -> Option<Arc<ManagementConfig>> {
    match (base, overlay) {
        (None, None) => None,
        (Some(b), None) => Some(Arc::clone(b)),
        (None, Some(o)) => Some(Arc::clone(o)),
        (Some(b), Some(o)) => {
            if Arc::ptr_eq(b, o) || o.is_empty() {
                return Some(Arc::clone(b));
            }
            if b.is_empty() {
                return Some(Arc::clone(o));
            }
            let mut merged = (**b).clone();
            if o.identity.domain_name.is_some() {
                merged
                    .identity
                    .domain_name
                    .clone_from(&o.identity.domain_name);
            }
            if o.identity.timezone.is_some() {
                merged.identity.timezone.clone_from(&o.identity.timezone);
            }
            if o.identity.login_banner.is_some() {
                merged
                    .identity
                    .login_banner
                    .clone_from(&o.identity.login_banner);
            }
            if o.identity.motd_banner.is_some() {
                merged
                    .identity
                    .motd_banner
                    .clone_from(&o.identity.motd_banner);
            }
            merged.time_and_naming.ntp_servers = merge_vec(
                &b.time_and_naming.ntp_servers,
                &o.time_and_naming.ntp_servers,
                policy,
            );
            merged.time_and_naming.ntp_keys =
                merge_map_replace(&b.time_and_naming.ntp_keys, &o.time_and_naming.ntp_keys);
            if o.time_and_naming.ntp_source_iface.is_some() {
                merged
                    .time_and_naming
                    .ntp_source_iface
                    .clone_from(&o.time_and_naming.ntp_source_iface);
            }
            merged.time_and_naming.dns_servers = merge_vec(
                &b.time_and_naming.dns_servers,
                &o.time_and_naming.dns_servers,
                policy,
            );
            merged.aaa.server_groups =
                merge_map_replace(&b.aaa.server_groups, &o.aaa.server_groups);
            merged.aaa.login_lists = merge_vec(&b.aaa.login_lists, &o.aaa.login_lists, policy);
            merged.aaa.authorization_lists = merge_vec(
                &b.aaa.authorization_lists,
                &o.aaa.authorization_lists,
                policy,
            );
            merged.aaa.accounting_lists =
                merge_vec(&b.aaa.accounting_lists, &o.aaa.accounting_lists, policy);
            merged.aaa.local_users = merge_map_replace(&b.aaa.local_users, &o.aaa.local_users);
            if o.access.ssh.is_some() {
                merged.access.ssh.clone_from(&o.access.ssh);
            }
            merged.access.vty_lines = merge_vec(&b.access.vty_lines, &o.access.vty_lines, policy);
            if o.access.console.is_some() {
                merged.access.console.clone_from(&o.access.console);
            }
            merged.access.apis = merge_vec(&b.access.apis, &o.access.apis, policy);
            merged.observability.syslog_hosts = merge_vec(
                &b.observability.syslog_hosts,
                &o.observability.syslog_hosts,
                policy,
            );
            if o.observability.syslog_buffer_bytes.is_some() {
                merged.observability.syslog_buffer_bytes = o.observability.syslog_buffer_bytes;
            }
            if o.observability.syslog_source_iface.is_some() {
                merged
                    .observability
                    .syslog_source_iface
                    .clone_from(&o.observability.syslog_source_iface);
            }
            merged.observability.snmp.communities = merge_vec(
                &b.observability.snmp.communities,
                &o.observability.snmp.communities,
                policy,
            );
            merged.observability.snmp.v3_users = merge_vec(
                &b.observability.snmp.v3_users,
                &o.observability.snmp.v3_users,
                policy,
            );
            merged.observability.snmp.trap_hosts = merge_vec(
                &b.observability.snmp.trap_hosts,
                &o.observability.snmp.trap_hosts,
                policy,
            );
            if o.observability.snmp.location.is_some() {
                merged
                    .observability
                    .snmp
                    .location
                    .clone_from(&o.observability.snmp.location);
            }
            if o.observability.snmp.contact.is_some() {
                merged
                    .observability
                    .snmp
                    .contact
                    .clone_from(&o.observability.snmp.contact);
            }
            merged.observability.flow_exporters = merge_vec(
                &b.observability.flow_exporters,
                &o.observability.flow_exporters,
                policy,
            );
            merged.observability.telemetry_subscriptions = merge_vec(
                &b.observability.telemetry_subscriptions,
                &o.observability.telemetry_subscriptions,
                policy,
            );
            if o.copp.service_policy_in.is_some() {
                merged
                    .copp
                    .service_policy_in
                    .clone_from(&o.copp.service_policy_in);
            }
            if o.copp.service_policy_out.is_some() {
                merged
                    .copp
                    .service_policy_out
                    .clone_from(&o.copp.service_policy_out);
            }
            if o.copp.host_protect_acl_v4.is_some() {
                merged
                    .copp
                    .host_protect_acl_v4
                    .clone_from(&o.copp.host_protect_acl_v4);
            }
            if o.copp.host_protect_acl_v6.is_some() {
                merged
                    .copp
                    .host_protect_acl_v6
                    .clone_from(&o.copp.host_protect_acl_v6);
            }
            Some(Arc::new(merged))
        }
    }
}

fn merge_json_value(base: &serde_json::Value, overlay: &serde_json::Value) -> serde_json::Value {
    match (base, overlay) {
        (serde_json::Value::Object(b), serde_json::Value::Object(o)) => {
            let mut out = b.clone();
            for (k, ov) in o {
                let merged = out
                    .get(k)
                    .map_or_else(|| ov.clone(), |bv| merge_json_value(bv, ov));
                out.insert(k.clone(), merged);
            }
            serde_json::Value::Object(out)
        }
        _ => overlay.clone(),
    }
}

fn merge_custom_map(
    base: &BTreeMap<String, serde_json::Value>,
    overlay: &BTreeMap<String, serde_json::Value>,
) -> BTreeMap<String, serde_json::Value> {
    let mut out = base.clone();
    for (k, ov) in overlay {
        let merged = out
            .get(k)
            .map_or_else(|| ov.clone(), |bv| merge_json_value(bv, ov));
        out.insert(k.clone(), merged);
    }
    out
}

fn merge_set<T: Clone + Ord>(base: &BTreeSet<T>, overlay: &BTreeSet<T>) -> BTreeSet<T> {
    let mut out = base.clone();
    out.extend(overlay.iter().cloned());
    out
}

impl NeutralConfig {
    /// Deep-merges `overlay` onto `self` using default [`MergeOptions`] (`AppendUnique`).
    ///
    /// Designed for hierarchical AVD-style intent layering (`fabric -> pod -> rack -> leaf`).
    /// Uses `Arc::ptr_eq` fast paths to share unchanged `policy` and `management` subtrees
    /// without cloning.
    #[must_use]
    pub fn merge(&self, overlay: &Self) -> Self {
        self.merge_with_opts(overlay, MergeOptions::default())
    }

    /// Deep-merges `overlay` onto `self` using explicit [`MergeOptions`].
    #[must_use]
    #[allow(clippy::needless_pass_by_value)]
    pub fn merge_with_opts(&self, overlay: &Self, opts: MergeOptions) -> Self {
        let lp = opts.list_policy;

        let mut vrfs = self.vrfs.clone();
        for (name, ov) in &overlay.vrfs {
            let merged = vrfs
                .get(name)
                .map_or_else(|| ov.clone(), |bv| merge_vrf(bv, ov));
            vrfs.insert(name.clone(), merged);
        }

        let mut interfaces = self.interfaces.clone();
        for (name, oi) in &overlay.interfaces {
            let merged = interfaces
                .get(name)
                .map_or_else(|| oi.clone(), |bi| merge_interface(bi, oi, lp));
            interfaces.insert(name.clone(), merged);
        }

        let mut out = Self {
            system: merge_system(&self.system, &overlay.system),
            vrfs,
            interfaces,
            routing: Box::new(merge_routing(&self.routing, &overlay.routing, lp)),
            policy: merge_policy_arc(&self.policy, &overlay.policy),
            switching: merge_opt_box(
                self.switching.as_deref(),
                overlay.switching.as_deref(),
                |b, o| merge_switching(b, o, lp),
            ),
            security: merge_opt_box(
                self.security.as_deref(),
                overlay.security.as_deref(),
                |b, o| merge_security(b, o, lp),
            ),
            overlays: merge_opt_box(
                self.overlays.as_deref(),
                overlay.overlays.as_deref(),
                |b, o| merge_overlays(b, o, lp),
            ),
            services: merge_opt_box(
                self.services.as_deref(),
                overlay.services.as_deref(),
                merge_services,
            ),
            management: merge_management_arc(
                self.management.as_ref(),
                overlay.management.as_ref(),
                lp,
            ),
            custom: merge_opt_box(
                self.custom.as_deref(),
                overlay.custom.as_deref(),
                merge_custom_map,
            ),
            secrets: merge_opt_box(
                self.secrets.as_deref(),
                overlay.secrets.as_deref(),
                merge_map_replace,
            ),
            dormant_structures: merge_opt_box(
                self.dormant_structures.as_deref(),
                overlay.dormant_structures.as_deref(),
                merge_set,
            ),
        };
        apply_merge_tombstones_and_overrides(&mut out, &opts);
        out
    }
}

fn apply_merge_tombstones_and_overrides(cfg: &mut NeutralConfig, opts: &MergeOptions) {
    for iface in &opts.remove_interfaces {
        cfg.interfaces.remove(iface);
    }
    for vrf in &opts.remove_vrfs {
        cfg.vrfs.remove(vrf);
    }
    if !opts.remove_vlans.is_empty()
        && let Some(sw) = cfg.switching.as_deref_mut()
    {
        for vid in &opts.remove_vlans {
            sw.vlans.remove(vid);
        }
    }
    if !opts.remove_bgp_neighbors.is_empty() {
        for bgp in &mut cfg.routing.bgp_processes {
            bgp.neighbors
                .retain(|ip, _| !opts.remove_bgp_neighbors.contains(&(bgp.vrf.clone(), *ip)));
        }
    }
    for (path, &val) in &opts.bool_overrides {
        apply_bool_override(cfg, path, val);
    }
}

#[allow(clippy::cognitive_complexity)]
fn apply_bool_override(cfg: &mut NeutralConfig, path: &str, val: bool) {
    let parts: Vec<&str> = path.split('.').collect();
    match parts.as_slice() {
        ["interfaces", iface, "l3", field] => {
            if let Some(l3) = cfg
                .interfaces
                .get_mut(*iface)
                .and_then(|i| i.l3.as_deref_mut())
            {
                match *field {
                    "ipv4_forwarding_enabled" => l3.ipv4_forwarding_enabled = val,
                    "local_proxy_arp" => l3.local_proxy_arp = val,
                    "urpf_allow_default" => l3.urpf_allow_default = val,
                    _ => {}
                }
            }
        }
        ["interfaces", iface, "services", field] => {
            if let Some(svc) = cfg
                .interfaces
                .get_mut(*iface)
                .and_then(|i| i.services.as_deref_mut())
            {
                match *field {
                    "loop_protect" => svc.loop_protect = val,
                    "ipv6_enabled" => svc.ipv6_enabled = val,
                    _ => {}
                }
            }
        }
        ["interfaces", iface, "fhrp", proto, group_id, "preempt"] => {
            if let Ok(gid) = group_id.parse::<u16>()
                && let Some(protos) = cfg
                    .interfaces
                    .get_mut(*iface)
                    .and_then(|i| i.protocols.as_deref_mut())
            {
                for g in &mut protos.fhrp_groups {
                    let proto_matches = format!("{:?}", g.protocol).eq_ignore_ascii_case(proto);
                    if proto_matches && g.group_id == gid {
                        g.preempt = val;
                    }
                }
            }
        }
        ["routing", "bgp", vrf, asn, field] => {
            if let Ok(local_as) = asn.parse::<u32>()
                && let Some(bgp) = cfg
                    .routing
                    .bgp_processes
                    .iter_mut()
                    .find(|b| b.vrf == *vrf && b.local_as == local_as)
            {
                match *field {
                    "multipath_relax" => bgp.multipath_relax = val,
                    "deterministic_med" => bgp.deterministic_med = val,
                    "always_compare_med" => bgp.always_compare_med = val,
                    "redistribute_connected" => bgp.redistribute_connected = val,
                    "redistribute_static" => bgp.redistribute_static = val,
                    "redistribute_ospf" => bgp.redistribute_ospf = val,
                    "redistribute_rip" => bgp.redistribute_rip = val,
                    "redistribute_eigrp" => bgp.redistribute_eigrp = val,
                    "auto_summary" => bgp.auto_summary = val,
                    _ => {}
                }
            }
        }
        _ => {
            // Also support BGP neighbor boolean overrides whose IPv4/IPv6 address contains dots/colons:
            // "routing.bgp.<vrf>.<as>.neighbors.<ip>.<field>"
            if let Some(rest) = path.strip_prefix("routing.bgp.")
                && let Some((vrf, rest)) = rest.split_once('.')
                && let Some((asn_str, rest)) = rest.split_once(".neighbors.")
                && let Ok(local_as) = asn_str.parse::<u32>()
                && let Some((ip_str, field)) = rest.rsplit_once('.')
                && let Ok(peer_ip) = ip_str.parse::<IpAddr>()
                && let Some(bgp) = cfg
                    .routing
                    .bgp_processes
                    .iter_mut()
                    .find(|b| b.vrf == vrf && b.local_as == local_as)
                && let Some(nbr) = bgp.neighbors.get_mut(&peer_ip)
            {
                match field {
                    "enabled" => nbr.enabled = Some(val),
                    "next_hop_self" => nbr.next_hop_self = val,
                    "route_reflector_client" => nbr.route_reflector_client = val,
                    "send_community" => nbr.send_community = val,
                    "send_extended_community" => nbr.send_extended_community = val,
                    "default_originate" => nbr.default_originate = val,
                    _ => {}
                }
            }
        }
    }
}
