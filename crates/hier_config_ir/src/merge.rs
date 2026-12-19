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
use crate::ipv6_routing::Ospfv3Process;
use crate::isis::IsisProcess;
use crate::management::ManagementConfig;
use crate::multicast::{
    EvpnMulticastConfig, MbgpConfig, MplsMulticastConfig, MulticastConfig, MvpnBgpConfig,
    VrfMulticastConfig,
};
use crate::overlays::OverlayTeConfig;
use crate::routing::{BgpProcess, OspfProcess, PolicyCatalog, RoutingConfig};
use crate::schema::{InterfaceServicesConfig, NeutralConfig, NeutralVlan, NeutralVrf};
use crate::security::SecurityConfig;
use crate::services::ServiceConfig;
use crate::switching::SwitchingConfig;
use crate::system::SystemIdentity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MergeOptions {
    /// Strategy applied when merging list-typed fields.
    #[serde(default)]
    pub list_policy: ListMergePolicy,
}

impl MergeOptions {
    /// Creates [`MergeOptions`] with the given [`ListMergePolicy`].
    #[must_use]
    pub const fn with_list_policy(list_policy: ListMergePolicy) -> Self {
        Self { list_policy }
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

const fn merge_fhrp_group(
    base: &FirstHopRedundancyGroup,
    overlay: &FirstHopRedundancyGroup,
) -> FirstHopRedundancyGroup {
    FirstHopRedundancyGroup {
        protocol: overlay.protocol,
        group_id: overlay.group_id,
        virtual_ip: overlay.virtual_ip,
        priority: overlay.priority,
        preempt: base.preempt || overlay.preempt,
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
        pim_sparse_mode: base.pim_sparse_mode || overlay.pim_sparse_mode,
        pim_local_interface: overlay
            .pim_local_interface
            .clone()
            .or_else(|| base.pim_local_interface.clone()),
        igmp_enabled: base.igmp_enabled || overlay.igmp_enabled,
        active_gateway_ip: overlay.active_gateway_ip.or(base.active_gateway_ip),
        active_gateway_mac: overlay
            .active_gateway_mac
            .clone()
            .or_else(|| base.active_gateway_mac.clone()),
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
        hsrp_auth_text: merge_map_replace(&base.hsrp_auth_text, &overlay.hsrp_auth_text),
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
        extra_flags: merge_set(&base.extra_flags, &overlay.extra_flags),
        extra_kv: merge_map_replace(&base.extra_kv, &overlay.extra_kv),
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
        peer_groups: merge_map_replace(&base.peer_groups, &overlay.peer_groups),
        neighbors: merge_map_replace(&base.neighbors, &overlay.neighbors),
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
        ipv6_unicast: overlay
            .ipv6_unicast
            .clone()
            .or_else(|| base.ipv6_unicast.clone()),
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
        interface_neighbors: merge_map_replace(
            &base.interface_neighbors,
            &overlay.interface_neighbors,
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
        areas: merge_map_replace(&base.areas, &overlay.areas),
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
        areas: merge_map_replace(&base.areas, &overlay.areas),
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
        services: merge_opt_box(
            base.services.as_deref(),
            overlay.services.as_deref(),
            |b, o| merge_interface_services(b, o, policy),
        ),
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

        Self {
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
        }
    }
}
