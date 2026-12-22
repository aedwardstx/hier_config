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

fn opt_or<T: Clone>(base: Option<&T>, overlay: Option<&T>) -> Option<T> {
    overlay.or(base).cloned()
}

fn overwrite_opt<T: Clone>(dst: &mut Option<T>, src: Option<&T>) {
    if let Some(val) = src {
        *dst = Some(val.clone());
    }
}

fn non_empty_str(base: &str, overlay: &str) -> String {
    if overlay.is_empty() {
        base.to_owned()
    } else {
        overlay.to_owned()
    }
}

fn merge_remote_as(base: Option<u32>, overlay: Option<u32>) -> Option<u32> {
    overlay.filter(|&asn| asn != 0).or(base)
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

fn merge_set<T: Clone + Ord>(base: &BTreeSet<T>, overlay: &BTreeSet<T>) -> BTreeSet<T> {
    let mut out = base.clone();
    out.extend(overlay.iter().cloned());
    out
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

fn merge_opt<T: Clone, F>(base: Option<&T>, overlay: Option<&T>, merge_fn: F) -> Option<T>
where
    F: FnOnce(&T, &T) -> T,
{
    match (base, overlay) {
        (None, None) => None,
        (Some(b), None) => Some(b.clone()),
        (None, Some(o)) => Some(o.clone()),
        (Some(b), Some(o)) => Some(merge_fn(b, o)),
    }
}

fn merge_opt_box<T: Clone, F>(base: Option<&T>, overlay: Option<&T>, merge_fn: F) -> Option<Box<T>>
where
    F: FnOnce(&T, &T) -> T,
{
    merge_opt(base, overlay, merge_fn).map(Box::new)
}

fn merge_opt_arc<T: Clone, F>(
    base: Option<&Arc<T>>,
    overlay: Option<&Arc<T>>,
    merge_fn: F,
) -> Option<Arc<T>>
where
    F: FnOnce(&T, &T) -> T,
{
    match (base, overlay) {
        (None, None) => None,
        (Some(b), None) => Some(Arc::clone(b)),
        (None, Some(o)) => Some(Arc::clone(o)),
        (Some(b), Some(o)) => Some(Arc::new(merge_fn(b, o))),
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

/// Declaratively constructs a merged struct from `(base, overlay)` (and optional `policy`).
macro_rules! merge_struct {
    ($ty:ident, $b:expr, $o:expr ; $($body:tt)*) => {
        merge_struct!($ty, $b, $o, ListMergePolicy::AppendUnique ; $($body)*)
    };
    (
        $ty:ident, $b:expr, $o:expr, $p:expr ;
        $(copy: [$($cp:ident),* $(,)?],)?
        $(clone: [$($cl:ident),* $(,)?],)?
        $(str_non_empty: [$($sn:ident),* $(,)?],)?
        $(opt: [$($op:ident),* $(,)?],)?
        $(opt_clone: [$($oc:ident),* $(,)?],)?
        $(bool_or: [$($bo:ident),* $(,)?],)?
        $(vec: [$($vc:ident),* $(,)?],)?
        $(set: [$($st:ident),* $(,)?],)?
        $(map: [$($mp:ident),* $(,)?],)?
        $(custom: { $($cf:ident : $ce:expr),* $(,)? },)?
    ) => {
        $ty {
            $($($cp: $o.$cp,)*)?
            $($($cl: $o.$cl.clone(),)*)?
            $($($sn: non_empty_str(&$b.$sn, &$o.$sn).into(),)*)?
            $($($op: $o.$op.or($b.$op),)*)?
            $($($oc: opt_or($b.$oc.as_ref(), $o.$oc.as_ref()),)*)?
            $($($bo: $b.$bo || $o.$bo,)*)?
            $($($vc: merge_vec(&$b.$vc, &$o.$vc, $p),)*)?
            $($($st: merge_set(&$b.$st, &$o.$st),)*)?
            $($($mp: merge_map_replace(&$b.$mp, &$o.$mp),)*)?
            $($($cf: $ce,)*)?
        }
    };
}

fn merge_system(b: &SystemIdentity, o: &SystemIdentity) -> SystemIdentity {
    merge_struct!(SystemIdentity, b, o;
        opt: [device_role, ip_forwarding],
        opt_clone: [hostname],
    )
}

fn merge_vrf(b: &NeutralVrf, o: &NeutralVrf) -> NeutralVrf {
    merge_struct!(NeutralVrf, b, o;
        str_non_empty: [name],
        opt: [max_ecmp_paths, ipv4_routing, ipv6_routing],
        opt_clone: [description, route_distinguisher, leak_policy],
        set: [import_route_targets, export_route_targets],
    )
}

fn merge_l2(b: &SwitchportConfig, o: &SwitchportConfig) -> SwitchportConfig {
    let mut allowed_vlans = b.allowed_vlans.clone();
    allowed_vlans.extend(o.allowed_vlans.iter());
    merge_struct!(SwitchportConfig, b, o;
        opt: [mode, access_vlan, native_vlan, vlan_rewrite, mac_limit],
        opt_clone: [mac_limit_action],
        custom: { allowed_vlans: allowed_vlans },
    )
}

fn merge_l3(
    b: &Layer3InterfaceConfig,
    o: &Layer3InterfaceConfig,
    p: ListMergePolicy,
) -> Layer3InterfaceConfig {
    merge_struct!(Layer3InterfaceConfig, b, o, p;
        opt: [urpf_mode],
        opt_clone: [vrf, unnumbered_donor],
        bool_or: [ipv4_forwarding_enabled, local_proxy_arp, urpf_allow_default],
        vec: [ipv4_addresses, ipv6_addresses, static_arp_entries],
    )
}

fn merge_iface_security(
    b: &InterfaceSecurityConfig,
    o: &InterfaceSecurityConfig,
) -> InterfaceSecurityConfig {
    merge_struct!(InterfaceSecurityConfig, b, o;
        opt_clone: [
            ingress_ipv4_acl,
            egress_ipv4_acl,
            ingress_ipv6_acl,
            egress_ipv6_acl,
            pbr_policy,
            ipv6_pbr_policy,
        ],
    )
}

fn merge_vlan(b: &NeutralVlan, o: &NeutralVlan) -> NeutralVlan {
    merge_struct!(NeutralVlan, b, o;
        copy: [id],
        opt: [active],
        opt_clone: [name, extensions],
    )
}

fn merge_fhrp_group(
    b: &FirstHopRedundancyGroup,
    o: &FirstHopRedundancyGroup,
) -> FirstHopRedundancyGroup {
    merge_struct!(FirstHopRedundancyGroup, b, o;
        copy: [protocol, group_id, virtual_ip, priority],
        opt_clone: [virtual_mac, auth],
        bool_or: [preempt],
    )
}

fn merge_interface_services(
    b: &InterfaceServicesConfig,
    o: &InterfaceServicesConfig,
    p: ListMergePolicy,
) -> InterfaceServicesConfig {
    merge_struct!(InterfaceServicesConfig, b, o, p;
        opt: [voice_vlan, poe_enabled, ip_redirects, ipv6_redirects, sflow_enabled, cdp_enabled, lacp_fallback_timeout],
        opt_clone: [
            speed, loop_protect_vlans, qos_trust, ipv6_dhcp_mode, switchport_description,
            udld_mode, service_policy_in, service_policy_out, lacp_fallback_mode,
            voice_forwarding_class,
        ],
        bool_or: [loop_protect, ipv6_enabled, deactivated],
        vec: [dhcp_helpers, flow_monitors],
        map: [storm_control],
    )
}

fn merge_bgp_peer_group(b: &BgpPeerGroup, o: &BgpPeerGroup, p: ListMergePolicy) -> BgpPeerGroup {
    merge_struct!(BgpPeerGroup, b, o, p;
        str_non_empty: [name],
        opt: [local_address, ebgp_multihop, local_as, allowas_in, weight, maximum_prefix, enabled],
        opt_clone: [
            description, update_source, import_policy, export_policy, distribute_list_in,
            distribute_list_out, filter_list_in, filter_list_out, password,
            default_originate_route_map,
        ],
        bool_or: [
            next_hop_self, route_reflector_client, send_community, send_extended_community,
            soft_reconfiguration_inbound, soft_reconfiguration_inbound_always, default_originate,
            add_path_send, add_path_receive, local_as_no_prepend, local_as_replace_as,
            as_override, remove_private_as, remove_private_as_all, remove_private_as_replace_as,
            extended_nexthop, suppress_peer_as_on_export, advertise_peer_as,
        ],
        vec: [import_policy_chain, export_policy_chain, conditional_advertisements],
        custom: { remote_as: merge_remote_as(b.remote_as, o.remote_as) },
    )
}

fn merge_bgp_neighbor(b: &BgpNeighbor, o: &BgpNeighbor, p: ListMergePolicy) -> BgpNeighbor {
    merge_struct!(BgpNeighbor, b, o, p;
        copy: [peer_ip],
        opt: [
            local_address, ebgp_multihop, local_as, allowas_in, weight, maximum_prefix,
            activated, enabled,
        ],
        opt_clone: [
            description, update_source, import_policy, export_policy, distribute_list_in,
            distribute_list_out, filter_list_in, filter_list_out, password,
            default_originate_route_map, peer_group, session_vrf,
        ],
        bool_or: [
            next_hop_self, route_reflector_client, send_community, send_extended_community,
            soft_reconfiguration_inbound, soft_reconfiguration_inbound_always, default_originate,
            add_path_send, add_path_receive, local_as_no_prepend, local_as_replace_as,
            as_override, remove_private_as, remove_private_as_all, remove_private_as_replace_as,
            advertise_external, extended_nexthop, suppress_peer_as_on_export, advertise_peer_as,
        ],
        vec: [import_policy_chain, export_policy_chain, conditional_advertisements],
        custom: { remote_as: merge_remote_as(b.remote_as, o.remote_as) },
    )
}

fn merge_bgp_interface_neighbor(
    b: &BgpInterfaceNeighbor,
    o: &BgpInterfaceNeighbor,
) -> BgpInterfaceNeighbor {
    merge_struct!(BgpInterfaceNeighbor, b, o;
        str_non_empty: [interface],
        opt: [enabled],
        opt_clone: [peer_group],
        bool_or: [remote_as_external, extended_nexthop],
        custom: { remote_as: merge_remote_as(b.remote_as, o.remote_as) },
    )
}

fn merge_bgp_ipv6_neighbor(
    b: &BgpIpv6Neighbor,
    o: &BgpIpv6Neighbor,
    p: ListMergePolicy,
) -> BgpIpv6Neighbor {
    merge_struct!(BgpIpv6Neighbor, b, o, p;
        copy: [peer_ip],
        opt: [allowas_in, weight, maximum_prefix],
        opt_clone: [
            import_policy, export_policy, distribute_list_in, distribute_list_out,
            filter_list_in, filter_list_out, default_originate_route_map,
        ],
        bool_or: [
            next_hop_self, route_reflector_client, send_community, send_extended_community,
            soft_reconfiguration_inbound, default_originate, as_override, add_path_send,
            add_path_receive, remove_private_as,
        ],
        vec: [import_policy_chain, export_policy_chain],
    )
}

fn merge_bgp_ipv6_unicast(
    b: &BgpIpv6UnicastConfig,
    o: &BgpIpv6UnicastConfig,
    p: ListMergePolicy,
) -> BgpIpv6UnicastConfig {
    merge_struct!(BgpIpv6UnicastConfig, b, o, p;
        opt_clone: [redistribute_isis_policy],
        bool_or: [redistribute_connected, redistribute_static, redistribute_isis],
        vec: [networks],
        custom: {
            activated_neighbors: merge_keyed_vec(
                &b.activated_neighbors,
                &o.activated_neighbors,
                p,
                |x, y| x.peer_ip == y.peer_ip,
                |x, y| merge_bgp_ipv6_neighbor(x, y, p),
            ),
        },
    )
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn merge_ospf_area(b: &OspfArea, o: &OspfArea) -> OspfArea {
    OspfArea {
        id: o.id,
        stub: b.stub || o.stub,
        nssa: b.nssa || o.nssa,
    }
}

fn merge_bgp_process(b: &BgpProcess, o: &BgpProcess, p: ListMergePolicy) -> BgpProcess {
    merge_struct!(BgpProcess, b, o, p;
        copy: [local_as],
        clone: [vrf],
        opt: [
            router_id, confederation_id, maximum_paths, maximum_paths_ebgp, maximum_paths_ibgp,
            maximum_paths_eibgp, distance_ebgp, distance_ibgp, distance_local, maxas_limit,
            default_local_preference, distance_aggregate, install_aggregate_discard_route,
            default_local_weight, default_aggregate_origin, srv6_alloc_mode, update_delay_seconds,
        ],
        opt_clone: [
            redistribute_connected_policy, redistribute_static_policy, redistribute_ospf_policy,
            redistribute_rip_policy, redistribute_eigrp_policy, redistribute_isis_policy,
            resolution_import_policy, srv6_locator,
        ],
        bool_or: [
            multipath_relax, bestpath_med_missing_as_worst, redistribute_internal,
            redistribute_connected, redistribute_static, redistribute_ospf, redistribute_rip,
            redistribute_eigrp, redistribute_isis, deterministic_med, always_compare_med,
            export_active_rib_routes, auto_summary, aggregate_from_main_rib,
            undefined_route_map_permits, network_import_check_disabled,
            update_wait_for_convergence, update_wait_install,
        ],
        vec: [confederation_peers, dynamic_peer_ranges, networks, aggregates, conditional_injections],
        set: [advertise_only_aggregates],
        map: [network_policies],
        custom: {
            peer_groups: merge_map_deep(&b.peer_groups, &o.peer_groups, |x, y| merge_bgp_peer_group(x, y, p)),
            neighbors: merge_map_deep(&b.neighbors, &o.neighbors, |x, y| merge_bgp_neighbor(x, y, p)),
            ipv6_unicast: merge_opt(b.ipv6_unicast.as_ref(), o.ipv6_unicast.as_ref(), |x, y| merge_bgp_ipv6_unicast(x, y, p)),
            interface_neighbors: merge_map_deep(&b.interface_neighbors, &o.interface_neighbors, merge_bgp_interface_neighbor),
        },
    )
}

fn merge_ospf_process(b: &OspfProcess, o: &OspfProcess, p: ListMergePolicy) -> OspfProcess {
    merge_struct!(OspfProcess, b, o, p;
        copy: [router_id_selection],
        clone: [process_id, vrf],
        opt: [router_id, srgb],
        opt_clone: [ti_lfa, advanced],
        bool_or: [
            passive_interface_default, redistribute_connected, redistribute_static,
            sr_mpls_enabled, sr_mpls_prefer,
        ],
        vec: [networks],
        set: [passive_interfaces, active_interfaces],
        map: [interface_areas, interface_costs],
        custom: { areas: merge_map_deep(&b.areas, &o.areas, merge_ospf_area) },
    )
}

fn merge_ospfv3_process(b: &Ospfv3Process, o: &Ospfv3Process, p: ListMergePolicy) -> Ospfv3Process {
    merge_struct!(Ospfv3Process, b, o, p;
        copy: [address_family],
        clone: [process_id, vrf],
        opt: [router_id],
        bool_or: [redistribute_connected, redistribute_static],
        vec: [summary_addresses],
        set: [passive_interfaces, summary_not_advertise],
        map: [interfaces],
        custom: { areas: merge_map_deep(&b.areas, &o.areas, merge_ospf_area) },
    )
}

fn merge_isis_process(b: &IsisProcess, o: &IsisProcess, p: ListMergePolicy) -> IsisProcess {
    merge_struct!(IsisProcess, b, o, p;
        copy: [level, metric_style],
        clone: [tag, vrf],
        opt: [explicit_metric_style, srgb],
        opt_clone: [net_address, nsf_mode, ti_lfa],
        bool_or: [
            passive_interface_default, redistribute_connected, redistribute_static,
            redistribute_bgp, redistribute_ospf, ipv6_enabled, ipv6_multi_topology,
            distribute_link_state, log_adjacency_changes, microloop_avoidance_sr,
            sr_mpls_enabled, sr_mpls_prefer,
        ],
        vec: [redistributions, l2_to_l1_leaks, summary_addresses, srv6_locators],
        set: [passive_interfaces, active_interfaces],
        map: [affinity_map, flex_algos],
    )
}

fn merge_eigrp_process(b: &EigrpProcess, o: &EigrpProcess, p: ListMergePolicy) -> EigrpProcess {
    merge_struct!(EigrpProcess, b, o, p;
        copy: [asn, internal_ad, external_ad],
        clone: [vrf],
        opt: [router_id, default_metric, rib_scale],
        opt_clone: [
            redistribute_connected_policy, redistribute_static_policy,
            redistribute_bgp_policy, redistribute_ospf_policy,
        ],
        bool_or: [
            passive_interface_default, redistribute_connected, redistribute_static,
            redistribute_bgp, auto_summary, redistribute_ospf, wide_metrics,
        ],
        vec: [networks],
        set: [passive_interfaces, active_interfaces],
        map: [redistribute_eigrp],
        custom: { k_values: if o.k_values.is_default() { b.k_values } else { o.k_values } },
    )
}

fn merge_rip_process(b: &RipProcess, o: &RipProcess, p: ListMergePolicy) -> RipProcess {
    merge_struct!(RipProcess, b, o, p;
        copy: [version, admin_distance],
        clone: [vrf],
        opt: [default_metric],
        bool_or: [passive_interface_default, redistribute_connected, redistribute_static],
        vec: [networks],
        set: [passive_interfaces, active_interfaces],
    )
}

fn merge_vrf_multicast(
    b: &VrfMulticastConfig,
    o: &VrfMulticastConfig,
    p: ListMergePolicy,
) -> VrfMulticastConfig {
    let mut rp_config = b.rp_config.clone();
    if !o.rp_config.is_empty() {
        let (brp, orp) = (&b.rp_config, &o.rp_config);
        rp_config.static_rps = merge_vec(&brp.static_rps, &orp.static_rps, p);
        rp_config.bsr_candidate = opt_or(brp.bsr_candidate.as_ref(), orp.bsr_candidate.as_ref());
        rp_config.rp_candidates = merge_vec(&brp.rp_candidates, &orp.rp_candidates, p);
        rp_config.auto_rp_candidates =
            merge_vec(&brp.auto_rp_candidates, &orp.auto_rp_candidates, p);
        rp_config.auto_rp_mapping_agent = opt_or(
            brp.auto_rp_mapping_agent.as_ref(),
            orp.auto_rp_mapping_agent.as_ref(),
        );
        rp_config.auto_rp_listener = brp.auto_rp_listener || orp.auto_rp_listener;
        rp_config.embedded_rp_v6 = brp.embedded_rp_v6 || orp.embedded_rp_v6;
        for (rp_ip, peers) in &orp.anycast_rp_peers {
            rp_config
                .anycast_rp_peers
                .entry(*rp_ip)
                .or_default()
                .extend(peers.iter().copied());
        }
    }
    merge_struct!(VrfMulticastConfig, b, o, p;
        copy: [rpf_lookup_mode, multipath_mode],
        clone: [spt_switchover],
        opt_clone: [ssm_policy_acl, msdp, mvpn],
        bool_or: [enabled, ipv6_enabled, ssm_enabled],
        vec: [ssm_ranges_v4, ssm_ranges_v6, static_mroutes, active_sources],
        custom: { rp_config: rp_config },
    )
}

fn merge_multicast(
    b: &MulticastConfig,
    o: &MulticastConfig,
    p: ListMergePolicy,
) -> MulticastConfig {
    merge_struct!(MulticastConfig, b, o;
        map: [interfaces, igmp_snooping_vlans],
        custom: {
            vrfs: merge_map_deep(&b.vrfs, &o.vrfs, |x, y| merge_vrf_multicast(x, y, p)),
            mbgp: merge_opt(b.mbgp.as_ref(), o.mbgp.as_ref(), |x, y| MbgpConfig {
                networks_v4: merge_vec(&x.networks_v4, &y.networks_v4, p),
                networks_v6: merge_vec(&x.networks_v6, &y.networks_v6, p),
                neighbors: merge_keyed_vec(&x.neighbors, &y.neighbors, p, |a, c| a.peer_ip == c.peer_ip, |_, c| c.clone()),
            }),
            mvpn_bgp: merge_opt(b.mvpn_bgp.as_ref(), o.mvpn_bgp.as_ref(), |x, y| MvpnBgpConfig {
                neighbors: merge_keyed_vec(&x.neighbors, &y.neighbors, p, |a, c| a.peer_ip == c.peer_ip, |_, c| c.clone()),
                retain_route_target_all: x.retain_route_target_all || y.retain_route_target_all,
            }),
            mpls: merge_opt(b.mpls.as_ref(), o.mpls.as_ref(), |x, y| merge_struct!(MplsMulticastConfig, x, y, p;
                bool_or: [mldp_enabled, mldp_in_band, mldp_recursive_fec, mldp_mofrr],
                vec: [rsvp_p2mp_tunnels, sr_p2mp_policies],
                map: [bier_domains],
            )),
            evpn: merge_opt(b.evpn.as_ref(), o.evpn.as_ref(), |x, y| merge_struct!(EvpnMulticastConfig, x, y;
                opt: [sbd_vni],
                opt_clone: [underlay_tunnel],
                bool_or: [igmp_snooping_proxy, mld_snooping_proxy, smet_enabled, oism_enabled],
            )),
        },
    )
}

fn merge_iface_protocols(
    b: &InterfaceProtocols,
    o: &InterfaceProtocols,
    p: ListMergePolicy,
) -> InterfaceProtocols {
    merge_struct!(InterfaceProtocols, b, o;
        opt: [eigrp, stp, snmp_trap_link_status],
        opt_clone: [isis, ospfv3, mpls, bfd, nac_policy, evpn_esi],
        custom: {
            fhrp_groups: merge_keyed_vec(
                &b.fhrp_groups,
                &o.fhrp_groups,
                p,
                |x, y| x.protocol == y.protocol && x.group_id == y.group_id,
                merge_fhrp_group,
            ),
        },
    )
}

fn merge_interface(
    b: &InterfaceConfig,
    o: &InterfaceConfig,
    p: ListMergePolicy,
) -> InterfaceConfig {
    merge_struct!(InterfaceConfig, b, o;
        str_non_empty: [name],
        opt: [enabled, mtu, bandwidth_kbps],
        opt_clone: [description, bundle_id, tunnel],
        custom: {
            l2: merge_opt_arc(b.l2.as_ref(), o.l2.as_ref(), merge_l2),
            l3: merge_opt_box(b.l3.as_deref(), o.l3.as_deref(), |x, y| merge_l3(x, y, p)),
            security: merge_opt_arc(b.security.as_ref(), o.security.as_ref(), merge_iface_security),
            protocols: merge_opt_arc(b.protocols.as_ref(), o.protocols.as_ref(), |x, y| merge_iface_protocols(x, y, p)),
            services: merge_opt_arc(b.services.as_ref(), o.services.as_ref(), |x, y| merge_interface_services(x, y, p)),
        },
    )
}

fn merge_routing(b: &RoutingConfig, o: &RoutingConfig, p: ListMergePolicy) -> RoutingConfig {
    if o.is_empty() {
        return b.clone();
    }
    if b.is_empty() {
        return o.clone();
    }
    merge_struct!(RoutingConfig, b, o, p;
        vec: [static_routes],
        map: [bfd_profiles, track_objects],
        custom: {
            bgp_processes: merge_keyed_vec(&b.bgp_processes, &o.bgp_processes, p, |x, y| x.vrf == y.vrf && x.local_as == y.local_as, |x, y| merge_bgp_process(x, y, p)),
            ospf_processes: merge_keyed_vec(&b.ospf_processes, &o.ospf_processes, p, |x, y| x.vrf == y.vrf && x.process_id == y.process_id, |x, y| merge_ospf_process(x, y, p)),
            ospfv3_processes: merge_keyed_vec(&b.ospfv3_processes, &o.ospfv3_processes, p, |x, y| x.vrf == y.vrf && x.process_id == y.process_id, |x, y| merge_ospfv3_process(x, y, p)),
            isis_processes: merge_keyed_vec(&b.isis_processes, &o.isis_processes, p, |x, y| x.vrf == y.vrf && x.tag == y.tag, |x, y| merge_isis_process(x, y, p)),
            eigrp_processes: merge_keyed_vec(&b.eigrp_processes, &o.eigrp_processes, p, |x, y| x.vrf == y.vrf && x.asn == y.asn, |x, y| merge_eigrp_process(x, y, p)),
            rip_processes: merge_keyed_vec(&b.rip_processes, &o.rip_processes, p, |x, y| x.vrf == y.vrf, |x, y| merge_rip_process(x, y, p)),
            multicast: merge_opt_box(b.multicast.as_deref(), o.multicast.as_deref(), |x, y| merge_multicast(x, y, p)),
        },
    )
}

fn merge_catalog<V>(
    b: &crate::catalog::CatalogMap<V>,
    o: &crate::catalog::CatalogMap<V>,
) -> crate::catalog::CatalogMap<V> {
    if o.is_empty() {
        return b.clone();
    }
    if b.is_empty() {
        return o.clone();
    }
    let mut merged = b.clone();
    for (k, v) in o {
        merged.insert(Arc::clone(k), Arc::clone(v));
    }
    merged
}

fn merge_policy_arc(b: &Arc<PolicyCatalog>, o: &Arc<PolicyCatalog>) -> Arc<PolicyCatalog> {
    if Arc::ptr_eq(b, o) || o.is_empty() {
        return Arc::clone(b);
    }
    if b.is_empty() {
        return Arc::clone(o);
    }
    Arc::new(PolicyCatalog {
        prefix_lists: merge_catalog(&b.prefix_lists, &o.prefix_lists),
        community_lists: merge_catalog(&b.community_lists, &o.community_lists),
        as_path_lists: merge_catalog(&b.as_path_lists, &o.as_path_lists),
        route_policies: merge_catalog(&b.route_policies, &o.route_policies),
        route_conditions: merge_catalog(&b.route_conditions, &o.route_conditions),
    })
}

fn merge_switching(
    b: &SwitchingConfig,
    o: &SwitchingConfig,
    p: ListMergePolicy,
) -> SwitchingConfig {
    merge_struct!(SwitchingConfig, b, o, p;
        opt_clone: [stp, mlag, lldp],
        vec: [transparent_bridges],
        custom: { vlans: merge_map_deep(&b.vlans, &o.vlans, merge_vlan) },
    )
}

fn merge_security(b: &SecurityConfig, o: &SecurityConfig, p: ListMergePolicy) -> SecurityConfig {
    merge_struct!(SecurityConfig, b, o, p;
        vec: [nat_rules, zone_policies],
        map: [nat_pools, security_zones, webfilter_profiles],
        custom: {
            ipv4_acls: merge_catalog(&b.ipv4_acls, &o.ipv4_acls),
            ipv6_acls: merge_catalog(&b.ipv6_acls, &o.ipv6_acls),
            l2_acls: merge_catalog(&b.l2_acls, &o.l2_acls),
            network_object_groups: merge_catalog(&b.network_object_groups, &o.network_object_groups),
            service_object_groups: merge_catalog(&b.service_object_groups, &o.service_object_groups),
            application_groups: merge_catalog(&b.application_groups, &o.application_groups),
            firewall_sessions: if o.firewall_sessions.is_default() {
                b.firewall_sessions
            } else {
                o.firewall_sessions
            },
        },
    )
}

fn merge_overlays(b: &OverlayTeConfig, o: &OverlayTeConfig, p: ListMergePolicy) -> OverlayTeConfig {
    merge_struct!(OverlayTeConfig, b, o, p;
        opt_clone: [mpls, srv6, sdwan_overlay],
        vec: [local_evpn_type2_routes],
        map: [vxlan_vnis, pbr_policies],
    )
}

fn merge_services(b: &ServiceConfig, o: &ServiceConfig) -> ServiceConfig {
    merge_struct!(ServiceConfig, b, o;
        bool_or: [nac_global_enabled, nac_user_roles_enabled],
        map: [lb_pools, virtual_servers, qos_class_maps, qos_policy_maps, nac_user_roles],
    )
}

fn merge_vec_in_place<T: Clone + PartialEq>(dst: &mut Vec<T>, o: &[T], p: ListMergePolicy) {
    *dst = merge_vec(dst, o, p);
}

#[allow(clippy::too_many_lines)]
fn merge_management_arc(
    base: Option<&Arc<ManagementConfig>>,
    overlay: Option<&Arc<ManagementConfig>>,
    p: ListMergePolicy,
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
            let mut m = (**b).clone();
            for (dst, src) in [
                (&mut m.identity.domain_name, &o.identity.domain_name),
                (&mut m.identity.timezone, &o.identity.timezone),
                (&mut m.identity.login_banner, &o.identity.login_banner),
                (&mut m.identity.motd_banner, &o.identity.motd_banner),
                (
                    &mut m.time_and_naming.ntp_source_iface,
                    &o.time_and_naming.ntp_source_iface,
                ),
                (
                    &mut m.time_and_naming.timesync_mode,
                    &o.time_and_naming.timesync_mode,
                ),
                (
                    &mut m.observability.syslog_source_iface,
                    &o.observability.syslog_source_iface,
                ),
                (
                    &mut m.observability.snmp.location,
                    &o.observability.snmp.location,
                ),
                (
                    &mut m.observability.snmp.contact,
                    &o.observability.snmp.contact,
                ),
                (&mut m.copp.service_policy_in, &o.copp.service_policy_in),
                (&mut m.copp.service_policy_out, &o.copp.service_policy_out),
                (&mut m.copp.host_protect_acl_v4, &o.copp.host_protect_acl_v4),
                (&mut m.copp.host_protect_acl_v6, &o.copp.host_protect_acl_v6),
            ] {
                overwrite_opt(dst, src.as_ref());
            }
            overwrite_opt(&mut m.access.ssh, o.access.ssh.as_ref());
            overwrite_opt(&mut m.access.console, o.access.console.as_ref());
            overwrite_opt(
                &mut m.observability.syslog_buffer_bytes,
                o.observability.syslog_buffer_bytes.as_ref(),
            );

            m.time_and_naming.ntp_enabled |= o.time_and_naming.ntp_enabled;
            m.time_and_naming.ntp_unicast |= o.time_and_naming.ntp_unicast;
            m.time_and_naming.ntp_keys =
                merge_map_replace(&b.time_and_naming.ntp_keys, &o.time_and_naming.ntp_keys);
            m.aaa.server_groups = merge_map_replace(&b.aaa.server_groups, &o.aaa.server_groups);
            m.aaa.local_users = merge_map_replace(&b.aaa.local_users, &o.aaa.local_users);

            merge_vec_in_place(
                &mut m.time_and_naming.ntp_servers,
                &o.time_and_naming.ntp_servers,
                p,
            );
            merge_vec_in_place(
                &mut m.time_and_naming.dns_servers,
                &o.time_and_naming.dns_servers,
                p,
            );
            merge_vec_in_place(&mut m.aaa.login_lists, &o.aaa.login_lists, p);
            merge_vec_in_place(
                &mut m.aaa.authorization_lists,
                &o.aaa.authorization_lists,
                p,
            );
            merge_vec_in_place(&mut m.aaa.accounting_lists, &o.aaa.accounting_lists, p);
            merge_vec_in_place(&mut m.access.vty_lines, &o.access.vty_lines, p);
            merge_vec_in_place(&mut m.access.apis, &o.access.apis, p);
            merge_vec_in_place(
                &mut m.observability.syslog_hosts,
                &o.observability.syslog_hosts,
                p,
            );
            merge_vec_in_place(
                &mut m.observability.snmp.communities,
                &o.observability.snmp.communities,
                p,
            );
            merge_vec_in_place(
                &mut m.observability.snmp.v3_users,
                &o.observability.snmp.v3_users,
                p,
            );
            merge_vec_in_place(
                &mut m.observability.snmp.trap_hosts,
                &o.observability.snmp.trap_hosts,
                p,
            );
            merge_vec_in_place(
                &mut m.observability.flow_exporters,
                &o.observability.flow_exporters,
                p,
            );
            merge_vec_in_place(
                &mut m.observability.telemetry_subscriptions,
                &o.observability.telemetry_subscriptions,
                p,
            );
            Some(Arc::new(m))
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
    merge_map_deep(base, overlay, merge_json_value)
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
        let mut out = Self {
            system: merge_system(&self.system, &overlay.system),
            vrfs: merge_map_deep(&self.vrfs, &overlay.vrfs, merge_vrf),
            interfaces: merge_map_deep(&self.interfaces, &overlay.interfaces, |b, o| {
                merge_interface(b, o, lp)
            }),
            routing: Arc::new(merge_routing(&self.routing, &overlay.routing, lp)),
            policy: merge_policy_arc(&self.policy, &overlay.policy),
            switching: merge_opt_arc(
                self.switching.as_ref(),
                overlay.switching.as_ref(),
                |b, o| merge_switching(b, o, lp),
            ),
            security: merge_opt_arc(self.security.as_ref(), overlay.security.as_ref(), |b, o| {
                merge_security(b, o, lp)
            }),
            overlays: merge_opt_box(
                self.overlays.as_deref(),
                overlay.overlays.as_deref(),
                |b, o| merge_overlays(b, o, lp),
            ),
            services: merge_opt_arc(
                self.services.as_ref(),
                overlay.services.as_ref(),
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
        && let Some(sw) = cfg.switching.as_mut()
    {
        let sw = Arc::make_mut(sw);
        for vid in &opts.remove_vlans {
            sw.vlans.remove(vid);
        }
    }
    if !opts.remove_bgp_neighbors.is_empty() {
        for bgp in &mut cfg.routing_mut().bgp_processes {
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
            if let Some(svc_arc) = cfg
                .interfaces
                .get_mut(*iface)
                .and_then(|i| i.services.as_mut())
            {
                let svc = Arc::make_mut(svc_arc);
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
                    .and_then(|i| i.protocols.as_mut())
            {
                for g in &mut Arc::make_mut(protos).fhrp_groups {
                    if format!("{:?}", g.protocol).eq_ignore_ascii_case(proto) && g.group_id == gid
                    {
                        g.preempt = val;
                    }
                }
            }
        }
        ["routing", "bgp", vrf, asn, field] => {
            if let Ok(local_as) = asn.parse::<u32>()
                && let Some(bgp) = cfg
                    .routing_mut()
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
                    .routing_mut()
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
