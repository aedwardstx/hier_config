//! AVD-style hierarchical deep-merge for [`NeutralConfig`] (`fabric -> pod -> rack -> leaf`).
//!
//! Preserves algebraic invariants:
//! - Right identity: `a.merge(&NeutralConfig::default()) == a`
//! - Left identity: `NeutralConfig::default().merge(&a) == a`
//! - Associativity: `(a.merge(&b)).merge(&c) == a.merge(&(b.merge(&c)))`
//! - `Arc::ptr_eq` fast paths avoid cloning unchanged `Arc<PolicyCatalog>` and
//!   `Arc<ManagementConfig>` subtrees.

use crate::interface::{
    InterfaceConfig, InterfaceProtocols, InterfaceSecurityConfig, Layer3InterfaceConfig,
    SwitchportConfig,
};
use crate::management::ManagementConfig;
use crate::overlays::OverlayTeConfig;
use crate::routing::{PolicyCatalog, RoutingConfig};
use crate::schema::{NeutralConfig, NeutralVrf};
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
        fhrp_groups: merge_vec(&base.fhrp_groups, &overlay.fhrp_groups, policy),
        stp: overlay.stp.or(base.stp),
        nac_policy: overlay
            .nac_policy
            .clone()
            .or_else(|| base.nac_policy.clone()),
        evpn_esi: overlay.evpn_esi.clone().or_else(|| base.evpn_esi.clone()),
        snmp_trap_link_status: overlay.snmp_trap_link_status.or(base.snmp_trap_link_status),
        services: overlay.services.clone().or_else(|| base.services.clone()),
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
        enabled: overlay.enabled,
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
        bgp_processes: merge_vec(&base.bgp_processes, &overlay.bgp_processes, policy),
        ospf_processes: merge_vec(&base.ospf_processes, &overlay.ospf_processes, policy),
        ospfv3_processes: merge_vec(&base.ospfv3_processes, &overlay.ospfv3_processes, policy),
        isis_processes: merge_vec(&base.isis_processes, &overlay.isis_processes, policy),
        eigrp_processes: merge_vec(&base.eigrp_processes, &overlay.eigrp_processes, policy),
        rip_processes: merge_vec(&base.rip_processes, &overlay.rip_processes, policy),
        bfd_profiles: merge_map_replace(&base.bfd_profiles, &overlay.bfd_profiles),
        track_objects: merge_map_replace(&base.track_objects, &overlay.track_objects),
        multicast: overlay.multicast.clone().or_else(|| base.multicast.clone()),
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
    SwitchingConfig {
        vlans: merge_map_replace(&base.vlans, &overlay.vlans),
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
            defined_structures: merge_opt_box(
                self.defined_structures.as_deref(),
                overlay.defined_structures.as_deref(),
                merge_set,
            ),
            structure_references: merge_opt_box(
                self.structure_references.as_deref(),
                overlay.structure_references.as_deref(),
                |b, o| merge_vec(b, o, lp),
            ),
        }
    }
}
