//! Cross-VRF route leaking engine: automatic BGP Route-Target import/export
//! leaking and Junos `routing-options rib-groups` cross-VRF installation.
//!
//! Leaked routes are installed in the target VRF's [`VrfRib`] with
//! [`RibNextHop::NextVrf`] pointing at the source VRF so FIB compilation
//! (`FibAction::NextVrf`) and concrete/symbolic traceroute resolve the
//! cross-VRF next-hop seamlessly without duplicating interface state.

use std::collections::{BTreeMap, BTreeSet};

use hier_config_ir::{
    CrossVrfRouteProvenance, NeutralConfig, RoutePolicyContext, VrfLeakMechanism,
    evaluate_route_policy_with_acls,
};

use crate::rib::{EBGP_ADMIN_DISTANCE, RibNextHop, RibRoute, VrfRib};

/// Returns `true` if `config` defines any VRF Route-Target leaking or Junos `rib-groups`.
#[must_use]
pub fn has_vrf_leaking(config: &NeutralConfig) -> bool {
    if !config.rib_groups.is_empty() || !config.vrf_leak_configs.is_empty() {
        return true;
    }
    let has_export = config
        .vrfs
        .values()
        .any(|v| !v.export_route_targets.is_empty());
    let has_import = config
        .vrfs
        .values()
        .any(|v| !v.import_route_targets.is_empty());
    has_export && has_import
}

/// Computes leaked cross-VRF routes for `config` given its current per-VRF RIBs,
/// appending them to `dynamic_by_vrf` and returning sorted [`CrossVrfRouteProvenance`] records.
pub(crate) fn compute_device_vrf_leaks(
    config: &NeutralConfig,
    device_ribs: &BTreeMap<String, VrfRib>,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) -> Vec<CrossVrfRouteProvenance> {
    let mut provenance = BTreeSet::new();

    leak_via_bgp_route_targets(config, device_ribs, dynamic_by_vrf, &mut provenance);
    leak_via_junos_rib_groups(config, device_ribs, dynamic_by_vrf, &mut provenance);

    provenance.into_iter().collect()
}

fn effective_vrf_rts(
    config: &NeutralConfig,
    vrf_name: &str,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut import_rts = BTreeSet::new();
    let mut export_rts = BTreeSet::new();
    if let Some(vrf) = config.vrfs.get(vrf_name) {
        import_rts.extend(vrf.import_route_targets.iter().cloned());
        export_rts.extend(vrf.export_route_targets.iter().cloned());
    }
    if let Some(leak) = config.vrf_leak_configs.get(vrf_name) {
        import_rts.extend(leak.import_route_targets.iter().cloned());
        export_rts.extend(leak.export_route_targets.iter().cloned());
    }
    (import_rts, export_rts)
}

fn evaluate_optional_leak_policy(
    config: &NeutralConfig,
    policy_name: Option<&str>,
    route: &RibRoute,
) -> bool {
    let Some(name) = policy_name else {
        return true;
    };
    let Some(pol) = config.route_policies.get(name) else {
        return false;
    };
    let mut ctx = RoutePolicyContext {
        prefix: route.prefix,
        local_preference: 100,
        metric: route.metric,
        as_path: Vec::new(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: None,
        tag: None,
    };
    evaluate_route_policy_with_acls(
        pol,
        &mut ctx,
        &config.prefix_lists,
        &config.community_lists,
        &config.as_path_lists,
        &config.ipv4_acls,
    )
}

fn leak_via_bgp_route_targets(
    config: &NeutralConfig,
    device_ribs: &BTreeMap<String, VrfRib>,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
    provenance: &mut BTreeSet<CrossVrfRouteProvenance>,
) {
    let mut all_vrfs: BTreeSet<&str> = config.vrfs.keys().map(String::as_str).collect();
    all_vrfs.extend(config.vrf_leak_configs.keys().map(String::as_str));

    let rt_map: BTreeMap<&str, (BTreeSet<String>, BTreeSet<String>)> = all_vrfs
        .iter()
        .map(|&v| (v, effective_vrf_rts(config, v)))
        .collect();

    for (&src_vrf, (_, src_exports)) in &rt_map {
        if src_exports.is_empty() {
            continue;
        }
        let Some(src_rib) = device_ribs.get(src_vrf) else {
            continue;
        };
        let export_map = config
            .vrf_leak_configs
            .get(src_vrf)
            .and_then(|l| l.export_route_map.as_deref());

        for (&dst_vrf, (dst_imports, _)) in &rt_map {
            if src_vrf == dst_vrf || dst_imports.is_empty() {
                continue;
            }
            let Some(matching_rt) = src_exports.intersection(dst_imports).next() else {
                continue;
            };
            let import_map = config
                .vrf_leak_configs
                .get(dst_vrf)
                .and_then(|l| l.import_route_map.as_deref());

            let dst_bucket = dynamic_by_vrf.entry(dst_vrf.to_string()).or_default();
            for route in src_rib.all_routes() {
                // Prevent transitive NextVrf chaining loops.
                if matches!(route.next_hop, RibNextHop::NextVrf { .. }) {
                    continue;
                }
                if !evaluate_optional_leak_policy(config, export_map, route) {
                    continue;
                }
                if !evaluate_optional_leak_policy(config, import_map, route) {
                    continue;
                }
                dst_bucket.push(RibRoute {
                    prefix: route.prefix,
                    protocol: route.protocol,
                    admin_distance: route.admin_distance.max(EBGP_ADMIN_DISTANCE),
                    metric: route.metric,
                    next_hop: RibNextHop::NextVrf {
                        vrf: src_vrf.to_string(),
                    },
                    tag: route.tag,
                });
                provenance.insert(CrossVrfRouteProvenance {
                    source_vrf: src_vrf.to_string(),
                    target_vrf: dst_vrf.to_string(),
                    prefix: route.prefix,
                    mechanism: VrfLeakMechanism::BgpRouteTarget {
                        route_target: matching_rt.clone(),
                    },
                });
            }
        }
    }
}

fn leak_via_junos_rib_groups(
    config: &NeutralConfig,
    device_ribs: &BTreeMap<String, VrfRib>,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
    provenance: &mut BTreeSet<CrossVrfRouteProvenance>,
) {
    for rg in config.rib_groups.values() {
        let Some(src_vrf) = rg.source_vrf() else {
            continue;
        };
        let Some(src_rib) = device_ribs.get(src_vrf) else {
            continue;
        };
        let target_vrfs = rg.target_vrfs();
        if target_vrfs.is_empty() {
            continue;
        }
        let import_pol = rg.import_policy.as_deref();

        for dst_vrf in target_vrfs {
            let dst_bucket = dynamic_by_vrf.entry(dst_vrf.to_string()).or_default();
            for route in src_rib.all_routes() {
                if matches!(route.next_hop, RibNextHop::NextVrf { .. }) {
                    continue;
                }
                if !evaluate_optional_leak_policy(config, import_pol, route) {
                    continue;
                }
                dst_bucket.push(RibRoute {
                    prefix: route.prefix,
                    protocol: route.protocol,
                    admin_distance: route.admin_distance.max(EBGP_ADMIN_DISTANCE),
                    metric: route.metric,
                    next_hop: RibNextHop::NextVrf {
                        vrf: src_vrf.to_string(),
                    },
                    tag: route.tag,
                });
                provenance.insert(CrossVrfRouteProvenance {
                    source_vrf: src_vrf.to_string(),
                    target_vrf: dst_vrf.to_string(),
                    prefix: route.prefix,
                    mechanism: VrfLeakMechanism::JunosRibGroup {
                        rib_group: rg.name.clone(),
                    },
                });
            }
        }
    }
}
