//! Cross-VRF route leaking engine: automatic BGP Route-Target import/export
//! leaking and named RIB-group cross-VRF installation.
//!
//! Leaked routes are installed in the target VRF's [`VrfRib`] with
//! [`RibNextHop::NextVrf`] pointing at the source VRF so FIB compilation
//! (`FibAction::NextVrf`) and concrete/symbolic traceroute resolve the
//! cross-VRF next-hop seamlessly without duplicating interface state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hier_config_ir::{
    CrossVrfRouteProvenance, DEFAULT_VRF, NeutralConfig, RoutePolicyContext, VrfLeakMechanism,
    evaluate_route_policy_full_with_all_acls,
};

use crate::rib::{
    EBGP_ADMIN_DISTANCE, RibNextHop, RibRoute, RouteProtocol, canonical_prefix, rib_protocol_name,
    route_protocol_source,
};
use crate::route_arena::{CompactNextHop, PackedVrfRib, RouteArena};

/// Returns `true` if `device` defines any VRF Route-Target leaking or RIB-groups.
#[must_use]
pub fn has_vrf_leaking(device: &hier_config_ir::DeviceConfig) -> bool {
    if device
        .vendor_ext
        .as_deref()
        .is_some_and(|ve| !ve.data().rib_groups.is_empty())
    {
        return true;
    }
    let config = &device.neutral;
    if config.vrfs.values().any(|v| {
        v.leak_policy
            .as_deref()
            .is_some_and(|l| l.export_route_map.is_some() || l.import_route_map.is_some())
    }) {
        return true;
    }
    let rt_map: Vec<(&str, BTreeSet<String>, BTreeSet<String>)> = config
        .vrfs
        .keys()
        .map(|name| {
            let (imp, exp) = effective_vrf_rts(config, name);
            (name.as_str(), imp, exp)
        })
        .collect();
    for (src_name, _, src_exp) in &rt_map {
        if src_exp.is_empty() {
            continue;
        }
        for (dst_name, dst_imp, _) in &rt_map {
            if src_name == dst_name || dst_imp.is_empty() {
                continue;
            }
            if src_exp.iter().any(|rt| dst_imp.contains(rt)) {
                return true;
            }
        }
    }
    false
}

/// Computes leaked cross-VRF routes for `device` directly from its packed per-VRF RIBs
/// (zero `VrfRib` unpacking), appending them to `dynamic_by_vrf` and returning sorted
/// [`CrossVrfRouteProvenance`] records.
pub fn compute_device_vrf_leaks(
    device: &hier_config_ir::DeviceConfig,
    device_ribs: &BTreeMap<String, PackedVrfRib>,
    route_arena: &RouteArena,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) -> Vec<CrossVrfRouteProvenance> {
    let config = &device.neutral;
    let mut provenance = BTreeSet::new();
    let conditions = compute_vrf_rib_conditions(config, device_ribs, route_arena);

    leak_via_bgp_route_targets(
        config,
        device_ribs,
        route_arena,
        &conditions,
        dynamic_by_vrf,
        &mut provenance,
    );
    leak_via_rib_groups(
        device,
        device_ribs,
        route_arena,
        &conditions,
        dynamic_by_vrf,
        &mut provenance,
    );

    provenance.into_iter().collect()
}

pub fn compute_satisfied_conditions_with(
    config: &NeutralConfig,
    mut has_prefix: impl FnMut(&str, hier_config_ir::IpPrefix) -> bool,
) -> Arc<BTreeSet<String>> {
    if config.policy.route_conditions.is_empty() {
        return hier_config_ir::empty_satisfied_conditions();
    }
    let mut satisfied = BTreeSet::new();
    for (name, cond) in &config.policy.route_conditions {
        let eff_vrf = if cond.vrf == "master" {
            DEFAULT_VRF
        } else {
            cond.vrf.as_str()
        };
        if has_prefix(eff_vrf, canonical_prefix(cond.prefix)) {
            satisfied.insert(name.to_string());
        }
    }
    if satisfied.is_empty() {
        hier_config_ir::empty_satisfied_conditions()
    } else {
        Arc::new(satisfied)
    }
}

fn compute_vrf_rib_conditions(
    config: &NeutralConfig,
    device_ribs: &BTreeMap<String, PackedVrfRib>,
    route_arena: &RouteArena,
) -> Arc<BTreeSet<String>> {
    compute_satisfied_conditions_with(config, |eff_vrf, canon| {
        device_ribs
            .get(eff_vrf)
            .is_some_and(|rib| !rib.lookup_prefix(canon, route_arena).is_empty())
    })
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
        if let Some(leak) = vrf.leak_policy.as_deref() {
            import_rts.extend(leak.import_route_targets.iter().cloned());
            export_rts.extend(leak.export_route_targets.iter().cloned());
        }
    }
    (import_rts, export_rts)
}

#[derive(Clone, Copy)]
struct PackedLeakRoute<'a> {
    prefix: hier_config_ir::IpPrefix,
    protocol: RouteProtocol,
    admin_distance: u8,
    metric: u32,
    tag: Option<u32>,
    nh_iface: Option<&'a str>,
}

fn for_each_leakable_packed_route<'a>(
    src_rib: &'a PackedVrfRib,
    route_arena: &RouteArena,
    mut visit: impl FnMut(PackedLeakRoute<'a>),
) {
    for entry in src_rib.iter() {
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        let protocol = entry.protocol();
        let admin_distance = entry.admin_distance();
        let (metric, tag) = src_rib.decode_metric_tag(*entry);
        for &nh in nhs {
            // Prevent transitive NextVrf chaining loops.
            if matches!(nh, CompactNextHop::NextVrf { .. }) {
                continue;
            }
            let nh_iface = match nh {
                CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                    src_rib
                        .ifaces()
                        .get(usize::from(iface.0))
                        .map(String::as_str)
                }
                CompactNextHop::Ip { .. }
                | CompactNextHop::Discard
                | CompactNextHop::NextVrf { .. } => None,
            };
            visit(PackedLeakRoute {
                prefix,
                protocol,
                admin_distance,
                metric,
                tag,
                nh_iface,
            });
        }
    }
}

fn make_leak_policy_ctx(
    config: &NeutralConfig,
    src_vrf: &str,
    conditions: &Arc<BTreeSet<String>>,
    route: PackedLeakRoute<'_>,
    export_rts: &BTreeSet<String>,
) -> RoutePolicyContext {
    let (source_protocol, is_external_route) = route_protocol_source(route.protocol);
    let mut communities = BTreeSet::new();
    for rt in export_rts {
        communities.insert(rt.clone());
        if !rt.starts_with("target:") {
            communities.insert(format!("target:{rt}"));
        }
    }
    let (as_path, color, color2) = if route.protocol == RouteProtocol::Static {
        config
            .routing
            .static_routes
            .iter()
            .filter(|sr| sr.vrf == src_vrf && canonical_prefix(sr.prefix) == route.prefix)
            .min_by_key(|sr| sr.admin_distance.unwrap_or(1))
            .map_or((Vec::new(), None, None), |sr| {
                (sr.as_path.clone(), sr.color, sr.color2)
            })
    } else {
        (Vec::new(), None, None)
    };
    RoutePolicyContext {
        prefix: route.prefix,
        local_preference: 100,
        metric: route.metric,
        as_path,
        communities,
        next_hop: None,
        origin: None,
        tag: route.tag,
        color,
        color2,
        satisfied_conditions: Arc::clone(conditions),
        source_vrf: Some(src_vrf.to_string()),
        next_hop_self: false,
        protocol: Some(rib_protocol_name(route.protocol)),
        weight: None,
        source_protocol,
        is_external_route,
    }
}

fn evaluate_leak_policy_ctx(
    config: &NeutralConfig,
    policy_name: Option<&str>,
    route: PackedLeakRoute<'_>,
    ctx: &mut RoutePolicyContext,
) -> bool {
    let Some(name) = policy_name else {
        return true;
    };
    let Some(pol) = config.policy.route_policies.get(name) else {
        return false;
    };
    let ipv4_acls = config.ipv4_acls_or_empty();
    let ipv6_acls = config.ipv6_acls_or_empty();
    evaluate_route_policy_full_with_all_acls(
        pol,
        ctx,
        &config.policy.prefix_lists,
        &config.policy.community_lists,
        &config.policy.as_path_lists,
        ipv4_acls,
        ipv6_acls,
        &config.policy.route_policies,
        route.nh_iface,
    )
}

fn leaked_admin_distance(route: PackedLeakRoute<'_>) -> u8 {
    if route.protocol == RouteProtocol::Connected {
        0
    } else {
        route.admin_distance.max(EBGP_ADMIN_DISTANCE)
    }
}

fn strip_target_prefix(c: &str) -> &str {
    c.strip_prefix("target:").unwrap_or(c)
}

fn leak_via_bgp_route_targets(
    config: &NeutralConfig,
    device_ribs: &BTreeMap<String, PackedVrfRib>,
    route_arena: &RouteArena,
    conditions: &Arc<BTreeSet<String>>,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
    provenance: &mut BTreeSet<CrossVrfRouteProvenance>,
) {
    let all_vrfs: BTreeSet<&str> = config.vrfs.keys().map(String::as_str).collect();

    let rt_map: BTreeMap<&str, (BTreeSet<String>, BTreeSet<String>)> = all_vrfs
        .iter()
        .map(|&v| (v, effective_vrf_rts(config, v)))
        .collect();

    for (&src_vrf, (_, src_exports)) in &rt_map {
        let export_map = config
            .vrfs
            .get(src_vrf)
            .and_then(|v| v.leak_policy.as_deref())
            .and_then(|l| l.export_route_map.as_deref());
        if src_exports.is_empty() && export_map.is_none() {
            continue;
        }
        let Some(src_rib) = device_ribs.get(src_vrf) else {
            continue;
        };

        for (&dst_vrf, (dst_imports, _)) in &rt_map {
            if src_vrf == dst_vrf {
                continue;
            }
            let import_map = config
                .vrfs
                .get(dst_vrf)
                .and_then(|v| v.leak_policy.as_deref())
                .and_then(|l| l.import_route_map.as_deref());
            if dst_imports.is_empty() && import_map.is_none() {
                continue;
            }
            let static_rt_match = src_exports.intersection(dst_imports).next().cloned();
            if static_rt_match.is_none() && export_map.is_none() {
                continue;
            }

            let dst_bucket = dynamic_by_vrf.entry(dst_vrf.to_string()).or_default();
            for_each_leakable_packed_route(src_rib, route_arena, |route| {
                let mut ctx = make_leak_policy_ctx(config, src_vrf, conditions, route, src_exports);
                if !evaluate_leak_policy_ctx(config, export_map, route, &mut ctx) {
                    return;
                }
                let matched_rt = if let Some(rt) = &static_rt_match {
                    Some(rt.clone())
                } else if !dst_imports.is_empty() {
                    ctx.communities
                        .iter()
                        .map(|c| strip_target_prefix(c))
                        .find(|rt| dst_imports.contains(*rt))
                        .map(str::to_string)
                } else if import_map.is_some() {
                    // Policy-driven `vrf-export` -> `vrf-import` (`LV#117`): require import policy match.
                    Some(
                        ctx.communities
                            .iter()
                            .find_map(|c| c.strip_prefix("target:"))
                            .unwrap_or("policy")
                            .to_string(),
                    )
                } else {
                    None
                };
                let Some(rt_label) = matched_rt else {
                    return;
                };
                if !evaluate_leak_policy_ctx(config, import_map, route, &mut ctx) {
                    return;
                }
                record_leaked_route(
                    dst_bucket,
                    provenance,
                    src_vrf,
                    dst_vrf,
                    route,
                    &ctx,
                    VrfLeakMechanism::BgpRouteTarget {
                        route_target: rt_label,
                    },
                );
            });
        }
    }
}

fn record_leaked_route(
    dst_bucket: &mut Vec<RibRoute>,
    provenance: &mut BTreeSet<CrossVrfRouteProvenance>,
    src_vrf: &str,
    dst_vrf: &str,
    route: PackedLeakRoute<'_>,
    ctx: &RoutePolicyContext,
    mechanism: VrfLeakMechanism,
) {
    dst_bucket.push(RibRoute {
        prefix: route.prefix,
        protocol: route.protocol,
        admin_distance: leaked_admin_distance(route),
        metric: ctx.metric,
        next_hop: RibNextHop::NextVrf {
            vrf: src_vrf.to_string(),
        },
        tag: ctx.tag,
    });
    provenance.insert(CrossVrfRouteProvenance {
        source_vrf: src_vrf.to_string(),
        target_vrf: dst_vrf.to_string(),
        prefix: route.prefix,
        mechanism,
    });
}

fn leak_via_rib_groups(
    device: &hier_config_ir::DeviceConfig,
    device_ribs: &BTreeMap<String, PackedVrfRib>,
    route_arena: &RouteArena,
    conditions: &Arc<BTreeSet<String>>,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
    provenance: &mut BTreeSet<CrossVrfRouteProvenance>,
) {
    let Some(rib_groups) = device
        .vendor_ext
        .as_deref()
        .map(|ve| &ve.data().rib_groups)
        .filter(|m| !m.is_empty())
    else {
        return;
    };
    let config = &device.neutral;
    let empty_rts = BTreeSet::new();
    for rg in rib_groups.values() {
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
            for_each_leakable_packed_route(src_rib, route_arena, |route| {
                let mut ctx = make_leak_policy_ctx(config, src_vrf, conditions, route, &empty_rts);
                if !evaluate_leak_policy_ctx(config, import_pol, route, &mut ctx) {
                    return;
                }
                record_leaked_route(
                    dst_bucket,
                    provenance,
                    src_vrf,
                    dst_vrf,
                    route,
                    &ctx,
                    VrfLeakMechanism::RibGroup {
                        rib_group: rg.name.clone(),
                    },
                );
            });
        }
    }
}
