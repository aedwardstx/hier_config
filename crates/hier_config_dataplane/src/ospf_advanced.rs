//! Advanced OSPF control-plane propagation engine.
//!
//! Supports:
//! - Intra-area, inter-area (Type-3), Type-1 external (`OspfE1`), and Type-2
//!   external (`OspfE2`) LSA propagation and RFC 2328 §16.4 preference ranking
//! - Stub, totally-stubby, NSSA, and totally-NSSA area filtering, automatic ABR
//!   default route origination, NSSA Type-7 -> Type-5 translation, and
//!   `area <id> nssa no-redistribution`
//! - `default-information originate [always] [metric <m>] [metric-type 1|2] [route-map <rm>]`
//! - `max-metric router-lsa` (RFC 3137 transit cost `65535`)
//! - Per-interface `OspfNetworkType` (`/32` loopback advertisement unless `PointToPoint`)
//! - Redistribution of connected, static, and BGP routes with route-policy filtering

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralConfig, OspfAdvancedConfig, OspfAreaType,
    OspfExternalMetricType, OspfNetworkType, OspfProcess, OspfRedistributePolicy,
    OspfRedistributeSource, RoutePolicyContext, evaluate_route_policy_with_acls,
    is_loopback_interface_name, ospf_advanced_key,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::rib::{OSPF_ADMIN_DISTANCE, RibNextHop, RibRoute, RouteProtocol, VrfRib};

/// RFC 3137 `max-metric router-lsa` transit cost.
pub const OSPF_MAX_METRIC_COST: u32 = 65_535;

/// Default external metric for `default-information originate` (Cisco IOS / Batfish).
pub const OSPF_DEFAULT_ORIGINATE_METRIC: u32 = 1;

/// Default seed metric for redistributed routes into OSPF (Cisco IOS / Batfish).
pub const OSPF_DEFAULT_REDISTRIBUTE_METRIC: u32 = 20;

/// `(device_name, vrf_name)` key for per-VRF OSPF tables.
pub(crate) type OspfNodeVrfKey = (String, String);

/// OSPF route precedence tier per RFC 2328 §16.4 (`IntraArea < InterArea < ExternalE1 < ExternalE2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum OspfRouteKind {
    IntraArea,
    InterArea,
    ExternalE1,
    ExternalE2,
}

/// Internal OSPF RIB entry tracked during iterative fixed-point convergence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OspfRoute {
    pub prefix: IpPrefix,
    pub area: u32,
    pub kind: OspfRouteKind,
    /// Total cost for `IntraArea`/`InterArea`/`ExternalE1`; external metric for `ExternalE2`.
    pub cost: u32,
    /// Internal OSPF cost to the ASBR/forwarder (tie-breaker for `ExternalE2`).
    pub forwarder_cost: u32,
    /// `true` for NSSA Type-7 external LSAs scoped to `area`.
    pub nssa_type7: bool,
    pub next_hop: RibNextHop,
    pub locally_originated: bool,
}

/// Per-`(device, vrf)` converged OSPF routing table.
pub(crate) type OspfTables = BTreeMap<OspfNodeVrfKey, BTreeMap<IpPrefix, Vec<OspfRoute>>>;

fn default_ipv4_prefix() -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()))
}

fn process_advanced<'a>(
    config: &'a NeutralConfig,
    ospf: &OspfProcess,
) -> Option<&'a OspfAdvancedConfig> {
    let key = ospf_advanced_key(&ospf.vrf, &ospf.process_id);
    config.ospf_advanced.get(&key)
}

fn effective_area_type(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    area_id: u32,
) -> OspfAreaType {
    let fallback = ospf.areas.get(&area_id);
    adv.map_or_else(
        || {
            fallback.map_or(OspfAreaType::Normal, |a| {
                if a.stub {
                    OspfAreaType::Stub
                } else if a.nssa {
                    OspfAreaType::Nssa
                } else {
                    OspfAreaType::Normal
                }
            })
        },
        |a| a.effective_area_type(area_id, fallback),
    )
}

fn effective_network_type(adv: Option<&OspfAdvancedConfig>, iface_name: &str) -> OspfNetworkType {
    adv.map_or_else(
        || {
            if is_loopback_interface_name(iface_name) {
                OspfNetworkType::Loopback
            } else {
                OspfNetworkType::Broadcast
            }
        },
        |a| a.effective_network_type(iface_name),
    )
}

/// Computes the next iteration of per-`(device, vrf)` OSPF tables.
pub(crate) fn compute_next_ospf_tables(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    prev_ospf: &OspfTables,
) -> OspfTables {
    let mut candidates: BTreeMap<OspfNodeVrfKey, Vec<OspfRoute>> = BTreeMap::new();
    let abr_nodes = seed_local_ospf_routes(snapshot, ribs, &mut candidates);
    propagate_ospf_across_l3_edges(snapshot, topology, prev_ospf, &abr_nodes, &mut candidates);
    rank_ospf_candidates(candidates)
}

/// Appends converged remote OSPF routes for `device_name` into `dynamic_by_vrf`.
pub(crate) fn append_ospf_rib_routes(
    device_name: &str,
    ospf_tables: &OspfTables,
    dynamic_by_vrf: &mut BTreeMap<String, Vec<RibRoute>>,
) {
    for ((node, vrf), routes) in ospf_tables {
        if node != device_name {
            continue;
        }
        let bucket = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for group in routes.values() {
            for r in group {
                if r.locally_originated {
                    continue;
                }
                let protocol = match r.kind {
                    OspfRouteKind::IntraArea => RouteProtocol::Ospf,
                    OspfRouteKind::InterArea => RouteProtocol::OspfInterArea,
                    OspfRouteKind::ExternalE1 => RouteProtocol::OspfE1,
                    OspfRouteKind::ExternalE2 => RouteProtocol::OspfE2,
                };
                bucket.push(RibRoute {
                    prefix: r.prefix,
                    protocol,
                    admin_distance: OSPF_ADMIN_DISTANCE,
                    metric: r.cost,
                    next_hop: r.next_hop.clone(),
                    tag: None,
                });
            }
        }
    }
}

fn seed_local_ospf_routes(
    snapshot: &NetworkSnapshot,
    ribs: &BTreeMap<String, BTreeMap<String, VrfRib>>,
    candidates: &mut BTreeMap<OspfNodeVrfKey, Vec<OspfRoute>>,
) -> BTreeSet<OspfNodeVrfKey> {
    let mut abr_nodes = BTreeSet::new();

    for (device_name, device) in snapshot.devices() {
        for ospf in &device.model.ospf_processes {
            let key = (device_name.clone(), ospf.vrf.clone());
            let adv = process_advanced(&device.model, ospf);
            let mut active_areas = BTreeSet::new();
            let bucket = candidates.entry(key.clone()).or_default();

            for iface in device.model.interfaces.values() {
                if !iface.enabled || iface.bundle_id.is_some() {
                    continue;
                }
                if iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != ospf.vrf {
                    continue;
                }
                if let Some(area) = ospf.area_for_interface(&iface.name, &iface.ipv4_addresses) {
                    active_areas.insert(area);
                    let cost = ospf.cost_for_interface(&iface.name);
                    let net_type = effective_network_type(adv, &iface.name);
                    for addr in &iface.ipv4_addresses {
                        let advertised = if net_type == OspfNetworkType::Loopback
                            && addr.prefix_len() < 32
                        {
                            Ipv4Prefix::new(addr.addr(), 32).unwrap_or_else(|_| addr.canonical())
                        } else {
                            addr.canonical()
                        };
                        bucket.push(OspfRoute {
                            prefix: IpPrefix::V4(advertised),
                            area,
                            kind: OspfRouteKind::IntraArea,
                            cost,
                            forwarder_cost: 0,
                            nssa_type7: false,
                            next_hop: RibNextHop::Connected {
                                interface: iface.name.clone(),
                            },
                            locally_originated: true,
                        });
                    }
                }
            }

            let is_abr = active_areas.contains(&0) && active_areas.len() > 1;
            if is_abr {
                abr_nodes.insert(key);
                seed_abr_default_routes(ospf, adv, &active_areas, bucket);
            }

            let vrf_rib = ribs.get(device_name).and_then(|m| m.get(&ospf.vrf));
            if let Some(rib) = vrf_rib {
                seed_redistributed_routes(&device.model, ospf, adv, &active_areas, rib, bucket);
                seed_default_information_originate(
                    &device.model,
                    ospf,
                    adv,
                    &active_areas,
                    rib,
                    bucket,
                );
            }
        }
    }

    abr_nodes
}

fn seed_abr_default_routes(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    bucket: &mut Vec<OspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    for &area_id in active_areas {
        if area_id == 0 {
            continue;
        }
        let area_type = effective_area_type(ospf, adv, area_id);
        if area_type.auto_originates_abr_default() {
            bucket.push(OspfRoute {
                prefix: default_prefix,
                area: area_id,
                kind: OspfRouteKind::InterArea,
                cost: 1,
                forwarder_cost: 0,
                nssa_type7: false,
                next_hop: RibNextHop::Discard,
                locally_originated: true,
            });
        } else if area_type.is_nssa_family()
            && adv.is_some_and(|a| a.nssa_default_originate.contains(&area_id))
        {
            bucket.push(OspfRoute {
                prefix: default_prefix,
                area: area_id,
                kind: OspfRouteKind::ExternalE2,
                cost: 1,
                forwarder_cost: 0,
                nssa_type7: true,
                next_hop: RibNextHop::Discard,
                locally_originated: true,
            });
        }
    }
}

fn seed_redistributed_routes(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<OspfRoute>,
) {
    let default_prefix = default_ipv4_prefix();
    let normal_area = active_areas
        .iter()
        .copied()
        .find(|&a| effective_area_type(ospf, adv, a) == OspfAreaType::Normal);
    let nssa_areas: Vec<u32> = active_areas
        .iter()
        .copied()
        .filter(|&a| {
            effective_area_type(ospf, adv, a).is_nssa_family()
                && !adv.is_some_and(|cfg| cfg.nssa_no_redistribution.contains(&a))
        })
        .collect();

    if normal_area.is_none() && nssa_areas.is_empty() {
        return;
    }

    for route in vrf_rib.all_routes() {
        if route.prefix == default_prefix {
            continue;
        }
        let source = match route.protocol {
            RouteProtocol::Connected => OspfRedistributeSource::Connected,
            RouteProtocol::Static => OspfRedistributeSource::Static,
            RouteProtocol::Ebgp | RouteProtocol::Ibgp => OspfRedistributeSource::Bgp,
            _ => continue,
        };
        let Some(policy) = effective_redistribute_policy(ospf, adv, source) else {
            continue;
        };

        let mut ctx = RoutePolicyContext {
            prefix: route.prefix,
            local_preference: 100,
            metric: policy.metric.unwrap_or(OSPF_DEFAULT_REDISTRIBUTE_METRIC),
            as_path: Vec::new(),
            communities: BTreeSet::new(),
            next_hop: None,
            origin: None,
            tag: None,
        };
        if let Some(rm_name) = &policy.route_map {
            let Some(pol) = config.route_policies.get(rm_name) else {
                continue;
            };
            if !evaluate_route_policy_with_acls(
                pol,
                &mut ctx,
                &config.prefix_lists,
                &config.community_lists,
                &config.as_path_lists,
                &config.ipv4_acls,
            ) {
                continue;
            }
        }

        let kind = match policy.metric_type {
            OspfExternalMetricType::E1 => OspfRouteKind::ExternalE1,
            OspfExternalMetricType::E2 => OspfRouteKind::ExternalE2,
        };

        if let Some(area) = normal_area {
            bucket.push(OspfRoute {
                prefix: route.prefix,
                area,
                kind,
                cost: ctx.metric,
                forwarder_cost: 0,
                nssa_type7: false,
                next_hop: route.next_hop.clone(),
                locally_originated: true,
            });
        }
        for &nssa_area in &nssa_areas {
            bucket.push(OspfRoute {
                prefix: route.prefix,
                area: nssa_area,
                kind,
                cost: ctx.metric,
                forwarder_cost: 0,
                nssa_type7: true,
                next_hop: route.next_hop.clone(),
                locally_originated: true,
            });
        }
    }
}

fn effective_redistribute_policy(
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    source: OspfRedistributeSource,
) -> Option<OspfRedistributePolicy> {
    if let Some(pol) = adv.and_then(|a| a.redistribute_policies.get(&source))
        && pol.enabled
    {
        return Some(pol.clone());
    }
    let basic_enabled = match source {
        OspfRedistributeSource::Connected => ospf.redistribute_connected,
        OspfRedistributeSource::Static => ospf.redistribute_static,
        OspfRedistributeSource::Bgp => false,
    };
    basic_enabled.then_some(OspfRedistributePolicy {
        enabled: true,
        route_map: None,
        metric: None,
        metric_type: OspfExternalMetricType::E2,
    })
}

fn seed_default_information_originate(
    config: &NeutralConfig,
    ospf: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    active_areas: &BTreeSet<u32>,
    vrf_rib: &VrfRib,
    bucket: &mut Vec<OspfRoute>,
) {
    let Some(def_cfg) = adv.and_then(|a| a.default_information_originate.as_ref()) else {
        return;
    };
    let default_prefix = default_ipv4_prefix();
    let has_non_ospf_default = vrf_rib.routes_for_prefix(default_prefix).is_some_and(|rs| {
        rs.iter().any(|r| {
            !matches!(
                r.protocol,
                RouteProtocol::Ospf
                    | RouteProtocol::OspfInterArea
                    | RouteProtocol::OspfE1
                    | RouteProtocol::OspfE2
            )
        })
    });
    if !def_cfg.always && !has_non_ospf_default {
        return;
    }

    let mut ctx = RoutePolicyContext {
        prefix: default_prefix,
        local_preference: 100,
        metric: def_cfg.metric.unwrap_or(OSPF_DEFAULT_ORIGINATE_METRIC),
        as_path: Vec::new(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: None,
        tag: None,
    };
    if let Some(rm_name) = &def_cfg.route_map {
        let Some(pol) = config.route_policies.get(rm_name) else {
            return;
        };
        if !evaluate_route_policy_with_acls(
            pol,
            &mut ctx,
            &config.prefix_lists,
            &config.community_lists,
            &config.as_path_lists,
            &config.ipv4_acls,
        ) {
            return;
        }
    }

    let kind = match def_cfg.metric_type {
        OspfExternalMetricType::E1 => OspfRouteKind::ExternalE1,
        OspfExternalMetricType::E2 => OspfRouteKind::ExternalE2,
    };
    let normal_area = active_areas
        .iter()
        .copied()
        .find(|&a| effective_area_type(ospf, adv, a) == OspfAreaType::Normal);
    if let Some(area) = normal_area {
        bucket.push(OspfRoute {
            prefix: default_prefix,
            area,
            kind,
            cost: ctx.metric,
            forwarder_cost: 0,
            nssa_type7: false,
            next_hop: RibNextHop::Discard,
            locally_originated: true,
        });
    }
}

fn propagate_ospf_across_l3_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    prev_ospf: &OspfTables,
    abr_nodes: &BTreeSet<OspfNodeVrfKey>,
    candidates: &mut BTreeMap<OspfNodeVrfKey, Vec<OspfRoute>>,
) {
    let default_prefix = default_ipv4_prefix();
    for edge in topology.layer3.edges() {
        let (Some(src_dev), Some(dst_dev)) = (
            snapshot.devices().get(&edge.node1.node),
            snapshot.devices().get(&edge.node2.node),
        ) else {
            continue;
        };
        let Some((src_proc, src_area, _src_cost)) =
            find_active_ospf_iface(&src_dev.model, &edge.vrf, &edge.node1.interface)
        else {
            continue;
        };
        let Some((dst_proc, dst_area, dst_cost)) =
            find_active_ospf_iface(&dst_dev.model, &edge.vrf, &edge.node2.interface)
        else {
            continue;
        };
        if src_area != dst_area {
            continue;
        }

        let src_adv = process_advanced(&src_dev.model, src_proc);
        let dst_adv = process_advanced(&dst_dev.model, dst_proc);
        let src_area_type = effective_area_type(src_proc, src_adv, src_area);
        let dst_area_type = effective_area_type(dst_proc, dst_adv, dst_area);
        // Stub / NSSA area flags must agree across the adjacency (RFC 2328 §10.5).
        if src_area_type.is_stub_family() != dst_area_type.is_stub_family()
            || src_area_type.is_nssa_family() != dst_area_type.is_nssa_family()
        {
            continue;
        }
        // ABR's `no-summary` setting governs summary suppression into the area.
        let effective_link_area_type = if src_area_type.blocks_inter_area_summary() {
            src_area_type
        } else {
            dst_area_type
        };

        let src_key = (edge.node1.node.clone(), edge.vrf.clone());
        let dst_key = (edge.node2.node.clone(), edge.vrf.clone());
        let src_is_abr = abr_nodes.contains(&src_key);
        let src_max_metric = src_adv.is_some_and(|a| a.max_metric_router_lsa);
        let Some(src_routes) = prev_ospf.get(&src_key) else {
            continue;
        };

        let dst_bucket = candidates.entry(dst_key).or_default();
        for routes in src_routes.values() {
            for r in routes {
                let hop_cost = if src_max_metric && !r.locally_originated {
                    OSPF_MAX_METRIC_COST
                } else {
                    dst_cost
                };
                if let Some(propagated) = propagate_single_route(
                    r,
                    dst_area,
                    effective_link_area_type,
                    src_is_abr,
                    hop_cost,
                    default_prefix,
                    &edge.node2.interface,
                    edge.ip1,
                ) {
                    dst_bucket.push(propagated);
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn propagate_single_route(
    r: &OspfRoute,
    dst_area: u32,
    dst_area_type: OspfAreaType,
    src_is_abr: bool,
    hop_cost: u32,
    default_prefix: IpPrefix,
    egress_iface: &str,
    peer_ip: std::net::IpAddr,
) -> Option<OspfRoute> {
    let (new_kind, new_nssa_type7) = match r.kind {
        OspfRouteKind::IntraArea => {
            if r.area == dst_area {
                (OspfRouteKind::IntraArea, false)
            } else if src_is_abr
                && ((dst_area == 0 && r.area != 0) || (dst_area != 0 && r.area == 0))
            {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::InterArea => {
            if r.area == dst_area {
                if dst_area_type.blocks_inter_area_summary() && r.prefix != default_prefix {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else if src_is_abr && dst_area != 0 && r.area == 0 {
                if dst_area_type.blocks_inter_area_summary() {
                    return None;
                }
                (OspfRouteKind::InterArea, false)
            } else {
                return None;
            }
        }
        OspfRouteKind::ExternalE1 | OspfRouteKind::ExternalE2 => {
            if r.nssa_type7 {
                if r.area == dst_area && dst_area_type.is_nssa_family() {
                    (r.kind, true)
                } else if src_is_abr && dst_area == 0 && r.area != 0 && r.prefix != default_prefix {
                    // ABR translates non-default NSSA Type-7 LSAs into Type-5 LSAs in Area 0 (RFC 3101 §2.5).
                    (r.kind, false)
                } else {
                    return None;
                }
            } else {
                // Type-5 external LSA: blocked from Stub/TotallyStubby/NSSA/TotallyNssa areas.
                if dst_area_type.blocks_type5_external() {
                    return None;
                }
                (r.kind, false)
            }
        }
    };

    let (new_cost, new_forwarder_cost) = match new_kind {
        OspfRouteKind::ExternalE2 => (r.cost, r.forwarder_cost.saturating_add(hop_cost)),
        OspfRouteKind::IntraArea | OspfRouteKind::InterArea | OspfRouteKind::ExternalE1 => (
            r.cost.saturating_add(hop_cost),
            r.forwarder_cost.saturating_add(hop_cost),
        ),
    };

    Some(OspfRoute {
        prefix: r.prefix,
        area: dst_area,
        kind: new_kind,
        cost: new_cost,
        forwarder_cost: new_forwarder_cost,
        nssa_type7: new_nssa_type7,
        next_hop: RibNextHop::InterfaceAndIp {
            interface: egress_iface.to_string(),
            address: peer_ip,
        },
        locally_originated: false,
    })
}

fn rank_ospf_candidates(candidates: BTreeMap<OspfNodeVrfKey, Vec<OspfRoute>>) -> OspfTables {
    let mut next_tables = BTreeMap::new();
    for (key, list) in candidates {
        let mut by_prefix: BTreeMap<IpPrefix, Vec<OspfRoute>> = BTreeMap::new();
        for route in list {
            by_prefix.entry(route.prefix).or_default().push(route);
        }
        let mut ranked = BTreeMap::new();
        for (prefix, mut group) in by_prefix {
            // Preserve per-area locally originated defaults (e.g. Area 0 Type-5 vs NSSA Type-7).
            let mut local_defaults: Vec<OspfRoute> = Vec::new();
            if prefix == default_ipv4_prefix() {
                let mut rest = Vec::new();
                for r in group {
                    if r.locally_originated {
                        local_defaults.push(r);
                    } else {
                        rest.push(r);
                    }
                }
                group = rest;
            }
            if !local_defaults.is_empty() && group.is_empty() {
                local_defaults.sort();
                local_defaults.dedup();
                ranked.insert(prefix, local_defaults);
                continue;
            }
            let Some(best_kind) = group.iter().map(|r| r.kind).min() else {
                continue;
            };
            group.retain(|r| r.kind == best_kind);
            let Some(min_cost) = group.iter().map(|r| r.cost).min() else {
                continue;
            };
            group.retain(|r| r.cost == min_cost);
            let Some(min_fwd) = group.iter().map(|r| r.forwarder_cost).min() else {
                continue;
            };
            group.retain(|r| r.forwarder_cost == min_fwd);
            group.extend(local_defaults);
            group.sort();
            group.dedup();
            ranked.insert(prefix, group);
        }
        next_tables.insert(key, ranked);
    }
    next_tables
}

fn find_active_ospf_iface<'a>(
    config: &'a NeutralConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(&'a OspfProcess, u32, u32)> {
    let iface = config.interfaces.get(iface_name)?;
    if !iface.enabled || iface.vrf.as_deref().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    for ospf in &config.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, &iface.ipv4_addresses) {
            if ospf.is_interface_passive(iface_name) {
                return None;
            }
            return Some((ospf, area, ospf.cost_for_interface(iface_name)));
        }
    }
    None
}
