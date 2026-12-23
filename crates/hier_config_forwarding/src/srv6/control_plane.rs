#![allow(clippy::doc_markdown)]
//! SRv6 control-plane convergence: Local SID synthesis (`uN`, `uA`, `uDT4`/`uDT6`/`uDT46`),
//! locator IPv6 routing, RFC 9252 BGP L3VPN headend `H.Encaps.Red`, SRv6 SR-TE/ODN CSPF,
//! and RFC 9855 SRv6 TI-LFA with frozen pre-convergence loop-freedom verification.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

use hier_config_ir::{
    IpPrefix, Ipv6Prefix, Srv6Behavior, Srv6CandidatePathKind, Srv6Locator, Srv6SidFormat,
    TeMetricType,
};
use hier_config_topology::NetworkSnapshot;

use crate::mpls::{
    CspfRequest, FlexAlgoTables, TeTunnelStatus, TiLfaProtectionType, TrafficEngineeringDb,
    solve_cspf,
};

use super::sid_table::{
    Srv6Dataplane, Srv6HeadendEntry, Srv6LocalSidEntry, Srv6LocalSidTable, Srv6LocatorRoute,
    Srv6NextHop, Srv6ResolvedPolicy, Srv6TiLfaBackup,
};
use super::usid::{
    build_locator_function_sid, extract_block_bits, locator_usid, pack_usid_carriers, shift_usid_da,
};

/// Base 16-bit function ID for deterministic `uA` / `End.X` adjacency SIDs.
const ADJ_FUNC_BASE: u16 = 0xd001;
/// Base 16-bit function ID for deterministic `uDT4` / `uDT6` / `uDT46` VRF service SIDs.
const VRF_FUNC_BASE: u16 = 0xe001;

fn locator_sid_entry(
    sid_prefix: Ipv6Prefix,
    behavior: Srv6Behavior,
    loc: &Srv6Locator,
) -> Srv6LocalSidEntry {
    Srv6LocalSidEntry {
        sid_prefix,
        behavior,
        locator: Some(loc.name.clone()),
        format: loc.format,
        algorithm: loc.algorithm,
        vrf: None,
        egress_iface: None,
        next_hop_node: None,
        next_hop_ip: None,
        target_carriers: Vec::new(),
    }
}

fn outer_src_for(
    srv6: Option<&hier_config_ir::Srv6Config>,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    node: &str,
) -> Option<Ipv6Addr> {
    srv6.and_then(|s| s.encap_source_address).or_else(|| {
        node_locators
            .get(&(node.to_string(), 0))
            .map(|l| l.prefix.addr())
    })
}

fn locator_func_sid_prefix(loc: &Srv6Locator, func_id: u16) -> Option<(Ipv6Addr, Ipv6Prefix)> {
    let sid_ip = build_locator_function_sid(loc.prefix, func_id, loc.format);
    let (b, n, f) = loc.format.bit_lengths();
    let plen = b.saturating_add(n).saturating_add(f).min(128);
    Ipv6Prefix::new(sid_ip, plen).ok().map(|pfx| (sid_ip, pfx))
}

fn collect_ecmp_next_hops(spf: &crate::mpls::FlexAlgoSpfEntry) -> Vec<Srv6NextHop> {
    let mut hops: Vec<Srv6NextHop> = spf
        .next_hops
        .iter()
        .map(|nh| Srv6NextHop {
            egress_iface: nh.egress_iface.clone(),
            next_hop_node: nh.next_hop_node.clone(),
        })
        .collect();
    hops.sort();
    hops.dedup();
    hops
}

fn host_ip_prefix(ip: IpAddr) -> Option<IpPrefix> {
    match ip {
        IpAddr::V4(v4) => hier_config_ir::Ipv4Prefix::new(v4, 32)
            .ok()
            .map(IpPrefix::V4),
        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
    }
}

/// Synthesizes the complete converged [`Srv6Dataplane`] over `snapshot`, `ted`, and `flex_algo`.
#[must_use]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn synthesize_srv6_dataplane(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
) -> Srv6Dataplane {
    let mut sid_tables: BTreeMap<String, Srv6LocalSidTable> = BTreeMap::new();
    let mut locator_routes: BTreeMap<String, Vec<Srv6LocatorRoute>> = BTreeMap::new();
    let mut headends: BTreeMap<String, Vec<Srv6HeadendEntry>> = BTreeMap::new();

    // Index: `(hostname, algo) -> Srv6Locator` and `(hostname, iface, to) -> (Ipv6Addr, u16)`.
    let mut node_locators: BTreeMap<(String, u8), Srv6Locator> = BTreeMap::new();
    let mut adj_sids: BTreeMap<(String, String, String), (Ipv6Addr, u16)> = BTreeMap::new();
    let mut vrf_sids: BTreeMap<(String, String), (Ipv6Addr, u16, Srv6Locator)> = BTreeMap::new();

    // 1. Install static SIDs, locator `uN`/`End` SIDs, `uA`/`End.X` adjacency SIDs, and BGP VRF `uDT46` SIDs.
    for (hostname, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.neutral;
        let Some(srv6) = dev.srv6() else {
            continue;
        };
        if !srv6.enabled && srv6.locators.is_empty() && srv6.static_sids.is_empty() {
            continue;
        }
        let table = sid_tables.entry(hostname.clone()).or_default();

        // Static SIDs
        for st in &srv6.static_sids {
            table.upsert(Srv6LocalSidEntry {
                sid_prefix: st.sid,
                behavior: st.behavior,
                locator: None,
                format: Srv6SidFormat::Full128,
                algorithm: 0,
                vrf: st.vrf.clone(),
                egress_iface: st.egress_iface.clone(),
                next_hop_node: None,
                next_hop_ip: st.next_hop,
                target_carriers: Vec::new(),
            });
        }

        // Locator Node SIDs (`uN` for uSID format, `End` for Full128)
        for loc in srv6.locators.values() {
            node_locators
                .entry((hostname.clone(), loc.algorithm))
                .or_insert_with(|| loc.clone());
            let behavior = if loc.format.is_usid() {
                Srv6Behavior::UN
            } else {
                Srv6Behavior::End
            };
            table.upsert(locator_sid_entry(loc.prefix, behavior, loc));
        }

        // Adjacency SIDs (`uA` / `End.X`) allocated from Algo-0 primary locator
        if let Some(primary_loc) = node_locators.get(&(hostname.clone(), 0)).cloned()
            && let Some(links) = ted.links_by_node.get(hostname)
        {
            let mut next_func = ADJ_FUNC_BASE;
            for link in links {
                if let Some((sid_ip, sid_pfx)) = locator_func_sid_prefix(&primary_loc, next_func) {
                    let behavior = if primary_loc.format.is_usid() {
                        Srv6Behavior::UA
                    } else {
                        Srv6Behavior::EndX
                    };
                    let mut entry = locator_sid_entry(sid_pfx, behavior, &primary_loc);
                    entry.algorithm = 0;
                    entry.egress_iface = Some(link.from_iface.clone());
                    entry.next_hop_node = Some(link.to.clone());
                    entry.next_hop_ip = match link.to_ip {
                        Some(IpAddr::V6(v6)) => Some(v6),
                        _ => None,
                    };
                    table.upsert(entry);
                    adj_sids.insert(
                        (hostname.clone(), link.from_iface.clone(), link.to.clone()),
                        (sid_ip, next_func),
                    );
                    next_func = next_func.saturating_add(1);
                }
            }
        }

        // RFC 9252 BGP VRF `uDT46` / `End.DT46` service SIDs (`alloc-mode per-vrf`)
        let mut next_vrf_func = VRF_FUNC_BASE;
        for bgp in &dev.routing.bgp_processes {
            let Some(loc) = bgp.srv6_locator.as_ref().and_then(|n| srv6.locators.get(n)) else {
                continue;
            };
            if let Some((sid_ip, sid_pfx)) = locator_func_sid_prefix(loc, next_vrf_func) {
                let behavior = if loc.format.is_usid() {
                    Srv6Behavior::UDt46
                } else {
                    Srv6Behavior::EndDt46
                };
                let mut entry = locator_sid_entry(sid_pfx, behavior, loc);
                entry.vrf = Some(bgp.vrf.clone());
                table.upsert(entry);
                vrf_sids.insert(
                    (hostname.clone(), bgp.vrf.clone()),
                    (sid_ip, next_vrf_func, loc.clone()),
                );
                next_vrf_func = next_vrf_func.saturating_add(1);
            }
        }
    }

    // 2. Populate per-device IPv6 locator routes along Flex-Algo / IGP shortest paths (ECMP).
    for src in snapshot.devices().keys() {
        let routes = locator_routes.entry(src.clone()).or_default();
        for ((owner, algo), loc) in &node_locators {
            if owner == src {
                continue;
            }
            if let Some(spf) = flex_algo.lookup(*algo, src, owner) {
                let next_hops = collect_ecmp_next_hops(spf);
                if let Some(primary) = next_hops.first() {
                    routes.push(Srv6LocatorRoute {
                        prefix: loc.prefix,
                        owner: owner.clone(),
                        algorithm: *algo,
                        egress_iface: primary.egress_iface.clone(),
                        next_hop_node: primary.next_hop_node.clone(),
                        next_hops,
                    });
                }
            }
        }
    }

    // 3. Synthesize RFC 9252 L3VPN Headend `H.Encaps.Red` entries for matching remote BGP VRFs.
    for (src, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.neutral;
        let Some(outer_src) = outer_src_for(dev.srv6(), &node_locators, src) else {
            continue;
        };

        for ((remote_pe, vrf), (service_sid, _func_id, remote_loc)) in &vrf_sids {
            if remote_pe == src {
                continue;
            }
            // Only steer if `src` also participates in `vrf` (or default).
            let src_has_vrf = vrf == "default"
                || dev.vrfs.contains_key(vrf)
                || dev.routing.bgp_processes.iter().any(|p| p.vrf == *vrf);
            if !src_has_vrf {
                continue;
            }
            let Some(spf) = flex_algo.lookup(remote_loc.algorithm, src, remote_pe) else {
                continue;
            };
            let next_hops = collect_ecmp_next_hops(spf);
            let Some(first_nh) = next_hops.first() else {
                continue;
            };
            // Collect customer prefixes on `remote_pe` in `vrf` (BGP networks + connected VRF interfaces).
            let mut customer_pfxs = Vec::new();
            if let Some(rdev) = snapshot.device(remote_pe).map(|d| &d.neutral) {
                for bgp in &rdev.routing.bgp_processes {
                    if bgp.vrf == *vrf {
                        customer_pfxs.extend(bgp.networks.iter().copied());
                    }
                }
                for iface in rdev.interfaces.values() {
                    if iface.vrf().unwrap_or("default") == vrf {
                        for p4 in iface.ipv4_addresses() {
                            customer_pfxs.push(IpPrefix::V4(*p4));
                        }
                        for p6 in iface.ipv6_addresses() {
                            customer_pfxs.push(IpPrefix::V6(*p6));
                        }
                    }
                }
            }
            let entries = headends.entry(src.clone()).or_default();
            for pfx in customer_pfxs {
                entries.push(Srv6HeadendEntry {
                    vrf: vrf.clone(),
                    prefix: pfx,
                    color: None,
                    outer_src,
                    carriers: vec![*service_sid],
                    egress_node: remote_pe.clone(),
                    egress_vrf: vrf.clone(),
                    first_hop_iface: first_nh.egress_iface.clone(),
                    first_hop_node: first_nh.next_hop_node.clone(),
                    next_hops: next_hops.clone(),
                });
            }
        }
    }

    // 4. Resolve SRv6 SR-TE policies & ODN templates via CSPF + uSID carrier packing + BSIDs.
    let te_policies = resolve_srv6_policies(
        snapshot,
        ted,
        flex_algo,
        &node_locators,
        &adj_sids,
        &locator_routes,
        &mut sid_tables,
        &mut headends,
    );

    // 5. Compute RFC 9855 SRv6 TI-LFA backups + frozen pre-convergence loop-freedom verification.
    let ti_lfa_backups = compute_srv6_tilfa_backups(
        snapshot,
        ted,
        flex_algo,
        &node_locators,
        &adj_sids,
        &sid_tables,
        &locator_routes,
    );

    Srv6Dataplane {
        is_active: true,
        sid_tables,
        locator_routes,
        headends,
        te_policies,
        ti_lfa_backups,
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
fn resolve_srv6_policies(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    adj_sids: &BTreeMap<(String, String, String), (Ipv6Addr, u16)>,
    locator_routes: &BTreeMap<String, Vec<Srv6LocatorRoute>>,
    sid_tables: &mut BTreeMap<String, Srv6LocalSidTable>,
    headends: &mut BTreeMap<String, Vec<Srv6HeadendEntry>>,
) -> Vec<Srv6ResolvedPolicy> {
    let mut out = Vec::new();
    let odn_endpoints = collect_srv6_odn_endpoints(snapshot, ted, node_locators);

    for (headend, dev_cfg) in snapshot.devices() {
        let Some(srv6) = dev_cfg.neutral.srv6() else {
            continue;
        };
        let outer_src =
            outer_src_for(Some(srv6), node_locators, headend).unwrap_or(Ipv6Addr::UNSPECIFIED);

        // 1. Explicit & Dynamic SRv6 SR-TE policies + Binding-SIDs (`uB6.Encaps` / `End.B6.Encaps`).
        for pol in &srv6.te_policies {
            let dest_node = ted.resolve_node(pol.endpoint).map(str::to_string);
            let mut cps = pol.candidate_paths.clone();
            cps.sort_by_key(|c| std::cmp::Reverse(c.preference));

            let mut resolved = None;
            for cp in &cps {
                match &cp.kind {
                    Srv6CandidatePathKind::Explicit { segment_list, .. } => {
                        if let Some(sids) = srv6.te_segment_lists.get(segment_list)
                            && !sids.is_empty()
                        {
                            let carriers = compress_explicit_srv6_sids(sids, node_locators);
                            if srv6
                                .max_srh_sids
                                .is_some_and(|lim| carriers.len() > usize::from(lim))
                            {
                                continue;
                            }
                            let first_hops = resolve_explicit_srv6_first_hops(
                                headend,
                                sids,
                                &carriers,
                                dest_node.as_deref(),
                                ted,
                                flex_algo,
                                node_locators,
                                sid_tables,
                                locator_routes,
                            );
                            let path_nodes = build_explicit_srv6_path_nodes(
                                headend,
                                sids,
                                dest_node.as_deref(),
                                node_locators,
                            );
                            resolved = Some((path_nodes, sids.clone(), carriers, 0u64, first_hops));
                            break;
                        }
                    }
                    Srv6CandidatePathKind::Dynamic {
                        metric_type,
                        max_metric,
                        affinity_exclude_any,
                        affinity_include_any,
                        affinity_include_all,
                    } => {
                        let Some(ref target) = dest_node else {
                            continue;
                        };
                        let mut req = CspfRequest::simple(headend, target, *metric_type)
                            .with_affinities(
                                affinity_exclude_any,
                                affinity_include_any,
                                affinity_include_all,
                            );
                        req.max_metric = *max_metric;
                        if let Ok(path) = solve_cspf(ted, &req) {
                            let (sids, carriers) = compress_srv6_path(
                                &path.nodes,
                                &path.hops,
                                node_locators,
                                adj_sids,
                            );
                            if srv6
                                .max_srh_sids
                                .is_some_and(|lim| carriers.len() > usize::from(lim))
                            {
                                continue;
                            }
                            let first_hops: Vec<Srv6NextHop> = path
                                .hops
                                .first()
                                .map(|h| Srv6NextHop {
                                    egress_iface: h.from_iface.clone(),
                                    next_hop_node: h.to.clone(),
                                })
                                .into_iter()
                                .collect();
                            resolved =
                                Some((path.nodes, sids, carriers, path.total_cost, first_hops));
                            break;
                        }
                    }
                }
            }

            let (path_nodes, sids, usid_carriers, total_cost, status, failure_reason) =
                if let Some((path_nodes, sids, carriers, total_cost, first_hops)) = resolved {
                    if let Some(primary) = first_hops.first() {
                        if let Some(target) = dest_node.as_ref()
                            && let Some(prefix) = host_ip_prefix(pol.endpoint)
                        {
                            let entries = headends.entry(headend.clone()).or_default();
                            for color in std::iter::once(Some(pol.color))
                                .chain(pol.autoroute_announce.then_some(None))
                            {
                                entries.push(Srv6HeadendEntry {
                                    vrf: "default".to_string(),
                                    prefix,
                                    color,
                                    outer_src,
                                    carriers: carriers.clone(),
                                    egress_node: target.clone(),
                                    egress_vrf: "default".to_string(),
                                    first_hop_iface: primary.egress_iface.clone(),
                                    first_hop_node: primary.next_hop_node.clone(),
                                    next_hops: first_hops.clone(),
                                });
                            }
                        }
                        if let Some(bsid) = pol.binding_sid {
                            install_srv6_binding_sid(
                                headend,
                                bsid,
                                pol.locator.as_deref(),
                                srv6,
                                node_locators,
                                &carriers,
                                Some(primary),
                                sid_tables,
                            );
                        }
                    } else if let Some(bsid) = pol.binding_sid {
                        install_srv6_binding_sid(
                            headend,
                            bsid,
                            pol.locator.as_deref(),
                            srv6,
                            node_locators,
                            &carriers,
                            None,
                            sid_tables,
                        );
                    }
                    (
                        path_nodes,
                        sids,
                        carriers,
                        total_cost,
                        TeTunnelStatus::Up,
                        None,
                    )
                } else {
                    (
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                        0,
                        TeTunnelStatus::Down,
                        Some("no_feasible_candidate_path".to_string()),
                    )
                };
            out.push(Srv6ResolvedPolicy {
                headend: headend.clone(),
                name: pol.name.clone(),
                color: pol.color,
                destination: pol.endpoint,
                destination_node: dest_node,
                binding_sid: pol.binding_sid,
                path_nodes,
                sids,
                usid_carriers,
                total_cost,
                status,
                failure_reason,
            });
        }

        // 2. SRv6 On-Demand Next-Hop (ODN) templates across remote TED/locator router endpoints.
        for tmpl in srv6.odn_colors.values() {
            for (dest_node, dest_ip) in &odn_endpoints {
                if dest_node == headend {
                    continue;
                }
                if srv6.te_policies.iter().any(|p| {
                    p.color == tmpl.color
                        && (p.endpoint == *dest_ip
                            || ted.resolve_node(p.endpoint) == Some(dest_node.as_str()))
                }) {
                    continue;
                }
                let mut req = CspfRequest::simple(headend, dest_node, tmpl.metric_type)
                    .with_affinities(
                        &tmpl.affinity_exclude_any,
                        &tmpl.affinity_include_any,
                        &tmpl.affinity_include_all,
                    );
                req.max_metric = tmpl.max_metric;
                let Ok(path) = solve_cspf(ted, &req) else {
                    continue;
                };
                let (sids, carriers) =
                    compress_srv6_path(&path.nodes, &path.hops, node_locators, adj_sids);
                if srv6
                    .max_srh_sids
                    .is_some_and(|lim| carriers.len() > usize::from(lim))
                {
                    continue;
                }
                if let Some(first_hop) = path.hops.first()
                    && let Some(prefix) = host_ip_prefix(*dest_ip)
                {
                    let nh = Srv6NextHop {
                        egress_iface: first_hop.from_iface.clone(),
                        next_hop_node: first_hop.to.clone(),
                    };
                    headends
                        .entry(headend.clone())
                        .or_default()
                        .push(Srv6HeadendEntry {
                            vrf: "default".to_string(),
                            prefix,
                            color: Some(tmpl.color),
                            outer_src,
                            carriers: carriers.clone(),
                            egress_node: dest_node.clone(),
                            egress_vrf: "default".to_string(),
                            first_hop_iface: nh.egress_iface.clone(),
                            first_hop_node: nh.next_hop_node.clone(),
                            next_hops: vec![nh],
                        });
                }
                out.push(Srv6ResolvedPolicy {
                    headend: headend.clone(),
                    name: format!("odn-color-{}-to-{dest_node}", tmpl.color),
                    color: tmpl.color,
                    destination: *dest_ip,
                    destination_node: Some(dest_node.clone()),
                    binding_sid: None,
                    path_nodes: path.nodes,
                    sids,
                    usid_carriers: carriers,
                    total_cost: path.total_cost,
                    status: TeTunnelStatus::Up,
                    failure_reason: None,
                });
            }
        }
    }
    out
}

fn collect_srv6_odn_endpoints(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
) -> BTreeMap<String, IpAddr> {
    let mut endpoints: BTreeMap<String, IpAddr> = ted.node_router_id.clone();
    for (node, dev_cfg) in snapshot.devices() {
        if endpoints.contains_key(node) {
            continue;
        }
        let lo_v6 = dev_cfg
            .neutral
            .interfaces
            .iter()
            .filter(|(n, _)| n.to_ascii_lowercase().starts_with("loopback"))
            .find_map(|(_, i)| i.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())));
        if let Some(ip) = lo_v6.or_else(|| {
            node_locators
                .get(&(node.clone(), 0))
                .map(|l| IpAddr::V6(l.prefix.addr()))
        }) {
            endpoints.insert(node.clone(), ip);
        }
    }
    endpoints
}

fn find_matching_locator(
    sid: Ipv6Addr,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
) -> Option<(&str, &Srv6Locator)> {
    node_locators
        .iter()
        .filter(|(_, loc)| loc.prefix.contains(sid))
        .max_by_key(|(_, loc)| loc.prefix.prefix_len())
        .map(|((owner, _), loc)| (owner.as_str(), loc))
}

fn compress_explicit_srv6_sids(
    sids: &[Ipv6Addr],
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
) -> Vec<Ipv6Addr> {
    if sids.len() <= 1 {
        return sids.to_vec();
    }
    let mut common_block_and_fmt: Option<(Ipv6Addr, u128, Srv6SidFormat)> = None;
    let mut usids = Vec::new();

    for &sid in sids {
        let Some((_, loc)) = find_matching_locator(sid, node_locators) else {
            return sids.to_vec();
        };
        if !loc.format.is_usid() {
            return sids.to_vec();
        }
        let block_bits = extract_block_bits(sid, loc.format);
        if let Some((_, expected_block, expected_fmt)) = common_block_and_fmt {
            if expected_block != block_bits || expected_fmt != loc.format {
                return sids.to_vec();
            }
        } else {
            common_block_and_fmt = Some((loc.prefix.addr(), block_bits, loc.format));
        }

        let node_u = locator_usid(loc.prefix, loc.format);
        if sid == loc.prefix.addr() {
            usids.push(node_u);
        } else {
            // Check if `sid` is a single function SID (non-zero func bits, zero trailing arg bits).
            let (b, n, f) = loc.format.bit_lengths();
            let prefix_func_bits = b.saturating_add(n).saturating_add(f);
            if f == 0 || f != n || prefix_func_bits > 128 {
                return sids.to_vec();
            }
            let raw = u128::from_be_bytes(sid.octets());
            let trailing_bits = 128 - prefix_func_bits;
            if trailing_bits > 0 && (raw & ((1u128 << trailing_bits) - 1)) != 0 {
                // Already carries packed trailing uSIDs; do not re-pack.
                return sids.to_vec();
            }
            let func_mask = (1u128 << f) - 1;
            let func_val = u32::try_from((raw >> trailing_bits) & func_mask).unwrap_or(0);
            usids.push(node_u);
            if func_val != 0 {
                usids.push(func_val);
            }
        }
    }

    if let Some((block_addr, _, fmt)) = common_block_and_fmt
        && !usids.is_empty()
    {
        pack_usid_carriers(block_addr, &usids, fmt)
    } else {
        sids.to_vec()
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_explicit_srv6_first_hops(
    headend: &str,
    sids: &[Ipv6Addr],
    carriers: &[Ipv6Addr],
    dest_node: Option<&str>,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    sid_tables: &BTreeMap<String, Srv6LocalSidTable>,
    locator_routes: &BTreeMap<String, Vec<Srv6LocatorRoute>>,
) -> Vec<Srv6NextHop> {
    let first_sid = carriers.first().or_else(|| sids.first()).copied();
    if let Some(sid) = first_sid {
        // 1. Local `uA` / `End.X` adjacency SID on headend.
        if let Some(entry) = sid_tables.get(headend).and_then(|t| t.lookup(sid))
            && let (Some(iface), Some(nh_node)) =
                (entry.egress_iface.as_ref(), entry.next_hop_node.as_ref())
        {
            return vec![Srv6NextHop {
                egress_iface: iface.clone(),
                next_hop_node: nh_node.clone(),
            }];
        }
        // 2. Converged IPv6 locator route on headend (preserves full ECMP next-hops).
        if let Some(route) = locator_routes.get(headend).and_then(|rs| {
            rs.iter()
                .filter(|r| r.prefix.contains(sid))
                .max_by_key(|r| r.prefix.prefix_len())
        }) {
            if !route.next_hops.is_empty() {
                return route.next_hops.clone();
            }
            return vec![Srv6NextHop {
                egress_iface: route.egress_iface.clone(),
                next_hop_node: route.next_hop_node.clone(),
            }];
        }
        // 3. Matching locator owner via Flex-Algo SPF or CSPF.
        if let Some((owner, loc)) = find_matching_locator(sid, node_locators)
            && owner != headend
        {
            if let Some(spf) = flex_algo.lookup(loc.algorithm, headend, owner) {
                let hops = collect_ecmp_next_hops(spf);
                if !hops.is_empty() {
                    return hops;
                }
            }
            let req = CspfRequest::simple(headend, owner, TeMetricType::Igp);
            if let Ok(path) = solve_cspf(ted, &req)
                && let Some(fh) = path.hops.first()
            {
                return vec![Srv6NextHop {
                    egress_iface: fh.from_iface.clone(),
                    next_hop_node: fh.to.clone(),
                }];
            }
        }
    }

    if let Some(target) = dest_node
        && let Some(spf) = flex_algo.lookup(0, headend, target)
    {
        return collect_ecmp_next_hops(spf);
    }
    Vec::new()
}

fn build_explicit_srv6_path_nodes(
    headend: &str,
    sids: &[Ipv6Addr],
    dest_node: Option<&str>,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
) -> Vec<String> {
    let mut nodes = vec![headend.to_string()];
    for &sid in sids {
        if let Some((owner, _)) = find_matching_locator(sid, node_locators)
            && nodes.last().map(String::as_str) != Some(owner)
        {
            nodes.push(owner.to_string());
        }
    }
    if let Some(dest) = dest_node
        && nodes.last().map(String::as_str) != Some(dest)
    {
        nodes.push(dest.to_string());
    }
    nodes
}

#[allow(clippy::too_many_arguments)]
fn install_srv6_binding_sid(
    headend: &str,
    bsid: Ipv6Addr,
    locator_name: Option<&str>,
    srv6: &hier_config_ir::Srv6Config,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    carriers: &[Ipv6Addr],
    first_hop: Option<&Srv6NextHop>,
    sid_tables: &mut BTreeMap<String, Srv6LocalSidTable>,
) {
    let loc = locator_name
        .and_then(|n| srv6.locators.get(n))
        .or_else(|| srv6.locators.values().find(|l| l.prefix.contains(bsid)))
        .or_else(|| node_locators.get(&(headend.to_string(), 0)));
    let format = loc.map_or(Srv6SidFormat::Full128, |l| l.format);
    let behavior = if format.is_usid() {
        Srv6Behavior::UB6Encaps
    } else {
        Srv6Behavior::EndB6Encaps
    };
    let plen = if format.is_usid() {
        let (b, n, f) = format.bit_lengths();
        let cand = b.saturating_add(n).saturating_add(f).min(128);
        let raw = u128::from_be_bytes(bsid.octets());
        let trailing = 128 - cand;
        if trailing == 0 || (raw & ((1u128 << trailing) - 1)) == 0 {
            cand
        } else {
            128
        }
    } else {
        128
    };
    if let Ok(sid_prefix) = Ipv6Prefix::new(bsid, plen) {
        sid_tables
            .entry(headend.to_string())
            .or_default()
            .upsert(Srv6LocalSidEntry {
                sid_prefix,
                behavior,
                locator: loc.map(|l| l.name.clone()),
                format,
                algorithm: loc.map_or(0, |l| l.algorithm),
                vrf: None,
                egress_iface: first_hop.map(|nh| nh.egress_iface.clone()),
                next_hop_node: first_hop.map(|nh| nh.next_hop_node.clone()),
                next_hop_ip: None,
                target_carriers: carriers.to_vec(),
            });
    }
}

fn compress_srv6_path(
    nodes: &[String],
    hops: &[crate::mpls::CspfHop],
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    adj_sids: &BTreeMap<(String, String, String), (Ipv6Addr, u16)>,
) -> (Vec<Ipv6Addr>, Vec<Ipv6Addr>) {
    let mut sids = Vec::new();
    let mut usids = Vec::new();
    let mut block_and_fmt: Option<(Ipv6Addr, Srv6SidFormat)> = None;

    for hop in hops.iter().skip(1) {
        if let Some((adj_ip, _)) =
            adj_sids.get(&(hop.from.clone(), hop.from_iface.clone(), hop.to.clone()))
        {
            sids.push(*adj_ip);
        }
        if let Some(loc) = node_locators.get(&(hop.to.clone(), 0)) {
            if block_and_fmt.is_none() && loc.format.is_usid() {
                block_and_fmt = Some((loc.prefix.addr(), loc.format));
            }
            if loc.format.is_usid() {
                usids.push(locator_usid(loc.prefix, loc.format));
            }
        }
    }
    if sids.is_empty()
        && let Some(last) = nodes.last()
        && let Some(loc) = node_locators.get(&(last.clone(), 0))
    {
        sids.push(loc.prefix.addr());
        if loc.format.is_usid() {
            block_and_fmt = Some((loc.prefix.addr(), loc.format));
            usids.push(locator_usid(loc.prefix, loc.format));
        }
    }

    let carriers = if let Some((block, fmt)) = block_and_fmt
        && !usids.is_empty()
    {
        pack_usid_carriers(block, &usids, fmt)
    } else {
        sids.clone()
    };
    (sids, carriers)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn compute_srv6_tilfa_backups(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    adj_sids: &BTreeMap<(String, String, String), (Ipv6Addr, u16)>,
    sid_tables: &BTreeMap<String, Srv6LocalSidTable>,
    locator_routes: &BTreeMap<String, Vec<Srv6LocatorRoute>>,
) -> Vec<Srv6TiLfaBackup> {
    let mut backups = Vec::new();
    let ti_lfa_map = crate::mpls::ti_lfa::collect_ti_lfa_configs(snapshot);

    for ((plr, ifname), tl_cfg) in &ti_lfa_map {
        let msd = snapshot
            .device(plr)
            .and_then(|d| d.neutral.srv6())
            .and_then(|s| s.max_srh_sids);
        let Some(primary_link) = ted
            .links_by_node
            .get(plr)
            .and_then(|ls| ls.iter().find(|l| l.from_iface == *ifname))
        else {
            continue;
        };
        let protected_neighbor = primary_link.to.clone();

        for ((dest, algo), dest_loc) in node_locators {
            if dest == plr {
                continue;
            }
            let Some(spf) = flex_algo.lookup(*algo, plr, dest) else {
                continue;
            };
            if !spf.next_hops.iter().any(|nh| nh.egress_iface == *ifname) {
                continue;
            }

            let mut modes = Vec::new();
            if tl_cfg.srlg_protection
                && !primary_link.srlgs.is_empty()
                && protected_neighbor != *dest
            {
                modes.push(TiLfaProtectionType::SrlgDisjoint);
            }
            if tl_cfg.node_protection && protected_neighbor != *dest {
                modes.push(TiLfaProtectionType::NodeProtecting);
            }
            modes.push(TiLfaProtectionType::LinkProtecting);

            let (metric_type, exclude_aff, include_any_aff, include_all_aff) =
                if let Some(fad) = flex_algo.elected_fads.get(algo) {
                    (
                        fad.metric_type,
                        fad.exclude_any.clone(),
                        fad.include_any.clone(),
                        fad.include_all.clone(),
                    )
                } else {
                    (
                        TeMetricType::Igp,
                        BTreeSet::new(),
                        BTreeSet::new(),
                        BTreeSet::new(),
                    )
                };

            let rev_link = ted.links_by_node.get(&protected_neighbor).and_then(|ls| {
                ls.iter()
                    .find(|l| l.to == *plr && l.to_iface == *ifname)
                    .map(|l| (protected_neighbor.clone(), l.from_iface.clone()))
            });

            for protection in modes {
                let fail = crate::mpls::ti_lfa::build_failure_set(
                    plr,
                    ifname,
                    &protected_neighbor,
                    &primary_link.srlgs,
                    protection,
                );
                let mut req = CspfRequest::simple(plr, dest, metric_type).with_affinities(
                    &exclude_aff,
                    &include_any_aff,
                    &include_all_aff,
                );
                req.exclude_links.insert((plr.clone(), ifname.clone()));
                if let Some(ref rev) = rev_link {
                    req.exclude_links.insert(rev.clone());
                }
                req.exclude_nodes.clone_from(&fail.failed_nodes);
                req.exclude_srlgs.clone_from(&fail.failed_srlgs);
                let Ok(pc_path) = solve_cspf(ted, &req) else {
                    continue;
                };
                let Some(first_hop) = pc_path.hops.first() else {
                    continue;
                };

                // Compute repair SIDs (`uN` + `uA`) along `pc_path` avoiding the failed link/node/SRLG.
                let (repair_sids, usid_carriers) = materialize_srv6_repair_list(
                    &pc_path.nodes,
                    &pc_path.hops,
                    dest,
                    *algo,
                    &fail,
                    metric_type,
                    &exclude_aff,
                    &include_any_aff,
                    &include_all_aff,
                    ted,
                    node_locators,
                    adj_sids,
                    dest_loc,
                );
                let exceeds_msd = msd.is_some_and(|lim| usid_carriers.len() > usize::from(lim));
                let verified = verify_srv6_tilfa_loop_free(
                    &first_hop.to,
                    &usid_carriers,
                    dest,
                    &fail,
                    ted,
                    sid_tables,
                    locator_routes,
                );

                backups.push(Srv6TiLfaBackup {
                    plr: plr.clone(),
                    protected_iface: ifname.clone(),
                    protected_neighbor: protected_neighbor.clone(),
                    locator_prefix: dest_loc.prefix,
                    dest_node: dest.clone(),
                    algorithm: *algo,
                    backup_iface: first_hop.from_iface.clone(),
                    backup_neighbor: first_hop.to.clone(),
                    protection,
                    repair_sids,
                    usid_carriers,
                    verified_loop_free: verified,
                    exceeds_msd,
                });
                break;
            }
        }
    }
    backups
}

fn push_srv6_node_loc(
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    node_name: &str,
    algo: u8,
    repair_sids: &mut Vec<Ipv6Addr>,
    usids: &mut Vec<u32>,
) {
    if let Some(loc) = node_locators.get(&(node_name.to_string(), algo)) {
        repair_sids.push(loc.prefix.addr());
        if loc.format.is_usid() {
            usids.push(locator_usid(loc.prefix, loc.format));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn materialize_srv6_repair_list(
    nodes: &[String],
    hops: &[crate::mpls::CspfHop],
    dest: &str,
    algo: u8,
    fail: &crate::mpls::ti_lfa::FailureSet,
    metric_type: TeMetricType,
    exclude_aff: &BTreeSet<String>,
    include_any_aff: &BTreeSet<String>,
    include_all_aff: &BTreeSet<String>,
    ted: &TrafficEngineeringDb,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    adj_sids: &BTreeMap<(String, String, String), (Ipv6Addr, u16)>,
    dest_loc: &Srv6Locator,
) -> (Vec<Ipv6Addr>, Vec<Ipv6Addr>) {
    let k = nodes.len().saturating_sub(1);
    if k <= 1 {
        return (vec![dest_loc.prefix.addr()], vec![dest_loc.prefix.addr()]);
    }
    let (abstract_sids, q) = crate::mpls::ti_lfa::compute_repair_list_with(
        nodes,
        hops,
        dest,
        algo,
        metric_type,
        exclude_aff,
        include_any_aff,
        include_all_aff,
        fail,
        ted,
        |node| node_locators.contains_key(&(node.to_string(), algo)),
    );

    let mut repair_sids = Vec::new();
    let mut usids = Vec::new();
    let mut prev_was_node = false;
    for sid in abstract_sids {
        match sid {
            crate::mpls::ti_lfa::TiLfaSid::Node { router, algo: a } => {
                push_srv6_node_loc(node_locators, &router, a, &mut repair_sids, &mut usids);
                prev_was_node = true;
            }
            crate::mpls::ti_lfa::TiLfaSid::Adj { from, iface, to } => {
                if let Some((adj_ip, func_id)) = adj_sids.get(&(from.clone(), iface, to)) {
                    repair_sids.push(*adj_ip);
                    if dest_loc.format.is_usid() {
                        if !prev_was_node && let Some(loc) = node_locators.get(&(from, algo)) {
                            usids.push(locator_usid(loc.prefix, loc.format));
                        }
                        usids.push(u32::from(*func_id));
                    }
                }
                prev_was_node = false;
            }
        }
    }

    // Always append destination node uSID so the final carrier reaches `dest`.
    if q < k || repair_sids.is_empty() {
        repair_sids.push(dest_loc.prefix.addr());
        if dest_loc.format.is_usid() {
            usids.push(locator_usid(dest_loc.prefix, dest_loc.format));
        }
    }

    let carriers = if dest_loc.format.is_usid() && !usids.is_empty() {
        pack_usid_carriers(dest_loc.prefix.addr(), &usids, dest_loc.format)
    } else {
        repair_sids.clone()
    };
    (repair_sids, carriers)
}

/// Verifies loop-free SRv6 delivery to `dest` against frozen pre-convergence remote IPv6
/// locator routes (all ECMP branches) + MySID tables using bit-exact `shift_usid_da` + SRH progression!
#[allow(clippy::too_many_arguments)]
fn verify_srv6_tilfa_loop_free(
    backup_neighbor: &str,
    carriers: &[Ipv6Addr],
    dest: &str,
    fail: &crate::mpls::ti_lfa::FailureSet,
    ted: &TrafficEngineeringDb,
    sid_tables: &BTreeMap<String, Srv6LocalSidTable>,
    locator_routes: &BTreeMap<String, Vec<Srv6LocatorRoute>>,
) -> bool {
    let Some(&first_da) = carriers.first() else {
        return false;
    };
    let mut on_path: BTreeSet<(String, Ipv6Addr, usize)> = BTreeSet::new();
    let mut verified_ok: BTreeSet<(String, Ipv6Addr, usize)> = BTreeSet::new();
    verify_srv6_tilfa_dfs(
        backup_neighbor,
        first_da,
        0,
        0,
        carriers,
        dest,
        fail,
        ted,
        sid_tables,
        locator_routes,
        &mut on_path,
        &mut verified_ok,
    )
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn verify_srv6_tilfa_dfs(
    cur: &str,
    da: Ipv6Addr,
    carrier_idx: usize,
    depth: usize,
    carriers: &[Ipv6Addr],
    dest: &str,
    fail: &crate::mpls::ti_lfa::FailureSet,
    ted: &TrafficEngineeringDb,
    sid_tables: &BTreeMap<String, Srv6LocalSidTable>,
    locator_routes: &BTreeMap<String, Vec<Srv6LocatorRoute>>,
    on_path: &mut BTreeSet<(String, Ipv6Addr, usize)>,
    verified_ok: &mut BTreeSet<(String, Ipv6Addr, usize)>,
) -> bool {
    if cur == dest {
        return true;
    }
    if depth >= 32 || fail.hits_node(cur) {
        return false;
    }
    let state = (cur.to_string(), da, carrier_idx);
    if verified_ok.contains(&state) {
        return true;
    }
    if !on_path.insert(state.clone()) {
        return false;
    }

    let advance_da =
        |addr: Ipv6Addr, idx: usize, fmt: Srv6SidFormat| -> Option<(Ipv6Addr, usize)> {
            if let Some(shifted) = shift_usid_da(addr, fmt) {
                Some((shifted, idx))
            } else if idx + 1 < carriers.len() {
                Some((carriers[idx + 1], idx + 1))
            } else {
                None
            }
        };

    // 1. Check local MySID table first.
    if let Some(sid_entry) = sid_tables.get(cur).and_then(|t| t.lookup(da)) {
        let ok = match sid_entry.behavior {
            Srv6Behavior::UN | Srv6Behavior::End => {
                if let Some((next_da, next_idx)) = advance_da(da, carrier_idx, sid_entry.format) {
                    verify_srv6_tilfa_dfs(
                        cur,
                        next_da,
                        next_idx,
                        depth + 1,
                        carriers,
                        dest,
                        fail,
                        ted,
                        sid_tables,
                        locator_routes,
                        on_path,
                        verified_ok,
                    )
                } else {
                    cur == dest
                }
            }
            Srv6Behavior::UA | Srv6Behavior::EndX => {
                if let (Some(iface), Some(next)) = (
                    sid_entry.egress_iface.as_deref(),
                    sid_entry.next_hop_node.as_deref(),
                ) {
                    if crate::mpls::ti_lfa::edge_hits_failure(cur, iface, next, fail, ted) {
                        false
                    } else {
                        let (next_da, next_idx) = advance_da(da, carrier_idx, sid_entry.format)
                            .unwrap_or((da, carrier_idx));
                        verify_srv6_tilfa_dfs(
                            next,
                            next_da,
                            next_idx,
                            depth + 1,
                            carriers,
                            dest,
                            fail,
                            ted,
                            sid_tables,
                            locator_routes,
                            on_path,
                            verified_ok,
                        )
                    }
                } else {
                    false
                }
            }
            _ => cur == dest,
        };
        on_path.remove(&state);
        if ok {
            verified_ok.insert(state);
        }
        return ok;
    }

    // 2. Otherwise forward natively via EVERY ECMP next-hop in frozen pre-convergence locator routes!
    let Some(route) = locator_routes.get(cur).and_then(|rs| {
        rs.iter()
            .filter(|r| r.prefix.contains(da))
            .max_by_key(|r| r.prefix.prefix_len())
    }) else {
        on_path.remove(&state);
        return false;
    };

    let fallback = [Srv6NextHop {
        egress_iface: route.egress_iface.clone(),
        next_hop_node: route.next_hop_node.clone(),
    }];
    let nhs: &[Srv6NextHop] = if route.next_hops.is_empty() {
        &fallback
    } else {
        &route.next_hops
    };

    for nh in nhs {
        if crate::mpls::ti_lfa::edge_hits_failure(
            cur,
            &nh.egress_iface,
            &nh.next_hop_node,
            fail,
            ted,
        ) {
            on_path.remove(&state);
            return false;
        }
        if !verify_srv6_tilfa_dfs(
            &nh.next_hop_node,
            da,
            carrier_idx,
            depth + 1,
            carriers,
            dest,
            fail,
            ted,
            sid_tables,
            locator_routes,
            on_path,
            verified_ok,
        ) {
            on_path.remove(&state);
            return false;
        }
    }

    on_path.remove(&state);
    verified_ok.insert(state);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        BgpProcess, IpPrefix, Ipv4Prefix, IsisFlexAlgo, IsisProcess, NeutralConfig,
        NeutralDeviceConfig, NeutralInterface, Srv6CandidatePath, Srv6Config, Srv6OdnTemplate,
        Srv6TePolicy, TiLfaConfig,
    };
    use std::net::Ipv4Addr;

    fn mk_srv6_node(
        name: &str,
        idx: u16,
        format: Srv6SidFormat,
        vrf_cust: Option<[u8; 4]>,
    ) -> (String, NeutralDeviceConfig) {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.into());
        let mut srv6 = Srv6Config {
            enabled: true,
            encap_source_address: Some(format!("fc00:0:{idx:x}::1").parse().expect("v6")),
            ..Srv6Config::default()
        };
        srv6.locators.insert(
            "MAIN".into(),
            Srv6Locator {
                name: "MAIN".into(),
                prefix: format!("fc00:0:{idx:x}::/48").parse().expect("v6 pfx"),
                algorithm: 0,
                format,
                anycast: false,
                psp_usd: true,
            },
        );
        *cfg.srv6_mut() = srv6;

        let mut lo = NeutralInterface::new("Loopback0");
        lo.l3_mut()
            .ipv6_addresses
            .push(format!("fc00:0:{idx:x}::1/128").parse().expect("v6"));
        cfg.interfaces.insert("Loopback0".into(), lo);

        if let Some(ip4) = vrf_cust {
            let mut vrf_lo = NeutralInterface::new("Loopback10");
            vrf_lo.l3_mut().vrf = Some("CUST".into());
            vrf_lo
                .l3_mut()
                .ipv4_addresses
                .push(Ipv4Prefix::new(Ipv4Addr::from(ip4), 32).expect("v4"));
            cfg.interfaces.insert("Loopback10".into(), vrf_lo);
            let mut bgp = BgpProcess::new(65000);
            bgp.vrf = "CUST".into();
            bgp.srv6_locator = Some("MAIN".into());
            bgp.networks.push(IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::from(ip4), 32).expect("v4"),
            ));
            cfg.routing_mut().bgp_processes.push(bgp);
        }

        (name.to_string(), NeutralDeviceConfig::from_model(cfg))
    }

    fn add_bidir_link(ted: &mut TrafficEngineeringDb, a: &str, b: &str, cost: u32) {
        let mk = |from: &str, to: &str| {
            crate::mpls::cspf::test_ted_link(from, &format!("to-{to}"), to, cost, Some(100))
        };
        ted.links_by_node
            .entry(a.into())
            .or_default()
            .push(mk(a, b));
        ted.links_by_node
            .entry(b.into())
            .or_default()
            .push(mk(b, a));
    }

    #[test]
    fn srv6_ecmp_locator_routes_and_headends_preserve_all_equal_cost_next_hops() {
        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            mk_srv6_node("PE1", 1, Srv6SidFormat::UsidF3216, Some([192, 168, 1, 1])),
            mk_srv6_node("P1", 2, Srv6SidFormat::UsidF3216, None),
            mk_srv6_node("P2", 3, Srv6SidFormat::UsidF3216, None),
            mk_srv6_node("PE2", 4, Srv6SidFormat::UsidF3216, Some([192, 168, 2, 1])),
        ]);
        let mut ted = TrafficEngineeringDb::default();
        add_bidir_link(&mut ted, "PE1", "P1", 10);
        add_bidir_link(&mut ted, "PE1", "P2", 10);
        add_bidir_link(&mut ted, "P1", "PE2", 10);
        add_bidir_link(&mut ted, "P2", "PE2", 10);

        let flex = FlexAlgoTables::compute(&snap, &ted);
        let dp = synthesize_srv6_dataplane(&snap, &ted, &flex);

        let loc_route = dp
            .lookup_locator_route("PE1", "fc00:0:4::".parse().expect("v6"))
            .expect("PE1 locator route to PE2");
        assert_eq!(
            loc_route.next_hops.len(),
            2,
            "must retain both ECMP next-hops"
        );
        assert_eq!(loc_route.egress_iface, loc_route.next_hops[0].egress_iface);
        assert_eq!(
            loc_route.next_hop_node,
            loc_route.next_hops[0].next_hop_node
        );

        let headend = dp
            .lookup_headend(
                "PE1",
                "CUST",
                IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1)),
                None,
            )
            .expect("PE1 headend to CUST PE2");
        assert_eq!(
            headend.next_hops.len(),
            2,
            "headend must retain both ECMP next-hops"
        );
        assert_eq!(headend.first_hop_iface, headend.next_hops[0].egress_iface);
        assert_eq!(headend.first_hop_node, headend.next_hops[0].next_hop_node);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn srv6_odn_colors_explicit_usid_and_binding_sid_compile() {
        let mut snap = NetworkSnapshot::new();
        let (pe1_name, mut pe1) = mk_srv6_node("PE1", 1, Srv6SidFormat::UsidF3216, None);
        {
            let srv6 = pe1.neutral.srv6_mut();
            // ODN color 300 template
            srv6.odn_colors.insert(
                300,
                Srv6OdnTemplate {
                    color: 300,
                    locator: Some("MAIN".into()),
                    metric_type: TeMetricType::Igp,
                    max_metric: None,
                    affinity_exclude_any: BTreeSet::new(),
                    affinity_include_any: BTreeSet::new(),
                    affinity_include_all: BTreeSet::new(),
                },
            );
            // Explicit SRv6 TE policy with uSID compression + Binding-SID!
            srv6.te_segment_lists.insert(
                "VIA_P2".into(),
                vec![
                    "fc00:0:3::".parse().expect("v6"),
                    "fc00:0:4::".parse().expect("v6"),
                ],
            );
            srv6.te_policies.push(Srv6TePolicy {
                name: "EXPLICIT_P2".into(),
                color: 100,
                endpoint: IpAddr::V6("fc00:0:4::1".parse().expect("v6")),
                locator: Some("MAIN".into()),
                binding_sid: Some("fc00:0:1:b001::".parse().expect("v6")),
                candidate_paths: vec![Srv6CandidatePath {
                    preference: 200,
                    kind: Srv6CandidatePathKind::Explicit {
                        segment_list: "VIA_P2".into(),
                        weight: 1,
                    },
                }],
                autoroute_announce: false,
            });
        }
        snap.insert_devices([
            (pe1_name, pe1),
            mk_srv6_node("P1", 2, Srv6SidFormat::UsidF3216, None),
            mk_srv6_node("P2", 3, Srv6SidFormat::UsidF3216, None),
            mk_srv6_node("PE2", 4, Srv6SidFormat::UsidF3216, None),
        ]);

        let mut ted = TrafficEngineeringDb::default();
        ted.ip_to_node
            .insert(IpAddr::V6("fc00:0:1::1".parse().expect("v6")), "PE1".into());
        ted.ip_to_node
            .insert(IpAddr::V6("fc00:0:2::1".parse().expect("v6")), "P1".into());
        ted.ip_to_node
            .insert(IpAddr::V6("fc00:0:3::1".parse().expect("v6")), "P2".into());
        ted.ip_to_node
            .insert(IpAddr::V6("fc00:0:4::1".parse().expect("v6")), "PE2".into());
        add_bidir_link(&mut ted, "PE1", "P1", 10);
        add_bidir_link(&mut ted, "PE1", "P2", 50);
        add_bidir_link(&mut ted, "P1", "PE2", 10);
        add_bidir_link(&mut ted, "P2", "PE2", 50);

        let flex = FlexAlgoTables::compute(&snap, &ted);
        let dp = synthesize_srv6_dataplane(&snap, &ted, &flex);

        // 1. Explicit SRv6 TE policy compresses [fc00:0:3::, fc00:0:4::] -> [fc00:0:3:4::] and installs headend via P2!
        let exp_pol = dp
            .te_policies
            .iter()
            .find(|p| p.name == "EXPLICIT_P2")
            .expect("EXPLICIT_P2 policy");
        assert_eq!(exp_pol.status, TeTunnelStatus::Up);
        assert_eq!(
            exp_pol.usid_carriers,
            vec!["fc00:0:3:4::".parse::<Ipv6Addr>().expect("v6")],
            "Explicit SRv6 TE policy must compress uSIDs into a single carrier"
        );
        let exp_headend = dp
            .lookup_headend(
                "PE1",
                "default",
                IpAddr::V6("fc00:0:4::1".parse().expect("v6")),
                Some(100),
            )
            .expect("Explicit SRv6 TE policy must install headend steering entry");
        assert_eq!(exp_headend.first_hop_iface, "to-P2");
        assert_eq!(exp_headend.first_hop_node, "P2");
        assert_eq!(exp_headend.next_hops.len(), 1);

        // 2. Binding-SID installed in PE1 MySID table as UB6Encaps with target_carriers!
        let bsid_entry = dp
            .lookup_local_sid("PE1", "fc00:0:1:b001::".parse().expect("v6"))
            .expect("BSID MySID entry");
        assert_eq!(bsid_entry.behavior, Srv6Behavior::UB6Encaps);
        assert_eq!(
            bsid_entry.target_carriers,
            vec!["fc00:0:3:4::".parse::<Ipv6Addr>().expect("v6")]
        );

        // 3. ODN color 300 dynamically synthesized policy & headend to PE2!
        assert!(
            dp.te_policies
                .iter()
                .any(|p| p.color == 300 && p.destination_node.as_deref() == Some("PE2")),
            "ODN color 300 must synthesize SRv6 policy to PE2"
        );
        let odn_headend = dp
            .lookup_headend(
                "PE1",
                "default",
                IpAddr::V6("fc00:0:4::1".parse().expect("v6")),
                Some(300),
            )
            .expect("ODN color 300 headend to PE2");
        assert_eq!(odn_headend.first_hop_node, "P1");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn srv6_tilfa_supports_srlg_disjoint_flex_algo_affinities_and_reverse_edge_exclusion() {
        let mut snap = NetworkSnapshot::new();
        let (s_name, mut s_dev) = mk_srv6_node("S", 1, Srv6SidFormat::UsidF3216, None);
        let mut isis = IsisProcess::new("CORE");
        isis.ti_lfa = Some(TiLfaConfig {
            enabled: true,
            node_protection: true,
            srlg_protection: true,
            max_sr_labels: Some(4),
            tiebreakers: Vec::new(),
        });
        let fad = IsisFlexAlgo {
            id: 128,
            affinity_exclude_any: vec!["RED".into()],
            ..IsisFlexAlgo::default()
        };
        isis.flex_algos.insert(128, fad);
        s_dev.neutral.routing_mut().isis_processes.push(isis);
        s_dev
            .neutral
            .interfaces
            .insert("to-E".into(), NeutralInterface::new("to-E"));

        let add_algo128 = |dev: &mut NeutralDeviceConfig, idx: u16| {
            dev.neutral.srv6_mut().locators.insert(
                "FA128".into(),
                Srv6Locator {
                    name: "FA128".into(),
                    prefix: format!("fc00:128:{idx:x}::/48").parse().expect("v6 pfx"),
                    algorithm: 128,
                    format: Srv6SidFormat::UsidF3216,
                    anycast: false,
                    psp_usd: true,
                },
            );
            let mut isis_p = IsisProcess::new("CORE");
            let f = IsisFlexAlgo {
                id: 128,
                affinity_exclude_any: vec!["RED".into()],
                ..IsisFlexAlgo::default()
            };
            isis_p.flex_algos.insert(128, f);
            dev.neutral.routing_mut().isis_processes.push(isis_p);
        };
        s_dev.neutral.srv6_mut().locators.insert(
            "FA128".into(),
            Srv6Locator {
                name: "FA128".into(),
                prefix: "fc00:128:1::/48".parse().expect("v6 pfx"),
                algorithm: 128,
                format: Srv6SidFormat::UsidF3216,
                anycast: false,
                psp_usd: true,
            },
        );
        let (e_name, mut e_dev) = mk_srv6_node("E", 2, Srv6SidFormat::UsidF3216, None);
        let (d_name, mut d_dev) = mk_srv6_node("D", 3, Srv6SidFormat::UsidF3216, None);
        let (n1_name, mut n1_dev) = mk_srv6_node("N1", 4, Srv6SidFormat::UsidF3216, None);
        let (n2_name, mut n2_dev) = mk_srv6_node("N2", 5, Srv6SidFormat::UsidF3216, None);
        add_algo128(&mut e_dev, 2);
        add_algo128(&mut d_dev, 3);
        add_algo128(&mut n1_dev, 4);
        add_algo128(&mut n2_dev, 5);
        snap.insert_devices([
            (s_name, s_dev),
            (e_name, e_dev),
            (d_name, d_dev),
            (n1_name, n1_dev),
            (n2_name, n2_dev),
        ]);

        // Topology:
        // Primary: S -> E -> D (cost 10 + 10 = 20), S--E has SRLG "FIBER_1"
        // Cheaper backup: S -> N1 -> D (cost 15 + 15 = 30), S--N1 shares SRLG "FIBER_1" AND has affinity "RED"
        // Safe backup: S -> N2 -> D (cost 25 + 25 = 50), no SRLG, no "RED"
        let mut ted = TrafficEngineeringDb::default();
        let mk_link = |from: &str, to: &str, cost: u32, srlg: Option<&str>, aff: Option<&str>| {
            let mut l =
                crate::mpls::cspf::test_ted_link(from, &format!("to-{to}"), to, cost, Some(100));
            if let Some(s) = srlg {
                l.srlgs.insert(s.into());
            }
            if let Some(a) = aff {
                l.affinities.insert(a.into());
            }
            l
        };
        let add = |db: &mut TrafficEngineeringDb,
                   a: &str,
                   b: &str,
                   cost: u32,
                   srlg: Option<&str>,
                   aff: Option<&str>| {
            db.links_by_node
                .entry(a.into())
                .or_default()
                .push(mk_link(a, b, cost, srlg, aff));
            db.links_by_node
                .entry(b.into())
                .or_default()
                .push(mk_link(b, a, cost, srlg, aff));
        };
        add(&mut ted, "S", "E", 10, Some("FIBER_1"), None);
        add(&mut ted, "E", "D", 10, None, None);
        add(&mut ted, "S", "N1", 15, Some("FIBER_1"), Some("RED"));
        add(&mut ted, "N1", "D", 15, None, None);
        add(&mut ted, "S", "N2", 25, None, None);
        add(&mut ted, "N2", "D", 25, None, None);

        let flex = FlexAlgoTables::compute(&snap, &ted);
        let dp = synthesize_srv6_dataplane(&snap, &ted, &flex);

        // Algo 0 backup for D MUST achieve SrlgDisjoint via N2 (avoiding FIBER_1 on N1)!
        let b_algo0 = dp
            .ti_lfa_backups
            .iter()
            .find(|b| b.plr == "S" && b.dest_node == "D" && b.algorithm == 0)
            .expect("Algo 0 SRv6 TI-LFA backup");
        assert_eq!(b_algo0.protection, TiLfaProtectionType::SrlgDisjoint);
        assert_eq!(b_algo0.backup_neighbor, "N2");
        assert!(b_algo0.verified_loop_free);

        // Algo 128 backup for D MUST respect Flex-Algo 128 `exclude_any: ["RED"]` -> N2!
        let b_algo128 = dp
            .ti_lfa_backups
            .iter()
            .find(|b| b.plr == "S" && b.dest_node == "D" && b.algorithm == 128)
            .expect("Algo 128 SRv6 TI-LFA backup");
        assert_eq!(b_algo128.backup_neighbor, "N2");
        assert!(b_algo128.verified_loop_free);
    }
}
