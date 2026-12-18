#![allow(clippy::doc_markdown)]
//! SRv6 control-plane convergence: Local SID synthesis (`uN`, `uA`, `uDT4`/`uDT6`/`uDT46`),
//! locator IPv6 routing, RFC 9252 BGP L3VPN headend `H.Encaps.Red`, SRv6 SR-TE/ODN CSPF,
//! and RFC 9855 SRv6 TI-LFA with frozen pre-convergence loop-freedom verification.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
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
    Srv6ResolvedPolicy, Srv6TiLfaBackup,
};
use super::usid::{build_locator_function_sid, locator_usid, pack_usid_carriers, shift_usid_da};

/// Base 16-bit function ID for deterministic `uA` / `End.X` adjacency SIDs.
const ADJ_FUNC_BASE: u16 = 0xd001;
/// Base 16-bit function ID for deterministic `uDT4` / `uDT6` / `uDT46` VRF service SIDs.
const VRF_FUNC_BASE: u16 = 0xe001;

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
        let dev = &dev_cfg.model;
        let Some(srv6) = dev.srv6.as_deref() else {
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
            table.upsert(Srv6LocalSidEntry {
                sid_prefix: loc.prefix,
                behavior,
                locator: Some(loc.name.clone()),
                format: loc.format,
                algorithm: loc.algorithm,
                vrf: None,
                egress_iface: None,
                next_hop_node: None,
                next_hop_ip: None,
            });
        }

        // Adjacency SIDs (`uA` / `End.X`) allocated from Algo-0 primary locator
        if let Some(primary_loc) = node_locators.get(&(hostname.clone(), 0)).cloned()
            && let Some(links) = ted.links_by_node.get(hostname)
        {
            let mut next_func = ADJ_FUNC_BASE;
            for link in links {
                let sid_ip =
                    build_locator_function_sid(primary_loc.prefix, next_func, primary_loc.format);
                let (b, n, f) = primary_loc.format.bit_lengths();
                let plen = b.saturating_add(n).saturating_add(f).min(128);
                if let Ok(sid_pfx) = Ipv6Prefix::new(sid_ip, plen) {
                    let behavior = if primary_loc.format.is_usid() {
                        Srv6Behavior::UA
                    } else {
                        Srv6Behavior::EndX
                    };
                    table.upsert(Srv6LocalSidEntry {
                        sid_prefix: sid_pfx,
                        behavior,
                        locator: Some(primary_loc.name.clone()),
                        format: primary_loc.format,
                        algorithm: 0,
                        vrf: None,
                        egress_iface: Some(link.from_iface.clone()),
                        next_hop_node: Some(link.to.clone()),
                        next_hop_ip: match link.to_ip {
                            Some(IpAddr::V6(v6)) => Some(v6),
                            _ => None,
                        },
                    });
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
        for bgp in &dev.bgp_processes {
            let Some(ref loc_name) = bgp.srv6_locator else {
                continue;
            };
            let Some(loc) = srv6.locators.get(loc_name) else {
                continue;
            };
            let sid_ip = build_locator_function_sid(loc.prefix, next_vrf_func, loc.format);
            let (b, n, f) = loc.format.bit_lengths();
            let plen = b.saturating_add(n).saturating_add(f).min(128);
            if let Ok(sid_pfx) = Ipv6Prefix::new(sid_ip, plen) {
                let behavior = if loc.format.is_usid() {
                    Srv6Behavior::UDt46
                } else {
                    Srv6Behavior::EndDt46
                };
                table.upsert(Srv6LocalSidEntry {
                    sid_prefix: sid_pfx,
                    behavior,
                    locator: Some(loc.name.clone()),
                    format: loc.format,
                    algorithm: loc.algorithm,
                    vrf: Some(bgp.vrf.clone()),
                    egress_iface: None,
                    next_hop_node: None,
                    next_hop_ip: None,
                });
                vrf_sids.insert(
                    (hostname.clone(), bgp.vrf.clone()),
                    (sid_ip, next_vrf_func, loc.clone()),
                );
                next_vrf_func = next_vrf_func.saturating_add(1);
            }
        }
    }

    // 2. Populate per-device IPv6 locator routes along Flex-Algo / IGP shortest paths.
    for src in snapshot.devices().keys() {
        let routes = locator_routes.entry(src.clone()).or_default();
        for ((owner, algo), loc) in &node_locators {
            if owner == src {
                continue;
            }
            if let Some(spf) = flex_algo.lookup(*algo, src, owner)
                && let Some(nh) = spf.next_hops.first()
            {
                routes.push(Srv6LocatorRoute {
                    prefix: loc.prefix,
                    owner: owner.clone(),
                    algorithm: *algo,
                    egress_iface: nh.egress_iface.clone(),
                    next_hop_node: nh.next_hop_node.clone(),
                });
            }
        }
    }

    // 3. Synthesize RFC 9252 L3VPN Headend `H.Encaps.Red` entries for matching remote BGP VRFs.
    for (src, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.model;
        let outer_src = dev
            .srv6
            .as_deref()
            .and_then(|s| s.encap_source_address)
            .or_else(|| {
                node_locators
                    .get(&(src.clone(), 0))
                    .map(|l| l.prefix.addr())
            });
        let Some(outer_src) = outer_src else {
            continue;
        };

        for ((remote_pe, vrf), (service_sid, _func_id, remote_loc)) in &vrf_sids {
            if remote_pe == src {
                continue;
            }
            // Only steer if `src` also participates in `vrf` (or default).
            let src_has_vrf = vrf == "default"
                || dev.vrfs.contains_key(vrf)
                || dev.bgp_processes.iter().any(|p| p.vrf == *vrf);
            if !src_has_vrf {
                continue;
            }
            let Some(spf) = flex_algo.lookup(remote_loc.algorithm, src, remote_pe) else {
                continue;
            };
            let Some(first_nh) = spf.next_hops.first() else {
                continue;
            };
            // Collect customer prefixes on `remote_pe` in `vrf` (BGP networks + connected VRF interfaces).
            let mut customer_pfxs = Vec::new();
            if let Some(rdev) = snapshot.device(remote_pe).map(|d| &d.model) {
                for bgp in &rdev.bgp_processes {
                    if bgp.vrf == *vrf {
                        customer_pfxs.extend(bgp.networks.iter().copied());
                    }
                }
                for iface in rdev.interfaces.values() {
                    if iface.vrf.as_deref().unwrap_or("default") == vrf {
                        for p4 in &iface.ipv4_addresses {
                            customer_pfxs.push(IpPrefix::V4(*p4));
                        }
                        for p6 in &iface.ipv6_addresses {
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
                });
            }
        }
    }

    // 4. Resolve SRv6 SR-TE policies & ODN templates via CSPF + uSID carrier packing.
    let te_policies =
        resolve_srv6_policies(snapshot, ted, &node_locators, &adj_sids, &mut headends);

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

#[allow(clippy::too_many_lines)]
fn resolve_srv6_policies(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    adj_sids: &BTreeMap<(String, String, String), (Ipv6Addr, u16)>,
    headends: &mut BTreeMap<String, Vec<Srv6HeadendEntry>>,
) -> Vec<Srv6ResolvedPolicy> {
    let mut out = Vec::new();
    for (headend, dev_cfg) in snapshot.devices() {
        let Some(srv6) = dev_cfg.model.srv6.as_deref() else {
            continue;
        };
        let outer_src = srv6
            .encap_source_address
            .or_else(|| {
                node_locators
                    .get(&(headend.clone(), 0))
                    .map(|l| l.prefix.addr())
            })
            .unwrap_or(Ipv6Addr::UNSPECIFIED);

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
                            resolved = Some((
                                dest_node.as_ref().map_or_else(
                                    || vec![headend.clone()],
                                    |d| vec![headend.clone(), d.clone()],
                                ),
                                sids.clone(),
                                sids.clone(),
                                0u64,
                                None,
                            ));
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
                        let mut req = CspfRequest::simple(headend, target, *metric_type);
                        req.max_metric = *max_metric;
                        req.affinity_exclude_any.clone_from(affinity_exclude_any);
                        req.affinity_include_any.clone_from(affinity_include_any);
                        req.affinity_include_all.clone_from(affinity_include_all);
                        if let Ok(path) = solve_cspf(ted, &req) {
                            let (sids, carriers) = compress_srv6_path(
                                &path.nodes,
                                &path.hops,
                                node_locators,
                                adj_sids,
                            );
                            let first_hop = path
                                .hops
                                .first()
                                .map(|h| (h.from_iface.clone(), h.to.clone()));
                            resolved =
                                Some((path.nodes, sids, carriers, path.total_cost, first_hop));
                            break;
                        }
                    }
                }
            }

            if let Some((path_nodes, sids, carriers, total_cost, first_hop)) = resolved {
                if let (Some((fh_if, fh_node)), Some(target)) = (first_hop, dest_node.as_ref()) {
                    let pfx = match pol.endpoint {
                        IpAddr::V4(v4) => hier_config_ir::Ipv4Prefix::new(v4, 32)
                            .ok()
                            .map(IpPrefix::V4),
                        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
                    };
                    if let Some(prefix) = pfx {
                        headends
                            .entry(headend.clone())
                            .or_default()
                            .push(Srv6HeadendEntry {
                                vrf: "default".to_string(),
                                prefix,
                                color: Some(pol.color),
                                outer_src,
                                carriers: carriers.clone(),
                                egress_node: target.clone(),
                                egress_vrf: "default".to_string(),
                                first_hop_iface: fh_if,
                                first_hop_node: fh_node,
                            });
                    }
                }
                out.push(Srv6ResolvedPolicy {
                    headend: headend.clone(),
                    name: pol.name.clone(),
                    color: pol.color,
                    destination: pol.endpoint,
                    destination_node: dest_node,
                    binding_sid: pol.binding_sid,
                    path_nodes,
                    sids,
                    usid_carriers: carriers,
                    total_cost,
                    status: TeTunnelStatus::Up,
                    failure_reason: None,
                });
            } else {
                out.push(Srv6ResolvedPolicy {
                    headend: headend.clone(),
                    name: pol.name.clone(),
                    color: pol.color,
                    destination: pol.endpoint,
                    destination_node: dest_node,
                    binding_sid: pol.binding_sid,
                    path_nodes: Vec::new(),
                    sids: Vec::new(),
                    usid_carriers: Vec::new(),
                    total_cost: 0,
                    status: TeTunnelStatus::Down,
                    failure_reason: Some("no_feasible_candidate_path".to_string()),
                });
            }
        }
    }
    out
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

    for (plr, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.model;
        let msd = dev.srv6.as_deref().and_then(|s| s.max_srh_sids);
        let proc_tl = dev.isis_processes.iter().find_map(|p| p.ti_lfa.clone());

        for (ifname, iface) in &dev.interfaces {
            let tl_cfg = iface
                .isis
                .as_ref()
                .and_then(|ic| {
                    ic.ti_lfa.clone().or_else(|| {
                        if ic.frr_ti_lfa {
                            Some(hier_config_ir::TiLfaConfig {
                                enabled: true,
                                node_protection: ic.frr_tiebreaker_node_protecting.is_some(),
                                srlg_protection: false,
                                max_sr_labels: None,
                                tiebreakers: Vec::new(),
                            })
                        } else {
                            None
                        }
                    })
                })
                .or_else(|| proc_tl.clone());
            let Some(tl_cfg) = tl_cfg.filter(|t| t.enabled) else {
                continue;
            };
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
                if tl_cfg.node_protection && protected_neighbor != *dest {
                    modes.push(TiLfaProtectionType::NodeProtecting);
                }
                modes.push(TiLfaProtectionType::LinkProtecting);

                let metric_type = flex_algo
                    .elected_fads
                    .get(algo)
                    .map_or(TeMetricType::Igp, |f| f.metric_type);

                for protection in modes {
                    let mut req = CspfRequest::simple(plr, dest, metric_type);
                    req.exclude_links.insert((plr.clone(), ifname.clone()));
                    if protection == TiLfaProtectionType::NodeProtecting {
                        req.exclude_nodes.insert(protected_neighbor.clone());
                    }
                    let Ok(pc_path) = solve_cspf(ted, &req) else {
                        continue;
                    };
                    let Some(first_hop) = pc_path.hops.first() else {
                        continue;
                    };

                    // Compute repair SIDs (`uN` + `uA`) along `pc_path` avoiding the failed link/node.
                    let (repair_sids, usid_carriers) = materialize_srv6_repair_list(
                        &pc_path.nodes,
                        &pc_path.hops,
                        dest,
                        *algo,
                        plr,
                        &protected_neighbor,
                        protection,
                        metric_type,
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
                        plr,
                        &protected_neighbor,
                        protection,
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
    }
    backups
}

#[derive(Eq, PartialEq)]
struct Srv6DagState {
    cost: u64,
    node: String,
}

impl Ord for Srv6DagState {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .cmp(&self.cost)
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for Srv6DagState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn srv6_all_shortest_paths_avoid(
    origin: &str,
    target: &str,
    plr: &str,
    protected_neighbor: &str,
    protection: TiLfaProtectionType,
    metric_type: TeMetricType,
    ted: &TrafficEngineeringDb,
) -> bool {
    let hit_node =
        |n: &str| protection == TiLfaProtectionType::NodeProtecting && n == protected_neighbor;
    let hit_edge = |u: &str, v: &str| {
        (u == plr && v == protected_neighbor)
            || (u == protected_neighbor && v == plr)
            || hit_node(u)
            || hit_node(v)
    };
    if origin == target {
        return !hit_node(origin);
    }
    if hit_node(origin) || hit_node(target) {
        return false;
    }

    let mut dist: BTreeMap<String, (u64, bool)> = BTreeMap::new();
    let mut heap = BinaryHeap::new();
    dist.insert(origin.to_string(), (0, false));
    heap.push(Srv6DagState {
        cost: 0,
        node: origin.to_string(),
    });

    while let Some(Srv6DagState { cost, node }) = heap.pop() {
        let Some(&(best, tainted)) = dist.get(&node) else {
            continue;
        };
        if cost > best {
            continue;
        }
        let Some(links) = ted.links_by_node.get(&node) else {
            continue;
        };
        for link in links {
            let Some(w) = link.metric_cost(metric_type) else {
                continue;
            };
            let nc = cost.saturating_add(w);
            let nt = tainted || hit_edge(&link.from, &link.to);
            match dist.get(&link.to).copied() {
                None => {
                    dist.insert(link.to.clone(), (nc, nt));
                    heap.push(Srv6DagState {
                        cost: nc,
                        node: link.to.clone(),
                    });
                }
                Some((pc, _)) if nc < pc => {
                    dist.insert(link.to.clone(), (nc, nt));
                    heap.push(Srv6DagState {
                        cost: nc,
                        node: link.to.clone(),
                    });
                }
                Some((pc, pt)) if nc == pc => {
                    let merged = pt || nt;
                    if merged != pt {
                        dist.insert(link.to.clone(), (pc, merged));
                        heap.push(Srv6DagState {
                            cost: pc,
                            node: link.to.clone(),
                        });
                    }
                }
                Some(_) => {}
            }
        }
    }
    dist.get(target).is_some_and(|&(_, tainted)| !tainted)
}

#[allow(clippy::too_many_arguments)]
fn materialize_srv6_repair_list(
    nodes: &[String],
    hops: &[crate::mpls::CspfHop],
    dest: &str,
    algo: u8,
    plr: &str,
    protected_neighbor: &str,
    protection: TiLfaProtectionType,
    metric_type: TeMetricType,
    ted: &TrafficEngineeringDb,
    node_locators: &BTreeMap<(String, u8), Srv6Locator>,
    adj_sids: &BTreeMap<(String, String, String), (Ipv6Addr, u16)>,
    dest_loc: &Srv6Locator,
) -> (Vec<Ipv6Addr>, Vec<Ipv6Addr>) {
    let k = nodes.len().saturating_sub(1);
    if k <= 1 {
        return (vec![dest_loc.prefix.addr()], vec![dest_loc.prefix.addr()]);
    }

    let q = (1..=k)
        .find(|&idx| {
            srv6_all_shortest_paths_avoid(
                &nodes[idx],
                dest,
                plr,
                protected_neighbor,
                protection,
                metric_type,
                ted,
            )
        })
        .unwrap_or(k);

    let mut repair_sids = Vec::new();
    let mut usids = Vec::new();
    let mut cur = 1usize;
    while cur < q {
        let p = (cur..=q)
            .rev()
            .find(|&idx| {
                (idx == cur || node_locators.contains_key(&(nodes[idx].clone(), algo)))
                    && srv6_all_shortest_paths_avoid(
                        &nodes[cur],
                        &nodes[idx],
                        plr,
                        protected_neighbor,
                        protection,
                        metric_type,
                        ted,
                    )
            })
            .unwrap_or(cur);

        if p == q {
            if let Some(loc) = node_locators.get(&(nodes[q].clone(), algo)) {
                repair_sids.push(loc.prefix.addr());
                if loc.format.is_usid() {
                    usids.push(locator_usid(loc.prefix, loc.format));
                }
            }
            cur = q;
        } else {
            if p > cur
                && let Some(loc) = node_locators.get(&(nodes[p].clone(), algo))
            {
                repair_sids.push(loc.prefix.addr());
                if loc.format.is_usid() {
                    usids.push(locator_usid(loc.prefix, loc.format));
                }
            }
            if let Some((adj_ip, func_id)) = adj_sids.get(&(
                nodes[p].clone(),
                hops[p].from_iface.clone(),
                nodes[p + 1].clone(),
            )) {
                repair_sids.push(*adj_ip);
                if dest_loc.format.is_usid() {
                    // For uSID: node uSID of `v[p]` (if not already pushed) followed by `func_id`.
                    if p == cur
                        && let Some(loc) = node_locators.get(&(nodes[p].clone(), algo))
                    {
                        usids.push(locator_usid(loc.prefix, loc.format));
                    }
                    usids.push(u32::from(*func_id));
                }
            }
            cur = p + 1;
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
/// locator routes + MySID tables using bit-exact `shift_usid_da` + SRH progression!
#[allow(clippy::too_many_arguments)]
fn verify_srv6_tilfa_loop_free(
    backup_neighbor: &str,
    carriers: &[Ipv6Addr],
    dest: &str,
    plr: &str,
    protected_neighbor: &str,
    protection: TiLfaProtectionType,
    sid_tables: &BTreeMap<String, Srv6LocalSidTable>,
    locator_routes: &BTreeMap<String, Vec<Srv6LocatorRoute>>,
) -> bool {
    let Some(&first_da) = carriers.first() else {
        return false;
    };
    let mut cur = backup_neighbor.to_string();
    let mut da = first_da;
    let mut carrier_idx = 0usize;
    let mut visited: BTreeSet<(String, Ipv6Addr, usize)> = BTreeSet::new();

    for _ in 0..32 {
        if cur == dest {
            return true;
        }
        if protection == TiLfaProtectionType::NodeProtecting && cur == protected_neighbor {
            return false;
        }
        if !visited.insert((cur.clone(), da, carrier_idx)) {
            return false;
        }

        // 1. Check local MySID table first.
        if let Some(sid_entry) = sid_tables.get(&cur).and_then(|t| t.lookup(da)) {
            match sid_entry.behavior {
                Srv6Behavior::UN | Srv6Behavior::End => {
                    if let Some(shifted) = shift_usid_da(da, sid_entry.format) {
                        da = shifted;
                        continue;
                    }
                    if carrier_idx + 1 < carriers.len() {
                        carrier_idx += 1;
                        da = carriers[carrier_idx];
                        continue;
                    }
                    return cur == dest;
                }
                Srv6Behavior::UA | Srv6Behavior::EndX => {
                    let Some(ref next) = sid_entry.next_hop_node else {
                        return false;
                    };
                    if (cur == plr && next == protected_neighbor)
                        || (cur == protected_neighbor && next == plr)
                    {
                        return false;
                    }
                    if let Some(shifted) = shift_usid_da(da, sid_entry.format) {
                        // Pop both node and func uSIDs by shifting twice when uA was packed after uN.
                        da = shifted;
                    } else if carrier_idx + 1 < carriers.len() {
                        carrier_idx += 1;
                        da = carriers[carrier_idx];
                    }
                    cur.clone_from(next);
                    continue;
                }
                _ => return cur == dest,
            }
        }

        // 2. Otherwise forward natively via frozen pre-convergence IPv6 locator routes!
        let Some(route) = locator_routes.get(&cur).and_then(|rs| {
            rs.iter()
                .filter(|r| r.prefix.contains(da))
                .max_by_key(|r| r.prefix.prefix_len())
        }) else {
            return false;
        };
        if (cur == plr && route.next_hop_node == protected_neighbor)
            || (cur == protected_neighbor && route.next_hop_node == plr)
        {
            return false;
        }
        cur.clone_from(&route.next_hop_node);
    }
    false
}
