#[allow(clippy::wildcard_imports)]
use super::*;

#[allow(clippy::cognitive_complexity)]
pub(super) fn lower_routing_instance_tokens(
    raw_vrf_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    let vrf_name = if raw_vrf_name == "master" {
        DEFAULT_VRF
    } else {
        raw_vrf_name
    };
    let ensure_non_default = |m: &mut NeutralConfig| {
        if vrf_name != DEFAULT_VRF {
            ensure_vrf(m, vrf_name);
        }
    };
    match rest {
        [
            "instance-type",
            "virtual-router" | "vrf" | "virtual-switch" | "evpn" | "forwarding",
        ] => ensure_non_default(ctx.model),
        ["description", desc] => ctx.vrf(vrf_name).description = Some((*desc).to_string()),
        ["route-distinguisher", rd] => {
            ctx.vrf(vrf_name).route_distinguisher = Some((*rd).to_string());
        }
        ["interface", iface_name] => {
            if vrf_name == DEFAULT_VRF {
                ctx.iface(iface_name);
            } else {
                ctx.vrf(vrf_name);
                ctx.iface(iface_name).l3_mut().vrf = Some(vrf_name.to_string());
            }
        }
        ["vlans", vlan_name, vlan_rest @ ..] => {
            return lower_vlan_stanza(vlan_name, vlan_rest, ctx);
        }
        ["routing-options", ro_rest @ ..] => {
            ensure_non_default(ctx.model);
            return lower_junos_rib_groups_defensive(ro_rest, ctx)
                || lower_routing_options_tokens(vrf_name, ro_rest, ctx);
        }
        ["protocols", "ospf", ospf_rest @ ..] => {
            ensure_non_default(ctx.model);
            return lower_vrf_ospf_tokens(vrf_name, ospf_rest, ctx.model, ctx.state);
        }
        ["protocols", "bgp", bgp_rest @ ..] => {
            if vrf_name == DEFAULT_VRF {
                return lower_bgp_tokens(DEFAULT_VRF, bgp_rest, ctx.state);
            }
            ctx.vrf(vrf_name);
            let _ = lower_bgp_tokens(vrf_name, bgp_rest, ctx.state);
            return false;
        }
        ["vrf-target", ..] => {
            return crate::ospf_vrf_codecs::lower_junos_vrf_target_tokens(
                vrf_name, rest, ctx.model,
            );
        }
        [dir @ ("vrf-import" | "vrf-export"), pol] => {
            let leak = ensure_junos_vrf_leak(ctx.model, vrf_name);
            if *dir == "vrf-import" {
                leak.import_route_map = Some((*pol).to_string());
            } else {
                leak.export_route_map = Some((*pol).to_string());
            }
        }
        ["vrf-table-label"] => {}
        ["vtep-source-interface", iface] => {
            ctx.vrf(vrf_name);
            ctx.state
                .vrf_vtep_source_interfaces
                .insert(vrf_name.to_string(), (*iface).to_string());
            ctx.state
                .vtep_source_interface
                .get_or_insert_with(|| (*iface).to_string());
        }
        [
            "protocols",
            "evpn",
            "ip-prefix-routes" | "irb-symmetric-routing",
            "vni",
            vni_s,
        ] => {
            return vni_s.parse::<u32>().is_ok_and(|vni| {
                ctx.vrf(vrf_name);
                ctx.model
                    .overlays_mut()
                    .vxlan_vnis
                    .entry(vni)
                    .or_insert_with(|| VxlanVniConfig::l3(vni, vrf_name));
                true
            });
        }
        ["protocols", "evpn", evpn_rest @ ..] => {
            return lower_junos_evpn_protocol_tokens(evpn_rest, ctx.state);
        }
        _ => return false,
    }
    true
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn lower_routing_options_tokens(
    vrf_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    if let ["aggregate", "route", prefix_str, agg_tail @ ..] = rest {
        if let Ok(prefix) = prefix_str.parse::<IpPrefix>() {
            let agg = ctx
                .state
                .aggregate_routes
                .entry((vrf_name.to_string(), prefix))
                .or_default();
            let mut rref_pol = None;
            let rec = match agg_tail {
                [] => true,
                ["discard"] => {
                    agg.discard = true;
                    true
                }
                ["policy", pol] => {
                    agg.policy = Some((*pol).to_string());
                    rref_pol = Some(*pol);
                    true
                }
                ["as-path", "aggregator", asn_s, ip_s] => {
                    if let (Ok(asn), Ok(ip)) = (asn_s.parse::<u32>(), ip_s.parse::<Ipv4Addr>()) {
                        agg.aggregator_asn = Some(asn);
                        agg.aggregator_ip = Some(ip);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if rec {
                agg.node_ids.push(ctx.node_id);
            }
            if let Some(pol) = rref_pol {
                ctx.rref(
                    StructureKind::RoutePolicy,
                    pol,
                    format!("routing-options aggregate route {prefix_str} policy"),
                );
            }
        }
        return false;
    }
    if matches!(rest, ["auto-export"] | ["auto-export", ..]) {
        if vrf_name != DEFAULT_VRF {
            ensure_junos_vrf_leak(ctx.model, vrf_name);
        }
        ctx.state.auto_export_vrfs.insert(vrf_name.to_string());
        return true;
    }
    if let ["static", "defaults", def_opt @ ("resolve" | "no-resolve")] = rest {
        ctx.state
            .static_defaults_resolve
            .insert(vrf_name.to_string(), *def_opt == "resolve");
        return false;
    }
    if vrf_name == DEFAULT_VRF {
        match rest {
            ["router-id", s] => parse_with_node(&mut ctx.state.router_id, s, ctx.node_id),
            ["autonomous-system", s] => {
                parse_with_node(&mut ctx.state.autonomous_system, s, ctx.node_id);
            }
            ["autonomous-system", asn_s, "loops", loops_s] => {
                if let (Ok(asn), Ok(loops)) = (asn_s.parse(), loops_s.parse()) {
                    ctx.state.autonomous_system = Some((asn, ctx.node_id));
                    ctx.state.as_loops = Some((loops, ctx.node_id));
                }
            }
            ["autonomous-system", "loops", s] => {
                parse_with_node(&mut ctx.state.as_loops, s, ctx.node_id);
            }
            ["confederation", s] => {
                parse_with_node(&mut ctx.state.confederation_id, s, ctx.node_id);
            }
            ["confederation", "members", s] => {
                if let Ok(v) = s.parse() {
                    ctx.state.confederation_peers.push((v, ctx.node_id));
                }
            }
            ["resolution", "rib", "inet.0", "import", pol] => {
                ctx.state.resolution_import_policy = Some(((*pol).to_string(), ctx.node_id));
            }
            _ => return lower_static_route_tokens(vrf_name, rest, ctx),
        }
        return false;
    }
    match rest {
        ["router-id", ip_s] => {
            if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                ctx.state.vrf_router_id.insert(vrf_name.to_string(), ip);
            }
            false
        }
        ["autonomous-system", asn_s, ..] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                ctx.state
                    .vrf_autonomous_system
                    .insert(vrf_name.to_string(), asn);
            }
            false
        }
        _ => lower_static_route_tokens(vrf_name, rest, ctx),
    }
}

pub(super) fn lower_static_route_tokens(
    vrf_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    let (effective_vrf, prefix, tail) = match rest {
        ["static", "route", prefix_str, tail @ ..] => {
            let Ok(v4) = prefix_str.parse::<Ipv4Prefix>() else {
                return false;
            };
            (vrf_name.to_string(), IpPrefix::V4(v4), tail)
        }
        ["rib", rib_name, "static", "route", prefix_str, tail @ ..] => {
            let Ok(pfx) = prefix_str.parse::<IpPrefix>() else {
                return false;
            };
            let (rib_vrf, _) = resolve_junos_rib_table(vrf_name, rib_name);
            if rib_vrf != DEFAULT_VRF {
                ensure_vrf(ctx.model, &rib_vrf);
            }
            (rib_vrf, pfx, tail)
        }
        _ => return false,
    };

    let acc = ctx.state.routes.entry_mut((effective_vrf, prefix));

    match tail {
        ["next-hop", nh] | ["next-hop", nh, "resolve" | "no-resolve"] => {
            let next_hop = nh.parse::<IpAddr>().map_or_else(
                |_| StaticRouteNextHop::Interface {
                    interface: (*nh).to_string(),
                },
                |address| StaticRouteNextHop::Ip { address },
            );
            acc.next_hops.push((next_hop, ctx.node_id));
            if let [_, _, flag] = tail {
                acc.explicit_resolve = Some((*flag == "resolve", ctx.node_id));
            }
        }
        ["discard" | "reject"] => {
            acc.next_hops
                .push((StaticRouteNextHop::Discard, ctx.node_id));
        }
        ["preference", s] => parse_with_node(&mut acc.preference, s, ctx.node_id),
        ["tag", s] => parse_with_node(&mut acc.tag, s, ctx.node_id),
        [flag @ ("resolve" | "no-resolve")] => {
            acc.explicit_resolve = Some((*flag == "resolve", ctx.node_id));
        }
        ["color", s] => parse_with_node(&mut acc.color, s, ctx.node_id),
        ["color2", s] => parse_with_node(&mut acc.color2, s, ctx.node_id),
        ["as-path", "path", path_tokens @ ..] if !path_tokens.is_empty() => {
            let parsed: Option<Vec<u32>> = path_tokens
                .iter()
                .flat_map(|tok| tok.split_ascii_whitespace())
                .map(|sub| sub.parse::<u32>().ok())
                .collect();
            if let Some(asns) = parsed
                && !asns.is_empty()
            {
                acc.as_path.extend(asns);
                acc.as_path_nodes.push(ctx.node_id);
            }
        }
        _ => {}
    }
    false
}

pub(super) fn collect_policy_route_targets(
    pol_name: &str,
    model: &NeutralConfig,
    match_side: bool,
) -> BTreeSet<String> {
    let mut rts = BTreeSet::new();
    let Some(pol) = model.policy.route_policies.get(pol_name) else {
        return rts;
    };
    let mut push_rt = |raw: &str| {
        let clean = raw.strip_prefix("target:").unwrap_or(raw);
        if clean.contains(':') {
            rts.insert(clean.to_string());
        }
    };
    for stmt in pol
        .statements
        .iter()
        .filter(|s| s.action == RoutePolicyAction::Permit)
    {
        let comm_refs: Box<dyn Iterator<Item = &String> + '_> = if match_side {
            Box::new(stmt.match_communities.iter())
        } else {
            Box::new(
                stmt.add_communities
                    .iter()
                    .chain(stmt.set_communities.iter()),
            )
        };
        for cref in comm_refs {
            if let Some(cl) = model.policy.community_lists.get(cref.as_str()) {
                for c in cl
                    .entries
                    .iter()
                    .filter(|e| e.action == AclAction::Permit)
                    .flat_map(|e| &e.communities)
                {
                    push_rt(c);
                }
            } else {
                push_rt(cref);
            }
        }
    }
    rts
}

pub(super) fn finalize_junos_vrf_leak_policies(
    auto_export_vrfs: &BTreeSet<String>,
    model: &mut NeutralConfig,
) {
    let vrf_names: Vec<String> = model.vrfs.keys().cloned().collect();
    let global_auto = auto_export_vrfs.contains(DEFAULT_VRF);
    for vrf_name in vrf_names {
        let (imp_map, exp_map) = model
            .vrfs
            .get(&vrf_name)
            .and_then(|v| v.leak_policy.as_deref())
            .map_or((None, None), |l| {
                (l.import_route_map.clone(), l.export_route_map.clone())
            });
        for (is_import, pol_opt) in [(true, imp_map), (false, exp_map)] {
            if let Some(pol) = pol_opt {
                let derived = collect_policy_route_targets(&pol, model, is_import);
                if !derived.is_empty() {
                    if let Some(vrf) = model.vrfs.get_mut(&vrf_name) {
                        let dst = if is_import {
                            &mut vrf.import_route_targets
                        } else {
                            &mut vrf.export_route_targets
                        };
                        dst.extend(derived.iter().cloned());
                    }
                    let leak = ensure_junos_vrf_leak(model, &vrf_name);
                    if is_import {
                        leak.import_route_targets.extend(derived);
                    } else {
                        leak.export_route_targets.extend(derived);
                    }
                }
            }
        }
        if (global_auto || auto_export_vrfs.contains(&vrf_name))
            && vrf_name != DEFAULT_VRF
            && let Some(vrf) = model.vrfs.get(&vrf_name).cloned()
        {
            let leak = ensure_junos_vrf_leak(model, &vrf_name);
            leak.import_route_targets.extend(vrf.import_route_targets);
            leak.export_route_targets.extend(vrf.export_route_targets);
        }
    }
}

pub(super) fn finalize_static_routes(
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for ((vrf, prefix), acc) in std::mem::take(&mut state.routes).into_ordered_vec() {
        if acc.next_hops.is_empty() {
            continue;
        }
        for id in [
            acc.preference.map(|x| x.1),
            acc.tag.map(|x| x.1),
            acc.color.map(|x| x.1),
            acc.color2.map(|x| x.1),
            acc.explicit_resolve.and_then(|(r, id)| r.then_some(id)),
        ]
        .into_iter()
        .flatten()
        .chain(acc.as_path_nodes.iter().copied())
        {
            consumed.mark(id);
        }
        let vrf_default_resolve = state
            .static_defaults_resolve
            .get(&vrf)
            .copied()
            .unwrap_or(false);
        let resolves = acc.explicit_resolve.map_or(vrf_default_resolve, |(r, _)| r);

        for (next_hop, node_id) in &acc.next_hops {
            let is_ip_nh = matches!(next_hop, StaticRouteNextHop::Ip { .. });
            model.routing_mut().static_routes.push(StaticRoute {
                vrf: vrf.clone(),
                prefix,
                next_hop: next_hop.clone(),
                admin_distance: acc.preference.map(|x| x.0),
                tag: acc.tag.map(|x| x.0),
                track_id: None,
                as_path: acc.as_path.clone(),
                color: acc.color.map(|x| x.0),
                color2: acc.color2.map(|x| x.0),
                no_resolve: is_ip_nh && !resolves,
            });
            consumed.mark(*node_id);
        }
    }
}

pub(super) fn ensure_ospf_area(areas: &mut BTreeMap<u32, OspfArea>, id: u32) -> &mut OspfArea {
    areas.entry(id).or_insert(OspfArea {
        id,
        stub: false,
        nssa: false,
    })
}

pub(super) fn lower_junos_ospf_pref_and_area_range(
    rest: &[&str],
    ospf: &mut OspfProcess,
    _model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["preference", s] => set_parsed_opt(&mut ospf.advanced_mut().admin_distance, s),
        ["external-preference", s] => {
            set_parsed_opt(&mut ospf.advanced_mut().external_admin_distance, s)
        }
        ["area", area_s, "area-range", pfx_s, tail @ ..] => {
            let (Some(area_id), Ok(pfx)) = (parse_ospf_area(area_s), pfx_s.parse::<Ipv4Prefix>())
            else {
                return false;
            };
            let (mut set_restrict, mut override_metric, mut idx) = (false, None, 0);
            while idx < tail.len() {
                match tail[idx] {
                    "restrict" => {
                        set_restrict = true;
                        idx += 1;
                    }
                    "override-metric" => {
                        let Some(val) = tail.get(idx + 1).and_then(|s| s.parse::<u32>().ok())
                        else {
                            return false;
                        };
                        override_metric = Some(val);
                        idx += 2;
                    }
                    _ => return false,
                }
            }
            let canonical = pfx.canonical();
            ensure_ospf_area(&mut ospf.areas, area_id);
            let adv = ospf.advanced_mut();
            if let Some(existing) = adv
                .area_ranges
                .iter_mut()
                .find(|r| r.area_id == area_id && r.prefix == canonical)
            {
                if set_restrict {
                    existing.not_advertise = true;
                }
                if let Some(m) = override_metric {
                    existing.cost = Some(m);
                }
            } else {
                adv.area_ranges.push(OspfAreaRange {
                    area_id,
                    prefix: canonical,
                    not_advertise: set_restrict,
                    cost: override_metric,
                });
            }
            true
        }
        _ => false,
    }
}

pub(super) fn lower_vrf_ospf_tokens(
    vrf_name: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    let ospf = if vrf_name == DEFAULT_VRF {
        state
            .ospf
            .get_or_insert_with(|| OspfProcess::new(DEFAULT_VRF))
    } else {
        state
            .vrf_ospf
            .entry(vrf_name.to_string())
            .or_insert_with(|| OspfProcess::new(vrf_name))
    };
    let disabled = state
        .ospf_disabled_interfaces
        .entry(vrf_name.to_string())
        .or_default();
    lower_ospf_tokens_for_process(rest, ospf, disabled, model)
}

pub(super) fn lower_ospf_tokens_for_process(
    rest: &[&str],
    ospf: &mut OspfProcess,
    disabled: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
) -> bool {
    if lower_junos_ospf_pref_and_area_range(rest, ospf, model)
        || crate::ospf_vrf_codecs::lower_junos_ospf_advanced_tokens(rest, ospf, model)
    {
        return true;
    }
    let ["area", area_s, tail @ ..] = rest else {
        return false;
    };
    let Some(area) = parse_ospf_area(area_s) else {
        return false;
    };
    match tail {
        ["interface", iface, itail @ ..] => {
            ensure_ospf_area(&mut ospf.areas, area);
            match itail {
                ["disable"] => {
                    disabled.insert((*iface).to_string());
                }
                [] => {
                    ospf.interface_areas.insert((*iface).to_string(), area);
                }
                ["passive"] => {
                    ospf.interface_areas.insert((*iface).to_string(), area);
                    ospf.passive_interfaces.insert((*iface).to_string());
                }
                ["metric", cost_s] => {
                    return cost_s.parse::<u32>().is_ok_and(|cost| {
                        ospf.interface_areas.insert((*iface).to_string(), area);
                        ospf.interface_costs.insert((*iface).to_string(), cost);
                        true
                    });
                }
                _ => return false,
            }
        }
        ["stub"] => ensure_ospf_area(&mut ospf.areas, area).stub = true,
        ["nssa"] => ensure_ospf_area(&mut ospf.areas, area).nssa = true,
        _ => return false,
    }
    true
}

pub(super) fn lower_bgp_tokens(vrf_name: &str, rest: &[&str], state: &mut JunosLowerState) -> bool {
    if vrf_name == DEFAULT_VRF {
        if let ["loops", loops_s] | ["family", "inet", "unicast", "loops", loops_s] = rest {
            return set_parsed_opt(&mut state.bgp_loops, loops_s);
        }
        if let ["multipath", "multiple-as"] = rest {
            state.bgp_multipath_relax = true;
            return true;
        }
    }
    let ["group", group_name, tail @ ..] = rest else {
        return false;
    };
    let (mut dummy_ranges, mut dummy_relax) = (Vec::new(), false);
    let (group, ranges, relax) = if vrf_name == DEFAULT_VRF {
        (
            state
                .bgp_groups
                .entry((*group_name).to_string())
                .or_default(),
            &mut state.bgp_dynamic_ranges,
            &mut state.bgp_multipath_relax,
        )
    } else {
        (
            state
                .vrf_bgp_groups
                .entry(vrf_name.to_string())
                .or_default()
                .entry((*group_name).to_string())
                .or_default(),
            &mut dummy_ranges,
            &mut dummy_relax,
        )
    };
    apply_junos_bgp_group_tail(group_name, tail, group, ranges, relax)
}

pub(super) fn push_bgp_policy_chain(
    single: &mut Option<String>,
    chain: &mut Vec<String>,
    pol: &str,
) {
    if single.is_none() && chain.is_empty() {
        *single = Some(pol.to_string());
    } else {
        if let Some(first) = single.take() {
            chain.push(first);
        }
        chain.push(pol.to_string());
    }
}

pub(super) fn apply_junos_prefix_limit(slot: &mut Option<BgpMaximumPrefix>, rest: &[&str]) -> bool {
    fn ensure(s: &mut Option<BgpMaximumPrefix>) -> &mut BgpMaximumPrefix {
        s.get_or_insert_with(|| BgpMaximumPrefix::new(0))
    }
    let parse_pct = |s: &str| s.parse::<u8>().ok().filter(|&p| (1..=100).contains(&p));
    let parse_mins = |s: &str| s.parse::<u16>().ok().filter(|&m| m > 0);
    match rest {
        ["maximum", max_s] => {
            let Some(n) = max_s.parse::<u32>().ok().filter(|&n| n > 0) else {
                return false;
            };
            ensure(slot).limit = n;
        }
        ["teardown", pct_s] => {
            let Some(p) = parse_pct(pct_s) else {
                return false;
            };
            ensure(slot).threshold_pct = Some(p);
        }
        ["teardown", "idle-timeout", min_s] => {
            let Some(m) = parse_mins(min_s) else {
                return false;
            };
            ensure(slot).restart_minutes = Some(m);
        }
        ["teardown", pct_s, "idle-timeout", min_s] => {
            let (Some(p), Some(m)) = (parse_pct(pct_s), parse_mins(min_s)) else {
                return false;
            };
            let mp = ensure(slot);
            mp.threshold_pct = Some(p);
            mp.restart_minutes = Some(m);
        }
        _ => return false,
    }
    true
}

macro_rules! lower_bgp_common_tail {
    ($tail:expr, $target:expr, $peer_as_field:ident, $loops_set:expr) => {{
        let mut ok = true;
        match $tail {
            ["peer-as", s] => ok = set_parsed_opt(&mut $target.$peer_as_field, s),
            ["local-address", s] => ok = set_parsed_opt(&mut $target.local_address, s),
            ["multihop", "ttl", s] => ok = set_parsed_opt(&mut $target.ebgp_multihop, s),
            ["local-as", s] => ok = set_parsed_opt(&mut $target.local_as, s),
            ["local-as", "loops", s] | ["loops", s] | ["family", "inet", "unicast", "loops", s] => {
                ok = s.parse::<u8>().is_ok_and(|l| {
                    $loops_set($target, l);
                    true
                });
            }
            ["local-as", asn_s, "loops", loops_s] => {
                ok = if let (Ok(asn), Ok(l)) = (asn_s.parse::<u32>(), loops_s.parse::<u8>()) {
                    $target.local_as = Some(asn);
                    $loops_set($target, l);
                    true
                } else {
                    false
                };
            }
            ["extended-nexthop"] | ["family", "inet", "unicast", "extended-nexthop"] => {
                $target.extended_nexthop = true;
            }
            [
                "family",
                "inet" | "inet6",
                "unicast",
                "prefix-limit",
                rest @ ..,
            ] => {
                ok = apply_junos_prefix_limit(&mut $target.maximum_prefix, rest);
            }
            ["as-override"] => $target.as_override = true,
            ["remove-private"] => $target.remove_private_as = true,
            ["advertise-peer-as"] => $target.advertise_peer_as = true,
            ["authentication-key", key] => $target.password = Some(SecretValue::new(*key)),
            _ => return None,
        }
        Some(ok)
    }};
}

pub(super) fn apply_junos_bgp_group_tail(
    group_name: &str,
    tail: &[&str],
    group: &mut JunosBgpGroup,
    bgp_dynamic_ranges: &mut Vec<BgpDynamicPeerRange>,
    bgp_multipath_relax: &mut bool,
) -> bool {
    if let Some(res) = (|| {
        lower_bgp_common_tail!(tail, group, peer_as, |g: &mut JunosBgpGroup, l| g.loops =
            Some(l))
    })() {
        return res;
    }
    match tail {
        ["type", "external" | "internal"] => {}
        [dir @ ("import" | "export"), pol] => {
            (if *dir == "import" {
                &mut group.import_policies
            } else {
                &mut group.export_policies
            })
            .push((*pol).to_string());
        }
        ["allow", cidr] => {
            return cidr.parse::<IpPrefix>().is_ok_and(|listen_range| {
                bgp_dynamic_ranges.push(BgpDynamicPeerRange {
                    listen_range,
                    peer_group: group_name.to_string(),
                });
                true
            });
        }
        ["multipath", "multiple-as"] => *bgp_multipath_relax = true,
        ["family", "inet", "unicast", "add-path", "receive"] => group.add_path_receive = true,
        ["family", "inet", "unicast", "add-path", "send", ..] => group.add_path_send = true,
        ["family", "inet6", "unicast"] => group.family_inet6_unicast = true,
        ["cluster", ip_s] => {
            return ip_s.parse::<Ipv4Addr>().is_ok_and(|_| {
                group.route_reflector_client = true;
                true
            });
        }
        ["neighbor", ip_s, nbr_tail @ ..] => {
            return lower_bgp_neighbor_tokens(group_name, ip_s, nbr_tail, group);
        }
        _ => return false,
    }
    true
}

pub(super) fn lower_bgp_neighbor_tokens(
    group_name: &str,
    ip_s: &str,
    nbr_tail: &[&str],
    group: &mut JunosBgpGroup,
) -> bool {
    let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
        return false;
    };
    let nbr = group.neighbors.entry(peer_ip).or_insert_with(|| {
        let mut n = BgpNeighbor::new(peer_ip);
        n.peer_group = Some(group_name.to_string());
        n
    });
    if let Some(res) = (|| {
        lower_bgp_common_tail!(nbr_tail, nbr, remote_as, |n: &mut BgpNeighbor, l: u8| n
            .allowas_in =
            Some(l.saturating_sub(1)))
    })() {
        return res;
    }
    match nbr_tail {
        [] => {}
        ["description", desc] => nbr.description = Some((*desc).to_string()),
        ["import", pol] => {
            push_bgp_policy_chain(&mut nbr.import_policy, &mut nbr.import_policy_chain, pol);
        }
        ["export", pol] => {
            push_bgp_policy_chain(&mut nbr.export_policy, &mut nbr.export_policy_chain, pol);
        }
        ["shutdown"] => nbr.enabled = Some(false),
        _ => return false,
    }
    true
}

#[allow(clippy::cognitive_complexity)]
pub(super) fn finalize_routing_protocols(
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let rid_val = state.router_id.map(|(ip, _)| ip);
    let mut rid_used = false;

    for (vrf_name, mut ospf) in state
        .ospf
        .take()
        .map(|o| (DEFAULT_VRF.to_string(), o))
        .into_iter()
        .chain(std::mem::take(&mut state.vrf_ospf))
    {
        if vrf_name == DEFAULT_VRF {
            if let Some(rid) = rid_val {
                ospf.router_id = Some(rid);
                rid_used = true;
            }
        } else if ospf.router_id.is_none() {
            ospf.router_id = state.vrf_router_id.get(&vrf_name).copied().or(rid_val);
        }
        expand_ospf_interface_all(
            &mut ospf,
            state.ospf_disabled_interfaces.get(&vrf_name),
            model,
        );
        model.routing_mut().ospf_processes.push(ospf);
    }

    let global_local_as = state.autonomous_system.map_or(0, |(asn, _)| asn);
    let global_loops = state.bgp_loops.or_else(|| state.as_loops.map(|(l, _)| l));
    let bgp_groups = std::mem::take(&mut state.bgp_groups);
    let has_explicit_bgp = !bgp_groups.is_empty()
        || state.autonomous_system.is_some()
        || state.confederation_id.is_some();
    let new_junos_bgp = |asn: u32, vrf: &str, relax: bool| {
        let mut b = BgpProcess::new(asn);
        b.vrf = vrf.to_string();
        // Junos always applies deterministic-med and active main-RIB export semantics by default (#10535, #7611).
        b.deterministic_med = true;
        b.export_active_rib_routes = true;
        b.multipath_relax = relax;
        b
    };
    if has_explicit_bgp || state.resolution_import_policy.is_some() {
        for nid in [
            state.autonomous_system.map(|x| x.1),
            state.as_loops.map(|x| x.1),
        ]
        .into_iter()
        .flatten()
        {
            consumed.mark(nid);
        }
        let mut bgp = new_junos_bgp(global_local_as, DEFAULT_VRF, state.bgp_multipath_relax);
        if let Some((pol, nid)) = state.resolution_import_policy.take() {
            bgp.resolution_import_policy = Some(pol);
            consumed.mark(nid);
        }
        if has_explicit_bgp && let Some(rid) = rid_val {
            bgp.router_id = Some(rid);
            rid_used = true;
        }
        if let Some((cid, nid)) = state.confederation_id.take() {
            bgp.confederation_id = Some(cid);
            consumed.mark(nid);
        }
        for (asn, nid) in std::mem::take(&mut state.confederation_peers) {
            push_unique(&mut bgp.confederation_peers, asn);
            consumed.mark(nid);
        }
        bgp.dynamic_peer_ranges = std::mem::take(&mut state.bgp_dynamic_ranges);
        merge_bgp_groups(bgp_groups, global_loops, &mut bgp);
        model.routing_mut().bgp_processes.push(bgp);
    }

    for (vrf_name, groups) in std::mem::take(&mut state.vrf_bgp_groups) {
        if groups.is_empty() {
            continue;
        }
        let vrf_asn = state
            .vrf_autonomous_system
            .get(&vrf_name)
            .copied()
            .unwrap_or(global_local_as);
        let mut vbgp = new_junos_bgp(vrf_asn, &vrf_name, state.bgp_multipath_relax);
        vbgp.router_id = state.vrf_router_id.get(&vrf_name).copied().or(rid_val);
        merge_bgp_groups(groups, global_loops, &mut vbgp);
        model.routing_mut().bgp_processes.push(vbgp);
    }

    if rid_used && let Some((_, nid)) = state.router_id {
        consumed.mark(nid);
    }
}

pub(super) fn merge_bgp_groups(
    groups: BTreeMap<String, JunosBgpGroup>,
    global_loops: Option<u8>,
    bgp: &mut BgpProcess,
) {
    for (group_name, mut group) in groups {
        if group.loops.is_none() {
            group.loops = global_loops;
        }
        let inet6 = group.family_inet6_unicast;
        for (peer_ip, mut nbr) in std::mem::take(&mut group.neighbors) {
            apply_junos_group_defaults(&mut nbr, &group, &group_name);
            if inet6 && let Some(v6_nbr) = hier_config_ir::BgpIpv6Neighbor::from_bgp_neighbor(&nbr)
            {
                let v6_cfg = bgp
                    .ipv6_unicast
                    .get_or_insert_with(hier_config_ir::BgpIpv6UnicastConfig::default);
                let v6_ip = v6_nbr.peer_ip;
                *v6_cfg.ensure_neighbor_mut(v6_ip) = v6_nbr;
            }
            bgp.neighbors.insert(peer_ip, nbr);
        }
    }
}

pub(super) fn apply_junos_group_defaults(
    nbr: &mut BgpNeighbor,
    group: &JunosBgpGroup,
    group_name: &str,
) {
    let inherit_pol = |single: &mut Option<String>, chain: &mut Vec<String>, src: &[String]| {
        if single.is_none() && chain.is_empty() {
            if src.len() == 1 {
                *single = Some(src[0].clone());
            } else if src.len() > 1 {
                *chain = src.to_vec();
            }
        }
    };
    nbr.remote_as = nbr.remote_as.or(group.peer_as);
    nbr.local_address = nbr.local_address.or(group.local_address);
    nbr.ebgp_multihop = nbr.ebgp_multihop.or(group.ebgp_multihop);
    inherit_pol(
        &mut nbr.import_policy,
        &mut nbr.import_policy_chain,
        &group.import_policies,
    );
    inherit_pol(
        &mut nbr.export_policy,
        &mut nbr.export_policy_chain,
        &group.export_policies,
    );
    if nbr.password.is_none() {
        nbr.password.clone_from(&group.password);
    }
    nbr.route_reflector_client |= group.route_reflector_client;
    nbr.local_as = nbr.local_as.or(group.local_as);
    nbr.allowas_in = nbr
        .allowas_in
        .or_else(|| group.loops.map(|l| l.saturating_sub(1)));
    nbr.extended_nexthop |= group.extended_nexthop;
    nbr.maximum_prefix = nbr.maximum_prefix.or(group.maximum_prefix);
    nbr.remove_private_as |= group.remove_private_as;
    nbr.as_override |= group.as_override;
    nbr.advertise_peer_as |= group.advertise_peer_as;
    nbr.suppress_peer_as_on_export = !nbr.advertise_peer_as;
    nbr.add_path_send |= group.add_path_send;
    nbr.add_path_receive |= group.add_path_receive;
    nbr.peer_group.get_or_insert_with(|| group_name.to_string());
}

#[derive(Default)]
pub(super) struct JunosIsisBuilder {
    pub(super) net_address: Option<IsisNetAddress>,
    level1_disabled: bool,
    level2_disabled: bool,
    interfaces: BTreeMap<String, JunosIsisIfaceBuilder>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
pub(super) struct JunosIsisIfaceBuilder {
    cfg: IsisInterfaceConfig,
    level1_disabled: bool,
    level2_disabled: bool,
    /// Whether `bfd-liveness-detection` was configured on this interface (#1607).
    bfd_enabled: bool,
    /// BFD desired minimum transmit interval (ms) (#1607).
    bfd_min_tx_ms: Option<u32>,
    /// BFD required minimum receive interval (ms) (#1607).
    bfd_min_rx_ms: Option<u32>,
    /// BFD multiplier from `bfd-liveness-detection` (defaults to 3 when BFD enabled) (#1607).
    bfd_multiplier: Option<u8>,
}

pub(super) fn lower_isis_tokens(tokens: &[&str], state: &mut JunosLowerState) -> bool {
    let isis = state.isis.get_or_insert_default();
    match tokens {
        ["level", "1", "disable"] => isis.level1_disabled = true,
        ["level", "2", "disable"] => isis.level2_disabled = true,
        ["interface", iface] => {
            isis.interfaces.entry((*iface).to_string()).or_default();
        }
        ["interface", iface, rest @ ..] => {
            let entry = isis.interfaces.entry((*iface).to_string()).or_default();
            return lower_isis_iface_tokens(rest, entry);
        }
        _ => return false,
    }
    true
}

pub(super) fn lower_isis_iface_tokens(tokens: &[&str], entry: &mut JunosIsisIfaceBuilder) -> bool {
    let (lvl, rest) = match tokens {
        ["level", l @ ("1" | "2"), tail @ ..] => (Some(*l), tail),
        other => (None, other),
    };
    match (lvl, rest) {
        (None, ["passive"]) => entry.cfg.passive = true,
        (None, ["point-to-point"]) => entry.cfg.network_type = Some(IsisNetworkType::PointToPoint),
        (Some("1"), ["disable"]) => entry.level1_disabled = true,
        (Some("2"), ["disable"]) => entry.level2_disabled = true,
        (Some("1"), ["metric", s]) => return set_parsed_opt(&mut entry.cfg.metric_l1, s),
        (Some("2"), ["metric", s]) => return set_parsed_opt(&mut entry.cfg.metric_l2, s),
        (_, ["hello-authentication-key", key]) => {
            entry.cfg.authentication_key = Some(SecretValue::new(*key));
        }
        (_, ["hold-time", s]) => {
            return set_isis_level_opt(
                &mut entry.cfg.hold_time_l1_secs,
                &mut entry.cfg.hold_time_l2_secs,
                lvl,
                s,
            );
        }
        (_, ["hello-interval", s]) => {
            return set_isis_level_opt(
                &mut entry.cfg.hello_interval_l1_secs,
                &mut entry.cfg.hello_interval_l2_secs,
                lvl,
                s,
            );
        }
        (_, ["priority", s]) => {
            return set_isis_level_opt(
                &mut entry.cfg.priority_l1,
                &mut entry.cfg.priority_l2,
                lvl,
                s,
            );
        }
        (_, ["bfd-liveness-detection", bfd_tail @ ..]) => {
            return lower_isis_iface_bfd_tokens(bfd_tail, entry);
        }
        _ => return false,
    }
    true
}

pub(super) fn lower_isis_iface_bfd_tokens(
    bfd_tail: &[&str],
    entry: &mut JunosIsisIfaceBuilder,
) -> bool {
    let apply_ms = |e: &mut JunosIsisIfaceBuilder, ms_s: &str, set_tx: bool, set_rx: bool| {
        ms_s.parse::<u32>().is_ok_and(|ms| {
            e.bfd_enabled = true;
            if set_tx {
                e.bfd_min_tx_ms = Some(ms);
            }
            if set_rx {
                e.bfd_min_rx_ms = Some(ms);
            }
            e.bfd_multiplier
                .get_or_insert(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER);
            true
        })
    };
    match bfd_tail {
        ["minimum-interval", ms_s] => apply_ms(entry, ms_s, true, true),
        ["minimum-receive-interval", ms_s] => apply_ms(entry, ms_s, false, true),
        ["transmit-interval", "minimum-interval", ms_s] => apply_ms(entry, ms_s, true, false),
        ["multiplier", mult_s] => mult_s.parse::<u8>().is_ok_and(|m| {
            entry.bfd_enabled = true;
            entry.bfd_multiplier = Some(m);
            true
        }),
        _ => false,
    }
}

pub(super) fn finalize_isis(builder_opt: Option<JunosIsisBuilder>, model: &mut NeutralConfig) {
    let Some(builder) = builder_opt else {
        return;
    };
    let mut proc = IsisProcess::new(DEFAULT_VRF);
    proc.net_address = builder.net_address;
    proc.level = match (builder.level1_disabled, builder.level2_disabled) {
        (true, false) => IsisLevel::Level2,
        (false, true) => IsisLevel::Level1,
        _ => IsisLevel::Level1_2,
    };

    for (iface_name, mut ib) in builder.interfaces {
        let iface = ensure_interface(model, &iface_name);
        ib.cfg.process_tag = Some(DEFAULT_VRF.to_string());
        ib.cfg.level = match (ib.level1_disabled, ib.level2_disabled) {
            (true, false) => Some(IsisLevel::Level2),
            (false, true) => Some(IsisLevel::Level1),
            _ => None,
        };
        ib.cfg.bfd = ib.bfd_enabled.then(|| {
            let tx = ib.bfd_min_tx_ms.or(ib.bfd_min_rx_ms).unwrap_or(50);
            let rx = ib.bfd_min_rx_ms.or(ib.bfd_min_tx_ms).unwrap_or(50);
            let mult = ib
                .bfd_multiplier
                .unwrap_or(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER);
            InterfaceBfdConfig {
                enabled: true,
                timers: Some(BfdTimers::new(tx, rx, mult, false)),
                profile: None,
            }
        });
        ib.cfg.default_dis_hold_time_secs = Some(junos_isis_default_hold_time_secs(true));
        ib.cfg.default_non_dis_hold_time_secs = Some(junos_isis_default_hold_time_secs(false));
        iface.protocols_mut().isis = Some(ib.cfg);
    }

    model.routing_mut().isis_processes.push(proc);
}

pub(super) fn expand_ospf_interface_all(
    ospf: &mut OspfProcess,
    disabled: Option<&BTreeSet<String>>,
    model: &NeutralConfig,
) {
    if let Some(disabled_set) = disabled {
        for iface_name in disabled_set {
            ospf.interface_areas.remove(iface_name);
            ospf.passive_interfaces.remove(iface_name);
            ospf.interface_costs.remove(iface_name);
        }
    }

    let Some(all_area) = ospf.interface_areas.remove("all") else {
        return;
    };
    let all_passive = ospf.passive_interfaces.remove("all");
    let all_cost = ospf.interface_costs.remove("all");

    for (iface_name, iface) in &model.interfaces {
        if !iface.is_enabled() || iface.ipv4_addresses().is_empty() {
            continue;
        }
        let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        if iface_vrf != ospf.vrf {
            continue;
        }
        if disabled.is_some_and(|set| set.contains(iface_name)) {
            continue;
        }
        ospf.interface_areas
            .entry(iface_name.clone())
            .or_insert(all_area);
        if all_passive {
            ospf.passive_interfaces.insert(iface_name.clone());
        }
        if let Some(cost) = all_cost {
            ospf.interface_costs
                .entry(iface_name.clone())
                .or_insert(cost);
        }
    }
}

pub(super) fn normalize_junos_master_rib(rib: &str) -> &str {
    match rib {
        "master.inet.0" => "inet.0",
        "master.inet6.0" => "inet6.0",
        other => other,
    }
}

/// Returns `true` if `name` is a Junos non-default RIB table name such as
/// `inet.2`, `inet6.2`, `VRF.inet.123`, `VRF.inet6.123`, or `mpls.0` (#3050).
#[must_use]
pub fn is_junos_non_default_rib_name(name: &str) -> bool {
    let trimmed = name.trim();
    if matches!(trimmed, "mpls.0" | "iso.0" | "inetflow.0" | "inet6flow.0") {
        return true;
    }
    let suffix = trimmed
        .strip_prefix("inet.")
        .or_else(|| trimmed.strip_prefix("inet6."))
        .or_else(|| {
            trimmed
                .rsplit_once(".inet.")
                .filter(|(prefix, _)| !prefix.is_empty())
                .map(|(_, num)| num)
        })
        .or_else(|| {
            trimmed
                .rsplit_once(".inet6.")
                .filter(|(prefix, _)| !prefix.is_empty())
                .map(|(_, num)| num)
        });
    suffix
        .is_some_and(|num| !num.is_empty() && num != "0" && num.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn resolve_junos_rib_table(context_vrf: &str, rib_name: &str) -> (String, bool) {
    let norm = normalize_junos_master_rib(rib_name.trim());
    if norm == "inet.0" || norm == "inet6.0" {
        return (context_vrf.to_string(), false);
    }
    if let Some(prefix_vrf) = norm
        .strip_suffix(".inet.0")
        .or_else(|| norm.strip_suffix(".inet6.0"))
        && !prefix_vrf.is_empty()
    {
        return (prefix_vrf.to_string(), false);
    }
    if context_vrf != DEFAULT_VRF && !norm.starts_with(&format!("{context_vrf}.")) {
        return (format!("{context_vrf}.{norm}"), true);
    }
    (norm.to_string(), true)
}

pub(super) fn vrf_to_junos_rib_name_preserving_non_default(vrf: &str) -> String {
    if vrf == DEFAULT_VRF {
        "inet.0".to_string()
    } else if is_junos_non_default_rib_name(vrf) {
        vrf.to_string()
    } else {
        format!("{vrf}.inet.0")
    }
}

pub(super) fn lower_junos_rib_groups_defensive(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    if ctx.forwarding_only && rest.first() == Some(&"rib-groups") {
        ctx.consumed.mark_skipped_by_mode(ctx.node_id);
        return false;
    }
    match rest {
        ["rib-groups", name]
        | [
            "rib-groups",
            name,
            "export-rib" | "import-rib" | "import-policy",
        ] => {
            ensure_junos_rib_group(ctx.vendor_ext, name);
            true
        }
        [
            "rib-groups",
            name,
            dir @ ("export-rib" | "import-rib"),
            ribs @ ..,
        ] if !ribs.is_empty() => {
            let mut normalized = Vec::with_capacity(ribs.len() + 3);
            normalized.extend(["rib-groups", *name, *dir]);
            for cleaned in iter_bracketed(ribs) {
                let norm = normalize_junos_master_rib(cleaned);
                if is_junos_non_default_rib_name(norm) {
                    ctx.vrf(norm);
                }
                normalized.push(norm);
            }
            if normalized.len() == 3 {
                ensure_junos_rib_group(ctx.vendor_ext, name);
                true
            } else {
                crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(
                    &normalized,
                    ctx.line,
                    ctx.model,
                    ctx.vendor_ext,
                )
            }
        }
        ["rib-groups", name, "import-policy", pols @ ..] if !pols.is_empty() => {
            let rg = ensure_junos_rib_group(ctx.vendor_ext, name);
            let mut recorded_any = false;
            for pol in iter_bracketed(pols) {
                rg.import_policy.get_or_insert_with(|| pol.to_string());
                recorded_any = true;
            }
            recorded_any
        }
        ["interface-routes", "rib-group", ..] => true,
        _ => crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(
            rest,
            ctx.line,
            ctx.model,
            ctx.vendor_ext,
        ),
    }
}

/// Lowers `set protocols ospf3 realm <ipv4-unicast|ipv6-multicast|...> ...` (#8321).
pub(super) fn lower_junos_ospf3_realm_tokens(
    realm: &str,
    realm_rest: &[&str],
    model: &mut NeutralConfig,
) -> bool {
    if realm == "ipv6-unicast" {
        return crate::ipv6_routing_codecs::lower_junos_ospf3_tokens(realm_rest, model);
    }
    let af = match realm {
        "ipv4-unicast" => Ospfv3AddressFamily::Ipv4Unicast,
        "ipv6-multicast" => Ospfv3AddressFamily::Ipv6Multicast,
        _ => return false,
    };
    if let ["area", area_s, "interface", iface_name, ..] = realm_rest
        && parse_ospf_area(area_s).is_some()
    {
        ensure_interface(model, iface_name);
    }
    let proc_id = format!("default:{realm}");
    let proc = if let Some(pos) = model
        .routing
        .ospfv3_processes
        .iter()
        .position(|p| p.process_id == proc_id && p.vrf == DEFAULT_VRF)
    {
        &mut model.routing_mut().ospfv3_processes[pos]
    } else {
        let mut p = Ospfv3Process::new(&proc_id);
        p.address_family = af;
        model.routing_mut().ospfv3_processes.push(p);
        let last = model.routing.ospfv3_processes.len() - 1;
        &mut model.routing_mut().ospfv3_processes[last]
    };
    proc.address_family = af;
    match realm_rest {
        ["router-id", s] => return set_parsed_opt(&mut proc.router_id, s),
        ["area", area_s, tail @ ..] => {
            let Some(area_id) = parse_ospf_area(area_s) else {
                return false;
            };
            match tail {
                ["stub"] => ensure_ospf_area(&mut proc.areas, area_id).stub = true,
                ["nssa"] => ensure_ospf_area(&mut proc.areas, area_id).nssa = true,
                ["interface", iface_name, itail @ ..] => {
                    ensure_ospf_area(&mut proc.areas, area_id);
                    let cfg = proc
                        .interfaces
                        .entry((*iface_name).to_string())
                        .or_insert_with(|| Ospfv3InterfaceConfig::new(&proc_id, area_id));
                    cfg.area = area_id;
                    match itail {
                        [] => {}
                        ["passive"] => {
                            cfg.passive = true;
                            proc.passive_interfaces.insert((*iface_name).to_string());
                        }
                        ["metric", s] => return set_parsed_opt(&mut cfg.cost, s),
                        _ => return false,
                    }
                }
                _ => return false,
            }
        }
        _ => return false,
    }
    true
}

pub(super) fn finalize_aggregate_routes(
    aggregates: &BTreeMap<(String, IpPrefix), JunosAggregateBuilder>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for ((vrf_name, prefix), agg) in aggregates {
        if let Some(bgp) = model
            .routing_mut()
            .bgp_processes
            .iter_mut()
            .find(|p| p.vrf == *vrf_name)
        {
            for &nid in &agg.node_ids {
                consumed.mark(nid);
            }
            let aggregator = agg
                .aggregator_asn
                .zip(agg.aggregator_ip)
                .map(|(asn, router_id)| BgpAggregator { asn, router_id });
            let entry = BgpAggregate {
                prefix: *prefix,
                summary_only: agg.discard,
                aggregator,
                attribute_policy: agg.policy.clone(),
            };
            push_unique(&mut bgp.aggregates, entry);
        }
    }
}
