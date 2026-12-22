use super::{
    Arc, BTreeMap, BTreeSet, BgpAttrCache, BgpNeighbor, BgpNhResolutionCache, BgpOrigin,
    BgpPathAttrs, BgpProcess, BgpSessionKind, CachedBgpNhLpm, CachedExportEntry, CompactNextHop,
    CompiledPolicyStore, ConvBgpRoute, Cow, DEFAULT_VRF, DirectL3Pairs, ExtCommunityId,
    FastPolicyResult, FxHashMap, IpAddr, IpPrefix, Ipv4Addr, Ipv4Prefix, IsisTables,
    LOCAL_BGP_WEIGHT, MAX_RECURSION_DEPTH, NeutralConfig, OspfContext, OspfState, PackedBgpEntry,
    PackedBgpTable, PackedBgpTableMap, PackedPolicyCtx, PackedRibEntry, PackedVrfRib, PathAttrId,
    PolicyEvalEnv, RibNextHop, RibRoute, RouteArena, RoutePolicy, RoutePolicyAction,
    RoutePolicyContext, RouteProtocol, SharedBgpAttrsHandle, SynthesizedTopology, VrfRib,
    acl_matches_route_prefix, append_isis_rib_routes, append_ospf_rib_routes, bgp_admin_distances,
    bgp_aggregate_rib_policy, bgp_route_export_protocol, bgp_table_get, canonical_prefix,
    effective_bgp_med, effective_default_local_pref, evaluate_policy_chain_with_env,
    evaluate_redistribution_policy_with_interface, evaluate_route_policy_full_with_interface,
    evaluate_route_policy_with_env, filter_list_permits, find_link_local_peer_iface,
    find_static_route_attrs, first_active_nh_iface, has_graceful_shutdown_community, is_private_as,
    packed_has_graceful_shutdown, prefix_contains, prefix_list_matches, rib_protocol_policy_name,
    route_attrs_suppression_mask, source_protocol_for_rib_entry, suppression_mask_blocks_session,
    unpack_community,
};

pub(super) struct BgpSessionEval<'a> {
    pub(super) session_kind: BgpSessionKind,
    pub(super) local_as_seen: u32,
    pub(super) peer_as_seen: u32,
    pub(super) local_ip: IpAddr,
    pub(super) local_router_id: Ipv4Addr,
    pub(super) bgp: &'a BgpProcess,
    pub(super) nbr: &'a BgpNeighbor,
    pub(super) device_model: &'a NeutralConfig,
    pub(super) local_conditions: &'a Arc<BTreeSet<String>>,
    pub(super) peer_bgp: &'a BgpProcess,
    pub(super) peer_nbr: &'a BgpNeighbor,
    pub(super) peer_model: &'a NeutralConfig,
    pub(super) peer_vrf: &'a str,
    pub(super) peer_conditions: &'a Arc<BTreeSet<String>>,
    pub(super) peer_router_id: Ipv4Addr,
    pub(super) local_rib: Option<&'a PackedVrfRib>,
    pub(super) route_arena: &'a RouteArena,
    pub(super) compiled_policies: Option<&'a CompiledPolicyStore>,
    pub(super) direct_l3_pairs: &'a DirectL3Pairs,
}

pub(super) fn export_policy_mentions_local_protocol(
    model: &NeutralConfig,
    single: Option<&str>,
    chain: &[String],
) -> bool {
    fn visit(model: &NeutralConfig, name: &str, visited: &mut BTreeSet<String>) -> bool {
        if !visited.insert(name.to_string()) {
            return false;
        }
        let Some(rp) = model.policy.route_policies.get(name) else {
            return false;
        };
        for stmt in &rp.statements {
            if stmt
                .match_protocols
                .iter()
                .any(|p| p.eq_ignore_ascii_case("local"))
            {
                return true;
            }
            if let Some(c) = &stmt.call_policy
                && visit(model, c, visited)
            {
                return true;
            }
            for m in &stmt.match_policies {
                if visit(model, m, visited) {
                    return true;
                }
            }
        }
        false
    }
    let mut visited = BTreeSet::new();
    if !chain.is_empty() {
        chain.iter().any(|p| visit(model, p, &mut visited))
    } else if let Some(s) = single {
        visit(model, s, &mut visited)
    } else {
        false
    }
}

impl BgpSessionEval<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn export_single_active_rib_candidate(
        &self,
        prefix: IpPrefix,
        metric: u32,
        tag: Option<u32>,
        origin: BgpOrigin,
        protocol_str: &'static str,
        source_meta: (Option<hier_config_ir::RouteSourceProtocol>, bool),
        init_as_path: &[u32],
        init_color: Option<u32>,
        init_color2: Option<u32>,
        nh_iface: Option<&str>,
        default_lp: u32,
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
        candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
    ) {
        if let Some(dl) = &self.peer_nbr.distribute_list_out
            && !distribute_list_permits(self.peer_model, dl, prefix)
        {
            return;
        }
        let mut ctx = RoutePolicyContext {
            local_preference: default_lp,
            metric,
            as_path: init_as_path.to_vec(),
            origin: Some(origin),
            tag,
            color: init_color,
            color2: init_color2,
            satisfied_conditions: Arc::clone(self.peer_conditions),
            source_vrf: Some(self.peer_vrf.to_string()),
            protocol: Some(protocol_str),
            source_protocol: source_meta.0,
            is_external_route: source_meta.1,
            ..RoutePolicyContext::new(prefix)
        };
        if !apply_neighbor_policy(
            self.peer_model,
            self.peer_nbr.export_policy.as_deref(),
            &self.peer_nbr.export_policy_chain,
            &mut ctx,
            nh_iface,
        ) {
            return;
        }
        if let Some(fl) = &self.peer_nbr.filter_list_out
            && !filter_list_permits(self.peer_model, fl, &ctx.as_path)
        {
            return;
        }
        let has_import_policy =
            self.nbr.import_policy.is_some() || !self.nbr.import_policy_chain.is_empty();
        if let Some(route) = self.finalize_bgp_policy_route(
            prefix,
            false,
            self.peer_router_id,
            self.nbr.peer_ip,
            true,
            false,
            has_import_policy,
            origin,
            None,
            None,
            ctx,
            Vec::new(),
            nh_cache,
            attr_cache,
        ) {
            candidates.entry(prefix).or_default().push(route);
        }
    }

    pub(super) fn export_peer_active_rib_routes(
        &self,
        peer_rib: &PackedVrfRib,
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
        candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
    ) {
        let default_lp = effective_default_local_pref(self.peer_bgp);
        for entry in peer_rib.iter() {
            let proto = entry.protocol();
            if matches!(proto, RouteProtocol::Ebgp | RouteProtocol::Ibgp) {
                continue;
            }
            let Some(prefix) = self.route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let (metric, tag) = peer_rib.decode_metric_tag(*entry);
            let nh_iface = self
                .route_arena
                .next_hop_groups
                .get(entry.nh_group)
                .and_then(|nhs| first_active_nh_iface(nhs, peer_rib));
            let (st_as, st_c1, st_c2) = if proto == RouteProtocol::Static {
                find_static_route_attrs(self.peer_model, self.peer_vrf, prefix)
            } else {
                (&[][..], None, None)
            };
            let source_meta = source_protocol_for_rib_entry(proto);
            let origin = if matches!(proto, RouteProtocol::Connected | RouteProtocol::EvpnType5) {
                BgpOrigin::Igp
            } else {
                BgpOrigin::Incomplete
            };
            self.export_single_active_rib_candidate(
                prefix,
                metric,
                tag,
                origin,
                rib_protocol_policy_name(proto),
                source_meta,
                st_as,
                st_c1,
                st_c2,
                nh_iface,
                default_lp,
                nh_cache,
                attr_cache,
                candidates,
            );
        }

        // LV#129: synthesize Junos `[Local/0]` /32 host routes for active `<32` interface
        // addresses when the export policy matches `from protocol local`.
        if export_policy_mentions_local_protocol(
            self.peer_model,
            self.peer_nbr.export_policy.as_deref(),
            &self.peer_nbr.export_policy_chain,
        ) {
            for iface in self.peer_model.interfaces.values() {
                if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != self.peer_vrf {
                    continue;
                }
                for addr in iface.ipv4_addresses() {
                    if addr.prefix_len() >= 32 {
                        continue;
                    }
                    let Ok(host_v4) = Ipv4Prefix::new(addr.addr(), 32) else {
                        continue;
                    };
                    self.export_single_active_rib_candidate(
                        IpPrefix::V4(host_v4),
                        0,
                        None,
                        BgpOrigin::Igp,
                        "local",
                        (Some(hier_config_ir::RouteSourceProtocol::Connected), false),
                        &[],
                        None,
                        None,
                        Some(iface.name.as_str()),
                        default_lp,
                        nh_cache,
                        attr_cache,
                        candidates,
                    );
                }
            }
        }
    }

    pub(super) fn ingest_peer_advertisements<'a>(
        &self,
        routes: impl Iterator<Item = (&'a PackedBgpTable, PackedBgpEntry)>,
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
        candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
    ) {
        let mut fast_attr_memo: FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>> =
            FxHashMap::default();
        let mut ibgp_src_memo: FxHashMap<IpAddr, (bool, bool)> = FxHashMap::default();
        for (peer_table, entry) in routes {
            if let Some(learned) = self.evaluate_bgp_advertisement(
                peer_table,
                entry,
                nh_cache,
                attr_cache,
                &mut fast_attr_memo,
                &mut ibgp_src_memo,
            ) {
                candidates.entry(learned.prefix).or_default().push(learned);
            }
        }
    }

    pub(super) fn ingest_cached_peer_advertisements(
        &self,
        cached_entries: &[CachedExportEntry],
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
        candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
    ) {
        let has_import_policy =
            self.nbr.import_policy.is_some() || !self.nbr.import_policy_chain.is_empty();
        let mut fast_export_attr_memo: FxHashMap<usize, Option<SharedBgpAttrsHandle>> =
            FxHashMap::default();
        for cached in cached_entries {
            if let Some(learned) = self.evaluate_cached_bgp_advertisement(
                cached,
                has_import_policy,
                nh_cache,
                attr_cache,
                &mut fast_export_attr_memo,
            ) {
                candidates.entry(learned.prefix).or_default().push(learned);
            }
        }
    }
}

pub(super) fn ip_in_same_subnet(
    config: &NeutralConfig,
    vrf: &str,
    local_ip: IpAddr,
    peer_ip: IpAddr,
) -> bool {
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match (local_ip, peer_ip) {
            (IpAddr::V4(l), IpAddr::V4(p))
                if iface
                    .ipv4_addresses()
                    .iter()
                    .any(|pref| pref.addr() == l && pref.canonical().contains(p)) =>
            {
                return true;
            }
            (IpAddr::V6(l), IpAddr::V6(p))
                if iface
                    .ipv6_addresses()
                    .iter()
                    .any(|pref| pref.addr() == l && pref.canonical().contains(p)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn distribute_list_permits(
    config: &NeutralConfig,
    list_name: &str,
    prefix: IpPrefix,
) -> bool {
    if let Some(acl) = config.ipv4_acls().and_then(|m| m.get(list_name)) {
        return acl_matches_route_prefix(acl, prefix);
    }
    if let Some(pl) = config.policy.prefix_lists.get(list_name) {
        return prefix_list_matches(pl, prefix);
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(super) fn path_attrs_to_policy_ctx(
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    communities: BTreeSet<String>,
    next_hop: Option<IpAddr>,
    vrf: &str,
    conditions: &Arc<BTreeSet<String>>,
    protocol: &'static str,
) -> RoutePolicyContext {
    RoutePolicyContext {
        prefix,
        local_preference: route_attrs.local_pref,
        metric: route_attrs.med,
        as_path: route_attrs.as_path.to_vec(),
        communities,
        next_hop,
        origin: Some(route_attrs.origin),
        tag: route_attrs.tag,
        color: route_attrs.color,
        color2: route_attrs.color2,
        satisfied_conditions: Arc::clone(conditions),
        source_vrf: Some(vrf.to_string()),
        next_hop_self: false,
        protocol: Some(protocol),
        weight: None,
        source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
        is_external_route: route_attrs.is_ebgp,
    }
}

pub(super) fn reconstruct_attrs_communities(
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
) -> BTreeSet<String> {
    if route_attrs.communities.is_empty() && route_attrs.ext_communities.is_empty() {
        BTreeSet::new()
    } else {
        route_arena.path_attrs.reconstruct_communities(route_attrs)
    }
}

pub use crate::rib::eval_model_policy;

pub(super) fn apply_neighbor_policy(
    config: &NeutralConfig,
    single: Option<&str>,
    chain: &[String],
    ctx: &mut RoutePolicyContext,
    next_hop_interface: Option<&str>,
) -> bool {
    let junos_bgp_default = if ctx.protocol == Some("bgp")
        && config.routing.bgp_processes.iter().any(|b| {
            b.export_active_rib_routes
                && b.deterministic_med
                && ctx.source_vrf.as_deref().is_none_or(|sv| sv == b.vrf)
        }) {
        Some(RoutePolicyAction::Permit)
    } else {
        None
    };
    let env = PolicyEvalEnv::new(
        &config.policy.prefix_lists,
        &config.policy.community_lists,
        &config.policy.as_path_lists,
    )
    .with_ipv4_acls(config.ipv4_acls_or_empty())
    .with_ipv6_acls(config.ipv6_acls_or_empty())
    .with_all_policies(&config.policy.route_policies)
    .with_next_hop_interface(next_hop_interface)
    .with_initial_default(junos_bgp_default);
    if !chain.is_empty() {
        return evaluate_policy_chain_with_env(chain, ctx, &env);
    }
    if let Some(name) = single {
        let Some(pol) = config.policy.route_policies.get(name) else {
            return config.routing.bgp_processes.iter().any(|b| {
                b.undefined_route_map_permits
                    && ctx.source_vrf.as_deref().is_none_or(|sv| sv == b.vrf)
            });
        };
        return evaluate_route_policy_with_env(pol, ctx, &env);
    }
    true
}

pub(super) fn policy_has_match_clauses(pol: &RoutePolicy) -> bool {
    pol.statements.iter().any(|s| {
        !s.match_prefix_lists.is_empty()
            || !s.match_acls.is_empty()
            || !s.match_communities.is_empty()
            || !s.match_as_path_lists.is_empty()
            || s.match_as_path_regex.is_some()
            || s.match_as_path_length_ge.is_some()
            || s.match_as_path_length_le.is_some()
            || !s.match_not_prefix_lists.is_empty()
            || !s.match_not_communities.is_empty()
            || s.match_not_as_path_regex.is_some()
            || !s.match_interfaces.is_empty()
            || s.match_color.is_some()
            || s.match_color2.is_some()
            || !s.match_conditions.is_empty()
            || !s.match_instances.is_empty()
            || !s.match_protocols.is_empty()
            || !s.match_policies.is_empty()
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn default_originate_condition_met(
    pol: &RoutePolicy,
    peer_model: &NeutralConfig,
    peer_vrf: &str,
    peer_conditions: &Arc<BTreeSet<String>>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    peer_bgp_routes: Option<&PackedBgpTable>,
    out_ctx: &mut RoutePolicyContext,
) -> bool {
    if let Some(rib) = peer_rib {
        for entry in rib.iter() {
            let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let (metric, tag) = rib.decode_metric_tag(*entry);
            let nh_iface = route_arena
                .next_hop_groups
                .get(entry.nh_group)
                .and_then(|nhs| {
                    nhs.iter().find_map(|nh| match *nh {
                        CompactNextHop::Connected { iface }
                        | CompactNextHop::Forward { iface, .. } => {
                            rib.ifaces().get(usize::from(iface.0)).map(String::as_str)
                        }
                        _ => None,
                    })
                });
            let mut probe = RoutePolicyContext::new(prefix);
            probe.metric = metric;
            probe.tag = tag;
            probe.satisfied_conditions = Arc::clone(peer_conditions);
            probe.source_vrf = Some(peer_vrf.to_string());
            probe.protocol = Some(rib_protocol_policy_name(entry.protocol()));
            if evaluate_route_policy_full_with_interface(
                pol,
                &mut probe,
                &peer_model.policy.prefix_lists,
                &peer_model.policy.community_lists,
                &peer_model.policy.as_path_lists,
                peer_model.ipv4_acls_or_empty(),
                &peer_model.policy.route_policies,
                nh_iface,
            ) {
                apply_default_originate_mutations(pol, out_ctx, &peer_model.policy.community_lists);
                return true;
            }
        }
    }
    if let Some(bgp_table) = peer_bgp_routes {
        for &entry in bgp_table.iter() {
            let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
                continue;
            };
            let Some(attrs) = route_arena.path_attrs.get(entry.attr) else {
                continue;
            };
            let Some(next_hop) = bgp_table.next_hop_for(entry) else {
                continue;
            };
            let mut probe = path_attrs_to_policy_ctx(
                prefix,
                attrs,
                reconstruct_attrs_communities(attrs, route_arena),
                Some(next_hop),
                peer_vrf,
                peer_conditions,
                "bgp",
            );
            if eval_model_policy(peer_model, pol, &mut probe) {
                apply_default_originate_mutations(pol, out_ctx, &peer_model.policy.community_lists);
                return true;
            }
        }
    }
    false
}

pub(super) fn apply_default_originate_mutations(
    pol: &RoutePolicy,
    ctx: &mut RoutePolicyContext,
    community_lists: &hier_config_ir::CatalogMap<hier_config_ir::CommunityList>,
) {
    let Some(stmt) = pol
        .statements
        .iter()
        .find(|s| s.action == RoutePolicyAction::Permit)
    else {
        return;
    };
    if let Some(lp) = stmt.set_local_preference {
        ctx.local_preference = lp;
    }
    if let Some(med) = stmt.set_metric {
        ctx.metric = med;
    }
    if let Some(nh) = stmt.set_next_hop {
        ctx.next_hop = Some(nh);
    }
    if !stmt.set_as_path_prepend.is_empty() {
        let mut prepended = stmt.set_as_path_prepend.clone();
        prepended.extend(ctx.as_path.iter().copied());
        ctx.as_path = prepended;
    }
    if !stmt.set_communities.is_empty() {
        ctx.communities = stmt.set_communities.iter().cloned().collect();
    }
    for del in &stmt.delete_communities {
        if let Some(cl) = community_lists.get(del) {
            ctx.communities
                .retain(|c| !cl.matches(&BTreeSet::from([c.clone()])));
        } else {
            ctx.communities.remove(del);
        }
    }
    for comm in &stmt.add_communities {
        ctx.communities.insert(comm.clone());
    }
    if let Some(origin) = stmt.set_origin {
        ctx.origin = Some(origin);
    }
    if let Some(tag) = stmt.set_tag {
        ctx.tag = Some(tag);
    }
}

impl BgpSessionEval<'_> {
    pub(super) fn evaluate_default_originate(
        &self,
        peer_rib: Option<&PackedVrfRib>,
        peer_bgp_routes: Option<&PackedBgpTable>,
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
    ) -> Option<ConvBgpRoute> {
        let default_prefix = if self.nbr.peer_ip.is_ipv6() && !self.nbr.extended_nexthop {
            IpPrefix::V6(hier_config_ir::Ipv6Prefix::new(std::net::Ipv6Addr::UNSPECIFIED, 0).ok()?)
        } else {
            IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).ok()?)
        };
        let mut ctx = RoutePolicyContext::new(default_prefix);
        ctx.local_preference = effective_default_local_pref(self.bgp);
        ctx.origin = Some(BgpOrigin::Igp);
        ctx.satisfied_conditions = Arc::clone(self.peer_conditions);
        ctx.source_vrf = Some(self.peer_bgp.vrf.clone());

        if let Some(rm_name) = &self.peer_nbr.default_originate_route_map {
            let pol = self.peer_model.policy.route_policies.get(rm_name)?;
            if policy_has_match_clauses(pol) {
                if !default_originate_condition_met(
                    pol,
                    self.peer_model,
                    &self.peer_bgp.vrf,
                    self.peer_conditions,
                    peer_rib,
                    self.route_arena,
                    peer_bgp_routes,
                    &mut ctx,
                ) {
                    return None;
                }
            } else if !eval_model_policy(self.peer_model, pol, &mut ctx) {
                return None;
            }
        }

        if !self.peer_nbr.send_community {
            ctx.communities.clear();
        }
        if let Some(fl) = &self.peer_nbr.filter_list_out
            && !filter_list_permits(self.peer_model, fl, &ctx.as_path)
        {
            return None;
        }
        let has_import_policy =
            self.nbr.import_policy.is_some() || !self.nbr.import_policy_chain.is_empty();
        self.finalize_bgp_policy_route(
            default_prefix,
            false,
            self.peer_router_id,
            self.nbr.peer_ip,
            true,
            false,
            has_import_policy,
            BgpOrigin::Igp,
            None,
            None,
            ctx,
            Vec::new(),
            nh_cache,
            attr_cache,
        )
    }
}

pub(super) const fn is_local_as_for_loop_check(
    bgp: &BgpProcess,
    local_as_seen: u32,
    asn: u32,
) -> bool {
    asn == local_as_seen
        || asn == bgp.local_as
        || matches!(bgp.confederation_id, Some(cid) if cid == asn)
}

pub(super) const fn egress_prepended_asns(
    peer_bgp: &BgpProcess,
    peer_nbr: &BgpNeighbor,
    peer_as_seen: u32,
) -> (u32, Option<u32>) {
    if let Some(las) = peer_nbr.local_as {
        // When exiting a confederation via `local-as`, never leak the member sub-AS;
        // use `confederation_id` as the global AS and avoid duplicating if `las == global_as`.
        let peer_global_as = match peer_bgp.confederation_id {
            Some(cid) => cid,
            None => peer_bgp.local_as,
        };
        if peer_nbr.local_as_replace_as || las == peer_global_as {
            (las, None)
        } else {
            (las, Some(peer_global_as))
        }
    } else {
        (peer_as_seen, None)
    }
}

pub(super) const fn next_hop_family_compatible(
    prefix: IpPrefix,
    next_hop: IpAddr,
    nbr: &BgpNeighbor,
    peer_nbr: &BgpNeighbor,
) -> bool {
    match (prefix, next_hop) {
        (IpPrefix::V4(_), IpAddr::V4(_)) | (IpPrefix::V6(_), IpAddr::V6(_)) => true,
        (IpPrefix::V4(_), IpAddr::V6(_)) => nbr.extended_nexthop && peer_nbr.extended_nexthop,
        (IpPrefix::V6(_), IpAddr::V4(_)) => false,
    }
}

pub(super) fn ipv6_af_peer_activated(bgp: &BgpProcess, peer_ip: IpAddr) -> bool {
    let IpAddr::V6(v6) = peer_ip else {
        return false;
    };
    match &bgp.ipv6_unicast {
        Some(v6_cfg) if !v6_cfg.activated_neighbors.is_empty() => v6_cfg.neighbor(v6).is_some(),
        _ => true,
    }
}

impl BgpSessionEval<'_> {
    pub(super) fn prefix_and_nh_compatible(&self, prefix: IpPrefix, final_nh: IpAddr) -> bool {
        if !next_hop_family_compatible(prefix, final_nh, self.nbr, self.peer_nbr) {
            return false;
        }
        if matches!(prefix, IpPrefix::V6(_))
            && (!ipv6_af_peer_activated(self.bgp, self.nbr.peer_ip)
                || !ipv6_af_peer_activated(self.peer_bgp, self.local_ip))
        {
            return false;
        }
        // Unbound IPv6 link-local next-hops (e.g. iBGP without next-hop-self) are unreachable
        // unless this router has a direct Layer-3 adjacency to that link-local address.
        if matches!(final_nh, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80) {
            let direct = self
                .direct_l3_pairs
                .get(&(self.local_ip, final_nh))
                .is_some_and(|vrfs| vrfs.iter().any(|v| v == &self.bgp.vrf));
            if !direct {
                return false;
            }
        }
        true
    }
}

impl BgpSessionEval<'_> {
    /// Validate AS-path loop / maxas-limit and compute the post-session `(as_path, confed_as_path)`.
    #[allow(clippy::too_many_lines)]
    pub(super) fn check_and_transform_as_path(
        &self,
        as_path: &[u32],
        confed_as_path: &[u32],
    ) -> Option<(Vec<u32>, Vec<u32>)> {
        match self.session_kind {
            BgpSessionKind::Ibgp => {
                if self
                    .bgp
                    .maxas_limit
                    .is_some_and(|limit| as_path.len() > limit as usize)
                {
                    return None;
                }
                Some((as_path.to_vec(), confed_as_path.to_vec()))
            }
            BgpSessionKind::ExternalEbgp => {
                let all_private =
                    !as_path.is_empty() && as_path.iter().all(|&asn| is_private_as(asn));
                let owned_base: Vec<u32>;
                let base: &[u32] = if self.peer_nbr.remove_private_as_replace_as
                    && (self.peer_nbr.remove_private_as_all || all_private)
                {
                    owned_base = as_path
                        .iter()
                        .map(|&asn| {
                            if is_private_as(asn) {
                                self.peer_as_seen
                            } else {
                                asn
                            }
                        })
                        .collect();
                    &owned_base
                } else if self.peer_nbr.remove_private_as_all
                    || (self.peer_nbr.remove_private_as && all_private)
                {
                    // LV#265: on vendors without post-strip `suppress_peer_as_on_export` (FRR/Cisco),
                    // retain any occurrence of the receiving peer's AS (`local_as_seen`) so downstream
                    // BGP AS-loop detection still rejects looped private-AS routes.
                    let retain_peer_as = !self.peer_nbr.suppress_peer_as_on_export;
                    owned_base = as_path
                        .iter()
                        .copied()
                        .filter(|&asn| {
                            !is_private_as(asn) || (retain_peer_as && asn == self.local_as_seen)
                        })
                        .collect();
                    &owned_base
                } else {
                    as_path
                };
                let overridden_base: Vec<u32>;
                let base: &[u32] = if self.peer_nbr.as_override {
                    overridden_base = base
                        .iter()
                        .map(|&asn| {
                            if asn == self.local_as_seen {
                                self.peer_as_seen
                            } else {
                                asn
                            }
                        })
                        .collect();
                    &overridden_base
                } else {
                    base
                };
                // Issue #10482: evaluate eBGP peer-AS export suppression against post-remove-private AS_PATH.
                if self.peer_nbr.suppress_peer_as_on_export
                    && !self.peer_nbr.advertise_peer_as
                    && hier_config_simd::contains_u32_simd(base, self.local_as_seen)
                {
                    return None;
                }
                let (prep1, prep2) =
                    egress_prepended_asns(self.peer_bgp, self.peer_nbr, self.peer_as_seen);
                // Issues #6147 & #10422: prepend receiver's `local-as` on eBGP ingress unless `no-prepend`.
                let ingress_las = (!self.nbr.local_as_no_prepend)
                    .then_some(self.nbr.local_as)
                    .flatten();
                let final_len = base.len()
                    + 1
                    + usize::from(prep2.is_some())
                    + usize::from(ingress_las.is_some());
                if self
                    .bgp
                    .maxas_limit
                    .is_some_and(|limit| final_len > limit as usize)
                {
                    return None;
                }
                let max_allowed = usize::from(self.nbr.allowas_in.unwrap_or(0));
                let is_local = |a: u32| is_local_as_for_loop_check(self.bgp, self.local_as_seen, a);
                let loop_ok = if max_allowed == 0 {
                    !is_local(prep1)
                        && !prep2.is_some_and(is_local)
                        && !base.iter().any(|&a| is_local(a))
                } else {
                    let count = usize::from(is_local(prep1))
                        + usize::from(prep2.is_some_and(is_local))
                        + base.iter().filter(|&&a| is_local(a)).count();
                    count <= max_allowed
                };
                if !loop_ok {
                    return None;
                }
                let mut new_as_path = Vec::with_capacity(final_len);
                if let Some(in_las) = ingress_las {
                    new_as_path.push(in_las);
                }
                new_as_path.push(prep1);
                if let Some(p2) = prep2 {
                    new_as_path.push(p2);
                }
                new_as_path.extend_from_slice(base);
                Some((new_as_path, Vec::new()))
            }
            BgpSessionKind::IntraConfedEbgp => {
                if self
                    .bgp
                    .maxas_limit
                    .is_some_and(|limit| as_path.len() > limit as usize)
                {
                    return None;
                }
                let prep = self.peer_bgp.local_as;
                let max_allowed = usize::from(self.nbr.allowas_in.unwrap_or(0));
                let loop_ok = if max_allowed == 0 {
                    prep != self.bgp.local_as
                        && !hier_config_simd::contains_u32_simd(confed_as_path, self.bgp.local_as)
                } else {
                    let count = usize::from(prep == self.bgp.local_as)
                        + confed_as_path
                            .iter()
                            .filter(|&&a| a == self.bgp.local_as)
                            .count();
                    count <= max_allowed
                };
                if !loop_ok {
                    return None;
                }
                let mut new_confed = Vec::with_capacity(confed_as_path.len() + 1);
                new_confed.push(prep);
                new_confed.extend_from_slice(confed_as_path);
                Some((as_path.to_vec(), new_confed))
            }
        }
    }

    pub(super) fn apply_as_path_and_loop_check(
        &self,
        ctx: &mut RoutePolicyContext,
        confed_as_path: &mut Vec<u32>,
    ) -> bool {
        // Junos `color` / `color2` (`snapshots/junos_policy_color`, vJunos 26.2R1.7) are node-local
        // RIB attributes and are not carried across a BGP wire session.
        ctx.color = None;
        ctx.color2 = None;
        let Some((new_as, new_confed)) =
            self.check_and_transform_as_path(&ctx.as_path, confed_as_path)
        else {
            return false;
        };
        ctx.as_path = new_as;
        *confed_as_path = new_confed;
        if self.session_kind == BgpSessionKind::ExternalEbgp {
            ctx.local_preference = effective_default_local_pref(self.bgp);
        }
        true
    }

    pub(super) fn apply_as_path_and_loop_check_slices(
        &self,
        as_path: &[u32],
        confed_as_path: &[u32],
        communities_arc: impl FnOnce() -> (Arc<[u64]>, Arc<[ExtCommunityId]>, Arc<[Box<str>]>),
        aggregator: Option<hier_config_ir::BgpAggregator>,
        attr_cache: &mut BgpAttrCache,
    ) -> Option<SharedBgpAttrsHandle> {
        let (new_as, new_confed) = self.check_and_transform_as_path(as_path, confed_as_path)?;
        let (comms, ext, extra) = communities_arc();
        Some(attr_cache.intern_packed(
            new_as, new_confed, comms, ext, extra, aggregator, None, None,
        ))
    }

    pub(super) fn apply_as_path_and_loop_check_fast(
        &self,
        attr_id: PathAttrId,
        route_attrs: &BgpPathAttrs,
        attr_cache: &mut BgpAttrCache,
        fast_attr_memo: &mut FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>>,
    ) -> Option<SharedBgpAttrsHandle> {
        if let Some(cached) = fast_attr_memo.get(&attr_id) {
            return cached.clone();
        }
        let empty_comm = Arc::clone(&attr_cache.empty_communities);
        let empty_ext = Arc::clone(&attr_cache.empty_ext_communities);
        let empty_extra = Arc::clone(&attr_cache.empty_extra_ext);
        let result = self.apply_as_path_and_loop_check_slices(
            &route_attrs.as_path,
            &route_attrs.confed_as_path,
            || {
                let comms = if route_attrs.communities.is_empty() {
                    empty_comm
                } else {
                    Arc::from(route_attrs.communities.as_ref())
                };
                let ext = if route_attrs.ext_communities.is_empty() {
                    empty_ext
                } else {
                    Arc::from(route_attrs.ext_communities.as_ref())
                };
                (comms, ext, empty_extra)
            },
            route_attrs.aggregator,
            attr_cache,
        );
        fast_attr_memo.insert(attr_id, result.clone());
        result
    }

    pub(super) fn apply_as_path_and_loop_check_from_shared(
        &self,
        exported: &SharedBgpAttrsHandle,
        attr_cache: &mut BgpAttrCache,
        fast_export_attr_memo: &mut FxHashMap<usize, Option<SharedBgpAttrsHandle>>,
    ) -> Option<SharedBgpAttrsHandle> {
        if self.session_kind == BgpSessionKind::Ibgp
            && exported.color.is_none()
            && exported.color2.is_none()
        {
            if self
                .bgp
                .maxas_limit
                .is_some_and(|limit| exported.as_path.len() > limit as usize)
            {
                return None;
            }
            return Some(exported.clone());
        }
        let key = exported.ptr_addr();
        if let Some(cached) = fast_export_attr_memo.get(&key) {
            return cached.clone();
        }
        let result = self.apply_as_path_and_loop_check_slices(
            &exported.as_path,
            &exported.confed_as_path,
            || {
                (
                    Arc::clone(&exported.communities),
                    Arc::clone(&exported.ext_communities),
                    Arc::clone(&exported.extra_ext_communities),
                )
            },
            exported.aggregator,
            attr_cache,
        );
        fast_export_attr_memo.insert(key, result.clone());
        result
    }

    pub(super) fn resolve_advertised_nh(
        &self,
        override_nh: Option<IpAddr>,
        route_next_hop: IpAddr,
        export_nh_self: bool,
        locally_originated: bool,
    ) -> IpAddr {
        if let Some(nh) = override_nh {
            return nh;
        }
        let is_external_ebgp = self.session_kind == BgpSessionKind::ExternalEbgp;
        if is_external_ebgp || self.peer_nbr.next_hop_self || export_nh_self || locally_originated {
            self.nbr.peer_ip
        } else {
            route_next_hop
        }
    }

    pub(super) fn inbound_filters_permit(&self, prefix: IpPrefix, as_path: &[u32]) -> bool {
        if let Some(dl) = &self.nbr.distribute_list_in {
            let permitted = if self
                .device_model
                .ipv4_acls()
                .is_some_and(|m| m.contains_key(dl))
            {
                distribute_list_permits(self.device_model, dl, prefix)
            } else if let Some(cpl) = self
                .compiled_policies
                .and_then(|s| s.catalog_for(self.device_model))
                .and_then(|c| c.prefix_list(dl))
            {
                cpl.matches(prefix)
            } else {
                distribute_list_permits(self.device_model, dl, prefix)
            };
            if !permitted {
                return false;
            }
        }
        if let Some(fl) = &self.nbr.filter_list_in {
            let permitted = if let Some(cap) = self
                .compiled_policies
                .and_then(|s| s.catalog_for(self.device_model))
                .and_then(|c| c.as_path_list(fl))
            {
                cap.matches(as_path)
            } else {
                filter_list_permits(self.device_model, fl, as_path)
            };
            if !permitted {
                return false;
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_conv_route(
        &self,
        prefix: IpPrefix,
        next_hop: IpAddr,
        weight: u32,
        local_preference: u32,
        origin: BgpOrigin,
        med: u32,
        tag: Option<u32>,
        reflected: bool,
        route_origin_router_id: Ipv4Addr,
        attrs: SharedBgpAttrsHandle,
    ) -> ConvBgpRoute {
        ConvBgpRoute {
            prefix,
            next_hop,
            is_ebgp: self.session_kind == BgpSessionKind::ExternalEbgp,
            weight,
            local_preference,
            origin,
            med,
            tag,
            origin_router_id: if reflected {
                route_origin_router_id
            } else {
                self.peer_router_id
            },
            peer_ip: self.nbr.peer_ip,
            locally_originated: false,
            attrs,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finalize_bgp_no_import_route(
        &self,
        prefix: IpPrefix,
        reflected: bool,
        route_origin_router_id: Ipv4Addr,
        final_nh: IpAddr,
        base_local_pref: u32,
        origin: BgpOrigin,
        med: u32,
        tag: Option<u32>,
        check_graceful_shutdown: bool,
        attrs: SharedBgpAttrsHandle,
        nh_cache: &mut BgpNhResolutionCache,
    ) -> Option<ConvBgpRoute> {
        if !self.prefix_and_nh_compatible(prefix, final_nh)
            || nh_cache.is_local_active_ip(self.device_model, &self.bgp.vrf, final_nh)
            || !self.inbound_filters_permit(prefix, &attrs.as_path)
        {
            return None;
        }
        resolve_bgp_next_hop_cost_with_policy(
            self.device_model,
            self.bgp,
            self.local_rib,
            self.route_arena,
            prefix,
            final_nh,
            nh_cache,
        )?;
        let local_preference = if self.session_kind == BgpSessionKind::ExternalEbgp {
            if check_graceful_shutdown
                && packed_has_graceful_shutdown(
                    &attrs.communities,
                    &attrs.ext_communities,
                    &attrs.extra_ext_communities,
                    &self.route_arena.path_attrs,
                )
            {
                0
            } else {
                effective_default_local_pref(self.bgp)
            }
        } else {
            base_local_pref
        };
        Some(self.build_conv_route(
            prefix,
            final_nh,
            self.nbr.weight.unwrap_or(0),
            local_preference,
            origin,
            med,
            tag,
            reflected,
            route_origin_router_id,
            attrs,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn check_bgp_export_eligibility(
        &self,
        prefix: IpPrefix,
        suppression_mask: u8,
        locally_originated: bool,
        is_ebgp_orig: bool,
        route_peer_ip: IpAddr,
        route_origin_router_id: Ipv4Addr,
        ibgp_src_memo: Option<&mut FxHashMap<IpAddr, (bool, bool)>>,
    ) -> Option<bool> {
        if self.peer_bgp.aggregates.iter().any(|agg| {
            agg.summary_only && prefix_is_more_specific(prefix, canonical_prefix(agg.prefix))
        }) {
            return None;
        }
        if suppression_mask_blocks_session(suppression_mask, self.session_kind) {
            return None;
        }
        let mut reflected = false;
        if self.session_kind == BgpSessionKind::Ibgp && !locally_originated && !is_ebgp_orig {
            let lookup_src = || match self.peer_bgp.neighbors.get(&route_peer_ip) {
                Some(src) => {
                    let eff = self.peer_bgp.effective_neighbor(src);
                    (
                        eff.remote_as == Some(self.peer_bgp.local_as),
                        eff.route_reflector_client,
                    )
                }
                None => (true, false),
            };
            let (learned_from_same_sub_as, received_from_rr_client) = match ibgp_src_memo {
                Some(memo) => *memo.entry(route_peer_ip).or_insert_with(lookup_src),
                None => lookup_src(),
            };
            if learned_from_same_sub_as {
                if route_peer_ip == self.local_ip || route_origin_router_id == self.local_router_id
                {
                    return None;
                }
                if !received_from_rr_client && !self.peer_nbr.route_reflector_client {
                    return None;
                }
                reflected = true;
            }
        }
        if self.peer_nbr.as_override && route_origin_router_id == self.local_router_id {
            return None;
        }
        if let Some(dl) = &self.peer_nbr.distribute_list_out
            && !distribute_list_permits(self.peer_model, dl, prefix)
        {
            return None;
        }
        Some(reflected)
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools
    )]
    pub(super) fn finalize_bgp_policy_route(
        &self,
        prefix: IpPrefix,
        reflected: bool,
        route_origin_router_id: Ipv4Addr,
        route_next_hop: IpAddr,
        locally_originated_orig: bool,
        export_nh_self: bool,
        has_import_policy: bool,
        orig_origin: BgpOrigin,
        aggregator: Option<hier_config_ir::BgpAggregator>,
        fallback_shared_attrs: Option<&SharedBgpAttrsHandle>,
        mut ctx: RoutePolicyContext,
        mut confed_as_path: Vec<u32>,
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
    ) -> Option<ConvBgpRoute> {
        if !self.apply_as_path_and_loop_check(&mut ctx, &mut confed_as_path) {
            return None;
        }

        let advertised_nh = self.resolve_advertised_nh(
            ctx.next_hop,
            route_next_hop,
            export_nh_self,
            locally_originated_orig,
        );
        if nh_cache.is_local_active_ip(self.device_model, &self.bgp.vrf, advertised_nh) {
            return None;
        }
        ctx.next_hop = Some(advertised_nh);
        ctx.next_hop_self = false;
        ctx.weight = None;

        if !self.inbound_filters_permit(prefix, &ctx.as_path) {
            return None;
        }

        if has_import_policy {
            ctx.satisfied_conditions = Arc::clone(self.local_conditions);
            ctx.source_vrf = Some(self.bgp.vrf.clone());
            ctx.protocol = Some("bgp");
            let nh_iface =
                nh_cache.resolve_egress_iface(self.local_rib, self.route_arena, advertised_nh);
            if !apply_neighbor_policy(
                self.device_model,
                self.nbr.import_policy.as_deref(),
                &self.nbr.import_policy_chain,
                &mut ctx,
                nh_iface,
            ) {
                return None;
            }
        }
        if self.session_kind == BgpSessionKind::ExternalEbgp {
            let has_gshut = match fallback_shared_attrs {
                Some(shared) if !has_import_policy => packed_has_graceful_shutdown(
                    &shared.communities,
                    &shared.ext_communities,
                    &shared.extra_ext_communities,
                    &self.route_arena.path_attrs,
                ),
                _ => has_graceful_shutdown_community(&ctx.communities),
            };
            if has_gshut {
                ctx.local_preference = 0;
            }
        }

        let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
        if !self.prefix_and_nh_compatible(prefix, final_nh) {
            return None;
        }
        if final_nh != advertised_nh
            && nh_cache.is_local_active_ip(self.device_model, &self.bgp.vrf, final_nh)
        {
            return None;
        }
        resolve_bgp_next_hop_cost_with_policy(
            self.device_model,
            self.bgp,
            self.local_rib,
            self.route_arena,
            prefix,
            final_nh,
            nh_cache,
        )?;

        let attrs = match fallback_shared_attrs {
            Some(shared) if !has_import_policy => attr_cache.intern_packed(
                ctx.as_path,
                confed_as_path,
                Arc::clone(&shared.communities),
                Arc::clone(&shared.ext_communities),
                Arc::clone(&shared.extra_ext_communities),
                aggregator,
                shared.color,
                shared.color2,
            ),
            _ => attr_cache.intern_owned_full(
                ctx.as_path,
                confed_as_path,
                ctx.communities,
                aggregator,
                ctx.color,
                ctx.color2,
            ),
        };

        Some(self.build_conv_route(
            prefix,
            final_nh,
            ctx.weight.or(self.nbr.weight).unwrap_or(0),
            ctx.local_preference,
            ctx.origin.unwrap_or(orig_origin),
            ctx.metric,
            ctx.tag,
            reflected,
            route_origin_router_id,
            attrs,
        ))
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::fn_params_excessive_bools,
        clippy::cognitive_complexity
    )]
    pub(super) fn finalize_bgp_policy_route_packed<'a>(
        &'a self,
        prefix: IpPrefix,
        reflected: bool,
        route_origin_router_id: Ipv4Addr,
        route_next_hop: IpAddr,
        locally_originated_orig: bool,
        export_nh_self: bool,
        has_import_policy: bool,
        orig_origin: BgpOrigin,
        aggregator: Option<hier_config_ir::BgpAggregator>,
        mut ctx: PackedPolicyCtx<'a>,
        orig_confed_as_path: &[u32],
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
    ) -> Option<ConvBgpRoute> {
        // Junos `color` / `color2` are node-local RIB attributes.
        ctx.color = None;
        ctx.color2 = None;
        let (new_as, new_confed) =
            self.check_and_transform_as_path(&ctx.as_path, orig_confed_as_path)?;
        ctx.as_path = Cow::Owned(new_as);
        if self.session_kind == BgpSessionKind::ExternalEbgp {
            ctx.local_preference = effective_default_local_pref(self.bgp);
        }

        let advertised_nh = self.resolve_advertised_nh(
            ctx.next_hop,
            route_next_hop,
            export_nh_self,
            locally_originated_orig,
        );
        if nh_cache.is_local_active_ip(self.device_model, &self.bgp.vrf, advertised_nh) {
            return None;
        }
        ctx.next_hop = Some(advertised_nh);
        ctx.next_hop_self = false;
        ctx.weight = None;

        if !self.inbound_filters_permit(prefix, &ctx.as_path) {
            return None;
        }

        let mut fallback_ir_comms: Option<BTreeSet<String>> = None;
        if has_import_policy {
            ctx.satisfied_conditions = self.local_conditions;
            ctx.source_vrf = &self.bgp.vrf;
            ctx.protocol = "bgp";
            let nh_iface =
                nh_cache.resolve_egress_iface(self.local_rib, self.route_arena, advertised_nh);
            let fast_res = self
                .compiled_policies
                .map_or(FastPolicyResult::Fallback, |store| {
                    store.eval_neighbor_policy(
                        self.device_model,
                        self.nbr.import_policy.as_deref(),
                        &self.nbr.import_policy_chain,
                        &mut ctx,
                        nh_iface,
                        self.route_arena,
                    )
                });
            match fast_res {
                FastPolicyResult::Deny => return None,
                FastPolicyResult::Permit => {}
                FastPolicyResult::Fallback => {
                    let mut ir_comms = BTreeSet::new();
                    for &p in ctx.communities.iter() {
                        ir_comms.insert(unpack_community(p));
                    }
                    for &eid in ctx.ext_communities.iter() {
                        if let Some(s) = self.route_arena.path_attrs.get_ext_community(eid) {
                            ir_comms.insert(s.to_string());
                        }
                    }
                    let mut ir_ctx = RoutePolicyContext {
                        prefix,
                        local_preference: ctx.local_preference,
                        metric: ctx.metric,
                        as_path: ctx.as_path.into_owned(),
                        communities: ir_comms,
                        next_hop: ctx.next_hop,
                        origin: ctx.origin,
                        tag: ctx.tag,
                        color: ctx.color,
                        color2: ctx.color2,
                        satisfied_conditions: Arc::clone(self.local_conditions),
                        source_vrf: Some(self.bgp.vrf.clone()),
                        next_hop_self: false,
                        protocol: Some("bgp"),
                        weight: None,
                        source_protocol: ctx.source_protocol,
                        is_external_route: ctx.is_external_route,
                    };
                    if !apply_neighbor_policy(
                        self.device_model,
                        self.nbr.import_policy.as_deref(),
                        &self.nbr.import_policy_chain,
                        &mut ir_ctx,
                        nh_iface,
                    ) {
                        return None;
                    }
                    ctx.local_preference = ir_ctx.local_preference;
                    ctx.metric = ir_ctx.metric;
                    ctx.as_path = Cow::Owned(ir_ctx.as_path);
                    ctx.next_hop = ir_ctx.next_hop;
                    ctx.origin = ir_ctx.origin;
                    ctx.tag = ir_ctx.tag;
                    ctx.color = ir_ctx.color;
                    ctx.color2 = ir_ctx.color2;
                    ctx.weight = ir_ctx.weight;
                    fallback_ir_comms = Some(ir_ctx.communities);
                }
            }
        }

        if self.session_kind == BgpSessionKind::ExternalEbgp {
            let has_gshut = match &fallback_ir_comms {
                Some(ir_comms) => has_graceful_shutdown_community(ir_comms),
                None => packed_has_graceful_shutdown(
                    &ctx.communities,
                    &ctx.ext_communities,
                    &[],
                    &self.route_arena.path_attrs,
                ),
            };
            if has_gshut {
                ctx.local_preference = 0;
            }
        }

        let final_nh = ctx.next_hop.unwrap_or(advertised_nh);
        if !self.prefix_and_nh_compatible(prefix, final_nh) {
            return None;
        }
        if final_nh != advertised_nh
            && nh_cache.is_local_active_ip(self.device_model, &self.bgp.vrf, final_nh)
        {
            return None;
        }
        resolve_bgp_next_hop_cost_with_policy(
            self.device_model,
            self.bgp,
            self.local_rib,
            self.route_arena,
            prefix,
            final_nh,
            nh_cache,
        )?;

        let attrs = if let Some(ir_comms) = fallback_ir_comms {
            attr_cache.intern_owned_full(
                ctx.as_path.into_owned(),
                new_confed,
                ir_comms,
                aggregator,
                ctx.color,
                ctx.color2,
            )
        } else {
            let comm_arc: Arc<[u64]> = if ctx.communities.is_empty() {
                Arc::clone(&attr_cache.empty_communities)
            } else {
                Arc::from(ctx.communities.into_owned().into_boxed_slice())
            };
            let ext_arc: Arc<[ExtCommunityId]> = if ctx.ext_communities.is_empty() {
                Arc::clone(&attr_cache.empty_ext_communities)
            } else {
                Arc::from(ctx.ext_communities.into_owned().into_boxed_slice())
            };
            let extra_arc = Arc::clone(&attr_cache.empty_extra_ext);
            attr_cache.intern_packed(
                ctx.as_path.into_owned(),
                new_confed,
                comm_arc,
                ext_arc,
                extra_arc,
                aggregator,
                ctx.color,
                ctx.color2,
            )
        };

        Some(self.build_conv_route(
            prefix,
            final_nh,
            ctx.weight.or(self.nbr.weight).unwrap_or(0),
            ctx.local_preference,
            ctx.origin.unwrap_or(orig_origin),
            ctx.metric,
            ctx.tag,
            reflected,
            route_origin_router_id,
            attrs,
        ))
    }
}

pub(super) fn bgp_entry_matches_policy(
    policy: &RoutePolicy,
    peer_model: &NeutralConfig,
    peer_vrf: &str,
    peer_conditions: &Arc<BTreeSet<String>>,
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
) -> bool {
    let mut probe = path_attrs_to_policy_ctx(
        prefix,
        route_attrs,
        reconstruct_attrs_communities(route_attrs, route_arena),
        None,
        peer_vrf,
        peer_conditions,
        "bgp",
    );
    eval_model_policy(peer_model, policy, &mut probe)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn conditional_advertisement_permits(
    peer_table: &PackedBgpTable,
    peer_model: &NeutralConfig,
    peer_vrf: &str,
    peer_conditions: &Arc<BTreeSet<String>>,
    peer_nbr: &BgpNeighbor,
    prefix: IpPrefix,
    route_attrs: &BgpPathAttrs,
    route_arena: &RouteArena,
) -> bool {
    for cond in &peer_nbr.conditional_advertisements {
        let Some(adv_pol) = peer_model.policy.route_policies.get(&cond.advertise_map) else {
            continue;
        };
        if !bgp_entry_matches_policy(
            adv_pol,
            peer_model,
            peer_vrf,
            peer_conditions,
            prefix,
            route_attrs,
            route_arena,
        ) {
            continue;
        }
        let cond_exists = peer_model
            .policy
            .route_policies
            .get(&cond.condition_map)
            .is_some_and(|cond_pol| {
                peer_table.iter().any(|&e| {
                    let Some(epfx) = route_arena.prefixes.get(e.prefix) else {
                        return false;
                    };
                    let Some(eattrs) = route_arena.path_attrs.get(e.attr) else {
                        return false;
                    };
                    bgp_entry_matches_policy(
                        cond_pol,
                        peer_model,
                        peer_vrf,
                        peer_conditions,
                        epfx,
                        eattrs,
                        route_arena,
                    )
                })
            });
        if cond_exists != cond.advertise_when_exists {
            return false;
        }
    }
    true
}

impl BgpSessionEval<'_> {
    #[allow(clippy::too_many_lines)]
    pub(super) fn evaluate_bgp_advertisement(
        &self,
        peer_table: &PackedBgpTable,
        entry: PackedBgpEntry,
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
        fast_attr_memo: &mut FxHashMap<PathAttrId, Option<SharedBgpAttrsHandle>>,
        ibgp_src_memo: &mut FxHashMap<IpAddr, (bool, bool)>,
    ) -> Option<ConvBgpRoute> {
        let prefix = self.route_arena.prefixes.get(entry.prefix)?;
        let route_attrs = self.route_arena.path_attrs.get(entry.attr)?;
        let (route_peer_ip, route_origin_router_id) = peer_table.peer_for(entry)?;
        let route_next_hop = peer_table.next_hop_for(entry)?;

        let reflected = self.check_bgp_export_eligibility(
            prefix,
            route_attrs_suppression_mask(route_attrs, self.route_arena),
            route_attrs.locally_originated,
            route_attrs.is_ebgp,
            route_peer_ip,
            route_origin_router_id,
            Some(ibgp_src_memo),
        )?;

        if let Some(fl) = &self.peer_nbr.filter_list_out {
            let permitted = if let Some(cap) = self
                .compiled_policies
                .and_then(|s| s.catalog_for(self.peer_model))
                .and_then(|c| c.as_path_list(fl))
            {
                cap.matches(&route_attrs.as_path)
            } else {
                filter_list_permits(self.peer_model, fl, &route_attrs.as_path)
            };
            if !permitted {
                return None;
            }
        }
        if !self.peer_nbr.conditional_advertisements.is_empty()
            && !conditional_advertisement_permits(
                peer_table,
                self.peer_model,
                &self.peer_bgp.vrf,
                self.peer_conditions,
                self.peer_nbr,
                prefix,
                route_attrs,
                self.route_arena,
            )
        {
            return None;
        }

        let has_export_policy =
            self.peer_nbr.export_policy.is_some() || !self.peer_nbr.export_policy_chain.is_empty();
        let has_import_policy =
            self.nbr.import_policy.is_some() || !self.nbr.import_policy_chain.is_empty();

        if !has_export_policy && !has_import_policy {
            let attrs = self.apply_as_path_and_loop_check_fast(
                entry.attr,
                route_attrs,
                attr_cache,
                fast_attr_memo,
            )?;
            let final_nh = self.resolve_advertised_nh(
                None,
                route_next_hop,
                false,
                route_attrs.locally_originated,
            );
            return self.finalize_bgp_no_import_route(
                prefix,
                reflected,
                route_origin_router_id,
                final_nh,
                route_attrs.local_pref,
                route_attrs.origin,
                route_attrs.med,
                route_attrs.tag,
                false,
                attrs,
                nh_cache,
            );
        }

        let protocol = bgp_route_export_protocol(prefix, route_attrs, Some(self.peer_bgp));
        let mut fast_ctx = PackedPolicyCtx::from_path_attrs(
            prefix,
            route_attrs,
            None,
            &self.peer_bgp.vrf,
            self.peer_conditions,
            protocol,
        );
        let export_fast_res = if has_export_policy {
            self.compiled_policies
                .map_or(FastPolicyResult::Fallback, |store| {
                    store.eval_neighbor_policy(
                        self.peer_model,
                        self.peer_nbr.export_policy.as_deref(),
                        &self.peer_nbr.export_policy_chain,
                        &mut fast_ctx,
                        None,
                        self.route_arena,
                    )
                })
        } else {
            FastPolicyResult::Permit
        };
        match export_fast_res {
            FastPolicyResult::Deny => return None,
            FastPolicyResult::Permit => {
                let export_nh_self = fast_ctx.next_hop_self;
                return self.finalize_bgp_policy_route_packed(
                    prefix,
                    reflected,
                    route_origin_router_id,
                    route_next_hop,
                    route_attrs.locally_originated,
                    export_nh_self,
                    has_import_policy,
                    route_attrs.origin,
                    route_attrs.aggregator,
                    fast_ctx,
                    &route_attrs.confed_as_path,
                    nh_cache,
                    attr_cache,
                );
            }
            FastPolicyResult::Fallback => {}
        }

        let mut ctx = path_attrs_to_policy_ctx(
            prefix,
            route_attrs,
            reconstruct_attrs_communities(route_attrs, self.route_arena),
            None,
            &self.peer_bgp.vrf,
            self.peer_conditions,
            protocol,
        );

        if !apply_neighbor_policy(
            self.peer_model,
            self.peer_nbr.export_policy.as_deref(),
            &self.peer_nbr.export_policy_chain,
            &mut ctx,
            None,
        ) {
            return None;
        }
        let export_nh_self = ctx.next_hop_self;

        self.finalize_bgp_policy_route(
            prefix,
            reflected,
            route_origin_router_id,
            route_next_hop,
            route_attrs.locally_originated,
            export_nh_self,
            has_import_policy,
            route_attrs.origin,
            route_attrs.aggregator,
            None,
            ctx,
            route_attrs.confed_as_path.to_vec(),
            nh_cache,
            attr_cache,
        )
    }

    #[allow(clippy::too_many_lines)]
    pub(super) fn evaluate_cached_bgp_advertisement(
        &self,
        cached: &CachedExportEntry,
        has_import_policy: bool,
        nh_cache: &mut BgpNhResolutionCache,
        attr_cache: &mut BgpAttrCache,
        fast_export_attr_memo: &mut FxHashMap<usize, Option<SharedBgpAttrsHandle>>,
    ) -> Option<ConvBgpRoute> {
        let prefix = cached.prefix;
        let is_ebgp = self.session_kind != BgpSessionKind::Ibgp;
        let is_intra_confed = self.session_kind == BgpSessionKind::IntraConfedEbgp;

        let reflected = self.check_bgp_export_eligibility(
            prefix,
            cached.orig_community_suppression,
            cached.locally_originated_orig,
            cached.is_ebgp_orig,
            cached.route_peer_ip,
            cached.route_origin_router_id,
            None,
        )?;

        if has_import_policy {
            let no_private_strip = !self.peer_nbr.remove_private_as
                && !self.peer_nbr.remove_private_as_all
                && !self.peer_nbr.remove_private_as_replace_as
                && !self.peer_nbr.as_override;
            if is_ebgp
                && !is_intra_confed
                && no_private_strip
                && self.nbr.allowas_in.unwrap_or(0) == 0
            {
                let local_as = self.bgp.local_as;
                if self.peer_as_seen == local_as
                    || cached.exported_attrs.as_path.contains(&local_as)
                {
                    return None;
                }
            }
            if let Some(dl) = &self.nbr.distribute_list_in
                && !distribute_list_permits(self.device_model, dl, prefix)
            {
                return None;
            }
            if cached.exported_attrs.extra_ext_communities.is_empty() {
                let fast_ctx = PackedPolicyCtx {
                    prefix,
                    local_preference: cached.local_preference,
                    metric: cached.med,
                    as_path: Cow::Borrowed(&cached.exported_attrs.as_path),
                    communities: Cow::Borrowed(&cached.exported_attrs.communities),
                    ext_communities: Cow::Borrowed(&cached.exported_attrs.ext_communities),
                    next_hop: cached.next_hop_override,
                    origin: Some(cached.origin),
                    tag: cached.tag,
                    color: cached.exported_attrs.color,
                    color2: cached.exported_attrs.color2,
                    satisfied_conditions: self.local_conditions,
                    source_vrf: &self.bgp.vrf,
                    next_hop_self: false,
                    protocol: "bgp",
                    weight: None,
                    source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                    is_external_route: cached.is_ebgp_orig,
                };
                return self.finalize_bgp_policy_route_packed(
                    prefix,
                    reflected,
                    cached.route_origin_router_id,
                    cached.route_next_hop,
                    cached.locally_originated_orig,
                    cached.next_hop_self,
                    true,
                    cached.origin,
                    cached.exported_attrs.aggregator,
                    fast_ctx,
                    &cached.exported_attrs.confed_as_path,
                    nh_cache,
                    attr_cache,
                );
            }
            let ctx = RoutePolicyContext {
                prefix,
                local_preference: cached.local_preference,
                metric: cached.med,
                as_path: cached.exported_attrs.as_path.to_vec(),
                communities: cached
                    .exported_attrs
                    .reconstruct_communities(self.route_arena),
                next_hop: cached.next_hop_override,
                origin: Some(cached.origin),
                tag: cached.tag,
                color: cached.exported_attrs.color,
                color2: cached.exported_attrs.color2,
                satisfied_conditions: Arc::clone(self.local_conditions),
                source_vrf: Some(self.bgp.vrf.clone()),
                next_hop_self: false,
                protocol: Some("bgp"),
                weight: None,
                source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                is_external_route: cached.is_ebgp_orig,
            };
            return self.finalize_bgp_policy_route(
                prefix,
                reflected,
                cached.route_origin_router_id,
                cached.route_next_hop,
                cached.locally_originated_orig,
                cached.next_hop_self,
                true,
                cached.origin,
                cached.exported_attrs.aggregator,
                Some(&cached.exported_attrs),
                ctx,
                cached.exported_attrs.confed_as_path.to_vec(),
                nh_cache,
                attr_cache,
            );
        }

        let attrs = self.apply_as_path_and_loop_check_from_shared(
            &cached.exported_attrs,
            attr_cache,
            fast_export_attr_memo,
        )?;
        let final_nh = self.resolve_advertised_nh(
            cached.next_hop_override,
            cached.route_next_hop,
            cached.next_hop_self,
            cached.locally_originated_orig,
        );
        self.finalize_bgp_no_import_route(
            prefix,
            reflected,
            cached.route_origin_router_id,
            final_nh,
            cached.local_preference,
            cached.origin,
            cached.med,
            cached.tag,
            true,
            attrs,
            nh_cache,
        )
    }
}

pub(super) const fn prefix_is_more_specific(candidate: IpPrefix, aggregate: IpPrefix) -> bool {
    match (candidate, aggregate) {
        (IpPrefix::V4(c), IpPrefix::V4(a)) => {
            c.prefix_len() > a.prefix_len() && a.canonical().contains(c.canonical().addr())
        }
        (IpPrefix::V6(c), IpPrefix::V6(a)) => {
            c.prefix_len() > a.prefix_len() && a.canonical().contains(c.canonical().addr())
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn redistribute_rib_route_to_bgp(
    config: &NeutralConfig,
    bgp: &BgpProcess,
    proto: RouteProtocol,
    prefix: IpPrefix,
    metric: u32,
    tag: Option<u32>,
    next_hop_interface: Option<&str>,
    policy_name: Option<&str>,
    local_conditions: &Arc<BTreeSet<String>>,
    local_rid: Ipv4Addr,
    attr_cache: &mut BgpAttrCache,
) -> Option<ConvBgpRoute> {
    let default_lp = effective_default_local_pref(bgp);
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);
    let (st_as, st_c1, st_c2) = if proto == RouteProtocol::Static {
        find_static_route_attrs(config, &bgp.vrf, prefix)
    } else {
        (&[][..], None, None)
    };
    let Some(pol_name) = policy_name else {
        let attrs = attr_cache.intern_owned_full(
            st_as.to_vec(),
            Vec::new(),
            BTreeSet::new(),
            None,
            st_c1,
            st_c2,
        );
        return Some(ConvBgpRoute::local_plain(
            prefix,
            local_rid,
            default_weight,
            default_lp,
            BgpOrigin::Incomplete,
            metric,
            tag,
            attrs,
        ));
    };
    let pol = config.policy.route_policies.get(pol_name)?;
    let (source_protocol, is_external_route) = source_protocol_for_rib_entry(proto);
    let mut ctx = RoutePolicyContext {
        prefix,
        local_preference: default_lp,
        metric,
        as_path: st_as.to_vec(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: Some(BgpOrigin::Incomplete),
        tag,
        color: st_c1,
        color2: st_c2,
        satisfied_conditions: Arc::clone(local_conditions),
        source_vrf: Some(bgp.vrf.clone()),
        next_hop_self: false,
        protocol: Some(rib_protocol_policy_name(proto)),
        weight: None,
        source_protocol,
        is_external_route,
    };
    if !evaluate_redistribution_policy_with_interface(
        pol,
        &mut ctx,
        &config.policy.prefix_lists,
        &config.policy.community_lists,
        &config.policy.as_path_lists,
        config.ipv4_acls_or_empty(),
        &config.policy.route_policies,
        next_hop_interface,
    ) {
        return None;
    }
    Some(ConvBgpRoute::local_from_policy_ctx(
        prefix,
        local_rid,
        default_weight,
        BgpOrigin::Incomplete,
        None,
        ctx,
        attr_cache,
    ))
}

pub(super) fn connected_prefix_participates_in_eigrp(
    config: &NeutralConfig,
    vrf: &str,
    prefix: IpPrefix,
    nh_iface: Option<&str>,
) -> bool {
    let IpPrefix::V4(v4_pfx) = prefix else {
        return false;
    };
    let canon = v4_pfx.canonical();
    config.routing.eigrp_processes.iter().any(|eigrp| {
        if eigrp.vrf != vrf {
            return false;
        }
        let check_iface = |iface: &hier_config_ir::NeutralInterface| -> bool {
            if !crate::eigrp_rip::is_active_l3_interface(iface)
                || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf
            {
                return false;
            }
            let Some(addr) = iface
                .ipv4_addresses()
                .iter()
                .find(|p| p.canonical() == canon)
            else {
                return false;
            };
            iface.eigrp().and_then(|e| e.asn) == Some(eigrp.asn) || eigrp.matches_ipv4(addr.addr())
        };
        if let Some(ifname) = nh_iface
            && let Some(iface) = config.interfaces.get(ifname)
        {
            check_iface(iface)
        } else {
            config.interfaces.values().any(check_iface)
        }
    })
}

pub(super) const fn ipv4_classful_prefix_len(addr: Ipv4Addr) -> Option<u8> {
    let first = addr.octets()[0];
    if first < 128 {
        Some(8)
    } else if first < 192 {
        Some(16)
    } else if first < 224 {
        Some(24)
    } else {
        None
    }
}

pub(super) fn rib_has_more_specific_prefix(
    vrf_rib: &PackedVrfRib,
    route_arena: &RouteArena,
    classful: IpPrefix,
) -> bool {
    vrf_rib.iter().any(|entry| {
        route_arena
            .prefixes
            .get(entry.prefix)
            .is_some_and(|pfx| prefix_is_more_specific(pfx, classful))
    })
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
pub(super) fn collect_local_bgp_originations(
    config: &NeutralConfig,
    bgp: &BgpProcess,
    local_rid: Ipv4Addr,
    vrf_rib: &PackedVrfRib,
    local_conditions: &Arc<BTreeSet<String>>,
    route_arena: &RouteArena,
    attr_cache: &mut BgpAttrCache,
    candidates: &mut FxHashMap<IpPrefix, Vec<ConvBgpRoute>>,
) {
    let default_lp = effective_default_local_pref(bgp);
    let default_weight = bgp.default_local_weight.unwrap_or(LOCAL_BGP_WEIGHT);

    let v6_networks = bgp
        .ipv6_unicast
        .as_ref()
        .map_or(&[][..], |v6| v6.networks.as_slice());
    for canonical in bgp
        .networks
        .iter()
        .map(|&net| canonical_prefix(net))
        .chain(v6_networks.iter().map(|&net| IpPrefix::V6(net.canonical())))
    {
        let rib_hits = vrf_rib.lookup_prefix(canonical, route_arena);
        let exact_hit = !rib_hits.is_empty();
        let auto_summary_hit = !exact_hit
            && bgp.auto_summary
            && matches!(canonical, IpPrefix::V4(v4) if ipv4_classful_prefix_len(v4.addr()) == Some(v4.prefix_len()))
            && rib_has_more_specific_prefix(vrf_rib, route_arena, canonical);
        if exact_hit || auto_summary_hit || bgp.network_import_check_disabled {
            if let Some(pol_name) = bgp.network_policies.get(&canonical) {
                let Some(pol) = config.policy.route_policies.get(pol_name) else {
                    continue;
                };
                let (rib_metric, rib_tag) = rib_hits
                    .first()
                    .map_or((0, None), |e| vrf_rib.decode_metric_tag(*e));
                let mut ctx = RoutePolicyContext {
                    prefix: canonical,
                    local_preference: default_lp,
                    metric: rib_metric,
                    as_path: Vec::new(),
                    communities: BTreeSet::new(),
                    next_hop: None,
                    origin: Some(BgpOrigin::Igp),
                    tag: rib_tag,
                    color: None,
                    color2: None,
                    satisfied_conditions: Arc::clone(local_conditions),
                    source_vrf: Some(bgp.vrf.clone()),
                    next_hop_self: false,
                    protocol: Some("bgp"),
                    weight: None,
                    source_protocol: Some(hier_config_ir::RouteSourceProtocol::Bgp),
                    is_external_route: false,
                };
                if !eval_model_policy(config, pol, &mut ctx) {
                    continue;
                }
                candidates
                    .entry(canonical)
                    .or_default()
                    .push(ConvBgpRoute::local_from_policy_ctx(
                        canonical,
                        local_rid,
                        default_weight,
                        BgpOrigin::Igp,
                        None,
                        ctx,
                        attr_cache,
                    ));
            } else {
                candidates
                    .entry(canonical)
                    .or_default()
                    .push(ConvBgpRoute::local_plain(
                        canonical,
                        local_rid,
                        default_weight,
                        default_lp,
                        BgpOrigin::Igp,
                        0,
                        None,
                        attr_cache.empty_attrs.clone(),
                    ));
            }
        }
    }

    let (v6_redist_conn, v6_redist_static, v6_redist_isis, v6_redist_isis_pol) = bgp
        .ipv6_unicast
        .as_ref()
        .map_or((false, false, false, None), |v6| {
            (
                v6.redistribute_connected,
                v6.redistribute_static,
                v6.redistribute_isis,
                v6.redistribute_isis_policy.as_deref(),
            )
        });

    if !bgp.redistribute_connected
        && !bgp.redistribute_static
        && !bgp.redistribute_ospf
        && !bgp.redistribute_rip
        && !bgp.redistribute_eigrp
        && !bgp.redistribute_isis
        && !v6_redist_conn
        && !v6_redist_static
        && !v6_redist_isis
    {
        return;
    }

    for entry in vrf_rib.iter() {
        let Some(prefix) = route_arena.prefixes.get(entry.prefix) else {
            continue;
        };
        let is_v6 = matches!(prefix, IpPrefix::V6(_));
        let nh_iface = route_arena
            .next_hop_groups
            .get(entry.nh_group)
            .and_then(|nhs| first_active_nh_iface(nhs, vrf_rib));
        let proto = entry.protocol();
        let (enabled, policy_name) = match proto {
            RouteProtocol::Connected => {
                if bgp.redistribute_connected || (is_v6 && v6_redist_conn) {
                    (true, bgp.redistribute_connected_policy.as_deref())
                } else if bgp.redistribute_eigrp
                    && connected_prefix_participates_in_eigrp(config, &bgp.vrf, prefix, nh_iface)
                {
                    // LV#19: `redistribute eigrp` in BGP also redistributes connected subnets
                    // of active interfaces participating in any EIGRP process in the same VRF.
                    (true, bgp.redistribute_eigrp_policy.as_deref())
                } else {
                    (false, None)
                }
            }
            RouteProtocol::Static => (
                bgp.redistribute_static || (is_v6 && v6_redist_static),
                bgp.redistribute_static_policy.as_deref(),
            ),
            RouteProtocol::Ospf
            | RouteProtocol::OspfInterArea
            | RouteProtocol::OspfE1
            | RouteProtocol::OspfE2 => (
                bgp.redistribute_ospf,
                bgp.redistribute_ospf_policy.as_deref(),
            ),
            RouteProtocol::Rip => (bgp.redistribute_rip, bgp.redistribute_rip_policy.as_deref()),
            RouteProtocol::EigrpInternal | RouteProtocol::EigrpExternal => (
                bgp.redistribute_eigrp,
                bgp.redistribute_eigrp_policy.as_deref(),
            ),
            RouteProtocol::IsisL1 | RouteProtocol::IsisL2 => (
                bgp.redistribute_isis || (is_v6 && v6_redist_isis),
                if is_v6 {
                    v6_redist_isis_pol.or(bgp.redistribute_isis_policy.as_deref())
                } else {
                    bgp.redistribute_isis_policy.as_deref()
                },
            ),
            RouteProtocol::Ebgp | RouteProtocol::Ibgp | RouteProtocol::EvpnType5 => (false, None),
        };
        if !enabled {
            continue;
        }
        let (metric, tag) = vrf_rib.decode_metric_tag(*entry);
        if let Some(conv) = redistribute_rib_route_to_bgp(
            config,
            bgp,
            proto,
            prefix,
            metric,
            tag,
            nh_iface,
            policy_name,
            local_conditions,
            local_rid,
            attr_cache,
        ) {
            candidates.entry(prefix).or_default().push(conv);
        }
    }
}

/// Deterministic BGP best-path comparator (`Ordering::Less` means `a` is preferred over `b`).
///
/// Order:
/// 1. Highest `weight` (Cisco/EOS highest-priority tie-breaker; `32768` default local except EOS `0`)
/// 2. Highest `local_preference`
/// 3. Locally originated preferred over learned
/// 4. Shortest `as_path.len()`
/// 5. Lowest `origin` (`Igp < Egp < Incomplete`)
/// 6. Lowest `med`
/// 7. eBGP preferred over iBGP
/// 8. Lowest IGP cost to `next_hop`
/// 9. Lowest `origin_router_id`
/// 10. Lowest `peer_ip`
pub(super) fn compare_bgp_best_path_cached(
    a: &ConvBgpRoute,
    b: &ConvBgpRoute,
    missing_med_as_worst: bool,
    igp_cost_cache: &FxHashMap<IpAddr, Option<u32>>,
) -> std::cmp::Ordering {
    compare_bgp_best_path_with_med_mode(a, b, missing_med_as_worst, true, igp_cost_cache)
}

pub(super) fn compare_bgp_best_path_with_med_mode(
    a: &ConvBgpRoute,
    b: &ConvBgpRoute,
    missing_med_as_worst: bool,
    compare_med: bool,
    igp_cost_cache: &FxHashMap<IpAddr, Option<u32>>,
) -> std::cmp::Ordering {
    b.weight
        .cmp(&a.weight)
        .then_with(|| b.local_preference.cmp(&a.local_preference))
        .then_with(|| b.locally_originated.cmp(&a.locally_originated))
        .then_with(|| a.as_path().len().cmp(&b.as_path().len()))
        .then_with(|| a.origin.cmp(&b.origin))
        .then_with(|| {
            if compare_med {
                effective_bgp_med(a.med, missing_med_as_worst)
                    .cmp(&effective_bgp_med(b.med, missing_med_as_worst))
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .then_with(|| b.is_ebgp.cmp(&a.is_ebgp))
        .then_with(|| {
            let ca = igp_cost_cache
                .get(&a.next_hop)
                .copied()
                .flatten()
                .unwrap_or(u32::MAX);
            let cb = igp_cost_cache
                .get(&b.next_hop)
                .copied()
                .flatten()
                .unwrap_or(u32::MAX);
            ca.cmp(&cb)
        })
        .then_with(|| a.origin_router_id.cmp(&b.origin_router_id))
        .then_with(|| a.peer_ip.cmp(&b.peer_ip))
        .then_with(|| a.next_hop.cmp(&b.next_hop))
        .then_with(|| a.as_path().cmp(b.as_path()))
}

/// Decodes a single [`CompactNextHop`] back into a [`RibNextHop`] using `packed`'s binding tables.
pub fn decode_packed_rib_next_hop(packed: &PackedVrfRib, nh: CompactNextHop) -> Option<RibNextHop> {
    match nh {
        CompactNextHop::Connected { iface } => Some(RibNextHop::Connected {
            interface: packed
                .ifaces()
                .get(usize::from(iface.0))
                .cloned()
                .unwrap_or_default(),
        }),
        CompactNextHop::Forward { iface, neighbor } => {
            let interface = packed
                .ifaces()
                .get(usize::from(iface.0))
                .cloned()
                .unwrap_or_default();
            if neighbor.is_none() {
                Some(RibNextHop::Interface { interface })
            } else if let Some(&address) = packed.neighbors().get(usize::from(neighbor.0)) {
                Some(RibNextHop::InterfaceAndIp { interface, address })
            } else {
                Some(RibNextHop::Interface { interface })
            }
        }
        CompactNextHop::Ip { neighbor } => packed
            .neighbors()
            .get(usize::from(neighbor.0))
            .map(|&address| RibNextHop::Ip { address }),
        CompactNextHop::Discard => Some(RibNextHop::Discard),
        CompactNextHop::NextVrf { vrf } => Some(RibNextHop::NextVrf {
            vrf: packed
                .next_vrfs()
                .get(usize::from(vrf.0))
                .cloned()
                .unwrap_or_default(),
        }),
    }
}

/// Zero-unpack longest-prefix match over a [`PackedVrfRib`] backed by [`RouteArena`],
/// using [`PrefixArena::v4_len_mask`] / `v6_len_mask` and 8-lane SIMD prefix masking
/// to probe only active prefix lengths.
pub fn longest_prefix_match_packed<'a>(
    packed: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> Option<(IpPrefix, &'a [PackedRibEntry])> {
    if packed.is_empty() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let mut mask = route_arena.prefixes.v4_len_mask();
            if mask == 0 {
                return None;
            }
            let ip_bits = v4.to_bits();
            while mask != 0 {
                #[allow(clippy::cast_possible_truncation)]
                let len = mask.ilog2() as u8;
                mask &= !(1u64 << len);
                let masked = if len == 0 {
                    0
                } else {
                    ip_bits & (!0u32 << (32 - len))
                };
                let Some(prefix_id) = route_arena.prefixes.lookup_v4_bits(masked, len) else {
                    continue;
                };
                let hits = packed.lookup_prefix_id(prefix_id);
                if !hits.is_empty() {
                    let prefix = IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::from_bits(masked), len)
                            .unwrap_or_else(|_| unreachable!()),
                    );
                    return Some((prefix, hits));
                }
            }
            None
        }
        IpAddr::V6(_) => {
            crate::rib::lpm_by_len_masks(ip, 0, route_arena.prefixes.v6_len_mask(), |prefix| {
                let hits = packed.lookup_prefix(prefix, route_arena);
                (!hits.is_empty()).then_some(hits)
            })
        }
    }
}

/// Resolves multi-hop recursive IGP reachability and cumulative metric to `ip`
/// directly over [`PackedVrfRib`] + [`RouteArena`] with cycle detection and
/// [`MAX_RECURSION_DEPTH`] guard (zero heap allocations, zero unpacking).
pub(super) fn resolve_igp_next_hop_cost_packed(
    packed: &PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
) -> Option<u32> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, ip)?;
    if visited[..visited_len].contains(&matched_prefix) {
        return None;
    }
    visited[visited_len] = matched_prefix;
    let mut best_cost: Option<u32> = None;
    for entry in entries {
        let (metric, _tag) = packed.decode_metric_tag(*entry);
        let Some(nhs) = route_arena.next_hop_groups.get(entry.nh_group) else {
            continue;
        };
        for &nh in nhs {
            let cost = match nh {
                CompactNextHop::Connected { .. }
                | CompactNextHop::Forward { .. }
                | CompactNextHop::NextVrf { .. } => Some(metric),
                CompactNextHop::Discard => None,
                CompactNextHop::Ip { neighbor } => packed
                    .neighbors()
                    .get(usize::from(neighbor.0))
                    .and_then(|&address| {
                        resolve_igp_next_hop_cost_packed(
                            packed,
                            route_arena,
                            address,
                            depth + 1,
                            visited,
                            visited_len + 1,
                        )
                        .map(|sub| metric.saturating_add(sub))
                    }),
            };
            if let Some(c) = cost {
                best_cost = Some(best_cost.map_or(c, |prev| prev.min(c)));
            }
        }
    }
    best_cost
}

pub(super) fn cached_igp_cost(
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    ip: IpAddr,
    cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> Option<u32> {
    if let Some(&cached) = cache.get(&ip) {
        return cached;
    }
    let cost = rib.and_then(|packed_rib| {
        let dummy = IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()),
        );
        let mut visited = [dummy; MAX_RECURSION_DEPTH + 2];
        resolve_igp_next_hop_cost_packed(packed_rib, route_arena, ip, 0, &mut visited, 0)
    });
    cache.insert(ip, cost);
    cost
}

pub(super) fn resolution_policy_permits(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    rib: &PackedVrfRib,
    route_arena: &RouteArena,
    resolving_prefix: IpPrefix,
) -> bool {
    let Some(pol_name) = &bgp.resolution_import_policy else {
        return true;
    };
    let Some(pol) = device_model.policy.route_policies.get(pol_name) else {
        return false;
    };
    let entries = rib.lookup_prefix(resolving_prefix, route_arena);
    if entries.is_empty() {
        return false;
    }
    entries.iter().any(|entry| {
        let proto = entry.protocol();
        let (metric, tag) = rib.decode_metric_tag(*entry);
        let (source_protocol, is_external_route) = source_protocol_for_rib_entry(proto);
        let mut ctx = RoutePolicyContext::new(resolving_prefix);
        ctx.local_preference = 100;
        ctx.metric = metric;
        ctx.tag = tag;
        ctx.source_protocol = source_protocol;
        ctx.is_external_route = is_external_route;
        eval_model_policy(device_model, pol, &mut ctx)
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_bgp_next_hop_cost_with_policy(
    device_model: &NeutralConfig,
    bgp: &BgpProcess,
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    route_prefix: IpPrefix,
    ip: IpAddr,
    cache: &mut BgpNhResolutionCache,
) -> Option<u32> {
    let cost = resolve_bgp_next_hop_cost_for_prefix(rib, route_arena, route_prefix, ip, cache)?;
    if bgp.resolution_import_policy.is_some() {
        let packed_rib = rib?;
        let info = cache.lpm.get(&ip).copied().flatten()?;
        if !resolution_policy_permits(
            device_model,
            bgp,
            packed_rib,
            route_arena,
            info.matched_prefix,
        ) {
            return None;
        }
    }
    Some(cost)
}

/// Resolves IGP reachability and metric to `ip` for a BGP candidate route
/// advertising `route_prefix`, rejecting self-recursive resolution (where `ip`
/// resolves through `route_prefix` itself) or mutual recursion loops involving
/// `route_prefix`.
pub(super) fn resolve_bgp_next_hop_cost_for_prefix(
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    route_prefix: IpPrefix,
    ip: IpAddr,
    cache: &mut BgpNhResolutionCache,
) -> Option<u32> {
    if matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80) {
        return Some(0);
    }
    let packed_rib = rib?;
    let entry = if let Some(&cached) = cache.lpm.get(&ip) {
        cached
    } else {
        let computed = longest_prefix_match_packed(packed_rib, route_arena, ip).map(
            |(matched_prefix, entries)| {
                let all_direct = entries.iter().all(|entry| {
                    route_arena
                        .next_hop_groups
                        .get(entry.nh_group)
                        .is_some_and(|nhs| {
                            nhs.iter()
                                .all(|nh| !matches!(nh, CompactNextHop::Ip { .. }))
                        })
                });
                let cost = if all_direct {
                    cached_igp_cost(Some(packed_rib), route_arena, ip, &mut cache.igp_cost)
                } else {
                    None
                };
                CachedBgpNhLpm {
                    matched_prefix,
                    all_direct,
                    cost,
                }
            },
        );
        cache.lpm.insert(ip, computed);
        computed
    };
    let info = entry?;
    if info.matched_prefix == route_prefix
        || (prefix_contains(route_prefix, ip)
            && route_prefix.prefix_len() >= info.matched_prefix.prefix_len())
    {
        return None;
    }
    if info.all_direct {
        return info.cost;
    }
    let mut visited = [route_prefix; MAX_RECURSION_DEPTH + 2];
    resolve_igp_next_hop_cost_packed(packed_rib, route_arena, ip, 0, &mut visited, 1)
}

pub(super) fn is_ip_reachable_in_rib(
    rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    ip: IpAddr,
) -> bool {
    let Some(packed_rib) = rib else {
        return false;
    };
    let dummy =
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()));
    let mut visited = [dummy; MAX_RECURSION_DEPTH + 2];
    resolve_igp_next_hop_cost_packed(packed_rib, route_arena, ip, 0, &mut visited, 0).is_some()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bgp_session_reachable(
    vrf: &str,
    local_ip: IpAddr,
    local_nbr: &BgpNeighbor,
    peer_nbr: &BgpNeighbor,
    is_ebgp: bool,
    local_rib: Option<&PackedVrfRib>,
    peer_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
    direct_l3_pairs: &DirectL3Pairs,
    igp_cost_cache: &mut FxHashMap<IpAddr, Option<u32>>,
) -> bool {
    let direct = direct_l3_pairs
        .get(&(local_ip, local_nbr.peer_ip))
        .is_some_and(|vrfs| vrfs.iter().any(|v| v == vrf));
    if direct {
        return true;
    }
    if is_ebgp {
        let local_multihop = local_nbr.ebgp_multihop.unwrap_or(1) > 1;
        let peer_multihop = peer_nbr.ebgp_multihop.unwrap_or(1) > 1;
        if !local_multihop || !peer_multihop {
            return false;
        }
    }
    cached_igp_cost(local_rib, route_arena, local_nbr.peer_ip, igp_cost_cache).is_some()
        && is_ip_reachable_in_rib(peer_rib, route_arena, local_ip)
}

pub(super) fn resolve_egress_iface_packed<'a>(
    packed: &'a PackedVrfRib,
    route_arena: &RouteArena,
    ip: IpAddr,
    depth: usize,
    visited: &mut [IpPrefix; MAX_RECURSION_DEPTH + 2],
    visited_len: usize,
) -> Option<&'a str> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    let (matched_prefix, entries) = longest_prefix_match_packed(packed, route_arena, ip)?;
    if visited[..visited_len].contains(&matched_prefix) {
        return None;
    }
    visited[visited_len] = matched_prefix;
    let first_entry = entries.first()?;
    let nhs = route_arena.next_hop_groups.get(first_entry.nh_group)?;
    for &nh in nhs {
        match nh {
            CompactNextHop::Connected { iface } | CompactNextHop::Forward { iface, .. } => {
                if let Some(name) = packed.ifaces().get(usize::from(iface.0)) {
                    return Some(name.as_str());
                }
            }
            CompactNextHop::Ip { neighbor } => {
                if let Some(&addr) = packed.neighbors().get(usize::from(neighbor.0))
                    && let Some(name) = resolve_egress_iface_packed(
                        packed,
                        route_arena,
                        addr,
                        depth + 1,
                        visited,
                        visited_len + 1,
                    )
                {
                    return Some(name);
                }
            }
            CompactNextHop::Discard | CompactNextHop::NextVrf { .. } => {}
        }
    }
    None
}

pub(super) fn iface_first_ip_for_family(
    iface: &hier_config_ir::NeutralInterface,
    peer_ip: IpAddr,
) -> Option<IpAddr> {
    match peer_ip {
        IpAddr::V4(_) => iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())),
        IpAddr::V6(peer_v6) => {
            let peer_is_ll = (peer_v6.segments()[0] & 0xffc0) == 0xfe80;
            if peer_is_ll {
                iface
                    .ipv6_addresses()
                    .iter()
                    .find(|p| (p.addr().segments()[0] & 0xffc0) == 0xfe80)
                    .or_else(|| iface.ipv6_addresses().first())
                    .map(|p| IpAddr::V6(p.addr()))
            } else {
                iface
                    .ipv6_addresses()
                    .iter()
                    .find(|p| (p.addr().segments()[0] & 0xffc0) != 0xfe80)
                    .or_else(|| iface.ipv6_addresses().first())
                    .map(|p| IpAddr::V6(p.addr()))
            }
        }
    }
}

pub(super) fn resolve_static_local_bgp_ip(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
) -> Option<IpAddr> {
    if let Some(ip) = nbr.local_address {
        return Some(ip);
    }
    if let Some(src_iface) = &nbr.update_source
        && let Some(iface) = config.interfaces.get(src_iface)
        && iface.is_enabled()
    {
        return iface_first_ip_for_family(iface, nbr.peer_ip);
    }
    for iface in config.interfaces.values() {
        if !iface.is_enabled() || iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
            continue;
        }
        match nbr.peer_ip {
            IpAddr::V4(peer_v4) => {
                if let Some(p) = iface
                    .ipv4_addresses()
                    .iter()
                    .find(|p| p.canonical().contains(peer_v4))
                {
                    return Some(IpAddr::V4(p.addr()));
                }
            }
            IpAddr::V6(peer_v6) => {
                if let Some(p) = iface
                    .ipv6_addresses()
                    .iter()
                    .find(|p| p.canonical().contains(peer_v6))
                {
                    return Some(IpAddr::V6(p.addr()));
                }
            }
        }
    }
    None
}

pub(super) fn resolve_local_bgp_ip_packed(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
    local_rib: Option<&PackedVrfRib>,
    route_arena: &RouteArena,
) -> Option<IpAddr> {
    if let Some(ip) = resolve_static_local_bgp_ip(config, vrf, nbr) {
        return Some(ip);
    }
    if let Some(packed) = local_rib {
        let dummy = IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()),
        );
        let mut visited = [dummy; MAX_RECURSION_DEPTH + 2];
        if let Some(name) =
            resolve_egress_iface_packed(packed, route_arena, nbr.peer_ip, 0, &mut visited, 0)
            && let Some(iface) = config.interfaces.get(name)
        {
            return iface_first_ip_for_family(iface, nbr.peer_ip);
        }
    }
    None
}

/// Resolves the local source IP used by `config` to peer with `nbr` in `vrf`.
pub fn resolve_local_bgp_ip(
    config: &NeutralConfig,
    vrf: &str,
    nbr: &BgpNeighbor,
    local_rib: Option<&VrfRib>,
) -> Option<IpAddr> {
    let session_vrf = nbr.session_vrf.as_deref().unwrap_or(vrf);
    if let Some(ip) = resolve_static_local_bgp_ip(config, session_vrf, nbr) {
        return Some(ip);
    }

    // Fallback: egress interface of the best route to peer_ip.
    if let Some(rib) = local_rib
        && let Some((_prefix, routes)) = rib.longest_prefix_match(nbr.peer_ip)
        && let Some(first_route) = routes.first()
    {
        for resolved in rib.resolve_route(first_route) {
            let egress_name = match resolved {
                crate::rib::ResolvedNextHop::Forward { egress_iface, .. } => Some(egress_iface),
                crate::rib::ResolvedNextHop::DeliverToSubnet { iface } => Some(iface),
                _ => None,
            };
            if let Some(name) = egress_name
                && let Some(iface) = config.interfaces.get(&name)
            {
                return iface_first_ip_for_family(iface, nbr.peer_ip);
            }
        }
    }

    None
}

/// Computes the effective BGP router ID (explicit `router_id` or highest IPv4 interface address).
#[must_use]
pub fn effective_bgp_router_id(config: &NeutralConfig, bgp: &BgpProcess) -> Ipv4Addr {
    if let Some(rid) = bgp.router_id {
        return rid;
    }
    config
        .interfaces
        .values()
        .filter(|i| i.is_enabled())
        .flat_map(|i| i.ipv4_addresses().iter().map(|p| p.addr()))
        .max()
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn collect_dynamic_rib_routes(
    device_name: &str,
    config: &NeutralConfig,
    topology: Option<&SynthesizedTopology>,
    ospf_ctx: Option<&OspfContext>,
    ospf_state: Option<&OspfState>,
    isis_tables: &IsisTables,
    bgp_loc_tables: &PackedBgpTableMap,
    bgp_mp_overrides: &PackedBgpTableMap,
    route_arena: &RouteArena,
) -> BTreeMap<String, Vec<RibRoute>> {
    let mut dynamic_by_vrf: BTreeMap<String, Vec<RibRoute>> = BTreeMap::new();

    if let (Some(ctx), Some(state)) = (ospf_ctx, ospf_state) {
        append_ospf_rib_routes(device_name, ctx, state, &mut dynamic_by_vrf);
    }

    append_isis_rib_routes(device_name, isis_tables, &mut dynamic_by_vrf);

    for (vrf, loc_table) in bgp_loc_tables
        .get(device_name)
        .into_iter()
        .flat_map(BTreeMap::iter)
    {
        let (ebgp_ad, ibgp_ad, local_ad) = bgp_admin_distances(config, vrf);
        let vrf_mp_overrides = bgp_table_get(bgp_mp_overrides, device_name, vrf);
        let bucket = dynamic_by_vrf.entry(vrf.clone()).or_default();
        for entry in loc_table.iter() {
            let (src_table, slice) = vrf_mp_overrides
                .and_then(|t| {
                    let s = t.lookup_prefix_id(entry.prefix);
                    (!s.is_empty()).then_some((t, s))
                })
                .unwrap_or_else(|| (loc_table, std::slice::from_ref(entry)));
            for &e in slice {
                let Some(prefix) = route_arena.prefixes.get(e.prefix) else {
                    continue;
                };
                let Some(attrs) = route_arena.path_attrs.get(e.attr) else {
                    continue;
                };
                if attrs.locally_originated {
                    // Install Cisco IOS / Batfish Null0 discard route for active BGP aggregates.
                    let is_aggregate = config.routing.bgp_processes.iter().any(|p| {
                        p.vrf == *vrf
                            && !p.advertise_only_aggregates.contains(&prefix)
                            && p.aggregates
                                .iter()
                                .any(|agg| canonical_prefix(agg.prefix) == prefix)
                    });
                    if is_aggregate {
                        let (agg_ad, install_discard) =
                            bgp_aggregate_rib_policy(config, vrf, local_ad);
                        if install_discard {
                            bucket.push(RibRoute {
                                prefix,
                                protocol: RouteProtocol::Ibgp,
                                admin_distance: agg_ad,
                                metric: 0,
                                next_hop: RibNextHop::Discard,
                                tag: attrs.tag,
                            });
                        }
                    }
                    continue;
                }
                let Some(next_hop) = src_table.next_hop_for(e) else {
                    continue;
                };
                let next_hop_target = if matches!(
                    next_hop,
                    IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80
                ) && let Some(ll_iface) =
                    find_link_local_peer_iface(topology, device_name, vrf, next_hop)
                {
                    RibNextHop::InterfaceAndIp {
                        interface: ll_iface.to_string(),
                        address: next_hop,
                    }
                } else {
                    RibNextHop::Ip { address: next_hop }
                };
                bucket.push(RibRoute {
                    prefix,
                    protocol: if attrs.is_ebgp {
                        RouteProtocol::Ebgp
                    } else {
                        RouteProtocol::Ibgp
                    },
                    admin_distance: if attrs.is_ebgp { ebgp_ad } else { ibgp_ad },
                    metric: attrs.med,
                    next_hop: next_hop_target,
                    tag: attrs.tag,
                });
            }
        }
    }

    dynamic_by_vrf
}
