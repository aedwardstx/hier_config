#[allow(clippy::wildcard_imports)]
use super::*;

pub(super) fn parse_junos_ttl(raw: &str, mut negated: bool) -> Option<TtlMatch> {
    let s = if let Some(rest) = raw.strip_prefix('!') {
        negated = !negated;
        rest
    } else {
        raw
    };
    if let Some((lo_s, hi_s)) = s.split_once('-') {
        let start = lo_s.parse::<u8>().ok()?;
        let end = hi_s.parse::<u8>().ok()?;
        (start <= end).then_some(TtlMatch {
            start,
            end,
            negated,
        })
    } else {
        let val = s.parse::<u8>().ok()?;
        Some(TtlMatch {
            start: val,
            end: val,
            negated,
        })
    }
}

pub(super) fn apply_term_dscp_tokens(dscp_values: &mut Vec<u8>, dscp_toks: &[&str]) -> bool {
    let mut parsed = Vec::new();
    for cleaned in iter_bracketed(dscp_toks) {
        let Some(dscp) = parse_junos_dscp(cleaned) else {
            return false;
        };
        push_unique(&mut parsed, dscp);
    }
    if parsed.is_empty() {
        return false;
    }
    for dscp in parsed {
        push_unique(dscp_values, dscp);
    }
    true
}

pub(super) fn apply_term_interface_tokens(
    interface_match: &mut FilterInterfaceMatch,
    kw: &str,
    toks: &[&str],
) -> bool {
    let mut any = false;
    for cleaned in iter_bracketed(toks) {
        any = true;
        match kw {
            "interface" => {
                interface_match.interfaces.insert(cleaned.to_string());
            }
            "interface-group" => {
                *interface_match = std::mem::take(interface_match).with_group_token(cleaned);
            }
            "interface-group-except" => {
                *interface_match = std::mem::take(interface_match).with_group_except_token(cleaned);
            }
            _ => {}
        }
    }
    any
}

#[allow(clippy::too_many_lines)]
pub(super) fn lower_policy_options_tokens(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    match rest {
        ["prefix-list", name, "apply-path", path_parts @ ..] if !path_parts.is_empty() => {
            ctx.state
                .prefix_list_apply_paths
                .push(((*name).to_string(), path_parts.join(" ")));
            false
        }
        ["prefix-list", name, cidr] => cidr.parse::<IpPrefix>().is_ok_and(|prefix| {
            ctx.def(StructureKind::PrefixList, name);
            ensure_prefix_list(ctx.model, name)
                .entries
                .push(PrefixListEntry {
                    sequence: None,
                    action: AclAction::Permit,
                    prefix,
                    min_prefix_len: None,
                    max_prefix_len: None,
                });
            true
        }),
        ["community", name, "members", comm_parts @ ..] if !comm_parts.is_empty() => {
            ctx.def(StructureKind::CommunityList, name);
            let cl = ctx
                .model
                .policy_mut()
                .community_lists
                .entry_mut_or_insert_with(name, || CommunityList {
                    name: (*name).to_string(),
                    expanded: false,
                    entries: Vec::new(),
                });
            let mut any_regex = false;
            for cleaned in iter_bracketed(comm_parts) {
                let comm = if is_junos_community_regex_expr(cleaned) {
                    cl.expanded = true;
                    any_regex = true;
                    translate_junos_community_regex(cleaned)
                } else {
                    cleaned.to_string()
                };
                cl.entries.push(CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![comm],
                });
            }
            !any_regex && comm_parts.len() == 1
        }
        ["as-path", name, regex] => {
            ctx.def(StructureKind::AsPathAccessList, name);
            ctx.model
                .policy_mut()
                .as_path_lists
                .entry_mut_or_insert_with(name, || AsPathAccessList {
                    name: (*name).to_string(),
                    entries: Vec::new(),
                })
                .entries
                .push(AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: (*regex).to_string(),
                });
            true
        }
        ["condition", cond_name, "if-route-exists", cond_rest @ ..] if !cond_rest.is_empty() => {
            lower_policy_condition_tokens(cond_name, cond_rest, ctx);
            false
        }
        [
            "policy-statement",
            pol_name,
            "term",
            term_name,
            term_rest @ ..,
        ] => {
            lower_policy_statement_term(pol_name, term_name, term_rest, ctx);
            false
        }
        ["policy-statement", pol_name, "from" | "then", ..] => {
            lower_policy_statement_term(pol_name, "__policy_default__", &rest[2..], ctx);
            false
        }
        _ => false,
    }
}

pub(super) fn lower_policy_condition_tokens(
    cond_name: &str,
    cond_rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) {
    let rest = match cond_rest {
        ["address-family", "inet" | "inet6", tail @ ..] => tail,
        other => other,
    };
    let (mut parsed_pfx, mut parsed_vrf, mut idx, mut ok) = (None, None, 0, true);
    while idx < rest.len() {
        match rest[idx] {
            "address" => {
                if let Some(p_s) = rest.get(idx + 1)
                    && let Ok(pfx) = p_s.parse::<IpPrefix>()
                {
                    parsed_pfx = Some(pfx.canonical());
                    idx += 2;
                } else {
                    ok = false;
                    break;
                }
            }
            "table" => {
                if let Some(&tbl_s) = rest.get(idx + 1) {
                    parsed_vrf = Some(resolve_junos_rib_table(DEFAULT_VRF, tbl_s).0);
                    idx += 2;
                } else {
                    ok = false;
                    break;
                }
            }
            tok => {
                if parsed_pfx.is_none()
                    && let Ok(pfx) = tok.parse::<IpPrefix>()
                {
                    parsed_pfx = Some(pfx.canonical());
                    idx += 1;
                } else {
                    ok = false;
                    break;
                }
            }
        }
    }
    if ok && (parsed_pfx.is_some() || parsed_vrf.is_some()) {
        let cb = ctx
            .state
            .conditions
            .entry(cond_name.to_string())
            .or_default();
        if parsed_pfx.is_some() {
            cb.prefix = parsed_pfx;
        }
        if parsed_vrf.is_some() {
            cb.vrf = parsed_vrf;
        }
        cb.node_ids.push(ctx.node_id);
    }
}

pub(super) fn finalize_conditions(
    conditions: BTreeMap<String, JunosConditionBuilder>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (cond_name, cb) in conditions {
        let Some(prefix) = cb.prefix else {
            continue;
        };
        mark_def(
            consumed,
            StructureKind::RouteCondition,
            &cond_name,
            &cb.node_ids,
        );
        model.policy_mut().route_conditions.insert(
            cond_name.clone(),
            RouteExistenceCondition {
                name: cond_name,
                prefix,
                vrf: cb.vrf.unwrap_or_else(|| DEFAULT_VRF.to_string()),
            },
        );
    }
}

pub(super) fn parse_junos_metric_expression(tokens: &[&str]) -> Option<(Option<u32>, Option<i64>)> {
    let mut mult: Option<u32> = None;
    let mut offset: Option<i64> = None;
    let mut idx = 0;
    while idx < tokens.len() {
        match tokens[idx] {
            "metric" => idx += 1,
            "multiplier" => {
                let m = tokens.get(idx + 1)?.parse::<u32>().ok()?;
                mult = Some(m);
                idx += 2;
            }
            "offset" => {
                let raw = tokens.get(idx + 1)?;
                let stripped = raw.strip_prefix('+').unwrap_or(raw);
                let o = stripped.parse::<i64>().ok()?;
                offset = Some(o);
                idx += 2;
            }
            _ => return None,
        }
    }
    (mult.is_some() || offset.is_some()).then_some((mult, offset))
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn lower_policy_statement_term(
    pol_name: &str,
    term_name: &str,
    term_rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) {
    let term = ctx
        .state
        .policies
        .entry(pol_name.to_string())
        .or_default()
        .entry_mut(term_name.to_string());
    let mut matched = true;
    match term_rest {
        ["from", "prefix-list", v] => term.stmt.match_prefix_lists.push((*v).to_string()),
        ["from", "community", v] => term.stmt.match_communities.push((*v).to_string()),
        ["from", "as-path", v] => term.stmt.match_as_path_lists.push((*v).to_string()),
        ["from", "instance", v] => term.stmt.match_instances.push((*v).to_string()),
        ["from", "route-filter", prefix_s, rf_rest @ ..] => {
            if let Some(entry) = parse_junos_route_filter(prefix_s, rf_rest) {
                term.route_filters.push(entry);
            }
            matched = false;
        }
        ["from", "prefix-list-filter", pl, match_type, plf_tail @ ..] => {
            term.prefix_list_filters.push(JunosPrefixListFilterEntry {
                prefix_list_name: (*pl).to_string(),
                match_type: (*match_type).to_string(),
                inline_action: plf_tail.first().and_then(|s| parse_policy_action(s)),
            });
            matched = false;
        }
        ["from", "color", s] => matched = set_parsed_opt(&mut term.stmt.match_color, s),
        ["from", "color2", s] => matched = set_parsed_opt(&mut term.stmt.match_color2, s),
        ["then", "color", s] => {
            matched = parse_then(&mut term.stmt.set_color, &mut term.has_then_mutation, s);
        }
        ["then", "color2", s] => {
            matched = parse_then(&mut term.stmt.set_color2, &mut term.has_then_mutation, s);
        }
        ["from", "condition", cond_toks @ ..] if !cond_toks.is_empty() => {
            let before = term.stmt.match_conditions.len();
            term.stmt
                .match_conditions
                .extend(iter_bracketed(cond_toks).map(str::to_string));
            matched = term.stmt.match_conditions.len() > before;
        }
        ["from", "protocol", proto_toks @ ..] if !proto_toks.is_empty() => {
            let (mut any, mut all_ok) = (false, true);
            for raw in iter_bracketed(proto_toks) {
                let cleaned = raw.to_ascii_lowercase();
                if matches!(
                    cleaned.as_str(),
                    "bgp"
                        | "direct"
                        | "connected"
                        | "static"
                        | "ospf"
                        | "ospf2"
                        | "ospf3"
                        | "isis"
                        | "evpn"
                        | "aggregate"
                        | "local"
                        | "rip"
                        | "eigrp"
                        | "pim"
                ) {
                    term.stmt.match_protocols.push(cleaned);
                    any = true;
                } else {
                    all_ok = false;
                }
            }
            matched = any && all_ok;
        }
        ["then", act @ ("accept" | "reject")] => term.action = parse_policy_action(act),
        ["then", "default-action", act @ ("accept" | "reject")] => {
            term.stmt.set_default_action = parse_policy_action(act);
            term.has_then_mutation = true;
        }
        [
            "then",
            kw @ ("local-preference" | "metric"),
            op @ ("add" | "subtract"),
            delta_s,
        ] => {
            matched = delta_s.parse::<u32>().is_ok_and(|delta| {
                let m = if *op == "add" {
                    MetricOp::Add(delta)
                } else {
                    MetricOp::Subtract(delta)
                };
                *(if *kw == "local-preference" {
                    &mut term.stmt.set_local_preference_op
                } else {
                    &mut term.stmt.set_metric_op
                }) = Some(m);
                term.has_then_mutation = true;
                true
            });
        }
        ["then", "local-preference", s] => {
            matched = parse_then(
                &mut term.stmt.set_local_preference,
                &mut term.has_then_mutation,
                s,
            );
        }
        ["then", "metric", "expression", expr_tail @ ..] if !expr_tail.is_empty() => {
            matched = parse_junos_metric_expression(expr_tail).is_some_and(|(mult, offset)| {
                term.stmt.set_metric_multiplier = mult;
                term.stmt.set_metric_offset = offset;
                term.has_then_mutation = true;
                true
            });
        }
        ["then", "metric", s] => {
            matched = parse_then(&mut term.stmt.set_metric, &mut term.has_then_mutation, s);
        }
        ["then", "next-hop", "self"] => {
            term.stmt.set_next_hop_self = true;
            term.has_then_mutation = true;
        }
        ["then", "next-hop", s] => {
            matched = parse_then(&mut term.stmt.set_next_hop, &mut term.has_then_mutation, s);
        }
        ["then", "as-path-prepend", asns_s] => {
            let parsed: Option<Vec<u32>> =
                asns_s.split_whitespace().map(|t| t.parse().ok()).collect();
            matched = parsed.is_some_and(|list| {
                !list.is_empty() && {
                    term.stmt.set_as_path_prepend = list;
                    term.has_then_mutation = true;
                    true
                }
            });
        }
        ["then", "community", op @ ("add" | "set" | "delete"), comm] => {
            let c = (*comm).to_string();
            term.community_ops.push(match *op {
                "add" => JunosCommunityOp::Add(c),
                "set" => JunosCommunityOp::Set(c),
                _ => JunosCommunityOp::Delete(c),
            });
            term.has_then_mutation = true;
        }
        ["then", "origin", origin_s] => {
            let origin = match *origin_s {
                "igp" => Some(BgpOrigin::Igp),
                "egp" => Some(BgpOrigin::Egp),
                "incomplete" => Some(BgpOrigin::Incomplete),
                _ => None,
            };
            matched = origin.is_some_and(|o| {
                term.stmt.set_origin = Some(o);
                term.has_then_mutation = true;
                true
            });
        }
        ["then", "tag", s] => {
            matched = parse_then(&mut term.stmt.set_tag, &mut term.has_then_mutation, s);
        }
        ["then", "next", "term"] => term.next_term = true,
        ["then", "next", "policy"] => term.next_policy = true,
        ["from", "policy", "(", "!", callee, ")"] | ["from", "policy", "!", callee] => {
            term.stmt.match_policies.push(format!("! {callee}"));
        }
        ["from", "policy", pol_toks @ ..] if !pol_toks.is_empty() => {
            let joined = pol_toks.join(" ");
            if joined.contains("||") || joined.contains("&&") || joined.contains('(') {
                term.stmt.match_policies.push(format!("expr:{joined}"));
            } else {
                let before = term.stmt.match_policies.len();
                term.stmt
                    .match_policies
                    .extend(iter_bracketed(pol_toks).map(str::to_string));
                matched = term.stmt.match_policies.len() > before;
            }
        }
        _ => {
            if !matches!(
                term_rest,
                ["from", "route-filter" | "prefix-list-filter", ..]
            ) {
                term.has_unrecognized_line = true;
            }
            matched = false;
        }
    }
    if matched {
        term.node_ids.push(ctx.node_id);
    }
}

pub(super) fn community_token_matches_delete(
    comm: &str,
    del_tok: &str,
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
) -> bool {
    if del_tok == "*" {
        return true;
    }
    if let Some(cl) = community_lists.get(del_tok) {
        return cl.matches(&BTreeSet::from([comm.to_string()]));
    }
    comm == del_tok
}

pub(super) fn filter_community_tokens_against_delete(
    tokens: Vec<String>,
    del_tok: &str,
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let expanded: Vec<String> = expand_community_list_literals(&tok, community_lists)
            .into_iter()
            .map(str::to_string)
            .collect();
        if expanded
            .iter()
            .any(|c| community_token_matches_delete(c, del_tok, community_lists))
        {
            for c in expanded {
                if !community_token_matches_delete(&c, del_tok, community_lists) {
                    push_unique(&mut out, c);
                }
            }
        } else {
            push_unique(&mut out, tok);
        }
    }
    out
}

pub(super) fn fold_junos_community_ops(
    ops: &[JunosCommunityOp],
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
) -> (bool, Vec<String>, Vec<String>, Vec<String>) {
    let mut replace_all = false;
    let mut clear_communities = false;
    let mut set_communities: Vec<String> = Vec::new();
    let mut delete_communities: Vec<String> = Vec::new();
    let mut add_communities: Vec<String> = Vec::new();

    for op in ops {
        match op {
            JunosCommunityOp::Set(comm) => {
                (replace_all, clear_communities) = (true, false);
                set_communities.clear();
                set_communities.push(comm.clone());
                delete_communities.clear();
                add_communities.clear();
            }
            JunosCommunityOp::Add(comm) => {
                if replace_all {
                    clear_communities = false;
                    push_unique(&mut set_communities, comm.clone());
                } else {
                    push_unique(&mut add_communities, comm.clone());
                }
            }
            JunosCommunityOp::Delete(del_tok) if *del_tok == "*" => {
                (replace_all, clear_communities) = (true, true);
                set_communities.clear();
                delete_communities.clear();
                add_communities.clear();
            }
            JunosCommunityOp::Delete(del_tok) if replace_all => {
                set_communities = filter_community_tokens_against_delete(
                    set_communities,
                    del_tok,
                    community_lists,
                );
                clear_communities |= set_communities.is_empty();
            }
            JunosCommunityOp::Delete(del_tok) => {
                add_communities = filter_community_tokens_against_delete(
                    add_communities,
                    del_tok,
                    community_lists,
                );
                push_unique(&mut delete_communities, del_tok.clone());
            }
        }
    }

    (
        clear_communities,
        set_communities,
        delete_communities,
        add_communities,
    )
}

pub(super) fn resolve_junos_term_control(
    term: &PolicyTermBuilder,
) -> Option<(RoutePolicyAction, Option<u32>, bool)> {
    if term.action == Some(RoutePolicyAction::Deny) {
        return Some((RoutePolicyAction::Deny, None, false));
    }
    if term.next_policy {
        if let Some(act) = term.action {
            return Some((act, None, false));
        }
        return Some((RoutePolicyAction::Permit, Some(u32::MAX), true));
    }
    if term.next_term {
        // LV#184 & LV#185: `accept` + `next term` collapses to non-terminating `next term`.
        return Some((RoutePolicyAction::Permit, Some(0), true));
    }
    if let Some(act) = term.action {
        return Some((act, None, false));
    }
    if term.stmt.set_default_action.is_some()
        || (!term.has_unrecognized_line
            && (term.has_then_mutation || !term.stmt.match_policies.is_empty()))
    {
        // Attribute-only, subroutine-only, or `default-action`-only Junos term falls through to next term/policy.
        return Some((RoutePolicyAction::Permit, None, true));
    }
    None
}

pub(super) fn build_junos_policy_statement(
    term_name: Option<String>,
    term: &PolicyTermBuilder,
    action: RoutePolicyAction,
    continue_seq: Option<u32>,
    fallthrough: bool,
    match_prefix_lists: Vec<String>,
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
) -> RoutePolicyStatement {
    let (clear_communities, set_communities, delete_communities, add_communities) =
        fold_junos_community_ops(&term.community_ops, community_lists);
    let mut stmt = term.stmt.clone();
    stmt.name = term_name;
    stmt.action = action;
    stmt.match_prefix_lists = match_prefix_lists;
    stmt.clear_communities = clear_communities;
    stmt.set_communities = set_communities;
    stmt.add_communities = add_communities;
    stmt.delete_communities = delete_communities;
    stmt.fallthrough = fallthrough;
    stmt.continue_seq = continue_seq;
    stmt.on_match = if continue_seq == Some(u32::MAX) {
        hier_config_ir::TermFlow::NextPolicy {
            match_original: false,
        }
    } else if continue_seq.is_some() || fallthrough {
        hier_config_ir::TermFlow::NextTerm {
            target_seq: None,
            match_original: false,
        }
    } else {
        hier_config_ir::TermFlow::Terminate
    };
    stmt
}

pub(super) fn insert_synth_rf_pl(
    model: &mut NeutralConfig,
    name: String,
    rfs: &[JunosRouteFilterEntry],
) {
    let entries = rfs
        .iter()
        .enumerate()
        .map(|(i, rf)| PrefixListEntry {
            sequence: Some(u32::try_from((i + 1) * 10).unwrap_or(u32::MAX)),
            action: AclAction::Permit,
            prefix: rf.prefix,
            min_prefix_len: rf.min_prefix_len,
            max_prefix_len: rf.max_prefix_len,
        })
        .collect();
    model
        .policy_mut()
        .prefix_lists
        .insert(name.clone(), PrefixList { name, entries });
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(super) fn finalize_policies(
    policies: BTreeMap<String, PolicyBuilder>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (pol_name, builder) in policies {
        let mut statements = Vec::new();
        let mut ordered_terms: Vec<String> = builder
            .order
            .iter()
            .filter(|t| t.as_str() != "__policy_default__")
            .cloned()
            .collect();
        if builder.map.contains_key("__policy_default__") {
            ordered_terms.push("__policy_default__".to_string());
        }
        for term_name in ordered_terms {
            let Some(term) = builder.map.get(&term_name) else {
                continue;
            };
            let mut combined_rfs = term.route_filters.clone();
            for plf in &term.prefix_list_filters {
                if let Some(pl) = model.policy.prefix_lists.get(&plf.prefix_list_name) {
                    combined_rfs.extend(pl.entries.iter().filter_map(|e| {
                        build_rf_from_prefix_list_entry(
                            e.prefix,
                            &plf.match_type,
                            plf.inline_action,
                        )
                    }));
                }
            }

            if !combined_rfs.is_empty() {
                combined_rfs.sort_by(|a, b| {
                    b.prefix
                        .prefix_len()
                        .cmp(&a.prefix.prefix_len())
                        .then_with(|| b.is_exact.cmp(&a.is_exact))
                });
                if combined_rfs.iter().any(|rf| rf.inline_action.is_some()) {
                    let term_ctrl = resolve_junos_term_control(term);
                    for (idx, rf) in combined_rfs.iter().enumerate() {
                        let Some((eff_action, continue_seq, fallthrough)) =
                            rf.inline_action.map(|a| (a, None, false)).or(term_ctrl)
                        else {
                            continue;
                        };
                        let synth_pl = format!("__junos_rf_{pol_name}_{term_name}_{idx}");
                        insert_synth_rf_pl(model, synth_pl.clone(), std::slice::from_ref(rf));
                        let mut pls = term.stmt.match_prefix_lists.clone();
                        pls.push(synth_pl);
                        statements.push(build_junos_policy_statement(
                            Some(format!("{term_name}__rf_{idx}")),
                            term,
                            eff_action,
                            continue_seq,
                            fallthrough,
                            pls,
                            &model.policy.community_lists,
                        ));
                    }
                    continue;
                }
            }

            let Some((action, continue_seq, fallthrough)) = resolve_junos_term_control(term) else {
                continue;
            };
            let mut pls = term.stmt.match_prefix_lists.clone();
            if !combined_rfs.is_empty() {
                let synth_pl = format!("__junos_rf_{pol_name}_{term_name}");
                insert_synth_rf_pl(model, synth_pl.clone(), &combined_rfs);
                pls.push(synth_pl);
            }
            mark_def(
                consumed,
                StructureKind::RoutePolicy,
                &pol_name,
                &term.node_ids,
            );
            statements.push(build_junos_policy_statement(
                Some(term_name),
                term,
                action,
                continue_seq,
                fallthrough,
                pls,
                &model.policy.community_lists,
            ));
        }
        if !statements.is_empty() {
            model.policy_mut().route_policies.insert(
                pol_name.clone(),
                RoutePolicy {
                    name: pol_name,
                    statements,
                },
            );
        }
    }
}

pub(super) fn parse_junos_route_filter(
    prefix_s: &str,
    rf_rest: &[&str],
) -> Option<JunosRouteFilterEntry> {
    let prefix = prefix_s.parse::<IpPrefix>().ok()?;
    let (base_len, max_bits) = (prefix.prefix_len(), if prefix.is_ipv6() { 128 } else { 32 });
    let (min_prefix_len, max_prefix_len, is_exact, action_tail) = match rf_rest {
        [m @ ("exact" | "orlonger" | "longer"), tail @ ..] => {
            let e = build_rf_from_prefix_list_entry(prefix, m, None)?;
            (e.min_prefix_len, e.max_prefix_len, e.is_exact, tail)
        }
        ["upto", upto_s, tail @ ..] => {
            let upto = upto_s.trim_start_matches('/').parse::<u8>().ok()?;
            (Some(base_len), Some(upto.min(max_bits)), false, tail)
        }
        ["prefix-length-range", range_s, tail @ ..] => {
            let (lo_s, hi_s) = range_s.split_once('-')?;
            let lo = lo_s.trim_start_matches('/').parse::<u8>().ok()?;
            let hi = hi_s.trim_start_matches('/').parse::<u8>().ok()?;
            (Some(lo.min(max_bits)), Some(hi.min(max_bits)), false, tail)
        }
        _ => return None,
    };
    let inline_action = action_tail.first().and_then(|s| parse_policy_action(s));
    Some(JunosRouteFilterEntry {
        prefix,
        min_prefix_len,
        max_prefix_len,
        inline_action,
        is_exact,
    })
}

pub(super) fn build_rf_from_prefix_list_entry(
    prefix: IpPrefix,
    match_type: &str,
    inline_action: Option<RoutePolicyAction>,
) -> Option<JunosRouteFilterEntry> {
    let base_len = prefix.prefix_len();
    let max_bits = if prefix.is_ipv6() { 128 } else { 32 };
    let (min_prefix_len, max_prefix_len, is_exact) = match match_type {
        "exact" => (None, None, true),
        "orlonger" => (Some(base_len), Some(max_bits), false),
        "longer" => (
            Some(base_len.saturating_add(1).min(max_bits)),
            Some(max_bits),
            false,
        ),
        _ => return None,
    };
    Some(JunosRouteFilterEntry {
        prefix,
        min_prefix_len,
        max_prefix_len,
        inline_action,
        is_exact,
    })
}
