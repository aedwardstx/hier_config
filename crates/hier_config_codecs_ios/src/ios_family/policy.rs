use super::acl::synth_acl_seq;
#[allow(clippy::wildcard_imports)]
use super::*;

/// Lowers an `ip prefix-list <name> [seq <n>] permit|deny <prefix> [ge <n>] [le <n>]` line.
pub(crate) fn lower_prefix_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text
        .strip_prefix("ip prefix-list ")
        .or_else(|| text.strip_prefix("ipv6 prefix-list "))
    else {
        return false;
    };
    let Some((name, tail)) = rest.split_once(char::is_whitespace) else {
        return false;
    };
    parse_prefix_list_entry(name, tail.trim(), false, model)
}

/// Parses a prefix-list entry body (`[seq <n> | <n>] permit|deny <prefix> [ge|le|eq <n>]`)
/// and inserts it into `model.policy.prefix_lists`.
pub(crate) fn parse_prefix_list_entry(
    name: &str,
    entry_text: &str,
    allow_bare_seq_and_eq: bool,
    model: &mut NeutralConfig,
) -> bool {
    let tokens: Vec<&str> = entry_text.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let mut idx = 0;
    let sequence = if tokens.get(idx) == Some(&"seq") {
        let Some(seq) = tokens.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
            return false;
        };
        idx += 2;
        Some(seq)
    } else if allow_bare_seq_and_eq && let Some(Ok(seq)) = tokens.get(idx).map(|s| s.parse::<u32>())
    {
        idx += 1;
        Some(seq)
    } else {
        None
    };

    let Some(action) = tokens.get(idx).and_then(|t| parse_acl_action(t)) else {
        return false;
    };
    idx += 1;
    let Some(prefix) = tokens.get(idx).and_then(|s| s.parse::<IpPrefix>().ok()) else {
        return false;
    };
    idx += 1;

    let (mut min_prefix_len, mut max_prefix_len) = (None, None);
    while idx < tokens.len() {
        let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u8>().ok()) else {
            return false;
        };
        match tokens[idx] {
            "ge" => min_prefix_len = Some(val),
            "le" => max_prefix_len = Some(val),
            "eq" if allow_bare_seq_and_eq => {
                min_prefix_len = Some(val);
                max_prefix_len = Some(val);
            }
            _ => return false,
        }
        idx += 2;
    }

    model
        .policy_mut()
        .prefix_lists
        .entry_mut_or_insert_with(name, || PrefixList {
            name: name.to_string(),
            entries: Vec::new(),
        })
        .entries
        .push(PrefixListEntry {
            sequence,
            action,
            prefix,
            min_prefix_len,
            max_prefix_len,
        });
    true
}

/// Emits prefix-lists for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_prefix_lists(
    tree: &mut Tree,
    prefix_lists: &hier_config_ir::CatalogMap<PrefixList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for pl in prefix_lists.values() {
        if pl.name.starts_with("__junos_rf_") {
            continue;
        }
        for (idx, entry) in pl.entries.iter().enumerate() {
            let family = if entry.prefix.is_ipv6() { "ipv6" } else { "ip" };
            let mut line = format!("{family} prefix-list {}", pl.name);
            let seq = if dialect == IosDialect::ArubaAoscx {
                Some(synth_acl_seq(entry.sequence, idx))
            } else {
                entry.sequence
            };
            if let Some(s) = seq {
                let _ = write!(line, " seq {s}");
            }
            let _ = write!(
                line,
                " {} {}",
                format_acl_action(entry.action),
                entry.prefix
            );
            if let Some(ge) = entry.min_prefix_len {
                let _ = write!(line, " ge {ge}");
            }
            if let Some(le) = entry.max_prefix_len {
                let _ = write!(line, " le {le}");
            }
            add_line(tree, tree.root, &line, dedup)?;
        }
    }
    Ok(())
}

/// Parses Cisco/EOS/NX-OS `rt <val>` / `soo <val>` extended community tokens.
pub(crate) fn parse_cisco_extcomm_literals(tokens: &[&str]) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut current_kind: Option<&str> = None;
    for &tok in tokens {
        if tok.eq_ignore_ascii_case("rt") {
            current_kind = Some("rt");
        } else if tok.eq_ignore_ascii_case("soo") {
            current_kind = Some("soo");
        } else {
            let kind = current_kind?;
            out.push(format!("{kind}:{tok}"));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Formats neutral `rt:<v>` / `soo:<v>` extended communities into Cisco CLI syntax.
pub(crate) fn format_cisco_extcomm_literals(comms: &[&str]) -> String {
    comms
        .iter()
        .map(|c| {
            if let Some(v) = c.strip_prefix("rt:") {
                format!("rt {v}")
            } else if let Some(v) = c.strip_prefix("soo:") {
                format!("soo {v}")
            } else {
                (*c).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Returns `true` when every entry in `cl` holds extended community literals/regexes.
pub(crate) fn is_cisco_extcommunity_list(cl: &CommunityList) -> bool {
    !cl.entries.is_empty()
        && cl.entries.iter().all(|e| {
            !e.communities.is_empty()
                && e.communities.iter().all(|c| {
                    c.starts_with("rt:") || c.starts_with("soo:") || c.starts_with("extcomm:")
                })
        })
}

fn lower_comm_list_inner(
    rest: &str,
    is_ext: bool,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> Option<String> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (expanded, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => (false, *name, 2),
        ["expanded" | "regexp", name, ..] => (true, *name, 2),
        [name, "permit" | "deny", ..] if is_ext => {
            let expanded_num = dialect == IosDialect::CiscoIos
                && name
                    .parse::<u16>()
                    .is_ok_and(|num| (100..=500).contains(&num));
            (expanded_num, *name, 1)
        }
        [name, "permit" | "deny", ..] if dialect != IosDialect::CiscoNxos => (false, *name, 1),
        _ => return None,
    };
    if dialect == IosDialect::CiscoNxos
        && tokens.get(idx) == Some(&"seq")
        && tokens
            .get(idx + 1)
            .is_some_and(|s| s.parse::<u32>().is_ok())
    {
        idx += 2;
    }
    let action = parse_acl_action(tokens.get(idx)?)?;
    let tail = tokens.get(idx + 1..)?;
    if tail.is_empty() {
        return None;
    }
    let communities = if !is_ext {
        tail.iter().map(|s| (*s).to_string()).collect()
    } else if expanded {
        vec![format!("extcomm:{}", tail.join(" "))]
    } else {
        parse_cisco_extcomm_literals(tail)?
    };

    let cl = model
        .policy_mut()
        .community_lists
        .entry_mut_or_insert_with(name, || CommunityList {
            name: name.to_string(),
            expanded,
            entries: Vec::new(),
        });
    if dialect != IosDialect::CiscoIos || expanded {
        cl.expanded = expanded;
    }
    cl.entries.push(CommunityListEntry {
        action,
        communities,
    });
    Some(name.to_string())
}

/// Lowers an `ip extcommunity-list ...` line for IOS, EOS, or NX-OS.
pub(crate) fn lower_extcommunity_list_line(
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> Option<String> {
    lower_comm_list_inner(
        text.strip_prefix("ip extcommunity-list ")?,
        true,
        dialect,
        model,
    )
}

/// Lowers an `ip community-list ...` line for IOS, EOS, or NX-OS.
pub(crate) fn lower_community_list_line(
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
) -> bool {
    text.strip_prefix("ip community-list ")
        .and_then(|rest| lower_comm_list_inner(rest, false, dialect, model))
        .is_some()
}

/// Emits community and extended community lists for IOS, EOS, or NX-OS.
pub(crate) fn emit_community_lists(
    tree: &mut Tree,
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for cl in community_lists.values() {
        let is_ext = is_cisco_extcommunity_list(cl);
        let kw = if is_ext {
            "ip extcommunity-list"
        } else {
            "ip community-list"
        };
        let kind = if cl.expanded { "expanded" } else { "standard" };
        for (idx, entry) in cl.entries.iter().enumerate() {
            let act = format_acl_action(entry.action);
            let body = if !is_ext {
                entry.communities.join(" ")
            } else if cl.expanded {
                entry
                    .communities
                    .iter()
                    .map(|c| c.strip_prefix("extcomm:").unwrap_or(c.as_str()))
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                let refs: Vec<&str> = entry.communities.iter().map(String::as_str).collect();
                format_cisco_extcomm_literals(&refs)
            };
            let line = match dialect {
                IosDialect::AristaEos if cl.expanded => {
                    format!("{kw} regexp {} {act} {body}", cl.name)
                }
                IosDialect::AristaEos => format!("{kw} {} {act} {body}", cl.name),
                IosDialect::CiscoNxos => {
                    let seq = synth_acl_seq(None, idx);
                    format!("{kw} {kind} {} seq {seq} {act} {body}", cl.name)
                }
                _ => format!("{kw} {kind} {} {act} {body}", cl.name),
            };
            add_line(tree, tree.root, &line, dedup)?;
        }
    }
    Ok(())
}

/// Lowers an `ip as-path access-list <name> permit|deny <regex>` line.
pub(crate) fn lower_as_path_list_line(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("ip as-path access-list ") else {
        return false;
    };
    let mut parts = rest.splitn(3, char::is_whitespace);
    let (Some(name), Some(act_s), Some(regex_s)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let action = match act_s {
        "permit" => AclAction::Permit,
        "deny" => AclAction::Deny,
        _ => return false,
    };
    let regex = regex_s.trim().to_string();
    if regex.is_empty() {
        return false;
    }

    model
        .policy_mut()
        .as_path_lists
        .entry_mut_or_insert_with(name, || AsPathAccessList {
            name: name.to_string(),
            entries: Vec::new(),
        })
        .entries
        .push(AsPathAccessListEntry { action, regex });
    true
}

/// Emits `ip as-path access-list` entries for IOS or EOS.
pub(crate) fn emit_as_path_lists(
    tree: &mut Tree,
    as_path_lists: &hier_config_ir::CatalogMap<AsPathAccessList>,
    dedup: bool,
) -> Result<(), RenderError> {
    for ap in as_path_lists.values() {
        for entry in &ap.entries {
            let act = match entry.action {
                AclAction::Permit => "permit",
                AclAction::Deny => "deny",
            };
            let line = format!("ip as-path access-list {} {act} {}", ap.name, entry.regex);
            add_line(tree, tree.root, &line, dedup)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared route-map lowering & route-policy emission (IOS / EOS / NX-OS)
// ---------------------------------------------------------------------------

/// Lowers a `route-map <name> [permit|deny] [<seq>]` stanza for IOS, EOS, or NX-OS.
pub(crate) fn lower_route_map_stanza(
    tree: &Tree,
    node_id: NodeId,
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(rest) = text.strip_prefix("route-map ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return;
    }
    let name = tokens[0];
    let (action, sequence) = match tokens.as_slice() {
        [_] | [_, "permit"] => (RoutePolicyAction::Permit, None),
        [_, "deny"] => (RoutePolicyAction::Deny, None),
        [_, "permit", seq_s] => (RoutePolicyAction::Permit, seq_s.parse::<u32>().ok()),
        [_, "deny", seq_s] => (RoutePolicyAction::Deny, seq_s.parse::<u32>().ok()),
        _ => return,
    };

    consumed.mark(node_id);
    consumed.record_definition(StructureId::new(StructureKind::RoutePolicy, name), node_id);

    let mut stmt = RoutePolicyStatement {
        sequence,
        ..RoutePolicyStatement::new(action)
    };

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if dialect == IosDialect::AristaEos && !child.is_leaf() {
            continue;
        }
        let child_text = child.text.trim();
        if lower_route_map_child(child_text, dialect, &mut stmt) {
            consumed.mark(cid);
        }
    }

    model
        .policy_mut()
        .route_policies
        .entry_mut_or_insert_with(name, || RoutePolicy {
            name: name.to_string(),
            statements: Vec::new(),
        })
        .statements
        .push(stmt);
}

/// Parses a BGP origin keyword (`igp`, `egp`, `incomplete`).
#[inline]
pub(crate) fn parse_bgp_origin(tok: &str) -> Option<BgpOrigin> {
    let t = tok.trim();
    match t {
        "igp" => Some(BgpOrigin::Igp),
        "egp" => Some(BgpOrigin::Egp),
        "incomplete" => Some(BgpOrigin::Incomplete),
        _ => t
            .strip_prefix("egp ")
            .and_then(|asn| asn.trim().parse::<u32>().ok())
            .map(|_| BgpOrigin::Egp),
    }
}

/// Formats a [`BgpOrigin`] as its CLI keyword.
#[inline]
pub(crate) const fn format_bgp_origin(origin: BgpOrigin) -> &'static str {
    match origin {
        BgpOrigin::Igp => "igp",
        BgpOrigin::Egp => "egp",
        BgpOrigin::Incomplete => "incomplete",
    }
}

fn parse_signed_metric(s: &str, allow_signed: bool) -> Option<(Option<u32>, Option<MetricOp>)> {
    let t = s.trim();
    if allow_signed {
        if let Some(d) = strip_parse::<u32>(t, "+") {
            return Some((None, Some(MetricOp::Add(d))));
        }
        if let Some(d) = strip_parse::<u32>(t, "-") {
            return Some((None, Some(MetricOp::Subtract(d))));
        }
    }
    t.parse::<u32>().ok().map(|v| (Some(v), None))
}

fn format_metric_op(prefix: &str, op: MetricOp) -> String {
    match op {
        MetricOp::Set(n) => format!("{prefix} {n}"),
        MetricOp::Add(n) => format!("{prefix} +{n}"),
        MetricOp::Subtract(n) => format!("{prefix} -{n}"),
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn lower_route_map_child(
    child: &str,
    dialect: IosDialect,
    stmt: &mut RoutePolicyStatement,
) -> bool {
    if dialect == IosDialect::AristaEos
        && crate::eigrp_rip_codecs::lower_route_map_metric_and_source_protocol(child, stmt)
    {
        return true;
    }
    if let Some(pl) = child
        .strip_prefix("match ip address prefix-list ")
        .or_else(|| {
            (dialect == IosDialect::CiscoIos)
                .then(|| child.strip_prefix("match ip address ip prefix-list "))
                .flatten()
        })
    {
        let pl_name = pl.trim();
        if !pl_name.is_empty() && !pl_name.contains(char::is_whitespace) {
            stmt.match_prefix_lists.push(pl_name.to_string());
            return true;
        }
    } else if let Some(ifaces_s) = child.strip_prefix("match interface ") {
        let ifaces: Vec<String> = ifaces_s
            .split_whitespace()
            .map(|s| {
                if dialect == IosDialect::CiscoNxos {
                    canonicalize_nxos_interface_name(s)
                } else {
                    s.to_string()
                }
            })
            .filter(|s| !s.is_empty())
            .collect();
        if !ifaces.is_empty() {
            stmt.match_interfaces.extend(ifaces);
            return true;
        }
    } else if dialect == IosDialect::CiscoIos
        && let Some(acls_s) = child.strip_prefix("match ip address ")
    {
        let acl_tokens: Vec<&str> = acls_s.split_whitespace().collect();
        if !acl_tokens.is_empty() && acl_tokens[0] != "prefix-list" {
            stmt.match_acls
                .extend(acl_tokens.into_iter().map(str::to_string));
            return true;
        }
    } else if let Some(cl) = child
        .strip_prefix("match community ")
        .or_else(|| child.strip_prefix("match extcommunity "))
    {
        let names: Vec<&str> = cl
            .split_whitespace()
            .filter(|t| *t != "exact-match")
            .collect();
        if !names.is_empty() {
            stmt.match_communities
                .extend(names.into_iter().map(str::to_string));
            return true;
        }
    } else if let Some(ap) = child.strip_prefix("match as-path ") {
        let names: Vec<&str> = ap.split_whitespace().collect();
        if !names.is_empty() {
            stmt.match_as_path_lists
                .extend(names.into_iter().map(str::to_string));
            return true;
        }
    } else if let Some(w) = strip_parse::<u32>(child, "set weight ") {
        stmt.set_weight = Some(w);
        return true;
    } else if let Some(lp_s) = child.strip_prefix("set local-preference ")
        && let Some((val, op)) = parse_signed_metric(lp_s, dialect != IosDialect::AristaEos)
    {
        if op.is_some() {
            stmt.set_local_preference_op = op;
        } else {
            stmt.set_local_preference = val;
        }
        return true;
    } else if let Some(med_s) = child.strip_prefix("set metric ")
        && let Some((val, op)) = parse_signed_metric(med_s, true)
    {
        if op.is_some() {
            stmt.set_metric_op = op;
        } else {
            stmt.set_metric = val;
        }
        return true;
    } else if let Some(nh) = strip_parse::<IpAddr>(child, "set ip next-hop ")
        .or_else(|| strip_parse::<IpAddr>(child, "set ipv6 next-hop "))
    {
        stmt.set_next_hop = Some(nh);
        return true;
    } else if dialect == IosDialect::AristaEos
        && let Some(asn) = strip_parse::<u32>(child, "set as-path match all replacement ")
    {
        stmt.set_as_path_replace_all = Some(asn);
        return true;
    } else if let Some(rest) = child.strip_prefix("set as-path prepend ") {
        let asns: Option<Vec<u32>> = rest
            .split_whitespace()
            .map(|tok| {
                if dialect == IosDialect::CiscoNxos && tok.eq_ignore_ascii_case("auto") {
                    Some(0)
                } else {
                    tok.parse::<u32>().ok()
                }
            })
            .collect();
        if let Some(list) = asns
            && !list.is_empty()
        {
            stmt.set_as_path_prepend = list;
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set extcommunity ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let (additive, body) = if tokens.last() == Some(&"additive") && tokens.len() >= 2 {
            (true, &tokens[..tokens.len() - 1])
        } else {
            (false, tokens.as_slice())
        };
        if let Some(parsed) = parse_cisco_extcomm_literals(body) {
            if additive {
                stmt.add_communities.extend(parsed);
            } else {
                stmt.set_communities.extend(parsed);
            }
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set comm-list ").or_else(|| {
        (dialect == IosDialect::AristaEos)
            .then(|| child.strip_prefix("set community community-list "))
            .flatten()
    }) {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [cl_name, "delete"] = tokens.as_slice() {
            stmt.delete_communities.push((*cl_name).to_string());
            return true;
        }
    } else if let Some(rest) = child.strip_prefix("set community ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.last() == Some(&"additive") && tokens.len() >= 2 {
            stmt.add_communities
                .extend(tokens[..tokens.len() - 1].iter().map(|s| (*s).to_string()));
            return true;
        }
        if !tokens.is_empty() {
            stmt.set_communities = tokens.iter().map(|s| (*s).to_string()).collect();
            return true;
        }
    } else if let Some(o) = child.strip_prefix("set origin ").and_then(parse_bgp_origin) {
        stmt.set_origin = Some(o);
        return true;
    } else if let Some(tag) = strip_parse::<u32>(child, "set tag ") {
        stmt.set_tag = Some(tag);
        return true;
    } else if child == "continue" || child.starts_with("continue ") {
        let seq = if child == "continue" {
            Some(0)
        } else {
            strip_parse::<u32>(child, "continue ")
        };
        if let Some(seq) = seq {
            stmt.continue_seq = Some(seq);
            stmt.on_match = hier_config_ir::TermFlow::NextTerm {
                target_seq: (seq != 0).then_some(seq),
                match_original: true,
            };
            return true;
        }
    } else if dialect == IosDialect::CiscoIos
        && let Some(callee) = child
            .strip_prefix("call ")
            .or_else(|| child.strip_prefix("match policy-list "))
            .map(str::trim)
        && !callee.is_empty()
        && !callee.contains(char::is_whitespace)
    {
        stmt.call_policy = Some(callee.to_string());
        return true;
    } else if dialect == IosDialect::AristaEos
        && let Some(callee) = child.strip_prefix("sub-route-map ").map(str::trim)
        && !callee.is_empty()
        && !callee.contains(char::is_whitespace)
    {
        stmt.call_policy = Some(callee.to_string());
        return true;
    } else if crate::eigrp_rip_codecs::lower_route_map_metric_and_source_protocol(child, stmt) {
        return true;
    }
    false
}

/// Removes `route_policies` entries that exist solely as PBR policies (not referenced by
/// any routing/NAT/VRF-leak construct and carrying no BGP/IGP routing actions) so
/// `emit_route_policies` and `StructureGraph::unused_structures` do not treat PBR-only
/// route-maps as orphan routing policies.
pub(crate) fn prune_pure_pbr_route_policies(model: &mut NeutralConfig) {
    let Some(pbr_names): Option<BTreeSet<String>> =
        model.pbr_policies().map(|m| m.keys().cloned().collect())
    else {
        return;
    };
    if pbr_names.is_empty() {
        return;
    }
    let graph = hier_config_ir::StructureGraph::from_model(model);
    let referenced_rps: BTreeSet<&str> = graph
        .references
        .iter()
        .filter(|r| r.target.kind == StructureKind::RoutePolicy)
        .map(|r| r.target.name.as_str())
        .collect();
    let has_routing_attrs = |rp: &RoutePolicy| {
        rp.statements.iter().any(|s| {
            s.set_local_preference.is_some()
                || s.set_metric.is_some()
                || s.set_metric_op.is_some()
                || s.set_weight.is_some()
                || s.set_origin.is_some()
                || s.set_next_hop_self
                || !s.set_as_path_prepend.is_empty()
                || !s.set_communities.is_empty()
                || !s.add_communities.is_empty()
                || !s.delete_communities.is_empty()
                || s.set_tag.is_some()
                || !s.match_communities.is_empty()
                || !s.match_as_path_lists.is_empty()
                || s.match_as_path_regex.is_some()
                || s.call_policy.is_some()
        })
    };
    let to_remove: Vec<String> = pbr_names
        .into_iter()
        .filter(|name| {
            !referenced_rps.contains(name.as_str())
                && model
                    .policy
                    .route_policies
                    .get(name)
                    .is_some_and(|rp| !has_routing_attrs(rp))
        })
        .collect();
    if !to_remove.is_empty() {
        let pol = std::sync::Arc::make_mut(&mut model.policy);
        for name in to_remove {
            pol.route_policies.remove(&name);
        }
    }
}

/// Emits `route-map` stanzas for IOS, EOS, or NX-OS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn emit_route_policies(
    tree: &mut Tree,
    policies: &hier_config_ir::CatalogMap<RoutePolicy>,
    community_lists: &hier_config_ir::CatalogMap<CommunityList>,
    dialect: IosDialect,
    skip_prefix: Option<&str>,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, dedup);
    for policy in policies.values() {
        if policy.name.starts_with("__junos_rf_")
            || skip_prefix.is_some_and(|pfx| policy.name.starts_with(pfx))
        {
            continue;
        }
        for (idx, stmt) in policy.statements.iter().enumerate() {
            let seq = stmt.sequence.unwrap_or_else(|| {
                u32::try_from(idx + 1)
                    .unwrap_or(1)
                    .saturating_mul(ACL_SEQ_STEP)
            });
            let act = match stmt.action {
                RoutePolicyAction::Permit => "permit",
                RoutePolicyAction::Deny => "deny",
            };
            let rm_id = e.line(
                e.tree.root,
                &format!("route-map {} {act} {seq}", policy.name),
            )?;
            for pl in &stmt.match_prefix_lists {
                e.line(rm_id, &format!("match ip address prefix-list {pl}"))?;
            }
            if dialect == IosDialect::CiscoIos {
                for acl in &stmt.match_acls {
                    e.line(rm_id, &format!("match ip address {acl}"))?;
                }
            }
            if !stmt.match_interfaces.is_empty() {
                e.line(
                    rm_id,
                    &format!("match interface {}", stmt.match_interfaces.join(" ")),
                )?;
            }
            for cl in &stmt.match_communities {
                let kw = if community_lists
                    .get(cl)
                    .is_some_and(|c| is_cisco_extcommunity_list(c))
                {
                    "extcommunity"
                } else {
                    "community"
                };
                e.line(rm_id, &format!("match {kw} {cl}"))?;
            }
            if dialect != IosDialect::CiscoNxos {
                for ap in &stmt.match_as_path_lists {
                    e.line(rm_id, &format!("match as-path {ap}"))?;
                }
            }
            crate::eigrp_rip_codecs::emit_route_map_metric_and_source_protocol(
                e.tree, rm_id, stmt, dedup,
            )?;
            e.opt(rm_id, stmt.set_weight, "set weight")?;
            if dialect != IosDialect::AristaEos
                && let Some(op) = stmt.set_local_preference_op
            {
                e.line(rm_id, &format_metric_op("set local-preference", op))?;
            } else {
                e.opt(rm_id, stmt.set_local_preference, "set local-preference")?;
            }
            if dialect == IosDialect::CiscoNxos {
                emit_route_map_as_path_and_nh(e.tree, rm_id, stmt, dialect, dedup)?;
                emit_route_map_metric(e.tree, rm_id, stmt, dedup)?;
            } else {
                emit_route_map_metric(e.tree, rm_id, stmt, dedup)?;
                emit_route_map_as_path_and_nh(e.tree, rm_id, stmt, dialect, dedup)?;
            }
            if dialect == IosDialect::AristaEos {
                e.opt(
                    rm_id,
                    stmt.set_as_path_replace_all,
                    "set as-path match all replacement",
                )?;
            }
            emit_route_map_communities(e.tree, rm_id, stmt, dialect, dedup)?;
            e.opt_fmt(rm_id, stmt.set_origin, |o| {
                format!("set origin {}", format_bgp_origin(o))
            })?;
            e.opt(rm_id, stmt.set_tag, "set tag")?;
            if let Some(callee) = &stmt.call_policy {
                match dialect {
                    IosDialect::CiscoIos => {
                        e.line(rm_id, &format!("call {callee}"))?;
                    }
                    IosDialect::AristaEos => {
                        e.line(rm_id, &format!("sub-route-map {callee}"))?;
                    }
                    _ => {}
                }
            }
            e.opt_fmt(rm_id, stmt.continue_seq, |c| {
                if c == 0 {
                    "continue".to_string()
                } else {
                    format!("continue {c}")
                }
            })?;
        }
    }
    Ok(())
}

fn emit_route_map_metric(
    tree: &mut Tree,
    rm_id: NodeId,
    stmt: &RoutePolicyStatement,
    dedup: bool,
) -> Result<(), RenderError> {
    if let Some(op) = stmt.set_metric_op {
        add_line(tree, rm_id, &format_metric_op("set metric", op), dedup)?;
    } else if let Some(med) = stmt.set_metric {
        add_line(tree, rm_id, &format!("set metric {med}"), dedup)?;
    }
    Ok(())
}

fn emit_route_map_as_path_and_nh(
    tree: &mut Tree,
    rm_id: NodeId,
    stmt: &RoutePolicyStatement,
    dialect: IosDialect,
    dedup: bool,
) -> Result<(), RenderError> {
    let emit_prepend = |t: &mut Tree| -> Result<(), RenderError> {
        if !stmt.set_as_path_prepend.is_empty() {
            let asns = stmt
                .set_as_path_prepend
                .iter()
                .map(|&asn| {
                    if dialect == IosDialect::CiscoNxos && asn == 0 {
                        "auto".to_string()
                    } else {
                        asn.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            t.add_child(rm_id, &format!("set as-path prepend {asns}"), dedup, dedup)?;
        }
        Ok(())
    };
    let emit_nh = |t: &mut Tree| -> Result<(), RenderError> {
        if let Some(nh) = stmt.set_next_hop {
            let kw = if nh.is_ipv6() {
                "set ipv6 next-hop"
            } else {
                "set ip next-hop"
            };
            t.add_child(rm_id, &format!("{kw} {nh}"), dedup, dedup)?;
        }
        Ok(())
    };
    if dialect == IosDialect::CiscoNxos {
        emit_prepend(tree)?;
        emit_nh(tree)?;
    } else {
        emit_nh(tree)?;
        emit_prepend(tree)?;
    }
    Ok(())
}

fn emit_route_map_communities(
    tree: &mut Tree,
    rm_id: NodeId,
    stmt: &RoutePolicyStatement,
    dialect: IosDialect,
    dedup: bool,
) -> Result<(), RenderError> {
    for (comms, suffix) in [
        (&stmt.set_communities, ""),
        (&stmt.add_communities, " additive"),
    ] {
        if comms.is_empty() {
            continue;
        }
        let (ext, std_c): (Vec<&str>, Vec<&str>) = comms
            .iter()
            .map(String::as_str)
            .partition(|c| c.starts_with("rt:") || c.starts_with("soo:"));
        if !std_c.is_empty() {
            add_line(
                tree,
                rm_id,
                &format!("set community {}{suffix}", std_c.join(" ")),
                dedup,
            )?;
        }
        if !ext.is_empty() {
            add_line(
                tree,
                rm_id,
                &format!(
                    "set extcommunity {}{suffix}",
                    format_cisco_extcomm_literals(&ext)
                ),
                dedup,
            )?;
        }
    }
    for del in &stmt.delete_communities {
        let line = if dialect == IosDialect::AristaEos {
            format!("set community community-list {del} delete")
        } else {
            format!("set comm-list {del} delete")
        };
        add_line(tree, rm_id, &line, dedup)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared BGP neighbor / peer-group lowering & emission (IOS / EOS)
// ---------------------------------------------------------------------------

/// Synthetic policy prefix used by Arista EOS `neighbor ... import-localpref`.
pub(crate) const EOS_IMPORT_LOCALPREF_PREFIX: &str = "__eos_import_localpref_";

/// Lowers root-level `ip extcommunity-list`, `ip community-list`, `ip as-path access-list`,
/// and `route-map` lines for IOS, EOS, and NX-OS, marking consumed nodes and definitions.
pub(crate) fn lower_policy_list_root(
    tree: &Tree,
    node_id: NodeId,
    is_leaf: bool,
    text: &str,
    dialect: IosDialect,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let leaf_ok = is_leaf || dialect == IosDialect::CiscoIos;
    if text.starts_with("ip extcommunity-list ") {
        if leaf_ok && let Some(name) = lower_extcommunity_list_line(text, dialect, model) {
            consumed.mark(node_id);
            consumed.record_definition(
                StructureId::new(StructureKind::CommunityList, name),
                node_id,
            );
        }
        return true;
    }
    if text.starts_with("ip community-list ") {
        if leaf_ok && lower_community_list_line(text, dialect, model) {
            consumed.mark(node_id);
            let tokens: Vec<&str> = text
                .trim_start_matches("ip community-list ")
                .split_whitespace()
                .collect();
            let cl_name = match tokens.as_slice() {
                ["standard" | "expanded", name, ..] => Some(*name),
                ["regexp", name, ..] if dialect == IosDialect::AristaEos => Some(*name),
                [name, ..] if dialect != IosDialect::CiscoNxos => Some(*name),
                _ => None,
            };
            if let Some(name) = cl_name {
                consumed.record_definition(
                    StructureId::new(StructureKind::CommunityList, name),
                    node_id,
                );
            }
        }
        return true;
    }
    if dialect != IosDialect::CiscoNxos && text.starts_with("ip as-path access-list ") {
        if leaf_ok && lower_as_path_list_line(text, model) {
            consumed.mark(node_id);
            if let Some(ap_name) = text
                .strip_prefix("ip as-path access-list ")
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::AsPathAccessList, ap_name),
                    node_id,
                );
            }
        }
        return true;
    }
    if text.starts_with("route-map ") {
        lower_route_map_stanza(tree, node_id, text, dialect, model, consumed);
        return true;
    }
    false
}
