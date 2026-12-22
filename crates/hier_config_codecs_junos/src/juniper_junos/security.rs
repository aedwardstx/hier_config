#[allow(clippy::wildcard_imports)]
use super::*;

#[derive(Default)]
pub(super) struct JunosNatPoolBuilder {
    prefix: Option<Ipv4Prefix>,
    start_ip: Option<Ipv4Addr>,
    end_ip: Option<Ipv4Addr>,
    port: Option<u16>,
}

#[derive(Default)]
pub(super) struct JunosNatRuleBuilder {
    match_src: Option<Ipv4Prefix>,
    match_dst: Option<Ipv4Prefix>,
    pool_name: Option<String>,
    interface_overload: bool,
}

#[derive(Default)]
pub(super) struct JunosNatRuleSetBuilder {
    from_scope: Option<String>,
    to_scope: Option<String>,
    rules: OrderedMap<String, JunosNatRuleBuilder>,
}

#[derive(Default)]
pub(super) struct JunosNatLowerState {
    source_pools: BTreeMap<String, JunosNatPoolBuilder>,
    dest_pools: BTreeMap<String, JunosNatPoolBuilder>,
    source_rule_sets: OrderedMap<String, JunosNatRuleSetBuilder>,
    dest_rule_sets: OrderedMap<String, JunosNatRuleSetBuilder>,
}

pub(super) const fn set_nat_pool_prefix(pool: &mut JunosNatPoolBuilder, pfx: Ipv4Prefix) {
    pool.prefix = Some(pfx);
    pool.start_ip = Some(pfx.network());
    pool.end_ip = Some(pfx.broadcast());
}

pub(super) fn lower_junos_security_nat_tokens(
    tokens: &[&str],
    nat: &mut JunosNatLowerState,
) -> bool {
    match tokens {
        [
            dir @ ("source" | "destination"),
            "pool",
            pool_name,
            "address",
            addr_tok,
        ] => {
            let Some(pfx) = parse_junos_nat_prefix(addr_tok) else {
                return false;
            };
            let pools = if *dir == "source" {
                &mut nat.source_pools
            } else {
                &mut nat.dest_pools
            };
            set_nat_pool_prefix(pools.entry((*pool_name).to_string()).or_default(), pfx);
            true
        }
        ["source", "pool", pool_name, "address", start_s, "to", end_s] => {
            let (Ok(start), Ok(end)) = (start_s.parse::<Ipv4Addr>(), end_s.parse::<Ipv4Addr>())
            else {
                return false;
            };
            let pool = nat
                .source_pools
                .entry((*pool_name).to_string())
                .or_default();
            pool.start_ip = Some(start);
            pool.end_ip = Some(end);
            if pool.prefix.is_none() {
                pool.prefix = Ipv4Prefix::new(start, 32).ok();
            }
            true
        }
        [
            "destination",
            "pool",
            pool_name,
            "address",
            addr_tok,
            "port",
            port_s,
        ] => {
            let (Some(pfx), Ok(port)) = (parse_junos_nat_prefix(addr_tok), port_s.parse::<u16>())
            else {
                return false;
            };
            let pool = nat.dest_pools.entry((*pool_name).to_string()).or_default();
            set_nat_pool_prefix(pool, pfx);
            pool.port = Some(port);
            true
        }
        ["destination", "pool", pool_name, "address", "port", port_s] => set_parsed_opt(
            &mut nat
                .dest_pools
                .entry((*pool_name).to_string())
                .or_default()
                .port,
            port_s,
        ),
        [
            dir @ ("source" | "destination"),
            "rule-set",
            rs_name,
            rest @ ..,
        ] => {
            let sets = if *dir == "source" {
                &mut nat.source_rule_sets
            } else {
                &mut nat.dest_rule_sets
            };
            let rs = sets.entry_mut((*rs_name).to_string());
            lower_junos_nat_ruleset_tokens(dir, rest, rs)
        }
        _ => false,
    }
}

pub(super) fn lower_junos_nat_ruleset_tokens(
    dir: &str,
    tokens: &[&str],
    rs: &mut JunosNatRuleSetBuilder,
) -> bool {
    match tokens {
        ["from", "zone" | "interface", scope] => rs.from_scope = Some((*scope).to_string()),
        ["to", "zone" | "interface", scope] => rs.to_scope = Some((*scope).to_string()),
        ["rule", rule_name, rule_rest @ ..] => {
            let rule = rs.rules.entry_mut((*rule_name).to_string());
            match rule_rest {
                ["match", "source-address", addr_tok] => {
                    return parse_junos_nat_prefix(addr_tok).is_some_and(|pfx| {
                        rule.match_src = Some(pfx);
                        true
                    });
                }
                ["match", "destination-address", addr_tok] => {
                    return parse_junos_nat_prefix(addr_tok).is_some_and(|pfx| {
                        rule.match_dst = Some(pfx);
                        true
                    });
                }
                ["match", "destination-port", _] => {}
                ["then", "source-nat", "pool", pool_name] if dir == "source" => {
                    rule.pool_name = Some((*pool_name).to_string());
                }
                ["then", "source-nat", "interface"] if dir == "source" => {
                    rule.interface_overload = true;
                }
                ["then", "destination-nat", "pool", pool_name] if dir == "destination" => {
                    rule.pool_name = Some((*pool_name).to_string());
                }
                _ => return false,
            }
        }
        _ => return false,
    }
    true
}

pub(super) fn finalize_junos_nat(nat: &JunosNatLowerState, model: &mut NeutralConfig) {
    for (name, pool) in nat.source_pools.iter().chain(nat.dest_pools.iter()) {
        if let (Some(start_ip), Some(end_ip)) = (pool.start_ip, pool.end_ip) {
            let prefix_len = pool.prefix.map_or(32, Ipv4Prefix::prefix_len);
            model.security_mut().nat_pools.insert(
                name.clone(),
                NatPool {
                    name: name.clone(),
                    start_ip,
                    end_ip,
                    prefix_len,
                },
            );
        }
    }

    for (direction, sets, pools) in [
        (
            NatDirection::Source,
            &nat.source_rule_sets,
            &nat.source_pools,
        ),
        (
            NatDirection::Destination,
            &nat.dest_rule_sets,
            &nat.dest_pools,
        ),
    ] {
        for (rs_name, rs) in sets.iter_ordered() {
            for (rule_name, rule) in rs.rules.iter_ordered() {
                let is_src = direction == NatDirection::Source;
                if is_src && rule.pool_name.is_none() && !rule.interface_overload {
                    continue;
                }
                if !is_src && rule.pool_name.is_none() {
                    continue;
                }
                let pool = rule.pool_name.as_ref().and_then(|p| pools.get(p));
                let translated_prefix = pool.and_then(|p| p.prefix);
                let kind = if !is_src && translated_prefix.is_some_and(|p| p.prefix_len() == 32) {
                    NatKind::Static
                } else {
                    NatKind::DynamicPool
                };
                let match_prefix = if is_src {
                    rule.match_src.or(rule.match_dst)
                } else {
                    rule.match_dst.or(rule.match_src)
                };
                let interface = if is_src {
                    rs.to_scope.clone().or_else(|| rs.from_scope.clone())
                } else {
                    rs.from_scope.clone().or_else(|| rs.to_scope.clone())
                };
                let mut nr = new_nat_rule(format!("{rs_name}/{rule_name}"), direction, kind, None);
                nr.match_prefix = match_prefix.map(IpPrefix::V4);
                nr.translated_prefix = translated_prefix.map(IpPrefix::V4);
                nr.translated_port = (!is_src).then(|| pool.and_then(|p| p.port)).flatten();
                nr.pool_name.clone_from(&rule.pool_name);
                nr.interface = interface;
                nr.overload = is_src || pool.is_some_and(|p| p.port.is_some());
                model.security_mut().nat_rules.push(nr);
            }
        }
    }
}

pub(super) fn emit_junos_srx_nat(j: &mut JE<'_>, model: &NeutralConfig) -> Result<(), RenderError> {
    for pool in model.nat_pools().into_iter().flat_map(BTreeMap::values) {
        let is_dst = model.nat_rules().iter().any(|r| {
            r.direction == NatDirection::Destination
                && r.pool_name.as_deref() == Some(pool.name.as_str())
        });
        let dir = if is_dst { "destination" } else { "source" };
        if let Ok(pfx) = Ipv4Prefix::new(pool.start_ip, pool.prefix_len) {
            jf!(j, "set security nat {dir} pool {} address {pfx}", pool.name)?;
        }
    }
    for rule in model.nat_rules() {
        let (rs, rname) = rule
            .name
            .split_once('/')
            .unwrap_or(("default", rule.name.as_str()));
        let (dir, scope_dir, match_kw, then_kw) = match rule.direction {
            NatDirection::Source => ("source", "to", "source-address", "source-nat"),
            NatDirection::Destination => (
                "destination",
                "from",
                "destination-address",
                "destination-nat",
            ),
        };
        let rs_base = format!("set security nat {dir} rule-set {rs}");
        j.opt(
            &rs_base,
            &format!("{scope_dir} zone"),
            rule.interface.as_deref(),
        )?;
        let rbase = format!("{rs_base} rule {rname}");
        j.opt(&rbase, &format!("match {match_kw}"), rule.match_prefix)?;
        if let Some(pool_name) = &rule.pool_name {
            jf!(j, "{rbase} then {then_kw} pool {pool_name}")?;
        } else if rule.direction == NatDirection::Source && rule.overload {
            jf!(j, "{rbase} then source-nat interface")?;
        }
    }
    Ok(())
}

pub(super) fn record_srx_excl(
    state: &mut JunosLowerState,
    src_zone: &str,
    dst_zone: &str,
    policy_name: &str,
    is_src: bool,
) {
    let excl = state
        .srx_address_exclusions
        .entry((
            src_zone.to_string(),
            dst_zone.to_string(),
            policy_name.to_string(),
        ))
        .or_default();
    if is_src {
        excl.0 = true;
    } else {
        excl.1 = true;
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn lower_junos_security_extended(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    let (model, state) = (&mut *ctx.model, &mut *ctx.state);
    match rest {
        ["address-book", "global", "address", addr_name, prefix_str] => parse_ip_prefix(prefix_str)
            .is_some_and(|pfx| {
                state
                    .global_address_book
                    .insert((*addr_name).to_string(), pfx);
                true
            }),
        ["policies", "global", "policy", policy_name, tail @ ..] => {
            let entry = state.global_policies.entry_mut((*policy_name).to_string());
            match tail {
                ["match", dir @ ("from-zone" | "to-zone"), z] if !z.eq_ignore_ascii_case("any") => {
                    (if *dir == "from-zone" {
                        &mut entry.src_zones
                    } else {
                        &mut entry.dst_zones
                    })
                    .insert((*z).to_string());
                }
                ["match", "from-zone" | "to-zone", _] | ["then", "count"] => {}
                [
                    "match",
                    dir @ ("source-address" | "destination-address"),
                    addr,
                ] => {
                    (if *dir == "source-address" {
                        &mut entry.src_addrs
                    } else {
                        &mut entry.dst_addrs
                    })
                    .push((*addr).to_string());
                }
                [
                    "match",
                    kw @ ("source-address-excluded" | "destination-address-excluded"),
                ] => {
                    let is_src = *kw == "source-address-excluded";
                    *(if is_src {
                        &mut entry.negate_src_addresses
                    } else {
                        &mut entry.negate_dst_addresses
                    }) = true;
                    record_srx_excl(state, "any", "any", policy_name, is_src);
                }
                ["match", "application", app] => {
                    if !app.eq_ignore_ascii_case("any") {
                        entry.applications.insert((*app).to_string());
                    }
                }
                ["then", "permit", ..] => entry.action = Some(AclAction::Permit),
                ["then", "deny" | "reject", ..] => entry.action = Some(AclAction::Deny),
                ["then", "log", ..] => entry.log = true,
                _ => return false,
            }
            true
        }
        [
            "policies",
            "from-zone",
            src_zone,
            "to-zone",
            dst_zone,
            "policy",
            policy_name,
            tail @ ..,
        ] => match tail {
            [
                "match",
                kw @ ("source-address-excluded" | "destination-address-excluded"),
            ] => {
                record_srx_excl(
                    state,
                    src_zone,
                    dst_zone,
                    policy_name,
                    *kw == "source-address-excluded",
                );
                true
            }
            ["then", act @ ("permit" | "deny" | "reject"), _modifier, ..] => {
                let base = [
                    "policies",
                    "from-zone",
                    *src_zone,
                    "to-zone",
                    *dst_zone,
                    "policy",
                    *policy_name,
                    "then",
                    if *act == "permit" { "permit" } else { "deny" },
                ];
                let _ = crate::firewall_codecs::lower_junos_security_tokens(
                    &base,
                    model,
                    &mut state.firewall,
                );
                false
            }
            ["then", "count"] => false,
            _ => crate::firewall_codecs::lower_junos_security_tokens(
                rest,
                model,
                &mut state.firewall,
            ),
        },
        _ => crate::firewall_codecs::lower_junos_security_tokens(rest, model, &mut state.firewall),
    }
}

pub(super) fn finalize_junos_global_policies(state: &JunosLowerState, model: &mut NeutralConfig) {
    let resolve_addrs = |addrs: &[String]| -> Vec<IpPrefix> {
        addrs
            .iter()
            .filter(|a| !a.eq_ignore_ascii_case("any"))
            .filter_map(|addr| {
                state
                    .global_address_book
                    .get(addr)
                    .copied()
                    .or_else(|| parse_ip_prefix(addr))
            })
            .collect()
    };
    for (policy_name, builder) in state.global_policies.iter_ordered() {
        let mut rule = ZonePolicyRule::new(policy_name, builder.action.unwrap_or(AclAction::Deny))
            .with_stateful(true)
            .with_log(builder.log);
        rule.src_zones.extend(builder.src_zones.iter().cloned());
        rule.dst_zones.extend(builder.dst_zones.iter().cloned());
        let src_pfxs = resolve_addrs(&builder.src_addrs);
        if !src_pfxs.is_empty() {
            rule.extras_mut().src_prefixes = src_pfxs;
        }
        let dst_pfxs = resolve_addrs(&builder.dst_addrs);
        if !dst_pfxs.is_empty() {
            rule.extras_mut().dst_prefixes = dst_pfxs;
        }
        rule.applications = builder.applications.iter().cloned().collect();
        rule.negate_src_addresses = builder.negate_src_addresses;
        rule.negate_dst_addresses = builder.negate_dst_addresses;
        model.security_mut().zone_policies.push(Arc::new(rule));
    }
}

pub(super) fn emit_junos_srx_address_exclusions(
    j: &mut JE<'_>,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for rule in model
        .zone_policies()
        .iter()
        .filter(|r| r.negate_src_addresses || r.negate_dst_addresses)
    {
        for src in zones_or_any(&rule.src_zones) {
            for dst in zones_or_any(&rule.dst_zones) {
                let pfx = format!(
                    "set security policies from-zone {src} to-zone {dst} policy {}",
                    rule.name
                );
                j.flags(
                    &pfx,
                    &[
                        (rule.negate_src_addresses, "match source-address-excluded"),
                        (
                            rule.negate_dst_addresses,
                            "match destination-address-excluded",
                        ),
                    ],
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn apply_junos_srx_address_exclusions(
    exclusions: &BTreeMap<(String, String, String), (bool, bool)>,
    model: &mut NeutralConfig,
) {
    if exclusions.is_empty() {
        return;
    }
    let Some(sec_arc) = model.security.as_mut() else {
        return;
    };
    let sec = Arc::make_mut(sec_arc);
    for rule_arc in &mut sec.zone_policies {
        let mut neg_src = rule_arc.negate_src_addresses;
        let mut neg_dst = rule_arc.negate_dst_addresses;
        for ((from_zone, to_zone, policy_name), &(excl_src, excl_dst)) in exclusions {
            if rule_arc.name != *policy_name {
                continue;
            }
            let src_match = from_zone == "any"
                || rule_arc.src_zones.is_empty()
                || rule_arc.src_zones.contains(from_zone);
            let dst_match = to_zone == "any"
                || rule_arc.dst_zones.is_empty()
                || rule_arc.dst_zones.contains(to_zone);
            if src_match && dst_match {
                neg_src |= excl_src;
                neg_dst |= excl_dst;
            }
        }
        if neg_src != rule_arc.negate_src_addresses || neg_dst != rule_arc.negate_dst_addresses {
            let rule = Arc::make_mut(rule_arc);
            rule.negate_src_addresses = neg_src;
            rule.negate_dst_addresses = neg_dst;
        }
    }
}

// ---------------------------------------------------------------------------
// Batfish Wave 1 Junos helpers (#6187, #8577, #4849, #3437, #5036, #2972,
// #1792, #10400, #6411, #3636, #5986, #6185, #8321, #1607, #1606, #1238,
// #5686, #10488, #6576, #4850, #7950, #2837)
// ---------------------------------------------------------------------------

pub(super) fn apply_junos_app_proto_ports(entry: &mut ServiceObjectEntry, tokens: &[&str]) {
    match tokens {
        ["protocol", proto_s] => {
            set_parsed(&mut entry.protocol, proto_s);
        }
        ["destination-port", port_s] => {
            if let Some(r) = parse_junos_port_range(port_s) {
                entry.dst_ports.push(r);
            }
        }
        ["source-port", port_s] => {
            if let Some(r) = parse_junos_port_range(port_s) {
                entry.src_ports.push(r);
            }
        }
        ["icmp-type", s] => {
            set_parsed_opt(&mut entry.icmp_type, s);
        }
        ["icmp-code", s] => {
            set_parsed_opt(&mut entry.icmp_code, s);
        }
        _ => {}
    }
}

pub(super) fn lower_junos_applications_tokens(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    match rest {
        ["application", app_name, app_rest @ ..] => {
            let app = ctx
                .state
                .applications
                .entry((*app_name).to_string())
                .or_default();
            match app_rest {
                ["term", term_name, term_rest @ ..] => {
                    let entry = app.terms.entry((*term_name).to_string()).or_default();
                    apply_junos_app_proto_ports(entry, term_rest);
                }
                _ => apply_junos_app_proto_ports(&mut app.entry, app_rest),
            }
            false
        }
        [
            "application-set",
            set_name,
            "application" | "application-set",
            member,
        ] => {
            ctx.state
                .application_sets
                .entry((*set_name).to_string())
                .or_default()
                .push((*member).to_string());
            false
        }
        _ => false,
    }
}

pub(super) fn finalize_junos_applications(
    applications: &BTreeMap<String, JunosApplicationBuilder>,
    application_sets: &BTreeMap<String, Vec<String>>,
    model: &mut NeutralConfig,
) {
    for (app_name, app) in applications {
        let mut group = ServiceObjectGroup::new(app_name);
        if app.terms.is_empty() {
            group.entries.push(app.entry.clone());
        } else {
            group.entries.extend(app.terms.values().cloned());
        }
        model
            .security_mut()
            .service_object_groups
            .insert(app_name.clone(), Arc::new(group));
    }
    for (set_name, members) in application_sets {
        let group = ensure_app_group(model, set_name);
        for member in members {
            push_unique(&mut group.members, member.clone());
        }
    }
}
