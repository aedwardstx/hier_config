#[allow(clippy::wildcard_imports)]
use super::*;

/// Parses IOS / EOS / NX-OS / XR `maximum-prefix <limit> [<threshold>] [restart <min>] [warning-only]`
/// tokens (after the `maximum-prefix` keyword).
///
/// Returns `None` if `<limit>` is missing/zero or any trailing token is unrecognized
/// (ensuring unknown modifiers remain in residual rather than being silently dropped).
#[must_use]
pub(crate) fn parse_bgp_maximum_prefix(tokens: &[&str]) -> Option<BgpMaximumPrefix> {
    let (&limit_s, mut rest) = tokens.split_first()?;
    let limit = limit_s.parse::<u32>().ok().filter(|&n| n > 0)?;
    let mut mp = BgpMaximumPrefix::new(limit);
    while !rest.is_empty() {
        match rest {
            ["warning-only", tail @ ..] => {
                mp.warning_only = true;
                rest = tail;
            }
            ["restart", restart_s, tail @ ..] => {
                let restart_mins = restart_s.parse::<u16>().ok().filter(|&m| m > 0)?;
                mp.restart_minutes = Some(restart_mins);
                rest = tail;
            }
            [pct_s, tail @ ..] if mp.threshold_pct.is_none() => {
                let pct = pct_s
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| (1..=100).contains(&p))?;
                mp.threshold_pct = Some(pct);
                rest = tail;
            }
            _ => return None,
        }
    }
    Some(mp)
}

/// Parses Arista EOS `maximum-routes <limit> [warning-limit <val> [percent]] [warning-only]`
/// tokens (after the `maximum-routes` keyword), allowing `limit == 0` (unlimited in EOS).
#[must_use]
pub(crate) fn parse_eos_bgp_maximum_routes(tokens: &[&str]) -> Option<BgpMaximumPrefix> {
    let (&limit_s, mut rest) = tokens.split_first()?;
    let limit = limit_s.parse::<u32>().ok()?;
    let mut mp = BgpMaximumPrefix::new(limit);
    while !rest.is_empty() {
        match rest {
            ["warning-only", tail @ ..] => {
                mp.warning_only = true;
                rest = tail;
            }
            ["warning-limit", val_s, "percent", tail @ ..] => {
                let pct = val_s
                    .parse::<u8>()
                    .ok()
                    .filter(|&p| (1..=100).contains(&p))?;
                mp.threshold_pct = Some(pct);
                rest = tail;
            }
            ["warning-limit", val_s, tail @ ..] => {
                let _count = val_s.parse::<u32>().ok()?;
                rest = tail;
            }
            _ => return None,
        }
    }
    Some(mp)
}

/// Formats a [`BgpMaximumPrefix`] as a canonical IOS / EOS / NX-OS / XR
/// `maximum-prefix ...` command (without the leading `neighbor <peer>` prefix).
#[must_use]
pub(crate) fn format_bgp_maximum_prefix(mp: BgpMaximumPrefix) -> String {
    let mut out = format!("maximum-prefix {}", mp.limit);
    if let Some(pct) = mp.threshold_pct {
        let _ = write!(out, " {pct}");
    }
    if let Some(mins) = mp.restart_minutes {
        let _ = write!(out, " restart {mins}");
    }
    if mp.warning_only {
        out.push_str(" warning-only");
    }
    out
}

fn parse_remove_private_as_flags(rest: &[&str]) -> Option<(bool, bool)> {
    let mut all = false;
    let mut replace_as = false;
    for tok in rest {
        match *tok {
            "all" => all = true,
            "replace-as" => replace_as = true,
            _ => return None,
        }
    }
    Some((all, replace_as))
}

/// Lowers `neighbor <peer_ip|pg_name> <tail...>` for Cisco IOS or Arista EOS.
pub(crate) fn lower_bgp_neighbor_line(
    rest: &str,
    dialect: IosDialect,
    proc: &mut BgpProcess,
) -> bool {
    let Some((peer_s, tail)) = rest.split_once(char::is_whitespace) else {
        return false;
    };
    let tail = tail.trim();
    if let Ok(peer_ip) = peer_s.parse::<IpAddr>() {
        if let Some(desc) = tail.strip_prefix("description ") {
            proc.neighbors
                .entry(peer_ip)
                .or_insert_with(|| BgpNeighbor::new(peer_ip))
                .description = Some(desc.trim().to_string());
            return true;
        }
        let tokens: Vec<&str> = tail.split_whitespace().collect();
        return apply_bgp_neighbor_tokens(peer_ip, &tokens, dialect, proc);
    }
    if let Some(desc) = tail.strip_prefix("description ") {
        proc.peer_groups
            .entry(peer_s.to_string())
            .or_insert_with(|| BgpPeerGroup::new(peer_s))
            .description = Some(desc.trim().to_string());
        return true;
    }
    let tokens: Vec<&str> = tail.split_whitespace().collect();
    apply_bgp_peer_group_tokens(peer_s, &tokens, dialect, proc)
}

/// Applies `neighbor <peer_ip> <tokens...>` attributes for Cisco IOS, Arista EOS, or Aruba AOS-CX.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn apply_bgp_neighbor_tokens(
    peer_ip: IpAddr,
    tokens: &[&str],
    dialect: IosDialect,
    proc: &mut BgpProcess,
) -> bool {
    let nbr = proc
        .neighbors
        .entry(peer_ip)
        .or_insert_with(|| BgpNeighbor::new(peer_ip));
    match tokens {
        ["peer-group", pg_name] if dialect != IosDialect::ArubaAoscx => {
            nbr.peer_group = Some((*pg_name).to_string());
            return true;
        }
        ["peer", "group", pg_name] if dialect == IosDialect::AristaEos => {
            nbr.peer_group = Some((*pg_name).to_string());
            return true;
        }
        ["activate"] => {
            nbr.activated = Some(true);
            return true;
        }
        ["import-localpref", lp_s] if dialect == IosDialect::AristaEos => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                let synth = format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}");
                if nbr.import_policy.is_none() {
                    nbr.import_policy = Some(synth);
                } else if !nbr.import_policy_chain.contains(&synth) {
                    nbr.import_policy_chain.push(synth);
                }
                return true;
            }
            return false;
        }
        _ => {}
    }
    apply_bgp_peer_common!(nbr, tokens, dialect)
}

/// Applies `neighbor <pg_name> <tokens...>` attributes for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn apply_bgp_peer_group_tokens(
    pg_name: &str,
    tokens: &[&str],
    dialect: IosDialect,
    proc: &mut BgpProcess,
) -> bool {
    if tokens == ["peer-group"] || (dialect == IosDialect::AristaEos && tokens == ["peer", "group"])
    {
        proc.peer_groups
            .entry(pg_name.to_string())
            .or_insert_with(|| BgpPeerGroup::new(pg_name));
        return true;
    }
    let pg = proc
        .peer_groups
        .entry(pg_name.to_string())
        .or_insert_with(|| BgpPeerGroup::new(pg_name));
    match tokens {
        ["activate"] => return true,
        ["import-localpref", lp_s] if dialect == IosDialect::AristaEos => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                pg.import_policy = Some(format!("{EOS_IMPORT_LOCALPREF_PREFIX}{lp}"));
                return true;
            }
            return false;
        }
        _ => {}
    }
    apply_bgp_peer_common!(pg, tokens, dialect)
}

macro_rules! apply_bgp_peer_common {
    ($peer:expr, $tokens:expr, $dialect:expr) => {{
        let canon_iface = |raw: &str| match $dialect {
            IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
            IosDialect::ArubaAoscx => raw.to_string(),
            _ => canonicalize_interface_name(raw),
        };
        match $tokens {
            ["remote-as", asn_s] => asn_s.parse::<u32>().is_ok_and(|asn| {
                $peer.remote_as = Some(asn);
                true
            }),
            ["update-source", iface] => {
                $peer.update_source = Some(canon_iface(iface));
                true
            }
            ["update-source", kind, num] if $dialect == IosDialect::AristaEos => {
                $peer.update_source = Some(canon_iface(&format!("{kind}{num}")));
                true
            }
            ["ebgp-multihop"] => {
                $peer.ebgp_multihop = Some(255);
                true
            }
            ["ebgp-multihop", ttl_s] => ttl_s.parse::<u8>().is_ok_and(|ttl| {
                $peer.ebgp_multihop = Some(ttl);
                true
            }),
            ["password", pw] => {
                $peer.password = Some(SecretValue::new(*pw));
                true
            }
            ["password", enc @ ("0" | "7"), pw] => {
                let stored = if *enc == "0" {
                    (*pw).to_string()
                } else {
                    format!("{enc} {pw}")
                };
                $peer.password = Some(SecretValue::new(stored));
                true
            }
            ["route-map", rm_name, dir @ ("in" | "out")] => {
                if *dir == "in" {
                    $peer.import_policy = Some((*rm_name).to_string());
                } else {
                    $peer.export_policy = Some((*rm_name).to_string());
                }
                true
            }
            ["next-hop-self"] => {
                $peer.next_hop_self = true;
                true
            }
            ["next-hop-self", "all"] if $dialect == IosDialect::AristaEos => {
                $peer.next_hop_self = true;
                true
            }
            ["route-reflector-client"] => {
                $peer.route_reflector_client = true;
                true
            }
            ["send-community", rest @ ..]
                if $dialect == IosDialect::ArubaAoscx
                    || ($dialect == IosDialect::AristaEos
                        && rest
                            .iter()
                            .all(|t| matches!(*t, "standard" | "extended" | "large" | "both")))
                    || ($dialect != IosDialect::AristaEos
                        && matches!(rest, [] | ["standard" | "both" | "extended"])) =>
            {
                $peer.send_community = true;
                true
            }
            ["default-originate"] => {
                $peer.default_originate = true;
                true
            }
            ["default-originate", "route-map", rm_name] => {
                $peer.default_originate = true;
                $peer.default_originate_route_map = Some((*rm_name).to_string());
                true
            }
            ["additional-paths" | "add-path", "send"] => {
                $peer.add_path_send = true;
                true
            }
            ["additional-paths" | "add-path", "receive"] => {
                $peer.add_path_receive = true;
                true
            }
            ["additional-paths" | "add-path", "send", "receive"]
            | ["additional-paths" | "add-path", "receive", "send"] => {
                $peer.add_path_send = true;
                $peer.add_path_receive = true;
                true
            }
            ["local-as", asn_s, rest @ ..] => asn_s.parse::<u32>().is_ok_and(|asn| {
                $peer.local_as = Some(asn);
                for &tok in rest {
                    if tok == "no-prepend" {
                        $peer.local_as_no_prepend = true;
                    } else if tok == "replace-as" {
                        $peer.local_as_replace_as = true;
                    }
                }
                true
            }),
            ["allowas-in"] => {
                $peer.allowas_in = Some(3);
                true
            }
            ["allowas-in", count_s] => count_s.parse::<u8>().is_ok_and(|c| {
                $peer.allowas_in = Some(c);
                true
            }),
            ["as-override"] => {
                $peer.as_override = true;
                true
            }
            ["maximum-prefix", rest @ ..] => crate::ios_family::parse_bgp_maximum_prefix(rest)
                .is_some_and(|mp| {
                    $peer.maximum_prefix = Some(mp);
                    true
                }),
            ["maximum-routes", rest @ ..] if $dialect == IosDialect::AristaEos => {
                crate::ios_family::parse_eos_bgp_maximum_routes(rest).is_some_and(|mp| {
                    $peer.maximum_prefix = Some(mp);
                    true
                })
            }
            ["remove-private-as" | "remove-private-AS", rest @ ..] => {
                if $dialect == IosDialect::AristaEos {
                    if rest.is_empty() {
                        $peer.remove_private_as = true;
                        true
                    } else {
                        false
                    }
                } else if let Some((all, replace_as)) = parse_remove_private_as_flags(rest) {
                    $peer.remove_private_as = true;
                    $peer.remove_private_as_all |= all;
                    $peer.remove_private_as_replace_as |= replace_as;
                    true
                } else {
                    false
                }
            }
            ["filter-list", list_name, dir @ ("in" | "out")]
                if $dialect != IosDialect::AristaEos =>
            {
                if *dir == "in" {
                    $peer.filter_list_in = Some((*list_name).to_string());
                } else {
                    $peer.filter_list_out = Some((*list_name).to_string());
                }
                true
            }
            [
                "advertise-map",
                adv_map,
                kind @ ("exist-map" | "non-exist-map"),
                cond_map,
            ] if $dialect != IosDialect::AristaEos => {
                $peer
                    .conditional_advertisements
                    .push(BgpConditionalAdvertisement {
                        advertise_map: (*adv_map).to_string(),
                        condition_map: (*cond_map).to_string(),
                        advertise_when_exists: *kind == "exist-map",
                    });
                true
            }
            ["weight", w_s] => w_s.parse::<u32>().is_ok_and(|w| {
                $peer.weight = Some(w);
                true
            }),
            ["distribute-list", acl_name, dir @ ("in" | "out")] => {
                if *dir == "in" {
                    $peer.distribute_list_in = Some((*acl_name).to_string());
                } else {
                    $peer.distribute_list_out = Some((*acl_name).to_string());
                }
                true
            }
            ["capability", "extended-nexthop"] | ["extended-nexthop"] => {
                $peer.extended_nexthop = true;
                true
            }
            ["next-hop-v6"] if $dialect == IosDialect::AristaEos => {
                $peer.extended_nexthop = true;
                true
            }
            ["shutdown"] => {
                $peer.enabled = Some(false);
                true
            }
            _ => false,
        }
    }};
}
use apply_bgp_peer_common;

macro_rules! emit_bgp_peer_body {
    ($tree:expr, $parent_id:expr, $label:expr, $peer:expr, $pg:expr, $dialect:expr, $dedup:expr, $is_neighbor:expr) => {{
        let pg_opt: Option<&BgpPeerGroup> = $pg;
        let is_eos = $dialect == IosDialect::AristaEos;
        let mut emit_n = |suffix: &str| -> Result<(), RenderError> {
            add_line(
                $tree,
                $parent_id,
                &format!("neighbor {} {suffix}", $label),
                $dedup,
            )?;
            Ok(())
        };
        macro_rules! opt_copy {
            ($field:ident, $fmt:expr) => {
                if let Some(v) = $peer.$field
                    && pg_opt.and_then(|g| g.$field) != Some(v)
                {
                    emit_n(&format!($fmt, v))?;
                }
            };
        }
        macro_rules! opt_str {
            ($field:ident, $fmt:expr) => {
                if let Some(v) = &$peer.$field
                    && pg_opt.and_then(|g| g.$field.as_deref()) != Some(v.as_str())
                {
                    emit_n(&format!($fmt, v))?;
                }
            };
        }
        opt_copy!(remote_as, "remote-as {}");
        opt_str!(description, "description {}");
        opt_str!(update_source, "update-source {}");
        opt_copy!(ebgp_multihop, "ebgp-multihop {}");
        if let Some(pw) = &$peer.password
            && pg_opt.and_then(|g| g.password.as_ref()) != Some(pw)
        {
            emit_n(&format!("password {}", pw.reveal()))?;
        }
        if let Some(rm) = &$peer.import_policy
            && pg_opt.and_then(|g| g.import_policy.as_deref()) != Some(rm.as_str())
        {
            if is_eos && let Some(lp) = rm.strip_prefix(EOS_IMPORT_LOCALPREF_PREFIX) {
                emit_n(&format!("import-localpref {lp}"))?;
            } else {
                emit_n(&format!("route-map {rm} in"))?;
            }
        }
        opt_str!(export_policy, "route-map {} out");
        for (flag, pg_flag, kw) in [
            (
                $peer.next_hop_self,
                pg_opt.is_some_and(|g| g.next_hop_self),
                "next-hop-self",
            ),
            (
                $peer.route_reflector_client,
                pg_opt.is_some_and(|g| g.route_reflector_client),
                "route-reflector-client",
            ),
            (
                $peer.send_community,
                pg_opt.is_some_and(|g| g.send_community),
                "send-community",
            ),
        ] {
            if flag && !pg_flag {
                emit_n(kw)?;
            }
        }
        if $peer.default_originate
            && (!pg_opt.is_some_and(|g| g.default_originate)
                || pg_opt.and_then(|g| g.default_originate_route_map.as_deref())
                    != $peer.default_originate_route_map.as_deref())
        {
            match &$peer.default_originate_route_map {
                Some(rm) => emit_n(&format!("default-originate route-map {rm}"))?,
                None => emit_n("default-originate")?,
            }
        }
        match (
            $peer.add_path_send && !pg_opt.is_some_and(|g| g.add_path_send),
            $peer.add_path_receive && !pg_opt.is_some_and(|g| g.add_path_receive),
        ) {
            (true, true) => emit_n("additional-paths send receive")?,
            (true, false) => emit_n("additional-paths send")?,
            (false, true) => emit_n("additional-paths receive")?,
            (false, false) => {}
        }
        if let Some(las) = $peer.local_as
            && pg_opt.and_then(|g| g.local_as) != Some(las)
        {
            let mut s = format!("local-as {las}");
            if $peer.local_as_no_prepend {
                s.push_str(" no-prepend");
            }
            if $peer.local_as_replace_as {
                s.push_str(" replace-as");
            }
            emit_n(&s)?;
        }
        opt_copy!(allowas_in, "allowas-in {}");
        if $peer.as_override && !pg_opt.is_some_and(|g| g.as_override) {
            emit_n("as-override")?;
        }
        if let Some(mp) = $peer.maximum_prefix
            && pg_opt.and_then(|g| g.maximum_prefix) != Some(mp)
        {
            if is_eos && mp.limit == 0 {
                let mut out = String::from("maximum-routes 0");
                if let Some(pct) = mp.threshold_pct {
                    let _ = std::fmt::Write::write_fmt(
                        &mut out,
                        format_args!(" warning-limit {pct} percent"),
                    );
                }
                if mp.warning_only {
                    out.push_str(" warning-only");
                }
                emit_n(&out)?;
            } else {
                emit_n(&crate::ios_family::format_bgp_maximum_prefix(mp))?;
            }
        }
        if is_eos
            && $is_neighbor
            && $peer.extended_nexthop
            && !pg_opt.is_some_and(|g| g.extended_nexthop)
        {
            emit_n("capability extended-nexthop")?;
        }
        if is_eos {
            if $peer.remove_private_as && !pg_opt.is_some_and(|g| g.remove_private_as) {
                emit_n("remove-private-as")?;
            }
        } else {
            let rpa_any = $peer.remove_private_as
                || $peer.remove_private_as_all
                || $peer.remove_private_as_replace_as;
            let pg_rpa_matches = pg_opt.is_some_and(|g| {
                g.remove_private_as == $peer.remove_private_as
                    && g.remove_private_as_all == $peer.remove_private_as_all
                    && g.remove_private_as_replace_as == $peer.remove_private_as_replace_as
            });
            if rpa_any && !pg_rpa_matches {
                let mut s = String::from("remove-private-as");
                if $peer.remove_private_as_all {
                    s.push_str(" all");
                }
                if $peer.remove_private_as_replace_as {
                    s.push_str(" replace-as");
                }
                emit_n(&s)?;
            }
            opt_str!(filter_list_in, "filter-list {} in");
            opt_str!(filter_list_out, "filter-list {} out");
            for cond in &$peer.conditional_advertisements {
                if pg_opt.is_some_and(|g| g.conditional_advertisements.contains(cond)) {
                    continue;
                }
                let kind = if cond.advertise_when_exists {
                    "exist-map"
                } else {
                    "non-exist-map"
                };
                emit_n(&format!(
                    "advertise-map {} {kind} {}",
                    cond.advertise_map, cond.condition_map
                ))?;
            }
        }
        opt_copy!(weight, "weight {}");
        opt_str!(distribute_list_in, "distribute-list {} in");
        opt_str!(distribute_list_out, "distribute-list {} out");
        if !(is_eos && $is_neighbor)
            && $peer.extended_nexthop
            && !pg_opt.is_some_and(|g| g.extended_nexthop)
        {
            emit_n("capability extended-nexthop")?;
        }
    }};
}

/// Emits shared BGP process-level knobs (router-id, confederation, listen ranges,
/// bestpath, injections, maxas-limit, default local-preference, distance).
#[allow(clippy::cognitive_complexity)]
pub(crate) fn emit_bgp_process_knobs(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    let is_arista = dialect == IosDialect::AristaEos;
    let is_nxos = dialect == IosDialect::CiscoNxos;
    let mut e = Emitter::new(tree, is_ios);
    e.opt(
        parent_id,
        proc.router_id,
        if is_ios || dialect == IosDialect::ArubaAoscx {
            "bgp router-id"
        } else {
            "router-id"
        },
    )?;
    e.opt(
        parent_id,
        proc.confederation_id,
        if is_nxos {
            "confederation identifier"
        } else {
            "bgp confederation identifier"
        },
    )?;
    if !proc.confederation_peers.is_empty() {
        let kw = if is_nxos {
            "confederation peers"
        } else {
            "bgp confederation peers"
        };
        e.line(
            parent_id,
            &format!("{kw} {}", join_display(&proc.confederation_peers)),
        )?;
    }
    if is_nxos {
        e.flag(
            parent_id,
            proc.multipath_relax,
            "bestpath as-path multipath-relax",
        )?;
        return emit_bgp_nxos_med_and_lp(e.tree, parent_id, proc);
    }
    for dyn_range in &proc.dynamic_peer_ranges {
        e.line(
            parent_id,
            &format!(
                "bgp listen range {} peer-group {}",
                dyn_range.listen_range, dyn_range.peer_group
            ),
        )?;
    }
    e.flags(
        parent_id,
        &[
            (proc.multipath_relax, "bgp bestpath as-path multipath-relax"),
            (
                proc.bestpath_med_missing_as_worst,
                "bgp bestpath med missing-as-worst",
            ),
            (proc.deterministic_med, "bgp deterministic-med"),
            (proc.always_compare_med, "bgp always-compare-med"),
            (is_ios && proc.auto_summary, "auto-summary"),
            (
                is_arista && proc.update_wait_for_convergence,
                "update wait-for-convergence",
            ),
            (is_arista && proc.update_wait_install, "update wait-install"),
        ],
    )?;
    if is_ios {
        for inj in &proc.conditional_injections {
            let suffix = if inj.copy_attributes {
                " copy-attributes"
            } else {
                ""
            };
            e.line(
                parent_id,
                &format!(
                    "bgp inject-map {} exist-map {}{suffix}",
                    inj.inject_map, inj.exist_map
                ),
            )?;
        }
        e.flag(
            parent_id,
            proc.redistribute_internal,
            "bgp redistribute-internal",
        )?;
        e.opt(parent_id, proc.maxas_limit, "bgp maxas-limit")?;
    }
    e.opt(
        parent_id,
        proc.default_local_preference,
        "bgp default local-preference",
    )?;
    emit_bgp_distance(e.tree, parent_id, proc, dialect)
}

/// Emits NX-OS BGP MED bestpath knobs and default local-preference.
pub(crate) fn emit_bgp_nxos_med_and_lp(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, false);
    e.flags(
        parent_id,
        &[
            (
                proc.bestpath_med_missing_as_worst,
                "bestpath med missing-as-worst",
            ),
            (proc.deterministic_med, "bestpath med deterministic"),
            (proc.always_compare_med, "bestpath med always-compare-med"),
        ],
    )?;
    e.opt(
        parent_id,
        proc.default_local_preference,
        "default-local-preference",
    )
}

/// Emits `distance [bgp] <ebgp> <ibgp> <local>` when any BGP distance override is set.
pub(crate) fn emit_bgp_distance(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    if proc.distance_ebgp.is_some() || proc.distance_ibgp.is_some() || proc.distance_local.is_some()
    {
        let (ebgp, ibgp, local) = (
            proc.distance_ebgp.unwrap_or(20),
            proc.distance_ibgp.unwrap_or(200),
            proc.distance_local.unwrap_or(200),
        );
        let kw = if dialect == IosDialect::CiscoNxos {
            "distance"
        } else {
            "distance bgp"
        };
        add_line(
            tree,
            parent_id,
            &format!("{kw} {ebgp} {ibgp} {local}"),
            dialect == IosDialect::CiscoIos,
        )?;
    }
    Ok(())
}

/// Emits BGP `maximum-paths` statements for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_bgp_maximum_paths(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, dedup);
    let mp = proc
        .maximum_paths
        .or(if dedup { proc.maximum_paths_ebgp } else { None });
    e.opt(parent_id, mp, "maximum-paths")?;
    if dialect != IosDialect::ArubaAoscx {
        e.opt(parent_id, proc.maximum_paths_ibgp, "maximum-paths ibgp")?;
        e.opt(parent_id, proc.maximum_paths_eibgp, "maximum-paths eibgp")?;
    }
    Ok(())
}

/// Emits BGP `network` statements for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_bgp_networks(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    for prefix in &proc.networks {
        let rm_suffix = if dialect == IosDialect::ArubaAoscx {
            String::new()
        } else {
            proc.network_policies
                .get(prefix)
                .map_or_else(String::new, |rm| format!(" route-map {rm}"))
        };
        let line = match (is_ios, prefix) {
            (true, IpPrefix::V4(v4)) => {
                let c = v4.canonical();
                format!("network {} mask {}{rm_suffix}", c.addr(), c.mask())
            }
            _ => format!("network {prefix}{rm_suffix}"),
        };
        add_line(tree, parent_id, &line, is_ios)?;
    }
    Ok(())
}

/// Emits BGP `aggregate-address` statements for IOS, EOS, or AOS-CX.
pub(crate) fn emit_bgp_aggregates(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let is_ios = dialect == IosDialect::CiscoIos;
    for agg in &proc.aggregates {
        let mut line = match (is_ios, agg.prefix) {
            (true, IpPrefix::V4(v4)) => {
                let c = v4.canonical();
                format!("aggregate-address {} {}", c.addr(), c.mask())
            }
            _ => format!("aggregate-address {}", agg.prefix),
        };
        if agg.summary_only {
            line.push_str(" summary-only");
        }
        if dialect == IosDialect::AristaEos && proc.advertise_only_aggregates.contains(&agg.prefix)
        {
            line.push_str(" advertise-only");
        }
        add_line(tree, parent_id, &line, is_ios)?;
    }
    Ok(())
}

/// Emits BGP `redistribute <proto> [route-map <rm>]` statements across IOS-family dialects.
pub(crate) fn emit_bgp_redistributions(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    dialect: IosDialect,
    default_ospf_id: Option<&str>,
    default_eigrp_asn: Option<u32>,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let connected_kw = if dialect == IosDialect::CiscoNxos {
        "direct"
    } else {
        "connected"
    };
    let ospf_kw = default_ospf_id.map_or_else(|| "ospf".to_string(), |id| format!("ospf {id}"));
    let eigrp_kw = default_eigrp_asn.map(|asn| format!("eigrp {asn}"));
    let entries: [(bool, &str, Option<&String>); 5] = [
        (
            proc.redistribute_connected,
            connected_kw,
            proc.redistribute_connected_policy.as_ref(),
        ),
        (
            proc.redistribute_static,
            "static",
            proc.redistribute_static_policy.as_ref(),
        ),
        (
            proc.redistribute_ospf,
            &ospf_kw,
            proc.redistribute_ospf_policy.as_ref(),
        ),
        (
            dialect != IosDialect::ArubaAoscx && proc.redistribute_rip,
            "rip",
            proc.redistribute_rip_policy.as_ref(),
        ),
        (
            eigrp_kw.is_some() && proc.redistribute_eigrp,
            eigrp_kw.as_deref().unwrap_or(""),
            proc.redistribute_eigrp_policy.as_ref(),
        ),
    ];
    for (enabled, proto, policy) in entries {
        if enabled {
            let line = match policy {
                Some(rm) => format!("redistribute {proto} route-map {rm}"),
                None => format!("redistribute {proto}"),
            };
            add_line(tree, parent_id, &line, dedup)?;
        }
    }
    Ok(())
}

/// Emits a BGP peer-group for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn emit_bgp_peer_group(
    tree: &mut Tree,
    parent_id: NodeId,
    pg: &BgpPeerGroup,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let kw = if dialect == IosDialect::AristaEos {
        "peer group"
    } else {
        "peer-group"
    };
    let name = &pg.name;
    add_line(tree, parent_id, &format!("neighbor {name} {kw}"), dedup)?;
    emit_bgp_peer_body!(tree, parent_id, name, pg, None, dialect, dedup, false);
    if !pg.is_enabled() {
        add_line(tree, parent_id, &format!("neighbor {name} shutdown"), dedup)?;
    }
    Ok(())
}

/// Emits a BGP neighbor (skipping attributes inherited from `pg`) for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn emit_bgp_neighbor(
    tree: &mut Tree,
    parent_id: NodeId,
    nbr: &BgpNeighbor,
    pg: Option<&BgpPeerGroup>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let kw = if dialect == IosDialect::AristaEos {
        "peer group"
    } else {
        "peer-group"
    };
    let ip = nbr.peer_ip;
    if let Some(group_name) = &nbr.peer_group {
        add_line(
            tree,
            parent_id,
            &format!("neighbor {ip} {kw} {group_name}"),
            dedup,
        )?;
    }
    emit_bgp_peer_body!(tree, parent_id, ip, nbr, pg, dialect, dedup, true);
    if nbr.activated == Some(true) {
        add_line(tree, parent_id, &format!("neighbor {ip} activate"), dedup)?;
    }
    if !nbr.is_enabled() && pg.is_none_or(BgpPeerGroup::is_enabled) {
        add_line(tree, parent_id, &format!("neighbor {ip} shutdown"), dedup)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Interface name canonicalization, access-group, tracks, static route helpers
// ---------------------------------------------------------------------------

/// Parses space-separated confederation peer ASNs (including `a-b` ranges) into `out`.
pub(crate) fn parse_confederation_peers(peers_s: &str, out: &mut Vec<u32>) -> bool {
    let mut asns = Vec::new();
    for tok in peers_s.split_whitespace() {
        if let Some((a_s, b_s)) = tok.split_once('-')
            && let (Ok(a), Ok(b)) = (a_s.parse::<u32>(), b_s.parse::<u32>())
            && a <= b
            && b.saturating_sub(a) <= 4096
        {
            asns.extend(a..=b);
        } else if let Ok(asn) = tok.parse::<u32>() {
            asns.push(asn);
        } else {
            return false;
        }
    }
    if asns.is_empty() {
        return false;
    }
    for asn in asns {
        if !out.contains(&asn) {
            out.push(asn);
        }
    }
    true
}

/// Lowers a child line of `router bgp` (or its IPv4 unicast AF / VRF) for IOS or EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn lower_bgp_child(
    child: &str,
    dialect: IosDialect,
    proc: &mut BgpProcess,
    neighbor_hook: BgpSubLineHook,
    redistribute_hook: Option<BgpSubLineHook>,
) -> bool {
    if let Some(rid) = strip_parse::<Ipv4Addr>(child, "bgp router-id ")
        .or_else(|| strip_parse::<Ipv4Addr>(child, "router-id "))
    {
        proc.router_id = Some(rid);
        return true;
    }
    if let Some(cid) = strip_parse::<u32>(child, "bgp confederation identifier ") {
        proc.confederation_id = Some(cid);
        return true;
    }
    if let Some(peers_s) = child.strip_prefix("bgp confederation peers ")
        && parse_confederation_peers(peers_s, &mut proc.confederation_peers)
    {
        return true;
    }
    if let Some(rest) = child.strip_prefix("bgp listen range ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let parsed = match tokens.as_slice() {
            [pfx, "peer-group", pg, tail @ ..] => Some((*pfx, *pg, tail, true)),
            [pfx, "peer", "group", pg, tail @ ..] if dialect == IosDialect::AristaEos => {
                Some((*pfx, *pg, tail, false))
            }
            _ => None,
        };
        if let Some((prefix_s, pg_name, tail, strict_ios_tail)) = parsed
            && let Ok(listen_range) = prefix_s.parse::<IpPrefix>()
        {
            if let ["remote-as", asn_s, ..] = tail
                && let Ok(asn) = asn_s.parse::<u32>()
            {
                proc.peer_groups
                    .entry(pg_name.to_string())
                    .or_insert_with(|| BgpPeerGroup::new(pg_name))
                    .remote_as = Some(asn);
            } else if strict_ios_tail && dialect == IosDialect::CiscoIos && !tail.is_empty() {
                return false;
            }
            proc.dynamic_peer_ranges.push(BgpDynamicPeerRange {
                listen_range,
                peer_group: pg_name.to_string(),
            });
            return true;
        }
    }
    let (negated, base) = child
        .strip_prefix("no ")
        .map_or((false, child), |b| (true, b));
    let bool_val = !negated;
    match base {
        "bgp bestpath as-path multipath-relax" => {
            proc.multipath_relax = bool_val;
            return true;
        }
        "bgp bestpath med missing-as-worst" => {
            proc.bestpath_med_missing_as_worst = bool_val;
            return true;
        }
        "bgp deterministic-med" => {
            proc.deterministic_med = bool_val;
            return true;
        }
        "bgp always-compare-med" => {
            proc.always_compare_med = bool_val;
            return true;
        }
        "auto-summary" if dialect == IosDialect::CiscoIos => {
            proc.auto_summary = bool_val;
            return true;
        }
        "bgp redistribute-internal" if dialect == IosDialect::CiscoIos => {
            proc.redistribute_internal = bool_val;
            return true;
        }
        "update wait-for-convergence" if dialect == IosDialect::AristaEos => {
            proc.update_wait_for_convergence = bool_val;
            return true;
        }
        "update wait-install" if dialect == IosDialect::AristaEos => {
            proc.update_wait_install = bool_val;
            return true;
        }
        _ => {}
    }
    if dialect == IosDialect::CiscoIos {
        if let Some(rest) = child.strip_prefix("bgp inject-map ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if let [inject_map, "exist-map", exist_map]
            | [inject_map, "exist-map", exist_map, "copy-attributes"] = tokens.as_slice()
            {
                proc.conditional_injections.push(BgpConditionalInjection {
                    inject_map: (*inject_map).to_string(),
                    exist_map: (*exist_map).to_string(),
                    copy_attributes: tokens.len() == 4,
                });
                return true;
            }
        }
        if let Some(limit) = strip_parse::<u32>(child, "bgp maxas-limit ") {
            proc.maxas_limit = Some(limit);
            return true;
        }
    }
    if let Some(lp) = strip_parse::<u32>(child, "bgp default local-preference ") {
        proc.default_local_preference = Some(lp);
        return true;
    }
    if let Some(rest) = child.strip_prefix("distance bgp ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [e_s, i_s, l_s] = tokens.as_slice()
            && let (Ok(e), Ok(i), Ok(l)) = (e_s.parse(), i_s.parse(), l_s.parse())
        {
            proc.distance_ebgp = Some(e);
            proc.distance_ibgp = Some(i);
            proc.distance_local = Some(l);
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("neighbor ") {
        return neighbor_hook(rest, proc);
    }
    if let Some(rest) = child.strip_prefix("network ") {
        return lower_bgp_network_line(rest, dialect, proc);
    }
    if let Some(rest) = child.strip_prefix("aggregate-address ") {
        return lower_bgp_aggregate_line(rest, dialect, proc);
    }
    if let Some(rest) = child.strip_prefix("maximum-paths ") {
        return lower_bgp_max_paths_line(rest, dialect, proc);
    }
    if let Some(rest) = child.strip_prefix("redistribute ") {
        return redistribute_hook.unwrap_or(lower_bgp_redistribute_basic)(rest, proc);
    }
    false
}

fn lower_bgp_network_line(rest: &str, dialect: IosDialect, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (prefix_opt, rm_opt) = match tokens.as_slice() {
        [ip_s, "mask", mask_s] | [ip_s, "mask", mask_s, "route-map", _] => {
            let pfx = ip_s
                .parse::<Ipv4Addr>()
                .ok()
                .zip(mask_s.parse::<Ipv4Addr>().ok())
                .and_then(|(ip, mask)| {
                    mask_to_prefix_len(mask)
                        .and_then(|len| Ipv4Prefix::new(ip, len).ok())
                        .map(|p| IpPrefix::V4(p.canonical()))
                });
            (pfx, tokens.get(4).copied())
        }
        [cidr] | [cidr, "route-map", _] => {
            let pfx = cidr
                .parse::<IpPrefix>()
                .ok()
                .map(IpPrefix::canonical)
                .or_else(|| {
                    if dialect != IosDialect::CiscoIos {
                        return None;
                    }
                    let ip = cidr.parse::<Ipv4Addr>().ok()?;
                    let len = match ip.octets()[0] {
                        0..=127 => 8,
                        128..=191 => 16,
                        _ => 24,
                    };
                    Ipv4Prefix::new(ip, len)
                        .ok()
                        .map(|p| IpPrefix::V4(p.canonical()))
                });
            (pfx, tokens.get(2).copied())
        }
        _ => return false,
    };
    let Some(canon) = prefix_opt else {
        return false;
    };
    proc.networks.push(canon);
    if let Some(rm) = rm_opt {
        proc.network_policies.insert(canon, rm.to_string());
    }
    true
}

fn lower_bgp_aggregate_line(rest: &str, dialect: IosDialect, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let push_agg = |bgp: &mut BgpProcess, prefix: IpPrefix, summary_only: bool| {
        bgp.aggregates.push(BgpAggregate {
            prefix,
            summary_only,
            aggregator: None,
            attribute_policy: None,
        });
    };
    match tokens.as_slice() {
        [cidr] | [cidr, "summary-only"] => cidr.parse::<IpPrefix>().is_ok_and(|prefix| {
            push_agg(proc, prefix, tokens.len() == 2);
            true
        }),
        [cidr, tail @ ..]
            if dialect == IosDialect::AristaEos && tail.contains(&"advertise-only") =>
        {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            let canon = prefix.canonical();
            let summary_only = tail.contains(&"summary-only");
            if let Some(existing) = proc.aggregates.iter_mut().find(|a| a.prefix == canon) {
                existing.summary_only |= summary_only;
            } else {
                push_agg(proc, canon, summary_only);
            }
            proc.advertise_only_aggregates.insert(canon);
            tail.iter()
                .all(|t| matches!(*t, "advertise-only" | "summary-only"))
        }
        [ip_s, mask_s] | [ip_s, mask_s, "summary-only"] if dialect == IosDialect::CiscoIos => {
            if let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>())
                && let Some(len) = mask_to_prefix_len(mask)
                && let Ok(prefix) = Ipv4Prefix::new(ip, len)
            {
                push_agg(proc, IpPrefix::V4(prefix.canonical()), tokens.len() == 3);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn lower_bgp_max_paths_line(rest: &str, dialect: IosDialect, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let is_eos = dialect == IosDialect::AristaEos;
    match tokens.as_slice() {
        ["ebgp", n_s] if dialect == IosDialect::CiscoIos => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths_ebgp = Some(n);
            true
        }),
        ["ibgp", n_s, tail @ ..] if is_eos || tail.is_empty() => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths_ibgp = Some(n);
            true
        }),
        ["eibgp", n_s, tail @ ..] if is_eos || tail.is_empty() => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths_eibgp = Some(n);
            true
        }),
        [n_s, tail @ ..] if is_eos || tail.is_empty() => n_s.parse().is_ok_and(|n| {
            proc.maximum_paths = Some(n);
            true
        }),
        _ => false,
    }
}

fn lower_bgp_redistribute_basic(rest: &str, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (proto, rm_opt) = match tokens.as_slice() {
        [p] => (*p, None),
        [p, "route-map", rm] => (*p, Some(*rm)),
        _ => return false,
    };
    let target = match proto {
        "connected" => {
            proc.redistribute_connected = true;
            &mut proc.redistribute_connected_policy
        }
        "static" => {
            proc.redistribute_static = true;
            &mut proc.redistribute_static_policy
        }
        "ospf" => {
            proc.redistribute_ospf = true;
            &mut proc.redistribute_ospf_policy
        }
        "rip" => {
            proc.redistribute_rip = true;
            &mut proc.redistribute_rip_policy
        }
        _ => return false,
    };
    if let Some(rm) = rm_opt {
        *target = Some(rm.to_string());
    }
    true
}

// ---------------------------------------------------------------------------
// Shared uRPF, OSPF emission, and EOS / NX-OS ACL canonicalization
// ---------------------------------------------------------------------------
