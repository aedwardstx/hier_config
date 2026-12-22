use super::*;

pub(super) fn lower_static_route(
    text: &str,
    is_v6: bool,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) -> bool {
    let Some((route, route_name)) = parse_static_route(text, is_v6) else {
        return false;
    };
    if let Some(name) = route_name
        && let Ok(base) = format_static_route(&route)
    {
        crate::codec_util::vendor_ext_data(vendor_ext, Platform::CiscoIos)
            .extra_attributes
            .insert(format!("static_route_name:{base}"), name);
    }
    model.routing_mut().static_routes.push(route);
    true
}

pub(super) fn lower_ipv4_static_route(
    text: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) -> bool {
    lower_static_route(text, false, model, vendor_ext)
}

pub(super) fn lower_ipv6_static_route(
    text: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) -> bool {
    lower_static_route(text, true, model, vendor_ext)
}

// ---------------------------------------------------------------------------
// Static route parsing & formatting
// ---------------------------------------------------------------------------

pub(super) fn parse_static_route(text: &str, is_v6: bool) -> Option<(StaticRoute, Option<String>)> {
    let rest = if is_v6 {
        text.strip_prefix("ipv6 route ")?
    } else {
        text.strip_prefix("ip route ")?
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut idx = 0;

    let vrf = if tokens.get(idx) == Some(&"vrf") {
        let vrf_name = *tokens.get(idx + 1)?;
        idx += 2;
        vrf_name.to_string()
    } else {
        DEFAULT_VRF.to_string()
    };

    let prefix = if is_v6 {
        let p = IpPrefix::V6(tokens.get(idx)?.parse::<Ipv6Prefix>().ok()?.canonical());
        idx += 1;
        p
    } else {
        let dest_ip = tokens.get(idx)?.parse::<Ipv4Addr>().ok()?;
        let mask = tokens.get(idx + 1)?.parse::<Ipv4Addr>().ok()?;
        let prefix_len = mask_to_prefix_len(mask)?;
        idx += 2;
        IpPrefix::V4(Ipv4Prefix::new(dest_ip, prefix_len).ok()?.canonical())
    };

    let target = *tokens.get(idx)?;
    if target.eq_ignore_ascii_case("permanent") {
        return None;
    }
    idx += 1;
    let parse_nh_ip = |s: &str| -> Option<IpAddr> {
        if is_v6 {
            s.parse::<Ipv6Addr>().ok().map(IpAddr::V6)
        } else {
            s.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
        }
    };
    let next_hop = if target.eq_ignore_ascii_case("null0") {
        StaticRouteNextHop::Discard
    } else if let Some(address) = parse_nh_ip(target) {
        StaticRouteNextHop::Ip { address }
    } else {
        let iface = canonicalize_interface_name(target);
        if let Some(next_tok) = tokens.get(idx)
            && let Some(address) = parse_nh_ip(next_tok)
        {
            idx += 1;
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface,
                address,
            }
        } else {
            StaticRouteNextHop::Interface { interface: iface }
        }
    };

    let (admin_distance, tag, track_id, route_name) = parse_route_options(&tokens[idx..])?;
    Some((
        StaticRoute {
            vrf,
            prefix,
            next_hop,
            admin_distance,
            tag,
            track_id,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        },
        route_name,
    ))
}

#[allow(clippy::type_complexity)]
pub(super) fn parse_route_options(
    tokens: &[&str],
) -> Option<(Option<u8>, Option<u32>, Option<u32>, Option<String>)> {
    let (mut admin_distance, mut tag, mut track_id, mut route_name, mut idx) =
        (None, None, None, None, 0);
    while idx < tokens.len() {
        match tokens[idx] {
            "tag" if tag.is_none() => {
                tag = Some(tokens.get(idx + 1)?.parse::<u32>().ok()?);
                idx += 2;
            }
            "track" if track_id.is_none() => {
                track_id = Some(tokens.get(idx + 1)?.parse::<u32>().ok()?);
                idx += 2;
            }
            "name" if route_name.is_none() => {
                let (name, used) = ios_family::parse_route_name_tokens(&tokens[idx + 1..])?;
                route_name = Some(name);
                idx += 1 + used;
            }
            t if t.eq_ignore_ascii_case("permanent") => idx += 1,
            t if admin_distance.is_none() => {
                admin_distance = Some(t.parse::<u8>().ok()?);
                idx += 1;
            }
            _ => return None,
        }
    }
    Some((admin_distance, tag, track_id, route_name))
}

pub(super) fn format_static_route(route: &StaticRoute) -> Result<String, RenderError> {
    format_static_route_with_name(route, None)
}

pub(super) fn format_static_route_with_name(
    route: &StaticRoute,
    route_name: Option<&str>,
) -> Result<String, RenderError> {
    let mut line = String::from(if route.prefix.is_ipv6() {
        "ipv6 route"
    } else {
        "ip route"
    });
    if route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vrf {}", route.vrf);
    }
    match route.prefix {
        IpPrefix::V4(p) => {
            let _ = write!(line, " {} {}", p.network(), p.mask());
        }
        IpPrefix::V6(p) => {
            let _ = write!(line, " {}", p.canonical());
        }
    }
    append_static_next_hop(&mut line, &route.next_hop)?;
    if let Some(dist) = route.admin_distance {
        let _ = write!(line, " {dist}");
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    if let Some(track) = route.track_id {
        let _ = write!(line, " track {track}");
    }
    if let Some(name) = route_name {
        let _ = write!(line, " name {name}");
    }
    Ok(line)
}

pub(super) fn append_static_next_hop(
    line: &mut String,
    nh: &StaticRouteNextHop,
) -> Result<(), RenderError> {
    match nh {
        StaticRouteNextHop::Ip { address } => {
            let _ = write!(line, " {address}");
            Ok(())
        }
        StaticRouteNextHop::Interface { interface } => {
            let _ = write!(line, " {}", canonicalize_interface_name(interface));
            Ok(())
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            let _ = write!(
                line,
                " {} {address}",
                canonicalize_interface_name(interface)
            );
            Ok(())
        }
        StaticRouteNextHop::Discard => {
            line.push_str(" Null0");
            Ok(())
        }
        StaticRouteNextHop::NextVrf { .. } => Err(RenderError::UnsupportedFeature {
            platform: Platform::CiscoIos,
            feature: "static_route.next_vrf".to_string(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Routing canonicalization, lowering, and emission (OSPF, BGP, Route Policies)
// ---------------------------------------------------------------------------

pub(super) fn canonicalize_ospf_stanza(tree: &mut Tree, ospf_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[ospf_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if let Some(rest) = text.strip_prefix("passive-interface ") {
            let trimmed = rest.trim();
            if trimmed != "default" {
                let canonical =
                    format!("passive-interface {}", canonicalize_interface_name(trimmed));
                tree.set_text(child_id, &canonical);
            }
        } else if let Some(rest) = text.strip_prefix("no passive-interface ") {
            let canonical = format!(
                "no passive-interface {}",
                canonicalize_interface_name(rest.trim())
            );
            tree.set_text(child_id, &canonical);
        } else if let Some(rest) = text.strip_prefix("network ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if tokens.len() == 4
                && tokens[2] == "area"
                && let (Ok(ip), Ok(wildcard), Some(area)) = (
                    tokens[0].parse::<Ipv4Addr>(),
                    tokens[1].parse::<Ipv4Addr>(),
                    parse_ospf_area(tokens[3]),
                )
                && let Some(len) = wildcard_to_prefix_len(wildcard)
                && let Ok(prefix) = Ipv4Prefix::new(ip, len)
            {
                let canonical_prefix = prefix.canonical();
                let canonical_wc = Ipv4Addr::from_bits(!canonical_prefix.mask().to_bits());
                tree.set_text(
                    child_id,
                    &format!(
                        "network {} {canonical_wc} area {area}",
                        canonical_prefix.addr()
                    ),
                );
            }
        } else if text.trim() == "redistribute connected subnets" {
            tree.set_text(child_id, "redistribute connected");
        } else if text.trim() == "redistribute static subnets" {
            tree.set_text(child_id, "redistribute static");
        }
    }
}

pub(super) fn canonicalize_bgp_stanza(tree: &mut Tree, bgp_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[bgp_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if text.starts_with("address-family ipv4") || text.starts_with("address-family ipv6") {
            canonicalize_bgp_stanza(tree, child_id);
            continue;
        }
        if let Some(canonical) = canonicalize_bgp_child_line(&text) {
            tree.set_text(child_id, &canonical);
        }
    }
}

pub(super) fn canonicalize_bgp_child_line(text: &str) -> Option<String> {
    let parse_masked = |ip_s: &str, mask_s: &str| -> Option<Ipv4Prefix> {
        let len = mask_to_prefix_len(mask_s.parse::<Ipv4Addr>().ok()?)?;
        Ipv4Prefix::new(ip_s.parse::<Ipv4Addr>().ok()?, len)
            .ok()
            .map(Ipv4Prefix::canonical)
    };
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["neighbor", peer_s, "update-source", iface] => Some(format!(
            "neighbor {peer_s} update-source {}",
            canonicalize_interface_name(iface)
        )),
        ["neighbor", peer_s, "ebgp-multihop"] => {
            Some(format!("neighbor {peer_s} ebgp-multihop 255"))
        }
        ["neighbor", peer_s, "password", "0", pw] => {
            Some(format!("neighbor {peer_s} password {pw}"))
        }
        ["network", cidr] if cidr.contains('/') => {
            let p = cidr.parse::<Ipv4Prefix>().ok()?.canonical();
            Some(format!("network {} mask {}", p.addr(), p.mask()))
        }
        ["network", ip_s, "mask", mask_s] => {
            let p = parse_masked(ip_s, mask_s)?;
            Some(format!("network {} mask {}", p.addr(), p.mask()))
        }
        ["aggregate-address", ip_s, mask_s] => {
            let p = parse_masked(ip_s, mask_s)?;
            Some(format!("aggregate-address {} {}", p.addr(), p.mask()))
        }
        ["aggregate-address", ip_s, mask_s, "summary-only"] => {
            let p = parse_masked(ip_s, mask_s)?;
            Some(format!(
                "aggregate-address {} {} summary-only",
                p.addr(),
                p.mask()
            ))
        }
        _ => None,
    }
}

pub(super) fn lower_ospf_process(
    tree: &Tree,
    ospf_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[ospf_id].text.as_ref();
    let Some(rest) = text.strip_prefix("router ospf ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (proc_id, vrf) = match tokens.as_slice() {
        [id] => ((*id).to_string(), DEFAULT_VRF.to_string()),
        [id, "vrf", vrf_name] => ((*id).to_string(), (*vrf_name).to_string()),
        _ => return,
    };

    consumed.mark(ospf_id);
    let mut proc = OspfProcess::new(proc_id);
    proc.vrf = vrf;

    for child_id in tree.arena[ospf_id].children.iter() {
        let child = tree.arena[child_id].text.trim();
        if crate::ospf_vrf_codecs::lower_ios_eos_ospf_advanced_child(child, &mut proc, model)
            || lower_ospf_distance(child, &mut proc)
            || ios_family::lower_ospf_child(child, &mut proc, IosDialect::CiscoIos)
        {
            consumed.mark(child_id);
        }
    }

    model.routing_mut().ospf_processes.push(proc);
}

pub(super) fn lower_ospf_distance(child: &str, proc: &mut OspfProcess) -> bool {
    let Some(rest) = child.strip_prefix("distance ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [ad_s] => {
            if let Ok(ad) = ad_s.parse::<u8>() {
                proc.advanced_mut().admin_distance = Some(ad);
                return true;
            }
            false
        }
        ["ospf", clauses @ ..] if !clauses.is_empty() && clauses.len().is_multiple_of(2) => {
            let mut intra: Option<u8> = None;
            let mut inter: Option<u8> = None;
            let mut external: Option<u8> = None;
            for pair in clauses.as_chunks::<2>().0 {
                let Ok(ad) = pair[1].parse::<u8>() else {
                    return false;
                };
                match pair[0] {
                    "intra-area" => intra = Some(ad),
                    "inter-area" => inter = Some(ad),
                    "external" => external = Some(ad),
                    _ => return false,
                }
            }
            let adv = proc.advanced_mut();
            if let Some(int_ad) = intra.or(inter) {
                adv.admin_distance = Some(int_ad);
            }
            if let Some(ext_ad) = external {
                adv.external_admin_distance = Some(ext_ad);
            }
            true
        }
        _ => false,
    }
}

pub(super) fn lower_bgp_process(
    tree: &Tree,
    bgp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[bgp_id].text.as_ref();
    let Some(as_s) = text.strip_prefix("router bgp ").map(str::trim) else {
        return;
    };
    let Ok(local_as) = as_s.parse::<u32>() else {
        return;
    };

    consumed.mark(bgp_id);
    let mut default_proc = BgpProcess::new(local_as);
    let mut vrf_procs: BTreeMap<String, BgpProcess> = BTreeMap::new();

    for child_id in tree.arena[bgp_id].children.iter() {
        let child_text = tree.arena[child_id].text.trim();
        if matches!(
            child_text,
            "address-family ipv6" | "address-family ipv6 unicast"
        ) {
            crate::ipv6_routing_codecs::lower_ios_eos_bgp_ipv6_af(
                tree,
                child_id,
                &mut default_proc,
                consumed,
                true,
            );
            continue;
        }
        if matches!(
            child_text,
            "address-family ipv4"
                | "address-family ipv4 unicast"
                | "address-family vpnv4"
                | "address-family vpnv4 unicast"
        ) {
            let mut all_consumed = true;
            let mut exit_node: Option<NodeId> = None;
            for af_child_id in tree.arena[child_id].children.iter() {
                let af_text = tree.arena[af_child_id].text.trim();
                if af_text == "exit-address-family" {
                    exit_node = Some(af_child_id);
                    continue;
                }
                if lower_bgp_child(af_text, &mut default_proc) {
                    consumed.mark(af_child_id);
                } else {
                    all_consumed = false;
                }
            }
            if all_consumed {
                if let Some(exit_id) = exit_node {
                    consumed.mark(exit_id);
                }
                consumed.mark(child_id);
            }
            continue;
        }
        if let Some(vrf_name) = child_text
            .strip_prefix("address-family ipv4 vrf ")
            .or_else(|| child_text.strip_prefix("address-family ipv6 vrf "))
            .map(str::trim)
            && !vrf_name.is_empty()
        {
            let vrf_proc = vrf_procs.entry(vrf_name.to_string()).or_insert_with(|| {
                let mut p = BgpProcess::new(local_as);
                p.vrf = vrf_name.to_string();
                p
            });
            consumed.mark(child_id);
            for af_child_id in tree.arena[child_id].children.iter() {
                let af_text = tree.arena[af_child_id].text.trim();
                if af_text == "exit-address-family" || lower_bgp_child(af_text, vrf_proc) {
                    consumed.mark(af_child_id);
                }
            }
            continue;
        }
        if child_text == "exit-address-family" || lower_bgp_child(child_text, &mut default_proc) {
            consumed.mark(child_id);
        }
    }

    apply_dynamic_bgp_loopback_multihop(&mut default_proc);
    default_proc.resolve_peer_group_inheritance();
    for vrf_proc in vrf_procs.values_mut() {
        apply_dynamic_bgp_loopback_multihop(vrf_proc);
        vrf_proc.resolve_peer_group_inheritance();
    }

    model.routing_mut().bgp_processes.push(default_proc);
    model
        .routing_mut()
        .bgp_processes
        .extend(vrf_procs.into_values());
}

/// Passive dynamic eBGP listeners (`bgp listen range ... peer-group <pg>`)
/// sourced from a Loopback interface accept multihop eBGP connections initiated
/// by remote peers even when `ebgp-multihop` is only configured on the active
/// peer (matching Batfish `DynamicBgpTest`).
pub(super) fn apply_dynamic_bgp_loopback_multihop(proc: &mut BgpProcess) {
    let local_as = proc.local_as;
    for dyn_range in &proc.dynamic_peer_ranges {
        if let Some(pg) = proc.peer_groups.get_mut(&dyn_range.peer_group)
            && pg.ebgp_multihop.is_none()
            && pg.remote_as.is_some_and(|ras| ras != local_as)
            && pg.update_source.as_deref().is_some_and(|src| {
                src.len() >= 8 && src.as_bytes()[..8].eq_ignore_ascii_case(b"loopback")
            })
        {
            pg.ebgp_multihop = Some(255);
        }
    }
}

pub(super) fn lower_bgp_child(child: &str, proc: &mut BgpProcess) -> bool {
    ios_family::lower_bgp_child(
        child,
        IosDialect::CiscoIos,
        proc,
        |rest, p| ios_family::lower_bgp_neighbor_line(rest, IosDialect::CiscoIos, p),
        Some(lower_bgp_redistribute),
    )
}

pub(super) fn extract_route_map_from_tail<'a>(tail: &[&'a str]) -> Result<Option<&'a str>, ()> {
    let mut idx = 0;
    let mut route_map = None;
    while idx < tail.len() {
        match tail[idx] {
            "route-map" => {
                let rm = *tail.get(idx + 1).ok_or(())?;
                route_map = Some(rm);
                idx += 2;
            }
            "metric" => {
                let _ = tail
                    .get(idx + 1)
                    .ok_or(())?
                    .parse::<u32>()
                    .map_err(|_| ())?;
                idx += 2;
            }
            "match" => {
                idx += 1;
                let mut matched = false;
                while let Some(&tok) = tail.get(idx) {
                    if matches!(tok, "internal" | "external" | "nssa-external" | "1" | "2") {
                        matched = true;
                        idx += 1;
                    } else {
                        break;
                    }
                }
                if !matched {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
    }
    Ok(route_map)
}

pub(super) fn lower_bgp_redistribute(rest: &str, proc: &mut BgpProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (tail, flag, policy_slot): (&[&str], &mut bool, &mut Option<String>) =
        match tokens.as_slice() {
            ["connected", tail @ ..] => (
                tail,
                &mut proc.redistribute_connected,
                &mut proc.redistribute_connected_policy,
            ),
            ["static", tail @ ..] => (
                tail,
                &mut proc.redistribute_static,
                &mut proc.redistribute_static_policy,
            ),
            ["ospf", _, tail @ ..] => (
                tail,
                &mut proc.redistribute_ospf,
                &mut proc.redistribute_ospf_policy,
            ),
            ["rip", tail @ ..] => (
                tail,
                &mut proc.redistribute_rip,
                &mut proc.redistribute_rip_policy,
            ),
            ["eigrp", asn_s, tail @ ..] if asn_s.parse::<u32>().is_ok() => (
                tail,
                &mut proc.redistribute_eigrp,
                &mut proc.redistribute_eigrp_policy,
            ),
            _ => return false,
        };
    let Ok(rm) = extract_route_map_from_tail(tail) else {
        return false;
    };
    *flag = true;
    if let Some(rm) = rm {
        *policy_slot = Some(rm.to_string());
    }
    true
}

pub(super) fn lower_ios_eigrp_extras(
    tree: &Tree,
    router_eigrp: &[NodeId],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &top_id in router_eigrp {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("router eigrp ") else {
            continue;
        };
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let Ok(asn) = tokens.first().copied().unwrap_or_default().parse::<u32>() else {
            continue;
        };
        let base_vrf = match tokens.as_slice() {
            [_] => DEFAULT_VRF,
            [_, "vrf", vrf] => *vrf,
            _ => continue,
        };
        for child_id in tree.arena[top_id].children.iter() {
            let child_text = tree.arena[child_id].text.trim();
            let sub_tokens: Vec<&str> = child_text.split_whitespace().collect();
            let vrf_override = match sub_tokens.as_slice() {
                ["address-family", "ipv4", "vrf", vrf]
                | ["address-family", "ipv4", "unicast", "vrf", vrf]
                | ["vrf", vrf] => Some(*vrf),
                _ => None,
            };
            if let Some(vrf_name) = vrf_override {
                if let Some(proc) = model
                    .routing_mut()
                    .eigrp_processes
                    .iter_mut()
                    .find(|p| p.asn == asn && p.vrf == vrf_name)
                {
                    for gc_id in tree.arena[child_id].children.iter() {
                        if lower_ios_eigrp_extra_line(tree.arena[gc_id].text.trim(), proc, consumed)
                        {
                            consumed.mark(gc_id);
                        }
                    }
                }
            } else if let Some(proc) = model
                .routing_mut()
                .eigrp_processes
                .iter_mut()
                .find(|p| p.asn == asn && p.vrf == base_vrf)
                && lower_ios_eigrp_extra_line(child_text, proc, consumed)
            {
                consumed.mark(child_id);
            }
        }
    }
}

pub(super) fn parse_eigrp_seed_metric(tokens: &[&str]) -> Option<EigrpSeedMetric> {
    let [bw_s, dly_s, rel_s, ld_s, mtu_s] = tokens else {
        return None;
    };
    Some(EigrpSeedMetric {
        bandwidth_kbps: bw_s.parse::<u32>().ok()?,
        delay_tens_usec: dly_s.parse::<u32>().ok()?,
        reliability: rel_s.parse::<u8>().ok()?,
        load: ld_s.parse::<u8>().ok()?,
        mtu: mtu_s.parse::<u16>().ok()?,
    })
}

#[allow(clippy::too_many_lines)]
pub(super) fn lower_ios_eigrp_extra_line(
    line: &str,
    proc: &mut hier_config_ir::EigrpProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["default-metric", rest @ ..] => {
            if let Some(metric) = parse_eigrp_seed_metric(rest) {
                proc.default_metric = Some(metric);
                return true;
            }
            false
        }
        ["redistribute", "connected", ..] => {
            proc.redistribute_connected = true;
            true
        }
        ["redistribute", "static", ..] => {
            proc.redistribute_static = true;
            true
        }
        ["redistribute", "bgp", asn_s] => {
            if asn_s.parse::<u32>().is_ok() {
                proc.redistribute_bgp = true;
                return true;
            }
            false
        }
        ["redistribute", "eigrp", src_asn_s, tail @ ..] => {
            let Ok(src_asn) = src_asn_s.parse::<u32>() else {
                return false;
            };
            let mut metric = None;
            let mut route_map = None;
            let mut idx = 0;
            while idx < tail.len() {
                match tail[idx] {
                    "metric" => {
                        let Some(slice) = tail.get(idx + 1..idx + 6) else {
                            return false;
                        };
                        let Some(parsed) = parse_eigrp_seed_metric(slice) else {
                            return false;
                        };
                        metric = Some(parsed);
                        idx += 6;
                    }
                    "route-map" => {
                        let Some(&rm) = tail.get(idx + 1) else {
                            return false;
                        };
                        route_map = Some(rm.to_string());
                        consumed.record_reference_line(
                            StructureId::new(StructureKind::RoutePolicy, rm),
                            format!("router eigrp {} redistribute eigrp {src_asn}", proc.asn),
                            line,
                        );
                        idx += 2;
                    }
                    _ => return false,
                }
            }
            proc.add_redistribute_eigrp(src_asn, EigrpRedistributeEntry { metric, route_map });
            true
        }
        ["eigrp", "stub", tail @ ..] => {
            if let Some(rm) = crate::codec_util::find_kw_value(tail, "leak-map") {
                consumed.record_reference_line(
                    StructureId::new(StructureKind::RoutePolicy, rm),
                    format!("router eigrp {} eigrp stub leak-map", proc.asn),
                    line,
                );
            }
            false
        }
        ["distribute-list", kind_tok, target, "in" | "out", ..]
            if matches!(*kind_tok, "prefix" | "route-map") =>
        {
            let kind = if *kind_tok == "prefix" {
                StructureKind::PrefixList
            } else {
                StructureKind::RoutePolicy
            };
            consumed.record_reference_line(
                StructureId::new(kind, *target),
                format!("router eigrp {} distribute-list", proc.asn),
                line,
            );
            false
        }
        ["distribute-list", acl, "in" | "out", ..]
            if !matches!(*acl, "prefix" | "route-map" | "gateway") =>
        {
            consumed.record_reference_line(
                StructureId::new(StructureKind::Ipv4Acl, *acl),
                format!("router eigrp {} distribute-list", proc.asn),
                line,
            );
            false
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// IS-IS lowering and canonical emission
// ---------------------------------------------------------------------------

pub(super) fn canonicalize_isis_stanza(tree: &mut Tree, isis_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[isis_id].children.iter().collect();
    for cid in child_ids {
        let text = tree.arena[cid].text.trim().to_string();
        if text == "is-type level-1-2" {
            tree.delete_child(cid);
        }
    }
}

pub(super) fn parse_ios_isis_header(text: &str) -> Option<(String, Option<String>)> {
    if text == "router isis" {
        return Some((String::new(), None));
    }
    let rest = text.strip_prefix("router isis ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [tag] => Some(((*tag).to_string(), None)),
        ["vrf", vrf] => Some((String::new(), Some((*vrf).to_string()))),
        [tag, "vrf", vrf] => Some(((*tag).to_string(), Some((*vrf).to_string()))),
        _ => None,
    }
}

pub(super) fn lower_isis_process(
    tree: &Tree,
    isis_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[isis_id].text.as_ref().trim();
    let Some((tag, inline_vrf)) = parse_ios_isis_header(text) else {
        return;
    };

    consumed.mark(isis_id);
    let mut proc = IsisProcess::new(tag);
    if let Some(vrf_name) = inline_vrf {
        proc.vrf = vrf_name;
    }

    for child_id in tree.arena[isis_id].children.iter() {
        let child = tree.arena[child_id].text.trim();
        if child == "exit-address-family" || lower_isis_child(child, &mut proc, model, consumed) {
            consumed.mark(child_id);
        } else if child == "address-family ipv6" || child == "address-family ipv6 unicast" {
            proc.ipv6_enabled = true;
            consumed.mark(child_id);
            lower_isis_ipv6_af(tree, child_id, &mut proc, consumed);
        } else if child.starts_with("address-family ") {
            for grand_id in tree.arena[child_id].children.iter() {
                let grand = tree.arena[grand_id].text.trim();
                if grand.starts_with("redistribute ") {
                    record_isis_route_map_refs(grand, &proc.tag, "redistribute", consumed);
                } else if grand.starts_with("fast-reroute per-prefix ") {
                    record_isis_route_map_refs(grand, &proc.tag, "fast-reroute", consumed);
                }
            }
        }
    }

    model.routing_mut().isis_processes.push(proc);
}

pub(super) fn lower_isis_ipv6_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut IsisProcess,
    consumed: &mut ConsumedNodes,
) {
    for grand_id in tree.arena[af_id].children.iter() {
        let grand = tree.arena[grand_id].text.trim();
        if grand == "exit-address-family" {
            consumed.mark(grand_id);
        } else if grand == "multi-topology" {
            proc.ipv6_multi_topology = true;
            consumed.mark(grand_id);
        } else if let Some(summary) = parse_ios_isis_summary(grand, true) {
            proc.summary_addresses.push(summary);
            consumed.mark(grand_id);
        } else if grand.starts_with("redistribute ") {
            if lower_isis_redistribute(grand, IsisAddressFamily::Ipv6, proc, consumed) {
                consumed.mark(grand_id);
            } else {
                record_isis_route_map_refs(grand, &proc.tag, "redistribute", consumed);
            }
        } else if grand.starts_with("fast-reroute per-prefix ") {
            record_isis_route_map_refs(grand, &proc.tag, "fast-reroute", consumed);
        }
    }
}

pub(super) fn parse_ios_isis_metric_style(child: &str) -> Option<IsisMetricStyle> {
    let rest = child.strip_prefix("metric-style ")?;
    let first = rest.split_whitespace().next()?;
    match first {
        "narrow" => Some(IsisMetricStyle::Narrow),
        "wide" => Some(IsisMetricStyle::Wide),
        "transition" => Some(IsisMetricStyle::Transition),
        _ => None,
    }
}

pub(super) fn parse_ios_isis_summary(line: &str, ipv6: bool) -> Option<IsisSummaryAddress> {
    let rest = line
        .strip_prefix("summary-address ")
        .or_else(|| line.strip_prefix("summary-prefix "))?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (prefix, lvl_idx) = if ipv6 {
        (
            IpPrefix::V6(tokens.first()?.parse::<Ipv6Prefix>().ok()?.canonical()),
            1,
        )
    } else if let Ok(pfx) = tokens.first()?.parse::<Ipv4Prefix>() {
        (IpPrefix::V4(pfx.canonical()), 1)
    } else if tokens.len() >= 2
        && let (Ok(ip), Ok(mask)) = (tokens[0].parse::<Ipv4Addr>(), tokens[1].parse::<Ipv4Addr>())
        && let Some(pfx_len) = mask_to_prefix_len(mask)
        && let Ok(pfx) = Ipv4Prefix::new(ip, pfx_len)
    {
        (IpPrefix::V4(pfx.canonical()), 2)
    } else {
        return None;
    };
    let level = tokens
        .get(lvl_idx)
        .and_then(|t| ios_family::parse_isis_level(t))
        .unwrap_or(IsisLevel::Level2);
    Some(IsisSummaryAddress { prefix, level })
}

pub(super) fn parse_ios_isis_l2_to_l1_leak(
    tokens: &[&str],
    default_af: IsisAddressFamily,
    proc: &mut IsisProcess,
) -> bool {
    // Matches forms:
    //   redistribute isis [ip|ipv6] level-2 into level-1 [route-map RM | distribute-list ...]
    let mut idx = 2; // after "redistribute", "isis"
    let mut af = default_af;
    if tokens.get(idx) == Some(&"ip") {
        af = IsisAddressFamily::Ipv4;
        idx += 1;
    } else if tokens.get(idx) == Some(&"ipv6") {
        af = IsisAddressFamily::Ipv6;
        idx += 1;
    }
    if tokens.get(idx..idx + 3) != Some(&["level-2", "into", "level-1"][..]) {
        return false;
    }
    idx += 3;
    let mut policy = IsisL2ToL1LeakPolicy {
        address_family: af,
        ..IsisL2ToL1LeakPolicy::default()
    };
    while idx < tokens.len() {
        match tokens[idx] {
            "route-map" if idx + 1 < tokens.len() => {
                policy.route_map = Some(tokens[idx + 1].to_string());
                idx += 2;
            }
            "distribute-list" if idx + 2 < tokens.len() && tokens[idx + 1] == "prefix-list" => {
                policy.prefix_list = Some(tokens[idx + 2].to_string());
                idx += 3;
            }
            "distribute-list" if idx + 1 < tokens.len() => {
                let name = tokens[idx + 1];
                policy.acl = Some(name.to_string());
                idx += 2;
            }
            _ => idx += 1,
        }
    }
    proc.l2_to_l1_leaks.push(policy);
    true
}

pub(super) fn parse_ios_isis_redist_tail(
    tokens: &[&str],
    mut idx: usize,
) -> (IsisLevel, Option<u32>, Option<String>) {
    let mut level = IsisLevel::Level2;
    let mut metric = None;
    let mut route_map = None;
    while idx < tokens.len() {
        if let Some(lvl) = ios_family::parse_isis_level(tokens[idx]) {
            level = lvl;
            idx += 1;
        } else if tokens[idx] == "metric" && idx + 1 < tokens.len() {
            metric = tokens[idx + 1].parse::<u32>().ok();
            idx += 2;
        } else if tokens[idx] == "route-map" && idx + 1 < tokens.len() {
            route_map = Some(tokens[idx + 1].to_string());
            idx += 2;
        } else {
            idx += 1;
        }
    }
    (level, metric, route_map)
}

pub(super) fn lower_isis_redistribute(
    line: &str,
    af: IsisAddressFamily,
    proc: &mut IsisProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 2 || tokens[0] != "redistribute" {
        return false;
    }
    if tokens[1] == "isis" && parse_ios_isis_l2_to_l1_leak(&tokens, af, proc) {
        return true;
    }
    record_isis_route_map_refs(line, &proc.tag, "redistribute", consumed);

    let (protocol, source_process, tail_idx) = match tokens[1] {
        "connected" => {
            if af != IsisAddressFamily::Ipv6 {
                proc.redistribute_connected = true;
                if tokens.len() == 2 {
                    return true;
                }
            }
            (IsisRedistributeProtocol::Connected, None, 2)
        }
        "static" => {
            if af != IsisAddressFamily::Ipv6 {
                proc.redistribute_static = true;
                if tokens.len() == 2 {
                    return true;
                }
            }
            (IsisRedistributeProtocol::Static, None, 2)
        }
        "bgp" => {
            proc.redistribute_bgp = true;
            let (src, next) = match tokens.get(2) {
                Some(t) if t.chars().all(|c| c.is_ascii_digit()) => (Some((*t).to_string()), 3),
                _ => (None, 2),
            };
            (IsisRedistributeProtocol::Bgp, src, next)
        }
        "ospf" | "ospfv3" => {
            proc.redistribute_ospf = true;
            let (src, next) = match tokens.get(2) {
                Some(t) if t.chars().all(|c| c.is_ascii_digit()) => (Some((*t).to_string()), 3),
                _ => (None, 2),
            };
            (IsisRedistributeProtocol::Ospf, src, next)
        }
        "isis" => {
            // Inter-process redistribution: `redistribute isis [<src_tag>] [level-*] [metric M] [route-map RM]`
            let (src, next) = match tokens.get(2) {
                Some(t)
                    if ios_family::parse_isis_level(t).is_none()
                        && *t != "metric"
                        && *t != "route-map"
                        && *t != "ip"
                        && *t != "ipv6" =>
                {
                    (Some((*t).to_string()), 3)
                }
                _ => (None, 2),
            };
            (IsisRedistributeProtocol::Isis, src, next)
        }
        _ => return false,
    };

    let (level, metric, route_map) = parse_ios_isis_redist_tail(&tokens, tail_idx);
    proc.redistributions.push(IsisRedistributeRule {
        protocol,
        source_process,
        level,
        metric,
        route_map,
        address_family: af,
    });
    true
}

pub(super) fn lower_isis_child(
    child: &str,
    proc: &mut IsisProcess,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if ios_family::lower_isis_child_common(child, IosDialect::CiscoIos, proc, model) {
        return true;
    }
    if let Some(style) = parse_ios_isis_metric_style(child) {
        proc.metric_style = style;
        return true;
    }
    if let Some(summary) = parse_ios_isis_summary(child, false) {
        proc.summary_addresses.push(summary);
        return true;
    }
    if child.starts_with("redistribute ") {
        return lower_isis_redistribute(child, IsisAddressFamily::Ipv4, proc, consumed);
    }
    if child.starts_with("fast-reroute per-prefix ") {
        record_isis_route_map_refs(child, &proc.tag, "fast-reroute", consumed);
    }
    false
}

pub(super) fn record_isis_route_map_refs(
    line: &str,
    proc_tag: &str,
    ctx: &str,
    consumed: &mut ConsumedNodes,
) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "route-map" && !pair[1].is_empty() {
            consumed.record_reference_line(
                StructureId::new(StructureKind::RoutePolicy, pair[1]),
                format!("router isis {proc_tag} {ctx}"),
                line,
            );
        }
    }
}

pub(super) fn format_ios_isis_redist_rule(rule: &IsisRedistributeRule) -> String {
    let proto = match rule.protocol {
        IsisRedistributeProtocol::Connected => "connected",
        IsisRedistributeProtocol::Static => "static",
        IsisRedistributeProtocol::Bgp => "bgp",
        IsisRedistributeProtocol::Ospf => "ospf",
        IsisRedistributeProtocol::Isis => "isis",
    };
    let mut out = format!("redistribute {proto}");
    if !matches!(
        rule.protocol,
        IsisRedistributeProtocol::Connected | IsisRedistributeProtocol::Static
    ) && let Some(src) = &rule.source_process
    {
        let _ = write!(out, " {src}");
    }
    if rule.level != IsisLevel::Level2 {
        let _ = write!(out, " {}", ios_family::format_isis_level(rule.level, true));
    }
    if let Some(m) = rule.metric {
        let _ = write!(out, " metric {m}");
    }
    if let Some(rm) = &rule.route_map {
        let _ = write!(out, " route-map {rm}");
    }
    out
}

pub(super) fn format_ios_isis_leak(leak: &IsisL2ToL1LeakPolicy, ipv6_af: bool) -> String {
    let af = if ipv6_af { "ipv6" } else { "ip" };
    let mut out = format!("redistribute isis {af} level-2 into level-1");
    if let Some(rm) = &leak.route_map {
        let _ = write!(out, " route-map {rm}");
    }
    if let Some(pl) = &leak.prefix_list {
        let _ = write!(out, " distribute-list prefix-list {pl}");
    }
    if let Some(acl) = &leak.acl {
        let _ = write!(out, " distribute-list {acl}");
    }
    out
}
