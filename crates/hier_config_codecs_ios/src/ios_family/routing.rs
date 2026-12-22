#[allow(clippy::wildcard_imports)]
use super::*;

/// Lowers a single-line `track <id> ...` object for IOS, EOS, or NX-OS.
pub(crate) fn lower_track_line(text: &str, dialect: IosDialect, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("track ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(id) = tokens.first().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let kind = match tokens.get(1..) {
        Some(["interface", iface, "line-protocol"]) => {
            let canonical = match dialect {
                IosDialect::AristaEos => canonicalize_eos_interface_name(iface),
                IosDialect::CiscoNxos => canonicalize_nxos_interface_name(iface),
                _ => canonicalize_interface_name(iface),
            };
            TrackKind::InterfaceLineProtocol {
                interface: canonical,
            }
        }
        Some(["ip", "route", cidr, "reachability"]) => {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            TrackKind::IpRouteReachability { prefix, vrf: None }
        }
        Some(["ip", "route", cidr, "reachability", "hmm"])
            if matches!(dialect, IosDialect::CiscoIos | IosDialect::CiscoNxos) =>
        {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            TrackKind::IpRouteReachability { prefix, vrf: None }
        }
        Some(["ip", "route", ip_s, mask_s, "reachability"]) if dialect == IosDialect::CiscoIos => {
            let (Ok(ip), Ok(mask)) = (ip_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>()) else {
                return false;
            };
            let Some(len) = mask_to_prefix_len(mask) else {
                return false;
            };
            let Ok(prefix) = Ipv4Prefix::new(ip, len) else {
                return false;
            };
            TrackKind::IpRouteReachability {
                prefix: IpPrefix::V4(prefix.canonical()),
                vrf: None,
            }
        }
        Some(["ip", "sla", sla_s, "reachability"]) => {
            let Ok(sla_id) = sla_s.parse::<u32>() else {
                return false;
            };
            TrackKind::IpSlaReachability {
                sla_id,
                target: None,
            }
        }
        _ => return false,
    };
    model
        .routing_mut()
        .track_objects
        .insert(id, TrackObject::new(id, kind));
    true
}

/// Emits single-line `track <id> ...` objects for IOS, EOS, or NX-OS.
pub(crate) fn emit_track_objects(
    tree: &mut Tree,
    tracks: &BTreeMap<u32, TrackObject>,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for track in tracks.values() {
        let line = match &track.kind {
            TrackKind::InterfaceLineProtocol { interface } => {
                format!("track {} interface {interface} line-protocol", track.id)
            }
            TrackKind::IpRouteReachability { prefix, .. } => match (dialect, prefix) {
                (IosDialect::CiscoIos, IpPrefix::V4(v4)) => {
                    let c = v4.canonical();
                    format!(
                        "track {} ip route {} {} reachability",
                        track.id,
                        c.addr(),
                        c.mask()
                    )
                }
                (_, pfx) => format!("track {} ip route {pfx} reachability", track.id),
            },
            TrackKind::IpSlaReachability { sla_id, .. } => {
                format!("track {} ip sla {sla_id} reachability", track.id)
            }
        };
        add_line(tree, tree.root, &line, dedup)?;
    }
    Ok(())
}

/// Parsed tail of an NX-OS or IOS-XR static route: `(next_hop, ad, tag, track_id)`.
pub(crate) type ParsedRouteTail = (StaticRouteNextHop, Option<u8>, Option<u32>, Option<u32>);

/// Parses a `name` argument from `tokens[idx..]` (supporting quoted multi-word names),
/// returning `(name_text, tokens_consumed)`.
pub(crate) fn parse_route_name_tokens(tokens: &[&str]) -> Option<(String, usize)> {
    let first = *tokens.first()?;
    if first.is_empty() {
        return None;
    }
    if first.starts_with('"') {
        if first.len() >= 2 && first.ends_with('"') {
            return Some((first.to_string(), 1));
        }
        let mut parts = vec![first];
        for (offset, tok) in tokens.iter().enumerate().skip(1) {
            parts.push(*tok);
            if tok.ends_with('"') {
                return Some((parts.join(" "), offset + 1));
            }
        }
        return None;
    }
    Some((first.to_string(), 1))
}

/// Parses the next-hop + optional AD / `tag` / `track` / `name` tail of a static route.
pub(crate) fn parse_route_tail_with_name(
    tokens: &[&str],
    dialect: IosDialect,
) -> Option<ParsedRouteTailWithName> {
    if tokens.is_empty() {
        return None;
    }
    let mut idx = 0;
    let first = tokens[idx];
    let next_hop = if first.eq_ignore_ascii_case("null0") {
        idx += 1;
        StaticRouteNextHop::Discard
    } else if let Ok(address) = first.parse::<IpAddr>() {
        idx += 1;
        StaticRouteNextHop::Ip { address }
    } else {
        let iface = if dialect == IosDialect::CiscoXr {
            canonicalize_xr_interface_name(first)
        } else {
            canonicalize_nxos_interface_name(first)
        };
        idx += 1;
        if let Some(next_tok) = tokens.get(idx)
            && let Ok(address) = next_tok.parse::<IpAddr>()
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

    let mut admin_distance = None;
    let mut tag = None;
    let mut track_id = None;
    let mut route_name = None;

    while idx < tokens.len() {
        if tokens[idx] == "tag" && idx + 1 < tokens.len() {
            tag = Some(tokens[idx + 1].parse::<u32>().ok()?);
            idx += 2;
        } else if dialect != IosDialect::CiscoXr && tokens[idx] == "track" && idx + 1 < tokens.len()
        {
            track_id = Some(tokens[idx + 1].parse::<u32>().ok()?);
            idx += 2;
        } else if tokens[idx] == "name" && route_name.is_none() && idx + 1 < tokens.len() {
            let (name, used) = parse_route_name_tokens(&tokens[idx + 1..])?;
            route_name = Some(name);
            idx += 1 + used;
        } else if admin_distance.is_none()
            && let Ok(ad) = tokens[idx].parse::<u8>()
        {
            admin_distance = Some(ad);
            idx += 1;
        } else {
            return None;
        }
    }

    Some((next_hop, admin_distance, tag, track_id, route_name))
}

/// Parses the next-hop + optional AD / `tag` / `track` tail of a static route.
pub(crate) fn parse_route_tail(tokens: &[&str], dialect: IosDialect) -> Option<ParsedRouteTail> {
    let (nh, ad, tag, track, name) = parse_route_tail_with_name(tokens, dialect)?;
    if name.is_some() {
        return None;
    }
    Some((nh, ad, tag, track))
}

/// Formats a static route line for EOS, NX-OS, IOS-XR, or Aruba AOS-CX with optional `name`.
pub(crate) fn format_cidr_static_route_with_name(
    route: &StaticRoute,
    dialect: IosDialect,
    route_name: Option<&str>,
) -> Result<String, RenderError> {
    let mut line = format_cidr_static_route(route, dialect)?;
    if let Some(name) = route_name {
        let _ = write!(line, " name {name}");
    }
    Ok(line)
}

/// Formats a static route line for EOS, NX-OS, IOS-XR, or Aruba AOS-CX.
pub(crate) fn format_cidr_static_route(
    route: &StaticRoute,
    dialect: IosDialect,
) -> Result<String, RenderError> {
    let mut line = if dialect == IosDialect::CiscoXr {
        route.prefix.to_string()
    } else {
        let kw = if route.prefix.is_ipv6() {
            "ipv6 route"
        } else {
            "ip route"
        };
        if dialect == IosDialect::AristaEos && route.vrf != DEFAULT_VRF {
            format!("{kw} vrf {} {}", route.vrf, route.prefix)
        } else {
            format!("{kw} {}", route.prefix)
        }
    };
    match &route.next_hop {
        StaticRouteNextHop::Ip { address } => {
            let _ = write!(line, " {address}");
        }
        StaticRouteNextHop::Interface { interface } => {
            let _ = write!(line, " {interface}");
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            let _ = write!(line, " {interface} {address}");
        }
        StaticRouteNextHop::Discard => {
            line.push_str(if dialect == IosDialect::ArubaAoscx {
                " blackhole"
            } else {
                " Null0"
            });
        }
        StaticRouteNextHop::NextVrf { vrf } => {
            let (platform, feature) = match dialect {
                IosDialect::CiscoXr => (Platform::CiscoXr, "static_route.next_vrf".to_string()),
                IosDialect::AristaEos => (
                    Platform::AristaEos,
                    format!("next-vrf static route ({vrf})"),
                ),
                IosDialect::ArubaAoscx => {
                    (Platform::ArubaAoscx, "static_route.next_vrf".to_string())
                }
                _ => (Platform::CiscoNxos, "static_route.next_vrf".to_string()),
            };
            return Err(RenderError::UnsupportedFeature { platform, feature });
        }
    }
    if dialect == IosDialect::ArubaAoscx && route.vrf != DEFAULT_VRF {
        let _ = write!(line, " vrf {}", route.vrf);
    }
    if let Some(ad) = route.admin_distance {
        if dialect == IosDialect::ArubaAoscx {
            let _ = write!(line, " distance {ad}");
        } else {
            let _ = write!(line, " {ad}");
        }
    }
    if let Some(tag) = route.tag {
        let _ = write!(line, " tag {tag}");
    }
    if !matches!(dialect, IosDialect::CiscoXr | IosDialect::ArubaAoscx)
        && let Some(track) = route.track_id
    {
        let _ = write!(line, " track {track}");
    }
    Ok(line)
}

/// Canonicalizes an EOS or NX-OS `ip|ipv6 route ...` line (mask→CIDR, next-hop interface, NX-OS tail reorder).
pub(crate) fn canonicalize_cidr_static_route_line_cow(
    text: &str,
    dialect: IosDialect,
    canon_iface: fn(&str) -> Cow<'_, str>,
    needs_tail_reorder: Option<fn(&[&str]) -> bool>,
    append_tail: Option<fn(&mut String, &ParsedRouteTail)>,
) -> Cow<'_, str> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() < 4 {
        return Cow::Borrowed(text);
    }
    let is_v6 = tokens[0] == "ipv6";
    let mut idx = 2;
    if dialect == IosDialect::AristaEos && tokens.get(idx) == Some(&"vrf") && idx + 1 < tokens.len()
    {
        idx += 2;
    }
    let needs_mask_conv = !is_v6
        && idx + 1 < tokens.len()
        && tokens[idx].parse::<Ipv4Addr>().is_ok()
        && tokens[idx + 1]
            .parse::<Ipv4Addr>()
            .ok()
            .and_then(mask_to_prefix_len)
            .is_some();
    let nh_idx = if needs_mask_conv { idx + 2 } else { idx + 1 };
    let needs_nh_conv = nh_idx < tokens.len()
        && tokens[nh_idx].parse::<IpAddr>().is_err()
        && matches!(canon_iface(tokens[nh_idx]), Cow::Owned(_));
    let tail_reorder =
        needs_tail_reorder.is_some_and(|f| f(tokens.get(nh_idx + 1..).unwrap_or(&[])));

    if !needs_mask_conv
        && !needs_nh_conv
        && !tail_reorder
        && !text.contains("  ")
        && !text.contains('\t')
    {
        return Cow::Borrowed(text);
    }

    let mut out = String::with_capacity(text.len());
    let _ = write!(out, "{} {}", tokens[0], tokens[1]);
    let mut cur = 2;
    if dialect == IosDialect::AristaEos && tokens.get(cur) == Some(&"vrf") && cur + 1 < tokens.len()
    {
        let _ = write!(out, " vrf {}", tokens[cur + 1]);
        cur += 2;
    }
    if !is_v6
        && cur + 1 < tokens.len()
        && let (Ok(net), Ok(mask)) = (
            tokens[cur].parse::<Ipv4Addr>(),
            tokens[cur + 1].parse::<Ipv4Addr>(),
        )
        && let Some(prefix_len) = mask_to_prefix_len(mask)
    {
        let _ = write!(out, " {net}/{prefix_len}");
        cur += 2;
    } else if cur < tokens.len() {
        let _ = write!(out, " {}", tokens[cur]);
        cur += 1;
    }
    if let Some(append) = append_tail
        && let Some(parsed) = parse_route_tail(&tokens[nh_idx..], dialect)
    {
        append(&mut out, &parsed);
        return Cow::Owned(out);
    }
    if cur < tokens.len() {
        let nh = tokens[cur];
        out.push(' ');
        if nh.parse::<IpAddr>().is_ok() {
            out.push_str(nh);
        } else {
            out.push_str(&canon_iface(nh));
        }
        cur += 1;
    }
    for extra in &tokens[cur..] {
        out.push(' ');
        out.push_str(extra);
    }
    Cow::Owned(out)
}

// ---------------------------------------------------------------------------
// Shared IS-IS interface & OSPF lowering / emission (IOS / EOS)
// ---------------------------------------------------------------------------

/// Lowers a child line of `router ospf` for Cisco IOS or Arista EOS.
pub(crate) fn lower_ospf_child(child: &str, proc: &mut OspfProcess, dialect: IosDialect) -> bool {
    let canon_iface = |raw: &str| match dialect {
        IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
        _ => canonicalize_interface_name(raw),
    };
    if let Some(rid) = strip_parse::<Ipv4Addr>(child, "router-id ") {
        proc.router_id = Some(rid);
        return true;
    }
    if child == "passive-interface default" {
        proc.passive_interface_default = true;
        return true;
    }
    if let Some(iface) = child.strip_prefix("passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.passive_interfaces.insert(name);
            return true;
        }
    }
    if let Some(iface) = child.strip_prefix("no passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.active_interfaces.insert(name);
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("network ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        let parsed = match tokens.as_slice() {
            [cidr, "area", area_s] => cidr.parse::<Ipv4Prefix>().ok().zip(parse_ospf_area(area_s)),
            [ip_s, wc_s, "area", area_s] => (|| {
                let (ip, wc, area) = (
                    ip_s.parse::<Ipv4Addr>().ok()?,
                    wc_s.parse::<Ipv4Addr>().ok()?,
                    parse_ospf_area(area_s)?,
                );
                let len = wildcard_to_prefix_len(wc)?;
                Some((Ipv4Prefix::new(ip, len).ok()?, area))
            })(),
            _ => None,
        };
        if let Some((prefix, area)) = parsed {
            proc.networks.push(OspfNetwork {
                prefix: prefix.canonical(),
                area,
            });
            proc.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            return true;
        }
    }
    if let Some(rest) = child.strip_prefix("area ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [area_s, kind @ ("stub" | "nssa")] = tokens.as_slice()
            && let Some(area) = parse_ospf_area(area_s)
        {
            let entry = proc.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            if *kind == "stub" {
                entry.stub = true;
            } else {
                entry.nssa = true;
            }
            return true;
        }
    }
    if child == "redistribute connected"
        || (dialect == IosDialect::CiscoIos && child == "redistribute connected subnets")
    {
        proc.redistribute_connected = true;
        return true;
    }
    if child == "redistribute static"
        || (dialect == IosDialect::CiscoIos && child == "redistribute static subnets")
    {
        proc.redistribute_static = true;
        return true;
    }
    false
}

/// Attaches pending interface-level OSPF areas and costs to their matching OSPF process.
pub(crate) fn attach_pending_iface_ospf(
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    costs: Vec<(String, u32, NodeId)>,
    areas: Vec<(String, Option<String>, u32, NodeId)>,
) {
    for (iface_name, proc_id_opt, area, node_id) in areas {
        let found = if let Some(proc_id) = proc_id_opt {
            model
                .routing_mut()
                .ospf_processes
                .iter_mut()
                .find(|p| p.process_id == proc_id)
        } else {
            let iface_vrf = model
                .interfaces
                .get(&iface_name)
                .and_then(|i| i.vrf())
                .unwrap_or(DEFAULT_VRF);
            std::sync::Arc::make_mut(&mut model.routing)
                .ospf_processes
                .iter_mut()
                .find(|p| p.vrf == iface_vrf)
        };
        if let Some(ospf) = found {
            ospf.interface_areas.insert(iface_name, area);
            ospf.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            consumed.mark(node_id);
        }
    }
    for (iface_name, cost, node_id) in costs {
        let iface_vrf = model
            .interfaces
            .get(&iface_name)
            .and_then(|i| i.vrf())
            .unwrap_or(DEFAULT_VRF);
        if let Some(ospf) = std::sync::Arc::make_mut(&mut model.routing)
            .ospf_processes
            .iter_mut()
            .find(|p| p.vrf == iface_vrf)
        {
            ospf.interface_costs.insert(iface_name, cost);
            consumed.mark(node_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Shared EOS / NX-OS interface L2, L3, ACL emission & EVPN reconciliation
// ---------------------------------------------------------------------------

/// Lowers interface L3 (description, shutdown, VRF, MTU, IPv4/IPv6 addresses, uRPF) for EOS or NX-OS.
#[allow(clippy::cognitive_complexity)]
/// Lowers common `router isis` child lines (`net`, `is-type`, `vrf`, `passive-interface`)
/// shared between Cisco IOS and Arista EOS.
pub(crate) fn lower_isis_child_common(
    child: &str,
    dialect: IosDialect,
    proc: &mut hier_config_ir::IsisProcess,
    _model: &mut NeutralConfig,
) -> bool {
    let canon_iface = |raw: &str| match dialect {
        IosDialect::AristaEos => canonicalize_eos_interface_name(raw),
        _ => canonicalize_interface_name(raw),
    };
    if let Some(net) = child
        .strip_prefix("net ")
        .and_then(|s| hier_config_ir::IsisNetAddress::parse(s.trim()))
    {
        proc.net_address = Some(net);
        return true;
    }
    if let Some(level) = child
        .strip_prefix("is-type ")
        .and_then(|s| parse_isis_level(s.trim()))
    {
        proc.level = level;
        return true;
    }
    if let Some(vrf_name) = child.strip_prefix("vrf ").map(str::trim)
        && !vrf_name.is_empty()
        && !vrf_name.contains(char::is_whitespace)
    {
        proc.vrf = vrf_name.to_string();
        return true;
    }
    if child == "passive-interface default" {
        proc.passive_interface_default = true;
        return true;
    }
    if let Some(iface) = child.strip_prefix("passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.passive_interfaces.insert(name);
            return true;
        }
    }
    if let Some(iface) = child.strip_prefix("no passive-interface ") {
        let name = canon_iface(iface.trim());
        if !name.is_empty() {
            proc.active_interfaces.insert(name);
            return true;
        }
    }
    false
}

/// Emits `router ospf` processes for Cisco IOS or Arista EOS.
pub(crate) fn emit_ospf_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    for proc in &model.routing.ospf_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("router ospf {}", proc.process_id)
        } else {
            format!("router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let ospf_id = add_line(tree, tree.root, &header, dedup)?;
        if let Some(rid) = proc.router_id {
            add_line(tree, ospf_id, &format!("router-id {rid}"), dedup)?;
        }
        if proc.passive_interface_default {
            tree.add_child(ospf_id, "passive-interface default", dedup, dedup)?;
        }
        for iface in &proc.passive_interfaces {
            add_line(tree, ospf_id, &format!("passive-interface {iface}"), dedup)?;
        }
        for iface in &proc.active_interfaces {
            add_line(
                tree,
                ospf_id,
                &format!("no passive-interface {iface}"),
                dedup,
            )?;
        }
        for net in &proc.networks {
            let line = if dialect == IosDialect::CiscoIos {
                let wc = Ipv4Addr::from_bits(!net.prefix.mask().to_bits());
                format!("network {} {wc} area {}", net.prefix.addr(), net.area)
            } else {
                format!("network {} area {}", net.prefix, net.area)
            };
            add_line(tree, ospf_id, &line, dedup)?;
        }
        crate::ospf_vrf_codecs::emit_ios_eos_ospf_advanced_children(
            tree, ospf_id, proc, model, dedup,
        )?;
        if dialect == IosDialect::CiscoIos
            && let Some(adv) = proc.advanced.as_deref()
        {
            match (adv.admin_distance, adv.external_admin_distance) {
                (Some(int_ad), Some(ext_ad)) => {
                    add_line(
                        tree,
                        ospf_id,
                        &format!(
                            "distance ospf intra-area {int_ad} inter-area {int_ad} external {ext_ad}"
                        ),
                        dedup,
                    )?;
                }
                (None, Some(ext_ad)) => {
                    add_line(
                        tree,
                        ospf_id,
                        &format!("distance ospf external {ext_ad}"),
                        dedup,
                    )?;
                }
                (Some(int_ad), None) => {
                    add_line(tree, ospf_id, &format!("distance {int_ad}"), dedup)?;
                }
                (None, None) => {}
            }
        }
    }
    Ok(())
}
