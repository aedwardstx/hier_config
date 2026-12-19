//! Bidirectional codec helpers for advanced OSPF semantics (stub/totally-stubby,
//! NSSA/totally-NSSA, `default-information originate`, `max-metric router-lsa`,
//! `ip ospf network`, redistribution policies) and cross-VRF route leaking
//! (BGP Route-Targets, VRF import/export route-maps, and Junos `rib-groups`).

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::vrf_leak::{OspfAreaRange, OspfVirtualLink};
use hier_config_ir::{
    BfdProfile, BfdTimers, ConsumedNodes, DEFAULT_VRF, InterfaceBfdConfig, Ipv4Prefix,
    NeutralConfig, NeutralInterface, NeutralVrf, OspfAdvancedConfig, OspfArea, OspfAreaType,
    OspfDefaultOriginate, OspfExternalMetricType, OspfNetworkType, OspfProcess,
    OspfRedistributePolicy, OspfRedistributeSource, RenderError, RibGroup, StructureId,
    StructureKind, StructureRef, VendorExtension, VrfLeakConfig, parse_ospf_area,
};

fn add_node(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
    idemp: bool,
) -> Result<NodeId, RenderError> {
    Ok(tree.add_child(parent, text, idemp, idemp)?)
}

fn add_raw(tree: &mut Tree, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
    add_node(tree, parent, text, false)
}

fn ensure_ospf_area(proc: &mut OspfProcess, area_id: u32) -> &mut OspfArea {
    proc.areas.entry(area_id).or_insert(OspfArea {
        id: area_id,
        stub: false,
        nssa: false,
    })
}

const fn bfd_flag(enabled: bool) -> InterfaceBfdConfig {
    InterfaceBfdConfig {
        enabled,
        timers: None,
        profile: None,
    }
}

fn parse_bfd_triplet(tx_s: &str, rx_s: &str, m_s: &str) -> Option<(u32, u32, u8)> {
    Some((tx_s.parse().ok()?, rx_s.parse().ok()?, m_s.parse().ok()?))
}

fn subnet_mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    let expected = if ones == 0 {
        0u32
    } else {
        u32::MAX << (32 - ones)
    };
    if bits == expected {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

fn prefix_len_to_subnet_mask(prefix_len: u8) -> Ipv4Addr {
    let bits = if prefix_len == 0 {
        0u32
    } else {
        u32::MAX << (32 - u32::from(prefix_len))
    };
    Ipv4Addr::from(bits)
}

fn upsert_virtual_link(adv: &mut OspfAdvancedConfig, vl: OspfVirtualLink) {
    if !adv.virtual_links.iter().any(|existing| {
        existing.transit_area.id == vl.transit_area.id
            && existing.peer_router_id == vl.peer_router_id
    }) {
        adv.virtual_links.push(vl);
    }
}

fn upsert_area_range(adv: &mut OspfAdvancedConfig, range: OspfAreaRange) {
    if let Some(existing) = adv
        .area_ranges
        .iter_mut()
        .find(|r| r.area_id == range.area_id && r.prefix == range.prefix)
    {
        *existing = range;
    } else {
        adv.area_ranges.push(range);
    }
}

fn record_virtual_link(transit_id: u32, peer_s: &str, proc: &mut OspfProcess) -> bool {
    let Ok(peer_router_id) = peer_s.parse::<Ipv4Addr>() else {
        return false;
    };
    let transit_area = *ensure_ospf_area(proc, transit_id);
    upsert_virtual_link(
        proc.advanced_mut(),
        OspfVirtualLink {
            transit_area,
            peer_router_id,
        },
    );
    true
}

fn lower_ios_eos_area_range(area_id: u32, tokens: &[&str], proc: &mut OspfProcess) -> bool {
    let (prefix, mut idx) = if let Some(tok) = tokens.get(2)
        && tok.contains('/')
    {
        let Ok(pfx) = tok.parse::<Ipv4Prefix>() else {
            return false;
        };
        (pfx.canonical(), 3usize)
    } else {
        let (Some(&addr_s), Some(&mask_s)) = (tokens.get(2), tokens.get(3)) else {
            return false;
        };
        let (Ok(addr), Ok(mask)) = (addr_s.parse::<Ipv4Addr>(), mask_s.parse::<Ipv4Addr>()) else {
            return false;
        };
        let Some(plen) = subnet_mask_to_prefix_len(mask) else {
            return false;
        };
        let Ok(pfx) = Ipv4Prefix::new(addr, plen) else {
            return false;
        };
        (pfx.canonical(), 4usize)
    };
    let mut not_advertise = false;
    let mut cost = None;
    while idx < tokens.len() {
        match tokens[idx] {
            "not-advertise" => {
                not_advertise = true;
                idx += 1;
            }
            "advertise" => {
                not_advertise = false;
                idx += 1;
            }
            "cost" => {
                let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
                    return false;
                };
                cost = Some(val);
                idx += 2;
            }
            _ => return false,
        }
    }
    ensure_ospf_area(proc, area_id);
    upsert_area_range(
        proc.advanced_mut(),
        OspfAreaRange {
            area_id,
            prefix,
            not_advertise,
            cost,
        },
    );
    true
}

fn record_junos_area_range(
    area_s: &str,
    pfx_s: &str,
    not_advertise: bool,
    proc: &mut OspfProcess,
) -> bool {
    let Some(area_id) = parse_ospf_area(area_s) else {
        return false;
    };
    let Ok(pfx) = pfx_s.parse::<Ipv4Prefix>() else {
        return false;
    };
    ensure_ospf_area(proc, area_id);
    upsert_area_range(
        proc.advanced_mut(),
        OspfAreaRange {
            area_id,
            prefix: pfx.canonical(),
            not_advertise,
            cost: None,
        },
    );
    true
}

fn ensure_vrf_leak<'a>(model: &'a mut NeutralConfig, vrf_name: &str) -> &'a mut VrfLeakConfig {
    ensure_vrf(model, vrf_name).leak_policy_mut()
}

fn ensure_vrf<'a>(model: &'a mut NeutralConfig, vrf_name: &str) -> &'a mut NeutralVrf {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, vrf_name));
    model
        .vrfs
        .entry(vrf_name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vrf_name.to_string(),
            ..NeutralVrf::default()
        })
}

fn record_route_policy_ref(model: &mut NeutralConfig, name: &str, context: String, line: &str) {
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(StructureKind::RoutePolicy, name),
        context,
        line_text: Some(line.to_string()),
    });
}

/// Lowers advanced OSPF child statements inside an IOS or EOS `router ospf` stanza.
///
/// Returns `true` if `child` was recognized and consumed.
pub fn lower_ios_eos_ospf_advanced_child(
    child: &str,
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
) -> bool {
    // Handle Cisco IOS passive-interface default reset semantics:
    // - `passive-interface default` makes all interfaces passive (clearing prior active exceptions)
    // - `no passive-interface default` makes all interfaces active (clearing prior passive exceptions)
    if child == "passive-interface default" {
        proc.passive_interface_default = true;
        proc.active_interfaces.clear();
        return true;
    }
    if child == "no passive-interface default" {
        proc.passive_interface_default = false;
        proc.passive_interfaces.clear();
        return true;
    }

    if let Some(rest) = child.strip_prefix("area ") {
        return lower_ios_eos_area_line(rest, proc);
    }

    if child == "default-information originate"
        || child.starts_with("default-information originate ")
    {
        return lower_default_information_originate(child, proc, model);
    }

    if let Some(rest) = child.strip_prefix("default-metric ") {
        if let Ok(metric) = rest.trim().parse::<u32>() {
            proc.advanced_mut().default_metric = Some(metric);
            return true;
        }
        return false;
    }

    if child == "max-metric router-lsa" || child.starts_with("max-metric router-lsa ") {
        let tokens: Vec<&str> = child.split_whitespace().collect();
        let mut include_stub = false;
        let mut summary_lsa: Option<u32> = None;
        let mut idx = 2;
        while idx < tokens.len() {
            match tokens[idx] {
                "include-stub" => {
                    include_stub = true;
                    idx += 1;
                }
                "summary-lsa" => {
                    if let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) {
                        summary_lsa = Some(val);
                        idx += 2;
                    } else {
                        summary_lsa = Some(16_711_680);
                        idx += 1;
                    }
                }
                _ => return false,
            }
        }
        let adv = proc.advanced_mut();
        adv.max_metric_router_lsa = true;
        adv.max_metric_include_stub = include_stub;
        adv.max_metric_summary_lsa = summary_lsa;
        return true;
    }

    if child == "bfd all-interfaces" {
        proc.advanced_mut().bfd_all_interfaces = true;
        return true;
    }

    if let Some(rest) = child.strip_prefix("redistribute ") {
        return lower_ospf_redistribute(rest, child, proc, model);
    }

    false
}

fn lower_ios_eos_area_line(rest: &str, proc: &mut OspfProcess) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let Some(area_id) = parse_ospf_area(tokens[0]) else {
        return false;
    };

    match tokens[1] {
        "stub" => {
            let no_summary = tokens[2..].contains(&"no-summary");
            if tokens.len() > 2 && !no_summary {
                return false;
            }
            ensure_ospf_area(proc, area_id).stub = true;
            if no_summary {
                proc.advanced_mut()
                    .area_types
                    .insert(area_id, OspfAreaType::TotallyStubby);
            }
            true
        }
        "nssa" => {
            let mut no_summary = false;
            let mut no_redistribution = false;
            let mut default_originate = false;
            for &tok in &tokens[2..] {
                match tok {
                    "no-summary" => no_summary = true,
                    "no-redistribution" => no_redistribution = true,
                    "default-information-originate" => default_originate = true,
                    _ => return false,
                }
            }
            ensure_ospf_area(proc, area_id).nssa = true;
            if no_summary || no_redistribution || default_originate {
                let adv = proc.advanced_mut();
                if no_summary {
                    adv.area_types.insert(area_id, OspfAreaType::TotallyNssa);
                }
                if no_redistribution {
                    adv.nssa_no_redistribution.insert(area_id);
                }
                if default_originate {
                    adv.nssa_default_originate.insert(area_id);
                }
            }
            true
        }
        "virtual-link" => tokens.len() == 3 && record_virtual_link(area_id, tokens[2], proc),
        "range" => lower_ios_eos_area_range(area_id, &tokens, proc),
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_ospf_external_opt(
    tokens: &[&str],
    idx: &mut usize,
    metric: &mut Option<u32>,
    metric_type: &mut OspfExternalMetricType,
    route_map: &mut Option<String>,
    model: &mut NeutralConfig,
    context: &str,
    full_line: &str,
) -> Option<bool> {
    match tokens[*idx] {
        "metric" => {
            let Some(val) = tokens.get(*idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
                return Some(false);
            };
            *metric = Some(val);
            *idx += 2;
            Some(true)
        }
        "metric-type" => {
            *metric_type = match tokens.get(*idx + 1).copied() {
                Some("1") => OspfExternalMetricType::E1,
                Some("2") => OspfExternalMetricType::E2,
                _ => return Some(false),
            };
            *idx += 2;
            Some(true)
        }
        "route-map" => {
            let Some(&rm) = tokens.get(*idx + 1) else {
                return Some(false);
            };
            *route_map = Some(rm.to_string());
            record_route_policy_ref(model, rm, context.to_string(), full_line);
            *idx += 2;
            Some(true)
        }
        _ => None,
    }
}

fn append_ospf_external_opts(
    line: &mut String,
    metric: Option<u32>,
    metric_type: OspfExternalMetricType,
    route_map: Option<&str>,
) {
    if let Some(m) = metric {
        let _ = write!(line, " metric {m}");
    }
    if metric_type == OspfExternalMetricType::E1 {
        line.push_str(" metric-type 1");
    }
    if let Some(rm) = route_map {
        let _ = write!(line, " route-map {rm}");
    }
}

fn lower_default_information_originate(
    child: &str,
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
) -> bool {
    let rest = child
        .strip_prefix("default-information originate")
        .unwrap_or("")
        .trim();
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut cfg = OspfDefaultOriginate::default();
    let context = format!(
        "router ospf {} default-information originate",
        proc.process_id
    );
    let mut idx = 0;
    while idx < tokens.len() {
        if tokens[idx] == "always" {
            cfg.always = true;
            idx += 1;
        } else if let Some(ok) = parse_ospf_external_opt(
            &tokens,
            &mut idx,
            &mut cfg.metric,
            &mut cfg.metric_type,
            &mut cfg.route_map,
            model,
            &context,
            child,
        ) {
            if !ok {
                return false;
            }
        } else {
            return false;
        }
    }
    proc.advanced_mut().default_information_originate = Some(cfg);
    true
}

fn lower_ospf_redistribute(
    rest: &str,
    full_line: &str,
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(&src_tok) = tokens.first() else {
        return false;
    };
    let (source, eigrp_asn, mut idx) = match src_tok {
        "connected" | "direct" => (Some(OspfRedistributeSource::Connected), None, 1),
        "static" => (Some(OspfRedistributeSource::Static), None, 1),
        "bgp" => {
            // Optional ASN token after `redistribute bgp` (e.g. `redistribute bgp 65001 subnets`)
            let next_idx = if tokens.get(1).is_some_and(|t| t.parse::<u32>().is_ok()) {
                2
            } else {
                1
            };
            (Some(OspfRedistributeSource::Bgp), None, next_idx)
        }
        "eigrp" => {
            let Some(asn) = tokens.get(1).and_then(|t| t.parse::<u32>().ok()) else {
                return false;
            };
            (None, Some(asn), 2)
        }
        _ => return false,
    };

    let mut policy = OspfRedistributePolicy {
        enabled: true,
        route_map: None,
        metric: None,
        metric_type: OspfExternalMetricType::E2,
    };
    let context = format!("router ospf {} redistribute {src_tok}", proc.process_id);

    while idx < tokens.len() {
        if tokens[idx] == "subnets" {
            idx += 1;
        } else if let Some(ok) = parse_ospf_external_opt(
            &tokens,
            &mut idx,
            &mut policy.metric,
            &mut policy.metric_type,
            &mut policy.route_map,
            model,
            &context,
            full_line,
        ) {
            if !ok {
                return false;
            }
        } else {
            return false;
        }
    }

    if let Some(asn) = eigrp_asn {
        proc.advanced_mut().redistribute_eigrp.insert(asn, policy);
        return true;
    }

    let Some(source) = source else {
        return false;
    };

    match source {
        OspfRedistributeSource::Connected => proc.redistribute_connected = true,
        OspfRedistributeSource::Static => proc.redistribute_static = true,
        OspfRedistributeSource::Bgp => {}
    }

    // Store in `ospf_advanced` whenever non-trivial options are present or source is BGP.
    if source == OspfRedistributeSource::Bgp
        || policy.route_map.is_some()
        || policy.metric.is_some()
        || policy.metric_type != OspfExternalMetricType::E2
    {
        proc.advanced_mut()
            .redistribute_policies
            .insert(source, policy);
    }

    true
}

enum OspfIfaceAttr {
    NetworkType(OspfNetworkType),
    NonBroadcast,
    Priority(u8),
    Hello(u16),
    Dead(u16),
    MtuIgnore,
    Bfd(bool),
}

fn parse_ios_eos_ospf_iface_attr(child: &str) -> Option<OspfIfaceAttr> {
    match child {
        "ip ospf network point-to-point" => {
            Some(OspfIfaceAttr::NetworkType(OspfNetworkType::PointToPoint))
        }
        "ip ospf network broadcast" => Some(OspfIfaceAttr::NetworkType(OspfNetworkType::Broadcast)),
        "ip ospf network loopback" => Some(OspfIfaceAttr::NetworkType(OspfNetworkType::Loopback)),
        "ip ospf network non-broadcast" => Some(OspfIfaceAttr::NonBroadcast),
        "ip ospf mtu-ignore" => Some(OspfIfaceAttr::MtuIgnore),
        "ip ospf bfd" => Some(OspfIfaceAttr::Bfd(true)),
        "ip ospf bfd disable" => Some(OspfIfaceAttr::Bfd(false)),
        _ => {
            if let Some(s) = child.strip_prefix("ip ospf priority ") {
                s.trim().parse().ok().map(OspfIfaceAttr::Priority)
            } else if let Some(s) = child.strip_prefix("ip ospf hello-interval ") {
                s.trim().parse().ok().map(OspfIfaceAttr::Hello)
            } else if let Some(s) = child.strip_prefix("ip ospf dead-interval ") {
                s.trim().parse().ok().map(OspfIfaceAttr::Dead)
            } else {
                None
            }
        }
    }
}

/// Scans `interface <name>` stanzas in an IOS or EOS tree for `ip ospf network <type>`
/// and attaches them to the matching [`OspfAdvancedConfig`].
pub fn lower_ios_eos_ospf_interface_network_types(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: fn(&str) -> String,
) {
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(raw_name) = tree.arena[top_id].text.strip_prefix("interface ") else {
            continue;
        };
        let mut iface_name_cache: Option<String> = None;
        for child_id in tree.arena[top_id].children.iter() {
            let Some(attr) = parse_ios_eos_ospf_iface_attr(tree.arena[child_id].text.trim()) else {
                continue;
            };
            let iface_name =
                iface_name_cache.get_or_insert_with(|| canonicalize_iface(raw_name.trim()));
            if iface_name.is_empty() {
                break;
            }
            let iface_vrf = model
                .interfaces
                .get(iface_name.as_str())
                .and_then(|i| i.vrf())
                .unwrap_or(DEFAULT_VRF)
                .to_string();
            if let Some(proc) = model
                .routing
                .ospf_processes
                .iter_mut()
                .find(|p| p.vrf == iface_vrf)
            {
                let adv = proc.advanced_mut();
                match attr {
                    OspfIfaceAttr::NetworkType(nt) => {
                        adv.ospf_network_type.insert(iface_name.clone(), nt);
                    }
                    OspfIfaceAttr::NonBroadcast => {
                        adv.ospf_non_broadcast_interfaces.insert(iface_name.clone());
                    }
                    OspfIfaceAttr::Priority(p) => {
                        adv.ospf_priority.insert(iface_name.clone(), p);
                    }
                    OspfIfaceAttr::Hello(h) => {
                        adv.ospf_hello_interval.insert(iface_name.clone(), h);
                    }
                    OspfIfaceAttr::Dead(d) => {
                        adv.ospf_dead_interval.insert(iface_name.clone(), d);
                    }
                    OspfIfaceAttr::MtuIgnore => {
                        adv.ospf_mtu_ignore.insert(iface_name.clone());
                    }
                    OspfIfaceAttr::Bfd(enabled) => {
                        adv.bfd_interfaces
                            .insert(iface_name.clone(), bfd_flag(enabled));
                    }
                }
                consumed.mark(child_id);
            }
        }
    }
}

/// Emits advanced OSPF child lines (area types, `default-information originate`,
/// `max-metric router-lsa`, and redistribution policies) under `ospf_id`.
///
/// # Errors
///
/// Propagates tree construction errors as [`RenderError`].
pub fn emit_ios_eos_ospf_advanced_children(
    tree: &mut Tree,
    ospf_id: NodeId,
    proc: &OspfProcess,
    _model: &NeutralConfig,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    let adv = proc.advanced.as_deref();

    emit_ios_eos_ospf_area_lines(tree, ospf_id, proc, adv, check_idempotency)?;

    if let Some(a) = adv {
        if let Some(def) = &a.default_information_originate {
            let mut line = String::from("default-information originate");
            if def.always {
                line.push_str(" always");
            }
            append_ospf_external_opts(
                &mut line,
                def.metric,
                def.metric_type,
                def.route_map.as_deref(),
            );
            add_node(tree, ospf_id, &line, check_idempotency)?;
        }
        if let Some(metric) = a.default_metric {
            add_node(
                tree,
                ospf_id,
                &format!("default-metric {metric}"),
                check_idempotency,
            )?;
        }
        if a.max_metric_router_lsa {
            let mut line = String::from("max-metric router-lsa");
            if a.max_metric_include_stub {
                line.push_str(" include-stub");
            }
            if let Some(cost) = a.max_metric_summary_lsa {
                let _ = write!(line, " summary-lsa {cost}");
            }
            add_node(tree, ospf_id, &line, check_idempotency)?;
        }
        if a.bfd_all_interfaces {
            add_node(tree, ospf_id, "bfd all-interfaces", check_idempotency)?;
        }
    }

    emit_ios_eos_ospf_redistribute_lines(tree, ospf_id, proc, adv, check_idempotency)
}

fn emit_ios_eos_ospf_redistribute_lines(
    tree: &mut Tree,
    ospf_id: NodeId,
    proc: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    for (name, enabled, source) in [
        (
            "connected",
            proc.redistribute_connected,
            OspfRedistributeSource::Connected,
        ),
        (
            "static",
            proc.redistribute_static,
            OspfRedistributeSource::Static,
        ),
        ("bgp", false, OspfRedistributeSource::Bgp),
    ] {
        emit_redistribute_line(
            tree,
            ospf_id,
            name,
            enabled,
            adv.and_then(|a| a.redistribute_policies.get(&source)),
            check_idempotency,
        )?;
    }
    if let Some(a) = adv {
        for (&asn, eigrp_pol) in &a.redistribute_eigrp {
            if eigrp_pol.enabled {
                emit_redistribute_line(
                    tree,
                    ospf_id,
                    &format!("eigrp {asn}"),
                    true,
                    Some(eigrp_pol),
                    check_idempotency,
                )?;
            }
        }
    }

    Ok(())
}

fn emit_ios_eos_ospf_area_lines(
    tree: &mut Tree,
    ospf_id: NodeId,
    proc: &OspfProcess,
    adv: Option<&OspfAdvancedConfig>,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    let mut area_ids: std::collections::BTreeSet<u32> = proc.areas.keys().copied().collect();
    if let Some(a) = adv {
        area_ids.extend(a.area_types.keys().copied());
    }
    for area_id in area_ids {
        let ty = adv.map_or_else(
            || {
                proc.areas.get(&area_id).map_or(OspfAreaType::Normal, |a| {
                    if a.stub {
                        OspfAreaType::Stub
                    } else if a.nssa {
                        OspfAreaType::Nssa
                    } else {
                        OspfAreaType::Normal
                    }
                })
            },
            |a| a.effective_area_type(area_id, proc.areas.get(&area_id)),
        );
        match ty {
            OspfAreaType::Normal => {}
            OspfAreaType::Stub => {
                add_node(
                    tree,
                    ospf_id,
                    &format!("area {area_id} stub"),
                    check_idempotency,
                )?;
            }
            OspfAreaType::TotallyStubby => {
                add_node(
                    tree,
                    ospf_id,
                    &format!("area {area_id} stub no-summary"),
                    check_idempotency,
                )?;
            }
            OspfAreaType::Nssa | OspfAreaType::TotallyNssa => {
                let mut line = format!("area {area_id} nssa");
                if adv.is_some_and(|a| a.nssa_no_redistribution.contains(&area_id)) {
                    line.push_str(" no-redistribution");
                }
                if ty == OspfAreaType::TotallyNssa {
                    line.push_str(" no-summary");
                }
                if adv.is_some_and(|a| a.nssa_default_originate.contains(&area_id)) {
                    line.push_str(" default-information-originate");
                }
                add_node(tree, ospf_id, &line, check_idempotency)?;
            }
        }
    }
    if let Some(a) = adv {
        for vl in &a.virtual_links {
            add_node(
                tree,
                ospf_id,
                &format!(
                    "area {} virtual-link {}",
                    vl.transit_area.id, vl.peer_router_id
                ),
                check_idempotency,
            )?;
        }
        for range in &a.area_ranges {
            let mask = prefix_len_to_subnet_mask(range.prefix.prefix_len());
            let mut line = format!(
                "area {} range {} {mask}",
                range.area_id,
                range.prefix.addr()
            );
            if range.not_advertise {
                line.push_str(" not-advertise");
            }
            if let Some(c) = range.cost {
                let _ = write!(line, " cost {c}");
            }
            add_node(tree, ospf_id, &line, check_idempotency)?;
        }
    }
    Ok(())
}

fn emit_redistribute_line(
    tree: &mut Tree,
    ospf_id: NodeId,
    source_name: &str,
    enabled: bool,
    policy: Option<&OspfRedistributePolicy>,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    if !enabled && !policy.is_some_and(|p| p.enabled) {
        return Ok(());
    }
    let mut line = format!("redistribute {source_name}");
    if let Some(pol) = policy {
        append_ospf_external_opts(
            &mut line,
            pol.metric,
            pol.metric_type,
            pol.route_map.as_deref(),
        );
    }
    add_node(tree, ospf_id, &line, check_idempotency)?;
    Ok(())
}

/// Emits `ip ospf network <type>` on an IOS/EOS interface stanza if configured.
///
/// # Errors
///
/// Propagates tree construction errors as [`RenderError`].
pub fn emit_ios_eos_interface_ospf_network_type(
    tree: &mut Tree,
    iface_id: NodeId,
    iface_name: &str,
    iface_vrf: &str,
    model: &NeutralConfig,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    for ospf in &model.routing.ospf_processes {
        if ospf.vrf != iface_vrf {
            continue;
        }
        let Some(adv) = ospf.advanced.as_deref() else {
            continue;
        };
        let mut emitted_any = false;
        if let Some(nt) = adv.ospf_network_type.get(iface_name) {
            let suffix = match nt {
                OspfNetworkType::PointToPoint => "point-to-point",
                OspfNetworkType::Broadcast => "broadcast",
                OspfNetworkType::Loopback => "loopback",
            };
            add_node(
                tree,
                iface_id,
                &format!("ip ospf network {suffix}"),
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if adv.ospf_non_broadcast_interfaces.contains(iface_name) {
            add_node(
                tree,
                iface_id,
                "ip ospf network non-broadcast",
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if let Some(&prio) = adv.ospf_priority.get(iface_name) {
            add_node(
                tree,
                iface_id,
                &format!("ip ospf priority {prio}"),
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if let Some(&hello) = adv.ospf_hello_interval.get(iface_name) {
            add_node(
                tree,
                iface_id,
                &format!("ip ospf hello-interval {hello}"),
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if let Some(&dead) = adv.ospf_dead_interval.get(iface_name) {
            add_node(
                tree,
                iface_id,
                &format!("ip ospf dead-interval {dead}"),
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if adv.ospf_mtu_ignore.contains(iface_name) {
            add_node(tree, iface_id, "ip ospf mtu-ignore", check_idempotency)?;
            emitted_any = true;
        }
        if let Some(bfd_cfg) = adv.bfd_interfaces.get(iface_name) {
            let line = if bfd_cfg.enabled {
                "ip ospf bfd"
            } else {
                "ip ospf bfd disable"
            };
            add_node(tree, iface_id, line, check_idempotency)?;
            emitted_any = true;
        }
        if emitted_any {
            break;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// VRF Route-Target & Route-Map leaking codecs (IOS / EOS / XR)
// ---------------------------------------------------------------------------

/// Lowers IOS VRF `import map`, `export map`, and `address-family ipv4` route-target
/// sub-stanzas into `model.vrfs` and `model.vrf_leak_configs`.
pub fn lower_ios_vrf_leak_children(
    tree: &Tree,
    vrf_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let children: Vec<NodeId> = tree.arena[vrf_id].children.iter().collect();
    for child_id in children {
        let child_text = tree.arena[child_id].text.trim();
        if lower_vrf_leak_leaf(child_text, vrf_name, model) {
            consumed.mark(child_id);
        } else if child_text == "address-family ipv4" || child_text == "address-family ipv4 unicast"
        {
            for af_child_id in tree.arena[child_id].children.iter() {
                let af_text = tree.arena[af_child_id].text.trim();
                if lower_vrf_leak_leaf(af_text, vrf_name, model) {
                    consumed.mark(af_child_id);
                }
            }
        }
    }
}

fn insert_vrf_rt(
    model: &mut NeutralConfig,
    vrf_name: &str,
    rt: &str,
    import: bool,
    export: bool,
    also_leak: bool,
) {
    let vrf = ensure_vrf(model, vrf_name);
    if import {
        vrf.import_route_targets.insert(rt.to_string());
    }
    if export {
        vrf.export_route_targets.insert(rt.to_string());
    }
    if also_leak {
        let leak = vrf.leak_policy_mut();
        if import {
            leak.import_route_targets.insert(rt.to_string());
        }
        if export {
            leak.export_route_targets.insert(rt.to_string());
        }
    }
}

fn set_vrf_route_map(
    model: &mut NeutralConfig,
    vrf_name: &str,
    rm: &str,
    is_import: bool,
    label: &str,
    line: &str,
) {
    let leak = ensure_vrf_leak(model, vrf_name);
    if is_import {
        leak.import_route_map = Some(rm.to_string());
    } else {
        leak.export_route_map = Some(rm.to_string());
    }
    record_route_policy_ref(model, rm, format!("vrf {vrf_name} {label}"), line);
}

fn lower_vrf_leak_leaf(text: &str, vrf_name: &str, model: &mut NeutralConfig) -> bool {
    if let Some(rt) = text.strip_prefix("route-target import ") {
        insert_vrf_rt(model, vrf_name, rt.trim(), true, false, false);
    } else if let Some(rt) = text.strip_prefix("route-target export ") {
        insert_vrf_rt(model, vrf_name, rt.trim(), false, true, false);
    } else if let Some(rt) = text.strip_prefix("route-target both ") {
        insert_vrf_rt(model, vrf_name, rt.trim(), true, true, false);
    } else if let Some(rm) = text.strip_prefix("import map ") {
        set_vrf_route_map(model, vrf_name, rm.trim(), true, "import map", text);
    } else if let Some(rm) = text.strip_prefix("export map ") {
        set_vrf_route_map(model, vrf_name, rm.trim(), false, "export map", text);
    } else {
        return false;
    }
    true
}

/// Emits IOS `import map` / `export map` under a `vrf definition` stanza.
///
/// # Errors
///
/// Propagates tree construction errors as [`RenderError`].
pub fn emit_ios_vrf_leak_children(
    tree: &mut Tree,
    vrf_id: NodeId,
    vrf_name: &str,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    if let Some(leak) = model
        .vrfs
        .get(vrf_name)
        .and_then(|v| v.leak_policy.as_deref())
    {
        if let Some(rm) = &leak.import_route_map {
            add_node(tree, vrf_id, &format!("import map {rm}"), true)?;
        }
        if let Some(rm) = &leak.export_route_map {
            add_node(tree, vrf_id, &format!("export map {rm}"), true)?;
        }
    }
    Ok(())
}

/// Lowers EOS VRF `route-target import|export|both` lines from `router bgp <asn> -> vrf <name>`.
pub fn lower_eos_bgp_vrf_route_targets(
    tree: &Tree,
    vrf_node_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[vrf_node_id].children.iter() {
        let tokens: Vec<&str> = tree.arena[cid].text.split_whitespace().collect();
        let dir_rt = match tokens.as_slice() {
            ["route-target", dir, rt] | ["route-target", dir, "ipv4" | "evpn", rt] => {
                Some((*dir, *rt))
            }
            _ => None,
        };
        if let Some((dir, rt)) = dir_rt {
            match dir {
                "import" => insert_vrf_rt(model, vrf_name, rt, true, false, true),
                "export" => insert_vrf_rt(model, vrf_name, rt, false, true, true),
                "both" => insert_vrf_rt(model, vrf_name, rt, true, true, true),
                _ => continue,
            }
            consumed.mark(cid);
        }
    }
}

/// Lowers Cisco IOS-XR `vrf <name> -> address-family ipv4 unicast` route-target and
/// route-policy leaking directives.
pub fn lower_xr_vrf_leak_children(
    tree: &Tree,
    vrf_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for child_id in tree.arena[vrf_id].children.iter() {
        let text = tree.arena[child_id].text.trim();
        if text != "address-family ipv4 unicast" && text != "address-family ipv4" {
            continue;
        }
        let mut all_ok = true;
        for af_id in tree.arena[child_id].children.iter() {
            let af_text = tree.arena[af_id].text.trim();
            if af_text == "import route-target" || af_text == "export route-target" {
                let is_import = af_text.starts_with("import");
                for rt_id in tree.arena[af_id].children.iter() {
                    let rt = tree.arena[rt_id].text.trim();
                    if !rt.is_empty() {
                        insert_vrf_rt(model, vrf_name, rt, is_import, !is_import, true);
                        consumed.mark(rt_id);
                    }
                }
                consumed.mark(af_id);
            } else if let Some(rt) = af_text.strip_prefix("import route-target ") {
                insert_vrf_rt(model, vrf_name, rt.trim(), true, false, true);
                consumed.mark(af_id);
            } else if let Some(rt) = af_text.strip_prefix("export route-target ") {
                insert_vrf_rt(model, vrf_name, rt.trim(), false, true, true);
                consumed.mark(af_id);
            } else if let Some(pol) = af_text.strip_prefix("import route-policy ") {
                set_vrf_route_map(
                    model,
                    vrf_name,
                    pol.trim(),
                    true,
                    "import route-policy",
                    af_text,
                );
                consumed.mark(af_id);
            } else if let Some(pol) = af_text.strip_prefix("export route-policy ") {
                set_vrf_route_map(
                    model,
                    vrf_name,
                    pol.trim(),
                    false,
                    "export route-policy",
                    af_text,
                );
                consumed.mark(af_id);
            } else {
                all_ok = false;
            }
        }
        if all_ok {
            consumed.mark(child_id);
        }
    }
}

/// Emits Cisco IOS-XR `address-family ipv4 unicast` route-target and route-policy blocks.
///
/// # Errors
///
/// Propagates tree construction errors as [`RenderError`].
pub fn emit_xr_vrf_leak_children(
    tree: &mut Tree,
    vrf_id: NodeId,
    vrf: &NeutralVrf,
    _model: &NeutralConfig,
) -> Result<(), RenderError> {
    let leak = vrf.leak_policy.as_deref();
    let has_rts = !vrf.import_route_targets.is_empty() || !vrf.export_route_targets.is_empty();
    let has_pols =
        leak.is_some_and(|l| l.import_route_map.is_some() || l.export_route_map.is_some());
    if !has_rts && !has_pols {
        return Ok(());
    }
    let af_id = add_raw(tree, vrf_id, "address-family ipv4 unicast")?;
    for (header, rts) in [
        ("import route-target", &vrf.import_route_targets),
        ("export route-target", &vrf.export_route_targets),
    ] {
        if !rts.is_empty() {
            let block = add_raw(tree, af_id, header)?;
            for rt in rts {
                add_raw(tree, block, rt)?;
            }
        }
    }
    if let Some(l) = leak {
        if let Some(pol) = &l.import_route_map {
            add_raw(tree, af_id, &format!("import route-policy {pol}"))?;
        }
        if let Some(pol) = &l.export_route_map {
            add_raw(tree, af_id, &format!("export route-policy {pol}"))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Junos OSPF advanced, `routing-options rib-groups`, and `vrf-target`
// ---------------------------------------------------------------------------

/// Lowers advanced Junos `set protocols ospf ...` tokens.
pub fn lower_junos_ospf_advanced_tokens(
    rest: &[&str],
    proc: &mut OspfProcess,
    _model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["area", area_s, "stub", "no-summaries"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ensure_ospf_area(proc, area).stub = true;
            proc.advanced_mut()
                .area_types
                .insert(area, OspfAreaType::TotallyStubby);
            true
        }
        ["area", area_s, "nssa", "no-summaries"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ensure_ospf_area(proc, area).nssa = true;
            proc.advanced_mut()
                .area_types
                .insert(area, OspfAreaType::TotallyNssa);
            true
        }
        ["area", area_s, "nssa", "default-lsa", ..] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ensure_ospf_area(proc, area).nssa = true;
            let adv = proc.advanced_mut();
            adv.area_types.entry(area).or_insert(OspfAreaType::Nssa);
            adv.nssa_default_originate.insert(area);
            true
        }
        ["area", area_s, "interface", iface, "interface-type", ty] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            let nt = match *ty {
                "p2p" | "point-to-point" => OspfNetworkType::PointToPoint,
                "broadcast" => OspfNetworkType::Broadcast,
                _ => return false,
            };
            proc.interface_areas.insert((*iface).to_string(), area);
            ensure_ospf_area(proc, area);
            proc.advanced_mut()
                .ospf_network_type
                .insert((*iface).to_string(), nt);
            true
        }
        ["area", area_s, "virtual-link", "neighbor-id", peer_s] => parse_ospf_area(area_s)
            .is_some_and(|transit_id| record_virtual_link(transit_id, peer_s, proc)),
        [
            "area",
            _backbone_s,
            "virtual-link",
            "neighbor-id",
            peer_s,
            "transit-area",
            transit_s,
        ] => parse_ospf_area(transit_s)
            .is_some_and(|transit_id| record_virtual_link(transit_id, peer_s, proc)),
        ["area", area_s, "area-range", pfx_s] => {
            record_junos_area_range(area_s, pfx_s, false, proc)
        }
        ["area", area_s, "area-range", pfx_s, "restrict"] => {
            record_junos_area_range(area_s, pfx_s, true, proc)
        }
        ["overload"] => {
            proc.advanced_mut().max_metric_router_lsa = true;
            true
        }
        _ => false,
    }
}

/// Maps a Junos RIB table name (`inet.0`, `inet6.0`, `VRF_A.inet.0`) to its canonical VRF name.
#[must_use]
pub fn junos_rib_name_to_vrf(rib_name: &str) -> &str {
    let trimmed = rib_name.trim();
    if trimmed == "inet.0" || trimmed == "inet6.0" {
        return DEFAULT_VRF;
    }
    if let Some(vrf) = trimmed
        .strip_suffix(".inet.0")
        .or_else(|| trimmed.strip_suffix(".inet6.0"))
        && !vrf.is_empty()
    {
        return vrf;
    }
    trimmed
}

/// Maps a canonical VRF name to its Junos IPv4 RIB table name (`inet.0` or `<vrf>.inet.0`).
#[must_use]
pub fn vrf_to_junos_rib_name(vrf: &str) -> String {
    if vrf == DEFAULT_VRF {
        "inet.0".to_string()
    } else {
        format!("{vrf}.inet.0")
    }
}

fn ensure_junos_rib_group<'a>(
    vendor_ext: &'a mut Option<Box<VendorExtension>>,
    name: &str,
) -> &'a mut RibGroup {
    vendor_ext
        .get_or_insert_with(|| Box::new(VendorExtension::for_platform(Platform::JuniperJunos)))
        .data_mut()
        .rib_groups
        .entry(name.to_string())
        .or_insert_with(|| RibGroup {
            name: name.to_string(),
            ..RibGroup::default()
        })
}

/// Lowers Junos `set routing-options rib-groups ...` and `interface-routes rib-group ...` tokens.
pub fn lower_junos_rib_group_tokens(
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> bool {
    match rest {
        ["rib-groups", name, "export-rib", rib] => {
            ensure_junos_rib_group(vendor_ext, name).source_vrf =
                Some(junos_rib_name_to_vrf(rib).to_string());
            true
        }
        ["rib-groups", name, "import-rib", ribs @ ..] if !ribs.is_empty() => {
            let rg = ensure_junos_rib_group(vendor_ext, name);
            for &tok in ribs {
                let cleaned = tok.trim_matches(|c| c == '[' || c == ']');
                if cleaned.is_empty() {
                    continue;
                }
                let vrf = junos_rib_name_to_vrf(cleaned).to_string();
                if rg.source_vrf.is_none() && rg.target_vrfs.is_empty() {
                    rg.source_vrf = Some(vrf);
                } else if rg.source_vrf.as_deref() != Some(vrf.as_str())
                    && !rg.target_vrfs.iter().any(|r| r == &vrf)
                {
                    rg.target_vrfs.push(vrf);
                }
            }
            true
        }
        ["rib-groups", name, "import-policy", pol] => {
            ensure_junos_rib_group(vendor_ext, name).import_policy = Some((*pol).to_string());
            record_route_policy_ref(
                model,
                pol,
                format!("routing-options rib-groups {name} import-policy"),
                line_text,
            );
            true
        }
        ["interface-routes", "rib-group", "inet" | "inet6", _name] => true,
        _ => false,
    }
}

/// Lowers Junos `set routing-instances <vrf> vrf-target ...` tokens.
pub fn lower_junos_vrf_target_tokens(
    vrf_name: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
) -> bool {
    let (rt, import, export) = match rest {
        ["vrf-target", rt] => (*rt, true, true),
        ["vrf-target", "import", rt] => (*rt, true, false),
        ["vrf-target", "export", rt] => (*rt, false, true),
        _ => return false,
    };
    let clean = rt.strip_prefix("target:").unwrap_or(rt);
    insert_vrf_rt(model, vrf_name, clean, import, export, true);
    true
}

/// Emits Junos `set routing-options rib-groups ...` lines.
///
/// # Errors
///
/// Propagates tree construction errors as [`RenderError`].
pub fn emit_junos_rib_groups(
    tree: &mut Tree,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    let Some(ext) = vendor_ext else {
        return Ok(());
    };
    for rg in ext.data().rib_groups.values() {
        let pfx = format!("set routing-options rib-groups {}", rg.name);
        if let Some(src) = &rg.source_vrf {
            let exp_rib = vrf_to_junos_rib_name(src);
            add_raw(tree, tree.root, &format!("{pfx} export-rib {exp_rib}"))?;
            add_raw(tree, tree.root, &format!("{pfx} import-rib {exp_rib}"))?;
        }
        for target in &rg.target_vrfs {
            let imp_rib = vrf_to_junos_rib_name(target);
            add_raw(tree, tree.root, &format!("{pfx} import-rib {imp_rib}"))?;
        }
        if let Some(pol) = &rg.import_policy {
            add_raw(tree, tree.root, &format!("{pfx} import-policy {pol}"))?;
        }
    }
    Ok(())
}

/// Emits advanced Junos `set protocols ospf ...` lines for `proc`.
///
/// # Errors
///
/// Propagates tree construction errors as [`RenderError`].
pub fn emit_junos_ospf_advanced(
    tree: &mut Tree,
    proc: &OspfProcess,
    _model: &NeutralConfig,
) -> Result<(), RenderError> {
    let Some(adv) = proc.advanced.as_deref() else {
        return Ok(());
    };
    for (&area_id, &ty) in &adv.area_types {
        let dotted = hier_config_ir::format_ospf_area_dotted(area_id);
        let suffix = match ty {
            OspfAreaType::TotallyStubby => "stub no-summaries",
            OspfAreaType::TotallyNssa => "nssa no-summaries",
            _ => continue,
        };
        add_raw(
            tree,
            tree.root,
            &format!("set protocols ospf area {dotted} {suffix}"),
        )?;
    }
    for (iface, &nt) in &adv.ospf_network_type {
        if let Some(&area_id) = proc.interface_areas.get(iface) {
            let dotted = hier_config_ir::format_ospf_area_dotted(area_id);
            let ty_s = match nt {
                OspfNetworkType::PointToPoint => "p2p",
                OspfNetworkType::Broadcast => "broadcast",
                OspfNetworkType::Loopback => continue,
            };
            add_raw(
                tree,
                tree.root,
                &format!(
                    "set protocols ospf area {dotted} interface {iface} interface-type {ty_s}"
                ),
            )?;
        }
    }
    for vl in &adv.virtual_links {
        let dotted = hier_config_ir::format_ospf_area_dotted(vl.transit_area.id);
        add_raw(
            tree,
            tree.root,
            &format!(
                "set protocols ospf area {dotted} virtual-link neighbor-id {}",
                vl.peer_router_id
            ),
        )?;
    }
    for range in &adv.area_ranges {
        let dotted = hier_config_ir::format_ospf_area_dotted(range.area_id);
        let restrict = if range.not_advertise { " restrict" } else { "" };
        add_raw(
            tree,
            tree.root,
            &format!(
                "set protocols ospf area {dotted} area-range {}{restrict}",
                range.prefix
            ),
        )?;
    }
    if adv.max_metric_router_lsa {
        add_raw(tree, tree.root, "set protocols ospf overload")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Vendor-independent BFD codecs (`bfd-template single-hop`, interface `bfd`) (#9736)
// ---------------------------------------------------------------------------

/// Lowers top-level `bfd-template single-hop <name>` (and EOS `bfd` -> `profile <name>`)
/// plus per-interface `bfd interval ...` / `bfd template ...` / `isis bfd` statements.
pub fn lower_ios_eos_bfd_templates_and_interfaces(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: fn(&str) -> String,
) {
    for top_id in tree.arena[tree.root].children.iter() {
        let top_text = tree.arena[top_id].text.trim();
        if let Some(name_raw) = top_text.strip_prefix("bfd-template single-hop ") {
            let name = name_raw.trim();
            if !name.is_empty() && !name.contains(char::is_whitespace) {
                lower_single_bfd_profile_node(tree, top_id, name, model, consumed);
            }
        } else if top_text == "bfd" {
            let mut all_ok = false;
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                if let Some(pname) = ctext.strip_prefix("profile ") {
                    let pname = pname.trim();
                    if !pname.is_empty() && !pname.contains(char::is_whitespace) {
                        lower_single_bfd_profile_node(tree, cid, pname, model, consumed);
                        all_ok = true;
                    }
                }
            }
            if all_ok
                && tree.arena[top_id]
                    .children
                    .iter()
                    .all(|cid| consumed.is_consumed(cid))
            {
                consumed.mark(top_id);
            }
        } else if let Some(raw_ifname) = top_text.strip_prefix("interface ") {
            let iface_name = canonicalize_iface(raw_ifname.trim());
            if !iface_name.is_empty() {
                lower_interface_bfd_children(tree, top_id, &iface_name, model, consumed);
            }
        }
    }
}

fn lower_single_bfd_profile_node(
    tree: &Tree,
    node_id: NodeId,
    name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut timers = BfdTimers::default();
    let mut auth_key: Option<String> = None;
    let mut all_ok = true;

    for cid in tree.arena[node_id].children.iter() {
        let line = tree.arena[cid].text.trim();
        let toks: Vec<&str> = line.split_whitespace().collect();
        let ok = match toks.as_slice() {
            [
                "interval",
                "min-tx",
                tx_s,
                "min-rx",
                rx_s,
                "multiplier",
                m_s,
            ]
            | [
                "interval",
                tx_s,
                "min-rx" | "min_rx",
                rx_s,
                "multiplier",
                m_s,
            ] => parse_bfd_triplet(tx_s, rx_s, m_s).is_some_and(|(tx, rx, m)| {
                timers.desired_min_tx_ms = tx;
                timers.required_min_rx_ms = rx;
                timers.detect_multiplier = m;
                true
            }),
            [
                "interval",
                "microseconds",
                "min-tx",
                tx_us_s,
                "min-rx",
                rx_us_s,
                "multiplier",
                m_s,
            ] => parse_bfd_triplet(tx_us_s, rx_us_s, m_s).is_some_and(|(tx_us, rx_us, m)| {
                timers.desired_min_tx_ms = (tx_us / 1000).max(1);
                timers.required_min_rx_ms = (rx_us / 1000).max(1);
                timers.detect_multiplier = m;
                true
            }),
            ["echo"] => {
                timers.echo_mode = true;
                true
            }
            ["no", "echo"] => {
                timers.echo_mode = false;
                true
            }
            ["authentication", _, "keychain", key_name]
            | ["authentication", "keychain", key_name] => {
                auth_key = Some((*key_name).to_string());
                true
            }
            _ => false,
        };
        if ok {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }

    let sid = StructureId::new(StructureKind::BfdProfile, name);
    model.defined_structures_mut().insert(sid.clone());
    consumed.record_definition(sid, node_id);
    if all_ok {
        consumed.mark(node_id);
    }
    model.routing.bfd_profiles.insert(
        name.to_string(),
        BfdProfile {
            name: name.to_string(),
            timers,
            authentication_key: auth_key,
        },
    );
}

fn lower_interface_bfd_children(
    tree: &Tree,
    iface_id: NodeId,
    iface_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut bfd_cfg: Option<InterfaceBfdConfig> = model
        .interfaces
        .get(iface_name)
        .and_then(|i| i.bfd().cloned());
    let mut isis_bfd: Option<bool> = None;
    let mut bfd_refs: Vec<StructureRef> = Vec::new();

    for cid in tree.arena[iface_id].children.iter() {
        let line = tree.arena[cid].text.trim();
        let toks: Vec<&str> = line.split_whitespace().collect();
        let ok = match toks.as_slice() {
            [
                "bfd",
                "interval",
                tx_s,
                "min_rx" | "min-rx",
                rx_s,
                "multiplier",
                m_s,
            ] => parse_bfd_triplet(tx_s, rx_s, m_s).is_some_and(|(tx, rx, m)| {
                let cfg = bfd_cfg.get_or_insert_with(|| bfd_flag(true));
                let prev_echo = cfg.timers.is_some_and(|t| t.echo_mode);
                cfg.enabled = true;
                cfg.timers = Some(BfdTimers::new(tx, rx, m, prev_echo));
                true
            }),
            ["bfd", "template" | "profile", prof_name] => {
                let cfg = bfd_cfg.get_or_insert_with(|| bfd_flag(true));
                cfg.enabled = true;
                cfg.profile = Some((*prof_name).to_string());
                bfd_refs.push(StructureRef {
                    target: StructureId::new(StructureKind::BfdProfile, *prof_name),
                    context: format!("interface {iface_name} bfd template"),
                    line_text: Some(line.to_string()),
                });
                true
            }
            ["bfd", "echo"] => {
                let cfg = bfd_cfg.get_or_insert_with(|| bfd_flag(true));
                let mut t = cfg.timers.unwrap_or_default();
                t.echo_mode = true;
                cfg.timers = Some(t);
                true
            }
            ["no", "bfd", "echo"] => {
                if let Some(cfg) = &mut bfd_cfg
                    && let Some(t) = &mut cfg.timers
                {
                    t.echo_mode = false;
                }
                true
            }
            ["isis", "bfd"] => {
                isis_bfd = Some(true);
                true
            }
            ["isis", "bfd", "disable"] | ["no", "isis", "bfd"] => {
                isis_bfd = Some(false);
                true
            }
            _ => false,
        };
        if ok {
            consumed.mark(cid);
        }
    }

    model.structure_references_mut().extend(bfd_refs);
    if (bfd_cfg.is_some() || isis_bfd.is_some())
        && let Some(iface) = model.interfaces.get_mut(iface_name)
    {
        if let Some(cfg) = bfd_cfg {
            iface.protocols_mut().bfd = Some(cfg);
        }
        if let Some(enabled) = isis_bfd {
            iface.protocols_mut().isis.get_or_insert_default().bfd = Some(bfd_flag(enabled));
        }
    }
}

/// Emits top-level `bfd-template single-hop <name>` stanzas for IOS/EOS.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_ios_eos_bfd_templates(
    tree: &mut Tree,
    model: &NeutralConfig,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    for prof in model.routing.bfd_profiles.values() {
        let header_id = add_node(
            tree,
            tree.root,
            &format!("bfd-template single-hop {}", prof.name),
            check_idempotency,
        )?;
        let t = prof.timers;
        add_node(
            tree,
            header_id,
            &format!(
                "interval min-tx {} min-rx {} multiplier {}",
                t.desired_min_tx_ms, t.required_min_rx_ms, t.detect_multiplier
            ),
            check_idempotency,
        )?;
        if t.echo_mode {
            add_node(tree, header_id, "echo", check_idempotency)?;
        }
        if let Some(key) = &prof.authentication_key {
            add_node(
                tree,
                header_id,
                &format!("authentication sha-1 keychain {key}"),
                check_idempotency,
            )?;
        }
    }
    Ok(())
}

/// Emits interface `bfd interval ...` / `bfd template ...` / `isis bfd` lines for IOS/EOS.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_ios_eos_interface_bfd(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    if let Some(bfd) = iface.bfd()
        && bfd.enabled
    {
        if let Some(prof) = &bfd.profile {
            add_node(
                tree,
                iface_id,
                &format!("bfd template {prof}"),
                check_idempotency,
            )?;
        }
        if let Some(t) = bfd.timers {
            add_node(
                tree,
                iface_id,
                &format!(
                    "bfd interval {} min_rx {} multiplier {}",
                    t.desired_min_tx_ms, t.required_min_rx_ms, t.detect_multiplier
                ),
                check_idempotency,
            )?;
            if t.echo_mode {
                add_node(tree, iface_id, "bfd echo", check_idempotency)?;
            }
        }
    }
    if let Some(isis) = iface.isis()
        && let Some(isis_bfd) = &isis.bfd
    {
        let line = if isis_bfd.enabled {
            "isis bfd"
        } else {
            "isis bfd disable"
        };
        add_node(tree, iface_id, line, check_idempotency)?;
    }
    Ok(())
}
