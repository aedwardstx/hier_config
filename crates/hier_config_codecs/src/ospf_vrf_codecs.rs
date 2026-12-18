//! Bidirectional codec helpers for advanced OSPF semantics (stub/totally-stubby,
//! NSSA/totally-NSSA, `default-information originate`, `max-metric router-lsa`,
//! `ip ospf network`, redistribution policies) and cross-VRF route leaking
//! (BGP Route-Targets, VRF import/export route-maps, and Junos `rib-groups`).

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use hier_config_core::{NodeId, Tree};
use hier_config_ir::vrf_leak::{OspfAreaRange, OspfVirtualLink};
use hier_config_ir::{
    BfdProfile, BfdTimers, ConsumedNodes, DEFAULT_VRF, InterfaceBfdConfig, Ipv4Prefix,
    NeutralConfig, NeutralInterface, NeutralVrf, OspfAdvancedConfig, OspfArea, OspfAreaType,
    OspfDefaultOriginate, OspfExternalMetricType, OspfNetworkType, OspfProcess,
    OspfRedistributePolicy, OspfRedistributeSource, RenderError, RibGroup, StructureId,
    StructureKind, StructureRef, VrfLeakConfig, ospf_advanced_key, parse_ospf_area,
};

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

fn record_virtual_link(
    transit_id: u32,
    peer_s: &str,
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
) -> bool {
    let Ok(peer_router_id) = peer_s.parse::<Ipv4Addr>() else {
        return false;
    };
    let transit_area = *proc.areas.entry(transit_id).or_insert(OspfArea {
        id: transit_id,
        stub: false,
        nssa: false,
    });
    upsert_virtual_link(
        ensure_ospf_advanced(model, proc),
        OspfVirtualLink {
            transit_area,
            peer_router_id,
        },
    );
    true
}

fn lower_ios_eos_area_range(
    area_id: u32,
    tokens: &[&str],
    proc: &mut OspfProcess,
    model: &mut NeutralConfig,
) -> bool {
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
    proc.areas.entry(area_id).or_insert(OspfArea {
        id: area_id,
        stub: false,
        nssa: false,
    });
    upsert_area_range(
        ensure_ospf_advanced(model, proc),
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
    model: &mut NeutralConfig,
) -> bool {
    let Some(area_id) = parse_ospf_area(area_s) else {
        return false;
    };
    let Ok(pfx) = pfx_s.parse::<Ipv4Prefix>() else {
        return false;
    };
    proc.areas.entry(area_id).or_insert(OspfArea {
        id: area_id,
        stub: false,
        nssa: false,
    });
    upsert_area_range(
        ensure_ospf_advanced(model, proc),
        OspfAreaRange {
            area_id,
            prefix: pfx.canonical(),
            not_advertise,
            cost: None,
        },
    );
    true
}

fn ensure_ospf_advanced<'a>(
    model: &'a mut NeutralConfig,
    proc: &OspfProcess,
) -> &'a mut OspfAdvancedConfig {
    let key = ospf_advanced_key(&proc.vrf, &proc.process_id);
    model.ospf_advanced.entry(key).or_default()
}

fn ensure_vrf_leak<'a>(model: &'a mut NeutralConfig, vrf_name: &str) -> &'a mut VrfLeakConfig {
    model
        .vrf_leak_configs
        .entry(vrf_name.to_string())
        .or_insert_with(|| VrfLeakConfig {
            vrf: vrf_name.to_string(),
            ..VrfLeakConfig::default()
        })
}

fn ensure_vrf<'a>(model: &'a mut NeutralConfig, vrf_name: &str) -> &'a mut NeutralVrf {
    model
        .defined_structures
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
    model.structure_references.push(StructureRef {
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
        return lower_ios_eos_area_line(rest, proc, model);
    }

    if child == "default-information originate"
        || child.starts_with("default-information originate ")
    {
        return lower_default_information_originate(child, proc, model);
    }

    if let Some(rest) = child.strip_prefix("default-metric ") {
        if let Ok(metric) = rest.trim().parse::<u32>() {
            ensure_ospf_advanced(model, proc).default_metric = Some(metric);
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
        let adv = ensure_ospf_advanced(model, proc);
        adv.max_metric_router_lsa = true;
        adv.max_metric_include_stub = include_stub;
        adv.max_metric_summary_lsa = summary_lsa;
        return true;
    }

    if child == "bfd all-interfaces" {
        ensure_ospf_advanced(model, proc).bfd_all_interfaces = true;
        return true;
    }

    if let Some(rest) = child.strip_prefix("redistribute ") {
        return lower_ospf_redistribute(rest, child, proc, model);
    }

    false
}

fn lower_ios_eos_area_line(rest: &str, proc: &mut OspfProcess, model: &mut NeutralConfig) -> bool {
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
            proc.areas
                .entry(area_id)
                .or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                })
                .stub = true;
            if no_summary {
                ensure_ospf_advanced(model, proc)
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
            proc.areas
                .entry(area_id)
                .or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                })
                .nssa = true;
            if no_summary || no_redistribution || default_originate {
                let adv = ensure_ospf_advanced(model, proc);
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
        "virtual-link" => tokens.len() == 3 && record_virtual_link(area_id, tokens[2], proc, model),
        "range" => lower_ios_eos_area_range(area_id, &tokens, proc, model),
        _ => false,
    }
}

fn lower_default_information_originate(
    child: &str,
    proc: &OspfProcess,
    model: &mut NeutralConfig,
) -> bool {
    let rest = child
        .strip_prefix("default-information originate")
        .unwrap_or("")
        .trim();
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut cfg = OspfDefaultOriginate::default();
    let mut idx = 0;
    while idx < tokens.len() {
        match tokens[idx] {
            "always" => {
                cfg.always = true;
                idx += 1;
            }
            "metric" => {
                let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
                    return false;
                };
                cfg.metric = Some(val);
                idx += 2;
            }
            "metric-type" => {
                let Some(&mt) = tokens.get(idx + 1) else {
                    return false;
                };
                cfg.metric_type = match mt {
                    "1" => OspfExternalMetricType::E1,
                    "2" => OspfExternalMetricType::E2,
                    _ => return false,
                };
                idx += 2;
            }
            "route-map" => {
                let Some(&rm) = tokens.get(idx + 1) else {
                    return false;
                };
                cfg.route_map = Some(rm.to_string());
                record_route_policy_ref(
                    model,
                    rm,
                    format!(
                        "router ospf {} default-information originate",
                        proc.process_id
                    ),
                    child,
                );
                idx += 2;
            }
            _ => return false,
        }
    }
    ensure_ospf_advanced(model, proc).default_information_originate = Some(cfg);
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

    while idx < tokens.len() {
        match tokens[idx] {
            "subnets" => idx += 1,
            "metric" => {
                let Some(val) = tokens.get(idx + 1).and_then(|s| s.parse::<u32>().ok()) else {
                    return false;
                };
                policy.metric = Some(val);
                idx += 2;
            }
            "metric-type" => {
                let Some(&mt) = tokens.get(idx + 1) else {
                    return false;
                };
                policy.metric_type = match mt {
                    "1" => OspfExternalMetricType::E1,
                    "2" => OspfExternalMetricType::E2,
                    _ => return false,
                };
                idx += 2;
            }
            "route-map" => {
                let Some(&rm) = tokens.get(idx + 1) else {
                    return false;
                };
                policy.route_map = Some(rm.to_string());
                record_route_policy_ref(
                    model,
                    rm,
                    format!("router ospf {} redistribute {src_tok}", proc.process_id),
                    full_line,
                );
                idx += 2;
            }
            _ => return false,
        }
    }

    if let Some(asn) = eigrp_asn {
        ensure_ospf_advanced(model, proc)
            .redistribute_eigrp
            .insert(asn, policy);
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
        ensure_ospf_advanced(model, proc)
            .redistribute_policies
            .insert(source, policy);
    }

    true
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
        let top_text = tree.arena[top_id].text.as_ref();
        let Some(raw_name) = top_text.strip_prefix("interface ") else {
            continue;
        };
        let mut iface_name_cache: Option<String> = None;
        for child_id in tree.arena[top_id].children.iter() {
            let child = tree.arena[child_id].text.trim();
            let net_type = match child {
                "ip ospf network point-to-point" => Some(OspfNetworkType::PointToPoint),
                "ip ospf network broadcast" => Some(OspfNetworkType::Broadcast),
                "ip ospf network loopback" => Some(OspfNetworkType::Loopback),
                _ => None,
            };
            let is_non_broadcast = child == "ip ospf network non-broadcast";
            let priority = child
                .strip_prefix("ip ospf priority ")
                .and_then(|s| s.trim().parse::<u8>().ok());
            let hello_interval = child
                .strip_prefix("ip ospf hello-interval ")
                .and_then(|s| s.trim().parse::<u16>().ok());
            let dead_interval = child
                .strip_prefix("ip ospf dead-interval ")
                .and_then(|s| s.trim().parse::<u16>().ok());
            let is_mtu_ignore = child == "ip ospf mtu-ignore";
            let ospf_bfd = match child {
                "ip ospf bfd" => Some(true),
                "ip ospf bfd disable" => Some(false),
                _ => None,
            };
            if net_type.is_none()
                && !is_non_broadcast
                && priority.is_none()
                && hello_interval.is_none()
                && dead_interval.is_none()
                && !is_mtu_ignore
                && ospf_bfd.is_none()
            {
                continue;
            }
            let iface_name =
                iface_name_cache.get_or_insert_with(|| canonicalize_iface(raw_name.trim()));
            if iface_name.is_empty() {
                break;
            }
            let iface_vrf = model
                .interfaces
                .get(iface_name.as_str())
                .and_then(|i| i.vrf.as_deref())
                .unwrap_or(DEFAULT_VRF);
            let proc_key = model
                .ospf_processes
                .iter()
                .find(|p| p.vrf == iface_vrf)
                .map(|p| ospf_advanced_key(&p.vrf, &p.process_id));
            if let Some(key) = proc_key {
                let adv = model.ospf_advanced.entry(key).or_default();
                if let Some(nt) = net_type {
                    adv.ospf_network_type.insert(iface_name.clone(), nt);
                }
                if is_non_broadcast {
                    adv.ospf_non_broadcast_interfaces.insert(iface_name.clone());
                }
                if let Some(prio) = priority {
                    adv.ospf_priority.insert(iface_name.clone(), prio);
                }
                if let Some(hello) = hello_interval {
                    adv.ospf_hello_interval.insert(iface_name.clone(), hello);
                }
                if let Some(dead) = dead_interval {
                    adv.ospf_dead_interval.insert(iface_name.clone(), dead);
                }
                if is_mtu_ignore {
                    adv.ospf_mtu_ignore.insert(iface_name.clone());
                }
                if let Some(enabled) = ospf_bfd {
                    adv.bfd_interfaces.insert(
                        iface_name.clone(),
                        InterfaceBfdConfig {
                            enabled,
                            timers: None,
                            profile: None,
                        },
                    );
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
    model: &NeutralConfig,
    check_idempotency: bool,
) -> Result<(), RenderError> {
    let key = ospf_advanced_key(&proc.vrf, &proc.process_id);
    let adv = model.ospf_advanced.get(&key);

    emit_ios_eos_ospf_area_lines(tree, ospf_id, proc, adv, check_idempotency)?;

    if let Some(a) = adv {
        if let Some(def) = &a.default_information_originate {
            let mut line = String::from("default-information originate");
            if def.always {
                line.push_str(" always");
            }
            if let Some(m) = def.metric {
                let _ = write!(line, " metric {m}");
            }
            if def.metric_type == OspfExternalMetricType::E1 {
                line.push_str(" metric-type 1");
            }
            if let Some(rm) = &def.route_map {
                let _ = write!(line, " route-map {rm}");
            }
            tree.add_child(ospf_id, &line, check_idempotency, check_idempotency)?;
        }
        if let Some(metric) = a.default_metric {
            tree.add_child(
                ospf_id,
                &format!("default-metric {metric}"),
                check_idempotency,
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
            tree.add_child(ospf_id, &line, check_idempotency, check_idempotency)?;
        }
        if a.bfd_all_interfaces {
            tree.add_child(
                ospf_id,
                "bfd all-interfaces",
                check_idempotency,
                check_idempotency,
            )?;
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
    emit_redistribute_line(
        tree,
        ospf_id,
        "connected",
        proc.redistribute_connected,
        adv.and_then(|a| {
            a.redistribute_policies
                .get(&OspfRedistributeSource::Connected)
        }),
        check_idempotency,
    )?;
    emit_redistribute_line(
        tree,
        ospf_id,
        "static",
        proc.redistribute_static,
        adv.and_then(|a| a.redistribute_policies.get(&OspfRedistributeSource::Static)),
        check_idempotency,
    )?;
    if let Some(bgp_pol) =
        adv.and_then(|a| a.redistribute_policies.get(&OspfRedistributeSource::Bgp))
        && bgp_pol.enabled
    {
        emit_redistribute_line(tree, ospf_id, "bgp", true, Some(bgp_pol), check_idempotency)?;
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
                tree.add_child(
                    ospf_id,
                    &format!("area {area_id} stub"),
                    check_idempotency,
                    check_idempotency,
                )?;
            }
            OspfAreaType::TotallyStubby => {
                tree.add_child(
                    ospf_id,
                    &format!("area {area_id} stub no-summary"),
                    check_idempotency,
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
                tree.add_child(ospf_id, &line, check_idempotency, check_idempotency)?;
            }
        }
    }
    if let Some(a) = adv {
        for vl in &a.virtual_links {
            tree.add_child(
                ospf_id,
                &format!(
                    "area {} virtual-link {}",
                    vl.transit_area.id, vl.peer_router_id
                ),
                check_idempotency,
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
            tree.add_child(ospf_id, &line, check_idempotency, check_idempotency)?;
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
        if let Some(m) = pol.metric {
            let _ = write!(line, " metric {m}");
        }
        if pol.metric_type == OspfExternalMetricType::E1 {
            line.push_str(" metric-type 1");
        }
        if let Some(rm) = &pol.route_map {
            let _ = write!(line, " route-map {rm}");
        }
    }
    tree.add_child(ospf_id, &line, check_idempotency, check_idempotency)?;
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
    for ospf in &model.ospf_processes {
        if ospf.vrf != iface_vrf {
            continue;
        }
        let key = ospf_advanced_key(&ospf.vrf, &ospf.process_id);
        let Some(adv) = model.ospf_advanced.get(&key) else {
            continue;
        };
        let mut emitted_any = false;
        if let Some(nt) = adv.ospf_network_type.get(iface_name) {
            let suffix = match nt {
                OspfNetworkType::PointToPoint => "point-to-point",
                OspfNetworkType::Broadcast => "broadcast",
                OspfNetworkType::Loopback => "loopback",
            };
            tree.add_child(
                iface_id,
                &format!("ip ospf network {suffix}"),
                check_idempotency,
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if adv.ospf_non_broadcast_interfaces.contains(iface_name) {
            tree.add_child(
                iface_id,
                "ip ospf network non-broadcast",
                check_idempotency,
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if let Some(&prio) = adv.ospf_priority.get(iface_name) {
            tree.add_child(
                iface_id,
                &format!("ip ospf priority {prio}"),
                check_idempotency,
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if let Some(&hello) = adv.ospf_hello_interval.get(iface_name) {
            tree.add_child(
                iface_id,
                &format!("ip ospf hello-interval {hello}"),
                check_idempotency,
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if let Some(&dead) = adv.ospf_dead_interval.get(iface_name) {
            tree.add_child(
                iface_id,
                &format!("ip ospf dead-interval {dead}"),
                check_idempotency,
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if adv.ospf_mtu_ignore.contains(iface_name) {
            tree.add_child(
                iface_id,
                "ip ospf mtu-ignore",
                check_idempotency,
                check_idempotency,
            )?;
            emitted_any = true;
        }
        if let Some(bfd_cfg) = adv.bfd_interfaces.get(iface_name) {
            let line = if bfd_cfg.enabled {
                "ip ospf bfd"
            } else {
                "ip ospf bfd disable"
            };
            tree.add_child(iface_id, line, check_idempotency, check_idempotency)?;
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

fn lower_vrf_leak_leaf(text: &str, vrf_name: &str, model: &mut NeutralConfig) -> bool {
    if let Some(rt) = text.strip_prefix("route-target import ") {
        let trimmed = rt.trim().to_string();
        ensure_vrf(model, vrf_name)
            .import_route_targets
            .insert(trimmed);
        return true;
    }
    if let Some(rt) = text.strip_prefix("route-target export ") {
        let trimmed = rt.trim().to_string();
        ensure_vrf(model, vrf_name)
            .export_route_targets
            .insert(trimmed);
        return true;
    }
    if let Some(rt) = text.strip_prefix("route-target both ") {
        let trimmed = rt.trim().to_string();
        let vrf = ensure_vrf(model, vrf_name);
        vrf.import_route_targets.insert(trimmed.clone());
        vrf.export_route_targets.insert(trimmed);
        return true;
    }
    if let Some(rm) = text.strip_prefix("import map ") {
        let rm_name = rm.trim().to_string();
        ensure_vrf_leak(model, vrf_name).import_route_map = Some(rm_name.clone());
        record_route_policy_ref(model, &rm_name, format!("vrf {vrf_name} import map"), text);
        return true;
    }
    if let Some(rm) = text.strip_prefix("export map ") {
        let rm_name = rm.trim().to_string();
        ensure_vrf_leak(model, vrf_name).export_route_map = Some(rm_name.clone());
        record_route_policy_ref(model, &rm_name, format!("vrf {vrf_name} export map"), text);
        return true;
    }
    false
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
    if let Some(leak) = model.vrf_leak_configs.get(vrf_name) {
        if let Some(rm) = &leak.import_route_map {
            tree.add_child(vrf_id, &format!("import map {rm}"), true, true)?;
        }
        if let Some(rm) = &leak.export_route_map {
            tree.add_child(vrf_id, &format!("export map {rm}"), true, true)?;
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
        let text = tree.arena[cid].text.trim();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        match tokens.as_slice() {
            ["route-target", "import", rt] | ["route-target", "import", "ipv4" | "evpn", rt] => {
                ensure_vrf(model, vrf_name)
                    .import_route_targets
                    .insert((*rt).to_string());
                ensure_vrf_leak(model, vrf_name)
                    .import_route_targets
                    .insert((*rt).to_string());
                consumed.mark(cid);
            }
            ["route-target", "export", rt] | ["route-target", "export", "ipv4" | "evpn", rt] => {
                ensure_vrf(model, vrf_name)
                    .export_route_targets
                    .insert((*rt).to_string());
                ensure_vrf_leak(model, vrf_name)
                    .export_route_targets
                    .insert((*rt).to_string());
                consumed.mark(cid);
            }
            ["route-target", "both", rt] | ["route-target", "both", "ipv4" | "evpn", rt] => {
                let vrf = ensure_vrf(model, vrf_name);
                vrf.import_route_targets.insert((*rt).to_string());
                vrf.export_route_targets.insert((*rt).to_string());
                let leak = ensure_vrf_leak(model, vrf_name);
                leak.import_route_targets.insert((*rt).to_string());
                leak.export_route_targets.insert((*rt).to_string());
                consumed.mark(cid);
            }
            _ => {}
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
            if af_text == "import route-target" {
                for rt_id in tree.arena[af_id].children.iter() {
                    let rt = tree.arena[rt_id].text.trim().to_string();
                    if !rt.is_empty() {
                        ensure_vrf(model, vrf_name)
                            .import_route_targets
                            .insert(rt.clone());
                        ensure_vrf_leak(model, vrf_name)
                            .import_route_targets
                            .insert(rt);
                        consumed.mark(rt_id);
                    }
                }
                consumed.mark(af_id);
            } else if af_text == "export route-target" {
                for rt_id in tree.arena[af_id].children.iter() {
                    let rt = tree.arena[rt_id].text.trim().to_string();
                    if !rt.is_empty() {
                        ensure_vrf(model, vrf_name)
                            .export_route_targets
                            .insert(rt.clone());
                        ensure_vrf_leak(model, vrf_name)
                            .export_route_targets
                            .insert(rt);
                        consumed.mark(rt_id);
                    }
                }
                consumed.mark(af_id);
            } else if let Some(rt) = af_text.strip_prefix("import route-target ") {
                let trimmed = rt.trim().to_string();
                ensure_vrf(model, vrf_name)
                    .import_route_targets
                    .insert(trimmed.clone());
                ensure_vrf_leak(model, vrf_name)
                    .import_route_targets
                    .insert(trimmed);
                consumed.mark(af_id);
            } else if let Some(rt) = af_text.strip_prefix("export route-target ") {
                let trimmed = rt.trim().to_string();
                ensure_vrf(model, vrf_name)
                    .export_route_targets
                    .insert(trimmed.clone());
                ensure_vrf_leak(model, vrf_name)
                    .export_route_targets
                    .insert(trimmed);
                consumed.mark(af_id);
            } else if let Some(pol) = af_text.strip_prefix("import route-policy ") {
                let pol_name = pol.trim().to_string();
                ensure_vrf_leak(model, vrf_name).import_route_map = Some(pol_name.clone());
                record_route_policy_ref(
                    model,
                    &pol_name,
                    format!("vrf {vrf_name} import route-policy"),
                    af_text,
                );
                consumed.mark(af_id);
            } else if let Some(pol) = af_text.strip_prefix("export route-policy ") {
                let pol_name = pol.trim().to_string();
                ensure_vrf_leak(model, vrf_name).export_route_map = Some(pol_name.clone());
                record_route_policy_ref(
                    model,
                    &pol_name,
                    format!("vrf {vrf_name} export route-policy"),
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
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let leak = model.vrf_leak_configs.get(&vrf.name);
    let has_rts = !vrf.import_route_targets.is_empty() || !vrf.export_route_targets.is_empty();
    let has_pols =
        leak.is_some_and(|l| l.import_route_map.is_some() || l.export_route_map.is_some());
    if !has_rts && !has_pols {
        return Ok(());
    }
    let af_id = tree.add_child(vrf_id, "address-family ipv4 unicast", false, false)?;
    if !vrf.import_route_targets.is_empty() {
        let imp_id = tree.add_child(af_id, "import route-target", false, false)?;
        for rt in &vrf.import_route_targets {
            tree.add_child(imp_id, rt, false, false)?;
        }
    }
    if !vrf.export_route_targets.is_empty() {
        let exp_id = tree.add_child(af_id, "export route-target", false, false)?;
        for rt in &vrf.export_route_targets {
            tree.add_child(exp_id, rt, false, false)?;
        }
    }
    if let Some(l) = leak {
        if let Some(pol) = &l.import_route_map {
            tree.add_child(af_id, &format!("import route-policy {pol}"), false, false)?;
        }
        if let Some(pol) = &l.export_route_map {
            tree.add_child(af_id, &format!("export route-policy {pol}"), false, false)?;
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
    model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["area", area_s, "stub", "no-summaries"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            proc.areas
                .entry(area)
                .or_insert(OspfArea {
                    id: area,
                    stub: false,
                    nssa: false,
                })
                .stub = true;
            ensure_ospf_advanced(model, proc)
                .area_types
                .insert(area, OspfAreaType::TotallyStubby);
            true
        }
        ["area", area_s, "nssa", "no-summaries"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            proc.areas
                .entry(area)
                .or_insert(OspfArea {
                    id: area,
                    stub: false,
                    nssa: false,
                })
                .nssa = true;
            ensure_ospf_advanced(model, proc)
                .area_types
                .insert(area, OspfAreaType::TotallyNssa);
            true
        }
        ["area", area_s, "nssa", "default-lsa", ..] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            proc.areas
                .entry(area)
                .or_insert(OspfArea {
                    id: area,
                    stub: false,
                    nssa: false,
                })
                .nssa = true;
            let adv = ensure_ospf_advanced(model, proc);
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
            proc.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            ensure_ospf_advanced(model, proc)
                .ospf_network_type
                .insert((*iface).to_string(), nt);
            true
        }
        ["area", area_s, "virtual-link", "neighbor-id", peer_s] => parse_ospf_area(area_s)
            .is_some_and(|transit_id| record_virtual_link(transit_id, peer_s, proc, model)),
        [
            "area",
            _backbone_s,
            "virtual-link",
            "neighbor-id",
            peer_s,
            "transit-area",
            transit_s,
        ] => parse_ospf_area(transit_s)
            .is_some_and(|transit_id| record_virtual_link(transit_id, peer_s, proc, model)),
        ["area", area_s, "area-range", pfx_s] => {
            record_junos_area_range(area_s, pfx_s, false, proc, model)
        }
        ["area", area_s, "area-range", pfx_s, "restrict"] => {
            record_junos_area_range(area_s, pfx_s, true, proc, model)
        }
        ["overload"] => {
            ensure_ospf_advanced(model, proc).max_metric_router_lsa = true;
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

/// Lowers Junos `set routing-options rib-groups ...` and `interface-routes rib-group ...` tokens.
pub fn lower_junos_rib_group_tokens(
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["rib-groups", name, "export-rib", rib] => {
            let rg = model
                .rib_groups
                .entry((*name).to_string())
                .or_insert_with(|| RibGroup {
                    name: (*name).to_string(),
                    ..RibGroup::default()
                });
            rg.source_vrf = Some(junos_rib_name_to_vrf(rib).to_string());
            true
        }
        ["rib-groups", name, "import-rib", ribs @ ..] if !ribs.is_empty() => {
            let rg = model
                .rib_groups
                .entry((*name).to_string())
                .or_insert_with(|| RibGroup {
                    name: (*name).to_string(),
                    ..RibGroup::default()
                });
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
            let rg = model
                .rib_groups
                .entry((*name).to_string())
                .or_insert_with(|| RibGroup {
                    name: (*name).to_string(),
                    ..RibGroup::default()
                });
            rg.import_policy = Some((*pol).to_string());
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
    let strip_target = |raw: &str| raw.strip_prefix("target:").unwrap_or(raw).to_string();
    match rest {
        ["vrf-target", rt] => {
            let clean = strip_target(rt);
            let vrf = ensure_vrf(model, vrf_name);
            vrf.import_route_targets.insert(clean.clone());
            vrf.export_route_targets.insert(clean.clone());
            let leak = ensure_vrf_leak(model, vrf_name);
            leak.import_route_targets.insert(clean.clone());
            leak.export_route_targets.insert(clean);
            true
        }
        ["vrf-target", "import", rt] => {
            let clean = strip_target(rt);
            ensure_vrf(model, vrf_name)
                .import_route_targets
                .insert(clean.clone());
            ensure_vrf_leak(model, vrf_name)
                .import_route_targets
                .insert(clean);
            true
        }
        ["vrf-target", "export", rt] => {
            let clean = strip_target(rt);
            ensure_vrf(model, vrf_name)
                .export_route_targets
                .insert(clean.clone());
            ensure_vrf_leak(model, vrf_name)
                .export_route_targets
                .insert(clean);
            true
        }
        _ => false,
    }
}

/// Emits Junos `set routing-options rib-groups ...` lines.
///
/// # Errors
///
/// Propagates tree construction errors as [`RenderError`].
pub fn emit_junos_rib_groups(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for rg in model.rib_groups.values() {
        if let Some(src) = &rg.source_vrf {
            let exp_rib = vrf_to_junos_rib_name(src);
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} export-rib {exp_rib}",
                    rg.name
                ),
                false,
                false,
            )?;
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} import-rib {exp_rib}",
                    rg.name
                ),
                false,
                false,
            )?;
        }
        for target in &rg.target_vrfs {
            let imp_rib = vrf_to_junos_rib_name(target);
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} import-rib {imp_rib}",
                    rg.name
                ),
                false,
                false,
            )?;
        }
        if let Some(pol) = &rg.import_policy {
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} import-policy {pol}",
                    rg.name
                ),
                false,
                false,
            )?;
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
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let key = ospf_advanced_key(&proc.vrf, &proc.process_id);
    let Some(adv) = model.ospf_advanced.get(&key) else {
        return Ok(());
    };
    for (&area_id, &ty) in &adv.area_types {
        let dotted = hier_config_ir::format_ospf_area_dotted(area_id);
        match ty {
            OspfAreaType::TotallyStubby => {
                tree.add_child(
                    tree.root,
                    &format!("set protocols ospf area {dotted} stub no-summaries"),
                    false,
                    false,
                )?;
            }
            OspfAreaType::TotallyNssa => {
                tree.add_child(
                    tree.root,
                    &format!("set protocols ospf area {dotted} nssa no-summaries"),
                    false,
                    false,
                )?;
            }
            _ => {}
        }
    }
    for (iface, &nt) in &adv.ospf_network_type {
        if let Some(&area_id) = proc.interface_areas.get(iface) {
            let dotted = hier_config_ir::format_ospf_area_dotted(area_id);
            let ty_s = match nt {
                OspfNetworkType::PointToPoint => "p2p",
                OspfNetworkType::Broadcast => "broadcast",
                OspfNetworkType::Loopback => continue,
            };
            tree.add_child(
                tree.root,
                &format!(
                    "set protocols ospf area {dotted} interface {iface} interface-type {ty_s}"
                ),
                false,
                false,
            )?;
        }
    }
    for vl in &adv.virtual_links {
        let dotted = hier_config_ir::format_ospf_area_dotted(vl.transit_area.id);
        tree.add_child(
            tree.root,
            &format!(
                "set protocols ospf area {dotted} virtual-link neighbor-id {}",
                vl.peer_router_id
            ),
            false,
            false,
        )?;
    }
    for range in &adv.area_ranges {
        let dotted = hier_config_ir::format_ospf_area_dotted(range.area_id);
        let mut line = format!(
            "set protocols ospf area {dotted} area-range {}",
            range.prefix
        );
        if range.not_advertise {
            line.push_str(" restrict");
        }
        tree.add_child(tree.root, &line, false, false)?;
    }
    if adv.max_metric_router_lsa {
        tree.add_child(tree.root, "set protocols ospf overload", false, false)?;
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
            ] => {
                if let (Ok(tx), Ok(rx), Ok(m)) =
                    (tx_s.parse::<u32>(), rx_s.parse::<u32>(), m_s.parse::<u8>())
                {
                    timers.desired_min_tx_ms = tx;
                    timers.required_min_rx_ms = rx;
                    timers.detect_multiplier = m;
                    true
                } else {
                    false
                }
            }
            [
                "interval",
                "microseconds",
                "min-tx",
                tx_us_s,
                "min-rx",
                rx_us_s,
                "multiplier",
                m_s,
            ] => {
                if let (Ok(tx_us), Ok(rx_us), Ok(m)) = (
                    tx_us_s.parse::<u32>(),
                    rx_us_s.parse::<u32>(),
                    m_s.parse::<u8>(),
                ) {
                    timers.desired_min_tx_ms = (tx_us / 1000).max(1);
                    timers.required_min_rx_ms = (rx_us / 1000).max(1);
                    timers.detect_multiplier = m;
                    true
                } else {
                    false
                }
            }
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
    model.defined_structures.insert(sid.clone());
    consumed.record_definition(sid, node_id);
    if all_ok {
        consumed.mark(node_id);
    }
    model.bfd_profiles.insert(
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
    let mut bfd_cfg: Option<InterfaceBfdConfig> =
        model.interfaces.get(iface_name).and_then(|i| i.bfd.clone());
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
            ] => {
                if let (Ok(tx), Ok(rx), Ok(m)) =
                    (tx_s.parse::<u32>(), rx_s.parse::<u32>(), m_s.parse::<u8>())
                {
                    let cfg = bfd_cfg.get_or_insert(InterfaceBfdConfig {
                        enabled: true,
                        timers: None,
                        profile: None,
                    });
                    let prev_echo = cfg.timers.is_some_and(|t| t.echo_mode);
                    cfg.enabled = true;
                    cfg.timers = Some(BfdTimers::new(tx, rx, m, prev_echo));
                    true
                } else {
                    false
                }
            }
            ["bfd", "template" | "profile", prof_name] => {
                let cfg = bfd_cfg.get_or_insert(InterfaceBfdConfig {
                    enabled: true,
                    timers: None,
                    profile: None,
                });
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
                let cfg = bfd_cfg.get_or_insert(InterfaceBfdConfig {
                    enabled: true,
                    timers: None,
                    profile: None,
                });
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

    model.structure_references.extend(bfd_refs);
    if (bfd_cfg.is_some() || isis_bfd.is_some())
        && let Some(iface) = model.interfaces.get_mut(iface_name)
    {
        if let Some(cfg) = bfd_cfg {
            iface.bfd = Some(cfg);
        }
        if let Some(enabled) = isis_bfd {
            let isis_cfg = iface.isis.get_or_insert_default();
            isis_cfg.bfd = Some(InterfaceBfdConfig {
                enabled,
                timers: None,
                profile: None,
            });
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
    for prof in model.bfd_profiles.values() {
        let header_id = tree.add_child(
            tree.root,
            &format!("bfd-template single-hop {}", prof.name),
            check_idempotency,
            check_idempotency,
        )?;
        let t = prof.timers;
        tree.add_child(
            header_id,
            &format!(
                "interval min-tx {} min-rx {} multiplier {}",
                t.desired_min_tx_ms, t.required_min_rx_ms, t.detect_multiplier
            ),
            check_idempotency,
            check_idempotency,
        )?;
        if t.echo_mode {
            tree.add_child(header_id, "echo", check_idempotency, check_idempotency)?;
        }
        if let Some(key) = &prof.authentication_key {
            tree.add_child(
                header_id,
                &format!("authentication sha-1 keychain {key}"),
                check_idempotency,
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
    if let Some(bfd) = &iface.bfd
        && bfd.enabled
    {
        if let Some(prof) = &bfd.profile {
            tree.add_child(
                iface_id,
                &format!("bfd template {prof}"),
                check_idempotency,
                check_idempotency,
            )?;
        }
        if let Some(t) = bfd.timers {
            tree.add_child(
                iface_id,
                &format!(
                    "bfd interval {} min_rx {} multiplier {}",
                    t.desired_min_tx_ms, t.required_min_rx_ms, t.detect_multiplier
                ),
                check_idempotency,
                check_idempotency,
            )?;
            if t.echo_mode {
                tree.add_child(iface_id, "bfd echo", check_idempotency, check_idempotency)?;
            }
        }
    }
    if let Some(isis) = &iface.isis
        && let Some(isis_bfd) = &isis.bfd
    {
        let line = if isis_bfd.enabled {
            "isis bfd"
        } else {
            "isis bfd disable"
        };
        tree.add_child(iface_id, line, check_idempotency, check_idempotency)?;
    }
    Ok(())
}
