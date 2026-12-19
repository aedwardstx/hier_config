//! Bidirectional EIGRP and RIP codec helpers shared across Cisco IOS, Cisco NX-OS,
//! and Arista EOS platform codecs.
//!
//! Handles lowering and canonical emission of:
//! - `router eigrp <asn>` (`network`, `passive-interface`, `eigrp router-id`,
//!   `metric weights`, `redistribute connected|static`, `distance eigrp`)
//! - `router rip` (`version`, `network`, `passive-interface`,
//!   `redistribute connected|static`, `distance`)
//! - Interface `bandwidth <kbps>`, `delay <tens-usec>`, `ip router eigrp <asn>`,
//!   and `ip passive-interface eigrp <asn>`
//!
//! Any unrecognized child statements remain unconsumed in [`ConsumedNodes`] so
//! same-vendor round-trips preserve them losslessly via [`hier_config_ir::ResidualConfig`].

use std::net::Ipv4Addr;

use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    ConsumedNodes, DEFAULT_EIGRP_EXTERNAL_AD, DEFAULT_EIGRP_INTERNAL_AD,
    DEFAULT_RIP_ADMIN_DISTANCE, DEFAULT_VRF, EigrpInterfaceConfig, EigrpKValues, EigrpNetwork,
    EigrpProcess, Ipv4Prefix, NeutralConfig, NeutralInterface, RenderError, RipProcess,
    RouteMetricMatch, RoutePolicyStatement, RouteSourceProtocol, StructureId, StructureKind,
    StructureRef,
};

/// Lowers top-level `router eigrp`, `router rip`, and per-interface EIGRP / link
/// metric commands (`bandwidth`, `delay`, `ip router eigrp`, `ip passive-interface eigrp`)
/// from `tree` into `model`, recording consumed nodes in `consumed`.
pub fn lower_eigrp_rip_and_interface_metrics<F>(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: F,
) where
    F: Fn(&str) -> String,
{
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree.arena[top_id].text.trim();
        if let Some(rest) = text.strip_prefix("interface ") {
            let raw_trimmed = rest.trim();
            if model.interfaces.contains_key(raw_trimmed) {
                lower_interface_eigrp_metrics(tree, top_id, raw_trimmed, model, consumed);
            } else {
                let canonical_name = canonicalize_iface(raw_trimmed);
                lower_interface_eigrp_metrics(tree, top_id, &canonical_name, model, consumed);
            }
        } else if text.starts_with("router eigrp ") {
            lower_eigrp_process(tree, top_id, model, consumed, &canonicalize_iface);
        } else if text == "router rip" || text.starts_with("router rip ") {
            lower_rip_process(tree, top_id, model, consumed, &canonicalize_iface);
        }
    }
}

fn lower_interface_eigrp_metrics(
    tree: &Tree,
    iface_id: NodeId,
    canonical_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(iface) = model.interfaces.get_mut(canonical_name) else {
        return;
    };
    for child_id in tree.arena[iface_id].children.iter() {
        let text = tree.arena[child_id].text.trim();
        if let Some(rest) = text.strip_prefix("bandwidth ") {
            if let Ok(kbps) = rest.trim().parse::<u32>()
                && kbps > 0
            {
                iface
                    .protocols_mut()
                    .eigrp
                    .get_or_insert_with(EigrpInterfaceConfig::default)
                    .bandwidth_kbps = Some(kbps);
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("delay ") {
            if let Ok(delay) = rest.trim().parse::<u32>() {
                iface
                    .protocols_mut()
                    .eigrp
                    .get_or_insert_with(EigrpInterfaceConfig::default)
                    .delay_tens_usec = Some(delay);
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("ip router eigrp ") {
            if let Ok(asn) = rest.trim().parse::<u32>() {
                iface
                    .protocols_mut()
                    .eigrp
                    .get_or_insert_with(EigrpInterfaceConfig::default)
                    .asn = Some(asn);
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("ip passive-interface eigrp ")
            && let Ok(asn) = rest.trim().parse::<u32>()
        {
            let cfg = iface
                .protocols_mut()
                .eigrp
                .get_or_insert_with(EigrpInterfaceConfig::default);
            cfg.asn = Some(asn);
            cfg.passive = true;
            consumed.mark(child_id);
        }
    }
}

fn lower_eigrp_process<F>(
    tree: &Tree,
    top_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: &F,
) where
    F: Fn(&str) -> String,
{
    let text = tree.arena[top_id].text.trim();
    let Some(rest) = text.strip_prefix("router eigrp ") else {
        return;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let Some(&first_tok) = tokens.first() else {
        return;
    };
    let Ok(asn) = first_tok.parse::<u32>() else {
        if tokens.len() == 1 {
            lower_named_eigrp_process(tree, top_id, model, consumed, canonicalize_iface);
        }
        return;
    };
    let top_vrf = match tokens.as_slice() {
        [_] => DEFAULT_VRF.to_string(),
        [_, "vrf", vrf_name] => (*vrf_name).to_string(),
        _ => return,
    };

    consumed.mark(top_id);
    let mut base_proc = EigrpProcess::new(asn);
    base_proc.vrf = top_vrf;
    let mut has_base_children = false;
    let mut vrf_procs: Vec<EigrpProcess> = Vec::new();
    let mut policy_refs: Vec<StructureRef> = Vec::new();

    let children: Vec<NodeId> = tree.arena[top_id].children.iter().collect();
    for child_id in children {
        let child_text = tree.arena[child_id].text.trim();
        if let Some(vrf_name) = parse_eigrp_vrf_header(child_text) {
            consumed.mark(child_id);
            let mut vrf_proc = EigrpProcess::new(asn);
            vrf_proc.vrf = vrf_name.to_string();
            for sub_id in tree.arena[child_id].children.iter() {
                let sub_text = tree.arena[sub_id].text.trim();
                if lower_eigrp_child(
                    sub_text,
                    &mut vrf_proc,
                    &mut policy_refs,
                    canonicalize_iface,
                ) {
                    consumed.mark(sub_id);
                }
            }
            vrf_procs.push(vrf_proc);
        } else if lower_eigrp_child(
            child_text,
            &mut base_proc,
            &mut policy_refs,
            canonicalize_iface,
        ) {
            has_base_children = true;
            consumed.mark(child_id);
        }
    }

    model.structure_references_mut().extend(policy_refs);
    if has_base_children || vrf_procs.is_empty() {
        model.routing.eigrp_processes.push(base_proc);
    }
    model.routing.eigrp_processes.extend(vrf_procs);
}

fn lower_named_eigrp_process<F>(
    tree: &Tree,
    top_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: &F,
) where
    F: Fn(&str) -> String,
{
    let mut procs: Vec<EigrpProcess> = Vec::new();
    let mut policy_refs: Vec<StructureRef> = Vec::new();
    let mut any_af = false;

    for af_id in tree.arena[top_id].children.iter() {
        let af_text = tree.arena[af_id].text.trim();
        let Some((vrf, asn)) = parse_named_eigrp_af_header(af_text) else {
            continue;
        };
        any_af = true;
        consumed.mark(af_id);
        let mut proc = EigrpProcess::new(asn);
        proc.vrf = vrf;
        proc.wide_metrics = true;
        for child_id in tree.arena[af_id].children.iter() {
            let child_text = tree.arena[child_id].text.trim();
            if child_text == "exit-address-family" {
                consumed.mark(child_id);
            } else if child_text == "topology base" {
                consumed.mark(child_id);
                for topo_id in tree.arena[child_id].children.iter() {
                    let topo_text = tree.arena[topo_id].text.trim();
                    if topo_text == "exit-af-topology"
                        || lower_eigrp_child(
                            topo_text,
                            &mut proc,
                            &mut policy_refs,
                            canonicalize_iface,
                        )
                    {
                        consumed.mark(topo_id);
                    }
                }
            } else if let Some(af_iface) = child_text.strip_prefix("af-interface ") {
                let target = af_iface.trim();
                consumed.mark(child_id);
                for sub_id in tree.arena[child_id].children.iter() {
                    let sub_text = tree.arena[sub_id].text.trim();
                    match sub_text {
                        "exit-af-interface" => consumed.mark(sub_id),
                        "passive-interface" => {
                            if target == "default" {
                                proc.passive_interface_default = true;
                            } else {
                                proc.passive_interfaces.insert(canonicalize_iface(target));
                            }
                            consumed.mark(sub_id);
                        }
                        "no passive-interface" if target != "default" => {
                            proc.active_interfaces.insert(canonicalize_iface(target));
                            consumed.mark(sub_id);
                        }
                        _ => {}
                    }
                }
            } else if lower_eigrp_child(child_text, &mut proc, &mut policy_refs, canonicalize_iface)
            {
                consumed.mark(child_id);
            }
        }
        procs.push(proc);
    }

    if any_af {
        consumed.mark(top_id);
        model.structure_references_mut().extend(policy_refs);
        model.routing.eigrp_processes.extend(procs);
    }
}

fn parse_named_eigrp_af_header(line: &str) -> Option<(String, u32)> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["address-family", "ipv4", "autonomous-system", asn_s]
        | [
            "address-family",
            "ipv4",
            "unicast",
            "autonomous-system",
            asn_s,
        ] => Some((DEFAULT_VRF.to_string(), asn_s.parse::<u32>().ok()?)),
        [
            "address-family",
            "ipv4",
            "vrf",
            vrf,
            "autonomous-system",
            asn_s,
        ]
        | [
            "address-family",
            "ipv4",
            "unicast",
            "vrf",
            vrf,
            "autonomous-system",
            asn_s,
        ] => Some(((*vrf).to_string(), asn_s.parse::<u32>().ok()?)),
        _ => None,
    }
}

fn parse_eigrp_vrf_header(line: &str) -> Option<&str> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["address-family", "ipv4", "vrf", vrf]
        | ["address-family", "ipv4", "unicast", "vrf", vrf]
        | ["vrf", vrf] => Some(*vrf),
        _ => None,
    }
}

fn lower_eigrp_child<F>(
    line: &str,
    proc: &mut EigrpProcess,
    policy_refs: &mut Vec<StructureRef>,
    canonicalize_iface: &F,
) -> bool
where
    F: Fn(&str) -> String,
{
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["eigrp", "router-id", rid] | ["router-id", rid] => {
            if let Ok(ip) = rid.parse::<Ipv4Addr>() {
                proc.router_id = Some(ip);
                return true;
            }
            false
        }
        ["metric", "weights", tos, k1, k2, k3, k4, k5] => {
            if *tos == "0"
                && let (Ok(k1), Ok(k2), Ok(k3), Ok(k4), Ok(k5)) = (
                    k1.parse::<u8>(),
                    k2.parse::<u8>(),
                    k3.parse::<u8>(),
                    k4.parse::<u8>(),
                    k5.parse::<u8>(),
                )
            {
                proc.k_values = EigrpKValues::new(k1, k2, k3, k4, k5);
                return true;
            }
            false
        }
        ["metric", "weights", tos, k1, k2, k3, k4, k5, k6] => {
            if *tos == "0"
                && let (Ok(k1), Ok(k2), Ok(k3), Ok(k4), Ok(k5), Ok(k6)) = (
                    k1.parse::<u8>(),
                    k2.parse::<u8>(),
                    k3.parse::<u8>(),
                    k4.parse::<u8>(),
                    k5.parse::<u8>(),
                    k6.parse::<u8>(),
                )
            {
                proc.k_values = EigrpKValues::new_wide(k1, k2, k3, k4, k5, k6);
                return true;
            }
            false
        }
        ["metric", "rib-scale", scale] => {
            if let Ok(val) = scale.parse::<u8>()
                && val > 0
            {
                proc.rib_scale = Some(val);
                return true;
            }
            false
        }
        ["auto-summary"] => {
            proc.auto_summary = true;
            true
        }
        ["network", rest @ ..] => {
            if let Some(prefix) = parse_network_prefix(rest) {
                let net = EigrpNetwork::new(prefix);
                if !proc.networks.contains(&net) {
                    proc.networks.push(net);
                }
                return true;
            }
            false
        }
        ["passive-interface", "default"] => {
            proc.passive_interface_default = true;
            true
        }
        ["passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.passive_interfaces.insert(canonical);
            true
        }
        ["no", "passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.active_interfaces.insert(canonical);
            true
        }
        ["redistribute", rest @ ..] if !rest.is_empty() => {
            lower_eigrp_redistribute(rest, line, proc, policy_refs)
        }
        ["distance", "eigrp", internal, external] => {
            if let (Ok(int_ad), Ok(ext_ad)) = (internal.parse::<u8>(), external.parse::<u8>()) {
                proc.internal_ad = int_ad;
                proc.external_ad = ext_ad;
                return true;
            }
            false
        }
        _ => false,
    }
}

fn lower_rip_process<F>(
    tree: &Tree,
    top_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: &F,
) where
    F: Fn(&str) -> String,
{
    let text = tree.arena[top_id].text.trim();
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let vrf = match tokens.as_slice() {
        ["router", "rip"] => DEFAULT_VRF.to_string(),
        ["router", "rip", "vrf", vrf_name] => (*vrf_name).to_string(),
        _ => return,
    };

    consumed.mark(top_id);
    let mut proc = RipProcess::new();
    proc.vrf = vrf;

    for child_id in tree.arena[top_id].children.iter() {
        let child_text = tree.arena[child_id].text.trim();
        if lower_rip_child(child_text, &mut proc, canonicalize_iface) {
            consumed.mark(child_id);
        }
    }

    model.routing.rip_processes.push(proc);
}

fn lower_rip_child<F>(line: &str, proc: &mut RipProcess, canonicalize_iface: &F) -> bool
where
    F: Fn(&str) -> String,
{
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["version", ver] => {
            if let Ok(v) = ver.parse::<u8>()
                && (v == 1 || v == 2)
            {
                proc.version = v;
                return true;
            }
            false
        }
        ["network", rest @ ..] => {
            if let Some(prefix) = parse_network_prefix(rest) {
                if !proc.networks.contains(&prefix) {
                    proc.networks.push(prefix);
                }
                return true;
            }
            false
        }
        ["passive-interface", "default"] => {
            proc.passive_interface_default = true;
            true
        }
        ["passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.passive_interfaces.insert(canonical);
            true
        }
        ["no", "passive-interface", iface @ ..] if !iface.is_empty() => {
            let canonical = canonicalize_iface(&iface.join(" "));
            proc.active_interfaces.insert(canonical);
            true
        }
        ["redistribute", "connected"] => {
            proc.redistribute_connected = true;
            true
        }
        ["redistribute", "static"] => {
            proc.redistribute_static = true;
            true
        }
        ["distance", ad] => {
            if let Ok(dist) = ad.parse::<u8>() {
                proc.admin_distance = dist;
                return true;
            }
            false
        }
        ["default-metric", metric] => {
            if let Ok(hops) = metric.parse::<u8>()
                && (1..=16).contains(&hops)
            {
                proc.default_metric = Some(hops);
                return true;
            }
            false
        }
        _ => false,
    }
}

/// Emits per-interface EIGRP and link metric lines (`bandwidth`, `delay`,
/// `ip router eigrp`, `ip passive-interface eigrp`) under `iface_id`.
///
/// # Errors
///
/// Propagates any [`RenderError`] returned while appending tree children.
pub fn emit_interface_eigrp_metrics(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    check_dup: bool,
) -> Result<(), RenderError> {
    let Some(eigrp) = iface.eigrp() else {
        return Ok(());
    };
    if let Some(bw) = eigrp.bandwidth_kbps {
        tree.add_child(iface_id, &format!("bandwidth {bw}"), check_dup, check_dup)?;
    }
    if let Some(delay) = eigrp.delay_tens_usec {
        tree.add_child(iface_id, &format!("delay {delay}"), check_dup, check_dup)?;
    }
    if let Some(asn) = eigrp.asn {
        tree.add_child(
            iface_id,
            &format!("ip router eigrp {asn}"),
            check_dup,
            check_dup,
        )?;
        if eigrp.passive {
            tree.add_child(
                iface_id,
                &format!("ip passive-interface eigrp {asn}"),
                check_dup,
                check_dup,
            )?;
        }
    }
    Ok(())
}

/// Emits all configured [`EigrpProcess`] and [`RipProcess`] stanzas from `model`
/// into `tree`.
///
/// # Errors
///
/// Propagates any [`RenderError`] returned while appending tree nodes.
pub fn emit_eigrp_and_rip_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
    check_dup: bool,
) -> Result<(), RenderError> {
    for proc in &model.routing.eigrp_processes {
        if proc.wide_metrics {
            let header = format!("router eigrp WIDE_{}", proc.asn);
            let router_id = tree.add_child(tree.root, &header, check_dup, check_dup)?;
            let af_header = if proc.vrf == DEFAULT_VRF {
                format!("address-family ipv4 unicast autonomous-system {}", proc.asn)
            } else {
                format!(
                    "address-family ipv4 unicast vrf {} autonomous-system {}",
                    proc.vrf, proc.asn
                )
            };
            let af_id = tree.add_child(router_id, &af_header, check_dup, check_dup)?;
            emit_eigrp_children(tree, af_id, proc, model, check_dup)?;
            continue;
        }
        let header = format!("router eigrp {}", proc.asn);
        let router_id = tree.add_child(tree.root, &header, check_dup, check_dup)?;
        let target_id = if proc.vrf == DEFAULT_VRF {
            router_id
        } else {
            tree.add_child(
                router_id,
                &format!("address-family ipv4 vrf {}", proc.vrf),
                check_dup,
                check_dup,
            )?
        };
        emit_eigrp_children(tree, target_id, proc, model, check_dup)?;
    }

    emit_rip_processes(tree, model, check_dup)
}

fn emit_rip_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
    check_dup: bool,
) -> Result<(), RenderError> {
    for proc in &model.routing.rip_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            "router rip".to_string()
        } else {
            format!("router rip vrf {}", proc.vrf)
        };
        let rip_id = tree.add_child(tree.root, &header, check_dup, check_dup)?;
        tree.add_child(
            rip_id,
            &format!("version {}", proc.version),
            check_dup,
            check_dup,
        )?;
        for net in &proc.networks {
            let line = if net.prefix_len() == classful_prefix_len(net.addr()) {
                format!("network {}", net.addr())
            } else {
                format!("network {net}")
            };
            tree.add_child(rip_id, &line, check_dup, check_dup)?;
        }
        if proc.passive_interface_default {
            tree.add_child(rip_id, "passive-interface default", check_dup, check_dup)?;
        }
        for iface in &proc.passive_interfaces {
            tree.add_child(
                rip_id,
                &format!("passive-interface {iface}"),
                check_dup,
                check_dup,
            )?;
        }
        for iface in &proc.active_interfaces {
            tree.add_child(
                rip_id,
                &format!("no passive-interface {iface}"),
                check_dup,
                check_dup,
            )?;
        }
        if proc.redistribute_connected {
            tree.add_child(rip_id, "redistribute connected", check_dup, check_dup)?;
        }
        if proc.redistribute_static {
            tree.add_child(rip_id, "redistribute static", check_dup, check_dup)?;
        }
        if proc.admin_distance != DEFAULT_RIP_ADMIN_DISTANCE {
            tree.add_child(
                rip_id,
                &format!("distance {}", proc.admin_distance),
                check_dup,
                check_dup,
            )?;
        }
        if let Some(metric) = proc.default_metric {
            tree.add_child(
                rip_id,
                &format!("default-metric {metric}"),
                check_dup,
                check_dup,
            )?;
        }
    }

    Ok(())
}

fn emit_eigrp_children(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &EigrpProcess,
    model: &NeutralConfig,
    check_dup: bool,
) -> Result<(), RenderError> {
    if let Some(rid) = proc.router_id {
        tree.add_child(
            parent_id,
            &format!("eigrp router-id {rid}"),
            check_dup,
            check_dup,
        )?;
    }
    if !proc.k_values.is_default() {
        let k = proc.k_values;
        let line = if k.k6 != 0 {
            format!(
                "metric weights 0 {} {} {} {} {} {}",
                k.k1, k.k2, k.k3, k.k4, k.k5, k.k6
            )
        } else {
            format!(
                "metric weights 0 {} {} {} {} {}",
                k.k1, k.k2, k.k3, k.k4, k.k5
            )
        };
        tree.add_child(parent_id, &line, check_dup, check_dup)?;
    }
    if let Some(scale) = proc.rib_scale {
        tree.add_child(
            parent_id,
            &format!("metric rib-scale {scale}"),
            check_dup,
            check_dup,
        )?;
    }
    if proc.auto_summary {
        tree.add_child(parent_id, "auto-summary", check_dup, check_dup)?;
    }
    for net in &proc.networks {
        let wildcard = prefix_len_to_wildcard(net.prefix.prefix_len());
        tree.add_child(
            parent_id,
            &format!("network {} {wildcard}", net.prefix.addr()),
            check_dup,
            check_dup,
        )?;
    }
    if proc.passive_interface_default {
        tree.add_child(parent_id, "passive-interface default", check_dup, check_dup)?;
    }
    for iface in &proc.passive_interfaces {
        tree.add_child(
            parent_id,
            &format!("passive-interface {iface}"),
            check_dup,
            check_dup,
        )?;
    }
    for iface in &proc.active_interfaces {
        tree.add_child(
            parent_id,
            &format!("no passive-interface {iface}"),
            check_dup,
            check_dup,
        )?;
    }
    emit_eigrp_redistribute_children(tree, parent_id, proc, model, check_dup)?;
    if proc.internal_ad != DEFAULT_EIGRP_INTERNAL_AD
        || proc.external_ad != DEFAULT_EIGRP_EXTERNAL_AD
    {
        tree.add_child(
            parent_id,
            &format!("distance eigrp {} {}", proc.internal_ad, proc.external_ad),
            check_dup,
            check_dup,
        )?;
    }
    Ok(())
}

fn emit_eigrp_redistribute_children(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &EigrpProcess,
    model: &NeutralConfig,
    check_dup: bool,
) -> Result<(), RenderError> {
    if proc.redistribute_connected {
        let line = match &proc.redistribute_connected_policy {
            Some(rm) => format!("redistribute connected route-map {rm}"),
            None => "redistribute connected".to_string(),
        };
        tree.add_child(parent_id, &line, check_dup, check_dup)?;
    }
    if proc.redistribute_static {
        let line = match &proc.redistribute_static_policy {
            Some(rm) => format!("redistribute static route-map {rm}"),
            None => "redistribute static".to_string(),
        };
        tree.add_child(parent_id, &line, check_dup, check_dup)?;
    }
    if proc.redistribute_bgp {
        let bgp_asn = model
            .routing
            .bgp_processes
            .iter()
            .find(|b| b.vrf == proc.vrf)
            .or_else(|| model.routing.bgp_processes.first())
            .map_or(proc.asn, |b| b.local_as);
        let line = match &proc.redistribute_bgp_policy {
            Some(rm) => format!("redistribute bgp {bgp_asn} route-map {rm}"),
            None => format!("redistribute bgp {bgp_asn}"),
        };
        tree.add_child(parent_id, &line, check_dup, check_dup)?;
    }
    if proc.redistribute_ospf {
        let ospf_pid = model
            .routing
            .ospf_processes
            .iter()
            .find(|o| o.vrf == proc.vrf)
            .or_else(|| model.routing.ospf_processes.first())
            .map_or("1", |o| o.process_id.as_str());
        let line = match &proc.redistribute_ospf_policy {
            Some(rm) => format!("redistribute ospf {ospf_pid} route-map {rm}"),
            None => format!("redistribute ospf {ospf_pid}"),
        };
        tree.add_child(parent_id, &line, check_dup, check_dup)?;
    }
    Ok(())
}

fn lower_eigrp_redistribute(
    rest: &[&str],
    full_line: &str,
    proc: &mut EigrpProcess,
    policy_refs: &mut Vec<StructureRef>,
) -> bool {
    let proto = rest[0];
    let mut idx = 1usize;
    match proto {
        "connected" | "direct" | "static" => {}
        "bgp" => {
            if rest.get(1).is_some_and(|t| t.parse::<u32>().is_ok()) {
                idx = 2;
            }
        }
        "ospf" => {
            if let Some(&tok) = rest.get(1)
                && tok != "route-map"
                && tok != "metric"
                && tok != "match"
            {
                idx = 2;
            }
        }
        _ => return false,
    }

    let mut route_map: Option<String> = None;
    while idx < rest.len() {
        match rest[idx] {
            "route-map" => {
                let Some(&rm) = rest.get(idx + 1) else {
                    return false;
                };
                route_map = Some(rm.to_string());
                policy_refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, rm),
                    context: format!("router eigrp {} redistribute {proto}", proc.asn),
                    line_text: Some(full_line.to_string()),
                });
                idx += 2;
            }
            "metric" => {
                // `metric <bw> <delay> <reliability> <load> <mtu>`
                if idx + 5 >= rest.len() {
                    return false;
                }
                idx += 6;
            }
            "match" => {
                idx += 1;
                while idx < rest.len()
                    && matches!(
                        rest[idx],
                        "internal" | "external" | "1" | "2" | "nssa-external"
                    )
                {
                    idx += 1;
                }
            }
            _ => return false,
        }
    }

    match proto {
        "connected" | "direct" => {
            proc.redistribute_connected = true;
            if route_map.is_some() {
                proc.redistribute_connected_policy = route_map;
            }
        }
        "static" => {
            proc.redistribute_static = true;
            if route_map.is_some() {
                proc.redistribute_static_policy = route_map;
            }
        }
        "bgp" => {
            proc.redistribute_bgp = true;
            if route_map.is_some() {
                proc.redistribute_bgp_policy = route_map;
            }
        }
        "ospf" => {
            proc.redistribute_ospf = true;
            if route_map.is_some() {
                proc.redistribute_ospf_policy = route_map;
            }
        }
        _ => return false,
    }
    true
}

/// Lowers `match metric [external] <val> [+- <dev>]` and `match source-protocol ...`
/// inside an IOS, NX-OS, or EOS `route-map` clause (`#2070`).
pub fn lower_route_map_metric_and_source_protocol(
    line: &str,
    stmt: &mut RoutePolicyStatement,
) -> bool {
    if let Some(rest) = line.strip_prefix("match metric ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let (external_only, nums) = if toks.first() == Some(&"external") {
            (true, &toks[1..])
        } else {
            (false, toks.as_slice())
        };
        let parsed = match nums {
            [val_s] => val_s
                .parse::<u32>()
                .ok()
                .map(|val| RouteMetricMatch::exact(val, external_only)),
            [val_s, "+-", dev_s] | [val_s, "+", "-", dev_s] => {
                if let (Ok(val), Ok(dev)) = (val_s.parse::<u32>(), dev_s.parse::<u32>()) {
                    Some(RouteMetricMatch::with_deviation(val, dev, external_only))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some(mm) = parsed {
            stmt.match_metric = Some(mm);
            return true;
        }
        return false;
    }

    if let Some(rest) = line.strip_prefix("match source-protocol ") {
        return lower_route_map_source_protocol(rest, stmt);
    }

    false
}

fn lower_route_map_source_protocol(rest: &str, stmt: &mut RoutePolicyStatement) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return false;
    }
    let mut out: Vec<RouteSourceProtocol> = Vec::new();
    let mut idx = 0usize;
    while idx < toks.len() {
        match toks[idx] {
            "connected" | "direct" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Connected);
                idx += 1;
            }
            "static" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Static);
                idx += 1;
            }
            "bgp" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Bgp);
                idx += 1;
                if idx < toks.len() && toks[idx].parse::<u32>().is_ok() {
                    idx += 1;
                }
            }
            "ospf" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Ospf);
                idx += 1;
                if idx < toks.len() && !is_source_proto_keyword(toks[idx]) {
                    idx += 1;
                }
            }
            "rip" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Rip);
                idx += 1;
            }
            "isis" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Isis);
                idx += 1;
            }
            "eigrp-internal" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpInternal);
                idx += 1;
            }
            "eigrp-external" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpExternal);
                idx += 1;
            }
            "eigrp" => {
                idx += 1;
                if idx < toks.len() && toks[idx].parse::<u32>().is_ok() {
                    idx += 1;
                }
                if idx < toks.len() && toks[idx] == "internal" {
                    push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpInternal);
                    idx += 1;
                } else if idx < toks.len() && toks[idx] == "external" {
                    push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpExternal);
                    idx += 1;
                } else {
                    push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpInternal);
                    push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpExternal);
                }
            }
            _ => return false,
        }
    }
    if out.is_empty() {
        return false;
    }
    for p in out {
        push_unique_source_proto(&mut stmt.match_source_protocols, p);
    }
    true
}

fn is_source_proto_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "connected"
            | "direct"
            | "static"
            | "bgp"
            | "ospf"
            | "rip"
            | "isis"
            | "eigrp"
            | "eigrp-internal"
            | "eigrp-external"
    )
}

fn push_unique_source_proto(vec: &mut Vec<RouteSourceProtocol>, proto: RouteSourceProtocol) {
    if !vec.contains(&proto) {
        vec.push(proto);
    }
}

/// Emits `match metric [external] <val> [+- <dev>]` and `match source-protocol ...`
/// under `rm_id` for IOS, NX-OS, and EOS (`#2070`).
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_route_map_metric_and_source_protocol(
    tree: &mut Tree,
    rm_id: NodeId,
    stmt: &RoutePolicyStatement,
    check_dup: bool,
) -> Result<(), RenderError> {
    if let Some(mm) = stmt.match_metric {
        let mut line = String::from("match metric");
        if mm.external_only {
            line.push_str(" external");
        }
        line.push(' ');
        line.push_str(&mm.target.to_string());
        if mm.deviation > 0 {
            line.push_str(" +- ");
            line.push_str(&mm.deviation.to_string());
        }
        tree.add_child(rm_id, &line, check_dup, check_dup)?;
    }
    if !stmt.match_source_protocols.is_empty() {
        let mut toks: Vec<&'static str> = Vec::new();
        let has_eigrp_int = stmt
            .match_source_protocols
            .contains(&RouteSourceProtocol::EigrpInternal);
        let has_eigrp_ext = stmt
            .match_source_protocols
            .contains(&RouteSourceProtocol::EigrpExternal);
        let mut emitted_both_eigrp = false;
        for &p in &stmt.match_source_protocols {
            match p {
                RouteSourceProtocol::Connected => toks.push("connected"),
                RouteSourceProtocol::Static => toks.push("static"),
                RouteSourceProtocol::Bgp => toks.push("bgp"),
                RouteSourceProtocol::Ospf => toks.push("ospf"),
                RouteSourceProtocol::Rip => toks.push("rip"),
                RouteSourceProtocol::Isis => toks.push("isis"),
                RouteSourceProtocol::EigrpInternal | RouteSourceProtocol::EigrpExternal => {
                    if has_eigrp_int && has_eigrp_ext {
                        if !emitted_both_eigrp {
                            toks.push("eigrp");
                            emitted_both_eigrp = true;
                        }
                    } else if p == RouteSourceProtocol::EigrpInternal {
                        toks.push("eigrp-internal");
                    } else {
                        toks.push("eigrp-external");
                    }
                }
            }
        }
        tree.add_child(
            rm_id,
            &format!("match source-protocol {}", toks.join(" ")),
            check_dup,
            check_dup,
        )?;
    }
    Ok(())
}

fn parse_network_prefix(tokens: &[&str]) -> Option<Ipv4Prefix> {
    match tokens {
        [cidr] if cidr.contains('/') => cidr.parse::<Ipv4Prefix>().ok().map(canonical_ipv4_prefix),
        [ip_str] => {
            let ip = ip_str.parse::<Ipv4Addr>().ok()?;
            let len = classful_prefix_len(ip);
            Ipv4Prefix::new(ip, len).ok().map(canonical_ipv4_prefix)
        }
        [ip_str, mask_or_wildcard] => {
            let ip = ip_str.parse::<Ipv4Addr>().ok()?;
            let mask_ip = mask_or_wildcard.parse::<Ipv4Addr>().ok()?;
            let len = wildcard_to_prefix_len(mask_ip).or_else(|| mask_to_prefix_len(mask_ip))?;
            Ipv4Prefix::new(ip, len).ok().map(canonical_ipv4_prefix)
        }
        _ => None,
    }
}

const fn canonical_ipv4_prefix(prefix: Ipv4Prefix) -> Ipv4Prefix {
    let len = prefix.prefix_len();
    let masked = if len == 0 {
        0
    } else {
        prefix.addr().to_bits() & (u32::MAX << (32 - len))
    };
    match Ipv4Prefix::new(Ipv4Addr::from_bits(masked), len) {
        Ok(p) => p,
        Err(_) => prefix,
    }
}

const fn classful_prefix_len(ip: Ipv4Addr) -> u8 {
    let first = ip.octets()[0];
    if first < 128 {
        8
    } else if first < 192 {
        16
    } else {
        24
    }
}

const fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let zeros = bits.trailing_zeros();
    if ones + zeros == 32 {
        #[allow(clippy::cast_possible_truncation)]
        Some(ones as u8)
    } else {
        None
    }
}

const fn wildcard_to_prefix_len(wildcard: Ipv4Addr) -> Option<u8> {
    mask_to_prefix_len(Ipv4Addr::from_bits(!wildcard.to_bits()))
}

const fn prefix_len_to_wildcard(len: u8) -> Ipv4Addr {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    Ipv4Addr::from_bits(!mask)
}
