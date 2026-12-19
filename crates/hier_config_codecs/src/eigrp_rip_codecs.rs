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

use std::collections::BTreeSet;
use std::fmt::Display;
use std::net::Ipv4Addr;

use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    ConsumedNodes, DEFAULT_EIGRP_EXTERNAL_AD, DEFAULT_EIGRP_INTERNAL_AD,
    DEFAULT_RIP_ADMIN_DISTANCE, DEFAULT_VRF, EigrpInterfaceConfig, EigrpKValues, EigrpNetwork,
    EigrpProcess, Ipv4Prefix, NeutralConfig, NeutralInterface, RenderError, RipProcess,
    RouteMetricMatch, RoutePolicyStatement, RouteSourceProtocol, StructureId, StructureKind,
    StructureRef,
};

struct Emitter<'a> {
    tree: &'a mut Tree,
    check_dup: bool,
}

impl Emitter<'_> {
    fn line(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(self
            .tree
            .add_child(parent, text, self.check_dup, self.check_dup)?)
    }

    fn opt<T: Display>(
        &mut self,
        parent: NodeId,
        prefix: &str,
        val: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.line(parent, &format!("{prefix} {v}"))?;
        }
        Ok(())
    }

    fn passive(
        &mut self,
        parent: NodeId,
        default: bool,
        passive: &BTreeSet<String>,
        active: &BTreeSet<String>,
    ) -> Result<(), RenderError> {
        if default {
            self.line(parent, "passive-interface default")?;
        }
        for iface in passive {
            self.line(parent, &format!("passive-interface {iface}"))?;
        }
        for iface in active {
            self.line(parent, &format!("no passive-interface {iface}"))?;
        }
        Ok(())
    }

    fn redistribute(
        &mut self,
        parent: NodeId,
        target: &str,
        policy: Option<&str>,
    ) -> Result<(), RenderError> {
        let line = match policy {
            Some(rm) => format!("redistribute {target} route-map {rm}"),
            None => format!("redistribute {target}"),
        };
        self.line(parent, &line)?;
        Ok(())
    }
}

fn ensure_iface_eigrp(iface: &mut NeutralInterface) -> &mut EigrpInterfaceConfig {
    iface
        .protocols_mut()
        .eigrp
        .get_or_insert_with(EigrpInterfaceConfig::default)
}

fn lower_passive_interface<F>(
    tokens: &[&str],
    default: &mut bool,
    passive: &mut BTreeSet<String>,
    active: &mut BTreeSet<String>,
    canonicalize_iface: &F,
) -> bool
where
    F: Fn(&str) -> String,
{
    match tokens {
        ["passive-interface", "default"] => {
            *default = true;
            true
        }
        ["passive-interface", iface @ ..] if !iface.is_empty() => {
            passive.insert(canonicalize_iface(&iface.join(" ")));
            true
        }
        ["no", "passive-interface", iface @ ..] if !iface.is_empty() => {
            active.insert(canonicalize_iface(&iface.join(" ")));
            true
        }
        _ => false,
    }
}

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
        let handled = if let Some(rest) = text.strip_prefix("bandwidth ") {
            rest.trim()
                .parse::<u32>()
                .ok()
                .filter(|&kbps| kbps > 0)
                .map(|kbps| ensure_iface_eigrp(iface).bandwidth_kbps = Some(kbps))
                .is_some()
        } else if let Some(rest) = text.strip_prefix("delay ") {
            rest.trim()
                .parse::<u32>()
                .map(|delay| ensure_iface_eigrp(iface).delay_tens_usec = Some(delay))
                .is_ok()
        } else if let Some(rest) = text.strip_prefix("ip router eigrp ") {
            rest.trim()
                .parse::<u32>()
                .map(|asn| ensure_iface_eigrp(iface).asn = Some(asn))
                .is_ok()
        } else if let Some(rest) = text.strip_prefix("ip passive-interface eigrp ") {
            rest.trim()
                .parse::<u32>()
                .map(|asn| {
                    let cfg = ensure_iface_eigrp(iface);
                    cfg.asn = Some(asn);
                    cfg.passive = true;
                })
                .is_ok()
        } else {
            false
        };
        if handled {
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

    for child_id in tree.arena[top_id].children.iter() {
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
                    match tree.arena[sub_id].text.trim() {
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
    if lower_passive_interface(
        &tokens,
        &mut proc.passive_interface_default,
        &mut proc.passive_interfaces,
        &mut proc.active_interfaces,
        canonicalize_iface,
    ) {
        return true;
    }
    match tokens.as_slice() {
        ["eigrp", "router-id", rid] | ["router-id", rid] => rid
            .parse::<Ipv4Addr>()
            .map(|ip| proc.router_id = Some(ip))
            .is_ok(),
        ["metric", "weights", "0", rest @ ..] if rest.len() == 5 || rest.len() == 6 => {
            let Ok(ks) = rest
                .iter()
                .map(|s| s.parse::<u8>())
                .collect::<Result<Vec<_>, _>>()
            else {
                return false;
            };
            proc.k_values = if ks.len() == 6 {
                EigrpKValues::new_wide(ks[0], ks[1], ks[2], ks[3], ks[4], ks[5])
            } else {
                EigrpKValues::new(ks[0], ks[1], ks[2], ks[3], ks[4])
            };
            true
        }
        ["metric", "rib-scale", scale] => scale
            .parse::<u8>()
            .ok()
            .filter(|&val| val > 0)
            .map(|val| proc.rib_scale = Some(val))
            .is_some(),
        ["auto-summary"] => {
            proc.auto_summary = true;
            true
        }
        ["network", rest @ ..] => parse_network_prefix(rest)
            .map(|prefix| {
                let net = EigrpNetwork::new(prefix);
                if !proc.networks.contains(&net) {
                    proc.networks.push(net);
                }
            })
            .is_some(),
        ["redistribute", rest @ ..] if !rest.is_empty() => {
            lower_eigrp_redistribute(rest, line, proc, policy_refs)
        }
        ["distance", "eigrp", internal, external] => {
            if let (Ok(int_ad), Ok(ext_ad)) = (internal.parse::<u8>(), external.parse::<u8>()) {
                proc.internal_ad = int_ad;
                proc.external_ad = ext_ad;
                true
            } else {
                false
            }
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
    if lower_passive_interface(
        &tokens,
        &mut proc.passive_interface_default,
        &mut proc.passive_interfaces,
        &mut proc.active_interfaces,
        canonicalize_iface,
    ) {
        return true;
    }
    match tokens.as_slice() {
        ["version", ver] => ver
            .parse::<u8>()
            .ok()
            .filter(|&v| v == 1 || v == 2)
            .map(|v| proc.version = v)
            .is_some(),
        ["network", rest @ ..] => parse_network_prefix(rest)
            .map(|prefix| {
                if !proc.networks.contains(&prefix) {
                    proc.networks.push(prefix);
                }
            })
            .is_some(),
        ["redistribute", "connected"] => {
            proc.redistribute_connected = true;
            true
        }
        ["redistribute", "static"] => {
            proc.redistribute_static = true;
            true
        }
        ["distance", ad] => ad
            .parse::<u8>()
            .map(|dist| proc.admin_distance = dist)
            .is_ok(),
        ["default-metric", metric] => metric
            .parse::<u8>()
            .ok()
            .filter(|hops| (1..=16).contains(hops))
            .map(|hops| proc.default_metric = Some(hops))
            .is_some(),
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
    let mut emit = Emitter { tree, check_dup };
    emit.opt(iface_id, "bandwidth", eigrp.bandwidth_kbps)?;
    emit.opt(iface_id, "delay", eigrp.delay_tens_usec)?;
    if let Some(asn) = eigrp.asn {
        emit.line(iface_id, &format!("ip router eigrp {asn}"))?;
        if eigrp.passive {
            emit.line(iface_id, &format!("ip passive-interface eigrp {asn}"))?;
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
    let mut emit = Emitter { tree, check_dup };
    let root = emit.tree.root;
    for proc in &model.routing.eigrp_processes {
        let target_id = if proc.wide_metrics {
            let router_id = emit.line(root, &format!("router eigrp WIDE_{}", proc.asn))?;
            let af_header = if proc.vrf == DEFAULT_VRF {
                format!("address-family ipv4 unicast autonomous-system {}", proc.asn)
            } else {
                format!(
                    "address-family ipv4 unicast vrf {} autonomous-system {}",
                    proc.vrf, proc.asn
                )
            };
            emit.line(router_id, &af_header)?
        } else {
            let router_id = emit.line(root, &format!("router eigrp {}", proc.asn))?;
            if proc.vrf == DEFAULT_VRF {
                router_id
            } else {
                emit.line(router_id, &format!("address-family ipv4 vrf {}", proc.vrf))?
            }
        };
        emit_eigrp_children(&mut emit, target_id, proc, model)?;
    }

    emit_rip_processes(&mut emit, model)
}

fn emit_rip_processes(emit: &mut Emitter<'_>, model: &NeutralConfig) -> Result<(), RenderError> {
    let root = emit.tree.root;
    for proc in &model.routing.rip_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            "router rip".to_string()
        } else {
            format!("router rip vrf {}", proc.vrf)
        };
        let rip_id = emit.line(root, &header)?;
        emit.line(rip_id, &format!("version {}", proc.version))?;
        for net in &proc.networks {
            let line = if net.prefix_len() == classful_prefix_len(net.addr()) {
                format!("network {}", net.addr())
            } else {
                format!("network {net}")
            };
            emit.line(rip_id, &line)?;
        }
        emit.passive(
            rip_id,
            proc.passive_interface_default,
            &proc.passive_interfaces,
            &proc.active_interfaces,
        )?;
        if proc.redistribute_connected {
            emit.line(rip_id, "redistribute connected")?;
        }
        if proc.redistribute_static {
            emit.line(rip_id, "redistribute static")?;
        }
        if proc.admin_distance != DEFAULT_RIP_ADMIN_DISTANCE {
            emit.line(rip_id, &format!("distance {}", proc.admin_distance))?;
        }
        emit.opt(rip_id, "default-metric", proc.default_metric)?;
    }

    Ok(())
}

fn emit_eigrp_children(
    emit: &mut Emitter<'_>,
    parent_id: NodeId,
    proc: &EigrpProcess,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    emit.opt(parent_id, "eigrp router-id", proc.router_id)?;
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
        emit.line(parent_id, &line)?;
    }
    emit.opt(parent_id, "metric rib-scale", proc.rib_scale)?;
    if proc.auto_summary {
        emit.line(parent_id, "auto-summary")?;
    }
    for net in &proc.networks {
        let wc = prefix_len_to_wildcard(net.prefix.prefix_len());
        emit.line(parent_id, &format!("network {} {wc}", net.prefix.addr()))?;
    }
    emit.passive(
        parent_id,
        proc.passive_interface_default,
        &proc.passive_interfaces,
        &proc.active_interfaces,
    )?;
    emit_eigrp_redistribute_children(emit, parent_id, proc, model)?;
    if proc.internal_ad != DEFAULT_EIGRP_INTERNAL_AD
        || proc.external_ad != DEFAULT_EIGRP_EXTERNAL_AD
    {
        emit.line(
            parent_id,
            &format!("distance eigrp {} {}", proc.internal_ad, proc.external_ad),
        )?;
    }
    Ok(())
}

fn emit_eigrp_redistribute_children(
    emit: &mut Emitter<'_>,
    parent_id: NodeId,
    proc: &EigrpProcess,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    if proc.redistribute_connected {
        emit.redistribute(
            parent_id,
            "connected",
            proc.redistribute_connected_policy.as_deref(),
        )?;
    }
    if proc.redistribute_static {
        emit.redistribute(
            parent_id,
            "static",
            proc.redistribute_static_policy.as_deref(),
        )?;
    }
    if proc.redistribute_bgp {
        let bgp_asn = model
            .routing
            .bgp_processes
            .iter()
            .find(|b| b.vrf == proc.vrf)
            .or_else(|| model.routing.bgp_processes.first())
            .map_or(proc.asn, |b| b.local_as);
        emit.redistribute(
            parent_id,
            &format!("bgp {bgp_asn}"),
            proc.redistribute_bgp_policy.as_deref(),
        )?;
    }
    if proc.redistribute_ospf {
        let ospf_pid = model
            .routing
            .ospf_processes
            .iter()
            .find(|o| o.vrf == proc.vrf)
            .or_else(|| model.routing.ospf_processes.first())
            .map_or("1", |o| o.process_id.as_str());
        emit.redistribute(
            parent_id,
            &format!("ospf {ospf_pid}"),
            proc.redistribute_ospf_policy.as_deref(),
        )?;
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
            if rest
                .get(1)
                .is_some_and(|&tok| !matches!(tok, "route-map" | "metric" | "match"))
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

    let (flag, policy_slot) = match proto {
        "connected" | "direct" => (
            &mut proc.redistribute_connected,
            &mut proc.redistribute_connected_policy,
        ),
        "static" => (
            &mut proc.redistribute_static,
            &mut proc.redistribute_static_policy,
        ),
        "bgp" => (
            &mut proc.redistribute_bgp,
            &mut proc.redistribute_bgp_policy,
        ),
        "ospf" => (
            &mut proc.redistribute_ospf,
            &mut proc.redistribute_ospf_policy,
        ),
        _ => return false,
    };
    *flag = true;
    if route_map.is_some() {
        *policy_slot = route_map;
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
            [val_s, "+-", dev_s] | [val_s, "+", "-", dev_s] => val_s
                .parse::<u32>()
                .ok()
                .zip(dev_s.parse::<u32>().ok())
                .map(|(val, dev)| RouteMetricMatch::with_deviation(val, dev, external_only)),
            _ => None,
        };
        if let Some(mm) = parsed {
            stmt.match_metric = Some(mm);
            return true;
        }
        return false;
    }

    line.strip_prefix("match source-protocol ")
        .is_some_and(|rest| lower_route_map_source_protocol(rest, stmt))
}

fn lower_route_map_source_protocol(rest: &str, stmt: &mut RoutePolicyStatement) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return false;
    }
    let mut out: Vec<RouteSourceProtocol> = Vec::new();
    let mut idx = 0usize;
    while idx < toks.len() {
        let simple = match toks[idx] {
            "connected" | "direct" => Some(RouteSourceProtocol::Connected),
            "static" => Some(RouteSourceProtocol::Static),
            "rip" => Some(RouteSourceProtocol::Rip),
            "isis" => Some(RouteSourceProtocol::Isis),
            "eigrp-internal" => Some(RouteSourceProtocol::EigrpInternal),
            "eigrp-external" => Some(RouteSourceProtocol::EigrpExternal),
            _ => None,
        };
        if let Some(proto) = simple {
            push_unique_source_proto(&mut out, proto);
            idx += 1;
            continue;
        }
        match toks[idx] {
            "bgp" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Bgp);
                idx += 1 + usize::from(toks.get(idx + 1).is_some_and(|t| t.parse::<u32>().is_ok()));
            }
            "ospf" => {
                push_unique_source_proto(&mut out, RouteSourceProtocol::Ospf);
                idx += 1 + usize::from(
                    toks.get(idx + 1)
                        .is_some_and(|t| !is_source_proto_keyword(t)),
                );
            }
            "eigrp" => {
                idx += 1 + usize::from(toks.get(idx + 1).is_some_and(|t| t.parse::<u32>().is_ok()));
                match toks.get(idx).copied() {
                    Some("internal") => {
                        push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpInternal);
                        idx += 1;
                    }
                    Some("external") => {
                        push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpExternal);
                        idx += 1;
                    }
                    _ => {
                        push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpInternal);
                        push_unique_source_proto(&mut out, RouteSourceProtocol::EigrpExternal);
                    }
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
    let mut emit = Emitter { tree, check_dup };
    if let Some(mm) = stmt.match_metric {
        let ext = if mm.external_only { " external" } else { "" };
        let line = if mm.deviation > 0 {
            format!("match metric{ext} {} +- {}", mm.target, mm.deviation)
        } else {
            format!("match metric{ext} {}", mm.target)
        };
        emit.line(rm_id, &line)?;
    }
    if !stmt.match_source_protocols.is_empty() {
        let mut toks: Vec<&'static str> = Vec::new();
        let has_both_eigrp = stmt
            .match_source_protocols
            .contains(&RouteSourceProtocol::EigrpInternal)
            && stmt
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
                    if has_both_eigrp {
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
        emit.line(rm_id, &format!("match source-protocol {}", toks.join(" ")))?;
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
