//! Bidirectional `OSPFv3` and MP-BGP IPv6 (`address-family ipv6 unicast`) codec helpers
//! shared across Cisco IOS, Cisco NX-OS, Arista EOS, and Juniper Junos platform codecs.
//!
//! Any unrecognized child statements remain unconsumed in [`ConsumedNodes`] so
//! same-vendor round-trips preserve them losslessly via [`hier_config_ir::ResidualConfig`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::mpls_codecs::ensure_iface;
use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpProcess, ConsumedNodes, DEFAULT_VRF, Ipv6Prefix,
    NeutralConfig, NeutralInterface, OspfArea, Ospfv3AddressFamily, Ospfv3InterfaceConfig,
    Ospfv3Process, RenderError, StructureId, StructureKind, StructureRef, format_ospf_area_dotted,
    parse_ospf_area,
};

struct Emitter<'a> {
    tree: &'a mut Tree,
    use_ordered: bool,
}

impl Emitter<'_> {
    fn line(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(self
            .tree
            .add_child(parent, text, self.use_ordered, self.use_ordered)?)
    }
}

fn is_cmd_or_prefixed(line: &str, cmd: &str) -> bool {
    line == cmd || line.strip_prefix(cmd).is_some_and(|r| r.starts_with(' '))
}

fn is_redistribute_connected(line: &str) -> bool {
    is_cmd_or_prefixed(line, "redistribute connected")
        || is_cmd_or_prefixed(line, "redistribute direct")
}

fn is_redistribute_static(line: &str) -> bool {
    is_cmd_or_prefixed(line, "redistribute static")
}

fn mark_ospf_area_flag(proc: &mut Ospfv3Process, area_s: &str, flag: &str) -> bool {
    let Some(area_id) = parse_ospf_area(area_s) else {
        return false;
    };
    let entry = proc.areas.entry(area_id).or_insert(OspfArea {
        id: area_id,
        stub: false,
        nssa: false,
    });
    match flag {
        "stub" => entry.stub = true,
        "nssa" => entry.nssa = true,
        _ => return false,
    }
    true
}

fn lower_bgp_ipv6_common_line(line: &str, v6_cfg: &mut BgpIpv6UnicastConfig) -> bool {
    if let Some(net_s) = line.strip_prefix("network ").map(str::trim)
        && let Ok(prefix) = net_s.parse::<Ipv6Prefix>()
    {
        let canonical = prefix.canonical();
        if !v6_cfg.networks.contains(&canonical) {
            v6_cfg.networks.push(canonical);
        }
        return true;
    }
    if is_redistribute_connected(line) {
        v6_cfg.redistribute_connected = true;
        return true;
    }
    if is_redistribute_static(line) {
        v6_cfg.redistribute_static = true;
        return true;
    }
    false
}

fn set_v6_neighbor_route_map(
    nbr: &mut BgpIpv6Neighbor,
    dir: &str,
    rm_name: &str,
    context: String,
    line: &str,
    refs: &mut Vec<StructureRef>,
) -> bool {
    match dir {
        "in" => nbr.route_policy_in = Some(rm_name.to_string()),
        "out" => nbr.route_policy_out = Some(rm_name.to_string()),
        _ => return false,
    }
    refs.push(StructureRef {
        target: StructureId::new(StructureKind::RoutePolicy, rm_name),
        context,
        line_text: Some(line.to_string()),
    });
    true
}

// ---------------------------------------------------------------------------
// IOS / EOS / NX-OS OSPFv3 lowering
// ---------------------------------------------------------------------------

/// Lowers top-level `ipv6 router ospf <pid>` / `router ospfv3 <pid>` stanzas and
/// per-interface `OSPFv3` commands (`ipv6 ospf <pid> area <area>`,
/// `ipv6 router ospfv3 <pid> area <area>`, `ospfv3 <pid> ipv6 area <area>`,
/// `ipv6 ospf cost <n>`, `ospfv3 cost <n>`, `ospfv3 passive-interface`).
pub fn lower_ospfv3_processes_and_interfaces<F>(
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
                lower_interface_ospfv3(tree, top_id, raw_trimmed, model, consumed);
            } else {
                let canonical_name = canonicalize_iface(raw_trimmed);
                lower_interface_ospfv3(tree, top_id, &canonical_name, model, consumed);
            }
        } else if let Some(rest) = text
            .strip_prefix("ipv6 router ospf ")
            .or_else(|| text.strip_prefix("router ospfv3 "))
        {
            lower_ospfv3_process_stanza(tree, top_id, rest, model, consumed, &canonicalize_iface);
        }
    }
}

fn lower_interface_ospfv3(
    tree: &Tree,
    iface_id: NodeId,
    canonical_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(iface) = model.interfaces.get_mut(canonical_name) else {
        return;
    };
    let mut pending_cost: Option<(u32, NodeId)> = None;
    let mut pending_passive: Option<NodeId> = None;

    for child_id in tree.arena[iface_id].children.iter() {
        let toks: Vec<&str> = tree.arena[child_id].text.split_whitespace().collect();
        match toks.as_slice() {
            ["ipv6", "ospf", pid, "area", area_s]
            | ["ipv6", "router", "ospfv3", pid, "area", area_s]
            | ["ospfv3", pid, "ipv6", "area", area_s] => {
                if let Some(area) = parse_ospf_area(area_s) {
                    let cfg = iface
                        .protocols_mut()
                        .ospfv3
                        .get_or_insert_with(|| Ospfv3InterfaceConfig::new(*pid, area));
                    cfg.process_id = (*pid).to_string();
                    cfg.area = area;
                    consumed.mark(child_id);
                }
            }
            ["ipv6", "ospf", "cost", cost_s] | ["ospfv3", "cost", cost_s] => {
                if let Ok(cost) = cost_s.parse::<u32>() {
                    pending_cost = Some((cost, child_id));
                }
            }
            ["ospfv3", "passive-interface"] | ["ipv6", "ospf", "passive-interface"] => {
                pending_passive = Some(child_id);
            }
            _ => {}
        }
    }

    if let Some(cfg) = iface
        .protocols
        .as_deref_mut()
        .and_then(|p| p.ospfv3.as_mut())
    {
        if let Some((cost, nid)) = pending_cost {
            cfg.cost = Some(cost);
            consumed.mark(nid);
        }
        if let Some(nid) = pending_passive {
            cfg.passive = true;
            consumed.mark(nid);
        }
    }
}

fn lower_ospfv3_process_stanza<F>(
    tree: &Tree,
    proc_id: NodeId,
    header_rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: &F,
) where
    F: Fn(&str) -> String,
{
    let header_toks: Vec<&str> = header_rest.split_whitespace().collect();
    let Some(&pid) = header_toks.first() else {
        return;
    };
    let mut default_proc = Ospfv3Process::new(pid);
    if let Some(["vrf", vrf_name]) = header_toks.get(1..) {
        default_proc.vrf = (*vrf_name).to_string();
    }
    let mut vrf_procs: Vec<Ospfv3Process> = Vec::new();
    let all_consumed = lower_children_all(tree, proc_id, consumed, |child_id, text, c| {
        if text == "address-family ipv6 unicast" {
            lower_ospfv3_children(tree, child_id, &mut default_proc, c, canonicalize_iface)
        } else if let Some(vrf_name) = text
            .strip_prefix("address-family ipv6 unicast vrf ")
            .or_else(|| text.strip_prefix("vrf "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut vrf_proc = Ospfv3Process::new(pid);
            vrf_proc.vrf = vrf_name.to_string();
            let ok = lower_ospfv3_children(tree, child_id, &mut vrf_proc, c, canonicalize_iface);
            vrf_procs.push(vrf_proc);
            ok
        } else {
            lower_ospfv3_leaf(text, &mut default_proc, canonicalize_iface)
        }
    });

    if all_consumed {
        consumed.mark(proc_id);
    }

    if vrf_procs.is_empty() || !is_empty_ospfv3_process(&default_proc) {
        model.routing.ospfv3_processes.push(default_proc);
    }
    model.routing.ospfv3_processes.extend(vrf_procs);
}

fn is_empty_ospfv3_process(proc: &Ospfv3Process) -> bool {
    proc.router_id.is_none()
        && proc.areas.is_empty()
        && proc.passive_interfaces.is_empty()
        && !proc.redistribute_connected
        && !proc.redistribute_static
        && proc.summary_addresses.is_empty()
        && proc.summary_not_advertise.is_empty()
}

fn lower_children_all(
    tree: &Tree,
    parent_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &str, &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[parent_id].children.iter() {
        let text = tree.arena[cid].text.trim();
        if f(cid, text, consumed) {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    all_ok
}

fn lower_ospfv3_children<F>(
    tree: &Tree,
    parent_id: NodeId,
    proc: &mut Ospfv3Process,
    consumed: &mut ConsumedNodes,
    canonicalize_iface: &F,
) -> bool
where
    F: Fn(&str) -> String,
{
    lower_children_all(tree, parent_id, consumed, |cid, text, c| {
        text == "exit-address-family"
            || (text == "address-family ipv6 unicast"
                && lower_ospfv3_children(tree, cid, proc, c, canonicalize_iface))
            || lower_ospfv3_leaf(text, proc, canonicalize_iface)
    })
}

fn lower_ospfv3_leaf<F>(text: &str, proc: &mut Ospfv3Process, canonicalize_iface: &F) -> bool
where
    F: Fn(&str) -> String,
{
    if let Some(rid_s) = text.strip_prefix("router-id ").map(str::trim)
        && let Ok(rid) = rid_s.parse::<Ipv4Addr>()
    {
        proc.router_id = Some(rid);
        return true;
    }
    if let Some(iface_raw) = text.strip_prefix("passive-interface ").map(str::trim)
        && !iface_raw.is_empty()
        && iface_raw != "default"
    {
        proc.passive_interfaces
            .insert(canonicalize_iface(iface_raw));
        return true;
    }
    if is_redistribute_connected(text) {
        proc.redistribute_connected = true;
        return true;
    }
    if is_redistribute_static(text) {
        proc.redistribute_static = true;
        return true;
    }
    if let Some(rest) = text.strip_prefix("summary-address ").map(str::trim) {
        let sub_toks: Vec<&str> = rest.split_whitespace().collect();
        if let Some(&pfx_tok) = sub_toks.first()
            && let Ok(pfx) = pfx_tok.parse::<Ipv6Prefix>()
        {
            if !proc.summary_addresses.contains(&pfx) {
                proc.summary_addresses.push(pfx);
            }
            if sub_toks[1..].contains(&"not-advertise") {
                proc.summary_not_advertise.insert(pfx);
            }
            return sub_toks[1..].iter().all(|&t| t == "not-advertise");
        }
    }
    let toks: Vec<&str> = text.split_whitespace().collect();
    if let ["area", area_s, flag @ ("stub" | "nssa"), ..] = toks.as_slice() {
        return mark_ospf_area_flag(proc, area_s, flag);
    }
    false
}

// ---------------------------------------------------------------------------
// IOS / EOS / NX-OS OSPFv3 emission
// ---------------------------------------------------------------------------

/// Emits canonical IOS/EOS `OSPFv3` process stanzas (`ipv6 router ospf <pid>`).
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_ios_eos_ospfv3_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
    use_ordered: bool,
) -> Result<(), RenderError> {
    let mut emit = Emitter { tree, use_ordered };
    let root = emit.tree.root;
    for proc in &model.routing.ospfv3_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("ipv6 router ospf {}", proc.process_id)
        } else {
            format!("ipv6 router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let proc_id = emit.line(root, &header)?;
        emit_ospfv3_body(&mut emit, proc_id, proc, "connected")?;
    }
    Ok(())
}

/// Emits canonical NX-OS `OSPFv3` process stanzas (`router ospfv3 <pid>`).
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_nxos_ospfv3_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let mut emit = Emitter {
        tree,
        use_ordered: false,
    };
    let root = emit.tree.root;
    for proc in &model.routing.ospfv3_processes {
        let proc_id = emit.line(root, &format!("router ospfv3 {}", proc.process_id))?;
        let parent_id = if proc.vrf == DEFAULT_VRF {
            proc_id
        } else {
            emit.line(proc_id, &format!("vrf {}", proc.vrf))?
        };
        emit_ospfv3_body(&mut emit, parent_id, proc, "direct")?;
    }
    Ok(())
}

fn emit_ospfv3_body(
    emit: &mut Emitter<'_>,
    parent_id: NodeId,
    proc: &Ospfv3Process,
    connected_kw: &str,
) -> Result<(), RenderError> {
    if let Some(rid) = proc.router_id {
        emit.line(parent_id, &format!("router-id {rid}"))?;
    }
    for iface in &proc.passive_interfaces {
        emit.line(parent_id, &format!("passive-interface {iface}"))?;
    }
    for area in proc.areas.values() {
        if area.stub {
            emit.line(parent_id, &format!("area {} stub", area.id))?;
        }
        if area.nssa {
            emit.line(parent_id, &format!("area {} nssa", area.id))?;
        }
    }
    if proc.redistribute_connected {
        emit.line(parent_id, &format!("redistribute {connected_kw}"))?;
    }
    if proc.redistribute_static {
        emit.line(parent_id, "redistribute static")?;
    }
    for pfx in &proc.summary_addresses {
        let line = if proc.summary_not_advertise.contains(pfx) {
            format!("summary-address {pfx} not-advertise")
        } else {
            format!("summary-address {pfx}")
        };
        emit.line(parent_id, &line)?;
    }
    Ok(())
}

fn emit_interface_ospfv3_with_prefixes(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    area_prefix: &str,
    opt_prefix: &str,
    use_ordered: bool,
) -> Result<(), RenderError> {
    let Some(cfg) = iface.ospfv3() else {
        return Ok(());
    };
    let mut emit = Emitter { tree, use_ordered };
    emit.line(
        iface_id,
        &format!("{area_prefix} {} area {}", cfg.process_id, cfg.area),
    )?;
    if let Some(cost) = cfg.cost {
        emit.line(iface_id, &format!("{opt_prefix} cost {cost}"))?;
    }
    if cfg.passive {
        emit.line(iface_id, &format!("{opt_prefix} passive-interface"))?;
    }
    Ok(())
}

/// Emits IOS/EOS per-interface `OSPFv3` configuration (`ipv6 ospf <pid> area <area>`).
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_ios_eos_interface_ospfv3(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    use_ordered: bool,
) -> Result<(), RenderError> {
    emit_interface_ospfv3_with_prefixes(
        tree,
        iface_id,
        iface,
        "ipv6 ospf",
        "ipv6 ospf",
        use_ordered,
    )
}

/// Emits NX-OS per-interface `OSPFv3` configuration (`ipv6 router ospfv3 <pid> area <area>`).
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_nxos_interface_ospfv3(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    emit_interface_ospfv3_with_prefixes(
        tree,
        iface_id,
        iface,
        "ipv6 router ospfv3",
        "ospfv3",
        false,
    )
}

// ---------------------------------------------------------------------------
// IOS / EOS / NX-OS MP-BGP IPv6 (`address-family ipv6 unicast`)
// ---------------------------------------------------------------------------

/// Lowers an IOS or EOS `address-family ipv6 [unicast]` stanza into
/// `proc.ipv6_unicast`.
///
/// Returns `true` when every child line of the address-family stanza was
/// consumed.
pub fn lower_ios_eos_bgp_ipv6_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
    allow_exit_af: bool,
) -> bool {
    let mut all_consumed = true;
    let mut exit_node: Option<NodeId> = None;
    let mut v6_cfg = proc.ipv6_unicast.take().unwrap_or_default();

    for af_child_id in tree.arena[af_id].children.iter() {
        let af_text = tree.arena[af_child_id].text.trim();
        if allow_exit_af && af_text == "exit-address-family" {
            exit_node = Some(af_child_id);
            continue;
        }
        if lower_bgp_ipv6_af_line(af_text, proc.local_as, &mut v6_cfg, refs) {
            consumed.mark(af_child_id);
        } else {
            all_consumed = false;
        }
    }

    if !v6_cfg.is_empty() {
        proc.ipv6_unicast = Some(v6_cfg);
    }

    if all_consumed {
        if let Some(exit_id) = exit_node {
            consumed.mark(exit_id);
        }
        consumed.mark(af_id);
    }
    all_consumed
}

fn lower_bgp_ipv6_af_line(
    line: &str,
    local_as: u32,
    v6_cfg: &mut BgpIpv6UnicastConfig,
    refs: &mut Vec<StructureRef>,
) -> bool {
    if lower_bgp_ipv6_common_line(line, v6_cfg) {
        return true;
    }
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.first() == Some(&"neighbor")
        && let Some(peer_s) = toks.get(1)
        && let Ok(peer_ip) = peer_s.parse::<Ipv6Addr>()
    {
        match toks.get(2..) {
            Some(["activate"]) => {
                let _ = v6_cfg.ensure_neighbor_mut(peer_ip);
                return true;
            }
            Some(["next-hop-self"]) => {
                v6_cfg.ensure_neighbor_mut(peer_ip).next_hop_self = true;
                return true;
            }
            Some(["maximum-prefix", rest @ ..]) => {
                if let Some(mp) = crate::platforms::ios_family::parse_bgp_maximum_prefix(rest) {
                    v6_cfg.ensure_neighbor_mut(peer_ip).maximum_prefix = Some(mp);
                    return true;
                }
            }
            Some(["allowas-in"]) => {
                v6_cfg.ensure_neighbor_mut(peer_ip).allowas_in = Some(3);
                return true;
            }
            Some(["allowas-in", count_s]) => {
                if let Ok(c) = count_s.parse::<u8>() {
                    v6_cfg.ensure_neighbor_mut(peer_ip).allowas_in = Some(c);
                    return true;
                }
            }
            Some(["as-override"]) => {
                v6_cfg.ensure_neighbor_mut(peer_ip).as_override = true;
                return true;
            }
            Some(["route-map", rm_name, dir @ ("in" | "out")]) => {
                let ctx = format!(
                    "router bgp {local_as} address-family ipv6 unicast neighbor {peer_ip} {dir}"
                );
                return set_v6_neighbor_route_map(
                    v6_cfg.ensure_neighbor_mut(peer_ip),
                    dir,
                    rm_name,
                    ctx,
                    line,
                    refs,
                );
            }
            _ => {}
        }
    }
    false
}

/// Emits IOS or EOS `address-family ipv6 unicast` under `parent_id`.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_ios_eos_bgp_ipv6_af(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    emit_exit_af: bool,
    use_ordered: bool,
) -> Result<(), RenderError> {
    let Some(v6_cfg) = proc.ipv6_unicast.as_ref().filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    let mut emit = Emitter { tree, use_ordered };
    let af_id = emit.line(parent_id, "address-family ipv6 unicast")?;
    for prefix in &v6_cfg.networks {
        emit.line(af_id, &format!("network {prefix}"))?;
    }
    for nbr in &v6_cfg.activated_neighbors {
        emit.line(af_id, &format!("neighbor {} activate", nbr.peer_ip))?;
        if nbr.next_hop_self {
            emit.line(af_id, &format!("neighbor {} next-hop-self", nbr.peer_ip))?;
        }
        if let Some(rm) = &nbr.route_policy_in {
            emit.line(
                af_id,
                &format!("neighbor {} route-map {rm} in", nbr.peer_ip),
            )?;
        }
        if let Some(rm) = &nbr.route_policy_out {
            emit.line(
                af_id,
                &format!("neighbor {} route-map {rm} out", nbr.peer_ip),
            )?;
        }
        if let Some(n) = nbr.allowas_in {
            emit.line(af_id, &format!("neighbor {} allowas-in {n}", nbr.peer_ip))?;
        }
        if nbr.as_override {
            emit.line(af_id, &format!("neighbor {} as-override", nbr.peer_ip))?;
        }
        if let Some(mp) = nbr.maximum_prefix {
            emit.line(
                af_id,
                &format!(
                    "neighbor {} {}",
                    nbr.peer_ip,
                    crate::platforms::ios_family::format_bgp_maximum_prefix(mp)
                ),
            )?;
        }
    }
    if v6_cfg.redistribute_connected {
        emit.line(af_id, "redistribute connected")?;
    }
    if v6_cfg.redistribute_static {
        emit.line(af_id, "redistribute static")?;
    }
    if emit_exit_af {
        emit.line(af_id, "exit-address-family")?;
    }
    Ok(())
}

/// Lowers NX-OS process-level `address-family ipv6 unicast` under `router bgp <asn>`.
pub fn lower_nxos_bgp_ipv6_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut BgpProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut v6_cfg = proc.ipv6_unicast.take().unwrap_or_default();
    let af_ok = lower_children_all(tree, af_id, consumed, |_, text, _| {
        lower_bgp_ipv6_common_line(text, &mut v6_cfg)
    });
    if !v6_cfg.is_empty() {
        proc.ipv6_unicast = Some(v6_cfg);
    }
    af_ok
}

/// Lowers NX-OS neighbor-level `address-family ipv6 unicast` under `neighbor <v6>`.
pub fn lower_nxos_bgp_neighbor_ipv6_af(
    tree: &Tree,
    af_id: NodeId,
    peer_ip: Ipv6Addr,
    proc: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let local_as = proc.local_as;
    let nbr = proc
        .ipv6_unicast
        .get_or_insert_with(BgpIpv6UnicastConfig::default)
        .ensure_neighbor_mut(peer_ip);
    lower_children_all(tree, af_id, consumed, |_, text, _| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        match toks.as_slice() {
            ["route-map", name, dir @ ("in" | "out")] => {
                let ctx = format!(
                    "router bgp {local_as} neighbor {peer_ip} address-family ipv6 unicast {dir}"
                );
                set_v6_neighbor_route_map(nbr, dir, name, ctx, text, refs)
            }
            ["next-hop-self"] => {
                nbr.next_hop_self = true;
                true
            }
            ["maximum-prefix", rest @ ..] => {
                crate::platforms::ios_family::parse_bgp_maximum_prefix(rest).is_some_and(|mp| {
                    nbr.maximum_prefix = Some(mp);
                    true
                })
            }
            ["allowas-in"] => {
                nbr.allowas_in = Some(3);
                true
            }
            ["allowas-in", count_s] => count_s.parse::<u8>().is_ok_and(|c| {
                nbr.allowas_in = Some(c);
                true
            }),
            ["as-override"] => {
                nbr.as_override = true;
                true
            }
            _ => false,
        }
    })
}

/// Emits NX-OS process-level `address-family ipv6 unicast` under `router bgp <asn>`.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_nxos_bgp_ipv6_af(
    tree: &mut Tree,
    bgp_id: NodeId,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    let Some(v6_cfg) = &proc.ipv6_unicast else {
        return Ok(());
    };
    if v6_cfg.networks.is_empty() && !v6_cfg.redistribute_connected && !v6_cfg.redistribute_static {
        return Ok(());
    }
    let mut emit = Emitter {
        tree,
        use_ordered: false,
    };
    let af_id = emit.line(bgp_id, "address-family ipv6 unicast")?;
    for net in &v6_cfg.networks {
        emit.line(af_id, &format!("network {net}"))?;
    }
    if v6_cfg.redistribute_connected {
        emit.line(af_id, "redistribute direct")?;
    }
    if v6_cfg.redistribute_static {
        emit.line(af_id, "redistribute static")?;
    }
    Ok(())
}

/// Emits NX-OS neighbor-level `address-family ipv6 unicast` under `neighbor <v6>`.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_nxos_bgp_neighbor_ipv6_af(
    tree: &mut Tree,
    nbr_id: NodeId,
    v6_nbr: &BgpIpv6Neighbor,
) -> Result<(), RenderError> {
    let mut emit = Emitter {
        tree,
        use_ordered: false,
    };
    let af_id = emit.line(nbr_id, "address-family ipv6 unicast")?;
    if let Some(rm) = &v6_nbr.route_policy_in {
        emit.line(af_id, &format!("route-map {rm} in"))?;
    }
    if let Some(rm) = &v6_nbr.route_policy_out {
        emit.line(af_id, &format!("route-map {rm} out"))?;
    }
    if v6_nbr.next_hop_self {
        emit.line(af_id, "next-hop-self")?;
    }
    if let Some(n) = v6_nbr.allowas_in {
        emit.line(af_id, &format!("allowas-in {n}"))?;
    }
    if v6_nbr.as_override {
        emit.line(af_id, "as-override")?;
    }
    if let Some(mp) = v6_nbr.maximum_prefix {
        emit.line(
            af_id,
            &crate::platforms::ios_family::format_bgp_maximum_prefix(mp),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Juniper Junos OSPFv3 (`protocols ospf3`) & MP-BGP (`family inet6 unicast`)
// ---------------------------------------------------------------------------

/// Lowers `set protocols ospf3 ...` tokens into `model.routing.ospfv3_processes` and
/// `model.interfaces[iface].ospfv3`.
pub fn lower_junos_ospf3_tokens(rest: &[&str], model: &mut NeutralConfig) -> bool {
    let proc = ensure_junos_ospfv3_process(model);
    match rest {
        ["router-id", rid_s] => rid_s
            .parse::<Ipv4Addr>()
            .map(|rid| proc.router_id = Some(rid))
            .is_ok(),
        ["area", area_s, flag @ ("stub" | "nssa")] => mark_ospf_area_flag(proc, area_s, flag),
        ["area", area_s, "interface", iface_name, tail @ ..] => {
            let Some(area_id) = parse_ospf_area(area_s) else {
                return false;
            };
            let cfg = ensure_iface(model, iface_name)
                .protocols_mut()
                .ospfv3
                .get_or_insert_with(|| Ospfv3InterfaceConfig::new("default", area_id));
            cfg.area = area_id;
            match tail {
                [] => true,
                ["passive"] => {
                    cfg.passive = true;
                    ensure_junos_ospfv3_process(model)
                        .passive_interfaces
                        .insert((*iface_name).to_string());
                    true
                }
                ["metric", cost_s] => cost_s
                    .parse::<u32>()
                    .map(|cost| cfg.cost = Some(cost))
                    .is_ok(),
                _ => false,
            }
        }
        _ => false,
    }
}

fn ensure_junos_ospfv3_process(model: &mut NeutralConfig) -> &mut Ospfv3Process {
    if let Some(pos) = model.routing.ospfv3_processes.iter().position(|p| {
        p.vrf == DEFAULT_VRF
            && p.address_family == Ospfv3AddressFamily::Ipv6Unicast
            && p.process_id == "default"
    }) {
        return &mut model.routing.ospfv3_processes[pos];
    }
    model
        .routing
        .ospfv3_processes
        .push(Ospfv3Process::new("default"));
    let last = model.routing.ospfv3_processes.len() - 1;
    &mut model.routing.ospfv3_processes[last]
}

fn emit_junos_ospf3_interface(
    emit: &mut Emitter<'_>,
    realm_prefix: &str,
    iface_name: &str,
    cfg: &Ospfv3InterfaceConfig,
) -> Result<(), RenderError> {
    let root = emit.tree.root;
    let area_str = format_ospf_area_dotted(cfg.area);
    let base = format!("{realm_prefix} area {area_str} interface {iface_name}");
    if !cfg.passive && cfg.cost.is_none() {
        emit.line(root, &base)?;
    }
    if cfg.passive {
        emit.line(root, &format!("{base} passive"))?;
    }
    if let Some(cost) = cfg.cost {
        emit.line(root, &format!("{base} metric {cost}"))?;
    }
    Ok(())
}

/// Emits canonical Junos `set protocols ospf3 ...` lines for all default-VRF
/// [`Ospfv3Process`] entries (including multi-AF `realm ipv4-unicast` /
/// `realm ipv6-multicast`) and interface [`Ospfv3InterfaceConfig`] bindings.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_junos_ospf3(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut emit = Emitter {
        tree,
        use_ordered: false,
    };
    for proc in &model.routing.ospfv3_processes {
        if proc.vrf == DEFAULT_VRF {
            emit_junos_ospf3_process(&mut emit, proc)?;
        }
    }
    for iface in model.interfaces.values() {
        let Some(cfg) = iface.ospfv3().filter(|c| !c.process_id.contains(':')) else {
            continue;
        };
        emit_junos_ospf3_interface(&mut emit, "set protocols ospf3", &iface.name, cfg)?;
    }
    Ok(())
}

fn emit_junos_ospf3_process(
    emit: &mut Emitter<'_>,
    proc: &Ospfv3Process,
) -> Result<(), RenderError> {
    let root = emit.tree.root;
    let realm_prefix = match proc.address_family {
        Ospfv3AddressFamily::Ipv6Unicast => "set protocols ospf3",
        Ospfv3AddressFamily::Ipv4Unicast => "set protocols ospf3 realm ipv4-unicast",
        Ospfv3AddressFamily::Ipv6Multicast => "set protocols ospf3 realm ipv6-multicast",
    };
    if let Some(rid) = proc.router_id {
        emit.line(root, &format!("{realm_prefix} router-id {rid}"))?;
    }
    for area in proc.areas.values() {
        let area_str = format_ospf_area_dotted(area.id);
        if area.stub {
            emit.line(root, &format!("{realm_prefix} area {area_str} stub"))?;
        }
        if area.nssa {
            emit.line(root, &format!("{realm_prefix} area {area_str} nssa"))?;
        }
    }
    if proc.address_family != Ospfv3AddressFamily::Ipv6Unicast {
        for (iface_name, cfg) in &proc.interfaces {
            emit_junos_ospf3_interface(emit, realm_prefix, iface_name, cfg)?;
        }
    }
    Ok(())
}

/// Registers an activated Junos `family inet6 unicast` neighbor in `proc.ipv6_unicast`.
pub fn activate_junos_bgp_ipv6_neighbor(
    proc: &mut BgpProcess,
    peer_ip: IpAddr,
    import_policy: Option<String>,
    export_policy: Option<String>,
    next_hop_self: bool,
) {
    let IpAddr::V6(v6_peer) = peer_ip else {
        return;
    };
    let v6_cfg = proc
        .ipv6_unicast
        .get_or_insert_with(BgpIpv6UnicastConfig::default);
    let entry = v6_cfg.ensure_neighbor_mut(v6_peer);
    if entry.route_policy_in.is_none() {
        entry.route_policy_in = import_policy;
    }
    if entry.route_policy_out.is_none() {
        entry.route_policy_out = export_policy;
    }
    entry.next_hop_self |= next_hop_self;
}

/// Emits `set protocols bgp group <group_name> family inet6 unicast` if any
/// neighbor in `group_name` is activated in `proc.ipv6_unicast`.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_junos_bgp_ipv6_group_family(
    tree: &mut Tree,
    group_name: &str,
    peer_ip: IpAddr,
    proc: &BgpProcess,
) -> Result<(), RenderError> {
    let IpAddr::V6(v6_peer) = peer_ip else {
        return Ok(());
    };
    if proc
        .ipv6_unicast
        .as_ref()
        .is_some_and(|v6| v6.neighbor(v6_peer).is_some())
    {
        tree.add_child(
            tree.root,
            &format!("set protocols bgp group {group_name} family inet6 unicast"),
            false,
            false,
        )?;
    }
    Ok(())
}
