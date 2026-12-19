//! Bidirectional `OSPFv3` and MP-BGP IPv6 (`address-family ipv6 unicast`) codec helpers
//! shared across Cisco IOS, Cisco NX-OS, Arista EOS, and Juniper Junos platform codecs.
//!
//! Any unrecognized child statements remain unconsumed in [`ConsumedNodes`] so
//! same-vendor round-trips preserve them losslessly via [`hier_config_ir::ResidualConfig`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::frr_cumulus_codecs::push_unique;
use crate::mpls_codecs::ensure_iface;
use crate::ospf_vrf_codecs::TreeEmitter;
use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpProcess, ConsumedNodes, DEFAULT_VRF, Ipv6Prefix,
    NeutralConfig, NeutralInterface, OspfArea, Ospfv3AddressFamily, Ospfv3InterfaceConfig,
    Ospfv3Process, RenderError, StructureId, StructureKind, StructureRef, format_ospf_area_dotted,
    parse_ospf_area,
};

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
        push_unique(&mut v6_cfg.networks, prefix.canonical());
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
        "in" => nbr.import_policy = Some(rm_name.to_string()),
        "out" => nbr.export_policy = Some(rm_name.to_string()),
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
            push_unique(&mut proc.summary_addresses, pfx);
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
    let mut emit = TreeEmitter {
        tree,
        idemp: use_ordered,
    };
    for proc in &model.routing.ospfv3_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("ipv6 router ospf {}", proc.process_id)
        } else {
            format!("ipv6 router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let proc_id = emit.root(&header)?;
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
    let mut emit = TreeEmitter { tree, idemp: false };
    for proc in &model.routing.ospfv3_processes {
        let proc_id = emit.root(&format!("router ospfv3 {}", proc.process_id))?;
        let parent_id = if proc.vrf == DEFAULT_VRF {
            proc_id
        } else {
            emit.add(proc_id, &format!("vrf {}", proc.vrf))?
        };
        emit_ospfv3_body(&mut emit, parent_id, proc, "direct")?;
    }
    Ok(())
}

fn emit_ospfv3_body(
    emit: &mut TreeEmitter<'_>,
    parent_id: NodeId,
    proc: &Ospfv3Process,
    connected_kw: &str,
) -> Result<(), RenderError> {
    emit.opt(parent_id, "router-id", proc.router_id)?;
    for iface in &proc.passive_interfaces {
        emit.add(parent_id, &format!("passive-interface {iface}"))?;
    }
    for area in proc.areas.values() {
        emit.add_if(parent_id, area.stub, &format!("area {} stub", area.id))?;
        emit.add_if(parent_id, area.nssa, &format!("area {} nssa", area.id))?;
    }
    emit.add_if(
        parent_id,
        proc.redistribute_connected,
        &format!("redistribute {connected_kw}"),
    )?;
    emit.add_if(parent_id, proc.redistribute_static, "redistribute static")?;
    for pfx in &proc.summary_addresses {
        let line = if proc.summary_not_advertise.contains(pfx) {
            format!("summary-address {pfx} not-advertise")
        } else {
            format!("summary-address {pfx}")
        };
        emit.add(parent_id, &line)?;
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
    let mut emit = TreeEmitter {
        tree,
        idemp: use_ordered,
    };
    emit.add(
        iface_id,
        &format!("{area_prefix} {} area {}", cfg.process_id, cfg.area),
    )?;
    emit.opt(iface_id, &format!("{opt_prefix} cost"), cfg.cost)?;
    emit.add_if(
        iface_id,
        cfg.passive,
        &format!("{opt_prefix} passive-interface"),
    )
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

fn lower_v6_neighbor_attr(
    attrs: &[&str],
    nbr: &mut BgpIpv6Neighbor,
    ctx_prefix: &str,
    line: &str,
    refs: &mut Vec<StructureRef>,
) -> bool {
    match attrs {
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
        ["route-map", rm_name, dir @ ("in" | "out")] => {
            set_v6_neighbor_route_map(nbr, dir, rm_name, format!("{ctx_prefix} {dir}"), line, refs)
        }
        _ => false,
    }
}

fn emit_v6_neighbor_attrs(
    emit: &mut TreeEmitter<'_>,
    af_id: NodeId,
    prefix: &str,
    nbr: &BgpIpv6Neighbor,
    nhs_first: bool,
) -> Result<(), RenderError> {
    emit.add_if(
        af_id,
        nhs_first && nbr.next_hop_self,
        &format!("{prefix}next-hop-self"),
    )?;
    if let Some(rm) = &nbr.import_policy {
        emit.add(af_id, &format!("{prefix}route-map {rm} in"))?;
    }
    if let Some(rm) = &nbr.export_policy {
        emit.add(af_id, &format!("{prefix}route-map {rm} out"))?;
    }
    emit.add_if(
        af_id,
        !nhs_first && nbr.next_hop_self,
        &format!("{prefix}next-hop-self"),
    )?;
    emit.opt(af_id, &format!("{prefix}allowas-in"), nbr.allowas_in)?;
    emit.add_if(af_id, nbr.as_override, &format!("{prefix}as-override"))?;
    if let Some(mp) = nbr.maximum_prefix {
        emit.add(
            af_id,
            &format!(
                "{prefix}{}",
                crate::platforms::ios_family::format_bgp_maximum_prefix(mp)
            ),
        )?;
    }
    Ok(())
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
    if let ["neighbor", peer_s, attrs @ ..] = toks.as_slice()
        && let Ok(peer_ip) = peer_s.parse::<Ipv6Addr>()
    {
        if attrs == ["activate"] {
            let _ = v6_cfg.ensure_neighbor_mut(peer_ip);
            return true;
        }
        return lower_v6_neighbor_attr(
            attrs,
            v6_cfg.ensure_neighbor_mut(peer_ip),
            &format!("router bgp {local_as} address-family ipv6 unicast neighbor {peer_ip}"),
            line,
            refs,
        );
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
    let mut emit = TreeEmitter {
        tree,
        idemp: use_ordered,
    };
    let af_id = emit.add(parent_id, "address-family ipv6 unicast")?;
    for prefix in &v6_cfg.networks {
        emit.add(af_id, &format!("network {prefix}"))?;
    }
    for nbr in &v6_cfg.activated_neighbors {
        let pfx = format!("neighbor {} ", nbr.peer_ip);
        emit.add(af_id, &format!("{pfx}activate"))?;
        emit_v6_neighbor_attrs(&mut emit, af_id, &pfx, nbr, true)?;
    }
    emit.add_if(
        af_id,
        v6_cfg.redistribute_connected,
        "redistribute connected",
    )?;
    emit.add_if(af_id, v6_cfg.redistribute_static, "redistribute static")?;
    emit.add_if(af_id, emit_exit_af, "exit-address-family")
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
    let ctx = format!("router bgp {local_as} neighbor {peer_ip} address-family ipv6 unicast");
    lower_children_all(tree, af_id, consumed, |_, text, _| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        lower_v6_neighbor_attr(&toks, nbr, &ctx, text, refs)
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
    let mut emit = TreeEmitter { tree, idemp: false };
    let af_id = emit.add(bgp_id, "address-family ipv6 unicast")?;
    for net in &v6_cfg.networks {
        emit.add(af_id, &format!("network {net}"))?;
    }
    emit.add_if(af_id, v6_cfg.redistribute_connected, "redistribute direct")?;
    emit.add_if(af_id, v6_cfg.redistribute_static, "redistribute static")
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
    let mut emit = TreeEmitter { tree, idemp: false };
    let af_id = emit.add(nbr_id, "address-family ipv6 unicast")?;
    emit_v6_neighbor_attrs(&mut emit, af_id, "", v6_nbr, false)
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
    emit: &mut TreeEmitter<'_>,
    realm_prefix: &str,
    iface_name: &str,
    cfg: &Ospfv3InterfaceConfig,
) -> Result<(), RenderError> {
    let root = emit.tree.root;
    let area_str = format_ospf_area_dotted(cfg.area);
    let base = format!("{realm_prefix} area {area_str} interface {iface_name}");
    emit.add_if(root, !cfg.passive && cfg.cost.is_none(), &base)?;
    emit.add_if(root, cfg.passive, &format!("{base} passive"))?;
    emit.opt(root, &format!("{base} metric"), cfg.cost)
}

/// Emits canonical Junos `set protocols ospf3 ...` lines for all default-VRF
/// [`Ospfv3Process`] entries (including multi-AF `realm ipv4-unicast` /
/// `realm ipv6-multicast`) and interface [`Ospfv3InterfaceConfig`] bindings.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_junos_ospf3(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut emit = TreeEmitter { tree, idemp: false };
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
    emit: &mut TreeEmitter<'_>,
    proc: &Ospfv3Process,
) -> Result<(), RenderError> {
    let root = emit.tree.root;
    let realm_prefix = match proc.address_family {
        Ospfv3AddressFamily::Ipv6Unicast => "set protocols ospf3",
        Ospfv3AddressFamily::Ipv4Unicast => "set protocols ospf3 realm ipv4-unicast",
        Ospfv3AddressFamily::Ipv6Multicast => "set protocols ospf3 realm ipv6-multicast",
    };
    emit.opt(root, &format!("{realm_prefix} router-id"), proc.router_id)?;
    for area in proc.areas.values() {
        let area_str = format_ospf_area_dotted(area.id);
        emit.add_if(
            root,
            area.stub,
            &format!("{realm_prefix} area {area_str} stub"),
        )?;
        emit.add_if(
            root,
            area.nssa,
            &format!("{realm_prefix} area {area_str} nssa"),
        )?;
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
    if entry.import_policy.is_none() {
        entry.import_policy = import_policy;
    }
    if entry.export_policy.is_none() {
        entry.export_policy = export_policy;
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
