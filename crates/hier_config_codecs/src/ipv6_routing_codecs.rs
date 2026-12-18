//! Bidirectional `OSPFv3` and MP-BGP IPv6 (`address-family ipv6 unicast`) codec helpers
//! shared across Cisco IOS, Cisco NX-OS, Arista EOS, and Juniper Junos platform codecs.
//!
//! Any unrecognized child statements remain unconsumed in [`ConsumedNodes`] so
//! same-vendor round-trips preserve them losslessly via [`hier_config_ir::ResidualConfig`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_core::{NodeId, Tree};
use hier_config_ir::{
    BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpProcess, ConsumedNodes, DEFAULT_VRF, Ipv6Prefix,
    NeutralConfig, NeutralInterface, OspfArea, Ospfv3InterfaceConfig, Ospfv3Process, RenderError,
    StructureId, StructureKind, StructureRef, format_ospf_area_dotted, parse_ospf_area,
};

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
        } else if let Some(rest) = text.strip_prefix("ipv6 router ospf ") {
            lower_ospfv3_process_stanza(tree, top_id, rest, model, consumed, &canonicalize_iface);
        } else if let Some(rest) = text.strip_prefix("router ospfv3 ") {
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
    let mut pending_cost: Option<u32> = None;
    let mut pending_passive = false;
    let mut cost_node: Option<NodeId> = None;
    let mut passive_node: Option<NodeId> = None;

    for child_id in tree.arena[iface_id].children.iter() {
        let text = tree.arena[child_id].text.trim();
        let toks: Vec<&str> = text.split_whitespace().collect();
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
                    if let Some(cfg) = iface
                        .protocols
                        .as_deref_mut()
                        .and_then(|p| p.ospfv3.as_mut())
                    {
                        cfg.cost = Some(cost);
                        consumed.mark(child_id);
                    } else {
                        pending_cost = Some(cost);
                        cost_node = Some(child_id);
                    }
                }
            }
            ["ospfv3", "passive-interface"] | ["ipv6", "ospf", "passive-interface"] => {
                if let Some(cfg) = iface
                    .protocols
                    .as_deref_mut()
                    .and_then(|p| p.ospfv3.as_mut())
                {
                    cfg.passive = true;
                    consumed.mark(child_id);
                } else {
                    pending_passive = true;
                    passive_node = Some(child_id);
                }
            }
            _ => {}
        }
    }

    if let Some(cfg) = iface
        .protocols
        .as_deref_mut()
        .and_then(|p| p.ospfv3.as_mut())
    {
        if let Some(cost) = pending_cost {
            cfg.cost = Some(cost);
            if let Some(nid) = cost_node {
                consumed.mark(nid);
            }
        }
        if pending_passive {
            cfg.passive = true;
            if let Some(nid) = passive_node {
                consumed.mark(nid);
            }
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
    let header_vrf = match header_toks.get(1..) {
        Some(["vrf", vrf_name]) => Some((*vrf_name).to_string()),
        _ => None,
    };

    let mut default_proc = Ospfv3Process::new(pid);
    if let Some(vrf) = header_vrf {
        default_proc.vrf = vrf;
    }
    let mut vrf_procs: Vec<Ospfv3Process> = Vec::new();
    let mut all_consumed = true;

    for child_id in tree.arena[proc_id].children.iter() {
        let text = tree.arena[child_id].text.trim();
        if text == "address-family ipv6 unicast" {
            let af_ok = lower_ospfv3_children(
                tree,
                child_id,
                &mut default_proc,
                consumed,
                canonicalize_iface,
            );
            if af_ok {
                consumed.mark(child_id);
            } else {
                all_consumed = false;
            }
            continue;
        }
        if let Some(vrf_name) = text
            .strip_prefix("address-family ipv6 unicast vrf ")
            .or_else(|| text.strip_prefix("vrf "))
            .map(str::trim)
            && !vrf_name.is_empty()
        {
            let mut vrf_proc = Ospfv3Process::new(pid);
            vrf_proc.vrf = vrf_name.to_string();
            let vrf_ok =
                lower_ospfv3_children(tree, child_id, &mut vrf_proc, consumed, canonicalize_iface);
            if vrf_ok {
                consumed.mark(child_id);
            } else {
                all_consumed = false;
            }
            vrf_procs.push(vrf_proc);
            continue;
        }
        if lower_ospfv3_leaf(text, &mut default_proc, canonicalize_iface) {
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }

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
    let mut all_ok = true;
    for child_id in tree.arena[parent_id].children.iter() {
        let text = tree.arena[child_id].text.trim();
        if text == "exit-address-family" {
            consumed.mark(child_id);
            continue;
        }
        if text == "address-family ipv6 unicast" {
            if lower_ospfv3_children(tree, child_id, proc, consumed, canonicalize_iface) {
                consumed.mark(child_id);
            } else {
                all_ok = false;
            }
            continue;
        }
        if lower_ospfv3_leaf(text, proc, canonicalize_iface) {
            consumed.mark(child_id);
        } else {
            all_ok = false;
        }
    }
    all_ok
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
    if text == "redistribute connected"
        || text.starts_with("redistribute connected ")
        || text == "redistribute direct"
        || text.starts_with("redistribute direct ")
    {
        proc.redistribute_connected = true;
        return true;
    }
    if text == "redistribute static" || text.starts_with("redistribute static ") {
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
    match toks.as_slice() {
        ["area", area_s, "stub", ..] => {
            if let Some(area_id) = parse_ospf_area(area_s) {
                let entry = proc.areas.entry(area_id).or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                });
                entry.stub = true;
                return true;
            }
        }
        ["area", area_s, "nssa", ..] => {
            if let Some(area_id) = parse_ospf_area(area_s) {
                let entry = proc.areas.entry(area_id).or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                });
                entry.nssa = true;
                return true;
            }
        }
        _ => {}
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
    for proc in &model.routing.ospfv3_processes {
        let header = if proc.vrf == DEFAULT_VRF {
            format!("ipv6 router ospf {}", proc.process_id)
        } else {
            format!("ipv6 router ospf {} vrf {}", proc.process_id, proc.vrf)
        };
        let proc_id = tree.add_child(tree.root, &header, use_ordered, use_ordered)?;
        emit_ospfv3_body(tree, proc_id, proc, "connected", use_ordered)?;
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
    for proc in &model.routing.ospfv3_processes {
        let proc_id = tree.add_child(
            tree.root,
            &format!("router ospfv3 {}", proc.process_id),
            false,
            false,
        )?;
        let parent_id = if proc.vrf == DEFAULT_VRF {
            proc_id
        } else {
            tree.add_child(proc_id, &format!("vrf {}", proc.vrf), false, false)?
        };
        emit_ospfv3_body(tree, parent_id, proc, "direct", false)?;
    }
    Ok(())
}

fn emit_ospfv3_body(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &Ospfv3Process,
    connected_kw: &str,
    use_ordered: bool,
) -> Result<(), RenderError> {
    if let Some(rid) = proc.router_id {
        tree.add_child(
            parent_id,
            &format!("router-id {rid}"),
            use_ordered,
            use_ordered,
        )?;
    }
    for iface in &proc.passive_interfaces {
        tree.add_child(
            parent_id,
            &format!("passive-interface {iface}"),
            use_ordered,
            use_ordered,
        )?;
    }
    for area in proc.areas.values() {
        if area.stub {
            tree.add_child(
                parent_id,
                &format!("area {} stub", area.id),
                use_ordered,
                use_ordered,
            )?;
        }
        if area.nssa {
            tree.add_child(
                parent_id,
                &format!("area {} nssa", area.id),
                use_ordered,
                use_ordered,
            )?;
        }
    }
    if proc.redistribute_connected {
        tree.add_child(
            parent_id,
            &format!("redistribute {connected_kw}"),
            use_ordered,
            use_ordered,
        )?;
    }
    if proc.redistribute_static {
        tree.add_child(parent_id, "redistribute static", use_ordered, use_ordered)?;
    }
    for pfx in &proc.summary_addresses {
        let line = if proc.summary_not_advertise.contains(pfx) {
            format!("summary-address {pfx} not-advertise")
        } else {
            format!("summary-address {pfx}")
        };
        tree.add_child(parent_id, &line, use_ordered, use_ordered)?;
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
    let Some(cfg) = iface.ospfv3() else {
        return Ok(());
    };
    tree.add_child(
        iface_id,
        &format!("ipv6 ospf {} area {}", cfg.process_id, cfg.area),
        use_ordered,
        use_ordered,
    )?;
    if let Some(cost) = cfg.cost {
        tree.add_child(
            iface_id,
            &format!("ipv6 ospf cost {cost}"),
            use_ordered,
            use_ordered,
        )?;
    }
    if cfg.passive {
        tree.add_child(
            iface_id,
            "ipv6 ospf passive-interface",
            use_ordered,
            use_ordered,
        )?;
    }
    Ok(())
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
    let Some(cfg) = iface.ospfv3() else {
        return Ok(());
    };
    tree.add_child(
        iface_id,
        &format!("ipv6 router ospfv3 {} area {}", cfg.process_id, cfg.area),
        false,
        false,
    )?;
    if let Some(cost) = cfg.cost {
        tree.add_child(iface_id, &format!("ospfv3 cost {cost}"), false, false)?;
    }
    if cfg.passive {
        tree.add_child(iface_id, "ospfv3 passive-interface", false, false)?;
    }
    Ok(())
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
    if let Some(net_s) = line.strip_prefix("network ").map(str::trim)
        && let Ok(prefix) = net_s.parse::<Ipv6Prefix>()
    {
        let canonical = prefix.canonical();
        if !v6_cfg.networks.contains(&canonical) {
            v6_cfg.networks.push(canonical);
        }
        return true;
    }
    if line == "redistribute connected"
        || line.starts_with("redistribute connected ")
        || line == "redistribute direct"
        || line.starts_with("redistribute direct ")
    {
        v6_cfg.redistribute_connected = true;
        return true;
    }
    if line == "redistribute static" || line.starts_with("redistribute static ") {
        v6_cfg.redistribute_static = true;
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
            Some(["route-map", rm_name, "in"]) => {
                v6_cfg.ensure_neighbor_mut(peer_ip).route_policy_in = Some((*rm_name).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *rm_name),
                    context: format!(
                        "router bgp {local_as} address-family ipv6 unicast neighbor {peer_ip} in"
                    ),
                    line_text: Some(line.to_string()),
                });
                return true;
            }
            Some(["route-map", rm_name, "out"]) => {
                v6_cfg.ensure_neighbor_mut(peer_ip).route_policy_out = Some((*rm_name).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *rm_name),
                    context: format!(
                        "router bgp {local_as} address-family ipv6 unicast neighbor {peer_ip} out"
                    ),
                    line_text: Some(line.to_string()),
                });
                return true;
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
    let Some(v6_cfg) = &proc.ipv6_unicast else {
        return Ok(());
    };
    if v6_cfg.is_empty() {
        return Ok(());
    }
    let af_id = tree.add_child(
        parent_id,
        "address-family ipv6 unicast",
        use_ordered,
        use_ordered,
    )?;
    for prefix in &v6_cfg.networks {
        tree.add_child(
            af_id,
            &format!("network {prefix}"),
            use_ordered,
            use_ordered,
        )?;
    }
    for nbr in &v6_cfg.activated_neighbors {
        tree.add_child(
            af_id,
            &format!("neighbor {} activate", nbr.peer_ip),
            use_ordered,
            use_ordered,
        )?;
        if nbr.next_hop_self {
            tree.add_child(
                af_id,
                &format!("neighbor {} next-hop-self", nbr.peer_ip),
                use_ordered,
                use_ordered,
            )?;
        }
        if let Some(rm) = &nbr.route_policy_in {
            tree.add_child(
                af_id,
                &format!("neighbor {} route-map {rm} in", nbr.peer_ip),
                use_ordered,
                use_ordered,
            )?;
        }
        if let Some(rm) = &nbr.route_policy_out {
            tree.add_child(
                af_id,
                &format!("neighbor {} route-map {rm} out", nbr.peer_ip),
                use_ordered,
                use_ordered,
            )?;
        }
    }
    if v6_cfg.redistribute_connected {
        tree.add_child(af_id, "redistribute connected", use_ordered, use_ordered)?;
    }
    if v6_cfg.redistribute_static {
        tree.add_child(af_id, "redistribute static", use_ordered, use_ordered)?;
    }
    if emit_exit_af {
        tree.add_child(af_id, "exit-address-family", use_ordered, use_ordered)?;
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
    let mut af_ok = true;
    let mut v6_cfg = proc.ipv6_unicast.take().unwrap_or_default();

    for af_cid in tree.arena[af_id].children.iter() {
        let Some(af_n) = tree.get(af_cid) else {
            continue;
        };
        let af_line = af_n.text.trim();
        if let Some(net_s) = af_line.strip_prefix("network ")
            && let Ok(p) = net_s.trim().parse::<Ipv6Prefix>()
        {
            let canonical = p.canonical();
            if !v6_cfg.networks.contains(&canonical) {
                v6_cfg.networks.push(canonical);
            }
            consumed.mark(af_cid);
        } else if af_line == "redistribute direct"
            || af_line.starts_with("redistribute direct ")
            || af_line == "redistribute connected"
            || af_line.starts_with("redistribute connected ")
        {
            v6_cfg.redistribute_connected = true;
            consumed.mark(af_cid);
        } else if af_line == "redistribute static" || af_line.starts_with("redistribute static ") {
            v6_cfg.redistribute_static = true;
            consumed.mark(af_cid);
        } else {
            af_ok = false;
        }
    }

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
    let mut af_ok = true;
    let v6_cfg = proc
        .ipv6_unicast
        .get_or_insert_with(BgpIpv6UnicastConfig::default);
    let nbr = v6_cfg.ensure_neighbor_mut(peer_ip);

    for child_id in tree.arena[af_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        let toks: Vec<&str> = text.split_whitespace().collect();
        let ok = match toks.as_slice() {
            ["route-map", name, "in"] => {
                nbr.route_policy_in = Some((*name).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *name),
                    context: format!(
                        "router bgp {} neighbor {peer_ip} address-family ipv6 unicast in",
                        proc.local_as
                    ),
                    line_text: Some(text.to_string()),
                });
                true
            }
            ["route-map", name, "out"] => {
                nbr.route_policy_out = Some((*name).to_string());
                refs.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *name),
                    context: format!(
                        "router bgp {} neighbor {peer_ip} address-family ipv6 unicast out",
                        proc.local_as
                    ),
                    line_text: Some(text.to_string()),
                });
                true
            }
            ["next-hop-self"] => {
                nbr.next_hop_self = true;
                true
            }
            _ => false,
        };
        if ok {
            consumed.mark(child_id);
        } else {
            af_ok = false;
        }
    }
    af_ok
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
    let af_id = tree.add_child(bgp_id, "address-family ipv6 unicast", false, false)?;
    for net in &v6_cfg.networks {
        tree.add_child(af_id, &format!("network {net}"), false, false)?;
    }
    if v6_cfg.redistribute_connected {
        tree.add_child(af_id, "redistribute direct", false, false)?;
    }
    if v6_cfg.redistribute_static {
        tree.add_child(af_id, "redistribute static", false, false)?;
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
    let af_id = tree.add_child(nbr_id, "address-family ipv6 unicast", false, false)?;
    if let Some(rm) = &v6_nbr.route_policy_in {
        tree.add_child(af_id, &format!("route-map {rm} in"), false, false)?;
    }
    if let Some(rm) = &v6_nbr.route_policy_out {
        tree.add_child(af_id, &format!("route-map {rm} out"), false, false)?;
    }
    if v6_nbr.next_hop_self {
        tree.add_child(af_id, "next-hop-self", false, false)?;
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
        ["router-id", rid_s] => {
            if let Ok(rid) = rid_s.parse::<Ipv4Addr>() {
                proc.router_id = Some(rid);
                true
            } else {
                false
            }
        }
        ["area", area_s, "stub"] => {
            if let Some(area_id) = parse_ospf_area(area_s) {
                let entry = proc.areas.entry(area_id).or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                });
                entry.stub = true;
                true
            } else {
                false
            }
        }
        ["area", area_s, "nssa"] => {
            if let Some(area_id) = parse_ospf_area(area_s) {
                let entry = proc.areas.entry(area_id).or_insert(OspfArea {
                    id: area_id,
                    stub: false,
                    nssa: false,
                });
                entry.nssa = true;
                true
            } else {
                false
            }
        }
        ["area", area_s, "interface", iface_name, tail @ ..] => {
            let Some(area_id) = parse_ospf_area(area_s) else {
                return false;
            };
            let iface = model
                .interfaces
                .entry((*iface_name).to_string())
                .or_insert_with(|| NeutralInterface::new(*iface_name));
            let cfg = iface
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
                ["metric", cost_s] => {
                    if let Ok(cost) = cost_s.parse::<u32>() {
                        cfg.cost = Some(cost);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn ensure_junos_ospfv3_process(model: &mut NeutralConfig) -> &mut Ospfv3Process {
    if let Some(pos) = model.routing.ospfv3_processes.iter().position(|p| {
        p.vrf == DEFAULT_VRF
            && p.address_family == hier_config_ir::Ospfv3AddressFamily::Ipv6Unicast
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

/// Emits canonical Junos `set protocols ospf3 ...` lines for all default-VRF
/// [`Ospfv3Process`] entries (including multi-AF `realm ipv4-unicast` /
/// `realm ipv6-multicast`) and interface [`Ospfv3InterfaceConfig`] bindings.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_junos_ospf3(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.ospfv3_processes {
        if proc.vrf == DEFAULT_VRF {
            emit_junos_ospf3_process(tree, proc)?;
        }
    }
    for iface in model.interfaces.values() {
        let Some(cfg) = iface.ospfv3() else {
            continue;
        };
        if cfg.process_id.contains(':') {
            continue;
        }
        let area_str = format_ospf_area_dotted(cfg.area);
        let base = format!(
            "set protocols ospf3 area {area_str} interface {}",
            iface.name
        );
        if !cfg.passive && cfg.cost.is_none() {
            tree.add_child(tree.root, &base, false, false)?;
        }
        if cfg.passive {
            tree.add_child(tree.root, &format!("{base} passive"), false, false)?;
        }
        if let Some(cost) = cfg.cost {
            tree.add_child(tree.root, &format!("{base} metric {cost}"), false, false)?;
        }
    }
    Ok(())
}

fn emit_junos_ospf3_process(tree: &mut Tree, proc: &Ospfv3Process) -> Result<(), RenderError> {
    let realm_prefix = match proc.address_family {
        hier_config_ir::Ospfv3AddressFamily::Ipv6Unicast => "set protocols ospf3",
        hier_config_ir::Ospfv3AddressFamily::Ipv4Unicast => {
            "set protocols ospf3 realm ipv4-unicast"
        }
        hier_config_ir::Ospfv3AddressFamily::Ipv6Multicast => {
            "set protocols ospf3 realm ipv6-multicast"
        }
    };
    if let Some(rid) = proc.router_id {
        tree.add_child(
            tree.root,
            &format!("{realm_prefix} router-id {rid}"),
            false,
            false,
        )?;
    }
    for area in proc.areas.values() {
        let area_str = format_ospf_area_dotted(area.id);
        if area.stub {
            tree.add_child(
                tree.root,
                &format!("{realm_prefix} area {area_str} stub"),
                false,
                false,
            )?;
        }
        if area.nssa {
            tree.add_child(
                tree.root,
                &format!("{realm_prefix} area {area_str} nssa"),
                false,
                false,
            )?;
        }
    }
    if proc.address_family != hier_config_ir::Ospfv3AddressFamily::Ipv6Unicast {
        for (iface_name, cfg) in &proc.interfaces {
            let area_str = format_ospf_area_dotted(cfg.area);
            let base = format!("{realm_prefix} area {area_str} interface {iface_name}");
            if !cfg.passive && cfg.cost.is_none() {
                tree.add_child(tree.root, &base, false, false)?;
            }
            if cfg.passive {
                tree.add_child(tree.root, &format!("{base} passive"), false, false)?;
            }
            if let Some(cost) = cfg.cost {
                tree.add_child(tree.root, &format!("{base} metric {cost}"), false, false)?;
            }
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
