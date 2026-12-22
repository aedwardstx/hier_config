//! Shared bidirectional lowering and emission helpers for Spanning Tree Protocol
//! (STP / RSTP / MSTP) configuration across Cisco IOS, Arista EOS, Cisco NX-OS,
//! and Juniper Junos codecs.

use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface};
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig, StpMode};

fn add_line(tree: &mut Tree, parent: NodeId, line: &str) -> Result<NodeId, RenderError> {
    Ok(tree.add_child(parent, line, false, false)?)
}

fn ensure_global_stp(model: &mut NeutralConfig, default_mode: StpMode) -> &mut StpConfig {
    model
        .switching_mut()
        .stp
        .get_or_insert_with(|| StpConfig::new(default_mode))
}

fn ensure_iface_stp(iface: &mut NeutralInterface) -> &mut StpInterfaceConfig {
    iface
        .protocols_mut()
        .stp
        .get_or_insert_with(StpInterfaceConfig::default)
}

fn ensure_named_iface_stp<'a>(
    model: &'a mut NeutralConfig,
    iface_name: &str,
) -> &'a mut StpInterfaceConfig {
    let iface = model
        .interfaces
        .entry(iface_name.to_string())
        .or_insert_with(|| NeutralInterface::new(iface_name));
    ensure_iface_stp(iface)
}

// ---------------------------------------------------------------------------
// Cisco IOS / Arista EOS / Cisco NX-OS global STP helpers
// ---------------------------------------------------------------------------

/// Parses a comma-separated VLAN list with optional `start-end` ranges (e.g. `"10,20-22"`).
fn parse_stp_vlan_list(spec: &str) -> Option<Vec<u16>> {
    let mut vlans = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start = start_s.trim().parse::<u16>().ok()?;
            let end = end_s.trim().parse::<u16>().ok()?;
            if start == 0 || end > 4094 || start > end {
                return None;
            }
            vlans.extend(start..=end);
        } else {
            let vid = part.parse::<u16>().ok()?;
            if vid == 0 || vid > 4094 {
                return None;
            }
            vlans.push(vid);
        }
    }
    (!vlans.is_empty()).then_some(vlans)
}

/// Attempts to lower a global CLI line for STP (`spanning-tree mode ...`,
/// `spanning-tree priority ...`, `spanning-tree vlan <v> priority <p>`, `no spanning-tree`).
///
/// Returns `true` if the line was recognized and consumed into `model.stp`.
pub fn lower_stp_global_line(text: &str, model: &mut NeutralConfig) -> bool {
    let trimmed = text.trim();
    if trimmed == "no spanning-tree" {
        ensure_global_stp(model, StpMode::Disabled).mode = StpMode::Disabled;
        return true;
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    match tokens.as_slice() {
        ["spanning-tree", "mode", mode_str] => {
            let mode = match mode_str.to_ascii_lowercase().as_str() {
                "pvst" => StpMode::Pvst,
                "rapid-pvst" => StpMode::RapidPvst,
                "mst" | "mstp" => StpMode::Mstp,
                "none" | "disabled" => StpMode::Disabled,
                _ => return false,
            };
            ensure_global_stp(model, mode).mode = mode;
            true
        }
        ["spanning-tree", "priority", prio_str] => {
            let Ok(prio) = prio_str.parse::<u16>() else {
                return false;
            };
            model
                .switching_mut()
                .stp
                .get_or_insert_with(StpConfig::default)
                .bridge_priority = Some(prio);
            true
        }
        ["spanning-tree", "vlan", vlan_spec, "priority", prio_str] => {
            let (Some(vlans), Ok(prio)) = (parse_stp_vlan_list(vlan_spec), prio_str.parse::<u16>())
            else {
                return false;
            };
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(StpConfig::default);
            for vid in vlans {
                stp.vlan_priorities.insert(vid, prio);
            }
            true
        }
        _ => false,
    }
}

/// Emits global STP configuration lines (`spanning-tree mode ...`,
/// `spanning-tree priority ...`, `spanning-tree vlan <v> priority <p>`)
/// for IOS / EOS / NX-OS.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_stp_global(
    tree: &mut Tree,
    model: &NeutralConfig,
    is_eos: bool,
) -> Result<(), RenderError> {
    let Some(stp) = model.stp() else {
        return Ok(());
    };
    let mode_str = match stp.mode {
        StpMode::Pvst => "pvst",
        StpMode::RapidPvst => "rapid-pvst",
        StpMode::Mstp if is_eos => "mstp",
        StpMode::Mstp => "mst",
        StpMode::Disabled => "none",
    };
    add_line(tree, tree.root, &format!("spanning-tree mode {mode_str}"))?;
    if let Some(prio) = stp.bridge_priority {
        add_line(tree, tree.root, &format!("spanning-tree priority {prio}"))?;
    }
    for (&vlan, &prio) in &stp.vlan_priorities {
        add_line(
            tree,
            tree.root,
            &format!("spanning-tree vlan {vlan} priority {prio}"),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cisco IOS / Arista EOS / Cisco NX-OS per-interface STP helpers
// ---------------------------------------------------------------------------

/// Attempts to lower a per-interface STP CLI line (`spanning-tree cost`,
/// `spanning-tree port-priority`, `spanning-tree portfast`,
/// `spanning-tree bpduguard`, `spanning-tree guard root`).
///
/// Returns `true` if the line was recognized and consumed into `iface.stp`.
pub fn lower_stp_interface_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        ["spanning-tree", "cost", cost_str] => {
            let Ok(cost) = cost_str.parse::<u32>() else {
                return false;
            };
            ensure_iface_stp(iface).cost = Some(cost);
            true
        }
        ["spanning-tree", "port-priority", prio_str] => {
            let Ok(prio) = prio_str.parse::<u8>() else {
                return false;
            };
            ensure_iface_stp(iface).port_priority = Some(prio);
            true
        }
        ["spanning-tree", "portfast"]
        | ["spanning-tree", "portfast", "edge"]
        | ["spanning-tree", "port", "type", "edge"] => {
            ensure_iface_stp(iface).portfast = true;
            true
        }
        ["spanning-tree", "portfast", "trunk"] => {
            ensure_iface_stp(iface).portfast_trunk = true;
            true
        }
        ["spanning-tree", "bpduguard"] | ["spanning-tree", "bpduguard", "enable"] => {
            ensure_iface_stp(iface).bpdu_guard = true;
            true
        }
        ["spanning-tree", "bpdufilter"] | ["spanning-tree", "bpdufilter", "enable"] => {
            ensure_iface_stp(iface).bpdu_filter = true;
            true
        }
        ["spanning-tree", "bpdufilter", "disable"] => {
            if let Some(stp) = iface
                .protocols
                .as_mut()
                .and_then(|p| std::sync::Arc::make_mut(p).stp.as_mut())
            {
                stp.bpdu_filter = false;
            }
            true
        }
        ["spanning-tree", "guard", kind @ ("root" | "loop")] => {
            let stp = ensure_iface_stp(iface);
            stp.root_guard = *kind == "root";
            stp.loop_guard = *kind == "loop";
            true
        }
        _ => false,
    }
}

/// Emits per-interface STP lines under an interface stanza for IOS / EOS / NX-OS.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_stp_interface_lines(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(stp) = iface.stp() else {
        return Ok(());
    };
    if let Some(cost) = stp.cost {
        add_line(tree, parent, &format!("spanning-tree cost {cost}"))?;
    }
    if let Some(prio) = stp.port_priority {
        add_line(tree, parent, &format!("spanning-tree port-priority {prio}"))?;
    }
    for (enabled, cmd) in [
        (stp.portfast, "spanning-tree portfast"),
        (stp.portfast_trunk, "spanning-tree portfast trunk"),
        (stp.bpdu_guard, "spanning-tree bpduguard enable"),
        (stp.bpdu_filter, "spanning-tree bpdufilter enable"),
        (stp.root_guard, "spanning-tree guard root"),
        (stp.loop_guard, "spanning-tree guard loop"),
        (stp.network_port, "spanning-tree port type network"),
    ] {
        if enabled {
            add_line(tree, parent, cmd)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Juniper Junos STP helpers (`set protocols rstp|mstp|stp|vstp ...`)
// ---------------------------------------------------------------------------

fn parse_junos_bridge_priority(raw: &str) -> Option<u16> {
    if let Some(k_str) = raw.strip_suffix(['k', 'K']) {
        return k_str.parse::<u16>().ok()?.checked_mul(1024);
    }
    raw.parse::<u16>().ok()
}

/// Attempts to lower Junos `set protocols ...` tokens for RSTP / MSTP / STP / VSTP
/// and `layer2-control bpdu-block`.
///
/// Returns `true` if the tokens were recognized and consumed.
pub fn lower_junos_stp_tokens(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    match tokens {
        ["protocols", "stp" | "rstp" | "mstp", "disable"] => {
            ensure_global_stp(model, StpMode::Disabled).mode = StpMode::Disabled;
            true
        }
        [
            "protocols",
            proto @ ("stp" | "rstp" | "mstp"),
            "bridge-priority",
            prio_str,
        ] => {
            let Some(prio) = parse_junos_bridge_priority(prio_str) else {
                return false;
            };
            let mode = match *proto {
                "stp" => StpMode::Pvst,
                "mstp" => StpMode::Mstp,
                _ => StpMode::RapidPvst,
            };
            let stp = ensure_global_stp(model, mode);
            stp.mode = mode;
            stp.bridge_priority = Some(prio);
            true
        }
        [
            "protocols",
            "vstp",
            "vlan",
            vid_str,
            "bridge-priority",
            prio_str,
        ] => {
            let (Ok(vid), Some(prio)) = (
                vid_str.parse::<u16>(),
                parse_junos_bridge_priority(prio_str),
            ) else {
                return false;
            };
            ensure_global_stp(model, StpMode::RapidPvst)
                .vlan_priorities
                .insert(vid, prio);
            true
        }
        [
            "protocols",
            "stp" | "rstp" | "mstp" | "vstp",
            "interface",
            iface_name,
            rest @ ..,
        ] => lower_junos_stp_interface_tokens(iface_name, rest, model),
        [
            "protocols",
            "layer2-control",
            "bpdu-block",
            "interface",
            iface_name,
        ] => {
            ensure_named_iface_stp(model, iface_name).bpdu_guard = true;
            true
        }
        _ => false,
    }
}

fn lower_junos_stp_interface_tokens(
    iface_name: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
) -> bool {
    let iface = model
        .interfaces
        .entry(iface_name.to_string())
        .or_insert_with(|| NeutralInterface::new(iface_name));
    match rest {
        ["cost", cost_str] => {
            let Ok(cost) = cost_str.parse::<u32>() else {
                return false;
            };
            ensure_iface_stp(iface).cost = Some(cost);
            true
        }
        ["priority", prio_str] => {
            let Ok(prio) = prio_str.parse::<u8>() else {
                return false;
            };
            ensure_iface_stp(iface).port_priority = Some(prio);
            true
        }
        ["edge"] => {
            ensure_iface_stp(iface).portfast = true;
            true
        }
        ["no-root-port"] => {
            ensure_iface_stp(iface).root_guard = true;
            true
        }
        _ => false,
    }
}

/// Emits Junos `set protocols ...` STP lines for global and per-interface STP settings.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_junos_stp(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let proto = match model.stp().map(|s| s.mode) {
        Some(StpMode::Pvst) => "stp",
        Some(StpMode::Mstp) => "mstp",
        Some(StpMode::RapidPvst | StpMode::Disabled) | None => "rstp",
    };

    if let Some(stp) = model.stp() {
        if stp.mode == StpMode::Disabled {
            add_line(tree, tree.root, "set protocols rstp disable")?;
        } else {
            if let Some(prio) = stp.bridge_priority {
                add_line(
                    tree,
                    tree.root,
                    &format!("set protocols {proto} bridge-priority {prio}"),
                )?;
            }
            for (&vlan, &prio) in &stp.vlan_priorities {
                add_line(
                    tree,
                    tree.root,
                    &format!("set protocols vstp vlan {vlan} bridge-priority {prio}"),
                )?;
            }
        }
    }

    for (iface_name, iface) in &model.interfaces {
        let Some(stp) = iface.stp() else {
            continue;
        };
        let prefix = format!("set protocols {proto} interface {iface_name}");
        if let Some(cost) = stp.cost {
            add_line(tree, tree.root, &format!("{prefix} cost {cost}"))?;
        }
        if let Some(prio) = stp.port_priority {
            add_line(tree, tree.root, &format!("{prefix} priority {prio}"))?;
        }
        for (enabled, suffix) in [(stp.portfast, "edge"), (stp.root_guard, "no-root-port")] {
            if enabled {
                add_line(tree, tree.root, &format!("{prefix} {suffix}"))?;
            }
        }
        if stp.bpdu_guard {
            add_line(
                tree,
                tree.root,
                &format!("set protocols layer2-control bpdu-block interface {iface_name}"),
            )?;
        }
    }

    Ok(())
}
