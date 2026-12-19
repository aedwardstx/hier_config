//! Shared bidirectional lowering and emission helpers for Spanning Tree Protocol
//! (STP / RSTP / MSTP) configuration across Cisco IOS, Arista EOS, Cisco NX-OS,
//! and Juniper Junos codecs.

use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface};
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig, StpMode};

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
            for vid in start..=end {
                vlans.push(vid);
            }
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
        let stp = model
            .switching_mut()
            .stp
            .get_or_insert_with(|| StpConfig::new(StpMode::Disabled));
        stp.mode = StpMode::Disabled;
        return true;
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.first() != Some(&"spanning-tree") {
        return false;
    }

    match tokens.as_slice() {
        ["spanning-tree", "mode", mode_str] => {
            let mode = match mode_str.to_ascii_lowercase().as_str() {
                "pvst" => StpMode::Pvst,
                "rapid-pvst" => StpMode::RapidPvst,
                "mst" | "mstp" => StpMode::Mstp,
                "none" | "disabled" => StpMode::Disabled,
                _ => return false,
            };
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(mode));
            stp.mode = mode;
            true
        }
        ["spanning-tree", "priority", prio_str] => {
            let Ok(prio) = prio_str.parse::<u16>() else {
                return false;
            };
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(StpConfig::default);
            stp.bridge_priority = Some(prio);
            true
        }
        ["spanning-tree", "vlan", vlan_spec, "priority", prio_str] => {
            let Some(vlans) = parse_stp_vlan_list(vlan_spec) else {
                return false;
            };
            let Ok(prio) = prio_str.parse::<u16>() else {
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
    tree.add_child(
        tree.root,
        &format!("spanning-tree mode {mode_str}"),
        false,
        false,
    )?;
    if let Some(prio) = stp.bridge_priority {
        tree.add_child(
            tree.root,
            &format!("spanning-tree priority {prio}"),
            false,
            false,
        )?;
    }
    for (&vlan, &prio) in &stp.vlan_priorities {
        tree.add_child(
            tree.root,
            &format!("spanning-tree vlan {vlan} priority {prio}"),
            false,
            false,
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
    if tokens.first() != Some(&"spanning-tree") {
        return false;
    }

    match tokens.as_slice() {
        ["spanning-tree", "cost", cost_str] => {
            let Ok(cost) = cost_str.parse::<u32>() else {
                return false;
            };
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .cost = Some(cost);
            true
        }
        ["spanning-tree", "port-priority", prio_str] => {
            let Ok(prio) = prio_str.parse::<u8>() else {
                return false;
            };
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .port_priority = Some(prio);
            true
        }
        ["spanning-tree", "portfast"]
        | ["spanning-tree", "portfast", "edge"]
        | ["spanning-tree", "port", "type", "edge"] => {
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .portfast = true;
            true
        }
        ["spanning-tree", "portfast", "trunk"] => {
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .portfast_trunk = true;
            true
        }
        ["spanning-tree", "bpduguard"] | ["spanning-tree", "bpduguard", "enable"] => {
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .bpdu_guard = true;
            true
        }
        ["spanning-tree", "bpdufilter"] | ["spanning-tree", "bpdufilter", "enable"] => {
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .bpdu_filter = true;
            true
        }
        ["spanning-tree", "bpdufilter", "disable"] => {
            if let Some(stp) = iface.protocols.as_deref_mut().and_then(|p| p.stp.as_mut()) {
                stp.bpdu_filter = false;
            }
            true
        }
        ["spanning-tree", "guard", "root"] => {
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.root_guard = true;
            stp.loop_guard = false;
            true
        }
        ["spanning-tree", "guard", "loop"] => {
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.loop_guard = true;
            stp.root_guard = false;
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
        tree.add_child(parent, &format!("spanning-tree cost {cost}"), false, false)?;
    }
    if let Some(prio) = stp.port_priority {
        tree.add_child(
            parent,
            &format!("spanning-tree port-priority {prio}"),
            false,
            false,
        )?;
    }
    if stp.portfast {
        tree.add_child(parent, "spanning-tree portfast", false, false)?;
    }
    if stp.portfast_trunk {
        tree.add_child(parent, "spanning-tree portfast trunk", false, false)?;
    }
    if stp.bpdu_guard {
        tree.add_child(parent, "spanning-tree bpduguard enable", false, false)?;
    }
    if stp.bpdu_filter {
        tree.add_child(parent, "spanning-tree bpdufilter enable", false, false)?;
    }
    if stp.root_guard {
        tree.add_child(parent, "spanning-tree guard root", false, false)?;
    }
    if stp.loop_guard {
        tree.add_child(parent, "spanning-tree guard loop", false, false)?;
    }
    if stp.network_port {
        tree.add_child(parent, "spanning-tree port type network", false, false)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Juniper Junos STP helpers (`set protocols rstp|mstp|stp|vstp ...`)
// ---------------------------------------------------------------------------

fn parse_junos_bridge_priority(raw: &str) -> Option<u16> {
    if let Some(k_str) = raw.strip_suffix('k').or_else(|| raw.strip_suffix('K')) {
        let k = k_str.parse::<u16>().ok()?;
        return k.checked_mul(1024);
    }
    raw.parse::<u16>().ok()
}

/// Attempts to lower Junos `set protocols ...` tokens for RSTP / MSTP / STP / VSTP
/// and `layer2-control bpdu-block`.
///
/// Returns `true` if the tokens were recognized and consumed.
pub fn lower_junos_stp_tokens(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    match tokens {
        ["protocols", proto @ ("stp" | "rstp" | "mstp"), "disable"] => {
            let _ = proto;
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::Disabled));
            stp.mode = StpMode::Disabled;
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
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(mode));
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
            let Ok(vid) = vid_str.parse::<u16>() else {
                return false;
            };
            let Some(prio) = parse_junos_bridge_priority(prio_str) else {
                return false;
            };
            let stp = model
                .switching_mut()
                .stp
                .get_or_insert_with(|| StpConfig::new(StpMode::RapidPvst));
            stp.vlan_priorities.insert(vid, prio);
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
            let iface = model
                .interfaces
                .entry((*iface_name).to_string())
                .or_insert_with(|| NeutralInterface::new(*iface_name));
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .bpdu_guard = true;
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
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .cost = Some(cost);
            true
        }
        ["priority", prio_str] => {
            let Ok(prio) = prio_str.parse::<u8>() else {
                return false;
            };
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .port_priority = Some(prio);
            true
        }
        ["edge"] => {
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .portfast = true;
            true
        }
        ["no-root-port"] => {
            iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default)
                .root_guard = true;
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
            tree.add_child(tree.root, "set protocols rstp disable", false, false)?;
        } else {
            if let Some(prio) = stp.bridge_priority {
                tree.add_child(
                    tree.root,
                    &format!("set protocols {proto} bridge-priority {prio}"),
                    false,
                    false,
                )?;
            }
            for (&vlan, &prio) in &stp.vlan_priorities {
                tree.add_child(
                    tree.root,
                    &format!("set protocols vstp vlan {vlan} bridge-priority {prio}"),
                    false,
                    false,
                )?;
            }
        }
    }

    for (iface_name, iface) in &model.interfaces {
        let Some(stp) = iface.stp() else {
            continue;
        };
        if let Some(cost) = stp.cost {
            tree.add_child(
                tree.root,
                &format!("set protocols {proto} interface {iface_name} cost {cost}"),
                false,
                false,
            )?;
        }
        if let Some(prio) = stp.port_priority {
            tree.add_child(
                tree.root,
                &format!("set protocols {proto} interface {iface_name} priority {prio}"),
                false,
                false,
            )?;
        }
        if stp.portfast {
            tree.add_child(
                tree.root,
                &format!("set protocols {proto} interface {iface_name} edge"),
                false,
                false,
            )?;
        }
        if stp.root_guard {
            tree.add_child(
                tree.root,
                &format!("set protocols {proto} interface {iface_name} no-root-port"),
                false,
                false,
            )?;
        }
        if stp.bpdu_guard {
            tree.add_child(
                tree.root,
                &format!("set protocols layer2-control bpdu-block interface {iface_name}"),
                false,
                false,
            )?;
        }
    }

    Ok(())
}
