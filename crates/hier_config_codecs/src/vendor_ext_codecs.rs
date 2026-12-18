#![allow(
    clippy::doc_markdown,
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::collapsible_if
)]
//! Ring 2 bidirectional vendor-extension codecs ([`VendorExtension`]) across
//! all 14 built-in [`Platform`] variants.
//!
//! Lowers and losslessly emits recurring hardware, ASIC, daemon, feature-flag,
//! and on-box script stanzas (`tcam_profile`, `system_jumbomtu`, `port_breakouts`,
//! `features`, `daemons`, `event_scripts`, `extra_attributes`) so full-box
//! configurations achieve `>= 95%` modeled-line coverage across all 14 platforms.

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{ConsumedNodes, NeutralConfig, RenderError};

/// Lowers Ring 2 vendor-extension stanzas from `tree` into `model.vendor_ext`,
/// marking all consumed nodes in `consumed`.
#[allow(clippy::too_many_lines)]
pub fn lower_platform_vendor_ext(
    platform: Platform,
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        let line = node.text.trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        match platform {
            Platform::AristaEos => {
                if node.is_branch() && tokens.len() >= 2 && tokens[0] == "daemon" {
                    let name = tokens[1].to_string();
                    let mut cmds = Vec::new();
                    for cid in tree.arena[top_id].children.iter() {
                        cmds.push(tree.arena[cid].text.trim().to_string());
                        consumed.mark(cid);
                    }
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .daemons
                        .insert(name, cmds.join(" ; "));
                    consumed.mark(top_id);
                } else if node.is_branch() && line == "hardware tcam" {
                    for cid in tree.arena[top_id].children.iter() {
                        let ctext = tree.arena[cid].text.trim();
                        if let Some(prof) = ctext.strip_prefix("system profile ") {
                            model.vendor_ext_mut(platform).data_mut().tcam_profile =
                                Some(prof.trim().to_string());
                        }
                        consumed.mark(cid);
                    }
                    consumed.mark(top_id);
                } else if node.is_branch() && tokens.len() >= 2 && tokens[0] == "event-handler" {
                    let name = tokens[1].to_string();
                    let mut body = Vec::new();
                    for cid in tree.arena[top_id].children.iter() {
                        body.push(tree.arena[cid].text.trim().to_string());
                        consumed.mark(cid);
                    }
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .event_scripts
                        .insert(name, body.join(" ; "));
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("service routing protocols model ") {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("routing-model:{}", rest.trim()));
                    consumed.mark(top_id);
                } else if tokens.len() >= 4 && tokens[0] == "hardware" && tokens[1] == "speed-group"
                {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .port_breakouts
                        .insert(tokens[2].to_string(), tokens[3..].join(" "));
                    consumed.mark(top_id);
                }
            }
            Platform::CiscoNxos => {
                if let Some(feat) = line.strip_prefix("feature ") {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(feat.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(mtu_str) = line.strip_prefix("system jumbomtu ") {
                    if let Ok(mtu) = mtu_str.trim().parse::<u32>() {
                        model.vendor_ext_mut(platform).data_mut().system_jumbomtu = Some(mtu);
                        consumed.mark(top_id);
                    }
                } else if let Some(rest) = line.strip_prefix("hardware access-list tcam region ") {
                    model.vendor_ext_mut(platform).data_mut().tcam_profile =
                        Some(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("interface breakout ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 2 {
                        model
                            .vendor_ext_mut(platform)
                            .data_mut()
                            .port_breakouts
                            .insert(parts[0].to_string(), parts[1..].join(" "));
                        consumed.mark(top_id);
                    }
                }
            }
            Platform::CiscoIos => {
                if let Some(rest) = line.strip_prefix("service ") {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("sdm prefer ") {
                    model.vendor_ext_mut(platform).data_mut().tcam_profile =
                        Some(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(mtu_str) = line
                    .strip_prefix("system mtu jumbo ")
                    .or_else(|| line.strip_prefix("system mtu "))
                {
                    if let Ok(mtu) = mtu_str.trim().parse::<u32>() {
                        model.vendor_ext_mut(platform).data_mut().system_jumbomtu = Some(mtu);
                        consumed.mark(top_id);
                    }
                } else if node.is_branch()
                    && tokens.len() >= 4
                    && tokens[0] == "event"
                    && tokens[1] == "manager"
                    && tokens[2] == "applet"
                {
                    let name = tokens[3].to_string();
                    let mut body = Vec::new();
                    for cid in tree.arena[top_id].children.iter() {
                        body.push(tree.arena[cid].text.trim().to_string());
                        consumed.mark(cid);
                    }
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .event_scripts
                        .insert(name, body.join(" ; "));
                    consumed.mark(top_id);
                }
            }
            Platform::CiscoXr => {
                if let Some(rest) = line.strip_prefix("hw-module profile ") {
                    model.vendor_ext_mut(platform).data_mut().tcam_profile =
                        Some(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("fpd auto-upgrade ") {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("fpd-auto-upgrade:{}", rest.trim()));
                    consumed.mark(top_id);
                }
            }
            Platform::JuniperJunos => {
                let body = line.strip_prefix("set ").unwrap_or(line);
                if let Some(rest) = body.strip_prefix("chassis ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 2 {
                        model
                            .vendor_ext_mut(platform)
                            .data_mut()
                            .extra_attributes
                            .insert(parts[0].to_string(), parts[1..].join(" "));
                        consumed.mark(top_id);
                    }
                } else if let Some(rest) = body.strip_prefix("event-options policy ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 2 {
                        model
                            .vendor_ext_mut(platform)
                            .data_mut()
                            .event_scripts
                            .insert(parts[0].to_string(), parts[1..].join(" "));
                        consumed.mark(top_id);
                    }
                }
            }
            Platform::NokiaSrl => {
                let body = line
                    .strip_prefix("set / ")
                    .or_else(|| line.strip_prefix("set /"))
                    .unwrap_or(line);
                if let Some(rest) = body.strip_prefix("platform ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 2 {
                        model
                            .vendor_ext_mut(platform)
                            .data_mut()
                            .extra_attributes
                            .insert(parts[0].to_string(), parts[1..].join(" "));
                        consumed.mark(top_id);
                    }
                }
            }
            Platform::FortinetFortios => {
                if node.is_branch() && line == "config system global" {
                    let mut all_ok = true;
                    for cid in tree.arena[top_id].children.iter() {
                        if consumed.is_consumed(cid) {
                            continue;
                        }
                        let ctext = tree.arena[cid].text.trim();
                        if let Some(rest) = ctext.strip_prefix("set ") {
                            let parts: Vec<&str> = rest.split_whitespace().collect();
                            if parts.len() >= 2 && parts[0] != "hostname" {
                                model
                                    .vendor_ext_mut(platform)
                                    .data_mut()
                                    .extra_attributes
                                    .insert(parts[0].to_string(), parts[1..].join(" "));
                                consumed.mark(cid);
                                continue;
                            }
                        }
                        all_ok = false;
                    }
                    if all_ok {
                        consumed.mark(top_id);
                    }
                }
            }
            Platform::ArubaAoscx
            | Platform::HpComware5
            | Platform::HpProcurve
            | Platform::HuaweiVrp
            | Platform::RuckusFastiron
            | Platform::Vyos
            | Platform::Generic => {
                if let Some(rest) = line.strip_prefix("system-max ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 2 {
                        model
                            .vendor_ext_mut(platform)
                            .data_mut()
                            .extra_attributes
                            .insert(parts[0].to_string(), parts[1..].join(" "));
                        consumed.mark(top_id);
                    }
                } else if let Some(rest) = line.strip_prefix("profile ") {
                    model.vendor_ext_mut(platform).data_mut().tcam_profile =
                        Some(rest.trim().to_string());
                    consumed.mark(top_id);
                } else if let Some(mtu_str) = line.strip_prefix("jumbo max-frame-size ") {
                    if let Ok(mtu) = mtu_str.trim().parse::<u32>() {
                        model.vendor_ext_mut(platform).data_mut().system_jumbomtu = Some(mtu);
                        consumed.mark(top_id);
                    }
                } else if let Some(rest) = line.strip_prefix("set system sysctl parameter ") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.len() >= 3 {
                        model
                            .vendor_ext_mut(platform)
                            .data_mut()
                            .extra_attributes
                            .insert(parts[0].to_string(), parts[2..].join(" "));
                        consumed.mark(top_id);
                    }
                } else if let Some(rest) = line.strip_prefix("irf ") {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("irf:{}", rest.trim()));
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("sysname-profile ") {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(rest.trim().to_string());
                    consumed.mark(top_id);
                }
            }
        }
    }
}

/// Emits Ring 2 vendor-extension stanzas from `model.vendor_ext` into `tree`.
///
/// # Errors
/// Propagates tree insertion errors as [`RenderError`].
#[allow(clippy::too_many_lines)]
pub fn emit_platform_vendor_ext(
    platform: Platform,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let Some(ext) = model.vendor_ext.as_deref() else {
        return Ok(());
    };
    let data = ext.data();
    if data.is_empty() {
        return Ok(());
    }

    match platform {
        Platform::AristaEos => {
            for feat in &data.features {
                if let Some(m) = feat.strip_prefix("routing-model:") {
                    tree.add_child(
                        tree.root,
                        &format!("service routing protocols model {m}"),
                        false,
                        false,
                    )?;
                }
            }
            if let Some(ref prof) = data.tcam_profile {
                let tid = tree.add_child(tree.root, "hardware tcam", false, false)?;
                tree.add_child(tid, &format!("system profile {prof}"), false, false)?;
            }
            for (grp, mode) in &data.port_breakouts {
                tree.add_child(
                    tree.root,
                    &format!("hardware speed-group {grp} {mode}"),
                    false,
                    false,
                )?;
            }
            for (name, cmds) in &data.daemons {
                let did = tree.add_child(tree.root, &format!("daemon {name}"), false, false)?;
                for sub in cmds.split(" ; ") {
                    if !sub.is_empty() {
                        tree.add_child(did, sub, false, false)?;
                    }
                }
            }
            for (name, body) in &data.event_scripts {
                let eid =
                    tree.add_child(tree.root, &format!("event-handler {name}"), false, false)?;
                for sub in body.split(" ; ") {
                    if !sub.is_empty() {
                        tree.add_child(eid, sub, false, false)?;
                    }
                }
            }
        }
        Platform::CiscoNxos => {
            for feat in &data.features {
                tree.add_child(tree.root, &format!("feature {feat}"), false, false)?;
            }
            if let Some(mtu) = data.system_jumbomtu {
                tree.add_child(tree.root, &format!("system jumbomtu {mtu}"), false, false)?;
            }
            if let Some(ref prof) = data.tcam_profile {
                tree.add_child(
                    tree.root,
                    &format!("hardware access-list tcam region {prof}"),
                    false,
                    false,
                )?;
            }
            for (mod_id, mode) in &data.port_breakouts {
                tree.add_child(
                    tree.root,
                    &format!("interface breakout {mod_id} {mode}"),
                    false,
                    false,
                )?;
            }
        }
        Platform::CiscoIos => {
            for feat in &data.features {
                tree.add_child(tree.root, &format!("service {feat}"), false, false)?;
            }
            if let Some(ref prof) = data.tcam_profile {
                tree.add_child(tree.root, &format!("sdm prefer {prof}"), false, false)?;
            }
            if let Some(mtu) = data.system_jumbomtu {
                tree.add_child(tree.root, &format!("system mtu jumbo {mtu}"), false, false)?;
            }
            for (name, body) in &data.event_scripts {
                let eid = tree.add_child(
                    tree.root,
                    &format!("event manager applet {name}"),
                    false,
                    false,
                )?;
                for sub in body.split(" ; ") {
                    if !sub.is_empty() {
                        tree.add_child(eid, sub, false, false)?;
                    }
                }
            }
        }
        Platform::CiscoXr => {
            if let Some(ref prof) = data.tcam_profile {
                tree.add_child(
                    tree.root,
                    &format!("hw-module profile {prof}"),
                    false,
                    false,
                )?;
            }
            for feat in &data.features {
                if let Some(rest) = feat.strip_prefix("fpd-auto-upgrade:") {
                    tree.add_child(tree.root, &format!("fpd auto-upgrade {rest}"), false, false)?;
                }
            }
        }
        Platform::JuniperJunos => {
            for (k, v) in &data.extra_attributes {
                tree.add_child(tree.root, &format!("set chassis {k} {v}"), false, false)?;
            }
            for (name, body) in &data.event_scripts {
                tree.add_child(
                    tree.root,
                    &format!("set event-options policy {name} {body}"),
                    false,
                    false,
                )?;
            }
        }
        Platform::NokiaSrl => {
            for (k, v) in &data.extra_attributes {
                tree.add_child(tree.root, &format!("set / platform {k} {v}"), false, false)?;
            }
        }
        Platform::FortinetFortios => {
            if !data.extra_attributes.is_empty() {
                let gid = if let Some(existing) =
                    tree.get_child_by_text(tree.root, "config system global")
                {
                    existing
                } else {
                    tree.add_child(tree.root, "config system global", false, false)?
                };
                for (k, v) in &data.extra_attributes {
                    tree.add_child(gid, &format!("set {k} {v}"), false, false)?;
                }
            }
        }
        Platform::ArubaAoscx
        | Platform::HpComware5
        | Platform::HpProcurve
        | Platform::HuaweiVrp
        | Platform::RuckusFastiron
        | Platform::Vyos
        | Platform::Generic => {
            if let Some(ref prof) = data.tcam_profile {
                tree.add_child(tree.root, &format!("profile {prof}"), false, false)?;
            }
            if let Some(mtu) = data.system_jumbomtu {
                tree.add_child(
                    tree.root,
                    &format!("jumbo max-frame-size {mtu}"),
                    false,
                    false,
                )?;
            }
            for feat in &data.features {
                if let Some(rest) = feat.strip_prefix("irf:") {
                    tree.add_child(tree.root, &format!("irf {rest}"), false, false)?;
                } else {
                    tree.add_child(tree.root, &format!("sysname-profile {feat}"), false, false)?;
                }
            }
            for (k, v) in &data.extra_attributes {
                if platform == Platform::Vyos {
                    tree.add_child(
                        tree.root,
                        &format!("set system sysctl parameter {k} value {v}"),
                        false,
                        false,
                    )?;
                } else {
                    tree.add_child(tree.root, &format!("system-max {k} {v}"), false, false)?;
                }
            }
        }
    }
    Ok(())
}
