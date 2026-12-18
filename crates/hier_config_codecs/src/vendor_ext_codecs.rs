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

fn lower_stanza_children(
    tree: &Tree,
    parent_id: NodeId,
    depth: usize,
    out: &mut Vec<String>,
    consumed: &mut ConsumedNodes,
) {
    let prefix = "  ".repeat(depth);
    for cid in tree.arena[parent_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let text = child.text.trim();
        if !text.is_empty() {
            out.push(format!("{prefix}{text}"));
        }
        consumed.mark(cid);
        if child.is_branch() {
            lower_stanza_children(tree, cid, depth + 1, out, consumed);
        }
    }
}

fn lower_stanza_tree(tree: &Tree, top_id: NodeId, consumed: &mut ConsumedNodes) -> Vec<String> {
    let mut out = Vec::new();
    lower_stanza_children(tree, top_id, 0, &mut out, consumed);
    consumed.mark(top_id);
    out
}

fn emit_stanza_tree(tree: &mut Tree, header: &str, lines: &[String]) -> Result<(), RenderError> {
    let top_id = if let Some(existing) = tree.get_child_by_text(tree.root, header) {
        existing
    } else {
        tree.add_child(tree.root, header, false, false)?
    };
    let mut stack: Vec<(usize, NodeId)> = vec![(0, top_id)];
    for raw in lines {
        let spaces = raw.bytes().take_while(|b| *b == b' ').count();
        let depth = (spaces / 2) + 1;
        let text = raw.trim();
        if text.is_empty() {
            continue;
        }
        while stack.len() > 1 && stack.last().is_some_and(|(d, _)| *d >= depth) {
            stack.pop();
        }
        let parent = stack.last().map_or(top_id, |(_, id)| *id);
        let child_id = tree.add_child(parent, text, false, false)?;
        stack.push((depth, child_id));
    }
    Ok(())
}

fn line_has_secret_token(line: &str) -> bool {
    line.split_whitespace().any(|tok| {
        matches!(
            tok.to_ascii_lowercase().as_str(),
            "key"
                | "encrypted-key"
                | "key-string"
                | "password"
                | "secret"
                | "community"
                | "passphrase"
                | "auth-key"
                | "priv-key"
        )
    })
}

fn is_procurve_safe_os_cmd(line: &str) -> bool {
    if line_has_secret_token(line) {
        return false;
    }
    line.starts_with("no ip ssh cipher ")
        || line.starts_with("no ip ssh mac ")
        || line.starts_with("ip dns server-address priority ")
        || line.starts_with("ip dns domain-name ")
        || line.starts_with("ip default-gateway ")
        || line.starts_with("ip source-interface ")
        || line.starts_with("console idle-timeout ")
        || line.starts_with("time timezone ")
        || line.starts_with("time daylight-time-rule ")
        || line.starts_with("activate provision ")
        || line.starts_with("activate software-update ")
        || line.starts_with("aaa authentication ")
        || line.starts_with("aaa accounting ")
        || line.starts_with("aaa authorization commands ")
        || line.starts_with("tacacs-server timeout ")
        || line.starts_with("logging ")
        || line.starts_with("no dhcp ")
        || line.starts_with("tftp server listen ")
        || line.starts_with("ip client-tracker ")
        || line.starts_with("dhcp-snooping vlan ")
        || matches!(
            line,
            "no autorun"
                | "no tftp server"
                | "no tftp client"
                | "no telnet-server"
                | "no web-management"
                | "encrypt-credentials"
                | "fastboot"
                | "allow-unsupported-transceiver"
                | "timesync ntp"
                | "ntp enable"
                | "ntp unicast"
                | "hpe-anw-central disable"
                | "aruba-central disable"
                | "ip client-tracker"
                | "aaa authorization user-role enable"
                | "aaa port-access authenticator eap-id-compliance"
                | "dhcp-snooping"
        )
}

fn is_eos_safe_os_cmd(line: &str) -> bool {
    if line_has_secret_token(line) {
        return false;
    }
    line.starts_with("alias ")
        || line.starts_with("monitor session ")
        || line.starts_with("ip address virtual source-nat ")
        || line.starts_with("transceiver qsfp default-mode ")
        || line.starts_with("vlan internal order ")
        || line.starts_with("snmp-server enable traps")
        || line.starts_with("logging facility ")
        || line.starts_with("logging format ")
        || line.starts_with("logging synchronous ")
        || line.starts_with("logging trap ")
        || line.starts_with("service unsupported-transceiver ")
        || line.starts_with("sflow extension ")
        || line.starts_with("ip domain lookup vrf ")
        || line.starts_with("aaa authentication policy ")
        || matches!(
            line,
            "no aaa root"
                | "no logging console"
                | "no logging monitor"
                | "sflow run"
                | "no service interface inactive"
        )
}

fn is_nxos_safe_os_cmd(line: &str) -> bool {
    if line_has_secret_token(line) {
        return false;
    }
    line.starts_with("rmon event ")
        || line.starts_with("snmp-server enable traps")
        || line.starts_with("no snmp-server ")
        || line.starts_with("cli alias ")
        || line.starts_with("spanning-tree port type edge ")
        || line.starts_with("clock summer-time ")
        || line.starts_with("copp profile ")
        || line.starts_with("logging level ")
        || matches!(
            line,
            "aaa authentication login error-enable"
                | "cfs eth distribute"
                | "cfs ipv4 distribute"
                | "ip domain-lookup"
                | "no feature telnet"
        )
}

fn is_xr_safe_os_cmd(line: &str) -> bool {
    if line_has_secret_token(line) {
        return false;
    }
    line.starts_with("snmp-server traps ")
        || line.starts_with("cdp ")
        || line == "cdp"
        || line == "aaa accounting update newinfo"
}

fn is_ios_safe_os_cmd(line: &str) -> bool {
    if line_has_secret_token(line) {
        return false;
    }
    line.starts_with("snmp-server enable traps")
        || line.starts_with("errdisable recovery cause ")
        || line.starts_with("errdisable recovery interval ")
        || line.starts_with("switch ") && line.contains(" provision ")
        || line.starts_with("hw-switch switch ")
        || line.starts_with("ip ssh server algorithm ")
        || line.starts_with("clock summer-time ")
        || line.starts_with("tacacs-server timeout ")
        || line.starts_with("aaa accounting ")
        || line.starts_with("diagnostic bootup level ")
        || line.starts_with("vtp mode ")
        || line.starts_with("ip default-gateway ")
        || matches!(
            line,
            "aaa new-model"
                | "aaa session-id common"
                | "tacacs-server directed-request"
                | "no ip gratuitous-arps"
                | "no service pad"
                | "no ip source-route"
                | "lldp run"
                | "ip forward-protocol nd"
                | "no ip http server"
                | "no ip http secure-server"
                | "no ip subnet-zero"
                | "no ip domain lookup"
                | "login on-success log"
        )
}

fn is_procurve_safe_stanza(line: &str) -> bool {
    line.starts_with("class ipv4 ")
        || line.starts_with("class ipv6 ")
        || line == "stacking"
        || line.starts_with("device-profile name ")
        || line.starts_with("device-profile type ")
        || line == "oobm"
}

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
                    let has_nested = tree.arena[top_id]
                        .children
                        .iter()
                        .any(|cid| !tree.arena[cid].children.is_empty());
                    if has_nested {
                        let body = lower_stanza_tree(tree, top_id, consumed);
                        model
                            .vendor_ext_mut(platform)
                            .data_mut()
                            .stanzas
                            .insert(line.to_string(), body);
                    } else {
                        for cid in tree.arena[top_id].children.iter() {
                            let ctext = tree.arena[cid].text.trim();
                            if let Some(prof) = ctext.strip_prefix("system profile ") {
                                model.vendor_ext_mut(platform).data_mut().tcam_profile =
                                    Some(prof.trim().to_string());
                            }
                            consumed.mark(cid);
                        }
                        consumed.mark(top_id);
                    }
                } else if node.is_branch() && (line == "traffic-policies" || line == "system l1") {
                    let body = lower_stanza_tree(tree, top_id, consumed);
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .stanzas
                        .insert(line.to_string(), body);
                } else if !node.is_branch() && is_eos_safe_os_cmd(line) {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("cmd:{line}"));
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
                } else if node.is_branch() && (line == "vsan database" || line.starts_with("vdc "))
                {
                    let body = lower_stanza_tree(tree, top_id, consumed);
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .stanzas
                        .insert(line.to_string(), body);
                } else if !node.is_branch() && is_nxos_safe_os_cmd(line) {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("cmd:{line}"));
                    consumed.mark(top_id);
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
                } else if node.is_branch() && line.starts_with("wsma agent ") {
                    let body = lower_stanza_tree(tree, top_id, consumed);
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .stanzas
                        .insert(line.to_string(), body);
                } else if !node.is_branch() && is_ios_safe_os_cmd(line) {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("cmd:{line}"));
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
                } else if node.is_branch()
                    && (line.starts_with("flow exporter-map ")
                        || line.starts_with("flow monitor-map "))
                {
                    let body = lower_stanza_tree(tree, top_id, consumed);
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .stanzas
                        .insert(line.to_string(), body);
                } else if !node.is_branch() && is_xr_safe_os_cmd(line) {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("cmd:{line}"));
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
            Platform::HpProcurve => {
                if node.is_branch() && is_procurve_safe_stanza(line) {
                    let body = lower_stanza_tree(tree, top_id, consumed);
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .stanzas
                        .insert(line.to_string(), body);
                } else if !node.is_branch() && is_procurve_safe_os_cmd(line) {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("cmd:{line}"));
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("system-max ") {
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
                }
            }
            Platform::ArubaAoscx
            | Platform::HpComware5
            | Platform::HuaweiVrp
            | Platform::RuckusFastiron
            | Platform::Vyos
            | Platform::Generic => {
                if platform == Platform::ArubaAoscx
                    && node.is_branch()
                    && line.starts_with("system interface-group ")
                {
                    let body = lower_stanza_tree(tree, top_id, consumed);
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .stanzas
                        .insert(line.to_string(), body);
                } else if platform == Platform::ArubaAoscx
                    && !node.is_branch()
                    && line == "ntp enable"
                {
                    model
                        .vendor_ext_mut(platform)
                        .data_mut()
                        .features
                        .insert(format!("cmd:{line}"));
                    consumed.mark(top_id);
                } else if let Some(rest) = line.strip_prefix("system-max ") {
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
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    tree.add_child(tree.root, cmd, false, false)?;
                } else if let Some(m) = feat.strip_prefix("routing-model:") {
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
            for (hdr, lines) in &data.stanzas {
                emit_stanza_tree(tree, hdr, lines)?;
            }
        }
        Platform::CiscoNxos => {
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    tree.add_child(tree.root, cmd, false, false)?;
                } else {
                    tree.add_child(tree.root, &format!("feature {feat}"), false, false)?;
                }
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
            for (hdr, lines) in &data.stanzas {
                emit_stanza_tree(tree, hdr, lines)?;
            }
        }
        Platform::CiscoIos => {
            for feat in &data.features {
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    tree.add_child(tree.root, cmd, false, false)?;
                } else {
                    tree.add_child(tree.root, &format!("service {feat}"), false, false)?;
                }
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
            for (hdr, lines) in &data.stanzas {
                emit_stanza_tree(tree, hdr, lines)?;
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
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    tree.add_child(tree.root, cmd, false, false)?;
                } else if let Some(rest) = feat.strip_prefix("fpd-auto-upgrade:") {
                    tree.add_child(tree.root, &format!("fpd auto-upgrade {rest}"), false, false)?;
                }
            }
            for (hdr, lines) in &data.stanzas {
                emit_stanza_tree(tree, hdr, lines)?;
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
        Platform::HpProcurve => {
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
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    tree.add_child(tree.root, cmd, false, false)?;
                } else if let Some(rest) = feat.strip_prefix("irf:") {
                    tree.add_child(tree.root, &format!("irf {rest}"), false, false)?;
                } else {
                    tree.add_child(tree.root, &format!("sysname-profile {feat}"), false, false)?;
                }
            }
            for (k, v) in &data.extra_attributes {
                tree.add_child(tree.root, &format!("system-max {k} {v}"), false, false)?;
            }
            for (hdr, lines) in &data.stanzas {
                emit_stanza_tree(tree, hdr, lines)?;
            }
        }
        Platform::ArubaAoscx
        | Platform::HpComware5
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
                if let Some(cmd) = feat.strip_prefix("cmd:") {
                    tree.add_child(tree.root, cmd, false, false)?;
                } else if let Some(rest) = feat.strip_prefix("irf:") {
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
            for (hdr, lines) in &data.stanzas {
                emit_stanza_tree(tree, hdr, lines)?;
            }
        }
    }
    Ok(())
}
