//! Bidirectional lowering and emission helpers for Network Access Control
//! (NAC / 802.1X / MAB) configuration across HP `ProCurve` and Cisco IOS codecs.

use crate::platforms::expand_procurve_port_list;
use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::nac::{NacPortControl, NacUserRole, SwitchportNacPolicy};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface, StructureId, StructureKind};

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn looks_like_procurve_port_list(spec: &str) -> bool {
    if spec.is_empty() {
        return false;
    }
    if spec.eq_ignore_ascii_case("all") {
        return true;
    }
    spec.split(',').all(|part| {
        let tok = part.trim();
        !tok.is_empty() && tok.chars().any(|c| c.is_ascii_digit())
    })
}

fn ensure_port_nac<'a>(model: &'a mut NeutralConfig, port: &str) -> &'a mut SwitchportNacPolicy {
    let iface = model
        .interfaces
        .entry(port.to_string())
        .or_insert_with(|| NeutralInterface::new(port.to_string()));
    iface
        .protocols_mut()
        .nac_policy
        .get_or_insert_with(SwitchportNacPolicy::default)
}

fn parse_port_control(raw: &str) -> Option<NacPortControl> {
    match raw.to_ascii_lowercase().as_str() {
        "auto" => Some(NacPortControl::Auto),
        "authorized" | "force-authorized" => Some(NacPortControl::ForceAuthorized),
        "unauthorized" | "force-unauthorized" => Some(NacPortControl::ForceUnauthorized),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// HP ProCurve NAC lowering & emission
// ---------------------------------------------------------------------------

/// Attempts to lower a global HP `ProCurve` NAC leaf command (`aaa port-access ...`
/// or an empty `aaa authorization user-role name <name>` line).
///
/// Returns `true` if the line was recognized and consumed into `model`.
pub fn lower_procurve_nac_global_leaf(text: &str, model: &mut NeutralConfig) -> bool {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("aaa authorization user-role name ") {
        let name = unquote(rest);
        if name.is_empty() {
            return false;
        }
        model
            .services_mut()
            .nac_user_roles
            .entry(name.clone())
            .or_insert_with(|| NacUserRole::new(name));
        return true;
    }

    let Some(rest) = trimmed.strip_prefix("aaa port-access ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }

    if tokens[0].eq_ignore_ascii_case("authenticator") {
        return lower_procurve_authenticator(&tokens[1..], model);
    }
    if tokens[0].eq_ignore_ascii_case("mac-based") {
        return lower_procurve_mac_based(&tokens[1..], model);
    }

    lower_procurve_port_access_shared(&tokens, model)
}

fn lower_procurve_authenticator(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    match tokens {
        [kw] if kw.eq_ignore_ascii_case("active") => {
            model.services_mut().nac_global_enabled = true;
            true
        }
        [port_spec] if looks_like_procurve_port_list(port_spec) => {
            let ports = expand_procurve_port_list(port_spec);
            if ports.is_empty() {
                return false;
            }
            for port in ports {
                ensure_port_nac(model, &port).dot1x_enabled = true;
            }
            true
        }
        [port_spec, subcmd, val] if looks_like_procurve_port_list(port_spec) => {
            let ports = expand_procurve_port_list(port_spec);
            if ports.is_empty() {
                return false;
            }
            apply_procurve_authenticator_setting(&ports, subcmd, val, model)
        }
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
fn apply_procurve_authenticator_setting(
    ports: &[String],
    subcmd: &str,
    val: &str,
    model: &mut NeutralConfig,
) -> bool {
    match subcmd.to_ascii_lowercase().as_str() {
        "tx-period" => {
            let Ok(secs) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.tx_period_secs = Some(secs);
            }
            true
        }
        "server-timeout" => {
            let Ok(secs) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.server_timeout_secs = Some(secs);
            }
            true
        }
        "max-requests" => {
            let Ok(count) = val.parse::<u8>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.max_reauth_req = Some(count);
            }
            true
        }
        "reauth-period" => {
            let Ok(secs) = val.parse::<u32>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.reauth_period_secs = Some(secs);
                if secs > 0 {
                    nac.periodic_reauth = true;
                }
            }
            true
        }
        "cached-reauth-period" => {
            let Ok(secs) = val.parse::<u32>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.cached_reauth_period_secs = Some(secs);
            }
            true
        }
        "unauth-vid" => {
            let Ok(vid) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.unauth_vlan = Some(vid);
            }
            true
        }
        "auth-vid" => {
            let Ok(vid) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.auth_vlan = Some(vid);
            }
            true
        }
        "control" => {
            let Some(ctrl) = parse_port_control(val) else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.port_control = Some(ctrl);
            }
            true
        }
        "supplicant-timeout" => {
            let Ok(secs) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.supplicant_timeout_secs = Some(secs);
            }
            true
        }
        "client-limit" => {
            let Ok(limit) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.dot1x_enabled = true;
                nac.client_limit = Some(limit);
            }
            true
        }
        _ => false,
    }
}

fn lower_procurve_mac_based(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    match tokens {
        [port_spec] if looks_like_procurve_port_list(port_spec) => {
            let ports = expand_procurve_port_list(port_spec);
            if ports.is_empty() {
                return false;
            }
            for port in ports {
                ensure_port_nac(model, &port).mab_enabled = true;
            }
            true
        }
        [port_spec, subcmd, val] if looks_like_procurve_port_list(port_spec) => {
            let ports = expand_procurve_port_list(port_spec);
            if ports.is_empty() {
                return false;
            }
            apply_procurve_mac_based_setting(&ports, subcmd, val, model)
        }
        _ => false,
    }
}

fn apply_procurve_mac_based_setting(
    ports: &[String],
    subcmd: &str,
    val: &str,
    model: &mut NeutralConfig,
) -> bool {
    match subcmd.to_ascii_lowercase().as_str() {
        "reauth-period" => {
            let Ok(secs) = val.parse::<u32>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.reauth_period_secs = Some(secs);
                if secs > 0 {
                    nac.periodic_reauth = true;
                }
            }
            true
        }
        "cached-reauth-period" => {
            let Ok(secs) = val.parse::<u32>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.cached_reauth_period_secs = Some(secs);
            }
            true
        }
        "unauth-vid" => {
            let Ok(vid) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.unauth_vlan = Some(vid);
            }
            true
        }
        "auth-vid" => {
            let Ok(vid) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.auth_vlan = Some(vid);
            }
            true
        }
        "server-timeout" => {
            let Ok(secs) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.server_timeout_secs = Some(secs);
            }
            true
        }
        "max-requests" => {
            let Ok(count) = val.parse::<u8>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.max_reauth_req = Some(count);
            }
            true
        }
        "logoff-period" => {
            let Ok(secs) = val.parse::<u32>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.logoff_period_secs = Some(secs);
            }
            true
        }
        "addr-limit" => {
            let Ok(limit) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, port);
                nac.mab_enabled = true;
                nac.addr_limit = Some(limit);
            }
            true
        }
        _ => false,
    }
}

fn lower_procurve_port_access_shared(tokens: &[&str], model: &mut NeutralConfig) -> bool {
    if tokens.len() < 3 || !looks_like_procurve_port_list(tokens[0]) {
        return false;
    }
    let ports = expand_procurve_port_list(tokens[0]);
    if ports.is_empty() {
        return false;
    }
    let subcmd = tokens[1].to_ascii_lowercase();
    let args = &tokens[2..];

    match (subcmd.as_str(), args) {
        ("controlled-direction", [dir]) => {
            let norm = dir.to_ascii_lowercase();
            if norm != "in" && norm != "both" {
                return false;
            }
            for port in ports {
                ensure_port_nac(model, &port).controlled_direction = Some(norm.clone());
            }
            true
        }
        ("cached-reauth-period", [val]) => {
            let Ok(secs) = val.parse::<u32>() else {
                return false;
            };
            for port in ports {
                ensure_port_nac(model, &port).cached_reauth_period_secs = Some(secs);
            }
            true
        }
        ("reauth-period", [val]) => {
            let Ok(secs) = val.parse::<u32>() else {
                return false;
            };
            for port in ports {
                let nac = ensure_port_nac(model, &port);
                nac.reauth_period_secs = Some(secs);
                if secs > 0 {
                    nac.periodic_reauth = true;
                }
            }
            true
        }
        ("auth-priority" | "auth-order", methods) if !methods.is_empty() => {
            let prio: Vec<String> = methods.iter().map(|m| m.to_ascii_lowercase()).collect();
            for port in ports {
                ensure_port_nac(model, &port)
                    .auth_priority
                    .clone_from(&prio);
            }
            true
        }
        ("critical-auth", action_tokens) if !action_tokens.is_empty() => {
            let action = action_tokens.join(" ");
            for port in ports {
                ensure_port_nac(model, &port).critical_auth_action = Some(action.clone());
            }
            true
        }
        ("unauth-vid", [val]) => {
            let Ok(vid) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                ensure_port_nac(model, &port).unauth_vlan = Some(vid);
            }
            true
        }
        ("auth-vid", [val]) => {
            let Ok(vid) = val.parse::<u16>() else {
                return false;
            };
            for port in ports {
                ensure_port_nac(model, &port).auth_vlan = Some(vid);
            }
            true
        }
        _ => false,
    }
}

/// Attempts to lower an HP `ProCurve` NAC section (`aaa authorization user-role name <name>`).
///
/// Returns `true` if `header` matched a NAC section.
pub fn lower_procurve_nac_section(
    tree: &Tree,
    section_id: NodeId,
    header: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let Some(rest) = header.strip_prefix("aaa authorization user-role name ") else {
        return false;
    };
    let role_name = unquote(rest);
    if role_name.is_empty() {
        return false;
    }

    consumed.record_definition(
        StructureId::new(StructureKind::NacUserRole, &role_name),
        section_id,
    );
    let role = model
        .services_mut()
        .nac_user_roles
        .entry(role_name.clone())
        .or_insert_with(|| NacUserRole::new(role_name));

    let mut all_consumed = true;
    for child_id in tree.arena[section_id].children.iter() {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let line = child.text.trim();
        let handled = if let Some(vid_s) = line.strip_prefix("vlan-id ") {
            if let Ok(vid) = vid_s.trim().parse::<u16>() {
                role.vlan_id = Some(vid);
                true
            } else {
                false
            }
        } else if let Some(pol_s) = line.strip_prefix("policy ") {
            let pol = unquote(pol_s);
            if pol.is_empty() {
                false
            } else {
                role.policy = Some(pol);
                true
            }
        } else if let Some(reauth_s) = line.strip_prefix("reauth-period ") {
            if let Ok(secs) = reauth_s.trim().parse::<u32>() {
                role.reauth_period_secs = Some(secs);
                true
            } else {
                false
            }
        } else if let Some(creauth_s) = line.strip_prefix("cached-reauth-period ") {
            if let Ok(secs) = creauth_s.trim().parse::<u32>() {
                role.cached_reauth_period_secs = Some(secs);
                true
            } else {
                false
            }
        } else {
            false
        };

        if handled {
            consumed.mark(child_id);
        } else {
            all_consumed = false;
        }
    }

    if all_consumed {
        consumed.mark(section_id);
    }
    true
}

/// Emits HP `ProCurve` NAC user-roles and `aaa port-access` commands from `model`.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_procurve_nac(
    tree: &mut Tree,
    root: NodeId,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    if let Some(svc) = model.services.as_deref() {
        for role in svc.nac_user_roles.values() {
            let hdr = tree.add_child(
                root,
                &format!("aaa authorization user-role name \"{}\"", role.name),
                false,
                false,
            )?;
            if let Some(vid) = role.vlan_id {
                tree.add_child(hdr, &format!("vlan-id {vid}"), false, false)?;
            }
            if let Some(policy) = &role.policy {
                tree.add_child(hdr, &format!("policy \"{policy}\""), false, false)?;
            }
            if let Some(secs) = role.reauth_period_secs {
                tree.add_child(hdr, &format!("reauth-period {secs}"), false, false)?;
            }
            if let Some(secs) = role.cached_reauth_period_secs {
                tree.add_child(hdr, &format!("cached-reauth-period {secs}"), false, false)?;
            }
        }

        if svc.nac_global_enabled {
            tree.add_child(root, "aaa port-access authenticator active", false, false)?;
        }
    }

    for (port, iface) in &model.interfaces {
        let Some(nac) = iface.nac_policy() else {
            continue;
        };
        if nac.is_empty() {
            continue;
        }
        emit_procurve_port_nac(tree, root, port, nac)?;
    }

    Ok(())
}

fn emit_procurve_port_nac(
    tree: &mut Tree,
    root: NodeId,
    port: &str,
    nac: &SwitchportNacPolicy,
) -> Result<(), RenderError> {
    if nac.dot1x_enabled {
        emit_procurve_port_authenticator(tree, root, port, nac)?;
    }
    if nac.mab_enabled {
        emit_procurve_port_mac_based(tree, root, port, nac)?;
    }
    emit_procurve_port_shared(tree, root, port, nac)
}

fn emit_procurve_port_authenticator(
    tree: &mut Tree,
    root: NodeId,
    port: &str,
    nac: &SwitchportNacPolicy,
) -> Result<(), RenderError> {
    tree.add_child(
        root,
        &format!("aaa port-access authenticator {port}"),
        false,
        false,
    )?;
    if let Some(ctrl) = nac.port_control {
        let ctrl_s = match ctrl {
            NacPortControl::Auto => "auto",
            NacPortControl::ForceAuthorized => "authorized",
            NacPortControl::ForceUnauthorized => "unauthorized",
        };
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} control {ctrl_s}"),
            false,
            false,
        )?;
    }
    if let Some(secs) = nac.tx_period_secs {
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} tx-period {secs}"),
            false,
            false,
        )?;
    }
    if let Some(secs) = nac.server_timeout_secs {
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} server-timeout {secs}"),
            false,
            false,
        )?;
    }
    if let Some(max_req) = nac.max_reauth_req {
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} max-requests {max_req}"),
            false,
            false,
        )?;
    }
    if let Some(vid) = nac.unauth_vlan {
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} unauth-vid {vid}"),
            false,
            false,
        )?;
    }
    if let Some(vid) = nac.auth_vlan {
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} auth-vid {vid}"),
            false,
            false,
        )?;
    }
    if let Some(secs) = nac.supplicant_timeout_secs {
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} supplicant-timeout {secs}"),
            false,
            false,
        )?;
    }
    if let Some(limit) = nac.client_limit {
        tree.add_child(
            root,
            &format!("aaa port-access authenticator {port} client-limit {limit}"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_procurve_port_mac_based(
    tree: &mut Tree,
    root: NodeId,
    port: &str,
    nac: &SwitchportNacPolicy,
) -> Result<(), RenderError> {
    tree.add_child(
        root,
        &format!("aaa port-access mac-based {port}"),
        false,
        false,
    )?;
    if let Some(secs) = nac.logoff_period_secs {
        tree.add_child(
            root,
            &format!("aaa port-access mac-based {port} logoff-period {secs}"),
            false,
            false,
        )?;
    }
    if let Some(limit) = nac.addr_limit {
        tree.add_child(
            root,
            &format!("aaa port-access mac-based {port} addr-limit {limit}"),
            false,
            false,
        )?;
    }
    if nac.dot1x_enabled {
        return Ok(());
    }
    if let Some(secs) = nac.server_timeout_secs {
        tree.add_child(
            root,
            &format!("aaa port-access mac-based {port} server-timeout {secs}"),
            false,
            false,
        )?;
    }
    if let Some(max_req) = nac.max_reauth_req {
        tree.add_child(
            root,
            &format!("aaa port-access mac-based {port} max-requests {max_req}"),
            false,
            false,
        )?;
    }
    if let Some(vid) = nac.unauth_vlan {
        tree.add_child(
            root,
            &format!("aaa port-access mac-based {port} unauth-vid {vid}"),
            false,
            false,
        )?;
    }
    if let Some(vid) = nac.auth_vlan {
        tree.add_child(
            root,
            &format!("aaa port-access mac-based {port} auth-vid {vid}"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_procurve_port_shared(
    tree: &mut Tree,
    root: NodeId,
    port: &str,
    nac: &SwitchportNacPolicy,
) -> Result<(), RenderError> {
    if let Some(dir) = &nac.controlled_direction {
        tree.add_child(
            root,
            &format!("aaa port-access {port} controlled-direction {dir}"),
            false,
            false,
        )?;
    }
    if let Some(secs) = nac.reauth_period_secs {
        tree.add_child(
            root,
            &format!("aaa port-access {port} reauth-period {secs}"),
            false,
            false,
        )?;
    }
    if let Some(secs) = nac.cached_reauth_period_secs {
        tree.add_child(
            root,
            &format!("aaa port-access {port} cached-reauth-period {secs}"),
            false,
            false,
        )?;
    }
    if !nac.auth_priority.is_empty() {
        tree.add_child(
            root,
            &format!(
                "aaa port-access {port} auth-priority {}",
                nac.auth_priority.join(" ")
            ),
            false,
            false,
        )?;
    }
    if let Some(action) = &nac.critical_auth_action {
        tree.add_child(
            root,
            &format!("aaa port-access {port} critical-auth {action}"),
            false,
            false,
        )?;
    }
    if !nac.dot1x_enabled && !nac.mab_enabled {
        if let Some(vid) = nac.unauth_vlan {
            tree.add_child(
                root,
                &format!("aaa port-access {port} unauth-vid {vid}"),
                false,
                false,
            )?;
        }
        if let Some(vid) = nac.auth_vlan {
            tree.add_child(
                root,
                &format!("aaa port-access {port} auth-vid {vid}"),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cisco IOS NAC lowering & emission
// ---------------------------------------------------------------------------

/// Attempts to lower a global Cisco IOS NAC line (`dot1x system-auth-control`).
///
/// Returns `true` if recognized and consumed into `model`.
pub fn lower_ios_nac_global_line(text: &str, model: &mut NeutralConfig) -> bool {
    if text
        .trim()
        .eq_ignore_ascii_case("dot1x system-auth-control")
    {
        model.services_mut().nac_global_enabled = true;
        return true;
    }
    false
}

/// Emits global Cisco IOS NAC lines (`dot1x system-auth-control`).
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_ios_nac_global(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    if model
        .services
        .as_deref()
        .is_some_and(|s| s.nac_global_enabled)
    {
        tree.add_child(tree.root, "dot1x system-auth-control", true, true)?;
    }
    Ok(())
}

/// Attempts to lower a per-interface Cisco IOS IBNS / 802.1X / MAB line.
///
/// Returns `true` if recognized and consumed into `iface.nac_policy`.
pub fn lower_ios_nac_interface_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let trimmed = text.trim();
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }

    if tokens[0].eq_ignore_ascii_case("dot1x") {
        return lower_ios_dot1x_line(&tokens, iface);
    }
    if tokens[0].eq_ignore_ascii_case("mab") {
        if tokens.len() == 1 || (tokens.len() == 2 && tokens[1].eq_ignore_ascii_case("eap")) {
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .mab_enabled = true;
            return true;
        }
        return false;
    }
    if tokens[0].eq_ignore_ascii_case("authentication") {
        return lower_ios_authentication_line(&tokens, iface);
    }
    false
}

fn lower_ios_dot1x_line(tokens: &[&str], iface: &mut NeutralInterface) -> bool {
    match tokens {
        [_, pae, auth]
            if pae.eq_ignore_ascii_case("pae") && auth.eq_ignore_ascii_case("authenticator") =>
        {
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .dot1x_enabled = true;
            true
        }
        [_, timeout, kind, val]
            if timeout.eq_ignore_ascii_case("timeout")
                && kind.eq_ignore_ascii_case("server-timeout") =>
        {
            let Ok(secs) = val.parse::<u16>() else {
                return false;
            };
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .server_timeout_secs = Some(secs);
            true
        }
        [_, timeout, kind, val]
            if timeout.eq_ignore_ascii_case("timeout")
                && kind.eq_ignore_ascii_case("tx-period") =>
        {
            let Ok(secs) = val.parse::<u16>() else {
                return false;
            };
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .tx_period_secs = Some(secs);
            true
        }
        [_, max_req, val] if max_req.eq_ignore_ascii_case("max-reauth-req") => {
            let Ok(count) = val.parse::<u8>() else {
                return false;
            };
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .max_reauth_req = Some(count);
            true
        }
        _ => false,
    }
}

fn lower_ios_authentication_line(tokens: &[&str], iface: &mut NeutralInterface) -> bool {
    if tokens.len() < 2 {
        return false;
    }
    match tokens[1].to_ascii_lowercase().as_str() {
        "port-control" if tokens.len() == 3 => {
            let Some(ctrl) = parse_port_control(tokens[2]) else {
                return false;
            };
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .port_control = Some(ctrl);
            true
        }
        "periodic" if tokens.len() == 2 => {
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .periodic_reauth = true;
            true
        }
        "timer" if tokens.len() == 4 && tokens[2].eq_ignore_ascii_case("reauthenticate") => {
            if tokens[3].eq_ignore_ascii_case("server") {
                iface
                    .protocols_mut()
                    .nac_policy
                    .get_or_insert_with(SwitchportNacPolicy::default)
                    .reauth_server = true;
                return true;
            }
            let Ok(secs) = tokens[3].parse::<u32>() else {
                return false;
            };
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .reauth_period_secs = Some(secs);
            true
        }
        "order" if tokens.len() >= 3 => {
            let order: Vec<String> = tokens[2..].iter().map(|t| t.to_ascii_lowercase()).collect();
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .auth_order = order;
            true
        }
        "host-mode" if tokens.len() == 3 => {
            let mode = tokens[2].to_ascii_lowercase();
            if matches!(
                mode.as_str(),
                "multi-auth" | "multi-domain" | "multi-host" | "single-host"
            ) {
                iface
                    .protocols_mut()
                    .nac_policy
                    .get_or_insert_with(SwitchportNacPolicy::default)
                    .host_mode = Some(mode);
                true
            } else {
                false
            }
        }
        "priority" if tokens.len() >= 3 => {
            let prio: Vec<String> = tokens[2..].iter().map(|t| t.to_ascii_lowercase()).collect();
            iface
                .protocols_mut()
                .nac_policy
                .get_or_insert_with(SwitchportNacPolicy::default)
                .auth_priority = prio;
            true
        }
        "event" => lower_ios_authentication_event(&tokens[2..], iface),
        _ => false,
    }
}

fn lower_ios_authentication_event(tokens: &[&str], iface: &mut NeutralInterface) -> bool {
    if tokens.len() >= 4
        && tokens[0].eq_ignore_ascii_case("server")
        && tokens[1].eq_ignore_ascii_case("dead")
        && tokens[2].eq_ignore_ascii_case("action")
    {
        iface
            .protocols_mut()
            .nac_policy
            .get_or_insert_with(SwitchportNacPolicy::default)
            .critical_auth_action = Some(tokens[3..].join(" "));
        return true;
    }
    if tokens.len() >= 4
        && tokens[0].eq_ignore_ascii_case("server")
        && tokens[1].eq_ignore_ascii_case("alive")
        && tokens[2].eq_ignore_ascii_case("action")
    {
        iface
            .protocols_mut()
            .nac_policy
            .get_or_insert_with(SwitchportNacPolicy::default)
            .server_alive_action = Some(tokens[3..].join(" "));
        return true;
    }
    if tokens.len() == 5
        && tokens[0].eq_ignore_ascii_case("no-response")
        && tokens[1].eq_ignore_ascii_case("action")
        && tokens[2].eq_ignore_ascii_case("authorize")
        && tokens[3].eq_ignore_ascii_case("vlan")
        && let Ok(vid) = tokens[4].parse::<u16>()
    {
        iface
            .protocols_mut()
            .nac_policy
            .get_or_insert_with(SwitchportNacPolicy::default)
            .unauth_vlan = Some(vid);
        return true;
    }
    false
}

/// Emits per-interface Cisco IOS IBNS / 802.1X / MAB lines from `iface.nac_policy`.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn emit_ios_nac_interface_lines(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(nac) = iface.nac_policy() else {
        return Ok(());
    };
    if nac.is_empty() {
        return Ok(());
    }

    if let Some(action) = &nac.critical_auth_action {
        tree.add_child(
            iface_id,
            &format!("authentication event server dead action {action}"),
            true,
            true,
        )?;
    }
    if let Some(action) = &nac.server_alive_action {
        tree.add_child(
            iface_id,
            &format!("authentication event server alive action {action}"),
            true,
            true,
        )?;
    }
    if let Some(vid) = nac.unauth_vlan {
        tree.add_child(
            iface_id,
            &format!("authentication event no-response action authorize vlan {vid}"),
            true,
            true,
        )?;
    }
    if let Some(ctrl) = nac.port_control {
        let ctrl_s = match ctrl {
            NacPortControl::Auto => "auto",
            NacPortControl::ForceAuthorized => "force-authorized",
            NacPortControl::ForceUnauthorized => "force-unauthorized",
        };
        tree.add_child(
            iface_id,
            &format!("authentication port-control {ctrl_s}"),
            true,
            true,
        )?;
    }
    if !nac.auth_order.is_empty() {
        tree.add_child(
            iface_id,
            &format!("authentication order {}", nac.auth_order.join(" ")),
            true,
            true,
        )?;
    }
    if let Some(mode) = &nac.host_mode {
        tree.add_child(
            iface_id,
            &format!("authentication host-mode {mode}"),
            true,
            true,
        )?;
    }
    if !nac.auth_priority.is_empty() {
        tree.add_child(
            iface_id,
            &format!("authentication priority {}", nac.auth_priority.join(" ")),
            true,
            true,
        )?;
    }
    if nac.periodic_reauth {
        tree.add_child(iface_id, "authentication periodic", true, true)?;
    }
    if nac.reauth_server {
        tree.add_child(
            iface_id,
            "authentication timer reauthenticate server",
            true,
            true,
        )?;
    }
    if let Some(secs) = nac.reauth_period_secs {
        tree.add_child(
            iface_id,
            &format!("authentication timer reauthenticate {secs}"),
            true,
            true,
        )?;
    }
    if nac.mab_enabled {
        tree.add_child(iface_id, "mab", true, true)?;
    }
    if nac.dot1x_enabled {
        tree.add_child(iface_id, "dot1x pae authenticator", true, true)?;
    }
    if let Some(secs) = nac.server_timeout_secs {
        tree.add_child(
            iface_id,
            &format!("dot1x timeout server-timeout {secs}"),
            true,
            true,
        )?;
    }
    if let Some(secs) = nac.tx_period_secs {
        tree.add_child(
            iface_id,
            &format!("dot1x timeout tx-period {secs}"),
            true,
            true,
        )?;
    }
    if let Some(max_req) = nac.max_reauth_req {
        tree.add_child(
            iface_id,
            &format!("dot1x max-reauth-req {max_req}"),
            true,
            true,
        )?;
    }

    Ok(())
}
