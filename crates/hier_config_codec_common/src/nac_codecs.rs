//! Bidirectional lowering and emission helpers for Network Access Control
//! (NAC / 802.1X / MAB) configuration across HP `ProCurve` and Cisco IOS codecs.

use std::fmt::Display;
use std::str::FromStr;

use crate::canonicalize::expand_procurve_port_list;
use crate::mpls_codecs::ensure_iface;
use crate::ospf_vrf_codecs::TreeEmitter;
use hier_config_core::{NodeId, Tree};
use hier_config_ir::codec::RenderError;
use hier_config_ir::nac::{NacPortControl, NacUserRole, SwitchportNacPolicy};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{NeutralConfig, NeutralInterface, StructureId, StructureKind};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcurveNacMode {
    Authenticator,
    MacBased,
    Shared,
}

struct PfxEmit<'a, 'b> {
    em: &'a mut TreeEmitter<'b>,
    root: NodeId,
    pfx: String,
}

impl PfxEmit<'_, '_> {
    fn kv<T: Display>(&mut self, key: &str, val: Option<T>) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.em.add(self.root, &format!("{} {key} {v}", self.pfx))?;
        }
        Ok(())
    }

    fn common_auth(&mut self, nac: &SwitchportNacPolicy) -> Result<(), RenderError> {
        self.kv("server-timeout", nac.server_timeout_secs)?;
        self.kv("max-requests", nac.max_reauth_req)?;
        self.kv("unauth-vid", nac.unauth_vlan)?;
        self.kv("auth-vid", nac.auth_vlan)
    }
}

fn unquote(raw: &str) -> String {
    crate::codec_util::strip_quotes(raw).to_string()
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

fn ensure_iface_nac(iface: &mut NeutralInterface) -> &mut SwitchportNacPolicy {
    iface
        .protocols_mut()
        .nac_policy
        .get_or_insert_with(SwitchportNacPolicy::default)
}

fn ensure_port_nac<'a>(model: &'a mut NeutralConfig, port: &str) -> &'a mut SwitchportNacPolicy {
    ensure_iface_nac(ensure_iface(model, port))
}

fn apply_to_ports(
    model: &mut NeutralConfig,
    ports: &[String],
    mode: ProcurveNacMode,
    mut f: impl FnMut(&mut SwitchportNacPolicy),
) {
    for port in ports {
        let nac = ensure_port_nac(model, port);
        match mode {
            ProcurveNacMode::Authenticator => nac.dot1x_enabled = true,
            ProcurveNacMode::MacBased => nac.mab_enabled = true,
            ProcurveNacMode::Shared => {}
        }
        f(nac);
    }
}

fn parse_and_apply<T: FromStr + Copy>(
    model: &mut NeutralConfig,
    ports: &[String],
    mode: ProcurveNacMode,
    val: &str,
    mut f: impl FnMut(&mut SwitchportNacPolicy, T),
) -> bool {
    let Ok(parsed) = val.parse::<T>() else {
        return false;
    };
    apply_to_ports(model, ports, mode, |nac| f(nac, parsed));
    true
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
    if trimmed.eq_ignore_ascii_case("aaa authorization user-role enable") {
        model.services_mut().nac_user_roles_enabled = true;
        return true;
    }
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
        return lower_procurve_mode_command(&tokens[1..], ProcurveNacMode::Authenticator, model);
    }
    if tokens[0].eq_ignore_ascii_case("mac-based") {
        return lower_procurve_mode_command(&tokens[1..], ProcurveNacMode::MacBased, model);
    }

    lower_procurve_port_access_shared(&tokens, model)
}

fn lower_procurve_mode_command(
    tokens: &[&str],
    mode: ProcurveNacMode,
    model: &mut NeutralConfig,
) -> bool {
    match tokens {
        [kw] if mode == ProcurveNacMode::Authenticator && kw.eq_ignore_ascii_case("active") => {
            model.services_mut().nac_global_enabled = true;
            true
        }
        [port_spec] if looks_like_procurve_port_list(port_spec) => {
            let ports = expand_procurve_port_list(port_spec);
            if ports.is_empty() {
                return false;
            }
            apply_to_ports(model, &ports, mode, |_| {});
            true
        }
        [port_spec, subcmd, val] if looks_like_procurve_port_list(port_spec) => {
            let ports = expand_procurve_port_list(port_spec);
            if ports.is_empty() {
                return false;
            }
            apply_procurve_single_val_setting(&ports, mode, subcmd, val, model)
        }
        _ => false,
    }
}

fn apply_procurve_single_val_setting(
    ports: &[String],
    mode: ProcurveNacMode,
    subcmd: &str,
    val: &str,
    model: &mut NeutralConfig,
) -> bool {
    match subcmd.to_ascii_lowercase().as_str() {
        "reauth-period" => parse_and_apply::<u32>(model, ports, mode, val, |nac, secs| {
            nac.reauth_period_secs = Some(secs);
            if secs > 0 {
                nac.periodic_reauth = true;
            }
        }),
        "cached-reauth-period" => parse_and_apply::<u32>(model, ports, mode, val, |nac, secs| {
            nac.cached_reauth_period_secs = Some(secs);
        }),
        "unauth-vid" => parse_and_apply::<u16>(model, ports, mode, val, |nac, vid| {
            nac.unauth_vlan = Some(vid);
        }),
        "auth-vid" => parse_and_apply::<u16>(model, ports, mode, val, |nac, vid| {
            nac.auth_vlan = Some(vid);
        }),
        "server-timeout" if mode != ProcurveNacMode::Shared => {
            parse_and_apply::<u16>(model, ports, mode, val, |nac, secs| {
                nac.server_timeout_secs = Some(secs);
            })
        }
        "max-requests" if mode != ProcurveNacMode::Shared => {
            parse_and_apply::<u8>(model, ports, mode, val, |nac, count| {
                nac.max_reauth_req = Some(count);
            })
        }
        "tx-period" if mode == ProcurveNacMode::Authenticator => {
            parse_and_apply::<u16>(model, ports, mode, val, |nac, secs| {
                nac.tx_period_secs = Some(secs);
            })
        }
        "supplicant-timeout" if mode == ProcurveNacMode::Authenticator => {
            parse_and_apply::<u16>(model, ports, mode, val, |nac, secs| {
                nac.supplicant_timeout_secs = Some(secs);
            })
        }
        "client-limit" if mode == ProcurveNacMode::Authenticator => {
            parse_and_apply::<u16>(model, ports, mode, val, |nac, limit| {
                nac.client_limit = Some(limit);
            })
        }
        "control" if mode == ProcurveNacMode::Authenticator => {
            let Some(ctrl) = parse_port_control(val) else {
                return false;
            };
            apply_to_ports(model, ports, mode, |nac| nac.port_control = Some(ctrl));
            true
        }
        "logoff-period" if mode == ProcurveNacMode::MacBased => {
            parse_and_apply::<u32>(model, ports, mode, val, |nac, secs| {
                nac.logoff_period_secs = Some(secs);
            })
        }
        "addr-limit" if mode == ProcurveNacMode::MacBased => {
            parse_and_apply::<u16>(model, ports, mode, val, |nac, limit| {
                nac.addr_limit = Some(limit);
            })
        }
        "quiet-period" if mode != ProcurveNacMode::Shared => {
            parse_and_apply::<u16>(model, ports, mode, val, |nac, secs| {
                nac.quiet_period_secs = Some(secs);
            })
        }
        "retries" if mode == ProcurveNacMode::Authenticator => {
            parse_and_apply::<u8>(model, ports, mode, val, |nac, count| {
                nac.retries = Some(count);
            })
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
            apply_to_ports(model, &ports, ProcurveNacMode::Shared, |nac| {
                nac.controlled_direction = Some(norm.clone());
            });
            true
        }
        ("auth-priority" | "auth-order", methods) if !methods.is_empty() => {
            let prio: Vec<String> = methods.iter().map(|m| m.to_ascii_lowercase()).collect();
            apply_to_ports(model, &ports, ProcurveNacMode::Shared, |nac| {
                nac.auth_priority.clone_from(&prio);
            });
            true
        }
        ("critical-auth", action_tokens) if !action_tokens.is_empty() => {
            let action = action_tokens.join(" ");
            apply_to_ports(model, &ports, ProcurveNacMode::Shared, |nac| {
                nac.critical_auth_action = Some(action.clone());
            });
            true
        }
        (cmd, [val]) => {
            apply_procurve_single_val_setting(&ports, ProcurveNacMode::Shared, cmd, val, model)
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
            vid_s
                .trim()
                .parse::<u16>()
                .map(|vid| role.vlan_id = Some(vid))
                .is_ok()
        } else if let Some(vid_s) = line.strip_prefix("vlan-id-tagged ") {
            vid_s
                .trim()
                .parse::<u16>()
                .map(|vid| crate::codec_util::push_unique(&mut role.vlan_id_tagged, vid))
                .is_ok()
        } else if let Some(vname_s) = line.strip_prefix("vlan-name ") {
            let vname = unquote(vname_s);
            (!vname.is_empty())
                .then(|| role.vlan_name = Some(vname))
                .is_some()
        } else if let Some(vname_s) = line.strip_prefix("vlan-name-tagged ") {
            let vname = unquote(vname_s);
            (!vname.is_empty())
                .then(|| crate::codec_util::push_unique(&mut role.vlan_name_tagged, vname))
                .is_some()
        } else if let Some(pol_s) = line.strip_prefix("policy ") {
            let pol = unquote(pol_s);
            (!pol.is_empty()).then(|| role.policy = Some(pol)).is_some()
        } else if let Some(cp_s) = line.strip_prefix("captive-portal-profile ") {
            let cp = unquote(cp_s);
            (!cp.is_empty())
                .then(|| role.captive_portal_profile = Some(cp))
                .is_some()
        } else if let Some(reauth_s) = line.strip_prefix("reauth-period ") {
            reauth_s
                .trim()
                .parse::<u32>()
                .map(|secs| role.reauth_period_secs = Some(secs))
                .is_ok()
        } else if let Some(creauth_s) = line.strip_prefix("cached-reauth-period ") {
            creauth_s
                .trim()
                .parse::<u32>()
                .map(|secs| role.cached_reauth_period_secs = Some(secs))
                .is_ok()
        } else if let Some(logoff_s) = line.strip_prefix("logoff-period ") {
            logoff_s
                .trim()
                .parse::<u32>()
                .map(|secs| role.logoff_period_secs = Some(secs))
                .is_ok()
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
    let mut em = TreeEmitter { tree, idemp: false };
    if let Some(svc) = model.services.as_deref() {
        em.add_if(
            root,
            svc.nac_user_roles_enabled,
            "aaa authorization user-role enable",
        )?;
        for role in svc.nac_user_roles.values() {
            let hdr = em.add(
                root,
                &format!("aaa authorization user-role name \"{}\"", role.name),
            )?;
            em.opt(hdr, "vlan-id", role.vlan_id)?;
            for vid in &role.vlan_id_tagged {
                em.add(hdr, &format!("vlan-id-tagged {vid}"))?;
            }
            if let Some(vname) = &role.vlan_name {
                em.add(hdr, &format!("vlan-name \"{vname}\""))?;
            }
            for vname in &role.vlan_name_tagged {
                em.add(hdr, &format!("vlan-name-tagged \"{vname}\""))?;
            }
            if let Some(policy) = &role.policy {
                em.add(hdr, &format!("policy \"{policy}\""))?;
            }
            if let Some(cp) = &role.captive_portal_profile {
                em.add(hdr, &format!("captive-portal-profile \"{cp}\""))?;
            }
            em.opt(hdr, "reauth-period", role.reauth_period_secs)?;
            em.opt(hdr, "cached-reauth-period", role.cached_reauth_period_secs)?;
            em.opt(hdr, "logoff-period", role.logoff_period_secs)?;
        }
        em.add_if(
            root,
            svc.nac_global_enabled,
            "aaa port-access authenticator active",
        )?;
    }

    for (port, iface) in &model.interfaces {
        let Some(nac) = iface.nac_policy().filter(|n| !n.is_empty()) else {
            continue;
        };
        emit_procurve_port_nac(&mut em, root, port, nac)?;
    }

    Ok(())
}

fn emit_procurve_port_nac(
    em: &mut TreeEmitter<'_>,
    root: NodeId,
    port: &str,
    nac: &SwitchportNacPolicy,
) -> Result<(), RenderError> {
    if nac.dot1x_enabled {
        let mut pe = PfxEmit {
            em,
            root,
            pfx: format!("aaa port-access authenticator {port}"),
        };
        pe.em.add(pe.root, &pe.pfx)?;
        let ctrl_s = nac.port_control.map(|ctrl| match ctrl {
            NacPortControl::Auto => "auto",
            NacPortControl::ForceAuthorized => "authorized",
            NacPortControl::ForceUnauthorized => "unauthorized",
        });
        pe.kv("control", ctrl_s)?;
        pe.kv("tx-period", nac.tx_period_secs)?;
        pe.common_auth(nac)?;
        pe.kv("supplicant-timeout", nac.supplicant_timeout_secs)?;
        pe.kv("client-limit", nac.client_limit)?;
        pe.kv("quiet-period", nac.quiet_period_secs)?;
        pe.kv("retries", nac.retries)?;
    }
    if nac.mab_enabled {
        let mut pe = PfxEmit {
            em,
            root,
            pfx: format!("aaa port-access mac-based {port}"),
        };
        pe.em.add(pe.root, &pe.pfx)?;
        pe.kv("logoff-period", nac.logoff_period_secs)?;
        pe.kv("addr-limit", nac.addr_limit)?;
        if !nac.dot1x_enabled {
            pe.common_auth(nac)?;
            pe.kv("quiet-period", nac.quiet_period_secs)?;
        }
    }
    let mut pe = PfxEmit {
        em,
        root,
        pfx: format!("aaa port-access {port}"),
    };
    pe.kv("controlled-direction", nac.controlled_direction.as_deref())?;
    pe.kv("reauth-period", nac.reauth_period_secs)?;
    pe.kv("cached-reauth-period", nac.cached_reauth_period_secs)?;
    if !nac.auth_priority.is_empty() {
        pe.kv("auth-priority", Some(nac.auth_priority.join(" ")))?;
    }
    pe.kv("critical-auth", nac.critical_auth_action.as_deref())?;
    if !nac.dot1x_enabled && !nac.mab_enabled {
        pe.kv("unauth-vid", nac.unauth_vlan)?;
        pe.kv("auth-vid", nac.auth_vlan)?;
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
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let Some(&head) = tokens.first() else {
        return false;
    };

    if head.eq_ignore_ascii_case("dot1x") {
        return lower_ios_dot1x_line(&tokens, iface);
    }
    if head.eq_ignore_ascii_case("mab") {
        if tokens.len() == 1 || (tokens.len() == 2 && tokens[1].eq_ignore_ascii_case("eap")) {
            ensure_iface_nac(iface).mab_enabled = true;
            return true;
        }
        return false;
    }
    if head.eq_ignore_ascii_case("authentication") {
        return lower_ios_authentication_line(&tokens, iface);
    }
    false
}

fn lower_ios_dot1x_line(tokens: &[&str], iface: &mut NeutralInterface) -> bool {
    match tokens {
        [_, pae, auth]
            if pae.eq_ignore_ascii_case("pae") && auth.eq_ignore_ascii_case("authenticator") =>
        {
            ensure_iface_nac(iface).dot1x_enabled = true;
            true
        }
        [_, timeout, kind, val] if timeout.eq_ignore_ascii_case("timeout") => {
            let Ok(secs) = val.parse::<u16>() else {
                return false;
            };
            if kind.eq_ignore_ascii_case("server-timeout") {
                ensure_iface_nac(iface).server_timeout_secs = Some(secs);
                true
            } else if kind.eq_ignore_ascii_case("tx-period") {
                ensure_iface_nac(iface).tx_period_secs = Some(secs);
                true
            } else {
                false
            }
        }
        [_, max_req, val] if max_req.eq_ignore_ascii_case("max-reauth-req") => {
            let Ok(count) = val.parse::<u8>() else {
                return false;
            };
            ensure_iface_nac(iface).max_reauth_req = Some(count);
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
            ensure_iface_nac(iface).port_control = Some(ctrl);
            true
        }
        "periodic" if tokens.len() == 2 => {
            ensure_iface_nac(iface).periodic_reauth = true;
            true
        }
        "timer" if tokens.len() == 4 && tokens[2].eq_ignore_ascii_case("reauthenticate") => {
            if tokens[3].eq_ignore_ascii_case("server") {
                ensure_iface_nac(iface).reauth_server = true;
                return true;
            }
            let Ok(secs) = tokens[3].parse::<u32>() else {
                return false;
            };
            ensure_iface_nac(iface).reauth_period_secs = Some(secs);
            true
        }
        "order" if tokens.len() >= 3 => {
            ensure_iface_nac(iface).auth_order =
                tokens[2..].iter().map(|t| t.to_ascii_lowercase()).collect();
            true
        }
        "host-mode" if tokens.len() == 3 => {
            let mode = tokens[2].to_ascii_lowercase();
            if matches!(
                mode.as_str(),
                "multi-auth" | "multi-domain" | "multi-host" | "single-host"
            ) {
                ensure_iface_nac(iface).host_mode = Some(mode);
                true
            } else {
                false
            }
        }
        "priority" if tokens.len() >= 3 => {
            ensure_iface_nac(iface).auth_priority =
                tokens[2..].iter().map(|t| t.to_ascii_lowercase()).collect();
            true
        }
        "event" => lower_ios_authentication_event(&tokens[2..], iface),
        _ => false,
    }
}

fn lower_ios_authentication_event(tokens: &[&str], iface: &mut NeutralInterface) -> bool {
    let lower: Vec<String> = tokens.iter().map(|t| t.to_ascii_lowercase()).collect();
    let refs: Vec<&str> = lower.iter().map(String::as_str).collect();
    match refs.as_slice() {
        ["server", "dead", "action", ..] if tokens.len() >= 4 => {
            ensure_iface_nac(iface).critical_auth_action = Some(tokens[3..].join(" "));
            true
        }
        ["server", "alive", "action", ..] if tokens.len() >= 4 => {
            ensure_iface_nac(iface).server_alive_action = Some(tokens[3..].join(" "));
            true
        }
        ["no-response", "action", "authorize", "vlan", _] => {
            let Ok(vid) = tokens[4].parse::<u16>() else {
                return false;
            };
            ensure_iface_nac(iface).unauth_vlan = Some(vid);
            true
        }
        _ => false,
    }
}

/// Emits per-interface Cisco IOS IBNS / 802.1X / MAB lines from `iface.nac_policy`.
///
/// # Errors
///
/// Propagates [`RenderError`] if tree insertion fails.
pub fn emit_ios_nac_interface_lines(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(nac) = iface.nac_policy().filter(|n| !n.is_empty()) else {
        return Ok(());
    };
    let mut em = TreeEmitter { tree, idemp: true };

    em.opt(
        iface_id,
        "authentication event server dead action",
        nac.critical_auth_action.as_deref(),
    )?;
    em.opt(
        iface_id,
        "authentication event server alive action",
        nac.server_alive_action.as_deref(),
    )?;
    em.opt(
        iface_id,
        "authentication event no-response action authorize vlan",
        nac.unauth_vlan,
    )?;
    let ctrl_s = nac.port_control.map(|ctrl| match ctrl {
        NacPortControl::Auto => "auto",
        NacPortControl::ForceAuthorized => "force-authorized",
        NacPortControl::ForceUnauthorized => "force-unauthorized",
    });
    em.opt(iface_id, "authentication port-control", ctrl_s)?;
    if !nac.auth_order.is_empty() {
        em.opt(
            iface_id,
            "authentication order",
            Some(nac.auth_order.join(" ")),
        )?;
    }
    em.opt(
        iface_id,
        "authentication host-mode",
        nac.host_mode.as_deref(),
    )?;
    if !nac.auth_priority.is_empty() {
        em.opt(
            iface_id,
            "authentication priority",
            Some(nac.auth_priority.join(" ")),
        )?;
    }
    em.add_if(iface_id, nac.periodic_reauth, "authentication periodic")?;
    em.add_if(
        iface_id,
        nac.reauth_server,
        "authentication timer reauthenticate server",
    )?;
    em.opt(
        iface_id,
        "authentication timer reauthenticate",
        nac.reauth_period_secs,
    )?;
    em.add_if(iface_id, nac.mab_enabled, "mab")?;
    em.add_if(iface_id, nac.dot1x_enabled, "dot1x pae authenticator")?;
    em.opt(
        iface_id,
        "dot1x timeout server-timeout",
        nac.server_timeout_secs,
    )?;
    em.opt(iface_id, "dot1x timeout tx-period", nac.tx_period_secs)?;
    em.opt(iface_id, "dot1x max-reauth-req", nac.max_reauth_req)
}
