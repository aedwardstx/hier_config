//! Vendor codec helpers for lowering and rendering AAA login method lists and
//! SNMP communities into [`NeutralConfig::aaa_login_lists`] and
//! [`NeutralConfig::snmp_communities`].

use hier_config_core::Tree;
use hier_config_ir::{
    AaaLoginMethodList, ConsumedNodes, NeutralConfig, RenderError, SecretValue, SnmpCommunity,
};

/// Lowers top-level Cisco IOS / NX-OS / Arista EOS `aaa authentication login`
/// and `snmp-server community` lines from `tree` into `model`.
pub fn lower_cisco_aaa_snmp(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        if !node.is_leaf() {
            continue;
        }
        let line = node.text.trim();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() >= 5
            && tokens[0].eq_ignore_ascii_case("aaa")
            && tokens[1].eq_ignore_ascii_case("authentication")
            && tokens[2].eq_ignore_ascii_case("login")
        {
            model
                .management_mut()
                .aaa
                .login_lists
                .push(AaaLoginMethodList {
                    list_name: tokens[3].to_string(),
                    methods: tokens[4..].iter().map(|t| (*t).to_string()).collect(),
                    source_line: Some(line.to_string()),
                });
            consumed.mark(top_id);
            continue;
        }

        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("snmp-server")
            && tokens[1].eq_ignore_ascii_case("community")
        {
            let community = tokens[2];
            let mut mode = "ro".to_string();
            let mut filter: Option<String> = None;
            let mut supported = true;
            let mut idx = 3;
            while idx < tokens.len() {
                let tok = tokens[idx];
                if tok.eq_ignore_ascii_case("ro") || tok.eq_ignore_ascii_case("rw") {
                    mode = tok.to_ascii_lowercase();
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("ipv4") || tok.eq_ignore_ascii_case("ipv6") {
                    if idx + 1 < tokens.len() {
                        filter = Some(tokens[idx + 1].to_string());
                        idx += 2;
                    } else {
                        supported = false;
                        break;
                    }
                } else if tok.eq_ignore_ascii_case("view") {
                    supported = false;
                    break;
                } else if filter.is_none() {
                    filter = Some(tok.to_string());
                    idx += 1;
                } else {
                    supported = false;
                    break;
                }
            }
            if supported {
                model
                    .management_mut()
                    .observability
                    .snmp
                    .communities
                    .push(SnmpCommunity {
                        community: SecretValue::new(community),
                        access_mode: mode,
                        client_filter: filter,
                    });
                consumed.mark(top_id);
            }
        }
    }
}

/// Emits Cisco IOS / NX-OS / Arista EOS `aaa authentication login` and
/// `snmp-server community` lines from `model` into `tree`.
///
/// # Errors
/// Propagates tree insertion errors as [`RenderError`].
pub fn emit_cisco_aaa_snmp(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(mgmt) = model.management.as_deref() else {
        return Ok(());
    };
    for entry in &mgmt.aaa.login_lists {
        if entry.methods.is_empty() {
            continue;
        }
        let line = format!(
            "aaa authentication login {} {}",
            entry.list_name,
            entry.methods.join(" ")
        );
        tree.add_child(tree.root, &line, false, false)?;
    }
    for entry in &mgmt.observability.snmp.communities {
        let mode = if entry.access_mode.eq_ignore_ascii_case("rw") {
            "RW"
        } else {
            "RO"
        };
        let line = match &entry.client_filter {
            Some(filter) => format!(
                "snmp-server community {} {mode} {filter}",
                entry.community.reveal()
            ),
            None => format!("snmp-server community {} {mode}", entry.community.reveal()),
        };
        tree.add_child(tree.root, &line, false, false)?;
    }
    Ok(())
}

/// Lowers Junos `set system authentication-order ...` and `set snmp community ...`
/// tokens into `model`. Returns `true` when the line was consumed.
pub fn lower_junos_aaa_snmp_tokens(
    tokens: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
) -> bool {
    if tokens.len() >= 3
        && tokens[0].eq_ignore_ascii_case("system")
        && tokens[1].eq_ignore_ascii_case("authentication-order")
    {
        let methods: Vec<String> = tokens[2..]
            .iter()
            .map(|t| t.trim_matches(|c| c == '[' || c == ']' || c == ';'))
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        if !methods.is_empty() {
            let aaa_lists = &mut model.management_mut().aaa.login_lists;
            if let Some(existing) = aaa_lists.iter_mut().find(|e| e.list_name == "default") {
                for m in methods {
                    if !existing.methods.contains(&m) {
                        existing.methods.push(m);
                    }
                }
            } else {
                aaa_lists.push(AaaLoginMethodList {
                    list_name: "default".to_string(),
                    methods,
                    source_line: Some(line_text.to_string()),
                });
            }
            return true;
        }
    }

    if tokens.len() >= 4
        && tokens[0].eq_ignore_ascii_case("snmp")
        && tokens[1].eq_ignore_ascii_case("community")
    {
        let community = tokens[2].trim_matches('"');
        let mut mode: Option<String> = None;
        let mut filter: Option<String> = None;
        let mut idx = 3;
        while idx < tokens.len() {
            if tokens[idx].eq_ignore_ascii_case("authorization") && idx + 1 < tokens.len() {
                mode = Some(if tokens[idx + 1].eq_ignore_ascii_case("read-write") {
                    "rw".to_string()
                } else {
                    "ro".to_string()
                });
                idx += 2;
            } else if tokens[idx].eq_ignore_ascii_case("clients") && idx + 1 < tokens.len() {
                filter = Some(tokens[idx + 1].to_string());
                idx += 2;
            } else {
                return false;
            }
        }
        if mode.is_none() && filter.is_none() {
            return false;
        }
        let snmp_comms = &mut model.management_mut().observability.snmp.communities;
        if let Some(existing) = snmp_comms
            .iter_mut()
            .find(|c| c.community.reveal() == community)
        {
            if let Some(m) = mode {
                existing.access_mode = m;
            }
            if let Some(f) = filter {
                existing.client_filter = Some(f);
            }
        } else {
            snmp_comms.push(SnmpCommunity {
                community: SecretValue::new(community),
                access_mode: mode.unwrap_or_else(|| "ro".to_string()),
                client_filter: filter,
            });
        }
        return true;
    }

    false
}

/// Emits Junos `set system authentication-order ...` and `set snmp community ...`
/// lines from `model` into `tree`.
///
/// # Errors
/// Propagates tree insertion errors as [`RenderError`].
pub fn emit_junos_aaa_snmp(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(mgmt) = model.management.as_deref() else {
        return Ok(());
    };
    for entry in &mgmt.aaa.login_lists {
        for method in &entry.methods {
            let line = format!("set system authentication-order {method}");
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    for entry in &mgmt.observability.snmp.communities {
        let auth = if entry.access_mode.eq_ignore_ascii_case("rw") {
            "read-write"
        } else {
            "read-only"
        };
        let auth_line = format!(
            "set snmp community {} authorization {auth}",
            entry.community.reveal()
        );
        tree.add_child(tree.root, &auth_line, false, false)?;
        if let Some(filter) = &entry.client_filter {
            let client_line = format!(
                "set snmp community {} clients {filter}",
                entry.community.reveal()
            );
            tree.add_child(tree.root, &client_line, false, false)?;
        }
    }
    Ok(())
}
