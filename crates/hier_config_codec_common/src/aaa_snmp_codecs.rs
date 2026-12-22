//! Vendor codec helpers for lowering and rendering AAA login method lists and
//! SNMP communities into [`NeutralConfig::aaa_login_lists`] and
//! [`NeutralConfig::snmp_communities`].

use hier_config_core::Tree;
use hier_config_ir::{
    AaaLoginMethodList, ConsumedNodes, NeutralConfig, RenderError, SecretValue, SnmpCommunity,
};

fn add_root(tree: &mut Tree, line: &str) -> Result<(), RenderError> {
    tree.add_child(tree.root, line, false, false)?;
    Ok(())
}

/// Parses an ordered sequence of Cisco/EOS/NX-OS AAA method tokens, keeping
/// two-token `group <name>` references as a single method entry (e.g.
/// `["group ACS", "local"]` instead of `["group", "ACS", "local"]`).
pub fn parse_aaa_methods(tokens: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i].eq_ignore_ascii_case("group")
            && let Some(name) = tokens.get(i + 1)
        {
            out.push(format!("group {name}"));
            i += 2;
        } else {
            out.push(tokens[i].to_string());
            i += 1;
        }
    }
    out
}

/// Lowers top-level Cisco IOS / NX-OS / Arista EOS `aaa authentication login`
/// and `snmp-server community` lines from `tree` into `model`.
pub fn lower_cisco_aaa_snmp(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for top_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(top_id).filter(|n| n.is_leaf()) else {
            continue;
        };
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
                    methods: parse_aaa_methods(&tokens[4..]),
                    source_line: Some(line.to_string()),
                });
            consumed.mark(top_id);
        } else if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("snmp-server")
            && tokens[1].eq_ignore_ascii_case("community")
            && let Some(comm) = parse_cisco_snmp_community(&tokens[2..])
        {
            model
                .management_mut()
                .observability
                .snmp
                .communities
                .push(comm);
            consumed.mark(top_id);
        }
    }
}

fn parse_cisco_snmp_community(tokens: &[&str]) -> Option<SnmpCommunity> {
    let community = tokens[0];
    let mut mode = "ro".to_string();
    let mut filter: Option<String> = None;
    let mut idx = 1;
    while idx < tokens.len() {
        let tok = tokens[idx];
        if tok.eq_ignore_ascii_case("ro") || tok.eq_ignore_ascii_case("rw") {
            mode = tok.to_ascii_lowercase();
            idx += 1;
        } else if tok.eq_ignore_ascii_case("ipv4") || tok.eq_ignore_ascii_case("ipv6") {
            filter = Some((*tokens.get(idx + 1)?).to_string());
            idx += 2;
        } else if tok.eq_ignore_ascii_case("view") || filter.is_some() {
            return None;
        } else {
            filter = Some(tok.to_string());
            idx += 1;
        }
    }
    Some(SnmpCommunity {
        community: SecretValue::new(community),
        access_mode: mode,
        client_filter: filter,
    })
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
        if !entry.methods.is_empty() {
            add_root(
                tree,
                &format!(
                    "aaa authentication login {} {}",
                    entry.list_name,
                    entry.methods.join(" ")
                ),
            )?;
        }
    }
    for entry in &mgmt.observability.snmp.communities {
        let mode = if entry.access_mode.eq_ignore_ascii_case("rw") {
            "RW"
        } else {
            "RO"
        };
        let comm = entry.community.reveal();
        let line = match &entry.client_filter {
            Some(filter) => format!("snmp-server community {comm} {mode} {filter}"),
            None => format!("snmp-server community {comm} {mode}"),
        };
        add_root(tree, &line)?;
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
            add_root(tree, &format!("set system authentication-order {method}"))?;
        }
    }
    for entry in &mgmt.observability.snmp.communities {
        let auth = if entry.access_mode.eq_ignore_ascii_case("rw") {
            "read-write"
        } else {
            "read-only"
        };
        let comm = entry.community.reveal();
        add_root(
            tree,
            &format!("set snmp community {comm} authorization {auth}"),
        )?;
        if let Some(filter) = &entry.client_filter {
            add_root(tree, &format!("set snmp community {comm} clients {filter}"))?;
        }
    }
    Ok(())
}
