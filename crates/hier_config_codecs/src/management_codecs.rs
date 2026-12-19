#![allow(
    clippy::doc_markdown,
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::collapsible_if,
    clippy::needless_continue
)]
//! Ring 1b bidirectional management-plane codecs (`ManagementConfig`) across
//! all 14 built-in [`Platform`] variants.
//!
//! Lowers and losslessly emits:
//! - System identity (`domain_name`, `domain_search`, `timezone`, login/MOTD banners)
//! - Time & naming (`NTP` servers/keys/source, `DNS` servers with VRF)
//! - `AAA` (`TACACS+`/`RADIUS` server groups, authz/acct method lists, `local_users`)
//! - Access services (`SSH`, `VTY`/`console` lines, `NETCONF`/`RESTCONF`/`gNMI`/`HTTP`/`HTTPS`)
//! - Observability (`syslog`, `SNMPv2c`/`SNMPv3` USM, `NetFlow`/`IPFIX`/`sFlow`, streaming telemetry)
//! - Control-Plane Policing (`CoPP` service-policies & host-protect ACLs)

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{
    AaaGroupMember, AaaGroupProtocol, AaaLoginMethodList, AaaMethodList, AaaServerGroup,
    ConsumedNodes, DnsServerEntry, FlowExportProtocol, FlowExporterConfig, LineAccessConfig,
    LocalUser, ManagementApiConfig, ManagementApiKind, ManagementConfig, NeutralConfig,
    NtpServerEntry, PkiConfig, PkiTrustpoint, RenderError, SecretValue, SnmpCommunity,
    SnmpTrapHost, SnmpV3Group, SnmpV3SecurityLevel, SnmpV3User, SnmpV3View, SshServiceConfig,
    StructureId, StructureKind, StructureRef, SyslogTarget, TelemetryDestinationGroup,
    TelemetrySensorGroup, TelemetrySubscription, TlsSslProfile,
};

/// Registers a [`StructureRef`] on `model` if `name` is non-empty and not `"default"`.
/// Always redacts secret-bearing tokens from `line_text` so credentials never leak via JSON.
fn record_ref(
    model: &mut NeutralConfig,
    kind: StructureKind,
    name: &str,
    context: &str,
    line: &str,
) {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        return;
    }
    let redacted = redact_mgmt_ref_line(line);
    let target = StructureId::new(kind, trimmed);
    if model.structure_references.as_deref().is_some_and(|refs| {
        refs.iter().any(|r| {
            r.target == target
                && (r.line_text.as_deref() == Some(redacted.as_str())
                    || r.line_text.as_deref() == Some(line))
        })
    }) {
        return;
    }
    model.structure_references_mut().push(StructureRef {
        target,
        context: context.to_string(),
        line_text: Some(redacted),
    });
}

fn redact_mgmt_ref_line(line: &str) -> String {
    let base = hier_config_ir::redact_secret_line(line);
    let tokens: Vec<&str> = base.split_whitespace().collect();
    if tokens.len() < 4 {
        return base;
    }
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        out.push(tok.to_string());
        if (tok.eq_ignore_ascii_case("auth") || tok.eq_ignore_ascii_case("priv"))
            && i + 2 < tokens.len()
        {
            out.push(tokens[i + 1].to_string());
            out.push("<REDACTED>".to_string());
            i += 3;
            continue;
        }
        i += 1;
    }
    out.join(" ")
}

/// Lowers Ring 1b management-plane stanzas from `tree` into `model.management`,
/// marking all consumed nodes in `consumed`.
pub fn lower_platform_management(
    platform: Platform,
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    match platform {
        Platform::CiscoIos
        | Platform::CiscoXr
        | Platform::CiscoNxos
        | Platform::AristaEos
        | Platform::ArubaAoscx
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::Generic => lower_cisco_style_management(tree, model, consumed),
        Platform::JuniperJunos => lower_junos_management(tree, model, consumed),
        Platform::HuaweiVrp | Platform::HpComware5 => {
            lower_vrp_comware_management(tree, model, consumed);
        }
        Platform::FortinetFortios => lower_fortios_management(tree, model, consumed),
        Platform::NokiaSrl => lower_srl_management(tree, model, consumed),
        Platform::Vyos => lower_vyos_management(tree, model, consumed),
    }
}

/// Emits Ring 1b management-plane stanzas from `model.management` into `tree`.
///
/// # Errors
/// Propagates tree insertion errors as [`RenderError`].
pub fn emit_platform_management(
    platform: Platform,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let Some(mgmt) = model.management.as_deref() else {
        return Ok(());
    };
    if mgmt.is_empty() {
        return Ok(());
    }
    match platform {
        Platform::CiscoIos
        | Platform::CiscoXr
        | Platform::CiscoNxos
        | Platform::AristaEos
        | Platform::ArubaAoscx
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::Generic => emit_cisco_style_management(platform, mgmt, tree),
        Platform::JuniperJunos => emit_junos_management(mgmt, tree),
        Platform::HuaweiVrp | Platform::HpComware5 => {
            emit_vrp_comware_management(platform, mgmt, tree)
        }
        Platform::FortinetFortios => emit_fortios_management(mgmt, tree),
        Platform::NokiaSrl => emit_srl_management(mgmt, tree),
        Platform::Vyos => emit_vyos_management(mgmt, tree),
    }
}

fn find_kw_value<'a>(tokens: &'a [&'a str], kw: &str) -> Option<&'a str> {
    tokens
        .iter()
        .position(|t| t.eq_ignore_ascii_case(kw))
        .and_then(|idx| tokens.get(idx + 1).copied())
}

fn strip_quotes(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').to_string()
}

fn parse_snmp_sec_level(tok: &str) -> SnmpV3SecurityLevel {
    match tok.to_ascii_lowercase().as_str() {
        "priv" | "privacy" | "authpriv" | "auth_priv" => SnmpV3SecurityLevel::AuthPriv,
        "auth" | "authentication" | "authnopriv" | "auth_no_priv" => {
            SnmpV3SecurityLevel::AuthNoPriv
        }
        _ => SnmpV3SecurityLevel::NoAuthNoPriv,
    }
}

const fn sec_level_cisco_str(level: SnmpV3SecurityLevel) -> &'static str {
    match level {
        SnmpV3SecurityLevel::NoAuthNoPriv => "noauth",
        SnmpV3SecurityLevel::AuthNoPriv => "auth",
        SnmpV3SecurityLevel::AuthPriv => "priv",
    }
}

fn upsert_aaa_group<'a>(
    mgmt: &'a mut ManagementConfig,
    name: &str,
    protocol: AaaGroupProtocol,
) -> &'a mut AaaServerGroup {
    mgmt.aaa
        .server_groups
        .entry(name.to_string())
        .or_insert_with(|| AaaServerGroup {
            name: name.to_string(),
            protocol,
            vrf: None,
            source_iface: None,
            servers: Vec::new(),
        })
}

fn push_unique_ntp(mgmt: &mut ManagementConfig, entry: NtpServerEntry) {
    if !mgmt.time_and_naming.ntp_servers.contains(&entry) {
        mgmt.time_and_naming.ntp_servers.push(entry);
    }
}

fn push_unique_dns(mgmt: &mut ManagementConfig, entry: DnsServerEntry) {
    if !mgmt.time_and_naming.dns_servers.contains(&entry) {
        mgmt.time_and_naming.dns_servers.push(entry);
    }
}

fn push_unique_syslog(mgmt: &mut ManagementConfig, entry: SyslogTarget) {
    if !mgmt.observability.syslog_hosts.contains(&entry) {
        mgmt.observability.syslog_hosts.push(entry);
    }
}

fn push_unique_api(mgmt: &mut ManagementConfig, entry: ManagementApiConfig) {
    if let Some(existing) = mgmt
        .access
        .apis
        .iter_mut()
        .find(|a| a.kind == entry.kind && a.vrf == entry.vrf)
    {
        *existing = entry;
    } else {
        mgmt.access.apis.push(entry);
    }
}

// ---------------------------------------------------------------------------
// Family 1: Cisco-style CLI (IOS, XR, NX-OS, EOS, AOS-CX, FastIron, ProCurve, Generic)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn lower_cisco_style_management(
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

        // Branch stanzas first
        if node.is_branch() {
            if lower_cisco_branch_stanza(tree, top_id, line, &tokens, model, consumed) {
                continue;
            }
            // Some platforms put `ntp`, `grpc`, `telemetry model-driven` as branches.
            continue;
        }

        // --- System Identity ---
        if let Some(rest) = line
            .strip_prefix("ip domain-name ")
            .or_else(|| line.strip_prefix("ip domain name "))
            .or_else(|| line.strip_prefix("domain name "))
            .or_else(|| line.strip_prefix("domain-name "))
            .or_else(|| line.strip_prefix("dns domain-name "))
            .or_else(|| line.strip_prefix("dns domain "))
        {
            model.management_mut().identity.domain_name = Some(rest.trim().to_string());
            consumed.mark(top_id);
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("ip domain-list ")
            .or_else(|| line.strip_prefix("ip domain list "))
            .or_else(|| line.strip_prefix("domain list "))
            .or_else(|| line.strip_prefix("dns domain-list "))
        {
            let dom = rest.trim().to_string();
            let list = &mut model.management_mut().identity.domain_search;
            if !list.contains(&dom) {
                list.push(dom);
            }
            consumed.mark(top_id);
            continue;
        }
        if let Some(rest) = line.strip_prefix("clock timezone ") {
            model.management_mut().identity.timezone = Some(rest.trim().to_string());
            consumed.mark(top_id);
            continue;
        }
        if let Some(rest) = line.strip_prefix("banner login ") {
            model.management_mut().identity.login_banner = Some(rest.trim().to_string());
            consumed.mark(top_id);
            continue;
        }
        if let Some(rest) = line.strip_prefix("banner motd ") {
            model.management_mut().identity.motd_banner = Some(rest.trim().to_string());
            consumed.mark(top_id);
            continue;
        }

        // --- Time & Naming (NTP / DNS) ---
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("ntp")
            && tokens[1].eq_ignore_ascii_case("server")
        {
            let vrf = find_kw_value(&tokens, "vrf")
                .or_else(|| find_kw_value(&tokens, "use-vrf"))
                .map(str::to_string);
            let source_iface = find_kw_value(&tokens, "source").map(str::to_string);
            let key_id = find_kw_value(&tokens, "key").and_then(|s| s.parse::<u32>().ok());
            let prefer = tokens.iter().any(|t| t.eq_ignore_ascii_case("prefer"));
            // Address is either tokens[2] or tokens[4] when `vrf <vrf> <addr>` is used.
            let addr = if tokens[2].eq_ignore_ascii_case("vrf") && tokens.len() >= 5 {
                tokens[4]
            } else {
                tokens[2]
            };
            if let Some(ref v) = vrf {
                record_ref(model, StructureKind::Vrf, v, "ntp server vrf", line);
            }
            push_unique_ntp(
                model.management_mut(),
                NtpServerEntry {
                    address: addr.to_string(),
                    vrf,
                    source_iface,
                    prefer,
                    key_id,
                },
            );
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("ntp")
            && tokens[1].eq_ignore_ascii_case("source")
        {
            model.management_mut().time_and_naming.ntp_source_iface = Some(tokens[2].to_string());
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 5
            && tokens[0].eq_ignore_ascii_case("ntp")
            && tokens[1].eq_ignore_ascii_case("authentication-key")
            && let Ok(key_id) = tokens[2].parse::<u32>()
        {
            let secret_tok = tokens.last().copied().unwrap_or_default();
            model
                .management_mut()
                .time_and_naming
                .ntp_keys
                .insert(key_id, SecretValue::new(secret_tok));
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 3
            && ((tokens[0].eq_ignore_ascii_case("ip")
                && tokens[1].eq_ignore_ascii_case("name-server"))
                || (tokens[0].eq_ignore_ascii_case("domain")
                    && tokens[1].eq_ignore_ascii_case("name-server"))
                || (tokens[0].eq_ignore_ascii_case("dns")
                    && tokens[1].eq_ignore_ascii_case("name-server")))
        {
            let vrf = find_kw_value(&tokens, "vrf").map(str::to_string);
            if let Some(ref v) = vrf {
                record_ref(model, StructureKind::Vrf, v, "dns name-server vrf", line);
            }
            let start = if tokens[2].eq_ignore_ascii_case("vrf") && tokens.len() >= 5 {
                4
            } else {
                2
            };
            for &addr in &tokens[start..] {
                if addr.eq_ignore_ascii_case("vrf") {
                    break;
                }
                push_unique_dns(
                    model.management_mut(),
                    DnsServerEntry {
                        address: addr.to_string(),
                        vrf: vrf.clone(),
                        source_iface: None,
                    },
                );
            }
            consumed.mark(top_id);
            continue;
        }

        // --- AAA (TACACS+, RADIUS, method lists, local users) ---
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("tacacs-server")
            && tokens[1].eq_ignore_ascii_case("timeout")
            && let Ok(secs) = tokens[2].parse::<u32>()
        {
            model.management_mut().aaa.tacacs_timeout_secs = Some(secs);
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("tacacs-server")
            && tokens[1].eq_ignore_ascii_case("deadtime")
            && let Ok(mins) = tokens[2].parse::<u32>()
        {
            model.management_mut().aaa.tacacs_deadtime_mins = Some(mins);
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("tacacs-server")
            && tokens[1].eq_ignore_ascii_case("key")
        {
            let (kt, sec) = if tokens.len() == 4
                && (tokens[2] == "0"
                    || tokens[2] == "7"
                    || tokens[2].eq_ignore_ascii_case("ciphertext")
                    || tokens[2].eq_ignore_ascii_case("plaintext"))
            {
                (Some(tokens[2].to_string()), SecretValue::new(tokens[3]))
            } else if tokens.len() == 3 {
                (None, SecretValue::new(tokens[2]))
            } else {
                (None, SecretValue::new(tokens[2..].join(" ")))
            };
            let aaa = &mut model.management_mut().aaa;
            aaa.tacacs_global_key_type = kt;
            aaa.tacacs_global_key = Some(sec);
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("radius-server")
            && tokens[1].eq_ignore_ascii_case("timeout")
            && let Ok(secs) = tokens[2].parse::<u32>()
        {
            model.management_mut().aaa.radius_timeout_secs = Some(secs);
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("radius-server")
            && tokens[1].eq_ignore_ascii_case("deadtime")
            && let Ok(mins) = tokens[2].parse::<u32>()
        {
            model.management_mut().aaa.radius_deadtime_mins = Some(mins);
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 2
            && tokens[0].eq_ignore_ascii_case("password")
            && tokens[1].eq_ignore_ascii_case("non-plaintext-sha256")
        {
            model.management_mut().aaa.password_policy = Some(tokens[1].to_string());
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 6
            && tokens[0].eq_ignore_ascii_case("aaa")
            && tokens[1].eq_ignore_ascii_case("server-group")
            && tokens[4].eq_ignore_ascii_case("host")
        {
            let proto = if tokens[2].eq_ignore_ascii_case("radius") {
                Some(AaaGroupProtocol::Radius)
            } else if tokens[2].eq_ignore_ascii_case("tacacs")
                || tokens[2].eq_ignore_ascii_case("tacacs+")
            {
                Some(AaaGroupProtocol::TacacsPlus)
            } else {
                None
            };
            if let Some(proto) = proto {
                let group_name = strip_quotes(tokens[3]);
                let host = tokens[5].to_string();
                let grp = upsert_aaa_group(model.management_mut(), &group_name, proto);
                if !grp.servers.iter().any(|s| s.host == host) {
                    grp.servers.push(AaaGroupMember {
                        host,
                        ..AaaGroupMember::default()
                    });
                }
                consumed.mark(top_id);
                continue;
            }
        }
        if tokens.len() == 5
            && tokens[0].eq_ignore_ascii_case("aaa")
            && tokens[1].eq_ignore_ascii_case("group")
            && tokens[2].eq_ignore_ascii_case("server")
        {
            let proto = if tokens[3].eq_ignore_ascii_case("tacacs+")
                || tokens[3].eq_ignore_ascii_case("tacacs")
            {
                Some(AaaGroupProtocol::TacacsPlus)
            } else if tokens[3].eq_ignore_ascii_case("radius") {
                Some(AaaGroupProtocol::Radius)
            } else {
                None
            };
            if let Some(proto) = proto {
                upsert_aaa_group(model.management_mut(), tokens[4], proto);
                consumed.mark(top_id);
                continue;
            }
        }
        if tokens.len() >= 3
            && (tokens[0].eq_ignore_ascii_case("tacacs-server")
                || tokens[0].eq_ignore_ascii_case("radius-server"))
            && tokens[1].eq_ignore_ascii_case("host")
        {
            let proto = if tokens[0].eq_ignore_ascii_case("tacacs-server") {
                AaaGroupProtocol::TacacsPlus
            } else {
                AaaGroupProtocol::Radius
            };
            let group_name = if proto == AaaGroupProtocol::TacacsPlus {
                "tacacs+"
            } else {
                "radius"
            };
            let host = tokens[2].to_string();
            let mut vrf: Option<String> = None;
            let mut key: Option<SecretValue> = None;
            let mut key_type: Option<String> = None;
            let mut timeout_secs: Option<u32> = None;
            let mut retransmit: Option<u32> = None;
            let mut port: Option<u16> = None;
            let mut dyn_authorization = false;
            let mut time_windows: Vec<String> = Vec::new();
            let mut all_known = true;
            let mut ti = 3;
            while ti < tokens.len() {
                if tokens[ti].eq_ignore_ascii_case("vrf") && ti + 1 < tokens.len() {
                    vrf = Some(tokens[ti + 1].to_string());
                    ti += 2;
                } else if tokens[ti].eq_ignore_ascii_case("timeout") && ti + 1 < tokens.len() {
                    timeout_secs = tokens[ti + 1].parse::<u32>().ok();
                    ti += 2;
                } else if tokens[ti].eq_ignore_ascii_case("retransmit") && ti + 1 < tokens.len() {
                    retransmit = tokens[ti + 1].parse::<u32>().ok();
                    ti += 2;
                } else if tokens[ti].eq_ignore_ascii_case("auth-port") && ti + 1 < tokens.len() {
                    port = tokens[ti + 1].parse::<u16>().ok();
                    ti += 2;
                } else if tokens[ti].eq_ignore_ascii_case("encrypted-key") && ti + 1 < tokens.len()
                {
                    key = Some(SecretValue::new(strip_quotes(tokens[ti + 1])));
                    key_type = Some("encrypted-key".to_string());
                    ti += 2;
                } else if tokens[ti].eq_ignore_ascii_case("key") && ti + 1 < tokens.len() {
                    let next = tokens[ti + 1];
                    if (next == "0"
                        || next == "7"
                        || next.eq_ignore_ascii_case("ciphertext")
                        || next.eq_ignore_ascii_case("plaintext"))
                        && ti + 2 < tokens.len()
                    {
                        key_type = Some(next.to_string());
                        key = Some(SecretValue::new(strip_quotes(tokens[ti + 2])));
                        ti += 3;
                    } else {
                        key = Some(SecretValue::new(strip_quotes(next)));
                        ti += 2;
                    }
                } else if tokens[ti].eq_ignore_ascii_case("dyn-authorization") {
                    dyn_authorization = true;
                    ti += 1;
                } else if tokens[ti].eq_ignore_ascii_case("time-window") && ti + 1 < tokens.len() {
                    time_windows.push(tokens[ti + 1].to_string());
                    ti += 2;
                } else {
                    all_known = false;
                    break;
                }
            }
            if !all_known {
                continue;
            }
            if let Some(ref v) = vrf {
                record_ref(model, StructureKind::Vrf, v, "aaa server host vrf", line);
            }
            let grp = upsert_aaa_group(model.management_mut(), group_name, proto);
            if grp.vrf.is_none() {
                grp.vrf = vrf;
            }
            if let Some(existing) = grp.servers.iter_mut().find(|s| s.host == host) {
                if port.is_some() {
                    existing.port = port;
                }
                if key.is_some() {
                    existing.key = key;
                    existing.key_type = key_type;
                }
                if timeout_secs.is_some() {
                    existing.timeout_secs = timeout_secs;
                }
                if retransmit.is_some() {
                    existing.retransmit = retransmit;
                }
                if dyn_authorization {
                    existing.dyn_authorization = true;
                }
                for tw in time_windows {
                    if !existing.time_windows.contains(&tw) {
                        existing.time_windows.push(tw);
                    }
                }
            } else {
                grp.servers.push(AaaGroupMember {
                    host,
                    port,
                    key,
                    key_type,
                    timeout_secs,
                    retransmit,
                    time_windows,
                    dyn_authorization,
                    priority: None,
                });
            }
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 5
            && tokens[0].eq_ignore_ascii_case("aaa")
            && tokens[1].eq_ignore_ascii_case("authentication")
            && tokens[2].eq_ignore_ascii_case("enable")
        {
            model
                .management_mut()
                .aaa
                .enable_lists
                .push(AaaLoginMethodList {
                    list_name: tokens[3].to_string(),
                    methods: tokens[4..].iter().map(|t| (*t).to_string()).collect(),
                    source_line: Some(line.to_string()),
                });
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 5
            && tokens[0].eq_ignore_ascii_case("aaa")
            && (tokens[1].eq_ignore_ascii_case("authorization")
                || tokens[1].eq_ignore_ascii_case("accounting"))
        {
            let is_authz = tokens[1].eq_ignore_ascii_case("authorization");
            let scope = tokens[2].to_string();
            let name = tokens[3].to_string();
            let methods: Vec<String> = tokens[4..].iter().map(|t| (*t).to_string()).collect();
            let entry = AaaMethodList {
                scope,
                name,
                methods,
            };
            if is_authz {
                model.management_mut().aaa.authorization_lists.push(entry);
            } else {
                model.management_mut().aaa.accounting_lists.push(entry);
            }
            consumed.mark(top_id);
            continue;
        }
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
        if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("username") {
            let username = tokens[1].to_string();
            let privilege = find_kw_value(&tokens, "privilege").and_then(|s| s.parse::<u8>().ok());
            let role = find_kw_value(&tokens, "role").map(str::to_string);
            let mut password_kind: Option<String> = None;
            let secret =
                if let Some(pos) = tokens.iter().position(|t| t.eq_ignore_ascii_case("secret")) {
                    let mut end = pos + 1;
                    while end < tokens.len()
                        && !tokens[end].eq_ignore_ascii_case("role")
                        && !tokens[end].eq_ignore_ascii_case("privilege")
                    {
                        end += 1;
                    }
                    let tail = &tokens[pos + 1..end];
                    if tail.is_empty() {
                        None
                    } else {
                        Some(SecretValue::new(tail.join(" ")))
                    }
                } else if let Some(pos) = tokens
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("password"))
                {
                    let next = tokens.get(pos + 1).copied();
                    if let Some(kind_tok) = next
                        && (kind_tok == "0"
                            || kind_tok == "5"
                            || kind_tok == "7"
                            || kind_tok.eq_ignore_ascii_case("ciphertext")
                            || kind_tok.eq_ignore_ascii_case("plaintext"))
                        && let Some(&hash_tok) = tokens.get(pos + 2)
                    {
                        password_kind = Some(format!("password {kind_tok}"));
                        Some(SecretValue::new(hash_tok))
                    } else if let Some(hash_tok) = next {
                        password_kind = Some("password".to_string());
                        Some(SecretValue::new(hash_tok))
                    } else {
                        None
                    }
                } else {
                    None
                };
            let ssh_key = find_kw_value(&tokens, "sshkey").map(str::to_string);
            if secret.is_none() && ssh_key.is_none() && role.is_none() && privilege.is_none() {
                continue;
            }
            let user = model
                .management_mut()
                .aaa
                .local_users
                .entry(username.clone())
                .or_insert_with(|| LocalUser {
                    username,
                    ..LocalUser::default()
                });
            if privilege.is_some() {
                user.privilege = privilege;
            }
            if role.is_some() {
                user.role = role;
            }
            if secret.is_some() {
                user.secret = secret;
                user.password_kind = password_kind;
            }
            if let Some(k) = ssh_key
                && !user.ssh_keys.contains(&k)
            {
                user.ssh_keys.push(k);
            }
            consumed.mark(top_id);
            continue;
        }
        // AOS-CX: `user <name> group <role> password ciphertext|plaintext <hash>`
        if tokens.len() == 7
            && tokens[0].eq_ignore_ascii_case("user")
            && tokens[2].eq_ignore_ascii_case("group")
            && tokens[4].eq_ignore_ascii_case("password")
        {
            let username = tokens[1].to_string();
            let role = Some(tokens[3].to_string());
            let password_kind = Some(format!("password {}", tokens[5]));
            let secret = Some(SecretValue::new(tokens[6]));
            let user = model
                .management_mut()
                .aaa
                .local_users
                .entry(username.clone())
                .or_insert_with(|| LocalUser {
                    username,
                    ..LocalUser::default()
                });
            user.role = role;
            user.password_kind = password_kind;
            user.secret = secret;
            consumed.mark(top_id);
            continue;
        }

        // --- Access Services (SSH, Telnet, Web, & Programmatic APIs) ---
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("ip")
            && tokens[1].eq_ignore_ascii_case("ssh")
            && tokens[2].eq_ignore_ascii_case("filetransfer")
        {
            let ssh = model
                .management_mut()
                .access
                .ssh
                .get_or_insert_with(|| SshServiceConfig {
                    enabled: true,
                    ..SshServiceConfig::default()
                });
            ssh.filetransfer = true;
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("telnet-server")
            && tokens[1].eq_ignore_ascii_case("listen")
        {
            model.management_mut().access.telnet_listen_mode = Some(tokens[2].to_string());
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 3
            && tokens[0].eq_ignore_ascii_case("web-management")
            && tokens[1].eq_ignore_ascii_case("listen")
        {
            model.management_mut().access.web_listen_mode = Some(tokens[2].to_string());
            consumed.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("web-management ssl") {
            model.management_mut().access.web_ssl = true;
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() == 2
            && tokens[0].eq_ignore_ascii_case("line")
            && (tokens[1].eq_ignore_ascii_case("console") || tokens[1].eq_ignore_ascii_case("vty"))
        {
            let cfg = LineAccessConfig {
                name: tokens[1].to_ascii_lowercase(),
                ..LineAccessConfig::default()
            };
            if tokens[1].eq_ignore_ascii_case("vty") {
                model.management_mut().access.vty_lines.push(cfg);
            } else {
                model.management_mut().access.console = Some(cfg);
            }
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 4
            && tokens[0].eq_ignore_ascii_case("ip")
            && tokens[1].eq_ignore_ascii_case("ssh")
        {
            let ssh = model
                .management_mut()
                .access
                .ssh
                .get_or_insert_with(|| SshServiceConfig {
                    enabled: true,
                    ..SshServiceConfig::default()
                });
            if tokens[2].eq_ignore_ascii_case("version") {
                ssh.version = tokens[3].parse::<u8>().ok();
                consumed.mark(top_id);
                continue;
            }
            if tokens[2].eq_ignore_ascii_case("source-interface") {
                ssh.source_iface = Some(tokens[3].to_string());
                consumed.mark(top_id);
                continue;
            }
            if tokens[2].eq_ignore_ascii_case("time-out") {
                ssh.idle_timeout_secs = tokens[3].parse::<u32>().ok();
                consumed.mark(top_id);
                continue;
            }
            if tokens[2].eq_ignore_ascii_case("listen") {
                ssh.listen_mode = Some(tokens[3].to_string());
                consumed.mark(top_id);
                continue;
            }
            if tokens[2].eq_ignore_ascii_case("authentication-retries") {
                ssh.auth_retries = tokens[3].parse::<u8>().ok();
                consumed.mark(top_id);
                continue;
            }
        }
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("ssh")
            && tokens[1].eq_ignore_ascii_case("server")
        {
            let ssh = model
                .management_mut()
                .access
                .ssh
                .get_or_insert_with(|| SshServiceConfig {
                    enabled: true,
                    ..SshServiceConfig::default()
                });
            if tokens[2].eq_ignore_ascii_case("v2") {
                ssh.version = Some(2);
                consumed.mark(top_id);
                continue;
            }
            if tokens[2].eq_ignore_ascii_case("vrf") && tokens.len() >= 4 {
                let vrf_name = tokens[3].to_string();
                let acl = find_kw_value(&tokens, "ipv4")
                    .or_else(|| find_kw_value(&tokens, "access-list"))
                    .map(str::to_string);
                ssh.vrf = Some(vrf_name.clone());
                if let Some(ref a) = acl {
                    ssh.acl_ipv4 = Some(a.clone());
                }
                record_ref(model, StructureKind::Vrf, &vrf_name, "ssh server vrf", line);
                if let Some(ref a) = acl {
                    record_ref(model, StructureKind::Ipv4Acl, a, "ssh server acl", line);
                }
                consumed.mark(top_id);
                continue;
            }
        }
        if line.eq_ignore_ascii_case("netconf-yang")
            || line.eq_ignore_ascii_case("netconf-yang agent ssh")
        {
            push_unique_api(
                model.management_mut(),
                ManagementApiConfig {
                    kind: ManagementApiKind::Netconf,
                    enabled: true,
                    port: Some(830),
                    vrf: None,
                    tls_profile: None,
                    acl: None,
                },
            );
            consumed.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("restconf") {
            push_unique_api(
                model.management_mut(),
                ManagementApiConfig {
                    kind: ManagementApiKind::Restconf,
                    enabled: true,
                    port: Some(443),
                    vrf: None,
                    tls_profile: None,
                    acl: None,
                },
            );
            consumed.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("ip http server") {
            push_unique_api(
                model.management_mut(),
                ManagementApiConfig {
                    kind: ManagementApiKind::Http,
                    enabled: true,
                    port: Some(80),
                    vrf: None,
                    tls_profile: None,
                    acl: None,
                },
            );
            consumed.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("ip http secure-server")
            || line.starts_with("https-server vrf ")
        {
            let vrf = find_kw_value(&tokens, "vrf").map(str::to_string);
            if let Some(ref v) = vrf {
                record_ref(model, StructureKind::Vrf, v, "https-server vrf", line);
            }
            push_unique_api(
                model.management_mut(),
                ManagementApiConfig {
                    kind: ManagementApiKind::Https,
                    enabled: true,
                    port: Some(443),
                    vrf,
                    tls_profile: None,
                    acl: None,
                },
            );
            consumed.mark(top_id);
            continue;
        }

        // --- Observability: Syslog ---
        if tokens.len() >= 2 && tokens[0].eq_ignore_ascii_case("logging") {
            if tokens[1].eq_ignore_ascii_case("source-interface") && tokens.len() >= 3 {
                model.management_mut().observability.syslog_source_iface =
                    Some(tokens[2].to_string());
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("buffered")
                && tokens.len() >= 3
                && let Ok(bytes) = tokens[2].parse::<u32>()
            {
                model.management_mut().observability.syslog_buffer_bytes = Some(bytes);
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("host") && tokens.len() >= 3 {
                let vrf = find_kw_value(&tokens, "vrf")
                    .or_else(|| find_kw_value(&tokens, "use-vrf"))
                    .map(str::to_string);
                let host = if tokens[2].eq_ignore_ascii_case("vrf") && tokens.len() >= 5 {
                    tokens[4]
                } else {
                    tokens[2]
                };
                let transport = find_kw_value(&tokens, "transport")
                    .or_else(|| find_kw_value(&tokens, "protocol"))
                    .map(str::to_string);
                let port = find_kw_value(&tokens, "port").and_then(|s| s.parse::<u16>().ok());
                let min_severity = find_kw_value(&tokens, "severity").map(str::to_string);
                if let Some(ref v) = vrf {
                    record_ref(model, StructureKind::Vrf, v, "logging host vrf", line);
                }
                push_unique_syslog(
                    model.management_mut(),
                    SyslogTarget {
                        host: host.to_string(),
                        vrf,
                        transport,
                        port,
                        facility: None,
                        min_severity,
                        source_iface: None,
                    },
                );
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("server") && tokens.len() >= 3 {
                let host = tokens[2];
                let vrf = find_kw_value(&tokens, "use-vrf")
                    .or_else(|| find_kw_value(&tokens, "vrf"))
                    .map(str::to_string);
                if let Some(ref v) = vrf {
                    record_ref(model, StructureKind::Vrf, v, "logging server vrf", line);
                }
                push_unique_syslog(
                    model.management_mut(),
                    SyslogTarget {
                        host: host.to_string(),
                        vrf,
                        transport: None,
                        port: find_kw_value(&tokens, "port").and_then(|s| s.parse::<u16>().ok()),
                        facility: find_kw_value(&tokens, "facility").map(str::to_string),
                        min_severity: None,
                        source_iface: None,
                    },
                );
                consumed.mark(top_id);
                continue;
            }
        }

        // --- Observability: SNMP (v2c + v3 USM) ---
        if line.eq_ignore_ascii_case("snmpv3 enable") {
            model.management_mut().observability.snmp.v3_enabled = true;
            consumed.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("snmpv3 only")
            || line.eq_ignore_ascii_case("snmp-server snmpv3-only")
        {
            model.management_mut().observability.snmp.v3_only = true;
            consumed.mark(top_id);
            continue;
        }
        // ProCurve: `snmpv3 user "<user>"` or AOS-CX: `snmpv3 user <user> auth <p> auth-pass ciphertext <k> [priv <p> priv-pass ciphertext <k>]`
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("snmpv3")
            && tokens[1].eq_ignore_ascii_case("user")
        {
            let username = strip_quotes(tokens[2]);
            let mut auth_protocol: Option<String> = None;
            let mut auth_secret: Option<SecretValue> = None;
            let mut priv_protocol: Option<String> = None;
            let mut priv_secret: Option<SecretValue> = None;
            let mut supported = true;
            let mut ti = 3;
            while ti < tokens.len() {
                if tokens[ti].eq_ignore_ascii_case("auth") && ti + 1 < tokens.len() {
                    auth_protocol = Some(tokens[ti + 1].to_ascii_lowercase());
                    ti += 2;
                    if tokens
                        .get(ti)
                        .is_some_and(|t| t.eq_ignore_ascii_case("auth-pass"))
                        && ti + 2 < tokens.len()
                    {
                        auth_secret = Some(SecretValue::new(tokens[ti + 2]));
                        ti += 3;
                    } else if ti < tokens.len() && !tokens[ti].eq_ignore_ascii_case("priv") {
                        auth_secret = Some(SecretValue::new(tokens[ti]));
                        ti += 1;
                    }
                } else if tokens[ti].eq_ignore_ascii_case("priv") && ti + 1 < tokens.len() {
                    priv_protocol = Some(tokens[ti + 1].to_ascii_lowercase());
                    ti += 2;
                    if tokens
                        .get(ti)
                        .is_some_and(|t| t.eq_ignore_ascii_case("priv-pass"))
                        && ti + 2 < tokens.len()
                    {
                        priv_secret = Some(SecretValue::new(tokens[ti + 2]));
                        ti += 3;
                    } else if ti < tokens.len() {
                        priv_secret = Some(SecretValue::new(tokens[ti]));
                        ti += 1;
                    }
                } else {
                    supported = false;
                    break;
                }
            }
            if supported {
                let users = &mut model.management_mut().observability.snmp.v3_users;
                if let Some(existing) = users.iter_mut().find(|u| u.username == username) {
                    if auth_protocol.is_some() {
                        existing.auth_protocol = auth_protocol;
                    }
                    if auth_secret.is_some() {
                        existing.auth_secret = auth_secret;
                    }
                    if priv_protocol.is_some() {
                        existing.priv_protocol = priv_protocol;
                    }
                    if priv_secret.is_some() {
                        existing.priv_secret = priv_secret;
                    }
                } else {
                    users.push(SnmpV3User {
                        username,
                        group: String::new(),
                        auth_protocol,
                        auth_secret,
                        priv_protocol,
                        priv_secret,
                        acl: None,
                        localized_key: false,
                    });
                }
                consumed.mark(top_id);
                continue;
            }
        }
        // ProCurve: `snmpv3 group <group> user "<user>" sec-model ver3`
        if tokens.len() >= 5
            && tokens[0].eq_ignore_ascii_case("snmpv3")
            && tokens[1].eq_ignore_ascii_case("group")
            && tokens[3].eq_ignore_ascii_case("user")
        {
            let group = tokens[2].to_string();
            let username = strip_quotes(tokens[4]);
            let users = &mut model.management_mut().observability.snmp.v3_users;
            if let Some(existing) = users.iter_mut().find(|u| u.username == username) {
                existing.group = group;
            } else {
                users.push(SnmpV3User {
                    username,
                    group,
                    ..SnmpV3User::default()
                });
            }
            consumed.mark(top_id);
            continue;
        }
        // AOS-CX: `crypto pki application <rest>`
        if let Some(rest) = line.strip_prefix("crypto pki application ") {
            let pki = model
                .management_mut()
                .pki
                .get_or_insert_with(|| Box::new(PkiConfig::default()));
            let app = rest.trim().to_string();
            if !pki.applications.contains(&app) {
                pki.applications.push(app);
            }
            consumed.mark(top_id);
            continue;
        }
        if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("snmp-server") {
            if tokens.len() == 3 && tokens[1].eq_ignore_ascii_case("vrf") {
                let vrf = tokens[2].to_string();
                record_ref(model, StructureKind::Vrf, &vrf, "snmp-server vrf", line);
                model.management_mut().observability.snmp.vrf = Some(vrf);
                consumed.mark(top_id);
                continue;
            }
            if tokens.len() == 3 && tokens[1].eq_ignore_ascii_case("listen") {
                model.management_mut().observability.snmp.listen_mode = Some(tokens[2].to_string());
                consumed.mark(top_id);
                continue;
            }
            if tokens.len() == 4
                && tokens[1].eq_ignore_ascii_case("engineID")
                && tokens[2].eq_ignore_ascii_case("local")
            {
                model.management_mut().observability.snmp.engine_id = Some(tokens[3].to_string());
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("location") {
                model.management_mut().observability.snmp.location = Some(tokens[2..].join(" "));
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("contact") {
                model.management_mut().observability.snmp.contact = Some(tokens[2..].join(" "));
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("source-interface") {
                if let Some(&iface) = tokens.last() {
                    model.management_mut().observability.snmp.source_iface =
                        Some(iface.to_string());
                    consumed.mark(top_id);
                    continue;
                }
            }
            if tokens[1].eq_ignore_ascii_case("community") {
                let comm = tokens[2];
                let mode = tokens
                    .get(3)
                    .map_or_else(|| "ro".to_string(), |m| m.to_ascii_lowercase());
                let acl = tokens.get(4).map(|a| (*a).to_string());
                if let Some(ref a) = acl {
                    record_ref(model, StructureKind::Ipv4Acl, a, "snmp community acl", line);
                }
                model
                    .management_mut()
                    .observability
                    .snmp
                    .communities
                    .push(SnmpCommunity {
                        community: SecretValue::new(comm),
                        access_mode: mode,
                        client_filter: acl,
                    });
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("view") && tokens.len() >= 5 {
                let name = tokens[2].to_string();
                let oid_subtree = tokens[3].to_string();
                let included = !tokens[4].eq_ignore_ascii_case("excluded");
                model
                    .management_mut()
                    .observability
                    .snmp
                    .v3_views
                    .push(SnmpV3View {
                        name,
                        oid_subtree,
                        included,
                    });
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("group") && tokens.len() >= 5 {
                let name = tokens[2].to_string();
                let sec_tok = if tokens[3].eq_ignore_ascii_case("v3") {
                    tokens[4]
                } else {
                    tokens[3]
                };
                let security_level = parse_snmp_sec_level(sec_tok);
                let read_view = find_kw_value(&tokens, "read").map(str::to_string);
                let write_view = find_kw_value(&tokens, "write").map(str::to_string);
                let acl = find_kw_value(&tokens, "access").map(str::to_string);
                if let Some(ref a) = acl {
                    record_ref(
                        model,
                        StructureKind::Ipv4Acl,
                        a,
                        "snmp-server group acl",
                        line,
                    );
                }
                model
                    .management_mut()
                    .observability
                    .snmp
                    .v3_groups
                    .push(SnmpV3Group {
                        name,
                        security_level,
                        read_view,
                        write_view,
                        acl,
                    });
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("user") && tokens.len() >= 4 {
                let username = tokens[2].to_string();
                let group = tokens[3].to_string();
                let localized_key = tokens
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("localizedkey"));
                let (auth_protocol, auth_secret) = tokens
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("auth"))
                    .map_or((None, None), |pos| {
                        let proto = tokens.get(pos + 1).map(|s| (*s).to_ascii_lowercase());
                        let sec = tokens.get(pos + 2).map(|s| SecretValue::new(*s));
                        (proto, sec)
                    });
                let (priv_protocol, priv_secret) = tokens
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("priv"))
                    .map_or((None, None), |pos| {
                        let proto = tokens.get(pos + 1).map(|s| (*s).to_ascii_lowercase());
                        // Handle both `priv aes 128 <key>` and `priv aes128 <key>`.
                        let (full_proto, sec_idx) = if let (Some(p), Some(&next)) =
                            (proto.as_deref(), tokens.get(pos + 2))
                            && p == "aes"
                            && (next == "128" || next == "192" || next == "256")
                        {
                            (Some(format!("aes{next}")), pos + 3)
                        } else {
                            (proto, pos + 2)
                        };
                        let sec = tokens.get(sec_idx).map(|s| SecretValue::new(*s));
                        (full_proto, sec)
                    });
                let acl = find_kw_value(&tokens, "access").map(str::to_string);
                if let Some(ref a) = acl {
                    record_ref(
                        model,
                        StructureKind::Ipv4Acl,
                        a,
                        "snmp-server user acl",
                        line,
                    );
                }
                model
                    .management_mut()
                    .observability
                    .snmp
                    .v3_users
                    .push(SnmpV3User {
                        username,
                        group,
                        auth_protocol,
                        auth_secret,
                        priv_protocol,
                        priv_secret,
                        acl,
                        localized_key,
                    });
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("host") && tokens.len() >= 4 {
                let host = tokens[2].to_string();
                let vrf = find_kw_value(&tokens, "vrf")
                    .or_else(|| find_kw_value(&tokens, "use-vrf"))
                    .map(str::to_string);
                let version = find_kw_value(&tokens, "version")
                    .unwrap_or("2c")
                    .to_string();
                let credential = tokens.last().map(|s| SecretValue::new(*s));
                if let Some(ref v) = vrf {
                    record_ref(model, StructureKind::Vrf, v, "snmp-server host vrf", line);
                }
                model
                    .management_mut()
                    .observability
                    .snmp
                    .trap_hosts
                    .push(SnmpTrapHost {
                        host,
                        version,
                        vrf,
                        credential,
                    });
                consumed.mark(top_id);
                continue;
            }
        }

        // --- Observability: sFlow top-level lines (EOS / AOS-CX / FastIron / ProCurve) ---
        if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("sflow") {
            if (tokens[1].eq_ignore_ascii_case("destination")
                || tokens[1].eq_ignore_ascii_case("collector"))
                && tokens.len() >= 3
            {
                let dest = tokens[2].to_string();
                let port = tokens
                    .get(3)
                    .and_then(|s| s.parse::<u16>().ok())
                    .or_else(|| find_kw_value(&tokens, "port").and_then(|s| s.parse::<u16>().ok()));
                let vrf = find_kw_value(&tokens, "vrf").map(str::to_string);
                if let Some(ref v) = vrf {
                    record_ref(model, StructureKind::Vrf, v, "sflow destination vrf", line);
                }
                model
                    .management_mut()
                    .observability
                    .flow_exporters
                    .push(FlowExporterConfig {
                        name: format!("sflow-{dest}"),
                        protocol: FlowExportProtocol::Sflow,
                        destination: dest,
                        port,
                        vrf,
                        source_iface: None,
                        sampling_rate: None,
                    });
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("sample") && tokens.len() >= 3 {
                if let Ok(rate) = tokens[2].parse::<u32>()
                    && let Some(exp) = model
                        .management_mut()
                        .observability
                        .flow_exporters
                        .iter_mut()
                        .find(|e| e.protocol == FlowExportProtocol::Sflow)
                {
                    exp.sampling_rate = Some(rate);
                }
                consumed.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("source-interface") && tokens.len() >= 3 {
                if let Some(exp) = model
                    .management_mut()
                    .observability
                    .flow_exporters
                    .iter_mut()
                    .find(|e| e.protocol == FlowExportProtocol::Sflow)
                {
                    exp.source_iface = Some(tokens[2].to_string());
                }
                consumed.mark(top_id);
                continue;
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn lower_cisco_branch_stanza(
    tree: &Tree,
    top_id: NodeId,
    line: &str,
    tokens: &[&str],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    // 1. `line vty <range>` / `line con <range>` / `line console <range>` / `line aux <range>`
    if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("line") {
        let is_vty = tokens[1].eq_ignore_ascii_case("vty") || tokens[1].eq_ignore_ascii_case("aux");
        let is_con =
            tokens[1].eq_ignore_ascii_case("con") || tokens[1].eq_ignore_ascii_case("console");
        if is_vty || is_con {
            let mut cfg = LineAccessConfig {
                name: tokens[1..].join(" "),
                ..LineAccessConfig::default()
            };
            let mut all_consumed = true;
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                let ctoks: Vec<&str> = ctext.split_whitespace().collect();
                if ctoks.len() >= 3
                    && ctoks[0].eq_ignore_ascii_case("transport")
                    && ctoks[1].eq_ignore_ascii_case("input")
                {
                    cfg.transport_input = ctoks[2..]
                        .iter()
                        .map(|s| (*s).to_ascii_lowercase())
                        .collect();
                    consumed.mark(cid);
                } else if ctoks.len() >= 3
                    && ctoks[0].eq_ignore_ascii_case("transport")
                    && ctoks[1].eq_ignore_ascii_case("output")
                {
                    cfg.transport_output = ctoks[2..]
                        .iter()
                        .map(|s| (*s).to_ascii_lowercase())
                        .collect();
                    consumed.mark(cid);
                } else if ctext.eq_ignore_ascii_case("logging synchronous") {
                    cfg.logging_synchronous = true;
                    consumed.mark(cid);
                } else if ctoks.len() == 2
                    && ctoks[0].eq_ignore_ascii_case("stopbits")
                    && let Ok(sb) = ctoks[1].parse::<u8>()
                {
                    cfg.stopbits = Some(sb);
                    consumed.mark(cid);
                } else if ctoks.len() >= 3 && ctoks[0].eq_ignore_ascii_case("access-class") {
                    cfg.acl_in_v4 = Some(ctoks[1].to_string());
                    if ctoks.iter().any(|t| t.eq_ignore_ascii_case("vrf-also")) {
                        cfg.vrf = Some("vrf-also".to_string());
                    }
                    record_ref(
                        model,
                        StructureKind::Ipv4Acl,
                        ctoks[1],
                        "line access-class",
                        ctext,
                    );
                    consumed.mark(cid);
                } else if ctoks.len() >= 4
                    && ctoks[0].eq_ignore_ascii_case("ipv6")
                    && ctoks[1].eq_ignore_ascii_case("access-class")
                {
                    cfg.acl_in_v6 = Some(ctoks[2].to_string());
                    consumed.mark(cid);
                } else if ctoks.len() >= 3
                    && ctoks[0].eq_ignore_ascii_case("login")
                    && ctoks[1].eq_ignore_ascii_case("authentication")
                {
                    cfg.login_authentication = Some(ctoks[2].to_string());
                    consumed.mark(cid);
                } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("exec-timeout") {
                    let mins = ctoks[1].parse::<u32>().unwrap_or(0);
                    let secs = ctoks
                        .get(2)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0);
                    cfg.exec_timeout_secs = Some(mins.saturating_mul(60).saturating_add(secs));
                    consumed.mark(cid);
                } else {
                    all_consumed = false;
                }
            }
            if is_vty {
                model.management_mut().access.vty_lines.push(cfg);
            } else {
                model.management_mut().access.console = Some(cfg);
            }
            if all_consumed {
                consumed.mark(top_id);
            }
            return true;
        }
    }

    // 2. `aaa group server tacacs+|tacacs|radius <name>`
    if tokens.len() >= 5
        && tokens[0].eq_ignore_ascii_case("aaa")
        && tokens[1].eq_ignore_ascii_case("group")
        && tokens[2].eq_ignore_ascii_case("server")
    {
        let proto = if tokens[3].eq_ignore_ascii_case("tacacs+")
            || tokens[3].eq_ignore_ascii_case("tacacs")
        {
            AaaGroupProtocol::TacacsPlus
        } else if tokens[3].eq_ignore_ascii_case("radius") {
            AaaGroupProtocol::Radius
        } else {
            return false;
        };
        let group_name = tokens[4].to_string();
        let mut vrf_refs = Vec::new();
        let mut all_consumed = true;
        let grp = upsert_aaa_group(model.management_mut(), &group_name, proto);
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 2
                && (ctoks[0].eq_ignore_ascii_case("server")
                    || ctoks[0].eq_ignore_ascii_case("server-private"))
            {
                let host = ctoks[1].to_string();
                let vrf = find_kw_value(&ctoks, "vrf").map(str::to_string);
                let key = find_kw_value(&ctoks, "key").map(SecretValue::new);
                let priority =
                    find_kw_value(&ctoks, "priority").and_then(|s| s.parse::<u32>().ok());
                if let Some(ref v) = vrf {
                    grp.vrf = Some(v.clone());
                    vrf_refs.push((v.clone(), ctext.to_string()));
                }
                if !grp.servers.iter().any(|s| s.host == host) {
                    grp.servers.push(AaaGroupMember {
                        host,
                        key,
                        priority,
                        ..AaaGroupMember::default()
                    });
                }
                consumed.mark(cid);
            } else if ctoks.len() >= 3
                && ctoks[0].eq_ignore_ascii_case("ip")
                && ctoks[1].eq_ignore_ascii_case("vrf")
                && ctoks[2].eq_ignore_ascii_case("forwarding")
                && ctoks.len() >= 4
            {
                grp.vrf = Some(ctoks[3].to_string());
                vrf_refs.push((ctoks[3].to_string(), ctext.to_string()));
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("use-vrf") {
                grp.vrf = Some(ctoks[1].to_string());
                vrf_refs.push((ctoks[1].to_string(), ctext.to_string()));
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("source-interface") {
                grp.source_iface = Some(ctoks[1].to_string());
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        }
        for (v, ctext) in vrf_refs {
            record_ref(
                model,
                StructureKind::Vrf,
                &v,
                "aaa group server vrf",
                &ctext,
            );
        }
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 3. `control-plane` (CoPP)
    if line.eq_ignore_ascii_case("control-plane") {
        let mut all_consumed = true;
        let mut acl_refs = Vec::new();
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 3 && ctoks[0].eq_ignore_ascii_case("service-policy") {
                if ctoks[1].eq_ignore_ascii_case("input") {
                    model.management_mut().copp.service_policy_in = Some(ctoks[2].to_string());
                    consumed.mark(cid);
                } else if ctoks[1].eq_ignore_ascii_case("output") {
                    model.management_mut().copp.service_policy_out = Some(ctoks[2].to_string());
                    consumed.mark(cid);
                } else {
                    all_consumed = false;
                }
            } else if ctoks.len() >= 4
                && ctoks[0].eq_ignore_ascii_case("ip")
                && ctoks[1].eq_ignore_ascii_case("access-group")
            {
                model.management_mut().copp.host_protect_acl_v4 = Some(ctoks[2].to_string());
                acl_refs.push((ctoks[2].to_string(), ctext.to_string()));
                consumed.mark(cid);
            } else if ctoks.len() >= 4
                && ctoks[0].eq_ignore_ascii_case("ipv6")
                && ctoks[1].eq_ignore_ascii_case("access-group")
            {
                model.management_mut().copp.host_protect_acl_v6 = Some(ctoks[2].to_string());
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        }
        for (a, ctext) in acl_refs {
            record_ref(
                model,
                StructureKind::Ipv4Acl,
                &a,
                "control-plane acl",
                &ctext,
            );
        }
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 4. `flow exporter <name>` (IOS / NX-OS / XR NetFlow/IPFIX)
    if tokens.len() >= 3
        && tokens[0].eq_ignore_ascii_case("flow")
        && tokens[1].eq_ignore_ascii_case("exporter")
    {
        let name = tokens[2].to_string();
        let mut exp = FlowExporterConfig {
            name,
            protocol: FlowExportProtocol::NetFlowV9,
            destination: String::new(),
            port: None,
            vrf: None,
            source_iface: None,
            sampling_rate: None,
        };
        let mut all_consumed = true;
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("destination") {
                exp.destination = ctoks[1].to_string();
                if let Some(v) =
                    find_kw_value(&ctoks, "vrf").or_else(|| find_kw_value(&ctoks, "use-vrf"))
                {
                    exp.vrf = Some(v.to_string());
                }
                consumed.mark(cid);
            } else if ctoks.len() >= 3
                && ctoks[0].eq_ignore_ascii_case("transport")
                && ctoks[1].eq_ignore_ascii_case("udp")
            {
                exp.port = ctoks[2].parse::<u16>().ok();
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("source") {
                exp.source_iface = Some(ctoks[1].to_string());
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("export-protocol") {
                if ctoks[1].eq_ignore_ascii_case("ipfix") {
                    exp.protocol = FlowExportProtocol::Ipfix;
                } else {
                    exp.protocol = FlowExportProtocol::NetFlowV9;
                }
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("version") {
                if ctoks[1] == "10" {
                    exp.protocol = FlowExportProtocol::Ipfix;
                }
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        }
        if let Some(ref v) = exp.vrf {
            record_ref(model, StructureKind::Vrf, v, "flow exporter vrf", line);
        }
        model
            .management_mut()
            .observability
            .flow_exporters
            .push(exp);
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 5. `management api gnmi` / `management api http-commands` / `grpc`
    if line.eq_ignore_ascii_case("management api gnmi") || line.eq_ignore_ascii_case("grpc") {
        let mut api = ManagementApiConfig {
            kind: ManagementApiKind::Gnmi,
            enabled: true,
            port: None,
            vrf: None,
            tls_profile: None,
            acl: None,
        };
        let mut all_consumed = true;
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("port") {
                api.port = ctoks[1].parse::<u16>().ok();
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("vrf") {
                api.vrf = Some(ctoks[1].to_string());
                consumed.mark(cid);
            } else if ctoks.len() >= 3
                && ctoks[0].eq_ignore_ascii_case("transport")
                && ctoks[1].eq_ignore_ascii_case("grpc")
            {
                // EOS `transport grpc default` sub-stanza
                for gcid in tree.arena[cid].children.iter() {
                    let gtext = tree.arena[gcid].text.trim();
                    let gtoks: Vec<&str> = gtext.split_whitespace().collect();
                    if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("vrf") {
                        api.vrf = Some(gtoks[1].to_string());
                        consumed.mark(gcid);
                    } else if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("port") {
                        api.port = gtoks[1].parse::<u16>().ok();
                        consumed.mark(gcid);
                    } else if gtoks.len() >= 3
                        && gtoks[0].eq_ignore_ascii_case("ssl")
                        && gtoks[1].eq_ignore_ascii_case("profile")
                    {
                        api.tls_profile = Some(gtoks[2].to_string());
                        consumed.mark(gcid);
                    } else {
                        all_consumed = false;
                    }
                }
                if all_consumed {
                    consumed.mark(cid);
                }
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("tls-cipher")
                || ctext.eq_ignore_ascii_case("no shutdown")
                || ctext.eq_ignore_ascii_case("tls")
            {
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        }
        if let Some(ref v) = api.vrf {
            record_ref(model, StructureKind::Vrf, v, "gnmi api vrf", line);
        }
        push_unique_api(model.management_mut(), api);
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    if line.eq_ignore_ascii_case("management api http-commands") {
        let mut api = ManagementApiConfig {
            kind: ManagementApiKind::Https,
            enabled: true,
            port: Some(443),
            vrf: None,
            tls_profile: None,
            acl: None,
        };
        let mut all_consumed = true;
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctext.eq_ignore_ascii_case("no shutdown") {
                api.enabled = true;
                consumed.mark(cid);
            } else if ctext.eq_ignore_ascii_case("shutdown") {
                api.enabled = false;
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("vrf") {
                api.vrf = Some(ctoks[1].to_string());
                for gcid in tree.arena[cid].children.iter() {
                    consumed.mark(gcid);
                }
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("protocol") {
                if ctoks[1].eq_ignore_ascii_case("http") {
                    api.kind = ManagementApiKind::Http;
                }
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        }
        if let Some(ref v) = api.vrf {
            record_ref(model, StructureKind::Vrf, v, "http-commands vrf", line);
        }
        push_unique_api(model.management_mut(), api);
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 6. `telemetry model-driven` (IOS-XR)
    if line.eq_ignore_ascii_case("telemetry model-driven") {
        let mut all_consumed = true;
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("subscription") {
                let sub_name = ctoks[1].to_string();
                let mut sensor_paths = Vec::new();
                let mut destination = None;
                let mut interval = None;
                for gcid in tree.arena[cid].children.iter() {
                    let gtext = tree.arena[gcid].text.trim();
                    let gtoks: Vec<&str> = gtext.split_whitespace().collect();
                    if let Some(ms) =
                        find_kw_value(&gtoks, "sample-interval").and_then(|s| s.parse::<u64>().ok())
                    {
                        interval = Some(ms);
                    }
                    if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("sensor-path") {
                        sensor_paths.push(gtoks[1].to_string());
                    }
                    if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("destination") {
                        destination = Some(gtoks[1].to_string());
                    }
                    consumed.mark(gcid);
                }
                model
                    .management_mut()
                    .observability
                    .telemetry_subscriptions
                    .push(TelemetrySubscription {
                        name: sub_name,
                        sensor_paths,
                        destination,
                        vrf: None,
                        sample_interval_ms: interval,
                        encoding: Some("gpbkv".to_string()),
                    });
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("sensor-group") {
                let mut sg = TelemetrySensorGroup {
                    name: ctoks[1].to_string(),
                    sensor_paths: Vec::new(),
                };
                let mut sg_all = true;
                for gcid in tree.arena[cid].children.iter() {
                    let gtext = tree.arena[gcid].text.trim();
                    let gtoks: Vec<&str> = gtext.split_whitespace().collect();
                    if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("sensor-path") {
                        sg.sensor_paths.push(gtoks[1..].join(" "));
                        consumed.mark(gcid);
                    } else {
                        sg_all = false;
                        all_consumed = false;
                    }
                }
                model
                    .management_mut()
                    .observability
                    .telemetry_sensor_groups
                    .push(sg);
                if sg_all {
                    consumed.mark(cid);
                }
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("destination-group") {
                let mut dg = TelemetryDestinationGroup {
                    name: ctoks[1].to_string(),
                    ..TelemetryDestinationGroup::default()
                };
                let mut dg_all = true;
                for gcid in tree.arena[cid].children.iter() {
                    let gtext = tree.arena[gcid].text.trim();
                    let gtoks: Vec<&str> = gtext.split_whitespace().collect();
                    if gtoks.len() >= 3 && gtoks[0].eq_ignore_ascii_case("address-family") {
                        dg.address_family = Some(gtoks[1].to_ascii_lowercase());
                        dg.address = Some(gtoks[2].to_string());
                        dg.port = find_kw_value(&gtoks, "port").and_then(|s| s.parse::<u16>().ok());
                        let mut af_all = true;
                        for af_cid in tree.arena[gcid].children.iter() {
                            let af_line = tree.arena[af_cid].text.trim();
                            let af_toks: Vec<&str> = af_line.split_whitespace().collect();
                            if af_toks.len() >= 2 && af_toks[0].eq_ignore_ascii_case("encoding") {
                                dg.encoding = Some(af_toks[1].to_string());
                                consumed.mark(af_cid);
                            } else if af_toks.len() >= 2
                                && af_toks[0].eq_ignore_ascii_case("protocol")
                            {
                                dg.protocol = Some(af_toks[1..].join(" "));
                                consumed.mark(af_cid);
                            } else {
                                af_all = false;
                                dg_all = false;
                                all_consumed = false;
                            }
                        }
                        if af_all {
                            consumed.mark(gcid);
                        }
                    } else {
                        dg_all = false;
                        all_consumed = false;
                    }
                }
                model
                    .management_mut()
                    .observability
                    .telemetry_destination_groups
                    .push(dg);
                if dg_all {
                    consumed.mark(cid);
                }
            } else {
                all_consumed = false;
            }
        }
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 7. `ntp` branch stanza (IOS-XR / FastIron)
    if line.eq_ignore_ascii_case("ntp") {
        let mut all_consumed = true;
        let mut any_server = false;
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("server") {
                let vrf = find_kw_value(&ctoks, "vrf").map(str::to_string);
                let source_iface = find_kw_value(&ctoks, "source").map(str::to_string);
                let key_id = find_kw_value(&ctoks, "key").and_then(|s| s.parse::<u32>().ok());
                let prefer = ctoks.iter().any(|t| t.eq_ignore_ascii_case("prefer"));
                let addr = if ctoks[1].eq_ignore_ascii_case("vrf") && ctoks.len() >= 4 {
                    ctoks[3]
                } else {
                    ctoks[1]
                };
                if let Some(ref v) = vrf {
                    record_ref(model, StructureKind::Vrf, v, "ntp server vrf", ctext);
                }
                push_unique_ntp(
                    model.management_mut(),
                    NtpServerEntry {
                        address: addr.to_string(),
                        vrf,
                        source_iface,
                        prefer,
                        key_id,
                    },
                );
                any_server = true;
                consumed.mark(cid);
            } else {
                all_consumed = false;
            }
        }
        if any_server {
            model.management_mut().time_and_naming.ntp_block_syntax = true;
        }
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 8. `management ssh` (Arista EOS)
    if line.eq_ignore_ascii_case("management ssh") {
        let mut all_consumed = true;
        let mut vrf_refs = Vec::new();
        {
            let ssh = model
                .management_mut()
                .access
                .ssh
                .get_or_insert_with(|| SshServiceConfig {
                    enabled: true,
                    ..SshServiceConfig::default()
                });
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                let ctoks: Vec<&str> = ctext.split_whitespace().collect();
                if ctoks.len() == 2
                    && ctoks[0].eq_ignore_ascii_case("idle-timeout")
                    && let Ok(t) = ctoks[1].parse::<u32>()
                {
                    ssh.idle_timeout_secs = Some(t);
                    consumed.mark(cid);
                } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("key-exchange") {
                    ssh.kex = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
                    consumed.mark(cid);
                } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("mac") {
                    ssh.macs = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
                    consumed.mark(cid);
                } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("cipher") {
                    ssh.ciphers = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
                    consumed.mark(cid);
                } else if ctext.eq_ignore_ascii_case("shutdown") {
                    ssh.enabled = false;
                    consumed.mark(cid);
                } else if ctext.eq_ignore_ascii_case("no shutdown") {
                    ssh.enabled = true;
                    consumed.mark(cid);
                } else if ctoks.len() == 2 && ctoks[0].eq_ignore_ascii_case("vrf") {
                    let vname = ctoks[1].to_string();
                    let mut v_enabled = true;
                    let mut v_all = true;
                    for gcid in tree.arena[cid].children.iter() {
                        let gtext = tree.arena[gcid].text.trim();
                        if gtext.eq_ignore_ascii_case("no shutdown") {
                            v_enabled = true;
                            consumed.mark(gcid);
                        } else if gtext.eq_ignore_ascii_case("shutdown") {
                            v_enabled = false;
                            consumed.mark(gcid);
                        } else {
                            v_all = false;
                            all_consumed = false;
                        }
                    }
                    vrf_refs.push((vname.clone(), ctext.to_string()));
                    if !ssh.vrf_overrides.iter().any(|(v, _)| v == &vname) {
                        ssh.vrf_overrides.push((vname, v_enabled));
                    }
                    if v_all {
                        consumed.mark(cid);
                    }
                } else {
                    all_consumed = false;
                }
            }
        }
        for (v, ctext) in vrf_refs {
            record_ref(model, StructureKind::Vrf, &v, "management ssh vrf", &ctext);
        }
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 9. `management security` (Arista EOS TLS/SSL profiles)
    if line.eq_ignore_ascii_case("management security") {
        let mut all_consumed = true;
        let mut profiles: Vec<TlsSslProfile> = Vec::new();
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 3
                && ctoks[0].eq_ignore_ascii_case("ssl")
                && ctoks[1].eq_ignore_ascii_case("profile")
            {
                let mut prof = TlsSslProfile {
                    name: ctoks[2].to_string(),
                    ..TlsSslProfile::default()
                };
                let mut p_all = true;
                for gcid in tree.arena[cid].children.iter() {
                    let gtext = tree.arena[gcid].text.trim();
                    let gtoks: Vec<&str> = gtext.split_whitespace().collect();
                    if gtoks.len() >= 3
                        && gtoks[0].eq_ignore_ascii_case("tls")
                        && gtoks[1].eq_ignore_ascii_case("versions")
                    {
                        prof.tls_versions = gtoks[2..].iter().map(|s| (*s).to_string()).collect();
                        consumed.mark(gcid);
                    } else if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("cipher-list") {
                        prof.cipher_list = Some(gtoks[1..].join(" "));
                        consumed.mark(gcid);
                    } else if gtoks.len() >= 4
                        && gtoks[0].eq_ignore_ascii_case("certificate")
                        && gtoks[2].eq_ignore_ascii_case("key")
                    {
                        prof.certificate = Some(gtoks[1].to_string());
                        prof.key_file = Some(gtoks[3].to_string());
                        consumed.mark(gcid);
                    } else {
                        p_all = false;
                        all_consumed = false;
                    }
                }
                profiles.push(prof);
                if p_all {
                    consumed.mark(cid);
                }
            } else {
                all_consumed = false;
            }
        }
        if !profiles.is_empty() {
            let pki = model
                .management_mut()
                .pki
                .get_or_insert_with(|| Box::new(PkiConfig::default()));
            pki.ssl_profiles.extend(profiles);
        }
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    // 10. `crypto pki trustpoint|ta-profile|certificate chain` (IOS / AOS-CX)
    if tokens.len() >= 4
        && tokens[0].eq_ignore_ascii_case("crypto")
        && tokens[1].eq_ignore_ascii_case("pki")
    {
        let (kind, name) = if tokens[2].eq_ignore_ascii_case("trustpoint") {
            ("trustpoint", tokens[3..].join(" "))
        } else if tokens[2].eq_ignore_ascii_case("ta-profile") {
            ("ta-profile", tokens[3..].join(" "))
        } else if tokens.len() >= 5
            && tokens[2].eq_ignore_ascii_case("certificate")
            && tokens[3].eq_ignore_ascii_case("chain")
        {
            ("certificate-chain", tokens[4..].join(" "))
        } else {
            return false;
        };
        let mut tp = PkiTrustpoint {
            name,
            kind: kind.to_string(),
            ..PkiTrustpoint::default()
        };
        let mut all_consumed = true;
        let mut vrf_ref: Option<(String, String)> = None;
        for cid in tree.arena[top_id].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("enrollment") {
                tp.enrollment = Some(ctoks[1..].join(" "));
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("subject-name") {
                tp.subject_name = Some(ctoks[1..].join(" "));
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("revocation-check") {
                tp.revocation_check = Some(ctoks[1..].join(" "));
                consumed.mark(cid);
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("rsakeypair") {
                tp.rsakeypair = Some(ctoks[1..].join(" "));
                consumed.mark(cid);
            } else if ctoks.len() >= 3
                && ctoks[0].eq_ignore_ascii_case("ocsp")
                && ctoks[1].eq_ignore_ascii_case("enforcement-level")
            {
                tp.ocsp_enforcement = Some(ctoks[2].to_string());
                consumed.mark(cid);
            } else if ctoks.len() >= 3
                && ctoks[0].eq_ignore_ascii_case("ocsp")
                && ctoks[1].eq_ignore_ascii_case("vrf")
            {
                tp.ocsp_vrf = Some(ctoks[2].to_string());
                vrf_ref = Some((ctoks[2].to_string(), ctext.to_string()));
                consumed.mark(cid);
            } else if ctext.eq_ignore_ascii_case("ta-certificate")
                || ctext.starts_with("certificate ca ")
                || ctext.starts_with("certificate self-signed ")
            {
                // Public CA / TA certificate block (never private keys).
                let has_private = tree.arena[cid].children.iter().any(|gcid| {
                    let gt = tree.arena[gcid].text.to_ascii_lowercase();
                    gt.contains("private key")
                        || gt.contains("password")
                        || gt.contains("passphrase")
                });
                if has_private {
                    all_consumed = false;
                } else {
                    tp.certificate_lines.push(ctext.to_string());
                    for gcid in tree.arena[cid].children.iter() {
                        let gtext = tree.arena[gcid].text.trim();
                        tp.certificate_lines.push(format!("  {gtext}"));
                        consumed.mark(gcid);
                    }
                    consumed.mark(cid);
                }
            } else {
                all_consumed = false;
            }
        }
        if let Some((v, ctext)) = vrf_ref {
            record_ref(model, StructureKind::Vrf, &v, "crypto pki ocsp vrf", &ctext);
        }
        let pki = model
            .management_mut()
            .pki
            .get_or_insert_with(|| Box::new(PkiConfig::default()));
        pki.trustpoints.push(tp);
        if all_consumed {
            consumed.mark(top_id);
        }
        return true;
    }

    false
}

#[allow(clippy::too_many_lines)]
fn emit_cisco_style_management(
    platform: Platform,
    mgmt: &ManagementConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    // Identity
    if let Some(ref dom) = mgmt.identity.domain_name {
        let cmd = match platform {
            Platform::CiscoXr => format!("domain name {dom}"),
            _ => format!("ip domain-name {dom}"),
        };
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for dom in &mgmt.identity.domain_search {
        let cmd = match platform {
            Platform::CiscoXr => format!("domain list {dom}"),
            _ => format!("ip domain-list {dom}"),
        };
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    if let Some(ref tz) = mgmt.identity.timezone {
        tree.add_child(tree.root, &format!("clock timezone {tz}"), false, false)?;
    }
    if let Some(ref b) = mgmt.identity.login_banner {
        tree.add_child(tree.root, &format!("banner login {b}"), false, false)?;
    }
    if let Some(ref b) = mgmt.identity.motd_banner {
        tree.add_child(tree.root, &format!("banner motd {b}"), false, false)?;
    }

    // Time & Naming
    if let Some(ref src) = mgmt.time_and_naming.ntp_source_iface {
        tree.add_child(tree.root, &format!("ntp source {src}"), false, false)?;
    }
    for (key_id, secret) in &mgmt.time_and_naming.ntp_keys {
        tree.add_child(
            tree.root,
            &format!("ntp authentication-key {key_id} md5 {}", secret.reveal()),
            false,
            false,
        )?;
    }
    if mgmt.time_and_naming.ntp_block_syntax && !mgmt.time_and_naming.ntp_servers.is_empty() {
        let nid = tree.add_child(tree.root, "ntp", false, false)?;
        for ntp in &mgmt.time_and_naming.ntp_servers {
            let mut cmd = String::from("server");
            if let Some(ref v) = ntp.vrf {
                cmd.push_str(&format!(" vrf {v}"));
            }
            cmd.push_str(&format!(" {}", ntp.address));
            if ntp.prefer {
                cmd.push_str(" prefer");
            }
            if let Some(kid) = ntp.key_id {
                cmd.push_str(&format!(" key {kid}"));
            }
            if let Some(ref src) = ntp.source_iface {
                cmd.push_str(&format!(" source {src}"));
            }
            tree.add_child(nid, &cmd, false, false)?;
        }
    } else {
        for ntp in &mgmt.time_and_naming.ntp_servers {
            let mut cmd = String::from("ntp server");
            if platform == Platform::CiscoNxos {
                cmd.push_str(&format!(" {}", ntp.address));
                if let Some(ref v) = ntp.vrf {
                    cmd.push_str(&format!(" use-vrf {v}"));
                }
            } else {
                if let Some(ref v) = ntp.vrf {
                    cmd.push_str(&format!(" vrf {v}"));
                }
                cmd.push_str(&format!(" {}", ntp.address));
            }
            if ntp.prefer {
                cmd.push_str(" prefer");
            }
            if let Some(kid) = ntp.key_id {
                cmd.push_str(&format!(" key {kid}"));
            }
            if let Some(ref src) = ntp.source_iface {
                cmd.push_str(&format!(" source {src}"));
            }
            tree.add_child(tree.root, &cmd, false, false)?;
        }
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        let cmd = match (&dns.vrf, platform) {
            (Some(v), Platform::CiscoXr) => format!("domain name-server vrf {v} {}", dns.address),
            (None, Platform::CiscoXr) => format!("domain name-server {}", dns.address),
            (Some(v), _) => format!("ip name-server vrf {v} {}", dns.address),
            (None, _) => format!("ip name-server {}", dns.address),
        };
        tree.add_child(tree.root, &cmd, false, false)?;
    }

    // AAA
    if let Some(t) = mgmt.aaa.tacacs_timeout_secs {
        tree.add_child(
            tree.root,
            &format!("tacacs-server timeout {t}"),
            false,
            false,
        )?;
    }
    if let Some(d) = mgmt.aaa.tacacs_deadtime_mins {
        tree.add_child(
            tree.root,
            &format!("tacacs-server deadtime {d}"),
            false,
            false,
        )?;
    }
    if let Some(ref k) = mgmt.aaa.tacacs_global_key {
        let cmd = match &mgmt.aaa.tacacs_global_key_type {
            Some(kt) => format!("tacacs-server key {kt} {}", k.reveal()),
            None => format!("tacacs-server key {}", k.reveal()),
        };
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    if let Some(t) = mgmt.aaa.radius_timeout_secs {
        tree.add_child(
            tree.root,
            &format!("radius-server timeout {t}"),
            false,
            false,
        )?;
    }
    if let Some(d) = mgmt.aaa.radius_deadtime_mins {
        tree.add_child(
            tree.root,
            &format!("radius-server deadtime {d}"),
            false,
            false,
        )?;
    }
    if let Some(ref pol) = mgmt.aaa.password_policy {
        tree.add_child(tree.root, &format!("password {pol}"), false, false)?;
    }
    for grp in mgmt.aaa.server_groups.values() {
        let proto_str = match grp.protocol {
            AaaGroupProtocol::TacacsPlus => {
                if platform == Platform::ArubaAoscx {
                    "tacacs"
                } else {
                    "tacacs+"
                }
            }
            AaaGroupProtocol::Radius => "radius",
            AaaGroupProtocol::Ldap => "ldap",
        };
        if grp.name == "tacacs+" || grp.name == "radius" {
            let prefix = if grp.protocol == AaaGroupProtocol::TacacsPlus {
                "tacacs-server host"
            } else {
                "radius-server host"
            };
            for srv in &grp.servers {
                if platform == Platform::HpProcurve {
                    if let Some(ref k) = srv.key {
                        let line = if srv.key_type.as_deref() == Some("encrypted-key") {
                            format!("{prefix} {} encrypted-key \"{}\"", srv.host, k.reveal())
                        } else {
                            format!("{prefix} {} key {}", srv.host, k.reveal())
                        };
                        tree.add_child(tree.root, &line, false, false)?;
                    }
                    if srv.dyn_authorization {
                        tree.add_child(
                            tree.root,
                            &format!("{prefix} {} dyn-authorization", srv.host),
                            false,
                            false,
                        )?;
                    }
                    for tw in &srv.time_windows {
                        tree.add_child(
                            tree.root,
                            &format!("{prefix} {} time-window {tw}", srv.host),
                            false,
                            false,
                        )?;
                    }
                    if srv.key.is_none() && !srv.dyn_authorization && srv.time_windows.is_empty() {
                        let mut cmd = format!("{prefix} {}", srv.host);
                        if let Some(t) = srv.timeout_secs {
                            cmd.push_str(&format!(" timeout {t}"));
                        }
                        if let Some(r) = srv.retransmit {
                            cmd.push_str(&format!(" retransmit {r}"));
                        }
                        tree.add_child(tree.root, &cmd, false, false)?;
                    }
                } else {
                    let mut cmd = format!("{prefix} {}", srv.host);
                    if let Some(ref v) = grp.vrf {
                        cmd.push_str(&format!(" vrf {v}"));
                    }
                    if let Some(p) = srv.port {
                        cmd.push_str(&format!(" auth-port {p}"));
                    }
                    if let Some(ref k) = srv.key {
                        match srv.key_type.as_deref() {
                            Some("encrypted-key") => {
                                cmd.push_str(&format!(" encrypted-key \"{}\"", k.reveal()));
                            }
                            Some(kt) => {
                                cmd.push_str(&format!(" key {kt} {}", k.reveal()));
                            }
                            None => {
                                cmd.push_str(&format!(" key {}", k.reveal()));
                            }
                        }
                    }
                    if let Some(t) = srv.timeout_secs {
                        cmd.push_str(&format!(" timeout {t}"));
                    }
                    if let Some(r) = srv.retransmit {
                        cmd.push_str(&format!(" retransmit {r}"));
                    }
                    if srv.dyn_authorization {
                        cmd.push_str(" dyn-authorization");
                    }
                    for tw in &srv.time_windows {
                        cmd.push_str(&format!(" time-window {tw}"));
                    }
                    tree.add_child(tree.root, &cmd, false, false)?;
                }
            }
        } else if platform == Platform::HpProcurve {
            let p_str = if grp.protocol == AaaGroupProtocol::TacacsPlus {
                "tacacs"
            } else {
                "radius"
            };
            for srv in &grp.servers {
                tree.add_child(
                    tree.root,
                    &format!(
                        "aaa server-group {p_str} \"{}\" host {}",
                        grp.name, srv.host
                    ),
                    false,
                    false,
                )?;
            }
        } else {
            let hdr = format!("aaa group server {proto_str} {}", grp.name);
            let gid = tree.add_child(tree.root, &hdr, false, false)?;
            if platform == Platform::AristaEos {
                if let Some(ref src) = grp.source_iface {
                    tree.add_child(gid, &format!("source-interface {src}"), false, false)?;
                }
                for srv in &grp.servers {
                    let mut line = format!("server {}", srv.host);
                    if let Some(ref v) = grp.vrf {
                        line.push_str(&format!(" vrf {v}"));
                    }
                    if let Some(p) = srv.priority {
                        line.push_str(&format!(" priority {p}"));
                    }
                    if let Some(ref k) = srv.key {
                        line.push_str(&format!(" key {}", k.reveal()));
                    }
                    tree.add_child(gid, &line, false, false)?;
                }
            } else {
                if let Some(ref v) = grp.vrf {
                    tree.add_child(gid, &format!("ip vrf forwarding {v}"), false, false)?;
                }
                if let Some(ref src) = grp.source_iface {
                    tree.add_child(gid, &format!("source-interface {src}"), false, false)?;
                }
                for srv in &grp.servers {
                    let mut line = format!("server {}", srv.host);
                    if let Some(p) = srv.priority {
                        line.push_str(&format!(" priority {p}"));
                    }
                    if let Some(ref k) = srv.key {
                        line.push_str(&format!(" key {}", k.reveal()));
                    }
                    tree.add_child(gid, &line, false, false)?;
                }
            }
        }
    }
    for list in &mgmt.aaa.login_lists {
        if !list.methods.is_empty() {
            let line = format!(
                "aaa authentication login {} {}",
                list.list_name,
                list.methods.join(" ")
            );
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    for list in &mgmt.aaa.enable_lists {
        if !list.methods.is_empty() {
            let line = format!(
                "aaa authentication enable {} {}",
                list.list_name,
                list.methods.join(" ")
            );
            tree.add_child(tree.root, &line, false, false)?;
        }
    }
    for list in &mgmt.aaa.authorization_lists {
        let line = format!(
            "aaa authorization {} {} {}",
            list.scope,
            list.name,
            list.methods.join(" ")
        );
        tree.add_child(tree.root, &line, false, false)?;
    }
    for list in &mgmt.aaa.accounting_lists {
        let line = format!(
            "aaa accounting {} {} {}",
            list.scope,
            list.name,
            list.methods.join(" ")
        );
        tree.add_child(tree.root, &line, false, false)?;
    }
    for user in mgmt.aaa.local_users.values() {
        if platform == Platform::ArubaAoscx
            && let (Some(role), Some(pk), Some(sec)) =
                (&user.role, &user.password_kind, &user.secret)
            && pk.starts_with("password ")
        {
            tree.add_child(
                tree.root,
                &format!("user {} group {role} {pk} {}", user.username, sec.reveal()),
                false,
                false,
            )?;
        } else {
            let mut cmd = format!("username {}", user.username);
            if let Some(p) = user.privilege {
                cmd.push_str(&format!(" privilege {p}"));
            }
            if let Some(ref r) = user.role {
                cmd.push_str(&format!(" role {r}"));
            }
            if let Some(ref sec) = user.secret {
                let kind = user.password_kind.as_deref().unwrap_or("secret");
                cmd.push_str(&format!(" {kind} {}", sec.reveal()));
            }
            tree.add_child(tree.root, &cmd, false, false)?;
        }
        for k in &user.ssh_keys {
            tree.add_child(
                tree.root,
                &format!("username {} sshkey {k}", user.username),
                false,
                false,
            )?;
        }
    }

    // Access Services
    if let Some(ref ssh) = mgmt.access.ssh {
        let use_eos_mgmt_ssh = platform == Platform::AristaEos
            && (!ssh.kex.is_empty()
                || !ssh.macs.is_empty()
                || !ssh.ciphers.is_empty()
                || !ssh.vrf_overrides.is_empty()
                || !ssh.enabled
                || ssh.idle_timeout_secs.is_some());
        if use_eos_mgmt_ssh {
            let sid = tree.add_child(tree.root, "management ssh", false, false)?;
            if let Some(t) = ssh.idle_timeout_secs {
                tree.add_child(sid, &format!("idle-timeout {t}"), false, false)?;
            }
            if !ssh.kex.is_empty() {
                tree.add_child(
                    sid,
                    &format!("key-exchange {}", ssh.kex.join(" ")),
                    false,
                    false,
                )?;
            }
            if !ssh.macs.is_empty() {
                tree.add_child(sid, &format!("mac {}", ssh.macs.join(" ")), false, false)?;
            }
            if !ssh.ciphers.is_empty() {
                tree.add_child(
                    sid,
                    &format!("cipher {}", ssh.ciphers.join(" ")),
                    false,
                    false,
                )?;
            }
            if !ssh.enabled {
                tree.add_child(sid, "shutdown", false, false)?;
            }
            for (vname, venabled) in &ssh.vrf_overrides {
                let vid = tree.add_child(sid, &format!("vrf {vname}"), false, false)?;
                let state = if *venabled { "no shutdown" } else { "shutdown" };
                tree.add_child(vid, state, false, false)?;
            }
        }
        if let Some(v) = ssh.version {
            let cmd = if platform == Platform::CiscoXr && v == 2 {
                "ssh server v2".to_string()
            } else {
                format!("ip ssh version {v}")
            };
            tree.add_child(tree.root, &cmd, false, false)?;
        }
        if let Some(ref src) = ssh.source_iface {
            tree.add_child(
                tree.root,
                &format!("ip ssh source-interface {src}"),
                false,
                false,
            )?;
        }
        if !use_eos_mgmt_ssh && let Some(t) = ssh.idle_timeout_secs {
            tree.add_child(tree.root, &format!("ip ssh time-out {t}"), false, false)?;
        }
        if let Some(r) = ssh.auth_retries {
            tree.add_child(
                tree.root,
                &format!("ip ssh authentication-retries {r}"),
                false,
                false,
            )?;
        }
        if let Some(ref lm) = ssh.listen_mode {
            tree.add_child(tree.root, &format!("ip ssh listen {lm}"), false, false)?;
        }
        if ssh.filetransfer {
            tree.add_child(tree.root, "ip ssh filetransfer", false, false)?;
        }
        if let Some(ref vrf) = ssh.vrf {
            let mut cmd = format!("ssh server vrf {vrf}");
            if let Some(ref acl) = ssh.acl_ipv4 {
                cmd.push_str(&format!(" ipv4 {acl}"));
            }
            tree.add_child(tree.root, &cmd, false, false)?;
        }
    }
    if let Some(ref lm) = mgmt.access.telnet_listen_mode {
        tree.add_child(
            tree.root,
            &format!("telnet-server listen {lm}"),
            false,
            false,
        )?;
    }
    if let Some(ref lm) = mgmt.access.web_listen_mode {
        tree.add_child(
            tree.root,
            &format!("web-management listen {lm}"),
            false,
            false,
        )?;
    }
    if mgmt.access.web_ssl {
        tree.add_child(tree.root, "web-management ssl", false, false)?;
    }
    for line_cfg in &mgmt.access.vty_lines {
        emit_cisco_line(tree, line_cfg)?;
    }
    if let Some(ref con) = mgmt.access.console {
        emit_cisco_line(tree, con)?;
    }
    for api in &mgmt.access.apis {
        if !api.enabled {
            continue;
        }
        match api.kind {
            ManagementApiKind::Netconf => {
                tree.add_child(tree.root, "netconf-yang", false, false)?;
            }
            ManagementApiKind::Restconf => {
                tree.add_child(tree.root, "restconf", false, false)?;
            }
            ManagementApiKind::Http => {
                tree.add_child(tree.root, "ip http server", false, false)?;
            }
            ManagementApiKind::Https => {
                if let Some(ref v) = api.vrf {
                    tree.add_child(tree.root, &format!("https-server vrf {v}"), false, false)?;
                } else {
                    tree.add_child(tree.root, "ip http secure-server", false, false)?;
                }
            }
            ManagementApiKind::Gnmi => {
                let gid = tree.add_child(tree.root, "management api gnmi", false, false)?;
                if let Some(p) = api.port {
                    tree.add_child(gid, &format!("port {p}"), false, false)?;
                }
                if let Some(ref v) = api.vrf {
                    tree.add_child(gid, &format!("vrf {v}"), false, false)?;
                }
            }
        }
    }

    // Observability: Syslog
    if let Some(bytes) = mgmt.observability.syslog_buffer_bytes {
        tree.add_child(
            tree.root,
            &format!("logging buffered {bytes}"),
            false,
            false,
        )?;
    }
    if let Some(ref src) = mgmt.observability.syslog_source_iface {
        tree.add_child(
            tree.root,
            &format!("logging source-interface {src}"),
            false,
            false,
        )?;
    }
    for host in &mgmt.observability.syslog_hosts {
        let mut cmd = String::from("logging host");
        if let Some(ref v) = host.vrf {
            cmd.push_str(&format!(" vrf {v}"));
        }
        cmd.push_str(&format!(" {}", host.host));
        if let Some(ref tr) = host.transport {
            cmd.push_str(&format!(" transport {tr}"));
        }
        if let Some(p) = host.port {
            cmd.push_str(&format!(" port {p}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }

    // Observability: SNMP
    let snmp = &mgmt.observability.snmp;
    if snmp.v3_enabled {
        tree.add_child(tree.root, "snmpv3 enable", false, false)?;
    }
    if snmp.v3_only {
        let cmd = if platform == Platform::HpProcurve {
            "snmpv3 only"
        } else {
            "snmp-server snmpv3-only"
        };
        tree.add_child(tree.root, cmd, false, false)?;
    }
    if let Some(ref vrf) = snmp.vrf {
        tree.add_child(tree.root, &format!("snmp-server vrf {vrf}"), false, false)?;
    }
    if let Some(ref lm) = snmp.listen_mode {
        tree.add_child(tree.root, &format!("snmp-server listen {lm}"), false, false)?;
    }
    if let Some(ref eid) = snmp.engine_id {
        tree.add_child(
            tree.root,
            &format!("snmp-server engineID local {eid}"),
            false,
            false,
        )?;
    }
    if let Some(ref loc) = snmp.location {
        tree.add_child(
            tree.root,
            &format!("snmp-server location {loc}"),
            false,
            false,
        )?;
    }
    if let Some(ref c) = snmp.contact {
        tree.add_child(tree.root, &format!("snmp-server contact {c}"), false, false)?;
    }
    if let Some(ref src) = snmp.source_iface {
        tree.add_child(
            tree.root,
            &format!("snmp-server source-interface traps {src}"),
            false,
            false,
        )?;
    }
    for comm in &snmp.communities {
        let mode = if platform == Platform::RuckusFastiron {
            if comm.access_mode.eq_ignore_ascii_case("rw") {
                "rw"
            } else {
                "ro"
            }
        } else if comm.access_mode.eq_ignore_ascii_case("rw") {
            "RW"
        } else {
            "RO"
        };
        let cmd = match (&comm.client_filter, platform) {
            (Some(acl), _) => {
                format!(
                    "snmp-server community {} {mode} {acl}",
                    comm.community.reveal()
                )
            }
            (None, Platform::ArubaAoscx) if mode == "RO" => {
                format!("snmp-server community {}", comm.community.reveal())
            }
            (None, _) => format!("snmp-server community {} {mode}", comm.community.reveal()),
        };
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for view in &snmp.v3_views {
        let inc = if view.included {
            "included"
        } else {
            "excluded"
        };
        tree.add_child(
            tree.root,
            &format!("snmp-server view {} {} {inc}", view.name, view.oid_subtree),
            false,
            false,
        )?;
    }
    for grp in &snmp.v3_groups {
        let mut cmd = format!(
            "snmp-server group {} v3 {}",
            grp.name,
            sec_level_cisco_str(grp.security_level)
        );
        if let Some(ref rv) = grp.read_view {
            cmd.push_str(&format!(" read {rv}"));
        }
        if let Some(ref wv) = grp.write_view {
            cmd.push_str(&format!(" write {wv}"));
        }
        if let Some(ref acl) = grp.acl {
            cmd.push_str(&format!(" access {acl}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for user in &snmp.v3_users {
        if platform == Platform::HpProcurve
            && user.auth_protocol.is_none()
            && user.priv_protocol.is_none()
            && user.acl.is_none()
        {
            tree.add_child(
                tree.root,
                &format!("snmpv3 user \"{}\"", user.username),
                false,
                false,
            )?;
            if !user.group.is_empty() {
                tree.add_child(
                    tree.root,
                    &format!(
                        "snmpv3 group {} user \"{}\" sec-model ver3",
                        user.group, user.username
                    ),
                    false,
                    false,
                )?;
            }
        } else if platform == Platform::ArubaAoscx && user.group.is_empty() {
            let mut cmd = format!("snmpv3 user {}", user.username);
            if let (Some(ap), Some(ak)) = (&user.auth_protocol, &user.auth_secret) {
                cmd.push_str(&format!(" auth {ap} auth-pass ciphertext {}", ak.reveal()));
            }
            if let (Some(pp), Some(pk)) = (&user.priv_protocol, &user.priv_secret) {
                cmd.push_str(&format!(" priv {pp} priv-pass ciphertext {}", pk.reveal()));
            }
            tree.add_child(tree.root, &cmd, false, false)?;
        } else if platform == Platform::CiscoNxos
            && user.auth_protocol.is_none()
            && user.priv_protocol.is_none()
            && user.acl.is_none()
            && !user.localized_key
        {
            tree.add_child(
                tree.root,
                &format!("snmp-server user {} {}", user.username, user.group),
                false,
                false,
            )?;
        } else {
            let mut cmd = format!("snmp-server user {} {} v3", user.username, user.group);
            if let (Some(ap), Some(ak)) = (&user.auth_protocol, &user.auth_secret) {
                cmd.push_str(&format!(" auth {ap} {}", ak.reveal()));
            }
            if let (Some(pp), Some(pk)) = (&user.priv_protocol, &user.priv_secret) {
                cmd.push_str(&format!(" priv {pp} {}", pk.reveal()));
            }
            if let Some(ref acl) = user.acl {
                cmd.push_str(&format!(" access {acl}"));
            }
            if user.localized_key {
                cmd.push_str(" localizedkey");
            }
            tree.add_child(tree.root, &cmd, false, false)?;
        }
    }
    for trap in &snmp.trap_hosts {
        let mut cmd = format!("snmp-server host {}", trap.host);
        if let Some(ref v) = trap.vrf {
            cmd.push_str(&format!(" vrf {v}"));
        }
        cmd.push_str(&format!(" version {}", trap.version));
        if let Some(ref cred) = trap.credential {
            cmd.push_str(&format!(" {}", cred.reveal()));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }

    // Observability: Flow exporters & Telemetry
    for exp in &mgmt.observability.flow_exporters {
        if exp.protocol == FlowExportProtocol::Sflow {
            let mut cmd = format!("sflow destination {}", exp.destination);
            if let Some(p) = exp.port {
                cmd.push_str(&format!(" {p}"));
            }
            if let Some(ref v) = exp.vrf {
                cmd.push_str(&format!(" vrf {v}"));
            }
            tree.add_child(tree.root, &cmd, false, false)?;
            if let Some(rate) = exp.sampling_rate {
                tree.add_child(tree.root, &format!("sflow sample {rate}"), false, false)?;
            }
            if let Some(ref src) = exp.source_iface {
                tree.add_child(
                    tree.root,
                    &format!("sflow source-interface {src}"),
                    false,
                    false,
                )?;
            }
        } else {
            let eid = tree.add_child(
                tree.root,
                &format!("flow exporter {}", exp.name),
                false,
                false,
            )?;
            let mut dest = format!("destination {}", exp.destination);
            if let Some(ref v) = exp.vrf {
                dest.push_str(&format!(" vrf {v}"));
            }
            tree.add_child(eid, &dest, false, false)?;
            if let Some(p) = exp.port {
                tree.add_child(eid, &format!("transport udp {p}"), false, false)?;
            }
            if let Some(ref src) = exp.source_iface {
                tree.add_child(eid, &format!("source {src}"), false, false)?;
            }
            let proto = match exp.protocol {
                FlowExportProtocol::Ipfix => "ipfix",
                FlowExportProtocol::NetFlowV9 | FlowExportProtocol::Sflow => "netflow-v9",
            };
            tree.add_child(eid, &format!("export-protocol {proto}"), false, false)?;
        }
    }
    if !mgmt.observability.telemetry_subscriptions.is_empty()
        || !mgmt.observability.telemetry_sensor_groups.is_empty()
        || !mgmt.observability.telemetry_destination_groups.is_empty()
    {
        let tid = tree.add_child(tree.root, "telemetry model-driven", false, false)?;
        for dg in &mgmt.observability.telemetry_destination_groups {
            let dgid =
                tree.add_child(tid, &format!("destination-group {}", dg.name), false, false)?;
            if let (Some(af), Some(addr)) = (&dg.address_family, &dg.address) {
                let mut af_line = format!("address-family {af} {addr}");
                if let Some(p) = dg.port {
                    af_line.push_str(&format!(" port {p}"));
                }
                let afid = tree.add_child(dgid, &af_line, false, false)?;
                if let Some(ref enc) = dg.encoding {
                    tree.add_child(afid, &format!("encoding {enc}"), false, false)?;
                }
                if let Some(ref proto) = dg.protocol {
                    tree.add_child(afid, &format!("protocol {proto}"), false, false)?;
                }
            }
        }
        for sg in &mgmt.observability.telemetry_sensor_groups {
            let sgid = tree.add_child(tid, &format!("sensor-group {}", sg.name), false, false)?;
            for path in &sg.sensor_paths {
                tree.add_child(sgid, &format!("sensor-path {path}"), false, false)?;
            }
        }
        for sub in &mgmt.observability.telemetry_subscriptions {
            let sid = tree.add_child(tid, &format!("subscription {}", sub.name), false, false)?;
            if let Some(ms) = sub.sample_interval_ms {
                tree.add_child(sid, &format!("sample-interval {ms}"), false, false)?;
            }
            for path in &sub.sensor_paths {
                tree.add_child(sid, &format!("sensor-path {path}"), false, false)?;
            }
            if let Some(ref d) = sub.destination {
                tree.add_child(sid, &format!("destination {d}"), false, false)?;
            }
        }
    }

    // PKI / TLS Trust Stores
    if let Some(ref pki) = mgmt.pki {
        for app in &pki.applications {
            tree.add_child(
                tree.root,
                &format!("crypto pki application {app}"),
                false,
                false,
            )?;
        }
        for tp in &pki.trustpoints {
            let hdr = match tp.kind.as_str() {
                "ta-profile" => format!("crypto pki ta-profile {}", tp.name),
                "certificate-chain" => format!("crypto pki certificate chain {}", tp.name),
                _ => format!("crypto pki trustpoint {}", tp.name),
            };
            let tpid = tree.add_child(tree.root, &hdr, false, false)?;
            if let Some(ref enr) = tp.enrollment {
                tree.add_child(tpid, &format!("enrollment {enr}"), false, false)?;
            }
            if let Some(ref sn) = tp.subject_name {
                tree.add_child(tpid, &format!("subject-name {sn}"), false, false)?;
            }
            if let Some(ref rc) = tp.revocation_check {
                tree.add_child(tpid, &format!("revocation-check {rc}"), false, false)?;
            }
            if let Some(ref rsa) = tp.rsakeypair {
                tree.add_child(tpid, &format!("rsakeypair {rsa}"), false, false)?;
            }
            if let Some(ref ocsp) = tp.ocsp_enforcement {
                tree.add_child(
                    tpid,
                    &format!("ocsp enforcement-level {ocsp}"),
                    false,
                    false,
                )?;
            }
            if let Some(ref vrf) = tp.ocsp_vrf {
                tree.add_child(tpid, &format!("ocsp vrf {vrf}"), false, false)?;
            }
            let mut cert_parent: Option<NodeId> = None;
            for cline in &tp.certificate_lines {
                if let Some(stripped) = cline.strip_prefix("  ") {
                    let parent = cert_parent.unwrap_or(tpid);
                    tree.add_child(parent, stripped, false, false)?;
                } else {
                    let cid = tree.add_child(tpid, cline, false, false)?;
                    cert_parent = Some(cid);
                }
            }
        }
        if !pki.ssl_profiles.is_empty() {
            let msid = tree.add_child(tree.root, "management security", false, false)?;
            for prof in &pki.ssl_profiles {
                let pid =
                    tree.add_child(msid, &format!("ssl profile {}", prof.name), false, false)?;
                if !prof.tls_versions.is_empty() {
                    tree.add_child(
                        pid,
                        &format!("tls versions {}", prof.tls_versions.join(" ")),
                        false,
                        false,
                    )?;
                }
                if let Some(ref cl) = prof.cipher_list {
                    tree.add_child(pid, &format!("cipher-list {cl}"), false, false)?;
                }
                if let (Some(cert), Some(key)) = (&prof.certificate, &prof.key_file) {
                    tree.add_child(pid, &format!("certificate {cert} key {key}"), false, false)?;
                }
            }
        }
    }

    // CoPP
    let copp = &mgmt.copp;
    if copp.service_policy_in.is_some()
        || copp.service_policy_out.is_some()
        || copp.host_protect_acl_v4.is_some()
        || copp.host_protect_acl_v6.is_some()
    {
        let cid = tree.add_child(tree.root, "control-plane", false, false)?;
        if let Some(ref p) = copp.service_policy_in {
            tree.add_child(cid, &format!("service-policy input {p}"), false, false)?;
        }
        if let Some(ref p) = copp.service_policy_out {
            tree.add_child(cid, &format!("service-policy output {p}"), false, false)?;
        }
        if let Some(ref a) = copp.host_protect_acl_v4 {
            tree.add_child(cid, &format!("ip access-group {a} in"), false, false)?;
        }
        if let Some(ref a) = copp.host_protect_acl_v6 {
            tree.add_child(cid, &format!("ipv6 access-group {a} in"), false, false)?;
        }
    }

    Ok(())
}

fn emit_cisco_line(tree: &mut Tree, line_cfg: &LineAccessConfig) -> Result<(), RenderError> {
    let lid = tree.add_child(tree.root, &format!("line {}", line_cfg.name), false, false)?;
    if !line_cfg.transport_input.is_empty() {
        tree.add_child(
            lid,
            &format!("transport input {}", line_cfg.transport_input.join(" ")),
            false,
            false,
        )?;
    }
    if !line_cfg.transport_output.is_empty() {
        tree.add_child(
            lid,
            &format!("transport output {}", line_cfg.transport_output.join(" ")),
            false,
            false,
        )?;
    }
    if line_cfg.logging_synchronous {
        tree.add_child(lid, "logging synchronous", false, false)?;
    }
    if let Some(sb) = line_cfg.stopbits {
        tree.add_child(lid, &format!("stopbits {sb}"), false, false)?;
    }
    if let Some(ref acl) = line_cfg.acl_in_v4 {
        let cmd = if line_cfg.vrf.as_deref() == Some("vrf-also") {
            format!("access-class {acl} in vrf-also")
        } else {
            format!("access-class {acl} in")
        };
        tree.add_child(lid, &cmd, false, false)?;
    }
    if let Some(ref acl6) = line_cfg.acl_in_v6 {
        tree.add_child(lid, &format!("ipv6 access-class {acl6} in"), false, false)?;
    }
    if let Some(ref auth) = line_cfg.login_authentication {
        tree.add_child(lid, &format!("login authentication {auth}"), false, false)?;
    }
    if let Some(secs) = line_cfg.exec_timeout_secs {
        let mins = secs / 60;
        let rem = secs % 60;
        tree.add_child(lid, &format!("exec-timeout {mins} {rem}"), false, false)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 2: Juniper Junos (`set ...`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn lower_junos_management(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        let line = node.text.trim();
        let body = line.strip_prefix("set ").unwrap_or(line);
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }

        if tokens[0] == "system" {
            match tokens[1] {
                "domain-name" if tokens.len() >= 3 => {
                    model.management_mut().identity.domain_name = Some(tokens[2].to_string());
                    consumed.mark(top_id);
                }
                "domain-search" if tokens.len() >= 3 => {
                    let dom = tokens[2].to_string();
                    let list = &mut model.management_mut().identity.domain_search;
                    if !list.contains(&dom) {
                        list.push(dom);
                    }
                    consumed.mark(top_id);
                }
                "time-zone" if tokens.len() >= 3 => {
                    model.management_mut().identity.timezone = Some(tokens[2..].join(" "));
                    consumed.mark(top_id);
                }
                "login" if tokens.len() >= 4 && tokens[2] == "message" => {
                    model.management_mut().identity.login_banner =
                        Some(strip_quotes(&tokens[3..].join(" ")));
                    consumed.mark(top_id);
                }
                "login" if tokens.len() >= 4 && tokens[2] == "announcement" => {
                    model.management_mut().identity.motd_banner =
                        Some(strip_quotes(&tokens[3..].join(" ")));
                    consumed.mark(top_id);
                }
                "login" if tokens.len() >= 5 && tokens[2] == "user" => {
                    let uname = tokens[3].to_string();
                    let user = model
                        .management_mut()
                        .aaa
                        .local_users
                        .entry(uname.clone())
                        .or_insert_with(|| LocalUser {
                            username: uname,
                            ..LocalUser::default()
                        });
                    if tokens[4] == "class" && tokens.len() >= 6 {
                        user.role = Some(tokens[5].to_string());
                        consumed.mark(top_id);
                    } else if tokens[4] == "authentication" && tokens.len() >= 7 {
                        if tokens[5] == "encrypted-password" {
                            user.secret = Some(SecretValue::new(strip_quotes(tokens[6])));
                            consumed.mark(top_id);
                        } else if tokens[5].starts_with("ssh-") {
                            user.ssh_keys.push(strip_quotes(&tokens[6..].join(" ")));
                            consumed.mark(top_id);
                        }
                    }
                }
                "ntp" if tokens.len() >= 4 && tokens[2] == "server" => {
                    let addr = tokens[3].to_string();
                    let vrf = find_kw_value(&tokens, "routing-instance").map(str::to_string);
                    let key_id = find_kw_value(&tokens, "key").and_then(|s| s.parse::<u32>().ok());
                    let prefer = tokens.contains(&"prefer");
                    if let Some(ref v) = vrf {
                        record_ref(model, StructureKind::Vrf, v, "junos ntp server vrf", line);
                    }
                    push_unique_ntp(
                        model.management_mut(),
                        NtpServerEntry {
                            address: addr,
                            vrf,
                            source_iface: None,
                            prefer,
                            key_id,
                        },
                    );
                    consumed.mark(top_id);
                }
                "ntp" if tokens.len() >= 4 && tokens[2] == "source-address" => {
                    model.management_mut().time_and_naming.ntp_source_iface =
                        Some(tokens[3].to_string());
                    consumed.mark(top_id);
                }
                "ntp" if tokens.len() >= 6 && tokens[2] == "authentication-key" => {
                    if let Ok(kid) = tokens[3].parse::<u32>()
                        && let Some(val) = find_kw_value(&tokens, "value")
                    {
                        model
                            .management_mut()
                            .time_and_naming
                            .ntp_keys
                            .insert(kid, SecretValue::new(strip_quotes(val)));
                        consumed.mark(top_id);
                    }
                }
                "name-server" if tokens.len() >= 3 => {
                    let addr = tokens[2].to_string();
                    let vrf = find_kw_value(&tokens, "routing-instance").map(str::to_string);
                    if let Some(ref v) = vrf {
                        record_ref(model, StructureKind::Vrf, v, "junos dns vrf", line);
                    }
                    push_unique_dns(
                        model.management_mut(),
                        DnsServerEntry {
                            address: addr,
                            vrf,
                            source_iface: None,
                        },
                    );
                    consumed.mark(top_id);
                }
                "tacplus-server" | "radius-server" if tokens.len() >= 3 => {
                    let proto = if tokens[1] == "tacplus-server" {
                        AaaGroupProtocol::TacacsPlus
                    } else {
                        AaaGroupProtocol::Radius
                    };
                    let host = tokens[2].to_string();
                    let vrf = find_kw_value(&tokens, "routing-instance").map(str::to_string);
                    let key =
                        find_kw_value(&tokens, "secret").map(|s| SecretValue::new(strip_quotes(s)));
                    if let Some(ref v) = vrf {
                        record_ref(model, StructureKind::Vrf, v, "junos aaa server vrf", line);
                    }
                    let grp = upsert_aaa_group(model.management_mut(), tokens[1], proto);
                    if grp.vrf.is_none() {
                        grp.vrf = vrf;
                    }
                    if let Some(existing) = grp.servers.iter_mut().find(|s| s.host == host) {
                        if key.is_some() {
                            existing.key = key;
                        }
                    } else {
                        grp.servers.push(AaaGroupMember {
                            host,
                            key,
                            ..AaaGroupMember::default()
                        });
                    }
                    consumed.mark(top_id);
                }
                "services" if tokens.len() >= 3 => match tokens[2] {
                    "ssh" => {
                        if tokens.len() >= 5 && tokens[3] == "protocol-version" {
                            let ssh = model.management_mut().access.ssh.get_or_insert_with(|| {
                                SshServiceConfig {
                                    enabled: true,
                                    ..SshServiceConfig::default()
                                }
                            });
                            ssh.version = if tokens[4].contains('2') {
                                Some(2)
                            } else {
                                Some(1)
                            };
                            consumed.mark(top_id);
                        }
                    }
                    "netconf" => {
                        push_unique_api(
                            model.management_mut(),
                            ManagementApiConfig {
                                kind: ManagementApiKind::Netconf,
                                enabled: true,
                                port: Some(830),
                                vrf: None,
                                tls_profile: None,
                                acl: None,
                            },
                        );
                        consumed.mark(top_id);
                    }
                    "rest" => {
                        let port =
                            find_kw_value(&tokens, "port").and_then(|s| s.parse::<u16>().ok());
                        push_unique_api(
                            model.management_mut(),
                            ManagementApiConfig {
                                kind: ManagementApiKind::Restconf,
                                enabled: true,
                                port: port.or(Some(443)),
                                vrf: None,
                                tls_profile: None,
                                acl: None,
                            },
                        );
                        consumed.mark(top_id);
                    }
                    "extension-service" => {
                        let port =
                            find_kw_value(&tokens, "port").and_then(|s| s.parse::<u16>().ok());
                        push_unique_api(
                            model.management_mut(),
                            ManagementApiConfig {
                                kind: ManagementApiKind::Gnmi,
                                enabled: true,
                                port: port.or(Some(50051)),
                                vrf: None,
                                tls_profile: None,
                                acl: None,
                            },
                        );
                        consumed.mark(top_id);
                    }
                    _ => {}
                },
                "syslog" if tokens.len() >= 4 && tokens[2] == "host" => {
                    let host = tokens[3].to_string();
                    let vrf = find_kw_value(&tokens, "routing-instance").map(str::to_string);
                    let sev = tokens.get(5).map(|s| (*s).to_string());
                    if let Some(ref v) = vrf {
                        record_ref(model, StructureKind::Vrf, v, "junos syslog vrf", line);
                    }
                    push_unique_syslog(
                        model.management_mut(),
                        SyslogTarget {
                            host,
                            vrf,
                            transport: None,
                            port: None,
                            facility: tokens.get(4).map(|s| (*s).to_string()),
                            min_severity: sev,
                            source_iface: None,
                        },
                    );
                    consumed.mark(top_id);
                }
                "syslog" if tokens.len() >= 4 && tokens[2] == "source-address" => {
                    model.management_mut().observability.syslog_source_iface =
                        Some(tokens[3].to_string());
                    consumed.mark(top_id);
                }
                _ => {}
            }
        } else if tokens[0] == "snmp" {
            match tokens[1] {
                "location" if tokens.len() >= 3 => {
                    model.management_mut().observability.snmp.location =
                        Some(strip_quotes(&tokens[2..].join(" ")));
                    consumed.mark(top_id);
                }
                "contact" if tokens.len() >= 3 => {
                    model.management_mut().observability.snmp.contact =
                        Some(strip_quotes(&tokens[2..].join(" ")));
                    consumed.mark(top_id);
                }
                "view" if tokens.len() >= 5 && tokens[3] == "oid" => {
                    let included = tokens.get(5).is_none_or(|t| !t.starts_with("exclude"));
                    model
                        .management_mut()
                        .observability
                        .snmp
                        .v3_views
                        .push(SnmpV3View {
                            name: tokens[2].to_string(),
                            oid_subtree: tokens[4].to_string(),
                            included,
                        });
                    consumed.mark(top_id);
                }
                "v3" if tokens.len() >= 7 && tokens[2] == "usm" => {
                    if let Some(uname) = find_kw_value(&tokens, "user") {
                        let snmp = &mut model.management_mut().observability.snmp;
                        let user = if let Some(u) =
                            snmp.v3_users.iter_mut().find(|u| u.username == uname)
                        {
                            u
                        } else {
                            snmp.v3_users.push(SnmpV3User {
                                username: uname.to_string(),
                                group: "default".to_string(),
                                ..SnmpV3User::default()
                            });
                            snmp.v3_users.last_mut().expect("just pushed")
                        };
                        if let Some(ak) = find_kw_value(&tokens, "authentication-key") {
                            user.auth_protocol = Some("sha".to_string());
                            user.auth_secret = Some(SecretValue::new(strip_quotes(ak)));
                        }
                        if let Some(pk) = find_kw_value(&tokens, "privacy-key") {
                            user.priv_protocol = Some("aes128".to_string());
                            user.priv_secret = Some(SecretValue::new(strip_quotes(pk)));
                        }
                        consumed.mark(top_id);
                    }
                }
                "v3" if tokens.len() >= 6 && tokens[2] == "vacm" => {
                    if let (Some(uname), Some(grp)) = (
                        find_kw_value(&tokens, "security-name"),
                        find_kw_value(&tokens, "group"),
                    ) {
                        let snmp = &mut model.management_mut().observability.snmp;
                        if let Some(u) = snmp.v3_users.iter_mut().find(|u| u.username == uname) {
                            u.group = grp.to_string();
                        }
                        consumed.mark(top_id);
                    } else if let Some(grp) = find_kw_value(&tokens, "group") {
                        let sec = find_kw_value(&tokens, "security-level")
                            .map_or(SnmpV3SecurityLevel::AuthPriv, parse_snmp_sec_level);
                        let rv = find_kw_value(&tokens, "read-view").map(str::to_string);
                        model
                            .management_mut()
                            .observability
                            .snmp
                            .v3_groups
                            .push(SnmpV3Group {
                                name: grp.to_string(),
                                security_level: sec,
                                read_view: rv,
                                write_view: None,
                                acl: None,
                            });
                        consumed.mark(top_id);
                    }
                }
                "trap-group" if tokens.len() >= 5 && tokens[3] == "targets" => {
                    model
                        .management_mut()
                        .observability
                        .snmp
                        .trap_hosts
                        .push(SnmpTrapHost {
                            host: tokens[4].to_string(),
                            version: "2c".to_string(),
                            vrf: None,
                            credential: Some(SecretValue::new(tokens[2])),
                        });
                    consumed.mark(top_id);
                }
                _ => {}
            }
        } else if tokens[0] == "protocols" && tokens[1] == "sflow" && tokens.len() >= 4 {
            if tokens[2] == "collector" {
                let dest = tokens[3].to_string();
                let port = find_kw_value(&tokens, "udp-port").and_then(|s| s.parse::<u16>().ok());
                model
                    .management_mut()
                    .observability
                    .flow_exporters
                    .push(FlowExporterConfig {
                        name: format!("sflow-{dest}"),
                        protocol: FlowExportProtocol::Sflow,
                        destination: dest,
                        port,
                        vrf: None,
                        source_iface: None,
                        sampling_rate: None,
                    });
                consumed.mark(top_id);
            }
        }
    }
}

fn junos_quote(s: &str) -> String {
    if s.contains(' ') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

#[allow(clippy::too_many_lines)]
fn emit_junos_management(mgmt: &ManagementConfig, tree: &mut Tree) -> Result<(), RenderError> {
    if let Some(ref dom) = mgmt.identity.domain_name {
        tree.add_child(
            tree.root,
            &format!("set system domain-name {dom}"),
            false,
            false,
        )?;
    }
    for dom in &mgmt.identity.domain_search {
        tree.add_child(
            tree.root,
            &format!("set system domain-search {dom}"),
            false,
            false,
        )?;
    }
    if let Some(ref tz) = mgmt.identity.timezone {
        tree.add_child(
            tree.root,
            &format!("set system time-zone {tz}"),
            false,
            false,
        )?;
    }
    if let Some(ref b) = mgmt.identity.login_banner {
        tree.add_child(
            tree.root,
            &format!("set system login message \"{b}\""),
            false,
            false,
        )?;
    }
    if let Some(ref b) = mgmt.identity.motd_banner {
        tree.add_child(
            tree.root,
            &format!("set system login announcement \"{b}\""),
            false,
            false,
        )?;
    }
    if let Some(ref src) = mgmt.time_and_naming.ntp_source_iface {
        tree.add_child(
            tree.root,
            &format!("set system ntp source-address {src}"),
            false,
            false,
        )?;
    }
    for (kid, secret) in &mgmt.time_and_naming.ntp_keys {
        tree.add_child(
            tree.root,
            &format!(
                "set system ntp authentication-key {kid} type md5 value \"{}\"",
                secret.reveal()
            ),
            false,
            false,
        )?;
    }
    for ntp in &mgmt.time_and_naming.ntp_servers {
        let mut cmd = format!("set system ntp server {}", ntp.address);
        if ntp.prefer {
            cmd.push_str(" prefer");
        }
        if let Some(kid) = ntp.key_id {
            cmd.push_str(&format!(" key {kid}"));
        }
        if let Some(ref v) = ntp.vrf {
            cmd.push_str(&format!(" routing-instance {v}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        let mut cmd = format!("set system name-server {}", dns.address);
        if let Some(ref v) = dns.vrf {
            cmd.push_str(&format!(" routing-instance {v}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for grp in mgmt.aaa.server_groups.values() {
        let kw = if grp.protocol == AaaGroupProtocol::Radius {
            "radius-server"
        } else {
            "tacplus-server"
        };
        for srv in &grp.servers {
            let mut cmd = format!("set system {kw} {}", srv.host);
            if let Some(ref k) = srv.key {
                cmd.push_str(&format!(" secret {}", junos_quote(k.reveal())));
            }
            if let Some(ref v) = grp.vrf {
                cmd.push_str(&format!(" routing-instance {v}"));
            }
            tree.add_child(tree.root, &cmd, false, false)?;
        }
    }
    for user in mgmt.aaa.local_users.values() {
        if let Some(ref r) = user.role {
            tree.add_child(
                tree.root,
                &format!("set system login user {} class {r}", user.username),
                false,
                false,
            )?;
        }
        if let Some(ref s) = user.secret {
            tree.add_child(
                tree.root,
                &format!(
                    "set system login user {} authentication encrypted-password {}",
                    user.username,
                    junos_quote(s.reveal())
                ),
                false,
                false,
            )?;
        }
        for k in &user.ssh_keys {
            tree.add_child(
                tree.root,
                &format!(
                    "set system login user {} authentication ssh-rsa \"{k}\"",
                    user.username
                ),
                false,
                false,
            )?;
        }
    }
    if let Some(ref ssh) = mgmt.access.ssh
        && let Some(v) = ssh.version
    {
        tree.add_child(
            tree.root,
            &format!("set system services ssh protocol-version v{v}"),
            false,
            false,
        )?;
    }
    for api in &mgmt.access.apis {
        if !api.enabled {
            continue;
        }
        match api.kind {
            ManagementApiKind::Netconf => {
                tree.add_child(tree.root, "set system services netconf ssh", false, false)?;
            }
            ManagementApiKind::Restconf | ManagementApiKind::Https => {
                let p = api.port.unwrap_or(443);
                tree.add_child(
                    tree.root,
                    &format!("set system services rest https port {p}"),
                    false,
                    false,
                )?;
            }
            ManagementApiKind::Gnmi => {
                let p = api.port.unwrap_or(50051);
                tree.add_child(
                    tree.root,
                    &format!(
                        "set system services extension-service request-response grpc ssl port {p}"
                    ),
                    false,
                    false,
                )?;
            }
            ManagementApiKind::Http => {
                let p = api.port.unwrap_or(80);
                tree.add_child(
                    tree.root,
                    &format!("set system services rest http port {p}"),
                    false,
                    false,
                )?;
            }
        }
    }
    if let Some(ref src) = mgmt.observability.syslog_source_iface {
        tree.add_child(
            tree.root,
            &format!("set system syslog source-address {src}"),
            false,
            false,
        )?;
    }
    for host in &mgmt.observability.syslog_hosts {
        let fac = host.facility.as_deref().unwrap_or("any");
        let sev = host.min_severity.as_deref().unwrap_or("info");
        let mut cmd = format!("set system syslog host {} {fac} {sev}", host.host);
        if let Some(ref v) = host.vrf {
            cmd.push_str(&format!(" routing-instance {v}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    let snmp = &mgmt.observability.snmp;
    if let Some(ref loc) = snmp.location {
        tree.add_child(
            tree.root,
            &format!("set snmp location {}", junos_quote(loc)),
            false,
            false,
        )?;
    }
    if let Some(ref c) = snmp.contact {
        tree.add_child(
            tree.root,
            &format!("set snmp contact {}", junos_quote(c)),
            false,
            false,
        )?;
    }
    for view in &snmp.v3_views {
        let inc = if view.included { "include" } else { "exclude" };
        tree.add_child(
            tree.root,
            &format!("set snmp view {} oid {} {inc}", view.name, view.oid_subtree),
            false,
            false,
        )?;
    }
    for user in &snmp.v3_users {
        if let Some(ref ak) = user.auth_secret {
            tree.add_child(
                tree.root,
                &format!(
                    "set snmp v3 usm local-engine user {} authentication-sha authentication-key {}",
                    user.username,
                    junos_quote(ak.reveal())
                ),
                false,
                false,
            )?;
        }
        if let Some(ref pk) = user.priv_secret {
            tree.add_child(
                tree.root,
                &format!(
                    "set snmp v3 usm local-engine user {} privacy-aes128 privacy-key {}",
                    user.username,
                    junos_quote(pk.reveal())
                ),
                false,
                false,
            )?;
        }
        tree.add_child(
            tree.root,
            &format!(
                "set snmp v3 vacm security-to-group security-model usm security-name {} group {}",
                user.username, user.group
            ),
            false,
            false,
        )?;
    }
    for grp in &snmp.v3_groups {
        let sec = match grp.security_level {
            SnmpV3SecurityLevel::AuthPriv => "privacy",
            SnmpV3SecurityLevel::AuthNoPriv => "authentication",
            SnmpV3SecurityLevel::NoAuthNoPriv => "none",
        };
        let rv = grp.read_view.as_deref().unwrap_or("all");
        tree.add_child(
            tree.root,
            &format!(
                "set snmp v3 vacm access group {} default-context-prefix security-model usm security-level {sec} read-view {rv}",
                grp.name
            ),
            false,
            false,
        )?;
    }
    for trap in &snmp.trap_hosts {
        let grp = trap
            .credential
            .as_ref()
            .map_or("default", SecretValue::reveal);
        tree.add_child(
            tree.root,
            &format!("set snmp trap-group {grp} targets {}", trap.host),
            false,
            false,
        )?;
    }
    for exp in &mgmt.observability.flow_exporters {
        let p = exp.port.unwrap_or(6343);
        tree.add_child(
            tree.root,
            &format!(
                "set protocols sflow collector {} udp-port {p}",
                exp.destination
            ),
            false,
            false,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 3: Huawei VRP & HP Comware 5
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn lower_vrp_comware_management(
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
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }

        if node.is_branch() {
            if tokens[0] == "user-interface" && tokens[1] == "vty" {
                let mut cfg = LineAccessConfig {
                    name: tokens[1..].join(" "),
                    ..LineAccessConfig::default()
                };
                let mut all_ok = true;
                for cid in tree.arena[top_id].children.iter() {
                    let ctext = tree.arena[cid].text.trim();
                    let ctoks: Vec<&str> = ctext.split_whitespace().collect();
                    if ctoks.len() >= 3 && ctoks[0] == "protocol" && ctoks[1] == "inbound" {
                        cfg.transport_input = vec![ctoks[2].to_ascii_lowercase()];
                        consumed.mark(cid);
                    } else if ctoks.len() >= 3 && ctoks[0] == "acl" {
                        cfg.acl_in_v4 = Some(ctoks[1].to_string());
                        record_ref(model, StructureKind::Ipv4Acl, ctoks[1], "vty acl", ctext);
                        consumed.mark(cid);
                    } else if ctoks.len() >= 2 && ctoks[0] == "authentication-mode" {
                        cfg.login_authentication = Some(ctoks[1].to_string());
                        consumed.mark(cid);
                    } else {
                        all_ok = false;
                    }
                }
                model.management_mut().access.vty_lines.push(cfg);
                if all_ok {
                    consumed.mark(top_id);
                }
                continue;
            }
            if (tokens[0] == "hwtacacs-template" || tokens[0] == "hwtacacs") && tokens.len() >= 2 {
                let gname = tokens.last().copied().unwrap_or("tacacs").to_string();
                let grp =
                    upsert_aaa_group(model.management_mut(), &gname, AaaGroupProtocol::TacacsPlus);
                let mut all_ok = true;
                for cid in tree.arena[top_id].children.iter() {
                    let ctext = tree.arena[cid].text.trim();
                    let ctoks: Vec<&str> = ctext.split_whitespace().collect();
                    if ctoks.len() >= 3 && ctoks[1].contains("shared-key") {
                        if let Some(last) = grp.servers.last_mut() {
                            last.key = ctoks.last().map(|s| SecretValue::new(*s));
                        }
                        consumed.mark(cid);
                    } else if ctoks.len() >= 3
                        && (ctoks[0] == "hwtacacs-server" || ctoks[0] == "primary")
                        && let Some(&host) = ctoks.get(2)
                    {
                        if !grp.servers.iter().any(|s| s.host == host) {
                            grp.servers.push(AaaGroupMember {
                                host: host.to_string(),
                                ..AaaGroupMember::default()
                            });
                        }
                        consumed.mark(cid);
                    } else {
                        all_ok = false;
                    }
                }
                if all_ok {
                    consumed.mark(top_id);
                }
                continue;
            }
            continue;
        }

        if tokens[0] == "dns" && tokens[1] == "domain" && tokens.len() >= 3 {
            model.management_mut().identity.domain_name = Some(tokens[2].to_string());
            consumed.mark(top_id);
        } else if tokens[0] == "dns" && tokens[1] == "server" && tokens.len() >= 3 {
            push_unique_dns(
                model.management_mut(),
                DnsServerEntry {
                    address: tokens[2].to_string(),
                    vrf: find_kw_value(&tokens, "vpn-instance").map(str::to_string),
                    source_iface: None,
                },
            );
            consumed.mark(top_id);
        } else if tokens[0] == "clock" && tokens[1] == "timezone" && tokens.len() >= 3 {
            model.management_mut().identity.timezone = Some(tokens[2..].join(" "));
            consumed.mark(top_id);
        } else if tokens[0] == "header" && tokens[1] == "login" && tokens.len() >= 4 {
            model.management_mut().identity.login_banner = Some(tokens[3..].join(" "));
            consumed.mark(top_id);
        } else if tokens[0] == "ntp-service" && tokens[1] == "unicast-server" && tokens.len() >= 3 {
            let vrf = find_kw_value(&tokens, "vpn-instance").map(str::to_string);
            let src = find_kw_value(&tokens, "source-interface").map(str::to_string);
            if let Some(ref v) = vrf {
                record_ref(model, StructureKind::Vrf, v, "ntp-service vrf", line);
            }
            push_unique_ntp(
                model.management_mut(),
                NtpServerEntry {
                    address: tokens[2].to_string(),
                    vrf,
                    source_iface: src,
                    prefer: tokens.contains(&"preference"),
                    key_id: find_kw_value(&tokens, "authentication-keyid")
                        .and_then(|s| s.parse::<u32>().ok()),
                },
            );
            consumed.mark(top_id);
        } else if tokens[0] == "stelnet" || (tokens[0] == "ssh" && tokens[1] == "server") {
            let ssh = model
                .management_mut()
                .access
                .ssh
                .get_or_insert_with(|| SshServiceConfig {
                    enabled: true,
                    version: Some(2),
                    ..SshServiceConfig::default()
                });
            ssh.enabled = true;
            if let Some(src) = find_kw_value(&tokens, "-i") {
                ssh.source_iface = Some(src.to_string());
            }
            consumed.mark(top_id);
        } else if tokens[0] == "snetconf" || tokens[0] == "netconf" {
            push_unique_api(
                model.management_mut(),
                ManagementApiConfig {
                    kind: ManagementApiKind::Netconf,
                    enabled: true,
                    port: Some(830),
                    vrf: None,
                    tls_profile: None,
                    acl: None,
                },
            );
            consumed.mark(top_id);
        } else if tokens[0] == "info-center" && tokens[1] == "loghost" && tokens.len() >= 3 {
            let vrf = find_kw_value(&tokens, "vpn-instance").map(str::to_string);
            if let Some(ref v) = vrf {
                record_ref(
                    model,
                    StructureKind::Vrf,
                    v,
                    "info-center loghost vrf",
                    line,
                );
            }
            push_unique_syslog(
                model.management_mut(),
                SyslogTarget {
                    host: tokens[2].to_string(),
                    vrf,
                    transport: None,
                    port: None,
                    facility: find_kw_value(&tokens, "facility").map(str::to_string),
                    min_severity: None,
                    source_iface: None,
                },
            );
            consumed.mark(top_id);
        } else if tokens[0] == "snmp-agent" {
            if tokens[1] == "sys-info" && tokens.len() >= 4 {
                if tokens[2] == "location" {
                    model.management_mut().observability.snmp.location =
                        Some(tokens[3..].join(" "));
                    consumed.mark(top_id);
                } else if tokens[2] == "contact" {
                    model.management_mut().observability.snmp.contact = Some(tokens[3..].join(" "));
                    consumed.mark(top_id);
                }
            } else if tokens[1] == "community" && tokens.len() >= 4 {
                let mode = if tokens[2] == "write" { "rw" } else { "ro" };
                let acl = find_kw_value(&tokens, "acl").map(str::to_string);
                model
                    .management_mut()
                    .observability
                    .snmp
                    .communities
                    .push(SnmpCommunity {
                        community: SecretValue::new(tokens[3]),
                        access_mode: mode.to_string(),
                        client_filter: acl,
                    });
                consumed.mark(top_id);
            } else if tokens[1] == "mib-view" && tokens.len() >= 5 {
                model
                    .management_mut()
                    .observability
                    .snmp
                    .v3_views
                    .push(SnmpV3View {
                        name: tokens[3].to_string(),
                        oid_subtree: tokens[4].to_string(),
                        included: tokens[2] != "excluded",
                    });
                consumed.mark(top_id);
            } else if tokens[1] == "group" && tokens.len() >= 5 {
                model
                    .management_mut()
                    .observability
                    .snmp
                    .v3_groups
                    .push(SnmpV3Group {
                        name: tokens[3].to_string(),
                        security_level: parse_snmp_sec_level(tokens[4]),
                        read_view: find_kw_value(&tokens, "read-view").map(str::to_string),
                        write_view: find_kw_value(&tokens, "write-view").map(str::to_string),
                        acl: find_kw_value(&tokens, "acl").map(str::to_string),
                    });
                consumed.mark(top_id);
            } else if tokens[1] == "usm-user" && tokens.len() >= 5 {
                let auth_proto = find_kw_value(&tokens, "authentication-mode").map(str::to_string);
                let auth_sec = tokens
                    .iter()
                    .position(|t| *t == "authentication-mode")
                    .and_then(|p| tokens.get(p + 2))
                    .map(|s| SecretValue::new(*s));
                let priv_proto = find_kw_value(&tokens, "privacy-mode").map(str::to_string);
                let priv_sec = tokens
                    .iter()
                    .position(|t| *t == "privacy-mode")
                    .and_then(|p| tokens.get(p + 2))
                    .map(|s| SecretValue::new(*s));
                model
                    .management_mut()
                    .observability
                    .snmp
                    .v3_users
                    .push(SnmpV3User {
                        username: tokens[3].to_string(),
                        group: tokens[4].to_string(),
                        auth_protocol: auth_proto,
                        auth_secret: auth_sec,
                        priv_protocol: priv_proto,
                        priv_secret: priv_sec,
                        ..SnmpV3User::default()
                    });
                consumed.mark(top_id);
            }
        } else if tokens[0] == "sflow" && tokens[1] == "collector" && tokens.len() >= 5 {
            if let Some(ip) = find_kw_value(&tokens, "ip") {
                model
                    .management_mut()
                    .observability
                    .flow_exporters
                    .push(FlowExporterConfig {
                        name: format!("sflow-{ip}"),
                        protocol: FlowExportProtocol::Sflow,
                        destination: ip.to_string(),
                        port: find_kw_value(&tokens, "port").and_then(|s| s.parse::<u16>().ok()),
                        vrf: None,
                        source_iface: None,
                        sampling_rate: None,
                    });
                consumed.mark(top_id);
            }
        } else if tokens[0] == "cpu-defend" && tokens[1] == "policy" && tokens.len() >= 3 {
            model.management_mut().copp.service_policy_in = Some(tokens[2].to_string());
            consumed.mark(top_id);
        }
    }
}

fn emit_vrp_comware_management(
    _platform: Platform,
    mgmt: &ManagementConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if let Some(ref dom) = mgmt.identity.domain_name {
        tree.add_child(tree.root, &format!("dns domain {dom}"), false, false)?;
    }
    if let Some(ref tz) = mgmt.identity.timezone {
        tree.add_child(tree.root, &format!("clock timezone {tz}"), false, false)?;
    }
    if let Some(ref b) = mgmt.identity.login_banner {
        tree.add_child(
            tree.root,
            &format!("header login information {b}"),
            false,
            false,
        )?;
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        let mut cmd = format!("dns server {}", dns.address);
        if let Some(ref v) = dns.vrf {
            cmd.push_str(&format!(" vpn-instance {v}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for ntp in &mgmt.time_and_naming.ntp_servers {
        let mut cmd = format!("ntp-service unicast-server {}", ntp.address);
        if let Some(ref v) = ntp.vrf {
            cmd.push_str(&format!(" vpn-instance {v}"));
        }
        if let Some(ref src) = ntp.source_iface {
            cmd.push_str(&format!(" source-interface {src}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for grp in mgmt.aaa.server_groups.values() {
        let gid = tree.add_child(
            tree.root,
            &format!("hwtacacs-template {}", grp.name),
            false,
            false,
        )?;
        for srv in &grp.servers {
            tree.add_child(
                gid,
                &format!("hwtacacs-server authentication {}", srv.host),
                false,
                false,
            )?;
            if let Some(ref k) = srv.key {
                tree.add_child(
                    gid,
                    &format!("hwtacacs-server shared-key {}", k.reveal()),
                    false,
                    false,
                )?;
            }
        }
    }
    if mgmt.access.ssh.is_some() {
        tree.add_child(tree.root, "stelnet server enable", false, false)?;
    }
    for vty in &mgmt.access.vty_lines {
        let vid = tree.add_child(
            tree.root,
            &format!("user-interface {}", vty.name),
            false,
            false,
        )?;
        if let Some(proto) = vty.transport_input.first() {
            tree.add_child(vid, &format!("protocol inbound {proto}"), false, false)?;
        }
        if let Some(ref a) = vty.acl_in_v4 {
            tree.add_child(vid, &format!("acl {a} inbound"), false, false)?;
        }
        if let Some(ref auth) = vty.login_authentication {
            tree.add_child(vid, &format!("authentication-mode {auth}"), false, false)?;
        }
    }
    for api in &mgmt.access.apis {
        if api.enabled && api.kind == ManagementApiKind::Netconf {
            tree.add_child(tree.root, "snetconf server enable", false, false)?;
        }
    }
    for host in &mgmt.observability.syslog_hosts {
        let mut cmd = format!("info-center loghost {}", host.host);
        if let Some(ref v) = host.vrf {
            cmd.push_str(&format!(" vpn-instance {v}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    let snmp = &mgmt.observability.snmp;
    if let Some(ref loc) = snmp.location {
        tree.add_child(
            tree.root,
            &format!("snmp-agent sys-info location {loc}"),
            false,
            false,
        )?;
    }
    if let Some(ref c) = snmp.contact {
        tree.add_child(
            tree.root,
            &format!("snmp-agent sys-info contact {c}"),
            false,
            false,
        )?;
    }
    for comm in &snmp.communities {
        let rw = if comm.access_mode.eq_ignore_ascii_case("rw") {
            "write"
        } else {
            "read"
        };
        let mut cmd = format!("snmp-agent community {rw} {}", comm.community.reveal());
        if let Some(ref acl) = comm.client_filter {
            cmd.push_str(&format!(" acl {acl}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for view in &snmp.v3_views {
        let inc = if view.included {
            "included"
        } else {
            "excluded"
        };
        tree.add_child(
            tree.root,
            &format!(
                "snmp-agent mib-view {inc} {} {}",
                view.name, view.oid_subtree
            ),
            false,
            false,
        )?;
    }
    for grp in &snmp.v3_groups {
        let sec = match grp.security_level {
            SnmpV3SecurityLevel::AuthPriv => "privacy",
            SnmpV3SecurityLevel::AuthNoPriv => "authentication",
            SnmpV3SecurityLevel::NoAuthNoPriv => "noauthentication",
        };
        let mut cmd = format!("snmp-agent group v3 {} {sec}", grp.name);
        if let Some(ref rv) = grp.read_view {
            cmd.push_str(&format!(" read-view {rv}"));
        }
        if let Some(ref a) = grp.acl {
            cmd.push_str(&format!(" acl {a}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for user in &snmp.v3_users {
        let mut cmd = format!("snmp-agent usm-user v3 {} {}", user.username, user.group);
        if let (Some(ap), Some(ak)) = (&user.auth_protocol, &user.auth_secret) {
            cmd.push_str(&format!(" authentication-mode {ap} {}", ak.reveal()));
        }
        if let (Some(pp), Some(pk)) = (&user.priv_protocol, &user.priv_secret) {
            cmd.push_str(&format!(" privacy-mode {pp} {}", pk.reveal()));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for exp in &mgmt.observability.flow_exporters {
        let p = exp.port.unwrap_or(6343);
        tree.add_child(
            tree.root,
            &format!("sflow collector 1 ip {} port {p}", exp.destination),
            false,
            false,
        )?;
    }
    if let Some(ref p) = mgmt.copp.service_policy_in {
        tree.add_child(tree.root, &format!("cpu-defend policy {p}"), false, false)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 4: Fortinet FortiOS
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn lower_fortios_management(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        let header = node.text.trim();
        if header == "config system dns" {
            let mut all_ok = true;
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                let ctoks: Vec<&str> = ctext.split_whitespace().collect();
                if ctoks.len() >= 3 && ctoks[0] == "set" {
                    if ctoks[1] == "primary" || ctoks[1] == "secondary" {
                        push_unique_dns(
                            model.management_mut(),
                            DnsServerEntry {
                                address: strip_quotes(ctoks[2]),
                                vrf: None,
                                source_iface: None,
                            },
                        );
                        consumed.mark(cid);
                    } else if ctoks[1] == "domain" {
                        model.management_mut().identity.domain_name = Some(strip_quotes(ctoks[2]));
                        consumed.mark(cid);
                    } else {
                        all_ok = false;
                    }
                } else {
                    all_ok = false;
                }
            }
            if all_ok {
                consumed.mark(top_id);
            }
        } else if header == "config system ntp" {
            let mut all_ok = true;
            let mut ntpsync_id: Option<NodeId> = None;
            let mut found_server = false;
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                if ctext == "config ntpserver" {
                    for eid in tree.arena[cid].children.iter() {
                        for sid in tree.arena[eid].children.iter() {
                            let stext = tree.arena[sid].text.trim();
                            if let Some(srv) = stext.strip_prefix("set server ") {
                                push_unique_ntp(
                                    model.management_mut(),
                                    NtpServerEntry {
                                        address: strip_quotes(srv),
                                        vrf: None,
                                        source_iface: None,
                                        prefer: false,
                                        key_id: None,
                                    },
                                );
                                found_server = true;
                            }
                            consumed.mark(sid);
                        }
                        consumed.mark(eid);
                    }
                    consumed.mark(cid);
                } else if ctext == "set ntpsync enable" {
                    ntpsync_id = Some(cid);
                } else {
                    all_ok = false;
                }
            }
            if found_server {
                if let Some(id) = ntpsync_id {
                    consumed.mark(id);
                }
                if all_ok {
                    consumed.mark(top_id);
                }
            }
        } else if header == "config log syslogd setting" {
            let mut host = None;
            let mut port = None;
            let mut facility = None;
            let mut all_ok = true;
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                if let Some(v) = ctext.strip_prefix("set server ") {
                    host = Some(strip_quotes(v));
                    consumed.mark(cid);
                } else if let Some(v) = ctext.strip_prefix("set port ") {
                    port = v.trim().parse::<u16>().ok();
                    consumed.mark(cid);
                } else if let Some(v) = ctext.strip_prefix("set facility ") {
                    facility = Some(strip_quotes(v));
                    consumed.mark(cid);
                } else if ctext.starts_with("set status ") {
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            if let Some(h) = host {
                push_unique_syslog(
                    model.management_mut(),
                    SyslogTarget {
                        host: h,
                        vrf: None,
                        transport: None,
                        port,
                        facility,
                        min_severity: None,
                        source_iface: None,
                    },
                );
            }
            if all_ok {
                consumed.mark(top_id);
            }
        } else if header == "config system snmp sysinfo" {
            let mut all_ok = true;
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                if let Some(v) = ctext.strip_prefix("set location ") {
                    model.management_mut().observability.snmp.location = Some(strip_quotes(v));
                    consumed.mark(cid);
                } else if let Some(v) = ctext.strip_prefix("set contact-info ") {
                    model.management_mut().observability.snmp.contact = Some(strip_quotes(v));
                    consumed.mark(cid);
                } else if ctext.starts_with("set status ") {
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            if all_ok {
                consumed.mark(top_id);
            }
        } else if header == "config system snmp user" {
            for eid in tree.arena[top_id].children.iter() {
                let etext = tree.arena[eid].text.trim();
                let uname = strip_quotes(etext.strip_prefix("edit ").unwrap_or(etext));
                let mut auth_proto = None;
                let mut auth_sec = None;
                let mut priv_proto = None;
                let mut priv_sec = None;
                for sid in tree.arena[eid].children.iter() {
                    let stext = tree.arena[sid].text.trim();
                    if let Some(v) = stext.strip_prefix("set auth-proto ") {
                        auth_proto = Some(strip_quotes(v));
                    } else if let Some(v) = stext.strip_prefix("set auth-pwd ") {
                        auth_sec = Some(SecretValue::new(strip_quotes(v)));
                    } else if let Some(v) = stext.strip_prefix("set priv-proto ") {
                        priv_proto = Some(strip_quotes(v));
                    } else if let Some(v) = stext.strip_prefix("set priv-pwd ") {
                        priv_sec = Some(SecretValue::new(strip_quotes(v)));
                    }
                    consumed.mark(sid);
                }
                model
                    .management_mut()
                    .observability
                    .snmp
                    .v3_users
                    .push(SnmpV3User {
                        username: uname,
                        group: "snmpv3".to_string(),
                        auth_protocol: auth_proto,
                        auth_secret: auth_sec,
                        priv_protocol: priv_proto,
                        priv_secret: priv_sec,
                        ..SnmpV3User::default()
                    });
                consumed.mark(eid);
            }
            consumed.mark(top_id);
        } else if header == "config system admin" {
            for eid in tree.arena[top_id].children.iter() {
                let etext = tree.arena[eid].text.trim();
                let uname = strip_quotes(etext.strip_prefix("edit ").unwrap_or(etext));
                let mut role = None;
                let mut secret = None;
                for sid in tree.arena[eid].children.iter() {
                    let stext = tree.arena[sid].text.trim();
                    if let Some(v) = stext.strip_prefix("set accprofile ") {
                        role = Some(strip_quotes(v));
                    } else if let Some(v) = stext.strip_prefix("set password ") {
                        secret = Some(SecretValue::new(strip_quotes(v)));
                    }
                    consumed.mark(sid);
                }
                model.management_mut().aaa.local_users.insert(
                    uname.clone(),
                    LocalUser {
                        username: uname,
                        role,
                        secret,
                        ..LocalUser::default()
                    },
                );
                consumed.mark(eid);
            }
            consumed.mark(top_id);
        } else if header == "config system netflow" || header == "config system sflow" {
            let proto = if header == "config system sflow" {
                FlowExportProtocol::Sflow
            } else {
                FlowExportProtocol::NetFlowV9
            };
            let mut dest = None;
            let mut port = None;
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                if let Some(v) = ctext.strip_prefix("set collector-ip ") {
                    dest = Some(strip_quotes(v));
                } else if let Some(v) = ctext.strip_prefix("set collector-port ") {
                    port = v.trim().parse::<u16>().ok();
                }
                consumed.mark(cid);
            }
            if let Some(d) = dest {
                model
                    .management_mut()
                    .observability
                    .flow_exporters
                    .push(FlowExporterConfig {
                        name: format!("forti-{d}"),
                        protocol: proto,
                        destination: d,
                        port,
                        vrf: None,
                        source_iface: None,
                        sampling_rate: None,
                    });
            }
            consumed.mark(top_id);
        }
    }
}

fn emit_fortios_management(mgmt: &ManagementConfig, tree: &mut Tree) -> Result<(), RenderError> {
    if mgmt.identity.domain_name.is_some() || !mgmt.time_and_naming.dns_servers.is_empty() {
        let did = tree.add_child(tree.root, "config system dns", false, false)?;
        if let Some(ref dom) = mgmt.identity.domain_name {
            tree.add_child(did, &format!("set domain \"{dom}\""), false, false)?;
        }
        if let Some(first) = mgmt.time_and_naming.dns_servers.first() {
            tree.add_child(did, &format!("set primary {}", first.address), false, false)?;
        }
        if let Some(second) = mgmt.time_and_naming.dns_servers.get(1) {
            tree.add_child(
                did,
                &format!("set secondary {}", second.address),
                false,
                false,
            )?;
        }
    }
    if !mgmt.time_and_naming.ntp_servers.is_empty() {
        let nid = tree.add_child(tree.root, "config system ntp", false, false)?;
        tree.add_child(nid, "set ntpsync enable", false, false)?;
        let sid = tree.add_child(nid, "config ntpserver", false, false)?;
        for (idx, ntp) in mgmt.time_and_naming.ntp_servers.iter().enumerate() {
            let eid = tree.add_child(sid, &format!("edit {}", idx + 1), false, false)?;
            tree.add_child(
                eid,
                &format!("set server \"{}\"", ntp.address),
                false,
                false,
            )?;
        }
    }
    if !mgmt.aaa.local_users.is_empty() {
        let aid = tree.add_child(tree.root, "config system admin", false, false)?;
        for user in mgmt.aaa.local_users.values() {
            let eid = tree.add_child(aid, &format!("edit \"{}\"", user.username), false, false)?;
            if let Some(ref r) = user.role {
                tree.add_child(eid, &format!("set accprofile \"{r}\""), false, false)?;
            }
            if let Some(ref s) = user.secret {
                tree.add_child(eid, &format!("set password {}", s.reveal()), false, false)?;
            }
        }
    }
    if let Some(host) = mgmt.observability.syslog_hosts.first() {
        let lid = tree.add_child(tree.root, "config log syslogd setting", false, false)?;
        tree.add_child(lid, "set status enable", false, false)?;
        tree.add_child(lid, &format!("set server \"{}\"", host.host), false, false)?;
        if let Some(p) = host.port {
            tree.add_child(lid, &format!("set port {p}"), false, false)?;
        }
        if let Some(ref f) = host.facility {
            tree.add_child(lid, &format!("set facility {f}"), false, false)?;
        }
    }
    let snmp = &mgmt.observability.snmp;
    if snmp.location.is_some() || snmp.contact.is_some() {
        let sid = tree.add_child(tree.root, "config system snmp sysinfo", false, false)?;
        tree.add_child(sid, "set status enable", false, false)?;
        if let Some(ref loc) = snmp.location {
            tree.add_child(sid, &format!("set location \"{loc}\""), false, false)?;
        }
        if let Some(ref c) = snmp.contact {
            tree.add_child(sid, &format!("set contact-info \"{c}\""), false, false)?;
        }
    }
    if !snmp.v3_users.is_empty() {
        let uid = tree.add_child(tree.root, "config system snmp user", false, false)?;
        for user in &snmp.v3_users {
            let eid = tree.add_child(uid, &format!("edit \"{}\"", user.username), false, false)?;
            if let Some(ref ap) = user.auth_protocol {
                tree.add_child(eid, &format!("set auth-proto {ap}"), false, false)?;
            }
            if let Some(ref ak) = user.auth_secret {
                tree.add_child(eid, &format!("set auth-pwd {}", ak.reveal()), false, false)?;
            }
            if let Some(ref pp) = user.priv_protocol {
                tree.add_child(eid, &format!("set priv-proto {pp}"), false, false)?;
            }
            if let Some(ref pk) = user.priv_secret {
                tree.add_child(eid, &format!("set priv-pwd {}", pk.reveal()), false, false)?;
            }
        }
    }
    for exp in &mgmt.observability.flow_exporters {
        let hdr = if exp.protocol == FlowExportProtocol::Sflow {
            "config system sflow"
        } else {
            "config system netflow"
        };
        let fid = tree.add_child(tree.root, hdr, false, false)?;
        tree.add_child(
            fid,
            &format!("set collector-ip {}", exp.destination),
            false,
            false,
        )?;
        if let Some(p) = exp.port {
            tree.add_child(fid, &format!("set collector-port {p}"), false, false)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 5: Nokia SR Linux (`set / system ...`)
// ---------------------------------------------------------------------------

fn lower_srl_management(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        let line = node.text.trim();
        let body = line
            .strip_prefix("set / ")
            .or_else(|| line.strip_prefix("set /"))
            .unwrap_or(line);
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        if tokens[0] == "system" {
            match tokens[1] {
                "clock" if tokens[2] == "timezone" && tokens.len() >= 4 => {
                    model.management_mut().identity.timezone = Some(tokens[3].to_string());
                    consumed.mark(top_id);
                }
                "banner" if tokens[2] == "login-banner" && tokens.len() >= 4 => {
                    model.management_mut().identity.login_banner =
                        Some(strip_quotes(&tokens[3..].join(" ")));
                    consumed.mark(top_id);
                }
                "dns" => {
                    let vrf = find_kw_value(&tokens, "network-instance").map(str::to_string);
                    if let Some(ref v) = vrf {
                        record_ref(
                            model,
                            StructureKind::Vrf,
                            v,
                            "srl dns network-instance",
                            line,
                        );
                    }
                    if let Some(pos) = tokens.iter().position(|t| *t == "server-list") {
                        for tok in &tokens[pos + 1..] {
                            let clean = tok.trim_matches(|c| c == '[' || c == ']' || c == ',');
                            if !clean.is_empty() {
                                push_unique_dns(
                                    model.management_mut(),
                                    DnsServerEntry {
                                        address: clean.to_string(),
                                        vrf: vrf.clone(),
                                        source_iface: None,
                                    },
                                );
                            }
                        }
                        consumed.mark(top_id);
                    } else if let Some(pos) = tokens.iter().position(|t| *t == "search-list") {
                        for tok in &tokens[pos + 1..] {
                            let clean = tok.trim_matches(|c| c == '[' || c == ']' || c == ',');
                            if !clean.is_empty() {
                                model.management_mut().identity.domain_name =
                                    Some(clean.to_string());
                            }
                        }
                        consumed.mark(top_id);
                    }
                }
                "ntp" => {
                    let vrf = find_kw_value(&tokens, "network-instance").map(str::to_string);
                    if let Some(ref v) = vrf {
                        record_ref(
                            model,
                            StructureKind::Vrf,
                            v,
                            "srl ntp network-instance",
                            line,
                        );
                    }
                    if let Some(addr) = find_kw_value(&tokens, "server") {
                        push_unique_ntp(
                            model.management_mut(),
                            NtpServerEntry {
                                address: addr.to_string(),
                                vrf,
                                source_iface: None,
                                prefer: tokens.contains(&"prefer"),
                                key_id: None,
                            },
                        );
                        consumed.mark(top_id);
                    }
                }
                "ssh-server" => {
                    let vrf = find_kw_value(&tokens, "network-instance").map(str::to_string);
                    if let Some(ref v) = vrf {
                        record_ref(model, StructureKind::Vrf, v, "srl ssh-server vrf", line);
                    }
                    let ssh =
                        model
                            .management_mut()
                            .access
                            .ssh
                            .get_or_insert_with(|| SshServiceConfig {
                                enabled: true,
                                version: Some(2),
                                ..SshServiceConfig::default()
                            });
                    if vrf.is_some() {
                        ssh.vrf = vrf;
                    }
                    consumed.mark(top_id);
                }
                "gnmi-server" => {
                    let vrf = find_kw_value(&tokens, "network-instance").map(str::to_string);
                    let port = find_kw_value(&tokens, "port").and_then(|s| s.parse::<u16>().ok());
                    let tls = find_kw_value(&tokens, "tls-profile").map(str::to_string);
                    if let Some(ref v) = vrf {
                        record_ref(model, StructureKind::Vrf, v, "srl gnmi-server vrf", line);
                    }
                    push_unique_api(
                        model.management_mut(),
                        ManagementApiConfig {
                            kind: ManagementApiKind::Gnmi,
                            enabled: true,
                            port: port.or(Some(57400)),
                            vrf,
                            tls_profile: tls,
                            acl: None,
                        },
                    );
                    consumed.mark(top_id);
                }
                "logging" => {
                    let vrf = find_kw_value(&tokens, "network-instance").map(str::to_string);
                    if let Some(host) = find_kw_value(&tokens, "remote-server") {
                        if let Some(ref v) = vrf {
                            record_ref(model, StructureKind::Vrf, v, "srl logging vrf", line);
                        }
                        push_unique_syslog(
                            model.management_mut(),
                            SyslogTarget {
                                host: host.to_string(),
                                vrf,
                                transport: find_kw_value(&tokens, "transport").map(str::to_string),
                                port: find_kw_value(&tokens, "remote-port")
                                    .and_then(|s| s.parse::<u16>().ok()),
                                facility: None,
                                min_severity: None,
                                source_iface: None,
                            },
                        );
                        consumed.mark(top_id);
                    }
                }
                "sflow" => {
                    if let Some(addr) = find_kw_value(&tokens, "collector-address") {
                        let vrf = find_kw_value(&tokens, "network-instance").map(str::to_string);
                        if let Some(ref v) = vrf {
                            record_ref(model, StructureKind::Vrf, v, "srl sflow vrf", line);
                        }
                        model.management_mut().observability.flow_exporters.push(
                            FlowExporterConfig {
                                name: format!("sflow-{addr}"),
                                protocol: FlowExportProtocol::Sflow,
                                destination: addr.to_string(),
                                port: find_kw_value(&tokens, "port")
                                    .and_then(|s| s.parse::<u16>().ok()),
                                vrf,
                                source_iface: None,
                                sampling_rate: None,
                            },
                        );
                        consumed.mark(top_id);
                    }
                }
                "snmp" => {
                    if let Some(loc) = find_kw_value(&tokens, "location") {
                        model.management_mut().observability.snmp.location =
                            Some(strip_quotes(loc));
                        consumed.mark(top_id);
                    } else if let Some(c) = find_kw_value(&tokens, "contact") {
                        model.management_mut().observability.snmp.contact = Some(strip_quotes(c));
                        consumed.mark(top_id);
                    }
                }
                _ => {}
            }
        } else if tokens[0] == "acl" && tokens[1] == "cpm-filter" {
            if let Some(acl) = find_kw_value(&tokens, "ipv4-filter") {
                model.management_mut().copp.host_protect_acl_v4 = Some(acl.to_string());
                record_ref(model, StructureKind::Ipv4Acl, acl, "srl cpm-filter", line);
                consumed.mark(top_id);
            }
        }
    }
}

fn emit_srl_management(mgmt: &ManagementConfig, tree: &mut Tree) -> Result<(), RenderError> {
    if let Some(ref tz) = mgmt.identity.timezone {
        tree.add_child(
            tree.root,
            &format!("set / system clock timezone {tz}"),
            false,
            false,
        )?;
    }
    if let Some(ref b) = mgmt.identity.login_banner {
        tree.add_child(
            tree.root,
            &format!("set / system banner login-banner \"{b}\""),
            false,
            false,
        )?;
    }
    if let Some(ref dom) = mgmt.identity.domain_name {
        tree.add_child(
            tree.root,
            &format!("set / system dns search-list [ {dom} ]"),
            false,
            false,
        )?;
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        let vrf = dns.vrf.as_deref().unwrap_or("default");
        tree.add_child(
            tree.root,
            &format!(
                "set / system dns network-instance {vrf} server-list [ {} ]",
                dns.address
            ),
            false,
            false,
        )?;
    }
    for ntp in &mgmt.time_and_naming.ntp_servers {
        let vrf = ntp.vrf.as_deref().unwrap_or("default");
        tree.add_child(
            tree.root,
            &format!(
                "set / system ntp network-instance {vrf} server {}",
                ntp.address
            ),
            false,
            false,
        )?;
    }
    if let Some(ref ssh) = mgmt.access.ssh {
        let vrf = ssh.vrf.as_deref().unwrap_or("default");
        tree.add_child(
            tree.root,
            &format!("set / system ssh-server mgmt network-instance {vrf} admin-state enable"),
            false,
            false,
        )?;
    }
    for api in &mgmt.access.apis {
        if api.enabled && api.kind == ManagementApiKind::Gnmi {
            let vrf = api.vrf.as_deref().unwrap_or("default");
            let mut cmd =
                format!("set / system gnmi-server network-instance {vrf} admin-state enable");
            if let Some(p) = api.port {
                cmd.push_str(&format!(" port {p}"));
            }
            if let Some(ref tls) = api.tls_profile {
                cmd.push_str(&format!(" tls-profile {tls}"));
            }
            tree.add_child(tree.root, &cmd, false, false)?;
        }
    }
    for host in &mgmt.observability.syslog_hosts {
        let vrf = host.vrf.as_deref().unwrap_or("default");
        let mut cmd = format!(
            "set / system logging network-instance {vrf} remote-server {}",
            host.host
        );
        if let Some(p) = host.port {
            cmd.push_str(&format!(" remote-port {p}"));
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    let snmp = &mgmt.observability.snmp;
    if let Some(ref loc) = snmp.location {
        tree.add_child(
            tree.root,
            &format!("set / system snmp location \"{loc}\""),
            false,
            false,
        )?;
    }
    if let Some(ref c) = snmp.contact {
        tree.add_child(
            tree.root,
            &format!("set / system snmp contact \"{c}\""),
            false,
            false,
        )?;
    }
    for (idx, exp) in mgmt.observability.flow_exporters.iter().enumerate() {
        let vrf = exp.vrf.as_deref().unwrap_or("mgmt");
        let p = exp.port.unwrap_or(6343);
        tree.add_child(
            tree.root,
            &format!(
                "set / system sflow collector {} collector-address {} port {p} network-instance {vrf}",
                idx + 1,
                exp.destination
            ),
            false,
            false,
        )?;
    }
    if let Some(ref acl) = mgmt.copp.host_protect_acl_v4 {
        tree.add_child(
            tree.root,
            &format!("set / acl cpm-filter ipv4-filter {acl}"),
            false,
            false,
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 6: VyOS (`set system ...` / `set service ...`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn lower_vyos_management(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for top_id in top_ids {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let Some(node) = tree.get(top_id) else {
            continue;
        };
        let line = node.text.trim();
        let body = line.strip_prefix("set ").unwrap_or(line);
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }

        if tokens[0] == "system" {
            match tokens[1] {
                "domain-name" => {
                    model.management_mut().identity.domain_name = Some(strip_quotes(tokens[2]));
                    consumed.mark(top_id);
                }
                "time-zone" => {
                    model.management_mut().identity.timezone = Some(strip_quotes(tokens[2]));
                    consumed.mark(top_id);
                }
                "ntp" if tokens[2] == "server" && tokens.len() >= 4 => {
                    push_unique_ntp(
                        model.management_mut(),
                        NtpServerEntry {
                            address: strip_quotes(tokens[3]),
                            vrf: find_kw_value(&tokens, "vrf").map(str::to_string),
                            source_iface: None,
                            prefer: tokens.contains(&"prefer"),
                            key_id: None,
                        },
                    );
                    consumed.mark(top_id);
                }
                "name-server" => {
                    push_unique_dns(
                        model.management_mut(),
                        DnsServerEntry {
                            address: strip_quotes(tokens[2]),
                            vrf: None,
                            source_iface: None,
                        },
                    );
                    consumed.mark(top_id);
                }
                "login" if tokens[2] == "banner" && tokens.len() >= 5 => {
                    model.management_mut().identity.login_banner =
                        Some(strip_quotes(&tokens[4..].join(" ")));
                    consumed.mark(top_id);
                }
                "login" if tokens[2] == "user" && tokens.len() >= 6 => {
                    let uname = strip_quotes(tokens[3]);
                    let user = model
                        .management_mut()
                        .aaa
                        .local_users
                        .entry(uname.clone())
                        .or_insert_with(|| LocalUser {
                            username: uname,
                            ..LocalUser::default()
                        });
                    if let Some(pwd) = find_kw_value(&tokens, "encrypted-password") {
                        user.secret = Some(SecretValue::new(strip_quotes(pwd)));
                        consumed.mark(top_id);
                    }
                }
                "syslog" if tokens[2] == "host" && tokens.len() >= 4 => {
                    push_unique_syslog(
                        model.management_mut(),
                        SyslogTarget {
                            host: strip_quotes(tokens[3]),
                            vrf: None,
                            transport: None,
                            port: None,
                            facility: find_kw_value(&tokens, "facility").map(str::to_string),
                            min_severity: find_kw_value(&tokens, "level").map(str::to_string),
                            source_iface: None,
                        },
                    );
                    consumed.mark(top_id);
                }
                "sflow" if tokens[2] == "server" && tokens.len() >= 4 => {
                    let dest = strip_quotes(tokens[3]);
                    model
                        .management_mut()
                        .observability
                        .flow_exporters
                        .push(FlowExporterConfig {
                            name: format!("sflow-{dest}"),
                            protocol: FlowExportProtocol::Sflow,
                            destination: dest,
                            port: find_kw_value(&tokens, "port")
                                .and_then(|s| s.parse::<u16>().ok()),
                            vrf: None,
                            source_iface: None,
                            sampling_rate: None,
                        });
                    consumed.mark(top_id);
                }
                _ => {}
            }
        } else if tokens[0] == "service" {
            match tokens[1] {
                "ssh" => {
                    let ssh =
                        model
                            .management_mut()
                            .access
                            .ssh
                            .get_or_insert_with(|| SshServiceConfig {
                                enabled: true,
                                version: Some(2),
                                ..SshServiceConfig::default()
                            });
                    if let Some(v) = find_kw_value(&tokens, "vrf") {
                        ssh.vrf = Some(strip_quotes(v));
                        record_ref(model, StructureKind::Vrf, v, "vyos ssh vrf", line);
                    }
                    consumed.mark(top_id);
                }
                "https" => {
                    push_unique_api(
                        model.management_mut(),
                        ManagementApiConfig {
                            kind: ManagementApiKind::Https,
                            enabled: true,
                            port: find_kw_value(&tokens, "port")
                                .and_then(|s| s.parse::<u16>().ok())
                                .or(Some(443)),
                            vrf: find_kw_value(&tokens, "vrf").map(strip_quotes),
                            tls_profile: None,
                            acl: None,
                        },
                    );
                    consumed.mark(top_id);
                }
                "snmp" => {
                    if tokens[2] == "location" && tokens.len() >= 4 {
                        model.management_mut().observability.snmp.location =
                            Some(strip_quotes(&tokens[3..].join(" ")));
                        consumed.mark(top_id);
                    } else if tokens[2] == "contact" && tokens.len() >= 4 {
                        model.management_mut().observability.snmp.contact =
                            Some(strip_quotes(&tokens[3..].join(" ")));
                        consumed.mark(top_id);
                    } else if tokens[2] == "community" && tokens.len() >= 4 {
                        let comm = strip_quotes(tokens[3]);
                        let mode = find_kw_value(&tokens, "authorization")
                            .map_or_else(|| "ro".to_string(), strip_quotes);
                        model
                            .management_mut()
                            .observability
                            .snmp
                            .communities
                            .push(SnmpCommunity {
                                community: SecretValue::new(comm),
                                access_mode: mode,
                                client_filter: None,
                            });
                        consumed.mark(top_id);
                    } else if tokens[2] == "v3" && tokens.len() >= 6 {
                        if tokens[3] == "view" {
                            model
                                .management_mut()
                                .observability
                                .snmp
                                .v3_views
                                .push(SnmpV3View {
                                    name: strip_quotes(tokens[4]),
                                    oid_subtree: find_kw_value(&tokens, "oid")
                                        .map_or_else(|| "1".to_string(), strip_quotes),
                                    included: true,
                                });
                            consumed.mark(top_id);
                        } else if tokens[3] == "group" {
                            model
                                .management_mut()
                                .observability
                                .snmp
                                .v3_groups
                                .push(SnmpV3Group {
                                    name: strip_quotes(tokens[4]),
                                    security_level: SnmpV3SecurityLevel::AuthPriv,
                                    read_view: find_kw_value(&tokens, "view").map(strip_quotes),
                                    write_view: None,
                                    acl: None,
                                });
                            consumed.mark(top_id);
                        } else if tokens[3] == "user" {
                            let uname = strip_quotes(tokens[4]);
                            let snmp = &mut model.management_mut().observability.snmp;
                            let user = if let Some(u) =
                                snmp.v3_users.iter_mut().find(|u| u.username == uname)
                            {
                                u
                            } else {
                                snmp.v3_users.push(SnmpV3User {
                                    username: uname,
                                    group: "default".to_string(),
                                    ..SnmpV3User::default()
                                });
                                snmp.v3_users.last_mut().expect("just pushed")
                            };
                            if tokens[5] == "auth"
                                && let Some(pwd) = find_kw_value(&tokens, "encrypted-password")
                            {
                                user.auth_protocol = Some("sha".to_string());
                                user.auth_secret = Some(SecretValue::new(strip_quotes(pwd)));
                            } else if tokens[5] == "privacy"
                                && let Some(pwd) = find_kw_value(&tokens, "encrypted-password")
                            {
                                user.priv_protocol = Some("aes128".to_string());
                                user.priv_secret = Some(SecretValue::new(strip_quotes(pwd)));
                            } else if tokens[5] == "group" && tokens.len() >= 7 {
                                user.group = strip_quotes(tokens[6]);
                            }
                            consumed.mark(top_id);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn emit_vyos_management(mgmt: &ManagementConfig, tree: &mut Tree) -> Result<(), RenderError> {
    if let Some(ref dom) = mgmt.identity.domain_name {
        tree.add_child(
            tree.root,
            &format!("set system domain-name {}", junos_quote(dom)),
            false,
            false,
        )?;
    }
    if let Some(ref tz) = mgmt.identity.timezone {
        tree.add_child(
            tree.root,
            &format!("set system time-zone {}", junos_quote(tz)),
            false,
            false,
        )?;
    }
    if let Some(ref b) = mgmt.identity.login_banner {
        tree.add_child(
            tree.root,
            &format!("set system login banner pre-login {}", junos_quote(b)),
            false,
            false,
        )?;
    }
    for ntp in &mgmt.time_and_naming.ntp_servers {
        let mut cmd = format!("set system ntp server {}", ntp.address);
        if ntp.prefer {
            cmd.push_str(" prefer");
        }
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        tree.add_child(
            tree.root,
            &format!("set system name-server {}", dns.address),
            false,
            false,
        )?;
    }
    for user in mgmt.aaa.local_users.values() {
        if let Some(ref sec) = user.secret {
            tree.add_child(
                tree.root,
                &format!(
                    "set system login user {} authentication encrypted-password {}",
                    user.username,
                    junos_quote(sec.reveal())
                ),
                false,
                false,
            )?;
        }
    }
    if let Some(ref ssh) = mgmt.access.ssh {
        let cmd = match &ssh.vrf {
            Some(v) => format!("set service ssh vrf {v}"),
            None => "set service ssh port 22".to_string(),
        };
        tree.add_child(tree.root, &cmd, false, false)?;
    }
    for api in &mgmt.access.apis {
        if api.enabled && api.kind == ManagementApiKind::Https {
            let p = api.port.unwrap_or(443);
            tree.add_child(
                tree.root,
                &format!("set service https port {p}"),
                false,
                false,
            )?;
        }
    }
    for host in &mgmt.observability.syslog_hosts {
        let fac = host.facility.as_deref().unwrap_or("all");
        let sev = host.min_severity.as_deref().unwrap_or("info");
        tree.add_child(
            tree.root,
            &format!(
                "set system syslog host {} facility {fac} level {sev}",
                host.host
            ),
            false,
            false,
        )?;
    }
    let snmp = &mgmt.observability.snmp;
    if let Some(ref loc) = snmp.location {
        tree.add_child(
            tree.root,
            &format!("set service snmp location {}", junos_quote(loc)),
            false,
            false,
        )?;
    }
    if let Some(ref c) = snmp.contact {
        tree.add_child(
            tree.root,
            &format!("set service snmp contact {}", junos_quote(c)),
            false,
            false,
        )?;
    }
    for comm in &snmp.communities {
        tree.add_child(
            tree.root,
            &format!(
                "set service snmp community {} authorization {}",
                comm.community.reveal(),
                comm.access_mode
            ),
            false,
            false,
        )?;
    }
    for view in &snmp.v3_views {
        tree.add_child(
            tree.root,
            &format!(
                "set service snmp v3 view {} oid {}",
                view.name, view.oid_subtree
            ),
            false,
            false,
        )?;
    }
    for grp in &snmp.v3_groups {
        let rv = grp.read_view.as_deref().unwrap_or("all");
        tree.add_child(
            tree.root,
            &format!("set service snmp v3 group {} view {rv}", grp.name),
            false,
            false,
        )?;
    }
    for user in &snmp.v3_users {
        tree.add_child(
            tree.root,
            &format!(
                "set service snmp v3 user {} group {}",
                user.username, user.group
            ),
            false,
            false,
        )?;
        if let Some(ref ak) = user.auth_secret {
            tree.add_child(
                tree.root,
                &format!(
                    "set service snmp v3 user {} auth encrypted-password {}",
                    user.username,
                    junos_quote(ak.reveal())
                ),
                false,
                false,
            )?;
        }
        if let Some(ref pk) = user.priv_secret {
            tree.add_child(
                tree.root,
                &format!(
                    "set service snmp v3 user {} privacy encrypted-password {}",
                    user.username,
                    junos_quote(pk.reveal())
                ),
                false,
                false,
            )?;
        }
    }
    for exp in &mgmt.observability.flow_exporters {
        let p = exp.port.unwrap_or(6343);
        tree.add_child(
            tree.root,
            &format!("set system sflow server {} port {p}", exp.destination),
            false,
            false,
        )?;
    }
    Ok(())
}
