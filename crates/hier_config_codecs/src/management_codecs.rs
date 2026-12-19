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

use std::fmt::Display;

use hier_config_core::{Node, NodeId, Platform, Tree};
use hier_config_ir::{
    AaaGroupMember, AaaGroupProtocol, AaaLoginMethodList, AaaMethodList, AaaServerGroup,
    ConsumedNodes, DnsServerEntry, FlowExportProtocol, FlowExporterConfig, LineAccessConfig,
    LocalUser, ManagementApiConfig, ManagementApiKind, ManagementConfig, NeutralConfig,
    NtpServerEntry, PkiConfig, PkiTrustpoint, RenderError, SecretValue, SnmpCommunity,
    SnmpTrapHost, SnmpV3Group, SnmpV3SecurityLevel, SnmpV3User, SnmpV3View, SshServiceConfig,
    StructureId, StructureKind, StructureRef, SyslogTarget, TelemetryDestinationGroup,
    TelemetrySensorGroup, TelemetrySubscription, TlsSslProfile,
};

// ---------------------------------------------------------------------------
// Public Dispatch
// ---------------------------------------------------------------------------

/// Lowers Ring 1b management-plane stanzas from `tree` into `model.management`,
/// marking all consumed nodes in `consumed`.
pub fn lower_platform_management(
    platform: Platform,
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut ctx = LowerCtx { model, consumed };
    match platform {
        Platform::CiscoIos
        | Platform::CiscoXr
        | Platform::CiscoNxos
        | Platform::AristaEos
        | Platform::ArubaAoscx
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::Generic => lower_cisco_style_management(tree, &mut ctx),
        Platform::JuniperJunos => lower_junos_management(tree, &mut ctx),
        Platform::HuaweiVrp | Platform::HpComware5 => lower_vrp_comware_management(tree, &mut ctx),
        Platform::FortinetFortios => lower_fortios_management(tree, &mut ctx),
        Platform::NokiaSrl => lower_srl_management(tree, &mut ctx),
        Platform::Vyos => lower_vyos_management(tree, &mut ctx),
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
    let mut em = Em(tree);
    match platform {
        Platform::CiscoIos
        | Platform::CiscoXr
        | Platform::CiscoNxos
        | Platform::AristaEos
        | Platform::ArubaAoscx
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::Generic => emit_cisco_style_management(platform, mgmt, &mut em),
        Platform::JuniperJunos => emit_junos_management(mgmt, &mut em),
        Platform::HuaweiVrp | Platform::HpComware5 => emit_vrp_comware_management(mgmt, &mut em),
        Platform::FortinetFortios => emit_fortios_management(mgmt, &mut em),
        Platform::NokiaSrl => emit_srl_management(mgmt, &mut em),
        Platform::Vyos => emit_vyos_management(mgmt, &mut em),
    }
}

// ---------------------------------------------------------------------------
// Shared Lowering Context, Emitter, and Token/Redaction Helpers
// ---------------------------------------------------------------------------

struct LowerCtx<'a> {
    model: &'a mut NeutralConfig,
    consumed: &'a mut ConsumedNodes,
}

impl LowerCtx<'_> {
    fn m(&mut self) -> &mut ManagementConfig {
        self.model.management_mut()
    }

    fn mark(&mut self, id: NodeId) {
        self.consumed.mark(id);
    }

    fn record_ref(&mut self, kind: StructureKind, name: &str, context: &str, line: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
            return;
        }
        let redacted = redact_mgmt_ref_line(line);
        let target = StructureId::new(kind, trimmed);
        if self
            .model
            .structure_references
            .as_deref()
            .is_some_and(|refs| {
                refs.iter().any(|r| {
                    r.target == target
                        && (r.line_text.as_deref() == Some(redacted.as_str())
                            || r.line_text.as_deref() == Some(line))
                })
            })
        {
            return;
        }
        self.model.structure_references_mut().push(StructureRef {
            target,
            context: context.to_string(),
            line_text: Some(redacted),
        });
    }

    fn vrf_ref(&mut self, vrf: Option<&str>, context: &str, line: &str) {
        if let Some(v) = vrf {
            self.record_ref(StructureKind::Vrf, v, context, line);
        }
    }

    fn acl_ref(&mut self, acl: Option<&str>, context: &str, line: &str) {
        if let Some(a) = acl {
            self.record_ref(StructureKind::Ipv4Acl, a, context, line);
        }
    }

    fn aaa_group(&mut self, name: &str, protocol: AaaGroupProtocol) -> &mut AaaServerGroup {
        self.m()
            .aaa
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

    fn ssh(&mut self, default_ver: Option<u8>) -> &mut SshServiceConfig {
        self.m().access.ssh.get_or_insert_with(|| SshServiceConfig {
            enabled: true,
            version: default_ver,
            ..SshServiceConfig::default()
        })
    }

    fn user(&mut self, username: String) -> &mut LocalUser {
        self.m()
            .aaa
            .local_users
            .entry(username.clone())
            .or_insert_with(|| LocalUser {
                username,
                ..LocalUser::default()
            })
    }

    fn snmp_user(&mut self, username: &str, default_group: &str) -> &mut SnmpV3User {
        let users = &mut self.m().observability.snmp.v3_users;
        if let Some(pos) = users.iter().position(|u| u.username == username) {
            return &mut users[pos];
        }
        users.push(SnmpV3User {
            username: username.to_string(),
            group: default_group.to_string(),
            ..SnmpV3User::default()
        });
        users.last_mut().expect("just pushed")
    }

    fn pki(&mut self) -> &mut PkiConfig {
        self.m()
            .pki
            .get_or_insert_with(|| Box::new(PkiConfig::default()))
    }

    fn ntp(&mut self, entry: NtpServerEntry) {
        let list = &mut self.m().time_and_naming.ntp_servers;
        if !list.contains(&entry) {
            list.push(entry);
        }
    }

    fn dns(&mut self, address: String, vrf: Option<String>) {
        let entry = DnsServerEntry {
            address,
            vrf,
            source_iface: None,
        };
        let list = &mut self.m().time_and_naming.dns_servers;
        if !list.contains(&entry) {
            list.push(entry);
        }
    }

    fn syslog(&mut self, entry: SyslogTarget) {
        let list = &mut self.m().observability.syslog_hosts;
        if !list.contains(&entry) {
            list.push(entry);
        }
    }

    fn push_api(&mut self, entry: ManagementApiConfig) {
        let apis = &mut self.m().access.apis;
        if let Some(existing) = apis
            .iter_mut()
            .find(|a| a.kind == entry.kind && a.vrf == entry.vrf)
        {
            *existing = entry;
        } else {
            apis.push(entry);
        }
    }

    fn api(
        &mut self,
        kind: ManagementApiKind,
        port: Option<u16>,
        vrf: Option<String>,
        tls_profile: Option<String>,
    ) {
        self.push_api(ManagementApiConfig {
            kind,
            enabled: true,
            port,
            vrf,
            tls_profile,
            acl: None,
        });
    }

    fn sflow(&mut self, name: String, destination: String, port: Option<u16>, vrf: Option<String>) {
        self.m()
            .observability
            .flow_exporters
            .push(FlowExporterConfig {
                name,
                protocol: FlowExportProtocol::Sflow,
                destination,
                port,
                vrf,
                source_iface: None,
                sampling_rate: None,
            });
    }

    fn walk(
        &mut self,
        tree: &Tree,
        parent: NodeId,
        mut f: impl FnMut(&mut Self, NodeId, &str, &[&str]) -> bool,
    ) -> bool {
        let mut all_ok = true;
        for cid in tree.arena[parent].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            let ctoks: Vec<&str> = ctext.split_whitespace().collect();
            if f(self, cid, ctext, &ctoks) {
                self.consumed.mark(cid);
            } else {
                all_ok = false;
            }
        }
        all_ok
    }
}

struct Em<'a>(&'a mut Tree);

impl Em<'_> {
    fn r(&mut self, text: &str) -> Result<NodeId, RenderError> {
        Ok(self.0.add_child(self.0.root, text, false, false)?)
    }
    fn c(&mut self, p: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(self.0.add_child(p, text, false, false)?)
    }
    fn ro(&mut self, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.r(&format!("{k} {v}"))?;
        }
        Ok(())
    }
    fn co(&mut self, p: NodeId, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.c(p, &format!("{k} {v}"))?;
        }
        Ok(())
    }
    fn rd<T: Display>(&mut self, k: &str, v: Option<T>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.r(&format!("{k} {v}"))?;
        }
        Ok(())
    }
    fn cd<T: Display>(&mut self, p: NodeId, k: &str, v: Option<T>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.c(p, &format!("{k} {v}"))?;
        }
        Ok(())
    }
    fn rq(&mut self, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.r(&format!("{k} \"{v}\""))?;
        }
        Ok(())
    }
    fn cq(&mut self, p: NodeId, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.c(p, &format!("{k} \"{v}\""))?;
        }
        Ok(())
    }
    fn rjq(&mut self, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.r(&format!("{k} {}", junos_quote(v)))?;
        }
        Ok(())
    }
    fn cl(&mut self, p: NodeId, k: &str, items: &[String]) -> Result<(), RenderError> {
        if !items.is_empty() {
            self.c(p, &format!("{k} {}", items.join(" ")))?;
        }
        Ok(())
    }
}

fn unconsumed_top<'a>(
    tree: &'a Tree,
    consumed: &ConsumedNodes,
) -> Vec<(NodeId, &'a Node, &'a str)> {
    tree.arena[tree.root]
        .children
        .iter()
        .filter(|&id| !consumed.is_consumed(id))
        .filter_map(|id| {
            let node = tree.get(id)?;
            let line = node.text.trim();
            (!line.is_empty()).then_some((id, node, line))
        })
        .collect()
}

fn redact_mgmt_ref_line(line: &str) -> String {
    let base = hier_config_ir::redact_secret_line(line);
    let tokens: Vec<&str> = base.split_whitespace().collect();
    if tokens.len() < 4 {
        return base;
    }
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        out.push(tokens[i].to_string());
        if (tokens[i].eq_ignore_ascii_case("auth") || tokens[i].eq_ignore_ascii_case("priv"))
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

fn kw<'a>(tokens: &'a [&'a str], key: &str) -> Option<&'a str> {
    tokens
        .iter()
        .position(|t| t.eq_ignore_ascii_case(key))
        .and_then(|i| tokens.get(i + 1).copied())
}

fn kw_any<'a>(tokens: &'a [&'a str], keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| kw(tokens, k))
}

fn kw_u16(tokens: &[&str], key: &str) -> Option<u16> {
    kw(tokens, key).and_then(|s| s.parse().ok())
}

fn kw_u32(tokens: &[&str], key: &str) -> Option<u32> {
    kw(tokens, key).and_then(|s| s.parse().ok())
}

fn strip_any<'a>(s: &'a str, prefixes: &[&str]) -> Option<&'a str> {
    prefixes.iter().find_map(|p| s.strip_prefix(p))
}

fn ci(tokens: &[&str], prefix: &[&str]) -> bool {
    tokens.len() >= prefix.len()
        && tokens
            .iter()
            .zip(prefix)
            .all(|(t, p)| t.eq_ignore_ascii_case(p))
}

fn strip_quotes(s: &str) -> String {
    s.trim().trim_matches('"').trim_matches('\'').to_string()
}

fn junos_quote(s: &str) -> String {
    if s.contains(' ') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

fn push_unique(vec: &mut Vec<String>, val: String) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

fn push_kw<T: Display>(cmd: &mut String, key: &str, val: Option<T>) {
    if let Some(v) = val {
        cmd.push_str(&format!(" {key} {v}"));
    }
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

const fn sec_level_str(level: SnmpV3SecurityLevel, cisco: bool, vrp: bool) -> &'static str {
    match (level, cisco, vrp) {
        (SnmpV3SecurityLevel::AuthPriv, true, _) => "priv",
        (SnmpV3SecurityLevel::AuthNoPriv, true, _) => "auth",
        (SnmpV3SecurityLevel::NoAuthNoPriv, true, _) => "noauth",
        (SnmpV3SecurityLevel::AuthPriv, false, _) => "privacy",
        (SnmpV3SecurityLevel::AuthNoPriv, false, _) => "authentication",
        (SnmpV3SecurityLevel::NoAuthNoPriv, false, true) => "noauthentication",
        (SnmpV3SecurityLevel::NoAuthNoPriv, false, false) => "none",
    }
}

const fn parse_aaa_proto(tok: &str) -> Option<AaaGroupProtocol> {
    if tok.eq_ignore_ascii_case("tacacs+") || tok.eq_ignore_ascii_case("tacacs") {
        Some(AaaGroupProtocol::TacacsPlus)
    } else if tok.eq_ignore_ascii_case("radius") {
        Some(AaaGroupProtocol::Radius)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Family 1: Cisco-style CLI (IOS, XR, NX-OS, EOS, AOS-CX, FastIron, ProCurve, Generic)
// ---------------------------------------------------------------------------

fn lower_cisco_ntp_server(tokens: &[&str], line: &str, ctx: &mut LowerCtx<'_>) -> bool {
    if tokens.len() < 2 || !tokens[0].eq_ignore_ascii_case("server") {
        return false;
    }
    let vrf = kw_any(tokens, &["vrf", "use-vrf"]).map(str::to_string);
    let addr = if tokens[1].eq_ignore_ascii_case("vrf") && tokens.len() >= 4 {
        tokens[3]
    } else {
        tokens[1]
    };
    ctx.vrf_ref(vrf.as_deref(), "ntp server vrf", line);
    ctx.ntp(NtpServerEntry {
        address: addr.to_string(),
        vrf,
        source_iface: kw(tokens, "source").map(str::to_string),
        prefer: tokens.iter().any(|t| t.eq_ignore_ascii_case("prefer")),
        key_id: kw_u32(tokens, "key"),
    });
    true
}

fn lower_cisco_style_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    for (top_id, node, line) in unconsumed_top(tree, ctx.consumed) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        if node.is_branch() {
            lower_cisco_branch_stanza(tree, top_id, line, &tokens, ctx);
            continue;
        }

        // Identity
        if let Some(r) = strip_any(
            line,
            &[
                "ip domain-name ",
                "ip domain name ",
                "domain name ",
                "domain-name ",
                "dns domain-name ",
                "dns domain ",
            ],
        ) {
            ctx.m().identity.domain_name = Some(r.trim().to_string());
            ctx.mark(top_id);
            continue;
        }
        if let Some(r) = strip_any(
            line,
            &[
                "ip domain-list ",
                "ip domain list ",
                "domain list ",
                "dns domain-list ",
            ],
        ) {
            push_unique(&mut ctx.m().identity.domain_search, r.trim().to_string());
            ctx.mark(top_id);
            continue;
        }
        if let Some(r) = line.strip_prefix("clock timezone ") {
            ctx.m().identity.timezone = Some(r.trim().to_string());
            ctx.mark(top_id);
            continue;
        }
        if let Some(r) = line.strip_prefix("banner login ") {
            ctx.m().identity.login_banner = Some(r.trim().to_string());
            ctx.mark(top_id);
            continue;
        }
        if let Some(r) = line.strip_prefix("banner motd ") {
            ctx.m().identity.motd_banner = Some(r.trim().to_string());
            ctx.mark(top_id);
            continue;
        }

        // NTP / DNS
        if tokens.len() >= 3
            && tokens[0].eq_ignore_ascii_case("ntp")
            && lower_cisco_ntp_server(&tokens[1..], line, ctx)
        {
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 3 && ci(&tokens, &["ntp", "source"]) {
            ctx.m().time_and_naming.ntp_source_iface = Some(tokens[2].to_string());
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 5
            && ci(&tokens, &["ntp", "authentication-key"])
            && let Ok(key_id) = tokens[2].parse::<u32>()
        {
            let sec = tokens.last().copied().unwrap_or_default();
            ctx.m()
                .time_and_naming
                .ntp_keys
                .insert(key_id, SecretValue::new(sec));
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 3
            && (ci(&tokens, &["ip", "name-server"])
                || ci(&tokens, &["domain", "name-server"])
                || ci(&tokens, &["dns", "name-server"]))
        {
            let vrf = kw(&tokens, "vrf").map(str::to_string);
            ctx.vrf_ref(vrf.as_deref(), "dns name-server vrf", line);
            let start = if tokens[2].eq_ignore_ascii_case("vrf") && tokens.len() >= 5 {
                4
            } else {
                2
            };
            for &addr in &tokens[start..] {
                if addr.eq_ignore_ascii_case("vrf") {
                    break;
                }
                ctx.dns(addr.to_string(), vrf.clone());
            }
            ctx.mark(top_id);
            continue;
        }

        // AAA
        if tokens.len() == 3
            && let Ok(val) = tokens[2].parse::<u32>()
        {
            let slot = if ci(&tokens, &["tacacs-server", "timeout"]) {
                Some(&mut ctx.m().aaa.tacacs_timeout_secs)
            } else if ci(&tokens, &["tacacs-server", "deadtime"]) {
                Some(&mut ctx.m().aaa.tacacs_deadtime_mins)
            } else if ci(&tokens, &["radius-server", "timeout"]) {
                Some(&mut ctx.m().aaa.radius_timeout_secs)
            } else if ci(&tokens, &["radius-server", "deadtime"]) {
                Some(&mut ctx.m().aaa.radius_deadtime_mins)
            } else {
                None
            };
            if let Some(s) = slot {
                *s = Some(val);
                ctx.mark(top_id);
                continue;
            }
        }
        if tokens.len() >= 3 && ci(&tokens, &["tacacs-server", "key"]) {
            let (kt, sec) = if tokens.len() == 4
                && matches!(
                    tokens[2].to_ascii_lowercase().as_str(),
                    "0" | "7" | "ciphertext" | "plaintext"
                ) {
                (Some(tokens[2].to_string()), SecretValue::new(tokens[3]))
            } else if tokens.len() == 3 {
                (None, SecretValue::new(tokens[2]))
            } else {
                (None, SecretValue::new(tokens[2..].join(" ")))
            };
            let aaa = &mut ctx.m().aaa;
            aaa.tacacs_global_key_type = kt;
            aaa.tacacs_global_key = Some(sec);
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() == 2 && ci(&tokens, &["password", "non-plaintext-sha256"]) {
            ctx.m().aaa.password_policy = Some(tokens[1].to_string());
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() == 6
            && ci(&tokens, &["aaa", "server-group"])
            && tokens[4].eq_ignore_ascii_case("host")
            && let Some(proto) = parse_aaa_proto(tokens[2])
        {
            let host = tokens[5].to_string();
            let grp = ctx.aaa_group(&strip_quotes(tokens[3]), proto);
            if !grp.servers.iter().any(|s| s.host == host) {
                grp.servers.push(AaaGroupMember {
                    host,
                    ..AaaGroupMember::default()
                });
            }
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() == 5
            && ci(&tokens, &["aaa", "group", "server"])
            && let Some(proto) = parse_aaa_proto(tokens[3])
        {
            ctx.aaa_group(tokens[4], proto);
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 3
            && (ci(&tokens, &["tacacs-server", "host"]) || ci(&tokens, &["radius-server", "host"]))
        {
            let is_tacacs = tokens[0].eq_ignore_ascii_case("tacacs-server");
            let (proto, gname) = if is_tacacs {
                (AaaGroupProtocol::TacacsPlus, "tacacs+")
            } else {
                (AaaGroupProtocol::Radius, "radius")
            };
            let host = tokens[2].to_string();
            let (mut vrf, mut key, mut key_type) = (None, None, None);
            let (mut timeout_secs, mut retransmit, mut port) = (None, None, None);
            let (mut dyn_authorization, mut time_windows, mut all_known, mut ti) =
                (false, Vec::new(), true, 3);
            while ti < tokens.len() {
                let (t, next) = (tokens[ti], tokens.get(ti + 1).copied());
                if t.eq_ignore_ascii_case("vrf")
                    && let Some(v) = next
                {
                    vrf = Some(v.to_string());
                    ti += 2;
                } else if t.eq_ignore_ascii_case("timeout")
                    && let Some(v) = next
                {
                    timeout_secs = v.parse().ok();
                    ti += 2;
                } else if t.eq_ignore_ascii_case("retransmit")
                    && let Some(v) = next
                {
                    retransmit = v.parse().ok();
                    ti += 2;
                } else if t.eq_ignore_ascii_case("auth-port")
                    && let Some(v) = next
                {
                    port = v.parse().ok();
                    ti += 2;
                } else if t.eq_ignore_ascii_case("encrypted-key")
                    && let Some(v) = next
                {
                    key = Some(SecretValue::new(strip_quotes(v)));
                    key_type = Some("encrypted-key".to_string());
                    ti += 2;
                } else if t.eq_ignore_ascii_case("key")
                    && let Some(v) = next
                {
                    if matches!(
                        v.to_ascii_lowercase().as_str(),
                        "0" | "7" | "ciphertext" | "plaintext"
                    ) && let Some(&k2) = tokens.get(ti + 2)
                    {
                        key_type = Some(v.to_string());
                        key = Some(SecretValue::new(strip_quotes(k2)));
                        ti += 3;
                    } else {
                        key = Some(SecretValue::new(strip_quotes(v)));
                        ti += 2;
                    }
                } else if t.eq_ignore_ascii_case("dyn-authorization") {
                    dyn_authorization = true;
                    ti += 1;
                } else if t.eq_ignore_ascii_case("time-window")
                    && let Some(v) = next
                {
                    time_windows.push(v.to_string());
                    ti += 2;
                } else {
                    all_known = false;
                    break;
                }
            }
            if !all_known {
                continue;
            }
            ctx.vrf_ref(vrf.as_deref(), "aaa server host vrf", line);
            let grp = ctx.aaa_group(gname, proto);
            if grp.vrf.is_none() {
                grp.vrf = vrf;
            }
            if let Some(ex) = grp.servers.iter_mut().find(|s| s.host == host) {
                if port.is_some() {
                    ex.port = port;
                }
                if key.is_some() {
                    ex.key = key;
                    ex.key_type = key_type;
                }
                if timeout_secs.is_some() {
                    ex.timeout_secs = timeout_secs;
                }
                if retransmit.is_some() {
                    ex.retransmit = retransmit;
                }
                if dyn_authorization {
                    ex.dyn_authorization = true;
                }
                for tw in time_windows {
                    push_unique(&mut ex.time_windows, tw);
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
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 5
            && (ci(&tokens, &["aaa", "authentication", "enable"])
                || ci(&tokens, &["aaa", "authentication", "login"]))
        {
            let entry = AaaLoginMethodList {
                list_name: tokens[3].to_string(),
                methods: tokens[4..].iter().map(|t| (*t).to_string()).collect(),
                source_line: Some(line.to_string()),
            };
            if tokens[2].eq_ignore_ascii_case("enable") {
                ctx.m().aaa.enable_lists.push(entry);
            } else {
                ctx.m().aaa.login_lists.push(entry);
            }
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 5
            && (ci(&tokens, &["aaa", "authorization"]) || ci(&tokens, &["aaa", "accounting"]))
        {
            let entry = AaaMethodList {
                scope: tokens[2].to_string(),
                name: tokens[3].to_string(),
                methods: tokens[4..].iter().map(|t| (*t).to_string()).collect(),
            };
            if tokens[1].eq_ignore_ascii_case("authorization") {
                ctx.m().aaa.authorization_lists.push(entry);
            } else {
                ctx.m().aaa.accounting_lists.push(entry);
            }
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("username") {
            let privilege = kw(&tokens, "privilege").and_then(|s| s.parse::<u8>().ok());
            let role = kw(&tokens, "role").map(str::to_string);
            let mut password_kind = None;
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
                    (!tail.is_empty()).then(|| SecretValue::new(tail.join(" ")))
                } else if let Some(pos) = tokens
                    .iter()
                    .position(|t| t.eq_ignore_ascii_case("password"))
                {
                    match (tokens.get(pos + 1).copied(), tokens.get(pos + 2).copied()) {
                        (Some(k), Some(h))
                            if matches!(
                                k.to_ascii_lowercase().as_str(),
                                "0" | "5" | "7" | "ciphertext" | "plaintext"
                            ) =>
                        {
                            password_kind = Some(format!("password {k}"));
                            Some(SecretValue::new(h))
                        }
                        (Some(h), _) => {
                            password_kind = Some("password".to_string());
                            Some(SecretValue::new(h))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
            let ssh_key = kw(&tokens, "sshkey").map(str::to_string);
            if secret.is_none() && ssh_key.is_none() && role.is_none() && privilege.is_none() {
                continue;
            }
            let user = ctx.user(tokens[1].to_string());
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
            if let Some(k) = ssh_key {
                push_unique(&mut user.ssh_keys, k);
            }
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() == 7
            && tokens[0].eq_ignore_ascii_case("user")
            && tokens[2].eq_ignore_ascii_case("group")
            && tokens[4].eq_ignore_ascii_case("password")
        {
            let user = ctx.user(tokens[1].to_string());
            user.role = Some(tokens[3].to_string());
            user.password_kind = Some(format!("password {}", tokens[5]));
            user.secret = Some(SecretValue::new(tokens[6]));
            ctx.mark(top_id);
            continue;
        }

        // Access Services
        if tokens.len() == 3 && ci(&tokens, &["ip", "ssh", "filetransfer"]) {
            ctx.ssh(None).filetransfer = true;
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() == 3 && ci(&tokens, &["telnet-server", "listen"]) {
            ctx.m().access.telnet_listen_mode = Some(tokens[2].to_string());
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() == 3 && ci(&tokens, &["web-management", "listen"]) {
            ctx.m().access.web_listen_mode = Some(tokens[2].to_string());
            ctx.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("web-management ssl") {
            ctx.m().access.web_ssl = true;
            ctx.mark(top_id);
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
                ctx.m().access.vty_lines.push(cfg);
            } else {
                ctx.m().access.console = Some(cfg);
            }
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 4 && ci(&tokens, &["ip", "ssh"]) {
            let ssh = ctx.ssh(None);
            let ok = match tokens[2].to_ascii_lowercase().as_str() {
                "version" => {
                    ssh.version = tokens[3].parse().ok();
                    true
                }
                "source-interface" => {
                    ssh.source_iface = Some(tokens[3].to_string());
                    true
                }
                "time-out" => {
                    ssh.idle_timeout_secs = tokens[3].parse().ok();
                    true
                }
                "listen" => {
                    ssh.listen_mode = Some(tokens[3].to_string());
                    true
                }
                "authentication-retries" => {
                    ssh.auth_retries = tokens[3].parse().ok();
                    true
                }
                _ => false,
            };
            if ok {
                ctx.mark(top_id);
                continue;
            }
        }
        if tokens.len() >= 3 && ci(&tokens, &["ssh", "server"]) {
            if tokens[2].eq_ignore_ascii_case("v2") {
                ctx.ssh(None).version = Some(2);
                ctx.mark(top_id);
                continue;
            }
            if tokens[2].eq_ignore_ascii_case("vrf") && tokens.len() >= 4 {
                let vrf = tokens[3].to_string();
                let acl = kw_any(&tokens, &["ipv4", "access-list"]).map(str::to_string);
                {
                    let ssh = ctx.ssh(None);
                    ssh.vrf = Some(vrf.clone());
                    if acl.is_some() {
                        ssh.acl_ipv4.clone_from(&acl);
                    }
                }
                ctx.record_ref(StructureKind::Vrf, &vrf, "ssh server vrf", line);
                ctx.acl_ref(acl.as_deref(), "ssh server acl", line);
                ctx.mark(top_id);
                continue;
            }
        }
        if line.eq_ignore_ascii_case("netconf-yang")
            || line.eq_ignore_ascii_case("netconf-yang agent ssh")
        {
            ctx.api(ManagementApiKind::Netconf, Some(830), None, None);
            ctx.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("restconf") {
            ctx.api(ManagementApiKind::Restconf, Some(443), None, None);
            ctx.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("ip http server") {
            ctx.api(ManagementApiKind::Http, Some(80), None, None);
            ctx.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("ip http secure-server")
            || line.starts_with("https-server vrf ")
        {
            let vrf = kw(&tokens, "vrf").map(str::to_string);
            ctx.vrf_ref(vrf.as_deref(), "https-server vrf", line);
            ctx.api(ManagementApiKind::Https, Some(443), vrf, None);
            ctx.mark(top_id);
            continue;
        }

        // Syslog
        if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("logging") {
            if tokens[1].eq_ignore_ascii_case("source-interface") {
                ctx.m().observability.syslog_source_iface = Some(tokens[2].to_string());
                ctx.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("buffered")
                && let Ok(b) = tokens[2].parse()
            {
                ctx.m().observability.syslog_buffer_bytes = Some(b);
                ctx.mark(top_id);
                continue;
            }
            if tokens[1].eq_ignore_ascii_case("host") || tokens[1].eq_ignore_ascii_case("server") {
                let is_host = tokens[1].eq_ignore_ascii_case("host");
                let vrf = kw_any(&tokens, &["vrf", "use-vrf"]).map(str::to_string);
                let host = if is_host && tokens[2].eq_ignore_ascii_case("vrf") && tokens.len() >= 5
                {
                    tokens[4]
                } else {
                    tokens[2]
                };
                ctx.vrf_ref(
                    vrf.as_deref(),
                    if is_host {
                        "logging host vrf"
                    } else {
                        "logging server vrf"
                    },
                    line,
                );
                ctx.syslog(SyslogTarget {
                    host: host.to_string(),
                    vrf,
                    transport: is_host
                        .then(|| kw_any(&tokens, &["transport", "protocol"]).map(str::to_string))
                        .flatten(),
                    port: kw_u16(&tokens, "port"),
                    facility: (!is_host)
                        .then(|| kw(&tokens, "facility").map(str::to_string))
                        .flatten(),
                    min_severity: is_host
                        .then(|| kw(&tokens, "severity").map(str::to_string))
                        .flatten(),
                    source_iface: None,
                });
                ctx.mark(top_id);
                continue;
            }
        }

        // SNMP & PKI application
        if line.eq_ignore_ascii_case("snmpv3 enable") {
            ctx.m().observability.snmp.v3_enabled = true;
            ctx.mark(top_id);
            continue;
        }
        if line.eq_ignore_ascii_case("snmpv3 only")
            || line.eq_ignore_ascii_case("snmp-server snmpv3-only")
        {
            ctx.m().observability.snmp.v3_only = true;
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 3 && ci(&tokens, &["snmpv3", "user"]) {
            let (mut ap, mut ak, mut pp, mut pk, mut ok, mut ti) =
                (None, None, None, None, true, 3);
            while ti < tokens.len() {
                if tokens[ti].eq_ignore_ascii_case("auth") && ti + 1 < tokens.len() {
                    ap = Some(tokens[ti + 1].to_ascii_lowercase());
                    ti += 2;
                    if tokens
                        .get(ti)
                        .is_some_and(|t| t.eq_ignore_ascii_case("auth-pass"))
                        && ti + 2 < tokens.len()
                    {
                        ak = Some(SecretValue::new(tokens[ti + 2]));
                        ti += 3;
                    } else if ti < tokens.len() && !tokens[ti].eq_ignore_ascii_case("priv") {
                        ak = Some(SecretValue::new(tokens[ti]));
                        ti += 1;
                    }
                } else if tokens[ti].eq_ignore_ascii_case("priv") && ti + 1 < tokens.len() {
                    pp = Some(tokens[ti + 1].to_ascii_lowercase());
                    ti += 2;
                    if tokens
                        .get(ti)
                        .is_some_and(|t| t.eq_ignore_ascii_case("priv-pass"))
                        && ti + 2 < tokens.len()
                    {
                        pk = Some(SecretValue::new(tokens[ti + 2]));
                        ti += 3;
                    } else if ti < tokens.len() {
                        pk = Some(SecretValue::new(tokens[ti]));
                        ti += 1;
                    }
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                let u = ctx.snmp_user(&strip_quotes(tokens[2]), "");
                if ap.is_some() {
                    u.auth_protocol = ap;
                }
                if ak.is_some() {
                    u.auth_secret = ak;
                }
                if pp.is_some() {
                    u.priv_protocol = pp;
                }
                if pk.is_some() {
                    u.priv_secret = pk;
                }
                ctx.mark(top_id);
                continue;
            }
        }
        if tokens.len() >= 5
            && ci(&tokens, &["snmpv3", "group"])
            && tokens[3].eq_ignore_ascii_case("user")
        {
            ctx.snmp_user(&strip_quotes(tokens[4]), "").group = tokens[2].to_string();
            ctx.mark(top_id);
            continue;
        }
        if let Some(rest) = line.strip_prefix("crypto pki application ") {
            push_unique(&mut ctx.pki().applications, rest.trim().to_string());
            ctx.mark(top_id);
            continue;
        }
        if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("snmp-server") {
            if lower_cisco_snmp_server(&tokens, line, ctx) {
                ctx.mark(top_id);
                continue;
            }
        }

        // sFlow
        if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("sflow") {
            if tokens[1].eq_ignore_ascii_case("destination")
                || tokens[1].eq_ignore_ascii_case("collector")
            {
                let dest = tokens[2].to_string();
                let port = tokens
                    .get(3)
                    .and_then(|s| s.parse().ok())
                    .or_else(|| kw_u16(&tokens, "port"));
                let vrf = kw(&tokens, "vrf").map(str::to_string);
                ctx.vrf_ref(vrf.as_deref(), "sflow destination vrf", line);
                ctx.sflow(format!("sflow-{dest}"), dest, port, vrf);
                ctx.mark(top_id);
            } else if tokens[1].eq_ignore_ascii_case("sample") {
                if let Ok(rate) = tokens[2].parse()
                    && let Some(e) = ctx
                        .m()
                        .observability
                        .flow_exporters
                        .iter_mut()
                        .find(|e| e.protocol == FlowExportProtocol::Sflow)
                {
                    e.sampling_rate = Some(rate);
                }
                ctx.mark(top_id);
            } else if tokens[1].eq_ignore_ascii_case("source-interface") {
                if let Some(e) = ctx
                    .m()
                    .observability
                    .flow_exporters
                    .iter_mut()
                    .find(|e| e.protocol == FlowExportProtocol::Sflow)
                {
                    e.source_iface = Some(tokens[2].to_string());
                }
                ctx.mark(top_id);
            }
        }
    }
}

fn lower_cisco_snmp_server(tokens: &[&str], line: &str, ctx: &mut LowerCtx<'_>) -> bool {
    match tokens[1].to_ascii_lowercase().as_str() {
        "vrf" if tokens.len() == 3 => {
            ctx.record_ref(StructureKind::Vrf, tokens[2], "snmp-server vrf", line);
            ctx.m().observability.snmp.vrf = Some(tokens[2].to_string());
            true
        }
        "listen" if tokens.len() == 3 => {
            ctx.m().observability.snmp.listen_mode = Some(tokens[2].to_string());
            true
        }
        "engineid" if tokens.len() == 4 && tokens[2].eq_ignore_ascii_case("local") => {
            ctx.m().observability.snmp.engine_id = Some(tokens[3].to_string());
            true
        }
        "location" => {
            ctx.m().observability.snmp.location = Some(tokens[2..].join(" "));
            true
        }
        "contact" => {
            ctx.m().observability.snmp.contact = Some(tokens[2..].join(" "));
            true
        }
        "source-interface" => {
            if let Some(&iface) = tokens.last() {
                ctx.m().observability.snmp.source_iface = Some(iface.to_string());
                true
            } else {
                false
            }
        }
        "community" => {
            let mode = tokens
                .get(3)
                .map_or_else(|| "ro".to_string(), |m| m.to_ascii_lowercase());
            let acl = tokens.get(4).map(|a| (*a).to_string());
            ctx.acl_ref(acl.as_deref(), "snmp community acl", line);
            ctx.m().observability.snmp.communities.push(SnmpCommunity {
                community: SecretValue::new(tokens[2]),
                access_mode: mode,
                client_filter: acl,
            });
            true
        }
        "view" if tokens.len() >= 5 => {
            ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                name: tokens[2].to_string(),
                oid_subtree: tokens[3].to_string(),
                included: !tokens[4].eq_ignore_ascii_case("excluded"),
            });
            true
        }
        "group" if tokens.len() >= 5 => {
            let sec_tok = if tokens[3].eq_ignore_ascii_case("v3") {
                tokens[4]
            } else {
                tokens[3]
            };
            let acl = kw(tokens, "access").map(str::to_string);
            ctx.acl_ref(acl.as_deref(), "snmp-server group acl", line);
            ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                name: tokens[2].to_string(),
                security_level: parse_snmp_sec_level(sec_tok),
                read_view: kw(tokens, "read").map(str::to_string),
                write_view: kw(tokens, "write").map(str::to_string),
                acl,
            });
            true
        }
        "user" if tokens.len() >= 4 => {
            let (auth_protocol, auth_secret) = tokens
                .iter()
                .position(|t| t.eq_ignore_ascii_case("auth"))
                .map_or((None, None), |p| {
                    (
                        tokens.get(p + 1).map(|s| s.to_ascii_lowercase()),
                        tokens.get(p + 2).map(|s| SecretValue::new(*s)),
                    )
                });
            let (priv_protocol, priv_secret) = tokens
                .iter()
                .position(|t| t.eq_ignore_ascii_case("priv"))
                .map_or((None, None), |p| {
                    let proto = tokens.get(p + 1).map(|s| s.to_ascii_lowercase());
                    let (fp, idx) = if let (Some(pr), Some(&nx)) =
                        (proto.as_deref(), tokens.get(p + 2))
                        && pr == "aes"
                        && matches!(nx, "128" | "192" | "256")
                    {
                        (Some(format!("aes{nx}")), p + 3)
                    } else {
                        (proto, p + 2)
                    };
                    (fp, tokens.get(idx).map(|s| SecretValue::new(*s)))
                });
            let acl = kw(tokens, "access").map(str::to_string);
            ctx.acl_ref(acl.as_deref(), "snmp-server user acl", line);
            ctx.m().observability.snmp.v3_users.push(SnmpV3User {
                username: tokens[2].to_string(),
                group: tokens[3].to_string(),
                auth_protocol,
                auth_secret,
                priv_protocol,
                priv_secret,
                acl,
                localized_key: tokens
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case("localizedkey")),
            });
            true
        }
        "host" if tokens.len() >= 4 => {
            let vrf = kw_any(tokens, &["vrf", "use-vrf"]).map(str::to_string);
            ctx.vrf_ref(vrf.as_deref(), "snmp-server host vrf", line);
            ctx.m().observability.snmp.trap_hosts.push(SnmpTrapHost {
                host: tokens[2].to_string(),
                version: kw(tokens, "version").unwrap_or("2c").to_string(),
                vrf,
                credential: tokens.last().map(|s| SecretValue::new(*s)),
            });
            true
        }
        _ => false,
    }
}

fn lower_cisco_branch_stanza(
    tree: &Tree,
    top_id: NodeId,
    line: &str,
    tokens: &[&str],
    ctx: &mut LowerCtx<'_>,
) {
    // 1. `line vty|con|console|aux <range>`
    if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("line") {
        let is_vty = tokens[1].eq_ignore_ascii_case("vty") || tokens[1].eq_ignore_ascii_case("aux");
        let is_con =
            tokens[1].eq_ignore_ascii_case("con") || tokens[1].eq_ignore_ascii_case("console");
        if is_vty || is_con {
            let mut cfg = LineAccessConfig {
                name: tokens[1..].join(" "),
                ..LineAccessConfig::default()
            };
            let ok = ctx.walk(tree, top_id, |ctx, _, ctext, ctoks| {
                if ctoks.len() >= 3 && ci(ctoks, &["transport", "input"]) {
                    cfg.transport_input =
                        ctoks[2..].iter().map(|s| s.to_ascii_lowercase()).collect();
                    true
                } else if ctoks.len() >= 3 && ci(ctoks, &["transport", "output"]) {
                    cfg.transport_output =
                        ctoks[2..].iter().map(|s| s.to_ascii_lowercase()).collect();
                    true
                } else if ctext.eq_ignore_ascii_case("logging synchronous") {
                    cfg.logging_synchronous = true;
                    true
                } else if ctoks.len() == 2
                    && ctoks[0].eq_ignore_ascii_case("stopbits")
                    && let Ok(sb) = ctoks[1].parse()
                {
                    cfg.stopbits = Some(sb);
                    true
                } else if ctoks.len() >= 3 && ctoks[0].eq_ignore_ascii_case("access-class") {
                    cfg.acl_in_v4 = Some(ctoks[1].to_string());
                    if ctoks.iter().any(|t| t.eq_ignore_ascii_case("vrf-also")) {
                        cfg.vrf = Some("vrf-also".to_string());
                    }
                    ctx.record_ref(StructureKind::Ipv4Acl, ctoks[1], "line access-class", ctext);
                    true
                } else if ctoks.len() >= 4 && ci(ctoks, &["ipv6", "access-class"]) {
                    cfg.acl_in_v6 = Some(ctoks[2].to_string());
                    true
                } else if ctoks.len() >= 3 && ci(ctoks, &["login", "authentication"]) {
                    cfg.login_authentication = Some(ctoks[2].to_string());
                    true
                } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("exec-timeout") {
                    let mins = ctoks[1].parse::<u32>().unwrap_or(0);
                    let secs = ctoks
                        .get(2)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0);
                    cfg.exec_timeout_secs = Some(mins.saturating_mul(60).saturating_add(secs));
                    true
                } else {
                    false
                }
            });
            if is_vty {
                ctx.m().access.vty_lines.push(cfg);
            } else {
                ctx.m().access.console = Some(cfg);
            }
            if ok {
                ctx.mark(top_id);
            }
            return;
        }
    }

    // 2. `aaa group server tacacs+|tacacs|radius <name>`
    if tokens.len() >= 5 && ci(tokens, &["aaa", "group", "server"]) {
        let Some(proto) = parse_aaa_proto(tokens[3]) else {
            return;
        };
        let gname = tokens[4].to_string();
        ctx.aaa_group(&gname, proto);
        let ok = ctx.walk(tree, top_id, |ctx, _, ctext, ctoks| {
            if ctoks.len() >= 2
                && (ctoks[0].eq_ignore_ascii_case("server")
                    || ctoks[0].eq_ignore_ascii_case("server-private"))
            {
                let host = ctoks[1].to_string();
                let vrf = kw(ctoks, "vrf").map(str::to_string);
                ctx.vrf_ref(vrf.as_deref(), "aaa group server vrf", ctext);
                let grp = ctx.aaa_group(&gname, proto);
                if vrf.is_some() {
                    grp.vrf = vrf;
                }
                if !grp.servers.iter().any(|s| s.host == host) {
                    grp.servers.push(AaaGroupMember {
                        host,
                        key: kw(ctoks, "key").map(SecretValue::new),
                        priority: kw_u32(ctoks, "priority"),
                        ..AaaGroupMember::default()
                    });
                }
                true
            } else if ctoks.len() >= 4 && ci(ctoks, &["ip", "vrf", "forwarding"]) {
                ctx.aaa_group(&gname, proto).vrf = Some(ctoks[3].to_string());
                ctx.record_ref(StructureKind::Vrf, ctoks[3], "aaa group server vrf", ctext);
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("use-vrf") {
                ctx.aaa_group(&gname, proto).vrf = Some(ctoks[1].to_string());
                ctx.record_ref(StructureKind::Vrf, ctoks[1], "aaa group server vrf", ctext);
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("source-interface") {
                ctx.aaa_group(&gname, proto).source_iface = Some(ctoks[1].to_string());
                true
            } else {
                false
            }
        });
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 3. `control-plane` (CoPP)
    if line.eq_ignore_ascii_case("control-plane") {
        let ok = ctx.walk(tree, top_id, |ctx, _, ctext, ctoks| {
            if ctoks.len() >= 3 && ci(ctoks, &["service-policy", "input"]) {
                ctx.m().copp.service_policy_in = Some(ctoks[2].to_string());
                true
            } else if ctoks.len() >= 3 && ci(ctoks, &["service-policy", "output"]) {
                ctx.m().copp.service_policy_out = Some(ctoks[2].to_string());
                true
            } else if ctoks.len() >= 4 && ci(ctoks, &["ip", "access-group"]) {
                ctx.m().copp.host_protect_acl_v4 = Some(ctoks[2].to_string());
                ctx.record_ref(StructureKind::Ipv4Acl, ctoks[2], "control-plane acl", ctext);
                true
            } else if ctoks.len() >= 4 && ci(ctoks, &["ipv6", "access-group"]) {
                ctx.m().copp.host_protect_acl_v6 = Some(ctoks[2].to_string());
                true
            } else {
                false
            }
        });
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 4. `flow exporter <name>`
    if tokens.len() >= 3 && ci(tokens, &["flow", "exporter"]) {
        let mut exp = FlowExporterConfig {
            name: tokens[2].to_string(),
            protocol: FlowExportProtocol::NetFlowV9,
            destination: String::new(),
            port: None,
            vrf: None,
            source_iface: None,
            sampling_rate: None,
        };
        let ok = ctx.walk(tree, top_id, |_, _, _, ctoks| {
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("destination") {
                exp.destination = ctoks[1].to_string();
                if let Some(v) = kw_any(ctoks, &["vrf", "use-vrf"]) {
                    exp.vrf = Some(v.to_string());
                }
                true
            } else if ctoks.len() >= 3 && ci(ctoks, &["transport", "udp"]) {
                exp.port = ctoks[2].parse().ok();
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("source") {
                exp.source_iface = Some(ctoks[1].to_string());
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("export-protocol") {
                exp.protocol = if ctoks[1].eq_ignore_ascii_case("ipfix") {
                    FlowExportProtocol::Ipfix
                } else {
                    FlowExportProtocol::NetFlowV9
                };
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("version") {
                if ctoks[1] == "10" {
                    exp.protocol = FlowExportProtocol::Ipfix;
                }
                true
            } else {
                false
            }
        });
        ctx.vrf_ref(exp.vrf.as_deref(), "flow exporter vrf", line);
        ctx.m().observability.flow_exporters.push(exp);
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 5. `management api gnmi` / `grpc` / `management api http-commands`
    if line.eq_ignore_ascii_case("management api gnmi") || line.eq_ignore_ascii_case("grpc") {
        let mut api = ManagementApiConfig {
            kind: ManagementApiKind::Gnmi,
            enabled: true,
            port: None,
            vrf: None,
            tls_profile: None,
            acl: None,
        };
        let ok = ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("port") {
                api.port = ctoks[1].parse().ok();
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("vrf") {
                api.vrf = Some(ctoks[1].to_string());
                true
            } else if ctoks.len() >= 3 && ci(ctoks, &["transport", "grpc"]) {
                ctx.walk(tree, cid, |_, _, _, gtoks| {
                    if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("vrf") {
                        api.vrf = Some(gtoks[1].to_string());
                        true
                    } else if gtoks.len() >= 2 && gtoks[0].eq_ignore_ascii_case("port") {
                        api.port = gtoks[1].parse().ok();
                        true
                    } else if gtoks.len() >= 3 && ci(gtoks, &["ssl", "profile"]) {
                        api.tls_profile = Some(gtoks[2].to_string());
                        true
                    } else {
                        false
                    }
                })
            } else {
                (ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("tls-cipher"))
                    || ctext.eq_ignore_ascii_case("no shutdown")
                    || ctext.eq_ignore_ascii_case("tls")
            }
        });
        ctx.vrf_ref(api.vrf.as_deref(), "gnmi api vrf", line);
        ctx.push_api(api);
        if ok {
            ctx.mark(top_id);
        }
        return;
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
        let ok = ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ctext.eq_ignore_ascii_case("no shutdown") {
                api.enabled = true;
                true
            } else if ctext.eq_ignore_ascii_case("shutdown") {
                api.enabled = false;
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("vrf") {
                api.vrf = Some(ctoks[1].to_string());
                for gcid in tree.arena[cid].children.iter() {
                    ctx.mark(gcid);
                }
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("protocol") {
                if ctoks[1].eq_ignore_ascii_case("http") {
                    api.kind = ManagementApiKind::Http;
                }
                true
            } else {
                false
            }
        });
        ctx.vrf_ref(api.vrf.as_deref(), "http-commands vrf", line);
        ctx.push_api(api);
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 6. `telemetry model-driven`
    if line.eq_ignore_ascii_case("telemetry model-driven") {
        let ok = ctx.walk(tree, top_id, |ctx, cid, _, ctoks| {
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("subscription") {
                let (mut paths, mut dest, mut interval) = (Vec::new(), None, None);
                ctx.walk(tree, cid, |_, _, _, g| {
                    if let Some(ms) = kw(g, "sample-interval").and_then(|s| s.parse().ok()) {
                        interval = Some(ms);
                    }
                    if g.len() >= 2 && g[0].eq_ignore_ascii_case("sensor-path") {
                        paths.push(g[1].to_string());
                    }
                    if g.len() >= 2 && g[0].eq_ignore_ascii_case("destination") {
                        dest = Some(g[1].to_string());
                    }
                    true
                });
                ctx.m()
                    .observability
                    .telemetry_subscriptions
                    .push(TelemetrySubscription {
                        name: ctoks[1].to_string(),
                        sensor_paths: paths,
                        destination: dest,
                        vrf: None,
                        sample_interval_ms: interval,
                        encoding: Some("gpbkv".to_string()),
                    });
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("sensor-group") {
                let mut sg = TelemetrySensorGroup {
                    name: ctoks[1].to_string(),
                    sensor_paths: Vec::new(),
                };
                let ok = ctx.walk(tree, cid, |_, _, _, g| {
                    if g.len() >= 2 && g[0].eq_ignore_ascii_case("sensor-path") {
                        sg.sensor_paths.push(g[1..].join(" "));
                        true
                    } else {
                        false
                    }
                });
                ctx.m().observability.telemetry_sensor_groups.push(sg);
                ok
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("destination-group") {
                let mut dg = TelemetryDestinationGroup {
                    name: ctoks[1].to_string(),
                    ..TelemetryDestinationGroup::default()
                };
                let ok = ctx.walk(tree, cid, |ctx, gcid, _, g| {
                    if g.len() >= 3 && g[0].eq_ignore_ascii_case("address-family") {
                        dg.address_family = Some(g[1].to_ascii_lowercase());
                        dg.address = Some(g[2].to_string());
                        dg.port = kw_u16(g, "port");
                        ctx.walk(tree, gcid, |_, _, _, af| {
                            if af.len() >= 2 && af[0].eq_ignore_ascii_case("encoding") {
                                dg.encoding = Some(af[1].to_string());
                                true
                            } else if af.len() >= 2 && af[0].eq_ignore_ascii_case("protocol") {
                                dg.protocol = Some(af[1..].join(" "));
                                true
                            } else {
                                false
                            }
                        })
                    } else {
                        false
                    }
                });
                ctx.m().observability.telemetry_destination_groups.push(dg);
                ok
            } else {
                false
            }
        });
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 7. `ntp` branch stanza
    if line.eq_ignore_ascii_case("ntp") {
        let mut any = false;
        let ok = ctx.walk(tree, top_id, |ctx, _, ctext, ctoks| {
            let hit = lower_cisco_ntp_server(ctoks, ctext, ctx);
            any |= hit;
            hit
        });
        if any {
            ctx.m().time_and_naming.ntp_block_syntax = true;
        }
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 8. `management ssh` (EOS)
    if line.eq_ignore_ascii_case("management ssh") {
        ctx.ssh(None);
        let ok = ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ctoks.len() == 2
                && ctoks[0].eq_ignore_ascii_case("idle-timeout")
                && let Ok(t) = ctoks[1].parse()
            {
                ctx.ssh(None).idle_timeout_secs = Some(t);
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("key-exchange") {
                ctx.ssh(None).kex = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("mac") {
                ctx.ssh(None).macs = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("cipher") {
                ctx.ssh(None).ciphers = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
                true
            } else if ctext.eq_ignore_ascii_case("shutdown") {
                ctx.ssh(None).enabled = false;
                true
            } else if ctext.eq_ignore_ascii_case("no shutdown") {
                ctx.ssh(None).enabled = true;
                true
            } else if ctoks.len() == 2 && ctoks[0].eq_ignore_ascii_case("vrf") {
                let vname = ctoks[1].to_string();
                let mut ven = true;
                let vok = ctx.walk(tree, cid, |_, _, gtext, _| {
                    if gtext.eq_ignore_ascii_case("no shutdown") {
                        ven = true;
                        true
                    } else if gtext.eq_ignore_ascii_case("shutdown") {
                        ven = false;
                        true
                    } else {
                        false
                    }
                });
                ctx.record_ref(StructureKind::Vrf, &vname, "management ssh vrf", ctext);
                let ov = &mut ctx.ssh(None).vrf_overrides;
                if !ov.iter().any(|(v, _)| v == &vname) {
                    ov.push((vname, ven));
                }
                vok
            } else {
                false
            }
        });
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 9. `management security` (EOS TLS/SSL profiles)
    if line.eq_ignore_ascii_case("management security") {
        let mut profiles = Vec::new();
        let ok = ctx.walk(tree, top_id, |ctx, cid, _, ctoks| {
            if ctoks.len() >= 3 && ci(ctoks, &["ssl", "profile"]) {
                let mut prof = TlsSslProfile {
                    name: ctoks[2].to_string(),
                    ..TlsSslProfile::default()
                };
                let ok = ctx.walk(tree, cid, |_, _, _, g| {
                    if g.len() >= 3 && ci(g, &["tls", "versions"]) {
                        prof.tls_versions = g[2..].iter().map(|s| (*s).to_string()).collect();
                        true
                    } else if g.len() >= 2 && g[0].eq_ignore_ascii_case("cipher-list") {
                        prof.cipher_list = Some(g[1..].join(" "));
                        true
                    } else if g.len() >= 4
                        && g[0].eq_ignore_ascii_case("certificate")
                        && g[2].eq_ignore_ascii_case("key")
                    {
                        prof.certificate = Some(g[1].to_string());
                        prof.key_file = Some(g[3].to_string());
                        true
                    } else {
                        false
                    }
                });
                profiles.push(prof);
                ok
            } else {
                false
            }
        });
        if !profiles.is_empty() {
            ctx.pki().ssl_profiles.extend(profiles);
        }
        if ok {
            ctx.mark(top_id);
        }
        return;
    }

    // 10. `crypto pki trustpoint|ta-profile|certificate chain`
    if tokens.len() >= 4 && ci(tokens, &["crypto", "pki"]) {
        let (kind, name) = if tokens[2].eq_ignore_ascii_case("trustpoint") {
            ("trustpoint", tokens[3..].join(" "))
        } else if tokens[2].eq_ignore_ascii_case("ta-profile") {
            ("ta-profile", tokens[3..].join(" "))
        } else if tokens.len() >= 5 && ci(&tokens[2..], &["certificate", "chain"]) {
            ("certificate-chain", tokens[4..].join(" "))
        } else {
            return;
        };
        let mut tp = PkiTrustpoint {
            name,
            kind: kind.to_string(),
            ..PkiTrustpoint::default()
        };
        let ok = ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("enrollment") {
                tp.enrollment = Some(ctoks[1..].join(" "));
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("subject-name") {
                tp.subject_name = Some(ctoks[1..].join(" "));
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("revocation-check") {
                tp.revocation_check = Some(ctoks[1..].join(" "));
                true
            } else if ctoks.len() >= 2 && ctoks[0].eq_ignore_ascii_case("rsakeypair") {
                tp.rsakeypair = Some(ctoks[1..].join(" "));
                true
            } else if ctoks.len() >= 3 && ci(ctoks, &["ocsp", "enforcement-level"]) {
                tp.ocsp_enforcement = Some(ctoks[2].to_string());
                true
            } else if ctoks.len() >= 3 && ci(ctoks, &["ocsp", "vrf"]) {
                tp.ocsp_vrf = Some(ctoks[2].to_string());
                ctx.record_ref(StructureKind::Vrf, ctoks[2], "crypto pki ocsp vrf", ctext);
                true
            } else if ctext.eq_ignore_ascii_case("ta-certificate")
                || ctext.starts_with("certificate ca ")
                || ctext.starts_with("certificate self-signed ")
            {
                let has_priv = tree.arena[cid].children.iter().any(|gcid| {
                    let gt = tree.arena[gcid].text.to_ascii_lowercase();
                    gt.contains("private key")
                        || gt.contains("password")
                        || gt.contains("passphrase")
                });
                if has_priv {
                    return false;
                }
                tp.certificate_lines.push(ctext.to_string());
                for gcid in tree.arena[cid].children.iter() {
                    tp.certificate_lines
                        .push(format!("  {}", tree.arena[gcid].text.trim()));
                    ctx.mark(gcid);
                }
                true
            } else {
                false
            }
        });
        ctx.pki().trustpoints.push(tp);
        if ok {
            ctx.mark(top_id);
        }
    }
}

fn emit_cisco_ntp_line(platform: Platform, block: bool, ntp: &NtpServerEntry) -> String {
    let mut cmd = String::from(if block { "server" } else { "ntp server" });
    if !block && platform == Platform::CiscoNxos {
        cmd.push_str(&format!(" {}", ntp.address));
        push_kw(&mut cmd, "use-vrf", ntp.vrf.as_deref());
    } else {
        push_kw(&mut cmd, "vrf", ntp.vrf.as_deref());
        cmd.push_str(&format!(" {}", ntp.address));
    }
    if ntp.prefer {
        cmd.push_str(" prefer");
    }
    push_kw(&mut cmd, "key", ntp.key_id);
    push_kw(&mut cmd, "source", ntp.source_iface.as_deref());
    cmd
}

fn emit_cisco_style_management(
    platform: Platform,
    mgmt: &ManagementConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let (id, tn, aaa, acc, obs) = (
        &mgmt.identity,
        &mgmt.time_and_naming,
        &mgmt.aaa,
        &mgmt.access,
        &mgmt.observability,
    );
    let (dom_kw, list_kw, dns_kw) = if platform == Platform::CiscoXr {
        ("domain name", "domain list", "domain name-server")
    } else {
        ("ip domain-name", "ip domain-list", "ip name-server")
    };
    em.ro(dom_kw, id.domain_name.as_deref())?;
    for dom in &id.domain_search {
        em.r(&format!("{list_kw} {dom}"))?;
    }
    em.ro("clock timezone", id.timezone.as_deref())?;
    em.ro("banner login", id.login_banner.as_deref())?;
    em.ro("banner motd", id.motd_banner.as_deref())?;

    // Time & Naming
    em.ro("ntp source", tn.ntp_source_iface.as_deref())?;
    for (kid, sec) in &tn.ntp_keys {
        em.r(&format!(
            "ntp authentication-key {kid} md5 {}",
            sec.reveal()
        ))?;
    }
    let block_ntp = tn.ntp_block_syntax && !tn.ntp_servers.is_empty();
    let ntp_parent = if block_ntp { em.r("ntp")? } else { em.0.root };
    for ntp in &tn.ntp_servers {
        em.c(ntp_parent, &emit_cisco_ntp_line(platform, block_ntp, ntp))?;
    }
    for dns in &tn.dns_servers {
        let mut cmd = String::from(dns_kw);
        push_kw(&mut cmd, "vrf", dns.vrf.as_deref());
        cmd.push_str(&format!(" {}", dns.address));
        em.r(&cmd)?;
    }

    // AAA
    em.rd("tacacs-server timeout", aaa.tacacs_timeout_secs)?;
    em.rd("tacacs-server deadtime", aaa.tacacs_deadtime_mins)?;
    if let Some(ref k) = aaa.tacacs_global_key {
        let cmd = match &aaa.tacacs_global_key_type {
            Some(kt) => format!("tacacs-server key {kt} {}", k.reveal()),
            None => format!("tacacs-server key {}", k.reveal()),
        };
        em.r(&cmd)?;
    }
    em.rd("radius-server timeout", aaa.radius_timeout_secs)?;
    em.rd("radius-server deadtime", aaa.radius_deadtime_mins)?;
    em.ro("password", aaa.password_policy.as_deref())?;
    for grp in aaa.server_groups.values() {
        let proto_str = match grp.protocol {
            AaaGroupProtocol::TacacsPlus if platform == Platform::ArubaAoscx => "tacacs",
            AaaGroupProtocol::TacacsPlus => "tacacs+",
            AaaGroupProtocol::Radius => "radius",
            AaaGroupProtocol::Ldap => "ldap",
        };
        if grp.name == "tacacs+" || grp.name == "radius" {
            let pfx = if grp.protocol == AaaGroupProtocol::TacacsPlus {
                "tacacs-server host"
            } else {
                "radius-server host"
            };
            for srv in &grp.servers {
                if platform == Platform::HpProcurve {
                    if let Some(ref k) = srv.key {
                        let line = if srv.key_type.as_deref() == Some("encrypted-key") {
                            format!("{pfx} {} encrypted-key \"{}\"", srv.host, k.reveal())
                        } else {
                            format!("{pfx} {} key {}", srv.host, k.reveal())
                        };
                        em.r(&line)?;
                    }
                    if srv.dyn_authorization {
                        em.r(&format!("{pfx} {} dyn-authorization", srv.host))?;
                    }
                    for tw in &srv.time_windows {
                        em.r(&format!("{pfx} {} time-window {tw}", srv.host))?;
                    }
                    if srv.key.is_none() && !srv.dyn_authorization && srv.time_windows.is_empty() {
                        let mut cmd = format!("{pfx} {}", srv.host);
                        push_kw(&mut cmd, "timeout", srv.timeout_secs);
                        push_kw(&mut cmd, "retransmit", srv.retransmit);
                        em.r(&cmd)?;
                    }
                } else {
                    let mut cmd = format!("{pfx} {}", srv.host);
                    push_kw(&mut cmd, "vrf", grp.vrf.as_deref());
                    push_kw(&mut cmd, "auth-port", srv.port);
                    if let Some(ref k) = srv.key {
                        match srv.key_type.as_deref() {
                            Some("encrypted-key") => {
                                cmd.push_str(&format!(" encrypted-key \"{}\"", k.reveal()));
                            }
                            Some(kt) => cmd.push_str(&format!(" key {kt} {}", k.reveal())),
                            None => cmd.push_str(&format!(" key {}", k.reveal())),
                        }
                    }
                    push_kw(&mut cmd, "timeout", srv.timeout_secs);
                    push_kw(&mut cmd, "retransmit", srv.retransmit);
                    if srv.dyn_authorization {
                        cmd.push_str(" dyn-authorization");
                    }
                    for tw in &srv.time_windows {
                        cmd.push_str(&format!(" time-window {tw}"));
                    }
                    em.r(&cmd)?;
                }
            }
        } else if platform == Platform::HpProcurve {
            let ps = if grp.protocol == AaaGroupProtocol::TacacsPlus {
                "tacacs"
            } else {
                "radius"
            };
            for srv in &grp.servers {
                em.r(&format!(
                    "aaa server-group {ps} \"{}\" host {}",
                    grp.name, srv.host
                ))?;
            }
        } else {
            let gid = em.r(&format!("aaa group server {proto_str} {}", grp.name))?;
            if platform != Platform::AristaEos {
                em.co(gid, "ip vrf forwarding", grp.vrf.as_deref())?;
            }
            em.co(gid, "source-interface", grp.source_iface.as_deref())?;
            for srv in &grp.servers {
                let mut line = format!("server {}", srv.host);
                if platform == Platform::AristaEos {
                    push_kw(&mut line, "vrf", grp.vrf.as_deref());
                }
                push_kw(&mut line, "priority", srv.priority);
                if let Some(ref k) = srv.key {
                    line.push_str(&format!(" key {}", k.reveal()));
                }
                em.c(gid, &line)?;
            }
        }
    }
    for (kw, lists) in [("login", &aaa.login_lists), ("enable", &aaa.enable_lists)] {
        for l in lists.iter().filter(|l| !l.methods.is_empty()) {
            em.r(&format!(
                "aaa authentication {kw} {} {}",
                l.list_name,
                l.methods.join(" ")
            ))?;
        }
    }
    for (kw, lists) in [
        ("authorization", &aaa.authorization_lists),
        ("accounting", &aaa.accounting_lists),
    ] {
        for l in lists {
            em.r(&format!(
                "aaa {kw} {} {} {}",
                l.scope,
                l.name,
                l.methods.join(" ")
            ))?;
        }
    }
    for u in aaa.local_users.values() {
        if platform == Platform::ArubaAoscx
            && let (Some(role), Some(pk), Some(sec)) = (&u.role, &u.password_kind, &u.secret)
            && pk.starts_with("password ")
        {
            em.r(&format!(
                "user {} group {role} {pk} {}",
                u.username,
                sec.reveal()
            ))?;
        } else {
            let mut cmd = format!("username {}", u.username);
            push_kw(&mut cmd, "privilege", u.privilege);
            push_kw(&mut cmd, "role", u.role.as_deref());
            if let Some(ref sec) = u.secret {
                let kind = u.password_kind.as_deref().unwrap_or("secret");
                cmd.push_str(&format!(" {kind} {}", sec.reveal()));
            }
            em.r(&cmd)?;
        }
        for k in &u.ssh_keys {
            em.r(&format!("username {} sshkey {k}", u.username))?;
        }
    }

    // Access Services
    if let Some(ref ssh) = acc.ssh {
        let eos_ssh = platform == Platform::AristaEos
            && (!ssh.kex.is_empty()
                || !ssh.macs.is_empty()
                || !ssh.ciphers.is_empty()
                || !ssh.vrf_overrides.is_empty()
                || !ssh.enabled
                || ssh.idle_timeout_secs.is_some());
        if eos_ssh {
            let sid = em.r("management ssh")?;
            em.cd(sid, "idle-timeout", ssh.idle_timeout_secs)?;
            em.cl(sid, "key-exchange", &ssh.kex)?;
            em.cl(sid, "mac", &ssh.macs)?;
            em.cl(sid, "cipher", &ssh.ciphers)?;
            if !ssh.enabled {
                em.c(sid, "shutdown")?;
            }
            for (vname, ven) in &ssh.vrf_overrides {
                let vid = em.c(sid, &format!("vrf {vname}"))?;
                em.c(vid, if *ven { "no shutdown" } else { "shutdown" })?;
            }
        }
        if let Some(v) = ssh.version {
            if platform == Platform::CiscoXr && v == 2 {
                em.r("ssh server v2")?;
            } else {
                em.r(&format!("ip ssh version {v}"))?;
            }
        }
        em.ro("ip ssh source-interface", ssh.source_iface.as_deref())?;
        if !eos_ssh {
            em.rd("ip ssh time-out", ssh.idle_timeout_secs)?;
        }
        em.rd("ip ssh authentication-retries", ssh.auth_retries)?;
        em.ro("ip ssh listen", ssh.listen_mode.as_deref())?;
        if ssh.filetransfer {
            em.r("ip ssh filetransfer")?;
        }
        if let Some(ref vrf) = ssh.vrf {
            let mut cmd = format!("ssh server vrf {vrf}");
            push_kw(&mut cmd, "ipv4", ssh.acl_ipv4.as_deref());
            em.r(&cmd)?;
        }
    }
    em.ro("telnet-server listen", acc.telnet_listen_mode.as_deref())?;
    em.ro("web-management listen", acc.web_listen_mode.as_deref())?;
    if acc.web_ssl {
        em.r("web-management ssl")?;
    }
    for l in &acc.vty_lines {
        emit_cisco_line(em, l)?;
    }
    if let Some(ref con) = acc.console {
        emit_cisco_line(em, con)?;
    }
    for api in acc.apis.iter().filter(|a| a.enabled) {
        match api.kind {
            ManagementApiKind::Netconf => {
                em.r("netconf-yang")?;
            }
            ManagementApiKind::Restconf => {
                em.r("restconf")?;
            }
            ManagementApiKind::Http => {
                em.r("ip http server")?;
            }
            ManagementApiKind::Https => {
                if let Some(ref v) = api.vrf {
                    em.r(&format!("https-server vrf {v}"))?;
                } else {
                    em.r("ip http secure-server")?;
                }
            }
            ManagementApiKind::Gnmi => {
                let gid = em.r("management api gnmi")?;
                em.cd(gid, "port", api.port)?;
                em.co(gid, "vrf", api.vrf.as_deref())?;
            }
        }
    }

    // Syslog
    em.rd("logging buffered", obs.syslog_buffer_bytes)?;
    em.ro(
        "logging source-interface",
        obs.syslog_source_iface.as_deref(),
    )?;
    for h in &obs.syslog_hosts {
        let mut cmd = String::from("logging host");
        push_kw(&mut cmd, "vrf", h.vrf.as_deref());
        cmd.push_str(&format!(" {}", h.host));
        push_kw(&mut cmd, "transport", h.transport.as_deref());
        push_kw(&mut cmd, "port", h.port);
        em.r(&cmd)?;
    }

    // SNMP
    let snmp = &obs.snmp;
    if snmp.v3_enabled {
        em.r("snmpv3 enable")?;
    }
    if snmp.v3_only {
        em.r(if platform == Platform::HpProcurve {
            "snmpv3 only"
        } else {
            "snmp-server snmpv3-only"
        })?;
    }
    em.ro("snmp-server vrf", snmp.vrf.as_deref())?;
    em.ro("snmp-server listen", snmp.listen_mode.as_deref())?;
    em.ro("snmp-server engineID local", snmp.engine_id.as_deref())?;
    em.ro("snmp-server location", snmp.location.as_deref())?;
    em.ro("snmp-server contact", snmp.contact.as_deref())?;
    em.ro(
        "snmp-server source-interface traps",
        snmp.source_iface.as_deref(),
    )?;
    for c in &snmp.communities {
        let rw = c.access_mode.eq_ignore_ascii_case("rw");
        let mode = match (platform == Platform::RuckusFastiron, rw) {
            (true, true) => "rw",
            (true, false) => "ro",
            (false, true) => "RW",
            (false, false) => "RO",
        };
        let cmd = match (&c.client_filter, platform) {
            (Some(acl), _) => format!(
                "snmp-server community {} {mode} {acl}",
                c.community.reveal()
            ),
            (None, Platform::ArubaAoscx) if mode == "RO" => {
                format!("snmp-server community {}", c.community.reveal())
            }
            (None, _) => format!("snmp-server community {} {mode}", c.community.reveal()),
        };
        em.r(&cmd)?;
    }
    for v in &snmp.v3_views {
        let inc = if v.included { "included" } else { "excluded" };
        em.r(&format!(
            "snmp-server view {} {} {inc}",
            v.name, v.oid_subtree
        ))?;
    }
    for g in &snmp.v3_groups {
        let mut cmd = format!(
            "snmp-server group {} v3 {}",
            g.name,
            sec_level_str(g.security_level, true, false)
        );
        push_kw(&mut cmd, "read", g.read_view.as_deref());
        push_kw(&mut cmd, "write", g.write_view.as_deref());
        push_kw(&mut cmd, "access", g.acl.as_deref());
        em.r(&cmd)?;
    }
    for u in &snmp.v3_users {
        let no_creds = u.auth_protocol.is_none() && u.priv_protocol.is_none() && u.acl.is_none();
        if platform == Platform::HpProcurve && no_creds {
            em.r(&format!("snmpv3 user \"{}\"", u.username))?;
            if !u.group.is_empty() {
                em.r(&format!(
                    "snmpv3 group {} user \"{}\" sec-model ver3",
                    u.group, u.username
                ))?;
            }
        } else if platform == Platform::ArubaAoscx && u.group.is_empty() {
            let mut cmd = format!("snmpv3 user {}", u.username);
            if let (Some(ap), Some(ak)) = (&u.auth_protocol, &u.auth_secret) {
                cmd.push_str(&format!(" auth {ap} auth-pass ciphertext {}", ak.reveal()));
            }
            if let (Some(pp), Some(pk)) = (&u.priv_protocol, &u.priv_secret) {
                cmd.push_str(&format!(" priv {pp} priv-pass ciphertext {}", pk.reveal()));
            }
            em.r(&cmd)?;
        } else if platform == Platform::CiscoNxos && no_creds && !u.localized_key {
            em.r(&format!("snmp-server user {} {}", u.username, u.group))?;
        } else {
            let mut cmd = format!("snmp-server user {} {} v3", u.username, u.group);
            if let (Some(ap), Some(ak)) = (&u.auth_protocol, &u.auth_secret) {
                cmd.push_str(&format!(" auth {ap} {}", ak.reveal()));
            }
            if let (Some(pp), Some(pk)) = (&u.priv_protocol, &u.priv_secret) {
                cmd.push_str(&format!(" priv {pp} {}", pk.reveal()));
            }
            push_kw(&mut cmd, "access", u.acl.as_deref());
            if u.localized_key {
                cmd.push_str(" localizedkey");
            }
            em.r(&cmd)?;
        }
    }
    for t in &snmp.trap_hosts {
        let mut cmd = format!("snmp-server host {}", t.host);
        push_kw(&mut cmd, "vrf", t.vrf.as_deref());
        cmd.push_str(&format!(" version {}", t.version));
        if let Some(ref c) = t.credential {
            cmd.push_str(&format!(" {}", c.reveal()));
        }
        em.r(&cmd)?;
    }

    // Flow exporters & Telemetry
    for exp in &obs.flow_exporters {
        if exp.protocol == FlowExportProtocol::Sflow {
            let mut cmd = format!("sflow destination {}", exp.destination);
            if let Some(p) = exp.port {
                cmd.push_str(&format!(" {p}"));
            }
            push_kw(&mut cmd, "vrf", exp.vrf.as_deref());
            em.r(&cmd)?;
            em.rd("sflow sample", exp.sampling_rate)?;
            em.ro("sflow source-interface", exp.source_iface.as_deref())?;
        } else {
            let eid = em.r(&format!("flow exporter {}", exp.name))?;
            let mut dest = format!("destination {}", exp.destination);
            push_kw(&mut dest, "vrf", exp.vrf.as_deref());
            em.c(eid, &dest)?;
            em.cd(eid, "transport udp", exp.port)?;
            em.co(eid, "source", exp.source_iface.as_deref())?;
            let proto = if exp.protocol == FlowExportProtocol::Ipfix {
                "ipfix"
            } else {
                "netflow-v9"
            };
            em.c(eid, &format!("export-protocol {proto}"))?;
        }
    }
    if !obs.telemetry_subscriptions.is_empty()
        || !obs.telemetry_sensor_groups.is_empty()
        || !obs.telemetry_destination_groups.is_empty()
    {
        let tid = em.r("telemetry model-driven")?;
        for dg in &obs.telemetry_destination_groups {
            let dgid = em.c(tid, &format!("destination-group {}", dg.name))?;
            if let (Some(af), Some(addr)) = (&dg.address_family, &dg.address) {
                let mut af_line = format!("address-family {af} {addr}");
                push_kw(&mut af_line, "port", dg.port);
                let afid = em.c(dgid, &af_line)?;
                em.co(afid, "encoding", dg.encoding.as_deref())?;
                em.co(afid, "protocol", dg.protocol.as_deref())?;
            }
        }
        for sg in &obs.telemetry_sensor_groups {
            let sgid = em.c(tid, &format!("sensor-group {}", sg.name))?;
            for p in &sg.sensor_paths {
                em.c(sgid, &format!("sensor-path {p}"))?;
            }
        }
        for sub in &obs.telemetry_subscriptions {
            let sid = em.c(tid, &format!("subscription {}", sub.name))?;
            em.cd(sid, "sample-interval", sub.sample_interval_ms)?;
            for p in &sub.sensor_paths {
                em.c(sid, &format!("sensor-path {p}"))?;
            }
            em.co(sid, "destination", sub.destination.as_deref())?;
        }
    }

    // PKI / TLS
    if let Some(ref pki) = mgmt.pki {
        for app in &pki.applications {
            em.r(&format!("crypto pki application {app}"))?;
        }
        for tp in &pki.trustpoints {
            let hdr = match tp.kind.as_str() {
                "ta-profile" => format!("crypto pki ta-profile {}", tp.name),
                "certificate-chain" => format!("crypto pki certificate chain {}", tp.name),
                _ => format!("crypto pki trustpoint {}", tp.name),
            };
            let tpid = em.r(&hdr)?;
            em.co(tpid, "enrollment", tp.enrollment.as_deref())?;
            em.co(tpid, "subject-name", tp.subject_name.as_deref())?;
            em.co(tpid, "revocation-check", tp.revocation_check.as_deref())?;
            em.co(tpid, "rsakeypair", tp.rsakeypair.as_deref())?;
            em.co(
                tpid,
                "ocsp enforcement-level",
                tp.ocsp_enforcement.as_deref(),
            )?;
            em.co(tpid, "ocsp vrf", tp.ocsp_vrf.as_deref())?;
            let mut cert_p = None;
            for cl in &tp.certificate_lines {
                if let Some(s) = cl.strip_prefix("  ") {
                    em.c(cert_p.unwrap_or(tpid), s)?;
                } else {
                    cert_p = Some(em.c(tpid, cl)?);
                }
            }
        }
        if !pki.ssl_profiles.is_empty() {
            let msid = em.r("management security")?;
            for prof in &pki.ssl_profiles {
                let pid = em.c(msid, &format!("ssl profile {}", prof.name))?;
                em.cl(pid, "tls versions", &prof.tls_versions)?;
                em.co(pid, "cipher-list", prof.cipher_list.as_deref())?;
                if let (Some(cert), Some(key)) = (&prof.certificate, &prof.key_file) {
                    em.c(pid, &format!("certificate {cert} key {key}"))?;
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
        let cid = em.r("control-plane")?;
        em.co(
            cid,
            "service-policy input",
            copp.service_policy_in.as_deref(),
        )?;
        em.co(
            cid,
            "service-policy output",
            copp.service_policy_out.as_deref(),
        )?;
        if let Some(ref a) = copp.host_protect_acl_v4 {
            em.c(cid, &format!("ip access-group {a} in"))?;
        }
        if let Some(ref a) = copp.host_protect_acl_v6 {
            em.c(cid, &format!("ipv6 access-group {a} in"))?;
        }
    }
    Ok(())
}

fn emit_cisco_line(em: &mut Em<'_>, l: &LineAccessConfig) -> Result<(), RenderError> {
    let lid = em.r(&format!("line {}", l.name))?;
    em.cl(lid, "transport input", &l.transport_input)?;
    em.cl(lid, "transport output", &l.transport_output)?;
    if l.logging_synchronous {
        em.c(lid, "logging synchronous")?;
    }
    em.cd(lid, "stopbits", l.stopbits)?;
    if let Some(ref acl) = l.acl_in_v4 {
        let sfx = if l.vrf.as_deref() == Some("vrf-also") {
            " vrf-also"
        } else {
            ""
        };
        em.c(lid, &format!("access-class {acl} in{sfx}"))?;
    }
    if let Some(ref acl6) = l.acl_in_v6 {
        em.c(lid, &format!("ipv6 access-class {acl6} in"))?;
    }
    em.co(
        lid,
        "login authentication",
        l.login_authentication.as_deref(),
    )?;
    if let Some(secs) = l.exec_timeout_secs {
        em.c(lid, &format!("exec-timeout {} {}", secs / 60, secs % 60))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 2: Juniper Junos (`set ...`)
// ---------------------------------------------------------------------------

fn lower_junos_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    for (top_id, _, line) in unconsumed_top(tree, ctx.consumed) {
        let body = line.strip_prefix("set ").unwrap_or(line);
        let t: Vec<&str> = body.split_whitespace().collect();
        if t.len() < 2 {
            continue;
        }
        if t[0] == "system" {
            match t[1] {
                "domain-name" if t.len() >= 3 => {
                    ctx.m().identity.domain_name = Some(t[2].to_string());
                    ctx.mark(top_id);
                }
                "domain-search" if t.len() >= 3 => {
                    push_unique(&mut ctx.m().identity.domain_search, t[2].to_string());
                    ctx.mark(top_id);
                }
                "time-zone" if t.len() >= 3 => {
                    ctx.m().identity.timezone = Some(t[2..].join(" "));
                    ctx.mark(top_id);
                }
                "login" if t.len() >= 4 && t[2] == "message" => {
                    ctx.m().identity.login_banner = Some(strip_quotes(&t[3..].join(" ")));
                    ctx.mark(top_id);
                }
                "login" if t.len() >= 4 && t[2] == "announcement" => {
                    ctx.m().identity.motd_banner = Some(strip_quotes(&t[3..].join(" ")));
                    ctx.mark(top_id);
                }
                "login" if t.len() >= 5 && t[2] == "user" => {
                    let u = ctx.user(t[3].to_string());
                    if t[4] == "class" && t.len() >= 6 {
                        u.role = Some(t[5].to_string());
                        ctx.mark(top_id);
                    } else if t[4] == "authentication" && t.len() >= 7 {
                        if t[5] == "encrypted-password" {
                            u.secret = Some(SecretValue::new(strip_quotes(t[6])));
                            ctx.mark(top_id);
                        } else if t[5].starts_with("ssh-") {
                            u.ssh_keys.push(strip_quotes(&t[6..].join(" ")));
                            ctx.mark(top_id);
                        }
                    }
                }
                "ntp" if t.len() >= 4 && t[2] == "server" => {
                    let vrf = kw(&t, "routing-instance").map(str::to_string);
                    ctx.vrf_ref(vrf.as_deref(), "junos ntp server vrf", line);
                    ctx.ntp(NtpServerEntry {
                        address: t[3].to_string(),
                        vrf,
                        source_iface: None,
                        prefer: t.contains(&"prefer"),
                        key_id: kw_u32(&t, "key"),
                    });
                    ctx.mark(top_id);
                }
                "ntp" if t.len() >= 4 && t[2] == "source-address" => {
                    ctx.m().time_and_naming.ntp_source_iface = Some(t[3].to_string());
                    ctx.mark(top_id);
                }
                "ntp" if t.len() >= 6 && t[2] == "authentication-key" => {
                    if let Ok(kid) = t[3].parse::<u32>()
                        && let Some(val) = kw(&t, "value")
                    {
                        ctx.m()
                            .time_and_naming
                            .ntp_keys
                            .insert(kid, SecretValue::new(strip_quotes(val)));
                        ctx.mark(top_id);
                    }
                }
                "name-server" if t.len() >= 3 => {
                    let vrf = kw(&t, "routing-instance").map(str::to_string);
                    ctx.vrf_ref(vrf.as_deref(), "junos dns vrf", line);
                    ctx.dns(t[2].to_string(), vrf);
                    ctx.mark(top_id);
                }
                "tacplus-server" | "radius-server" if t.len() >= 3 => {
                    let proto = if t[1] == "tacplus-server" {
                        AaaGroupProtocol::TacacsPlus
                    } else {
                        AaaGroupProtocol::Radius
                    };
                    let host = t[2].to_string();
                    let vrf = kw(&t, "routing-instance").map(str::to_string);
                    let key = kw(&t, "secret").map(|s| SecretValue::new(strip_quotes(s)));
                    ctx.vrf_ref(vrf.as_deref(), "junos aaa server vrf", line);
                    let grp = ctx.aaa_group(t[1], proto);
                    if grp.vrf.is_none() {
                        grp.vrf = vrf;
                    }
                    if let Some(ex) = grp.servers.iter_mut().find(|s| s.host == host) {
                        if key.is_some() {
                            ex.key = key;
                        }
                    } else {
                        grp.servers.push(AaaGroupMember {
                            host,
                            key,
                            ..AaaGroupMember::default()
                        });
                    }
                    ctx.mark(top_id);
                }
                "services" if t.len() >= 3 => match t[2] {
                    "ssh" if t.len() >= 5 && t[3] == "protocol-version" => {
                        ctx.ssh(None).version = Some(if t[4].contains('2') { 2 } else { 1 });
                        ctx.mark(top_id);
                    }
                    "netconf" => {
                        ctx.api(ManagementApiKind::Netconf, Some(830), None, None);
                        ctx.mark(top_id);
                    }
                    "rest" => {
                        ctx.api(
                            ManagementApiKind::Restconf,
                            kw_u16(&t, "port").or(Some(443)),
                            None,
                            None,
                        );
                        ctx.mark(top_id);
                    }
                    "extension-service" => {
                        ctx.api(
                            ManagementApiKind::Gnmi,
                            kw_u16(&t, "port").or(Some(50051)),
                            None,
                            None,
                        );
                        ctx.mark(top_id);
                    }
                    _ => {}
                },
                "syslog" if t.len() >= 4 && t[2] == "host" => {
                    let vrf = kw(&t, "routing-instance").map(str::to_string);
                    ctx.vrf_ref(vrf.as_deref(), "junos syslog vrf", line);
                    ctx.syslog(SyslogTarget {
                        host: t[3].to_string(),
                        vrf,
                        transport: None,
                        port: None,
                        facility: t.get(4).map(|s| (*s).to_string()),
                        min_severity: t.get(5).map(|s| (*s).to_string()),
                        source_iface: None,
                    });
                    ctx.mark(top_id);
                }
                "syslog" if t.len() >= 4 && t[2] == "source-address" => {
                    ctx.m().observability.syslog_source_iface = Some(t[3].to_string());
                    ctx.mark(top_id);
                }
                _ => {}
            }
        } else if t[0] == "snmp" {
            match t[1] {
                "location" if t.len() >= 3 => {
                    ctx.m().observability.snmp.location = Some(strip_quotes(&t[2..].join(" ")));
                    ctx.mark(top_id);
                }
                "contact" if t.len() >= 3 => {
                    ctx.m().observability.snmp.contact = Some(strip_quotes(&t[2..].join(" ")));
                    ctx.mark(top_id);
                }
                "view" if t.len() >= 5 && t[3] == "oid" => {
                    ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                        name: t[2].to_string(),
                        oid_subtree: t[4].to_string(),
                        included: t.get(5).is_none_or(|x| !x.starts_with("exclude")),
                    });
                    ctx.mark(top_id);
                }
                "v3" if t.len() >= 7 && t[2] == "usm" => {
                    if let Some(uname) = kw(&t, "user") {
                        let u = ctx.snmp_user(uname, "default");
                        if let Some(ak) = kw(&t, "authentication-key") {
                            u.auth_protocol = Some("sha".to_string());
                            u.auth_secret = Some(SecretValue::new(strip_quotes(ak)));
                        }
                        if let Some(pk) = kw(&t, "privacy-key") {
                            u.priv_protocol = Some("aes128".to_string());
                            u.priv_secret = Some(SecretValue::new(strip_quotes(pk)));
                        }
                        ctx.mark(top_id);
                    }
                }
                "v3" if t.len() >= 6 && t[2] == "vacm" => {
                    if let (Some(uname), Some(grp)) = (kw(&t, "security-name"), kw(&t, "group")) {
                        if let Some(u) = ctx
                            .m()
                            .observability
                            .snmp
                            .v3_users
                            .iter_mut()
                            .find(|u| u.username == uname)
                        {
                            u.group = grp.to_string();
                        }
                        ctx.mark(top_id);
                    } else if let Some(grp) = kw(&t, "group") {
                        ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                            name: grp.to_string(),
                            security_level: kw(&t, "security-level")
                                .map_or(SnmpV3SecurityLevel::AuthPriv, parse_snmp_sec_level),
                            read_view: kw(&t, "read-view").map(str::to_string),
                            write_view: None,
                            acl: None,
                        });
                        ctx.mark(top_id);
                    }
                }
                "trap-group" if t.len() >= 5 && t[3] == "targets" => {
                    ctx.m().observability.snmp.trap_hosts.push(SnmpTrapHost {
                        host: t[4].to_string(),
                        version: "2c".to_string(),
                        vrf: None,
                        credential: Some(SecretValue::new(t[2])),
                    });
                    ctx.mark(top_id);
                }
                _ => {}
            }
        } else if t[0] == "protocols" && t[1] == "sflow" && t.len() >= 4 && t[2] == "collector" {
            let dest = t[3].to_string();
            ctx.sflow(format!("sflow-{dest}"), dest, kw_u16(&t, "udp-port"), None);
            ctx.mark(top_id);
        }
    }
}

fn emit_junos_management(mgmt: &ManagementConfig, em: &mut Em<'_>) -> Result<(), RenderError> {
    let (id, tn, obs, snmp) = (
        &mgmt.identity,
        &mgmt.time_and_naming,
        &mgmt.observability,
        &mgmt.observability.snmp,
    );
    em.ro("set system domain-name", id.domain_name.as_deref())?;
    for dom in &id.domain_search {
        em.r(&format!("set system domain-search {dom}"))?;
    }
    em.ro("set system time-zone", id.timezone.as_deref())?;
    em.rq("set system login message", id.login_banner.as_deref())?;
    em.rq("set system login announcement", id.motd_banner.as_deref())?;
    em.ro(
        "set system ntp source-address",
        tn.ntp_source_iface.as_deref(),
    )?;
    for (kid, sec) in &tn.ntp_keys {
        em.r(&format!(
            "set system ntp authentication-key {kid} type md5 value \"{}\"",
            sec.reveal()
        ))?;
    }
    for ntp in &tn.ntp_servers {
        let mut cmd = format!("set system ntp server {}", ntp.address);
        if ntp.prefer {
            cmd.push_str(" prefer");
        }
        push_kw(&mut cmd, "key", ntp.key_id);
        push_kw(&mut cmd, "routing-instance", ntp.vrf.as_deref());
        em.r(&cmd)?;
    }
    for dns in &tn.dns_servers {
        let mut cmd = format!("set system name-server {}", dns.address);
        push_kw(&mut cmd, "routing-instance", dns.vrf.as_deref());
        em.r(&cmd)?;
    }
    for grp in mgmt.aaa.server_groups.values() {
        let k = if grp.protocol == AaaGroupProtocol::Radius {
            "radius-server"
        } else {
            "tacplus-server"
        };
        for srv in &grp.servers {
            let mut cmd = format!("set system {k} {}", srv.host);
            if let Some(ref s) = srv.key {
                cmd.push_str(&format!(" secret {}", junos_quote(s.reveal())));
            }
            push_kw(&mut cmd, "routing-instance", grp.vrf.as_deref());
            em.r(&cmd)?;
        }
    }
    for u in mgmt.aaa.local_users.values() {
        if let Some(ref r) = u.role {
            em.r(&format!("set system login user {} class {r}", u.username))?;
        }
        if let Some(ref s) = u.secret {
            em.r(&format!(
                "set system login user {} authentication encrypted-password {}",
                u.username,
                junos_quote(s.reveal())
            ))?;
        }
        for k in &u.ssh_keys {
            em.r(&format!(
                "set system login user {} authentication ssh-rsa \"{k}\"",
                u.username
            ))?;
        }
    }
    if let Some(v) = mgmt.access.ssh.as_ref().and_then(|s| s.version) {
        em.r(&format!("set system services ssh protocol-version v{v}"))?;
    }
    for api in mgmt.access.apis.iter().filter(|a| a.enabled) {
        let cmd = match api.kind {
            ManagementApiKind::Netconf => "set system services netconf ssh".to_string(),
            ManagementApiKind::Restconf | ManagementApiKind::Https => format!(
                "set system services rest https port {}",
                api.port.unwrap_or(443)
            ),
            ManagementApiKind::Gnmi => format!(
                "set system services extension-service request-response grpc ssl port {}",
                api.port.unwrap_or(50051)
            ),
            ManagementApiKind::Http => format!(
                "set system services rest http port {}",
                api.port.unwrap_or(80)
            ),
        };
        em.r(&cmd)?;
    }
    em.ro(
        "set system syslog source-address",
        obs.syslog_source_iface.as_deref(),
    )?;
    for h in &obs.syslog_hosts {
        let mut cmd = format!(
            "set system syslog host {} {} {}",
            h.host,
            h.facility.as_deref().unwrap_or("any"),
            h.min_severity.as_deref().unwrap_or("info")
        );
        push_kw(&mut cmd, "routing-instance", h.vrf.as_deref());
        em.r(&cmd)?;
    }
    em.rjq("set snmp location", snmp.location.as_deref())?;
    em.rjq("set snmp contact", snmp.contact.as_deref())?;
    for v in &snmp.v3_views {
        let inc = if v.included { "include" } else { "exclude" };
        em.r(&format!(
            "set snmp view {} oid {} {inc}",
            v.name, v.oid_subtree
        ))?;
    }
    for u in &snmp.v3_users {
        if let Some(ref ak) = u.auth_secret {
            em.r(&format!(
                "set snmp v3 usm local-engine user {} authentication-sha authentication-key {}",
                u.username,
                junos_quote(ak.reveal())
            ))?;
        }
        if let Some(ref pk) = u.priv_secret {
            em.r(&format!(
                "set snmp v3 usm local-engine user {} privacy-aes128 privacy-key {}",
                u.username,
                junos_quote(pk.reveal())
            ))?;
        }
        em.r(&format!(
            "set snmp v3 vacm security-to-group security-model usm security-name {} group {}",
            u.username, u.group
        ))?;
    }
    for g in &snmp.v3_groups {
        em.r(&format!(
            "set snmp v3 vacm access group {} default-context-prefix security-model usm security-level {} read-view {}",
            g.name, sec_level_str(g.security_level, false, false), g.read_view.as_deref().unwrap_or("all")
        ))?;
    }
    for t in &snmp.trap_hosts {
        em.r(&format!(
            "set snmp trap-group {} targets {}",
            t.credential.as_ref().map_or("default", SecretValue::reveal),
            t.host
        ))?;
    }
    for exp in &obs.flow_exporters {
        em.r(&format!(
            "set protocols sflow collector {} udp-port {}",
            exp.destination,
            exp.port.unwrap_or(6343)
        ))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 3: Huawei VRP & HP Comware 5
// ---------------------------------------------------------------------------

fn lower_vrp_comware_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    for (top_id, node, line) in unconsumed_top(tree, ctx.consumed) {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 2 {
            continue;
        }
        if node.is_branch() {
            if t[0] == "user-interface" && t[1] == "vty" {
                let mut cfg = LineAccessConfig {
                    name: t[1..].join(" "),
                    ..LineAccessConfig::default()
                };
                let ok = ctx.walk(tree, top_id, |ctx, _, ctext, c| {
                    if c.len() >= 3 && c[0] == "protocol" && c[1] == "inbound" {
                        cfg.transport_input = vec![c[2].to_ascii_lowercase()];
                        true
                    } else if c.len() >= 3 && c[0] == "acl" {
                        cfg.acl_in_v4 = Some(c[1].to_string());
                        ctx.record_ref(StructureKind::Ipv4Acl, c[1], "vty acl", ctext);
                        true
                    } else if c.len() >= 2 && c[0] == "authentication-mode" {
                        cfg.login_authentication = Some(c[1].to_string());
                        true
                    } else {
                        false
                    }
                });
                ctx.m().access.vty_lines.push(cfg);
                if ok {
                    ctx.mark(top_id);
                }
            } else if t[0] == "hwtacacs-template" || t[0] == "hwtacacs" {
                let gname = t.last().copied().unwrap_or("tacacs").to_string();
                ctx.aaa_group(&gname, AaaGroupProtocol::TacacsPlus);
                let ok = ctx.walk(tree, top_id, |ctx, _, _, c| {
                    let grp = ctx.aaa_group(&gname, AaaGroupProtocol::TacacsPlus);
                    if c.len() >= 3 && c[1].contains("shared-key") {
                        if let Some(last) = grp.servers.last_mut() {
                            last.key = c.last().map(|s| SecretValue::new(*s));
                        }
                        true
                    } else if c.len() >= 3
                        && (c[0] == "hwtacacs-server" || c[0] == "primary")
                        && let Some(&host) = c.get(2)
                    {
                        if !grp.servers.iter().any(|s| s.host == host) {
                            grp.servers.push(AaaGroupMember {
                                host: host.to_string(),
                                ..AaaGroupMember::default()
                            });
                        }
                        true
                    } else {
                        false
                    }
                });
                if ok {
                    ctx.mark(top_id);
                }
            }
            continue;
        }
        if t[0] == "dns" && t[1] == "domain" && t.len() >= 3 {
            ctx.m().identity.domain_name = Some(t[2].to_string());
            ctx.mark(top_id);
        } else if t[0] == "dns" && t[1] == "server" && t.len() >= 3 {
            ctx.dns(t[2].to_string(), kw(&t, "vpn-instance").map(str::to_string));
            ctx.mark(top_id);
        } else if t[0] == "clock" && t[1] == "timezone" && t.len() >= 3 {
            ctx.m().identity.timezone = Some(t[2..].join(" "));
            ctx.mark(top_id);
        } else if t[0] == "header" && t[1] == "login" && t.len() >= 4 {
            ctx.m().identity.login_banner = Some(t[3..].join(" "));
            ctx.mark(top_id);
        } else if t[0] == "ntp-service" && t[1] == "unicast-server" && t.len() >= 3 {
            let vrf = kw(&t, "vpn-instance").map(str::to_string);
            ctx.vrf_ref(vrf.as_deref(), "ntp-service vrf", line);
            ctx.ntp(NtpServerEntry {
                address: t[2].to_string(),
                vrf,
                source_iface: kw(&t, "source-interface").map(str::to_string),
                prefer: t.contains(&"preference"),
                key_id: kw_u32(&t, "authentication-keyid"),
            });
            ctx.mark(top_id);
        } else if t[0] == "stelnet" || (t[0] == "ssh" && t[1] == "server") {
            let ssh = ctx.ssh(Some(2));
            ssh.enabled = true;
            if let Some(src) = kw(&t, "-i") {
                ssh.source_iface = Some(src.to_string());
            }
            ctx.mark(top_id);
        } else if t[0] == "snetconf" || t[0] == "netconf" {
            ctx.api(ManagementApiKind::Netconf, Some(830), None, None);
            ctx.mark(top_id);
        } else if t[0] == "info-center" && t[1] == "loghost" && t.len() >= 3 {
            let vrf = kw(&t, "vpn-instance").map(str::to_string);
            ctx.vrf_ref(vrf.as_deref(), "info-center loghost vrf", line);
            ctx.syslog(SyslogTarget {
                host: t[2].to_string(),
                vrf,
                transport: None,
                port: None,
                facility: kw(&t, "facility").map(str::to_string),
                min_severity: None,
                source_iface: None,
            });
            ctx.mark(top_id);
        } else if t[0] == "snmp-agent" {
            match t[1] {
                "sys-info" if t.len() >= 4 && t[2] == "location" => {
                    ctx.m().observability.snmp.location = Some(t[3..].join(" "));
                    ctx.mark(top_id);
                }
                "sys-info" if t.len() >= 4 && t[2] == "contact" => {
                    ctx.m().observability.snmp.contact = Some(t[3..].join(" "));
                    ctx.mark(top_id);
                }
                "community" if t.len() >= 4 => {
                    ctx.m().observability.snmp.communities.push(SnmpCommunity {
                        community: SecretValue::new(t[3]),
                        access_mode: if t[2] == "write" { "rw" } else { "ro" }.to_string(),
                        client_filter: kw(&t, "acl").map(str::to_string),
                    });
                    ctx.mark(top_id);
                }
                "mib-view" if t.len() >= 5 => {
                    ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                        name: t[3].to_string(),
                        oid_subtree: t[4].to_string(),
                        included: t[2] != "excluded",
                    });
                    ctx.mark(top_id);
                }
                "group" if t.len() >= 5 => {
                    ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                        name: t[3].to_string(),
                        security_level: parse_snmp_sec_level(t[4]),
                        read_view: kw(&t, "read-view").map(str::to_string),
                        write_view: kw(&t, "write-view").map(str::to_string),
                        acl: kw(&t, "acl").map(str::to_string),
                    });
                    ctx.mark(top_id);
                }
                "usm-user" if t.len() >= 5 => {
                    let pair = |k: &str| {
                        (
                            kw(&t, k).map(str::to_string),
                            t.iter()
                                .position(|x| *x == k)
                                .and_then(|p| t.get(p + 2))
                                .map(|s| SecretValue::new(*s)),
                        )
                    };
                    let (auth_protocol, auth_secret) = pair("authentication-mode");
                    let (priv_protocol, priv_secret) = pair("privacy-mode");
                    ctx.m().observability.snmp.v3_users.push(SnmpV3User {
                        username: t[3].to_string(),
                        group: t[4].to_string(),
                        auth_protocol,
                        auth_secret,
                        priv_protocol,
                        priv_secret,
                        ..SnmpV3User::default()
                    });
                    ctx.mark(top_id);
                }
                _ => {}
            }
        } else if t[0] == "sflow" && t[1] == "collector" && t.len() >= 5 {
            if let Some(ip) = kw(&t, "ip") {
                ctx.sflow(
                    format!("sflow-{ip}"),
                    ip.to_string(),
                    kw_u16(&t, "port"),
                    None,
                );
                ctx.mark(top_id);
            }
        } else if t[0] == "cpu-defend" && t[1] == "policy" && t.len() >= 3 {
            ctx.m().copp.service_policy_in = Some(t[2].to_string());
            ctx.mark(top_id);
        }
    }
}

fn emit_vrp_comware_management(
    mgmt: &ManagementConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let (id, tn, obs, snmp) = (
        &mgmt.identity,
        &mgmt.time_and_naming,
        &mgmt.observability,
        &mgmt.observability.snmp,
    );
    em.ro("dns domain", id.domain_name.as_deref())?;
    em.ro("clock timezone", id.timezone.as_deref())?;
    em.ro("header login information", id.login_banner.as_deref())?;
    for dns in &tn.dns_servers {
        let mut cmd = format!("dns server {}", dns.address);
        push_kw(&mut cmd, "vpn-instance", dns.vrf.as_deref());
        em.r(&cmd)?;
    }
    for ntp in &tn.ntp_servers {
        let mut cmd = format!("ntp-service unicast-server {}", ntp.address);
        push_kw(&mut cmd, "vpn-instance", ntp.vrf.as_deref());
        push_kw(&mut cmd, "source-interface", ntp.source_iface.as_deref());
        em.r(&cmd)?;
    }
    for grp in mgmt.aaa.server_groups.values() {
        let gid = em.r(&format!("hwtacacs-template {}", grp.name))?;
        for srv in &grp.servers {
            em.c(gid, &format!("hwtacacs-server authentication {}", srv.host))?;
            em.co(
                gid,
                "hwtacacs-server shared-key",
                srv.key.as_ref().map(SecretValue::reveal),
            )?;
        }
    }
    if mgmt.access.ssh.is_some() {
        em.r("stelnet server enable")?;
    }
    for vty in &mgmt.access.vty_lines {
        let vid = em.r(&format!("user-interface {}", vty.name))?;
        em.co(
            vid,
            "protocol inbound",
            vty.transport_input.first().map(String::as_str),
        )?;
        if let Some(ref a) = vty.acl_in_v4 {
            em.c(vid, &format!("acl {a} inbound"))?;
        }
        em.co(
            vid,
            "authentication-mode",
            vty.login_authentication.as_deref(),
        )?;
    }
    for _ in mgmt
        .access
        .apis
        .iter()
        .filter(|a| a.enabled && a.kind == ManagementApiKind::Netconf)
    {
        em.r("snetconf server enable")?;
    }
    for h in &obs.syslog_hosts {
        let mut cmd = format!("info-center loghost {}", h.host);
        push_kw(&mut cmd, "vpn-instance", h.vrf.as_deref());
        em.r(&cmd)?;
    }
    em.ro("snmp-agent sys-info location", snmp.location.as_deref())?;
    em.ro("snmp-agent sys-info contact", snmp.contact.as_deref())?;
    for c in &snmp.communities {
        let rw = if c.access_mode.eq_ignore_ascii_case("rw") {
            "write"
        } else {
            "read"
        };
        let mut cmd = format!("snmp-agent community {rw} {}", c.community.reveal());
        push_kw(&mut cmd, "acl", c.client_filter.as_deref());
        em.r(&cmd)?;
    }
    for v in &snmp.v3_views {
        let inc = if v.included { "included" } else { "excluded" };
        em.r(&format!(
            "snmp-agent mib-view {inc} {} {}",
            v.name, v.oid_subtree
        ))?;
    }
    for g in &snmp.v3_groups {
        let mut cmd = format!(
            "snmp-agent group v3 {} {}",
            g.name,
            sec_level_str(g.security_level, false, true)
        );
        push_kw(&mut cmd, "read-view", g.read_view.as_deref());
        push_kw(&mut cmd, "acl", g.acl.as_deref());
        em.r(&cmd)?;
    }
    for u in &snmp.v3_users {
        let mut cmd = format!("snmp-agent usm-user v3 {} {}", u.username, u.group);
        if let (Some(ap), Some(ak)) = (&u.auth_protocol, &u.auth_secret) {
            cmd.push_str(&format!(" authentication-mode {ap} {}", ak.reveal()));
        }
        if let (Some(pp), Some(pk)) = (&u.priv_protocol, &u.priv_secret) {
            cmd.push_str(&format!(" privacy-mode {pp} {}", pk.reveal()));
        }
        em.r(&cmd)?;
    }
    for exp in &obs.flow_exporters {
        em.r(&format!(
            "sflow collector 1 ip {} port {}",
            exp.destination,
            exp.port.unwrap_or(6343)
        ))?;
    }
    em.ro("cpu-defend policy", mgmt.copp.service_policy_in.as_deref())?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 4: Fortinet FortiOS
// ---------------------------------------------------------------------------

fn lower_fortios_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    for (top_id, _, header) in unconsumed_top(tree, ctx.consumed) {
        match header {
            "config system dns" => {
                let ok = ctx.walk(tree, top_id, |ctx, _, _, c| {
                    if c.len() >= 3 && c[0] == "set" {
                        if c[1] == "primary" || c[1] == "secondary" {
                            ctx.dns(strip_quotes(c[2]), None);
                            return true;
                        }
                        if c[1] == "domain" {
                            ctx.m().identity.domain_name = Some(strip_quotes(c[2]));
                            return true;
                        }
                    }
                    false
                });
                if ok {
                    ctx.mark(top_id);
                }
            }
            "config system ntp" => {
                let (mut all_ok, mut ntpsync_id, mut found) = (true, None, false);
                for cid in tree.arena[top_id].children.iter() {
                    let ctext = tree.arena[cid].text.trim();
                    if ctext == "config ntpserver" {
                        for eid in tree.arena[cid].children.iter() {
                            for sid in tree.arena[eid].children.iter() {
                                if let Some(srv) =
                                    tree.arena[sid].text.trim().strip_prefix("set server ")
                                {
                                    ctx.ntp(NtpServerEntry {
                                        address: strip_quotes(srv),
                                        vrf: None,
                                        source_iface: None,
                                        prefer: false,
                                        key_id: None,
                                    });
                                    found = true;
                                }
                                ctx.mark(sid);
                            }
                            ctx.mark(eid);
                        }
                        ctx.mark(cid);
                    } else if ctext == "set ntpsync enable" {
                        ntpsync_id = Some(cid);
                    } else {
                        all_ok = false;
                    }
                }
                if found {
                    if let Some(id) = ntpsync_id {
                        ctx.mark(id);
                    }
                    if all_ok {
                        ctx.mark(top_id);
                    }
                }
            }
            "config log syslogd setting" => {
                let (mut host, mut port, mut facility) = (None, None, None);
                let ok = ctx.walk(tree, top_id, |_, _, ctext, _| {
                    if let Some(v) = ctext.strip_prefix("set server ") {
                        host = Some(strip_quotes(v));
                        true
                    } else if let Some(v) = ctext.strip_prefix("set port ") {
                        port = v.trim().parse().ok();
                        true
                    } else if let Some(v) = ctext.strip_prefix("set facility ") {
                        facility = Some(strip_quotes(v));
                        true
                    } else {
                        ctext.starts_with("set status ")
                    }
                });
                if let Some(h) = host {
                    ctx.syslog(SyslogTarget {
                        host: h,
                        vrf: None,
                        transport: None,
                        port,
                        facility,
                        min_severity: None,
                        source_iface: None,
                    });
                }
                if ok {
                    ctx.mark(top_id);
                }
            }
            "config system snmp sysinfo" => {
                let ok = ctx.walk(tree, top_id, |ctx, _, ctext, _| {
                    if let Some(v) = ctext.strip_prefix("set location ") {
                        ctx.m().observability.snmp.location = Some(strip_quotes(v));
                        true
                    } else if let Some(v) = ctext.strip_prefix("set contact-info ") {
                        ctx.m().observability.snmp.contact = Some(strip_quotes(v));
                        true
                    } else {
                        ctext.starts_with("set status ")
                    }
                });
                if ok {
                    ctx.mark(top_id);
                }
            }
            "config system snmp user" => {
                for eid in tree.arena[top_id].children.iter() {
                    let et = tree.arena[eid].text.trim();
                    let uname = strip_quotes(et.strip_prefix("edit ").unwrap_or(et));
                    let (mut ap, mut ak, mut pp, mut pk) = (None, None, None, None);
                    for sid in tree.arena[eid].children.iter() {
                        let st = tree.arena[sid].text.trim();
                        if let Some(v) = st.strip_prefix("set auth-proto ") {
                            ap = Some(strip_quotes(v));
                        } else if let Some(v) = st.strip_prefix("set auth-pwd ") {
                            ak = Some(SecretValue::new(strip_quotes(v)));
                        } else if let Some(v) = st.strip_prefix("set priv-proto ") {
                            pp = Some(strip_quotes(v));
                        } else if let Some(v) = st.strip_prefix("set priv-pwd ") {
                            pk = Some(SecretValue::new(strip_quotes(v)));
                        }
                        ctx.mark(sid);
                    }
                    ctx.m().observability.snmp.v3_users.push(SnmpV3User {
                        username: uname,
                        group: "snmpv3".to_string(),
                        auth_protocol: ap,
                        auth_secret: ak,
                        priv_protocol: pp,
                        priv_secret: pk,
                        ..SnmpV3User::default()
                    });
                    ctx.mark(eid);
                }
                ctx.mark(top_id);
            }
            "config system admin" => {
                for eid in tree.arena[top_id].children.iter() {
                    let et = tree.arena[eid].text.trim();
                    let uname = strip_quotes(et.strip_prefix("edit ").unwrap_or(et));
                    let (mut role, mut secret) = (None, None);
                    for sid in tree.arena[eid].children.iter() {
                        let st = tree.arena[sid].text.trim();
                        if let Some(v) = st.strip_prefix("set accprofile ") {
                            role = Some(strip_quotes(v));
                        } else if let Some(v) = st.strip_prefix("set password ") {
                            secret = Some(SecretValue::new(strip_quotes(v)));
                        }
                        ctx.mark(sid);
                    }
                    ctx.m().aaa.local_users.insert(
                        uname.clone(),
                        LocalUser {
                            username: uname,
                            role,
                            secret,
                            ..LocalUser::default()
                        },
                    );
                    ctx.mark(eid);
                }
                ctx.mark(top_id);
            }
            "config system netflow" | "config system sflow" => {
                let proto = if header == "config system sflow" {
                    FlowExportProtocol::Sflow
                } else {
                    FlowExportProtocol::NetFlowV9
                };
                let (mut dest, mut port) = (None, None);
                for cid in tree.arena[top_id].children.iter() {
                    let ct = tree.arena[cid].text.trim();
                    if let Some(v) = ct.strip_prefix("set collector-ip ") {
                        dest = Some(strip_quotes(v));
                    } else if let Some(v) = ct.strip_prefix("set collector-port ") {
                        port = v.trim().parse().ok();
                    }
                    ctx.mark(cid);
                }
                if let Some(d) = dest {
                    ctx.m()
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
                ctx.mark(top_id);
            }
            _ => {}
        }
    }
}

fn emit_fortios_management(mgmt: &ManagementConfig, em: &mut Em<'_>) -> Result<(), RenderError> {
    if mgmt.identity.domain_name.is_some() || !mgmt.time_and_naming.dns_servers.is_empty() {
        let did = em.r("config system dns")?;
        em.cq(did, "set domain", mgmt.identity.domain_name.as_deref())?;
        em.co(
            did,
            "set primary",
            mgmt.time_and_naming
                .dns_servers
                .first()
                .map(|d| d.address.as_str()),
        )?;
        em.co(
            did,
            "set secondary",
            mgmt.time_and_naming
                .dns_servers
                .get(1)
                .map(|d| d.address.as_str()),
        )?;
    }
    if !mgmt.time_and_naming.ntp_servers.is_empty() {
        let nid = em.r("config system ntp")?;
        em.c(nid, "set ntpsync enable")?;
        let sid = em.c(nid, "config ntpserver")?;
        for (i, ntp) in mgmt.time_and_naming.ntp_servers.iter().enumerate() {
            let eid = em.c(sid, &format!("edit {}", i + 1))?;
            em.c(eid, &format!("set server \"{}\"", ntp.address))?;
        }
    }
    if !mgmt.aaa.local_users.is_empty() {
        let aid = em.r("config system admin")?;
        for u in mgmt.aaa.local_users.values() {
            let eid = em.c(aid, &format!("edit \"{}\"", u.username))?;
            em.cq(eid, "set accprofile", u.role.as_deref())?;
            em.co(
                eid,
                "set password",
                u.secret.as_ref().map(SecretValue::reveal),
            )?;
        }
    }
    if let Some(h) = mgmt.observability.syslog_hosts.first() {
        let lid = em.r("config log syslogd setting")?;
        em.c(lid, "set status enable")?;
        em.c(lid, &format!("set server \"{}\"", h.host))?;
        em.cd(lid, "set port", h.port)?;
        em.co(lid, "set facility", h.facility.as_deref())?;
    }
    let snmp = &mgmt.observability.snmp;
    if snmp.location.is_some() || snmp.contact.is_some() {
        let sid = em.r("config system snmp sysinfo")?;
        em.c(sid, "set status enable")?;
        em.cq(sid, "set location", snmp.location.as_deref())?;
        em.cq(sid, "set contact-info", snmp.contact.as_deref())?;
    }
    if !snmp.v3_users.is_empty() {
        let uid = em.r("config system snmp user")?;
        for u in &snmp.v3_users {
            let eid = em.c(uid, &format!("edit \"{}\"", u.username))?;
            em.co(eid, "set auth-proto", u.auth_protocol.as_deref())?;
            em.co(
                eid,
                "set auth-pwd",
                u.auth_secret.as_ref().map(SecretValue::reveal),
            )?;
            em.co(eid, "set priv-proto", u.priv_protocol.as_deref())?;
            em.co(
                eid,
                "set priv-pwd",
                u.priv_secret.as_ref().map(SecretValue::reveal),
            )?;
        }
    }
    for exp in &mgmt.observability.flow_exporters {
        let hdr = if exp.protocol == FlowExportProtocol::Sflow {
            "config system sflow"
        } else {
            "config system netflow"
        };
        let fid = em.r(hdr)?;
        em.c(fid, &format!("set collector-ip {}", exp.destination))?;
        em.cd(fid, "set collector-port", exp.port)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 5: Nokia SR Linux (`set / system ...`)
// ---------------------------------------------------------------------------

fn lower_srl_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    for (top_id, _, line) in unconsumed_top(tree, ctx.consumed) {
        let body = line
            .strip_prefix("set / ")
            .or_else(|| line.strip_prefix("set /"))
            .unwrap_or(line);
        let t: Vec<&str> = body.split_whitespace().collect();
        if t.len() < 3 {
            continue;
        }
        if t[0] == "system" {
            let vrf = kw(&t, "network-instance").map(str::to_string);
            match t[1] {
                "clock" if t[2] == "timezone" && t.len() >= 4 => {
                    ctx.m().identity.timezone = Some(t[3].to_string());
                    ctx.mark(top_id);
                }
                "banner" if t[2] == "login-banner" && t.len() >= 4 => {
                    ctx.m().identity.login_banner = Some(strip_quotes(&t[3..].join(" ")));
                    ctx.mark(top_id);
                }
                "dns" => {
                    ctx.vrf_ref(vrf.as_deref(), "srl dns network-instance", line);
                    let items = |k: &str| {
                        t.iter().position(|x| *x == k).map(|pos| {
                            t[pos + 1..]
                                .iter()
                                .map(|x| x.trim_matches(|c| matches!(c, '[' | ']' | ',')))
                                .filter(|s| !s.is_empty())
                                .collect::<Vec<_>>()
                        })
                    };
                    if let Some(xs) = items("server-list") {
                        for clean in xs {
                            ctx.dns(clean.to_string(), vrf.clone());
                        }
                        ctx.mark(top_id);
                    } else if let Some(xs) = items("search-list") {
                        for clean in xs {
                            ctx.m().identity.domain_name = Some(clean.to_string());
                        }
                        ctx.mark(top_id);
                    }
                }
                "ntp" => {
                    ctx.vrf_ref(vrf.as_deref(), "srl ntp network-instance", line);
                    if let Some(addr) = kw(&t, "server") {
                        ctx.ntp(NtpServerEntry {
                            address: addr.to_string(),
                            vrf,
                            source_iface: None,
                            prefer: t.contains(&"prefer"),
                            key_id: None,
                        });
                        ctx.mark(top_id);
                    }
                }
                "ssh-server" => {
                    ctx.vrf_ref(vrf.as_deref(), "srl ssh-server vrf", line);
                    let ssh = ctx.ssh(Some(2));
                    if vrf.is_some() {
                        ssh.vrf = vrf;
                    }
                    ctx.mark(top_id);
                }
                "gnmi-server" => {
                    ctx.vrf_ref(vrf.as_deref(), "srl gnmi-server vrf", line);
                    ctx.api(
                        ManagementApiKind::Gnmi,
                        kw_u16(&t, "port").or(Some(57400)),
                        vrf,
                        kw(&t, "tls-profile").map(str::to_string),
                    );
                    ctx.mark(top_id);
                }
                "logging" => {
                    if let Some(host) = kw(&t, "remote-server") {
                        ctx.vrf_ref(vrf.as_deref(), "srl logging vrf", line);
                        ctx.syslog(SyslogTarget {
                            host: host.to_string(),
                            vrf,
                            transport: kw(&t, "transport").map(str::to_string),
                            port: kw_u16(&t, "remote-port"),
                            facility: None,
                            min_severity: None,
                            source_iface: None,
                        });
                        ctx.mark(top_id);
                    }
                }
                "sflow" => {
                    if let Some(addr) = kw(&t, "collector-address") {
                        ctx.vrf_ref(vrf.as_deref(), "srl sflow vrf", line);
                        ctx.sflow(
                            format!("sflow-{addr}"),
                            addr.to_string(),
                            kw_u16(&t, "port"),
                            vrf,
                        );
                        ctx.mark(top_id);
                    }
                }
                "snmp" => {
                    if let Some(loc) = kw(&t, "location") {
                        ctx.m().observability.snmp.location = Some(strip_quotes(loc));
                        ctx.mark(top_id);
                    } else if let Some(c) = kw(&t, "contact") {
                        ctx.m().observability.snmp.contact = Some(strip_quotes(c));
                        ctx.mark(top_id);
                    }
                }
                _ => {}
            }
        } else if t[0] == "acl"
            && t[1] == "cpm-filter"
            && let Some(acl) = kw(&t, "ipv4-filter")
        {
            ctx.m().copp.host_protect_acl_v4 = Some(acl.to_string());
            ctx.record_ref(StructureKind::Ipv4Acl, acl, "srl cpm-filter", line);
            ctx.mark(top_id);
        }
    }
}

fn emit_srl_management(mgmt: &ManagementConfig, em: &mut Em<'_>) -> Result<(), RenderError> {
    em.ro(
        "set / system clock timezone",
        mgmt.identity.timezone.as_deref(),
    )?;
    em.rq(
        "set / system banner login-banner",
        mgmt.identity.login_banner.as_deref(),
    )?;
    if let Some(ref dom) = mgmt.identity.domain_name {
        em.r(&format!("set / system dns search-list [ {dom} ]"))?;
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        em.r(&format!(
            "set / system dns network-instance {} server-list [ {} ]",
            dns.vrf.as_deref().unwrap_or("default"),
            dns.address
        ))?;
    }
    for ntp in &mgmt.time_and_naming.ntp_servers {
        em.r(&format!(
            "set / system ntp network-instance {} server {}",
            ntp.vrf.as_deref().unwrap_or("default"),
            ntp.address
        ))?;
    }
    if let Some(ref ssh) = mgmt.access.ssh {
        em.r(&format!(
            "set / system ssh-server mgmt network-instance {} admin-state enable",
            ssh.vrf.as_deref().unwrap_or("default")
        ))?;
    }
    for api in mgmt
        .access
        .apis
        .iter()
        .filter(|a| a.enabled && a.kind == ManagementApiKind::Gnmi)
    {
        let mut cmd = format!(
            "set / system gnmi-server network-instance {} admin-state enable",
            api.vrf.as_deref().unwrap_or("default")
        );
        push_kw(&mut cmd, "port", api.port);
        push_kw(&mut cmd, "tls-profile", api.tls_profile.as_deref());
        em.r(&cmd)?;
    }
    for h in &mgmt.observability.syslog_hosts {
        let mut cmd = format!(
            "set / system logging network-instance {} remote-server {}",
            h.vrf.as_deref().unwrap_or("default"),
            h.host
        );
        push_kw(&mut cmd, "remote-port", h.port);
        em.r(&cmd)?;
    }
    em.rq(
        "set / system snmp location",
        mgmt.observability.snmp.location.as_deref(),
    )?;
    em.rq(
        "set / system snmp contact",
        mgmt.observability.snmp.contact.as_deref(),
    )?;
    for (idx, exp) in mgmt.observability.flow_exporters.iter().enumerate() {
        em.r(&format!(
            "set / system sflow collector {} collector-address {} port {} network-instance {}",
            idx + 1,
            exp.destination,
            exp.port.unwrap_or(6343),
            exp.vrf.as_deref().unwrap_or("mgmt")
        ))?;
    }
    em.ro(
        "set / acl cpm-filter ipv4-filter",
        mgmt.copp.host_protect_acl_v4.as_deref(),
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 6: VyOS (`set system ...` / `set service ...`)
// ---------------------------------------------------------------------------

fn lower_vyos_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    for (top_id, _, line) in unconsumed_top(tree, ctx.consumed) {
        let t: Vec<&str> = line
            .strip_prefix("set ")
            .unwrap_or(line)
            .split_whitespace()
            .collect();
        if t.len() < 3 {
            continue;
        }
        if t[0] == "system" {
            match t[1] {
                "domain-name" => {
                    ctx.m().identity.domain_name = Some(strip_quotes(t[2]));
                    ctx.mark(top_id);
                }
                "time-zone" => {
                    ctx.m().identity.timezone = Some(strip_quotes(t[2]));
                    ctx.mark(top_id);
                }
                "ntp" if t[2] == "server" && t.len() >= 4 => {
                    ctx.ntp(NtpServerEntry {
                        address: strip_quotes(t[3]),
                        vrf: kw(&t, "vrf").map(str::to_string),
                        source_iface: None,
                        prefer: t.contains(&"prefer"),
                        key_id: None,
                    });
                    ctx.mark(top_id);
                }
                "name-server" => {
                    ctx.dns(strip_quotes(t[2]), None);
                    ctx.mark(top_id);
                }
                "login" if t[2] == "banner" && t.len() >= 5 => {
                    ctx.m().identity.login_banner = Some(strip_quotes(&t[4..].join(" ")));
                    ctx.mark(top_id);
                }
                "login" if t[2] == "user" && t.len() >= 6 => {
                    let u = ctx.user(strip_quotes(t[3]));
                    if let Some(pwd) = kw(&t, "encrypted-password") {
                        u.secret = Some(SecretValue::new(strip_quotes(pwd)));
                        ctx.mark(top_id);
                    }
                }
                "syslog" if t[2] == "host" && t.len() >= 4 => {
                    ctx.syslog(SyslogTarget {
                        host: strip_quotes(t[3]),
                        vrf: None,
                        transport: None,
                        port: None,
                        facility: kw(&t, "facility").map(str::to_string),
                        min_severity: kw(&t, "level").map(str::to_string),
                        source_iface: None,
                    });
                    ctx.mark(top_id);
                }
                "sflow" if t[2] == "server" && t.len() >= 4 => {
                    let dest = strip_quotes(t[3]);
                    ctx.sflow(format!("sflow-{dest}"), dest, kw_u16(&t, "port"), None);
                    ctx.mark(top_id);
                }
                _ => {}
            }
        } else if t[0] == "service" {
            match t[1] {
                "ssh" => {
                    let vrf = kw(&t, "vrf");
                    let ssh = ctx.ssh(Some(2));
                    if let Some(v) = vrf {
                        ssh.vrf = Some(strip_quotes(v));
                        ctx.record_ref(StructureKind::Vrf, v, "vyos ssh vrf", line);
                    }
                    ctx.mark(top_id);
                }
                "https" => {
                    ctx.api(
                        ManagementApiKind::Https,
                        kw_u16(&t, "port").or(Some(443)),
                        kw(&t, "vrf").map(strip_quotes),
                        None,
                    );
                    ctx.mark(top_id);
                }
                "snmp" => match t[2] {
                    "location" if t.len() >= 4 => {
                        ctx.m().observability.snmp.location = Some(strip_quotes(&t[3..].join(" ")));
                        ctx.mark(top_id);
                    }
                    "contact" if t.len() >= 4 => {
                        ctx.m().observability.snmp.contact = Some(strip_quotes(&t[3..].join(" ")));
                        ctx.mark(top_id);
                    }
                    "community" if t.len() >= 4 => {
                        ctx.m().observability.snmp.communities.push(SnmpCommunity {
                            community: SecretValue::new(strip_quotes(t[3])),
                            access_mode: kw(&t, "authorization")
                                .map_or_else(|| "ro".to_string(), strip_quotes),
                            client_filter: None,
                        });
                        ctx.mark(top_id);
                    }
                    "v3" if t.len() >= 6 => match t[3] {
                        "view" => {
                            ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                                name: strip_quotes(t[4]),
                                oid_subtree: kw(&t, "oid")
                                    .map_or_else(|| "1".to_string(), strip_quotes),
                                included: true,
                            });
                            ctx.mark(top_id);
                        }
                        "group" => {
                            ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                                name: strip_quotes(t[4]),
                                security_level: SnmpV3SecurityLevel::AuthPriv,
                                read_view: kw(&t, "view").map(strip_quotes),
                                write_view: None,
                                acl: None,
                            });
                            ctx.mark(top_id);
                        }
                        "user" => {
                            let u = ctx.snmp_user(&strip_quotes(t[4]), "default");
                            if t[5] == "auth"
                                && let Some(pwd) = kw(&t, "encrypted-password")
                            {
                                u.auth_protocol = Some("sha".to_string());
                                u.auth_secret = Some(SecretValue::new(strip_quotes(pwd)));
                            } else if t[5] == "privacy"
                                && let Some(pwd) = kw(&t, "encrypted-password")
                            {
                                u.priv_protocol = Some("aes128".to_string());
                                u.priv_secret = Some(SecretValue::new(strip_quotes(pwd)));
                            } else if t[5] == "group" && t.len() >= 7 {
                                u.group = strip_quotes(t[6]);
                            }
                            ctx.mark(top_id);
                        }
                        _ => {}
                    },
                    _ => {}
                },
                _ => {}
            }
        }
    }
}

fn emit_vyos_management(mgmt: &ManagementConfig, em: &mut Em<'_>) -> Result<(), RenderError> {
    let snmp = &mgmt.observability.snmp;
    em.rjq(
        "set system domain-name",
        mgmt.identity.domain_name.as_deref(),
    )?;
    em.rjq("set system time-zone", mgmt.identity.timezone.as_deref())?;
    em.rjq(
        "set system login banner pre-login",
        mgmt.identity.login_banner.as_deref(),
    )?;
    for ntp in &mgmt.time_and_naming.ntp_servers {
        let sfx = if ntp.prefer { " prefer" } else { "" };
        em.r(&format!("set system ntp server {}{sfx}", ntp.address))?;
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        em.r(&format!("set system name-server {}", dns.address))?;
    }
    for u in mgmt.aaa.local_users.values() {
        if let Some(ref sec) = u.secret {
            em.r(&format!(
                "set system login user {} authentication encrypted-password {}",
                u.username,
                junos_quote(sec.reveal())
            ))?;
        }
    }
    if let Some(ref ssh) = mgmt.access.ssh {
        let cmd = match &ssh.vrf {
            Some(v) => format!("set service ssh vrf {v}"),
            None => "set service ssh port 22".to_string(),
        };
        em.r(&cmd)?;
    }
    for api in mgmt
        .access
        .apis
        .iter()
        .filter(|a| a.enabled && a.kind == ManagementApiKind::Https)
    {
        em.r(&format!(
            "set service https port {}",
            api.port.unwrap_or(443)
        ))?;
    }
    for h in &mgmt.observability.syslog_hosts {
        em.r(&format!(
            "set system syslog host {} facility {} level {}",
            h.host,
            h.facility.as_deref().unwrap_or("all"),
            h.min_severity.as_deref().unwrap_or("info")
        ))?;
    }
    em.rjq("set service snmp location", snmp.location.as_deref())?;
    em.rjq("set service snmp contact", snmp.contact.as_deref())?;
    for c in &snmp.communities {
        em.r(&format!(
            "set service snmp community {} authorization {}",
            c.community.reveal(),
            c.access_mode
        ))?;
    }
    for v in &snmp.v3_views {
        em.r(&format!(
            "set service snmp v3 view {} oid {}",
            v.name, v.oid_subtree
        ))?;
    }
    for g in &snmp.v3_groups {
        em.r(&format!(
            "set service snmp v3 group {} view {}",
            g.name,
            g.read_view.as_deref().unwrap_or("all")
        ))?;
    }
    for u in &snmp.v3_users {
        em.r(&format!(
            "set service snmp v3 user {} group {}",
            u.username, u.group
        ))?;
        if let Some(ref ak) = u.auth_secret {
            em.r(&format!(
                "set service snmp v3 user {} auth encrypted-password {}",
                u.username,
                junos_quote(ak.reveal())
            ))?;
        }
        if let Some(ref pk) = u.priv_secret {
            em.r(&format!(
                "set service snmp v3 user {} privacy encrypted-password {}",
                u.username,
                junos_quote(pk.reveal())
            ))?;
        }
    }
    for exp in &mgmt.observability.flow_exporters {
        em.r(&format!(
            "set system sflow server {} port {}",
            exp.destination,
            exp.port.unwrap_or(6343)
        ))?;
    }
    Ok(())
}
