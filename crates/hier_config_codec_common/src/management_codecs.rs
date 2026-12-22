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

use crate::codec_util::{
    TreeEm, find_kw_value as kw, has_kw as has_ci, parse_kv as kw_parse, push_unique,
    set_parsed_opt,
};
use hier_config_core::{Node, NodeId, Platform, Tree};
use hier_config_ir::{
    AaaGroupMember, AaaGroupProtocol, AaaLoginMethodList, AaaMethodList, AaaServerGroup,
    ConsumedNodes, DnsServerEntry, FlowExportProtocol, FlowExporterConfig, LineAccessConfig,
    LocalUser, ManagementApiConfig, ManagementApiKind, ManagementConfig, NeutralConfig,
    NtpServerEntry, PkiConfig, PkiTrustpoint, RenderError, SecretValue, SnmpCommunity,
    SnmpTrapHost, SnmpV3Group, SnmpV3SecurityLevel, SnmpV3User, SnmpV3View, SshServiceConfig,
    SyslogTarget, TelemetryDestinationGroup, TelemetrySensorGroup, TelemetrySubscription,
    TlsSslProfile,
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
    let mut em = TreeEm(tree);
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

    fn ntp(
        &mut self,
        address: String,
        vrf: Option<String>,
        source_iface: Option<String>,
        prefer: bool,
        key_id: Option<u32>,
    ) {
        push_unique(
            &mut self.m().time_and_naming.ntp_servers,
            NtpServerEntry {
                address,
                vrf,
                source_iface,
                prefer,
                key_id,
            },
        );
    }

    fn dns(&mut self, address: String, vrf: Option<String>) {
        push_unique(
            &mut self.m().time_and_naming.dns_servers,
            DnsServerEntry {
                address,
                vrf,
                source_iface: None,
            },
        );
    }

    fn syslog(
        &mut self,
        host: String,
        vrf: Option<String>,
        transport: Option<String>,
        port: Option<u16>,
        facility: Option<String>,
        min_severity: Option<String>,
    ) {
        push_unique(
            &mut self.m().observability.syslog_hosts,
            SyslogTarget {
                host,
                vrf,
                transport,
                port,
                facility,
                min_severity,
                source_iface: None,
            },
        );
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

    fn sflow_mut(&mut self) -> Option<&mut FlowExporterConfig> {
        self.m()
            .observability
            .flow_exporters
            .iter_mut()
            .find(|e| e.protocol == FlowExportProtocol::Sflow)
    }

    fn upsert_aaa_member(
        &mut self,
        gname: &str,
        proto: AaaGroupProtocol,
        vrf: Option<String>,
        member: AaaGroupMember,
    ) {
        let grp = self.aaa_group(gname, proto);
        if grp.vrf.is_none() {
            grp.vrf = vrf;
        }
        if let Some(ex) = grp.servers.iter_mut().find(|s| s.host == member.host) {
            set_some(&mut ex.port, member.port);
            if member.key.is_some() {
                (ex.key, ex.key_type) = (member.key, member.key_type);
            }
            set_some(&mut ex.timeout_secs, member.timeout_secs);
            set_some(&mut ex.retransmit, member.retransmit);
            ex.dyn_authorization |= member.dyn_authorization;
            for tw in member.time_windows {
                push_unique(&mut ex.time_windows, tw);
            }
        } else {
            grp.servers.push(member);
        }
    }

    fn for_each_top(
        &mut self,
        tree: &Tree,
        mut f: impl FnMut(&mut Self, NodeId, &Node, &str) -> bool,
    ) {
        for (top_id, node, line) in unconsumed_top(tree, self.consumed) {
            if f(self, top_id, node, line) {
                self.mark(top_id);
            }
        }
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

    fn walk_all(
        &mut self,
        tree: &Tree,
        parent: NodeId,
        mut f: impl FnMut(&mut Self, NodeId, &str),
    ) {
        for cid in tree.arena[parent].children.iter() {
            let ctext = tree.arena[cid].text.trim();
            f(self, cid, ctext);
            self.consumed.mark(cid);
        }
    }
}

trait MgmtEmExt {
    fn ro<T: Display>(&mut self, k: &str, v: Option<T>) -> Result<(), RenderError>;
    fn co<T: Display>(&mut self, p: NodeId, k: &str, v: Option<T>) -> Result<(), RenderError>;
    fn rq(&mut self, k: &str, v: Option<&str>) -> Result<(), RenderError>;
    fn cq(&mut self, p: NodeId, k: &str, v: Option<&str>) -> Result<(), RenderError>;
    fn rjq(&mut self, k: &str, v: Option<&str>) -> Result<(), RenderError>;
    fn rjqs(&mut self, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError>;
    fn rqs(&mut self, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError>;
    fn ros(&mut self, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError>;
    fn cos(&mut self, p: NodeId, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError>;
    fn cl(&mut self, p: NodeId, k: &str, items: &[String]) -> Result<(), RenderError>;
}

impl MgmtEmExt for TreeEm<'_> {
    fn ro<T: Display>(&mut self, k: &str, v: Option<T>) -> Result<(), RenderError> {
        self.co(self.0.root, k, v)
    }
    fn co<T: Display>(&mut self, p: NodeId, k: &str, v: Option<T>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.c_new(p, &format!("{k} {v}"))?;
        }
        Ok(())
    }
    fn rq(&mut self, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        self.cq(self.0.root, k, v)
    }
    fn cq(&mut self, p: NodeId, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.c_new(p, &format!("{k} \"{v}\""))?;
        }
        Ok(())
    }
    fn rjq(&mut self, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.r_new(&format!("{k} {}", junos_quote(v)))?;
        }
        Ok(())
    }
    fn rjqs(&mut self, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError> {
        for &(k, v) in pairs {
            self.rjq(k, v)?;
        }
        Ok(())
    }
    fn rqs(&mut self, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError> {
        for &(k, v) in pairs {
            self.rq(k, v)?;
        }
        Ok(())
    }
    fn ros(&mut self, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError> {
        self.cos(self.0.root, pairs)
    }
    fn cos(&mut self, p: NodeId, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError> {
        for &(k, v) in pairs {
            self.co(p, k, v)?;
        }
        Ok(())
    }
    fn cl(&mut self, p: NodeId, k: &str, items: &[String]) -> Result<(), RenderError> {
        if !items.is_empty() {
            self.c_new(p, &format!("{k} {}", items.join(" ")))?;
        }
        Ok(())
    }
}

fn set_some<T>(dst: &mut Option<T>, val: Option<T>) {
    if val.is_some() {
        *dst = val;
    }
}

fn append_auth_priv(cmd: &mut String, u: &SnmpV3User, auth_kw: &str, priv_kw: &str) {
    if let (Some(ap), Some(ak)) = (&u.auth_protocol, &u.auth_secret) {
        cmd.push_str(&format!(" {auth_kw} {ap} {}", ak.reveal()));
    }
    if let (Some(pp), Some(pk)) = (&u.priv_protocol, &u.priv_secret) {
        cmd.push_str(&format!(" {priv_kw} {pp} {}", pk.reveal()));
    }
}

fn parse_forti_set(line: &str) -> Option<(&str, String)> {
    let (k, v) = line.strip_prefix("set ")?.split_once(' ')?;
    Some((k, strip_quotes(v)))
}

macro_rules! rf {
    ($em:expr, $($arg:tt)*) => {
        $em.r_new(&format!($($arg)*))?
    };
}

macro_rules! cf {
    ($em:expr, $p:expr, $($arg:tt)*) => {
        $em.c_new($p, &format!($($arg)*))?
    };
}

macro_rules! emit_kw {
    ($em:expr, $base:expr $(, $k:expr => $v:expr)* $(,)?) => {{
        let mut cmd = String::from($base);
        $(push_kw(&mut cmd, $k, $v);)*
        $em.r_new(&cmd)?
    }};
}

fn sec_str(opt: Option<&SecretValue>) -> Option<&str> {
    opt.map(SecretValue::reveal)
}

fn is_secret_type_tok(tok: &str, allow_5: bool) -> bool {
    matches!(
        tok.to_ascii_lowercase().as_str(),
        "0" | "7" | "ciphertext" | "plaintext"
    ) || (allow_5 && tok == "5")
}

fn parse_snmpv3_cred(
    tokens: &[&str],
    ti: &mut usize,
    pass_kw: &str,
    stop_kw: Option<&str>,
) -> (Option<String>, Option<SecretValue>) {
    let proto = Some(tokens[*ti + 1].to_ascii_lowercase());
    *ti += 2;
    let sec = if tokens.get(*ti).is_some_and(|t| ieq(t, pass_kw)) && *ti + 2 < tokens.len() {
        *ti += 3;
        Some(SecretValue::new(tokens[*ti - 1]))
    } else if *ti < tokens.len() && !stop_kw.is_some_and(|kw| ieq(tokens[*ti], kw)) {
        *ti += 1;
        Some(SecretValue::new(tokens[*ti - 1]))
    } else {
        None
    };
    (proto, sec)
}

const fn ieq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn pos_ci(tokens: &[&str], key: &str) -> Option<usize> {
    tokens.iter().position(|t| ieq(t, key))
}

fn kw_s(tokens: &[&str], key: &str) -> Option<String> {
    kw(tokens, key).map(str::to_string)
}

fn kw_any<'a>(tokens: &'a [&'a str], keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| kw(tokens, k))
}

fn kw_any_s(tokens: &[&str], keys: &[&str]) -> Option<String> {
    kw_any(tokens, keys).map(str::to_string)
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

fn lower_cisco_ntp_server(tokens: &[&str], ctx: &mut LowerCtx<'_>) -> bool {
    if tokens.len() < 2 || !ieq(tokens[0], "server") {
        return false;
    }
    let vrf = kw_any_s(tokens, &["vrf", "use-vrf"]);
    let addr = if ieq(tokens[1], "vrf") && tokens.len() >= 4 {
        tokens[3]
    } else {
        tokens[1]
    };
    ctx.ntp(
        addr.to_string(),
        vrf,
        kw_s(tokens, "source"),
        has_ci(tokens, "prefer"),
        kw_parse(tokens, "key"),
    );
    true
}

fn lower_cisco_sflow_attr(tokens: &[&str], ctx: &mut LowerCtx<'_>) -> bool {
    if ieq(tokens[1], "sample")
        && let Ok(rate) = tokens[2].parse()
        && let Some(e) = ctx.sflow_mut()
    {
        e.sampling_rate = Some(rate);
        return true;
    }
    let src = if ieq(tokens[1], "source-interface") {
        Some(tokens[2])
    } else if ieq(tokens[1], "vrf") && tokens.len() >= 5 && ieq(tokens[3], "source-interface") {
        Some(tokens[4])
    } else {
        None
    };
    if let Some(iface) = src
        && let Some(e) = ctx.sflow_mut()
    {
        e.source_iface = Some(iface.to_string());
        return true;
    }
    false
}

fn parse_procurve_source_iface(tokens: &[&str]) -> Option<String> {
    match tokens {
        [kind, id] if ieq(kind, "vlan") && id.parse::<u16>().is_ok() => Some(format!("Vlan{id}")),
        [kind, id] if ieq(kind, "loopback") && id.parse::<u16>().is_ok() => {
            Some(format!("Loopback{id}"))
        }
        [single] => Some((*single).to_string()),
        _ => None,
    }
}

fn format_procurve_source_iface(iface: &str) -> String {
    if let Some(id) = iface.strip_prefix("Vlan")
        && !id.is_empty()
        && id.chars().all(|c| c.is_ascii_digit())
    {
        return format!("vlan {id}");
    }
    if let Some(id) = iface.strip_prefix("Loopback")
        && !id.is_empty()
        && id.chars().all(|c| c.is_ascii_digit())
    {
        return format!("loopback {id}");
    }
    iface.to_string()
}

fn lower_cisco_style_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    ctx.for_each_top(tree, |ctx, top_id, node, line| {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            return false;
        }
        if node.is_branch() {
            return lower_cisco_branch_stanza(tree, top_id, line, &tokens, ctx);
        }

        // Identity
        if let Some(r) = strip_any(
            line,
            &[
                "ip domain-name ",
                "ip domain name ",
                "ip dns domain-name ",
                "domain name ",
                "domain-name ",
                "dns domain-name ",
                "dns domain ",
            ],
        ) {
            ctx.m().identity.domain_name = Some(strip_quotes(r));
            return true;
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
            return true;
        }
        if let Some(r) = line
            .strip_prefix("clock timezone ")
            .or_else(|| line.strip_prefix("time timezone "))
        {
            ctx.m().identity.timezone = Some(r.trim().to_string());
            return true;
        }
        if let Some(r) = line
            .strip_prefix("banner login ")
            .or_else(|| line.strip_prefix("banner login\n"))
        {
            ctx.m().identity.login_banner = Some(r.trim().to_string());
            return true;
        }
        if let Some(r) = line
            .strip_prefix("banner motd ")
            .or_else(|| line.strip_prefix("banner motd\n"))
        {
            ctx.m().identity.motd_banner = Some(r.trim().to_string());
            return true;
        }

        // NTP / DNS
        if tokens.len() == 2
            && ieq(tokens[0], "timesync")
            && (ieq(tokens[1], "ntp") || ieq(tokens[1], "sntp"))
        {
            ctx.m().time_and_naming.timesync_mode = Some(tokens[1].to_ascii_lowercase());
            return true;
        }
        if ieq(line, "ntp enable") {
            ctx.m().time_and_naming.ntp_enabled = true;
            return true;
        }
        if ieq(line, "ntp unicast") {
            ctx.m().time_and_naming.ntp_unicast = true;
            return true;
        }
        if tokens.len() >= 3 && ieq(tokens[0], "ntp") {
            if lower_cisco_ntp_server(&tokens[1..], ctx) {
                return true;
            }
            if tokens.len() == 3
                && (ieq(tokens[1], "source")
                    || ieq(tokens[1], "source-interface")
                    || ieq(tokens[1], "local-interface"))
            {
                ctx.m().time_and_naming.ntp_source_iface = Some(tokens[2].to_string());
                return true;
            }
            if tokens.len() >= 5
                && ieq(tokens[1], "authentication-key")
                && let Ok(key_id) = tokens[2].parse::<u32>()
            {
                let sec = tokens.last().copied().unwrap_or_default();
                ctx.m()
                    .time_and_naming
                    .ntp_keys
                    .insert(key_id, SecretValue::new(sec));
                return true;
            }
        }
        if tokens.len() == 6
            && ci(&tokens, &["ip", "dns", "server-address", "priority"])
            && tokens[4].parse::<u32>().is_ok()
        {
            ctx.dns(tokens[5].to_string(), None);
            return true;
        }
        if tokens.len() == 4 && ci(&tokens, &["ip", "dns", "server-address"]) {
            ctx.dns(tokens[3].to_string(), None);
            return true;
        }
        if tokens.len() >= 4 && ci(&tokens, &["ip", "source-interface"]) {
            if let Some(iface) = parse_procurve_source_iface(&tokens[3..]) {
                match tokens[2].to_ascii_lowercase().as_str() {
                    "syslog" => {
                        ctx.m().observability.syslog_source_iface = Some(iface);
                        return true;
                    }
                    "tacacs" => {
                        ctx.aaa_group("tacacs+", AaaGroupProtocol::TacacsPlus)
                            .source_iface = Some(iface);
                        return true;
                    }
                    "radius" => {
                        ctx.aaa_group("radius", AaaGroupProtocol::Radius)
                            .source_iface = Some(iface);
                        return true;
                    }
                    "ntp" | "sntp" => {
                        ctx.m().time_and_naming.ntp_source_iface = Some(iface);
                        return true;
                    }
                    "ssh" => {
                        ctx.ssh(None).source_iface = Some(iface);
                        return true;
                    }
                    _ => {}
                }
            }
        }
        if (tokens.len() == 4 || (tokens.len() == 6 && ieq(tokens[4], "vrf")))
            && ieq(tokens[0], "ip")
            && (ieq(tokens[1], "tacacs") || ieq(tokens[1], "radius"))
            && ieq(tokens[2], "source-interface")
        {
            let (gname, proto) = if ieq(tokens[1], "tacacs") {
                ("tacacs+", AaaGroupProtocol::TacacsPlus)
            } else {
                ("radius", AaaGroupProtocol::Radius)
            };
            let grp = ctx.aaa_group(gname, proto);
            grp.source_iface = Some(tokens[3].to_string());
            if tokens.len() == 6 {
                grp.vrf = Some(tokens[5].to_string());
            }
            return true;
        }
        if tokens.len() >= 3
            && (ci(&tokens, &["ip", "name-server"])
                || ci(&tokens, &["domain", "name-server"])
                || ci(&tokens, &["dns", "name-server"]))
        {
            let vrf = kw_s(&tokens, "vrf");
            let start = if ieq(tokens[2], "vrf") && tokens.len() >= 5 {
                4
            } else {
                2
            };
            for &addr in &tokens[start..] {
                if ieq(addr, "vrf") {
                    break;
                }
                ctx.dns(addr.to_string(), vrf.clone());
            }
            return true;
        }

        // AAA
        if tokens.len() == 3
            && let Ok(val) = tokens[2].parse::<u32>()
        {
            let aaa = &mut ctx.m().aaa;
            let slot = match (
                tokens[0].to_ascii_lowercase().as_str(),
                tokens[1].to_ascii_lowercase().as_str(),
            ) {
                ("tacacs-server", "timeout") => Some(&mut aaa.tacacs_timeout_secs),
                ("tacacs-server", "deadtime") => Some(&mut aaa.tacacs_deadtime_mins),
                ("radius-server", "timeout") => Some(&mut aaa.radius_timeout_secs),
                ("radius-server", "deadtime") => Some(&mut aaa.radius_deadtime_mins),
                _ => None,
            };
            if let Some(s) = slot {
                *s = Some(val);
                return true;
            }
        }
        if tokens.len() >= 3 && ci(&tokens, &["tacacs-server", "key"]) {
            let (kt, sec) = if tokens.len() == 4 && is_secret_type_tok(tokens[2], false) {
                (Some(tokens[2].to_string()), SecretValue::new(tokens[3]))
            } else if tokens.len() == 3 {
                (None, SecretValue::new(tokens[2]))
            } else {
                (None, SecretValue::new(tokens[2..].join(" ")))
            };
            let aaa = &mut ctx.m().aaa;
            (aaa.tacacs_global_key_type, aaa.tacacs_global_key) = (kt, Some(sec));
            return true;
        }
        if tokens.len() >= 3 && ci(&tokens, &["tacacs-server", "encrypted-key"]) {
            let sec = SecretValue::new(strip_quotes(&tokens[2..].join(" ")));
            let aaa = &mut ctx.m().aaa;
            aaa.tacacs_global_key_type = Some("encrypted-key".to_string());
            aaa.tacacs_global_key = Some(sec);
            return true;
        }
        if tokens.len() == 5
            && ieq(tokens[0], "encrypted-password")
            && (ieq(tokens[1], "manager") || ieq(tokens[1], "operator"))
            && ieq(tokens[2], "user-name")
        {
            let uname = strip_quotes(tokens[3]);
            ctx.m().aaa.local_users.insert(
                uname.clone(),
                LocalUser {
                    username: uname,
                    privilege: None,
                    role: Some(tokens[1].to_ascii_lowercase()),
                    secret: Some(SecretValue::new(tokens[4])),
                    password_kind: Some("encrypted-password".to_string()),
                    ..LocalUser::default()
                },
            );
            return true;
        }
        if tokens.len() == 3 && ci(&tokens, &["snmpv3", "engineid"]) {
            ctx.m().observability.snmp.engine_id = Some(strip_quotes(tokens[2]));
            return true;
        }
        if tokens.len() == 2 && ci(&tokens, &["password", "non-plaintext-sha256"]) {
            ctx.m().aaa.password_policy = Some(tokens[1].to_string());
            return true;
        }
        if tokens.len() == 6
            && ci(&tokens, &["aaa", "server-group"])
            && ieq(tokens[4], "host")
            && let Some(proto) = parse_aaa_proto(tokens[2])
        {
            ctx.upsert_aaa_member(
                &strip_quotes(tokens[3]),
                proto,
                None,
                AaaGroupMember {
                    host: tokens[5].to_string(),
                    ..AaaGroupMember::default()
                },
            );
            return true;
        }
        if tokens.len() == 5
            && ci(&tokens, &["aaa", "group", "server"])
            && let Some(proto) = parse_aaa_proto(tokens[3])
        {
            ctx.aaa_group(tokens[4], proto);
            return true;
        }
        if tokens.len() >= 3
            && (ci(&tokens, &["tacacs-server", "host"]) || ci(&tokens, &["radius-server", "host"]))
        {
            let (proto, gname) = if ieq(tokens[0], "tacacs-server") {
                (AaaGroupProtocol::TacacsPlus, "tacacs+")
            } else {
                (AaaGroupProtocol::Radius, "radius")
            };
            let mut m = AaaGroupMember {
                host: tokens[2].to_string(),
                ..AaaGroupMember::default()
            };
            let (mut vrf, mut ti) = (None, 3);
            while ti < tokens.len() {
                let next = tokens.get(ti + 1).copied();
                match (tokens[ti].to_ascii_lowercase().as_str(), next) {
                    ("vrf", Some(v)) => {
                        vrf = Some(v.to_string());
                        ti += 2;
                    }
                    ("timeout", Some(v)) => {
                        m.timeout_secs = v.parse().ok();
                        ti += 2;
                    }
                    ("retransmit", Some(v)) => {
                        m.retransmit = v.parse().ok();
                        ti += 2;
                    }
                    ("auth-port", Some(v)) => {
                        m.port = v.parse().ok();
                        ti += 2;
                    }
                    ("encrypted-key", Some(v)) => {
                        m.key = Some(SecretValue::new(strip_quotes(v)));
                        m.key_type = Some("encrypted-key".to_string());
                        ti += 2;
                    }
                    ("key", Some(v)) => {
                        if is_secret_type_tok(v, false)
                            && let Some(&k2) = tokens.get(ti + 2)
                        {
                            m.key_type = Some(v.to_string());
                            m.key = Some(SecretValue::new(strip_quotes(k2)));
                            ti += 3;
                        } else {
                            m.key = Some(SecretValue::new(strip_quotes(v)));
                            ti += 2;
                        }
                    }
                    ("dyn-authorization", _) => {
                        m.dyn_authorization = true;
                        ti += 1;
                    }
                    ("time-window", Some(v)) => {
                        m.time_windows.push(v.to_string());
                        ti += 2;
                    }
                    _ => return false,
                }
            }
            ctx.upsert_aaa_member(gname, proto, vrf, m);
            return true;
        }
        if tokens.len() == 4
            && ci(
                &tokens,
                &["aaa", "authentication", "login", "privilege-mode"],
            )
        {
            ctx.m().aaa.login_lists.push(AaaLoginMethodList {
                list_name: "privilege-mode".to_string(),
                methods: Vec::new(),
                source_line: Some(line.to_string()),
            });
            return true;
        }
        if tokens.len() >= 5
            && ci(&tokens, &["aaa", "authentication"])
            && (ieq(tokens[3], "login") || ieq(tokens[3], "enable"))
            && matches!(
                tokens[2].to_ascii_lowercase().as_str(),
                "console" | "ssh" | "telnet" | "web" | "local-user"
            )
        {
            let entry = AaaLoginMethodList {
                list_name: tokens[2].to_ascii_lowercase(),
                methods: crate::aaa_snmp_codecs::parse_aaa_methods(&tokens[4..]),
                source_line: Some(line.to_string()),
            };
            let aaa = &mut ctx.m().aaa;
            if ieq(tokens[3], "enable") {
                aaa.enable_lists.push(entry);
            } else {
                aaa.login_lists.push(entry);
            }
            return true;
        }
        if tokens.len() >= 4
            && ci(&tokens, &["aaa", "authentication"])
            && matches!(
                tokens[2].to_ascii_lowercase().as_str(),
                "port-access" | "mac-based" | "web-based"
            )
        {
            ctx.m().aaa.login_lists.push(AaaLoginMethodList {
                list_name: tokens[2].to_ascii_lowercase(),
                methods: crate::aaa_snmp_codecs::parse_aaa_methods(&tokens[3..]),
                source_line: Some(line.to_string()),
            });
            return true;
        }
        if tokens.len() >= 5
            && (ci(&tokens, &["aaa", "authentication", "enable"])
                || ci(&tokens, &["aaa", "authentication", "login"]))
        {
            let entry = AaaLoginMethodList {
                list_name: tokens[3].to_string(),
                methods: crate::aaa_snmp_codecs::parse_aaa_methods(&tokens[4..]),
                source_line: Some(line.to_string()),
            };
            let aaa = &mut ctx.m().aaa;
            if ieq(tokens[2], "enable") {
                aaa.enable_lists.push(entry);
            } else {
                aaa.login_lists.push(entry);
            }
            return true;
        }
        if tokens.len() >= 4
            && (ci(&tokens, &["aaa", "authorization"]) || ci(&tokens, &["aaa", "accounting"]))
            && !(ieq(tokens[1], "authorization") && ieq(tokens[2], "user-role"))
        {
            let (scope, name_idx) = if ieq(tokens[2], "commands")
                && tokens.len() >= 6
                && tokens[3].parse::<u8>().is_ok()
            {
                (format!("{} {}", tokens[2], tokens[3]), 4)
            } else {
                (tokens[2].to_string(), 3)
            };
            let entry = AaaMethodList {
                scope,
                name: tokens[name_idx].to_string(),
                methods: crate::aaa_snmp_codecs::parse_aaa_methods(&tokens[(name_idx + 1)..]),
            };
            let aaa = &mut ctx.m().aaa;
            if ieq(tokens[1], "authorization") {
                aaa.authorization_lists.push(entry);
            } else {
                aaa.accounting_lists.push(entry);
            }
            return true;
        }
        if tokens.len() >= 3 && ieq(tokens[0], "username") {
            let privilege = kw(&tokens, "privilege").and_then(|s| s.parse::<u8>().ok());
            let role = kw_s(&tokens, "role");
            let mut password_kind = None;
            let secret = if let Some(pos) = pos_ci(&tokens, "secret") {
                let mut end = pos + 1;
                while end < tokens.len()
                    && !ieq(tokens[end], "role")
                    && !ieq(tokens[end], "privilege")
                {
                    end += 1;
                }
                let tail = &tokens[pos + 1..end];
                (!tail.is_empty()).then(|| SecretValue::new(tail.join(" ")))
            } else if let Some(pos) = pos_ci(&tokens, "password") {
                match (tokens.get(pos + 1).copied(), tokens.get(pos + 2).copied()) {
                    (Some(k), Some(h)) if is_secret_type_tok(k, true) => {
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
            let ssh_key = kw_s(&tokens, "sshkey");
            if secret.is_none() && ssh_key.is_none() && role.is_none() && privilege.is_none() {
                return false;
            }
            let user = ctx.user(tokens[1].to_string());
            set_some(&mut user.privilege, privilege);
            set_some(&mut user.role, role);
            if secret.is_some() {
                (user.secret, user.password_kind) = (secret, password_kind);
            }
            if let Some(k) = ssh_key {
                push_unique(&mut user.ssh_keys, k);
            }
            return true;
        }
        if tokens.len() == 7
            && ieq(tokens[0], "user")
            && ieq(tokens[2], "group")
            && ieq(tokens[4], "password")
        {
            let user = ctx.user(tokens[1].to_string());
            user.role = Some(tokens[3].to_string());
            user.password_kind = Some(format!("password {}", tokens[5]));
            user.secret = Some(SecretValue::new(tokens[6]));
            return true;
        }

        // Access Services
        if tokens.len() == 3 && ci(&tokens, &["ip", "ssh", "filetransfer"]) {
            ctx.ssh(None).filetransfer = true;
            return true;
        }
        if tokens.len() == 3 && ci(&tokens, &["telnet-server", "listen"]) {
            ctx.m().access.telnet_listen_mode = Some(tokens[2].to_string());
            return true;
        }
        if tokens.len() == 3 && ci(&tokens, &["web-management", "listen"]) {
            ctx.m().access.web_listen_mode = Some(tokens[2].to_string());
            return true;
        }
        if ieq(line, "web-management ssl") {
            ctx.m().access.web_ssl = true;
            return true;
        }
        if tokens.len() == 2
            && ieq(tokens[0], "line")
            && (ieq(tokens[1], "console") || ieq(tokens[1], "vty"))
        {
            let cfg = LineAccessConfig {
                name: tokens[1].to_ascii_lowercase(),
                ..LineAccessConfig::default()
            };
            if ieq(tokens[1], "vty") {
                ctx.m().access.vty_lines.push(cfg);
            } else {
                ctx.m().access.console = Some(cfg);
            }
            return true;
        }
        if tokens.len() >= 4 && ci(&tokens, &["ip", "ssh"]) {
            let ssh = ctx.ssh(None);
            match tokens[2].to_ascii_lowercase().as_str() {
                "version" => ssh.version = tokens[3].parse().ok(),
                "source-interface" => ssh.source_iface = Some(tokens[3].to_string()),
                "time-out" => ssh.idle_timeout_secs = tokens[3].parse().ok(),
                "listen" => ssh.listen_mode = Some(tokens[3].to_string()),
                "authentication-retries" => ssh.auth_retries = tokens[3].parse().ok(),
                _ => return false,
            }
            return true;
        }
        if tokens.len() >= 3 && ci(&tokens, &["ssh", "server"]) {
            if ieq(tokens[2], "v2") {
                ctx.ssh(None).version = Some(2);
                return true;
            }
            if ieq(tokens[2], "vrf") && tokens.len() >= 4 {
                let ssh = ctx.ssh(None);
                ssh.vrf = Some(tokens[3].to_string());
                set_some(
                    &mut ssh.acl_ipv4,
                    kw_any_s(&tokens, &["ipv4", "access-list"]),
                );
                return true;
            }
        }
        if ieq(line, "netconf-yang") || ieq(line, "netconf-yang agent ssh") {
            ctx.api(ManagementApiKind::Netconf, Some(830), None, None);
            return true;
        }
        if ieq(line, "restconf") {
            ctx.api(ManagementApiKind::Restconf, Some(443), None, None);
            return true;
        }
        if ieq(line, "ip http server") {
            ctx.api(ManagementApiKind::Http, Some(80), None, None);
            return true;
        }
        if ieq(line, "ip http secure-server") || line.starts_with("https-server vrf ") {
            ctx.api(
                ManagementApiKind::Https,
                Some(443),
                kw_s(&tokens, "vrf"),
                None,
            );
            return true;
        }

        // Syslog
        if (2..=4).contains(&tokens.len())
            && ieq(tokens[0], "logging")
            && tokens[1].parse::<std::net::IpAddr>().is_ok()
        {
            let (transport, port) = match tokens.len() {
                2 => (None, None),
                3 => {
                    if let Ok(p) = tokens[2].parse::<u16>() {
                        (None, Some(p))
                    } else if matches!(
                        tokens[2].to_ascii_lowercase().as_str(),
                        "udp" | "tcp" | "tls"
                    ) {
                        (Some(tokens[2].to_ascii_lowercase()), None)
                    } else {
                        return false;
                    }
                }
                4 => {
                    if matches!(
                        tokens[2].to_ascii_lowercase().as_str(),
                        "udp" | "tcp" | "tls"
                    ) && let Ok(p) = tokens[3].parse::<u16>()
                    {
                        (Some(tokens[2].to_ascii_lowercase()), Some(p))
                    } else {
                        return false;
                    }
                }
                _ => return false,
            };
            ctx.syslog(tokens[1].to_string(), None, transport, port, None, None);
            return true;
        }
        if tokens.len() >= 3 && ieq(tokens[0], "logging") {
            if ieq(tokens[1], "source-interface") {
                ctx.m().observability.syslog_source_iface = Some(tokens[2].to_string());
                return true;
            }
            if ieq(tokens[1], "vrf") && tokens.len() >= 5 {
                let vrf = Some(tokens[2].to_string());
                if ieq(tokens[3], "source-interface") {
                    ctx.m().observability.syslog_source_iface = Some(tokens[4].to_string());
                    return true;
                }
                if ieq(tokens[3], "host") {
                    let host = tokens[4];
                    let port = kw_parse(&tokens[5..], "port")
                        .or_else(|| tokens.get(5).and_then(|t| t.parse::<u16>().ok()));
                    ctx.syslog(
                        host.to_string(),
                        vrf,
                        kw_any_s(&tokens[5..], &["transport", "protocol"]),
                        port,
                        kw_s(&tokens[5..], "facility"),
                        kw_s(&tokens[5..], "severity"),
                    );
                    return true;
                }
            }
            if ieq(tokens[1], "buffered")
                && let Ok(b) = tokens[2].parse()
            {
                ctx.m().observability.syslog_buffer_bytes = Some(b);
                return true;
            }
            if ieq(tokens[1], "host") || ieq(tokens[1], "server") {
                let is_host = ieq(tokens[1], "host");
                let vrf = kw_any_s(&tokens, &["vrf", "use-vrf"]);
                let host = if is_host && ieq(tokens[2], "vrf") && tokens.len() >= 5 {
                    tokens[4]
                } else {
                    tokens[2]
                };
                ctx.syslog(
                    host.to_string(),
                    vrf,
                    is_host
                        .then(|| kw_any_s(&tokens, &["transport", "protocol"]))
                        .flatten(),
                    kw_parse(&tokens, "port"),
                    (!is_host).then(|| kw_s(&tokens, "facility")).flatten(),
                    is_host.then(|| kw_s(&tokens, "severity")).flatten(),
                );
                return true;
            }
        }

        // SNMP & PKI application
        if ieq(line, "snmpv3 enable") {
            ctx.m().observability.snmp.v3_enabled = true;
            return true;
        }
        if ieq(line, "snmpv3 only") || ieq(line, "snmp-server snmpv3-only") {
            ctx.m().observability.snmp.v3_only = true;
            return true;
        }
        if tokens.len() >= 3 && ci(&tokens, &["snmpv3", "user"]) {
            let (mut ap, mut ak, mut pp, mut pk, mut ti) = (None, None, None, None, 3);
            while ti < tokens.len() {
                if ieq(tokens[ti], "auth") && ti + 1 < tokens.len() {
                    (ap, ak) = parse_snmpv3_cred(&tokens, &mut ti, "auth-pass", Some("priv"));
                } else if ieq(tokens[ti], "priv") && ti + 1 < tokens.len() {
                    (pp, pk) = parse_snmpv3_cred(&tokens, &mut ti, "priv-pass", None);
                } else {
                    return false;
                }
            }
            let u = ctx.snmp_user(&strip_quotes(tokens[2]), "");
            set_some(&mut u.auth_protocol, ap);
            set_some(&mut u.auth_secret, ak);
            set_some(&mut u.priv_protocol, pp);
            set_some(&mut u.priv_secret, pk);
            return true;
        }
        if tokens.len() >= 5 && ci(&tokens, &["snmpv3", "group"]) && ieq(tokens[3], "user") {
            ctx.snmp_user(&strip_quotes(tokens[4]), "").group = tokens[2].to_string();
            return true;
        }
        if let Some(rest) = line.strip_prefix("crypto pki application ") {
            push_unique(&mut ctx.pki().applications, rest.trim().to_string());
            return true;
        }
        if tokens.len() >= 3 && ieq(tokens[0], "snmp-server") {
            return lower_cisco_snmp_server(&tokens, ctx);
        }

        // sFlow
        if tokens.len() >= 3 && ieq(tokens[0], "sflow") {
            if ieq(tokens[1], "vrf") && tokens.len() >= 5 && ieq(tokens[3], "destination") {
                let vrf = Some(tokens[2].to_string());
                let dest = tokens[4].to_string();
                let port = tokens
                    .get(5)
                    .and_then(|s| s.parse().ok())
                    .or_else(|| kw_parse(&tokens, "port"));
                ctx.sflow(format!("sflow-{dest}"), dest, port, vrf);
                return true;
            }
            if ieq(tokens[1], "destination") || ieq(tokens[1], "collector") {
                let dest = tokens[2].to_string();
                let port = tokens
                    .get(3)
                    .and_then(|s| s.parse().ok())
                    .or_else(|| kw_parse(&tokens, "port"));
                ctx.sflow(format!("sflow-{dest}"), dest, port, kw_s(&tokens, "vrf"));
                return true;
            }
            return lower_cisco_sflow_attr(&tokens, ctx);
        }
        false
    });

    // Second pass for `sflow sample` / `sflow [vrf <vrf>] source-interface` lines
    // that appeared before `sflow destination` in the configuration.
    if ctx.model.management.as_ref().is_some_and(|m| {
        m.observability
            .flow_exporters
            .iter()
            .any(|e| e.protocol == FlowExportProtocol::Sflow)
    }) {
        ctx.for_each_top(tree, |ctx, _top_id, node, line| {
            if node.is_branch() {
                return false;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            tokens.len() >= 3 && ieq(tokens[0], "sflow") && lower_cisco_sflow_attr(&tokens, ctx)
        });
    }
}

fn lower_cisco_snmp_server(tokens: &[&str], ctx: &mut LowerCtx<'_>) -> bool {
    match tokens[1].to_ascii_lowercase().as_str() {
        "vrf" if tokens.len() == 3 => {
            ctx.m().observability.snmp.vrf = Some(tokens[2].to_string());
        }
        "listen" if tokens.len() == 3 => {
            ctx.m().observability.snmp.listen_mode = Some(tokens[2].to_string());
        }
        "engineid" if tokens.len() == 4 && ieq(tokens[2], "local") => {
            ctx.m().observability.snmp.engine_id = Some(tokens[3].to_string());
        }
        "location" => ctx.m().observability.snmp.location = Some(tokens[2..].join(" ")),
        "contact" => ctx.m().observability.snmp.contact = Some(tokens[2..].join(" ")),
        "source-interface" => {
            let Some(&iface) = tokens.last() else {
                return false;
            };
            ctx.m().observability.snmp.source_iface = Some(iface.to_string());
        }
        "community" => {
            ctx.m().observability.snmp.communities.push(SnmpCommunity {
                community: SecretValue::new(tokens[2]),
                access_mode: tokens
                    .get(3)
                    .map_or_else(|| "ro".to_string(), |m| m.to_ascii_lowercase()),
                client_filter: tokens.get(4).map(|a| (*a).to_string()),
            });
        }
        "view" if tokens.len() >= 5 => {
            ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                name: tokens[2].to_string(),
                oid_subtree: tokens[3].to_string(),
                included: !ieq(tokens[4], "excluded"),
            });
        }
        "group" if tokens.len() >= 5 => {
            let sec_tok = if ieq(tokens[3], "v3") {
                tokens[4]
            } else {
                tokens[3]
            };
            ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                name: tokens[2].to_string(),
                security_level: parse_snmp_sec_level(sec_tok),
                read_view: kw_s(tokens, "read"),
                write_view: kw_s(tokens, "write"),
                acl: kw_s(tokens, "access"),
            });
        }
        "user" if tokens.len() >= 4 => {
            let (auth_protocol, auth_secret) = pos_ci(tokens, "auth").map_or((None, None), |p| {
                (
                    tokens.get(p + 1).map(|s| s.to_ascii_lowercase()),
                    tokens.get(p + 2).map(|s| SecretValue::new(*s)),
                )
            });
            let (priv_protocol, priv_secret) = pos_ci(tokens, "priv").map_or((None, None), |p| {
                let proto = tokens.get(p + 1).map(|s| s.to_ascii_lowercase());
                let (fp, idx) = if let (Some(pr), Some(&nx)) = (proto.as_deref(), tokens.get(p + 2))
                    && pr == "aes"
                    && matches!(nx, "128" | "192" | "256")
                {
                    (Some(format!("aes{nx}")), p + 3)
                } else {
                    (proto, p + 2)
                };
                (fp, tokens.get(idx).map(|s| SecretValue::new(*s)))
            });
            ctx.m().observability.snmp.v3_users.push(SnmpV3User {
                username: tokens[2].to_string(),
                group: tokens[3].to_string(),
                auth_protocol,
                auth_secret,
                priv_protocol,
                priv_secret,
                acl: kw_s(tokens, "access"),
                localized_key: has_ci(tokens, "localizedkey"),
            });
        }
        "host" if tokens.len() >= 4 => {
            ctx.m().observability.snmp.trap_hosts.push(SnmpTrapHost {
                host: tokens[2].to_string(),
                version: kw(tokens, "version").unwrap_or("2c").to_string(),
                vrf: kw_any_s(tokens, &["vrf", "use-vrf"]),
                credential: tokens.last().map(|s| SecretValue::new(*s)),
            });
        }
        _ => return false,
    }
    true
}

fn parse_key_tokens(toks: &[&str]) -> (Option<String>, SecretValue) {
    if toks.len() >= 2 && (is_secret_type_tok(toks[0], false) || toks[0] == "6") {
        (
            Some(toks[0].to_string()),
            SecretValue::new(strip_quotes(&toks[1..].join(" "))),
        )
    } else {
        (None, SecretValue::new(strip_quotes(&toks.join(" "))))
    }
}

fn format_key_clause(kw: &str, key_type: Option<&str>, key: &SecretValue) -> String {
    match key_type {
        Some("encrypted-key") => format!("encrypted-key \"{}\"", key.reveal()),
        Some(kt) => format!("{kw} {kt} {}", key.reveal()),
        None => format!("{kw} {}", key.reveal()),
    }
}

fn host_af(host: &str) -> &'static str {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        "ipv6"
    } else {
        "ipv4"
    }
}

fn lower_cisco_branch_stanza(
    tree: &Tree,
    top_id: NodeId,
    line: &str,
    tokens: &[&str],
    ctx: &mut LowerCtx<'_>,
) -> bool {
    // 1. `line vty|con|console|aux [<range>]`
    if tokens.len() >= 2 && ieq(tokens[0], "line") {
        let is_vty = ieq(tokens[1], "vty") || ieq(tokens[1], "aux");
        let is_con = ieq(tokens[1], "con") || ieq(tokens[1], "console");
        if is_vty || is_con {
            let mut cfg = LineAccessConfig {
                name: tokens[1..].join(" "),
                ..LineAccessConfig::default()
            };
            let ok = ctx.walk(tree, top_id, |_, _, ctext, ctoks| {
                if ctoks.len() >= 3 && ci(ctoks, &["transport", "input"]) {
                    cfg.transport_input =
                        ctoks[2..].iter().map(|s| s.to_ascii_lowercase()).collect();
                } else if ctoks.len() >= 3 && ci(ctoks, &["transport", "output"]) {
                    cfg.transport_output =
                        ctoks[2..].iter().map(|s| s.to_ascii_lowercase()).collect();
                } else if ieq(ctext, "logging synchronous") {
                    cfg.logging_synchronous = true;
                } else if ctoks.len() == 2
                    && ieq(ctoks[0], "stopbits")
                    && let Ok(sb) = ctoks[1].parse()
                {
                    cfg.stopbits = Some(sb);
                } else if ctoks.len() >= 3 && ieq(ctoks[0], "access-class") && ieq(ctoks[2], "in") {
                    cfg.acl_in_v4 = Some(ctoks[1].to_string());
                    if has_ci(ctoks, "vrf-also") {
                        cfg.vrf = Some("vrf-also".to_string());
                    }
                } else if ctoks.len() >= 4
                    && ci(ctoks, &["ipv6", "access-class"])
                    && ieq(ctoks[3], "in")
                {
                    cfg.acl_in_v6 = Some(ctoks[2].to_string());
                } else if ctoks.len() >= 3 && ci(ctoks, &["login", "authentication"]) {
                    cfg.login_authentication = Some(ctoks[2].to_string());
                } else if ctoks.len() >= 2 && ieq(ctoks[0], "exec-timeout") {
                    let mins = ctoks[1].parse::<u32>().unwrap_or(0);
                    let secs = ctoks
                        .get(2)
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(0);
                    cfg.exec_timeout_secs = Some(mins.saturating_mul(60).saturating_add(secs));
                } else {
                    return false;
                }
                true
            });
            if is_vty {
                ctx.m().access.vty_lines.push(cfg);
            } else {
                ctx.m().access.console = Some(cfg);
            }
            return ok;
        }
    }

    // 2. `aaa group server tacacs+|tacacs|radius <name>`
    if tokens.len() >= 5 && ci(tokens, &["aaa", "group", "server"]) {
        let Some(proto) = parse_aaa_proto(tokens[3]) else {
            return false;
        };
        let gname = tokens[4].to_string();
        ctx.aaa_group(&gname, proto);
        return ctx.walk(tree, top_id, |ctx, _, _, ctoks| {
            if ctoks.len() >= 2 && (ieq(ctoks[0], "server") || ieq(ctoks[0], "server-private")) {
                let host = ctoks[1].to_string();
                let vrf = kw_s(ctoks, "vrf");
                let grp = ctx.aaa_group(&gname, proto);
                if vrf.is_some() {
                    grp.vrf = vrf;
                }
                if !grp.servers.iter().any(|s| s.host == host) {
                    grp.servers.push(AaaGroupMember {
                        host,
                        key: kw(ctoks, "key").map(SecretValue::new),
                        priority: kw_parse(ctoks, "priority"),
                        ..AaaGroupMember::default()
                    });
                }
            } else if ctoks.len() >= 4 && ci(ctoks, &["ip", "vrf", "forwarding"]) {
                ctx.aaa_group(&gname, proto).vrf = Some(ctoks[3].to_string());
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "use-vrf") {
                ctx.aaa_group(&gname, proto).vrf = Some(ctoks[1].to_string());
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "source-interface") {
                ctx.aaa_group(&gname, proto).source_iface = Some(ctoks[1].to_string());
            } else if ctoks.len() == 4
                && ieq(ctoks[0], "ip")
                && (ieq(ctoks[1], "tacacs") || ieq(ctoks[1], "radius"))
                && ieq(ctoks[2], "source-interface")
            {
                ctx.aaa_group(&gname, proto).source_iface = Some(ctoks[3].to_string());
            } else {
                return false;
            }
            true
        });
    }

    // 2b/2c. `tacacs server <name>` / `radius server <name>` (IOS / IOS-XE named AAA server)
    if tokens.len() >= 3
        && ieq(tokens[1], "server")
        && ((tokens.len() == 3 && ieq(tokens[0], "tacacs")) || ieq(tokens[0], "radius"))
    {
        let is_radius = ieq(tokens[0], "radius");
        let (gkey, proto) = if is_radius {
            (
                format!("radius-server:{}", tokens[2]),
                AaaGroupProtocol::Radius,
            )
        } else {
            (
                format!("tacacs-server:{}", tokens[2]),
                AaaGroupProtocol::TacacsPlus,
            )
        };
        let mut member = AaaGroupMember::default();
        let ok = ctx.walk(tree, top_id, |_, _, _, ctoks| {
            if ctoks.len() >= 3
                && ieq(ctoks[0], "address")
                && (ieq(ctoks[1], "ipv4") || ieq(ctoks[1], "ipv6"))
            {
                member.host = ctoks[2].to_string();
                if is_radius {
                    let mut ti = 3;
                    while ti < ctoks.len() {
                        match (ctoks[ti].to_ascii_lowercase().as_str(), ctoks.get(ti + 1)) {
                            ("auth-port", Some(p)) if p.parse::<u16>().is_ok() => {
                                member.port = p.parse().ok();
                                ti += 2;
                            }
                            ("acct-port", Some(p)) if p.parse::<u16>().is_ok() => {
                                member.time_windows.push(format!("acct-port:{p}"));
                                ti += 2;
                            }
                            _ => return false,
                        }
                    }
                }
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "key") {
                let (kt, k) = parse_key_tokens(&ctoks[1..]);
                member.key_type = kt;
                member.key = Some(k);
            } else if ctoks.len() == 2 && ieq(ctoks[0], "timeout") {
                return set_parsed_opt(&mut member.timeout_secs, ctoks[1]);
            } else if !is_radius && ctoks.len() == 2 && ieq(ctoks[0], "port") {
                return set_parsed_opt(&mut member.port, ctoks[1]);
            } else if is_radius && ctoks.len() == 2 && ieq(ctoks[0], "retransmit") {
                return set_parsed_opt(&mut member.retransmit, ctoks[1]);
            } else {
                return false;
            }
            true
        });
        if ok
            || !member.host.is_empty()
            || member.key.is_some()
            || member.timeout_secs.is_some()
            || member.retransmit.is_some()
            || member.port.is_some()
        {
            let grp = ctx.aaa_group(&gkey, proto);
            grp.servers.clear();
            grp.servers.push(member);
        }
        return ok;
    }

    // 2d. `aaa server radius dynamic-author` (IOS-XE RADIUS CoA server block)
    if tokens.len() == 4 && ci(tokens, &["aaa", "server", "radius", "dynamic-author"]) {
        let mut members: Vec<AaaGroupMember> = Vec::new();
        let mut coa_port: Option<u16> = None;
        let mut auth_type: Option<String> = None;
        let ok = ctx.walk(tree, top_id, |_, _, _, ctoks| {
            if ctoks.len() >= 4 && ieq(ctoks[0], "client") {
                let mut m = AaaGroupMember {
                    host: ctoks[1].to_string(),
                    dyn_authorization: true,
                    ..AaaGroupMember::default()
                };
                let mut ti = 2;
                while ti < ctoks.len() {
                    if ieq(ctoks[ti], "vrf") && ti + 1 < ctoks.len() {
                        m.time_windows.push(format!("vrf:{}", ctoks[ti + 1]));
                        ti += 2;
                    } else if ieq(ctoks[ti], "server-key") && ti + 1 < ctoks.len() {
                        let (kt, k) = parse_key_tokens(&ctoks[ti + 1..]);
                        m.key_type = kt;
                        m.key = Some(k);
                        ti = ctoks.len();
                    } else {
                        return false;
                    }
                }
                members.push(m);
            } else if ctoks.len() == 2 && ieq(ctoks[0], "port") {
                return set_parsed_opt(&mut coa_port, ctoks[1]);
            } else if ctoks.len() == 2 && ieq(ctoks[0], "auth-type") {
                auth_type = Some(ctoks[1].to_string());
            } else {
                return false;
            }
            true
        });
        if ok || !members.is_empty() || coa_port.is_some() || auth_type.is_some() {
            if let Some(p) = coa_port {
                if let Some(first) = members.first_mut() {
                    first.port = Some(p);
                } else {
                    members.push(AaaGroupMember {
                        host: String::new(),
                        port: Some(p),
                        dyn_authorization: true,
                        ..AaaGroupMember::default()
                    });
                }
            }
            let grp = ctx.aaa_group("radius-dynamic-author", AaaGroupProtocol::Radius);
            grp.source_iface = auth_type.map(|at| format!("auth-type:{at}"));
            grp.servers = members;
        }
        return ok;
    }

    // 3. `control-plane` (CoPP)
    if ieq(line, "control-plane") {
        return ctx.walk(tree, top_id, |ctx, _, _, ctoks| {
            if ctoks.len() >= 3 && ci(ctoks, &["service-policy", "input"]) {
                ctx.m().copp.service_policy_in = Some(ctoks[2].to_string());
            } else if ctoks.len() >= 3 && ci(ctoks, &["service-policy", "output"]) {
                ctx.m().copp.service_policy_out = Some(ctoks[2].to_string());
            } else if ctoks.len() >= 4 && ci(ctoks, &["ip", "access-group"]) {
                ctx.m().copp.host_protect_acl_v4 = Some(ctoks[2].to_string());
            } else if ctoks.len() >= 4 && ci(ctoks, &["ipv6", "access-group"]) {
                ctx.m().copp.host_protect_acl_v6 = Some(ctoks[2].to_string());
            } else {
                return false;
            }
            true
        });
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
            if ctoks.len() >= 2 && ieq(ctoks[0], "destination") {
                exp.destination = ctoks[1].to_string();
                if let Some(v) = kw_any_s(ctoks, &["vrf", "use-vrf"]) {
                    exp.vrf = Some(v);
                }
            } else if ctoks.len() >= 3 && ci(ctoks, &["transport", "udp"]) {
                exp.port = ctoks[2].parse().ok();
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "source") {
                exp.source_iface = Some(ctoks[1].to_string());
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "export-protocol") {
                exp.protocol = if ieq(ctoks[1], "ipfix") {
                    FlowExportProtocol::Ipfix
                } else {
                    FlowExportProtocol::NetFlowV9
                };
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "version") {
                if ctoks[1] == "10" {
                    exp.protocol = FlowExportProtocol::Ipfix;
                }
            } else {
                return false;
            }
            true
        });
        ctx.m().observability.flow_exporters.push(exp);
        return ok;
    }

    // 5. `management api gnmi` / `grpc` / `management api http-commands`
    if ieq(line, "management api gnmi") || ieq(line, "grpc") {
        let mut api = ManagementApiConfig {
            kind: ManagementApiKind::Gnmi,
            enabled: true,
            port: None,
            vrf: None,
            tls_profile: None,
            acl: None,
        };
        let ok = ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ctoks.len() >= 2 && ieq(ctoks[0], "port") {
                api.port = ctoks[1].parse().ok();
                true
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "vrf") {
                api.vrf = Some(ctoks[1].to_string());
                true
            } else if ctoks.len() >= 3 && ci(ctoks, &["transport", "grpc"]) {
                ctx.walk(tree, cid, |_, _, _, g| {
                    if g.len() >= 2 && ieq(g[0], "vrf") {
                        api.vrf = Some(g[1].to_string());
                    } else if g.len() >= 2 && ieq(g[0], "port") {
                        api.port = g[1].parse().ok();
                    } else if g.len() >= 3 && ci(g, &["ssl", "profile"]) {
                        api.tls_profile = Some(g[2].to_string());
                    } else {
                        return false;
                    }
                    true
                })
            } else {
                (ctoks.len() >= 2 && ieq(ctoks[0], "tls-cipher"))
                    || ieq(ctext, "no shutdown")
                    || ieq(ctext, "tls")
            }
        });
        ctx.push_api(api);
        return ok;
    }
    if ieq(line, "management api http-commands") {
        let mut api = ManagementApiConfig {
            kind: ManagementApiKind::Https,
            enabled: true,
            port: Some(443),
            vrf: None,
            tls_profile: None,
            acl: None,
        };
        let ok = ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ieq(ctext, "no shutdown") {
                api.enabled = true;
            } else if ieq(ctext, "shutdown") {
                api.enabled = false;
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "vrf") {
                api.vrf = Some(ctoks[1].to_string());
                for gcid in tree.arena[cid].children.iter() {
                    ctx.mark(gcid);
                }
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "protocol") {
                if ieq(ctoks[1], "http") {
                    api.kind = ManagementApiKind::Http;
                }
            } else {
                return false;
            }
            true
        });
        ctx.push_api(api);
        return ok;
    }

    // 6. `telemetry model-driven`
    if ieq(line, "telemetry model-driven") {
        return ctx.walk(tree, top_id, |ctx, cid, _, ctoks| {
            if ctoks.len() >= 2 && ieq(ctoks[0], "subscription") {
                let (mut paths, mut dest, mut interval) = (Vec::new(), None, None);
                ctx.walk(tree, cid, |_, _, _, g| {
                    if let Some(ms) = kw(g, "sample-interval").and_then(|s| s.parse().ok()) {
                        interval = Some(ms);
                    }
                    if g.len() >= 2 && ieq(g[0], "sensor-path") {
                        paths.push(g[1].to_string());
                    }
                    if g.len() >= 2 && ieq(g[0], "destination") {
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
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "sensor-group") {
                let mut sg = TelemetrySensorGroup {
                    name: ctoks[1].to_string(),
                    sensor_paths: Vec::new(),
                };
                let ok = ctx.walk(tree, cid, |_, _, _, g| {
                    if g.len() >= 2 && ieq(g[0], "sensor-path") {
                        sg.sensor_paths.push(g[1..].join(" "));
                        true
                    } else {
                        false
                    }
                });
                ctx.m().observability.telemetry_sensor_groups.push(sg);
                ok
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "destination-group") {
                let mut dg = TelemetryDestinationGroup {
                    name: ctoks[1].to_string(),
                    ..TelemetryDestinationGroup::default()
                };
                let ok = ctx.walk(tree, cid, |ctx, gcid, _, g| {
                    if g.len() >= 3 && ieq(g[0], "address-family") {
                        dg.address_family = Some(g[1].to_ascii_lowercase());
                        dg.address = Some(g[2].to_string());
                        dg.port = kw_parse(g, "port");
                        ctx.walk(tree, gcid, |_, _, _, af| {
                            if af.len() >= 2 && ieq(af[0], "encoding") {
                                dg.encoding = Some(af[1].to_string());
                                true
                            } else if af.len() >= 2 && ieq(af[0], "protocol") {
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
    }

    // 7. `ntp` branch stanza
    if ieq(line, "ntp") {
        let mut any = false;
        let ok = ctx.walk(tree, top_id, |ctx, _, _, ctoks| {
            let hit = lower_cisco_ntp_server(ctoks, ctx);
            any |= hit;
            hit
        });
        if any {
            ctx.m().time_and_naming.ntp_block_syntax = true;
        }
        return ok;
    }

    // 8. `management ssh` (EOS)
    if ieq(line, "management ssh") {
        ctx.ssh(None);
        return ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ctoks.len() == 2
                && ieq(ctoks[0], "idle-timeout")
                && let Ok(t) = ctoks[1].parse()
            {
                ctx.ssh(None).idle_timeout_secs = Some(t);
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "key-exchange") {
                ctx.ssh(None).kex = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "mac") {
                ctx.ssh(None).macs = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
            } else if ctoks.len() >= 2 && ieq(ctoks[0], "cipher") {
                ctx.ssh(None).ciphers = ctoks[1..].iter().map(|s| (*s).to_string()).collect();
            } else if ieq(ctext, "shutdown") {
                ctx.ssh(None).enabled = false;
            } else if ieq(ctext, "no shutdown") {
                ctx.ssh(None).enabled = true;
            } else if ctoks.len() == 2 && ieq(ctoks[0], "vrf") {
                let vname = ctoks[1].to_string();
                let mut ven = true;
                let vok = ctx.walk(tree, cid, |_, _, gtext, _| {
                    if ieq(gtext, "no shutdown") {
                        ven = true;
                        true
                    } else if ieq(gtext, "shutdown") {
                        ven = false;
                        true
                    } else {
                        false
                    }
                });
                let ov = &mut ctx.ssh(None).vrf_overrides;
                if !ov.iter().any(|(v, _)| v == &vname) {
                    ov.push((vname, ven));
                }
                return vok;
            } else {
                return false;
            }
            true
        });
    }

    // 9. `management security` (EOS TLS/SSL profiles)
    if ieq(line, "management security") {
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
                    } else if g.len() >= 2 && ieq(g[0], "cipher-list") {
                        prof.cipher_list = Some(g[1..].join(" "));
                    } else if g.len() >= 4 && ieq(g[0], "certificate") && ieq(g[2], "key") {
                        prof.certificate = Some(g[1].to_string());
                        prof.key_file = Some(g[3].to_string());
                    } else {
                        return false;
                    }
                    true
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
        return ok;
    }

    // 10. `crypto pki trustpoint|ta-profile|certificate chain`
    if tokens.len() >= 4 && ci(tokens, &["crypto", "pki"]) {
        let (kind, name) = if ieq(tokens[2], "trustpoint") {
            ("trustpoint", tokens[3..].join(" "))
        } else if ieq(tokens[2], "ta-profile") {
            ("ta-profile", tokens[3..].join(" "))
        } else if tokens.len() >= 5 && ci(&tokens[2..], &["certificate", "chain"]) {
            ("certificate-chain", tokens[4..].join(" "))
        } else {
            return false;
        };
        let mut tp = PkiTrustpoint {
            name,
            kind: kind.to_string(),
            ..PkiTrustpoint::default()
        };
        let ok = ctx.walk(tree, top_id, |ctx, cid, ctext, ctoks| {
            if ctoks.len() >= 2 {
                let slot = match ctoks[0].to_ascii_lowercase().as_str() {
                    "enrollment" => Some(&mut tp.enrollment),
                    "subject-name" => Some(&mut tp.subject_name),
                    "revocation-check" => Some(&mut tp.revocation_check),
                    "rsakeypair" => Some(&mut tp.rsakeypair),
                    _ => None,
                };
                if let Some(s) = slot {
                    *s = Some(ctoks[1..].join(" "));
                    return true;
                }
            }
            if ctoks.len() >= 3 && ci(ctoks, &["ocsp", "enforcement-level"]) {
                tp.ocsp_enforcement = Some(ctoks[2].to_string());
            } else if ctoks.len() >= 3 && ci(ctoks, &["ocsp", "vrf"]) {
                tp.ocsp_vrf = Some(ctoks[2].to_string());
            } else if ieq(ctext, "ta-certificate")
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
                ctx.walk_all(tree, cid, |_, _, gt| {
                    tp.certificate_lines.push(format!("  {gt}"));
                });
            } else {
                return false;
            }
            true
        });
        ctx.pki().trustpoints.push(tp);
        return ok;
    }
    false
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
    em: &mut TreeEm<'_>,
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
    em.ros(&[
        (dom_kw, id.domain_name.as_deref()),
        ("clock timezone", id.timezone.as_deref()),
    ])?;
    for (kw, banner) in [
        ("banner login", id.login_banner.as_deref()),
        ("banner motd", id.motd_banner.as_deref()),
    ] {
        if let Some(val) = banner {
            if platform == Platform::AristaEos
                && val.contains('\n')
                && val.trim_end().ends_with("EOF")
            {
                em.r_new(&format!("{kw}\n{val}"))?;
            } else {
                em.r_new(&format!("{kw} {val}"))?;
            }
        }
    }
    if let Some(mode) = tn.timesync_mode.as_deref() {
        rf!(em, "timesync {mode}");
    }
    if tn.ntp_unicast {
        em.r_new("ntp unicast")?;
    }
    if tn.ntp_enabled {
        em.r_new("ntp enable")?;
    }
    if let Some(src) = tn.ntp_source_iface.as_deref() {
        if platform == Platform::HpProcurve {
            rf!(
                em,
                "ip source-interface ntp {}",
                format_procurve_source_iface(src)
            );
        } else {
            let ntp_src_kw = if platform == Platform::CiscoNxos {
                "ntp source-interface"
            } else {
                "ntp source"
            };
            rf!(em, "{ntp_src_kw} {src}");
        }
    }
    for dom in &id.domain_search {
        rf!(em, "{list_kw} {dom}");
    }

    // Time & Naming
    for (kid, sec) in &tn.ntp_keys {
        rf!(em, "ntp authentication-key {kid} md5 {}", sec.reveal());
    }
    let block_ntp = tn.ntp_block_syntax && !tn.ntp_servers.is_empty();
    let ntp_parent = if block_ntp {
        em.r_new("ntp")?
    } else {
        em.0.root
    };
    for ntp in &tn.ntp_servers {
        em.c_new(ntp_parent, &emit_cisco_ntp_line(platform, block_ntp, ntp))?;
    }
    for dns in &tn.dns_servers {
        let mut cmd = String::from(dns_kw);
        push_kw(&mut cmd, "vrf", dns.vrf.as_deref());
        cmd.push_str(&format!(" {}", dns.address));
        em.r_new(&cmd)?;
    }

    // AAA
    em.ro("tacacs-server timeout", aaa.tacacs_timeout_secs)?;
    em.ro("tacacs-server deadtime", aaa.tacacs_deadtime_mins)?;
    if let Some(ref k) = aaa.tacacs_global_key {
        rf!(
            em,
            "tacacs-server {}",
            format_key_clause("key", aaa.tacacs_global_key_type.as_deref(), k)
        );
    }
    em.ro("radius-server timeout", aaa.radius_timeout_secs)?;
    em.ro("radius-server deadtime", aaa.radius_deadtime_mins)?;
    em.ro("password", aaa.password_policy.as_deref())?;
    for grp in aaa.server_groups.values() {
        let proto_str = match grp.protocol {
            AaaGroupProtocol::TacacsPlus if platform == Platform::ArubaAoscx => "tacacs",
            AaaGroupProtocol::TacacsPlus => "tacacs+",
            AaaGroupProtocol::Radius => "radius",
            AaaGroupProtocol::Ldap => "ldap",
        };
        if let Some(srv_name) = grp.name.strip_prefix("radius-server:") {
            let sid = rf!(em, "radius server {srv_name}");
            for srv in &grp.servers {
                if !srv.host.is_empty() {
                    let mut addr = format!("address {} {}", host_af(&srv.host), srv.host);
                    push_kw(&mut addr, "auth-port", srv.port);
                    for tw in &srv.time_windows {
                        if let Some(ap) = tw.strip_prefix("acct-port:") {
                            addr.push_str(&format!(" acct-port {ap}"));
                        }
                    }
                    em.c_new(sid, &addr)?;
                }
                if let Some(ref k) = srv.key {
                    em.c_new(sid, &format_key_clause("key", srv.key_type.as_deref(), k))?;
                }
                em.co(sid, "timeout", srv.timeout_secs)?;
                em.co(sid, "retransmit", srv.retransmit)?;
            }
        } else if grp.name == "radius-dynamic-author" {
            let sid = em.r_new("aaa server radius dynamic-author")?;
            for srv in &grp.servers {
                if !srv.host.is_empty() {
                    let mut cmd = format!("client {}", srv.host);
                    for tw in &srv.time_windows {
                        if let Some(v) = tw.strip_prefix("vrf:") {
                            cmd.push_str(&format!(" vrf {v}"));
                        }
                    }
                    if let Some(ref k) = srv.key {
                        cmd.push(' ');
                        cmd.push_str(&format_key_clause("server-key", srv.key_type.as_deref(), k));
                    }
                    em.c_new(sid, &cmd)?;
                }
                em.co(sid, "port", srv.port)?;
            }
            if let Some(at) = grp
                .source_iface
                .as_deref()
                .and_then(|s| s.strip_prefix("auth-type:"))
            {
                cf!(em, sid, "auth-type {at}");
            }
        } else if let Some(srv_name) = grp.name.strip_prefix("tacacs-server:") {
            let sid = rf!(em, "tacacs server {srv_name}");
            for srv in &grp.servers {
                if !srv.host.is_empty() {
                    cf!(em, sid, "address {} {}", host_af(&srv.host), srv.host);
                }
                em.co(sid, "port", srv.port)?;
                if let Some(ref k) = srv.key {
                    em.c_new(sid, &format_key_clause("key", srv.key_type.as_deref(), k))?;
                }
                em.co(sid, "timeout", srv.timeout_secs)?;
            }
        } else if grp.name == "tacacs+" || grp.name == "radius" {
            if let Some(ref src) = grp.source_iface {
                let svc_kw = if grp.protocol == AaaGroupProtocol::TacacsPlus {
                    "tacacs"
                } else {
                    "radius"
                };
                if platform == Platform::HpProcurve {
                    rf!(
                        em,
                        "ip source-interface {svc_kw} {}",
                        format_procurve_source_iface(src)
                    );
                } else {
                    let mut cmd = format!("ip {svc_kw} source-interface {src}");
                    push_kw(&mut cmd, "vrf", grp.vrf.as_deref());
                    em.r_new(&cmd)?;
                }
            }
            let pfx = if grp.protocol == AaaGroupProtocol::TacacsPlus {
                "tacacs-server host"
            } else {
                "radius-server host"
            };
            for srv in &grp.servers {
                if platform == Platform::HpProcurve {
                    if let Some(ref k) = srv.key {
                        rf!(
                            em,
                            "{pfx} {} {}",
                            srv.host,
                            format_key_clause("key", srv.key_type.as_deref(), k)
                        );
                    }
                    if srv.dyn_authorization {
                        rf!(em, "{pfx} {} dyn-authorization", srv.host);
                    }
                    for tw in &srv.time_windows {
                        rf!(em, "{pfx} {} time-window {tw}", srv.host);
                    }
                    if srv.key.is_none() && !srv.dyn_authorization && srv.time_windows.is_empty() {
                        let mut cmd = format!("{pfx} {}", srv.host);
                        push_kw(&mut cmd, "timeout", srv.timeout_secs);
                        push_kw(&mut cmd, "retransmit", srv.retransmit);
                        em.r_new(&cmd)?;
                    }
                } else {
                    let mut cmd = format!("{pfx} {}", srv.host);
                    push_kw(&mut cmd, "vrf", grp.vrf.as_deref());
                    push_kw(&mut cmd, "auth-port", srv.port);
                    if let Some(ref k) = srv.key {
                        cmd.push(' ');
                        cmd.push_str(&format_key_clause("key", srv.key_type.as_deref(), k));
                    }
                    push_kw(&mut cmd, "timeout", srv.timeout_secs);
                    push_kw(&mut cmd, "retransmit", srv.retransmit);
                    if srv.dyn_authorization {
                        cmd.push_str(" dyn-authorization");
                    }
                    for tw in &srv.time_windows {
                        cmd.push_str(&format!(" time-window {tw}"));
                    }
                    em.r_new(&cmd)?;
                }
            }
        } else if platform == Platform::HpProcurve {
            let ps = if grp.protocol == AaaGroupProtocol::TacacsPlus {
                "tacacs"
            } else {
                "radius"
            };
            for srv in &grp.servers {
                rf!(
                    em,
                    "aaa server-group {ps} \"{}\" host {}",
                    grp.name,
                    srv.host
                );
            }
        } else {
            let gid = rf!(em, "aaa group server {proto_str} {}", grp.name);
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
                em.c_new(gid, &line)?;
            }
        }
    }
    for (kw, lists) in [("login", &aaa.login_lists), ("enable", &aaa.enable_lists)] {
        for l in lists {
            if l.methods.is_empty() {
                if kw == "login" && l.list_name == "privilege-mode" {
                    em.r_new("aaa authentication login privilege-mode")?;
                }
                continue;
            }
            if platform == Platform::HpProcurve
                && matches!(
                    l.list_name.as_str(),
                    "console" | "ssh" | "telnet" | "web" | "local-user"
                )
            {
                rf!(
                    em,
                    "aaa authentication {} {kw} {}",
                    l.list_name,
                    l.methods.join(" ")
                );
            } else if platform == Platform::HpProcurve
                && matches!(
                    l.list_name.as_str(),
                    "port-access" | "mac-based" | "web-based"
                )
            {
                rf!(
                    em,
                    "aaa authentication {} {}",
                    l.list_name,
                    l.methods.join(" ")
                );
            } else {
                rf!(
                    em,
                    "aaa authentication {kw} {} {}",
                    l.list_name,
                    l.methods.join(" ")
                );
            }
        }
    }
    for (kw, lists) in [
        ("authorization", &aaa.authorization_lists),
        ("accounting", &aaa.accounting_lists),
    ] {
        for l in lists {
            if l.methods.is_empty() {
                rf!(em, "aaa {kw} {} {}", l.scope, l.name);
            } else {
                rf!(
                    em,
                    "aaa {kw} {} {} {}",
                    l.scope,
                    l.name,
                    l.methods.join(" ")
                );
            }
        }
    }
    for u in aaa.local_users.values() {
        if platform == Platform::HpProcurve
            && u.password_kind.as_deref() == Some("encrypted-password")
            && let (Some(role), Some(sec)) = (&u.role, &u.secret)
        {
            rf!(
                em,
                "encrypted-password {role} user-name \"{}\" {}",
                u.username,
                sec.reveal()
            );
        } else if platform == Platform::ArubaAoscx
            && let (Some(role), Some(pk), Some(sec)) = (&u.role, &u.password_kind, &u.secret)
            && pk.starts_with("password ")
        {
            rf!(em, "user {} group {role} {pk} {}", u.username, sec.reveal());
        } else {
            let mut cmd = format!("username {}", u.username);
            push_kw(&mut cmd, "privilege", u.privilege);
            push_kw(&mut cmd, "role", u.role.as_deref());
            if let Some(ref sec) = u.secret {
                let kind = u.password_kind.as_deref().unwrap_or("secret");
                cmd.push_str(&format!(" {kind} {}", sec.reveal()));
            }
            em.r_new(&cmd)?;
        }
        for k in &u.ssh_keys {
            rf!(em, "username {} sshkey {k}", u.username);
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
            let sid = em.r_new("management ssh")?;
            em.co(sid, "idle-timeout", ssh.idle_timeout_secs)?;
            em.cl(sid, "key-exchange", &ssh.kex)?;
            em.cl(sid, "mac", &ssh.macs)?;
            em.cl(sid, "cipher", &ssh.ciphers)?;
            if !ssh.enabled {
                em.c_new(sid, "shutdown")?;
            }
            for (vname, ven) in &ssh.vrf_overrides {
                let vid = cf!(em, sid, "vrf {vname}");
                em.c_new(vid, if *ven { "no shutdown" } else { "shutdown" })?;
            }
        }
        if let Some(v) = ssh.version {
            if platform == Platform::CiscoXr && v == 2 {
                em.r_new("ssh server v2")?;
            } else {
                rf!(em, "ip ssh version {v}");
            }
        }
        if let Some(ref src) = ssh.source_iface {
            if platform == Platform::HpProcurve {
                rf!(
                    em,
                    "ip source-interface ssh {}",
                    format_procurve_source_iface(src)
                );
            } else {
                rf!(em, "ip ssh source-interface {src}");
            }
        }
        if !eos_ssh {
            em.ro("ip ssh time-out", ssh.idle_timeout_secs)?;
        }
        em.ro("ip ssh authentication-retries", ssh.auth_retries)?;
        em.ro("ip ssh listen", ssh.listen_mode.as_deref())?;
        if ssh.filetransfer {
            em.r_new("ip ssh filetransfer")?;
        }
        if let Some(ref vrf) = ssh.vrf {
            emit_kw!(em, format!("ssh server vrf {vrf}"), "ipv4" => ssh.acl_ipv4.as_deref());
        }
    }
    em.ro("telnet-server listen", acc.telnet_listen_mode.as_deref())?;
    em.ro("web-management listen", acc.web_listen_mode.as_deref())?;
    if acc.web_ssl {
        em.r_new("web-management ssl")?;
    }
    for l in &acc.vty_lines {
        emit_cisco_line(platform, em, l)?;
    }
    if let Some(ref con) = acc.console {
        emit_cisco_line(platform, em, con)?;
    }
    for api in acc.apis.iter().filter(|a| a.enabled) {
        match api.kind {
            ManagementApiKind::Netconf => {
                em.r_new("netconf-yang")?;
            }
            ManagementApiKind::Restconf => {
                em.r_new("restconf")?;
            }
            ManagementApiKind::Http => {
                em.r_new("ip http server")?;
            }
            ManagementApiKind::Https => {
                if let Some(ref v) = api.vrf {
                    rf!(em, "https-server vrf {v}");
                } else {
                    em.r_new("ip http secure-server")?;
                }
            }
            ManagementApiKind::Gnmi => {
                let gid = em.r_new("management api gnmi")?;
                em.co(gid, "port", api.port)?;
                em.co(gid, "vrf", api.vrf.as_deref())?;
            }
        }
    }

    // Syslog
    em.ro("logging buffered", obs.syslog_buffer_bytes)?;
    if let Some(ref src) = obs.syslog_source_iface {
        if platform == Platform::HpProcurve {
            rf!(
                em,
                "ip source-interface syslog {}",
                format_procurve_source_iface(src)
            );
        } else {
            rf!(em, "logging source-interface {src}");
        }
    }
    for h in &obs.syslog_hosts {
        let mut cmd = String::from("logging host");
        push_kw(&mut cmd, "vrf", h.vrf.as_deref());
        cmd.push_str(&format!(" {}", h.host));
        push_kw(&mut cmd, "transport", h.transport.as_deref());
        push_kw(&mut cmd, "port", h.port);
        em.r_new(&cmd)?;
    }

    // SNMP
    let snmp = &obs.snmp;
    if snmp.v3_enabled {
        em.r_new("snmpv3 enable")?;
    }
    if snmp.v3_only {
        em.r_new(if platform == Platform::HpProcurve {
            "snmpv3 only"
        } else {
            "snmp-server snmpv3-only"
        })?;
    }
    if let Some(eid) = snmp.engine_id.as_deref() {
        if platform == Platform::HpProcurve {
            rf!(em, "snmpv3 engineid \"{eid}\"");
        } else {
            rf!(em, "snmp-server engineID local {eid}");
        }
    }
    em.ros(&[
        ("snmp-server vrf", snmp.vrf.as_deref()),
        ("snmp-server listen", snmp.listen_mode.as_deref()),
        ("snmp-server location", snmp.location.as_deref()),
        ("snmp-server contact", snmp.contact.as_deref()),
        (
            "snmp-server source-interface traps",
            snmp.source_iface.as_deref(),
        ),
    ])?;
    for c in &snmp.communities {
        let rw = c.access_mode.eq_ignore_ascii_case("rw");
        let mode = match (platform == Platform::RuckusFastiron, rw) {
            (true, true) => "rw",
            (true, false) => "ro",
            (false, true) => "RW",
            (false, false) => "RO",
        };
        match (&c.client_filter, platform) {
            (Some(acl), _) => rf!(
                em,
                "snmp-server community {} {mode} {acl}",
                c.community.reveal()
            ),
            (None, Platform::ArubaAoscx) if mode == "RO" => {
                rf!(em, "snmp-server community {}", c.community.reveal())
            }
            (None, _) => rf!(em, "snmp-server community {} {mode}", c.community.reveal()),
        };
    }
    for v in &snmp.v3_views {
        let inc = if v.included { "included" } else { "excluded" };
        rf!(em, "snmp-server view {} {} {inc}", v.name, v.oid_subtree);
    }
    for g in &snmp.v3_groups {
        emit_kw!(
            em,
            format!("snmp-server group {} v3 {}", g.name, sec_level_str(g.security_level, true, false)),
            "read" => g.read_view.as_deref(),
            "write" => g.write_view.as_deref(),
            "access" => g.acl.as_deref(),
        );
    }
    for u in &snmp.v3_users {
        let no_creds = u.auth_protocol.is_none() && u.priv_protocol.is_none() && u.acl.is_none();
        if platform == Platform::HpProcurve && no_creds {
            rf!(em, "snmpv3 user \"{}\"", u.username);
            if !u.group.is_empty() {
                rf!(
                    em,
                    "snmpv3 group {} user \"{}\" sec-model ver3",
                    u.group,
                    u.username
                );
            }
        } else if platform == Platform::ArubaAoscx && u.group.is_empty() {
            let mut cmd = format!("snmpv3 user {}", u.username);
            if let (Some(ap), Some(ak)) = (&u.auth_protocol, &u.auth_secret) {
                cmd.push_str(&format!(" auth {ap} auth-pass ciphertext {}", ak.reveal()));
            }
            if let (Some(pp), Some(pk)) = (&u.priv_protocol, &u.priv_secret) {
                cmd.push_str(&format!(" priv {pp} priv-pass ciphertext {}", pk.reveal()));
            }
            em.r_new(&cmd)?;
        } else if platform == Platform::CiscoNxos && no_creds && !u.localized_key {
            rf!(em, "snmp-server user {} {}", u.username, u.group);
        } else {
            let mut cmd = format!("snmp-server user {} {} v3", u.username, u.group);
            append_auth_priv(&mut cmd, u, "auth", "priv");
            push_kw(&mut cmd, "access", u.acl.as_deref());
            if u.localized_key {
                cmd.push_str(" localizedkey");
            }
            em.r_new(&cmd)?;
        }
    }
    for t in &snmp.trap_hosts {
        let mut cmd = format!("snmp-server host {}", t.host);
        push_kw(&mut cmd, "vrf", t.vrf.as_deref());
        cmd.push_str(&format!(" version {}", t.version));
        if let Some(ref c) = t.credential {
            cmd.push_str(&format!(" {}", c.reveal()));
        }
        em.r_new(&cmd)?;
    }

    // Flow exporters & Telemetry
    for exp in &obs.flow_exporters {
        if exp.protocol == FlowExportProtocol::Sflow {
            let mut cmd = format!("sflow destination {}", exp.destination);
            if let Some(p) = exp.port {
                cmd.push_str(&format!(" {p}"));
            }
            push_kw(&mut cmd, "vrf", exp.vrf.as_deref());
            em.r_new(&cmd)?;
            em.ro("sflow sample", exp.sampling_rate)?;
            em.ro("sflow source-interface", exp.source_iface.as_deref())?;
        } else {
            let eid = rf!(em, "flow exporter {}", exp.name);
            let mut dest = format!("destination {}", exp.destination);
            push_kw(&mut dest, "vrf", exp.vrf.as_deref());
            em.c_new(eid, &dest)?;
            em.co(eid, "transport udp", exp.port)?;
            em.co(eid, "source", exp.source_iface.as_deref())?;
            let proto = if exp.protocol == FlowExportProtocol::Ipfix {
                "ipfix"
            } else {
                "netflow-v9"
            };
            cf!(em, eid, "export-protocol {proto}");
        }
    }
    if !obs.telemetry_subscriptions.is_empty()
        || !obs.telemetry_sensor_groups.is_empty()
        || !obs.telemetry_destination_groups.is_empty()
    {
        let tid = em.r_new("telemetry model-driven")?;
        for dg in &obs.telemetry_destination_groups {
            let dgid = cf!(em, tid, "destination-group {}", dg.name);
            if let (Some(af), Some(addr)) = (&dg.address_family, &dg.address) {
                let mut af_line = format!("address-family {af} {addr}");
                push_kw(&mut af_line, "port", dg.port);
                let afid = em.c_new(dgid, &af_line)?;
                em.co(afid, "encoding", dg.encoding.as_deref())?;
                em.co(afid, "protocol", dg.protocol.as_deref())?;
            }
        }
        for sg in &obs.telemetry_sensor_groups {
            let sgid = cf!(em, tid, "sensor-group {}", sg.name);
            for p in &sg.sensor_paths {
                cf!(em, sgid, "sensor-path {p}");
            }
        }
        for sub in &obs.telemetry_subscriptions {
            let sid = cf!(em, tid, "subscription {}", sub.name);
            em.co(sid, "sample-interval", sub.sample_interval_ms)?;
            for p in &sub.sensor_paths {
                cf!(em, sid, "sensor-path {p}");
            }
            em.co(sid, "destination", sub.destination.as_deref())?;
        }
    }

    // PKI / TLS
    if let Some(ref pki) = mgmt.pki {
        for app in &pki.applications {
            rf!(em, "crypto pki application {app}");
        }
        for tp in &pki.trustpoints {
            let hdr = match tp.kind.as_str() {
                "ta-profile" => format!("crypto pki ta-profile {}", tp.name),
                "certificate-chain" => format!("crypto pki certificate chain {}", tp.name),
                _ => format!("crypto pki trustpoint {}", tp.name),
            };
            let tpid = em.r_new(&hdr)?;
            em.cos(
                tpid,
                &[
                    ("enrollment", tp.enrollment.as_deref()),
                    ("subject-name", tp.subject_name.as_deref()),
                    ("revocation-check", tp.revocation_check.as_deref()),
                    ("rsakeypair", tp.rsakeypair.as_deref()),
                    ("ocsp enforcement-level", tp.ocsp_enforcement.as_deref()),
                    ("ocsp vrf", tp.ocsp_vrf.as_deref()),
                ],
            )?;
            let mut cert_p = None;
            for cl in &tp.certificate_lines {
                if let Some(s) = cl.strip_prefix("  ") {
                    em.c_new(cert_p.unwrap_or(tpid), s)?;
                } else {
                    cert_p = Some(em.c_new(tpid, cl)?);
                }
            }
        }
        if !pki.ssl_profiles.is_empty() {
            let msid = em.r_new("management security")?;
            for prof in &pki.ssl_profiles {
                let pid = cf!(em, msid, "ssl profile {}", prof.name);
                em.cl(pid, "tls versions", &prof.tls_versions)?;
                em.co(pid, "cipher-list", prof.cipher_list.as_deref())?;
                if let (Some(cert), Some(key)) = (&prof.certificate, &prof.key_file) {
                    cf!(em, pid, "certificate {cert} key {key}");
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
        let cid = em.r_new("control-plane")?;
        em.cos(
            cid,
            &[
                ("service-policy input", copp.service_policy_in.as_deref()),
                ("service-policy output", copp.service_policy_out.as_deref()),
            ],
        )?;
        for (kw, acl) in [
            ("ip", &copp.host_protect_acl_v4),
            ("ipv6", &copp.host_protect_acl_v6),
        ] {
            if let Some(a) = acl {
                cf!(em, cid, "{kw} access-group {a} in");
            }
        }
    }
    Ok(())
}

fn emit_cisco_line(
    platform: Platform,
    em: &mut TreeEm<'_>,
    l: &LineAccessConfig,
) -> Result<(), RenderError> {
    let lid = rf!(em, "line {}", l.name);
    em.cl(lid, "transport input", &l.transport_input)?;
    em.cl(lid, "transport output", &l.transport_output)?;
    if l.logging_synchronous {
        em.c_new(lid, "logging synchronous")?;
    }
    em.co(lid, "stopbits", l.stopbits)?;
    if let Some(ref acl) = l.acl_in_v4 {
        let sfx = if l.vrf.as_deref() == Some("vrf-also") {
            " vrf-also"
        } else {
            ""
        };
        cf!(em, lid, "access-class {acl} in{sfx}");
    }
    if let Some(ref acl6) = l.acl_in_v6 {
        cf!(em, lid, "ipv6 access-class {acl6} in");
    }
    em.co(
        lid,
        "login authentication",
        l.login_authentication.as_deref(),
    )?;
    if let Some(secs) = l.exec_timeout_secs {
        if platform == Platform::CiscoNxos && secs % 60 == 0 {
            cf!(em, lid, "exec-timeout {}", secs / 60);
        } else {
            cf!(em, lid, "exec-timeout {} {}", secs / 60, secs % 60);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 2: Juniper Junos (`set ...`)
// ---------------------------------------------------------------------------

fn push_junos_list(dst: &mut Vec<String>, toks: &[&str]) {
    for tok in toks {
        if *tok != "[" && *tok != "]" {
            push_unique(dst, (*tok).to_string());
        }
    }
}

fn lower_junos_aaa(
    ctx: &mut LowerCtx<'_>,
    group: &str,
    proto: AaaGroupProtocol,
    host: &str,
    tokens: &[&str],
) {
    ctx.upsert_aaa_member(
        group,
        proto,
        kw_s(tokens, "routing-instance"),
        AaaGroupMember {
            host: host.to_string(),
            key: kw(tokens, "secret").map(|s| SecretValue::new(strip_quotes(s))),
            ..AaaGroupMember::default()
        },
    );
}

fn lower_junos_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    ctx.for_each_top(tree, |ctx, _, _, line| {
        let body = line.strip_prefix("set ").unwrap_or(line);
        let mut t: Vec<&str> = body.split_whitespace().collect();
        if t.len() >= 4 && t[0] == "groups" {
            t.drain(..2);
        }
        if t.len() < 2 {
            return false;
        }
        if t[0] == "access" && t.len() >= 3 && t[1] == "radius-server" {
            lower_junos_aaa(ctx, "radius-server", AaaGroupProtocol::Radius, t[2], &t);
            return true;
        }
        if t[0] == "system" {
            match t[1] {
                "domain-name" if t.len() >= 3 => {
                    ctx.m().identity.domain_name = Some(t[2].to_string());
                }
                "domain-search" if t.len() >= 3 => {
                    push_unique(&mut ctx.m().identity.domain_search, t[2].to_string());
                }
                "time-zone" if t.len() >= 3 => ctx.m().identity.timezone = Some(t[2..].join(" ")),
                "root-authentication" if t.len() >= 4 && t[2] == "encrypted-password" => {
                    let u = ctx.user("root".to_string());
                    u.role = Some("super-user".to_string());
                    u.secret = Some(SecretValue::new(strip_quotes(t[3])));
                }
                "commit" if t.len() >= 3 && t[2] == "synchronize" => {
                    ctx.m().identity.commit_synchronize = true;
                }
                "login" if t.len() >= 4 && t[2] == "message" => {
                    ctx.m().identity.login_banner = Some(strip_quotes(&t[3..].join(" ")));
                }
                "login" if t.len() >= 4 && t[2] == "announcement" => {
                    ctx.m().identity.motd_banner = Some(strip_quotes(&t[3..].join(" ")));
                }
                "login" if t.len() >= 5 && t[2] == "user" => {
                    let u = ctx.user(t[3].to_string());
                    if t[4] == "class" && t.len() >= 6 {
                        u.role = Some(t[5].to_string());
                    } else if t[4] == "uid" && t.len() >= 6 {
                        return set_parsed_opt(&mut u.uid, t[5]);
                    } else if t[4] == "authentication" && t.len() >= 7 {
                        if t[5] == "encrypted-password" {
                            u.secret = Some(SecretValue::new(strip_quotes(t[6])));
                        } else if t[5].starts_with("ssh-") {
                            u.ssh_keys.push(strip_quotes(&t[6..].join(" ")));
                        } else {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
                "ntp" if t.len() >= 4 && t[2] == "server" => {
                    ctx.ntp(
                        t[3].to_string(),
                        kw_s(&t, "routing-instance"),
                        None,
                        t.contains(&"prefer"),
                        kw_parse(&t, "key"),
                    );
                }
                "ntp" if t.len() >= 4 && t[2] == "source-address" => {
                    ctx.m().time_and_naming.ntp_source_iface = Some(t[3].to_string());
                }
                "ntp" if t.len() >= 6 && t[2] == "authentication-key" => {
                    let (Ok(kid), Some(val)) = (t[3].parse::<u32>(), kw(&t, "value")) else {
                        return false;
                    };
                    ctx.m()
                        .time_and_naming
                        .ntp_keys
                        .insert(kid, SecretValue::new(strip_quotes(val)));
                }
                "name-server" if t.len() >= 3 => {
                    ctx.dns(t[2].to_string(), kw_s(&t, "routing-instance"));
                }
                "tacplus-server" | "radius-server" if t.len() >= 3 => {
                    let proto = if t[1] == "tacplus-server" {
                        AaaGroupProtocol::TacacsPlus
                    } else {
                        AaaGroupProtocol::Radius
                    };
                    lower_junos_aaa(ctx, t[1], proto, t[2], &t);
                }
                "accounting"
                    if t.len() >= 6
                        && t[2] == "destination"
                        && (t[3] == "tacplus" || t[3] == "radius")
                        && t[4] == "server" =>
                {
                    let (grp, proto) = if t[3] == "tacplus" {
                        ("tacplus-server", AaaGroupProtocol::TacacsPlus)
                    } else {
                        ("radius-server", AaaGroupProtocol::Radius)
                    };
                    lower_junos_aaa(ctx, grp, proto, t[5], &t);
                }
                "services" if t.len() >= 3 => match t[2] {
                    "ssh" if t.len() >= 4 => match t[3] {
                        "protocol-version" if t.len() >= 5 => {
                            ctx.ssh(None).version = Some(if t[4].contains('2') { 2 } else { 1 });
                        }
                        "sftp-server" => {
                            ctx.ssh(None).filetransfer = true;
                        }
                        "ciphers" if t.len() >= 5 => {
                            push_junos_list(&mut ctx.ssh(None).ciphers, &t[4..]);
                        }
                        "macs" if t.len() >= 5 => push_junos_list(&mut ctx.ssh(None).macs, &t[4..]),
                        "key-exchange" if t.len() >= 5 => {
                            push_junos_list(&mut ctx.ssh(None).kex, &t[4..]);
                        }
                        "hostkey-algorithm-list" if t.len() >= 5 => {
                            push_junos_list(&mut ctx.ssh(None).hostkey_algorithms, &t[4..]);
                        }
                        _ => return false,
                    },
                    "netconf" => ctx.api(ManagementApiKind::Netconf, Some(830), None, None),
                    "rest" => {
                        ctx.api(
                            ManagementApiKind::Restconf,
                            kw_parse(&t, "port").or(Some(443)),
                            None,
                            None,
                        );
                    }
                    "extension-service" => {
                        ctx.api(
                            ManagementApiKind::Gnmi,
                            kw_parse(&t, "port").or(Some(50051)),
                            None,
                            None,
                        );
                    }
                    _ => return false,
                },
                "syslog" if t.len() >= 4 && t[2] == "host" => {
                    ctx.syslog(
                        t[3].to_string(),
                        kw_s(&t, "routing-instance"),
                        None,
                        None,
                        t.get(4).map(|s| (*s).to_string()),
                        t.get(5).map(|s| (*s).to_string()),
                    );
                }
                "syslog" if t.len() >= 4 && t[2] == "source-address" => {
                    ctx.m().observability.syslog_source_iface = Some(t[3].to_string());
                }
                "syslog" if t.len() >= 5 && t[2] == "file" => {
                    let entry = ctx
                        .m()
                        .observability
                        .syslog_files
                        .entry(t[3].to_string())
                        .or_default();
                    push_unique(entry, t[4..].join(" "));
                }
                _ => return false,
            }
            return true;
        }
        if t[0] == "snmp" {
            match t[1] {
                "location" if t.len() >= 3 => {
                    ctx.m().observability.snmp.location = Some(strip_quotes(&t[2..].join(" ")));
                }
                "contact" if t.len() >= 3 => {
                    ctx.m().observability.snmp.contact = Some(strip_quotes(&t[2..].join(" ")));
                }
                "client-list" if t.len() >= 4 => {
                    let entry = ctx
                        .m()
                        .observability
                        .snmp
                        .client_lists
                        .entry(t[2].to_string())
                        .or_default();
                    push_junos_list(entry, &t[3..]);
                }
                "view" if t.len() >= 5 && t[3] == "oid" => {
                    ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                        name: t[2].to_string(),
                        oid_subtree: t[4].to_string(),
                        included: t.get(5).is_none_or(|x| !x.starts_with("exclude")),
                    });
                }
                "v3" if t.len() >= 7 && t[2] == "usm" => {
                    let Some(uname) = kw(&t, "user") else {
                        return false;
                    };
                    let u = ctx.snmp_user(uname, "default");
                    if let Some(ak) = kw(&t, "authentication-key") {
                        u.auth_protocol = Some("sha".to_string());
                        u.auth_secret = Some(SecretValue::new(strip_quotes(ak)));
                    }
                    if let Some(pk) = kw(&t, "privacy-key") {
                        u.priv_protocol = Some("aes128".to_string());
                        u.priv_secret = Some(SecretValue::new(strip_quotes(pk)));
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
                    } else if let Some(grp) = kw(&t, "group") {
                        ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                            name: grp.to_string(),
                            security_level: kw(&t, "security-level")
                                .map_or(SnmpV3SecurityLevel::AuthPriv, parse_snmp_sec_level),
                            read_view: kw_s(&t, "read-view"),
                            write_view: None,
                            acl: None,
                        });
                    } else {
                        return false;
                    }
                }
                "trap-group" if t.len() >= 5 && t[3] == "targets" => {
                    ctx.m().observability.snmp.trap_hosts.push(SnmpTrapHost {
                        host: t[4].to_string(),
                        version: "2c".to_string(),
                        vrf: None,
                        credential: Some(SecretValue::new(t[2])),
                    });
                }
                _ => return false,
            }
            return true;
        }
        if t[0] == "protocols" && t[1] == "sflow" && t.len() >= 4 && t[2] == "collector" {
            let dest = t[3].to_string();
            ctx.sflow(
                format!("sflow-{dest}"),
                dest,
                kw_parse(&t, "udp-port"),
                None,
            );
            return true;
        }
        false
    });
}

fn emit_junos_management(mgmt: &ManagementConfig, em: &mut TreeEm<'_>) -> Result<(), RenderError> {
    let (id, tn, obs, snmp) = (
        &mgmt.identity,
        &mgmt.time_and_naming,
        &mgmt.observability,
        &mgmt.observability.snmp,
    );
    em.ros(&[
        ("set system domain-name", id.domain_name.as_deref()),
        ("set system time-zone", id.timezone.as_deref()),
        (
            "set system ntp source-address",
            tn.ntp_source_iface.as_deref(),
        ),
        (
            "set system syslog source-address",
            obs.syslog_source_iface.as_deref(),
        ),
    ])?;
    for dom in &id.domain_search {
        rf!(em, "set system domain-search {dom}");
    }
    em.rqs(&[
        ("set system login message", id.login_banner.as_deref()),
        ("set system login announcement", id.motd_banner.as_deref()),
    ])?;
    for (kid, sec) in &tn.ntp_keys {
        rf!(
            em,
            "set system ntp authentication-key {kid} type md5 value \"{}\"",
            sec.reveal()
        );
    }
    for ntp in &tn.ntp_servers {
        let base = format!(
            "set system ntp server {}{}",
            ntp.address,
            if ntp.prefer { " prefer" } else { "" }
        );
        emit_kw!(em, base, "key" => ntp.key_id, "routing-instance" => ntp.vrf.as_deref());
    }
    for dns in &tn.dns_servers {
        emit_kw!(em, format!("set system name-server {}", dns.address), "routing-instance" => dns.vrf.as_deref());
    }
    for grp in mgmt.aaa.server_groups.values() {
        let k = if grp.protocol == AaaGroupProtocol::Radius {
            "radius-server"
        } else {
            "tacplus-server"
        };
        for srv in &grp.servers {
            emit_kw!(
                em,
                format!("set system {k} {}", srv.host),
                "secret" => sec_str(srv.key.as_ref()).map(junos_quote),
                "routing-instance" => grp.vrf.as_deref(),
            );
        }
    }
    for u in mgmt.aaa.local_users.values() {
        let base = format!("set system login user {}", u.username);
        em.ro(&format!("{base} class"), u.role.as_deref())?;
        em.rjq(
            &format!("{base} authentication encrypted-password"),
            sec_str(u.secret.as_ref()),
        )?;
        for k in &u.ssh_keys {
            rf!(em, "{base} authentication ssh-rsa \"{k}\"");
        }
    }
    if let Some(v) = mgmt.access.ssh.as_ref().and_then(|s| s.version) {
        rf!(em, "set system services ssh protocol-version v{v}");
    }
    for api in mgmt.access.apis.iter().filter(|a| a.enabled) {
        match api.kind {
            ManagementApiKind::Netconf => em.r_new("set system services netconf ssh")?,
            ManagementApiKind::Restconf | ManagementApiKind::Https => {
                rf!(
                    em,
                    "set system services rest https port {}",
                    api.port.unwrap_or(443)
                )
            }
            ManagementApiKind::Gnmi => {
                rf!(
                    em,
                    "set system services extension-service request-response grpc ssl port {}",
                    api.port.unwrap_or(50051)
                )
            }
            ManagementApiKind::Http => {
                rf!(
                    em,
                    "set system services rest http port {}",
                    api.port.unwrap_or(80)
                )
            }
        };
    }
    for h in &obs.syslog_hosts {
        let base = format!(
            "set system syslog host {} {} {}",
            h.host,
            h.facility.as_deref().unwrap_or("any"),
            h.min_severity.as_deref().unwrap_or("info")
        );
        emit_kw!(em, base, "routing-instance" => h.vrf.as_deref());
    }
    em.rjqs(&[
        ("set snmp location", snmp.location.as_deref()),
        ("set snmp contact", snmp.contact.as_deref()),
    ])?;
    for v in &snmp.v3_views {
        rf!(
            em,
            "set snmp view {} oid {} {}",
            v.name,
            v.oid_subtree,
            if v.included { "include" } else { "exclude" }
        );
    }
    for u in &snmp.v3_users {
        let base = format!("set snmp v3 usm local-engine user {}", u.username);
        em.rjq(
            &format!("{base} authentication-sha authentication-key"),
            sec_str(u.auth_secret.as_ref()),
        )?;
        em.rjq(
            &format!("{base} privacy-aes128 privacy-key"),
            sec_str(u.priv_secret.as_ref()),
        )?;
        rf!(
            em,
            "set snmp v3 vacm security-to-group security-model usm security-name {} group {}",
            u.username,
            u.group
        );
    }
    for g in &snmp.v3_groups {
        rf!(
            em,
            "set snmp v3 vacm access group {} default-context-prefix security-model usm security-level {} read-view {}",
            g.name,
            sec_level_str(g.security_level, false, false),
            g.read_view.as_deref().unwrap_or("all")
        );
    }
    for t in &snmp.trap_hosts {
        rf!(
            em,
            "set snmp trap-group {} targets {}",
            t.credential.as_ref().map_or("default", SecretValue::reveal),
            t.host
        );
    }
    for exp in &obs.flow_exporters {
        rf!(
            em,
            "set protocols sflow collector {} udp-port {}",
            exp.destination,
            exp.port.unwrap_or(6343)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 3: Huawei VRP & HP Comware 5
// ---------------------------------------------------------------------------

fn lower_vrp_comware_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    ctx.for_each_top(tree, |ctx, top_id, node, line| {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 2 {
            return false;
        }
        if node.is_branch() {
            if t[0] == "user-interface" && t[1] == "vty" {
                let mut cfg = LineAccessConfig {
                    name: t[1..].join(" "),
                    ..LineAccessConfig::default()
                };
                let ok = ctx.walk(tree, top_id, |_, _, _, c| {
                    if c.len() >= 3 && c[0] == "protocol" && c[1] == "inbound" {
                        cfg.transport_input = vec![c[2].to_ascii_lowercase()];
                    } else if c.len() >= 3 && c[0] == "acl" {
                        cfg.acl_in_v4 = Some(c[1].to_string());
                    } else if c.len() >= 2 && c[0] == "authentication-mode" {
                        cfg.login_authentication = Some(c[1].to_string());
                    } else {
                        return false;
                    }
                    true
                });
                ctx.m().access.vty_lines.push(cfg);
                return ok;
            }
            if t[0] == "hwtacacs-template" || t[0] == "hwtacacs" {
                let gname = t.last().copied().unwrap_or("tacacs").to_string();
                ctx.aaa_group(&gname, AaaGroupProtocol::TacacsPlus);
                return ctx.walk(tree, top_id, |ctx, _, _, c| {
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
            }
            return false;
        }
        match (t[0], t[1]) {
            ("dns", "domain") if t.len() >= 3 => {
                ctx.m().identity.domain_name = Some(t[2].to_string());
            }
            ("dns", "server") if t.len() >= 3 => {
                ctx.dns(t[2].to_string(), kw_s(&t, "vpn-instance"));
            }
            ("clock", "timezone") if t.len() >= 3 => {
                ctx.m().identity.timezone = Some(t[2..].join(" "));
            }
            ("header", "login") if t.len() >= 4 => {
                ctx.m().identity.login_banner = Some(t[3..].join(" "));
            }
            ("ntp-service", "unicast-server") if t.len() >= 3 => {
                ctx.ntp(
                    t[2].to_string(),
                    kw_s(&t, "vpn-instance"),
                    kw_s(&t, "source-interface"),
                    t.contains(&"preference"),
                    kw_parse(&t, "authentication-keyid"),
                );
            }
            ("stelnet", _) | ("ssh", "server") => {
                let ssh = ctx.ssh(Some(2));
                ssh.enabled = true;
                if let Some(src) = kw(&t, "-i") {
                    ssh.source_iface = Some(src.to_string());
                }
            }
            ("snetconf" | "netconf", _) => {
                ctx.api(ManagementApiKind::Netconf, Some(830), None, None);
            }
            ("info-center", "loghost") if t.len() >= 3 => {
                ctx.syslog(
                    t[2].to_string(),
                    kw_s(&t, "vpn-instance"),
                    None,
                    None,
                    kw_s(&t, "facility"),
                    None,
                );
            }
            ("snmp-agent", "sys-info") if t.len() >= 4 && t[2] == "location" => {
                ctx.m().observability.snmp.location = Some(t[3..].join(" "));
            }
            ("snmp-agent", "sys-info") if t.len() >= 4 && t[2] == "contact" => {
                ctx.m().observability.snmp.contact = Some(t[3..].join(" "));
            }
            ("snmp-agent", "community") if t.len() >= 4 => {
                ctx.m().observability.snmp.communities.push(SnmpCommunity {
                    community: SecretValue::new(t[3]),
                    access_mode: if t[2] == "write" { "rw" } else { "ro" }.to_string(),
                    client_filter: kw_s(&t, "acl"),
                });
            }
            ("snmp-agent", "mib-view") if t.len() >= 5 => {
                ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                    name: t[3].to_string(),
                    oid_subtree: t[4].to_string(),
                    included: t[2] != "excluded",
                });
            }
            ("snmp-agent", "group") if t.len() >= 5 => {
                ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                    name: t[3].to_string(),
                    security_level: parse_snmp_sec_level(t[4]),
                    read_view: kw_s(&t, "read-view"),
                    write_view: kw_s(&t, "write-view"),
                    acl: kw_s(&t, "acl"),
                });
            }
            ("snmp-agent", "usm-user") if t.len() >= 5 => {
                let pair = |k: &str| {
                    (
                        kw_s(&t, k),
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
            }
            ("sflow", "collector") if t.len() >= 5 => {
                let Some(ip) = kw(&t, "ip") else {
                    return false;
                };
                ctx.sflow(
                    format!("sflow-{ip}"),
                    ip.to_string(),
                    kw_parse(&t, "port"),
                    None,
                );
            }
            ("cpu-defend", "policy") if t.len() >= 3 => {
                ctx.m().copp.service_policy_in = Some(t[2].to_string());
            }
            _ => return false,
        }
        true
    });
}

fn emit_vrp_comware_management(
    mgmt: &ManagementConfig,
    em: &mut TreeEm<'_>,
) -> Result<(), RenderError> {
    let (id, tn, obs, snmp) = (
        &mgmt.identity,
        &mgmt.time_and_naming,
        &mgmt.observability,
        &mgmt.observability.snmp,
    );
    em.ros(&[
        ("dns domain", id.domain_name.as_deref()),
        ("clock timezone", id.timezone.as_deref()),
        ("header login information", id.login_banner.as_deref()),
        ("snmp-agent sys-info location", snmp.location.as_deref()),
        ("snmp-agent sys-info contact", snmp.contact.as_deref()),
        ("cpu-defend policy", mgmt.copp.service_policy_in.as_deref()),
    ])?;
    for dns in &tn.dns_servers {
        emit_kw!(em, format!("dns server {}", dns.address), "vpn-instance" => dns.vrf.as_deref());
    }
    for ntp in &tn.ntp_servers {
        emit_kw!(
            em,
            format!("ntp-service unicast-server {}", ntp.address),
            "vpn-instance" => ntp.vrf.as_deref(),
            "source-interface" => ntp.source_iface.as_deref(),
        );
    }
    for grp in mgmt.aaa.server_groups.values() {
        let gid = rf!(em, "hwtacacs-template {}", grp.name);
        for srv in &grp.servers {
            cf!(em, gid, "hwtacacs-server authentication {}", srv.host);
            em.co(gid, "hwtacacs-server shared-key", sec_str(srv.key.as_ref()))?;
        }
    }
    if mgmt.access.ssh.is_some() {
        em.r_new("stelnet server enable")?;
    }
    for vty in &mgmt.access.vty_lines {
        let vid = rf!(em, "user-interface {}", vty.name);
        em.co(
            vid,
            "protocol inbound",
            vty.transport_input.first().map(String::as_str),
        )?;
        if let Some(ref a) = vty.acl_in_v4 {
            cf!(em, vid, "acl {a} inbound");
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
        em.r_new("snetconf server enable")?;
    }
    for h in &obs.syslog_hosts {
        emit_kw!(em, format!("info-center loghost {}", h.host), "vpn-instance" => h.vrf.as_deref());
    }
    for c in &snmp.communities {
        let rw = if c.access_mode.eq_ignore_ascii_case("rw") {
            "write"
        } else {
            "read"
        };
        emit_kw!(em, format!("snmp-agent community {rw} {}", c.community.reveal()), "acl" => c.client_filter.as_deref());
    }
    for v in &snmp.v3_views {
        rf!(
            em,
            "snmp-agent mib-view {} {} {}",
            if v.included { "included" } else { "excluded" },
            v.name,
            v.oid_subtree
        );
    }
    for g in &snmp.v3_groups {
        emit_kw!(
            em,
            format!("snmp-agent group v3 {} {}", g.name, sec_level_str(g.security_level, false, true)),
            "read-view" => g.read_view.as_deref(),
            "acl" => g.acl.as_deref(),
        );
    }
    for u in &snmp.v3_users {
        let mut cmd = format!("snmp-agent usm-user v3 {} {}", u.username, u.group);
        append_auth_priv(&mut cmd, u, "authentication-mode", "privacy-mode");
        em.r_new(&cmd)?;
    }
    for exp in &obs.flow_exporters {
        rf!(
            em,
            "sflow collector 1 ip {} port {}",
            exp.destination,
            exp.port.unwrap_or(6343)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 4: Fortinet FortiOS
// ---------------------------------------------------------------------------

fn walk_forti_edits(
    tree: &Tree,
    top_id: NodeId,
    ctx: &mut LowerCtx<'_>,
    mut on_edit: impl FnMut(&mut LowerCtx<'_>, String, &[(String, String)], bool),
    accept: impl Fn(&str, &str) -> bool,
) -> bool {
    let mut all_top_ok = true;
    for eid in tree.arena[top_id].children.iter() {
        let Some(raw_name) = tree.arena[eid].text.trim().strip_prefix("edit ") else {
            all_top_ok = false;
            continue;
        };
        let mut ok = true;
        let mut kvs = Vec::new();
        for cid in tree.arena[eid].children.iter() {
            if !tree.arena[cid].is_branch()
                && let Some((k, v)) = parse_forti_set(tree.arena[cid].text.trim())
                && accept(k, &v)
            {
                ctx.mark(cid);
                kvs.push((k.to_string(), v));
            } else {
                ok = false;
            }
        }
        on_edit(ctx, strip_quotes(raw_name), &kvs, ok);
        if ok {
            ctx.mark(eid);
        } else {
            all_top_ok = false;
        }
    }
    all_top_ok
}

fn lower_fortios_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    ctx.for_each_top(tree, |ctx, top_id, _, header| match header {
        "config system dns" => ctx.walk(tree, top_id, |ctx, _, _, c| {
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
        }),
        "config system ntp" => {
            let (mut all_ok, mut ntpsync_id, mut found) = (true, None, false);
            for cid in tree.arena[top_id].children.iter() {
                let ctext = tree.arena[cid].text.trim();
                if ctext == "config ntpserver" {
                    ctx.walk_all(tree, cid, |ctx, eid, _| {
                        ctx.walk_all(tree, eid, |ctx, _, st| {
                            if let Some(srv) = st.strip_prefix("set server ") {
                                ctx.ntp(strip_quotes(srv), None, None, false, None);
                                found = true;
                            }
                        });
                    });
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
                return all_ok;
            }
            false
        }
        "config log syslogd setting" => {
            let (mut host, mut port, mut facility) = (None, None, None);
            let ok = ctx.walk(tree, top_id, |_, _, ctext, _| {
                match parse_forti_set(ctext) {
                    Some(("server", v)) => {
                        host = Some(v);
                        true
                    }
                    Some(("port", v)) => {
                        port = v.parse().ok();
                        true
                    }
                    Some(("facility", v)) => {
                        facility = Some(v);
                        true
                    }
                    Some(("status", _)) => true,
                    _ => false,
                }
            });
            if let Some(h) = host {
                ctx.syslog(h, None, None, port, facility, None);
            }
            ok
        }
        "config system snmp sysinfo" => ctx.walk(tree, top_id, |ctx, _, ctext, _| {
            match parse_forti_set(ctext) {
                Some(("location", v)) => ctx.m().observability.snmp.location = Some(v),
                Some(("contact-info", v)) => ctx.m().observability.snmp.contact = Some(v),
                Some(("status", _)) => {}
                _ => return false,
            }
            true
        }),
        "config system snmp user" => {
            ctx.walk_all(tree, top_id, |ctx, eid, et| {
                let uname = strip_quotes(et.strip_prefix("edit ").unwrap_or(et));
                let (mut ap, mut ak, mut pp, mut pk) = (None, None, None, None);
                ctx.walk_all(tree, eid, |_, _, st| match parse_forti_set(st) {
                    Some(("auth-proto", v)) => ap = Some(v),
                    Some(("auth-pwd", v)) => ak = Some(SecretValue::new(v)),
                    Some(("priv-proto", v)) => pp = Some(v),
                    Some(("priv-pwd", v)) => pk = Some(SecretValue::new(v)),
                    _ => {}
                });
                ctx.m().observability.snmp.v3_users.push(SnmpV3User {
                    username: uname,
                    group: "snmpv3".to_string(),
                    auth_protocol: ap,
                    auth_secret: ak,
                    priv_protocol: pp,
                    priv_secret: pk,
                    ..SnmpV3User::default()
                });
            });
            true
        }
        "config system admin" => walk_forti_edits(
            tree,
            top_id,
            ctx,
            |ctx, uname, kvs, _| {
                let role = kvs
                    .iter()
                    .rev()
                    .find(|(k, _)| k == "accprofile")
                    .map(|(_, v)| v.clone());
                let secret = kvs
                    .iter()
                    .rev()
                    .find(|(k, _)| k == "password")
                    .map(|(_, v)| SecretValue::new(v));
                ctx.m().aaa.local_users.insert(
                    uname.clone(),
                    LocalUser {
                        username: uname,
                        role,
                        secret,
                        ..LocalUser::default()
                    },
                );
            },
            |k, _| matches!(k, "accprofile" | "password"),
        ),
        "config user local" => walk_forti_edits(
            tree,
            top_id,
            ctx,
            |ctx, uname, kvs, _| {
                if !kvs.is_empty() {
                    let secret = kvs
                        .iter()
                        .rev()
                        .find(|(k, _)| k == "passwd")
                        .map(|(_, v)| SecretValue::new(v));
                    ctx.m().aaa.local_users.insert(
                        uname.clone(),
                        LocalUser {
                            username: uname,
                            secret,
                            password_kind: Some("user-local".to_string()),
                            ..LocalUser::default()
                        },
                    );
                }
            },
            |k, v| (k == "type" && v == "password") || k == "passwd",
        ),
        "config user tacacs+" | "config user radius" => {
            let (proto, secret_kw) = if header == "config user tacacs+" {
                (AaaGroupProtocol::TacacsPlus, "key")
            } else {
                (AaaGroupProtocol::Radius, "secret")
            };
            walk_forti_edits(
                tree,
                top_id,
                ctx,
                |ctx, gname, kvs, _| {
                    if let Some(h) = kvs
                        .iter()
                        .rev()
                        .find(|(k, _)| k == "server")
                        .map(|(_, v)| v.clone())
                    {
                        let key = kvs
                            .iter()
                            .rev()
                            .find(|(k, _)| k == secret_kw)
                            .map(|(_, v)| SecretValue::new(v));
                        let grp = ctx.aaa_group(&gname, proto);
                        push_unique(
                            &mut grp.servers,
                            AaaGroupMember {
                                host: h,
                                key,
                                ..AaaGroupMember::default()
                            },
                        );
                    }
                },
                |k, _| k == "server" || k == secret_kw,
            )
        }
        "config system netflow" | "config system sflow" => {
            let proto = if header == "config system sflow" {
                FlowExportProtocol::Sflow
            } else {
                FlowExportProtocol::NetFlowV9
            };
            let (mut dest, mut port) = (None, None);
            ctx.walk_all(tree, top_id, |_, _, ct| match parse_forti_set(ct) {
                Some(("collector-ip", v)) => dest = Some(v),
                Some(("collector-port", v)) => port = v.parse().ok(),
                _ => {}
            });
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
            true
        }
        _ => false,
    });
}

fn emit_fortios_management(
    mgmt: &ManagementConfig,
    em: &mut TreeEm<'_>,
) -> Result<(), RenderError> {
    if mgmt.identity.domain_name.is_some() || !mgmt.time_and_naming.dns_servers.is_empty() {
        let did = em.r_new("config system dns")?;
        em.cq(did, "set domain", mgmt.identity.domain_name.as_deref())?;
        let dns = &mgmt.time_and_naming.dns_servers;
        em.co(did, "set primary", dns.first().map(|d| d.address.as_str()))?;
        em.co(did, "set secondary", dns.get(1).map(|d| d.address.as_str()))?;
    }
    if !mgmt.time_and_naming.ntp_servers.is_empty() {
        let nid = em.r_new("config system ntp")?;
        em.c_new(nid, "set ntpsync enable")?;
        let sid = em.c_new(nid, "config ntpserver")?;
        for (i, ntp) in mgmt.time_and_naming.ntp_servers.iter().enumerate() {
            let eid = cf!(em, sid, "edit {}", i + 1);
            cf!(em, eid, "set server \"{}\"", ntp.address);
        }
    }
    let admins: Vec<_> = mgmt
        .aaa
        .local_users
        .values()
        .filter(|u| u.password_kind.as_deref() != Some("user-local"))
        .collect();
    if !admins.is_empty() {
        let aid = em.r_new("config system admin")?;
        for u in admins {
            let eid = cf!(em, aid, "edit \"{}\"", u.username);
            em.cq(eid, "set accprofile", u.role.as_deref())?;
            em.co(
                eid,
                "set password",
                u.secret.as_ref().map(SecretValue::reveal),
            )?;
        }
    }
    let local_users: Vec<_> = mgmt
        .aaa
        .local_users
        .values()
        .filter(|u| u.password_kind.as_deref() == Some("user-local"))
        .collect();
    if !local_users.is_empty() {
        let uid = em.r_new("config user local")?;
        for u in local_users {
            let eid = cf!(em, uid, "edit \"{}\"", u.username);
            em.c_new(eid, "set type password")?;
            em.co(
                eid,
                "set passwd",
                u.secret.as_ref().map(SecretValue::reveal),
            )?;
        }
    }
    for (proto, hdr, sec_kw) in [
        (
            AaaGroupProtocol::TacacsPlus,
            "config user tacacs+",
            "set key",
        ),
        (AaaGroupProtocol::Radius, "config user radius", "set secret"),
    ] {
        let groups: Vec<_> = mgmt
            .aaa
            .server_groups
            .values()
            .filter(|g| g.protocol == proto && !g.servers.is_empty())
            .collect();
        if !groups.is_empty() {
            let gid = em.r_new(hdr)?;
            for g in groups {
                if let Some(srv) = g.servers.first() {
                    let eid = cf!(em, gid, "edit \"{}\"", g.name);
                    cf!(em, eid, "set server \"{}\"", srv.host);
                    em.co(eid, sec_kw, sec_str(srv.key.as_ref()))?;
                }
            }
        }
    }
    if let Some(h) = mgmt.observability.syslog_hosts.first() {
        let lid = em.r_new("config log syslogd setting")?;
        em.c_new(lid, "set status enable")?;
        cf!(em, lid, "set server \"{}\"", h.host);
        em.co(lid, "set port", h.port)?;
        em.co(lid, "set facility", h.facility.as_deref())?;
    }
    let snmp = &mgmt.observability.snmp;
    if snmp.location.is_some() || snmp.contact.is_some() {
        let sid = em.r_new("config system snmp sysinfo")?;
        em.c_new(sid, "set status enable")?;
        em.cq(sid, "set location", snmp.location.as_deref())?;
        em.cq(sid, "set contact-info", snmp.contact.as_deref())?;
    }
    if !snmp.v3_users.is_empty() {
        let uid = em.r_new("config system snmp user")?;
        for u in &snmp.v3_users {
            let eid = cf!(em, uid, "edit \"{}\"", u.username);
            em.cos(
                eid,
                &[
                    ("set auth-proto", u.auth_protocol.as_deref()),
                    ("set auth-pwd", sec_str(u.auth_secret.as_ref())),
                    ("set priv-proto", u.priv_protocol.as_deref()),
                    ("set priv-pwd", sec_str(u.priv_secret.as_ref())),
                ],
            )?;
        }
    }
    for exp in &mgmt.observability.flow_exporters {
        let hdr = if exp.protocol == FlowExportProtocol::Sflow {
            "config system sflow"
        } else {
            "config system netflow"
        };
        let fid = em.r_new(hdr)?;
        cf!(em, fid, "set collector-ip {}", exp.destination);
        em.co(fid, "set collector-port", exp.port)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Family 5: Nokia SR Linux (`set / system ...`)
// ---------------------------------------------------------------------------

fn lower_srl_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
    ctx.for_each_top(tree, |ctx, _, _, line| {
        let body = line
            .strip_prefix("set / ")
            .or_else(|| line.strip_prefix("set /"))
            .unwrap_or(line);
        let t: Vec<&str> = body.split_whitespace().collect();
        if t.len() < 3 {
            return false;
        }
        if t[0] == "system" {
            let vrf = kw_s(&t, "network-instance");
            match t[1] {
                "clock" if t[2] == "timezone" && t.len() >= 4 => {
                    ctx.m().identity.timezone = Some(t[3].to_string());
                }
                "banner" if t[2] == "login-banner" && t.len() >= 4 => {
                    ctx.m().identity.login_banner = Some(strip_quotes(&t[3..].join(" ")));
                }
                "dns" => {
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
                    } else if let Some(xs) = items("search-list") {
                        for clean in xs {
                            ctx.m().identity.domain_name = Some(clean.to_string());
                        }
                    } else {
                        return false;
                    }
                }
                "ntp" => {
                    let Some(addr) = kw(&t, "server") else {
                        return false;
                    };
                    ctx.ntp(addr.to_string(), vrf, None, t.contains(&"prefer"), None);
                }
                "ssh-server" => {
                    let ssh = ctx.ssh(Some(2));
                    if vrf.is_some() {
                        ssh.vrf = vrf;
                    }
                }
                "gnmi-server" => {
                    ctx.api(
                        ManagementApiKind::Gnmi,
                        kw_parse(&t, "port").or(Some(57400)),
                        vrf,
                        kw_s(&t, "tls-profile"),
                    );
                }
                "logging" => {
                    let Some(host) = kw(&t, "remote-server") else {
                        return false;
                    };
                    ctx.syslog(
                        host.to_string(),
                        vrf,
                        kw_s(&t, "transport"),
                        kw_parse(&t, "remote-port"),
                        None,
                        None,
                    );
                }
                "sflow" => {
                    let Some(addr) = kw(&t, "collector-address") else {
                        return false;
                    };
                    ctx.sflow(
                        format!("sflow-{addr}"),
                        addr.to_string(),
                        kw_parse(&t, "port"),
                        vrf,
                    );
                }
                "snmp" => {
                    if let Some(loc) = kw(&t, "location") {
                        ctx.m().observability.snmp.location = Some(strip_quotes(loc));
                    } else if let Some(c) = kw(&t, "contact") {
                        ctx.m().observability.snmp.contact = Some(strip_quotes(c));
                    } else {
                        return false;
                    }
                }
                _ => return false,
            }
            return true;
        }
        if t[0] == "acl"
            && t[1] == "cpm-filter"
            && let Some(acl) = kw(&t, "ipv4-filter")
        {
            ctx.m().copp.host_protect_acl_v4 = Some(acl.to_string());
            return true;
        }
        false
    });
}

fn emit_srl_management(mgmt: &ManagementConfig, em: &mut TreeEm<'_>) -> Result<(), RenderError> {
    em.ro(
        "set / system clock timezone",
        mgmt.identity.timezone.as_deref(),
    )?;
    em.rq(
        "set / system banner login-banner",
        mgmt.identity.login_banner.as_deref(),
    )?;
    if let Some(ref dom) = mgmt.identity.domain_name {
        rf!(em, "set / system dns search-list [ {dom} ]");
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        let vrf = dns.vrf.as_deref().unwrap_or("default");
        rf!(
            em,
            "set / system dns network-instance {vrf} server-list [ {} ]",
            dns.address
        );
    }
    for ntp in &mgmt.time_and_naming.ntp_servers {
        let vrf = ntp.vrf.as_deref().unwrap_or("default");
        rf!(
            em,
            "set / system ntp network-instance {vrf} server {}",
            ntp.address
        );
    }
    if let Some(ref ssh) = mgmt.access.ssh {
        let vrf = ssh.vrf.as_deref().unwrap_or("default");
        rf!(
            em,
            "set / system ssh-server mgmt network-instance {vrf} admin-state enable"
        );
    }
    for api in mgmt
        .access
        .apis
        .iter()
        .filter(|a| a.enabled && a.kind == ManagementApiKind::Gnmi)
    {
        let vrf = api.vrf.as_deref().unwrap_or("default");
        emit_kw!(
            em,
            format!("set / system gnmi-server network-instance {vrf} admin-state enable"),
            "port" => api.port,
            "tls-profile" => api.tls_profile.as_deref(),
        );
    }
    for h in &mgmt.observability.syslog_hosts {
        let vrf = h.vrf.as_deref().unwrap_or("default");
        emit_kw!(
            em,
            format!("set / system logging network-instance {vrf} remote-server {}", h.host),
            "remote-port" => h.port,
        );
    }
    em.rqs(&[
        (
            "set / system snmp location",
            mgmt.observability.snmp.location.as_deref(),
        ),
        (
            "set / system snmp contact",
            mgmt.observability.snmp.contact.as_deref(),
        ),
    ])?;
    for (idx, exp) in mgmt.observability.flow_exporters.iter().enumerate() {
        let vrf = exp.vrf.as_deref().unwrap_or("mgmt");
        rf!(
            em,
            "set / system sflow collector {} collector-address {} port {} network-instance {vrf}",
            idx + 1,
            exp.destination,
            exp.port.unwrap_or(6343)
        );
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
    ctx.for_each_top(tree, |ctx, _, _, line| {
        let t: Vec<&str> = line
            .strip_prefix("set ")
            .unwrap_or(line)
            .split_whitespace()
            .collect();
        if t.len() < 3 {
            return false;
        }
        match (t[0], t[1]) {
            ("system", "domain-name") => ctx.m().identity.domain_name = Some(strip_quotes(t[2])),
            ("system", "time-zone") => ctx.m().identity.timezone = Some(strip_quotes(t[2])),
            ("system", "name-server") => ctx.dns(strip_quotes(t[2]), None),
            ("system", "ntp") if t[2] == "server" && t.len() >= 4 => {
                ctx.ntp(
                    strip_quotes(t[3]),
                    kw_s(&t, "vrf"),
                    None,
                    t.contains(&"prefer"),
                    None,
                );
            }
            ("system", "login") if t[2] == "banner" && t.len() >= 5 => {
                ctx.m().identity.login_banner = Some(strip_quotes(&t[4..].join(" ")));
            }
            ("system", "login") if t[2] == "user" && t.len() >= 6 => {
                let u = ctx.user(strip_quotes(t[3]));
                let Some(pwd) = kw(&t, "encrypted-password") else {
                    return false;
                };
                u.secret = Some(SecretValue::new(strip_quotes(pwd)));
            }
            ("system", "syslog") if t[2] == "host" && t.len() >= 4 => {
                ctx.syslog(
                    strip_quotes(t[3]),
                    None,
                    None,
                    None,
                    kw_s(&t, "facility"),
                    kw_s(&t, "level"),
                );
            }
            ("system", "sflow") if t[2] == "server" && t.len() >= 4 => {
                let dest = strip_quotes(t[3]);
                ctx.sflow(format!("sflow-{dest}"), dest, kw_parse(&t, "port"), None);
            }
            ("service", "ssh") => {
                let ssh = ctx.ssh(Some(2));
                if let Some(v) = kw(&t, "vrf") {
                    ssh.vrf = Some(strip_quotes(v));
                }
            }
            ("service", "https") => {
                ctx.api(
                    ManagementApiKind::Https,
                    kw_parse(&t, "port").or(Some(443)),
                    kw(&t, "vrf").map(strip_quotes),
                    None,
                );
            }
            ("service", "snmp") => match t[2] {
                "location" if t.len() >= 4 => {
                    ctx.m().observability.snmp.location = Some(strip_quotes(&t[3..].join(" ")));
                }
                "contact" if t.len() >= 4 => {
                    ctx.m().observability.snmp.contact = Some(strip_quotes(&t[3..].join(" ")));
                }
                "community" if t.len() >= 4 => {
                    ctx.m().observability.snmp.communities.push(SnmpCommunity {
                        community: SecretValue::new(strip_quotes(t[3])),
                        access_mode: kw(&t, "authorization")
                            .map_or_else(|| "ro".to_string(), strip_quotes),
                        client_filter: None,
                    });
                }
                "v3" if t.len() >= 6 => match t[3] {
                    "view" => ctx.m().observability.snmp.v3_views.push(SnmpV3View {
                        name: strip_quotes(t[4]),
                        oid_subtree: kw(&t, "oid").map_or_else(|| "1".to_string(), strip_quotes),
                        included: true,
                    }),
                    "group" => ctx.m().observability.snmp.v3_groups.push(SnmpV3Group {
                        name: strip_quotes(t[4]),
                        security_level: SnmpV3SecurityLevel::AuthPriv,
                        read_view: kw(&t, "view").map(strip_quotes),
                        write_view: None,
                        acl: None,
                    }),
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
                    }
                    _ => return false,
                },
                _ => return false,
            },
            _ => return false,
        }
        true
    });
}

fn emit_vyos_management(mgmt: &ManagementConfig, em: &mut TreeEm<'_>) -> Result<(), RenderError> {
    let snmp = &mgmt.observability.snmp;
    em.rjqs(&[
        (
            "set system domain-name",
            mgmt.identity.domain_name.as_deref(),
        ),
        ("set system time-zone", mgmt.identity.timezone.as_deref()),
        (
            "set system login banner pre-login",
            mgmt.identity.login_banner.as_deref(),
        ),
    ])?;
    for ntp in &mgmt.time_and_naming.ntp_servers {
        rf!(
            em,
            "set system ntp server {}{}",
            ntp.address,
            if ntp.prefer { " prefer" } else { "" }
        );
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        rf!(em, "set system name-server {}", dns.address);
    }
    for u in mgmt.aaa.local_users.values() {
        em.rjq(
            &format!(
                "set system login user {} authentication encrypted-password",
                u.username
            ),
            sec_str(u.secret.as_ref()),
        )?;
    }
    if let Some(ref ssh) = mgmt.access.ssh {
        match &ssh.vrf {
            Some(v) => rf!(em, "set service ssh vrf {v}"),
            None => em.r_new("set service ssh port 22")?,
        };
    }
    for api in mgmt
        .access
        .apis
        .iter()
        .filter(|a| a.enabled && a.kind == ManagementApiKind::Https)
    {
        rf!(em, "set service https port {}", api.port.unwrap_or(443));
    }
    for h in &mgmt.observability.syslog_hosts {
        let fac = h.facility.as_deref().unwrap_or("all");
        let lvl = h.min_severity.as_deref().unwrap_or("info");
        rf!(
            em,
            "set system syslog host {} facility {fac} level {lvl}",
            h.host
        );
    }
    em.rjqs(&[
        ("set service snmp location", snmp.location.as_deref()),
        ("set service snmp contact", snmp.contact.as_deref()),
    ])?;
    for c in &snmp.communities {
        rf!(
            em,
            "set service snmp community {} authorization {}",
            c.community.reveal(),
            c.access_mode
        );
    }
    for v in &snmp.v3_views {
        rf!(
            em,
            "set service snmp v3 view {} oid {}",
            v.name,
            v.oid_subtree
        );
    }
    for g in &snmp.v3_groups {
        rf!(
            em,
            "set service snmp v3 group {} view {}",
            g.name,
            g.read_view.as_deref().unwrap_or("all")
        );
    }
    for u in &snmp.v3_users {
        let base = format!("set service snmp v3 user {}", u.username);
        rf!(em, "{base} group {}", u.group);
        em.rjq(
            &format!("{base} auth encrypted-password"),
            sec_str(u.auth_secret.as_ref()),
        )?;
        em.rjq(
            &format!("{base} privacy encrypted-password"),
            sec_str(u.priv_secret.as_ref()),
        )?;
    }
    for exp in &mgmt.observability.flow_exporters {
        rf!(
            em,
            "set system sflow server {} port {}",
            exp.destination,
            exp.port.unwrap_or(6343)
        );
    }
    Ok(())
}
