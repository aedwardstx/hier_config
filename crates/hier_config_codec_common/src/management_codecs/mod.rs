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

mod cisco_emit;
mod cisco_lower;
mod junos;
mod other_platforms;

use cisco_emit::emit_cisco_style_management;
use cisco_lower::lower_cisco_style_management;
use junos::{emit_junos_management, lower_junos_management};
use other_platforms::{
    emit_fortios_management, emit_srl_management, emit_vrp_comware_management,
    emit_vyos_management, lower_fortios_management, lower_srl_management,
    lower_vrp_comware_management, lower_vyos_management,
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
