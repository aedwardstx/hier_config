use super::{
    AaaGroupMember, AaaGroupProtocol, FlowExportProtocol, FlowExporterConfig, LineAccessConfig,
    LocalUser, LowerCtx, ManagementApiKind, ManagementConfig, MgmtEmExt, NodeId, RenderError,
    SecretValue, SnmpCommunity, SnmpV3Group, SnmpV3SecurityLevel, SnmpV3User, SnmpV3View, Tree,
    TreeEm, append_auth_priv, kw, kw_parse, kw_s, parse_forti_set, parse_snmp_sec_level, push_kw,
    push_unique, sec_level_str, sec_str, strip_quotes,
};

// ---------------------------------------------------------------------------
// Family 3: Huawei VRP & HP Comware 5
// ---------------------------------------------------------------------------

pub(super) fn lower_vrp_comware_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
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

pub(super) fn emit_vrp_comware_management(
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

pub(super) fn lower_fortios_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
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

pub(super) fn emit_fortios_management(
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

pub(super) fn lower_srl_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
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

pub(super) fn emit_srl_management(
    mgmt: &ManagementConfig,
    em: &mut TreeEm<'_>,
) -> Result<(), RenderError> {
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

pub(super) fn lower_vyos_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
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

pub(super) fn emit_vyos_management(
    mgmt: &ManagementConfig,
    em: &mut TreeEm<'_>,
) -> Result<(), RenderError> {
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
