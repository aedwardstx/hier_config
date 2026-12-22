use super::{
    AaaGroupMember, AaaGroupProtocol, LowerCtx, ManagementApiKind, ManagementConfig, MgmtEmExt,
    RenderError, SecretValue, SnmpTrapHost, SnmpV3Group, SnmpV3SecurityLevel, SnmpV3View, Tree,
    TreeEm, junos_quote, kw, kw_parse, kw_s, parse_snmp_sec_level, push_kw, push_unique,
    sec_level_str, sec_str, set_parsed_opt, strip_quotes,
};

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

pub(super) fn lower_junos_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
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

pub(super) fn emit_junos_management(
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
