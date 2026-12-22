use super::{
    AaaGroupMember, AaaGroupProtocol, AaaLoginMethodList, AaaMethodList, FlowExportProtocol,
    FlowExporterConfig, LineAccessConfig, LocalUser, LowerCtx, ManagementApiConfig,
    ManagementApiKind, NodeId, PkiTrustpoint, SecretValue, SnmpCommunity, SnmpTrapHost,
    SnmpV3Group, SnmpV3User, SnmpV3View, TelemetryDestinationGroup, TelemetrySensorGroup,
    TelemetrySubscription, TlsSslProfile, Tree, ci, has_ci, ieq, is_secret_type_tok, kw, kw_any_s,
    kw_parse, kw_s, parse_aaa_proto, parse_snmp_sec_level, parse_snmpv3_cred, pos_ci, push_unique,
    set_parsed_opt, set_some, strip_any, strip_quotes,
};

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

pub(super) fn format_procurve_source_iface(iface: &str) -> String {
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

pub(super) fn lower_cisco_style_management(tree: &Tree, ctx: &mut LowerCtx<'_>) {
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

pub(super) fn format_key_clause(kw: &str, key_type: Option<&str>, key: &SecretValue) -> String {
    match key_type {
        Some("encrypted-key") => format!("encrypted-key \"{}\"", key.reveal()),
        Some(kt) => format!("{kw} {kt} {}", key.reveal()),
        None => format!("{kw} {}", key.reveal()),
    }
}

pub(super) fn host_af(host: &str) -> &'static str {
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
