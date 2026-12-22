use super::cisco_lower::{format_key_clause, format_procurve_source_iface, host_af};
use super::{
    AaaGroupProtocol, FlowExportProtocol, LineAccessConfig, ManagementApiKind, ManagementConfig,
    MgmtEmExt, NtpServerEntry, Platform, RenderError, TreeEm, append_auth_priv, push_kw,
    sec_level_str,
};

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

pub(super) fn emit_cisco_style_management(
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
