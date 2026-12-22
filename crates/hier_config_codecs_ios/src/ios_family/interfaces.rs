#[allow(clippy::wildcard_imports)]
use super::*;

/// Lowers an interface IPv4/IPv6 ACL binding (`in`/`out` for EOS/NX-OS, `ingress`/`egress` for XR).
pub(crate) fn lower_access_group(
    rest: &str,
    iface: &mut NeutralInterface,
    is_v6: bool,
    dialect: IosDialect,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() != 2 {
        return false;
    }
    let (acl_name, dir) = (tokens[0], tokens[1]);
    let (in_kw, out_kw) = if dialect == IosDialect::CiscoXr {
        ("ingress", "egress")
    } else {
        ("in", "out")
    };
    let slot = if dir == in_kw {
        if is_v6 {
            &mut iface.security_mut().ingress_ipv6_acl
        } else {
            &mut iface.security_mut().ingress_ipv4_acl
        }
    } else if dir == out_kw {
        if is_v6 {
            &mut iface.security_mut().egress_ipv6_acl
        } else {
            &mut iface.security_mut().egress_ipv4_acl
        }
    } else {
        return false;
    };
    *slot = Some(acl_name.to_string());
    true
}

/// Lowers interface-level IS-IS commands for Cisco IOS or Arista EOS.
#[allow(clippy::cognitive_complexity)]
pub(crate) fn lower_interface_isis(
    text: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    fn isis(i: &mut NeutralInterface) -> &mut IsisInterfaceConfig {
        i.protocols_mut()
            .isis
            .get_or_insert_with(IsisInterfaceConfig::default)
    }
    if dialect == IosDialect::CiscoIos {
        if text == "ip router isis" || text == "ipv6 router isis" {
            isis(iface);
            return true;
        }
        if let Some(tag) = text
            .strip_prefix("ip router isis ")
            .or_else(|| text.strip_prefix("ipv6 router isis "))
            .map(str::trim)
            && !tag.is_empty()
            && !tag.contains(char::is_whitespace)
        {
            isis(iface).process_tag = Some(tag.to_string());
            return true;
        }
    } else if let Some(tag) = text.strip_prefix("isis enable ").map(str::trim)
        && !tag.is_empty()
        && !tag.contains(char::is_whitespace)
    {
        isis(iface).process_tag = Some(tag.to_string());
        return true;
    }
    if let Some(lvl_s) = text.strip_prefix("isis circuit-type ")
        && let Some(level) = parse_isis_level(lvl_s.trim())
    {
        isis(iface).level = Some(level);
        return true;
    }
    if let Some(rest) = text.strip_prefix("isis metric ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        match tokens.as_slice() {
            [m_s] if m_s.parse::<u32>().is_ok() => {
                let m = m_s.parse::<u32>().ok();
                let cfg = isis(iface);
                cfg.metric_l1 = m;
                cfg.metric_l2 = m;
                return true;
            }
            [m_s, "level-1"] if m_s.parse::<u32>().is_ok() => {
                isis(iface).metric_l1 = m_s.parse::<u32>().ok();
                return true;
            }
            [m_s, "level-2"] if m_s.parse::<u32>().is_ok() => {
                isis(iface).metric_l2 = m_s.parse::<u32>().ok();
                return true;
            }
            _ => {}
        }
    }
    match text {
        "isis network point-to-point" => {
            isis(iface).network_type = Some(IsisNetworkType::PointToPoint);
            return true;
        }
        "isis network broadcast" => {
            isis(iface).network_type = Some(IsisNetworkType::Broadcast);
            return true;
        }
        "isis passive" => {
            isis(iface).passive = true;
            return true;
        }
        _ => {}
    }
    if dialect == IosDialect::CiscoIos {
        if let Some(key) = text
            .strip_prefix("isis password ")
            .or_else(|| text.strip_prefix("isis authentication key-chain "))
            .map(str::trim)
            && !key.is_empty()
        {
            isis(iface).authentication_key = Some(SecretValue::new(key));
            return true;
        }
    } else if let Some(rest) = text.strip_prefix("isis authentication key ") {
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if let [key] | ["0" | "7", key] = tokens.as_slice() {
            isis(iface).authentication_key = Some(SecretValue::new(*key));
            return true;
        }
    }
    false
}

/// Emits interface-level IS-IS commands for Cisco IOS or Arista EOS.
pub(crate) fn emit_interface_isis(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let Some(cfg) = iface.isis() else {
        return Ok(());
    };
    let is_ios = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, is_ios);
    let enable_line = if is_ios {
        let pfx = if iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty() {
            "ipv6 router isis"
        } else {
            "ip router isis"
        };
        match cfg.process_tag.as_deref() {
            Some(tag) if !tag.is_empty() && tag != DEFAULT_VRF => format!("{pfx} {tag}"),
            _ => pfx.to_string(),
        }
    } else {
        let tag = cfg
            .process_tag
            .as_deref()
            .filter(|t| !t.is_empty())
            .unwrap_or(DEFAULT_VRF);
        format!("isis enable {tag}")
    };
    e.line(parent, &enable_line)?;
    e.opt_fmt(parent, cfg.level, |l| {
        format!("isis circuit-type {}", format_isis_level(l, is_ios))
    })?;
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            e.line(parent, &format!("isis metric {m1}"))?;
        }
        (m1, m2) => {
            e.opt_fmt(parent, m1, |m| format!("isis metric {m} level-1"))?;
            e.opt_fmt(parent, m2, |m| format!("isis metric {m} level-2"))?;
        }
    }
    e.opt_fmt(parent, cfg.network_type, |nt| match nt {
        IsisNetworkType::PointToPoint => "isis network point-to-point".to_string(),
        IsisNetworkType::Broadcast => "isis network broadcast".to_string(),
    })?;
    e.flag(parent, cfg.passive, "isis passive")?;
    e.opt_fmt(parent, cfg.authentication_key.as_ref(), |key| {
        if is_ios {
            format!("isis password {}", key.reveal())
        } else {
            format!("isis authentication key {}", key.reveal())
        }
    })
}

/// Parses `encapsulation dot1q <vlan-id>` and returns `<vlan-id>` in `1..=4094`.
pub(crate) fn parse_dot1q_encap(text: &str) -> Option<u16> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.len() == 3
        && tokens[0].eq_ignore_ascii_case("encapsulation")
        && tokens[1].eq_ignore_ascii_case("dot1q")
    {
        let vlan = tokens[2].parse::<u16>().ok()?;
        if (1..=4094).contains(&vlan) {
            return Some(vlan);
        }
    }
    None
}

/// Shared block-style BGP neighbor/peer-group AF leaf matcher for NX-OS and IOS-XR.
macro_rules! lower_block_bgp_peer_af_common {
    ($peer:expr, $toks:expr) => {
        match $toks {
            ["next-hop-self"] => {
                $peer.next_hop_self = true;
                Some(true)
            }
            ["route-reflector-client"] => {
                $peer.route_reflector_client = true;
                Some(true)
            }
            ["soft-reconfiguration", "inbound"] => {
                $peer.soft_reconfiguration_inbound = true;
                Some(true)
            }
            ["soft-reconfiguration", "inbound", "always"] => {
                $peer.soft_reconfiguration_inbound = true;
                $peer.soft_reconfiguration_inbound_always = true;
                Some(true)
            }
            ["default-originate"] => {
                $peer.default_originate = true;
                Some(true)
            }
            ["allowas-in"] => {
                $peer.allowas_in = Some(3);
                Some(true)
            }
            ["allowas-in", c_s] => Some(c_s.parse::<u8>().is_ok_and(|c| {
                $peer.allowas_in = Some(c);
                true
            })),
            ["as-override"] => {
                $peer.as_override = true;
                Some(true)
            }
            ["maximum-prefix", rest @ ..] => Some(
                $crate::ios_family::parse_bgp_maximum_prefix(rest).is_some_and(|mp| {
                    $peer.maximum_prefix = Some(mp);
                    true
                }),
            ),
            ["extended-nexthop-encoding" | "extended-nexthop"]
            | ["capability", "extended-nexthop"] => {
                $peer.extended_nexthop = true;
                Some(true)
            }
            ["weight", w_s] => Some(w_s.parse::<u32>().is_ok_and(|w| {
                $peer.weight = Some(w);
                true
            })),
            _ => None,
        }
    };
}
pub(crate) use lower_block_bgp_peer_af_common;

/// Parses `channel-group <id> mode ...` and returns `<id>`.
pub(crate) fn parse_channel_group(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("channel-group ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() == 1 || (tokens.len() >= 3 && tokens[1] == "mode") {
        tokens[0].parse::<u32>().ok()
    } else {
        None
    }
}

/// Lowers interface L2 switchport, LAG, PBR, and ACL binding lines for IOS, EOS, or NX-OS.
pub(crate) fn lower_interface_l2_and_acl_leaf(
    text: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    let is_ios = dialect == IosDialect::CiscoIos;
    match text {
        "no switchport" => {
            iface.l2_mut().mode = Some(SwitchportMode::Routed);
            return true;
        }
        "switchport mode access" => {
            iface.l2_mut().mode = Some(SwitchportMode::Access);
            return true;
        }
        "switchport mode trunk" => {
            iface.l2_mut().mode = Some(SwitchportMode::Trunk);
            return true;
        }
        "switchport mode dot1q-tunnel" => {
            iface.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
            return true;
        }
        _ => {}
    }
    for (pfx, is_access) in [
        ("switchport access vlan ", true),
        ("switchport trunk native vlan ", false),
    ] {
        if let Some(rest) = text.strip_prefix(pfx) {
            if let Ok(vid) = rest.trim().parse::<u16>()
                && (!is_ios || (1..=4094).contains(&vid))
            {
                if is_access {
                    iface.l2_mut().access_vlan = Some(vid);
                } else {
                    iface.l2_mut().native_vlan = Some(vid);
                }
                return true;
            }
            return false;
        }
    }
    if let Some(rest) = text.strip_prefix("switchport trunk allowed vlan ") {
        let raw_list = rest.strip_prefix("add ").unwrap_or(rest).trim();
        if let Some(vlans) = parse_vlan_list(raw_list) {
            for vid in vlans {
                iface.l2_mut().allowed_vlans.insert(vid);
            }
            return true;
        }
        return false;
    }
    if let Some(group_id) = parse_channel_group(text) {
        let bundle_prefix = match dialect {
            IosDialect::CiscoIos => "Port-channel",
            IosDialect::AristaEos => "Port-Channel",
            _ => "port-channel",
        };
        iface.set_bundle_id(format!("{bundle_prefix}{group_id}"));
        return true;
    }
    if matches!(dialect, IosDialect::AristaEos | IosDialect::CiscoIos)
        && lower_interface_pbr_leaf(text, iface)
    {
        return true;
    }
    if let Some(rest) = text.strip_prefix("ip access-group ") {
        return lower_access_group(rest, iface, false, dialect);
    }
    let v6_rest = match dialect {
        IosDialect::CiscoIos => text.strip_prefix("ipv6 traffic-filter "),
        IosDialect::CiscoNxos => text
            .strip_prefix("ipv6 traffic-filter ")
            .or_else(|| text.strip_prefix("ipv6 access-group ")),
        _ => text.strip_prefix("ipv6 access-group "),
    };
    v6_rest.is_some_and(|rest| lower_access_group(rest, iface, true, dialect))
}

#[allow(clippy::too_many_lines)]
pub(crate) fn lower_interface_l3_leaf(
    text: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    if let Some(desc) = text.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    match text {
        "no snmp trap link-status" => {
            iface.protocols_mut().snmp_trap_link_status = Some(false);
            return true;
        }
        "snmp trap link-status" => {
            iface.protocols_mut().snmp_trap_link_status = Some(true);
            return true;
        }
        "shutdown" => {
            iface.enabled = Some(false);
            return true;
        }
        "no shutdown" => {
            iface.enabled = None;
            return true;
        }
        _ => {}
    }
    if lower_ios_urpf_line(text, iface) {
        return true;
    }
    let vrf_rest = if dialect == IosDialect::CiscoNxos {
        text.strip_prefix("vrf member ")
    } else {
        text.strip_prefix("vrf forwarding ")
            .or_else(|| text.strip_prefix("vrf "))
    };
    if let Some(vrf_name) = vrf_rest.map(str::trim) {
        if !vrf_name.is_empty() && !vrf_name.contains(char::is_whitespace) {
            iface.l3_mut().vrf = Some(vrf_name.to_string());
            return true;
        }
        return false;
    }
    if let Some(mtu) = strip_parse::<u32>(text, "mtu ") {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some(rest) = text.strip_prefix("ip address ") {
        if dialect == IosDialect::AristaEos
            && let Some(donor) = rest.strip_prefix("unnumbered ").map(str::trim)
            && !donor.is_empty()
        {
            iface.l3_mut().unnumbered_donor = Some(canonicalize_eos_interface_name(donor));
            return true;
        }
        let effective = if dialect == IosDialect::AristaEos {
            rest.strip_prefix("virtual ").unwrap_or(rest).trim()
        } else {
            rest
        };
        let tokens: Vec<&str> = effective.split_whitespace().collect();
        let parsed = match tokens.as_slice() {
            [cidr] | [cidr, "secondary"] => cidr.parse::<Ipv4Prefix>().ok(),
            [ip_s, mask_s] | [ip_s, mask_s, "secondary"] if dialect == IosDialect::AristaEos => {
                let (ip, mask) = (
                    ip_s.parse::<Ipv4Addr>().ok(),
                    mask_s.parse::<Ipv4Addr>().ok(),
                );
                ip.zip(mask).and_then(|(i, m)| {
                    mask_to_prefix_len(m).and_then(|l| Ipv4Prefix::new(i, l).ok())
                })
            }
            _ => None,
        };
        if let Some(prefix) = parsed {
            iface.l3_mut().ipv4_addresses.push(prefix);
            return true;
        }
        return false;
    }
    if dialect == IosDialect::AristaEos {
        if let Some(donor) = text.strip_prefix("ip unnumbered ").map(str::trim)
            && !donor.is_empty()
        {
            iface.l3_mut().unnumbered_donor = Some(canonicalize_eos_interface_name(donor));
            return true;
        }
        if text == "ipv6 enable" {
            iface.l3_mut().ipv4_forwarding_enabled = true;
            return true;
        }
        if let Some(tok) = text
            .strip_prefix("ip virtual-router address ")
            .map(str::trim)
        {
            let prefix = tok.parse::<Ipv4Prefix>().ok().or_else(|| {
                let ip = tok.parse::<Ipv4Addr>().ok()?;
                let len = iface
                    .ipv4_addresses()
                    .first()
                    .map_or(32, |p| p.prefix_len());
                Ipv4Prefix::new(ip, len).ok()
            });
            if let Some(p) = prefix {
                iface.l3_mut().ipv4_addresses.push(p);
                return true;
            }
            return false;
        }
    } else if text == "ip forward" {
        iface.l3_mut().ipv4_forwarding_enabled = true;
        return true;
    }
    if let Some(rest) = text.strip_prefix("ipv6 address ") {
        let effective = if dialect == IosDialect::AristaEos {
            rest.strip_prefix("virtual ").unwrap_or(rest).trim()
        } else {
            rest
        };
        if let Ok(prefix) = effective.trim().parse::<Ipv6Prefix>() {
            iface.l3_mut().ipv6_addresses.push(prefix);
            return true;
        }
    }
    false
}

/// Emits interface switchport L2 properties and `channel-group` membership across IOS, EOS, and NX-OS.
pub(crate) fn emit_interface_switchport_and_bundle(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    is_subinterface: bool,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let dedup = dialect == IosDialect::CiscoIos;
    let mut e = Emitter::new(tree, dedup);
    if let Some(mode) = iface.switchport_mode() {
        e.line(
            parent,
            match mode {
                SwitchportMode::Access => "switchport mode access",
                SwitchportMode::Trunk => "switchport mode trunk",
                SwitchportMode::Routed => "no switchport",
                SwitchportMode::Dot1qTunnel => "switchport mode dot1q-tunnel",
            },
        )?;
    }
    e.opt(parent, iface.access_vlan(), "switchport access vlan")?;
    if !is_subinterface {
        e.opt(parent, iface.native_vlan(), "switchport trunk native vlan")?;
    }
    e.opt_fmt(parent, iface.allowed_vlans(), |allowed| {
        format!(
            "switchport trunk allowed vlan {}",
            format_vlan_ranges(&allowed.to_btree_set())
        )
    })?;
    if let Some(bundle) = iface.bundle_id() {
        let group_num = if dedup {
            Some(
                bundle
                    .find(|c: char| c.is_ascii_digit())
                    .map_or(bundle, |idx| &bundle[idx..]),
            )
        } else {
            let idx = bundle
                .rfind(|c: char| !c.is_ascii_digit())
                .map_or(0, |i| i + 1);
            let digits = &bundle[idx..];
            (!digits.is_empty()).then_some(digits)
        };
        e.opt_fmt(parent, group_num, |num| {
            format!("channel-group {num} mode active")
        })?;
    }
    Ok(())
}

/// Emits interface L3 addresses, ACLs, PBR, uRPF, SNMP link-status, and shutdown for EOS or NX-OS.
pub(crate) fn emit_interface_l3_and_acls(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, false);
    for (idx, addr) in iface.ipv4_addresses().iter().enumerate() {
        let suffix = if idx == 0 { "" } else { " secondary" };
        e.line(parent, &format!("ip address {addr}{suffix}"))?;
    }
    for addr in iface.ipv6_addresses() {
        e.line(parent, &format!("ipv6 address {addr}"))?;
    }
    e.flag(
        parent,
        dialect == IosDialect::CiscoNxos && iface.ipv4_forwarding_enabled(),
        "ip forward",
    )?;
    e.opt_fmt(parent, iface.ingress_ipv4_acl(), |a| {
        format!("ip access-group {a} in")
    })?;
    e.opt_fmt(parent, iface.egress_ipv4_acl(), |a| {
        format!("ip access-group {a} out")
    })?;
    let v6_kw = if dialect == IosDialect::CiscoNxos {
        "ipv6 traffic-filter"
    } else {
        "ipv6 access-group"
    };
    e.opt_fmt(parent, iface.ingress_ipv6_acl(), |a| {
        format!("{v6_kw} {a} in")
    })?;
    if dialect == IosDialect::CiscoNxos {
        e.opt_str(parent, iface.pbr_policy(), "ip policy route-map")?;
        e.opt_str(parent, iface.ipv6_pbr_policy(), "ipv6 policy route-map")?;
    }
    e.opt_fmt(parent, iface.egress_ipv6_acl(), |a| {
        format!("{v6_kw} {a} out")
    })?;
    if dialect == IosDialect::AristaEos {
        e.opt_str(parent, iface.pbr_policy(), "ip policy route-map")?;
        e.opt_str(parent, iface.ipv6_pbr_policy(), "ipv6 policy route-map")?;
    }
    emit_ios_urpf_line(e.tree, parent, iface, false)?;
    if let Some(enabled) = iface.snmp_trap_link_status() {
        e.line(
            parent,
            if enabled {
                "snmp trap link-status"
            } else {
                "no snmp trap link-status"
            },
        )?;
    }
    e.flag(parent, !iface.is_enabled(), "shutdown")
}

/// Reconciles EVPN L3 VNI route-distinguisher and route-targets with VRF definitions for EOS or NX-OS.
pub(crate) fn reconcile_evpn_vxlan(model: &mut NeutralConfig, dialect: IosDialect) {
    let Some(overlays) = model.overlays.as_deref_mut() else {
        return;
    };
    for cfg in overlays.vxlan_vnis.values_mut() {
        if let Some(src) = cfg.source_interface.as_deref() {
            cfg.source_interface = Some(if dialect == IosDialect::AristaEos {
                canonicalize_eos_interface_name(src)
            } else {
                canonicalize_nxos_interface_name(src)
            });
        }
        if cfg.is_l3
            && let Some(vrf_name) = cfg.vrf.as_deref()
            && let Some(vrf) = model.vrfs.get(vrf_name)
        {
            if cfg.route_distinguisher.is_none() {
                cfg.route_distinguisher.clone_from(&vrf.route_distinguisher);
            }
            cfg.import_rts
                .extend(vrf.import_route_targets.iter().cloned());
            cfg.export_rts
                .extend(vrf.export_route_targets.iter().cloned());
        }
    }
}

// ---------------------------------------------------------------------------
// Shared BGP process child lowering (IOS / EOS)
// ---------------------------------------------------------------------------

/// Lowers uRPF interface lines for IOS / EOS / NX-OS (`ip|ipv6`) or IOS-XR (`ipv4|ipv6`).
pub(crate) fn lower_urpf_line(
    trimmed: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    let v4_kw = if dialect == IosDialect::CiscoXr {
        "ipv4"
    } else {
        "ip"
    };
    let toks: Vec<&str> = trimmed.split_whitespace().collect();
    match toks.as_slice() {
        ["no", af, "verify", "unicast", ..] if *af == v4_kw || *af == "ipv6" => {
            iface.l3_mut().urpf_mode = Some(UrpfMode::Disabled);
            iface.l3_mut().urpf_allow_default = false;
            true
        }
        [af, "verify", "unicast", "reverse-path"]
            if dialect != IosDialect::CiscoXr && (*af == v4_kw || *af == "ipv6") =>
        {
            iface.l3_mut().urpf_mode = Some(UrpfMode::Strict);
            iface.l3_mut().urpf_allow_default = false;
            true
        }
        [
            af,
            "verify",
            "unicast",
            "source",
            "reachable-via",
            via @ ("rx" | "any"),
            rest @ ..,
        ] if *af == v4_kw || *af == "ipv6" => {
            if !rest.iter().all(|&t| t == "allow-default") {
                return false;
            }
            iface.l3_mut().urpf_mode = Some(if *via == "rx" {
                UrpfMode::Strict
            } else {
                UrpfMode::Loose
            });
            iface.l3_mut().urpf_allow_default = rest.contains(&"allow-default");
            true
        }
        _ => false,
    }
}

/// Emits uRPF interface lines for IOS / EOS / NX-OS (`ip|ipv6`) or IOS-XR (`ipv4|ipv6`).
pub(crate) fn emit_urpf_line(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    dialect: IosDialect,
    dedup: bool,
) -> Result<(), RenderError> {
    let Some(mode) = iface.urpf_mode() else {
        return Ok(());
    };
    let af = if iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty() {
        "ipv6"
    } else if dialect == IosDialect::CiscoXr {
        "ipv4"
    } else {
        "ip"
    };
    let allow_def = if iface.urpf_allow_default() {
        " allow-default"
    } else {
        ""
    };
    let via = match mode {
        UrpfMode::Strict => "rx",
        UrpfMode::Loose => "any",
        UrpfMode::Disabled => return Ok(()),
    };
    add_line(
        tree,
        iface_id,
        &format!("{af} verify unicast source reachable-via {via}{allow_def}"),
        dedup,
    )?;
    Ok(())
}

/// Lowers interface-level service lines (DHCP relay/helper, redirects, speed, `QoS`, etc.)
/// across Cisco IOS, Cisco NX-OS, and Arista EOS.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(crate) fn lower_interface_services_leaf(
    text: &str,
    iface: &mut NeutralInterface,
    dialect: IosDialect,
) -> bool {
    let push_helper =
        |intf: &mut NeutralInterface, address: IpAddr, source_interface: Option<String>| {
            let helper = hier_config_ir::DhcpHelperAddress {
                address,
                source_interface,
                vrf: None,
            };
            let helpers = &mut intf.services_mut().dhcp_helpers;
            if !helpers.contains(&helper) {
                helpers.push(helper);
            }
        };
    match dialect {
        IosDialect::CiscoIos => {
            if let Some(vlan) = strip_parse::<u16>(text, "switchport voice vlan ")
                && (1..=4094).contains(&vlan)
            {
                iface.services_mut().voice_vlan = Some(vlan);
                return true;
            }
            if let Some(ip) = strip_parse::<IpAddr>(text, "ip helper-address ") {
                push_helper(iface, ip, None);
                return true;
            }
            if let Some(m) = text.strip_prefix("udld port ").map(str::trim)
                && !m.is_empty()
            {
                iface.services_mut().udld_mode = Some(m.to_string());
                return true;
            }
            if let Some(name) = text.strip_prefix("service-policy input ").map(str::trim)
                && !name.is_empty()
            {
                iface.services_mut().service_policy_in = Some(name.to_string());
                return true;
            }
            if let Some(name) = text.strip_prefix("service-policy output ").map(str::trim)
                && !name.is_empty()
            {
                iface.services_mut().service_policy_out = Some(name.to_string());
                return true;
            }
        }
        IosDialect::CiscoNxos => {
            if let Some(ip) = strip_parse::<IpAddr>(text, "ip dhcp relay address ") {
                push_helper(iface, ip, None);
                return true;
            }
            if text.starts_with("ip flow monitor ") {
                let list = &mut iface.services_mut().flow_monitors;
                if !list.iter().any(|x| x == text) {
                    list.push(text.to_string());
                }
                return true;
            }
            if let Some(rest) = text.strip_prefix("switchport description ") {
                iface.services_mut().switchport_description = Some(rest.trim().to_string());
                return true;
            }
        }
        IosDialect::AristaEos => {
            if let Some(rest) = text.strip_prefix("ip helper-address ") {
                let tokens: Vec<&str> = rest.split_whitespace().collect();
                if let Some(ip) = tokens.first().and_then(|s| s.parse::<IpAddr>().ok()) {
                    let src = (tokens.len() >= 3
                        && tokens[1].eq_ignore_ascii_case("source-interface"))
                    .then(|| tokens[2].to_string());
                    push_helper(iface, ip, src);
                    return true;
                }
            }
            if let Some(v) = match text {
                "sflow enable" => Some(true),
                "no sflow enable" => Some(false),
                _ => None,
            } {
                iface.services_mut().sflow_enabled = Some(v);
                return true;
            }
            if let Some(rest) = text.strip_prefix("port-channel lacp fallback ") {
                if let Some(secs) = strip_parse::<u32>(rest, "timeout ") {
                    iface.services_mut().lacp_fallback_timeout = Some(secs);
                    return true;
                }
                let mode = rest.trim();
                if matches!(mode, "individual" | "static") {
                    iface.services_mut().lacp_fallback_mode = Some(mode.to_string());
                    return true;
                }
            }
            if let Some(rest) = text.strip_prefix("storm-control ") {
                let tokens: Vec<&str> = rest.split_whitespace().collect();
                if tokens.len() >= 3 && tokens[1] == "level" {
                    iface
                        .services_mut()
                        .storm_control
                        .insert(tokens[0].to_string(), tokens[2..].join(" "));
                    return true;
                }
            }
        }
        _ => {}
    }
    if matches!(dialect, IosDialect::CiscoIos | IosDialect::CiscoNxos) {
        if text == "no ip redirects" {
            iface.services_mut().ip_redirects = Some(false);
            return true;
        }
        if text == "no ipv6 redirects" {
            iface.services_mut().ipv6_redirects = Some(false);
            return true;
        }
    }
    if matches!(dialect, IosDialect::CiscoNxos | IosDialect::AristaEos)
        && let Some(val) = text.strip_prefix("speed ").map(str::trim)
        && !val.is_empty()
    {
        iface.services_mut().speed = Some(val.to_string());
        return true;
    }
    false
}
