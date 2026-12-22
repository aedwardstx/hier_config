use super::*;

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

pub(super) fn emit_secrets(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(secrets) = model.secrets.as_deref() else {
        return Ok(());
    };
    let mut e = ios_family::Emitter::new(tree, true);
    let root = e.tree.root;
    for (key, value) in secrets {
        if key == "enable_secret" {
            e.line(root, &format!("enable secret {}", value.reveal()))?;
        } else if let Some((user, kind)) = key
            .strip_prefix("username:")
            .and_then(|r| r.split_once(':'))
            .filter(|(_, k)| matches!(*k, "secret" | "password"))
        {
            e.line(root, &format!("username {user} {kind} {}", value.reveal()))?;
        }
    }
    Ok(())
}

pub(super) fn emit_acl_lines_with_remarks<L>(
    e: &mut ios_family::Emitter<'_>,
    header: &str,
    remark_prefix: &str,
    lines: &[L],
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
    mut format_line: impl FnMut(usize, &L) -> String,
) -> Result<(), RenderError> {
    let acl_id = e.line(e.tree.root, header)?;
    let remarks = collect_acl_remarks(vendor_ext, remark_prefix);
    let mut r_idx = 0;
    for (idx, line) in lines.iter().enumerate() {
        while r_idx < remarks.len() && remarks[r_idx].0 <= idx {
            e.line(acl_id, remarks[r_idx].1)?;
            r_idx += 1;
        }
        e.line(acl_id, &format_line(idx, line))?;
    }
    for &(_, remark) in &remarks[r_idx..] {
        e.line(acl_id, remark)?;
    }
    Ok(())
}

pub(super) fn emit_ipv4_acls(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, true);
    for acl in model.ipv4_acls_or_empty().values() {
        emit_acl_lines_with_remarks(
            &mut e,
            &format!("ip access-list extended {}", acl.name),
            &format!("acl_v4_remark:{}:", acl.name),
            &acl.lines,
            vendor_ext,
            |idx, line| {
                let default_seq = u32::try_from(idx + 1)
                    .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                    .saturating_mul(ACL_SEQ_STEP);
                format_ipv4_acl_line(line, default_seq)
            },
        )?;
    }
    Ok(())
}

pub(super) fn emit_ipv6_acls(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, true);
    for acl in model.ipv6_acls_or_empty().values() {
        emit_acl_lines_with_remarks(
            &mut e,
            &format!("ipv6 access-list {}", acl.name),
            &format!("acl_v6_remark:{}:", acl.name),
            &acl.lines,
            vendor_ext,
            |_, line| format_ipv6_acl_line(line),
        )?;
    }
    Ok(())
}

pub(super) fn emit_interfaces(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let canonical_name = canonicalize_interface_name(&iface.name);
        let is_subinterface = canonical_name.contains('.');
        let mut e = ios_family::Emitter::new(tree, true);
        let iface_id = e.line(e.tree.root, &format!("interface {canonical_name}"))?;
        e.opt_str(iface_id, iface.description.as_deref(), "description")?;
        e.opt(iface_id, iface.mtu, "mtu")?;
        if is_subinterface {
            e.opt(iface_id, iface.native_vlan(), "encapsulation dot1Q")?;
        }
        e.opt_str(iface_id, iface.vrf(), "vrf forwarding")?;
        for (idx, prefix) in iface.ipv4_addresses().iter().enumerate() {
            let suffix = if idx == 0 { "" } else { " secondary" };
            e.line(
                iface_id,
                &format!("ip address {} {}{suffix}", prefix.addr(), prefix.mask()),
            )?;
        }
        for prefix in iface.ipv6_addresses() {
            e.line(iface_id, &format!("ipv6 address {prefix}"))?;
        }
        emit_interface_l2_and_acl(e.tree, iface_id, iface, is_subinterface)?;
        crate::firewall_codecs::emit_ios_interface_zone_member(
            e.tree,
            iface_id,
            &canonical_name,
            model,
        )?;
        for ospf in &model.routing.ospf_processes {
            if let Some(&area) = ospf.interface_areas.get(&canonical_name) {
                ios_family::add_line_t(
                    e.tree,
                    iface_id,
                    &format!("ip ospf {} area {area}", ospf.process_id),
                )?;
            }
            if let Some(&cost) = ospf.interface_costs.get(&canonical_name) {
                ios_family::add_line_t(e.tree, iface_id, &format!("ip ospf cost {cost}"))?;
            }
        }
        crate::ospf_vrf_codecs::emit_ios_eos_interface_ospf_network_type(
            e.tree,
            iface_id,
            &canonical_name,
            iface.vrf().unwrap_or(DEFAULT_VRF),
            model,
            true,
        )?;
        ios_family::emit_interface_isis(e.tree, iface_id, iface, IosDialect::CiscoIos)?;
        crate::ospf_vrf_codecs::emit_ios_eos_interface_bfd(e.tree, iface_id, iface, true)?;
        crate::eigrp_rip_codecs::emit_interface_eigrp_metrics(e.tree, iface_id, iface, true)?;
        crate::ipv6_routing_codecs::emit_ios_eos_interface_ospfv3(e.tree, iface_id, iface, true)?;
        emit_vlan_rewrite_line(e.tree, iface_id, iface, true)?;
        emit_fhrp_lines(e.tree, iface_id, iface, false)?;
        emit_tunnel_lines(e.tree, iface_id, iface)?;
        emit_stp_interface_lines(e.tree, iface_id, iface)?;
        emit_ios_nac_interface_lines(e.tree, iface_id, iface)?;
        emit_ios_interface_security_and_state(
            e.tree,
            iface_id,
            &canonical_name,
            iface,
            vendor_ext,
        )?;
    }
    Ok(())
}

pub(super) fn emit_ios_interface_security_and_state(
    tree: &mut Tree,
    iface_id: NodeId,
    canonical_name: &str,
    iface: &NeutralInterface,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, true);
    e.flag(iface_id, iface.local_proxy_arp(), "ip local-proxy-arp")?;
    emit_ios_urpf_line(e.tree, iface_id, iface, true)?;
    e.opt_fmt(
        iface_id,
        vendor_ext.and_then(|ve| ve.data().interface_cbac_in.get(canonical_name)),
        |c| format!("ip inspect {c} in"),
    )?;
    e.opt_fmt(
        iface_id,
        vendor_ext.and_then(|ve| ve.data().interface_cbac_out.get(canonical_name)),
        |c| format!("ip inspect {c} out"),
    )?;
    if let Some(enabled) = iface.snmp_trap_link_status() {
        e.line(
            iface_id,
            if enabled {
                "snmp trap link-status"
            } else {
                "no snmp trap link-status"
            },
        )?;
    }
    e.flag(iface_id, !iface.is_enabled(), "shutdown")
}

pub(super) fn emit_interface_l2_and_acl(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    is_subinterface: bool,
) -> Result<(), RenderError> {
    ios_family::emit_interface_switchport_and_bundle(
        tree,
        iface_id,
        iface,
        is_subinterface,
        IosDialect::CiscoIos,
    )?;
    let mut e = ios_family::Emitter::new(tree, true);
    e.opt_fmt(iface_id, iface.ingress_ipv4_acl(), |a| {
        format!("ip access-group {a} in")
    })?;
    e.opt_fmt(iface_id, iface.egress_ipv4_acl(), |a| {
        format!("ip access-group {a} out")
    })?;
    e.opt_fmt(iface_id, iface.ingress_ipv6_acl(), |a| {
        format!("ipv6 traffic-filter {a} in")
    })?;
    e.opt_fmt(iface_id, iface.egress_ipv6_acl(), |a| {
        format!("ipv6 traffic-filter {a} out")
    })?;
    if let Some(svc) = iface.services() {
        e.opt(iface_id, svc.voice_vlan, "switchport voice vlan")?;
        for helper in &svc.dhcp_helpers {
            e.line(iface_id, &format!("ip helper-address {}", helper.address))?;
        }
        e.opt_str(iface_id, svc.udld_mode.as_deref(), "udld port")?;
        e.flags(
            iface_id,
            &[
                (svc.ip_redirects == Some(false), "no ip redirects"),
                (svc.ipv6_redirects == Some(false), "no ipv6 redirects"),
            ],
        )?;
        e.opt_str(
            iface_id,
            svc.service_policy_in.as_deref(),
            "service-policy input",
        )?;
        e.opt_str(
            iface_id,
            svc.service_policy_out.as_deref(),
            "service-policy output",
        )?;
    }
    e.opt_str(iface_id, iface.pbr_policy(), "ip policy route-map")?;
    e.opt_str(iface_id, iface.ipv6_pbr_policy(), "ipv6 policy route-map")
}

pub(super) fn emit_static_routes(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    for route in &model.routing.static_routes {
        let base = format_static_route(route)?;
        let line = match vendor_ext.and_then(|ve| {
            ve.data()
                .extra_attributes
                .get(&format!("static_route_name:{base}"))
        }) {
            Some(name) => format!("{base} name {name}"),
            None => base,
        };
        tree.add_child(tree.root, &line, true, true)?;
    }
    Ok(())
}

pub(super) fn emit_ios_eigrp_extras(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in &model.routing.eigrp_processes {
        if proc.default_metric.is_none() && proc.redistribute_eigrp.is_empty() {
            continue;
        }
        let parent_id = crate::eigrp_rip_codecs::emit_eigrp_parent_node(tree, proc, true)?;
        if let Some(m) = proc.default_metric {
            ios_family::add_line_t(
                tree,
                parent_id,
                &format!(
                    "default-metric {} {} {} {} {}",
                    m.bandwidth_kbps, m.delay_tens_usec, m.reliability, m.load, m.mtu
                ),
            )?;
        }
        for (&src_asn, entry) in &proc.redistribute_eigrp {
            let mut line = format!("redistribute eigrp {src_asn}");
            if let Some(m) = entry.metric {
                let _ = write!(
                    line,
                    " metric {} {} {} {} {}",
                    m.bandwidth_kbps, m.delay_tens_usec, m.reliability, m.load, m.mtu
                );
            }
            if let Some(rm) = &entry.route_map {
                let _ = write!(line, " route-map {rm}");
            }
            ios_family::add_line_t(tree, parent_id, &line)?;
        }
    }
    Ok(())
}

pub(super) fn emit_bgp_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let mut by_as: BTreeMap<u32, Vec<&BgpProcess>> = BTreeMap::new();
    for proc in &model.routing.bgp_processes {
        by_as.entry(proc.local_as).or_default().push(proc);
    }

    let default_ospf_id = model
        .routing
        .ospf_processes
        .first()
        .map_or("1", |p| p.process_id.as_str());

    for (local_as, procs) in by_as {
        let bgp_id = tree.add_child(tree.root, &format!("router bgp {local_as}"), true, true)?;
        for proc in procs {
            let parent_id = if proc.vrf == DEFAULT_VRF {
                bgp_id
            } else {
                tree.add_child(
                    bgp_id,
                    &format!("address-family ipv4 vrf {}", proc.vrf),
                    true,
                    true,
                )?
            };
            let default_eigrp_asn = model
                .routing
                .eigrp_processes
                .iter()
                .find(|p| p.vrf == proc.vrf)
                .or_else(|| model.routing.eigrp_processes.first())
                .map_or(1, |p| p.asn);
            emit_bgp_process_body(tree, parent_id, proc, default_ospf_id, default_eigrp_asn)?;
        }
    }
    Ok(())
}

pub(super) fn emit_bgp_process_body(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    default_ospf_id: &str,
    default_eigrp_asn: u32,
) -> Result<(), RenderError> {
    ios_family::emit_bgp_process_knobs(tree, parent_id, proc, IosDialect::CiscoIos)?;
    for pg in proc.peer_groups.values() {
        ios_family::emit_bgp_peer_group(tree, parent_id, pg, IosDialect::CiscoIos)?;
    }
    for nbr in proc.neighbors.values() {
        let pg = nbr
            .peer_group
            .as_deref()
            .and_then(|name| proc.peer_groups.get(name));
        ios_family::emit_bgp_neighbor(tree, parent_id, nbr, pg, IosDialect::CiscoIos)?;
    }
    ios_family::emit_bgp_networks(tree, parent_id, proc, IosDialect::CiscoIos)?;
    ios_family::emit_bgp_aggregates(tree, parent_id, proc, IosDialect::CiscoIos)?;
    ios_family::emit_bgp_maximum_paths(tree, parent_id, proc, IosDialect::CiscoIos)?;
    ios_family::emit_bgp_redistributions(
        tree,
        parent_id,
        proc,
        IosDialect::CiscoIos,
        Some(default_ospf_id),
        Some(default_eigrp_asn),
    )?;
    crate::ipv6_routing_codecs::emit_ios_eos_bgp_ipv6_af(tree, parent_id, proc, true, true)
}

pub(super) fn emit_isis_af_items(
    e: &mut ios_family::Emitter<'_>,
    parent_id: NodeId,
    proc: &IsisProcess,
    ipv6: bool,
) -> Result<(), RenderError> {
    for summary in &proc.summary_addresses {
        let base = match (ipv6, summary.prefix) {
            (false, IpPrefix::V4(v4)) => format!("summary-address {} {}", v4.addr(), v4.mask()),
            (true, IpPrefix::V6(v6)) => format!("summary-prefix {v6}"),
            _ => continue,
        };
        let line = if summary.level == IsisLevel::Level2 {
            base
        } else {
            format!(
                "{base} {}",
                ios_family::format_isis_level(summary.level, true)
            )
        };
        e.line(parent_id, &line)?;
    }
    if !ipv6 {
        let has_rule = |proto| {
            proc.redistributions
                .iter()
                .any(|r| r.address_family != IsisAddressFamily::Ipv6 && r.protocol == proto)
        };
        e.flags(
            parent_id,
            &[
                (
                    proc.redistribute_connected && !has_rule(IsisRedistributeProtocol::Connected),
                    "redistribute connected",
                ),
                (
                    proc.redistribute_static && !has_rule(IsisRedistributeProtocol::Static),
                    "redistribute static",
                ),
            ],
        )?;
    }
    for rule in &proc.redistributions {
        if (rule.address_family == IsisAddressFamily::Ipv6) == ipv6 {
            e.line(parent_id, &format_ios_isis_redist_rule(rule))?;
        }
    }
    for leak in &proc.l2_to_l1_leaks {
        if (leak.address_family == IsisAddressFamily::Ipv6) == ipv6 {
            e.line(parent_id, &format_ios_isis_leak(leak, ipv6))?;
        }
    }
    Ok(())
}

pub(super) fn emit_isis_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, true);
    for proc in &model.routing.isis_processes {
        let header = if proc.tag.is_empty() || proc.tag == DEFAULT_VRF {
            "router isis".to_string()
        } else {
            format!("router isis {}", proc.tag)
        };
        let isis_id = e.line(e.tree.root, &header)?;
        if proc.vrf != DEFAULT_VRF {
            e.line(isis_id, &format!("vrf {}", proc.vrf))?;
        }
        e.opt(isis_id, proc.net_address.as_ref(), "net")?;
        if proc.level != IsisLevel::Level1_2 {
            e.line(
                isis_id,
                &format!(
                    "is-type {}",
                    ios_family::format_isis_level(proc.level, true)
                ),
            )?;
        }
        if proc.metric_style != IsisMetricStyle::Wide {
            e.line(
                isis_id,
                &format!("metric-style {}", proc.metric_style.as_str()),
            )?;
        }
        e.flag(
            isis_id,
            proc.passive_interface_default,
            "passive-interface default",
        )?;
        for iface in &proc.passive_interfaces {
            e.line(isis_id, &format!("passive-interface {iface}"))?;
        }
        for iface in &proc.active_interfaces {
            e.line(isis_id, &format!("no passive-interface {iface}"))?;
        }
        emit_isis_af_items(&mut e, isis_id, proc, false)?;
        let has_v6 = proc.ipv6_enabled
            || proc.ipv6_multi_topology
            || proc
                .summary_addresses
                .iter()
                .any(|s| matches!(s.prefix, IpPrefix::V6(_)))
            || proc
                .redistributions
                .iter()
                .any(|r| r.address_family == IsisAddressFamily::Ipv6)
            || proc
                .l2_to_l1_leaks
                .iter()
                .any(|l| l.address_family == IsisAddressFamily::Ipv6);
        if has_v6 {
            let af_id = e.line(isis_id, "address-family ipv6")?;
            e.flag(af_id, proc.ipv6_multi_topology, "multi-topology")?;
            emit_isis_af_items(&mut e, af_id, proc, true)?;
            e.line(af_id, "exit-address-family")?;
        }
    }
    Ok(())
}

pub(super) fn emit_ios_cbac_groups(
    tree: &mut Tree,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    let Some(ext) = vendor_ext else {
        return Ok(());
    };
    for grp in ext.data().cbac_groups.values() {
        for proto in &grp.protocols {
            tree.add_child(
                tree.root,
                &format!("ip inspect name {} {proto}", grp.name),
                true,
                true,
            )?;
        }
    }
    Ok(())
}

pub(super) fn emit_ios_static_arp(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        for entry in iface.static_arp_entries() {
            let Some(mac) = entry.mac.as_deref() else {
                continue;
            };
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            let mut line = if vrf == DEFAULT_VRF {
                format!("arp {} {mac} ARPA", entry.ip)
            } else {
                format!("arp vrf {vrf} {} {mac} ARPA", entry.ip)
            };
            if let Some(l2) = &entry.l2_interface {
                let _ = write!(line, " {l2}");
            }
            tree.add_child(tree.root, &line, true, true)?;
        }
    }
    Ok(())
}
