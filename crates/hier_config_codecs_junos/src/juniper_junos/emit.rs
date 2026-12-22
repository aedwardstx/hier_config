#[allow(clippy::wildcard_imports)]
use super::*;

pub(super) fn emit_common_iface_lines(
    j: &mut JE<'_>,
    base: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    j.opt(
        base,
        "description",
        iface.description.as_deref().map(format_junos_token),
    )?;
    j.flag(matches!(iface.enabled, Some(false)), base, "disable")?;
    if let Some(traps) = iface.snmp_trap_link_status() {
        j.flag(true, base, if traps { "traps" } else { "no-traps" })?;
    }
    Ok(())
}

pub(super) fn emit_interfaces(
    j: &mut JE<'_>,
    interfaces: &BTreeMap<String, NeutralInterface>,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        if let Some((phys, unit)) = iface.name.split_once('.') {
            if iface.services.as_deref().is_some_and(|s| s.deactivated) {
                jf!(j, "deactivate interfaces {phys} unit {unit}")?;
            }
            let base = format!("set interfaces {phys} unit {unit}");
            emit_common_iface_lines(j, &base, iface)?;
            j.opt(&base, "family inet mtu", iface.mtu)?;
            emit_unit_l2_family(j, phys, unit, iface)?;
            emit_unit_l3_and_filters(j, phys, unit, iface, vendor_ext)?;
            emit_junos_unit_evpn_topo(j.0, phys, unit, iface)?;
        } else {
            let name = &iface.name;
            if iface.services.as_deref().is_some_and(|s| s.deactivated) {
                jf!(j, "deactivate interfaces {name}")?;
            }
            let base = format!("set interfaces {name}");
            emit_common_iface_lines(j, &base, iface)?;
            j.opt(&base, "mtu", iface.mtu)?;
            if let Some(bundle) = &iface.bundle_id {
                if bundle.starts_with("reth") {
                    jf!(j, "{base} gigether-options redundant-parent {bundle}")?;
                } else {
                    let ae = if bundle.starts_with("ae") {
                        bundle.to_string()
                    } else if let Some(d) = extract_trailing_digits(bundle) {
                        format!("ae{d}")
                    } else {
                        bundle.to_string()
                    };
                    jf!(j, "{base} ether-options 802.3ad {ae}")?;
                }
            }
            if iface.switchport_mode().is_none() {
                j.opt(&base, "native-vlan-id", iface.native_vlan())?;
            }
            emit_unit_l2_family(j, name, "0", iface)?;
            emit_unit_l3_and_filters(j, name, "0", iface, vendor_ext)?;
        }
    }
    Ok(())
}

pub(super) fn emit_unit_l2_family(
    j: &mut JE<'_>,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if iface.switchport_mode().is_none() {
        j.opt(
            &format!("set interfaces {phys} unit {unit}"),
            "vlan-id",
            iface.access_vlan(),
        )?;
    }
    let es = format!("set interfaces {phys} unit {unit} family ethernet-switching");
    match iface.switchport_mode() {
        Some(SwitchportMode::Access | SwitchportMode::Dot1qTunnel) => {
            jf!(j, "{es} interface-mode access")?;
            j.opt(&es, "vlan members", iface.access_vlan())?;
        }
        Some(SwitchportMode::Trunk) => {
            jf!(j, "{es} interface-mode trunk")?;
            j.opt(&es, "native-vlan-id", iface.native_vlan())?;
            if let Some(vlans) = iface.allowed_vlans() {
                j.list(&es, "vlan members", vlans)?;
            }
        }
        Some(SwitchportMode::Routed) | None => {}
    }
    Ok(())
}

pub(super) fn emit_unit_l3_and_filters(
    j: &mut JE<'_>,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    let base = format!("set interfaces {phys} unit {unit} family");
    j.list(&base, "inet address", iface.ipv4_addresses())?;
    j.list(&base, "inet6 address", iface.ipv6_addresses())?;
    for (k, acl) in [
        (
            "inet filter input",
            iface.ingress_ipv4_acl().or_else(|| iface.pbr_policy()),
        ),
        ("inet filter output", iface.egress_ipv4_acl()),
        (
            "inet6 filter input",
            iface.ingress_ipv6_acl().or_else(|| iface.ipv6_pbr_policy()),
        ),
        ("inet6 filter output", iface.egress_ipv6_acl()),
    ] {
        j.opt(&base, k, acl)?;
    }
    let fam = if iface.ipv4_addresses().is_empty()
        && (!iface.ipv6_addresses().is_empty()
            || iface.ingress_ipv6_acl().is_some()
            || iface.egress_ipv6_acl().is_some())
    {
        "inet6"
    } else {
        "inet"
    };
    j.opt(
        &base,
        &format!("{fam} filter group"),
        vendor_ext.and_then(|e| e.data().interface_filter_groups.get(iface.name.as_str())),
    )?;
    match iface.urpf_mode() {
        Some(UrpfMode::Strict) => jf!(j, "{base} {fam} rpf-check")?,
        Some(UrpfMode::Loose) => jf!(j, "{base} {fam} rpf-check mode loose")?,
        Some(UrpfMode::Disabled) | None => {}
    }
    Ok(())
}

pub(super) fn emit_vlans(
    j: &mut JE<'_>,
    vlans: &BTreeMap<u16, NeutralVlan>,
) -> Result<(), RenderError> {
    for vlan in vlans.values() {
        let name = vlan
            .name
            .clone()
            .unwrap_or_else(|| format!("vlan{}", vlan.id));
        let base = format!("set vlans {name}");
        j.kv(&base, "vlan-id", vlan.id)?;
        if let Some(ext) = vlan.extensions.as_deref() {
            j.list(
                &base,
                "switch-options interface",
                &ext.switch_options_interfaces,
            )?;
            let dhcp = format!("{base} forwarding-options dhcp-security");
            j.flags(
                &dhcp,
                &[
                    (ext.dhcp_snooping_mine_v4, "mine-dhcp-client-options"),
                    (ext.dhcp_snooping_mine_v6, "mine-dhcpv6-client-options"),
                ],
            )?;
            for (gname, grp) in &ext.dhcp_snooping_groups {
                let gbase = format!("{dhcp} group {gname}");
                j.opt(&gbase, "overrides", grp.overrides.as_deref())?;
                j.list(&gbase, "interface", &grp.interfaces)?;
            }
        }
    }
    Ok(())
}

pub(super) fn emit_routing_instances(
    j: &mut JE<'_>,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let name = &vrf.name;
        if !is_junos_non_default_rib_name(name) {
            let base = format!("set routing-instances {name}");
            let itype = if is_junos_fbf_forwarding_instance(model, vrf) {
                "forwarding"
            } else {
                "virtual-router"
            };
            j.kv(&base, "instance-type", itype)?;
            j.opt(
                &base,
                "description",
                vrf.description.as_deref().map(format_junos_token),
            )?;
            j.opt(
                &base,
                "route-distinguisher",
                vrf.route_distinguisher.as_deref(),
            )?;
            if !vrf.import_route_targets.is_empty()
                && vrf.import_route_targets == vrf.export_route_targets
            {
                for rt in &vrf.import_route_targets {
                    jf!(j, "{base} vrf-target target:{rt}")?;
                }
            } else {
                for (dir, rts) in [
                    ("import", &vrf.import_route_targets),
                    ("export", &vrf.export_route_targets),
                ] {
                    for rt in rts {
                        jf!(j, "{base} vrf-target {dir} target:{rt}")?;
                    }
                }
            }
            if let Some(leak) = vrf.leak_policy.as_deref() {
                j.opt(&base, "vrf-import", leak.import_route_map.as_deref())?;
                j.opt(&base, "vrf-export", leak.export_route_map.as_deref())?;
                let has_leak = !leak.import_route_targets.is_empty()
                    || !leak.export_route_targets.is_empty()
                    || leak.import_route_map.is_some()
                    || leak.export_route_map.is_some();
                j.flag(has_leak, &base, "routing-options auto-export")?;
            }
            for iface in model
                .interfaces
                .values()
                .filter(|i| i.vrf() == Some(name.as_str()))
            {
                if iface.name.contains('.') {
                    j.kv(&base, "interface", &iface.name)?;
                } else {
                    jf!(j, "{base} interface {}.0", iface.name)?;
                }
            }
            for bgp in model
                .routing
                .bgp_processes
                .iter()
                .filter(|p| p.vrf == *name)
            {
                emit_junos_bgp_aggregates(j, &format!("{base} routing-options"), &bgp.aggregates)?;
            }
        }
        for route in model
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf == *name)
        {
            emit_single_static_route(j, Some(name), route)?;
        }
    }
    Ok(())
}

pub(super) fn emit_junos_evpn_vnis(
    j: &mut JE<'_>,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let Some(vnis) = model.vxlan_vnis().filter(|m| !m.is_empty()) else {
        return Ok(());
    };
    j.raw_opt(
        "set switch-options vtep-source-interface",
        vnis.values().find_map(|c| c.source_interface.as_deref()),
    )?;
    for cfg in vnis.values() {
        if cfg.is_l3 {
            if let Some(vrf) = &cfg.vrf {
                jf!(
                    j,
                    "set routing-instances {vrf} protocols evpn ip-prefix-routes vni {}",
                    cfg.vni
                )?;
            }
        } else if let Some(vid) = cfg.vlan {
            let vname = model
                .vlans()
                .and_then(|m| m.get(&vid))
                .and_then(|v| v.name.clone())
                .unwrap_or_else(|| format!("vlan{vid}"));
            jf!(j, "set vlans {vname} vxlan vni {}", cfg.vni)?;
        }
    }
    Ok(())
}

pub(super) fn emit_single_static_route(
    j: &mut JE<'_>,
    vrf: Option<&str>,
    route: &StaticRoute,
) -> Result<(), RenderError> {
    let base = match (vrf, route.prefix) {
        (None, IpPrefix::V4(p)) => format!("set routing-options static route {p}"),
        (None, IpPrefix::V6(p)) => format!("set routing-options rib inet6.0 static route {p}"),
        (Some(rib), p) if is_junos_non_default_rib_name(rib) => {
            format!("set routing-options rib {rib} static route {p}")
        }
        (Some(v), IpPrefix::V4(p)) => {
            format!("set routing-instances {v} routing-options static route {p}")
        }
        (Some(v), IpPrefix::V6(p)) => {
            format!("set routing-instances {v} routing-options rib {v}.inet6.0 static route {p}")
        }
    };
    match &route.next_hop {
        StaticRouteNextHop::Ip { address } | StaticRouteNextHop::InterfaceAndIp { address, .. } => {
            j.kv(&base, "next-hop", address)?;
        }
        StaticRouteNextHop::Interface { interface } => j.kv(&base, "next-hop", interface)?,
        StaticRouteNextHop::Discard => j.flag(true, &base, "discard")?,
        StaticRouteNextHop::NextVrf { vrf: target_vrf } => {
            return Err(RenderError::UnsupportedFeature {
                platform: Platform::JuniperJunos,
                feature: format!("next-vrf static route ({target_vrf})"),
            });
        }
    }
    j.opt(&base, "preference", route.admin_distance)?;
    j.opt(&base, "tag", route.tag)?;
    j.opt(&base, "color", route.color)?;
    j.opt(&base, "color2", route.color2)?;
    if !route.as_path.is_empty() {
        jf!(j, "{base} as-path path \"{}\"", join_u32s(&route.as_path))?;
    }
    j.flag(
        matches!(route.next_hop, StaticRouteNextHop::Ip { .. }) && !route.no_resolve,
        &base,
        "resolve",
    )
}

pub(super) fn emit_junos_ttl_match(
    j: &mut JE<'_>,
    base: &str,
    ttl: Option<TtlMatch>,
    is_v6: bool,
) -> Result<(), RenderError> {
    let Some(t) = ttl else {
        return Ok(());
    };
    let kw = match (is_v6, t.negated) {
        (false, false) => "from ttl",
        (false, true) => "from ttl-except",
        (true, false) => "from hop-limit",
        (true, true) => "from hop-limit-except",
    };
    let val = if t.start == t.end {
        t.start.to_string()
    } else {
        format!("{}-{}", t.start, t.end)
    };
    jf!(j, "{base} {kw} {val}")
}

#[allow(clippy::too_many_arguments)]
pub(super) fn emit_common_term_lines(
    j: &mut JE<'_>,
    base: &str,
    src_ports: &[PortRange],
    dst_ports: &[PortRange],
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    dscps: &[u8],
    interface_match: Option<&FilterInterfaceMatch>,
    tracked: bool,
    log: bool,
    action: AclAction,
) -> Result<(), RenderError> {
    j.list(base, "from source-port", src_ports)?;
    j.list(base, "from destination-port", dst_ports)?;
    j.opt(
        base,
        "from tcp-flags",
        tcp_flags.and_then(format_junos_tcp_flags),
    )?;
    j.opt(base, "from icmp-type", icmp_type)?;
    j.opt(base, "from icmp-code", icmp_code)?;
    emit_junos_dscps(j, base, dscps)?;
    if let Some(im) = interface_match {
        j.list(base, "from interface", &im.interfaces)?;
        j.list(base, "from interface-group", &im.interface_groups)?;
        j.list(base, "from interface-group", &im.named_interface_groups)?;
        j.list(
            base,
            "from interface-group-except",
            &im.interface_group_except,
        )?;
        j.list(
            base,
            "from interface-group-except",
            &im.named_interface_group_except,
        )?;
    }
    j.flag(tracked, base, "then tracked")?;
    j.flag(log, base, "then log")?;
    j.flag(
        true,
        base,
        if action == AclAction::Permit {
            "then accept"
        } else {
            "then discard"
        },
    )
}

pub(super) fn term_name_for_line(name: Option<&str>, sequence: Option<u32>, idx: usize) -> String {
    if let Some(n) = name {
        n.to_string()
    } else if let Some(seq) = sequence {
        format!("term-{seq}")
    } else {
        format!("term-{}", idx + 1)
    }
}

pub(super) fn is_junos_fbf_forwarding_instance(model: &NeutralConfig, vrf: &NeutralVrf) -> bool {
    let name = vrf.name.as_str();
    let targeted_by_pbr = model.pbr_policies().is_some_and(|pols| {
        pols.values().any(|pol| {
            pol.entries.iter().any(|e| {
                e.set_next_vrf.as_deref() == Some(name)
                    || e.next_hops.iter().any(|nh| nh.vrf.as_deref() == Some(name))
            })
        })
    });
    if !targeted_by_pbr {
        return false;
    }
    let has_interfaces = model
        .interfaces
        .values()
        .any(|iface| iface.vrf() == Some(name));
    let has_vrf_attrs = vrf.route_distinguisher.is_some()
        || !vrf.import_route_targets.is_empty()
        || !vrf.export_route_targets.is_empty()
        || vrf.leak_policy.is_some();
    let has_protocols = model.routing.bgp_processes.iter().any(|p| p.vrf == name)
        || model.routing.ospf_processes.iter().any(|p| p.vrf == name);
    !has_interfaces && !has_vrf_attrs && !has_protocols
}

pub(super) fn emit_junos_fbf_policies(
    j: &mut JE<'_>,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let Some(pols) = model.pbr_policies() else {
        return Ok(());
    };
    for pol in pols.values() {
        let bound_v4 = model
            .interfaces
            .values()
            .any(|i| i.pbr_policy() == Some(pol.name.as_str()));
        let bound_v6 = model
            .interfaces
            .values()
            .any(|i| i.ipv6_pbr_policy() == Some(pol.name.as_str()));
        let has_v6_content = pol.entries.iter().any(|e| {
            e.src_prefixes.iter().any(|p| matches!(p, IpPrefix::V6(_)))
                || e.dst_prefixes.iter().any(|p| matches!(p, IpPrefix::V6(_)))
                || e.set_next_hop.is_some_and(|ip| ip.is_ipv6())
                || e.next_hops.iter().any(|nh| nh.address.is_ipv6())
        });
        let is_v6 = !bound_v4 && (bound_v6 || has_v6_content);
        let (family, proto_kw) = if is_v6 {
            ("inet6", "next-header")
        } else {
            ("inet", "protocol")
        };
        for (idx, entry) in pol.entries.iter().enumerate() {
            let term = term_name_for_line(entry.name.as_deref(), entry.sequence, idx);
            let base = format!(
                "set firewall family {family} filter {} term {term}",
                pol.name
            );
            if let Some(proto) = entry.protocol
                && proto != IpProtocol::Any
            {
                jf!(j, "{base} from {proto_kw} {proto}")?;
            }
            j.list(&base, "from source-address", &entry.src_prefixes)?;
            j.list(&base, "from destination-address", &entry.dst_prefixes)?;
            j.list(&base, "from source-port", &entry.src_ports)?;
            j.list(&base, "from destination-port", &entry.dst_ports)?;
            emit_junos_dscps(j, &base, &entry.dscps)?;
            if entry.drop {
                jf!(j, "{base} then discard")?;
            } else if entry.bypass {
                jf!(j, "{base} then accept")?;
            } else {
                let mut emitted_action = false;
                if let Some(vrf) = &entry.set_next_vrf {
                    let ri = if vrf == DEFAULT_VRF {
                        "master"
                    } else {
                        vrf.as_str()
                    };
                    jf!(j, "{base} then routing-instance {ri}")?;
                    emitted_action = true;
                }
                if let Some(nh) = entry
                    .set_next_hop
                    .or_else(|| entry.next_hops.first().map(|n| n.address))
                {
                    let kw = if nh.is_ipv6() { "next-ip6" } else { "next-ip" };
                    jf!(j, "{base} then {kw} {nh}")?;
                    emitted_action = true;
                }
                if !emitted_action {
                    jf!(j, "{base} then accept")?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn emit_routing_options_globals(
    j: &mut JE<'_>,
    model: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    let router_id = model
        .routing
        .bgp_processes
        .iter()
        .find_map(|p| p.router_id)
        .or_else(|| {
            model
                .routing
                .ospf_processes
                .iter()
                .find_map(|p| p.router_id)
        });
    j.raw_opt("set routing-options router-id", router_id)?;
    if let Some(bgp) = model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF && p.local_as != 0)
    {
        jf!(j, "set routing-options autonomous-system {}", bgp.local_as)?;
        j.raw_opt("set routing-options confederation", bgp.confederation_id)?;
        j.list(
            "set routing-options confederation",
            "members",
            &bgp.confederation_peers,
        )?;
    }
    j.raw_opt(
        "set routing-options resolution rib inet.0 import",
        model
            .routing
            .bgp_processes
            .iter()
            .find(|p| p.vrf == DEFAULT_VRF)
            .and_then(|p| p.resolution_import_policy.as_deref()),
    )?;
    for bgp in model
        .routing
        .bgp_processes
        .iter()
        .filter(|p| p.vrf == DEFAULT_VRF)
    {
        emit_junos_bgp_aggregates(j, "set routing-options", &bgp.aggregates)?;
    }
    emit_junos_rib_groups_local(j, vendor_ext)?;
    crate::aaa_snmp_codecs::emit_junos_aaa_snmp(j.0, model)
}

pub(super) fn emit_junos_bgp_aggregates(
    j: &mut JE<'_>,
    ro_prefix: &str,
    aggregates: &[BgpAggregate],
) -> Result<(), RenderError> {
    for agg in aggregates {
        let base = format!("{ro_prefix} aggregate route {}", agg.prefix);
        j.flag(agg.summary_only, &base, "discard")?;
        if let Some(aggr) = agg.aggregator {
            jf!(
                j,
                "{base} as-path aggregator {} {}",
                aggr.asn,
                aggr.router_id
            )?;
        }
        j.opt(&base, "policy", agg.attribute_policy.as_deref())?;
        j.raw_flag(
            !agg.summary_only && agg.aggregator.is_none() && agg.attribute_policy.is_none(),
            &base,
        )?;
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
pub(super) fn emit_policy_options(
    j: &mut JE<'_>,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for pl in model
        .policy
        .prefix_lists
        .values()
        .filter(|p| !p.name.starts_with("__junos_rf_"))
    {
        for entry in &pl.entries {
            jf!(
                j,
                "set policy-options prefix-list {} {}",
                pl.name,
                entry.prefix
            )?;
        }
    }
    for cl in model
        .policy
        .community_lists
        .values()
        .filter(|c| !c.expanded)
    {
        for comm in cl.entries.iter().flat_map(|e| &e.communities) {
            jf!(j, "set policy-options community {} members {comm}", cl.name)?;
        }
    }
    for ap in model.policy.as_path_lists.values() {
        for entry in &ap.entries {
            jf!(
                j,
                "set policy-options as-path {} {}",
                ap.name,
                format_junos_token(&entry.regex)
            )?;
        }
    }
    for cond in model.policy.route_conditions.values() {
        let base = format!("set policy-options condition {} if-route-exists", cond.name);
        j.kv(&base, "address", cond.prefix)?;
        if cond.vrf != DEFAULT_VRF {
            let tbl = if is_junos_non_default_rib_name(&cond.vrf) {
                cond.vrf.clone()
            } else if cond.prefix.is_ipv6() {
                format!("{}.inet6.0", cond.vrf)
            } else {
                format!("{}.inet.0", cond.vrf)
            };
            j.kv(&base, "table", tbl)?;
        }
    }
    for pol in model.policy.route_policies.values() {
        for (idx, stmt) in pol.statements.iter().enumerate() {
            if stmt.name.as_deref().is_some_and(|n| n.contains("__rf_")) {
                continue;
            }
            let base = if stmt.name.as_deref() == Some("__policy_default__") {
                format!("set policy-options policy-statement {}", pol.name)
            } else {
                let term = term_name_for_line(stmt.name.as_deref(), stmt.sequence, idx);
                format!(
                    "set policy-options policy-statement {} term {term}",
                    pol.name
                )
            };
            emit_policy_statement_term(j, &base, stmt)?;
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(super) fn emit_policy_statement_term(
    j: &mut JE<'_>,
    base: &str,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    let emit_metric_op = |je: &mut JE<'_>, kw: &str, op: MetricOp| match op {
        MetricOp::Set(n) => jf!(je, "{base} then {kw} {n}"),
        MetricOp::Add(n) => jf!(je, "{base} then {kw} add {n}"),
        MetricOp::Subtract(n) => jf!(je, "{base} then {kw} subtract {n}"),
    };
    j.list(
        base,
        "from prefix-list",
        stmt.match_prefix_lists
            .iter()
            .filter(|p| !p.starts_with("__junos_rf_")),
    )?;
    for (kw, vals) in [
        ("from community", &stmt.match_communities),
        ("from as-path", &stmt.match_as_path_lists),
        ("from condition", &stmt.match_conditions),
        ("from instance", &stmt.match_instances),
        ("from protocol", &stmt.match_protocols),
    ] {
        j.list(base, kw, vals)?;
    }
    j.opt(base, "from color", stmt.match_color)?;
    j.opt(base, "from color2", stmt.match_color2)?;
    if let Some(op) = stmt.set_local_preference_op {
        emit_metric_op(j, "local-preference", op)?;
    } else {
        j.opt(base, "then local-preference", stmt.set_local_preference)?;
    }
    if stmt.set_metric_multiplier.is_some() || stmt.set_metric_offset.is_some() {
        let mut expr = format!("{base} then metric expression metric");
        push_opt(&mut expr, "multiplier ", stmt.set_metric_multiplier);
        push_opt(&mut expr, "offset ", stmt.set_metric_offset);
        j.l(&expr)?;
    } else if let Some(op) = stmt.set_metric_op {
        emit_metric_op(j, "metric", op)?;
    } else {
        j.opt(base, "then metric", stmt.set_metric)?;
    }
    if stmt.set_next_hop_self {
        j.flag(true, base, "then next-hop self")?;
    } else {
        j.opt(base, "then next-hop", stmt.set_next_hop)?;
    }
    if !stmt.set_as_path_prepend.is_empty() {
        jf!(
            j,
            "{base} then as-path-prepend \"{}\"",
            join_u32s(&stmt.set_as_path_prepend)
        )?;
    }
    j.flag(
        stmt.clear_communities && stmt.set_communities.is_empty(),
        base,
        "then community delete *",
    )?;
    for (idx, comm) in stmt.set_communities.iter().enumerate() {
        j.kv(
            base,
            if idx == 0 {
                "then community set"
            } else {
                "then community add"
            },
            comm,
        )?;
    }
    j.list(base, "then community delete", &stmt.delete_communities)?;
    j.list(base, "then community add", &stmt.add_communities)?;
    j.opt(
        base,
        "then origin",
        stmt.set_origin.map(|o| match o {
            BgpOrigin::Igp => "igp",
            BgpOrigin::Egp => "egp",
            BgpOrigin::Incomplete => "incomplete",
        }),
    )?;
    for (kw, val) in [
        ("then tag", stmt.set_tag),
        ("then color", stmt.set_color),
        ("then color2", stmt.set_color2),
    ] {
        j.opt(base, kw, val)?;
    }
    j.opt(
        base,
        "then default-action",
        stmt.set_default_action.map(|a| {
            if a == RoutePolicyAction::Permit {
                "accept"
            } else {
                "reject"
            }
        }),
    )?;
    for callee in stmt.match_policies.iter().chain(stmt.call_policy.iter()) {
        let rendered = callee
            .strip_prefix('!')
            .map_or_else(|| callee.clone(), |i| format!("( ! {} )", i.trim()));
        j.kv(base, "from policy", rendered)?;
    }
    if stmt.continue_seq == Some(u32::MAX) {
        j.flag(true, base, "then next policy")?;
    } else if stmt.continue_seq.is_some() {
        j.flag(true, base, "then next term")?;
    } else if !stmt.fallthrough {
        j.flag(
            true,
            base,
            if stmt.action == RoutePolicyAction::Permit {
                "then accept"
            } else {
                "then reject"
            },
        )?;
    }
    Ok(())
}

pub(super) fn emit_protocols_ospf(
    j: &mut JE<'_>,
    procs: &[OspfProcess],
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
        for (iface, &area) in &proc.interface_areas {
            let base = format!(
                "set protocols ospf area {} interface {iface}",
                format_ospf_area_dotted(area)
            );
            let is_passive = proc.passive_interfaces.contains(iface);
            let cost = proc.interface_costs.get(iface).copied();
            j.raw_flag(!is_passive && cost.is_none(), &base)?;
            j.flag(is_passive, &base, "passive")?;
            j.opt(&base, "metric", cost)?;
        }
        for area in proc.areas.values() {
            let base = format!(
                "set protocols ospf area {}",
                format_ospf_area_dotted(area.id)
            );
            j.flags(&base, &[(area.stub, "stub"), (area.nssa, "nssa")])?;
        }
        crate::ospf_vrf_codecs::emit_junos_ospf_advanced(j.0, proc, model)?;
        if let Some(adv) = proc.advanced.as_deref() {
            j.raw_opt("set protocols ospf preference", adv.admin_distance)?;
            j.raw_opt(
                "set protocols ospf external-preference",
                adv.external_admin_distance,
            )?;
            for range in &adv.area_ranges {
                if let Some(m) = range.cost {
                    jf!(
                        j,
                        "set protocols ospf area {} area-range {} override-metric {m}",
                        format_ospf_area_dotted(range.area_id),
                        range.prefix
                    )?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn emit_protocols_bgp(j: &mut JE<'_>, procs: &[BgpProcess]) -> Result<(), RenderError> {
    for proc in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
        let mut emitted_groups = BTreeSet::new();
        for nbr in proc.neighbors.values() {
            let is_internal = nbr.remote_as == Some(proc.local_as) && proc.local_as != 0;
            let group_name =
                nbr.peer_group
                    .as_deref()
                    .unwrap_or(if is_internal { "IBGP" } else { "EBGP" });
            if emitted_groups.insert(group_name.to_string()) {
                let gtype = if is_internal { "internal" } else { "external" };
                jf!(j, "set protocols bgp group {group_name} type {gtype}")?;
                crate::ipv6_routing_codecs::emit_junos_bgp_ipv6_group_family(
                    j.0,
                    group_name,
                    nbr.peer_ip,
                    proc,
                )?;
            }
            let base = format!(
                "set protocols bgp group {group_name} neighbor {}",
                nbr.peer_ip
            );
            emit_junos_bgp_neighbor(j, &base, nbr)?;
        }
    }
    Ok(())
}

pub(super) fn emit_junos_bgp_neighbor(
    j: &mut JE<'_>,
    base: &str,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    j.opt(
        base,
        "description",
        nbr.description.as_deref().map(format_junos_token),
    )?;
    j.opt(base, "peer-as", nbr.remote_as)?;
    j.opt(base, "local-address", nbr.local_address)?;
    j.opt(base, "multihop ttl", nbr.ebgp_multihop)?;
    j.list(
        base,
        "import",
        nbr.import_policy.iter().chain(&nbr.import_policy_chain),
    )?;
    j.list(
        base,
        "export",
        nbr.export_policy.iter().chain(&nbr.export_policy_chain),
    )?;
    j.opt(base, "local-as", nbr.local_as)?;
    j.opt(base, "loops", nbr.allowas_in.map(|a| a.saturating_add(1)))?;
    j.flags(
        base,
        &[
            (nbr.extended_nexthop, "family inet unicast extended-nexthop"),
            (nbr.remove_private_as, "remove-private"),
            (nbr.as_override, "as-override"),
            (nbr.advertise_peer_as, "advertise-peer-as"),
        ],
    )?;
    if let Some(mp) = nbr.maximum_prefix {
        let fam = if nbr.peer_ip.is_ipv6() {
            "inet6"
        } else {
            "inet"
        };
        let pfx_base = format!("{base} family {fam} unicast prefix-limit");
        j.kv(&pfx_base, "maximum", mp.limit)?;
        if mp.threshold_pct.is_some() || mp.restart_minutes.is_some() {
            let mut td = format!("{pfx_base} teardown");
            push_opt(&mut td, "", mp.threshold_pct);
            push_opt(&mut td, "idle-timeout ", mp.restart_minutes);
            j.l(&td)?;
        }
    }
    j.opt(
        base,
        "authentication-key",
        nbr.password
            .as_ref()
            .map(|p| format_junos_token(p.reveal())),
    )?;
    j.flag(!nbr.is_enabled(), base, "shutdown")
}

// ---------------------------------------------------------------------------
// IS-IS lowering and canonical emission
// ---------------------------------------------------------------------------

pub(super) fn emit_protocols_isis(
    j: &mut JE<'_>,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in &model.routing.isis_processes {
        j.raw_opt(
            "set interfaces lo0 unit 0 family iso address",
            proc.net_address.as_ref(),
        )?;
        match proc.level {
            IsisLevel::Level1 => j.l("set protocols isis level 2 disable")?,
            IsisLevel::Level2 => j.l("set protocols isis level 1 disable")?,
            IsisLevel::Level1_2 => {}
        }
    }
    for iface in model.interfaces.values() {
        let Some(cfg) = iface.isis() else { continue };
        if let Some((phys, unit)) = iface.name.split_once('.')
            && iface.name != "lo0.0"
        {
            jf!(j, "set interfaces {phys} unit {unit} family iso")?;
        }
        let base = format!("set protocols isis interface {}", iface.name);
        let mut emitted = false;
        for (cond, suffix) in [
            (cfg.passive, "passive"),
            (
                cfg.network_type == Some(IsisNetworkType::PointToPoint),
                "point-to-point",
            ),
            (cfg.level == Some(IsisLevel::Level1), "level 2 disable"),
            (cfg.level == Some(IsisLevel::Level2), "level 1 disable"),
        ] {
            if cond {
                j.flag(true, &base, suffix)?;
                emitted = true;
            }
        }
        for (lvl, kw, val) in [
            (1, "metric", cfg.metric_l1),
            (2, "metric", cfg.metric_l2),
            (1, "hello-interval", cfg.hello_interval_l1_secs),
            (2, "hello-interval", cfg.hello_interval_l2_secs),
            (1, "hold-time", cfg.hold_time_l1_secs),
            (2, "hold-time", cfg.hold_time_l2_secs),
            (1, "priority", cfg.priority_l1.map(u32::from)),
            (2, "priority", cfg.priority_l2.map(u32::from)),
        ] {
            if let Some(v) = val {
                jf!(j, "{base} level {lvl} {kw} {v}")?;
                emitted = true;
            }
        }
        if let Some(key) = &cfg.authentication_key {
            j.kv(
                &base,
                "hello-authentication-key",
                format_junos_token(key.reveal()),
            )?;
            emitted = true;
        }
        emitted |= emit_junos_isis_iface_bfd(j, &base, cfg)?;
        j.raw_flag(!emitted, &base)?;
    }
    Ok(())
}

pub(super) fn emit_junos_isis_iface_bfd(
    j: &mut JE<'_>,
    base: &str,
    cfg: &IsisInterfaceConfig,
) -> Result<bool, RenderError> {
    let Some(bfd) = cfg.bfd.as_ref().filter(|b| b.enabled) else {
        return Ok(false);
    };
    let bfd_base = format!("{base} bfd-liveness-detection");
    if let Some(t) = bfd.timers {
        if t.desired_min_tx_ms == t.required_min_rx_ms {
            j.kv(&bfd_base, "minimum-interval", t.desired_min_tx_ms)?;
        } else {
            j.kv(&bfd_base, "minimum-receive-interval", t.required_min_rx_ms)?;
            j.kv(
                &bfd_base,
                "transmit-interval minimum-interval",
                t.desired_min_tx_ms,
            )?;
        }
        if t.detect_multiplier != JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER {
            j.kv(&bfd_base, "multiplier", t.detect_multiplier)?;
        }
    } else {
        j.kv(&bfd_base, "minimum-interval", 50)?;
    }
    Ok(true)
}

// ---------------------------------------------------------------------------
// Junos interface-range expansion (#5869), OSPF interface all (#6399),
// defensive rib-groups (#6579), and extended SRX security policies (#9348, #1237)
// ---------------------------------------------------------------------------

pub(super) fn emit_junos_rib_groups_local(
    j: &mut JE<'_>,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    for rg in vendor_ext
        .into_iter()
        .flat_map(|e| e.data().rib_groups.values())
    {
        let base = format!("set routing-options rib-groups {}", rg.name);
        if let Some(src) = &rg.source_vrf {
            let exp_rib = vrf_to_junos_rib_name_preserving_non_default(src);
            j.kv(&base, "export-rib", &exp_rib)?;
            j.kv(&base, "import-rib", &exp_rib)?;
        }
        for target in &rg.target_vrfs {
            j.kv(
                &base,
                "import-rib",
                vrf_to_junos_rib_name_preserving_non_default(target),
            )?;
        }
        j.opt(&base, "import-policy", rg.import_policy.as_deref())?;
    }
    Ok(())
}
