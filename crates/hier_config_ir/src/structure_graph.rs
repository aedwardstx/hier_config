//! Derived structure definition & reference graph for [`NeutralConfig`].
//!
//! Replaces manually maintained `defined_structures` and `structure_references`
//! collections with a single deterministic, allocation-light pass over the
//! structured IR domains. Both parsed configs and programmatically constructed
//! [`NeutralConfig`] values therefore enjoy identical structure-hygiene analysis
//! (`undefinedReferences`, `unusedStructures`, `definedStructures`, and
//! `ActiveOnly` reachability closure).

use std::collections::BTreeSet;

use crate::device::DeviceConfig;
use crate::schema::{DEFAULT_VRF, NeutralConfig, StructureId, StructureKind, StructureRef};
use crate::vendor_ext::VendorExtension;

/// Derived graph of all named structure definitions and references on a
/// [`NeutralConfig`] (plus optional [`VendorExtension`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructureGraph {
    /// Every named structure defined across all 10 IR domains (plus `dormant_structures`).
    pub defined: BTreeSet<StructureId>,
    /// Every reference from an IR element to a named structure.
    pub references: Vec<StructureRef>,
}

impl StructureGraph {
    /// Computes the complete [`StructureGraph`] directly from `model`.
    #[must_use]
    pub fn from_model(model: &NeutralConfig) -> Self {
        Self::from_model_with_ext(model, None)
    }

    /// Computes the complete [`StructureGraph`] from `model` and optional Ring 2 `vendor_ext`.
    #[must_use]
    pub fn from_model_with_ext(
        model: &NeutralConfig,
        vendor_ext: Option<&VendorExtension>,
    ) -> Self {
        let mut defined = BTreeSet::new();
        let mut references = Vec::new();
        collect_definitions(model, &mut defined);
        collect_references(model, vendor_ext, &mut references);
        references.sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });
        references.dedup();
        Self {
            defined,
            references,
        }
    }

    /// Computes the complete [`StructureGraph`] for a 3-ring [`DeviceConfig`].
    #[must_use]
    pub fn from_device(device: &DeviceConfig) -> Self {
        Self::from_model_with_ext(&device.neutral, device.vendor_ext.as_deref())
    }

    /// Returns all references whose target is not present in [`Self::defined`].
    #[must_use]
    pub fn undefined_references(&self) -> Vec<&StructureRef> {
        self.references
            .iter()
            .filter(|r| !self.defined.contains(&r.target))
            .collect()
    }

    /// Returns all referenceable named structures in [`Self::defined`] that are
    /// not targeted by any entry in [`Self::references`].
    ///
    /// Top-level active entities (`Interface`, `SecurityZone`, `FirewallPolicy`,
    /// `VirtualServer`) and the default VRF (`"default"`) are excluded unless they
    /// were explicitly recorded as dormant structures.
    #[must_use]
    pub fn unused_structures(
        &self,
        dormant: Option<&BTreeSet<StructureId>>,
    ) -> BTreeSet<StructureId> {
        let referenced: BTreeSet<&StructureId> =
            self.references.iter().map(|r| &r.target).collect();
        let mut unused = BTreeSet::new();
        for id in &self.defined {
            if !is_unused_eligible(id) {
                continue;
            }
            if !referenced.contains(id) {
                unused.insert(id.clone());
            }
        }
        if let Some(d) = dormant {
            for id in d {
                unused.insert(id.clone());
            }
        }
        unused
    }
}

const fn is_unused_eligible(id: &StructureId) -> bool {
    matches!(
        id.kind,
        StructureKind::Ipv4Acl
            | StructureKind::Ipv6Acl
            | StructureKind::PrefixList
            | StructureKind::RoutePolicy
            | StructureKind::NetworkObjectGroup
            | StructureKind::ServiceObjectGroup
            | StructureKind::CommunityList
            | StructureKind::AsPathAccessList
            | StructureKind::NatPool
            | StructureKind::PbrPolicy
            | StructureKind::LbPool
            | StructureKind::NacUserRole
            | StructureKind::RouteCondition
            | StructureKind::QosClassMap
            | StructureKind::BfdProfile
    )
}

fn define_all<'a>(
    defined: &mut BTreeSet<StructureId>,
    kind: StructureKind,
    names: impl IntoIterator<Item = &'a str>,
) {
    for name in names {
        defined.insert(StructureId::new(kind, name));
    }
}

fn collect_definitions(model: &NeutralConfig, defined: &mut BTreeSet<StructureId>) {
    macro_rules! def_keys {
        ($($map:expr => $kind:ident),* $(,)?) => {
            $(define_all(defined, StructureKind::$kind, $map.keys().map(String::as_str));)*
        };
    }
    def_keys!(
        model.vrfs => Vrf,
        model.interfaces => Interface,
        model.policy.prefix_lists => PrefixList,
        model.policy.route_policies => RoutePolicy,
        model.policy.community_lists => CommunityList,
        model.policy.as_path_lists => AsPathAccessList,
        model.policy.route_conditions => RouteCondition,
        model.routing.bfd_profiles => BfdProfile,
    );
    if let Some(sw) = model.switching.as_deref() {
        for &vid in sw.vlans.keys() {
            defined.insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
        }
    }
    if let Some(sec) = model.security.as_deref() {
        def_keys!(
            sec.ipv4_acls => Ipv4Acl,
            sec.ipv6_acls => Ipv6Acl,
            sec.nat_pools => NatPool,
            sec.security_zones => SecurityZone,
        );
        define_all(
            defined,
            StructureKind::NetworkObjectGroup,
            sec.network_object_groups.keys().map(AsRef::as_ref),
        );
        define_all(
            defined,
            StructureKind::ServiceObjectGroup,
            sec.service_object_groups.keys().map(AsRef::as_ref),
        );
        define_all(
            defined,
            StructureKind::FirewallPolicy,
            sec.zone_policies.iter().map(|r| r.name.as_str()),
        );
    }
    if let Some(pbrs) = model.pbr_policies() {
        def_keys!(pbrs => PbrPolicy);
    }
    if let Some(svc) = model.services.as_deref() {
        def_keys!(
            svc.lb_pools => LbPool,
            svc.virtual_servers => VirtualServer,
            svc.nac_user_roles => NacUserRole,
            svc.qos_class_maps => QosClassMap,
        );
    }
    if let Some(dormant) = model.dormant_structures.as_deref() {
        defined.extend(dormant.iter().cloned());
    }
}

struct RefSink<'a>(&'a mut Vec<StructureRef>);

impl RefSink<'_> {
    fn add(&mut self, kind: StructureKind, name: impl Into<String>, context: impl Into<String>) {
        let name = name.into();
        if !name.is_empty() {
            self.0.push(StructureRef {
                target: StructureId::new(kind, name),
                context: context.into(),
                line_text: None,
            });
        }
    }

    fn opt(&mut self, kind: StructureKind, name: Option<&str>, context: impl Into<String>) {
        if let Some(n) = name {
            self.add(kind, n, context);
        }
    }

    fn opt_vrf(&mut self, vrf: Option<&str>, context: impl Into<String>) {
        if let Some(v) = vrf
            && v != DEFAULT_VRF
        {
            self.add(StructureKind::Vrf, v, context);
        }
    }

    fn vrf(&mut self, vrf: &str, context: impl Into<String>) {
        if vrf != DEFAULT_VRF {
            self.add(StructureKind::Vrf, vrf, context);
        }
    }

    fn all<'a>(
        &mut self,
        kind: StructureKind,
        names: impl IntoIterator<Item = &'a str>,
        context: &str,
    ) {
        for n in names {
            self.add(kind, n, context);
        }
    }
}

fn collect_references(
    model: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
    out: &mut Vec<StructureRef>,
) {
    let mut sink = RefSink(out);
    collect_interface_references(model, &mut sink);
    collect_vrf_and_routing_references(model, &mut sink);
    collect_policy_references(model, &mut sink);
    collect_security_references(model, &mut sink);
    collect_overlay_and_service_references(model, &mut sink);
    collect_management_references(model, &mut sink);
    if let Some(ext) = vendor_ext {
        for (rg_name, rg) in &ext.data().rib_groups {
            sink.opt(
                StructureKind::RoutePolicy,
                rg.import_policy.as_deref(),
                format!("rib_group:{rg_name}:import_policy"),
            );
        }
    }
}

fn collect_interface_references(model: &NeutralConfig, sink: &mut RefSink<'_>) {
    let has_explicit_vlan_1 = model
        .switching
        .as_deref()
        .is_some_and(|sw| sw.vlans.contains_key(&1));
    for (ifname, iface) in &model.interfaces {
        sink.opt_vrf(iface.vrf(), format!("interface:{ifname}:vrf"));
        sink.opt(
            StructureKind::Interface,
            iface.unnumbered_donor(),
            format!("interface:{ifname}:unnumbered_donor"),
        );
        for (vid, tag) in [
            (iface.access_vlan(), "access_vlan"),
            (iface.native_vlan(), "native_vlan"),
        ] {
            if let Some(vid) = vid
                && (vid != 1 || has_explicit_vlan_1)
            {
                sink.add(
                    StructureKind::Vlan,
                    vid.to_string(),
                    format!("interface:{ifname}:{tag}"),
                );
            }
        }
        if let Some(vlans) = iface.allowed_vlans()
            && vlans.len() < 4090
        {
            for vid in vlans {
                if vid != 1 || has_explicit_vlan_1 {
                    sink.add(
                        StructureKind::Vlan,
                        vid.to_string(),
                        format!("interface:{ifname}:allowed_vlans"),
                    );
                }
            }
        }
        sink.opt(
            StructureKind::Ipv4Acl,
            iface.ingress_ipv4_acl(),
            format!("interface:{ifname}:ingress_ipv4_acl"),
        );
        sink.opt(
            StructureKind::Ipv4Acl,
            iface.egress_ipv4_acl(),
            format!("interface:{ifname}:egress_ipv4_acl"),
        );
        sink.opt(
            StructureKind::Ipv6Acl,
            iface.ingress_ipv6_acl(),
            format!("interface:{ifname}:ingress_ipv6_acl"),
        );
        sink.opt(
            StructureKind::Ipv6Acl,
            iface.egress_ipv6_acl(),
            format!("interface:{ifname}:egress_ipv6_acl"),
        );
        sink.opt(
            StructureKind::PbrPolicy,
            iface.pbr_policy(),
            format!("interface:{ifname}:pbr_policy"),
        );
        sink.opt(
            StructureKind::BfdProfile,
            iface.bfd().and_then(|b| b.profile.as_deref()),
            format!("interface:{ifname}:bfd_profile"),
        );
        sink.opt(
            StructureKind::BfdProfile,
            iface
                .isis()
                .and_then(|i| i.bfd.as_ref())
                .and_then(|b| b.profile.as_deref()),
            format!("interface:{ifname}:isis_bfd_profile"),
        );
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_vrf_and_routing_references(model: &NeutralConfig, sink: &mut RefSink<'_>) {
    for (vrf_name, vrf) in &model.vrfs {
        if let Some(leak) = vrf.leak_policy.as_deref() {
            sink.opt(
                StructureKind::RoutePolicy,
                leak.import_route_map.as_deref(),
                format!("vrf:{vrf_name}:import_route_map"),
            );
            sink.opt(
                StructureKind::RoutePolicy,
                leak.export_route_map.as_deref(),
                format!("vrf:{vrf_name}:export_route_map"),
            );
        }
    }
    for sr in &model.routing.static_routes {
        sink.vrf(&sr.vrf, format!("static_route:{}:vrf", sr.prefix));
    }
    for bgp in &model.routing.bgp_processes {
        sink.vrf(&bgp.vrf, format!("bgp:{}:vrf", bgp.local_as));
        for (pg_name, pg) in &bgp.peer_groups {
            collect_bgp_policy_refs(
                sink,
                &format!("bgp:{}:peer_group:{pg_name}", bgp.local_as),
                pg.import_policy.as_deref(),
                pg.export_policy.as_deref(),
                &pg.import_policy_chain,
                &pg.export_policy_chain,
                pg.update_source.as_deref(),
            );
        }
        for (peer_ip, nbr) in &bgp.neighbors {
            let ctx = format!("bgp:{}:neighbor:{peer_ip}", bgp.local_as);
            collect_bgp_policy_refs(
                sink,
                &ctx,
                nbr.import_policy.as_deref(),
                nbr.export_policy.as_deref(),
                &nbr.import_policy_chain,
                &nbr.export_policy_chain,
                nbr.update_source.as_deref(),
            );
            sink.opt(
                StructureKind::RoutePolicy,
                nbr.default_originate_route_map.as_deref(),
                format!("{ctx}:default_originate_route_map"),
            );
            sink.opt_vrf(nbr.session_vrf.as_deref(), format!("{ctx}:session_vrf"));
            for dl in [
                nbr.distribute_list_in.as_deref(),
                nbr.distribute_list_out.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                let kind = if model.policy.prefix_lists.contains_key(dl) {
                    StructureKind::PrefixList
                } else {
                    StructureKind::Ipv4Acl
                };
                sink.add(kind, dl, format!("{ctx}:distribute_list"));
            }
            for fl in [
                nbr.filter_list_in.as_deref(),
                nbr.filter_list_out.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                sink.add(
                    StructureKind::AsPathAccessList,
                    fl,
                    format!("{ctx}:filter_list"),
                );
            }
            for cond in &nbr.conditional_advertisements {
                sink.add(
                    StructureKind::RoutePolicy,
                    cond.advertise_map.as_str(),
                    format!("{ctx}:advertise_map"),
                );
                sink.add(
                    StructureKind::RoutePolicy,
                    cond.condition_map.as_str(),
                    format!("{ctx}:condition_map"),
                );
            }
        }
        if let Some(v6) = &bgp.ipv6_unicast {
            for nbr in &v6.activated_neighbors {
                let ctx = format!("bgp:{}:ipv6_neighbor:{}", bgp.local_as, nbr.peer_ip);
                collect_bgp_policy_refs(
                    sink,
                    &ctx,
                    nbr.route_policy_in.as_deref(),
                    nbr.route_policy_out.as_deref(),
                    &[],
                    &[],
                    None,
                );
            }
        }
    }
    for ospf in &model.routing.ospf_processes {
        sink.vrf(&ospf.vrf, format!("ospf:{}:vrf", ospf.process_id));
        if let Some(adv) = ospf.advanced.as_deref() {
            for pol in adv.redistribute_policies.values() {
                sink.opt(
                    StructureKind::RoutePolicy,
                    pol.route_map.as_deref(),
                    format!("ospf:{}:redistribute_route_map", ospf.process_id),
                );
            }
            sink.opt(
                StructureKind::RoutePolicy,
                adv.default_information_originate
                    .as_ref()
                    .and_then(|d| d.route_map.as_deref()),
                format!("ospf:{}:default_originate_route_map", ospf.process_id),
            );
        }
    }
    for isis in &model.routing.isis_processes {
        sink.vrf(&isis.vrf, format!("isis:{}:vrf", isis.tag));
        for leak in &isis.l2_to_l1_leaks {
            sink.opt(
                StructureKind::RoutePolicy,
                leak.route_map.as_deref(),
                format!("isis:{}:level_leak:route_map", isis.tag),
            );
            sink.opt(
                StructureKind::PrefixList,
                leak.prefix_list.as_deref(),
                format!("isis:{}:level_leak:prefix_list", isis.tag),
            );
            sink.opt(
                StructureKind::Ipv4Acl,
                leak.acl.as_deref(),
                format!("isis:{}:level_leak:acl", isis.tag),
            );
        }
    }
}

fn collect_bgp_policy_refs(
    sink: &mut RefSink<'_>,
    ctx: &str,
    import_policy: Option<&str>,
    export_policy: Option<&str>,
    import_chain: &[String],
    export_chain: &[String],
    update_source: Option<&str>,
) {
    sink.opt(
        StructureKind::RoutePolicy,
        import_policy,
        format!("{ctx}:import_policy"),
    );
    sink.opt(
        StructureKind::RoutePolicy,
        export_policy,
        format!("{ctx}:export_policy"),
    );
    sink.all(
        StructureKind::RoutePolicy,
        import_chain.iter().map(String::as_str),
        &format!("{ctx}:import_policy_chain"),
    );
    sink.all(
        StructureKind::RoutePolicy,
        export_chain.iter().map(String::as_str),
        &format!("{ctx}:export_policy_chain"),
    );
    sink.opt(
        StructureKind::Interface,
        update_source,
        format!("{ctx}:update_source"),
    );
}

fn collect_policy_references(model: &NeutralConfig, sink: &mut RefSink<'_>) {
    for (rp_name, rp) in &model.policy.route_policies {
        for (idx, stmt) in rp.statements.iter().enumerate() {
            let ctx = format!("route_policy:{rp_name}:stmt:{idx}");
            sink.all(
                StructureKind::PrefixList,
                stmt.match_prefix_lists
                    .iter()
                    .chain(&stmt.match_not_prefix_lists)
                    .map(String::as_str),
                &ctx,
            );
            for acl in &stmt.match_acls {
                let kind = if model.ipv6_acls().is_some_and(|m| m.contains_key(acl))
                    && !model.ipv4_acls().is_some_and(|m| m.contains_key(acl))
                {
                    StructureKind::Ipv6Acl
                } else {
                    StructureKind::Ipv4Acl
                };
                sink.add(kind, acl.as_str(), &ctx);
            }
            for comm in stmt
                .match_communities
                .iter()
                .chain(&stmt.match_not_communities)
            {
                if !is_literal_bgp_community(comm) {
                    sink.add(StructureKind::CommunityList, comm.as_str(), &ctx);
                }
            }
            for comm in stmt
                .set_communities
                .iter()
                .chain(&stmt.add_communities)
                .chain(&stmt.delete_communities)
            {
                if model.policy.community_lists.contains_key(comm) {
                    sink.add(StructureKind::CommunityList, comm.as_str(), &ctx);
                }
            }
            sink.all(
                StructureKind::AsPathAccessList,
                stmt.match_as_path_lists.iter().map(String::as_str),
                &ctx,
            );
            sink.opt(
                StructureKind::RoutePolicy,
                stmt.call_policy.as_deref(),
                &ctx,
            );
            sink.all(
                StructureKind::RoutePolicy,
                stmt.match_policies.iter().map(String::as_str),
                &ctx,
            );
            sink.all(
                StructureKind::RouteCondition,
                stmt.match_conditions.iter().map(String::as_str),
                &ctx,
            );
            for inst in &stmt.match_instances {
                sink.vrf(inst, &ctx);
            }
            sink.all(
                StructureKind::Interface,
                stmt.match_interfaces.iter().map(String::as_str),
                &ctx,
            );
        }
    }
}

fn is_literal_bgp_community(token: &str) -> bool {
    if token == "*"
        || matches!(
            token.to_ascii_lowercase().as_str(),
            "no-export" | "no-advertise" | "local-as" | "internet" | "none" | "graceful-shutdown"
        )
    {
        return true;
    }
    let parts: Vec<&str> = token.split(':').collect();
    if parts.len() == 2 && parts.iter().all(|p| p.parse::<u32>().is_ok()) {
        return true;
    }
    parts.len() == 3
        && (parts[0].eq_ignore_ascii_case("large")
            || parts[0].eq_ignore_ascii_case("rt")
            || parts[0].eq_ignore_ascii_case("soo")
            || parts.iter().all(|p| p.parse::<u32>().is_ok()))
}

fn collect_acl_object_group_refs<'a>(
    sink: &mut RefSink<'_>,
    prefix: &str,
    acl_name: &str,
    lines: impl IntoIterator<Item = (Option<&'a str>, Option<&'a str>, Option<&'a str>)>,
) {
    let og_ctx = format!("{prefix}:{acl_name}:object_group");
    let sog_ctx = format!("{prefix}:{acl_name}:service_object_group");
    for (src_og, dst_og, svc_og) in lines {
        sink.opt(StructureKind::NetworkObjectGroup, src_og, &og_ctx);
        sink.opt(StructureKind::NetworkObjectGroup, dst_og, &og_ctx);
        sink.opt(StructureKind::ServiceObjectGroup, svc_og, &sog_ctx);
    }
}

fn collect_security_references(model: &NeutralConfig, sink: &mut RefSink<'_>) {
    let Some(sec) = model.security.as_deref() else {
        return;
    };
    for (acl_name, acl) in &sec.ipv4_acls {
        collect_acl_object_group_refs(
            sink,
            "ipv4_acl",
            acl_name,
            acl.lines.iter().map(|l| {
                (
                    l.src_object_group.as_deref(),
                    l.dst_object_group.as_deref(),
                    l.service_object_group.as_deref(),
                )
            }),
        );
    }
    for (acl_name, acl) in &sec.ipv6_acls {
        collect_acl_object_group_refs(
            sink,
            "ipv6_acl",
            acl_name,
            acl.lines.iter().map(|l| {
                (
                    l.src_object_group.as_deref(),
                    l.dst_object_group.as_deref(),
                    l.service_object_group.as_deref(),
                )
            }),
        );
    }
    for (og_name, og) in &sec.network_object_groups {
        sink.all(
            StructureKind::NetworkObjectGroup,
            og.nested_groups.iter().map(String::as_str),
            &format!("network_object_group:{og_name}:nested"),
        );
    }
    for (sog_name, sog) in &sec.service_object_groups {
        sink.all(
            StructureKind::ServiceObjectGroup,
            sog.nested_groups.iter().map(String::as_str),
            &format!("service_object_group:{sog_name}:nested"),
        );
    }
    for (z_name, zone) in &sec.security_zones {
        sink.all(
            StructureKind::Interface,
            zone.interfaces.iter().map(String::as_str),
            &format!("security_zone:{z_name}:interface"),
        );
    }
    for rule in &sec.zone_policies {
        let ctx = format!("zone_policy:{}", rule.name);
        for z in rule.src_zones.iter().chain(rule.dst_zones.iter()) {
            if !z.eq_ignore_ascii_case("any") {
                sink.add(StructureKind::SecurityZone, z, &ctx);
            }
        }
        sink.all(
            StructureKind::NetworkObjectGroup,
            rule.src_object_groups
                .iter()
                .chain(rule.dst_object_groups.iter()),
            &ctx,
        );
        sink.all(
            StructureKind::Ipv4Acl,
            rule.match_ipv4_acls.iter().map(String::as_str),
            &ctx,
        );
        sink.all(
            StructureKind::Ipv6Acl,
            rule.match_ipv6_acls.iter().map(String::as_str),
            &ctx,
        );
    }
    for rule in &sec.nat_rules {
        let ctx = format!("nat_rule:{}", rule.name);
        sink.opt_vrf(rule.vrf.as_deref(), &ctx);
        sink.opt(StructureKind::Ipv4Acl, rule.match_acl.as_deref(), &ctx);
        sink.opt(StructureKind::NatPool, rule.pool_name.as_deref(), &ctx);
        sink.opt(
            StructureKind::RoutePolicy,
            rule.match_route_map.as_deref(),
            &ctx,
        );
    }
}

fn collect_overlay_and_service_references(model: &NeutralConfig, sink: &mut RefSink<'_>) {
    if let Some(ov) = model.overlays.as_deref() {
        for (&vni, cfg) in &ov.vxlan_vnis {
            let ctx = format!("vxlan_vni:{vni}");
            if let Some(vid) = cfg.vlan {
                sink.add(StructureKind::Vlan, vid.to_string(), &ctx);
            }
            sink.opt_vrf(cfg.vrf.as_deref(), &ctx);
            sink.opt(
                StructureKind::Interface,
                cfg.source_interface.as_deref(),
                &ctx,
            );
        }
    }
    if let Some(mlag) = model.mlag() {
        sink.opt(
            StructureKind::Interface,
            mlag.local_interface.as_deref(),
            "mlag:local_interface",
        );
        sink.opt(
            StructureKind::Interface,
            mlag.peer_link.as_deref(),
            "mlag:peer_link",
        );
    }
    if let Some(pbrs) = model.pbr_policies() {
        for (pbr_name, pbr) in pbrs {
            let ctx = format!("pbr_policy:{pbr_name}");
            for entry in &pbr.entries {
                sink.opt(StructureKind::Ipv4Acl, entry.match_acl.as_deref(), &ctx);
                sink.opt_vrf(entry.set_next_vrf.as_deref(), &ctx);
            }
        }
    }
    if let Some(svc) = model.services.as_deref() {
        for (vs_name, vs) in &svc.virtual_servers {
            let ctx = format!("virtual_server:{vs_name}");
            sink.vrf(&vs.vrf, &ctx);
            sink.add(StructureKind::LbPool, vs.pool_name.as_str(), &ctx);
            sink.opt(
                StructureKind::Ipv4Acl,
                vs.source_filter_acl.as_deref(),
                &ctx,
            );
        }
    }
}

fn collect_management_references(model: &NeutralConfig, sink: &mut RefSink<'_>) {
    let Some(mgmt) = model.management.as_deref() else {
        return;
    };
    for (gname, grp) in &mgmt.aaa.server_groups {
        sink.opt_vrf(grp.vrf.as_deref(), format!("aaa_group:{gname}:vrf"));
        sink.opt(
            StructureKind::Interface,
            grp.source_iface.as_deref(),
            format!("aaa_group:{gname}:source_iface"),
        );
    }
    if let Some(ssh) = &mgmt.access.ssh {
        sink.opt_vrf(ssh.vrf.as_deref(), "management:ssh:vrf");
        sink.opt(
            StructureKind::Ipv4Acl,
            ssh.acl_ipv4.as_deref(),
            "management:ssh:acl_ipv4",
        );
        sink.opt(
            StructureKind::Ipv6Acl,
            ssh.acl_ipv6.as_deref(),
            "management:ssh:acl_ipv6",
        );
    }
    for line in &mgmt.access.vty_lines {
        sink.opt(
            StructureKind::Ipv4Acl,
            line.acl_in_v4.as_deref(),
            format!("management:line:{}:acl_in_v4", line.name),
        );
        sink.opt(
            StructureKind::Ipv6Acl,
            line.acl_in_v6.as_deref(),
            format!("management:line:{}:acl_in_v6", line.name),
        );
    }
    sink.opt(
        StructureKind::Ipv4Acl,
        mgmt.copp.host_protect_acl_v4.as_deref(),
        "management:copp:acl_v4",
    );
    sink.opt(
        StructureKind::Ipv6Acl,
        mgmt.copp.host_protect_acl_v6.as_deref(),
        "management:copp:acl_v6",
    );
}
