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

    /// Computes the complete [`StructureGraph`] for a 3-ring [`DeviceConfig`],
    /// including any optional CLI provenance entries when `LoweringOptions::retain_provenance` was enabled.
    #[must_use]
    pub fn from_device(device: &DeviceConfig) -> Self {
        let mut graph = Self::from_model_with_ext(&device.neutral, device.vendor_ext.as_deref());
        if let Some(prov) = device.provenance.as_deref() {
            for sid in prov.definition_lines.keys() {
                graph.defined.insert(sid.clone());
            }
            for ((target, context), line) in &prov.reference_lines {
                let sref = StructureRef {
                    target: target.clone(),
                    context: context.clone(),
                    line_text: Some(line.clone()),
                };
                if !graph
                    .references
                    .iter()
                    .any(|r| r.target == sref.target && r.context == sref.context)
                {
                    graph.references.push(sref);
                }
            }
            graph.references.sort_by(|a, b| {
                (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
            });
            graph.references.dedup();
        }
        graph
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
            | StructureKind::QosPolicyMap
            | StructureKind::BfdProfile
    )
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_definitions(model: &NeutralConfig, defined: &mut BTreeSet<StructureId>) {
    for name in model.vrfs.keys() {
        defined.insert(StructureId::new(StructureKind::Vrf, name));
    }
    for name in model.interfaces.keys() {
        defined.insert(StructureId::new(StructureKind::Interface, name));
    }
    for name in model.policy.prefix_lists.keys() {
        defined.insert(StructureId::new(StructureKind::PrefixList, name));
    }
    for name in model.policy.route_policies.keys() {
        defined.insert(StructureId::new(StructureKind::RoutePolicy, name));
    }
    for name in model.policy.community_lists.keys() {
        defined.insert(StructureId::new(StructureKind::CommunityList, name));
    }
    for name in model.policy.as_path_lists.keys() {
        defined.insert(StructureId::new(StructureKind::AsPathAccessList, name));
    }
    for name in model.policy.route_conditions.keys() {
        defined.insert(StructureId::new(StructureKind::RouteCondition, name));
    }
    for name in model.routing.bfd_profiles.keys() {
        defined.insert(StructureId::new(StructureKind::BfdProfile, name));
    }
    if let Some(sw) = model.switching.as_deref() {
        for &vid in sw.vlans.keys() {
            defined.insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
        }
    }
    if let Some(sec) = model.security.as_deref() {
        for name in sec.ipv4_acls.keys() {
            defined.insert(StructureId::new(StructureKind::Ipv4Acl, name));
        }
        for name in sec.ipv6_acls.keys() {
            defined.insert(StructureId::new(StructureKind::Ipv6Acl, name));
        }
        for name in sec.network_object_groups.keys() {
            defined.insert(StructureId::new(
                StructureKind::NetworkObjectGroup,
                name.as_ref(),
            ));
        }
        for name in sec.service_object_groups.keys() {
            defined.insert(StructureId::new(
                StructureKind::ServiceObjectGroup,
                name.as_ref(),
            ));
        }
        for name in sec.application_groups.keys() {
            defined.insert(StructureId::new(StructureKind::ServiceObjectGroup, name));
        }
        for name in sec.nat_pools.keys() {
            defined.insert(StructureId::new(StructureKind::NatPool, name));
        }
        for name in sec.security_zones.keys() {
            defined.insert(StructureId::new(StructureKind::SecurityZone, name));
        }
        for rule in &sec.zone_policies {
            defined.insert(StructureId::new(StructureKind::FirewallPolicy, &rule.name));
        }
    }
    if let Some(pbrs) = model.pbr_policies() {
        for name in pbrs.keys() {
            defined.insert(StructureId::new(StructureKind::PbrPolicy, name));
        }
    }
    if let Some(svc) = model.services.as_deref() {
        for name in svc.lb_pools.keys() {
            defined.insert(StructureId::new(StructureKind::LbPool, name));
        }
        for name in svc.virtual_servers.keys() {
            defined.insert(StructureId::new(StructureKind::VirtualServer, name));
        }
        for name in svc.nac_user_roles.keys() {
            defined.insert(StructureId::new(StructureKind::NacUserRole, name));
        }
        for name in svc.qos_class_maps.keys() {
            defined.insert(StructureId::new(StructureKind::QosClassMap, name));
        }
        for name in svc.qos_policy_maps.keys() {
            defined.insert(StructureId::new(StructureKind::QosPolicyMap, name));
        }
    }
    if let Some(dormant) = model.dormant_structures.as_deref() {
        for id in dormant {
            defined.insert(id.clone());
        }
    }
}

fn parse_svi_vlan_id(ifname: &str) -> Option<u16> {
    let lower = ifname.to_ascii_lowercase();
    let suffix = lower
        .strip_prefix("irb.")
        .or_else(|| lower.strip_prefix("vlan."))
        .or_else(|| lower.strip_prefix("vlan"))
        .or_else(|| lower.strip_prefix("vlanif"))?;
    suffix.parse::<u16>().ok()
}

fn push_ref(
    out: &mut Vec<StructureRef>,
    kind: StructureKind,
    name: impl Into<String>,
    context: impl Into<String>,
) {
    let name = name.into();
    if name.is_empty() {
        return;
    }
    out.push(StructureRef {
        target: StructureId::new(kind, name),
        context: context.into(),
        line_text: None,
    });
}

#[allow(clippy::too_many_lines)]
fn collect_references(
    model: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
    out: &mut Vec<StructureRef>,
) {
    collect_interface_references(model, out);
    collect_vrf_and_routing_references(model, out);
    collect_policy_references(model, out);
    collect_security_references(model, out);
    collect_overlay_and_service_references(model, out);
    collect_management_references(model, out);
    if let Some(ext) = vendor_ext {
        for (iface, peer) in &ext.data().interface_peers {
            push_ref(
                out,
                StructureKind::Interface,
                peer.as_str(),
                format!("interface:{iface}:peer"),
            );
        }
        for (rg_name, rg) in &ext.data().rib_groups {
            if let Some(pol) = &rg.import_policy {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    pol.as_str(),
                    format!("rib_group:{rg_name}:import_policy"),
                );
            }
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_interface_references(model: &NeutralConfig, out: &mut Vec<StructureRef>) {
    for (ifname, iface) in &model.interfaces {
        if let Some(vrf) = iface.vrf()
            && vrf != DEFAULT_VRF
        {
            push_ref(
                out,
                StructureKind::Vrf,
                vrf,
                format!("interface:{ifname}:vrf"),
            );
        }
        if let Some(donor) = iface.unnumbered_donor() {
            push_ref(
                out,
                StructureKind::Interface,
                donor,
                format!("interface:{ifname}:unnumbered_donor"),
            );
        }
        if let Some(bundle) = iface.bundle_id() {
            push_ref(
                out,
                StructureKind::Interface,
                bundle,
                format!("interface:{ifname}:bundle_id"),
            );
        }
        for arp in iface.static_arp_entries() {
            if let Some(l2_if) = &arp.l2_interface {
                push_ref(
                    out,
                    StructureKind::Interface,
                    l2_if.as_str(),
                    format!("interface:{ifname}:static_arp:l2_interface"),
                );
            }
        }
        if let Some(svc) = iface.services.as_deref() {
            if let Some(pm) = &svc.service_policy_in {
                push_ref(
                    out,
                    StructureKind::QosPolicyMap,
                    pm.as_str(),
                    format!("interface:{ifname}:service_policy_in"),
                );
            }
            if let Some(pm) = &svc.service_policy_out {
                push_ref(
                    out,
                    StructureKind::QosPolicyMap,
                    pm.as_str(),
                    format!("interface:{ifname}:service_policy_out"),
                );
            }
        }
        if let Some(svi_vid) = parse_svi_vlan_id(ifname)
            && model
                .vlans()
                .is_some_and(|vlans| vlans.contains_key(&svi_vid))
        {
            push_ref(
                out,
                StructureKind::Vlan,
                svi_vid.to_string(),
                format!("interface:{ifname}:svi_vlan"),
            );
        }
        let has_explicit_vlan_1 = model
            .switching
            .as_deref()
            .is_some_and(|sw| sw.vlans.contains_key(&1));
        if let Some(vid) = iface.access_vlan()
            && (vid != 1 || has_explicit_vlan_1)
        {
            push_ref(
                out,
                StructureKind::Vlan,
                vid.to_string(),
                format!("interface:{ifname}:access_vlan"),
            );
        }
        if let Some(vid) = iface.native_vlan()
            && (vid != 1 || has_explicit_vlan_1)
        {
            push_ref(
                out,
                StructureKind::Vlan,
                vid.to_string(),
                format!("interface:{ifname}:native_vlan"),
            );
        }
        if let Some(vlans) = iface.allowed_vlans()
            && vlans.len() < 4090
        {
            for vid in vlans {
                if vid != 1 || has_explicit_vlan_1 {
                    push_ref(
                        out,
                        StructureKind::Vlan,
                        vid.to_string(),
                        format!("interface:{ifname}:allowed_vlans"),
                    );
                }
            }
        }
        if let Some(acl) = iface.ingress_ipv4_acl() {
            push_ref(
                out,
                StructureKind::Ipv4Acl,
                acl,
                format!("interface:{ifname}:ingress_ipv4_acl"),
            );
        }
        if let Some(acl) = iface.egress_ipv4_acl() {
            push_ref(
                out,
                StructureKind::Ipv4Acl,
                acl,
                format!("interface:{ifname}:egress_ipv4_acl"),
            );
        }
        if let Some(acl) = iface.ingress_ipv6_acl() {
            push_ref(
                out,
                StructureKind::Ipv6Acl,
                acl,
                format!("interface:{ifname}:ingress_ipv6_acl"),
            );
        }
        if let Some(acl) = iface.egress_ipv6_acl() {
            push_ref(
                out,
                StructureKind::Ipv6Acl,
                acl,
                format!("interface:{ifname}:egress_ipv6_acl"),
            );
        }
        if let Some(pbr) = iface.pbr_policy() {
            push_ref(
                out,
                StructureKind::PbrPolicy,
                pbr,
                format!("interface:{ifname}:pbr_policy"),
            );
        }
        if let Some(bfd) = iface.bfd()
            && let Some(prof) = &bfd.profile
        {
            push_ref(
                out,
                StructureKind::BfdProfile,
                prof.as_str(),
                format!("interface:{ifname}:bfd_profile"),
            );
        }
        if let Some(isis) = iface.isis()
            && let Some(bfd) = &isis.bfd
            && let Some(prof) = &bfd.profile
        {
            push_ref(
                out,
                StructureKind::BfdProfile,
                prof.as_str(),
                format!("interface:{ifname}:isis_bfd_profile"),
            );
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_vrf_and_routing_references(model: &NeutralConfig, out: &mut Vec<StructureRef>) {
    for (vrf_name, vrf) in &model.vrfs {
        if let Some(leak) = vrf.leak_policy.as_deref() {
            if let Some(rm) = &leak.import_route_map {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    rm.as_str(),
                    format!("vrf:{vrf_name}:import_route_map"),
                );
            }
            if let Some(rm) = &leak.export_route_map {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    rm.as_str(),
                    format!("vrf:{vrf_name}:export_route_map"),
                );
            }
        }
    }
    for sr in &model.routing.static_routes {
        if sr.vrf != DEFAULT_VRF {
            push_ref(
                out,
                StructureKind::Vrf,
                sr.vrf.as_str(),
                format!("static_route:{}:vrf", sr.prefix),
            );
        }
    }
    for bgp in &model.routing.bgp_processes {
        if bgp.vrf != DEFAULT_VRF {
            push_ref(
                out,
                StructureKind::Vrf,
                bgp.vrf.as_str(),
                format!("bgp:{}:vrf", bgp.local_as),
            );
        }
        for (pg_name, pg) in &bgp.peer_groups {
            collect_bgp_policy_refs(
                out,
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
                out,
                &ctx,
                nbr.import_policy.as_deref(),
                nbr.export_policy.as_deref(),
                &nbr.import_policy_chain,
                &nbr.export_policy_chain,
                nbr.update_source.as_deref(),
            );
            if let Some(rm) = &nbr.default_originate_route_map {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    rm.as_str(),
                    format!("{ctx}:default_originate_route_map"),
                );
            }
            if let Some(vrf) = &nbr.session_vrf
                && vrf != DEFAULT_VRF
            {
                push_ref(
                    out,
                    StructureKind::Vrf,
                    vrf.as_str(),
                    format!("{ctx}:session_vrf"),
                );
            }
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
                push_ref(out, kind, dl, format!("{ctx}:distribute_list"));
            }
            for fl in [
                nbr.filter_list_in.as_deref(),
                nbr.filter_list_out.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                push_ref(
                    out,
                    StructureKind::AsPathAccessList,
                    fl,
                    format!("{ctx}:filter_list"),
                );
            }
            for cond in &nbr.conditional_advertisements {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    cond.advertise_map.as_str(),
                    format!("{ctx}:advertise_map"),
                );
                push_ref(
                    out,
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
                    out,
                    &ctx,
                    nbr.import_policy.as_deref(),
                    nbr.export_policy.as_deref(),
                    &[],
                    &[],
                    None,
                );
            }
        }
    }
    for ospf in &model.routing.ospf_processes {
        if ospf.vrf != DEFAULT_VRF {
            push_ref(
                out,
                StructureKind::Vrf,
                ospf.vrf.as_str(),
                format!("ospf:{}:vrf", ospf.process_id),
            );
        }
        if let Some(adv) = ospf.advanced.as_deref() {
            for pol in adv.redistribute_policies.values() {
                if let Some(rm) = &pol.route_map {
                    push_ref(
                        out,
                        StructureKind::RoutePolicy,
                        rm.as_str(),
                        format!("ospf:{}:redistribute_route_map", ospf.process_id),
                    );
                }
            }
            if let Some(def) = &adv.default_information_originate
                && let Some(rm) = &def.route_map
            {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    rm.as_str(),
                    format!("ospf:{}:default_originate_route_map", ospf.process_id),
                );
            }
        }
    }
    for isis in &model.routing.isis_processes {
        if isis.vrf != DEFAULT_VRF {
            push_ref(
                out,
                StructureKind::Vrf,
                isis.vrf.as_str(),
                format!("isis:{}:vrf", isis.tag),
            );
        }
        for redist in &isis.redistributions {
            if let Some(rm) = &redist.route_map {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    rm.as_str(),
                    format!("isis:{}:redistribute:route_map", isis.tag),
                );
            }
        }
        for leak in &isis.l2_to_l1_leaks {
            if let Some(rm) = &leak.route_map {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    rm.as_str(),
                    format!("isis:{}:level_leak:route_map", isis.tag),
                );
            }
            if let Some(pl) = &leak.prefix_list {
                push_ref(
                    out,
                    StructureKind::PrefixList,
                    pl.as_str(),
                    format!("isis:{}:level_leak:prefix_list", isis.tag),
                );
            }
            if let Some(acl) = &leak.acl {
                push_ref(
                    out,
                    StructureKind::Ipv4Acl,
                    acl.as_str(),
                    format!("isis:{}:level_leak:acl", isis.tag),
                );
            }
        }
    }
    for eigrp in &model.routing.eigrp_processes {
        if eigrp.vrf != DEFAULT_VRF {
            push_ref(
                out,
                StructureKind::Vrf,
                eigrp.vrf.as_str(),
                format!("eigrp:{}:vrf", eigrp.asn),
            );
        }
        for (src, pol) in [
            ("connected", eigrp.redistribute_connected_policy.as_deref()),
            ("static", eigrp.redistribute_static_policy.as_deref()),
            ("bgp", eigrp.redistribute_bgp_policy.as_deref()),
            ("ospf", eigrp.redistribute_ospf_policy.as_deref()),
        ] {
            if let Some(rm) = pol {
                push_ref(
                    out,
                    StructureKind::RoutePolicy,
                    rm,
                    format!("eigrp:{}:redistribute_{src}", eigrp.asn),
                );
            }
        }
    }
}

fn collect_bgp_policy_refs(
    out: &mut Vec<StructureRef>,
    ctx: &str,
    import_policy: Option<&str>,
    export_policy: Option<&str>,
    import_chain: &[String],
    export_chain: &[String],
    update_source: Option<&str>,
) {
    if let Some(p) = import_policy {
        push_ref(
            out,
            StructureKind::RoutePolicy,
            p,
            format!("{ctx}:import_policy"),
        );
    }
    if let Some(p) = export_policy {
        push_ref(
            out,
            StructureKind::RoutePolicy,
            p,
            format!("{ctx}:export_policy"),
        );
    }
    for p in import_chain {
        push_ref(
            out,
            StructureKind::RoutePolicy,
            p.as_str(),
            format!("{ctx}:import_policy_chain"),
        );
    }
    for p in export_chain {
        push_ref(
            out,
            StructureKind::RoutePolicy,
            p.as_str(),
            format!("{ctx}:export_policy_chain"),
        );
    }
    if let Some(src) = update_source {
        push_ref(
            out,
            StructureKind::Interface,
            src,
            format!("{ctx}:update_source"),
        );
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_policy_references(model: &NeutralConfig, out: &mut Vec<StructureRef>) {
    for (rp_name, rp) in &model.policy.route_policies {
        for (idx, stmt) in rp.statements.iter().enumerate() {
            let ctx = format!("route_policy:{rp_name}:stmt:{idx}");
            for pl in stmt
                .match_prefix_lists
                .iter()
                .chain(&stmt.match_not_prefix_lists)
            {
                push_ref(out, StructureKind::PrefixList, pl.as_str(), &ctx);
            }
            for acl in &stmt.match_acls {
                let kind = if model.ipv6_acls().is_some_and(|m| m.contains_key(acl))
                    && !model.ipv4_acls().is_some_and(|m| m.contains_key(acl))
                {
                    StructureKind::Ipv6Acl
                } else {
                    StructureKind::Ipv4Acl
                };
                push_ref(out, kind, acl.as_str(), &ctx);
            }
            for comm in stmt
                .match_communities
                .iter()
                .chain(&stmt.match_not_communities)
            {
                if !is_literal_bgp_community(comm) {
                    push_ref(out, StructureKind::CommunityList, comm.as_str(), &ctx);
                }
            }
            for comm in stmt
                .set_communities
                .iter()
                .chain(&stmt.add_communities)
                .chain(&stmt.delete_communities)
            {
                if model.policy.community_lists.contains_key(comm) {
                    push_ref(out, StructureKind::CommunityList, comm.as_str(), &ctx);
                }
            }
            for ap in &stmt.match_as_path_lists {
                push_ref(out, StructureKind::AsPathAccessList, ap.as_str(), &ctx);
            }
            if let Some(callee) = &stmt.call_policy {
                push_ref(out, StructureKind::RoutePolicy, callee.as_str(), &ctx);
            }
            for sub in &stmt.match_policies {
                push_ref(out, StructureKind::RoutePolicy, sub.as_str(), &ctx);
            }
            for cond in &stmt.match_conditions {
                push_ref(out, StructureKind::RouteCondition, cond.as_str(), &ctx);
            }
            for inst in &stmt.match_instances {
                if inst != DEFAULT_VRF && !inst.eq_ignore_ascii_case("master") {
                    push_ref(out, StructureKind::Vrf, inst.as_str(), &ctx);
                }
            }
            for iface in &stmt.match_interfaces {
                push_ref(out, StructureKind::Interface, iface.as_str(), &ctx);
            }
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
    if parts.len() == 3
        && (parts[0].eq_ignore_ascii_case("large")
            || parts[0].eq_ignore_ascii_case("rt")
            || parts[0].eq_ignore_ascii_case("soo")
            || parts.iter().all(|p| p.parse::<u32>().is_ok()))
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_security_references(model: &NeutralConfig, out: &mut Vec<StructureRef>) {
    let Some(sec) = model.security.as_deref() else {
        return;
    };
    for (acl_name, acl) in &sec.ipv4_acls {
        for line in &acl.lines {
            for og in [
                line.src_object_group.as_deref(),
                line.dst_object_group.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                push_ref(
                    out,
                    StructureKind::NetworkObjectGroup,
                    og,
                    format!("ipv4_acl:{acl_name}:object_group"),
                );
            }
            if let Some(sog) = &line.service_object_group {
                push_ref(
                    out,
                    StructureKind::ServiceObjectGroup,
                    sog.as_str(),
                    format!("ipv4_acl:{acl_name}:service_object_group"),
                );
            }
        }
    }
    for (acl_name, acl) in &sec.ipv6_acls {
        for line in &acl.lines {
            for og in [
                line.src_object_group.as_deref(),
                line.dst_object_group.as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                push_ref(
                    out,
                    StructureKind::NetworkObjectGroup,
                    og,
                    format!("ipv6_acl:{acl_name}:object_group"),
                );
            }
            if let Some(sog) = &line.service_object_group {
                push_ref(
                    out,
                    StructureKind::ServiceObjectGroup,
                    sog.as_str(),
                    format!("ipv6_acl:{acl_name}:service_object_group"),
                );
            }
        }
    }
    for (og_name, og) in &sec.network_object_groups {
        for nested in &og.nested_groups {
            push_ref(
                out,
                StructureKind::NetworkObjectGroup,
                nested.as_str(),
                format!("network_object_group:{og_name}:nested"),
            );
        }
    }
    for (sog_name, sog) in &sec.service_object_groups {
        for nested in &sog.nested_groups {
            push_ref(
                out,
                StructureKind::ServiceObjectGroup,
                nested.as_str(),
                format!("service_object_group:{sog_name}:nested"),
            );
        }
    }
    for (z_name, zone) in &sec.security_zones {
        for iface in &zone.interfaces {
            push_ref(
                out,
                StructureKind::Interface,
                iface.as_str(),
                format!("security_zone:{z_name}:interface"),
            );
        }
    }
    for rule in &sec.zone_policies {
        let ctx = format!("zone_policy:{}", rule.name);
        for z in rule.src_zones.iter().chain(rule.dst_zones.iter()) {
            if !z.eq_ignore_ascii_case("any") {
                push_ref(out, StructureKind::SecurityZone, z, &ctx);
            }
        }
        for og in rule
            .src_object_groups
            .iter()
            .chain(rule.dst_object_groups.iter())
        {
            push_ref(out, StructureKind::NetworkObjectGroup, og, &ctx);
        }
        for acl in &rule.match_ipv4_acls {
            push_ref(out, StructureKind::Ipv4Acl, acl.as_str(), &ctx);
        }
        for acl in &rule.match_ipv6_acls {
            push_ref(out, StructureKind::Ipv6Acl, acl.as_str(), &ctx);
        }
    }
    for rule in &sec.nat_rules {
        let ctx = format!("nat_rule:{}", rule.name);
        if let Some(vrf) = &rule.vrf
            && vrf != DEFAULT_VRF
        {
            push_ref(out, StructureKind::Vrf, vrf.as_str(), &ctx);
        }
        if let Some(acl) = &rule.match_acl {
            push_ref(out, StructureKind::Ipv4Acl, acl.as_str(), &ctx);
        }
        if let Some(pool) = &rule.pool_name {
            push_ref(out, StructureKind::NatPool, pool.as_str(), &ctx);
        }
        if let Some(rm) = &rule.match_route_map {
            push_ref(out, StructureKind::RoutePolicy, rm.as_str(), &ctx);
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn collect_overlay_and_service_references(model: &NeutralConfig, out: &mut Vec<StructureRef>) {
    if let Some(ov) = model.overlays.as_deref() {
        for (&vni, cfg) in &ov.vxlan_vnis {
            let ctx = format!("vxlan_vni:{vni}");
            if let Some(vid) = cfg.vlan {
                push_ref(out, StructureKind::Vlan, vid.to_string(), &ctx);
            }
            if let Some(vrf) = &cfg.vrf
                && vrf != DEFAULT_VRF
            {
                push_ref(out, StructureKind::Vrf, vrf.as_str(), &ctx);
            }
            if let Some(src) = &cfg.source_interface {
                push_ref(out, StructureKind::Interface, src.as_str(), &ctx);
            }
        }
    }
    if let Some(mlag) = model.mlag() {
        if let Some(li) = &mlag.local_interface {
            push_ref(
                out,
                StructureKind::Interface,
                li.as_str(),
                "mlag:local_interface",
            );
        }
        if let Some(pl) = &mlag.peer_link {
            push_ref(out, StructureKind::Interface, pl.as_str(), "mlag:peer_link");
        }
    }
    if let Some(pbrs) = model.pbr_policies() {
        for (pbr_name, pbr) in pbrs {
            let ctx = format!("pbr_policy:{pbr_name}");
            for entry in &pbr.entries {
                if let Some(acl) = &entry.match_acl {
                    push_ref(out, StructureKind::Ipv4Acl, acl.as_str(), &ctx);
                }
                if let Some(vrf) = &entry.set_next_vrf
                    && vrf != DEFAULT_VRF
                {
                    push_ref(out, StructureKind::Vrf, vrf.as_str(), &ctx);
                }
            }
        }
    }
    if let Some(svc) = model.services.as_deref() {
        for (vs_name, vs) in &svc.virtual_servers {
            let ctx = format!("virtual_server:{vs_name}");
            if vs.vrf != DEFAULT_VRF {
                push_ref(out, StructureKind::Vrf, vs.vrf.as_str(), &ctx);
            }
            push_ref(out, StructureKind::LbPool, vs.pool_name.as_str(), &ctx);
            if let Some(acl) = &vs.source_filter_acl {
                push_ref(out, StructureKind::Ipv4Acl, acl.as_str(), &ctx);
            }
        }
        for (pm_name, pm) in &svc.qos_policy_maps {
            let ctx = format!("qos_policy_map:{pm_name}");
            for cls in &pm.classes {
                if !cls.class_name.eq_ignore_ascii_case("class-default") {
                    push_ref(
                        out,
                        StructureKind::QosClassMap,
                        cls.class_name.as_str(),
                        &ctx,
                    );
                }
                if let Some(child_pm) = &cls.service_policy {
                    push_ref(out, StructureKind::QosPolicyMap, child_pm.as_str(), &ctx);
                }
            }
        }
    }
}

fn collect_management_references(model: &NeutralConfig, out: &mut Vec<StructureRef>) {
    let Some(mgmt) = model.management.as_deref() else {
        return;
    };
    for (gname, grp) in &mgmt.aaa.server_groups {
        if let Some(vrf) = &grp.vrf
            && vrf != DEFAULT_VRF
        {
            push_ref(
                out,
                StructureKind::Vrf,
                vrf.as_str(),
                format!("aaa_group:{gname}:vrf"),
            );
        }
        if let Some(src) = &grp.source_iface {
            push_ref(
                out,
                StructureKind::Interface,
                src.as_str(),
                format!("aaa_group:{gname}:source_iface"),
            );
        }
    }
    if let Some(ssh) = &mgmt.access.ssh {
        if let Some(vrf) = &ssh.vrf
            && vrf != DEFAULT_VRF
        {
            push_ref(out, StructureKind::Vrf, vrf.as_str(), "management:ssh:vrf");
        }
        if let Some(acl) = &ssh.acl_ipv4 {
            push_ref(
                out,
                StructureKind::Ipv4Acl,
                acl.as_str(),
                "management:ssh:acl_ipv4",
            );
        }
        if let Some(acl) = &ssh.acl_ipv6 {
            push_ref(
                out,
                StructureKind::Ipv6Acl,
                acl.as_str(),
                "management:ssh:acl_ipv6",
            );
        }
    }
    for line in &mgmt.access.vty_lines {
        if let Some(acl) = &line.acl_in_v4 {
            push_ref(
                out,
                StructureKind::Ipv4Acl,
                acl.as_str(),
                format!("management:line:{}:acl_in_v4", line.name),
            );
        }
        if let Some(acl) = &line.acl_in_v6 {
            push_ref(
                out,
                StructureKind::Ipv6Acl,
                acl.as_str(),
                format!("management:line:{}:acl_in_v6", line.name),
            );
        }
    }
    if let Some(acl) = &mgmt.copp.host_protect_acl_v4 {
        push_ref(
            out,
            StructureKind::Ipv4Acl,
            acl.as_str(),
            "management:copp:acl_v4",
        );
    }
    if let Some(acl) = &mgmt.copp.host_protect_acl_v6 {
        push_ref(
            out,
            StructureKind::Ipv6Acl,
            acl.as_str(),
            "management:copp:acl_v6",
        );
    }
    if let Some(pm) = &mgmt.copp.service_policy_in {
        push_ref(
            out,
            StructureKind::QosPolicyMap,
            pm.as_str(),
            "management:copp:service_policy_in",
        );
    }
    if let Some(pm) = &mgmt.copp.service_policy_out {
        push_ref(
            out,
            StructureKind::QosPolicyMap,
            pm.as_str(),
            "management:copp:service_policy_out",
        );
    }
}
