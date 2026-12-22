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

fn sort_and_dedup_refs(refs: &mut Vec<StructureRef>) {
    refs.sort_by(|a, b| {
        (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
    });
    refs.dedup();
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
        let mut refs = RefCollector::default();
        collect_definitions(model, &mut defined);
        refs.collect_all(model, vendor_ext);
        sort_and_dedup_refs(&mut refs.0);
        Self {
            defined,
            references: refs.0,
        }
    }

    /// Computes the complete [`StructureGraph`] for a 3-ring [`DeviceConfig`],
    /// including any optional CLI provenance entries when `LoweringOptions::retain_provenance` was enabled.
    #[must_use]
    pub fn from_device(device: &DeviceConfig) -> Self {
        let mut graph = Self::from_model_with_ext(&device.neutral, device.vendor_ext.as_deref());
        if let Some(prov) = device.provenance.as_deref() {
            graph.defined.extend(prov.definition_lines.keys().cloned());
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
            sort_and_dedup_refs(&mut graph.references);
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
        let mut unused: BTreeSet<StructureId> = self
            .defined
            .iter()
            .filter(|id| {
                is_unused_eligible(id)
                    && !(id.kind == StructureKind::ServiceObjectGroup
                        && id.name.eq_ignore_ascii_case("ALL"))
                    && !referenced.contains(id)
            })
            .cloned()
            .collect();
        if let Some(d) = dormant {
            unused.extend(d.iter().filter(|id| !referenced.contains(id)).cloned());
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

fn push_defs<S: Into<String>>(
    defined: &mut BTreeSet<StructureId>,
    kind: StructureKind,
    names: impl IntoIterator<Item = S>,
) {
    defined.extend(names.into_iter().map(|n| StructureId::new(kind, n)));
}

fn push_catalog_defs<V>(
    defined: &mut BTreeSet<StructureId>,
    kind: StructureKind,
    map: &crate::catalog::CatalogMap<V>,
) {
    push_defs(defined, kind, map.keys().map(AsRef::<str>::as_ref));
}

fn collect_definitions(model: &NeutralConfig, defined: &mut BTreeSet<StructureId>) {
    push_defs(defined, StructureKind::Vrf, model.vrfs.keys());
    push_defs(defined, StructureKind::Interface, model.interfaces.keys());
    push_catalog_defs(
        defined,
        StructureKind::PrefixList,
        &model.policy.prefix_lists,
    );
    push_catalog_defs(
        defined,
        StructureKind::RoutePolicy,
        &model.policy.route_policies,
    );
    push_catalog_defs(
        defined,
        StructureKind::CommunityList,
        &model.policy.community_lists,
    );
    push_catalog_defs(
        defined,
        StructureKind::AsPathAccessList,
        &model.policy.as_path_lists,
    );
    push_catalog_defs(
        defined,
        StructureKind::RouteCondition,
        &model.policy.route_conditions,
    );
    push_defs(
        defined,
        StructureKind::BfdProfile,
        model.routing.bfd_profiles.keys(),
    );

    if let Some(sw) = model.switching.as_deref() {
        push_defs(
            defined,
            StructureKind::Vlan,
            sw.vlans.keys().map(ToString::to_string),
        );
    }
    if let Some(sec) = model.security.as_deref() {
        push_catalog_defs(defined, StructureKind::Ipv4Acl, &sec.ipv4_acls);
        push_catalog_defs(defined, StructureKind::Ipv6Acl, &sec.ipv6_acls);
        push_catalog_defs(
            defined,
            StructureKind::NetworkObjectGroup,
            &sec.network_object_groups,
        );
        push_catalog_defs(
            defined,
            StructureKind::ServiceObjectGroup,
            &sec.service_object_groups,
        );
        push_catalog_defs(
            defined,
            StructureKind::ServiceObjectGroup,
            &sec.application_groups,
        );
        push_defs(defined, StructureKind::NatPool, sec.nat_pools.keys());
        push_defs(
            defined,
            StructureKind::SecurityZone,
            sec.security_zones.keys(),
        );
        push_defs(
            defined,
            StructureKind::FirewallPolicy,
            sec.zone_policies.iter().map(|r| r.name.as_str()),
        );
    }
    if let Some(pbrs) = model.pbr_policies() {
        push_defs(defined, StructureKind::PbrPolicy, pbrs.keys());
    }
    if let Some(svc) = model.services.as_deref() {
        push_defs(defined, StructureKind::LbPool, svc.lb_pools.keys());
        push_defs(
            defined,
            StructureKind::VirtualServer,
            svc.virtual_servers.keys(),
        );
        push_defs(
            defined,
            StructureKind::NacUserRole,
            svc.nac_user_roles.keys(),
        );
        push_defs(
            defined,
            StructureKind::QosClassMap,
            svc.qos_class_maps.keys(),
        );
        push_defs(
            defined,
            StructureKind::QosPolicyMap,
            svc.qos_policy_maps.keys(),
        );
    }
    if let Some(dormant) = model.dormant_structures.as_deref() {
        defined.extend(dormant.iter().cloned());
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

#[derive(Default)]
struct RefCollector(Vec<StructureRef>);

impl RefCollector {
    fn push(&mut self, kind: StructureKind, name: impl Into<String>, context: impl Into<String>) {
        let name = name.into();
        if !name.is_empty() {
            self.0.push(StructureRef {
                target: StructureId::new(kind, name),
                context: context.into(),
                line_text: None,
            });
        }
    }

    fn opt<S: Into<String>>(
        &mut self,
        kind: StructureKind,
        name: Option<S>,
        context: impl FnOnce() -> String,
    ) {
        if let Some(n) = name {
            self.push(kind, n, context());
        }
    }

    fn opt_ctx<S: Into<String>>(&mut self, kind: StructureKind, name: Option<S>, context: &str) {
        if let Some(n) = name {
            self.push(kind, n, context);
        }
    }

    fn vrf(&mut self, vrf: &str, context: impl FnOnce() -> String) {
        if vrf != DEFAULT_VRF {
            self.push(StructureKind::Vrf, vrf, context());
        }
    }

    fn opt_vrf(&mut self, vrf: Option<&str>, context: impl FnOnce() -> String) {
        if let Some(v) = vrf {
            self.vrf(v, context);
        }
    }

    fn opt_vrf_ctx(&mut self, vrf: Option<&str>, context: &str) {
        if let Some(v) = vrf
            && v != DEFAULT_VRF
        {
            self.push(StructureKind::Vrf, v, context);
        }
    }

    fn many<'a>(
        &mut self,
        kind: StructureKind,
        names: impl IntoIterator<Item = &'a str>,
        context: &str,
    ) {
        for n in names {
            self.push(kind, n, context);
        }
    }

    fn collect_all(&mut self, model: &NeutralConfig, vendor_ext: Option<&VendorExtension>) {
        self.collect_interfaces(model);
        self.collect_vrfs_and_routing(model);
        self.collect_policies(model);
        self.collect_security(model);
        self.collect_overlays_and_services(model);
        self.collect_management(model);
        if let Some(ext) = vendor_ext {
            for (iface, peer) in &ext.data().interface_peers {
                self.push(
                    StructureKind::Interface,
                    peer.as_str(),
                    format!("interface:{iface}:peer"),
                );
            }
            for (rg_name, rg) in &ext.data().rib_groups {
                self.opt(
                    StructureKind::RoutePolicy,
                    rg.import_policy.as_deref(),
                    || format!("rib_group:{rg_name}:import_policy"),
                );
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn collect_interfaces(&mut self, model: &NeutralConfig) {
        let has_vlan_1 = model
            .switching
            .as_deref()
            .is_some_and(|sw| sw.vlans.contains_key(&1));
        for (ifname, iface) in &model.interfaces {
            self.opt_vrf(iface.vrf(), || format!("interface:{ifname}:vrf"));
            for (kind, label, opt) in [
                (
                    StructureKind::Interface,
                    "unnumbered_donor",
                    iface.unnumbered_donor(),
                ),
                (StructureKind::Interface, "bundle_id", iface.bundle_id()),
                (
                    StructureKind::QosPolicyMap,
                    "service_policy_in",
                    iface
                        .services
                        .as_deref()
                        .and_then(|s| s.service_policy_in.as_deref()),
                ),
                (
                    StructureKind::QosPolicyMap,
                    "service_policy_out",
                    iface
                        .services
                        .as_deref()
                        .and_then(|s| s.service_policy_out.as_deref()),
                ),
                (
                    StructureKind::Ipv4Acl,
                    "ingress_ipv4_acl",
                    iface.ingress_ipv4_acl(),
                ),
                (
                    StructureKind::Ipv4Acl,
                    "egress_ipv4_acl",
                    iface.egress_ipv4_acl(),
                ),
                (
                    StructureKind::Ipv6Acl,
                    "ingress_ipv6_acl",
                    iface.ingress_ipv6_acl(),
                ),
                (
                    StructureKind::Ipv6Acl,
                    "egress_ipv6_acl",
                    iface.egress_ipv6_acl(),
                ),
                (StructureKind::PbrPolicy, "pbr_policy", iface.pbr_policy()),
                (
                    StructureKind::PbrPolicy,
                    "ipv6_pbr_policy",
                    iface.ipv6_pbr_policy(),
                ),
                (
                    StructureKind::BfdProfile,
                    "bfd_profile",
                    iface.bfd().and_then(|b| b.profile.as_deref()),
                ),
                (
                    StructureKind::BfdProfile,
                    "isis_bfd_profile",
                    iface
                        .isis()
                        .and_then(|i| i.bfd.as_ref())
                        .and_then(|b| b.profile.as_deref()),
                ),
            ] {
                self.opt(kind, opt, || format!("interface:{ifname}:{label}"));
            }
            for arp in iface.static_arp_entries() {
                self.opt(
                    StructureKind::Interface,
                    arp.l2_interface.as_deref(),
                    || format!("interface:{ifname}:static_arp:l2_interface"),
                );
            }
            if let Some(svi_vid) = parse_svi_vlan_id(ifname)
                && model.vlans().is_some_and(|v| v.contains_key(&svi_vid))
            {
                self.push(
                    StructureKind::Vlan,
                    svi_vid.to_string(),
                    format!("interface:{ifname}:svi_vlan"),
                );
            }
            for (label, vid) in [
                ("access_vlan", iface.access_vlan()),
                ("native_vlan", iface.native_vlan()),
            ] {
                if let Some(v) = vid
                    && (v != 1 || has_vlan_1)
                {
                    self.push(
                        StructureKind::Vlan,
                        v.to_string(),
                        format!("interface:{ifname}:{label}"),
                    );
                }
            }
            if let Some(vlans) = iface.allowed_vlans()
                && vlans.len() < 4090
            {
                let ctx = format!("interface:{ifname}:allowed_vlans");
                for vid in vlans {
                    if vid != 1 || has_vlan_1 {
                        self.push(StructureKind::Vlan, vid.to_string(), &ctx);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn collect_vrfs_and_routing(&mut self, model: &NeutralConfig) {
        for (vrf_name, vrf) in &model.vrfs {
            if let Some(leak) = vrf.leak_policy.as_deref() {
                self.opt(
                    StructureKind::RoutePolicy,
                    leak.import_route_map.as_deref(),
                    || format!("vrf:{vrf_name}:import_route_map"),
                );
                self.opt(
                    StructureKind::RoutePolicy,
                    leak.export_route_map.as_deref(),
                    || format!("vrf:{vrf_name}:export_route_map"),
                );
            }
        }
        for sr in &model.routing.static_routes {
            self.vrf(&sr.vrf, || format!("static_route:{}:vrf", sr.prefix));
        }
        for bgp in &model.routing.bgp_processes {
            self.vrf(&bgp.vrf, || format!("bgp:{}:vrf", bgp.local_as));
            for (pg_name, pg) in &bgp.peer_groups {
                self.collect_bgp_peer(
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
                self.collect_bgp_peer(
                    &ctx,
                    nbr.import_policy.as_deref(),
                    nbr.export_policy.as_deref(),
                    &nbr.import_policy_chain,
                    &nbr.export_policy_chain,
                    nbr.update_source.as_deref(),
                );
                self.opt(
                    StructureKind::RoutePolicy,
                    nbr.default_originate_route_map.as_deref(),
                    || format!("{ctx}:default_originate_route_map"),
                );
                self.opt_vrf(nbr.session_vrf.as_deref(), || format!("{ctx}:session_vrf"));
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
                    self.push(kind, dl, format!("{ctx}:distribute_list"));
                }
                for fl in [
                    nbr.filter_list_in.as_deref(),
                    nbr.filter_list_out.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    self.push(
                        StructureKind::AsPathAccessList,
                        fl,
                        format!("{ctx}:filter_list"),
                    );
                }
                for cond in &nbr.conditional_advertisements {
                    self.push(
                        StructureKind::RoutePolicy,
                        &cond.advertise_map,
                        format!("{ctx}:advertise_map"),
                    );
                    self.push(
                        StructureKind::RoutePolicy,
                        &cond.condition_map,
                        format!("{ctx}:condition_map"),
                    );
                }
            }
            if let Some(v6) = &bgp.ipv6_unicast {
                for nbr in &v6.activated_neighbors {
                    let ctx = format!("bgp:{}:ipv6_neighbor:{}", bgp.local_as, nbr.peer_ip);
                    self.collect_bgp_peer(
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
            self.vrf(&ospf.vrf, || format!("ospf:{}:vrf", ospf.process_id));
            if let Some(adv) = ospf.advanced.as_deref() {
                for pol in adv.redistribute_policies.values() {
                    self.opt(StructureKind::RoutePolicy, pol.route_map.as_deref(), || {
                        format!("ospf:{}:redistribute_route_map", ospf.process_id)
                    });
                }
                self.opt(
                    StructureKind::RoutePolicy,
                    adv.default_information_originate
                        .as_ref()
                        .and_then(|d| d.route_map.as_deref()),
                    || format!("ospf:{}:default_originate_route_map", ospf.process_id),
                );
            }
        }
        for isis in &model.routing.isis_processes {
            self.vrf(&isis.vrf, || format!("isis:{}:vrf", isis.tag));
            for redist in &isis.redistributions {
                self.opt(
                    StructureKind::RoutePolicy,
                    redist.route_map.as_deref(),
                    || format!("isis:{}:redistribute:route_map", isis.tag),
                );
            }
            for leak in &isis.l2_to_l1_leaks {
                self.opt(
                    StructureKind::RoutePolicy,
                    leak.route_map.as_deref(),
                    || format!("isis:{}:level_leak:route_map", isis.tag),
                );
                self.opt(
                    StructureKind::PrefixList,
                    leak.prefix_list.as_deref(),
                    || format!("isis:{}:level_leak:prefix_list", isis.tag),
                );
                self.opt(StructureKind::Ipv4Acl, leak.acl.as_deref(), || {
                    format!("isis:{}:level_leak:acl", isis.tag)
                });
            }
        }
        for eigrp in &model.routing.eigrp_processes {
            self.vrf(&eigrp.vrf, || format!("eigrp:{}:vrf", eigrp.asn));
            for (src, pol) in [
                ("connected", eigrp.redistribute_connected_policy.as_deref()),
                ("static", eigrp.redistribute_static_policy.as_deref()),
                ("bgp", eigrp.redistribute_bgp_policy.as_deref()),
                ("ospf", eigrp.redistribute_ospf_policy.as_deref()),
            ] {
                self.opt(StructureKind::RoutePolicy, pol, || {
                    format!("eigrp:{}:redistribute_{src}", eigrp.asn)
                });
            }
        }
    }

    fn collect_bgp_peer(
        &mut self,
        ctx: &str,
        import_policy: Option<&str>,
        export_policy: Option<&str>,
        import_chain: &[String],
        export_chain: &[String],
        update_source: Option<&str>,
    ) {
        self.opt(StructureKind::RoutePolicy, import_policy, || {
            format!("{ctx}:import_policy")
        });
        self.opt(StructureKind::RoutePolicy, export_policy, || {
            format!("{ctx}:export_policy")
        });
        self.many(
            StructureKind::RoutePolicy,
            import_chain.iter().map(String::as_str),
            &format!("{ctx}:import_policy_chain"),
        );
        self.many(
            StructureKind::RoutePolicy,
            export_chain.iter().map(String::as_str),
            &format!("{ctx}:export_policy_chain"),
        );
        self.opt(StructureKind::Interface, update_source, || {
            format!("{ctx}:update_source")
        });
    }

    fn collect_policies(&mut self, model: &NeutralConfig) {
        for (rp_name, rp) in &model.policy.route_policies {
            for (idx, stmt) in rp.statements.iter().enumerate() {
                let ctx = format!("route_policy:{rp_name}:stmt:{idx}");
                self.many(
                    StructureKind::PrefixList,
                    stmt.match_prefix_lists
                        .iter()
                        .chain(&stmt.match_not_prefix_lists)
                        .map(String::as_str),
                    &ctx,
                );
                for acl in &stmt.match_acls {
                    self.push(acl_kind(model, acl), acl.as_str(), &ctx);
                }
                self.many(
                    StructureKind::CommunityList,
                    stmt.match_communities
                        .iter()
                        .chain(&stmt.match_not_communities)
                        .filter(|c| !is_literal_bgp_community(c))
                        .map(String::as_str),
                    &ctx,
                );
                self.many(
                    StructureKind::CommunityList,
                    stmt.set_communities
                        .iter()
                        .chain(&stmt.add_communities)
                        .chain(&stmt.delete_communities)
                        .filter(|c| model.policy.community_lists.contains_key(c))
                        .map(String::as_str),
                    &ctx,
                );
                self.many(
                    StructureKind::AsPathAccessList,
                    stmt.match_as_path_lists.iter().map(String::as_str),
                    &ctx,
                );
                self.opt_ctx(
                    StructureKind::RoutePolicy,
                    stmt.call_policy.as_deref(),
                    &ctx,
                );
                self.many(
                    StructureKind::RoutePolicy,
                    stmt.match_policies.iter().map(String::as_str),
                    &ctx,
                );
                self.many(
                    StructureKind::RouteCondition,
                    stmt.match_conditions.iter().map(String::as_str),
                    &ctx,
                );
                self.many(
                    StructureKind::Vrf,
                    stmt.match_instances
                        .iter()
                        .filter(|i| *i != DEFAULT_VRF && !i.eq_ignore_ascii_case("master"))
                        .map(String::as_str),
                    &ctx,
                );
                self.many(
                    StructureKind::Interface,
                    stmt.match_interfaces.iter().map(String::as_str),
                    &ctx,
                );
            }
        }
    }

    fn collect_acl_og_refs<P>(
        &mut self,
        prefix: &str,
        acl_name: &str,
        lines: &[crate::schema::AclEntry<P>],
    ) {
        let og_ctx = format!("{prefix}:{acl_name}:object_group");
        let sog_ctx = format!("{prefix}:{acl_name}:service_object_group");
        for l in lines {
            for og in [l.src_object_group.as_deref(), l.dst_object_group.as_deref()]
                .into_iter()
                .flatten()
            {
                self.push(StructureKind::NetworkObjectGroup, og, &og_ctx);
            }
            self.opt_ctx(
                StructureKind::ServiceObjectGroup,
                l.service_object_group.as_deref(),
                &sog_ctx,
            );
        }
    }

    fn is_defined_service_group(
        model: &NeutralConfig,
        sec: &crate::security::SecurityConfig,
        name: &str,
    ) -> bool {
        !name.eq_ignore_ascii_case("ALL")
            && !name.eq_ignore_ascii_case("any")
            && (sec.service_object_groups.contains_key(name)
                || sec.application_groups.contains_key(name)
                || model.dormant_structures.as_deref().is_some_and(|d| {
                    d.contains(&StructureId::new(StructureKind::ServiceObjectGroup, name))
                }))
    }

    fn collect_security(&mut self, model: &NeutralConfig) {
        let Some(sec) = model.security.as_deref() else {
            return;
        };
        for (acl_name, acl) in &sec.ipv4_acls {
            self.collect_acl_og_refs("ipv4_acl", acl_name, &acl.lines);
        }
        for (acl_name, acl) in &sec.ipv6_acls {
            self.collect_acl_og_refs("ipv6_acl", acl_name, &acl.lines);
        }
        for (og_name, og) in &sec.network_object_groups {
            self.many(
                StructureKind::NetworkObjectGroup,
                og.nested_groups().iter().map(crate::SharedStr::as_str),
                &format!("network_object_group:{og_name}:nested"),
            );
        }
        for (sog_name, sog) in &sec.service_object_groups {
            self.many(
                StructureKind::ServiceObjectGroup,
                sog.nested_groups.iter().map(String::as_str),
                &format!("service_object_group:{sog_name}:nested"),
            );
        }
        for (ag_name, ag) in &sec.application_groups {
            let ctx = format!("application_group:{ag_name}:member");
            self.many(
                StructureKind::ServiceObjectGroup,
                ag.members
                    .iter()
                    .filter(|m| Self::is_defined_service_group(model, sec, m))
                    .map(String::as_str),
                &ctx,
            );
        }
        for (z_name, zone) in &sec.security_zones {
            self.many(
                StructureKind::Interface,
                zone.interfaces.iter().map(String::as_str),
                &format!("security_zone:{z_name}:interface"),
            );
        }
        for rule in &sec.zone_policies {
            let ctx = format!("zone_policy:{}", rule.name);
            self.many(
                StructureKind::SecurityZone,
                rule.src_zones
                    .iter()
                    .chain(rule.dst_zones.iter())
                    .filter(|z| !z.eq_ignore_ascii_case("any")),
                &ctx,
            );
            self.many(
                StructureKind::NetworkObjectGroup,
                rule.src_object_groups
                    .iter()
                    .chain(rule.dst_object_groups.iter()),
                &ctx,
            );
            self.many(
                StructureKind::ServiceObjectGroup,
                rule.applications
                    .iter()
                    .filter(|app| Self::is_defined_service_group(model, sec, app)),
                &ctx,
            );
            self.many(
                StructureKind::Ipv4Acl,
                rule.match_ipv4_acls().iter().map(String::as_str),
                &ctx,
            );
            self.many(
                StructureKind::Ipv6Acl,
                rule.match_ipv6_acls().iter().map(String::as_str),
                &ctx,
            );
        }
        for rule in &sec.nat_rules {
            let ctx = format!("nat_rule:{}", rule.name);
            self.opt_vrf_ctx(rule.vrf.as_deref(), &ctx);
            if let Some(acl) = rule.match_acl.as_deref() {
                self.push(acl_kind(model, acl), acl, &ctx);
            }
            self.opt_ctx(StructureKind::NatPool, rule.pool_name.as_deref(), &ctx);
            self.opt_ctx(
                StructureKind::RoutePolicy,
                rule.match_route_map.as_deref(),
                &ctx,
            );
        }
    }

    fn collect_overlays_and_services(&mut self, model: &NeutralConfig) {
        if let Some(ov) = model.overlays.as_deref() {
            for (&vni, cfg) in &ov.vxlan_vnis {
                let ctx = format!("vxlan_vni:{vni}");
                self.opt_ctx(StructureKind::Vlan, cfg.vlan.map(|v| v.to_string()), &ctx);
                self.opt_vrf_ctx(cfg.vrf.as_deref(), &ctx);
                self.opt_ctx(
                    StructureKind::Interface,
                    cfg.source_interface.as_deref(),
                    &ctx,
                );
            }
        }
        if let Some(mlag) = model.mlag() {
            self.opt_ctx(
                StructureKind::Interface,
                mlag.local_interface.as_deref(),
                "mlag:local_interface",
            );
            self.opt_ctx(
                StructureKind::Interface,
                mlag.peer_link.as_deref(),
                "mlag:peer_link",
            );
        }
        self.collect_pbr_policy_refs(model);
        if let Some(svc) = model.services.as_deref() {
            for (vs_name, vs) in &svc.virtual_servers {
                let ctx = format!("virtual_server:{vs_name}");
                self.vrf(&vs.vrf, || ctx.clone());
                self.push(StructureKind::LbPool, vs.pool_name.as_str(), &ctx);
                if let Some(acl) = vs.source_filter_acl.as_deref() {
                    self.push(acl_kind(model, acl), acl, &ctx);
                }
            }
            for (pm_name, pm) in &svc.qos_policy_maps {
                let ctx = format!("qos_policy_map:{pm_name}");
                for cls in &pm.classes {
                    if !cls.class_name.eq_ignore_ascii_case("class-default") {
                        self.push(StructureKind::QosClassMap, cls.class_name.as_str(), &ctx);
                    }
                    self.opt_ctx(
                        StructureKind::QosPolicyMap,
                        cls.service_policy.as_deref(),
                        &ctx,
                    );
                }
            }
        }
    }

    fn collect_pbr_policy_refs(&mut self, model: &NeutralConfig) {
        let Some(pbrs) = model.pbr_policies() else {
            return;
        };
        for (pbr_name, pbr) in pbrs {
            let ctx = format!("pbr_policy:{pbr_name}");
            for entry in &pbr.entries {
                for acl in entry.effective_acls() {
                    let has_v4 = model.ipv4_acls().is_some_and(|m| m.contains_key(acl));
                    let has_v6 = model.ipv6_acls().is_some_and(|m| m.contains_key(acl));
                    if has_v6 && !has_v4 {
                        self.push(StructureKind::Ipv6Acl, acl, &ctx);
                    } else {
                        self.push(StructureKind::Ipv4Acl, acl, &ctx);
                        if has_v6 {
                            self.push(StructureKind::Ipv6Acl, acl, &ctx);
                        }
                    }
                }
                self.many(
                    StructureKind::PrefixList,
                    entry.match_prefix_lists.iter().map(String::as_str),
                    &ctx,
                );
                self.opt_vrf_ctx(entry.set_next_vrf.as_deref(), &ctx);
                self.opt_ctx(
                    StructureKind::Interface,
                    entry.set_interface.as_deref(),
                    &ctx,
                );
                for nh in &entry.next_hops {
                    self.opt_vrf_ctx(nh.vrf.as_deref(), &ctx);
                }
            }
        }
    }

    fn collect_management(&mut self, model: &NeutralConfig) {
        let Some(mgmt) = model.management.as_deref() else {
            return;
        };
        for (gname, grp) in &mgmt.aaa.server_groups {
            self.opt_vrf(grp.vrf.as_deref(), || format!("aaa_group:{gname}:vrf"));
            self.opt(
                StructureKind::Interface,
                grp.source_iface.as_deref(),
                || format!("aaa_group:{gname}:source_iface"),
            );
        }
        if let Some(ssh) = &mgmt.access.ssh {
            self.opt_vrf_ctx(ssh.vrf.as_deref(), "management:ssh:vrf");
            self.opt_ctx(
                StructureKind::Ipv4Acl,
                ssh.acl_ipv4.as_deref(),
                "management:ssh:acl_ipv4",
            );
            self.opt_ctx(
                StructureKind::Ipv6Acl,
                ssh.acl_ipv6.as_deref(),
                "management:ssh:acl_ipv6",
            );
        }
        for line in &mgmt.access.vty_lines {
            self.opt(StructureKind::Ipv4Acl, line.acl_in_v4.as_deref(), || {
                format!("management:line:{}:acl_in_v4", line.name)
            });
            self.opt(StructureKind::Ipv6Acl, line.acl_in_v6.as_deref(), || {
                format!("management:line:{}:acl_in_v6", line.name)
            });
        }
        self.opt_ctx(
            StructureKind::Ipv4Acl,
            mgmt.copp.host_protect_acl_v4.as_deref(),
            "management:copp:acl_v4",
        );
        self.opt_ctx(
            StructureKind::Ipv6Acl,
            mgmt.copp.host_protect_acl_v6.as_deref(),
            "management:copp:acl_v6",
        );
        self.opt_ctx(
            StructureKind::QosPolicyMap,
            mgmt.copp.service_policy_in.as_deref(),
            "management:copp:service_policy_in",
        );
        self.opt_ctx(
            StructureKind::QosPolicyMap,
            mgmt.copp.service_policy_out.as_deref(),
            "management:copp:service_policy_out",
        );
    }
}

fn acl_kind(model: &NeutralConfig, acl: &str) -> StructureKind {
    if model.ipv6_acls().is_some_and(|m| m.contains_key(acl))
        && !model.ipv4_acls().is_some_and(|m| m.contains_key(acl))
    {
        StructureKind::Ipv6Acl
    } else {
        StructureKind::Ipv4Acl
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
