use super::{BTreeSet, NetworkSnapshot, StructureId, StructureKind, structure_kind_name};

// ============================================================================
// 5. UndefinedReferencesQuestion & UnusedStructuresQuestion
// ============================================================================

define_table_question! {
    /// Batfish-analogous `undefinedReferences` question detecting references to
    /// named structures missing from `NeutralConfig::defined_structures`.
    pub struct UndefinedReferencesQuestion {
        /// Device name filter (empty matches all devices).
        nodes: Vec<String> => set with_nodes,
        /// Structure kind filter (empty matches all structure kinds).
        structure_kinds: Vec<StructureKind> => set with_structure_kinds,
    }
    table = "undefined_references",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "structure_kind": Str, "structure_name": Str, "context": Str, "line_text": Str },
    rows(rows) {
        for (node_name, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let (f5_trunks, effective_refs) = effective_structure_analysis(device);
            for sref in &effective_refs {
                if (!self.structure_kinds.is_empty() && !self.structure_kinds.contains(&sref.target.kind))
                    || is_effective_structure_defined(device, &f5_trunks, &sref.target)
                {
                    continue;
                }
                rows.push(answer_row! {
                    "node" => node_name.clone(), "structure_kind" => structure_kind_name(sref.target.kind),
                    "structure_name" => sref.target.name.clone(), "context" => sref.context.clone(),
                    "line_text" => sref.line_text.clone(),
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `unusedStructures` question detecting defined structures
    /// that are never referenced in `NeutralConfig::structure_references`.
    pub struct UnusedStructuresQuestion {
        /// Device name filter (empty matches all devices).
        nodes: Vec<String> => set with_nodes,
        /// Structure kind filter (empty matches all structure kinds).
        structure_kinds: Vec<StructureKind> => set with_structure_kinds,
    }
    table = "unused_structures",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "structure_kind": Str, "structure_name": Str },
    rows(rows) {
        for (node_name, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let (f5_trunks, effective_refs) = effective_structure_analysis(device);
            let mut referenced: BTreeSet<StructureId> = BTreeSet::new();
            for sref in &effective_refs {
                referenced.insert(sref.target.clone());
                if sref.target.kind == StructureKind::Interface {
                    let norm = strip_f5_partition(&sref.target.name);
                    if norm != sref.target.name {
                        referenced.insert(StructureId::new(StructureKind::Interface, norm));
                    }
                }
            }
            let graph = hier_config_ir::StructureGraph::from_device(device);
            let mut unused: BTreeSet<StructureId> = f5_trunks
                .iter()
                .filter(|d| !is_structure_referenced(&referenced, d))
                .cloned()
                .collect();
            unused.extend(
                graph
                    .unused_structures(device.neutral.dormant_structures.as_deref())
                    .into_iter()
                    .filter(|d| !is_structure_referenced(&referenced, d)),
            );
            unused.extend(device.neutral.dormant_structures.as_deref().into_iter().flatten().cloned());
            for structure in &unused {
                if self.structure_kinds.is_empty() || self.structure_kinds.contains(&structure.kind) {
                    rows.push(answer_row! {
                        "node" => node_name.clone(), "structure_kind" => structure_kind_name(structure.kind),
                        "structure_name" => structure.name.clone(),
                    });
                }
            }
        }
    }
}

/// Returns `true` when `target` is a Cisco Catalyst system-predefined `CoPP` ACL
/// (e.g. `system-cpp-police-*`, `system-cpp-default`) that is implicitly present
/// on the device without an explicit `ip access-list` stanza (#8653).
#[doc(hidden)]
pub fn is_system_predefined_structure(target: &StructureId) -> bool {
    matches!(target.kind, StructureKind::Ipv4Acl | StructureKind::Ipv6Acl)
        && target
            .name
            .trim()
            .to_ascii_lowercase()
            .starts_with("system-cpp-")
}

/// Strips a leading F5 BIG-IP partition prefix such as `/Common/` from `name`.
#[doc(hidden)]
pub fn strip_f5_partition(name: &str) -> &str {
    let trimmed = name.trim();
    if let Some(rest) = trimmed.strip_prefix('/')
        && let Some((_, leaf)) = rest.split_once('/')
    {
        return leaf;
    }
    trimmed
}

fn is_f5_physical_port_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    let has_digit = trimmed.chars().any(|ch| ch.is_ascii_digit());
    let has_sep = trimmed.contains('.') || trimmed.contains('/');
    let all_port_chars = trimmed
        .chars()
        .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | '/' | '-'));
    has_digit && has_sep && all_port_chars
}

fn is_f5_vlan_keyword(token: &str) -> bool {
    matches!(
        token,
        "interfaces" | "tagged" | "untagged" | "tag-mode" | "{" | "}" | "none"
    )
}

fn extract_f5_trunk_structures(
    device: &hier_config_ir::NeutralDeviceConfig,
) -> (BTreeSet<StructureId>, Vec<hier_config_ir::StructureRef>) {
    let mut defined_trunks = BTreeSet::new();
    let mut trunk_refs = Vec::new();
    let tree = &device.residual.tree;

    for id in tree.descendants(tree.root) {
        let path = tree.path(id);
        let Some(last) = path.last().map(|s| s.trim()) else {
            continue;
        };
        if let Some(rest) = last.strip_prefix("net trunk ") {
            if let Some(raw_name) = rest.split_whitespace().next() {
                let name = strip_f5_partition(raw_name.trim_end_matches('{'));
                if !name.is_empty() {
                    defined_trunks.insert(StructureId::new(StructureKind::Interface, name));
                }
            }
            continue;
        }
        collect_f5_vlan_trunk_ref(&path, last, &mut trunk_refs);
    }

    for (iface_name, iface) in &device.neutral.interfaces {
        if let Some(bundle) = &iface.bundle_id {
            let norm = strip_f5_partition(bundle);
            let target = StructureId::new(StructureKind::Interface, norm);
            let known_trunk =
                defined_trunks.contains(&target) || device.neutral.interfaces.contains_key(norm);
            if known_trunk {
                trunk_refs.push(hier_config_ir::StructureRef {
                    target,
                    context: format!("interface:{iface_name}:bundle_id"),
                    line_text: Some(format!("bundle_id {bundle}")),
                });
            }
        }
    }

    (defined_trunks, trunk_refs)
}

fn collect_f5_vlan_trunk_ref(
    path: &[String],
    last: &str,
    trunk_refs: &mut Vec<hier_config_ir::StructureRef>,
) {
    let Some(vlan_hdr) = path.iter().find(|seg| seg.trim().starts_with("net vlan ")) else {
        return;
    };
    let vlan_name = vlan_hdr
        .trim()
        .strip_prefix("net vlan ")
        .and_then(|rest| rest.split_whitespace().next())
        .map_or("vlan", |s| strip_f5_partition(s.trim_end_matches('{')));

    let in_interfaces = path.iter().any(|seg| seg.trim().starts_with("interfaces"));
    if !in_interfaces {
        return;
    }

    // Handle inline `interfaces { trunk1 { tagged } }` as well as nested `interfaces {` -> `trunk1 {`.
    let candidate = if let Some(rest) = last.strip_prefix("interfaces") {
        rest.trim()
            .trim_start_matches('{')
            .split_whitespace()
            .next()
    } else {
        last.split_whitespace().next()
    };

    let Some(raw_tok) = candidate else {
        return;
    };
    let cleaned = raw_tok.trim_matches(|ch| ch == '{' || ch == '}');
    let name = strip_f5_partition(cleaned);
    if name.is_empty() || is_f5_vlan_keyword(name) || is_f5_physical_port_name(name) {
        return;
    }
    trunk_refs.push(hier_config_ir::StructureRef {
        target: StructureId::new(StructureKind::Interface, name),
        context: format!("f5_vlan:{vlan_name}:interfaces"),
        line_text: Some(last.to_string()),
    });
}

fn is_literal_community(token: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return true;
    }
    let is_numeric_colon =
        trimmed.contains(':') && trimmed.chars().all(|ch| ch.is_ascii_digit() || ch == ':');
    if is_numeric_colon {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "no-export"
            | "no-advertise"
            | "local-as"
            | "no-export-subconfed"
            | "internet"
            | "graceful-shutdown"
            | "blackhole"
            | "none"
    )
}

fn collect_route_policy_references(
    model: &hier_config_ir::NeutralConfig,
) -> Vec<hier_config_ir::StructureRef> {
    let mut refs = Vec::new();
    for (policy_name, policy) in &model.policy.route_policies {
        let mut push_ref = |kind: StructureKind, name: &str, ctx: &str, line: String| {
            refs.push(hier_config_ir::StructureRef {
                target: StructureId::new(kind, name.to_string()),
                context: format!("route_policy:{policy_name}:{ctx}"),
                line_text: Some(line),
            });
        };
        for stmt in &policy.statements {
            for pl in stmt
                .match_prefix_lists
                .iter()
                .chain(&stmt.match_not_prefix_lists)
            {
                push_ref(
                    StructureKind::PrefixList,
                    pl,
                    "match_prefix_list",
                    format!("match ip address prefix-list {pl}"),
                );
            }
            for asp in &stmt.match_as_path_lists {
                push_ref(
                    StructureKind::AsPathAccessList,
                    asp,
                    "match_as_path_list",
                    format!("match as-path {asp}"),
                );
            }
            for comm in stmt
                .match_communities
                .iter()
                .chain(&stmt.match_not_communities)
                .chain(&stmt.delete_communities)
            {
                if model.policy.community_lists.contains_key(comm) || !is_literal_community(comm) {
                    push_ref(
                        StructureKind::CommunityList,
                        comm,
                        "match_community_list",
                        format!("match community {comm}"),
                    );
                }
            }
            for acl in &stmt.match_acls {
                let kind = if model.ipv6_acls_or_empty().contains_key(acl)
                    && !model.ipv4_acls_or_empty().contains_key(acl)
                {
                    StructureKind::Ipv6Acl
                } else {
                    StructureKind::Ipv4Acl
                };
                push_ref(kind, acl, "match_acl", format!("match ip address {acl}"));
            }
            if let Some(sub) = &stmt.call_policy {
                let sub_name = sub.strip_prefix('!').map_or(sub.as_str(), str::trim);
                push_ref(
                    StructureKind::RoutePolicy,
                    sub_name,
                    "call_policy",
                    format!("call {sub}"),
                );
            }
            for sub in &stmt.match_policies {
                let sub_name = sub.strip_prefix('!').map_or(sub.as_str(), str::trim);
                push_ref(
                    StructureKind::RoutePolicy,
                    sub_name,
                    "match_policy",
                    format!("from policy {sub}"),
                );
            }
            for cond in &stmt.match_conditions {
                push_ref(
                    StructureKind::RouteCondition,
                    cond,
                    "match_condition",
                    format!("from condition {cond}"),
                );
            }
            for iface in &stmt.match_interfaces {
                push_ref(
                    StructureKind::Interface,
                    iface,
                    "match_interface",
                    format!("match interface {iface}"),
                );
            }
        }
    }
    refs
}

fn push_unique_ref(
    out: &mut Vec<hier_config_ir::StructureRef>,
    seen: &mut BTreeSet<(StructureKind, String)>,
    sref: hier_config_ir::StructureRef,
) {
    let norm_name = if sref.target.kind == StructureKind::Interface {
        strip_f5_partition(&sref.target.name).to_string()
    } else {
        sref.target.name.clone()
    };
    if seen.insert((sref.target.kind, norm_name)) {
        out.push(sref);
    }
}

/// Computes effective F5 BIG-IP trunk definitions (#8926) and complete structure
/// references including routing-policy references (#3367) for `device`.
#[doc(hidden)]
pub fn effective_structure_analysis(
    device: &hier_config_ir::NeutralDeviceConfig,
) -> (BTreeSet<StructureId>, Vec<hier_config_ir::StructureRef>) {
    let (f5_trunks, f5_refs) = extract_f5_trunk_structures(device);
    let mut out: Vec<hier_config_ir::StructureRef> = Vec::new();
    let mut seen: BTreeSet<(StructureKind, String)> = BTreeSet::new();
    for sref in hier_config_ir::StructureGraph::from_device(device).references {
        push_unique_ref(&mut out, &mut seen, sref);
    }
    if !device.residual.dormant_roots.is_empty()
        && let Some(codec) =
            hier_config_codecs::codec_for_platform(device.residual.tree.driver.platform)
        && let Ok(res_dev) = hier_config_ir::lower_tree_with_codec(&device.residual.tree, codec)
    {
        for sref in hier_config_ir::StructureGraph::from_device(&res_dev).references {
            push_unique_ref(&mut out, &mut seen, sref);
        }
    }
    for sref in collect_route_policy_references(&device.neutral) {
        push_unique_ref(&mut out, &mut seen, sref);
    }
    for sref in f5_refs {
        push_unique_ref(&mut out, &mut seen, sref);
    }
    (f5_trunks, out)
}

fn is_defined_in_model_tables(model: &hier_config_ir::NeutralConfig, target: &StructureId) -> bool {
    let name = &target.name;
    match target.kind {
        StructureKind::Ipv4Acl => model.ipv4_acls_or_empty().contains_key(name),
        StructureKind::Ipv6Acl => model.ipv6_acls_or_empty().contains_key(name),
        StructureKind::PrefixList => model.policy.prefix_lists.contains_key(name),
        StructureKind::RoutePolicy => model.policy.route_policies.contains_key(name),
        StructureKind::Vrf => model.vrfs.contains_key(name),
        StructureKind::Vlan => name
            .parse::<u16>()
            .is_ok_and(|vid| model.vlans().is_some_and(|m| m.contains_key(&vid))),
        StructureKind::Interface => {
            model.interfaces.contains_key(name)
                || model.interfaces.contains_key(strip_f5_partition(name))
        }
        StructureKind::NetworkObjectGroup => model
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key(name.as_str())),
        StructureKind::ServiceObjectGroup => model
            .security
            .as_deref()
            .is_some_and(|s| s.service_object_groups.contains_key(name.as_str())),
        StructureKind::CommunityList => model.policy.community_lists.contains_key(name),
        StructureKind::AsPathAccessList => model.policy.as_path_lists.contains_key(name),
        StructureKind::NatPool => model
            .security
            .as_deref()
            .is_some_and(|s| s.nat_pools.contains_key(name)),
        StructureKind::PbrPolicy => model.pbr_policies().is_some_and(|m| m.contains_key(name)),
        StructureKind::SecurityZone => model
            .security
            .as_deref()
            .is_some_and(|s| s.security_zones.contains_key(name)),
        StructureKind::FirewallPolicy => model.zone_policies().iter().any(|r| &r.name == name),
        StructureKind::LbPool => model.lb_pools().is_some_and(|m| m.contains_key(name)),
        StructureKind::VirtualServer => model
            .virtual_servers()
            .is_some_and(|m| m.contains_key(name)),
        StructureKind::NacUserRole => model
            .services
            .as_deref()
            .is_some_and(|s| s.nac_user_roles.contains_key(name)),
        StructureKind::RouteCondition => model.policy.route_conditions.contains_key(name),
        StructureKind::QosClassMap => model
            .services
            .as_deref()
            .is_some_and(|s| s.qos_class_maps.contains_key(name)),
        StructureKind::QosPolicyMap => model
            .services
            .as_deref()
            .is_some_and(|s| s.qos_policy_maps.contains_key(name)),
        StructureKind::BfdProfile => model.routing.bfd_profiles.contains_key(name),
    }
}

fn set_contains_structure(set: &BTreeSet<StructureId>, target: &StructureId) -> bool {
    set.contains(target)
        || (target.kind == StructureKind::Interface
            && set.contains(&StructureId::new(
                StructureKind::Interface,
                strip_f5_partition(&target.name),
            )))
}

/// Returns `true` when `target` resolves to an explicitly defined, dormant,
/// F5 BIG-IP trunk, model-table, or system-predefined structure (#8653, #8926, #3367).
#[doc(hidden)]
pub fn is_effective_structure_defined(
    device: &hier_config_ir::NeutralDeviceConfig,
    f5_trunks: &BTreeSet<StructureId>,
    target: &StructureId,
) -> bool {
    is_system_predefined_structure(target)
        || device
            .neutral
            .dormant_structures
            .as_deref()
            .is_some_and(|s| s.contains(target))
        || set_contains_structure(f5_trunks, target)
        || is_defined_in_model_tables(&device.neutral, target)
}

fn is_structure_referenced(referenced: &BTreeSet<StructureId>, defined: &StructureId) -> bool {
    set_contains_structure(referenced, defined)
}
