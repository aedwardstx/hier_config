//! Remaining Batfish-analogous introspection, configuration-property,
//! diagnostic, protocol, appliance, consistency, and outlier questions.
//!
//! **Diagnostics / Unknowns Ledger:**
//! - [`FileParseStatusQuestion`]
//! - [`InitIssuesQuestion`]
//! - [`ParseWarningQuestion`]
//! - [`ViConversionStatusQuestion`]
//! - [`ViConversionWarningQuestion`]
//!
//! **Structures & Node/Interface Properties:**
//! - [`DefinedStructuresQuestion`]
//! - [`ReferencedStructuresQuestion`]
//! - [`NamedStructuresQuestion`]
//! - [`NodePropertiesQuestion`]
//! - [`InterfaceMtuQuestion`] (with [`MtuComparator`]: `<`, `<=`, `==`, `>=`, `>`)
//! - [`SwitchedVlanPropertiesQuestion`]
//! - [`EvpnL3VniPropertiesQuestion`]
//! - [`UserProvidedLayer1EdgesQuestion`]
//!
//! **Protocol & Appliance Properties:**
//! - [`BgpProcessConfigurationQuestion`]
//! - [`BgpPeerConfigurationQuestion`]
//! - [`BgpSessionStatusQuestion`]
//! - [`OspfProcessConfigurationQuestion`]
//! - [`OspfAreaConfigurationQuestion`]
//! - [`OspfInterfaceConfigurationQuestion`]
//! - [`IpsecSessionStatusQuestion`]
//! - [`F5BigipVipConfigurationQuestion`]
//! - [`A10VirtualServerConfigurationQuestion`]
//! - [`AaaAuthenticationLoginQuestion`]
//! - [`SnmpCommunityClientsQuestion`]
//!
//! **Consistency / Outliers:**
//! - [`OutliersQuestion`]
//! - [`CompareSameNameQuestion`]

use hier_config_questions_core::{
    answer_columns, answer_row, define_question, define_table_question, impl_question_builders,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_control_plane::resolve_local_bgp_ip;
use hier_config_dataplane::{Dataplane, healthy_pool_members};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, NeutralConfig, NeutralDeviceConfig, SwitchportMode,
    TunnelConfig, format_ospf_area_dotted, redact_lineage,
};
use hier_config_topology::{NetworkSnapshot, resolve_vtep_ip};
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::dsl::{
    format_platform, format_snat_mode, matches_filter, ospf_area_ids, str_list,
    structure_kind_name as structure_kind_str,
};
use crate::questions::QuestionError;
use crate::routing_sessions::BgpSessionCompatibilityQuestion;

// ---------------------------------------------------------------------------
// Shared internal helpers
// ---------------------------------------------------------------------------

fn redacted_line_and_context(lineage: &[String]) -> (String, String) {
    let redacted = redact_lineage(lineage);
    let text = redacted.last().cloned().unwrap_or_default();
    let context = if redacted.len() > 1 {
        redacted[..redacted.len() - 1].join(" -> ")
    } else {
        "root".to_string()
    };
    (text, context)
}

fn device_source_filename<'a>(
    snapshot: &'a NetworkSnapshot,
    node: &str,
    device: &'a NeutralDeviceConfig,
) -> Cow<'a, str> {
    if let Some(src) = device
        .provenance
        .as_deref()
        .and_then(|p| p.source_file.as_deref())
    {
        return Cow::Borrowed(src);
    }
    if let Some(src) = snapshot.device_source(node) {
        return Cow::Borrowed(src.file_path.as_str());
    }
    Cow::Owned(format!("configs/{node}.cfg"))
}

fn resolve_residual_line(
    citation_idx: Option<&crate::citations::CitationIndex>,
    lineage: &[String],
    fallback_idx: usize,
) -> usize {
    citation_idx
        .and_then(|ci| {
            let segs: Vec<&str> = lineage.iter().map(String::as_str).collect();
            ci.find_lineage_line(&segs)
        })
        .unwrap_or(fallback_idx + 1)
}

fn active_residual_leaf_lineages(residual: &hier_config_ir::ResidualConfig) -> Vec<Vec<String>> {
    residual
        .tree
        .descendants(residual.tree.root)
        .filter(|&id| {
            residual
                .tree
                .get(id)
                .is_some_and(hier_config_core::Node::is_leaf)
                && !residual.is_dormant_lineage(id)
        })
        .map(|id| residual.tree.path(id))
        .collect()
}

fn collect_device_warnings(device: &NeutralDeviceConfig) -> Vec<(String, String)> {
    let mut warnings = Vec::new();
    for lineage in active_residual_leaf_lineages(&device.residual) {
        let redacted = redact_lineage(&lineage);
        warnings.push((
            "unmodeled_residual_line".to_string(),
            format!("unrecognized configuration line: {}", redacted.join(" -> ")),
        ));
    }
    for iface in device.neutral.interfaces.values() {
        if let Some(vrf) = iface.vrf()
            && vrf != DEFAULT_VRF
            && !device.neutral.vrfs.contains_key(vrf)
        {
            warnings.push((
                "undefined_vrf".to_string(),
                format!("interface {} references undefined VRF '{vrf}'", iface.name),
            ));
        }
    }
    for bgp in &device.neutral.routing.bgp_processes {
        for nbr in bgp.neighbors.values() {
            if nbr.remote_as.is_none() {
                warnings.push((
                    "bgp_missing_remote_as".to_string(),
                    format!("BGP neighbor {} is missing remote-as", nbr.peer_ip),
                ));
            }
        }
    }
    for vs in device
        .neutral
        .virtual_servers()
        .into_iter()
        .flat_map(BTreeMap::values)
    {
        if !device
            .neutral
            .lb_pools()
            .is_some_and(|m| m.contains_key(&vs.pool_name))
        {
            warnings.push((
                "undefined_lb_pool".to_string(),
                format!(
                    "virtual server '{}' references undefined pool '{}'",
                    vs.name, vs.pool_name
                ),
            ));
        }
    }
    warnings
}

fn count_undefined_references(device: &NeutralDeviceConfig) -> usize {
    let (f5_trunks, effective_refs) = crate::questions::effective_structure_analysis(device);
    effective_refs
        .iter()
        .filter(|r| {
            !crate::questions::is_effective_structure_defined(device, &f5_trunks, &r.target)
        })
        .count()
}

fn append_undefined_reference_init_issues(
    node: &str,
    device: &NeutralDeviceConfig,
    rows: &mut Vec<AnswerRow>,
) {
    let (f5_trunks, effective_refs) = crate::questions::effective_structure_analysis(device);
    for sref in &effective_refs {
        if !crate::questions::is_effective_structure_defined(device, &f5_trunks, &sref.target) {
            rows.push(
                answer_row! {
                    "nodes" => AnswerValue::List(vec![AnswerValue::from(node)]),
                    "source_lines" => AnswerValue::List(Vec::new()),
                    "type" => "undefined_reference",
                    "details" => format!( "undefined {} '{}'", structure_kind_str(sref.target.kind), sref.target.name ),
                    "line_text" => sref.line_text.clone(),
                    "parser_context" => sref.context.clone(),
                },
            );
        }
    }
}

// ===========================================================================
// Group A: Diagnostics / Unknowns Ledger
// ===========================================================================

define_table_question! {
    /// Batfish-analogous `fileParseStatus` question reporting per-device parse
    /// status, detected format, node association, and residual unmodeled line count.
    pub struct FileParseStatusQuestion {
        /// Optional device/host name filter (empty inspects all devices, and hosts when enabled).
        nodes: Vec<String> => set with_nodes,
        /// Optional mapping of device or host name -> explicit source file name.
        file_names: BTreeMap<String, String> => set with_file_names,
        /// Optional mapping of host name -> explicit iptables file name.
        iptables_files: BTreeMap<String, String> => set with_iptables_files,
        /// When `true`, also emit `HOST` and `IPTABLES` rows for snapshot hosts
        /// (matching Batfish `tests/basic/parse-status.ref`).
        include_hosts: bool => const_set with_include_hosts,
    }
    table = "file_parse_status",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "File_Name": Str, "Status": Str, "File_Format": Str, "Nodes": List,
        "Residual_Lines": Int, "Error_Message": Str,
    },
    rows(rows) {
        let mut push_status = |file: String, status: &str, fmt: String, node_val: String, res: usize| {
            rows.push(answer_row! {
                "File_Name" => file, "Status" => status, "File_Format" => fmt,
                "Nodes" => AnswerValue::List(vec![AnswerValue::from(node_val)]),
                "Residual_Lines" => res, "Error_Message" => None::<String>,
            });
        };
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let file_name = self.file_names.get(node).cloned().unwrap_or_else(|| format!("configs/{node}.cfg"));
            let residual_lines = active_residual_leaf_lineages(&device.residual).len();
            let status = if residual_lines == 0 { "PASSED" } else { "PARTIALLY_UNRECOGNIZED" };
            push_status(file_name, status, format_platform(device.residual.source_platform), node.clone(), residual_lines);
        }
        if self.include_hosts {
            let mut host_iptables = Vec::new();
            for (host_name, host) in snapshot.hosts() {
                if !matches_filter(&self.nodes, host_name) { continue; }
                let host_file = self.file_names.get(host_name).cloned().unwrap_or_else(|| format!("hosts/{host_name}.json"));
                push_status(host_file, "PASSED", "HOST".to_string(), host_name.clone(), 0);
                if host.ingress_ipv4_acl.is_some() || host.egress_ipv4_acl.is_some() || self.iptables_files.contains_key(host_name) {
                    let ipt = self.iptables_files.get(host_name).cloned().unwrap_or_else(|| format!("iptables/{host_name}.iptables"));
                    host_iptables.push(ipt);
                }
            }
            for ipt in host_iptables {
                push_status(ipt.clone(), "PASSED", "IPTABLES".to_string(), ipt, 0);
            }
        }
        append_snapshot_file_parse_status_rows(snapshot, &self.nodes, &mut rows);
    }
}

fn append_snapshot_file_parse_status_rows(
    snapshot: &NetworkSnapshot,
    node_filter: &[String],
    rows: &mut Vec<AnswerRow>,
) {
    for entry in snapshot.file_parse_statuses() {
        if !node_filter.is_empty()
            && !entry
                .nodes
                .iter()
                .any(|n| node_filter.iter().any(|filter| filter == n))
        {
            continue;
        }
        let entry_nodes: Vec<AnswerValue> = entry
            .nodes
            .iter()
            .map(|n| AnswerValue::from(n.as_str()))
            .collect();
        rows.push(answer_row! {
            "File_Name" => entry.file_name.as_str(),
            "Status" => entry.status.as_str(),
            "File_Format" => entry.file_format.as_str(),
            "Nodes" => AnswerValue::List(entry_nodes),
            "Residual_Lines" => 0_usize,
            "Error_Message" => entry.error_message.clone(),
        });
    }
}

define_table_question! {
    /// Batfish-analogous `initIssues` question surfacing initialization, residual
    /// parse, undefined-reference, and broken topology-reference issues.
    pub struct InitIssuesQuestion(nodes);
    table = "init_issues",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "nodes": List, "source_lines": List, "type": Str, "details": Str,
        "line_text": Str, "parser_context": Str,
    },
    rows(rows) {
        let citations = crate::citations::CitationCache::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let lineages = active_residual_leaf_lineages(&device.residual);
            let citation_idx = (!lineages.is_empty())
                .then(|| citations.index_for(snapshot, node))
                .flatten();
            for (idx, lineage) in lineages.into_iter().enumerate() {
                let line = resolve_residual_line(citation_idx.as_deref(), &lineage, idx);
                let (line_text, context) = redacted_line_and_context(&lineage);
                rows.push(answer_row! {
                    "nodes" => AnswerValue::List(vec![AnswerValue::from(node.as_str())]),
                    "source_lines" => AnswerValue::List(vec![AnswerValue::from(line)]),
                    "type" => "parse_warning",
                    "details" => "unrecognized vendor configuration line",
                    "line_text" => line_text, "parser_context" => context,
                });
            }
            append_undefined_reference_init_issues(node, device, &mut rows);
        }
        if let Some(l1) = snapshot.raw_layer1() {
            for edge in l1.edges() {
                for endpoint in [&edge.node1, &edge.node2] {
                    if !matches_filter(&self.nodes, &endpoint.node) { continue; }
                    let exists = snapshot.device(&endpoint.node).is_some_and(|d| d.neutral.interfaces.contains_key(&endpoint.interface))
                        || snapshot.host(&endpoint.node).is_some_and(|h| h.interface == endpoint.interface);
                    if !exists {
                        rows.push(answer_row! {
                            "nodes" => AnswerValue::List(vec![AnswerValue::from(endpoint.node.as_str())]),
                            "source_lines" => AnswerValue::List(Vec::new()),
                            "type" => "layer1_unknown_endpoint",
                            "details" => format!("Layer 1 edge references unknown endpoint {endpoint}"),
                            "line_text" => AnswerValue::Null, "parser_context" => "layer1_topology",
                        });
                    }
                }
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `parseWarning` question listing every unmodeled residual
    /// configuration line (with secrets redacted).
    pub struct ParseWarningQuestion(nodes);
    table = "parse_warning",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "filename": Str, "line": Int, "text": Str, "parser_context": Str, "comment": Str },
    rows(rows) {
        let citations = crate::citations::CitationCache::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let lineages = active_residual_leaf_lineages(&device.residual);
            if lineages.is_empty() {
                continue;
            }
            let filename = device_source_filename(snapshot, node, device);
            let citation_idx = citations.index_for(snapshot, node);
            for (idx, lineage) in lineages.into_iter().enumerate() {
                let line = resolve_residual_line(citation_idx.as_deref(), &lineage, idx);
                let (text, context) = redacted_line_and_context(&lineage);
                rows.push(answer_row! {
                    "filename" => filename.as_ref(), "line" => line,
                    "text" => text, "parser_context" => context,
                    "comment" => "Unrecognized command retained in residual tree",
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `viConversionStatus` question reporting per-device
    /// vendor-independent conversion status.
    pub struct ViConversionStatusQuestion(nodes);
    table = "vi_conversion_status",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "status": Str, "residual_lines": Int, "undefined_references": Int },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let residual_lines = active_residual_leaf_lineages(&device.residual).len();
            let undefined_refs = count_undefined_references(device);
            let status = if collect_device_warnings(device).is_empty() && undefined_refs == 0 {
                "PASS"
            } else {
                "PASS_WITH_WARNINGS"
            };
            rows.push(answer_row! {
                "node" => node.as_str(), "status" => status,
                "residual_lines" => residual_lines, "undefined_references" => undefined_refs,
            });
        }
    }
}

define_table_question! {
    /// Batfish-analogous `viConversionWarning` question reporting per-device
    /// vendor-independent conversion warnings.
    pub struct ViConversionWarningQuestion(nodes);
    table = "vi_conversion_warning",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "type": Str, "comment": Str },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (kind, comment) in collect_device_warnings(device) {
                rows.push(answer_row! { "node" => node.as_str(), "type" => kind, "comment" => comment });
            }
        }
    }
}

// ===========================================================================
// Group B: Structures & Node/Interface Properties
// ===========================================================================

fn insert_key_names<V>(
    set: &mut BTreeSet<(String, String)>,
    kind: &str,
    map: &BTreeMap<String, V>,
) {
    for name in map.keys() {
        set.insert((kind.to_string(), name.clone()));
    }
}

fn insert_catalog_key_names<V>(
    set: &mut BTreeSet<(String, String)>,
    kind: &str,
    map: &hier_config_ir::CatalogMap<V>,
) {
    for name in map.keys() {
        set.insert((kind.to_string(), name.to_string()));
    }
}

fn collect_all_defined_structures(model: &NeutralConfig) -> BTreeSet<(String, String)> {
    let mut set = BTreeSet::new();
    for sid in hier_config_ir::StructureGraph::from_model(model).defined {
        set.insert((structure_kind_str(sid.kind).to_string(), sid.name));
    }
    for sid in model.dormant_structures.as_deref().into_iter().flatten() {
        set.insert((structure_kind_str(sid.kind).to_string(), sid.name.clone()));
    }
    for id in model.vlans().into_iter().flat_map(BTreeMap::keys) {
        set.insert(("vlan".to_string(), id.to_string()));
    }
    insert_catalog_key_names(&mut set, "ipv4_acl", model.ipv4_acls_or_empty());
    insert_catalog_key_names(&mut set, "ipv6_acl", model.ipv6_acls_or_empty());
    insert_catalog_key_names(&mut set, "prefix_list", &model.policy.prefix_lists);
    insert_catalog_key_names(&mut set, "route_policy", &model.policy.route_policies);
    insert_catalog_key_names(&mut set, "community_list", &model.policy.community_lists);
    insert_catalog_key_names(&mut set, "as_path_access_list", &model.policy.as_path_lists);
    insert_key_names(&mut set, "vrf", &model.vrfs);
    insert_key_names(&mut set, "interface", &model.interfaces);
    if let Some(pbr) = model.pbr_policies() {
        insert_key_names(&mut set, "pbr_policy", pbr);
    }
    if let Some(sec) = model.security.as_deref() {
        insert_catalog_key_names(&mut set, "network_object_group", &sec.network_object_groups);
        insert_catalog_key_names(&mut set, "service_object_group", &sec.service_object_groups);
        insert_key_names(&mut set, "nat_pool", &sec.nat_pools);
        insert_key_names(&mut set, "security_zone", &sec.security_zones);
        for rule in &sec.zone_policies {
            set.insert(("firewall_policy".to_string(), rule.name.to_string()));
        }
    }
    if let Some(svc) = model.services.as_deref() {
        insert_key_names(&mut set, "lb_pool", &svc.lb_pools);
        insert_key_names(&mut set, "virtual_server", &svc.virtual_servers);
        insert_key_names(&mut set, "nac_user_role", &svc.nac_user_roles);
    }
    set
}

define_table_question! {
    /// Batfish-analogous `definedStructures` question listing every named structure
    /// defined across devices.
    pub struct DefinedStructuresQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional structure type filter (e.g. `"ipv4_acl"`, `"route_policy"`).
        structure_types: Vec<String> => set with_structure_types,
        /// Optional structure name filter.
        names: Vec<String> => set with_names,
    }
    table = "defined_structures",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "structure_type": Str, "structure_name": Str },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let (f5_trunks, _) = crate::questions::effective_structure_analysis(device);
            let mut defined = collect_all_defined_structures(&device.neutral);
            for trunk in &f5_trunks {
                defined.insert((structure_kind_str(trunk.kind).to_string(), trunk.name.clone()));
            }
            for (stype, sname) in defined {
                if matches_filter(&self.structure_types, &stype) && matches_filter(&self.names, &sname) {
                    rows.push(answer_row! { "node" => node.as_str(), "structure_type" => stype, "structure_name" => sname });
                }
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `referencedStructures` question listing every reference to
    /// a named structure and whether it resolves to a defined structure.
    pub struct ReferencedStructuresQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional structure type filter.
        structure_types: Vec<String> => set with_structure_types,
        /// Optional structure name filter.
        names: Vec<String> => set with_names,
    }
    table = "referenced_structures",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "structure_type": Str, "structure_name": Str, "context": Str,
        "line_text": Str, "is_defined": Bool,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let (f5_trunks, effective_refs) = crate::questions::effective_structure_analysis(device);
            for sref in &effective_refs {
                let stype = structure_kind_str(sref.target.kind);
                if !matches_filter(&self.structure_types, stype) || !matches_filter(&self.names, &sref.target.name) {
                    continue;
                }
                let is_defined = crate::questions::is_effective_structure_defined(device, &f5_trunks, &sref.target);
                rows.push(answer_row! {
                    "node" => node.as_str(), "structure_type" => stype,
                    "structure_name" => sref.target.name.as_str(), "context" => sref.context.as_str(),
                    "line_text" => sref.line_text.clone(), "is_defined" => is_defined,
                });
            }
        }
    }
}

fn push_serialized<V: Serialize>(
    out: &mut Vec<(String, String, String)>,
    kind: &str,
    map: &BTreeMap<String, V>,
) {
    for (name, val) in map {
        if let Ok(json) = serde_json::to_string(val) {
            out.push((kind.to_string(), name.clone(), json));
        }
    }
}

fn push_serialized_catalog<V: Serialize>(
    out: &mut Vec<(String, String, String)>,
    kind: &str,
    map: &hier_config_ir::CatalogMap<V>,
) {
    for (name, val) in map {
        if let Ok(json) = serde_json::to_string(val.as_ref()) {
            out.push((kind.to_string(), name.to_string(), json));
        }
    }
}

fn collect_named_structure_defs(model: &NeutralConfig) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    push_serialized_catalog(&mut out, "ipv4_acl", model.ipv4_acls_or_empty());
    push_serialized_catalog(&mut out, "ipv6_acl", model.ipv6_acls_or_empty());
    push_serialized_catalog(&mut out, "prefix_list", &model.policy.prefix_lists);
    push_serialized_catalog(&mut out, "route_policy", &model.policy.route_policies);
    push_serialized_catalog(&mut out, "community_list", &model.policy.community_lists);
    push_serialized_catalog(&mut out, "as_path_list", &model.policy.as_path_lists);
    if let Some(pbr) = model.pbr_policies() {
        push_serialized(&mut out, "pbr_policy", pbr);
    }
    if let Some(sec) = model.security.as_deref() {
        push_serialized_catalog(&mut out, "network_object_group", &sec.network_object_groups);
        push_serialized_catalog(&mut out, "service_object_group", &sec.service_object_groups);
        push_serialized(&mut out, "security_zone", &sec.security_zones);
    }
    push_serialized(&mut out, "vrf", &model.vrfs);
    if let Some(svc) = model.services.as_deref() {
        push_serialized(&mut out, "lb_pool", &svc.lb_pools);
    }
    out
}

define_table_question! {
    /// Batfish-analogous `namedStructures` question returning canonical JSON
    /// definitions of named vendor-independent structures across devices.
    pub struct NamedStructuresQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional structure type filter.
        structure_types: Vec<String> => set with_structure_types,
        /// Optional structure name filter.
        names: Vec<String> => set with_names,
    }
    table = "named_structures",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "structure_type": Str, "structure_name": Str, "structure_definition": Str },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (stype, sname, def_json) in collect_named_structure_defs(&device.neutral) {
                if matches_filter(&self.structure_types, &stype) && matches_filter(&self.names, &sname) {
                    rows.push(answer_row! {
                        "node" => node.as_str(), "structure_type" => stype,
                        "structure_name" => sname, "structure_definition" => def_json,
                    });
                }
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `nodeProperties` question returning device-level
    /// configuration properties.
    pub struct NodePropertiesQuestion(nodes);
    table = "node_properties",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "hostname": Str, "configuration_format": Str,
        "device_role": Str, "ip_forwarding": Bool, "vrfs": List,
        "interfaces": List, "vlans": List, "bgp_process_count": Int,
        "ospf_process_count": Int, "isis_process_count": Int,
        "static_route_count": Int, "has_mlag": Bool, "stp_mode": Str,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let mut vrf_names: BTreeSet<String> = device.neutral.vrfs.keys().cloned().collect();
            vrf_names.insert(DEFAULT_VRF.to_string());
            let vlans = AnswerValue::List(
                device.neutral.vlans().into_iter().flat_map(BTreeMap::keys).copied().map(AnswerValue::from).collect(),
            );
            rows.push(answer_row! {
                "node" => node.as_str(), "hostname" => device.neutral.system.hostname.clone(),
                "configuration_format" => format_platform(device.residual.source_platform),
                "device_role" => device.neutral.system.device_role.map(|r| r.as_str().to_string()),
                "ip_forwarding" => device.neutral.system.ip_forwarding.unwrap_or(true),
                "vrfs" => str_list(vrf_names),
                "interfaces" => str_list(device.neutral.interfaces.keys().cloned()),
                "vlans" => vlans,
                "bgp_process_count" => device.neutral.routing.bgp_processes.len(),
                "ospf_process_count" => device.neutral.routing.ospf_processes.len(),
                "isis_process_count" => device.neutral.routing.isis_processes.len(),
                "static_route_count" => device.neutral.routing.static_routes.len(),
                "has_mlag" => device.neutral.mlag().is_some(),
                "stp_mode" => device.neutral.stp().map(|s| s.mode.as_str().to_string()),
            });
        }
    }
}

/// Comparison operator supported by [`InterfaceMtuQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MtuComparator {
    /// Strictly less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Le,
    /// Equal (`==`).
    Eq,
    /// Greater than or equal (`>=`).
    Ge,
    /// Strictly greater than (`>`).
    Gt,
}

impl MtuComparator {
    /// Parses a comparator token (`"<"`, `"<="`, `"=="`, `">="`, `">"`).
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] for unrecognized comparator strings.
    pub fn parse(raw: &str) -> Result<Self, QuestionError> {
        match raw.trim() {
            "<" => Ok(Self::Lt),
            "<=" => Ok(Self::Le),
            "==" | "=" => Ok(Self::Eq),
            ">=" => Ok(Self::Ge),
            ">" => Ok(Self::Gt),
            other => Err(QuestionError::InvalidParameter(format!(
                "invalid MTU comparator '{other}'; expected one of <, <=, ==, >=, >"
            ))),
        }
    }

    /// Evaluates `lhs <op> rhs`.
    #[must_use]
    pub const fn matches(self, lhs: u32, rhs: u32) -> bool {
        match self {
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Eq => lhs == rhs,
            Self::Ge => lhs >= rhs,
            Self::Gt => lhs > rhs,
        }
    }

    /// Returns the canonical symbol string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Eq => "==",
            Self::Ge => ">=",
            Self::Gt => ">",
        }
    }
}

/// Batfish-analogous `interfaceMtu` question finding interfaces whose MTU
/// satisfies `mtu <comparator> mtu_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceMtuQuestion {
    /// Threshold MTU in bytes (default `1500`).
    pub mtu_bytes: u32,
    /// Comparison operator (`<`, `<=`, `==`, `>=`, `>`; default `MtuComparator::Lt`).
    pub comparator: MtuComparator,
    /// Default assumed MTU for interfaces without an explicit `mtu` (default `1500`).
    pub default_mtu: u32,
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl Default for InterfaceMtuQuestion {
    fn default() -> Self {
        Self {
            mtu_bytes: 1500,
            comparator: MtuComparator::Lt,
            default_mtu: 1500,
            nodes: Vec::new(),
        }
    }
}

impl_question_builders!(InterfaceMtuQuestion {
    set nodes: Vec<String> => with_nodes,
    const_set default_mtu: u32 => with_default_mtu,
});

impl InterfaceMtuQuestion {
    /// Creates a new [`InterfaceMtuQuestion`] with the given threshold and comparator.
    #[must_use]
    pub const fn new(mtu_bytes: u32, comparator: MtuComparator) -> Self {
        Self {
            mtu_bytes,
            comparator,
            default_mtu: 1500,
            nodes: Vec::new(),
        }
    }

    /// Sets the fallback MTU used when an interface has `mtu: None`.
    /// Executes `interfaceMtu` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "interface": Str, "node": Str, "interface_name": Str, "vrf": Str,
            "mtu": Int, "mtu_source": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (iface_name, iface) in &device.neutral.interfaces {
                let resolved = hier_config_ir::effective_mtu_for_device_with_default(
                    device,
                    iface_name,
                    self.default_mtu,
                );
                // Preserve backward compatibility for implicit loopbacks when comparing against `default_mtu`.
                let effective_mtu = if resolved.source == hier_config_ir::MtuSource::VendorDefault {
                    self.default_mtu
                } else {
                    resolved.mtu
                };
                if !self.comparator.matches(effective_mtu, self.mtu_bytes) {
                    continue;
                }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                rows.push(answer_row! {
                    "interface" => format!("{node}[{iface_name}]"),
                    "node" => node.as_str(),
                    "interface_name" => iface_name.as_str(), "vrf" => vrf,
                    "mtu" => effective_mtu,
                    "mtu_source" => resolved.source.as_str(),
                });
            }
        }

        AnswerTable::new("interface_mtu", columns).with_rows(rows)
    }
}

define_table_question! {
    /// Batfish-analogous `switchedVlanProperties` question reporting per-device,
    /// per-VLAN switching properties, member interfaces, SVI, and L2 VNI bindings.
    pub struct SwitchedVlanPropertiesQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional VLAN ID filter.
        vlans: Vec<u16> => set with_vlans,
    }
    table = "switched_vlan_properties",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "vlan_id": Int, "vlan_name": Str, "active": Bool,
        "interfaces": List, "svi": Str, "vxlan_vni": Int,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (&vlan_id, vlan) in device.neutral.vlans().into_iter().flatten() {
                if !self.vlans.is_empty() && !self.vlans.contains(&vlan_id) { continue; }
                let mut members = BTreeSet::new();
                for (iface_name, iface) in &device.neutral.interfaces {
                    let is_member = match iface.switchport_mode() {
                        Some(SwitchportMode::Access) => iface.access_vlan() == Some(vlan_id),
                        Some(SwitchportMode::Trunk) => {
                            iface.allowed_vlans().is_some_and(|s| s.contains(&vlan_id))
                                || iface.native_vlan() == Some(vlan_id)
                        }
                        _ => false,
                    };
                    if is_member { members.insert(iface_name.clone()); }
                }
                let svi = [format!("Vlan{vlan_id}"), format!("vlan{vlan_id}"), format!("irb.{vlan_id}")]
                    .into_iter()
                    .find(|cand| device.neutral.interfaces.contains_key(cand));
                let vxlan_vni = device.neutral.vxlan_vnis().into_iter().flat_map(BTreeMap::values)
                    .find(|v| !v.is_l3 && v.vlan == Some(vlan_id)).map(|v| v.vni);
                rows.push(answer_row! {
                    "node" => node.as_str(), "vlan_id" => vlan_id,
                    "vlan_name" => vlan.name.clone(), "active" => vlan.active,
                    "interfaces" => str_list(members), "svi" => svi, "vxlan_vni" => vxlan_vni,
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `evpnL3VniProperties` question reporting per-device EVPN
    /// Layer 3 VNI configuration and resolved VTEP IP addresses.
    pub struct EvpnL3VniPropertiesQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional VNI ID filter.
        vnis: Vec<u32> => set with_vnis,
    }
    table = "evpn_l3_vni_properties",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "vrf": Str, "vni": Int, "vtep_ip": Str,
        "source_interface": Str, "udp_port": Int, "route_distinguisher": Str,
        "import_route_targets": List, "export_route_targets": List,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for vni_cfg in device.neutral.vxlan_vnis().into_iter().flat_map(BTreeMap::values) {
                if !vni_cfg.is_l3 || (!self.vnis.is_empty() && !self.vnis.contains(&vni_cfg.vni)) {
                    continue;
                }
                rows.push(answer_row! {
                    "node" => node.as_str(), "vrf" => vni_cfg.vrf.as_deref().unwrap_or(DEFAULT_VRF),
                    "vni" => vni_cfg.vni, "vtep_ip" => resolve_vtep_ip(&device.neutral, vni_cfg).map(|ip| ip.to_string()),
                    "source_interface" => vni_cfg.source_interface.clone(), "udp_port" => vni_cfg.udp_port,
                    "route_distinguisher" => vni_cfg.route_distinguisher.clone(),
                    "import_route_targets" => str_list(vni_cfg.import_rts.iter().cloned()),
                    "export_route_targets" => str_list(vni_cfg.export_rts.iter().cloned()),
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `userProvidedLayer1Edges` question returning the raw
    /// user-supplied Layer 1 edges prior to active/admin-status filtering.
    pub struct UserProvidedLayer1EdgesQuestion(nodes);
    table = "user_provided_layer1_edges",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "interface": Str, "remote_interface": Str, "node": Str, "remote_node": Str, "active": Bool },
    rows(rows) {
        if let Some(l1) = snapshot.raw_layer1() {
            for edge in l1.edges() {
                if !self.nodes.is_empty()
                    && !matches_filter(&self.nodes, &edge.node1.node)
                    && !matches_filter(&self.nodes, &edge.node2.node)
                {
                    continue;
                }
                let active = edge.node1 != edge.node2
                    && snapshot.is_interface_enabled(&edge.node1)
                    && snapshot.is_interface_enabled(&edge.node2);
                rows.push(answer_row! {
                    "interface" => edge.node1.to_string(), "remote_interface" => edge.node2.to_string(),
                    "node" => edge.node1.node.as_str(), "remote_node" => edge.node2.node.as_str(),
                    "active" => active,
                });
            }
        }
    }
}

// ===========================================================================
// Group C: Protocol & Appliance Properties
// ===========================================================================

define_table_question! {
    /// Batfish-analogous `bgpProcessConfiguration` question.
    pub struct BgpProcessConfigurationQuestion(nodes);
    table = "bgp_process_configuration",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "vrf": Str, "local_as": Int, "router_id": Str,
        "confederation_id": Int, "confederation_peers": List,
        "multipath_relax": Bool, "neighbor_count": Int, "peer_group_count": Int,
        "dynamic_peer_ranges": List, "networks": List,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for bgp in &device.neutral.routing.bgp_processes {
                rows.push(answer_row! {
                    "node" => node.as_str(), "vrf" => bgp.vrf.as_str(), "local_as" => bgp.local_as,
                    "router_id" => bgp.router_id.map(|ip| ip.to_string()),
                    "confederation_id" => bgp.confederation_id,
                    "confederation_peers" => AnswerValue::List(bgp.confederation_peers.iter().copied().map(AnswerValue::from).collect()),
                    "multipath_relax" => bgp.multipath_relax, "neighbor_count" => bgp.neighbors.len(),
                    "peer_group_count" => bgp.peer_groups.len(),
                    "dynamic_peer_ranges" => str_list(bgp.dynamic_peer_ranges.iter().map(|r| format!("{}@{}", r.listen_range, r.peer_group))),
                    "networks" => str_list(bgp.networks.iter().map(ToString::to_string)),
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `bgpPeerConfiguration` question.
    pub struct BgpPeerConfigurationQuestion(nodes);
    table = "bgp_peer_configuration",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "vrf": Str, "local_as": Int, "local_ip": Str,
        "local_interface": Str, "remote_as": Int, "remote_ip": Str,
        "peer_group": Str, "import_policy": List, "export_policy": List,
        "route_reflector_client": Bool, "next_hop_self": Bool,
        "send_community": Bool, "ebgp_multihop": Int, "enabled": Bool,
        "has_password": Bool, "address_families": List,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for bgp in &device.neutral.routing.bgp_processes {
                for nbr in bgp.neighbors.values() {
                    rows.push(build_bgp_peer_row(node, &device.neutral, bgp, nbr));
                }
            }
        }
    }
}

fn build_bgp_peer_row(
    node: &str,
    model: &NeutralConfig,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
) -> AnswerRow {
    let local_as = nbr.local_as.unwrap_or(bgp.local_as);
    let local_ip = resolve_local_bgp_ip(model, &bgp.vrf, nbr, None).map(|ip| ip.to_string());
    let local_interface = nbr
        .update_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let import_policies = str_list(
        nbr.import_policy
            .iter()
            .chain(&nbr.import_policy_chain)
            .cloned(),
    );
    let export_policies = str_list(
        nbr.export_policy
            .iter()
            .chain(&nbr.export_policy_chain)
            .cloned(),
    );
    let address_families = bgp_peer_address_families(model, bgp, nbr);
    answer_row! {
        "node" => node, "vrf" => bgp.vrf.as_str(), "local_as" => local_as,
        "local_ip" => local_ip, "local_interface" => local_interface,
        "remote_as" => nbr.remote_as, "remote_ip" => nbr.peer_ip.to_string(),
        "peer_group" => nbr.peer_group.clone(),
        "import_policy" => import_policies,
        "export_policy" => export_policies,
        "route_reflector_client" => nbr.route_reflector_client,
        "next_hop_self" => nbr.next_hop_self, "send_community" => nbr.send_community,
        "ebgp_multihop" => nbr.ebgp_multihop, "enabled" => nbr.is_enabled(),
        "has_password" => nbr.password.is_some(),
        "address_families" => AnswerValue::List(address_families),
    }
}

fn bgp_peer_address_families(
    model: &NeutralConfig,
    bgp: &BgpProcess,
    nbr: &BgpNeighbor,
) -> Vec<AnswerValue> {
    let mut afs = Vec::new();
    let ipv4_enabled = nbr.peer_ip.is_ipv4() && nbr.activated != Some(false);
    if ipv4_enabled {
        afs.push(AnswerValue::String("IPv4".to_string()));
    }
    let ipv6_enabled = (nbr.peer_ip.is_ipv6() && nbr.activated != Some(false))
        || matches!(
            nbr.peer_ip,
            IpAddr::V6(v6)
                if bgp
                    .ipv6_unicast
                    .as_ref()
                    .is_some_and(|cfg| cfg.neighbor(v6).is_some())
        );
    if ipv6_enabled {
        afs.push(AnswerValue::String("IPv6".to_string()));
    }
    let evpn_enabled = bgp.vrf == DEFAULT_VRF
        && model
            .overlays
            .as_deref()
            .is_some_and(|o| !o.vxlan_vnis.is_empty() || !o.local_evpn_type2_routes.is_empty());
    if evpn_enabled {
        afs.push(AnswerValue::String("EVPN".to_string()));
    }
    let vpnv4_enabled = bgp.vrf == DEFAULT_VRF
        && model
            .vrfs
            .values()
            .filter_map(|v| v.leak_policy.as_deref())
            .any(|cfg| {
                !cfg.import_route_targets.is_empty() || !cfg.export_route_targets.is_empty()
            });
    if vpnv4_enabled {
        afs.push(AnswerValue::String("VPNv4".to_string()));
    }
    afs
}

define_question! {
    /// Batfish-analogous `bgpSessionStatus` question evaluating live BGP session
    /// establishment (`ESTABLISHED`, `NOT_ESTABLISHED`, `NOT_COMPATIBLE`).
    pub struct BgpSessionStatusQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional established-status filter (e.g. `"ESTABLISHED"`, `"NOT_ESTABLISHED"`, `"NOT_COMPATIBLE"`).
        status: Vec<String> => set with_status,
    }
}

impl BgpSessionStatusQuestion {
    /// Executes `bgpSessionStatus` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let compat = BgpSessionCompatibilityQuestion::new()
            .with_nodes(self.nodes.clone())
            .execute(dataplane);

        let columns = answer_columns! {
            "node": Str, "vrf": Str, "local_as": Int, "local_ip": Str,
            "remote_node": Str, "remote_as": Int, "remote_ip": Str,
            "session_type": Str, "established_status": Str, "reason": Str,
        };

        let mut rows = Vec::new();
        for row in compat.rows() {
            let compat_status = row
                .get("status")
                .and_then(AnswerValue::as_str)
                .unwrap_or("INCOMPATIBLE");
            let reason = row
                .get("reason")
                .and_then(AnswerValue::as_str)
                .unwrap_or_default();
            let established_status = match compat_status {
                "UNIQUE_MATCH" => "ESTABLISHED",
                "NO_REMOTE_AS" => "NOT_COMPATIBLE",
                _ => {
                    const NOT_ESTABLISHED_KEYWORDS: &[&str] = &[
                        "unreachable",
                        "shutdown",
                        "multihop",
                        "no route",
                        "blocked",
                        "corrupted",
                        "passive",
                        "tunnel",
                        "ttl",
                        "gtsm",
                    ];
                    let lower = reason.to_ascii_lowercase();
                    if NOT_ESTABLISHED_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
                        "NOT_ESTABLISHED"
                    } else {
                        "NOT_COMPATIBLE"
                    }
                }
            };
            if !matches_filter(&self.status, established_status) {
                continue;
            }
            let mut out = AnswerRow::new();
            for col in [
                "node",
                "vrf",
                "local_as",
                "local_ip",
                "remote_node",
                "remote_as",
                "remote_ip",
                "session_type",
                "reason",
            ] {
                if let Some(val) = row.get(col) {
                    out = out.with_value(col, val.clone());
                }
            }
            out = out.with_value("established_status", established_status);
            rows.push(out);
        }

        AnswerTable::new("bgp_session_status", columns).with_rows(rows)
    }
}

define_table_question! {
    /// Batfish-analogous `ospfProcessConfiguration` question.
    pub struct OspfProcessConfigurationQuestion(nodes);
    table = "ospf_process_configuration",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "vrf": Str, "process_id": Str, "router_id": Str,
        "areas": List, "passive_interface_default": Bool,
        "redistribute_connected": Bool, "redistribute_static": Bool,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for ospf in &device.neutral.routing.ospf_processes {
                rows.push(answer_row! {
                    "node" => node.as_str(), "vrf" => ospf.vrf.as_str(),
                    "process_id" => ospf.process_id.as_str(),
                    "router_id" => hier_config_ir::infer_ospf_router_id(&device.neutral, ospf).map(|ip| ip.to_string()),
                    "areas" => str_list(ospf_area_ids(ospf).into_iter().map(format_ospf_area_dotted)),
                    "passive_interface_default" => ospf.passive_interface_default,
                    "redistribute_connected" => ospf.redistribute_connected,
                    "redistribute_static" => ospf.redistribute_static,
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `ospfAreaConfiguration` question.
    pub struct OspfAreaConfigurationQuestion(nodes);
    table = "ospf_area_configuration",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "node": Str, "vrf": Str, "process_id": Str, "area": Str, "area_type": Str,
        "active_interfaces": List, "passive_interfaces": List,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for ospf in &device.neutral.routing.ospf_processes {
                for area_id in ospf_area_ids(ospf) {
                    let area_type = ospf.areas.get(&area_id).map_or("NONE", |a| {
                        if a.nssa { "NSSA" } else if a.stub { "STUB" } else { "NONE" }
                    });
                    let (mut active_ifaces, mut passive_ifaces) = (Vec::new(), Vec::new());
                    for (iface_name, iface) in &device.neutral.interfaces {
                        if iface.vrf().unwrap_or(DEFAULT_VRF) == ospf.vrf
                            && ospf.area_for_interface(iface_name, iface.ipv4_addresses()) == Some(area_id)
                        {
                            let target = if ospf.is_interface_passive(iface_name) { &mut passive_ifaces } else { &mut active_ifaces };
                            target.push(AnswerValue::String(iface_name.clone()));
                        }
                    }
                    rows.push(answer_row! {
                        "node" => node.as_str(), "vrf" => ospf.vrf.as_str(),
                        "process_id" => ospf.process_id.as_str(),
                        "area" => format_ospf_area_dotted(area_id), "area_type" => area_type,
                        "active_interfaces" => AnswerValue::List(active_ifaces),
                        "passive_interfaces" => AnswerValue::List(passive_ifaces),
                    });
                }
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `ospfInterfaceConfiguration` question.
    pub struct OspfInterfaceConfigurationQuestion(nodes);
    table = "ospf_interface_configuration",
    input(self, snapshot: &NetworkSnapshot),
    columns = {
        "interface": Str, "node": Str, "vrf": Str, "process_id": Str,
        "ospf_area_name": Str, "ospf_enabled": Bool, "ospf_passive": Bool,
        "ospf_cost": Int,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for ospf in &device.neutral.routing.ospf_processes {
                for (iface_name, iface) in &device.neutral.interfaces {
                    if iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf { continue; }
                    let Some(area_id) = ospf.area_for_interface(iface_name, iface.ipv4_addresses()) else { continue };
                    rows.push(answer_row! {
                        "interface" => format!("{node}[{iface_name}]"), "node" => node.as_str(),
                        "vrf" => ospf.vrf.as_str(), "process_id" => ospf.process_id.as_str(),
                        "ospf_area_name" => format_ospf_area_dotted(area_id),
                        "ospf_enabled" => iface.enabled,
                        "ospf_passive" => ospf.is_interface_passive(iface_name),
                        "ospf_cost" => ospf.cost_for_interface(iface_name),
                    });
                }
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `ipsecSessionStatus` question evaluating `IPsec` tunnel
    /// session establishment across `dataplane`.
    pub struct IpsecSessionStatusQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional status filter (e.g. `"IPSEC_SESSION_ESTABLISHED"`, `"IKE_PHASE1_FAILED"`, `"MISSING_END_POINT"`).
        status: Vec<String> => set with_status,
    }
    table = "ipsec_session_status",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "node_interface": Str, "node_ip": Str, "remote_node": Str,
        "remote_interface": Str, "remote_ip": Str, "tunnel_interface": Str,
        "status": Str, "reason": Str,
    },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            for (iface_name, iface) in &device.neutral.interfaces {
                let Some(tunnel) = iface.tunnel.as_ref().filter(|t| t.is_ipsec()) else { continue };
                let (remote_node, remote_iface, status, reason) =
                    evaluate_ipsec_tunnel(node, iface_name, iface.is_enabled(), tunnel, dataplane);
                if matches_filter(&self.status, status) {
                    rows.push(answer_row! {
                        "node" => node.as_str(), "node_interface" => iface_name.as_str(),
                        "node_ip" => tunnel.source_ip.map(|ip| ip.to_string()),
                        "remote_node" => remote_node, "remote_interface" => remote_iface,
                        "remote_ip" => tunnel.destination_ip.map(|ip| ip.to_string()),
                        "tunnel_interface" => format!("{node}[{iface_name}]"),
                        "status" => status, "reason" => reason,
                    });
                }
            }
        }
    }
}

fn evaluate_ipsec_tunnel(
    node: &str,
    iface_name: &str,
    enabled: bool,
    tunnel: &TunnelConfig,
    dataplane: &Dataplane,
) -> (Option<String>, Option<String>, &'static str, String) {
    let (Some(src_ip), Some(dst_ip)) = (tunnel.source_ip, tunnel.destination_ip) else {
        return (
            None,
            None,
            "MISSING_END_POINT",
            "tunnel source or destination IP is not configured".to_string(),
        );
    };
    if !enabled {
        return (
            None,
            None,
            "IPSEC_PHASE2_FAILED",
            "local tunnel interface is administratively shutdown".to_string(),
        );
    }

    // Check synthesized tunnel edges first.
    if let Some(edge) = dataplane
        .topology()
        .tunnel_edges
        .iter()
        .find(|e| e.is_ipsec && e.node1.node == node && e.node1.interface == iface_name)
    {
        return (
            Some(edge.node2.node.clone()),
            Some(edge.node2.interface.clone()),
            "IPSEC_SESSION_ESTABLISHED",
            "reciprocal IPsec tunnel endpoints match".to_string(),
        );
    }

    // Diagnose mismatch against a reciprocal endpoint in the snapshot.
    for (rnode, rdev) in dataplane.snapshot().devices() {
        if rnode == node {
            continue;
        }
        for (riface_name, riface) in &rdev.neutral.interfaces {
            let Some(rtunnel) = riface.tunnel.as_ref() else {
                continue;
            };
            if rtunnel.source_ip == Some(dst_ip) && rtunnel.destination_ip == Some(src_ip) {
                if !riface.is_enabled() {
                    return (
                        Some(rnode.clone()),
                        Some(riface_name.clone()),
                        "IPSEC_PHASE2_FAILED",
                        "remote tunnel interface is administratively shutdown".to_string(),
                    );
                }
                if !rtunnel.is_ipsec() {
                    return (
                        Some(rnode.clone()),
                        Some(riface_name.clone()),
                        "IKE_PHASE1_FAILED",
                        "remote tunnel interface does not have IPsec protection enabled"
                            .to_string(),
                    );
                }
                if tunnel.pre_shared_key != rtunnel.pre_shared_key {
                    return (
                        Some(rnode.clone()),
                        Some(riface_name.clone()),
                        "IKE_PHASE1_FAILED",
                        "IPsec pre-shared key mismatch between peers".to_string(),
                    );
                }
                return (
                    Some(rnode.clone()),
                    Some(riface_name.clone()),
                    "IPSEC_PHASE2_FAILED",
                    "IPsec tunnel parameters mismatch between peers".to_string(),
                );
            }
        }
    }

    (
        None,
        None,
        "MISSING_END_POINT",
        format!("no reciprocal tunnel endpoint found for {dst_ip}"),
    )
}

fn collect_vip_rows(
    dataplane: &Dataplane,
    nodes: &[String],
    vips: &[IpAddr],
    mut build_row: impl FnMut(
        &str,
        &NeutralDeviceConfig,
        &hier_config_ir::VirtualServer,
        AnswerValue,
    ) -> AnswerRow,
) -> Vec<AnswerRow> {
    let empty_ribs = BTreeMap::new();
    let mut rows = Vec::new();
    for (node, device) in crate::dsl::filtered_devices(dataplane.snapshot(), nodes) {
        let device_ribs = dataplane.device_ribs(node).unwrap_or(&empty_ribs);
        for vs in device
            .neutral
            .virtual_servers()
            .into_iter()
            .flat_map(BTreeMap::values)
        {
            if !vips.is_empty() && !vips.contains(&vs.vip) {
                continue;
            }
            let healthy = healthy_pool_members(
                &device.neutral,
                device_ribs,
                dataplane.tracks(),
                &vs.pool_name,
            );
            let servers = str_list(healthy.iter().map(|m| format!("{}:{}", m.address, m.port)));
            rows.push(build_row(node, device, vs, servers));
        }
    }
    rows
}

define_table_question! {
    /// Batfish-analogous `f5BigipVipConfiguration` question reporting F5 BIG-IP
    /// virtual IP (VIP) configuration and active backend servers.
    pub struct F5BigipVipConfigurationQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional VIP IP address filter.
        vips: Vec<IpAddr> => set with_vips,
    }
    table = "f5_bigip_vip_configuration",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "virtual_name": Str, "virtual_endpoint": Str, "pool": Str,
        "servers": List, "algorithm": Str, "snat": Str, "enabled": Bool,
        "health_monitor": Str,
    },
    rows(rows) {
        rows.extend(collect_vip_rows(dataplane, &self.nodes, &self.vips, |node, device, vs, servers| {
            let pool = device.neutral.lb_pools().and_then(|m| m.get(&vs.pool_name));
            let endpoint = vs.vip_port.map_or_else(|| vs.vip.to_string(), |p| format!("{}:{p}", vs.vip));
            answer_row! {
                "node" => node, "virtual_name" => vs.name.as_str(),
                "virtual_endpoint" => endpoint, "pool" => vs.pool_name.as_str(),
                "servers" => servers, "algorithm" => pool.map(|p| p.algorithm.as_str()),
                "snat" => format_snat_mode(vs.snat), "enabled" => vs.enabled,
                "health_monitor" => pool.and_then(|p| p.health_monitor.clone()),
            }
        }));
    }
}

define_table_question! {
    /// Batfish-analogous `a10VirtualServerConfiguration` question reporting A10
    /// virtual server configuration and service-group backend servers.
    pub struct A10VirtualServerConfigurationQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional VIP IP address filter.
        vips: Vec<IpAddr> => set with_vips,
    }
    table = "a10_virtual_server_configuration",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "virtual_server_name": Str, "virtual_server_ip": Str,
        "virtual_server_port": Int, "virtual_server_type": Str,
        "service_group": Str, "servers": List, "source_nat": Str, "enabled": Bool,
    },
    rows(rows) {
        rows.extend(collect_vip_rows(dataplane, &self.nodes, &self.vips, |node, _, vs, servers| {
            let vs_type = match vs.protocol { Some(6) => "tcp", Some(17) => "udp", Some(1) => "icmp", Some(_) => "ip", None => "any" };
            answer_row! {
                "node" => node, "virtual_server_name" => vs.name.as_str(),
                "virtual_server_ip" => vs.vip.to_string(), "virtual_server_port" => vs.vip_port,
                "virtual_server_type" => vs_type, "service_group" => vs.pool_name.as_str(),
                "servers" => servers, "source_nat" => format_snat_mode(vs.snat), "enabled" => vs.enabled,
            }
        }));
    }
}

define_table_question! {
    /// Batfish-analogous `aaaAuthenticationLogin` question inspecting AAA login
    /// authentication method lists across device configurations.
    pub struct AaaAuthenticationLoginQuestion(nodes);
    table = "aaa_authentication_login",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "list_name": Str, "methods": List, "allows_none": Bool, "line_text": Str },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for entry in device.neutral.management.as_deref().map_or(&[][..], |m| m.aaa.login_lists.as_slice()) {
                let line_text = entry.source_line.clone()
                    .unwrap_or_else(|| format!("{} {}", entry.list_name, entry.methods.join(" ")));
                rows.push(answer_row! {
                    "node" => node.as_str(), "list_name" => entry.list_name.clone(),
                    "methods" => str_list(entry.methods.iter().cloned()),
                    "allows_none" => entry.methods.iter().any(|m| m.eq_ignore_ascii_case("none")),
                    "line_text" => line_text,
                });
            }
        }
    }
}

define_table_question! {
    /// Batfish-analogous `snmpCommunityClients` question inspecting SNMP community
    /// access modes and client ACL / prefix restrictions.
    pub struct SnmpCommunityClientsQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional community name filter.
        communities: Vec<String> => set with_communities,
        /// Opt-in flag to reveal cleartext SNMP communities (defaults to `false`,
        /// emitting [`hier_config_ir::REDACTION_PLACEHOLDER`]).
        reveal_secrets: bool => const_set with_reveal_secrets,
    }
    table = "snmp_community_clients",
    input(self, snapshot: &NetworkSnapshot),
    columns = { "node": Str, "community": Str, "access_mode": Str, "client_filter": Str, "unrestricted": Bool },
    rows(rows) {
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for entry in device.neutral.management.as_deref().map_or(&[][..], |m| m.observability.snmp.communities.as_slice()) {
                let community = entry.community.reveal();
                if matches_filter(&self.communities, community) {
                    let displayed = if self.reveal_secrets {
                        community
                    } else {
                        hier_config_ir::REDACTION_PLACEHOLDER
                    };
                    rows.push(answer_row! {
                        "node" => node.as_str(), "community" => displayed,
                        "access_mode" => entry.access_mode.clone(),
                        "client_filter" => entry.client_filter.clone(),
                        "unrestricted" => entry.client_filter.is_none(),
                    });
                }
            }
        }
    }
}

// ===========================================================================
// Group D: Consistency / Outliers
// ===========================================================================

/// Batfish-analogous `outliers` question flagging devices whose configured
/// property values or named structures (`sameDefinition` / `sameName`)
/// deviate from the strict majority cohort.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutliersQuestion {
    /// Optional device/host name filter.
    pub nodes: Vec<String>,
    /// Optional property name filter (empty checks all built-in cohort properties
    /// and named structures).
    pub properties: Vec<String>,
    /// Optional structure type filter for named-structure outliers
    /// (e.g. `"ipv4_acl"`, `"route_policy"`, `"prefix_list"`, `"interface"`).
    pub structure_types: Vec<String>,
    /// Optional outlier hypothesis filter:
    /// - `None`: evaluates node properties and `sameDefinition` named-structure outliers
    /// - `Some("property")`: node properties only
    /// - `Some("sameDefinition")`: named-structure definition outliers only
    /// - `Some("sameName")`: named-structure presence outliers only
    /// - `Some("all")`: node properties, `sameDefinition`, and `sameName`
    pub hypothesis: Option<String>,
    /// Minimum number of devices required to evaluate a cohort (default `3`).
    pub min_cohort_size: usize,
}

impl Default for OutliersQuestion {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            properties: Vec::new(),
            structure_types: Vec::new(),
            hypothesis: None,
            min_cohort_size: 3,
        }
    }
}

impl_question_builders!(OutliersQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set properties: Vec<String> => with_properties,
    set structure_types: Vec<String> => with_structure_types,
    some_into hypothesis => with_hypothesis,
    const_set min_cohort_size: usize => with_min_cohort_size,
});

impl OutliersQuestion {
    /// Executes `outliers` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "property": Str, "actual_value": Str, "majority_value": Str,
            "majority_count": Int, "cohort_size": Int, "hypothesis": Str,
            "structure_type": Str, "structure_name": Str,
        };

        let run_property = match self.hypothesis.as_deref() {
            None => self.structure_types.is_empty(),
            Some(h) => h.eq_ignore_ascii_case("property") || h.eq_ignore_ascii_case("all"),
        };
        let run_same_def = match self.hypothesis.as_deref() {
            None => true,
            Some(h) => h.eq_ignore_ascii_case("sameDefinition") || h.eq_ignore_ascii_case("all"),
        };
        let run_same_name = self
            .hypothesis
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case("sameName") || h.eq_ignore_ascii_case("all"));

        let mut rows = Vec::new();
        if run_property {
            self.append_property_outliers(snapshot, &mut rows);
        }
        if run_same_def {
            self.append_same_definition_outliers(snapshot, &mut rows);
        }
        if run_same_name {
            self.append_same_name_outliers(snapshot, &mut rows);
        }

        AnswerTable::new("outliers", columns).with_rows(rows)
    }

    fn append_property_outliers(&self, snapshot: &NetworkSnapshot, rows: &mut Vec<AnswerRow>) {
        // Collect property -> (node -> value) across all selected devices.
        let mut by_property: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (prop, val) in extract_outlier_properties(device) {
                if !matches_filter(&self.properties, &prop) {
                    continue;
                }
                by_property
                    .entry(prop)
                    .or_default()
                    .insert(node.clone(), val);
            }
        }

        for (prop, node_vals) in by_property {
            let cohort_size = node_vals.len();
            if cohort_size < self.min_cohort_size {
                continue;
            }
            let Some((majority_val, majority_count)) = strict_majority_value(&node_vals) else {
                continue;
            };
            for (node, actual) in &node_vals {
                if actual.as_str() != majority_val {
                    rows.push(answer_row! {
                        "node" => node.as_str(), "property" => prop.as_str(), "actual_value" => actual.as_str(),
                        "majority_value" => majority_val, "majority_count" => majority_count,
                        "cohort_size" => cohort_size, "hypothesis" => "property",
                        "structure_type" => None::<&str>, "structure_name" => None::<&str>,
                    });
                }
            }
        }
    }

    fn append_same_definition_outliers(
        &self,
        snapshot: &NetworkSnapshot,
        rows: &mut Vec<AnswerRow>,
    ) {
        // Group (structure_type, structure_name) -> (node -> canonical_json).
        let mut grouped: BTreeMap<(String, String), BTreeMap<String, String>> = BTreeMap::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (stype, sname, def_json) in collect_named_structure_defs(&device.neutral) {
                if !matches_filter(&self.structure_types, &stype) {
                    continue;
                }
                grouped
                    .entry((stype, sname))
                    .or_default()
                    .insert(node.clone(), def_json);
            }
        }

        for ((stype, sname), node_defs) in grouped {
            let cohort_size = node_defs.len();
            if cohort_size < self.min_cohort_size {
                continue;
            }
            let prop_key = format!("named_structure:{stype}:{sname}");
            if !matches_filter(&self.properties, &prop_key) {
                continue;
            }
            let Some((majority_def, majority_count)) = strict_majority_value(&node_defs) else {
                continue;
            };
            if majority_count == cohort_size {
                continue;
            }
            for (node, actual_def) in &node_defs {
                if actual_def.as_str() != majority_def {
                    rows.push(answer_row! {
                        "node" => node.as_str(), "property" => prop_key.as_str(), "actual_value" => actual_def.as_str(),
                        "majority_value" => majority_def, "majority_count" => majority_count,
                        "cohort_size" => cohort_size, "hypothesis" => "sameDefinition",
                        "structure_type" => Some(stype.as_str()), "structure_name" => Some(sname.as_str()),
                    });
                }
            }
        }
    }

    fn append_same_name_outliers(&self, snapshot: &NetworkSnapshot, rows: &mut Vec<AnswerRow>) {
        let mut all_nodes: BTreeSet<String> = BTreeSet::new();
        let mut presence: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            all_nodes.insert(node.clone());
            for iface_name in device.neutral.interfaces.keys() {
                if matches_filter(&self.structure_types, "interface") {
                    presence
                        .entry(("interface".to_string(), iface_name.clone()))
                        .or_default()
                        .insert(node.clone());
                }
            }
            for (stype, sname, _) in collect_named_structure_defs(&device.neutral) {
                if matches_filter(&self.structure_types, &stype) {
                    presence
                        .entry((stype, sname))
                        .or_default()
                        .insert(node.clone());
                }
            }
        }

        for (host_name, host) in snapshot.hosts() {
            if !matches_filter(&self.nodes, host_name) {
                continue;
            }
            all_nodes.insert(host_name.clone());
            if matches_filter(&self.structure_types, "interface") {
                presence
                    .entry(("interface".to_string(), host.interface.clone()))
                    .or_default()
                    .insert(host_name.clone());
            }
        }

        let cohort_size = all_nodes.len();
        if cohort_size < self.min_cohort_size {
            return;
        }

        for ((stype, sname), present_nodes) in presence {
            let majority_count = present_nodes.len();
            if majority_count < 2
                || majority_count * 2 <= cohort_size
                || majority_count == cohort_size
            {
                continue;
            }
            let prop_key = format!("named_structure_presence:{stype}:{sname}");
            if !matches_filter(&self.properties, &prop_key) {
                continue;
            }
            for node in all_nodes.difference(&present_nodes) {
                rows.push(answer_row! {
                    "node" => node.as_str(), "property" => prop_key.as_str(), "actual_value" => "absent",
                    "majority_value" => "present", "majority_count" => majority_count,
                    "cohort_size" => cohort_size, "hypothesis" => "sameName",
                    "structure_type" => Some(stype.as_str()), "structure_name" => Some(sname.as_str()),
                });
            }
        }
    }
}

fn strict_majority_value<'a>(node_vals: &'a BTreeMap<String, String>) -> Option<(&'a str, usize)> {
    let cohort_size = node_vals.len();
    let mut freq: BTreeMap<&'a str, usize> = BTreeMap::new();
    for val in node_vals.values() {
        *freq.entry(val.as_str()).or_insert(0) += 1;
    }
    freq.into_iter()
        .max_by_key(|&(_, count)| count)
        .filter(|&(_, count)| count >= 2 && count * 2 > cohort_size)
}

fn extract_outlier_properties(device: &NeutralDeviceConfig) -> Vec<(String, String)> {
    let model = &device.neutral;
    let mut props = Vec::new();
    props.push((
        "ip_forwarding".to_string(),
        model.system.ip_forwarding.unwrap_or(true).to_string(),
    ));
    if let Some(role) = model.system.device_role {
        props.push(("device_role".to_string(), role.as_str().to_string()));
    }
    if let Some(stp) = model.stp() {
        props.push(("stp_mode".to_string(), stp.mode.as_str().to_string()));
    }
    if let Some(bgp) = model.routing.bgp_processes.first() {
        props.push((
            "bgp_multipath_relax".to_string(),
            bgp.multipath_relax.to_string(),
        ));
    }
    if let Some(ospf) = model.routing.ospf_processes.first() {
        props.push((
            "ospf_passive_interface_default".to_string(),
            ospf.passive_interface_default.to_string(),
        ));
    }
    let mtus: BTreeSet<u32> = model.interfaces.values().filter_map(|i| i.mtu).collect();
    if !mtus.is_empty() {
        let joined: Vec<String> = mtus.into_iter().map(|m| m.to_string()).collect();
        props.push(("configured_mtus".to_string(), joined.join(",")));
    }
    let has_aaa = model
        .management
        .as_deref()
        .is_some_and(|m| !m.aaa.login_lists.is_empty());
    props.push(("has_aaa_login".to_string(), has_aaa.to_string()));
    let has_snmp = model
        .management
        .as_deref()
        .is_some_and(|m| !m.observability.snmp.communities.is_empty());
    props.push(("has_snmp".to_string(), has_snmp.to_string()));
    props
}

define_question! {
    /// Batfish-analogous `compareSameName` question comparing structures with the
    /// same name across devices to detect inconsistent ACLs, route-maps, and
    /// prefix-lists.
    pub struct CompareSameNameQuestion {
        /// Optional device name filter.
        nodes: Vec<String> => set with_nodes,
        /// Optional structure type filter (e.g. `"ipv4_acl"`, `"route_policy"`, `"prefix_list"`).
        structure_types: Vec<String> => set with_structure_types,
        /// Optional structure name filter.
        names: Vec<String> => set with_names,
        /// When `true`, only emit rows where definitions differ across devices.
        only_different: bool => const_set with_only_different,
    }
}

impl CompareSameNameQuestion {
    /// Executes `compareSameName` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "structure_type": Str, "structure_name": Str, "consistent": Bool,
            "equivalence_class_count": Int, "nodes": List, "node_groups": List,
        };

        // (structure_type, structure_name) -> canonical_json -> set of nodes
        let mut grouped: BTreeMap<(String, String), BTreeMap<String, BTreeSet<String>>> =
            BTreeMap::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (stype, sname, def_json) in collect_named_structure_defs(&device.neutral) {
                if !matches_filter(&self.structure_types, &stype)
                    || !matches_filter(&self.names, &sname)
                {
                    continue;
                }
                grouped
                    .entry((stype, sname))
                    .or_default()
                    .entry(def_json)
                    .or_default()
                    .insert(node.clone());
            }
        }

        let mut rows = Vec::new();
        for ((stype, sname), classes) in grouped {
            let mut all_nodes = BTreeSet::new();
            let mut groups: Vec<Vec<String>> = Vec::new();
            for node_set in classes.into_values() {
                all_nodes.extend(node_set.iter().cloned());
                groups.push(node_set.into_iter().collect());
            }
            if all_nodes.len() < 2 {
                continue;
            }
            groups.sort();
            let consistent = groups.len() == 1;
            if self.only_different && consistent {
                continue;
            }
            let node_groups =
                AnswerValue::List(groups.iter().map(|g| str_list(g.iter().cloned())).collect());
            rows.push(answer_row! {
                "structure_type" => stype, "structure_name" => sname,
                "consistent" => consistent,
                "equivalence_class_count" => groups.len(),
                "nodes" => str_list(all_nodes),
                "node_groups" => node_groups,
            });
        }

        AnswerTable::new("compare_same_name", columns).with_rows(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{cfg, v4_pfx};
    use hier_config_ir::{AclAction, AclLine, IpAccessList, NeutralInterface};
    use hier_config_topology::HostEndpoint;

    fn make_acl(name: &str, prefixes: &[&str]) -> IpAccessList {
        IpAccessList {
            name: name.to_string(),
            lines: prefixes
                .iter()
                .map(|p| {
                    let mut line = AclLine::new(AclAction::Permit);
                    line.src_prefix = Some(v4_pfx(p));
                    line
                })
                .collect(),
        }
    }

    #[test]
    fn file_parse_status_includes_hosts_and_iptables_when_enabled() {
        let mut snap = NetworkSnapshot::new();
        for name in ["r1", "r2"] {
            snap = snap.with_device(name, NeutralDeviceConfig::from_model(cfg(name)));
        }
        let mut h1 = HostEndpoint::new("host1", "eth0");
        h1.ingress_ipv4_acl = Some(make_acl("filter::INPUT", &["10.0.0.0/24"]));
        snap = snap
            .with_host(h1)
            .with_host(HostEndpoint::new("host2", "eth0"));

        assert_eq!(FileParseStatusQuestion::new().execute(&snap).len(), 2);
        let full_fps = FileParseStatusQuestion::new()
            .with_include_hosts(true)
            .execute(&snap);
        assert_eq!(full_fps.len(), 5);

        let formats: Vec<_> = full_fps
            .rows()
            .iter()
            .filter_map(|r| {
                Some((
                    r.get("File_Name").and_then(AnswerValue::as_str)?,
                    r.get("File_Format").and_then(AnswerValue::as_str)?,
                ))
            })
            .collect();
        for expected in [
            ("hosts/host1.json", "HOST"),
            ("hosts/host2.json", "HOST"),
            ("iptables/host1.iptables", "IPTABLES"),
        ] {
            assert!(formats.contains(&expected));
        }
    }

    #[test]
    fn outliers_detects_named_structure_same_definition_and_same_name() {
        let make_border = |name: &str, prefixes: &[&str]| {
            let mut m = cfg(name);
            m.interfaces
                .insert("Loopback0".to_string(), NeutralInterface::new("Loopback0"));
            m.security_mut()
                .ipv4_acls
                .insert("103".to_string(), make_acl("103", prefixes));
            NeutralDeviceConfig::from_model(m)
        };
        let mut snap = NetworkSnapshot::new();
        for name in ["as1border1", "as2border1", "as2border2", "as3border1"] {
            snap = snap.with_device(name, make_border(name, &["3.0.1.0/24", "3.0.2.0/24"]));
        }
        snap = snap
            .with_device("as1border2", make_border("as1border2", &["3.0.1.0/24"]))
            .with_host(HostEndpoint::new("host1", "eth0"));

        let same_def = OutliersQuestion::new()
            .with_hypothesis("sameDefinition")
            .execute(&snap);
        assert_eq!(same_def.len(), 1);
        let row = &same_def.rows()[0];
        for (col, exp) in [
            ("node", "as1border2"),
            ("hypothesis", "sameDefinition"),
            ("structure_type", "ipv4_acl"),
            ("structure_name", "103"),
        ] {
            assert_eq!(row.get(col).and_then(AnswerValue::as_str), Some(exp));
        }
        assert_eq!(
            row.get("majority_count").and_then(AnswerValue::as_u64),
            Some(4)
        );
        assert_eq!(
            row.get("cohort_size").and_then(AnswerValue::as_u64),
            Some(5)
        );

        let same_name = OutliersQuestion::new()
            .with_hypothesis("sameName")
            .with_structure_types(vec!["interface".to_string()])
            .execute(&snap);
        assert_eq!(same_name.len(), 1);
        let sn_row = &same_name.rows()[0];
        assert_eq!(
            sn_row.get("node").and_then(AnswerValue::as_str),
            Some("host1")
        );
        assert_eq!(
            sn_row.get("structure_name").and_then(AnswerValue::as_str),
            Some("Loopback0")
        );
    }

    #[test]
    fn snmp_community_clients_redacts_by_default_and_reveals_when_opted_in() {
        let mut cfg = NeutralConfig::new();
        let mgmt = cfg.management_mut();
        mgmt.observability
            .snmp
            .communities
            .push(hier_config_ir::SnmpCommunity {
                community: hier_config_ir::SecretValue::new("super-secret-rw"),
                access_mode: "rw".to_string(),
                client_filter: Some("192.0.2.0/24".to_string()),
            });
        let snap = NetworkSnapshot::new().with_device(
            "r1",
            hier_config_ir::DeviceConfig::new(cfg, hier_config_ir::ResidualConfig::default()),
        );

        let redacted = SnmpCommunityClientsQuestion::new().execute(&snap);
        assert_eq!(redacted.len(), 1);
        assert_eq!(
            redacted.rows()[0]
                .get("community")
                .and_then(AnswerValue::as_str),
            Some(hier_config_ir::REDACTION_PLACEHOLDER)
        );

        let revealed = SnmpCommunityClientsQuestion::new()
            .with_reveal_secrets(true)
            .execute(&snap);
        assert_eq!(revealed.len(), 1);
        assert_eq!(
            revealed.rows()[0]
                .get("community")
                .and_then(AnswerValue::as_str),
            Some("super-secret-rw")
        );
    }

    #[test]
    fn parse_warning_and_init_issues_report_real_source_files_and_line_numbers() {
        let raw_cfg = "\
hostname edge-r1
!
interface Ethernet1
   description uplink
!
router bgp 65001
   custom-unmodeled-knob 42
";
        let mut residual = hier_config_ir::ResidualConfig::default();
        let bgp_id = residual
            .tree
            .add_child(residual.tree.root, "router bgp 65001", false, false)
            .expect("add bgp");
        let _ = residual
            .tree
            .add_child(bgp_id, "custom-unmodeled-knob 42", false, false);

        let mut dev = hier_config_ir::DeviceConfig::new(NeutralConfig::new(), residual);
        dev.provenance = Some(std::sync::Arc::new(hier_config_ir::SourceProvenance {
            source_file: Some("inventory/dc1/edge-r1.cfg".to_string()),
            raw_config: Some(raw_cfg.to_string()),
            ..hier_config_ir::SourceProvenance::default()
        }));

        // Second device uses NetworkSnapshot::device_source fallback for filename.
        let mut residual2 = hier_config_ir::ResidualConfig::default();
        let _ = residual2.tree.add_child(
            residual2.tree.root,
            "mystery-global-directive on",
            false,
            false,
        );
        let mut dev2 = hier_config_ir::DeviceConfig::new(NeutralConfig::new(), residual2);
        dev2.provenance = Some(std::sync::Arc::new(hier_config_ir::SourceProvenance {
            source_file: None,
            raw_config: Some("hostname edge-r2\n!\n!\nmystery-global-directive on\n".to_string()),
            ..hier_config_ir::SourceProvenance::default()
        }));

        let mut snap = NetworkSnapshot::new()
            .with_device("edge-r1", dev)
            .with_device("edge-r2", dev2);
        snap.set_device_source(
            "edge-r2",
            hier_config_topology::DeviceSource::new(
                hier_config_core::Platform::AristaEos,
                "sites/west/edge-r2.conf",
            ),
        );

        let pw = ParseWarningQuestion::new().execute(&snap);
        assert_eq!(pw.len(), 2);
        let r1_pw = pw
            .rows()
            .iter()
            .find(|r| {
                r.get("text").and_then(AnswerValue::as_str) == Some("custom-unmodeled-knob 42")
            })
            .expect("edge-r1 parse warning");
        assert_eq!(
            r1_pw.get("filename").and_then(AnswerValue::as_str),
            Some("inventory/dc1/edge-r1.cfg")
        );
        assert_eq!(r1_pw.get("line").and_then(AnswerValue::as_i64), Some(7));

        let r2_pw = pw
            .rows()
            .iter()
            .find(|r| {
                r.get("text").and_then(AnswerValue::as_str) == Some("mystery-global-directive on")
            })
            .expect("edge-r2 parse warning");
        assert_eq!(
            r2_pw.get("filename").and_then(AnswerValue::as_str),
            Some("sites/west/edge-r2.conf")
        );
        assert_eq!(r2_pw.get("line").and_then(AnswerValue::as_i64), Some(4));

        let init = InitIssuesQuestion::new().execute(&snap);
        let r1_init = init
            .rows()
            .iter()
            .find(|r| {
                r.get("line_text").and_then(AnswerValue::as_str) == Some("custom-unmodeled-knob 42")
            })
            .expect("edge-r1 init issue");
        assert_eq!(
            r1_init.get("source_lines"),
            Some(&AnswerValue::List(vec![AnswerValue::UInt(7)]))
        );

        let r2_init = init
            .rows()
            .iter()
            .find(|r| {
                r.get("line_text").and_then(AnswerValue::as_str)
                    == Some("mystery-global-directive on")
            })
            .expect("edge-r2 init issue");
        assert_eq!(
            r2_init.get("source_lines"),
            Some(&AnswerValue::List(vec![AnswerValue::UInt(4)]))
        );
    }
}
