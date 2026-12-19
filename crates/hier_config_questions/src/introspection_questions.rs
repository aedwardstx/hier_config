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

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_dataplane::{Dataplane, healthy_pool_members, resolve_local_bgp_ip};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, NeutralConfig, NeutralDeviceConfig, StructureKind,
    SwitchportMode, TunnelConfig, format_ospf_area_dotted, redact_lineage,
};
use hier_config_topology::{NetworkSnapshot, resolve_vtep_ip};
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::dsl::{format_platform, format_snat_mode, matches_filter};
use crate::questions::QuestionError;
use crate::routing_sessions::BgpSessionCompatibilityQuestion;

// ---------------------------------------------------------------------------
// Shared internal helpers
// ---------------------------------------------------------------------------

const fn structure_kind_str(kind: StructureKind) -> &'static str {
    match kind {
        StructureKind::Ipv4Acl => "ipv4_acl",
        StructureKind::Ipv6Acl => "ipv6_acl",
        StructureKind::PrefixList => "prefix_list",
        StructureKind::RoutePolicy => "route_policy",
        StructureKind::Vrf => "vrf",
        StructureKind::Vlan => "vlan",
        StructureKind::Interface => "interface",
        StructureKind::NetworkObjectGroup => "network_object_group",
        StructureKind::ServiceObjectGroup => "service_object_group",
        StructureKind::CommunityList => "community_list",
        StructureKind::AsPathAccessList => "as_path_access_list",
        StructureKind::NatPool => "nat_pool",
        StructureKind::PbrPolicy => "pbr_policy",
        StructureKind::SecurityZone => "security_zone",
        StructureKind::FirewallPolicy => "firewall_policy",
        StructureKind::LbPool => "lb_pool",
        StructureKind::VirtualServer => "virtual_server",
        StructureKind::NacUserRole => "nac_user_role",
        StructureKind::RouteCondition => "route_condition",
        StructureKind::QosClassMap => "qos_class_map",
        StructureKind::BfdProfile => "bfd_profile",
    }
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

/// Batfish-analogous `fileParseStatus` question reporting per-device parse
/// status, detected format, node association, and residual unmodeled line count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileParseStatusQuestion {
    /// Optional device/host name filter (empty inspects all devices, and hosts when enabled).
    pub nodes: Vec<String>,
    /// Optional mapping of device or host name -> explicit source file name.
    pub file_names: BTreeMap<String, String>,
    /// Optional mapping of host name -> explicit iptables file name.
    pub iptables_files: BTreeMap<String, String>,
    /// When `true`, also emit `HOST` and `IPTABLES` rows for snapshot hosts
    /// (matching Batfish `tests/basic/parse-status.ref`).
    pub include_hosts: bool,
}

impl_question_builders!(FileParseStatusQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set file_names: BTreeMap<String, String> => with_file_names,
    set iptables_files: BTreeMap<String, String> => with_iptables_files,
    const_set include_hosts: bool => with_include_hosts,
});

impl FileParseStatusQuestion {
    /// Executes `fileParseStatus` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "File_Name": Str, "Status": Str, "File_Format": Str, "Nodes": List,
            "Residual_Lines": Int, "Error_Message": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let file_name = self
                .file_names
                .get(node)
                .cloned()
                .unwrap_or_else(|| format!("configs/{node}.cfg"));
            let residual_lines = active_residual_leaf_lineages(&device.residual).len();
            let status = if residual_lines == 0 {
                "PASSED"
            } else {
                "PARTIALLY_UNRECOGNIZED"
            };
            let format = format_platform(device.residual.source_platform);
            rows.push(answer_row! {
                "File_Name" => file_name, "Status" => status,
                "File_Format" => format,
                "Nodes" => AnswerValue::List(vec![AnswerValue::from(node.as_str())]),
                "Residual_Lines" => residual_lines,
                "Error_Message" => None::<String>,
            });
        }

        if self.include_hosts {
            let mut host_iptables_rows = Vec::new();
            for (host_name, host) in snapshot.hosts() {
                if !matches_filter(&self.nodes, host_name) {
                    continue;
                }
                let host_file = self
                    .file_names
                    .get(host_name)
                    .cloned()
                    .unwrap_or_else(|| format!("hosts/{host_name}.json"));
                rows.push(answer_row! {
                    "File_Name" => host_file, "Status" => "PASSED",
                    "File_Format" => "HOST",
                    "Nodes" => AnswerValue::List(vec![AnswerValue::from(host_name.as_str())]),
                    "Residual_Lines" => 0_usize,
                    "Error_Message" => None::<String>,
                });

                if host.ingress_ipv4_acl.is_some()
                    || host.egress_ipv4_acl.is_some()
                    || self.iptables_files.contains_key(host_name)
                {
                    let ipt_file = self
                        .iptables_files
                        .get(host_name)
                        .cloned()
                        .unwrap_or_else(|| format!("iptables/{host_name}.iptables"));
                    host_iptables_rows.push(answer_row! {
                        "File_Name" => ipt_file.clone(), "Status" => "PASSED",
                        "File_Format" => "IPTABLES",
                        "Nodes" => AnswerValue::List(vec![AnswerValue::from(ipt_file)]),
                        "Residual_Lines" => 0_usize,
                        "Error_Message" => None::<String>,
                    });
                }
            }
            rows.extend(host_iptables_rows);
        }

        append_snapshot_file_parse_status_rows(snapshot, &self.nodes, &mut rows);

        AnswerTable::new("file_parse_status", columns).with_rows(rows)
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

/// Batfish-analogous `initIssues` question surfacing initialization, residual
/// parse, undefined-reference, and broken topology-reference issues.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitIssuesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(InitIssuesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl InitIssuesQuestion {
    /// Executes `initIssues` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "nodes": List, "source_lines": List, "type": Str, "details": Str,
            "line_text": Str, "parser_context": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (idx, lineage) in active_residual_leaf_lineages(&device.residual)
                .into_iter()
                .enumerate()
            {
                let redacted = redact_lineage(&lineage);
                let line_text = redacted.last().cloned().unwrap_or_default();
                let context = if redacted.len() > 1 {
                    redacted[..redacted.len() - 1].join(" -> ")
                } else {
                    "root".to_string()
                };
                rows.push(answer_row! {
                    "nodes" => AnswerValue::List(vec![AnswerValue::from(node.as_str())]),
                    "source_lines" => AnswerValue::List(vec![AnswerValue::from(idx + 1)]),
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
                    if !matches_filter(&self.nodes, &endpoint.node) {
                        continue;
                    }
                    let exists = snapshot
                        .device(&endpoint.node)
                        .is_some_and(|d| d.neutral.interfaces.contains_key(&endpoint.interface))
                        || snapshot
                            .host(&endpoint.node)
                            .is_some_and(|h| h.interface == endpoint.interface);
                    if !exists {
                        rows.push(
                            answer_row! {
                                "nodes" => AnswerValue::List(vec![AnswerValue::from( endpoint.node.as_str(), )]),
                                "source_lines" => AnswerValue::List(Vec::new()),
                                "type" => "layer1_unknown_endpoint",
                                "details" => format!("Layer 1 edge references unknown endpoint {endpoint}"),
                                "line_text" => AnswerValue::Null,
                                "parser_context" => "layer1_topology",
                            },
                        );
                    }
                }
            }
        }

        AnswerTable::new("init_issues", columns).with_rows(rows)
    }
}

/// Batfish-analogous `parseWarning` question listing every unmodeled residual
/// configuration line (with secrets redacted).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseWarningQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(ParseWarningQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl ParseWarningQuestion {
    /// Executes `parseWarning` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "filename": Str, "line": Int, "text": Str, "parser_context": Str,
            "comment": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let filename = format!("configs/{node}.cfg");
            for (idx, lineage) in active_residual_leaf_lineages(&device.residual)
                .into_iter()
                .enumerate()
            {
                let redacted = redact_lineage(&lineage);
                let text = redacted.last().cloned().unwrap_or_default();
                let context = if redacted.len() > 1 {
                    redacted[..redacted.len() - 1].join(" -> ")
                } else {
                    "root".to_string()
                };
                rows.push(answer_row! {
                    "filename" => filename.as_str(), "line" => idx + 1,
                    "text" => text, "parser_context" => context,
                    "comment" => "Unrecognized command retained in residual tree",
                });
            }
        }

        AnswerTable::new("parse_warning", columns).with_rows(rows)
    }
}

/// Batfish-analogous `viConversionStatus` question reporting per-device
/// vendor-independent conversion status.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViConversionStatusQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(ViConversionStatusQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl ViConversionStatusQuestion {
    /// Executes `viConversionStatus` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "status": Str, "residual_lines": Int,
            "undefined_references": Int,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let residual_lines = active_residual_leaf_lineages(&device.residual).len();
            let undefined_refs = count_undefined_references(device);
            let warnings = collect_device_warnings(device);
            let status = if warnings.is_empty() && undefined_refs == 0 {
                "PASS"
            } else {
                "PASS_WITH_WARNINGS"
            };
            rows.push(answer_row! {
                "node" => node.as_str(), "status" => status,
                "residual_lines" => residual_lines,
                "undefined_references" => undefined_refs,
            });
        }

        AnswerTable::new("vi_conversion_status", columns).with_rows(rows)
    }
}

/// Batfish-analogous `viConversionWarning` question reporting per-device
/// vendor-independent conversion warnings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViConversionWarningQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(ViConversionWarningQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl ViConversionWarningQuestion {
    /// Executes `viConversionWarning` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! { "node": Str, "type": Str, "comment": Str };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (kind, comment) in collect_device_warnings(device) {
                rows.push(answer_row! {
                    "node" => node.as_str(), "type" => kind, "comment" => comment,
                });
            }
        }

        AnswerTable::new("vi_conversion_warning", columns).with_rows(rows)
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
    for sid in model.defined_structures.as_deref().into_iter().flatten() {
        set.insert((structure_kind_str(sid.kind).to_string(), sid.name.clone()));
    }
    for sid in model.dormant_structures.as_deref().into_iter().flatten() {
        set.insert((structure_kind_str(sid.kind).to_string(), sid.name.clone()));
    }
    for id in model.vlans().into_iter().flat_map(BTreeMap::keys) {
        set.insert(("vlan".to_string(), id.to_string()));
    }
    insert_key_names(&mut set, "ipv4_acl", model.ipv4_acls_or_empty());
    insert_key_names(&mut set, "ipv6_acl", model.ipv6_acls_or_empty());
    insert_key_names(&mut set, "prefix_list", &model.policy.prefix_lists);
    insert_key_names(&mut set, "route_policy", &model.policy.route_policies);
    insert_key_names(&mut set, "community_list", &model.policy.community_lists);
    insert_key_names(&mut set, "as_path_access_list", &model.policy.as_path_lists);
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
            set.insert(("firewall_policy".to_string(), rule.name.clone()));
        }
    }
    if let Some(svc) = model.services.as_deref() {
        insert_key_names(&mut set, "lb_pool", &svc.lb_pools);
        insert_key_names(&mut set, "virtual_server", &svc.virtual_servers);
        insert_key_names(&mut set, "nac_user_role", &svc.nac_user_roles);
    }
    set
}

/// Batfish-analogous `definedStructures` question listing every named structure
/// defined across devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefinedStructuresQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional structure type filter (e.g. `"ipv4_acl"`, `"route_policy"`).
    pub structure_types: Vec<String>,
    /// Optional structure name filter.
    pub names: Vec<String>,
}

impl_question_builders!(DefinedStructuresQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set structure_types: Vec<String> => with_structure_types,
    set names: Vec<String> => with_names,
});

impl DefinedStructuresQuestion {
    /// Executes `definedStructures` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "structure_type": Str, "structure_name": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let (f5_trunks, _) = crate::questions::effective_structure_analysis(device);
            let mut defined = collect_all_defined_structures(&device.neutral);
            for trunk in &f5_trunks {
                defined.insert((
                    structure_kind_str(trunk.kind).to_string(),
                    trunk.name.clone(),
                ));
            }
            for (stype, sname) in defined {
                if !matches_filter(&self.structure_types, &stype)
                    || !matches_filter(&self.names, &sname)
                {
                    continue;
                }
                rows.push(answer_row! {
                    "node" => node.as_str(), "structure_type" => stype,
                    "structure_name" => sname,
                });
            }
        }

        AnswerTable::new("defined_structures", columns).with_rows(rows)
    }
}

/// Batfish-analogous `referencedStructures` question listing every reference to
/// a named structure and whether it resolves to a defined structure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferencedStructuresQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional structure type filter.
    pub structure_types: Vec<String>,
    /// Optional structure name filter.
    pub names: Vec<String>,
}

impl_question_builders!(ReferencedStructuresQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set structure_types: Vec<String> => with_structure_types,
    set names: Vec<String> => with_names,
});

impl ReferencedStructuresQuestion {
    /// Executes `referencedStructures` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "structure_type": Str, "structure_name": Str, "context": Str,
            "line_text": Str, "is_defined": Bool,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let (f5_trunks, effective_refs) =
                crate::questions::effective_structure_analysis(device);
            for sref in &effective_refs {
                let stype = structure_kind_str(sref.target.kind);
                if !matches_filter(&self.structure_types, stype)
                    || !matches_filter(&self.names, &sref.target.name)
                {
                    continue;
                }
                let is_defined = crate::questions::is_effective_structure_defined(
                    device,
                    &f5_trunks,
                    &sref.target,
                );
                rows.push(answer_row! {
                    "node" => node.as_str(), "structure_type" => stype,
                    "structure_name" => sref.target.name.as_str(),
                    "context" => sref.context.as_str(),
                    "line_text" => sref.line_text.clone(),
                    "is_defined" => is_defined,
                });
            }
        }

        AnswerTable::new("referenced_structures", columns).with_rows(rows)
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
    push_serialized(&mut out, "ipv4_acl", model.ipv4_acls_or_empty());
    push_serialized(&mut out, "ipv6_acl", model.ipv6_acls_or_empty());
    push_serialized(&mut out, "prefix_list", &model.policy.prefix_lists);
    push_serialized(&mut out, "route_policy", &model.policy.route_policies);
    push_serialized(&mut out, "community_list", &model.policy.community_lists);
    push_serialized(&mut out, "as_path_list", &model.policy.as_path_lists);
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

/// Batfish-analogous `namedStructures` question returning canonical JSON
/// definitions of named vendor-independent structures across devices.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamedStructuresQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional structure type filter.
    pub structure_types: Vec<String>,
    /// Optional structure name filter.
    pub names: Vec<String>,
}

impl_question_builders!(NamedStructuresQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set structure_types: Vec<String> => with_structure_types,
    set names: Vec<String> => with_names,
});

impl NamedStructuresQuestion {
    /// Executes `namedStructures` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "structure_type": Str, "structure_name": Str,
            "structure_definition": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (stype, sname, def_json) in collect_named_structure_defs(&device.neutral) {
                if !matches_filter(&self.structure_types, &stype)
                    || !matches_filter(&self.names, &sname)
                {
                    continue;
                }
                rows.push(answer_row! {
                    "node" => node.as_str(), "structure_type" => stype,
                    "structure_name" => sname, "structure_definition" => def_json,
                });
            }
        }

        AnswerTable::new("named_structures", columns).with_rows(rows)
    }
}

/// Batfish-analogous `nodeProperties` question returning device-level
/// configuration properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodePropertiesQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(NodePropertiesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl NodePropertiesQuestion {
    /// Executes `nodeProperties` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "hostname": Str, "configuration_format": Str,
            "device_role": Str, "ip_forwarding": Bool, "vrfs": List,
            "interfaces": List, "vlans": List, "bgp_process_count": Int,
            "ospf_process_count": Int, "isis_process_count": Int,
            "static_route_count": Int, "has_mlag": Bool, "stp_mode": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let mut vrf_names: BTreeSet<String> = device.neutral.vrfs.keys().cloned().collect();
            vrf_names.insert(DEFAULT_VRF.to_string());
            let vrfs = AnswerValue::List(vrf_names.into_iter().map(AnswerValue::String).collect());
            let interfaces = AnswerValue::List(
                device
                    .neutral
                    .interfaces
                    .keys()
                    .cloned()
                    .map(AnswerValue::String)
                    .collect(),
            );
            let vlans = AnswerValue::List(
                device
                    .neutral
                    .vlans()
                    .into_iter()
                    .flat_map(BTreeMap::keys)
                    .copied()
                    .map(AnswerValue::from)
                    .collect(),
            );
            let ip_forwarding = device.neutral.system.ip_forwarding.unwrap_or(true);
            let role = device
                .neutral
                .system
                .device_role
                .map(|r| r.as_str().to_string());
            let stp_mode = device.neutral.stp().map(|s| s.mode.as_str().to_string());

            rows.push(answer_row! {
                "node" => node.as_str(),
                "hostname" => device.neutral.system.hostname.clone(),
                "configuration_format" => format_platform(device.residual.source_platform),
                "device_role" => role, "ip_forwarding" => ip_forwarding,
                "vrfs" => vrfs, "interfaces" => interfaces, "vlans" => vlans,
                "bgp_process_count" => device.neutral.routing.bgp_processes.len(),
                "ospf_process_count" => device.neutral.routing.ospf_processes.len(),
                "isis_process_count" => device.neutral.routing.isis_processes.len(),
                "static_route_count" => device.neutral.routing.static_routes.len(),
                "has_mlag" => device.neutral.mlag().is_some(),
                "stp_mode" => stp_mode,
            });
        }

        AnswerTable::new("node_properties", columns).with_rows(rows)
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
            "mtu": Int,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (iface_name, iface) in &device.neutral.interfaces {
                let effective_mtu = iface.mtu.unwrap_or(self.default_mtu);
                if !self.comparator.matches(effective_mtu, self.mtu_bytes) {
                    continue;
                }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                rows.push(answer_row! {
                    "interface" => format!("{node}[{iface_name}]"),
                    "node" => node.as_str(),
                    "interface_name" => iface_name.as_str(), "vrf" => vrf,
                    "mtu" => effective_mtu,
                });
            }
        }

        AnswerTable::new("interface_mtu", columns).with_rows(rows)
    }
}

/// Batfish-analogous `switchedVlanProperties` question reporting per-device,
/// per-VLAN switching properties, member interfaces, SVI, and L2 VNI bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwitchedVlanPropertiesQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional VLAN ID filter.
    pub vlans: Vec<u16>,
}

impl_question_builders!(SwitchedVlanPropertiesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set vlans: Vec<u16> => with_vlans,
});

impl SwitchedVlanPropertiesQuestion {
    /// Executes `switchedVlanProperties` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vlan_id": Int, "vlan_name": Str, "active": Bool,
            "interfaces": List, "svi": Str, "vxlan_vni": Int,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (&vlan_id, vlan) in device.neutral.vlans().into_iter().flatten() {
                if !self.vlans.is_empty() && !self.vlans.contains(&vlan_id) {
                    continue;
                }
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
                    if is_member {
                        members.insert(iface_name.clone());
                    }
                }
                let svi_candidates = [
                    format!("Vlan{vlan_id}"),
                    format!("vlan{vlan_id}"),
                    format!("irb.{vlan_id}"),
                ];
                let svi = svi_candidates
                    .iter()
                    .find(|cand| device.neutral.interfaces.contains_key(*cand))
                    .cloned();
                let vxlan_vni = device
                    .neutral
                    .vxlan_vnis()
                    .into_iter()
                    .flat_map(BTreeMap::values)
                    .find(|v| !v.is_l3 && v.vlan == Some(vlan_id))
                    .map(|v| v.vni);

                rows.push(
                    answer_row! {
                        "node" => node.as_str(), "vlan_id" => vlan_id,
                        "vlan_name" => vlan.name.clone(), "active" => vlan.active,
                        "interfaces" => AnswerValue::List( members.into_iter().map(AnswerValue::String).collect(), ),
                        "svi" => svi, "vxlan_vni" => vxlan_vni,
                    },
                );
            }
        }

        AnswerTable::new("switched_vlan_properties", columns).with_rows(rows)
    }
}

/// Batfish-analogous `evpnL3VniProperties` question reporting per-device EVPN
/// Layer 3 VNI configuration and resolved VTEP IP addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvpnL3VniPropertiesQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional VNI ID filter.
    pub vnis: Vec<u32>,
}

impl_question_builders!(EvpnL3VniPropertiesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set vnis: Vec<u32> => with_vnis,
});

impl EvpnL3VniPropertiesQuestion {
    /// Executes `evpnL3VniProperties` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "vni": Int, "vtep_ip": Str,
            "source_interface": Str, "udp_port": Int, "route_distinguisher": Str,
            "import_route_targets": List, "export_route_targets": List,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for vni_cfg in device
                .neutral
                .vxlan_vnis()
                .into_iter()
                .flat_map(BTreeMap::values)
            {
                if !vni_cfg.is_l3 {
                    continue;
                }
                if !self.vnis.is_empty() && !self.vnis.contains(&vni_cfg.vni) {
                    continue;
                }
                let vtep = resolve_vtep_ip(&device.neutral, vni_cfg).map(|ip| ip.to_string());
                let import_rts = AnswerValue::List(
                    vni_cfg
                        .import_rts
                        .iter()
                        .cloned()
                        .map(AnswerValue::String)
                        .collect(),
                );
                let export_rts = AnswerValue::List(
                    vni_cfg
                        .export_rts
                        .iter()
                        .cloned()
                        .map(AnswerValue::String)
                        .collect(),
                );
                rows.push(answer_row! {
                    "node" => node.as_str(),
                    "vrf" => vni_cfg.vrf.as_deref().unwrap_or(DEFAULT_VRF),
                    "vni" => vni_cfg.vni, "vtep_ip" => vtep,
                    "source_interface" => vni_cfg.source_interface.clone(),
                    "udp_port" => vni_cfg.udp_port,
                    "route_distinguisher" => vni_cfg.route_distinguisher.clone(),
                    "import_route_targets" => import_rts,
                    "export_route_targets" => export_rts,
                });
            }
        }

        AnswerTable::new("evpn_l3_vni_properties", columns).with_rows(rows)
    }
}

/// Batfish-analogous `userProvidedLayer1Edges` question returning the raw
/// user-supplied Layer 1 edges prior to active/admin-status filtering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserProvidedLayer1EdgesQuestion {
    /// Optional device name filter (matches either endpoint node).
    pub nodes: Vec<String>,
}

impl_question_builders!(UserProvidedLayer1EdgesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl UserProvidedLayer1EdgesQuestion {
    /// Executes `userProvidedLayer1Edges` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "interface": Str, "remote_interface": Str, "node": Str,
            "remote_node": Str, "active": Bool,
        };

        let mut rows = Vec::new();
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
                    "interface" => edge.node1.to_string(),
                    "remote_interface" => edge.node2.to_string(),
                    "node" => edge.node1.node.as_str(),
                    "remote_node" => edge.node2.node.as_str(), "active" => active,
                });
            }
        }

        AnswerTable::new("user_provided_layer1_edges", columns).with_rows(rows)
    }
}

// ===========================================================================
// Group C: Protocol & Appliance Properties
// ===========================================================================

/// Batfish-analogous `bgpProcessConfiguration` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpProcessConfigurationQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(BgpProcessConfigurationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl BgpProcessConfigurationQuestion {
    /// Executes `bgpProcessConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "local_as": Int, "router_id": Str,
            "confederation_id": Int, "confederation_peers": List,
            "multipath_relax": Bool, "neighbor_count": Int, "peer_group_count": Int,
            "dynamic_peer_ranges": List, "networks": List,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for bgp in &device.neutral.routing.bgp_processes {
                let confed_peers = AnswerValue::List(
                    bgp.confederation_peers
                        .iter()
                        .copied()
                        .map(AnswerValue::from)
                        .collect(),
                );
                let dyn_ranges = AnswerValue::List(
                    bgp.dynamic_peer_ranges
                        .iter()
                        .map(|r| {
                            AnswerValue::String(format!("{}@{}", r.listen_range, r.peer_group))
                        })
                        .collect(),
                );
                let networks = AnswerValue::List(
                    bgp.networks
                        .iter()
                        .map(|n| AnswerValue::String(n.to_string()))
                        .collect(),
                );
                rows.push(answer_row! {
                    "node" => node.as_str(), "vrf" => bgp.vrf.as_str(),
                    "local_as" => bgp.local_as,
                    "router_id" => bgp.router_id.map(|ip| ip.to_string()),
                    "confederation_id" => bgp.confederation_id,
                    "confederation_peers" => confed_peers,
                    "multipath_relax" => bgp.multipath_relax,
                    "neighbor_count" => bgp.neighbors.len(),
                    "peer_group_count" => bgp.peer_groups.len(),
                    "dynamic_peer_ranges" => dyn_ranges, "networks" => networks,
                });
            }
        }

        AnswerTable::new("bgp_process_configuration", columns).with_rows(rows)
    }
}

/// Batfish-analogous `bgpPeerConfiguration` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpPeerConfigurationQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(BgpPeerConfigurationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl BgpPeerConfigurationQuestion {
    /// Executes `bgpPeerConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "local_as": Int, "local_ip": Str,
            "local_interface": Str, "remote_as": Int, "remote_ip": Str,
            "peer_group": Str, "import_policy": List, "export_policy": List,
            "route_reflector_client": Bool, "next_hop_self": Bool,
            "send_community": Bool, "ebgp_multihop": Int, "enabled": Bool,
            "has_password": Bool, "address_families": List,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for bgp in &device.neutral.routing.bgp_processes {
                for nbr in bgp.neighbors.values() {
                    rows.push(build_bgp_peer_row(node, &device.neutral, bgp, nbr));
                }
            }
        }

        AnswerTable::new("bgp_peer_configuration", columns).with_rows(rows)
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
    let mut import_policies = Vec::new();
    if let Some(pol) = &nbr.import_policy {
        import_policies.push(AnswerValue::String(pol.clone()));
    }
    for pol in &nbr.import_policy_chain {
        import_policies.push(AnswerValue::String(pol.clone()));
    }
    let mut export_policies = Vec::new();
    if let Some(pol) = &nbr.export_policy {
        export_policies.push(AnswerValue::String(pol.clone()));
    }
    for pol in &nbr.export_policy_chain {
        export_policies.push(AnswerValue::String(pol.clone()));
    }
    let address_families = bgp_peer_address_families(model, bgp, nbr);
    answer_row! {
        "node" => node, "vrf" => bgp.vrf.as_str(), "local_as" => local_as,
        "local_ip" => local_ip, "local_interface" => local_interface,
        "remote_as" => nbr.remote_as, "remote_ip" => nbr.peer_ip.to_string(),
        "peer_group" => nbr.peer_group.clone(),
        "import_policy" => AnswerValue::List(import_policies),
        "export_policy" => AnswerValue::List(export_policies),
        "route_reflector_client" => nbr.route_reflector_client,
        "next_hop_self" => nbr.next_hop_self, "send_community" => nbr.send_community,
        "ebgp_multihop" => nbr.ebgp_multihop, "enabled" => nbr.enabled,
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

/// Batfish-analogous `bgpSessionStatus` question evaluating live BGP session
/// establishment (`ESTABLISHED`, `NOT_ESTABLISHED`, `NOT_COMPATIBLE`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpSessionStatusQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional established-status filter (e.g. `"ESTABLISHED"`, `"NOT_ESTABLISHED"`, `"NOT_COMPATIBLE"`).
    pub status: Vec<String>,
}

impl_question_builders!(BgpSessionStatusQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set status: Vec<String> => with_status,
});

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
                    if reason.contains("unreachable")
                        || reason.contains("shutdown")
                        || reason.contains("multihop")
                        || reason.contains("no route")
                    {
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

/// Batfish-analogous `ospfProcessConfiguration` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfProcessConfigurationQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(OspfProcessConfigurationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl OspfProcessConfigurationQuestion {
    /// Executes `ospfProcessConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "process_id": Str, "router_id": Str,
            "areas": List, "passive_interface_default": Bool,
            "redistribute_connected": Bool, "redistribute_static": Bool,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for ospf in &device.neutral.routing.ospf_processes {
                let mut area_ids: BTreeSet<u32> = ospf.areas.keys().copied().collect();
                for net in &ospf.networks {
                    area_ids.insert(net.area);
                }
                for &area in ospf.interface_areas.values() {
                    area_ids.insert(area);
                }
                let areas = AnswerValue::List(
                    area_ids
                        .into_iter()
                        .map(|id| AnswerValue::String(format_ospf_area_dotted(id)))
                        .collect(),
                );
                rows.push(
                    answer_row! {
                        "node" => node.as_str(), "vrf" => ospf.vrf.as_str(),
                        "process_id" => ospf.process_id.as_str(),
                        "router_id" => hier_config_ir::infer_ospf_router_id(&device.neutral, ospf) .map(|ip| ip.to_string()),
                        "areas" => areas,
                        "passive_interface_default" => ospf.passive_interface_default,
                        "redistribute_connected" => ospf.redistribute_connected,
                        "redistribute_static" => ospf.redistribute_static,
                    },
                );
            }
        }

        AnswerTable::new("ospf_process_configuration", columns).with_rows(rows)
    }
}

/// Batfish-analogous `ospfAreaConfiguration` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfAreaConfigurationQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(OspfAreaConfigurationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl OspfAreaConfigurationQuestion {
    /// Executes `ospfAreaConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "process_id": Str, "area": Str, "area_type": Str,
            "active_interfaces": List, "passive_interfaces": List,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for ospf in &device.neutral.routing.ospf_processes {
                let mut area_ids: BTreeSet<u32> = ospf.areas.keys().copied().collect();
                for net in &ospf.networks {
                    area_ids.insert(net.area);
                }
                for &area in ospf.interface_areas.values() {
                    area_ids.insert(area);
                }

                for area_id in area_ids {
                    let area_type = ospf.areas.get(&area_id).map_or("NONE", |a| {
                        if a.nssa {
                            "NSSA"
                        } else if a.stub {
                            "STUB"
                        } else {
                            "NONE"
                        }
                    });
                    let mut active_ifaces = Vec::new();
                    let mut passive_ifaces = Vec::new();
                    for (iface_name, iface) in &device.neutral.interfaces {
                        if iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf {
                            continue;
                        }
                        if ospf.area_for_interface(iface_name, iface.ipv4_addresses())
                            == Some(area_id)
                        {
                            if ospf.is_interface_passive(iface_name) {
                                passive_ifaces.push(AnswerValue::String(iface_name.clone()));
                            } else {
                                active_ifaces.push(AnswerValue::String(iface_name.clone()));
                            }
                        }
                    }
                    rows.push(answer_row! {
                        "node" => node.as_str(), "vrf" => ospf.vrf.as_str(),
                        "process_id" => ospf.process_id.as_str(),
                        "area" => format_ospf_area_dotted(area_id),
                        "area_type" => area_type,
                        "active_interfaces" => AnswerValue::List(active_ifaces),
                        "passive_interfaces" => AnswerValue::List(passive_ifaces),
                    });
                }
            }
        }

        AnswerTable::new("ospf_area_configuration", columns).with_rows(rows)
    }
}

/// Batfish-analogous `ospfInterfaceConfiguration` question.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfInterfaceConfigurationQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(OspfInterfaceConfigurationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl OspfInterfaceConfigurationQuestion {
    /// Executes `ospfInterfaceConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "interface": Str, "node": Str, "vrf": Str, "process_id": Str,
            "ospf_area_name": Str, "ospf_enabled": Bool, "ospf_passive": Bool,
            "ospf_cost": Int,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for ospf in &device.neutral.routing.ospf_processes {
                for (iface_name, iface) in &device.neutral.interfaces {
                    if iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf {
                        continue;
                    }
                    let Some(area_id) = ospf.area_for_interface(iface_name, iface.ipv4_addresses())
                    else {
                        continue;
                    };
                    rows.push(answer_row! {
                        "interface" => format!("{node}[{iface_name}]"),
                        "node" => node.as_str(), "vrf" => ospf.vrf.as_str(),
                        "process_id" => ospf.process_id.as_str(),
                        "ospf_area_name" => format_ospf_area_dotted(area_id),
                        "ospf_enabled" => iface.enabled,
                        "ospf_passive" => ospf.is_interface_passive(iface_name),
                        "ospf_cost" => ospf.cost_for_interface(iface_name),
                    });
                }
            }
        }

        AnswerTable::new("ospf_interface_configuration", columns).with_rows(rows)
    }
}

/// Batfish-analogous `ipsecSessionStatus` question evaluating `IPsec` tunnel
/// session establishment across `dataplane`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpsecSessionStatusQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional status filter (e.g. `"IPSEC_SESSION_ESTABLISHED"`, `"IKE_PHASE1_FAILED"`, `"MISSING_END_POINT"`).
    pub status: Vec<String>,
}

impl_question_builders!(IpsecSessionStatusQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set status: Vec<String> => with_status,
});

impl IpsecSessionStatusQuestion {
    /// Executes `ipsecSessionStatus` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "node_interface": Str, "node_ip": Str, "remote_node": Str,
            "remote_interface": Str, "remote_ip": Str, "tunnel_interface": Str,
            "status": Str, "reason": Str,
        };

        let snapshot = dataplane.snapshot();
        let mut rows = Vec::new();

        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (iface_name, iface) in &device.neutral.interfaces {
                let Some(tunnel) = iface.tunnel.as_ref().filter(|t| t.is_ipsec()) else {
                    continue;
                };
                let (remote_node, remote_iface, status, reason) =
                    evaluate_ipsec_tunnel(node, iface_name, iface.enabled, tunnel, dataplane);
                if !matches_filter(&self.status, status) {
                    continue;
                }
                rows.push(answer_row! {
                    "node" => node.as_str(),
                    "node_interface" => iface_name.as_str(),
                    "node_ip" => tunnel.source_ip.map(|ip| ip.to_string()),
                    "remote_node" => remote_node,
                    "remote_interface" => remote_iface,
                    "remote_ip" => tunnel.destination_ip.map(|ip| ip.to_string()),
                    "tunnel_interface" => format!("{node}[{iface_name}]"),
                    "status" => status, "reason" => reason,
                });
            }
        }

        AnswerTable::new("ipsec_session_status", columns).with_rows(rows)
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
                if !riface.enabled {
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

/// Batfish-analogous `f5BigipVipConfiguration` question reporting F5 BIG-IP
/// virtual IP (VIP) configuration and active backend servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct F5BigipVipConfigurationQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional VIP IP address filter.
    pub vips: Vec<IpAddr>,
}

impl_question_builders!(F5BigipVipConfigurationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set vips: Vec<IpAddr> => with_vips,
});

impl F5BigipVipConfigurationQuestion {
    /// Executes `f5BigipVipConfiguration` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "virtual_name": Str, "virtual_endpoint": Str, "pool": Str,
            "servers": List, "algorithm": Str, "snat": Str, "enabled": Bool,
            "health_monitor": Str,
        };

        let empty_ribs = BTreeMap::new();
        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            let device_ribs = dataplane.device_ribs(node).unwrap_or(&empty_ribs);
            for vs in device
                .neutral
                .virtual_servers()
                .into_iter()
                .flat_map(BTreeMap::values)
            {
                if !self.vips.is_empty() && !self.vips.contains(&vs.vip) {
                    continue;
                }
                let pool = device.neutral.lb_pools().and_then(|m| m.get(&vs.pool_name));
                let healthy = healthy_pool_members(
                    &device.neutral,
                    device_ribs,
                    dataplane.tracks(),
                    &vs.pool_name,
                );
                let endpoint = vs
                    .vip_port
                    .map_or_else(|| vs.vip.to_string(), |p| format!("{}:{p}", vs.vip));
                let servers = AnswerValue::List(
                    healthy
                        .iter()
                        .map(|m| AnswerValue::String(format!("{}:{}", m.address, m.port)))
                        .collect(),
                );
                rows.push(answer_row! {
                    "node" => node.as_str(), "virtual_name" => vs.name.as_str(),
                    "virtual_endpoint" => endpoint,
                    "pool" => vs.pool_name.as_str(), "servers" => servers,
                    "algorithm" => pool.map(|p| p.algorithm.as_str()),
                    "snat" => format_snat_mode(vs.snat), "enabled" => vs.enabled,
                    "health_monitor" => pool.and_then(|p| p.health_monitor.clone()),
                });
            }
        }

        AnswerTable::new("f5_bigip_vip_configuration", columns).with_rows(rows)
    }
}

/// Batfish-analogous `a10VirtualServerConfiguration` question reporting A10
/// virtual server configuration and service-group backend servers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct A10VirtualServerConfigurationQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional VIP IP address filter.
    pub vips: Vec<IpAddr>,
}

impl_question_builders!(A10VirtualServerConfigurationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set vips: Vec<IpAddr> => with_vips,
});

impl A10VirtualServerConfigurationQuestion {
    /// Executes `a10VirtualServerConfiguration` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "virtual_server_name": Str, "virtual_server_ip": Str,
            "virtual_server_port": Int, "virtual_server_type": Str,
            "service_group": Str, "servers": List, "source_nat": Str, "enabled": Bool,
        };

        let empty_ribs = BTreeMap::new();
        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            let device_ribs = dataplane.device_ribs(node).unwrap_or(&empty_ribs);
            for vs in device
                .neutral
                .virtual_servers()
                .into_iter()
                .flat_map(BTreeMap::values)
            {
                if !self.vips.is_empty() && !self.vips.contains(&vs.vip) {
                    continue;
                }
                let healthy = healthy_pool_members(
                    &device.neutral,
                    device_ribs,
                    dataplane.tracks(),
                    &vs.pool_name,
                );
                let vs_type = match vs.protocol {
                    Some(6) => "tcp",
                    Some(17) => "udp",
                    Some(other) => match other {
                        1 => "icmp",
                        _ => "ip",
                    },
                    None => "any",
                };
                let servers = AnswerValue::List(
                    healthy
                        .iter()
                        .map(|m| AnswerValue::String(format!("{}:{}", m.address, m.port)))
                        .collect(),
                );
                rows.push(answer_row! {
                    "node" => node.as_str(),
                    "virtual_server_name" => vs.name.as_str(),
                    "virtual_server_ip" => vs.vip.to_string(),
                    "virtual_server_port" => vs.vip_port,
                    "virtual_server_type" => vs_type,
                    "service_group" => vs.pool_name.as_str(),
                    "servers" => servers,
                    "source_nat" => format_snat_mode(vs.snat),
                    "enabled" => vs.enabled,
                });
            }
        }

        AnswerTable::new("a10_virtual_server_configuration", columns).with_rows(rows)
    }
}

/// Batfish-analogous `aaaAuthenticationLogin` question inspecting AAA login
/// authentication method lists across device configurations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AaaAuthenticationLoginQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(AaaAuthenticationLoginQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl AaaAuthenticationLoginQuestion {
    /// Executes `aaaAuthenticationLogin` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "list_name": Str, "methods": List, "allows_none": Bool,
            "line_text": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for entry in device
                .neutral
                .management
                .as_deref()
                .map_or(&[][..], |m| m.aaa.login_lists.as_slice())
            {
                let allows_none = entry.methods.iter().any(|m| m.eq_ignore_ascii_case("none"));
                let method_vals = AnswerValue::List(
                    entry
                        .methods
                        .iter()
                        .cloned()
                        .map(AnswerValue::String)
                        .collect(),
                );
                let line_text = entry
                    .source_line
                    .clone()
                    .unwrap_or_else(|| format!("{} {}", entry.list_name, entry.methods.join(" ")));
                rows.push(answer_row! {
                    "node" => node.as_str(),
                    "list_name" => entry.list_name.clone(),
                    "methods" => method_vals, "allows_none" => allows_none,
                    "line_text" => line_text,
                });
            }
        }

        AnswerTable::new("aaa_authentication_login", columns).with_rows(rows)
    }
}

/// Batfish-analogous `snmpCommunityClients` question inspecting SNMP community
/// access modes and client ACL / prefix restrictions.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnmpCommunityClientsQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional community name filter.
    pub communities: Vec<String>,
}

impl_question_builders!(SnmpCommunityClientsQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set communities: Vec<String> => with_communities,
});

impl SnmpCommunityClientsQuestion {
    /// Executes `snmpCommunityClients` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "community": Str, "access_mode": Str, "client_filter": Str,
            "unrestricted": Bool,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for entry in device
                .neutral
                .management
                .as_deref()
                .map_or(&[][..], |m| m.observability.snmp.communities.as_slice())
            {
                let community = entry.community.reveal();
                if !matches_filter(&self.communities, community) {
                    continue;
                }
                let unrestricted = entry.client_filter.is_none();
                rows.push(answer_row! {
                    "node" => node.as_str(), "community" => community.to_string(),
                    "access_mode" => entry.access_mode.clone(),
                    "client_filter" => entry.client_filter.clone(),
                    "unrestricted" => unrestricted,
                });
            }
        }

        AnswerTable::new("snmp_community_clients", columns).with_rows(rows)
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
                        "node" => node.as_str(), "property" => prop.as_str(),
                        "actual_value" => actual.as_str(),
                        "majority_value" => majority_val,
                        "majority_count" => majority_count,
                        "cohort_size" => cohort_size, "hypothesis" => "property",
                        "structure_type" => AnswerValue::Null,
                        "structure_name" => AnswerValue::Null,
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
                        "node" => node.as_str(), "property" => prop_key.as_str(),
                        "actual_value" => actual_def.as_str(),
                        "majority_value" => majority_def,
                        "majority_count" => majority_count,
                        "cohort_size" => cohort_size,
                        "hypothesis" => "sameDefinition",
                        "structure_type" => stype.as_str(),
                        "structure_name" => sname.as_str(),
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
                    "node" => node.as_str(), "property" => prop_key.as_str(),
                    "actual_value" => "absent", "majority_value" => "present",
                    "majority_count" => majority_count,
                    "cohort_size" => cohort_size, "hypothesis" => "sameName",
                    "structure_type" => stype.as_str(),
                    "structure_name" => sname.as_str(),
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

/// Batfish-analogous `compareSameName` question comparing structures with the
/// same name across devices to detect inconsistent ACLs, route-maps, and
/// prefix-lists.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompareSameNameQuestion {
    /// Optional device name filter.
    pub nodes: Vec<String>,
    /// Optional structure type filter (e.g. `"ipv4_acl"`, `"route_policy"`, `"prefix_list"`).
    pub structure_types: Vec<String>,
    /// Optional structure name filter.
    pub names: Vec<String>,
    /// When `true`, only emit rows where definitions differ across devices.
    pub only_different: bool,
}

impl_question_builders!(CompareSameNameQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set structure_types: Vec<String> => with_structure_types,
    set names: Vec<String> => with_names,
    const_set only_different: bool => with_only_different,
});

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
            let node_groups = AnswerValue::List(
                groups
                    .iter()
                    .map(|g| {
                        AnswerValue::List(g.iter().cloned().map(AnswerValue::String).collect())
                    })
                    .collect(),
            );
            rows.push(
                answer_row! {
                    "structure_type" => stype, "structure_name" => sname,
                    "consistent" => consistent,
                    "equivalence_class_count" => groups.len(),
                    "nodes" => AnswerValue::List(all_nodes.into_iter().map(AnswerValue::String).collect()),
                    "node_groups" => node_groups,
                },
            );
        }

        AnswerTable::new("compare_same_name", columns).with_rows(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        AclAction, AclLine, IpAccessList, IpProtocol, Ipv4Prefix, NeutralInterface,
    };
    use hier_config_topology::HostEndpoint;

    fn make_acl(name: &str, prefixes: &[&str]) -> IpAccessList {
        IpAccessList {
            name: name.to_string(),
            lines: prefixes
                .iter()
                .map(|p| AclLine {
                    name: None,
                    sequence: None,
                    action: AclAction::Permit,
                    protocol: IpProtocol::Any,
                    src_prefix: Some(p.parse::<Ipv4Prefix>().expect("prefix")),
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                })
                .collect(),
        }
    }

    #[test]
    fn file_parse_status_includes_hosts_and_iptables_when_enabled() {
        let mut snap = NetworkSnapshot::new();
        for name in ["r1", "r2"] {
            let mut model = NeutralConfig::default();
            model.system.hostname = Some(name.to_string());
            snap = snap.with_device(name.to_string(), NeutralDeviceConfig::from_model(model));
        }

        let mut h1 = HostEndpoint::new("host1", "eth0");
        h1.ingress_ipv4_acl = Some(make_acl("filter::INPUT", &["10.0.0.0/24"]));
        let h2 = HostEndpoint::new("host2", "eth0");
        snap = snap.with_host(h1).with_host(h2);

        // Default preserves router-only count
        let default_fps = FileParseStatusQuestion::new().execute(&snap);
        assert_eq!(default_fps.len(), 2);

        // include_hosts emits 2 routers + 2 hosts + 1 iptables = 5 rows
        let full_fps = FileParseStatusQuestion::new()
            .with_include_hosts(true)
            .execute(&snap);
        assert_eq!(full_fps.len(), 5);

        let formats: Vec<(&str, &str)> = full_fps
            .rows()
            .iter()
            .filter_map(|r| {
                Some((
                    r.get("File_Name").and_then(AnswerValue::as_str)?,
                    r.get("File_Format").and_then(AnswerValue::as_str)?,
                ))
            })
            .collect();
        assert!(formats.contains(&("hosts/host1.json", "HOST")));
        assert!(formats.contains(&("hosts/host2.json", "HOST")));
        assert!(formats.contains(&("iptables/host1.iptables", "IPTABLES")));
    }

    #[test]
    fn outliers_detects_named_structure_same_definition_and_same_name() {
        let mut snap = NetworkSnapshot::new();
        for name in ["as1border1", "as2border1", "as2border2", "as3border1"] {
            let mut model = NeutralConfig::default();
            model.system.hostname = Some(name.to_string());
            model
                .interfaces
                .insert("Loopback0".to_string(), NeutralInterface::new("Loopback0"));
            model.security_mut().ipv4_acls.insert(
                "103".to_string(),
                make_acl("103", &["3.0.1.0/24", "3.0.2.0/24"]),
            );
            snap = snap.with_device(name.to_string(), NeutralDeviceConfig::from_model(model));
        }
        // Outlier router: ACL 103 missing 3.0.2.0/24
        let mut outlier_model = NeutralConfig::default();
        outlier_model.system.hostname = Some("as1border2".to_string());
        outlier_model
            .interfaces
            .insert("Loopback0".to_string(), NeutralInterface::new("Loopback0"));
        outlier_model
            .security_mut()
            .ipv4_acls
            .insert("103".to_string(), make_acl("103", &["3.0.1.0/24"]));
        snap = snap.with_device(
            "as1border2".to_string(),
            NeutralDeviceConfig::from_model(outlier_model),
        );
        snap = snap.with_host(HostEndpoint::new("host1", "eth0"));

        // sameDefinition flags as1border2 on ACL 103 (4 conformers vs 1 outlier)
        let same_def = OutliersQuestion::new()
            .with_hypothesis("sameDefinition")
            .execute(&snap);
        assert_eq!(same_def.len(), 1);
        let row = &same_def.rows()[0];
        assert_eq!(
            row.get("node").and_then(AnswerValue::as_str),
            Some("as1border2")
        );
        assert_eq!(
            row.get("hypothesis").and_then(AnswerValue::as_str),
            Some("sameDefinition")
        );
        assert_eq!(
            row.get("structure_type").and_then(AnswerValue::as_str),
            Some("ipv4_acl")
        );
        assert_eq!(
            row.get("structure_name").and_then(AnswerValue::as_str),
            Some("103")
        );
        assert_eq!(
            row.get("majority_count").and_then(AnswerValue::as_u64),
            Some(4)
        );
        assert_eq!(
            row.get("cohort_size").and_then(AnswerValue::as_u64),
            Some(5)
        );

        // sameName flags host1 missing Loopback0 (5 routers have it, 1 host lacks it)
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
}
