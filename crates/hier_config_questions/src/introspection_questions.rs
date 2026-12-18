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

use hier_config_core::Platform;
use hier_config_dataplane::{Dataplane, healthy_pool_members, resolve_local_bgp_ip};
use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, NeutralConfig, NeutralDeviceConfig, SnatMode,
    StructureKind, SwitchportMode, TunnelConfig, format_ospf_area_dotted, redact_lineage,
};
use hier_config_topology::{NetworkSnapshot, resolve_vtep_ip};
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::questions::QuestionError;
use crate::routing_sessions::BgpSessionCompatibilityQuestion;

// ---------------------------------------------------------------------------
// Shared internal helpers
// ---------------------------------------------------------------------------

fn matches_filter(filter: &[String], candidate: &str) -> bool {
    filter.is_empty() || filter.iter().any(|item| item == candidate)
}

fn format_platform(platform: Option<Platform>) -> String {
    let Some(p) = platform else {
        return "neutral".to_string();
    };
    serde_json::to_value(p)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{p:?}").to_ascii_lowercase())
}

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

fn format_snat_mode(snat: SnatMode) -> String {
    match snat {
        SnatMode::None => "none".to_string(),
        SnatMode::Automap => "automap".to_string(),
        SnatMode::Pool(ip) => format!("pool:{ip}"),
    }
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
                AnswerRow::new()
                    .with_value("nodes", AnswerValue::List(vec![AnswerValue::from(node)]))
                    .with_value("source_lines", AnswerValue::List(Vec::new()))
                    .with_value("type", "undefined_reference")
                    .with_value(
                        "details",
                        format!(
                            "undefined {} '{}'",
                            structure_kind_str(sref.target.kind),
                            sref.target.name
                        ),
                    )
                    .with_value("line_text", sref.line_text.clone())
                    .with_value("parser_context", sref.context.clone()),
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

impl FileParseStatusQuestion {
    /// Creates a new [`FileParseStatusQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device or host names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Supplies explicit source file names for devices or hosts (`node -> file_name`).
    #[must_use]
    pub fn with_file_names(mut self, file_names: BTreeMap<String, String>) -> Self {
        self.file_names = file_names;
        self
    }

    /// Supplies explicit iptables file names for hosts (`host -> iptables_file`).
    #[must_use]
    pub fn with_iptables_files(mut self, iptables_files: BTreeMap<String, String>) -> Self {
        self.iptables_files = iptables_files;
        self
    }

    /// Includes snapshot host JSON files (`HOST`) and associated host iptables
    /// files (`IPTABLES`) in the parse status table.
    #[must_use]
    pub const fn with_include_hosts(mut self, include_hosts: bool) -> Self {
        self.include_hosts = include_hosts;
        self
    }

    /// Executes `fileParseStatus` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("File_Name", AnswerColumnType::String),
            AnswerColumn::new("Status", AnswerColumnType::String),
            AnswerColumn::new("File_Format", AnswerColumnType::String),
            AnswerColumn::new("Nodes", AnswerColumnType::List),
            AnswerColumn::new("Residual_Lines", AnswerColumnType::Integer),
            AnswerColumn::new("Error_Message", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
            rows.push(
                AnswerRow::new()
                    .with_value("File_Name", file_name)
                    .with_value("Status", status)
                    .with_value("File_Format", format)
                    .with_value(
                        "Nodes",
                        AnswerValue::List(vec![AnswerValue::from(node.as_str())]),
                    )
                    .with_value("Residual_Lines", residual_lines)
                    .with_value("Error_Message", None::<String>),
            );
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
                rows.push(
                    AnswerRow::new()
                        .with_value("File_Name", host_file)
                        .with_value("Status", "PASSED")
                        .with_value("File_Format", "HOST")
                        .with_value(
                            "Nodes",
                            AnswerValue::List(vec![AnswerValue::from(host_name.as_str())]),
                        )
                        .with_value("Residual_Lines", 0_usize)
                        .with_value("Error_Message", None::<String>),
                );

                if host.ingress_ipv4_acl.is_some()
                    || host.egress_ipv4_acl.is_some()
                    || self.iptables_files.contains_key(host_name)
                {
                    let ipt_file = self
                        .iptables_files
                        .get(host_name)
                        .cloned()
                        .unwrap_or_else(|| format!("iptables/{host_name}.iptables"));
                    host_iptables_rows.push(
                        AnswerRow::new()
                            .with_value("File_Name", ipt_file.clone())
                            .with_value("Status", "PASSED")
                            .with_value("File_Format", "IPTABLES")
                            .with_value(
                                "Nodes",
                                AnswerValue::List(vec![AnswerValue::from(ipt_file)]),
                            )
                            .with_value("Residual_Lines", 0_usize)
                            .with_value("Error_Message", None::<String>),
                    );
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
        rows.push(
            AnswerRow::new()
                .with_value("File_Name", entry.file_name.as_str())
                .with_value("Status", entry.status.as_str())
                .with_value("File_Format", entry.file_format.as_str())
                .with_value("Nodes", AnswerValue::List(entry_nodes))
                .with_value("Residual_Lines", 0_usize)
                .with_value("Error_Message", entry.error_message.clone()),
        );
    }
}

/// Batfish-analogous `initIssues` question surfacing initialization, residual
/// parse, undefined-reference, and broken topology-reference issues.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InitIssuesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl InitIssuesQuestion {
    /// Creates a new [`InitIssuesQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `initIssues` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("nodes", AnswerColumnType::List),
            AnswerColumn::new("source_lines", AnswerColumnType::List),
            AnswerColumn::new("type", AnswerColumnType::String),
            AnswerColumn::new("details", AnswerColumnType::String),
            AnswerColumn::new("line_text", AnswerColumnType::String),
            AnswerColumn::new("parser_context", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value(
                            "nodes",
                            AnswerValue::List(vec![AnswerValue::from(node.as_str())]),
                        )
                        .with_value(
                            "source_lines",
                            AnswerValue::List(vec![AnswerValue::from(idx + 1)]),
                        )
                        .with_value("type", "parse_warning")
                        .with_value("details", "unrecognized vendor configuration line")
                        .with_value("line_text", line_text)
                        .with_value("parser_context", context),
                );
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
                            AnswerRow::new()
                                .with_value(
                                    "nodes",
                                    AnswerValue::List(vec![AnswerValue::from(
                                        endpoint.node.as_str(),
                                    )]),
                                )
                                .with_value("source_lines", AnswerValue::List(Vec::new()))
                                .with_value("type", "layer1_unknown_endpoint")
                                .with_value(
                                    "details",
                                    format!("Layer 1 edge references unknown endpoint {endpoint}"),
                                )
                                .with_value("line_text", AnswerValue::Null)
                                .with_value("parser_context", "layer1_topology"),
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

impl ParseWarningQuestion {
    /// Creates a new [`ParseWarningQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `parseWarning` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("filename", AnswerColumnType::String),
            AnswerColumn::new("line", AnswerColumnType::Integer),
            AnswerColumn::new("text", AnswerColumnType::String),
            AnswerColumn::new("parser_context", AnswerColumnType::String),
            AnswerColumn::new("comment", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("filename", filename.as_str())
                        .with_value("line", idx + 1)
                        .with_value("text", text)
                        .with_value("parser_context", context)
                        .with_value("comment", "Unrecognized command retained in residual tree"),
                );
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

impl ViConversionStatusQuestion {
    /// Creates a new [`ViConversionStatusQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `viConversionStatus` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("residual_lines", AnswerColumnType::Integer),
            AnswerColumn::new("undefined_references", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            let residual_lines = active_residual_leaf_lineages(&device.residual).len();
            let undefined_refs = count_undefined_references(device);
            let warnings = collect_device_warnings(device);
            let status = if warnings.is_empty() && undefined_refs == 0 {
                "PASS"
            } else {
                "PASS_WITH_WARNINGS"
            };
            rows.push(
                AnswerRow::new()
                    .with_value("node", node.as_str())
                    .with_value("status", status)
                    .with_value("residual_lines", residual_lines)
                    .with_value("undefined_references", undefined_refs),
            );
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

impl ViConversionWarningQuestion {
    /// Creates a new [`ViConversionWarningQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `viConversionWarning` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("type", AnswerColumnType::String),
            AnswerColumn::new("comment", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for (kind, comment) in collect_device_warnings(device) {
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("type", kind)
                        .with_value("comment", comment),
                );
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

impl DefinedStructuresQuestion {
    /// Creates a new [`DefinedStructuresQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified structure types.
    #[must_use]
    pub fn with_structure_types(mut self, structure_types: Vec<String>) -> Self {
        self.structure_types = structure_types;
        self
    }

    /// Restricts evaluation to the specified structure names.
    #[must_use]
    pub fn with_names(mut self, names: Vec<String>) -> Self {
        self.names = names;
        self
    }

    /// Executes `definedStructures` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("structure_type", AnswerColumnType::String),
            AnswerColumn::new("structure_name", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("structure_type", stype)
                        .with_value("structure_name", sname),
                );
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

impl ReferencedStructuresQuestion {
    /// Creates a new [`ReferencedStructuresQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified structure types.
    #[must_use]
    pub fn with_structure_types(mut self, structure_types: Vec<String>) -> Self {
        self.structure_types = structure_types;
        self
    }

    /// Restricts evaluation to the specified structure names.
    #[must_use]
    pub fn with_names(mut self, names: Vec<String>) -> Self {
        self.names = names;
        self
    }

    /// Executes `referencedStructures` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("structure_type", AnswerColumnType::String),
            AnswerColumn::new("structure_name", AnswerColumnType::String),
            AnswerColumn::new("context", AnswerColumnType::String),
            AnswerColumn::new("line_text", AnswerColumnType::String),
            AnswerColumn::new("is_defined", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("structure_type", stype)
                        .with_value("structure_name", sref.target.name.as_str())
                        .with_value("context", sref.context.as_str())
                        .with_value("line_text", sref.line_text.clone())
                        .with_value("is_defined", is_defined),
                );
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

impl NamedStructuresQuestion {
    /// Creates a new [`NamedStructuresQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified structure types.
    #[must_use]
    pub fn with_structure_types(mut self, structure_types: Vec<String>) -> Self {
        self.structure_types = structure_types;
        self
    }

    /// Restricts evaluation to the specified structure names.
    #[must_use]
    pub fn with_names(mut self, names: Vec<String>) -> Self {
        self.names = names;
        self
    }

    /// Executes `namedStructures` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("structure_type", AnswerColumnType::String),
            AnswerColumn::new("structure_name", AnswerColumnType::String),
            AnswerColumn::new("structure_definition", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for (stype, sname, def_json) in collect_named_structure_defs(&device.neutral) {
                if !matches_filter(&self.structure_types, &stype)
                    || !matches_filter(&self.names, &sname)
                {
                    continue;
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("structure_type", stype)
                        .with_value("structure_name", sname)
                        .with_value("structure_definition", def_json),
                );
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

impl NodePropertiesQuestion {
    /// Creates a new [`NodePropertiesQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `nodeProperties` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("hostname", AnswerColumnType::String),
            AnswerColumn::new("configuration_format", AnswerColumnType::String),
            AnswerColumn::new("device_role", AnswerColumnType::String),
            AnswerColumn::new("ip_forwarding", AnswerColumnType::Boolean),
            AnswerColumn::new("vrfs", AnswerColumnType::List),
            AnswerColumn::new("interfaces", AnswerColumnType::List),
            AnswerColumn::new("vlans", AnswerColumnType::List),
            AnswerColumn::new("bgp_process_count", AnswerColumnType::Integer),
            AnswerColumn::new("ospf_process_count", AnswerColumnType::Integer),
            AnswerColumn::new("isis_process_count", AnswerColumnType::Integer),
            AnswerColumn::new("static_route_count", AnswerColumnType::Integer),
            AnswerColumn::new("has_mlag", AnswerColumnType::Boolean),
            AnswerColumn::new("stp_mode", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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

            rows.push(
                AnswerRow::new()
                    .with_value("node", node.as_str())
                    .with_value("hostname", device.neutral.system.hostname.clone())
                    .with_value(
                        "configuration_format",
                        format_platform(device.residual.source_platform),
                    )
                    .with_value("device_role", role)
                    .with_value("ip_forwarding", ip_forwarding)
                    .with_value("vrfs", vrfs)
                    .with_value("interfaces", interfaces)
                    .with_value("vlans", vlans)
                    .with_value(
                        "bgp_process_count",
                        device.neutral.routing.bgp_processes.len(),
                    )
                    .with_value(
                        "ospf_process_count",
                        device.neutral.routing.ospf_processes.len(),
                    )
                    .with_value(
                        "isis_process_count",
                        device.neutral.routing.isis_processes.len(),
                    )
                    .with_value(
                        "static_route_count",
                        device.neutral.routing.static_routes.len(),
                    )
                    .with_value("has_mlag", device.neutral.mlag().is_some())
                    .with_value("stp_mode", stp_mode),
            );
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

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Sets the fallback MTU used when an interface has `mtu: None`.
    #[must_use]
    pub const fn with_default_mtu(mut self, default_mtu: u32) -> Self {
        self.default_mtu = default_mtu;
        self
    }

    /// Executes `interfaceMtu` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface_name", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("mtu", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for (iface_name, iface) in &device.neutral.interfaces {
                let effective_mtu = iface.mtu.unwrap_or(self.default_mtu);
                if !self.comparator.matches(effective_mtu, self.mtu_bytes) {
                    continue;
                }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                rows.push(
                    AnswerRow::new()
                        .with_value("interface", format!("{node}[{iface_name}]"))
                        .with_value("node", node.as_str())
                        .with_value("interface_name", iface_name.as_str())
                        .with_value("vrf", vrf)
                        .with_value("mtu", effective_mtu),
                );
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

impl SwitchedVlanPropertiesQuestion {
    /// Creates a new [`SwitchedVlanPropertiesQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified VLAN IDs.
    #[must_use]
    pub fn with_vlans(mut self, vlans: Vec<u16>) -> Self {
        self.vlans = vlans;
        self
    }

    /// Executes `switchedVlanProperties` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vlan_id", AnswerColumnType::Integer),
            AnswerColumn::new("vlan_name", AnswerColumnType::String),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
            AnswerColumn::new("interfaces", AnswerColumnType::List),
            AnswerColumn::new("svi", AnswerColumnType::String),
            AnswerColumn::new("vxlan_vni", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("vlan_id", vlan_id)
                        .with_value("vlan_name", vlan.name.clone())
                        .with_value("active", vlan.active)
                        .with_value(
                            "interfaces",
                            AnswerValue::List(
                                members.into_iter().map(AnswerValue::String).collect(),
                            ),
                        )
                        .with_value("svi", svi)
                        .with_value("vxlan_vni", vxlan_vni),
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

impl EvpnL3VniPropertiesQuestion {
    /// Creates a new [`EvpnL3VniPropertiesQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified L3 VNI IDs.
    #[must_use]
    pub fn with_vnis(mut self, vnis: Vec<u32>) -> Self {
        self.vnis = vnis;
        self
    }

    /// Executes `evpnL3VniProperties` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("vni", AnswerColumnType::Integer),
            AnswerColumn::new("vtep_ip", AnswerColumnType::String),
            AnswerColumn::new("source_interface", AnswerColumnType::String),
            AnswerColumn::new("udp_port", AnswerColumnType::Integer),
            AnswerColumn::new("route_distinguisher", AnswerColumnType::String),
            AnswerColumn::new("import_route_targets", AnswerColumnType::List),
            AnswerColumn::new("export_route_targets", AnswerColumnType::List),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("vrf", vni_cfg.vrf.as_deref().unwrap_or(DEFAULT_VRF))
                        .with_value("vni", vni_cfg.vni)
                        .with_value("vtep_ip", vtep)
                        .with_value("source_interface", vni_cfg.source_interface.clone())
                        .with_value("udp_port", vni_cfg.udp_port)
                        .with_value("route_distinguisher", vni_cfg.route_distinguisher.clone())
                        .with_value("import_route_targets", import_rts)
                        .with_value("export_route_targets", export_rts),
                );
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

impl UserProvidedLayer1EdgesQuestion {
    /// Creates a new [`UserProvidedLayer1EdgesQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned edges to those incident on at least one of `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `userProvidedLayer1Edges` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("remote_interface", AnswerColumnType::String),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
        ];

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
                rows.push(
                    AnswerRow::new()
                        .with_value("interface", edge.node1.to_string())
                        .with_value("remote_interface", edge.node2.to_string())
                        .with_value("node", edge.node1.node.as_str())
                        .with_value("remote_node", edge.node2.node.as_str())
                        .with_value("active", active),
                );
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

impl BgpProcessConfigurationQuestion {
    /// Creates a new [`BgpProcessConfigurationQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `bgpProcessConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("local_as", AnswerColumnType::Integer),
            AnswerColumn::new("router_id", AnswerColumnType::String),
            AnswerColumn::new("confederation_id", AnswerColumnType::Integer),
            AnswerColumn::new("confederation_peers", AnswerColumnType::List),
            AnswerColumn::new("multipath_relax", AnswerColumnType::Boolean),
            AnswerColumn::new("neighbor_count", AnswerColumnType::Integer),
            AnswerColumn::new("peer_group_count", AnswerColumnType::Integer),
            AnswerColumn::new("dynamic_peer_ranges", AnswerColumnType::List),
            AnswerColumn::new("networks", AnswerColumnType::List),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("vrf", bgp.vrf.as_str())
                        .with_value("local_as", bgp.local_as)
                        .with_value("router_id", bgp.router_id.map(|ip| ip.to_string()))
                        .with_value("confederation_id", bgp.confederation_id)
                        .with_value("confederation_peers", confed_peers)
                        .with_value("multipath_relax", bgp.multipath_relax)
                        .with_value("neighbor_count", bgp.neighbors.len())
                        .with_value("peer_group_count", bgp.peer_groups.len())
                        .with_value("dynamic_peer_ranges", dyn_ranges)
                        .with_value("networks", networks),
                );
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

impl BgpPeerConfigurationQuestion {
    /// Creates a new [`BgpPeerConfigurationQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `bgpPeerConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("local_as", AnswerColumnType::Integer),
            AnswerColumn::new("local_ip", AnswerColumnType::String),
            AnswerColumn::new("local_interface", AnswerColumnType::String),
            AnswerColumn::new("remote_as", AnswerColumnType::Integer),
            AnswerColumn::new("remote_ip", AnswerColumnType::String),
            AnswerColumn::new("peer_group", AnswerColumnType::String),
            AnswerColumn::new("import_policy", AnswerColumnType::List),
            AnswerColumn::new("export_policy", AnswerColumnType::List),
            AnswerColumn::new("route_reflector_client", AnswerColumnType::Boolean),
            AnswerColumn::new("next_hop_self", AnswerColumnType::Boolean),
            AnswerColumn::new("send_community", AnswerColumnType::Boolean),
            AnswerColumn::new("ebgp_multihop", AnswerColumnType::Integer),
            AnswerColumn::new("enabled", AnswerColumnType::Boolean),
            AnswerColumn::new("has_password", AnswerColumnType::Boolean),
            AnswerColumn::new("address_families", AnswerColumnType::List),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
    AnswerRow::new()
        .with_value("node", node)
        .with_value("vrf", bgp.vrf.as_str())
        .with_value("local_as", local_as)
        .with_value("local_ip", local_ip)
        .with_value("local_interface", local_interface)
        .with_value("remote_as", nbr.remote_as)
        .with_value("remote_ip", nbr.peer_ip.to_string())
        .with_value("peer_group", nbr.peer_group.clone())
        .with_value("import_policy", AnswerValue::List(import_policies))
        .with_value("export_policy", AnswerValue::List(export_policies))
        .with_value("route_reflector_client", nbr.route_reflector_client)
        .with_value("next_hop_self", nbr.next_hop_self)
        .with_value("send_community", nbr.send_community)
        .with_value("ebgp_multihop", nbr.ebgp_multihop)
        .with_value("enabled", nbr.enabled)
        .with_value("has_password", nbr.password.is_some())
        .with_value("address_families", AnswerValue::List(address_families))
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

impl BgpSessionStatusQuestion {
    /// Creates a new [`BgpSessionStatusQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned rows to the specified established statuses.
    #[must_use]
    pub fn with_status(mut self, status: Vec<String>) -> Self {
        self.status = status;
        self
    }

    /// Executes `bgpSessionStatus` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let compat = BgpSessionCompatibilityQuestion::new()
            .with_nodes(self.nodes.clone())
            .execute(dataplane);

        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("local_as", AnswerColumnType::Integer),
            AnswerColumn::new("local_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_as", AnswerColumnType::Integer),
            AnswerColumn::new("remote_ip", AnswerColumnType::String),
            AnswerColumn::new("session_type", AnswerColumnType::String),
            AnswerColumn::new("established_status", AnswerColumnType::String),
            AnswerColumn::new("reason", AnswerColumnType::String),
        ];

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

impl OspfProcessConfigurationQuestion {
    /// Creates a new [`OspfProcessConfigurationQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `ospfProcessConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("process_id", AnswerColumnType::String),
            AnswerColumn::new("router_id", AnswerColumnType::String),
            AnswerColumn::new("areas", AnswerColumnType::List),
            AnswerColumn::new("passive_interface_default", AnswerColumnType::Boolean),
            AnswerColumn::new("redistribute_connected", AnswerColumnType::Boolean),
            AnswerColumn::new("redistribute_static", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("vrf", ospf.vrf.as_str())
                        .with_value("process_id", ospf.process_id.as_str())
                        .with_value(
                            "router_id",
                            hier_config_ir::infer_ospf_router_id(&device.neutral, ospf)
                                .map(|ip| ip.to_string()),
                        )
                        .with_value("areas", areas)
                        .with_value("passive_interface_default", ospf.passive_interface_default)
                        .with_value("redistribute_connected", ospf.redistribute_connected)
                        .with_value("redistribute_static", ospf.redistribute_static),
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

impl OspfAreaConfigurationQuestion {
    /// Creates a new [`OspfAreaConfigurationQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `ospfAreaConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("process_id", AnswerColumnType::String),
            AnswerColumn::new("area", AnswerColumnType::String),
            AnswerColumn::new("area_type", AnswerColumnType::String),
            AnswerColumn::new("active_interfaces", AnswerColumnType::List),
            AnswerColumn::new("passive_interfaces", AnswerColumnType::List),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("vrf", ospf.vrf.as_str())
                            .with_value("process_id", ospf.process_id.as_str())
                            .with_value("area", format_ospf_area_dotted(area_id))
                            .with_value("area_type", area_type)
                            .with_value("active_interfaces", AnswerValue::List(active_ifaces))
                            .with_value("passive_interfaces", AnswerValue::List(passive_ifaces)),
                    );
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

impl OspfInterfaceConfigurationQuestion {
    /// Creates a new [`OspfInterfaceConfigurationQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `ospfInterfaceConfiguration` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("process_id", AnswerColumnType::String),
            AnswerColumn::new("ospf_area_name", AnswerColumnType::String),
            AnswerColumn::new("ospf_enabled", AnswerColumnType::Boolean),
            AnswerColumn::new("ospf_passive", AnswerColumnType::Boolean),
            AnswerColumn::new("ospf_cost", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for ospf in &device.neutral.routing.ospf_processes {
                for (iface_name, iface) in &device.neutral.interfaces {
                    if iface.vrf().unwrap_or(DEFAULT_VRF) != ospf.vrf {
                        continue;
                    }
                    let Some(area_id) = ospf.area_for_interface(iface_name, iface.ipv4_addresses())
                    else {
                        continue;
                    };
                    rows.push(
                        AnswerRow::new()
                            .with_value("interface", format!("{node}[{iface_name}]"))
                            .with_value("node", node.as_str())
                            .with_value("vrf", ospf.vrf.as_str())
                            .with_value("process_id", ospf.process_id.as_str())
                            .with_value("ospf_area_name", format_ospf_area_dotted(area_id))
                            .with_value("ospf_enabled", iface.enabled)
                            .with_value("ospf_passive", ospf.is_interface_passive(iface_name))
                            .with_value("ospf_cost", ospf.cost_for_interface(iface_name)),
                    );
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

impl IpsecSessionStatusQuestion {
    /// Creates a new [`IpsecSessionStatusQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned rows to the specified session statuses.
    #[must_use]
    pub fn with_status(mut self, status: Vec<String>) -> Self {
        self.status = status;
        self
    }

    /// Executes `ipsecSessionStatus` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("node_interface", AnswerColumnType::String),
            AnswerColumn::new("node_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_interface", AnswerColumnType::String),
            AnswerColumn::new("remote_ip", AnswerColumnType::String),
            AnswerColumn::new("tunnel_interface", AnswerColumnType::String),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("reason", AnswerColumnType::String),
        ];

        let snapshot = dataplane.snapshot();
        let mut rows = Vec::new();

        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for (iface_name, iface) in &device.neutral.interfaces {
                let Some(tunnel) = iface.tunnel.as_ref().filter(|t| t.is_ipsec()) else {
                    continue;
                };
                let (remote_node, remote_iface, status, reason) =
                    evaluate_ipsec_tunnel(node, iface_name, iface.enabled, tunnel, dataplane);
                if !matches_filter(&self.status, status) {
                    continue;
                }
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("node_interface", iface_name.as_str())
                        .with_value("node_ip", tunnel.source_ip.map(|ip| ip.to_string()))
                        .with_value("remote_node", remote_node)
                        .with_value("remote_interface", remote_iface)
                        .with_value("remote_ip", tunnel.destination_ip.map(|ip| ip.to_string()))
                        .with_value("tunnel_interface", format!("{node}[{iface_name}]"))
                        .with_value("status", status)
                        .with_value("reason", reason),
                );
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

impl F5BigipVipConfigurationQuestion {
    /// Creates a new [`F5BigipVipConfigurationQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified VIP IP addresses.
    #[must_use]
    pub fn with_vips(mut self, vips: Vec<IpAddr>) -> Self {
        self.vips = vips;
        self
    }

    /// Executes `f5BigipVipConfiguration` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("virtual_name", AnswerColumnType::String),
            AnswerColumn::new("virtual_endpoint", AnswerColumnType::String),
            AnswerColumn::new("pool", AnswerColumnType::String),
            AnswerColumn::new("servers", AnswerColumnType::List),
            AnswerColumn::new("algorithm", AnswerColumnType::String),
            AnswerColumn::new("snat", AnswerColumnType::String),
            AnswerColumn::new("enabled", AnswerColumnType::Boolean),
            AnswerColumn::new("health_monitor", AnswerColumnType::String),
        ];

        let empty_ribs = BTreeMap::new();
        let mut rows = Vec::new();
        for (node, device) in dataplane.snapshot().devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("virtual_name", vs.name.as_str())
                        .with_value("virtual_endpoint", endpoint)
                        .with_value("pool", vs.pool_name.as_str())
                        .with_value("servers", servers)
                        .with_value("algorithm", pool.map(|p| p.algorithm.as_str()))
                        .with_value("snat", format_snat_mode(vs.snat))
                        .with_value("enabled", vs.enabled)
                        .with_value(
                            "health_monitor",
                            pool.and_then(|p| p.health_monitor.clone()),
                        ),
                );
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

impl A10VirtualServerConfigurationQuestion {
    /// Creates a new [`A10VirtualServerConfigurationQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified VIP IP addresses.
    #[must_use]
    pub fn with_vips(mut self, vips: Vec<IpAddr>) -> Self {
        self.vips = vips;
        self
    }

    /// Executes `a10VirtualServerConfiguration` over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("virtual_server_name", AnswerColumnType::String),
            AnswerColumn::new("virtual_server_ip", AnswerColumnType::String),
            AnswerColumn::new("virtual_server_port", AnswerColumnType::Integer),
            AnswerColumn::new("virtual_server_type", AnswerColumnType::String),
            AnswerColumn::new("service_group", AnswerColumnType::String),
            AnswerColumn::new("servers", AnswerColumnType::List),
            AnswerColumn::new("source_nat", AnswerColumnType::String),
            AnswerColumn::new("enabled", AnswerColumnType::Boolean),
        ];

        let empty_ribs = BTreeMap::new();
        let mut rows = Vec::new();
        for (node, device) in dataplane.snapshot().devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("virtual_server_name", vs.name.as_str())
                        .with_value("virtual_server_ip", vs.vip.to_string())
                        .with_value("virtual_server_port", vs.vip_port)
                        .with_value("virtual_server_type", vs_type)
                        .with_value("service_group", vs.pool_name.as_str())
                        .with_value("servers", servers)
                        .with_value("source_nat", format_snat_mode(vs.snat))
                        .with_value("enabled", vs.enabled),
                );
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

impl AaaAuthenticationLoginQuestion {
    /// Creates a new [`AaaAuthenticationLoginQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `aaaAuthenticationLogin` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("list_name", AnswerColumnType::String),
            AnswerColumn::new("methods", AnswerColumnType::List),
            AnswerColumn::new("allows_none", AnswerColumnType::Boolean),
            AnswerColumn::new("line_text", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("list_name", entry.list_name.clone())
                        .with_value("methods", method_vals)
                        .with_value("allows_none", allows_none)
                        .with_value("line_text", line_text),
                );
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

impl SnmpCommunityClientsQuestion {
    /// Creates a new [`SnmpCommunityClientsQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified SNMP community names.
    #[must_use]
    pub fn with_communities(mut self, communities: Vec<String>) -> Self {
        self.communities = communities;
        self
    }

    /// Executes `snmpCommunityClients` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("community", AnswerColumnType::String),
            AnswerColumn::new("access_mode", AnswerColumnType::String),
            AnswerColumn::new("client_filter", AnswerColumnType::String),
            AnswerColumn::new("unrestricted", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("community", community.to_string())
                        .with_value("access_mode", entry.access_mode.clone())
                        .with_value("client_filter", entry.client_filter.clone())
                        .with_value("unrestricted", unrestricted),
                );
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

impl OutliersQuestion {
    /// Creates a new [`OutliersQuestion`] with `min_cohort_size = 3`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device or host names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified property names.
    #[must_use]
    pub fn with_properties(mut self, properties: Vec<String>) -> Self {
        self.properties = properties;
        self
    }

    /// Restricts named-structure outlier evaluation to the specified structure types.
    #[must_use]
    pub fn with_structure_types(mut self, structure_types: Vec<String>) -> Self {
        self.structure_types = structure_types;
        self
    }

    /// Selects a specific outlier hypothesis (`"property"`, `"sameDefinition"`,
    /// `"sameName"`, or `"all"`).
    #[must_use]
    pub fn with_hypothesis(mut self, hypothesis: impl Into<String>) -> Self {
        self.hypothesis = Some(hypothesis.into());
        self
    }

    /// Sets the minimum cohort size required to detect outliers.
    #[must_use]
    pub const fn with_min_cohort_size(mut self, min_cohort_size: usize) -> Self {
        self.min_cohort_size = min_cohort_size;
        self
    }

    /// Executes `outliers` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("property", AnswerColumnType::String),
            AnswerColumn::new("actual_value", AnswerColumnType::String),
            AnswerColumn::new("majority_value", AnswerColumnType::String),
            AnswerColumn::new("majority_count", AnswerColumnType::Integer),
            AnswerColumn::new("cohort_size", AnswerColumnType::Integer),
            AnswerColumn::new("hypothesis", AnswerColumnType::String),
            AnswerColumn::new("structure_type", AnswerColumnType::String),
            AnswerColumn::new("structure_name", AnswerColumnType::String),
        ];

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
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("property", prop.as_str())
                            .with_value("actual_value", actual.as_str())
                            .with_value("majority_value", majority_val)
                            .with_value("majority_count", majority_count)
                            .with_value("cohort_size", cohort_size)
                            .with_value("hypothesis", "property")
                            .with_value("structure_type", AnswerValue::Null)
                            .with_value("structure_name", AnswerValue::Null),
                    );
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
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("property", prop_key.as_str())
                            .with_value("actual_value", actual_def.as_str())
                            .with_value("majority_value", majority_def)
                            .with_value("majority_count", majority_count)
                            .with_value("cohort_size", cohort_size)
                            .with_value("hypothesis", "sameDefinition")
                            .with_value("structure_type", stype.as_str())
                            .with_value("structure_name", sname.as_str()),
                    );
                }
            }
        }
    }

    fn append_same_name_outliers(&self, snapshot: &NetworkSnapshot, rows: &mut Vec<AnswerRow>) {
        let mut all_nodes: BTreeSet<String> = BTreeSet::new();
        let mut presence: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("property", prop_key.as_str())
                        .with_value("actual_value", "absent")
                        .with_value("majority_value", "present")
                        .with_value("majority_count", majority_count)
                        .with_value("cohort_size", cohort_size)
                        .with_value("hypothesis", "sameName")
                        .with_value("structure_type", stype.as_str())
                        .with_value("structure_name", sname.as_str()),
                );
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

impl CompareSameNameQuestion {
    /// Creates a new [`CompareSameNameQuestion`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified structure types.
    #[must_use]
    pub fn with_structure_types(mut self, structure_types: Vec<String>) -> Self {
        self.structure_types = structure_types;
        self
    }

    /// Restricts evaluation to the specified structure names.
    #[must_use]
    pub fn with_names(mut self, names: Vec<String>) -> Self {
        self.names = names;
        self
    }

    /// When `true`, filters output to structures with inconsistent definitions across devices.
    #[must_use]
    pub const fn with_only_different(mut self, only_different: bool) -> Self {
        self.only_different = only_different;
        self
    }

    /// Executes `compareSameName` over `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("structure_type", AnswerColumnType::String),
            AnswerColumn::new("structure_name", AnswerColumnType::String),
            AnswerColumn::new("consistent", AnswerColumnType::Boolean),
            AnswerColumn::new("equivalence_class_count", AnswerColumnType::Integer),
            AnswerColumn::new("nodes", AnswerColumnType::List),
            AnswerColumn::new("node_groups", AnswerColumnType::List),
        ];

        // (structure_type, structure_name) -> canonical_json -> set of nodes
        let mut grouped: BTreeMap<(String, String), BTreeMap<String, BTreeSet<String>>> =
            BTreeMap::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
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
                AnswerRow::new()
                    .with_value("structure_type", stype)
                    .with_value("structure_name", sname)
                    .with_value("consistent", consistent)
                    .with_value("equivalence_class_count", groups.len())
                    .with_value(
                        "nodes",
                        AnswerValue::List(all_nodes.into_iter().map(AnswerValue::String).collect()),
                    )
                    .with_value("node_groups", node_groups),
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
