//! Lazy large-fleet streaming, inventory shortcuts, and neutral query execution.

use std::collections::BTreeSet;
use std::net::IpAddr;

use hier_config_auditors::ControlPlaneSecurityQuestion;
use hier_config_ir::IpPrefix;
use hier_config_questions::{
    BgpProcessConfigurationQuestion, DefinedStructuresQuestion, ManagementPostureQuestion,
    NatRulesQuestion, OspfProcessConfigurationQuestion, SwitchedVlanPropertiesQuestion,
    TelemetryAndFlowQuestion, VendorExtensionsQuestion, ZonePoliciesQuestion,
};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
    FilterLineReachabilityQuestion, InterfacePropertiesQuestion, UndefinedReferencesQuestion,
    UnknownsLedgerQuestion, UnusedStructuresQuestion,
};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

use crate::datasets::LoadedDataset;
use crate::error::ServerError;
use crate::neutral_query::{
    MAX_NEUTRAL_QUERY_ROWS, NeutralDistinctAccumulator, NeutralPathPlan, ValueFilter,
};

use super::params::{
    answer_cols, match_single_node_token, param_bool_flexible, param_int, param_str,
    param_str_list, param_usize_flexible, parse_structure_kinds,
};

const DEFAULT_LAZY_NEUTRAL_QUERY_MAX_DEVICES: usize = 500;

fn match_neutral_query_nodes(known: &[String], raw_patterns: &[String]) -> Vec<String> {
    let mut matched = BTreeSet::new();
    for entry in raw_patterns {
        for token in entry
            .trim()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match_single_node_token(known, token, &mut matched);
        }
    }
    matched.into_iter().collect()
}

struct NeutralQueryCollector {
    distinct: bool,
    distinct_acc: NeutralDistinctAccumulator,
    raw_matches: Vec<(String, String, String)>,
    device_matches: Vec<(String, String)>,
}

impl NeutralQueryCollector {
    fn new(distinct: bool) -> Self {
        Self {
            distinct,
            distinct_acc: NeutralDistinctAccumulator::default(),
            raw_matches: Vec::new(),
            device_matches: Vec::new(),
        }
    }

    fn collect_snapshot(
        &mut self,
        snapshot: &NetworkSnapshot,
        node_names: &[String],
        plan: &NeutralPathPlan,
        value_filter: Option<&ValueFilter>,
    ) -> Result<bool, ServerError> {
        for node_name in node_names {
            let Some(dev) = snapshot.device(node_name) else {
                continue;
            };
            self.device_matches.clear();
            plan.evaluate_device(dev, &mut self.device_matches)?;
            for (resolved_path, rendered_val) in self.device_matches.drain(..) {
                if value_filter.is_some_and(|flt| !flt.matches(&rendered_val)) {
                    continue;
                }
                if self.distinct {
                    self.distinct_acc.push(node_name, rendered_val);
                } else {
                    self.raw_matches
                        .push((node_name.clone(), resolved_path, rendered_val));
                    if self.raw_matches.len() >= MAX_NEUTRAL_QUERY_ROWS {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    fn into_table(self) -> AnswerTable {
        if self.distinct {
            return self.distinct_acc.into_table();
        }
        let columns = answer_cols(&[
            ("Node", AnswerColumnType::String),
            ("Path", AnswerColumnType::String),
            ("Value", AnswerColumnType::String),
        ]);
        let rows = self
            .raw_matches
            .into_iter()
            .map(|(node, path, val)| {
                AnswerRow::new()
                    .with_value("Node", node)
                    .with_value("Path", path)
                    .with_value("Value", val)
            })
            .collect();
        AnswerTable::new("neutral_query", columns).with_rows(rows)
    }
}

pub(super) fn execute_neutral_query(
    dataset: &LoadedDataset,
    raw_nodes: &[String],
    params: &Value,
) -> Result<AnswerTable, ServerError> {
    let path_str = param_str(params, "path").unwrap_or("");
    let plan = NeutralPathPlan::compile(path_str)?;
    let value_filter = ValueFilter::compile(param_str(params, "value_filter"));
    let distinct = param_bool_flexible(params, "distinct");
    let max_devices = param_usize_flexible(params, "max_devices").filter(|&c| c > 0);

    let mut collector = NeutralQueryCollector::new(distinct);

    if dataset.is_large_lazy_fleet() {
        let known = dataset.device_names();
        let target_nodes: Vec<String> = if raw_nodes.is_empty() {
            match max_devices {
                Some(cap) => known.into_iter().take(cap).collect(),
                None => known,
            }
        } else {
            let cap = max_devices.unwrap_or(DEFAULT_LAZY_NEUTRAL_QUERY_MAX_DEVICES);
            let mut matched = match_neutral_query_nodes(&known, raw_nodes);
            matched.truncate(cap);
            matched
        };

        if target_nodes.is_empty() {
            return Ok(empty_neutral_query_table(distinct));
        }

        // Small explicitly-scoped queries (<= 64 devices) reuse the scoped cache;
        // unscoped or >64-device queries stream in memory-bounded 64-device ephemeral batches.
        if !raw_nodes.is_empty() && target_nodes.len() <= crate::streaming::STREAMING_BATCH_SIZE {
            let scoped = dataset.build_scoped_snapshot(&target_nodes)?;
            let _ =
                collector.collect_snapshot(&scoped, &target_nodes, &plan, value_filter.as_ref())?;
        } else {
            let cancel = std::sync::atomic::AtomicBool::new(false);
            let mut batch_err: Option<ServerError> = None;
            dataset.stream_ephemeral_batches(
                &target_nodes,
                crate::streaming::STREAMING_BATCH_SIZE,
                &cancel,
                |snap, _len| {
                    if batch_err.is_some() {
                        cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                        return;
                    }
                    let batch_nodes: Vec<String> = snap.devices().keys().cloned().collect();
                    match collector.collect_snapshot(
                        snap,
                        &batch_nodes,
                        &plan,
                        value_filter.as_ref(),
                    ) {
                        Ok(true) => cancel.store(true, std::sync::atomic::Ordering::Relaxed),
                        Ok(false) => {}
                        Err(err) => {
                            batch_err = Some(err);
                            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                },
            );
            if let Some(err) = batch_err {
                return Err(err);
            }
        }
    } else {
        let snap = dataset.snapshot()?;
        let known: Vec<String> = snap.devices().keys().cloned().collect();
        let mut selected = if raw_nodes.is_empty() {
            known
        } else {
            match_neutral_query_nodes(&known, raw_nodes)
        };
        if let Some(cap) = max_devices {
            selected.truncate(cap);
        }
        let _ = collector.collect_snapshot(&snap, &selected, &plan, value_filter.as_ref())?;
    }

    Ok(collector.into_table())
}

fn empty_neutral_query_table(distinct: bool) -> AnswerTable {
    let columns = if distinct {
        answer_cols(&[
            ("Value", AnswerColumnType::String),
            ("DeviceCount", AnswerColumnType::Integer),
            ("MatchCount", AnswerColumnType::Integer),
            ("SampleNodes", AnswerColumnType::String),
        ])
    } else {
        answer_cols(&[
            ("Node", AnswerColumnType::String),
            ("Path", AnswerColumnType::String),
            ("Value", AnswerColumnType::String),
        ])
    };
    AnswerTable::new("neutral_query", columns)
}

/// Streams per-device config/IR questions across all devices in a large lazy fleet in bounded
/// 64-device ephemeral batches so the Workbench never refuses to run them due to inventory size.
#[allow(clippy::too_many_lines)]
pub(super) fn try_stream_unscoped_large_fleet_question(
    dataset: &LoadedDataset,
    q: &str,
    params: &Value,
) -> Result<Option<AnswerTable>, ServerError> {
    const MAX_STREAMED_ROWS: usize = 2_000;
    let supported = matches!(
        q,
        "unused_structures"
            | "undefined_references"
            | "defined_structures"
            | "unknowns_ledger"
            | "unknowns"
            | "interface_properties"
            | "interfaces"
            | "management_posture"
            | "control_plane_security"
            | "telemetry_and_flow"
            | "vendor_extensions"
            | "filter_line_reachability"
            | "nat_rules"
            | "zone_policies"
            | "switched_vlan_properties"
            | "bgp_process_configuration"
            | "ospf_process_configuration"
    );
    if !supported {
        return Ok(None);
    }

    let limit = param_int::<usize>(params, "limit")
        .filter(|&l| l > 0)
        .map_or(MAX_STREAMED_ROWS, |l| l.min(MAX_STREAMED_ROWS));
    let kinds = parse_structure_kinds(params)?;
    let structure_types = param_str_list(params, "structure_types");
    let device_names = dataset.device_names();
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let mut columns: Option<Vec<AnswerColumn>> = None;
    let mut rows: Vec<AnswerRow> = Vec::new();

    dataset.stream_ephemeral_batches(
        &device_names,
        crate::streaming::STREAMING_BATCH_SIZE,
        &cancel,
        |snap, _len| {
            let batch_tbl = match q {
                "unused_structures" => {
                    let mut rq = UnusedStructuresQuestion::new();
                    if !kinds.is_empty() {
                        rq = rq.with_structure_kinds(kinds.clone());
                    }
                    rq.execute(snap)
                }
                "undefined_references" => {
                    let mut rq = UndefinedReferencesQuestion::new();
                    if !kinds.is_empty() {
                        rq = rq.with_structure_kinds(kinds.clone());
                    }
                    rq.execute(snap)
                }
                "defined_structures" => {
                    let mut rq = DefinedStructuresQuestion::new();
                    if !structure_types.is_empty() {
                        rq = rq.with_structure_types(structure_types.clone());
                    }
                    rq.execute(snap)
                }
                "unknowns_ledger" | "unknowns" => UnknownsLedgerQuestion::new().execute(snap),
                "interface_properties" | "interfaces" => {
                    InterfacePropertiesQuestion::new().execute(snap)
                }
                "management_posture" => ManagementPostureQuestion::default().evaluate(snap),
                "control_plane_security" => ControlPlaneSecurityQuestion::new().execute_table(snap),
                "telemetry_and_flow" => TelemetryAndFlowQuestion::default().evaluate(snap),
                "vendor_extensions" => VendorExtensionsQuestion::default().evaluate(snap),
                "filter_line_reachability" => FilterLineReachabilityQuestion::new()
                    .execute(snap)
                    .unwrap_or_else(|_| AnswerTable::new(q, Vec::new())),
                "nat_rules" => NatRulesQuestion::new().execute(snap),
                "zone_policies" => ZonePoliciesQuestion::new().execute(snap),
                "switched_vlan_properties" => SwitchedVlanPropertiesQuestion::new().execute(snap),
                "bgp_process_configuration" => BgpProcessConfigurationQuestion::new().execute(snap),
                "ospf_process_configuration" => {
                    OspfProcessConfigurationQuestion::new().execute(snap)
                }
                _ => return,
            };
            if columns.is_none() && !batch_tbl.columns().is_empty() {
                columns = Some(batch_tbl.columns().to_vec());
            }
            for row in batch_tbl.rows() {
                if rows.len() >= limit {
                    cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                    break;
                }
                rows.push(row.clone());
            }
        },
    );

    Ok(Some(
        AnswerTable::new(q, columns.unwrap_or_default()).with_rows(rows),
    ))
}

#[allow(clippy::too_many_lines)]
pub(super) fn lazy_inventory_answer_table(dataset: &LoadedDataset, q: &str) -> Option<AnswerTable> {
    let summaries = dataset.lazy_device_summaries();
    match q {
        "node_properties" => {
            let cols = answer_cols(&[
                ("node", AnswerColumnType::String),
                ("hostname", AnswerColumnType::String),
                ("configuration_format", AnswerColumnType::String),
                ("device_role", AnswerColumnType::String),
                ("ip_forwarding", AnswerColumnType::Boolean),
                ("vrfs", AnswerColumnType::List),
                ("interfaces", AnswerColumnType::List),
                ("vlans", AnswerColumnType::List),
                ("bgp_process_count", AnswerColumnType::Integer),
                ("ospf_process_count", AnswerColumnType::Integer),
                ("isis_process_count", AnswerColumnType::Integer),
                ("static_route_count", AnswerColumnType::Integer),
                ("has_mlag", AnswerColumnType::Boolean),
                ("stp_mode", AnswerColumnType::String),
            ]);
            let rows = summaries
                .into_iter()
                .map(|s| {
                    AnswerRow::new()
                        .with_value("node", s.id.clone())
                        .with_value("hostname", s.id)
                        .with_value(
                            "configuration_format",
                            s.platform.unwrap_or_else(|| "generic".to_string()),
                        )
                        .with_value("device_role", s.role)
                        .with_value("ip_forwarding", true)
                        .with_value("vrfs", AnswerValue::List(Vec::new()))
                        .with_value("interfaces", AnswerValue::List(Vec::new()))
                        .with_value("vlans", AnswerValue::List(Vec::new()))
                        .with_value("bgp_process_count", 0_i64)
                        .with_value("ospf_process_count", 0_i64)
                        .with_value("isis_process_count", 0_i64)
                        .with_value("static_route_count", 0_i64)
                        .with_value("has_mlag", false)
                        .with_value("stp_mode", AnswerValue::Null)
                })
                .collect();
            Some(AnswerTable::new(q, cols).with_rows(rows))
        }
        "file_parse_status" => {
            let cols = answer_cols(&[
                ("File_Name", AnswerColumnType::String),
                ("Status", AnswerColumnType::String),
                ("File_Format", AnswerColumnType::String),
                ("Nodes", AnswerColumnType::List),
                ("Residual_Lines", AnswerColumnType::Integer),
                ("Error_Message", AnswerColumnType::String),
            ]);
            let rows = summaries
                .into_iter()
                .map(|s| {
                    let file_name = format!("configs/{}.cfg", s.id);
                    AnswerRow::new()
                        .with_value("File_Name", file_name)
                        .with_value("Status", "LAZY_DISCOVERED")
                        .with_value(
                            "File_Format",
                            s.platform.unwrap_or_else(|| "generic".to_string()),
                        )
                        .with_value("Nodes", AnswerValue::List(vec![AnswerValue::from(s.id)]))
                        .with_value("Residual_Lines", 0_i64)
                        .with_value("Error_Message", AnswerValue::Null)
                })
                .collect();
            Some(AnswerTable::new(q, cols).with_rows(rows))
        }
        "vi_conversion_status" => {
            let cols = answer_cols(&[
                ("node", AnswerColumnType::String),
                ("status", AnswerColumnType::String),
                ("residual_lines", AnswerColumnType::Integer),
                ("undefined_references", AnswerColumnType::Integer),
            ]);
            let rows = summaries
                .into_iter()
                .map(|s| {
                    AnswerRow::new()
                        .with_value("node", s.id)
                        .with_value("status", "LAZY_DISCOVERED")
                        .with_value("residual_lines", 0_i64)
                        .with_value("undefined_references", 0_i64)
                })
                .collect();
            Some(AnswerTable::new(q, cols).with_rows(rows))
        }
        "fleet_unknowns_summary" => {
            let stats = dataset.lazy_stats();
            let cols = answer_cols(&[
                ("Platform", AnswerColumnType::String),
                ("Category", AnswerColumnType::String),
                ("Impact", AnswerColumnType::String),
                ("DeviceCount", AnswerColumnType::Integer),
                ("OccurrenceCount", AnswerColumnType::Integer),
                ("AffectedDevices", AnswerColumnType::List),
                ("Pattern", AnswerColumnType::String),
            ]);
            let rows = if stats.total_devices > 0 {
                vec![
                    AnswerRow::new()
                        .with_value("Platform", "all")
                        .with_value("Category", "lazy_overview")
                        .with_value("Impact", "benign")
                        .with_value("DeviceCount", stats.total_devices as u64)
                        .with_value("OccurrenceCount", 0_u64)
                        .with_value("AffectedDevices", AnswerValue::List(Vec::new()))
                        .with_value(
                            "Pattern",
                            format!(
                                "lazy_overview ({}/{} hydrated)",
                                stats.hydrated_devices, stats.total_devices
                            ),
                        ),
                ]
            } else {
                Vec::new()
            };
            Some(AnswerTable::new("fleetUnknownsSummary", cols).with_rows(rows))
        }
        _ => None,
    }
}

pub(super) fn collect_lazy_dst_and_ip_targets(
    dataset: &LoadedDataset,
    params: &Value,
) -> (Vec<String>, Vec<IpAddr>) {
    let mut dst_candidates = param_str_list(params, "dst_nodes");
    dst_candidates.extend(param_str_list(params, "target_nodes"));
    dst_candidates.extend(param_str_list(params, "remote_nodes"));
    if let Some(tn) = param_str(params, "target_node").filter(|s| !s.trim().is_empty()) {
        dst_candidates.push(tn.to_string());
    }
    let mut dst_seeds: BTreeSet<String> = dataset
        .match_device_names(&dst_candidates)
        .into_iter()
        .collect();
    let mut target_ips: BTreeSet<IpAddr> = BTreeSet::new();

    for key in [
        "dst_ip",
        "dst_ips",
        "dst_prefixes",
        "ip",
        "prefix",
        "group",
        "source",
    ] {
        for raw in param_str_list(params, key) {
            let trimmed = raw.trim();
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                target_ips.insert(ip);
            } else if let Ok(pfx) = trimmed.parse::<IpPrefix>() {
                match pfx {
                    IpPrefix::V4(v4) => {
                        target_ips.insert(IpAddr::V4(v4.network()));
                    }
                    IpPrefix::V6(v6) => {
                        target_ips.insert(IpAddr::V6(v6.network()));
                    }
                }
            }
            for dev in dataset.resolve_lazy_ip_or_prefix_seeds(trimmed) {
                dst_seeds.insert(dev);
            }
        }
    }
    if let Some(target_obj) = params.get("target").filter(|v| v.is_object()) {
        for key in ["dst_ip", "dst_ips", "dst_prefixes"] {
            for raw in param_str_list(target_obj, key) {
                for dev in dataset.resolve_lazy_ip_or_prefix_seeds(&raw) {
                    dst_seeds.insert(dev);
                }
            }
        }
    }

    (
        dst_seeds.into_iter().collect(),
        target_ips.into_iter().collect(),
    )
}
