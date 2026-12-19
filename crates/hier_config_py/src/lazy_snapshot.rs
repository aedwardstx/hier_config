//! `PyO3` bindings for demand-driven [`LazySnapshot`] ("working in reverse").

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;

use hier_config_dataplane::StartLocation;
use hier_config_ir::{AclAction, DEFAULT_VRF};
use hier_config_questions::{LazySnapshot, QuestionError};
use hier_config_topology::OperationalFactBundle;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::neutral::{PyNeutralConfig, platform_to_py_enum};
use crate::questions::{
    PyAnswerTable, PyAuditReport, PyFlow, PyNetworkAuditSuite, PyTrace, build_header_constraint,
};
use crate::topology::PyNetworkSnapshot;

fn map_q_err(err: QuestionError) -> PyErr {
    PyValueError::new_err(err.to_string())
}

fn lock_err<T>(err: std::sync::PoisonError<T>) -> PyErr {
    PyValueError::new_err(format!("lazy snapshot lock poisoned: {err}"))
}

/// Demand-driven snapshot that reads and parses device configs only when
/// required by a question (Tier 0 node-local through Tier 3 fleet-wide).
#[gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "LazySnapshot")]
#[derive(Debug)]
pub struct PyLazySnapshot {
    inner: Mutex<LazySnapshot>,
}

#[gen_stub_pymethods]
#[pymethods]
impl PyLazySnapshot {
    /// Registers device configs from a local directory without reading or
    /// parsing any config file upfront.
    #[classmethod]
    #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
    fn from_dir(_cls: &Bound<'_, pyo3::types::PyType>, path: &str) -> PyResult<Self> {
        let snap = LazySnapshot::from_dir(&PathBuf::from(path)).map_err(map_q_err)?;
        Ok(Self {
            inner: Mutex::new(snap),
        })
    }

    /// Registers an explicit list of config file paths without reading or
    /// parsing them upfront.
    #[classmethod]
    #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
    fn from_files(_cls: &Bound<'_, pyo3::types::PyType>, paths: Vec<String>) -> PyResult<Self> {
        let buf_paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        let snap = LazySnapshot::from_files(&buf_paths).map_err(map_q_err)?;
        Ok(Self {
            inner: Mutex::new(snap),
        })
    }

    /// Registers an in-memory ``{hostname: raw_config_text}`` map without
    /// parsing any config upfront.
    #[classmethod]
    #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
    fn from_configs(
        _cls: &Bound<'_, pyo3::types::PyType>,
        configs: BTreeMap<String, String>,
    ) -> Self {
        let mapped = configs
            .into_iter()
            .map(|(name, text)| (name, (None, text)))
            .collect();
        Self {
            inner: Mutex::new(LazySnapshot::from_map(mapped)),
        }
    }

    /// Returns the sorted list of registered device names.
    #[getter]
    fn device_names(&self) -> PyResult<Vec<String>> {
        let guard = self.inner.lock().map_err(lock_err)?;
        Ok(guard.device_names())
    }

    /// Returns current hydration and pull-tier telemetry as a JSON string.
    fn stats_json(&self) -> PyResult<String> {
        let guard = self.inner.lock().map_err(lock_err)?;
        serde_json::to_string(&guard.stats())
            .map_err(|err| PyValueError::new_err(format!("failed to serialize stats: {err}")))
    }

    /// Returns ``True`` if ``name`` has already been read and parsed into memory.
    fn is_hydrated(&self, name: &str) -> PyResult<bool> {
        let guard = self.inner.lock().map_err(lock_err)?;
        Ok(guard.is_hydrated(name))
    }

    /// Reads the raw configuration text and detected ``Platform`` for a single
    /// registered device without reading or hydrating any other device.
    #[gen_stub(override_return_type(type_repr="tuple[hier_config.models.Platform, str]", imports=("hier_config.models",)))]
    fn read_device_source(&self, py: Python<'_>, name: &str) -> PyResult<(Py<PyAny>, String)> {
        let guard = self.inner.lock().map_err(lock_err)?;
        let (platform, text) = guard.read_device_source(name).map_err(map_q_err)?;
        let py_plat = platform_to_py_enum(py, platform)?;
        Ok((py_plat, text))
    }

    /// Creates a lazy Copy-on-Write fork overlaying ``overrides`` on top of this
    /// snapshot without reading any unchanged device files from disk.
    #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
    fn fork_with_overrides(&self, overrides: BTreeMap<String, String>) -> PyResult<Self> {
        let guard = self.inner.lock().map_err(lock_err)?;
        let mapped = overrides
            .into_iter()
            .map(|(name, text)| (name, (None, text)))
            .collect();
        let forked = guard.fork_with_overrides(mapped);
        Ok(Self {
            inner: Mutex::new(forked),
        })
    }

    /// Creates a lazy Copy-on-Write fork overlaying pre-lowered ``NeutralConfig``
    /// objects directly into the hydrated cache without reading unchanged devices.
    #[gen_stub(override_return_type(type_repr="LazySnapshot", imports=()))]
    fn fork_with_neutral_overrides(
        &self,
        #[gen_stub(override_type(type_repr="dict[str, NeutralConfig]", imports=()))]
        overrides: BTreeMap<String, Py<PyNeutralConfig>>,
        py: Python<'_>,
    ) -> PyResult<Self> {
        let guard = self.inner.lock().map_err(lock_err)?;
        let mut mapped = BTreeMap::new();
        for (name, py_cfg) in overrides {
            let borrowed = py_cfg.borrow(py);
            mapped.insert(name, (*borrowed.to_device_config()).clone());
        }
        let forked = guard.fork_with_neutral_overrides(mapped);
        Ok(Self {
            inner: Mutex::new(forked),
        })
    }

    /// Adds an explicit Layer 1 physical edge in-place for Tier 1/2/3 queries.
    #[pyo3(signature = (node1, interface1, node2, interface2, *, bidirectional = true))]
    fn add_layer1_edge(
        &self,
        node1: &str,
        interface1: &str,
        node2: &str,
        interface2: &str,
        bidirectional: bool,
    ) -> PyResult<()> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        guard.add_layer1_edge(node1, interface1, node2, interface2, bidirectional);
        Ok(())
    }

    /// Applies an ``OperationalFactBundle`` JSON document in-place for Tier 1/2/3 queries.
    fn apply_fact_bundle_json(&self, json_str: &str) -> PyResult<()> {
        let bundle: OperationalFactBundle = serde_json::from_str(json_str)
            .map_err(|err| PyValueError::new_err(format!("invalid fact bundle JSON: {err}")))?;
        let mut guard = self.inner.lock().map_err(lock_err)?;
        guard.set_facts(bundle);
        Ok(())
    }

    /// Executes concrete ``traceroute`` over the scoped Cone of Influence (Tier 2)
    /// and returns ``(traces, accepted, verdict, unknowns_table, trace_table)``.
    #[pyo3(signature = (start_node, flow, *, start_vrf = "default", start_interface = None))]
    #[gen_stub(override_return_type(type_repr="tuple[list[Trace], bool, str, AnswerTable, AnswerTable]", imports=()))]
    fn traceroute_detailed(
        &self,
        start_node: &str,
        #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
        start_vrf: &str,
        start_interface: Option<String>,
    ) -> PyResult<(Vec<PyTrace>, bool, String, PyAnswerTable, PyAnswerTable)> {
        let start = if let Some(interface) = start_interface {
            StartLocation::Interface {
                node: start_node.to_string(),
                interface,
            }
        } else {
            StartLocation::NodeVrf {
                node: start_node.to_string(),
                vrf: if start_vrf.is_empty() {
                    DEFAULT_VRF.to_string()
                } else {
                    start_vrf.to_string()
                },
            }
        };
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let report = guard
            .traceroute_detailed_at(start, flow.inner)
            .map_err(map_q_err)?;
        let traces = report.traces.into_iter().map(PyTrace::from_trace).collect();
        Ok((
            traces,
            report.accepted,
            report.verdict.as_str().to_string(),
            PyAnswerTable::from_table(report.unknowns),
            PyAnswerTable::from_table(report.table),
        ))
    }

    /// Executes scoped Copy-on-Write differential reachability between ``self``
    /// (baseline) and ``candidate``, hydrating only the connected routing Cone
    /// of Influence around ``scope_nodes`` and any IP constraints.
    #[pyo3(signature = (candidate, *, scope_nodes = None, src_ips = None, dst_ips = None, ip_protocols = None, dst_ports = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    #[allow(clippy::too_many_arguments)]
    fn differential_reachability_scoped(
        &self,
        #[gen_stub(override_type(type_repr="LazySnapshot", imports=()))] candidate: &Self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] scope_nodes: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<
            Vec<u8>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<
            Vec<u16>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let headers =
            build_header_constraint(src_ips, dst_ips, ip_protocols, None, dst_ports, None)?;
        let mut base_guard = self.inner.lock().map_err(lock_err)?;
        let mut cand_guard = candidate.inner.lock().map_err(lock_err)?;
        let scope = scope_nodes.unwrap_or_default();
        let table = base_guard
            .differential_reachability(&mut cand_guard, &scope, headers)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Evaluates a declarative ``NetworkAuditSuite`` lazily by unioning the
    /// minimal demand scopes of all assertions in the suite.
    #[gen_stub(override_return_type(type_repr="AuditReport", imports=()))]
    fn evaluate_audit(
        &self,
        #[gen_stub(override_type(type_repr="NetworkAuditSuite", imports=()))]
        suite: &PyNetworkAuditSuite,
    ) -> PyResult<PyAuditReport> {
        let suite_inner = suite.clone_inner()?;
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let report = guard.evaluate_audit(&suite_inner).map_err(map_q_err)?;
        Ok(PyAuditReport::from_report(report))
    }

    /// Evaluates a declarative ``NetworkAuditSuite`` differentially between ``self``
    /// (baseline) and ``candidate`` lazily around ``scope_nodes``.
    #[pyo3(signature = (candidate, suite, *, scope_nodes = None))]
    #[gen_stub(override_return_type(type_repr="AuditReport", imports=()))]
    fn evaluate_differential_audit(
        &self,
        #[gen_stub(override_type(type_repr="LazySnapshot", imports=()))] candidate: &Self,
        #[gen_stub(override_type(type_repr="NetworkAuditSuite", imports=()))]
        suite: &PyNetworkAuditSuite,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] scope_nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAuditReport> {
        let suite_inner = suite.clone_inner()?;
        let mut base_guard = self.inner.lock().map_err(lock_err)?;
        let mut cand_guard = candidate.inner.lock().map_err(lock_err)?;
        let scope = scope_nodes.unwrap_or_default();
        let report = base_guard
            .evaluate_differential_audit(&mut cand_guard, &scope, &suite_inner)
            .map_err(map_q_err)?;
        Ok(PyAuditReport::from_report(report))
    }

    /// Hydrates all remaining unread devices and returns an eager ``NetworkSnapshot``.
    #[gen_stub(override_return_type(type_repr="NetworkSnapshot", imports=()))]
    fn materialize(&self) -> PyResult<PyNetworkSnapshot> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let snap = guard.materialize().map_err(map_q_err)?;
        Ok(PyNetworkSnapshot::from_snapshot(snap))
    }

    /// Evaluates shadowed/unreachable ACL lines (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn filter_line_reachability(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.filter_line_reachability(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Tests configured filters against a concrete ``Flow`` (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (flow, *, nodes = None, filter_name = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn test_filters(
        &self,
        #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
        filter_name: Option<String>,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard
            .test_filters(&target, filter_name.as_deref(), flow.inner)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Lists defined named structures (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn defined_structures(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.defined_structures(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Lists unused named structures (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn unused_structures(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.unused_structures(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Lists undefined structure references (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn undefined_references(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.undefined_references(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Evaluates Ring 1b management-plane security & operational posture (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None, failures_only = false))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn management_posture(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="bool", imports=()))] failures_only: bool,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard
            .management_posture(&target, failures_only)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Inventories programmatic APIs, flow exporters, streaming telemetry, and Ring 2 telemetry agents.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn telemetry_and_flow(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.telemetry_and_flow(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Inventories Ring 2 vendor extensions and cross-vendor portability dispositions.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn vendor_extensions(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.vendor_extensions(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Evaluates BGP session compatibility (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn bgp_session_compatibility(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard
            .bgp_session_compatibility(&target)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Evaluates OSPF session compatibility (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn ospf_session_compatibility(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard
            .ospf_session_compatibility(&target)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Synthesizes Layer 3 adjacencies (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn layer3_edges(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.layer3_edges(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Executes concrete ``traceroute`` over the scoped Cone of Influence (Tier 2).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn traceroute(
        &self,
        start_node: &str,
        #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard
            .traceroute(start_node, flow.inner)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Executes ``policy_path`` over the scoped Cone of Influence (Tier 2) and
    /// returns the serialized JSON report.
    #[pyo3(signature = (start_node, flow, *, start_vrf = "default", start_interface = None))]
    fn policy_path_json(
        &self,
        start_node: &str,
        #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
        start_vrf: &str,
        start_interface: Option<String>,
    ) -> PyResult<String> {
        let start = if let Some(interface) = start_interface {
            StartLocation::Interface {
                node: start_node.to_string(),
                interface,
            }
        } else {
            StartLocation::NodeVrf {
                node: start_node.to_string(),
                vrf: if start_vrf.is_empty() {
                    DEFAULT_VRF.to_string()
                } else {
                    start_vrf.to_string()
                },
            }
        };
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let report = guard.policy_path_at(start, flow.inner).map_err(map_q_err)?;
        serde_json::to_string(&report)
            .map_err(|err| PyValueError::new_err(format!("failed to serialize policy_path: {err}")))
    }

    /// Executes symbolic ``reachability`` (Tier 2 when ``start_node`` is given).
    #[pyo3(signature = (*, start_node = None, src_ips = None, dst_ips = None, ip_protocols = None, dst_ports = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn reachability(
        &self,
        start_node: Option<String>,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<
            Vec<u8>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<
            Vec<u16>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let headers =
            build_header_constraint(src_ips, dst_ips, ip_protocols, None, dst_ports, None)?;
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard
            .reachability(start_node.as_deref(), headers)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Evaluates converged RIB routes (Tier 3; reuses already-hydrated devices).
    #[pyo3(signature = (*, nodes = None, vrfs = None, prefix = None, protocols = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn routes(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] vrfs: Option<
            Vec<String>,
        >,
        prefix: Option<String>,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] protocols: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let vrf_list = vrfs.unwrap_or_default();
        let proto_list = protocols.unwrap_or_default();
        let table = guard
            .routes_filtered(&target, &vrf_list, prefix.as_deref(), &proto_list)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Detects forwarding loops across the fleet (Tier 3).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn detect_loops(&self) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard.detect_loops().map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Lists configured NAT rules (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn nat_rules(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.nat_rules(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Symbolically searches filters for headers matching ``action`` (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (action = "permit", *, nodes = None, filter_name = None, src_ips = None, dst_ips = None, ip_protocols = None, src_ports = None, dst_ports = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    #[allow(clippy::too_many_arguments)]
    fn search_filters(
        &self,
        action: &str,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
        filter_name: Option<String>,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] src_ips: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] dst_ips: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] ip_protocols: Option<
            Vec<u8>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] src_ports: Option<
            Vec<u16>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] dst_ports: Option<
            Vec<u16>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let acl_action = match action.to_ascii_lowercase().as_str() {
            "permit" => AclAction::Permit,
            "deny" => AclAction::Deny,
            other => {
                return Err(PyValueError::new_err(format!(
                    "invalid filter action '{other}': expected 'permit' or 'deny'"
                )));
            }
        };
        let headers =
            build_header_constraint(src_ips, dst_ips, ip_protocols, src_ports, dst_ports, None)?;
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard
            .search_filters(&target, filter_name.as_deref(), acl_action, headers)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns interface properties (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn interface_properties(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.interface_properties(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns Spanning Tree Protocol topology (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn stp_topology(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.stp_topology(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns the Unknowns Ledger of unmodeled residual commands (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn unknowns_ledger(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.unknowns_ledger(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns the epistemic verdict (``"proven"``, ``"conditional"``, or ``"unverifiable"``)
    /// for ``nodes`` (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    fn unknowns_verdict(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<String> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let verdict = guard.unknowns_verdict(&target).map_err(map_q_err)?;
        Ok(verdict.as_str().to_string())
    }

    /// Performs longest-prefix-match lookup for ``ip`` (Tier 3; reuses hydrated devices).
    #[pyo3(signature = (ip, *, node = None, vrf = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn lpm_routes(
        &self,
        ip: &str,
        node: Option<String>,
        vrf: Option<String>,
    ) -> PyResult<PyAnswerTable> {
        let parsed: IpAddr = ip
            .parse()
            .map_err(|err| PyValueError::new_err(format!("invalid IP address '{ip}': {err}")))?;
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard
            .lpm_routes(parsed, node.as_deref(), vrf.as_deref())
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns modeled security-zone firewall policies (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn zone_policies(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.zone_policies(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Compares two IPv4 ACLs on ``node`` via symbolic BDD equivalence (Tier 0).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn compare_filters(
        &self,
        node: &str,
        filter_a: &str,
        filter_b: &str,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard
            .compare_filters(node, filter_a, filter_b)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Reports per-node configuration properties (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn node_properties(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.node_properties(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Evaluates IS-IS session compatibility (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn isis_session_compatibility(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard
            .isis_session_compatibility(&target)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns established IS-IS neighbor adjacencies (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn isis_edges(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.isis_edges(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns IS-IS process configuration including SR-MPLS, SRGB, Flex-Algos, and TI-LFA.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn isis_process_config(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.isis_process_config(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns converged MPLS LFIB entries (SR-MPLS, LDP, RSVP-TE, SR-TE BSID).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn mpls_lfib(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.mpls_lfib(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns pre-computed RFC 9855 TI-LFA backup paths and loop-freedom verification.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn ti_lfa_backups(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.ti_lfa_backups(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns resolved RSVP-TE tunnels, SR-TE policies, and ODN tunnels.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn mpls_te_tunnels(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.mpls_te_tunnels(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns configured `SRv6` locators across devices.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn srv6_locators(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.srv6_locators(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns converged `SRv6` Local SID Table (`MySID`) entries.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn srv6_sid_table(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.srv6_sid_table(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns resolved `SRv6` SR-TE policies and compressed `uSID` carriers.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn srv6_te_policies(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.srv6_te_policies(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns pre-computed RFC 9855 `SRv6` TI-LFA backups and loop-freedom verification.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn srv6_ti_lfa_backups(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.srv6_ti_lfa_backups(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Traces a 1-to-N multicast replication tree (`ReplicationDag`) for (source, group).
    #[pyo3(signature = (start_node, source, group, *, vrf = None, phase = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn multicast_tree(
        &self,
        start_node: &str,
        source: &str,
        group: &str,
        #[gen_stub(override_type(type_repr="str | None", imports=()))] vrf: Option<&str>,
        #[gen_stub(override_type(type_repr="str | None", imports=()))] phase: Option<&str>,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard
            .multicast_tree(start_node, source, group, vrf, phase)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Audits multicast RPF failures, unicast-vs-PIM blackholes, and BIER anomalies.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn multicast_rpf_audit(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.multicast_rpf_audit(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Audits elected RP mappings, BSR/Auto-RP/Static conflicts, and MSDP SA counts.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn multicast_rp_status(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.multicast_rp_status(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Audits BGP NG-MVPN (SAFI 5) PMSI tunnel bindings (I-PMSI / S-PMSI) and leaf PEs.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn mvpn_pmsi_status(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.mvpn_pmsi_status(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Compares EVPN Type-3 IMET flood VTEPs against Type-6 SMET selective VTEPs.
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn evpn_multicast_smet(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.evpn_multicast_smet(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns active IP-to-interface ownership (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn ip_owners(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.ip_owners(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns MLAG/vPC domain properties (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn mlag_properties(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.mlag_properties(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns VRRP/HSRP group configuration and election state (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn vrrp_hsrp_properties(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.vrrp_hsrp_properties(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns configured load-balancer virtual servers (Tier 0 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn virtual_servers(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.virtual_servers(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns established EIGRP neighbor adjacencies (Tier 3).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn eigrp_edges(&self) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard.eigrp_edges().map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns directed `IPsec` tunnel overlay edges (Tier 1 when ``nodes`` is given).
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn ipsec_edges(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.ipsec_edges(&target).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns converged EVPN RIB routes (Tier 3).
    #[pyo3(signature = (*, node = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn evpn_rib(&self, node: Option<String>) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard.evpn_rib(node.as_deref()).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns directed VXLAN overlay edges (Tier 3).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn vxlan_edges(&self) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard.vxlan_edges().map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns converged BGP Loc-RIB routes (Tier 3).
    #[pyo3(signature = (*, node = None, vrf = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn bgp_rib(&self, node: Option<String>, vrf: Option<String>) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard
            .bgp_rib(node.as_deref(), vrf.as_deref())
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Returns active SD-WAN overlay paths (Tier 3).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn sdwan_paths(&self) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard.sdwan_paths().map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Traces routing installation and BGP propagation decisions for ``prefix`` (Tier 3).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn prefix_tracer(&self, prefix: &str) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard.prefix_tracer(prefix).map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Symbolically proves semantic equivalence of two BGP route policies on ``node`` (Tier 0).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn compare_route_policies(
        &self,
        node: &str,
        policy_a: &str,
        policy_b: &str,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard
            .compare_route_policies(node, policy_a, policy_b)
            .map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }

    /// Detects devices whose global configuration properties deviate from fleet majority (Tier 3).
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn outliers(&self) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let table = guard.outliers().map_err(map_q_err)?;
        Ok(PyAnswerTable::from_table(table))
    }
}
