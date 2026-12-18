//! PyO3 bindings for demand-driven [`LazySnapshot`] ("working in reverse").

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;

use hier_config_ir::AclAction;
use hier_config_questions::{LazySnapshot, QuestionError};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::neutral::platform_to_py_enum;
use crate::questions::{PyAnswerTable, PyFlow, build_header_constraint};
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
    fn policy_path_json(
        &self,
        start_node: &str,
        #[gen_stub(override_type(type_repr="Flow", imports=()))] flow: &PyFlow,
    ) -> PyResult<String> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let report = guard
            .policy_path(start_node, flow.inner)
            .map_err(map_q_err)?;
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
    #[pyo3(signature = (*, nodes = None))]
    #[gen_stub(override_return_type(type_repr="AnswerTable", imports=()))]
    fn routes(
        &self,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] nodes: Option<
            Vec<String>,
        >,
    ) -> PyResult<PyAnswerTable> {
        let mut guard = self.inner.lock().map_err(lock_err)?;
        let target = nodes.unwrap_or_default();
        let table = guard.routes(&target).map_err(map_q_err)?;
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
}
