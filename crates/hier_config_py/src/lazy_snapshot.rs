//! PyO3 bindings for demand-driven [`LazySnapshot`] ("working in reverse").

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use hier_config_questions::{LazySnapshot, QuestionError};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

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
}
