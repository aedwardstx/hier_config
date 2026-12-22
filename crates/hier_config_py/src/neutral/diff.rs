//! `PyO3` bindings for [`hier_config_ir::SemanticDiff`] and [`hier_config_ir::SemanticDiffEntry`].

use hier_config_ir::{SemanticDiff, SemanticDiffEntry};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use super::json_to_py_any;

/// A single structured semantic delta between two `NeutralConfig` objects.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "SemanticDiffEntry"
)]
#[derive(Debug, Clone)]
pub struct PySemanticDiffEntry {
    pub(crate) inner: SemanticDiffEntry,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PySemanticDiffEntry {
    /// Top-level domain name (`"system"`, `"interfaces"`, `"routing"`, etc.).
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn domain(&self) -> &str {
        &self.inner.domain
    }

    /// Dotted canonical path within the configuration.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn path(&self) -> &str {
        &self.inner.path
    }

    /// Change classification (`"added"`, `"removed"`, or `"modified"`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    const fn change_kind(&self) -> &'static str {
        self.inner.change_kind.as_str()
    }

    /// Baseline value (`None` for `"added"` entries).
    #[getter]
    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn before(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match &self.inner.before {
            Some(v) => json_to_py_any(py, v),
            None => Ok(py.None()),
        }
    }

    /// Target value (`None` for `"removed"` entries).
    #[getter]
    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn after(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match &self.inner.after {
            Some(v) => json_to_py_any(py, v),
            None => Ok(py.None()),
        }
    }

    /// Returns this diff entry as a plain Python `dict`.
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("domain", &self.inner.domain)?;
        dict.set_item("path", &self.inner.path)?;
        dict.set_item("change_kind", self.inner.change_kind.as_str())?;
        dict.set_item("before", self.before(py)?)?;
        dict.set_item("after", self.after(py)?)?;
        Ok(dict.unbind())
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "SemanticDiffEntry(domain={:?}, path={:?}, change_kind={:?})",
            self.inner.domain,
            self.inner.path,
            self.inner.change_kind.as_str(),
        )
    }
}

/// Structured, vendor-independent semantic diff between two `NeutralConfig` objects.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "SemanticDiff"
)]
#[derive(Debug, Clone)]
pub struct PySemanticDiff {
    pub(crate) inner: SemanticDiff,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PySemanticDiff {
    /// Whether there are zero semantic differences.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Deterministically sorted list of `SemanticDiffEntry` records.
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[SemanticDiffEntry]", imports=()))]
    fn entries(&self, py: Python<'_>) -> PyResult<Vec<Py<PySemanticDiffEntry>>> {
        self.inner
            .entries
            .iter()
            .map(|e| Py::new(py, PySemanticDiffEntry { inner: e.clone() }))
            .collect()
    }

    /// Filters diff entries to a single top-level domain (e.g. `"interfaces"`).
    #[pyo3(signature = (domain))]
    #[gen_stub(override_return_type(type_repr="list[SemanticDiffEntry]", imports=()))]
    fn by_domain(&self, py: Python<'_>, domain: &str) -> PyResult<Vec<Py<PySemanticDiffEntry>>> {
        self.inner
            .by_domain(domain)
            .into_iter()
            .map(|e| Py::new(py, PySemanticDiffEntry { inner: e.clone() }))
            .collect()
    }

    /// Returns all entries serialized as a plain Python `list[dict[str, object]]`.
    #[gen_stub(override_return_type(type_repr="list[dict[str, object]]", imports=()))]
    fn to_list(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        let list = PyList::empty(py);
        for e in &self.inner.entries {
            let entry = PySemanticDiffEntry { inner: e.clone() };
            list.append(entry.to_dict(py)?)?;
        }
        Ok(list.unbind())
    }

    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    const fn __len__(&self) -> usize {
        self.inner.len()
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    const fn __bool__(&self) -> bool {
        !self.inner.is_empty()
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("SemanticDiff(entries={})", self.inner.len())
    }
}
