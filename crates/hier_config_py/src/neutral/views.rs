//! Zero-serialization, `Arc<NeutralConfig>`-backed `#[pyclass(frozen)]` lazy domain views.
//!
//! Accessing `cfg.interfaces["Ethernet1"].mtu` performs an O(1) Rust lookup directly
//! against the shared `Arc<NeutralConfig>` without serializing the domain through
//! `serde_json`. Dict-like helpers (`__getitem__`, `__contains__`, `get()`, `to_dict()`)
//! are preserved alongside typed attribute getters for seamless ergonomics.

use std::sync::Arc;

use hier_config_ir::{
    InterfaceConfig, NeutralConfig, NeutralVrf, SwitchportMode, serialize_with_secrets,
};
use pyo3::exceptions::{PyKeyError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use super::json_to_py_any;

fn serialize_to_py<T: serde::Serialize>(py: Python<'_>, value: &T) -> PyResult<Py<PyAny>> {
    let json = serialize_with_secrets(false, || serde_json::to_value(value))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    json_to_py_any(py, &json)
}

const fn switchport_mode_str(mode: SwitchportMode) -> &'static str {
    match mode {
        SwitchportMode::Access => "access",
        SwitchportMode::Trunk => "trunk",
        SwitchportMode::Routed => "routed",
        SwitchportMode::Dot1qTunnel => "dot1q_tunnel",
    }
}

/// Frozen O(1) view over `NeutralConfig.system`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "SystemView")]
#[derive(Debug, Clone)]
pub struct PySystemView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PySystemView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn hostname(&self) -> Option<String> {
        self.neutral.system.hostname.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn device_role(&self) -> Option<String> {
        self.neutral.system.device_role.and_then(|role| {
            serde_json::to_value(role)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
        })
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool | None", imports=()))]
    fn ip_forwarding(&self) -> Option<bool> {
        self.neutral.system.ip_forwarding
    }

    /// Materializes this system identity domain as a plain Python `dict`.
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, &self.neutral.system)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        match key {
            "hostname" => match &self.neutral.system.hostname {
                Some(h) => Ok(h.into_pyobject(py)?.into_any().unbind()),
                None => Err(PyKeyError::new_err(key.to_string())),
            },
            "device_role" => match self.device_role() {
                Some(r) => Ok(r.into_pyobject(py)?.into_any().unbind()),
                None => Err(PyKeyError::new_err(key.to_string())),
            },
            "ip_forwarding" => match self.neutral.system.ip_forwarding {
                Some(b) => Ok(b.into_pyobject(py)?.to_owned().into_any().unbind()),
                None => Err(PyKeyError::new_err(key.to_string())),
            },
            _ => Err(PyKeyError::new_err(key.to_string())),
        }
    }

    #[pyo3(signature = (key, default = None))]
    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        key: &str,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> Py<PyAny> {
        match self.__getitem__(py, key) {
            Ok(v) => v,
            Err(_) => default.unwrap_or_else(|| py.None()),
        }
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(&self, key: &str) -> bool {
        match key {
            "hostname" => self.neutral.system.hostname.is_some(),
            "device_role" => self.neutral.system.device_role.is_some(),
            "ip_forwarding" => self.neutral.system.ip_forwarding.is_some(),
            _ => false,
        }
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.neutral.system == o.neutral.system);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "SystemView(hostname={:?}, device_role={:?})",
            self.neutral.system.hostname, self.neutral.system.device_role
        )
    }
}

/// Frozen O(1) view over a single `NeutralVrf` entry.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "VrfView")]
#[derive(Debug, Clone)]
pub struct PyVrfView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) name: String,
}

impl PyVrfView {
    fn vrf(&self) -> PyResult<&NeutralVrf> {
        self.neutral
            .vrfs
            .get(&self.name)
            .ok_or_else(|| PyKeyError::new_err(self.name.clone()))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyVrfView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn name(&self) -> String {
        self.name.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn description(&self) -> PyResult<Option<String>> {
        Ok(self.vrf()?.description.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn route_distinguisher(&self) -> PyResult<Option<String>> {
        Ok(self.vrf()?.route_distinguisher.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn import_route_targets(&self) -> PyResult<Vec<String>> {
        Ok(self.vrf()?.import_route_targets.iter().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn export_route_targets(&self) -> PyResult<Vec<String>> {
        Ok(self.vrf()?.export_route_targets.iter().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int | None", imports=()))]
    fn max_ecmp_paths(&self) -> PyResult<Option<u32>> {
        Ok(self.vrf()?.max_ecmp_paths)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool | None", imports=()))]
    fn ipv4_routing(&self) -> PyResult<Option<bool>> {
        Ok(self.vrf()?.ipv4_routing)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool | None", imports=()))]
    fn ipv6_routing(&self) -> PyResult<Option<bool>> {
        Ok(self.vrf()?.ipv6_routing)
    }

    /// Materializes this VRF as a plain Python `dict`.
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.vrf()?)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        let d = self.to_dict(py)?;
        d.bind(py).get_item(key).map(Bound::unbind)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.vrf()? == o.vrf()?);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("VrfView(name={:?})", self.name)
    }
}

/// Frozen O(1) mapping view over `NeutralConfig.vrfs`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "VrfsView")]
#[derive(Debug, Clone)]
pub struct PyVrfsView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyVrfsView {
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> usize {
        self.neutral.vrfs.len()
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(&self, key: &str) -> bool {
        self.neutral.vrfs.contains_key(key)
    }

    #[gen_stub(override_return_type(type_repr="VrfView", imports=()))]
    fn __getitem__(&self, key: &str) -> PyResult<PyVrfView> {
        if self.neutral.vrfs.contains_key(key) {
            Ok(PyVrfView {
                neutral: Arc::clone(&self.neutral),
                name: key.to_string(),
            })
        } else {
            Err(PyKeyError::new_err(key.to_string()))
        }
    }

    #[pyo3(signature = (key, default = None))]
    #[gen_stub(override_return_type(type_repr="VrfView | object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        key: &str,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        if self.neutral.vrfs.contains_key(key) {
            let view = PyVrfView {
                neutral: Arc::clone(&self.neutral),
                name: key.to_string(),
            };
            Ok(Py::new(py, view)?.into_any())
        } else {
            Ok(default.unwrap_or_else(|| py.None()))
        }
    }

    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn keys(&self) -> Vec<String> {
        self.neutral.vrfs.keys().cloned().collect()
    }

    #[gen_stub(override_return_type(type_repr="list[VrfView]", imports=()))]
    fn values(&self) -> Vec<PyVrfView> {
        self.neutral
            .vrfs
            .keys()
            .map(|name| PyVrfView {
                neutral: Arc::clone(&self.neutral),
                name: name.clone(),
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="list[tuple[str, VrfView]]", imports=()))]
    fn items(&self) -> Vec<(String, PyVrfView)> {
        self.neutral
            .vrfs
            .keys()
            .map(|name| {
                (
                    name.clone(),
                    PyVrfView {
                        neutral: Arc::clone(&self.neutral),
                        name: name.clone(),
                    },
                )
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="collections.abc.Iterator[str]", imports=("collections.abc")))]
    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let list = PyList::new(py, self.neutral.vrfs.keys())?;
        Ok(list.try_iter()?.into_any().unbind())
    }

    /// Materializes all VRFs as a plain Python `dict[str, dict[str, object]]`.
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, &self.neutral.vrfs)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.neutral.vrfs == o.neutral.vrfs);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("VrfsView(count={})", self.neutral.vrfs.len())
    }
}

/// Frozen O(1) view over a single `InterfaceConfig` entry.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "InterfaceView"
)]
#[derive(Debug, Clone)]
pub struct PyInterfaceView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) name: String,
}

impl PyInterfaceView {
    fn iface(&self) -> PyResult<&InterfaceConfig> {
        self.neutral
            .interfaces
            .get(&self.name)
            .ok_or_else(|| PyKeyError::new_err(self.name.clone()))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyInterfaceView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn name(&self) -> String {
        self.name.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn description(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.description().map(str::to_owned))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool | None", imports=()))]
    fn enabled(&self) -> PyResult<Option<bool>> {
        Ok(self.iface()?.enabled)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn is_enabled(&self) -> PyResult<bool> {
        Ok(self.iface()?.is_enabled())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int | None", imports=()))]
    fn mtu(&self) -> PyResult<Option<u32>> {
        Ok(self.iface()?.mtu)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int | None", imports=()))]
    fn bandwidth_kbps(&self) -> PyResult<Option<u64>> {
        Ok(self.iface()?.bandwidth_kbps)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn bundle_id(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.bundle_id().map(str::to_owned))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn vrf(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.vrf().map(str::to_owned))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn ipv4_addresses(&self) -> PyResult<Vec<String>> {
        Ok(self
            .iface()?
            .ipv4_addresses()
            .iter()
            .map(ToString::to_string)
            .collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn ipv6_addresses(&self) -> PyResult<Vec<String>> {
        Ok(self
            .iface()?
            .ipv6_addresses()
            .iter()
            .map(ToString::to_string)
            .collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn switchport_mode(&self) -> PyResult<Option<&'static str>> {
        Ok(self.iface()?.switchport_mode().map(switchport_mode_str))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int | None", imports=()))]
    fn access_vlan(&self) -> PyResult<Option<u16>> {
        Ok(self.iface()?.access_vlan())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int | None", imports=()))]
    fn native_vlan(&self) -> PyResult<Option<u16>> {
        Ok(self.iface()?.native_vlan())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[int]", imports=()))]
    fn allowed_vlans(&self) -> PyResult<Vec<u16>> {
        Ok(self
            .iface()?
            .allowed_vlans()
            .map_or_default(|vs| vs.iter().collect()))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn ingress_ipv4_acl(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.ingress_ipv4_acl().map(str::to_owned))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn egress_ipv4_acl(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.egress_ipv4_acl().map(str::to_owned))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn ingress_ipv6_acl(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.ingress_ipv6_acl().map(str::to_owned))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn egress_ipv6_acl(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.egress_ipv6_acl().map(str::to_owned))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn pbr_policy(&self) -> PyResult<Option<String>> {
        Ok(self.iface()?.pbr_policy().map(str::to_owned))
    }

    /// Materializes this interface as a plain Python `dict`.
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.iface()?)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        let d = self.to_dict(py)?;
        d.bind(py).get_item(key).map(Bound::unbind)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.iface()? == o.iface()?);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("InterfaceView(name={:?})", self.name)
    }
}

/// Frozen O(1) mapping view over `NeutralConfig.interfaces`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "InterfacesView"
)]
#[derive(Debug, Clone)]
pub struct PyInterfacesView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyInterfacesView {
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> usize {
        self.neutral.interfaces.len()
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(&self, key: &str) -> bool {
        self.neutral.interfaces.contains_key(key)
    }

    #[gen_stub(override_return_type(type_repr="InterfaceView", imports=()))]
    fn __getitem__(&self, key: &str) -> PyResult<PyInterfaceView> {
        if self.neutral.interfaces.contains_key(key) {
            Ok(PyInterfaceView {
                neutral: Arc::clone(&self.neutral),
                name: key.to_string(),
            })
        } else {
            Err(PyKeyError::new_err(key.to_string()))
        }
    }

    #[pyo3(signature = (key, default = None))]
    #[gen_stub(override_return_type(type_repr="InterfaceView | object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        key: &str,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        if self.neutral.interfaces.contains_key(key) {
            let view = PyInterfaceView {
                neutral: Arc::clone(&self.neutral),
                name: key.to_string(),
            };
            Ok(Py::new(py, view)?.into_any())
        } else {
            Ok(default.unwrap_or_else(|| py.None()))
        }
    }

    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn keys(&self) -> Vec<String> {
        self.neutral.interfaces.keys().cloned().collect()
    }

    #[gen_stub(override_return_type(type_repr="list[InterfaceView]", imports=()))]
    fn values(&self) -> Vec<PyInterfaceView> {
        self.neutral
            .interfaces
            .keys()
            .map(|name| PyInterfaceView {
                neutral: Arc::clone(&self.neutral),
                name: name.clone(),
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="list[tuple[str, InterfaceView]]", imports=()))]
    fn items(&self) -> Vec<(String, PyInterfaceView)> {
        self.neutral
            .interfaces
            .keys()
            .map(|name| {
                (
                    name.clone(),
                    PyInterfaceView {
                        neutral: Arc::clone(&self.neutral),
                        name: name.clone(),
                    },
                )
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="collections.abc.Iterator[str]", imports=("collections.abc")))]
    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let list = PyList::new(py, self.neutral.interfaces.keys())?;
        Ok(list.try_iter()?.into_any().unbind())
    }

    /// Materializes all interfaces as a plain Python `dict[str, dict[str, object]]`.
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, &self.neutral.interfaces)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.neutral.interfaces == o.neutral.interfaces);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("InterfacesView(count={})", self.neutral.interfaces.len())
    }
}

/// Frozen O(1) view over a single `BgpProcess` entry.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "BgpProcessView"
)]
#[derive(Debug, Clone)]
pub struct PyBgpProcessView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) index: usize,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyBgpProcessView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn local_as(&self) -> u32 {
        self.neutral.routing.bgp_processes[self.index].local_as
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn vrf(&self) -> String {
        self.neutral.routing.bgp_processes[self.index].vrf.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn router_id(&self) -> Option<String> {
        self.neutral.routing.bgp_processes[self.index]
            .router_id
            .map(|ip| ip.to_string())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int | None", imports=()))]
    fn maximum_paths(&self) -> Option<u32> {
        self.neutral.routing.bgp_processes[self.index].maximum_paths
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn multipath_relax(&self) -> bool {
        self.neutral.routing.bgp_processes[self.index].multipath_relax
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn neighbor_ips(&self) -> Vec<String> {
        self.neutral.routing.bgp_processes[self.index]
            .neighbors
            .keys()
            .map(ToString::to_string)
            .collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn networks(&self) -> Vec<String> {
        self.neutral.routing.bgp_processes[self.index]
            .networks
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, &self.neutral.routing.bgp_processes[self.index])
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        let p = &self.neutral.routing.bgp_processes[self.index];
        format!("BgpProcessView(vrf={:?}, local_as={})", p.vrf, p.local_as)
    }
}

/// Frozen O(1) view over a single `OspfProcess` entry.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "OspfProcessView"
)]
#[derive(Debug, Clone)]
pub struct PyOspfProcessView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) index: usize,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyOspfProcessView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn process_id(&self) -> String {
        self.neutral.routing.ospf_processes[self.index]
            .process_id
            .clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn vrf(&self) -> String {
        self.neutral.routing.ospf_processes[self.index].vrf.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn router_id(&self) -> Option<String> {
        self.neutral.routing.ospf_processes[self.index]
            .router_id
            .map(|ip| ip.to_string())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn passive_default(&self) -> bool {
        self.neutral.routing.ospf_processes[self.index].passive_interface_default
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn passive_interfaces(&self) -> Vec<String> {
        self.neutral.routing.ospf_processes[self.index]
            .passive_interfaces
            .iter()
            .cloned()
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, &self.neutral.routing.ospf_processes[self.index])
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        let p = &self.neutral.routing.ospf_processes[self.index];
        format!(
            "OspfProcessView(vrf={:?}, process_id={:?})",
            p.vrf, p.process_id
        )
    }
}

/// Frozen O(1) view over `NeutralConfig.routing`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "RoutingView")]
#[derive(Debug, Clone)]
pub struct PyRoutingView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyRoutingView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[BgpProcessView]", imports=()))]
    fn bgp_processes(&self) -> Vec<PyBgpProcessView> {
        (0..self.neutral.routing.bgp_processes.len())
            .map(|index| PyBgpProcessView {
                neutral: Arc::clone(&self.neutral),
                index,
            })
            .collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[OspfProcessView]", imports=()))]
    fn ospf_processes(&self) -> Vec<PyOspfProcessView> {
        (0..self.neutral.routing.ospf_processes.len())
            .map(|index| PyOspfProcessView {
                neutral: Arc::clone(&self.neutral),
                index,
            })
            .collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn static_route_count(&self) -> usize {
        self.neutral.routing.static_routes.len()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_multicast(&self) -> bool {
        self.neutral.routing.multicast.is_some()
    }

    /// Materializes the entire routing domain as a plain Python `dict`.
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.neutral.routing.as_ref())
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        let d = self.to_dict(py)?;
        d.bind(py).get_item(key).map(Bound::unbind)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.neutral.routing == o.neutral.routing);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!(
            "RoutingView(bgp={}, ospf={}, static_routes={})",
            self.neutral.routing.bgp_processes.len(),
            self.neutral.routing.ospf_processes.len(),
            self.neutral.routing.static_routes.len(),
        )
    }
}
