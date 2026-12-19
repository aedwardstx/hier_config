//! Zero-serialization, `Arc<NeutralConfig>`-backed `#[pyclass(frozen)]` lazy domain views.
//!
//! Accessing `cfg.interfaces["Ethernet1"].mtu` performs an O(1) Rust lookup directly
//! against the shared `Arc<NeutralConfig>` without serializing the domain through
//! `serde_json`. Dict-like helpers (`__getitem__`, `__contains__`, `get()`, `to_dict()`)
//! are preserved alongside typed attribute getters for seamless ergonomics.

use std::sync::Arc;

use hier_config_ir::{
    BgpProcess, InterfaceConfig, ManagementConfig, NeutralConfig, NeutralVlan, NeutralVrf,
    OspfProcess, OverlayTeConfig, PolicyCatalog, PrefixList, QosPolicyMap, RoutePolicy,
    SecurityConfig, ServiceConfig, SwitchingConfig, SwitchportMode, serialize_with_secrets,
};
use pyo3::exceptions::{PyIndexError, PyKeyError, PyValueError};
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

impl PyBgpProcessView {
    fn process(&self) -> PyResult<&BgpProcess> {
        self.neutral
            .routing
            .bgp_processes
            .get(self.index)
            .ok_or_else(|| {
                PyIndexError::new_err(format!("BGP process index {} out of range", self.index))
            })
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyBgpProcessView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn local_as(&self) -> PyResult<u32> {
        Ok(self.process()?.local_as)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn vrf(&self) -> PyResult<String> {
        Ok(self.process()?.vrf.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn router_id(&self) -> PyResult<Option<String>> {
        Ok(self.process()?.router_id.map(|ip| ip.to_string()))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int | None", imports=()))]
    fn maximum_paths(&self) -> PyResult<Option<u32>> {
        Ok(self.process()?.maximum_paths)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn multipath_relax(&self) -> PyResult<bool> {
        Ok(self.process()?.multipath_relax)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn neighbor_ips(&self) -> PyResult<Vec<String>> {
        Ok(self
            .process()?
            .neighbors
            .keys()
            .map(ToString::to_string)
            .collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn networks(&self) -> PyResult<Vec<String>> {
        Ok(self
            .process()?
            .networks
            .iter()
            .map(ToString::to_string)
            .collect())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.process()?)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.process().map_or_else(
            |_| format!("BgpProcessView(index={})", self.index),
            |p| format!("BgpProcessView(vrf={:?}, local_as={})", p.vrf, p.local_as),
        )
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

impl PyOspfProcessView {
    fn process(&self) -> PyResult<&OspfProcess> {
        self.neutral
            .routing
            .ospf_processes
            .get(self.index)
            .ok_or_else(|| {
                PyIndexError::new_err(format!("OSPF process index {} out of range", self.index))
            })
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyOspfProcessView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn process_id(&self) -> PyResult<String> {
        Ok(self.process()?.process_id.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn vrf(&self) -> PyResult<String> {
        Ok(self.process()?.vrf.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn router_id(&self) -> PyResult<Option<String>> {
        Ok(self.process()?.router_id.map(|ip| ip.to_string()))
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn passive_default(&self) -> PyResult<bool> {
        Ok(self.process()?.passive_interface_default)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn passive_interfaces(&self) -> PyResult<Vec<String>> {
        Ok(self.process()?.passive_interfaces.iter().cloned().collect())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.process()?)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.process().map_or_else(
            |_| format!("OspfProcessView(index={})", self.index),
            |p| {
                format!(
                    "OspfProcessView(vrf={:?}, process_id={:?})",
                    p.vrf, p.process_id
                )
            },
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

/// Frozen O(1) view over `NeutralConfig.policy` (`PolicyCatalog`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "PolicyView")]
#[derive(Debug, Clone)]
pub struct PyPolicyView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PyPolicyView {
    fn catalog(&self) -> &PolicyCatalog {
        self.neutral.policy.as_ref()
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyPolicyView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn prefix_list_names(&self) -> Vec<String> {
        self.catalog().prefix_lists.keys().cloned().collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn community_list_names(&self) -> Vec<String> {
        self.catalog().community_lists.keys().cloned().collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn as_path_list_names(&self) -> Vec<String> {
        self.catalog().as_path_lists.keys().cloned().collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn route_policy_names(&self) -> Vec<String> {
        self.catalog().route_policies.keys().cloned().collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn route_condition_names(&self) -> Vec<String> {
        self.catalog().route_conditions.keys().cloned().collect()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="RoutePoliciesView", imports=()))]
    fn route_policies(&self) -> PyRoutePoliciesView {
        PyRoutePoliciesView {
            neutral: Arc::clone(&self.neutral),
        }
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="PrefixListsView", imports=()))]
    fn prefix_lists(&self) -> PyPrefixListsView {
        PyPrefixListsView {
            neutral: Arc::clone(&self.neutral),
        }
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.catalog())
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        match key {
            "route_policies" => Ok(Py::new(py, self.route_policies())?.into_any()),
            "prefix_lists" => Ok(Py::new(py, self.prefix_lists())?.into_any()),
            _ => {
                let d = self.to_dict(py)?;
                d.bind(py).get_item(key).map(Bound::unbind)
            }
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
        let c = self.catalog();
        match key {
            "prefix_lists" => !c.prefix_lists.is_empty(),
            "community_lists" => !c.community_lists.is_empty(),
            "as_path_lists" => !c.as_path_lists.is_empty(),
            "route_policies" => !c.route_policies.is_empty(),
            "route_conditions" => !c.route_conditions.is_empty(),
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
            return Ok(self.neutral.policy == o.neutral.policy);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        let c = self.catalog();
        format!(
            "PolicyView(prefix_lists={}, route_policies={}, community_lists={})",
            c.prefix_lists.len(),
            c.route_policies.len(),
            c.community_lists.len(),
        )
    }
}

/// Frozen O(1) view over `NeutralConfig.switching` (`SwitchingConfig`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "SwitchingView"
)]
#[derive(Debug, Clone)]
pub struct PySwitchingView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PySwitchingView {
    fn domain(&self) -> PyResult<&SwitchingConfig> {
        self.neutral
            .switching
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("switching domain is not configured"))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PySwitchingView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[int]", imports=()))]
    fn vlan_ids(&self) -> PyResult<Vec<u16>> {
        Ok(self.domain()?.vlans.keys().copied().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_stp(&self) -> PyResult<bool> {
        Ok(self.domain()?.stp.is_some())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_mlag(&self) -> PyResult<bool> {
        Ok(self.domain()?.mlag.is_some())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn transparent_bridge_count(&self) -> PyResult<usize> {
        Ok(self.domain()?.transparent_bridges.len())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="VlansView", imports=()))]
    fn vlans(&self) -> PyResult<PyVlansView> {
        let _ = self.domain()?;
        Ok(PyVlansView {
            neutral: Arc::clone(&self.neutral),
        })
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.domain()?)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        if key == "vlans" {
            return Ok(Py::new(py, self.vlans()?)?.into_any());
        }
        let d = self.to_dict(py)?;
        d.bind(py).get_item(key).map(Bound::unbind)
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
        let Ok(d) = self.domain() else {
            return false;
        };
        match key {
            "vlans" => !d.vlans.is_empty(),
            "stp" => d.stp.is_some(),
            "mlag" => d.mlag.is_some(),
            "transparent_bridges" => !d.transparent_bridges.is_empty(),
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
            return Ok(self.neutral.switching == o.neutral.switching);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.domain().map_or_else(
            |_| "SwitchingView(empty)".to_string(),
            |d| {
                format!(
                    "SwitchingView(vlans={}, stp={}, mlag={})",
                    d.vlans.len(),
                    d.stp.is_some(),
                    d.mlag.is_some(),
                )
            },
        )
    }
}

/// Frozen O(1) view over `NeutralConfig.security` (`SecurityConfig`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "SecurityView"
)]
#[derive(Debug, Clone)]
pub struct PySecurityView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PySecurityView {
    fn domain(&self) -> PyResult<&SecurityConfig> {
        self.neutral
            .security
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("security domain is not configured"))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PySecurityView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn ipv4_acl_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.ipv4_acls.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn ipv6_acl_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.ipv6_acls.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn security_zone_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.security_zones.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn nat_rule_count(&self) -> PyResult<usize> {
        Ok(self.domain()?.nat_rules.len())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn zone_policy_count(&self) -> PyResult<usize> {
        Ok(self.domain()?.zone_policies.len())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="AclsView", imports=()))]
    fn ipv4_acls(&self) -> PyResult<PyAclsView> {
        let _ = self.domain()?;
        Ok(PyAclsView {
            neutral: Arc::clone(&self.neutral),
            is_ipv6: false,
        })
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="AclsView", imports=()))]
    fn ipv6_acls(&self) -> PyResult<PyAclsView> {
        let _ = self.domain()?;
        Ok(PyAclsView {
            neutral: Arc::clone(&self.neutral),
            is_ipv6: true,
        })
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.domain()?)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        match key {
            "ipv4_acls" => Ok(Py::new(py, self.ipv4_acls()?)?.into_any()),
            "ipv6_acls" => Ok(Py::new(py, self.ipv6_acls()?)?.into_any()),
            _ => {
                let d = self.to_dict(py)?;
                d.bind(py).get_item(key).map(Bound::unbind)
            }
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
        let Ok(d) = self.domain() else {
            return false;
        };
        match key {
            "ipv4_acls" => !d.ipv4_acls.is_empty(),
            "ipv6_acls" => !d.ipv6_acls.is_empty(),
            "network_object_groups" => !d.network_object_groups.is_empty(),
            "service_object_groups" => !d.service_object_groups.is_empty(),
            "nat_pools" => !d.nat_pools.is_empty(),
            "nat_rules" => !d.nat_rules.is_empty(),
            "security_zones" => !d.security_zones.is_empty(),
            "zone_policies" => !d.zone_policies.is_empty(),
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
            return Ok(self.neutral.security == o.neutral.security);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.domain().map_or_else(
            |_| "SecurityView(empty)".to_string(),
            |d| {
                format!(
                    "SecurityView(ipv4_acls={}, ipv6_acls={}, zones={})",
                    d.ipv4_acls.len(),
                    d.ipv6_acls.len(),
                    d.security_zones.len(),
                )
            },
        )
    }
}

/// Frozen O(1) view over `NeutralConfig.overlays` (`OverlayTeConfig`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "OverlaysView"
)]
#[derive(Debug, Clone)]
pub struct PyOverlaysView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PyOverlaysView {
    fn domain(&self) -> PyResult<&OverlayTeConfig> {
        self.neutral
            .overlays
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("overlays domain is not configured"))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyOverlaysView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[int]", imports=()))]
    fn vxlan_vni_ids(&self) -> PyResult<Vec<u32>> {
        Ok(self.domain()?.vxlan_vnis.keys().copied().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_mpls(&self) -> PyResult<bool> {
        Ok(self.domain()?.mpls.is_some())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_srv6(&self) -> PyResult<bool> {
        Ok(self.domain()?.srv6.is_some())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_sdwan_overlay(&self) -> PyResult<bool> {
        Ok(self.domain()?.sdwan_overlay.is_some())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn pbr_policy_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.pbr_policies.keys().cloned().collect())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.domain()?)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        let d = self.to_dict(py)?;
        d.bind(py).get_item(key).map(Bound::unbind)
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
        let Ok(d) = self.domain() else {
            return false;
        };
        match key {
            "vxlan_vnis" => !d.vxlan_vnis.is_empty(),
            "local_evpn_type2_routes" => !d.local_evpn_type2_routes.is_empty(),
            "mpls" => d.mpls.is_some(),
            "srv6" => d.srv6.is_some(),
            "sdwan_overlay" => d.sdwan_overlay.is_some(),
            "pbr_policies" => !d.pbr_policies.is_empty(),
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
            return Ok(self.neutral.overlays == o.neutral.overlays);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.domain().map_or_else(
            |_| "OverlaysView(empty)".to_string(),
            |d| {
                format!(
                    "OverlaysView(vxlan_vnis={}, mpls={}, srv6={})",
                    d.vxlan_vnis.len(),
                    d.mpls.is_some(),
                    d.srv6.is_some(),
                )
            },
        )
    }
}

/// Frozen O(1) view over `NeutralConfig.services` (`ServiceConfig`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "ServicesView"
)]
#[derive(Debug, Clone)]
pub struct PyServicesView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PyServicesView {
    fn domain(&self) -> PyResult<&ServiceConfig> {
        self.neutral
            .services
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("services domain is not configured"))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyServicesView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn lb_pool_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.lb_pools.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn virtual_server_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.virtual_servers.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn qos_class_map_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.qos_class_maps.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn qos_policy_map_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.qos_policy_maps.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="QosPolicyMapsView", imports=()))]
    fn qos_policy_maps(&self) -> PyResult<PyQosPolicyMapsView> {
        let _ = self.domain()?;
        Ok(PyQosPolicyMapsView {
            neutral: Arc::clone(&self.neutral),
        })
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn nac_global_enabled(&self) -> PyResult<bool> {
        Ok(self.domain()?.nac_global_enabled)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn nac_user_role_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.nac_user_roles.keys().cloned().collect())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.domain()?)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        if key == "qos_policy_maps" {
            return Ok(Py::new(py, self.qos_policy_maps()?)?.into_any());
        }
        let d = self.to_dict(py)?;
        d.bind(py).get_item(key).map(Bound::unbind)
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
        let Ok(d) = self.domain() else {
            return false;
        };
        match key {
            "lb_pools" => !d.lb_pools.is_empty(),
            "virtual_servers" => !d.virtual_servers.is_empty(),
            "qos_class_maps" => !d.qos_class_maps.is_empty(),
            "qos_policy_maps" => !d.qos_policy_maps.is_empty(),
            "nac_global_enabled" => d.nac_global_enabled,
            "nac_user_roles" => !d.nac_user_roles.is_empty(),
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
            return Ok(self.neutral.services == o.neutral.services);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.domain().map_or_else(
            |_| "ServicesView(empty)".to_string(),
            |d| {
                format!(
                    "ServicesView(lb_pools={}, virtual_servers={}, qos_class_maps={})",
                    d.lb_pools.len(),
                    d.virtual_servers.len(),
                    d.qos_class_maps.len(),
                )
            },
        )
    }
}

/// Frozen O(1) view over `NeutralConfig.management` (`ManagementConfig`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "ManagementView"
)]
#[derive(Debug, Clone)]
pub struct PyManagementView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PyManagementView {
    fn domain(&self) -> PyResult<&ManagementConfig> {
        self.neutral
            .management
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("management domain is not configured"))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyManagementView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn domain_name(&self) -> PyResult<Option<String>> {
        Ok(self.domain()?.identity.domain_name.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn timezone(&self) -> PyResult<Option<String>> {
        Ok(self.domain()?.identity.timezone.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn ntp_server_count(&self) -> PyResult<usize> {
        Ok(self.domain()?.time_and_naming.ntp_servers.len())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn dns_server_count(&self) -> PyResult<usize> {
        Ok(self.domain()?.time_and_naming.dns_servers.len())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn local_user_names(&self) -> PyResult<Vec<String>> {
        Ok(self.domain()?.aaa.local_users.keys().cloned().collect())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn syslog_host_count(&self) -> PyResult<usize> {
        Ok(self.domain()?.observability.syslog_hosts.len())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_ssh(&self) -> PyResult<bool> {
        Ok(self.domain()?.access.ssh.is_some())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.domain()?)
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __getitem__(&self, py: Python<'_>, key: &str) -> PyResult<Py<PyAny>> {
        let d = self.to_dict(py)?;
        d.bind(py).get_item(key).map(Bound::unbind)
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
        let Ok(d) = self.domain() else {
            return false;
        };
        match key {
            "identity" => d.identity != hier_config_ir::SystemIdentityConfig::default(),
            "time_and_naming" => {
                d.time_and_naming != hier_config_ir::TimeAndNamingConfig::default()
            }
            "aaa" => d.aaa != hier_config_ir::AaaManagementConfig::default(),
            "access" => d.access != hier_config_ir::AccessServicesConfig::default(),
            "observability" => d.observability != hier_config_ir::ObservabilityConfig::default(),
            "copp" => d.copp != hier_config_ir::ControlPlanePolicingConfig::default(),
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
            return Ok(self.neutral.management == o.neutral.management);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.domain().map_or_else(
            |_| "ManagementView(empty)".to_string(),
            |d| {
                format!(
                    "ManagementView(domain={:?}, ntp={}, users={})",
                    d.identity.domain_name,
                    d.time_and_naming.ntp_servers.len(),
                    d.aaa.local_users.len(),
                )
            },
        )
    }
}

fn parse_vlan_key(key: &Bound<'_, PyAny>) -> PyResult<u16> {
    if let Ok(id) = key.extract::<u16>() {
        return Ok(id);
    }
    if let Ok(s) = key.extract::<String>()
        && let Ok(id) = s.parse::<u16>()
    {
        return Ok(id);
    }
    Err(PyKeyError::new_err(format!("invalid VLAN key: {key}")))
}

/// Frozen O(1) view over a single `NeutralVlan`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "VlanView")]
#[derive(Debug, Clone)]
pub struct PyVlanView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) vlan_id: u16,
}

impl PyVlanView {
    fn vlan(&self) -> PyResult<&NeutralVlan> {
        self.neutral
            .switching
            .as_deref()
            .and_then(|s| s.vlans.get(&self.vlan_id))
            .ok_or_else(|| PyKeyError::new_err(format!("VLAN {} not found", self.vlan_id)))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyVlanView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn id(&self) -> PyResult<u16> {
        Ok(self.vlan()?.id)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn name(&self) -> PyResult<Option<String>> {
        Ok(self.vlan()?.name.clone())
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool | None", imports=()))]
    fn active(&self) -> PyResult<Option<bool>> {
        Ok(self.vlan()?.active)
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn is_active(&self) -> PyResult<bool> {
        Ok(self.vlan()?.is_active())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.vlan()?)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.vlan().ok() == o.vlan().ok());
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        self.vlan().map_or_else(
            |_| format!("VlanView(id={})", self.vlan_id),
            |v| {
                format!(
                    "VlanView(id={}, name={:?}, is_active={})",
                    v.id,
                    v.name,
                    v.is_active()
                )
            },
        )
    }
}

/// Frozen O(1) mapping view over `SwitchingConfig.vlans`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "VlansView")]
#[derive(Debug, Clone)]
pub struct PyVlansView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PyVlansView {
    fn vlans(&self) -> Option<&std::collections::BTreeMap<u16, NeutralVlan>> {
        self.neutral.switching.as_deref().map(|s| &s.vlans)
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyVlansView {
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> usize {
        self.vlans().map_or(0, std::collections::BTreeMap::len)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(
        &self,
        #[gen_stub(override_type(type_repr="int | str", imports=()))] key: &Bound<'_, PyAny>,
    ) -> bool {
        parse_vlan_key(key).is_ok_and(|id| self.vlans().is_some_and(|m| m.contains_key(&id)))
    }

    #[gen_stub(override_return_type(type_repr="VlanView", imports=()))]
    fn __getitem__(
        &self,
        #[gen_stub(override_type(type_repr="int | str", imports=()))] key: &Bound<'_, PyAny>,
    ) -> PyResult<PyVlanView> {
        let id = parse_vlan_key(key)?;
        if self.vlans().is_some_and(|m| m.contains_key(&id)) {
            Ok(PyVlanView {
                neutral: Arc::clone(&self.neutral),
                vlan_id: id,
            })
        } else {
            Err(PyKeyError::new_err(format!("VLAN {id} not found")))
        }
    }

    #[pyo3(signature = (key, default = None))]
    #[gen_stub(override_return_type(type_repr="VlanView | object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="int | str", imports=()))] key: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        match self.__getitem__(key) {
            Ok(v) => Ok(Py::new(py, v)?.into_any()),
            Err(_) => Ok(default.unwrap_or_else(|| py.None())),
        }
    }

    #[gen_stub(override_return_type(type_repr="list[int]", imports=()))]
    fn keys(&self) -> Vec<u16> {
        self.vlans()
            .map_or_else(Vec::new, |m| m.keys().copied().collect())
    }

    #[gen_stub(override_return_type(type_repr="list[VlanView]", imports=()))]
    fn values(&self) -> Vec<PyVlanView> {
        self.keys()
            .into_iter()
            .map(|vlan_id| PyVlanView {
                neutral: Arc::clone(&self.neutral),
                vlan_id,
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="list[tuple[int, VlanView]]", imports=()))]
    fn items(&self) -> Vec<(u16, PyVlanView)> {
        self.keys()
            .into_iter()
            .map(|vlan_id| {
                (
                    vlan_id,
                    PyVlanView {
                        neutral: Arc::clone(&self.neutral),
                        vlan_id,
                    },
                )
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let list = PyList::new(py, self.keys())?;
        Ok(list.try_iter()?.into_any().unbind())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.vlans() {
            Some(m) => serialize_to_py(py, m),
            None => Ok(PyDict::new(py).into_any().unbind()),
        }
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.vlans() == o.vlans());
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("VlansView(count={})", self.__len__())
    }
}

/// Frozen O(1) view over a single IPv4 or IPv6 access list (`IpAccessList` / `Ipv6AccessList`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "AclView")]
#[derive(Debug, Clone)]
pub struct PyAclView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) name: String,
    pub(crate) is_ipv6: bool,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyAclView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn name(&self) -> String {
        self.name.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn line_count(&self) -> PyResult<usize> {
        let sec = self
            .neutral
            .security
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("security domain is not configured"))?;
        if self.is_ipv6 {
            sec.ipv6_acls
                .get(&self.name)
                .map(|a| a.lines.len())
                .ok_or_else(|| PyKeyError::new_err(format!("IPv6 ACL '{}' not found", self.name)))
        } else {
            sec.ipv4_acls
                .get(&self.name)
                .map(|a| a.lines.len())
                .ok_or_else(|| PyKeyError::new_err(format!("IPv4 ACL '{}' not found", self.name)))
        }
    }

    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> PyResult<usize> {
        self.line_count()
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let sec = self
            .neutral
            .security
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("security domain is not configured"))?;
        if self.is_ipv6 {
            let acl = sec.ipv6_acls.get(&self.name).ok_or_else(|| {
                PyKeyError::new_err(format!("IPv6 ACL '{}' not found", self.name))
            })?;
            serialize_to_py(py, acl)
        } else {
            let acl = sec.ipv4_acls.get(&self.name).ok_or_else(|| {
                PyKeyError::new_err(format!("IPv4 ACL '{}' not found", self.name))
            })?;
            serialize_to_py(py, acl)
        }
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            if self.is_ipv6 != o.is_ipv6 {
                return Ok(false);
            }
            let s1 = self.neutral.security.as_deref();
            let s2 = o.neutral.security.as_deref();
            return Ok(if self.is_ipv6 {
                s1.and_then(|s| s.ipv6_acls.get(&self.name))
                    == s2.and_then(|s| s.ipv6_acls.get(&o.name))
            } else {
                s1.and_then(|s| s.ipv4_acls.get(&self.name))
                    == s2.and_then(|s| s.ipv4_acls.get(&o.name))
            });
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
            "AclView(name={:?}, lines={})",
            self.name,
            self.line_count().unwrap_or(0)
        )
    }
}

/// Frozen O(1) mapping view over `SecurityConfig.ipv4_acls` / `ipv6_acls`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(frozen, module = "hier_config._hier_config_rust", name = "AclsView")]
#[derive(Debug, Clone)]
pub struct PyAclsView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) is_ipv6: bool,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyAclsView {
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> usize {
        self.neutral.security.as_deref().map_or(0, |s| {
            if self.is_ipv6 {
                s.ipv6_acls.len()
            } else {
                s.ipv4_acls.len()
            }
        })
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(&self, name: &str) -> bool {
        self.neutral.security.as_deref().is_some_and(|s| {
            if self.is_ipv6 {
                s.ipv6_acls.contains_key(name)
            } else {
                s.ipv4_acls.contains_key(name)
            }
        })
    }

    #[gen_stub(override_return_type(type_repr="AclView", imports=()))]
    fn __getitem__(&self, name: &str) -> PyResult<PyAclView> {
        if self.__contains__(name) {
            Ok(PyAclView {
                neutral: Arc::clone(&self.neutral),
                name: name.to_string(),
                is_ipv6: self.is_ipv6,
            })
        } else {
            Err(PyKeyError::new_err(format!("ACL '{name}' not found")))
        }
    }

    #[pyo3(signature = (name, default = None))]
    #[gen_stub(override_return_type(type_repr="AclView | object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        name: &str,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        match self.__getitem__(name) {
            Ok(v) => Ok(Py::new(py, v)?.into_any()),
            Err(_) => Ok(default.unwrap_or_else(|| py.None())),
        }
    }

    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn keys(&self) -> Vec<String> {
        self.neutral.security.as_deref().map_or_else(Vec::new, |s| {
            if self.is_ipv6 {
                s.ipv6_acls.keys().cloned().collect()
            } else {
                s.ipv4_acls.keys().cloned().collect()
            }
        })
    }

    #[gen_stub(override_return_type(type_repr="list[AclView]", imports=()))]
    fn values(&self) -> Vec<PyAclView> {
        self.keys()
            .into_iter()
            .map(|name| PyAclView {
                neutral: Arc::clone(&self.neutral),
                name,
                is_ipv6: self.is_ipv6,
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="list[tuple[str, AclView]]", imports=()))]
    fn items(&self) -> Vec<(String, PyAclView)> {
        self.keys()
            .into_iter()
            .map(|name| {
                let v = PyAclView {
                    neutral: Arc::clone(&self.neutral),
                    name: name.clone(),
                    is_ipv6: self.is_ipv6,
                };
                (name, v)
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let list = PyList::new(py, self.keys())?;
        Ok(list.try_iter()?.into_any().unbind())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.neutral.security.as_deref() {
            Some(s) if self.is_ipv6 => serialize_to_py(py, &s.ipv6_acls),
            Some(s) => serialize_to_py(py, &s.ipv4_acls),
            None => Ok(PyDict::new(py).into_any().unbind()),
        }
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            if self.is_ipv6 != o.is_ipv6 {
                return Ok(false);
            }
            let s1 = self.neutral.security.as_deref();
            let s2 = o.neutral.security.as_deref();
            return Ok(if self.is_ipv6 {
                s1.map(|s| &s.ipv6_acls) == s2.map(|s| &s.ipv6_acls)
            } else {
                s1.map(|s| &s.ipv4_acls) == s2.map(|s| &s.ipv4_acls)
            });
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("AclsView(count={})", self.__len__())
    }
}

/// Frozen O(1) view over a single `RoutePolicy`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "RoutePolicyView"
)]
#[derive(Debug, Clone)]
pub struct PyRoutePolicyView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) name: String,
}

impl PyRoutePolicyView {
    fn policy(&self) -> PyResult<&RoutePolicy> {
        self.neutral
            .policy
            .route_policies
            .get(&self.name)
            .ok_or_else(|| PyKeyError::new_err(format!("route_policy '{}' not found", self.name)))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyRoutePolicyView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn name(&self) -> String {
        self.name.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn statement_count(&self) -> PyResult<usize> {
        Ok(self.policy()?.statements.len())
    }

    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> PyResult<usize> {
        self.statement_count()
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.policy()?)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.policy().ok() == o.policy().ok());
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
            "RoutePolicyView(name={:?}, statements={})",
            self.name,
            self.statement_count().unwrap_or(0)
        )
    }
}

/// Frozen O(1) mapping view over `PolicyCatalog.route_policies`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "RoutePoliciesView"
)]
#[derive(Debug, Clone)]
pub struct PyRoutePoliciesView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyRoutePoliciesView {
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> usize {
        self.neutral.policy.route_policies.len()
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(&self, name: &str) -> bool {
        self.neutral.policy.route_policies.contains_key(name)
    }

    #[gen_stub(override_return_type(type_repr="RoutePolicyView", imports=()))]
    fn __getitem__(&self, name: &str) -> PyResult<PyRoutePolicyView> {
        if self.__contains__(name) {
            Ok(PyRoutePolicyView {
                neutral: Arc::clone(&self.neutral),
                name: name.to_string(),
            })
        } else {
            Err(PyKeyError::new_err(format!(
                "route_policy '{name}' not found"
            )))
        }
    }

    #[pyo3(signature = (name, default = None))]
    #[gen_stub(override_return_type(type_repr="RoutePolicyView | object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        name: &str,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        match self.__getitem__(name) {
            Ok(v) => Ok(Py::new(py, v)?.into_any()),
            Err(_) => Ok(default.unwrap_or_else(|| py.None())),
        }
    }

    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn keys(&self) -> Vec<String> {
        self.neutral.policy.route_policies.keys().cloned().collect()
    }

    #[gen_stub(override_return_type(type_repr="list[RoutePolicyView]", imports=()))]
    fn values(&self) -> Vec<PyRoutePolicyView> {
        self.keys()
            .into_iter()
            .map(|name| PyRoutePolicyView {
                neutral: Arc::clone(&self.neutral),
                name,
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="list[tuple[str, RoutePolicyView]]", imports=()))]
    fn items(&self) -> Vec<(String, PyRoutePolicyView)> {
        self.keys()
            .into_iter()
            .map(|name| {
                let v = PyRoutePolicyView {
                    neutral: Arc::clone(&self.neutral),
                    name: name.clone(),
                };
                (name, v)
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let list = PyList::new(py, self.keys())?;
        Ok(list.try_iter()?.into_any().unbind())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, &self.neutral.policy.route_policies)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.neutral.policy.route_policies == o.neutral.policy.route_policies);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("RoutePoliciesView(count={})", self.__len__())
    }
}

/// Frozen O(1) view over a single `PrefixList`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "PrefixListView"
)]
#[derive(Debug, Clone)]
pub struct PyPrefixListView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) name: String,
}

impl PyPrefixListView {
    fn prefix_list(&self) -> PyResult<&PrefixList> {
        self.neutral
            .policy
            .prefix_lists
            .get(&self.name)
            .ok_or_else(|| PyKeyError::new_err(format!("prefix_list '{}' not found", self.name)))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyPrefixListView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn name(&self) -> String {
        self.name.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn entry_count(&self) -> PyResult<usize> {
        Ok(self.prefix_list()?.entries.len())
    }

    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> PyResult<usize> {
        self.entry_count()
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.prefix_list()?)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.prefix_list().ok() == o.prefix_list().ok());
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
            "PrefixListView(name={:?}, entries={})",
            self.name,
            self.entry_count().unwrap_or(0)
        )
    }
}

/// Frozen O(1) mapping view over `PolicyCatalog.prefix_lists`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "PrefixListsView"
)]
#[derive(Debug, Clone)]
pub struct PyPrefixListsView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyPrefixListsView {
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> usize {
        self.neutral.policy.prefix_lists.len()
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(&self, name: &str) -> bool {
        self.neutral.policy.prefix_lists.contains_key(name)
    }

    #[gen_stub(override_return_type(type_repr="PrefixListView", imports=()))]
    fn __getitem__(&self, name: &str) -> PyResult<PyPrefixListView> {
        if self.__contains__(name) {
            Ok(PyPrefixListView {
                neutral: Arc::clone(&self.neutral),
                name: name.to_string(),
            })
        } else {
            Err(PyKeyError::new_err(format!(
                "prefix_list '{name}' not found"
            )))
        }
    }

    #[pyo3(signature = (name, default = None))]
    #[gen_stub(override_return_type(type_repr="PrefixListView | object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        name: &str,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        match self.__getitem__(name) {
            Ok(v) => Ok(Py::new(py, v)?.into_any()),
            Err(_) => Ok(default.unwrap_or_else(|| py.None())),
        }
    }

    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn keys(&self) -> Vec<String> {
        self.neutral.policy.prefix_lists.keys().cloned().collect()
    }

    #[gen_stub(override_return_type(type_repr="list[PrefixListView]", imports=()))]
    fn values(&self) -> Vec<PyPrefixListView> {
        self.keys()
            .into_iter()
            .map(|name| PyPrefixListView {
                neutral: Arc::clone(&self.neutral),
                name,
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="list[tuple[str, PrefixListView]]", imports=()))]
    fn items(&self) -> Vec<(String, PyPrefixListView)> {
        self.keys()
            .into_iter()
            .map(|name| {
                let v = PyPrefixListView {
                    neutral: Arc::clone(&self.neutral),
                    name: name.clone(),
                };
                (name, v)
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let list = PyList::new(py, self.keys())?;
        Ok(list.try_iter()?.into_any().unbind())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, &self.neutral.policy.prefix_lists)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.neutral.policy.prefix_lists == o.neutral.policy.prefix_lists);
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("PrefixListsView(count={})", self.__len__())
    }
}

/// Frozen O(1) view over a single `QosPolicyMap`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "QosPolicyMapView"
)]
#[derive(Debug, Clone)]
pub struct PyQosPolicyMapView {
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) name: String,
}

impl PyQosPolicyMapView {
    fn policy_map(&self) -> PyResult<&QosPolicyMap> {
        self.neutral
            .services
            .as_deref()
            .and_then(|s| s.qos_policy_maps.get(&self.name))
            .ok_or_else(|| PyKeyError::new_err(format!("qos_policy_map '{}' not found", self.name)))
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyQosPolicyMapView {
    #[getter]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn name(&self) -> String {
        self.name.clone()
    }

    #[getter]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn class_names(&self) -> PyResult<Vec<String>> {
        Ok(self
            .policy_map()?
            .classes
            .iter()
            .map(|c| c.class_name.clone())
            .collect())
    }

    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> PyResult<usize> {
        Ok(self.policy_map()?.classes.len())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_to_py(py, self.policy_map()?)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.policy_map().ok() == o.policy_map().ok());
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
            "QosPolicyMapView(name={:?}, classes={})",
            self.name,
            self.__len__().unwrap_or(0)
        )
    }
}

/// Frozen O(1) mapping view over `ServiceConfig.qos_policy_maps`.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "QosPolicyMapsView"
)]
#[derive(Debug, Clone)]
pub struct PyQosPolicyMapsView {
    pub(crate) neutral: Arc<NeutralConfig>,
}

impl PyQosPolicyMapsView {
    fn maps(&self) -> Option<&std::collections::BTreeMap<String, QosPolicyMap>> {
        self.neutral.services.as_deref().map(|s| &s.qos_policy_maps)
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyQosPolicyMapsView {
    #[gen_stub(override_return_type(type_repr="int", imports=()))]
    fn __len__(&self) -> usize {
        self.maps().map_or(0, std::collections::BTreeMap::len)
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __contains__(&self, name: &str) -> bool {
        self.maps().is_some_and(|m| m.contains_key(name))
    }

    #[gen_stub(override_return_type(type_repr="QosPolicyMapView", imports=()))]
    fn __getitem__(&self, name: &str) -> PyResult<PyQosPolicyMapView> {
        if self.__contains__(name) {
            Ok(PyQosPolicyMapView {
                neutral: Arc::clone(&self.neutral),
                name: name.to_string(),
            })
        } else {
            Err(PyKeyError::new_err(format!(
                "qos_policy_map '{name}' not found"
            )))
        }
    }

    #[pyo3(signature = (name, default = None))]
    #[gen_stub(override_return_type(type_repr="QosPolicyMapView | object", imports=()))]
    fn get(
        &self,
        py: Python<'_>,
        name: &str,
        #[gen_stub(override_type(type_repr="object", imports=()))] default: Option<Py<PyAny>>,
    ) -> PyResult<Py<PyAny>> {
        match self.__getitem__(name) {
            Ok(v) => Ok(Py::new(py, v)?.into_any()),
            Err(_) => Ok(default.unwrap_or_else(|| py.None())),
        }
    }

    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn keys(&self) -> Vec<String> {
        self.maps()
            .map_or_else(Vec::new, |m| m.keys().cloned().collect())
    }

    #[gen_stub(override_return_type(type_repr="list[QosPolicyMapView]", imports=()))]
    fn values(&self) -> Vec<PyQosPolicyMapView> {
        self.keys()
            .into_iter()
            .map(|name| PyQosPolicyMapView {
                neutral: Arc::clone(&self.neutral),
                name,
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="list[tuple[str, QosPolicyMapView]]", imports=()))]
    fn items(&self) -> Vec<(String, PyQosPolicyMapView)> {
        self.keys()
            .into_iter()
            .map(|name| {
                let v = PyQosPolicyMapView {
                    neutral: Arc::clone(&self.neutral),
                    name: name.clone(),
                };
                (name, v)
            })
            .collect()
    }

    #[gen_stub(override_return_type(type_repr="object", imports=()))]
    fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let list = PyList::new(py, self.keys())?;
        Ok(list.try_iter()?.into_any().unbind())
    }

    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.maps() {
            Some(m) => serialize_to_py(py, m),
            None => Ok(PyDict::new(py).into_any().unbind()),
        }
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if let Ok(o) = other.extract::<PyRef<'_, Self>>() {
            return Ok(self.maps() == o.maps());
        }
        if other.is_instance_of::<PyDict>() {
            let as_dict = self.to_dict(py)?;
            return as_dict.bind(py).eq(other);
        }
        Ok(false)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("QosPolicyMapsView(count={})", self.__len__())
    }
}
