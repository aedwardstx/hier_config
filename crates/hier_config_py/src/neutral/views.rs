//! Zero-serialization, `Arc<NeutralConfig>`-backed `#[pyclass(frozen)]` lazy domain views.
//!
//! Accessing `cfg.interfaces["Ethernet1"].mtu` performs an O(1) Rust lookup directly
//! against the shared `Arc<NeutralConfig>` without serializing the domain through
//! `serde_json`. Dict-like helpers (`__getitem__`, `__contains__`, `get()`, `to_dict()`)
//! are preserved alongside typed attribute getters for seamless ergonomics.

use std::sync::Arc;

use hier_config_ir::{
    BgpProcess, InterfaceConfig, ManagementConfig, NeutralConfig, NeutralVlan, NeutralVrf,
    OspfProcess, OverlayTeConfig, PrefixList, QosPolicyMap, RoutePolicy, SecurityConfig,
    ServiceConfig, SwitchingConfig, SwitchportMode, serialize_with_secrets,
};
use pyo3::PyClass;
use pyo3::exceptions::{PyIndexError, PyKeyError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use super::json_to_py_any;

fn serialize_to_py<T: serde::Serialize>(py: Python<'_>, value: &T) -> PyResult<Py<PyAny>> {
    let json = serialize_with_secrets(false, || serde_json::to_value(value))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    json_to_py_any(py, &json)
}

fn eq_or_dict<T: PyClass>(
    py: Python<'_>,
    other: &Bound<'_, PyAny>,
    same_eq: impl FnOnce(&T) -> PyResult<bool>,
    to_dict: impl FnOnce() -> PyResult<Py<PyAny>>,
) -> PyResult<bool> {
    if let Ok(o) = other.extract::<PyRef<'_, T>>() {
        return same_eq(&o);
    }
    if other.is_instance_of::<PyDict>() {
        let as_dict = to_dict()?;
        return as_dict.bind(py).eq(other);
    }
    Ok(false)
}

fn dict_get_item(py: Python<'_>, dict: Py<PyAny>, key: &str) -> PyResult<Py<PyAny>> {
    dict.bind(py).get_item(key).map(Bound::unbind)
}

fn iter_py_list<'py, I, T>(py: Python<'py>, items: I) -> PyResult<Py<PyAny>>
where
    I: IntoIterator<Item = T>,
    I::IntoIter: ExactSizeIterator,
    T: IntoPyObject<'py>,
{
    let list = PyList::new(py, items)?;
    Ok(list.try_iter()?.into_any().unbind())
}

const fn switchport_mode_str(mode: SwitchportMode) -> &'static str {
    match mode {
        SwitchportMode::Access => "access",
        SwitchportMode::Trunk => "trunk",
        SwitchportMode::Routed => "routed",
        SwitchportMode::Dot1qTunnel => "dot1q_tunnel",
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

/// Generates a frozen `Arc<NeutralConfig>`-backed mapping view over a `String`-keyed map.
macro_rules! define_str_map_view {
    (
        $(#[doc = $doc:literal])+
        struct $ty:ident ($py_name:literal),
        item: $item_ty:ident ($item_py:literal),
        get_or_obj: $get_ret:literal,
        list_items: $list_items_ret:literal,
        list_vals: $list_vals_ret:literal,
        param: $param:ident,
        iter_ret: $iter_ret:literal,
        iter_imports: ($($iter_imp:literal),*),
        $(to_dict_doc: $to_dict_doc:literal,)?
        map: |$self_map:ident| $map_expr:expr,
        missing_err: |$k:ident| $err_expr:expr,
    ) => {
        $(#[doc = $doc])+
        #[pyo3_stub_gen::derive::gen_stub_pyclass]
        #[pyclass(frozen, module = "hier_config._hier_config_rust", name = $py_name)]
        #[derive(Debug, Clone)]
        pub struct $ty {
            pub(crate) neutral: Arc<NeutralConfig>,
        }

        #[pyo3_stub_gen::derive::gen_stub_pymethods]
        #[pymethods]
        impl $ty {
            #[gen_stub(override_return_type(type_repr="int", imports=()))]
            fn __len__(&self) -> usize {
                let $self_map = self;
                $map_expr.map_or(0, |m| m.len())
            }

            #[gen_stub(override_return_type(type_repr="bool", imports=()))]
            fn __contains__(&self, $param: &str) -> bool {
                let $self_map = self;
                $map_expr.is_some_and(|m| m.contains_key($param))
            }

            #[gen_stub(override_return_type(type_repr=$item_py, imports=()))]
            fn __getitem__(&self, $param: &str) -> PyResult<$item_ty> {
                if self.__contains__($param) {
                    Ok($item_ty {
                        neutral: Arc::clone(&self.neutral),
                        name: $param.to_string(),
                    })
                } else {
                    let $k = $param;
                    Err(PyKeyError::new_err($err_expr))
                }
            }

            #[pyo3(signature = ($param, default = None))]
            #[gen_stub(override_return_type(type_repr=$get_ret, imports=()))]
            fn get(
                &self,
                py: Python<'_>,
                $param: &str,
                #[gen_stub(override_type(type_repr="object", imports=()))]
                default: Option<Py<PyAny>>,
            ) -> PyResult<Py<PyAny>> {
                match self.__getitem__($param) {
                    Ok(v) => Ok(Py::new(py, v)?.into_any()),
                    Err(_) => Ok(default.unwrap_or_else(|| py.None())),
                }
            }

            #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
            fn keys(&self) -> Vec<String> {
                let $self_map = self;
                $map_expr.map_or_else(Vec::new, |m| m.keys().map(ToString::to_string).collect())
            }

            #[gen_stub(override_return_type(type_repr=$list_vals_ret, imports=()))]
            fn values(&self) -> Vec<$item_ty> {
                self.keys()
                    .into_iter()
                    .map(|name| $item_ty {
                        neutral: Arc::clone(&self.neutral),
                        name,
                    })
                    .collect()
            }

            #[gen_stub(override_return_type(type_repr=$list_items_ret, imports=()))]
            fn items(&self) -> Vec<(String, $item_ty)> {
                self.keys()
                    .into_iter()
                    .map(|name| {
                        let v = $item_ty {
                            neutral: Arc::clone(&self.neutral),
                            name: name.clone(),
                        };
                        (name, v)
                    })
                    .collect()
            }

            #[gen_stub(override_return_type(type_repr=$iter_ret, imports=($($iter_imp),*)))]
            fn __iter__(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
                iter_py_list(py, self.keys())
            }

            $(#[doc = $to_dict_doc])?
            #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
            fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
                let $self_map = self;
                match $map_expr {
                    Some(m) => serialize_to_py(py, m),
                    None => Ok(PyDict::new(py).into_any().unbind()),
                }
            }

            #[gen_stub(override_return_type(type_repr="bool", imports=()))]
            fn __eq__(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr="object", imports=()))]
                other: &Bound<'_, PyAny>,
            ) -> PyResult<bool> {
                eq_or_dict::<Self>(
                    py,
                    other,
                    |o| {
                        let a = {
                            let $self_map = self;
                            $map_expr
                        };
                        let b = {
                            let $self_map = o;
                            $map_expr
                        };
                        Ok(a == b)
                    },
                    || self.to_dict(py),
                )
            }

            #[gen_stub(override_return_type(type_repr="str", imports=()))]
            fn __repr__(&self) -> String {
                format!("{}(count={})", $py_name, self.__len__())
            }
        }
    };
}

/// Generates a frozen `Arc<NeutralConfig>`-backed domain view with typed getters and dict helpers.
macro_rules! define_domain_view {
    (
        $(#[doc = $doc:literal])+
        struct $ty:ident ($py_name:literal),
        $(domain: $dom_ty:ty = |$self_dom:ident| $dom_expr:expr,)?
        getters: {
            $($g_name:ident : $g_stub:literal -> $g_ret:ty = |$g_self:ident| $g_body:expr;)*
        },
        $(to_dict_doc: $to_dict_doc:literal,)?
        to_dict: |$td_self:ident, $td_py:ident| $td_body:expr,
        getitem: |$gi_self:ident, $gi_py:ident, $gi_key:ident| $gi_body:expr,
        $(contains: |$c_self:ident, $c_key:ident| $c_body:expr,)?
        eq: |$eq_a:ident, $eq_b:ident| $eq_body:expr,
        repr: |$r_self:ident| $r_body:expr,
    ) => {
        $(#[doc = $doc])+
        #[pyo3_stub_gen::derive::gen_stub_pyclass]
        #[pyclass(frozen, module = "hier_config._hier_config_rust", name = $py_name)]
        #[derive(Debug, Clone)]
        pub struct $ty {
            pub(crate) neutral: Arc<NeutralConfig>,
        }

        $(
            impl $ty {
                fn domain(&self) -> PyResult<&$dom_ty> {
                    let $self_dom = self;
                    $dom_expr
                }
            }
        )?

        #[pyo3_stub_gen::derive::gen_stub_pymethods]
        #[pymethods]
        impl $ty {
            $(
                #[getter]
                #[gen_stub(override_return_type(type_repr=$g_stub, imports=()))]
                fn $g_name(&self) -> $g_ret {
                    let $g_self = self;
                    $g_body
                }
            )*

            $(#[doc = $to_dict_doc])?
            #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
            fn to_dict(&self, $td_py: Python<'_>) -> PyResult<Py<PyAny>> {
                let $td_self = self;
                $td_body
            }

            #[gen_stub(override_return_type(type_repr="object", imports=()))]
            fn __getitem__(&self, $gi_py: Python<'_>, $gi_key: &str) -> PyResult<Py<PyAny>> {
                let $gi_self = self;
                $gi_body
            }

            $(
                #[pyo3(signature = (key, default = None))]
                #[gen_stub(override_return_type(type_repr="object", imports=()))]
                fn get(
                    &self,
                    py: Python<'_>,
                    key: &str,
                    #[gen_stub(override_type(type_repr="object", imports=()))]
                    default: Option<Py<PyAny>>,
                ) -> Py<PyAny> {
                    match self.__getitem__(py, key) {
                        Ok(v) => v,
                        Err(_) => default.unwrap_or_else(|| py.None()),
                    }
                }

                #[gen_stub(override_return_type(type_repr="bool", imports=()))]
                fn __contains__(&self, $c_key: &str) -> bool {
                    let $c_self = self;
                    $c_body
                }
            )?

            #[gen_stub(override_return_type(type_repr="bool", imports=()))]
            fn __eq__(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr="object", imports=()))]
                other: &Bound<'_, PyAny>,
            ) -> PyResult<bool> {
                eq_or_dict::<Self>(
                    py,
                    other,
                    |$eq_b| {
                        let $eq_a = self;
                        Ok($eq_body)
                    },
                    || self.to_dict(py),
                )
            }

            #[gen_stub(override_return_type(type_repr="str", imports=()))]
            fn __repr__(&self) -> String {
                let $r_self = self;
                $r_body
            }
        }
    };
}

/// Generates a frozen single-entity view backed by `Arc<NeutralConfig>` plus key/index field(s).
macro_rules! define_item_view {
    (
        $(#[doc = $doc:literal])+
        struct $ty:ident ($py_name:literal) { $($field:ident : $fty:ty),+ $(,)? },
        lookup: fn $lookup_fn:ident(&self) -> PyResult<&$item_ty:ty> = |$l_self:ident| $l_body:expr,
        getters: {
            $($g_name:ident : $g_stub:literal -> $g_ret:ty = |$g_self:ident| $g_body:expr;)*
        },
        $(len: |$len_self:ident| $len_body:expr,)?
        $(to_dict_doc: $to_dict_doc:literal,)?
        $(getitem_from_dict: $gi_flag:ident,)?
        $(eq: |$eq_a:ident, $eq_b:ident| $eq_body:expr,)?
        repr: |$r_self:ident| $r_body:expr,
    ) => {
        $(#[doc = $doc])+
        #[pyo3_stub_gen::derive::gen_stub_pyclass]
        #[pyclass(frozen, module = "hier_config._hier_config_rust", name = $py_name)]
        #[derive(Debug, Clone)]
        pub struct $ty {
            pub(crate) neutral: Arc<NeutralConfig>,
            $(pub(crate) $field: $fty,)+
        }

        impl $ty {
            fn $lookup_fn(&self) -> PyResult<&$item_ty> {
                let $l_self = self;
                $l_body
            }
        }

        #[pyo3_stub_gen::derive::gen_stub_pymethods]
        #[pymethods]
        impl $ty {
            $(
                #[getter]
                #[gen_stub(override_return_type(type_repr=$g_stub, imports=()))]
                fn $g_name(&self) -> $g_ret {
                    let $g_self = self;
                    $g_body
                }
            )*

            $(
                #[gen_stub(override_return_type(type_repr="int", imports=()))]
                fn __len__(&self) -> PyResult<usize> {
                    let $len_self = self;
                    $len_body
                }
            )?

            $(#[doc = $to_dict_doc])?
            #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
            fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
                serialize_to_py(py, self.$lookup_fn()?)
            }

            $(
                #[gen_stub(override_return_type(type_repr="object", imports=()))]
                fn __getitem__(&self, py: Python<'_>, $gi_flag: &str) -> PyResult<Py<PyAny>> {
                    dict_get_item(py, self.to_dict(py)?, $gi_flag)
                }
            )?

            $(
                #[gen_stub(override_return_type(type_repr="bool", imports=()))]
                fn __eq__(
                    &self,
                    py: Python<'_>,
                    #[gen_stub(override_type(type_repr="object", imports=()))]
                    other: &Bound<'_, PyAny>,
                ) -> PyResult<bool> {
                    eq_or_dict::<Self>(
                        py,
                        other,
                        |$eq_b| {
                            let $eq_a = self;
                            $eq_body
                        },
                        || self.to_dict(py),
                    )
                }
            )?

            #[gen_stub(override_return_type(type_repr="str", imports=()))]
            fn __repr__(&self) -> String {
                let $r_self = self;
                $r_body
            }
        }
    };
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.system`.
    struct PySystemView ("SystemView"),
    getters: {
        hostname: "str | None" -> Option<String> = |this| this.neutral.system.hostname.clone();
        device_role: "str | None" -> Option<String> = |this| {
            this.neutral.system.device_role.and_then(|role| {
                serde_json::to_value(role)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
            })
        };
        ip_forwarding: "bool | None" -> Option<bool> = |this| this.neutral.system.ip_forwarding;
    },
    to_dict_doc: "Materializes this system identity domain as a plain Python `dict`.",
    to_dict: |this, py| serialize_to_py(py, &this.neutral.system),
    getitem: |this, py, key| match key {
        "hostname" => match &this.neutral.system.hostname {
            Some(h) => Ok(h.into_pyobject(py)?.into_any().unbind()),
            None => Err(PyKeyError::new_err(key.to_string())),
        },
        "device_role" => match this.device_role() {
            Some(r) => Ok(r.into_pyobject(py)?.into_any().unbind()),
            None => Err(PyKeyError::new_err(key.to_string())),
        },
        "ip_forwarding" => match this.neutral.system.ip_forwarding {
            Some(b) => Ok(b.into_pyobject(py)?.to_owned().into_any().unbind()),
            None => Err(PyKeyError::new_err(key.to_string())),
        },
        _ => Err(PyKeyError::new_err(key.to_string())),
    },
    contains: |this, key| match key {
        "hostname" => this.neutral.system.hostname.is_some(),
        "device_role" => this.neutral.system.device_role.is_some(),
        "ip_forwarding" => this.neutral.system.ip_forwarding.is_some(),
        _ => false,
    },
    eq: |a, b| a.neutral.system == b.neutral.system,
    repr: |this| format!(
        "SystemView(hostname={:?}, device_role={:?})",
        this.neutral.system.hostname, this.neutral.system.device_role
    ),
}

define_item_view! {
    /// Frozen O(1) view over a single `NeutralVrf` entry.
    struct PyVrfView ("VrfView") { name: String },
    lookup: fn vrf(&self) -> PyResult<&NeutralVrf> = |this| {
        this.neutral
            .vrfs
            .get(&this.name)
            .ok_or_else(|| PyKeyError::new_err(this.name.clone()))
    },
    getters: {
        name: "str" -> String = |this| this.name.clone();
        description: "str | None" -> PyResult<Option<String>> = |this| Ok(this.vrf()?.description.clone());
        route_distinguisher: "str | None" -> PyResult<Option<String>> = |this| Ok(this.vrf()?.route_distinguisher.clone());
        import_route_targets: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.vrf()?.import_route_targets.iter().cloned().collect());
        export_route_targets: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.vrf()?.export_route_targets.iter().cloned().collect());
        max_ecmp_paths: "int | None" -> PyResult<Option<u32>> = |this| Ok(this.vrf()?.max_ecmp_paths);
        ipv4_routing: "bool | None" -> PyResult<Option<bool>> = |this| Ok(this.vrf()?.ipv4_routing);
        ipv6_routing: "bool | None" -> PyResult<Option<bool>> = |this| Ok(this.vrf()?.ipv6_routing);
    },
    to_dict_doc: "Materializes this VRF as a plain Python `dict`.",
    getitem_from_dict: key,
    eq: |a, b| Ok(a.vrf()? == b.vrf()?),
    repr: |this| format!("VrfView(name={:?})", this.name),
}

define_str_map_view! {
    /// Frozen O(1) mapping view over `NeutralConfig.vrfs`.
    struct PyVrfsView ("VrfsView"),
    item: PyVrfView ("VrfView"),
    get_or_obj: "VrfView | object",
    list_items: "list[tuple[str, VrfView]]",
    list_vals: "list[VrfView]",
    param: key,
    iter_ret: "collections.abc.Iterator[str]",
    iter_imports: ("collections.abc"),
    to_dict_doc: "Materializes all VRFs as a plain Python `dict[str, dict[str, object]]`.",
    map: |this| Some(&this.neutral.vrfs),
    missing_err: |k| k.to_string(),
}

define_item_view! {
    /// Frozen O(1) view over a single `InterfaceConfig` entry.
    struct PyInterfaceView ("InterfaceView") { name: String },
    lookup: fn iface(&self) -> PyResult<&InterfaceConfig> = |this| {
        this.neutral
            .interfaces
            .get(&this.name)
            .ok_or_else(|| PyKeyError::new_err(this.name.clone()))
    },
    getters: {
        name: "str" -> String = |this| this.name.clone();
        description: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.description().map(str::to_owned));
        enabled: "bool | None" -> PyResult<Option<bool>> = |this| Ok(this.iface()?.enabled);
        is_enabled: "bool" -> PyResult<bool> = |this| Ok(this.iface()?.is_enabled());
        mtu: "int | None" -> PyResult<Option<u32>> = |this| Ok(this.iface()?.mtu);
        bandwidth_kbps: "int | None" -> PyResult<Option<u64>> = |this| Ok(this.iface()?.bandwidth_kbps);
        bundle_id: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.bundle_id().map(str::to_owned));
        vrf: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.vrf().map(str::to_owned));
        ipv4_addresses: "list[str]" -> PyResult<Vec<String>> = |this| {
            Ok(this.iface()?.ipv4_addresses().iter().map(ToString::to_string).collect())
        };
        ipv6_addresses: "list[str]" -> PyResult<Vec<String>> = |this| {
            Ok(this.iface()?.ipv6_addresses().iter().map(ToString::to_string).collect())
        };
        switchport_mode: "str | None" -> PyResult<Option<&'static str>> = |this| {
            Ok(this.iface()?.switchport_mode().map(switchport_mode_str))
        };
        access_vlan: "int | None" -> PyResult<Option<u16>> = |this| Ok(this.iface()?.access_vlan());
        native_vlan: "int | None" -> PyResult<Option<u16>> = |this| Ok(this.iface()?.native_vlan());
        allowed_vlans: "list[int]" -> PyResult<Vec<u16>> = |this| {
            Ok(this.iface()?.allowed_vlans().map_or_default(|vs| vs.iter().collect()))
        };
        ingress_ipv4_acl: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.ingress_ipv4_acl().map(str::to_owned));
        egress_ipv4_acl: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.egress_ipv4_acl().map(str::to_owned));
        ingress_ipv6_acl: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.ingress_ipv6_acl().map(str::to_owned));
        egress_ipv6_acl: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.egress_ipv6_acl().map(str::to_owned));
        pbr_policy: "str | None" -> PyResult<Option<String>> = |this| Ok(this.iface()?.pbr_policy().map(str::to_owned));
    },
    to_dict_doc: "Materializes this interface as a plain Python `dict`.",
    getitem_from_dict: key,
    eq: |a, b| Ok(a.iface()? == b.iface()?),
    repr: |this| format!("InterfaceView(name={:?})", this.name),
}

define_str_map_view! {
    /// Frozen O(1) mapping view over `NeutralConfig.interfaces`.
    struct PyInterfacesView ("InterfacesView"),
    item: PyInterfaceView ("InterfaceView"),
    get_or_obj: "InterfaceView | object",
    list_items: "list[tuple[str, InterfaceView]]",
    list_vals: "list[InterfaceView]",
    param: key,
    iter_ret: "collections.abc.Iterator[str]",
    iter_imports: ("collections.abc"),
    to_dict_doc: "Materializes all interfaces as a plain Python `dict[str, dict[str, object]]`.",
    map: |this| Some(&this.neutral.interfaces),
    missing_err: |k| k.to_string(),
}

define_item_view! {
    /// Frozen O(1) view over a single `BgpProcess` entry.
    struct PyBgpProcessView ("BgpProcessView") { index: usize },
    lookup: fn process(&self) -> PyResult<&BgpProcess> = |this| {
        this.neutral
            .routing
            .bgp_processes
            .get(this.index)
            .ok_or_else(|| PyIndexError::new_err(format!("BGP process index {} out of range", this.index)))
    },
    getters: {
        local_as: "int" -> PyResult<u32> = |this| Ok(this.process()?.local_as);
        vrf: "str" -> PyResult<String> = |this| Ok(this.process()?.vrf.clone());
        router_id: "str | None" -> PyResult<Option<String>> = |this| Ok(this.process()?.router_id.map(|ip| ip.to_string()));
        maximum_paths: "int | None" -> PyResult<Option<u32>> = |this| Ok(this.process()?.maximum_paths);
        multipath_relax: "bool" -> PyResult<bool> = |this| Ok(this.process()?.multipath_relax);
        neighbor_ips: "list[str]" -> PyResult<Vec<String>> = |this| {
            Ok(this.process()?.neighbors.keys().map(ToString::to_string).collect())
        };
        networks: "list[str]" -> PyResult<Vec<String>> = |this| {
            Ok(this.process()?.networks.iter().map(ToString::to_string).collect())
        };
    },
    repr: |this| this.process().map_or_else(
        |_| format!("BgpProcessView(index={})", this.index),
        |p| format!("BgpProcessView(vrf={:?}, local_as={})", p.vrf, p.local_as),
    ),
}

define_item_view! {
    /// Frozen O(1) view over a single `OspfProcess` entry.
    struct PyOspfProcessView ("OspfProcessView") { index: usize },
    lookup: fn process(&self) -> PyResult<&OspfProcess> = |this| {
        this.neutral
            .routing
            .ospf_processes
            .get(this.index)
            .ok_or_else(|| PyIndexError::new_err(format!("OSPF process index {} out of range", this.index)))
    },
    getters: {
        process_id: "str" -> PyResult<String> = |this| Ok(this.process()?.process_id.clone());
        vrf: "str" -> PyResult<String> = |this| Ok(this.process()?.vrf.clone());
        router_id: "str | None" -> PyResult<Option<String>> = |this| Ok(this.process()?.router_id.map(|ip| ip.to_string()));
        passive_default: "bool" -> PyResult<bool> = |this| Ok(this.process()?.passive_interface_default);
        passive_interfaces: "list[str]" -> PyResult<Vec<String>> = |this| {
            Ok(this.process()?.passive_interfaces.iter().cloned().collect())
        };
    },
    repr: |this| this.process().map_or_else(
        |_| format!("OspfProcessView(index={})", this.index),
        |p| format!("OspfProcessView(vrf={:?}, process_id={:?})", p.vrf, p.process_id),
    ),
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.routing`.
    struct PyRoutingView ("RoutingView"),
    getters: {
        bgp_processes: "list[BgpProcessView]" -> Vec<PyBgpProcessView> = |this| {
            (0..this.neutral.routing.bgp_processes.len())
                .map(|index| PyBgpProcessView { neutral: Arc::clone(&this.neutral), index })
                .collect()
        };
        ospf_processes: "list[OspfProcessView]" -> Vec<PyOspfProcessView> = |this| {
            (0..this.neutral.routing.ospf_processes.len())
                .map(|index| PyOspfProcessView { neutral: Arc::clone(&this.neutral), index })
                .collect()
        };
        static_route_count: "int" -> usize = |this| this.neutral.routing.static_routes.len();
        has_multicast: "bool" -> bool = |this| this.neutral.routing.multicast.is_some();
    },
    to_dict_doc: "Materializes the entire routing domain as a plain Python `dict`.",
    to_dict: |this, py| serialize_to_py(py, this.neutral.routing.as_ref()),
    getitem: |this, py, key| dict_get_item(py, this.to_dict(py)?, key),
    eq: |a, b| a.neutral.routing == b.neutral.routing,
    repr: |this| format!(
        "RoutingView(bgp={}, ospf={}, static_routes={})",
        this.neutral.routing.bgp_processes.len(),
        this.neutral.routing.ospf_processes.len(),
        this.neutral.routing.static_routes.len(),
    ),
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.policy` (`PolicyCatalog`).
    struct PyPolicyView ("PolicyView"),
    getters: {
        prefix_list_names: "list[str]" -> Vec<String> = |this| this.neutral.policy.prefix_lists.keys().map(ToString::to_string).collect();
        community_list_names: "list[str]" -> Vec<String> = |this| this.neutral.policy.community_lists.keys().map(ToString::to_string).collect();
        as_path_list_names: "list[str]" -> Vec<String> = |this| this.neutral.policy.as_path_lists.keys().map(ToString::to_string).collect();
        route_policy_names: "list[str]" -> Vec<String> = |this| this.neutral.policy.route_policies.keys().map(ToString::to_string).collect();
        route_condition_names: "list[str]" -> Vec<String> = |this| this.neutral.policy.route_conditions.keys().map(ToString::to_string).collect();
        route_policies: "RoutePoliciesView" -> PyRoutePoliciesView = |this| PyRoutePoliciesView { neutral: Arc::clone(&this.neutral) };
        prefix_lists: "PrefixListsView" -> PyPrefixListsView = |this| PyPrefixListsView { neutral: Arc::clone(&this.neutral) };
    },
    to_dict: |this, py| serialize_to_py(py, this.neutral.policy.as_ref()),
    getitem: |this, py, key| match key {
        "route_policies" => Ok(Py::new(py, this.route_policies())?.into_any()),
        "prefix_lists" => Ok(Py::new(py, this.prefix_lists())?.into_any()),
        _ => dict_get_item(py, this.to_dict(py)?, key),
    },
    contains: |this, key| {
        let c = this.neutral.policy.as_ref();
        match key {
            "prefix_lists" => !c.prefix_lists.is_empty(),
            "community_lists" => !c.community_lists.is_empty(),
            "as_path_lists" => !c.as_path_lists.is_empty(),
            "route_policies" => !c.route_policies.is_empty(),
            "route_conditions" => !c.route_conditions.is_empty(),
            _ => false,
        }
    },
    eq: |a, b| a.neutral.policy == b.neutral.policy,
    repr: |this| {
        let c = this.neutral.policy.as_ref();
        format!(
            "PolicyView(prefix_lists={}, route_policies={}, community_lists={})",
            c.prefix_lists.len(),
            c.route_policies.len(),
            c.community_lists.len(),
        )
    },
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.switching` (`SwitchingConfig`).
    struct PySwitchingView ("SwitchingView"),
    domain: SwitchingConfig = |this| {
        this.neutral
            .switching
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("switching domain is not configured"))
    },
    getters: {
        vlan_ids: "list[int]" -> PyResult<Vec<u16>> = |this| Ok(this.domain()?.vlans.keys().copied().collect());
        has_stp: "bool" -> PyResult<bool> = |this| Ok(this.domain()?.stp.is_some());
        has_mlag: "bool" -> PyResult<bool> = |this| Ok(this.domain()?.mlag.is_some());
        transparent_bridge_count: "int" -> PyResult<usize> = |this| Ok(this.domain()?.transparent_bridges.len());
        vlans: "VlansView" -> PyResult<PyVlansView> = |this| {
            let _ = this.domain()?;
            Ok(PyVlansView { neutral: Arc::clone(&this.neutral) })
        };
    },
    to_dict: |this, py| serialize_to_py(py, this.domain()?),
    getitem: |this, py, key| {
        if key == "vlans" {
            return Ok(Py::new(py, this.vlans()?)?.into_any());
        }
        dict_get_item(py, this.to_dict(py)?, key)
    },
    contains: |this, key| this.domain().is_ok_and(|d| match key {
        "vlans" => !d.vlans.is_empty(),
        "stp" => d.stp.is_some(),
        "mlag" => d.mlag.is_some(),
        "transparent_bridges" => !d.transparent_bridges.is_empty(),
        _ => false,
    }),
    eq: |a, b| a.neutral.switching == b.neutral.switching,
    repr: |this| this.domain().map_or_else(
        |_| "SwitchingView(empty)".to_string(),
        |d| format!("SwitchingView(vlans={}, stp={}, mlag={})", d.vlans.len(), d.stp.is_some(), d.mlag.is_some()),
    ),
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.security` (`SecurityConfig`).
    struct PySecurityView ("SecurityView"),
    domain: SecurityConfig = |this| {
        this.neutral
            .security
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("security domain is not configured"))
    },
    getters: {
        ipv4_acl_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.ipv4_acls.keys().map(ToString::to_string).collect());
        ipv6_acl_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.ipv6_acls.keys().map(ToString::to_string).collect());
        security_zone_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.security_zones.keys().cloned().collect());
        nat_rule_count: "int" -> PyResult<usize> = |this| Ok(this.domain()?.nat_rules.len());
        zone_policy_count: "int" -> PyResult<usize> = |this| Ok(this.domain()?.zone_policies.len());
        ipv4_acls: "AclsView" -> PyResult<PyAclsView> = |this| {
            let _ = this.domain()?;
            Ok(PyAclsView { neutral: Arc::clone(&this.neutral), is_ipv6: false })
        };
        ipv6_acls: "AclsView" -> PyResult<PyAclsView> = |this| {
            let _ = this.domain()?;
            Ok(PyAclsView { neutral: Arc::clone(&this.neutral), is_ipv6: true })
        };
    },
    to_dict: |this, py| serialize_to_py(py, this.domain()?),
    getitem: |this, py, key| match key {
        "ipv4_acls" => Ok(Py::new(py, this.ipv4_acls()?)?.into_any()),
        "ipv6_acls" => Ok(Py::new(py, this.ipv6_acls()?)?.into_any()),
        _ => dict_get_item(py, this.to_dict(py)?, key),
    },
    contains: |this, key| this.domain().is_ok_and(|d| match key {
        "ipv4_acls" => !d.ipv4_acls.is_empty(),
        "ipv6_acls" => !d.ipv6_acls.is_empty(),
        "network_object_groups" => !d.network_object_groups.is_empty(),
        "service_object_groups" => !d.service_object_groups.is_empty(),
        "nat_pools" => !d.nat_pools.is_empty(),
        "nat_rules" => !d.nat_rules.is_empty(),
        "security_zones" => !d.security_zones.is_empty(),
        "zone_policies" => !d.zone_policies.is_empty(),
        _ => false,
    }),
    eq: |a, b| a.neutral.security == b.neutral.security,
    repr: |this| this.domain().map_or_else(
        |_| "SecurityView(empty)".to_string(),
        |d| format!("SecurityView(ipv4_acls={}, ipv6_acls={}, zones={})", d.ipv4_acls.len(), d.ipv6_acls.len(), d.security_zones.len()),
    ),
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.overlays` (`OverlayTeConfig`).
    struct PyOverlaysView ("OverlaysView"),
    domain: OverlayTeConfig = |this| {
        this.neutral
            .overlays
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("overlays domain is not configured"))
    },
    getters: {
        vxlan_vni_ids: "list[int]" -> PyResult<Vec<u32>> = |this| Ok(this.domain()?.vxlan_vnis.keys().copied().collect());
        has_mpls: "bool" -> PyResult<bool> = |this| Ok(this.domain()?.mpls.is_some());
        has_srv6: "bool" -> PyResult<bool> = |this| Ok(this.domain()?.srv6.is_some());
        has_sdwan_overlay: "bool" -> PyResult<bool> = |this| Ok(this.domain()?.sdwan_overlay.is_some());
        pbr_policy_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.pbr_policies.keys().cloned().collect());
    },
    to_dict: |this, py| serialize_to_py(py, this.domain()?),
    getitem: |this, py, key| dict_get_item(py, this.to_dict(py)?, key),
    contains: |this, key| this.domain().is_ok_and(|d| match key {
        "vxlan_vnis" => !d.vxlan_vnis.is_empty(),
        "local_evpn_type2_routes" => !d.local_evpn_type2_routes.is_empty(),
        "mpls" => d.mpls.is_some(),
        "srv6" => d.srv6.is_some(),
        "sdwan_overlay" => d.sdwan_overlay.is_some(),
        "pbr_policies" => !d.pbr_policies.is_empty(),
        _ => false,
    }),
    eq: |a, b| a.neutral.overlays == b.neutral.overlays,
    repr: |this| this.domain().map_or_else(
        |_| "OverlaysView(empty)".to_string(),
        |d| format!("OverlaysView(vxlan_vnis={}, mpls={}, srv6={})", d.vxlan_vnis.len(), d.mpls.is_some(), d.srv6.is_some()),
    ),
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.services` (`ServiceConfig`).
    struct PyServicesView ("ServicesView"),
    domain: ServiceConfig = |this| {
        this.neutral
            .services
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("services domain is not configured"))
    },
    getters: {
        lb_pool_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.lb_pools.keys().cloned().collect());
        virtual_server_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.virtual_servers.keys().cloned().collect());
        qos_class_map_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.qos_class_maps.keys().cloned().collect());
        qos_policy_map_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.qos_policy_maps.keys().cloned().collect());
        qos_policy_maps: "QosPolicyMapsView" -> PyResult<PyQosPolicyMapsView> = |this| {
            let _ = this.domain()?;
            Ok(PyQosPolicyMapsView { neutral: Arc::clone(&this.neutral) })
        };
        nac_global_enabled: "bool" -> PyResult<bool> = |this| Ok(this.domain()?.nac_global_enabled);
        nac_user_role_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.nac_user_roles.keys().cloned().collect());
    },
    to_dict: |this, py| serialize_to_py(py, this.domain()?),
    getitem: |this, py, key| {
        if key == "qos_policy_maps" {
            return Ok(Py::new(py, this.qos_policy_maps()?)?.into_any());
        }
        dict_get_item(py, this.to_dict(py)?, key)
    },
    contains: |this, key| this.domain().is_ok_and(|d| match key {
        "lb_pools" => !d.lb_pools.is_empty(),
        "virtual_servers" => !d.virtual_servers.is_empty(),
        "qos_class_maps" => !d.qos_class_maps.is_empty(),
        "qos_policy_maps" => !d.qos_policy_maps.is_empty(),
        "nac_global_enabled" => d.nac_global_enabled,
        "nac_user_roles" => !d.nac_user_roles.is_empty(),
        _ => false,
    }),
    eq: |a, b| a.neutral.services == b.neutral.services,
    repr: |this| this.domain().map_or_else(
        |_| "ServicesView(empty)".to_string(),
        |d| format!("ServicesView(lb_pools={}, virtual_servers={}, qos_class_maps={})", d.lb_pools.len(), d.virtual_servers.len(), d.qos_class_maps.len()),
    ),
}

define_domain_view! {
    /// Frozen O(1) view over `NeutralConfig.management` (`ManagementConfig`).
    struct PyManagementView ("ManagementView"),
    domain: ManagementConfig = |this| {
        this.neutral
            .management
            .as_deref()
            .ok_or_else(|| PyKeyError::new_err("management domain is not configured"))
    },
    getters: {
        domain_name: "str | None" -> PyResult<Option<String>> = |this| Ok(this.domain()?.identity.domain_name.clone());
        timezone: "str | None" -> PyResult<Option<String>> = |this| Ok(this.domain()?.identity.timezone.clone());
        ntp_server_count: "int" -> PyResult<usize> = |this| Ok(this.domain()?.time_and_naming.ntp_servers.len());
        dns_server_count: "int" -> PyResult<usize> = |this| Ok(this.domain()?.time_and_naming.dns_servers.len());
        local_user_names: "list[str]" -> PyResult<Vec<String>> = |this| Ok(this.domain()?.aaa.local_users.keys().cloned().collect());
        syslog_host_count: "int" -> PyResult<usize> = |this| Ok(this.domain()?.observability.syslog_hosts.len());
        has_ssh: "bool" -> PyResult<bool> = |this| Ok(this.domain()?.access.ssh.is_some());
    },
    to_dict: |this, py| serialize_to_py(py, this.domain()?),
    getitem: |this, py, key| dict_get_item(py, this.to_dict(py)?, key),
    contains: |this, key| this.domain().is_ok_and(|d| match key {
        "identity" => d.identity != hier_config_ir::SystemIdentityConfig::default(),
        "time_and_naming" => d.time_and_naming != hier_config_ir::TimeAndNamingConfig::default(),
        "aaa" => d.aaa != hier_config_ir::AaaManagementConfig::default(),
        "access" => d.access != hier_config_ir::AccessServicesConfig::default(),
        "observability" => d.observability != hier_config_ir::ObservabilityConfig::default(),
        "copp" => d.copp != hier_config_ir::ControlPlanePolicingConfig::default(),
        _ => false,
    }),
    eq: |a, b| a.neutral.management == b.neutral.management,
    repr: |this| this.domain().map_or_else(
        |_| "ManagementView(empty)".to_string(),
        |d| format!("ManagementView(domain={:?}, ntp={}, users={})", d.identity.domain_name, d.time_and_naming.ntp_servers.len(), d.aaa.local_users.len()),
    ),
}

define_item_view! {
    /// Frozen O(1) view over a single `NeutralVlan`.
    struct PyVlanView ("VlanView") { vlan_id: u16 },
    lookup: fn vlan(&self) -> PyResult<&NeutralVlan> = |this| {
        this.neutral
            .switching
            .as_deref()
            .and_then(|s| s.vlans.get(&this.vlan_id))
            .ok_or_else(|| PyKeyError::new_err(format!("VLAN {} not found", this.vlan_id)))
    },
    getters: {
        id: "int" -> PyResult<u16> = |this| Ok(this.vlan()?.id);
        name: "str | None" -> PyResult<Option<String>> = |this| Ok(this.vlan()?.name.clone());
        active: "bool | None" -> PyResult<Option<bool>> = |this| Ok(this.vlan()?.active);
        is_active: "bool" -> PyResult<bool> = |this| Ok(this.vlan()?.is_active());
    },
    eq: |a, b| Ok(a.vlan().ok() == b.vlan().ok()),
    repr: |this| this.vlan().map_or_else(
        |_| format!("VlanView(id={})", this.vlan_id),
        |v| format!("VlanView(id={}, name={:?}, is_active={})", v.id, v.name, v.is_active()),
    ),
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
        iter_py_list(py, self.keys())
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
        eq_or_dict::<Self>(
            py,
            other,
            |o| Ok(self.vlans() == o.vlans()),
            || self.to_dict(py),
        )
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
        eq_or_dict::<Self>(
            py,
            other,
            |o| {
                if self.is_ipv6 != o.is_ipv6 {
                    return Ok(false);
                }
                let s1 = self.neutral.security.as_deref();
                let s2 = o.neutral.security.as_deref();
                Ok(if self.is_ipv6 {
                    s1.and_then(|s| s.ipv6_acls.get(&self.name))
                        == s2.and_then(|s| s.ipv6_acls.get(&o.name))
                } else {
                    s1.and_then(|s| s.ipv4_acls.get(&self.name))
                        == s2.and_then(|s| s.ipv4_acls.get(&o.name))
                })
            },
            || self.to_dict(py),
        )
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
                s.ipv6_acls.keys().map(ToString::to_string).collect()
            } else {
                s.ipv4_acls.keys().map(ToString::to_string).collect()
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
        iter_py_list(py, self.keys())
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
        eq_or_dict::<Self>(
            py,
            other,
            |o| {
                if self.is_ipv6 != o.is_ipv6 {
                    return Ok(false);
                }
                let s1 = self.neutral.security.as_deref();
                let s2 = o.neutral.security.as_deref();
                Ok(if self.is_ipv6 {
                    s1.map(|s| &s.ipv6_acls) == s2.map(|s| &s.ipv6_acls)
                } else {
                    s1.map(|s| &s.ipv4_acls) == s2.map(|s| &s.ipv4_acls)
                })
            },
            || self.to_dict(py),
        )
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        format!("AclsView(count={})", self.__len__())
    }
}

define_item_view! {
    /// Frozen O(1) view over a single `RoutePolicy`.
    struct PyRoutePolicyView ("RoutePolicyView") { name: String },
    lookup: fn policy(&self) -> PyResult<&RoutePolicy> = |this| {
        this.neutral
            .policy
            .route_policies
            .get(&this.name)
            .map(Arc::as_ref)
            .ok_or_else(|| PyKeyError::new_err(format!("route_policy '{}' not found", this.name)))
    },
    getters: {
        name: "str" -> String = |this| this.name.clone();
        statement_count: "int" -> PyResult<usize> = |this| Ok(this.policy()?.statements.len());
    },
    len: |this| this.statement_count(),
    eq: |a, b| Ok(a.policy().ok() == b.policy().ok()),
    repr: |this| format!("RoutePolicyView(name={:?}, statements={})", this.name, this.statement_count().unwrap_or(0)),
}

define_str_map_view! {
    /// Frozen O(1) mapping view over `PolicyCatalog.route_policies`.
    struct PyRoutePoliciesView ("RoutePoliciesView"),
    item: PyRoutePolicyView ("RoutePolicyView"),
    get_or_obj: "RoutePolicyView | object",
    list_items: "list[tuple[str, RoutePolicyView]]",
    list_vals: "list[RoutePolicyView]",
    param: name,
    iter_ret: "object",
    iter_imports: (),
    map: |this| Some(&this.neutral.policy.route_policies),
    missing_err: |k| format!("route_policy '{k}' not found"),
}

define_item_view! {
    /// Frozen O(1) view over a single `PrefixList`.
    struct PyPrefixListView ("PrefixListView") { name: String },
    lookup: fn prefix_list(&self) -> PyResult<&PrefixList> = |this| {
        this.neutral
            .policy
            .prefix_lists
            .get(&this.name)
            .map(Arc::as_ref)
            .ok_or_else(|| PyKeyError::new_err(format!("prefix_list '{}' not found", this.name)))
    },
    getters: {
        name: "str" -> String = |this| this.name.clone();
        entry_count: "int" -> PyResult<usize> = |this| Ok(this.prefix_list()?.entries.len());
    },
    len: |this| this.entry_count(),
    eq: |a, b| Ok(a.prefix_list().ok() == b.prefix_list().ok()),
    repr: |this| format!("PrefixListView(name={:?}, entries={})", this.name, this.entry_count().unwrap_or(0)),
}

define_str_map_view! {
    /// Frozen O(1) mapping view over `PolicyCatalog.prefix_lists`.
    struct PyPrefixListsView ("PrefixListsView"),
    item: PyPrefixListView ("PrefixListView"),
    get_or_obj: "PrefixListView | object",
    list_items: "list[tuple[str, PrefixListView]]",
    list_vals: "list[PrefixListView]",
    param: name,
    iter_ret: "object",
    iter_imports: (),
    map: |this| Some(&this.neutral.policy.prefix_lists),
    missing_err: |k| format!("prefix_list '{k}' not found"),
}

define_item_view! {
    /// Frozen O(1) view over a single `QosPolicyMap`.
    struct PyQosPolicyMapView ("QosPolicyMapView") { name: String },
    lookup: fn policy_map(&self) -> PyResult<&QosPolicyMap> = |this| {
        this.neutral
            .services
            .as_deref()
            .and_then(|s| s.qos_policy_maps.get(&this.name))
            .ok_or_else(|| PyKeyError::new_err(format!("qos_policy_map '{}' not found", this.name)))
    },
    getters: {
        name: "str" -> String = |this| this.name.clone();
        class_names: "list[str]" -> PyResult<Vec<String>> = |this| {
            Ok(this.policy_map()?.classes.iter().map(|c| c.class_name.clone()).collect())
        };
    },
    len: |this| Ok(this.policy_map()?.classes.len()),
    eq: |a, b| Ok(a.policy_map().ok() == b.policy_map().ok()),
    repr: |this| format!("QosPolicyMapView(name={:?}, classes={})", this.name, this.__len__().unwrap_or(0)),
}

define_str_map_view! {
    /// Frozen O(1) mapping view over `ServiceConfig.qos_policy_maps`.
    struct PyQosPolicyMapsView ("QosPolicyMapsView"),
    item: PyQosPolicyMapView ("QosPolicyMapView"),
    get_or_obj: "QosPolicyMapView | object",
    list_items: "list[tuple[str, QosPolicyMapView]]",
    list_vals: "list[QosPolicyMapView]",
    param: name,
    iter_ret: "object",
    iter_imports: (),
    map: |this| this.neutral.services.as_deref().map(|s| &s.qos_policy_maps),
    missing_err: |k| format!("qos_policy_map '{k}' not found"),
}
