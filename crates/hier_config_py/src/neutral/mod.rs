//! `PyO3` bindings for vendor-neutral configuration intent (`NeutralConfig`),
//! 3-ring box state (`DeviceConfig`), and cross-vendor semantic diffs (`SemanticDiff`).

pub(crate) mod config;
pub(crate) mod device;
pub(crate) mod diff;
pub(crate) mod views;

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_codecs::PlatformId;
use hier_config_core::Platform;
use hier_config_ir::{DeviceConfig, RenderMode};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString};
use serde_json::{Map, Number, Value};

pub(crate) use config::PyNeutralConfig;
pub(crate) use device::PyDeviceConfig;
pub(crate) use diff::{PySemanticDiff, PySemanticDiffEntry};
pub(crate) use views::{
    PyAclView, PyAclsView, PyBgpProcessView, PyInterfaceView, PyInterfacesView, PyManagementView,
    PyOspfProcessView, PyOverlaysView, PyPolicyView, PyPrefixListView, PyPrefixListsView,
    PyQosPolicyMapView, PyQosPolicyMapsView, PyRoutePoliciesView, PyRoutePolicyView, PyRoutingView,
    PySecurityView, PyServicesView, PySwitchingView, PySystemView, PyVlanView, PyVlansView,
    PyVrfView, PyVrfsView,
};

pub(crate) fn parse_platform_arg(platform_val: &Bound<'_, PyAny>) -> PyResult<Platform> {
    let raw = platform_val
        .getattr("value")
        .ok()
        .and_then(|val| val.extract::<String>().ok())
        .or_else(|| platform_val.extract::<String>().ok())
        .ok_or_else(|| PyTypeError::new_err("expected Platform enum or str for platform"))?;
    raw.parse::<Platform>()
        .map_err(|e| PyValueError::new_err(format!("unknown platform '{raw}': {e}")))
}

pub(crate) fn parse_platform_id_arg(platform_val: &Bound<'_, PyAny>) -> PyResult<PlatformId> {
    if let Ok(plat) = parse_platform_arg(platform_val) {
        return Ok(PlatformId::BuiltIn(plat));
    }
    platform_val
        .getattr("name")
        .ok()
        .and_then(|val| val.extract::<String>().ok())
        .or_else(|| platform_val.extract::<String>().ok())
        .map(|s| PlatformId::parse(&s))
        .ok_or_else(|| PyTypeError::new_err("expected Platform enum or str for platform"))
}

pub(crate) fn platform_to_py_enum(py: Python<'_>, platform: Platform) -> PyResult<Py<PyAny>> {
    let plat_str = match platform {
        Platform::AristaEos => "ARISTA_EOS",
        Platform::ArubaAoscx => "ARUBA_AOSCX",
        Platform::CiscoIos => "CISCO_IOS",
        Platform::CiscoNxos => "CISCO_NXOS",
        Platform::CiscoXr => "CISCO_XR",
        Platform::FortinetFortios => "FORTINET_FORTIOS",
        Platform::Generic => "GENERIC",
        Platform::HpComware5 => "HP_COMWARE5",
        Platform::HpProcurve => "HP_PROCURVE",
        Platform::HuaweiVrp => "HUAWEI_VRP",
        Platform::JuniperJunos => "JUNIPER_JUNOS",
        Platform::NokiaSrl => "NOKIA_SRL",
        Platform::RuckusFastiron => "RUCKUS_FASTIRON",
        Platform::Vyos => "VYOS",
    };
    let models = py.import("hier_config.models")?;
    let enum_member = models.getattr("Platform")?.getattr(plat_str)?;
    Ok(enum_member.into_any().unbind())
}

/// Converts a Python object (`dict`, `list`, `tuple`, `str`, `int`, `float`, `bool`, `None`)
/// directly into a `serde_json::Value` with path-qualified `ValueError` diagnostics.
pub(crate) fn py_any_to_json(obj: &Bound<'_, PyAny>, path: &str) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    if obj.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
        if let Ok(v) = obj.extract::<i64>() {
            return Ok(Value::Number(Number::from(v)));
        }
        if let Ok(v) = obj.extract::<u64>() {
            return Ok(Value::Number(Number::from(v)));
        }
        return Err(PyValueError::new_err(format!(
            "{path}: integer out of 64-bit range"
        )));
    }
    if obj.is_instance_of::<PyFloat>() {
        let f = obj.extract::<f64>()?;
        return Number::from_f64(f).map(Value::Number).ok_or_else(|| {
            PyValueError::new_err(format!("{path}: non-finite float value is not supported"))
        });
    }
    if obj.is_instance_of::<PyString>() {
        return Ok(Value::String(obj.extract::<String>()?));
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = Map::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let key = k.extract::<String>().map_err(|_| {
                PyValueError::new_err(format!("{path}: mapping keys must be strings"))
            })?;
            let child_path = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            map.insert(key, py_any_to_json(&v, &child_path)?);
        }
        return Ok(Value::Object(map));
    }
    if let Ok(list) = obj.cast::<PyList>() {
        let mut out = Vec::with_capacity(list.len());
        for (idx, item) in list.iter().enumerate() {
            let child_path = format!("{path}[{idx}]");
            out.push(py_any_to_json(&item, &child_path)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(seq) = obj.try_iter() {
        let mut out = Vec::new();
        for (idx, item) in seq.enumerate() {
            let bound = item?;
            let child_path = format!("{path}[{idx}]");
            out.push(py_any_to_json(&bound, &child_path)?);
        }
        return Ok(Value::Array(out));
    }
    let type_name = obj.get_type().name()?;
    Err(PyValueError::new_err(format!(
        "{path}: unsupported Python type '{type_name}' for NeutralConfig field"
    )))
}

/// Converts a `serde_json::Value` directly into native Python objects (`dict`, `list`, primitives).
pub(crate) fn json_to_py_any(py: Python<'_>, val: &Value) -> PyResult<Py<PyAny>> {
    match val {
        Value::Null => Ok(py.None()),
        Value::Bool(b) => Ok(b.into_pyobject(py)?.to_owned().into_any().unbind()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Ok(py.None())
            }
        }
        Value::String(s) => Ok(s.into_pyobject(py)?.into_any().unbind()),
        Value::Array(arr) => {
            let items = PyList::empty(py);
            for item in arr {
                items.append(json_to_py_any(py, item)?)?;
            }
            Ok(items.into_any().unbind())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_to_py_any(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

/// Shared translation helper used by both `PyNeutralConfig::translate_to` and `PyDeviceConfig::translate_to`.
pub(crate) fn translate_device_to_py_dict(
    py: Python<'_>,
    inner: Arc<DeviceConfig>,
    target_platform: &Bound<'_, PyAny>,
    interface_map: Option<BTreeMap<String, String>>,
    vrf_map: Option<BTreeMap<String, String>>,
    audit: bool,
) -> PyResult<Py<PyDict>> {
    let target = parse_platform_arg(target_platform)?;
    let mut spec = hier_config_codecs::MigrationSpec::new(target);
    if let Some(imap) = interface_map {
        spec.interface_map = imap;
    }
    if let Some(vmap) = vrf_map {
        spec.vrf_map = vmap;
    }
    let mode = if audit {
        RenderMode::AuditDropResidual
    } else {
        RenderMode::Strict
    };
    let translated = py
        .detach(move || hier_config_codecs::translate_device(&inner, &spec, mode))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;

    let out = PyDict::new(py);
    let rendered_text = translated
        .rendered
        .lines(translated.rendered.root, false)
        .join("\n");
    out.set_item("rendered_text", rendered_text)?;
    out.set_item("source_platform", translated.report.source_platform)?;
    out.set_item("target_platform", translated.report.target_platform)?;
    out.set_item("interface_renames", translated.report.interface_renames)?;
    out.set_item("vrf_renames", translated.report.vrf_renames)?;
    let map_entries = |entries: &[hier_config_codecs::TranslationDispositionEntry]| -> Vec<String> {
        entries
            .iter()
            .map(|e| format!("{}:{}={} ({})", e.category, e.key, e.value, e.detail))
            .collect()
    };
    out.set_item(
        "mapped_equivalents",
        map_entries(&translated.report.mapped_equivalents),
    )?;
    out.set_item("safe_drops", map_entries(&translated.report.safe_drops))?;
    out.set_item(
        "manual_reviews",
        map_entries(&translated.report.manual_reviews),
    )?;
    out.set_item(
        "dropped_residual_lines",
        translated.report.dropped_residual_lines,
    )?;
    Ok(out.unbind())
}
