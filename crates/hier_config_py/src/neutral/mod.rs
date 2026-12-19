//! `PyO3` bindings for vendor-neutral configuration intent (`NeutralConfig`),
//! 3-ring box state (`DeviceConfig`), and cross-vendor semantic diffs (`SemanticDiff`).

pub(crate) mod config;
pub(crate) mod device;
pub(crate) mod diff;

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_codecs::PlatformId;
use hier_config_core::Platform;
use hier_config_ir::{
    DeviceConfig, LowerError, LoweringMode, LoweringOptions, NeutralConfig, RenderMode,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyString};
use serde_json::{Map, Number, Value};

use crate::base::PyHConfigBase;
use crate::errors::{lower_err_to_py, render_err_to_py};
use crate::root::{PyHConfig, create_py_hconfig};
use crate::tree::PyRwLockExt;

pub(crate) use config::PyNeutralConfig;
pub(crate) use device::PyDeviceConfig;
pub(crate) use diff::{PySemanticDiff, PySemanticDiffEntry};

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

pub(crate) const fn lowering_opts(active_only: bool) -> LoweringOptions {
    LoweringOptions {
        mode: if active_only {
            LoweringMode::ActiveOnly
        } else {
            LoweringMode::Full
        },
        retain_provenance: false,
    }
}

pub(crate) const fn render_mode(strict: bool) -> RenderMode {
    if strict {
        RenderMode::Strict
    } else {
        RenderMode::AuditDropResidual
    }
}

pub(crate) fn device_from_text_py(
    py: Python<'_>,
    platform: &Bound<'_, PyAny>,
    text: &str,
    retain_residual: bool,
    active_only: bool,
) -> PyResult<Arc<DeviceConfig>> {
    let platform_id = parse_platform_id_arg(platform)?;
    let owned = text.to_owned();
    let opts = lowering_opts(active_only);
    let mut device = py
        .detach(move || hier_config_codecs::device_from_text(platform_id, &owned, opts))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    if !retain_residual && let Some(plat) = device.residual.source_platform {
        device.residual = hier_config_ir::ResidualConfig::empty_for_platform(plat);
    }
    Ok(Arc::new(device))
}

pub(crate) fn device_from_hconfig_py(
    py: Python<'_>,
    hconfig: &Bound<'_, PyAny>,
    retain_residual: bool,
    active_only: bool,
) -> PyResult<Arc<DeviceConfig>> {
    let hconfig_ref = hconfig.extract::<PyRef<'_, PyHConfig>>()?;
    let base: &PyHConfigBase = hconfig_ref.as_ref();
    base.tree.sync_rules(py)?;
    let shared = Arc::clone(&base.tree);
    let opts = lowering_opts(active_only);
    let device = py.detach(move || {
        let tree = shared.tree.read_py()?;
        let platform = tree.driver.platform;
        let codec = hier_config_codecs::codec_for_platform(platform)
            .ok_or_else(|| lower_err_to_py(LowerError::UnsupportedPlatform(platform)))?;
        if retain_residual {
            hier_config_ir::lower_tree_with_codec_opts(&tree, codec, opts).map_err(lower_err_to_py)
        } else {
            hier_config_ir::lower_tree_model_only_ref_with_codec_opts(&tree, codec, opts)
                .map_err(lower_err_to_py)
        }
    })?;
    Ok(Arc::new(device))
}

pub(crate) fn device_from_json_py(py: Python<'_>, json_str: &str) -> PyResult<Arc<DeviceConfig>> {
    let owned = json_str.to_owned();
    let device = py
        .detach(move || {
            serde_json::from_str::<DeviceConfig>(&owned).or_else(|_| {
                serde_json::from_str::<NeutralConfig>(&owned).map(DeviceConfig::from_model)
            })
        })
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    Ok(Arc::new(device))
}

pub(crate) fn device_to_hconfig_py(
    py: Python<'_>,
    inner: Arc<DeviceConfig>,
    platform: &Bound<'_, PyAny>,
    strict: bool,
) -> PyResult<Py<PyHConfig>> {
    let target = parse_platform_arg(platform)?;
    let mode = render_mode(strict);
    let output = py.detach(move || {
        hier_config_codecs::render_tree(&inner, target, mode).map_err(render_err_to_py)
    })?;
    let driver_obj = PyHConfig::get_default_driver(py, target)?;
    create_py_hconfig(py, output.tree, target, driver_obj)
}

pub(crate) fn device_to_hconfig_with_audit_py(
    py: Python<'_>,
    inner: Arc<DeviceConfig>,
    platform: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyHConfig>, Option<Py<PyHConfig>>)> {
    let target = parse_platform_arg(platform)?;
    let output = py.detach(move || {
        hier_config_codecs::render_tree(&inner, target, RenderMode::AuditDropResidual)
            .map_err(render_err_to_py)
    })?;
    let target_driver = PyHConfig::get_default_driver(py, target)?;
    let target_hconfig = create_py_hconfig(py, output.tree, target, target_driver)?;
    let dropped = match output.dropped_residual {
        Some(res_tree) => {
            let res_platform = res_tree.driver.platform;
            let res_driver = PyHConfig::get_default_driver(py, res_platform)?;
            Some(create_py_hconfig(py, res_tree, res_platform, res_driver)?)
        }
        None => None,
    };
    Ok((target_hconfig, dropped))
}

pub(crate) fn device_to_text_py(
    py: Python<'_>,
    inner: Arc<DeviceConfig>,
    platform: &Bound<'_, PyAny>,
    strict: bool,
) -> PyResult<String> {
    let platform_id = parse_platform_id_arg(platform)?;
    let mode = render_mode(strict);
    py.detach(move || hier_config_codecs::device_to_text(&inner, platform_id, mode))
        .map_err(|err| PyValueError::new_err(err.to_string()))
}

pub(crate) fn device_to_json_py(
    py: Python<'_>,
    inner: Arc<DeviceConfig>,
    include_secrets: bool,
) -> PyResult<String> {
    py.detach(move || {
        inner
            .to_json(include_secrets)
            .map_err(|err| PyValueError::new_err(err.to_string()))
    })
}

pub(crate) fn device_residual_config_py(
    py: Python<'_>,
    inner: &DeviceConfig,
) -> PyResult<Py<PyHConfig>> {
    let res_tree = (*inner.residual.tree).clone();
    let res_platform = res_tree.driver.platform;
    let driver_obj = PyHConfig::get_default_driver(py, res_platform)?;
    create_py_hconfig(py, res_tree, res_platform, driver_obj)
}

pub(crate) fn device_source_platform_py(
    py: Python<'_>,
    inner: &DeviceConfig,
) -> PyResult<Option<Py<PyAny>>> {
    inner
        .residual
        .source_platform
        .map(|plat| platform_to_py_enum(py, plat))
        .transpose()
}

pub(crate) fn device_repr(type_name: &str, inner: &DeviceConfig) -> String {
    let host = inner.neutral.hostname();
    let platform = inner
        .residual
        .source_platform
        .as_ref()
        .map(Platform::as_str);
    format!(
        "{type_name}(hostname={host:?}, source_platform={platform:?}, has_residuals={})",
        !inner.residual.is_empty(),
    )
}

/// Generates a `#[gen_stub_pymethods] #[pymethods]` block for a `DeviceConfig`-backed
/// wrapper (`PyDeviceConfig` or `PyNeutralConfig`), sharing all common envelope methods
/// while preserving exact method ordering and per-class docstrings for `.pyi` stub identity.
macro_rules! impl_device_envelope_pymethods {
    (
        $ty:ty,
        py_name = $py_name:literal,
        before_from: { $($before_from:tt)* },
        from_text_doc: $(#[$ft_doc:meta])*,
        from_hconfig_doc: $(#[$fh_doc:meta])*,
        between_from_and_json: { $($between_from:tt)* },
        from_json_doc: $(#[$fj_doc:meta])*,
        before_render: { $($before_render:tt)* },
        to_hconfig_doc: $(#[$th_doc:meta])*,
        to_hconfig_with_audit_doc: $(#[$tha_doc:meta])*,
        to_text_doc: $(#[$tt_doc:meta])*,
        after_render_before_props: { $($after_render:tt)* },
        residual_config_doc: $(#[$rc_doc:meta])*,
        hostname_doc: $(#[$hn_doc:meta])*,
        after_props_before_json: { $($after_props:tt)* },
        to_json_doc: $(#[$tj_doc:meta])*,
        translate_to_doc: $(#[$tr_doc:meta])*,
        after_translate: { $($after_translate:tt)* },
    ) => {
        #[allow(
            trivial_casts,
            unsafe_op_in_unsafe_fn,
            clippy::ptr_as_ptr,
            clippy::borrow_as_ptr,
            clippy::ref_as_ptr
        )]
        const _: () = {
            #[pyo3_stub_gen::derive::gen_stub_pymethods]
            #[pymethods]
            impl $ty {
            $($before_from)*

            $(#[$ft_doc])*
            #[classmethod]
            #[pyo3(signature = (platform, text, *, retain_residual = true, active_only = false))]
            #[gen_stub(override_return_type(type_repr = $py_name, imports = ()))]
            fn from_text(
                cls: &Bound<'_, PyType>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                platform: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "str", imports = ()))] text: &str,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] retain_residual: bool,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] active_only: bool,
            ) -> PyResult<Self> {
                Ok(Self {
                    inner: $crate::neutral::device_from_text_py(
                        cls.py(),
                        platform,
                        text,
                        retain_residual,
                        active_only,
                    )?,
                })
            }

            $(#[$fh_doc])*
            #[classmethod]
            #[pyo3(signature = (hconfig, *, retain_residual = true, active_only = false))]
            #[gen_stub(override_return_type(type_repr = $py_name, imports = ()))]
            fn from_hconfig(
                cls: &Bound<'_, PyType>,
                #[gen_stub(override_type(type_repr = "HConfig", imports = ()))] hconfig: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] retain_residual: bool,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] active_only: bool,
            ) -> PyResult<Self> {
                Ok(Self {
                    inner: $crate::neutral::device_from_hconfig_py(
                        cls.py(),
                        hconfig,
                        retain_residual,
                        active_only,
                    )?,
                })
            }

            $($between_from)*

            $(#[$fj_doc])*
            #[classmethod]
            #[pyo3(signature = (json_str))]
            #[gen_stub(override_return_type(type_repr = $py_name, imports = ()))]
            fn from_json(
                cls: &Bound<'_, PyType>,
                #[gen_stub(override_type(type_repr = "str", imports = ()))] json_str: &str,
            ) -> PyResult<Self> {
                Ok(Self {
                    inner: $crate::neutral::device_from_json_py(cls.py(), json_str)?,
                })
            }

            $($before_render)*

            $(#[$th_doc])*
            #[pyo3(signature = (platform, *, strict = true))]
            #[gen_stub(override_return_type(type_repr = "HConfig", imports = ()))]
            fn to_hconfig(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                platform: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] strict: bool,
            ) -> PyResult<Py<crate::root::PyHConfig>> {
                $crate::neutral::device_to_hconfig_py(py, Arc::clone(&self.inner), platform, strict)
            }

            $(#[$tha_doc])*
            #[pyo3(signature = (platform))]
            #[gen_stub(override_return_type(type_repr = "tuple[HConfig, HConfig | None]", imports = ()))]
            fn to_hconfig_with_audit(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                platform: &Bound<'_, PyAny>,
            ) -> PyResult<(Py<crate::root::PyHConfig>, Option<Py<crate::root::PyHConfig>>)> {
                $crate::neutral::device_to_hconfig_with_audit_py(
                    py,
                    Arc::clone(&self.inner),
                    platform,
                )
            }

            $(#[$tt_doc])*
            #[pyo3(signature = (platform, *, strict = true))]
            #[gen_stub(override_return_type(type_repr = "str", imports = ()))]
            fn to_text(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                platform: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] strict: bool,
            ) -> PyResult<String> {
                $crate::neutral::device_to_text_py(py, Arc::clone(&self.inner), platform, strict)
            }

            $($after_render)*

            $(#[$rc_doc])*
            #[getter]
            #[gen_stub(override_return_type(type_repr = "HConfig", imports = ()))]
            fn residual_config(&self, py: Python<'_>) -> PyResult<Py<crate::root::PyHConfig>> {
                $crate::neutral::device_residual_config_py(py, &self.inner)
            }

            /// Whether any unmodeled vendor-specific residual commands are attached.
            #[getter]
            #[gen_stub(override_return_type(type_repr = "bool", imports = ()))]
            fn has_residuals(&self) -> bool {
                !self.inner.residual.is_empty()
            }

            /// The source `Platform` from which this configuration was lowered, if any.
            #[getter]
            #[gen_stub(override_return_type(type_repr = "hier_config.models.Platform | None", imports = ("hier_config.models")))]
            fn source_platform(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
                $crate::neutral::device_source_platform_py(py, &self.inner)
            }

            $(#[$hn_doc])*
            #[getter]
            #[gen_stub(override_return_type(type_repr = "str | None", imports = ()))]
            fn hostname(&self) -> Option<String> {
                self.inner.neutral.system.hostname.clone()
            }

            $($after_props)*

            $(#[$tj_doc])*
            #[pyo3(signature = (*, include_secrets = false))]
            #[gen_stub(override_return_type(type_repr = "str", imports = ()))]
            fn to_json(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] include_secrets: bool,
            ) -> PyResult<String> {
                $crate::neutral::device_to_json_py(py, Arc::clone(&self.inner), include_secrets)
            }

            $(#[$tr_doc])*
            #[pyo3(signature = (target_platform, *, interface_map = None, vrf_map = None, audit = false))]
            #[gen_stub(override_return_type(type_repr = "dict[str, object]", imports = ()))]
            fn translate_to(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                target_platform: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "dict[str, str] | None", imports = ()))]
                interface_map: Option<std::collections::BTreeMap<String, String>>,
                #[gen_stub(override_type(type_repr = "dict[str, str] | None", imports = ()))]
                vrf_map: Option<std::collections::BTreeMap<String, String>>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] audit: bool,
            ) -> PyResult<Py<pyo3::types::PyDict>> {
                $crate::neutral::translate_device_to_py_dict(
                    py,
                    Arc::clone(&self.inner),
                    target_platform,
                    interface_map,
                    vrf_map,
                    audit,
                )
            }

            $($after_translate)*

            #[gen_stub(override_return_type(type_repr = "str", imports = ()))]
            fn __repr__(&self) -> String {
                $crate::neutral::device_repr($py_name, &self.inner)
            }
        }
        };
    };
}
pub(crate) use impl_device_envelope_pymethods;
