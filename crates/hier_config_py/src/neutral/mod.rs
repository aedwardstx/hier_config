//! `PyO3` bindings for vendor-neutral configuration intent (`NeutralConfig`),
//! 3-ring box state (`DeviceConfig`), and cross-vendor semantic diffs (`SemanticDiff`).

pub(crate) mod config;
pub(crate) mod device;
pub(crate) mod diff;
pub(crate) mod views;

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_codecs::PlatformId;
use hier_config_core::{Platform, Tree};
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

const fn lowering_opts(active_only: bool) -> LoweringOptions {
    LoweringOptions {
        mode: if active_only {
            LoweringMode::ActiveOnly
        } else {
            LoweringMode::Full
        },
        retain_provenance: false,
    }
}

const fn render_mode(strict: bool) -> RenderMode {
    if strict {
        RenderMode::Strict
    } else {
        RenderMode::AuditDropResidual
    }
}

pub(crate) fn tree_to_py_hconfig(py: Python<'_>, tree: Tree) -> PyResult<Py<PyHConfig>> {
    let platform = tree.driver.platform;
    let driver_obj = PyHConfig::get_default_driver(py, platform)?;
    create_py_hconfig(py, tree, platform, driver_obj)
}

pub(crate) fn lower_text_to_device(
    py: Python<'_>,
    platform: &Bound<'_, PyAny>,
    text: &str,
    retain_residual: bool,
    active_only: bool,
) -> PyResult<DeviceConfig> {
    let platform_id = parse_platform_id_arg(platform)?;
    let owned = text.to_owned();
    let opts = lowering_opts(active_only);
    let mut device = py
        .detach(move || hier_config_codecs::device_from_text(platform_id, &owned, opts))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    if !retain_residual && let Some(plat) = device.residual.source_platform {
        device.residual = hier_config_ir::ResidualConfig::empty_for_platform(plat);
    }
    Ok(device)
}

pub(crate) fn lower_hconfig_to_device(
    py: Python<'_>,
    hconfig: &Bound<'_, PyAny>,
    retain_residual: bool,
    active_only: bool,
) -> PyResult<DeviceConfig> {
    let hconfig_ref = hconfig.extract::<PyRef<'_, PyHConfig>>()?;
    let base: &PyHConfigBase = hconfig_ref.as_ref();
    base.tree.sync_rules(py)?;
    let shared = Arc::clone(&base.tree);
    let opts = lowering_opts(active_only);
    py.detach(move || {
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
    })
}

pub(crate) fn render_device_to_hconfig(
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
    tree_to_py_hconfig(py, output.tree)
}

pub(crate) fn render_device_to_hconfig_with_audit(
    py: Python<'_>,
    inner: Arc<DeviceConfig>,
    platform: &Bound<'_, PyAny>,
) -> PyResult<(Py<PyHConfig>, Option<Py<PyHConfig>>)> {
    let target = parse_platform_arg(platform)?;
    let output = py.detach(move || {
        hier_config_codecs::render_tree(&inner, target, RenderMode::AuditDropResidual)
            .map_err(render_err_to_py)
    })?;
    let target_hconfig = tree_to_py_hconfig(py, output.tree)?;
    let dropped = output
        .dropped_residual
        .map(|res_tree| tree_to_py_hconfig(py, res_tree))
        .transpose()?;
    Ok((target_hconfig, dropped))
}

pub(crate) fn render_device_to_text(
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

pub(crate) fn parse_patch_neutral(patch: &Bound<'_, PyAny>) -> PyResult<NeutralConfig> {
    let json_val = py_any_to_json(patch, "patch")?;
    serde_json::from_value(json_val).map_err(|err| PyValueError::new_err(err.to_string()))
}

macro_rules! impl_neutral_envelope_pymethods {
    (
        $ty:ty,
        py_name: $py_name:literal,
        neutral_arc: |$na:ident| $neutral_arc:expr,
        neutral_ref: |$nr:ident| $neutral_ref:expr,
        device_arc: |$da:ident| $device_arc:expr,
        with_patched: |$wps:ident, $wpo:ident, $wpopts:ident| $with_patched:expr,
        docs: {
            with_patch: $(#[$doc_with_patch:meta])*,
            validate: $(#[$doc_validate:meta])*,
            to_hconfig: $(#[$doc_to_hconfig:meta])*,
            to_hconfig_with_audit: $(#[$doc_to_hconfig_audit:meta])*,
            to_text: $(#[$doc_to_text:meta])*,
            translate_to: $(#[$doc_translate_to:meta])*,
            req_views: [ $( $(#[$rv_doc:meta])* $rv_fn:ident : $rv_py:ident ($rv_stub:literal) ),* $(,)? ],
            opt_views: [ $( $(#[$ov_doc:meta])* $ov_fn:ident : $ov_py:ident ($ov_stub:literal) ),* $(,)? ],
        },
        before_patch: { $($before_patch:tt)* },
        after_validate: { $($after_validate:tt)* },
        after_views: { $($after_views:tt)* },
        after_to_text: { $($after_to_text:tt)* },
        after_translate: { $($after_translate:tt)* },
    ) => {
        #[pyo3_stub_gen::derive::gen_stub_pymethods]
        #[pymethods]
        impl $ty {
            $($before_patch)*

            $(#[$doc_with_patch])*
            #[pyo3(signature = (
                patch,
                *,
                list_policy = "append_unique",
                remove_interfaces = None,
                remove_vrfs = None,
                remove_vlans = None,
                remove_bgp_neighbors = None,
                bool_overrides = None
            ))]
            #[gen_stub(override_return_type(type_repr = $py_name, imports = ()))]
            #[allow(clippy::too_many_arguments)]
            fn with_patch(
                &self,
                #[gen_stub(override_type(type_repr = "dict[str, object]", imports = ()))]
                patch: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "str", imports = ()))] list_policy: &str,
                #[gen_stub(override_type(type_repr = "list[str] | None", imports = ()))]
                remove_interfaces: Option<Vec<String>>,
                #[gen_stub(override_type(type_repr = "list[str] | None", imports = ()))]
                remove_vrfs: Option<Vec<String>>,
                #[gen_stub(override_type(type_repr = "list[int] | None", imports = ()))]
                remove_vlans: Option<Vec<u16>>,
                #[gen_stub(override_type(type_repr = "list[tuple[str, str]] | None", imports = ()))]
                remove_bgp_neighbors: Option<Vec<(String, String)>>,
                #[gen_stub(override_type(type_repr = "dict[str, bool] | None", imports = ()))]
                bool_overrides: Option<BTreeMap<String, bool>>,
            ) -> PyResult<Self> {
                let $wpopts = crate::neutral::config::build_merge_options(
                    list_policy,
                    remove_interfaces,
                    remove_vrfs,
                    remove_vlans,
                    remove_bgp_neighbors,
                    bool_overrides,
                )?;
                let $wpo = crate::neutral::parse_patch_neutral(patch)?;
                let $wps = self;
                Ok($with_patched)
            }

            $(#[$doc_validate])*
            #[gen_stub(override_return_type(type_repr = "list[dict[str, str]]", imports = ()))]
            fn validate(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
                let $nr = self;
                crate::neutral::config::validate_neutral_to_py(py, $neutral_ref)
            }

            $($after_validate)*

            $(
                $(#[$rv_doc])*
                #[getter]
                #[gen_stub(override_return_type(type_repr = $rv_stub, imports = ()))]
                fn $rv_fn(&self) -> crate::neutral::views::$rv_py {
                    let $na = self;
                    crate::neutral::views::$rv_py { neutral: $neutral_arc }
                }
            )*

            $(
                $(#[$ov_doc])*
                #[getter]
                #[gen_stub(override_return_type(type_repr = $ov_stub, imports = ()))]
                fn $ov_fn(&self) -> Option<crate::neutral::views::$ov_py> {
                    ({ let $nr = self; ($neutral_ref).$ov_fn.is_some() }).then(|| {
                        let $na = self;
                        crate::neutral::views::$ov_py { neutral: $neutral_arc }
                    })
                }
            )*

            $($after_views)*

            $(#[$doc_to_hconfig])*
            #[pyo3(signature = (platform, *, strict = true))]
            #[gen_stub(override_return_type(type_repr = "HConfig", imports = ()))]
            fn to_hconfig(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                platform: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] strict: bool,
            ) -> PyResult<Py<PyHConfig>> {
                let $da = self;
                crate::neutral::render_device_to_hconfig(py, $device_arc, platform, strict)
            }

            $(#[$doc_to_hconfig_audit])*
            #[pyo3(signature = (platform))]
            #[gen_stub(override_return_type(type_repr = "tuple[HConfig, HConfig | None]", imports = ()))]
            fn to_hconfig_with_audit(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                platform: &Bound<'_, PyAny>,
            ) -> PyResult<(Py<PyHConfig>, Option<Py<PyHConfig>>)> {
                let $da = self;
                crate::neutral::render_device_to_hconfig_with_audit(py, $device_arc, platform)
            }

            $(#[$doc_to_text])*
            #[pyo3(signature = (platform, *, strict = true))]
            #[gen_stub(override_return_type(type_repr = "str", imports = ()))]
            fn to_text(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                platform: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] strict: bool,
            ) -> PyResult<String> {
                let $da = self;
                crate::neutral::render_device_to_text(py, $device_arc, platform, strict)
            }

            $($after_to_text)*

            $(#[$doc_translate_to])*
            #[pyo3(signature = (target_platform, *, interface_map = None, vrf_map = None, audit = false))]
            #[gen_stub(override_return_type(type_repr = "dict[str, object]", imports = ()))]
            fn translate_to(
                &self,
                py: Python<'_>,
                #[gen_stub(override_type(type_repr = "hier_config.models.Platform | str", imports = ("hier_config.models")))]
                target_platform: &Bound<'_, PyAny>,
                #[gen_stub(override_type(type_repr = "dict[str, str] | None", imports = ()))]
                interface_map: Option<BTreeMap<String, String>>,
                #[gen_stub(override_type(type_repr = "dict[str, str] | None", imports = ()))]
                vrf_map: Option<BTreeMap<String, String>>,
                #[gen_stub(override_type(type_repr = "bool", imports = ()))] audit: bool,
            ) -> PyResult<Py<PyDict>> {
                let $da = self;
                crate::neutral::translate_device_to_py_dict(
                    py,
                    $device_arc,
                    target_platform,
                    interface_map,
                    vrf_map,
                    audit,
                )
            }

            $($after_translate)*
        }
    };
}
pub(crate) use impl_neutral_envelope_pymethods;
