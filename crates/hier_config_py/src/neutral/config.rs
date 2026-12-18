//! `PyO3` bindings for frozen Ring 1 [`hier_config_ir::NeutralConfig`].
//!
//! Zero Pydantic dependencies: `from_dict` and keyword construction validate
//! directly in Rust via `serde` with path-qualified `ValueError` messages.

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_ir::{
    DeviceConfig, ListMergePolicy, LowerError, LoweringMode, LoweringOptions, MergeOptions,
    NeutralConfig, RenderMode, StructureGraph, serialize_with_secrets,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyType};
use serde_json::{Map, Value};

use crate::base::PyHConfigBase;
use crate::errors::{lower_err_to_py, render_err_to_py};
use crate::root::{PyHConfig, create_py_hconfig};
use crate::tree::PyRwLockExt;

use super::diff::PySemanticDiff;
use super::{
    json_to_py_any, parse_platform_arg, parse_platform_id_arg, platform_to_py_enum, py_any_to_json,
    translate_device_to_py_dict,
};

fn serialize_domain_to_py<T: serde::Serialize>(py: Python<'_>, value: &T) -> PyResult<Py<PyAny>> {
    let json = serialize_with_secrets(false, || serde_json::to_value(value))
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    json_to_py_any(py, &json)
}

/// Vendor-neutral intermediate representation of a network device configuration.
///
/// Supports zero-Pydantic construction via keyword arguments or `from_dict()`,
/// hierarchical AVD-style deep-merging (`merge()`), vendor-independent
/// `semantic_diff()`, derived structure hygiene (`undefined_references()` /
/// `unused_structures()`), Draft 2020-12 `json_schema()`, and bidirectional
/// vendor codec lowering/rendering.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "NeutralConfig"
)]
#[derive(Debug)]
pub struct PyNeutralConfig {
    pub(crate) inner: Arc<DeviceConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyNeutralConfig {
    /// Constructs a `NeutralConfig` from optional keyword domain dictionaries.
    ///
    /// Validated directly in Rust via `serde` with zero Pydantic overhead.
    #[new]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (*, hostname = None, system = None, vrfs = None, interfaces = None, routing = None, policy = None, switching = None, security = None, overlays = None, services = None, management = None, custom = None))]
    fn new(
        #[gen_stub(override_type(type_repr="str | None", imports=()))] hostname: Option<String>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] system: Option<
            &Bound<'_, PyAny>,
        >,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] vrfs: Option<
            &Bound<'_, PyAny>,
        >,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))]
        interfaces: Option<&Bound<'_, PyAny>>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))]
        routing: Option<&Bound<'_, PyAny>>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] policy: Option<
            &Bound<'_, PyAny>,
        >,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))]
        switching: Option<&Bound<'_, PyAny>>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))]
        security: Option<&Bound<'_, PyAny>>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))]
        overlays: Option<&Bound<'_, PyAny>>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))]
        services: Option<&Bound<'_, PyAny>>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))]
        management: Option<&Bound<'_, PyAny>>,
        #[gen_stub(override_type(type_repr="dict[str, object] | None", imports=()))] custom: Option<
            &Bound<'_, PyAny>,
        >,
    ) -> PyResult<Self> {
        let mut root = Map::new();
        if let Some(sys) = system {
            root.insert("system".to_string(), py_any_to_json(sys, "system")?);
        }
        if let Some(host) = hostname {
            let sys_entry = root
                .entry("system".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(sys_map) = sys_entry {
                sys_map.insert("hostname".to_string(), Value::String(host));
            }
        }
        for (key, opt) in [
            ("vrfs", vrfs),
            ("interfaces", interfaces),
            ("routing", routing),
            ("policy", policy),
            ("switching", switching),
            ("security", security),
            ("overlays", overlays),
            ("services", services),
            ("management", management),
            ("custom", custom),
        ] {
            if let Some(val) = opt {
                root.insert(key.to_string(), py_any_to_json(val, key)?);
            }
        }
        let model: NeutralConfig = serde_json::from_value(Value::Object(root)).map_err(|err| {
            PyValueError::new_err(format!("NeutralConfig validation error: {err}"))
        })?;
        Ok(Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        })
    }

    /// Constructs and validates a `NeutralConfig` from a plain Python `dict` in Rust.
    ///
    /// Zero Pydantic overhead; invalid fields or IP prefixes raise `ValueError`.
    #[classmethod]
    #[pyo3(signature = (data))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_dict(
        _cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="dict[str, object]", imports=()))] data: &Bound<
            '_,
            PyAny,
        >,
    ) -> PyResult<Self> {
        let json_val = py_any_to_json(data, "NeutralConfig")?;
        let model: NeutralConfig = serde_json::from_value(json_val).map_err(|err| {
            PyValueError::new_err(format!("NeutralConfig.from_dict validation error: {err}"))
        })?;
        Ok(Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        })
    }

    /// Serializes this `NeutralConfig` (Ring 1 intent) to a plain Python `dict`.
    ///
    /// Modeled secrets are redacted by default unless `include_secrets=True`.
    #[pyo3(signature = (*, include_secrets = false))]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn to_dict(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="bool", imports=()))] include_secrets: bool,
    ) -> PyResult<Py<PyAny>> {
        let json_val = serialize_with_secrets(include_secrets, || {
            serde_json::to_value(&self.inner.neutral)
        })
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
        json_to_py_any(py, &json_val)
    }

    /// Returns the canonical Draft 2020-12 JSON Schema for `NeutralConfig` v1.
    #[staticmethod]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    const fn json_schema() -> &'static str {
        NeutralConfig::json_schema()
    }

    /// Returns all platform identifiers registered in the global `CodecRegistry`.
    #[staticmethod]
    #[gen_stub(override_return_type(type_repr="list[str]", imports=()))]
    fn registered_codecs() -> Vec<String> {
        hier_config_codecs::registered_codec_ids()
            .into_iter()
            .map(|id| id.as_str().to_string())
            .collect()
    }

    /// Deep-merges `overlay` onto this `NeutralConfig` (`fabric -> pod -> rack -> leaf`).
    ///
    /// `list_policy` may be `"append_unique"` (default) or `"replace"`.
    #[pyo3(signature = (overlay, *, list_policy = "append_unique"))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn merge(
        &self,
        #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] overlay: &Self,
        #[gen_stub(override_type(type_repr="str", imports=()))] list_policy: &str,
    ) -> PyResult<Self> {
        let lp = match list_policy {
            "append_unique" => ListMergePolicy::AppendUnique,
            "replace" => ListMergePolicy::Replace,
            other => {
                return Err(PyValueError::new_err(format!(
                    "invalid list_policy '{other}': expected 'append_unique' or 'replace'"
                )));
            }
        };
        let merged = self
            .inner
            .neutral
            .merge_with_opts(&overlay.inner.neutral, MergeOptions::with_list_policy(lp));
        Ok(Self {
            inner: Arc::new(DeviceConfig::from_model(merged)),
        })
    }

    /// Computes a deterministic, vendor-independent `SemanticDiff` from `self` to `other`.
    #[pyo3(signature = (other, *, include_secrets = false))]
    #[gen_stub(override_return_type(type_repr="SemanticDiff", imports=()))]
    fn semantic_diff(
        &self,
        #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] other: &Self,
        #[gen_stub(override_type(type_repr="bool", imports=()))] include_secrets: bool,
    ) -> PySemanticDiff {
        PySemanticDiff {
            inner: self
                .inner
                .neutral
                .semantic_diff_with_options(&other.inner.neutral, include_secrets),
        }
    }

    /// Returns undefined structure references derived directly from `StructureGraph`.
    #[gen_stub(override_return_type(type_repr="list[dict[str, str]]", imports=()))]
    fn undefined_references(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        let graph = StructureGraph::from_device(&self.inner);
        let list = PyList::empty(py);
        for sref in graph.undefined_references() {
            let d = PyDict::new(py);
            let kind = serde_json::to_value(sref.target.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", sref.target.kind));
            d.set_item("kind", kind)?;
            d.set_item("name", &sref.target.name)?;
            d.set_item("context", &sref.context)?;
            list.append(d)?;
        }
        Ok(list.unbind())
    }

    /// Returns unused structure definitions derived directly from `StructureGraph`.
    #[gen_stub(override_return_type(type_repr="list[dict[str, str]]", imports=()))]
    fn unused_structures(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        let graph = StructureGraph::from_device(&self.inner);
        let list = PyList::empty(py);
        for sid in graph.unused_structures(self.inner.neutral.dormant_structures.as_deref()) {
            let d = PyDict::new(py);
            let kind = serde_json::to_value(sid.kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{:?}", sid.kind));
            d.set_item("kind", kind)?;
            d.set_item("name", &sid.name)?;
            list.append(d)?;
        }
        Ok(list.unbind())
    }

    /// Lowers raw vendor configuration text via the open `CodecRegistry`.
    #[classmethod]
    #[pyo3(signature = (platform, text, *, retain_residual = true, active_only = false))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        platform: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
        #[gen_stub(override_type(type_repr="bool", imports=()))] retain_residual: bool,
        #[gen_stub(override_type(type_repr="bool", imports=()))] active_only: bool,
    ) -> PyResult<Self> {
        let py = cls.py();
        let platform_id = parse_platform_id_arg(platform)?;
        let owned = text.to_owned();
        let opts = LoweringOptions {
            mode: if active_only {
                LoweringMode::ActiveOnly
            } else {
                LoweringMode::Full
            },
            retain_provenance: false,
        };
        let mut device = py
            .detach(move || hier_config_codecs::device_from_text(platform_id, &owned, opts))
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        if !retain_residual && let Some(plat) = device.residual.source_platform {
            device.residual = hier_config_ir::ResidualConfig::empty_for_platform(plat);
        }
        Ok(Self {
            inner: Arc::new(device),
        })
    }

    /// Lowers a vendor `HConfig` into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (hconfig, *, retain_residual = true, active_only = false))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_hconfig(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="HConfig", imports=()))] hconfig: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="bool", imports=()))] retain_residual: bool,
        #[gen_stub(override_type(type_repr="bool", imports=()))] active_only: bool,
    ) -> PyResult<Self> {
        let py = cls.py();
        let hconfig_ref = hconfig.extract::<PyRef<'_, PyHConfig>>()?;
        let base: &PyHConfigBase = hconfig_ref.as_ref();
        base.tree.sync_rules(py)?;
        let shared = Arc::clone(&base.tree);
        let device = py.detach(move || {
            let tree = shared.tree.read_py()?;
            let platform = tree.driver.platform;
            let codec = hier_config_codecs::codec_for_platform(platform)
                .ok_or_else(|| lower_err_to_py(LowerError::UnsupportedPlatform(platform)))?;
            let opts = LoweringOptions {
                mode: if active_only {
                    LoweringMode::ActiveOnly
                } else {
                    LoweringMode::Full
                },
                retain_provenance: false,
            };
            if retain_residual {
                hier_config_ir::lower_tree_with_codec_opts(&tree, codec, opts)
                    .map_err(lower_err_to_py)
            } else {
                hier_config_ir::lower_tree_model_only_ref_with_codec_opts(&tree, codec, opts)
                    .map_err(lower_err_to_py)
            }
        })?;
        Ok(Self {
            inner: Arc::new(device),
        })
    }

    /// Normalizes benign repeated sections, redaction placeholders, and
    /// unterminated banners in raw vendor configuration text before `HConfig.from_text`.
    #[staticmethod]
    #[pyo3(signature = (platform, text))]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn preprocess_text(
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        platform: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> PyResult<String> {
        let plat = parse_platform_arg(platform)?;
        Ok(hier_config_codecs::preprocess_config_text(plat, text))
    }

    /// Detects platform overrides from raw configuration text.
    #[staticmethod]
    #[pyo3(signature = (platform, text))]
    #[gen_stub(override_return_type(type_repr="hier_config.models.Platform", imports=("hier_config.models")))]
    fn detect_platform(
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        platform: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> PyResult<Py<PyAny>> {
        let plat = parse_platform_arg(platform)?;
        let detected = hier_config_codecs::detect_platform_override(plat, text);
        platform_to_py_enum(py, detected)
    }

    /// Parses a Linux networking snippet (`ip`, `iptables-save`, `nftables`, `tc`).
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_linux_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> PyResult<Self> {
        let py = cls.py();
        let owned = text.to_owned();
        let device = py
            .detach(move || hier_config_codecs::parse_linux_network_config(&owned))
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(Self {
            inner: Arc::new(device),
        })
    }

    /// Parses a Palo Alto Networks PAN-OS / Strata Cloud Manager config.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_palo_alto_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_palo_alto_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Parses a Cisco ASA configuration.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_cisco_asa_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_cisco_asa_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Parses a Check Point Gaia CLI or Management JSON configuration.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_checkpoint_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_checkpoint_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Parses an FRR, Cumulus Linux, or `SONiC` configuration.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_frr_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_frr_cumulus_sonic_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Parses a Nokia SR OS configuration.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_nokia_sros_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_nokia_sros_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Parses a Broadcom FASTPATH configuration.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_fastpath_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_fastpath_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Parses an MRV `OptiSwitch` configuration.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_mrv_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_mrv_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Parses an F5 BIG-IP `tmsh` configuration.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_f5_tmsh_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let owned = text.to_owned();
        let model = cls
            .py()
            .detach(move || hier_config_codecs::parse_f5_tmsh_config(&owned));
        Self {
            inner: Arc::new(DeviceConfig::from_model(model)),
        }
    }

    /// Deserializes a `NeutralConfig` from JSON.
    #[classmethod]
    #[pyo3(signature = (json_str))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_json(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] json_str: &str,
    ) -> PyResult<Self> {
        let py = cls.py();
        let owned = json_str.to_owned();
        let device = py.detach(move || {
            serde_json::from_str::<DeviceConfig>(&owned).or_else(|_| {
                serde_json::from_str::<NeutralConfig>(&owned).map(DeviceConfig::from_model)
            })
        });
        let device = device.map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(Self {
            inner: Arc::new(device),
        })
    }

    /// Renders this neutral configuration into a target vendor `HConfig`.
    #[pyo3(signature = (platform, *, strict = true))]
    #[gen_stub(override_return_type(type_repr="HConfig", imports=()))]
    fn to_hconfig(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        platform: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="bool", imports=()))] strict: bool,
    ) -> PyResult<Py<PyHConfig>> {
        let target = parse_platform_arg(platform)?;
        let mode = if strict {
            RenderMode::Strict
        } else {
            RenderMode::AuditDropResidual
        };
        let inner = Arc::clone(&self.inner);
        let output = py.detach(move || {
            hier_config_codecs::render_tree(&inner, target, mode).map_err(render_err_to_py)
        })?;
        let driver_obj = PyHConfig::get_default_driver(py, target)?;
        create_py_hconfig(py, output.tree, target, driver_obj)
    }

    /// Renders this neutral configuration into `(target_hconfig, dropped_residual_hconfig)`.
    #[pyo3(signature = (platform))]
    #[gen_stub(override_return_type(type_repr="tuple[HConfig, HConfig | None]", imports=()))]
    fn to_hconfig_with_audit(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        platform: &Bound<'_, PyAny>,
    ) -> PyResult<(Py<PyHConfig>, Option<Py<PyHConfig>>)> {
        let target = parse_platform_arg(platform)?;
        let inner = Arc::clone(&self.inner);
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

    /// Renders this neutral configuration directly to target vendor CLI/JSON text via `CodecRegistry`.
    #[pyo3(signature = (platform, *, strict = true))]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn to_text(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        platform: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="bool", imports=()))] strict: bool,
    ) -> PyResult<String> {
        let platform_id = parse_platform_id_arg(platform)?;
        let mode = if strict {
            RenderMode::Strict
        } else {
            RenderMode::AuditDropResidual
        };
        let inner = Arc::clone(&self.inner);
        py.detach(move || hier_config_codecs::device_to_text(&inner, platform_id, mode))
            .map_err(|err| PyValueError::new_err(err.to_string()))
    }

    /// Copy of the attached residual `HConfig` containing unmodeled vendor commands.
    #[getter]
    #[gen_stub(override_return_type(type_repr="HConfig", imports=()))]
    fn residual_config(&self, py: Python<'_>) -> PyResult<Py<PyHConfig>> {
        let res_tree = (*self.inner.residual.tree).clone();
        let res_platform = res_tree.driver.platform;
        let driver_obj = PyHConfig::get_default_driver(py, res_platform)?;
        create_py_hconfig(py, res_tree, res_platform, driver_obj)
    }

    /// Whether any unmodeled vendor-specific residual commands are attached.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_residuals(&self) -> bool {
        !self.inner.residual.is_empty()
    }

    /// The source `Platform` from which this configuration was lowered, if any.
    #[getter]
    #[gen_stub(override_return_type(type_repr="hier_config.models.Platform | None", imports=("hier_config.models")))]
    fn source_platform(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        self.inner
            .residual
            .source_platform
            .map(|plat| platform_to_py_enum(py, plat))
            .transpose()
    }

    /// The device hostname, if configured.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn hostname(&self) -> Option<String> {
        self.inner.neutral.system.hostname.clone()
    }

    /// Core device system identity domain (`dict`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn system(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_domain_to_py(py, &self.inner.neutral.system)
    }

    /// Defined VRF instances keyed by canonical VRF name (`dict`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn vrfs(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_domain_to_py(py, &self.inner.neutral.vrfs)
    }

    /// Configured interfaces keyed by canonical interface name (`dict`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn interfaces(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_domain_to_py(py, &self.inner.neutral.interfaces)
    }

    /// Routing protocol domain (`dict`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn routing(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_domain_to_py(py, self.inner.neutral.routing.as_ref())
    }

    /// Routing policy catalog (`dict`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn policy(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        serialize_domain_to_py(py, self.inner.neutral.policy.as_ref())
    }

    /// Optional Layer 2 switching domain (`dict | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn switching(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.inner.neutral.switching.as_deref() {
            Some(s) => serialize_domain_to_py(py, s),
            None => Ok(py.None()),
        }
    }

    /// Optional security, packet filtering, NAT, and zone-firewall domain (`dict | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn security(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.inner.neutral.security.as_deref() {
            Some(s) => serialize_domain_to_py(py, s),
            None => Ok(py.None()),
        }
    }

    /// Optional overlay, MPLS/SRv6 TE, SD-WAN, and PBR domain (`dict | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn overlays(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.inner.neutral.overlays.as_deref() {
            Some(o) => serialize_domain_to_py(py, o),
            None => Ok(py.None()),
        }
    }

    /// Optional network services domain (`dict | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn services(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.inner.neutral.services.as_deref() {
            Some(s) => serialize_domain_to_py(py, s),
            None => Ok(py.None()),
        }
    }

    /// Optional Ring 1b management-plane domain (`dict | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn management(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.inner.neutral.management.as_deref() {
            Some(m) => serialize_domain_to_py(py, m),
            None => Ok(py.None()),
        }
    }

    /// Optional open extension namespace (`dict | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn custom(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.inner.neutral.custom.as_deref() {
            Some(c) => serialize_domain_to_py(py, c),
            None => Ok(py.None()),
        }
    }

    /// Serializes this neutral configuration envelope to JSON.
    #[pyo3(signature = (*, include_secrets = false))]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn to_json(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="bool", imports=()))] include_secrets: bool,
    ) -> PyResult<String> {
        let inner = Arc::clone(&self.inner);
        py.detach(move || {
            inner
                .to_json(include_secrets)
                .map_err(|err| PyValueError::new_err(err.to_string()))
        })
    }

    /// Translates this vendor-neutral device configuration to `target_platform`.
    #[pyo3(signature = (target_platform, *, interface_map = None, vrf_map = None, audit = false))]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn translate_to(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        target_platform: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="dict[str, str] | None", imports=()))]
        interface_map: Option<BTreeMap<String, String>>,
        #[gen_stub(override_type(type_repr="dict[str, str] | None", imports=()))] vrf_map: Option<
            BTreeMap<String, String>,
        >,
        #[gen_stub(override_type(type_repr="bool", imports=()))] audit: bool,
    ) -> PyResult<Py<PyDict>> {
        translate_device_to_py_dict(
            py,
            Arc::clone(&self.inner),
            target_platform,
            interface_map,
            vrf_map,
            audit,
        )
    }

    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn __eq__(
        &self,
        #[gen_stub(override_type(type_repr="object", imports=()))] other: &Bound<'_, PyAny>,
    ) -> bool {
        other
            .extract::<PyRef<'_, Self>>()
            .is_ok_and(|o| self.inner.neutral == o.inner.neutral)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        let host = self.inner.neutral.hostname();
        let platform = self
            .inner
            .residual
            .source_platform
            .as_ref()
            .map(Platform::as_str);
        format!(
            "NeutralConfig(hostname={host:?}, source_platform={platform:?}, has_residuals={})",
            !self.inner.residual.is_empty(),
        )
    }
}
