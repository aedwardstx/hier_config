//! `PyO3` bindings for frozen Ring 1 [`hier_config_ir::NeutralConfig`].
//!
//! Pure Ring 1 constructors (`NeutralConfig(...)`, `from_dict()`, `merge()`,
//! `DeviceConfig.neutral`) allocate only `Arc<NeutralConfig>` with zero
//! residual/tree overhead, and domain properties (`system`, `vrfs`, `interfaces`,
//! `routing`) return O(1) `Arc`-backed frozen lazy views without `serde_json`
//! round-tripping.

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
use super::views::{
    PyInterfacesView, PyManagementView, PyOverlaysView, PyPolicyView, PyRoutingView,
    PySecurityView, PyServicesView, PySwitchingView, PySystemView, PyVrfsView,
};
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
/// O(1) `Arc`-backed frozen lazy domain views (`interfaces`, `vrfs`, `system`,
/// `routing`), hierarchical AVD-style deep-merging (`merge()`), vendor-independent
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
    pub(crate) neutral: Arc<NeutralConfig>,
    pub(crate) device: Option<Arc<DeviceConfig>>,
}

impl PyNeutralConfig {
    /// Wraps a pure Ring 1 [`NeutralConfig`] with zero residual or `Tree` allocation.
    pub(crate) fn from_neutral_model(model: NeutralConfig) -> Self {
        Self {
            neutral: Arc::new(model),
            device: None,
        }
    }

    /// Wraps a 3-Ring [`DeviceConfig`] returned by vendor lowering entry points.
    pub(crate) fn from_device_config(device: DeviceConfig) -> Self {
        let neutral = Arc::new(device.neutral.clone());
        Self {
            neutral,
            device: Some(Arc::new(device)),
        }
    }

    /// Returns a 3-Ring [`DeviceConfig`] `Arc`, constructing a residual-free
    /// envelope on demand for pure Ring 1 instances.
    pub(crate) fn to_device_config(&self) -> Arc<DeviceConfig> {
        self.device.as_ref().map_or_else(
            || Arc::new(DeviceConfig::from_model((*self.neutral).clone())),
            Arc::clone,
        )
    }
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyNeutralConfig {
    /// Constructs a pure Ring 1 `NeutralConfig` from optional keyword domain dictionaries.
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
        Ok(Self::from_neutral_model(model))
    }

    /// Constructs and validates a pure Ring 1 `NeutralConfig` from a plain Python `dict` in Rust.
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
        Ok(Self::from_neutral_model(model))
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
            serde_json::to_value(self.neutral.as_ref())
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
    /// Supports list merge policy (`"append_unique"` or `"replace"`), explicit tombstones
    /// (`remove_interfaces`, `remove_vrfs`, `remove_vlans`, `remove_bgp_neighbors`), and
    /// `bool_overrides` (e.g. `{"routing.bgp_processes[default:65001].multipath_relax": False}`).
    #[pyo3(signature = (
        overlay,
        *,
        list_policy = "append_unique",
        remove_interfaces = None,
        remove_vrfs = None,
        remove_vlans = None,
        remove_bgp_neighbors = None,
        bool_overrides = None
    ))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    #[allow(clippy::too_many_arguments)]
    fn merge(
        &self,
        #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] overlay: &Self,
        #[gen_stub(override_type(type_repr="str", imports=()))] list_policy: &str,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))]
        remove_interfaces: Option<Vec<String>>,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] remove_vrfs: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] remove_vlans: Option<
            Vec<u16>,
        >,
        #[gen_stub(override_type(type_repr="list[tuple[str, str]] | None", imports=()))]
        remove_bgp_neighbors: Option<Vec<(String, String)>>,
        #[gen_stub(override_type(type_repr="dict[str, bool] | None", imports=()))]
        bool_overrides: Option<BTreeMap<String, bool>>,
    ) -> PyResult<Self> {
        let opts = build_merge_options(
            list_policy,
            remove_interfaces,
            remove_vrfs,
            remove_vlans,
            remove_bgp_neighbors,
            bool_overrides,
        )?;
        let merged = self.neutral.merge_with_opts(&overlay.neutral, opts);
        Ok(Self::from_neutral_model(merged))
    }

    /// Deep-merges a strict Python `dict` patch onto this `NeutralConfig`, returning a new copy.
    ///
    /// Unknown keys raise `ValueError` via Ring 1 `#[serde(deny_unknown_fields)]`.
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
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    #[allow(clippy::too_many_arguments)]
    fn with_patch(
        &self,
        #[gen_stub(override_type(type_repr="dict[str, object]", imports=()))] patch: &Bound<
            '_,
            PyAny,
        >,
        #[gen_stub(override_type(type_repr="str", imports=()))] list_policy: &str,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))]
        remove_interfaces: Option<Vec<String>>,
        #[gen_stub(override_type(type_repr="list[str] | None", imports=()))] remove_vrfs: Option<
            Vec<String>,
        >,
        #[gen_stub(override_type(type_repr="list[int] | None", imports=()))] remove_vlans: Option<
            Vec<u16>,
        >,
        #[gen_stub(override_type(type_repr="list[tuple[str, str]] | None", imports=()))]
        remove_bgp_neighbors: Option<Vec<(String, String)>>,
        #[gen_stub(override_type(type_repr="dict[str, bool] | None", imports=()))]
        bool_overrides: Option<BTreeMap<String, bool>>,
    ) -> PyResult<Self> {
        let opts = build_merge_options(
            list_policy,
            remove_interfaces,
            remove_vrfs,
            remove_vlans,
            remove_bgp_neighbors,
            bool_overrides,
        )?;
        let json_val = py_any_to_json(patch, "patch")?;
        let overlay: NeutralConfig = serde_json::from_value(json_val)
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        let merged = self.neutral.merge_with_opts(&overlay, opts);
        Ok(Self::from_neutral_model(merged))
    }

    /// Runs cross-field semantic validation across all 10 Ring 1 domains and returns
    /// deterministic diagnostic dicts (`severity`, `code`, `path`, `message`).
    #[gen_stub(override_return_type(type_repr="list[dict[str, str]]", imports=()))]
    fn validate(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        validate_neutral_to_py(py, &self.neutral)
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
                .neutral
                .semantic_diff_with_options(&other.neutral, include_secrets),
        }
    }

    /// Returns undefined structure references derived directly from `StructureGraph`.
    #[gen_stub(override_return_type(type_repr="list[dict[str, str]]", imports=()))]
    fn undefined_references(&self, py: Python<'_>) -> PyResult<Py<PyList>> {
        let graph = self.device.as_deref().map_or_else(
            || StructureGraph::from_model(&self.neutral),
            StructureGraph::from_device,
        );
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
        let graph = self.device.as_deref().map_or_else(
            || StructureGraph::from_model(&self.neutral),
            StructureGraph::from_device,
        );
        let list = PyList::empty(py);
        for sid in graph.unused_structures(self.neutral.dormant_structures.as_deref()) {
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
        Ok(Self::from_device_config(device))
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
        Ok(Self::from_device_config(device))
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
    ///
    /// Routes through the unified `CodecRegistry` (`"linux"`). For other extended
    /// platforms (`"palo_alto"`, `"cisco_asa"`, `"checkpoint"`, `"frr"`,
    /// `"nokia_sros"`, `"fastpath"`, `"mrv"`, `"f5_tmsh"`, `"openconfig"`), use
    /// `DeviceConfig.from_text(platform, text)`.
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
        Ok(Self::from_device_config(device))
    }

    /// Deserializes a `NeutralConfig` from JSON (accepts bare Ring 1 JSON or 3-Ring envelope).
    #[classmethod]
    #[pyo3(signature = (json_str))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_json(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] json_str: &str,
    ) -> PyResult<Self> {
        let py = cls.py();
        let owned = json_str.to_owned();
        let parsed = py.detach(move || {
            if let Ok(device) = serde_json::from_str::<DeviceConfig>(&owned) {
                Ok(Self::from_device_config(device))
            } else {
                serde_json::from_str::<NeutralConfig>(&owned).map(Self::from_neutral_model)
            }
        });
        parsed.map_err(|err| PyValueError::new_err(err.to_string()))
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
        let inner = self.to_device_config();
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
        let inner = self.to_device_config();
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
        let inner = self.to_device_config();
        py.detach(move || hier_config_codecs::device_to_text(&inner, platform_id, mode))
            .map_err(|err| PyValueError::new_err(err.to_string()))
    }

    /// Copy of the attached residual `HConfig` containing unmodeled vendor commands.
    #[getter]
    #[gen_stub(override_return_type(type_repr="HConfig", imports=()))]
    fn residual_config(&self, py: Python<'_>) -> PyResult<Py<PyHConfig>> {
        let res_tree = self.device.as_deref().map_or_else(
            || hier_config_core::Tree::for_platform(Platform::Generic),
            |d| (*d.residual.tree).clone(),
        );
        let res_platform = res_tree.driver.platform;
        let driver_obj = PyHConfig::get_default_driver(py, res_platform)?;
        create_py_hconfig(py, res_tree, res_platform, driver_obj)
    }

    /// Whether any unmodeled vendor-specific residual commands are attached.
    #[getter]
    #[gen_stub(override_return_type(type_repr="bool", imports=()))]
    fn has_residuals(&self) -> bool {
        self.device
            .as_deref()
            .is_some_and(|d| !d.residual.is_empty())
    }

    /// The source `Platform` from which this configuration was lowered, if any.
    #[getter]
    #[gen_stub(override_return_type(type_repr="hier_config.models.Platform | None", imports=("hier_config.models")))]
    fn source_platform(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        self.device
            .as_deref()
            .and_then(|d| d.residual.source_platform)
            .map(|plat| platform_to_py_enum(py, plat))
            .transpose()
    }

    /// The device hostname, if configured.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn hostname(&self) -> Option<String> {
        self.neutral.system.hostname.clone()
    }

    /// O(1) frozen lazy view over core device system identity (`SystemView`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="SystemView", imports=()))]
    fn system(&self) -> PySystemView {
        PySystemView {
            neutral: Arc::clone(&self.neutral),
        }
    }

    /// O(1) frozen lazy mapping view over VRF instances (`VrfsView`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="VrfsView", imports=()))]
    fn vrfs(&self) -> PyVrfsView {
        PyVrfsView {
            neutral: Arc::clone(&self.neutral),
        }
    }

    /// O(1) frozen lazy mapping view over configured interfaces (`InterfacesView`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="InterfacesView", imports=()))]
    fn interfaces(&self) -> PyInterfacesView {
        PyInterfacesView {
            neutral: Arc::clone(&self.neutral),
        }
    }

    /// O(1) frozen lazy view over the routing protocol domain (`RoutingView`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="RoutingView", imports=()))]
    fn routing(&self) -> PyRoutingView {
        PyRoutingView {
            neutral: Arc::clone(&self.neutral),
        }
    }

    /// O(1) frozen lazy view over the routing policy catalog (`PolicyView`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="PolicyView", imports=()))]
    fn policy(&self) -> PyPolicyView {
        PyPolicyView {
            neutral: Arc::clone(&self.neutral),
        }
    }

    /// Optional O(1) frozen lazy view over Layer 2 switching (`SwitchingView | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="SwitchingView | None", imports=()))]
    fn switching(&self) -> Option<PySwitchingView> {
        self.neutral.switching.as_ref().map(|_| PySwitchingView {
            neutral: Arc::clone(&self.neutral),
        })
    }

    /// Optional O(1) frozen lazy view over security/firewall (`SecurityView | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="SecurityView | None", imports=()))]
    fn security(&self) -> Option<PySecurityView> {
        self.neutral.security.as_ref().map(|_| PySecurityView {
            neutral: Arc::clone(&self.neutral),
        })
    }

    /// Optional O(1) frozen lazy view over overlays/MPLS/SRv6/SD-WAN (`OverlaysView | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="OverlaysView | None", imports=()))]
    fn overlays(&self) -> Option<PyOverlaysView> {
        self.neutral.overlays.as_ref().map(|_| PyOverlaysView {
            neutral: Arc::clone(&self.neutral),
        })
    }

    /// Optional O(1) frozen lazy view over network services (`ServicesView | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="ServicesView | None", imports=()))]
    fn services(&self) -> Option<PyServicesView> {
        self.neutral.services.as_ref().map(|_| PyServicesView {
            neutral: Arc::clone(&self.neutral),
        })
    }

    /// Optional O(1) frozen lazy view over Ring 1b management-plane (`ManagementView | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="ManagementView | None", imports=()))]
    fn management(&self) -> Option<PyManagementView> {
        self.neutral.management.as_ref().map(|_| PyManagementView {
            neutral: Arc::clone(&self.neutral),
        })
    }

    /// Optional open extension namespace (`dict | None`).
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn custom(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.neutral.custom.as_deref() {
            Some(c) => serialize_domain_to_py(py, c),
            None => Ok(py.None()),
        }
    }

    /// Serializes this neutral configuration to JSON (secrets redacted by default).
    #[pyo3(signature = (*, include_secrets = false))]
    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn to_json(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="bool", imports=()))] include_secrets: bool,
    ) -> PyResult<String> {
        if let Some(dev) = &self.device {
            let inner = Arc::clone(dev);
            py.detach(move || {
                inner
                    .to_json(include_secrets)
                    .map_err(|err| PyValueError::new_err(err.to_string()))
            })
        } else {
            let neutral = Arc::clone(&self.neutral);
            py.detach(move || {
                serialize_with_secrets(include_secrets, || {
                    serde_json::to_string_pretty(neutral.as_ref())
                })
                .map_err(|err| PyValueError::new_err(err.to_string()))
            })
        }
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
            self.to_device_config(),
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
            .is_ok_and(|o| Arc::ptr_eq(&self.neutral, &o.neutral) || self.neutral == o.neutral)
    }

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        let host = self.neutral.hostname();
        let platform = self
            .device
            .as_deref()
            .and_then(|d| d.residual.source_platform.as_ref())
            .map(Platform::as_str);
        format!(
            "NeutralConfig(hostname={host:?}, source_platform={platform:?}, has_residuals={})",
            self.has_residuals(),
        )
    }
}

pub(crate) fn build_merge_options(
    list_policy: &str,
    remove_interfaces: Option<Vec<String>>,
    remove_vrfs: Option<Vec<String>>,
    remove_vlans: Option<Vec<u16>>,
    remove_bgp_neighbors: Option<Vec<(String, String)>>,
    bool_overrides: Option<BTreeMap<String, bool>>,
) -> PyResult<MergeOptions> {
    let lp = match list_policy {
        "append_unique" => ListMergePolicy::AppendUnique,
        "replace" => ListMergePolicy::Replace,
        other => {
            return Err(PyValueError::new_err(format!(
                "invalid list_policy '{other}': expected 'append_unique' or 'replace'"
            )));
        }
    };
    let mut opts = MergeOptions::with_list_policy(lp);
    if let Some(ifaces) = remove_interfaces {
        opts.remove_interfaces.extend(ifaces);
    }
    if let Some(vrfs) = remove_vrfs {
        opts.remove_vrfs.extend(vrfs);
    }
    if let Some(vlans) = remove_vlans {
        opts.remove_vlans.extend(vlans);
    }
    if let Some(nbrs) = remove_bgp_neighbors {
        for (vrf, ip_str) in nbrs {
            let ip: std::net::IpAddr = ip_str.parse().map_err(|err| {
                PyValueError::new_err(format!(
                    "invalid BGP neighbor IP '{ip_str}' in remove_bgp_neighbors: {err}"
                ))
            })?;
            opts.remove_bgp_neighbors.insert((vrf, ip));
        }
    }
    if let Some(overrides) = bool_overrides {
        opts.bool_overrides = overrides;
    }
    Ok(opts)
}

pub(crate) fn validate_neutral_to_py(
    py: Python<'_>,
    neutral: &NeutralConfig,
) -> PyResult<Py<PyList>> {
    let diags = neutral.validate();
    let list = PyList::empty(py);
    for diag in diags {
        let entry = PyDict::new(py);
        let sev = match diag.severity {
            hier_config_ir::DiagnosticSeverity::Error => "error",
            hier_config_ir::DiagnosticSeverity::Warning => "warning",
        };
        entry.set_item("severity", sev)?;
        entry.set_item("code", diag.code)?;
        entry.set_item("path", diag.path)?;
        entry.set_item("message", diag.message)?;
        list.append(entry)?;
    }
    Ok(list.unbind())
}
