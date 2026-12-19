//! `PyO3` bindings for 3-Ring [`hier_config_ir::DeviceConfig`] (`neutral`, `vendor_ext`, `residual`).

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_ir::{
    DeviceConfig, LowerError, LoweringMode, LoweringOptions, NeutralConfig, RenderMode,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyType};

use crate::base::PyHConfigBase;
use crate::errors::{lower_err_to_py, render_err_to_py};
use crate::root::{PyHConfig, create_py_hconfig};
use crate::tree::PyRwLockExt;

use super::config::PyNeutralConfig;
use super::{
    json_to_py_any, parse_platform_arg, parse_platform_id_arg, platform_to_py_enum,
    translate_device_to_py_dict,
};

/// 3-Ring device state envelope combining vendor-neutral intent (`neutral`),
/// typed vendor extensions (`vendor_ext`), and lossless unmodeled CLI lines (`residual_config`).
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(
    frozen,
    module = "hier_config._hier_config_rust",
    name = "DeviceConfig"
)]
#[derive(Debug)]
pub struct PyDeviceConfig {
    pub(crate) inner: Arc<DeviceConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyDeviceConfig {
    /// Lowers raw vendor configuration text via the open `CodecRegistry`.
    ///
    /// Accepts any of the 14 built-in `Platform` enum members/strings as well as
    /// extended platform identifiers (`"palo_alto"`, `"cisco_asa"`, `"linux"`,
    /// `"frr"`, `"sonic"`, `"cumulus"`, `"checkpoint"`, `"nokia_sros"`,
    /// `"fastpath"`, `"mrv"`, `"f5_tmsh"`, `"openconfig"`).
    #[classmethod]
    #[pyo3(signature = (platform, text, *, retain_residual = true, active_only = false))]
    #[gen_stub(override_return_type(type_repr="DeviceConfig", imports=()))]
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

    /// Lowers a parsed `HConfig` into a 3-Ring `DeviceConfig`.
    #[classmethod]
    #[pyo3(signature = (hconfig, *, retain_residual = true, active_only = false))]
    #[gen_stub(override_return_type(type_repr="DeviceConfig", imports=()))]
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

    /// Wraps a pure Ring 1 `NeutralConfig` into a residual-free `DeviceConfig`.
    #[classmethod]
    #[pyo3(signature = (neutral))]
    #[gen_stub(override_return_type(type_repr="DeviceConfig", imports=()))]
    fn from_neutral(
        _cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] neutral: &PyNeutralConfig,
    ) -> Self {
        Self {
            inner: Arc::new(DeviceConfig::from_model((*neutral.neutral).clone())),
        }
    }

    /// Deserializes a `DeviceConfig` from JSON.
    #[classmethod]
    #[pyo3(signature = (json_str))]
    #[gen_stub(override_return_type(type_repr="DeviceConfig", imports=()))]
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

    /// Pure Ring 1 vendor-neutral intent (`NeutralConfig`) without residuals or vendor extensions.
    #[getter]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn neutral(&self) -> PyNeutralConfig {
        PyNeutralConfig::from_neutral_model(self.inner.neutral.clone())
    }

    /// Returns a new `DeviceConfig` with Ring 1 `neutral` replaced while preserving
    /// Ring 2 `vendor_ext` and Ring 3 `residual_config` for lossless `Load -> Modify -> Render`.
    #[pyo3(signature = (neutral))]
    #[gen_stub(override_return_type(type_repr="DeviceConfig", imports=()))]
    fn with_neutral(
        &self,
        #[gen_stub(override_type(type_repr="NeutralConfig", imports=()))] neutral: &PyNeutralConfig,
    ) -> Self {
        let mut updated = (*self.inner).clone();
        updated.neutral = (*neutral.neutral).clone();
        Self {
            inner: Arc::new(updated),
        }
    }

    /// Typed Ring 2 vendor extensions serialized as a `dict`, or `None` when absent.
    #[getter]
    #[gen_stub(override_return_type(type_repr="dict[str, object] | None", imports=()))]
    fn vendor_ext(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match self.inner.vendor_ext.as_deref() {
            Some(ext) => {
                let val = serde_json::to_value(ext)
                    .map_err(|err| PyValueError::new_err(err.to_string()))?;
                json_to_py_any(py, &val)
            }
            None => Ok(py.None()),
        }
    }

    /// Copy of the attached Ring 3 residual `HConfig` tree.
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

    /// Device hostname, if configured.
    #[getter]
    #[gen_stub(override_return_type(type_repr="str | None", imports=()))]
    fn hostname(&self) -> Option<String> {
        self.inner.neutral.system.hostname.clone()
    }

    /// Renders this `DeviceConfig` into a target vendor `HConfig`.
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

    /// Renders this `DeviceConfig` into `(target_hconfig, dropped_residual_hconfig)`.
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

    /// Renders this `DeviceConfig` to target vendor CLI/JSON text via `CodecRegistry`.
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

    /// Serializes this `DeviceConfig` envelope to JSON (secrets redacted by default).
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

    /// Translates this `DeviceConfig` to `target_platform` with deterministic rewriting and audit.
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
            "DeviceConfig(hostname={host:?}, source_platform={platform:?}, has_residuals={})",
            !self.inner.residual.is_empty(),
        )
    }
}
