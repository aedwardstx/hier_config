//! `PyO3` bindings for vendor-neutral device configurations (`hier_config_ir`).

use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_ir::{
    LowerError, LoweringMode, LoweringOptions, NeutralConfig, NeutralDeviceConfig, RenderMode,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyType;

use crate::base::PyHConfigBase;
use crate::errors::{lower_err_to_py, render_err_to_py};
use crate::root::{PyHConfig, create_py_hconfig};
use crate::tree::PyRwLockExt;

pub(crate) fn parse_platform_arg(platform_val: &Bound<'_, PyAny>) -> PyResult<Platform> {
    if let Ok(val) = platform_val.getattr("value")
        && let Ok(s) = val.extract::<String>()
    {
        return s
            .parse::<Platform>()
            .map_err(|e| PyValueError::new_err(format!("unknown platform '{s}': {e}")));
    }
    if let Ok(s) = platform_val.extract::<String>() {
        return s
            .parse::<Platform>()
            .map_err(|e| PyValueError::new_err(format!("unknown platform '{s}': {e}")));
    }
    Err(PyTypeError::new_err(
        "expected Platform enum or str for platform",
    ))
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

/// Vendor-neutral intermediate representation of a network device configuration,
/// paired with an attached residual `HConfig` tree of unmodeled vendor commands.
#[pyo3_stub_gen::derive::gen_stub_pyclass]
#[pyclass(module = "hier_config._hier_config_rust", name = "NeutralConfig")]
#[derive(Debug)]
pub struct PyNeutralConfig {
    pub(crate) inner: Arc<NeutralDeviceConfig>,
}

#[pyo3_stub_gen::derive::gen_stub_pymethods]
#[pymethods]
impl PyNeutralConfig {
    /// Lowers a vendor `HConfig` into a vendor-neutral `NeutralConfig`.
    ///
    /// When `retain_residual` is `True` (default), unmodeled vendor commands are
    /// preserved in `residual_config` for lossless same-vendor round-tripping.
    /// Set `retain_residual=False` for read-only fleet analysis to omit the
    /// residual `Tree` arena and cut memory consumption dramatically.
    /// Set `active_only=True` to prune unreferenced or disabled policy/object
    /// definitions into `dormant_structures` (leaving their source subtrees in
    /// `residual_config` when `retain_residual=True`).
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
            };
            if retain_residual {
                hier_config_ir::lower_tree_with_codec_opts(&tree, codec, opts)
                    .map_err(lower_err_to_py)
            } else {
                let model =
                    hier_config_ir::lower_tree_model_only_ref_with_codec_opts(&tree, codec, opts)
                        .map_err(lower_err_to_py)?;
                Ok(NeutralDeviceConfig::new(
                    model,
                    hier_config_ir::ResidualConfig::empty_for_platform(platform),
                ))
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

    /// Detects platform overrides from raw configuration text (e.g. upgrading
    /// `CISCO_IOS` to `CISCO_XR` when IOS-XR RPL markers such as `end-set` are present).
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

    /// Parses a Linux networking snippet (`ip`, `iptables-save`, `nftables`, `tc`)
    /// into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_linux_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> PyResult<Self> {
        let py = cls.py();
        let text_owned = text.to_owned();
        let model = py
            .detach(move || hier_config_codecs::parse_linux_network_config(&text_owned))
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        })
    }

    /// Parses a Palo Alto PAN-OS (`set` or nested curly-brace) or Strata Cloud Manager
    /// (SCM) Terraform Plan JSON configuration into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_palo_alto_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_palo_alto_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Parses a Cisco ASA configuration (`nameif`, `security-level`, object-groups,
    /// ACLs, `access-group`, and `route`) into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_cisco_asa_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_cisco_asa_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Parses a Cumulus NCLU, FRR (`frr.conf`), or `SONiC` (`config_db.json`)
    /// configuration into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_frr_cumulus_sonic_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_frr_cumulus_sonic_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Parses a Check Point Gaia CLI or Management API JSON configuration into a
    /// vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_checkpoint_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_checkpoint_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Parses a Nokia SR OS configuration into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_nokia_sros_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_nokia_sros_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Parses a Broadcom FASTPATH configuration into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_fastpath_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_fastpath_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Parses an MRV `OptiSwitch` configuration into a vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_mrv_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_mrv_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Parses a structured F5 BIG-IP TMSH (+ optional IMISH) configuration into a
    /// vendor-neutral `NeutralConfig`.
    #[classmethod]
    #[pyo3(signature = (text))]
    #[gen_stub(override_return_type(type_repr="NeutralConfig", imports=()))]
    fn from_f5_tmsh_text(
        cls: &Bound<'_, PyType>,
        #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    ) -> Self {
        let py = cls.py();
        let owned = text.to_owned();
        let model = py.detach(move || hier_config_codecs::parse_f5_tmsh_config(&owned));
        Self {
            inner: Arc::new(NeutralDeviceConfig::from_model(model)),
        }
    }

    /// Deserializes a `NeutralConfig` from JSON (accepting either a full
    /// `NeutralDeviceConfig` envelope from `to_json()` or a bare `NeutralConfig` model).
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
            serde_json::from_str::<NeutralDeviceConfig>(&owned).or_else(|_| {
                serde_json::from_str::<NeutralConfig>(&owned).map(NeutralDeviceConfig::from_model)
            })
        });
        let device = device.map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(Self {
            inner: Arc::new(device),
        })
    }

    /// Renders this neutral configuration into a target vendor `HConfig`.
    ///
    /// When rendering across vendors with non-empty residuals, `strict=True`
    /// raises `UnmodeledResidualError`, while `strict=False` drops cross-vendor
    /// residuals and returns the rendered target `HConfig`.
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

    /// Renders this neutral configuration into a target vendor `HConfig` and
    /// returns `(target_hconfig, dropped_residual_hconfig)`.
    ///
    /// When cross-vendor residuals are dropped, the second element is an
    /// `HConfig` tree containing the unmodeled source commands; otherwise it is
    /// `None`.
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

    /// Returns a copy of the attached residual `HConfig` containing unmodeled
    /// vendor-specific commands under their canonical parent headers.
    #[getter]
    #[gen_stub(override_return_type(type_repr="HConfig", imports=()))]
    fn residual_config(&self, py: Python<'_>) -> PyResult<Py<PyHConfig>> {
        let res_tree = self.inner.residual.tree.clone();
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
        self.inner.model.hostname.clone()
    }

    /// Serializes this neutral configuration envelope to JSON.
    ///
    /// Modeled secrets are redacted by default unless `include_secrets=True`.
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

    /// Translates this vendor-neutral device configuration to ``target_platform``
    /// with deterministic interface/VRF rewriting and Ring 2 disposition auditing.
    ///
    /// Returns a dict containing ``rendered_text``, ``source_platform``,
    /// ``target_platform``, ``interface_renames``, ``vrf_renames``,
    /// ``mapped_equivalents``, ``safe_drops``, ``manual_reviews``, and
    /// ``dropped_residual_lines``.
    #[pyo3(signature = (target_platform, *, interface_map = None, vrf_map = None, audit = false))]
    #[gen_stub(override_return_type(type_repr="dict[str, object]", imports=()))]
    fn translate_to(
        &self,
        py: Python<'_>,
        #[gen_stub(override_type(type_repr="hier_config.models.Platform | str", imports=("hier_config.models")))]
        target_platform: &Bound<'_, PyAny>,
        #[gen_stub(override_type(type_repr="dict[str, str] | None", imports=()))]
        interface_map: Option<std::collections::BTreeMap<String, String>>,
        #[gen_stub(override_type(type_repr="dict[str, str] | None", imports=()))] vrf_map: Option<
            std::collections::BTreeMap<String, String>,
        >,
        #[gen_stub(override_type(type_repr="bool", imports=()))] audit: bool,
    ) -> PyResult<Py<pyo3::types::PyDict>> {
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
        let inner = Arc::clone(&self.inner);
        let translated = py
            .detach(move || hier_config_codecs::translate_device(&inner, &spec, mode))
            .map_err(|err| PyValueError::new_err(err.to_string()))?;

        let out = pyo3::types::PyDict::new(py);
        let rendered_text = translated
            .rendered
            .lines(translated.rendered.root, false)
            .join("\n");
        out.set_item("rendered_text", rendered_text)?;
        out.set_item("source_platform", translated.report.source_platform)?;
        out.set_item("target_platform", translated.report.target_platform)?;
        out.set_item("interface_renames", translated.report.interface_renames)?;
        out.set_item("vrf_renames", translated.report.vrf_renames)?;
        let map_entries =
            |entries: &[hier_config_codecs::TranslationDispositionEntry]| -> Vec<String> {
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

    #[gen_stub(override_return_type(type_repr="str", imports=()))]
    fn __repr__(&self) -> String {
        let host = self.inner.model.hostname.as_deref();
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
