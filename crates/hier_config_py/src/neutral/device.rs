//! `PyO3` bindings for 3-Ring [`hier_config_ir::DeviceConfig`] (`neutral`, `vendor_ext`, `residual`).

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_ir::{DeviceConfig, NeutralConfig};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList, PyType};

use crate::root::PyHConfig;

use super::config::PyNeutralConfig;
use super::{
    impl_neutral_envelope_pymethods, json_to_py_any, platform_to_py_enum, tree_to_py_hconfig,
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

impl_neutral_envelope_pymethods! {
    PyDeviceConfig,
    py_name: "DeviceConfig",
    neutral_arc: |this| Arc::new(this.inner.neutral.clone()),
    neutral_ref: |this| &this.inner.neutral,
    device_arc: |this| Arc::clone(&this.inner),
    with_patched: |this, overlay, opts| {
        let mut updated = (*this.inner).clone();
        updated.neutral = this.inner.neutral.merge_with_opts(&overlay, opts);
        Self { inner: Arc::new(updated) }
    },
    docs: {
        with_patch: /// Deep-merges a strict Python `dict` patch onto this `DeviceConfig`'s Ring 1 `neutral`
        /// while preserving Ring 2 `vendor_ext` and Ring 3 `residual_config`.
        ,
        validate: /// Runs cross-field semantic validation across all 10 Ring 1 domains of `self.neutral`.
        ,
        to_hconfig: /// Renders this `DeviceConfig` into a target vendor `HConfig`.
        ,
        to_hconfig_with_audit: /// Renders this `DeviceConfig` into `(target_hconfig, dropped_residual_hconfig)`.
        ,
        to_text: /// Renders this `DeviceConfig` to target vendor CLI/JSON text via `CodecRegistry`.
        ,
        translate_to: /// Translates this `DeviceConfig` to `target_platform` with deterministic rewriting and audit.
        ,
        req_views: [
            /// Frozen lazy view over `neutral.system` (`SystemView`).
            system: PySystemView ("SystemView"),
            /// Frozen lazy view over `neutral.vrfs` (`VrfsView`).
            vrfs: PyVrfsView ("VrfsView"),
            /// Frozen lazy view over `neutral.interfaces` (`InterfacesView`).
            interfaces: PyInterfacesView ("InterfacesView"),
            /// Frozen lazy view over `neutral.routing` (`RoutingView`).
            routing: PyRoutingView ("RoutingView"),
            /// Frozen lazy view over `neutral.policy` (`PolicyView`).
            policy: PyPolicyView ("PolicyView"),
        ],
        opt_views: [
            /// Optional frozen lazy view over `neutral.switching` (`SwitchingView | None`).
            switching: PySwitchingView ("SwitchingView | None"),
            /// Optional frozen lazy view over `neutral.security` (`SecurityView | None`).
            security: PySecurityView ("SecurityView | None"),
            /// Optional frozen lazy view over `neutral.overlays` (`OverlaysView | None`).
            overlays: PyOverlaysView ("OverlaysView | None"),
            /// Optional frozen lazy view over `neutral.services` (`ServicesView | None`).
            services: PyServicesView ("ServicesView | None"),
            /// Optional frozen lazy view over `neutral.management` (`ManagementView | None`).
            management: PyManagementView ("ManagementView | None"),
        ],
    },
    before_patch: {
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
            let device = crate::neutral::lower_text_to_device(cls.py(), platform, text, retain_residual, active_only)?;
            Ok(Self { inner: Arc::new(device) })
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
            let device = crate::neutral::lower_hconfig_to_device(cls.py(), hconfig, retain_residual, active_only)?;
            Ok(Self { inner: Arc::new(device) })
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
    },
    after_validate: {},
    after_views: {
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
            tree_to_py_hconfig(py, (*self.inner.residual.tree).clone())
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
    },
    after_to_text: {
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
    },
    after_translate: {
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
    },
}
