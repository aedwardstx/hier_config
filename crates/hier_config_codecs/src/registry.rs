//! Extensible [`CodecRegistry`] unifying all 14 built-in [`Platform`] codecs,
//! the 12 extended vendor parsers/emitters, and external 3rd-party NOS codecs.

use crate::{
    codec_for_platform, emit_linux_network_config, emit_openconfig_json, emit_palo_alto_set,
    parse_checkpoint_config, parse_cisco_asa_config, parse_f5_tmsh_config, parse_fastpath_config,
    parse_frr_cumulus_sonic_config, parse_linux_network_config, parse_mrv_config,
    parse_nokia_sros_config, parse_openconfig_json, parse_palo_alto_config, preprocess_config_text,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    DeviceConfig, LoweringOptions, NeutralConfig, PlatformCodec, RenderMode,
    lower_tree_with_codec_opts, render_tree_with_codec,
};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};

/// Canonical platform identifier for [`CodecRegistry`] dispatch.
///
/// Covers both the 14 built-in [`Platform`] variants and any extended or
/// user-registered NOS platform (case-insensitive, hyphen-normalized).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PlatformId {
    /// One of the 14 built-in `hier_config_core::Platform` variants.
    BuiltIn(Platform),
    /// An extended or 3rd-party platform identifier (canonical lowercase `snake_case`).
    Extended(Arc<str>),
}

impl PlatformId {
    /// Parses a platform string case-insensitively into a [`PlatformId`].
    ///
    /// Matches all 14 built-in [`Platform`] names (e.g. `"arista_eos"`, `"ARISTA_EOS"`,
    /// `"cisco-ios"`, `"juniper_junos"`), falling back to `PlatformId::Extended`
    /// normalized to lowercase `snake_case` (e.g. `"palo_alto"`, `"nokia_sros"`, `"linux"`).
    #[must_use]
    pub fn parse(name: &str) -> Self {
        let norm = name.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "arista_eos" => Self::BuiltIn(Platform::AristaEos),
            "aruba_aoscx" => Self::BuiltIn(Platform::ArubaAoscx),
            "cisco_ios" => Self::BuiltIn(Platform::CiscoIos),
            "cisco_nxos" => Self::BuiltIn(Platform::CiscoNxos),
            "cisco_xr" => Self::BuiltIn(Platform::CiscoXr),
            "fortinet_fortios" | "fortios" => Self::BuiltIn(Platform::FortinetFortios),
            "generic" => Self::BuiltIn(Platform::Generic),
            "hp_comware5" => Self::BuiltIn(Platform::HpComware5),
            "hp_procurve" => Self::BuiltIn(Platform::HpProcurve),
            "huawei_vrp" => Self::BuiltIn(Platform::HuaweiVrp),
            "juniper_junos" | "junos" => Self::BuiltIn(Platform::JuniperJunos),
            "nokia_srl" | "srl" => Self::BuiltIn(Platform::NokiaSrl),
            "ruckus_fastiron" | "fastiron" => Self::BuiltIn(Platform::RuckusFastiron),
            "vyos" => Self::BuiltIn(Platform::Vyos),
            "panos" | "paloalto" => Self::Extended(Arc::from("palo_alto")),
            "asa" => Self::Extended(Arc::from("cisco_asa")),
            "sros" => Self::Extended(Arc::from("nokia_sros")),
            _ => Self::Extended(Arc::from(norm)),
        }
    }

    /// Returns the canonical lowercase `snake_case` identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::BuiltIn(p) => match p {
                Platform::AristaEos => "arista_eos",
                Platform::ArubaAoscx => "aruba_aoscx",
                Platform::CiscoIos => "cisco_ios",
                Platform::CiscoNxos => "cisco_nxos",
                Platform::CiscoXr => "cisco_xr",
                Platform::FortinetFortios => "fortinet_fortios",
                Platform::Generic => "generic",
                Platform::HpComware5 => "hp_comware5",
                Platform::HpProcurve => "hp_procurve",
                Platform::HuaweiVrp => "huawei_vrp",
                Platform::JuniperJunos => "juniper_junos",
                Platform::NokiaSrl => "nokia_srl",
                Platform::RuckusFastiron => "ruckus_fastiron",
                Platform::Vyos => "vyos",
            },
            Self::Extended(s) => s.as_ref(),
        }
    }

    /// Returns the underlying built-in [`Platform`] if this is [`PlatformId::BuiltIn`].
    #[must_use]
    pub const fn as_builtin(&self) -> Option<Platform> {
        match self {
            Self::BuiltIn(p) => Some(*p),
            Self::Extended(_) => None,
        }
    }
}

impl PartialOrd for PlatformId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PlatformId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl fmt::Display for PlatformId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<Platform> for PlatformId {
    fn from(platform: Platform) -> Self {
        Self::BuiltIn(platform)
    }
}

impl From<&str> for PlatformId {
    fn from(value: &str) -> Self {
        Self::parse(value)
    }
}

impl From<String> for PlatformId {
    fn from(value: String) -> Self {
        Self::parse(&value)
    }
}

/// Capabilities advertised by a registered [`NeutralCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CodecCapabilities {
    /// Whether this codec can lower vendor config text into [`DeviceConfig`].
    pub lower: bool,
    /// Whether this codec can emit vendor config text from [`DeviceConfig`].
    pub emit: bool,
    /// Whether this codec preserves unmodeled vendor commands losslessly via `ResidualConfig`.
    pub lossless_residual: bool,
}

/// Error returned by [`CodecRegistry`] lowering or emission operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    /// No codec is registered for the requested platform.
    UnknownPlatform(String),
    /// The registered codec does not support the requested direction (`lower` / `emit`).
    UnsupportedOperation {
        /// Platform identifier.
        platform: String,
        /// Unsupported operation name (`"lower"` or `"emit"`).
        operation: &'static str,
    },
    /// Lowering/parsing failed.
    Lower(String),
    /// Emission/rendering failed.
    Render(String),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownPlatform(p) => write!(f, "no codec registered for platform '{p}'"),
            Self::UnsupportedOperation {
                platform,
                operation,
            } => write!(
                f,
                "codec for platform '{platform}' does not support '{operation}'"
            ),
            Self::Lower(msg) => write!(f, "lowering failed: {msg}"),
            Self::Render(msg) => write!(f, "rendering failed: {msg}"),
        }
    }
}

impl std::error::Error for CodecError {}

/// Open bidirectional (or unidirectional) vendor configuration codec interface.
pub trait NeutralCodec: Send + Sync {
    /// Canonical [`PlatformId`] owned by this codec.
    fn id(&self) -> PlatformId;

    /// Capabilities supported by this codec.
    fn capabilities(&self) -> CodecCapabilities;

    /// Lowers raw vendor configuration text into a [`DeviceConfig`].
    ///
    /// # Errors
    /// Returns [`CodecError::UnsupportedOperation`] if lowering is unsupported, or
    /// [`CodecError::Lower`] on parse/lowering errors.
    fn lower_text(&self, text: &str, opts: LoweringOptions) -> Result<DeviceConfig, CodecError>;

    /// Emits vendor configuration text from a [`DeviceConfig`].
    ///
    /// # Errors
    /// Returns [`CodecError::UnsupportedOperation`] if emission is unsupported, or
    /// [`CodecError::Render`] on rendering errors.
    fn emit_text(&self, device: &DeviceConfig, mode: RenderMode) -> Result<String, CodecError>;
}

/// Adapter wrapping any built-in [`PlatformCodec`] into [`NeutralCodec`].
struct BuiltInCodecAdapter {
    platform: Platform,
    codec: &'static dyn PlatformCodec,
}

impl NeutralCodec for BuiltInCodecAdapter {
    fn id(&self) -> PlatformId {
        PlatformId::BuiltIn(self.platform)
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            lower: true,
            emit: true,
            lossless_residual: true,
        }
    }

    fn lower_text(&self, text: &str, opts: LoweringOptions) -> Result<DeviceConfig, CodecError> {
        let preprocessed = preprocess_config_text(self.platform, text);
        let tree = Tree::from_str(self.platform, &preprocessed)
            .map_err(|e| CodecError::Lower(e.to_string()))?;
        lower_tree_with_codec_opts(&tree, self.codec, opts)
            .map_err(|e| CodecError::Lower(e.to_string()))
    }

    fn emit_text(&self, device: &DeviceConfig, mode: RenderMode) -> Result<String, CodecError> {
        let output = render_tree_with_codec(device, self.codec, mode)
            .map_err(|e| CodecError::Render(e.to_string()))?;
        Ok(output.tree.lines(output.tree.root, false).join("\n"))
    }
}

type LowerFn = fn(&str) -> Result<DeviceConfig, CodecError>;
type EmitFn = fn(&DeviceConfig) -> Result<String, CodecError>;

/// Adapter wrapping an extended standalone parser (and optional emitter) into [`NeutralCodec`].
struct ExtendedCodecAdapter {
    name: &'static str,
    lower_fn: LowerFn,
    emit_fn: Option<EmitFn>,
}

impl NeutralCodec for ExtendedCodecAdapter {
    fn id(&self) -> PlatformId {
        PlatformId::Extended(Arc::from(self.name))
    }

    fn capabilities(&self) -> CodecCapabilities {
        CodecCapabilities {
            lower: true,
            emit: self.emit_fn.is_some(),
            lossless_residual: false,
        }
    }

    fn lower_text(&self, text: &str, _opts: LoweringOptions) -> Result<DeviceConfig, CodecError> {
        (self.lower_fn)(text)
    }

    fn emit_text(&self, device: &DeviceConfig, _mode: RenderMode) -> Result<String, CodecError> {
        self.emit_fn.map_or_else(
            || {
                Err(CodecError::UnsupportedOperation {
                    platform: self.name.to_string(),
                    operation: "emit",
                })
            },
            |f| f(device),
        )
    }
}

fn wrap_neutral(model: NeutralConfig) -> DeviceConfig {
    DeviceConfig::from_model(model)
}

/// Thread-safe, extensible registry of [`NeutralCodec`] implementations.
pub struct CodecRegistry {
    codecs: RwLock<BTreeMap<PlatformId, Arc<dyn NeutralCodec>>>,
}

impl CodecRegistry {
    /// Creates an empty [`CodecRegistry`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            codecs: RwLock::new(BTreeMap::new()),
        }
    }

    /// Creates a [`CodecRegistry`] pre-populated with all 14 built-in codecs and
    /// 12 extended vendor codecs.
    #[must_use]
    pub fn with_builtins() -> Self {
        let registry = Self::new();
        for platform in [
            Platform::AristaEos,
            Platform::ArubaAoscx,
            Platform::CiscoIos,
            Platform::CiscoNxos,
            Platform::CiscoXr,
            Platform::FortinetFortios,
            Platform::Generic,
            Platform::HpComware5,
            Platform::HpProcurve,
            Platform::HuaweiVrp,
            Platform::JuniperJunos,
            Platform::NokiaSrl,
            Platform::RuckusFastiron,
            Platform::Vyos,
        ] {
            if let Some(codec) = codec_for_platform(platform) {
                registry.register(Arc::new(BuiltInCodecAdapter { platform, codec }));
            }
        }

        let extended: [ExtendedCodecAdapter; 12] = [
            ExtendedCodecAdapter {
                name: "palo_alto",
                lower_fn: |text| Ok(wrap_neutral(parse_palo_alto_config(text))),
                emit_fn: Some(|dev| Ok(emit_palo_alto_set(&dev.neutral))),
            },
            ExtendedCodecAdapter {
                name: "cisco_asa",
                lower_fn: |text| Ok(wrap_neutral(parse_cisco_asa_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "linux",
                lower_fn: |text| {
                    parse_linux_network_config(text).map_err(|e| CodecError::Lower(e.to_string()))
                },
                emit_fn: Some(|dev| Ok(emit_linux_network_config(dev))),
            },
            ExtendedCodecAdapter {
                name: "frr",
                lower_fn: |text| Ok(wrap_neutral(parse_frr_cumulus_sonic_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "sonic",
                lower_fn: |text| Ok(wrap_neutral(parse_frr_cumulus_sonic_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "cumulus",
                lower_fn: |text| Ok(wrap_neutral(parse_frr_cumulus_sonic_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "checkpoint",
                lower_fn: |text| Ok(wrap_neutral(parse_checkpoint_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "nokia_sros",
                lower_fn: |text| Ok(wrap_neutral(parse_nokia_sros_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "fastpath",
                lower_fn: |text| Ok(wrap_neutral(parse_fastpath_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "mrv",
                lower_fn: |text| Ok(wrap_neutral(parse_mrv_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "f5_tmsh",
                lower_fn: |text| Ok(wrap_neutral(parse_f5_tmsh_config(text))),
                emit_fn: None,
            },
            ExtendedCodecAdapter {
                name: "openconfig",
                lower_fn: |text| {
                    parse_openconfig_json("", text)
                        .map(wrap_neutral)
                        .map_err(|e| CodecError::Lower(e.to_string()))
                },
                emit_fn: Some(|dev| {
                    emit_openconfig_json(&dev.neutral)
                        .map_err(|e| CodecError::Render(e.to_string()))
                }),
            },
        ];

        for adapter in extended {
            registry.register(Arc::new(adapter));
        }

        registry
    }

    /// Returns the process-global [`CodecRegistry`] pre-populated with all built-in
    /// and extended codecs.
    #[must_use]
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<CodecRegistry> = OnceLock::new();
        GLOBAL.get_or_init(Self::with_builtins)
    }

    /// Registers (or replaces) a [`NeutralCodec`], returning any previous codec for the same [`PlatformId`].
    pub fn register(&self, codec: Arc<dyn NeutralCodec>) -> Option<Arc<dyn NeutralCodec>> {
        let id = codec.id();
        self.codecs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, codec)
    }

    /// Unregisters the codec for `id`, returning it if present.
    pub fn unregister(&self, id: &PlatformId) -> Option<Arc<dyn NeutralCodec>> {
        self.codecs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id)
    }

    /// Looks up the registered codec for `id`.
    #[must_use]
    pub fn get(&self, id: &PlatformId) -> Option<Arc<dyn NeutralCodec>> {
        self.codecs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .map(Arc::clone)
    }

    /// Returns all registered [`PlatformId`]s in deterministic sorted order.
    #[must_use]
    pub fn registered_ids(&self) -> Vec<PlatformId> {
        self.codecs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Queries the [`CodecCapabilities`] for `id`, if registered.
    #[must_use]
    pub fn capabilities(&self, id: &PlatformId) -> Option<CodecCapabilities> {
        self.get(id).map(|c| c.capabilities())
    }

    /// Lowers raw vendor configuration text using the registered codec for `platform`.
    ///
    /// # Errors
    /// Returns [`CodecError::UnknownPlatform`] if no codec is registered, or propagates
    /// [`NeutralCodec::lower_text`] errors.
    pub fn lower_text(
        &self,
        platform: &PlatformId,
        text: &str,
        opts: LoweringOptions,
    ) -> Result<DeviceConfig, CodecError> {
        let codec = self
            .get(platform)
            .ok_or_else(|| CodecError::UnknownPlatform(platform.to_string()))?;
        codec.lower_text(text, opts)
    }

    /// Emits vendor configuration text from `device` using the registered codec for `platform`.
    ///
    /// # Errors
    /// Returns [`CodecError::UnknownPlatform`] if no codec is registered, or propagates
    /// [`NeutralCodec::emit_text`] errors.
    pub fn emit_text(
        &self,
        platform: &PlatformId,
        device: &DeviceConfig,
        mode: RenderMode,
    ) -> Result<String, CodecError> {
        let codec = self
            .get(platform)
            .ok_or_else(|| CodecError::UnknownPlatform(platform.to_string()))?;
        codec.emit_text(device, mode)
    }
}

impl fmt::Debug for CodecRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodecRegistry")
            .field("registered_ids", &self.registered_ids())
            .finish()
    }
}

impl Default for CodecRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

/// Registers a custom [`NeutralCodec`] in [`CodecRegistry::global()`].
pub fn register_neutral_codec(codec: Arc<dyn NeutralCodec>) -> Option<Arc<dyn NeutralCodec>> {
    CodecRegistry::global().register(codec)
}

/// Unregisters a [`NeutralCodec`] from [`CodecRegistry::global()`].
#[must_use]
pub fn unregister_neutral_codec(id: &PlatformId) -> Option<Arc<dyn NeutralCodec>> {
    CodecRegistry::global().unregister(id)
}

/// Lists all [`PlatformId`]s registered in [`CodecRegistry::global()`].
#[must_use]
pub fn registered_codec_ids() -> Vec<PlatformId> {
    CodecRegistry::global().registered_ids()
}

/// Unified entrypoint lowering vendor config text into [`DeviceConfig`] via [`CodecRegistry::global()`].
///
/// # Errors
/// Propagates [`CodecError`] from [`CodecRegistry::lower_text`].
pub fn device_from_text(
    platform: impl Into<PlatformId>,
    text: &str,
    opts: LoweringOptions,
) -> Result<DeviceConfig, CodecError> {
    CodecRegistry::global().lower_text(&platform.into(), text, opts)
}

/// Unified entrypoint emitting vendor config text from [`DeviceConfig`] via [`CodecRegistry::global()`].
///
/// # Errors
/// Propagates [`CodecError`] from [`CodecRegistry::emit_text`].
pub fn device_to_text(
    device: &DeviceConfig,
    platform: impl Into<PlatformId>,
    mode: RenderMode,
) -> Result<String, CodecError> {
    CodecRegistry::global().emit_text(&platform.into(), device, mode)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockCustomNosCodec;

    impl NeutralCodec for MockCustomNosCodec {
        fn id(&self) -> PlatformId {
            PlatformId::parse("acme_nos")
        }

        fn capabilities(&self) -> CodecCapabilities {
            CodecCapabilities {
                lower: true,
                emit: true,
                lossless_residual: false,
            }
        }

        fn lower_text(
            &self,
            text: &str,
            _opts: LoweringOptions,
        ) -> Result<DeviceConfig, CodecError> {
            let mut cfg = NeutralConfig::default();
            for line in text.lines() {
                if let Some(host) = line.trim().strip_prefix("host ") {
                    cfg.set_hostname(host.trim());
                }
            }
            Ok(DeviceConfig::from_model(cfg))
        }

        fn emit_text(
            &self,
            device: &DeviceConfig,
            _mode: RenderMode,
        ) -> Result<String, CodecError> {
            Ok(device
                .neutral
                .hostname()
                .map_or_else(String::new, |h| format!("host {h}\n")))
        }
    }

    #[test]
    fn registry_contains_all_14_builtins_and_12_extended_codecs() {
        let reg = CodecRegistry::global();
        let ids = reg.registered_ids();
        // 14 built-in + 12 extended = 26 pre-populated codecs
        assert!(ids.len() >= 26, "expected >= 26 codecs, got {}", ids.len());

        // Built-in codecs support lower + emit + lossless_residual
        let eos_caps = reg
            .capabilities(&PlatformId::parse("ARISTA_EOS"))
            .expect("arista_eos registered");
        assert_eq!(
            eos_caps,
            CodecCapabilities {
                lower: true,
                emit: true,
                lossless_residual: true,
            }
        );

        // Extended bidirectional codecs (palo_alto, linux, openconfig)
        for ext in ["palo_alto", "linux", "openconfig"] {
            let caps = reg
                .capabilities(&PlatformId::parse(ext))
                .unwrap_or_else(|| panic!("{ext} registered"));
            assert!(caps.lower && caps.emit && !caps.lossless_residual);
        }

        // Extended lower-only codecs
        for ext in [
            "cisco_asa",
            "frr",
            "sonic",
            "cumulus",
            "checkpoint",
            "nokia_sros",
            "fastpath",
            "mrv",
            "f5_tmsh",
        ] {
            let caps = reg
                .capabilities(&PlatformId::parse(ext))
                .unwrap_or_else(|| panic!("{ext} registered"));
            assert!(caps.lower && !caps.emit && !caps.lossless_residual);
        }
    }

    #[test]
    fn unified_device_from_text_and_to_text_roundtrip() {
        let dev = device_from_text(
            "arista_eos",
            "hostname leaf-01\ninterface Ethernet1\n  description uplink\n",
            LoweringOptions::default(),
        )
        .expect("lower eos");
        assert_eq!(dev.neutral.hostname(), Some("leaf-01"));
        let emitted =
            device_to_text(&dev, Platform::AristaEos, RenderMode::Strict).expect("emit eos");
        assert!(emitted.contains("hostname leaf-01"));
        assert!(emitted.contains("interface Ethernet1"));

        // Extended codec lower + emit (palo_alto)
        let pan = device_from_text(
            "palo_alto",
            "set deviceconfig system hostname fw-01\n",
            LoweringOptions::default(),
        )
        .expect("lower panos");
        assert_eq!(pan.neutral.hostname(), Some("fw-01"));
        let pan_text = device_to_text(&pan, "palo_alto", RenderMode::Strict).expect("emit panos");
        assert!(pan_text.contains("fw-01"));
    }

    #[test]
    fn third_party_codec_register_and_unregister() {
        let id = PlatformId::parse("ACME-NOS");
        assert_eq!(id.as_str(), "acme_nos");

        assert!(register_neutral_codec(Arc::new(MockCustomNosCodec)).is_none());
        let dev = device_from_text("acme_nos", "host acme-r1\n", LoweringOptions::default())
            .expect("lower acme_nos");
        assert_eq!(dev.neutral.hostname(), Some("acme-r1"));
        let out = device_to_text(&dev, "acme_nos", RenderMode::Strict).expect("emit acme_nos");
        assert_eq!(out, "host acme-r1\n");

        let removed = unregister_neutral_codec(&id);
        assert!(removed.is_some());
        let err = device_from_text("acme_nos", "host acme-r1\n", LoweringOptions::default())
            .expect_err("unregistered codec must error");
        assert!(matches!(err, CodecError::UnknownPlatform(_)));
    }
}
