//! Recursive sandboxed configuration discovery, core [`InventorySpec`] metadata,
//! collision-free device naming, and zero-upfront-AST [`LazyDeviceSource`]
//! registration (`I-01`, `I-08`).
//!
//! All directory layouts — flat (`<dir>/<dev>.cfg`), Batfish (`<dir>/configs/`),
//! and nested (`<dir>/<site>/<dev>/running-config`) — pass through a single
//! canonical discovery pipeline that enforces [`crate::sandbox`] boundaries,
//! excludes metadata sidecars (`inventory.json`, `topology.json`, etc.), and
//! classifies Core CLI, Standalone CLI, and Structured JSON configs via a
//! lightweight `4 KiB` sniff without parsing any AST upfront.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use hier_config_codecs::{
    DetectionConfidence, HIGH_RESIDUAL_RATIO_THRESHOLD, detect_platform_best_fit,
    detect_platform_override, detect_platform_with_confidence, lower_tree_with_opts, parse_a10_slb,
    parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb, parse_f5_tmsh_config,
    parse_fastpath_config, parse_frr_cumulus_sonic_config, parse_haproxy_lb,
    parse_linux_network_config, parse_mrv_config, parse_nokia_sros_config, parse_openconfig_json,
    parse_palo_alto_config, parse_palo_alto_ion_config, preprocess_config_text,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{DeviceConfig, LoweringOptions, NeutralConfig, NeutralDeviceConfig};
use serde::{Deserialize, Serialize};

use crate::sandbox::{
    DirCycleTracker, MAX_CONFIG_FILE_BYTES, MAX_SCAN_DEPTH, SandboxError,
    read_sandboxed_file_to_string, resolve_sandboxed_entry,
};

/// Default filename auto-discovered inside a config or repository directory.
pub const DEFAULT_INVENTORY_FILENAME: &str = "inventory.json";

/// Maximum prefix read from each candidate file during zero-AST discovery sniffing.
pub const SNIFF_BYTES: usize = 4096;

const fn default_schema_version() -> u32 {
    1
}

/// Optional user-supplied or auto-constructed device inventory (`inventory.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventorySpec {
    /// Schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Optional fallback platform when no explicit device entry or rule matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_platform: Option<String>,
    /// Explicit per-device metadata keyed by device name.
    #[serde(default)]
    pub devices: BTreeMap<String, InventoryDeviceSpec>,
    /// Ordered glob pattern rules (`*`, `?`, case-insensitive) applied when no
    /// explicit `devices` entry matches.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<InventoryRuleSpec>,
}

impl Default for InventorySpec {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            default_platform: None,
            devices: BTreeMap::new(),
            rules: Vec::new(),
        }
    }
}

/// Per-device entry inside [`InventorySpec::devices`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventoryDeviceSpec {
    /// Canonical platform name (e.g. `"HP_PROCURVE"`, `"ARISTA_EOS"`, `"CISCO_IOS"`).
    pub platform: String,
    /// Optional site override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// Optional device role override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// Detection confidence (`"high"`, `"medium"`, `"low"`, `"user"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    /// Strict residual ratio (`0.0..=1.0`) measured during best-fit inventory build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub residual_ratio: Option<f64>,
    /// Short machine-readable detection reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Glob-based override rule inside [`InventorySpec::rules`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryRuleSpec {
    /// Case-insensitive glob pattern supporting `*` (any sequence) and `?` (any char).
    pub pattern: String,
    /// Platform name assigned when `pattern` matches the device name.
    pub platform: String,
    /// Optional site override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    /// Optional role override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Resolved inventory match for a single device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInventoryMatch {
    /// Parsed [`Platform`] from the inventory entry/rule.
    pub platform: Platform,
    /// Optional site override.
    pub site: Option<String>,
    /// Optional role override.
    pub role: Option<String>,
}

/// Parses a platform string from an inventory file, supporting canonical names
/// (`HP_PROCURVE`, `ARISTA_EOS`, etc.) and common aliases.
#[must_use]
pub fn parse_inventory_platform(raw: &str) -> Option<Platform> {
    let norm = raw.trim().to_ascii_uppercase().replace('-', "_");
    match norm.as_str() {
        "CISCO_IOSXE" | "IOSXE" | "IOS" => Some(Platform::CiscoIos),
        "EOS" | "ARISTA" => Some(Platform::AristaEos),
        "NXOS" | "NEXUS" => Some(Platform::CiscoNxos),
        "IOSXR" | "XR" => Some(Platform::CiscoXr),
        "JUNOS" | "JUNIPER" => Some(Platform::JuniperJunos),
        "FORTIOS" | "FORTIGATE" => Some(Platform::FortinetFortios),
        "PROCURVE" | "ARUBA_PROCURVE" | "ARUBAOS_SWITCH" => Some(Platform::HpProcurve),
        "AOSCX" | "ARUBA_CX" => Some(Platform::ArubaAoscx),
        "COMWARE" | "COMWARE5" => Some(Platform::HpComware5),
        "VRP" | "HUAWEI" => Some(Platform::HuaweiVrp),
        "SRLINUX" | "SRL" => Some(Platform::NokiaSrl),
        "FASTIRON" | "RUCKUS" | "BROCADE" => Some(Platform::RuckusFastiron),
        _ => norm.parse::<Platform>().ok(),
    }
}

/// Canonical uppercase string name for a [`Platform`].
#[must_use]
pub const fn platform_canonical_name(platform: Platform) -> &'static str {
    match platform {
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
    }
}

/// Zero-dependency case-insensitive glob matcher supporting `*` and `?`.
#[must_use]
pub fn glob_matches_ci(pattern: &str, text: &str) -> bool {
    let pat_chars: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let input_chars: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut p, mut t) = (0_usize, 0_usize);
    let (mut star_p, mut star_t) = (None, 0_usize);

    while t < input_chars.len() {
        if p < pat_chars.len() && (pat_chars[p] == '?' || pat_chars[p] == input_chars[t]) {
            p += 1;
            t += 1;
        } else if p < pat_chars.len() && pat_chars[p] == '*' {
            star_p = Some(p);
            star_t = t;
            p += 1;
        } else if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }
    while p < pat_chars.len() && pat_chars[p] == '*' {
        p += 1;
    }
    p == pat_chars.len()
}

impl InventorySpec {
    /// Loads an [`InventorySpec`] from a JSON file.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::BadRequest`] if the file cannot be read or parsed.
    pub fn from_file(path: &Path) -> Result<Self, SandboxError> {
        let raw = fs::read_to_string(path).map_err(|err| {
            SandboxError::BadRequest(format!(
                "failed to read inventory file '{}': {err}",
                path.display()
            ))
        })?;
        serde_json::from_str::<Self>(&raw).map_err(|err| {
            SandboxError::BadRequest(format!(
                "invalid inventory JSON in '{}': {err}",
                path.display()
            ))
        })
    }

    /// Writes this [`InventorySpec`] as pretty-printed JSON to `path`.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::Io`] if serialization or file writing fails.
    pub fn write_to_file(&self, path: &Path) -> Result<(), SandboxError> {
        let json = serde_json::to_string_pretty(self).map_err(|err| {
            SandboxError::Io(format!("failed to serialize inventory JSON: {err}"))
        })?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                SandboxError::Io(format!(
                    "failed to create inventory parent directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        fs::write(path, format!("{json}\n")).map_err(|err| {
            SandboxError::Io(format!(
                "failed to write inventory file '{}': {err}",
                path.display()
            ))
        })
    }

    /// Auto-loads `<dir>/inventory.json` if present and valid.
    #[must_use]
    pub fn load_sidecar(dir: &Path) -> Option<Self> {
        let candidate = dir.join(DEFAULT_INVENTORY_FILENAME);
        if !candidate.is_file() {
            return None;
        }
        Self::from_file(&candidate).ok()
    }

    /// Resolves platform/site/role for `device_name` with precedence:
    /// 1. Exact key in `devices`
    /// 2. Case-insensitive key in `devices`
    /// 3. First matching glob rule in `rules`
    /// 4. `default_platform`
    #[must_use]
    pub fn resolve(&self, device_name: &str) -> Option<ResolvedInventoryMatch> {
        if let Some(entry) = self.devices.get(device_name)
            && let Some(platform) = parse_inventory_platform(&entry.platform)
        {
            return Some(ResolvedInventoryMatch {
                platform,
                site: entry.site.clone(),
                role: entry.role.clone(),
            });
        }
        if let Some((_, entry)) = self
            .devices
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(device_name))
            && let Some(platform) = parse_inventory_platform(&entry.platform)
        {
            return Some(ResolvedInventoryMatch {
                platform,
                site: entry.site.clone(),
                role: entry.role.clone(),
            });
        }
        for rule in &self.rules {
            if glob_matches_ci(&rule.pattern, device_name)
                && let Some(platform) = parse_inventory_platform(&rule.platform)
            {
                return Some(ResolvedInventoryMatch {
                    platform,
                    site: rule.site.clone(),
                    role: rule.role.clone(),
                });
            }
        }
        if let Some(def) = &self.default_platform
            && let Some(platform) = parse_inventory_platform(def)
        {
            return Some(ResolvedInventoryMatch {
                platform,
                site: None,
                role: None,
            });
        }
        None
    }

    /// Merges another inventory as a lower-precedence base (entries in `self` win).
    #[must_use]
    pub fn with_fallback(mut self, fallback: Self) -> Self {
        for (k, v) in fallback.devices {
            self.devices.entry(k).or_insert(v);
        }
        self.rules.extend(fallback.rules);
        if self.default_platform.is_none() {
            self.default_platform = fallback.default_platform;
        }
        self
    }
}

/// Standalone (non-`hier_config_core::Platform`) CLI codec kind discovered during
/// lightweight sniffing and hydrated strictly on demand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandaloneCodecKind {
    /// Cisco ASA firewall CLI.
    CiscoAsa,
    /// Palo Alto Networks PAN-OS (`set ...` or XML).
    PaloAlto,
    /// Palo Alto Prisma SD-WAN ION.
    PaloAltoIon,
    /// Check Point Gaia / Management CLI.
    Checkpoint,
    /// `FRRouting` / Cumulus Linux / `SONiC` CLI.
    FrrCumulusSonic,
    /// Nokia SR OS (classic or MD-CLI).
    NokiaSros,
    /// F5 BIG-IP TMSH configuration.
    F5Tmsh,
    /// F5 BIG-IP load-balancer configuration.
    F5Bigip,
    /// A10 Networks ACOS / SLB configuration.
    A10Slb,
    /// `HAProxy` configuration.
    HaProxy,
    /// Broadcom / Netgear `FastPath` CLI.
    Fastpath,
    /// MRV Communications CLI.
    Mrv,
    /// Linux `iproute2` / `tc` / `/etc/network/interfaces`.
    Linux,
}

impl StandaloneCodecKind {
    /// Returns the canonical uppercase identifier for this standalone codec.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CiscoAsa => "CISCO_ASA",
            Self::PaloAlto => "PALO_ALTO",
            Self::PaloAltoIon => "PALO_ALTO_ION",
            Self::Checkpoint => "CHECKPOINT",
            Self::FrrCumulusSonic => "FRR_CUMULUS_SONIC",
            Self::NokiaSros => "NOKIA_SROS",
            Self::F5Tmsh => "F5_TMSH",
            Self::F5Bigip => "F5_BIGIP",
            Self::A10Slb => "A10_SLB",
            Self::HaProxy => "HAPROXY",
            Self::Fastpath => "FASTPATH",
            Self::Mrv => "MRV",
            Self::Linux => "LINUX",
        }
    }

    /// Parses a standalone codec name or common alias.
    #[must_use]
    pub fn parse_loose(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_uppercase().replace('-', "_");
        match norm.as_str() {
            "CISCO_ASA" | "ASA" => Some(Self::CiscoAsa),
            "PALO_ALTO" | "PANOS" | "PALOALTO" => Some(Self::PaloAlto),
            "PALOALTO_ION" | "PALO_ALTO_ION" | "PRISMA_SDWAN" => Some(Self::PaloAltoIon),
            "CHECKPOINT" => Some(Self::Checkpoint),
            "FRR" | "FRR_CUMULUS_SONIC" | "CUMULUS" | "SONIC" => Some(Self::FrrCumulusSonic),
            "NOKIA_SROS" | "SROS" => Some(Self::NokiaSros),
            "F5_TMSH" => Some(Self::F5Tmsh),
            "F5_BIGIP" | "BIGIP" => Some(Self::F5Bigip),
            "A10_SLB" | "A10_ACOS" | "A10" | "ACOS" => Some(Self::A10Slb),
            "HAPROXY" => Some(Self::HaProxy),
            "FASTPATH" => Some(Self::Fastpath),
            "MRV" => Some(Self::Mrv),
            "LINUX" => Some(Self::Linux),
            _ => None,
        }
    }
}

/// Classification of a registered lazy device source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectedSourceKind {
    /// Standard `hier_config_core::Platform` CLI config on disk.
    CoreCli(Platform),
    /// Standalone vendor CLI config on disk (hydrated lazily via standalone codec).
    StandaloneCli(StandaloneCodecKind),
    /// Structured Neutral IR or `OpenConfig` JSON file on disk (hydrated lazily).
    StructuredJson,
    /// In-memory CLI text (for programmatic snapshots or staged overrides).
    InlineCli {
        /// Target platform for parsing and lowering.
        platform: Platform,
        /// Shared raw CLI text.
        text: Arc<str>,
    },
    /// Already-lowered [`NeutralDeviceConfig`] shared via `Arc`.
    PreLowered(Arc<NeutralDeviceConfig>),
}

/// Lightweight metadata descriptor for a single device in the lazy catalog.
///
/// Holds no parsed AST and no full file contents for disk-backed configs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LazyDeviceSource {
    /// Collision-free canonical device name.
    pub device_name: String,
    /// Sandbox-relative normalized forward-slash path (empty for inline/pre-lowered).
    pub rel_path: String,
    /// Canonical path on disk when file-backed.
    pub path: Option<PathBuf>,
    /// Detected source classification.
    pub kind: DetectedSourceKind,
    /// Inferred or inventory-pinned site label.
    pub site: String,
    /// Inferred or inventory-pinned role label.
    pub role: String,
    /// `true` when platform/metadata was explicitly pinned by [`InventorySpec`].
    pub inventory_pinned: bool,
    /// File size on disk in bytes (`0` for in-memory sources).
    pub byte_len: u64,
    /// File modification timestamp (whole seconds since `UNIX_EPOCH`).
    pub mtime_secs: u64,
    /// File modification timestamp sub-second nanoseconds.
    pub mtime_nanos: u32,
}

impl LazyDeviceSource {
    /// Constructs a [`LazyDeviceSource`] for an inline CLI string.
    #[must_use]
    pub fn inline_cli(device_name: impl Into<String>, platform: Platform, text: Arc<str>) -> Self {
        let name = device_name.into();
        let site = infer_site_hint(&name, None);
        let role = infer_role_hint(&name).to_string();
        let byte_len = u64::try_from(text.len()).unwrap_or(u64::MAX);
        Self {
            device_name: name,
            rel_path: String::new(),
            path: None,
            kind: DetectedSourceKind::InlineCli { platform, text },
            site,
            role,
            inventory_pinned: false,
            byte_len,
            mtime_secs: 0,
            mtime_nanos: 0,
        }
    }

    /// Constructs a [`LazyDeviceSource`] wrapping a pre-lowered [`Arc<NeutralDeviceConfig>`].
    #[must_use]
    pub fn pre_lowered(device_name: impl Into<String>, device: Arc<NeutralDeviceConfig>) -> Self {
        let name = device_name.into();
        let site = infer_site_hint(&name, None);
        let role = infer_role_hint(&name).to_string();
        Self {
            device_name: name,
            rel_path: String::new(),
            path: None,
            kind: DetectedSourceKind::PreLowered(device),
            site,
            role,
            inventory_pinned: false,
            byte_len: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
        }
    }
}

/// Result of recursively discovering a configuration directory.
#[derive(Debug, Clone)]
pub struct DiscoveryReport {
    /// Canonicalized root directory that was scanned.
    pub scan_root: PathBuf,
    /// Discovered device sources sorted by collision-free device name.
    pub sources: BTreeMap<String, LazyDeviceSource>,
    /// Effective merged inventory (`explicit_inventory` over sidecar `inventory.json`), if any.
    pub inventory: Option<InventorySpec>,
    /// Number of candidate files skipped as non-config, binary, oversized, or empty.
    pub skipped_files: usize,
    /// Number of entries rejected for escaping the canonical sandbox root.
    pub rejected_sandbox_entries: usize,
}

/// Returns the UTF-8 file extension of `path`, if any.
pub fn path_ext(path: &Path) -> Option<&str> {
    path.extension().and_then(|s| s.to_str())
}

/// Returns the UTF-8 file name of `path`, falling back to `fallback`.
pub fn path_name_or<'a>(path: &'a Path, fallback: &'a str) -> &'a str {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback)
}

fn path_stem_or<'a>(path: &'a Path, fallback: &'a str) -> &'a str {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback)
}

/// Normalizes a relative path to forward-slash separators.
pub fn normalize_rel_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Returns `true` when `name` is a hidden or build/dependency directory skipped during scanning.
pub fn is_skipped_dir_name(name: &str) -> bool {
    const SKIP_DIRS: &[&str] = &[
        "node_modules",
        "target",
        "__pycache__",
        ".git",
        ".venv",
        "venv",
        "dist",
        "build",
    ];
    name.starts_with('.') || SKIP_DIRS.contains(&name)
}

/// Returns `true` when `path` is a known metadata or override JSON sidecar.
pub fn is_metadata_json(path: &Path) -> bool {
    const METADATA_JSON_FILES: &[&str] = &[
        "inventory.json",
        "topology.json",
        "layer1_topology.json",
        "facts.json",
        "isp_configuration.json",
        "manifest.json",
        "package.json",
        "package-lock.json",
        "tsconfig.json",
    ];
    let lower = path_name_or(path, "").to_ascii_lowercase();
    METADATA_JSON_FILES.contains(&lower.as_str()) || lower.ends_with(".override.json")
}

/// Returns `true` when a lowercase file stem matches a known operational-fact dump name.
pub fn is_known_operational_fact_name(stem_lower: &str) -> bool {
    const FACT_NAMES: &[&str] = &[
        "interface_status",
        "interfaces_status",
        "show_interface_status",
        "show_interfaces_status",
        "lldp",
        "lldp_neighbors",
        "lldp_neighbor",
        "show_lldp",
        "show_lldp_neighbors",
        "cdp",
        "cdp_neighbors",
        "cdp_neighbor",
        "show_cdp",
        "show_cdp_neighbors",
        "arp",
        "arp_table",
        "ip_arp",
        "show_arp",
        "show_ip_arp",
        "mac_table",
        "mac_address_table",
        "show_mac",
        "show_mac_address_table",
        "bgp_summary",
        "bgp_neighbors",
        "bgp_table",
        "show_bgp",
        "show_ip_bgp",
        "ospf_neighbors",
        "ospf_database",
        "show_ospf",
        "show_ip_ospf",
        "isis_neighbors",
        "isis_adjacencies",
        "route_table",
        "routing_table",
        "show_ip_route",
        "inventory",
        "ansible_inventory",
        "metadata",
        "meta",
        "facts",
        "device_facts",
        "network_facts",
        "collectors",
        "collector_metadata",
        "snapshot_metadata",
        "show_version",
        "transceivers",
        "optics",
        "environment",
        "sensors",
        "syslog",
        "tech_support",
        "show_tech",
        "layer1_topology",
        "topology",
        "manifest",
    ];
    let norm = stem_lower.replace('-', "_");
    FACT_NAMES.contains(&norm.as_str())
}

/// Returns `true` when a lowercase extension is known to be non-config.
pub fn is_non_config_extension(ext_lower: &str) -> bool {
    const NON_CONFIG_EXTS: &[&str] = &[
        "yml", "yaml", "toml", "xml", "html", "htm", "xhtml", "css", "scss", "less", "md",
        "markdown", "rst", "adoc", "tex", "log", "csv", "tsv", "xls", "xlsx", "pkl", "pickle",
        "msgpack", "avro", "parquet", "db", "sqlite", "sqlite3", "sql", "ndjson", "jsonl", "png",
        "jpg", "jpeg", "gif", "svg", "ico", "webp", "bmp", "pdf", "zip", "tar", "gz", "tgz", "bz2",
        "xz", "7z", "rar", "zst", "lz4", "pyc", "pyo", "so", "dylib", "dll", "exe", "bin", "o",
        "a", "rlib", "wasm", "pcap", "pcapng", "dat", "lock", "sum", "py", "pyi", "rs", "js",
        "mjs", "cjs", "ts", "tsx", "jsx", "go", "c", "h", "cpp", "hpp", "cc", "java", "kt", "rb",
        "php", "pl", "sh", "bash", "zsh", "fish", "ps1", "bat", "cmd", "mk", "cmake", "gradle",
        "tf", "tfvars", "hcl", "j2", "jinja", "jinja2", "pem", "key", "crt", "cer", "der", "p12",
        "pfx", "pub", "bak", "orig", "swp", "swo", "tmp", "diff", "patch",
    ];
    NON_CONFIG_EXTS.contains(&ext_lower)
}

/// Returns `true` when `path` is a known metadata sidecar, documentation file,
/// operational-fact dump, hidden file, or non-config binary/source extension.
#[must_use]
pub fn is_known_non_config_file(path: &Path) -> bool {
    const DOC_PREFIXES: &[&str] = &[
        "readme",
        "license",
        "changelog",
        "contributing",
        "copying",
        "notice",
    ];
    const BUILD_FILES: &[&str] = &[
        "cargo.toml",
        "cargo.lock",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "poetry.lock",
        "uv.lock",
        "makefile",
        "dockerfile",
        "jenkinsfile",
        "vagrantfile",
        "procfile",
        "gemfile",
        "codeowners",
        "requirements.txt",
        "constraints.txt",
    ];
    if is_metadata_json(path) {
        return true;
    }
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        if name.starts_with('.') {
            return true;
        }
        let lower = name.to_ascii_lowercase();
        if DOC_PREFIXES.iter().any(|p| lower.starts_with(p))
            || BUILD_FILES.contains(&lower.as_str())
        {
            return true;
        }
    }
    if let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        && is_known_operational_fact_name(&stem.to_ascii_lowercase())
    {
        return true;
    }
    path_ext(path).is_some_and(|ext| is_non_config_extension(&ext.to_ascii_lowercase()))
}

fn is_generic_config_stem(stem: &str) -> bool {
    let norm = stem.to_ascii_lowercase().replace('-', "_");
    matches!(
        norm.as_str(),
        "running_config"
            | "running"
            | "startup_config"
            | "startup"
            | "candidate_config"
            | "config"
            | "configuration"
            | "device_config"
            | "show_running_config"
            | "show_run"
            | "cli"
    )
}

/// Computes clean, collision-free device names for all discovered config files:
/// - `<device>/running-config` -> `<device>` (when unique)
/// - `<dir>/<device>.cfg` -> `<device>` (when unique)
/// - Collisions disambiguated via `<parent>/<device>` -> `<rel_without_ext>` -> `<rel_path>`.
#[must_use]
pub fn compute_device_names(scan_root: &Path, files: &[PathBuf]) -> Vec<String> {
    let mut entries: Vec<[String; 4]> = Vec::with_capacity(files.len());
    let mut counts: [BTreeMap<String, usize>; 3] = Default::default();

    for path in files {
        let stem = path_stem_or(path, "device").to_string();
        let rel = path.strip_prefix(scan_root).unwrap_or(path);
        let rel_no_ext = normalize_rel_path(&rel.with_extension(""));
        let rel_full = normalize_rel_path(rel);

        let parent = rel.parent().filter(|p| !p.as_os_str().is_empty());
        let parent_name = parent
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .filter(|&name| !name.eq_ignore_ascii_case("configs"));

        let (primary, secondary) = if is_generic_config_stem(&stem)
            && let (Some(p), Some(p_name)) = (parent, parent_name)
        {
            (p_name.to_string(), normalize_rel_path(p))
        } else {
            (stem, rel_no_ext.clone())
        };

        let cands = [primary, secondary, rel_no_ext, rel_full];
        for i in 0..3 {
            *counts[i].entry(cands[i].clone()).or_insert(0) += 1;
        }
        entries.push(cands);
    }

    entries
        .into_iter()
        .map(|cands| {
            let idx = (0..3)
                .find(|&i| counts[i].get(&cands[i]).copied() == Some(1))
                .unwrap_or(3);
            cands.into_iter().nth(idx).unwrap_or_default()
        })
        .collect()
}

/// Infers a coarse device role hint from a hostname or filename.
pub fn infer_role_hint(name: &str) -> &'static str {
    const ROLES: &[(&[&str], &str)] = &[
        (&["fw", "asa", "pan", "fgt", "forti", "srx"], "firewall"),
        (&["lb", "f5", "haproxy"], "load_balancer"),
        (&["sw", "access", "leaf", "tor"], "switch"),
        (
            &[
                "rtr", "router", "spine", "core", "edge", "border", "pe", "cr",
            ],
            "router",
        ),
    ];
    let lower = name.to_ascii_lowercase();
    ROLES
        .iter()
        .find_map(|(keys, role)| keys.iter().any(|k| lower.contains(k)).then_some(*role))
        .unwrap_or("device")
}

/// Infers a coarse site hint from a device name and optional relative parent directory.
pub fn infer_site_hint(dev_name: &str, rel_parent: Option<&str>) -> String {
    if let Some(parent) = rel_parent
        && !parent.is_empty()
        && !parent.eq_ignore_ascii_case("configs")
        && parent != dev_name
    {
        return parent
            .split_once('/')
            .map_or(parent, |(first, _)| first)
            .to_string();
    }
    ['/', '-', '_']
        .into_iter()
        .find_map(|sep| dev_name.split_once(sep).map(|(p, _)| p.to_string()))
        .unwrap_or_else(|| "fleet".to_string())
}

const NEUTRAL_JSON_KEYS: &[&str] = &[
    "neutral",
    "vendor_ext",
    "residual",
    "provenance",
    "system",
    "vrfs",
    "interfaces",
    "routing",
    "policy",
    "switching",
    "security",
    "overlays",
    "services",
    "management",
    "custom",
    "secrets",
    "dormant_structures",
];

fn sample_might_be_neutral_or_openconfig_json(sample: &str) -> bool {
    NEUTRAL_JSON_KEYS
        .iter()
        .any(|k| sample.contains(&format!("\"{k}\"")))
        || sample.contains("\"openconfig-")
        || sample.contains("\"network-instances\"")
}

/// Returns `true` when a sniffed text sample looks like YAML, markup, or script content rather than device config.
pub fn looks_like_non_config_sample(sample: &str) -> bool {
    const YAML_TOKENS: &[&str] = &[
        "!!python/",
        "__dict__:",
        "__state__:",
        "!!binary",
        "!!omap",
        "!!set",
    ];
    const FRONTMATTER: &[&str] = &["---\n", "---\r", "--- ", "%YAML "];
    const MARKUP_PREFIXES: &[&str] =
        &["<?xml", "<!doctype html", "<html", "<head", "<body", "<!--"];

    let trimmed = sample.trim_start_matches('\u{feff}').trim_start();
    if trimmed.is_empty()
        || YAML_TOKENS.iter().any(|t| trimmed.contains(t))
        || trimmed == "---"
        || FRONTMATTER.iter().any(|p| trimmed.starts_with(p))
        || trimmed.starts_with("#!/")
    {
        return true;
    }
    if trimmed.starts_with("- ")
        && [": ", ":\n", ":\r", "!!"]
            .iter()
            .any(|t| trimmed.contains(t))
    {
        return true;
    }
    let lower_prefix: String = trimmed
        .chars()
        .take(32)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    MARKUP_PREFIXES.iter().any(|p| lower_prefix.starts_with(p))
}

/// Sniffed prefix and file metadata returned by [`read_sniff_sample`].
#[derive(Debug, Clone)]
pub struct SniffSample {
    /// UTF-8 prefix sample of the file.
    pub text: String,
    /// Total file size in bytes.
    pub byte_len: u64,
    /// File modification timestamp (whole seconds since Unix epoch).
    pub mtime_secs: u64,
    /// Sub-second nanoseconds of file modification timestamp.
    pub mtime_nanos: u32,
}

/// Reads and validates a UTF-8 sniff prefix from `path`, returning `None` for empty, oversized, binary, or non-config files.
pub fn read_sniff_sample(path: &Path) -> Option<SniffSample> {
    let mut file = fs::File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CONFIG_FILE_BYTES {
        return None;
    }
    let mut buf = [0u8; SNIFF_BYTES];
    let n = file.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let sample = &buf[..n];
    if sample
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0c)))
    {
        return None;
    }
    let text = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(err) if err.error_len().is_none() => {
            std::str::from_utf8(&sample[..err.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return None,
    };
    if looks_like_non_config_sample(text) {
        return None;
    }
    let (mtime_secs, mtime_nanos) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
    Some(SniffSample {
        text: text.to_string(),
        byte_len: meta.len(),
        mtime_secs,
        mtime_nanos,
    })
}

const STANDALONE_ANY: &[(&[&str], StandaloneCodecKind)] = &[
    (
        &[
            "ltm virtual ",
            "ltm pool ",
            "ltm node ",
            "net self ",
            "sys global-settings",
        ],
        StandaloneCodecKind::F5Tmsh,
    ),
    (&["ASA Version "], StandaloneCodecKind::CiscoAsa),
    (
        &[
            "set deviceconfig ",
            "set rulebase ",
            "set network interface ",
        ],
        StandaloneCodecKind::PaloAlto,
    ),
    (&["add access-rule "], StandaloneCodecKind::Checkpoint),
    (
        &["frr version ", "frr defaults ", "net add "],
        StandaloneCodecKind::FrrCumulusSonic,
    ),
    (
        &["slb server ", "slb service-group ", "slb virtual-server "],
        StandaloneCodecKind::A10Slb,
    ),
    (
        &["echo \"System Configuration\""],
        StandaloneCodecKind::NokiaSros,
    ),
    (
        &["auto eth", "iface eth", "tc qdisc ", "ip route add "],
        StandaloneCodecKind::Linux,
    ),
];

const STANDALONE_PAIRS: &[(&str, &str, StandaloneCodecKind)] = &[
    ("nameif ", "security-level ", StandaloneCodecKind::CiscoAsa),
    ("<config ", "<devices>", StandaloneCodecKind::PaloAlto),
    (
        "set interface ",
        "ipv4-address ",
        StandaloneCodecKind::Checkpoint,
    ),
    (
        "configure {",
        "router \"Base\"",
        StandaloneCodecKind::NokiaSros,
    ),
];

const PLATFORM_NAME_HINTS: &[(&[&str], Platform)] = &[
    (&["junos", "juniper"], Platform::JuniperJunos),
    (&["eos", "arista"], Platform::AristaEos),
    (&["nxos", "nexus"], Platform::CiscoNxos),
    (&["iosxr", "cisco_xr"], Platform::CiscoXr),
    (&["fortios", "fortigate"], Platform::FortinetFortios),
    (&["vyos"], Platform::Vyos),
    (&["srl"], Platform::NokiaSrl),
    (&["aoscx", "aruba"], Platform::ArubaAoscx),
    (&["vrp", "huawei"], Platform::HuaweiVrp),
    (&["comware"], Platform::HpComware5),
    (&["procurve"], Platform::HpProcurve),
    (&["fastiron", "ruckus"], Platform::RuckusFastiron),
];

/// Classifies a config file from its `4 KiB` sniff sample without parsing any AST.
///
/// Returns `None` for JSON files that do not resemble Neutral IR or `OpenConfig`.
#[must_use]
pub fn classify_source_from_sniff(path: &Path, sample: &str) -> Option<DetectedSourceKind> {
    let trimmed = sample.trim_start_matches('\u{feff}').trim_start();
    if path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
    {
        return sample_might_be_neutral_or_openconfig_json(trimmed)
            .then_some(DetectedSourceKind::StructuredJson);
    }

    for (needles, kind) in STANDALONE_ANY {
        if needles.iter().any(|n| sample.contains(n)) {
            return Some(DetectedSourceKind::StandaloneCli(*kind));
        }
    }
    for (a, b, kind) in STANDALONE_PAIRS {
        if sample.contains(a) && sample.contains(b) {
            return Some(DetectedSourceKind::StandaloneCli(*kind));
        }
    }
    if (sample.contains("\nfrontend ") || sample.starts_with("frontend "))
        && (sample.contains("\nbackend ") || sample.contains("default_backend "))
    {
        return Some(DetectedSourceKind::StandaloneCli(
            StandaloneCodecKind::HaProxy,
        ));
    }

    let fast = detect_platform_with_confidence(sample);
    let mut plat = detect_platform_override(fast.platform, sample);
    if fast.confidence == DetectionConfidence::Low
        && matches!(plat, Platform::Generic | Platform::CiscoIos)
    {
        let lower_name = path_name_or(path, "").to_ascii_lowercase();
        if let Some((_, hint)) = PLATFORM_NAME_HINTS
            .iter()
            .find(|(keys, _)| keys.iter().any(|k| lower_name.contains(k)))
        {
            plat = *hint;
        }
    }

    Some(DetectedSourceKind::CoreCli(plat))
}

struct WalkStats {
    files: Vec<PathBuf>,
    rejected_sandbox_entries: usize,
}

fn collect_sandboxed_files_recursive(
    canon_root: &Path,
    dir: &Path,
    depth: usize,
    tracker: &mut DirCycleTracker,
    stats: &mut WalkStats,
) {
    if depth > MAX_SCAN_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    for entry in entries.flatten() {
        let entry_path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let is_symlink = ft.is_symlink();
        let resolved = match resolve_sandboxed_entry(canon_root, &entry_path, is_symlink) {
            Ok(p) => p,
            Err(SandboxError::PathSandboxViolation(_)) => {
                stats.rejected_sandbox_entries += 1;
                continue;
            }
            Err(_) => continue,
        };

        let is_dir = if is_symlink {
            resolved.is_dir()
        } else {
            ft.is_dir()
        };
        if is_dir {
            if let Some(name) = entry.file_name().to_str()
                && is_skipped_dir_name(name)
            {
                continue;
            }
            if tracker.try_visit(&resolved) {
                collect_sandboxed_files_recursive(canon_root, &resolved, depth + 1, tracker, stats);
            }
            continue;
        }

        let is_file = if is_symlink {
            resolved.is_file()
        } else {
            ft.is_file()
        };
        if is_file && !is_known_non_config_file(&entry_path) {
            // Retain the sandbox-relative lexical path for collision-free naming
            // (after verifying its canonical target stays inside `canon_root`).
            stats.files.push(entry_path);
        }
    }
}

/// Recursively discovers all candidate device configurations inside `dir` with
/// strict sandbox containment, cycle tracking, `inventory.json` sidecar support,
/// collision-free naming, and zero upfront AST parsing.
///
/// # Errors
///
/// Returns [`SandboxError::NotFound`] if `dir` does not exist or
/// [`SandboxError::BadRequest`] if `dir` is not a directory.
pub fn discover_config_dir(
    dir: &Path,
    explicit_inventory: Option<&InventorySpec>,
) -> Result<DiscoveryReport, SandboxError> {
    let canon_root = fs::canonicalize(dir).map_err(|err| {
        SandboxError::NotFound(format!(
            "config directory '{}' cannot be resolved: {err}",
            dir.display()
        ))
    })?;
    if !canon_root.is_dir() {
        return Err(SandboxError::BadRequest(format!(
            "path '{}' is not a directory",
            dir.display()
        )));
    }

    let sidecar_inv = InventorySpec::load_sidecar(&canon_root);
    let effective_inventory = match (explicit_inventory, sidecar_inv) {
        (Some(explicit), Some(sidecar)) => Some(explicit.clone().with_fallback(sidecar)),
        (Some(explicit), None) => Some(explicit.clone()),
        (None, Some(sidecar)) => Some(sidecar),
        (None, None) => None,
    };

    let mut tracker = DirCycleTracker::new();
    tracker.try_visit(&canon_root);
    let mut walk = WalkStats {
        files: Vec::new(),
        rejected_sandbox_entries: 0,
    };
    collect_sandboxed_files_recursive(&canon_root, &canon_root, 0, &mut tracker, &mut walk);
    walk.files.sort();

    let mut accepted_paths = Vec::with_capacity(walk.files.len());
    let mut accepted_meta = Vec::with_capacity(walk.files.len());
    let mut skipped_files = 0_usize;

    for path in walk.files {
        let Some(sample) = read_sniff_sample(&path) else {
            skipped_files += 1;
            continue;
        };
        let Some(kind) = classify_source_from_sniff(&path, &sample.text) else {
            skipped_files += 1;
            continue;
        };
        accepted_paths.push(path);
        accepted_meta.push((kind, sample.byte_len, sample.mtime_secs, sample.mtime_nanos));
    }

    let names = compute_device_names(&canon_root, &accepted_paths);
    let mut sources = BTreeMap::new();

    for ((path, (mut kind, byte_len, mtime_secs, mtime_nanos)), dev_name) in
        accepted_paths.into_iter().zip(accepted_meta).zip(names)
    {
        let rel = path.strip_prefix(&canon_root).unwrap_or(&path);
        let rel_path = normalize_rel_path(rel);
        let rel_parent = rel
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(normalize_rel_path);

        let mut site = infer_site_hint(&dev_name, rel_parent.as_deref());
        let mut role = infer_role_hint(&dev_name).to_string();
        let mut inventory_pinned = false;

        if let Some(inv) = &effective_inventory
            && let Some(matched) = inv.resolve(&dev_name)
        {
            kind = DetectedSourceKind::CoreCli(matched.platform);
            if let Some(s) = matched.site {
                site = s;
            }
            if let Some(r) = matched.role {
                role = r;
            }
            inventory_pinned = true;
        }

        sources.insert(
            dev_name.clone(),
            LazyDeviceSource {
                device_name: dev_name,
                rel_path,
                path: Some(path),
                kind,
                site,
                role,
                inventory_pinned,
                byte_len,
                mtime_secs,
                mtime_nanos,
            },
        );
    }

    Ok(DiscoveryReport {
        scan_root: canon_root,
        sources,
        inventory: effective_inventory,
        skipped_files,
        rejected_sandbox_entries: walk.rejected_sandbox_entries,
    })
}

/// Parses a load-balancer configuration using an in-place neutral-config callback.
pub fn parse_lb_codec(text: &str, f: fn(&str, &mut NeutralConfig)) -> NeutralDeviceConfig {
    let mut neutral = NeutralConfig::default();
    f(text, &mut neutral);
    DeviceConfig::from_neutral(neutral)
}

fn parse_standalone_source(
    kind: StandaloneCodecKind,
    text: &str,
) -> Result<NeutralDeviceConfig, SandboxError> {
    match kind {
        StandaloneCodecKind::CiscoAsa => {
            Ok(DeviceConfig::from_neutral(parse_cisco_asa_config(text)))
        }
        StandaloneCodecKind::PaloAlto => {
            Ok(DeviceConfig::from_neutral(parse_palo_alto_config(text)))
        }
        StandaloneCodecKind::PaloAltoIon => {
            Ok(DeviceConfig::from_neutral(parse_palo_alto_ion_config(text)))
        }
        StandaloneCodecKind::Checkpoint => {
            Ok(DeviceConfig::from_neutral(parse_checkpoint_config(text)))
        }
        StandaloneCodecKind::FrrCumulusSonic => Ok(DeviceConfig::from_neutral(
            parse_frr_cumulus_sonic_config(text),
        )),
        StandaloneCodecKind::NokiaSros => {
            Ok(DeviceConfig::from_neutral(parse_nokia_sros_config(text)))
        }
        StandaloneCodecKind::F5Tmsh => Ok(DeviceConfig::from_neutral(parse_f5_tmsh_config(text))),
        StandaloneCodecKind::F5Bigip => Ok(parse_lb_codec(text, parse_f5_bigip_lb)),
        StandaloneCodecKind::A10Slb => Ok(parse_lb_codec(text, parse_a10_slb)),
        StandaloneCodecKind::HaProxy => Ok(parse_lb_codec(text, parse_haproxy_lb)),
        StandaloneCodecKind::Fastpath => {
            Ok(DeviceConfig::from_neutral(parse_fastpath_config(text)))
        }
        StandaloneCodecKind::Mrv => Ok(DeviceConfig::from_neutral(parse_mrv_config(text))),
        StandaloneCodecKind::Linux => parse_linux_network_config(text)
            .map_err(|err| SandboxError::BadRequest(format!("linux parse error: {err}"))),
    }
}

fn parse_structured_json_source(
    dev_name: &str,
    text: &str,
) -> Result<NeutralDeviceConfig, SandboxError> {
    let val: serde_json::Value = serde_json::from_str(text).map_err(|err| {
        SandboxError::BadRequest(format!("invalid JSON config for '{dev_name}': {err}"))
    })?;
    let Some(map) = val.as_object() else {
        return Err(SandboxError::BadRequest(format!(
            "JSON config for '{dev_name}' must be a JSON object"
        )));
    };
    if map.keys().any(|k| NEUTRAL_JSON_KEYS.contains(&k.as_str())) {
        if let Ok(dev_cfg) = serde_json::from_str::<NeutralDeviceConfig>(text) {
            return Ok(dev_cfg);
        }
        if let Ok(neutral) = serde_json::from_str::<NeutralConfig>(text) {
            return Ok(DeviceConfig::from_neutral(neutral));
        }
    }
    if map
        .keys()
        .any(|k| k.starts_with("openconfig-") || k == "network-instances")
    {
        let oc = parse_openconfig_json(dev_name, text).map_err(|err| {
            SandboxError::BadRequest(format!("openconfig parse error for '{dev_name}': {err}"))
        })?;
        return Ok(DeviceConfig::from_neutral(oc));
    }
    Err(SandboxError::BadRequest(format!(
        "unrecognized structured JSON schema for '{dev_name}'"
    )))
}

fn hydrate_core_cli_text(
    dev_name: &str,
    platform: Platform,
    text: &str,
    inventory_pinned: bool,
    opts: LoweringOptions,
) -> Result<NeutralDeviceConfig, SandboxError> {
    let preprocessed = preprocess_config_text(platform, text);
    let initial = Tree::from_str(platform, &preprocessed)
        .ok()
        .and_then(|tree| lower_tree_with_opts(&tree, opts).ok());

    if !inventory_pinned {
        let should_try_best_fit = match &initial {
            None => true,
            Some(dev) => {
                let effective = preprocessed
                    .lines()
                    .filter(|l| {
                        let t = l.trim();
                        !t.is_empty()
                            && !t.starts_with('!')
                            && !t.starts_with(';')
                            && !t.starts_with('#')
                            && !t.eq_ignore_ascii_case("exit")
                    })
                    .count()
                    .max(1);
                let res_leaves = dev
                    .residual
                    .tree
                    .arena
                    .iter()
                    .filter(|(_, n)| n.parent.is_some() && n.is_leaf())
                    .count();
                #[allow(clippy::cast_precision_loss)]
                let ratio = res_leaves as f64 / effective as f64;
                ratio > HIGH_RESIDUAL_RATIO_THRESHOLD
            }
        };
        if should_try_best_fit {
            let high_conf_match = initial.is_some() && {
                let det = detect_platform_with_confidence(text);
                det.confidence == DetectionConfidence::High && det.platform == platform
            };
            if !high_conf_match {
                let best = detect_platform_best_fit(text, Some(platform));
                if best.platform != platform {
                    let best_pre = preprocess_config_text(best.platform, text);
                    if let Ok(tree) = Tree::from_str(best.platform, &best_pre)
                        && let Ok(dev) = lower_tree_with_opts(&tree, opts)
                    {
                        return Ok(dev);
                    }
                }
            }
        }
    }

    if let Some(dev) = initial {
        return Ok(dev);
    }

    let tree = Tree::from_str(platform, &preprocessed).map_err(|err| {
        SandboxError::BadRequest(format!("failed to parse device '{dev_name}': {err}"))
    })?;
    lower_tree_with_opts(&tree, opts).map_err(|err| {
        SandboxError::BadRequest(format!("failed to lower device '{dev_name}': {err}"))
    })
}

fn read_source_text(
    source: &LazyDeviceSource,
    canon_root: Option<&Path>,
) -> Result<String, SandboxError> {
    let path = source.path.as_deref().ok_or_else(|| {
        SandboxError::BadRequest(format!(
            "file-backed device '{}' has no path",
            source.device_name
        ))
    })?;
    if let Some(root) = canon_root {
        read_sandboxed_file_to_string(root, path, MAX_CONFIG_FILE_BYTES)
    } else {
        crate::sandbox::check_file_size_limit(path, MAX_CONFIG_FILE_BYTES)?;
        fs::read_to_string(path)
            .map_err(|err| SandboxError::Io(format!("failed to read '{}': {err}", path.display())))
    }
}

/// Hydrates a [`LazyDeviceSource`] into an [`Arc<NeutralDeviceConfig>`] on demand.
///
/// Enforces sandbox containment (when `canon_root` is provided) and
/// [`MAX_CONFIG_FILE_BYTES`] before reading disk-backed configs. `PreLowered`
/// sources return a zero-copy `Arc::clone`.
///
/// # Errors
///
/// Returns [`SandboxError`] if sandbox verification, file size checks, I/O,
/// parsing, or lowering fails.
pub fn hydrate_device_source_arc(
    source: &LazyDeviceSource,
    canon_root: Option<&Path>,
    opts: LoweringOptions,
) -> Result<Arc<NeutralDeviceConfig>, SandboxError> {
    match &source.kind {
        DetectedSourceKind::PreLowered(dev) => Ok(Arc::clone(dev)),
        DetectedSourceKind::InlineCli { platform, text } => hydrate_core_cli_text(
            &source.device_name,
            *platform,
            text,
            source.inventory_pinned,
            opts,
        )
        .map(Arc::new),
        DetectedSourceKind::CoreCli(platform) => {
            let text = read_source_text(source, canon_root)?;
            hydrate_core_cli_text(
                &source.device_name,
                *platform,
                &text,
                source.inventory_pinned,
                opts,
            )
            .map(Arc::new)
        }
        DetectedSourceKind::StandaloneCli(codec) => {
            let text = read_source_text(source, canon_root)?;
            parse_standalone_source(*codec, &text).map(Arc::new)
        }
        DetectedSourceKind::StructuredJson => {
            let text = read_source_text(source, canon_root)?;
            parse_structured_json_source(&source.device_name, &text).map(Arc::new)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hc_discovery_test_{tag}_{}_{id}",
                std::process::id()
            ));
            if path.exists() {
                let _ = fs::remove_dir_all(&path);
            }
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn write(&self, rel: &str, contents: &str) -> PathBuf {
            let p = self.path.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&p, contents).expect("write fixture");
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn inventory_spec_precedence_and_json_roundtrip() {
        let dir = TempDir::new("inv");
        let mut inv = InventorySpec {
            schema_version: 1,
            default_platform: Some("CISCO_IOS".to_string()),
            devices: BTreeMap::new(),
            rules: vec![InventoryRuleSpec {
                pattern: "branch-*-sw*".to_string(),
                platform: "HP_PROCURVE".to_string(),
                site: Some("branch".to_string()),
                role: Some("switch".to_string()),
            }],
        };
        inv.devices.insert(
            "dc-leaf-pod-04".to_string(),
            InventoryDeviceSpec {
                platform: "ARISTA_EOS".to_string(),
                site: Some("pod".to_string()),
                role: Some("leaf".to_string()),
                confidence: Some("high".to_string()),
                residual_ratio: Some(0.01),
                reason: Some("header".to_string()),
            },
        );

        let inv_path = dir.path.join(DEFAULT_INVENTORY_FILENAME);
        inv.write_to_file(&inv_path).expect("write inventory");
        let loaded = InventorySpec::load_sidecar(&dir.path).expect("load sidecar");
        assert_eq!(loaded, inv);

        // Exact + case-insensitive match
        let leaf = loaded.resolve("DC-LEAF-POD-04").expect("case-insensitive");
        assert_eq!(leaf.platform, Platform::AristaEos);
        assert_eq!(leaf.site.as_deref(), Some("pod"));

        // Glob rule match
        let sw = loaded.resolve("branch-01-mdf-sw01").expect("glob match");
        assert_eq!(sw.platform, Platform::HpProcurve);
        assert_eq!(sw.role.as_deref(), Some("switch"));

        // Default platform fallback
        let fallback = loaded.resolve("unknown-rtr-01").expect("default");
        assert_eq!(fallback.platform, Platform::CiscoIos);
    }

    #[test]
    fn discovery_supports_flat_batfish_nested_and_disambiguates_collisions() {
        let dir = TempDir::new("layouts");
        dir.write(
            "flat_r1.cfg",
            "hostname flat_r1\ninterface Loopback0\n ip address 10.0.0.1 255.255.255.255\n",
        );
        dir.write(
            "configs/bf_r2.cfg",
            "hostname bf_r2\ninterface Loopback0\n ip address 10.0.0.2 255.255.255.255\n",
        );
        dir.write(
            "dc1/core1/running-config",
            "hostname core1\ninterface Loopback0\n ip address 10.0.0.3 255.255.255.255\n",
        );
        // Colliding filenames across two sites
        dir.write(
            "dc1/edge.cfg",
            "hostname dc1_edge\ninterface Loopback0\n ip address 10.0.1.1 255.255.255.255\n",
        );
        dir.write(
            "dc2/edge.cfg",
            "hostname dc2_edge\ninterface Loopback0\n ip address 10.0.2.1 255.255.255.255\n",
        );
        // Sidecars that MUST be skipped as config files
        dir.write(
            "inventory.json",
            "{\"schema_version\":1,\"default_platform\":\"ARISTA_EOS\"}\n",
        );
        dir.write("topology.json", "{\"edges\":[]}\n");
        dir.write("layer1_topology.json", "{\"edges\":[]}\n");
        dir.write("README.md", "# Docs\n");

        let report = discover_config_dir(&dir.path, None).expect("discover");
        let keys: Vec<&str> = report.sources.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            vec!["bf_r2", "core1", "dc1/edge", "dc2/edge", "flat_r1"]
        );
        assert!(
            !report.sources.contains_key("inventory"),
            "inventory.json must not be discovered as a device"
        );
        assert!(
            !report.sources.contains_key("topology"),
            "topology.json must not be discovered as a device"
        );
        // Sidecar inventory.json was applied to all devices
        assert!(report.inventory.is_some());
        for src in report.sources.values() {
            assert!(src.inventory_pinned);
            assert_eq!(src.kind, DetectedSourceKind::CoreCli(Platform::AristaEos));
        }
    }

    #[test]
    fn discovery_registers_standalone_and_json_lazily_without_upfront_ast_parsing() {
        let dir = TempDir::new("lazy_codecs");
        // ASA standalone config
        dir.write(
            "fw1.cfg",
            "ASA Version 9.16(1)\nhostname fw1\ninterface GigabitEthernet0/0\n nameif outside\n security-level 0\n ip address 192.0.2.1 255.255.255.0\n",
        );
        // FRR/SONiC standalone config
        dir.write(
            "leaf1.conf",
            "frr version 8.4\nfrr defaults traditional\nhostname leaf1\n",
        );
        // Neutral JSON with deliberately malformed body AFTER the 4 KiB sniff header:
        // proves discovery did NOT run serde_json::from_str on the file!
        let mut padded_json = String::from("{\"interfaces\": {}, \"padding\": \"");
        padded_json.push_str(&"x".repeat(SNIFF_BYTES + 256));
        padded_json.push_str("\" <<< MALFORMED_TRAILING_JSON");
        dir.write("json_dev.json", &padded_json);

        let report = discover_config_dir(&dir.path, None).expect("discover");
        assert_eq!(
            report.sources["fw1"].kind,
            DetectedSourceKind::StandaloneCli(StandaloneCodecKind::CiscoAsa)
        );
        assert_eq!(
            report.sources["leaf1"].kind,
            DetectedSourceKind::StandaloneCli(StandaloneCodecKind::FrrCumulusSonic)
        );
        assert_eq!(
            report.sources["json_dev"].kind,
            DetectedSourceKind::StructuredJson
        );

        // Hydrating valid ASA works on demand
        let fw1 = hydrate_device_source_arc(
            &report.sources["fw1"],
            Some(&report.scan_root),
            LoweringOptions::default(),
        )
        .expect("hydrate ASA");
        assert_eq!(fw1.neutral.hostname(), Some("fw1"));

        // Hydrating the malformed JSON fails ONLY at hydration time, not discovery time
        let err = hydrate_device_source_arc(
            &report.sources["json_dev"],
            Some(&report.scan_root),
            LoweringOptions::default(),
        )
        .expect_err("malformed json must fail on hydration");
        assert!(matches!(err, SandboxError::BadRequest(_)));
    }

    #[cfg(unix)]
    #[test]
    fn discovery_blocks_symlink_escapes_and_terminates_on_cycles() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new("sandbox_walk");
        let outside = TempDir::new("sandbox_outside");
        let secret = outside.write("secret.cfg", "hostname secret\n");

        dir.write("configs/good.cfg", "hostname good\n");
        symlink(&secret, dir.path.join("configs/evil.cfg")).expect("escape symlink");
        symlink(&dir.path, dir.path.join("configs/loop_dir")).expect("cyclic symlink");

        // Oversized file > 16 MiB
        let big = dir.path.join("configs/huge.cfg");
        let f = fs::File::create(&big).expect("create huge");
        f.set_len(MAX_CONFIG_FILE_BYTES + 1).expect("set len");
        drop(f);

        let report = discover_config_dir(&dir.path, None).expect("discover");
        let keys: Vec<&str> = report.sources.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["good"]);
        assert!(
            report.rejected_sandbox_entries >= 1,
            "escape symlink must be counted as rejected"
        );
        assert!(
            report.skipped_files >= 1,
            "oversized file must be counted as skipped"
        );
    }

    #[test]
    fn hydrate_preprocesses_curly_brace_junos_and_shares_prelowered_arc() {
        let dir = TempDir::new("junos_brace");
        dir.write(
            "j1.conf",
            "system {\n    host-name j1;\n}\ninterfaces {\n    lo0 {\n        unit 0 {\n            family inet {\n                address 10.255.0.1/32;\n            }\n        }\n    }\n}\n",
        );

        let report = discover_config_dir(&dir.path, None).expect("discover");
        let dev = hydrate_device_source_arc(
            &report.sources["j1"],
            Some(&report.scan_root),
            LoweringOptions::default(),
        )
        .expect("hydrate junos");
        assert_eq!(dev.neutral.hostname(), Some("j1"));

        let pre = LazyDeviceSource::pre_lowered("j1_pre", Arc::clone(&dev));
        let hydrated_pre =
            hydrate_device_source_arc(&pre, None, LoweringOptions::default()).expect("prelowered");
        assert!(Arc::ptr_eq(&dev, &hydrated_pre));
    }
}
