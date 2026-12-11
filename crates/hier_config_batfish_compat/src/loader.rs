//! Batfish snapshot directory loader with path confinement, resource budgets,
//! vendor platform detection, and `hier_config_ir` lowering.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use hier_config_core::{Platform, config_from_text};
use hier_config_ir::{Ipv4Prefix, Ipv6Prefix, lower_tree};
use hier_config_topology::{
    HostEndpoint, Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface,
};
use serde::Deserialize;

/// Default maximum number of files loaded from a single Batfish snapshot.
pub const DEFAULT_MAX_SNAPSHOT_FILES: usize = 1_024;

/// Default maximum cumulative byte budget loaded from a single Batfish snapshot (64 MiB).
pub const DEFAULT_MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

/// Resource limits enforced by [`BatfishSnapshotLoader`] while reading untrusted
/// Batfish snapshot directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotLoadConfig {
    /// Maximum number of files permitted across `configs/`, `hosts/`, and `batfish/`.
    pub max_files: usize,
    /// Maximum cumulative size in bytes permitted across all loaded files.
    pub max_total_bytes: u64,
}

impl Default for SnapshotLoadConfig {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_SNAPSHOT_FILES,
            max_total_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
        }
    }
}

impl SnapshotLoadConfig {
    /// Creates a [`SnapshotLoadConfig`] with default resource limits.
    pub const fn new() -> Self {
        Self {
            max_files: DEFAULT_MAX_SNAPSHOT_FILES,
            max_total_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
        }
    }

    /// Overrides the maximum number of files allowed per snapshot.
    #[must_use]
    pub const fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files;
        self
    }

    /// Overrides the maximum cumulative byte budget allowed per snapshot.
    #[must_use]
    pub const fn with_max_total_bytes(mut self, max_total_bytes: u64) -> Self {
        self.max_total_bytes = max_total_bytes;
        self
    }
}

/// Typed errors returned by [`BatfishSnapshotLoader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotLoadError {
    /// Snapshot root directory does not exist, cannot be canonicalized, or is not a directory.
    InvalidSnapshotRoot {
        /// Supplied snapshot root path.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
    /// A path escaped the canonicalized snapshot root via `..` or an external symlink.
    PathTraversal {
        /// Offending path.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
    /// Snapshot exceeded [`SnapshotLoadConfig::max_files`].
    FileLimitExceeded {
        /// Configured file-count limit.
        limit: usize,
        /// Attempted file count.
        attempted: usize,
    },
    /// Snapshot exceeded [`SnapshotLoadConfig::max_total_bytes`].
    ByteBudgetExceeded {
        /// Configured cumulative byte limit.
        limit: u64,
        /// Attempted cumulative byte total.
        attempted: u64,
    },
    /// Filesystem I/O error while reading a snapshot file or directory.
    Io {
        /// Path being accessed.
        path: PathBuf,
        /// Error message.
        message: String,
    },
    /// JSON deserialization failure in `hosts/*.json` or `batfish/layer1_topology.json`.
    Json {
        /// Path to the JSON file.
        path: PathBuf,
        /// Error message.
        message: String,
    },
    /// Device configuration failed to parse with `hier_config_core`.
    ConfigParse {
        /// Path to the device config file.
        path: PathBuf,
        /// Detected vendor platform.
        platform: Platform,
        /// Error message.
        message: String,
    },
    /// Device configuration failed to lower with `hier_config_ir`.
    ConfigLower {
        /// Path to the device config file.
        path: PathBuf,
        /// Detected vendor platform.
        platform: Platform,
        /// Error message.
        message: String,
    },
    /// Host JSON file contained an invalid IP prefix or gateway definition.
    InvalidHostConfig {
        /// Path to the host JSON file.
        path: PathBuf,
        /// Error message.
        message: String,
    },
}

impl fmt::Display for SnapshotLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshotRoot { path, reason } => {
                write!(f, "invalid snapshot root '{}': {reason}", path.display())
            }
            Self::PathTraversal { path, reason } => {
                write!(
                    f,
                    "path traversal rejected for '{}': {reason}",
                    path.display()
                )
            }
            Self::FileLimitExceeded { limit, attempted } => {
                write!(
                    f,
                    "snapshot file limit exceeded: attempted {attempted} files (limit {limit})"
                )
            }
            Self::ByteBudgetExceeded { limit, attempted } => {
                write!(
                    f,
                    "snapshot byte budget exceeded: attempted {attempted} bytes (limit {limit})"
                )
            }
            Self::Io { path, message } => {
                write!(f, "I/O error reading '{}': {message}", path.display())
            }
            Self::Json { path, message } => {
                write!(f, "invalid JSON in '{}': {message}", path.display())
            }
            Self::ConfigParse {
                path,
                platform,
                message,
            } => {
                write!(
                    f,
                    "failed to parse '{}' as {}: {message}",
                    path.display(),
                    platform.as_str()
                )
            }
            Self::ConfigLower {
                path,
                platform,
                message,
            } => {
                write!(
                    f,
                    "failed to lower '{}' as {}: {message}",
                    path.display(),
                    platform.as_str()
                )
            }
            Self::InvalidHostConfig { path, message } => {
                write!(f, "invalid host config '{}': {message}", path.display())
            }
        }
    }
}

impl Error for SnapshotLoadError {}

/// Result of loading a Batfish snapshot directory via [`BatfishSnapshotLoader`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSnapshot {
    /// Assembled multi-device [`NetworkSnapshot`].
    pub snapshot: NetworkSnapshot,
    /// Canonicalized snapshot root directory.
    pub root: PathBuf,
    /// Detected [`Platform`] per canonical device name.
    pub device_platforms: BTreeMap<String, Platform>,
    /// Total number of snapshot files read.
    pub files_loaded: usize,
    /// Cumulative number of bytes read across all snapshot files.
    pub bytes_loaded: u64,
}

/// Loader for standard Batfish snapshot directories (`configs/`, `hosts/*.json`,
/// `batfish/layer1_topology.json`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatfishSnapshotLoader {
    config: SnapshotLoadConfig,
}

impl BatfishSnapshotLoader {
    /// Creates a [`BatfishSnapshotLoader`] with default resource budgets.
    pub const fn new() -> Self {
        Self {
            config: SnapshotLoadConfig::new(),
        }
    }

    /// Creates a [`BatfishSnapshotLoader`] with custom [`SnapshotLoadConfig`] limits.
    pub const fn with_config(config: SnapshotLoadConfig) -> Self {
        Self { config }
    }

    /// Returns the active [`SnapshotLoadConfig`].
    pub const fn config(&self) -> SnapshotLoadConfig {
        self.config
    }

    /// Canonicalizes `candidate` and verifies it is strictly confined inside
    /// `canonical_root`, rejecting `..` components and symlinks escaping `canonical_root`.
    ///
    /// # Errors
    /// Returns [`SnapshotLoadError::PathTraversal`] if `candidate` contains parent
    /// directory traversal segments or resolves outside `canonical_root`, or
    /// [`SnapshotLoadError::Io`] if the path cannot be resolved.
    pub fn confine_path(
        &self,
        canonical_root: &Path,
        candidate: &Path,
    ) -> Result<PathBuf, SnapshotLoadError> {
        let _ = self.config;
        if candidate
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(SnapshotLoadError::PathTraversal {
                path: candidate.to_path_buf(),
                reason: "path contains '..' parent directory component".to_string(),
            });
        }

        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            canonical_root.join(candidate)
        };

        let meta = fs::symlink_metadata(&joined).map_err(|err| SnapshotLoadError::Io {
            path: joined.clone(),
            message: err.to_string(),
        })?;

        let canonical = fs::canonicalize(&joined).map_err(|err| {
            if meta.file_type().is_symlink() {
                SnapshotLoadError::PathTraversal {
                    path: joined.clone(),
                    reason: format!("symlink could not be resolved inside snapshot root: {err}"),
                }
            } else {
                SnapshotLoadError::Io {
                    path: joined.clone(),
                    message: err.to_string(),
                }
            }
        })?;

        if !canonical.starts_with(canonical_root) {
            return Err(SnapshotLoadError::PathTraversal {
                path: joined,
                reason: format!(
                    "resolved path '{}' escapes snapshot root '{}'",
                    canonical.display(),
                    canonical_root.display()
                ),
            });
        }

        Ok(canonical)
    }

    /// Loads a Batfish snapshot directory into a [`LoadedSnapshot`].
    ///
    /// # Errors
    /// Returns [`SnapshotLoadError`] if the snapshot root is invalid, a path
    /// attempts traversal/symlink escape, file or byte budgets are exceeded,
    /// or any config/host/layer1 file is malformed.
    pub fn load(&self, snapshot_dir: &Path) -> Result<LoadedSnapshot, SnapshotLoadError> {
        let canonical_root = fs::canonicalize(snapshot_dir).map_err(|err| {
            SnapshotLoadError::InvalidSnapshotRoot {
                path: snapshot_dir.to_path_buf(),
                reason: err.to_string(),
            }
        })?;
        if !canonical_root.is_dir() {
            return Err(SnapshotLoadError::InvalidSnapshotRoot {
                path: canonical_root,
                reason: "snapshot root is not a directory".to_string(),
            });
        }

        let mut tracker = BudgetTracker::new(self.config);
        let mut snapshot = NetworkSnapshot::new();
        let mut device_platforms = BTreeMap::new();

        self.load_configs(
            &canonical_root,
            &mut tracker,
            &mut snapshot,
            &mut device_platforms,
        )?;
        self.load_hosts(&canonical_root, &mut tracker, &mut snapshot)?;
        self.load_layer1(&canonical_root, &mut tracker, &mut snapshot)?;

        Ok(LoadedSnapshot {
            snapshot,
            root: canonical_root,
            device_platforms,
            files_loaded: tracker.files_loaded,
            bytes_loaded: tracker.bytes_loaded,
        })
    }

    fn load_configs(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
        device_platforms: &mut BTreeMap<String, Platform>,
    ) -> Result<(), SnapshotLoadError> {
        let configs_dir = canonical_root.join("configs");
        if !configs_dir.exists() {
            return Ok(());
        }
        let confined_dir = self.confine_path(canonical_root, &configs_dir)?;
        if !confined_dir.is_dir() {
            return Ok(());
        }

        for entry_path in collect_sorted_entries(&confined_dir)? {
            let confined_file = self.confine_path(canonical_root, &entry_path)?;
            if !confined_file.is_file() {
                continue;
            }
            let file_name = entry_path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            if file_name.starts_with('.') {
                continue;
            }

            let raw_text = tracker.read_utf8_file(&confined_file)?;
            let platform = detect_platform(&raw_text, Some(file_name));
            let cleaned_text = strip_rancid_headers(&raw_text);
            let tree = config_from_text(platform, &cleaned_text).map_err(|err| {
                SnapshotLoadError::ConfigParse {
                    path: confined_file.clone(),
                    platform,
                    message: err.to_string(),
                }
            })?;
            let device = lower_tree(&tree).map_err(|err| SnapshotLoadError::ConfigLower {
                path: confined_file.clone(),
                platform,
                message: err.to_string(),
            })?;
            let fallback_name = entry_path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or(file_name)
                .to_string();
            let device_name = device
                .model
                .hostname
                .clone()
                .filter(|name| !name.is_empty())
                .unwrap_or(fallback_name);

            device_platforms.insert(device_name.clone(), platform);
            *snapshot = std::mem::take(snapshot).with_device(device_name, device);
        }

        Ok(())
    }

    fn load_hosts(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
    ) -> Result<(), SnapshotLoadError> {
        let hosts_dir = canonical_root.join("hosts");
        if !hosts_dir.exists() {
            return Ok(());
        }
        let confined_dir = self.confine_path(canonical_root, &hosts_dir)?;
        if !confined_dir.is_dir() {
            return Ok(());
        }

        for entry_path in collect_sorted_entries(&confined_dir)? {
            let confined_file = self.confine_path(canonical_root, &entry_path)?;
            if !confined_file.is_file() {
                continue;
            }
            let is_json = entry_path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
            if !is_json {
                continue;
            }

            let raw_json = tracker.read_utf8_file(&confined_file)?;
            let parsed: BatfishHostFile =
                serde_json::from_str(&raw_json).map_err(|err| SnapshotLoadError::Json {
                    path: confined_file.clone(),
                    message: err.to_string(),
                })?;
            let host = build_host_endpoint(&confined_file, parsed)?;
            *snapshot = std::mem::take(snapshot).with_host(host);
        }

        Ok(())
    }

    fn load_layer1(
        &self,
        canonical_root: &Path,
        tracker: &mut BudgetTracker,
        snapshot: &mut NetworkSnapshot,
    ) -> Result<(), SnapshotLoadError> {
        let batfish_dir = canonical_root.join("batfish");
        if !batfish_dir.exists() {
            return Ok(());
        }
        let confined_dir = self.confine_path(canonical_root, &batfish_dir)?;
        let l1_path = confined_dir.join("layer1_topology.json");
        if !l1_path.exists() {
            return Ok(());
        }
        let confined_l1 = self.confine_path(canonical_root, &l1_path)?;
        if !confined_l1.is_file() {
            return Ok(());
        }

        let raw_json = tracker.read_utf8_file(&confined_l1)?;
        let parsed: BatfishLayer1File =
            serde_json::from_str(&raw_json).map_err(|err| SnapshotLoadError::Json {
                path: confined_l1,
                message: err.to_string(),
            })?;

        let mut layer1 = Layer1Topology::new();
        for edge in parsed.edges {
            layer1.add_edge(Layer1Edge::new(
                NodeInterface::new(edge.node1.hostname, edge.node1.interface_name),
                NodeInterface::new(edge.node2.hostname, edge.node2.interface_name),
            ));
        }
        *snapshot = std::mem::take(snapshot).with_layer1(layer1);
        Ok(())
    }
}

/// Detects the [`hier_config_core::Platform`] of a Batfish device configuration
/// from `! RANCID-CONTENT-TYPE:` headers and syntax/filename heuristics.
pub fn detect_platform(config_text: &str, filename: Option<&str>) -> Platform {
    for line in config_text.lines().take(12) {
        if let Some(vendor) = parse_rancid_header(line)
            && let Some(platform) = map_rancid_vendor(vendor)
        {
            return platform;
        }
    }

    if looks_like_junos(config_text) {
        return Platform::JuniperJunos;
    }
    if looks_like_arista(config_text) {
        return Platform::AristaEos;
    }
    if let Some(name) = filename {
        let lower = name.to_ascii_lowercase();
        if lower.contains("junos") || lower.contains("juniper") {
            return Platform::JuniperJunos;
        }
        if lower.contains("eos") || lower.contains("arista") {
            return Platform::AristaEos;
        }
        if lower.contains("nxos") {
            return Platform::CiscoNxos;
        }
        if lower.contains("iosxr") || lower.contains("xr") {
            return Platform::CiscoXr;
        }
    }

    Platform::CiscoIos
}

fn parse_rancid_header(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let stripped = trimmed
        .strip_prefix('!')
        .or_else(|| trimmed.strip_prefix('#'))?
        .trim();
    let (key, value) = stripped.split_once(':')?;
    if key.trim().eq_ignore_ascii_case("RANCID-CONTENT-TYPE") {
        Some(value.trim())
    } else {
        None
    }
}

fn map_rancid_vendor(vendor: &str) -> Option<Platform> {
    match vendor.to_ascii_lowercase().as_str() {
        "cisco" | "cisco-ios" | "ios" => Some(Platform::CiscoIos),
        "cisco-nx" | "nxos" => Some(Platform::CiscoNxos),
        "cisco-xr" | "ios-xr" | "iosxr" => Some(Platform::CiscoXr),
        "arista" | "eos" => Some(Platform::AristaEos),
        "juniper" | "junos" => Some(Platform::JuniperJunos),
        "fortinet" | "fortios" => Some(Platform::FortinetFortios),
        "vyos" => Some(Platform::Vyos),
        "huawei" | "vrp" => Some(Platform::HuaweiVrp),
        "hp" | "procurve" => Some(Platform::HpProcurve),
        "comware" | "hp-comware" => Some(Platform::HpComware5),
        "aruba" | "aoscx" => Some(Platform::ArubaAoscx),
        "nokia" | "srl" | "srlinux" => Some(Platform::NokiaSrl),
        "ruckus" | "fastiron" | "foundry" => Some(Platform::RuckusFastiron),
        _ => None,
    }
}

fn looks_like_junos(config_text: &str) -> bool {
    config_text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("set system ")
            || trimmed.starts_with("set interfaces ")
            || trimmed.starts_with("set routing-options ")
            || trimmed.starts_with("set firewall ")
    })
}

fn looks_like_arista(config_text: &str) -> bool {
    config_text.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("vrf instance ")
            || trimmed.starts_with("ip routing vrf ")
            || trimmed == "transceiver qsfp default-mode 4x10G"
    })
}

fn strip_rancid_headers(config_text: &str) -> String {
    let mut out = String::with_capacity(config_text.len());
    for line in config_text.lines() {
        if parse_rancid_header(line).is_some() {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn collect_sorted_entries(dir: &Path) -> Result<Vec<PathBuf>, SnapshotLoadError> {
    let read_dir = fs::read_dir(dir).map_err(|err| SnapshotLoadError::Io {
        path: dir.to_path_buf(),
        message: err.to_string(),
    })?;
    let mut paths = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| SnapshotLoadError::Io {
            path: dir.to_path_buf(),
            message: err.to_string(),
        })?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

struct BudgetTracker {
    config: SnapshotLoadConfig,
    files_loaded: usize,
    bytes_loaded: u64,
}

impl BudgetTracker {
    const fn new(config: SnapshotLoadConfig) -> Self {
        Self {
            config,
            files_loaded: 0,
            bytes_loaded: 0,
        }
    }

    fn read_utf8_file(&mut self, path: &Path) -> Result<String, SnapshotLoadError> {
        let next_files = self.files_loaded.saturating_add(1);
        if next_files > self.config.max_files {
            return Err(SnapshotLoadError::FileLimitExceeded {
                limit: self.config.max_files,
                attempted: next_files,
            });
        }

        let meta = fs::metadata(path).map_err(|err| SnapshotLoadError::Io {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        let projected_bytes = self.bytes_loaded.saturating_add(meta.len());
        if projected_bytes > self.config.max_total_bytes {
            return Err(SnapshotLoadError::ByteBudgetExceeded {
                limit: self.config.max_total_bytes,
                attempted: projected_bytes,
            });
        }

        let bytes = fs::read(path).map_err(|err| SnapshotLoadError::Io {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        let actual_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let actual_bytes = self.bytes_loaded.saturating_add(actual_len);
        if actual_bytes > self.config.max_total_bytes {
            return Err(SnapshotLoadError::ByteBudgetExceeded {
                limit: self.config.max_total_bytes,
                attempted: actual_bytes,
            });
        }

        let text = String::from_utf8(bytes).map_err(|err| SnapshotLoadError::Io {
            path: path.to_path_buf(),
            message: format!("file is not valid UTF-8: {err}"),
        })?;

        self.files_loaded = next_files;
        self.bytes_loaded = actual_bytes;
        Ok(text)
    }
}

#[derive(Debug, Deserialize)]
struct BatfishHostFile {
    hostname: String,
    #[serde(default, rename = "hostInterfaces")]
    host_interfaces: BTreeMap<String, BatfishHostInterface>,
    #[serde(default)]
    vrf: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BatfishHostInterface {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    vrf: Option<String>,
}

fn build_host_endpoint(
    path: &Path,
    raw: BatfishHostFile,
) -> Result<HostEndpoint, SnapshotLoadError> {
    let Some((iface_key, iface_def)) = raw.host_interfaces.into_iter().next() else {
        return Ok(HostEndpoint::new(raw.hostname, "eth0"));
    };
    let iface_name = iface_def.name.unwrap_or(iface_key);
    let mut host = HostEndpoint::new(raw.hostname, iface_name);

    if let Some(vrf) = iface_def.vrf.or(raw.vrf) {
        host = host.with_vrf(vrf);
    }

    if let Some(prefix_str) = iface_def.prefix {
        if let Ok(v4) = prefix_str.parse::<Ipv4Prefix>() {
            host = host.with_ipv4(v4);
        } else if let Ok(v6) = prefix_str.parse::<Ipv6Prefix>() {
            host = host.with_ipv6(v6);
        } else {
            return Err(SnapshotLoadError::InvalidHostConfig {
                path: path.to_path_buf(),
                message: format!("invalid host interface prefix '{prefix_str}'"),
            });
        }
    }

    if let Some(gw_str) = iface_def.gateway {
        let gw_ip: IpAddr = gw_str
            .parse()
            .map_err(|err| SnapshotLoadError::InvalidHostConfig {
                path: path.to_path_buf(),
                message: format!("invalid host gateway '{gw_str}': {err}"),
            })?;
        host = match gw_ip {
            IpAddr::V4(v4) => host.with_gateway_ipv4(v4),
            IpAddr::V6(v6) => host.with_gateway_ipv6(v6),
        };
    }

    Ok(host)
}

#[derive(Debug, Deserialize)]
struct BatfishLayer1File {
    #[serde(default)]
    edges: Vec<BatfishLayer1Edge>,
}

#[derive(Debug, Deserialize)]
struct BatfishLayer1Edge {
    node1: BatfishLayer1Node,
    node2: BatfishLayer1Node,
}

#[derive(Debug, Deserialize)]
struct BatfishLayer1Node {
    hostname: String,
    #[serde(rename = "interfaceName")]
    interface_name: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "hier_config_bf_loader_{tag}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn error_display_and_config_default() {
        let cfg = SnapshotLoadConfig::default();
        assert_eq!(cfg.max_files, DEFAULT_MAX_SNAPSHOT_FILES);
        assert_eq!(cfg.max_total_bytes, DEFAULT_MAX_SNAPSHOT_BYTES);

        let errors = [
            SnapshotLoadError::InvalidSnapshotRoot {
                path: PathBuf::from("/missing"),
                reason: "nope".to_string(),
            },
            SnapshotLoadError::PathTraversal {
                path: PathBuf::from("../x"),
                reason: "escape".to_string(),
            },
            SnapshotLoadError::FileLimitExceeded {
                limit: 1,
                attempted: 2,
            },
            SnapshotLoadError::ByteBudgetExceeded {
                limit: 10,
                attempted: 20,
            },
            SnapshotLoadError::Io {
                path: PathBuf::from("a"),
                message: "io".to_string(),
            },
            SnapshotLoadError::Json {
                path: PathBuf::from("b.json"),
                message: "json".to_string(),
            },
            SnapshotLoadError::ConfigParse {
                path: PathBuf::from("c.cfg"),
                platform: Platform::CiscoIos,
                message: "parse".to_string(),
            },
            SnapshotLoadError::ConfigLower {
                path: PathBuf::from("d.cfg"),
                platform: Platform::CiscoIos,
                message: "lower".to_string(),
            },
            SnapshotLoadError::InvalidHostConfig {
                path: PathBuf::from("h.json"),
                message: "bad host".to_string(),
            },
        ];
        for err in errors {
            assert_ne!(err.to_string(), "");
        }
    }

    #[test]
    fn rancid_vendor_mapping_covers_all_platforms() {
        assert_eq!(map_rancid_vendor("huawei"), Some(Platform::HuaweiVrp));
        assert_eq!(map_rancid_vendor("procurve"), Some(Platform::HpProcurve));
        assert_eq!(map_rancid_vendor("comware"), Some(Platform::HpComware5));
        assert_eq!(map_rancid_vendor("aruba"), Some(Platform::ArubaAoscx));
        assert_eq!(map_rancid_vendor("srlinux"), Some(Platform::NokiaSrl));
        assert_eq!(
            map_rancid_vendor("fastiron"),
            Some(Platform::RuckusFastiron)
        );
        assert_eq!(map_rancid_vendor("unknown-vendor"), None);
    }

    #[test]
    fn host_endpoint_ipv6_vrf_empty_and_invalid_gateway() {
        let empty = build_host_endpoint(
            Path::new("h0.json"),
            BatfishHostFile {
                hostname: "h0".to_string(),
                host_interfaces: BTreeMap::new(),
                vrf: None,
            },
        )
        .expect("empty host interfaces");
        assert_eq!(empty.interface, "eth0");

        let mut v6_ifaces = BTreeMap::new();
        v6_ifaces.insert(
            "eth1".to_string(),
            BatfishHostInterface {
                name: Some("eth1".to_string()),
                prefix: Some("2001:db8:1::10/64".to_string()),
                gateway: Some("2001:db8:1::1".to_string()),
                vrf: Some("BLUE".to_string()),
            },
        );
        let v6_host = build_host_endpoint(
            Path::new("h6.json"),
            BatfishHostFile {
                hostname: "h6".to_string(),
                host_interfaces: v6_ifaces,
                vrf: None,
            },
        )
        .expect("ipv6 host");
        assert_eq!(v6_host.effective_vrf(), "BLUE");
        assert_eq!(v6_host.ipv6_addresses.len(), 1);
        assert!(v6_host.gateway_ipv6.is_some());

        let mut bad_gw_ifaces = BTreeMap::new();
        bad_gw_ifaces.insert(
            "eth0".to_string(),
            BatfishHostInterface {
                name: None,
                prefix: Some("192.0.2.10/24".to_string()),
                gateway: Some("not-an-ip".to_string()),
                vrf: None,
            },
        );
        let err = build_host_endpoint(
            Path::new("bad_gw.json"),
            BatfishHostFile {
                hostname: "bad".to_string(),
                host_interfaces: bad_gw_ifaces,
                vrf: None,
            },
        )
        .expect_err("invalid gateway must fail");
        assert!(matches!(err, SnapshotLoadError::InvalidHostConfig { .. }));
    }

    #[test]
    fn loader_skips_hidden_and_non_json_and_reports_malformed_files() {
        let dir = temp_dir("misc");
        let configs = dir.join("configs");
        let hosts = dir.join("hosts");
        let batfish = dir.join("batfish");
        fs::create_dir_all(&configs).expect("configs");
        fs::create_dir_all(&hosts).expect("hosts");
        fs::create_dir_all(&batfish).expect("batfish");

        fs::write(configs.join(".hidden"), "ignored\n").expect("hidden");
        fs::write(configs.join("r1.cfg"), "hostname r1\n").expect("r1");
        fs::write(hosts.join("readme.txt"), "not json").expect("txt");

        let loader = BatfishSnapshotLoader::new();
        let snap = loader.load(&dir).expect("load clean snapshot");
        assert_eq!(snap.snapshot.devices().len(), 1);
        assert!(snap.snapshot.hosts().is_empty());

        fs::write(batfish.join("layer1_topology.json"), "{ invalid json").expect("bad l1");
        let l1_err = loader.load(&dir).expect_err("bad l1 json must fail");
        assert!(matches!(l1_err, SnapshotLoadError::Json { .. }));
        fs::remove_file(batfish.join("layer1_topology.json")).ok();

        fs::write(hosts.join("bad.json"), "{ invalid").expect("bad host json");
        let host_err = loader.load(&dir).expect_err("bad host json must fail");
        assert!(matches!(host_err, SnapshotLoadError::Json { .. }));
        fs::remove_file(hosts.join("bad.json")).ok();

        fs::write(configs.join("json_cfg.cfg"), "{\"not\": \"cli\"}").expect("json cfg");
        let parse_err = loader.load(&dir).expect_err("json config must fail");
        assert!(matches!(parse_err, SnapshotLoadError::ConfigParse { .. }));
        fs::remove_file(configs.join("json_cfg.cfg")).ok();

        // Subdirectories inside configs/ and hosts/ are ignored, and invalid UTF-8 fails cleanly.
        fs::create_dir_all(configs.join("subdir")).expect("subdir");
        fs::create_dir_all(hosts.join("subdir")).expect("host subdir");
        fs::write(configs.join("bad_utf8.cfg"), [0xFF_u8, 0xFE_u8]).expect("bad utf8");
        let utf8_err = loader.load(&dir).expect_err("invalid utf8 must fail");
        assert!(matches!(utf8_err, SnapshotLoadError::Io { .. }));

        fs::remove_dir_all(&dir).ok();
    }
}
