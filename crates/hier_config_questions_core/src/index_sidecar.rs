//! Content-addressed `HCIDX001` binary `.hier_index` sidecar codec, atomic
//! crash-safe persistence, corrupt-sidecar auto-recovery, and direct-argv
//! `git diff-tree` `O(k)` incremental change detection (`I-06`, `I-09`).
//!
//! Security & safety invariants:
//! - `#![forbid(unsafe_code)]`, zero new external dependencies.
//! - Stores **only** topology metadata (device names, sandbox-relative paths,
//!   platform/site/role, routing/VRF/EVPN/L2 skeletons, CSR adjacency, and
//!   32-byte `BLAKE3` digests) — **never** raw CLI lines or secrets.
//! - Every decode enforces [`MAX_INDEX_FILE_BYTES`] (`128 MiB`),
//!   [`MAX_INDEX_DEVICES`] (`2,000,000`), checked slice/integer bounds,
//!   strict UTF-8 validation, monotonic CSR offsets, and
//!   [`crate::sandbox::validate_relative_path`] containment.
//! - Direct-argv `Command::new("git")` (zero shell invocation) with instant
//!   graceful fallback when `git` is unavailable or the directory is not a Git
//!   worktree.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use hier_config_core::Platform;
use hier_config_ir::{IpPrefix, Ipv4Prefix, Ipv6Prefix, VlanSet};
use hier_config_simd::{Blake3Hasher, blake3_hash};
use serde::{Deserialize, Serialize};

use crate::discovery::{
    DetectedSourceKind, InventorySpec, LazyDeviceSource, StandaloneCodecKind,
    platform_canonical_name,
};
use crate::sandbox::validate_relative_path;
use crate::skeleton::{CohortEdgeSummary, DeviceRoutingSkeleton, FleetRoutingSkeleton};

/// 8-byte magic header identifying a `hier_config` v1 persistent index sidecar.
pub const INDEX_MAGIC: [u8; 8] = *b"HCIDX001";

/// Current binary schema version for `.hier_index` files.
pub const INDEX_SCHEMA_VERSION: u32 = 1;

/// Fixed byte length of the `HCIDX001` binary header.
pub const INDEX_HEADER_BYTES: usize = 64;

/// Fixed byte length of the trailing `BLAKE3` integrity MAC.
pub const INDEX_TRAILER_BYTES: usize = 32;

/// Default filename for an in-repository sidecar index.
pub const DEFAULT_INDEX_FILENAME: &str = ".hier_index";

/// Hard upper bound on `.hier_index` file size (`128 MiB`).
pub const MAX_INDEX_FILE_BYTES: usize = 128 * 1024 * 1024;

/// Hard upper bound on device count encoded in a single `.hier_index` file.
pub const MAX_INDEX_DEVICES: usize = 2_000_000;

/// Hard upper bound on interned string pool entries to prevent OOM on corrupt inputs.
const MAX_STRING_POOL_ENTRIES: usize = 8_000_000;

/// Hard upper bound on any single per-device list field during decoding.
const MAX_PER_DEVICE_ITEMS: usize = 262_144;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Controls whether and where `LazySnapshot` may persist `.hier_index`
/// sidecars.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum IndexWritePolicy {
    /// Read `.hier_index` opportunistically if present, **never** write to disk.
    #[default]
    ReadOnly,
    /// Read and atomically write `<scan_root>/.hier_index`.
    InRepoSidecar,
    /// Read and atomically write into an external cache directory
    /// (`<cache_dir>/<blake3(canon_root)>.hier_index`), leaving source repos clean.
    CacheDir(PathBuf),
}

/// Structured non-fatal warning emitted when an on-disk `.hier_index` sidecar
/// is corrupt, truncated, mismatched, or unreadable and auto-recovery rebuilt
/// the catalog in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexWarning {
    /// Path of the sidecar that failed validation.
    pub path: PathBuf,
    /// Machine-readable warning code (e.g. `"integrity_check_failed"`, `"codec_mismatch"`).
    pub code: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Result of attempting to load and validate an on-disk `.hier_index` sidecar.
#[derive(Debug, Clone)]
pub struct IndexLoadOutcome {
    /// Validated sidecar when present and intact.
    pub sidecar: Option<HierIndexSidecar>,
    /// Structured warning when a sidecar existed but was rejected and ignored.
    pub warning: Option<IndexWarning>,
}

/// Error returned by [`HierIndexSidecar`] binary encode/decode or file I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexError {
    /// Underlying filesystem error.
    Io(String),
    /// Sidecar exceeded [`MAX_INDEX_FILE_BYTES`].
    FileTooLarge {
        /// Observed byte length.
        size: usize,
        /// Configured byte cap.
        limit: usize,
    },
    /// Magic header did not match [`INDEX_MAGIC`].
    InvalidMagic,
    /// Schema version is unsupported.
    UnsupportedSchemaVersion(u32),
    /// Codec/skeleton fingerprint differs from this build.
    CodecFingerprintMismatch,
    /// Inventory digest prefix differs from the active [`InventorySpec`].
    InventoryMismatch,
    /// Trailing `BLAKE3` integrity MAC did not match payload bytes.
    IntegrityCheckFailed,
    /// Malformed or truncated binary structure.
    CorruptFormat(String),
    /// Indexed relative path violated sandbox rules (`..`, absolute, NUL).
    UnsafePath(String),
}

impl IndexError {
    /// Returns a stable machine-readable warning code for this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "index_io_error",
            Self::FileTooLarge { .. } => "index_too_large",
            Self::InvalidMagic => "invalid_magic",
            Self::UnsupportedSchemaVersion(_) => "unsupported_schema_version",
            Self::CodecFingerprintMismatch => "codec_fingerprint_mismatch",
            Self::InventoryMismatch => "inventory_mismatch",
            Self::IntegrityCheckFailed => "integrity_check_failed",
            Self::CorruptFormat(_) => "corrupt_format",
            Self::UnsafePath(_) => "unsafe_path",
        }
    }
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "index I/O error: {msg}"),
            Self::FileTooLarge { size, limit } => {
                write!(f, "index file size {size} exceeds limit {limit}")
            }
            Self::InvalidMagic => write!(f, "invalid .hier_index magic header"),
            Self::UnsupportedSchemaVersion(v) => {
                write!(f, "unsupported .hier_index schema version {v}")
            }
            Self::CodecFingerprintMismatch => {
                write!(
                    f,
                    ".hier_index codec fingerprint does not match current build"
                )
            }
            Self::InventoryMismatch => {
                write!(
                    f,
                    ".hier_index inventory digest does not match active inventory"
                )
            }
            Self::IntegrityCheckFailed => {
                write!(f, ".hier_index trailing BLAKE3 integrity check failed")
            }
            Self::CorruptFormat(msg) => write!(f, "corrupt .hier_index format: {msg}"),
            Self::UnsafePath(msg) => write!(f, "unsafe path in .hier_index: {msg}"),
        }
    }
}

impl Error for IndexError {}

/// Disk-backed source classification persisted in [`DeviceIndexRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexSourceKind {
    /// Core `hier_config_core::Platform` CLI file.
    CoreCli(Platform),
    /// Standalone vendor CLI codec file.
    StandaloneCli(StandaloneCodecKind),
    /// Structured Neutral IR or `OpenConfig` JSON file.
    StructuredJson,
}

impl IndexSourceKind {
    /// Converts from a [`DetectedSourceKind`] when disk-backed.
    #[must_use]
    pub const fn from_detected(kind: &DetectedSourceKind) -> Option<Self> {
        match kind {
            DetectedSourceKind::CoreCli(p) => Some(Self::CoreCli(*p)),
            DetectedSourceKind::StandaloneCli(c) => Some(Self::StandaloneCli(*c)),
            DetectedSourceKind::StructuredJson => Some(Self::StructuredJson),
            DetectedSourceKind::InlineCli { .. } | DetectedSourceKind::PreLowered(_) => None,
        }
    }

    /// Converts back into a [`DetectedSourceKind`].
    #[must_use]
    pub const fn into_detected(self) -> DetectedSourceKind {
        match self {
            Self::CoreCli(p) => DetectedSourceKind::CoreCli(p),
            Self::StandaloneCli(c) => DetectedSourceKind::StandaloneCli(c),
            Self::StructuredJson => DetectedSourceKind::StructuredJson,
        }
    }

    /// Canonical platform label for zero-hydration inspection.
    #[must_use]
    pub const fn platform_label(self) -> &'static str {
        match self {
            Self::CoreCli(p) => platform_canonical_name(p),
            Self::StandaloneCli(c) => c.as_str(),
            Self::StructuredJson => "OPENCONFIG_JSON",
        }
    }

    const fn encode_tag_and_sub(self) -> (u8, u8) {
        match self {
            Self::CoreCli(p) => (0, platform_to_u8(p)),
            Self::StandaloneCli(c) => (1, standalone_to_u8(c)),
            Self::StructuredJson => (2, 0),
        }
    }

    fn decode_tag_and_sub(tag: u8, sub: u8) -> Result<Self, IndexError> {
        match tag {
            0 => platform_from_u8(sub).map(Self::CoreCli),
            1 => standalone_from_u8(sub).map(Self::StandaloneCli),
            2 if sub == 0 => Ok(Self::StructuredJson),
            _ => Err(IndexError::CorruptFormat(format!(
                "invalid source kind ({tag}, {sub})"
            ))),
        }
    }
}

const fn platform_to_u8(platform: Platform) -> u8 {
    match platform {
        Platform::AristaEos => 0,
        Platform::ArubaAoscx => 1,
        Platform::CiscoIos => 2,
        Platform::CiscoNxos => 3,
        Platform::CiscoXr => 4,
        Platform::FortinetFortios => 5,
        Platform::Generic => 6,
        Platform::HpComware5 => 7,
        Platform::HpProcurve => 8,
        Platform::HuaweiVrp => 9,
        Platform::JuniperJunos => 10,
        Platform::NokiaSrl => 11,
        Platform::RuckusFastiron => 12,
        Platform::Vyos => 13,
    }
}

fn platform_from_u8(v: u8) -> Result<Platform, IndexError> {
    match v {
        0 => Ok(Platform::AristaEos),
        1 => Ok(Platform::ArubaAoscx),
        2 => Ok(Platform::CiscoIos),
        3 => Ok(Platform::CiscoNxos),
        4 => Ok(Platform::CiscoXr),
        5 => Ok(Platform::FortinetFortios),
        6 => Ok(Platform::Generic),
        7 => Ok(Platform::HpComware5),
        8 => Ok(Platform::HpProcurve),
        9 => Ok(Platform::HuaweiVrp),
        10 => Ok(Platform::JuniperJunos),
        11 => Ok(Platform::NokiaSrl),
        12 => Ok(Platform::RuckusFastiron),
        13 => Ok(Platform::Vyos),
        _ => Err(IndexError::CorruptFormat(format!(
            "unknown platform tag {v}"
        ))),
    }
}

const fn standalone_to_u8(codec: StandaloneCodecKind) -> u8 {
    match codec {
        StandaloneCodecKind::CiscoAsa => 0,
        StandaloneCodecKind::PaloAlto => 1,
        StandaloneCodecKind::PaloAltoIon => 2,
        StandaloneCodecKind::Checkpoint => 3,
        StandaloneCodecKind::FrrCumulusSonic => 4,
        StandaloneCodecKind::NokiaSros => 5,
        StandaloneCodecKind::F5Tmsh => 6,
        StandaloneCodecKind::F5Bigip => 7,
        StandaloneCodecKind::A10Slb => 8,
        StandaloneCodecKind::HaProxy => 9,
        StandaloneCodecKind::Fastpath => 10,
        StandaloneCodecKind::Mrv => 11,
        StandaloneCodecKind::Linux => 12,
    }
}

fn standalone_from_u8(v: u8) -> Result<StandaloneCodecKind, IndexError> {
    match v {
        0 => Ok(StandaloneCodecKind::CiscoAsa),
        1 => Ok(StandaloneCodecKind::PaloAlto),
        2 => Ok(StandaloneCodecKind::PaloAltoIon),
        3 => Ok(StandaloneCodecKind::Checkpoint),
        4 => Ok(StandaloneCodecKind::FrrCumulusSonic),
        5 => Ok(StandaloneCodecKind::NokiaSros),
        6 => Ok(StandaloneCodecKind::F5Tmsh),
        7 => Ok(StandaloneCodecKind::F5Bigip),
        8 => Ok(StandaloneCodecKind::A10Slb),
        9 => Ok(StandaloneCodecKind::HaProxy),
        10 => Ok(StandaloneCodecKind::Fastpath),
        11 => Ok(StandaloneCodecKind::Mrv),
        12 => Ok(StandaloneCodecKind::Linux),
        _ => Err(IndexError::CorruptFormat(format!(
            "unknown standalone codec tag {v}"
        ))),
    }
}

/// Per-device record persisted in [`HierIndexSidecar`] (contains zero raw CLI
/// lines and zero secret values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIndexRecord {
    /// Canonical device hostname.
    pub device_name: String,
    /// Sandbox-relative forward-slash path (validated on decode).
    pub rel_path: String,
    /// Site label.
    pub site: String,
    /// Role label.
    pub role: String,
    /// Disk-backed source kind.
    pub kind: IndexSourceKind,
    /// Whether platform/metadata was explicitly pinned by `inventory.json`.
    pub inventory_pinned: bool,
    /// File length in bytes.
    pub byte_len: u64,
    /// File modification timestamp seconds since `UNIX_EPOCH`.
    pub mtime_secs: u64,
    /// File modification timestamp sub-second nanoseconds.
    pub mtime_nanos: u32,
    /// Content `BLAKE3` digest of the raw config file bytes.
    pub raw_blake3: [u8; 32],
    /// Pre-scanned lightweight routing/VRF/EVPN/overlay/L2 skeleton.
    pub skeleton: DeviceRoutingSkeleton,
}

impl DeviceIndexRecord {
    /// Converts this record back into a [`LazyDeviceSource`] anchored under `canon_root`.
    #[must_use]
    pub fn to_lazy_source(&self, canon_root: &Path) -> LazyDeviceSource {
        LazyDeviceSource {
            device_name: self.device_name.clone(),
            rel_path: self.rel_path.clone(),
            path: Some(canon_root.join(&self.rel_path)),
            kind: self.kind.into_detected(),
            site: self.site.clone(),
            role: self.role.clone(),
            inventory_pinned: self.inventory_pinned,
            byte_len: self.byte_len,
            mtime_secs: self.mtime_secs,
            mtime_nanos: self.mtime_nanos,
        }
    }
}

/// Content-addressed `HCIDX001` binary sidecar capturing the complete device
/// catalog, `BLAKE3` file digests, [`DeviceRoutingSkeleton`] table, CSR
/// adjacency arrays, and inter-cohort edge summaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HierIndexSidecar {
    /// Schema version (`INDEX_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// 16-byte build/codec/skeleton fingerprint.
    pub codec_fingerprint: [u8; 16],
    /// Reserved flags bitmask (`0`).
    pub flags: u32,
    /// Git `HEAD` commit OID when built from a Git repository (all-zero otherwise).
    pub git_head_oid: [u8; 20],
    /// First 8 bytes of the `BLAKE3` digest of the active [`InventorySpec`] JSON.
    pub inventory_blake3_prefix: [u8; 8],
    /// Sorted per-device index records.
    pub devices: Vec<DeviceIndexRecord>,
    /// Underlay adjacency CSR offsets (`len == devices.len() + 1`).
    pub underlay_csr_offsets: Vec<u32>,
    /// Underlay adjacency CSR neighbor device indices.
    pub underlay_csr_neighbors: Vec<u32>,
    /// Full adjacency CSR offsets (`len == devices.len() + 1`).
    pub full_csr_offsets: Vec<u32>,
    /// Full adjacency CSR neighbor device indices.
    pub full_csr_neighbors: Vec<u32>,
    /// Zero-hydration inter-site cohort edge summaries.
    pub cohort_edges: Vec<CohortEdgeSummary>,
}

/// Computes the deterministic 16-byte codec/skeleton fingerprint for this build.
#[must_use]
pub fn codec_fingerprint() -> [u8; 16] {
    let tag = format!(
        "hier_config|HCIDX001|{}|ir1|skel2",
        env!("CARGO_PKG_VERSION")
    );
    let full = blake3_hash(tag.as_bytes());
    let mut out = [0_u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// Computes the 8-byte `BLAKE3` prefix representing `inventory` (all-zero when `None`).
#[must_use]
pub fn inventory_blake3_prefix(inventory: Option<&InventorySpec>) -> [u8; 8] {
    let Some(inv) = inventory else {
        return [0_u8; 8];
    };
    let json = serde_json::to_vec(inv).unwrap_or_default();
    let full = blake3_hash(&json);
    let mut out = [0_u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// Computes the external cache file path `<cache_dir>/<hex_blake3(canon_root)>.hier_index`.
#[must_use]
pub fn cache_index_path(cache_dir: &Path, canon_root: &Path) -> PathBuf {
    let digest = blake3_hash(canon_root.to_string_lossy().as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    cache_dir.join(format!("{hex}.hier_index"))
}

/// Builds CSR `(offsets, neighbors)` arrays from an adjacency map over sorted `device_names`.
fn build_csr(
    device_names: &[String],
    adj: &BTreeMap<String, BTreeSet<String>>,
) -> (Vec<u32>, Vec<u32>) {
    let name_to_idx: BTreeMap<&str, u32> = device_names
        .iter()
        .enumerate()
        .filter_map(|(i, n)| u32::try_from(i).ok().map(|idx| (n.as_str(), idx)))
        .collect();
    let mut offsets = Vec::with_capacity(device_names.len().saturating_add(1));
    let mut neighbors = Vec::new();
    offsets.push(0);
    for name in device_names {
        if let Some(nbrs) = adj.get(name) {
            for nbr in nbrs {
                if let Some(&idx) = name_to_idx.get(nbr.as_str()) {
                    neighbors.push(idx);
                }
            }
        }
        offsets.push(u32::try_from(neighbors.len()).unwrap_or(u32::MAX));
    }
    (offsets, neighbors)
}

impl HierIndexSidecar {
    /// Constructs a [`HierIndexSidecar`] from sorted device records, a
    /// [`FleetRoutingSkeleton`], optional Git `HEAD` OID, and optional inventory.
    #[must_use]
    pub fn from_catalog(
        mut devices: Vec<DeviceIndexRecord>,
        skeleton: &FleetRoutingSkeleton,
        git_head_oid: Option<[u8; 20]>,
        inventory: Option<&InventorySpec>,
    ) -> Self {
        devices.sort_by(|a, b| a.device_name.cmp(&b.device_name));
        let names: Vec<String> = devices.iter().map(|d| d.device_name.clone()).collect();
        let (underlay_csr_offsets, underlay_csr_neighbors) =
            build_csr(&names, &skeleton.underlay_adj);
        let (full_csr_offsets, full_csr_neighbors) = build_csr(&names, &skeleton.full_adj);
        let site_map: BTreeMap<String, String> = devices
            .iter()
            .map(|d| (d.device_name.clone(), d.site.clone()))
            .collect();
        let cohort_edges = skeleton.inter_cohort_edges(|dev| {
            site_map
                .get(dev)
                .cloned()
                .unwrap_or_else(|| "default".to_string())
        });

        Self {
            schema_version: INDEX_SCHEMA_VERSION,
            codec_fingerprint: codec_fingerprint(),
            flags: 0,
            git_head_oid: git_head_oid.unwrap_or([0_u8; 20]),
            inventory_blake3_prefix: inventory_blake3_prefix(inventory),
            devices,
            underlay_csr_offsets,
            underlay_csr_neighbors,
            full_csr_offsets,
            full_csr_neighbors,
            cohort_edges,
        }
    }

    /// Reassembles a full [`FleetRoutingSkeleton`] directly from the persisted
    /// per-device skeletons with zero config file reads.
    #[must_use]
    pub fn to_fleet_skeleton(
        &self,
        layer1: Option<&hier_config_topology::Layer1Topology>,
    ) -> FleetRoutingSkeleton {
        let mut devices = BTreeMap::new();
        let mut sites = BTreeMap::new();
        for rec in &self.devices {
            sites.insert(rec.device_name.clone(), rec.site.clone());
            devices.insert(rec.device_name.clone(), rec.skeleton.clone());
        }
        FleetRoutingSkeleton::assemble(devices, &sites, layer1)
    }

    /// Encodes this sidecar into the self-verifying `HCIDX001` binary format
    /// with a trailing 32-byte `BLAKE3` integrity digest.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut pool = StringPoolBuilder::default();
        // Pre-intern all strings in deterministic order.
        for rec in &self.devices {
            pool.intern(&rec.device_name);
            pool.intern(&rec.rel_path);
            pool.intern(&rec.site);
            pool.intern(&rec.role);
            for s in &rec.skeleton.vrfs {
                pool.intern(s);
            }
            for s in &rec.skeleton.route_targets_import {
                pool.intern(s);
            }
            for s in &rec.skeleton.route_targets_export {
                pool.intern(s);
            }
            if let Some(m) = &rec.skeleton.mlag_domain {
                pool.intern(m);
            }
            for s in &rec.skeleton.sdwan_colors {
                pool.intern(s);
            }
            for s in &rec.skeleton.sdwan_hubs {
                pool.intern(s);
            }
        }
        for ce in &self.cohort_edges {
            pool.intern(&ce.source_cohort);
            pool.intern(&ce.target_cohort);
        }

        let mut buf = Vec::with_capacity(
            INDEX_HEADER_BYTES
                .saturating_add(self.devices.len().saturating_mul(256))
                .saturating_add(INDEX_TRAILER_BYTES),
        );

        // 64-byte header
        buf.extend_from_slice(&INDEX_MAGIC);
        push_u32(&mut buf, self.schema_version);
        buf.extend_from_slice(&self.codec_fingerprint);
        push_u32(
            &mut buf,
            u32::try_from(self.devices.len()).unwrap_or(u32::MAX),
        );
        push_u32(&mut buf, self.flags);
        buf.extend_from_slice(&self.git_head_oid);
        buf.extend_from_slice(&self.inventory_blake3_prefix);
        debug_assert_eq!(buf.len(), INDEX_HEADER_BYTES);

        // String pool
        push_u32(
            &mut buf,
            u32::try_from(pool.strings.len()).unwrap_or(u32::MAX),
        );
        for s in &pool.strings {
            push_u32(&mut buf, u32::try_from(s.len()).unwrap_or(u32::MAX));
            buf.extend_from_slice(s.as_bytes());
        }

        // Device records
        for rec in &self.devices {
            push_u32(&mut buf, pool.get(&rec.device_name));
            push_u32(&mut buf, pool.get(&rec.rel_path));
            push_u32(&mut buf, pool.get(&rec.site));
            push_u32(&mut buf, pool.get(&rec.role));
            let (tag, sub) = rec.kind.encode_tag_and_sub();
            buf.push(tag);
            buf.push(sub);
            buf.push(u8::from(rec.inventory_pinned));
            push_u64(&mut buf, rec.byte_len);
            push_u64(&mut buf, rec.mtime_secs);
            push_u32(&mut buf, rec.mtime_nanos);
            buf.extend_from_slice(&rec.raw_blake3);
            encode_skeleton(&mut buf, &rec.skeleton, &pool);
        }

        // Underlay & Full CSR arrays
        encode_u32_vec(&mut buf, &self.underlay_csr_offsets);
        encode_u32_vec(&mut buf, &self.underlay_csr_neighbors);
        encode_u32_vec(&mut buf, &self.full_csr_offsets);
        encode_u32_vec(&mut buf, &self.full_csr_neighbors);

        // Cohort edges
        push_u32(
            &mut buf,
            u32::try_from(self.cohort_edges.len()).unwrap_or(u32::MAX),
        );
        for ce in &self.cohort_edges {
            push_u32(&mut buf, pool.get(&ce.source_cohort));
            push_u32(&mut buf, pool.get(&ce.target_cohort));
            push_u32(&mut buf, u32::try_from(ce.edge_count).unwrap_or(u32::MAX));
            push_u32(&mut buf, ce.protocol_mask);
        }

        // Trailing 32-byte BLAKE3 integrity digest over all preceding bytes
        let mac = blake3_hash(&buf);
        buf.extend_from_slice(&mac);
        buf
    }

    /// Decodes and verifies an `HCIDX001` binary buffer using checked bounds,
    /// strict UTF-8 validation, sandbox path validation, and trailing `BLAKE3`
    /// MAC verification.
    ///
    /// # Errors
    ///
    /// Returns [`IndexError`] on any corruption, truncation, size overflow,
    /// MAC mismatch, or unsafe path. Never panics.
    #[allow(clippy::too_many_lines)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IndexError> {
        if bytes.len() > MAX_INDEX_FILE_BYTES {
            return Err(IndexError::FileTooLarge {
                size: bytes.len(),
                limit: MAX_INDEX_FILE_BYTES,
            });
        }
        let min_len = INDEX_HEADER_BYTES + INDEX_TRAILER_BYTES;
        if bytes.len() < min_len {
            return Err(IndexError::CorruptFormat(
                "file shorter than header + trailer".to_string(),
            ));
        }

        let payload_len = bytes.len() - INDEX_TRAILER_BYTES;
        let payload = &bytes[..payload_len];
        let expected_mac = &bytes[payload_len..];

        // Check magic first so non-index files give a clear error before hashing.
        if payload.get(..8) != Some(&INDEX_MAGIC[..]) {
            return Err(IndexError::InvalidMagic);
        }

        let actual_mac = blake3_hash(payload);
        if actual_mac.as_slice() != expected_mac {
            return Err(IndexError::IntegrityCheckFailed);
        }

        let mut cur = ByteCursor::new(payload);
        let _magic = cur.read_array::<8>()?;
        let schema_version = cur.read_u32()?;
        if schema_version != INDEX_SCHEMA_VERSION {
            return Err(IndexError::UnsupportedSchemaVersion(schema_version));
        }
        let codec_fp = cur.read_array::<16>()?;
        let device_count = cur.read_u32()? as usize;
        if device_count > MAX_INDEX_DEVICES {
            return Err(IndexError::CorruptFormat(format!(
                "device_count {device_count} exceeds limit {MAX_INDEX_DEVICES}"
            )));
        }
        let flags = cur.read_u32()?;
        let git_head_oid = cur.read_array::<20>()?;
        let inv_prefix = cur.read_array::<8>()?;

        // String pool
        let pool_len = cur.read_u32()? as usize;
        if pool_len > MAX_STRING_POOL_ENTRIES {
            return Err(IndexError::CorruptFormat(format!(
                "string pool count {pool_len} exceeds limit"
            )));
        }
        // Prevent pre-allocation OOM on small buffers claiming huge counts.
        if pool_len.saturating_mul(4) > cur.remaining() {
            return Err(IndexError::CorruptFormat(
                "string pool length exceeds remaining buffer".to_string(),
            ));
        }
        let mut pool = Vec::with_capacity(pool_len);
        for _ in 0..pool_len {
            let slen = cur.read_u32()? as usize;
            let raw = cur.read_slice(slen)?;
            let s = std::str::from_utf8(raw)
                .map_err(|err| IndexError::CorruptFormat(format!("invalid UTF-8: {err}")))?;
            pool.push(s.to_string());
        }

        // Device records
        if device_count.saturating_mul(56) > cur.remaining() {
            return Err(IndexError::CorruptFormat(
                "device_count exceeds remaining buffer".to_string(),
            ));
        }
        let mut devices = Vec::with_capacity(device_count);
        for _ in 0..device_count {
            let device_name = pool_str(&pool, cur.read_u32()?)?;
            let rel_path = pool_str(&pool, cur.read_u32()?)?;
            validate_relative_path(Path::new(&rel_path))
                .map_err(|err| IndexError::UnsafePath(err.to_string()))?;
            let site = pool_str(&pool, cur.read_u32()?)?;
            let role = pool_str(&pool, cur.read_u32()?)?;
            let tag = cur.read_u8()?;
            let sub = cur.read_u8()?;
            let kind = IndexSourceKind::decode_tag_and_sub(tag, sub)?;
            let pinned_byte = cur.read_u8()?;
            if pinned_byte > 1 {
                return Err(IndexError::CorruptFormat(format!(
                    "invalid bool byte {pinned_byte}"
                )));
            }
            let inventory_pinned = pinned_byte == 1;
            let byte_len = cur.read_u64()?;
            let mtime_secs = cur.read_u64()?;
            let mtime_nanos = cur.read_u32()?;
            let raw_blake3 = cur.read_array::<32>()?;
            let skeleton = decode_skeleton(&mut cur, &pool)?;
            devices.push(DeviceIndexRecord {
                device_name,
                rel_path,
                site,
                role,
                kind,
                inventory_pinned,
                byte_len,
                mtime_secs,
                mtime_nanos,
                raw_blake3,
                skeleton,
            });
        }

        let underlay_csr_offsets = decode_u32_vec(&mut cur)?;
        let underlay_csr_neighbors = decode_u32_vec(&mut cur)?;
        validate_csr(device_count, &underlay_csr_offsets, &underlay_csr_neighbors)?;

        let full_csr_offsets = decode_u32_vec(&mut cur)?;
        let full_csr_neighbors = decode_u32_vec(&mut cur)?;
        validate_csr(device_count, &full_csr_offsets, &full_csr_neighbors)?;

        let cohort_len = cur.read_u32()? as usize;
        if cohort_len.saturating_mul(16) > cur.remaining() {
            return Err(IndexError::CorruptFormat(
                "cohort_edges length exceeds remaining buffer".to_string(),
            ));
        }
        let mut cohort_edges = Vec::with_capacity(cohort_len);
        for _ in 0..cohort_len {
            let source_cohort = pool_str(&pool, cur.read_u32()?)?;
            let target_cohort = pool_str(&pool, cur.read_u32()?)?;
            let edge_count = cur.read_u32()? as usize;
            let protocol_mask = cur.read_u32()?;
            cohort_edges.push(CohortEdgeSummary {
                source_cohort,
                target_cohort,
                edge_count,
                protocol_mask,
            });
        }

        if cur.remaining() != 0 {
            return Err(IndexError::CorruptFormat(format!(
                "trailing unconsumed bytes: {}",
                cur.remaining()
            )));
        }

        Ok(Self {
            schema_version,
            codec_fingerprint: codec_fp,
            flags,
            git_head_oid,
            inventory_blake3_prefix: inv_prefix,
            devices,
            underlay_csr_offsets,
            underlay_csr_neighbors,
            full_csr_offsets,
            full_csr_neighbors,
            cohort_edges,
        })
    }

    /// Writes this sidecar atomically via `<path>.tmp.<pid>.<seq>` ->
    /// `File::sync_all()` -> `fs::rename()` so concurrent readers never observe
    /// partial writes.
    ///
    /// # Errors
    ///
    /// Returns [`IndexError::Io`] if directory creation, write, fsync, or
    /// rename fails.
    pub fn write_atomic(&self, path: &Path) -> Result<(), IndexError> {
        let bytes = self.to_bytes();
        if bytes.len() > MAX_INDEX_FILE_BYTES {
            return Err(IndexError::FileTooLarge {
                size: bytes.len(),
                limit: MAX_INDEX_FILE_BYTES,
            });
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                IndexError::Io(format!(
                    "failed to create index directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(DEFAULT_INDEX_FILENAME);
        let tmp_path = path.with_file_name(format!("{file_name}.tmp.{pid}.{seq}"));

        let write_result = (|| -> Result<(), IndexError> {
            let mut file = File::create(&tmp_path).map_err(|err| {
                IndexError::Io(format!(
                    "failed to create temp index '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            file.write_all(&bytes).map_err(|err| {
                IndexError::Io(format!(
                    "failed to write temp index '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                IndexError::Io(format!(
                    "failed to sync temp index '{}': {err}",
                    tmp_path.display()
                ))
            })?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(IndexError::Io(format!(
                "failed to atomically rename '{}' -> '{}': {err}",
                tmp_path.display(),
                path.display()
            )));
        }
        Ok(())
    }

    /// Reads and validates a sidecar from `path`, enforcing
    /// [`MAX_INDEX_FILE_BYTES`], `codec_fingerprint`, and
    /// `expected_inventory_prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`IndexError`] if the file cannot be read or fails any check.
    pub fn read_from_file(
        path: &Path,
        expected_inventory_prefix: [u8; 8],
    ) -> Result<Self, IndexError> {
        let meta = fs::metadata(path).map_err(|err| {
            IndexError::Io(format!("failed to stat index '{}': {err}", path.display()))
        })?;
        let file_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if file_len > MAX_INDEX_FILE_BYTES {
            return Err(IndexError::FileTooLarge {
                size: file_len,
                limit: MAX_INDEX_FILE_BYTES,
            });
        }
        let file = File::open(path).map_err(|err| {
            IndexError::Io(format!("failed to open index '{}': {err}", path.display()))
        })?;
        let mut bytes = Vec::with_capacity(file_len);
        let mut limited = file.take((MAX_INDEX_FILE_BYTES as u64) + 1);
        limited.read_to_end(&mut bytes).map_err(|err| {
            IndexError::Io(format!("failed to read index '{}': {err}", path.display()))
        })?;
        let sidecar = Self::from_bytes(&bytes)?;
        if sidecar.codec_fingerprint != codec_fingerprint() {
            return Err(IndexError::CodecFingerprintMismatch);
        }
        if sidecar.inventory_blake3_prefix != expected_inventory_prefix {
            return Err(IndexError::InventoryMismatch);
        }
        Ok(sidecar)
    }
}

/// Opportunistically loads and validates a sidecar at `path`.
///
/// If `path` does not exist, returns `IndexLoadOutcome { sidecar: None, warning: None }`.
/// If `path` exists but is corrupt, truncated, or mismatched, returns `sidecar: None`
/// along with a structured [`IndexWarning`] so callers can auto-recover transparently.
#[must_use]
pub fn load_sidecar_with_recovery(
    path: &Path,
    expected_inventory_prefix: [u8; 8],
) -> IndexLoadOutcome {
    if !path.is_file() {
        return IndexLoadOutcome {
            sidecar: None,
            warning: None,
        };
    }
    match HierIndexSidecar::read_from_file(path, expected_inventory_prefix) {
        Ok(sidecar) => IndexLoadOutcome {
            sidecar: Some(sidecar),
            warning: None,
        },
        Err(err) => IndexLoadOutcome {
            sidecar: None,
            warning: Some(IndexWarning {
                path: path.to_path_buf(),
                code: err.code().to_string(),
                message: err.to_string(),
            }),
        },
    }
}

/// Computes the `BLAKE3` digest of a file on disk using streaming reads.
///
/// # Errors
///
/// Returns [`IndexError::Io`] if the file cannot be opened or read.
pub fn blake3_file(path: &Path) -> Result<[u8; 32], IndexError> {
    let mut file = File::open(path).map_err(|err| {
        IndexError::Io(format!(
            "failed to open '{}' for hashing: {err}",
            path.display()
        ))
    })?;
    let mut hasher = Blake3Hasher::new();
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            IndexError::Io(format!(
                "failed to read '{}' for hashing: {err}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

// ============================================================================
// Direct-argv Git delta detection (`git rev-parse` / `status` / `diff-tree`)
// ============================================================================

/// Result of querying Git for changes under a snapshot directory since a
/// previously recorded `HEAD` OID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitDelta {
    /// Current `HEAD` commit OID.
    pub head_oid: [u8; 20],
    /// Relative paths (normalized to forward slashes, relative to `scan_root`)
    /// that were added, modified, renamed, deleted, or are dirty/untracked.
    pub changed_rel_paths: BTreeSet<String>,
    /// `true` when `HEAD == old_oid` and the working tree under `scan_root` is
    /// completely clean (requiring zero per-file `stat()` calls!).
    pub clean_unchanged: bool,
}

fn decode_hex_oid(hex: &str) -> Option<[u8; 20]> {
    let trimmed = hex.trim();
    if trimmed.len() != 40 {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0_u8; 20];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex_oid(oid: &[u8; 20]) -> String {
    let mut out = String::with_capacity(40);
    for b in oid {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Returns the 20-byte Git `HEAD` commit OID for `root` if it is inside a Git
/// repository with a valid `HEAD`, or `None` if `git` is unavailable or `root`
/// is not a Git repository.
#[must_use]
pub fn git_head_oid(root: &Path) -> Option<[u8; 20]> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    decode_hex_oid(text)
}

/// Returns the prefix of `root` relative to the Git toplevel directory
/// (e.g. `""` when `root` is the repo root, or `"configs/"` for a subdirectory).
#[must_use]
fn git_show_prefix(root: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["rev-parse", "--show-prefix"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    Some(text.trim_end_matches(['\r', '\n']).replace('\\', "/"))
}

fn strip_git_prefix(path: &str, prefix: &str) -> Option<String> {
    let norm = path.replace('\\', "/");
    if prefix.is_empty() {
        Some(norm)
    } else {
        norm.strip_prefix(prefix).map(str::to_string)
    }
}

/// Queries `git status --porcelain=v1 -z --untracked-files=all -- .` and
/// returns all dirty/untracked paths relative to `root`.
#[must_use]
pub fn git_status_dirty_paths(root: &Path) -> Option<Vec<String>> {
    let prefix = git_show_prefix(root)?;
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=all",
            "--",
            ".",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut paths = Vec::new();
    let entries: Vec<&[u8]> = output.stdout.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < entries.len() {
        let entry = entries[i];
        i += 1;
        if entry.len() < 4 {
            continue;
        }
        let status_x = entry[0];
        let status_y = entry[1];
        if let Ok(p) = std::str::from_utf8(&entry[3..])
            && let Some(rel) = strip_git_prefix(p, &prefix)
            && !rel.is_empty()
        {
            paths.push(rel);
        }
        // Renames/copies in `-z` format emit a second NUL-terminated path for the source.
        if (matches!(status_x, b'R' | b'C') || matches!(status_y, b'R' | b'C'))
            && let Some(orig) = entries.get(i)
        {
            i += 1;
            if let Ok(p) = std::str::from_utf8(orig)
                && let Some(rel) = strip_git_prefix(p, &prefix)
                && !rel.is_empty()
            {
                paths.push(rel);
            }
        }
    }
    Some(paths)
}

/// Queries `git diff-tree -r --no-commit-id --name-status -z <old> <new> -- .`
/// and returns all changed paths relative to `root`.
#[must_use]
pub fn git_diff_tree_paths(
    root: &Path,
    old_oid: &[u8; 20],
    new_oid: &[u8; 20],
) -> Option<Vec<String>> {
    if old_oid == new_oid {
        return Some(Vec::new());
    }
    let prefix = git_show_prefix(root)?;
    let old_hex = encode_hex_oid(old_oid);
    let new_hex = encode_hex_oid(new_oid);
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "diff-tree",
            "-r",
            "--no-commit-id",
            "--name-status",
            "-z",
            &old_hex,
            &new_hex,
            "--",
            ".",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut paths = Vec::new();
    let tokens: Vec<&[u8]> = output.stdout.split(|&b| b == 0).collect();
    let mut i = 0;
    while i < tokens.len() {
        let status = tokens[i];
        i += 1;
        if status.is_empty() {
            continue;
        }
        let is_rename_or_copy = matches!(status[0], b'R' | b'C');
        if let Some(p1) = tokens.get(i) {
            i += 1;
            if let Ok(s) = std::str::from_utf8(p1)
                && let Some(rel) = strip_git_prefix(s, &prefix)
                && !rel.is_empty()
            {
                paths.push(rel);
            }
        }
        if is_rename_or_copy && let Some(p2) = tokens.get(i) {
            i += 1;
            if let Ok(s) = std::str::from_utf8(p2)
                && let Some(rel) = strip_git_prefix(s, &prefix)
                && !rel.is_empty()
            {
                paths.push(rel);
            }
        }
    }
    Some(paths)
}

/// Computes the exact `O(k)` Git delta under `root` relative to `old_oid`.
///
/// Returns `None` if `root` is not a Git repository, `old_oid` is all-zero, or
/// any `git` invocation fails (signaling callers to fall back to parallel `stat()`).
#[must_use]
pub fn git_changed_paths_since(root: &Path, old_oid: [u8; 20]) -> Option<GitDelta> {
    if old_oid == [0_u8; 20] {
        return None;
    }
    let head_oid = git_head_oid(root)?;
    let dirty = git_status_dirty_paths(root)?;
    if head_oid == old_oid && dirty.is_empty() {
        return Some(GitDelta {
            head_oid,
            changed_rel_paths: BTreeSet::new(),
            clean_unchanged: true,
        });
    }
    let mut changed = BTreeSet::new();
    for p in dirty {
        changed.insert(p);
    }
    if head_oid != old_oid {
        let diff_paths = git_diff_tree_paths(root, &old_oid, &head_oid)?;
        for p in diff_paths {
            changed.insert(p);
        }
    }
    Some(GitDelta {
        head_oid,
        clean_unchanged: changed.is_empty(),
        changed_rel_paths: changed,
    })
}

// ============================================================================
// Internal binary encoding/decoding helpers (100% safe, zero unwrap)
// ============================================================================

#[derive(Default)]
struct StringPoolBuilder {
    index: BTreeMap<String, u32>,
    strings: Vec<String>,
}

impl StringPoolBuilder {
    fn intern(&mut self, s: &str) -> u32 {
        if let Some(&idx) = self.index.get(s) {
            return idx;
        }
        let idx = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
        self.strings.push(s.to_string());
        self.index.insert(s.to_string(), idx);
        idx
    }

    fn get(&self, s: &str) -> u32 {
        self.index.get(s).copied().unwrap_or(0)
    }
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn encode_u32_vec(buf: &mut Vec<u8>, items: &[u32]) {
    push_u32(buf, u32::try_from(items.len()).unwrap_or(u32::MAX));
    for &v in items {
        push_u32(buf, v);
    }
}

fn encode_str_vec(buf: &mut Vec<u8>, items: &[String], pool: &StringPoolBuilder) {
    push_u32(buf, u32::try_from(items.len()).unwrap_or(u32::MAX));
    for s in items {
        push_u32(buf, pool.get(s));
    }
}

fn encode_ip_vec(buf: &mut Vec<u8>, items: &[IpAddr]) {
    push_u32(buf, u32::try_from(items.len()).unwrap_or(u32::MAX));
    for &ip in items {
        match ip {
            IpAddr::V4(v4) => {
                buf.push(4);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.push(6);
                buf.extend_from_slice(&v6.octets());
            }
        }
    }
}

fn encode_prefix_vec(buf: &mut Vec<u8>, items: &[IpPrefix]) {
    push_u32(buf, u32::try_from(items.len()).unwrap_or(u32::MAX));
    for &pfx in items {
        match pfx {
            IpPrefix::V4(v4) => {
                buf.push(4);
                buf.extend_from_slice(&v4.addr().octets());
                buf.push(v4.prefix_len());
            }
            IpPrefix::V6(v6) => {
                buf.push(6);
                buf.extend_from_slice(&v6.addr().octets());
                buf.push(v6.prefix_len());
            }
        }
    }
}

fn encode_skeleton(buf: &mut Vec<u8>, skel: &DeviceRoutingSkeleton, pool: &StringPoolBuilder) {
    encode_ip_vec(buf, &skel.owned_ips);
    encode_prefix_vec(buf, &skel.connected_subnets);
    encode_ip_vec(buf, &skel.vips);
    encode_prefix_vec(buf, &skel.dnat_prefixes);
    encode_prefix_vec(buf, &skel.dnat_translated_prefixes);
    encode_ip_vec(buf, &skel.peer_ips);
    encode_ip_vec(buf, &skel.tunnel_peer_ips);
    encode_str_vec(buf, &skel.vrfs, pool);
    encode_str_vec(buf, &skel.route_targets_import, pool);
    encode_str_vec(buf, &skel.route_targets_export, pool);
    encode_u32_vec(buf, &skel.vxlan_vnis);

    // VlanSet
    let vlans: Vec<u16> = skel.l2_vlans.iter().collect();
    push_u16(buf, u16::try_from(vlans.len()).unwrap_or(u16::MAX));
    for vid in vlans {
        push_u16(buf, vid);
    }

    // Optional mlag_domain
    match &skel.mlag_domain {
        Some(m) => {
            buf.push(1);
            push_u32(buf, pool.get(m));
        }
        None => buf.push(0),
    }

    // Optional bgp_asn
    match skel.bgp_asn {
        Some(asn) => {
            buf.push(1);
            push_u32(buf, asn);
        }
        None => buf.push(0),
    }

    // Packed booleans
    let mut bool_bits = 0_u8;
    if skel.has_inter_vrf_leak {
        bool_bits |= 1 << 0;
    }
    if skel.has_default_route {
        bool_bits |= 1 << 1;
    }
    if skel.has_multicast {
        bool_bits |= 1 << 2;
    }
    buf.push(bool_bits);
    push_u32(buf, u32::try_from(skel.interface_count).unwrap_or(u32::MAX));
    encode_str_vec(buf, &skel.sdwan_colors, pool);
    encode_str_vec(buf, &skel.sdwan_hubs, pool);
}

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], IndexError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| IndexError::CorruptFormat("cursor offset overflow".to_string()))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| IndexError::CorruptFormat("unexpected EOF".to_string()))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], IndexError> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, IndexError> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, IndexError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    fn read_u32(&mut self) -> Result<u32, IndexError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, IndexError> {
        Ok(u64::from_le_bytes(self.read_array::<8>()?))
    }
}

fn pool_str(pool: &[String], idx: u32) -> Result<String, IndexError> {
    pool.get(idx as usize)
        .cloned()
        .ok_or_else(|| IndexError::CorruptFormat(format!("string pool index {idx} out of bounds")))
}

fn decode_u32_vec(cur: &mut ByteCursor<'_>) -> Result<Vec<u32>, IndexError> {
    let len = cur.read_u32()? as usize;
    if len.saturating_mul(4) > cur.remaining() {
        return Err(IndexError::CorruptFormat(
            "u32 vector length exceeds remaining buffer".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(cur.read_u32()?);
    }
    Ok(out)
}

fn decode_str_vec(cur: &mut ByteCursor<'_>, pool: &[String]) -> Result<Vec<String>, IndexError> {
    let len = cur.read_u32()? as usize;
    if len > MAX_PER_DEVICE_ITEMS || len.saturating_mul(4) > cur.remaining() {
        return Err(IndexError::CorruptFormat(
            "string vector length exceeds bounds".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        out.push(pool_str(pool, cur.read_u32()?)?);
    }
    Ok(out)
}

fn decode_ip_vec(cur: &mut ByteCursor<'_>) -> Result<Vec<IpAddr>, IndexError> {
    let len = cur.read_u32()? as usize;
    if len > MAX_PER_DEVICE_ITEMS || len.saturating_mul(5) > cur.remaining() {
        return Err(IndexError::CorruptFormat(
            "ip vector length exceeds bounds".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let tag = cur.read_u8()?;
        match tag {
            4 => out.push(IpAddr::V4(Ipv4Addr::from(cur.read_array::<4>()?))),
            6 => out.push(IpAddr::V6(Ipv6Addr::from(cur.read_array::<16>()?))),
            _ => {
                return Err(IndexError::CorruptFormat(format!("invalid IP tag {tag}")));
            }
        }
    }
    Ok(out)
}

fn decode_prefix_vec(cur: &mut ByteCursor<'_>) -> Result<Vec<IpPrefix>, IndexError> {
    let len = cur.read_u32()? as usize;
    if len > MAX_PER_DEVICE_ITEMS || len.saturating_mul(6) > cur.remaining() {
        return Err(IndexError::CorruptFormat(
            "prefix vector length exceeds bounds".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        let tag = cur.read_u8()?;
        match tag {
            4 => {
                let addr = Ipv4Addr::from(cur.read_array::<4>()?);
                let plen = cur.read_u8()?;
                let pfx = Ipv4Prefix::new(addr, plen).map_err(|_| {
                    IndexError::CorruptFormat(format!("invalid IPv4 prefix length {plen}"))
                })?;
                out.push(IpPrefix::V4(pfx));
            }
            6 => {
                let addr = Ipv6Addr::from(cur.read_array::<16>()?);
                let plen = cur.read_u8()?;
                let pfx = Ipv6Prefix::new(addr, plen).map_err(|_| {
                    IndexError::CorruptFormat(format!("invalid IPv6 prefix length {plen}"))
                })?;
                out.push(IpPrefix::V6(pfx));
            }
            _ => {
                return Err(IndexError::CorruptFormat(format!(
                    "invalid prefix tag {tag}"
                )));
            }
        }
    }
    Ok(out)
}

fn decode_skeleton(
    cur: &mut ByteCursor<'_>,
    pool: &[String],
) -> Result<DeviceRoutingSkeleton, IndexError> {
    let owned_ips = decode_ip_vec(cur)?;
    let connected_subnets = decode_prefix_vec(cur)?;
    let vips = decode_ip_vec(cur)?;
    let dnat_prefixes = decode_prefix_vec(cur)?;
    let dnat_translated_prefixes = decode_prefix_vec(cur)?;
    let peer_ips = decode_ip_vec(cur)?;
    let tunnel_peer_ips = decode_ip_vec(cur)?;
    let vrfs = decode_str_vec(cur, pool)?;
    let route_targets_import = decode_str_vec(cur, pool)?;
    let route_targets_export = decode_str_vec(cur, pool)?;
    let vxlan_vnis = decode_u32_vec(cur)?;

    let vlan_len = usize::from(cur.read_u16()?);
    if vlan_len > 4096 || vlan_len.saturating_mul(2) > cur.remaining() {
        return Err(IndexError::CorruptFormat(
            "VLAN list length exceeds bounds".to_string(),
        ));
    }
    let mut l2_vlans = VlanSet::new();
    for _ in 0..vlan_len {
        let vid = cur.read_u16()?;
        if vid > 4094 {
            return Err(IndexError::CorruptFormat(format!("invalid VLAN ID {vid}")));
        }
        l2_vlans.insert(vid);
    }

    let mlag_domain = match cur.read_u8()? {
        0 => None,
        1 => Some(pool_str(pool, cur.read_u32()?)?),
        b => {
            return Err(IndexError::CorruptFormat(format!("invalid option tag {b}")));
        }
    };

    let bgp_asn = match cur.read_u8()? {
        0 => None,
        1 => Some(cur.read_u32()?),
        b => {
            return Err(IndexError::CorruptFormat(format!("invalid option tag {b}")));
        }
    };

    let bool_bits = cur.read_u8()?;
    if bool_bits & !0b111 != 0 {
        return Err(IndexError::CorruptFormat(format!(
            "invalid skeleton flags {bool_bits:#x}"
        )));
    }
    let has_inter_vrf_leak = (bool_bits & (1 << 0)) != 0;
    let has_default_route = (bool_bits & (1 << 1)) != 0;
    let has_multicast = (bool_bits & (1 << 2)) != 0;
    let interface_count = cur.read_u32()? as usize;
    let sdwan_colors = decode_str_vec(cur, pool)?;
    let sdwan_hubs = decode_str_vec(cur, pool)?;

    Ok(DeviceRoutingSkeleton {
        owned_ips,
        connected_subnets,
        vips,
        dnat_prefixes,
        dnat_translated_prefixes,
        peer_ips,
        tunnel_peer_ips,
        vrfs,
        route_targets_import,
        route_targets_export,
        has_inter_vrf_leak,
        vxlan_vnis,
        l2_vlans,
        mlag_domain,
        bgp_asn,
        has_default_route,
        has_multicast,
        interface_count,
        sdwan_colors,
        sdwan_hubs,
    })
}

fn validate_csr(device_count: usize, offsets: &[u32], neighbors: &[u32]) -> Result<(), IndexError> {
    if offsets.len() != device_count.saturating_add(1) {
        return Err(IndexError::CorruptFormat(format!(
            "CSR offsets length {} != device_count + 1 ({})",
            offsets.len(),
            device_count.saturating_add(1)
        )));
    }
    let mut prev = 0_u32;
    for &off in offsets {
        if off < prev {
            return Err(IndexError::CorruptFormat(
                "CSR offsets are not monotonic".to_string(),
            ));
        }
        prev = off;
    }
    if (prev as usize) != neighbors.len() {
        return Err(IndexError::CorruptFormat(format!(
            "CSR final offset {prev} != neighbors len {}",
            neighbors.len()
        )));
    }
    let max_idx = u32::try_from(device_count).unwrap_or(u32::MAX);
    for &nbr in neighbors {
        if nbr >= max_idx {
            return Err(IndexError::CorruptFormat(format!(
                "CSR neighbor index {nbr} >= device_count {device_count}"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skeleton::{PROTO_BGP, PROTO_L3, scan_config_text_skeleton};

    fn sample_sidecar(device_count: usize) -> HierIndexSidecar {
        let mut records = Vec::with_capacity(device_count);
        let mut skels = BTreeMap::new();
        let mut sites = BTreeMap::new();
        for i in 0..device_count {
            let name = format!("r-{i:04}");
            let site = format!("site-{}", i % 10);
            let cfg = format!(
                "hostname {name}\ninterface Ethernet1\n ip address 10.{}.{}.1/30\nrouter bgp {}\n neighbor 10.{}.{}.2 remote-as 65001\n",
                (i / 250) % 250,
                i % 250,
                65000 + (i % 500),
                (i / 250) % 250,
                i % 250,
            );
            let skel = scan_config_text_skeleton(&cfg);
            let digest = blake3_hash(cfg.as_bytes());
            sites.insert(name.clone(), site.clone());
            skels.insert(name.clone(), skel.clone());
            records.push(DeviceIndexRecord {
                device_name: name.clone(),
                rel_path: format!("{site}/{name}.cfg"),
                site,
                role: "leaf".to_string(),
                kind: IndexSourceKind::CoreCli(Platform::AristaEos),
                inventory_pinned: i % 3 == 0,
                byte_len: cfg.len() as u64,
                mtime_secs: 1_700_000_000 + i as u64,
                mtime_nanos: 123_456,
                raw_blake3: digest,
                skeleton: skel,
            });
        }
        let fleet = FleetRoutingSkeleton::assemble(skels, &sites, None);
        let mut sidecar = HierIndexSidecar::from_catalog(records, &fleet, Some([0xAB; 20]), None);
        sidecar.cohort_edges.push(CohortEdgeSummary {
            source_cohort: "site-0".to_string(),
            target_cohort: "site-1".to_string(),
            edge_count: 4,
            protocol_mask: PROTO_L3 | PROTO_BGP,
        });
        sidecar
    }

    #[test]
    fn round_trip_encode_decode_1000_devices_is_fast_and_exact() {
        let sidecar = sample_sidecar(1_000);
        let bytes = sidecar.to_bytes();
        assert_eq!(&bytes[..8], &INDEX_MAGIC);
        let decoded = HierIndexSidecar::from_bytes(&bytes).expect("decode 1000 devices");
        assert_eq!(decoded, sidecar);
    }

    #[test]
    fn corrupt_sidecar_bit_flip_and_truncation_are_rejected() {
        let sidecar = sample_sidecar(8);
        let bytes = sidecar.to_bytes();

        // Truncated
        let trunc_err = HierIndexSidecar::from_bytes(&bytes[..bytes.len() - 10]).unwrap_err();
        assert_eq!(trunc_err, IndexError::IntegrityCheckFailed);

        // Bit-flipped payload
        let mut flipped = bytes.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        let flip_err = HierIndexSidecar::from_bytes(&flipped).unwrap_err();
        assert_eq!(flip_err, IndexError::IntegrityCheckFailed);

        // Bad magic
        let mut bad_magic = bytes;
        bad_magic[0] = b'X';
        let magic_err = HierIndexSidecar::from_bytes(&bad_magic).unwrap_err();
        assert_eq!(magic_err, IndexError::InvalidMagic);
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn deterministic_splitmix64_fuzz_10000_mutated_buffers_zero_panics() {
        struct SplitMix64(u64);
        impl SplitMix64 {
            fn next(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            }
        }

        let valid = sample_sidecar(6).to_bytes();
        let mut rng = SplitMix64(0xDEAD_BEEF_CAFE_BABE);

        for iter in 0..10_000_usize {
            let mut buf = match iter % 4 {
                0 => {
                    // Mutated valid buffer with recomputed MAC to exercise deep parser checks!
                    let mut b = valid.clone();
                    let payload_len = b.len() - INDEX_TRAILER_BYTES;
                    let flips = (rng.next() % 6) + 1;
                    for _ in 0..flips {
                        let idx = 8 + (rng.next() as usize % (payload_len - 8));
                        b[idx] ^= (rng.next() & 0xFF) as u8;
                    }
                    let mac = blake3_hash(&b[..payload_len]);
                    b[payload_len..].copy_from_slice(&mac);
                    b
                }
                1 => {
                    // Truncated valid buffer
                    let cut = rng.next() as usize % valid.len();
                    valid[..cut].to_vec()
                }
                2 => {
                    // Random bytes with valid magic + recomputed MAC
                    let len =
                        INDEX_HEADER_BYTES + INDEX_TRAILER_BYTES + (rng.next() as usize % 256);
                    let mut b = vec![0_u8; len];
                    b[..8].copy_from_slice(&INDEX_MAGIC);
                    b[8..12].copy_from_slice(&INDEX_SCHEMA_VERSION.to_le_bytes());
                    for byte in &mut b[12..len - INDEX_TRAILER_BYTES] {
                        *byte = (rng.next() & 0xFF) as u8;
                    }
                    let mac = blake3_hash(&b[..len - INDEX_TRAILER_BYTES]);
                    b[len - INDEX_TRAILER_BYTES..].copy_from_slice(&mac);
                    b
                }
                _ => {
                    // Pure random buffer
                    let len = rng.next() as usize % 192;
                    (0..len).map(|_| (rng.next() & 0xFF) as u8).collect()
                }
            };
            // Must never panic or OOM!
            let _ = HierIndexSidecar::from_bytes(&buf);
            buf.clear();
        }
    }

    #[test]
    fn unsafe_relative_path_in_sidecar_is_rejected_even_with_valid_mac() {
        let mut sidecar = sample_sidecar(1);
        sidecar.devices[0].rel_path = "../etc/passwd".to_string();
        let bytes = sidecar.to_bytes();
        let err = HierIndexSidecar::from_bytes(&bytes).unwrap_err();
        assert!(matches!(err, IndexError::UnsafePath(_)), "got {err:?}");
    }

    #[test]
    fn atomic_write_and_recovery_warnings_work() {
        let dir = std::env::temp_dir().join(format!(
            "hier_index_sidecar_test_{}_{}",
            std::process::id(),
            NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join(DEFAULT_INDEX_FILENAME);
        let sidecar = sample_sidecar(4);
        sidecar.write_atomic(&path).expect("write atomic");

        let ok = load_sidecar_with_recovery(&path, [0_u8; 8]);
        assert!(ok.sidecar.is_some());
        assert!(ok.warning.is_none());

        // Inventory mismatch produces structured warning
        let inv_mismatch = load_sidecar_with_recovery(&path, [1_u8; 8]);
        assert!(inv_mismatch.sidecar.is_none());
        assert_eq!(
            inv_mismatch.warning.as_ref().map(|w| w.code.as_str()),
            Some("inventory_mismatch")
        );

        // Corrupt file produces structured warning
        fs::write(&path, b"HCIDX001corrupt").expect("write corrupt");
        let corrupt = load_sidecar_with_recovery(&path, [0_u8; 8]);
        assert!(corrupt.sidecar.is_none());
        assert!(corrupt.warning.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
