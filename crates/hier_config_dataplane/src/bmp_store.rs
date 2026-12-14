//! Streaming BMP `Adj-RIB-In` ingestion, safe segmented `SoA` cold storage,
//! BMP-vs-modeled `Loc-RIB` oracle diffing, and [`DataplaneMemoryStats`].
//!
//! All cold segment I/O uses 100% safe Rust (`std::fs::File` + `BufReader`, zero `unsafe`,
//! no `mmap`), checksummed Structure-of-Arrays (`SoA`) binary pages (`prefixes`, `attrs`,
//! `peers`), and a `0700`-permissioned RAII temporary directory cleaned deterministically
//! on [`Drop`].

use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::{SystemTime, UNIX_EPOCH};

use hier_config_ir::{BgpOrigin, IpPrefix};
use hier_config_simd::soa::{filter_eq_u32_indices_simd, hash_u32_slice_simd};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};

use crate::control_plane::BgpRoute;
use crate::rib::canonical_prefix;
use crate::route_arena::{BgpPathAttrs, PackedBgpEntry, PathAttrId, PrefixId, RouteArena};

const SEGMENT_MAGIC: [u8; 8] = *b"HCBMP001";
const SEGMENT_HEADER_BYTES: u64 = 20;
static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Error returned by [`BmpFeedIngestor`] operations.
#[derive(Debug)]
pub enum BmpStoreError {
    /// Underlying filesystem or I/O error.
    Io(io::Error),
    /// Configured `max_bmp_routes` budget exceeded.
    RouteBudgetExceeded {
        /// Configured limit.
        limit: usize,
    },
    /// Configured `max_cold_segment_bytes` budget exceeded.
    ColdStorageBudgetExceeded {
        /// Configured byte limit.
        limit: u64,
    },
    /// Caller-supplied base directory failed confinement validation (`..` or symlink).
    InvalidBaseDirectory(String),
    /// Cold segment file header or checksum failed verification.
    CorruptSegment(String),
}

impl fmt::Display for BmpStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "BMP cold store I/O error: {err}"),
            Self::RouteBudgetExceeded { limit } => {
                write!(f, "BMP route ingestion budget exceeded (limit: {limit})")
            }
            Self::ColdStorageBudgetExceeded { limit } => {
                write!(
                    f,
                    "BMP cold segment storage budget exceeded (limit: {limit} bytes)"
                )
            }
            Self::InvalidBaseDirectory(msg) => write!(f, "invalid BMP base directory: {msg}"),
            Self::CorruptSegment(msg) => write!(f, "corrupt BMP cold segment: {msg}"),
        }
    }
}

impl std::error::Error for BmpStoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::RouteBudgetExceeded { .. }
            | Self::ColdStorageBudgetExceeded { .. }
            | Self::InvalidBaseDirectory(_)
            | Self::CorruptSegment(_) => None,
        }
    }
}

impl From<io::Error> for BmpStoreError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Configuration knobs and resource budgets for [`BmpFeedIngestor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmpStoreConfig {
    /// Maximum total BMP routes accepted before returning [`BmpStoreError::RouteBudgetExceeded`].
    pub max_bmp_routes: usize,
    /// Maximum total bytes written to cold segment files.
    pub max_cold_segment_bytes: u64,
    /// Number of `SoA` records buffered before flushing a cold segment file.
    pub page_capacity: usize,
    /// Maximum number of decoded cold pages retained in the bounded read cache.
    pub max_cached_pages: usize,
    /// When `true`, equal-cost best paths across peers are retained in the hot `Loc-RIB`.
    pub allow_multipath: bool,
}

impl Default for BmpStoreConfig {
    fn default() -> Self {
        Self {
            max_bmp_routes: 100_000_000,
            max_cold_segment_bytes: 4 * 1024 * 1024 * 1024,
            page_capacity: 65_536,
            max_cached_pages: 8,
            allow_multipath: true,
        }
    }
}

/// RAII `0700` private temporary directory for cold BMP segments, removed on [`Drop`].
#[derive(Debug)]
struct ColdSegmentDir {
    path: PathBuf,
}

impl ColdSegmentDir {
    fn create_in_system_temp() -> Result<Self, BmpStoreError> {
        let base = std::env::temp_dir();
        Self::create_under(&base)
    }

    fn create_in_confined_dir(base: &Path) -> Result<Self, BmpStoreError> {
        for component in base.components() {
            if matches!(component, Component::ParentDir) {
                return Err(BmpStoreError::InvalidBaseDirectory(
                    "parent directory traversal ('..') is forbidden".to_string(),
                ));
            }
        }
        if let Ok(meta) = fs::symlink_metadata(base)
            && meta.file_type().is_symlink()
        {
            return Err(BmpStoreError::InvalidBaseDirectory(
                "symlink base directories are forbidden".to_string(),
            ));
        }
        Self::create_under(base)
    }

    fn create_under(base: &Path) -> Result<Self, BmpStoreError> {
        let pid = std::process::id();
        let seq = TEMP_DIR_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let dir_name = format!("hier_config_bmp_{pid}_{seq}_{nanos}");
        let path = base.join(dir_name);
        fs::create_dir_all(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ColdSegmentDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Structure-of-Arrays (`SoA`) cold page storing raw per-peer `Adj-RIB-In` records.
#[derive(Debug, Clone, Default)]
struct SoaPage {
    prefixes: Vec<u32>,
    attrs: Vec<u32>,
    peers: Vec<u32>,
}

impl SoaPage {
    fn with_capacity(cap: usize) -> Self {
        Self {
            prefixes: Vec::with_capacity(cap),
            attrs: Vec::with_capacity(cap),
            peers: Vec::with_capacity(cap),
        }
    }

    const fn len(&self) -> usize {
        self.prefixes.len()
    }

    const fn is_empty(&self) -> bool {
        self.prefixes.is_empty()
    }

    fn push(&mut self, prefix: u32, attr: u32, peer: u32) {
        self.prefixes.push(prefix);
        self.attrs.push(attr);
        self.peers.push(peer);
    }

    fn clear(&mut self) {
        self.prefixes.clear();
        self.attrs.clear();
        self.peers.clear();
    }
}

#[derive(Debug)]
struct SegmentMeta {
    path: PathBuf,
    byte_len: u64,
    peer_ranges: FxHashMap<u32, (usize, usize)>,
}

fn compute_page_checksum(page: &SoaPage) -> u64 {
    let h_prefixes = hash_u32_slice_simd(&page.prefixes);
    let h_attrs = hash_u32_slice_simd(&page.attrs);
    let h_peers = hash_u32_slice_simd(&page.peers);
    let mut h = h_prefixes ^ h_attrs.rotate_left(21) ^ h_peers.rotate_left(42);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

fn write_soa_segment(path: &Path, page: &SoaPage) -> Result<u64, BmpStoreError> {
    let count = u32::try_from(page.len()).unwrap_or_else(|_| unreachable!());
    let checksum = compute_page_checksum(page);
    let file = File::create(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    let mut writer = BufWriter::new(file);
    writer.write_all(&SEGMENT_MAGIC)?;
    writer.write_all(&count.to_le_bytes())?;
    writer.write_all(&checksum.to_le_bytes())?;
    for &v in &page.prefixes {
        writer.write_all(&v.to_le_bytes())?;
    }
    for &v in &page.attrs {
        writer.write_all(&v.to_le_bytes())?;
    }
    for &v in &page.peers {
        writer.write_all(&v.to_le_bytes())?;
    }
    writer.flush()?;
    Ok(SEGMENT_HEADER_BYTES + u64::from(count) * 12)
}

fn read_u32_vec<R: Read>(reader: &mut R, count: usize) -> Result<Vec<u32>, BmpStoreError> {
    let mut raw = vec![0u8; count * 4];
    reader.read_exact(&mut raw)?;
    let (chunks, _) = raw.as_chunks::<4>();
    let mut out = Vec::with_capacity(count);
    for &chunk in chunks {
        out.push(u32::from_le_bytes(chunk));
    }
    Ok(out)
}

fn read_soa_segment(path: &Path) -> Result<SoaPage, BmpStoreError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut header = [0u8; 20];
    reader.read_exact(&mut header)?;
    if header[0..8] != SEGMENT_MAGIC {
        return Err(BmpStoreError::CorruptSegment(
            "invalid segment magic header".to_string(),
        ));
    }
    let count = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let expected_checksum = u64::from_le_bytes([
        header[12], header[13], header[14], header[15], header[16], header[17], header[18],
        header[19],
    ]);
    let prefixes = read_u32_vec(&mut reader, count)?;
    let attrs = read_u32_vec(&mut reader, count)?;
    let peers = read_u32_vec(&mut reader, count)?;
    let page = SoaPage {
        prefixes,
        attrs,
        peers,
    };
    let actual_checksum = compute_page_checksum(&page);
    if actual_checksum != expected_checksum {
        return Err(BmpStoreError::CorruptSegment(format!(
            "checksum mismatch: expected {expected_checksum:#x}, got {actual_checksum:#x}"
        )));
    }
    Ok(page)
}

const fn origin_rank(origin: BgpOrigin) -> u8 {
    match origin {
        BgpOrigin::Igp => 0,
        BgpOrigin::Egp => 1,
        BgpOrigin::Incomplete => 2,
    }
}

/// Compares two [`BgpPathAttrs`] according to BGP best-path preference.
/// Returns `Ordering::Greater` when `candidate` is strictly better than `incumbent`.
fn compare_bgp_preference(candidate: &BgpPathAttrs, incumbent: &BgpPathAttrs) -> Ordering {
    candidate
        .weight
        .cmp(&incumbent.weight)
        .then_with(|| candidate.local_pref.cmp(&incumbent.local_pref))
        .then_with(|| incumbent.as_path.len().cmp(&candidate.as_path.len()))
        .then_with(|| origin_rank(incumbent.origin).cmp(&origin_rank(candidate.origin)))
        .then_with(|| incumbent.med.cmp(&candidate.med))
        .then_with(|| candidate.is_ebgp.cmp(&incumbent.is_ebgp))
}

/// Streaming BGP Monitoring Protocol (BMP) feed ingestor.
///
/// Interns prefixes and path attributes into [`RouteArena`], maintains a compact hot
/// winning/multipath `Loc-RIB` in `12 B` [`PackedBgpEntry`] slices, and streams raw
/// per-peer `Adj-RIB-In` pages into checksummed `SoA` cold segment files inside a `0700`
/// RAII temporary directory.
#[derive(Debug)]
pub struct BmpFeedIngestor {
    arena: RouteArena,
    config: BmpStoreConfig,
    temp_dir: ColdSegmentDir,
    peers: Vec<IpAddr>,
    peer_map: FxHashMap<IpAddr, u32>,
    buffer: SoaPage,
    segments: Vec<SegmentMeta>,
    page_cache: FxHashMap<usize, SoaPage>,
    page_cache_order: VecDeque<usize>,
    cold_bytes: u64,
    total_ingested: usize,
    /// Hot winning/multipath Loc-RIB keyed by `PrefixId`.
    hot_winners: FxHashMap<PrefixId, Vec<PackedBgpEntry>>,
    cached_loc_rib: Option<Arc<[PackedBgpEntry]>>,
}

impl BmpFeedIngestor {
    /// Creates a new [`BmpFeedIngestor`] with an empty [`RouteArena`] and a private `0700`
    /// RAII temp directory.
    ///
    /// # Errors
    /// Returns [`BmpStoreError`] if the private temporary directory cannot be created.
    pub fn new(config: BmpStoreConfig) -> Result<Self, BmpStoreError> {
        Self::with_arena(RouteArena::new(), config)
    }

    /// Creates a new [`BmpFeedIngestor`] backed by an existing [`RouteArena`].
    ///
    /// # Errors
    /// Returns [`BmpStoreError`] if the private temporary directory cannot be created.
    pub fn with_arena(arena: RouteArena, config: BmpStoreConfig) -> Result<Self, BmpStoreError> {
        let temp_dir = ColdSegmentDir::create_in_system_temp()?;
        Ok(Self::from_parts(arena, config, temp_dir))
    }

    /// Creates a new [`BmpFeedIngestor`] storing cold segments inside a caller-supplied
    /// confined directory (rejecting `..` and symlinks).
    ///
    /// # Errors
    /// Returns [`BmpStoreError`] if `base_dir` fails confinement checks or creation fails.
    pub fn with_confined_dir(
        arena: RouteArena,
        config: BmpStoreConfig,
        base_dir: &Path,
    ) -> Result<Self, BmpStoreError> {
        let temp_dir = ColdSegmentDir::create_in_confined_dir(base_dir)?;
        Ok(Self::from_parts(arena, config, temp_dir))
    }

    fn from_parts(arena: RouteArena, config: BmpStoreConfig, temp_dir: ColdSegmentDir) -> Self {
        let page_cap = config.page_capacity.max(1);
        Self {
            arena,
            config: BmpStoreConfig {
                page_capacity: page_cap,
                ..config
            },
            temp_dir,
            peers: Vec::new(),
            peer_map: FxHashMap::default(),
            buffer: SoaPage::with_capacity(page_cap.min(65_536)),
            segments: Vec::new(),
            page_cache: FxHashMap::default(),
            page_cache_order: VecDeque::new(),
            cold_bytes: 0,
            total_ingested: 0,
            hot_winners: FxHashMap::default(),
            cached_loc_rib: None,
        }
    }

    /// Ingests a single BMP `Adj-RIB-In` route update `(peer_ip, prefix, attrs)`.
    ///
    /// Interns `prefix` and `attrs` into [`RouteArena`], updates the hot winning/multipath
    /// `Loc-RIB`, and appends the raw record to the active `SoA` cold page (flushing to disk
    /// when `page_capacity` is reached).
    ///
    /// # Errors
    /// Returns [`BmpStoreError`] if route/storage budgets are exceeded or disk flush fails.
    pub fn ingest(
        &mut self,
        peer_ip: IpAddr,
        prefix: IpPrefix,
        attrs: BgpPathAttrs,
    ) -> Result<(), BmpStoreError> {
        if self.total_ingested >= self.config.max_bmp_routes {
            return Err(BmpStoreError::RouteBudgetExceeded {
                limit: self.config.max_bmp_routes,
            });
        }
        let peer_idx = self.intern_peer(peer_ip);
        let prefix_id = self.arena.prefixes.intern(prefix);
        let attr_id = self.arena.path_attrs.intern(attrs);

        self.buffer.push(prefix_id.0, attr_id.0, peer_idx);
        self.total_ingested += 1;
        self.update_hot_loc_rib(prefix_id, attr_id, peer_idx);
        self.cached_loc_rib = None;

        if self.buffer.len() >= self.config.page_capacity {
            self.flush_buffer()?;
        }
        Ok(())
    }

    fn intern_peer(&mut self, peer_ip: IpAddr) -> u32 {
        if let Some(&id) = self.peer_map.get(&peer_ip) {
            return id;
        }
        let id = u32::try_from(self.peers.len()).unwrap_or_else(|_| unreachable!());
        self.peers.push(peer_ip);
        self.peer_map.insert(peer_ip, id);
        id
    }

    fn update_hot_loc_rib(&mut self, prefix_id: PrefixId, attr_id: PathAttrId, peer_id: u32) {
        let entry = PackedBgpEntry {
            prefix: prefix_id,
            attr: attr_id,
            peer_nh: peer_id,
        };
        let Some(existing) = self.hot_winners.get_mut(&prefix_id) else {
            self.hot_winners.insert(prefix_id, vec![entry]);
            return;
        };
        let Some(incumbent) = existing.first().copied() else {
            existing.push(entry);
            return;
        };
        let Some(cand_attrs) = self.arena.path_attrs.get(attr_id) else {
            return;
        };
        let Some(inc_attrs) = self.arena.path_attrs.get(incumbent.attr) else {
            return;
        };
        match compare_bgp_preference(cand_attrs, inc_attrs) {
            Ordering::Greater => {
                existing.clear();
                existing.push(entry);
            }
            Ordering::Equal => {
                if self.config.allow_multipath {
                    if let Some(slot) = existing.iter_mut().find(|e| e.peer_nh == peer_id) {
                        *slot = entry;
                    } else {
                        existing.push(entry);
                    }
                } else if peer_id <= incumbent.peer_nh {
                    existing.clear();
                    existing.push(entry);
                }
            }
            Ordering::Less => {}
        }
    }

    /// Flushes any buffered `Adj-RIB-In` records to a checksummed `SoA` cold segment file.
    ///
    /// # Errors
    /// Returns [`BmpStoreError`] if writing the segment fails or exceeds the byte budget.
    pub fn flush(&mut self) -> Result<(), BmpStoreError> {
        if !self.buffer.is_empty() {
            self.flush_buffer()?;
        }
        Ok(())
    }

    fn flush_buffer(&mut self) -> Result<(), BmpStoreError> {
        let count = self.buffer.len();
        if count == 0 {
            return Ok(());
        }
        let projected_bytes = SEGMENT_HEADER_BYTES + (count as u64) * 12;
        if self.cold_bytes.saturating_add(projected_bytes) > self.config.max_cold_segment_bytes {
            return Err(BmpStoreError::ColdStorageBudgetExceeded {
                limit: self.config.max_cold_segment_bytes,
            });
        }

        // Sort indices by (peer, prefix, original_order) so each peer's records are contiguous
        // and sorted by PrefixId for O(log N) binary search, with latest update last on ties.
        let mut order: Vec<usize> = (0..count).collect();
        order.sort_unstable_by(|&a, &b| {
            self.buffer.peers[a]
                .cmp(&self.buffer.peers[b])
                .then_with(|| self.buffer.prefixes[a].cmp(&self.buffer.prefixes[b]))
                .then_with(|| a.cmp(&b))
        });

        let mut sorted = SoaPage::with_capacity(count);
        for &idx in &order {
            sorted.push(
                self.buffer.prefixes[idx],
                self.buffer.attrs[idx],
                self.buffer.peers[idx],
            );
        }

        let mut peer_ranges: FxHashMap<u32, (usize, usize)> = FxHashMap::default();
        let mut start = 0usize;
        while start < sorted.len() {
            let p = sorted.peers[start];
            let mut end = start + 1;
            while end < sorted.len() && sorted.peers[end] == p {
                end += 1;
            }
            peer_ranges.insert(p, (start, end));
            start = end;
        }

        let seg_idx = self.segments.len();
        let seg_path = self.temp_dir.path().join(format!("seg_{seg_idx:06}.hcbmp"));
        let written = write_soa_segment(&seg_path, &sorted)?;
        self.cold_bytes = self.cold_bytes.saturating_add(written);
        self.segments.push(SegmentMeta {
            path: seg_path,
            byte_len: written,
            peer_ranges,
        });
        self.buffer.clear();
        Ok(())
    }

    fn load_segment(&mut self, seg_idx: usize) -> Result<&SoaPage, BmpStoreError> {
        if !self.page_cache.contains_key(&seg_idx) {
            let page = read_soa_segment(&self.segments[seg_idx].path)?;
            if self.config.max_cached_pages > 0 {
                while self.page_cache.len() >= self.config.max_cached_pages {
                    if let Some(evicted) = self.page_cache_order.pop_front() {
                        self.page_cache.remove(&evicted);
                    } else {
                        break;
                    }
                }
                self.page_cache.insert(seg_idx, page);
                self.page_cache_order.push_back(seg_idx);
            } else {
                // Keep a single transient entry when cache size is configured to 0.
                self.page_cache.clear();
                self.page_cache.insert(seg_idx, page);
            }
        }
        Ok(&self.page_cache[&seg_idx])
    }

    /// Looks up the exact `Adj-RIB-In` [`PathAttrId`] advertised by `peer_ip` for `prefix`,
    /// reading from buffered entries or cold `SoA` segments on demand.
    ///
    /// # Errors
    /// Returns [`BmpStoreError`] if a cold segment fails I/O or checksum validation.
    pub fn lookup_peer_adj_rib_in(
        &mut self,
        peer_ip: IpAddr,
        prefix: IpPrefix,
    ) -> Result<Option<PathAttrId>, BmpStoreError> {
        let Some(&peer_idx) = self.peer_map.get(&peer_ip) else {
            return Ok(None);
        };
        let Some(prefix_id) = self.arena.prefixes.lookup(prefix) else {
            return Ok(None);
        };

        // Check unflushed buffer first (reverse scan over SIMD-matched prefix indices
        // so the latest update wins).
        let mut matched_indices = Vec::new();
        filter_eq_u32_indices_simd(&self.buffer.prefixes, prefix_id.0, &mut matched_indices);
        for i in matched_indices.into_iter().rev() {
            if self.buffer.peers[i] == peer_idx {
                return Ok(Some(PathAttrId(self.buffer.attrs[i])));
            }
        }

        // Scan cold segments in reverse chronological order so the newest update wins.
        for seg_idx in (0..self.segments.len()).rev() {
            let Some(&(start, end)) = self.segments[seg_idx].peer_ranges.get(&peer_idx) else {
                continue;
            };
            let page = self.load_segment(seg_idx)?;
            let slice = &page.prefixes[start..end];
            if let Ok(mut pos) = slice.binary_search(&prefix_id.0) {
                // Advance to the last duplicate in case the same prefix was updated twice in one page.
                while pos + 1 < slice.len() && slice[pos + 1] == prefix_id.0 {
                    pos += 1;
                }
                return Ok(Some(PathAttrId(page.attrs[start + pos])));
            }
        }
        Ok(None)
    }

    /// Reconstructs the complete `Adj-RIB-In` for `peer_ip` across all cold segments and buffer.
    ///
    /// # Errors
    /// Returns [`BmpStoreError`] if a cold segment fails I/O or checksum validation.
    pub fn peer_adj_rib_in(
        &mut self,
        peer_ip: IpAddr,
    ) -> Result<BTreeMap<IpPrefix, PathAttrId>, BmpStoreError> {
        let mut out = BTreeMap::new();
        let Some(&peer_idx) = self.peer_map.get(&peer_ip) else {
            return Ok(out);
        };
        for seg_idx in 0..self.segments.len() {
            let Some(&(start, end)) = self.segments[seg_idx].peer_ranges.get(&peer_idx) else {
                continue;
            };
            let page = self.load_segment(seg_idx)?;
            let prefixes_slice: Vec<(u32, u32)> = (start..end)
                .map(|i| (page.prefixes[i], page.attrs[i]))
                .collect();
            for (p_raw, a_raw) in prefixes_slice {
                if let Some(prefix) = self.arena.prefixes.get(PrefixId(p_raw)) {
                    out.insert(prefix, PathAttrId(a_raw));
                }
            }
        }
        let mut matched_indices = Vec::new();
        filter_eq_u32_indices_simd(&self.buffer.peers, peer_idx, &mut matched_indices);
        for i in matched_indices {
            if let Some(prefix) = self.arena.prefixes.get(PrefixId(self.buffer.prefixes[i])) {
                out.insert(prefix, PathAttrId(self.buffer.attrs[i]));
            }
        }
        Ok(out)
    }

    /// Returns the sorted hot winning/multipath `Loc-RIB` as an `Arc<[PackedBgpEntry]>`.
    pub fn hot_loc_rib(&mut self) -> Arc<[PackedBgpEntry]> {
        if let Some(cached) = &self.cached_loc_rib {
            return Arc::clone(cached);
        }
        let mut flat: Vec<PackedBgpEntry> = self
            .hot_winners
            .values()
            .flat_map(|v| v.iter().copied())
            .collect();
        flat.sort_unstable();
        let arc: Arc<[PackedBgpEntry]> = Arc::from(flat);
        self.cached_loc_rib = Some(Arc::clone(&arc));
        arc
    }

    /// Materializes the best winning hot `Loc-RIB` route per prefix into a
    /// `BTreeMap<IpPrefix, BgpRoute>` suitable for [`BmpOracleDiff::compare`].
    pub fn to_bgp_loc_rib(&self) -> BTreeMap<IpPrefix, BgpRoute> {
        let mut out = BTreeMap::new();
        for (&prefix_id, winners) in &self.hot_winners {
            let Some(best) = winners.iter().min_by_key(|e| e.peer_nh) else {
                continue;
            };
            let Some(prefix) = self.arena.prefixes.get(prefix_id) else {
                continue;
            };
            let Some(attrs) = self.arena.path_attrs.get(best.attr) else {
                continue;
            };
            let Some(&peer_ip) = self.peers.get(best.peer_nh as usize) else {
                continue;
            };
            let origin_router_id = match peer_ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
            };
            out.insert(
                prefix,
                BgpRoute {
                    prefix,
                    next_hop: peer_ip,
                    is_ebgp: attrs.is_ebgp,
                    weight: attrs.weight,
                    local_preference: attrs.local_pref,
                    as_path: attrs.as_path.to_vec(),
                    confed_as_path: attrs.confed_as_path.to_vec(),
                    origin: attrs.origin,
                    med: attrs.med,
                    communities: self.arena.path_attrs.reconstruct_communities(attrs),
                    tag: attrs.tag,
                    origin_router_id,
                    peer_ip,
                    locally_originated: attrs.locally_originated,
                },
            );
        }
        out
    }

    /// Returns a reference to the backing [`RouteArena`].
    #[must_use]
    pub const fn arena(&self) -> &RouteArena {
        &self.arena
    }

    /// Returns the path of the `0700` RAII temporary directory holding cold segments.
    #[must_use]
    pub fn temp_dir_path(&self) -> &Path {
        self.temp_dir.path()
    }

    /// Returns the total bytes written to cold segment files on disk.
    #[must_use]
    pub const fn cold_bytes(&self) -> u64 {
        self.cold_bytes
    }

    /// Returns the total number of BMP `Adj-RIB-In` route updates ingested.
    #[must_use]
    pub const fn total_ingested_routes(&self) -> usize {
        self.total_ingested
    }

    /// Returns the number of flushed cold `SoA` segment files.
    #[must_use]
    pub const fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Returns the number of distinct BMP peers seen.
    #[must_use]
    pub const fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Returns the number of winning/multipath entries in the hot `Loc-RIB`.
    #[must_use]
    pub fn hot_loc_rib_len(&self) -> usize {
        self.hot_winners.values().map(Vec::len).sum()
    }

    /// Returns a [`DataplaneMemoryStats`] summary for this BMP ingestor.
    #[must_use]
    pub fn memory_stats(&self) -> DataplaneMemoryStats {
        let hot_entries = self.hot_loc_rib_len();
        let disk_sum: u64 = self.segments.iter().map(|s| s.byte_len).sum();
        DataplaneMemoryStats {
            unique_prefixes: self.arena.prefixes.len(),
            unique_path_attrs: self.arena.path_attrs.len(),
            unique_next_hop_groups: self.arena.next_hop_groups.len(),
            total_rib_routes: 0,
            total_bmp_routes: self.total_ingested,
            packed_route_bytes: hot_entries * size_of::<PackedBgpEntry>(),
            arena_bytes: self.arena.arena_bytes(),
            compiled_vrf_fibs: 0,
            unique_shared_fibs: 0,
            cold_bmp_bytes: disk_sum,
        }
    }
}

// ---------------------------------------------------------------------------
// BmpOracleDiff — 3-bucket modeled vs live BMP Loc-RIB comparison
// ---------------------------------------------------------------------------

/// Classification bucket for a discrepancy between modeled and live BMP `Loc-RIB` state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BmpDiscrepancyKind {
    /// Same prefix and peer/path, but policy attributes (`local_pref`, `weight`, `med`,
    /// `communities`, or `tag`) differ — indicates a policy/control-plane model discrepancy.
    ModelDiscrepancy,
    /// Expected modeled route is missing from live BMP, or live traffic failed over to a
    /// different peer/next-hop — indicates operational drift (session down / config drift).
    OperationalDrift,
    /// Prefix exists only in live BMP (unmodeled external announcement) or carries a
    /// different external `as_path`/`origin` — indicates external Internet/upstream variance.
    ExternalVariance,
}

/// Single prefix discrepancy reported by [`BmpOracleDiff::compare`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmpDiscrepancy {
    /// Canonical prefix where modeled and live BMP `Loc-RIB` differed.
    pub prefix: IpPrefix,
    /// Discrepancy classification bucket.
    pub kind: BmpDiscrepancyKind,
    /// Human-readable explanation of the difference.
    pub detail: String,
}

/// Result of comparing a modeled `Loc-RIB` against a live BMP `Loc-RIB`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmpOracleDiff {
    /// Number of prefixes matching identically between modeled and live `Loc-RIB`.
    pub matched_prefixes: usize,
    /// Policy/attribute mismatches on shared `(prefix, peer, as_path)`.
    pub model_discrepancies: Vec<BmpDiscrepancy>,
    /// Missing expected routes or peer/next-hop failovers.
    pub operational_drift: Vec<BmpDiscrepancy>,
    /// Unmodeled external announcements or upstream AS-path/origin changes.
    pub external_variance: Vec<BmpDiscrepancy>,
}

impl BmpOracleDiff {
    /// Compares `modeled_loc_rib` against `live_bmp_loc_rib` and classifies every
    /// discrepancy into [`BmpDiscrepancyKind::ModelDiscrepancy`],
    /// [`BmpDiscrepancyKind::OperationalDrift`], or [`BmpDiscrepancyKind::ExternalVariance`].
    #[must_use]
    pub fn compare(
        modeled_loc_rib: &BTreeMap<IpPrefix, BgpRoute>,
        live_bmp_loc_rib: &BTreeMap<IpPrefix, BgpRoute>,
    ) -> Self {
        let mut diff = Self::default();

        for (&raw_prefix, modeled) in modeled_loc_rib {
            let prefix = canonical_prefix(raw_prefix);
            let Some(live) = live_bmp_loc_rib
                .get(&prefix)
                .or_else(|| live_bmp_loc_rib.get(&raw_prefix))
            else {
                diff.operational_drift.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::OperationalDrift,
                    detail: format!(
                        "modeled route via peer {} missing from live BMP Loc-RIB",
                        modeled.peer_ip
                    ),
                });
                continue;
            };

            if modeled.as_path != live.as_path || modeled.origin != live.origin {
                diff.external_variance.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::ExternalVariance,
                    detail: format!(
                        "external path variance: modeled as_path={:?} origin={:?}, live as_path={:?} origin={:?}",
                        modeled.as_path, modeled.origin, live.as_path, live.origin
                    ),
                });
            } else if modeled.peer_ip != live.peer_ip || modeled.next_hop != live.next_hop {
                diff.operational_drift.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::OperationalDrift,
                    detail: format!(
                        "peer/next-hop drift: modeled ({}, {}), live ({}, {})",
                        modeled.peer_ip, modeled.next_hop, live.peer_ip, live.next_hop
                    ),
                });
            } else if modeled.local_preference != live.local_preference
                || modeled.weight != live.weight
                || modeled.med != live.med
                || modeled.communities != live.communities
                || modeled.tag != live.tag
            {
                diff.model_discrepancies.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::ModelDiscrepancy,
                    detail: format!(
                        "policy attribute mismatch: modeled lp={} med={} weight={} comms={:?}, live lp={} med={} weight={} comms={:?}",
                        modeled.local_preference,
                        modeled.med,
                        modeled.weight,
                        modeled.communities,
                        live.local_preference,
                        live.med,
                        live.weight,
                        live.communities
                    ),
                });
            } else {
                diff.matched_prefixes += 1;
            }
        }

        for (&raw_prefix, live) in live_bmp_loc_rib {
            let prefix = canonical_prefix(raw_prefix);
            if !modeled_loc_rib.contains_key(&prefix) && !modeled_loc_rib.contains_key(&raw_prefix)
            {
                diff.external_variance.push(BmpDiscrepancy {
                    prefix,
                    kind: BmpDiscrepancyKind::ExternalVariance,
                    detail: format!(
                        "unmodeled external prefix received from live peer {} (as_path={:?})",
                        live.peer_ip, live.as_path
                    ),
                });
            }
        }

        diff
    }

    /// Returns `true` when zero discrepancies were found across all three buckets.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.model_discrepancies.is_empty()
            && self.operational_drift.is_empty()
            && self.external_variance.is_empty()
    }

    /// Returns the total number of discrepancies across all three buckets.
    #[must_use]
    pub const fn total_discrepancies(&self) -> usize {
        self.model_discrepancies.len() + self.operational_drift.len() + self.external_variance.len()
    }
}

// ---------------------------------------------------------------------------
// DataplaneMemoryStats
// ---------------------------------------------------------------------------

/// Deterministic memory & deduplication summary for a [`crate::Dataplane`] or [`BmpFeedIngestor`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataplaneMemoryStats {
    /// Unique canonical prefixes interned in [`RouteArena`].
    pub unique_prefixes: usize,
    /// Unique BGP path-attribute vectors interned in [`RouteArena`].
    pub unique_path_attrs: usize,
    /// Unique device-relative ECMP next-hop groups interned in [`RouteArena`].
    pub unique_next_hop_groups: usize,
    /// Total RIB route entries across all devices and VRFs.
    pub total_rib_routes: usize,
    /// Total BMP `Adj-RIB-In` routes ingested.
    pub total_bmp_routes: usize,
    /// Total bytes occupied by packed `12 B` route entry tables.
    pub packed_route_bytes: usize,
    /// Approximate bytes occupied by [`RouteArena`] tables.
    pub arena_bytes: usize,
    /// Number of compiled per-`(device, vrf)` [`crate::VrfFib`] instances.
    pub compiled_vrf_fibs: usize,
    /// Number of distinct [`crate::RelativeVrfFib`] tries shared across compiled FIBs.
    pub unique_shared_fibs: usize,
    /// Total bytes stored in cold BMP `SoA` segment files on disk.
    pub cold_bmp_bytes: u64,
}
