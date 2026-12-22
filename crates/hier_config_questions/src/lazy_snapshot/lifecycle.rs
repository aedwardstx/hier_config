#[allow(clippy::wildcard_imports)]
use super::*;

impl LazySnapshot {
    /// Registers device configs from a local directory without reading or
    /// parsing any config AST upfront.
    ///
    /// Supports flat directories (`<dir>/<dev>.cfg`), Batfish layouts
    /// (`<dir>/configs/`), nested repositories (`<dir>/<site>/<dev>/running-config`),
    /// `inventory.json` sidecars, standalone codecs, and structured JSON configs
    /// while enforcing [`crate::sandbox`] path containment.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    pub fn from_dir(dir: &Path) -> Result<Self, QuestionError> {
        Self::from_dir_with_inventory(dir, None)
    }

    /// Registers device configs from a local directory with an optional explicit
    /// [`InventorySpec`] taking precedence over any sidecar `inventory.json`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    pub fn from_dir_with_inventory(
        dir: &Path,
        explicit_inventory: Option<&InventorySpec>,
    ) -> Result<Self, QuestionError> {
        Self::from_dir_with_options(dir, explicit_inventory, IndexWritePolicy::ReadOnly)
    }

    /// Registers device configs from a local directory with an optional explicit
    /// [`InventorySpec`] and [`IndexWritePolicy`] controlling `.hier_index`
    /// sidecar persistence.
    ///
    /// Opportunistically loads an existing `.hier_index` sidecar when valid,
    /// transparently auto-recovering with a structured [`IndexWarning`] on
    /// corruption or fingerprint/inventory mismatch. Under
    /// [`IndexWritePolicy::ReadOnly`], never writes to the filesystem.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `dir` cannot be read.
    #[allow(clippy::too_many_lines)]
    pub fn from_dir_with_options(
        dir: &Path,
        explicit_inventory: Option<&InventorySpec>,
        write_policy: IndexWritePolicy,
    ) -> Result<Self, QuestionError> {
        let configs_subdir = dir.join("configs");
        let (scan_dir, parent_sidecar) = if configs_subdir.is_dir() {
            (configs_subdir, InventorySpec::load_sidecar(dir))
        } else {
            (dir.to_path_buf(), None)
        };

        let merged_explicit = match (explicit_inventory, parent_sidecar) {
            (Some(explicit), Some(sidecar)) => Some(explicit.clone().with_fallback(sidecar)),
            (Some(explicit), None) => Some(explicit.clone()),
            (None, Some(sidecar)) => Some(sidecar),
            (None, None) => None,
        };
        let scan_sidecar_inv = InventorySpec::load_sidecar(&scan_dir);
        let effective_inv = match (merged_explicit.as_ref(), scan_sidecar_inv) {
            (Some(explicit), Some(sidecar)) => Some(explicit.clone().with_fallback(sidecar)),
            (Some(explicit), None) => Some(explicit.clone()),
            (None, Some(sidecar)) => Some(sidecar),
            (None, None) => None,
        };

        let canon_scan = fs::canonicalize(&scan_dir).map_err(|err| {
            QuestionError::InvalidParameter(format!(
                "failed to canonicalize snapshot directory {}: {err}",
                scan_dir.display()
            ))
        })?;
        let layer1_path = find_optional_json(dir, "layer1_topology.json");
        let facts_path = find_optional_json(dir, "facts.json");
        let expected_inv_prefix = inventory_blake3_prefix(effective_inv.as_ref());

        // Opportunistically load an existing `.hier_index` sidecar.
        let mut warnings = Vec::new();
        let candidate_paths: Vec<PathBuf> = match &write_policy {
            IndexWritePolicy::CacheDir(cache_dir) => vec![
                cache_index_path(cache_dir, &canon_scan),
                canon_scan.join(DEFAULT_INDEX_FILENAME),
            ],
            IndexWritePolicy::ReadOnly | IndexWritePolicy::InRepoSidecar => {
                vec![canon_scan.join(DEFAULT_INDEX_FILENAME)]
            }
        };

        let mut loaded_sidecar = None;
        for cand in &candidate_paths {
            let outcome = load_sidecar_with_recovery(cand, expected_inv_prefix);
            if let Some(w) = outcome.warning {
                warnings.push(w);
            }
            if let Some(sc) = outcome.sidecar {
                loaded_sidecar = Some(sc);
                break;
            }
        }

        if let Some(sidecar) = loaded_sidecar
            && let Some((sources, hashes, skeleton, head_oid, delta_files)) =
                try_hydrate_catalog_from_sidecar(&canon_scan, &sidecar, effective_inv.as_ref())
        {
            let snap = Self::from_sources_with_state(
                sources,
                hashes,
                Some(canon_scan),
                effective_inv,
                layer1_path,
                facts_path,
                Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
                write_policy,
                Some(Arc::new(skeleton)),
                head_oid,
                warnings,
                true,
            );
            if delta_files > 0 {
                snap.stats
                    .incremental_reload_files
                    .fetch_add(delta_files, Ordering::Relaxed);
                snap.persist_sidecar_if_allowed();
            }
            return Ok(snap);
        }

        let report = discover_config_dir(&scan_dir, merged_explicit.as_ref()).map_err(|err| {
            QuestionError::InvalidParameter(format!(
                "failed to read snapshot directory {}: {err}",
                scan_dir.display()
            ))
        })?;
        let head_oid = git_head_oid(&report.scan_root);
        let hashes: BTreeMap<String, [u8; 32]> = report
            .sources
            .iter()
            .map(|(name, src)| (name.clone(), compute_source_hash(src)))
            .collect();

        let snap = Self::from_sources_with_state(
            report.sources,
            hashes,
            Some(report.scan_root),
            report.inventory,
            layer1_path,
            facts_path,
            Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
            write_policy,
            None,
            head_oid,
            warnings,
            false,
        );
        snap.persist_sidecar_if_allowed();
        Ok(snap)
    }

    fn from_sources_inner(
        sources: BTreeMap<String, LazyDeviceSource>,
        canon_root: Option<PathBuf>,
        inventory: Option<InventorySpec>,
        layer1_path: Option<PathBuf>,
        facts_path: Option<PathBuf>,
        cache: Arc<SegmentedWeightCache>,
    ) -> Self {
        let mut base_hashes = BTreeMap::new();
        for (name, src) in &sources {
            base_hashes.insert(name.clone(), compute_source_hash(src));
        }
        Self::from_sources_with_state(
            sources,
            base_hashes,
            canon_root,
            inventory,
            layer1_path,
            facts_path,
            cache,
            IndexWritePolicy::ReadOnly,
            None,
            None,
            Vec::new(),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_sources_with_state(
        sources: BTreeMap<String, LazyDeviceSource>,
        base_hashes: BTreeMap<String, [u8; 32]>,
        canon_root: Option<PathBuf>,
        inventory: Option<InventorySpec>,
        layer1_path: Option<PathBuf>,
        facts_path: Option<PathBuf>,
        cache: Arc<SegmentedWeightCache>,
        index_write_policy: IndexWritePolicy,
        skeleton: Option<Arc<FleetRoutingSkeleton>>,
        git_head_oid: Option<[u8; 20]>,
        index_warnings: Vec<IndexWarning>,
        loaded_from_sidecar: bool,
    ) -> Self {
        let stats = AtomicLazyStats::default();
        if loaded_from_sidecar {
            stats
                .index_loaded_from_sidecar
                .store(true, Ordering::Relaxed);
        }
        Self {
            canon_root,
            layer1_path,
            facts_path,
            index_write_policy,
            default_lowering_mode: LoweringMode::Full,
            state: RwLock::new(LazySnapshotState {
                base_sources: Arc::new(sources),
                override_sources: BTreeMap::new(),
                base_hashes: Arc::new(base_hashes),
                override_hashes: BTreeMap::new(),
                hydrated_modes: BTreeMap::new(),
                layer1_topology: None,
                facts: None,
                aux_version: 0,
                skeleton,
                inventory,
                git_head_oid,
                index_warnings,
            }),
            cache,
            singleflight: Arc::new(SingleflightLoader::new()),
            scoped_contexts: Arc::new(ScopedContextCache::new()),
            built_dataplane_keys: Mutex::new(BTreeSet::new()),
            stats,
        }
    }

    /// Registers an explicit list of config file paths without parsing any
    /// config AST upfront.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any path lacks a valid file stem.
    pub fn from_files(paths: &[PathBuf]) -> Result<Self, QuestionError> {
        let mut sources = BTreeMap::new();
        for path in paths {
            let stem = path.file_stem().and_then(|s| s.to_str()).ok_or_else(|| {
                QuestionError::InvalidParameter(format!(
                    "config path has no valid file stem: {}",
                    path.display()
                ))
            })?;
            let (kind, byte_len, mtime_secs, mtime_nanos) = sniff_explicit_file(path);
            let rel_path = path.to_string_lossy().replace('\\', "/");
            sources.insert(
                stem.to_string(),
                LazyDeviceSource {
                    device_name: stem.to_string(),
                    rel_path,
                    path: Some(path.clone()),
                    kind,
                    site: "default".to_string(),
                    role: "unknown".to_string(),
                    inventory_pinned: false,
                    byte_len,
                    mtime_secs,
                    mtime_nanos,
                },
            );
        }
        Ok(Self::from_sources_inner(
            sources,
            None,
            None,
            None,
            None,
            Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
        ))
    }

    /// Registers in-memory device config texts (with optional explicit platform)
    /// without parsing them upfront.
    #[must_use]
    pub fn from_map(configs: BTreeMap<String, (Option<Platform>, String)>) -> Self {
        let sources: BTreeMap<String, LazyDeviceSource> = configs
            .into_iter()
            .map(|(name, (explicit_platform, text))| {
                let inventory_pinned = explicit_platform.is_some();
                let platform =
                    explicit_platform.unwrap_or_else(|| detect_platform_from_text(&text));
                let mut src = LazyDeviceSource::inline_cli(name.clone(), platform, Arc::from(text));
                src.inventory_pinned = inventory_pinned;
                (name, src)
            })
            .collect();
        Self::from_sources_inner(
            sources,
            None,
            None,
            None,
            None,
            Arc::new(SegmentedWeightCache::new(DEFAULT_HYDRATED_CACHE_MAX_BYTES)),
        )
    }

    /// Configures the byte budget for the underlying [`SegmentedWeightCache`]
    /// (default: `256 MiB`).
    #[must_use]
    pub fn with_cache_budget_bytes(mut self, max_bytes: usize) -> Self {
        self.cache = Arc::new(SegmentedWeightCache::new(max_bytes));
        self
    }

    /// Attaches an explicit [`Layer1Topology`] for Tier 1/2/3 queries.
    #[must_use]
    pub fn with_layer1_topology(self, topology: Layer1Topology) -> Self {
        {
            let mut st = self.write_state();
            st.layer1_topology = Some(topology);
            st.aux_version = st.aux_version.saturating_add(1);
            st.skeleton = None;
        }
        self.clear_scoped_contexts();
        self
    }

    /// Attaches an explicit [`OperationalFactBundle`] for Tier 1/2/3 queries.
    #[must_use]
    pub fn with_facts(self, facts: OperationalFactBundle) -> Self {
        {
            let mut st = self.write_state();
            st.facts = Some(facts);
            st.aux_version = st.aux_version.saturating_add(1);
        }
        self.clear_scoped_contexts();
        self
    }

    /// Adds an explicit Layer 1 physical edge in-place for Tier 1/2/3 queries.
    pub fn add_layer1_edge(
        &mut self,
        node1: &str,
        interface1: &str,
        node2: &str,
        interface2: &str,
        bidirectional: bool,
    ) {
        self.add_layer1_edge_shared(node1, interface1, node2, interface2, bidirectional);
    }

    /// Concurrent `&self` variant of [`Self::add_layer1_edge`].
    pub fn add_layer1_edge_shared(
        &self,
        node1: &str,
        interface1: &str,
        node2: &str,
        interface2: &str,
        bidirectional: bool,
    ) {
        {
            let mut st = self.write_state();
            let topo = st
                .layer1_topology
                .get_or_insert_with(Layer1Topology::default);
            let a = NodeInterface::new(node1, interface1);
            let b = NodeInterface::new(node2, interface2);
            if bidirectional {
                topo.add_bidirectional_edge(a, b);
            } else {
                topo.add_edge(Layer1Edge::new(a, b));
            }
            st.aux_version = st.aux_version.saturating_add(1);
            st.skeleton = None;
        }
        self.clear_scoped_contexts();
    }

    /// Applies an [`OperationalFactBundle`] in-place for Tier 1/2/3 queries.
    pub fn set_facts(&mut self, facts: OperationalFactBundle) {
        self.set_facts_shared(facts);
    }

    /// Concurrent `&self` variant of [`Self::set_facts`].
    pub fn set_facts_shared(&self, facts: OperationalFactBundle) {
        {
            let mut st = self.write_state();
            st.facts = Some(facts);
            st.aux_version = st.aux_version.saturating_add(1);
        }
        self.clear_scoped_contexts();
    }

    /// Sets the default [`LoweringMode`] used when hydrating devices.
    #[must_use]
    pub const fn with_lowering_mode(mut self, mode: LoweringMode) -> Self {
        self.default_lowering_mode = mode;
        self
    }

    /// Returns the list of registered device names in sorted order.
    #[must_use]
    pub fn device_names(&self) -> Vec<String> {
        self.read_state().device_names()
    }

    /// Returns a reference to the shared byte-bounded [`SegmentedWeightCache`].
    #[must_use]
    pub const fn cache(&self) -> &Arc<SegmentedWeightCache> {
        &self.cache
    }

    /// Returns point-in-time [`CacheStats`] for the hydrated device cache.
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    /// Returns current hydration and pull-tier telemetry counters.
    #[must_use]
    pub fn stats(&self) -> LazySnapshotStats {
        let cache_stats = self.cache.stats();
        let (total_devices, hydrated_devices) = {
            let st = self.read_state();
            let hydrated = self.count_resident_hydrated(&st, cache_stats.evictions > 0);
            (st.total_devices(), hydrated)
        };
        LazySnapshotStats {
            total_devices,
            hydrated_devices,
            blobs_read: self.stats.blobs_read.load(Ordering::Relaxed),
            full_rehydrations: self.stats.full_rehydrations.load(Ordering::Relaxed),
            ip_index_scans: self.stats.ip_index_scans.load(Ordering::Relaxed),
            dataplane_builds: self.stats.dataplane_builds.load(Ordering::Relaxed),
            tier0_queries: self.stats.tier0_queries.load(Ordering::Relaxed),
            tier1_queries: self.stats.tier1_queries.load(Ordering::Relaxed),
            tier2_queries: self.stats.tier2_queries.load(Ordering::Relaxed),
            tier3_queries: self.stats.tier3_queries.load(Ordering::Relaxed),
            hydrated_cache_bytes: cache_stats.total_bytes,
            hydrated_cache_max_bytes: cache_stats.max_bytes,
            cache_hits: cache_stats.hits,
            cache_evictions: cache_stats.evictions,
            fib_reuses: self.stats.fib_reuses.load(Ordering::Relaxed),
            index_loaded_from_sidecar: self.stats.index_loaded_from_sidecar.load(Ordering::Relaxed),
            incremental_reload_files: self.stats.incremental_reload_files.load(Ordering::Relaxed),
        }
    }

    /// Returns `true` if `name` is currently hydrated in the device cache for
    /// this snapshot's version of `name`.
    #[must_use]
    pub fn is_hydrated(&self, name: &str) -> bool {
        let st = self.read_state();
        let Some(hash) = st.get_hash(name) else {
            return false;
        };
        if self
            .cache
            .get_ephemeral(&DeviceCacheKey::new(name, hash))
            .is_some()
        {
            return true;
        }
        self.cache
            .get_ephemeral(&DeviceCacheKey::new(name, active_only_hash(hash)))
            .is_some()
    }

    /// Lazily hydrates a single device and returns a shared
    /// `Arc<NeutralDeviceConfig>` with zero deep-cloning.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `name` is unknown or fails
    /// to read/parse/lower.
    pub fn hydrate_single_device(
        &self,
        name: &str,
    ) -> Result<Arc<NeutralDeviceConfig>, QuestionError> {
        self.hydrate_device_arc(name, self.default_lowering_mode)
    }

    /// Lazily hydrates all requested `names` under `required_mode` and returns
    /// shared `Arc<NeutralDeviceConfig>` handles.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any device fails to hydrate.
    pub fn hydrate_devices_shared(
        &self,
        names: &[String],
        required_mode: LoweringMode,
    ) -> Result<Vec<(String, Arc<NeutralDeviceConfig>)>, QuestionError> {
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let dev = self.hydrate_device_arc(name, required_mode)?;
            out.push((name.clone(), dev));
        }
        Ok(out)
    }

    /// Returns the lazily built, `Arc`-shared [`FleetRoutingSkeleton`] v2 for
    /// this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if auxiliary sidecar files cannot be loaded.
    pub fn skeleton(&self) -> Result<Arc<FleetRoutingSkeleton>, QuestionError> {
        self.ensure_aux_files_loaded()?;
        Ok(self.ensure_skeleton())
    }

    /// Returns lightweight [`DeviceGraphSummary`] records for all devices
    /// derived from [`FleetRoutingSkeleton`] without hydrating any ASTs.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if skeleton construction fails.
    pub fn device_graph_summaries(
        &self,
    ) -> Result<BTreeMap<String, DeviceGraphSummary>, QuestionError> {
        let skel = self.skeleton()?;
        let st = self.read_state();
        let mut out = BTreeMap::new();
        for (name, dev_skel) in &skel.devices {
            let platform = st.get_source(name).map(|s| match &s.kind {
                DetectedSourceKind::CoreCli(p)
                | DetectedSourceKind::InlineCli { platform: p, .. } => {
                    format!("{p:?}")
                }
                DetectedSourceKind::StandaloneCli(c) => c.as_str().to_string(),
                DetectedSourceKind::StructuredJson => "OpenConfig".to_string(),
                DetectedSourceKind::PreLowered(d) => d
                    .residual
                    .source_platform
                    .map_or_else(|| "Neutral".to_string(), |p| format!("{p:?}")),
            });
            out.insert(
                name.clone(),
                DeviceGraphSummary::from_skeleton(name, platform, dev_skel),
            );
        }
        Ok(out)
    }

    /// Plans deduplicated and Jaccard-merged execution batches for a list of
    /// [`QuestionDemand`] specifications using [`FleetRoutingSkeleton`] v2.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if skeleton construction fails.
    pub fn plan_demand_batches(
        &self,
        demands: &[QuestionDemand],
        max_merged_cone: usize,
    ) -> Result<Vec<PlannedDemandBatch>, QuestionError> {
        let skel = self.skeleton()?;
        Ok(plan_demand_batches(&skel, demands, max_merged_cone))
    }

    /// Returns a cached [`ScopedExecutionContext`] for the requested `names`
    /// under `default_lowering_mode`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError`] if any device fails to hydrate.
    pub fn scoped_context(
        &self,
        names: &[String],
    ) -> Result<Arc<ScopedExecutionContext>, QuestionError> {
        let (_, ctx) = self.build_scoped_ctx(names, self.default_lowering_mode)?;
        Ok(ctx)
    }

    /// Returns structured non-fatal warnings emitted during `.hier_index`
    /// sidecar load/recovery.
    #[must_use]
    pub fn index_warnings(&self) -> Vec<IndexWarning> {
        self.read_state().index_warnings.clone()
    }

    /// Returns the configured [`IndexWritePolicy`] for this snapshot.
    #[must_use]
    pub const fn index_write_policy(&self) -> &IndexWritePolicy {
        &self.index_write_policy
    }

    /// Returns the canonicalized scan root directory when directory-backed.
    #[must_use]
    pub fn canon_root(&self) -> Option<&Path> {
        self.canon_root.as_deref()
    }

    /// Returns the default `.hier_index` target path under the active
    /// [`IndexWritePolicy`], or `None` when not directory-backed.
    #[must_use]
    pub fn default_sidecar_path(&self) -> Option<PathBuf> {
        let root = self.canon_root.as_deref()?;
        Some(match &self.index_write_policy {
            IndexWritePolicy::CacheDir(cache_dir) => cache_index_path(cache_dir, root),
            IndexWritePolicy::ReadOnly | IndexWritePolicy::InRepoSidecar => {
                root.join(DEFAULT_INDEX_FILENAME)
            }
        })
    }

    /// Builds a content-addressed `HCIDX001` [`HierIndexSidecar`] capturing all
    /// disk-backed devices, their `BLAKE3` content digests, and the full
    /// [`FleetRoutingSkeleton`] v2.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any disk file cannot be
    /// hashed or skeleton construction fails.
    pub fn build_index_sidecar(&self) -> Result<HierIndexSidecar, QuestionError> {
        let skel = self.skeleton()?;
        let (base_sources, inventory, git_oid) = {
            let st = self.read_state();
            let head = st
                .git_head_oid
                .or_else(|| self.canon_root.as_deref().and_then(git_head_oid));
            (Arc::clone(&st.base_sources), st.inventory.clone(), head)
        };

        let items: Vec<(&String, &LazyDeviceSource)> = base_sources.iter().collect();
        let mut records = Vec::with_capacity(items.len());
        if !items.is_empty() {
            let workers = std::thread::available_parallelism()
                .map_or(4, std::num::NonZeroUsize::get)
                .clamp(1, 16)
                .min(items.len());
            let chunk_size = items.len().div_ceil(workers);
            let skel_ref = &skel;
            let results: Vec<Result<Vec<DeviceIndexRecord>, QuestionError>> =
                std::thread::scope(|scope| {
                    let mut handles = Vec::new();
                    for chunk in items.chunks(chunk_size) {
                        handles.push(scope.spawn(move || {
                            let mut local = Vec::with_capacity(chunk.len());
                            for &(name, src) in chunk {
                                let Some(kind) = IndexSourceKind::from_detected(&src.kind) else {
                                    continue;
                                };
                                let raw_blake3 = if let Some(p) = src.path.as_deref() {
                                    blake3_file(p).map_err(|err| {
                                        QuestionError::InvalidParameter(err.to_string())
                                    })?
                                } else {
                                    compute_source_hash(src)
                                };
                                let dev_skel =
                                    skel_ref.devices.get(name).cloned().unwrap_or_default();
                                local.push(DeviceIndexRecord {
                                    device_name: src.device_name.clone(),
                                    rel_path: src.rel_path.clone(),
                                    site: src.site.clone(),
                                    role: src.role.clone(),
                                    kind,
                                    inventory_pinned: src.inventory_pinned,
                                    byte_len: src.byte_len,
                                    mtime_secs: src.mtime_secs,
                                    mtime_nanos: src.mtime_nanos,
                                    raw_blake3,
                                    skeleton: dev_skel,
                                });
                            }
                            Ok(local)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                Err(QuestionError::InvalidParameter(
                                    "index builder worker panicked".to_string(),
                                ))
                            })
                        })
                        .collect()
                });
            for batch in results {
                records.extend(batch?);
            }
        }

        // Record true content hashes in state so subsequent reloads detect no-op touches.
        {
            let mut st = self.write_state();
            let mut updated_hashes = (*st.base_hashes).clone();
            for rec in &records {
                updated_hashes.insert(rec.device_name.clone(), rec.raw_blake3);
            }
            st.base_hashes = Arc::new(updated_hashes);
            if st.git_head_oid.is_none() {
                st.git_head_oid = git_oid;
            }
        }

        Ok(HierIndexSidecar::from_catalog(
            records,
            &skel,
            git_oid,
            inventory.as_ref(),
        ))
    }

    /// Builds and atomically writes an `HCIDX001` `.hier_index` sidecar to
    /// `out_path`.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if building or atomic write
    /// fails.
    pub fn write_index_sidecar(&self, out_path: &Path) -> Result<HierIndexSidecar, QuestionError> {
        let sidecar = self.build_index_sidecar()?;
        sidecar
            .write_atomic(out_path)
            .map_err(|err| QuestionError::InvalidParameter(err.to_string()))?;
        Ok(sidecar)
    }

    fn persist_sidecar_if_allowed(&self) {
        let target = match &self.index_write_policy {
            IndexWritePolicy::ReadOnly => return,
            IndexWritePolicy::InRepoSidecar => self
                .canon_root
                .as_deref()
                .map(|r| r.join(DEFAULT_INDEX_FILENAME)),
            IndexWritePolicy::CacheDir(cache_dir) => self
                .canon_root
                .as_deref()
                .map(|r| cache_index_path(cache_dir, r)),
        };
        if let Some(path) = target
            && let Err(err) = self.write_index_sidecar(&path)
        {
            self.write_state().index_warnings.push(IndexWarning {
                path,
                code: "index_write_failed".to_string(),
                message: err.to_string(),
            });
        }
    }

    /// Incrementally validates on-disk config files via `git diff-tree -r -z` /
    /// `git status --porcelain=v1 -z` (when inside a Git worktree) or parallel
    /// `stat()` metadata, invalidating only modified or removed devices from
    /// [`SegmentedWeightCache`] while preserving all unchanged hydrated ASTs.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if the directory can no longer be scanned.
    #[allow(clippy::too_many_lines)]
    pub fn reload(&self) -> Result<ReloadReport, QuestionError> {
        let Some(root) = self.canon_root.as_deref() else {
            return Ok(ReloadReport::default());
        };

        // Fast O(k) Git delta path when inside a Git repository with a recorded HEAD OID.
        let old_oid = self.read_state().git_head_oid;
        if let Some(oid) = old_oid
            && let Some(delta) = git_changed_paths_since(root, oid)
        {
            if delta.clean_unchanged {
                let unchanged = self.read_state().base_sources.len();
                return Ok(ReloadReport {
                    added: 0,
                    removed: 0,
                    modified: 0,
                    unchanged,
                });
            }
            let report = self.apply_git_delta_reload(root, &delta)?;
            if report.added + report.removed + report.modified > 0 {
                self.persist_sidecar_if_allowed();
            }
            return Ok(report);
        }

        // Non-Git fallback: parallel stat() discovery + BLAKE3 content verification on changed files.
        let inv = self.read_state().inventory.clone();
        let report = discover_config_dir(root, inv.as_ref()).map_err(|err| {
            QuestionError::InvalidParameter(format!(
                "failed to reload snapshot directory {}: {err}",
                root.display()
            ))
        })?;
        let new_head = git_head_oid(root);

        let mut added = 0_usize;
        let mut removed = 0_usize;
        let mut modified = 0_usize;
        let mut unchanged = 0_usize;

        {
            let mut st = self.write_state();
            let old_base = Arc::clone(&st.base_sources);
            let old_hashes = Arc::clone(&st.base_hashes);
            let mut new_hashes = BTreeMap::new();
            let mut rescan_names: Vec<String> = Vec::new();
            let mut removed_names: Vec<String> = Vec::new();

            for (name, new_src) in &report.sources {
                match old_base.get(name) {
                    None => {
                        let new_hash = new_src
                            .path
                            .as_deref()
                            .and_then(|p| blake3_file(p).ok())
                            .unwrap_or_else(|| compute_source_hash(new_src));
                        new_hashes.insert(name.clone(), new_hash);
                        rescan_names.push(name.clone());
                        added += 1;
                    }
                    Some(old_src) => {
                        if old_src.rel_path == new_src.rel_path
                            && old_src.byte_len == new_src.byte_len
                            && old_src.mtime_secs == new_src.mtime_secs
                            && old_src.mtime_nanos == new_src.mtime_nanos
                        {
                            let h = old_hashes
                                .get(name)
                                .copied()
                                .unwrap_or_else(|| compute_source_hash(new_src));
                            new_hashes.insert(name.clone(), h);
                            unchanged += 1;
                        } else {
                            let new_hash = new_src
                                .path
                                .as_deref()
                                .and_then(|p| blake3_file(p).ok())
                                .unwrap_or_else(|| compute_source_hash(new_src));
                            new_hashes.insert(name.clone(), new_hash);
                            if old_hashes.get(name) == Some(&new_hash) {
                                // Content identical despite mtime touch: keep cached AST!
                                unchanged += 1;
                            } else {
                                modified += 1;
                                self.cache.invalidate_device(name);
                                st.hydrated_modes.remove(name);
                                rescan_names.push(name.clone());
                            }
                        }
                    }
                }
            }

            for old_name in old_base.keys() {
                if !report.sources.contains_key(old_name) {
                    removed += 1;
                    removed_names.push(old_name.clone());
                    self.cache.invalidate_device(old_name);
                    st.hydrated_modes.remove(old_name);
                }
            }

            let changed = added + removed + modified;
            st.git_head_oid = new_head;
            if changed > 0 {
                // Incrementally update skeleton in-place if already built.
                if let Some(existing_skel) = st.skeleton.as_ref() {
                    let mut devices = existing_skel.devices.clone();
                    for rem in &removed_names {
                        devices.remove(rem);
                    }
                    for name in &rescan_names {
                        if let Some(src) = report.sources.get(name) {
                            let skel = scan_single_source_skeleton(src);
                            devices.insert(name.clone(), skel);
                        }
                    }
                    let sites: BTreeMap<String, String> = report
                        .sources
                        .iter()
                        .map(|(n, s)| (n.clone(), s.site.clone()))
                        .collect();
                    st.skeleton = Some(Arc::new(FleetRoutingSkeleton::assemble(
                        devices,
                        &sites,
                        st.layer1_topology.as_ref(),
                    )));
                }
                st.base_sources = Arc::new(report.sources);
                st.base_hashes = Arc::new(new_hashes);
                st.inventory = report.inventory;
                self.stats
                    .incremental_reload_files
                    .fetch_add(changed, Ordering::Relaxed);
                self.clear_scoped_contexts();
            }
        }

        if added + removed + modified > 0 {
            self.persist_sidecar_if_allowed();
        }

        Ok(ReloadReport {
            added,
            removed,
            modified,
            unchanged,
        })
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn apply_git_delta_reload(
        &self,
        root: &Path,
        delta: &crate::index_sidecar::GitDelta,
    ) -> Result<ReloadReport, QuestionError> {
        let mut st = self.write_state();
        let mut sources = (*st.base_sources).clone();
        let mut hashes = (*st.base_hashes).clone();
        let inv = st.inventory.clone();

        let rel_to_name: BTreeMap<String, String> = sources
            .iter()
            .map(|(name, src)| (src.rel_path.clone(), name.clone()))
            .collect();

        let mut added = 0_usize;
        let mut removed = 0_usize;
        let mut modified = 0_usize;
        let mut rescan_names: Vec<String> = Vec::new();
        let mut removed_names: Vec<String> = Vec::new();

        for rel in &delta.changed_rel_paths {
            if is_sidecar_or_metadata_rel_path(rel) {
                continue;
            }
            if crate::sandbox::validate_relative_path(Path::new(rel)).is_err() {
                continue;
            }
            let abs = root.join(rel);
            if !abs.is_file() {
                if let Some(old_name) = rel_to_name.get(rel) {
                    sources.remove(old_name);
                    hashes.remove(old_name);
                    self.cache.invalidate_device(old_name);
                    st.hydrated_modes.remove(old_name);
                    removed_names.push(old_name.clone());
                    removed += 1;
                }
                continue;
            }

            let new_raw_hash = blake3_file(&abs)
                .map_err(|err| QuestionError::InvalidParameter(err.to_string()))?;
            let (kind, byte_len, mtime_secs, mtime_nanos) = sniff_explicit_file(&abs);

            if let Some(old_name) = rel_to_name.get(rel) {
                if hashes.get(old_name) == Some(&new_raw_hash) {
                    // Content identical; refresh mtime/size without evicting cache!
                    if let Some(existing) = sources.get_mut(old_name) {
                        existing.byte_len = byte_len;
                        existing.mtime_secs = mtime_secs;
                        existing.mtime_nanos = mtime_nanos;
                    }
                    continue;
                }
                let mut updated =
                    sources
                        .get(old_name)
                        .cloned()
                        .unwrap_or_else(|| LazyDeviceSource {
                            device_name: old_name.clone(),
                            rel_path: rel.clone(),
                            path: Some(abs.clone()),
                            kind: kind.clone(),
                            site: "default".to_string(),
                            role: "unknown".to_string(),
                            inventory_pinned: false,
                            byte_len,
                            mtime_secs,
                            mtime_nanos,
                        });
                if !updated.inventory_pinned {
                    updated.kind = kind;
                }
                updated.path = Some(abs);
                updated.byte_len = byte_len;
                updated.mtime_secs = mtime_secs;
                updated.mtime_nanos = mtime_nanos;
                sources.insert(old_name.clone(), updated);
                hashes.insert(old_name.clone(), new_raw_hash);
                self.cache.invalidate_device(old_name);
                st.hydrated_modes.remove(old_name);
                rescan_names.push(old_name.clone());
                modified += 1;
            } else {
                let Some(stem) = abs.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let dev_name = if sources.contains_key(stem) {
                    rel.replace('/', "_")
                } else {
                    stem.to_string()
                };
                let (resolved_kind, site, role, pinned) =
                    if let Some(m) = inv.as_ref().and_then(|i| i.resolve(&dev_name)) {
                        (
                            DetectedSourceKind::CoreCli(m.platform),
                            m.site.unwrap_or_else(|| "default".to_string()),
                            m.role.unwrap_or_else(|| "unknown".to_string()),
                            true,
                        )
                    } else {
                        (kind, "default".to_string(), "unknown".to_string(), false)
                    };
                sources.insert(
                    dev_name.clone(),
                    LazyDeviceSource {
                        device_name: dev_name.clone(),
                        rel_path: rel.clone(),
                        path: Some(abs),
                        kind: resolved_kind,
                        site,
                        role,
                        inventory_pinned: pinned,
                        byte_len,
                        mtime_secs,
                        mtime_nanos,
                    },
                );
                hashes.insert(dev_name.clone(), new_raw_hash);
                rescan_names.push(dev_name);
                added += 1;
            }
        }

        let changed = added + removed + modified;
        let unchanged = sources.len().saturating_sub(added + modified);
        st.git_head_oid = Some(delta.head_oid);

        if changed > 0 {
            if let Some(existing_skel) = st.skeleton.as_ref() {
                let mut devices = existing_skel.devices.clone();
                for rem in &removed_names {
                    devices.remove(rem);
                }
                for name in &rescan_names {
                    if let Some(src) = sources.get(name) {
                        devices.insert(name.clone(), scan_single_source_skeleton(src));
                    }
                }
                let sites: BTreeMap<String, String> = sources
                    .iter()
                    .map(|(n, s)| (n.clone(), s.site.clone()))
                    .collect();
                st.skeleton = Some(Arc::new(FleetRoutingSkeleton::assemble(
                    devices,
                    &sites,
                    st.layer1_topology.as_ref(),
                )));
            }
            st.base_sources = Arc::new(sources);
            st.base_hashes = Arc::new(hashes);
            self.stats
                .incremental_reload_files
                .fetch_add(changed, Ordering::Relaxed);
            self.clear_scoped_contexts();
        }

        Ok(ReloadReport {
            added,
            removed,
            modified,
            unchanged,
        })
    }

    /// Reads the raw configuration text and resolved [`Platform`] for a single
    /// registered device without hydrating or reading any other device.
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if `name` is unknown or cannot be read.
    pub fn read_device_source(&self, name: &str) -> Result<(Platform, String), QuestionError> {
        let source = {
            let st = self.read_state();
            st.get_source(name)
                .cloned()
                .ok_or_else(|| QuestionError::InvalidParameter(format!("unknown device: {name}")))?
        };
        match &source.kind {
            DetectedSourceKind::InlineCli { platform, text } => Ok((*platform, text.to_string())),
            DetectedSourceKind::CoreCli(platform) => {
                let text = read_lazy_file_text(&source, self.canon_root.as_deref())?;
                Ok((*platform, text))
            }
            DetectedSourceKind::StandaloneCli(_) | DetectedSourceKind::StructuredJson => {
                let text = read_lazy_file_text(&source, self.canon_root.as_deref())?;
                Ok((Platform::Generic, text))
            }
            DetectedSourceKind::PreLowered(dev) => Ok((
                dev.residual.source_platform.unwrap_or(Platform::Generic),
                String::new(),
            )),
        }
    }

    /// Creates a lazy Copy-on-Write fork overlaying `overrides` on top of this
    /// snapshot **without reading any unchanged device files from disk**,
    /// sharing unchanged base sources, hydrated device `Arc`s, and the routing
    /// skeleton via `Arc`.
    #[must_use]
    pub fn fork_with_overrides(
        &self,
        overrides: BTreeMap<String, (Option<Platform>, String)>,
    ) -> Self {
        let st = self.read_state();
        let mut override_sources = st.override_sources.clone();
        let mut override_hashes = st.override_hashes.clone();
        let mut hydrated_modes = st.hydrated_modes.clone();

        let mut updated_device_skels: Vec<(String, DeviceRoutingSkeleton)> = Vec::new();
        let has_base_skel = st.skeleton.is_some();

        for (name, (explicit_platform, text)) in overrides {
            hydrated_modes.remove(&name);
            let inventory_pinned = explicit_platform.is_some();
            let platform = explicit_platform.unwrap_or_else(|| detect_platform_from_text(&text));
            if has_base_skel {
                updated_device_skels.push((name.clone(), scan_config_text_skeleton(&text)));
            }
            let mut src = LazyDeviceSource::inline_cli(name.clone(), platform, Arc::from(text));
            src.inventory_pinned = inventory_pinned;
            let hash = compute_source_hash(&src);
            override_hashes.insert(name.clone(), hash);
            override_sources.insert(name, src);
        }

        let next_skeleton = derive_fork_skeleton(
            st.skeleton.as_ref(),
            &updated_device_skels,
            &st.base_sources,
            &override_sources,
            st.layer1_topology.as_ref(),
        );

        Self {
            canon_root: self.canon_root.clone(),
            layer1_path: self.layer1_path.clone(),
            facts_path: self.facts_path.clone(),
            index_write_policy: IndexWritePolicy::ReadOnly,
            default_lowering_mode: self.default_lowering_mode,
            state: RwLock::new(LazySnapshotState {
                base_sources: Arc::clone(&st.base_sources),
                override_sources,
                base_hashes: Arc::clone(&st.base_hashes),
                override_hashes,
                hydrated_modes,
                layer1_topology: st.layer1_topology.clone(),
                facts: st.facts.clone(),
                aux_version: st.aux_version,
                skeleton: next_skeleton,
                inventory: st.inventory.clone(),
                git_head_oid: st.git_head_oid,
                index_warnings: Vec::new(),
            }),
            cache: Arc::clone(&self.cache),
            singleflight: Arc::clone(&self.singleflight),
            scoped_contexts: Arc::new(ScopedContextCache::new()),
            built_dataplane_keys: Mutex::new(BTreeSet::new()),
            stats: AtomicLazyStats::default(),
        }
    }

    /// Creates a lazy Copy-on-Write fork overlaying pre-lowered
    /// [`NeutralDeviceConfig`] overrides directly into the shared hydrated cache
    /// without reading any unchanged device files from disk.
    #[must_use]
    pub fn fork_with_neutral_overrides(
        &self,
        overrides: BTreeMap<String, NeutralDeviceConfig>,
    ) -> Self {
        let st = self.read_state();
        let mut override_sources = st.override_sources.clone();
        let mut override_hashes = st.override_hashes.clone();
        let mut hydrated_modes = st.hydrated_modes.clone();

        let mut updated_device_skels: Vec<(String, DeviceRoutingSkeleton)> = Vec::new();
        let has_base_skel = st.skeleton.is_some();

        for (name, dev) in overrides {
            let arc_dev = Arc::new(dev);
            if has_base_skel {
                updated_device_skels.push((name.clone(), skeleton_from_neutral(&arc_dev.neutral)));
            }
            let src = LazyDeviceSource::pre_lowered(name.clone(), Arc::clone(&arc_dev));
            let hash = compute_source_hash(&src);
            let _ = self
                .cache
                .insert(DeviceCacheKey::new(name.clone(), hash), arc_dev, false);
            override_hashes.insert(name.clone(), hash);
            override_sources.insert(name.clone(), src);
            hydrated_modes.insert(name, LoweringMode::Full);
        }

        let next_skeleton = derive_fork_skeleton(
            st.skeleton.as_ref(),
            &updated_device_skels,
            &st.base_sources,
            &override_sources,
            st.layer1_topology.as_ref(),
        );

        Self {
            canon_root: self.canon_root.clone(),
            layer1_path: self.layer1_path.clone(),
            facts_path: self.facts_path.clone(),
            index_write_policy: IndexWritePolicy::ReadOnly,
            default_lowering_mode: self.default_lowering_mode,
            state: RwLock::new(LazySnapshotState {
                base_sources: Arc::clone(&st.base_sources),
                override_sources,
                base_hashes: Arc::clone(&st.base_hashes),
                override_hashes,
                hydrated_modes,
                layer1_topology: st.layer1_topology.clone(),
                facts: st.facts.clone(),
                aux_version: st.aux_version,
                skeleton: next_skeleton,
                inventory: st.inventory.clone(),
                git_head_oid: st.git_head_oid,
                index_warnings: Vec::new(),
            }),
            cache: Arc::clone(&self.cache),
            singleflight: Arc::clone(&self.singleflight),
            scoped_contexts: Arc::new(ScopedContextCache::new()),
            built_dataplane_keys: Mutex::new(BTreeSet::new()),
            stats: AtomicLazyStats::default(),
        }
    }

    /// Hydrates all remaining unread devices (reusing any already-hydrated
    /// devices) and returns a standard eager [`NetworkSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any config fails to read or parse.
    pub fn materialize(&mut self) -> Result<NetworkSnapshot, QuestionError> {
        self.materialize_shared()
    }

    /// Concurrent `&self` variant of [`Self::materialize`].
    ///
    /// # Errors
    ///
    /// Returns [`QuestionError::InvalidParameter`] if any config fails to read or parse.
    pub fn materialize_shared(&self) -> Result<NetworkSnapshot, QuestionError> {
        let (_, ctx) = self.materialize_ctx()?;
        Ok(ctx.snapshot().as_ref().clone())
    }

    // ---------------------------------------------------------------------
    // Tier 0 / Tier 1 / Tier 3 / Multicast Declarative Question Dispatch
    // ---------------------------------------------------------------------

    lazy_dispatch! {
        tier0_snap
        /// Executes `defined_structures` (Tier 0, hydrating full structures).
        defined_structures / defined_structures_shared (dormant = true) => DefinedStructuresQuestion;
        tier0_snap
        /// Executes `unused_structures` (Tier 0, hydrating dormant structures).
        unused_structures / unused_structures_shared (dormant = true) => UnusedStructuresQuestion;
        tier0_snap
        /// Executes `undefined_references` (Tier 0, hydrating full structures).
        undefined_references / undefined_references_shared (dormant = true) => UndefinedReferencesQuestion;
        tier0_snap
        /// Executes `nat_rules` (Tier 0 when `nodes` is non-empty).
        nat_rules / nat_rules_shared (dormant = false) => NatRulesQuestion;
        tier0_snap
        /// Executes `interface_properties` (Tier 0 when `nodes` is non-empty).
        interface_properties / interface_properties_shared (dormant = false) => InterfacePropertiesQuestion;
        tier0_snap
        /// Executes `unknowns_ledger` (Tier 0 when `nodes` is non-empty).
        unknowns_ledger / unknowns_ledger_shared (dormant = false) => UnknownsLedgerQuestion;
        tier0_snap
        /// Reports per-node configuration properties (Tier 0 when `nodes` is non-empty).
        node_properties / node_properties_shared (dormant = false) => NodePropertiesQuestion;

        tier0_snap_eval
        /// Inventories Ring 1b programmatic APIs, flow exporters, telemetry subscriptions,
        /// and Ring 2 telemetry agents (Tier 0 when `nodes` is non-empty).
        telemetry_and_flow / telemetry_and_flow_shared => crate::management_questions::TelemetryAndFlowQuestion;
        tier0_snap_eval
        /// Inventories Ring 2 vendor extensions and cross-vendor portability dispositions
        /// (Tier 0 when `nodes` is non-empty).
        vendor_extensions / vendor_extensions_shared => crate::management_questions::VendorExtensionsQuestion;

        tier0_snap_res
        /// Executes `filter_line_reachability` (Tier 0 when `nodes` is non-empty).
        filter_line_reachability / filter_line_reachability_shared (dormant = false) => FilterLineReachabilityQuestion;

        tier0_dp
        /// Returns configured load-balancer virtual servers (Tier 0 when `nodes` is non-empty).
        virtual_servers / virtual_servers_shared => VirtualServersQuestion;

        tier1_snap
        /// Executes `layer3_edges` (Tier 1 when `nodes` is non-empty).
        layer3_edges / layer3_edges_shared => Layer3EdgesQuestion;
        tier1_snap
        /// Executes `stp_topology` (Tier 1 when `nodes` is non-empty).
        stp_topology / stp_topology_shared => StpTopologyQuestion;

        tier1_dp
        /// Executes `bgp_session_compatibility` (Tier 1 scoped dataplane when `nodes` is non-empty).
        bgp_session_compatibility / bgp_session_compatibility_shared => BgpSessionCompatibilityQuestion;
        tier1_dp
        /// Executes `ospf_session_compatibility` (Tier 1 scoped dataplane when `nodes` is non-empty).
        ospf_session_compatibility / ospf_session_compatibility_shared => OspfSessionCompatibilityQuestion;
        tier1_dp
        /// Evaluates IS-IS session compatibility (Tier 1 when `nodes` is non-empty).
        isis_session_compatibility / isis_session_compatibility_shared => IsisSessionCompatibilityQuestion;
        tier1_dp
        /// Returns established IS-IS neighbor adjacencies (Tier 1 when `nodes` is non-empty).
        isis_edges / isis_edges_shared => IsisEdgesQuestion;
        tier1_dp
        /// Returns IS-IS process configuration including SR-MPLS, SRGB, Flex-Algos, and TI-LFA (Tier 1).
        isis_process_config / isis_process_config_shared => crate::IsisProcessConfigQuestion;
        tier1_dp
        /// Returns configured `SRv6` locators across devices (Tier 1 when `nodes` is non-empty).
        srv6_locators / srv6_locators_shared => crate::Srv6LocatorsQuestion;

        tier1_dp_all
        /// Returns active IP-to-interface ownership (Tier 1 when `nodes` is non-empty).
        ip_owners / ip_owners_shared => IpOwnersQuestion;
        tier1_dp_all
        /// Returns MLAG/vPC domain properties (Tier 1 when `nodes` is non-empty).
        mlag_properties / mlag_properties_shared => MlagPropertiesQuestion;
        tier1_dp_all
        /// Returns VRRP/HSRP group configuration and election state (Tier 1 when `nodes` is non-empty).
        vrrp_hsrp_properties / vrrp_hsrp_properties_shared => VrrpHsrpPropertiesQuestion;
        tier1_dp_all
        /// Returns directed `IPsec` tunnel overlay edges (Tier 1 when `nodes` is non-empty).
        ipsec_edges / ipsec_edges_shared => IpsecEdgesQuestion;

        tier3_dp_nodes
        /// Returns converged MPLS LFIB entries (SR-MPLS, LDP, RSVP-TE, SR-TE BSID) (Tier 3).
        mpls_lfib / mpls_lfib_shared => crate::MplsLfibQuestion;
        tier3_dp_nodes
        /// Returns pre-computed RFC 9855 TI-LFA backup paths and loop-freedom verification results (Tier 3).
        ti_lfa_backups / ti_lfa_backups_shared => crate::TiLfaBackupsQuestion;
        tier3_dp_nodes
        /// Returns resolved RSVP-TE tunnels, SR-TE policies, and ODN tunnels (Tier 3).
        mpls_te_tunnels / mpls_te_tunnels_shared => crate::MplsTeTunnelsQuestion;
        tier3_dp_nodes
        /// Returns converged `SRv6` Local SID Table (`MySID`) entries (Tier 3).
        srv6_sid_table / srv6_sid_table_shared => crate::Srv6SidTableQuestion;
        tier3_dp_nodes
        /// Returns resolved `SRv6` SR-TE policies and compressed `uSID` carriers (Tier 3).
        srv6_te_policies / srv6_te_policies_shared => crate::Srv6TePoliciesQuestion;
        tier3_dp_nodes
        /// Returns pre-computed RFC 9855 `SRv6` TI-LFA backup paths and loop-freedom verification (Tier 3).
        srv6_ti_lfa_backups / srv6_ti_lfa_backups_shared => crate::Srv6TiLfaBackupsQuestion;
        tier3_dp_nodes
        /// Returns configured PBR / FBF policies with live tracked next-hop and reachability status (Tier 3).
        pbr_policies / pbr_policies_shared => crate::PbrPoliciesQuestion;

        tier3_dp_unit
        /// Executes `find_resiliency_issues` (Tier 3).
        find_resiliency_issues / find_resiliency_issues_shared => ResiliencyScannerQuestion, Vec<ResiliencyIssue>;
        tier3_dp_unit
        /// Returns established EIGRP neighbor adjacencies (Tier 3).
        eigrp_edges / eigrp_edges_shared => EigrpEdgesQuestion, AnswerTable;
        tier3_dp_unit
        /// Returns directed VXLAN overlay edges (Tier 3).
        vxlan_edges / vxlan_edges_shared => VxlanEdgesQuestion, AnswerTable;

        tier3_dp_res
        /// Executes `detect_loops` (Tier 3).
        detect_loops / detect_loops_shared => DetectLoopsQuestion;
        tier3_dp_res
        /// Executes `multipath_consistency` (Tier 3).
        multipath_consistency / multipath_consistency_shared => MultipathConsistencyQuestion;

        tier3_snap_unit
        /// Executes `control_plane_security` (Tier 3).
        control_plane_security / control_plane_security_shared => ControlPlaneSecurityQuestion, Vec<ControlPlaneSecurityFinding>;
        tier3_snap_unit
        /// Executes `site_symmetry` (Tier 3).
        site_symmetry / site_symmetry_shared => SiteSymmetryQuestion, SiteSymmetryReport;
        tier3_snap_unit
        /// Detects devices whose global configuration properties deviate from fleet majority (Tier 3).
        outliers / outliers_shared => OutliersQuestion, AnswerTable;

        multicast_dp
        /// Audits multicast RPF failures, unicast-vs-PIM blackholes, and BIER anomalies.
        multicast_rpf_audit / multicast_rpf_audit_shared => crate::MulticastRpfAuditQuestion;
        multicast_dp
        /// Audits elected RP mappings, BSR/Auto-RP/Static conflicts, and MSDP SA counts.
        multicast_rp_status / multicast_rp_status_shared => crate::MulticastRpStatusQuestion;
        multicast_dp
        /// Audits BGP NG-MVPN (`SAFI 5`) PMSI tunnel bindings (`I-PMSI` / `S-PMSI`) and leaf PEs.
        mvpn_pmsi_status / mvpn_pmsi_status_shared => crate::MvpnPmsiStatusQuestion;
        multicast_dp
        /// Compares EVPN Type-3 `IMET` flood VTEPs against Type-6 `SMET` selective VTEPs.
        evpn_multicast_smet / evpn_multicast_smet_shared => crate::EvpnMulticastSmetQuestion;
    }
}
