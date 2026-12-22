#[allow(clippy::wildcard_imports)]
use super::*;

impl LazySnapshot {
    // ---------------------------------------------------------------------
    // Internal Lock-Free / Interior-Mutable 4-Tier Planners & Hydration
    // ---------------------------------------------------------------------

    pub(super) fn read_state(&self) -> std::sync::RwLockReadGuard<'_, LazySnapshotState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, LazySnapshotState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn clear_scoped_contexts(&self) {
        self.scoped_contexts.clear();
        self.built_dataplane_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub(super) fn count_resident_hydrated(
        &self,
        st: &LazySnapshotState,
        check_evictions: bool,
    ) -> usize {
        if !check_evictions {
            return st.hydrated_modes.len();
        }
        let mut count = 0_usize;
        for name in st.hydrated_modes.keys() {
            if let Some(hash) = st.get_hash(name)
                && (self
                    .cache
                    .get_ephemeral(&DeviceCacheKey::new(name, hash))
                    .is_some()
                    || self
                        .cache
                        .get_ephemeral(&DeviceCacheKey::new(name, active_only_hash(hash)))
                        .is_some())
            {
                count += 1;
            }
        }
        count
    }

    pub(super) fn prepare_tier3_dataplane_shared(&self) -> Result<Arc<Dataplane>, QuestionError> {
        self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
        let (key, ctx) = self.materialize_ctx()?;
        Ok(self.dataplane_for_ctx(key, &ctx))
    }

    pub(super) fn materialize_ctx(
        &self,
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        self.ensure_aux_files_loaded()?;
        let all_names = self.device_names();
        self.build_scoped_ctx(&all_names, self.default_lowering_mode)
    }

    pub(super) fn prepare_node_local_ctx(
        &self,
        nodes: &[String],
        need_dormant: bool,
    ) -> Result<Arc<ScopedExecutionContext>, QuestionError> {
        let (_, ctx) = self.prepare_node_local_keyed(nodes, need_dormant)?;
        Ok(ctx)
    }

    pub(super) fn prepare_node_local_keyed(
        &self,
        nodes: &[String],
        need_dormant: bool,
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        let mode = if need_dormant {
            LoweringMode::Full
        } else {
            self.default_lowering_mode
        };
        if nodes.is_empty() {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            let all_names = self.device_names();
            return self.build_scoped_ctx(&all_names, mode);
        }
        self.stats.tier0_queries.fetch_add(1, Ordering::Relaxed);
        let present = self.filter_existing_nodes(nodes);
        self.build_scoped_ctx(&present, mode)
    }

    pub(super) fn prepare_neighborhood_keyed(
        &self,
        nodes: &[String],
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        if nodes.is_empty() {
            self.stats.tier3_queries.fetch_add(1, Ordering::Relaxed);
            return self.materialize_ctx();
        }
        self.stats.tier1_queries.fetch_add(1, Ordering::Relaxed);
        self.ensure_aux_files_loaded()?;
        let skel = self.ensure_skeleton();

        let targets = self.filter_existing_nodes(nodes);
        let neighbors = skel.expand_neighborhood_uncapped(&targets, 1);
        let present = self.filter_existing_nodes(&neighbors);
        self.build_scoped_ctx(&present, self.default_lowering_mode)
    }

    pub(super) fn expand_cone_shared(
        &self,
        src_seeds: &[String],
        dst_seeds: &[String],
        target_ips: &[IpAddr],
        target_prefixes: &[IpPrefix],
    ) -> Result<Vec<String>, QuestionError> {
        self.ensure_aux_files_loaded()?;
        let skel = self.ensure_skeleton();
        let mut combined_dst: Vec<String> = dst_seeds.to_vec();
        for &pfx in target_prefixes {
            combined_dst.extend(skel.resolve_prefix_devices(pfx));
        }
        let cone = skel.expand_transit_cone(src_seeds, &combined_dst, target_ips);
        Ok(self.filter_existing_nodes(&cone))
    }

    pub(super) fn prepare_flow_cone_keyed(
        &self,
        src_seeds: &[String],
        dst_seeds: &[String],
        target_ips: &[IpAddr],
        target_prefixes: &[IpPrefix],
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        self.stats.tier2_queries.fetch_add(1, Ordering::Relaxed);
        let cone = self.expand_cone_shared(src_seeds, dst_seeds, target_ips, target_prefixes)?;
        if cone.is_empty() {
            return self.materialize_ctx();
        }
        self.build_scoped_ctx(&cone, self.default_lowering_mode)
    }

    pub(super) fn filter_existing_nodes(&self, nodes: &[String]) -> Vec<String> {
        let st = self.read_state();
        nodes
            .iter()
            .filter(|n| st.contains_device(n.as_str()))
            .cloned()
            .collect()
    }

    pub(super) fn hydrate_device_arc(
        &self,
        name: &str,
        required_mode: LoweringMode,
    ) -> Result<Arc<NeutralDeviceConfig>, QuestionError> {
        let (source, full_hash, prev_mode) = {
            let st = self.read_state();
            let src = st.get_source(name).cloned().ok_or_else(|| {
                QuestionError::InvalidParameter(format!("unknown device: {name}"))
            })?;
            let hash = st
                .get_hash(name)
                .unwrap_or_else(|| compute_source_hash(&src));
            let mode = st.hydrated_modes.get(name).copied();
            (src, hash, mode)
        };

        // A Full-mode cached entry satisfies both ActiveOnly and Full requests.
        let full_key = DeviceCacheKey::new(name, full_hash);
        if let Some(hit) = self.cache.get(&full_key) {
            if prev_mode != Some(LoweringMode::Full) {
                self.write_state()
                    .hydrated_modes
                    .insert(name.to_string(), LoweringMode::Full);
            }
            return Ok(hit);
        }

        let target_key = if required_mode == LoweringMode::Full {
            full_key
        } else {
            let active_key = DeviceCacheKey::new(name, active_only_hash(full_hash));
            if let Some(hit) = self.cache.get(&active_key) {
                if prev_mode.is_none() {
                    self.write_state()
                        .hydrated_modes
                        .insert(name.to_string(), LoweringMode::ActiveOnly);
                }
                return Ok(hit);
            }
            active_key
        };

        let opts = LoweringOptions {
            mode: required_mode,
            retain_provenance: false,
            retain_residual: true,
        };
        let canon_root = self.canon_root.as_deref();
        let loaded_fresh = AtomicBool::new(false);

        let dev = self
            .singleflight
            .get_or_load(&self.cache, target_key, false, || {
                let hydrated = hydrate_device_source_arc(&source, canon_root, opts)
                    .map_err(|err| err.to_string())?;
                loaded_fresh.store(true, Ordering::Relaxed);
                Ok(hydrated)
            })
            .map_err(QuestionError::InvalidParameter)?;

        if loaded_fresh.load(Ordering::Relaxed) {
            self.stats.blobs_read.fetch_add(1, Ordering::Relaxed);
            if required_mode == LoweringMode::Full && prev_mode == Some(LoweringMode::ActiveOnly) {
                self.stats.full_rehydrations.fetch_add(1, Ordering::Relaxed);
            }
            self.write_state()
                .hydrated_modes
                .insert(name.to_string(), required_mode);
        }

        Ok(dev)
    }

    pub(super) fn build_scoped_ctx(
        &self,
        names: &[String],
        required_mode: LoweringMode,
    ) -> Result<([u8; 32], Arc<ScopedExecutionContext>), QuestionError> {
        let mut hydrated = Vec::with_capacity(names.len());
        let mut key_parts: Vec<(String, [u8; 32])> = Vec::with_capacity(names.len() + 1);

        for name in names {
            let dev = self.hydrate_device_arc(name, required_mode)?;
            let base_hash = self.read_state().get_hash(name).unwrap_or([0u8; 32]);
            let eff_hash = if required_mode == LoweringMode::Full {
                base_hash
            } else {
                active_only_hash(base_hash)
            };
            key_parts.push((name.clone(), eff_hash));
            hydrated.push((name.clone(), dev));
        }

        let (aux_version, layer1, facts) = {
            let st = self.read_state();
            (st.aux_version, st.layer1_topology.clone(), st.facts.clone())
        };
        if aux_version > 0 || layer1.is_some() || facts.is_some() {
            let aux_hash = blake3_hash(&aux_version.to_le_bytes());
            key_parts.push(("__aux_version__".to_string(), aux_hash));
        }

        let key_refs: Vec<(&str, [u8; 32])> =
            key_parts.iter().map(|(n, h)| (n.as_str(), *h)).collect();
        let cone_key = cone_cache_key(&key_refs);

        let ctx = self.scoped_contexts.get_or_insert_with(cone_key, || {
            let mut snap = NetworkSnapshot::new();
            let devices: Vec<(String, NeutralDeviceConfig)> = hydrated
                .into_iter()
                .map(|(n, arc_dev)| (n, arc_dev.as_ref().clone()))
                .collect();
            snap.insert_devices(devices);
            if let Some(l1) = layer1 {
                snap = snap.with_layer1(l1);
            }
            if let Some(f) = facts {
                snap.apply_fact_bundle(&f);
            }
            Arc::new(ScopedExecutionContext::new(Arc::new(snap)))
        });

        Ok((cone_key, ctx))
    }

    pub(super) fn dataplane_for_ctx(
        &self,
        cone_key: [u8; 32],
        ctx: &Arc<ScopedExecutionContext>,
    ) -> Arc<Dataplane> {
        let dp = Arc::clone(ctx.dataplane());
        let inserted = self
            .built_dataplane_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(cone_key);
        if inserted {
            self.stats.dataplane_builds.fetch_add(1, Ordering::Relaxed);
        }
        dp
    }

    pub(super) fn ensure_aux_files_loaded(&self) -> Result<(), QuestionError> {
        let (need_l1, need_facts) = {
            let st = self.read_state();
            (
                st.layer1_topology.is_none() && self.layer1_path.is_some(),
                st.facts.is_none() && self.facts_path.is_some(),
            )
        };
        if !need_l1 && !need_facts {
            return Ok(());
        }
        let loaded_l1: Option<Layer1Topology> = if need_l1 {
            load_json_file(self.layer1_path.as_ref())?
        } else {
            None
        };
        let loaded_facts: Option<OperationalFactBundle> = if need_facts {
            load_json_file(self.facts_path.as_ref())?
        } else {
            None
        };
        let mut st = self.write_state();
        let mut changed = false;
        if let Some(l1) = loaded_l1
            && st.layer1_topology.is_none()
        {
            st.layer1_topology = Some(l1);
            st.skeleton = None;
            changed = true;
        }
        if let Some(f) = loaded_facts
            && st.facts.is_none()
        {
            st.facts = Some(f);
            changed = true;
        }
        if changed {
            st.aux_version = st.aux_version.saturating_add(1);
            drop(st);
            self.clear_scoped_contexts();
        }
        Ok(())
    }

    pub(super) fn ensure_skeleton(&self) -> Arc<FleetRoutingSkeleton> {
        if let Some(existing) = self.read_state().skeleton.as_ref().map(Arc::clone) {
            return existing;
        }

        let (merged_sources, layer1) = {
            let st = self.read_state();
            (st.merged_sources_map(), st.layer1_topology.clone())
        };
        let prelowered: BTreeMap<String, NeutralConfig> = BTreeMap::new();
        let built = Arc::new(FleetRoutingSkeleton::build(
            &merged_sources,
            &prelowered,
            &[],
            layer1.as_ref(),
        ));
        let scanned_count = merged_sources.len();

        let mut st = self.write_state();
        if let Some(existing) = st.skeleton.as_ref() {
            return Arc::clone(existing);
        }
        st.skeleton = Some(Arc::clone(&built));
        self.stats
            .ip_index_scans
            .fetch_add(scanned_count, Ordering::Relaxed);
        built
    }
}

pub(super) fn derive_fork_skeleton(
    base_skeleton: Option<&Arc<FleetRoutingSkeleton>>,
    updated_device_skels: &[(String, DeviceRoutingSkeleton)],
    base_sources: &BTreeMap<String, LazyDeviceSource>,
    override_sources: &BTreeMap<String, LazyDeviceSource>,
    layer1: Option<&Layer1Topology>,
) -> Option<Arc<FleetRoutingSkeleton>> {
    let base_skel = base_skeleton?;
    if updated_device_skels.is_empty() {
        return Some(Arc::clone(base_skel));
    }

    let any_changed = updated_device_skels
        .iter()
        .any(|(name, new_skel)| base_skel.devices.get(name) != Some(new_skel));
    if !any_changed {
        return Some(Arc::clone(base_skel));
    }

    let mut devices = base_skel.devices.clone();
    for (name, new_skel) in updated_device_skels {
        devices.insert(name.clone(), new_skel.clone());
    }
    let mut sites = BTreeMap::new();
    for (name, src) in base_sources {
        sites.insert(name.clone(), src.site.clone());
    }
    for (name, src) in override_sources {
        sites.insert(name.clone(), src.site.clone());
    }
    Some(Arc::new(FleetRoutingSkeleton::assemble(
        devices, &sites, layer1,
    )))
}

pub(super) fn compute_source_hash(source: &LazyDeviceSource) -> [u8; 32] {
    match &source.kind {
        DetectedSourceKind::InlineCli { text, .. } => blake3_hash(text.as_bytes()),
        DetectedSourceKind::PreLowered(_) => {
            let id = NEXT_PRELOWERED_HASH_ID.fetch_add(1, Ordering::Relaxed);
            let mut h = Blake3Hasher::new();
            h.update(b"prelowered:");
            h.update(source.device_name.as_bytes());
            h.update(&id.to_le_bytes());
            h.finalize()
        }
        DetectedSourceKind::CoreCli(_)
        | DetectedSourceKind::StandaloneCli(_)
        | DetectedSourceKind::StructuredJson => {
            let mut h = Blake3Hasher::new();
            h.update(b"file:");
            h.update(source.rel_path.as_bytes());
            h.update(&source.byte_len.to_le_bytes());
            h.update(&source.mtime_secs.to_le_bytes());
            h.update(&source.mtime_nanos.to_le_bytes());
            h.finalize()
        }
    }
}

pub(super) fn active_only_hash(full_hash: [u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 33];
    buf[..32].copy_from_slice(&full_hash);
    buf[32] = 1;
    blake3_hash(&buf)
}

pub(super) fn sniff_explicit_file(path: &Path) -> (DetectedSourceKind, u64, u64, u32) {
    let (byte_len, mtime_secs, mtime_nanos) = fs::metadata(path).map_or((0, 0, 0), |meta| {
        let len = meta.len();
        let (secs, nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        (len, secs, nanos)
    });

    let mut sample_buf = vec![0u8; SNIFF_BYTES];
    let sample_text = fs::File::open(path)
        .and_then(|mut f| f.read(&mut sample_buf))
        .ok()
        .map_or_default(|n| String::from_utf8_lossy(&sample_buf[..n]).into_owned());

    let kind = classify_source_from_sniff(path, &sample_text)
        .unwrap_or(DetectedSourceKind::CoreCli(Platform::Generic));
    (kind, byte_len, mtime_secs, mtime_nanos)
}

pub(super) fn read_lazy_file_text(
    source: &LazyDeviceSource,
    canon_root: Option<&Path>,
) -> Result<String, QuestionError> {
    let path = source.path.as_deref().ok_or_else(|| {
        QuestionError::InvalidParameter(format!(
            "file-backed device '{}' has no path",
            source.device_name
        ))
    })?;
    let res: Result<String, SandboxError> = if let Some(root) = canon_root {
        read_sandboxed_file_to_string(root, path, MAX_CONFIG_FILE_BYTES)
    } else {
        crate::sandbox::check_file_size_limit(path, MAX_CONFIG_FILE_BYTES)?;
        fs::read_to_string(path)
            .map_err(|err| SandboxError::Io(format!("failed to read {}: {err}", path.display())))
    };
    res.map_err(|err| QuestionError::InvalidParameter(err.to_string()))
}

pub(super) fn load_json_file<T: serde::de::DeserializeOwned>(
    path: Option<&PathBuf>,
) -> Result<Option<T>, QuestionError> {
    let Some(p) = path else {
        return Ok(None);
    };
    let text = fs::read_to_string(p).map_err(|err| {
        QuestionError::InvalidParameter(format!("failed to read {}: {err}", p.display()))
    })?;
    let parsed = serde_json::from_str(&text).map_err(|err| {
        QuestionError::InvalidParameter(format!("failed to parse {}: {err}", p.display()))
    })?;
    Ok(Some(parsed))
}

pub(super) fn header_constraint_seeds(headers: &HeaderConstraint) -> (Vec<IpAddr>, Vec<IpPrefix>) {
    let mut ips = Vec::new();
    let mut prefixes = Vec::new();
    for prefix in headers.src_prefixes.iter().chain(&headers.dst_prefixes) {
        match prefix {
            HsIpPrefix::V4(v4) => {
                ips.push(IpAddr::V4(v4.addr()));
                if let Ok(ir_v4) = Ipv4Prefix::new(v4.addr(), v4.prefix_len()) {
                    prefixes.push(IpPrefix::V4(ir_v4));
                }
            }
            HsIpPrefix::V6(v6) => {
                ips.push(IpAddr::V6(v6.addr()));
                if let Ok(ir_v6) = Ipv6Prefix::new(v6.addr(), v6.prefix_len()) {
                    prefixes.push(IpPrefix::V6(ir_v6));
                }
            }
        }
    }
    (ips, prefixes)
}

pub(super) const fn start_location_node(start: &StartLocation) -> &str {
    match start {
        StartLocation::NodeVrf { node, .. } | StartLocation::Interface { node, .. } => {
            node.as_str()
        }
    }
}

pub(super) fn expand_route_protocols(
    raw: &str,
    out: &mut Vec<RouteProtocol>,
) -> Result<(), QuestionError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "connected" => out.push(RouteProtocol::Connected),
        "static" => out.push(RouteProtocol::Static),
        "ospf" => out.extend([
            RouteProtocol::Ospf,
            RouteProtocol::OspfInterArea,
            RouteProtocol::OspfE1,
            RouteProtocol::OspfE2,
        ]),
        "isis" | "is-is" => out.extend([RouteProtocol::IsisL1, RouteProtocol::IsisL2]),
        "eigrp" => out.extend([RouteProtocol::EigrpInternal, RouteProtocol::EigrpExternal]),
        "rip" => out.push(RouteProtocol::Rip),
        "bgp" => out.extend([RouteProtocol::Ebgp, RouteProtocol::Ibgp]),
        "ebgp" => out.push(RouteProtocol::Ebgp),
        "ibgp" => out.push(RouteProtocol::Ibgp),
        "evpn" | "evpn_type5" => out.push(RouteProtocol::EvpnType5),
        other => {
            return Err(QuestionError::InvalidParameter(format!(
                "unknown route protocol '{other}'"
            )));
        }
    }
    Ok(())
}

pub(super) fn find_optional_json(dir: &Path, filename: &str) -> Option<PathBuf> {
    let direct = dir.join(filename);
    if direct.is_file() {
        return Some(direct);
    }
    let batfish_subdir = dir.join("batfish").join(filename);
    if batfish_subdir.is_file() {
        return Some(batfish_subdir);
    }
    None
}

/// Fast platform heuristic delegating to the unified detector in `hier_config_codecs`.
#[must_use]
pub fn detect_platform_from_text(text: &str) -> Platform {
    hier_config_codecs::detect_platform_from_text(text)
}

pub(super) fn collect_audit_seeds(
    suite: &NetworkAuditSuite,
    initial_nodes: &[String],
    include_regression_flows: bool,
) -> (Vec<String>, Vec<IpAddr>, Vec<IpPrefix>, bool) {
    let mut seed_nodes: Vec<String> = initial_nodes.to_vec();
    let mut seed_ips: Vec<IpAddr> = Vec::new();
    let mut seed_prefixes: Vec<IpPrefix> = Vec::new();
    let mut needs_fleet = false;

    let push_endpoint = |ep: &EndpointSelector,
                         nodes: &mut Vec<String>,
                         ips: &mut Vec<IpAddr>,
                         prefixes: &mut Vec<IpPrefix>| match ep {
        EndpointSelector::Device(n)
        | EndpointSelector::DeviceVrf(n, _)
        | EndpointSelector::Interface(n, _) => nodes.push(n.clone()),
        EndpointSelector::Network(pfx @ IpPrefix::V4(v4)) => {
            ips.push(IpAddr::V4(v4.network()));
            prefixes.push(*pfx);
        }
        EndpointSelector::Network(pfx @ IpPrefix::V6(v6)) => {
            ips.push(IpAddr::V6(v6.network()));
            prefixes.push(*pfx);
        }
    };

    for assertion in suite.assertion_refs() {
        match assertion {
            NetworkAssertion::BgpAdjacency {
                device_a, device_b, ..
            }
            | NetworkAssertion::OspfAdjacency {
                device_a, device_b, ..
            }
            | NetworkAssertion::IsisAdjacency {
                device_a, device_b, ..
            }
            | NetworkAssertion::L3Adjacency { device_a, device_b }
            | NetworkAssertion::NoProtocolAdjacency {
                device_a, device_b, ..
            } => {
                seed_nodes.push(device_a.clone());
                seed_nodes.push(device_b.clone());
            }
            NetworkAssertion::NetworkCanReach { src, dst, .. }
            | NetworkAssertion::NetworkCannotReach { src, dst, .. }
            | NetworkAssertion::MultipathConsistency { src, dst, .. } => {
                push_endpoint(src, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
                push_endpoint(dst, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
            }
            NetworkAssertion::NoConnectivityRegression { protected_flows }
                if include_regression_flows =>
            {
                for (src, dst, _) in protected_flows {
                    push_endpoint(src, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
                    push_endpoint(dst, &mut seed_nodes, &mut seed_ips, &mut seed_prefixes);
                }
            }
            _ => {
                needs_fleet = true;
            }
        }
    }

    (seed_nodes, seed_ips, seed_prefixes, needs_fleet)
}

pub(super) type SidecarHydrationTuple = (
    BTreeMap<String, LazyDeviceSource>,
    BTreeMap<String, [u8; 32]>,
    FleetRoutingSkeleton,
    Option<[u8; 20]>,
    usize,
);

pub(super) fn is_sidecar_or_metadata_rel_path(rel: &str) -> bool {
    let fname = Path::new(rel)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(rel);
    matches!(
        fname,
        ".hier_index"
            | "inventory.json"
            | "layer1_topology.json"
            | "facts.json"
            | "topology.json"
            | "isp_configuration.json"
    ) || fname.starts_with(".hier_index.tmp.")
        || fname.starts_with('.')
}

pub(super) fn scan_single_source_skeleton(src: &LazyDeviceSource) -> DeviceRoutingSkeleton {
    match &src.kind {
        DetectedSourceKind::InlineCli { text, .. } => scan_config_text_skeleton(text),
        DetectedSourceKind::PreLowered(dev) => skeleton_from_neutral(&dev.neutral),
        DetectedSourceKind::CoreCli(_)
        | DetectedSourceKind::StandaloneCli(_)
        | DetectedSourceKind::StructuredJson => {
            if let Some(p) = src.path.as_deref()
                && let Ok(text) = fs::read_to_string(p)
            {
                return scan_config_text_skeleton(&text);
            }
            DeviceRoutingSkeleton::default()
        }
    }
}

/// Attempts to hydrate the full device catalog and [`FleetRoutingSkeleton`]
/// directly from a validated [`HierIndexSidecar`] with zero config file reads
/// when clean, or `O(k)` reads when only `k` files changed.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn try_hydrate_catalog_from_sidecar(
    canon_root: &Path,
    sidecar: &HierIndexSidecar,
    inventory: Option<&InventorySpec>,
) -> Option<SidecarHydrationTuple> {
    let mut sources = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    let mut skel_devices = BTreeMap::new();
    let mut sites = BTreeMap::new();
    let mut rel_to_name = BTreeMap::new();

    for rec in &sidecar.devices {
        let src = rec.to_lazy_source(canon_root);
        rel_to_name.insert(rec.rel_path.clone(), rec.device_name.clone());
        sites.insert(rec.device_name.clone(), rec.site.clone());
        skel_devices.insert(rec.device_name.clone(), rec.skeleton.clone());
        hashes.insert(rec.device_name.clone(), rec.raw_blake3);
        sources.insert(rec.device_name.clone(), src);
    }

    // 1. Git fast path: if HEAD matches and working tree is clean, zero stat() or open() calls!
    if sidecar.git_head_oid != [0_u8; 20]
        && let Some(delta) = git_changed_paths_since(canon_root, sidecar.git_head_oid)
    {
        if delta.clean_unchanged {
            let fleet = FleetRoutingSkeleton::assemble(skel_devices, &sites, None);
            return Some((sources, hashes, fleet, Some(delta.head_oid), 0));
        }

        let mut delta_count = 0_usize;
        for rel in &delta.changed_rel_paths {
            if is_sidecar_or_metadata_rel_path(rel) {
                continue;
            }
            if crate::sandbox::validate_relative_path(Path::new(rel)).is_err() {
                continue;
            }
            let abs = canon_root.join(rel);
            if !abs.is_file() {
                if let Some(old_name) = rel_to_name.get(rel) {
                    sources.remove(old_name);
                    hashes.remove(old_name);
                    skel_devices.remove(old_name);
                    sites.remove(old_name);
                    delta_count += 1;
                }
                continue;
            }
            let raw_hash = blake3_file(&abs).ok()?;
            let (kind, byte_len, mtime_secs, mtime_nanos) = sniff_explicit_file(&abs);
            if let Some(old_name) = rel_to_name.get(rel) {
                if hashes.get(old_name) == Some(&raw_hash) {
                    if let Some(existing) = sources.get_mut(old_name) {
                        existing.byte_len = byte_len;
                        existing.mtime_secs = mtime_secs;
                        existing.mtime_nanos = mtime_nanos;
                    }
                    continue;
                }
                let mut updated = sources.get(old_name)?.clone();
                if !updated.inventory_pinned {
                    updated.kind = kind;
                }
                updated.path = Some(abs);
                updated.byte_len = byte_len;
                updated.mtime_secs = mtime_secs;
                updated.mtime_nanos = mtime_nanos;
                skel_devices.insert(old_name.clone(), scan_single_source_skeleton(&updated));
                sources.insert(old_name.clone(), updated);
                hashes.insert(old_name.clone(), raw_hash);
            } else {
                let stem = abs.file_stem().and_then(|s| s.to_str())?;
                let dev_name = if sources.contains_key(stem) {
                    rel.replace('/', "_")
                } else {
                    stem.to_string()
                };
                let (resolved_kind, site, role, pinned) =
                    if let Some(m) = inventory.and_then(|i| i.resolve(&dev_name)) {
                        (
                            DetectedSourceKind::CoreCli(m.platform),
                            m.site.unwrap_or_else(|| "default".to_string()),
                            m.role.unwrap_or_else(|| "unknown".to_string()),
                            true,
                        )
                    } else {
                        (kind, "default".to_string(), "unknown".to_string(), false)
                    };
                let new_src = LazyDeviceSource {
                    device_name: dev_name.clone(),
                    rel_path: rel.clone(),
                    path: Some(abs),
                    kind: resolved_kind,
                    site: site.clone(),
                    role,
                    inventory_pinned: pinned,
                    byte_len,
                    mtime_secs,
                    mtime_nanos,
                };
                skel_devices.insert(dev_name.clone(), scan_single_source_skeleton(&new_src));
                sites.insert(dev_name.clone(), site);
                sources.insert(dev_name.clone(), new_src);
                hashes.insert(dev_name, raw_hash);
            }
            delta_count += 1;
        }
        let fleet = FleetRoutingSkeleton::assemble(skel_devices, &sites, None);
        return Some((sources, hashes, fleet, Some(delta.head_oid), delta_count));
    }

    // 2. Non-Git metadata-only stat() validation (zero config file open()/read() when unchanged).
    let mut all_match = true;
    for rec in &sidecar.devices {
        let abs = canon_root.join(&rec.rel_path);
        let Ok(meta) = fs::metadata(&abs) else {
            all_match = false;
            break;
        };
        let (secs, nanos) = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
        if meta.len() != rec.byte_len || secs != rec.mtime_secs || nanos != rec.mtime_nanos {
            all_match = false;
            break;
        }
    }
    if all_match {
        let head = git_head_oid(canon_root);
        let fleet = FleetRoutingSkeleton::assemble(skel_devices, &sites, None);
        return Some((sources, hashes, fleet, head, 0));
    }

    None
}

#[cfg(test)]
mod sidecar_and_git_tests {
    #[allow(clippy::wildcard_imports)]
    use super::*;
    use std::process::Command;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let dir = std::env::temp_dir().join(format!(
                "{prefix}_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_git(dir: &Path, args: &[&str]) -> bool {
        Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn warm_sidecar_load_sets_flag_and_corrupt_sidecar_records_warning() {
        let tmp = TempDirGuard::new("hier_lazy_sidecar");
        for i in 0..5 {
            fs::write(
                tmp.path().join(format!("r{i}.cfg")),
                format!("hostname r{i}\ninterface Ethernet1\n ip address 10.0.{i}.1/30\n"),
            )
            .expect("write cfg");
        }

        // Default ReadOnly never writes .hier_index into the repo.
        let ro = LazySnapshot::from_dir(tmp.path()).expect("open ro");
        assert!(!tmp.path().join(DEFAULT_INDEX_FILENAME).exists());
        assert!(!ro.stats().index_loaded_from_sidecar);

        // Explicit write_index_sidecar creates .hier_index atomically.
        let idx_path = tmp.path().join(DEFAULT_INDEX_FILENAME);
        ro.write_index_sidecar(&idx_path).expect("write sidecar");
        assert!(idx_path.is_file());

        // Warm load reads directly from .hier_index with zero skeleton scans!
        let warm = LazySnapshot::from_dir(tmp.path()).expect("open warm");
        assert!(warm.stats().index_loaded_from_sidecar);
        assert_eq!(warm.stats().ip_index_scans, 0);
        assert_eq!(warm.device_names().len(), 5);
        assert!(warm.index_warnings().is_empty());

        // Corrupt the sidecar -> records structured IndexWarning and auto-recovers cleanly.
        fs::write(&idx_path, b"HCIDX001truncated_corrupt_payload").expect("corrupt");
        let recovered = LazySnapshot::from_dir(tmp.path()).expect("recover");
        assert!(!recovered.stats().index_loaded_from_sidecar);
        assert_eq!(recovered.device_names().len(), 5);
        assert_eq!(recovered.index_warnings().len(), 1);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn git_diff_tree_incremental_reload_evicts_only_changed_devices() {
        let tmp = TempDirGuard::new("hier_lazy_git_reload");
        if !run_git(tmp.path(), &["init"]) {
            return; // git unavailable in environment
        }
        let _ = run_git(tmp.path(), &["config", "user.email", "test@example.com"]);
        let _ = run_git(tmp.path(), &["config", "user.name", "Test"]);

        for i in 0..6 {
            fs::write(
                tmp.path().join(format!("r{i}.cfg")),
                format!("hostname r{i}\ninterface Ethernet1\n ip address 10.1.{i}.1/30\n"),
            )
            .expect("write cfg");
        }
        assert!(run_git(tmp.path(), &["add", "."]));
        assert!(run_git(tmp.path(), &["commit", "-m", "initial"]));

        // Open in ReadOnly mode (never writes into repo).
        let snap = LazySnapshot::from_dir(tmp.path()).expect("open git repo");
        for i in 0..6 {
            let _ = snap
                .hydrate_single_device(&format!("r{i}"))
                .expect("hydrate");
        }
        assert_eq!(snap.stats().hydrated_devices, 6);

        // Clean reload does zero work and evicts nothing.
        let clean = snap.reload().expect("clean reload");
        assert_eq!(clean.modified, 0);
        assert_eq!(clean.unchanged, 6);
        for i in 0..6 {
            assert!(snap.is_hydrated(&format!("r{i}")));
        }

        // Modify 2 files (1 committed, 1 uncommitted) and reload.
        fs::write(
            tmp.path().join("r1.cfg"),
            "hostname r1\ninterface Ethernet1\n ip address 10.1.1.1/30\n description committed-edit\n",
        )
        .expect("edit r1");
        assert!(run_git(tmp.path(), &["add", "r1.cfg"]));
        assert!(run_git(tmp.path(), &["commit", "-m", "edit r1"]));

        fs::write(
            tmp.path().join("r4.cfg"),
            "hostname r4\ninterface Ethernet1\n ip address 10.1.4.1/30\n description dirty-edit\n",
        )
        .expect("edit r4");

        let delta = snap.reload().expect("delta reload");
        assert_eq!(delta.modified, 2);
        assert_eq!(delta.added, 0);
        assert_eq!(delta.removed, 0);
        assert_eq!(delta.unchanged, 4);

        // Only r1 and r4 were evicted; the other 4 remain hydrated!
        assert!(!snap.is_hydrated("r1"));
        assert!(!snap.is_hydrated("r4"));
        for unchanged in ["r0", "r2", "r3", "r5"] {
            assert!(
                snap.is_hydrated(unchanged),
                "{unchanged} should stay cached"
            );
        }
        // ReadOnly never wrote .hier_index into the repo!
        assert!(!tmp.path().join(DEFAULT_INDEX_FILENAME).exists());
    }
}
