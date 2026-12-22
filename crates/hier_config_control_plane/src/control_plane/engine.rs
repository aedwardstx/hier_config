use super::{
    Arc, AtomicUsize, BTreeMap, BTreeSet, BgpPrecomputedContext, CompactEvpnTables, CompactNextHop,
    ControlPlaneFilters, ControlPlaneOutput, CrossVrfRouteProvenance, DataplaneReport, DenseBitSet,
    DirectVrfRib, EigrpAdjacency, EigrpTables, FxHashMap, FxHashSet, IpAddr, IsisAdjacency,
    IsisTables, NetworkSnapshot, NeutralConfig, NodeVrfKey, Ordering, OspfContext, OspfState,
    Ospfv3Tables, PackedBgpTable, PackedBgpTableMap, PackedRibEntry, PackedRibMap, PackedVrfRib,
    RIB_STREAM_BATCH, RipTables, RouteArena, SharedRibCache, SynthesizedTopology, TrackEvaluator,
    TrackKind, VrfRib, append_eigrp_rib_routes, append_evpn_type5_rib_routes_with_filters,
    append_ospfv3_rib_routes, append_rip_rib_routes, build_device_direct_ribs,
    build_initial_device_direct_ribs, collect_dynamic_rib_routes,
    compute_device_ribs_with_dynamic_and_tracks, compute_device_ribs_with_tracks,
    compute_device_vrf_leaks, compute_eigrp_adjacencies, compute_host_ribs,
    compute_isis_adjacencies, compute_ospfv3_adjacencies, compute_rip_peerings,
    deterministic_shuffle, has_ospfv3, has_vrf_leaking, model_has_custom_rib_policy,
    pack_device_direct_vrfs_opt, pack_direct_vrf_rib_opt, precompute_stub_remote_templates,
    record_active_rib_exports_in_bgp_loc, step_bgp_tables_dirty, step_eigrp_tables_dirty,
    step_evpn_tables_dirty, step_isis_tables_dirty, step_ospf_state_in_place_packed,
    step_ospfv3_tables_dirty, step_rip_tables_dirty, try_build_device_stub_template_ribs,
    try_pack_direct_vrf_rib_readonly,
};

#[derive(Default)]
#[allow(dead_code)]
pub(super) struct ActiveProtocolFlags<'a> {
    pub(super) mask: u8,
    pub(super) leaking_devices: BTreeSet<&'a str>,
    pub(super) tracked_route_devices: BTreeSet<&'a str>,
    pub(super) ospf_dynamic_devices: BTreeSet<&'a str>,
    pub(super) isis_devices: BTreeSet<&'a str>,
    pub(super) isis_redist_devices: BTreeSet<&'a str>,
    pub(super) evpn_devices: BTreeSet<&'a str>,
    pub(super) evpn_l3_devices: BTreeSet<&'a str>,
    pub(super) eigrp_devices: BTreeSet<&'a str>,
    pub(super) eigrp_redist_devices: BTreeSet<&'a str>,
    pub(super) rip_devices: BTreeSet<&'a str>,
    pub(super) rip_redist_devices: BTreeSet<&'a str>,
    pub(super) ospfv3_devices: BTreeSet<&'a str>,
    pub(super) ospfv3_redist_devices: BTreeSet<&'a str>,
}

impl<'a> ActiveProtocolFlags<'a> {
    const OSPF: u8 = 1 << 0;
    const ISIS: u8 = 1 << 1;
    const BGP: u8 = 1 << 2;
    const EVPN: u8 = 1 << 3;
    const EIGRP: u8 = 1 << 4;
    const RIP: u8 = 1 << 5;
    const OSPFV3: u8 = 1 << 6;

    pub(super) fn detect(snapshot: &'a NetworkSnapshot) -> Self {
        let mut flags = Self::default();
        if !snapshot.external_bgp_announcements().is_empty() {
            flags.mask |= Self::BGP;
        }
        if has_ospfv3(snapshot) {
            flags.mask |= Self::OSPFV3;
        }
        for (name, d) in snapshot.devices() {
            flags.record_device(name.as_str(), d);
        }
        flags
    }

    pub(super) fn record_device(
        &mut self,
        dev_name: &'a str,
        device: &hier_config_ir::DeviceConfig,
    ) {
        self.record_igp_protocols(dev_name, &device.neutral);
        self.record_bgp_and_overlay_protocols(dev_name, device);
    }

    pub(super) fn record_igp_protocols(&mut self, dev_name: &'a str, model: &NeutralConfig) {
        if !model.routing.ospf_processes.is_empty() {
            self.mask |= Self::OSPF;
            let has_dyn = model.routing.ospf_processes.iter().any(|p| {
                p.redistribute_connected
                    || p.redistribute_static
                    || p.advanced.as_deref().is_some_and(|a| {
                        a.redistribute_policies.values().any(|rp| rp.enabled)
                            || a.redistribute_eigrp.values().any(|rp| rp.enabled)
                            || a.default_information_originate.is_some()
                    })
            });
            if has_dyn {
                self.ospf_dynamic_devices.insert(dev_name);
            }
        }
        if !model.routing.isis_processes.is_empty() {
            self.mask |= Self::ISIS;
            self.isis_devices.insert(dev_name);
            if model
                .routing
                .isis_processes
                .iter()
                .any(|p| p.net_address.is_some() && p.has_redistribution())
            {
                self.isis_redist_devices.insert(dev_name);
            }
        }
        if !model.routing.eigrp_processes.is_empty() {
            self.mask |= Self::EIGRP;
            self.eigrp_devices.insert(dev_name);
            if model.routing.eigrp_processes.iter().any(|p| {
                p.redistribute_connected
                    || p.redistribute_static
                    || p.redistribute_bgp
                    || p.redistribute_ospf
            }) {
                self.eigrp_redist_devices.insert(dev_name);
            }
        }
        if !model.routing.rip_processes.is_empty() {
            self.mask |= Self::RIP;
            self.rip_devices.insert(dev_name);
            if model
                .routing
                .rip_processes
                .iter()
                .any(|p| p.redistribute_connected || p.redistribute_static)
            {
                self.rip_redist_devices.insert(dev_name);
            }
        }
    }

    pub(super) fn record_bgp_and_overlay_protocols(
        &mut self,
        dev_name: &'a str,
        device: &hier_config_ir::DeviceConfig,
    ) {
        let model = &device.neutral;
        if !model.routing.bgp_processes.is_empty() {
            self.mask |= Self::BGP;
        }
        let synth_l3vpn = crate::evpn::has_synthesized_l3vpn(model);
        let has_evpn_t2 = model
            .overlays
            .as_deref()
            .is_some_and(|o| !o.local_evpn_type2_routes.is_empty());
        if !model.vxlan_vnis().is_none_or(BTreeMap::is_empty) || has_evpn_t2 || synth_l3vpn {
            if !model.vxlan_vnis().is_none_or(BTreeMap::is_empty) || synth_l3vpn {
                self.mask |= Self::EVPN;
                if synth_l3vpn
                    || model
                        .vxlan_vnis()
                        .is_some_and(|m| m.values().any(|cfg| cfg.is_l3 && cfg.vrf.is_some()))
                {
                    self.evpn_l3_devices.insert(dev_name);
                }
            }
            self.evpn_devices.insert(dev_name);
        }
        if !model.routing.ospfv3_processes.is_empty()
            || model.interfaces.values().any(|i| i.ospfv3().is_some())
        {
            self.ospfv3_devices.insert(dev_name);
            if model
                .routing
                .ospfv3_processes
                .iter()
                .any(|p| p.redistribute_connected || p.redistribute_static)
            {
                self.ospfv3_redist_devices.insert(dev_name);
            }
        }
        if has_vrf_leaking(device) {
            self.leaking_devices.insert(dev_name);
        }
        if !model.routing.static_routes.is_empty()
            && model
                .routing
                .track_objects
                .values()
                .any(|t| matches!(t.kind, TrackKind::IpRouteReachability { .. }))
        {
            self.tracked_route_devices.insert(dev_name);
        }
    }

    pub(super) const fn has_ospf(&self) -> bool {
        (self.mask & Self::OSPF) != 0
    }

    pub(super) const fn has_isis(&self) -> bool {
        (self.mask & Self::ISIS) != 0
    }

    pub(super) const fn has_bgp(&self) -> bool {
        (self.mask & Self::BGP) != 0
    }

    pub(super) const fn has_evpn(&self) -> bool {
        (self.mask & Self::EVPN) != 0
    }

    pub(super) const fn has_eigrp(&self) -> bool {
        (self.mask & Self::EIGRP) != 0
    }

    pub(super) const fn has_rip(&self) -> bool {
        (self.mask & Self::RIP) != 0
    }

    pub(super) const fn has_ospfv3(&self) -> bool {
        (self.mask & Self::OSPFV3) != 0
    }

    pub(super) fn has_any_dynamic(&self) -> bool {
        self.mask != 0 || !self.leaking_devices.is_empty()
    }
}

pub(super) fn pack_device_vrfs(
    vrfs: &BTreeMap<String, VrfRib>,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
) -> BTreeMap<String, PackedVrfRib> {
    let mut packed_vrfs = BTreeMap::new();
    for (vrf, rib) in vrfs {
        let mut packed = PackedVrfRib::from_vrf_rib(rib, route_arena);
        rib_cache.intern_rib(&mut packed);
        packed_vrfs.insert(vrf.clone(), packed);
    }
    packed_vrfs
}

pub(super) fn count_packed_rib_routes(
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
) -> usize {
    let mut shared_count_cache: FxHashMap<usize, usize> = FxHashMap::default();
    let count_entry = |entry: &PackedRibEntry| -> usize {
        route_arena
            .next_hop_groups
            .get(entry.nh_group)
            .map_or(0, <[CompactNextHop]>::len)
    };
    let mut total = 0usize;
    for vrfs in packed_ribs.values() {
        for packed in vrfs.values() {
            let shared = packed.shared_remote();
            let shared_rows = *shared_count_cache
                .entry(shared.as_ptr() as usize)
                .or_insert_with(|| shared.iter().map(count_entry).sum());
            let shadowed_rows: usize = packed
                .shadowed_remote()
                .iter()
                .map(|&pid| {
                    let start =
                        hier_config_simd::partition_point_u32_key_simd(shared, pid.0, |e| {
                            e.prefix.0
                        });
                    let mut sum = 0usize;
                    let mut i = start;
                    while i < shared.len() && shared[i].prefix == pid {
                        sum += count_entry(&shared[i]);
                        i += 1;
                    }
                    sum
                })
                .sum();
            let local_rows: usize = packed.local_entries().iter().map(count_entry).sum();
            total += shared_rows - shadowed_rows + local_rows;
        }
    }
    total
}

pub(super) type PrePackedRib = (PackedVrfRib, u128, [Option<PackedRibEntry>; 4]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct StubRemoteKey {
    pub(super) ospf: crate::ospf_advanced::OspfStubProjectionKey,
    pub(super) bgp_shared_ptr: usize,
}

pub(super) struct StubRemoteTemplate {
    pub(super) shared_remote: Arc<[PackedRibEntry]>,
    pub(super) overflow: Box<[(u32, Option<u32>)]>,
    /// OSPF-only packed entries for prefixes where BGP beat OSPF in `shared_remote`,
    /// used when a sibling device filters a BGP prefix (e.g. AS-path loop prevention)
    /// and falls back to the underlying OSPF stub route.
    pub(super) ospf_fallback: FxHashMap<crate::route_arena::PrefixId, PackedRibEntry>,
}

pub(super) enum EvaluatedVrfRib {
    PrePacked(PrePackedRib),
    Direct(DirectVrfRib),
}

pub(super) enum EvaluatedDeviceRibs {
    AlreadyInterned(BTreeMap<String, PackedVrfRib>),
    Mixed(BTreeMap<String, EvaluatedVrfRib>),
    Direct(BTreeMap<String, DirectVrfRib>),
    Fallback(BTreeMap<String, VrfRib>),
}

impl EvaluatedDeviceRibs {
    pub(super) fn into_packed(
        self,
        intern_direct: bool,
        route_arena: &mut RouteArena,
        rib_cache: &mut SharedRibCache,
    ) -> BTreeMap<String, PackedVrfRib> {
        match self {
            Self::AlreadyInterned(packed_vrfs) => packed_vrfs,
            Self::Mixed(mixed) => mixed
                .into_iter()
                .map(|(vrf, item)| {
                    let packed = match item {
                        EvaluatedVrfRib::PrePacked((mut packed, hash, samples)) => {
                            if intern_direct && !packed.shared_remote().is_empty() {
                                rib_cache.intern_rib_with_fingerprint(&mut packed, hash, samples);
                            }
                            packed
                        }
                        EvaluatedVrfRib::Direct(direct) => pack_direct_vrf_rib_opt(
                            direct,
                            route_arena,
                            intern_direct.then_some(&mut *rib_cache),
                        ),
                    };
                    (vrf, packed)
                })
                .collect(),
            Self::Direct(direct_vrfs) => pack_device_direct_vrfs_opt(
                direct_vrfs,
                route_arena,
                intern_direct.then_some(rib_cache),
            ),
            Self::Fallback(vrf_ribs) => pack_device_vrfs(&vrf_ribs, route_arena, rib_cache),
        }
    }
}

pub(super) struct DeviceApplyOutcome {
    pub(super) device_name: String,
    pub(super) updated_ribs: EvaluatedDeviceRibs,
    pub(super) leak_update: Option<Vec<CrossVrfRouteProvenance>>,
    pub(super) any_protocol_changed: bool,
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn evaluate_device_iteration(
    device_name: &str,
    device: &hier_config_ir::DeviceConfig,
    flags: &ActiveProtocolFlags<'_>,
    tracks: &TrackEvaluator,
    tables: &IterationTables<'_>,
    packed_ribs: &PackedRibMap,
    route_arena: &RouteArena,
    stub_templates: &FxHashMap<StubRemoteKey, StubRemoteTemplate>,
    prepack_readonly: bool,
) -> DeviceApplyOutcome {
    let model = &device.neutral;
    let any_protocol_changed = tables.is_protocol_changed(device_name);
    let has_leak = flags.leaking_devices.contains(device_name);
    let has_evpn_dev = flags.has_evpn() && tables.evpn_tables.contains_device(device_name);

    let has_custom_rib_policy = model_has_custom_rib_policy(model);
    let can_use_direct = !has_leak
        && !flags.tracked_route_devices.contains(device_name)
        && model
            .routing
            .static_routes
            .iter()
            .all(|r| r.track_id.is_none())
        && !has_custom_rib_policy;

    if can_use_direct {
        if !has_evpn_dev
            && !stub_templates.is_empty()
            && let Some(packed_vrfs) = try_build_device_stub_template_ribs(
                device_name,
                model,
                flags,
                tables,
                route_arena,
                stub_templates,
            )
        {
            return DeviceApplyOutcome {
                device_name: device_name.to_string(),
                updated_ribs: EvaluatedDeviceRibs::AlreadyInterned(packed_vrfs),
                leak_update: None,
                any_protocol_changed,
            };
        }
        let device_packed_ribs = if has_evpn_dev {
            packed_ribs.get(device_name)
        } else {
            None
        };
        let direct_ribs = build_device_direct_ribs(
            device_name,
            model,
            flags,
            tables,
            device_packed_ribs,
            route_arena,
        );
        let updated_ribs = if prepack_readonly {
            let mixed = direct_ribs
                .into_iter()
                .map(|(vrf, direct)| {
                    let item = if let Some(packed) =
                        try_pack_direct_vrf_rib_readonly(&direct, route_arena)
                    {
                        let (hash, samples) = SharedRibCache::precompute_rib_fingerprint(&packed);
                        EvaluatedVrfRib::PrePacked((packed, hash, samples))
                    } else {
                        EvaluatedVrfRib::Direct(direct)
                    };
                    (vrf, item)
                })
                .collect();
            EvaluatedDeviceRibs::Mixed(mixed)
        } else {
            EvaluatedDeviceRibs::Direct(direct_ribs)
        };
        return DeviceApplyOutcome {
            device_name: device_name.to_string(),
            updated_ribs,
            leak_update: None,
            any_protocol_changed,
        };
    }

    let mut dynamic_by_vrf = collect_dynamic_rib_routes(
        device_name,
        model,
        tables.topology,
        tables.ospf_ctx,
        tables.ospf_state,
        tables.isis_tables,
        tables.bgp_loc_tables,
        tables.bgp_mp_overrides,
        route_arena,
    );
    if flags.has_eigrp() {
        append_eigrp_rib_routes(device_name, tables.eigrp_tables, &mut dynamic_by_vrf);
    }
    if flags.has_rip() {
        append_rip_rib_routes(device_name, tables.rip_tables, &mut dynamic_by_vrf);
    }
    if has_evpn_dev {
        append_evpn_type5_rib_routes_with_filters(
            device_name,
            model,
            tables.evpn_tables,
            packed_ribs.get(device_name),
            route_arena,
            tables.blocked_vxlan_vteps,
            &mut dynamic_by_vrf,
        );
    }
    if flags.has_ospfv3() {
        append_ospfv3_rib_routes(device_name, tables.ospfv3_tables, &mut dynamic_by_vrf);
    }
    let leak_update = if has_leak && let Some(packed_dev_ribs) = packed_ribs.get(device_name) {
        Some(compute_device_vrf_leaks(
            device,
            packed_dev_ribs,
            route_arena,
            &mut dynamic_by_vrf,
        ))
    } else {
        None
    };

    let updated_ribs = compute_device_ribs_with_dynamic_and_tracks(model, dynamic_by_vrf, tracks);
    DeviceApplyOutcome {
        device_name: device_name.to_string(),
        updated_ribs: EvaluatedDeviceRibs::Fallback(updated_ribs),
        leak_update,
        any_protocol_changed,
    }
}

pub(super) struct IterationTables<'a> {
    pub(super) iter: usize,
    pub(super) topology: Option<&'a SynthesizedTopology>,
    pub(super) interner: Option<&'a crate::DataplaneInterner>,
    pub(super) protocol_changed_devices: &'a DenseBitSet,
    pub(super) prev_dirty_rib_devices: &'a DenseBitSet,
    pub(super) ospf_ctx: Option<&'a OspfContext>,
    pub(super) ospf_state: Option<&'a OspfState>,
    pub(super) isis_tables: &'a IsisTables,
    pub(super) bgp_loc_tables: &'a PackedBgpTableMap,
    pub(super) bgp_mp_overrides: &'a PackedBgpTableMap,
    pub(super) evpn_tables: &'a CompactEvpnTables,
    pub(super) eigrp_tables: &'a EigrpTables,
    pub(super) rip_tables: &'a RipTables,
    pub(super) ospfv3_tables: &'a Ospfv3Tables,
    pub(super) blocked_vxlan_vteps: &'a BTreeSet<(String, IpAddr, u32)>,
}

impl IterationTables<'_> {
    #[inline]
    pub(super) fn is_protocol_changed(&self, device_name: &str) -> bool {
        self.interner
            .and_then(|int| int.node_id(device_name))
            .is_some_and(|nid| self.protocol_changed_devices.contains(nid.0 as usize))
    }
}

pub(super) struct DeviceIterationResult {
    pub(super) nodes: BTreeSet<String>,
    pub(super) rib_devices: DenseBitSet,
    pub(super) rib_vrfs: DenseBitSet,
}

pub(super) fn collect_candidate_devices<'a>(
    snapshot: &'a NetworkSnapshot,
    interner: &crate::DataplaneInterner,
    flags: &ActiveProtocolFlags<'_>,
    tables: &IterationTables<'_>,
) -> Vec<(&'a str, &'a hier_config_ir::DeviceConfig)> {
    if tables.iter == 1 {
        return snapshot
            .devices()
            .iter()
            .map(|(name, dev)| (name.as_str(), dev))
            .collect();
    }
    let mut candidate_bits = tables.protocol_changed_devices.clone();
    for nid_raw in tables.prev_dirty_rib_devices.iter() {
        let s = interner.node_name(crate::NodeId(
            u32::try_from(nid_raw).expect("NodeId overflow"),
        ));
        if flags.leaking_devices.contains(s)
            || flags.tracked_route_devices.contains(s)
            || (flags.has_evpn() && tables.evpn_tables.contains_device(s))
        {
            candidate_bits.insert(nid_raw);
        }
    }
    let mut devices: Vec<(&'a str, &'a hier_config_ir::DeviceConfig)> = candidate_bits
        .iter()
        .filter_map(|nid_raw| {
            let name = interner.node_name(crate::NodeId(
                u32::try_from(nid_raw).expect("NodeId overflow"),
            ));
            snapshot
                .devices()
                .get_key_value(name)
                .map(|(k, dev)| (k.as_str(), dev))
        })
        .collect();
    devices.sort_unstable_by_key(|(name, _)| *name);
    devices
}

pub(super) fn record_changed_packed_vrfs(
    device_name: &str,
    interner: &crate::DataplaneInterner,
    old_vrfs: &BTreeMap<String, PackedVrfRib>,
    new_vrfs: &BTreeMap<String, PackedVrfRib>,
    changed_rib_vrfs: &mut DenseBitSet,
) -> bool {
    let mut any_changed = false;
    let nid = interner.node_id(device_name);
    for (vrf, new_rib) in new_vrfs {
        if old_vrfs.get(vrf) != Some(new_rib) {
            if let Some(vid) = nid.and_then(|n| interner.vrf_id(n, vrf)) {
                changed_rib_vrfs.insert(vid.0 as usize);
            }
            any_changed = true;
        }
    }
    for vrf in old_vrfs.keys() {
        if !new_vrfs.contains_key(vrf) {
            if let Some(vid) = nid.and_then(|n| interner.vrf_id(n, vrf)) {
                changed_rib_vrfs.insert(vid.0 as usize);
            }
            any_changed = true;
        }
    }
    any_changed
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn apply_device_iteration(
    snapshot: &NetworkSnapshot,
    interner: &crate::DataplaneInterner,
    flags: &ActiveProtocolFlags<'_>,
    tracks: &TrackEvaluator,
    tables: &IterationTables<'_>,
    packed_ribs: &mut PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    vrf_leaks: &mut BTreeMap<String, Vec<CrossVrfRouteProvenance>>,
) -> DeviceIterationResult {
    let devices = collect_candidate_devices(snapshot, interner, flags, tables);
    if devices.is_empty() {
        return DeviceIterationResult {
            nodes: BTreeSet::new(),
            rib_devices: DenseBitSet::new(interner.node_count()),
            rib_vrfs: DenseBitSet::new(interner.vrf_count()),
        };
    }

    let mut changed_nodes = BTreeSet::new();
    let mut changed_rib_devices = DenseBitSet::new(interner.node_count());
    let mut changed_rib_vrfs = DenseBitSet::new(interner.vrf_count());

    let device_neutrals: Vec<(&str, &NeutralConfig)> =
        devices.iter().map(|(n, d)| (*n, &d.neutral)).collect();
    let stub_templates =
        precompute_stub_remote_templates(&device_neutrals, flags, tables, route_arena, rib_cache);

    let intern_direct = snapshot.devices().len() >= 64;
    let workers = crate::parallel_worker_count(devices.len());
    if workers <= 1 {
        let mut outcomes = Vec::with_capacity(devices.len());
        for &(device_name, model) in &devices {
            outcomes.push(evaluate_device_iteration(
                device_name,
                model,
                flags,
                tracks,
                tables,
                packed_ribs,
                route_arena,
                &stub_templates,
                false,
            ));
        }
        for outcome in outcomes {
            if let Some(device_leaks) = outcome.leak_update {
                if device_leaks.is_empty() {
                    vrf_leaks.remove(&outcome.device_name);
                } else {
                    vrf_leaks.insert(outcome.device_name.clone(), device_leaks);
                }
            }

            let new_packed_vrfs =
                outcome
                    .updated_ribs
                    .into_packed(intern_direct, route_arena, rib_cache);

            let rib_changed = if let Some(old_vrfs) = packed_ribs.get(&outcome.device_name) {
                record_changed_packed_vrfs(
                    &outcome.device_name,
                    interner,
                    old_vrfs,
                    &new_packed_vrfs,
                    &mut changed_rib_vrfs,
                )
            } else {
                let nid = interner.node_id(&outcome.device_name);
                for vrf in new_packed_vrfs.keys() {
                    if let Some(vid) = nid.and_then(|n| interner.vrf_id(n, vrf)) {
                        changed_rib_vrfs.insert(vid.0 as usize);
                    }
                }
                true
            };

            if rib_changed {
                if let Some(nid) = interner.node_id(&outcome.device_name) {
                    changed_rib_devices.insert(nid.0 as usize);
                }
                packed_ribs.insert(outcome.device_name.clone(), new_packed_vrfs);
            }
            if rib_changed || outcome.any_protocol_changed {
                changed_nodes.insert(outcome.device_name);
            }
        }
    } else {
        // Fork a lightweight read-only arena snapshot so worker threads can perform
        // per-VRF read-only packing while the main thread concurrently interns completed
        // batches via a bounded streaming channel.
        let readonly_arena = route_arena.fork();
        let next_idx = AtomicUsize::new(0);
        let devices_ref = devices.as_slice();
        let packed_ref: &PackedRibMap = packed_ribs;
        let templates_ref: &FxHashMap<StubRemoteKey, StubRemoteTemplate> = &stub_templates;
        let mut pending_updates: Vec<(String, BTreeMap<String, PackedVrfRib>)> = Vec::new();
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<DeviceApplyOutcome>>(4);
            for _ in 0..workers {
                let tx_w = tx.clone();
                let next_ref = &next_idx;
                let arena_ref = &readonly_arena;
                s.spawn(move || {
                    loop {
                        let start = next_ref.fetch_add(RIB_STREAM_BATCH, Ordering::Relaxed);
                        if start >= devices_ref.len() {
                            break;
                        }
                        let end = (start + RIB_STREAM_BATCH).min(devices_ref.len());
                        let mut batch = Vec::with_capacity(end - start);
                        for &(device_name, model) in &devices_ref[start..end] {
                            batch.push(evaluate_device_iteration(
                                device_name,
                                model,
                                flags,
                                tracks,
                                tables,
                                packed_ref,
                                arena_ref,
                                templates_ref,
                                true,
                            ));
                        }
                        if tx_w.send(batch).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for batch in rx {
                for outcome in batch {
                    if let Some(device_leaks) = outcome.leak_update {
                        if device_leaks.is_empty() {
                            vrf_leaks.remove(&outcome.device_name);
                        } else {
                            vrf_leaks.insert(outcome.device_name.clone(), device_leaks);
                        }
                    }
                    let new_packed_vrfs =
                        outcome
                            .updated_ribs
                            .into_packed(intern_direct, route_arena, rib_cache);
                    let rib_changed = if let Some(old_vrfs) = packed_ref.get(&outcome.device_name) {
                        record_changed_packed_vrfs(
                            &outcome.device_name,
                            interner,
                            old_vrfs,
                            &new_packed_vrfs,
                            &mut changed_rib_vrfs,
                        )
                    } else {
                        let nid = interner.node_id(&outcome.device_name);
                        for vrf in new_packed_vrfs.keys() {
                            if let Some(vid) = nid.and_then(|n| interner.vrf_id(n, vrf)) {
                                changed_rib_vrfs.insert(vid.0 as usize);
                            }
                        }
                        true
                    };
                    if rib_changed {
                        if let Some(nid) = interner.node_id(&outcome.device_name) {
                            changed_rib_devices.insert(nid.0 as usize);
                        }
                        pending_updates.push((outcome.device_name.clone(), new_packed_vrfs));
                    }
                    if rib_changed || outcome.any_protocol_changed {
                        changed_nodes.insert(outcome.device_name);
                    }
                }
            }
        });
        drop(readonly_arena);
        for (device_name, new_packed_vrfs) in pending_updates {
            packed_ribs.insert(device_name, new_packed_vrfs);
        }
    }

    DeviceIterationResult {
        nodes: changed_nodes,
        rib_devices: changed_rib_devices,
        rib_vrfs: changed_rib_vrfs,
    }
}

pub(super) fn evaluate_initial_device_ribs(
    model: &NeutralConfig,
    tracks: &TrackEvaluator,
) -> EvaluatedDeviceRibs {
    if model
        .routing
        .static_routes
        .iter()
        .all(|r| r.track_id.is_none())
    {
        EvaluatedDeviceRibs::Direct(build_initial_device_direct_ribs(model))
    } else {
        EvaluatedDeviceRibs::Fallback(compute_device_ribs_with_tracks(model, tracks))
    }
}

pub fn compute_initial_packed_ribs_into(
    snapshot: &NetworkSnapshot,
    tracks: &TrackEvaluator,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
) -> PackedRibMap {
    let mut packed_ribs: PackedRibMap = BTreeMap::new();
    let devices: Vec<(&String, &NeutralConfig)> = snapshot
        .devices()
        .iter()
        .map(|(name, dev)| (name, &dev.neutral))
        .collect();

    let workers = crate::parallel_worker_count(devices.len());
    let intern_direct = snapshot.devices().len() >= 64;
    let mut pack_one = |device_name: String, device_ribs: EvaluatedDeviceRibs| {
        let packed_vrfs = device_ribs.into_packed(intern_direct, route_arena, rib_cache);
        packed_ribs.insert(device_name, packed_vrfs);
    };

    if workers <= 1 {
        for &(device_name, model) in &devices {
            pack_one(
                device_name.clone(),
                evaluate_initial_device_ribs(model, tracks),
            );
        }
    } else {
        const STREAM_BATCH: usize = 16;
        let next_idx = AtomicUsize::new(0);
        let devices_ref = devices.as_slice();
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<(String, EvaluatedDeviceRibs)>>(
                workers.saturating_mul(2),
            );
            for _ in 0..workers {
                let tx_w = tx.clone();
                let next_ref = &next_idx;
                s.spawn(move || {
                    loop {
                        let start = next_ref.fetch_add(STREAM_BATCH, Ordering::Relaxed);
                        if start >= devices_ref.len() {
                            break;
                        }
                        let end = (start + STREAM_BATCH).min(devices_ref.len());
                        let mut batch = Vec::with_capacity(end - start);
                        for &(device_name, model) in &devices_ref[start..end] {
                            let ribs = evaluate_initial_device_ribs(model, tracks);
                            batch.push((device_name.clone(), ribs));
                        }
                        if tx_w.send(batch).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for batch in rx {
                for (device_name, device_ribs) in batch {
                    pack_one(device_name, device_ribs);
                }
            }
        });
    }

    for (host_name, host) in snapshot.hosts() {
        let host_ribs = compute_host_ribs(host);
        let packed_vrfs = pack_device_vrfs(&host_ribs, route_arena, rib_cache);
        drop(host_ribs);
        packed_ribs.insert(host_name.clone(), packed_vrfs);
    }

    packed_ribs
}

pub(super) struct DirtyProtocolTracker {
    pub(super) rib_vrfs: DenseBitSet,
    pub(super) rib_devices: DenseBitSet,
    pub(super) non_bgp_changed_devices: DenseBitSet,
    pub(super) isis_vrfs: DenseBitSet,
    pub(super) bgp_vrfs: DenseBitSet,
    pub(super) deferred_bgp_stubs: DenseBitSet,
    pub(super) eigrp_vrfs: DenseBitSet,
    pub(super) rip_keys: DenseBitSet,
}

impl DirtyProtocolTracker {
    pub(super) fn new(interner: &crate::DataplaneInterner, num_bgp_procs: usize) -> Self {
        let n_nodes = interner.node_count();
        let n_vrfs = interner.vrf_count();
        Self {
            rib_vrfs: DenseBitSet::new(n_vrfs),
            rib_devices: DenseBitSet::new(n_nodes),
            non_bgp_changed_devices: DenseBitSet::new(n_nodes),
            isis_vrfs: DenseBitSet::new(n_vrfs),
            bgp_vrfs: DenseBitSet::new(n_vrfs),
            deferred_bgp_stubs: DenseBitSet::new(num_bgp_procs),
            eigrp_vrfs: DenseBitSet::new(n_vrfs),
            rip_keys: DenseBitSet::new(n_vrfs),
        }
    }
}

pub(super) fn vrf_bits_to_set(
    interner: &crate::DataplaneInterner,
    bits: &DenseBitSet,
) -> FxHashSet<NodeVrfKey> {
    bits.iter()
        .map(|raw| {
            let (nid, vrf) = interner.vrf_parts(crate::GlobalVrfId(
                u32::try_from(raw).expect("GlobalVrfId overflow"),
            ));
            (interner.node_name(nid).to_owned(), vrf.to_owned())
        })
        .collect()
}

pub(super) fn node_bits_to_set(
    interner: &crate::DataplaneInterner,
    bits: &DenseBitSet,
) -> FxHashSet<String> {
    bits.iter()
        .map(|raw| {
            interner
                .node_name(crate::NodeId(u32::try_from(raw).expect("NodeId overflow")))
                .to_owned()
        })
        .collect()
}

pub(super) fn vrf_set_to_bits(
    interner: &crate::DataplaneInterner,
    set: &FxHashSet<NodeVrfKey>,
) -> DenseBitSet {
    let mut bits = DenseBitSet::new(interner.vrf_count());
    for (dev, vrf) in set {
        if let Some(vid) = interner.vrf_id_by_name(dev, vrf) {
            bits.insert(vid.0 as usize);
        }
    }
    bits
}

pub(super) fn insert_node_names_into_bits<'a>(
    interner: &crate::DataplaneInterner,
    names: impl IntoIterator<Item = &'a str>,
    bits: &mut DenseBitSet,
) {
    for name in names {
        if let Some(nid) = interner.node_id(name) {
            bits.insert(nid.0 as usize);
        }
    }
}

#[derive(Default)]
pub(super) struct MutableProtocolTables {
    pub(super) ospf_state: Option<OspfState>,
    pub(super) isis_tables: IsisTables,
    pub(super) eigrp_tables: EigrpTables,
    pub(super) rip_tables: RipTables,
    pub(super) ospfv3_tables: Ospfv3Tables,
    pub(super) bgp_tables: PackedBgpTableMap,
    pub(super) evpn_tables: CompactEvpnTables,
    pub(super) bgp_multipath_overrides: PackedBgpTableMap,
    pub(super) bgp_all_overrides: PackedBgpTableMap,
}

impl<'a> IterationTables<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) const fn from_tables_with_vxlan(
        iter: usize,
        topology: Option<&'a SynthesizedTopology>,
        interner: Option<&'a crate::DataplaneInterner>,
        protocol_changed_devices: &'a DenseBitSet,
        prev_dirty_rib_devices: &'a DenseBitSet,
        ospf_ctx: Option<&'a OspfContext>,
        tables: &'a MutableProtocolTables,
        blocked_vxlan_vteps: &'a BTreeSet<(String, IpAddr, u32)>,
    ) -> Self {
        Self {
            iter,
            topology,
            interner,
            protocol_changed_devices,
            prev_dirty_rib_devices,
            ospf_ctx,
            ospf_state: tables.ospf_state.as_ref(),
            isis_tables: &tables.isis_tables,
            bgp_loc_tables: &tables.bgp_tables,
            bgp_mp_overrides: &tables.bgp_multipath_overrides,
            evpn_tables: &tables.evpn_tables,
            eigrp_tables: &tables.eigrp_tables,
            rip_tables: &tables.rip_tables,
            ospfv3_tables: &tables.ospfv3_tables,
            blocked_vxlan_vteps,
        }
    }

    #[cfg(test)]
    pub(super) const fn from_tables(
        iter: usize,
        topology: Option<&'a SynthesizedTopology>,
        interner: Option<&'a crate::DataplaneInterner>,
        protocol_changed_devices: &'a DenseBitSet,
        prev_dirty_rib_devices: &'a DenseBitSet,
        ospf_ctx: Option<&'a OspfContext>,
        tables: &'a MutableProtocolTables,
    ) -> Self {
        static EMPTY_VXLAN: BTreeSet<(String, IpAddr, u32)> = BTreeSet::new();
        Self::from_tables_with_vxlan(
            iter,
            topology,
            interner,
            protocol_changed_devices,
            prev_dirty_rib_devices,
            ospf_ctx,
            tables,
            &EMPTY_VXLAN,
        )
    }
}

pub(super) fn any_device_dirty(
    interner: &crate::DataplaneInterner,
    candidates: &BTreeSet<&str>,
    dirty_devices: &DenseBitSet,
) -> bool {
    if candidates.is_empty() || dirty_devices.is_empty() {
        return false;
    }
    if candidates.len() <= dirty_devices.len() {
        candidates.iter().any(|&dev| {
            interner
                .node_id(dev)
                .is_some_and(|nid| dirty_devices.contains(nid.0 as usize))
        })
    } else {
        dirty_devices.iter().any(|raw| {
            let name =
                interner.node_name(crate::NodeId(u32::try_from(raw).expect("NodeId overflow")));
            candidates.contains(name)
        })
    }
}

pub(super) fn record_vrf_devices(
    interner: &crate::DataplaneInterner,
    vrf_bits: &DenseBitSet,
    protocol_changed_devices: &mut DenseBitSet,
    mut non_bgp_changed: Option<&mut DenseBitSet>,
) {
    for raw in vrf_bits.iter() {
        let (nid, _) = interner.vrf_parts(crate::GlobalVrfId(
            u32::try_from(raw).expect("GlobalVrfId overflow"),
        ));
        let bit = nid.0 as usize;
        if let Some(nb) = non_bgp_changed.as_deref_mut() {
            nb.insert(bit);
        }
        protocol_changed_devices.insert(bit);
    }
}

pub(super) fn select_packed_ribs<'a>(
    active_devices: &BTreeSet<&str>,
    packed_ribs: &'a PackedRibMap,
    empty_packed: &'a PackedRibMap,
) -> &'a PackedRibMap {
    if active_devices.is_empty() {
        empty_packed
    } else {
        packed_ribs
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_dirty_vrf_step(
    enabled: bool,
    iter: usize,
    interner: &crate::DataplaneInterner,
    redist_devices: &BTreeSet<&str>,
    dirty_rib_devices: &DenseBitSet,
    dirty_vrfs: &mut DenseBitSet,
    protocol_changed_devices: &mut DenseBitSet,
    non_bgp_changed: Option<&mut DenseBitSet>,
    step_fn: impl FnOnce(&FxHashSet<NodeVrfKey>) -> FxHashSet<NodeVrfKey>,
) {
    if !enabled {
        return;
    }
    if iter == 1
        || !dirty_vrfs.is_empty()
        || any_device_dirty(interner, redist_devices, dirty_rib_devices)
    {
        let prev_set = vrf_bits_to_set(interner, dirty_vrfs);
        let next_set = step_fn(&prev_set);
        *dirty_vrfs = vrf_set_to_bits(interner, &next_set);
        record_vrf_devices(
            interner,
            dirty_vrfs,
            protocol_changed_devices,
            non_bgp_changed,
        );
    } else {
        dirty_vrfs.clear();
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn step_all_protocols_dirty(
    iter: usize,
    cap: usize,
    interner: &crate::DataplaneInterner,
    flags: &ActiveProtocolFlags<'_>,
    snapshot: &NetworkSnapshot,
    ospf_ctx: Option<&OspfContext>,
    bgp_ctx: Option<&BgpPrecomputedContext>,
    isis_adjacencies: &[IsisAdjacency],
    eigrp_adjacencies: &[EigrpAdjacency],
    rip_peerings: &[crate::eigrp_rip::RipPeering],
    ospfv3_adjacencies: &[crate::ipv6_routing::Ospfv3Adjacency],
    packed_ribs: &PackedRibMap,
    route_arena: &mut RouteArena,
    rib_cache: &mut SharedRibCache,
    dirty: &mut DirtyProtocolTracker,
    tables: &mut MutableProtocolTables,
    enable_bgp_fast_paths: bool,
) -> DenseBitSet {
    let mut protocol_changed_devices = DenseBitSet::new(interner.node_count());
    let empty_packed = PackedRibMap::new();
    let needs_rib_vrf_set = ospf_ctx.is_some()
        || flags.has_isis()
        || flags.has_evpn()
        || flags.has_eigrp()
        || flags.has_rip()
        || flags.has_ospfv3();
    let dirty_rib_vrfs_set = if needs_rib_vrf_set && !dirty.rib_vrfs.is_empty() {
        vrf_bits_to_set(interner, &dirty.rib_vrfs)
    } else {
        FxHashSet::default()
    };

    let mut next_non_bgp_changed = DenseBitSet::new(interner.node_count());
    if let (Some(ctx), Some(state)) = (ospf_ctx, tables.ospf_state.as_mut()) {
        if iter == 1 || ctx.any_dynamic_origination_dirty(&dirty_rib_vrfs_set) {
            let dirty_rib_dev_set =
                (iter > 1).then(|| node_bits_to_set(interner, &dirty.rib_devices));
            let changed = step_ospf_state_in_place_packed(
                iter,
                cap,
                ctx,
                snapshot,
                if flags.ospf_dynamic_devices.is_empty() {
                    &empty_packed
                } else {
                    packed_ribs
                },
                route_arena,
                state,
                dirty_rib_dev_set.as_ref(),
            );
            insert_node_names_into_bits(
                interner,
                changed.iter().map(String::as_str),
                &mut next_non_bgp_changed,
            );
            insert_node_names_into_bits(
                interner,
                changed.iter().map(String::as_str),
                &mut protocol_changed_devices,
            );
        } else {
            state.clear_changed();
        }
    }
    run_dirty_vrf_step(
        flags.has_isis(),
        iter,
        interner,
        &flags.isis_redist_devices,
        &dirty.rib_devices,
        &mut dirty.isis_vrfs,
        &mut protocol_changed_devices,
        Some(&mut next_non_bgp_changed),
        |prev_dirty| {
            step_isis_tables_dirty(
                iter,
                snapshot,
                isis_adjacencies,
                select_packed_ribs(&flags.isis_redist_devices, packed_ribs, &empty_packed),
                route_arena,
                &dirty_rib_vrfs_set,
                prev_dirty,
                &mut tables.isis_tables,
            )
        },
    );
    if let Some(bctx) = bgp_ctx {
        dirty.bgp_vrfs = step_bgp_tables_dirty(
            iter,
            cap,
            interner,
            bctx,
            snapshot,
            packed_ribs,
            route_arena,
            rib_cache,
            &dirty.rib_vrfs,
            &dirty.bgp_vrfs,
            &dirty.non_bgp_changed_devices,
            &mut dirty.deferred_bgp_stubs,
            &mut tables.bgp_tables,
            &mut tables.bgp_multipath_overrides,
            &mut tables.bgp_all_overrides,
            enable_bgp_fast_paths,
        );
        record_vrf_devices(
            interner,
            &dirty.bgp_vrfs,
            &mut protocol_changed_devices,
            None,
        );
    }
    dirty.non_bgp_changed_devices = next_non_bgp_changed;

    if flags.has_evpn()
        && (iter == 1 || any_device_dirty(interner, &flags.evpn_l3_devices, &dirty.rib_devices))
    {
        let evpn_changed = step_evpn_tables_dirty(
            iter,
            snapshot,
            select_packed_ribs(&flags.evpn_l3_devices, packed_ribs, &empty_packed),
            &tables.bgp_tables,
            route_arena,
            &dirty_rib_vrfs_set,
            &mut tables.evpn_tables,
        );
        insert_node_names_into_bits(
            interner,
            evpn_changed.iter().map(String::as_str),
            &mut protocol_changed_devices,
        );
        insert_node_names_into_bits(
            interner,
            evpn_changed.iter().map(String::as_str),
            &mut dirty.non_bgp_changed_devices,
        );
    }
    run_dirty_vrf_step(
        flags.has_eigrp(),
        iter,
        interner,
        &flags.eigrp_redist_devices,
        &dirty.rib_devices,
        &mut dirty.eigrp_vrfs,
        &mut protocol_changed_devices,
        Some(&mut dirty.non_bgp_changed_devices),
        |prev_dirty| {
            step_eigrp_tables_dirty(
                iter,
                snapshot,
                eigrp_adjacencies,
                select_packed_ribs(&flags.eigrp_redist_devices, packed_ribs, &empty_packed),
                route_arena,
                &dirty_rib_vrfs_set,
                prev_dirty,
                &mut tables.eigrp_tables,
            )
        },
    );
    run_dirty_vrf_step(
        flags.has_rip(),
        iter,
        interner,
        &flags.rip_redist_devices,
        &dirty.rib_devices,
        &mut dirty.rip_keys,
        &mut protocol_changed_devices,
        Some(&mut dirty.non_bgp_changed_devices),
        |prev_dirty| {
            step_rip_tables_dirty(
                iter,
                snapshot,
                rip_peerings,
                select_packed_ribs(&flags.rip_redist_devices, packed_ribs, &empty_packed),
                route_arena,
                &dirty_rib_vrfs_set,
                prev_dirty,
                &mut tables.rip_tables,
            )
        },
    );
    if flags.has_ospfv3()
        && (iter == 1
            || any_device_dirty(interner, &flags.ospfv3_redist_devices, &dirty.rib_devices))
    {
        let ospfv3_changed = step_ospfv3_tables_dirty(
            iter,
            snapshot,
            ospfv3_adjacencies,
            select_packed_ribs(&flags.ospfv3_redist_devices, packed_ribs, &empty_packed),
            route_arena,
            &dirty_rib_vrfs_set,
            &mut tables.ospfv3_tables,
        );
        insert_node_names_into_bits(
            interner,
            ospfv3_changed.iter().map(|(dev, _)| dev.as_str()),
            &mut protocol_changed_devices,
        );
    }
    protocol_changed_devices
}

/// Runs bounded iterative OSPF + BGP + IS-IS + EVPN + VRF-leak convergence with an explicit [`TrackEvaluator`].
pub fn converge_control_plane_with_tracks(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
) -> ControlPlaneOutput {
    converge_control_plane_with_tracks_and_opts(snapshot, topology, max_iterations, tracks, true)
}

#[allow(clippy::too_many_lines)]
pub(super) fn converge_control_plane_with_tracks_and_opts(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
) -> ControlPlaneOutput {
    converge_control_plane_with_tracks_and_opts_seeded(
        snapshot,
        topology,
        max_iterations,
        tracks,
        enable_bgp_fast_paths,
        None,
    )
}

pub(super) fn apply_tie_break_seed(
    bgp_ctx: Option<&mut BgpPrecomputedContext>,
    tie_break_seed: Option<u64>,
) {
    if let (Some(ctx), Some(seed)) = (bgp_ctx, tie_break_seed) {
        ctx.tie_break_seed = Some(seed);
        for (idx, proc) in ctx.processes.iter_mut().enumerate() {
            deterministic_shuffle(
                &mut proc.effective_neighbors,
                seed.wrapping_add(idx as u64).wrapping_mul(0x9E37_79B9),
            );
        }
    }
}

#[allow(clippy::too_many_lines)]
pub fn converge_control_plane_with_tracks_and_opts_seeded(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
    tie_break_seed: Option<u64>,
) -> ControlPlaneOutput {
    converge_control_plane_with_filters(
        snapshot,
        topology,
        max_iterations,
        tracks,
        enable_bgp_fast_paths,
        tie_break_seed,
        &ControlPlaneFilters::default(),
    )
}

/// Persistent workspace carried across multi-epoch control-plane stages so
/// [`RouteArena`] and [`SharedRibCache`] are allocated once and reused across
/// epochs `1..=MAX_CONVERGENCE_EPOCHS` without discarding interned prefixes,
/// path attributes, or next-hop groups.
#[derive(Default, Debug)]
pub struct EpochConvergenceWorkspace {
    pub route_arena: RouteArena,
    pub(crate) rib_cache: SharedRibCache,
}

impl EpochConvergenceWorkspace {
    pub fn new() -> Self {
        Self {
            route_arena: RouteArena::new(),
            rib_cache: SharedRibCache::new(),
        }
    }
}

#[allow(clippy::too_many_lines)]
pub fn converge_control_plane_with_filters(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
    tie_break_seed: Option<u64>,
    filters: &ControlPlaneFilters,
) -> ControlPlaneOutput {
    let mut workspace = EpochConvergenceWorkspace::new();
    let mut out = converge_control_plane_with_workspace(
        snapshot,
        topology,
        max_iterations,
        tracks,
        enable_bgp_fast_paths,
        tie_break_seed,
        filters,
        &mut workspace,
    );
    out.route_arena = workspace.route_arena;
    out
}

/// Converges the control plane reusing `workspace.route_arena` and
/// `workspace.rib_cache`. The returned [`ControlPlaneOutput::route_arena`] is
/// empty while `workspace.route_arena` retains ownership of all interned data
/// so subsequent epochs can continue appending to the same arena with `O(1)`
/// ID stability.
/// Converges all control-plane protocols using a reusable [`EpochConvergenceWorkspace`].
///
/// # Panics
/// Panics if the number of interned nodes exceeds `u32::MAX`.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
pub fn converge_control_plane_with_workspace(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
    tie_break_seed: Option<u64>,
    filters: &ControlPlaneFilters,
    workspace: &mut EpochConvergenceWorkspace,
) -> ControlPlaneOutput {
    let cap = max_iterations.max(1);
    let route_arena = &mut workspace.route_arena;
    let rib_cache = &mut workspace.rib_cache;
    let mut packed_ribs =
        compute_initial_packed_ribs_into(snapshot, tracks, route_arena, rib_cache);

    let mut flags = ActiveProtocolFlags::detect(snapshot);
    if !filters.ospf_sham_links.is_empty() {
        flags.mask |= ActiveProtocolFlags::OSPF;
    }
    if !flags.has_any_dynamic() {
        let total_rib_routes = count_packed_rib_routes(&packed_ribs, route_arena);
        return ControlPlaneOutput {
            route_arena: RouteArena::new(),
            packed_ribs,
            total_rib_routes,
            packed_bgp_loc: BTreeMap::new(),
            packed_bgp_multipath_overrides: BTreeMap::new(),
            packed_backup_bgp_overrides: BTreeMap::new(),
            isis_adjacencies: Vec::new(),
            eigrp_adjacencies: Vec::new(),
            evpn_ribs: CompactEvpnTables::default(),
            vrf_leaks: BTreeMap::new(),
            report: DataplaneReport {
                converged: true,
                iterations: 1,
                non_convergent_nodes: Vec::new(),
                epoch_cycle: None,
            },
            compiled_policy_bytes: 0,
            dirty_recomputations: 0,
        };
    }

    let is_link_blocked = |a: &str, iface_a: &str, b: &str| {
        filters
            .blocked_igp_links
            .contains(&(a.to_string(), iface_a.to_string(), b.to_string()))
    };

    let ospf_ctx = flags.has_ospf().then(|| {
        OspfContext::build_with_filters(
            snapshot,
            topology,
            &filters.blocked_igp_links,
            &filters.blocked_ospf_vlinks,
            &filters.ospf_sham_links,
        )
    });
    let mut bgp_ctx = flags.has_bgp().then(|| {
        BgpPrecomputedContext::build_with_filters(
            snapshot,
            topology,
            &flags,
            &filters.blocked_bgp_sessions,
        )
    });
    apply_tie_break_seed(bgp_ctx.as_mut(), tie_break_seed);
    let isis_adjacencies = if flags.has_isis() {
        let mut v = compute_isis_adjacencies(snapshot, topology);
        v.retain(|a| {
            !is_link_blocked(&a.node, &a.interface, &a.remote_node)
                && !is_link_blocked(&a.remote_node, &a.remote_interface, &a.node)
        });
        v
    } else {
        Vec::new()
    };
    let eigrp_adjacencies = if flags.has_eigrp() {
        let mut v = compute_eigrp_adjacencies(snapshot, topology);
        v.retain(|a| !is_link_blocked(&a.node, &a.interface, &a.remote_node));
        v
    } else {
        Vec::new()
    };
    let rip_peerings = if flags.has_rip() {
        let mut v = compute_rip_peerings(snapshot, topology);
        v.retain(|a| !is_link_blocked(&a.node, &a.interface, &a.remote_node));
        v
    } else {
        Vec::new()
    };
    let ospfv3_adjacencies = if flags.has_ospfv3() {
        let mut v = compute_ospfv3_adjacencies(snapshot, topology);
        v.retain(|a| {
            !is_link_blocked(&a.node, &a.iface, &a.peer_node)
                && !is_link_blocked(&a.peer_node, &a.peer_iface, &a.node)
                && !filters.blocked_ospfv3_links.contains(&(
                    a.node.clone(),
                    a.iface.clone(),
                    a.peer_node.clone(),
                ))
                && !filters.blocked_ospfv3_links.contains(&(
                    a.peer_node.clone(),
                    a.peer_iface.clone(),
                    a.node.clone(),
                ))
        });
        v
    } else {
        Vec::new()
    };

    let interner = crate::DataplaneInterner::from_parts(snapshot, topology, &packed_ribs);
    let mut tables = MutableProtocolTables {
        ospf_state: ospf_ctx.as_ref().map(OspfState::empty),
        ..Default::default()
    };
    let mut vrf_leaks: BTreeMap<String, Vec<CrossVrfRouteProvenance>> = BTreeMap::new();
    let mut dirty =
        DirtyProtocolTracker::new(&interner, bgp_ctx.as_ref().map_or(0, |b| b.processes.len()));

    let mut last_changed_nodes: BTreeSet<String> = BTreeSet::new();
    let mut converged = false;
    let mut iterations_run = 0;

    let no_igp_redist = flags.ospf_dynamic_devices.is_empty()
        && flags.isis_redist_devices.is_empty()
        && flags.eigrp_redist_devices.is_empty()
        && flags.rip_redist_devices.is_empty()
        && flags.ospfv3_redist_devices.is_empty();
    let no_overlay_or_track = flags.leaking_devices.is_empty()
        && flags.tracked_route_devices.is_empty()
        && flags.evpn_l3_devices.is_empty();
    let any_custom_rib = snapshot
        .devices()
        .values()
        .any(|d| model_has_custom_rib_policy(&d.neutral));
    let can_defer_rib_apply = enable_bgp_fast_paths
        && no_igp_redist
        && no_overlay_or_track
        && !any_custom_rib
        && bgp_ctx.as_ref().is_none_or(|bctx| {
            bctx.all_ribs_protocol_invariant(snapshot, &packed_ribs, route_arena)
        });

    for iter in 1..=cap {
        iterations_run = iter;
        let protocol_changed_devices = step_all_protocols_dirty(
            iter,
            cap,
            &interner,
            &flags,
            snapshot,
            ospf_ctx.as_ref(),
            bgp_ctx.as_ref(),
            &isis_adjacencies,
            &eigrp_adjacencies,
            &rip_peerings,
            &ospfv3_adjacencies,
            &packed_ribs,
            route_arena,
            rib_cache,
            &mut dirty,
            &mut tables,
            enable_bgp_fast_paths,
        );

        if can_defer_rib_apply {
            if protocol_changed_devices.is_empty() && dirty.deferred_bgp_stubs.is_empty() {
                converged = true;
                last_changed_nodes.clear();
                break;
            }
            last_changed_nodes = protocol_changed_devices
                .iter()
                .map(|raw| {
                    interner
                        .node_name(crate::NodeId(u32::try_from(raw).expect("NodeId overflow")))
                        .to_owned()
                })
                .collect();
            continue;
        }

        let iter_tables = IterationTables::from_tables_with_vxlan(
            iter,
            Some(topology),
            Some(&interner),
            &protocol_changed_devices,
            &dirty.rib_devices,
            ospf_ctx.as_ref(),
            &tables,
            &filters.blocked_vxlan_vteps,
        );
        let step_result = apply_device_iteration(
            snapshot,
            &interner,
            &flags,
            tracks,
            &iter_tables,
            &mut packed_ribs,
            route_arena,
            rib_cache,
            &mut vrf_leaks,
        );

        dirty.rib_devices = step_result.rib_devices;
        dirty.rib_vrfs = step_result.rib_vrfs;
        rib_cache.prune_dead();

        if step_result.nodes.is_empty() && dirty.deferred_bgp_stubs.is_empty() {
            converged = true;
            last_changed_nodes.clear();
            break;
        }
        last_changed_nodes = step_result.nodes;
    }

    if can_defer_rib_apply {
        let empty_changed = DenseBitSet::new(interner.node_count());
        let iter_tables = IterationTables::from_tables_with_vxlan(
            1,
            Some(topology),
            Some(&interner),
            &empty_changed,
            &empty_changed,
            ospf_ctx.as_ref(),
            &tables,
            &filters.blocked_vxlan_vteps,
        );
        if snapshot.devices().len() < 64 {
            for (device_name, dev) in snapshot.devices() {
                let model = &dev.neutral;
                let direct_vrfs = build_device_direct_ribs(
                    device_name,
                    model,
                    &flags,
                    &iter_tables,
                    None,
                    route_arena,
                );
                let packed_vrfs = pack_device_direct_vrfs_opt(direct_vrfs, route_arena, None);
                packed_ribs.insert(device_name.clone(), packed_vrfs);
            }
        } else {
            let _ = apply_device_iteration(
                snapshot,
                &interner,
                &flags,
                tracks,
                &iter_tables,
                &mut packed_ribs,
                route_arena,
                rib_cache,
                &mut vrf_leaks,
            );
        }
    }

    // Eagerly release transient convergence protocol tables before BGP packing & FIB compilation.
    drop(tables.ospf_state);
    drop(tables.isis_tables);
    drop(tables.eigrp_tables);
    drop(tables.rip_tables);
    drop(tables.ospfv3_tables);
    drop(ospf_ctx);
    drop(bgp_ctx);
    drop(rip_peerings);
    drop(ospfv3_adjacencies);
    drop(dirty);

    record_active_rib_exports_in_bgp_loc(
        snapshot,
        &packed_ribs,
        &mut tables.bgp_tables,
        route_arena,
    );
    rib_cache.prune_dead();

    let packed_bgp_loc = tables.bgp_tables;
    let packed_bgp_multipath_overrides = tables.bgp_multipath_overrides;
    let packed_backup_bgp_overrides = tables.bgp_all_overrides;
    let total_rib_routes = count_packed_rib_routes(&packed_ribs, route_arena);

    let compiled_policy_bytes = if flags.has_bgp() {
        let mut seen_ptrs: FxHashSet<usize> = FxHashSet::default();
        let mut total = 0usize;
        for dev in snapshot.devices().values() {
            let ptr = Arc::as_ptr(&dev.neutral.policy) as usize;
            if seen_ptrs.insert(ptr) {
                let pol = &dev.neutral.policy;
                total += pol.route_policies.len() * 128
                    + pol.prefix_lists.len() * 64
                    + pol.community_lists.len() * 64
                    + pol.as_path_lists.len() * 64;
            }
        }
        total
    } else {
        0
    };

    ControlPlaneOutput {
        route_arena: RouteArena::new(),
        packed_ribs,
        total_rib_routes,
        packed_bgp_loc,
        packed_bgp_multipath_overrides,
        packed_backup_bgp_overrides,
        isis_adjacencies,
        eigrp_adjacencies,
        evpn_ribs: tables.evpn_tables,
        vrf_leaks,
        report: DataplaneReport {
            converged,
            iterations: iterations_run,
            non_convergent_nodes: last_changed_nodes.into_iter().collect(),
            epoch_cycle: None,
        },
        compiled_policy_bytes,
        dirty_recomputations: 0,
    }
}

/// Computes the closed routing-adjacency cone reachable from `seed_nodes` across the
/// union of `parent_topology` and `delta_topology` (L3 edges, tunnel edges, host gateways,
/// BGP neighbor IP targets, and EVPN route-target peers).
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn compute_dirty_cone(
    parent_snapshot: &NetworkSnapshot,
    parent_topology: &SynthesizedTopology,
    delta_snapshot: &NetworkSnapshot,
    delta_topology: &SynthesizedTopology,
    explicit_seeds: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut seeds = explicit_seeds.clone();
    if seeds.is_empty() {
        for (name, dev) in delta_snapshot.devices() {
            let changed = parent_snapshot
                .devices()
                .get(name)
                .is_none_or(|p| p.neutral != dev.neutral || p.vendor_ext != dev.vendor_ext);
            if changed {
                seeds.insert(name.clone());
            }
        }
        for name in parent_snapshot.devices().keys() {
            if !delta_snapshot.devices().contains_key(name) {
                seeds.insert(name.clone());
            }
        }
        for (name, host) in delta_snapshot.hosts() {
            let changed = parent_snapshot.hosts().get(name) != Some(host);
            if changed {
                seeds.insert(name.clone());
            }
        }
        for name in parent_snapshot.hosts().keys() {
            if !delta_snapshot.hosts().contains_key(name) {
                seeds.insert(name.clone());
            }
        }
        if parent_snapshot.external_bgp_announcements()
            != delta_snapshot.external_bgp_announcements()
        {
            for ann in parent_snapshot
                .external_bgp_announcements()
                .iter()
                .chain(delta_snapshot.external_bgp_announcements().iter())
            {
                let in_parent = parent_snapshot.external_bgp_announcements().contains(ann);
                let in_delta = delta_snapshot.external_bgp_announcements().contains(ann);
                if in_parent != in_delta {
                    seeds.insert(ann.dst_node.clone());
                }
            }
        }
    }

    let mut adj: FxHashMap<String, Vec<String>> = FxHashMap::default();
    let mut link = |a: &str, b: &str| {
        if a != b {
            adj.entry(a.to_owned()).or_default().push(b.to_owned());
            adj.entry(b.to_owned()).or_default().push(a.to_owned());
        }
    };

    for topo in [parent_topology, delta_topology] {
        for edge in topo.layer3.edges() {
            link(&edge.node1.node, &edge.node2.node);
        }
        for te in &topo.tunnel_edges {
            link(&te.node1.node, &te.node2.node);
        }
    }

    // Add BGP neighbor IP edges and EVPN route-target peer edges across both snapshots.
    for snap in [parent_snapshot, delta_snapshot] {
        let mut ip_owners: FxHashMap<IpAddr, Vec<&str>> = FxHashMap::default();
        let mut rt_peers: FxHashMap<&str, Vec<&str>> = FxHashMap::default();
        for (name, dev) in snap.devices() {
            for iface in dev.neutral.interfaces.values() {
                for pfx in iface.ipv4_addresses() {
                    ip_owners
                        .entry(IpAddr::V4(pfx.addr()))
                        .or_default()
                        .push(name.as_str());
                }
                for pfx in iface.ipv6_addresses() {
                    ip_owners
                        .entry(IpAddr::V6(pfx.addr()))
                        .or_default()
                        .push(name.as_str());
                }
            }
            if let Some(ov) = dev.neutral.overlays.as_deref() {
                for vni in ov.vxlan_vnis.values() {
                    for rt in vni.import_rts.iter().chain(vni.export_rts.iter()) {
                        rt_peers.entry(rt.as_str()).or_default().push(name.as_str());
                    }
                }
            }
        }
        for (name, dev) in snap.devices() {
            for bgp in &dev.neutral.routing.bgp_processes {
                for peer_ip in bgp.neighbors.keys() {
                    if let Some(owners) = ip_owners.get(peer_ip) {
                        for &owner in owners {
                            link(name, owner);
                        }
                    }
                }
            }
        }
        for peers in rt_peers.values() {
            if let Some(&first) = peers.first() {
                for &other in &peers[1..] {
                    link(first, other);
                }
            }
        }
    }

    let mut cone: BTreeSet<String> = BTreeSet::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    for s in seeds {
        if cone.insert(s.clone()) {
            queue.push_back(s);
        }
    }
    while let Some(node) = queue.pop_front() {
        if let Some(nbrs) = adj.get(&node) {
            for nbr in nbrs {
                if cone.insert(nbr.clone()) {
                    queue.push_back(nbr.clone());
                }
            }
        }
    }
    cone
}

pub(super) fn build_dirty_cone_snapshot(
    delta_snapshot: &NetworkSnapshot,
    dirty_cone: &BTreeSet<String>,
) -> NetworkSnapshot {
    let mut sub = NetworkSnapshot::new();
    for node in dirty_cone {
        if let Some(dev) = delta_snapshot.devices().get(node) {
            sub = sub.with_device(node.clone(), dev.clone());
        } else if let Some(host) = delta_snapshot.hosts().get(node) {
            sub = sub.with_host(host.clone());
        }
    }
    for ann in delta_snapshot.external_bgp_announcements() {
        if dirty_cone.contains(&ann.dst_node) {
            sub = sub.with_external_bgp_announcement(ann.clone());
        }
    }
    if let Some(l1) = delta_snapshot.raw_layer1() {
        let mut sub_l1 = hier_config_topology::Layer1Topology::new();
        for (a, b) in l1.edges_iter() {
            if dirty_cone.contains(&a.node) && dirty_cone.contains(&b.node) {
                sub_l1.add_edge(hier_config_topology::Layer1Edge::new(a.clone(), b.clone()));
            }
        }
        if !sub_l1.is_empty() {
            sub = sub.with_layer1(sub_l1);
        }
    }
    sub
}

/// Parent converged state inputs for incremental what-if fork convergence.
#[derive(Debug)]
pub struct ForkParentState<'a> {
    pub snapshot: &'a NetworkSnapshot,
    pub topology: &'a SynthesizedTopology,
    pub route_arena: &'a Arc<RouteArena>,
    pub packed_ribs: &'a BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    pub packed_bgp_loc: &'a BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    pub packed_bgp_multipath: &'a BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    pub packed_backup_bgp: &'a BTreeMap<String, BTreeMap<String, PackedBgpTable>>,
    pub isis_adjacencies: &'a [IsisAdjacency],
    pub eigrp_adjacencies: &'a [EigrpAdjacency],
    pub evpn_ribs: &'a CompactEvpnTables,
    pub vrf_leaks: &'a BTreeMap<String, Vec<CrossVrfRouteProvenance>>,
}

/// Converges `delta_snapshot` incrementally from `parent` by forking `parent.route_arena`
/// in `O(1)` (`RouteArena::fork_from_arc`), recomputing only the dirty routing cone, and
/// reusing outside-cone `PackedVrfRib` (`Arc::ptr_eq`) and `PackedBgpTable` entries verbatim.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
pub fn converge_control_plane_forked(
    parent: &ForkParentState<'_>,
    delta_snapshot: &NetworkSnapshot,
    delta_topology: &SynthesizedTopology,
    explicit_seeds: &BTreeSet<String>,
    max_iterations: usize,
    tracks: &TrackEvaluator,
    enable_bgp_fast_paths: bool,
    filters: &ControlPlaneFilters,
) -> ControlPlaneOutput {
    let dirty_cone = compute_dirty_cone(
        parent.snapshot,
        parent.topology,
        delta_snapshot,
        delta_topology,
        explicit_seeds,
    );
    let total_nodes = delta_snapshot.devices().len() + delta_snapshot.hosts().len();
    let forked_arena = RouteArena::fork_from_arc(parent.route_arena);

    // Check if any outside-cone node has EVPN tables (if so, fall back to full-snapshot
    // convergence on the forked arena so CompactEvpnTables stays complete).
    let outside_has_evpn = parent
        .snapshot
        .devices()
        .keys()
        .any(|n| !dirty_cone.contains(n) && parent.evpn_ribs.contains_device(n));

    let use_subgraph = !dirty_cone.is_empty()
        && dirty_cone.len() < total_nodes
        && !outside_has_evpn
        && delta_snapshot.endpoint_locations().is_empty();

    if !use_subgraph {
        let mut workspace = EpochConvergenceWorkspace {
            route_arena: forked_arena,
            rib_cache: SharedRibCache::new(),
        };
        let mut out = converge_control_plane_with_workspace(
            delta_snapshot,
            delta_topology,
            max_iterations,
            tracks,
            enable_bgp_fast_paths,
            None,
            filters,
            &mut workspace,
        );
        out.route_arena = workspace.route_arena;
        out.dirty_recomputations = dirty_cone.len().max(1);
        return out;
    }

    let sub_snapshot = build_dirty_cone_snapshot(delta_snapshot, &dirty_cone);
    let sub_topology = sub_snapshot.synthesize();
    let mut workspace = EpochConvergenceWorkspace {
        route_arena: forked_arena,
        rib_cache: SharedRibCache::new(),
    };
    let mut sub_out = converge_control_plane_with_workspace(
        &sub_snapshot,
        &sub_topology,
        max_iterations,
        tracks,
        enable_bgp_fast_paths,
        None,
        filters,
        &mut workspace,
    );

    // Merge outside-cone parent RIB/BGP/IGP state verbatim (preserving Arc::ptr_eq).
    let mut packed_ribs = sub_out.packed_ribs;
    let mut packed_bgp_loc = sub_out.packed_bgp_loc;
    let mut packed_bgp_multipath = sub_out.packed_bgp_multipath_overrides;
    let mut packed_backup_bgp = sub_out.packed_backup_bgp_overrides;
    let mut vrf_leaks = sub_out.vrf_leaks;
    let mut isis_adjacencies = sub_out.isis_adjacencies;
    let mut eigrp_adjacencies = sub_out.eigrp_adjacencies;

    for (node, vrfs) in parent.packed_ribs {
        if !dirty_cone.contains(node)
            && (delta_snapshot.devices().contains_key(node)
                || delta_snapshot.hosts().contains_key(node))
        {
            packed_ribs.insert(node.clone(), vrfs.clone());
        }
    }
    for (node, vrfs) in parent.packed_bgp_loc {
        if !dirty_cone.contains(node) && delta_snapshot.devices().contains_key(node) {
            packed_bgp_loc.insert(node.clone(), vrfs.clone());
        }
    }
    for (node, vrfs) in parent.packed_bgp_multipath {
        if !dirty_cone.contains(node) && delta_snapshot.devices().contains_key(node) {
            packed_bgp_multipath.insert(node.clone(), vrfs.clone());
        }
    }
    for (node, vrfs) in parent.packed_backup_bgp {
        if !dirty_cone.contains(node) && delta_snapshot.devices().contains_key(node) {
            packed_backup_bgp.insert(node.clone(), vrfs.clone());
        }
    }
    for (node, leaks) in parent.vrf_leaks {
        if !dirty_cone.contains(node) && delta_snapshot.devices().contains_key(node) {
            vrf_leaks.insert(node.clone(), leaks.clone());
        }
    }
    for adj in parent.isis_adjacencies {
        if !dirty_cone.contains(&adj.node) && !dirty_cone.contains(&adj.remote_node) {
            isis_adjacencies.push(adj.clone());
        }
    }
    for adj in parent.eigrp_adjacencies {
        if !dirty_cone.contains(&adj.node) && !dirty_cone.contains(&adj.remote_node) {
            eigrp_adjacencies.push(adj.clone());
        }
    }

    let total_rib_routes = count_packed_rib_routes(&packed_ribs, &workspace.route_arena);
    sub_out.route_arena = workspace.route_arena;
    sub_out.packed_ribs = packed_ribs;
    sub_out.total_rib_routes = total_rib_routes;
    sub_out.packed_bgp_loc = packed_bgp_loc;
    sub_out.packed_bgp_multipath_overrides = packed_bgp_multipath;
    sub_out.packed_backup_bgp_overrides = packed_backup_bgp;
    sub_out.isis_adjacencies = isis_adjacencies;
    sub_out.eigrp_adjacencies = eigrp_adjacencies;
    sub_out.vrf_leaks = vrf_leaks;
    sub_out.dirty_recomputations = dirty_cone.len();
    sub_out
}
