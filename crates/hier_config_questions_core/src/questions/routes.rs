#[cfg(test)]
use super::RibNextHop;
use super::{
    AnswerRow, AnswerTable, AnswerValue, Arc, BuildHasher, ColumnIndices, ColumnarColumn,
    ColumnarTable, CompactNextHop, DEFAULT_VRF, Dataplane, Deserialize, HashMap, Hasher, IpAddr,
    Ipv4Addr, IrIpPrefix, LazyTableSegmentProvider, NetworkSnapshot, Ordering, PackedRibEntry,
    PackedVrfRib, PrefixId, RouteArena, RouteProtocol, RowSchema, Serialize, SynthesizedTopology,
    decode_compact_next_hop, fmt, matches_filter_list, route_protocol_name, str_list,
    switchport_mode_name,
};

// ============================================================================
// 4. RoutesQuestion, EdgesQuestion, InterfacePropertiesQuestion
// ============================================================================

define_question! {
    /// Batfish-analogous `routes` question inspecting active per-VRF RIB entries.
    pub struct RoutesQuestion {
        /// Node name filter (empty matches all devices and hosts).
        nodes: Vec<String> => set with_nodes,
        /// VRF name filter (empty matches all VRFs).
        vrfs: Vec<String> => set with_vrfs,
        /// Optional exact destination prefix filter.
        prefix: Option<IrIpPrefix> => const_some(IrIpPrefix) with_prefix,
        /// Optional protocol filter (empty matches all protocols).
        protocols: Vec<RouteProtocol> => set with_protocols,
        /// Optional maximum number of returned rows in canonical sorted order.
        limit: Option<usize> => const_some(usize) with_limit,
    }
}

impl RoutesQuestion {
    /// unpacked [`VrfRib`](hier_config_route_arena::VrfRib) caches and returns a
    /// canonically sorted columnar [`AnswerTable`].
    ///
    /// For large route tables (`> 2,048` rows), returns a lazily segmented
    /// [`AnswerTable`] backed directly by the [`Dataplane`]'s packed RIBs so
    /// chunk columnar buffers are only built on demand.
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        const LAZY_THRESHOLD_ROWS: usize = 2_048;
        const LAZY_CHUNK_TARGET_ROWS: usize = 200_000;
        const LAZY_CHUNK_MAX_VRFS: usize = 1;
        const ROUTES_SCHEMA_COLS: &[&str] = &[
            "admin_distance",
            "metric",
            "network",
            "next_hop_interface",
            "next_hop_ip",
            "next_hop_type",
            "next_vrf",
            "node",
            "protocol",
            "tag",
            "vrf",
        ];

        let columns = answer_columns! {
            "node": Str, "vrf": Str, "network": Str, "protocol": Str,
            "admin_distance": Int, "metric": Int, "next_hop_type": Str,
            "next_hop_ip": Str, "next_hop_interface": Str, "next_vrf": Str,
            "tag": Int,
        };

        if self.limit == Some(0) {
            return AnswerTable::from_sorted_rows("routes", columns, Vec::new());
        }

        let arena = dataplane.route_arena();
        let target_prefix_id: Option<PrefixId> = if let Some(prefix) = self.prefix {
            let Some(id) = arena.prefixes.lookup(prefix) else {
                return AnswerTable::from_sorted_rows("routes", columns, Vec::new());
            };
            Some(id)
        } else {
            None
        };

        let schema = RowSchema::from_sorted_static(ROUTES_SCHEMA_COLS);

        let mut vrf_entries: Vec<PackedVrfChunkEntry<'_>> = Vec::new();
        let mut shared_count_cache: HashMap<(usize, usize), usize, FastBuildHasher> =
            HashMap::with_hasher(FastBuildHasher);
        let mut total_rows = 0usize;
        'collect: for (node_name, vrf_ribs) in dataplane.packed_ribs() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            for (vrf_name, packed_rib) in vrf_ribs {
                if !matches_filter_list(&self.vrfs, vrf_name) {
                    continue;
                }
                let count = count_packed_rib_rows(
                    packed_rib,
                    arena,
                    target_prefix_id,
                    &self.protocols,
                    &mut shared_count_cache,
                );
                if count > 0 {
                    vrf_entries.push((node_name.as_str(), vrf_name.as_str(), packed_rib, count));
                    total_rows += count;
                    if self.limit.is_some_and(|lim| total_rows >= lim) {
                        break 'collect;
                    }
                }
            }
        }

        if vrf_entries.is_empty() {
            return AnswerTable::from_sorted_rows("routes", columns, Vec::new());
        }

        let effective_rows = self.limit.map_or(total_rows, |lim| total_rows.min(lim));
        if effective_rows <= LAZY_THRESHOLD_ROWS {
            let table = build_routes_columnar_chunk(
                &vrf_entries,
                arena,
                self.prefix,
                target_prefix_id,
                &self.protocols,
                self.limit,
                schema,
            );
            return AnswerTable::from_columnar("routes", columns, table);
        }

        // Partition filtered (node, vrf) entries into contiguous chunks so exact
        // deterministic `(node, vrf, ...)` order is preserved and each lazy chunk
        // stays bounded in RAM (~200K rows / <=32 VRFs).
        let target_rows = LAZY_CHUNK_TARGET_ROWS.min(effective_rows.div_ceil(4).max(1));
        let mut chunks: Vec<Vec<(String, String)>> = Vec::new();
        let mut chunk_ends: Vec<usize> = Vec::new();
        let mut cur_chunk: Vec<(String, String)> = Vec::new();
        let mut cur_rows = 0usize;
        let mut cumulative_rows = 0usize;

        for &(node_name, vrf_name, _, vrf_rows) in &vrf_entries {
            if !cur_chunk.is_empty()
                && (cur_rows + vrf_rows > target_rows || cur_chunk.len() >= LAZY_CHUNK_MAX_VRFS)
            {
                cumulative_rows += cur_rows;
                chunks.push(std::mem::take(&mut cur_chunk));
                chunk_ends.push(cumulative_rows.min(effective_rows));
                cur_rows = 0;
            }
            cur_chunk.push((node_name.to_owned(), vrf_name.to_owned()));
            cur_rows += vrf_rows;
        }
        if !cur_chunk.is_empty() {
            cumulative_rows += cur_rows;
            chunks.push(cur_chunk);
            chunk_ends.push(cumulative_rows.min(effective_rows));
        }

        let provider = Arc::new(PackedRoutesSegmentProvider {
            dataplane: dataplane.clone(),
            chunks,
            prefix_filter: self.prefix,
            target_prefix_id,
            protocols: self.protocols.clone(),
            schema,
            sorted_remote_cache: std::sync::Mutex::new(HashMap::with_hasher(FastBuildHasher)),
        });
        AnswerTable::new("routes", columns).with_lazy_segmented_columnar(
            provider,
            chunk_ends,
            effective_rows,
        )
    }

    /// Executes the `routes` query enriched with structured `winning_reason`
    /// (`local_pref`, `as_path_len`, `origin`, `med`, `ebgp_over_ibgp`,
    /// `igp_metric`, `router_id`, `admin_distance`) and resolved `citation`
    /// provenance columns.
    #[must_use]
    pub fn execute_with_citations(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "network": Str, "protocol": Str,
            "admin_distance": Int, "metric": Int, "next_hop_type": Str,
            "next_hop_ip": Str, "next_hop_interface": Str, "next_vrf": Str,
            "tag": Int, "winning_reason": Str, "citation": Obj,
        };
        if self.limit == Some(0) {
            return AnswerTable::new("routes", columns);
        }
        let snapshot = dataplane.snapshot();
        let mut rows = Vec::new();
        'outer: for (node_name, vrf_ribs) in dataplane.ribs() {
            if !matches_filter_list(&self.nodes, node_name) {
                continue;
            }
            for (vrf_name, vrf_rib) in vrf_ribs {
                if !matches_filter_list(&self.vrfs, vrf_name) {
                    continue;
                }
                for route in vrf_rib.all_routes() {
                    if let Some(filter_prefix) = self.prefix
                        && route.prefix != filter_prefix
                    {
                        continue;
                    }
                    if !self.protocols.is_empty() && !self.protocols.contains(&route.protocol) {
                        continue;
                    }
                    let (nh_type, nh_ip, nh_iface, next_vrf) = {
                        use hier_config_route_arena::RibNextHop;
                        match &route.next_hop {
                            RibNextHop::Connected { interface } => {
                                ("connected", None, Some(interface.clone()), None)
                            }
                            RibNextHop::Ip { address } => {
                                ("ip", Some(address.to_string()), None, None)
                            }
                            RibNextHop::Interface { interface } => {
                                ("interface", None, Some(interface.clone()), None)
                            }
                            RibNextHop::InterfaceAndIp { interface, address } => (
                                "interface_and_ip",
                                Some(address.to_string()),
                                Some(interface.clone()),
                                None,
                            ),
                            RibNextHop::Discard => ("discard", None, None, None),
                            RibNextHop::NextVrf { vrf } => {
                                ("next_vrf", None, None, Some(vrf.clone()))
                            }
                        }
                    };
                    let winning_reason = crate::citations::compute_rib_winning_reason(
                        route, dataplane, node_name, vrf_name,
                    );
                    let citation = crate::citations::resolve_route_citation(
                        snapshot,
                        node_name,
                        route.prefix,
                        route,
                    )
                    .map_or(AnswerValue::Null, |c| {
                        crate::citations::citation_to_answer_value(&c)
                    });
                    rows.push(answer_row! {
                        "node" => node_name.as_str(),
                        "vrf" => vrf_name.as_str(),
                        "network" => route.prefix.to_string(),
                        "protocol" => route_protocol_name(route.protocol),
                        "admin_distance" => i64::from(route.admin_distance),
                        "metric" => i64::from(route.metric),
                        "next_hop_type" => nh_type,
                        "next_hop_ip" => nh_ip,
                        "next_hop_interface" => nh_iface,
                        "next_vrf" => next_vrf,
                        "tag" => route.tag.map(i64::from),
                        "winning_reason" => winning_reason,
                        "citation" => citation,
                    });
                    if self.limit.is_some_and(|lim| rows.len() >= lim) {
                        break 'outer;
                    }
                }
            }
        }
        AnswerTable::new("routes", columns).with_rows(rows)
    }
}

#[derive(Default, Clone, Copy)]
struct FastBuildHasher;

struct FastHasher(u64);

impl BuildHasher for FastBuildHasher {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastHasher(0)
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.0 = h;
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ u64::from(i)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

const fn route_protocol_index(protocol: RouteProtocol) -> usize {
    match protocol {
        RouteProtocol::Connected => 0,
        RouteProtocol::Static => 1,
        RouteProtocol::Ospf => 2,
        RouteProtocol::OspfInterArea => 3,
        RouteProtocol::OspfE1 => 4,
        RouteProtocol::OspfE2 => 5,
        RouteProtocol::IsisL1 => 6,
        RouteProtocol::IsisL2 => 7,
        RouteProtocol::EigrpInternal => 8,
        RouteProtocol::EigrpExternal => 9,
        RouteProtocol::Rip => 10,
        RouteProtocol::Ebgp => 11,
        RouteProtocol::Ibgp => 12,
        RouteProtocol::EvpnType5 => 13,
    }
}

type PackedVrfChunkEntry<'a> = (&'a str, &'a str, &'a PackedVrfRib, usize);

fn count_packed_rib_rows(
    packed_rib: &PackedVrfRib,
    arena: &RouteArena,
    target_prefix_id: Option<PrefixId>,
    protocols: &[RouteProtocol],
    shared_count_cache: &mut HashMap<(usize, usize), usize, FastBuildHasher>,
) -> usize {
    let neighbors_len = packed_rib.neighbors().len();
    let count_entry = |entry: &PackedRibEntry| -> usize {
        if !protocols.is_empty() && !protocols.contains(&entry.protocol()) {
            return 0;
        }
        if arena.prefixes.get(entry.prefix).is_none() {
            return 0;
        }
        let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
            return 0;
        };
        let mut count = 0usize;
        for &nh in nhs {
            if let CompactNextHop::Ip { neighbor } = nh
                && usize::from(neighbor.0) >= neighbors_len
            {
                continue;
            }
            count += 1;
        }
        count
    };

    if let Some(pid) = target_prefix_id {
        return packed_rib
            .lookup_prefix_id(pid)
            .iter()
            .map(count_entry)
            .sum();
    }

    if protocols.is_empty() {
        let shared = packed_rib.shared_remote();
        let key = (shared.as_ptr() as usize, neighbors_len);
        let shared_rows = *shared_count_cache
            .entry(key)
            .or_insert_with(|| shared.iter().map(count_entry).sum());
        let shadowed = packed_rib.shadowed_remote();
        let shadowed_rows: usize = if shadowed.is_empty() {
            0
        } else {
            shadowed
                .iter()
                .map(|&pid| {
                    let start =
                        hier_config_simd::partition_point_u32_key_simd(shared, pid.0, |entry| {
                            entry.prefix.0
                        });
                    let mut sum = 0usize;
                    let mut i = start;
                    while i < shared.len() && shared[i].prefix == pid {
                        sum += count_entry(&shared[i]);
                        i += 1;
                    }
                    sum
                })
                .sum()
        };
        let local_rows: usize = packed_rib.local_entries().iter().map(count_entry).sum();
        return shared_rows - shadowed_rows + local_rows;
    }

    packed_rib.iter().map(count_entry).sum()
}

struct PackedRoutesSegmentProvider {
    dataplane: Dataplane,
    chunks: Vec<Vec<(String, String)>>,
    prefix_filter: Option<IrIpPrefix>,
    target_prefix_id: Option<PrefixId>,
    protocols: Vec<RouteProtocol>,
    schema: Arc<RowSchema>,
    /// Per-`shared_remote.as_ptr()` indices sorted by ASCII prefix string, so repeated
    /// `row_at` calls across sibling devices avoid re-sorting 10k+ remote routes.
    sorted_remote_cache: std::sync::Mutex<HashMap<usize, Arc<[u32]>, FastBuildHasher>>,
}

impl fmt::Debug for PackedRoutesSegmentProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackedRoutesSegmentProvider")
            .field("chunk_count", &self.chunks.len())
            .field("prefix_filter", &self.prefix_filter)
            .field("protocols", &self.protocols)
            .finish_non_exhaustive()
    }
}

impl LazyTableSegmentProvider for PackedRoutesSegmentProvider {
    fn chunk_count(&self) -> usize {
        self.chunks.len()
    }

    fn build_chunk(&self, chunk_idx: usize) -> Arc<ColumnarTable> {
        let arena = self.dataplane.route_arena();
        let packed_ribs = self.dataplane.packed_ribs();
        let entries: Vec<PackedVrfChunkEntry<'_>> = self.chunks[chunk_idx]
            .iter()
            .filter_map(|(node, vrf)| {
                let rib = packed_ribs.get(node)?.get(vrf)?;
                let est = match self.target_prefix_id {
                    Some(pid) => rib.lookup_prefix_id(pid).len(),
                    None => rib.len(),
                };
                Some((node.as_str(), vrf.as_str(), rib, est))
            })
            .collect();
        build_routes_columnar_chunk(
            &entries,
            arena,
            self.prefix_filter,
            self.target_prefix_id,
            &self.protocols,
            None,
            Arc::clone(&self.schema),
        )
    }

    #[allow(
        clippy::cognitive_complexity,
        clippy::too_many_lines,
        clippy::items_after_statements,
        clippy::type_complexity,
        clippy::similar_names
    )]
    fn row_at(&self, chunk_idx: usize, local_idx: usize) -> Option<AnswerRow> {
        let [(node_name, vrf_name)] = self.chunks.get(chunk_idx)?.as_slice() else {
            return None;
        };
        let arena = self.dataplane.route_arena();
        let rib = self.dataplane.packed_ribs().get(node_name)?.get(vrf_name)?;
        let neighbors = rib.neighbors();
        let ifaces = rib.ifaces();
        let next_vrfs = rib.next_vrfs();

        struct StackBuf {
            buf: [u8; 48],
            len: usize,
        }
        impl fmt::Write for StackBuf {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let bytes = s.as_bytes();
                let end = self.len + bytes.len();
                if end > self.buf.len() {
                    return Err(fmt::Error);
                }
                self.buf[self.len..end].copy_from_slice(bytes);
                self.len = end;
                Ok(())
            }
        }
        #[inline]
        fn fmt_pfx_stack(arena: &RouteArena, pid: PrefixId) -> StackBuf {
            let mut sb = StackBuf {
                buf: [0u8; 48],
                len: 0,
            };
            match arena.prefixes.get(pid) {
                Some(IrIpPrefix::V4(v4)) => {
                    sb.len = write_ipv4_prefix(&mut sb.buf, v4);
                }
                Some(IrIpPrefix::V6(v6)) => {
                    use fmt::Write as _;
                    let _ = write!(&mut sb, "{v6}");
                }
                None => {}
            }
            sb
        }
        let decode_nh =
            |nh: CompactNextHop| -> (&'static str, Option<String>, Option<&str>, Option<&str>) {
                let (ty, ip, iface, nv) = decode_compact_next_hop(nh, ifaces, neighbors, next_vrfs);
                (ty, ip.map(|a| a.to_string()), iface, nv)
            };
        let cmp_tie = |&(ea, nha): &(PackedRibEntry, CompactNextHop),
                       &(eb, nhb): &(PackedRibEntry, CompactNextHop)|
         -> Ordering {
            let proto_ord =
                route_protocol_name(ea.protocol()).cmp(route_protocol_name(eb.protocol()));
            if proto_ord != Ordering::Equal {
                return proto_ord;
            }
            let ad_ord = ea.admin_distance().cmp(&eb.admin_distance());
            if ad_ord != Ordering::Equal {
                return ad_ord;
            }
            let (ma, ta) = rib.decode_metric_tag(ea);
            let (mb, tb) = rib.decode_metric_tag(eb);
            let metric_ord = ma.cmp(&mb);
            if metric_ord != Ordering::Equal {
                return metric_ord;
            }
            let (ta_s, ipa, ifa, nva) = decode_nh(nha);
            let (tb_s, ipb, ifb, nvb) = decode_nh(nhb);
            ta_s.cmp(tb_s)
                .then_with(|| ipa.cmp(&ipb))
                .then_with(|| ifa.cmp(&ifb))
                .then_with(|| nva.cmp(&nvb))
                .then_with(|| ta.cmp(&tb))
        };

        let build_row = |entry: PackedRibEntry, nh: CompactNextHop| -> AnswerRow {
            let (metric, tag) = rib.decode_metric_tag(entry);
            let (nh_type, nh_ip, nh_iface, next_vrf) = decode_nh(nh);
            let network_str = arena
                .prefixes
                .get(entry.prefix)
                .map_or_else(String::new, |p| p.to_string());
            answer_row! {
                "node" => node_name.as_str(), "vrf" => vrf_name.as_str(),
                "network" => network_str,
                "protocol" => route_protocol_name(entry.protocol()),
                "admin_distance" => u64::from(entry.admin_distance()),
                "metric" => u64::from(metric), "next_hop_type" => nh_type,
                "next_hop_ip" => nh_ip.map_or(AnswerValue::Null, AnswerValue::String),
                "next_hop_interface" => nh_iface.map_or(AnswerValue::Null, |s| AnswerValue::String(s.to_owned())),
                "next_vrf" => next_vrf.map_or(AnswerValue::Null, |s| AnswerValue::String(s.to_owned())),
                "tag" => tag.map_or(AnswerValue::Null, AnswerValue::from),
            }
        };

        let valid_nhs = |entry: PackedRibEntry| {
            arena
                .next_hop_groups
                .get(entry.nh_group)
                .into_iter()
                .flatten()
                .copied()
                .filter(|nh| {
                    !matches!(nh, CompactNextHop::Ip { neighbor } if usize::from(neighbor.0) >= neighbors.len())
                })
        };

        // Fast path: reuse cached ASCII-prefix-sorted index of `shared_remote` and merge
        // with the small `local_entries` slice in O(1) extra memory.
        let shared = rib.shared_remote();
        if self.target_prefix_id.is_none() && self.protocols.is_empty() && shared.len() >= 64 {
            let key = shared.as_ptr() as usize;
            let order: Arc<[u32]> = {
                let mut guard = self
                    .sorted_remote_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Arc::clone(guard.entry(key).or_insert_with(|| {
                    let mut keyed: Vec<(StackBuf, u32)> = shared
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| arena.prefixes.get(e.prefix).is_some())
                        .map(|(i, e)| {
                            #[allow(clippy::cast_possible_truncation)]
                            (fmt_pfx_stack(arena, e.prefix), i as u32)
                        })
                        .collect();
                    keyed.sort_unstable_by(|(sa, _), (sb, _)| {
                        sa.buf[..sa.len].cmp(&sb.buf[..sb.len])
                    });
                    Arc::from(keyed.into_iter().map(|(_, i)| i).collect::<Vec<u32>>())
                }))
            };

            let mut local_groups: Vec<(StackBuf, PrefixId, Vec<(PackedRibEntry, CompactNextHop)>)> =
                Vec::new();
            let locals = rib.local_entries();
            let mut li = 0usize;
            while li < locals.len() {
                let pid = locals[li].prefix;
                let start = li;
                li += 1;
                while li < locals.len() && locals[li].prefix == pid {
                    li += 1;
                }
                if arena.prefixes.get(pid).is_none() {
                    continue;
                }
                let grp: Vec<_> = locals[start..li]
                    .iter()
                    .flat_map(|&entry| valid_nhs(entry).map(move |nh| (entry, nh)))
                    .collect();
                if !grp.is_empty() {
                    local_groups.push((fmt_pfx_stack(arena, pid), pid, grp));
                }
            }
            local_groups
                .sort_unstable_by(|(sa, _, _), (sb, _, _)| sa.buf[..sa.len].cmp(&sb.buf[..sb.len]));

            let mut pos = 0usize;
            let mut r_idx = 0usize;
            let mut l_idx = 0usize;
            let mut chosen: Option<(PackedRibEntry, CompactNextHop)> = None;
            while r_idx < order.len() || l_idx < local_groups.len() {
                while r_idx < order.len()
                    && rib.is_remote_shadowed(shared[order[r_idx] as usize].prefix)
                {
                    r_idx += 1;
                }
                let take_local = if r_idx >= order.len() {
                    l_idx < local_groups.len()
                } else if l_idx >= local_groups.len() {
                    false
                } else {
                    let r_sb = fmt_pfx_stack(arena, shared[order[r_idx] as usize].prefix);
                    let l_sb = &local_groups[l_idx].0;
                    l_sb.buf[..l_sb.len] < r_sb.buf[..r_sb.len]
                };
                if take_local {
                    let (_, _, ref mut grp) = local_groups[l_idx];
                    if local_idx < pos + grp.len() {
                        if grp.len() > 1 {
                            grp.sort_unstable_by(&cmp_tie);
                        }
                        chosen = Some(grp[local_idx - pos]);
                        break;
                    }
                    pos += grp.len();
                    l_idx += 1;
                } else if r_idx < order.len() {
                    let r_pid = shared[order[r_idx] as usize].prefix;
                    let group_start = r_idx;
                    r_idx += 1;
                    while r_idx < order.len() && shared[order[r_idx] as usize].prefix == r_pid {
                        r_idx += 1;
                    }
                    let group_rows: usize = order[group_start..r_idx]
                        .iter()
                        .map(|&oi| valid_nhs(shared[oi as usize]).count())
                        .sum();
                    if local_idx < pos + group_rows {
                        let mut grp: Vec<_> = order[group_start..r_idx]
                            .iter()
                            .flat_map(|&oi| {
                                let e = shared[oi as usize];
                                valid_nhs(e).map(move |nh| (e, nh))
                            })
                            .collect();
                        if grp.len() > 1 {
                            grp.sort_unstable_by(&cmp_tie);
                        }
                        chosen = Some(grp[local_idx - pos]);
                        break;
                    }
                    pos += group_rows;
                }
            }
            let (entry, nh) = chosen?;
            return Some(build_row(entry, nh));
        }

        let mut rows: Vec<(PackedRibEntry, CompactNextHop)> = Vec::with_capacity(rib.len());
        let mut collect = |entry: PackedRibEntry| {
            if (!self.protocols.is_empty() && !self.protocols.contains(&entry.protocol()))
                || arena.prefixes.get(entry.prefix).is_none()
            {
                return;
            }
            rows.extend(valid_nhs(entry).map(|nh| (entry, nh)));
        };
        if let Some(pid) = self.target_prefix_id {
            for entry in rib.lookup_prefix_id(pid) {
                collect(*entry);
            }
        } else {
            for entry in rib.iter() {
                collect(*entry);
            }
        }
        if local_idx >= rows.len() {
            return None;
        }

        let (_, &mut (entry, nh), _) = rows.select_nth_unstable_by(local_idx, |a, b| {
            if a.0.prefix != b.0.prefix {
                let sa = fmt_pfx_stack(arena, a.0.prefix);
                let sb = fmt_pfx_stack(arena, b.0.prefix);
                let ord = sa.buf[..sa.len].cmp(&sb.buf[..sb.len]);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            cmp_tie(a, b)
        });

        Some(build_row(entry, nh))
    }
}

const ROUTE_ADAPTIVE_COL_COUNT: usize = 9;

/// Streaming column index builder that stays zero-allocation (`Constant`) as long
/// as every pushed row shares the same pool index, and lazily materializes a
/// dense [`ColumnIndices`] buffer only if a second distinct value appears.
pub(super) enum AdaptiveIndices {
    Empty,
    Constant { val_id: u32, len: usize },
    Dense(ColumnIndices),
}

impl AdaptiveIndices {
    #[inline]
    pub(super) fn push(&mut self, idx: u32, est_rows: usize) {
        match self {
            Self::Dense(indices) => indices.push(idx),
            Self::Constant { val_id, len } => {
                if *val_id == idx {
                    *len += 1;
                } else {
                    self.materialize_and_push(idx, est_rows);
                }
            }
            Self::Empty => {
                *self = Self::Constant {
                    val_id: idx,
                    len: 1,
                };
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn materialize_and_push(&mut self, idx: u32, est_rows: usize) {
        let Self::Constant { val_id, len } = *self else {
            unreachable!();
        };
        let cap = est_rows.max(len + 1);
        let indices = if let (Ok(old_v), Ok(new_v)) = (u8::try_from(val_id), u8::try_from(idx)) {
            let mut vec = Vec::with_capacity(cap);
            vec.resize(len, old_v);
            vec.push(new_v);
            ColumnIndices::U8(vec)
        } else if let (Ok(old_v), Ok(new_v)) = (u16::try_from(val_id), u16::try_from(idx)) {
            let mut vec = Vec::with_capacity(cap);
            vec.resize(len, old_v);
            vec.push(new_v);
            ColumnIndices::U16(vec)
        } else {
            let mut vec = Vec::with_capacity(cap);
            vec.resize(len, val_id);
            vec.push(idx);
            ColumnIndices::U32(vec)
        };
        *self = Self::Dense(indices);
    }

    pub(super) fn into_column(self, mut pool: Vec<AnswerValue>) -> ColumnarColumn {
        match self {
            Self::Empty => ColumnarColumn::constant(AnswerValue::Null, 0),
            Self::Constant { val_id, len } => {
                ColumnarColumn::constant(pool.swap_remove(val_id as usize), len)
            }
            Self::Dense(indices) => ColumnarColumn::new(pool, indices),
        }
    }
}

pub(super) fn rle_or_constant_column(
    ends: Vec<usize>,
    mut values: Vec<AnswerValue>,
    row_count: usize,
) -> ColumnarColumn {
    if values.is_empty() {
        ColumnarColumn::constant(AnswerValue::Null, 0)
    } else if values.len() == 1 {
        ColumnarColumn::constant(values.swap_remove(0), row_count)
    } else {
        ColumnarColumn::rle(ends, values)
    }
}

#[inline]
fn intern_str_col(
    s: &str,
    pool: &mut Vec<AnswerValue>,
    map: &mut HashMap<String, u32, FastBuildHasher>,
) -> u32 {
    if let Some(&id) = map.get(s) {
        return id;
    }
    let id = u32::try_from(pool.len()).unwrap_or(u32::MAX);
    let owned = s.to_owned();
    pool.push(AnswerValue::String(owned.clone()));
    map.insert(owned, id);
    id
}

#[inline]
fn intern_ip_col(
    addr: IpAddr,
    pool: &mut Vec<AnswerValue>,
    map: &mut HashMap<IpAddr, u32, FastBuildHasher>,
) -> u32 {
    *map.entry(addr).or_insert_with(|| {
        let id = u32::try_from(pool.len()).unwrap_or(u32::MAX);
        pool.push(AnswerValue::String(format_ip_addr_fast(addr)));
        id
    })
}

#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]
fn build_routes_columnar_chunk(
    chunk: &[PackedVrfChunkEntry<'_>],
    arena: &RouteArena,
    prefix_filter: Option<IrIpPrefix>,
    target_prefix_id: Option<PrefixId>,
    protocols: &[RouteProtocol],
    limit: Option<usize>,
    schema: Arc<RowSchema>,
) -> Arc<ColumnarTable> {
    // Declared column order after (node, vrf), which are already sorted by `dataplane.packed_ribs()`
    // and encoded separately as RLE/Constant columns.
    // Adaptive column slots:
    // 0: admin_distance, 1: metric, 2: network, 3: next_hop_interface,
    // 4: next_hop_ip, 5: next_hop_type, 6: next_vrf, 7: protocol, 8: tag
    const ROUTES_SORT_INDICES: [usize; 9] = [2, 7, 0, 1, 5, 4, 3, 6, 8];
    const NULL_ID: u32 = 0;
    const NH_CONNECTED_ID: u32 = 0;
    const NH_IP_ID: u32 = 1;
    const NH_INTERFACE_ID: u32 = 2;
    const NH_INTERFACE_AND_IP_ID: u32 = 3;
    const NH_DISCARD_ID: u32 = 4;
    const NH_NEXT_VRF_ID: u32 = 5;

    let est_rows: usize = match limit {
        Some(cap) => cap.min(chunk.iter().map(|&(_, _, _, c)| c).sum()),
        None => chunk.iter().map(|&(_, _, _, c)| c).sum(),
    };

    let net_cap = est_rows.min(1_024);
    let ip_cap = est_rows.min(256);
    let iface_cap = est_rows.min(64);
    let metric_cap = est_rows.min(32);
    let small_cap = est_rows.min(16);

    let mut pools: [Vec<AnswerValue>; ROUTE_ADAPTIVE_COL_COUNT] = [
        Vec::with_capacity(small_cap),  // 0: admin_distance
        Vec::with_capacity(metric_cap), // 1: metric
        Vec::with_capacity(net_cap),    // 2: network
        vec![AnswerValue::Null],        // 3: next_hop_interface
        vec![AnswerValue::Null],        // 4: next_hop_ip
        vec![
            // 5: next_hop_type
            AnswerValue::String("connected".to_owned()),
            AnswerValue::String("ip".to_owned()),
            AnswerValue::String("interface".to_owned()),
            AnswerValue::String("interface_and_ip".to_owned()),
            AnswerValue::String("discard".to_owned()),
            AnswerValue::String("next_vrf".to_owned()),
        ],
        vec![AnswerValue::Null],              // 6: next_vrf
        Vec::with_capacity(est_rows.min(14)), // 7: protocol
        vec![AnswerValue::Null],              // 8: tag
    ];

    let mut adaptive: [AdaptiveIndices; ROUTE_ADAPTIVE_COL_COUNT] = [
        AdaptiveIndices::Empty, // 0: admin_distance
        AdaptiveIndices::Empty, // 1: metric
        AdaptiveIndices::Empty, // 2: network
        AdaptiveIndices::Empty, // 3: next_hop_interface
        AdaptiveIndices::Empty, // 4: next_hop_ip
        AdaptiveIndices::Empty, // 5: next_hop_type
        AdaptiveIndices::Empty, // 6: next_vrf
        AdaptiveIndices::Empty, // 7: protocol
        AdaptiveIndices::Empty, // 8: tag
    ];

    let mut node_rle_ends: Vec<usize> = Vec::with_capacity(chunk.len());
    let mut node_rle_values: Vec<AnswerValue> = Vec::with_capacity(chunk.len());
    let mut vrf_rle_ends: Vec<usize> = Vec::with_capacity(chunk.len().min(16));
    let mut vrf_rle_values: Vec<AnswerValue> = Vec::with_capacity(chunk.len().min(16));

    let mut protocol_ids = [u32::MAX; 14];
    let mut admin_dist_ids = [u32::MAX; 256];
    let mut prefix_ids: HashMap<PrefixId, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(net_cap, FastBuildHasher);
    let mut ip_ids: HashMap<IpAddr, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(ip_cap, FastBuildHasher);
    let mut iface_ids: HashMap<String, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(iface_cap, FastBuildHasher);
    let mut next_vrf_ids: HashMap<String, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(small_cap, FastBuildHasher);
    let mut metric_ids: HashMap<u32, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(metric_cap, FastBuildHasher);
    let mut tag_ids: HashMap<u32, u32, FastBuildHasher> =
        HashMap::with_capacity_and_hasher(small_cap, FastBuildHasher);

    let mut batch: Vec<[u32; ROUTE_ADAPTIVE_COL_COUNT]> = Vec::with_capacity(net_cap);
    let mut row_count = 0usize;

    for &(node_name, vrf_name, packed_rib, _) in chunk {
        batch.clear();
        let ifaces = packed_rib.ifaces();
        let neighbors = packed_rib.neighbors();
        let next_vrfs = packed_rib.next_vrfs();

        let mut decode_entry = |entry: &PackedRibEntry| {
            let protocol = entry.protocol();
            if !protocols.is_empty() && !protocols.contains(&protocol) {
                return;
            }
            let Some(prefix) = arena.prefixes.get(entry.prefix) else {
                return;
            };
            if let Some(target_prefix) = prefix_filter
                && prefix != target_prefix
            {
                return;
            }
            let Some(nhs) = arena.next_hop_groups.get(entry.nh_group) else {
                return;
            };

            let admin_distance = entry.admin_distance();
            let (metric, tag) = packed_rib.decode_metric_tag(*entry);

            let ad_slot = &mut admin_dist_ids[usize::from(admin_distance)];
            let ad_id = if *ad_slot == u32::MAX {
                let id = u32::try_from(pools[0].len()).unwrap_or(u32::MAX);
                pools[0].push(AnswerValue::from(admin_distance));
                *ad_slot = id;
                id
            } else {
                *ad_slot
            };

            let metric_id = *metric_ids.entry(metric).or_insert_with(|| {
                let id = u32::try_from(pools[1].len()).unwrap_or(u32::MAX);
                pools[1].push(AnswerValue::from(metric));
                id
            });

            let net_id = *prefix_ids.entry(entry.prefix).or_insert_with(|| {
                let id = u32::try_from(pools[2].len()).unwrap_or(u32::MAX);
                pools[2].push(AnswerValue::String(format_ip_prefix_fast(prefix)));
                id
            });

            let proto_slot = &mut protocol_ids[route_protocol_index(protocol)];
            let proto_id = if *proto_slot == u32::MAX {
                let id = u32::try_from(pools[7].len()).unwrap_or(u32::MAX);
                pools[7].push(AnswerValue::String(
                    route_protocol_name(protocol).to_owned(),
                ));
                *proto_slot = id;
                id
            } else {
                *proto_slot
            };

            let tag_id = match tag {
                None => NULL_ID,
                Some(t) => *tag_ids.entry(t).or_insert_with(|| {
                    let id = u32::try_from(pools[8].len()).unwrap_or(u32::MAX);
                    pools[8].push(AnswerValue::from(t));
                    id
                }),
            };

            for &nh in nhs {
                let (nh_type_id, nh_ip_id, nh_iface_id, next_vrf_id) = match nh {
                    CompactNextHop::Connected { iface } => {
                        let iface_str = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
                        let iface_id = intern_str_col(iface_str, &mut pools[3], &mut iface_ids);
                        (NH_CONNECTED_ID, NULL_ID, iface_id, NULL_ID)
                    }
                    CompactNextHop::Forward { iface, neighbor } => {
                        let iface_str = ifaces.get(usize::from(iface.0)).map_or("", String::as_str);
                        let iface_id = intern_str_col(iface_str, &mut pools[3], &mut iface_ids);
                        if neighbor.is_none() {
                            (NH_INTERFACE_ID, NULL_ID, iface_id, NULL_ID)
                        } else if let Some(&address) = neighbors.get(usize::from(neighbor.0)) {
                            let ip_id = intern_ip_col(address, &mut pools[4], &mut ip_ids);
                            (NH_INTERFACE_AND_IP_ID, ip_id, iface_id, NULL_ID)
                        } else {
                            (NH_INTERFACE_ID, NULL_ID, iface_id, NULL_ID)
                        }
                    }
                    CompactNextHop::Ip { neighbor } => {
                        let Some(&address) = neighbors.get(usize::from(neighbor.0)) else {
                            continue;
                        };
                        let ip_id = intern_ip_col(address, &mut pools[4], &mut ip_ids);
                        (NH_IP_ID, ip_id, NULL_ID, NULL_ID)
                    }
                    CompactNextHop::Discard => (NH_DISCARD_ID, NULL_ID, NULL_ID, NULL_ID),
                    CompactNextHop::NextVrf { vrf } => {
                        let vrf_str = next_vrfs.get(usize::from(vrf.0)).map_or("", String::as_str);
                        let nv_id = intern_str_col(vrf_str, &mut pools[6], &mut next_vrf_ids);
                        (NH_NEXT_VRF_ID, NULL_ID, NULL_ID, nv_id)
                    }
                };

                batch.push([
                    ad_id,
                    metric_id,
                    net_id,
                    nh_iface_id,
                    nh_ip_id,
                    nh_type_id,
                    next_vrf_id,
                    proto_id,
                    tag_id,
                ]);
            }
        };

        if let Some(pid) = target_prefix_id {
            for entry in packed_rib.lookup_prefix_id(pid) {
                decode_entry(entry);
            }
        } else {
            for entry in packed_rib.iter() {
                decode_entry(entry);
            }
        }

        batch.sort_unstable_by(|a, b| {
            for idx in ROUTES_SORT_INDICES {
                let ia = a[idx];
                let ib = b[idx];
                if ia != ib {
                    let ord = pools[idx][ia as usize].cmp(&pools[idx][ib as usize]);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
            }
            Ordering::Equal
        });

        let take_count = match limit {
            Some(cap) => batch.len().min(cap.saturating_sub(row_count)),
            None => batch.len(),
        };
        if take_count > 0 {
            for row in &batch[..take_count] {
                for (col_idx, &val_id) in row.iter().enumerate() {
                    adaptive[col_idx].push(val_id, est_rows);
                }
            }
            row_count += take_count;
            let push_rle = |ends: &mut Vec<usize>, vals: &mut Vec<AnswerValue>, label: &str| {
                if vals.last().and_then(AnswerValue::as_str) == Some(label) {
                    if let Some(last_end) = ends.last_mut() {
                        *last_end = row_count;
                    }
                } else {
                    ends.push(row_count);
                    vals.push(AnswerValue::String(label.to_owned()));
                }
            };
            push_rle(&mut node_rle_ends, &mut node_rle_values, node_name);
            push_rle(&mut vrf_rle_ends, &mut vrf_rle_values, vrf_name);
        }
        if limit.is_some_and(|cap| row_count >= cap) {
            break;
        }
    }

    let [p0, p1, p2, p3, p4, p5, p6, p7, p8] = pools;
    let [a0, a1, a2, a3, a4, a5, a6, a7, a8] = adaptive;

    let cols: Box<[ColumnarColumn]> = Box::new([
        a0.into_column(p0), // 0: admin_distance
        a1.into_column(p1), // 1: metric
        a2.into_column(p2), // 2: network
        a3.into_column(p3), // 3: next_hop_interface
        a4.into_column(p4), // 4: next_hop_ip
        a5.into_column(p5), // 5: next_hop_type
        a6.into_column(p6), // 6: next_vrf
        rle_or_constant_column(node_rle_ends, node_rle_values, row_count), // 7: node
        a7.into_column(p7), // 8: protocol
        a8.into_column(p8), // 9: tag
        rle_or_constant_column(vrf_rle_ends, vrf_rle_values, row_count), // 10: vrf
    ]);

    ColumnarTable::new(schema, row_count, cols)
}

#[inline]
const fn push_u8_dec(buf: &mut [u8], pos: &mut usize, v: u8) {
    if v >= 100 {
        buf[*pos] = b'0' + (v / 100);
        *pos += 1;
        buf[*pos] = b'0' + ((v / 10) % 10);
        *pos += 1;
        buf[*pos] = b'0' + (v % 10);
    } else if v >= 10 {
        buf[*pos] = b'0' + (v / 10);
        *pos += 1;
        buf[*pos] = b'0' + (v % 10);
    } else {
        buf[*pos] = b'0' + v;
    }
    *pos += 1;
}

#[inline]
const fn write_ipv4_octets(buf: &mut [u8], pos: &mut usize, addr: Ipv4Addr) {
    let octs = addr.octets();
    let mut i = 0;
    while i < 4 {
        if i > 0 {
            buf[*pos] = b'.';
            *pos += 1;
        }
        push_u8_dec(buf, pos, octs[i]);
        i += 1;
    }
}

#[inline]
const fn write_ipv4_prefix(buf: &mut [u8], v4: hier_config_ir::Ipv4Prefix) -> usize {
    let mut pos = 0usize;
    write_ipv4_octets(buf, &mut pos, v4.addr());
    buf[pos] = b'/';
    pos += 1;
    push_u8_dec(buf, &mut pos, v4.prefix_len());
    pos
}

fn format_ipv4_fast(addr: Ipv4Addr) -> String {
    let mut buf = [0u8; 15];
    let mut pos = 0usize;
    write_ipv4_octets(&mut buf, &mut pos, addr);
    String::from_utf8(buf[..pos].to_vec()).unwrap_or_else(|_| addr.to_string())
}

fn format_ip_addr_fast(addr: IpAddr) -> String {
    match addr {
        IpAddr::V4(v4) => format_ipv4_fast(v4),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

pub(super) fn format_ip_prefix_fast(prefix: IrIpPrefix) -> String {
    match prefix {
        IrIpPrefix::V4(v4_prefix) => {
            let mut buf = [0u8; 18];
            let pos = write_ipv4_prefix(&mut buf, v4_prefix);
            String::from_utf8(buf[..pos].to_vec()).unwrap_or_else(|_| prefix.to_string())
        }
        IrIpPrefix::V6(_) => prefix.to_string(),
    }
}

#[cfg(test)]
pub(super) fn unpack_next_hop(
    next_hop: &RibNextHop,
) -> (&'static str, Option<String>, Option<String>, Option<String>) {
    match next_hop {
        RibNextHop::Connected { interface } => ("connected", None, Some(interface.clone()), None),
        RibNextHop::Ip { address } => ("ip", Some(format_ip_addr_fast(*address)), None, None),
        RibNextHop::Interface { interface } => ("interface", None, Some(interface.clone()), None),
        RibNextHop::InterfaceAndIp { interface, address } => (
            "interface_and_ip",
            Some(format_ip_addr_fast(*address)),
            Some(interface.clone()),
            None,
        ),
        RibNextHop::Discard => ("discard", None, None, None),
        RibNextHop::NextVrf { vrf } => ("next_vrf", None, None, Some(vrf.clone())),
    }
}

/// Topology layer selector for [`EdgesQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeType {
    /// Active Layer 1 physical edges.
    Layer1,
    /// Synthesized Layer 2 VLAN/LAG adjacency edges.
    Layer2,
    /// Synthesized Layer 3 IPv4/IPv6 peering edges.
    Layer3,
    /// Established EIGRP neighbor adjacency edges.
    Eigrp,
}

/// Batfish-analogous `edges` question returning Layer 1, Layer 2, or Layer 3 topology edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgesQuestion {
    /// Topology layer to inspect.
    pub edge_type: EdgeType,
    /// Optional node filter (matches if either endpoint belongs to `nodes`).
    pub nodes: Vec<String>,
    /// Optional maximum number of rows to include in the returned [`AnswerTable`].
    pub limit: Option<usize>,
    /// When `true` on [`EdgeType::Layer2`], returns one summary row per broadcast domain
    /// instead of expanding pairwise L2 edges.
    pub summary: bool,
}

impl_question_builders!(EdgesQuestion {
    set nodes: Vec<String> => with_nodes,
    const_some limit: usize => with_limit,
    const_set summary: bool => with_summary,
});

impl EdgesQuestion {
    /// Creates a new [`EdgesQuestion`] for `edge_type`.
    pub const fn new(edge_type: EdgeType) -> Self {
        Self {
            edge_type,
            nodes: Vec::new(),
            limit: None,
            summary: false,
        }
    }

    /// Limits the returned [`AnswerTable`] to at most `limit` rows.
    /// When `true` on [`EdgeType::Layer2`], returns one compact row per broadcast domain
    /// Synthesizes topology from `snapshot` and returns matching edges in a sorted [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let topology = snapshot.synthesize();
        self.execute_with_topology(snapshot, &topology)
    }

    /// Executes this question using a pre-synthesized [`SynthesizedTopology`] to avoid
    /// redundant topology synthesis.
    pub fn execute_with_topology(
        &self,
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
    ) -> AnswerTable {
        if self.edge_type == EdgeType::Eigrp {
            let adjacencies =
                hier_config_control_plane::compute_eigrp_adjacencies(snapshot, topology);
            return self.finish_eigrp(
                crate::eigrp_rip::EigrpEdgesQuestion::new()
                    .with_nodes(self.nodes.clone())
                    .execute_adjacencies(&adjacencies),
            );
        }
        self.execute_topology(snapshot, topology)
    }

    /// Extracts matching edges from an already-compiled [`Dataplane`].
    pub fn execute_dataplane(&self, dataplane: &Dataplane) -> AnswerTable {
        if self.edge_type == EdgeType::Eigrp {
            return self.finish_eigrp(
                crate::eigrp_rip::EigrpEdgesQuestion::new()
                    .with_nodes(self.nodes.clone())
                    .execute(dataplane),
            );
        }
        self.execute_topology(dataplane.snapshot(), dataplane.topology())
    }

    fn finish_eigrp(&self, mut table: AnswerTable) -> AnswerTable {
        if let Some(limit) = self.limit {
            table.truncate_rows(limit);
        }
        table
    }

    fn execute_topology(
        &self,
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
    ) -> AnswerTable {
        match self.edge_type {
            EdgeType::Layer1 => self.collect_edges(
                "edges_layer1",
                answer_columns! { "node1": Str, "interface1": Str, "node2": Str, "interface2": Str },
                topology
                    .layer1
                    .iter()
                    .flat_map(hier_config_topology::Layer1Topology::edges),
                topology.layer1.as_ref().map_or(0, |l1| l1.edges().len()),
                |e| (&e.node1.node, &e.node2.node),
                |e| answer_row! {
                    "node1" => e.node1.node.clone(), "interface1" => e.node1.interface.clone(),
                    "node2" => e.node2.node.clone(), "interface2" => e.node2.interface.clone(),
                },
            ),
            EdgeType::Layer2 if self.summary => self.build_layer2_summary_table(topology),
            EdgeType::Layer2 => self.collect_edges(
                "edges_layer2",
                answer_columns! {
                    "node1": Str, "interface1": Str, "vlan1": Int,
                    "node2": Str, "interface2": Str, "vlan2": Int,
                },
                topology.layer2.edges_iter(),
                topology.layer2.len(),
                |e| (&e.node1.node, &e.node2.node),
                |e| answer_row! {
                    "node1" => e.node1.node, "interface1" => e.node1.interface, "vlan1" => e.node1.vlan,
                    "node2" => e.node2.node, "interface2" => e.node2.interface, "vlan2" => e.node2.vlan,
                },
            ),
            EdgeType::Layer3 => self.collect_edges(
                "edges_layer3",
                answer_columns! {
                    "node1": Str, "interface1": Str, "ip1": Str, "node2": Str,
                    "interface2": Str, "ip2": Str, "prefix": Str, "vrf": Str,
                    "mtu1": Int, "mtu2": Int, "mtu_mismatch": Bool,
                },
                topology.layer3.edges(),
                topology.layer3.edges().len(),
                |e| (&e.node1.node, &e.node2.node),
                |e| {
                    let mtu1 = hier_config_topology::resolve_l3_endpoint_mtu(snapshot, &e.node1);
                    let mtu2 = hier_config_topology::resolve_l3_endpoint_mtu(snapshot, &e.node2);
                    let mtu_mismatch = mtu1.mtu != mtu2.mtu
                        && !hier_config_ir::is_loopback_interface_name(&e.node1.interface)
                        && !hier_config_ir::is_loopback_interface_name(&e.node2.interface);
                    answer_row! {
                        "node1" => e.node1.node.clone(), "interface1" => e.node1.interface.clone(),
                        "ip1" => e.ip1.to_string(), "node2" => e.node2.node.clone(),
                        "interface2" => e.node2.interface.clone(), "ip2" => e.ip2.to_string(),
                        "prefix" => e.prefix.to_string(), "vrf" => e.vrf.clone(),
                        "mtu1" => mtu1.mtu, "mtu2" => mtu2.mtu, "mtu_mismatch" => mtu_mismatch,
                    }
                },
            ),
            EdgeType::Eigrp => crate::eigrp_rip::EigrpEdgesQuestion::new()
                .with_nodes(self.nodes.clone())
                .execute_adjacencies(&[]),
        }
    }

    fn effective_capacity(&self, total: usize) -> usize {
        self.limit.map_or(total, |limit| total.min(limit))
    }

    fn collect_edges<T>(
        &self,
        name: &str,
        columns: Vec<crate::answer::AnswerColumn>,
        iter: impl IntoIterator<Item = T>,
        total: usize,
        nodes_of: impl Fn(&T) -> (&str, &str),
        to_row: impl Fn(T) -> AnswerRow,
    ) -> AnswerTable {
        let mut rows = Vec::with_capacity(self.effective_capacity(total));
        for edge in iter {
            if self.limit.is_some_and(|limit| rows.len() >= limit) {
                break;
            }
            let (n1, n2) = nodes_of(&edge);
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == n1 || n == n2) {
                continue;
            }
            rows.push(to_row(edge));
        }
        AnswerTable::new(name, columns).with_rows(rows)
    }

    fn build_layer2_summary_table(&self, topology: &SynthesizedTopology) -> AnswerTable {
        const MAX_SAMPLE_ENDPOINTS: usize = 5;
        let columns = answer_columns! {
            "Domain_Id": Int, "Vlan": Int, "Endpoint_Count": Int,
            "Sample_Endpoints": Str,
        };
        let domain_count = topology.layer2.broadcast_domain_count();
        let mut rows = Vec::with_capacity(self.effective_capacity(domain_count));
        for domain_id in 0..domain_count {
            if self.limit.is_some_and(|limit| rows.len() >= limit) {
                break;
            }
            if !self.nodes.is_empty()
                && !topology
                    .layer2
                    .broadcast_domain_endpoints(domain_id)
                    .any(|ep| self.nodes.iter().any(|n| n == &ep.node))
            {
                continue;
            }
            let vlan = topology.layer2.broadcast_domain_vlan(domain_id);
            let endpoints = topology.layer2.broadcast_domain_endpoints(domain_id);
            let endpoint_count = endpoints.len();
            let mut sample = String::new();
            for (idx, ep) in endpoints.take(MAX_SAMPLE_ENDPOINTS).enumerate() {
                if idx > 0 {
                    sample.push_str(", ");
                }
                sample.push_str(&ep.node);
                sample.push(':');
                sample.push_str(&ep.interface);
            }
            if endpoint_count > MAX_SAMPLE_ENDPOINTS {
                use std::fmt::Write as _;
                let remaining = endpoint_count - MAX_SAMPLE_ENDPOINTS;
                let _ = write!(sample, ", ... (+{remaining} more)");
            }
            rows.push(answer_row! {
                "Domain_Id" => domain_id as u64, "Vlan" => vlan,
                "Endpoint_Count" => endpoint_count as u64,
                "Sample_Endpoints" => sample,
            });
        }
        AnswerTable::new("edges_layer2_summary", columns).with_rows(rows)
    }
}

define_question! {
    /// Batfish-analogous `interfaceProperties` question inspecting modeled device interfaces.
    pub struct InterfacePropertiesQuestion {
        /// Device name filter (empty matches all devices).
        nodes: Vec<String> => set with_nodes,
        /// Interface name filter (empty matches all interfaces).
        interfaces: Vec<String> => set with_interfaces,
        /// VRF name filter (empty matches all VRFs).
        vrfs: Vec<String> => set with_vrfs,
        /// When `true`, only administratively enabled interfaces are returned.
        only_active: bool => const_set with_only_active,
    }
}

impl InterfacePropertiesQuestion {
    /// Extracts interface properties from `snapshot` into a sorted [`AnswerTable`].
    #[allow(clippy::too_many_lines)]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "interface": Str, "interface_type": Str, "active": Bool,
            "vrf": Str, "description": Str, "mtu": Int, "mtu_source": Str, "bandwidth": Int,
            "snmp_trap_link_status": Bool, "ipv4_addresses": List,
            "ipv6_addresses": List, "switchport_mode": Str, "access_vlan": Int,
            "native_vlan": Int, "allowed_vlans": List, "bundle_id": Str,
            "ingress_ipv4_acl": Str, "egress_ipv4_acl": Str, "ingress_ipv6_acl": Str,
            "egress_ipv6_acl": Str,
        };

        let mut rows = Vec::new();
        for (node_name, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for (iface_name, iface) in
                crate::dsl::filtered_interfaces(device, &self.interfaces, &self.vrfs)
            {
                let effective_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                if self.only_active && !iface.is_enabled() {
                    continue;
                }
                let ipv4s = str_list(iface.ipv4_addresses().iter().map(ToString::to_string));
                let ipv6s = str_list(iface.ipv6_addresses().iter().map(ToString::to_string));
                let allowed_vlans: Vec<AnswerValue> = iface
                    .allowed_vlans()
                    .into_iter()
                    .flat_map(IntoIterator::into_iter)
                    .map(AnswerValue::from)
                    .collect();

                let eff_mtu = hier_config_ir::effective_mtu(device, iface_name);

                rows.push(
                    answer_row! {
                        "node" => node_name.clone(),
                        "interface" => iface_name.clone(),
                        "interface_type" => classify_interface_type(iface_name, iface),
                        "active" => iface.enabled, "vrf" => effective_vrf,
                        "description" => iface.description().map(str::to_owned),
                        "mtu" => eff_mtu.mtu,
                        "mtu_source" => eff_mtu.source.as_str(),
                        "bandwidth" => hier_config_ir::effective_interface_bandwidth_kbps_with_ext( &device.neutral, device.vendor_ext.as_deref(), iface_name, ) .and_then(|bw| i64::try_from(bw).ok()),
                        "snmp_trap_link_status" => iface.snmp_trap_link_status().unwrap_or(true),
                        "ipv4_addresses" => ipv4s,
                        "ipv6_addresses" => ipv6s,
                        "switchport_mode" => iface.switchport_mode().map(switchport_mode_name),
                        "access_vlan" => iface.access_vlan(),
                        "native_vlan" => iface.native_vlan(),
                        "allowed_vlans" => AnswerValue::List(allowed_vlans),
                        "bundle_id" => iface.bundle_id().map(str::to_owned),
                        "ingress_ipv4_acl" => iface.ingress_ipv4_acl().map(str::to_owned),
                        "egress_ipv4_acl" => iface.egress_ipv4_acl().map(str::to_owned),
                        "ingress_ipv6_acl" => iface.ingress_ipv6_acl().map(str::to_owned),
                        "egress_ipv6_acl" => iface.egress_ipv6_acl().map(str::to_owned),
                    },
                );
            }
        }

        AnswerTable::new("interface_properties", columns).with_rows(rows)
    }
}

fn has_prefix_followed_by_digit(lower: &str, prefix: &str) -> bool {
    lower
        .strip_prefix(prefix)
        .and_then(|rest| rest.chars().next())
        .is_some_and(|ch| ch.is_ascii_digit())
}

fn is_loopback_interface_name(lower: &str) -> bool {
    if lower.starts_with("loopback") {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("lo") {
        return rest.is_empty()
            || rest.starts_with('.')
            || rest.chars().next().is_some_and(|ch| ch.is_ascii_digit());
    }
    false
}

fn is_tunnel_interface_name(lower: &str) -> bool {
    const TUNNEL_PREFIXES: &[&str] = &[
        "tunnel", "tun", "gre", "ipsec", "vti", "nve", "vxlan", "gr-", "ip-", "lt-", "st0",
    ];
    TUNNEL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn is_svi_interface_name(lower: &str) -> bool {
    const SVI_PREFIXES: &[&str] = &["vlan", "irb", "bvi", "bdi", "rvi"];
    SVI_PREFIXES.iter().any(|p| lower.starts_with(p)) || has_prefix_followed_by_digit(lower, "ve")
}

fn is_lag_interface_name(lower: &str) -> bool {
    const LAG_PREFIXES: &[&str] = &[
        "port-channel",
        "bundle-ether",
        "bond",
        "bridge-aggregation",
        "eth-trunk",
        "lag",
        "trk",
    ];
    LAG_PREFIXES.iter().any(|p| lower.starts_with(p))
        || has_prefix_followed_by_digit(lower, "po")
        || has_prefix_followed_by_digit(lower, "be")
        || has_prefix_followed_by_digit(lower, "ae")
        || has_prefix_followed_by_digit(lower, "reth")
}

fn is_virtual_interface_name(lower: &str) -> bool {
    const VIRTUAL_PREFIXES: &[&str] = &[
        "null",
        "discard",
        "virtual",
        "veth",
        "dummy",
        "bridge",
        "br",
        "docker",
        "self",
        "mgmt",
        "management",
        "fxp",
        "em",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn classify_interface_type(
    iface_name: &str,
    iface: &hier_config_ir::NeutralInterface,
) -> &'static str {
    let lower = iface_name.trim().to_ascii_lowercase();
    if is_loopback_interface_name(&lower) {
        return "loopback";
    }
    if iface.tunnel.is_some() || is_tunnel_interface_name(&lower) {
        return "tunnel";
    }
    if is_svi_interface_name(&lower) {
        return "svi";
    }
    if lower.contains('.') {
        return "subinterface";
    }
    if is_lag_interface_name(&lower) {
        return "lag";
    }
    if is_virtual_interface_name(&lower) {
        return "virtual";
    }
    "physical"
}
