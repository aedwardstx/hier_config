use super::{
    AclAction, AclCacheKey, Arc, BTreeMap, BTreeSet, BddArena, BddId, BddLimitError,
    CONSTRAINED_LINEAR_THRESHOLD, CompiledAcl, ConstrainedFibPlan, Dataplane, FamilyCaches,
    FibAction, FibPartition, Flow, FlowDisposition, FlowWitness, FxHashMap, FxHashSet,
    HEADER_VAR_COUNT, HeaderSpace, HsIpv4Prefix, HsIpv6Prefix, InterfaceFilterContext,
    IpAccessList, IpAddr, IpFamily, Ipv4, Ipv4Addr, Ipv6, Ipv6AccessList, Ipv6Addr, NatDirection,
    PrefixTrie, RelativeFibBddPartition, RelativeVrfFib, StartLocation, SymbolicAnyNatMatch,
    SymbolicCaches, SymbolicReachabilityEngine, UrpfMode, VAR_DSCP_BASE, VAR_DST_IP_BASE,
    VAR_DST_PORT_BASE, VAR_IP_PROTOCOL_BASE, VAR_IP_VERSION, VAR_SRC_IP_BASE, VAR_SRC_PORT_BASE,
    VrfFib, ZonePolicyBddCache, ZonePolicyIndex, compile_acl_to_bdds,
    compile_acl_to_bdds_for_interface_with_resolutions,
    compile_acl_to_bdds_with_config_and_resolutions, compile_ipv6_acl_to_bdds,
    compile_ipv6_acl_to_bdds_for_interface_with_resolutions,
    compile_ipv6_acl_to_bdds_with_config_and_resolutions, encode_ipv4_acl_line,
    encode_ipv6_acl_line, encode_line_with_config_and_resolutions, lookup_ipv4_acl,
    lookup_ipv6_acl, resolve_local_accept_zone, symbolic_preimage_ipv4, symbolic_preimage_ipv6,
    symbolic_preimage_nat64, symbolic_rewrite_ipv4, symbolic_rewrite_ipv6, symbolic_rewrite_nat64,
    urpf_actions_pass,
};

/// Per-disposition gained/lost header-space BDDs between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispositionDiff {
    /// Flows achieving this disposition in the candidate snapshot but not the reference snapshot.
    pub gained: BddId,
    /// Flows achieving this disposition in the reference snapshot but not the candidate snapshot.
    pub lost: BddId,
}

impl DispositionDiff {
    /// Returns `true` if both `gained` and `lost` are empty (`FALSE`).
    pub const fn is_empty(self) -> bool {
        self.gained.is_false() && self.lost.is_false()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DifferentialReachabilityResult {
    /// Flows reachable (matching `target_dispositions`) in candidate but not in reference.
    pub increased_reachability: BddId,
    /// Flows reachable (matching `target_dispositions`) in reference but not in candidate.
    pub decreased_reachability: BddId,
    /// Per-disposition gained/lost BDDs for every disposition that changed.
    pub per_disposition_diffs: BTreeMap<FlowDisposition, DispositionDiff>,
}

impl DifferentialReachabilityResult {
    /// Returns `true` if reachability changed for any target disposition or individual disposition.
    pub fn has_differences(&self) -> bool {
        !self.increased_reachability.is_false()
            || !self.decreased_reachability.is_false()
            || !self.per_disposition_diffs.is_empty()
    }

    /// Extracts a concrete [`Flow`] witness for newly reachable traffic, if any.
    pub fn increased_witness(&self, arena: &BddArena) -> Option<Flow> {
        HeaderSpace::sat_flow(arena, self.increased_reachability)
    }

    /// Extracts a concrete [`FlowWitness`] for newly reachable traffic, if any.
    pub fn increased_witness_with_meta(&self, arena: &BddArena) -> Option<FlowWitness> {
        HeaderSpace::sat_witness(arena, self.increased_reachability)
    }

    /// Extracts a concrete [`Flow`] witness for newly unreachable traffic, if any.
    pub fn decreased_witness(&self, arena: &BddArena) -> Option<Flow> {
        HeaderSpace::sat_flow(arena, self.decreased_reachability)
    }

    /// Extracts a concrete [`FlowWitness`] for newly unreachable traffic, if any.
    pub fn decreased_witness_with_meta(&self, arena: &BddArena) -> Option<FlowWitness> {
        HeaderSpace::sat_witness(arena, self.decreased_reachability)
    }
}

/// Path transit constraints for [`SymbolicReachabilityEngine`] (#5233).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathConstraints {
    /// Nodes that every valid path MUST transit (enter via an interface and forward out).
    pub required_transit_nodes: BTreeSet<String>,
    /// Nodes that valid paths MUST NOT transit.
    pub forbidden_transit_nodes: BTreeSet<String>,
}

impl PathConstraints {
    /// Creates an empty (unconstrained) [`PathConstraints`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a required transit node (#5233).
    #[must_use]
    pub fn with_required_transit_node(mut self, node: impl Into<String>) -> Self {
        self.required_transit_nodes.insert(node.into());
        self
    }

    /// Adds multiple required transit nodes (#5233).
    #[must_use]
    pub fn with_required_transit_nodes<I, S>(mut self, nodes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.required_transit_nodes
            .extend(nodes.into_iter().map(Into::into));
        self
    }

    /// Adds a forbidden transit node.
    #[must_use]
    pub fn with_forbidden_transit_node(mut self, node: impl Into<String>) -> Self {
        self.forbidden_transit_nodes.insert(node.into());
        self
    }

    /// Returns `true` if no required or forbidden transit nodes are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.required_transit_nodes.is_empty() && self.forbidden_transit_nodes.is_empty()
    }
}

/// Returns `true` if `bdd` represents a single concrete IPv4 or IPv6 [`Flow`]
/// (fixing all active header-space variables for its IP version) (#7511).
#[must_use]
pub fn is_singleton_flow(arena: &BddArena, bdd: BddId) -> bool {
    if bdd.is_false() {
        return false;
    }
    let Some((root_var, root_low, root_high)) = arena.node(bdd) else {
        return false;
    };
    if root_var != VAR_IP_VERSION {
        return false;
    }
    let (is_v6, mut curr) = if root_low.is_false() && !root_high.is_false() {
        (true, root_high)
    } else if root_high.is_false() && !root_low.is_false() {
        (false, root_low)
    } else {
        return false;
    };

    // Core header vars live in `0..VAR_DSCP_BASE` (321 vars):
    // IPv6 uses 320 core field vars (`1..321`); IPv4 uses 128 core field vars.
    let expected_core: u16 = if is_v6 { VAR_DSCP_BASE - 1 } else { 128 };
    let mut fixed = 0u16;
    while let Some((var, low, high)) = arena.node(curr) {
        if var >= HEADER_VAR_COUNT {
            return false;
        }
        if var >= VAR_DSCP_BASE {
            return arena.is_sat(curr) && fixed == expected_core;
        }
        if !is_v6 && !is_ipv4_active_header_var(var) {
            return false;
        }
        if low.is_false() && !high.is_false() {
            fixed += 1;
            curr = high;
        } else if high.is_false() && !low.is_false() {
            fixed += 1;
            curr = low;
        } else {
            return false;
        }
    }
    curr.is_true() && fixed == expected_core
}

pub(super) const fn is_ipv4_active_header_var(var: u16) -> bool {
    let in_dst_v4 = var >= VAR_DST_IP_BASE && var < VAR_DST_IP_BASE + 32;
    let in_proto_dport = var >= VAR_IP_PROTOCOL_BASE && var < VAR_SRC_IP_BASE;
    let in_src_v4 = var >= VAR_SRC_IP_BASE && var < VAR_SRC_IP_BASE + 32;
    let in_tail = var >= VAR_SRC_PORT_BASE && var < VAR_DSCP_BASE;
    in_dst_v4 || in_proto_dport || in_src_v4 || in_tail
}

/// Applies ordered `preferences` to `bdd` and extracts a representative [`Flow`],
/// short-circuiting early as soon as `bdd` is narrowed to a single concrete packet
/// (avoiding redundant BDD conjunctions on remaining preferences) (#7511).
///
/// Returns `(representative_flow, preferences_evaluated)`.
///
/// # Errors
/// Returns [`BddLimitError`] if BDD conjunction exceeds `arena.max_nodes()`.
pub fn select_representative_flow(
    arena: &mut BddArena,
    bdd: BddId,
    preferences: &[BddId],
) -> Result<(Option<Flow>, usize), BddLimitError> {
    let (refined, evaluated) =
        arena.apply_ordered_preferences_until(bdd, preferences, is_singleton_flow)?;
    Ok((HeaderSpace::sat_flow(arena, refined), evaluated))
}

impl SymbolicReachabilityEngine<'_> {
    /// Computes two-snapshot differential reachability between `reference` and `candidate`.
    ///
    /// Both snapshots are evaluated in the same `arena` so their header-space BDDs can be
    /// subtracted directly.
    ///
    /// # Errors
    /// Returns [`BddLimitError`] if BDD allocation exceeds `arena.max_nodes()`.
    pub fn differential_reachability(
        arena: &mut BddArena,
        reference: &Dataplane,
        candidate: &Dataplane,
        start: &StartLocation,
        header_constraint: BddId,
        target_dispositions: &[FlowDisposition],
    ) -> Result<DifferentialReachabilityResult, BddLimitError> {
        let ref_res = SymbolicReachabilityEngine::new(reference).reachability(
            arena,
            start,
            header_constraint,
        )?;
        let cand_res = SymbolicReachabilityEngine::new(candidate).reachability(
            arena,
            start,
            header_constraint,
        )?;

        let ref_target = ref_res.union_for(arena, target_dispositions)?;
        let cand_target = cand_res.union_for(arena, target_dispositions)?;
        let increased_reachability = arena.diff(cand_target, ref_target)?;
        let decreased_reachability = arena.diff(ref_target, cand_target)?;

        let mut all_disps = BTreeSet::new();
        for &d in ref_res.dispositions().keys() {
            all_disps.insert(d);
        }
        for &d in cand_res.dispositions().keys() {
            all_disps.insert(d);
        }

        let mut per_disposition_diffs = BTreeMap::new();
        for disp in all_disps {
            let ref_bdd = ref_res.bdd_for(disp);
            let cand_bdd = cand_res.bdd_for(disp);
            let diff = DispositionDiff {
                gained: arena.diff(cand_bdd, ref_bdd)?,
                lost: arena.diff(ref_bdd, cand_bdd)?,
            };
            if !diff.is_empty() {
                per_disposition_diffs.insert(disp, diff);
            }
        }

        Ok(DifferentialReachabilityResult {
            increased_reachability,
            decreased_reachability,
            per_disposition_diffs,
        })
    }
}

pub(super) fn precompile_seed_acls_and_zones(
    dataplane: &Dataplane,
    arena: &mut BddArena,
    caches: &mut SymbolicCaches,
) -> Result<(), BddLimitError> {
    let snapshot = dataplane.snapshot();
    let interner = dataplane.interner();
    for (node_name, device) in snapshot.devices() {
        let cfg = &device.neutral;
        let node_id = caches.resolve_node_id(interner, node_name);
        for iface_name in cfg.interfaces.keys() {
            let iface_id = caches.resolve_iface_id(interner, node_name, iface_name);
            for ingress in [true, false] {
                if let Some(acl) = lookup_ipv4_acl(dataplane, node_name, iface_name, ingress)
                    && !acl.lines.iter().any(|l| l.interface_match.is_some())
                    && acl.lines.len() <= 64
                {
                    let compiled = compile_acl_to_bdds_with_config_and_resolutions(
                        arena,
                        cfg,
                        acl,
                        Some(snapshot.resolutions()),
                    )?;
                    caches.acls.insert(
                        AclCacheKey {
                            iface: iface_id,
                            effective_iface: iface_id,
                            ingress,
                            is_v6: false,
                        },
                        compiled,
                    );
                }
                if let Some(acl) = lookup_ipv6_acl(dataplane, node_name, iface_name, ingress)
                    && !acl.lines.iter().any(|l| l.interface_match.is_some())
                    && acl.lines.len() <= 64
                {
                    let compiled = compile_ipv6_acl_to_bdds_with_config_and_resolutions(
                        arena,
                        cfg,
                        acl,
                        Some(snapshot.resolutions()),
                    )?;
                    caches.acls.insert(
                        AclCacheKey {
                            iface: iface_id,
                            effective_iface: iface_id,
                            ingress,
                            is_v6: true,
                        },
                        compiled,
                    );
                }
            }
        }

        if !cfg.zone_policies().is_empty() || cfg.security_zones().is_some_and(|z| !z.is_empty()) {
            let z_idx = ZonePolicyIndex::from_config(cfg);
            let mut zone_cache = ZonePolicyBddCache::new();
            for rule in cfg.zone_policies() {
                for sz in &rule.src_zones {
                    for dz in &rule.dst_zones {
                        let _ = z_idx.compile_zone_policy_cached(
                            arena,
                            cfg,
                            sz,
                            dz,
                            Some(snapshot.resolutions()),
                            &mut zone_cache,
                        )?;
                    }
                }
            }
            caches.zone_indices.insert(node_id, z_idx);
            caches.zone_bdd_caches.insert(node_id, zone_cache);
        }
    }
    Ok(())
}

pub(super) fn encode_peer_interface_subnets_family<F: SymbolicFamily>(
    arena: &mut BddArena,
    caches: &mut SymbolicCaches,
    peer_if: &hier_config_ir::NeutralInterface,
) -> Result<BddId, BddLimitError> {
    let mut subnet_bdd = BddId::FALSE;
    for &pfx in F::iface_prefixes(peer_if) {
        if let Ok(hs) = F::prefix_new(F::ir_prefix_network(pfx), F::ir_prefix_len(pfx)) {
            let b = F::family_caches(caches).dst_prefix(arena, hs)?;
            subnet_bdd = arena.or(subnet_bdd, b)?;
        }
    }
    Ok(subnet_bdd)
}

pub(super) fn encode_peer_interface_subnets(
    arena: &mut BddArena,
    caches: &mut SymbolicCaches,
    peer_if: &hier_config_ir::NeutralInterface,
    is_v6: bool,
) -> Result<BddId, BddLimitError> {
    if is_v6 {
        encode_peer_interface_subnets_family::<Ipv6>(arena, caches, peer_if)
    } else {
        encode_peer_interface_subnets_family::<Ipv4>(arena, caches, peer_if)
    }
}

pub(super) fn collect_accept_ip_zones(
    config: &hier_config_ir::NeutralConfig,
    vrf: &str,
    fib: &VrfFib,
    is_v6: bool,
) -> Vec<(IpAddr, Option<String>)> {
    let binding = fib.device_binding();
    let resolve = |ip: IpAddr| {
        (
            ip,
            resolve_local_accept_zone(config, vrf, ip).map(str::to_owned),
        )
    };
    if is_v6 {
        binding
            .local_v6
            .iter()
            .map(|&ip| resolve(IpAddr::V6(ip)))
            .collect()
    } else {
        binding
            .local_v4
            .iter()
            .map(|&ip| resolve(IpAddr::V4(ip)))
            .collect()
    }
}

/// Splits `flows` into `(v4_flows, v6_flows)` in `O(1)` by inspecting the root
/// `VAR_IP_VERSION` node directly when present.
pub(super) fn split_ipv4_ipv6(
    arena: &mut BddArena,
    flows: BddId,
    ipv4_only: BddId,
    ipv6_only: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    if flows.is_false() {
        return Ok((BddId::FALSE, BddId::FALSE));
    }
    if let Some((var, low, high)) = arena.node(flows)
        && var == VAR_IP_VERSION
    {
        if high.is_false() {
            return Ok((flows, BddId::FALSE));
        }
        if low.is_false() {
            return Ok((BddId::FALSE, flows));
        }
        let v4 = arena.mk_above(VAR_IP_VERSION, low, BddId::FALSE)?;
        let v6 = arena.mk_above(VAR_IP_VERSION, BddId::FALSE, high)?;
        return Ok((v4, v6));
    }
    Ok((arena.and(flows, ipv4_only)?, arena.and(flows, ipv6_only)?))
}

pub(super) struct SpineConstraints<F: IpFamily> {
    pub(super) dst_bits: F::Bits,
    pub(super) dst_len: u8,
    pub(super) proto: Option<u8>,
    pub(super) dst_port: Option<u16>,
    pub(super) src_bits: F::Bits,
    pub(super) src_len: u8,
}

impl<F: IpFamily> SpineConstraints<F> {
    pub(super) fn empty() -> Self {
        Self {
            dst_bits: F::zero_bits(),
            dst_len: 0,
            proto: None,
            dst_port: None,
            src_bits: F::zero_bits(),
            src_len: 0,
        }
    }
}

#[derive(Default)]
pub(super) struct SpineL4Acc {
    pub(super) proto_bits: u8,
    pub(super) proto_count: u8,
    pub(super) dport_bits: u16,
    pub(super) dport_count: u8,
}

impl SpineL4Acc {
    pub(super) fn record(&mut self, var: u16, bit_val: bool) {
        if (VAR_IP_PROTOCOL_BASE..VAR_IP_PROTOCOL_BASE + 8).contains(&var) {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_IP_PROTOCOL_BASE) as u8;
            if bit_val {
                self.proto_bits |= 1u8 << (7 - bit);
            }
            self.proto_count += 1;
        } else if (VAR_DST_PORT_BASE..VAR_DST_PORT_BASE + 16).contains(&var) {
            #[allow(clippy::cast_possible_truncation)]
            let bit = (var - VAR_DST_PORT_BASE) as u8;
            if bit_val {
                self.dport_bits |= 1u16 << (15 - bit);
            }
            self.dport_count += 1;
        }
    }

    pub(super) const fn proto(&self) -> Option<u8> {
        if self.proto_count == 8 {
            Some(self.proto_bits)
        } else {
            None
        }
    }

    pub(super) const fn dst_port(&self) -> Option<u16> {
        if self.dport_count == 16 {
            Some(self.dport_bits)
        } else {
            None
        }
    }
}

pub(super) fn extract_spine<F: IpFamily>(arena: &BddArena, flows_in: BddId) -> SpineConstraints<F> {
    let mut out = SpineConstraints::<F>::empty();
    let Some((root_var, root_low, root_high)) = arena.node(flows_in) else {
        return out;
    };
    if root_var != VAR_IP_VERSION {
        return out;
    }
    let mut curr = if F::IS_V6 {
        if !root_low.is_false() {
            return out;
        }
        root_high
    } else {
        if !root_high.is_false() {
            return out;
        }
        root_low
    };
    let mut dst_contiguous = true;
    let mut src_contiguous = true;
    let mut l4 = SpineL4Acc::default();
    let width = u16::from(F::BITS);

    while let Some((var, low, high)) = arena.node(curr) {
        let bit_val = if low.is_false() {
            curr = high;
            true
        } else if high.is_false() {
            curr = low;
            false
        } else {
            break;
        };
        if var < VAR_DST_IP_BASE + width {
            record_spine_prefix_bit::<F>(
                var - VAR_DST_IP_BASE,
                bit_val,
                &mut dst_contiguous,
                &mut out.dst_bits,
                &mut out.dst_len,
            );
        } else if (VAR_SRC_IP_BASE..VAR_SRC_IP_BASE + width).contains(&var) {
            record_spine_prefix_bit::<F>(
                var - VAR_SRC_IP_BASE,
                bit_val,
                &mut src_contiguous,
                &mut out.src_bits,
                &mut out.src_len,
            );
        } else if var >= VAR_SRC_PORT_BASE {
            break;
        } else {
            l4.record(var, bit_val);
        }
    }
    out.proto = l4.proto();
    out.dst_port = l4.dst_port();
    out
}

pub(super) fn record_spine_prefix_bit<F: IpFamily>(
    offset: u16,
    bit_val: bool,
    contiguous: &mut bool,
    bits: &mut F::Bits,
    len: &mut u8,
) {
    #[allow(clippy::cast_possible_truncation)]
    let bit = offset as u8;
    if *contiguous && bit == *len {
        if bit_val {
            *bits = F::set_bit(*bits, bit);
        }
        *len += 1;
    } else {
        *contiguous = false;
    }
}

pub(super) fn line_disjoint_from_spine<F: IpFamily>(
    line: &F::AclLine,
    spine: &SpineConstraints<F>,
) -> bool {
    if F::line_service_object_group(line).is_none() {
        if let (Some(fp), Some(lp)) = (spine.proto, F::line_protocol(line).to_number())
            && fp != lp
        {
            return true;
        }
        let dst_ports = F::line_dst_ports(line);
        if let Some(fdp) = spine.dst_port
            && !dst_ports.is_empty()
            && !dst_ports.iter().any(|r| r.contains(fdp))
        {
            return true;
        }
    }
    if F::line_dst_object_group(line).is_none()
        && let Some(lp) = F::line_dst_prefix(line)
        && spine.dst_len > 0
        && !F::prefixes_overlap(
            spine.dst_bits,
            spine.dst_len,
            F::ir_prefix_to_bits(lp),
            F::ir_prefix_len(lp),
        )
    {
        return true;
    }
    if F::line_src_object_group(line).is_none()
        && let Some(lp) = F::line_src_prefix(line)
        && spine.src_len > 0
        && !F::prefixes_overlap(
            spine.src_bits,
            spine.src_len,
            F::ir_prefix_to_bits(lp),
            F::ir_prefix_len(lp),
        )
    {
        return true;
    }
    false
}

pub(super) fn eval_acl_restricted<F: SymbolicFamily>(
    arena: &mut BddArena,
    config: Option<&hier_config_ir::NeutralConfig>,
    resolutions: Option<&hier_config_topology::RuntimeResolutions>,
    lines: &[F::AclLine],
    flows_in: BddId,
) -> Result<(BddId, BddId), BddLimitError> {
    let spine = extract_spine::<F>(arena, flows_in);
    let mut remaining = flows_in;
    let mut perm = BddId::FALSE;
    let mut deny = BddId::FALSE;
    let mut family_bdd: Option<BddId> = None;
    let mut net_og_cache: FxHashMap<(&str, bool), BddId> = FxHashMap::default();
    let mut svc_og_cache: FxHashMap<&str, BddId> = FxHashMap::default();
    for line in lines {
        if remaining.is_false() {
            break;
        }
        if line_disjoint_from_spine::<F>(line, &spine) {
            continue;
        }
        let line_bdd = if let Some(cfg) = config
            && (F::line_src_object_group(line).is_some()
                || F::line_dst_object_group(line).is_some()
                || F::line_service_object_group(line).is_some())
        {
            let fam = if let Some(b) = family_bdd {
                b
            } else {
                let b = F::encode_family_bdd(arena)?;
                family_bdd = Some(b);
                b
            };
            encode_line_with_config_and_resolutions::<F>(
                arena,
                cfg,
                line,
                fam,
                resolutions,
                &mut net_og_cache,
                &mut svc_og_cache,
            )?
        } else {
            F::encode_acl_line(arena, line)?
        };
        let hit = arena.and(line_bdd, remaining)?;
        if !hit.is_false() {
            remaining = arena.diff(remaining, hit)?;
            match F::line_action(line) {
                AclAction::Permit => perm = arena.or(perm, hit)?,
                AclAction::Deny => deny = arena.or(deny, hit)?,
            }
        }
    }
    if !remaining.is_false() {
        deny = arena.or(deny, remaining)?;
    }
    Ok((perm, deny))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compile_urpf_family<F: IpFamily>(
    arena: &mut BddArena,
    entries: &[(F::IrPrefix, &[FibAction])],
    ingress_iface: &str,
    mode: UrpfMode,
    allow_default: bool,
    mut uncovered: BddId,
    permit: &mut BddId,
) -> Result<(), BddLimitError> {
    for &(pfx, actions) in entries {
        if uncovered.is_false() {
            break;
        }
        let plen = F::ir_prefix_len(pfx);
        let Ok(hs_pfx) = F::prefix_new(F::ir_prefix_network(pfx), plen) else {
            continue;
        };
        let pfx_bdd = F::encode_src_prefix_bdd(arena, hs_pfx)?;
        let matched = arena.and(uncovered, pfx_bdd)?;
        if !matched.is_false() {
            uncovered = arena.diff(uncovered, matched)?;
            if (plen > 0 || allow_default) && urpf_actions_pass(actions, ingress_iface, mode) {
                *permit = arena.or(*permit, matched)?;
            }
        }
    }
    Ok(())
}

/// Compiles the exact longest-prefix-match `src_ip` permit BDD for uRPF verification
/// on `ingress_iface` in `fib` under `mode` (#8078).
pub(super) fn compile_urpf_permit_bdd(
    arena: &mut BddArena,
    fib: &VrfFib,
    ingress_iface: &str,
    mode: UrpfMode,
    allow_default: bool,
    ipv4_only: BddId,
    ipv6_only: BddId,
) -> Result<BddId, BddLimitError> {
    if mode == UrpfMode::Disabled {
        return Ok(BddId::TRUE);
    }
    let mut permit = BddId::FALSE;
    compile_urpf_family::<Ipv4>(
        arena,
        &fib.ipv4_entries_most_specific_first(),
        ingress_iface,
        mode,
        allow_default,
        ipv4_only,
        &mut permit,
    )?;
    compile_urpf_family::<Ipv6>(
        arena,
        &fib.ipv6_entries_most_specific_first(),
        ingress_iface,
        mode,
        allow_default,
        ipv6_only,
        &mut permit,
    )?;
    Ok(permit)
}

pub(super) fn nat_preimage(
    arena: &mut BddArena,
    nat: SymbolicAnyNatMatch,
    post_bdd: BddId,
) -> Result<BddId, BddLimitError> {
    match nat {
        SymbolicAnyNatMatch::V4(m) => symbolic_preimage_ipv4(
            arena,
            m.matched,
            post_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
        SymbolicAnyNatMatch::V6(m) => symbolic_preimage_ipv6(
            arena,
            m.matched,
            post_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
        SymbolicAnyNatMatch::Nat64(m) => symbolic_preimage_nat64(
            arena,
            m.matched,
            post_bdd,
            m.nat64_prefix_v6,
            m.target_src_v4,
            m.src_prefix_len,
        ),
    }
}

pub(super) fn nat_rewrite(
    arena: &mut BddArena,
    nat: SymbolicAnyNatMatch,
    pre_bdd: BddId,
) -> Result<BddId, BddLimitError> {
    match nat {
        SymbolicAnyNatMatch::V4(m) => symbolic_rewrite_ipv4(
            arena,
            pre_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
        SymbolicAnyNatMatch::V6(m) => symbolic_rewrite_ipv6(
            arena,
            pre_bdd,
            m.direction,
            m.target_prefix,
            m.rewrite_prefix_len,
        ),
        SymbolicAnyNatMatch::Nat64(m) => symbolic_rewrite_nat64(
            arena,
            pre_bdd,
            m.nat64_prefix_v6,
            m.target_src_v4,
            m.src_prefix_len,
        ),
    }
}

pub(super) fn intersect_compiled_zone_policy(
    arena: &mut BddArena,
    flows: BddId,
    compiled: crate::firewall::CompiledZonePolicy,
    pre_nat_dnat: Option<SymbolicAnyNatMatch>,
) -> Result<(BddId, BddId), BddLimitError> {
    let Some(dnat) = pre_nat_dnat else {
        return Ok((
            arena.and(flows, compiled.permit_bdd)?,
            arena.and(flows, compiled.deny_bdd)?,
        ));
    };
    if flows.is_false() {
        return Ok((BddId::FALSE, BddId::FALSE));
    }
    let pre_flows = nat_preimage(arena, dnat, flows)?;
    let pre_perm = arena.and(pre_flows, compiled.permit_bdd)?;
    let pre_deny = arena.and(pre_flows, compiled.deny_bdd)?;
    let post_perm = nat_rewrite(arena, dnat, pre_perm)?;
    let post_deny = nat_rewrite(arena, dnat, pre_deny)?;
    Ok((arena.and(flows, post_perm)?, arena.and(flows, post_deny)?))
}

pub(super) fn exact_host_owned_check(
    arena: &BddArena,
    arp_failed: BddId,
    is_v6: bool,
    caches: &mut SymbolicCaches,
    dataplane: &Dataplane,
) -> Option<bool> {
    if is_v6 {
        let qp = dst_ipv6_prefix(arena, arp_failed)?;
        (qp.prefix_len() == 128).then(|| caches.is_owned_ip::<Ipv6>(dataplane, qp.addr()))
    } else {
        let qp = dst_ipv4_prefix(arena, arp_failed)?;
        (qp.prefix_len() == 32).then(|| caches.is_owned_ip::<Ipv4>(dataplane, qp.addr()))
    }
}

pub(super) fn dst_prefix_from_bdd_inner<F: IpFamily>(
    arena: &BddArena,
    flows: BddId,
    fixed_bits: impl FnOnce(&BddArena, BddId) -> Option<(F::Bits, u8)>,
) -> Option<F::Prefix> {
    let (var, low, high) = arena.node(flows)?;
    if var != VAR_IP_VERSION {
        return None;
    }
    let child = if F::IS_V6 {
        low.is_false().then_some(high)?
    } else {
        high.is_false().then_some(low)?
    };
    let (bits, len) = fixed_bits(arena, child)?;
    (len > 0)
        .then(|| F::prefix_new(F::bits_to_addr(bits), len).ok())
        .flatten()
}

pub(super) fn dst_ipv4_prefix(arena: &BddArena, v4_flows: BddId) -> Option<HsIpv4Prefix> {
    dst_prefix_from_bdd_inner::<Ipv4>(arena, v4_flows, |a, lo| {
        a.fixed_leading_bits_u32(lo, VAR_DST_IP_BASE, 32)
    })
}

pub(super) fn dst_ipv6_prefix(arena: &BddArena, v6_flows: BddId) -> Option<HsIpv6Prefix> {
    dst_prefix_from_bdd_inner::<Ipv6>(arena, v6_flows, |a, hi| {
        a.fixed_leading_bits_u128(hi, VAR_DST_IP_BASE, 128)
    })
}

pub(super) fn intern_action_set<'a>(
    action_sets: &mut Vec<&'a [FibAction]>,
    acts: &'a [FibAction],
) -> u32 {
    if let Some(pos) = action_sets.iter().position(|&s| s == acts) {
        return u32::try_from(pos).unwrap_or_else(|_| unreachable!());
    }
    let id = u32::try_from(action_sets.len()).unwrap_or_else(|_| unreachable!());
    action_sets.push(acts);
    id
}

pub(super) fn finish_constrained_plan<F: IpFamily>(
    arena: &mut BddArena,
    query_prefix: F::Prefix,
    more_specific: Vec<(F::IrPrefix, &[FibAction])>,
    fallback: Option<&[FibAction]>,
) -> Result<ConstrainedFibPlan, BddLimitError> {
    let fb_slice = fallback.unwrap_or(&[]);
    if more_specific.is_empty() || more_specific.iter().all(|(_, acts)| *acts == fb_slice) {
        return Ok(ConstrainedFibPlan::Uniform(Arc::from(fb_slice)));
    }

    let mut action_sets: Vec<&[FibAction]> = Vec::new();
    let cap = if F::IS_V6 {
        more_specific.len().saturating_mul(16).max(64)
    } else {
        more_specific.len().saturating_mul(8).max(32)
    };
    let mut trie = PrefixTrie::with_capacity(cap);
    if let Some(fb) = fallback {
        let fb_id = intern_action_set(&mut action_sets, fb);
        trie.insert::<F>(
            F::addr_to_bits(F::prefix_addr(query_prefix)),
            F::prefix_len(query_prefix),
            fb_id,
        );
    }
    // `more_specific` is sorted most-specific first; insert least-specific first so
    // more-specific prefixes win in the trie.
    for (pfx, actions) in more_specific.into_iter().rev() {
        let set_id = intern_action_set(&mut action_sets, actions);
        trie.insert::<F>(F::ir_prefix_to_bits(pfx), F::ir_prefix_len(pfx), set_id);
    }

    let (by_set, no_route) = trie.compile_bdd_partition_raw(F::IS_V6, arena)?;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (set_id, bdd) in by_set {
        for action in action_sets[set_id as usize] {
            let prev = by_action.get(action).copied().unwrap_or(BddId::FALSE);
            let combined = arena.or(prev, bdd)?;
            by_action.insert(action.clone(), combined);
        }
    }

    Ok(ConstrainedFibPlan::Partition(Arc::new((
        by_action.into_iter().collect(),
        no_route,
    ))))
}

pub(super) trait SymbolicFamily: IpFamily {
    fn wrap_addr(addr: Self::Addr) -> IpAddr;
    fn family_caches(caches: &mut SymbolicCaches) -> &mut FamilyCaches<Self>;
    fn iface_prefixes(iface: &hier_config_ir::NeutralInterface) -> &[Self::IrPrefix];
    fn host_prefixes(host: &hier_config_topology::HostEndpoint) -> &[Self::IrPrefix];
    fn dst_prefix_from_bdd(arena: &BddArena, flows: BddId) -> Option<Self::Prefix>;
    fn relative_entry_count(relative: &RelativeVrfFib) -> usize;
    fn collect_relative_entries(relative: &RelativeVrfFib) -> Vec<(Self::IrPrefix, u32)>;
    fn local_overlay_entries_sorted(fib: &VrfFib) -> Vec<(Self::IrPrefix, &[FibAction])>;
    fn compile_full_bdd_partition(
        fib: &VrfFib,
        arena: &mut BddArena,
    ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError>;
    fn build_constrained_plan(
        arena: &mut BddArena,
        fib: &VrfFib,
        query_prefix: Self::Prefix,
    ) -> Result<ConstrainedFibPlan, BddLimitError>;
    fn acl_has_interface_match(acl: &Self::Acl) -> bool;
    fn compile_acl_for_interface(
        arena: &mut BddArena,
        cfg: Option<&hier_config_ir::NeutralConfig>,
        acl: &Self::Acl,
        iface: &str,
        ctx: Option<&InterfaceFilterContext>,
        resolutions: Option<&hier_config_topology::RuntimeResolutions>,
    ) -> Result<CompiledAcl, BddLimitError>;
    fn compile_acl_bdds(
        arena: &mut BddArena,
        cfg: Option<&hier_config_ir::NeutralConfig>,
        acl: &Self::Acl,
        resolutions: Option<&hier_config_topology::RuntimeResolutions>,
    ) -> Result<CompiledAcl, BddLimitError>;
    fn encode_acl_line(arena: &mut BddArena, line: &Self::AclLine) -> Result<BddId, BddLimitError>;
}

macro_rules! impl_symbolic_family {
    (
        $marker:ident,
        variant: $variant:ident,
        addr: $addr:ty,
        hs_pfx: $hs_pfx:ty,
        ir_pfx: $ir_pfx:ty,
        acl: $acl:ty,
        line: $line:ty,
        caches_field: $caches_field:ident,
        pfx_field: $pfx_field:ident,
        dst_fn: $dst_fn:ident,
        rel_count: $rel_count:ident,
        rel_collect: $rel_collect:ident,
        overlay_fn: $overlay_fn:expr,
        compile_full: $compile_full:ident,
        query_constrained: $query_constrained:ident,
        compile_iface: $compile_iface:ident,
        compile_bdds: $compile_bdds:ident,
        compile_bdds_cfg: $compile_bdds_cfg:ident,
        encode_line: $encode_line:ident
    ) => {
        impl SymbolicFamily for $marker {
            fn wrap_addr(addr: $addr) -> IpAddr {
                IpAddr::$variant(addr)
            }
            fn family_caches(caches: &mut SymbolicCaches) -> &mut FamilyCaches<Self> {
                &mut caches.$caches_field
            }
            fn iface_prefixes(iface: &hier_config_ir::NeutralInterface) -> &[$ir_pfx] {
                iface.$pfx_field()
            }
            fn host_prefixes(host: &hier_config_topology::HostEndpoint) -> &[$ir_pfx] {
                &host.$pfx_field
            }
            fn dst_prefix_from_bdd(arena: &BddArena, flows: BddId) -> Option<$hs_pfx> {
                $dst_fn(arena, flows)
            }
            fn relative_entry_count(relative: &RelativeVrfFib) -> usize {
                relative.$rel_count()
            }
            fn collect_relative_entries(relative: &RelativeVrfFib) -> Vec<($ir_pfx, u32)> {
                relative.$rel_collect()
            }
            fn local_overlay_entries_sorted(fib: &VrfFib) -> Vec<($ir_pfx, &[FibAction])> {
                ($overlay_fn)(fib)
            }
            fn compile_full_bdd_partition(
                fib: &VrfFib,
                arena: &mut BddArena,
            ) -> Result<(Vec<(FibAction, BddId)>, BddId), BddLimitError> {
                fib.$compile_full(arena)
            }
            fn build_constrained_plan(
                arena: &mut BddArena,
                fib: &VrfFib,
                query_prefix: $hs_pfx,
            ) -> Result<ConstrainedFibPlan, BddLimitError> {
                let Some((more_specific, fallback)) = fib.$query_constrained(
                    query_prefix.addr(),
                    query_prefix.prefix_len(),
                    CONSTRAINED_LINEAR_THRESHOLD,
                ) else {
                    return Ok(ConstrainedFibPlan::FallbackFull);
                };
                finish_constrained_plan::<$marker>(arena, query_prefix, more_specific, fallback)
            }
            fn acl_has_interface_match(acl: &$acl) -> bool {
                acl.lines.iter().any(|l| l.interface_match.is_some())
            }
            fn compile_acl_for_interface(
                arena: &mut BddArena,
                cfg: Option<&hier_config_ir::NeutralConfig>,
                acl: &$acl,
                iface: &str,
                ctx: Option<&InterfaceFilterContext>,
                resolutions: Option<&hier_config_topology::RuntimeResolutions>,
            ) -> Result<CompiledAcl, BddLimitError> {
                $compile_iface(arena, cfg, acl, iface, ctx, resolutions)
            }
            fn compile_acl_bdds(
                arena: &mut BddArena,
                cfg: Option<&hier_config_ir::NeutralConfig>,
                acl: &$acl,
                resolutions: Option<&hier_config_topology::RuntimeResolutions>,
            ) -> Result<CompiledAcl, BddLimitError> {
                match cfg {
                    Some(c) => $compile_bdds_cfg(arena, c, acl, resolutions),
                    None => $compile_bdds(arena, acl),
                }
            }
            fn encode_acl_line(arena: &mut BddArena, line: &$line) -> Result<BddId, BddLimitError> {
                $encode_line(arena, line)
            }
        }
    };
}

pub(super) fn v4_local_overlay_entries_sorted(
    fib: &VrfFib,
) -> Vec<(hier_config_ir::Ipv4Prefix, &[FibAction])> {
    let mut entries: Vec<_> = fib.local_v4_overlay_entries().collect();
    entries.sort_by(|(a, _), (b, _)| {
        b.prefix_len()
            .cmp(&a.prefix_len())
            .then_with(|| a.addr().cmp(&b.addr()))
    });
    entries
}

impl_symbolic_family!(
    Ipv4,
    variant: V4,
    addr: Ipv4Addr,
    hs_pfx: HsIpv4Prefix,
    ir_pfx: hier_config_ir::Ipv4Prefix,
    acl: IpAccessList,
    line: hier_config_ir::AclLine,
    caches_field: v4,
    pfx_field: ipv4_addresses,
    dst_fn: dst_ipv4_prefix,
    rel_count: v4_entry_count,
    rel_collect: collect_v4_entries,
    overlay_fn: v4_local_overlay_entries_sorted,
    compile_full: compile_ipv4_bdd_partition,
    query_constrained: query_v4_constrained,
    compile_iface: compile_acl_to_bdds_for_interface_with_resolutions,
    compile_bdds: compile_acl_to_bdds,
    compile_bdds_cfg: compile_acl_to_bdds_with_config_and_resolutions,
    encode_line: encode_ipv4_acl_line
);

impl_symbolic_family!(
    Ipv6,
    variant: V6,
    addr: Ipv6Addr,
    hs_pfx: HsIpv6Prefix,
    ir_pfx: hier_config_ir::Ipv6Prefix,
    acl: Ipv6AccessList,
    line: hier_config_ir::Ipv6AclLine,
    caches_field: v6,
    pfx_field: ipv6_addresses,
    dst_fn: dst_ipv6_prefix,
    rel_count: v6_entry_count,
    rel_collect: collect_v6_entries,
    overlay_fn: VrfFib::ipv6_entries_most_specific_first,
    compile_full: compile_ipv6_bdd_partition,
    query_constrained: query_v6_constrained,
    compile_iface: compile_ipv6_acl_to_bdds_for_interface_with_resolutions,
    compile_bdds: compile_ipv6_acl_to_bdds,
    compile_bdds_cfg: compile_ipv6_acl_to_bdds_with_config_and_resolutions,
    encode_line: encode_ipv6_acl_line
);

pub(super) fn get_or_compile_relative<F: SymbolicFamily>(
    arena: &mut BddArena,
    relative: &Arc<RelativeVrfFib>,
    caches: &mut SymbolicCaches,
) -> Result<Arc<RelativeFibBddPartition<F>>, BddLimitError> {
    let ptr_key = Arc::as_ptr(relative) as usize;
    if let Some(cached) = F::family_caches(caches).relative_fib.get(&ptr_key) {
        return Ok(Arc::clone(cached));
    }
    let entries = F::collect_relative_entries(relative);
    let mut trie = PrefixTrie::with_capacity(entries.len().saturating_mul(2));
    let mut sorted_entries: Vec<(F::Bits, u8, u32)> = Vec::with_capacity(entries.len());
    for (pfx, set_id) in entries {
        let net = F::ir_prefix_to_bits(pfx);
        let plen = F::ir_prefix_len(pfx);
        trie.insert::<F>(net, plen, set_id);
        sorted_entries.push((net, plen, set_id));
    }
    sorted_entries.sort_unstable_by_key(|&(net, plen, _)| (net, plen));
    let (by_action_set, no_route) = trie.compile_bdd_partition_raw(F::IS_V6, arena)?;
    let built = Arc::new(RelativeFibBddPartition {
        by_action_set,
        no_route,
        sorted_entries,
    });
    F::family_caches(caches)
        .relative_fib
        .insert(ptr_key, Arc::clone(&built));
    Ok(built)
}

pub(super) fn merge_relative_into_partition(
    arena: &mut BddArena,
    rel_by_action_set: &[(u32, BddId)],
    rel_no_route: BddId,
    resolved_rel_actions: &[Vec<FibAction>],
    local_claimed: BddId,
    by_action: &mut BTreeMap<FibAction, BddId>,
) -> Result<BddId, BddLimitError> {
    let keep_rel = local_claimed.negate();
    for &(set_id, rel_bdd) in rel_by_action_set {
        let masked = if local_claimed.is_false() {
            rel_bdd
        } else {
            arena.and(rel_bdd, keep_rel)?
        };
        if masked.is_false() {
            continue;
        }
        for action in &resolved_rel_actions[set_id as usize] {
            let prev = by_action.get(action).copied().unwrap_or(BddId::FALSE);
            let combined = arena.or(prev, masked)?;
            by_action.insert(action.clone(), combined);
        }
    }
    if local_claimed.is_false() {
        Ok(rel_no_route)
    } else {
        arena.and(rel_no_route, keep_rel)
    }
}

pub(super) fn subtract_more_specific_rel<F: SymbolicFamily>(
    arena: &mut BddArena,
    sorted_entries: &[(F::Bits, u8, u32)],
    net: F::Bits,
    plen: u8,
    mut eff: BddId,
    caches: &mut SymbolicCaches,
) -> Result<BddId, BddLimitError> {
    if plen >= F::BITS {
        return Ok(eff);
    }
    let end = F::prefix_hi_bits(net, plen);
    let start_idx = sorted_entries.partition_point(|e| e.0 < net);
    for &(r_net, r_len, _) in &sorted_entries[start_idx..] {
        if r_net > end {
            break;
        }
        if r_len > plen {
            let r_hs =
                F::prefix_new(F::bits_to_addr(r_net), r_len).unwrap_or_else(|_| unreachable!());
            let r_bdd = F::family_caches(caches).dst_prefix(arena, r_hs)?;
            eff = arena.diff(eff, r_bdd)?;
            if eff.is_false() {
                break;
            }
        }
    }
    Ok(eff)
}

pub(super) fn compile_partition_from_shared_relative<F: SymbolicFamily>(
    arena: &mut BddArena,
    fib: &VrfFib,
    caches: &mut SymbolicCaches,
) -> Result<FibPartition, BddLimitError> {
    let rel_part = get_or_compile_relative::<F>(arena, fib.relative_fib(), caches)?;
    let resolved_rel_actions = fib.resolved_action_sets();

    let local_entries = F::local_overlay_entries_sorted(fib);
    let mut local_claimed = BddId::FALSE;
    let mut by_action: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (pfx, actions) in local_entries {
        let net = F::ir_prefix_to_bits(pfx);
        let plen = F::ir_prefix_len(pfx);
        let matches_rel = rel_part
            .sorted_entries
            .binary_search_by_key(&(net, plen), |&(r_net, r_len, _)| (r_net, r_len))
            .is_ok_and(|idx| {
                let set_id = rel_part.sorted_entries[idx].2;
                resolved_rel_actions[set_id as usize].as_slice() == actions
            });
        if matches_rel {
            continue;
        }
        let hs_pfx =
            F::prefix_new(F::ir_prefix_network(pfx), plen).unwrap_or_else(|_| unreachable!());
        let raw_eff = F::family_caches(caches).dst_prefix(arena, hs_pfx)?;
        let masked_rel = subtract_more_specific_rel::<F>(
            arena,
            &rel_part.sorted_entries,
            net,
            plen,
            raw_eff,
            caches,
        )?;
        let eff = arena.diff(masked_rel, local_claimed)?;
        if eff.is_false() {
            continue;
        }
        local_claimed = arena.or(local_claimed, eff)?;
        for action in actions {
            let prev = by_action.get(action).copied().unwrap_or(BddId::FALSE);
            let combined = arena.or(prev, eff)?;
            by_action.insert(action.clone(), combined);
        }
    }

    let no_route = merge_relative_into_partition(
        arena,
        &rel_part.by_action_set,
        rel_part.no_route,
        resolved_rel_actions,
        local_claimed,
        &mut by_action,
    )?;

    Ok(Arc::new((by_action.into_iter().collect(), no_route)))
}

/// Soundly verifies whether the pure IPv4 + EVPN Type-5 forwarding graph (superset over
/// ACL/firewall filters) is completely loop-free and bounded by `< max_hops` across every
/// destination equivalence class in `dataplane`.
///
/// Returns `true` ONLY when every destination interval is mathematically proven free of
/// forwarding loops and hop-limit breaches; returns `false` on any unsupported dynamic
/// redirect (DNAT, PBR, VIPs, tunnels, MPLS/SRv6, IPv6, static/proxy ARP) or whenever a
/// potential cycle / hop-cap path exists, causing callers to run exact BDD verification.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn check_provably_loop_free_v4(dataplane: &Dataplane, max_hops: usize) -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    type VrfTagChunkResult = (Vec<Vec<u32>>, Vec<Vec<u32>>, Vec<(u32, u32, u32)>);

    if max_hops == 0
        || dataplane.mpls().is_active
        || dataplane.srv6().is_active
        || !dataplane.topology().tunnel_edges.is_empty()
    {
        return false;
    }

    let snapshot = dataplane.snapshot();
    for dev in snapshot.devices().values() {
        let cfg = &dev.neutral;
        let has_linux_policy_rules = || {
            dev.vendor_ext
                .as_deref()
                .is_some_and(|e| !e.data().linux_policy_rules.is_empty())
        };
        let has_interface_steering = || {
            cfg.interfaces.values().any(|i| {
                i.pbr_policy().is_some()
                    || i.ipv6_pbr_policy().is_some()
                    || i.local_proxy_arp()
                    || !i.static_arp_entries().is_empty()
            })
        };
        let has_stateful_nat = || {
            cfg.nat_rules()
                .iter()
                .any(|r| r.direction == NatDirection::Destination || r.reversible)
        };
        if has_stateful_nat()
            || !cfg.pbr_policies().is_none_or(BTreeMap::is_empty)
            || !cfg.virtual_servers().is_none_or(BTreeMap::is_empty)
            || has_linux_policy_rules()
            || has_interface_steering()
        {
            return false;
        }
    }

    let mut vrf_list: Vec<(&str, &str, &VrfFib)> = Vec::new();
    let mut vrf_indices: FxHashMap<(&str, &str), u32> = FxHashMap::default();
    for (node, vrfs) in dataplane.fibs() {
        for (vrf, fib) in vrfs {
            if fib.has_ipv6_entries() {
                return false;
            }
            let Ok(idx) = u32::try_from(vrf_list.len()) else {
                return false;
            };
            vrf_indices.insert((node.as_str(), vrf.as_str()), idx);
            vrf_list.push((node.as_str(), vrf.as_str(), fib));
        }
    }
    let num_vrfs = vrf_list.len();
    if num_vrfs == 0 {
        return true;
    }
    let Ok(num_vrfs_u32) = u32::try_from(num_vrfs) else {
        return false;
    };

    // Build per-node L3 IPv4 neighbor table: node -> sorted Vec<(peer_ip_bits, egress_iface, peer_vrf_idx)>.
    let mut l3_nbrs: FxHashMap<&str, Vec<(u32, &str, u32)>> = FxHashMap::default();
    for edge in dataplane.topology().layer3.edges() {
        let IpAddr::V4(peer_v4) = edge.ip2 else {
            continue;
        };
        let peer_vrf = snapshot
            .device(&edge.node2.node)
            .and_then(|d| d.neutral.interfaces.get(&edge.node2.interface))
            .and_then(hier_config_ir::NeutralInterface::vrf)
            .unwrap_or(hier_config_ir::DEFAULT_VRF);
        if let Some(&dst_idx) = vrf_indices.get(&(edge.node2.node.as_str(), peer_vrf)) {
            l3_nbrs.entry(edge.node1.node.as_str()).or_default().push((
                peer_v4.to_bits(),
                edge.node1.interface.as_str(),
                dst_idx,
            ));
        }
    }
    for list in l3_nbrs.values_mut() {
        list.sort_unstable_by_key(|&(ip, _, _)| ip);
    }

    // Build compact EVPN Type-5 `(vtep_ip_bits, dst_vrf) -> Vec<target_vrf_idx>` superset map
    // directly from `CompactEvpnTables` with zero `unpack_all()` / `unpack_device()` calls.
    let compact_evpn = dataplane.compact_evpn_tables();
    let mut evpn_vtep_targets: FxHashMap<(u32, &str), Vec<u32>> = FxHashMap::default();
    if !compact_evpn.devices.is_empty() {
        let pool_targets: Vec<Option<(u32, u32)>> = compact_evpn
            .pool_type5
            .iter()
            .map(|r5| {
                let IpAddr::V4(vtep_v4) = r5.vtep_ip else {
                    return None;
                };
                let target_vrf = snapshot
                    .device(&r5.origin_node)
                    .and_then(|dev| crate::evpn::resolve_remote_vtep_vrf(&dev.neutral, r5))
                    .unwrap_or_else(|| r5.vrf.clone());
                let &target_idx =
                    vrf_indices.get(&(r5.origin_node.as_str(), target_vrf.as_str()))?;
                Some((vtep_v4.to_bits(), target_idx))
            })
            .collect();
        let mut seen_pairs: FxHashSet<(u32, &str)> = FxHashSet::default();
        for dev_rib in compact_evpn.devices.values() {
            for (pool_idx, dst_vrf) in &dev_rib.type5_entries {
                if !seen_pairs.insert((*pool_idx, dst_vrf.as_str())) {
                    continue;
                }
                if let Some(Some((vtep_bits, target_idx))) = pool_targets.get(*pool_idx as usize) {
                    let entry = evpn_vtep_targets
                        .entry((*vtep_bits, dst_vrf.as_str()))
                        .or_default();
                    if !entry.contains(target_idx) {
                        entry.push(*target_idx);
                    }
                }
            }
        }
    }

    // Pre-resolve every `(vrf_idx, action_tag)` into a compact target ID in parallel:
    // - `0`: terminal (no outgoing edge)
    // - `1..=num_vrfs`: single target VRF (`id - 1`)
    // - `> num_vrfs`: index into `multi_targets` (`id - num_vrfs - 1`)
    let build_threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 8)
        .min(num_vrfs.div_ceil(64).max(1));
    let vrf_chunk = num_vrfs.div_ceil(build_threads);
    let partial_results: Vec<VrfTagChunkResult> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(build_threads);
        for tid in 0..build_threads {
            let start = tid * vrf_chunk;
            let end = (start + vrf_chunk).min(num_vrfs);
            if start >= end {
                continue;
            }
            let vrf_list_ref = &vrf_list;
            let vrf_indices_ref = &vrf_indices;
            let l3_nbrs_ref = &l3_nbrs;
            let evpn_vtep_ref = &evpn_vtep_targets;
            handles.push(scope.spawn(move || {
                let mut local_tag_maps: Vec<Vec<u32>> = Vec::with_capacity(end - start);
                let mut local_multi: Vec<Vec<u32>> = Vec::new();
                let mut local_intern: FxHashMap<Vec<u32>, u32> = FxHashMap::default();
                let mut local_deliver: Vec<(u32, u32, u32)> = Vec::new();
                let mut scratch: Vec<u32> = Vec::new();

                for (offset, &(node, vrf, fib)) in vrf_list_ref[start..end].iter().enumerate() {
                    #[allow(clippy::cast_possible_truncation)]
                    let vrf_idx_u32 = (start + offset) as u32;
                    let node_nbrs = l3_nbrs_ref.get(node).map_or(&[][..], Vec::as_slice);
                    let mut tag_map = Vec::new();
                    tag_map.push(0u32); // tag 0 = Accept (terminal)
                    let mut tag = 1u32;
                    while let Some(actions) = fib.resolve_v4_action_tag(tag) {
                        scratch.clear();
                        for action in actions {
                            match action {
                                FibAction::Accept | FibAction::DropNullRoute => {}
                                FibAction::NextVrf(next_vrf) => {
                                    if let Some(&dst) =
                                        vrf_indices_ref.get(&(node, next_vrf.as_str()))
                                    {
                                        scratch.push(dst);
                                    }
                                }
                                FibAction::DeliverToSubnet { iface } => {
                                    let iface_s = iface.as_str();
                                    for &(peer_bits, nbr_iface, dst_idx) in node_nbrs {
                                        if nbr_iface == iface_s {
                                            local_deliver.push((peer_bits, vrf_idx_u32, dst_idx));
                                        }
                                    }
                                }
                                FibAction::Forward {
                                    egress_iface,
                                    arp_ip,
                                } => {
                                    let iface_s = egress_iface.as_str();
                                    match arp_ip {
                                        Some(IpAddr::V4(nh_v4)) => {
                                            let nh_bits = nh_v4.to_bits();
                                            let pos = node_nbrs
                                                .partition_point(|&(ip, _, _)| ip < nh_bits);
                                            let mut matched_l3 = false;
                                            for &(peer_bits, nbr_iface, dst_idx) in
                                                &node_nbrs[pos..]
                                            {
                                                if peer_bits != nh_bits {
                                                    break;
                                                }
                                                if nbr_iface == iface_s {
                                                    scratch.push(dst_idx);
                                                    matched_l3 = true;
                                                }
                                            }
                                            if !matched_l3
                                                && let Some(evpn_dsts) =
                                                    evpn_vtep_ref.get(&(nh_bits, vrf))
                                            {
                                                scratch.extend_from_slice(evpn_dsts);
                                            }
                                        }
                                        None => {
                                            for &(_, nbr_iface, dst_idx) in node_nbrs {
                                                if nbr_iface == iface_s {
                                                    scratch.push(dst_idx);
                                                }
                                            }
                                        }
                                        Some(IpAddr::V6(_)) => {}
                                    }
                                }
                            }
                        }
                        scratch.sort_unstable();
                        scratch.dedup();
                        let code = match scratch.as_slice() {
                            [] => 0,
                            &[single] => single + 1,
                            _ => {
                                if let Some(&existing) = local_intern.get(&scratch) {
                                    existing
                                } else {
                                    #[allow(clippy::cast_possible_truncation)]
                                    let midx = local_multi.len() as u32;
                                    let id = num_vrfs_u32.saturating_add(1).saturating_add(midx);
                                    local_multi.push(scratch.clone());
                                    local_intern.insert(scratch.clone(), id);
                                    id
                                }
                            }
                        };
                        tag_map.push(code);
                        tag += 1;
                    }
                    local_tag_maps.push(tag_map);
                }
                (local_tag_maps, local_multi, local_deliver)
            }));
        }
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let mut multi_targets: Vec<Vec<u32>> = Vec::new();
    let mut deliver_peer_targets: Vec<(u32, u32, u32)> = Vec::new();
    let mut vrf_tag_targets: Vec<Vec<u32>> = Vec::with_capacity(num_vrfs);
    for (mut tag_maps, local_multi, local_deliver) in partial_results {
        #[allow(clippy::cast_possible_truncation)]
        let multi_offset = multi_targets.len() as u32;
        if multi_offset > 0 && !local_multi.is_empty() {
            for map in &mut tag_maps {
                for code in map.iter_mut() {
                    if *code > num_vrfs_u32 {
                        *code = code.saturating_add(multi_offset);
                    }
                }
            }
        }
        multi_targets.extend(local_multi);
        deliver_peer_targets.extend(local_deliver);
        vrf_tag_targets.extend(tag_maps);
    }

    deliver_peer_targets.sort_unstable();
    deliver_peer_targets.dedup();

    let dec_table = crate::atomic_predicates::DecTableV4::from_dataplane(dataplane);
    let dec_len = dec_table.len();
    if dec_len == 0 {
        return true;
    }

    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .clamp(1, 8)
        .min(dec_len.div_ceil(64).max(1));
    let found_loop = AtomicBool::new(false);
    let chunk_size = dec_len.div_ceil(threads);

    std::thread::scope(|scope| {
        for tid in 0..threads {
            let start = tid * chunk_size;
            let end = (start + chunk_size).min(dec_len);
            if start >= end {
                continue;
            }
            let vrf_list_ref = &vrf_list;
            let vrf_tag_targets_ref = &vrf_tag_targets;
            let multi_targets_ref = &multi_targets;
            let deliver_ref = &deliver_peer_targets;
            let dec_ref = &dec_table;
            let found_ref = &found_loop;
            scope.spawn(move || {
                let mut edges = vec![vec![0u32; num_vrfs]; 8];
                let mut dfs_state = vec![0u32; num_vrfs];
                let mut dfs_depth = vec![0usize; num_vrfs];
                let mut dfs_epoch = 0u32;
                let mut stack: Vec<(usize, usize)> = Vec::with_capacity(64);
                let mut dec_idx = start;
                while dec_idx < end && !found_ref.load(Ordering::Relaxed) {
                    let batch_len = (end - dec_idx).min(8);
                    let mut ips = [0u32; 8];
                    for (lane, ip) in ips.iter_mut().enumerate().take(batch_len) {
                        *ip = dec_ref.interval(dec_idx + lane).lo;
                    }
                    for v in 0..num_vrfs {
                        let tags = vrf_list_ref[v].2.lookup_v4_tags_batch8(ips);
                        let map = &vrf_tag_targets_ref[v];
                        for lane in 0..batch_len {
                            let t = tags[lane];
                            edges[lane][v] = if t == u32::MAX {
                                0
                            } else {
                                map.get(t as usize).copied().unwrap_or(0)
                            };
                        }
                    }
                    for (lane, lane_edges) in edges.iter().enumerate().take(batch_len) {
                        let iv = dec_ref.interval(dec_idx + lane);
                        let lo_pos = deliver_ref.partition_point(|&(ip, _, _)| ip < iv.lo);
                        let mut hi_pos = lo_pos;
                        while hi_pos < deliver_ref.len() && deliver_ref[hi_pos].0 <= iv.hi {
                            hi_pos += 1;
                        }
                        let extra = &deliver_ref[lo_pos..hi_pos];
                        if graph_has_loop_or_exceeds_hops(
                            lane_edges,
                            num_vrfs_u32,
                            multi_targets_ref,
                            extra,
                            max_hops,
                            &mut dfs_state,
                            &mut dfs_depth,
                            &mut dfs_epoch,
                            &mut stack,
                        ) {
                            found_ref.store(true, Ordering::Relaxed);
                            return;
                        }
                    }
                    dec_idx += batch_len;
                }
            });
        }
    });

    !found_loop.load(Ordering::Relaxed)
}

#[allow(clippy::too_many_arguments, clippy::cognitive_complexity)]
pub(super) fn graph_has_loop_or_exceeds_hops(
    edges: &[u32],
    num_vrfs_u32: u32,
    multi_targets: &[Vec<u32>],
    extra: &[(u32, u32, u32)],
    max_hops: usize,
    dfs_state: &mut [u32],
    dfs_depth: &mut [usize],
    dfs_epoch: &mut u32,
    stack: &mut Vec<(usize, usize)>,
) -> bool {
    *dfs_epoch = dfs_epoch.wrapping_add(2);
    if *dfs_epoch < 2 {
        dfs_state.fill(0);
        *dfs_epoch = 2;
    }
    let visiting = *dfs_epoch;
    let done = visiting + 1;
    let num_vrfs = edges.len();

    for start in 0..num_vrfs {
        if dfs_state[start] == done {
            continue;
        }
        let has_extra = extra.iter().any(|&(_, s, _)| s as usize == start);
        if edges[start] == 0 && !has_extra {
            dfs_state[start] = done;
            dfs_depth[start] = 0;
            continue;
        }
        stack.clear();
        dfs_state[start] = visiting;
        dfs_depth[start] = 0;
        stack.push((start, 0));

        while let Some(&(u, step)) = stack.last() {
            let code = edges[u];
            let base_len = if code == 0 {
                0
            } else if code <= num_vrfs_u32 {
                1
            } else {
                multi_targets[(code - num_vrfs_u32 - 1) as usize].len()
            };
            let next_v = if step < base_len {
                if code <= num_vrfs_u32 {
                    Some((code - 1) as usize)
                } else {
                    Some(multi_targets[(code - num_vrfs_u32 - 1) as usize][step] as usize)
                }
            } else {
                let mut ex_idx = step - base_len;
                let mut found = None;
                for &(_, s, d) in extra {
                    if s as usize == u {
                        if ex_idx == 0 {
                            found = Some(d as usize);
                            break;
                        }
                        ex_idx -= 1;
                    }
                }
                found
            };

            if let Some(v) = next_v {
                if let Some(top) = stack.last_mut() {
                    top.1 = step + 1;
                }
                let st = dfs_state[v];
                if st == visiting {
                    return true;
                }
                if st == done {
                    let cand = dfs_depth[v] + 1;
                    if cand >= max_hops {
                        return true;
                    }
                    if cand > dfs_depth[u] {
                        dfs_depth[u] = cand;
                    }
                } else {
                    dfs_state[v] = visiting;
                    dfs_depth[v] = 0;
                    stack.push((v, 0));
                }
            } else {
                stack.pop();
                dfs_state[u] = done;
                let d_u = dfs_depth[u];
                if let Some(&(parent, _)) = stack.last() {
                    let cand = d_u + 1;
                    if cand >= max_hops {
                        return true;
                    }
                    if cand > dfs_depth[parent] {
                        dfs_depth[parent] = cand;
                    }
                }
            }
        }
    }
    false
}
