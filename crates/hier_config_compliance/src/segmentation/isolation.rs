//! Symbolic zone-pair isolation proofs (PCI DSS 1.3/1.4/11.4.5, Purdue laws).
//!
//! For every ordered zone pair `(A, B)` and address family the engine encodes the
//! unauthorized header space
//!
//! ```text
//! src ∈ A ∧ dst ∈ B ∧ ¬tracked ∧ ¬(⋃ active conduits A→B ∪ ⋃ replies of conduits B→A)
//! ```
//!
//! and runs [`SymbolicReachabilityEngine`] from every attachment interface and host
//! of `A`. An empty result is a proof of isolation; any reaching disposition yields
//! a concrete counterexample confirmed by a [`TracerouteEngine`] trace.

use std::collections::BTreeSet;

use hier_config_dataplane::{
    Dataplane, FlowDisposition, MAX_TRACEROUTE_HOPS, StartLocation, SymbolicReachabilityEngine,
    TracerouteEngine,
};
use hier_config_ir::{IpPrefix as IrIpPrefix, Ipv4Prefix, Ipv6Prefix};
use hier_config_questions_core::dsl::{SUCCESS_DISPOSITIONS, format_start_location};
use hier_config_questions_core::{HeaderConstraint, IpVersion, disposition_name};
use hier_config_symbolic::{
    BddArena, BddId, DEFAULT_MAX_BDD_NODES, Flow, HeaderSpace, IpPrefix as HsIpPrefix,
    Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, PortRange, TcpFlagsMatch,
};

use super::SegmentationError;
use super::catalog::SegmentationCheck;
use super::policy::{
    Conduit, InterZoneDefault, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PurdueLevel, Service, Zone,
    ZoneConduitPolicy,
};
use super::report::{AddressFamily, FlowSummary, LeakWitness, PairProof, ProofStatus};
use super::resolve::{ResolvedZone, ZoneResolution};

const TCP_ACK: u8 = 0x10;

/// Shared inputs for isolation proofs.
#[derive(Debug, Clone, Copy)]
pub(super) struct ProofContext<'a> {
    pub(super) policy: &'a ZoneConduitPolicy,
    pub(super) resolution: &'a ZoneResolution,
    pub(super) day: i64,
    pub(super) max_witnesses: usize,
    pub(super) max_hops: usize,
}

impl<'a> ProofContext<'a> {
    pub(super) const fn new(
        policy: &'a ZoneConduitPolicy,
        resolution: &'a ZoneResolution,
        day: i64,
    ) -> Self {
        Self {
            policy,
            resolution,
            day,
            max_witnesses: 3,
            max_hops: MAX_TRACEROUTE_HOPS,
        }
    }
}

/// Outcome of one pair proof with raw counterexample flows.
#[derive(Debug, Clone)]
pub(super) struct PairOutcome {
    pub(super) proof: PairProof,
    pub(super) witnesses: Vec<(LeakWitness, Flow)>,
}

/// Ordered zone pair that must be isolated (outside declared conduits).
pub(super) fn pair_required(policy: &ZoneConduitPolicy, src: &Zone, dst: &Zone) -> bool {
    if src.id == dst.id {
        return false;
    }
    match policy.default_inter_zone {
        InterZoneDefault::Deny => true,
        InterZoneDefault::RegulatedOnly => {
            src.is_cde() || dst.is_cde() || src.is_purdue_classified() || dst.is_purdue_classified()
        }
    }
}

/// Most specific check describing an unauthorized `src → dst` flow.
pub(super) fn classify_pair(src: &Zone, dst: &Zone) -> SegmentationCheck {
    use super::policy::ZoneKind;
    let src_level = src.effective_level();
    let dst_level = dst.effective_level();
    if dst_level == Some(PurdueLevel::SisSafety) && src_level != Some(PurdueLevel::SisSafety) {
        return SegmentationCheck::PurdueSisExposure;
    }
    if dst_level == Some(PurdueLevel::L25Iiot) && src_level.is_some_and(PurdueLevel::is_it) {
        return SegmentationCheck::PurdueIiotInbound;
    }
    let it_ot = |a: Option<PurdueLevel>, b: Option<PurdueLevel>| {
        a.is_some_and(PurdueLevel::is_it) && b.is_some_and(PurdueLevel::is_ot)
    };
    if it_ot(src_level, dst_level) || it_ot(dst_level, src_level) {
        return SegmentationCheck::PurdueLevelSkip;
    }
    if src_level.is_some_and(PurdueLevel::is_cell_level)
        && dst_level.is_some_and(PurdueLevel::is_cell_level)
        && src.cell_id.is_some()
        && dst.cell_id.is_some()
        && src.cell_id != dst.cell_id
    {
        return SegmentationCheck::PurdueCellBreach;
    }
    if dst.is_cde() {
        return match src.kind {
            ZoneKind::Untrusted => SegmentationCheck::PciUntrustedToCde,
            ZoneKind::Wireless => SegmentationCheck::PciWirelessToCde,
            _ => SegmentationCheck::PciInboundContagion,
        };
    }
    if src.is_cde() {
        return SegmentationCheck::PciOutboundEgress;
    }
    SegmentationCheck::ZoneIsolation
}

fn hs_v4(p: Ipv4Prefix) -> Option<HsIpPrefix> {
    HsIpv4Prefix::new(p.addr(), p.prefix_len())
        .ok()
        .map(HsIpPrefix::V4)
}

fn hs_v6(p: Ipv6Prefix) -> Option<HsIpPrefix> {
    HsIpv6Prefix::new(p.addr(), p.prefix_len())
        .ok()
        .map(HsIpPrefix::V6)
}

fn zone_prefixes(zone: &ResolvedZone, family: AddressFamily) -> Vec<HsIpPrefix> {
    match family {
        AddressFamily::Ipv4 => zone.v4.iter().copied().filter_map(hs_v4).collect(),
        AddressFamily::Ipv6 => zone.v6.iter().copied().filter_map(hs_v6).collect(),
    }
}

/// More-specific prefixes of other zones nested inside `zone` (longest-match carve-outs).
fn carve_outs(
    resolution: &ZoneResolution,
    zone: &ResolvedZone,
    family: AddressFamily,
) -> Vec<HsIpPrefix> {
    let mut out = Vec::new();
    for other in resolution.zones.iter().filter(|z| z.id != zone.id) {
        match family {
            AddressFamily::Ipv4 => out.extend(
                other
                    .v4
                    .iter()
                    .filter(|o| {
                        zone.v4
                            .iter()
                            .any(|p| p.prefix_len() < o.prefix_len() && p.contains(o.network()))
                    })
                    .copied()
                    .filter_map(hs_v4),
            ),
            AddressFamily::Ipv6 => out.extend(
                other
                    .v6
                    .iter()
                    .filter(|o| {
                        zone.v6
                            .iter()
                            .any(|p| p.prefix_len() < o.prefix_len() && p.contains(o.network()))
                    })
                    .copied()
                    .filter_map(hs_v6),
            ),
        }
    }
    out
}

const fn ip_version(family: AddressFamily) -> IpVersion {
    match family {
        AddressFamily::Ipv4 => IpVersion::V4,
        AddressFamily::Ipv6 => IpVersion::V6,
    }
}

fn err(e: impl std::fmt::Display) -> SegmentationError {
    SegmentationError::Analysis(e.to_string())
}

#[derive(Clone, Copy)]
enum Side {
    Src,
    Dst,
}

fn encode_prefixes(
    arena: &mut BddArena,
    family: AddressFamily,
    side: Side,
    prefixes: Vec<HsIpPrefix>,
) -> Result<BddId, SegmentationError> {
    let mut hc = HeaderConstraint {
        ip_version: Some(ip_version(family)),
        ..HeaderConstraint::default()
    };
    match side {
        Side::Src => hc.src_prefixes = prefixes,
        Side::Dst => hc.dst_prefixes = prefixes,
    }
    hc.encode(arena).map_err(err)
}

/// Exclusive header space of a zone on one side (zone prefixes minus nested carve-outs).
fn zone_space(
    arena: &mut BddArena,
    ctx: &ProofContext<'_>,
    zone: &ResolvedZone,
    family: AddressFamily,
    side: Side,
) -> Result<BddId, SegmentationError> {
    let base = encode_prefixes(arena, family, side, zone_prefixes(zone, family))?;
    let carve = carve_outs(ctx.resolution, zone, family);
    if carve.is_empty() {
        return Ok(base);
    }
    let excl = encode_prefixes(arena, family, side, carve)?;
    let not_excl = arena.not(excl).map_err(err)?;
    arena.and(base, not_excl).map_err(err)
}

fn conduit_prefixes(raw: &[String], family: AddressFamily) -> Option<Vec<HsIpPrefix>> {
    if raw.is_empty() {
        return Some(Vec::new());
    }
    let parsed: Vec<HsIpPrefix> = raw
        .iter()
        .filter_map(|r| r.parse::<IrIpPrefix>().ok())
        .filter_map(|p| match (p, family) {
            (IrIpPrefix::V4(v4), AddressFamily::Ipv4) => hs_v4(v4),
            (IrIpPrefix::V6(v6), AddressFamily::Ipv6) => hs_v6(v6),
            _ => None,
        })
        .collect();
    (!parsed.is_empty()).then_some(parsed)
}

fn port_range(service: Service) -> Option<PortRange> {
    service
        .ports
        .and_then(|(lo, hi)| PortRange::new(lo, hi).ok())
}

const fn echo_reply(family: AddressFamily, request: u8) -> Option<u8> {
    match (family, request) {
        (AddressFamily::Ipv4, 8) => Some(0),
        (AddressFamily::Ipv6, 128) => Some(129),
        _ => None,
    }
}

/// Header constraint for one service of a conduit (forward or reply direction).
fn service_constraint(
    service: Service,
    family: AddressFamily,
    src: Vec<HsIpPrefix>,
    dst: Vec<HsIpPrefix>,
    reply: bool,
) -> Option<HeaderConstraint> {
    let mut hc = HeaderConstraint {
        ip_version: Some(ip_version(family)),
        src_prefixes: src,
        dst_prefixes: dst,
        ..HeaderConstraint::default()
    };
    let Some(proto) = service.protocol else {
        return Some(hc);
    };
    let icmp = if family == AddressFamily::Ipv4 {
        PROTO_ICMP
    } else {
        PROTO_ICMPV6
    };
    if (proto == PROTO_ICMP || proto == PROTO_ICMPV6) && proto != icmp {
        return None;
    }
    hc.ip_protocols = vec![proto];
    if let Some(range) = port_range(service) {
        if reply {
            hc.src_ports = vec![range];
        } else {
            hc.dst_ports = vec![range];
        }
    }
    if reply && proto == PROTO_TCP {
        hc.tcp_flags = Some(TcpFlagsMatch::new(TCP_ACK, TCP_ACK));
    }
    if let Some(t) = service.icmp_type {
        hc.icmp_types = vec![if reply { echo_reply(family, t)? } else { t }];
    }
    Some(hc)
}

/// Header constraints for every active conduit allowance relevant to `src → dst`.
fn allowed_constraints(
    ctx: &ProofContext<'_>,
    src: &str,
    dst: &str,
    family: AddressFamily,
) -> Vec<HeaderConstraint> {
    let mut out = Vec::new();
    for conduit in ctx
        .policy
        .conduits
        .iter()
        .filter(|c| c.is_active_on(ctx.day))
    {
        let forward = conduit.from_zone == src && conduit.to_zone == dst;
        let reply = conduit.from_zone == dst && conduit.to_zone == src;
        if !forward && !reply {
            continue;
        }
        let (Some(c_src), Some(c_dst)) = (
            conduit_prefixes(&conduit.src_prefixes, family),
            conduit_prefixes(&conduit.dst_prefixes, family),
        ) else {
            continue;
        };
        let (hs_src, hs_dst) = if forward {
            (c_src, c_dst)
        } else {
            (c_dst, c_src)
        };
        for service in conduit.services().unwrap_or_default() {
            out.extend(service_constraint(
                service,
                family,
                hs_src.clone(),
                hs_dst.clone(),
                reply,
            ));
        }
    }
    out
}

/// Inactive (expired or disabled) conduit `src → dst` whose services match `flow`.
pub(super) fn inactive_conduit_for<'a>(
    ctx: &ProofContext<'a>,
    src: &str,
    dst: &str,
    flow: &Flow,
) -> Option<&'a Conduit> {
    ctx.policy.conduits.iter().find(|c| {
        c.from_zone == src
            && c.to_zone == dst
            && !c.is_active_on(ctx.day)
            && c.services()
                .unwrap_or_default()
                .iter()
                .any(|s| s.covers(flow.ip_protocol, flow.dst_port))
    })
}

/// Start locations for traffic originating in `zone`.
pub(super) fn zone_starts(zone: &ResolvedZone) -> Vec<StartLocation> {
    let mut set: BTreeSet<StartLocation> = zone
        .attachments
        .iter()
        .map(|(d, i)| StartLocation::interface(d.clone(), i.clone()))
        .collect();
    set.extend(
        zone.hosts
            .iter()
            .map(|(h, vrf)| StartLocation::node_vrf(h.clone(), vrf.clone())),
    );
    set.into_iter().collect()
}

fn disallowed_space(
    arena: &mut BddArena,
    ctx: &ProofContext<'_>,
    src: &ResolvedZone,
    dst: &ResolvedZone,
    family: AddressFamily,
) -> Result<BddId, SegmentationError> {
    let src_bdd = zone_space(arena, ctx, src, family, Side::Src)?;
    let dst_bdd = zone_space(arena, ctx, dst, family, Side::Dst)?;
    let untracked = HeaderConstraint {
        tracked: Some(false),
        ..HeaderConstraint::default()
    }
    .encode(arena)
    .map_err(err)?;
    let mut space = arena.and(src_bdd, dst_bdd).map_err(err)?;
    space = arena.and(space, untracked).map_err(err)?;
    let mut allowed = BddId::FALSE;
    for hc in allowed_constraints(ctx, &src.id, &dst.id, family) {
        let bdd = hc.encode(arena).map_err(err)?;
        allowed = arena.or(allowed, bdd).map_err(err)?;
    }
    let not_allowed = arena.not(allowed).map_err(err)?;
    arena.and(space, not_allowed).map_err(err)
}

const fn has_family(zone: &ResolvedZone, family: AddressFamily) -> bool {
    match family {
        AddressFamily::Ipv4 => !zone.v4.is_empty(),
        AddressFamily::Ipv6 => !zone.v6.is_empty(),
    }
}

fn trace_witness(
    tracer: &TracerouteEngine<'_>,
    start: &StartLocation,
    disp: FlowDisposition,
    witness: hier_config_symbolic::FlowWitness,
) -> LeakWitness {
    let all_traces = tracer.trace_with_meta(start, witness.flow, witness.meta);
    let path = all_traces
        .iter()
        .find(|t| t.disposition == disp)
        .or_else(|| all_traces.first())
        .map_or_else(Vec::new, |t| {
            t.hops.iter().map(|h| h.node.clone()).collect()
        });
    LeakWitness {
        start: format_start_location(start),
        disposition: disposition_name(disp).to_string(),
        flow: FlowSummary::from(witness.flow),
        path,
    }
}

/// Proves (or refutes) isolation of `src → dst` for one address family.
pub(super) fn prove_pair(
    dp: &Dataplane,
    ctx: &ProofContext<'_>,
    src: &ResolvedZone,
    dst: &ResolvedZone,
    family: AddressFamily,
) -> Result<PairOutcome, SegmentationError> {
    let starts = zone_starts(src);
    let mut proof = PairProof {
        src_zone: src.id.clone(),
        dst_zone: dst.id.clone(),
        family,
        status: ProofStatus::Unprovable,
        start_count: starts.len(),
        witness_count: 0,
    };
    if !has_family(src, family) || !has_family(dst, family) {
        proof.status = ProofStatus::Vacuous;
    }
    if starts.is_empty() || proof.status == ProofStatus::Vacuous {
        return Ok(PairOutcome {
            proof,
            witnesses: Vec::new(),
        });
    }
    let mut arena = BddArena::with_max_nodes(DEFAULT_MAX_BDD_NODES);
    let disallowed = disallowed_space(&mut arena, ctx, src, dst, family)?;
    proof.status = ProofStatus::Isolated;
    if disallowed.is_false() {
        return Ok(PairOutcome {
            proof,
            witnesses: Vec::new(),
        });
    }
    let engine = SymbolicReachabilityEngine::new(dp).with_max_hops(ctx.max_hops);
    let tracer = TracerouteEngine::new(dp).with_max_hops(ctx.max_hops);
    let results = engine
        .reachability_many(&mut arena, &starts, disallowed)
        .map_err(err)?;
    let mut witnesses = Vec::new();
    for (start, result) in starts.iter().zip(results.iter()) {
        for (&disp, &bdd) in result.dispositions() {
            if !SUCCESS_DISPOSITIONS.contains(&disp) || bdd.is_false() {
                continue;
            }
            proof.status = ProofStatus::Leak;
            if witnesses.len() >= ctx.max_witnesses {
                continue;
            }
            if let Some(w) = HeaderSpace::sat_witness(&arena, bdd) {
                let flow = w.flow;
                witnesses.push((trace_witness(&tracer, start, disp, w), flow));
            }
        }
    }
    proof.witness_count = witnesses.len();
    Ok(PairOutcome { proof, witnesses })
}

/// Concrete new-session flow exercising `conduit` from one of its source-zone starts,
/// or `None` when the conduit is unreachable in `family`.
pub(super) fn conduit_probe(
    dp: &Dataplane,
    ctx: &ProofContext<'_>,
    conduit: &Conduit,
    family: AddressFamily,
) -> Result<Option<(StartLocation, Flow)>, SegmentationError> {
    let (Some(src), Some(dst)) = (
        ctx.resolution.zone(&conduit.from_zone),
        ctx.resolution.zone(&conduit.to_zone),
    ) else {
        return Ok(None);
    };
    let starts = zone_starts(src);
    let (Some(c_src), Some(c_dst)) = (
        conduit_prefixes(&conduit.src_prefixes, family),
        conduit_prefixes(&conduit.dst_prefixes, family),
    ) else {
        return Ok(None);
    };
    if starts.is_empty() || !has_family(src, family) || !has_family(dst, family) {
        return Ok(None);
    }
    let mut arena = BddArena::with_max_nodes(DEFAULT_MAX_BDD_NODES);
    let src_bdd = zone_space(&mut arena, ctx, src, family, Side::Src)?;
    let dst_bdd = zone_space(&mut arena, ctx, dst, family, Side::Dst)?;
    let untracked = HeaderConstraint {
        tracked: Some(false),
        ..HeaderConstraint::default()
    }
    .encode(&mut arena)
    .map_err(err)?;
    let mut allowed = BddId::FALSE;
    for service in conduit.services().unwrap_or_default() {
        if let Some(hc) = service_constraint(service, family, c_src.clone(), c_dst.clone(), false) {
            let bdd = hc.encode(&mut arena).map_err(err)?;
            allowed = arena.or(allowed, bdd).map_err(err)?;
        }
    }
    let mut space = arena.and(src_bdd, dst_bdd).map_err(err)?;
    space = arena.and(space, untracked).map_err(err)?;
    space = arena.and(space, allowed).map_err(err)?;
    if space.is_false() {
        return Ok(None);
    }
    let engine = SymbolicReachabilityEngine::new(dp).with_max_hops(ctx.max_hops);
    let results = engine
        .reachability_many(&mut arena, &starts, space)
        .map_err(err)?;
    for (start, result) in starts.iter().zip(results.iter()) {
        for (&disp, &bdd) in result.dispositions() {
            if SUCCESS_DISPOSITIONS.contains(&disp)
                && !bdd.is_false()
                && let Some(w) = HeaderSpace::sat_witness(&arena, bdd)
            {
                return Ok(Some((start.clone(), w.flow)));
            }
        }
    }
    Ok(None)
}
