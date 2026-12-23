//! Three-tier PCI DSS v4.0.1 scope classifier (`CDE` / `connected_to` /
//! `out_of_scope`) and Scope-Reduction Optimizer.
//!
//! Starting from declared CDE zones, scope propagates through five contagion
//! vectors: shared Layer-2 broadcast domains (elevated to `cde`), unauthorized or
//! unprovable L3 reachability in either direction, declared conduits, two-hop
//! stepping-stone pivots, and security-impacting systems (boundary NSCs plus the
//! NTP/syslog/AAA/DNS/SNMP servers they reference).

use std::collections::{BTreeMap, BTreeSet};

use hier_config_dataplane::{Dataplane, TracerouteEngine};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use super::controls::shared_domains;
use super::isolation::{ProofContext, conduit_probe};
use super::ledger::security_services;
use super::report::{AddressFamily, ProofStatus, SegmentationReport};
use super::resolve::resolve_zones;
use super::{SegmentationError, SegmentationOptions, ZoneConduitPolicy, run_segmentation_audit};

/// PCI DSS scope tier (ordered from least to most in-scope).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeTier {
    /// Proven isolated from the CDE.
    OutOfScope,
    /// Connected-to or security-impacting system.
    ConnectedTo,
    /// Cardholder data environment.
    Cde,
}

impl ScopeTier {
    /// Stable identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutOfScope => "out_of_scope",
            Self::ConnectedTo => "connected_to",
            Self::Cde => "cde",
        }
    }
}

/// Asset kind in a scope report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeAssetKind {
    /// Policy zone.
    Zone,
    /// Network device.
    Device,
    /// Snapshot host.
    Host,
    /// Security-service endpoint (NTP/syslog/AAA/DNS/SNMP).
    SecurityService,
}

/// Scope classification of one asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeAsset {
    /// Asset name (zone id, device, host, or `service:address`).
    pub asset: String,
    /// Asset kind.
    pub kind: ScopeAssetKind,
    /// Scope tier.
    pub tier: ScopeTier,
    /// Zones the asset belongs to.
    pub zones: Vec<String>,
    /// Reasons for the tier.
    pub reasons: Vec<String>,
}

/// Ranked scope-reduction containment candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeReductionCandidate {
    /// Rank (1 = best).
    pub rank: usize,
    /// Zone that would leave scope.
    pub zone: String,
    /// Proposed action (`block_unauthorized_path`, `retire_conduits`, `insert_jump_host`).
    pub action: String,
    /// Devices where the containment should be enforced.
    pub containment_points: Vec<String>,
    /// Conduits that would be retired or proxied.
    pub conduits: Vec<String>,
    /// Devices and hosts removed from scope.
    pub assets_removed: usize,
    /// Estimated rule churn (policy lines/conduits to change).
    pub rule_churn: usize,
    /// `assets_removed × 1000 / rule_churn`.
    pub score_milli: usize,
    /// Explanation.
    pub detail: String,
}

/// PCI scope report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PciScopeReport {
    /// Evaluation date.
    pub as_of: String,
    /// CDE seed zones.
    pub cde_zones: Vec<String>,
    /// Classified assets.
    pub assets: Vec<ScopeAsset>,
    /// Stepping-stone pivots (`OOS → pivot → CDE`).
    pub pivots: Vec<String>,
    /// Ranked scope-reduction candidates.
    pub candidates: Vec<ScopeReductionCandidate>,
}

impl PciScopeReport {
    /// Asset counts per tier.
    pub fn counts(&self) -> BTreeMap<&'static str, usize> {
        let mut out = BTreeMap::new();
        for a in &self.assets {
            *out.entry(a.tier.as_str()).or_insert(0) += 1;
        }
        out
    }
}

#[derive(Debug, Default)]
struct ZoneScope {
    tier: Option<ScopeTier>,
    reasons: BTreeSet<String>,
    leak_paths: BTreeSet<String>,
    conduits: BTreeSet<String>,
    leak_count: usize,
}

impl ZoneScope {
    fn raise(&mut self, tier: ScopeTier, reason: String) {
        self.tier = Some(self.tier.map_or(tier, |t| t.max(tier)));
        self.reasons.insert(reason);
    }
}

fn proof_reasons(
    audit: &SegmentationReport,
    cde: &BTreeSet<String>,
    zones: &mut BTreeMap<String, ZoneScope>,
) {
    for p in &audit.proofs {
        let (other, dir) = match (cde.contains(&p.src_zone), cde.contains(&p.dst_zone)) {
            (false, true) => (&p.src_zone, "into"),
            (true, false) => (&p.dst_zone, "from"),
            _ => continue,
        };
        let Some(zs) = zones.get_mut(other) else {
            continue;
        };
        match p.status {
            ProofStatus::Leak => {
                zs.leak_count += 1;
                zs.raise(
                    ScopeTier::ConnectedTo,
                    format!(
                        "scope contagion: unauthorized {} reachability {dir} CDE",
                        p.family.as_str()
                    ),
                );
            }
            ProofStatus::Unprovable => zs.raise(
                ScopeTier::ConnectedTo,
                format!(
                    "isolation {dir} CDE unprovable ({}): zone has no attachments",
                    p.family.as_str()
                ),
            ),
            _ => {}
        }
    }
    for f in &audit.findings {
        let (Some(src), Some(dst), Some(w)) = (&f.src_zone, &f.dst_zone, &f.witness) else {
            continue;
        };
        let other = if cde.contains(dst) { src } else { dst };
        if let Some(zs) = zones.get_mut(other) {
            zs.leak_paths.extend(w.path.iter().cloned());
        }
    }
}

fn conduit_reasons(
    ctx: &ProofContext<'_>,
    cde: &BTreeSet<String>,
    zones: &mut BTreeMap<String, ZoneScope>,
) {
    for c in ctx
        .policy
        .conduits
        .iter()
        .filter(|c| c.is_active_on(ctx.day))
    {
        let other = match (cde.contains(&c.from_zone), cde.contains(&c.to_zone)) {
            (false, true) => &c.from_zone,
            (true, false) => &c.to_zone,
            _ => continue,
        };
        if let Some(zs) = zones.get_mut(other) {
            zs.conduits.insert(c.id.clone());
            zs.raise(
                ScopeTier::ConnectedTo,
                format!("declared conduit '{}' to/from CDE", c.id),
            );
        }
    }
}

fn pivots(
    ctx: &ProofContext<'_>,
    audit: &SegmentationReport,
    zones: &mut BTreeMap<String, ZoneScope>,
) -> Vec<String> {
    let connected: BTreeSet<String> = zones
        .iter()
        .filter(|(_, z)| !z.conduits.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    let mut out = Vec::new();
    for pivot in &connected {
        if ctx
            .policy
            .zone(pivot)
            .is_some_and(super::policy::Zone::terminates_sessions)
        {
            continue;
        }
        let mut sources: BTreeSet<String> = audit
            .proofs
            .iter()
            .filter(|p| &p.dst_zone == pivot && p.status == ProofStatus::Leak)
            .map(|p| p.src_zone.clone())
            .collect();
        sources.extend(
            ctx.policy
                .conduits
                .iter()
                .filter(|c| &c.to_zone == pivot && c.is_active_on(ctx.day))
                .map(|c| c.from_zone.clone()),
        );
        for src in sources {
            if zones.get(&src).is_some_and(|z| z.tier.is_none()) {
                out.push(format!("{src} → {pivot} → CDE"));
                if let Some(zs) = zones.get_mut(pivot) {
                    zs.reasons.insert(format!(
                        "stepping-stone: reachable from '{src}' and holds CDE conduits without \
                         a session-terminating jump host (must_terminate_sessions)"
                    ));
                }
            }
        }
    }
    out
}

fn conduit_path_devices(
    dp: &Dataplane,
    ctx: &ProofContext<'_>,
    cde: &BTreeSet<String>,
) -> BTreeSet<String> {
    let tracer = TracerouteEngine::new(dp).with_max_hops(ctx.max_hops);
    let mut out = BTreeSet::new();
    for c in ctx
        .policy
        .conduits
        .iter()
        .filter(|c| c.is_active_on(ctx.day))
    {
        if !cde.contains(&c.from_zone) && !cde.contains(&c.to_zone) {
            continue;
        }
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            if let Ok(Some((start, flow))) = conduit_probe(dp, ctx, c, family) {
                for t in tracer.trace_with_meta(
                    &start,
                    flow,
                    hier_config_symbolic::PacketMeta::default(),
                ) {
                    out.extend(t.hops.into_iter().map(|h| h.node));
                }
            }
        }
    }
    out
}

/// Runs the PCI scope classifier and Scope-Reduction Optimizer.
///
/// # Errors
/// Propagates [`SegmentationError`] from the underlying audit.
pub fn run_pci_scope(
    snapshot: &NetworkSnapshot,
    policy: &ZoneConduitPolicy,
    options: &SegmentationOptions,
) -> Result<PciScopeReport, SegmentationError> {
    let audit_opts = SegmentationOptions {
        as_of: options.as_of.clone(),
        ..SegmentationOptions::default()
    };
    let audit = run_segmentation_audit(snapshot, policy, &audit_opts)?;
    let day = policy.evaluation_day(options.as_of.as_deref())?;
    let resolution = resolve_zones(snapshot, policy);
    let ctx = ProofContext::new(policy, &resolution, day);
    let dp = Dataplane::from_snapshot(snapshot);

    let cde: BTreeSet<String> = policy
        .zones
        .iter()
        .filter(|z| z.is_cde())
        .map(|z| z.id.clone())
        .collect();
    let mut zones: BTreeMap<String, ZoneScope> = policy
        .zones
        .iter()
        .map(|z| (z.id.clone(), ZoneScope::default()))
        .collect();
    for id in &cde {
        if let Some(zs) = zones.get_mut(id) {
            zs.raise(ScopeTier::Cde, "declared CDE zone".to_string());
        }
    }
    for d in shared_domains(snapshot, &resolution) {
        if d.zones.iter().any(|z| cde.contains(z)) {
            for z in d.zones.iter().filter(|z| !cde.contains(*z)) {
                if let Some(zs) = zones.get_mut(z) {
                    zs.raise(
                        ScopeTier::Cde,
                        format!(
                            "shares Layer-2 broadcast domain ({}) with CDE",
                            d.vlan_label
                        ),
                    );
                }
            }
        }
    }
    proof_reasons(&audit, &cde, &mut zones);
    conduit_reasons(&ctx, &cde, &mut zones);
    let pivot_list = pivots(&ctx, &audit, &mut zones);

    let mut assets = zone_assets(&zones);
    let device_assets = device_assets(
        snapshot,
        &ctx,
        &zones,
        &conduit_path_devices(&dp, &ctx, &cde),
    );
    assets.extend(host_assets(&ctx, &zones));
    assets.extend(service_assets(snapshot, &ctx, &device_assets));
    assets.extend(device_assets);
    let candidates = optimizer(&ctx, &zones, &assets);

    Ok(PciScopeReport {
        as_of: audit.as_of,
        cde_zones: cde.into_iter().collect(),
        assets,
        pivots: pivot_list,
        candidates,
    })
}

fn zone_assets(zones: &BTreeMap<String, ZoneScope>) -> Vec<ScopeAsset> {
    zones
        .iter()
        .map(|(id, z)| ScopeAsset {
            asset: id.clone(),
            kind: ScopeAssetKind::Zone,
            tier: z.tier.unwrap_or(ScopeTier::OutOfScope),
            zones: vec![id.clone()],
            reasons: if z.tier.is_none() {
                vec![
                    "isolation from CDE proven in both directions and address families".to_string(),
                ]
            } else {
                z.reasons.iter().cloned().collect()
            },
        })
        .collect()
}

fn device_assets(
    snapshot: &NetworkSnapshot,
    ctx: &ProofContext<'_>,
    zones: &BTreeMap<String, ZoneScope>,
    path_devices: &BTreeSet<String>,
) -> Vec<ScopeAsset> {
    let tier_of = |z: &str| {
        zones
            .get(z)
            .and_then(|s| s.tier)
            .unwrap_or(ScopeTier::OutOfScope)
    };
    let mut out = Vec::new();
    for name in snapshot.devices().keys() {
        let member: BTreeSet<&str> = ctx
            .resolution
            .zones
            .iter()
            .filter(|z| z.devices.contains(name))
            .map(|z| z.id.as_str())
            .collect();
        let mut reasons = Vec::new();
        let mut tier = member
            .iter()
            .map(|z| tier_of(z))
            .max()
            .unwrap_or(ScopeTier::OutOfScope);
        let touches_cde = member.iter().any(|z| tier_of(z) == ScopeTier::Cde);
        if touches_cde && member.len() > 1 {
            tier = ScopeTier::ConnectedTo;
            reasons.push("security-impacting: segmentation boundary (NSC) of the CDE".to_string());
        } else if touches_cde {
            reasons.push("all zone attachments are in the CDE".to_string());
        }
        if path_devices.contains(name) && tier < ScopeTier::ConnectedTo {
            tier = ScopeTier::ConnectedTo;
            reasons.push("forwards declared CDE conduit traffic".to_string());
        }
        if zones.values().any(|z| z.leak_paths.contains(name)) && tier < ScopeTier::ConnectedTo {
            tier = ScopeTier::ConnectedTo;
            reasons.push("on an unauthorized path into/out of the CDE".to_string());
        }
        if reasons.is_empty() {
            reasons.push(if member.is_empty() {
                "no zone attachments and not on any CDE path".to_string()
            } else {
                format!(
                    "inherits tier from zones [{}]",
                    member.iter().copied().collect::<Vec<_>>().join(", ")
                )
            });
        }
        out.push(ScopeAsset {
            asset: name.clone(),
            kind: ScopeAssetKind::Device,
            tier,
            zones: member.into_iter().map(ToString::to_string).collect(),
            reasons,
        });
    }
    out
}

fn host_assets(ctx: &ProofContext<'_>, zones: &BTreeMap<String, ZoneScope>) -> Vec<ScopeAsset> {
    let mut out = Vec::new();
    for z in &ctx.resolution.zones {
        let tier = zones
            .get(&z.id)
            .and_then(|s| s.tier)
            .unwrap_or(ScopeTier::OutOfScope);
        for (host, _) in &z.hosts {
            out.push(ScopeAsset {
                asset: host.clone(),
                kind: ScopeAssetKind::Host,
                tier,
                zones: vec![z.id.clone()],
                reasons: vec![format!("member of zone '{}'", z.id)],
            });
        }
    }
    out
}

fn service_assets(
    snapshot: &NetworkSnapshot,
    ctx: &ProofContext<'_>,
    devices: &[ScopeAsset],
) -> Vec<ScopeAsset> {
    let mut by_service: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for d in devices.iter().filter(|d| d.tier > ScopeTier::OutOfScope) {
        let Some(cfg) = snapshot.devices().get(&d.asset) else {
            continue;
        };
        for (kind, ip) in security_services(cfg) {
            by_service
                .entry(format!("{kind}:{ip}"))
                .or_default()
                .insert(d.asset.clone());
        }
    }
    by_service
        .into_iter()
        .map(|(asset, users)| {
            let ip = asset.split_once(':').and_then(|(_, ip)| ip.parse().ok());
            let zone = ip.and_then(|ip| ctx.resolution.zone_for_ip(ip));
            ScopeAsset {
                asset,
                kind: ScopeAssetKind::SecurityService,
                tier: ScopeTier::ConnectedTo,
                zones: zone.map_or_else(Vec::new, |z| vec![z.id.clone()]),
                reasons: vec![format!(
                    "security-impacting service referenced by in-scope devices [{}]",
                    users.into_iter().collect::<Vec<_>>().join(", ")
                )],
            }
        })
        .collect()
}

fn optimizer(
    ctx: &ProofContext<'_>,
    zones: &BTreeMap<String, ZoneScope>,
    assets: &[ScopeAsset],
) -> Vec<ScopeReductionCandidate> {
    let mut out = Vec::new();
    for (id, z) in zones {
        if z.tier != Some(ScopeTier::ConnectedTo) {
            continue;
        }
        let removed = assets
            .iter()
            .filter(|a| {
                matches!(a.kind, ScopeAssetKind::Device | ScopeAssetKind::Host)
                    && a.tier == ScopeTier::ConnectedTo
                    && a.zones.len() == 1
                    && a.zones[0] == *id
            })
            .count();
        let (action, churn, detail) = if z.leak_count > 0 {
            (
                "block_unauthorized_path",
                z.leak_count + z.conduits.len(),
                format!(
                    "deny unauthorized {id} ↔ CDE flows ({} leaking proofs) at the first \
                     enforcement point on the witness path",
                    z.leak_count
                ),
            )
        } else if !z.conduits.is_empty() {
            let terminates = ctx
                .policy
                .zone(id)
                .is_some_and(super::policy::Zone::terminates_sessions);
            if terminates {
                continue;
            }
            (
                "insert_jump_host",
                z.conduits.len(),
                format!(
                    "proxy {id} ↔ CDE conduits through a session-terminating jump host / \
                     protocol-break zone so {id} itself leaves scope"
                ),
            )
        } else {
            (
                "attach_zone",
                1,
                format!("declare attachment interfaces for {id} so its isolation can be proven"),
            )
        };
        let churn = churn.max(1);
        out.push(ScopeReductionCandidate {
            rank: 0,
            zone: id.clone(),
            action: action.to_string(),
            containment_points: z.leak_paths.iter().cloned().collect(),
            conduits: z.conduits.iter().cloned().collect(),
            assets_removed: removed,
            rule_churn: churn,
            score_milli: removed.saturating_mul(1000) / churn,
            detail,
        });
    }
    out.sort_by(|a, b| {
        b.score_milli
            .cmp(&a.score_milli)
            .then_with(|| a.zone.cmp(&b.zone))
    });
    for (i, c) in out.iter_mut().enumerate() {
        c.rank = i + 1;
    }
    out
}
