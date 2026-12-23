//! Purdue Enterprise Reference Architecture conduit-legality laws.
//!
//! Law identifiers (`PRD-n`) are defined in the standards traceability matrix
//! (`docs/experimental/verification/pci-purdue-traceability.md`).

use super::catalog::{SegmentationCheck, Severity};
use super::isolation::ProofContext;
use super::policy::{Conduit, ConduitKind, PROTO_TCP, PurdueLevel, Zone};
use super::report::SegmentationFinding;

const IIOT_PORTS: &[u16] = &[443, 8883];

fn illegal(conduit: &Conduit, law: &str, detail: &str, severity: Severity) -> SegmentationFinding {
    SegmentationFinding::new(
        SegmentationCheck::PurdueConduitIllegal,
        format!("conduit '{}' violates {law}: {detail}", conduit.id),
    )
    .with_zones(&conduit.from_zone, &conduit.to_zone)
    .with_conduit(&conduit.id)
    .with_severity(severity)
}

fn level_law(conduit: &Conduit, src: PurdueLevel, dst: PurdueLevel) -> Option<SegmentationFinding> {
    let it_ot = (src.is_it() && dst.is_ot()) || (dst.is_it() && src.is_ot());
    if it_ot {
        return Some(illegal(
            conduit,
            "PRD-2/PRD-3",
            &format!(
                "direct {} ↔ {} conduit; IT/OT traffic must terminate in the Level 3.5 IDMZ",
                src.label(),
                dst.label()
            ),
            Severity::Critical,
        ));
    }
    let internet_into_plant = (src == PurdueLevel::L5Untrusted && dst == PurdueLevel::L35Idmz)
        || (dst == PurdueLevel::L5Untrusted && src == PurdueLevel::L35Idmz);
    internet_into_plant.then(|| {
        illegal(
            conduit,
            "PRD-3",
            "Internet ↔ IDMZ conduit bypasses the enterprise (Level 4) security stack",
            Severity::High,
        )
    })
}

fn cell_law(conduit: &Conduit, src: &Zone, dst: &Zone) -> Option<SegmentationFinding> {
    let both_cell = src
        .effective_level()
        .is_some_and(PurdueLevel::is_cell_level)
        && dst
            .effective_level()
            .is_some_and(PurdueLevel::is_cell_level);
    let different = src.cell_id.is_some() && dst.cell_id.is_some() && src.cell_id != dst.cell_id;
    (both_cell && different && !conduit.cell_interlock).then(|| {
        illegal(
            conduit,
            "PRD-4",
            &format!(
                "cross-cell conduit between cells '{}' and '{}' without a declared cell_interlock",
                src.cell_id.as_deref().unwrap_or_default(),
                dst.cell_id.as_deref().unwrap_or_default()
            ),
            Severity::High,
        )
    })
}

fn sis_law(conduit: &Conduit, src: PurdueLevel, dst: PurdueLevel) -> Option<SegmentationFinding> {
    (dst == PurdueLevel::SisSafety && src != PurdueLevel::SisSafety && !conduit.read_only).then(
        || {
            illegal(
                conduit,
                "PRD-5",
                "conduit into the Safety-Instrumented System is not marked read_only",
                Severity::Critical,
            )
        },
    )
}

/// `L2.5` `IIoT` egress into the IDMZ broker must use approved telemetry ports
/// (IT ↔ `L2.5` conduits are already illegal under [`level_law`]).
fn iiot_law(conduit: &Conduit, src: PurdueLevel, dst: PurdueLevel) -> Option<SegmentationFinding> {
    if src != PurdueLevel::L25Iiot || dst != PurdueLevel::L35Idmz {
        return None;
    }
    let approved = conduit.services().unwrap_or_default().iter().all(|s| {
        s.protocol == Some(PROTO_TCP)
            && s.ports
                .is_some_and(|(lo, hi)| lo == hi && IIOT_PORTS.contains(&lo))
    });
    (!approved).then(|| {
        illegal(
            conduit,
            "PRD-7",
            "IIoT egress permits services other than tcp/443 or tcp/8883",
            Severity::Medium,
        )
    })
}

fn vendor_law(conduit: &Conduit) -> Option<SegmentationFinding> {
    if conduit.kind != ConduitKind::VendorAccess {
        return None;
    }
    let mut missing = Vec::new();
    if conduit.approved_until.is_none() {
        missing.push("a time bound (approved_until)");
    }
    if conduit.src_prefixes.is_empty() || conduit.src_prefixes.iter().any(|p| p.ends_with("/0")) {
        missing.push("pinned vendor source prefixes");
    }
    (!missing.is_empty()).then(|| {
        illegal(
            conduit,
            "PRD-8",
            &format!(
                "vendor remote-access conduit lacks {}",
                missing.join(" and ")
            ),
            Severity::High,
        )
    })
}

/// Evaluates every Purdue conduit-legality law against active conduits.
pub(super) fn conduit_laws(ctx: &ProofContext<'_>) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for conduit in ctx
        .policy
        .conduits
        .iter()
        .filter(|c| c.is_active_on(ctx.day))
    {
        out.extend(vendor_law(conduit));
        let (Some(src), Some(dst)) = (
            ctx.policy.zone(&conduit.from_zone),
            ctx.policy.zone(&conduit.to_zone),
        ) else {
            continue;
        };
        out.extend(cell_law(conduit, src, dst));
        let (Some(sl), Some(dl)) = (src.effective_level(), dst.effective_level()) else {
            continue;
        };
        out.extend(level_law(conduit, sl, dl));
        out.extend(sis_law(conduit, sl, dl));
        out.extend(iiot_law(conduit, sl, dl));
    }
    out
}
