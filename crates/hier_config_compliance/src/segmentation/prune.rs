//! Segmentation prune pack: removes ACL permits that still implement withdrawn or
//! expired conduits and renders the per-device remediation / rollback.

use std::collections::BTreeMap;

use hier_config_ir::{AclAction, AclEntry, DeviceConfig, IpPrefix};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use super::policy::{Conduit, Service};
use super::resolve::{ResolvedZone, resolve_zones};
use super::{SegmentationError, ZoneConduitPolicy};
use crate::safe_prune::{render_and_diff_trees, resolve_device_platform};

/// One ACL line removed by the prune pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrunedAclLine {
    /// ACL name.
    pub acl: String,
    /// Address family (`ipv4` / `ipv6`).
    pub family: String,
    /// Zero-based position of the line in the original ACL.
    pub index: usize,
    /// Sequence number when the platform numbers lines.
    pub sequence: Option<u32>,
    /// Inactive conduit the line implements.
    pub conduit: String,
}

/// Prune plan for one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSegmentationPrune {
    /// Device name.
    pub device: String,
    /// Platform used for rendering.
    pub platform: String,
    /// Lines removed.
    pub removed: Vec<PrunedAclLine>,
    /// Remediation commands (empty when the platform cannot render).
    pub remediation: Vec<String>,
    /// Rollback commands.
    pub rollback: Vec<String>,
}

/// Prune pack across all devices.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentationPrunePack {
    /// Evaluation date.
    pub as_of: String,
    /// Inactive conduits considered.
    pub inactive_conduits: Vec<String>,
    /// Device plans (only devices with removals).
    pub devices: Vec<DeviceSegmentationPrune>,
}

const fn prefix_covers(outer: IpPrefix, inner: IpPrefix) -> bool {
    match (outer.canonical(), inner.canonical()) {
        (IpPrefix::V4(o), IpPrefix::V4(i)) => {
            i.prefix_len() >= o.prefix_len() && o.contains(i.network())
        }
        (IpPrefix::V6(o), IpPrefix::V6(i)) => {
            i.prefix_len() >= o.prefix_len() && o.contains(i.network())
        }
        _ => false,
    }
}

fn scope_prefixes(raw: &[String], zone: Option<&ResolvedZone>) -> Vec<IpPrefix> {
    if raw.is_empty() {
        return zone.map_or_else(Vec::new, |z| {
            z.v4.iter()
                .copied()
                .map(IpPrefix::from)
                .chain(z.v6.iter().copied().map(IpPrefix::from))
                .collect()
        });
    }
    raw.iter()
        .filter_map(|r| r.parse::<IpPrefix>().ok())
        .collect()
}

struct InactiveConduit<'a> {
    conduit: &'a Conduit,
    services: Vec<Service>,
    src: Vec<IpPrefix>,
    dst: Vec<IpPrefix>,
}

impl InactiveConduit<'_> {
    fn implements<P: Copy + Into<IpPrefix>>(&self, line: &AclEntry<P>) -> bool {
        if line.action != AclAction::Permit
            || line.src_object_group.is_some()
            || line.dst_object_group.is_some()
            || line.service_object_group.is_some()
        {
            return false;
        }
        let (Some(src), Some(dst)) = (line.src_prefix, line.dst_prefix) else {
            return false;
        };
        let (src, dst): (IpPrefix, IpPrefix) = (src.into(), dst.into());
        if !self.src.iter().any(|o| prefix_covers(*o, src))
            || !self.dst.iter().any(|o| prefix_covers(*o, dst))
        {
            return false;
        }
        let proto = line.protocol.to_number();
        self.services.iter().any(|svc| match (svc.protocol, proto) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(sp), Some(lp)) if sp != lp => false,
            (Some(_), Some(_)) => match svc.ports {
                None => true,
                Some((lo, hi)) => {
                    !line.dst_ports.is_empty()
                        && line
                            .dst_ports
                            .iter()
                            .all(|r| r.start() >= lo && r.end() <= hi)
                }
            },
        })
    }
}

fn prune_lines<P: Copy + Into<IpPrefix>>(
    lines: &mut Vec<AclEntry<P>>,
    acl: &str,
    family: &str,
    inactive: &[InactiveConduit<'_>],
    removed: &mut Vec<PrunedAclLine>,
) {
    let mut index = 0usize;
    lines.retain(|line| {
        let hit = inactive.iter().find(|c| c.implements(line));
        if let Some(c) = hit {
            removed.push(PrunedAclLine {
                acl: acl.to_string(),
                family: family.to_string(),
                index,
                sequence: line.sequence,
                conduit: c.conduit.id.clone(),
            });
        }
        index += 1;
        hit.is_none()
    });
}

fn prune_device(
    device: &DeviceConfig,
    inactive: &[InactiveConduit<'_>],
) -> Option<(DeviceConfig, Vec<PrunedAclLine>)> {
    let security = device.neutral.security.as_deref()?;
    let mut removed = Vec::new();
    let mut pruned = device.clone();
    let sec = pruned.neutral.security_mut();
    let v4_names: Vec<String> = security
        .ipv4_acls
        .iter()
        .map(|(k, _)| k.to_string())
        .collect();
    for name in v4_names {
        let acl = sec
            .ipv4_acls
            .entry_mut_or_insert_with(&name, Default::default);
        prune_lines(&mut acl.lines, &name, "ipv4", inactive, &mut removed);
    }
    let v6_names: Vec<String> = security
        .ipv6_acls
        .iter()
        .map(|(k, _)| k.to_string())
        .collect();
    for name in v6_names {
        let acl = sec
            .ipv6_acls
            .entry_mut_or_insert_with(&name, Default::default);
        prune_lines(&mut acl.lines, &name, "ipv6", inactive, &mut removed);
    }
    (!removed.is_empty()).then_some((pruned, removed))
}

/// Builds the segmentation prune pack for `snapshot`.
///
/// Only permits that are strictly contained in an inactive conduit's source and
/// destination scopes and services are removed; broader rules are left for the
/// operator (they surface as `conduit_expired` findings in the audit).
///
/// # Errors
/// Returns [`SegmentationError`] for invalid policies or render failures.
pub fn build_prune_pack(
    snapshot: &NetworkSnapshot,
    policy: &ZoneConduitPolicy,
    as_of: Option<&str>,
) -> Result<SegmentationPrunePack, SegmentationError> {
    policy.validate()?;
    let day = policy.evaluation_day(as_of)?;
    let resolution = resolve_zones(snapshot, policy);
    let mut inactive = Vec::new();
    for c in policy.conduits.iter().filter(|c| !c.is_active_on(day)) {
        inactive.push(InactiveConduit {
            conduit: c,
            services: c.services()?,
            src: scope_prefixes(&c.src_prefixes, resolution.zone(&c.from_zone)),
            dst: scope_prefixes(&c.dst_prefixes, resolution.zone(&c.to_zone)),
        });
    }
    let mut devices = Vec::new();
    if !inactive.is_empty() {
        let ordered: BTreeMap<&String, &DeviceConfig> = snapshot.devices().iter().collect();
        for (name, device) in ordered {
            let Some((pruned, removed)) = prune_device(device, &inactive) else {
                continue;
            };
            let platform = resolve_device_platform(snapshot, name, device);
            let (_, remediation, rollback) = render_and_diff_trees(device, &pruned, platform)
                .map_err(|e| SegmentationError::Analysis(e.to_string()))?;
            devices.push(DeviceSegmentationPrune {
                device: name.clone(),
                platform: platform.as_str().to_string(),
                removed,
                remediation,
                rollback,
            });
        }
    }
    Ok(SegmentationPrunePack {
        as_of: super::policy::format_epoch_day(day),
        inactive_conduits: inactive.iter().map(|c| c.conduit.id.clone()).collect(),
        devices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_cover_requires_same_family_and_containment() {
        let outer: IpPrefix = "10.0.0.0/8".parse().unwrap();
        let inner: IpPrefix = "10.1.0.0/16".parse().unwrap();
        let v6: IpPrefix = "2001:db8::/32".parse().unwrap();
        assert!(prefix_covers(outer, inner));
        assert!(!prefix_covers(inner, outer));
        assert!(!prefix_covers(outer, v6));
    }
}
