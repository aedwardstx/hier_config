//! Boundary control checks: stateful conduits, stateless `established`
//! masquerades, shared Layer-2 domains, anti-spoofing, deny logging, and
//! dual-homed endpoints.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_dataplane::{Dataplane, TracerouteEngine};
use hier_config_ir::{AclAction, AclEntry, DeviceConfig, InterfaceConfig, IpProtocol, TcpFlags};
use hier_config_questions_core::dsl::SUCCESS_DISPOSITIONS;
use hier_config_topology::NetworkSnapshot;

use super::SegmentationError;
use super::catalog::{SegmentationCheck, Severity};
use super::isolation::{ProofContext, conduit_probe};
use super::policy::{Conduit, PurdueLevel, Zone, ZoneKind};
use super::report::{AddressFamily, SegmentationFinding};
use super::resolve::ZoneResolution;

const ESTABLISHED_BITS: u8 = TcpFlags::ACK | TcpFlags::RST;
/// Rule name of the dataplane's implicit host-conntrack model (applied to every
/// device without security zones); it is not evidence of configured inspection.
const IMPLICIT_CONNTRACK: &str = "conntrack";

/// `true` when a conduit must be enforced by a stateful inspection point.
fn requires_stateful(ctx: &ProofContext<'_>, conduit: &Conduit) -> bool {
    if conduit.require_stateful_inspection {
        return true;
    }
    let (Some(src), Some(dst)) = (
        ctx.policy.zone(&conduit.from_zone),
        ctx.policy.zone(&conduit.to_zone),
    ) else {
        return false;
    };
    let crosses_it_ot = |a: &Zone, b: &Zone| {
        a.effective_level().is_some_and(PurdueLevel::is_it)
            && b.effective_level().is_some_and(PurdueLevel::is_ot)
    };
    src.is_cde()
        || dst.is_cde()
        || src.kind == ZoneKind::Untrusted
        || crosses_it_ot(src, dst)
        || crosses_it_ot(dst, src)
}

/// PCI DSS 1.4.2 / `IEC 62443-3-3 SR 5.2`: conduits must traverse a stateful inspection point.
pub(super) fn conduit_stateless(
    dp: &Dataplane,
    ctx: &ProofContext<'_>,
) -> Result<Vec<SegmentationFinding>, SegmentationError> {
    let tracer = TracerouteEngine::new(dp).with_max_hops(ctx.max_hops);
    let mut out = Vec::new();
    for conduit in ctx
        .policy
        .conduits
        .iter()
        .filter(|c| c.is_active_on(ctx.day))
    {
        if !requires_stateful(ctx, conduit) {
            continue;
        }
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            let Some((start, flow)) = conduit_probe(dp, ctx, conduit, family)? else {
                continue;
            };
            let results = tracer.trace_bidirectional(&start, flow);
            let reached = results
                .iter()
                .any(|r| SUCCESS_DISPOSITIONS.contains(&r.forward_trace.disposition));
            let stateful = results.iter().any(|r| {
                r.sessions
                    .entries()
                    .iter()
                    .any(|e| e.rule_name != IMPLICIT_CONNTRACK)
                    || !r.sessions.cbac_entries().is_empty()
            });
            if reached && !stateful {
                let severity = if conduit.require_stateful_inspection {
                    Severity::High
                } else {
                    Severity::Medium
                };
                out.push(
                    SegmentationFinding::new(
                        SegmentationCheck::ConduitStateless,
                        format!(
                            "conduit '{}' ({} → {}) is forwarded without any stateful session \
                             being created along the path (stateless ACLs only)",
                            conduit.id, conduit.from_zone, conduit.to_zone
                        ),
                    )
                    .with_zones(&conduit.from_zone, &conduit.to_zone)
                    .with_conduit(&conduit.id)
                    .with_family(family)
                    .with_severity(severity),
                );
                break;
            }
        }
    }
    Ok(out)
}

fn boundary_severity(zone: &Zone) -> Severity {
    if zone.is_cde() || zone.is_purdue_classified() {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// Names of ACLs bound to an interface as `(direction, family, name)`.
fn bound_acls(iface: &InterfaceConfig) -> Vec<(&'static str, AddressFamily, &str)> {
    let Some(sec) = iface.security.as_deref() else {
        return Vec::new();
    };
    [
        (
            "ingress",
            AddressFamily::Ipv4,
            sec.ingress_ipv4_acl.as_deref(),
        ),
        (
            "egress",
            AddressFamily::Ipv4,
            sec.egress_ipv4_acl.as_deref(),
        ),
        (
            "ingress",
            AddressFamily::Ipv6,
            sec.ingress_ipv6_acl.as_deref(),
        ),
        (
            "egress",
            AddressFamily::Ipv6,
            sec.egress_ipv6_acl.as_deref(),
        ),
    ]
    .into_iter()
    .filter_map(|(dir, fam, name)| name.map(|n| (dir, fam, n)))
    .collect()
}

/// Summary of one bound ACL relevant to boundary checks.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent per-ACL boundary traits folded across lines"
)]
struct AclTraits {
    found: bool,
    established_permit: bool,
    logged_final_deny: bool,
    specific_source_deny: bool,
}

fn line_traits<P: Copy>(line: &AclEntry<P>, prefix_len: impl Fn(P) -> u8) -> AclTraits {
    let established = line.action == AclAction::Permit
        && line.protocol == IpProtocol::Tcp
        && line
            .tcp_flags
            .is_some_and(|f| f.mask & ESTABLISHED_BITS != 0 && f.value & ESTABLISHED_BITS != 0);
    let any_src =
        line.src_prefix.is_none_or(|p| prefix_len(p) == 0) && line.src_object_group.is_none();
    let any_dst = line.dst_prefix.is_none_or(|p| prefix_len(p) == 0);
    AclTraits {
        found: true,
        established_permit: established,
        logged_final_deny: line.action == AclAction::Deny
            && line.log
            && any_src
            && any_dst
            && line.protocol == IpProtocol::Any,
        specific_source_deny: line.action == AclAction::Deny && !any_src,
    }
}

const fn merge(a: AclTraits, b: AclTraits) -> AclTraits {
    AclTraits {
        found: a.found || b.found,
        established_permit: a.established_permit || b.established_permit,
        logged_final_deny: a.logged_final_deny || b.logged_final_deny,
        specific_source_deny: a.specific_source_deny || b.specific_source_deny,
    }
}

fn acl_traits(device: &DeviceConfig, family: AddressFamily, name: &str) -> AclTraits {
    let Some(sec) = device.neutral.security.as_deref() else {
        return AclTraits::default();
    };
    match family {
        AddressFamily::Ipv4 => sec
            .ipv4_acls
            .get(name)
            .map_or_else(AclTraits::default, |acl| {
                acl.lines
                    .iter()
                    .map(|l| line_traits(l, hier_config_ir::Ipv4Prefix::prefix_len))
                    .fold(
                        AclTraits {
                            found: true,
                            ..AclTraits::default()
                        },
                        merge,
                    )
            }),
        AddressFamily::Ipv6 => sec
            .ipv6_acls
            .get(name)
            .map_or_else(AclTraits::default, |acl| {
                acl.lines
                    .iter()
                    .map(|l| line_traits(l, hier_config_ir::Ipv6Prefix::prefix_len))
                    .fold(
                        AclTraits {
                            found: true,
                            ..AclTraits::default()
                        },
                        merge,
                    )
            }),
    }
}

struct BoundaryIface<'a> {
    zone: &'a Zone,
    device_name: &'a str,
    if_name: &'a str,
    device: &'a DeviceConfig,
    iface: &'a InterfaceConfig,
}

fn boundary_interfaces<'a>(
    snapshot: &'a NetworkSnapshot,
    ctx: &ProofContext<'a>,
) -> Vec<BoundaryIface<'a>> {
    let mut out = Vec::new();
    for zone in &ctx.policy.zones {
        let Some(resolved) = ctx.resolution.zone(&zone.id) else {
            continue;
        };
        for (d, i) in &resolved.attachments {
            let Some((device_name, device)) = snapshot.devices().get_key_value(d) else {
                continue;
            };
            let Some((if_name, iface)) = device.neutral.interfaces.get_key_value(i) else {
                continue;
            };
            out.push(BoundaryIface {
                zone,
                device_name,
                if_name,
                device,
                iface,
            });
        }
    }
    out
}

/// Stateless `established` permits and missing logged final denies on boundary ACLs.
pub(super) fn acl_boundary_checks(
    snapshot: &NetworkSnapshot,
    ctx: &ProofContext<'_>,
) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for b in boundary_interfaces(snapshot, ctx) {
        for (dir, family, name) in bound_acls(b.iface) {
            let traits = acl_traits(b.device, family, name);
            if !traits.found {
                continue;
            }
            if traits.established_permit {
                out.push(
                    SegmentationFinding::new(
                        SegmentationCheck::StatelessEstablished,
                        format!(
                            "{dir} {} ACL '{name}' on zone '{}' boundary permits TCP by \
                             ACK/RST flag match (`established`); stateless and spoofable",
                            family.as_str(),
                            b.zone.id
                        ),
                    )
                    .with_zone(&b.zone.id)
                    .at(b.device_name, Some(b.if_name))
                    .with_family(family)
                    .with_severity(boundary_severity(b.zone)),
                );
            }
            if !traits.logged_final_deny && (b.zone.is_cde() || b.zone.is_purdue_classified()) {
                out.push(
                    SegmentationFinding::new(
                        SegmentationCheck::BoundaryDenyLogging,
                        format!(
                            "{dir} {} ACL '{name}' on regulated zone '{}' has no logged \
                             explicit `deny any any`; denied flows leave no audit trail",
                            family.as_str(),
                            b.zone.id
                        ),
                    )
                    .with_zone(&b.zone.id)
                    .at(b.device_name, Some(b.if_name))
                    .with_family(family),
                );
            }
        }
    }
    out
}

/// PCI DSS 1.4.3: anti-spoofing on untrusted/wireless-facing interfaces.
pub(super) fn anti_spoofing(
    snapshot: &NetworkSnapshot,
    ctx: &ProofContext<'_>,
) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for b in boundary_interfaces(snapshot, ctx) {
        if !matches!(b.zone.kind, ZoneKind::Untrusted | ZoneKind::Wireless) {
            continue;
        }
        let urpf = b
            .iface
            .l3
            .as_deref()
            .is_some_and(|l3| l3.urpf_mode.is_some());
        let acl_filter = bound_acls(b.iface)
            .into_iter()
            .filter(|(dir, _, _)| *dir == "ingress")
            .any(|(_, family, name)| acl_traits(b.device, family, name).specific_source_deny);
        if !urpf && !acl_filter {
            out.push(
                SegmentationFinding::new(
                    SegmentationCheck::AntiSpoofingMissing,
                    format!(
                        "interface facing {} zone '{}' has neither uRPF nor an ingress ACL \
                         denying forged internal source addresses",
                        b.zone.kind.as_str(),
                        b.zone.id
                    ),
                )
                .with_zone(&b.zone.id)
                .at(b.device_name, Some(b.if_name)),
            );
        }
    }
    out
}

/// Zones touching a Layer-2 broadcast domain member.
fn domain_zones(
    resolution: &ZoneResolution,
    snapshot: &NetworkSnapshot,
    members: &BTreeSet<hier_config_topology::NodeInterface>,
    vlans: &[u16],
) -> BTreeSet<String> {
    let mut zones = BTreeSet::new();
    for m in members {
        if let Some(z) = resolution.zone_for_attachment(&m.node, &m.interface) {
            zones.insert(z.id.clone());
        }
        if let Some(host) = snapshot.hosts().get(&m.node) {
            for p in &host.ipv4_addresses {
                if let Some(z) = resolution.zone_for_ip(IpAddr::V4(p.addr())) {
                    zones.insert(z.id.clone());
                }
            }
        }
    }
    for z in &resolution.zones {
        if vlans.iter().any(|v| z.vlans.contains(v)) {
            zones.insert(z.id.clone());
        }
    }
    zones
}

/// One Layer-2 broadcast domain touching two or more zones.
#[derive(Debug, Clone)]
pub(super) struct SharedDomain {
    pub(super) zones: BTreeSet<String>,
    pub(super) vlan_label: String,
    pub(super) sample: Vec<String>,
}

/// Distinct zone sets sharing a Layer-2 broadcast domain.
pub(super) fn shared_domains(
    snapshot: &NetworkSnapshot,
    resolution: &ZoneResolution,
) -> Vec<SharedDomain> {
    let l2 = snapshot.synthesize_layer2();
    let mut seen: BTreeSet<BTreeSet<String>> = BTreeSet::new();
    let mut out = Vec::new();
    for (id, members) in l2.broadcast_domains().into_iter().enumerate() {
        let vlans = l2.broadcast_domain_vlans_slice(id);
        let zones = domain_zones(resolution, snapshot, &members, vlans);
        if zones.len() < 2 || !seen.insert(zones.clone()) {
            continue;
        }
        let mut sample: Vec<String> = members
            .iter()
            .take(4)
            .map(|m| format!("{}:{}", m.node, m.interface))
            .collect();
        if members.len() > 4 {
            sample.push("…".to_string());
        }
        out.push(SharedDomain {
            zones,
            vlan_label: vlans
                .first()
                .map_or_else(|| "untagged".to_string(), |v| format!("VLAN {v}")),
            sample,
        });
    }
    out
}

/// Two or more zones share one Layer-2 broadcast domain.
pub(super) fn shared_l2(domains: &[SharedDomain]) -> Vec<SegmentationFinding> {
    domains
        .iter()
        .map(|d| {
            let names: Vec<&str> = d.zones.iter().map(String::as_str).collect();
            let mut finding = SegmentationFinding::new(
                SegmentationCheck::SharedL2Domain,
                format!(
                    "zones [{}] share one Layer-2 broadcast domain ({}: {})",
                    names.join(", "),
                    d.vlan_label,
                    d.sample.join(", ")
                ),
            );
            if let [a, b, ..] = names.as_slice() {
                finding = finding.with_zones(a, b);
            }
            finding
        })
        .collect()
}

/// Hosts or learned endpoints whose addresses span multiple zones.
pub(super) fn dual_homed(
    snapshot: &NetworkSnapshot,
    ctx: &ProofContext<'_>,
) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for (name, host) in snapshot.hosts() {
        let ips = host
            .ipv4_addresses
            .iter()
            .map(|p| IpAddr::V4(p.addr()))
            .chain(host.ipv6_addresses.iter().map(|p| IpAddr::V6(p.addr())));
        let zones: BTreeSet<&str> = ips
            .filter_map(|ip| ctx.resolution.zone_for_ip(ip))
            .map(|z| z.id.as_str())
            .collect();
        if zones.len() > 1 {
            out.push(dual_homed_finding(&format!("host '{name}'"), &zones, None));
        }
    }
    let mut by_mac: BTreeMap<&str, (BTreeSet<&str>, &str, &str)> = BTreeMap::new();
    for loc in snapshot.endpoint_locations() {
        if let Some(z) = ctx.resolution.zone_for_ip(loc.ip) {
            let entry = by_mac
                .entry(loc.mac.as_str())
                .or_insert_with(|| (BTreeSet::new(), loc.device.as_str(), loc.interface.as_str()));
            entry.0.insert(z.id.as_str());
        }
    }
    for (mac, (zones, device, iface)) in by_mac {
        if zones.len() > 1 {
            out.push(dual_homed_finding(
                &format!("endpoint MAC {mac}"),
                &zones,
                Some((device, iface)),
            ));
        }
    }
    out
}

fn dual_homed_finding(
    what: &str,
    zones: &BTreeSet<&str>,
    at: Option<(&str, &str)>,
) -> SegmentationFinding {
    let names: Vec<&str> = zones.iter().copied().collect();
    let mut f = SegmentationFinding::new(
        SegmentationCheck::DualHomedHost,
        format!(
            "{what} holds addresses in multiple zones [{}] and can bridge them",
            names.join(", ")
        ),
    );
    if let [a, b, ..] = names.as_slice() {
        f = f.with_zones(a, b);
    }
    if let Some((d, i)) = at {
        f = f.at(d, Some(i));
    }
    f
}
