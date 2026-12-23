//! Conduit ledger hygiene (justification, review cadence, TTL, breadth, cleartext)
//! and zone hygiene (unattached, overlapping, unzoned networks, security-service
//! placement).

use std::collections::BTreeSet;
use std::net::IpAddr;

use hier_config_ir::{DeviceConfig, is_loopback_interface_name};
use hier_config_topology::NetworkSnapshot;

use super::catalog::{SegmentationCheck, Severity};
use super::isolation::ProofContext;
use super::policy::{Conduit, PROTO_TCP, PROTO_UDP, Service, ZoneKind, parse_date};
use super::report::SegmentationFinding;
use super::resolve::{interface_v4_subnets, interface_v6_subnets};

/// Well-known cleartext services (`protocol`, `port`, label).
const CLEARTEXT: &[(u8, u16, &str)] = &[
    (PROTO_TCP, 21, "ftp"),
    (PROTO_TCP, 23, "telnet"),
    (PROTO_TCP, 25, "smtp"),
    (PROTO_TCP, 80, "http"),
    (PROTO_TCP, 110, "pop3"),
    (PROTO_TCP, 143, "imap"),
    (PROTO_TCP, 389, "ldap"),
    (PROTO_TCP, 512, "rexec"),
    (PROTO_TCP, 513, "rlogin"),
    (PROTO_TCP, 514, "rsh"),
    (PROTO_TCP, 1433, "mssql"),
    (PROTO_TCP, 3306, "mysql"),
    (PROTO_UDP, 69, "tftp"),
    (PROTO_UDP, 161, "snmp"),
    (PROTO_TCP, 502, "modbus"),
    (PROTO_TCP, 20000, "dnp3"),
];

const BROAD_PORT_SPAN: u32 = 1024;
const ALL_PORTS: u32 = 65_536;

fn is_unbounded_prefix(raw: &str) -> bool {
    raw.trim().ends_with("/0")
}

/// PCI DSS 1.2.5 / 1.2.7 / `IEC 62443-3-2 ZCR 6`: conduit documentation and review.
pub(super) fn conduit_ledger(ctx: &ProofContext<'_>) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for conduit in &ctx.policy.conduits {
        out.extend(justification(conduit));
        out.extend(review(ctx.day, conduit));
        out.extend(breadth(conduit));
        out.extend(cleartext(ctx, conduit));
    }
    out
}

fn conduit_finding(
    check: SegmentationCheck,
    conduit: &Conduit,
    detail: String,
) -> SegmentationFinding {
    SegmentationFinding::new(check, detail)
        .with_zones(&conduit.from_zone, &conduit.to_zone)
        .with_conduit(&conduit.id)
}

fn justification(conduit: &Conduit) -> Option<SegmentationFinding> {
    let mut missing = Vec::new();
    if conduit
        .justification
        .as_deref()
        .is_none_or(|j| j.trim().is_empty())
    {
        missing.push("business justification");
    }
    if conduit.owner.as_deref().is_none_or(|o| o.trim().is_empty()) {
        missing.push("owner");
    }
    if conduit.allowed_services.is_empty() {
        missing.push("explicit allowed_services");
    }
    (!missing.is_empty()).then(|| {
        conduit_finding(
            SegmentationCheck::ConduitJustification,
            conduit,
            format!("conduit '{}' lacks {}", conduit.id, missing.join(", ")),
        )
    })
}

fn review(day: i64, conduit: &Conduit) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    match conduit.last_reviewed.as_deref().map(parse_date) {
        None => out.push(conduit_finding(
            SegmentationCheck::ConduitReviewOverdue,
            conduit,
            format!("conduit '{}' has no last_reviewed date", conduit.id),
        )),
        Some(Ok(reviewed)) => {
            let age = day - reviewed;
            if age > i64::from(conduit.review_interval()) {
                out.push(conduit_finding(
                    SegmentationCheck::ConduitReviewOverdue,
                    conduit,
                    format!(
                        "conduit '{}' last reviewed {age} days ago (interval {} days)",
                        conduit.id,
                        conduit.review_interval()
                    ),
                ));
            }
        }
        Some(Err(_)) => {}
    }
    if !conduit.is_active_on(day) {
        let why = if conduit.enabled {
            "is past its approved_until date"
        } else {
            "is disabled"
        };
        out.push(
            conduit_finding(
                SegmentationCheck::ConduitExpired,
                conduit,
                format!(
                    "conduit '{}' {why}; its flows are excluded from the allowlist and the \
                     matching ACL/policy lines should be removed (see segmentation_prune_pack)",
                    conduit.id
                ),
            )
            .with_severity(Severity::Low),
        );
    }
    out
}

fn service_span(service: Service) -> u32 {
    service
        .ports
        .map_or(ALL_PORTS, |(lo, hi)| u32::from(hi - lo) + 1)
}

fn breadth(conduit: &Conduit) -> Option<SegmentationFinding> {
    let services = conduit.services().unwrap_or_default();
    let mut reasons = Vec::new();
    if services.iter().any(|s| s.is_any()) {
        reasons.push("permits any protocol".to_string());
    } else if services
        .iter()
        .any(|s| s.has_ports() && service_span(*s) > BROAD_PORT_SPAN)
    {
        reasons.push(format!("permits more than {BROAD_PORT_SPAN} ports"));
    }
    if conduit.src_prefixes.iter().any(|p| is_unbounded_prefix(p)) {
        reasons.push("unbounded source prefix".to_string());
    }
    if conduit.dst_prefixes.iter().any(|p| is_unbounded_prefix(p)) {
        reasons.push("unbounded destination prefix".to_string());
    }
    (!reasons.is_empty()).then(|| {
        conduit_finding(
            SegmentationCheck::ConduitOverlyBroad,
            conduit,
            format!("conduit '{}' {}", conduit.id, reasons.join("; ")),
        )
    })
}

fn cleartext(ctx: &ProofContext<'_>, conduit: &Conduit) -> Option<SegmentationFinding> {
    let touches_cde = [&conduit.from_zone, &conduit.to_zone]
        .iter()
        .filter_map(|z| ctx.policy.zone(z))
        .any(super::policy::Zone::is_cde);
    if conduit.require_encryption.is_none() && !touches_cde {
        return None;
    }
    let services = conduit.services().unwrap_or_default();
    let labels: BTreeSet<&str> = CLEARTEXT
        .iter()
        .filter(|(proto, port, _)| services.iter().any(|s| s.covers(*proto, *port)))
        .map(|(_, _, label)| *label)
        .collect();
    (!labels.is_empty()).then(|| {
        let names: Vec<&str> = labels.into_iter().collect();
        conduit_finding(
            SegmentationCheck::ConduitCleartext,
            conduit,
            format!(
                "conduit '{}' carries cardholder-data or encryption-required traffic but \
                 permits cleartext services [{}]",
                conduit.id,
                names.join(", ")
            ),
        )
    })
}

/// Zone hygiene: unresolved selectors, unattached zones, overlaps, unzoned networks.
pub(super) fn zone_hygiene(
    snapshot: &NetworkSnapshot,
    ctx: &ProofContext<'_>,
) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for zone in &ctx.resolution.zones {
        if !zone.unresolved_selectors.is_empty() {
            out.push(
                SegmentationFinding::new(
                    SegmentationCheck::ZoneUnattached,
                    format!(
                        "zone '{}' selectors matched nothing: [{}]",
                        zone.id,
                        zone.unresolved_selectors.join(", ")
                    ),
                )
                .with_zone(&zone.id)
                .with_severity(Severity::Low),
            );
        }
        if !zone.has_prefixes() || !zone.has_sources() {
            let what = if zone.has_prefixes() {
                "has no attachment interfaces or hosts, so isolation from it cannot be proven"
            } else {
                "resolved to no IP prefixes, so isolation into it cannot be proven"
            };
            out.push(
                SegmentationFinding::new(
                    SegmentationCheck::ZoneUnattached,
                    format!("zone '{}' {what}", zone.id),
                )
                .with_zone(&zone.id),
            );
        }
    }
    out.extend(overlaps(ctx));
    out.extend(unzoned(snapshot, ctx));
    out
}

fn overlaps(ctx: &ProofContext<'_>) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    let zones = &ctx.resolution.zones;
    for (i, a) in zones.iter().enumerate() {
        for b in &zones[i + 1..] {
            let shared: Vec<String> =
                a.v4.iter()
                    .filter(|p| b.v4.contains(p))
                    .map(ToString::to_string)
                    .chain(
                        a.v6.iter()
                            .filter(|p| b.v6.contains(p))
                            .map(ToString::to_string),
                    )
                    .collect();
            if !shared.is_empty() {
                out.push(
                    SegmentationFinding::new(
                        SegmentationCheck::ZoneOverlap,
                        format!(
                            "zones '{}' and '{}' both claim [{}]",
                            a.id,
                            b.id,
                            shared.join(", ")
                        ),
                    )
                    .with_zones(&a.id, &b.id),
                );
            }
        }
    }
    for ((device, iface), owners) in &ctx.resolution.contested_attachments {
        let names: Vec<&str> = owners.iter().map(String::as_str).collect();
        let mut f = SegmentationFinding::new(
            SegmentationCheck::ZoneOverlap,
            format!("interface claimed by multiple zones [{}]", names.join(", ")),
        )
        .at(device, Some(iface));
        if let [a, b, ..] = names.as_slice() {
            f = f.with_zones(a, b);
        }
        out.push(f);
    }
    out
}

fn unzoned(snapshot: &NetworkSnapshot, ctx: &ProofContext<'_>) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for (dev_name, dev) in snapshot.devices() {
        for (if_name, iface) in &dev.neutral.interfaces {
            if is_loopback_interface_name(if_name) || !iface.is_enabled() {
                continue;
            }
            if ctx
                .resolution
                .zone_for_attachment(dev_name, if_name)
                .is_some()
            {
                continue;
            }
            let unzoned: Vec<String> = interface_v4_subnets(iface)
                .into_iter()
                .filter(|p| ctx.resolution.zone_for_ip(IpAddr::V4(p.addr())).is_none())
                .map(|p| p.to_string())
                .chain(
                    interface_v6_subnets(iface)
                        .into_iter()
                        .filter(|p| ctx.resolution.zone_for_ip(IpAddr::V6(p.addr())).is_none())
                        .map(|p| p.to_string()),
                )
                .collect();
            if !unzoned.is_empty() {
                out.push(
                    SegmentationFinding::new(
                        SegmentationCheck::UnzonedNetwork,
                        format!(
                            "routed network [{}] is not assigned to any zone",
                            unzoned.join(", ")
                        ),
                    )
                    .at(dev_name, Some(if_name)),
                );
            }
        }
    }
    out
}

/// Security-service endpoints referenced by a device as `(service, address)`.
pub(super) fn security_services(device: &DeviceConfig) -> Vec<(&'static str, IpAddr)> {
    let Some(mgmt) = device.neutral.management.as_deref() else {
        return Vec::new();
    };
    let mut out: Vec<(&'static str, &str)> = Vec::new();
    out.extend(
        mgmt.time_and_naming
            .ntp_servers
            .iter()
            .map(|s| ("ntp", s.address.as_str())),
    );
    out.extend(
        mgmt.time_and_naming
            .dns_servers
            .iter()
            .map(|s| ("dns", s.address.as_str())),
    );
    out.extend(
        mgmt.observability
            .syslog_hosts
            .iter()
            .map(|s| ("syslog", s.host.as_str())),
    );
    out.extend(
        mgmt.observability
            .snmp
            .trap_hosts
            .iter()
            .map(|s| ("snmp_trap", s.host.as_str())),
    );
    out.extend(
        mgmt.aaa
            .server_groups
            .values()
            .flat_map(|g| g.servers.iter())
            .map(|s| ("aaa", s.host.as_str())),
    );
    out.into_iter()
        .filter_map(|(kind, addr)| addr.trim().parse::<IpAddr>().ok().map(|ip| (kind, ip)))
        .collect()
}

/// In-scope devices whose security services live in untrusted or unzoned networks.
pub(super) fn service_placement(
    snapshot: &NetworkSnapshot,
    ctx: &ProofContext<'_>,
    in_scope: &BTreeSet<String>,
) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for name in in_scope {
        let Some(device) = snapshot.devices().get(name) else {
            continue;
        };
        for (kind, ip) in security_services(device) {
            let zone = ctx.resolution.zone_for_ip(ip);
            let zone_kind = zone.and_then(|z| ctx.policy.zone(&z.id)).map(|z| z.kind);
            let bad = match zone_kind {
                None => Some("an unzoned network"),
                Some(ZoneKind::Untrusted) => Some("an untrusted zone"),
                Some(ZoneKind::Wireless) => Some("a wireless zone"),
                Some(_) => None,
            };
            if let Some(where_) = bad {
                let mut f = SegmentationFinding::new(
                    SegmentationCheck::SecurityServicePlacement,
                    format!("in-scope device uses {kind} server {ip} located in {where_}"),
                )
                .at(name, None);
                if let Some(z) = zone {
                    f = f.with_zone(&z.id);
                }
                out.push(f);
            }
        }
    }
    out
}

fn hardening_gaps(mgmt: &hier_config_ir::ManagementConfig) -> Vec<String> {
    let mut gaps = Vec::new();
    for line in &mgmt.access.vty_lines {
        if line
            .transport_input
            .iter()
            .any(|t| t.eq_ignore_ascii_case("telnet") || t.eq_ignore_ascii_case("all"))
        {
            gaps.push(format!("'{}' accepts cleartext telnet", line.name));
        }
    }
    if mgmt
        .access
        .ssh
        .as_ref()
        .is_some_and(|s| s.enabled && s.version == Some(1))
    {
        gaps.push("SSH protocol version 1 enabled".to_string());
    }
    if mgmt
        .access
        .apis
        .iter()
        .any(|a| a.enabled && a.kind == hier_config_ir::ManagementApiKind::Http)
    {
        gaps.push("cleartext HTTP management API enabled".to_string());
    }
    let snmp = &mgmt.observability.snmp;
    if !snmp.communities.is_empty() && !snmp.v3_only {
        gaps.push(format!(
            "{} SNMPv1/v2c community string(s) configured (cleartext)",
            snmp.communities.len()
        ));
    }
    gaps
}

/// Insecure administrative services on in-scope devices (PCI DSS 2.2.4/2.2.7).
pub(super) fn in_scope_hardening(
    snapshot: &NetworkSnapshot,
    in_scope: &BTreeSet<String>,
) -> Vec<SegmentationFinding> {
    let mut out = Vec::new();
    for name in in_scope {
        let Some(mgmt) = snapshot
            .devices()
            .get(name)
            .and_then(|d| d.neutral.management.as_deref())
        else {
            continue;
        };
        for gap in hardening_gaps(mgmt) {
            out.push(
                SegmentationFinding::new(
                    SegmentationCheck::InScopeHardening,
                    format!("in-scope device: {gap}"),
                )
                .at(name, None),
            );
        }
    }
    out
}
