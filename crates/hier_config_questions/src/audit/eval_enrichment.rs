#[allow(clippy::wildcard_imports)]
use super::*;

/// Uniformly enriches an [`AuditFinding`] with resolved source-config
/// [`ConfigCitation`]s (via shared [`CitationCache`]) and path-/cone-accurate
/// [`EpistemicVerdict`] propagation (via [`SnapshotQueryIndex`]).
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub(super) fn enrich_audit_finding_indexed(
    mut finding: AuditFinding,
    assertion: &NetworkAssertion,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    query_index: &SnapshotQueryIndex,
    max_hops: usize,
    pre_resolved: Option<(&[StartLocation], &EndpointSelector)>,
) -> AuditFinding {
    let citation_cache = query_index.citation_cache();

    // 1. Resolve trace-backed citations & path-scoped epistemic verdict when a witness trace exists.
    if let Some(trace) = &finding.witness_trace {
        let path_verdict =
            UnknownsLedger::for_traces(snapshot, std::slice::from_ref(trace)).verdict;
        if path_verdict > finding.epistemic_verdict {
            finding.epistemic_verdict = path_verdict;
        }
        if finding.citations.is_empty() {
            finding.citations = citation_cache.citations_for_trace(
                snapshot,
                Some(dataplane),
                trace,
                finding.witness_flow.map(|f| f.dst_ip),
            );
        }
        // For unreachable NetworkCanReach failures with a partial witness trace, also consider
        // the transitive forwarding cone so an Unverifiable transit router cannot be masked.
        if !finding.passed
            && let NetworkAssertion::NetworkCanReach { src, dst, .. } = assertion
        {
            let src_starts_owned;
            let (src_starts, dst_sel) = if let Some((s, d)) = pre_resolved {
                (s, d)
            } else {
                src_starts_owned = query_index.resolve_start_locations(snapshot, src);
                (src_starts_owned.as_slice(), dst)
            };
            let dst_starts = query_index.resolve_start_locations(snapshot, dst_sel);
            let cone = query_index.forwarding_cone_devices(src_starts, &dst_starts, max_hops);
            let cone_verdict = query_index.verdict_for_devices(cone.iter().map(String::as_str));
            if cone_verdict > finding.epistemic_verdict {
                finding.epistemic_verdict = cone_verdict;
            }
        }
        return finding;
    }

    // 2. For non-trace assertions, attach construct-specific citations when empty and
    //    ensure cone-/assertion-scoped EpistemicVerdict is uniformly propagated.
    let mut scoped_devices: BTreeSet<String> = BTreeSet::new();
    match assertion {
        NetworkAssertion::BgpAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
            if finding.citations.is_empty() {
                for dev in [device_a, device_b] {
                    if let Some(cit) =
                        citation_cache.resolve(snapshot, dev, CitationKind::BgpNeighbor, "", None)
                    {
                        finding.citations.push(cit);
                    }
                }
            }
        }
        NetworkAssertion::OspfAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
            if finding.citations.is_empty() {
                for dev in [device_a, device_b] {
                    if let Some(cit) =
                        citation_cache.resolve(snapshot, dev, CitationKind::OspfProcess, "", None)
                    {
                        finding.citations.push(cit);
                    }
                }
            }
        }
        NetworkAssertion::IsisAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
            if finding.citations.is_empty() {
                for dev in [device_a, device_b] {
                    if let Some(cit) =
                        citation_cache.resolve(snapshot, dev, CitationKind::IsisProcess, "", None)
                    {
                        finding.citations.push(cit);
                    }
                }
            }
        }
        NetworkAssertion::L3Adjacency {
            device_a, device_b, ..
        }
        | NetworkAssertion::NoProtocolAdjacency {
            device_a, device_b, ..
        } => {
            scoped_devices.insert(device_a.clone());
            scoped_devices.insert(device_b.clone());
        }
        NetworkAssertion::NetworkCanReach { src, dst, .. }
        | NetworkAssertion::NetworkCannotReach { src, dst, .. }
        | NetworkAssertion::MultipathConsistency { src, dst, .. }
        | NetworkAssertion::BidirectionalReachability { src, dst, .. } => {
            let src_starts_owned;
            let (src_starts, dst_sel) = if let Some((s, d)) = pre_resolved {
                (s, d)
            } else {
                src_starts_owned = query_index.resolve_start_locations(snapshot, src);
                (src_starts_owned.as_slice(), dst)
            };
            let dst_starts = query_index.resolve_start_locations(snapshot, dst_sel);
            scoped_devices = query_index.forwarding_cone_devices(src_starts, &dst_starts, max_hops);
        }
        NetworkAssertion::WaypointRequired {
            src,
            dst,
            waypoints,
            ..
        } => {
            let src_starts = query_index.resolve_start_locations(snapshot, src);
            let dst_starts = query_index.resolve_start_locations(snapshot, dst);
            scoped_devices =
                query_index.forwarding_cone_devices(&src_starts, &dst_starts, max_hops);
            scoped_devices.extend(waypoints.iter().cloned());
        }
        NetworkAssertion::ZeroResiliencyIssues { nodes, .. }
        | NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes, .. }
        | NetworkAssertion::NoDuplicateRouterIds { nodes }
        | NetworkAssertion::FilterHasNoUnreachableLines { nodes, .. }
        | NetworkAssertion::ZoneSegmentation { nodes, .. }
        | NetworkAssertion::RouteStability { nodes, .. }
        | NetworkAssertion::FhrpConsistency { nodes }
        | NetworkAssertion::ManagementBaseline { nodes, .. }
        | NetworkAssertion::MtuConsistency { nodes, .. }
        | NetworkAssertion::NMinusOneResilience { nodes } => {
            scoped_devices.extend(nodes.iter().cloned());
        }
        NetworkAssertion::HasRoute { node, .. } | NetworkAssertion::HasNoRoute { node, .. } => {
            scoped_devices.insert(node.clone());
        }
        NetworkAssertion::RouteLeakContained { peer_node, .. } => {
            scoped_devices.insert(peer_node.clone());
        }
        NetworkAssertion::NoForwardingLoops
        | NetworkAssertion::NoShadowedAcls
        | NetworkAssertion::ZeroUndefinedReferences
        | NetworkAssertion::NoConnectivityRegression { .. }
        | NetworkAssertion::NoNewExposure { .. } => {}
    }

    let scoped_verdict = if scoped_devices.is_empty() {
        query_index.verdict_for_snapshot()
    } else {
        query_index.verdict_for_devices(scoped_devices.iter().map(String::as_str))
    };
    if scoped_verdict > finding.epistemic_verdict {
        finding.epistemic_verdict = scoped_verdict;
    }

    finding
}

pub(super) fn eval_zero_resiliency_issues_cached(
    name: &str,
    nodes: &[String],
    kinds: &[ResiliencyIssueKind],
    recovery_slos: &[RecoverySloPolicy],
    dataplane: &Dataplane,
    query_index: &SnapshotQueryIndex,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let mut q = ResiliencyScannerQuestion::new();
    if !nodes.is_empty() {
        q = q.with_nodes(nodes.to_vec());
    }
    if !kinds.is_empty() {
        q = q.with_kinds(kinds.to_vec());
    }
    for slo in recovery_slos {
        q = q.with_recovery_policy(slo.clone());
    }
    let cached =
        if kinds.is_empty() || kinds.contains(&ResiliencyIssueKind::AsymmetricStatefulFailover) {
            Some(shared_tables.resiliency_failover(dataplane))
        } else {
            None
        };
    let issues = q.execute_with_cached_default_failover(dataplane, cached);
    let verdict = if nodes.is_empty() {
        query_index.verdict_for_snapshot()
    } else {
        query_index.verdict_for_devices(nodes.iter().map(String::as_str))
    };
    if issues.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(name, format!("0 resiliency issues detected {scope}"))
            .with_epistemic_verdict(verdict)
    } else {
        let first = &issues[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} resiliency issue(s) (e.g. {} [{}] on {}: {})",
                issues.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

pub(super) fn eval_zero_control_plane_security_issues_cached(
    name: &str,
    nodes: &[String],
    snapshot: &NetworkSnapshot,
    query_index: &SnapshotQueryIndex,
    shared_tables: &SharedTableCache,
) -> AuditFinding {
    let all_findings = shared_tables.cp_security_findings(snapshot);
    let filtered: Vec<&hier_config_auditors::ControlPlaneSecurityFinding> = if nodes.is_empty() {
        all_findings.iter().collect()
    } else {
        all_findings
            .iter()
            .filter(|f| nodes.iter().any(|n| n == &f.node))
            .collect()
    };
    let verdict = if nodes.is_empty() {
        query_index.verdict_for_snapshot()
    } else {
        query_index.verdict_for_devices(nodes.iter().map(String::as_str))
    };
    if filtered.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(
            name,
            format!("0 control-plane security issues detected {scope}"),
        )
        .with_epistemic_verdict(verdict)
    } else {
        let first = filtered[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} control-plane security issue(s) (e.g. {} [{}] on {}: {})",
                filtered.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

pub(super) fn eval_zero_resiliency_issues(
    name: &str,
    nodes: &[String],
    kinds: &[ResiliencyIssueKind],
    recovery_slos: &[RecoverySloPolicy],
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    failover_cache: &std::sync::OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>,
) -> AuditFinding {
    let mut q = ResiliencyScannerQuestion::new();
    if !nodes.is_empty() {
        q = q.with_nodes(nodes.to_vec());
    }
    if !kinds.is_empty() {
        q = q.with_kinds(kinds.to_vec());
    }
    for slo in recovery_slos {
        q = q.with_recovery_policy(slo.clone());
    }
    let cached = if kinds.is_empty()
        || kinds.contains(&ResiliencyIssueKind::AsymmetricStatefulFailover)
    {
        Some(
            failover_cache
                .get_or_init(|| {
                    ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover(dataplane)
                })
                .as_slice(),
        )
    } else {
        None
    };
    let issues = q.execute_with_cached_default_failover(dataplane, cached);
    let verdict = verdict_for_node_scope(snapshot, nodes);
    if issues.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(name, format!("0 resiliency issues detected {scope}"))
            .with_epistemic_verdict(verdict)
    } else {
        let first = &issues[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} resiliency issue(s) (e.g. {} [{}] on {}: {})",
                issues.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

pub(super) fn eval_zero_control_plane_security_issues(
    name: &str,
    nodes: &[String],
    snapshot: &NetworkSnapshot,
) -> AuditFinding {
    let mut q = ControlPlaneSecurityQuestion::new();
    if !nodes.is_empty() {
        q = q.with_nodes(nodes.to_vec());
    }
    let findings = q.execute(snapshot);
    let verdict = verdict_for_node_scope(snapshot, nodes);
    if findings.is_empty() {
        let scope = if nodes.is_empty() {
            "across fleet".to_string()
        } else {
            format!("across {} node(s)", nodes.len())
        };
        AuditFinding::pass(
            name,
            format!("0 control-plane security issues detected {scope}"),
        )
        .with_epistemic_verdict(verdict)
    } else {
        let first = &findings[0];
        AuditFinding::fail(
            name,
            format!(
                "detected {} control-plane security issue(s) (e.g. {} [{}] on {}: {})",
                findings.len(),
                first.kind.as_str(),
                first.severity.as_str(),
                first.node,
                first.summary
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

pub(super) fn eval_route_leak_contained(
    name: &str,
    peer_node: &str,
    leaked_prefix: Option<IpPrefix>,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> AuditFinding {
    let Some(dev) = snapshot.device(peer_node) else {
        return AuditFinding::fail(
            name,
            format!("peer_node '{peer_node}' not found in snapshot"),
        );
    };
    let scenario = match leaked_prefix {
        None => RouteLeakScenario::rfc1918_default(),
        Some(prefix) if prefix.prefix_len() == 0 => RouteLeakScenario::DefaultRouteLeak,
        Some(prefix) => RouteLeakScenario::Rfc1918Leak { prefix },
    };
    let target_vrf = if dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .any(|p| p.vrf == DEFAULT_VRF)
    {
        DEFAULT_VRF.to_string()
    } else {
        dev.neutral
            .routing
            .bgp_processes
            .iter()
            .find(|p| {
                p.neighbors
                    .values()
                    .map(|n| p.effective_neighbor(n))
                    .any(|n| n.is_enabled() && n.remote_as.is_some_and(|ras| ras != p.local_as))
            })
            .or_else(|| dev.neutral.routing.bgp_processes.first())
            .map_or_else(|| DEFAULT_VRF.to_string(), |p| p.vrf.clone())
    };
    let radius = RouteLeakSimulationQuestion::new(peer_node, scenario)
        .with_vrf(target_vrf)
        .execute(dataplane);
    let mut touched = BTreeSet::from([peer_node.to_string()]);
    touched.extend(radius.affected_devices.iter().cloned());
    let verdict = UnknownsLedger::verdict_for_devices(snapshot, &touched);
    let pfx_list: Vec<String> = radius
        .injected_prefixes
        .iter()
        .map(ToString::to_string)
        .collect();
    if radius.contained {
        AuditFinding::pass(
            name,
            format!(
                "eBGP route leak [{}] at '{}' (VRF '{}') contained: 0 victim devices affected",
                pfx_list.join(", "),
                peer_node,
                radius.target_vrf
            ),
        )
        .with_epistemic_verdict(verdict)
    } else {
        AuditFinding::fail(
            name,
            format!(
                "uncontained eBGP route leak [{}] at '{}' (VRF '{}'): {} victim device(s) affected ({})",
                pfx_list.join(", "),
                peer_node,
                radius.target_vrf,
                radius.affected_devices.len(),
                radius.affected_devices.join(", ")
            ),
        )
        .with_epistemic_verdict(verdict)
    }
}

pub(super) fn compute_multipath_inconsistency(
    arena: &mut BddArena,
    res: &hier_config_dataplane::ReachabilityResult,
) -> Result<BddId, BddLimitError> {
    let success_bdd = res.union_for(arena, &SUCCESS_DISPOSITIONS)?;
    let failure_bdd = res.union_for(arena, &FAILURE_DISPOSITIONS)?;
    arena.and(success_bdd, failure_bdd)
}

pub(super) fn intersect_prefix_disjunction(
    arena: &mut BddArena,
    bdd: BddId,
    prefixes: &[HsIpPrefix],
    encode: fn(&mut BddArena, HsIpPrefix) -> Result<BddId, BddLimitError>,
) -> Result<BddId, QuestionError> {
    if prefixes.is_empty() {
        return Ok(bdd);
    }
    let mut disj = BddId::FALSE;
    for &p in prefixes {
        let p_bdd = encode(arena, p)?;
        disj = arena.or(disj, p_bdd)?;
    }
    Ok(arena.and(bdd, disj)?)
}

pub(crate) fn build_query_bdd_pub(
    arena: &mut BddArena,
    headers: Option<&HeaderConstraint>,
    src_prefixes: &[HsIpPrefix],
    dst_prefixes: &[HsIpPrefix],
) -> Result<BddId, QuestionError> {
    build_query_bdd(arena, headers, src_prefixes, dst_prefixes)
}

pub(super) fn build_query_bdd(
    arena: &mut BddArena,
    headers: Option<&HeaderConstraint>,
    src_prefixes: &[HsIpPrefix],
    dst_prefixes: &[HsIpPrefix],
) -> Result<BddId, QuestionError> {
    let mut bdd = match headers {
        Some(hc) => hc.encode(arena)?,
        None => BddId::TRUE,
    };
    bdd = intersect_prefix_disjunction(arena, bdd, src_prefixes, HeaderSpace::encode_src_prefix)?;
    intersect_prefix_disjunction(arena, bdd, dst_prefixes, HeaderSpace::encode_dst_prefix)
}

pub(super) fn resolve_network_starts(
    snapshot: &NetworkSnapshot,
    target: IpPrefix,
    out: &mut BTreeSet<StartLocation>,
) {
    // Pass 1: interfaces/hosts whose configured IP address lies inside `target`.
    collect_network_starts(snapshot, out, |p| prefix_contains_ip(target, p.addr()));
    if !out.is_empty() {
        return;
    }
    // Pass 2 fallback: target is a more-specific host/sub-prefix inside a configured subnet.
    collect_network_starts(snapshot, out, |p| prefix_contains_ip(p, target.addr()));
}

pub(super) fn collect_network_starts<F>(
    snapshot: &NetworkSnapshot,
    out: &mut BTreeSet<StartLocation>,
    predicate: F,
) where
    F: Fn(IpPrefix) -> bool,
{
    for (host_name, host) in snapshot.hosts() {
        if !host.enabled {
            continue;
        }
        let matches = host
            .ipv4_addresses
            .iter()
            .any(|&p| predicate(IpPrefix::V4(p)))
            || host
                .ipv6_addresses
                .iter()
                .any(|&p| predicate(IpPrefix::V6(p)));
        if matches {
            out.insert(StartLocation::node_vrf(
                host_name.clone(),
                host.effective_vrf(),
            ));
        }
    }

    for (dev_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.bundle_id().is_some() {
                continue;
            }
            if matches!(
                iface.switchport_mode(),
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            let matches = iface
                .ipv4_addresses()
                .iter()
                .any(|&p| predicate(IpPrefix::V4(p)))
                || iface
                    .ipv6_addresses()
                    .iter()
                    .any(|&p| predicate(IpPrefix::V6(p)));
            if matches {
                out.insert(StartLocation::interface(
                    dev_name.clone(),
                    iface.name.clone(),
                ));
            }
        }
    }
}

pub(super) fn resolve_device_starts(
    snapshot: &NetworkSnapshot,
    name: &str,
    out: &mut BTreeSet<StartLocation>,
) {
    if let Some(dev) = snapshot.device(name) {
        out.insert(StartLocation::node_vrf(name, DEFAULT_VRF));
        for vrf in dev.neutral.vrfs.keys() {
            out.insert(StartLocation::node_vrf(name, vrf.clone()));
        }
        for iface in dev.neutral.interfaces.values() {
            if let Some(vrf) = iface.vrf() {
                out.insert(StartLocation::node_vrf(name, vrf.to_string()));
            }
        }
    }
    if let Some(host) = snapshot.host(name)
        && host.enabled
    {
        out.insert(StartLocation::node_vrf(name, host.effective_vrf()));
    }
}

pub(super) fn collect_device_or_host_ips(
    snapshot: &NetworkSnapshot,
    name: &str,
    vrf_filter: Option<&str>,
    out: &mut BTreeSet<HsIpPrefix>,
) {
    if let Some(dev) = snapshot.device(name) {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.bundle_id().is_some() {
                continue;
            }
            let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            if vrf_filter.is_some_and(|v| v != iface_vrf) {
                continue;
            }
            push_host_prefixes(iface.ipv4_addresses(), iface.ipv6_addresses(), out);
        }
    }
    if let Some(host) = snapshot.host(name)
        && host.enabled
        && vrf_filter.is_none_or(|v| v == host.effective_vrf())
    {
        push_host_prefixes(&host.ipv4_addresses, &host.ipv6_addresses, out);
    }
}

pub(super) fn push_host_prefixes(
    v4s: &[hier_config_ir::Ipv4Prefix],
    v6s: &[hier_config_ir::Ipv6Prefix],
    out: &mut BTreeSet<HsIpPrefix>,
) {
    for p in v4s {
        if let Ok(hp) = HsIpv4Prefix::new(p.addr(), 32) {
            out.insert(HsIpPrefix::V4(hp));
        }
    }
    for p in v6s {
        if let Ok(hp) = HsIpv6Prefix::new(p.addr(), 128) {
            out.insert(HsIpPrefix::V6(hp));
        }
    }
}

pub(super) fn collect_interface_ips(
    snapshot: &NetworkSnapshot,
    node: &str,
    iface_name: &str,
    out: &mut BTreeSet<HsIpPrefix>,
) {
    if let Some(dev) = snapshot.device(node)
        && let Some(iface) = dev.neutral.interfaces.get(iface_name)
        && iface.is_enabled()
    {
        push_host_prefixes(iface.ipv4_addresses(), iface.ipv6_addresses(), out);
    }
    if let Some(host) = snapshot.host(node)
        && host.enabled
        && host.interface == iface_name
    {
        push_host_prefixes(&host.ipv4_addresses, &host.ipv6_addresses, out);
    }
}

pub(super) fn all_vrf_start_locations(
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) -> Vec<StartLocation> {
    let mut locs = BTreeSet::new();
    for (node, vrf_fibs) in dataplane.fibs() {
        for vrf in vrf_fibs.keys() {
            locs.insert(StartLocation::node_vrf(node.clone(), vrf.clone()));
        }
    }
    for (host_name, host) in snapshot.hosts() {
        if host.enabled {
            locs.insert(StartLocation::node_vrf(
                host_name.clone(),
                host.effective_vrf(),
            ));
        }
    }
    locs.into_iter().collect()
}

pub(super) const fn prefix_contains_ip(prefix: IpPrefix, ip: IpAddr) -> bool {
    match (prefix, ip) {
        (IpPrefix::V4(p), IpAddr::V4(addr)) => p.contains(addr),
        (IpPrefix::V6(p), IpAddr::V6(addr)) => p.contains(addr),
        _ => false,
    }
}

pub(super) fn to_hs_prefix(prefix: IpPrefix) -> Option<HsIpPrefix> {
    match prefix {
        IpPrefix::V4(p) => HsIpv4Prefix::new(p.addr(), p.prefix_len())
            .ok()
            .map(HsIpPrefix::V4),
        IpPrefix::V6(p) => HsIpv6Prefix::new(p.addr(), p.prefix_len())
            .ok()
            .map(HsIpPrefix::V6),
    }
}

#[derive(Serialize)]
pub(super) struct SerializableFlow {
    src_ip: String,
    dst_ip: String,
    ip_protocol: u8,
    src_port: u16,
    dst_port: u16,
    icmp_type: u8,
    icmp_code: u8,
    tcp_flags: u8,
}

#[allow(clippy::ref_option)]
pub(super) fn serialize_opt_flow<S>(flow: &Option<Flow>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match flow {
        Some(f) => {
            let repr = SerializableFlow {
                src_ip: f.src_ip.to_string(),
                dst_ip: f.dst_ip.to_string(),
                ip_protocol: f.ip_protocol,
                src_port: f.src_port,
                dst_port: f.dst_port,
                icmp_type: f.icmp_type,
                icmp_code: f.icmp_code,
                tcp_flags: f.tcp_flags.bits(),
            };
            repr.serialize(serializer)
        }
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod serde_tests {
    use super::*;

    #[test]
    fn audit_suite_json_roundtrip_core_variants() {
        let json = r#"{
            "max_hops": 32,
            "assertions": [
                {
                    "name": "https_reach",
                    "type": "network_can_reach",
                    "src": { "type": "network", "value": "10.10.0.0/24" },
                    "dst": { "type": "network", "value": "10.20.0.0/24" },
                    "headers": {
                        "ip_version": "v4",
                        "ip_protocols": [6],
                        "dst_ports": [443, [8443, 8444]],
                        "tcp_flags": { "mask": 2, "value": 2 }
                    },
                    "require_all_headers": true
                },
                {
                    "name": "block_telnet",
                    "type": "network_cannot_reach",
                    "src": { "type": "device", "value": "leaf-1" },
                    "dst": { "type": "network", "value": "10.20.0.0/24" },
                    "headers": { "ip_protocols": [6], "dst_ports": [{"start": 23, "end": 23}] }
                },
                { "name": "bgp_peer", "type": "bgp_adjacency", "device_a": "leaf-1", "device_b": "spine-1", "expected_as_pair": [65001, 65000] },
                { "name": "ospf_peer", "type": "ospf_adjacency", "device_a": "leaf-1", "device_b": "spine-1", "expected_area": 0 },
                { "name": "isis_peer", "type": "isis_adjacency", "device_a": "core-1", "device_b": "core-2", "expected_level": "level2" },
                { "name": "l3_peer", "type": "l3_adjacency", "device_a": "leaf-1", "device_b": "spine-1" },
                { "name": "no_rogue_bgp", "type": "no_protocol_adjacency", "protocol": "bgp", "device_a": "leaf-1", "device_b": "dmz-1" },
                { "name": "loop_free", "type": "no_forwarding_loops" },
                { "name": "ecmp_consistent", "type": "multipath_consistency", "src": { "type": "network", "value": "10.10.0.0/24" }, "dst": { "type": "network", "value": "10.20.0.0/24" } },
                { "name": "clean_acls", "type": "no_shadowed_acls" },
                { "name": "clean_refs", "type": "zero_undefined_references" },
                {
                    "name": "no_regression",
                    "type": "no_connectivity_regression",
                    "protected_flows": [
                        [
                            { "type": "network", "value": "10.10.0.0/24" },
                            { "type": "network", "value": "10.20.0.0/24" },
                            { "ip_protocols": [6], "dst_ports": [443] }
                        ]
                    ]
                }
            ]
        }"#;

        let suite = NetworkAuditSuite::from_json(json).expect("valid JSON policy");
        assert_eq!(suite.len(), 12);
        let serialized = suite.to_json().expect("serialize suite");
        let reparsed = NetworkAuditSuite::from_json(&serialized).expect("reparse suite");
        assert_eq!(suite, reparsed);
    }

    #[test]
    fn audit_suite_json_roundtrip_operator_taxonomy_variants() {
        let json = r#"{
            "assertions": [
                {
                    "name": "bidir_https",
                    "category": "reachability",
                    "severity": "critical",
                    "tags": ["enterprise", "firewall_acl_nat"],
                    "type": "bidirectional_reachability",
                    "src": { "type": "device", "value": "host-a" },
                    "dst": { "type": "network", "value": "10.20.0.0/24" },
                    "headers": { "ip_protocols": [6], "dst_ports": [443] }
                },
                {
                    "name": "fw_waypoint",
                    "type": "waypoint_required",
                    "src": { "type": "device", "value": "host-a" },
                    "dst": { "type": "network", "value": "10.50.0.0/24" },
                    "waypoints": ["fw-active", "fw-standby"]
                },
                {
                    "name": "resiliency_clean",
                    "type": "zero_resiliency_issues",
                    "nodes": ["spine-1", "spine-2"],
                    "kinds": ["single_point_of_failure", "mlag_orphan_port"],
                    "recovery_slos": [
                        { "name": "bfd-slo", "max_detection_ms": 900, "max_recovery_ms": 1500, "nodes": ["spine-1"] }
                    ]
                },
                {
                    "name": "cp_hardened",
                    "type": "zero_control_plane_security_issues",
                    "nodes": ["dist-1", "dist-2"]
                },
                {
                    "name": "bogon_contained",
                    "type": "route_leak_contained",
                    "peer_node": "wan-1",
                    "leaked_prefix": "10.0.0.0/8"
                }
            ]
        }"#;

        let suite = NetworkAuditSuite::from_json(json).expect("valid JSON policy");
        assert_eq!(suite.len(), 5);
        let serialized = suite.to_json().expect("serialize suite");
        let reparsed = NetworkAuditSuite::from_json(&serialized).expect("reparse suite");
        assert_eq!(suite, reparsed);
    }
}
