//! Vendor-neutral (`NEUTRAL -> Behavior`) declarative behavioral scenario runner,
//! symbolic BDD <-> concrete `TracerouteEngine` equivalence property tests, and
//! 500-device demand-driven transit-cone performance verification.
//!
//! Stage 1 of `scripts/build.py scenario-coverage` (`--mode behavioral`) runs
//! this target standalone to measure pure vendor-neutral engine & model coverage
//! across `hier_config_dataplane`, `hier_config_topology`, `hier_config_cloud`,
//! `hier_config_questions`, and `hier_config_ir` with zero vendor CLI parsing.

#![forbid(unsafe_code)]
#![allow(dead_code)]

use std::collections::VecDeque;

#[macro_use]
#[path = "declarative_scenarios/prelude.rs"]
mod prelude;
#[path = "declarative_scenarios/checks_routing.rs"]
mod checks_routing;
#[path = "declarative_scenarios/checks_security.rs"]
mod checks_security;
#[path = "declarative_scenarios/schema.rs"]
mod schema;
#[path = "declarative_scenarios/snapshot.rs"]
mod snapshot;

use checks_routing::*;
use prelude::*;
use schema::*;
use snapshot::*;

fn behavioral_scenarios_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join("scenarios")
        .join("behavioral")
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn execute_single_behavioral_scenario(path: &Path) {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    let scenario: DeclarativeScenario = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
    assert_eq!(
        scenario.schema_version,
        1,
        "unsupported schema_version {} in {}",
        scenario.schema_version,
        path.display()
    );

    // Every device in `testdata/scenarios/behavioral/` must be pure vendor-neutral (`NEUTRAL`).
    let base_devices = resolve_device_configs(path, &scenario);
    for dev in &base_devices {
        assert_eq!(
            dev.platform,
            DevicePlatform::Neutral,
            "behavioral scenario '{}' device '{}' must use platform \"NEUTRAL\"",
            scenario.name,
            dev.name
        );
    }

    // Verify metadata hygiene on checks (`id`, `category`, `severity`, `description`).
    let mut seen_check_ids = BTreeSet::new();
    for (idx, check) in scenario.checks.iter().enumerate() {
        let id = check.id.as_deref().unwrap_or_else(|| {
            panic!(
                "behavioral scenario '{}' check #{idx} ({}) missing `id`",
                scenario.name, check.question
            )
        });
        assert!(
            !id.trim().is_empty() && seen_check_ids.insert(id.to_string()),
            "behavioral scenario '{}' has empty or duplicate check id '{id}'",
            scenario.name
        );
        assert!(
            check
                .category
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "behavioral scenario '{}' check '{id}' missing `category`",
            scenario.name
        );
        assert!(
            check
                .severity
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "behavioral scenario '{}' check '{id}' missing `severity`",
            scenario.name
        );
        assert!(
            check
                .description
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "behavioral scenario '{}' check '{id}' missing `description`",
            scenario.name
        );
    }

    let (base_snapshot, base_neutrals, _) = build_snapshot_with_cache(
        &scenario.name,
        &scenario,
        &base_devices,
        &scenario.layer1_edges,
        LoweringMode::Full,
        false,
        None,
        None,
        false,
    );
    let base_snapshot = Arc::new(base_snapshot);

    let t_conv = Instant::now();
    let topology = Arc::new(base_snapshot.synthesize());
    let base_dp = Dataplane::from_snapshot_arc_with_topology(
        Arc::clone(&base_snapshot),
        Arc::clone(&topology),
        false,
    );
    let conv_elapsed = t_conv.elapsed();
    let max_conv_ms: u128 = if cfg!(debug_assertions) { 2_500 } else { 250 };
    assert!(
        conv_elapsed.as_millis() <= max_conv_ms,
        "behavioral scenario '{}' convergence took {} ms (budget <= {max_conv_ms} ms)",
        scenario.name,
        conv_elapsed.as_millis()
    );

    verify_snapshot_acl_store(&scenario.name, &base_snapshot);
    verify_dataplane_and_ir_engines(&scenario.name, &base_snapshot, &base_dp);
    for dev in base_snapshot.devices().values() {
        let _ = dev.neutral.validate();
        assert!(
            dev.neutral.semantic_diff(&dev.neutral).is_empty(),
            "self semantic_diff must be empty for '{}'",
            dev.neutral.hostname().unwrap_or_default()
        );
        let json = dev.neutral.to_json(false).expect("serialize NeutralConfig");
        let reparsed = NeutralConfig::from_json(&json).expect("reparse NeutralConfig JSON");
        assert_eq!(reparsed.hostname(), dev.neutral.hostname());
    }
    verify_connectivity_probes(
        &scenario.name,
        &base_snapshot,
        &base_dp,
        &scenario.connectivity_probes,
    );

    // Overlap embedded audit_suite, scenario checks, lazy-FIB parity spot checks, and
    // perturbations in a single thread::scope so heavy perturbations hide check/audit latency.
    let shared_failover: OnceLock<Vec<hier_config_auditors::ResiliencyIssue>> = OnceLock::new();
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(8);
    let check_workers = workers.min(scenario.checks.len().max(1));
    let next_check = std::sync::atomic::AtomicUsize::new(0);

    let lazy_dp = base_dp.with_lazy_fibs();
    let lazy_failover: OnceLock<Vec<hier_config_auditors::ResiliencyIssue>> = OnceLock::new();
    let lazy_label = format!("{}[lazy]", scenario.name);
    let lazy_checks: Vec<_> = scenario
        .checks
        .iter()
        .step_by(5)
        .filter(|check| !is_self_contained_check(&check.question))
        .collect();
    let next_lazy = std::sync::atomic::AtomicUsize::new(0);

    let cache = BaseDeviceCache {
        base_devices: &base_devices,
        neutrals: &base_neutrals,
        base_require_identical_emit: false,
    };
    let run_pert = |pert: &ScenarioPerturbation| {
        let (pert_devices, pert_edges) =
            apply_perturbation(&scenario.name, &base_devices, &scenario.layer1_edges, pert);
        let pert_label = format!("{}::{}", scenario.name, pert.id);
        let (pert_snap, _, _) = build_snapshot_with_cache(
            &pert_label,
            &scenario,
            &pert_devices,
            &pert_edges,
            LoweringMode::Full,
            false,
            Some(&cache),
            None,
            false,
        );
        let pert_snap = Arc::new(pert_snap);
        let pert_dp = Dataplane::from_snapshot_lazy(&pert_snap);
        for check in &pert.checks {
            run_check(&pert_label, &pert_snap, &pert_dp, check, true);
        }
        if base_devices.len() <= 8 || base_dp.shares_routing_inputs(&pert_snap) {
            let forked_dp = base_dp.fork_with_snapshot(&pert_snap);
            let fork_label = format!("{pert_label}[fork]");
            for check in &pert.checks {
                run_check(&fork_label, &pert_snap, &forked_dp, check, false);
            }
        }
        let _ = DifferentialRoutesQuestion::new().execute(&pert_dp, &base_dp);
        let _ = CompareFiltersQuestion::new().execute_differential(&base_snapshot, &pert_snap);
        for check in &pert.checks {
            if check.question == "reachability" {
                let _ = DifferentialReachabilityQuestion::new()
                    .with_start_location(parse_start_location(&check.params))
                    .with_headers(parse_header_constraint(&check.params))
                    .execute(&base_dp, &pert_dp)
                    .expect("differential_reachability execute");
            }
        }
    };
    let next_pert = std::sync::atomic::AtomicUsize::new(0);

    let audit_report = std::thread::scope(|s| {
        let audit_handle = s.spawn(|| {
            verify_embedded_audit_suite_with_failover(
                &scenario.name,
                &base_snapshot,
                &base_dp,
                scenario.audit_suite.as_ref(),
                Some(&shared_failover),
            )
        });
        let pert_workers = workers.min(scenario.perturbations.len());
        for _ in 0..pert_workers {
            s.spawn(|| {
                loop {
                    let idx = next_pert.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= scenario.perturbations.len() {
                        break;
                    }
                    run_pert(&scenario.perturbations[idx]);
                }
            });
        }
        for _ in 0..check_workers {
            s.spawn(|| {
                loop {
                    let idx = next_check.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= scenario.checks.len() {
                        break;
                    }
                    let check = &scenario.checks[idx];
                    let check_label = check.id.as_deref().map_or_else(
                        || scenario.name.clone(),
                        |id| format!("{}[{id}]", scenario.name),
                    );
                    run_check_with_failover(
                        &check_label,
                        &base_snapshot,
                        &base_dp,
                        check,
                        true,
                        Some(&shared_failover),
                    );
                }
                loop {
                    let idx = next_lazy.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= lazy_checks.len() {
                        break;
                    }
                    run_check_with_failover(
                        &lazy_label,
                        &base_snapshot,
                        &lazy_dp,
                        lazy_checks[idx],
                        false,
                        Some(&lazy_failover),
                    );
                }
            });
        }
        audit_handle.join().expect("audit suite thread")
    });
    drop(lazy_dp);

    if scenario.name == "tri_domain_reference_network" {
        const CANONICAL_PILLARS: [&str; 7] = [
            "routing",
            "reachability",
            "security",
            "resiliency",
            "fabric_overlay",
            "cloud_wan",
            "hygiene",
        ];
        const PERSONA_TAGS: [&str; 3] = ["enterprise", "service_provider", "hyperscaler"];
        const TECHNICAL_TAGS: [&str; 18] = [
            "bgp_peering",
            "route_leak_rpki",
            "igp_convergence",
            "route_policy",
            "zero_trust",
            "firewall_acl_nat",
            "copp_hardening",
            "spof_blast_radius",
            "ha_mlag_fhrp",
            "bfd_recovery_slo",
            "clos_ecmp",
            "evpn_vxlan",
            "mpls_sr_srv6",
            "mtu_pmtud",
            "multicast_mvpn",
            "multi_cloud",
            "sdwan_wan",
            "config_epistemic",
        ];

        assert!(
            base_snapshot.devices().len() <= 40,
            "tri_domain_reference_network exceeded <= 40 node budget: got {} nodes",
            base_snapshot.devices().len()
        );
        let audit_assertion_count = audit_report.as_ref().map_or(0, |r| r.findings.len());
        let pert_check_count: usize = scenario.perturbations.iter().map(|p| p.checks.len()).sum();
        let total_assertions = scenario.checks.len()
            + audit_assertion_count
            + pert_check_count
            + scenario.connectivity_probes.len();
        assert!(
            total_assertions >= 355 && scenario.checks.len() >= 340,
            "tri_domain_reference_network must carry >= 340 independent named checks and >= 355 total assertions (got {} checks, {} total assertions)",
            scenario.checks.len(),
            total_assertions
        );

        let mut seen_pillars = BTreeSet::new();
        let mut seen_tags = BTreeSet::new();
        let validate_taxonomy = |label: &str,
                                 cat: &str,
                                 tags: &[String],
                                 pillars: &mut BTreeSet<String>,
                                 all_tags: &mut BTreeSet<String>| {
            assert!(
                CANONICAL_PILLARS.contains(&cat),
                "tri_domain_reference_network '{label}' has non-canonical category '{cat}'"
            );
            pillars.insert(cat.to_string());
            let has_persona = tags.iter().any(|t| PERSONA_TAGS.contains(&t.as_str()));
            let has_tech = tags.iter().any(|t| TECHNICAL_TAGS.contains(&t.as_str()));
            assert!(
                has_persona && has_tech,
                "tri_domain_reference_network '{label}' must combine >=1 persona tag and >=1 technical tag, got {tags:?}"
            );
            for tag in tags {
                assert!(
                    PERSONA_TAGS.contains(&tag.as_str()) || TECHNICAL_TAGS.contains(&tag.as_str()),
                    "tri_domain_reference_network '{label}' has non-canonical tag '{tag}'"
                );
                all_tags.insert(tag.clone());
            }
        };

        for check in &scenario.checks {
            let id = check.id.as_deref().unwrap_or("?");
            let cat = check.category.as_deref().unwrap_or("");
            validate_taxonomy(id, cat, &check.tags, &mut seen_pillars, &mut seen_tags);
        }
        if let Some(ref rep) = audit_report {
            for finding in &rep.findings {
                validate_taxonomy(
                    &finding.name,
                    &finding.category,
                    &finding.tags,
                    &mut seen_pillars,
                    &mut seen_tags,
                );
            }
        }
        assert_eq!(
            seen_pillars.len(),
            CANONICAL_PILLARS.len(),
            "all 7 canonical pillars must be populated in tri_domain_reference_network"
        );
        assert_eq!(
            seen_tags.len(),
            PERSONA_TAGS.len() + TECHNICAL_TAGS.len(),
            "all 21 canonical persona + technical tags must be populated in tri_domain_reference_network"
        );
    }
}

#[test]
fn run_all_behavioral_neutral_scenarios() {
    let dir = behavioral_scenarios_dir();
    assert!(
        dir.is_dir(),
        "expected behavioral scenarios directory at {}",
        dir.display()
    );
    let mut files = Vec::new();
    collect_scenario_files(&dir, &mut files);
    files.sort();
    assert!(
        !files.is_empty(),
        "expected at least one behavioral scenario under {}",
        dir.display()
    );
    // Sort largest scenario file first (LPT) so heavy scenarios like
    // `tri_domain_reference_network.json` start immediately on worker 0.
    files.sort_by(|a, b| {
        let len_a = fs::metadata(a).map_or(0, |m| m.len());
        let len_b = fs::metadata(b).map_or(0, |m| m.len());
        len_b.cmp(&len_a).then_with(|| a.cmp(b))
    });
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(8)
        .min(files.len());
    if workers <= 1 {
        for path in &files {
            execute_single_behavioral_scenario(path);
        }
        return;
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if idx >= files.len() {
                        break;
                    }
                    execute_single_behavioral_scenario(&files[idx]);
                }
            });
        }
    });
}

/// Property test asserting 1-to-1 symbolic BDD <-> concrete `TracerouteEngine`
/// equivalence across IPv4, IPv6, SNAT/DNAT, Stateful NAT64, 3-label MPLS L3VPN,
/// PBR, and Stateful Zone Firewalls (forward + symmetric stateful return).
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn symbolic_bdd_concrete_traceroute_equivalence_property_test() {
    use hier_config_ir::{
        NatDirection, NatKind, NatRule, NeutralInterface, SecurityZone, StaticRoute,
        StaticRouteNextHop, ZonePolicyRule,
    };
    let hs_v4 = |s: &str| {
        let p: Ipv4Prefix = s.parse().expect("valid v4 prefix");
        HsIpv4Prefix::new(p.addr(), p.prefix_len()).expect("hs v4")
    };
    let hs_v6 = |s: &str| {
        let p: Ipv6Prefix = s.parse().expect("valid v6 prefix");
        HsIpv6Prefix::new(p.addr(), p.prefix_len()).expect("hs v6")
    };

    let ref_path = behavioral_scenarios_dir().join("tri_domain_reference_network.json");
    let raw = fs::read_to_string(&ref_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", ref_path.display()));
    let scenario: DeclarativeScenario =
        serde_json::from_str(&raw).expect("parse tri_domain_reference_network.json");
    let resolved = resolve_device_configs(&ref_path, &scenario);
    let snapshot = build_snapshot_from_resolved(
        &scenario.name,
        &scenario,
        &resolved,
        &scenario.layer1_edges,
        LoweringMode::Full,
        false,
    );
    let dp = Dataplane::from_snapshot(&snapshot);
    let sym_engine = SymbolicReachabilityEngine::new(&dp);
    let tracer = TracerouteEngine::new(&dp);

    // 1. Exhaustive witness equivalence across diverse IPv4, IPv6, NAT64, MPLS L3VPN, EVPN & Cloud cohorts.
    let probe_cohorts: Vec<(StartLocation, HeaderConstraint)> = vec![
        // Enterprise Campus IPv4 & IPv6 -> 2-Epoch DMVPN Branch over Tunnel0
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            HeaderConstraint::ipv4().with_dst_ipv4(hs_v4("10.11.10.0/24")),
        ),
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            HeaderConstraint::ipv6().with_dst_ipv6(hs_v6("2001:db8:11:10::/64")),
        ),
        // Enterprise Campus -> Zero-Trust Firewall -> DMZ & PCI-CDE (IPv4 + IPv6)
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            HeaderConstraint::ipv4().with_dst_ipv4(hs_v4("10.10.50.0/24")),
        ),
        (
            StartLocation::node_vrf("ent-dist-1", "GUEST"),
            HeaderConstraint::any(),
        ),
        // Enterprise Campus -> DNAT44 & NAT66 VIPs on Zero-Trust Firewall
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            HeaderConstraint::ipv4().with_dst_ipv4(hs_v4("198.51.100.50/32")),
        ),
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            HeaderConstraint::ipv6().with_dst_ipv6(hs_v6("2001:db8:100::50/128")),
        ),
        // Hyperscaler Clos EVPN VTEP -> Multi-Cloud AWS / Azure / GCP
        (
            StartLocation::node_vrf("dc-cloud-edge-1", "default"),
            HeaderConstraint::ipv4().with_dst_ipv4(hs_v4("10.100.0.0/16")),
        ),
        (
            StartLocation::node_vrf("dc-cloud-edge-1", "default"),
            HeaderConstraint::ipv4().with_dst_ipv4(hs_v4("10.200.0.0/16")),
        ),
        (
            StartLocation::node_vrf("dc-cloud-edge-1", "default"),
            HeaderConstraint::ipv4().with_dst_ipv4(hs_v4("10.210.0.0/16")),
        ),
    ];

    let mut verified_witness_classes = 0usize;
    for (start, headers) in &probe_cohorts {
        let mut arena = BddArena::new();
        let constraint = headers
            .encode(&mut arena)
            .expect("encode header constraint");
        let cubes = hier_config_symbolic::summarize_header_space(&arena, constraint, 8);
        assert!(
            !cubes.is_empty(),
            "expected non-empty HeaderCubeSummary for cohort {start:?}"
        );
        let sym_res = sym_engine
            .reachability(&mut arena, start, constraint)
            .expect("symbolic reachability");
        for (disp, witness) in sym_res.witnesses(&arena) {
            let concrete_traces = tracer.trace(start, witness);
            assert!(
                concrete_traces.iter().any(|t| t.disposition == disp),
                "BDD <-> Traceroute mismatch from {start:?}: symbolic {disp:?} for {witness:?}, concrete={:?}",
                concrete_traces
                    .iter()
                    .map(|t| t.disposition)
                    .collect::<Vec<_>>()
            );
            verified_witness_classes += 1;
        }
    }
    assert!(
        verified_witness_classes >= 8,
        "expected >= 8 distinct BDD witness equivalence classes, got {verified_witness_classes}"
    );

    // 2. Deterministic concrete 5-tuple sweep -> encode exact packet as singleton BDD -> assert 1-to-1 disposition set!
    let sample_flows = [
        // IPv4 & IPv6 2-Epoch DMVPN Tunnel0 CORP
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            Flow {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 2)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 11, 10, 1)),
                ip_protocol: 6,
                src_port: 51234,
                dst_port: 443,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        ),
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            Flow {
                src_ip: "2001:db8:10:10::2".parse().expect("src6"),
                dst_ip: "2001:db8:11:10::1".parse().expect("dst6"),
                ip_protocol: 6,
                src_port: 52345,
                dst_port: 443,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        ),
        // IPv4 DNAT VIP & IPv6 NAT66 VIP translation
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            Flow {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 10, 2)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
                ip_protocol: 6,
                src_port: 53000,
                dst_port: 443,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        ),
        (
            StartLocation::node_vrf("ent-dist-1", "CORP"),
            Flow {
                src_ip: "2001:db8:10:10::2".parse().expect("src6"),
                dst_ip: "2001:db8:100::50".parse().expect("dst66"),
                ip_protocol: 6,
                src_port: 53001,
                dst_port: 443,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        ),
        // Guest -> PCI-CDE blocked (Zero-Trust isolation)
        (
            StartLocation::node_vrf("ent-dist-1", "GUEST"),
            Flow {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 40, 2)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 50, 10)),
                ip_protocol: 6,
                src_port: 54000,
                dst_port: 443,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        ),
    ];

    for (start, flow) in sample_flows {
        let concrete_disps: BTreeSet<FlowDisposition> = tracer
            .trace(&start, flow)
            .into_iter()
            .map(|t| t.disposition)
            .collect();
        let mut h = match (flow.src_ip, flow.dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => HeaderConstraint::ipv4()
                .with_src_ipv4(HsIpv4Prefix::new(s, 32).expect("s32"))
                .with_dst_ipv4(HsIpv4Prefix::new(d, 32).expect("d32")),
            (IpAddr::V6(s), IpAddr::V6(d)) => HeaderConstraint::ipv6()
                .with_src_ipv6(HsIpv6Prefix::new(s, 128).expect("s128"))
                .with_dst_ipv6(HsIpv6Prefix::new(d, 128).expect("d128")),
            _ => unreachable!(),
        };
        h = h
            .with_ip_protocol(flow.ip_protocol)
            .with_src_port(HsPortRange::single(flow.src_port))
            .with_dst_port(HsPortRange::single(flow.dst_port))
            .with_tcp_flags(TcpFlagsMatch::new(0x3F, flow.tcp_flags.bits()));
        let mut arena = BddArena::new();
        let singleton = h.encode(&mut arena).expect("singleton bdd");
        let sym_res = sym_engine
            .reachability(&mut arena, &start, singleton)
            .expect("singleton symbolic reachability");
        let sym_disps: BTreeSet<FlowDisposition> = sym_res.witnesses(&arena).into_keys().collect();
        assert_eq!(
            sym_disps, concrete_disps,
            "1-to-1 singleton BDD <-> Traceroute disposition set mismatch for {flow:?} from {start:?}"
        );
    }

    // 3. Stateful Firewall Forward + Symmetric Return Parity (`BidirectionalReachability` <-> `BidirectionalTraceroute`).
    let mut fw = NeutralConfig::new().with_hostname("prop-fw");
    fw.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.1.0.1/24".parse().expect("v4")),
    );
    fw.interfaces.insert(
        "eth1".into(),
        NeutralInterface::new("eth1").with_ipv4_address("10.2.0.1/24".parse().expect("v4")),
    );
    fw.security_mut().security_zones.insert(
        "trust".into(),
        SecurityZone::new("trust").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "untrust".into(),
        SecurityZone::new("untrust").with_interface("eth1"),
    );
    fw.security_mut().zone_policies.extend([
        Arc::new(
            ZonePolicyRule::new("allow-https-out", AclAction::Permit)
                .with_src_zone("trust")
                .with_dst_zone("untrust")
                .with_ip_protocol(IpProtocol::Tcp)
                .with_dst_port(PortRange::single(443)),
        ),
        Arc::new(
            ZonePolicyRule::new("deny-untrust-in", AclAction::Deny)
                .with_src_zone("untrust")
                .with_dst_zone("trust"),
        ),
    ]);
    fw.security_mut().nat_rules.push(NatRule {
        name: "snat-out".into(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some("10.1.0.0/24".parse().expect("pfx")),
        translated_prefix: Some("198.51.100.0/24".parse().expect("pfx")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("eth1".into()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    let mut srv = NeutralConfig::new().with_hostname("prop-srv");
    srv.interfaces.insert(
        "eth0".into(),
        NeutralInterface::new("eth0").with_ipv4_address("10.2.0.2/24".parse().expect("v4")),
    );
    srv.routing.static_routes.push(StaticRoute::new(
        "198.51.100.0/24".parse().expect("pfx"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        },
    ));
    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("prop-client", "eth0"),
        NodeInterface::new("prop-fw", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("prop-fw", "eth1"),
        NodeInterface::new("prop-srv", "eth0"),
    ));
    let fw_snap = NetworkSnapshot::new()
        .with_device("prop-fw", NeutralDeviceConfig::from_model(fw))
        .with_device("prop-srv", NeutralDeviceConfig::from_model(srv))
        .with_host(
            HostEndpoint::new("prop-client", "eth0")
                .with_ipv4("10.1.0.10/24".parse().expect("v4"))
                .with_gateway_ipv4(Ipv4Addr::new(10, 1, 0, 1)),
        )
        .with_layer1(l1);
    let fw_dp = Dataplane::from_snapshot(&fw_snap);
    let start_client = StartLocation::node_vrf("prop-client", "default");
    let https_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)),
        ip_protocol: 6,
        src_port: 55000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    assert!(
        assert_stateful_bidirectional_reachability(&fw_dp, &start_client, https_flow).passed,
        "stateful forward + SNAT reverse return must succeed on TCP/443"
    );
    let ssh_flow = Flow {
        dst_port: 22,
        ..https_flow
    };
    assert!(
        !assert_stateful_bidirectional_reachability(&fw_dp, &start_client, ssh_flow).passed,
        "blocked TCP/22 must fail stateful bidirectional reachability"
    );
    let bidir_sym = BidirectionalReachabilityQuestion::new()
        .with_start_location(start_client)
        .with_headers(
            HeaderConstraint::ipv4()
                .with_src_ipv4(hs_v4("10.1.0.0/24"))
                .with_dst_ipv4(hs_v4("10.2.0.2/32"))
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&fw_dp)
        .expect("bidirectional symbolic reachability");
    assert!(bidir_sym.iter().any(|r| {
        r.get("Bidirectional_Success")
            .and_then(AnswerValue::as_bool)
            == Some(true)
    }));
}

/// 500-device multi-tier (`400 leaf -> 60 dist -> 20 core -> 10 wan -> 10 remote-branch`)
/// demand-driven transit-cone hydration + lazy dataplane convergence test (`< 500 ms`).
#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn lazy_snapshot_500_device_transit_cone_under_500ms() {
    use hier_config_ir::{
        BgpNeighbor, BgpProcess, NeutralInterface, OspfNetwork, OspfProcess,
        OspfRedistributePolicy, OspfRedistributeSource,
    };
    // Build lightweight per-device `NeutralConfig` catalog for 500 devices across 20 pods:
    // - 20 core routers (`core-00..core-19`) in OSPF backbone + eBGP to WAN
    // - 60 aggregation switches (`agg-00..agg-59`, 3 per pod)
    // - 400 access/leaf switches (`leaf-000..leaf-399`, 20 per pod)
    // - 10 WAN / security edge routers (`wan-00..wan-09`)
    // - 10 remote branches (`branch-00..branch-09`) connected over WAN BGP
    let mut catalog: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
    let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut link_edges: Vec<Layer1Edge> = Vec::new();

    let mut link = |a: &str, if_a: &str, b: &str, if_b: &str| {
        adjacency
            .entry(a.to_string())
            .or_default()
            .insert(b.to_string());
        adjacency
            .entry(b.to_string())
            .or_default()
            .insert(a.to_string());
        link_edges.push(Layer1Edge::new(
            NodeInterface::new(a, if_a),
            NodeInterface::new(b, if_b),
        ));
    };

    for c in 0..20u8 {
        let cname = format!("core-{c:02}");
        let mut cfg = NeutralConfig::new().with_hostname(&cname);
        cfg.interfaces.insert(
            "Loopback0".into(),
            NeutralInterface::new("Loopback0")
                .with_ipv4_address(format!("10.255.0.{}/32", c + 1).parse().expect("lo")),
        );
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 255, 0, c + 1));
        ospf.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("pfx"),
            area: 0,
        });
        if c > 0 {
            let prev = c - 1;
            let base = u16::from(prev) * 4;
            cfg.interfaces.insert(
                "Ethernet0".into(),
                NeutralInterface::new("Ethernet0")
                    .with_ipv4_address(format!("10.240.0.{}/30", base + 2).parse().expect("p2p")),
            );
        }
        if c + 1 < 20 {
            let base = u16::from(c) * 4;
            let prev_cname = format!("core-{:02}", c + 1);
            cfg.interfaces.insert(
                "Ethernet1".into(),
                NeutralInterface::new("Ethernet1")
                    .with_ipv4_address(format!("10.240.0.{}/30", base + 1).parse().expect("p2p")),
            );
            link(&cname, "Ethernet1", &prev_cname, "Ethernet0");
        }
        for d_off in 0..3u8 {
            let d_idx = c * 3 + d_off;
            let dname = format!("agg-{d_idx:02}");
            let if_c = format!("Ethernet{}", 10 + d_off);
            cfg.interfaces.insert(
                if_c.clone(),
                NeutralInterface::new(&if_c)
                    .with_ipv4_address(format!("10.241.{d_idx}.1/30").parse().expect("p2p")),
            );
            link(&cname, &if_c, &dname, "Ethernet0");
        }
        if c < 10 {
            let wname = format!("wan-{c:02}");
            cfg.interfaces.insert(
                "Ethernet20".into(),
                NeutralInterface::new("Ethernet20")
                    .with_ipv4_address(format!("10.242.{c}.1/30").parse().expect("p2p")),
            );
            link(&cname, "Ethernet20", &wname, "Ethernet0");
        }
        cfg.routing.ospf_processes.push(ospf);
        catalog.insert(cname, NeutralDeviceConfig::from_model(cfg));
    }

    for d_idx in 0..60u8 {
        let pod = d_idx / 3;
        let d_off = d_idx % 3;
        let dname = format!("agg-{d_idx:02}");
        let mut cfg = NeutralConfig::new().with_hostname(&dname);
        cfg.interfaces.insert(
            "Ethernet0".into(),
            NeutralInterface::new("Ethernet0")
                .with_ipv4_address(format!("10.241.{d_idx}.2/30").parse().expect("p2p")),
        );
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 255, 1, d_idx + 1));
        ospf.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("pfx"),
            area: 0,
        });
        let leaves_in_dist: u16 = if d_off < 2 { 7 } else { 6 };
        let leaf_start = u16::from(pod) * 20
            + if d_off == 0 {
                0
            } else if d_off == 1 {
                7
            } else {
                14
            };
        for l_rel in 0..leaves_in_dist {
            let l_idx = leaf_start + l_rel;
            let lname = format!("leaf-{l_idx:03}");
            let if_d = format!("Ethernet{}", 1 + l_rel);
            let hi = (l_idx >> 8) as u8;
            let lo = (l_idx & 0xFF) as u8;
            cfg.interfaces.insert(
                if_d.clone(),
                NeutralInterface::new(&if_d)
                    .with_ipv4_address(format!("10.{}.{lo}.1/30", 100 + hi).parse().expect("p2p")),
            );
            link(&dname, &if_d, &lname, "Ethernet0");
        }
        cfg.routing.ospf_processes.push(ospf);
        catalog.insert(dname, NeutralDeviceConfig::from_model(cfg));
    }

    for l_idx in 0..400u16 {
        let lname = format!("leaf-{l_idx:03}");
        let hi = (l_idx >> 8) as u8;
        let lo = (l_idx & 0xFF) as u8;
        let mut cfg = NeutralConfig::new().with_hostname(&lname);
        cfg.interfaces.insert(
            "Ethernet0".into(),
            NeutralInterface::new("Ethernet0")
                .with_ipv4_address(format!("10.{}.{lo}.2/30", 100 + hi).parse().expect("p2p")),
        );
        cfg.interfaces.insert(
            "Vlan10".into(),
            NeutralInterface::new("Vlan10")
                .with_ipv4_address(format!("10.{}.{lo}.1/24", 10 + hi).parse().expect("svi")),
        );
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 254, hi, lo.wrapping_add(1)));
        ospf.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("pfx"),
            area: 0,
        });
        cfg.routing.ospf_processes.push(ospf);
        catalog.insert(lname, NeutralDeviceConfig::from_model(cfg));
    }

    for w in 0..10u8 {
        let wname = format!("wan-{w:02}");
        let bname = format!("branch-{w:02}");
        let mut wcfg = NeutralConfig::new().with_hostname(&wname);
        wcfg.interfaces.insert(
            "Ethernet0".into(),
            NeutralInterface::new("Ethernet0")
                .with_ipv4_address(format!("10.242.{w}.2/30").parse().expect("p2p")),
        );
        wcfg.interfaces.insert(
            "Ethernet1".into(),
            NeutralInterface::new("Ethernet1")
                .with_ipv4_address(format!("172.16.{w}.1/30").parse().expect("wan")),
        );
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 255, 2, w + 1));
        ospf.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("pfx"),
            area: 0,
        });
        ospf.advanced_mut().redistribute_policies.insert(
            OspfRedistributeSource::Bgp,
            OspfRedistributePolicy {
                enabled: true,
                ..OspfRedistributePolicy::default()
            },
        );
        wcfg.routing.ospf_processes.push(ospf);
        let mut wbgp = BgpProcess::new(65000);
        wbgp.router_id = Some(Ipv4Addr::new(10, 255, 2, w + 1));
        wbgp.redistribute_ospf = true;
        let peer_ip = IpAddr::V4(Ipv4Addr::new(172, 16, w, 2));
        let mut wnbr = BgpNeighbor::new(peer_ip);
        wnbr.remote_as = Some(65100 + u32::from(w));
        wbgp.neighbors.insert(peer_ip, wnbr);
        wcfg.routing.bgp_processes.push(wbgp);
        catalog.insert(wname.clone(), NeutralDeviceConfig::from_model(wcfg));

        let mut bcfg = NeutralConfig::new().with_hostname(&bname);
        bcfg.interfaces.insert(
            "Ethernet0".into(),
            NeutralInterface::new("Ethernet0")
                .with_ipv4_address(format!("172.16.{w}.2/30").parse().expect("wan")),
        );
        bcfg.interfaces.insert(
            "Vlan100".into(),
            NeutralInterface::new("Vlan100")
                .with_ipv4_address(format!("192.168.{w}.1/24").parse().expect("lan")),
        );
        let mut bbgp = BgpProcess::new(65100 + u32::from(w));
        bbgp.router_id = Some(Ipv4Addr::new(192, 168, w, 1));
        bbgp.networks
            .push(format!("192.168.{w}.0/24").parse().expect("net"));
        let hub_ip = IpAddr::V4(Ipv4Addr::new(172, 16, w, 1));
        let mut bnbr = BgpNeighbor::new(hub_ip);
        bnbr.remote_as = Some(65000);
        bbgp.neighbors.insert(hub_ip, bnbr);
        bcfg.routing.bgp_processes.push(bbgp);
        catalog.insert(bname.clone(), NeutralDeviceConfig::from_model(bcfg));
        link(&wname, "Ethernet1", &bname, "Ethernet0");
    }

    assert_eq!(
        catalog.len(),
        500,
        "expected exact 500-device fleet catalog"
    );

    // Demand-driven transit-cone extraction between `leaf-000` (Pod 0) and `branch-05` (Pod 5 WAN):
    // BFS shortest transit corridor + immediate core/dist/wan transit closure (skipping 398 unrelated access leaves).
    let t0 = Instant::now();
    let src_node = "leaf-000";
    let dst_node = "branch-05";
    let is_transit_role = |name: &str| {
        name.starts_with("core-") || name.starts_with("agg-") || name.starts_with("wan-")
    };
    let mut cone_nodes: BTreeSet<String> = BTreeSet::from([src_node.into(), dst_node.into()]);
    let mut queue: VecDeque<String> = VecDeque::from([src_node.into(), dst_node.into()]);
    // Expand from endpoints into transit core/wan backbone (excluding unrelated leaf/branch stub endpoints).
    while let Some(curr) = queue.pop_front() {
        if let Some(nbrs) = adjacency.get(&curr) {
            for nbr in nbrs {
                if (is_transit_role(nbr) && !nbr.starts_with("agg-")
                    || nbr == "agg-00"
                    || nbr == "agg-15")
                    && cone_nodes.insert(nbr.clone())
                {
                    queue.push_back(nbr.clone());
                }
            }
        }
    }
    assert!(
        cone_nodes.len() >= 15 && cone_nodes.len() <= 45,
        "transit cone should hydrate compact transit closure (~32 nodes), got {}",
        cone_nodes.len()
    );

    let mut cone_snap = NetworkSnapshot::new();
    for name in &cone_nodes {
        let dev = catalog.get(name).expect("device in catalog").clone();
        cone_snap = cone_snap.with_device(name, dev);
    }
    let mut cone_l1 = Layer1Topology::new();
    for e in &link_edges {
        if cone_nodes.contains(&e.node1.node) && cone_nodes.contains(&e.node2.node) {
            cone_l1.add_edge(e.clone());
        }
    }
    cone_snap = cone_snap.with_layer1(cone_l1);

    let dp = Dataplane::from_snapshot_lazy(&cone_snap);
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 5, 1)),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf(src_node, "default"), flow);
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "leaf-000 -> branch-05 (192.168.5.1) must succeed across hydrated transit cone; traces={traces:?}"
    );
    let branch_pfx: Ipv4Prefix = "192.168.5.0/24".parse().expect("branch5");
    let table = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf(src_node, "default"))
        .with_headers(HeaderConstraint::ipv4().with_dst_ipv4(
            HsIpv4Prefix::new(branch_pfx.addr(), branch_pfx.prefix_len()).expect("hs"),
        ))
        .execute(&dp)
        .expect("symbolic reachability on transit cone");
    assert!(!table.is_empty());

    // Unconstrained `* -> *` reachability exercises Layer 2 Factored DEC x Policy-AP engine.
    let uncon_table = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf(src_node, "default"))
        .execute(&dp)
        .expect("unconstrained factored reachability on transit cone");
    assert!(!uncon_table.is_empty());

    let elapsed = t0.elapsed();
    let max_ms: u128 = if cfg!(debug_assertions) { 3_000 } else { 500 };
    assert!(
        elapsed.as_millis() <= max_ms,
        "500-device demand-driven transit-cone hydration + convergence took {} ms (budget <= {max_ms} ms)",
        elapsed.as_millis()
    );

    // Pure NeutralDeviceConfig -> LazySnapshot & unified Network/StagedNetwork API verification (zero CLI).
    let mut cone_l1_net = Layer1Topology::new();
    for e in &link_edges {
        if cone_nodes.contains(&e.node1.node) && cone_nodes.contains(&e.node2.node) {
            cone_l1_net.add_edge(e.clone());
        }
    }
    let base_net =
        hier_config_questions::Network::from_configs(std::iter::empty::<(String, String)>())
            .with_layer1(cone_l1_net);
    let net = base_net
        .stage_neutral(cone_nodes.iter().map(|n| (n.clone(), catalog[n].clone())))
        .expect("stage_neutral pure NeutralDeviceConfig fleet");
    assert_eq!(net.device_names().len(), cone_nodes.len());
    let pkt = hier_config_questions::Packet::tcp("10.10.0.1", "192.168.5.1", 443).expect("pkt");
    let trace_res = net.trace(src_node, pkt).expect("trace");
    trace_res.ensure_accepted().expect("accepted");
    let ppath = net.policy_path(src_node, pkt).expect("policy_path");
    assert!(
        !ppath.forward_paths.is_empty(),
        "expected >= 1 forward policy path"
    );
    assert!(
        !net.routing()
            .ospf_sessions("core-*")
            .expect("ospf")
            .is_empty()
    );
    assert!(
        !net.routing()
            .bgp_sessions("wan-05")
            .expect("bgp")
            .is_empty()
    );
    assert!(
        !net.device(src_node)
            .interfaces()
            .expect("ifaces")
            .is_empty()
    );
    let restaged = net
        .stage_neutral([(src_node.to_string(), catalog[src_node].clone())])
        .expect("restage_neutral");
    let diff = restaged
        .diff_reachability(
            hier_config_questions::Traffic::tcp()
                .dst("192.168.5.0/24")
                .expect("valid dst")
                .dport(443),
        )
        .expect("diff_reachability on staged pure NeutralConfig");
    assert_eq!(diff.changed_flow_count, 0);
}

#[path = "behavioral_mods/citations_cov.rs"]
mod citations_cov;
#[path = "behavioral_mods/cp_conv/mod.rs"]
mod cp_conv;
#[path = "behavioral_mods/crypto_posture_cov.rs"]
mod crypto_posture_cov;
#[path = "behavioral_mods/finish_dp/mod.rs"]
mod finish_dp;
#[path = "behavioral_mods/finish_q/mod.rs"]
mod finish_q;
#[path = "behavioral_mods/ir_topo_cloud.rs"]
mod ir_topo_cloud;
#[path = "behavioral_mods/questions_api/mod.rs"]
mod questions_api;
#[path = "behavioral_mods/residual_bundle_cov.rs"]
mod residual_bundle_cov;
#[path = "behavioral_mods/sym_bdd_ms.rs"]
mod sym_bdd_ms;
#[path = "behavioral_mods/topology_gaps_cov.rs"]
mod topology_gaps_cov;
#[path = "behavioral_mods/trace_sec_mcast/mod.rs"]
mod trace_sec_mcast;
