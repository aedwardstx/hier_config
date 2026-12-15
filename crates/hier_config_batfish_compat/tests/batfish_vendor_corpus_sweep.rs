//! Wave 5: Automated upstream Batfish real-vendor corpus regression,
//! bidirectional reversibility, and Unknowns Ledger sweep across all 15
//! upstream vendor `testconfigs/` directories.
//!
//! Skips gracefully when `BATFISH_CORPUS_DIR` (or `.cache/batfish-corpus`) is
//! absent or unreadable on disk so offline `cargo test --workspace` stays
//! self-contained.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use hier_config_codecs::{
    lower_tree, parse_a10_slb, parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb,
    parse_f5_tmsh_config, parse_fastpath_config, parse_frr_cumulus_sonic_config,
    parse_nokia_sros_config, parse_palo_alto_config, preprocess_config_text, render_tree,
};
use hier_config_core::{Driver, Platform, parse_tree, reject_structured_format};
use hier_config_ir::{NeutralConfig, NeutralDeviceConfig, RenderMode};
use hier_config_questions::{EpistemicVerdict, ResidualImpact, UnknownsLedger};
use hier_config_topology::NetworkSnapshot;

const SENTINEL_VENDOR_DIR: &str =
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testconfigs";

fn is_readable_corpus_root(root: &Path) -> bool {
    let probe = root.join(SENTINEL_VENDOR_DIR);
    probe.is_dir() && fs::read_dir(&probe).is_ok()
}

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("BATFISH_CORPUS_DIR") {
        let path = PathBuf::from(env_path);
        if is_readable_corpus_root(&path) {
            return Some(path);
        }
    }
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .ok()?;
    let direct = workspace_root.join(".cache/batfish-corpus");
    if is_readable_corpus_root(&direct) {
        return Some(direct);
    }
    let dot_git = workspace_root.join(".git");
    if dot_git.is_file()
        && let Ok(content) = fs::read_to_string(&dot_git)
        && let Some(gitdir) = content.trim().strip_prefix("gitdir:").map(str::trim)
    {
        let gitdir_path = PathBuf::from(gitdir);
        if let Some(main_repo) = gitdir_path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            let candidate = main_repo.join(".cache/batfish-corpus");
            if is_readable_corpus_root(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VendorParserKind {
    TreeCodec(Platform),
    CiscoAsa,
    PaloAlto,
    Frr,
    CumulusNclu,
    F5BigIp,
    A10Acos,
    NokiaSros,
    CheckPointGaia,
    BroadcomFastpath,
}

#[derive(Debug, Clone, Copy)]
struct VendorCorpusSpec {
    name: &'static str,
    rel_dir: &'static str,
    parser: VendorParserKind,
    min_loaded_floor: usize,
}

const VENDOR_CORPUS_SPECS: &[VendorCorpusSpec] = &[
    VendorCorpusSpec {
        name: "Cisco IOS",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testconfigs",
        parser: VendorParserKind::TreeCodec(Platform::CiscoIos),
        min_loaded_floor: 170,
    },
    VendorCorpusSpec {
        name: "Cisco IOS-XR",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/cisco_xr/testconfigs",
        parser: VendorParserKind::TreeCodec(Platform::CiscoXr),
        min_loaded_floor: 80,
    },
    VendorCorpusSpec {
        name: "Cisco ASA",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/cisco_asa/testconfigs",
        parser: VendorParserKind::CiscoAsa,
        min_loaded_floor: 63,
    },
    VendorCorpusSpec {
        name: "Juniper Junos",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testconfigs",
        parser: VendorParserKind::TreeCodec(Platform::JuniperJunos),
        min_loaded_floor: 230,
    },
    VendorCorpusSpec {
        name: "Palo Alto PAN-OS",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/palo_alto/testconfigs",
        parser: VendorParserKind::PaloAlto,
        min_loaded_floor: 164,
    },
    VendorCorpusSpec {
        name: "Fortinet FortiOS",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/fortios/testconfigs",
        parser: VendorParserKind::TreeCodec(Platform::FortinetFortios),
        min_loaded_floor: 56,
    },
    VendorCorpusSpec {
        name: "FRR",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/frr/testconfigs",
        parser: VendorParserKind::Frr,
        min_loaded_floor: 0,
    },
    VendorCorpusSpec {
        name: "Cumulus NCLU",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/cumulus_nclu/testconfigs",
        parser: VendorParserKind::CumulusNclu,
        min_loaded_floor: 27,
    },
    VendorCorpusSpec {
        name: "F5 BIG-IP",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/grammar/f5_bigip_structured/testconfigs",
        parser: VendorParserKind::F5BigIp,
        min_loaded_floor: 43,
    },
    VendorCorpusSpec {
        name: "Arista EOS",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/testconfigs",
        parser: VendorParserKind::TreeCodec(Platform::AristaEos),
        min_loaded_floor: 110,
    },
    VendorCorpusSpec {
        name: "Cisco NX-OS",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/vendor/cisco_nxos/grammar/testconfigs",
        parser: VendorParserKind::TreeCodec(Platform::CiscoNxos),
        min_loaded_floor: 150,
    },
    VendorCorpusSpec {
        name: "A10 ACOS",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/vendor/a10/grammar/testconfigs",
        parser: VendorParserKind::A10Acos,
        min_loaded_floor: 61,
    },
    VendorCorpusSpec {
        name: "Nokia SR OS",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/vendor/sros/grammar/testconfigs",
        parser: VendorParserKind::NokiaSros,
        min_loaded_floor: 33,
    },
    VendorCorpusSpec {
        name: "Check Point Gaia",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/vendor/check_point_gateway/grammar/testconfigs",
        parser: VendorParserKind::CheckPointGaia,
        min_loaded_floor: 26,
    },
    VendorCorpusSpec {
        name: "Broadcom FASTPATH",
        rel_dir: "projects/batfish/src/test/resources/org/batfish/vendor/fastpath/grammar/testconfigs",
        parser: VendorParserKind::BroadcomFastpath,
        min_loaded_floor: 13,
    },
];

const CORE_REVERSIBILITY_SPECS: &[(&str, &str, Platform)] = &[
    (
        "Cisco IOS",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testconfigs",
        Platform::CiscoIos,
    ),
    (
        "Cisco NX-OS",
        "projects/batfish/src/test/resources/org/batfish/vendor/cisco_nxos/grammar/testconfigs",
        Platform::CiscoNxos,
    ),
    (
        "Cisco IOS-XR",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco_xr/testconfigs",
        Platform::CiscoXr,
    ),
    (
        "Arista EOS",
        "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/testconfigs",
        Platform::AristaEos,
    ),
    (
        "Juniper Junos",
        "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testconfigs",
        Platform::JuniperJunos,
    ),
    (
        "Fortinet FortiOS",
        "projects/batfish/src/test/resources/org/batfish/grammar/fortios/testconfigs",
        Platform::FortinetFortios,
    ),
];

fn collect_files_sorted(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let is_hidden = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with('.'));
                if !is_hidden {
                    out.push(path);
                }
            }
        }
    }
    out.sort();
    out
}

enum LowerOutcome {
    Loaded(Box<NeutralDeviceConfig>),
    ParseError,
    LowerError,
}

fn parse_and_lower_vendor(parser: VendorParserKind, raw: &str) -> LowerOutcome {
    match parser {
        VendorParserKind::TreeCodec(platform) => {
            let cleaned = preprocess_config_text(platform, raw);
            if reject_structured_format(&cleaned).is_err() {
                return LowerOutcome::ParseError;
            }
            let driver = (*Driver::cached_for_platform(platform)).clone();
            let Ok(tree) = parse_tree(driver, &cleaned) else {
                return LowerOutcome::ParseError;
            };
            match lower_tree(&tree) {
                Ok(dev) => LowerOutcome::Loaded(Box::new(dev)),
                Err(_) => LowerOutcome::LowerError,
            }
        }
        VendorParserKind::CiscoAsa => LowerOutcome::Loaded(Box::new(
            NeutralDeviceConfig::from_model(parse_cisco_asa_config(raw)),
        )),
        VendorParserKind::PaloAlto => LowerOutcome::Loaded(Box::new(
            NeutralDeviceConfig::from_model(parse_palo_alto_config(raw)),
        )),
        VendorParserKind::Frr | VendorParserKind::CumulusNclu => LowerOutcome::Loaded(Box::new(
            NeutralDeviceConfig::from_model(parse_frr_cumulus_sonic_config(raw)),
        )),
        VendorParserKind::F5BigIp => {
            let mut model = parse_f5_tmsh_config(raw);
            parse_f5_bigip_lb(raw, &mut model);
            LowerOutcome::Loaded(Box::new(NeutralDeviceConfig::from_model(model)))
        }
        VendorParserKind::A10Acos => {
            let mut model = NeutralConfig::default();
            parse_a10_slb(raw, &mut model);
            LowerOutcome::Loaded(Box::new(NeutralDeviceConfig::from_model(model)))
        }
        VendorParserKind::NokiaSros => LowerOutcome::Loaded(Box::new(
            NeutralDeviceConfig::from_model(parse_nokia_sros_config(raw)),
        )),
        VendorParserKind::CheckPointGaia => LowerOutcome::Loaded(Box::new(
            NeutralDeviceConfig::from_model(parse_checkpoint_config(raw)),
        )),
        VendorParserKind::BroadcomFastpath => LowerOutcome::Loaded(Box::new(
            NeutralDeviceConfig::from_model(parse_fastpath_config(raw)),
        )),
    }
}

#[derive(Debug, Default)]
struct VendorSweepStats {
    total: usize,
    loaded: usize,
    parse_errors: usize,
    lower_errors: usize,
    panics: usize,
    total_interfaces: usize,
    total_acls: usize,
    total_bgp: usize,
    total_ospf: usize,
    residual_lines: usize,
}

fn sweep_single_vendor(
    spec: VendorCorpusSpec,
    dir: &Path,
    panic_files: &mut Vec<String>,
) -> VendorSweepStats {
    let files = collect_files_sorted(dir);
    let mut stats = VendorSweepStats {
        total: files.len(),
        ..VendorSweepStats::default()
    };

    for file in &files {
        let Ok(bytes) = fs::read(file) else {
            stats.parse_errors += 1;
            continue;
        };
        let raw = String::from_utf8_lossy(&bytes);
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            parse_and_lower_vendor(spec.parser, &raw)
        }));
        match outcome {
            Ok(LowerOutcome::Loaded(dev)) => {
                stats.loaded += 1;
                stats.total_interfaces += dev.model.interfaces.len();
                stats.total_acls += dev.model.ipv4_acls.len() + dev.model.ipv6_acls.len();
                stats.total_bgp += dev.model.bgp_processes.len();
                stats.total_ospf +=
                    dev.model.ospf_processes.len() + dev.model.ospfv3_processes.len();
                stats.residual_lines += dev.residual.len();
            }
            Ok(LowerOutcome::ParseError) => {
                stats.parse_errors += 1;
            }
            Ok(LowerOutcome::LowerError) => {
                stats.lower_errors += 1;
            }
            Err(_) => {
                stats.panics += 1;
                panic_files.push(format!("{}: {}", spec.name, file.display()));
            }
        }
    }

    stats
}

#[test]
fn vendor_corpus_zero_panic_parse_and_lower_sweep() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping vendor_corpus_zero_panic_parse_and_lower_sweep: BATFISH_CORPUS_DIR not found"
        );
        return;
    };

    let mut grand_total = 0usize;
    let mut grand_loaded = 0usize;
    let mut grand_panics = 0usize;
    let mut panic_files: Vec<String> = Vec::new();

    eprintln!(
        "\n{:<20} | {:>11} | {:>6} | {:>6} | {:>6} | {:>6} | {:>6} | {:>9}",
        "Vendor", "Loaded/Tot", "ParseE", "LowerE", "Ifaces", "ACLs", "BGP", "OSPF/Res"
    );
    eprintln!("{}", "-".repeat(92));

    for &spec in VENDOR_CORPUS_SPECS {
        let dir = corpus.join(spec.rel_dir);
        if !dir.is_dir() {
            eprintln!(
                "{:<20} | {:>11} | {:>6} | {:>6} | {:>6} | {:>6} | {:>6} | {:>9}",
                spec.name, "0/0 (abs)", 0, 0, 0, 0, 0, "0/0"
            );
            continue;
        }

        let stats = sweep_single_vendor(spec, &dir, &mut panic_files);
        grand_total += stats.total;
        grand_loaded += stats.loaded;
        grand_panics += stats.panics;

        eprintln!(
            "{:<20} | {:>5}/{:<5} | {:>6} | {:>6} | {:>6} | {:>6} | {:>6} | {:>4}/{:<5}",
            spec.name,
            stats.loaded,
            stats.total,
            stats.parse_errors,
            stats.lower_errors,
            stats.total_interfaces,
            stats.total_acls,
            stats.total_bgp,
            stats.total_ospf,
            stats.residual_lines
        );

        assert!(
            stats.loaded >= spec.min_loaded_floor,
            "vendor '{}' loaded {} < floor {}",
            spec.name,
            stats.loaded,
            spec.min_loaded_floor
        );
    }

    eprintln!("{}", "-".repeat(92));
    eprintln!("TOTAL: loaded={grand_loaded}/{grand_total}, panics={grand_panics}");

    assert_eq!(
        grand_panics, 0,
        "expected ZERO panics across all vendor corpus files, got: {panic_files:?}"
    );
    assert!(
        grand_total >= 1_500,
        "expected >= 1,500 vendor corpus files, found {grand_total}"
    );
    assert!(
        grand_loaded >= 1_200,
        "expected >= 1,200 lowered vendor configs, got {grand_loaded}"
    );
}

fn semantic_fields_match(a: &NeutralConfig, b: &NeutralConfig) -> bool {
    a.interfaces == b.interfaces
        && a.ipv4_acls == b.ipv4_acls
        && a.ipv6_acls == b.ipv6_acls
        && a.bgp_processes == b.bgp_processes
        && a.ospf_processes == b.ospf_processes
        && a.static_routes == b.static_routes
        && a.vrfs == b.vrfs
}

#[derive(Debug, Default)]
struct ReversibilityStats {
    lowered: usize,
    render_ok: usize,
    render_err: usize,
    relower_err: usize,
    first_pass_exact: usize,
    idempotent_second_pass: usize,
    panics: usize,
}

fn check_single_file_reversibility(
    dev1: &NeutralDeviceConfig,
    platform: Platform,
) -> Result<(bool, bool), bool> {
    let out1 = render_tree(dev1, platform, RenderMode::Strict).map_err(|_| true)?;
    let dev2 = lower_tree(&out1.tree).map_err(|_| false)?;
    let pass1_eq = semantic_fields_match(&dev1.model, &dev2.model);

    let out2 = render_tree(&dev2, platform, RenderMode::Strict).map_err(|_| true)?;
    let dev3 = lower_tree(&out2.tree).map_err(|_| false)?;
    let idempotent = semantic_fields_match(&dev2.model, &dev3.model);

    Ok((pass1_eq, idempotent))
}

#[test]
fn vendor_corpus_bidirectional_reversibility_sweep() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping vendor_corpus_bidirectional_reversibility_sweep: BATFISH_CORPUS_DIR not found"
        );
        return;
    };

    let mut total_panics = 0usize;
    let mut panic_files: Vec<String> = Vec::new();

    eprintln!(
        "\n{:<18} | {:>7} | {:>8} | {:>7} | {:>7} | {:>8} | {:>11}",
        "Platform", "Lowered", "RenderOk", "RendErr", "ReLoErr", "Pass1==2", "Idemp(2==3)"
    );
    eprintln!("{}", "-".repeat(83));

    for &(name, rel_dir, platform) in CORE_REVERSIBILITY_SPECS {
        let dir = corpus.join(rel_dir);
        if !dir.is_dir() {
            continue;
        }
        let files = collect_files_sorted(&dir);
        let mut stats = ReversibilityStats::default();

        for file in &files {
            let Ok(bytes) = fs::read(file) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&bytes);
            let LowerOutcome::Loaded(dev1) =
                parse_and_lower_vendor(VendorParserKind::TreeCodec(platform), &raw)
            else {
                continue;
            };
            stats.lowered += 1;

            let rt_result = catch_unwind(AssertUnwindSafe(|| {
                check_single_file_reversibility(&dev1, platform)
            }));

            match rt_result {
                Ok(Ok((pass1_eq, idempotent))) => {
                    stats.render_ok += 1;
                    if pass1_eq {
                        stats.first_pass_exact += 1;
                    }
                    if idempotent {
                        stats.idempotent_second_pass += 1;
                    }
                }
                Ok(Err(is_render)) => {
                    if is_render {
                        stats.render_err += 1;
                    } else {
                        stats.relower_err += 1;
                    }
                }
                Err(_) => {
                    stats.panics += 1;
                    total_panics += 1;
                    panic_files.push(format!("{name}: {}", file.display()));
                }
            }
        }

        eprintln!(
            "{:<18} | {:>7} | {:>8} | {:>7} | {:>7} | {:>8} | {:>11}",
            name,
            stats.lowered,
            stats.render_ok,
            stats.render_err,
            stats.relower_err,
            stats.first_pass_exact,
            stats.idempotent_second_pass
        );

        assert_eq!(
            stats.render_err, 0,
            "expected 0 strict render errors for {name}"
        );
        assert_eq!(
            stats.relower_err, 0,
            "expected 0 re-lower errors for {name}"
        );
        assert_eq!(
            stats.idempotent_second_pass, stats.lowered,
            "expected 100% idempotent round-trip stability (pass2 == pass3) for {name}"
        );
        assert!(
            stats.first_pass_exact * 100 >= stats.lowered * 95,
            "expected >= 95% first-pass exact semantic preservation for {name}, got {}/{}",
            stats.first_pass_exact,
            stats.lowered
        );
    }

    assert_eq!(
        total_panics, 0,
        "expected ZERO panics during bidirectional reversibility sweep: {panic_files:?}"
    );
}

#[test]
fn vendor_corpus_unknowns_ledger_summary() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping vendor_corpus_unknowns_ledger_summary: BATFISH_CORPUS_DIR not found");
        return;
    };

    let mut lineage_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut total_devices = 0usize;
    let mut proven_devices = 0usize;
    let mut conditional_devices = 0usize;
    let mut unverifiable_devices = 0usize;
    let mut total_benign = 0usize;
    let mut total_affecting = 0usize;
    let mut total_critical = 0usize;

    for &(name, rel_dir, platform) in CORE_REVERSIBILITY_SPECS {
        let dir = corpus.join(rel_dir);
        if !dir.is_dir() {
            continue;
        }
        let files = collect_files_sorted(&dir);
        let mut vendor_proven = 0usize;
        let mut vendor_conditional = 0usize;
        let mut vendor_unverifiable = 0usize;

        for (idx, file) in files.iter().enumerate() {
            let Ok(bytes) = fs::read(file) else {
                continue;
            };
            let raw = String::from_utf8_lossy(&bytes);
            let LowerOutcome::Loaded(dev) =
                parse_and_lower_vendor(VendorParserKind::TreeCodec(platform), &raw)
            else {
                continue;
            };

            let dev_name = format!("{}_{idx}", platform.as_str());
            let snap = NetworkSnapshot::new().with_device(dev_name, *dev);
            let ledger = UnknownsLedger::for_snapshot(&snap);

            total_devices += 1;
            total_benign += ledger.benign_count;
            total_affecting += ledger.affecting_count;
            total_critical += ledger.critical_count;

            match ledger.verdict {
                EpistemicVerdict::Proven => {
                    proven_devices += 1;
                    vendor_proven += 1;
                }
                EpistemicVerdict::Conditional => {
                    conditional_devices += 1;
                    vendor_conditional += 1;
                }
                EpistemicVerdict::Unverifiable => {
                    unverifiable_devices += 1;
                    vendor_unverifiable += 1;
                }
            }

            for entry in ledger.entries {
                if matches!(
                    entry.impact,
                    ResidualImpact::Affecting | ResidualImpact::Critical
                ) {
                    let head = entry.lineage.first().map_or_default(|s| {
                        s.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
                    });
                    *lineage_counts.entry((entry.platform, head)).or_insert(0) += 1;
                }
            }
        }

        eprintln!(
            "UnknownsLedger [{name:<16}]: proven={vendor_proven}, conditional={vendor_conditional}, unverifiable={vendor_unverifiable}"
        );
    }

    let mut top: Vec<((String, String), usize)> = lineage_counts.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    eprintln!(
        "\nUnknownsLedger TOTAL devices={total_devices}: proven={proven_devices}, conditional={conditional_devices}, unverifiable={unverifiable_devices} | benign={total_benign}, affecting={total_affecting}, critical={total_critical}"
    );
    eprintln!("Top 20 Affecting/Critical Residual Command Heads:");
    for ((plat, head), count) in top.iter().take(20) {
        eprintln!("  {count:>6}x  [{plat}] {head}");
    }

    assert!(
        total_devices >= 800,
        "expected >= 800 lowered devices in UnknownsLedger sweep, got {total_devices}"
    );
    assert!(
        proven_devices >= 140,
        "expected >= 140 Proven devices in UnknownsLedger sweep, got {proven_devices}"
    );
}
