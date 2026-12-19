//! Wave 5: Automated upstream Batfish real-vendor corpus regression,
//! bidirectional reversibility, and Unknowns Ledger sweep across all 15
//! upstream vendor `testconfigs/` directories.
//!
//! Skips gracefully when `BATFISH_CORPUS_DIR` (or `.cache/batfish-corpus`) is
//! absent or unreadable on disk so offline `cargo test --workspace` stays
//! self-contained.

use std::collections::BTreeMap;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use hier_config_codecs::{
    lower_tree, parse_a10_slb, parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb,
    parse_f5_tmsh_config, parse_fastpath_config, parse_frr_cumulus_sonic_config,
    parse_nokia_sros_config, parse_palo_alto_config, preprocess_config_text, render_tree,
};
use hier_config_core::{Driver, Platform, parse_tree, reject_structured_format};
use hier_config_ir::{NeutralConfig, NeutralDeviceConfig, RenderMode};
use hier_config_questions::{EpistemicVerdict, ResidualImpact, UnknownsLedger};
use hier_config_topology::NetworkSnapshot;

use crate::common::find_corpus_with_subdir;

const SENTINEL_VENDOR_DIR: &str =
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testconfigs";

fn find_upstream_batfish_corpus() -> Option<PathBuf> {
    find_corpus_with_subdir(Some(SENTINEL_VENDOR_DIR))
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

macro_rules! gspec {
    ($name:expr, $sub:expr, $parser:expr, $floor:expr) => {
        VendorCorpusSpec {
            name: $name,
            rel_dir: concat!(
                "projects/batfish/src/test/resources/org/batfish/grammar/",
                $sub,
                "/testconfigs"
            ),
            parser: $parser,
            min_loaded_floor: $floor,
        }
    };
}

macro_rules! vspec {
    ($name:expr, $sub:expr, $parser:expr, $floor:expr) => {
        VendorCorpusSpec {
            name: $name,
            rel_dir: concat!(
                "projects/batfish/src/test/resources/org/batfish/vendor/",
                $sub,
                "/grammar/testconfigs"
            ),
            parser: $parser,
            min_loaded_floor: $floor,
        }
    };
}

use Platform as P;
use VendorParserKind as K;

const VENDOR_CORPUS_SPECS: &[VendorCorpusSpec] = &[
    gspec!("Cisco IOS", "cisco", K::TreeCodec(P::CiscoIos), 170),
    gspec!("Cisco IOS-XR", "cisco_xr", K::TreeCodec(P::CiscoXr), 80),
    gspec!("Cisco ASA", "cisco_asa", K::CiscoAsa, 63),
    gspec!(
        "Juniper Junos",
        "juniper",
        K::TreeCodec(P::JuniperJunos),
        230
    ),
    gspec!("Palo Alto PAN-OS", "palo_alto", K::PaloAlto, 164),
    gspec!(
        "Fortinet FortiOS",
        "fortios",
        K::TreeCodec(P::FortinetFortios),
        56
    ),
    gspec!("FRR", "frr", K::Frr, 0),
    gspec!("Cumulus NCLU", "cumulus_nclu", K::CumulusNclu, 27),
    gspec!("F5 BIG-IP", "f5_bigip_structured", K::F5BigIp, 43),
    vspec!("Arista EOS", "arista", K::TreeCodec(P::AristaEos), 110),
    vspec!("Cisco NX-OS", "cisco_nxos", K::TreeCodec(P::CiscoNxos), 150),
    vspec!("A10 ACOS", "a10", K::A10Acos, 61),
    vspec!("Nokia SR OS", "sros", K::NokiaSros, 33),
    vspec!(
        "Check Point Gaia",
        "check_point_gateway",
        K::CheckPointGaia,
        26
    ),
    vspec!("Broadcom FASTPATH", "fastpath", K::BroadcomFastpath, 13),
];

fn core_reversibility_specs() -> Vec<(&'static str, &'static str, Platform)> {
    VENDOR_CORPUS_SPECS
        .iter()
        .filter_map(|s| match s.parser {
            VendorParserKind::TreeCodec(p) => Some((s.name, s.rel_dir, p)),
            _ => None,
        })
        .collect()
}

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
    if let VendorParserKind::TreeCodec(platform) = parser {
        let cleaned = preprocess_config_text(platform, raw);
        if reject_structured_format(&cleaned).is_err() {
            return LowerOutcome::ParseError;
        }
        let driver = (*Driver::cached_for_platform(platform)).clone();
        let Ok(tree) = parse_tree(driver, &cleaned) else {
            return LowerOutcome::ParseError;
        };
        return match lower_tree(&tree) {
            Ok(dev) => LowerOutcome::Loaded(Box::new(dev)),
            Err(_) => LowerOutcome::LowerError,
        };
    }
    let model = match parser {
        VendorParserKind::TreeCodec(_) => unreachable!(),
        VendorParserKind::CiscoAsa => parse_cisco_asa_config(raw),
        VendorParserKind::PaloAlto => parse_palo_alto_config(raw),
        VendorParserKind::Frr | VendorParserKind::CumulusNclu => {
            parse_frr_cumulus_sonic_config(raw)
        }
        VendorParserKind::F5BigIp => {
            let mut m = parse_f5_tmsh_config(raw);
            parse_f5_bigip_lb(raw, &mut m);
            m
        }
        VendorParserKind::A10Acos => {
            let mut m = NeutralConfig::default();
            parse_a10_slb(raw, &mut m);
            m
        }
        VendorParserKind::NokiaSros => parse_nokia_sros_config(raw),
        VendorParserKind::CheckPointGaia => parse_checkpoint_config(raw),
        VendorParserKind::BroadcomFastpath => parse_fastpath_config(raw),
    };
    LowerOutcome::Loaded(Box::new(NeutralDeviceConfig::from_model(model)))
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
                stats.total_interfaces += dev.neutral.interfaces.len();
                stats.total_acls +=
                    dev.neutral.ipv4_acls_or_empty().len() + dev.neutral.ipv6_acls_or_empty().len();
                stats.total_bgp += dev.neutral.routing.bgp_processes.len();
                stats.total_ospf += dev.neutral.routing.ospf_processes.len()
                    + dev.neutral.routing.ospfv3_processes.len();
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

    let vendor_results: Vec<_> = std::thread::scope(|s| {
        #[allow(clippy::needless_collect)]
        let handles: Vec<_> = VENDOR_CORPUS_SPECS
            .iter()
            .map(|&spec| {
                let corpus_ref = &corpus;
                s.spawn(move || {
                    let dir = corpus_ref.join(spec.rel_dir);
                    if !dir.is_dir() {
                        return (spec, None);
                    }
                    let mut local_panics = Vec::new();
                    let stats = sweep_single_vendor(spec, &dir, &mut local_panics);
                    (spec, Some((stats, local_panics)))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("vendor sweep worker"))
            .collect()
    });

    for (spec, result) in vendor_results {
        let Some((stats, local_panics)) = result else {
            eprintln!(
                "{:<20} | {:>11} | {:>6} | {:>6} | {:>6} | {:>6} | {:>6} | {:>9}",
                spec.name, "0/0 (abs)", 0, 0, 0, 0, 0, "0/0"
            );
            continue;
        };
        panic_files.extend(local_panics);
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
        && a.ipv4_acls_or_empty() == b.ipv4_acls_or_empty()
        && a.ipv6_acls_or_empty() == b.ipv6_acls_or_empty()
        && a.routing.bgp_processes == b.routing.bgp_processes
        && a.routing.ospf_processes == b.routing.ospf_processes
        && a.routing.static_routes == b.routing.static_routes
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
    let pass1_eq = semantic_fields_match(&dev1.neutral, &dev2.neutral);

    let out2 = render_tree(&dev2, platform, RenderMode::Strict).map_err(|_| true)?;
    let dev3 = lower_tree(&out2.tree).map_err(|_| false)?;
    let idempotent = semantic_fields_match(&dev2.neutral, &dev3.neutral);

    Ok((pass1_eq, idempotent))
}

struct SharedCoreCorpusVendor {
    name: &'static str,
    platform: Platform,
    devices: Vec<(PathBuf, NeutralDeviceConfig)>,
}

fn par_chunks<T: Sync, R: Send>(items: &[T], f: impl Fn(&[T]) -> R + Sync) -> Vec<R> {
    if items.is_empty() {
        return Vec::new();
    }
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .min(items.len());
    let chunk_size = items.len().div_ceil(workers);
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk_size)
            .map(|c| {
                let f_ref = &f;
                s.spawn(move || f_ref(c))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("worker"))
            .collect()
    })
}

fn shared_core_corpus(corpus: &Path) -> &'static [SharedCoreCorpusVendor] {
    static CACHE: OnceLock<Vec<SharedCoreCorpusVendor>> = OnceLock::new();
    CACHE
        .get_or_init(|| {
            let specs = core_reversibility_specs();
            let mut work: Vec<(usize, Platform, PathBuf)> = Vec::new();
            for (v_idx, &(_, rel_dir, platform)) in specs.iter().enumerate() {
                let dir = corpus.join(rel_dir);
                if dir.is_dir() {
                    work.extend(
                        collect_files_sorted(&dir)
                            .into_iter()
                            .map(|f| (v_idx, platform, f)),
                    );
                }
            }
            let mut grouped: Vec<Vec<(PathBuf, NeutralDeviceConfig)>> =
                (0..specs.len()).map(|_| Vec::new()).collect();
            for chunk in par_chunks(&work, |chunk| {
                chunk
                    .iter()
                    .filter_map(|(v_idx, platform, file)| {
                        let bytes = fs::read(file).ok()?;
                        let raw = String::from_utf8_lossy(&bytes);
                        match parse_and_lower_vendor(VendorParserKind::TreeCodec(*platform), &raw) {
                            LowerOutcome::Loaded(dev) => Some((*v_idx, file.clone(), *dev)),
                            _ => None,
                        }
                    })
                    .collect::<Vec<_>>()
            }) {
                for (v_idx, file, dev) in chunk {
                    grouped[v_idx].push((file, dev));
                }
            }
            specs
                .into_iter()
                .zip(grouped)
                .map(|((name, _, platform), devices)| SharedCoreCorpusVendor {
                    name,
                    platform,
                    devices,
                })
                .collect()
        })
        .as_slice()
}

#[test]
#[allow(clippy::too_many_lines)]
fn vendor_corpus_bidirectional_reversibility_sweep() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping vendor_corpus_bidirectional_reversibility_sweep: BATFISH_CORPUS_DIR not found"
        );
        return;
    };

    let shared = shared_core_corpus(&corpus);
    let mut total_panics = 0usize;
    let mut panic_files: Vec<String> = Vec::new();

    eprintln!(
        "\n{:<18} | {:>7} | {:>8} | {:>7} | {:>7} | {:>8} | {:>11}",
        "Platform", "Lowered", "RenderOk", "RendErr", "ReLoErr", "Pass1==2", "Idemp(2==3)"
    );
    eprintln!("{}", "-".repeat(83));

    let flat_items: Vec<_> = shared
        .iter()
        .enumerate()
        .flat_map(|(v_idx, v)| {
            v.devices
                .iter()
                .map(move |(file, dev1)| (v_idx, v.platform, v.name, file, dev1))
        })
        .collect();
    let mut agg: Vec<(ReversibilityStats, Vec<String>)> = (0..shared.len())
        .map(|_| (ReversibilityStats::default(), Vec::new()))
        .collect();
    for local in par_chunks(&flat_items, |chunk| {
        let mut local: Vec<(ReversibilityStats, Vec<String>)> = (0..shared.len())
            .map(|_| (ReversibilityStats::default(), Vec::new()))
            .collect();
        for &(v_idx, platform, name, file, dev1) in chunk {
            let (stats, local_panics) = &mut local[v_idx];
            stats.lowered += 1;
            match catch_unwind(AssertUnwindSafe(|| {
                check_single_file_reversibility(dev1, platform)
            })) {
                Ok(Ok((pass1_eq, idempotent))) => {
                    stats.render_ok += 1;
                    stats.first_pass_exact += usize::from(pass1_eq);
                    stats.idempotent_second_pass += usize::from(idempotent);
                }
                Ok(Err(true)) => stats.render_err += 1,
                Ok(Err(false)) => stats.relower_err += 1,
                Err(_) => {
                    stats.panics += 1;
                    local_panics.push(format!("{name}: {}", file.display()));
                }
            }
        }
        local
    }) {
        for ((dst, dst_panics), (st, panics)) in agg.iter_mut().zip(local) {
            dst.lowered += st.lowered;
            dst.render_ok += st.render_ok;
            dst.render_err += st.render_err;
            dst.relower_err += st.relower_err;
            dst.first_pass_exact += st.first_pass_exact;
            dst.idempotent_second_pass += st.idempotent_second_pass;
            dst.panics += st.panics;
            dst_panics.extend(panics);
        }
    }

    for (vendor, (stats, local_panics)) in shared
        .iter()
        .zip(agg)
        .filter(|(v, _)| !v.devices.is_empty())
    {
        let name = vendor.name;
        total_panics += stats.panics;
        panic_files.extend(local_panics);

        eprintln!(
            "{name:<18} | {:>7} | {:>8} | {:>7} | {:>7} | {:>8} | {:>11}",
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

#[derive(Default)]
struct UnknownsAgg {
    devices: usize,
    proven: usize,
    conditional: usize,
    unverifiable: usize,
    benign: usize,
    affecting: usize,
    critical: usize,
    lineages: BTreeMap<(String, String), usize>,
}

#[test]
fn vendor_corpus_unknowns_ledger_summary() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping vendor_corpus_unknowns_ledger_summary: BATFISH_CORPUS_DIR not found");
        return;
    };

    let shared = shared_core_corpus(&corpus);
    let per_vendor: Vec<(&'static str, UnknownsAgg)> = std::thread::scope(|s| {
        #[allow(clippy::needless_collect)]
        let handles: Vec<_> = shared
            .iter()
            .filter(|v| !v.devices.is_empty())
            .map(|vendor| {
                s.spawn(move || {
                    let mut agg = UnknownsAgg {
                        devices: vendor.devices.len(),
                        ..UnknownsAgg::default()
                    };
                    for (idx, (_, dev)) in vendor.devices.iter().enumerate() {
                        let snap = NetworkSnapshot::new().with_device(
                            format!("{}_{idx}", vendor.platform.as_str()),
                            dev.clone(),
                        );
                        let ledger = UnknownsLedger::for_snapshot(&snap);
                        agg.benign += ledger.benign_count;
                        agg.affecting += ledger.affecting_count;
                        agg.critical += ledger.critical_count;
                        match ledger.verdict {
                            EpistemicVerdict::Proven => agg.proven += 1,
                            EpistemicVerdict::Conditional => agg.conditional += 1,
                            EpistemicVerdict::Unverifiable => agg.unverifiable += 1,
                        }
                        for entry in ledger.entries {
                            if matches!(
                                entry.impact,
                                ResidualImpact::Affecting | ResidualImpact::Critical
                            ) {
                                let head = entry.lineage.first().map_or_default(|line| {
                                    line.split_whitespace()
                                        .take(2)
                                        .collect::<Vec<_>>()
                                        .join(" ")
                                });
                                *agg.lineages.entry((entry.platform, head)).or_insert(0) += 1;
                            }
                        }
                    }
                    (vendor.name, agg)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("unknowns worker"))
            .collect()
    });

    let mut tot = UnknownsAgg::default();
    for (name, v) in per_vendor {
        tot.devices += v.devices;
        tot.proven += v.proven;
        tot.conditional += v.conditional;
        tot.unverifiable += v.unverifiable;
        tot.benign += v.benign;
        tot.affecting += v.affecting;
        tot.critical += v.critical;
        for (k, c) in v.lineages {
            *tot.lineages.entry(k).or_insert(0) += c;
        }
        eprintln!(
            "UnknownsLedger [{name:<16}]: proven={}, conditional={}, unverifiable={}",
            v.proven, v.conditional, v.unverifiable
        );
    }

    let mut top: Vec<((String, String), usize)> = tot.lineages.into_iter().collect();
    top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    eprintln!(
        "\nUnknownsLedger TOTAL devices={}: proven={}, conditional={}, unverifiable={} | benign={}, affecting={}, critical={}",
        tot.devices,
        tot.proven,
        tot.conditional,
        tot.unverifiable,
        tot.benign,
        tot.affecting,
        tot.critical
    );
    eprintln!("Top 20 Affecting/Critical Residual Command Heads:");
    for ((plat, head), count) in top.iter().take(20) {
        eprintln!("  {count:>6}x  [{plat}] {head}");
    }

    assert!(
        tot.devices >= 800,
        "expected >= 800 lowered devices, got {}",
        tot.devices
    );
    assert!(
        tot.proven >= 140,
        "expected >= 140 Proven devices, got {}",
        tot.proven
    );
}
