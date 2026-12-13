//! Tier 4 upstream Batfish testrigs (all 17 remaining non-ISP testrigs) plus
//! all 5 `e2e/isp/*` ISP auto-modeling testrigs — completing 100% (93/93)
//! testrig coverage across `.cache/batfish-corpus/`.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use hier_config_batfish_compat::BatfishSnapshotLoader;
use hier_config_dataplane::Dataplane;
use hier_config_questions::{BgpRibQuestion, EigrpEdgesQuestion, RoutesQuestion};

fn corpus_root() -> Option<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/batfish-corpus");
    root.is_dir().then_some(root)
}

fn load_and_converge(
    root: &Path,
    rel_dir: &str,
) -> (hier_config_topology::NetworkSnapshot, Dataplane) {
    let dir = root.join(rel_dir);
    assert!(
        dir.is_dir(),
        "expected upstream testrig at {}",
        dir.display()
    );
    let loaded = BatfishSnapshotLoader::new()
        .load(&dir)
        .unwrap_or_else(|err| panic!("failed to load testrig '{rel_dir}': {err}"));
    assert!(
        !loaded.snapshot.devices().is_empty(),
        "testrig '{rel_dir}' loaded 0 devices"
    );
    let dp = Dataplane::from_snapshot(&loaded.snapshot);
    assert!(
        dp.report().converged,
        "testrig '{rel_dir}' did not converge: {:?}",
        dp.report()
    );
    (loaded.snapshot, dp)
}

#[test]
fn tier4_all_17_remaining_eigrp_bgp_ospf_junos_arista_testrigs() {
    let Some(root) = corpus_root() else {
        eprintln!("skipping tier4: .cache/batfish-corpus not found");
        return;
    };

    // 1. All 4 upstream EIGRP testrigs.
    let eigrp_rigs = [
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ios-eigrp",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/eigrp-distribute-lists",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/eigrp-distribute-list-wildcard",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-tunnels-eigrp",
    ];
    for rig in eigrp_rigs {
        let (_snap, dp) = load_and_converge(&root, rig);
        let routes = RoutesQuestion::new().execute(&dp);
        assert!(
            !routes.rows().is_empty(),
            "EIGRP testrig '{rig}' produced 0 routes"
        );
        let _edges = EigrpEdgesQuestion::new().execute(&dp);
    }

    // 2. All 10 remaining BGP add-path, backup-route, best-path-export, and RR testrigs.
    let bgp_converging_rigs = [
        "projects/allinone/src/test/resources/org/batfish/e2e/bgp/withdrawals_add_path",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/duplicate",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/non-ecmp-best",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/unique-next-hop",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-backup-routes/ebgp-never-active-backups-are-bgp-backups",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-best-path-export/new-session",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-best-path-export/old-session",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-best-path-export/withdrawal",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/rr-rib-failure-client-non-client",
    ];
    for rig in bgp_converging_rigs {
        let (_snap, dp) = load_and_converge(&root, rig);
        let routes = RoutesQuestion::new().execute(&dp);
        assert!(
            !routes.rows().is_empty(),
            "BGP testrig '{rig}' produced 0 routes"
        );
        let _bgp_rib = BgpRibQuestion::new().execute(&dp);
    }

    // Intentionally oscillating BGP gadget (`bgp-nondeterministic`): must terminate
    // cleanly at the iteration cap and flag the oscillating routers.
    {
        let dir = root.join(
            "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/bgp-nondeterministic",
        );
        let loaded = BatfishSnapshotLoader::new()
            .load(&dir)
            .expect("load bgp-nondeterministic");
        let dp = Dataplane::from_snapshot(&loaded.snapshot);
        assert!(
            !dp.report().converged && !dp.report().non_convergent_nodes.is_empty(),
            "expected bgp-nondeterministic to flag BGP oscillation"
        );
    }

    // 3. All 3 remaining OSPF / Junos / Arista corner-case testrigs.
    let misc_routing_rigs = [
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate-loop",
        "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/logical-systems",
    ];
    for rig in misc_routing_rigs {
        let (_snap, dp) = load_and_converge(&root, rig);
        let routes = RoutesQuestion::new().execute(&dp);
        assert!(
            !routes.rows().is_empty(),
            "misc testrig '{rig}' produced 0 routes"
        );
    }
    let (warn_snap, _warn_dp) = load_and_converge(
        &root,
        "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-vs-ios-warnings",
    );
    assert!(!warn_snap.devices().is_empty());
}

#[test]
fn tier4_all_5_upstream_isp_auto_modeling_testrigs() {
    let Some(root) = corpus_root() else {
        eprintln!("skipping tier4 ISP suite: .cache/batfish-corpus not found");
        return;
    };

    let isp_rigs = [
        (
            "projects/allinone/src/test/resources/org/batfish/e2e/isp/basic",
            true,
        ),
        (
            "projects/allinone/src/test/resources/org/batfish/e2e/isp/basic-bgppeerinfo",
            true,
        ),
        (
            "projects/allinone/src/test/resources/org/batfish/e2e/isp/basic-bgppeerinfo-implicit",
            true,
        ),
        (
            "projects/allinone/src/test/resources/org/batfish/e2e/isp/isp-peering",
            false,
        ),
        (
            "projects/allinone/src/test/resources/org/batfish/e2e/isp/svi-peering",
            true,
        ),
    ];

    for (rig, expect_internet) in isp_rigs {
        let (snap, dp) = load_and_converge(&root, rig);
        let has_isp = snap.devices().keys().any(|k| k.starts_with("isp_"));
        assert!(
            has_isp,
            "ISP testrig '{rig}' did not synthesize any isp_<asn> node; devices={:?}",
            snap.devices().keys().collect::<Vec<_>>()
        );
        if expect_internet {
            assert!(
                snap.device("internet").is_some(),
                "ISP transit testrig '{rig}' did not synthesize 'internet' node"
            );
        }
        let routes = RoutesQuestion::new().execute(&dp);
        assert!(
            !routes.rows().is_empty(),
            "ISP testrig '{rig}' produced 0 converged routes"
        );
    }
}
