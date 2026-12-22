//! Tier 4 upstream Batfish testrigs (all 17 remaining non-ISP testrigs) plus
//! all 5 `e2e/isp/*` ISP auto-modeling testrigs — completing 100% (93/93)
//! testrig coverage across `.cache/batfish-corpus/`.

use hier_config_batfish_compat::BatfishSnapshotLoader;
use hier_config_dataplane::Dataplane;
use hier_config_questions_core::{BgpRibQuestion, EigrpEdgesQuestion, RoutesQuestion};

use crate::common::{AIO_RES as AIO, BF_RES as BF, load_and_converge, require_corpus};

#[test]
fn tier4_all_17_remaining_eigrp_bgp_ospf_junos_arista_testrigs() {
    let root = require_corpus!("tier4");

    for (base, sub, extra) in [
        (BF, "dataplane/ibdp/ios-eigrp", 1u8),
        (BF, "dataplane/ibdp/eigrp-distribute-lists", 1),
        (
            BF,
            "grammar/cisco/testrigs/eigrp-distribute-list-wildcard",
            1,
        ),
        (BF, "grammar/cisco/testrigs/ios-tunnels-eigrp", 1),
        (AIO, "e2e/bgp/withdrawals_add_path", 2),
        (BF, "dataplane/ibdp/add-path/duplicate", 2),
        (BF, "dataplane/ibdp/add-path/non-ecmp-best", 2),
        (BF, "dataplane/ibdp/add-path/unique-next-hop", 2),
        (
            BF,
            "dataplane/ibdp/bgp-backup-routes/ebgp-never-active-backups-are-bgp-backups",
            2,
        ),
        (BF, "dataplane/ibdp/bgp-best-path-export/new-session", 2),
        (BF, "dataplane/ibdp/bgp-best-path-export/old-session", 2),
        (BF, "dataplane/ibdp/bgp-best-path-export/withdrawal", 2),
        (
            BF,
            "dataplane/ibdp/testrigs/rr-rib-failure-client-non-client",
            2,
        ),
        (BF, "grammar/cisco/testrigs/ospf-default-originate-loop", 0),
        (BF, "grammar/juniper/testrigs/logical-systems", 0),
    ] {
        let rig = format!("{base}/{sub}");
        let (_snap, dp) = load_and_converge(&root, &rig);
        assert!(
            !RoutesQuestion::new().execute(&dp).rows().is_empty(),
            "{rig}: 0 routes"
        );
        match extra {
            1 => {
                let _ = EigrpEdgesQuestion::new().execute(&dp);
            }
            2 => {
                let _ = BgpRibQuestion::new().execute(&dp);
            }
            _ => {}
        }
    }

    let loaded = BatfishSnapshotLoader::new()
        .load(&root.join(format!("{BF}/dataplane/ibdp/testrigs/bgp-nondeterministic")))
        .expect("load bgp-nondeterministic");
    let dp = Dataplane::from_snapshot(&loaded.snapshot);
    assert!(!dp.report().converged && !dp.report().non_convergent_nodes.is_empty());

    let (warn_loaded, _) = load_and_converge(
        &root,
        &format!("{BF}/vendor/arista/grammar/snapshots/arista-vs-ios-warnings"),
    );
    assert!(!warn_loaded.snapshot.devices().is_empty());
}

#[test]
fn tier4_all_5_upstream_isp_auto_modeling_testrigs() {
    const ISP: &str = "projects/allinone/src/test/resources/org/batfish/e2e/isp";
    let root = require_corpus!("tier4 ISP suite");
    for (sub, expect_internet) in [
        ("basic", true),
        ("basic-bgppeerinfo", true),
        ("basic-bgppeerinfo-implicit", true),
        ("isp-peering", false),
        ("svi-peering", true),
    ] {
        let rig = format!("{ISP}/{sub}");
        let (loaded, dp) = load_and_converge(&root, &rig);
        assert!(
            loaded
                .snapshot
                .devices()
                .keys()
                .any(|k| k.starts_with("isp_"))
        );
        if expect_internet {
            assert!(loaded.snapshot.device("internet").is_some());
        }
        assert_ne!(RoutesQuestion::new().execute(&dp).rows().len(), 0);
    }
}
