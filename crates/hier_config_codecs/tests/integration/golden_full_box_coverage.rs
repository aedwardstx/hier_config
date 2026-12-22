//! 14-platform full-box golden corpus coverage ratchet (`>= 95%` modeled-line floor)
//! and zero-remediation-diff lossless re-render verification.

use crate::common::tree_lines;
use std::path::PathBuf;

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::RenderMode;

const GOLDEN_CORPUS: &[(Platform, &str)] = &[
    (Platform::CiscoIos, "cisco_ios.conf"),
    (Platform::CiscoXr, "cisco_xr.conf"),
    (Platform::CiscoNxos, "cisco_nxos.conf"),
    (Platform::AristaEos, "arista_eos.conf"),
    (Platform::JuniperJunos, "juniper_junos.conf"),
    (Platform::ArubaAoscx, "aruba_aoscx.conf"),
    (Platform::FortinetFortios, "fortinet_fortios.conf"),
    (Platform::Generic, "generic.conf"),
    (Platform::HpComware5, "hp_comware5.conf"),
    (Platform::HpProcurve, "hp_procurve.conf"),
    (Platform::HuaweiVrp, "huawei_vrp.conf"),
    (Platform::NokiaSrl, "nokia_srl.conf"),
    (Platform::RuckusFastiron, "ruckus_fastiron.conf"),
    (Platform::Vyos, "vyos.conf"),
];

const MODELED_FLOOR_PCT: f64 = 95.0;

#[test]
fn golden_full_box_corpus_meets_95_percent_modeled_floor_and_zero_diff() {
    assert_eq!(GOLDEN_CORPUS.len(), 14);
    let corpus_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden_full_box");

    for &(platform, filename) in GOLDEN_CORPUS {
        let path = corpus_dir.join(filename);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let tree = Tree::from_str(platform, &raw)
            .unwrap_or_else(|e| panic!("failed to parse {filename} ({platform:?}): {e}"));
        let total_lines = tree_lines(&tree).len();
        assert!(
            total_lines >= 20,
            "{filename} should be a full-box config with >= 20 lines, got {total_lines}"
        );

        let lowered = lower_tree(&tree)
            .unwrap_or_else(|e| panic!("failed to lower {filename} ({platform:?}): {e}"));
        let residual_lines = lowered
            .residual
            .tree
            .lines(lowered.residual.tree.root, false);
        let modeled_lines = total_lines.saturating_sub(residual_lines.len());
        #[allow(clippy::cast_precision_loss)]
        let modeled_pct = (modeled_lines as f64 / total_lines as f64) * 100.0;

        assert!(
            modeled_pct >= MODELED_FLOOR_PCT,
            "{filename} ({platform:?}) modeled-line ratio {modeled_pct:.2}% < {MODELED_FLOOR_PCT}% \
             ({modeled_lines}/{total_lines}; residual: {residual_lines:?})"
        );

        // Lossless same-vendor round-trip: re-rendered tree has zero remediation diff vs canonical.
        let codec = hier_config_codecs::codec_for_platform(platform).expect("registered codec");
        let canonical = codec
            .canonicalize_tree(&tree)
            .unwrap_or_else(|e| panic!("failed to canonicalize {filename} ({platform:?}): {e}"));
        let rendered = render_tree(&lowered, platform, RenderMode::Strict)
            .unwrap_or_else(|e| panic!("failed to render {filename} ({platform:?}): {e}"));
        let diff = rendered
            .tree
            .config_to_get_to(&canonical)
            .unwrap_or_else(|e| panic!("failed to diff {filename} ({platform:?}): {e}"));
        let diff_lines = tree_lines(&diff);
        assert!(
            diff_lines.is_empty(),
            "non-empty remediation diff on {filename} ({platform:?}): {diff_lines:?}"
        );

        // Verify zero secret leakage in default JSON serialization.
        let json = serde_json::to_string(&lowered.neutral).expect("serialize model");
        assert!(
            !json.contains("SYNTHETIC_"),
            "secret leaked in default JSON for {filename} ({platform:?})"
        );
    }
}
