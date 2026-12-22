"""Scenario 04: Lazy Scale, Symbolic ACL Hygiene & Firewall Policy-Path Analysis.

Opens a 6-device multi-site repository (``dc-east`` + 3 unrelated remote sites:
``dc-west-01``, ``branch-nyc-01``, ``branch-tok-01``) via ``Network.open()``
and demonstrates:

1. Zero-upfront-parse fleet discovery (0/6 devices hydrated).
2. Tier 0 positional-glob security & hygiene audit (``"fw-*"``) hydrating ONLY
   1/6 devices (5 unread on disk!) to detect shadowed ACL lines, unused ACLs,
   and symbolically prove zero SSH exposure via BDD ``search_filters()``.
3. Firewall ``policy_path()`` analysis (forward/reverse hop counts, asymmetric
   return risk, and minimal cut-set edges) hydrating only the 3 ``dc-east``
   devices while keeping all 3 remote sites 100% unread on disk.
4. Copy-on-Write ACL cleanup via ``net.stage()`` generating minimal Cisco IOS
   remediation CLI, proving zero shadowed rules, zero unused structures, and
   zero reachability regressions via ``diff_reachability().assert_no_regressions()``.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

SCENARIO_DIR = Path(__file__).resolve().parent
EXAMPLES_DIR = SCENARIO_DIR.parent
if str(EXAMPLES_DIR) not in sys.path:
    sys.path.insert(0, str(EXAMPLES_DIR))

import _ui as ui  # noqa: E402
from hier_config.experimental import Network, Packet, Traffic  # noqa: E402

TOPOLOGY_ART = (
    "  dc-east (ACTIVE CONE OF INFLUENCE)                               UNRELATED SITES (UNREAD)",
    "  edge-east-01 ──▶ fw-east-01 (PERIMETER_IN) ──▶ core-east-01      [dc-west-01] [branch-nyc-01]",
    "  192.0.2.0/24     shadowed rule + unused ACL    198.51.100.0/24   [branch-tok-01]  0 bytes read",
)


def main() -> None:
    """Run Scenario 04: Lazy scale, ACL hygiene & policy-path analysis."""
    t_total = time.perf_counter_ns()
    ui.banner(
        "04 · Lazy Scale, Symbolic ACL Hygiene & Firewall Policy-Path Analysis",
        "Tiered Hydration · Positional Globs ('fw-*') · BDD Filter Search · Policy-Path Cut-Set",
        TOPOLOGY_ART,
    )

    # ── Step 1: Lazy fleet discovery ─────────────────────────────────────────
    ui.step(1, "Open 6-Device Multi-Site Repository (0/6 Hydrated)")
    t0 = time.perf_counter_ns()
    net = Network.open(SCENARIO_DIR)
    s0 = net.stats()
    assert len(net) == 6
    assert s0.hydrated_devices == 0
    ui.ok(
        f"Discovered {len(net)} devices across 4 sites with zero upfront parsing",
        ms=ui.ms_since(t0),
    )
    ui.hydration_gauge(
        s0.hydrated_devices, s0.total_devices, "all 6 files untouched on disk"
    )

    # ── Step 2: Tier 0 positional glob security & hygiene audit ──────────────
    ui.step(2, "Tier 0 Security & Hygiene Audit Using Positional Glob ('fw-*')")
    t1 = time.perf_counter_ns()
    shadowed = net.security.shadowed_rules("fw-*")
    unused = net.hygiene.unused_structures("fw-*").filter(
        lambda u: u.structure_kind == "ipv4_acl",
    )
    ssh_permits = net.security.search_filters(
        Traffic.tcp(dport=22),
        action="permit",
        nodes="fw-*",
        filter_name="PERIMETER_IN",
    )
    assert len(shadowed) == 1
    assert any(u.structure_name == "OLD_MGMT_ACL" for u in unused)
    ssh_permits.assert_empty()
    s1 = net.stats()
    assert s1.hydrated_devices == 1

    ui.table(
        ["Device", "ACL Name", "Unreachable Line", "Shadowed By", "Diagnosis"],
        [
            [
                r.node,
                r.filter_name,
                f"line #{r.unreachable_line_index}",
                ", ".join(f"#{b}" for b in r.blocking_lines),
                ui.yellow("SHADOWED (dead rule)"),
            ]
            for r in shadowed
        ],
        title="Shadowed ACL Lines Detected via Symbolic BDD Reachability",
    )
    ui.table(
        ["Device", "Kind", "Unused Structure", "Action"],
        [
            [u.node, u.structure_kind, ui.yellow(u.structure_name), "Safe to remove"]
            for u in unused
        ],
        title="Unused Configuration Structures on fw-*",
    )
    ui.ok(
        f"BDD search_filters(TCP/22, permit) on PERIMETER_IN => "
        f"{ui.green('0 permitted flows')} (SSH mathematically blocked)",
        ms=ui.ms_since(t1),
    )
    ui.hydration_gauge(
        s1.hydrated_devices,
        s1.total_devices,
        "ONLY fw-east-01 was read; 5 other devices stayed untouched!",
    )

    # ── Step 3: Firewall Policy-Path Analysis (Minimal Cut-Set + Return) ─────
    ui.step(3, "Firewall Policy-Path Analysis (Cut-Set & Asymmetric Return)")
    t2 = time.perf_counter_ns()
    https_pkt = Packet.tcp("192.0.2.10", "198.51.100.10", dport=443)
    path_report = net.policy_path("edge-east-01", https_pkt)
    s2 = net.stats()
    assert s2.hydrated_devices == 3
    for remote in ("dc-west-01", "branch-nyc-01", "branch-tok-01"):
        assert not net[remote].is_hydrated

    ui.table(
        ["Metric", "Value"],
        [
            ["Forward Paths Analyzed", ui.green(str(path_report.forward_path_count))],
            ["Reverse Paths Analyzed", ui.cyan(str(path_report.reverse_path_count))],
            [
                "Asymmetric Return Risk",
                ui.yellow("YES")
                if path_report.asymmetric_return_risk
                else ui.green("NO"),
            ],
            [
                "Minimal Cut-Set Edges",
                ", ".join(path_report.minimal_cut_set) or "(direct)",
            ],
        ],
        title="Policy-Path Report: edge-east-01 -> 198.51.100.10:443",
    )
    ui.verdict_line("Policy-path epistemic verdict", path_report.verdict.value)
    ui.hydration_gauge(
        s2.hydrated_devices,
        s2.total_devices,
        "dc-west-01, branch-nyc-01, branch-tok-01 STILL 100% unread!",
    )
    ui.ok(
        "Policy-path & cut-set computed over scoped Cone of Influence",
        ms=ui.ms_since(t2),
    )

    # ── Step 4: Copy-on-Write ACL Cleanup & Zero-Regression Proof ────────────
    ui.step(4, "Copy-on-Write ACL Cleanup & Zero-Regression Proof")
    t3 = time.perf_counter_ns()
    clean_cfg = (SCENARIO_DIR / "intended" / "fw-east-01-clean.cfg").read_text(
        encoding="utf-8",
    )
    staged = net.stage({"fw-east-01": clean_cfg})
    wf = staged.remediations()["fw-east-01"]

    staged.security.shadowed_rules("fw-east-01").assert_empty()
    staged.hygiene.unused_structures("fw-east-01").filter(
        lambda u: u.structure_kind == "ipv4_acl",
    ).assert_empty()
    diff = staged.diff_reachability(
        Traffic.tcp(dport=443, src="192.0.2.0/24", dst="198.51.100.0/24"),
    )
    diff.assert_no_regressions()
    diff.assert_no_new_exposures()
    for remote in ("dc-west-01", "branch-nyc-01", "branch-tok-01"):
        assert not net[remote].is_hydrated

    ui.cli_block(
        "Minimal Cisco IOS Cleanup Remediation CLI (fw-east-01):",
        wf.remediation_config_filtered_text((), ()),
    )
    ui.ok(
        f"Cleanup verified: {ui.green('0 shadowed rules')}, "
        f"{ui.green('0 unused ACLs')}, "
        f"{ui.green('0 reachability regressions')}, "
        f"{ui.green('0 new exposures')}",
        ms=ui.ms_since(t3),
    )
    s3 = net.stats()
    ui.hydration_gauge(
        s3.hydrated_devices,
        s3.total_devices,
        "end-to-end audit + CoW diff finished with 3 remote sites never read!",
    )

    ui.footer(
        "Scenario 04 (Lazy Scale, ACL Hygiene & Policy-Path)", ui.ms_since(t_total)
    )


if __name__ == "__main__":
    main()
