"""Integration tests for the Unknowns Ledger PyO3 API and Batfish oracle helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from hier_config import HConfig, Platform
from hier_config.experimental import Flow, NetworkSnapshot, NeutralConfig
from scripts.diff_batfish_oracle import (
    SnapshotOracleReport,
    compare_string_sets,
    detect_platform,
    extract_hier_metrics,
    format_markdown_report,
    load_hier_snapshot,
    normalize_edge_pair,
)

if TYPE_CHECKING:
    from pathlib import Path


def _add_ios(snap: NetworkSnapshot, name: str, text: str) -> None:
    snap.add_device(
        name,
        NeutralConfig.from_hconfig(HConfig.from_text(Platform.CISCO_IOS, text)),
    )


def test_unknowns_ledger_proven_conditional_and_unverifiable() -> None:
    """Verify epistemic verdicts transition cleanly across benign/affecting/critical lines."""
    snap_proven = NetworkSnapshot()
    _add_ios(
        snap_proven,
        "r1",
        (
            "hostname r1\n"
            "ntp server 192.0.2.10\n"
            "logging host 192.0.2.11\n"
            "interface GigabitEthernet0/0\n"
            " description Core link\n"
            " ip address 192.0.2.1 255.255.255.252\n"
            " no shutdown\n"
        ),
    )
    assert snap_proven.unknowns_verdict() == "proven"
    ledger_table = snap_proven.unknowns_ledger()
    assert ledger_table.question == "unknownsLedger"
    assert all(row["Impact"] == "benign" for row in ledger_table.rows())

    snap_cond = NetworkSnapshot()
    _add_ios(
        snap_cond,
        "r1",
        (
            "hostname r1\n"
            "interface GigabitEthernet0/0\n"
            " ip address 192.0.2.1 255.255.255.252\n"
            " service-policy output WAN_QOS\n"
            " no shutdown\n"
        ),
    )
    assert snap_cond.unknowns_verdict() == "conditional"
    summary = snap_cond.fleet_unknowns_summary()
    assert summary.question == "fleetUnknownsSummary"
    assert len(summary.rows()) >= 1
    assert summary.rows()[0]["Category"] == "qos_or_traffic_control"

    snap_unverifiable = NetworkSnapshot()
    _add_ios(
        snap_unverifiable,
        "r1",
        (
            "hostname r1\n"
            "ip multicast-routing\n"
            "interface GigabitEthernet0/0\n"
            " ip address 192.0.2.1 255.255.255.252\n"
            " ip pim sparse-mode\n"
            " no shutdown\n"
        ),
    )
    assert snap_unverifiable.unknowns_verdict() == "unverifiable"


def test_traceroute_unknowns_scopes_to_traversed_interfaces() -> None:
    """Verify path-scoped traceroute unknowns ignore unrelated interface residuals."""
    snap = NetworkSnapshot()
    _add_ios(
        snap,
        "r1",
        (
            "hostname r1\n"
            "interface GigabitEthernet0/0\n"
            " ip address 192.0.2.1 255.255.255.252\n"
            " no shutdown\n"
            "interface GigabitEthernet0/1\n"
            " ip address 198.51.100.1 255.255.255.252\n"
            " service-policy output UNRELATED_QOS\n"
            " no shutdown\n"
            "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n"
        ),
    )
    _add_ios(
        snap,
        "r2",
        (
            "hostname r2\n"
            "interface GigabitEthernet0/0\n"
            " ip address 192.0.2.2 255.255.255.252\n"
            " no shutdown\n"
            "interface Loopback0\n"
            " ip address 203.0.113.1 255.255.255.255\n"
        ),
    )

    assert snap.unknowns_verdict() == "conditional"
    assert snap.unknowns_verdict(nodes=["r2"]) == "proven"

    flow = Flow(src_ip="192.0.2.1", dst_ip="203.0.113.1", ip_protocol=1)
    path_ledger = snap.traceroute_unknowns("r1", flow)
    assert path_ledger.rows() == []


def test_diff_batfish_oracle_helpers_and_snapshot_loader(tmp_path: Path) -> None:
    """Verify differential oracle normalization, loader, and Markdown formatter."""
    assert detect_platform("set system host-name r1\n") is Platform.JUNIPER_JUNOS
    assert detect_platform("config system global\n") is Platform.FORTINET_FORTIOS
    assert detect_platform("hostname r1\n") is Platform.CISCO_IOS
    assert normalize_edge_pair("R2[Gi0/0]", "R1[Gi0/0]") == "r1[gi0/0] <-> r2[gi0/0]"

    diff = compare_string_sets(
        "routes", ["r1|default|192.0.2.0/24"], ["r1|default|192.0.2.0/24"]
    )
    assert diff.is_exact_match

    configs_dir = tmp_path / "configs"
    configs_dir.mkdir()
    (configs_dir / "r1.cfg").write_text(
        (
            "hostname r1\n"
            "interface GigabitEthernet0/0\n"
            " ip address 192.0.2.1 255.255.255.252\n"
            " no shutdown\n"
        ),
        encoding="utf-8",
    )
    (configs_dir / "r2.cfg").write_text(
        (
            "hostname r2\n"
            "interface GigabitEthernet0/0\n"
            " ip address 192.0.2.2 255.255.255.252\n"
            " no shutdown\n"
        ),
        encoding="utf-8",
    )

    snap = load_hier_snapshot(tmp_path)
    l3_edges, route_keys, shadowed, verdict, affecting = extract_hier_metrics(snap)
    assert len(l3_edges) == 1
    assert len(route_keys) >= 2
    assert shadowed == set()
    assert verdict == "proven"
    assert affecting == 0

    report = SnapshotOracleReport(
        snapshot_name="mini",
        device_count=2,
        unknowns_verdict=verdict,
        affecting_unknowns=affecting,
        diffs=(diff,),
    )
    md = format_markdown_report([report])
    assert "| `mini` | 2 | `proven` |" in md
    assert "**PASS**" in md
