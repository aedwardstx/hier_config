"""Integration tests for the Unknowns Ledger PyO3 API and Batfish oracle helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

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
        name, NeutralConfig.from_hconfig(HConfig.from_text(Platform.CISCO_IOS, text))
    )


@pytest.mark.parametrize(
    ("extra", "verdict", "check_category"),
    (
        ("ntp server 192.0.2.10\nlogging host 192.0.2.11\n", "proven", None),
        ("", "conditional", "qos_or_traffic_control"),
        ("router lisp\n", "unverifiable", None),
    ),
)
def test_unknowns_ledger_verdicts(
    extra: str, verdict: str, check_category: str | None
) -> None:
    iface_extra = (
        " shape average 100000000\n" if check_category else " description Core link\n"
    )
    snap = NetworkSnapshot()
    _add_ios(
        snap,
        "r1",
        f"hostname r1\n{extra}interface GigabitEthernet0/0\n{iface_extra}"
        " ip address 192.0.2.1 255.255.255.252\n no shutdown\n",
    )
    assert snap.unknowns_verdict() == verdict
    if verdict == "proven":
        ledger = snap.unknowns_ledger()
        assert ledger.question == "unknownsLedger"
        assert all(row["Impact"] == "benign" for row in ledger.rows())
    elif check_category is not None:
        summary = snap.fleet_unknowns_summary()
        assert summary.question == "fleetUnknownsSummary"
        assert summary.rows()[0]["Category"] == check_category


def test_traceroute_unknowns_scopes_to_traversed_interfaces() -> None:
    snap = NetworkSnapshot()
    _add_ios(
        snap,
        "r1",
        "hostname r1\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.252\n no shutdown\n"
        "interface GigabitEthernet0/1\n ip address 198.51.100.1 255.255.255.252\n"
        " shape average 100000000\n no shutdown\nip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
    )
    _add_ios(
        snap,
        "r2",
        "hostname r2\ninterface GigabitEthernet0/0\n ip address 192.0.2.2 255.255.255.252\n no shutdown\n"
        "interface Loopback0\n ip address 203.0.113.1 255.255.255.255\n",
    )
    assert snap.unknowns_verdict() == "conditional"
    assert snap.unknowns_verdict(nodes=["r2"]) == "proven"
    assert (
        snap.traceroute_unknowns(
            "r1", Flow(src_ip="192.0.2.1", dst_ip="203.0.113.1", ip_protocol=1)
        ).rows()
        == []
    )


def test_diff_batfish_oracle_helpers_and_snapshot_loader(tmp_path: Path) -> None:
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
    for name, ip in (("r1", "192.0.2.1"), ("r2", "192.0.2.2")):
        (configs_dir / f"{name}.cfg").write_text(
            f"hostname {name}\ninterface GigabitEthernet0/0\n ip address {ip} 255.255.255.252\n no shutdown\n",
            encoding="utf-8",
        )
    l3_edges, route_keys, shadowed, verdict, affecting = extract_hier_metrics(
        load_hier_snapshot(tmp_path)
    )
    assert (len(l3_edges), len(route_keys) >= 2, shadowed, verdict, affecting) == (
        1,
        True,
        set(),
        "proven",
        0,
    )
    md = format_markdown_report(
        [
            SnapshotOracleReport(
                snapshot_name="mini",
                device_count=2,
                unknowns_verdict=verdict,
                affecting_unknowns=affecting,
                diffs=(diff,),
            )
        ]
    )
    assert "| `mini` | 2 | `proven` |" in md
    assert "**PASS**" in md
