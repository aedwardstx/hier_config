"""Scale RSS, route-memory, convergence, and cold-latency regression tests."""

from __future__ import annotations

import json
import re
import resource
import subprocess  # ruff: ignore[suspicious-subprocess-import]
import sys
from pathlib import Path
from typing import TypedDict, cast

import pytest

from scripts.bench_archetype_gen import (
    generate_enterprise_snapshot,
    generate_sp_snapshot,
)
from scripts.bench_diverse_scale import generate_diverse_snapshot
from scripts.bench_heavy_policy_gen import generate_heavy_policy_snapshot

pytestmark = pytest.mark.benchmark

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_BINARY = REPO_ROOT / "target" / "release" / "examples" / "bench_diverse_scale"
TIME_BINARY = Path("/usr/bin/time")
BYTES_PER_MIB = 1024.0 * 1024.0
KIB_PER_MIB = 1024.0

_DARWIN_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size\s*$", re.MULTILINE)
_LINUX_RSS_RE = re.compile(
    r"^\s*Maximum resident set size \(kbytes\):\s*(\d+)\s*$", re.MULTILINE
)


class _BenchReport(TypedDict):
    cold_total_s: float
    cold_stages_s: dict[str, float]
    counts: dict[str, object]


def _parse_json_report(stdout: str) -> _BenchReport:
    start = stdout.find("{")
    if start < 0:
        pytest.fail(f"benchmark binary produced no JSON report:\n{stdout}")
    raw: object = json.loads(stdout[start:])
    if not isinstance(raw, dict):
        pytest.fail(f"expected JSON object report, got {type(raw).__name__}")
    raw_map = cast("dict[str, object]", raw)
    cold_total, cold_stages, counts = (
        raw_map.get("cold_total_s"),
        raw_map.get("cold_stages_s"),
        raw_map.get("counts"),
    )
    if (
        isinstance(cold_total, bool)
        or not isinstance(cold_total, (int, float))
        or not isinstance(cold_stages, dict)
        or not isinstance(counts, dict)
    ):
        pytest.fail(f"malformed benchmark report: {raw!r}")
    stages_map = cast("dict[object, object]", cold_stages)
    counts_map = cast("dict[str, object]", counts)
    return {
        "cold_total_s": float(cold_total),
        "cold_stages_s": {
            str(k): float(v)
            for k, v in stages_map.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool)
        },
        "counts": {str(k): v for k, v in counts_map.items()},
    }


def _int_count(counts: dict[str, object], key: str) -> int:
    value = counts.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        pytest.fail(f"expected integer count for {key!r}, got {value!r}")
    return value


def _str_count(counts: dict[str, object], key: str) -> str:
    value = counts.get(key)
    if not isinstance(value, str):
        pytest.fail(f"expected string count for {key!r}, got {value!r}")
    return value


def _stage_s(stages: dict[str, float], key: str) -> float:
    value = stages.get(key)
    if value is None:
        pytest.fail(f"missing stage timing for {key!r} in {sorted(stages)}")
    return value


def _parse_max_rss_mib(mode: str, stderr: str) -> float:
    if mode == "darwin_time" and (m := _DARWIN_RSS_RE.search(stderr)):
        return int(m.group(1)) / BYTES_PER_MIB
    if mode == "linux_time" and (m := _LINUX_RSS_RE.search(stderr)):
        return int(m.group(1)) / KIB_PER_MIB
    divisor = BYTES_PER_MIB if sys.platform == "darwin" else KIB_PER_MIB
    return resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / divisor


def _run_bench_with_rss(args: list[str]) -> tuple[_BenchReport, float]:
    if not BENCH_BINARY.is_file():
        pytest.skip(f"release benchmark binary not built at {BENCH_BINARY}")
    base_cmd = [str(BENCH_BINARY), *args]
    if sys.platform == "darwin" and TIME_BINARY.is_file():
        cmd, mode = [str(TIME_BINARY), "-l", *base_cmd], "darwin_time"
    elif sys.platform.startswith("linux") and TIME_BINARY.is_file():
        cmd, mode = [str(TIME_BINARY), "-v", *base_cmd], "linux_time"
    else:
        cmd, mode = base_cmd, "rusage"
    proc = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true]
        cmd, capture_output=True, text=True, cwd=REPO_ROOT, check=False
    )
    if proc.returncode != 0:
        pytest.fail(
            f"bench_diverse_scale failed (rc={proc.returncode}):\n{proc.stderr}"
        )
    return _parse_json_report(proc.stdout), _parse_max_rss_mib(mode, proc.stderr)


@pytest.mark.parametrize(
    ("devices", "mins", "maxes"),
    (
        (200, (90_000, 2_000, 250), (7.5, 0.060, 0.020, 0.25, 55.0)),
        (500, (560_000, 5_000, 0), (3.5, 0.180, 0.025, 0.65, 110.0)),
    ),
)
def test_clos_dual_stack_rss_and_latency_ceiling(
    tmp_path: Path,
    devices: int,
    mins: tuple[int, int, int],
    maxes: tuple[float, float, float, float, float],
) -> None:
    min_routes, min_v6, min_ex = mins
    bpr_max, dp_max, any_max, tot_max, rss_max = maxes
    snap_dir = tmp_path / f"s{devices}"
    generate_diverse_snapshot(snap_dir, devices=devices)
    report, max_rss_mib = _run_bench_with_rss([str(snap_dir), "--iterations", "1"])
    counts, stages = report["counts"], report["cold_stages_s"]
    routes = _int_count(counts, "routes")
    bytes_per_route = _int_count(counts, "steady_route_bytes") / routes
    assert routes >= min_routes
    assert _int_count(counts, "ipv6_fib_entries") >= min_v6
    if min_ex:
        assert _int_count(counts, "exercised_route_rows") >= min_ex
    assert _str_count(counts, "traceroute_v6_disp") == "DeliveredToSubnet"
    assert _int_count(counts, "reachability_v6_rows") >= 1
    assert _int_count(counts, "multipath_rows") == 0
    assert _int_count(counts, "loops") == 0
    assert bytes_per_route <= bpr_max
    assert _stage_s(stages, "dataplane_converge") <= dp_max
    assert _stage_s(stages, "reachability_any_dst") <= any_max
    assert report["cold_total_s"] <= tot_max
    assert max_rss_mib <= rss_max


def test_enterprise_500_firewalls_rss_and_latency_ceiling(tmp_path: Path) -> None:
    snap_dir = tmp_path / "ent200"
    generate_enterprise_snapshot(snap_dir, devices=200)
    report, max_rss_mib = _run_bench_with_rss(["--archetype", str(snap_dir)])
    counts, stages = report["counts"], report["cold_stages_s"]
    assert _int_count(counts, "routes") > 0
    assert _int_count(counts, "shadowed_acl_lines") > 0
    assert _stage_s(stages, "dataplane_converge") <= 0.050
    assert _stage_s(stages, "filterLineReachability") <= 0.100
    assert report["cold_total_s"] <= 0.35
    assert max_rss_mib <= 85.0


def test_heavy_policy_32k_acl_rss_and_latency_ceiling(tmp_path: Path) -> None:
    snap_dir = tmp_path / "heavy_policy"
    generate_heavy_policy_snapshot(snap_dir)
    report, max_rss_mib = _run_bench_with_rss(
        ["--heavy", str(snap_dir), "--iterations", "1"]
    )
    stages = report["cold_stages_s"]
    assert _stage_s(stages, "filterLineReachability") <= 0.015
    assert _stage_s(stages, "searchFilters") <= 0.015
    assert report["cold_total_s"] <= 0.12
    assert max_rss_mib <= 55.0


def test_service_provider_evpn_vrf_rss_and_latency_ceiling(tmp_path: Path) -> None:
    snap_dir = tmp_path / "sp100"
    generate_sp_snapshot(snap_dir, devices=100)
    report, max_rss_mib = _run_bench_with_rss(
        ["--archetype", str(snap_dir), "--iterations", "1"]
    )
    assert _int_count(report["counts"], "routes") >= 30_000
    assert _stage_s(report["cold_stages_s"], "dataplane_converge") <= 0.35
    assert report["cold_total_s"] <= 0.45
    assert max_rss_mib <= 85.0


def test_lazy_snapshot_500_device_tier0_rss_and_latency_ceiling(tmp_path: Path) -> None:
    snap_dir = tmp_path / "s500_lazy"
    generate_diverse_snapshot(snap_dir, devices=500)
    report, max_rss_mib = _run_bench_with_rss(
        ["--lazy-tier0", str(snap_dir), "--iterations", "1"]
    )
    counts = report["counts"]
    assert _int_count(counts, "total_devices") == 500
    assert _int_count(counts, "hydrated_devices") == 1
    assert _int_count(counts, "blobs_read") == 1
    assert _int_count(counts, "dataplane_builds") == 0
    assert report["cold_total_s"] <= 0.025
    assert max_rss_mib <= 25.0
