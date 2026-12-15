"""Scale RSS, route-memory, and cold-latency benchmark regression tests.

Runs the standalone release benchmark binary ``bench_diverse_scale`` against
deterministically generated 200-device Clos and Enterprise WAN + Firewall
snapshots and enforces ceilings on steady-state route memory, cold wall time,
and peak process RSS.

Run with ``pytest -m benchmark tests/benchmarks/test_scale_regression.py -v``.
"""

from __future__ import annotations

import json
import re
import resource
import subprocess  # ruff: ignore[suspicious-subprocess-import] - invokes the repo-built benchmark binary directly
import sys
from pathlib import Path
from typing import TypedDict, cast

import pytest

from scripts.bench_archetype_gen import generate_enterprise_snapshot
from scripts.bench_diverse_scale import generate_diverse_snapshot

pytestmark = pytest.mark.benchmark

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH_BINARY = REPO_ROOT / "target" / "release" / "examples" / "bench_diverse_scale"
TIME_BINARY = Path("/usr/bin/time")
BYTES_PER_MIB = 1024.0 * 1024.0
KIB_PER_MIB = 1024.0

_DARWIN_RSS_RE = re.compile(r"^\s*(\d+)\s+maximum resident set size\s*$", re.MULTILINE)
_LINUX_RSS_RE = re.compile(
    r"^\s*Maximum resident set size \(kbytes\):\s*(\d+)\s*$",
    re.MULTILINE,
)


class _BenchReport(TypedDict):
    cold_total_s: float
    counts: dict[str, object]


def _require_bench_binary() -> Path:
    if not BENCH_BINARY.is_file():
        pytest.skip(
            f"release benchmark binary not built at {BENCH_BINARY}; "
            "build with `cargo build --release --locked -p hier_config_batfish_compat "
            "--example bench_diverse_scale`",
        )
    return BENCH_BINARY


def _parse_json_report(stdout: str) -> _BenchReport:
    start = stdout.find("{")
    if start < 0:
        pytest.fail(f"benchmark binary produced no JSON report:\n{stdout}")
    raw: object = json.loads(stdout[start:])
    if not isinstance(raw, dict):
        pytest.fail(f"expected JSON object report, got {type(raw).__name__}")
    raw_map = cast("dict[str, object]", raw)
    cold_total = raw_map.get("cold_total_s")
    counts = raw_map.get("counts")
    if (
        isinstance(cold_total, bool)
        or not isinstance(cold_total, (int, float))
        or not isinstance(counts, dict)
    ):
        pytest.fail(f"malformed benchmark report: {raw!r}")
    counts_map = cast("dict[str, object]", counts)
    typed_counts: dict[str, object] = {
        str(key): value for key, value in counts_map.items()
    }
    return {
        "cold_total_s": float(cold_total),
        "counts": typed_counts,
    }


def _int_count(counts: dict[str, object], key: str) -> int:
    value = counts.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        pytest.fail(f"expected integer count for {key!r}, got {value!r}")
    return value


def _parse_max_rss_mib(mode: str, stderr: str) -> float:
    if mode == "darwin_time":
        match = _DARWIN_RSS_RE.search(stderr)
        if match is not None:
            return int(match.group(1)) / BYTES_PER_MIB
    if mode == "linux_time":
        match = _LINUX_RSS_RE.search(stderr)
        if match is not None:
            return int(match.group(1)) / KIB_PER_MIB
    ru_maxrss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    divisor = BYTES_PER_MIB if sys.platform == "darwin" else KIB_PER_MIB
    return ru_maxrss / divisor


def _run_bench_with_rss(args: list[str]) -> tuple[_BenchReport, float]:
    """Run ``bench_diverse_scale`` and return ``(report, max_rss_mib)``."""
    binary = _require_bench_binary()
    base_cmd = [str(binary), *args]

    if sys.platform == "darwin" and TIME_BINARY.is_file():
        cmd = [str(TIME_BINARY), "-l", *base_cmd]
        mode = "darwin_time"
    elif sys.platform.startswith("linux") and TIME_BINARY.is_file():
        cmd = [str(TIME_BINARY), "-v", *base_cmd]
        mode = "linux_time"
    else:
        cmd = base_cmd
        mode = "rusage"

    proc = subprocess.run(  # ruff: ignore[subprocess-without-shell-equals-true] - fixed local binary path, no shell
        cmd,
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        check=False,
    )
    if proc.returncode != 0:
        pytest.fail(
            f"bench_diverse_scale failed (rc={proc.returncode}):\n{proc.stderr}",
        )

    return _parse_json_report(proc.stdout), _parse_max_rss_mib(mode, proc.stderr)


def test_clos_200_rss_and_route_memory_ceiling(tmp_path: Path) -> None:
    """Enforce route count, B/route, cold latency, and RSS ceilings on 200-device Clos."""
    snap_dir = tmp_path / "s200"
    generate_diverse_snapshot(snap_dir, devices=200)

    report, max_rss_mib = _run_bench_with_rss([str(snap_dir)])
    counts = report["counts"]
    routes = _int_count(counts, "routes")
    steady_route_bytes = _int_count(counts, "steady_route_bytes")
    cold_total_s = report["cold_total_s"]
    bytes_per_route = steady_route_bytes / routes

    assert routes >= 90_000, f"expected >= 90,000 routes, got {routes}"
    assert bytes_per_route <= 8.0, (
        f"steady route memory {bytes_per_route:.2f} B/route exceeds 8.0 B/route ceiling"
    )
    assert cold_total_s <= 1.0, (
        f"200-device Clos cold_total_s {cold_total_s:.4f}s exceeds 1.0s ceiling"
    )
    assert max_rss_mib <= 128.0, (
        f"200-device Clos Max RSS {max_rss_mib:.1f} MiB exceeds 128.0 MiB ceiling"
    )


def test_enterprise_500_firewalls_rss_and_latency_ceiling(tmp_path: Path) -> None:
    """Enforce routes, shadowed ACLs, cold latency, and RSS on Enterprise WAN + Firewalls."""
    snap_dir = tmp_path / "ent200"
    generate_enterprise_snapshot(snap_dir, devices=200)

    report, max_rss_mib = _run_bench_with_rss(["--archetype", str(snap_dir)])
    counts = report["counts"]
    routes = _int_count(counts, "routes")
    shadowed_acl_lines = _int_count(counts, "shadowed_acl_lines")
    cold_total_s = report["cold_total_s"]

    assert routes > 0, f"expected > 0 routes, got {routes}"
    assert shadowed_acl_lines > 0, (
        f"expected > 0 shadowed ACL/firewall lines, got {shadowed_acl_lines}"
    )
    assert cold_total_s <= 2.0, (
        f"200-device Enterprise cold_total_s {cold_total_s:.4f}s exceeds 2.0s ceiling"
    )
    assert max_rss_mib <= 160.0, (
        f"200-device Enterprise Max RSS {max_rss_mib:.1f} MiB exceeds 160.0 MiB ceiling"
    )
