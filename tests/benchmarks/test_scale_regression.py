"""Scale RSS, route-memory, convergence, and cold-latency regression tests.

Runs the standalone release benchmark binary ``bench_diverse_scale`` against
deterministically generated snapshots (200-dev & 500-dev Dual-Stack Clos,
Enterprise WAN + Firewalls, Heavy 32k-ACL Policy, and Service Provider EVPN/VRF
Backbone) and enforces ceilings on steady-state route memory, dataplane
convergence, ACL verification latency, cold wall time, and peak process RSS.

Keep ceilings calibrated when shipping performance or memory optimizations:
tighten ceilings after verified improvements, and never loosen a ceiling
without root-causing the regression first.

Run with ``pytest -m benchmark tests/benchmarks/test_scale_regression.py -v -s``.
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
    r"^\s*Maximum resident set size \(kbytes\):\s*(\d+)\s*$",
    re.MULTILINE,
)


class _BenchReport(TypedDict):
    cold_total_s: float
    cold_stages_s: dict[str, float]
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
    cold_stages = raw_map.get("cold_stages_s")
    counts = raw_map.get("counts")
    if (
        isinstance(cold_total, bool)
        or not isinstance(cold_total, (int, float))
        or not isinstance(cold_stages, dict)
        or not isinstance(counts, dict)
    ):
        pytest.fail(f"malformed benchmark report: {raw!r}")
    stages_map = cast("dict[object, object]", cold_stages)
    typed_stages: dict[str, float] = {
        str(key): float(value)
        for key, value in stages_map.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    }
    counts_map = cast("dict[str, object]", counts)
    typed_counts: dict[str, object] = {
        str(key): value for key, value in counts_map.items()
    }
    return {
        "cold_total_s": float(cold_total),
        "cold_stages_s": typed_stages,
        "counts": typed_counts,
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


def _report_metrics(line: str) -> None:
    """Write benchmark metrics to stdout for CI `-s` inspection."""
    sys.stdout.write(f"{line}\n")


def test_clos_200_rss_and_route_memory_ceiling(tmp_path: Path) -> None:
    """Enforce route count, B/route, convergence, latency, and RSS on 200-dev Clos."""
    snap_dir = tmp_path / "s200"
    generate_diverse_snapshot(snap_dir, devices=200)

    report, max_rss_mib = _run_bench_with_rss([str(snap_dir), "--iterations", "1"])
    counts = report["counts"]
    stages = report["cold_stages_s"]
    routes = _int_count(counts, "routes")
    steady_route_bytes = _int_count(counts, "steady_route_bytes")
    ipv6_fib_entries = _int_count(counts, "ipv6_fib_entries")
    exercised_route_rows = _int_count(counts, "exercised_route_rows")
    cold_total_s = report["cold_total_s"]
    dataplane_s = _stage_s(stages, "dataplane_converge")
    any_dst_s = _stage_s(stages, "reachability_any_dst")
    bytes_per_route = steady_route_bytes / routes

    _report_metrics(
        f"clos_200: total={cold_total_s * 1e3:.1f}ms dataplane={dataplane_s * 1e3:.1f}ms "
        f"any_dst={any_dst_s * 1e3:.2f}ms rss={max_rss_mib:.1f}MiB "
        f"b/route={bytes_per_route:.2f}",
    )

    assert routes >= 90_000, f"expected >= 90,000 dual-stack routes, got {routes}"
    assert ipv6_fib_entries >= 2_000, (
        f"expected >= 2,000 IPv6 FIB entries, got {ipv6_fib_entries}"
    )
    assert exercised_route_rows >= 250, (
        f"expected >= 250 exercised RoutesQuestion rows, got {exercised_route_rows}"
    )
    assert _str_count(counts, "traceroute_v6_disp") == "DeliveredToSubnet"
    assert _int_count(counts, "reachability_v6_rows") >= 1
    assert _int_count(counts, "multipath_rows") == 0
    assert _int_count(counts, "loops") == 0
    assert bytes_per_route <= 6.5, (
        f"steady route memory {bytes_per_route:.2f} B/route exceeds 6.5 B/route ceiling"
    )
    assert dataplane_s <= 0.060, (
        f"200-device Clos dataplane convergence {dataplane_s:.4f}s exceeds 0.060s ceiling"
    )
    assert any_dst_s <= 0.020, (
        f"200-device Clos reachability_any_dst {any_dst_s:.4f}s exceeds 0.020s ceiling"
    )
    assert cold_total_s <= 0.25, (
        f"200-device Clos cold_total_s {cold_total_s:.4f}s exceeds 0.25s ceiling"
    )
    assert max_rss_mib <= 65.0, (
        f"200-device Clos Max RSS {max_rss_mib:.1f} MiB exceeds 65.0 MiB ceiling"
    )


def test_clos_500_dual_stack_rss_and_latency_ceiling(tmp_path: Path) -> None:
    """Guard 500-device Clos against SharedFibCache, convergence, and RSS regressions."""
    snap_dir = tmp_path / "s500"
    generate_diverse_snapshot(snap_dir, devices=500)

    report, max_rss_mib = _run_bench_with_rss([str(snap_dir), "--iterations", "1"])
    counts = report["counts"]
    stages = report["cold_stages_s"]
    routes = _int_count(counts, "routes")
    steady_route_bytes = _int_count(counts, "steady_route_bytes")
    ipv6_fib_entries = _int_count(counts, "ipv6_fib_entries")
    cold_total_s = report["cold_total_s"]
    dataplane_s = _stage_s(stages, "dataplane_converge")
    any_dst_s = _stage_s(stages, "reachability_any_dst")
    bytes_per_route = steady_route_bytes / routes

    _report_metrics(
        f"clos_500: total={cold_total_s * 1e3:.1f}ms dataplane={dataplane_s * 1e3:.1f}ms "
        f"any_dst={any_dst_s * 1e3:.2f}ms rss={max_rss_mib:.1f}MiB "
        f"b/route={bytes_per_route:.2f}",
    )

    assert routes >= 560_000, f"expected >= 560,000 dual-stack routes, got {routes}"
    assert ipv6_fib_entries >= 5_000, (
        f"expected >= 5,000 IPv6 FIB entries, got {ipv6_fib_entries}"
    )
    assert _str_count(counts, "traceroute_v6_disp") == "DeliveredToSubnet"
    assert _int_count(counts, "reachability_v6_rows") >= 1
    assert _int_count(counts, "multipath_rows") == 0
    assert _int_count(counts, "loops") == 0
    assert bytes_per_route <= 3.5, (
        f"500-device steady route memory {bytes_per_route:.2f} B/route exceeds 3.5 B/route ceiling"
    )
    assert dataplane_s <= 0.180, (
        f"500-device Clos dataplane convergence {dataplane_s:.4f}s exceeds 0.180s ceiling"
    )
    assert any_dst_s <= 0.025, (
        f"500-device Clos reachability_any_dst {any_dst_s:.4f}s exceeds 0.025s ceiling"
    )
    assert cold_total_s <= 0.65, (
        f"500-device Clos cold_total_s {cold_total_s:.4f}s exceeds 0.65s ceiling"
    )
    assert max_rss_mib <= 110.0, (
        f"500-device Dual-Stack Clos Max RSS {max_rss_mib:.1f} MiB exceeds 110.0 MiB ceiling "
        "(checks SharedFibCache + FleetPolicyStore deduplication)"
    )


def test_enterprise_500_firewalls_rss_and_latency_ceiling(tmp_path: Path) -> None:
    """Enforce routes, shadowed ACLs, convergence, FLR, and RSS on Enterprise WAN."""
    snap_dir = tmp_path / "ent200"
    generate_enterprise_snapshot(snap_dir, devices=200)

    report, max_rss_mib = _run_bench_with_rss(["--archetype", str(snap_dir)])
    counts = report["counts"]
    stages = report["cold_stages_s"]
    routes = _int_count(counts, "routes")
    shadowed_acl_lines = _int_count(counts, "shadowed_acl_lines")
    cold_total_s = report["cold_total_s"]
    dataplane_s = _stage_s(stages, "dataplane_converge")
    flr_s = _stage_s(stages, "filterLineReachability")

    _report_metrics(
        f"enterprise_200: total={cold_total_s * 1e3:.1f}ms "
        f"dataplane={dataplane_s * 1e3:.1f}ms flr={flr_s * 1e3:.1f}ms "
        f"rss={max_rss_mib:.1f}MiB",
    )

    assert routes > 0, f"expected > 0 routes, got {routes}"
    assert shadowed_acl_lines > 0, (
        f"expected > 0 shadowed ACL/firewall lines, got {shadowed_acl_lines}"
    )
    assert dataplane_s <= 0.050, (
        f"200-device Enterprise dataplane {dataplane_s:.4f}s exceeds 0.050s ceiling"
    )
    assert flr_s <= 0.100, (
        f"200-device Enterprise filterLineReachability {flr_s:.4f}s exceeds 0.100s ceiling"
    )
    assert cold_total_s <= 0.35, (
        f"200-device Enterprise cold_total_s {cold_total_s:.4f}s exceeds 0.35s ceiling"
    )
    assert max_rss_mib <= 105.0, (
        f"200-device Enterprise Max RSS {max_rss_mib:.1f} MiB exceeds 105.0 MiB ceiling"
    )


def test_heavy_policy_32k_acl_rss_and_latency_ceiling(tmp_path: Path) -> None:
    """Guard 32k-line Heavy Enterprise Policy against ACL/BDD and RSS regressions."""
    snap_dir = tmp_path / "heavy_policy"
    generate_heavy_policy_snapshot(snap_dir)

    report, max_rss_mib = _run_bench_with_rss(
        ["--heavy", str(snap_dir), "--iterations", "1"],
    )
    stages = report["cold_stages_s"]
    cold_total_s = report["cold_total_s"]
    flr_s = _stage_s(stages, "filterLineReachability")
    search_filters_s = _stage_s(stages, "searchFilters")

    _report_metrics(
        f"heavy_policy_32k: total={cold_total_s * 1e3:.1f}ms "
        f"flr={flr_s * 1e3:.2f}ms searchFilters={search_filters_s * 1e3:.2f}ms "
        f"rss={max_rss_mib:.1f}MiB",
    )

    assert flr_s <= 0.015, (
        f"Heavy Policy filterLineReachability {flr_s:.4f}s exceeds 0.015s ceiling"
    )
    assert search_filters_s <= 0.015, (
        f"Heavy Policy searchFilters {search_filters_s:.4f}s exceeds 0.015s ceiling"
    )
    assert cold_total_s <= 0.12, (
        f"Heavy Policy cold_total_s {cold_total_s:.4f}s exceeds 0.12s ceiling"
    )
    assert max_rss_mib <= 60.0, (
        f"Heavy Policy Max RSS {max_rss_mib:.1f} MiB exceeds 60.0 MiB ceiling"
    )


def test_service_provider_evpn_vrf_rss_and_latency_ceiling(tmp_path: Path) -> None:
    """Guard EVPN/multi-tenant VRF underlay and BGP policy memoization at scale."""
    snap_dir = tmp_path / "sp100"
    generate_sp_snapshot(snap_dir, devices=100)

    report, max_rss_mib = _run_bench_with_rss(
        ["--archetype", str(snap_dir), "--iterations", "1"],
    )
    counts = report["counts"]
    stages = report["cold_stages_s"]
    routes = _int_count(counts, "routes")
    cold_total_s = report["cold_total_s"]
    dataplane_s = _stage_s(stages, "dataplane_converge")

    _report_metrics(
        f"sp_evpn_100: routes={routes} total={cold_total_s * 1e3:.1f}ms "
        f"dataplane={dataplane_s * 1e3:.1f}ms rss={max_rss_mib:.1f}MiB",
    )

    assert routes >= 30_000, f"expected >= 30,000 SP EVPN/VRF routes, got {routes}"
    assert dataplane_s <= 0.35, (
        f"100-device SP EVPN dataplane {dataplane_s:.4f}s exceeds 0.35s ceiling"
    )
    assert cold_total_s <= 0.45, (
        f"100-device SP EVPN cold_total_s {cold_total_s:.4f}s exceeds 0.45s ceiling"
    )
    assert max_rss_mib <= 85.0, (
        f"100-device SP EVPN Max RSS {max_rss_mib:.1f} MiB exceeds 85.0 MiB ceiling"
    )


def test_lazy_snapshot_500_device_tier0_rss_and_latency_ceiling(tmp_path: Path) -> None:
    """Guard demand-driven LazySnapshot Tier 0 on a 500-device snapshot directory."""
    snap_dir = tmp_path / "s500_lazy"
    generate_diverse_snapshot(snap_dir, devices=500)

    report, max_rss_mib = _run_bench_with_rss(
        ["--lazy-tier0", str(snap_dir), "--iterations", "1"],
    )
    counts = report["counts"]
    stages = report["cold_stages_s"]
    total_devices = _int_count(counts, "total_devices")
    hydrated_devices = _int_count(counts, "hydrated_devices")
    blobs_read = _int_count(counts, "blobs_read")
    dataplane_builds = _int_count(counts, "dataplane_builds")
    cold_total_s = report["cold_total_s"]
    init_s = _stage_s(stages, "lazy_init")
    flr_s = _stage_s(stages, "lazy_tier0_flr")

    _report_metrics(
        f"lazy_500_tier0: total={cold_total_s * 1e3:.2f}ms init={init_s * 1e3:.2f}ms "
        f"flr={flr_s * 1e3:.2f}ms hydrated={hydrated_devices}/{total_devices} "
        f"rss={max_rss_mib:.1f}MiB",
    )

    assert total_devices == 500
    assert hydrated_devices == 1, f"expected 1 hydrated device, got {hydrated_devices}"
    assert blobs_read == 1, f"expected 1 config blob read, got {blobs_read}"
    assert dataplane_builds == 0, f"expected 0 dataplane builds, got {dataplane_builds}"
    assert cold_total_s <= 0.025, (
        f"500-device LazySnapshot Tier 0 cold_total_s {cold_total_s:.4f}s exceeds 0.025s ceiling"
    )
    assert max_rss_mib <= 25.0, (
        f"500-device LazySnapshot Tier 0 Max RSS {max_rss_mib:.1f} MiB exceeds 25.0 MiB ceiling"
    )
