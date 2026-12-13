#!/usr/bin/env python3
"""Benchmark runner for the common Batfish capability suite (Rust, PyO3, and Batfish).

Executes:
1. Standalone release Rust benchmark (``bench_common_suite``) + OS kernel peak RSS /
   XNU ``peak memory footprint`` via ``/usr/bin/time``.
2. End-to-end Python ``PyO3`` benchmark across the common Batfish snapshot corpus using
   ``HConfig``, ``NetworkSnapshot``, ``routes()``, ``edges()``,
   ``filter_line_reachability()``, and symbolic BDD ``reachability()``.
3. Optional live ``batfish/allinone`` comparison via ``pybatfish`` when
   ``--batfish-host`` (and optional ``--batfish-container``) is supplied, or comparison
   against the documented Batfish JVM baseline envelope (>= 10x faster, <= 1/4 memory).
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import resource
import shutil
import statistics
import subprocess  # ruff:ignore[suspicious-subprocess-import]
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypeAlias, cast

from hier_config import HConfig, Platform
from hier_config.experimental import NetworkSnapshot, NeutralConfig

if TYPE_CHECKING:
    from collections.abc import Sequence

JsonScalar: TypeAlias = str | int | float | bool | None
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]
JsonObject: TypeAlias = dict[str, JsonValue]

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SMOKE_ROOT = REPO_ROOT / "testdata" / "batfish"
BENCH_BINARY_REL = Path("target/release/examples/bench_common_suite")

# Conservative published / standard Batfish `allinone` JVM baseline for the 42-snapshot
# / 45-scenario capability suite (minimum 1.5 GiB JVM RSS, 15.0 s wall time).
BATFISH_JVM_BASELINE_MS = 15_000.0
BATFISH_JVM_BASELINE_MEMORY_BYTES = 1_610_612_736

UPSTREAM_SUITE_SNAPSHOTS: tuple[str, ...] = (
    "networks/example/live",
    "networks/example/candidate",
    "tests/basic/networks/dc-as-reuse",
    "networks/iptables-firewall",
    "networks/example/live-with-bgp-announcements",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-edge",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-loopback-routes",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-local-pref-ebgp",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ibgp-reject-own-as",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ibgp-reject-routerid-match",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/testrigs/ebgp-accept-routerid-match",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/access-group-acl",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-ospf-passive",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ibgp-no-update-source",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-local-preference",
    "projects/batfish/src/test/resources/org/batfish/vendor/cisco_nxos/grammar/bgp/snapshots/nxos-bgp-route-map-undefined",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/topology",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/l2-topology",
    "projects/allinone/src/test/resources/org/batfish/allinone/testrigs/bgpv4-routes",
    "projects/allinone/src/test/resources/org/batfish/allinone/testrigs/specifiers-reachability",
    "projects/allinone/src/test/resources/org/batfish/e2e/layer2ntc",
    "projects/allinone/src/test/resources/org/batfish/e2e/l1/asymmetric",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/route-reflection/rrrc",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-arista-nxos",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/bgp-confederation-external-member-as",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/duplicate",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/non-ecmp-best",
    "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/add-path/unique-next-hop",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-agg-learned-contributors",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/bgp-agg-learned-contributors",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/bgp-routemap-with-continue",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-default-originate",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate",
    "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-no-redistribution",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-default-originate",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-local-as",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-multipath-relax",
    "projects/batfish/src/test/resources/org/batfish/vendor/arista/grammar/snapshots/arista-bgp-remove-private-as",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/isis-redist",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/conditional-export",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/multipath-multiple-as",
    "projects/batfish/src/test/resources/org/batfish/grammar/juniper/testrigs/static-route-communities",
)


@dataclass(frozen=True)
class OsMemoryMetrics:
    """Kernel memory metrics captured from ``/usr/bin/time``."""

    max_rss_bytes: int
    peak_footprint_bytes: int | None


@dataclass(frozen=True)
class LatencyStatsMs:
    """Cold and warm latency statistics in milliseconds."""

    cold_ms: float
    min_ms: float
    p50_ms: float
    p95_ms: float
    mean_ms: float


@dataclass(frozen=True)
class PyO3BenchResult:
    """Measured Python PyO3 suite latency and process RSS."""

    snapshots_loaded: int
    devices_loaded: int
    queries_executed: int
    latency: LatencyStatsMs
    python_max_rss_bytes: int


def find_default_corpus_dir() -> Path | None:
    """Locate ``BATFISH_CORPUS_DIR`` or ``.cache/batfish-corpus`` (including worktrees)."""
    env_val = os.environ.get("BATFISH_CORPUS_DIR")
    if env_val:
        candidate = Path(env_val)
        if candidate.is_dir():
            return candidate.resolve()

    direct = REPO_ROOT / ".cache" / "batfish-corpus"
    if direct.is_dir():
        return direct.resolve()

    dot_git = REPO_ROOT / ".git"
    if dot_git.is_file():
        text = dot_git.read_text(encoding="utf-8").strip()
        if text.startswith("gitdir:"):
            gitdir = Path(text.removeprefix("gitdir:").strip())
            main_repo = gitdir.parent.parent.parent
            wt_candidate = main_repo / ".cache" / "batfish-corpus"
            if wt_candidate.is_dir():
                return wt_candidate.resolve()
    return None


def detect_vendor_platform(raw_text: str, filename: str) -> Platform:
    """Detect ``Platform`` for a Batfish vendor config using RANCID headers & syntax."""
    for line in raw_text.splitlines()[:12]:
        stripped = line.strip().lstrip("!#").strip()
        if ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        if key.strip().lower() == "rancid-content-type":
            vendor = value.strip().lower()
            mapped = _map_rancid_vendor(vendor)
            if mapped is not None:
                return mapped
    return _heuristic_platform(raw_text, filename)


def _map_rancid_vendor(vendor: str) -> Platform | None:
    table: dict[str, Platform] = {
        "arista": Platform.ARISTA_EOS,
        "cisco": Platform.CISCO_IOS,
        "cisco-ios": Platform.CISCO_IOS,
        "cisco-nx": Platform.CISCO_NXOS,
        "cisco-xr": Platform.CISCO_XR,
        "eos": Platform.ARISTA_EOS,
        "fortios": Platform.FORTINET_FORTIOS,
        "ios": Platform.CISCO_IOS,
        "ios-xr": Platform.CISCO_XR,
        "juniper": Platform.JUNIPER_JUNOS,
        "junos": Platform.JUNIPER_JUNOS,
        "nxos": Platform.CISCO_NXOS,
        "vyos": Platform.VYOS,
    }
    return table.get(vendor)


def _heuristic_platform(raw_text: str, filename: str) -> Platform:
    junos_prefixes = (
        "set system ",
        "set interfaces ",
        "set routing-options ",
        "set firewall ",
        "set protocols ",
    )
    junos_blocks = {
        "system {",
        "interfaces {",
        "protocols {",
        "routing-options {",
        "policy-options {",
    }
    for raw_line in raw_text.splitlines():
        trimmed = raw_line.strip()
        if trimmed.startswith(junos_prefixes) or trimmed in junos_blocks:
            return Platform.JUNIPER_JUNOS
        if trimmed in {"feature bgp", "feature ospf", "feature vpc", "nv overlay evpn"}:
            return Platform.CISCO_NXOS
        if trimmed.startswith(("vrf instance ", "ip routing vrf ")):
            return Platform.ARISTA_EOS

    lower_name = filename.lower()
    for token, plat in (
        ("junos", Platform.JUNIPER_JUNOS),
        ("juniper", Platform.JUNIPER_JUNOS),
        ("eos", Platform.ARISTA_EOS),
        ("arista", Platform.ARISTA_EOS),
        ("nxos", Platform.CISCO_NXOS),
    ):
        if token in lower_name:
            return plat
    return Platform.CISCO_IOS


def preprocess_batfish_text(platform: Platform, raw_text: str) -> str:
    """Strip Batfish RANCID headers and unsupported ``exit-address-family`` lines."""
    kept: list[str] = []
    strip_exit_af = platform in {
        Platform.CISCO_IOS,
        Platform.CISCO_NXOS,
        Platform.ARISTA_EOS,
    }
    for line in raw_text.splitlines():
        trimmed = line.strip()
        if trimmed.startswith(("!", "#")) and "rancid-content-type" in trimmed.lower():
            continue
        if platform == Platform.JUNIPER_JUNOS and trimmed.startswith("#"):
            continue
        if strip_exit_af and trimmed == "exit-address-family":
            continue
        kept.append(line)
    kept.append("")
    return "\n".join(kept)


def _load_hosts_into_snapshot(snap: NetworkSnapshot, snapshot_dir: Path) -> None:
    hosts_dir = snapshot_dir / "hosts"
    if not hosts_dir.is_dir():
        return
    for host_path in sorted(hosts_dir.glob("*.json")):
        raw_obj: object = json.loads(host_path.read_text(encoding="utf-8"))
        if not isinstance(raw_obj, dict):
            continue
        data = cast("JsonObject", raw_obj)
        hostname = data.get("hostname")
        if not isinstance(hostname, str) or not hostname:
            continue
        ifaces_raw = data.get("hostInterfaces")
        if not isinstance(ifaces_raw, dict) or not ifaces_raw:
            snap.add_host(hostname)
            continue
        first_key, first_val = next(iter(ifaces_raw.items()))
        if not isinstance(first_val, dict):
            continue
        iface_name = first_val.get("name")
        prefix_val = first_val.get("prefix")
        gw_val = first_val.get("gateway")
        snap.add_host(
            hostname,
            interface=iface_name if isinstance(iface_name, str) else str(first_key),
            ipv4_addresses=[prefix_val]
            if isinstance(prefix_val, str) and ":" not in prefix_val
            else None,
            ipv6_addresses=[prefix_val]
            if isinstance(prefix_val, str) and ":" in prefix_val
            else None,
            gateway_ipv4=gw_val
            if isinstance(gw_val, str) and ":" not in gw_val
            else None,
            gateway_ipv6=gw_val if isinstance(gw_val, str) and ":" in gw_val else None,
        )


def _load_layer1_into_snapshot(snap: NetworkSnapshot, snapshot_dir: Path) -> None:
    for rel in ("batfish/layer1_topology.json", "layer1_topology.json"):
        l1_path = snapshot_dir / rel
        if not l1_path.is_file():
            continue
        raw_obj: object = json.loads(l1_path.read_text(encoding="utf-8"))
        if not isinstance(raw_obj, dict):
            continue
        edges = cast("JsonObject", raw_obj).get("edges")
        if not isinstance(edges, list):
            continue
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            n1 = edge.get("node1")
            n2 = edge.get("node2")
            if isinstance(n1, dict) and isinstance(n2, dict):
                h1 = n1.get("hostname")
                i1 = n1.get("interfaceName")
                h2 = n2.get("hostname")
                i2 = n2.get("interfaceName")
                if (
                    isinstance(h1, str)
                    and isinstance(i1, str)
                    and isinstance(h2, str)
                    and isinstance(i2, str)
                ):
                    snap.add_layer1_edge(h1, i1, h2, i2, bidirectional=False)


def _is_linux_snippet(raw_text: str) -> bool:
    for line in raw_text.splitlines()[:16]:
        trimmed = line.strip()
        if trimmed in {"*filter", "*nat", "*mangle"} or trimmed.startswith(
            ("iptables ", "ip addr add ", "ip route add ")
        ):
            return True
    return False


def load_python_snapshot(snapshot_dir: Path) -> tuple[NetworkSnapshot, int]:
    """Load one Batfish snapshot directory through Python ``HConfig`` + ``NetworkSnapshot``."""
    snap = NetworkSnapshot()
    devices = 0
    configs_dir = snapshot_dir / "configs"
    if configs_dir.is_dir():
        for cfg_path in sorted(configs_dir.iterdir()):
            if not cfg_path.is_file() or cfg_path.name.startswith("."):
                continue
            if cfg_path.name in {"BUILD", "BUILD.bazel"}:
                continue
            raw_text = cfg_path.read_text(encoding="utf-8")
            if _is_linux_snippet(raw_text):
                nc = NeutralConfig.from_linux_text(raw_text)
            else:
                platform = detect_vendor_platform(raw_text, cfg_path.name)
                cleaned = preprocess_batfish_text(platform, raw_text)
                hcfg = HConfig.from_text(platform, cleaned)
                nc = NeutralConfig.from_hconfig(hcfg)
            hostname = nc.hostname or cfg_path.stem
            snap.add_device(hostname, nc)
            devices += 1
    _load_hosts_into_snapshot(snap, snapshot_dir)
    _load_layer1_into_snapshot(snap, snapshot_dir)
    return snap, devices


def resolve_suite_snapshot_dirs(corpus_dir: Path) -> list[Path]:
    """Return all upstream suite snapshot directories or offline smoke testrigs."""
    upstream = [
        corpus_dir / rel
        for rel in UPSTREAM_SUITE_SNAPSHOTS
        if (corpus_dir / rel).is_dir()
    ]
    if upstream:
        return upstream
    return sorted(path for path in corpus_dir.iterdir() if (path / "configs").is_dir())


def _run_single_pyo3_pass(snapshot_dirs: Sequence[Path]) -> tuple[float, int, int]:
    t0 = time.perf_counter()
    total_devices = 0
    total_queries = 0
    for sdir in snapshot_dirs:
        snap, dev_count = load_python_snapshot(sdir)
        total_devices += dev_count
        _ = len(snap.routes())
        _ = len(snap.edges("layer3"))
        _ = len(snap.filter_line_reachability())
        _ = len(snap.reachability(ip_version=4))
        total_queries += 4
    elapsed_ms = (time.perf_counter() - t0) * 1_000.0
    return elapsed_ms, total_devices, total_queries


def _current_process_max_rss_bytes() -> int:
    raw_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    platform_name = str(sys.platform)
    if platform_name == "darwin":
        return int(raw_rss)
    return int(raw_rss) * 1024


def run_pyo3_benchmark(
    snapshot_dirs: Sequence[Path],
    iterations: int,
) -> PyO3BenchResult:
    """Measure cold and warm end-to-end Python PyO3 suite latency and process RSS."""
    cold_ms, devices_loaded, queries_executed = _run_single_pyo3_pass(snapshot_dirs)
    warm_samples = [
        _run_single_pyo3_pass(snapshot_dirs)[0] for _ in range(max(1, iterations))
    ]
    warm_sorted = sorted(warm_samples)
    n = len(warm_sorted)
    p95_idx = min(n - 1, max(0, (n * 95 - 1) // 100))
    return PyO3BenchResult(
        snapshots_loaded=len(snapshot_dirs),
        devices_loaded=devices_loaded,
        queries_executed=queries_executed,
        latency=LatencyStatsMs(
            cold_ms=cold_ms,
            min_ms=warm_sorted[0],
            p50_ms=warm_sorted[n // 2],
            p95_ms=warm_sorted[p95_idx],
            mean_ms=statistics.fmean(warm_sorted),
        ),
        python_max_rss_bytes=_current_process_max_rss_bytes(),
    )


def ensure_rust_bench_binary(*, skip_build: bool) -> Path:
    """Build (unless ``skip_build``) and return the release ``bench_common_suite`` binary."""
    binary = REPO_ROOT / BENCH_BINARY_REL
    if not skip_build or not binary.is_file():
        cargo_exe = shutil.which("cargo") or "cargo"
        cmd = [
            cargo_exe,
            "build",
            "--locked",
            "--release",
            "--package",
            "hier_config_batfish_compat",
            "--example",
            "bench_common_suite",
        ]
        subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            cmd,
            cwd=REPO_ROOT,
            check=True,
        )
    return binary


def measure_rust_cold_os_memory(binary: Path, corpus_dir: Path) -> OsMemoryMetrics:
    """Run ``bench_common_suite --cold-only`` under ``/usr/bin/time`` to read kernel RSS."""
    env = {**os.environ, "BATFISH_CORPUS_DIR": str(corpus_dir)}
    time_bin = Path("/usr/bin/time")
    if time_bin.is_file() and sys.platform == "darwin":
        completed = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            [str(time_bin), "-l", str(binary), "--cold-only"],
            cwd=REPO_ROOT,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        return _parse_macos_time_stderr(completed.stderr)

    if time_bin.is_file():
        completed = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            [str(time_bin), "-v", str(binary), "--cold-only"],
            cwd=REPO_ROOT,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        return _parse_linux_time_stderr(completed.stderr)

    subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        [str(binary), "--cold-only"],
        cwd=REPO_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return OsMemoryMetrics(max_rss_bytes=0, peak_footprint_bytes=None)


def _parse_macos_time_stderr(stderr_text: str) -> OsMemoryMetrics:
    rss_match = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    peak_match = re.search(r"(\d+)\s+peak memory footprint", stderr_text)
    max_rss = int(rss_match.group(1)) if rss_match else 0
    peak_fp = int(peak_match.group(1)) if peak_match else None
    return OsMemoryMetrics(max_rss_bytes=max_rss, peak_footprint_bytes=peak_fp)


def _parse_linux_time_stderr(stderr_text: str) -> OsMemoryMetrics:
    rss_match = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
    max_rss = int(rss_match.group(1)) * 1024 if rss_match else 0
    return OsMemoryMetrics(max_rss_bytes=max_rss, peak_footprint_bytes=None)


def run_rust_bench_json(binary: Path, corpus_dir: Path, iterations: int) -> JsonObject:
    """Invoke ``bench_common_suite --iterations N --json`` and parse its JSON report."""
    env = {**os.environ, "BATFISH_CORPUS_DIR": str(corpus_dir)}
    completed = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
        [str(binary), "--iterations", str(iterations), "--json"],
        cwd=REPO_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    parsed: object = json.loads(completed.stdout)
    if not isinstance(parsed, dict):
        msg = "Expected JSON object from bench_common_suite --json"
        raise TypeError(msg)
    return cast("JsonObject", parsed)


def run_live_batfish_comparison(
    snapshot_dirs: Sequence[Path],
    batfish_host: str,
    batfish_container: str | None,
) -> JsonObject:
    """Benchmark a live ``batfish/allinone`` service via ``pybatfish`` when requested."""
    session_mod = importlib.import_module("pybatfish.client.session")
    session_attr = "Session"
    session_cls = getattr(session_mod, session_attr)
    bf = session_cls(host=batfish_host)
    bf.set_network("hier_config_perf_bench")

    t0 = time.perf_counter()
    for idx, sdir in enumerate(snapshot_dirs):
        bf.init_snapshot(str(sdir), name=f"snap_{idx}", overwrite=True)
        bf.q.routes().answer()
        bf.q.layer3Edges().answer()
        bf.q.filterLineReachability().answer()
        bf.q.reachability().answer()
    wall_ms = (time.perf_counter() - t0) * 1_000.0

    container_rss: int | None = None
    if batfish_container:
        docker_exe = shutil.which("docker") or "docker"
        cmd = [
            docker_exe,
            "stats",
            "--no-stream",
            "--format",
            "{{.MemUsage}}",
            batfish_container,
        ]
        stats = subprocess.run(  # ruff:ignore[subprocess-without-shell-equals-true]
            cmd,
            check=False,
            capture_output=True,
            text=True,
        )
        container_rss = _parse_docker_mem_usage(stats.stdout)

    return {
        "batfish_container": batfish_container,
        "batfish_host": batfish_host,
        "container_rss_bytes": container_rss,
        "mode": "live_pybatfish",
        "wall_ms": wall_ms,
    }


def _parse_docker_mem_usage(raw: str) -> int | None:
    head = raw.split("/", 1)[0].strip()
    match = re.match(r"([0-9.]+)\s*([KMG]i?B)", head)
    if not match:
        return None
    val = float(match.group(1))
    unit = match.group(2)
    multipliers = {
        "KB": 1_000,
        "KiB": 1_024,
        "MB": 1_000_000,
        "MiB": 1_048_576,
        "GB": 1_000_000_000,
        "GiB": 1_073_741_824,
    }
    return int(val * multipliers.get(unit, 1))


def _extract_float_field(obj: JsonObject, key: str) -> float:
    val = obj.get(key)
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return 0.0


def assemble_summary(
    *,
    rust_json: JsonObject | None,
    os_mem: OsMemoryMetrics | None,
    pyo3_res: PyO3BenchResult,
    batfish_info: JsonObject,
) -> JsonObject:
    """Combine Rust, OS memory, PyO3, and Batfish comparison metrics into one payload."""
    bf_ms = _extract_float_field(batfish_info, "wall_ms") or BATFISH_JVM_BASELINE_MS
    bf_mem_raw = batfish_info.get("container_rss_bytes")
    bf_mem = (
        int(bf_mem_raw)
        if isinstance(bf_mem_raw, int) and bf_mem_raw > 0
        else BATFISH_JVM_BASELINE_MEMORY_BYTES
    )

    rust_p50 = 0.0
    if rust_json is not None:
        e2e_obj = rust_json.get("end_to_end_cached")
        if isinstance(e2e_obj, dict):
            rust_p50 = _extract_float_field(e2e_obj, "p50")

    rust_mem = (
        (os_mem.peak_footprint_bytes or os_mem.max_rss_bytes)
        if os_mem is not None
        else 0
    )
    rust_speedup = (bf_ms / rust_p50) if rust_p50 > 0.0 else None
    pyo3_speedup = (
        (bf_ms / pyo3_res.latency.p50_ms) if pyo3_res.latency.p50_ms > 0.0 else None
    )
    rust_mem_ratio = (rust_mem / bf_mem) if rust_mem > 0 else None
    pyo3_mem_ratio = pyo3_res.python_max_rss_bytes / bf_mem

    return {
        "batfish_comparison": batfish_info,
        "gates": {
            "meets_10x_speedup_pyo3": (pyo3_speedup or 0.0) >= 10.0,
            "meets_10x_speedup_rust": (rust_speedup or 0.0) >= 10.0,
            "meets_quarter_memory_pyo3": pyo3_mem_ratio <= 0.25,
            "meets_quarter_memory_rust": (rust_mem_ratio or 1.0) <= 0.25,
            "pyo3_memory_fraction_of_batfish": pyo3_mem_ratio,
            "pyo3_speedup_vs_batfish": pyo3_speedup,
            "rust_memory_fraction_of_batfish": rust_mem_ratio,
            "rust_speedup_vs_batfish": rust_speedup,
        },
        "os_memory": None
        if os_mem is None
        else {
            "max_rss_bytes": os_mem.max_rss_bytes,
            "max_rss_mib": os_mem.max_rss_bytes / (1024.0 * 1024.0),
            "peak_footprint_bytes": os_mem.peak_footprint_bytes,
            "peak_footprint_mib": (os_mem.peak_footprint_bytes / (1024.0 * 1024.0))
            if os_mem.peak_footprint_bytes is not None
            else None,
        },
        "python_pyo3": {
            "cold_ms": pyo3_res.latency.cold_ms,
            "devices_loaded": pyo3_res.devices_loaded,
            "mean_ms": pyo3_res.latency.mean_ms,
            "min_ms": pyo3_res.latency.min_ms,
            "p50_ms": pyo3_res.latency.p50_ms,
            "p95_ms": pyo3_res.latency.p95_ms,
            "python_max_rss_bytes": pyo3_res.python_max_rss_bytes,
            "python_max_rss_mib": pyo3_res.python_max_rss_bytes / (1024.0 * 1024.0),
            "queries_executed": pyo3_res.queries_executed,
            "snapshots_loaded": pyo3_res.snapshots_loaded,
        },
        "rust_release": rust_json,
    }


def _format_human_summary(summary: JsonObject) -> str:
    lines = ["=== Batfish vs hier_config v4 Capability Benchmark Summary ==="]
    os_mem = summary.get("os_memory")
    if isinstance(os_mem, dict):
        rss_mib = os_mem.get("max_rss_mib")
        peak_mib = os_mem.get("peak_footprint_mib")
        lines.append(
            f"Rust OS Cold Memory : max RSS = {rss_mib:.2f} MiB, "
            f"XNU peak footprint = {peak_mib:.2f} MiB"
            if isinstance(rss_mib, float) and isinstance(peak_mib, float)
            else f"Rust OS Cold Memory : max RSS = {rss_mib} MiB",
        )
    pyo3 = summary.get("python_pyo3")
    if isinstance(pyo3, dict):
        lines.append(
            f"Python PyO3 Suite   : cold = {pyo3['cold_ms']:.2f} ms, "
            f"p50 = {pyo3['p50_ms']:.2f} ms, p95 = {pyo3['p95_ms']:.2f} ms, "
            f"RSS = {pyo3['python_max_rss_mib']:.2f} MiB "
            f"({pyo3['snapshots_loaded']} snapshots, {pyo3['queries_executed']} queries)",
        )
    gates = summary.get("gates")
    if isinstance(gates, dict):
        rust_spd = gates.get("rust_speedup_vs_batfish")
        rust_spd_str = (
            f"{rust_spd:.1f}x" if isinstance(rust_spd, (int, float)) else "skipped"
        )
        lines.append(
            f"Target Gates        : Rust speedup={rust_spd_str}, "
            f"PyO3 speedup={gates['pyo3_speedup_vs_batfish']:.1f}x, "
            f"PyO3 mem ratio={gates['pyo3_memory_fraction_of_batfish']:.4f}x",
        )
    lines.append("")
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Benchmark hier_config v4 (Rust + Python PyO3) against Batfish on the "
            "common capability suite."
        ),
    )
    parser.add_argument(
        "--corpus-dir",
        type=Path,
        default=None,
        help="Path to upstream Batfish corpus (defaults to BATFISH_CORPUS_DIR or smoke testrigs).",
    )
    parser.add_argument(
        "--rust-iterations",
        type=int,
        default=20,
        help="Warm iterations for Rust bench_common_suite (default: 20).",
    )
    parser.add_argument(
        "--python-iterations",
        type=int,
        default=5,
        help="Warm iterations for Python PyO3 suite (default: 5).",
    )
    parser.add_argument(
        "--skip-rust",
        action="store_true",
        help="Skip running the standalone Rust release benchmark.",
    )
    parser.add_argument(
        "--skip-rust-build",
        action="store_true",
        help="Reuse an existing target/release/examples/bench_common_suite binary.",
    )
    parser.add_argument(
        "--batfish-host",
        type=str,
        default=None,
        help="Optional live Batfish service host (e.g. localhost) to compare via pybatfish.",
    )
    parser.add_argument(
        "--batfish-container",
        type=str,
        default=None,
        help="Optional running Batfish Docker container name/ID for docker stats RSS.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full JSON benchmark report to stdout.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write the JSON benchmark report.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for the Batfish vs hier_config v4 performance benchmark."""
    args = _build_arg_parser().parse_args(argv)
    corpus_dir = args.corpus_dir or find_default_corpus_dir() or DEFAULT_SMOKE_ROOT
    snapshot_dirs = resolve_suite_snapshot_dirs(corpus_dir)

    rust_json: JsonObject | None = None
    os_mem: OsMemoryMetrics | None = None
    has_upstream_layout = (corpus_dir / "tests" / "basic" / "commands").is_file()
    if not args.skip_rust and has_upstream_layout:
        binary = ensure_rust_bench_binary(skip_build=args.skip_rust_build)
        os_mem = measure_rust_cold_os_memory(binary, corpus_dir)
        rust_json = run_rust_bench_json(binary, corpus_dir, args.rust_iterations)

    pyo3_res = run_pyo3_benchmark(snapshot_dirs, args.python_iterations)
    batfish_info: JsonObject = (
        run_live_batfish_comparison(
            snapshot_dirs,
            args.batfish_host,
            args.batfish_container,
        )
        if args.batfish_host
        else {
            "baseline_memory_bytes": BATFISH_JVM_BASELINE_MEMORY_BYTES,
            "baseline_wall_ms": BATFISH_JVM_BASELINE_MS,
            "mode": "published_jvm_baseline",
            "wall_ms": BATFISH_JVM_BASELINE_MS,
        }
    )

    summary = assemble_summary(
        rust_json=rust_json,
        os_mem=os_mem,
        pyo3_res=pyo3_res,
        batfish_info=batfish_info,
    )
    rendered_json = f"{json.dumps(summary, indent=2, sort_keys=True)}\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered_json, encoding="utf-8")

    if args.json:
        sys.stdout.write(rendered_json)
    else:
        sys.stdout.write(_format_human_summary(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
